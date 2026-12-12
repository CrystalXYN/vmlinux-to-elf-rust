//! BTF type-section parsing.
//!
//! `btf.rs` locates and validates the blob; this module walks the type table so
//! callers can ask for real struct layouts instead of hand-reading offsets.
//!
//! Type ids are 1-based: id 0 means `void`, and each entry occupies 12 bytes
//! of header plus a kind-specific payload.

#![allow(dead_code)]

use crate::btf::BtfHeader;

pub const KIND_INT: u8 = 1;
pub const KIND_PTR: u8 = 2;
pub const KIND_ARRAY: u8 = 3;
pub const KIND_STRUCT: u8 = 4;
pub const KIND_UNION: u8 = 5;
pub const KIND_ENUM: u8 = 6;
pub const KIND_FWD: u8 = 7;
pub const KIND_TYPEDEF: u8 = 8;
pub const KIND_VOLATILE: u8 = 9;
pub const KIND_CONST: u8 = 10;
pub const KIND_RESTRICT: u8 = 11;
pub const KIND_FUNC: u8 = 12;
pub const KIND_FUNC_PROTO: u8 = 13;
pub const KIND_VAR: u8 = 14;
pub const KIND_DATASEC: u8 = 15;
pub const KIND_FLOAT: u8 = 16;
pub const KIND_DECL_TAG: u8 = 17;
pub const KIND_TYPE_TAG: u8 = 18;
pub const KIND_ENUM64: u8 = 19;

#[derive(Debug, Clone)]
pub struct Member {
    pub name: String,
    pub type_id: u32,
    /// Byte offset from the start of the enclosing struct/union.
    pub bit_offset: u32,
    /// Non-zero for bitfields.
    pub bitfield_size: u32,
}

impl Member {
    pub fn byte_offset(&self) -> u64 {
        (self.bit_offset / 8) as u64
    }
}

#[derive(Debug, Clone)]
pub struct Type {
    pub kind: u8,
    pub name: String,
    /// Struct size, array element count, or referenced type id depending on kind.
    pub size_or_type: u32,
    pub vlen: u16,
    pub kind_flag: bool,
    pub members: Vec<Member>,
    /// Element count for KIND_ARRAY, which stores it in its payload (not vlen).
    pub nelems: u32,
}

impl Type {
    pub fn is_composite(&self) -> bool {
        self.kind == KIND_STRUCT || self.kind == KIND_UNION
    }
}

pub struct Btf {
    pub types: Vec<Type>,
    strings: Vec<u8>,
}

fn read_u32(bytes: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]])
}

/// Payload size in bytes following the 12-byte header, per type kind.
fn payload_len(kind: u8, vlen: usize) -> usize {
    match kind {
        KIND_INT | KIND_VAR | KIND_DECL_TAG => 4,
        KIND_ARRAY => 12,
        KIND_STRUCT | KIND_UNION | KIND_DATASEC | KIND_ENUM64 => vlen * 12,
        KIND_ENUM => vlen * 8,
        KIND_FUNC_PROTO => vlen * 8,
        _ => 0,
    }
}

impl Btf {
    pub fn parse(blob: &[u8]) -> Result<Btf, String> {
        let header = BtfHeader::parse(blob, 0).ok_or("not a valid BTF blob")?;

        let type_start = header.hdr_len as usize + header.type_off as usize;
        let type_end = type_start
            .checked_add(header.type_len as usize)
            .filter(|&e| e <= blob.len())
            .ok_or("BTF type section out of bounds")?;
        let str_start = header.hdr_len as usize + header.str_off as usize;
        let str_end = str_start
            .checked_add(header.str_len as usize)
            .filter(|&e| e <= blob.len())
            .ok_or("BTF string section out of bounds")?;

        let strings = blob[str_start..str_end].to_vec();

        let mut types = Vec::with_capacity(4096);
        types.push(Type {
            kind: 0,
            name: String::new(),
            size_or_type: 0,
            vlen: 0,
            kind_flag: false,
            members: Vec::new(),
            nelems: 0,
        });

        let mut position = type_start;
        while position + 12 <= type_end {
            let name_off = read_u32(blob, position) as usize;
            let info = read_u32(blob, position + 4);
            let size_or_type = read_u32(blob, position + 8);

            let vlen = (info & 0xFFFF) as usize;
            let kind = ((info >> 24) & 0x1F) as u8;
            let kind_flag = (info >> 31) & 1 == 1;

            let extra = payload_len(kind, vlen);
            let next = position + 12 + extra;
            if next > type_end {
                return Err(format!(
                    "type {} (kind {}) runs past the type section",
                    types.len(),
                    kind
                ));
            }

            let mut members = Vec::new();
            if kind == KIND_STRUCT || kind == KIND_UNION {
                for i in 0..vlen {
                    let at = position + 12 + i * 12;
                    let member_name_off = read_u32(blob, at) as usize;
                    let member_type = read_u32(blob, at + 4);
                    let raw_offset = read_u32(blob, at + 8);
                    let (bit_offset, bitfield_size) = if kind_flag {
                        (raw_offset & 0x00FF_FFFF, raw_offset >> 24)
                    } else {
                        (raw_offset, 0)
                    };
                    members.push(Member {
                        name: self_string(&strings, member_name_off),
                        type_id: member_type,
                        bit_offset,
                        bitfield_size,
                    });
                }
            }

            // ARRAY payload is btf_array { type, index_type, nelems }. The
            // element type lives here, not in the header union.
            let (element_type, nelems) = if kind == KIND_ARRAY {
                (
                    read_u32(blob, position + 12),
                    read_u32(blob, position + 20),
                )
            } else {
                (size_or_type, 0)
            };

            types.push(Type {
                kind,
                name: self_string(&strings, name_off),
                size_or_type: element_type,
                vlen: vlen as u16,
                kind_flag,
                members,
                nelems,
            });

            position = next;
        }

        Ok(Btf { types, strings })
    }

    pub fn len(&self) -> usize {
        self.types.len()
    }

    pub fn is_empty(&self) -> bool {
        self.types.len() <= 1
    }

    pub fn get(&self, id: u32) -> Option<&Type> {
        self.types.get(id as usize)
    }

    /// Follow typedefs, qualifiers and tags down to the real type.
    pub fn resolve(&self, mut id: u32) -> Option<&Type> {
        for _ in 0..32 {
            let ty = self.get(id)?;
            match ty.kind {
                KIND_TYPEDEF | KIND_VOLATILE | KIND_CONST | KIND_RESTRICT | KIND_TYPE_TAG
                | KIND_DECL_TAG => id = ty.size_or_type,
                _ => return Some(ty),
            }
        }
        None
    }

    pub fn find(&self, name: &str) -> Option<u32> {
        self.types
            .iter()
            .enumerate()
            .skip(1)
            .find(|(_, t)| t.name == name && (t.is_composite() || t.kind == KIND_ENUM))
            .map(|(i, _)| i as u32)
    }

    pub fn find_member(&self, type_id: u32, name: &str) -> Option<&Member> {
        self.get(type_id)?.members.iter().find(|m| m.name == name)
    }

    /// Human-readable name for a type id, e.g. `unsigned int`, `void *`, `char[16]`.
    ///
    /// Typedef names win over the underlying anonymous struct, because
    /// `atomic_t` and `kuid_t` are how the source actually refers to them.
    pub fn describe(&self, id: u32) -> String {
        let mut current = id;
        let mut typedef_name: Option<String> = None;

        for _ in 0..32 {
            let Some(ty) = self.get(current) else {
                return format!("type#{id}");
            };

            match ty.kind {
                KIND_TYPEDEF => {
                    if typedef_name.is_none() && !ty.name.is_empty() {
                        typedef_name = Some(ty.name.clone());
                    }
                    current = ty.size_or_type;
                }
                KIND_VOLATILE | KIND_CONST | KIND_RESTRICT | KIND_TYPE_TAG | KIND_DECL_TAG => {
                    if typedef_name.is_none() && !ty.name.is_empty() {
                        typedef_name = Some(ty.name.clone());
                    }
                    current = ty.size_or_type;
                }
                _ => {
                    let base = self.base_name(ty);
                    return typedef_name.unwrap_or(base);
                }
            }
        }
        format!("type#{id}")
    }

    fn base_name(&self, ty: &Type) -> String {
        match ty.kind {
            0 => "void".into(),
            KIND_PTR => format!("{} *", self.describe(ty.size_or_type)),
            KIND_ARRAY => format!("{}[{}]", self.describe(ty.size_or_type), ty.nelems),
            KIND_STRUCT => {
                if ty.name.is_empty() {
                    "struct <anon>".into()
                } else {
                    format!("struct {}", ty.name)
                }
            }
            KIND_UNION => {
                if ty.name.is_empty() {
                    "union <anon>".into()
                } else {
                    format!("union {}", ty.name)
                }
            }
            KIND_ENUM => format!("enum {}", ty.name),
            KIND_INT | KIND_FLOAT => {
                if ty.name.is_empty() {
                    "int".into()
                } else {
                    ty.name.clone()
                }
            }
            _ => {
                if ty.name.is_empty() {
                    format!("kind{}", ty.kind)
                } else {
                    ty.name.clone()
                }
            }
        }
    }

    /// Total member listing for a type, flattened one level (anonymous members
    /// are expanded in place, which is what offsets actually need).
    pub fn members_of(&self, type_id: u32) -> Vec<(String, u64, String)> {
        let mut out = Vec::new();
        self.collect_members(type_id, 0, &mut out, 0);
        out
    }

    fn collect_members(
        &self,
        type_id: u32,
        base: u64,
        out: &mut Vec<(String, u64, String)>,
        depth: usize,
    ) {
        if depth > 8 {
            return;
        }
        let Some(ty) = self.resolve(type_id) else {
            return;
        };
        for m in &ty.members {
            let offset = base + m.byte_offset();
            if m.name.is_empty() {
                // Anonymous struct/union: flatten so real field offsets show up.
                self.collect_members(m.type_id, offset, out, depth + 1);
            } else {
                let mut ty = self.describe(m.type_id);
                if m.bitfield_size > 0 {
                    ty.push_str(&format!(" :{}", m.bitfield_size));
                }
                out.push((m.name.clone(), offset, ty));
            }
        }
    }

    pub fn size_of(&self, type_id: u32) -> Option<u64> {
        let ty = self.resolve(type_id)?;
        if ty.is_composite() || ty.kind == KIND_ENUM {
            Some(ty.size_or_type as u64)
        } else {
            None
        }
    }
}

fn self_string(strings: &[u8], offset: usize) -> String {
    if offset >= strings.len() {
        return String::new();
    }
    let rest = &strings[offset..];
    let end = rest.iter().position(|&b| b == 0).unwrap_or(rest.len());
    String::from_utf8_lossy(&rest[..end]).to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Build a tiny BTF: one struct { int a; char b; } with a name.
    fn sample() -> Vec<u8> {
        let mut strings = vec![0u8];
        let struct_name_off = strings.len() as u32;
        strings.extend_from_slice(b"task_struct\0");
        let a_off = strings.len() as u32;
        strings.extend_from_slice(b"pid\0");
        let b_off = strings.len() as u32;
        strings.extend_from_slice(b"comm\0");
        let int_off = strings.len() as u32;
        strings.extend_from_slice(b"int\0");

        let mut types = Vec::new();
        // id 1: int
        types.extend_from_slice(&int_off.to_le_bytes());
        let info = (KIND_INT as u32) << 24;
        types.extend_from_slice(&info.to_le_bytes());
        types.extend_from_slice(&4u32.to_le_bytes());
        types.extend_from_slice(&0u32.to_le_bytes()); // encoding

        // id 2: struct task_struct { int pid @0; char comm @8 }
        types.extend_from_slice(&struct_name_off.to_le_bytes());
        let info = ((KIND_STRUCT as u32) << 24) | 2; // vlen=2
        types.extend_from_slice(&info.to_le_bytes());
        types.extend_from_slice(&64u32.to_le_bytes()); // size

        types.extend_from_slice(&a_off.to_le_bytes());
        types.extend_from_slice(&1u32.to_le_bytes());
        types.extend_from_slice(&0u32.to_le_bytes()); // bit offset 0

        types.extend_from_slice(&b_off.to_le_bytes());
        types.extend_from_slice(&1u32.to_le_bytes());
        types.extend_from_slice(&64u32.to_le_bytes()); // bit offset 64 -> 8

        let mut blob = Vec::new();
        blob.extend_from_slice(&0xEB9Fu16.to_le_bytes());
        blob.push(1);
        blob.push(0);
        blob.extend_from_slice(&24u32.to_le_bytes());
        blob.extend_from_slice(&0u32.to_le_bytes());
        blob.extend_from_slice(&(types.len() as u32).to_le_bytes());
        blob.extend_from_slice(&(types.len() as u32).to_le_bytes());
        blob.extend_from_slice(&(strings.len() as u32).to_le_bytes());
        blob.extend_from_slice(&types);
        blob.extend_from_slice(&strings);
        blob
    }

    #[test]
    fn parses_struct_and_offsets() {
        let blob = sample();
        let btf = Btf::parse(&blob).expect("parse");
        let id = btf.find("task_struct").expect("struct found");
        assert_eq!(btf.size_of(id), Some(64));

        let pid = btf.find_member(id, "pid").expect("pid");
        assert_eq!(pid.byte_offset(), 0);

        let comm = btf.find_member(id, "comm").expect("comm");
        assert_eq!(comm.byte_offset(), 8);
    }

    #[test]
    fn describes_type_names() {
        let blob = sample();
        let btf = Btf::parse(&blob).expect("parse");
        assert_eq!(btf.describe(1), "int");
        assert_eq!(btf.describe(2), "struct task_struct");
        assert_eq!(btf.describe(0), "void");
    }

    #[test]
    fn rejects_truncated_types() {
        let mut blob = sample();
        blob.truncate(30);
        assert!(Btf::parse(&blob).is_err());
    }
}
