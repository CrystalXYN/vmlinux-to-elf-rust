//! Minimal ELF64 writer.
//!
//! Produces an ET_EXEC object with a section table that `nm`, `objdump`,
//! `readelf` and Ghidra all understand: the whole kernel image becomes one
//! PT_LOAD-able `.kernel` section, the symbol table is rebuilt from kallsyms,
//! and `.BTF` is either embedded (pointing inside `.kernel`, costing no extra
//! bytes) or appended as its own blob.

use std::collections::HashMap;

use crate::kallsyms::Symbol;

const SHT_NULL: u32 = 0;
const SHT_PROGBITS: u32 = 1;
const SHT_SYMTAB: u32 = 2;
const SHT_STRTAB: u32 = 3;
const SHT_NOBITS: u32 = 8;

const SHF_WRITE: u64 = 1;
const SHF_ALLOC: u64 = 2;
const SHF_EXECINSTR: u64 = 4;

const STB_LOCAL: u8 = 0;
const STB_GLOBAL: u8 = 1;
const STT_NOTYPE: u8 = 0;
const STT_OBJECT: u8 = 1;
const STT_FUNC: u8 = 2;

pub struct ElfConfig {
    pub e_machine: u16,
    pub base_address: u64,
    pub bss_size: u64,
}

/// Where the `.BTF` section's bytes come from.
pub enum BtfSource<'a> {
    /// Already inside the kernel image at this offset.
    Embedded { data: &'a [u8], offset: usize },
    /// Standalone blob that must be appended to the output.
    Owned(&'a [u8]),
}

struct Section {
    name: &'static str,
    sh_type: u32,
    sh_flags: u64,
    sh_addr: u64,
    sh_size: u64,
    sh_link: u32,
    sh_info: u32,
    sh_addralign: u64,
    sh_entsize: u64,
    /// Bytes written into the file; empty for NOBITS and embedded sections.
    data: Vec<u8>,
    /// (container section index, offset within that container) for sections
    /// whose bytes live inside another section instead of being appended.
    relative_to: Option<(usize, u64)>,
}

impl Section {
    fn new(name: &'static str, sh_type: u32) -> Self {
        Section {
            name,
            sh_type,
            sh_flags: 0,
            sh_addr: 0,
            sh_size: 0,
            sh_link: 0,
            sh_info: 0,
            sh_addralign: 1,
            sh_entsize: 0,
            data: Vec::new(),
            relative_to: None,
        }
    }
}

fn push_u16(out: &mut Vec<u8>, v: u16) {
    out.extend_from_slice(&v.to_le_bytes());
}
fn push_u32(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_le_bytes());
}
fn push_u64(out: &mut Vec<u8>, v: u64) {
    out.extend_from_slice(&v.to_le_bytes());
}

fn align_up(value: u64, align: u64) -> u64 {
    if align <= 1 {
        value
    } else {
        value.div_ceil(align) * align
    }
}

/// kallsyms type letter -> (ELF symbol type, binding)
fn classify(sym: &Symbol) -> (u8, u8) {
    let st_type = match sym.kind {
        'T' | 't' | 'W' | 'w' => STT_FUNC,
        'D' | 'd' | 'B' | 'b' | 'R' | 'r' | 'G' | 'g' | 'S' | 's' | 'V' | 'v' | 'C' | 'A'
        | 'N' => STT_OBJECT,
        _ => STT_NOTYPE,
    };
    let bind = if sym.is_global { STB_GLOBAL } else { STB_LOCAL };
    (st_type, bind)
}

pub fn build(
    cfg: &ElfConfig,
    kernel: &[u8],
    symbols: &[Symbol],
    btf: Option<BtfSource<'_>>,
) -> Vec<u8> {
    let kernel_size = kernel.len() as u64;
    let bss_start = cfg.base_address + kernel_size;

    // ---- string table and symbol entries -----------------------------------
    let mut strtab: Vec<u8> = vec![0];
    let mut strtab_offsets: HashMap<&str, u32> = HashMap::new();

    // ELF requires locals before globals.
    let mut order: Vec<&Symbol> = Vec::with_capacity(symbols.len());
    order.extend(symbols.iter().filter(|s| !s.is_global));
    let local_count = order.len();
    order.extend(symbols.iter().filter(|s| s.is_global));

    let mut symtab: Vec<u8> = vec![0u8; 24]; // STN_UNDEF
    for sym in &order {
        let name_offset = *strtab_offsets.entry(sym.name.as_str()).or_insert_with(|| {
            let off = strtab.len() as u32;
            strtab.extend_from_slice(sym.name.as_bytes());
            strtab.push(0);
            off
        });

        let (st_type, bind) = classify(sym);
        let shndx: u16 = if sym.address >= bss_start && cfg.bss_size > 0 {
            2 // .bss
        } else {
            1 // .kernel
        };

        push_u32(&mut symtab, name_offset);
        symtab.push((bind << 4) | (st_type & 0xF));
        symtab.push(0); // st_other
        push_u16(&mut symtab, shndx);
        push_u64(&mut symtab, sym.address);
        push_u64(&mut symtab, 0); // st_size
    }

    // ---- sections ----------------------------------------------------------
    let mut kernel_section = Section::new(".kernel", SHT_PROGBITS);
    kernel_section.sh_flags = SHF_ALLOC | SHF_EXECINSTR;
    kernel_section.sh_addr = cfg.base_address;
    kernel_section.sh_size = kernel_size;
    kernel_section.sh_addralign = 0x1000;
    kernel_section.data = kernel.to_vec();

    let mut bss_section = Section::new(".bss", SHT_NOBITS);
    bss_section.sh_flags = SHF_ALLOC | SHF_WRITE;
    bss_section.sh_addr = bss_start;
    bss_section.sh_size = cfg.bss_size;
    bss_section.sh_addralign = 0x1000;

    let mut symtab_section = Section::new(".symtab", SHT_SYMTAB);
    symtab_section.sh_flags = 0;
    symtab_section.sh_addralign = 8;
    symtab_section.sh_entsize = 24;
    symtab_section.sh_link = 4; // .strtab index
    symtab_section.sh_info = (local_count + 1) as u32;
    symtab_section.sh_size = symtab.len() as u64;
    symtab_section.data = symtab;

    let mut strtab_section = Section::new(".strtab", SHT_STRTAB);
    strtab_section.sh_addralign = 1;
    strtab_section.sh_size = strtab.len() as u64;
    strtab_section.data = strtab;

    let mut sections: Vec<Section> = Vec::new();
    sections.push(Section::new("", SHT_NULL));
    sections.push(kernel_section);
    sections.push(bss_section);
    sections.push(symtab_section);
    sections.push(strtab_section);

    if let Some(source) = btf {
        let mut btf_section = Section::new(".BTF", SHT_PROGBITS);
        btf_section.sh_flags = SHF_ALLOC;
        btf_section.sh_addr = cfg.base_address + kernel_size;
        btf_section.sh_addralign = 4;
        match source {
            BtfSource::Embedded { data, offset } => {
                btf_section.sh_size = data.len() as u64;
                // The blob sits inside .kernel, so its file offset is computed
                // once the kernel's own offset is known.
                btf_section.relative_to = Some((1, offset as u64));
                btf_section.sh_addr = cfg.base_address + offset as u64;
            }
            BtfSource::Owned(data) => {
                btf_section.sh_size = data.len() as u64;
                btf_section.data = data.to_vec();
            }
        }
        sections.push(btf_section);
    }

    // ---- section name table ------------------------------------------------
    let mut shstrtab: Vec<u8> = vec![0];
    let mut name_offsets: Vec<u32> = Vec::with_capacity(sections.len() + 1);
    for section in &sections {
        if section.name.is_empty() {
            name_offsets.push(0);
        } else {
            name_offsets.push(shstrtab.len() as u32);
            shstrtab.extend_from_slice(section.name.as_bytes());
            shstrtab.push(0);
        }
    }

    let shstrtab_index = sections.len();
    name_offsets.push(shstrtab.len() as u32);
    shstrtab.extend_from_slice(b".shstrtab\0");

    let mut shstrtab_section = Section::new(".shstrtab", SHT_STRTAB);
    shstrtab_section.sh_addralign = 1;
    shstrtab_section.sh_size = shstrtab.len() as u64;
    shstrtab_section.data = shstrtab;
    sections.push(shstrtab_section);

    // ---- lay out file offsets ---------------------------------------------
    let ehsize: u64 = 64;
    let shentsize: u64 = 64;

    let mut cursor = ehsize;
    let mut file_offsets: Vec<u64> = vec![0; sections.len()];

    for (i, section) in sections.iter_mut().enumerate() {
        if i == 0 {
            file_offsets[i] = 0;
            continue;
        }
        if section.sh_type == SHT_NOBITS {
            cursor = align_up(cursor, section.sh_addralign);
            file_offsets[i] = cursor;
            continue;
        }
        if let Some((container, offset)) = section.relative_to {
            file_offsets[i] = file_offsets[container] + offset;
            continue;
        }
        cursor = align_up(cursor, section.sh_addralign.max(1));
        file_offsets[i] = cursor;
        cursor += section.data.len() as u64;
    }

    let shoff = align_up(cursor, 8);
    let total_size = shoff + shentsize * sections.len() as u64;

    // ---- emit --------------------------------------------------------------
    let mut out: Vec<u8> = Vec::with_capacity(total_size as usize);
    out.resize(total_size as usize, 0);

    // ELF header
    out[0..4].copy_from_slice(b"\x7fELF");
    out[4] = 2; // ELFCLASS64
    out[5] = 1; // ELFDATA2LSB
    out[6] = 1; // EV_CURRENT
    out[7] = 0; // System V ABI

    let write_u16 = |buf: &mut [u8], at: usize, v: u16| {
        buf[at..at + 2].copy_from_slice(&v.to_le_bytes());
    };
    let write_u32 = |buf: &mut [u8], at: usize, v: u32| {
        buf[at..at + 4].copy_from_slice(&v.to_le_bytes());
    };
    let write_u64 = |buf: &mut [u8], at: usize, v: u64| {
        buf[at..at + 8].copy_from_slice(&v.to_le_bytes());
    };

    write_u16(&mut out, 16, 2); // ET_EXEC
    write_u16(&mut out, 18, cfg.e_machine);
    write_u32(&mut out, 20, 1); // EV_CURRENT
    write_u64(&mut out, 24, cfg.base_address + 0x10000); // e_entry
    write_u64(&mut out, 32, 0); // e_phoff
    write_u64(&mut out, 40, shoff);
    write_u32(&mut out, 48, 0); // e_flags
    write_u16(&mut out, 52, 64); // e_ehsize
    write_u16(&mut out, 54, 0); // e_phentsize
    write_u16(&mut out, 56, 0); // e_phnum
    write_u16(&mut out, 58, shentsize as u16);
    write_u16(&mut out, 60, sections.len() as u16);
    write_u16(&mut out, 62, shstrtab_index as u16);

    // Section contents
    for (i, section) in sections.iter().enumerate() {
        if section.data.is_empty() || section.sh_type == SHT_NOBITS {
            continue;
        }
        let at = file_offsets[i] as usize;
        out[at..at + section.data.len()].copy_from_slice(&section.data);
    }

    // Section header table
    for (i, section) in sections.iter().enumerate() {
        let at = shoff as usize + i * shentsize as usize;
        write_u32(&mut out, at, name_offsets[i]);
        write_u32(&mut out, at + 4, section.sh_type);
        write_u64(&mut out, at + 8, section.sh_flags);
        write_u64(&mut out, at + 16, section.sh_addr);
        write_u64(&mut out, at + 24, file_offsets[i]);
        write_u64(&mut out, at + 32, section.sh_size);
        write_u32(&mut out, at + 40, section.sh_link);
        write_u32(&mut out, at + 44, section.sh_info);
        write_u64(&mut out, at + 48, section.sh_addralign);
        write_u64(&mut out, at + 56, section.sh_entsize);
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_symbol(name: &str, address: u64, kind: char) -> Symbol {
        Symbol {
            name: name.to_string(),
            address,
            kind,
            is_global: kind.is_ascii_uppercase(),
        }
    }

    #[test]
    fn produces_parseable_header() {
        let symbols = vec![
            sample_symbol("_text", 0xffff_ffc0_0800_0000, 'T'),
            sample_symbol("init_task", 0xffff_ffc0_0a01_fbc0, 'D'),
        ];
        let cfg = ElfConfig {
            e_machine: 183,
            base_address: 0xffff_ffc0_0800_0000,
            bss_size: 0x1000,
        };
        let kernel = vec![0u8; 256];
        let elf = build(&cfg, &kernel, &symbols, None);

        assert_eq!(&elf[0..4], b"\x7fELF");
        assert_eq!(elf[4], 2, "ELFCLASS64");
        assert_eq!(elf[5], 1, "little endian");

        let shoff = u64::from_le_bytes(elf[40..48].try_into().unwrap()) as usize;
        let shnum = u16::from_le_bytes(elf[60..62].try_into().unwrap()) as usize;
        assert!(shnum >= 6);
        assert!(shoff + shnum * 64 <= elf.len());

        // .symtab entries must be a multiple of 24 bytes.
        let symtab_idx = 3;
        let at = shoff + symtab_idx * 64;
        let size = u64::from_le_bytes(elf[at + 32..at + 40].try_into().unwrap());
        assert_eq!(size % 24, 0);
        // null symbol + two real symbols
        assert_eq!(size / 24, 3);
    }

    #[test]
    fn locals_precede_globals() {
        let symbols = vec![
            sample_symbol("global_fn", 0x1000, 'T'),
            sample_symbol("local_fn", 0x2000, 't'),
        ];
        let cfg = ElfConfig {
            e_machine: 183,
            base_address: 0,
            bss_size: 0,
        };
        let elf = build(&cfg, &[0u8; 16], &symbols, None);
        let shoff = u64::from_le_bytes(elf[40..48].try_into().unwrap()) as usize;
        let at = shoff + 3 * 64;
        let info = u32::from_le_bytes(elf[at + 44..at + 48].try_into().unwrap());
        assert_eq!(info, 2, "one local plus the null symbol");
    }
}
