//! Accept a linked `vmlinux` ELF as input.
//!
//! A `vmlinux` is an `ET_EXEC` with `PT_LOAD` segments whose file offsets and
//! virtual addresses are not the same. On x86_64 `.text` typically sits at file
//! offset 0x200000 while its vaddr is 0xffffffff81000000; on arm64 the first
//! segment usually starts at 0x10000. Flattening the file as if offset 0 were
//! the base therefore shifts every byte by that gap: the recovered symbols are
//! still correct (kallsyms stores absolute values) but disassembling at those
//! addresses reads the wrong bytes -- often pure zero padding.
//!
//! Rebuilding means laying the segments out again by `p_vaddr - base`, which is
//! exactly what `objcopy -O binary` would have produced.

const ET_EXEC: u16 = 2;
const ET_DYN: u16 = 3;
const PT_LOAD: u32 = 1;
const EHDR_SIZE: usize = 64;
const PHDR_SIZE: usize = 56;
/// Refuse absurd images rather than trying to allocate them.
const MAX_SPAN: u64 = 1 << 32;
/// arm64 / x86_64 kernels live above this; anything below is a host-side
/// segment (file headers, notes) that must not set the base.
const KERNEL_VA_FLOOR: u64 = 0xffff_0000_0000_0000;

fn u16_at(d: &[u8], at: usize) -> Option<u16> {
    d.get(at..at + 2).map(|s| u16::from_le_bytes([s[0], s[1]]))
}

fn u32_at(d: &[u8], at: usize) -> Option<u32> {
    d.get(at..at + 4)
        .map(|s| u32::from_le_bytes(s.try_into().unwrap()))
}

fn u64_at(d: &[u8], at: usize) -> Option<u64> {
    d.get(at..at + 8)
        .map(|s| u64::from_le_bytes(s.try_into().unwrap()))
}

/// True for a 64-bit little-endian executable/shared-object ELF.
pub fn is_elf64_exec(img: &[u8]) -> bool {
    if img.len() < EHDR_SIZE || &img[..4] != b"\x7fELF" {
        return false;
    }
    if img[4] != 2 || img[5] != 1 {
        return false; // 64-bit, little-endian only
    }
    matches!(u16_at(img, 16), Some(ET_EXEC) | Some(ET_DYN))
}

/// True when the file carries a real `.symtab`, i.e. it is not stripped and
/// the caller probably does not need this tool at all.
pub fn has_symtab(img: &[u8]) -> bool {
    let (Some(shoff), Some(shentsize), Some(shnum), Some(shstrndx)) = (
        u64_at(img, 0x28),
        u16_at(img, 0x3A),
        u16_at(img, 0x3C),
        u16_at(img, 0x3E),
    ) else {
        return false;
    };
    let _ = shstrndx;
    let stride = shentsize as usize;
    if stride < 64 || shnum == 0 {
        return false;
    }

    let mut names: Vec<&[u8]> = Vec::new();
    let base = shoff as usize;
    for i in 0..shnum as usize {
        let at = match base.checked_add(i * stride) {
            Some(v) => v,
            None => return false,
        };
        let (Some(name_off), Some(kind)) = (u32_at(img, at), u32_at(img, at + 4)) else {
            return false;
        };
        // SHT_STRTAB is 3.
        if kind == 3 && name_off != 0 {
            let (Some(off), Some(len)) = (u64_at(img, at + 24), u64_at(img, at + 32)) else {
                continue;
            };
            let (off, len) = (off as usize, len as usize);
            if let Some(name) = img.get(off..off.saturating_add(len)) {
                names.push(name);
            }
        }
    }

    names.iter().any(|tab| {
        tab.windows(8).any(|w| w == b".symtab\0")
    })
}

pub struct Layout {
    /// Virtual address that corresponds to byte 0 of `image`.
    pub base: u64,
    /// Segments laid out at `p_vaddr - base`, holes zero-filled.
    pub image: Vec<u8>,
    pub segments: usize,
}

struct Segment {
    offset: usize,
    vaddr: u64,
    filesz: usize,
}

/// Re-lay the `PT_LOAD` segments by virtual address.
pub fn rebuild(img: &[u8]) -> Result<Layout, String> {
    if !is_elf64_exec(img) {
        return Err("not a 64-bit executable ELF".into());
    }

    let e_type = u16_at(img, 16).unwrap_or(0);
    let phoff = u64_at(img, 0x20).ok_or("truncated ELF header")? as usize;
    let phentsize = u16_at(img, 0x36).ok_or("truncated ELF header")? as usize;
    let phnum = u16_at(img, 0x38).ok_or("truncated ELF header")? as usize;

    if phnum == 0 {
        return Err("ELF has no program headers".into());
    }
    if phentsize < PHDR_SIZE {
        return Err(format!("program header entry size {phentsize} is too small"));
    }

    let mut segments: Vec<Segment> = Vec::new();
    let mut has_kernel_segment = false;

    for i in 0..phnum {
        let at = phoff
            .checked_add(i * phentsize)
            .ok_or("program header table offset overflow")?;
        if u32_at(img, at) != Some(PT_LOAD) {
            continue;
        }

        let offset = u64_at(img, at + 8).ok_or("truncated program header")? as usize;
        let vaddr = u64_at(img, at + 16).ok_or("truncated program header")?;
        let filesz = u64_at(img, at + 32).ok_or("truncated program header")? as usize;

        if filesz == 0 {
            continue;
        }
        if offset.checked_add(filesz).map_or(true, |end| end > img.len()) {
            return Err(format!(
                "segment {i} spans 0x{offset:x}+0x{filesz:x}, past the end of the file"
            ));
        }

        has_kernel_segment |= vaddr >= KERNEL_VA_FLOOR;
        segments.push(Segment {
            offset,
            vaddr,
            filesz,
        });
    }

    if segments.is_empty() {
        return Err("no loaded segments in the ELF".into());
    }

    // Host-side segments (offset 0, low vaddr) exist in some builds; when real
    // kernel segments are present they alone define the image.
    if has_kernel_segment {
        segments.retain(|s| s.vaddr >= KERNEL_VA_FLOOR);
    }

    let base = segments.iter().map(|s| s.vaddr).min().unwrap();
    let end = segments
        .iter()
        .map(|s| s.vaddr.saturating_add(s.filesz as u64))
        .max()
        .unwrap();

    let span = end.saturating_sub(base);
    if span == 0 {
        return Err("segments cover no address space".into());
    }
    if span > MAX_SPAN {
        return Err(format!(
            "segments span 0x{span:x} bytes, which is not a kernel image"
        ));
    }

    let mut image = vec![0u8; span as usize];
    for s in &segments {
        let dst = (s.vaddr - base) as usize;
        let src = s.offset;
        image[dst..dst + s.filesz].copy_from_slice(&img[src..src + s.filesz]);
    }

    let _ = e_type;
    Ok(Layout {
        base,
        image,
        segments: segments.len(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Build a minimal ET_EXEC with one PT_LOAD at a non-zero file offset.
    fn synthetic(gap: usize, base: u64, payload: &[u8]) -> Vec<u8> {
        let total = (gap + payload.len()).max(EHDR_SIZE + PHDR_SIZE);
        let mut img = vec![0u8; total];
        img[..4].copy_from_slice(b"\x7fELF");
        img[4] = 2; // 64-bit
        img[5] = 1; // little-endian
        img[16..18].copy_from_slice(&ET_EXEC.to_le_bytes());
        img[0x20..0x28].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
        img[0x36..0x38].copy_from_slice(&(PHDR_SIZE as u16).to_le_bytes());
        img[0x38..0x3A].copy_from_slice(&1u16.to_le_bytes()); // e_phnum

        let p = 64;
        img[p..p + 4].copy_from_slice(&PT_LOAD.to_le_bytes());
        img[p + 8..p + 16].copy_from_slice(&(gap as u64).to_le_bytes());
        img[p + 16..p + 24].copy_from_slice(&base.to_le_bytes());
        img[p + 32..p + 40].copy_from_slice(&(payload.len() as u64).to_le_bytes());
        img[p + 40..p + 48].copy_from_slice(&(payload.len() as u64).to_le_bytes());

        img[gap..gap + payload.len()].copy_from_slice(payload);
        img
    }

    #[test]
    fn drops_the_file_offset_gap() {
        let payload = b"\xde\xad\xbe\xef code lives here";
        let img = synthetic(0x200000, 0xffff_ffff_8100_0000, payload);

        let layout = rebuild(&img).expect("rebuild should succeed");
        assert_eq!(layout.base, 0xffff_ffff_8100_0000);
        assert_eq!(layout.segments, 1);
        // The point of the fix: byte 0 of the image is the payload, not the
        // 2 MiB of file padding that preceded it.
        assert_eq!(layout.image.len(), payload.len());
        assert_eq!(&layout.image[..], payload);
    }

    #[test]
    fn keeps_holes_between_segments() {
        let mut img = vec![0u8; 0x4000];
        img[..4].copy_from_slice(b"\x7fELF");
        img[4] = 2;
        img[5] = 1;
        img[16..18].copy_from_slice(&ET_EXEC.to_le_bytes());
        img[0x20..0x28].copy_from_slice(&64u64.to_le_bytes());
        img[0x36..0x38].copy_from_slice(&(PHDR_SIZE as u16).to_le_bytes());
        img[0x38..0x3A].copy_from_slice(&2u16.to_le_bytes());

        let base = 0xffff_c000_0000_0000u64;
        // segment A at base, segment B at base + 0x1000
        for (i, (off, va)) in [(0x100usize, base), (0x2000, base + 0x1000)]
            .iter()
            .enumerate()
        {
            let p = 64 + i * PHDR_SIZE;
            img[p..p + 4].copy_from_slice(&PT_LOAD.to_le_bytes());
            img[p + 8..p + 16].copy_from_slice(&(*off as u64).to_le_bytes());
            img[p + 16..p + 24].copy_from_slice(&va.to_le_bytes());
            img[p + 32..p + 40].copy_from_slice(&16u64.to_le_bytes());
            img[p + 40..p + 48].copy_from_slice(&16u64.to_le_bytes());
        }
        img[0x100..0x110].fill(0xAA);
        img[0x2000..0x2010].fill(0xBB);

        let layout = rebuild(&img).unwrap();
        assert_eq!(layout.segments, 2);
        assert_eq!(layout.image.len(), 0x1010);
        assert_eq!(layout.image[0], 0xAA);
        assert_eq!(layout.image[0x1000], 0xBB);
        assert_eq!(layout.image[0x800], 0); // hole stays zero
    }

    #[test]
    fn rejects_non_kernel_elf_types() {
        let img = synthetic(0x100, 0xffff_c000_0000_0000, b"x");
        assert!(is_elf64_exec(&img));
        // A relocatable object is not something we can lay out.
        let mut rel = img.clone();
        rel[16..18].copy_from_slice(&1u16.to_le_bytes());
        assert!(!is_elf64_exec(&rel));
    }
}
