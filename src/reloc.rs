//! Recover an unrelocated vmlinux image.
//!
//! Some vendor kernels are shipped as a raw `vmlinux` (or an `objcopy -O binary`
//! of one that kept its `SHF_ALLOC` relocations) rather than a boot-ready
//! `Image`. In that shape `kallsyms_addresses` is still all zeroes and the real
//! addresses only appear once `R_AARCH64_RELATIVE` entries have been applied.
//!
//! For vmlinux the load bias is 0, so a relocation resolves to `*r_offset =
//! r_addend`; the addend is already the final kernel virtual address. Note the
//! addend reads as a negative i64 but is a normal high-half address when taken
//! as u64 -- adding a base on top of it would double-count.

/// `R_AARCH64_RELATIVE`. With a zero symbol index, `r_info` is exactly 1027.
const R_AARCH64_RELATIVE: u64 = 1027;

/// A run of relocation entries found in the image.
#[derive(Clone, Copy, Debug)]
pub struct RelaTable {
    pub offset: usize,
    pub count: usize,
}

fn read_u64(img: &[u8], at: usize) -> Option<u64> {
    img.get(at..at + 8)
        .map(|s| u64::from_le_bytes(s.try_into().unwrap()))
}

fn write_u64(img: &mut [u8], at: usize, value: u64) {
    img[at..at + 8].copy_from_slice(&value.to_le_bytes());
}

fn align_up(value: u64, align: u64) -> u64 {
    (value + align - 1) & !(align - 1)
}

/// Locate a contiguous `Elf64_Rela` array of `R_AARCH64_RELATIVE` entries.
///
/// Entries are 24 bytes: `r_offset: u64, r_info: u64, r_addend: u64`. Because
/// the symbol index is zero for relative relocations, `r_info == 1027` is an
/// exact test rather than a mask.
pub fn find_table(img: &[u8]) -> Option<RelaTable> {
    let entry = 24usize;
    let mut p = 0usize;

    // Require three consecutive hits so a stray 1027 word inside code or data
    // cannot anchor the table.
    while p + entry * 3 <= img.len() {
        if read_u64(img, p + 8) == Some(R_AARCH64_RELATIVE)
            && read_u64(img, p + entry + 8) == Some(R_AARCH64_RELATIVE)
            && read_u64(img, p + entry * 2 + 8) == Some(R_AARCH64_RELATIVE)
        {
            let mut start = p;
            while start >= entry
                && read_u64(img, start - entry + 8) == Some(R_AARCH64_RELATIVE)
            {
                start -= entry;
            }

            let mut end = p + entry * 3;
            while end + entry <= img.len()
                && read_u64(img, end + 8) == Some(R_AARCH64_RELATIVE)
            {
                end += entry;
            }

            let count = (end - start) / entry;
            if count >= 16 {
                return Some(RelaTable {
                    offset: start,
                    count,
                });
            }
            p = end;
            continue;
        }
        p += 8;
    }

    None
}

/// Base address candidates derived from the relocation offsets.
///
/// A relocatable vmlinux dumped to a flat binary has `file_offset == vaddr -
/// base`, and its last relocation target sits near the end of the file. So
/// `max(r_offset) - img.len()` brackets the base from below, and rounding up
/// to the image alignment lands on it. The smallest `r_offset` is useless as a
/// hint here: `.rela.dyn` only rewrites pointers in `.data`, well past `.text`.
pub fn candidate_bases(img: &[u8], table: RelaTable) -> Vec<u64> {
    let mut min_offset = u64::MAX;
    let mut max_offset = 0u64;

    for i in 0..table.count {
        if let Some(v) = read_u64(img, table.offset + i * 24) {
            if v != 0 {
                min_offset = min_offset.min(v);
                max_offset = max_offset.max(v);
            }
        }
    }

    if min_offset == u64::MAX || max_offset <= img.len() as u64 {
        return Vec::new();
    }

    let estimate = align_up(max_offset - img.len() as u64, 0x8_0000);

    let mut bases = Vec::new();
    for step in [0u64, 0x8_0000, 0x10_0000, 0x20_0000] {
        for base in [estimate + step, estimate.saturating_sub(step)] {
            if base != 0 && base <= min_offset && !bases.contains(&base) {
                bases.push(base);
            }
        }
    }
    bases
}

/// How many entries would land inside the file at this base, and how many of
/// those already contain their final value (i.e. the image is relocated).
pub fn probe(img: &[u8], table: RelaTable, base: u64) -> (usize, usize) {
    let mut writable = 0usize;
    let mut settled = 0usize;

    for i in 0..table.count {
        let at = table.offset + i * 24;
        let (Some(offset), Some(addend)) = (read_u64(img, at), read_u64(img, at + 16)) else {
            continue;
        };
        if offset < base {
            continue;
        }
        let file_offset = offset - base;
        if file_offset + 8 > img.len() as u64 {
            continue;
        }
        writable += 1;
        if read_u64(img, file_offset as usize) == Some(addend) {
            settled += 1;
        }
    }

    (writable, settled)
}

/// Apply every entry that lands inside the file. Returns how many were written.
pub fn apply(img: &mut [u8], table: RelaTable, base: u64) -> usize {
    let mut applied = 0usize;

    for i in 0..table.count {
        let at = table.offset + i * 24;
        let (Some(offset), Some(addend)) = (read_u64(img, at), read_u64(img, at + 16)) else {
            continue;
        };
        if offset < base {
            continue;
        }
        let file_offset = offset - base;
        if file_offset + 8 > img.len() as u64 {
            continue; // points into .bss or past the end
        }
        write_u64(img, file_offset as usize, addend);
        applied += 1;
    }

    applied
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_a_synthetic_table() {
        let base = 0xffff_ff80_0800_0000u64;
        let table_at = 4096usize;
        let entries = 20usize;
        let mut img = vec![0u8; 8192];

        for i in 0..entries {
            let at = table_at + i * 24;
            let target = base + 0x100 + i as u64 * 8;
            img[at..at + 8].copy_from_slice(&target.to_le_bytes());
            img[at + 8..at + 16].copy_from_slice(&R_AARCH64_RELATIVE.to_le_bytes());
            img[at + 16..at + 24].copy_from_slice(&(base + 0x2000 + i as u64).to_le_bytes());
        }

        let table = find_table(&img).expect("table should be found");
        assert_eq!(table.count, entries);
        assert_eq!(table.offset, table_at);

        let bases = candidate_bases(&img, table);
        assert!(bases.contains(&base), "candidates: {bases:x?}");

        let applied = apply(&mut img, table, base);
        assert_eq!(applied, entries);
        assert_eq!(read_u64(&img, 0x100), Some(base + 0x2000));
    }

    #[test]
    fn ignores_images_without_relocations() {
        let img = vec![0xAAu8; 4096];
        assert!(find_table(&img).is_none());
    }
}
