//! `.BTF` recovery.
//!
//! When `CONFIG_DEBUG_INFO_BTF=y` the linker script places the BTF blob between
//! `__start_BTF` and `__stop_BTF`, which means the kallsyms table we just
//! recovered tells us exactly where it lives. Failing that, we validate the
//! header by hand and scan for the magic.

use crate::kallsyms::Symbol;

pub const BTF_MAGIC: u16 = 0xEB9F;
const BTF_HEADER_LEN: u32 = 24;

#[derive(Debug, Clone, Copy)]
pub struct BtfHeader {
    pub version: u8,
    pub flags: u8,
    pub hdr_len: u32,
    pub type_off: u32,
    pub type_len: u32,
    pub str_off: u32,
    pub str_len: u32,
}

impl BtfHeader {
    pub fn parse(img: &[u8], at: usize) -> Option<BtfHeader> {
        let raw = img.get(at..at + BTF_HEADER_LEN as usize)?;
        let magic = u16::from_le_bytes([raw[0], raw[1]]);
        if magic != BTF_MAGIC {
            return None;
        }

        let header = BtfHeader {
            version: raw[2],
            flags: raw[3],
            hdr_len: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            type_off: u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]),
            type_len: u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]),
            str_off: u32::from_le_bytes([raw[16], raw[17], raw[18], raw[19]]),
            str_len: u32::from_le_bytes([raw[20], raw[21], raw[22], raw[23]]),
        };

        // Sanity: version 1, header we understand, non-empty sections that fit.
        if header.version != 1 || header.hdr_len < BTF_HEADER_LEN {
            return None;
        }
        if header.type_len == 0 || header.str_len == 0 {
            return None;
        }
        if header.type_off < header.hdr_len && header.type_off != 0 {
            return None;
        }

        let total = header.total_len()?;
        if at + total as usize > img.len() {
            return None;
        }

        Some(header)
    }

    pub fn total_len(&self) -> Option<u32> {
        self.hdr_len
            .checked_add(self.type_len)?
            .checked_add(self.str_len)
    }
}

/// A located BTF blob.
pub struct BtfLocation {
    /// Offset of the blob within the kernel image.
    pub offset: usize,
    pub len: usize,
    pub header: BtfHeader,
    /// How it was found, for logging.
    pub via: &'static str,
}

fn from_symbol(img: &[u8], symbols: &[Symbol], base_address: u64, name: &str) -> Option<usize> {
    symbols.iter().find(|s| s.name == name).map(|s| {
        let _ = img;
        (s.address.wrapping_sub(base_address)) as usize
    })
}

/// Locate the BTF blob, preferring the linker-provided bounds.
pub fn locate(img: &[u8], symbols: &[Symbol], base_address: u64) -> Option<BtfLocation> {
    let start = from_symbol(img, symbols, base_address, "__start_BTF");
    let stop = from_symbol(img, symbols, base_address, "__stop_BTF");

    if let (Some(start), Some(stop)) = (start, stop) {
        if stop > start && start < img.len() {
            if let Some(header) = BtfHeader::parse(img, start) {
                let declared = header.total_len().unwrap_or(0) as usize;
                let bounded = (stop - start).min(img.len() - start);
                // Trust the smaller of the two: a mismatch means padding.
                let len = if declared > 0 && declared <= bounded {
                    declared
                } else {
                    bounded
                };
                return Some(BtfLocation {
                    offset: start,
                    len,
                    header,
                    via: "__start_BTF/__stop_BTF",
                });
            }
        }
    }

    // Fall back to scanning. A real BTF header is rare enough as a byte
    // pattern that structural checks are sufficient to disambiguate.
    let mut position = 0usize;
    while let Some(found) = img[position..]
        .windows(2)
        .position(|w| w == [0x9F, 0xEB])
        .map(|p| p + position)
    {
        position = found + 1;
        if let Some(header) = BtfHeader::parse(img, found) {
            let len = header.total_len().unwrap_or(0) as usize;
            if len >= BTF_HEADER_LEN as usize && len < img.len() {
                return Some(BtfLocation {
                    offset: found,
                    len,
                    header,
                    via: "magic scan",
                });
            }
        }
    }

    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn header_bytes(ver: u8, type_len: u32, str_len: u32) -> Vec<u8> {
        let mut v = Vec::new();
        v.extend_from_slice(&BTF_MAGIC.to_le_bytes());
        v.push(ver);
        v.push(0);
        v.extend_from_slice(&24u32.to_le_bytes());
        v.extend_from_slice(&0u32.to_le_bytes());
        v.extend_from_slice(&type_len.to_le_bytes());
        v.extend_from_slice(&6u32.to_le_bytes());
        v.extend_from_slice(&str_len.to_le_bytes());
        v
    }

    #[test]
    fn parses_valid_header() {
        let mut img = header_bytes(1, 12, 6);
        img.extend(vec![0u8; 18]);
        let h = BtfHeader::parse(&img, 0).expect("valid header");
        assert_eq!(h.version, 1);
        assert_eq!(h.total_len(), Some(24 + 12 + 6));
    }

    #[test]
    fn rejects_wrong_version() {
        let mut img = header_bytes(2, 12, 6);
        img.extend(vec![0u8; 18]);
        assert!(BtfHeader::parse(&img, 0).is_none());
    }

    #[test]
    fn rejects_truncated_blob() {
        let img = header_bytes(1, 4096, 6);
        assert!(BtfHeader::parse(&img, 0).is_none());
    }
}
