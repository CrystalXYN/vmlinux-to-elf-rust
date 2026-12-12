//! Android boot image parsing.
//!
//! Supports the AOSP v0/v1/v2 layouts (page aligned, explicit `page_size`
//! field) and v3/v4 (fixed 4096-byte header, no `page_size`).
//!
//! Vendor images routinely carry corrupted fields, so every size is treated as
//! untrusted and can be recovered from payload signatures instead.

pub const BOOT_MAGIC: &[u8; 8] = b"ANDROID!";
const V3_PAGE_SIZE: usize = 4096;

/// Compression / container signatures a kernel payload may start with.
const PAYLOAD_MAGICS: &[(&[u8], &str)] = &[
    (b"\x02\x21\x4c\x18", "lz4_legacy"),
    (b"\x04\x22\x4d\x18", "lz4"),
    (b"\x1f\x8b\x08", "gzip"),
    (b"\x28\xb5\x2f\xfd", "zstd"),
    (b"\xfd7zXZ\x00", "xz"),
    (b"\x89LZO\x00\r\n\x1a\n", "lzop"),
    (b"BZh", "bzip2"),
];

const ARM64_IMAGE_MAGIC: &[u8; 4] = b"ARM\x64";
const ARM64_IMAGE_MAGIC_OFFSET: usize = 0x38;

#[derive(Debug, Clone)]
pub struct BootImage {
    pub header_version: u32,
    pub page_size: usize,
    pub kernel_offset: usize,
    pub kernel_size: usize,
    pub payload_kind: String,
    pub cmdline: String,
    pub os_version: Option<u32>,
    pub ramdisk: Option<(usize, usize)>,
    pub warnings: Vec<String>,
}

fn le32(data: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([data[off], data[off + 1], data[off + 2], data[off + 3]])
}

pub fn is_boot_image(data: &[u8]) -> bool {
    data.len() >= 8 && &data[..8] == BOOT_MAGIC
}

/// Identify a known kernel payload signature at the start of `chunk`.
pub fn payload_kind(chunk: &[u8]) -> Option<&'static str> {
    for (magic, name) in PAYLOAD_MAGICS {
        if chunk.len() >= magic.len() && &chunk[..magic.len()] == *magic {
            return Some(name);
        }
    }
    if chunk.len() > ARM64_IMAGE_MAGIC_OFFSET + 4
        && &chunk[ARM64_IMAGE_MAGIC_OFFSET..ARM64_IMAGE_MAGIC_OFFSET + 4] == ARM64_IMAGE_MAGIC
    {
        return Some("arm64_image");
    }
    // 32-bit arm zImage stores 0x016f2818 at +0x24.
    if chunk.len() > 0x28 {
        let magic = u32::from_le_bytes([chunk[0x24], chunk[0x25], chunk[0x26], chunk[0x27]]);
        if magic == 0x016F_2818 {
            return Some("arm_zimage");
        }
    }
    None
}

fn align_up(value: usize, alignment: usize) -> usize {
    value.div_ceil(alignment) * alignment
}

/// Parse a boot image, resolving the kernel range defensively.
pub fn parse(data: &[u8]) -> Result<BootImage, String> {
    if !is_boot_image(data) {
        return Err("not an Android boot image".into());
    }
    if data.len() < 64 {
        return Err("truncated boot image header".into());
    }

    let header_version = le32(data, 40);
    if header_version == 3 || header_version == 4 {
        parse_v3_v4(data, header_version)
    } else {
        parse_legacy(data, header_version)
    }
}

fn parse_v3_v4(data: &[u8], header_version: u32) -> Result<BootImage, String> {
    let mut warnings = Vec::new();

    let kernel_size = le32(data, 8) as usize;
    let ramdisk_size = le32(data, 12) as usize;
    let os_version = le32(data, 16);
    let header_size = le32(data, 20) as usize;

    let cmdline = read_cstr(&data[44..44 + 1536.min(data.len().saturating_sub(44))]);

    let page_size = V3_PAGE_SIZE;

    if header_size == 0 || header_size > page_size {
        warnings.push(format!(
            "header_size field looks invalid ({header_size}), assuming a one-page header"
        ));
    }

    let (kernel_offset, kernel_size) =
        resolve_kernel_range(data, page_size, kernel_size, page_size, &mut warnings);

    let candidate = align_up(kernel_offset + kernel_size, page_size);
    let ramdisk = if ramdisk_size == 0 {
        None
    } else if ramdisk_size <= data.len().saturating_sub(candidate) {
        Some((candidate, ramdisk_size))
    } else {
        warnings.push(format!(
            "ramdisk_size field looks invalid ({ramdisk_size}), ramdisk offset not reported"
        ));
        None
    };

    let kind = payload_kind(&data[kernel_offset..]).unwrap_or("raw");

    Ok(BootImage {
        header_version,
        page_size,
        kernel_offset,
        kernel_size,
        payload_kind: kind.to_string(),
        cmdline,
        os_version: Some(os_version),
        ramdisk,
        warnings,
    })
}

fn parse_legacy(data: &[u8], header_version: u32) -> Result<BootImage, String> {
    let mut warnings = Vec::new();

    let kernel_size = le32(data, 8) as usize;
    let ramdisk_size = le32(data, 16) as usize;

    let mut page_size = le32(data, 36) as usize;
    if !matches!(page_size, 2048 | 4096 | 8192 | 16384 | 32768 | 65536) {
        warnings.push(format!(
            "page_size field looks invalid ({page_size}), assuming 2048"
        ));
        page_size = 2048;
    }

    let kernel_offset = page_size;
    let (kernel_offset, kernel_size) =
        resolve_kernel_range(data, kernel_offset, kernel_size, page_size, &mut warnings);

    let candidate = align_up(kernel_offset + kernel_size, page_size);
    let ramdisk = if ramdisk_size > 0 && ramdisk_size <= data.len().saturating_sub(candidate) {
        Some((candidate, ramdisk_size))
    } else {
        None
    };

    let cmdline = read_cstr(&data[64..64 + 512.min(data.len().saturating_sub(64))]);
    let kind = payload_kind(&data[kernel_offset..]).unwrap_or("raw");

    Ok(BootImage {
        header_version,
        page_size,
        kernel_offset,
        kernel_size,
        payload_kind: kind.to_string(),
        cmdline,
        os_version: None,
        ramdisk,
        warnings,
    })
}

fn read_cstr(bytes: &[u8]) -> String {
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).trim().to_string()
}

/// Validate the header-derived kernel range, falling back to signature scanning.
fn resolve_kernel_range(
    data: &[u8],
    kernel_offset: usize,
    kernel_size: usize,
    page_size: usize,
    warnings: &mut Vec<String>,
) -> (usize, usize) {
    let size_ok = kernel_size > 0 && kernel_size <= data.len().saturating_sub(kernel_offset);
    let offset_ok = data.len() > kernel_offset && payload_kind(&data[kernel_offset..]).is_some();

    if size_ok && offset_ok {
        return (kernel_offset, kernel_size);
    }

    if offset_ok && !size_ok {
        warnings.push(format!(
            "kernel_size field looks invalid ({kernel_size}), scanning for the payload end"
        ));
        if let Some(recovered) = guess_kernel_size(data, kernel_offset) {
            return (kernel_offset, recovered);
        }
    }

    if !offset_ok {
        warnings.push(format!(
            "no kernel payload signature at expected offset 0x{kernel_offset:x}, scanning"
        ));
        if let Some((off, size)) = scan_for_payload(data, page_size) {
            return (off, size);
        }
    }

    warnings.push("falling back to the header kernel range".into());
    let size = kernel_size.min(data.len().saturating_sub(kernel_offset));
    (kernel_offset, size)
}

fn scan_for_payload(data: &[u8], page_size: usize) -> Option<(usize, usize)> {
    let limit = data.len().min(64 * 1024 * 1024);
    let mut offset = 0usize;
    let step = if page_size >= 2048 { page_size } else { 2048 };
    while offset < limit {
        if payload_kind(&data[offset..]).is_some() {
            if let Some(size) = guess_kernel_size(data, offset) {
                return Some((offset, size));
            }
        }
        offset += step;
    }
    None
}

/// Walk page boundaries until the region turns into padding or an AVB trailer.
fn guess_kernel_size(data: &[u8], kernel_offset: usize) -> Option<usize> {
    let page = V3_PAGE_SIZE;
    let mut offset = align_up(kernel_offset + 1, page);
    let mut last_nonempty = offset;
    let limit = data.len().min(kernel_offset + 256 * 1024 * 1024);

    while offset < limit {
        if offset + page > data.len() {
            break;
        }
        let chunk = &data[offset..offset + page];
        if chunk.starts_with(b"AVB0") || chunk.starts_with(b"AVBf") {
            break;
        }
        if chunk.iter().all(|&b| b == 0) || chunk.iter().all(|&b| b == 0xFF) {
            break;
        }
        offset += page;
        last_nonempty = offset;
    }

    let size = last_nonempty.checked_sub(kernel_offset)?;
    if size == 0 || size > data.len() - kernel_offset {
        return None;
    }
    Some(size)
}

/// Best-effort entry point: `None` when the input is not a usable boot image.
pub fn try_parse(data: &[u8]) -> Option<(BootImage, Vec<u8>)> {
    if !is_boot_image(data) {
        return None;
    }
    match parse(data) {
        Ok(image) => {
            if image.kernel_size == 0 || image.kernel_offset >= data.len() {
                return None;
            }
            let end = (image.kernel_offset + image.kernel_size).min(data.len());
            let kernel = data[image.kernel_offset..end].to_vec();
            Some((image, kernel))
        }
        Err(_) => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_v4(kernel: &[u8], kernel_size: u32, ramdisk_size: u32) -> Vec<u8> {
        let mut img = vec![0u8; 4096];
        img[..8].copy_from_slice(BOOT_MAGIC);
        img[8..12].copy_from_slice(&kernel_size.to_le_bytes());
        img[12..16].copy_from_slice(&ramdisk_size.to_le_bytes());
        img[16..20].copy_from_slice(&1000u32.to_le_bytes());
        img[20..24].copy_from_slice(&1584u32.to_le_bytes());
        img[40..44].copy_from_slice(&4u32.to_le_bytes());
        img.extend_from_slice(kernel);
        img
    }

    #[test]
    fn parses_valid_v4() {
        let kernel = b"\x02\x21\x4c\x18fake lz4 payload";
        let img = make_v4(kernel, kernel.len() as u32, 0);
        let parsed = parse(&img).unwrap();
        assert_eq!(parsed.header_version, 4);
        assert_eq!(parsed.kernel_offset, 4096);
        assert_eq!(parsed.kernel_size, kernel.len());
        assert_eq!(parsed.payload_kind, "lz4_legacy");
    }

    #[test]
    fn recovers_from_bad_kernel_size() {
        let kernel = b"\x02\x21\x4c\x18fake lz4 payload";
        let img = make_v4(kernel, 0xDEAD_BEEFu32, 0);
        let parsed = parse(&img).unwrap();
        assert_eq!(parsed.kernel_offset, 4096);
        assert!(!parsed.warnings.is_empty());
    }

    #[test]
    fn rejects_non_boot_image() {
        assert!(parse(b"\x7fELF\x02\x01\x01\x00").is_err());
        assert!(try_parse(b"\x7fELF\x02\x01\x01\x00").is_none());
    }
}
