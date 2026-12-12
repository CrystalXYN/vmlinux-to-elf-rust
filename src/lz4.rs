//! LZ4 legacy frame decoder and raw LZ4 block decoder.
//!
//! Android kernels are usually shipped as an LZ4 *legacy* frame
//! (`CONFIG_KERNEL_LZ4`), which has no content size field and no end mark:
//! a 4-byte magic followed by a stream of `[u32 size][payload]` blocks.
//! Modern `lz4` crate APIs do not expose this format, so it is decoded here.
//!
//! Implemented from the LZ4 block format specification. No external
//! dependencies so that the tool builds offline on Termux.

pub const LEGACY_MAGIC: u32 = 0x184C_2102;
pub const MODERN_MAGIC: u32 = 0x184D_2204;

pub fn is_legacy(data: &[u8]) -> bool {
    data.len() >= 4 && u32::from_le_bytes([data[0], data[1], data[2], data[3]]) == LEGACY_MAGIC
}

pub fn is_modern(data: &[u8]) -> bool {
    data.len() >= 4 && u32::from_le_bytes([data[0], data[1], data[2], data[3]]) == MODERN_MAGIC
}

/// Decode an LZ4 legacy frame. Returns the concatenated contents of every block.
pub fn decompress_legacy(data: &[u8]) -> Result<Vec<u8>, String> {
    if !is_legacy(data) {
        return Err("not an LZ4 legacy frame".into());
    }

    let mut out: Vec<u8> = Vec::with_capacity(data.len() * 3);
    let mut pos = 4usize;
    let mut blocks = 0usize;

    while pos + 4 <= data.len() {
        let raw = u32::from_le_bytes([data[pos], data[pos + 1], data[pos + 2], data[pos + 3]]);
        pos += 4;

        if raw == 0 {
            break;
        }

        let uncompressed = raw & 0x8000_0000 != 0;
        let len = (raw & 0x7FFF_FFFF) as usize;

        // A trailing partial block means the image was truncated or padded
        // with junk after the frame; stop rather than failing outright.
        if len == 0 || pos + len > data.len() {
            break;
        }

        let payload = &data[pos..pos + len];

        if uncompressed {
            out.extend_from_slice(payload);
        } else {
            decompress_block(payload, &mut out)
                .map_err(|e| format!("LZ4 block #{} at 0x{:x}: {}", blocks, pos, e))?;
        }

        pos += len;
        blocks += 1;
    }

    if blocks == 0 {
        return Err("LZ4 legacy frame contained no blocks".into());
    }

    Ok(out)
}

/// Decode one raw LZ4 block, appending to `out`.
///
/// Block layout: sequences of `[token][literals][2-byte offset][match]`, where
/// the token's high nibble holds the literal length and the low nibble the
/// match length minus the 4 minimum bytes. A nibble of 15 means "read extra
/// length bytes, 255 each, until a byte < 255".
fn decompress_block(src: &[u8], out: &mut Vec<u8>) -> Result<(), String> {
    let mut i = 0usize;

    while i < src.len() {
        let token = src[i];
        i += 1;

        let mut lit_len = (token >> 4) as usize;
        if lit_len == 15 {
            loop {
                let b = *src.get(i).ok_or("truncated literal length")?;
                i += 1;
                lit_len += b as usize;
                if b != 255 {
                    break;
                }
            }
        }

        if i + lit_len > src.len() {
            return Err(format!(
                "literal run of {} exceeds remaining {} bytes",
                lit_len,
                src.len() - i
            ));
        }

        out.extend_from_slice(&src[i..i + lit_len]);
        i += lit_len;

        // A block that ends right after its literals is well formed (the
        // final sequence of a block carries no match).
        if i >= src.len() {
            break;
        }

        if i + 2 > src.len() {
            return Err("truncated match offset".into());
        }

        let offset = u16::from_le_bytes([src[i], src[i + 1]]) as usize;
        i += 2;

        if offset == 0 || offset > out.len() {
            return Err(format!(
                "match offset {} out of range (output {} bytes)",
                offset,
                out.len()
            ));
        }

        let mut match_len = (token & 0x0F) as usize;
        if match_len == 15 {
            loop {
                let b = *src.get(i).ok_or("truncated match length")?;
                i += 1;
                match_len += b as usize;
                if b != 255 {
                    break;
                }
            }
        }
        match_len += 4;

        // Offsets can point into the region being produced, so this must be a
        // byte-by-byte copy rather than a slice copy.
        let start = out.len() - offset;
        for k in 0..match_len {
            let b = out[start + k];
            out.push(b);
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_foreign_data() {
        assert!(decompress_legacy(b"\x1f\x8b\x08\x00").is_err());
    }

    #[test]
    fn decodes_uncompressed_block() {
        let mut frame = Vec::new();
        frame.extend_from_slice(&LEGACY_MAGIC.to_le_bytes());
        frame.extend_from_slice(&(0x8000_0000u32 | 5).to_le_bytes());
        frame.extend_from_slice(b"hello");
        assert_eq!(decompress_legacy(&frame).unwrap(), b"hello");
    }

    #[test]
    fn decodes_literal_only_block() {
        // token 0x50 -> 5 literals, no match follows
        let mut frame = Vec::new();
        frame.extend_from_slice(&LEGACY_MAGIC.to_le_bytes());
        let block = [0x50u8, b'a', b'b', b'c', b'd', b'e'];
        frame.extend_from_slice(&(block.len() as u32).to_le_bytes());
        frame.extend_from_slice(&block);
        assert_eq!(decompress_legacy(&frame).unwrap(), b"abcde");
    }

    #[test]
    fn decodes_overlapping_match() {
        // "ab" + match(len 6, offset 2) -> "abababab"
        let mut frame = Vec::new();
        frame.extend_from_slice(&LEGACY_MAGIC.to_le_bytes());
        let block = [0x22u8, b'a', b'b', 0x02, 0x00];
        frame.extend_from_slice(&(block.len() as u32).to_le_bytes());
        frame.extend_from_slice(&block);
        assert_eq!(decompress_legacy(&frame).unwrap(), b"abababab");
    }
}
