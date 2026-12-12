//! Minimal DEFLATE (RFC 1951) and gzip (RFC 1952) decoder.
//!
//! Hand-written so the crate keeps its zero-dependency promise: no flate2,
//! no libz, no shelling out to `gunzip`. Kernel payloads on MediaTek parts
//! are usually gzip, so this is on the critical path for those boot.img.

/// LSB-first bit reader, as DEFLATE requires.
struct BitReader<'a> {
    data: &'a [u8],
    pos: usize,
    buf: u64,
    cnt: u32,
}

impl<'a> BitReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self {
            data,
            pos: 0,
            buf: 0,
            cnt: 0,
        }
    }

    /// Make sure at least `n` bits are buffered.
    fn need(&mut self, n: u32) -> Result<(), String> {
        while self.cnt < n {
            if self.pos >= self.data.len() {
                return Err("unexpected end of deflate stream".into());
            }
            self.buf |= (self.data[self.pos] as u64) << self.cnt;
            self.pos += 1;
            self.cnt += 8;
        }
        Ok(())
    }

    fn bits(&mut self, n: u32) -> Result<u32, String> {
        if n == 0 {
            return Ok(0);
        }
        self.need(n)?;
        let v = (self.buf & ((1u64 << n) - 1)) as u32;
        self.buf >>= n;
        self.cnt -= n;
        Ok(v)
    }

    /// Drop the remaining bits of the current byte (stored blocks align).
    fn align_byte(&mut self) {
        let drop = self.cnt % 8;
        self.buf >>= drop;
        self.cnt -= drop;
    }

    /// Byte position of the next unconsumed input byte.
    fn byte_pos(&self) -> usize {
        self.pos - (self.cnt / 8) as usize
    }
}

/// Canonical Huffman table, decoded one bit at a time.
struct Huffman {
    counts: [u16; 16],
    symbols: Vec<u16>,
}

impl Huffman {
    fn build(lengths: &[u8]) -> Result<Self, String> {
        let mut counts = [0u16; 16];
        for &l in lengths {
            if l as usize > 15 {
                return Err("huffman code length out of range".into());
            }
            counts[l as usize] += 1;
        }
        // Lengths of zero are absent codes; they must not occupy the table.
        counts[0] = 0;

        let mut offsets = [0u16; 16];
        for len in 1..15 {
            offsets[len + 1] = offsets[len] + counts[len];
        }

        let total: usize = counts.iter().map(|&c| c as usize).sum();
        let mut symbols = vec![0u16; total];

        for (sym, &l) in lengths.iter().enumerate() {
            if l != 0 {
                let slot = offsets[l as usize] as usize;
                if slot >= symbols.len() {
                    return Err("huffman table overflow".into());
                }
                symbols[slot] = sym as u16;
                offsets[l as usize] += 1;
            }
        }

        Ok(Self { counts, symbols })
    }

    fn decode(&self, br: &mut BitReader) -> Result<u16, String> {
        let mut code: i32 = 0;
        let mut first: i32 = 0;
        let mut index: i32 = 0;

        for len in 1..=15 {
            code |= br.bits(1)? as i32;
            let count = self.counts[len] as i32;
            if code - first < count {
                let at = (index + (code - first)) as usize;
                return symbols_get(&self.symbols, at, "huffman symbol index out of range");
            }
            index += count;
            first = (first + count) << 1;
            code <<= 1;
        }

        Err("invalid huffman code".into())
    }
}

fn symbols_get(symbols: &[u16], at: usize, err: &str) -> Result<u16, String> {
    symbols.get(at).copied().ok_or_else(|| err.to_string())
}

const LEN_BASE: [u16; 29] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115,
    131, 163, 195, 227, 258,
];
const LEN_EXTRA: [u8; 29] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
];
const DIST_BASE: [u16; 30] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
    2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
];
const DIST_EXTRA: [u8; 30] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12,
    13, 13,
];
/// Order in which the code-length alphabet is stored in a dynamic block.
const CLEN_ORDER: [usize; 19] = [
    16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
];

fn fixed_tables() -> Result<(Huffman, Huffman), String> {
    let mut lit = [0u8; 288];
    for (i, slot) in lit.iter_mut().enumerate() {
        *slot = match i {
            0..=143 => 8,
            144..=255 => 9,
            256..=279 => 7,
            _ => 8,
        };
    }
    let dist = [5u8; 30];
    Ok((Huffman::build(&lit)?, Huffman::build(&dist)?))
}

/// Inflate one raw DEFLATE stream, appending to `out`.
///
/// Returns the number of input bytes consumed.
fn inflate_into(br: &mut BitReader, out: &mut Vec<u8>) -> Result<(), String> {
    let mut budget: u64 = 0;
    let limit = 1u64 << 32; // 4 GiB guard against a decompression bomb

    loop {
        let final_block = br.bits(1)? == 1;
        let btype = br.bits(2)?;

        match btype {
            0 => {
                br.align_byte();
                let len = br.bits(16)? as usize;
                let nlen = br.bits(16)? as usize;
                if len != (!nlen & 0xFFFF) {
                    return Err("stored block length check failed".into());
                }
                for _ in 0..len {
                    out.push(br.bits(8)? as u8);
                    budget += 1;
                    if budget > limit {
                        return Err("decompressed output too large".into());
                    }
                }
            }
            1 | 2 => {
                let (lit, dist) = if btype == 1 {
                    fixed_tables()?
                } else {
                    dynamic_tables(br)?
                };

                loop {
                    let sym = lit.decode(br)?;
                    match sym {
                        0..=255 => {
                            out.push(sym as u8);
                            budget += 1;
                        }
                        256 => break,
                        257..=285 => {
                            let idx = (sym - 257) as usize;
                            let len = LEN_BASE[idx] as usize + br.bits(LEN_EXTRA[idx] as u32)? as usize;

                            let dsym = dist.decode(br)? as usize;
                            if dsym >= DIST_BASE.len() {
                                return Err("invalid distance code".into());
                            }
                            let d = DIST_BASE[dsym] as usize
                                + br.bits(DIST_EXTRA[dsym] as u32)? as usize;

                            if d > out.len() {
                                return Err("distance runs before start of output".into());
                            }
                            let start = out.len() - d;
                            // Overlapping copies are legal and must be byte-wise.
                            for k in 0..len {
                                let b = out[start + k];
                                out.push(b);
                            }
                            budget += len as u64;
                        }
                        _ => return Err(format!("invalid literal/length symbol {sym}")),
                    }

                    if budget > limit {
                        return Err("decompressed output too large".into());
                    }
                }
            }
            _ => return Err("invalid deflate block type 3".into()),
        }

        if final_block {
            return Ok(());
        }
    }
}

fn dynamic_tables(br: &mut BitReader) -> Result<(Huffman, Huffman), String> {
    let hlit = br.bits(5)? as usize + 257;
    let hdist = br.bits(5)? as usize + 1;
    let hclen = br.bits(4)? as usize + 4;

    if hlit > 286 || hdist > 30 {
        return Err("dynamic block declares too many codes".into());
    }

    let mut clen_lengths = [0u8; 19];
    for &slot in CLEN_ORDER.iter().take(hclen) {
        clen_lengths[slot] = br.bits(3)? as u8;
    }
    let clen = Huffman::build(&clen_lengths)?;

    let mut lengths = vec![0u8; hlit + hdist];
    let mut i = 0usize;
    while i < lengths.len() {
        let sym = clen.decode(br)?;
        match sym {
            0..=15 => {
                lengths[i] = sym as u8;
                i += 1;
            }
            16 => {
                if i == 0 {
                    return Err("repeat code with no previous length".into());
                }
                let prev = lengths[i - 1];
                let reps = 3 + br.bits(2)? as usize;
                for _ in 0..reps {
                    if i >= lengths.len() {
                        return Err("repeat runs past code-length array".into());
                    }
                    lengths[i] = prev;
                    i += 1;
                }
            }
            17 | 18 => {
                let reps = if sym == 17 {
                    3 + br.bits(3)? as usize
                } else {
                    11 + br.bits(7)? as usize
                };
                for _ in 0..reps {
                    if i >= lengths.len() {
                        return Err("flag zero-run past code-length array".into());
                    }
                    lengths[i] = 0;
                    i += 1;
                }
            }
            _ => return Err("invalid code-length symbol".into()),
        }
    }

    let lit = Huffman::build(&lengths[..hlit])?;
    let dist = Huffman::build(&lengths[hlit..])?;
    Ok((lit, dist))
}

fn crc32(data: &[u8]) -> u32 {
    let mut table = [0u32; 256];
    for (i, slot) in table.iter_mut().enumerate() {
        let mut c = i as u32;
        for _ in 0..8 {
            c = if c & 1 != 0 {
                0xEDB8_8320 ^ (c >> 1)
            } else {
                c >> 1
            };
        }
        *slot = c;
    }

    let mut crc = 0xFFFF_FFFFu32;
    for &b in data {
        crc = table[((crc ^ b as u32) & 0xFF) as usize] ^ (crc >> 8);
    }
    crc ^ 0xFFFF_FFFF
}

fn read_u32(data: &[u8], at: usize) -> Result<u32, String> {
    data.get(at..at + 4)
        .map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
        .ok_or_else(|| "truncated gzip trailer".to_string())
}

/// True when `data` starts with a gzip member header.
pub fn is_gzip(data: &[u8]) -> bool {
    data.len() >= 10 && data[0] == 0x1F && data[1] == 0x8B && data[2] == 8
}

/// Decompress a gzip file, including concatenated members.
pub fn decompress(data: &[u8]) -> Result<Vec<u8>, String> {
    let mut pos = 0usize;
    let mut out = Vec::new();
    let mut members = 0usize;

    while pos < data.len() {
        if data.len() - pos < 10 || data[pos] != 0x1F || data[pos + 1] != 0x8B {
            if members == 0 {
                return Err("not a gzip stream".into());
            }
            break; // trailing padding after the last member
        }
        if data[pos + 2] != 8 {
            return Err(format!(
                "unsupported gzip compression method {}",
                data[pos + 2]
            ));
        }

        let flags = data[pos + 3];
        let mut p = pos + 10;

        if flags & 0x04 != 0 {
            // FEXTRA
            let xlen = data
                .get(p..p + 2)
                .map(|s| u16::from_le_bytes([s[0], s[1]]) as usize)
                .ok_or_else(|| "truncated gzip FEXTRA".to_string())?;
            p += 2 + xlen;
        }
        if flags & 0x08 != 0 {
            // FNAME
            while p < data.len() && data[p] != 0 {
                p += 1;
            }
            p += 1;
        }
        if flags & 0x10 != 0 {
            // FCOMMENT
            while p < data.len() && data[p] != 0 {
                p += 1;
            }
            p += 1;
        }
        if flags & 0x02 != 0 {
            // FHCRC
            p += 2;
        }
        if p >= data.len() {
            return Err("truncated gzip header".into());
        }

        let member_start = out.len();
        let mut br = BitReader::new(&data[p..]);
        inflate_into(&mut br, &mut out)?;

        let consumed = br.byte_pos();
        let trailer = p + consumed;

        let crc = read_u32(data, trailer)?;
        let isize = read_u32(data, trailer + 4)?;

        let produced = &out[member_start..];
        if isize as usize != produced.len() {
            return Err(format!(
                "gzip ISIZE mismatch: header says {} got {}",
                isize,
                produced.len()
            ));
        }
        if crc != crc32(produced) {
            return Err("gzip CRC32 mismatch".into());
        }

        members += 1;
        pos = trailer + 8;
    }

    if members == 0 {
        return Err("no gzip member found".into());
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crc32_of_known_string() {
        // CRC32 of "123456789" is 0xCBF43926.
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
    }

    #[test]
    fn decodes_fixed_huffman_stream() {
        // `gzip -n -9` of "hello hello hello hello hello hello\n".
        // The first CDATA byte 0xcb sets BFINAL=1 and BTYPE=01 (fixed Huffman).
        let gz: [u8; 30] = [
            0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x03, 0xcb, 0x48, 0xcd, 0xc9,
            0xc9, 0x57, 0xc8, 0xc0, 0x47, 0x72, 0x01, 0x00, 0xf3, 0xa0, 0x5d, 0xc7, 0x24, 0x00,
            0x00, 0x00,
        ];
        let out = decompress(&gz);
        assert!(out.is_ok(), "decode failed: {:?}", out.err());
        assert_eq!(out.unwrap(), b"hello hello hello hello hello hello\n");
    }

    #[test]
    fn decodes_stored_block() {
        // BFINAL=1, BTYPE=00, padding to a byte boundary, then LEN/NLEN.
        let payload = b"stored block payload";
        let mut deflate = vec![0x01];
        deflate.extend_from_slice(&(payload.len() as u16).to_le_bytes());
        deflate.extend_from_slice(&(!(payload.len() as u16)).to_le_bytes());
        deflate.extend_from_slice(payload);

        let mut gz = vec![
            0x1F, 0x8B, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03,
        ];
        gz.extend_from_slice(&deflate);

        let mut crc = 0xFFFF_FFFFu32;
        for &b in payload.iter() {
            crc ^= b as u32;
            for _ in 0..8 {
                crc = if crc & 1 != 0 {
                    0xEDB8_8320 ^ (crc >> 1)
                } else {
                    crc >> 1
                };
            }
        }
        gz.extend_from_slice(&(crc ^ 0xFFFF_FFFF).to_le_bytes());
        gz.extend_from_slice(&(payload.len() as u32).to_le_bytes());

        assert_eq!(decompress(&gz).unwrap(), payload);
    }

    #[test]
    fn rejects_foreign_data() {
        assert!(!is_gzip(b"ANDROID!"));
        assert!(decompress(b"not gzip at all").is_err());
    }
}
