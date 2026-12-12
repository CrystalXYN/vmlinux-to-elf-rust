//! kallsyms recovery.
//!
//! The kernel embeds a compressed symbol table even when the ELF symbol table
//! has been stripped. Locating it means finding five interdependent tables that
//! were laid out by `scripts/kallsyms.c`:
//!
//! ```text
//!   kallsyms_offsets / kallsyms_addresses
//!   kallsyms_relative_base            (only with CONFIG_KALLSYMS_BASE_RELATIVE)
//!   kallsyms_num_syms
//!   kallsyms_names                    (token-compressed names)
//!   kallsyms_markers                  (one offset per 256 names)
//!   kallsyms_token_table              (256 null-terminated fragments)
//!   kallsyms_token_index              (256 u16 offsets into the table)
//! ```
//!
//! Each table is located from a structural invariant rather than a fixed
//! offset, because the layout shifts with kernel version and config.

pub struct Symbol {
    pub name: String,
    pub address: u64,
    /// kallsyms type letter: T/D/B/R/A/W/V/... (upper = global)
    pub kind: char,
    pub is_global: bool,
}

/// Kernel release string plus the major/minor numbers parsed out of it.
#[derive(Clone, Debug)]
pub struct KernelVersion {
    /// What `uname -r` would print, e.g.
    /// `6.18.21-android17-5-g5489049a8442-ab16881216-4k`.
    pub release: String,
    /// Full banner line, starting at `Linux version`.
    pub banner: String,
    pub major: u32,
    pub minor: u32,
}

impl KernelVersion {
    /// Parse the `Linux version X.Y.Z (...)` banner compiled into the image.
    ///
    /// The banner is not necessarily early in the file: arm64 Images with an
    /// EFI stub carry it tens of megabytes in, so the whole image is scanned.
    pub fn detect(img: &[u8]) -> Option<Self> {
        const NEEDLE: &[u8] = b"Linux version ";
        const MAX_BANNER: usize = 512;

        let at = find_from(img, NEEDLE, 0)?;
        let tail = &img[at..];

        // The banner ends at the newline that terminates it; the cap only
        // guards against an unterminated string running into unrelated bytes.
        let line_end = tail.iter().position(|&b| b == b'\n').unwrap_or(tail.len());
        let cut = line_end.min(MAX_BANNER);

        let mut banner = String::from_utf8_lossy(&tail[..cut])
            .trim_end()
            .to_string();
        if line_end > cut {
            banner.push('…');
        }

        let release = banner
            .strip_prefix("Linux version ")?
            .split_whitespace()
            .next()?
            .to_string();

        let mut numbers = release
            .split(|c: char| !c.is_ascii_digit())
            .filter(|s| !s.is_empty());

        let major = numbers.next()?.parse().ok()?;
        let minor = numbers.next()?.parse().ok()?;

        Some(Self {
            release,
            banner,
            major,
            minor,
        })
    }

    /// Linux 6.4 moved `kallsyms_offsets` behind `kallsyms_token_index`.
    pub fn uses_modern_kallsyms_layout(&self) -> bool {
        self.major > 6 || (self.major == 6 && self.minor >= 4)
    }
}

pub struct Kallsyms {
    pub symbols: Vec<Symbol>,
    pub base_address: u64,
    pub num_syms: usize,
    pub is_64_bits: bool,
    pub big_endian: bool,
    /// File offsets of each recovered table, useful for diagnostics.
    pub token_table_offset: usize,
    pub names_offset: usize,
    pub markers_offset: usize,
    pub offsets_table_offset: usize,
    pub relative_base: u64,
    pub has_base_relative: bool,
}

const MAX_TOKEN_LEN: usize = 50;
const MARKER_MIN_DELTA: u64 = 0x200;
const MARKER_MAX_DELTA: u64 = 0x40000;

fn find_from(hay: &[u8], needle: &[u8], start: usize) -> Option<usize> {
    if needle.is_empty() || hay.len() < needle.len() || start >= hay.len() {
        return None;
    }
    hay[start..]
        .windows(needle.len())
        .position(|w| w == needle)
        .map(|p| p + start)
}

fn rfind_in(hay: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.len() > hay.len() {
        return None;
    }
    hay.windows(needle.len()).rposition(|w| w == needle)
}

fn read_uint(img: &[u8], off: usize, size: usize, be: bool) -> u64 {
    let s = &img[off..off + size];
    match (size, be) {
        (2, false) => u16::from_le_bytes([s[0], s[1]]) as u64,
        (2, true) => u16::from_be_bytes([s[0], s[1]]) as u64,
        (4, false) => u32::from_le_bytes([s[0], s[1], s[2], s[3]]) as u64,
        (4, true) => u32::from_be_bytes([s[0], s[1], s[2], s[3]]) as u64,
        (8, false) => u64::from_le_bytes(s.try_into().unwrap()),
        (8, true) => u64::from_be_bytes(s.try_into().unwrap()),
        _ => unreachable!("unsupported element size {size}"),
    }
}

fn read_int32(img: &[u8], off: usize, be: bool) -> i32 {
    let s = [img[off], img[off + 1], img[off + 2], img[off + 3]];
    if be {
        i32::from_be_bytes(s)
    } else {
        i32::from_le_bytes(s)
    }
}

fn align_up(value: usize, align: usize) -> usize {
    value + (align - value % align) % align
}

impl Kallsyms {
    /// `is_64_bits` selects the width of `kallsyms_addresses` entries.
    ///
    /// `version` comes from [`KernelVersion::detect`] and only decides which
    /// kallsyms layout is tried first; pass `None` to probe both.
    pub fn new(
        img: &[u8],
        is_64_bits: bool,
        explicit_base: Option<u64>,
        version: Option<&KernelVersion>,
    ) -> Result<Self, String> {
        let debug = std::env::var_os("DEBUG_KS").is_some();

        let token_table_offset = Self::find_token_table(img)?;
        let (token_index_offset, token_index_end, big_endian) =
            Self::find_token_index(img, token_table_offset)?;
        let _ = token_index_offset;

        if debug {
            eprintln!(
                "[dbg] token_table=0x{:x} token_index=0x{:x} end=0x{:x} be={}",
                token_table_offset, token_index_offset, token_index_end, big_endian
            );
        }

        let (markers_offset, element_size) =
            Self::find_markers(img, token_table_offset, big_endian)?;

        if debug {
            eprintln!(
                "[dbg] markers=0x{:x} element_size={}",
                markers_offset, element_size
            );
        }

        let (names_offset, num_syms, num_syms_offset) =
            Self::find_names_and_count(img, markers_offset, token_table_offset, element_size, big_endian)?;

        if debug {
            eprintln!(
                "[dbg] names=0x{:x} num_syms={} num_syms_offset=0x{:x}",
                names_offset, num_syms, num_syms_offset
            );
        }

        let modern = version.map_or(false, KernelVersion::uses_modern_kallsyms_layout);

        if debug {
            eprintln!(
                "[dbg] kernel version {:?} modern_layout={}",
                version.map(|v| v.release.as_str()),
                modern
            );
        }

        let (offsets_table_offset, raw_addresses, relative_base, has_base_relative) = Self::find_addresses(
            img,
            num_syms_offset,
            token_index_end,
            num_syms,
            element_size,
            is_64_bits,
            big_endian,
            modern,
        )?;

        let mut symbols = Self::decode(img, names_offset, num_syms, token_table_offset, &raw_addresses)?;

        // The base address is the aligned address of the first text symbol,
        // which also serves as the virtual address of file offset 0.
        let base_address = match explicit_base {
            Some(b) => b,
            None => {
                let first_text = symbols
                    .iter()
                    .find(|s| s.kind == 'T')
                    .map(|s| s.address)
                    .unwrap_or(0);
                first_text & !0x1FFFu64
            }
        };

        // Drop symbols that are obviously outside the image.
        if base_address != 0 {
            symbols.retain(|s| s.address != 0);
        }

        Ok(Kallsyms {
            symbols,
            base_address,
            num_syms,
            is_64_bits,
            big_endian,
            token_table_offset,
            names_offset,
            markers_offset,
            offsets_table_offset,
            relative_base,
            has_base_relative,
        })
    }

    /// `kallsyms_token_table` holds 256 fragments; the printable ASCII range is
    /// stored verbatim, so the literal run "0\0" through "9\0" identifies it.
    fn find_token_table(img: &[u8]) -> Result<usize, String> {
        let mut seq = Vec::with_capacity(20);
        for c in b'0'..=b'9' {
            seq.push(c);
            seq.push(0);
        }

        let avoid: [&[u8]; 5] = [b":\0", b"\0\0", b"\0\x01", b"\0\x02", b"ASCII\0"];

        let mut candidates = Vec::new();
        let mut candidates_ascii = Vec::new();

        let mut pos = 0usize;
        while let Some(p) = find_from(img, &seq, pos) {
            pos = p + 1;
            let after = p + seq.len();
            let mut rejected = false;
            for a in avoid {
                if img.len() >= after + a.len() && &img[after..after + a.len()] == a {
                    rejected = true;
                    break;
                }
            }
            if rejected {
                continue;
            }
            candidates.push(p);
            if img.get(after).map_or(false, |b| b.is_ascii_alphanumeric()) {
                candidates_ascii.push(p);
            }
        }

        let hit = match (candidates.len(), candidates_ascii.len()) {
            (1, _) => candidates[0],
            (_, 1) => candidates_ascii[0],
            (0, _) => return Err("no kallsyms_token_table candidate found".into()),
            (n, _) => return Err(format!("{n} ambiguous kallsyms_token_table candidates")),
        };

        // Walk back over the 0x30 fragments that precede the digit block to
        // reach the start of the table.
        let mut position = hit;
        if position == 0 {
            return Err("token table candidate at offset 0".into());
        }
        position -= 1;

        for _ in 0..0x30u32 {
            for _ in 0..MAX_TOKEN_LEN {
                if position == 0 {
                    break;
                }
                position -= 1;
                let b = img[position];
                if b == 0 || b > b'z' {
                    break;
                }
            }
        }

        Ok(align_up(position, 4))
    }

    /// `kallsyms_token_index` is a u16 array of offsets into the token table.
    /// Rebuilding the expected array lets us find it and infer endianness.
    fn find_token_index(
        img: &[u8],
        token_table: usize,
    ) -> Result<(usize, usize, bool), String> {
        let mut position = token_table;
        let mut offsets: Vec<u16> = Vec::with_capacity(256);

        if position == 0 {
            return Err("token table at offset 0".into());
        }
        position -= 1;

        for _ in 0..256 {
            position += 1;
            offsets.push((position - token_table) as u16);

            let mut terminated = false;
            for c in 0..MAX_TOKEN_LEN {
                position += 1;
                if position >= img.len() {
                    return Err("token table runs past end of image".into());
                }
                if img[position] == 0 {
                    terminated = true;
                    break;
                }
                if c + 1 >= MAX_TOKEN_LEN {
                    return Err("this structure is not a kallsyms_token_table".into());
                }
            }
            if !terminated {
                return Err("unterminated token in token table".into());
            }
        }

        let search_end = (position + 512 + 256).min(img.len());
        let region = &img[position..search_end];

        let le: Vec<u8> = offsets.iter().flat_map(|o| o.to_le_bytes()).collect();
        let be: Vec<u8> = offsets.iter().flat_map(|o| o.to_be_bytes()).collect();

        let f_le = find_from(region, &le, 0);
        let f_be = find_from(region, &be, 0);

        let (found, big_endian) = match (f_le, f_be) {
            (None, None) => return Err("kallsyms_token_index value not found".into()),
            (Some(l), None) => (l, false),
            (None, Some(b)) => (b, true),
            (Some(l), Some(b)) => {
                if l >= b {
                    (l, false)
                } else {
                    (b, true)
                }
            }
        };

        let start = position + found;
        Ok((start, start + 512, big_endian))
    }

    /// `kallsyms_markers` starts with a zeroed entry and is strictly increasing
    /// in steps between 0x200 and 0x40000.
    fn find_markers(img: &[u8], token_table: usize, be: bool) -> Result<(usize, usize), String> {
        for &size in &[8usize, 4, 2] {
            let zeros = vec![0u8; size];
            let mut position = token_table;

            for _ in 0..32 {
                let Some(p) = rfind_in(&img[..position.min(img.len())], &zeros) else {
                    break;
                };
                position = p - (p % size);

                if position + 4 * size > img.len() {
                    continue;
                }

                let entries: Vec<u64> = (0..4)
                    .map(|i| read_uint(img, position + i * size, size, be))
                    .collect();

                if entries[0] != 0 {
                    continue;
                }

                let mut ok = true;
                for i in 1..4 {
                    let delta = entries[i] as i64 - entries[i - 1] as i64;
                    if delta <= MARKER_MIN_DELTA as i64 || delta > MARKER_MAX_DELTA as i64 {
                        ok = false;
                        break;
                    }
                }

                if ok {
                    return Ok((position, size));
                }
            }
        }
        Err("could not locate kallsyms_markers".into())
    }

    /// Split the token table into its 256 null-terminated fragments.
    fn parse_tokens<'a>(img: &'a [u8], token_table: usize) -> Result<Vec<&'a [u8]>, String> {
        let mut tokens = Vec::with_capacity(256);
        let mut position = token_table;
        for _ in 0..256 {
            let start = position;
            while position < img.len() && img[position] != 0 {
                position += 1;
            }
            if position >= img.len() {
                return Err("kallsyms_token_table truncated".into());
            }
            tokens.push(&img[start..position]);
            position += 1;
        }
        Ok(tokens)
    }

    /// Locate `kallsyms_names`.
    ///
    /// The marker table gives only an approximate position, so the offset is
    /// nudged backwards 4 bytes at a time until the entry stream decodes
    /// cleanly *and* the resulting count is confirmed by `kallsyms_num_syms`.
    /// The dynamic-programming table is kept across iterations, making the whole
    /// walk linear in the size of the names table.
    fn find_names_and_count(
        img: &[u8],
        markers: usize,
        token_table: usize,
        element_size: usize,
        be: bool,
    ) -> Result<(usize, usize, usize), String> {
        let tokens = Self::parse_tokens(img, token_table)?;

        let available = (token_table.saturating_sub(markers)) / element_size;
        let count = available.min(3000);

        let mut entries: Vec<u64> = (0..count)
            .map(|i| read_uint(img, markers + i * element_size, element_size, be))
            .collect();

        for i in 1..entries.len() {
            let delta = entries[i] as i64 - entries[i - 1] as i64;
            if delta <= MARKER_MIN_DELTA as i64 || delta > MARKER_MAX_DELTA as i64 {
                entries.truncate(i);
                break;
            }
        }

        let last = *entries
            .iter()
            .rev()
            .find(|&&e| e != 0)
            .ok_or("no non-zero kallsyms_markers entry")?;

        if (last as usize) > markers {
            return Err("kallsyms_markers entry points before the image".into());
        }

        let mut names = align_up(markers - last as usize, element_size);

        let mut explored: Vec<i64> = Vec::new();
        let mut iterations = 0usize;

        loop {
            iterations += 1;
            if iterations > 1_000_000 {
                return Err("kallsyms_names search did not converge".into());
            }
            if names < 4 {
                return Err("kallsyms_names walked off the start of the image".into());
            }

            // The first token of the first entry must look like a symbol type;
            // this cheaply rejects the padding bytes we start among.
            if !Self::first_token_is_symbol_type(img, names, &tokens) {
                names -= 4;
                continue;
            }

            Self::extend_dp(img, markers, &mut explored, markers - names);

            let num_symbols = *explored.last().unwrap_or(&-1);
            if num_symbols < 256 {
                names -= 4;
                continue;
            }

            let num = num_symbols as usize;
            match Self::find_num_syms_offset(img, names, num, element_size, be) {
                Ok(offset) => return Ok((names, num, offset)),
                Err(_) => {
                    names -= 4;
                    continue;
                }
            }
        }
    }

    /// kallsyms type letters, both global (upper) and local (lower) forms.
    fn is_symbol_type(c: u8) -> bool {
        matches!(
            c,
            b'A' | b'B'
                | b'D'
                | b'R'
                | b'T'
                | b'V'
                | b'W'
                | b'G'
                | b'I'
                | b'N'
                | b'P'
                | b'C'
                | b'S'
                | b'U'
                | b'u'
                | b'v'
                | b'w'
                | b'-'
                | b'?'
        )
    }

    fn first_token_is_symbol_type(img: &[u8], names: usize, tokens: &[&[u8]]) -> bool {
        let Some(&idx) = img.get(names + 1) else {
            return false;
        };
        let Some(token) = tokens.get(idx as usize) else {
            return false;
        };
        let Some(&c) = token.first() else {
            return false;
        };

        let weak_lower = matches!(c.to_ascii_lowercase(), b'u' | b'v' | b'w');
        (weak_lower && Self::is_symbol_type(c)) || Self::is_symbol_type(c.to_ascii_uppercase())
    }

    /// Grow the bottom-up count table up to `target` offsets from `markers`.
    ///
    /// `explored[off]` is the number of symbol entries between `markers - off`
    /// and `markers`, or -1 when the stream cannot be split cleanly at that
    /// point. Earlier results stay valid as `target` grows, so the table is only
    /// ever extended.
    fn extend_dp(img: &[u8], markers: usize, explored: &mut Vec<i64>, target: usize) {
        while explored.len() <= target {
            let off = explored.len();
            let Some(idx) = markers.checked_sub(off) else {
                explored.push(-1);
                continue;
            };
            if idx >= img.len() {
                explored.push(-1);
                continue;
            }

            let byte = img[idx];
            let size = if byte & 0x80 != 0 {
                match img.get(idx + 1) {
                    Some(&next) => ((byte & 0x7F) as usize | ((next as usize) << 7)) + 2,
                    None => {
                        explored.push(-1);
                        continue;
                    }
                }
            } else {
                byte as usize + 1
            };

            let value = if byte == 0 {
                if off <= 256 {
                    0
                } else {
                    -1
                }
            } else if size > off || explored[off - size] == -1 {
                -1
            } else {
                explored[off - size] + 1
            };

            explored.push(value);
        }
    }

    /// `kallsyms_num_syms` sits within 256 bytes before `kallsyms_names`.
    fn find_num_syms_offset(
        img: &[u8],
        names: usize,
        num_syms: usize,
        element_size: usize,
        be: bool,
    ) -> Result<usize, String> {
        let mut encoded = Vec::with_capacity(element_size);
        match (element_size, be) {
            (2, false) => encoded.extend_from_slice(&(num_syms as u16).to_le_bytes()),
            (2, true) => encoded.extend_from_slice(&(num_syms as u16).to_be_bytes()),
            (4, false) => encoded.extend_from_slice(&(num_syms as u32).to_le_bytes()),
            (4, true) => encoded.extend_from_slice(&(num_syms as u32).to_be_bytes()),
            (8, false) => encoded.extend_from_slice(&(num_syms as u64).to_le_bytes()),
            (8, true) => encoded.extend_from_slice(&(num_syms as u64).to_be_bytes()),
            _ => return Err("unsupported num_syms element size".into()),
        }

        let start = names.saturating_sub(256 + 20);
        let region = &img[start..names];
        rfind_in(region, &encoded)
            .map(|p| p + start)
            .ok_or_else(|| "kallsyms_num_syms value not found".into())
    }

    /// Locate and decode `kallsyms_offsets` / `kallsyms_addresses`.
    #[allow(clippy::too_many_arguments)]
    fn find_addresses(
        img: &[u8],
        num_syms_offset: usize,
        token_index_end: usize,
        num_syms: usize,
        element_size: usize,
        is_64_bits: bool,
        be: bool,
        modern: bool,
    ) -> Result<(usize, Vec<u64>, u64, bool), String> {
        let address_size = if is_64_bits { 8 } else { element_size };
        let offset_size = element_size.min(4);
        let align = if is_64_bits { 8 } else { 4 };

        // Linux 6.4 moved the address table to the end of the kallsyms blob,
        // immediately after kallsyms_token_index. Before that it sat ahead of
        // kallsyms_num_syms. The two layouts need opposite scan directions, so
        // try the one the version implies first instead of guessing.

        if modern {
            let start = align_up(token_index_end, align);
            if let Ok((offset, addresses, relative_base)) =
                Self::decode_offsets_forward(img, start, num_syms, address_size, offset_size, be)
            {
                return Ok((offset, addresses, relative_base, true));
            }
        }

        let mut last_error = String::from("no kallsyms address table candidate");

        for has_base_relative in [true, false] {
            let result = if has_base_relative {
                Self::try_base_relative(
                    img,
                    num_syms_offset,
                    num_syms,
                    address_size,
                    offset_size,
                    true,
                    be,
                )
            } else {
                Self::try_absolute(img, num_syms_offset, num_syms, address_size, true, be)
            };

            match result {
                Ok((offset, addresses, relative_base)) => {
                    return Ok((offset, addresses, relative_base, has_base_relative));
                }
                Err(e) => last_error = e,
            }
        }

        Err(last_error)
    }

    /// Turn relative offsets into addresses.
    ///
    /// With CONFIG_KALLSYMS_ABSOLUTE_PERCPU the negative half encodes absolute
    /// per-cpu addresses as `relative_base - 1 - offset`.
    fn apply_offsets(raw: &[i32], relative_base: u64) -> Vec<u64> {
        let negatives = raw.iter().filter(|&&v| v < 0).count();
        let absolute_percpu = negatives * 2 >= raw.len();

        raw.iter()
            .map(|&v| {
                let signed = v as i64;
                if absolute_percpu && signed < 0 {
                    (relative_base as i64 - 1 - signed) as u64
                } else {
                    signed as u64 + relative_base
                }
            })
            .collect()
    }

    /// True when a value could plausibly be a kernel base address.
    ///
    /// This is what stops a wrong anchor from silently producing garbage: the
    /// bytes there decode into some arbitrary number, almost never a canonical
    /// kernel address.
    fn plausible_base(value: u64, address_size: usize) -> bool {
        if value == 0 {
            return true;
        }
        if address_size == 8 {
            // Canonical high-half kernel addresses on arm64/x86_64.
            value >= 0xffff_8000_0000_0000
        } else {
            value >= 0x8000_0000
        }
    }

    /// Sanity-check a decoded address table.
    ///
    /// Checking only the base was not enough: on an unrelocated image the
    /// anchor can drift into the arm64 instruction stream, where the bytes
    /// happen to decode into `num_syms` words whose base still looks like a
    /// kernel address. The table itself, though, is not sorted and its values
    /// are not all canonical addresses, which is what this rejects.
    ///
    /// Real kallsyms tables are emitted in ascending address order, contain no
    /// holes, and every entry lies inside the loaded image window.
    fn table_looks_sane(addresses: &[u64], img_len: usize, address_size: usize) -> bool {
        let n = addresses.len();
        if n < 16 {
            return false;
        }

        let mut prev: Option<u64> = None;
        let mut ordered = 0usize;
        let mut non_null = 0usize;
        let mut canonical = 0usize;
        let mut min = u64::MAX;
        let mut max = 0u64;

        for &a in addresses {
            if a == 0 {
                continue;
            }
            non_null += 1;
            min = min.min(a);
            max = max.max(a);
            if Self::plausible_base(a, address_size) {
                canonical += 1;
            }
            if let Some(p) = prev {
                if a >= p {
                    ordered += 1;
                }
            }
            prev = Some(a);
        }

        if non_null * 20 < n * 19 {
            return false; // a real table has no holes
        }
        if canonical != non_null {
            return false; // every entry must itself be a kernel address
        }
        if ordered * 100 < (n - 1) * 98 {
            return false; // symbols are stored in ascending order
        }
        if max.saturating_sub(min) > (img_len as u64).saturating_mul(16) {
            return false; // the whole table must fit in the image window
        }

        true
    }

    /// 6.4+ layout: offsets first, then relative_base, both after token_index.
    fn decode_offsets_forward(
        img: &[u8],
        start: usize,
        num_syms: usize,
        address_size: usize,
        offset_size: usize,
        be: bool,
    ) -> Result<(usize, Vec<u64>, u64), String> {
        let table_end = start
            .checked_add(num_syms * offset_size)
            .filter(|&e| e <= img.len())
            .ok_or("offsets table would run past end of image")?;

        let base_at = align_up(table_end, 8);
        if base_at + address_size > img.len() {
            return Err("relative_base would run past end of image".into());
        }

        let relative_base = read_uint(img, base_at, address_size, be);
        if !Self::plausible_base(relative_base, address_size) {
            return Err(format!(
                "relative_base 0x{relative_base:x} is not a kernel address"
            ));
        }

        let mut raw = Vec::with_capacity(num_syms);
        for i in 0..num_syms {
            raw.push(read_int32(img, start + i * offset_size, be));
        }

        let addresses = Self::apply_offsets(&raw, relative_base);
        let zeroes = addresses.iter().filter(|&&a| a == 0).count();
        if zeroes * 5 > addresses.len() {
            return Err("too many null addresses, likely wrong table".into());
        }
        if !Self::table_looks_sane(&addresses, img.len(), address_size) {
            return Err("address table failed sanity checks".into());
        }

        Ok((start, addresses, relative_base))
    }

    /// Pre-6.4 layout: the table ends right where the anchor begins.
    fn try_base_relative(
        img: &[u8],
        anchor: usize,
        num_syms: usize,
        address_size: usize,
        offset_size: usize,
        legacy_layout: bool,
        be: bool,
    ) -> Result<(usize, Vec<u64>, u64), String> {
        let mut position = anchor;

        // Skip zero padding immediately before the anchor.
        while position >= address_size {
            let prev = &img[position - address_size..position];
            if prev.iter().all(|&b| b == 0) {
                position -= address_size;
            } else {
                break;
            }
        }

        if position < address_size + num_syms * offset_size {
            return Err("base-relative table would start before the image".into());
        }

        let base_offset = position - address_size;
        let relative_base = read_uint(img, base_offset, address_size, be);

        if !Self::plausible_base(relative_base, address_size) {
            return Err(format!(
                "relative_base 0x{relative_base:x} is not a kernel address"
            ));
        }

        let mut table_position = base_offset;
        while table_position >= offset_size {
            let prev = &img[table_position - offset_size..table_position];
            if prev.iter().all(|&b| b == 0) {
                table_position -= offset_size;
            } else {
                break;
            }
        }

        if table_position < num_syms * offset_size {
            return Err("offsets table would start before the image".into());
        }

        let start = table_position - num_syms * offset_size;
        let _ = legacy_layout;

        let mut raw: Vec<i32> = Vec::with_capacity(num_syms);
        for i in 0..num_syms {
            let off = start + i * offset_size;
            if off + 4 > img.len() {
                return Err("offsets table runs past end of image".into());
            }
            raw.push(read_int32(img, off, be));
        }

        let addresses = Self::apply_offsets(&raw, relative_base);

        let zeroes = addresses.iter().filter(|&&a| a == 0).count();
        if zeroes * 5 > addresses.len() {
            return Err("too many null addresses, likely wrong table".into());
        }
        if !Self::table_looks_sane(&addresses, img.len(), address_size) {
            return Err("address table failed sanity checks".into());
        }

        Ok((start, addresses, relative_base))
    }

    /// Plain absolute address table (CONFIG_KALLSYMS_BASE_RELATIVE=n).
    fn try_absolute(
        img: &[u8],
        anchor: usize,
        num_syms: usize,
        address_size: usize,
        legacy_layout: bool,
        be: bool,
    ) -> Result<(usize, Vec<u64>, u64), String> {
        let mut position = anchor;

        while position >= address_size {
            let prev = &img[position - address_size..position];
            if prev.iter().all(|&b| b == 0) {
                position -= address_size;
            } else {
                break;
            }
        }

        let _ = legacy_layout;

        if position < num_syms * address_size {
            return Err("addresses table would start before the image".into());
        }

        let start = position - num_syms * address_size;

        let mut addresses = Vec::with_capacity(num_syms);
        for i in 0..num_syms {
            let off = start + i * address_size;
            if off + address_size > img.len() {
                return Err("addresses table runs past end of image".into());
            }
            addresses.push(read_uint(img, off, address_size, be));
        }

        let zeroes = addresses.iter().filter(|&&a| a == 0).count();
        if zeroes * 5 > addresses.len() {
            return Err("too many null addresses, likely wrong table".into());
        }
        if !Self::table_looks_sane(&addresses, img.len(), address_size) {
            return Err("address table failed sanity checks".into());
        }

        Ok((start, addresses, 0))
    }

    /// Expand the token-compressed names into symbol strings.
    fn decode(
        img: &[u8],
        names: usize,
        num_syms: usize,
        token_table: usize,
        addresses: &[u64],
    ) -> Result<Vec<Symbol>, String> {
        // Split the token table into its 256 null-terminated fragments.
        let tokens = Self::parse_tokens(img, token_table)?;

        let mut raw_names: Vec<String> = Vec::with_capacity(num_syms);
        let mut cursor = names;

        for _ in 0..num_syms {
            if cursor >= img.len() {
                return Err("symbol names truncated".into());
            }

            let mut length = img[cursor] as usize;
            cursor += 1;
            if length & 0x80 != 0 {
                if cursor >= img.len() {
                    return Err("symbol names truncated".into());
                }
                length = (length & 0x7F) | ((img[cursor] as usize) << 7);
                cursor += 1;
            }

            let mut name = String::with_capacity(length * 2);
            for _ in 0..length {
                if cursor >= img.len() {
                    return Err("symbol names truncated".into());
                }
                let idx = img[cursor] as usize;
                cursor += 1;
                name.push_str(&String::from_utf8_lossy(tokens[idx]));
            }

            raw_names.push(name);
        }

        let mut symbols = Vec::with_capacity(raw_names.len());
        for (i, name) in raw_names.into_iter().enumerate() {
            if name.is_empty() {
                continue;
            }

            // The first character of each entry is the kallsyms type letter.
            let mut chars = name.chars();
            let kind = chars.next().unwrap_or('?');
            let bare: String = chars.collect();

            symbols.push(Symbol {
                name: bare,
                address: addresses.get(i).copied().unwrap_or(0),
                kind,
                is_global: kind.is_ascii_uppercase(),
            });
        }

        Ok(symbols)
    }

    pub fn find(&self, name: &str) -> Option<&Symbol> {
        self.symbols.iter().find(|s| s.name == name)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn align_up_rounds_forward() {
        assert_eq!(align_up(0, 4), 0);
        assert_eq!(align_up(1, 4), 4);
        assert_eq!(align_up(4, 4), 4);
        assert_eq!(align_up(5, 4), 8);
    }

    #[test]
    fn extend_dp_counts_simple_run() {
        // Two entries of total size 2 each, terminated at markers.
        let mut img = vec![0u8; 16];
        let markers = 8usize;
        img[markers - 1] = 0x00;
        img[markers - 3] = 0x01;
        img[markers - 2] = b'A';
        img[markers - 5] = 0x01;
        img[markers - 4] = b'B';

        let mut explored = Vec::new();
        Kallsyms::extend_dp(&img, markers, &mut explored, markers - (markers - 5));
        assert_eq!(explored[markers - (markers - 5)], 2);
    }

    #[test]
    fn symbol_type_matches_uppercase_forms() {
        // kallsyms stores the type letter in the symbol's original case, but
        // the type table itself only lists upper-case forms (plus u/v/w).
        for letter in [b'T', b'D', b'B', b'R', b'A', b'W', b'V'] {
            assert!(Kallsyms::is_symbol_type(letter));
            assert!(
                Kallsyms::is_symbol_type(letter.to_ascii_uppercase()),
                "lowercase form must pass the uppercase check"
            );
        }
        assert!(Kallsyms::is_symbol_type(b'u'));
        assert!(!Kallsyms::is_symbol_type(b'z'.to_ascii_uppercase()));
    }
}
