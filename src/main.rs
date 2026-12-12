mod boot;
mod btf;
mod btf_types;
mod elf;
mod gzip;
mod kallsyms;
mod lz4;
mod reloc;
mod vmlinux_in;

use std::env;
use std::fs;
use std::path::Path;
use std::process::ExitCode;
use std::time::{Duration, Instant};

struct Args {
    input: String,
    output: String,
    base_address: Option<u64>,
    bss_size: Option<u64>,
    no_btf: bool,
    btf_file: Option<String>,
    dump_btf: Option<String>,
    dump_kernel: Option<String>,
    type_query: Option<String>,
    e_machine: u16,
    no_android_boot: bool,
    verbose: bool,
}

fn parse_num(text: &str) -> Option<u64> {
    let t = text.trim();
    let t = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")).unwrap_or(t);
    let (digits, scale) = match t.chars().last() {
        Some('K') | Some('k') => (&t[..t.len() - 1], 1u64 << 10),
        Some('M') | Some('m') => (&t[..t.len() - 1], 1u64 << 20),
        Some('G') | Some('g') => (&t[..t.len() - 1], 1u64 << 30),
        _ => (t, 1),
    };
    u64::from_str_radix(digits, 16).ok().map(|v| v * scale)
}

fn machine_id(name: &str) -> Option<u16> {
    Some(match name.to_ascii_lowercase().as_str() {
        "x86_64" | "amd64" => 62,
        "i386" | "x86" => 3,
        "aarch64" | "arm64" => 183,
        "arm" => 40,
        "riscv" | "riscv64" => 243,
        "mips" => 8,
        "ppc64" | "powerpc64" => 21,
        _ => return None,
    })
}

fn usage(program: &str) {
    eprintln!(
        "vmlinux-to-elf {version}

Rebuild a symbolized ELF (and recover .BTF) from a stripped kernel image,
an Android boot.img, or a raw arm64 Image.

USAGE:
    {program} [OPTIONS] <INPUT> [OUTPUT]

OPTIONS:
    --base-address <ADDR>   Override the kernel base address (0x...)
    --bss-size <SIZE>       Override .bss size (default: inferred, else 16M)
    --e-machine <NAME>      aarch64 (default), x86_64, arm, riscv, ...
    --btf-file <PATH>       Use an external .BTF blob instead of the embedded one
    --dump-btf <PATH>       Also write the recovered .BTF to this path
    --dump-kernel <PATH>    Also write the decompressed raw kernel Image
    --type <NAME[.FIELD]>   Print a struct layout, or just one field offset
    --no-btf                Do not emit a .BTF section
    --no-android-boot       Treat the input as a raw kernel, not a boot image
    -v, --verbose           Extra diagnostics
    -h, --help              Show this help
",
        version = env!("CARGO_PKG_VERSION")
    );
}

fn parse_args() -> Result<Args, String> {
    let mut argv = env::args();
    let program = argv.next().unwrap_or_else(|| "vmlinux-to-elf".into());
    let rest: Vec<String> = argv.collect();

    let mut positional: Vec<String> = Vec::new();
    let mut args = Args {
        input: String::new(),
        output: String::new(),
        base_address: None,
        bss_size: None,
        no_btf: false,
        btf_file: None,
        dump_btf: None,
        dump_kernel: None,
        type_query: None,
        e_machine: 183,
        no_android_boot: false,
        verbose: false,
    };

    let mut i = 0;
    while i < rest.len() {
        let arg = rest[i].as_str();
        let mut take = |name: &str| -> Result<String, String> {
            i += 1;
            rest.get(i)
                .cloned()
                .ok_or_else(|| format!("{name} requires a value"))
        };

        match arg {
            "-h" | "--help" => {
                usage(&program);
                std::process::exit(0);
            }
            "-v" | "--verbose" => args.verbose = true,
            "--no-btf" => args.no_btf = true,
            "--no-android-boot" => args.no_android_boot = true,
            "--base-address" => {
                let v = take("--base-address")?;
                args.base_address =
                    Some(parse_num(&v).ok_or_else(|| format!("bad address: {v}"))?);
            }
            "--bss-size" => {
                let v = take("--bss-size")?;
                args.bss_size = Some(parse_num(&v).ok_or_else(|| format!("bad size: {v}"))?);
            }
            "--btf-file" => args.btf_file = Some(take("--btf-file")?),
            "--dump-btf" => args.dump_btf = Some(take("--dump-btf")?),
            "--dump-kernel" => args.dump_kernel = Some(take("--dump-kernel")?),
            "--type" => args.type_query = Some(take("--type")?),
            "--e-machine" => {
                let v = take("--e-machine")?;
                args.e_machine =
                    machine_id(&v).ok_or_else(|| format!("unknown machine: {v}"))?;
            }
            other if other.starts_with('-') => {
                return Err(format!("unknown option: {other}"));
            }
            other => positional.push(other.to_string()),
        }
        i += 1;
    }

    if positional.is_empty() {
        usage(&program);
        return Err("no input file".into());
    }

    args.input = positional[0].clone();
    args.output = positional.get(1).cloned().unwrap_or_else(|| {
        let mut p = Path::new(&args.input).to_path_buf();
        let name = p
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_else(|| "vmlinux".into());
        p.set_file_name(format!("{name}.elf"));
        p.to_string_lossy().to_string()
    });

    Ok(args)
}

fn main() -> ExitCode {
    let args = match parse_args() {
        Ok(a) => a,
        Err(e) => {
            eprintln!("[!] {e}");
            return ExitCode::FAILURE;
        }
    };

    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("[!] {e}");
            ExitCode::FAILURE
        }
    }
}

fn run(args: &Args) -> Result<(), String> {
    let verbose = args.verbose;
    let t_start = Instant::now();
    let mut stages: Vec<(&'static str, Duration)> = Vec::new();

    let t = Instant::now();
    let data = fs::read(&args.input)
        .map_err(|e| format!("cannot read {}: {e}", args.input))?;
    stages.push(("read", t.elapsed()));
    if verbose {
        eprintln!("[*] read {} ({} bytes)", args.input, data.len());
    }

    let mut payload = data;
    // A vmlinux ELF carries its own load addresses; the laid-out image starts
    // at this base, so kallsyms must agree with it rather than re-derive one.
    let mut elf_base: Option<u64> = None;

    let t = Instant::now();
    if vmlinux_in::is_elf64_exec(&payload) {
        if vmlinux_in::has_symtab(&payload) {
            eprintln!(
                "[!] {} is a symbolized ELF: it already ships .symtab, so you \
                 probably do not need this tool",
                args.input
            );
        }
        let layout = vmlinux_in::rebuild(&payload)
            .map_err(|e| format!("cannot rebuild an image from this ELF: {e}"))?;
        eprintln!(
            "[+] vmlinux ELF: {} PT_LOAD segment(s), laid out at base 0x{:x}",
            layout.segments, layout.base
        );
        payload = layout.image;
        elf_base = Some(layout.base);
    } else if !args.no_android_boot {
        if let Some((image, kernel)) = boot::try_parse(&payload) {
            eprintln!(
                "[+] Android boot image v{}: kernel @0x{:x}, {} bytes, payload={}",
                image.header_version, image.kernel_offset, image.kernel_size, image.payload_kind
            );
            if verbose {
                eprintln!(
                    "    page_size={} cmdline={:?} os_version={:?} ramdisk={:?}",
                    image.page_size, image.cmdline, image.os_version, image.ramdisk
                );
            }
            for warning in &image.warnings {
                eprintln!("[!] {warning}");
            }
            payload = kernel;
        }
    }
    stages.push(("boot", t.elapsed()));

    let t = Instant::now();
    if lz4::is_legacy(&payload) {
        let compressed = payload.len();
        payload = lz4::decompress_legacy(&payload)
            .map_err(|e| format!("LZ4 legacy decompression failed: {e}"))?;
        eprintln!("[+] LZ4 legacy: {compressed} -> {} bytes", payload.len());
    } else if lz4::is_modern(&payload) {
        return Err("modern LZ4 frames are not supported yet; decompress with `lz4 -d` first".into());
    } else if gzip::is_gzip(&payload) {
        let compressed = payload.len();
        payload = gzip::decompress(&payload)
            .map_err(|e| format!("gzip decompression failed: {e}"))?;
        eprintln!("[+] gzip: {compressed} -> {} bytes", payload.len());
    } else if let Some(kind) = boot::payload_kind(&payload) {
        // Detected but unsupported. Fail loudly here rather than scanning
        // compressed bytes for kallsyms and reporting a confusing "no
        // symbols" error much later.
        if matches!(kind, "zstd" | "xz" | "bzip2" | "lzop") {
            return Err(format!(
                "kernel payload is {kind}-compressed, which this build does not decompress; \
                 unpack it first and re-run with --no-android-boot \
                 (xz: `xz -dc`, zstd: `zstd -d`, bzip2: `bunzip2 -c`)"
            ));
        }
    }
    stages.push(("lz4", t.elapsed()));

    if let Some(path) = &args.dump_kernel {
        fs::write(path, &payload).map_err(|e| format!("cannot write {path}: {e}"))?;
        eprintln!("[+] wrote decompressed kernel to {path} ({} bytes)", payload.len());
    }

    let t = Instant::now();
    let version = kallsyms::KernelVersion::detect(&payload);
    match &version {
        Some(v) => {
            eprintln!("[+] kernel version: {}", v.release);
            if verbose {
                eprintln!("    {}", v.banner);
            }
        }
        None if verbose => {
            eprintln!("[!] no `Linux version` banner found in the image");
        }
        None => {}
    }

    let mut kallsyms =
        kallsyms::Kallsyms::new(&payload, true, args.base_address.or(elf_base), version.as_ref());

    // A plain `vmlinux` keeps its absolute tables at zero until the ELF
    // relocations are applied; the addresses only materialize after
    // R_AARCH64_RELATIVE entries are written back. Retry on a copy, and only
    // when the first attempt clearly failed or produced a non-kernel base.
    let unrelocated = match &kallsyms {
        Err(_) => true,
        Ok(k) => k.base_address != 0 && k.base_address < 0xffff_8000_0000_0000,
    };

    if unrelocated && args.base_address.is_none() {
        if let Some(table) = reloc::find_table(&payload) {
            if verbose {
                eprintln!(
                    "[*] relocation table: {} entries @0x{:x}",
                    table.count, table.offset
                );
            }
            for base in reloc::candidate_bases(&payload, table) {
                let (writable, settled) = reloc::probe(&payload, table, base);
                // The right base keeps the table inside the file and leaves it
                // unapplied; anything else is a different guess.
                if writable * 10 < table.count * 9 || settled * 10 > table.count * 9 {
                    if verbose {
                        eprintln!(
                            "    base 0x{base:x}: {writable}/{count} map into the file, \
                             {settled} already applied",
                            count = table.count
                        );
                    }
                    continue;
                }

                let mut patched = payload.clone();
                let applied = reloc::apply(&mut patched, table, base);
                match kallsyms::Kallsyms::new(&patched, true, elf_base, version.as_ref()) {
                    Ok(k) => {
                        eprintln!(
                            "[+] applied {applied} R_AARCH64_RELATIVE relocations \
                             (load base 0x{base:x})"
                        );
                        payload = patched;
                        kallsyms = Ok(k);
                        break;
                    }
                    Err(e) if verbose => {
                        eprintln!("    base 0x{base:x}: {e}");
                    }
                    Err(_) => {}
                }
            }
        }
    }

    let kallsyms = kallsyms?;
    stages.push(("kallsyms", t.elapsed()));
    eprintln!(
        "[+] kallsyms: {} symbols, base 0x{:x}",
        kallsyms.symbols.len(),
        kallsyms.base_address
    );
    if verbose {
        eprintln!(
            "    token_table=0x{:x} names=0x{:x} markers=0x{:x} offsets=0x{:x}",
            kallsyms.token_table_offset,
            kallsyms.names_offset,
            kallsyms.markers_offset,
            kallsyms.offsets_table_offset
        );
        eprintln!(
            "    num_syms={} 64bit={} big_endian={} base_relative={} relative_base=0x{:x}",
            kallsyms.num_syms,
            kallsyms.is_64_bits,
            kallsyms.big_endian,
            kallsyms.has_base_relative,
            kallsyms.relative_base
        );
    }

    // ---- BTF ---------------------------------------------------------------
    let mut btf_bytes: Option<Vec<u8>> = None;
    let mut btf_offset: Option<usize> = None;

    let t = Instant::now();
    if let Some(path) = &args.btf_file {
        let blob = fs::read(path).map_err(|e| format!("cannot read {path}: {e}"))?;
        let header = btf::BtfHeader::parse(&blob, 0)
            .ok_or_else(|| format!("{path} is not a valid BTF blob"))?;
        eprintln!(
            "[+] external BTF: {} bytes (version {}, {} bytes of types)",
            blob.len(),
            header.version,
            header.type_len
        );
        btf_bytes = Some(blob);
    } else if !args.no_btf {
        match btf::locate(&payload, &kallsyms.symbols, kallsyms.base_address) {
            Some(location) => {
                eprintln!(
                    "[+] .BTF found via {} at 0x{:x}: {} bytes ({} bytes of types)",
                    location.via, location.offset, location.len, location.header.type_len
                );
                if verbose {
                    eprintln!(
                        "    hdr_len={} str_off={} str_len={} flags=0x{:x}",
                        location.header.hdr_len,
                        location.header.str_off,
                        location.header.str_len,
                        location.header.flags
                    );
                }
                if let Some(path) = &args.dump_btf {
                    fs::write(path, &payload[location.offset..location.offset + location.len])
                        .map_err(|e| format!("cannot write {path}: {e}"))?;
                    eprintln!("[+] wrote {path}");
                }
                btf_offset = Some(location.offset);
                btf_bytes = Some(
                    payload[location.offset..location.offset + location.len].to_vec(),
                );
            }
            None => {
                if args.dump_btf.is_some() {
                    return Err("no .BTF section found in the kernel image".into());
                }
                eprintln!("[!] no .BTF section found (CONFIG_DEBUG_INFO_BTF may be off)");
            }
        }
    }
    stages.push(("btf-scan", t.elapsed()));

    // ---- BTF type walk (only when asked) ------------------------------------
    let t = Instant::now();
    let parsed_btf = if args.type_query.is_some() {
        match &btf_bytes {
            Some(blob) => Some(
                btf_types::Btf::parse(blob)
                    .map_err(|e| format!("cannot parse BTF types: {e}"))?,
            ),
            None => {
                return Err(
                    "--type needs a .BTF section, but the kernel has none".into(),
                )
            }
        }
    } else {
        None
    };
    stages.push(("btf-types", t.elapsed()));

    // ---- .bss --------------------------------------------------------------
    let bss_size = match args.bss_size {
        Some(size) => size,
        None => infer_bss_size(&kallsyms),
    };

    // ---- emit --------------------------------------------------------------
    let btf_source = match (&btf_bytes, btf_offset) {
        (Some(_), Some(offset)) => Some(elf::BtfSource::Embedded {
            data: &payload[offset..offset + btf_bytes.as_ref().unwrap().len()],
            offset,
        }),
        (Some(blob), None) => Some(elf::BtfSource::Owned(blob)),
        (None, _) => None,
    };

    let config = elf::ElfConfig {
        e_machine: args.e_machine,
        base_address: kallsyms.base_address,
        bss_size,
    };

    let t = Instant::now();
    let image = elf::build(&config, &payload, &kallsyms.symbols, btf_source);
    stages.push(("elf-build", t.elapsed()));

    let t = Instant::now();
    fs::write(&args.output, &image).map_err(|e| format!("cannot write {}: {e}", args.output))?;
    stages.push(("write", t.elapsed()));

    eprintln!(
        "[+] wrote {} ({} bytes, .bss 0x{:x})",
        args.output,
        image.len(),
        bss_size
    );

    if let Some(btf) = &parsed_btf {
        if let Some(query) = &args.type_query {
            print_type(btf, query)?;
        }
    }

    if verbose {
        eprintln!("[*] stage timings:");
        for (name, d) in &stages {
            eprintln!("    {name:<10} {:>8}", fmt_dur(*d));
        }
    }
    eprintln!("[*] total {}", fmt_dur(t_start.elapsed()));

    Ok(())
}

/// Human-readable duration: `0.37s`, `41.2ms`, `830µs`.
fn fmt_dur(d: Duration) -> String {
    let us = d.as_micros();
    if us >= 1_000_000 {
        format!("{:.3}s", us as f64 / 1_000_000.0)
    } else if us >= 10_000 {
        format!("{:.1}ms", us as f64 / 1_000.0)
    } else if us >= 1_000 {
        format!("{:.2}ms", us as f64 / 1_000.0)
    } else {
        format!("{us}µs")
    }
}

fn print_type(btf: &btf_types::Btf, query: &str) -> Result<(), String> {
    if let Some((struct_name, field)) = query.split_once('.') {
        let id = btf
            .find(struct_name)
            .ok_or_else(|| format!("no struct named {struct_name} in BTF"))?;
        let member = btf
            .find_member(id, field)
            .ok_or_else(|| format!("{struct_name} has no member {field}"))?;
        // Machine-readable: bare hex, nothing else.
        println!("0x{:x}", member.byte_offset());
        return Ok(());
    }

    let id = btf
        .find(query)
        .ok_or_else(|| format!("no struct named {query} in BTF"))?;
    let size = btf.size_of(id).unwrap_or(0);
    println!();
    println!("# {query} (size 0x{size:x}, {} members)", btf.members_of(id).len());
    for (name, offset, ty) in btf.members_of(id) {
        println!("+0x{offset:04x}  {name:<30} {ty}");
    }
    Ok(())
}

/// Guess `.bss` from `__bss_start`/`_end` when both survived into kallsyms.
fn infer_bss_size(kallsyms: &kallsyms::Kallsyms) -> u64 {
    let start = kallsyms
        .find("__bss_start")
        .or_else(|| kallsyms.find("_sdata"))
        .map(|s| s.address);
    let end = kallsyms.find("_end").map(|s| s.address);

    if let (Some(start), Some(end)) = (start, end) {
        if end > start && end - start < (1 << 30) {
            return end - start;
        }
    }

    16 * 1024 * 1024
}
