mod boot;
mod btf;
mod btf_types;
mod elf;
mod kallsyms;
mod lz4;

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
    offsets: bool,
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
    --offsets               Print exploit-relevant struct offsets and symbols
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
        offsets: false,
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
            "--offsets" => args.offsets = true,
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

    if data.len() >= 4 && &data[..4] == b"\x7fELF" {
        eprintln!(
            "[!] {} already looks like an ELF file. This tool expects a raw kernel \
             image or an Android boot.img; rebuilding from a symbolized ELF will \
             produce a meaningless result.",
            args.input
        );
    }

    let mut payload = data;

    let t = Instant::now();
    if !args.no_android_boot {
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
    } else if let Some(kind) = boot::payload_kind(&payload) {
        // Detected but unsupported. Fail loudly here rather than scanning
        // compressed bytes for kallsyms and reporting a confusing "no
        // symbols" error much later.
        if matches!(kind, "gzip" | "zstd" | "xz" | "bzip2" | "lzop") {
            return Err(format!(
                "kernel payload is {kind}-compressed, which this build does not decompress; \
                 unpack it first and re-run with --no-android-boot \
                 (gzip: `gunzip -c`, xz: `xz -dc`, zstd: `zstd -d`, bzip2: `bunzip2 -c`)"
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

    let kallsyms =
        kallsyms::Kallsyms::new(&payload, true, args.base_address, version.as_ref())?;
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
    let parsed_btf = if args.offsets || args.type_query.is_some() {
        match &btf_bytes {
            Some(blob) => Some(
                btf_types::Btf::parse(blob)
                    .map_err(|e| format!("cannot parse BTF types: {e}"))?,
            ),
            None => {
                return Err(
                    "--offsets/--type need a .BTF section, but the kernel has none".into(),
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
        if args.offsets {
            print_offsets(btf, &kallsyms);
        }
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

/// Symbols an exploit normally needs to resolve first.
const OFFSET_SYMBOLS: &[&str] = &[
    "init_task",
    "init_cred",
    "init_nsproxy",
    "modprobe_path",
    "core_pattern",
    "commit_creds",
    "prepare_kernel_cred",
    "selinux_state",
];

/// Structs and the members worth printing, in field order.
const OFFSET_STRUCTS: &[(&str, &[&str])] = &[
    (
        "task_struct",
        &[
            "thread_info", "stack", "tasks", "pid", "tgid", "mm", "files", "fs",
            "real_cred", "cred", "comm", "signal", "nsproxy",
        ],
    ),
    (
        "cred",
        &[
            "usage", "uid", "gid", "suid", "sgid", "euid", "egid", "fsuid", "fsgid",
            "cap_inheritable", "cap_permitted", "cap_effective", "security", "user",
        ],
    ),
    ("file", &["f_op", "f_mode", "f_flags", "f_cred", "private_data"]),
];

fn print_offsets(btf: &btf_types::Btf, kallsyms: &kallsyms::Kallsyms) {
    println!();
    println!("# ---- kernel ----");
    match &kallsyms.version {
        Some(v) => println!("{:<26} {}", "release", v.release),
        None => println!("{:<26} <unknown>", "release"),
    }
    println!("{:<26} 0x{:016x}", "base", kallsyms.base_address);

    println!();
    println!("# ---- symbols ----");
    for name in OFFSET_SYMBOLS {
        match kallsyms.find(name) {
            Some(sym) => println!("{name:<26} 0x{:016x}", sym.address),
            None => println!("{name:<26} <not in kallsyms>"),
        }
    }

    for (struct_name, wanted) in OFFSET_STRUCTS {
        let Some(id) = btf.find(struct_name) else {
            println!();
            println!("# {struct_name}: <no BTF type>");
            continue;
        };
        let size = btf.size_of(id).unwrap_or(0);
        println!();
        println!("# ---- {struct_name} (size 0x{size:x}) ----");
        for field in wanted.iter() {
            match btf.find_member(id, field) {
                Some(member) => {
                    let ty = btf.describe(member.type_id);
                    println!("{field:<26} +0x{:06x}  {ty}", member.byte_offset());
                }
                None => println!("{field:<26} <absent>"),
            }
        }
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
