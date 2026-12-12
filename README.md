# vmlinux-to-elf (Rust)

把**去符号的内核镜像**（裸 arm64 `Image`、`vmlinux`、或 Android `boot.img`）
重建为可被 `nm` / `readelf` / `objdump` / IDA / Ghidra 直接分析的 ELF，
并顺带把 `.BTF` 还原出来。

这是 [marin-m/vmlinux-to-elf](https://github.com/marin-m/vmlinux-to-elf)（Python）
的 Rust 重写版，**零外部依赖**（只用 `std`），因此能在 Termux 里离线 `cargo build`。

## 相比 Python 版做了什么

| | Python 版 | 本实现 |
|---|---|---|
| 依赖 | 需要 `pip install`（`lz4`、`zstandard`、`minilzo`、`peewee`，其中三个是 C 扩展，Termux 上要现装 clang 编译） | 纯 `std`，`cargo build` 即可，产物是单个静态二进制 |
| 速度（本机 x86_64，96 MiB boot.img） | 26.4 s | **0.33 s** |
| 速度（Termux aarch64，同一镜像） | 208 s | **1.16 s** |
| Android boot.img | 需打补丁 | 原生支持 header v0–v4 |
| `.BTF` | 需打补丁 | 原生支持，且**零冗余内嵌** |
| 内核版本 | 无 | 解析 `Linux version` banner 并显示 |
| 耗时 | 无 | 默认报总耗时，`-v` 给出分阶段 |
| 同名符号 | 写入 `.symtab` 时按名字去重，会丢符号 | 忠实保留全部条目 |
| `.bss` | 固定猜 16 MiB | 从 `__bss_start`/`_end` 推断 |
| gzip 内核 | 依赖 `zlib` | 内置 DEFLATE 解码器 |
| 未重定位 vmlinux | 需手工 `--base-address` | 自动应用 `R_AARCH64_RELATIVE` 并推出基址 |

### 关于 `.BTF` 的零冗余

Python 版把整个内核拍平成一个 `.kernel`，`.BTF` 再作为独立 section **重复写一遍**，
文件因此多出 5.8 MB。本实现让 `.BTF` 的 `sh_offset` 直接指进 `.kernel` 内部
（本镜像为 `0x1632124 = 0x1000 + 0x1631124`），内容不复制，`readelf -x .BTF` 照样能读。

## 编译

### 1. 本机原生编译（x86_64 Linux）

```bash
cargo build --release
cargo test --release    # 18 项单测
# 产物: target/release/vmlinux-to-elf
```

### 2. 手机上编译（Termux / aarch64）

```bash
pkg install rust
cargo build --release
# 产物: target/release/vmlinux-to-elf
```

> 纯 `std`，无网络依赖，可在飞行模式下编译。release 构建峰值内存约 300 MB，
> 需要约 400 MB 空闲磁盘（`target/` 目录）。

### 3. 在 x86 机器上交叉编译出 arm64（给手机用）

不需要 gcc 交叉工具链——用 Rust 自带的 `rust-lld` 链接即可，
仓库里已经放好 `.cargo/config.toml`：

```bash
rustup target add aarch64-unknown-linux-musl
cargo build --release --target aarch64-unknown-linux-musl
# 产物: target/aarch64-unknown-linux-musl/release/vmlinux-to-elf
```

产物是 **musl 静态链接**的，`file` 显示 `statically linked`，
直接 `adb push` 或传到手机就能跑，不依赖 Termux 之外任何运行库：

```
ELF 64-bit LSB executable, ARM aarch64, statically linked, stripped   (448 KB)
```

没有 `PT_INTERP`、没有 dynamic section，一个 `.so` 都不依赖，所以也可以直接
`adb push` 到 `/data/local/tmp/` 裸跑（记得 `chmod 755`）：

```bash
adb push target/aarch64-unknown-linux-musl/release/vmlinux-to-elf /data/local/tmp/v2e
adb shell chmod 755 /data/local/tmp/v2e
adb shell /data/local/tmp/v2e /sdcard/boot.img /data/local/tmp/vmlinux.elf
```

### 如果编译失败

| 报错 | 原因 / 解决 |
|---|---|
| `linker 'cc' not found` / `unrecognized option '--fix-cortex-a53-843419'` | 交叉编译时用了本机 gcc。确认 `.cargo/config.toml` 里 `linker = "rust-lld"`，或设 `CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER=rust-lld` |
| `error: target 'aarch64-unknown-linux-musl' not found` | 忘了 `rustup target add` |
| `package requires rustc 1.70 or newer` | Termux 的 rust 太旧，`pkg upgrade rust` |

## 用法

```bash
# 直接从 boot.img 出 ELF（自动解包 + LZ4 解压 + 找符号 + 抽 BTF）
vmlinux-to-elf boot.img vmlinux.elf

# 顺便把 BTF 单独导出
vmlinux-to-elf boot.img vmlinux.elf --dump-btf kernel.btf

# 裸 Image（已手动解压过）
vmlinux-to-elf Image vmlinux.elf --no-android-boot

# 手上有现成的 stripped vmlinux（ET_EXEC）也可以直接喂，会按 PT_LOAD 重排
vmlinux-to-elf vmlinux vmlinux.sym.elf

# 只想要解压后的内核，不建 ELF？先 dump 再单独处理
vmlinux-to-elf boot.img out.elf --dump-kernel kernel.raw
```

完整选项：

```
--base-address <ADDR>   覆盖内核基址（默认自动推断）
--bss-size <SIZE>       覆盖 .bss 大小（默认从符号推断，退化到 16M）
--e-machine <NAME>      aarch64(默认) / x86_64 / arm / riscv ...
--btf-file <PATH>       用外部 .BTF 代替镜像内嵌的
--dump-btf <PATH>       导出 .BTF
--dump-kernel <PATH>    导出解压后的裸内核
--type <NAME[.FIELD]>   打印结构体布局；给 .FIELD 时只输出该字段偏移
--no-btf                不生成 .BTF section
--no-android-boot       把输入当裸内核，跳过 boot.img 解析
-v, --verbose           打印各表偏移等诊断信息
```

## 查询结构布局（`--type`）

`--type` 是读 `.BTF` 的入口，用来核对某个结构体在**这个内核里**的实际布局。
给完整名字输出整个结构，带 `.字段` 则只输出该字段的字节偏移：

```bash
# 完整布局（匿名嵌套结构会被摊平，偏移是真偏移）
vmlinux-to-elf boot.img vmlinux.elf --type cred
```

```text
# cred (size 0xb8, 27 members)
+0x0000  usage                          atomic_long_t
+0x0008  uid                            kuid_t
+0x000c  gid                            kgid_t
+0x0010  suid                           kuid_t
+0x0014  sgid                           kgid_t
+0x0018  euid                           kuid_t
+0x001c  egid                           kgid_t
+0x0020  fsuid                          kuid_t
+0x0024  fsgid                          kgid_t
+0x0030  cap_inheritable                kernel_cap_t
+0x0038  cap_permitted                  kernel_cap_t
+0x0040  cap_effective                  kernel_cap_t
+0x0080  security                       void *
+0x0088  user                           struct user_struct *
```

```bash
# 单字段：stdout 只有一个十六进制值，可直接喂给脚本
OFFSET=$(vmlinux-to-elf boot.img vmlinux.elf --type cred.uid 2>/dev/null)
echo $OFFSET          # 0x8（6.18）/ 0x4（6.1）
```

同一个结构在不同内核间会变。`cred` 在 6.1 是 `size 0xb0`、`uid +0x4`、
`cap_effective +0x38`；到 6.18 因为 `usage` 从 `atomic_t` 变成
`atomic_long_t`（4 字节变 8 字节），后面整排字段都后移了。所以偏移必须
现查，不能跨版本沿用。

任意结构体都能查，不必是内置清单：

```bash
# 完整布局（匿名嵌套结构会被摊平，偏移是真偏移）
vmlinux-to-elf boot.img vmlinux.elf --type socket

# 单字段，stdout 只有一个十六进制值，可直接喂给脚本
OFFSET=$(vmlinux-to-elf boot.img vmlinux.elf --type task_struct.cred 2>/dev/null)
echo $OFFSET          # 0x838
```

进度日志全部走 stderr，stdout 只有数据，因此可以安全地 `|` 或 `$( )`。

## 它到底干了什么

1. **拆 boot.img**：解析 `ANDROID!` 头，定位 kernel 段。厂商字段经常被写坏
   （本镜像 `header_size=0`、`ramdisk_size=0`），因此用魔数指纹 + 回退扫描，
   而不是盲信头部字段。
2. **解压**：识别 LZ4 legacy frame（`0x184C2102`），按 `[magic][u32 块长][块]`
   循环解块；识别 gzip 就地解压（自带 DEFLATE 解码器，含 CRC32/ISIZE 校验，
   见下文）。bzip2 / lzma / zstd 给出明确报错而不是静默失败。
3. **找回 kallsyms**：内核即使 strip 过也会保留压缩符号表。靠结构不变量依次定位
   `token_table` → `token_index` → `markers` → `names` → `num_syms` → `offsets`，
   不依赖固定偏移。
4. **还原 `.BTF`**：用刚恢复的 `__start_BTF` / `__stop_BTF` 精确夹取；
   没有这两个符号时退回校验 header + 扫魔数。
5. **写 ELF**：`.kernel`（`AX`）+ `.bss`（`NOBITS`）+ `.symtab` + `.strtab` + `.BTF`。
6. **解析 BTF**（仅 `--type` 时）：遍历类型表，跟随 typedef
   还原 `atomic_t` / `kuid_t` / `kernel_cap_t` 这类源码里的名字，数组长度从
   `btf_array.nelems` 取，匿名嵌套结构摊平后给出真实字节偏移。

### kallsyms 定位里几个容易踩的坑

- `kallsyms_markers` 只能给出 `kallsyms_names` 的**近似**位置，必须按 4 字节
  往回退，直到「首个 token 像符号类型」+「DP 计数 ≥ 256」+「`num_syms` 在
  前 276 字节内找得到」三条同时成立。回退时 DP 表可以增量复用，所以整体仍是线性的。
- base address 有两条路径：`relative_base < 首个 text 符号` 时用 `relative_base`
  对齐；否则（6.1 样本正是这种）退回 `首个 text 符号 & ~0x1FFF`。
- **Linux 6.4 把 `kallsyms_offsets` 从 `num_syms` 之前挪到了
  `kallsyms_token_index` 之后**，两个布局的扫描方向相反。只按旧布局从 `num_syms`
  往回找，会在 6.18 上把 names 前面的字节当成 `relative_base`，解出
  `0xa3632302000` 这种垃圾基址——而且**不会报错**。本实现从 `Linux version`
  banner 解析主次版本号，`>= 6.4` 时优先从 `token_index_end` 向后解析。
- 恢复出的基址必须做合理性校验：64 位内核的基址要么是 0，要么
  `>= 0xffff800000000000`，否则该锚点判为无效、换下一个候选。缺这一步，
  错误锚点会安静地产出一个看起来像地址的整数。
- banner 不保证在镜像前部：带 EFI stub 的大 Image 把 `Linux version` 放在
  **19.7 MB**（0x13c019e）处，只搜前 8 MiB 的版本检测会直接失效，连带
  6.4+ 分支也走不到。
- 光校验基址不够，还要校验**表本身**。链路上的两张表（`kallsyms_addresses`
  与 `kallsyms_offsets`）都是升序、无空洞、且每个值都是内核地址——真实
  kallsyms 都是这个形状。只验基址时，锚点滑进 arm64 指令流也能凑出
  `num_syms` 个「看起来还行」的字，基址仍然像个内核地址，于是安静地错下去。
  现在 `table_looks_sane()` 加了三道：非零 ≥ 95%、升序 ≥ 98%、跨度不超过
  镜像的 16 倍。

### 输入是 vmlinux ELF 时

`vmlinux` 是 `ET_EXEC`，`PT_LOAD` 的文件偏移和虚拟地址并不相等——x86_64 的
`.text` 常在文件偏移 `0x200000` 而 vaddr 是 `0xffffffff81000000`，arm64 也常有
`0x10000` 的错位。把整个文件当裸镜像平铺，就等于凭空整体位移这么多：符号地址
仍然是对的（kallsyms 存绝对值），但按地址反汇编会读到错的字节，经常是一片零。

所以输入是 ELF 时先按 `p_vaddr - base` 把各段重新铺一遍（等价于
`objcopy -O binary` 的结果），段间空洞补零，再往下走原来的流程。把 6.1 样本的 raw 内核包成 `p_offset=0x200000` 的 `ET_EXEC` 复现，同一个符号地址：

```
commit_creds = 0xffffffc0083fcf28
平铺后该处字节   688940b9   ← 错的指令
重排后字节       3f2303d5   ← paciasp，函数序言
```

重排后输出的 ELF 与直接喂 raw 内核逐字节相同（SHA1 `9abc707a…`）。

另外，如果输入自带 `.symtab`（没 strip 过的 vmlinux），工具会提示一句——那种
文件本来就有符号，直接拿去用就行，不需要重建。

### 未重定位的 vmlinux

部分厂商直接把链接产物 dump 出来，地址表还是全 0，真实地址要靠
`R_AARCH64_RELATIVE` 回填。本工具会自动处理，两个细节值得记：

- 对 vmlinux 而言基址（load bias）为 0，所以一条相对重定位的结果就是
  `*r_offset = r_addend`。`r_addend` 读成 `i64` 是个负数（本例
  `-0x7ff8000000`），但按 `u64` 看它就是最终内核地址
  `0xffffff8008000000`——再往上加基址就重复计算了。
- 基址不能从**最小** `r_offset` 反推。`.rela.dyn` 只重写 `.data` 里的指针，
  最小 `r_offset` 落在 `.text` 之后（本例 `0xffffff80096ab000`，比基址高
  22 MB），按它对齐会得到 `0xffffff8009800000` 这种错值。可用的约束是
  **最大** `r_offset` 贴着文件末尾：`align_up(max(r_offset) - img.len(), 512K)`
  在本例正好给出 `0xffffff8008080000`。候选值按 512 KiB 步长向上试探，
  哪个能让 kallsyms 解析成功就用哪个。

## 验证：三个真实样本

都是量产 Android 内核；前两个开 `CONFIG_DEBUG_INFO_BTF=y`，第三个是 4.14 时代的
MTK 内核（那时还没有 BTF，且镜像是未重定位的 vmlinux）。

| 项 | 6.1.134-android14 | 6.18.21-android17 | 4.14.186+ (MTK) |
|---|---|---|---|
| boot.img 大小 | 64 MiB | 96 MiB | 32 MiB |
| kernel payload | LZ4 legacy，解压后 35,633,664 B | **未压缩** arm64 Image，43,207,168 B | **gzip**，解压后 48,947,200 B |
| 重定位 | 不需要 | 不需要 | 248,570 条 `R_AARCH64_RELATIVE` |
| 符号数 | 110,432 | 144,226 | 97,984 |
| base address | `0xffffffc008000000` | `0xffffffc080000000` | `0xffffff8008080000` |
| `.BTF` | 0x1631124，5,804,520 B | 0x1b4c000，6,986,821 B | 无 |
| BTF 类型数 | 134,796 | 168,901 | — |
| `.bss` | 0x1b4000 | 0xab000 | 0x1000000 |
| 输出 ELF | 40,938,232 B | 50,419,528 B | 55,137,072 B |
| ELF SHA1 | `9abc707ad500bfd265b82f436e71238ef828157c` | `597d0ecd140287f3bda94f489adfe741fa68cbb4` | — |
| 耗时（本机） | 0.35 s | 0.39 s | 1.01 s |

第三例的 `kallsyms_addresses` 在重定位前全为 0；回填后首个 `text` 符号
`0xffffff8008081000`，与 `base + 0x1000` 吻合。符号表与原 Python 版逐行比对
97,985 条 `readelf -sW` 输出**无差异**。

6.1 样本的关键符号：

```
commit_creds          0xffffffc0083fcf28
prepare_kernel_cred   0xffffffc0089335f8
init_task             0xffffffc00a01fbc0
init_cred             0xffffffc00a032028
modprobe_path         0xffffffc00a032958
```

闭环核对（用 BTF 里的 `task_struct.cred = +0x838` 去读内核内存）：

```
init_task+0x830 (real_cred) -> 0xffffffc00a032028  [== init_cred]
init_task+0x838 (cred)      -> 0xffffffc00a032028  [== init_cred]
init_cred.usage=4 uid=0 gid=0
```

`commit_creds` 处字节为 `3f 23 03 d5` = `paciasp`，说明地址落在真实函数入口。

## 已知限制

- 压缩格式解 **LZ4 legacy**（Android boot.img 常用的那种）和 **gzip**（MTK 常用）。
  zstd / xz / bzip2 / lzop 会被签名识别并直接报错，提示先解压再配
  `--no-android-boot` 使用，不会静默地把压缩流当成裸内核去扫 kallsyms。
  gzip 是内置的小型 DEFLATE 解码器（约 400 行），不依赖 `flate2` 也不调
  `gunzip`，单文件静态二进制的承诺仍然成立。
- 只生成 64 位 ELF。32 位内核的 kallsyms 表能解，但输出 ELF 未适配。
- 不恢复 `.debug_*`：内核镜像里本来就没有。`objcopy -O binary` 只搬 `SHF_ALLOC`
  段，DWARF 节在生成 Image 时就被丢弃了——想要调试信息只能用带 vmlinux 的构建产物。
- 若目标内核 `CONFIG_KALLSYMS_ALL=n`，`init_cred` 这类纯数据符号不会进符号表。

## 许可

GPL-3.0-or-later，与原项目一致。
