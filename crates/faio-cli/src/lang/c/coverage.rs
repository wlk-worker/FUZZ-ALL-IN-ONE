//! C/C++ 的覆盖率准备：产出 `(profdata, 插桩二进制)` 给 `coverage_cmd` 复用。
//!
//! 为什么不能复用 Rust 那条路：`COVERAGE_SCRIPT` 与 `coverage_cmd` 的 Cargo 分支
//! 有 6 处 Rust 假设（`cargo fuzz coverage`、`fuzz/coverage/*/coverage.profdata`、
//! `target/*/release/<T>` 候选、`rustfilt`、`<src>/src/` 前缀、`harness_<id>` 命名）。
//!
//! 但**下游是通用的**：`llvm-cov export -format=text` + `faio_cov::profile::parse_export`
//! 对 C 完全适用。所以这里只负责"把 profdata 和二进制弄出来"，其余交给原路径。
//!
//! 源文件清单的推导：不要求 build.sh 提供——直接从 `build/*.o` 的 basename 反推
//! （`adler32.o` → `adler32.c`）。这样任何遵守"产物进 build/"的项目都能用。

use std::path::{Path, PathBuf};

/// 覆盖率插桩的编译参数。
///
/// `-gline-tables-only` **不省 `llvm-cov export` 的内存**（2026-11-25 实测：398 TU 的
/// 二进制 `-g` 时峰值 8.87 GB、只留行表 9.89 GB，两者同一量级 —— 内存由**分支站点数**
/// 决定，不是 DWARF）。保留它是为了产物更小：二进制 259 MB → 212 MB、`cov/*.o` 少一半，
/// 单轮磁盘占用按 GB 计。文件/行/列来自 `-fcoverage-mapping` 的 covmap 段，够用。
const COV_CFLAGS: &[&str] = &[
    "-gline-tables-only",
    "-O1",
    "-fprofile-instr-generate",
    "-fcoverage-mapping",
];

/// 在源码树里找 `<stem>.c` / `<stem>.cc` / `<stem>.cpp`。
///
/// 不能假设源文件就在 `<src>/<stem>.c`：expat 的解析器源码在 `lib/`，
/// zlib 在根目录，很多库在 `src/` 或 `core/`。以前写死 `<src>/<stem>.c`
/// 会让插桩构建直接失败（2026-11-13 expat 冒烟实测）。
pub fn find_source(src: &Path, stem: &str) -> Option<PathBuf> {
    // 先试常见位置，再下探两层。
    for sub in ["", "lib", "src", "core", "src/lib"] {
        for ext in ["c", "cc", "cpp"] {
            let p = if sub.is_empty() {
                src.join(format!("{stem}.{ext}"))
            } else {
                src.join(sub).join(format!("{stem}.{ext}"))
            };
            if p.is_file() {
                return Some(p);
            }
        }
    }
    fn walk(dir: &Path, stem: &str, depth: u8) -> Option<PathBuf> {
        let rd = std::fs::read_dir(dir).ok()?;
        for e in rd.flatten() {
            let p = e.path();
            if p.is_dir() {
                if depth > 0 {
                    let name = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
                    if !matches!(name, "target" | ".git" | "node_modules" | "tests") {
                        if let Some(f) = walk(&p, stem, depth - 1) {
                            return Some(f);
                        }
                    }
                }
            } else {
                let file_stem = p.file_stem().and_then(|s| s.to_str()).unwrap_or("");
                let ext = p.extension().and_then(|s| s.to_str()).unwrap_or("");
                if file_stem == stem && matches!(ext, "c" | "cc" | "cpp") {
                    return Some(p);
                }
            }
        }
        None
    }
    // 深度 6：harfbuzz 的 VARC.cc 在 src/OT/Var/VARC/ 下（3 层），
    // 深度 2 会让这类 TU 被静默跳过 → 覆盖率链接失败（undefined reference）。
    walk(src, stem, 6)
}

/// 把 `box.cc` / `box.c` / `box.cpp` 归一成 `box`。
///
/// CMake/Ninja 的产物是 `<src>.o`（如 `box.cc.o`），`file_stem()` 只去掉 `.o`，
/// 所以还要再剥一层源扩展名才能和"源文件名（不含扩展名）"对齐。
/// 扩展名归一（**全项目一份实现**：`faio_agents::lang::c::build_heal::normalize_obj_stem`）。
fn normalize_stem(stem: &str) -> &str {
    faio_agents::lang::c::build_heal::normalize_obj_stem(stem)
}

/// `build/*.o` → 源文件名（不含扩展名），排序稳定（实现见 `faio_agents::build_heal`）。
pub fn object_stems(build_dir: &Path) -> Vec<String> {
    faio_agents::lang::c::build_heal::object_stems(build_dir)
}

/// 从 `build/*.a` 的**归档成员名**反推 TU 清单（`object_stems` 的回退）。
///
/// 为什么必须（2026-11-21 某 C/C++ 媒体库 v14 实测）：`build/<stem>.o` 是 build.sh 自己
/// 从 CMake 对象目录拷出来的，而那个目录布局**是目标专有的**：
///   - harfbuzz/jq：`<build>/CMakeFiles/<target>.dir/`
///   - 某 C/C++ 媒体库：`<build>/某 C/C++ 媒体库/CMakeFiles/<target>.dir/`（目标在子目录）
/// Builder 按第一种写死，第二种就 `exported 0 object files` →
/// `object_stems` 空 → 覆盖率整槽跳过（v14 三轮都这样，一个数都没拿到）。
///
/// 归档成员名是**链接进静态库的那批对象**，与"真实构建产出"完全等价，
/// 且不需要知道目标布局：`ar t 某 C/C++ 媒体库.a` → `box.cc.o` → `box`。
pub fn archive_source_stems(build_dir: &Path) -> Vec<String> {
    faio_agents::lang::c::build_heal::archive_source_stems(build_dir)
}

/// 读 `build/facts.json`。缺失或解析失败返回 `None`（调用方要显式告警）。
pub fn load_facts(src: &Path) -> Option<faio_core::BuildFacts> {
    let p = src.join("build").join("facts.json");
    let text = std::fs::read_to_string(&p).ok()?;
    serde_json::from_str::<faio_core::BuildFacts>(&text).ok()
}

/// 从 `build/facts.json` 读 include / define（没有就只给源根）。

/// 单参数 shell 引用。
///
/// **必须做**（2026-11-20 评审残留 1）：解析时按引号拆开了，发射时却用
/// `argv.join(" ")` —— 源码路径含空格时（如 `/mnt/c/.../新建文件夹 (2)`）
/// 会被 shell 再次按空格切开 → 编译失败。
/// 只对确实需要的参数加单引号，保持可读性。
fn shq(a: &str) -> String {
    let need = a.is_empty()
        || a.chars()
            .any(|c| c.is_whitespace() || matches!(c, '\'' | '"' | '$' | '`' | '\\' | '&' | '|' | ';' | '(' | ')' | '<' | '>' | '*' | '?' | '[' | ']' | '{' | '}' | '!' | '#' | '~'));
    if !need {
        return a.to_string();
    }
    // 单引号内的单引号要写成 '\''
    format!("'{}'", a.replace('\'', "'\\''"))
}

/// 引号感知的命令行拆分（替代 `split_whitespace`）。
///
/// 为什么必须（2026-11-20 评审 P2）：db 的 `command` 字段里可能出现
/// `-DNAME="a b"` 或路径带空格；`split_whitespace()` 会拆成两个参数 →
/// 宏值错、源文件路径断 → 编译失败或编错文件。
/// 支持 `"..."`、`'...'` 与反斜杠转义（够覆盖 CMake/Ninja 生成的形态）。
pub fn split_command_line(cmd: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut quote: Option<char> = None;
    let mut esc = false;
    let mut has = false;
    for ch in cmd.chars() {
        if esc {
            cur.push(ch);
            esc = false;
            has = true;
            continue;
        }
        match quote {
            Some(q) => {
                if ch == '\\' {
                    esc = true;
                } else if ch == q {
                    quote = None;
                } else {
                    cur.push(ch);
                }
                has = true;
            }
            None => match ch {
                '\\' => esc = true,
                '"' | '\'' => {
                    quote = Some(ch);
                    has = true;
                }
                c if c.is_whitespace() => {
                    if has {
                        out.push(std::mem::take(&mut cur));
                        has = false;
                    }
                }
                c => {
                    cur.push(c);
                    has = true;
                }
            },
        }
    }
    if has {
        out.push(cur);
    }
    out
}

/// 这一条 argv 元素是不是"编译器 driver"（需要从 db 行首剥掉）。
///
/// 评审 P2：原来只认 `contains("clang")/contains("gcc")/ends_with("++")`，
/// 于是 `cc`、`c++`、`zig cc` 不被识别 → 行首残留 driver →
/// 变成 `clang cc -c ...` 直接失败。改按 **basename** 精确匹配。
fn is_driver(a: &str) -> bool {
    let base = std::path::Path::new(a)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(a);
    matches!(
        base,
        "cc" | "c++" | "gcc" | "g++" | "clang" | "clang++"
            | "zig" | "xcrun" | "tcc" | "icx" | "icpx"
    ) || base.starts_with("clang")
        || base.starts_with("gcc")
        || base.starts_with("g++")
}

/// 从 `compile_commands.json` 里找出某个 stem 对应的编译条目。
///
/// **为什么必须用它而不是 `facts.json`**（2026-11-20 根因）：
/// `facts.json` 在契约上是**给 harness 用的**（只有 public `-I`/`-D`，
/// v3 的 build.sh 注释明写 "private HAVE_* macros are baked into the .a"）。
/// 而覆盖率要重建**整个库**，缺 per-TU 私有宏就会出现：
///   `init.cc` 的 `error_dlopen` 被 `#if ENABLE_PLUGIN_LOADING` 编掉，
///   `plugins_unix.cc` 却无条件引用它 → `undefined reference` → 4 个槽位全 skip。
///
/// 查找顺序（CMake 项目现成可用，非 CMake 由 build.sh 落盘）：
///   1. `$FAIO_COV_COMPILE_COMMANDS`
///   2. `build/compile_commands.json`
///   3. `build/*/compile_commands.json`（CMake 目录名由 Builder 自选，如 cmake-build）
///   4. `src/compile_commands.json`
pub fn discover_compile_db(src: &std::path::Path) -> Option<std::path::PathBuf> {
    if let Ok(p) = std::env::var("FAIO_COV_COMPILE_COMMANDS") {
        let p = std::path::PathBuf::from(p);
        if p.is_file() {
            return Some(p);
        }
    }
    // **空 db 不算数**（2026-11-21 实测）：Builder 的 build.sh 会把 cmake 的
    // compile_commands.json 过滤后写到 `build/compile_commands.json`，
    // 但过滤逻辑有 bug（对象名 `<stem>.cc.o` 与期望的 `<stem>.o` 不匹配）
    // → 写出 `[]`（2 字节）。而这里"找到文件就返回" → 拿到空 db
    // → `plan_from_compile_db` 返回 None → 退回 fallback → 缺私有宏 → 覆盖率挂。
    // 现在：解析后为空就继续找下一个候选。
    let is_nonempty_db = |p: &std::path::Path| -> bool {
        std::fs::read_to_string(p)
            .ok()
            .and_then(|s| serde_json::from_str::<Vec<serde_json::Value>>(&s).ok())
            .map(|v| !v.is_empty())
            .unwrap_or(false)
    };
    let direct = src.join("build").join("compile_commands.json");
    if direct.is_file() && is_nonempty_db(&direct) {
        return Some(direct);
    }
    if let Ok(rd) = std::fs::read_dir(src.join("build")) {
        let mut cands: Vec<std::path::PathBuf> = rd
            .flatten()
            .map(|e| e.path().join("compile_commands.json"))
            .filter(|p| p.is_file() && is_nonempty_db(p))
            .collect();
        cands.sort();
        if let Some(p) = cands.into_iter().next() {
            return Some(p);
        }
    }
    let top = src.join("compile_commands.json");
    if top.is_file() {
        return Some(top);
    }
    None
}

/// 一个 TU 的覆盖率编译计划。
#[derive(Debug, Clone)]
pub struct CovUnit {
    pub stem: String,
    pub workdir: std::path::PathBuf,
    pub source: std::path::PathBuf,
    /// 已剥离 `-o`/`-M*` 与旧覆盖率 flags，**其余原样**（含 -D/-I/-std/-fPIC/-fvisibility）。
    pub argv: Vec<String>,
}

/// `arg` 是否是本 TU 的源文件（绝对路径或与 `src_file` 的 basename 相同）。
fn is_the_source(arg: &str, src_file: &str) -> bool {
    let a = arg.trim_matches('"');
    if a == src_file {
        return true;
    }
    let src = std::path::Path::new(src_file);
    let src_name = src.file_name().and_then(|n| n.to_str()).unwrap_or("");
    std::path::Path::new(a)
        .file_name()
        .and_then(|n| n.to_str())
        .map(|n| n == src_name)
        .unwrap_or(false)
}

/// 该选项是否**要求下一个 argv 元素作为取值**（分离式写法）。
///
/// 2026-11-25 P0-1：清理 argv 时必须知道 arity，否则"丢裸位置参数"会把 `-I`/`-D`
/// 的值当成垃圾丢掉，留下悬空选项（clang 随后把真实参数当 include 路径）。
/// 这里只列**分离形式**的选项；融合形式（`-I/path`、`-DFOO=1`、`--sysroot=/x`）
/// 本来就是一个 token，不进本表。未知选项一律按"不取值"处理——GNU 长选项
/// 几乎都用 `=` 带值，误判成取值反而会吃掉后面的真实参数。
fn option_takes_value(opt: &str) -> bool {
    matches!(
        opt,
        "-I"
            | "-D"
            | "-U"
            | "-include"
            | "-imacros"
            | "-isystem"
            | "-iquote"
            | "-idirafter"
            | "-iprefix"
            | "-iwithprefix"
            | "-iwithprefixbefore"
            | "-isysroot"
            | "-iframework"
            | "-F"
            | "-x"
            | "-arch"
            | "-target"
            | "-mllvm"
            | "-Xclang"
            | "-Xpreprocessor"
            | "-Xassembler"
            | "-Xlinker"
            | "-T"
            | "-u"
            | "-z"
            | "-e"
            | "-L"
            | "-l"
            | "-B"
            | "-b"
            | "-V"
            | "-G"
            | "-A"
            | "-aux-info"
            | "-dumpbase"
            | "-dumpdir"
            | "-specs"
            | "-wrapper"
            | "--sysroot"
            | "--target"
            | "--param"
            | "--include"
            | "--imacros"
            | "--gcc-toolchain"
            | "--prefix"
            | "--specs"
            | "--stdlib"
    )
}
/// 从 db 里抽 stem → (workdir, source, argv)。
///
/// 只保留**真实构建也产出过的** stem（`object_stems` 给的集合），
/// 两边取交集：db 多出来的是被宏关掉的，build 多出来的是真实"缺 TU"（要 WARN）。
pub fn plan_from_compile_db(
    db: &std::path::Path,
    stems: &[String],
) -> Option<Vec<CovUnit>> {
    let text = std::fs::read_to_string(db).ok()?;
    let arr: Vec<serde_json::Value> = serde_json::from_str(&text).ok()?;
    let mut out: Vec<CovUnit> = Vec::new();
    // TU 守恒（评审 P1）：db 里有、build/*.o 里没有的 stem 要计数并 WARN，
    // 否则覆盖率分母会静默缩水 —— 这正是 capability_report 想防的同一类事。
    let mut dropped_due_to_missing_o = 0usize;
    let mut dropped_not_compile_step = 0usize;
    let mut dropped_positional = 0usize;
    for e in arr {
        let workdir = e
            .get("directory")
            .and_then(|x| x.as_str())
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|| std::path::PathBuf::from("."));
        // argv：优先 arguments 数组，其次拆 command
        let mut argv: Vec<String> = if let Some(args) = e.get("arguments").and_then(|x| x.as_array()) {
            args.iter()
                .filter_map(|v| v.as_str().map(|s| s.to_string()))
                .collect()
        } else if let Some(cmd) = e.get("command").and_then(|x| x.as_str()) {
            // 引号感知（评审 P2）：`-DNAME="a b"`、带空格的路径不会被拆坏
            split_command_line(cmd)
        } else {
            continue;
        };
        // **只接受"编译步"**（2026-11-25 实测 P0）：db 里混进了链接步
        // （argv 形如 `clang /path/src/src -I… -o gpac`），旧实现把它当 TU：
        //   - 没有 `-c` → clang 把输入当链接输入；
        //   - 我们又追加 `-o '<cov>/<stem>.o'` → 多输入/重复 -o 冲突；
        //   - `set -eu` 下脚本整体中止 → 每个 harness 插桩构建失败（status=123）
        //   - → coverage 连续多轮 null → guidance=0 → 精英按裸 edges 选 → 方向坍缩。
        // 编译步一定带 `-c`；链接步没有。
        if !argv.iter().any(|a| a == "-c") {
            dropped_not_compile_step += 1;
            continue;
        }
        // **源文件从 argv 里反推**（2026-11-23 某 C 多媒体库实测）：有些构建系统产出的
        // compile_commands.json **没有 `file` 字段**（某 C 多媒体库 就是：只有 arguments），
        // 旧实现按 `file` 取 stem → 全部 `continue` → 计划为空 → 静默退回 facts 口径
        // → 缺私有宏 → 编译失败，而日志只说"db 与 build/*.o 不同源"。
        let file_field = e.get("file").and_then(|x| x.as_str()).unwrap_or("");
        let src_file: String = if !file_field.is_empty() {
            file_field.to_string()
        } else {
            argv.iter()
                .rev()
                .find(|a| {
                    let a = a.trim_matches('"');
                    a.ends_with(".c") || a.ends_with(".cc") || a.ends_with(".cpp")
                })
                .map(|a| a.trim_matches('"').to_string())
                .unwrap_or_default()
        };
        let Some(stem) = std::path::Path::new(&src_file)
            .file_stem()
            .and_then(|s| s.to_str())
            .map(|s| normalize_stem(s).to_string())
        else {
            continue;
        };
        if !stems.iter().any(|s| s == &stem) {
            // 真实构建没编这个 TU（被 WITH_*=OFF 关掉）——不该进分母，但要记数
            dropped_due_to_missing_o += 1;
            continue;
        }
        // 丢弃：编译器本身、`-o` 及其值、依赖生成、旧覆盖率 flags；但**必须保留每个
        // 选项自己的取值**。
        //
        // 2026-11-25 P0-1（专家复核）：旧实现是"裸位置参数 != 本 TU 源文件 → 丢"，
        // 于是双段选项的值（`-I <dir>` / `-D NAME` / `-include <hdr>` / `-isystem <dir>`）
        // 被一起丢掉，留下悬空的 `-I` —— 融合式 `-I/path` 侥幸没事，分离式写法会让
        // clang 把下一个参数当成 include 路径，整批 TU 报"自己的头文件找不到"。
        // 现在按**选项 arity** 走状态机：带值选项与它的值成对保留。
        let mut cleaned: Vec<String> = Vec::new();
        let mut idx = 0usize;
        while idx < argv.len() {
            let a = argv[idx].clone();
            // ① 连值一起丢弃：`-o` / `-MF` / `-MT` / `-MQ` / `-MJ`
            if matches!(a.as_str(), "-o" | "-MT" | "-MF" | "-MQ" | "-MJ") {
                idx += 2;
                continue;
            }
            // ② 融合形式丢弃：`-ofoo` / `-MFfoo` / `-MTfoo` / `-MQfoo` / `-MJfoo`
            if a.starts_with("-o") && a.len() > 2 {
                idx += 1;
                continue;
            }
            if ["-MF", "-MT", "-MQ", "-MJ"].iter().any(|p| a.starts_with(p)) {
                idx += 1;
                continue;
            }
            // ③ 无参 flag：`-MD`/`-MMD`（原来当带参 → 吃掉下一个真实参数）、
            //    依赖模式 `-M`/`-MM`、旧覆盖率 flags
            if matches!(a.as_str(), "-MD" | "-MMD" | "-M" | "-MM")
                || a.starts_with("-fprofile-instr-generate")
                || a.starts_with("-fcoverage-mapping")
            {
                idx += 1;
                continue;
            }
            // ④ 带值选项：选项与值成对保留（否则 `-I` 会吞掉后面的真实参数）
            if a.starts_with('-') && !a.contains('=') && option_takes_value(&a) {
                cleaned.push(a);
                if let Some(v) = argv.get(idx + 1) {
                    cleaned.push(v.clone());
                }
                idx += 2;
                continue;
            }
            // ⑤ 其余选项原样保留（**`-c` 绝不能丢**：2026-11-20 评审 P0，
            //    丢掉它 clang 进入链接模式 → `undefined reference` → 4 槽位全 skip）
            if a.starts_with('-') {
                cleaned.push(a);
                idx += 1;
                continue;
            }
            // ⑥ 裸位置参数：只保留**本 TU 的源文件**。个别条目把工作目录
            //    （`/path/src/src`）当位置参数带上，`-c` + 单个 `-o` 下 clang 判
            //    "多个输出文件" → `set -eu` 中止整份插桩脚本。
            if is_the_source(&a, &src_file) {
                cleaned.push(a);
            } else {
                dropped_positional += 1;
            }
            idx += 1;
        }
        // 去掉开头的编译器 driver（评审 P2：按 basename 精确识别，
        // 兼容 `cc`/`c++`/`zig cc`/`xcrun`）
        while !cleaned.is_empty() && is_driver(&cleaned[0]) {
            cleaned.remove(0);
        }
        out.push(CovUnit {
            stem,
            workdir,
            source: std::path::PathBuf::from(&src_file),
            argv: cleaned,
        });
    }
    if out.is_empty() {
        return None;
    }
    out.sort_by(|a, b| a.stem.cmp(&b.stem));
    // 守恒校验：rebuilt + dropped 应当覆盖 db 里的全部 TU
    if dropped_not_compile_step > 0 {
        tracing::warn!(
            dropped = dropped_not_compile_step,
            "覆盖率：compile_commands 里有链接步（无 -c）被跳过 —— 它们不是 TU"
        );
    }
    if dropped_due_to_missing_o > 0 {
        tracing::warn!(
            dropped = dropped_due_to_missing_o,
            rebuilt = out.len(),
            "覆盖率：db 里有 {dropped_due_to_missing_o} 个 TU 在 build/*.o 中不存在（应是被 WITH_*=OFF 关掉）——它们不进分母"
        );
    }
    if dropped_positional > 0 {
        tracing::debug!(
            dropped = dropped_positional,
            "覆盖率：丢弃了不属于任何选项的裸位置参数（工作目录等）"
        );
    }
    Some(out)
}

/// 把"构建里确实编了、但 `compile_commands.json` 里没有"的 TU 补进计划（best-effort）。
///
/// 2026-11-25 P1-2（专家在真实 gpac 树上复算）：`src/quickjs` 磁盘上有 6 个 `.o`，
/// db 只覆盖 2 个 TU —— `cutils.c` / `dtoa.c` / `libregexp.c` / `libunicode.c` 由
/// 子目录构建产出，CMake 没把它们写进 db。缺了这 4 个 TU，`dtoa.c:102` 这类崩溃站点
/// **永远没有分母**（覆盖率里它不存在，于是"打到没打到"不可判）。
///
/// 判据只用"同目录下躺着 `<stem>.o`"这一条：那就是真实构建编过它的证据。
/// 命令行是**克隆同目录最近的一条 db 记录**、只换源文件与 workdir —— 同目录的
/// include/宏通常一致；克隆不到同目录时退到"路径公共前缀最长"的那条。
///
/// 返回 `(补充的单元, 这些单元里需要"编译失败不中止整份脚本"的 stem 列表)`。
pub fn merge_extra_tus(src: &Path, units: &[CovUnit]) -> (Vec<CovUnit>, Vec<String>) {
    const MAX_EXTRA: usize = 64;
    use std::collections::BTreeSet;
    let have: BTreeSet<String> = units.iter().map(|u| u.stem.clone()).collect();
    let mut found: Vec<(std::path::PathBuf, std::path::PathBuf)> = Vec::new();
    let mut stack: Vec<(std::path::PathBuf, usize)> = vec![(src.to_path_buf(), 0)];
    while let Some((dir, depth)) = stack.pop() {
        if depth > 6 || found.len() >= MAX_EXTRA {
            continue;
        }
        let Ok(rd) = std::fs::read_dir(&dir) else {
            continue;
        };
        for e in rd.flatten() {
            let p = e.path();
            let name = e.file_name().to_string_lossy().into_owned();
            if p.is_dir() {
                if name == "build" || name == "cov" || name.starts_with('.') {
                    continue;
                }
                stack.push((p, depth + 1));
                continue;
            }
            let Some(stem) = name.strip_suffix(".o") else {
                continue;
            };
            let stem = normalize_stem(stem);
            if have.contains(stem) {
                continue;
            }
            for ext in ["c", "cc", "cpp", "cxx"] {
                let s = p.with_file_name(format!("{stem}.{ext}"));
                if s.is_file() {
                    found.push((p.clone(), s));
                    break;
                }
            }
        }
    }
    found.sort();
    found.dedup();

    let mut out: Vec<CovUnit> = Vec::new();
    let mut synth: Vec<String> = Vec::new();
    for (_obj, source) in found {
        let Some(stem) = source
            .file_stem()
            .and_then(|s| s.to_str())
            .map(|s| normalize_stem(s).to_string())
        else {
            continue;
        };
        if have.contains(&stem) || synth.contains(&stem) {
            continue;
        }
        let Some(tpl) = pick_template(units, &source) else {
            continue;
        };
        let src_s = source.display().to_string();
        let tpl_s = tpl.source.display().to_string();
        let mut argv: Vec<String> = tpl
            .argv
            .iter()
            .map(|a| {
                if is_the_source(a, &tpl_s) {
                    src_s.clone()
                } else {
                    a.clone()
                }
            })
            .collect();
        if !argv.iter().any(|a| a == &src_s) {
            argv.push(src_s.clone());
        }
        out.push(CovUnit {
            stem: stem.clone(),
            workdir: source.parent().unwrap_or(src).to_path_buf(),
            source,
            argv,
        });
        synth.push(stem);
        if out.len() >= MAX_EXTRA {
            break;
        }
    }
    (out, synth)
}

/// 给合成 TU 挑一条模板命令行：同目录优先，其次路径公共前缀最长。
fn pick_template<'a>(units: &'a [CovUnit], source: &Path) -> Option<&'a CovUnit> {
    if let Some(want) = source.parent() {
        if let Some(u) = units.iter().find(|u| u.source.parent() == Some(want)) {
            return Some(u);
        }
    }
    units.iter().max_by_key(|u| common_prefix_len(&u.source, source))
}

fn common_prefix_len(a: &Path, b: &Path) -> usize {
    a.components()
        .zip(b.components())
        .take_while(|(x, y)| x == y)
        .count()
}

/// 从一组 argv 里收集 `-fsanitize=` 里的集合（链接行要用）。
pub fn collect_sanitizers(units: &[CovUnit]) -> std::collections::BTreeSet<String> {
    let mut set = std::collections::BTreeSet::new();
    for u in units {
        for a in &u.argv {
            if let Some(rest) = a.strip_prefix("-fsanitize=") {
                for s in rest.split(',') {
                    if !s.trim().is_empty() {
                        set.insert(s.trim().to_string());
                    }
                }
            }
        }
    }
    set
}

pub fn facts_include_args(src: &Path) -> Vec<String> {
    if let Some(f) = load_facts(src) {
        if !f.include_dirs.is_empty() {
            // **不能直接把 compile_args() 拿来用**：里面含 `-std=c11` 这类语言标准，
            // 而覆盖率的 TU 可能全是 C++（某 C/C++ 媒体库 的 96 个 .cc）。
            // 实际后果（2026-11-18 实测）：clang 按扩展名把 .cc 当 C++，
            // `-std=c11` 直接非法 → 第一个 TU 就失败 → 96 个一个都没编成
            // → libcov.a 不存在 → 4 个槽位 coverage 全失败 → 轮次反复重试。
            // 所以这里只保留 include 与 define，语言标准由 std_for_extension 按扩展名给。
            let mut out: Vec<String> = Vec::new();
            for inc in &f.include_dirs {
                out.push(format!("-I{}", inc.display()));
            }
            for d in &f.defines {
                // defines 是 (名字, 值) 元组：值为空时只写 -DNAME
                if d.1.is_empty() {
                    out.push(format!("-D{}", d.0));
                } else {
                    out.push(format!("-D{}={}", d.0, d.1));
                }
            }
            if !out.is_empty() {
                return out;
            }
        }
    }
    vec![format!("-I{}", src.display())]
}

/// 按源文件扩展名选语言标准（`.c` → C11，`.cc/.cpp/.cxx` → C++20）。
///
/// 为什么必须按扩展名：一个项目里可能混着 C 和 C++（覆盖率要编全部 TU），
/// 而 `-std=c11` 对 `.cc` 是非法参数、`-std=c++20` 对 `.c` 会触发 C++ 方言。
pub fn std_for_extension(srcfile: &Path) -> &'static str {
    match srcfile.extension().and_then(|s| s.to_str()) {
        Some("c") => "-std=c11",
        _ => "-std=c++20",
    }
}


/// 为单个 harness 准备覆盖率产物；失败返回 `None`（调用方跳过该槽位）。
///
/// 成功返回 `(profdata, 插桩二进制)`，与 Rust 分支同一形状，
/// 后续 `llvm-cov export` + `parse_export` 完全复用。
pub async fn prepare(
    src: &Path,
    cov_root: &Path,
    id: &str,
    corpus: &Path,
    compiler: &Path,
    runner: &dyn faio_agents::tool::CommandRunner,
) -> Option<(PathBuf, PathBuf)> {
    use faio_agents::tool::ShellSpec;

    let build_dir = src.join("build");
    let mut stems = object_stems(&build_dir);
    if stems.is_empty() {
        // 回退到静态库成员名：见 `archive_source_stems` 的注释（v14 实测）。
        stems = archive_source_stems(&build_dir);
        if !stems.is_empty() {
            tracing::warn!(
                harness = %id,
                stems = stems.len(),
                "覆盖率：build/ 下没有 .o，改用静态库成员名推导 TU 清单"
            );
        }
    }
    if stems.is_empty() {
        tracing::warn!(
            harness = %id,
            "覆盖率跳过：build/ 下既没有 .o 也没有 .a，推导不出源文件清单"
        );
        return None;
    }
    let inc = facts_include_args(src);
    // facts.json 缺失时不能静默链下去：链接行会缺 -lz/-lexpat 之类，
    // 症状是「某个 harness 莫名插桩构建失败」，极难反推。
    let facts = load_facts(src);
    if facts.is_none() {
        tracing::warn!(
            harness = %id,
            path = %src.join("build/facts.json").display(),
            "覆盖率：读不到 facts.json，链接参数只能用空值（大概率会链接失败）"
        );
    }
    // **覆盖率链接行必须带上静态库**（2026-11-22 v16 实测，通用缺陷）：
    // 依赖被改成"从源码编出的 .a"之后，`facts.link_flags` 里只有 `-lz -lm …`，
    // 静态库只存在于 `facts.libs`。只拼 link_flags → 链接行缺 libde265.a 等 →
    // `undefined reference to de265_get_bits_per_pixel` → **4 个槽位覆盖率全失败**
    // → 本轮 coverage null/degraded、无 guidance、下一轮回到盲飞。
    //
    // 顺序要求：静态库必须在 `-lXXX` 之前（链接器按出现顺序解析未定义符号）。
    // 悬空软链的修复仍由 render_cov_script 里的那个链接点负责
    // （链接点必须恰好一次，见 `every_link_site_repairs_dangling_symlinks`）。
    let link_flags: Vec<String> = match facts {
        Some(f) => {
            let mut v: Vec<String> = f.libs.iter().map(|p| p.display().to_string()).collect();
            v.extend(f.link_flags.clone());
            v
        }
        None => Vec::new(),
    };
    // **优先用 compile_commands.json 的逐 TU 真实命令行**（2026-11-20）。
    // 退回 build_script（facts.json 口径）时会缺 per-TU 私有宏 → 链接失败。
    // **两种 None 必须分开报**（2026-11-20 评审 P-a）：
    //   A) 真的没有 compile_commands.json
    //   B) db 在，但没有任何 TU 的 stem 对得上（db 与 build/*.o 不同源）
    // v6 就是 B，日志却断言 A（"找不到 compile_commands.json"），
    // 靠着下一行 `ar` 报错才反推到真因。
    let db_found = discover_compile_db(src);
    let plan = db_found.as_ref().and_then(|db| {
        let units = plan_from_compile_db(db, &stems);
        match &units {
            Some(u) => {
                tracing::info!(
                    db = %db.display(),
                    units = u.len(),
                    stems = stems.len(),
                    "覆盖率：使用 compile_commands.json 重建（逐 TU 真实宏）"
                );
            }
            None => {
                tracing::warn!(
                    db = %db.display(),
                    stems = stems.len(),
                    "compile_commands.json 在，但没有任何 TU 的 stem 能对上（db 与 build/*.o 不同源？）"
                );
            }
        }
        units
    });
    // **db 漏掉的 TU 补进来**（2026-11-25 P1-2）：有些构建在子目录里编了 TU 却没写进
    // db（gpac 的 `src/quickjs/cutils.c`/`dtoa.c`/`libregexp.c`/`libunicode.c`），
    // 不补就"这些文件里的崩溃站点永远没有分母"。
    let mut synth_stems: Vec<String> = Vec::new();
    let plan = plan.map(|mut units| {
        let (extra, synth) = merge_extra_tus(src, &units);
        if !extra.is_empty() {
            tracing::warn!(
                harness = %id,
                extra = extra.len(),
                stems = ?synth,
                "覆盖率：compile_commands 漏了这些 TU，按同目录命令行克隆补齐（编译失败只记日志，不中止）"
            );
            units.extend(extra);
        }
        synth_stems = synth;
        units
    });
    let build = match &plan {
        Some(units) => {
            build_script_from_plan_with_synth(
                src,
                id,
                compiler,
                &inc,
                units,
                &link_flags,
                &synth_stems,
            )?
        }
        None => {
            if db_found.is_none() {
                tracing::warn!(
                    "覆盖率：找不到 compile_commands.json，退回 facts.json 口径（可能缺私有宏 → 链接失败）"
                );
            } else {
                tracing::warn!(
                    "覆盖率：db 在但计划为空，退回 facts.json 口径（可能缺私有宏 → 链接失败）"
                );
            }
            // **`build_script_from_plan` 的静默 None 也要可见**（评审 P-b）
            build_script(src, id, compiler, &inc, &stems, &link_flags).or_else(|| {
                tracing::warn!(
                    harness = %id,
                    "覆盖率：fallback 也生成不出脚本（见上面的 find_source 未命中提示）"
                );
                None
            })?
        }
    };
    let p = paths(src, cov_root, id);

    // **脚本落盘再执行**（2026-11-20 实测 P0）：
    // 逐 TU 的真实命令行让脚本超过 128KB，而 runner 是
    // `bash -lc <整段脚本>` —— 整段脚本就是一个 argv，超过 Linux 的
    // `MAX_ARG_STRLEN`（128 KiB）→ `spawn()` 直接 E2BIG：
    //   "无法启动 bash：Argument list too long (os error 7)"
    // → 覆盖率 3/3 槽静默跳过 → 没有精英 → 整轮废。
    // 落盘后 argv 只有几十字节，绕开限制。
    let cov_dir = src.join("build").join("cov");
    let _ = std::fs::create_dir_all(&cov_dir);
    let script_path = cov_dir.join(format!("build_cov_{id}.sh"));
    if let Err(e) = std::fs::write(&script_path, &build) {
        tracing::warn!(harness = %id, error = %e, "覆盖率跳过：写插桩构建脚本失败");
        return None;
    }
    // **构建期必须有可见心跳**（2026-11-23 某 C 多媒体库实测）：建 400 TU 的插桩库是
    // 这条链上最长的单步（分钟级），旧代码在这段时间里一行日志都不打，
    // 事后完全分不清"在编"和"卡在锁上"。这里先报开工与脚本位置（脚本落盘了，
    // 可以脱离 faio-cli 直接 `bash <脚本>` 复现），失败时再报收尾。
    tracing::info!(
        harness = %id,
        script = %script_path.display(),
        "覆盖率：开始插桩构建（逐 TU 编译 → ar → 链接）"
    );
    let out = match runner
        .run(&ShellSpec {
            command: format!("bash {}", shq(&script_path.display().to_string())),
            cwd: src.to_path_buf(),
            timeout: std::time::Duration::from_secs(1800),
        })
        .await
    {
        Ok(o) => o,
        Err(e) => {
            // 原来是 `.ok()?` —— runner 出错时**一行日志都没有**，
            // 事后只能看到"所有槽位都跳过"，完全无法定位（2026-11-18 评审 P1-4）。
            tracing::warn!(harness = %id, error = %e, "覆盖率跳过：执行插桩构建命令失败");
            return None;
        }
    };
    if !out.success() {
        // 必须把编译器输出打出来：只报"插桩构建失败"时，2026-11-14 的实测
        // 花了很久才反推出「链接行缺 -lz」这一条。
        tracing::warn!(harness = %id, status = out.status, "覆盖率跳过：插桩构建失败");
        // **完整构建日志落盘**（2026-11-25）：以前只打 10 行 warn，事后只能看到
        // "所有槽位都跳过"。现在写入 `<cov>/build_cov_<id>.fail.log`，可离线复查。
        let fail_log = cov_dir.join(format!("build_cov_{id}.fail.log"));
        let _ = std::fs::write(
            &fail_log,
            format!(
                "harness={id} status={} script={}\n\n{}",
                out.status,
                script_path.display(),
                out.stderr
            ),
        );
        tracing::warn!(log = %fail_log.display(), "覆盖率：插桩构建失败日志已落盘");
        let tail: Vec<&str> = out.stderr.lines().rev().take(10).collect();
        for line in tail.iter().rev() {
            tracing::warn!("  构建输出: {line}");
        }

        // **和 harness 链接同源地补系统库**（2026-11-24 实测）：
        // 目标库启用了 OpenSSL，但 facts.json 里没有 `-lssl -lcrypto`，于是覆盖率
        // 链接报 ~900 条 `undefined reference to SSL_*`，整轮 coverage 记 null →
        // 每轮 `coverage_degraded_zero_guidance` → 停链（r1/r2/r3 共 7 轮全死在这）。
        // harness 链接侧走 `faio_agents::link_resolve`，覆盖率这里以前没有这条路。
        let syms = faio_agents::lang::c::link_resolve::undefined_symbols(&out.stderr);
        let mut retried_ok = false;
        if !syms.is_empty() {
            let extra = faio_agents::lang::c::link_resolve::resolve(&syms, &link_flags);
            if extra.is_empty() {
                tracing::warn!(
                    harness = %id,
                    symbols = syms.len(),
                    "覆盖率链接失败：这些符号没有任何库提供（不是缺 -l 能解决的）"
                );
            } else {
                tracing::warn!(
                    harness = %id,
                    symbols = syms.len(),
                    added = ?extra,
                    "覆盖率链接缺外部库 → 补参数后重试一次"
                );
                let mut flags2 = link_flags.clone();
                flags2.extend(extra.iter().cloned());
                let script2 = match &plan {
                    Some(units) => {
                        build_script_from_plan(src, id, compiler, &inc, units, &flags2)
                    }
                    None => build_script(src, id, compiler, &inc, &stems, &flags2),
                };
                if let Some(script2) = script2 {
                    // 脚本内容必须先落盘（同首轮：整段脚本会超 argv 上限）
                    let path2 = cov_dir.join(format!("build_cov_{id}.retry.sh"));
                    if let Err(e) = std::fs::write(&path2, &script2) {
                        tracing::warn!(harness = %id, error = %e, "覆盖率重试脚本写入失败");
                        return None;
                    }
                    match runner
                        .run(&ShellSpec {
                            command: format!("bash {}", shq(&path2.display().to_string())),
                            cwd: src.to_path_buf(),
                            timeout: std::time::Duration::from_secs(1800),
                        })
                        .await
                    {
                        Ok(o2) => {
                            retried_ok = o2.success();
                            if !retried_ok {
                                let tail2: Vec<&str> =
                                    o2.stderr.lines().rev().take(10).collect();
                                for line in tail2.iter().rev() {
                                    tracing::warn!("  重试输出: {line}");
                                }
                            }
                        }
                        Err(e) => {
                            tracing::warn!(harness = %id, error = %e, "覆盖率重试执行失败");
                        }
                    }
                }
            }
        }
        if !retried_ok {
            return None;
        }
        tracing::info!(harness = %id, "覆盖率：补链接库后构建成功");
    }

    tracing::info!(harness = %id, "覆盖率：插桩构建完成，开始回放 corpus 并合并 profdata");
    let run = run_script(src, id, corpus, &p.profdata, &p.bin);
    let out = match runner
        .run(&ShellSpec {
            command: run,
            cwd: src.to_path_buf(),
            timeout: std::time::Duration::from_secs(600),
        })
        .await
    {
        Ok(o) => o,
        Err(e) => {
            tracing::warn!(harness = %id, error = %e, "覆盖率跳过：执行 corpus 回放命令失败");
            return None;
        }
    };
    if !out.success() || !p.profdata.is_file() {
        tracing::warn!(harness = %id, "覆盖率跳过：跑 corpus 或合并 profdata 失败");
        return None;
    }
    Some((p.profdata, p.bin))
}

/// 需要为 `harness_<id>` 准备的覆盖率产物路径。
#[derive(Debug, Clone)]
pub struct CovPaths {
    /// 覆盖率插桩后的静态库
    pub lib: PathBuf,
    /// 覆盖率插桩的 fuzz 二进制
    pub bin: PathBuf,
    /// 合并后的 profdata
    pub profdata: PathBuf,
}

/// 计算产物路径（纯函数，便于测试）。
pub fn paths(src: &Path, cov_root: &Path, id: &str) -> CovPaths {
    CovPaths {
        lib: src.join("build").join("cov").join("libcov.a"),
        bin: src.join("build").join("cov").join(format!("fuzz_cov_{id}")),
        profdata: cov_root.join(format!("{id}.profdata")),
    }
}

/// 组装"编译库 → 链二进制"的 shell 片段。
///
/// 返回 `None` 表示没有可推导的源文件（`build/*.o` 为空），调用方应跳过该槽位。
/// `link_flags` 必传：静态库只拉取**被引用**的目标文件，所以「0001 链得过、
/// 0002 链不过」完全可能发生 —— 取决于 harness 引用了哪些库函数。
/// 不传 facts 里的 `-lz -lexpat …`，只有恰好没碰外部库的 harness 能链上，
/// 其余槽位的覆盖率会静默丢失（2026-11-14 libarchive r1：0002/0003 被判
/// 「插桩构建失败」，分母只剩 1 个二进制）。

/// 用 `compile_commands.json` 的**逐 TU 真实命令行**生成覆盖率构建脚本。
///
/// 与 `build_script()` 的区别只在参数来源：这里每个 TU 都带它自己那套
/// `-D/-I/-std/-fPIC/-fvisibility`，所以 `#if ENABLE_PLUGIN_LOADING` 这类
/// 私有宏不会丢（那正是 `undefined reference to error_dlopen` 的根因）。
/// 覆盖率编译参数的公共部分（`FAIO_COV_CFLAGS` 是给调用方的逃逸开关）。
fn cov_flags() -> String {
    let mut flags = COV_CFLAGS.join(" ");
    if let Ok(extra) = std::env::var("FAIO_COV_CFLAGS") {
        let extra = extra.trim();
        if !extra.is_empty() {
            flags.push(' ');
            flags.push_str(extra);
        }
    }
    flags
}

/// 插桩编译的并行度（`FAIO_COV_COMPILE_JOBS` 可覆盖）。
///
/// 2026-11-23 某 C 多媒体库实测：400 TU 串行 = 13–20 分钟（单 TU 0.3 s ～ 8.9 s），
/// 而 `FAIO_COVERAGE_TIMEOUT_SECS` 默认只有 300 s —— 串行必然被判超时。
/// 并行度按核数取并封顶 8：每个 ASan+插桩 clang 进程约 0.3–0.6 GB，
/// 8 路峰值远低于本机的可用内存（32 核 / 15 GB）。
/// 之所以不像语料回放那样按内存压到 1，是因为编译期的峰值内存随单 TU 大小
/// 变化而不是随并行数线性叠加 —— 每路只编一个文件、结束即释放。
fn cov_compile_jobs() -> u32 {
    std::env::var("FAIO_COV_COMPILE_JOBS")
        .ok()
        .and_then(|v| v.parse::<u32>().ok())
        .filter(|n| *n > 0)
        .unwrap_or_else(|| {
            std::thread::available_parallelism()
                .map(|n| n.get() as u32)
                .unwrap_or(4)
                .clamp(1, 8)
        })
}

/// **覆盖率脚本的唯一渲染器**（2026-11-21 评审 R-1）。
///
/// 原来 `build_script_from_plan` 与 `build_script` 各写一份约 100 行的骨架，
/// 本次修的每个点都要在两处各贴一遍（"散点接线"的温床），而且两份已经开始漂移
/// （一份有 TU 守恒告警、一份有零编译行硬失败）。现在骨架只有一份：
/// `set -eu` → deps 的 CPATH → 库级缓存/串行锁 → 编译行 → `ar` → 链接行。
/// 调用方只负责"给出编译行 + 指纹 + sanitizer 集合"。
/// 覆盖率链接需要一起编进来的运行时源（mirror 常带、guard 跟随开关）。
fn runtime_source_paths() -> Vec<std::path::PathBuf> {
    let mut v: Vec<std::path::PathBuf> = Vec::new();
    if let Some(m) = faio_agents::lang::c::tool::mirror_runtime_source() {
        v.push(m);
    }
    if faio_agents::lang::c::tool::guard_input_enabled() {
        if let Some(g) = faio_agents::lang::c::tool::guard_runtime_source() {
            v.push(g);
        }
    }
    v
}

fn render_cov_script(
    src: &Path,
    id: &str,
    compiler: &Path,
    include_args: &[String],
    link_flags: &[String],
    fingerprint: &str,
    compile_lines: Vec<String>,
    san_flags: &str,
) -> Option<String> {
    if compile_lines.is_empty() {
        return None;
    }
    // **C++ 目标**：TU 是 `.cpp`、驱动必须是 C++、`-x c` 要换成 `-x c++`。
    // 写死 `-x c` 时 clang++ 会把 C++ 的 harness 当 C 编（2026-11-29 cpp-httplib R1 实测），
    // 覆盖率这一步会连带失败，整轮 coverage 记 null。运行时源（mirror/guard）是 `.c`，
    // 继续用 `-x c`，不受影响。
    let tu_ext = faio_agents::lang::c::tool::tu_ext_for(src);
    let xlang = if tu_ext == "cpp" { "c++" } else { "c" };
    let cxx_cc = faio_agents::lang::c::tool::cxx_compiler(compiler);
    let compiler: &Path = if tu_ext == "cpp" {
        cxx_cc.as_path()
    } else {
        compiler
    };
    let p = paths(src, &src.join("build"), id);
    let cov_dir = src.join("build").join("cov");
    let marker = cov_dir.join("lib_done_marker");
    let lock = cov_dir.join("lib_lock");
    // 锁里写持有者 pid：等待方靠它区分「别人正在建库」和「别人已经死了」。
    // 只有 mkdir 互斥、退出时 rmdir 放锁的话，持锁进程被 SIGKILL 就永久残锁。
    let lock_pid = lock.join("pid");
    // 并行编译的命令清单：heredoc 写入 → `tr` 转 NUL → `xargs -0`（不做引号解析）。
    let tu_list = cov_dir.join("tu_list");
    let lk = lock.display();
    let fp = fingerprint;

    let mut s = String::from("set -eu\n");
    // 私有依赖前缀的头文件搜索路径（多架构/版本化子目录）必须带进覆盖率构建，
    // 否则逐 TU 重建会 `jconfig.h / openjpeg.h not found`（见 build_heal 注释）。
    for line in faio_agents::lang::c::build_heal::env_export_lines(&src.join("build")) {
        s.push_str(&line);
        s.push('\n');
    }
    s.push_str(&format!("mkdir -p '{}'\n", cov_dir.display()));
    // **库级缓存 + 串行锁**（2026-11-18 实测 k=4 卡死）：k 路 harness 会重编同一批
    // TU 并写同一个 libcov.a，并发写既慢又有覆盖风险。第一个进程持锁建库，
    // 其余等 libcov.a 出现（最多 20 分钟）后只链接。
    s.push_str(&format!(
        "if [ -f '{lib}' ] && [ -f '{mk}' ] && [ \"$(cat '{mk}' 2>/dev/null)\" = '{fp}' ]; then LIB_OK=1; else LIB_OK=0; rm -f '{mk}'; fi\n",
        lib = p.lib.display(),
        mk = marker.display(),
        fp = fp,
    ));
    // **串行锁 + 陈旧锁识别**（2026-11-23 某 C 多媒体库实测，本文件最贵的一条）。
    //
    // 事故：19:33 一次 coverage 建库被 SIGKILL，`trap` 不执行 → `lib_lock`
    // 永久残留。此后每一次 coverage 都卡在 `mkdir` 失败 → marker 不存在 →
    // `sleep 5` 空转 1200s 后 exit 1；而父进程 300s 先判 degraded，
    // 于是日志停在「派活」那一行、`coverage_report.md` 永不出现。
    //
    // 现在：锁里写持有者 pid。等待方每轮判断两件事：
    //   ① 有 pid 文件 → `kill -0` 判活；进程已不在就认定陈旧锁，清掉重抢。
    //   ② 无 pid 文件（刚 mkdir 完、还没写 pid 的那个窗口）→ 按锁目录年龄
    //      > 2 分钟判陈旧。
    // 顺带补一个原本就有的泄漏：抢到锁之后才发现别人已建好库时，必须放掉。
    let lock_s = lk.to_string();
    let lock_pid_s = lock_pid.display().to_string();
    let marker_s = marker.display().to_string();
    let lib_s = p.lib.display().to_string();
    let list_s = tu_list.display().to_string();
    // marker + 指纹的判定在脚本里要复用三次，抽成一份免得各写一份、日后漂移。
    let mk_ok = format!(
        "[ -f '{lib_s}' ] && [ -f '{marker_s}' ] && [ \"$(cat '{marker_s}' 2>/dev/null)\" = '{fp}' ]"
    );
    s.push_str("MAX_WAIT=\"${FAIO_COV_LIB_WAIT_SECS:-1200}\"\nOWN_LOCK=0\n");
    s.push_str("if [ \"$LIB_OK\" = 0 ]; then\n  WAIT_SECS=0; STALE_RETRIES=0\n");
    s.push_str("  while [ \"$OWN_LOCK\" = 0 ] && [ \"$LIB_OK\" = 0 ]; do\n");
    s.push_str(&format!(
        "    if mkdir '{lock_s}' 2>/dev/null; then OWN_LOCK=1; break; fi\n"
    ));
    s.push_str(&format!("    if {mk_ok}; then LIB_OK=1; break; fi\n"));
    s.push_str("    STALE=0\n");
    s.push_str(&format!(
        "    if [ -f '{lock_pid_s}' ]; then\n      _lp=$(cat '{lock_pid_s}' 2>/dev/null || true)\n      if [ -n \"$_lp\" ] && kill -0 \"$_lp\" 2>/dev/null; then STALE=0; else STALE=1; fi\n"
    ));
    s.push_str(&format!(
        "    elif [ -n \"$(find '{lock_s}' -maxdepth 0 -mmin +2 2>/dev/null)\" ]; then\n      STALE=1\n    fi\n"
    ));
    s.push_str(&format!(
        "    if [ \"$STALE\" = 1 ] && [ \"$STALE_RETRIES\" -lt 5 ]; then\n      STALE_RETRIES=$((STALE_RETRIES + 1))\n      echo \"coverage: 清理陈旧插桩库锁（持有进程已不存在）：{lock_s}\" >&2\n      rm -rf '{lock_s}' 2>/dev/null || true\n      continue\n    fi\n"
    ));
    s.push_str(
        "    WAIT_SECS=$((WAIT_SECS + 5))\n    if [ \"$WAIT_SECS\" -ge \"$MAX_WAIT\" ]; then echo \"coverage: 等插桩库超时(${MAX_WAIT}s)\" >&2; exit 1; fi\n    if [ $((WAIT_SECS % 60)) -eq 0 ]; then echo \"coverage: 仍在等另一个进程建插桩库（已等 ${WAIT_SECS}s）\" >&2; fi\n    sleep 5\n  done\nfi\n",
    );
    // **拿锁后必须复查 marker**：别人可能已经建好库，本进程不该再全量重编。
    s.push_str(&format!("if {mk_ok}; then LIB_OK=1; fi\n"));
    // 抢到锁却发现别人已建好 → 我们只是白抢了一把空锁，必须放掉，否则又泄漏。
    s.push_str(&format!(
        "if [ \"$OWN_LOCK\" = 1 ] && [ \"$LIB_OK\" = 1 ]; then rm -rf '{lock_s}'; OWN_LOCK=0; fi\n"
    ));
    s.push_str("if [ \"$LIB_OK\" = 0 ]; then\n");
    // 锁目录里现在有 pid 文件，`rmdir` 必然失败 → 整个锁又泄漏一遍，所以一律 `rm -rf`。
    // pid 用 `echo` 而不是 `printf '%s'`：后者是 marker 行的特征串，
    // 指纹回归测试靠它定位 marker，不能在这里也出现一次。
    s.push_str(&format!(
        "  echo \"$$\" > '{lock_pid_s}' 2>/dev/null || true\n  trap 'rm -rf \"{lock_s}\" 2>/dev/null || true' EXIT\n"
    ));
    // 重建前清空 cov/*.o：ar 用 glob，陈旧对象会以"错的宏"混进档案，把根因藏回去。
    s.push_str(&format!("  rm -f '{}'/*.o\n", cov_dir.display()));
    // **逐 TU 并行编译**（2026-11-23 某 C 多媒体库实测）：400 TU 串行要 13–20 分钟
    // （单 TU 实测 0.3 s ～ 8.9 s），远超 `FAIO_COVERAGE_TIMEOUT_SECS` 的默认 300 s
    // —— 所以就算锁没卡住，串行也必然被判超时。并行度按核数、封顶 8。
    let jobs = cov_compile_jobs();
    let n_tu = compile_lines.len();
    s.push_str(&format!("  cat > '{list_s}' <<'__FFCOV_TU_LIST__'\n"));
    for line in compile_lines {
        s.push_str(&line);
    }
    s.push_str("__FFCOV_TU_LIST__\n");
    s.push_str(&format!(
        "  echo \"coverage: 开始插桩编译 {n_tu} 个 TU（-P {jobs} 并行）\" >&2\n"
    ));
    // `tr` 转 NUL 再交给 `xargs -0`：`-0` 下引号/反斜杠都不是特殊字符，
    // 逐 TU 命令行里那些单引号和 `-DNAME=\"a b\"` 才不会被 xargs 再解析一遍。
    s.push_str(&format!(
        "  tr '\\n' '\\0' < '{list_s}' | xargs -0 -r -P {jobs} -I{{}} sh -c {{}}\n  rm -f '{list_s}'\n"
    ));
    s.push_str(&format!(
        "  rm -f '{lib}' && ar rcs '{lib}' '{}'/*.o\n",
        cov_dir.display(),
        lib = p.lib.display(),
    ));
    // 打 marker + 放锁，让等待中的进程立刻复用（锁里有 pid 文件 → 必须 `rm -rf`）
    s.push_str(&format!(
        "  printf '%s' '{fp}' > '{marker_s}'\n  rm -rf '{lock_s}'\nfi\n"
    ));
    // 链接前修悬空 dev 软链（`libdav1d.so -> libdav1d.so.5` 之类），
    // 否则 `fuzz_cov_*` 链接直接 `cannot find -lXXX`。
    for w in faio_agents::lang::c::build_heal::repair_link_dirs(link_flags) {
        tracing::warn!(dep = %w, "覆盖率链接：依赖目录软链已修复/无法修复");
    }
    // 与 harness 共用同一套渲染（rpath + 系统库补齐），见 `complete_link_flags`
    let links = faio_core::lang::c::build::complete_link_flags(link_flags).join(" ");
    // `--whole-archive`：把**全部**对象拉进二进制，否则静态库只拉取被引用的对象，
    // 分母会变成"被引用子集"，新 harness 打到新代码时那些分支会被算成"分母外"。
    // `-x c` … `-x none` 是必须的：compiler 可能是 clang++，而 harness 是 C 文件，
    // clang++ 会 mangle `LLVMFuzzerTestOneInput` → libFuzzer 的 main 找不到它。
    // **harness 运行时必须一起链**（2026-11-24 实测）：覆盖率链接此前只编
    // `harness_<id>.c`，而 harness 调用了 `ffz_mirror_record`（崩溃前落盘）
    // → 链接报 `undefined reference to ffz_mirror_record` → 整轮 coverage 记 null。
    // 与 `c_tool::clang_command` 同源：mirror 永远带，guard 跟随开关，oracle 用 -include。
    // 运行时源列表（编译行由下面的 `runtime_source_paths()` 逐份生成）

    let mut oracle_arg = String::new();
    if faio_agents::lang::c::tool::oracle_enabled() {
        if let Some(h) = faio_agents::lang::c::tool::oracle_header_source() {
            oracle_arg = format!("-include '{}'", h.display());
        }
    }
    // **多源文件必须逐份 `-c` 再链接**（2026-11-25 实测 P0）：
    // 自从运行时源（mirror/guard）加进来后，这一行把 3 个 `.c` 直接塞给 clang +
    // 单个 `-o` → `clang: error: cannot specify -o when generating multiple output files`
    // → `set -eu` 中止 → 覆盖率连续 7 轮记 null（精英按裸 edges 选 → 方向坍缩的根因）。
    //
    // 编译期不带 `-fsanitize=fuzzer`（那是链接期/main 的事），链接期用完整 san 集合。
    // `san_flags` 形如 `-fsanitize=address,fuzzer,undefined`：先剥前缀再按逗号过滤，
    // 否则会拼出 `-fsanitize=-fsanitize=fuzzer`（实测）。
    let san_list = san_flags
        .strip_prefix("-fsanitize=")
        .unwrap_or(san_flags)
        .split(',')
        .filter(|s| !s.is_empty() && *s != "fuzzer")
        .collect::<Vec<_>>()
        .join(",");
    let san_compile = if san_list.is_empty() {
        String::new()
    } else {
        format!("-fsanitize={san_list}")
    };
    let covdir_bin = p.bin.parent().map(|d| d.to_path_buf()).unwrap_or_default();
    let harness_obj = covdir_bin.join(format!("harness_{id}.o"));
    let mut link_objs: Vec<String> = vec![harness_obj.display().to_string()];
    // **guard 打开时 harness 的入口必须改名**（2026-11-25 实测 P0）。
    //
    // `c_tool::clang_command` 把 harness 与 `ffz_guard.c` 放进**同一条编译命令**并加
    // `-DLLVMFuzzerTestOneInput=ff_harness_body`：harness 的入口变 `ff_harness_body`，
    // guard 提供真正的 `LLVMFuzzerTestOneInput`。覆盖率这里是两步编译，旧实现把
    // `-D` 加到了 **guard 自己**身上（按文件名含 "guard" 判断）——方向正好相反：
    //   guard 的入口也被改名 → 链接期 "multiple definition of LLVMFuzzerTestOneInput"
    //   同时 "undefined reference to ff_harness_body"
    // → 每个 harness 的插桩构建都挂在链接上（r2 全程 coverage=null 的第二个根因）。
    let body_define = if faio_agents::lang::c::tool::guard_input_enabled() {
        "-DLLVMFuzzerTestOneInput=ff_harness_body"
    } else {
        ""
    };
    // **harness TU 也必须带语言标准**（2026-11-30 POCO 实测）：库的 TU 从
    // `compile_commands.json` 拿到 `-std=gnu++20`，但 harness 这条命令是这里手拼的，
    // 之前**没带 `-std`** → POCO 的 `Config.h` 直接 `#error "requires C++20"`
    // → 每个槽位的插桩构建都失败 → 整轮 coverage 记 null（degraded）→ 无 guidance
    // → 下一轮只能按占位方向派活。与 `clang_command` 同口径：C++ 目标用 facts 里的
    // C++ 标准，缺失或不是 C++ 标准时回落 `DEFAULT_CXX_STD`；C 目标透传 C 标准。
    let std_facts = faio_agents::lang::c::tool::facts_from_dir(src, None);
    let std_arg = if tu_ext == "cpp" {
        let std = std_facts
            .c_std
            .as_deref()
            .filter(|s| s.contains("++"))
            .map(|s| s.to_string())
            .unwrap_or_else(|| faio_agents::lang::c::tool::DEFAULT_CXX_STD.to_string());
        format!("-std={std}")
    } else {
        std_facts
            .c_std
            .as_deref()
            .map(|s| format!("-std={s}"))
            .unwrap_or_default()
    };
    s.push_str(&format!(
        "'{}' {flags} {san_compile} {inc} {oracle_arg} {body_define} {std_arg} -c -x {xlang} '{}/harness_{id}.{tu_ext}' -x none -o '{}'\n",
        compiler.display(),
        src.join("build").display(),
        harness_obj.display(),
        flags = cov_flags(),
        inc = include_args.join(" "),
    ));
    // 运行时源（mirror 常带、guard 跟随开关）：逐份编译，对象进链接行。
    // **`-DLLVMFuzzerTestOneInput=ff_harness_body` 只加在 harness 上**（见上）；
    // guard 自己必须保留真入口 `LLVMFuzzerTestOneInput`。
    let mut rt_index = 0usize;
    for src_path in runtime_source_paths() {
        let obj = covdir_bin.join(format!("ffz_runtime_{rt_index}.o"));
        rt_index += 1;
        s.push_str(&format!(
            "'{}' {flags} {san_compile} {inc} -c -x c '{}' -x none -o '{}'\n",
            compiler.display(),
            src_path.display(),
            obj.display(),
            flags = cov_flags(),
            inc = include_args.join(" "),
        ));
        link_objs.push(obj.display().to_string());
    }
    let objs = link_objs.join(" ");
    s.push_str(&format!(
        "'{}' {flags} {san_flags} {inc} {oracle_arg} -o '{}' {objs} \
         -Wl,--whole-archive '{}' -Wl,--no-whole-archive {links}\n",
        compiler.display(),
        p.bin.display(),
        p.lib.display(),
        flags = cov_flags(),
        inc = include_args.join(" "),
    ));
    Some(s)
}

/// 用 `compile_commands.json` 的**逐 TU 真实命令行**生成覆盖率构建脚本。
///
/// 与 `build_script()` 的区别只在参数来源：这里每个 TU 都带它自己那套
/// `-D/-I/-std/-fPIC/-fvisibility`，所以 `#if ENABLE_PLUGIN_LOADING` 这类
/// 私有宏不会丢（那正是 `undefined reference to error_dlopen` 的根因）。
/// 6 参数入口：`synth_stems` 视为空（老调用方/测试不用关心合成 TU）。
pub fn build_script_from_plan(
    src: &Path,
    id: &str,
    compiler: &Path,
    include_args: &[String],
    units: &[CovUnit],
    link_flags: &[String],
) -> Option<String> {
    build_script_from_plan_with_synth(src, id, compiler, include_args, units, link_flags, &[])
}

/// 同上，但把"合成 TU"的 stem 列表传进来：它们的编译失败只记日志、不中止整份脚本。
pub fn build_script_from_plan_with_synth(
    src: &Path,
    id: &str,
    compiler: &Path,
    include_args: &[String],
    units: &[CovUnit],
    link_flags: &[String],
    synth_stems: &[String],
) -> Option<String> {
    if units.is_empty() {
        return None;
    }
    let cov_dir = src.join("build").join("cov");
    let flags = cov_flags();
    // **计划指纹**：marker 里存它，参数一变就强制重建。
    // 必须把**编译参数本身**也算进去（2026-11-25 实测）：只哈希 argv 时，
    // 改 `COV_CFLAGS`（例如 `-g` → `-gline-tables-only`）不会触发重建，
    // 会静默复用旧的 `cov/*.o` 与 `libcov.a` —— 正好是"改了没生效"的形态。
    let fp = {
        use std::collections::hash_map::DefaultHasher;
        use std::hash::{Hash, Hasher};
        let mut h = DefaultHasher::new();
        flags.hash(&mut h);
        compiler.hash(&mut h);
        for u in units {
            u.stem.hash(&mut h);
            u.workdir.hash(&mut h);
            u.argv.hash(&mut h);
        }
        format!("{:x}", h.finish())
    };
    // 清空 `cov/*.o` 由 `render_cov_script` 在拿到锁之后统一做（唯一渲染器）。
    let mut lines: Vec<String> = Vec::new();
    // 合成 TU 的失败日志：db 里的 TU 编译失败仍然让整份脚本中止（那是真回归），
    // 只有"克隆命令行补出来的 TU"允许失败 —— 它的命令行是猜的，不能因为猜错
    // 就让整轮 coverage 归零（那正是 2026-11-21~25 连挂 7 轮的形态）。
    let synth_log = cov_dir.join(format!("build_cov_{id}.synth.log"));
    for u in units {
        // 逐参数引用：路径/宏值含空格时不会被 shell 再切一次
        let args = u.argv.iter().map(|a| shq(a)).collect::<Vec<_>>().join(" ");
        let cmd = format!(
            "( cd '{}' && '{}' {args} {flags} -o '{}/{}.o' )",
            u.workdir.display(),
            compiler.display(),
            cov_dir.display(),
            u.stem,
        );
        if synth_stems.iter().any(|s| s == &u.stem) {
            lines.push(format!(
                "{cmd} || {{ echo \"SYNTH_FAIL {}\" >> '{}'; echo \"coverage: 合成 TU {} 编译失败（命令行为克隆推测，见 {}）\" >&2; }}\n",
                u.stem,
                synth_log.display(),
                u.stem,
                synth_log.display(),
            ));
        } else {
            lines.push(format!("{cmd}\n"));
        }
    }
    // 链接行的 sanitizer 集合从 argv 收集（fuzzer-no-link → fuzzer）
    let mut san: Vec<String> = collect_sanitizers(units).into_iter().collect();
    san.retain(|s| s != "fuzzer-no-link");
    if !san.iter().any(|s| s == "fuzzer") {
        san.push("fuzzer".to_string());
    }
    san.sort();
    let san_flags = format!("-fsanitize={}", san.join(","));
    render_cov_script(src, id, compiler, include_args, link_flags, &fp, lines, &san_flags)
}

/// 退回 `facts.json` 口径（没有 compile_commands.json 时）。
///
/// 缺 per-TU 私有宏是已知代价；能跑比跑不动好，但日志必须说清走了这条路。
pub fn build_script(
    src: &Path,
    id: &str,
    compiler: &Path,
    include_args: &[String],
    stems: &[String],
    link_flags: &[String],
) -> Option<String> {
    if stems.is_empty() {
        return None;
    }
    let cov_dir = src.join("build").join("cov");
    let flags = cov_flags();
    let inc = include_args.join(" ");
    let fp = {
        use std::collections::hash_map::DefaultHasher;
        use std::hash::{Hash, Hasher};
        let mut h = DefaultHasher::new();
        stems.hash(&mut h);
        compiler.hash(&mut h);
        include_args.hash(&mut h);
        format!("{:x}", h.finish())
    };
    let mut lines: Vec<String> = Vec::new();
    let mut compiled_lines = 0usize;
    for stem in stems {
        // 源码不一定在 `<src>/<stem>.c`。找不到就跳过该 TU，
        // 让其余 TU 仍然能产出覆盖率，而不是整条 coverage 直接失败。
        let Some(srcfile) = find_source(src, stem) else {
            continue;
        };
        lines.push(format!(
            "'{}' {flags} {inc} {} -c '{}' -o '{}/{stem}.o'\n",
            compiler.display(),
            std_for_extension(&srcfile),
            srcfile.display(),
            cov_dir.display(),
        ));
        compiled_lines += 1;
    }
    // **零编译行就是硬失败**：否则脚本照样 `ar rcs cov/*.o` →
    // `ar: …/cov/*.o: No such file or directory` → 覆盖率永远 null。
    if compiled_lines == 0 {
        tracing::warn!(
            stems = stems.len(),
            "覆盖率跳过：没有任何 stem 能找到源文件（find_source 全未命中），拒绝生成空脚本"
        );
        return None;
    }
    render_cov_script(
        src,
        id,
        compiler,
        include_args,
        link_flags,
        &fp,
        lines,
        "-fsanitize=fuzzer",
    )
}

/// 跑 corpus 并合并 profdata 的 shell 片段。
pub fn run_script(src: &Path, id: &str, corpus: &Path, profdata: &Path, bin: &Path) -> String {
    let profdir = profdata.with_extension("profraw.d");
    let _ = src;
    let _ = id;
    // **逐输入回放，但并行**（2026-11-22 实测）：
    // 逐输入的原因见下（`-runs=0 <dir>` 会先跑空单元，空输入必崩的那类 harness
    // 会得到 0 字节 profraw）。但串行回放 2700 份语料 × 2 个 harness 要 20+ 分钟，
    // 覆盖率派活连着 3 次被判超时 → 整轮 `coverage_not_attempted`。
    //
    // 改法：`xargs -P` 并行，profraw 用 `%m_%p`（pid）分开写，最后由 llvm-profdata
    // 一次性 merge —— 合并是幂等的，多进程各写各的文件没有竞争。
    // **并行度按内存算，不按核数**（2026-11-23 实测事故）：32 核 / 15 GB 上用
    // `-P 24` 跑 ASan 回放（每个 0.4~0.5 GB）→ 换页风暴打在虚拟磁盘上 →
    // 47 分钟无进展、且持续扩大 vhdx。正确做法：
    //   P = clamp(可用内存 × 0.7 / 单进程 RSS 估计, 1, 16)
    // `FAIO_COV_PARALLEL` 可覆盖（调试用），`FAIO_COV_RSS_MB` 可调单进程估计。
    let par = std::env::var("FAIO_COV_PARALLEL")
        .ok()
        .and_then(|v| v.parse::<u32>().ok())
        .filter(|n| *n > 0)
        .unwrap_or_else(|| {
            let rss_mb = std::env::var("FAIO_COV_RSS_MB")
                .ok()
                .and_then(|v| v.parse::<u64>().ok())
                .filter(|n| *n >= 100)
                .unwrap_or(500);
            let avail_mb = std::fs::read_to_string("/proc/meminfo")
                .ok()
                .and_then(|s| {
                    s.lines()
                        .find(|l| l.starts_with("MemAvailable:"))
                        .and_then(|l| l.split_whitespace().nth(1))
                        .and_then(|v| v.parse::<u64>().ok())
                })
                .map(|kb| kb / 1024)
                .unwrap_or(4096);
            let by_mem = (avail_mb as f64 * 0.7 / rss_mb as f64) as u32;
            let cores = std::thread::available_parallelism()
                .map(|n| n.get() as u32)
                .unwrap_or(4);
            by_mem.clamp(1, cores.min(16))
        });

    // **回放条数上限**（2026-11-23 实测事故）：26,748 份语料 × 3 harness = 80,244 次回放，
    // 每次留一个 profraw（~1 MiB）→ 单轮写 80 GB。默认上限 2000 条/harness，
    // 超出部分按字节序取前 N（确定性，可复现）；`FAIO_COV_REPLAY_MAX` 可调。
    let replay_max: u64 = std::env::var("FAIO_COV_REPLAY_MAX")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .filter(|n| *n >= 50)
        .unwrap_or(2000);
    format!(
        "set -eu\n\
         rm -rf '{pd}' && mkdir -p '{pd}'\n\
         find '{corpus}' -maxdepth 1 -type f -print0 | sort -z | head -z -n {replay_max} | xargs -0 -r -P {par} -I{{}} \\\n\
           sh -c 'LLVM_PROFILE_FILE=\"{pd}/%m_%p.profraw\" {aslr}\"$1\" -runs=1 \"$2\" >/dev/null 2>&1 || true' _ '{bin}' {{}}\n\
         ls '{pd}'/*.profraw >/dev/null 2>&1 || {{ echo 'coverage: 一个 profraw 都没有' >&2; exit 1; }}\n\
         llvm-profdata merge -sparse '{pd}'/*.profraw -o '{out}'\n\
         rm -rf '{pd}'\n\
         test -s '{out}'\n",
        pd = profdir.display(),
        corpus = corpus.display(),
        bin = bin.display(),
        out = profdata.display(),
        par = par,
        replay_max = replay_max,
        // **必须关 ASLR**：ASan 启动期随机 SIGSEGV 会让那一份语料的覆盖丢失，
        // 于是同一产物的 covered 在 1547~1567 之间抖（2026-11-21 评审 P2 的根因）。
        aslr = faio_agents::gate::aslr_off_prefix(),
    )
}

#[cfg(test)]
mod replay_script_tests {
    use super::*;

    /// 2026-11-22：语料回放改并行后，脚本必须是合法 shell，且并行/profraw 隔离都在。
    #[test]
    fn replay_script_is_valid_shell_and_parallel() {
        let dir = std::env::temp_dir().join(format!("ffcov_par_{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let script = run_script(
            &dir,
            "0001",
            &dir.join("corpus"),
            &dir.join("out.profdata"),
            &dir.join("harness_0001"),
        );
        // ① 并行 + per-pid profraw（否则并行写同一个文件会互相覆盖）
        assert!(script.contains("xargs"), "{script}");
        assert!(script.contains("-P "), "必须并行：{script}");
        assert!(script.contains("%p"), "profraw 必须带 pid 区分：{script}");
        assert!(!script.contains("for f in"), "旧的串行循环必须消失：{script}");

        // ② 必须是合法 shell（语法错误会让整轮覆盖率瞬间失败）
        let p = dir.join("replay.sh");
        std::fs::write(&p, &script).unwrap();
        let ok = std::process::Command::new("bash")
            .arg("-n")
            .arg(&p)
            .status()
            .map(|st| st.success())
            .unwrap_or(false);
        assert!(ok, "生成的脚本语法不合法：\n{script}");
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod tests {
    /// 回归：`box.cc.o` → stem 必须是 `box`，不是 `box.cc`。
    ///
    /// 2026-11-20 实测根因：CMake 产出 `box.cc.o`，`file_stem()` 只去掉 `.o`，
    /// 得到 `box.cc` → `find_source` 找 `box.cc.c/.cc/.cpp` 永远失败 →
    /// ① plan 匹配不上退 fallback ② fallback 0 条编译行
    /// ③ `ar rcs cov/*.o: No such file or directory` → 覆盖率永远 null。
    #[test]
    fn object_stems_strip_source_extension() {
        let dir = std::env::temp_dir().join(format!("ffstem{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        for n in ["box.cc.o", "alpha.c.o", "widget.cpp.o", "z.cxx.o", "plain.o"] {
            std::fs::write(dir.join(n), b"x").unwrap();
        }
        let stems = object_stems(&dir);
        assert_eq!(
            stems,
            vec![
                "alpha".to_string(),
                "box".to_string(),
                "plain".to_string(),
                "widget".to_string(),
                "z".to_string(),
            ],
            "必须剥掉源扩展名"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// P2 回归：引号感知拆分。
    ///
    /// `split_whitespace` 会把 `-DNAME="a b"` 拆成两段 → 宏值错、路径断。
    /// db 的 `command` 字段在 CMake/Ninja 下确实会带引号。
    #[test]
    fn split_command_line_respects_quotes() {
        // 宏值带空格（CMake 常见）
        assert_eq!(
            split_command_line(r#"/usr/bin/clang++ -DNAME="a b" -c /src/a.cc"#),
            vec![
                "/usr/bin/clang++".to_string(),
                "-DNAME=a b".to_string(),
                "-c".to_string(),
                "/src/a.cc".to_string(),
            ]
        );
        // 路径带空格（必须加引号才不被拆）
        assert_eq!(
            split_command_line(r#"clang -c "/src/a b.cc""#),
            vec!["clang".to_string(), "-c".to_string(), "/src/a b.cc".to_string()]
        );
        // 无引号时退化成普通按空格拆
        assert_eq!(
            split_command_line("clang -c x.cc"),
            vec!["clang".to_string(), "-c".to_string(), "x.cc".to_string()]
        );
    }

    /// P2 回归：driver 识别要覆盖 `cc`/`c++`/`zig cc`。
    #[test]
    fn is_driver_covers_common_drivers() {
        for d in ["/usr/bin/cc", "c++", "/usr/bin/clang++", "gcc", "zig", "xcrun"] {
            assert!(is_driver(d), "{d} 应被识别为 driver");
        }
        // 参数与源文件不能被当 driver
        for d in ["-c", "/src/a.cc", "-DENABLE_PLUGIN_LOADING=1"] {
            assert!(!is_driver(d), "{d} 不应被识别为 driver");
        }
    }

    /// 回归：逐 TU 行**必须带 `-c`**（2026-11-20 评审 P0）。
    ///
    /// 这条是整条覆盖率链的生死线：db 的原行带 `-c`，丢掉它 clang 会进入
    /// **链接**模式 → 第一个 TU 就 `undefined reference to std::ios_base::Init()`
    /// → 4 个槽位全 skip → 轮次 degraded → 覆盖永远算不出来。
/// P0-1 回归（2026-11-25）：db 里的**链接步**不得被当成 TU。
    /// 实测形态：`clang /path/src/src -I… -o gpac`（无 `-c`）→ 追加 `-o x.o` 后
    /// clang 报 "cannot specify -o when generating multiple output files" →
    /// `set -eu` 中止整个插桩脚本 → 每个 harness 的 coverage 都失败（status=123）。
    /// P0-1 回归（2026-11-25）：TU 的裸目录位置参数必须丢弃，否则 clang 报
    /// "cannot specify -o when generating multiple output files" 并中止整份脚本。
    ///
    /// 同时锁住另一半（旧测试的绿灯掩盖了它）：**双段选项的值不能被连带丢掉**。
    /// `-I <dir>` 的 dir 若被当成"裸位置参数"删掉，悬空的 `-I` 会把下一个真实参数
    /// 当 include 路径 —— CMake 类目标上整批 TU 报"自己的头文件找不到"。
    #[test]
    fn plan_drops_bare_workdir_positional_and_keeps_option_values() {
        let d = std::env::temp_dir().join(format!("ff_db_dir_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join("src")).unwrap();
        std::fs::create_dir_all(d.join("inc")).unwrap();
        std::fs::write(d.join("src/a.c"), "int a;").unwrap();
        // 两个路径**故意不同**：旧 fixture 用同一个目录既当裸位置参数又当
        // `-I` 的值，于是"保留 -I 的值"和"丢掉裸目录"两件事互相掩盖。
        let workdir_arg = d.join("src").display().to_string();
        let inc_arg = d.join("inc").display().to_string();
        let db = d.join("compile_commands.json");
        let body = serde_json::json!([{
            "directory": d.join("src").display().to_string(),
            "file": "a.c",
            "arguments": [
                "clang",
                workdir_arg,          // 裸目录（实测 gpac 有两条这样）
                "-I", inc_arg,        // 双段选项：值必须保留
                "-D", "FOO=1",        // 双段选项：值必须保留
                "-isystem", inc_arg,
                "-c", "a.c", "-o", "a.o"
            ]
        }]);
        std::fs::write(&db, serde_json::to_vec_pretty(&body).unwrap()).unwrap();
        let stems = vec!["a".to_string()];
        let plan = super::plan_from_compile_db(&db, &stems).expect("plan");
        let argv = &plan[0].argv;
        assert!(
            !argv.iter().any(|a| a == &workdir_arg),
            "裸目录参数必须被丢弃：{argv:?}"
        );
        assert!(argv.iter().any(|a| a == "-c"), "必须保留 -c");
        assert!(argv.iter().any(|a| a == "-I"), "必须保留 -I：{argv:?}");
        assert!(argv.contains(&inc_arg), "`-I` 的值不能被丢掉：{argv:?}");
        assert!(
            argv.contains(&"FOO=1".to_string()),
            "`-D` 的值不能被丢掉：{argv:?}"
        );
        assert!(
            argv.iter().any(|a| a == "-isystem") && argv.contains(&inc_arg),
            "`-isystem` 的值不能被丢掉：{argv:?}"
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn plan_keeps_fused_option_forms() {
        let d = std::env::temp_dir().join(format!("ff_db_fused_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join("a.c"), "int a;").unwrap();
        let db = d.join("compile_commands.json");
        let body = serde_json::json!([{
            "directory": d.display().to_string(),
            "file": "a.c",
            "arguments": [
                "clang", "-I/some/inc", "-DFOO=1", "-std=c11", "-O2",
                "-c", "a.c", "-o", "a.o"
            ]
        }]);
        std::fs::write(&db, serde_json::to_vec_pretty(&body).unwrap()).unwrap();
        let plan = super::plan_from_compile_db(&db, &["a".to_string()]).expect("plan");
        let argv = &plan[0].argv;
        for want in ["-I/some/inc", "-DFOO=1", "-std=c11", "-O2", "-c"] {
            assert!(argv.iter().any(|a| a == want), "丢了 {want}：{argv:?}");
        }
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn plan_skips_link_steps_in_compile_db() {
        let d = std::env::temp_dir().join(format!("ff_db_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join("a.c"), "int a;").unwrap();
        let db = d.join("compile_commands.json");
        let body = serde_json::json!([
            {
                "directory": d.display().to_string(),
                "file": "a.c",
                "arguments": ["clang", "-c", "a.c", "-o", "a.o"]
            },
            {
                // 链接步：没有 -c，输入是一个裸目录
                "directory": d.display().to_string(),
                "arguments": ["clang", d.display().to_string(), "-o", "gpac"]
            }
        ]);
        std::fs::write(&db, serde_json::to_vec_pretty(&body).unwrap()).unwrap();
        let stems = vec!["a".to_string()];
        let plan = super::plan_from_compile_db(&db, &stems).expect("plan");
        assert_eq!(plan.len(), 1, "只应保留编译步：{:?}", plan.iter().map(|u| &u.stem).collect::<Vec<_>>());
        assert_eq!(plan[0].stem, "a");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn build_script_from_plan_keeps_c_flag() {
        let units = vec![
            CovUnit {
                stem: "alpha".into(),
                workdir: std::path::PathBuf::from("/src/build/cmake-build/libheif"),
                source: std::path::PathBuf::from("/src/libheif/alpha.cc"),
                argv: vec![
                    "-DENABLE_PLUGIN_LOADING=1".into(),
                    "-std=c++20".into(),
                    "-c".into(),
                    "/src/libheif/alpha.cc".into(),
                ],
            },
            CovUnit {
                stem: "beta".into(),
                workdir: std::path::PathBuf::from("/src/build/cmake-build/libheif"),
                source: std::path::PathBuf::from("/src/libheif/beta.cc"),
                argv: vec![
                    "-DENABLE_PLUGIN_LOADING=1".into(),
                    "-c".into(),
                    "/src/libheif/beta.cc".into(),
                ],
            },
        ];
        let s = build_script_from_plan(
            Path::new("/src"),
            "0001",
            Path::new("/usr/bin/clang++"),
            &[],
            &units,
            &[],
        )
        .expect("应生成脚本");
        // 每个 TU 一行带 -c。
        // 注意：不能再用 `s.matches(" -c ")` 计数 —— 并行回放要在脚本里写
        // `xargs … sh -c {}`，那句里也有 ` -c `。改成逐 TU 行断言，既不受影响
        // 又比计数更强（能定位到具体哪一行丢的 -c）。
        let tu_lines: Vec<&str> = s.lines().filter(|l| l.starts_with("( cd '")).collect();
        assert_eq!(tu_lines.len(), 2, "应有 2 条逐 TU 编译行：\n{s}");
        for l in &tu_lines {
            assert!(l.contains(" -c "), "每个 TU 都必须带 -c：{l}");
        }
        // 私有宏必须原样保留（这就是 error_dlopen 的根因）
        assert_eq!(s.matches("-DENABLE_PLUGIN_LOADING=1").count(), 2);
        // 链接行仍要 -x c / -x none
        assert!(s.contains("-x c"), "{s}");
        assert!(s.contains("-x none"), "{s}");
        // sanitizer 从 argv 派生（这里没有 → 默认 fuzzer）
        assert!(s.contains("-fsanitize=fuzzer"), "{s}");
    }

    /// 回归：marker 必须带计划指纹，否则上一次失败的坏档案会被复用。
    #[test]
    fn build_script_from_plan_fingerprints_cache() {
        let mk = |argv: Vec<String>| {
            build_script_from_plan(
                Path::new("/src"),
                "0001",
                Path::new("/usr/bin/clang++"),
                &[],
                &[CovUnit {
                    stem: "a".into(),
                    workdir: std::path::PathBuf::from("/w"),
                    source: std::path::PathBuf::from("/s/a.cc"),
                    argv,
                }],
                &[],
            )
            .unwrap()
        };
        let a = mk(vec!["-DA=1".into(), "-c".into(), "a.cc".into()]);
        let b = mk(vec!["-DA=2".into(), "-c".into(), "a.cc".into()]);
        // 提取指纹行
        let fp = |s: &str| -> String {
            s.lines()
                .find(|l| l.contains("printf '%s'"))
                .unwrap_or("")
                .to_string()
        };
        assert_ne!(fp(&a), fp(&b), "计划变了指纹必须变");
    }

    /// 回归：链接行必须带 `-x c`（harness 前）与 `-x none`（libcov.a 前）。
    ///
    /// 为什么这条必须有：生产路径的 compiler 是 `facts.json` 的 `/usr/bin/clang++`，
    /// 它会把 `LLVMFuzzerTestOneInput` mangle 成 `_Z22LLVMFuzzerTestOneInputPKhm`，
    /// libFuzzer 的 main 找未修饰符号 → `undefined reference` → 链接必然失败。
    /// 而原来的测试传的是 `clang`（C 驱动），**结构上永远不可能复现这个 bug**
    /// （2026-11-18 某 C/C++ 媒体库 实测：四路全 skip，fuzz_cov_* 一个都不存在）。
    #[test]
    fn build_script_asserts_xc_and_xnone() {
        // 必须用**真实存在的源文件**：`build_script` 现在会在
        // "一个 stem 都找不到源文件"时返回 None（零编译行守卫，
        // 2026-11-20：`ar rcs cov/*.o: No such file or directory` 的根因）。
        let dir = std::env::temp_dir().join(format!("ffcov_xc_{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        std::fs::write(dir.join("alpha.c"), "int f(void){return 0;}").unwrap();
        let s = build_script(
            &dir,
            "0001",
            Path::new("/usr/bin/clang++"),   // ← 必须是 C++ 驱动，才能锁住 mangle 这个坑
            &[],
            &["alpha".to_string()],
            &[],
        )
        .expect("应生成脚本");
        let xc = s.find("-x c").expect("必须带 -x c");
        let harness = s.find("harness_0001.c").expect("必须有 harness");
        let xnone = s.find("-x none").expect("必须带 -x none");
        // 注意：libcov.a 在缓存检查那行也会出现，所以要定位**链接行**里的 --whole-archive
        let lib = s.find("--whole-archive").expect("必须有 --whole-archive 链接行");
        assert!(xc < harness, "-x c 必须在 harness 之前：{s}");
        assert!(harness < xnone, "-x none 必须在 harness 之后：{s}");
        assert!(xnone < lib, "-x none 必须在 libcov.a 之前（否则归档会被当源码读）：{s}");
    }

    /// 跑生成出来的脚本，返回 (是否成功, stderr, 墙钟)。
    ///
    /// 轮询而不是 `wait()`：万一哪天回归成"空转 1200s"，测试必须**失败**而不是挂死。
    fn run_cov_script(dir: &Path, script: &str) -> (bool, String, std::time::Duration) {
        use std::io::Read;
        let p = dir.join("cov.sh");
        std::fs::write(&p, script).unwrap();
        let start = std::time::Instant::now();
        let mut child = std::process::Command::new("bash")
            .arg(&p)
            .current_dir(dir)
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let mut status = None;
        while start.elapsed() < std::time::Duration::from_secs(60) {
            if let Some(s) = child.try_wait().unwrap() {
                status = Some(s);
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        let Some(st) = status else {
            let _ = child.kill();
            let _ = child.wait();
            panic!("脚本 60s 未结束：陈旧锁没有被识别，仍在 sleep 空转");
        };
        let mut err = String::new();
        if let Some(mut e) = child.stderr.take() {
            let _ = e.read_to_string(&mut err);
        }
        (st.success(), err, start.elapsed())
    }

    /// 单 TU 的覆盖率脚本。编译器用 `/bin/true`：编译"成功"但**不产 .o**，
    /// 于是后面的 `ar` 必然失败——正好用来给脚本收尾，且不依赖真实工具链。
    /// C++ 目标的覆盖率脚本必须编 `.cpp`、用 `-x c++`、走 C++ 驱动。
    ///
    /// 写死 `-x c` 时 clang++ 会把 C++ harness 当 C 编 → 覆盖率整轮记 null。
    #[test]
    fn cov_script_uses_cxx_for_cpp_target() {
        let dir = std::env::temp_dir().join(format!("ff_cov_cxx_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("build")).unwrap();
        // facts.json 声明 C++ 目标
        std::fs::write(
            dir.join("build/facts.json"),
            r#"{"libs":[],"include_dirs":[],"defines":[],"c_std":null,"cxx":true,"link_flags":[],"compiler":"/usr/bin/clang","manifest_sha256":"t"}"#,
        )
        .unwrap();
        std::fs::write(dir.join("a.cpp"), "int f(){return 0;}").unwrap();
        let script = build_script_from_plan(
            &dir,
            "0001",
            Path::new("/usr/bin/clang"),
            &[],
            &[CovUnit {
                stem: "a".into(),
                workdir: dir.clone(),
                source: dir.join("a.cpp"),
                argv: vec!["-c".into(), "a.cpp".into()],
            }],
            &[],
        )
        .expect("应生成脚本");
        assert!(
            script.contains("harness_0001.cpp"),
            "C++ 目标的 TU 必须是 .cpp：{script}"
        );
        // 只看 harness 那一行：运行时源（mirror/guard）是 .c，本来就应该继续 `-x c`。
        let harness_line = script
            .lines()
            .find(|l| l.contains("harness_0001.cpp"))
            .unwrap_or_else(|| panic!("脚本里没有 harness 编译行：{script}"));
        assert!(harness_line.contains("-x c++"), "harness 行必须 -x c++：{harness_line}");
        assert!(
            !harness_line.contains("-x c "),
            "harness 行不能残留 -x c：{harness_line}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn one_tu_cov_script(dir: &Path) -> String {
        std::fs::write(dir.join("a.c"), "int f(void){return 0;}").unwrap();
        build_script_from_plan(
            dir,
            "0001",
            Path::new("/bin/true"),
            &[],
            &[CovUnit {
                stem: "a".into(),
                workdir: dir.to_path_buf(),
                source: dir.join("a.c"),
                argv: vec!["-c".into(), "a.c".into()],
            }],
            &[],
        )
        .expect("应生成脚本")
    }

    /// 回归（2026-11-23 某 C 多媒体库实测 P0）：**陈旧 `lib_lock` 必须被识别并清理**。
    ///
    /// 事故链：19:33 一次建库被 SIGKILL → `trap` 不执行 → `lib_lock` 残留；
    /// 此后每次 coverage 都在 `mkdir` 失败上 `sleep 5` 空转 1200s 再 exit 1，
    /// 而父进程 300s 先判 degraded —— 表现为「日志停在派活那行、`coverage_report.md`
    /// 永不出现」，很容易被误判成"编译慢"。
    ///
    /// 这条测试真的把脚本跑起来：造一个持有者 pid 已不存在的锁，断言它秒级清理、
    /// 不空转，并且退出后锁真的没了（锁里有 pid 文件 → `rmdir` 必失败 → 必须 `rm -rf`）。
    #[test]
    fn cov_script_recovers_from_lock_held_by_dead_pid() {
        let dir = std::env::temp_dir().join(format!("ffcov_deadpid_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let cov = dir.join("build/cov");
        std::fs::create_dir_all(cov.join("lib_lock")).unwrap();
        // 持有者已死：pid 999999 基本不可能存在。
        std::fs::write(cov.join("lib_lock/pid"), "999999").unwrap();
        let script = one_tu_cov_script(&dir);

        let (ok, err, el) = run_cov_script(&dir, &script);
        assert!(
            err.contains("清理陈旧插桩库锁"),
            "必须报出清理陈旧锁：\n{err}\n--- script ---\n{script}"
        );
        assert!(!err.contains("仍在等"), "不该进等待分支：\n{err}");
        assert!(!ok, "ar 没 .o 可归档，脚本应以失败收尾：\n{err}");
        assert!(
            !cov.join("lib_lock").exists(),
            "退出后锁必须被放掉（锁内 pid 文件使 rmdir 失败 → 必须 rm -rf）：\n{err}"
        );
        assert!(
            el < std::time::Duration::from_secs(30),
            "清理陈旧锁必须是秒级，实测 {el:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// **该次运行 现场那把锁的真实形状**：`lib_lock` 里**没有 pid 文件**
    /// （出事时跑的旧脚本从不写 pid），只能按锁目录年龄判陈旧（`find -mmin +2`）。
    /// 这条覆盖的是分支 ②，和上一条（有 pid、持有者已死）互补。
    #[test]
    fn cov_script_recovers_from_lock_without_pid_file() {
        let dir = std::env::temp_dir().join(format!("ffcov_nopid_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let cov = dir.join("build/cov");
        let lock = cov.join("lib_lock");
        std::fs::create_dir_all(&lock).unwrap();
        // mtime 推到 5 分钟前，`-mmin +2` 才会命中
        let touched = std::process::Command::new("touch")
            .args(["-d", "5 minutes ago"])
            .arg(&lock)
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        assert!(touched, "需要 GNU touch 来伪造陈旧锁的 mtime");
        let script = one_tu_cov_script(&dir);

        let (ok, err, el) = run_cov_script(&dir, &script);
        assert!(
            err.contains("清理陈旧插桩库锁"),
            "无 pid 文件的残锁也必须被识别：\n{err}\n--- script ---\n{script}"
        );
        assert!(!ok, "ar 没 .o 可归档，脚本应以失败收尾：\n{err}");
        assert!(!lock.exists(), "退出后锁必须被放掉：\n{err}");
        assert!(
            el < std::time::Duration::from_secs(30),
            "必须秒级清理，实测 {el:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 回归（2026-11-23 某 C 多媒体库实测）：插桩编译必须并行，且脚本必须是合法 shell。
    ///
    /// 400 TU 串行 13–20 分钟 > `FAIO_COVERAGE_TIMEOUT_SECS` 默认 300 s，
    /// 串行等于每轮必判超时；并行度可被 `FAIO_COV_COMPILE_JOBS` 覆盖。
    #[test]
    fn cov_script_compiles_tus_in_parallel() {
        let dir = std::env::temp_dir().join(format!("ffcov_par2_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let unit = |stem: &str| CovUnit {
            stem: stem.into(),
            workdir: dir.clone(),
            source: dir.join(format!("{stem}.c")),
            argv: vec!["-c".into(), format!("{stem}.c")],
        };
        let s = build_script_from_plan(
            &dir,
            "0001",
            Path::new("/usr/bin/clang"),
            &[],
            &[unit("a"), unit("b")],
            &[],
        )
        .expect("应生成脚本");
        // 并行：xargs -0（不做引号解析）+ 逐条 `sh -c`
        assert!(s.contains("xargs -0 -r -P"), "编译必须并行：\n{s}");
        assert!(s.contains("sh -c {}"), "\n{s}");
        assert!(
            s.contains("tr '\\n' '\\0'"),
            "NUL 分隔避免 xargs 再解析引号：\n{s}"
        );
        // 两个 TU 都要在清单里，且各自带 -c
        let tu_lines: Vec<&str> = s.lines().filter(|l| l.starts_with("( cd '")).collect();
        assert_eq!(tu_lines.len(), 2, "应有 2 条逐 TU 编译行：\n{s}");
        for l in &tu_lines {
            assert!(l.contains(" -c "), "每个 TU 都必须带 -c：{l}");
        }
        // 陈旧锁识别三件套
        assert!(s.contains("lib_lock/pid"), "锁必须记录持有者 pid：\n{s}");
        assert!(s.contains("kill -0"), "必须用 kill -0 判活：\n{s}");
        assert!(
            s.contains("-mmin +2"),
            "无 pid 文件时按锁目录年龄判陈旧：\n{s}"
        );
        // 锁内有 pid 文件 → rmdir 必失败，脚本里不能再出现 rmdir
        assert!(!s.contains("rmdir"), "锁释放必须 rm -rf：\n{s}");
        // 必须是合法 shell
        let p = dir.join("cov.sh");
        std::fs::write(&p, &s).unwrap();
        let ok = std::process::Command::new("bash")
            .arg("-n")
            .arg(&p)
            .status()
            .map(|st| st.success())
            .unwrap_or(false);
        assert!(ok, "生成的脚本语法不合法：\n{s}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 回归（2026-11-23 某 C 多媒体库实测）：compile_commands.json **可以没有 `file` 字段**
    /// （某 C 多媒体库 就是这样，源文件只在 arguments 里）。旧实现按 `file` 取 stem →
    /// 全部 continue → 计划为空 → 静默退回 facts 口径 → 覆盖率永远失败。
    #[test]
    fn plan_uses_argv_source_when_file_field_missing() {
        let d = std::env::temp_dir().join(format!("ff_cdb_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let db = d.join("compile_commands.json");
        std::fs::write(
            &db,
            r#"[{"directory":"/w/src","arguments":["/usr/bin/clang","-O1","-I/inc","-c","-o","../build/bitstream.o","../src/utils/bitstream.c"]}]"#,
        )
        .unwrap();
        let units = plan_from_compile_db(&db, &["bitstream".to_string()]).expect("必须能规划");
        assert_eq!(units.len(), 1);
        assert_eq!(units[0].stem, "bitstream");
        assert!(units[0].source.to_string_lossy().ends_with("bitstream.c"));
        // 缺 file 且 argv 里也没有源文件 → 规划为空（不静默造字）
        std::fs::write(&db, r#"[{"directory":"/w","arguments":["/usr/bin/clang","-c"]}]"#).unwrap();
        assert!(plan_from_compile_db(&db, &["x".to_string()]).is_none());
        let _ = std::fs::remove_dir_all(&d);
    }

    /// 回归：profraw 用 `test -s`（0 字节必须在 merge 前就失败）。
    #[test]
    /// 回归（2026-11-21）：回放每个语料都必须关 ASLR。
    ///
    /// ASan 在高熵 ASLR 下启动期随机 SIGSEGV（本机实测 10~30%）：那一份语料
    /// 的 profraw 直接缺失，于是同一产物的 covered 在 3608~3679 之间抖，
    /// 棘轮把噪声判成回退。关掉 ASLR 后同一产物连跑三次都是 3699/8663。
    #[test]
    fn run_script_disables_aslr() {
        let s = run_script(
            Path::new("/src"),
            "0001",
            Path::new("/corpus"),
            Path::new("/cov/0001.profdata"),
            Path::new("/bin/fuzz_0001"),
        );
        let prefix = faio_agents::gate::aslr_off_prefix();
        if prefix.trim().is_empty() {
            // 没有 setarch 的机器上只能跳过（不能因此判失败）
            return;
        }
        assert!(
            s.contains(prefix.trim()),
            "回放脚本必须用 setarch -R 关 ASLR（否则语料被随机丢掉）：{s}"
        );
    }

    fn run_script_asserts_nonempty_profraw() {
        let s = run_script(
            Path::new("/src"),
            "0001",
            Path::new("/corpus"),
            Path::new("/cov/0001.profdata"),
            Path::new("/bin/fuzz_0001"),
        );
        assert!(s.contains("test -s "), "必须用 test -s 而不是 test -f：{s}");
        assert!(!s.contains("test -f "), "不得再用 test -f：{s}");
    }

    use super::*;

    /// 回归：build/*.o 为空时，必须能从静态库成员名推出 TU 清单。
    ///
    /// 2026-11-21 v14：build.sh 按 `CMakeFiles/heif.dir` 找对象，而 某 C/C++ 媒体库 的
    /// 目标在子目录 → 导出 0 个 .o → 覆盖率整槽跳过。归档成员才是真相。
    #[test]
    fn archive_source_stems_reads_member_names() {
        let dir = std::env::temp_dir().join(format!("ffar{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        for n in ["box.cc.o", "alpha.c.o"] {
            std::fs::write(dir.join(n), b"x").unwrap();
        }
        let ok = std::process::Command::new("ar")
            .current_dir(&dir)
            .args(["rcs", "libx.a", "box.cc.o", "alpha.c.o"])
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if !ok {
            // 没有 ar 的环境不判失败（CI 里通常有）
            return;
        }
        let got = archive_source_stems(&dir);
        assert_eq!(got, vec!["alpha".to_string(), "box".to_string()]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn object_stems_are_sorted_and_unique() {
        let d = std::env::temp_dir().join("faio-cov-c-stems");
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join("b.o"), b"x").unwrap();
        std::fs::write(d.join("a.o"), b"x").unwrap();
        std::fs::write(d.join("notes.txt"), b"x").unwrap();
        let stems = object_stems(&d);
        assert_eq!(stems, vec!["a", "b"]);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn empty_build_dir_yields_no_script() {
        assert!(build_script(
            Path::new("/src"),
            "0001",
            Path::new("clang"),
            &[],
            &[],
            &[]
        )
        .is_none());
    }

    #[test]
    fn build_script_has_profile_flags_and_lib_last() {
        // 必须用真实目录：build_script 现在靠 find_source 定位源文件，
        // 假路径 /src 下找不到 inflate.c 就不会生成编译行。
        let d = std::env::temp_dir().join("faio-cov-c-buildscript");
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join("lib")).unwrap();
        std::fs::write(d.join("lib/inflate.c"), b"/* stub */").unwrap();

        let s = build_script(
            &d,
            "0001",
            Path::new("clang"),
            &[format!("-I{}", d.display())],
            &["inflate".to_string()],
            &["-lz".to_string(), "-lexpat".to_string()],
        )
        .unwrap();
        assert!(s.contains("-fprofile-instr-generate"), "{s}");
        assert!(s.contains("-fcoverage-mapping"), "{s}");
        assert!(s.contains("inflate.c"), "{s}");
        assert!(s.contains("ar rcs"), "{s}");
        // 链接顺序：只看那条 -fsanitize=fuzzer 的链接命令行——
        // `ar rcs libcov.a` 那一行更早，用全局 find 会抓到错误的库路径。
        let link = s
            .lines()
            .find(|l| l.contains("-fsanitize=fuzzer"))
            .expect("必须有链接命令行");
        // 2026-11-25：harness 与运行时源**先 `-c` 编成对象**再链接
        // （直接多源 + 单个 `-o` 会让 clang 报 "cannot specify -o when generating
        // multiple output files"，整份插桩脚本中止）。
        let compile = s
            .lines()
            .find(|l| l.contains("harness_0001.c") && l.contains(" -c "))
            .expect("harness 必须有独立的 -c 编译行");
        assert!(!link.contains("harness_0001.c"), "链接行不得再直接吃源文件：{link}");
        let h = link
            .find("harness_0001.o")
            .expect("链接行要有 harness 对象");
        let l = link.find("libcov.a").expect("链接行要有静态库");
        // 分母口径：整库链接。没有 whole-archive，静态库只拉被引用的对象，
        // 分母就退化成"子集并集"，跨轮不可比（2026-11-15 json-c 实测）。
        let wa = link.find("--whole-archive").expect("必须 --whole-archive 整库链接");
        let nwa = link.find("--no-whole-archive").expect("必须 --no-whole-archive 收尾");
        assert!(wa < l && l < nwa, "静态库必须夹在 whole-archive 中间：{link}");
        assert!(h < l, "静态库必须在 harness 之后：{link}");

        // 回归：外部库必须出现在链接行里，且在静态库**之后**。
        //
        // 静态库只拉取被引用的目标文件，所以「不传 link_flags」不会让所有 harness
        // 都失败 —— 恰好没引用外部符号的那一路能链上，其余的静默丢覆盖率。
        // 2026-11-14 libarchive r1 就是这样：0001 链上、0002/0003 判「插桩构建失败」，
        // 分母缩水成一个二进制。
        let z = link.find("-lz").expect("链接行必须带 facts 的 link_flags");
        let e = link.find("-lexpat").expect("link_flags 要全部带上");
        assert!(l < z && l < e, "外部库必须在静态库之后：{link}");
    }

    #[test]
    fn run_script_sets_profraw_and_merges() {
        let s = run_script(
            Path::new("/src"),
            "0001",
            Path::new("/corpus"),
            Path::new("/cov/0001.profdata"),
            Path::new("/src/build/cov/fuzz_cov_0001"),
        );
        assert!(s.contains("LLVM_PROFILE_FILE"), "{s}");
        assert!(s.contains("0001.profraw"), "{s}");
        assert!(s.contains("llvm-profdata merge"), "{s}");
        assert!(s.contains("0001.profdata"), "{s}");
    }

    #[test]
    fn paths_stay_inside_build_and_cov_root() {
        let p = paths(Path::new("/src"), Path::new("/out/cov"), "0007");
        assert_eq!(p.lib, PathBuf::from("/src/build/cov/libcov.a"));
        assert_eq!(p.bin, PathBuf::from("/src/build/cov/fuzz_cov_0007"));
        assert_eq!(p.profdata, PathBuf::from("/out/cov/0007.profdata"));
    }
}

/// 2026-11-25 P1-2 回归：db 漏掉的 TU 要补进计划，且**合成 TU 编译失败不得中止整份脚本**。
#[cfg(test)]
mod extra_tu_tests {
    use super::*;

    #[test]
    fn synthesizes_missing_tu_and_makes_its_failure_nonfatal() {
        let root = std::env::temp_dir().join(format!("ff_extra_tu_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let qjs = root.join("quickjs");
        std::fs::create_dir_all(&qjs).unwrap();
        for (src, obj) in [("quickjs.c", "quickjs.o"), ("dtoa.c", "dtoa.o")] {
            std::fs::write(qjs.join(src), "int x;").unwrap();
            std::fs::write(qjs.join(obj), "").unwrap();
        }
        // db 只覆盖 quickjs.c
        let units = vec![CovUnit {
            stem: "quickjs".to_string(),
            workdir: qjs.clone(),
            source: qjs.join("quickjs.c"),
            argv: vec!["-I".into(), "/inc".into(), "-c".into(), "quickjs.c".into()],
        }];
        let (extra, synth) = merge_extra_tus(&root, &units);
        assert_eq!(synth, vec!["dtoa".to_string()], "应补出 dtoa 这个漏掉的 TU");
        assert_eq!(extra.len(), 1);
        let u = &extra[0];
        assert_eq!(u.stem, "dtoa");
        assert!(
            u.argv.iter().any(|a| a.ends_with("dtoa.c")),
            "克隆的命令行必须指向新源文件：{:?}",
            u.argv
        );
        assert!(
            !u.argv.iter().any(|a| a.ends_with("quickjs.c")),
            "模板里的旧源文件必须被换掉：{:?}",
            u.argv
        );

        let mut all = units.clone();
        all.extend(extra);
        let script = build_script_from_plan_with_synth(
            &root,
            "0001",
            Path::new("/bin/true"),
            &[],
            &all,
            &[],
            &synth,
        )
        .expect("脚本");
        assert!(
            script.contains("SYNTH_FAIL dtoa"),
            "合成 TU 的失败必须被兜住并记日志"
        );
        assert_eq!(
            script.matches("|| {").count(),
            1,
            "只有合成 TU 带兜底，db 来的 TU 仍要 set -eu 中止"
        );
        let _ = std::fs::remove_dir_all(&root);
    }
}

/// 2026-11-25 P0-3 回归：`-DLLVMFuzzerTestOneInput=ff_harness_body` 必须加在
/// **harness** 上，不能加在 guard 对象上（加错方向 → 链接期
/// "multiple definition" + "undefined reference to ff_harness_body"）。
#[cfg(test)]
mod guard_define_tests {
    use super::*;

    #[test]
    fn body_define_goes_on_harness_compile_line_only() {
        let dir = std::env::temp_dir().join(format!("ff_guard_def_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("a.c"), "int f(void){return 0;}").unwrap();
        let units = vec![CovUnit {
            stem: "a".to_string(),
            workdir: dir.clone(),
            source: dir.join("a.c"),
            argv: vec!["-c".into(), "a.c".into()],
        }];
        let s = build_script_from_plan(
            &dir,
            "0001",
            Path::new("/bin/true"),
            &[],
            &units,
            &[],
        )
        .expect("脚本");
        for line in s.lines() {
            if !line.contains("ff_harness_body") {
                continue;
            }
            assert!(
                line.contains("harness_0001.c"),
                "改名宏只能出现在 harness 编译行，实际：{line}"
            );
            assert!(
                !line.contains("ffz_guard.c"),
                "guard 自己必须保留真入口 LLVMFuzzerTestOneInput，实际：{line}"
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
