//! C/C++ 的工具工厂：`compile_and_check_harness` 与 `run_and_check_build_script`。
//!
//! 这两个工具就是 Rust 侧 `tool_rust` 的等价物，但语义不同：
//!
//! - **Rust**：`cargo fuzz build` 一条命令把库和 target 一起编了。
//! - **C**：库先由 `build/build.sh` 插桩构建（一次，7200s），每个 harness 只是
//!   链接上去（秒级）。所以这里是**两个**工具而不是一个。
//!
//! 没有 `build.sh` 时退化为 T0 单文件模式：直接 `clang harness.c src/*.c`。

use crate::tool::{CommandRunner, FileSandbox, ShellSpec, Tool, ToolError};
use async_trait::async_trait;
use faio_core::{BuildFacts, InstrumentationProof, ProofFailure, SourceShape};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

/// `build.sh` 的硬超时（对齐原 FuzzAgent 的 7200s）。
pub const BUILD_SCRIPT_TIMEOUT: Duration = Duration::from_secs(7200);

/// 插桩构建的产物目录。
pub const BUILD_DIR: &str = "build";

/// 三套插桩的分层目录（对齐原 FuzzAgent：basic / sanitizer / coverage）。
pub fn tier_dir(src: &Path, tier: &str) -> PathBuf {
    src.join(BUILD_DIR).join(tier)
}

/// 收集 `dir` 下所有 `.a` 静态库（按名字排序，保证链接顺序稳定）。
pub fn collect_libs(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let Ok(rd) = std::fs::read_dir(dir) else {
        return out;
    };
    for e in rd.flatten() {
        let p = e.path();
        if p.extension().and_then(|s| s.to_str()) == Some("a") {
            out.push(p);
        }
    }
    out.sort();
    out
}

/// 从 `build/` 目录推断 `BuildFacts`。
///
/// 只填能**机械确定**的字段：库文件、编译器路径。`-I`/`-D` 无法从产物反推，
/// 必须由 `build.sh` 写进 `build/facts.json`（缺省则该字段为空）。
/// 这是刻意的：宁可少填，也不要猜错一个 `-D` 让所有 harness 编不过。
pub fn facts_from_dir(src: &Path, compiler: Option<PathBuf>) -> BuildFacts {
    match try_facts_from_dir(src, compiler.clone()) {
        Ok(f) => f,
        Err(_) => BuildFacts {
            libs: collect_libs(&src.join(BUILD_DIR)),
            compiler,
            ..Default::default()
        },
    }
}

/// `facts.json` 的**严格**读取：文件不在、JSON 不合法、schema 不认识都要报错。
///
/// 为什么必须严格（2026-11-21 评审 P0-5）：原来 `serde` 解析失败会**静默**退回
/// "只填 libs" 的默认值 —— 于是 `-I`/`-D` 全空，每条 harness "找不到头文件"，
/// K 路各烧 20 个 epoch 重写 harness。一个字段类型写错，换掉一整轮预算，
/// 而错因（`build/facts.json` 里 `defines` 写成了字符串数组）永远不会出现在日志里。
pub fn try_facts_from_dir(
    src: &Path,
    compiler: Option<PathBuf>,
) -> Result<BuildFacts, String> {
    let facts_path = src.join(BUILD_DIR).join("facts.json");
    let text = std::fs::read_to_string(&facts_path).map_err(|e| {
        format!(
            "读不到 {}（harness 的编译参数无从得知）：{e}",
            facts_path.display()
        )
    })?;
    let mut f: BuildFacts = serde_json::from_str(&text).map_err(|e| {
        // **把 schema 错误原文吐出来**：只写"facts.json 解析失败"时，
        // 上一轮实测花了很久才反推出是 `defines` 的二维数组写成了字符串数组。
        let head: String = text.lines().take(40).collect::<Vec<_>>().join("\n");
        format!(
            "{} 不是合法的 BuildFacts JSON：{e}\n-- 前 40 行 --\n{head}",
            facts_path.display()
        )
    })?;
    if f.compiler.is_none() {
        f.compiler = compiler;
    }
    if f.libs.is_empty() {
        f.libs = collect_libs(&src.join(BUILD_DIR));
    }
    if f.libs.is_empty() {
        return Err(format!(
            "{} 里没有 libs，且 {} 下也没有 .a —— 库必须编成静态库",
            facts_path.display(),
            src.join(BUILD_DIR).display()
        ));
    }
    // **以构建系统为准补全三项**（P0，2026-11-29 POCO 首轮）：LLM 手写的 facts
    // 不含 vendored 依赖 include、不含库自身的 C++ 标准、`-lNAME` 也可能解析不了。
    derive_facts_from_build_system(src, &mut f);
    Ok(f)
}

/// C++ 翻译单元的默认标准（build.sh 没声明 `c_std` 时用）。
pub const DEFAULT_CXX_STD: &str = "c++17";

/// 找 `CMakeCache.txt`（`<build>/**/CMakeCache.txt`，最深 2 层）。
pub fn find_cmake_cache(build_dir: &Path) -> Option<PathBuf> {
    let direct = build_dir.join("CMakeCache.txt");
    if direct.is_file() {
        return Some(direct);
    }
    let rd = std::fs::read_dir(build_dir).ok()?;
    for e in rd.flatten() {
        let p = e.path();
        if !p.is_dir() {
            continue;
        }
        let c = p.join("CMakeCache.txt");
        if c.is_file() {
            return Some(c);
        }
    }
    None
}

/// `CMakeCache.txt` 里构建系统**自己选中**的库目录（`*_LIBRARY:FILEPATH=/x/libfoo.so`）。
///
/// 为什么必须读它（2026-11-29 POCO 首轮）：LLM 写的 `facts.link_flags` 是 `-lssl`，
/// 而本机没有 `libssl-dev`（只有 `libssl.so.3` 运行时）；CMake 实际用的是 conda 的
/// OpenSSL（`OPENSSL_SSL_LIBRARY:FILEPATH=/home/wlk/miniconda3/lib/libssl.so`）。
/// 没有这个目录，`-lssl` 永远解析不了 —— 4 路 harness 各烧 20 epoch 才发现。
pub fn cmake_cache_lib_sources(build_dir: &Path) -> Vec<faio_core::lang::c::build::LinkPrefixSource> {
    use faio_core::lang::c::build::LinkPrefixSource;
    let Some(cache) = find_cmake_cache(build_dir) else {
        return Vec::new();
    };
    let Ok(text) = std::fs::read_to_string(&cache) else {
        return Vec::new();
    };
    let mut out: Vec<LinkPrefixSource> = Vec::new();
    for line in text.lines() {
        let Some((key, val)) = line.split_once('=') else {
            continue;
        };
        if !key.contains("_LIBRARY:FILEPATH") {
            continue;
        }
        for tok in val.split(';') {
            let t = tok.trim();
            if !t.starts_with('/') || t.contains("NOTFOUND") {
                continue;
            }
            let p = std::path::Path::new(t);
            let ext_ok = p
                .extension()
                .and_then(|e| e.to_str())
                .map(|e| matches!(e, "a" | "so" | "dylib" | "lib") || e.starts_with("so."))
                .unwrap_or(false);
            // **必须真实存在**：只判"绝对路径"会把写错/过期路径也当可信来源
            // （2026-11-29 第二轮复审：那是信任链第一环）。
            if !p.is_file() || !ext_ok {
                continue;
            }
            let Some(dir) = p.parent().map(|x| x.display().to_string()) else {
                continue;
            };
            let file_sha256 = std::fs::read(p)
                .map(|b| crate::gate::sha256_hex(&b))
                .unwrap_or_default();
            if out.iter().any(|x| x.dir == dir && x.key == key) {
                continue;
            }
            out.push(LinkPrefixSource {
                dir,
                // 变量名去掉 CMake 的类型后缀（`OPENSSL_SSL_LIBRARY:FILEPATH` → 变量名）
                key: key.split(':').next().unwrap_or(key).to_string(),
                file: t.to_string(),
                file_sha256,
            });
        }
    }
    out
}

/// `CMakeCache.txt` 里构建系统**自己选中**的库目录（`*_LIBRARY:FILEPATH=/x/libfoo.so`）。
///
/// 为什么必须读它（2026-11-29 POCO 首轮）：LLM 写的 `facts.link_flags` 是 `-lssl`，
/// 而本机没有 `libssl-dev`（只有 `libssl.so.3` 运行时）；CMake 实际用的是 conda 的
/// OpenSSL（`OPENSSL_SSL_LIBRARY:FILEPATH=/home/wlk/miniconda3/lib/libssl.so`）。
/// 没有这个目录，`-lssl` 永远解析不了 —— 4 路 harness 各烧 20 epoch 才发现。
pub fn cmake_cache_lib_dirs(build_dir: &Path) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for src in cmake_cache_lib_sources(build_dir) {
        if !out.contains(&src.dir) {
            out.push(src.dir);
        }
    }
    let Some(cache) = find_cmake_cache(build_dir) else {
        return out;
    };
    let Ok(text) = std::fs::read_to_string(&cache) else {
        return out;
    };
    // include 目录同样算"构建系统的选择"（只用于 env_guard 的已声明前缀，
    // 不进 `-L`：它不是库搜索目录）
    for line in text.lines() {
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        if !k.contains("_INCLUDE_DIR:PATH") {
            continue;
        }
        let t = v.trim();
        if t.starts_with('/') && !t.contains("NOTFOUND") && std::path::Path::new(t).is_dir() {
            let s = t.to_string();
            if !out.contains(&s) {
                out.push(s);
            }
        }
    }
    out
}

/// 从 `compile_commands.json` 取**库自己编译时用的 C++ 标准**（出现最多的 `-std=`）。
pub fn compile_db_cxx_std(build_dir: &Path) -> Option<String> {
    let db = find_compile_db(build_dir)?;
    let text = std::fs::read_to_string(&db).ok()?;
    let v: serde_json::Value = serde_json::from_str(&text).ok()?;
    let arr = v.as_array()?;
    let mut counts: std::collections::BTreeMap<String, usize> = std::collections::BTreeMap::new();
    for e in arr {
        let args: Vec<String> = match (e.get("arguments").and_then(|a| a.as_array()),
                                      e.get("command").and_then(|c| c.as_str())) {
            (Some(a), _) => a.iter().filter_map(|x| x.as_str().map(|s| s.to_string())).collect(),
            (None, Some(c)) => c.split_whitespace().map(|s| s.to_string()).collect(),
            _ => continue,
        };
        for a in args {
            if let Some(std) = a.strip_prefix("-std=") {
                if std.contains("++") {
                    *counts.entry(std.to_string()).or_insert(0) += 1;
                }
            }
        }
    }
    counts.into_iter().max_by_key(|(_, n)| *n).map(|(s, _)| s)
}

/// **把 facts 从构建系统补全**（2026-11-29 POCO 首轮，P0）。
///
/// `facts.json` 是 LLM 手写的，它不知道本机环境：漏 vendored 依赖的 include、
/// 漏库自己的 C++ 标准、`link_flags` 写 `-lNAME` 而本机没有 dev 包。
/// 这三类事实其实都在构建产物里：`compile_commands.json`（`-I` 全集、`-std=`）
/// 与 `CMakeCache.txt`（`*_LIBRARY` / `*_INCLUDE_DIR` 的绝对路径）。
///
/// 规则（只增不改，避免破坏既有目标的正确配置）：
/// - `include_dirs`：并入 compile database 的 `-I` 全集；
/// - `c_std`：缺省或不是 C++ 标准时，用 compile database 的 `-std=`；
/// - `link_flags`：并入 CMakeCache 的库目录（`-L<dir>`），让 `-lNAME` 能解析。
pub fn derive_facts_from_build_system(src: &Path, f: &mut BuildFacts) {
    let build_dir = src.join(BUILD_DIR);
    // ① include_dirs
    for d in compile_db_include_dirs(&build_dir) {
        if !f.include_dirs.iter().any(|p| p.display().to_string() == d) {
            f.include_dirs.push(std::path::PathBuf::from(d));
        }
    }
    // ② C++ 标准：**只在缺省、且目标确实是 C++ 时**才填。
    //
    // 旧写法是"只要现有值不是 C++ 标准就覆盖"，于是 `c_std=Some("c11")` 的纯 C 目标
    // 会被 compile db 里的 C++ TU 抢改成 `gnu++20`；而 `target_is_cxx()` 看到 c_std 是
    // C++ 标准就返回 true → `tu_ext_for()` 给 `.cpp` → **纯 C 库的 harness 被当 C++ 编**
    // （2026-11-29 第二轮复审指出）。
    if f.c_std.is_none() && (f.cxx == Some(true) || target_is_cxx(src, f)) {
        if let Some(std) = compile_db_cxx_std(&build_dir) {
            f.c_std = Some(std);
        }
    }
    // ③ 链接目录 + **来源记录**（可信来源必须可审计）
    let sources = cmake_cache_lib_sources(&build_dir);
    let mut extra: Vec<String> = Vec::new();
    for src in &sources {
        let flag = format!("-L{}", src.dir);
        if !f.link_flags.iter().any(|x| x == &flag) {
            extra.push(flag);
        }
        if !f.link_prefix_sources.iter().any(|x| x.dir == src.dir) {
            f.link_prefix_sources.push(src.clone());
        }
    }
    if !extra.is_empty() {
        // `-L` 放最前面：链接器按顺序搜索，库必须在 `-l` 之前出现。
        for (i, flag) in extra.into_iter().enumerate() {
            f.link_flags.insert(i, flag);
        }
    }
}

/// 在 `PATH` 里找可执行文件。
///
/// 为什么需要：`facts.compiler` 可能只是裸名字（`clang`）。此时
/// `Path::with_file_name("clang++")` 得到的是**相对路径**，`exists()` 相对当前工作目录
/// 判断 → 永远是 false → 退回 C 驱动。2026-11-29 cpp-httplib R1 现场就是这么退回去的：
/// `clang -std=c++17 harness.cpp ffz_mirror.c ffz_guard.c` 报两条
/// `invalid argument '-std=c++17' not allowed with 'C'`（两条 = 两个 .c 运行时源）。
fn which_on_path(name: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path)
        .map(|d| d.join(name))
        .find(|p| p.is_file())
}

/// 先找同目录同名文件，再查 `PATH`；都没有就退回原编译器
/// —— 宁可给出一条读得懂的链接错误，也不要在事实层直接失败。
fn resolve_toolchain(compiler: &Path, alt: &str) -> PathBuf {
    if let Some(parent) = compiler.parent().filter(|p| !p.as_os_str().is_empty()) {
        let p = parent.join(alt);
        if p.is_file() {
            return p;
        }
    }
    if let Some(p) = which_on_path(alt) {
        return p;
    }
    compiler.to_path_buf()
}

/// C++ 驱动：`clang` 不会自动链 libstdc++，`std::string` 会缺符号。
pub fn cxx_compiler(compiler: &Path) -> PathBuf {
    let name = compiler
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_string();
    if name.contains("++") {
        return compiler.to_path_buf();
    }
    let alt = match name.as_str() {
        "clang" => "clang++",
        "gcc" => "g++",
        "cc" | "c89" | "c99" => "c++",
        _ => return compiler.to_path_buf(),
    };
    resolve_toolchain(compiler, alt)
}

/// 反推 C 驱动（`clang++` → `clang`，`g++` → `gcc`，`c++` → `cc`）。
///
/// C++ 目标的两步构建要用它把运行时源（`.c`）单独编成 `.o`：
/// 交给 `clang++` 会被当 C++ 编（入口符号被 mangle → libFuzzer 找不到），
/// 给 C 驱动加 `-std=c++17` 又直接报 `not allowed with 'C'`。
pub fn c_compiler(compiler: &Path) -> PathBuf {
    let name = compiler
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_string();
    let alt: String = match name.as_str() {
        "g++" => "gcc".to_string(),
        "c++" => "cc".to_string(),
        n if n.ends_with("++") => n.trim_end_matches("++").to_string(),
        _ => return compiler.to_path_buf(),
    };
    resolve_toolchain(compiler, &alt)
}

/// `c_std` 是不是 C++ 标准（`c++17` / `gnu++20` …）。
pub fn is_cxx_std(std: &str) -> bool {
    std.starts_with("c++") || std.starts_with("gnu++")
}

/// 目标是不是 C++。判据全部可机械判定，只看构建产物与源树，不看模型自述：
///
/// 1. `facts.cxx`（build.sh 显式声明）；
/// 2. `facts.c_std` 是 C++ 标准；
/// 3. 源树里有 `.cpp`/`.cc`/`.cxx` 源文件（排除 `build/`）——header-only 的 C++
///    库（cpp-httplib / Crow）几乎没有 `.c`，靠这条兜底。
pub fn target_is_cxx(src: &Path, facts: &BuildFacts) -> bool {
    if let Some(v) = facts.cxx {
        return v;
    }
    if let Some(std) = facts.c_std.as_deref() {
        if is_cxx_std(std) {
            return true;
        }
    }
    has_cxx_sources(src, 400)
}

/// 源树里有没有 C++ 源文件。`build/` 是产物目录，跳过；`budget` 防止在大仓库里扫穿。
fn has_cxx_sources(dir: &Path, mut budget: usize) -> bool {
    let Ok(it) = std::fs::read_dir(dir) else {
        return false;
    };
    for e in it.flatten() {
        if budget == 0 {
            return false;
        }
        budget -= 1;
        let name = e.file_name().to_string_lossy().to_string();
        if name == "build" || name.starts_with('.') {
            continue;
        }
        let Ok(md) = e.metadata() else {
            continue;
        };
        if md.is_dir() {
            if has_cxx_sources(&e.path(), budget) {
                return true;
            }
            continue;
        }
        if let Some(ext) = e.path().extension().and_then(|x| x.to_str()) {
            if matches!(ext, "cpp" | "cc" | "cxx" | "c++") {
                return true;
            }
        }
    }
    false
}

/// harness 翻译单元的扩展名（`c` / `cpp`），由目标语言决定。
///
/// 编译工具、gate 的 `compiled_path`、覆盖率脚本三处**必须**用同一个函数取扩展名，
/// 否则"编的是 .cpp、查的是 .c"会退化成 `compiled_matches` 恒假。
pub fn tu_ext_for(src: &Path) -> &'static str {
    let facts = facts_from_dir(src, None);
    if target_is_cxx(src, &facts) {
        "cpp"
    } else {
        "c"
    }
}

/// 组装一条 clang 编译命令。
///
/// 顺序：编译期参数 → `-o 输出` → 源文件 → **静态库** → `-lXXX` 与 rpath。
/// （静态库必须在 `-lXXX` 之前，否则库里引用外部库的符号解不开。）
pub fn clang_command(compiler: &Path, facts: &BuildFacts, source: &Path, out: &Path) -> String {
    // **TU 语言由扩展名决定**（clang 驱动按扩展名选语言：`clang++ foo.c` 仍把 foo.c 当 C 编）。
    // 2026-11-29 cpp-httplib R1 实测：C++ 库的 harness 落成 `.c` → `static_assert` 语法错、
    // `csignal` 找不到 → 4 路 `k_admitted=0`。
    let is_cxx = matches!(
        source.extension().and_then(|e| e.to_str()),
        Some("cpp") | Some("cc") | Some("cxx") | Some("c++")
    );
    let orig_compiler = compiler;
    let compiler = if is_cxx {
        cxx_compiler(orig_compiler)
    } else {
        orig_compiler.to_path_buf()
    };
    // **harness TU 永远是 C**：body 由 `c_lang::wrap_body` 包成 C，
    // 公开头（某 C/C++ 媒体库/heif*.h）也是 C API。
    // 但 `facts.c_std` 描述的是**库**的编译标准（某 C/C++ 媒体库 的 build.sh 写 "c++20"），
    // 原样喂给 C 驱动会得到：
    //   error: invalid argument '-std=c++20' not allowed with 'C'
    // → 每个槽位第一次 invoke 就失败（2026-11-20 某 C/C++ 媒体库-v7 R1 实测 4/4，
    //   四路各烧满 20 epoch 重写 harness，约 300 万 token 全废）。
    //
    // 只丢 C++ 标准：`c11` 之类照旧透传（zlib/expat 行为不变）；
    // `c_std == None` 时保持 clang 默认（gnu17），实测可编可链。
    let mut facts = facts.clone();
    if is_cxx {
        // C++ TU：C 标准会直接报 `invalid argument '-std=c11' not allowed with 'C++'`，
        // C++ 标准照用；都没声明时给 `c++17`（Crow 要求 C++11+，httplib 要求 C++11+）。
        let ok = facts.c_std.as_deref().map(is_cxx_std).unwrap_or(false);
        if !ok {
            facts.c_std = Some(DEFAULT_CXX_STD.to_string());
        }
    } else if let Some(std) = facts.c_std.as_deref() {
        // C TU：`c_std` 描述的是**库**的编译标准，C++ 标准不能进 C 驱动
        if is_cxx_std(std) {
            facts.c_std = None;
        }
    }
    let facts = &facts;
    let mut parts: Vec<String> = vec![
        compiler.display().to_string(),
        "-g".into(),
        // **DWARF 版本必须和系统链接器匹配**（2026-11-23 某 C 多媒体库实测）：
        // clang 14 默认产出 DWARF5，而 Ubuntu 22.04 的 GNU ld 2.38 读到
        // 某些 FORM（0x23）直接报 `DWARF error: invalid or unhandled FORM value`，
        // 链接失败。机器上没有 lld/gold/mold，只能把调试信息降到 DWARF4。
        // 纯工具链兼容性，与具体目标/库无关。
        "-gdwarf-4".into(),
        "-O1".into(),
        "-fno-omit-frame-pointer".into(),
        // UBSan 一起链：整数溢出/移位/除零这类漏洞只靠 ASan 永远看不到（评审第③项）。
        // 整数截断（保留）：截断更容易导致真实的尺寸/索引错误。
        // **不启用 unsigned-integer-overflow**：C 里无符号回绕是定义良好的行为，
        // 哈希函数与 UTF-8 解码器都故意依赖它 —— 2026-11-18 实测 harfbuzz 上
        // 命中的 2 个 crash 全都是这类良性回绕，零真实价值。
        "-fsanitize=fuzzer,address,undefined,implicit-integer-truncation,implicit-signed-integer-truncation".into(),
        // **只让 ASan 硬崩**（2026-11-22 实测）：UBSan 报告（enum-load / null-arg /
        // signed-overflow）若也 abort，一片 148s 的预算会被"同一处良性 UB"啃成 ~37s：
        // 实测 67 个 artifact 全是 `memcpy(dst,nullptr,0)`，ETR 只有 0.18。
        // 改成 `=address` 后 UBSan 仍**插桩**（`-fsanitize=…,undefined` 不变），
        // 只是不再 abort —— 证据从 stderr 采集（见 fuzzlog::first_site / ub_sightings）。
        // 想要旧行为：`FAIO_UBSAN_HARD_FAIL=all`。
        ubsan_hard_fail_flag().into(),
        // glibc 的 FORTIFY：把 memcpy/memset 换成带长度校验的版本。
        // 编译期能确定目标缓冲区大小时，写超直接 abort（→ crash artifact）。
        // 成本为零（只加长度比较），与 ASan 兼容。
        "-D_FORTIFY_SOURCE=3".into(),
    ];
    parts.extend(facts.compile_args());
    if is_cxx {
        // **C++ 目标必须分两步编**（2026-11-29 cpp-httplib R1 实测）：
        // ① 运行时源（`ffz_mirror.c` / `ffz_guard.c`）是 C，塞进 `clang++` 同名命令会被
        //    当 C++ 编（`-Wdeprecated` 警告），入口符号被 mangle → libFuzzer 找不到
        //    `LLVMFuzzerTestOneInput`；而给 C 驱动加 `-std=c++17` 又直接报
        //    `invalid argument '-std=c++17' not allowed with 'C'`（两个运行时源 = 两条
        //    一模一样的报错，正是四路 harness 全灭的现场）。
        // ② `-DLLVMFuzzerTestOneInput=ff_harness_body` 只许作用在 harness 上，
        //    否则 guard 自己的真入口也被改名。单条命令做不到这两件事。
        let c_cc = c_compiler(orig_compiler);
        let mut runtime: Vec<std::path::PathBuf> = Vec::new();
        match mirror_runtime_source() {
            Some(m) => runtime.push(m),
            None => return format!("{} -ff-runtime-materialize-failed", compiler.display()),
        }
        let guard_on = guard_input_enabled();
        if guard_on {
            if let Some(g) = guard_runtime_source() {
                runtime.push(g);
            }
        }
        let mut script = String::from("set -e\n");
        let mut objs: Vec<String> = Vec::new();
        for (i, rt) in runtime.iter().enumerate() {
            let obj = out.with_extension(format!("rt{i}.o"));
            script.push_str(&format!(
                "{} -g -O1 -c -x c {} -o {}\n",
                c_cc.display(),
                rt.display(),
                obj.display()
            ));
            objs.push(obj.display().to_string());
        }
        parts.push("-o".into());
        parts.push(out.display().to_string());
        parts.push(source.display().to_string());
        if guard_on {
            parts.push("-DLLVMFuzzerTestOneInput=ff_harness_body".into());
        }
        if oracle_enabled() {
            if let Some(h) = oracle_header_source() {
                parts.push("-include".into());
                parts.push(h.display().to_string());
            }
        }
        parts.extend(objs);
        for w in crate::lang::c::build_heal::repair_link_dirs(&facts.link_flags) {
            eprintln!("[ff] 依赖目录软链: {w}");
        }
        parts.extend(facts.link_args());
        script.push_str(&parts.join(" "));
        script.push('\n');
        return script;
    }
    parts.push("-o".into());
    parts.push(out.display().to_string());
    parts.push(source.display().to_string());
    // 共享内存镜像运行时：崩溃前把输入落到 /dev/shm（栈溢出时唯一能拿到输入的办法）。
    // 找不到源文件就跳过 —— 可选机制不能让 harness 编不过。
    // **mirror 必须永远带**：`inject_mirror_record` 是无条件注入调用的，
    // 少链一个就是 undefined reference。物化失败 → 硬错误标记。
    match mirror_runtime_source() {
        Some(m) => parts.push(m.display().to_string()),
        None => return format!("{} -ff-runtime-materialize-failed", compiler.display()),
    }
    // **guard page 输入包装**（2026-11-23 通用改动）：把 LLM 写的
    // `LLVMFuzzerTestOneInput` 重命名为 body，由 ffz_guard.c 提供真入口。
    // 效果：任何越过输入末尾的读（同一 allocation 内 / 未插桩 .so / SIMD）
    // 都变成 SIGSEGV → artifact，关闭 ASan 结构性看不见的那一类。
    // `FAIO_GUARD_INPUT=0` 可回退。
    if guard_input_enabled() {
        parts.push("-DLLVMFuzzerTestOneInput=ff_harness_body".into());
        if let Some(g) = guard_runtime_source() {
            parts.push(g.display().to_string());
        }
    }
    // **通用 oracle 头**（2026-11-23）：`-include` 强制注入，harness 无需自己 #include。
    // 只提供宏（长度守恒 / 往返等价 / 截断拒绝 / 任意不变量），**是否适用、写哪条
    // 由 harness 作者（LLM）读源码判断** —— 这里不含任何格式/库名。
    // `FAIO_ORACLE=0` 可回退。
    if oracle_enabled() {
        if let Some(h) = oracle_header_source() {
            parts.push("-include".into());
            parts.push(h.display().to_string());
        }
    }
    // 链接前修悬空 dev 软链（`link_args()` 是纯渲染 getter，不做 I/O；2026-11-21 评审）
    for w in crate::lang::c::build_heal::repair_link_dirs(&facts.link_flags) {
        eprintln!("[ff] 依赖目录软链: {w}");
    }
    parts.extend(facts.link_args());
    parts.join(" ")
}

/// 通用 oracle 头是否注入（默认启用，`FAIO_ORACLE=0` 关闭）。
pub fn oracle_enabled() -> bool {
    std::env::var("FAIO_ORACLE")
        .map(|v| v != "0")
        .unwrap_or(true)
}

/// `ffz_oracle.h` 的位置（与 guard/mirror 同一套候选路径）。
pub fn oracle_header_source() -> Option<std::path::PathBuf> {
    materialize_embedded("ffz_oracle.h", include_str!("../../../../faio-exec/src/lang/c/ffz_oracle.h"))
}

/// `guard page` 输入包装是否启用（默认启用，`FAIO_GUARD_INPUT=0` 关闭）。
///
/// 通用开关：任何 C 目标都适用；关闭后行为与历史完全一致（回退路径）。
pub fn guard_input_enabled() -> bool {
    std::env::var("FAIO_GUARD_INPUT")
        .map(|v| v != "0")
        .unwrap_or(true)
}

/// `ffz_guard.c` 的位置（与 `ffz_mirror.c` 同一套候选路径）。
pub fn guard_runtime_source() -> Option<std::path::PathBuf> {
    materialize_embedded("ffz_guard.c", include_str!("../../../../faio-exec/src/lang/c/ffz_guard.c"))
}

/// 共享内存镜像运行时的 C 源文件位置。
///
/// 依次找：仓库内 `crates/faio-exec/src/ffz_mirror.c`、可执行文件同目录旁、`/usr/share/fuzz-all-in-one/`。
/// 找不到返回 `None`，镜像机制静默不启用（不能因为可选机制让 harness 编不过）。
pub fn mirror_runtime_source() -> Option<std::path::PathBuf> {
    materialize_embedded("ffz_mirror.c", include_str!("../../../../faio-exec/src/lang/c/ffz_mirror.c"))
}

/// 把内嵌的 C 运行时物化到进程级临时目录（内容不变就不重写）。
///
/// 为什么（2026-11-23 某 C 多媒体库实测）：原来靠 `CARGO_MANIFEST_DIR`（**只在 build script
/// 里存在的环境变量**）、`<exe_dir>/ffz_*.c`、`/usr/share/fuzz-all-in-one` 三处找源文件，
/// 运行时全部落空 → 三个 finder 都返回 None；而注入端（`-D` 与
/// `inject_mirror_record`）是**无条件**写调用的 → harness 链接报
/// `undefined reference to ffz_mirror_record` / `LLVMFuzzerTestOneInput`。
///
/// 现在源文件编译期内嵌、运行期物化；物化失败返回 None → 调用方当作硬错误。
fn materialize_embedded(name: &str, content: &str) -> Option<std::path::PathBuf> {
    let dir = std::env::temp_dir().join("faio-runtime");
    std::fs::create_dir_all(&dir).ok()?;
    let p = dir.join(name);
    if !p.is_file() {
        std::fs::write(&p, content).ok()?;
    }
    Some(p)
}

/// `compile_and_check_harness`：把 agent 写的 body 包成 TU，编译成 libFuzzer 二进制。
pub struct CompileCHarnessTool {
    sb: FileSandbox,
    runner: Arc<dyn CommandRunner>,
    facts: BuildFacts,
    compiler: PathBuf,
}

impl CompileCHarnessTool {
    pub fn new(
        sb: FileSandbox,
        runner: Arc<dyn CommandRunner>,
        facts: BuildFacts,
        compiler: PathBuf,
    ) -> Self {
        Self {
            sb,
            runner,
            facts,
            compiler,
        }
    }

    fn body_path(&self, id: &str) -> PathBuf {
        // 必须读 `<out>/harnesses`：agent 的写白名单只允许写 out 树
        // （environment.rs 的 allowed_dir），prompt 也让它写 `harnesses/`。
        // 之前读 `<src>/harnesses` 导致"文件放哪一边另一边都看不见"，
        // 模型只能靠 bash cp 绕过（2026-11-13 审查 P0-1）。
        //
        // 两种扩展名都收：C++ 目标写 `.cpp` 更自然，而 prompt 仍教 `.c`。
        let dir = self.sb.out_root().join("harnesses");
        for ext in ["c", "cpp"] {
            let p = dir.join(format!("harness_{id}.{ext}"));
            if p.is_file() {
                return p;
            }
        }
        dir.join(format!("harness_{id}.c"))
    }

    fn compiled_path(&self, id: &str) -> PathBuf {
        let ext = tu_ext_for(self.sb.src_root());
        self.sb
            .src_root()
            .join(BUILD_DIR)
            .join(format!("harness_{id}.{ext}"))
    }

    fn binary_path(&self, id: &str) -> PathBuf {
        self.sb.src_root().join(BUILD_DIR).join(format!("fuzz_{id}"))
    }
}

#[async_trait]
impl Tool for CompileCHarnessTool {
    fn name(&self) -> &'static str {
        "compile_and_check_harness"
    }

    fn description(&self) -> &str {
        "把一个 harness body 包成完整翻译单元，用 clang + libFuzzer + ASan 编译；\
         返回编译器诊断。body 里不要写 LLVMFuzzerTestOneInput（工具会生成）。"
    }

    fn parameters(&self) -> Value {
        json!({
            "type": "object",
            "properties": {
                "harness_id": {
                    "type": "string",
                    "description": "harness 编号，例如 0001"
                }
            },
            "required": ["harness_id"]
        })
    }

    fn mutates_files(&self) -> bool {
        true
    }

    async fn invoke(&self, args: &Value) -> Result<String, ToolError> {
        let id = args
            .get("harness_id")
            .and_then(|v| v.as_str())
            .ok_or_else(|| ToolError::new("缺少 harness_id"))?;
        if id.is_empty() || !id.chars().all(|c| c.is_ascii_alphanumeric()) {
            return Err(ToolError::new("harness_id 只能是字母数字"));
        }

        let body_path = self.body_path(id);
        let body = std::fs::read_to_string(&body_path).map_err(|e| {
            ToolError::new(format!("读不到 {}：{e}", body_path.display()))
        })?;

        // 形态检查：agent 自己写了入口时必须拒绝，否则会得到两个入口的非法 TU。
        match crate::lang::c::lang::detect_shape(&body) {
            SourceShape::Body => {}
            SourceShape::LegacyFuzzTarget => {
                return Err(ToolError::new(
                    "body 里出现了 LLVMFuzzerTestOneInput：入口由工具生成，\
                     请删掉它，只保留 void harness(const uint8_t*, size_t)。",
                ))
            }
            SourceShape::MissingEntry => {
                return Err(ToolError::new(format!(
                    "没有找到入口函数。{}",
                    crate::lang::c::lang::body_contract()
                )))
            }
        }

        // 注入共享内存镜像调用：进入目标之前把输入落到 /dev/shm
        let compiled = crate::lang::c::lang::inject_mirror_record(crate::lang::c::lang::wrap_body(&body));
        let compiled_path = self.compiled_path(id);
        if let Some(parent) = compiled_path.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| ToolError::new(format!("建目录失败：{e}")))?;
        }
        // 先删旧二进制：下面用它是否「被真的重建了」当成功判据之一。
        let binary_path = self.binary_path(id);
        let _ = std::fs::remove_file(&binary_path);
        std::fs::write(&compiled_path, &compiled)
            .map_err(|e| ToolError::new(format!("写 {} 失败：{e}", compiled_path.display())))?;

        // **链接参数兜底**（2026-11-24 实测）：`facts.json` 里可以有 `-lssl`，而提供它的
        // 前缀不在默认搜索路径上（那次构建的 `-L` 在重建后丢了）→ clang 直接
        // `cannot find -lssl`，4 个槽位各烧一轮。前缀在 `include_dirs` 里是现成的
        // （`<prefix>/include` → `<prefix>/lib`），通用推导，不写库名。
        let mut facts = self.facts.clone();
        // 防御性对齐：facts.json 可能是宏补齐之前写的（stale），编译前再合一次。
        if let Some(db) = compile_db_defines(&self.sb.src_root().join(BUILD_DIR)) {
            for (name, value) in db {
                if !facts.defines.iter().any(|(n, _)| *n == name) {
                    facts.defines.push((name, value));
                }
            }
        }
        // 前缀来源 = facts.include_dirs ∪ compile database 的 -I 目录。
        // 只靠 facts 会漏（2026-11-24 实测）：依赖装在第三方前缀时，facts 往往
        // 只抄了项目自己的头目录，而目标 TU 的编译命令里有 `-I<prefix>/include`。
        let build_dir = self.sb.src_root().join(BUILD_DIR);
        let mut incs: Vec<String> = facts
            .include_dirs
            .iter()
            .map(|p| p.display().to_string())
            .collect();
        for d in compile_db_include_dirs(&build_dir) {
            if !incs.contains(&d) {
                incs.push(d);
            }
        }
        let extra = crate::lang::c::link_resolve::missing_lib_dirs(&facts.link_flags, &incs);
        if !extra.is_empty() {
            // **先判来源，再决定补不补**（2026-11-25 实测）。
            //
            // 补进来的 `-L` 会被 `faio_core::lang::c::build::rpath_args` 派生为 `-Wl,-rpath`，
            // 于是 harness 运行时就用该前缀下的库。gpac 那次：系统缺 openssl 开发包，
            // `missing_lib_dirs` 从 `-I.../miniconda3/include` 推出 `-L.../miniconda3/lib`，
            // 补完以后 libssl/libcrypto/libz/libstdc++ 全部来自 conda，而轮报告里
            // 一个字都看不见（"被测对象换了库"最难查的形态）。
            //
            // 规则：只允许**项目树 / 系统目录 / facts.json 显式声明**的前缀；
            // 外来前缀一律拒绝，并给出三个通用出口，让 Builder 自己决定。
            let declared = crate::env_guard::declared_prefixes(&build_dir);
            let policy =
                crate::env_guard::EnvPolicy::new(self.sb.src_root(), &build_dir, &declared);
            let dirs: Vec<&str> = extra
                .iter()
                .map(|f| f.trim_start_matches("-L"))
                .collect();
            let foreign = crate::env_guard::foreign_prefixes(&policy, dirs);
            if !foreign.is_empty() {
                for p in &foreign {
                    crate::env_guard::record(&build_dir, "denied", p);
                }
                return Err(ToolError::new(crate::env_guard::deny_message(&foreign)));
            }
            tracing::info!(
                flags = ?extra,
                "链接参数缺 -L：已按 include 前缀补齐（前缀在项目树/系统目录内）"
            );
            for p in &extra {
                crate::env_guard::record(&build_dir, "patched", p);
            }
            for (i, f) in extra.iter().enumerate() {
                facts.link_flags.insert(i, f.clone());
            }
            // 写回单一事实源：coverage/triage 等其它链接点读同一份 facts，
            // 只修内存副本 = 下一处还得再摔一次（与 append_link_flags 同一哲学）。
            if let Err(e) = append_link_flags(&build_dir, &extra) {
                tracing::warn!(error = %e, "-L 补齐写回 facts.json 失败（本次编译仍生效）");
            }
        }
        let cmd = clang_command(&self.compiler, &facts, &compiled_path, &binary_path);
        let out = self
            .runner
            .run(&ShellSpec {
                command: cmd,
                cwd: self.sb.src_root().to_path_buf(),
                timeout: crate::lang::c::lang::COMPILE_TIMEOUT,
            })
            .await
            .map_err(|e| ToolError::new(format!("编译命令无法执行：{e}")))?;

        if !out.success() {
            // **先分类再回话**（2026-11-25）：vim r1 的 3 路 harness 各烧了 30–40 万 token
            // 在猜"main 冲突 / 缺符号 / 库坏"——因为这里只回一段裸输出（还只留前 225 行）。
            // 重复定义与缺库是可机械判定的，直接把类别说清楚，别再让模型从头猜。
            let raw = out.stderr_raw().to_string();
            let cls = crate::lang::c::archive_gate::classify_link_failure(&raw);
            match &cls {
                crate::lang::c::archive_gate::LinkFailure::DuplicateDefinition { .. }
                | crate::lang::c::archive_gate::LinkFailure::MissingLibrary(_) => {
                    // 分类用全量、回话只给裁过的：vim 现场 9,705 行 / 2.11 MB，
                    // 全量回灌 ≈ 50 万 token/条（评审 B4）。
                    return Err(ToolError::new(format!(
                        "编译/链接失败。\n{}\n\n--- 原始输出（已裁，完整见构建日志） ---\n{}",
                        cls.headline(),
                        crate::lang::c::archive_gate::capped(&raw, 40, 20)
                    )));
                }
                _ => {
                    return Err(ToolError::new(format!("编译失败。\n{}", out.render())));
                }
            }
        }

        // 新鲜度：编译返回 0 不代表真的重建了（C 侧尤其常见「链的是上一次的 .a」）。
        let bin_ok = binary_path.is_file();
        let fresh = match (
            std::fs::metadata(&binary_path).and_then(|m| m.modified()),
            std::fs::metadata(&compiled_path).and_then(|m| m.modified()),
        ) {
            (Ok(b), Ok(s)) => b >= s,
            _ => false,
        };
        if !bin_ok || !fresh {
            return Err(ToolError::new(format!(
                "编译命令返回成功，但 {} 没有产出或比源码旧——拒绝当作编译成功。\n{}",
                binary_path.display(),
                out.render()
            )));
        }

        // **H1 门禁**（2026-11-24 实测 P0，当天验收复核重做）：编译成功 ≠ 目标库被链进来。
        // 静态库按需语义会把"没被引用的成员"全部丢弃；那一轮的 harness 只调依赖引擎的
        // API，`nm --defined-only` 里目标符号 0 个 → 整轮 fuzz 一行目标代码都没执行。
        //
        // 旧判据是"二进制命中归档导出符号 ≥ 100"。**验收复核实测判别力为 0**：目标归档
        // 内联引擎 → 引擎符号也进"目标集" → 病态 harness 命中 1,972 全部 PASS。
        // 新判据看**可达性**：harness 直接引用的目标符号里，至少要有一个被目标自己的
        // 其它源码文件调用过（判据实现见 `crate::link_gate`）。
        let header_only = self.facts.header_only.unwrap_or(false);
        if header_only {
            tracing::info!(
                "header-only 目标（facts.header_only=true）：H1 符号门跳过，改由深度探针判定是否触及目标代码"
            );
        }
        if link_gate_enabled() && !header_only {
            let archive = archive_symbols(&self.sb, &self.runner, &self.facts).await;
            if !archive.is_empty() {
                let target: std::collections::BTreeSet<String> =
                    archive.keys().cloned().collect();
                let mut refs = crate::lang::c::link_gate::referenced_symbols(&body, &target);
                if let Some(bin) = binary_symbols(&self.sb, &self.runner, &binary_path).await {
                    if !bin.is_empty() {
                        refs.retain(|r| bin.contains(r));
                    }
                }
                if refs.is_empty() {
                    // 先落审计再早退：被拒却无痕迹，只能靠翻 transcript 反推（2026-11-24 实测）。
                    // 这里用 `judge` 的同一套结论类型，让 `reason` 与正常路径同口径。
                    let verdict = crate::lang::c::link_gate::judge(
                        archive.len(),
                        &[],
                        &archive,
                        None,
                    );
                    audit_link(&self.sb, &[], &[], &verdict);
                    return Err(ToolError::new(format!(
                        "H1 门禁：harness 没有调用目标库的任何导出符号（目标库导出 {} 个）。\
                         说明它只用了依赖/引擎的 API；静态库成员会被链接器按需丢弃，\
                         这一轮 fuzz 不会执行目标代码。请改用目标库的真实入口。",
                        archive.len()
                    )));
                }
                let listing = call_site_listing(&self.sb, &self.runner, &refs).await;
                let sites = crate::lang::c::link_gate::parse_call_sites(&listing, &refs);
                let empty = std::collections::BTreeSet::new();
                let reachable: Vec<String> = refs
                    .iter()
                    .filter(|s| {
                        crate::lang::c::link_gate::is_reachable(
                            archive.get(*s).map(|m| m.as_str()),
                            sites.get(*s).unwrap_or(&empty),
                        )
                    })
                    .cloned()
                    .collect();
                let dead: Vec<String> = refs
                    .iter()
                    .filter(|s| !reachable.iter().any(|r| r == *s))
                    .cloned()
                    .collect();
                let archive_members = archive
                    .values()
                    .map(|m| crate::lang::c::link_gate::member_stem(m))
                    .collect::<std::collections::BTreeSet<_>>()
                    .len();
                let family = crate::lang::c::link_gate::dominant_family(archive.keys().map(|k| k.as_str()));
                let judgement = crate::lang::c::link_gate::judge(
                    archive_members,
                    &reachable,
                    &archive,
                    family.as_deref(),
                );
                audit_link(&self.sb, &refs, &dead, &judgement);
                if !judgement.pass {
                    return Err(ToolError::new(format!(
                        "H1 门禁（{}）：harness 没有触及目标自己的代码。\
                         可达符号 {} 个、分布在 {} 个归档成员上；不可达：{}。\
                         常见原因：只调用了被打包进来的依赖/引擎 API，或只用了目标从不走的内部函数。\
                         请让 harness 走目标自己的入口（跨模块或目标自身模块的函数）。",
                        judgement.reason,
                        reachable.len(),
                        judgement.members,
                        dead.join(", ")
                    )));
                }
            }
        }

        // **深度探针**：编译通过 ≠ 打到东西。这里把"浅"变成可验收的数字。
        let depth = probe_depth(&self.sb, &self.runner, &binary_path, &body).await;
        let stem = binary_path
            .file_stem()
            .map(|s| s.to_string_lossy().to_string())
            .unwrap_or_else(|| "unknown".to_string());
        let state = self.sb.out_root().join("state");
        let _ = std::fs::create_dir_all(&state);
        // 台账必须绑定**这一个二进制**：gate 只按 harness id 读文件，不校验就会把
        // 上一版 body 的结论套在新二进制上（2026-11-29 专家复核 notes #7）。
        let bin_sha = crate::gate::sha256_hex(&std::fs::read(&binary_path).unwrap_or_default());
        let depth_line = match &depth {
            ProbeOutcome::Judged(d, corpus, anchor_note) => {
                let _ = std::fs::write(
                    state.join(format!("depth_{stem}.json")),
                    serde_json::to_vec_pretty(&serde_json::json!({
                        "harness": stem.clone(),
                        "status": "ok",
                        "binary_sha256": bin_sha,
                        "corpus": corpus,
                        "lib_functions_hit": d.lib_functions_hit,
                        "state_steps": d.state_steps,
                        "target_functions_present": d.target_functions_present,
                        "entry": d.entry,
                        "uncovered": d.uncovered,
                        // 实测命中/未命中的目标函数名（不再只有计数）
                        "target_hit_functions": d.target_hit_functions,
                        "stubs": d.stubs,
                        "shallow": d.shallow,
                        // gate 只对 blocking 结论下手（连函数都没进 / 锚点存在但没执行）
                        "blocking": d.blocking(),
                        "reason": d.reason,
                        // CONTRACT 解析失败时这里写 `contract_invalid: …`：
                        // 没有锚点判定这件事必须进台账，不许只活在日志里。
                        "anchor": anchor_note,
                    }))
                    .unwrap_or_default(),
                );
                if d.blocking() {
                    tracing::warn!(
                        harness = %stem,
                        state_steps = d.state_steps,
                        reason = %d.reason,
                        "深度阻断：这一路没有把数据交给目标代码"
                    );
                } else if d.shallow {
                    tracing::warn!(
                        harness = %stem,
                        lib_functions_hit = d.lib_functions_hit,
                        state_steps = d.state_steps,
                        "深度不足（浅）：只打到少量目标函数，cov 增量不能当深度"
                    );
                }
                let head = if d.blocking() {
                    "\n深度阻断（该 harness 没有驱动目标代码）"
                } else if *corpus == "synthetic" {
                    "\n深度探针（合成语料，仅参考、不作为准入判据）"
                } else {
                    "\n深度探针"
                };
                let anchor_line = match anchor_note {
                    Some(n) => format!("\n注意：{n}（本轮没有 DRIVE 锚点判定，只跑基线）"),
                    None => String::new(),
                };
                format!(
                    "{head}：进入函数 {} 个，其中目标代码 {} 个（STL/harness 自身/编译进来的依赖不计）；入口 {}；{}{anchor_line}",
                    d.lib_functions_hit,
                    d.state_steps,
                    if d.entry.is_empty() { "-" } else { &d.entry },
                    d.reason
                )
            }
            ProbeOutcome::Failed(status) => {
                // **失败必须留痕**：不写台账 = gate 读不到 = 静默放行，
                // 而"探针失败"恰恰最容易发生在跑不起来的二进制上（2026-11-29 专家复核 F2）。
                let _ = std::fs::write(
                    state.join(format!("depth_{stem}.json")),
                    serde_json::to_vec_pretty(&serde_json::json!({
                        "harness": stem.clone(),
                        "status": "probe_failed",
                        "binary_sha256": bin_sha,
                        "exit": status,
                        "blocking": false,
                        "reason": format!(
                            "probe_failed: 探针 3 次都没有覆盖输出（exit {status}），本轮不判深度"
                        ),
                    }))
                    .unwrap_or_default(),
                );
                "\n深度探针：探针无输出（启动期崩溃或不支持 -print_coverage），本轮不判深度（已记 probe_failed 台账）"
                    .to_string()
            }
        };
        Ok(format!(
            "编译成功：{}\n{}{}",
            binary_path.display(),
            out.render(),
            depth_line
        ))
    }
}

/// 深度探针：跑一次 fixed-input 并读 `-print_coverage=1`，得到"碰了多少目标函数"。
///
/// 为什么不用 campaign 的边数：边数高 ≠ 打到危险代码。实测四路 harness 里三路是
/// "字符串拼装 → 调一个叶子纯函数"，边数 209/331/431，但传输/报文层 0 命中。
/// 这里不给"通过/拒绝"，只把"浅"显性化，避免用 cov 增量冒充深度。
/// 探针/自检用的语料：本轮 `seeds/` 里真实、非空、不过大的输入。
///
/// 旧探针只喂两个自造输入（`empty` + 0..=255 的 ramp）。遵守 G1 的 harness
/// （一切从 fuzzer 输入解析）在空输入上只能直接 return、在 ramp 上只能拼出畸形报文，
/// 于是**合规的判浅、硬编码字面量的反判深**——判据与契约正对冲
/// （2026-11-29 专家复核 P1-1）。现在用真实语料（campaign 用的同一批 seeds），
/// 语料为空就**不给结论**。
fn probe_corpus(sb: &FileSandbox) -> Vec<std::path::PathBuf> {
    /// 最多取多少个文件：探针是同步等待，宁可少而真。
    const MAX_FILES: usize = 32;
    /// 单个文件上限必须与 campaign 真正喂的语料同口径（`orchestrator.rs` 的
    /// `SEED_MAX_BYTES = 4096`）。用 64KB 有两个坏处：①测的不是 campaign 的语料；
    /// ②把大种子全带进来——实测 `fuzz_0003` 带 58160B/33653B 那批时启动期段错误
    /// 1/8，只带 ≤4096B 的 0/5（2026-11-29 专家复核 notes #1）。
    const MAX_FILE_BYTES: u64 = 4096;
    /// 语料总量上限。
    const MAX_TOTAL_BYTES: u64 = 512 * 1024;
    let dir = sb.out_root().join("seeds");
    let Ok(rd) = std::fs::read_dir(&dir) else {
        return Vec::new();
    };
    let mut files: Vec<(String, std::path::PathBuf, u64)> = Vec::new();
    for e in rd.flatten() {
        let p = e.path();
        let Ok(meta) = std::fs::metadata(&p) else {
            continue;
        };
        // 0 字节**是**合法语料（campaign 里就有空输入，契约 G2 的 size==0 路径要靠它）。
        if !meta.is_file() || meta.len() > MAX_FILE_BYTES {
            continue;
        }
        let name = p
            .file_name()
            .map(|s| s.to_string_lossy().to_string())
            .unwrap_or_default();
        // `accepted.json` 之类的账本不是语料
        if name.ends_with(".json") || name.ends_with(".md") {
            continue;
        }
        files.push((name, p, meta.len()));
    }
    files.sort();
    let mut total = 0u64;
    let mut out = Vec::new();
    for (_, p, len) in files {
        if out.len() >= MAX_FILES || total + len > MAX_TOTAL_BYTES {
            break;
        }
        total += len;
        out.push(p);
    }
    out
}

/// 把语料摊进一个**本次调用专属**的临时目录（libFuzzer 只接受目录）。
fn stage_corpus(tag: &str, files: &[std::path::PathBuf]) -> Option<std::path::PathBuf> {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()?
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("ff-{tag}-{}-{nanos}", std::process::id()));
    std::fs::create_dir_all(&dir).ok()?;
    for (i, f) in files.iter().enumerate() {
        let bytes = std::fs::read(f).ok()?;
        std::fs::write(dir.join(format!("s{i:03}")), bytes).ok()?;
    }
    Some(dir)
}

/// 探针结论。
pub(crate) enum ProbeOutcome {
    /// 有结论。第二项是语料来源：`"seeds"`（本轮真实语料）或 `"synthetic"`（兜底合成输入）。
    /// 合成语料下的"浅"不能当判据（G1 合规的 harness 在合成输入上本来就浅），强制不阻断。
    /// 第三项是锚点说明：CONTRACT 解析失败时带 `contract_invalid: …`，不许静默降级。
    Judged(crate::lang::c::depth::DepthReport, &'static str, Option<String>),
    /// 探针本身失败（重试用尽仍无覆盖输出 / 输出被 runner 截断）：没有结论，但要留痕。
    Failed(i32),
}

/// 合成兜底语料（空输入 + 0..=255）。
///
/// 为什么不直接 `None`：`seeds/` 是 agent 可写的，删掉它就等于"免检"
/// （2026-11-29 专家复核 F1）。兜底判出来的结论只作 advisory。
fn synthetic_corpus(tag: &str) -> Option<std::path::PathBuf> {
    let dir = stage_corpus(tag, &[])?;
    std::fs::write(dir.join("s000"), b"").ok()?;
    let ramp: Vec<u8> = (0..=255u8).collect();
    std::fs::write(dir.join("s001"), &ramp).ok()?;
    Some(dir)
}

async fn probe_depth(
    sb: &FileSandbox,
    runner: &Arc<dyn CommandRunner>,
    binary: &std::path::Path,
    harness_body: &str,
) -> ProbeOutcome {
    let files = probe_corpus(sb);
    let (dir, corpus_kind) = if files.is_empty() {
        tracing::info!(binary = %binary.display(), "深度探针：seeds/ 为空，改用合成语料（只作 advisory）");
        match synthetic_corpus("depth") {
            Some(d) => (d, "synthetic"),
            None => return ProbeOutcome::Failed(-1),
        }
    } else {
        match stage_corpus("depth", &files) {
            Some(d) => (d, "seeds"),
            None => return ProbeOutcome::Failed(-1),
        }
    };
    // ASan 影子内存与高熵 ASLR 冲突会让 fuzz 二进制**随机**启动即 SIGSEGV（零输出）。
    // 关 ASLR 与 smoke 同源；再重试两次兜住偶发。三次都空 = 探针不可用 → 留痕，不静默。
    let mut last_status = -1;
    let mut funcs = Vec::new();
    for attempt in 0..3u32 {
        let spec = crate::tool::ShellSpec {
            // `-runs=0` = 把语料**原样回放一遍**、不做变异。
            command: format!(
                "{}{} -runs=0 -print_coverage=1 {} 2>&1",
                crate::gate::aslr_off_prefix(),
                crate::lang::c::build_heal::sh_quote(&binary.display().to_string()),
                crate::lang::c::build_heal::sh_quote(&dir.display().to_string())
            ),
            cwd: sb.src_root().to_path_buf(),
            timeout: std::time::Duration::from_secs(60),
        };
        let Ok(o) = runner.run(&spec).await else {
            continue;
        };
        last_status = o.status;
        // **解析必须用未截断的原始输出**：`render()` 只给模型看前 225 行，而真实覆盖输出
        // 有 4000~8000 行。按 `render()` 算出来的 `state_steps` 少报 3~80 倍
        // （实测 R1/0001：台账 3 个目标函数，真实 104~242 个），深度台账因此没有度量能力。
        // 本仓库的规矩写在 `ShellOutput::stdout_raw` 的文档里（H1 的 nm 解析早就遵守）。
        if o.is_truncated() {
            tracing::warn!(
                binary = %binary.display(),
                status = o.status,
                "深度探针输出被 runner 截断：不能用半份覆盖算深度，本轮判失败"
            );
            let _ = std::fs::remove_dir_all(&dir);
            return ProbeOutcome::Failed(o.status);
        }
        funcs = crate::lang::c::depth::parse_print_coverage(o.stdout_raw());
        if !funcs.is_empty() {
            break;
        }
        tracing::warn!(
            binary = %binary.display(),
            attempt,
            status = o.status,
            "深度探针无覆盖输出，重试"
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
    if funcs.is_empty() {
        return ProbeOutcome::Failed(last_status);
    }
    // CONTRACT 里点名的 DRIVE 就是"锚点"：它必须真的被执行到。
    //
    // **解析失败不能静默降级**：旧写法 `.ok()` 把错误吞掉，于是 DRIVE 全轮不参与、
    // 台账只跑基线判定，而 agent 以为自己的锚点被用了。实测 R1 四份 CONTRACT 全部
    // 校验失败（行号偏一行 + C++ 构造式写法），锚点判定一次都没生效。
    // 第三个分量 = "锚点是从原文抠出来的参考锚点"。
    //
    // 为什么它只能 advisory（2026-11-29 实测）：httplib **自己也有** `read_response_head`
    // （`httplib.cc:4081`，Target、hits=0），而 0001 写的是同名 harness 辅助函数。
    // 抠出来的名字会命中库里那个 `hits=0` 的 → `drive_anchor_not_hit` → **硬隔离**，
    // 比"丢证据"更贵。所以抠出来的锚点只用于报告，绝不据此阻断。
    let (drive, mut anchor_note, anchor_advisory) =
        match crate::contract::validate_contract_block(harness_body) {
            Ok(c) => (c.drive.map(|(name, _)| name), None, false),
            Err(e) => {
                // 抠出来的名字还必须能被 `normalize_drive` 接受：`DRIVE: 9x(4)` 这种
                // 数字开头的"名字"会在 `assess_with_drive` 里早退成基线判定（reason 不是
                // `drive_anchor_*`），于是既不阻断也不降证据资格 —— 又是一条免检路径。
                let salvaged = crate::contract::salvage_drive(harness_body).filter(|n| {
                    crate::lang::c::depth::normalize_drive(n.as_str()).is_some()
                });
                let note = match &salvaged {
                    Some(n) => format!(
                        "contract_invalid: {e}；已从原文抠出 DRIVE 名 `{n}` 作为**参考**锚点（不阻断）"
                    ),
                    // 连 DRIVE 名都抠不出来 = 这一路没有可验证的锚点。不阻断（避免误杀），
                    // 但要把证据资格降下来：否则"CONTRACT 里一行不写"就等价于免检。
                    None => format!(
                        "contract_invalid_no_drive: {e}；没有可用的 DRIVE 锚点（本路 finding 不计入证据）"
                    ),
                };
                tracing::warn!(
                    binary = %binary.display(),
                    error = %e,
                    salvaged = ?salvaged,
                    "CONTRACT 校验失败：原文 DRIVE 名只作参考锚点"
                );
                (salvaged, Some(note), true)
            }
        };
    let mut report =
        crate::lang::c::depth::assess_with_drive(&funcs, harness_body, drive.as_deref());
    if corpus_kind == "synthetic" {
        // 合成输入上的"浅"是判据自带的，不是 harness 的问题；
        // 但**零命中不能一起豁免**（2026-11-30 评审 R-1）：`no_function_hit` /
        // `no_target_function_hit` 是硬事实——一个从没进过目标的 harness 照样准入、
        // 跑满整片，会让"0 崩溃"分不清是库干净还是根本没执行目标代码。
        if report.reason.starts_with("drive_coverage_low") {
            report.blocking = false;
        } else if report.reason.starts_with("no_function_hit")
            || report.reason.starts_with("no_target_function_hit")
        {
            report.blocking = true;
            report.reason = format!("undetermined_no_seed: 无种子且{}", report.reason);
        }
    }
    if anchor_advisory {
        // 参考锚点：命中情况不可靠（可能撞上库里同名函数），只报告、不阻断。
        report.blocking = false;
        // 抠出来的名字**没有解析到任何命中**（`drive_anchor_missing` = 表里没这个名字，
        // `drive_anchor_not_hit` = 有这个名字但一次没执行）= 这一路没有可验证的锚点。
        // 不扣证据资格的话，"把 DRIVE 写成库里没有的名字"就换来完全免检（比删掉 DRIVE 更划算）。
        // 所以把台账前缀切成 gate 会降证据资格的那一类——**仍然不阻断**，不误杀没有 DRIVE
        // 的合法 harness；只有 `drive_anchor_on_harness_helper`（R1/0001 那种自家同名 helper）
        // 保持不罚。
        if report.reason.starts_with("drive_anchor_missing")
            || report.reason.starts_with("drive_anchor_not_hit")
        {
            anchor_note = anchor_note
                .map(|n| n.replacen("contract_invalid:", "contract_invalid_no_drive:", 1));
        }
        if report.reason.starts_with("drive_anchor") {
            report.reason = format!("{}（参考锚点，不阻断）", report.reason);
        }
    }
    ProbeOutcome::Judged(report, corpus_kind, anchor_note)
}

/// harness 源码路径（`<out>/harnesses/harness_<id>.{c,cpp}`，两种扩展名都收）。
fn harness_body_path(sb: &FileSandbox, id: &str) -> std::path::PathBuf {
    let dir = sb.out_root().join("harnesses");
    for ext in ["c", "cpp"] {
        let p = dir.join(format!("harness_{id}.{ext}"));
        if p.is_file() {
            return p;
        }
    }
    dir.join(format!("harness_{id}.c"))
}

/// 二进制是否**不早于** harness 源码（改了源码没重编 = 假自检）。
fn binary_newer_than(binary: &std::path::Path, source: &std::path::Path) -> bool {
    let mtime = |p: &std::path::Path| std::fs::metadata(p).ok().and_then(|m| m.modified().ok());
    match (mtime(binary), mtime(source)) {
        (Some(b), Some(s)) => b >= s,
        _ => false,
    }
}

/// `run_harness`：跑**已经编出来的**二进制，把 libFuzzer 的真实输出还给模型。
///
/// 为什么需要专用工具（2026-11-29 专家复核 P1-6）：固定输入自检原来是"bash 的输出里
/// 出现某行字样"就算数 —— 可以被 `echo` 伪造、`-runs=0` 也满足、二进制比源码旧也算。
/// 这里把三件事一次做掉：
///
/// 1. 二进制必须存在，且 **mtime 不早于 harness 源码**（否则就是拿旧二进制冒充验证）；
/// 2. `runs` 必须 ≥ 1（`-runs=0` 只是回放语料，不是"跑过"）；
/// 3. 自检回执由 session 按**工具名**打点，不看输出文本。
pub struct RunCHarnessTool {
    sb: FileSandbox,
    runner: Arc<dyn CommandRunner>,
}

impl RunCHarnessTool {
    pub fn new(sb: FileSandbox, runner: Arc<dyn CommandRunner>) -> Self {
        Self { sb, runner }
    }

    fn binary_path(&self, id: &str) -> PathBuf {
        self.sb.src_root().join(BUILD_DIR).join(format!("fuzz_{id}"))
    }
}

#[async_trait]
impl Tool for RunCHarnessTool {
    fn name(&self) -> &'static str {
        "run_harness"
    }

    fn description(&self) -> &str {
        "跑已经编译好的 libFuzzer 二进制（真实执行，不是回放语料），返回运行统计与崩溃输出。\
         二进制比 harness 源码旧会被拒绝，要求先重新 compile_and_check_harness。"
    }

    fn parameters(&self) -> Value {
        json!({
            "type": "object",
            "properties": {
                "harness_id": {
                    "type": "string",
                    "description": "harness 编号，例如 0001"
                },
                "runs": {
                    "type": "integer",
                    "description": "执行多少个输入（≥1，默认 3）",
                    "minimum": 1
                }
            },
            "required": ["harness_id"]
        })
    }

    async fn invoke(&self, args: &Value) -> Result<String, ToolError> {
        let id = args
            .get("harness_id")
            .and_then(|v| v.as_str())
            .ok_or_else(|| ToolError::new("缺少 harness_id"))?;
        if id.is_empty() || !id.chars().all(|c| c.is_ascii_alphanumeric()) {
            return Err(ToolError::new("harness_id 只能是字母数字"));
        }
        let runs = match args.get("runs") {
            None | Some(Value::Null) => 3u64,
            Some(v) => v
                .as_u64()
                .ok_or_else(|| ToolError::new("runs 必须是整数"))?,
        };
        if runs == 0 {
            return Err(ToolError::new(
                "runs 必须 ≥1：`-runs=0` 只回放语料，不算「跑过 harness」",
            ));
        }
        let runs = runs.min(1000);
        let body = harness_body_path(&self.sb, id);
        let binary = self.binary_path(id);
        if !binary.is_file() {
            return Err(ToolError::new(format!(
                "找不到 {}：先调 compile_and_check_harness(\"{id}\")",
                binary.display()
            )));
        }
        if !binary_newer_than(&binary, &body) {
            return Err(ToolError::new(format!(
                "{} 比 {} 旧：改了 harness 却没重编，这次运行不能当作验证。\
                 先调 compile_and_check_harness(\"{id}\") 再跑。",
                binary.display(),
                body.display()
            )));
        }
        // 有真实语料就用真实语料；没有就退一个 1 字节输入，保证**真的执行**而不是空跑。
        let files = probe_corpus(&self.sb);
        let corpus = if files.is_empty() {
            let tmp = stage_corpus("selfcheck", &[])
                .ok_or_else(|| ToolError::new("自检输入目录创建失败"))?;
            std::fs::write(tmp.join("s000"), b"x")
                .map_err(|e| ToolError::new(format!("写自检输入失败：{e}")))?;
            tmp
        } else {
            stage_corpus("selfcheck", &files)
                .ok_or_else(|| ToolError::new("自检语料目录创建失败"))?
        };
        let spec = crate::tool::ShellSpec {
            command: format!(
                "{} -runs={} {} 2>&1",
                crate::lang::c::build_heal::sh_quote(&binary.display().to_string()),
                runs,
                crate::lang::c::build_heal::sh_quote(&corpus.display().to_string())
            ),
            cwd: self.sb.src_root().to_path_buf(),
            timeout: std::time::Duration::from_secs(300),
        };
        let o = self.runner.run(&spec).await.map_err(|e| ToolError::new(e))?;
        let _ = std::fs::remove_dir_all(&corpus);
        let text = o.render();
        let stats = text.contains("stat::number_of_executed_units") || text.contains("Done ");
        // **崩溃是发现，不是失败**：任务书硬约束 1 明写"崩了不算失败、不要为凑 exit=0
        // 去改 harness"（实测把一轮烧成 26 次编译 0 产出）。这里必须把崩溃认成成功执行，
        // 否则模型为了拿到自检回执会去消崩（2026-11-29 专家复核 notes #3）。
        let crashed = text.contains("ERROR: AddressSanitizer")
            || text.contains("==ERROR: libFuzzer")
            || text.contains("deadly signal")
            || text.contains("SUMMARY: ")
            || text.contains("ERROR: libFuzzer");
        if !stats && !crashed {
            // 既没执行统计、也没有崩溃证据：工具没真的跑起来（`cp /bin/true` 那种）。
            return Err(ToolError::new(format!(
                "自检未完成：既没有 libFuzzer 执行统计、也没有崩溃证据（exit {}）。这次不算验证。\n{text}",
                o.status
            )));
        }
        let head = if crashed {
            "自检完成：触发了崩溃（这属于发现——按硬约束 1，把 exit 码与崩溃原文原样写进 reason，不要为凑 exit=0 去改 harness）"
        } else if o.status == 0 {
            "自检通过：二进制真实执行完成"
        } else {
            "自检完成：进程非 0 退出，但没有可识别的崩溃证据（按原样写进 reason）"
        };
        Ok(format!("{head}（runs={runs}）\n{text}"))
    }
}

/// H1 门禁开关：默认开；`FAIO_TARGET_LINK_FLOOR=0`（或 off/false/no）关闭。
///
/// 变量名沿用旧名（文档与脚本里已经在用），但语义从"阈值"改成"开关"：
/// 阈值那套判别力为 0 已被 2026-11-24 验收复核证伪，见 [`crate::link_gate`]。
fn link_gate_enabled() -> bool {
    match std::env::var("FAIO_TARGET_LINK_FLOOR") {
        Ok(v) => !matches!(v.trim(), "0" | "off" | "false" | "no"),
        Err(_) => true,
    }
}

/// 目标库归档的 `符号 -> 定义成员`（`nm -A --defined-only -g -C`）。
///
/// **`-C` 是必须的**：C++ 目标不 demangle 时符号是 `_ZN7httplib…`，
/// 与 harness 源码里的裸标识符永远对不上（详见 `link_gate::bare_symbol_name`）。
///
/// `nm` 失败 / 没有归档（动态库目标）→ 空表：**不阻断**，门禁自行跳过。
async fn archive_symbols(
    sb: &FileSandbox,
    runner: &Arc<dyn CommandRunner>,
    facts: &BuildFacts,
) -> std::collections::BTreeMap<String, String> {
    let mut out = std::collections::BTreeMap::new();
    for lib in &facts.libs {
        let spec = crate::tool::ShellSpec {
            command: format!(
                "nm -A --defined-only -g -C {} 2>/dev/null",
                crate::lang::c::build_heal::sh_quote(&lib.display().to_string())
            ),
            cwd: sb.src_root().to_path_buf(),
            timeout: std::time::Duration::from_secs(180),
        };
        if let Ok(o) = runner.run(&spec).await {
            // 机器解析：必须用全量输出；截断时按"取不到"处理（宁可跳过，不可误判）。
            if o.is_truncated() {
                continue;
            }
            out.extend(crate::lang::c::link_gate::parse_archive_symbols(o.stdout_raw()));
        }
    }
    out
}

/// 二进制里出现的符号集（定义 + 未定义都算"被引用"）；`nm` 失败 → `None`。
async fn binary_symbols(
    sb: &FileSandbox,
    runner: &Arc<dyn CommandRunner>,
    binary: &std::path::Path,
) -> Option<std::collections::BTreeSet<String>> {
    let spec = crate::tool::ShellSpec {
        command: format!(
            "nm -C {} 2>/dev/null",
            crate::lang::c::build_heal::sh_quote(&binary.display().to_string())
        ),
        cwd: sb.src_root().to_path_buf(),
        timeout: std::time::Duration::from_secs(180),
    };
    let o = runner.run(&spec).await.ok()?;
    // 机器解析必须 fail-closed：截断的符号表会把门禁引导到"目标库没有符号"。
    if o.is_truncated() {
        return None;
    }
    let mut out = std::collections::BTreeSet::new();
    // 机器解析：二进制符号流有 5 万+ 行，绝不能走展示用截断。
    // `nm -C` 的行是 `addr type name...`，demangle 后名字里可能有空格，取"其余全部"。
    for line in o.stdout_raw().lines() {
        let line = line.trim_start();
        if line.is_empty() || line.ends_with(':') {
            continue;
        }
        let mut it = line.splitn(3, ' ');
        let _addr = it.next();
        let Some(ty) = it.next() else { continue };
        if ty.len() != 1 {
            continue;
        }
        let Some(name) = it.next() else { continue };
        let name = name.trim();
        if name.is_empty() || name.starts_with('.') {
            continue;
        }
        out.insert(normalize_symbol(name));
        if let Some(bare) = crate::lang::c::link_gate::bare_symbol_name(name) {
            out.insert(bare);
        }
    }
    Some(out)
}

/// 去掉 `nm -D` 那类版本后缀（`SSL_ctrl@@OPENSSL_3.0.0`）与前导下划线。
fn normalize_symbol(sym: &str) -> String {
    let s = sym.split("@@").next().unwrap_or(sym);
    let s = s.split('@').next().unwrap_or(s);
    s.trim_start_matches('_').to_string()
}

/// 引用符号在目标源码里的出现（一次 grep；跳过第三方/引擎/构建目录）。
async fn call_site_listing(
    sb: &FileSandbox,
    runner: &Arc<dyn CommandRunner>,
    syms: &[String],
) -> String {
    if syms.is_empty() {
        return String::new();
    }
    let alt = syms.join("|");
    let excludes: Vec<String> = crate::lang::c::link_gate::SKIP_DIRS
        .iter()
        .map(|d| format!("--exclude-dir={d}"))
        .collect();
    let cmd = format!(
        "grep -rnE {} --include='*.c' --include='*.cc' --include='*.cpp' --include='*.cxx' \
         --include='*.m' --include='*.mm' '({alt})[ \\t]*\\(' {} 2>/dev/null | head -4000",
        excludes.join(" "),
        crate::lang::c::build_heal::sh_quote(&sb.src_root().display().to_string())
    );
    match runner
        .run(&crate::tool::ShellSpec {
            command: cmd,
            cwd: sb.src_root().to_path_buf(),
            timeout: std::time::Duration::from_secs(180),
        })
        .await
    {
        // 机器解析：调用点清单可达上千行，不能走展示用截断。
        Ok(o) => o.stdout_raw().to_string(),
        Err(_) => String::new(),
    }
}

/// 本次门禁判定落到 `build/link_audit.jsonl`：**跳过了也要留痕**（可被事后审计）。
fn audit_link(
    sb: &FileSandbox,
    refs: &[String],
    dead: &[String],
    judgement: &crate::lang::c::link_gate::Judgement,
) {
    let dir = sb.src_root().join(BUILD_DIR);
    let _ = std::fs::create_dir_all(&dir);
    let rec = serde_json::json!({
        "refs": refs,
        "reachable": refs.len().saturating_sub(dead.len()),
        "unreachable": dead,
        "pass": judgement.pass,
        "reason": judgement.reason,
        "members": judgement.members,
    });
    use std::io::Write as _;
    if let Ok(mut f) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(dir.join("link_audit.jsonl"))
    {
        let _ = writeln!(f, "{}", rec);
    }
}


/// `run_and_check_build_script`：跑插桩构建脚本，并验证「真的插桩了」。
pub struct BuildScriptTool {
    sb: FileSandbox,
    runner: Arc<dyn CommandRunner>,
    /// `nm` 可执行文件；`None` = 跳过符号检查（只跑脚本）。
    nm: Option<PathBuf>,
}

/// 把解析出的链接参数追加到 `facts.json.link_flags`（幂等、去重）。
///
/// 写回单一事实源是刻意的：harness 链接与覆盖率链接都读 facts，
/// 只重试不写回 = 下一轮还得再跳一次同样的舞。
fn append_link_flags(build_dir: &std::path::Path, add: &[String]) -> Result<(), String> {
    let path = build_dir.join("facts.json");
    let text = std::fs::read_to_string(&path).map_err(|e| format!("读 {}: {e}", path.display()))?;
    let mut v: serde_json::Value =
        serde_json::from_str(&text).map_err(|e| format!("解析 facts.json: {e}"))?;
    let arr = v
        .get_mut("link_flags")
        .and_then(|x| x.as_array_mut())
        .ok_or_else(|| "facts.json 缺 link_flags".to_string())?;
    let mut existing: Vec<String> = arr
        .iter()
        .filter_map(|x| x.as_str().map(|s| s.to_string()))
        .collect();
    for f in add {
        if !existing.contains(f) {
            existing.push(f.clone());
        }
    }
    *arr = existing.into_iter().map(serde_json::Value::String).collect();
    let out = serde_json::to_string_pretty(&v).map_err(|e| e.to_string())?;
    let tmp = path.with_extension("json.tmp");
    std::fs::write(&tmp, out).map_err(|e| format!("写临时文件: {e}"))?;
    std::fs::rename(&tmp, &path).map_err(|e| format!("替换 facts.json: {e}"))?;
    Ok(())
}

impl BuildScriptTool {
    pub fn new(sb: FileSandbox, runner: Arc<dyn CommandRunner>, nm: Option<PathBuf>) -> Self {
        Self { sb, runner, nm }
    }

    fn script_path(&self) -> PathBuf {
        self.sb.src_root().join(BUILD_DIR).join("build.sh")
    }

    /// 数一个文件里包含 `needle` 的符号行数。
    async fn count_symbols(&self, file: &Path, needle: &str) -> u64 {
        let Some(nm) = &self.nm else { return 0 };
        let cmd = format!(
            "{} -a '{}' 2>/dev/null | grep -c '{}'",
            nm.display(),
            file.display(),
            needle
        );
        match self
            .runner
            .run(&ShellSpec {
                command: cmd,
                cwd: self.sb.src_root().to_path_buf(),
                timeout: Duration::from_secs(120),
            })
            .await
        {
            Ok(o) => o.stdout.trim().parse().unwrap_or(0),
            Err(_) => 0,
        }
    }
}

#[async_trait]
impl Tool for BuildScriptTool {
    fn name(&self) -> &'static str {
        "run_and_check_build_script"
    }

    fn description(&self) -> &str {
        "运行 build/build.sh 做插桩构建（libFuzzer 引擎 + ASan + 覆盖率三套），\
         并验证产物里真的有插桩符号。成功后才能编译 harness。"
    }

    fn parameters(&self) -> Value {
        json!({ "type": "object", "properties": {} })
    }

    fn mutates_files(&self) -> bool {
        true
    }

    async fn invoke(&self, _args: &Value) -> Result<String, ToolError> {
        let script = self.script_path();
        if !script.is_file() {
            return Err(ToolError::new(format!(
                "没有找到构建脚本 {}。先写 build/build.sh：\
                 它必须用 clang 把库编成静态库，并带上 \
                 -fsanitize=fuzzer-no-link,address,undefined,implicit-integer-truncation,implicit-signed-integer-truncation -fno-sanitize-recover=all -D_FORTIFY_SOURCE=3 \
                 -DFUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION。",
                script.display()
            )));
        }

        // **必须和 orchestrator 用同一个命令行构造**（2026-11-21 评审 P0-2）：
        // Builder 亲手跑 build.sh（本工具的 `run_and_check_build_script`）原来是裸
        // `bash <script>` —— 不注入 deps 的 `CPATH`、不自愈重试。于是 v14 的真实顺序是：
        //   Builder 自己验证 → jconfig.h 找不到 → 报错给 LLM → LLM 花 60 万 token 修
        //   → 没修好 → 编排层事后重跑 → 自愈才生效。
        // 自愈只在 LLM 已经烧完之后发生，等于白花钱。这里改成共用同一个构造。
        let build_dir = script
            .parent()
            .map(|p| p.to_path_buf())
            .unwrap_or_else(|| self.sb.src_root().to_path_buf());
        // **和编排层共用同一套自愈**（2026-11-21 评审 P2）：只注入 CPATH 是不够的 ——
        // 版本不兼容的可选后端（SVT-AV1 0.9 没有 `SvtAv1PredStructure`）仍会让
        // Builder 自己的验证直接失败，回到"LLM 烧 60 万 token 自己修"的老路。
        let mut disabled: Vec<String> = Vec::new();
        let out = loop {
            let started = std::time::SystemTime::now();
            let attempt = self
                .runner
                .run(&ShellSpec {
                    command: crate::lang::c::build_heal::build_command(&script, &build_dir),
                    cwd: self.sb.src_root().to_path_buf(),
                    timeout: BUILD_SCRIPT_TIMEOUT,
                })
                .await
                .map_err(|e| ToolError::new(format!("构建脚本无法执行：{e}")))?;
            if attempt.success() {
                break attempt;
            }
            let script_text = std::fs::read_to_string(&script).unwrap_or_default();
            let log =
                crate::lang::c::build_heal::diagnostic_log(&attempt.render(), &build_dir, started);
            let flags = crate::lang::c::build_heal::failing_backends(&log, &script_text);
            let changed = if flags.is_empty() {
                Vec::new()
            } else {
                crate::lang::c::build_heal::disable_backends(&script, &flags).unwrap_or_default()
            };
            // 关不掉 / 已经关到上限 → 如实失败（错误里带输出，LLM 才修得动）
            if changed.is_empty() || disabled.len() + changed.len() > crate::lang::c::build_heal::MAX_DISABLED_BACKENDS
            {
                // **失败回执要可执行**（2026-11-27）：脚本不完整也可以调用本工具，
                // 失败只代表这一版没跑通，不作为最终判定；回执给"最后阶段 + 首个错误行 + 真尾部"。
                //
                // **必须用 raw**（2026-11-27 复核）：`render()` 对 stdout/stderr 各截到**前**
                // 225 行，拿它取"尾部"等于取开头的 configure 寒暄 —— 正好把这次要修的
                // "模型没读到失败原因"原样保留。
                let out_text = attempt.stdout_raw();
                let err_text = attempt.stderr_raw();
                // **stderr 优先**：build.sh 常往 stdout 打进度横幅，真正的
                // `configure: error:` 在 stderr 里；先扫 stdout 会被横幅抢先。
                let first_err = crate::lang::c::build_heal::first_error_line(err_text)
                    .or_else(|| crate::lang::c::build_heal::first_error_line(out_text))
                    .unwrap_or_else(|| "（未匹配到 error/No such file 行，见尾部）".to_string());
                let raw = format!("{out_text}\n{err_text}");
                let stage = crate::lang::c::build_heal::last_stage_marker(&raw)
                    .unwrap_or_else(|| "未报阶段".to_string());
                let tail = crate::lang::c::build_heal::tail_lines(&raw, 60);
                // 超时不是编译错误：7200s 超时后 status 常是 -1，不写清会误导模型去查编译错。
                let timeout_note = if attempt.timed_out {
                    "（**构建超时，不是编译错误**：先看是否卡在依赖下载/configure，或换更省时的构建方式）"
                } else {
                    ""
                };
                return Err(ToolError::new(format!(
                    "构建脚本失败{timeout_note}（exit={}，耗时 {}ms，最后阶段：{stage}）。\n\
                     脚本不完整也可以调用本工具：失败只代表这一版还没跑通，不作为最终判定。\n\
                     首个错误行：{first_err}\n\
                     ---- 输出尾部（最后 60 行）----\n{tail}",
                    attempt.status, attempt.elapsed_ms
                )));
            }
            disabled.extend(changed);
        };
        // 记录自愈动作：能力报告/能力门要能看见"这一轮关掉了什么"
        let _ = crate::lang::c::build_heal::record_heals(&build_dir, &disabled);

        // 插桩证明：命令成功但零插桩，是本系统最贵的静默失败。
        let libs = collect_libs(&self.sb.src_root().join(BUILD_DIR));
        if libs.is_empty() {
            return Err(ToolError::new(format!(
                "构建脚本返回成功，但 {} 下没有任何 .a 静态库——\
                 库必须编成静态库才能被 harness 链接。",
                self.sb.src_root().join(BUILD_DIR).display()
            )));
        }

        // **facts.json 必须存在且 schema 合法**（2026-11-21 评审 P0-5）：
        // 提示词一直承诺"工具会读回 build/facts.json 并做类型校验"，但代码里
        // 从来没有这一步。于是 Builder 交了一个 `defines` 类型写错的 facts，
        // 工具照样返回成功，直到 K 路 harness 全部编不过才发现。
        // 在这里挡住，错误信息直接回给 Builder，让它下一轮改对。
        if let Err(e) = try_facts_from_dir(&self.sb.src_root(), None) {
            return Err(ToolError::new(format!(
                "构建脚本本身跑通了，但产物契约不满足：{e}\n\
                 请修好 build/facts.json（必填：libs / include_dirs / defines[[名, 值]] / \
                 c_std / link_flags / manifest_sha256），然后重新调用本工具。"
            )));
        }

        let mut cov_total = 0u64;
        for lib in &libs {
            // clang 的插桩模式有两种：
            //   - 默认 `-fsanitize-coverage=inline-8bit-counters` → __sanitizer_cov_8bit_counters_init
            //   - `-fsanitize-coverage=trace-pc-guard`      → __sanitizer_cov_trace_pc_guard
            // 只查后者会在 clang 14 上误报「没插桩」（2026-11-13 zlib 实测）。
            cov_total += self.count_symbols(lib, "__sanitizer_cov").await;
        }

        // 只有拿到 nm 才能给出可信的证明；拿不到就明确说明，不假装通过。
        if self.nm.is_some() {
            // **插桩证明不能写死**（2026-11-25）：原来 `asan_symbols_in_binary: 1` 是常量，
            // 注释写"由链接参数保证"——等于让这条证明永远为绿。这里真的去库里数
            // `__asan` 符号（与上面的 `__sanitizer_cov` 同一条路径，拿不到 nm 就跳过）。
            let mut asan_total = 0u64;
            for lib in &libs {
                asan_total += self.count_symbols(lib, "__asan").await;
            }
            let proof = InstrumentationProof {
                cov_symbols_in_lib: cov_total,
                asan_symbols_in_binary: asan_total,
                coverage_units: 1,
            };
            if let Err(f) = proof.verify() {
                return Err(ToolError::new(format!(
                    "构建产物没有插桩：{}\n（库 {} 共 {} 个 .a）",
                    f.message(),
                    self.sb.src_root().join(BUILD_DIR).display(),
                    libs.len()
                )));
            }
        }

        // 链接完整性证明：插桩符号在 ≠ 库可用。
        //
        // whole-archive 会把**所有**成员拉进链接，任何「库内无人定义、外部也没
        // 提供」的符号都会立刻暴露。2026-11-14 jq 实测：build.sh 声称 parser.c/
        // lexer.c 预生成不需要 flex，却根本没编进 libjq.a → undefined `jq_parse`
        // → 每个 harness 链接都失败，3 路各烧 20 epoch / 45 万 token 才烧光预算，
        // 而 Builder 的自检只查 __sanitizer_cov，判了「通过」。
        if let Err(msg) = self.probe_link(&libs).await {
            return Err(ToolError::new(msg));
        }

        // 源文件覆盖率：**每个核心 .c 都要编进库**。
        //
        // whole-archive 链接探测只保证"被引用的符号都有定义"；没人引用的模块
        // （libexif 的 apple/ MakerNote、各种可选后端）漏编时它完全看不出来。
        // 2026-11-14 实测：libexif 的 build.sh 漏了整个 libexif/apple/ 目录，
        // 库照常链接成功，但 Apple MakerNote 这块攻击面根本不在库里。
        if let Err(msg) = self.check_source_coverage() {
            return Err(ToolError::new(msg));
        }

        // **宏一致性**（2026-11-24 验收复核 R1）：库 TU 的 `-D` 并集补进 facts。
        // NDEBUG 这类宏会改变目标头文件里 assert 的展开 —— harness TU 必须与库同构，
        // 否则同一宏两份代码，崩溃判定与 triage 分类都不可信。
        let aligned = align_facts_defines(&self.sb.src_root().join(BUILD_DIR));
        if !aligned.is_empty() {
            tracing::warn!(
                added = ?aligned.iter().map(|(n, _)| n.as_str()).collect::<Vec<_>>(),
                "facts.defines 与 compile_commands.json 对齐：补齐库 TU 实际使用的宏"
            );
        }

        Ok(format!(
            "构建成功：{} 个静态库，插桩符号 {} 处，whole-archive 链接探测通过。\n{}",
            libs.len(),
            cov_total,
            out.render()
        ))
    }
}

impl BuildScriptTool {
    /// whole-archive 链接探测：把库的全部成员拉进一次链接，验证「库是完整的」。
    ///
    /// 判据是**链接成功**，不是「符号看起来齐」：只要有一个库内符号没人定义、
    /// 外部依赖也没覆盖，链接就会失败并打印出来。
    async fn probe_link(&self, libs: &[std::path::PathBuf]) -> Result<(), String> {
        // 现读 facts：Builder 刚写完它，链接参数与编译器都从这里来。
        let facts = facts_from_dir(self.sb.src_root(), None);
        let compiler = facts
            .compiler
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| "clang".to_string());
        let dir = self.sb.src_root().join(BUILD_DIR);
        let probe = dir.join("link_probe.bin");
        let mut parts: Vec<String> = vec![
            "-x".to_string(),
            "c".to_string(),
            "-".to_string(),
            // 关键：`-x c` 会一直生效到后面的 .a，把归档当 C 源码读
            // （实测报 "expected identifier or '('"，完全看不出真正的问题）。
            "-x".to_string(),
            "none".to_string(),
            "-o".to_string(),
            format!("'{}'", probe.display()),
            // 库是带 ASan 插桩编的，探测链接也必须带运行时。
            "-fsanitize=address".to_string(),
            "-Wl,--whole-archive".to_string(),
        ];
        for l in libs {
            parts.push(format!("'{}'", l.display()));
        }
        parts.push("-Wl,--no-whole-archive".to_string());
        // 链接前修悬空 dev 软链（`link_args()` 是纯渲染 getter，不做 I/O；2026-11-21 评审）
    for w in crate::lang::c::build_heal::repair_link_dirs(&facts.link_flags) {
        eprintln!("[ff] 依赖目录软链: {w}");
    }
    parts.extend(facts.link_args());

        let cmd = format!(
            "printf 'int main(void){{return 0;}}\\n' | '{}' {}",
            compiler,
            parts.join(" ")
        );
        let out = self
            .runner
            .run(&crate::tool::ShellSpec {
                command: cmd,
                cwd: self.sb.src_root().to_path_buf(),
                timeout: std::time::Duration::from_secs(900),
            })
            .await
            .map_err(|e| format!("链接探测无法执行：{e}"))?;
        let _ = std::fs::remove_file(&probe);
        if out.success() {
            return Ok(());
        }
        // 225 行、且优先按 undefined 归因 → 报"构建脚本漏编源文件"，把真因（归档里混了
        // 重复成员）藏掉。这里按**原始 stderr**（不截断）分类，且重复定义优先；
        // 但**回话只给裁过的**（vim 现场 2.11 MB ≈ 50 万 token，评审 B4）。
        let stderr = out.stderr_raw().to_string();
        let cut = crate::lang::c::archive_gate::capped(&stderr, 40, 20);
        match crate::lang::c::archive_gate::classify_link_failure(&stderr) {
            crate::lang::c::archive_gate::LinkFailure::DuplicateDefinition { count, sample } => {
                return Err(format!(
                    "库不自洽：{} 个符号被多个成员重复定义（例如 {}）。\n\
                     归档里混进了非库单元（测试/入口程序/同一批源码的副本）——\
                     请让 build.sh 只把被库依赖的 TU 打进归档；不要把测试或可执行文件的\
                     目标文件打进去，也不要靠 harness 侧绕开库。\n{cut}",
                    count,
                    sample.join(", ")
                ));
            }
            crate::lang::c::archive_gate::LinkFailure::MissingLibrary(libs) => {
                return Err(format!(
                    "链接器找不到库：{}。若开发包没装，属于**环境准备**（需要人工），\
                     不要用空桩或 `#include` 源码绕过。\n{cut}",
                    libs.join(", ")
                ));
            }
            crate::lang::c::archive_gate::LinkFailure::UndefinedSymbols(_)
            | crate::lang::c::archive_gate::LinkFailure::Other => {}
        }
        // **未定义符号 → 补系统库**（2026-11-23 某 C 多媒体库实测，接上之前从未被调用的解析器）：
        // `config.mak` 里其实写着 `-lssl -lcrypto`，只是 facts.json 没抄。
        // 这类"外部库缺失"可机械判定，不该让 LLM 写空桩糊过去。
        let syms = crate::lang::c::link_resolve::undefined_symbols(&stderr);
        if !syms.is_empty() {
            let add = crate::lang::c::link_resolve::resolve(&syms, &facts.link_flags);
            if !add.is_empty() {
                if let Err(e) = append_link_flags(&dir, &add) {
                    return Err(format!("补链接库失败（写回 facts.json）：{e}"));
                }
                tracing::warn!(
                    symbols = syms.len(),
                    added = ?add,
                    "链接探测：外部库缺失 → 已补 link_flags 并重试一次"
                );
                let facts2 = facts_from_dir(self.sb.src_root(), None);
                // 与所有链接点一致：先修悬空软链再取 link_args（结构护栏）
                for w in crate::lang::c::build_heal::repair_link_dirs(&facts2.link_flags) {
                    eprintln!("[ff] 依赖目录软链: {w}");
                }
                let mut parts2 = parts.clone();
                parts2.extend(facts2.link_args());
                let cmd2 = format!(
                    "printf 'int main(void){{return 0;}}\n' | '{}' {}",
                    compiler,
                    parts2.join(" ")
                );
                let out2 = self
                    .runner
                    .run(&crate::tool::ShellSpec {
                        command: cmd2,
                        cwd: self.sb.src_root().to_path_buf(),
                        timeout: std::time::Duration::from_secs(900),
                    })
                    .await
                    .map_err(|e| format!("链接探测重试无法执行：{e}"))?;
                if out2.success() {
                    return Ok(());
                }
                return Err(format!(
                    "补链接库后仍失败（已补 {add:?}）：\n{}",
                    out2.render()
                ));
            }
            return Err(format!(
                "库不完整：以下符号没有任何库提供：{syms:?}\n\
                 说明构建脚本漏编了源文件，或依赖库需要手工指定路径。\n{stderr}"
            ));
        }
        Err(format!(
            "库不完整：whole-archive 链接探测失败（exit={}）。\n\
             说明有符号是「库内没人定义、facts.link_flags 也没覆盖」——\
             典型原因是构建脚本漏编了某些源文件（例如预生成的 parser/lexer）。\n\
             请补齐 build.sh 后重跑本工具，不要靠 harness 侧绕过。\n{}",
            out.status,
            stderr
        ))
    }
}

impl BuildScriptTool {
    /// 检查源码树里的每个核心 `.c` 是否都产生了对应的 `.o`。
    ///
    /// 判据刻意保守，只报两类：
    /// - 某目录里**部分**源文件没编（明显遗漏）；
    /// - 某子目录**一个都没编**，但它的父目录编了（libexif 的 apple/ 就是这种）。
    ///
    /// 测试/示例/文档/平台专用目录一律跳过，避免误报。
    fn check_source_coverage(&self) -> Result<(), String> {
        const SKIP_DIRS: &[&str] = &[
            "test", "tests", "doc", "docs", "example", "examples", "contrib", "win32",
            "windows", "bench", "benchmark", "demo", "tool", "tools", "cli", "fuzz",
            ".git", ".cargo", "target",
        ];
        const SKIP_SUFFIX: &[&str] = &[
            "_win32.c", "_windows.c", "_wince.c", "_os2.c", "_amiga.c", "_beos.c",
        ];

        let src = self.sb.src_root().to_path_buf();
        let build = src.join(BUILD_DIR);
        let mut per_dir: std::collections::BTreeMap<std::path::PathBuf, (usize, usize)> =
            std::collections::BTreeMap::new();
        let mut missing: Vec<std::path::PathBuf> = Vec::new();
        let mut stack = vec![src.clone()];
        while let Some(dir) = stack.pop() {
            if dir == build {
                continue;
            }
            let Ok(rd) = std::fs::read_dir(&dir) else {
                continue;
            };
            for e in rd.flatten() {
                let p = e.path();
                let name = e.file_name().to_string_lossy().to_string();
                if name.starts_with('.') {
                    continue;
                }
                if p.is_dir() {
                    if SKIP_DIRS.contains(&name.as_str()) {
                        continue;
                    }
                    stack.push(p);
                    continue;
                }
                // **`.cc/.cpp/.cxx` 也要查**（2026-11-20 评审 P0-3）：
                // 原来只认 `.c`，而 某 C/C++ 媒体库 源码树有 303 个 `.cc`、只有 4 个 `.c`
                // （还都在不该编的目录）→ 这道硬门对纯 C++ 项目是**空操作** →
                // "60 个源文件没编、27 个特性 OFF"全程零告警。
                let ext = std::path::Path::new(&name)
                    .extension()
                    .and_then(|s| s.to_str())
                    .unwrap_or("");
                if !matches!(ext, "c" | "cc" | "cpp" | "cxx")
                    || SKIP_SUFFIX.iter().any(|s| name.ends_with(s))
                {
                    continue;
                }
                let stem = std::path::Path::new(&name)
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .unwrap_or(&name);
                let obj = build.join(format!("{stem}.o"));
                let ent = per_dir.entry(dir.clone()).or_insert((0, 0));
                ent.0 += 1;
                if obj.is_file() {
                    ent.1 += 1;
                } else {
                    missing.push(p);
                }
            }
        }
        if missing.is_empty() {
            return Ok(());
        }
        // 只报「部分缺失」或「父目录编了、自己一个没编」的目录
        let mut report: Vec<String> = Vec::new();
        for (dir, (total, compiled)) in &per_dir {
            if *compiled == *total {
                continue;
            }
            let suspect = *compiled > 0 || {
                // 父目录是否编了东西
                let mut parent = dir.parent();
                let mut hit = false;
                while let Some(pp) = parent {
                    if pp == src {
                        break;
                    }
                    if let Some((t2, c2)) = per_dir.get(pp) {
                        if *c2 > 0 && t2 > &0 {
                            hit = true;
                            break;
                        }
                    }
                    parent = pp.parent();
                }
                hit
            };
            if !suspect {
                continue;
            }
            let names: Vec<&str> = missing
                .iter()
                .filter(|m| m.parent() == Some(dir.as_path()))
                .filter_map(|m| m.file_name().and_then(|n| n.to_str()))
                .collect();
            if !names.is_empty() {
                let rel = dir.strip_prefix(&src).unwrap_or(dir);
                report.push(format!("{}（{}/{} 个）：{}", rel.display(), compiled, total, names.join("、")));
            }
        }
        if report.is_empty() {
            return Ok(());
        }
        Err(format!(
            "库不完整：以下源文件没有编进静态库，对应攻击面在 harness 里根本不存在。\n{}\n             请补齐 build.sh（把这些 .c 一起用同样的插桩参数编译并打进库），             如果它们确实不该编，说明原因并调整目录结构。",
            report.join("\n")
        ))
    }
}

/// C/C++ 的工具工厂。
pub struct CToolFactory {
    /// 编译器路径；`None` = 不在 PATH 上，工具会返回明确的错误而不是 panic。
    pub compiler: Option<PathBuf>,
    /// `nm` 路径；`None` = 跳过符号检查。
    pub nm: Option<PathBuf>,
}

/// UBSan 的 hard-fail 策略 token。
///
/// - 默认 `-fno-sanitize-recover=address`：只有 ASan 类错误终止进程
/// - `FAIO_UBSAN_HARD_FAIL=all` 回退到旧行为（逐字节一致，用于对照实验）
///
/// 为什么参数化而不是写死：审计口径要求"每个策略变更都能一条环境变量回滚"，
/// 而且这个 token 出现在**两处**（harness TU 与库的 build.sh），必须同源。
pub fn ubsan_hard_fail_flag() -> &'static str {
    match std::env::var("FAIO_UBSAN_HARD_FAIL").ok().as_deref() {
        Some("all") => "-fno-sanitize-recover=all",
        _ => "-fno-sanitize-recover=address",
    }
}

impl CToolFactory {
    pub fn new(compiler: Option<PathBuf>, nm: Option<PathBuf>) -> Self {
        Self { compiler, nm }
    }
}

impl crate::lang::LangToolFactory for CToolFactory {
    fn make(
        &self,
        name: &str,
        sb: &FileSandbox,
        runner: &Arc<dyn CommandRunner>,
    ) -> Option<Arc<dyn Tool>> {
        match name {
            "compile_and_check_harness" => {
                let compiler = self.compiler.clone().or_else(|| {
                    // 没显式指定就试 PATH 上的 clang；拿不到时工具仍会被造出来，
                    // 但 invoke 会报「找不到编译器」——比静默少一个工具更好诊断。
                    Some(PathBuf::from("clang"))
                })?;
                let facts = facts_from_dir(sb.src_root(), Some(compiler.clone()));
                Some(Arc::new(CompileCHarnessTool::new(
                    sb.clone(),
                    Arc::clone(runner),
                    facts,
                    compiler,
                )))
            }
            "run_harness" => Some(Arc::new(RunCHarnessTool::new(
                sb.clone(),
                Arc::clone(runner),
            ))),
            "run_and_check_build_script" => Some(Arc::new(BuildScriptTool::new(
                sb.clone(),
                Arc::clone(runner),
                self.nm.clone(),
            ))),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {

    /// 回归（2026-11-29 POCO 首轮，P0）：`facts` 三项必须能从构建系统补全。
    #[test]
    fn derive_facts_from_build_system_fills_three_fields() {
        let dir = std::env::temp_dir().join(format!("ff-derive-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let build = dir.join("build");
        std::fs::create_dir_all(build.join("cmake-build")).unwrap();
        // compile database：-I 全集 + 库自己的 -std
        std::fs::write(
            build.join("compile_commands.json"),
            r#"[
              {"directory":"/x","file":"a.cpp","arguments":["clang++","-std=gnu++20","-I/x/include","-I/x/dependencies/tessil/include","-c","a.cpp"]},
              {"directory":"/x","file":"b.cpp","arguments":["clang++","-std=gnu++20","-I/x/include","-c","b.cpp"]}
            ]"#,
        )
        .unwrap();
        // CMakeCache：构建系统自己选中的库目录（本机没有 -dev 包时唯一可解析来源）。
        // **必须指向真实存在的文件**：`cmake_cache_lib_dirs` 现在要求 `is_file()` +
        // 库扩展名（2026-11-29 第二轮复审：那是信任链第一环）。
        let prefix = dir.join("prefix");
        std::fs::create_dir_all(prefix.join("lib")).unwrap();
        std::fs::create_dir_all(prefix.join("include")).unwrap();
        std::fs::write(prefix.join("lib/libssl.so"), b"").unwrap();
        std::fs::write(prefix.join("lib/libcrypto.so"), b"").unwrap();
        let plib = prefix.join("lib").display().to_string();
        let pinc = prefix.join("include").display().to_string();
        std::fs::write(
            build.join("cmake-build/CMakeCache.txt"),
            format!(
                "OPENSSL_SSL_LIBRARY:FILEPATH={plib}/libssl.so\n\
                 OPENSSL_CRYPTO_LIBRARY:FILEPATH={plib}/libcrypto.so\n\
                 OPENSSL_INCLUDE_DIR:PATH={pinc}\n\
                 BROKEN_LIBRARY:FILEPATH={plib}/libmissing.so\n"
            ),
        )
        .unwrap();
        let mut f = BuildFacts {
            libs: vec![build.join("libx.a")],
            // 目标确实是 C++（否则新规则不会去填 c_std，见下面的纯 C 回归测试）
            cxx: Some(true),
            ..Default::default()
        };
        super::derive_facts_from_build_system(&dir, &mut f);
        let incs: Vec<String> = f.include_dirs.iter().map(|p| p.display().to_string()).collect();
        assert!(incs.iter().any(|p| p.ends_with("dependencies/tessil/include")), "{incs:?}");
        assert_eq!(f.c_std.as_deref(), Some("gnu++20"), "库的 C++ 标准必须从 compile db 读出");
        let want = format!("-L{}", prefix.join("lib").display());
        assert!(f.link_flags.iter().any(|x| x == &want), "{:?}", f.link_flags);
        // 不存在的库文件**不许**进 `-L`（信任链第一环）
        assert!(
            !f.link_flags.iter().any(|x| x.contains("nonexistent")),
            "{:?}",
            f.link_flags
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 回归（2026-11-29 第三轮复审）：`cxx` 缺省时靠源树判 C++，必须仍能填出标准；
    /// 否则没有 `cxx` 字段的目标会静默回落 `DEFAULT_CXX_STD="c++17"`，POCO 那类
    /// `#error "requires C++20"` 故障原样复发。
    #[test]
    fn derive_fills_std_when_cxx_unknown_but_tree_has_cpp() {
        let dir = std::env::temp_dir().join(format!("ff-derive-unk-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("build")).unwrap();
        std::fs::write(dir.join("a.cpp"), "int f(){return 0;}\n").unwrap();
        std::fs::write(
            dir.join("build/compile_commands.json"),
            r#"[{"directory":"/x","file":"a.cpp","arguments":["clang++","-std=gnu++20","-c","a.cpp"]}]"#,
        )
        .unwrap();
        let mut f = BuildFacts {
            libs: vec![dir.join("libx.a")],
            ..Default::default() // cxx=None, c_std=None
        };
        super::derive_facts_from_build_system(&dir, &mut f);
        assert_eq!(f.c_std.as_deref(), Some("gnu++20"), "源树有 .cpp 时也要能填出标准");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// `-L` 的来源要落账本（可信来源必须可审计）。
    #[test]
    fn derive_records_link_prefix_provenance() {
        let dir = std::env::temp_dir().join(format!("ff-derive-prov-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("build/cmake-build")).unwrap();
        let prefix = dir.join("prefix/lib");
        std::fs::create_dir_all(&prefix).unwrap();
        std::fs::write(prefix.join("libssl.so"), b"x").unwrap();
        std::fs::write(
            dir.join("build/cmake-build/CMakeCache.txt"),
            format!(
                "OPENSSL_SSL_LIBRARY:FILEPATH={}/libssl.so\n",
                prefix.display()
            ),
        )
        .unwrap();
        let mut f = BuildFacts {
            libs: vec![dir.join("libx.a")],
            cxx: Some(true),
            ..Default::default()
        };
        super::derive_facts_from_build_system(&dir, &mut f);
        assert_eq!(f.link_prefix_sources.len(), 1, "{:?}", f.link_prefix_sources);
        let src = &f.link_prefix_sources[0];
        assert_eq!(src.key, "OPENSSL_SSL_LIBRARY");
        assert!(src.file.ends_with("libssl.so"));
        assert!(!src.file_sha256.is_empty(), "来源文件要带 sha256");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 回归（2026-11-29 第二轮复审，真 bug）：**纯 C 目标**（`cxx=false` / `c_std=c11`）
    /// 不许被 compile db 里的 C++ TU 抢改成 `gnu++20` —— 否则 `target_is_cxx()` 会把
    /// harness 当 C++ 编（`tu_ext_for` → `.cpp`）。
    #[test]
    fn derive_does_not_cxxify_pure_c_target() {
        let dir = std::env::temp_dir().join(format!("ff-derive-c-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("build")).unwrap();
        // 混合项目：C 库自带 C++ 测试 TU
        std::fs::write(
            dir.join("build/compile_commands.json"),
            r#"[{"directory":"/x","file":"a.c","arguments":["clang","-std=gnu11","-c","a.c"]},
                {"directory":"/x","file":"t.cpp","arguments":["clang++","-std=gnu++20","-c","t.cpp"]}]"#,
        )
        .unwrap();
        let mut f = BuildFacts {
            libs: vec![dir.join("libx.a")],
            c_std: Some("c11".into()),
            cxx: Some(false),
            ..Default::default()
        };
        super::derive_facts_from_build_system(&dir, &mut f);
        assert_eq!(f.c_std.as_deref(), Some("c11"), "纯 C 目标的标准不能被 C++ TU 改写");
        assert!(!super::target_is_cxx(&dir, &f), "纯 C 目标不许被翻成 C++");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// `c_std` 已经是 C++ 标准时**不许**被 compile db 覆盖（避免多 TU 项目来回摇）。
    #[test]
    fn derive_keeps_existing_cxx_std() {
        let dir = std::env::temp_dir().join(format!("ff-derive2-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("build")).unwrap();
        std::fs::write(
            dir.join("build/compile_commands.json"),
            r#"[{"directory":"/x","file":"a.cpp","arguments":["clang++","-std=gnu++17","-c","a.cpp"]}]"#,
        )
        .unwrap();
        let mut f = BuildFacts {
            libs: vec![dir.join("libx.a")],
            c_std: Some("c++20".into()),
            ..Default::default()
        };
        super::derive_facts_from_build_system(&dir, &mut f);
        assert_eq!(f.c_std.as_deref(), Some("c++20"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 环境变量是**进程全局**的：并行测试里改 `FF_*` 会互相踩
    /// （2026-11-23 实测：guard/oracle 测试与 ubsan 测试并发时互相污染）。
    static ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    /// 回归：`facts.c_std` 是 C++ 标准时，**不能**进 C TU 的命令行。
    ///
    /// 2026-11-20 某 C/C++ 媒体库-v7 R1 全灭：build.sh 把库的标准写成 `"c++20"`，
    /// 原样喂给 clang（C 驱动）编 `.c` → 每个槽位第一次 invoke 就
    ///   error: invalid argument '-std=c++20' not allowed with 'C'
    /// 四路各烧满 20 epoch 重写 harness，约 300 万 token 全废。
    #[test]
    /// 回归（2026-11-22）：UBSan 必须**插桩但不再 abort**。
    ///
    /// 默认 `-fno-sanitize-recover=address`：只有 ASan 类错误终止进程。
    /// 若有人把 `=all` 写回来，一片 148s 的预算会被同一处良性 UB 啃成几十秒
    /// （实测 ETR 0.18）。
    #[test]
    fn ubsan_hard_fail_is_address_not_all() {
        let _g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        // 默认
        assert_eq!(ubsan_hard_fail_flag(), "-fno-sanitize-recover=address");
        // 回退开关
        std::env::set_var("FAIO_UBSAN_HARD_FAIL", "all");
        assert_eq!(ubsan_hard_fail_flag(), "-fno-sanitize-recover=all");
        std::env::remove_var("FAIO_UBSAN_HARD_FAIL");
    }

    /// 回归（2026-11-23）：guard page 包装默认开、可回退，且命令里必须
    /// 既重命名入口宏、又带上 `ffz_guard.c`（否则链接会缺真入口）。
    #[test]
    fn guard_input_is_wired_into_harness_build() {
        let _g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        std::env::remove_var("FAIO_GUARD_INPUT");
        assert!(guard_input_enabled(), "默认必须启用");
        std::env::set_var("FAIO_GUARD_INPUT", "0");
        assert!(!guard_input_enabled(), "必须可关闭");
        std::env::remove_var("FAIO_GUARD_INPUT");

        let facts = BuildFacts::default();
        let cmd = clang_command(
            std::path::Path::new("/usr/bin/clang"),
            &facts,
            std::path::Path::new("/w/harness_0001.c"),
            std::path::Path::new("/w/fuzz_0001"),
        );
        assert!(
            cmd.contains("-DLLVMFuzzerTestOneInput=ff_harness_body"),
            "必须把 LLM 写的入口改名成 body：{cmd}"
        );
        if guard_runtime_source().is_some() {
            assert!(cmd.contains("ffz_guard.c"), "必须链接 guard 运行时：{cmd}");
        }
        // 通用 oracle 头：默认注入、可回退
        if oracle_header_source().is_some() {
            assert!(cmd.contains("-include"), "必须强制注入 oracle 头：{cmd}");
            assert!(cmd.contains("ffz_oracle.h"), "{cmd}");
        }
        std::env::set_var("FAIO_ORACLE", "0");
        assert!(!oracle_enabled());
        let cmd_off = clang_command(
            std::path::Path::new("/usr/bin/clang"),
            &BuildFacts::default(),
            std::path::Path::new("/w/harness_0001.c"),
            std::path::Path::new("/w/fuzz_0001"),
        );
        assert!(!cmd_off.contains("ffz_oracle.h"), "FAIO_ORACLE=0 必须能关掉");
        std::env::remove_var("FAIO_ORACLE");
    }

    fn clang_command_drops_cxx_std_for_c_tu() {
        let facts = BuildFacts {
            c_std: Some("c++20".into()),
            ..Default::default()
        };
        let cmd = clang_command(
            Path::new("clang"),
            &facts,
            Path::new("/b/harness_0001.c"),
            Path::new("/b/fuzz_0001"),
        );
        assert!(!cmd.contains("-std=c++20"), "C++ 标准不能进 C TU：{cmd}");
        assert!(!cmd.contains("-std="), "应为 clang 默认标准：{cmd}");

        // gnu++ 变体同样丢掉
        let gnu = BuildFacts {
            c_std: Some("gnu++21".into()),
            ..facts.clone()
        };
        let cmd = clang_command(
            Path::new("clang"),
            &gnu,
            Path::new("/b/harness_0001.c"),
            Path::new("/b/fuzz_0001"),
        );
        assert!(!cmd.contains("-std="), "{cmd}");

        // C 标准必须**照旧透传**（zlib/expat 依赖这条）
        let c11 = BuildFacts {
            c_std: Some("c11".into()),
            ..facts.clone()
        };
        let cmd = clang_command(
            Path::new("clang"),
            &c11,
            Path::new("/b/harness_0001.c"),
            Path::new("/b/fuzz_0001"),
        );
        assert!(cmd.contains("-std=c11"), "C 标准不能被误丢：{cmd}");
    }

    /// 裸名字（`clang`）也必须解析到 `clang++`：`with_file_name` 得到的是相对路径，
    /// `exists()` 相对 cwd 判断会永远失败 —— 这正是 R1 退回 C 驱动的直接原因。
    #[test]
    fn cxx_compiler_resolves_bare_name_through_path() {
        let p = cxx_compiler(Path::new("clang"));
        assert!(
            p.to_string_lossy().contains("clang++"),
            "裸名字 clang 必须解析到 clang++，实际 {p:?}"
        );
        // 反推 C 驱动（两步构建的第一阶段用）
        let c = c_compiler(Path::new("/usr/bin/clang++"));
        assert_eq!(c, PathBuf::from("/usr/bin/clang"));
        // 已经是 C++ 驱动就原样返回
        assert_eq!(
            cxx_compiler(Path::new("/usr/bin/clang++")),
            PathBuf::from("/usr/bin/clang++")
        );
    }

    /// C++ 目标必须是**两步脚本**：运行时源用 C 驱动单独编，harness 用 C++ 驱动链接。
    ///
    /// 单条命令做不到：两个 `.c` 运行时源 + `-std=c++17` 会报两条
    /// `invalid argument ... not allowed with 'C'`，本轮四路 harness 就是这么全灭的。
    #[test]
    fn cpp_target_builds_in_two_steps() {
        let facts = BuildFacts {
            cxx: Some(true),
            ..Default::default()
        };
        let script = clang_command(
            Path::new("/usr/bin/clang"),
            &facts,
            Path::new("/b/harness_0001.cpp"),
            Path::new("/b/fuzz_0001"),
        );
        let lines: Vec<&str> = script.lines().filter(|l| !l.trim().is_empty()).collect();
        assert_eq!(lines[0], "set -e", "必须是脚本：{script}");
        let link = lines.last().copied().unwrap_or("");
        assert!(link.contains("harness_0001.cpp"), "末行必须是链接：{link}");
        assert!(link.contains("clang++"), "链接必须用 C++ 驱动：{link}");
        // 运行时源只在前面单独编，不参与链接命令行
        assert!(
            !link.contains("ffz_guard.c") && !link.contains("ffz_mirror.c"),
            "运行时源不能进链接行：{link}"
        );
        assert!(
            lines.iter().any(|l| l.contains("-c -x c") && l.contains(".c")),
            "运行时源必须用 C 驱动单独编：{script}"
        );
        // 改名宏只落在 harness 那一行（guard 自己的真入口不能被改名）
        assert!(link.contains("-DLLVMFuzzerTestOneInput=ff_harness_body"), "{link}");
        assert!(
            !lines[..lines.len() - 1]
                .iter()
                .any(|l| l.contains("LLVMFuzzerTestOneInput=ff_harness_body")),
            "改名宏不能作用到运行时源：{script}"
        );
    }

    /// C++ TU：驱动必须是 `clang++`，标准必须是 C++，C 标准不能混进去。
    ///
    /// 回归 2026-11-29 cpp-httplib R1：harness 落成 `.c`、用 clang 编 → `static_assert`
    /// 语法错、`csignal` 找不到，4 路 `k_admitted=0`。
    #[test]
    fn cpp_tu_gets_cxx_driver_and_std() {
        let facts = BuildFacts {
            c_std: Some("c11".into()),
            ..Default::default()
        };
        let cmd = clang_command(
            Path::new("/usr/bin/clang"),
            &facts,
            Path::new("/b/harness_0001.cpp"),
            Path::new("/b/fuzz_0001"),
        );
        // C++ 目标返回的是两步脚本，编译驱动在**最后一行**
        let link = cmd.lines().last().unwrap_or("");
        assert!(link.starts_with("/usr/bin/clang++"), "必须是 C++ 驱动：{link}");
        assert!(link.contains("-std=c++17"), "必须给 C++ 标准：{link}");
        assert!(!link.contains("-std=c11"), "C 标准不能进 C++ TU：{link}");
    }

    /// 显式声明的 C++ 标准要用上，不被 `c++17` 覆盖。
    #[test]
    fn cpp_tu_honours_declared_cxx_std() {
        let facts = BuildFacts {
            c_std: Some("c++20".into()),
            ..Default::default()
        };
        let cmd = clang_command(
            Path::new("/usr/bin/clang"),
            &facts,
            Path::new("/b/harness_0001.cpp"),
            Path::new("/b/fuzz_0001"),
        );
        assert!(cmd.contains("-std=c++20"), "{cmd}");
        assert!(!cmd.contains("-std=c++17"), "{cmd}");
    }

    /// 判定顺序：facts.cxx → c_std 是 C++ 标准 → 源树里有 C++ 源文件。
    #[test]
    fn detects_cxx_target_from_facts_and_source_tree() {
        let dir = std::env::temp_dir().join(format!("ff_cxx_detect_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("src")).unwrap();
        std::fs::write(dir.join("src/a.c"), "int x;").unwrap();
        let plain = BuildFacts::default();
        assert!(!target_is_cxx(&dir, &plain), "纯 C 源树不该判 C++");
        assert_eq!(tu_ext_for(&dir), "c");

        // facts 显式声明
        let explicit = BuildFacts {
            cxx: Some(true),
            ..Default::default()
        };
        assert!(target_is_cxx(&dir, &explicit));

        // c_std 是 C++ 标准
        let by_std = BuildFacts {
            c_std: Some("gnu++20".into()),
            ..Default::default()
        };
        assert!(target_is_cxx(&dir, &by_std));

        // 源树里有 .cpp（header-only 的 C++ 库靠这条兜底）
        std::fs::write(dir.join("src/b.cpp"), "int y;").unwrap();
        assert!(target_is_cxx(&dir, &plain), "有 .cpp 就必须判 C++");
        let _ = std::fs::remove_dir_all(&dir);
    }

    use super::*;

    /// 源覆盖率检查：`libexif/apple/` 一个都没编时必须报错。
    ///
    /// 2026-11-14 真实事故：build.sh 只编了 libexif/ 和 libexif/olympus/，
    /// 漏了整个 libexif/apple/（3 个 .c）——Apple MakerNote 的攻击面根本不在库里，
    /// 而 whole-archive 链接探测因为没人引用这些符号而完全没发现。
    #[test]
    fn source_coverage_reports_missing_subdirectory() {
        let f = Fixture::new("cov");
        let src = f.sb.src_root().to_path_buf();
        std::fs::create_dir_all(src.join("libexif/apple")).unwrap();
        std::fs::create_dir_all(src.join("build")).unwrap();
        std::fs::write(src.join("libexif/exif-data.c"), "int a;
").unwrap();
        std::fs::write(src.join("libexif/apple/exif-mnote-data-apple.c"), "int b;
").unwrap();
        std::fs::write(src.join("libexif/apple/mnote-apple-tag.c"), "int c;
").unwrap();
        // 只编了 exif-data.c
        std::fs::write(src.join("build/exif-data.o"), b"x").unwrap();
        let tool = BuildScriptTool::new(f.sb.clone(), Arc::new(ScriptedRunner::new(vec![])), None);
        let err = tool.check_source_coverage().expect_err("漏编 apple/ 必须报错");
        assert!(err.contains("apple"), "{err}");
        assert!(err.contains("exif-mnote-data-apple.c"), "{err}");

        // 补上之后应当通过
        std::fs::write(src.join("build/exif-mnote-data-apple.o"), b"x").unwrap();
        std::fs::write(src.join("build/mnote-apple-tag.o"), b"x").unwrap();
        assert!(tool.check_source_coverage().is_ok());

        // tests/ 这类目录不参与，避免误报
        std::fs::create_dir_all(src.join("tests")).unwrap();
        std::fs::write(src.join("tests/t.c"), "int t;
").unwrap();
        assert!(tool.check_source_coverage().is_ok());
    }

    use crate::environment::{AgentKind, Environment};
    use crate::tool::ShellOutput;
    use std::sync::Mutex;

    /// 记录收到的命令，并按预设返回。
    struct ScriptedRunner {
        replies: Mutex<Vec<ShellOutput>>,
        seen: Mutex<Vec<String>>,
    }

    impl ScriptedRunner {
        fn new(replies: Vec<ShellOutput>) -> Self {
            Self {
                replies: Mutex::new(replies),
                seen: Mutex::new(Vec::new()),
            }
        }
        fn seen(&self) -> Vec<String> {
            self.seen.lock().unwrap().clone()
        }
    }

    #[async_trait]
    impl CommandRunner for ScriptedRunner {
        async fn run(&self, spec: &ShellSpec) -> Result<ShellOutput, String> {
            self.seen.lock().unwrap().push(spec.command.clone());
            let mut q = self.replies.lock().unwrap();
            if q.is_empty() {
                Ok(ShellOutput {
                    status: 0,
                    ..Default::default()
                })
            } else {
                Ok(q.remove(0))
            }
        }
    }

    /// 回归（2026-11-29 专家复核 P1-6）：自检回执必须来自专用工具，且不能造假——
    /// 二进制比源码旧、`-runs=0`、`echo` 都不算"跑过"。
    #[tokio::test]
    async fn run_harness_rejects_stale_binary() {
        let f = Fixture::new("runh");
        f.write_body("0001", BODY);
        let bin = f.sb.src_root().join("build/fuzz_0001");
        std::fs::write(&bin, b"ELF").unwrap();
        // 源码比二进制"新" = 改了 harness 没重编
        let future = std::time::SystemTime::now() + std::time::Duration::from_secs(600);
        std::fs::File::options()
            .write(true)
            .open(f.sb.out_root().join("harnesses/harness_0001.c"))
            .unwrap()
            .set_modified(future)
            .unwrap();
        let runner = Arc::new(ScriptedRunner::new(vec![]));
        let tool = RunCHarnessTool::new(f.sb.clone(), runner.clone());
        let err = tool
            .invoke(&json!({"harness_id": "0001"}))
            .await
            .expect_err("旧二进制必须被拒");
        assert!(err.0.contains("旧"), "{}", err.0);
        assert!(err.0.contains("compile_and_check_harness"), "{}", err.0);
        // 一次都没跑：不能有任何"验证过"的假象
        assert!(runner.seen().is_empty(), "{:?}", runner.seen());
    }

    #[tokio::test]
    async fn run_harness_rejects_zero_runs() {
        let f = Fixture::new("runh0");
        f.write_body("0001", BODY);
        std::fs::write(f.sb.src_root().join("build/fuzz_0001"), b"ELF").unwrap();
        let runner = Arc::new(ScriptedRunner::new(vec![]));
        let tool = RunCHarnessTool::new(f.sb.clone(), runner.clone());
        let err = tool
            .invoke(&json!({"harness_id": "0001", "runs": 0}))
            .await
            .expect_err("-runs=0 不能算执行验证");
        assert!(err.0.contains("runs"), "{}", err.0);
        assert!(runner.seen().is_empty());
    }

    #[tokio::test]
    async fn run_harness_runs_fresh_binary_and_reports_stats() {
        let f = Fixture::new("runh1");
        f.write_body("0001", BODY);
        // 先有源码、后有二进制 → 新鲜
        std::fs::write(f.sb.src_root().join("build/fuzz_0001"), b"ELF").unwrap();
        let reply = ShellOutput {
            status: 0,
            stdout: "Done 4 runs in 7 ms\nstat::number_of_executed_units: 4\n".into(),
            ..Default::default()
        };
        let runner = Arc::new(ScriptedRunner::new(vec![reply]));
        let tool = RunCHarnessTool::new(f.sb.clone(), runner.clone());
        let out = tool
            .invoke(&json!({"harness_id": "0001", "runs": 2}))
            .await
            .expect("新鲜二进制必须能跑");
        assert!(out.contains("自检通过"), "{out}");
        let seen = runner.seen();
        assert_eq!(seen.len(), 1, "{seen:?}");
        assert!(seen[0].contains("-runs=2"), "{}", seen[0]);
        // 必须喂一个真实的输入目录（不是空跑）
        assert!(seen[0].contains("/ff-selfcheck-"), "{}", seen[0]);
    }

    /// 回归（2026-11-29 专家复核 notes #3）：崩溃是**发现**，不能因为 exit!=0 就判
    /// "没跑过"——否则模型为了拿回执会去消崩，正是任务书禁止的那条路。
    #[tokio::test]
    async fn run_harness_treats_crash_as_success() {
        let f = Fixture::new("runhc");
        f.write_body("0001", BODY);
        std::fs::write(f.sb.src_root().join("build/fuzz_0001"), b"ELF").unwrap();
        let reply = ShellOutput {
            status: 1,
            stdout: "==12345==ERROR: AddressSanitizer: heap-buffer-overflow\nSUMMARY: AddressSanitizer: heap-buffer-overflow\n== ERROR: libFuzzer: deadly signal\n".into(),
            ..Default::default()
        };
        let runner = Arc::new(ScriptedRunner::new(vec![reply]));
        let tool = RunCHarnessTool::new(f.sb.clone(), runner);
        let out = tool
            .invoke(&json!({"harness_id": "0001"}))
            .await
            .expect("崩溃必须当成功执行");
        assert!(out.contains("触发了崩溃"), "{out}");
    }

    /// 既没有执行统计、也没有崩溃证据（`cp /bin/true build/fuzz_0001` 那种）→ 必须报错，
    /// 否则"跑过"的回执可以被一个什么都不干的替身骗到。
    #[tokio::test]
    async fn run_harness_rejects_silent_noop_binary() {
        let f = Fixture::new("runhn");
        f.write_body("0001", BODY);
        std::fs::write(f.sb.src_root().join("build/fuzz_0001"), b"ELF").unwrap();
        let reply = ShellOutput {
            status: 0,
            stdout: String::new(),
            ..Default::default()
        };
        let runner = Arc::new(ScriptedRunner::new(vec![reply]));
        let tool = RunCHarnessTool::new(f.sb.clone(), runner);
        let err = tool
            .invoke(&json!({"harness_id": "0001"}))
            .await
            .expect_err("无统计无崩溃必须算失败");
        assert!(err.0.contains("自检未完成"), "{}", err.0);
    }

    /// 回归（2026-11-29 实战）：深度探针必须解析**未截断**的 stdout。
    ///
    /// `ShellOutput::render()` 只给模型看前 225 行，而真实 `-print_coverage=1`
    /// 输出有 4940~6759 行。用 `render()` 解析会把 R1/0001 的目标函数数从 71 算成 3
    /// （少报 20~35 倍），整套深度台账因此没有度量能力。
    /// 本测试把目标函数全部放在第 225 行之后：用 `render()` 会一个都看不到。
    #[tokio::test]
    async fn probe_depth_uses_untruncated_output() {
        let f = Fixture::new("probe-trunc");
        // 有 seeds 才走真实语料分支（合成语料会强制 advisory）
        std::fs::create_dir_all(f.sb.out_root().join("seeds")).unwrap();
        std::fs::write(f.sb.out_root().join("seeds/s000"), b"x").unwrap();

        let mut stdout = String::new();
        // 第 200 行（225 之内）先放一个目标函数：这样即使有人把截断行数从 225 改成
        // 240，断言 4 与"只看得到 1"仍然对不上，测试继续有判别力。
        for i in 0..199usize {
            stdout.push_str(&format!("  UNCOVERED_PC: /b/build/gen/httplib.cc:{i}\n"));
        }
        stdout.push_str(
            "COVERED_FUNC: hits: 5 edges: 6/9 httplib::detail::is_token(char const*, unsigned long) /b/build/gen/httplib.cc:6081\n",
        );
        for i in 0..40usize {
            stdout.push_str(&format!("  UNCOVERED_PC: /b/build/gen/httplib.h:{i}\n"));
        }
        for name in [
            "httplib::detail::read_headers(Stream&)",
            "httplib::detail::parse_status_line(char const*, unsigned long, std::string&, unsigned long&)",
            "httplib::detail::ChunkedDecoder::read_payload(Stream&, char*, unsigned long)",
        ] {
            stdout.push_str(&format!(
                "COVERED_FUNC: hits: 9 edges: 4/9 {name} /b/build/gen/httplib.cc:3982\n"
            ));
        }
        let reply = ShellOutput {
            status: 0,
            stdout,
            ..Default::default()
        };
        let runner: Arc<dyn CommandRunner> = Arc::new(ScriptedRunner::new(vec![reply]));
        match probe_depth(&f.sb, &runner, Path::new("/b/build/fuzz_0001"), BODY).await {
            ProbeOutcome::Judged(r, corpus, anchor_note) => {
                assert_eq!(corpus, "seeds");
                assert_eq!(
                    r.state_steps, 4,
                    "第 200 行与第 225 行之后的目标函数都必须被算进去：{r:?}"
                );
                assert_eq!(r.target_functions_present, 4, "{r:?}");
                assert!(!r.blocking(), "{r:?}");
                // 测试用 BODY 没有 CONTRACT 块 → 必须显式带出"没有锚点判定"，不许静默
                assert!(
                    anchor_note.as_deref().unwrap_or("").contains("contract_invalid"),
                    "{anchor_note:?}"
                );
            }
            ProbeOutcome::Failed(code) => panic!(
                "探针不该失败（说明解析用的是 render() 截断文本，前 225 行里没有任何函数）：exit {code}"
            ),
        }
    }

    /// 回归（2026-11-29 第三轮复审）：CONTRACT 校验失败时从原文抠出的 DRIVE 名只能作
    /// **参考**锚点。httplib 自己也有同名函数（`read_response_head`，Target、hits=0），
    /// 若据此判 `drive_anchor_not_hit` 会把 R1 最深的一路硬隔离。
    #[tokio::test]
    async fn salvaged_anchor_never_blocks() {
        let f = Fixture::new("probe-salvage");
        std::fs::create_dir_all(f.sb.out_root().join("seeds")).unwrap();
        std::fs::write(f.sb.out_root().join("seeds/s000"), b"x").unwrap();
        // CONTRACT 行号写错（118），真实调用在 126
        let body = format!(
            "// CONTRACT\n// DRIVE: read_response_head(118)\n// INIT: 1:Stream(20)\n{BODY}"
        );
        // 库里有一个同名的 Target 函数，且一次都没执行
        let stdout = "\
UNCOVERED_FUNC: hits: 0 edges: 0/40 httplib::detail::read_response_head(Stream&, int&) /b/build/gen/httplib.cc:4081
COVERED_FUNC: hits: 9 edges: 4/9 httplib::detail::parse_status_line(char const*, unsigned long, std::string&, unsigned long&) /b/build/gen/httplib.cc:4041
COVERED_FUNC: hits: 9 edges: 4/9 httplib::detail::read_headers(Stream&, Headers&) /b/build/gen/httplib.cc:3982
";
        let reply = ShellOutput {
            status: 0,
            stdout: stdout.to_string(),
            ..Default::default()
        };
        let runner: Arc<dyn CommandRunner> = Arc::new(ScriptedRunner::new(vec![reply]));
        match probe_depth(&f.sb, &runner, Path::new("/b/build/fuzz_0001"), &body).await {
            ProbeOutcome::Judged(r, _, note) => {
                assert!(
                    r.reason.contains("参考锚点") || !r.reason.starts_with("drive_anchor"),
                    "参考锚点必须标出不阻断：{r:?}"
                );
                assert!(!r.blocking(), "参考锚点绝不能阻断：{r:?}");
                let note = note.unwrap_or_default();
                assert!(note.contains("contract_invalid"), "{note}");
                assert!(note.contains("参考"), "{note}");
            }
            ProbeOutcome::Failed(code) => panic!("不该失败：exit {code}"),
        }
    }

    /// 回归（2026-11-29 第五轮复审）：把 DRIVE 写成一个**库里不存在**的名字不能换来免检。
    /// 这种情况是 `drive_anchor_missing`（参考锚点不阻断），但台账前缀必须切成
    /// `contract_invalid_no_drive:`，让 gate 降证据资格。
    #[tokio::test]
    async fn bogus_drive_name_is_not_a_free_pass() {
        let f = Fixture::new("probe-bogus");
        std::fs::create_dir_all(f.sb.out_root().join("seeds")).unwrap();
        std::fs::write(f.sb.out_root().join("seeds/s000"), b"x").unwrap();
        let body = format!("/* CONTRACT v1\n DRIVE: not_in_this_library(4)\n*/\n{BODY}");
        let stdout = "\
COVERED_FUNC: hits: 9 edges: 4/9 httplib::detail::parse_status_line(char const*, unsigned long, std::string&, unsigned long&) /b/build/gen/httplib.cc:4041
COVERED_FUNC: hits: 9 edges: 4/9 httplib::detail::read_headers(Stream&, Headers&) /b/build/gen/httplib.cc:3982
";
        let reply = ShellOutput {
            status: 0,
            stdout: stdout.to_string(),
            ..Default::default()
        };
        let runner: Arc<dyn CommandRunner> = Arc::new(ScriptedRunner::new(vec![reply]));
        match probe_depth(&f.sb, &runner, Path::new("/b/build/fuzz_0001"), &body).await {
            ProbeOutcome::Judged(r, _, note) => {
                assert!(r.reason.starts_with("drive_anchor_missing"), "{}", r.reason);
                assert!(!r.blocking(), "参考锚点不阻断：{r:?}");
                let note = note.unwrap_or_default();
                assert!(
                    note.starts_with("contract_invalid_no_drive"),
                    "乱写 DRIVE 名必须降证据资格：{note}"
                );
            }
            ProbeOutcome::Failed(code) => panic!("不该失败：exit {code}"),
        }

        // 同一路换成"库里存在但一次没执行"的函数名：仍不阻断，但同样要降证据资格
        let body = format!("/* CONTRACT v1\n DRIVE: read_headers(4)\n*/\n{BODY}");
        let stdout = "\
UNCOVERED_FUNC: hits: 0 edges: 0/76 httplib::detail::read_headers(Stream&, Headers&) /b/build/gen/httplib.cc:3982
COVERED_FUNC: hits: 9 edges: 4/9 httplib::detail::parse_status_line(char const*, unsigned long, std::string&, unsigned long&) /b/build/gen/httplib.cc:4041
";
        let reply = ShellOutput {
            status: 0,
            stdout: stdout.to_string(),
            ..Default::default()
        };
        let runner: Arc<dyn CommandRunner> = Arc::new(ScriptedRunner::new(vec![reply]));
        match probe_depth(&f.sb, &runner, Path::new("/b/build/fuzz_0001"), &body).await {
            ProbeOutcome::Judged(r, _, note) => {
                assert!(r.reason.starts_with("drive_anchor_not_hit"), "{}", r.reason);
                assert!(!r.blocking(), "{r:?}");
                let note = note.unwrap_or_default();
                assert!(
                    note.starts_with("contract_invalid_no_drive"),
                    "参考锚点没命中任何函数必须降证据资格：{note}"
                );
            }
            ProbeOutcome::Failed(code) => panic!("不该失败：exit {code}"),
        }

        // ③ 数字开头的"名字"（`9x`）连合法标识符都不是：必须归入同一类降证据资格，
        //    否则它会早退成基线判定（reason 不是 `drive_anchor_*`）→ 两边都不罚 = 免检。
        let body = format!("/* CONTRACT v1\n DRIVE: 9x(4)\n*/\n{BODY}");
        let stdout = "\
COVERED_FUNC: hits: 9 edges: 4/9 httplib::detail::parse_status_line(char const*, unsigned long, std::string&, unsigned long&) /b/build/gen/httplib.cc:4041
COVERED_FUNC: hits: 9 edges: 4/9 httplib::detail::read_headers(Stream&, Headers&) /b/build/gen/httplib.cc:3982
";
        let reply = ShellOutput {
            status: 0,
            stdout: stdout.to_string(),
            ..Default::default()
        };
        let runner: Arc<dyn CommandRunner> = Arc::new(ScriptedRunner::new(vec![reply]));
        match probe_depth(&f.sb, &runner, Path::new("/b/build/fuzz_0001"), &body).await {
            ProbeOutcome::Judged(r, _, note) => {
                assert!(!r.blocking(), "{r:?}");
                let note = note.unwrap_or_default();
                assert!(
                    note.starts_with("contract_invalid_no_drive"),
                    "非法 DRIVE 名必须降证据资格：{note}"
                );
            }
            ProbeOutcome::Failed(code) => panic!("不该失败：exit {code}"),
        }
    }

    fn ok() -> ShellOutput {
        ShellOutput {
            status: 0,
            ..Default::default()
        }
    }

    fn fail() -> ShellOutput {
        ShellOutput {
            status: 1,
            stderr: "error: expected ';'".into(),
            ..Default::default()
        }
    }

    struct Fixture {
        dir: PathBuf,
        sb: FileSandbox,
    }

    impl Fixture {
        fn new(tag: &str) -> Self {
            let dir = std::env::temp_dir().join(format!("ff-c-tool-{tag}"));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(dir.join("src")).unwrap();
            std::fs::create_dir_all(dir.join("out/harnesses")).unwrap();
            std::fs::create_dir_all(dir.join("out/build")).unwrap();
            // 源码树里放 build/，与 CxxLanguage 的路径约定一致
            std::fs::create_dir_all(dir.join("src/build")).unwrap();
            // body 落在源码树的 harnesses/ 下（与 CxxLanguage 的约定一致）
            std::fs::create_dir_all(dir.join("src/harnesses")).unwrap();
            let env = Environment::new(dir.join("out"));
            let sb = FileSandbox::new(env, AgentKind::Harness, dir.join("src"));
            Self { dir, sb }
        }
        fn write_body(&self, id: &str, body: &str) {
            // body 落在 **out** 树的 harnesses/ 下——与 agent 的写白名单一致
            // （P0-1 修正后工具也从 out 读）。
            std::fs::write(
                self.sb.out_root().join("harnesses").join(format!("harness_{id}.c")),
                body,
            )
            .unwrap();
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    const BODY: &str = "void harness(const uint8_t *d, size_t n) { (void)d; (void)n; }\n";

    #[test]
    fn clang_command_order_puts_libs_last() {
        let facts = BuildFacts {
            include_dirs: vec![PathBuf::from("/inc")],
            defines: vec![("X".into(), "1".into())],
            c_std: Some("c11".into()),
            link_flags: vec!["-lm".into()],
            libs: vec![PathBuf::from("/b/libfoo.a")],
            ..Default::default()
        };
        let cmd = clang_command(
            Path::new("clang"),
            &facts,
            Path::new("/b/harness_0001.c"),
            Path::new("/b/fuzz_0001"),
        );
        assert!(cmd.contains("-fsanitize=fuzzer,address,undefined"), "{cmd}");
        assert!(cmd.contains("-I/inc"), "{cmd}");
        assert!(cmd.contains("-DX=1"), "{cmd}");
        assert!(cmd.contains("-std=c11"), "{cmd}");
        // 静态库必须在 `-lXXX` **之前**（2026-11-21 评审 P3）：
        // 链接器按顺序解析未定义符号，库放在 `-lz` 之后会漏符号。
        assert!(
            cmd.find("/b/libfoo.a").unwrap() < cmd.find("-lm").unwrap(),
            "静态库必须在 -lXXX 之前：{cmd}"
        );
        assert!(
            cmd.find("/b/libfoo.a").unwrap() < cmd.find("-lz").unwrap(),
            "静态库必须在 -lz 之前：{cmd}"
        );
    }

    #[test]
    fn collect_libs_is_sorted_and_ignores_non_archives() {
        let d = std::env::temp_dir().join("ff-c-tool-libs");
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join("libb.a"), b"x").unwrap();
        std::fs::write(d.join("liba.a"), b"x").unwrap();
        std::fs::write(d.join("notes.txt"), b"x").unwrap();
        let libs = collect_libs(&d);
        assert_eq!(libs.len(), 2);
        assert!(libs[0].to_string_lossy().ends_with("liba.a"), "必须排序");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[tokio::test]
    async fn compile_rejects_missing_body() {
        let f = Fixture::new("missing");
        let runner: Arc<dyn CommandRunner> = Arc::new(ScriptedRunner::new(vec![]));
        let tool = CompileCHarnessTool::new(
            f.sb.clone(),
            runner,
            BuildFacts::default(),
            PathBuf::from("clang"),
        );
        let err = tool.invoke(&json!({"harness_id":"0001"})).await.unwrap_err();
        assert!(err.0.contains("读不到"), "{:?}", err.0);
    }

    #[tokio::test]
    async fn compile_rejects_agent_written_entry() {
        let f = Fixture::new("legacy");
        f.write_body(
            "0001",
            &format!("{BODY}\nint LLVMFuzzerTestOneInput(const uint8_t *d, size_t n) \
                      {{ harness(d, n); return 0; }}\n"),
        );
        let runner: Arc<dyn CommandRunner> = Arc::new(ScriptedRunner::new(vec![]));
        let tool = CompileCHarnessTool::new(
            f.sb.clone(),
            runner,
            BuildFacts::default(),
            PathBuf::from("clang"),
        );
        let err = tool.invoke(&json!({"harness_id":"0001"})).await.unwrap_err();
        assert!(err.0.contains("LLVMFuzzerTestOneInput"), "{:?}", err.0);
    }

    #[tokio::test]
    async fn compile_rejects_missing_entry() {
        let f = Fixture::new("noentry");
        f.write_body("0001", "int main(void) { return 0; }\n");
        let runner: Arc<dyn CommandRunner> = Arc::new(ScriptedRunner::new(vec![]));
        let tool = CompileCHarnessTool::new(
            f.sb.clone(),
            runner,
            BuildFacts::default(),
            PathBuf::from("clang"),
        );
        let err = tool.invoke(&json!({"harness_id":"0001"})).await.unwrap_err();
        assert!(err.0.contains("没有找到入口"), "{:?}", err.0);
    }

    #[tokio::test]
    async fn compile_surfaces_diagnostics_on_failure() {
        let f = Fixture::new("diag");
        f.write_body("0001", BODY);
        let runner: Arc<dyn CommandRunner> = Arc::new(ScriptedRunner::new(vec![fail()]));
        let tool = CompileCHarnessTool::new(
            f.sb.clone(),
            runner,
            BuildFacts::default(),
            PathBuf::from("clang"),
        );
        let err = tool.invoke(&json!({"harness_id":"0001"})).await.unwrap_err();
        assert!(err.0.contains("编译失败"), "{:?}", err.0);
        assert!(err.0.contains("expected ';'"), "诊断必须回灌：{:?}", err.0);
    }

    #[tokio::test]
    async fn compile_rejects_success_without_rebuilt_binary() {
        let f = Fixture::new("stale");
        f.write_body("0001", BODY);
        let runner: Arc<dyn CommandRunner> = Arc::new(ScriptedRunner::new(vec![ok()]));
        let tool = CompileCHarnessTool::new(
            f.sb.clone(),
            runner,
            BuildFacts::default(),
            PathBuf::from("clang"),
        );
        // runner 返回成功，但没有真的产出二进制
        let err = tool.invoke(&json!({"harness_id":"0001"})).await.unwrap_err();
        assert!(
            err.0.contains("没有产出") || err.0.contains("比源码旧"),
            "必须拒绝「命令成功但没重建」：{:?}",
            err.0
        );
    }

    #[tokio::test]
    async fn build_script_missing_is_a_clear_error() {
        let f = Fixture::new("noscript");
        let runner: Arc<dyn CommandRunner> = Arc::new(ScriptedRunner::new(vec![]));
        let tool = BuildScriptTool::new(f.sb.clone(), runner, None);
        let err = tool.invoke(&json!({})).await.unwrap_err();
        assert!(err.0.contains("build.sh"), "{:?}", err.0);
        assert!(err.0.contains("fuzzer-no-link"), "必须给出怎么修：{:?}", err.0);
    }

    #[tokio::test]
    async fn build_script_failure_carries_output() {
        let f = Fixture::new("scriptfail");
        std::fs::write(f.sb.src_root().join("build/build.sh"), "exit 1").unwrap();
        let runner: Arc<dyn CommandRunner> = Arc::new(ScriptedRunner::new(vec![fail()]));
        let tool = BuildScriptTool::new(f.sb.clone(), runner, None);
        let err = tool.invoke(&json!({})).await.unwrap_err();
        assert!(err.0.contains("构建脚本失败"), "{:?}", err.0);
    }

    /// 回归（评审 P2）：Builder 自己的验证也必须享受"可选后端降级"自愈。
    ///
    /// 以前 `run_and_check_build_script` 只注入 CPATH：版本不兼容的后端
    /// （SVT-AV1 0.9 没有 `SvtAv1PredStructure`）照样让工具直接失败，
    /// Builder 只能再烧几十万 token 自己修。
    #[tokio::test]
    async fn build_script_tool_disables_incompatible_backend_and_retries() {
        let f = Fixture::new("healsvt");
        let script = f.sb.src_root().join("build/build.sh");
        std::fs::write(&script, "cmake -DWITH_SvtEnc=ON -DWITH_Foo=ON\n").unwrap();
        std::fs::write(f.sb.src_root().join("build/libfoo.a"), b"x").unwrap();
        std::fs::write(
            f.sb.src_root().join("build/facts.json"),
            r#"{"libs":[],"include_dirs":[],"defines":[],"c_std":null,"link_flags":[],"manifest_sha256":"t"}"#,
        )
        .unwrap();
        let bad = ShellOutput {
            status: 1,
            stderr: "/x/libheif/plugins/encoder_svt.cc:943:37: error: use of undeclared identifier 'SvtAv1PredStructure'".into(),
            ..Default::default()
        };
        let runner = Arc::new(ScriptedRunner::new(vec![bad, ok()]));
        let dyn_runner: Arc<dyn CommandRunner> = runner.clone();
        let tool = BuildScriptTool::new(f.sb.clone(), dyn_runner, None);
        let msg = tool.invoke(&json!({})).await.expect("自愈后应当成功");
        assert!(msg.contains("构建成功"), "{msg}");
        let text = std::fs::read_to_string(&script).unwrap();
        assert!(
            text.contains("-DWITH_SvtEnc=OFF"),
            "必须把不兼容的后端关掉：{text}"
        );
        assert!(
            text.contains("-DWITH_Foo=ON"),
            "没有失败的开关不能动：{text}"
        );
        // 第二次调用才能成功（第一次失败 → 关后端 → 重试）
        assert!(runner.seen().len() >= 2, "{:?}", runner.seen());
    }

    #[tokio::test]
    async fn build_script_success_without_any_lib_is_rejected() {
        let f = Fixture::new("nolib");
        std::fs::write(f.sb.src_root().join("build/build.sh"), "true").unwrap();
        let runner: Arc<dyn CommandRunner> = Arc::new(ScriptedRunner::new(vec![ok()]));
        let tool = BuildScriptTool::new(f.sb.clone(), runner, None);
        let err = tool.invoke(&json!({})).await.unwrap_err();
        assert!(err.0.contains("没有任何 .a"), "{:?}", err.0);
    }

    #[tokio::test]
    async fn factory_makes_both_tools_and_rejects_unknown() {
        let f = Fixture::new("factory");
        let runner: Arc<dyn CommandRunner> = Arc::new(ScriptedRunner::new(vec![]));
        let fac = CToolFactory::new(Some(PathBuf::from("/usr/bin/clang")), None);
        use crate::lang::LangToolFactory;
        assert!(fac.make("compile_and_check_harness", &f.sb, &runner).is_some());
        assert!(fac.make("run_and_check_build_script", &f.sb, &runner).is_some());
        assert!(fac.make("open", &f.sb, &runner).is_none(), "通用工具不归它管");
    }

    #[tokio::test]
    async fn build_script_runs_with_the_expected_command() {
        let f = Fixture::new("cmd");
        std::fs::write(f.sb.src_root().join("build/build.sh"), "true").unwrap();
        std::fs::write(f.sb.src_root().join("build/libfoo.a"), b"x").unwrap();
        // 契约要求 facts.json 必须存在且 schema 合法（2026-11-21 评审 P0-5）
        std::fs::write(
            f.sb.src_root().join("build/facts.json"),
            r#"{"libs":[],"include_dirs":[],"defines":[],"c_std":null,"link_flags":[],"manifest_sha256":"t"}"#,
        )
        .unwrap();
        let runner = Arc::new(ScriptedRunner::new(vec![ok()]));
        let tool = BuildScriptTool::new(f.sb.clone(), runner.clone(), None);
        // 有库、无 nm → 跳过符号检查，应当成功
        let msg = tool.invoke(&json!({})).await.unwrap();
        assert!(msg.contains("构建成功"), "{msg}");
        let seen = runner.seen();
        // 两次：① 跑 build.sh ② whole-archive 链接完整性探测
        assert_eq!(seen.len(), 2, "{:?}", seen);
        assert!(seen[0].contains("bash"), "{:?}", seen[0]);
        assert!(seen[0].contains("build.sh"), "{:?}", seen[0]);
        assert!(
            seen[1].contains("--whole-archive"),
            "第二次必须是链接完整性探测：{:?}",
            seen[1]
        );
    }
}

/// 在 `build/` 下找 compile database（与覆盖率侧同一套候选：本层 → 子目录一层）。
fn find_compile_db(build_dir: &std::path::Path) -> Option<std::path::PathBuf> {
    let direct = build_dir.join("compile_commands.json");
    if direct.is_file() {
        return Some(direct);
    }
    let rd = std::fs::read_dir(build_dir).ok()?;
    let mut subs: Vec<_> = rd.flatten().map(|e| e.path()).filter(|p| p.is_dir()).collect();
    subs.sort();
    for d in subs {
        let p = d.join("compile_commands.json");
        if p.is_file() {
            return Some(p);
        }
    }
    None
}

/// 读 compile database 并抽出库 TU 的 `-D` 并集；没有 db / 解析失败 → `None`（不猜）。
fn compile_db_defines(build_dir: &std::path::Path) -> Option<Vec<(String, String)>> {
    let path = find_compile_db(build_dir)?;
    let text = std::fs::read_to_string(&path).ok()?;
    let d = faio_core::lang::c::build::defines_from_compile_db(&text);
    (!d.is_empty()).then_some(d)
}

/// 把库 TU 的 `-D` 并集补进 `facts.json` 的 `defines`（幂等，按名去重，不覆盖已有值）。
///
/// 返回**新补进**的宏（空 = 无 db / 无变化）。宏一致性是判定可信度的前提：
/// `NDEBUG` 之类的宏会让目标头文件里的 assert 展开成完全不同的代码
/// （2026-11-24 验收复核 R1，安全线实测），harness TU 必须与库 TU 同构。
fn align_facts_defines(build_dir: &std::path::Path) -> Vec<(String, String)> {
    let Some(db) = compile_db_defines(build_dir) else {
        return Vec::new();
    };
    let path = build_dir.join("facts.json");
    let Ok(text) = std::fs::read_to_string(&path) else {
        return Vec::new();
    };
    let Ok(mut v) = serde_json::from_str::<serde_json::Value>(&text) else {
        return Vec::new();
    };
    // defines 缺字段时补空数组（严格 schema 由 try_facts_from_dir 把关，这里只做加法）
    if v.get("defines").is_none() {
        v["defines"] = serde_json::json!([]);
    }
    let Some(arr) = v.get_mut("defines").and_then(|x| x.as_array_mut()) else {
        return Vec::new();
    };
    let mut have: std::collections::BTreeSet<String> = arr
        .iter()
        .filter_map(|x| x.as_array().and_then(|a| a.get(0)).and_then(|n| n.as_str()).map(String::from))
        .collect();
    let mut added = Vec::new();
    for (name, value) in db {
        if have.insert(name.clone()) {
            arr.push(serde_json::json!([name, value]));
            added.push((name, value));
        }
    }
    if added.is_empty() {
        return Vec::new();
    }
    let Ok(out) = serde_json::to_string_pretty(&v) else {
        return Vec::new();
    };
    let tmp = path.with_extension("json.tmp");
    if std::fs::write(&tmp, out).is_err() {
        return Vec::new();
    }
    if std::fs::rename(&tmp, &path).is_err() {
        let _ = std::fs::remove_file(&tmp);
        return Vec::new();
    }
    added
}

#[cfg(test)]
mod acceptance_fixes_defines_align {
    use super::*;

    fn tmp(tag: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("ff-align-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    /// R1 回归：库 TU 用了 NDEBUG 而 facts 没抄 → 必须补进 defines 且写回磁盘。
    #[test]
    fn aligns_missing_defines_into_facts() {
        let d = tmp("align");
        std::fs::write(
            d.join("compile_commands.json"),
            r#"[{"arguments":["clang","-DNDEBUG","-DFOO=1","-DGPAC_HAVE_CONFIG_H","a.c"]}]"#,
        )
        .unwrap();
        std::fs::write(
            d.join("facts.json"),
            r#"{"libs":["/x/liba.a"],"include_dirs":[],"defines":[["GPAC_HAVE_CONFIG_H",""]],"c_std":null,"link_flags":[],"compiler":null,"manifest_sha256":""}"#,
        )
        .unwrap();
        let added = align_facts_defines(&d);
        assert!(added.iter().any(|(n, _)| n == "NDEBUG"), "{added:?}");
        assert!(added.iter().any(|(n, v)| n == "FOO" && v == "1"), "{added:?}");
        // 已有条目不重复补
        assert!(!added.iter().any(|(n, _)| n == "GPAC_HAVE_CONFIG_H"), "{added:?}");
        let text = std::fs::read_to_string(d.join("facts.json")).unwrap();
        assert!(text.contains("NDEBUG"));
        // 幂等：再跑一次没有新增
        assert!(align_facts_defines(&d).is_empty());
        let _ = std::fs::remove_dir_all(&d);
    }

    /// 没有 compile database 时不做任何事（不猜）。
    #[test]
    fn no_db_no_change() {
        let d = tmp("nodb");
        std::fs::write(
            d.join("facts.json"),
            r#"{"libs":["/x/liba.a"],"include_dirs":[],"defines":[],"c_std":null,"link_flags":[],"compiler":null,"manifest_sha256":""}"#,
        )
        .unwrap();
        assert!(align_facts_defines(&d).is_empty());
        let _ = std::fs::remove_dir_all(&d);
    }

    /// db 在子目录一层（cmake-build/ 之类）也要找到。
    #[test]
    fn finds_db_one_level_down() {
        let d = tmp("sub");
        let sub = d.join("cmake-build");
        std::fs::create_dir_all(&sub).unwrap();
        std::fs::write(
            sub.join("compile_commands.json"),
            r#"[{"command":"clang -DSUBDEF=2 a.c"}]"#,
        )
        .unwrap();
        std::fs::write(
            d.join("facts.json"),
            r#"{"libs":["/x/liba.a"],"include_dirs":[],"defines":[],"c_std":null,"link_flags":[],"compiler":null,"manifest_sha256":""}"#,
        )
        .unwrap();
        let added = align_facts_defines(&d);
        assert_eq!(added, vec![("SUBDEF".to_string(), "2".to_string())]);
        let _ = std::fs::remove_dir_all(&d);
    }
}

/// 从 compile database 抽全部 `-I` 目录（并集，保持首次出现顺序）。
///
/// 为什么要它（2026-11-24 实测第二次翻车）：依赖前缀（`<prefix>/lib` 里有
/// `libssl.so` 的那个 prefix）经常**不在** `facts.include_dirs` 里——facts 只抄了
/// 项目自己的头目录；但目标 TU 的真实编译命令里有 `-I<prefix>/include`。
/// compile database 是构建自己记的账，从这里推前缀是通用的，不写任何库名。
fn compile_db_include_dirs(build_dir: &std::path::Path) -> Vec<String> {
    let Some(path) = find_compile_db(build_dir) else {
        return Vec::new();
    };
    let Ok(text) = std::fs::read_to_string(&path) else {
        return Vec::new();
    };
    let Ok(entries) = serde_json::from_str::<Vec<serde_json::Value>>(&text) else {
        return Vec::new();
    };
    let mut out: Vec<String> = Vec::new();
    let mut push = |tok: &str, next: Option<&str>, out: &mut Vec<String>| {
        // 顺序重要：裸 `-I`（分写形态）也会被 strip_prefix 命中（余串为空），
        // 必须先判等再看前缀，否则 `-I path` 永远走不到分写分支。
        if tok == "-I" {
            if let Some(d) = next {
                if !d.is_empty() && !out.contains(&d.to_string()) {
                    out.push(d.to_string());
                }
            }
        } else if let Some(d) = tok.strip_prefix("-I") {
            if !d.is_empty() && !out.contains(&d.to_string()) {
                out.push(d.to_string());
            }
        }
    };
    for e in &entries {
        if let Some(args) = e.get("arguments").and_then(|a| a.as_array()) {
            let strs: Vec<&str> = args.iter().filter_map(|a| a.as_str()).collect();
            for (i, s) in strs.iter().enumerate() {
                push(s, strs.get(i + 1).copied(), &mut out);
            }
        } else if let Some(cmd) = e.get("command").and_then(|c| c.as_str()) {
            let toks: Vec<&str> = cmd.split_whitespace().collect();
            for (i, s) in toks.iter().enumerate() {
                push(s, toks.get(i + 1).copied(), &mut out);
            }
        }
    }
    out
}

#[cfg(test)]
mod acceptance_fixes_db_include_dirs {
    use super::*;

    /// 2026-11-24 回归：依赖前缀只出现在 compile db 的 -I 里时，也要能推出 -L。
    #[test]
    fn derives_dash_l_from_compile_db_include_prefix() {
        let d = std::env::temp_dir().join(format!("ff-dbinc-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let inc = d.join("include");
        let lib = d.join("lib");
        std::fs::create_dir_all(&inc).unwrap();
        std::fs::create_dir_all(&lib).unwrap();
        std::fs::write(lib.join("libffssltest.so"), b"x").unwrap();
        let build = d.join("build");
        std::fs::create_dir_all(&build).unwrap();
        std::fs::write(
            build.join("compile_commands.json"),
            format!(
                r#"[{{"arguments":["clang","-I{}","-c","a.c"]}}]"#,
                inc.display()
            ),
        )
        .unwrap();
        let dirs = compile_db_include_dirs(&build);
        assert_eq!(dirs, vec![inc.display().to_string()]);
        // facts 里没有这个前缀，只靠 db 推出来
        let extra = crate::lang::c::link_resolve::missing_lib_dirs(&["-lffssltest".to_string()], &dirs);
        assert_eq!(extra, vec![format!("-L{}", lib.display())]);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// command 字符串形态与 `-I path` 分写形态也要认。
    #[test]
    fn parses_command_string_and_split_form() {
        let d = std::env::temp_dir().join(format!("ff-dbinc2-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(
            d.join("compile_commands.json"),
            r#"[{"command":"clang -I/a/inc -I /b/inc -c x.c"},{"arguments":["clang","-I","/c/inc","y.c"]}]"#,
        )
        .unwrap();
        let dirs = compile_db_include_dirs(&d);
        assert_eq!(dirs, vec!["/a/inc".to_string(), "/b/inc".to_string(), "/c/inc".to_string()]);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn no_db_no_dirs() {
        let d = std::env::temp_dir().join(format!("ff-dbinc3-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        assert!(compile_db_include_dirs(&d).is_empty());
        let _ = std::fs::remove_dir_all(&d);
    }
}
