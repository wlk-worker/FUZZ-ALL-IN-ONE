//! 构建脚本的**确定性自愈**：私有依赖前缀的头文件搜索路径 + 可选后端编译失败后的自动降级。
//!
//! 为什么需要（2026-11-21 某 C/C++ 媒体库 v14 实测）：
//!
//! Builder 用 `apt-get download` + `dpkg-deb -x` 把 15 个 `-dev` 包解到
//! `build/deps/deps_root/usr`，但 build.sh 只把 `usr/include` 塞进
//! `CMAKE_INCLUDE_PATH`。结果 3 个 TU 编不过：
//!
//! | TU | 报错 | 真实原因 |
//! |---|---|---|
//! | `decoder_y.cc` / `encoder_jpeg.cc` | `fatal error: 'jconfig.h' file not found` | 头在多架构子目录 `usr/include/x86_64-linux-gnu/` |
//! | `decoder_openjpeg.cc` / `encoder_openjpeg.cc` | `fatal error: 'openjpeg.h' file not found` | 头在版本化子目录 `usr/include/openjpeg-2.4/`（`.pc`/`Config.cmake` 里的 `prefix=/usr` 指向系统，系统没装） |
//! | `encoder_x.cc` | `use of undeclared identifier 'SvtAv1PredStructure'` | 系统 SVT-AV1 0.9 头里没有这个枚举，**版本太旧** |
//!
//! 两类问题都不该让整轮失败，更不该再花 60 万 token 让 Builder 重写一遍脚本：
//!
//! 1. **路径类**：`deps` 前缀的 include 子目录是**可枚举**的，用 `CPATH` 补上即可（通用，不认识 jpeg/openjpeg）。
//! 2. **版本类**：唯一正确做法是关掉这个可选后端。匹配规则基于**失败 TU 的文件名**与
//!    `-DWITH_*=ON` 的**词元**，不写任何目标专有的映射表。
//!
//! 历史教训（"散点接线"）：这套自愈必须被**所有**跑 build.sh 的调用点共用
//! （`ensure_library_build_inner` 的 4 条路径），不能只修其中一条。

use std::path::{Path, PathBuf};

/// 一次自愈重试最多关闭几个后端（防止把整个攻击面关光还不报警）。
pub const MAX_DISABLED_BACKENDS: usize = 4;

/// shell 单引号转义：`a'b` → `'a'\''b'`。
pub fn sh_quote(s: &str) -> String {
    if !s.contains('\'') {
        return format!("'{s}'");
    }
    format!("'{}'", s.replace('\'', r"'\''"))
}

/// 找到私有依赖前缀（`<build>/deps/**/usr`）里的所有可用 include 目录。
///
/// 只收三类：`usr/include` 本体、多架构目录（名字含 `linux-gnu` / `linux-musl`）、
/// 版本化目录（形如 `openjpeg-2.4`）。**不收其余普通子目录**：把它们塞进 `CPATH`
/// 会让 `#include <decode.h>` 之类的短名意外命中别的库，制造更难查的问题。
pub fn deps_include_dirs(build_dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for prefix in dep_prefix_roots(build_dir) {
        let inc = prefix.join("include");
        if inc.is_dir() {
            out.push(inc.clone());
            if let Ok(rd) = std::fs::read_dir(&inc) {
                let mut multiarch: Vec<PathBuf> = Vec::new();
                let mut versioned: Vec<(Vec<u64>, PathBuf)> = Vec::new();
                for p in rd.flatten().map(|e| e.path()).filter(|p| p.is_dir()) {
                    let n = p
                        .file_name()
                        .and_then(|s| s.to_str())
                        .unwrap_or_default()
                        .to_string();
                    if n.contains("linux-gnu") || n.contains("linux-musl") {
                        multiarch.push(p);
                    } else if is_versioned_dir(&n) {
                        versioned.push((version_key(&n), p));
                    }
                }
                multiarch.sort();
                out.extend(multiarch);
                // **版本高的排前面**（2026-11-21 评审 S1）：实测前缀里同时存在
                // `openjpeg-2.1/` 与 `openjpeg-2.4/`，按字典序 2.1 先命中 →
                // 头是 2.1、链接的 .so 是 2.4 → 头/库版本错配。
                versioned.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
                out.extend(versioned.into_iter().map(|(_, p)| p));
            }
        }
    }
    dedup_paths(out)
}

/// `openjpeg-2.4` / `foo-1.2.3` 这种“末段是版本号”的目录名。
pub fn is_versioned_dir(name: &str) -> bool {
    match name.rsplit_once('-') {
        Some((head, ver)) => {
            !head.is_empty()
                && !ver.is_empty()
                && ver.starts_with(|c: char| c.is_ascii_digit())
                && ver
                    .chars()
                    .all(|c| c.is_ascii_digit() || c == '.' || c == '+' || c == '-')
        }
        None => false,
    }
}

/// 私有依赖前缀里的 pkg-config 目录（`lib/pkgconfig`、`lib/<triplet>/pkgconfig`、`share/pkgconfig`）。
///
/// 注意：这只在系统装了 `pkg-config` 时才有意义；**没装时 CMake 会走 Find 模块，
/// 而 deb 里的 `.pc` / `Config.cmake` 常把 `prefix` 写死成 `/usr`** —— 那种情况靠
/// `CPATH` 兜底（见 `deps_include_dirs`）。
pub fn deps_pkgconfig_dirs(build_dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for prefix in dep_prefix_roots(build_dir) {
        for rel in ["lib/pkgconfig", "share/pkgconfig"] {
            let p = prefix.join(rel);
            if p.is_dir() {
                out.push(p);
            }
        }
        let multiarch = prefix.join("lib");
        if let Ok(rd) = std::fs::read_dir(&multiarch) {
            let mut subs: Vec<PathBuf> = rd
                .flatten()
                .map(|e| e.path().join("pkgconfig"))
                .filter(|p| p.is_dir())
                .collect();
            subs.sort();
            out.extend(subs);
        }
    }
    dedup_paths(out)
}

/// `openjpeg-2.4` → `[2, 4]`（按数值比较版本，不按字符串）。
fn version_key(name: &str) -> Vec<u64> {
    name.rsplit_once('-')
        .map(|(_, ver)| {
            ver.split(|c: char| !c.is_ascii_digit())
                .filter(|s| !s.is_empty())
                .filter_map(|s| s.parse::<u64>().ok())
                .collect()
        })
        .unwrap_or_default()
}

/// 找出 build 目录下所有"依赖前缀根"（判定只有一条：目录里**有 `include/`**）。
///
/// **不再假定 `deps/*/usr` 这一种布局**（2026-11-21 通用化）。Builder 装依赖的位置
/// 五花八门：`deps/usr`、`deps/deps_root/usr`、`vendor/prefix`、`_deps/<pkg>-install`、
/// 甚至 `staging/`。之前写死两层 `deps/*/usr`，换个布局自愈就静默失效 —— 失效比报错贵。
///
/// 跳过 `cmake-build` / `CMakeFiles` / `cov`：它们的 `include/` 是构建中间产物或测试
/// fixture，塞进 CPATH 会让 `#include <...>` 命中错误版本。
fn dep_prefix_roots(build_dir: &Path) -> Vec<PathBuf> {
    const SKIP: [&str; 5] = ["CMakeFiles", "cmake-build", "cov", ".git", "CMakeTmp"];
    fn walk(dir: &Path, depth: u8, out: &mut Vec<PathBuf>) {
        if depth == 0 {
            return;
        }
        let Ok(rd) = std::fs::read_dir(dir) else { return };
        for e in rd.flatten() {
            let p = e.path();
            if !p.is_dir() {
                continue;
            }
            let name = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
            if SKIP.contains(&name) {
                continue;
            }
            // `X/include/` 存在 → X 是前缀根
            if p.join("include").is_dir() {
                out.push(p.clone());
            }
            // `X/usr/include/` 存在 → X/usr 是前缀根（Debian deb 解包形态）
            if p.join("usr/include").is_dir() {
                out.push(p.join("usr"));
            }
            walk(&p, depth - 1, out);
        }
    }
    let mut out = Vec::new();
    walk(build_dir, 5, &mut out);
    // `<build>/include` 本身也要能命中（Builder 有时把公共头拷到这里）
    if build_dir.join("include").is_dir() {
        out.push(build_dir.to_path_buf());
    }
    dedup_paths(out)
}

/// 依赖树里的"数据目录前缀"（工具的数据文件，不是库的头/库）。
///
/// 判据只有一条：这个前缀里**有 `share/`**（或 Debian 解包形态的 `usr/share/`）。
/// 与 `dep_prefix_roots` 分开：库前缀要求 `include/`，而工具数据目录完全没有头文件，
/// 混在一起会让"解包了 bison 却没有 include/"的形状永远推导不出来。
fn dep_share_roots(build_dir: &Path) -> Vec<PathBuf> {
    const SKIP: [&str; 5] = ["CMakeFiles", "cmake-build", "cov", ".git", "CMakeTmp"];
    fn walk(dir: &Path, depth: u8, out: &mut Vec<PathBuf>) {
        if depth == 0 {
            return;
        }
        let Ok(rd) = std::fs::read_dir(dir) else { return };
        for e in rd.flatten() {
            let p = e.path();
            if !p.is_dir() {
                continue;
            }
            let name = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
            if SKIP.contains(&name) {
                continue;
            }
            if p.join("share").is_dir() {
                out.push(p.join("share"));
            }
            if p.join("usr/share").is_dir() {
                out.push(p.join("usr/share"));
            }
            walk(&p, depth - 1, out);
        }
    }
    let mut out = Vec::new();
    walk(build_dir, 5, &mut out);
    for cand in [build_dir.join("share"), build_dir.join("usr/share")] {
        if cand.is_dir() {
            out.push(cand);
        }
    }
    dedup_paths(out)
}

/// 工具链数据目录 → 环境变量。
///
/// 只按**目录存在性**推导，不出现任何目标库的名字：
/// - `share/bison/m4sugar` 存在 → `BISON_PKGDATADIR`：bison 的 datadir 是**编译期写死**
///   的（`/usr/share/bison`），从 PATH 推不出来。把 bison 解包到非系统前缀
///   （无 root 时唯一可行办法）后，不设它就会报
///   `cannot open …/m4sugar/m4sugar.m4` —— 2026-11-27 tcpreplay r1 就死在这一行。
/// - `share/aclocal` 存在 → `ACLOCAL_PATH`：环境清洗会剥掉宿主前缀变量，
///   而解包出来的 aclocal 宏目录属于"这个项目的依赖"，必须补回。
fn toolchain_env(share_roots: &[PathBuf]) -> Vec<String> {
    let mut env: Vec<String> = Vec::new();
    let mut seen: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    for share in share_roots {
        if share.join("bison/m4sugar").is_dir() {
            let dir = share.join("bison");
            let v = format!(
                "BISON_PKGDATADIR={}",
                sh_quote(&dir.display().to_string())
            );
            if seen.insert(v.clone()) {
                env.push(v);
            }
        }
        if share.join("aclocal").is_dir() {
            let v = format!(
                "ACLOCAL_PATH={}",
                sh_quote(&share.join("aclocal").display().to_string())
            );
            if seen.insert(v.clone()) {
                env.push(v);
            }
        }
    }
    env
}

fn dedup_paths(v: Vec<PathBuf>) -> Vec<PathBuf> {
    let mut seen = std::collections::BTreeSet::new();
    let mut out = Vec::new();
    for p in v {
        if seen.insert(p.clone()) {
            out.push(p);
        }
    }
    out
}

fn join_path_list(v: &[PathBuf]) -> String {
    v.iter()
        .filter_map(|p| p.to_str())
        .collect::<Vec<_>>()
        .join(":")
}

/// 跑 build.sh 的命令行：**先清掉宿主的前缀类环境变量**，再带上 `deps` 推导出的
/// `CPATH` / `PKG_CONFIG_PATH`。
///
/// 为什么清（2026-11-25 实测）：目标机的 `configure` 会"就近借用"环境里能找到的
/// 依赖 —— gpac 那次系统缺 openssl 开发包，configure 就用了 `/home/wlk/miniconda3`
/// 的头和库，写进 `config.mak`，最后 harness 的 RUNPATH 全指向 conda。
/// 这些变量（`CPATH`/`PKG_CONFIG_PATH`/`CONDA_PREFIX`/`VIRTUAL_ENV`…）不属于
/// **这个项目**，而是**这台机器上别的工具链**的痕迹；构建时不该继承。
///
/// 我们需要的路径由 `env_assignments` 从 `build/deps` 推导后显式给出，
/// 所以先 `-u` 清空、再赋值，语义上是"只认项目自己的依赖"。
/// 用 `env` 前缀而不是改 build.sh：脚本是 Builder 产出的、每轮会被改写，
/// 改脚本会顶高 mtime 触发"库必须新于脚本"的重建判定，而且会污染 LLM 的产物。
pub fn build_command(script: &Path, build_dir: &Path) -> String {
    let mut parts: Vec<String> = scrub_prefix_vars();
    parts.extend(env_assignments(build_dir));
    let base = format!("bash {}", sh_quote(&script.display().to_string()));
    if parts.is_empty() {
        base
    } else {
        format!("env {} {}", parts.join(" "), base)
    }
}

/// 构建时**必须不继承**的环境变量：宿主工具链/包管理器留下的前缀。
///
/// 只看"名字形态"（`*_PATH`/`*_PREFIX`/`*_ROOT` 里属于依赖探测的那几个），
/// 不含任何库名、包名、目标名。
pub fn scrub_prefix_vars() -> Vec<String> {
    const NAMES: &[&str] = &[
        "CPATH",
        "C_INCLUDE_PATH",
        "CPLUS_INCLUDE_PATH",
        "OBJC_INCLUDE_PATH",
        "LIBRARY_PATH",
        "LD_LIBRARY_PATH",
        "PKG_CONFIG_PATH",
        "PKG_CONFIG_LIBDIR",
        "CONDA_PREFIX",
        "CONDA_DEFAULT_ENV",
        "CONDA_SHLVL",
        "VIRTUAL_ENV",
        "CMAKE_PREFIX_PATH",
        "ACLOCAL_PATH",
        "PYTHONPATH",
    ];
    let mut v = Vec::new();
    for n in NAMES {
        v.push("-u".to_string());
        v.push((*n).to_string());
    }
    v
}

/// `KEY=VALUE` 形式的环境赋值（`build_command` 与 `env_export_lines` 共用一份推导）。
pub fn env_assignments(build_dir: &Path) -> Vec<String> {
    let inc = deps_include_dirs(build_dir);
    let pc = deps_pkgconfig_dirs(build_dir);
    let mut env = Vec::new();
    // **这里只赋值，不写 `${X:+:$X}` 追加**（2026-11-27 复核 blocker）：
    // `build_command` 用 `env -u X ... X=... bash script` 的形态，`-u` 只对
    // **exec 之后**的进程生效；而 `${X:+:$X}` 是**外层 shell 在 exec `env` 之前**
    // 展开的——那一刻 X 还是宿主值（conda/系统前缀），于是它被原样拼回赋值里，
    // `-u` 等于白做，函数文档承诺的"先清空再赋值 = 只认项目自己的依赖"不成立。
    // 既然 `-u` 已保证起点干净，追加就是多余的；若将来去掉 `-u`，必须改成
    // `env -u … sh -c 'X=…"${X:+:$X}" exec bash script'` 的形态（变量在子 shell 里才真为空）。
    if !inc.is_empty() {
        env.push(format!("CPATH={}", sh_quote(&join_path_list(&inc))));
    }
    if !pc.is_empty() {
        env.push(format!(
            "PKG_CONFIG_PATH={}",
            sh_quote(&join_path_list(&pc))
        ));
    }
    // **工具链数据目录**（bison datadir / aclocal 宏目录）：与"库前缀"是两回事，
    // 没有 include/ 也必须能推导（2026-11-27 现场：builder 把 bison 解包到 deps 里，
    // 只加了 PATH，于是 bison 找不到自己的 m4sugar）。
    let shares = dep_share_roots(build_dir);
    env.extend(toolchain_env(&shares));
    env
}

/// 脚本体内的 `export` 行（覆盖率脚本自己拼 clang 命令行，没有地方塞 `env` 前缀）。
///
/// 为什么必须（2026-11-21 v14 实测）：harness 链接成功、覆盖率也开始跑，
/// 但逐 TU 重建时 `jpeglib.h:29: fatal error: 'jconfig.h' file not found`
/// —— 因为 db 里的 argv 只带 `-I<prefix>/usr/include`，多架构子目录要靠 `CPATH`。
/// 覆盖率构建失败 → 覆盖率永远 null → guidance 无确定性分组 → 每轮 degraded。
pub fn env_export_lines(build_dir: &Path) -> Vec<String> {
    env_assignments(build_dir)
        .into_iter()
        .map(|a| format!("export {a}"))
        .collect()
}

/// 把 `-DWITH_Xxx=ON` 里的名字归一成一个"后端键"，用于跟失败 TU 的文件名对齐。
///
/// 归一 = 转小写 → 拆 camelCase/snake_case 词元 → 去掉角色词（with/plugin/decoder/encoder/enc/dec/lib）。
/// 例：`WITH_OpenJPEG_DECODER` → `openjpeg`；`WITH_SvtEnc` → `svt`；`WITH_JPEG_DECODER` → `jpeg`。
pub fn backend_key(name: &str) -> String {
    let mut toks = Vec::new();
    for seg in name.split(|c: char| !c.is_ascii_alphanumeric()) {
        if seg.is_empty() {
            continue;
        }
        let mut cur = String::new();
        let chars: Vec<char> = seg.chars().collect();
        for (i, &c) in chars.iter().enumerate() {
            if c.is_ascii_uppercase() && i > 0 {
                let prev = chars[i - 1];
                let next_lower = chars.get(i + 1).map(|n| n.is_ascii_lowercase()).unwrap_or(false);
                if prev.is_ascii_lowercase() || prev.is_ascii_digit() || (prev.is_ascii_uppercase() && next_lower) {
                    toks.push(std::mem::take(&mut cur));
                }
            }
            cur.push(c);
        }
        if !cur.is_empty() {
            toks.push(cur);
        }
    }
    let generic = ["with", "plugin", "decoder", "encoder", "enc", "dec", "lib"];
    toks.iter()
        .filter_map(|t| {
            let l = t.to_ascii_lowercase();
            if generic.contains(&l.as_str()) {
                None
            } else {
                Some(l)
            }
        })
        .collect::<Vec<_>>()
        .join("")
}

/// 从构建日志里找出"需要关掉的后端开关"，返回开关名（如 `WITH_SvtEnc`）。
///
/// 只看**编译失败的 TU 文件名**，不解析错误语义：
/// - 收集形如 `.../plugins/<stem>.<ext>:<line>:` 且所在行含 `error` 的行 → 取 stem；
/// - 用 `backend_key(stem)` 跟脚本里所有 `-DWITH_<name>=ON` 的 `backend_key(name)` 对齐；
/// - 精确相等优先，否则允许包含（长度 ≥ 3），且必须**唯一命中**才关。
pub fn failing_backends(log: &str, script_text: &str) -> Vec<String> {
    let tu_keys = failing_tu_keys(log);
    if tu_keys.is_empty() {
        return Vec::new();
    }
    let flags = backend_flags_on(script_text);
    let mut out: Vec<String> = Vec::new();
    for tu in &tu_keys {
        let mut best = 0usize;
        let mut best_keys: Vec<String> = Vec::new();
        let mut best_flags: Vec<String> = Vec::new();
        for (flag, key) in &flags {
            let score = match_score(tu, key);
            if score > best {
                best = score;
                best_keys.clear();
                best_flags.clear();
            }
            if score > 0 && score == best {
                if !best_keys.contains(key) {
                    best_keys.push(key.clone());
                }
                if !best_flags.contains(flag) {
                    best_flags.push(flag.clone());
                }
            }
        }
        // 同分的开关若归一到**同一个后端键**（JPEG_DECODER / JPEG_ENCODER），说明是
        // 同一后端的编解码两半，一起关是对的；键不同说明文件名没有区分度，这时猜
        // 会关掉错的解码器 —— 不猜，让上层按原样报错。
        if best > 0 && best_keys.len() == 1 {
            for f in best_flags {
                if !out.contains(&f) {
                    out.push(f);
                }
            }
        }
    }
    if out.len() > MAX_DISABLED_BACKENDS {
        // **不能静默截断**（2026-11-21 评审）：被丢掉的后端仍在失败，下一轮会
        // 再次命中同样的错误，但日志里看不出"我故意只关 N 个"。
        eprintln!(
            "[ff] 可关闭的后端有 {} 个，超过上限 {}，只关前 {} 个（其余仍会编译失败）",
            out.len(),
            MAX_DISABLED_BACKENDS,
            MAX_DISABLED_BACKENDS
        );
        out.truncate(MAX_DISABLED_BACKENDS);
    }
    out
}

/// 失败 TU 的键与该开关的键有多匹配：精确相等最高，其次互相包含（长度 >= 3）。
fn match_score(tu: &str, key: &str) -> usize {
    if tu == key {
        return 1000 + key.len();
    }
    if key.len() >= 3 && tu.contains(key) {
        return key.len();
    }
    if tu.len() >= 3 && key.contains(tu) {
        return tu.len();
    }
    0
}

fn failing_tu_keys(log: &str) -> Vec<String> {
    let mut keys: Vec<String> = Vec::new();
    for line in log.lines() {
        let lower = line.to_ascii_lowercase();
        if !(lower.contains("error") || lower.contains("fatal")) {
            continue;
        }
        // **路径类错误不能算到后端头上**（2026-11-21 评审 B2）：
        // `fatal error: 'jconfig.h' file not found` 是 include 路径问题，
        // 正确解法是把 deps 的头文件目录注进 CPATH。若把它归类成"后端版本不兼容"，
        // 就会把 jpeg/openjpeg/aom 的**解码器**（这个项目最值钱的那一半）
        // 静默关掉 —— 那正是 v11 花了 760 万 exec 才发现的失效模式。
        if lower.contains("file not found")
            || lower.contains("no such file or directory")
            || lower.contains("cannot find -l")
        {
            continue;
        }
        // 取行首出现的第一个带源码扩展名的路径
        let bytes = line.as_bytes();
        let mut start = 0usize;
        let mut found: Option<&str> = None;
        for (i, b) in bytes.iter().enumerate() {
            let is_sep = matches!(*b, b' ' | b'\t' | b'~' | b'`' | b'(' | b')' | b'"' | b'\'');
            if is_sep || i == bytes.len() - 1 {
                let end = if is_sep { i } else { i + 1 };
                if end > start {
                    let tok = &line[start..end];
                    if let Some(stem) = source_stem(tok) {
                        found = Some(stem);
                        break;
                    }
                }
                start = i + 1;
            }
        }
        if let Some(stem) = found {
            let key = backend_key(stem);
            if key.len() >= 3 && !keys.contains(&key) {
                keys.push(key);
            }
        }
    }
    keys
}

/// `某 C/C++ 媒体库/plugins/decoder_x.cc` → `decoder_svt`；不是源码文件名就返回 None。
fn source_stem(tok: &str) -> Option<&str> {
    let base = tok.rsplit('/').next().unwrap_or(tok);
    // 行号列号粘在文件名后面：`decoder_y.cc:33:10:` -> `decoder_y.cc`
    let base = base.split(':').next().unwrap_or(base);
    let (stem, ext) = base.rsplit_once('.')?;
    if matches!(ext, "c" | "cc" | "cpp" | "cxx" | "h" | "hpp") && !stem.is_empty() {
        Some(stem)
    } else {
        None
    }
}

/// 扫出脚本里**处于开启状态**的可选后端开关，返回 `(canonical, backend_key)`。
///
/// `canonical` 形如 `cmake:WITH_SvtEnc` / `enable:svt` / `with:jpeg` / `meson:use_svt`，
/// 三种构建系统的语法全都认（2026-11-21 通用化）：
///
/// | 构建系统 | 开启形式 | 关闭形式 |
/// |---|---|---|
/// | CMake | `-DWITH_Foo=ON` / `=1` / `=TRUE` | `=OFF` |
/// | autotools | `--enable-foo[=yes]` | `--disable-foo` |
/// | autotools | `--with-bar[=path]` | `--without-bar` |
/// | meson | `-Dfoo=enabled` | `-Dfoo=disabled` |
///
/// 之前只认 CMake 的 `-DWITH_*`：换成 autotools/meson 目标时自愈**静默失效**
/// （返回空 → "没有可关闭的后端" → 和没做自愈一样）。
fn backend_flags_on(script_text: &str) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = Vec::new();
    let mut push = |canonical: String, key: String| {
        if !key.is_empty() && !out.iter().any(|(c, _)| c == &canonical) {
            out.push((canonical, key));
        }
    };

    // ① CMake：`-DWITH_Foo=ON|1|TRUE`（大小写/引号不敏感，`=on` 也认）
    let bytes = script_text.as_bytes();
    let needle = b"-DWITH_";
    let mut i = 0usize;
    while i + needle.len() <= bytes.len() {
        if &bytes[i..i + needle.len()] == needle {
            let name_start = i + needle.len();
            let mut j = name_start;
            while j < bytes.len() && (bytes[j].is_ascii_alphanumeric() || bytes[j] == b'_') {
                j += 1;
            }
            let name = script_text.get(name_start..j).unwrap_or("");
            let value = script_text.get(j..).unwrap_or("");
            let v = value.trim_start_matches('=');
            let v_head: String = v
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '"')
                .collect();
            let v_up = v_head.trim_matches('"').to_ascii_uppercase();
            if v_up == "ON" || v_up == "1" || v_up == "TRUE" {
                push(format!("cmake:WITH_{name}"), backend_key(name));
            }
            i = j.max(i + 1);
        } else {
            i += 1;
        }
    }

    // ② autotools：`--enable-foo` / `--enable-foo=yes`
    for (pat, kind) in [("--enable-", "enable"), ("--with-", "with")] {
        let mut from = 0usize;
        while let Some(pos) = script_text[from..].find(pat) {
            let at = from + pos + pat.len();
            let name: String = script_text
                .get(at..)
                .unwrap_or("")
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
                .collect();
            let after = script_text.get(at + name.len()..).unwrap_or("");
            let on = after.starts_with(' ') || after.starts_with('\n') || after.starts_with('\\')
                || after.starts_with('\t') || after.starts_with('=')
                || after.starts_with('"') || after.starts_with('\'');
            let off_value = after.starts_with("=no") || after.starts_with("=false");
            if !name.is_empty() && on && !off_value && !name.starts_with("disable") {
                push(format!("{kind}:{name}"), backend_key(&name));
            }
            from = at.max(from + 1);
        }
    }

    // ③ meson：`-Dfoo=enabled` / `-Dfoo=true`
    let mut from = 0usize;
    while let Some(pos) = script_text[from..].find("-D") {
        let at = from + pos + 2;
        let name: String = script_text
            .get(at..)
            .unwrap_or("")
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
            .collect();
        let after = script_text.get(at + name.len()..).unwrap_or("");
        let low = after.to_ascii_lowercase();
        if !name.is_empty() && (low.starts_with("=enabled") || low.starts_with("=true")) {
            push(format!("meson:{name}"), backend_key(&name));
        }
        from = at.max(from + 1);
    }

    out
}

/// 按 canonical 开关名把脚本里的"开启"改成"关闭"，返回**真正被改**的开关名。
///
/// 支持四种 canonical（见 `backend_flags_on`）：
/// `cmake:WITH_x` → `-DWITH_x=OFF`；`enable:x` → `--disable-x`；
/// `with:x` → `--without-x`；`meson:x` → `-Dx=disabled`。
/// 编译失败是不是**FORTIFY 宏撞名**导致的（通用类，2026-11-23 实测）。
///
/// 现象：目标代码里某个结构体成员/变量名与 glibc 加固函数同名（`printf`、
/// `sprintf`、`snprintf`、`memcpy`…），我们注入的 `-D_FORTIFY_SOURCE=3` 把它
/// 宏展开成 `__printf_chk`，于是编译报：
///   `error: no member named '__printf_chk' in 'struct __gf_file_io'`
/// 这不是目标的问题，而是"加固宏 + 同名成员"的固有冲突。
///
/// 处理：**去掉 FORTIFY 重试一次**（其余 sanitizer 全部保留），不是永久关掉。
pub fn fortify_macro_collision(log: &str) -> bool {
    for line in log.lines() {
        if !line.contains("error:") {
            continue;
        }
        if line.contains("__") && line.contains("_chk") {
            return true;
        }
    }
    false
}

/// 从 build.sh 里删掉 `-D_FORTIFY_SOURCE=<n>`（返回是否真的改了）。
pub fn strip_fortify(build_sh: &Path) -> std::io::Result<bool> {
    let text = std::fs::read_to_string(build_sh)?;
    let mut out = String::with_capacity(text.len());
    let mut changed = false;
    for line in text.lines() {
        let mut l = line.to_string();
        while let Some(i) = l.find("-D_FORTIFY_SOURCE") {
            let rest = &l[i..];
            let end = rest
                .find(|c: char| c == ' ' || c == '"' || c == '\\' || c == '\n')
                .unwrap_or(rest.len());
            l.replace_range(i..i + end, "");
            changed = true;
        }
        out.push_str(&l);
        out.push('\n');
    }
    if changed {
        std::fs::write(build_sh, out)?;
    }
    Ok(changed)
}

/// 构建失败是不是**脚本自带的 verify 段**造成的（通用类，2026-11-23 某 C 多媒体库实测）。
///
/// 两种表现：
/// 1. `nm "$BUILD_DIR/libxxx.a"` —— 静态库其实在 `bin/gcc/` 之类的别处，
///    路径猜错 → nm 报错 → 计数为 0 → 脚本自判"没插桩"；
/// 2. 于是它写 `continue`，但**不在循环里** → bash 报
///    `continue: only meaningful in a loop` → 整个脚本 exit 1，
///    尽管库已经编好（实测 322 MB，`__sanitizer_cov` 11 / `__asan_` 53）。
///
/// 管线自己有能力检查插桩（capability report / `uninstrumented_libs`），
/// 不该被脚本里这段自检判死。
pub fn self_verify_failure(log: &str) -> bool {
    for line in log.lines() {
        if line.contains("only meaningful in a loop")
            || line.contains("no coverage instrumentation symbols")
        {
            return true;
        }
    }
    false
}

/// 脚本里有没有**顶层** `continue` / `break`（do/done 深度为 0）。
///
/// 这是纯机制判定，不依赖任何文案：bash 对循环外的 `continue` 直接报
/// `only meaningful in a loop` 并以 exit 1 结束 —— 而作者本意通常只是
/// "跳过后面那段自检"。
pub fn top_level_loop_control(text: &str) -> Option<(usize, String)> {
    let mut depth: i32 = 0;
    for (i, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.starts_with('#') || line.is_empty() {
            continue;
        }
        // `do` 单独一行或以 ; do 结尾；`done` 同理
        if line.ends_with(" do") || line == "do" || line.ends_with("; do") {
            depth += 1;
            continue;
        }
        if line == "done" || line.ends_with("; done") || line.ends_with(" done") {
            depth -= 1;
            if depth < 0 {
                depth = 0;
            }
            continue;
        }
        if depth == 0 {
            if line == "continue" || line.starts_with("continue ") {
                return Some((i + 1, "continue".to_string()));
            }
            if line == "break" || line.starts_with("break ") {
                return Some((i + 1, "break".to_string()));
            }
        }
    }
    None
}

/// 产物层判定：脚本 exit≠0，但库其实已经建好且带插桩。
///
/// 用于识别"脚本自检段误判"——2026-11-23 某 C 多媒体库实测：322 MB 的
/// 目标静态库 已生成、首成员有 11 个 `__sanitizer_cov`、53 个 `__asan_`，
/// 而脚本因为自己 `nm` 路径猜错把它判成"没插桩"。
pub fn library_artifact_ok(src: &Path) -> bool {
    // 找 `<src>/bin/*/lib*.a` 里最新最大的那个
    let mut best: Option<(u64, std::path::PathBuf)> = None;
    let bin = src.join("bin");
    if let Ok(rd) = std::fs::read_dir(&bin) {
        for e in rd.flatten() {
            let d = e.path();
            if !d.is_dir() {
                continue;
            }
            if let Ok(rd2) = std::fs::read_dir(&d) {
                for f in rd2.flatten() {
                    let p = f.path();
                    let name = p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
                    if !name.starts_with("lib") || !name.ends_with(".a") {
                        continue;
                    }
                    let len = std::fs::metadata(&p).map(|m| m.len()).unwrap_or(0);
                    if len < 1024 * 1024 {
                        continue;
                    }
                    if best.as_ref().map(|(l, _)| len > *l).unwrap_or(true) {
                        best = Some((len, p));
                    }
                }
            }
        }
    }
    let Some((_, archive)) = best else { return false };
    // 必须是**本次构建**产出的（比脚本新）；否则可能是上一次的残留
    let script = src.join("build").join("build.sh");
    let newer = match (std::fs::metadata(&archive), std::fs::metadata(&script)) {
        (Ok(a), Ok(s)) => match (a.modified(), s.modified()) {
            (Ok(am), Ok(sm)) => am >= sm,
            _ => true,
        },
        (Ok(_), Err(_)) => true,
        _ => false,
    };
    if !newer {
        return false;
    }
    // 抽首个成员检查插桩符号（ar 解一个成员 ~ 1s，可接受）。
    // **不能 `| nm -`**：`nm` 把 "-" 当文件名而不是 stdin（2026-11-23 实测，
    // 这会让检查恒为 0 → 明明插桩齐全也判失败）。必须落成临时文件再 nm。
    let tmp = std::env::temp_dir().join(format!("ff_art_{}.o", std::process::id()));
    let script_cmd = format!(
        "m=$(ar t {a} 2>/dev/null | head -1); [ -z \"$m\" ] && exit 3; ar p {a} \"$m\" > {t} 2>/dev/null || exit 4; nm {t} 2>/dev/null | grep -cE '__sanitizer_cov|__asan_' || true",
        a = sh_quote(&archive.to_string_lossy()),
        t = sh_quote(&tmp.to_string_lossy())
    );
    let out = std::process::Command::new("sh").arg("-c").arg(script_cmd).output();
    let ok = match out {
        Ok(o) => String::from_utf8_lossy(&o.stdout)
            .trim()
            .parse::<u64>()
            .map(|n| n > 0)
            .unwrap_or(false),
        Err(_) => false,
    };
    let _ = std::fs::remove_file(&tmp);
    ok
}

/// 摘掉 build.sh 尾部的自检段（从 verify 标记到文件末）。
///
/// 只删"自检/打印统计"这类**不影响产物**的尾部；找不到标记就不动（返回 false）。
pub fn strip_self_verify(build_sh: &Path) -> std::io::Result<bool> {
    let text = std::fs::read_to_string(build_sh)?;
    let markers = [
        "=== verify instrumentation ===",
        "no coverage instrumentation symbols",
        "sanitizer_cov refs:",
    ];
    let mut cut: Option<usize> = None;
    let mut offset = 0usize;
    for line in text.lines() {
        if markers.iter().any(|m| line.contains(m)) {
            // 往前退到所在的 `if`（如果有），尽量从块头开始切
            cut = Some(offset);
            break;
        }
        offset += line.len() + 1;
    }
    let Some(mut c) = cut else { return Ok(false) };
    // 如果这一行前面紧邻 `if [`/`if test`，把 if 也摘掉
    let head = &text[..c];
    if let Some(prev_start) = head.rfind("if [") {
        let tail_since = &head[prev_start..];
        if tail_since.lines().count() <= 3 {
            c = prev_start;
        }
    }
    let mut out = text[..c].to_string();
    if !out.ends_with('\n') {
        out.push('\n');
    }
    out.push_str("echo \"ff: self-verify section removed by build_heal\"\n");
    std::fs::write(build_sh, out)?;
    Ok(true)
}

pub fn disable_backends(build_sh: &Path, flags: &[String]) -> std::io::Result<Vec<String>> {
    let text = std::fs::read_to_string(build_sh)?;
    let mut out_text = text.clone();
    let mut changed = Vec::new();
    for flag in flags {
        let (kind, name) = flag.split_once(':').unwrap_or(("cmake", flag.as_str()));
        let mut hit = false;
        match kind {
            "enable" => {
                // `--enable-x` / `--enable-x=yes|true|1` → `--disable-x`
                let from = format!("--enable-{name}");
                for val in ["", "=yes", "=true", "=1"] {
                    let pat = format!("{from}{val}");
                    if out_text.contains(&pat) {
                        out_text = out_text.replace(&pat, &format!("--disable-{name}"));
                        hit = true;
                    }
                }
            }
            "with" => {
                let from = format!("--with-{name}");
                // `--with-x=path` 也整体改成 `--without-x`
                let re = regex_lite_replace(&out_text, &from, &format!("--without-{name}"));
                if re.0 {
                    out_text = re.1;
                    hit = true;
                }
            }
            "meson" => {
                let from = format!("-D{name}=");
                for val in ["enabled", "true"] {
                    let pat = format!("{from}{val}");
                    if out_text.contains(&pat) {
                        out_text = out_text.replace(&pat, &format!("-D{name}=disabled"));
                        hit = true;
                    }
                }
            }
            _ => {
                // CMake：`-DWITH_x=ON|1|TRUE|on|"ON"` → `-DWITH_x=OFF`
                let bare = name.trim_start_matches("WITH_");
                for value in ["ON", "on", "On", "1", "TRUE", "True", "true"] {
                    for pat in [
                        format!("-DWITH_{bare}={value}"),
                        format!("-DWITH_{bare}=\"{value}\""),
                        format!("-D{name}={value}"),
                    ] {
                        if out_text.contains(&pat) {
                            out_text = out_text.replace(&pat, &format!("-DWITH_{bare}=OFF"));
                            hit = true;
                        }
                    }
                }
            }
        }
        if hit && !changed.contains(flag) {
            changed.push(flag.clone());
        }
    }
    if !changed.is_empty() && out_text != text {
        // **写失败必须上报**：吞掉 IO 错误会让上层以为"已关闭后端"，实际脚本没变。
        std::fs::write(build_sh, out_text)?;
    }
    Ok(changed)
}

/// `--with-x` 可能带 `=path`，需要按"到空白为止"整体替换（一个极简的扫描器，
/// 不引入正则依赖）。
fn regex_lite_replace(text: &str, from: &str, to: &str) -> (bool, String) {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    let mut hit = false;
    while let Some(pos) = rest.find(from) {
        out.push_str(&rest[..pos]);
        let tail = &rest[pos..];
        let end = tail
            .char_indices()
            .find(|(i, c)| *i > 0 && (*c == ' ' || *c == '\n' || *c == '\t' || *c == '\\'))
            .map(|(i, _)| i)
            .unwrap_or(tail.len());
        // 只吃形如 `--with-x` 或 `--with-x=...` 的前缀
        let tok = &tail[..end];
        if tok.starts_with(from) {
            out.push_str(to);
            hit = true;
        } else {
            out.push_str(tok);
        }
        rest = &tail[end..];
    }
    out.push_str(rest);
    (hit, out)
}

/// "这轮到底编了哪些 TU"的唯一口径。**所有消费方必须用它**（2026-11-21 v14 教训：
/// 覆盖率用了 `build/*.o`、能力报告又自己写了一遍同样的扫描 —— 散点接线）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StemSource {
    /// 来自 build.sh 导出的 `build/<stem>.o`
    Objects,
    /// 来自静态库成员名（`ar t`）—— build.sh 没导出 .o 时的回退
    Archive,
    None,
}

/// `box.cc` → `box`。CMake 产出 `box.cc.o`，只剥 `.o` 会得到 `box.cc`。
pub fn normalize_obj_stem(stem: &str) -> &str {
    for ext in [".cc", ".cpp", ".cxx", ".c"] {
        if let Some(s) = stem.strip_suffix(ext) {
            return s;
        }
    }
    stem
}

/// `build/*.o` → TU stem 集合（排序去重）。
pub fn object_stems(build_dir: &Path) -> Vec<String> {
    let mut out = Vec::new();
    let Ok(rd) = std::fs::read_dir(build_dir) else {
        return out;
    };
    for e in rd.flatten() {
        let p = e.path();
        if p.extension().and_then(|s| s.to_str()) == Some("o") {
            if let Some(stem) = p.file_stem().and_then(|s| s.to_str()) {
                out.push(normalize_obj_stem(stem).to_string());
            }
        }
    }
    out.sort();
    out.dedup();
    out
}

/// 从 `build/*.a` 的归档成员名反推 TU 清单。
///
/// 为什么必须：`build/<stem>.o` 是 build.sh 自己从 CMake 对象目录拷出来的，
/// 而那个目录布局是**目标专有的**（harfbuzz/jq 是 `<build>/CMakeFiles/<t>.dir/`，
/// 某 C/C++ 媒体库 是 `<build>/某 C/C++ 媒体库/CMakeFiles/<t>.dir/`）。Builder 写死第一种时，
/// 第二种会 `exported 0 object files` → 覆盖率整槽跳过、能力报告报"158 个源
/// 文件全部没编进去"（两个假信号）。归档成员名是**链接进静态库的那批对象**，
/// 与"真实构建产出"等价，且与目录布局无关。
pub fn archive_source_stems(build_dir: &Path) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let Ok(rd) = std::fs::read_dir(build_dir) else {
        return out;
    };
    let mut archives: Vec<PathBuf> = rd
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("a"))
        .collect();
    archives.sort();
    for a in archives {
        let Ok(o) = std::process::Command::new("ar").arg("t").arg(&a).output() else {
            continue;
        };
        if o.status.success() && !o.stdout.is_empty() {
            eprintln!("[ff] TU 清单来源：{}", a.display());
        }
        if !o.status.success() {
            continue;
        }
        for line in String::from_utf8_lossy(&o.stdout).lines() {
            let line = line.trim();
            let Some(stem) = line.strip_suffix(".o") else {
                continue;
            };
            let base = stem.rsplit('/').next().unwrap_or(stem);
            if !base.is_empty() {
                out.push(normalize_obj_stem(base).to_string());
            }
        }
    }
    out.sort();
    out.dedup();
    out
}

/// `.o` 优先，空则回退到静态库成员名。能力报告和覆盖率**都**必须走这里。
pub fn built_object_stems(build_dir: &Path) -> (Vec<String>, StemSource) {
    let stems = object_stems(build_dir);
    if !stems.is_empty() {
        return (stems, StemSource::Objects);
    }
    let alt = archive_source_stems(build_dir);
    if !alt.is_empty() {
        return (alt, StemSource::Archive);
    }
    (Vec::new(), StemSource::None)
}

/// 找出**没有被插桩**的外部依赖库（2026-11-22 架构审计的第一性问题）。
///
/// 为什么必须查：`facts.json` 里的 `libs` 只有自己编的静态库带 ASan；
/// 通过 `-lfoo` 链进来的 `.so`（libde265 / libaom / libdav1d …）是**闭包**：
/// 它们内部的越界、UAF、栈破坏，ASan 完全看不到，只能靠段错误碰运气。
/// 某 C/C++ 媒体库 五轮零内存安全缺陷就是这个原因 —— 45.8% 分支覆盖度量的是
/// "最不容易出漏洞的那一半代码"。
///
/// 判据（机械、无需源码）：库文件里有没有 `__asan_*` / `__ubsan_*` 符号引用。
/// 有 = 该库被插桩（无论静态还是动态）；没有 = 黑盒。
///
/// 返回人可读的库名列表；只做**报告**，不硬失败（硬失败会让所有依赖 .so 的目标直接跑不起来，
/// 但让缺口可见是必须的）。
pub fn uninstrumented_libs(
    libs: &[std::path::PathBuf],
    link_flags: &[String],
) -> Vec<String> {
    fn has_sanitizer_symbols(path: &std::path::Path) -> bool {
        // **静态库必须用不带 -D 的 nm**（2026-11-22 实测）：
        // `nm -D` 只列动态符号表，对 `.a` 会"成功但没符号" →
        // 于是自己编的 某 C/C++ 媒体库.a 被误报成"未插桩"，整条信号被噪声淹没。
        let is_archive = path.extension().map(|e| e == "a").unwrap_or(false);
        let mut cmd = std::process::Command::new("nm");
        if !is_archive {
            cmd.arg("-D");
        }
        let Ok(out) = cmd.arg("--undefined-only").arg(path).output() else {
            return true; // 判断不了就不误报
        };
        if !out.status.success() {
            return true; // nm 不认识的格式：不在报告里制造噪声
        }
        let t = String::from_utf8_lossy(&out.stdout);
        t.contains("__asan_") || t.contains("__ubsan_")
    }

    fn resolve_so(name: &str) -> Option<std::path::PathBuf> {
        // 1) 交给编译器解析（最准：它知道 sysroot / -L）
        if let Ok(out) = std::process::Command::new("cc")
            .arg(format!("-print-file-name=lib{name}.so"))
            .output()
        {
            let t = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if !t.is_empty() && std::path::Path::new(&t).is_file() {
                return Some(std::path::PathBuf::from(t));
            }
        }
        // 2) ldconfig -p
        if let Ok(out) = std::process::Command::new("ldconfig").arg("-p").output() {
            for line in String::from_utf8_lossy(&out.stdout).lines() {
                if line.contains(&format!("lib{name}.so")) {
                    if let Some((_, path)) = line.split_once("=> ") {
                        let p = std::path::PathBuf::from(path.trim());
                        if p.is_file() {
                            return Some(p);
                        }
                    }
                }
            }
        }
        None
    }

    let mut out: Vec<String> = Vec::new();
    for lib in libs {
        if lib.extension().map(|e| e == "a").unwrap_or(false) {
            if !has_sanitizer_symbols(lib) {
                out.push(lib.display().to_string());
            }
        }
    }
    for f in link_flags {
        if let Some(name) = f.strip_prefix("-l") {
            if matches!(name, "z" | "dl" | "pthread" | "m" | "stdc++" | "c" | "gcc") {
                continue; // 系统必备库，没有插桩意义
            }
            let Some(path) = resolve_so(name) else {
                continue; // 解析不到就先不报（路径问题由链接自愈负责）
            };
            if !has_sanitizer_symbols(&path) {
                out.push(format!("{}（{}）", name, path.display()));
            }
        }
    }
    out.sort();
    out.dedup();
    out
}

/// 系统运行库目录（**动态发现**，不写死某一种发行版/架构）。
///
/// 2026-11-21 通用化：原来硬编码 4 条 Debian x86_64 路径，换到 aarch64 / Fedora
/// （`/usr/lib64`）就**静默失效** —— 软链修不了，`cannot find -lXXX` 原样出现，
/// 而日志里只看到"找不到目标"。来源按优先级：
///
/// 1. `ldconfig -p` 里出现的库**父目录**（最权威：动态链接器真实的搜索路径）
/// 2. `/usr/lib`、`/lib` 下形如 `*-linux-gnu*` / `*-linux-musl*` 的多架构子目录
/// 3. `/usr/lib64`、`/lib64`（RHEL/Fedora 系）
/// 4. `/usr/lib`、`/lib` 兜底
fn system_lib_dirs() -> &'static [PathBuf] {
    use std::sync::OnceLock;
    static DIRS: OnceLock<Vec<PathBuf>> = OnceLock::new();
    DIRS.get_or_init(|| {
        let mut out: Vec<PathBuf> = Vec::new();
        let mut push = |p: PathBuf| {
            if p.is_dir() && !out.contains(&p) {
                out.push(p);
            }
        };
        // ① ldconfig -p：`libfoo.so.5 (libc6,x86-64) => /usr/lib/x86_64-linux-gnu/libfoo.so.5`
        if let Ok(o) = std::process::Command::new("ldconfig").arg("-p").output() {
            if o.status.success() {
                for line in String::from_utf8_lossy(&o.stdout).lines() {
                    if let Some((_, path)) = line.split_once("=> ") {
                        if let Some(parent) = std::path::Path::new(path.trim()).parent() {
                            push(parent.to_path_buf());
                        }
                    }
                }
            }
        }
        // ② 多架构子目录
        for base in ["/usr/lib", "/lib"] {
            if let Ok(rd) = std::fs::read_dir(base) {
                for e in rd.flatten() {
                    let p = e.path();
                    let n = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
                    if p.is_dir() && (n.contains("linux-gnu") || n.contains("linux-musl")) {
                        push(p);
                    }
                }
            }
        }
        // ③ /usr/lib64 系 + ④ 兜底
        for base in ["/usr/lib64", "/lib64", "/usr/lib", "/lib"] {
            push(PathBuf::from(base));
        }
        out
    })
}

/// 修 `-L` 目录里**悬空的 `-dev` 软链**，返回做过的事（供调用方告警）。
///
/// 为什么必须（2026-11-21 某 C/C++ 媒体库 v14 实测）：Builder 用
/// `apt-get download <x>-dev` + `dpkg-deb -x` 解到私有前缀，但**运行时包**
/// （`libdav1d5` / `libx265-199` 之类）没有一起解 —— 于是 `-dev` 包里那条
/// `libdav1d.so -> libdav1d.so.5` 是悬空软链：
///
/// ```text
/// /usr/bin/ld: cannot find -ldav1d
/// ```
///
/// 而 `build/某 C/C++ 媒体库.a` **已经成功编出来了**（静态库不链接），所以整条链路
/// 看起来"构建成功"，直到每条 harness 都链不上才发现。系统里其实装着
/// 同名运行库（`/lib/x86_64-linux-gnu/libdav1d.so.5`），把软链指过去即可。
///
/// 只动**悬空的 `lib*.so` 软链**，不碰普通文件、不碰能解析的软链。
pub fn repair_link_dirs(link_flags: &[String]) -> Vec<String> {
    repair_link_dirs_in(link_flags, system_lib_dirs())
}

/// `repair_link_dirs` 的可注入版本（测试用：不能依赖系统里恰好有某个库）。
pub fn repair_link_dirs_in(
    link_flags: &[String],
    system_dirs: &[PathBuf],
) -> Vec<String> {
    let mut out = Vec::new();
    for f in link_flags {
        let Some(dir) = f.strip_prefix("-L") else {
            continue;
        };
        if dir.is_empty() || !dir.starts_with('/') {
            continue;
        }
        out.extend(repair_dangling_dev_symlinks(std::path::Path::new(dir), system_dirs));
    }
    out
}

fn repair_dangling_dev_symlinks(
    dir: &std::path::Path,
    system_dirs: &[PathBuf],
) -> Vec<String> {
    let mut out = Vec::new();
    let Ok(rd) = std::fs::read_dir(dir) else {
        return out;
    };
    for e in rd.flatten() {
        let p = e.path();
        let Ok(md) = std::fs::symlink_metadata(&p) else {
            continue;
        };
        if !md.file_type().is_symlink() || p.exists() {
            continue;
        }
        let Some(name) = p.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        if !name.ends_with(".so") {
            continue;
        }
        let target = std::fs::read_link(&p)
            .ok()
            .and_then(|t| t.file_name().map(|s| s.to_string_lossy().into_owned()))
            .unwrap_or_default();
        let mut found: Option<PathBuf> = None;
        if !target.is_empty() {
            for d in system_dirs {
                let c = d.join(&target);
                if c.exists() {
                    found = Some(c);
                    break;
                }
            }
        }
        if found.is_none() {
            // 软链指向的版本名系统里没有（例如 `libwebpdemux.so -> libwebpdemux.so.2.0.9`
            // 而系统只有 `.so.2`）→ 按 `libX.so*` 前缀再找一次。
            let stem = name.trim_end_matches(".so");
            // **必须匹配 `<stem>.so.` 而不仅是 `<stem>`**（2026-11-21 评审 S6）：
            // `libfoo.so` 悬空时，`libfoobar.so.1` 以前也满足 `starts_with("libfoo")`，
            // 于是把 `-lfoo` 指到了 `libfoobar` —— 链接能过、运行期符号错位，
            // 比 `cannot find -lfoo` 难查一百倍。
            let want = format!("{stem}.so.");
            let mut best: Option<(Vec<u64>, PathBuf)> = None;
            for d in system_dirs {
                let Ok(rd2) = std::fs::read_dir(d) else {
                    continue;
                };
                for x in rd2.flatten().map(|e| e.path()) {
                    // 候选自身必须**能解析**：否则会把软链指向另一个悬空目标，
                    // 日志却报"已修复"（假成功），且每次调用都重写一遍（不幂等）。
                    if !x.exists() {
                        continue;
                    }
                    let Some(n) = x.file_name().and_then(|s| s.to_str()) else {
                        continue;
                    };
                    let Some(rest) = n.strip_prefix(&want) else {
                        continue;
                    };
                    // 版本按**数值**比较：`.so.10` 必须大于 `.so.2`（字符串序会反过来）。
                    let ver: Vec<u64> = rest
                        .split('.')
                        .filter_map(|p| p.parse::<u64>().ok())
                        .collect();
                    if ver.is_empty() {
                        continue;
                    }
                    match &best {
                        Some((bv, _)) if bv >= &ver => {}
                        _ => best = Some((ver, x)),
                    }
                }
            }
            if let Some((_, c)) = best {
                found = Some(c);
            }
        }
        match found {
            Some(t) => {
                #[cfg(unix)]
                {
                    let _ = std::fs::remove_file(&p);
                    if std::os::unix::fs::symlink(&t, &p).is_ok() {
                        out.push(format!("{name} → {}（原本悬空）", t.display()));
                    } else {
                        out.push(format!("{name} 悬空且重建软链失败（目标 {}）", t.display()));
                    }
                }
                #[cfg(not(unix))]
                {
                    out.push(format!("{name} 悬空（非 unix 平台不修复）"));
                }
            }
            None => out.push(format!(
                "{name} 悬空且系统里找不到 {}：链接会用不了这个依赖",
                if target.is_empty() { name } else { &target }
            )),
        }
    }
    out
}

/// 把本轮自愈动作落到 `<build>/build_heals.json`：能力报告和人工排查都要看得见。
pub fn record_heals(build_dir: &Path, disabled: &[String]) -> std::io::Result<()> {
    let path = build_dir.join("build_heals.json");
    if disabled.is_empty() {
        // **必须清掉旧记录**（2026-11-21 评审 P2）：上一轮关过后端、这一轮 Builder
        // 重写脚本把后端打开并构建成功，旧的 build_heals.json 会让能力报告继续
        // 报 `backends_disabled`，能力门每轮误告警。
        let _ = std::fs::remove_file(&path);
        return Ok(());
    }
    let at = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let body = serde_json::json!({
        "disabled_backends": disabled,
        "reason": "可选后端编译失败（版本不兼容或头文件缺失）→ 自动关闭后重建；解码面因此减少，详见 capability_report",
        "at_unix": at,
    });
    std::fs::write(path, serde_json::to_vec_pretty(&body).unwrap_or_default())
}

/// 拼一份诊断日志：命令输出（build.sh 失败时会 tail 关键日志）+ `<build>/*.log` 的尾部。
/// 构建输出里的"最后一条阶段标记"（脚本自己打的 `[build.sh] …` / `===> …` / `>>> …`）。
///
/// 只用于给失败**定性**（"死在哪个阶段"），不参与任何判定；取不到就返回 None。
/// 不按库名/构建系统匹配：只认这三种通用的阶段前缀。
pub fn last_stage_marker(output: &str) -> Option<String> {
    const PAT: [&str; 3] = ["[build.sh]", "===>", ">>>"];
    output.lines().rev().find_map(|l| {
        let t = l.trim();
        if t.is_empty() {
            return None;
        }
        if PAT.iter().any(|p| t.starts_with(p)) {
            Some(t.chars().take(160).collect())
        } else {
            None
        }
    })
}

/// 输出里第一条"像错误"的行（`error:` / `No such file` / `fatal error` / `***`）。
///
/// 失败回执里"首个错误行"比单纯加长尾部更有用：autotools/make 的真错通常在
/// `make: ***` 上方几行，和尾部 60 行可能相隔很远。取不到就 None，不猜。
pub fn first_error_line(output: &str) -> Option<String> {
    output.lines().find_map(|l| {
        let t = l.trim();
        if t.is_empty() {
            return None;
        }
        // `*** ` 只在 make 的错误行上成立（`make: *** [Makefile:42: all] Error 1`），
        // 不能单凭三星号命中 —— 脚本/项目常打 `*** Building libfoo ***` 这类横幅，
        // 把横幅当"首个错误行"会让模型照着装饰去修，比不给还糟（2026-11-27 复核 blocker）。
        let make_error = t.contains(": *** ") && (t.contains("Error") || t.contains("error"));
        let hit = t.contains("error:") || t.contains("No such file") || make_error;
        if hit {
            Some(t.chars().take(200).collect())
        } else {
            None
        }
    })
}

/// 取输出的最后 `n` 行（失败回执用；整段输出塞回模型既贵又淹没有效信息）。
pub fn tail_lines(s: &str, n: usize) -> String {
    let lines: Vec<&str> = s.lines().collect();
    let from = lines.len().saturating_sub(n.max(1));
    lines[from..].join("\n")
}

pub fn diagnostic_log(output: &str, build_dir: &Path, since: std::time::SystemTime) -> String {
    let mut s = String::from(output);
    let mut files: Vec<PathBuf> = std::fs::read_dir(build_dir)
        .map(|rd| {
            rd.flatten()
                .map(|e| e.path())
                .filter(|p| p.extension().and_then(|x| x.to_str()) == Some("log"))
                .collect()
        })
        .unwrap_or_default();
    files.sort();
    for f in files {
        // **只认本轮写过的日志**（2026-11-21 评审 S4）：build.sh 常把 cmake 输出
        // 追加进同一个 `cmake_build.log`。不过滤的话，上一轮残留的
        // `decoder_y.cc: fatal error` 会让这一轮因为完全无关的原因去关后端。
        if let Ok(meta) = std::fs::metadata(&f) {
            if let Ok(modified) = meta.modified() {
                if modified < since {
                    continue;
                }
            }
            // 只读尾部 64KB：cmake 构建日志可能几十 MB（用 seek 而不是整文件读）
            let keep = meta.len().min(64 * 1024) as u64;
            let Ok(mut fh) = std::fs::File::open(&f) else { continue };
            let mut buf = Vec::new();
            if std::io::Seek::seek(&mut fh, std::io::SeekFrom::Start(meta.len() - keep)).is_err() {
                continue;
            }
            if std::io::Read::read_to_end(&mut fh, &mut buf).is_err() {
                continue;
            }
            s.push('\n');
            s.push_str(&String::from_utf8_lossy(&buf));
        }
    }
    s
}

#[cfg(test)]
mod instrumented_detect_tests {
    use super::*;

    fn have(cmd: &str) -> bool {
        std::process::Command::new(cmd)
            .arg("--version")
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false)
    }

    /// 回归（2026-11-22 实测）：自己编的 `lib*.a` 带 `__asan_*` 时必须判"已插桩"，
    /// 不能因为用了 `nm -D`（对静态库恒空）就误报成未插桩。
    /// 回归（2026-11-23）：顶层 continue/break 必须**机制性**识别（不依赖文案）。
    #[test]
    fn top_level_loop_control_is_detected() {
        // 顶层 continue（某 C 多媒体库实测形态）
        let bad = "#!/bin/bash\necho a\nif [ x = y ]; then\n  echo FATAL\n  continue\nfi\n";
        assert_eq!(top_level_loop_control(bad).map(|(n, k)| (n, k)).unwrap().1, "continue");
        // 循环内的 continue 合法，不许误判
        let ok = "#!/bin/bash\nfor f in a b; do\n  [ -z $f ] && continue\n  echo $f\ndone\n";
        assert!(top_level_loop_control(ok).is_none(), "循环内 continue 不应被判");
        // while 里的 break 合法
        let ok2 = "while true; do\n  break\ndone\n";
        assert!(top_level_loop_control(ok2).is_none());
        // 顶层 break 才是问题
        let bad2 = "echo a\nbreak\n";
        assert!(top_level_loop_control(bad2).is_some());
    }

    /// 回归（2026-11-23 某 C 多媒体库实测）：build.sh 自带 verify 段路径猜错 + 顶层
    /// `continue` → 明明编好了却被判失败。必须能识别并摘掉这段自检。
    #[test]
    fn self_verify_section_is_detected_and_stripped() {
        let log = "FATAL: no coverage instrumentation symbols in libgpac_static.a\n./build.sh: line 300: continue: only meaningful in a loop\n";
        assert!(self_verify_failure(log), "必须识别");
        assert!(!self_verify_failure("error: expected ';'"));

        let d = std::env::temp_dir().join(format!("ff_sv_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let sh = d.join("build.sh");
        std::fs::write(
            &sh,
            "#!/bin/bash\necho build-ok\n# ---- verify\necho \"=== verify instrumentation ===\"\nn_cov=$(nm lib.a | grep -c cov)\nif [ \"$n_cov\" -eq 0 ]; then\n  echo FATAL\n  continue\nfi\necho done\n",
        )
        .unwrap();
        assert!(strip_self_verify(&sh).unwrap(), "必须摘掉自检段");
        let t = std::fs::read_to_string(&sh).unwrap();
        assert!(t.contains("echo build-ok"), "产物步骤必须保留：{t}");
        assert!(!t.contains("continue"), "顶层 continue 必须消失：{t}");
        assert!(!t.contains("verify instrumentation"), "自检段必须消失：{t}");
        assert!(!strip_self_verify(&sh).unwrap(), "二次调用幂等");
        let _ = std::fs::remove_dir_all(&d);
    }

    /// 回归（2026-11-23 某 C 多媒体库实测）：`-D_FORTIFY_SOURCE` 与目标里的同名成员
    /// （`printf`）冲突时，必须能被识别并去掉该 flag 重试。
    #[test]
    fn fortify_macro_collision_is_detected_and_stripped() {
        // 真实日志行（某 C 多媒体库 utils/os_file.c:1351）
        let log = "/src/utils/os_file.c:1351:33: error: no member named '__printf_chk' in 'struct __gf_file_io'\n";
        assert!(fortify_macro_collision(log), "必须识别加固宏撞名");
        // 普通编译错误不误判
        assert!(!fortify_macro_collision("error: expected ';' after return statement"));
        assert!(!fortify_macro_collision("1 warning generated."));

        // 去掉 flag 且保留其它参数
        let d = std::env::temp_dir().join(format!("ff_fort_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let sh = d.join("build.sh");
        std::fs::write(
            &sh,
            "#!/bin/bash\nSAN=\"-O1 -fsanitize=address -D_FORTIFY_SOURCE=3 -fno-sanitize=vptr\"\n",
        )
        .unwrap();
        assert!(strip_fortify(&sh).unwrap(), "必须改写脚本");
        let t = std::fs::read_to_string(&sh).unwrap();
        assert!(!t.contains("FORTIFY_SOURCE"), "FORTIFY 必须去掉：{t}");
        assert!(t.contains("-fsanitize=address"), "其它 sanitizer 必须保留：{t}");
        assert!(!strip_fortify(&sh).unwrap(), "二次调用应幂等");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn archive_instrumentation_is_detected() {
        if !have("clang") || !have("ar") || !have("nm") {
            return; // 环境没工具链就跳过（CI 里通常有）
        }
        let dir = std::env::temp_dir().join(format!("ffinstr_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let src = dir.join("a.c");
        std::fs::write(&src, "int f(const unsigned char*p, unsigned long n){return (int)(p[n-1]);}\n").unwrap();

        let build = |asan: bool, out: &str| {
            let mut c = std::process::Command::new("clang");
            c.arg("-c").arg(&src).arg("-o").arg(dir.join(out));
            if asan {
                c.arg("-fsanitize=fuzzer-no-link,address");
            }
            assert!(c.status().unwrap().success());
        };
        build(true, "yes.o");
        build(false, "no.o");
        for (obj, lib) in [("yes.o", "libyes.a"), ("no.o", "libno.a")] {
            let mut a = std::process::Command::new("ar");
            a.arg("rcs").arg(dir.join(lib)).arg(dir.join(obj));
            assert!(a.status().unwrap().success());
        }
        let got = uninstrumented_libs(
            &[dir.join("libyes.a"), dir.join("libno.a")],
            &[],
        );
        assert!(
            !got.iter().any(|x| x.contains("libyes.a")),
            "带 ASan 的静态库不能被误报：{got:?}"
        );
        assert!(
            got.iter().any(|x| x.contains("libno.a")),
            "不带 ASan 的静态库必须被报出来：{got:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmpdir(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("ff-build-heal-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn backend_key_normalizes_camel_and_roles() {
        assert_eq!(backend_key("JPEG_DECODER"), "jpeg");
        assert_eq!(backend_key("OpenJPEG_DECODER"), "openjpeg");
        assert_eq!(backend_key("SvtEnc"), "svt");
        assert_eq!(backend_key("OpenH264_DECODER"), "openh264");
        assert_eq!(backend_key("LIBDE265"), "libde265");
        assert_eq!(backend_key("decoder_jpeg"), "jpeg");
        assert_eq!(backend_key("encoder_svt"), "svt");
    }

    #[test]
    fn versioned_dir_detection() {
        assert!(is_versioned_dir("openjpeg-2.4"));
        assert!(is_versioned_dir("foo-1.2.3"));
        assert!(!is_versioned_dir("x86_64-linux-gnu"));
        assert!(!is_versioned_dir("libde265"));
        assert!(!is_versioned_dir("foo-"));
    }

    #[test]
    fn deps_include_dirs_picks_multiarch_and_versioned_only() {
        let d = tmpdir("inc");
        let inc = d.join("deps/deps_root/usr/include");
        std::fs::create_dir_all(inc.join("x86_64-linux-gnu")).unwrap();
        std::fs::create_dir_all(inc.join("openjpeg-2.4")).unwrap();
        std::fs::create_dir_all(inc.join("svg")).unwrap();
        let got = deps_include_dirs(&d);
        assert!(got.contains(&inc), "include 本体必须在");
        assert!(got.contains(&inc.join("x86_64-linux-gnu")), "多架构子目录必须在");
        assert!(got.contains(&inc.join("openjpeg-2.4")), "版本化子目录必须在");
        assert!(!got.contains(&inc.join("svg")), "普通子目录不能进 CPATH：{got:?}");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn build_command_carries_cpath_and_bypasses_missing_deps() {
        let d = tmpdir("cmd");
        let b = d.join("build");
        std::fs::create_dir_all(b.join("deps/deps_root/usr/include/x86_64-linux-gnu")).unwrap();
        let script = b.join("build.sh");
        std::fs::write(&script, "echo hi\n").unwrap();
        let cmd = build_command(&script, &b);
        assert!(cmd.contains("CPATH="), "{cmd}");
        assert!(cmd.contains("x86_64-linux-gnu"), "{cmd}");
        // 原来的断言是 `ends_with("bash '") || contains("build.sh'")` —— 后半句恒真，
        // 等于什么都没测（评审 S8）。改成检查真正的结构：env 前缀 + 单引号包裹的脚本路径。
        let quoted = format!("'{}'", script.display());
        assert!(
            cmd.contains(&format!("CPATH=")) && cmd.trim_end().ends_with(&quoted),
            "命令行必须以 env KEY=V 开头、以被单引号包住的脚本路径结尾：{cmd}"
        );
        assert!(cmd.starts_with("env "), "有 CPATH 时必须用 env 前缀：{cmd}");
        // **不再要求 `${CPATH:+:$CPATH}` 追加**（2026-11-27 复核 blocker）：
        // 那是外层 shell 在 exec `env` 之前展开的，变量还在宿主值上 → 拼回去，
        // `-u CPATH` 等于白做。现在是"先 -u 清空、再直接赋值"，断言这个顺序。
        let u = cmd.find("-u CPATH").expect("必须 -u 清空 CPATH");
        let assign = cmd.find("CPATH=").expect("必须赋值 CPATH");
        assert!(u < assign, "`-u CPATH` 必须在赋值之前：{cmd}");
        assert!(!cmd.contains("${CPATH"), "不许再写 ${{CPATH:+...}} 追加：{cmd}");
        // 没有 deps 前缀时仍然要清宿主污染（2026-11-25）：命令行不再是裸 `bash`，
        // 而是 `env -u <前缀变量>… bash '<脚本>'`。
        let bare = tmpdir("cmd2");
        let cmd2 = build_command(&bare.join("build.sh"), &bare);
        assert!(cmd2.contains("bash "), "{cmd2}");
        assert!(cmd2.contains("-u CONDA_PREFIX"), "{cmd2}");
        assert!(!cmd2.contains("CPATH="), "没有 deps 时不该凭空造 CPATH：{cmd2}");
        let _ = std::fs::remove_dir_all(&d);
        let _ = std::fs::remove_dir_all(&bare);
    }

    #[test]
    fn failing_backends_maps_real_libheif_log() {
        // 摘自媒体真实的 cmake_build.log（2026-11-21 某 C/C++ 媒体库 v14）。
        // 注意语义分类（评审 B2）：
        //   - encoder_x.cc: `undeclared identifier` → **版本不兼容**，必须关后端
        //   - decoder_jpeg / decoder_openjpeg: `file not found` → **路径问题**，
        //     交给 CPATH，**不得**关掉解码器（那是本项目最值钱的攻击面）
        let log = "\
/home/x/src/libheif/plugins/encoder_svt.cc:943:37: error: use of undeclared identifier 'SvtAv1PredStructure'
/home/x/src/libheif/plugins/decoder_jpeg.cc:33:10: fatal error: 'jconfig.h' file not found
/home/x/src/libheif/plugins/decoder_openjpeg.cc:26:10: fatal error: 'openjpeg.h' file not found
";
        let script = "\
  -DWITH_LIBDE265=ON \\
  -DWITH_SvtEnc=ON \\
  -DWITH_JPEG_DECODER=ON -DWITH_JPEG_ENCODER=ON \\
  -DWITH_OpenJPEG_DECODER=ON -DWITH_OpenJPEG_ENCODER=ON \\
";
        let got = failing_backends(log, script);
        assert_eq!(
            got,
            vec!["cmake:WITH_SvtEnc".to_string()],
            "只应关版本不兼容的那个后端，缺头文件的两个解码器必须留下"
        );
        assert!(!got.iter().any(|g| g.contains("LIBDE265")));
    }

    /// 回归：`-L` 目录里悬空的 `lib*.so` 软链必须被指到系统运行库。
    ///
    /// 2026-11-21 v14：`-dev` deb 解进私有前缀、运行时包没解，
    /// `libdav1d.so -> libdav1d.so.5` 悬空 → 每条 harness 都 `cannot find -ldav1d`。
    #[test]
    fn repair_link_dirs_fixes_dangling_dev_symlinks() {
        let base = std::env::temp_dir().join(format!("fflnk{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let prefix = base.join("prefix");
        let sysdir = base.join("sys");
        std::fs::create_dir_all(&prefix).unwrap();
        std::fs::create_dir_all(&sysdir).unwrap();
        std::fs::write(sysdir.join("libfoo.so.1"), b"x").unwrap();
        std::fs::write(sysdir.join("libbar.so.2.0.9"), b"x").unwrap();
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink("libfoo.so.1", prefix.join("libfoo.so")).unwrap();
            // 版本名对不上、只能按前缀找的情况
            std::os::unix::fs::symlink("libbar.so.9.9.9", prefix.join("libbar.so")).unwrap();
            let flags = vec![format!("-L{}", prefix.display())];
            let dirs = vec![sysdir.clone()];
            let acts = repair_link_dirs_in(&flags, &dirs);
            assert_eq!(acts.len(), 2, "{acts:?}");
            assert!(prefix.join("libfoo.so").exists(), "libfoo.so 必须能解析");
            assert!(prefix.join("libbar.so").exists(), "libbar.so 必须能解析");
            assert!(repair_link_dirs_in(&flags, &dirs).is_empty(), "必须幂等");
        }
        let _ = std::fs::remove_dir_all(&base);
    }

    /// 回归（2026-11-21 评审 S6）：`libfoo.so` 悬空时**不得**指到 `libfoobar.so.1`，
    /// 且版本必须按数值取最大（`.so.10` > `.so.2`）。
    #[test]
    fn link_dir_repair_does_not_cross_match_library_names() {
        let base = std::env::temp_dir().join(format!("fflnk2-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let prefix = base.join("prefix");
        let sysdir = base.join("sys");
        std::fs::create_dir_all(&prefix).unwrap();
        std::fs::create_dir_all(&sysdir).unwrap();
        // 系统里只有 libfoobar，没有 libfoo
        std::fs::write(sysdir.join("libfoobar.so.1"), b"x").unwrap();
        std::fs::write(sysdir.join("libbaz.so.2"), b"x").unwrap();
        std::fs::write(sysdir.join("libbaz.so.10"), b"x").unwrap();
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink("libfoo.so.1", prefix.join("libfoo.so")).unwrap();
            std::os::unix::fs::symlink("libbaz.so.1", prefix.join("libbaz.so")).unwrap();
            let flags = vec![format!("-L{}", prefix.display())];
            let dirs = vec![sysdir.clone()];
            let acts = repair_link_dirs_in(&flags, &dirs);
            // libfoo 必须报"找不到"，绝不能被 libfoobar 顶替
            assert!(
                !prefix.join("libfoo.so").exists()
                    || std::fs::read_link(prefix.join("libfoo.so"))
                        .map(|t| !t.to_string_lossy().contains("foobar"))
                        .unwrap_or(true),
                "libfoo.so 被错误地指到了 libfoobar：{acts:?}"
            );
            assert!(acts.iter().any(|a| a.contains("libfoo")), "必须报告 libfoo 无法修复：{acts:?}");
            // libbaz 必须指到版本号最大的 .so.10
            let t = std::fs::read_link(prefix.join("libbaz.so")).unwrap();
            assert!(
                t.to_string_lossy().ends_with("libbaz.so.10"),
                "必须按数值取最大版本，实际 {}",
                t.display()
            );
        }
        let _ = std::fs::remove_dir_all(&base);
    }

    /// 结构回归：**任何链接行都必须用 `rpath_args`**。
    ///
    /// 2026-11-21 实测踩了两次同一个坑：
    /// ① 先给 `BuildFacts::link_args()` 加 rpath → harness 好了
    /// ② 但覆盖率的链接行在 `coverage_c.rs` 里自己拼 `link_flags`
    ///    → `fuzz_cov_XXXX` 仍 `exit=127` → profraw 0 个 → 覆盖率永远 null
    ///
    /// 这条测试读源码，断言所有 `link_flags` 的消费点都经过 `rpath_args`，
    /// 而不是各自 `join(" ")`。加新链接行时它会立刻红。
    /// 回归（评审 B2）：**缺头文件是路径问题，不是后端有罪**。
    ///
    /// 把它归类成"后端版本不兼容"会静默关掉 jpeg/openjpeg/aom 的解码器 ——
    /// 而解码器正是这个项目最值钱的攻击面（v11 的 760 万 exec 教训）。
    #[test]
    fn missing_header_alone_must_not_disable_backend() {
        let log = "\n/home/x/src/libheif/plugins/decoder_jpeg.cc:33:10: fatal error: 'jconfig.h' file not found\n";
        let script = "  -DWITH_JPEG_DECODER=ON -DWITH_JPEG_ENCODER=ON\n";
        assert!(
            failing_backends(log, script).is_empty(),
            "只有 file-not-found 时不得关闭 jpeg 后端"
        );
        // 同一 TU 同时出现语义错误（版本不兼容）时才可以关
        let log2 = "\n/plugins/encoder_svt.cc:943:37: error: use of undeclared identifier 'SvtAv1PredStructure'\n";
        assert_eq!(
            failing_backends(log2, "  -DWITH_SvtEnc=ON\n"),
            vec!["cmake:WITH_SvtEnc".to_string()]
        );
    }

    /// 结构回归：**每条链接行都必须先修悬空软链**（2026-11-21 评审 S7）。
    ///
    /// `link_args()` 现在是纯 getter（不再改磁盘），所以修复必须由每个链接点
    /// 显式调用。这条测试数一遍链接点数，少一处就红 —— 这正是"散点接线"的护栏。
    #[test]
    fn every_link_site_repairs_dangling_symlinks() {
        let root = env!("CARGO_MANIFEST_DIR");
        let c_tool = std::fs::read_to_string(format!("{root}/src/lang/c/tool.rs")).expect("c_tool.rs");
        let cov = std::fs::read_to_string(format!("{root}/../faio-cli/src/lang/c/coverage.rs"))
            .expect("coverage_c.rs");
        // 链接点的两种形态：harness 走 `.link_args()`，覆盖率走 `complete_link_flags(`
        let sites =
            c_tool.matches(".link_args()").count() + cov.matches("complete_link_flags(").count();
        let repairs = c_tool.matches("repair_link_dirs(").count()
            + cov.matches("repair_link_dirs(").count();
        assert!(sites > 0, "没找到链接点，测试本身失效了");
        assert_eq!(
            sites, repairs,
            "每个链接行都必须先调 repair_link_dirs（否则 libdav1d.so 悬空 → cannot find -ldav1d）"
        );
    }

    #[test]
    fn versioned_dirs_sort_by_number_not_string() {
        let d = tmpdir("ver");
        let inc = d.join("deps/deps_root/usr/include");
        for v in ["openjpeg-2.1", "openjpeg-2.4", "openjpeg-2.10"] {
            std::fs::create_dir_all(inc.join(v)).unwrap();
        }
        let got = deps_include_dirs(&d);
        let pos: Vec<usize> = ["openjpeg-2.10", "openjpeg-2.4", "openjpeg-2.1"]
            .iter()
            .map(|v| got.iter().position(|p| p.ends_with(v)).unwrap())
            .collect();
        assert!(
            pos[0] < pos[1] && pos[1] < pos[2],
            "版本必须按数值降序（2.10 > 2.4 > 2.1），实际 {got:?}"
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    /// 通用化回归（2026-11-21）：autotools / meson 的开关也要能识别并关闭。
    ///
    /// 原来只认 CMake 的 `-DWITH_*`，换成 autotools/meson 目标时自愈静默失效
    /// （"没有可关闭的后端"）—— 失效比报错贵，因为没人知道自己没被保护。
    #[test]
    fn autotools_and_meson_flags_are_recognized_and_disabled() {
        let d = tmpdir("flags2");
        let script = d.join("build.sh");
        std::fs::write(
            &script,
            "./configure --enable-svt --with-jpeg=yes --enable-aom=no\n\
             meson setup -Ddav1d=enabled -Dx264=false\n",
        )
        .unwrap();
        // 只能靠失败 TU 的名字对上后端键
        let log = "\n/plugins/encoder_svt.c:9:1: error: use of undeclared identifier 'X'\n";
        let flags = failing_backends(log, &std::fs::read_to_string(&script).unwrap());
        assert_eq!(flags, vec!["enable:svt".to_string()], "{flags:?}");
        let changed = disable_backends(&script, &flags).unwrap();
        assert_eq!(changed, vec!["enable:svt".to_string()]);
        let text = std::fs::read_to_string(&script).unwrap();
        assert!(text.contains("--disable-svt"), "{text}");
        assert!(text.contains("--enable-aom=no"), "本来就是关的，不能动：{text}");

        // meson
        let log2 = "\n/plugins/decoder_dav1d.c:9:1: error: use of undeclared identifier 'Y'\n";
        let flags2 = failing_backends(log2, &text);
        assert_eq!(flags2, vec!["meson:dav1d".to_string()], "{flags2:?}");
        disable_backends(&script, &flags2).unwrap();
        let text2 = std::fs::read_to_string(&script).unwrap();
        assert!(text2.contains("-Ddav1d=disabled"), "{text2}");

        // autotools --with-*
        let log3 = "\n/plugins/decoder_jpeg.c:9:1: error: use of undeclared identifier 'Z'\n";
        let flags3 = failing_backends(log3, &text2);
        assert_eq!(flags3, vec!["with:jpeg".to_string()], "{flags3:?}");
        disable_backends(&script, &flags3).unwrap();
        let text3 = std::fs::read_to_string(&script).unwrap();
        assert!(text3.contains("--without-jpeg"), "{text3}");
        let _ = std::fs::remove_dir_all(&d);
    }

    /// 通用化回归：依赖前缀发现不再假定 `deps/*/usr`。
    #[test]
    fn toolchain_datadir_is_derived_from_unpacked_tool_prefix() {
        // 现场形状：build/deps/tools/root/usr/{bin,share/bison/m4sugar}
        // 没有 include/，所以旧的"库前缀"推导永远不会命中。
        let d = tmpdir("tooldatadir");
        let share = d.join("deps/tools/root/usr/share");
        std::fs::create_dir_all(share.join("bison/m4sugar")).unwrap();
        std::fs::create_dir_all(share.join("aclocal")).unwrap();
        std::fs::write(share.join("bison/m4sugar/m4sugar.m4"), "m4").unwrap();
        let env = env_assignments(&d);
        assert!(
            env.iter()
                .any(|e| e.starts_with("BISON_PKGDATADIR=") && e.contains("bison")),
            "必须从 share/bison/m4sugar 推出 BISON_PKGDATADIR: {env:?}"
        );
        assert!(
            env.iter().any(|e| e.starts_with("ACLOCAL_PATH=")),
            "aclocal 宏目录要补回 ACLOCAL_PATH: {env:?}"
        );
        // 导出到脚本里也必须带 `export ` 前缀（覆盖率脚本自己拼 clang 命令行）
        let lines = env_export_lines(&d);
        assert!(
            lines.iter().any(|l| l.starts_with("export BISON_PKGDATADIR=")),
            "{lines:?}"
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn toolchain_env_is_empty_without_share_dirs() {
        let d = tmpdir("tooldatadir_empty");
        std::fs::create_dir_all(d.join("deps/x/usr/include")).unwrap();
        let env = env_assignments(&d);
        assert!(
            !env.iter().any(|e| e.starts_with("BISON_PKGDATADIR=")),
            "没有 share/bison 就不许凭空造变量: {env:?}"
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn first_error_line_skips_banners() {
        // 横幅不是错误行
        assert_eq!(first_error_line("*** Building libfoo ***\n"), None);
        assert_eq!(first_error_line("=== stage 2 ===\n"), None);
        // 编译器/patch 错误
        let out = "*** Building ***\nfoo.c:12: error: expected ';'\n";
        assert!(
            first_error_line(out).unwrap().contains("foo.c:12"),
            "{:?}",
            first_error_line(out)
        );
        // make 的错误行（有 `: *** ` 且带 Error）
        assert!(first_error_line("make: *** [Makefile:42: all] Error 1\n")
            .unwrap()
            .contains("Makefile:42"));
        // 缺文件
        assert!(first_error_line("configure: No such file or directory: x\n").is_some());
        // 干净输出
        assert_eq!(first_error_line("all good\n"), None);
    }

    #[test]
    fn stage_marker_and_output_tail_are_bounded() {
        let out = "[build.sh] fetching deps\nerror: boom\n[build.sh] building lib\nbison: cannot open x\nline2\nline3";
        assert_eq!(
            last_stage_marker(out).as_deref(),
            Some("[build.sh] building lib"),
            "取最后一条阶段标记"
        );
        assert!(tail_lines(out, 2).ends_with("line2\nline3"), "{}", tail_lines(out, 2));
        // 行数不足时原样返回；n=0 也至少给一行（不许把回执变成空）
        assert_eq!(tail_lines("a\nb", 999), "a\nb");
        assert_eq!(tail_lines("a\nb", 0), "b");
        assert_eq!(last_stage_marker("no markers here"), None);
    }

    #[test]
    fn dep_prefix_roots_finds_any_layout() {
        let d = tmpdir("prefix");
        // 三种布局：deps/deps_root/usr、vendor/prefix、staging
        for p in ["deps/deps_root/usr", "vendor/prefix", "staging"] {
            std::fs::create_dir_all(d.join(p).join("include")).unwrap();
        }
        let incs = deps_include_dirs(&d);
        for p in [
            "deps/deps_root/usr/include",
            "vendor/prefix/include",
            "staging/include",
        ] {
            assert!(
                incs.iter().any(|x| x.ends_with(p)),
                "没找到 {p}：{incs:?}"
            );
        }
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn failing_backends_ignores_non_source_errors() {
        let log = "CMake Error at CMakeLists.txt:12 (message): boom\n";
        assert!(failing_backends(log, "-DWITH_Foo=ON\n").is_empty());
    }

    #[test]
    fn disable_backends_only_touches_on_flags() {
        let d = tmpdir("dis");
        let s = d.join("build.sh");
        std::fs::write(&s, "cmake -DWITH_A=ON -DWITH_B=OFF -DWITH_C=ON\n").unwrap();
        let changed =
            disable_backends(&s, &["cmake:WITH_A".into(), "cmake:WITH_B".into()]).unwrap();
        assert_eq!(changed, vec!["cmake:WITH_A".to_string()]);
        let after = std::fs::read_to_string(&s).unwrap();
        assert!(after.contains("-DWITH_A=OFF"), "{after}");
        assert!(after.contains("-DWITH_B=OFF"), "{after}");
        assert!(after.contains("-DWITH_C=ON"), "{after}");
        let _ = std::fs::remove_dir_all(&d);
    }

    /// 回归：build/*.o 为空时，必须能从静态库成员名推出 TU 清单。
    ///
    /// 2026-11-21 v14：build.sh 按 `CMakeFiles/heif.dir` 找对象，而 某 C/C++ 媒体库 的
    /// 目标在子目录 → 导出 0 个 .o → 覆盖率整槽跳过、能力报告报 158/158 未编。
    #[test]
    fn built_object_stems_falls_back_to_archive() {
        let dir = tmpdir("ar");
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
            return;
        }
        // 移除散落的 .o，只剩归档
        std::fs::remove_file(dir.join("box.cc.o")).unwrap();
        std::fs::remove_file(dir.join("alpha.c.o")).unwrap();
        let (stems, src) = built_object_stems(&dir);
        assert_eq!(src, StemSource::Archive);
        assert_eq!(stems, vec!["alpha".to_string(), "box".to_string()]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn built_object_stems_prefers_objects() {
        let dir = tmpdir("obj");
        std::fs::write(dir.join("widget.cpp.o"), b"x").unwrap();
        let (stems, src) = built_object_stems(&dir);
        assert_eq!(src, StemSource::Objects);
        assert_eq!(stems, vec!["widget".to_string()]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn sh_quote_escapes_single_quote() {
        assert_eq!(sh_quote("/a b/c"), "'/a b/c'");
        assert_eq!(sh_quote("a'b"), r"'a'\''b'");
    }
}

/// 2026-11-25 回归：构建命令必须**不继承**宿主的前缀类变量。
#[cfg(test)]
mod build_cmd_tests {
    use super::*;

    #[test]
    fn build_command_scrubs_host_prefix_vars_and_keeps_deps() {
        let d = std::env::temp_dir().join(format!("ffbc_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let b = d.join("build");
        // 与真实布局一致（同 `build_command_carries_cpath_and_bypasses_missing_deps`）：
        // deps 解出来的树在 `deps/<root>/usr/include/<multiarch>`。
        std::fs::create_dir_all(b.join("deps/deps_root/usr/include/x86_64-linux-gnu")).unwrap();
        let cmd = build_command(&b.join("build.sh"), &b);
        assert!(cmd.starts_with("env "), "必须走 env 前缀：{cmd}");
        assert!(cmd.contains("-u CONDA_PREFIX"), "必须清掉宿主前缀：{cmd}");
        assert!(cmd.contains("-u PKG_CONFIG_PATH"), "{cmd}");
        // 我们自己推导出来的 deps 前缀仍然要带上（清空后再赋值）
        assert!(cmd.contains("CPATH="), "deps 的 CPATH 必须保留：{cmd}");
        assert!(cmd.contains("bash "), "{cmd}");
        // 不含任何库名（判据必须是通用的）
        assert!(!cmd.to_lowercase().contains("openssl"), "{cmd}");
        let _ = std::fs::remove_dir_all(&d);
    }
}
