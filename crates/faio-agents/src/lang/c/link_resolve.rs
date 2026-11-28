//! 把链接器报的 `undefined reference` 解析成"该补哪个库"。
//!
//! 2026-11-23 某 C 多媒体库实测：目标库启用了 OpenSSL（`config.mak` 里有 `-lssl -lcrypto`），
//! 但 facts.json 没抄过来 → harness 链接报 934 条 `undefined reference to SSL_*/EVP_*`，
//! LLM 于是自己写了 58 个**空桩**把链接糊过去 —— 这是正确性风险（空实现、行为错），
//! 且每个槽位都在重复烧 token 试错。
//!
//! 做法：**一次建索引**（对目录里的 .so/.a 各跑一次 `nm`），再查表；
//! 绝不"逐符号遍历目录"（实测 58 个符号 → 900s 超时）。不含任何具体库名。

use std::collections::{BTreeSet, HashMap};
use std::path::{Path, PathBuf};

/// 这些符号必须由**我们自己**提供（运行时/插桩），绝不能拿外部库掩盖。
pub fn is_ours(sym: &str) -> bool {
    sym.starts_with("ffz_")
        || sym.starts_with("ff_harness_body")
        || sym.starts_with("LLVMFuzzer")
        || sym.starts_with("__sanitizer")
        || sym.starts_with("__asan")
        || sym.starts_with("__ubsan")
        || sym.starts_with("__afl")
}

/// 从链接器输出里提取 undefined 符号（去重、剔除运行时/插桩符号）。
pub fn undefined_symbols(stderr: &str) -> Vec<String> {
    let mut set = BTreeSet::new();
    for line in stderr.lines() {
        let Some(idx) = line.find("undefined reference to") else {
            continue;
        };
        let rest = &line[idx + "undefined reference to".len()..];
        let name: String = rest
            .trim()
            .trim_start_matches('`')
            .trim_start_matches('\'')
            .chars()
            .take_while(|c| *c != '\'' && *c != '`' && !c.is_whitespace())
            .collect();
        if name.is_empty() || is_ours(&name) {
            continue;
        }
        set.insert(name);
    }
    set.into_iter().collect()
}

/// 候选库目录：`-L` + 每个 `-I<prefix>/include` 推出的 `<prefix>/lib` + 系统默认。
pub fn candidate_dirs(link_flags: &[String]) -> Vec<PathBuf> {
    let mut dirs: Vec<PathBuf> = Vec::new();
    for f in link_flags {
        for pre in ["-L", "-I"] {
            if let Some(d) = f.strip_prefix(pre) {
                let d = d.trim_matches('"').trim_matches('\'');
                if d.is_empty() {
                    continue;
                }
                let p = PathBuf::from(d);
                if pre == "-I" {
                    if let Some(prefix) = p.parent() {
                        dirs.push(prefix.join("lib"));
                    }
                } else {
                    dirs.push(p);
                }
            }
        }
    }
    for d in [
        "/usr/lib/x86_64-linux-gnu",
        "/lib/x86_64-linux-gnu",
        "/usr/lib",
        "/lib",
        "/usr/local/lib",
    ] {
        dirs.push(PathBuf::from(d));
    }
    let mut seen = BTreeSet::new();
    dirs.retain(|d| d.is_dir() && seen.insert(d.clone()));
    dirs
}

/// 解析 `nm` 输出里的**已定义**符号名（未定义 `U` 行不算提供者）。
fn defined_symbols(text: &str) -> Vec<String> {
    text.lines()
        .filter_map(|l| {
            let toks: Vec<&str> = l.split_whitespace().collect();
            if toks.len() < 2 {
                return None;
            }
            let ty = toks[toks.len() - 2];
            let raw = toks[toks.len() - 1];
            if ty == "U" || ty == "w" || ty == "v" {
                return None;
            }
            // **剥掉符号版本后缀**（2026-11-24 实测）：动态库导出的名字带版本，
            // 例如 `SSL_ctrl@@OPENSSL_3.0.0`、`deflate@ZLIB_1.2.0`。
            // 不剥就永远匹配不上未定义的 `SSL_ctrl` → 解析器返回空 →
            // 覆盖率链接 58 个符号全部"没有任何库提供"，整轮 coverage 记 null。
            let name = raw.split("@@").next().unwrap_or(raw);
            let name = name.split('@').next().unwrap_or(name);
            Some(name.to_string())
        })
        .collect()
}

/// 为一个目录建 `符号 → 库文件` 索引（每目录只跑一次 nm）。
fn index_dir(dir: &Path, need: &BTreeSet<String>, index: &mut HashMap<String, PathBuf>) {
    let Ok(rd) = std::fs::read_dir(dir) else { return };
    let mut files: Vec<PathBuf> = Vec::new();
    for e in rd.flatten() {
        let p = e.path();
        let name = p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        if !name.starts_with("lib") {
            continue;
        }
        if name.contains(".so") || name.ends_with(".a") {
            files.push(p);
        }
    }
    // .so 优先（动态库链接更便宜），同组按名字稳定排序
    files.sort_by_key(|p| {
        let s = p.to_string_lossy().into_owned();
        (if s.contains(".so") { 0 } else { 1 }, s)
    });
    for p in files {
        // 所需符号都找到了就提前收工
        if need.iter().all(|s| index.contains_key(s)) {
            return;
        }
        let is_so = p.to_string_lossy().contains(".so");
        let mut cmd = std::process::Command::new("nm");
        if is_so {
            cmd.args(["-D", "--defined-only"]);
        } else {
            cmd.args(["--defined-only"]);
        }
        let Ok(out) = cmd.arg(&p).output() else { continue };
        if !out.status.success() {
            continue;
        }
        for sym in defined_symbols(&String::from_utf8_lossy(&out.stdout)) {
            if need.contains(&sym) {
                index.entry(sym).or_insert_with(|| p.clone());
            }
        }
    }
}

/// 为未定义符号解析出链接参数（`-L dir -lname` 或绝对路径）。
///
/// 复杂度：**每个目录一次 nm**，而不是每个符号遍历所有库。
pub fn resolve(symbols: &[String], link_flags: &[String]) -> Vec<String> {
    if symbols.is_empty() {
        return Vec::new();
    }
    let need: BTreeSet<String> = symbols.iter().cloned().collect();
    let dirs = candidate_dirs(link_flags);
    let mut index: HashMap<String, PathBuf> = HashMap::new();
    for d in &dirs {
        index_dir(d, &need, &mut index);
        if need.iter().all(|s| index.contains_key(s)) {
            break;
        }
    }
    let mut extra: Vec<String> = Vec::new();
    let mut used: BTreeSet<PathBuf> = BTreeSet::new();
    for lib in index.values() {
        if !used.insert(lib.clone()) {
            continue;
        }
        let name = lib.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        let dir = lib.parent().map(|p| p.to_path_buf()).unwrap_or_default();
        let stem = name
            .trim_start_matches("lib")
            .split(".so")
            .next()
            .unwrap_or("")
            .to_string();
        let dev_link = dir.join(format!("lib{stem}.so"));
        if dev_link.is_file() {
            extra.push(format!("-L{}", dir.display()));
            extra.push(format!("-l{stem}"));
        } else {
            // 只有版本化的 libX.so.N（没装 dev 包）→ 直接给绝对路径
            extra.push(lib.display().to_string());
        }
    }
    let mut seen = BTreeSet::new();
    extra.retain(|f| seen.insert(f.clone()));
    extra
}

/// `-l<name>` 的可搜索目录：`-L` 目录、`<prefix>/lib`（由 `-I<prefix>/include` 推出）、
/// 以及系统默认库目录。
///
/// 为什么需要（2026-11-24 实测）：`facts.json` 里可以有 `-lssl`，但提供它的前缀
/// 不在默认搜索路径上（该次构建的 `-L` 在重建后丢了），clang 直接
/// `cannot find -lssl`。前缀在 `include_dirs` 里是现成的（`<prefix>/include`），
/// 从它推 `<prefix>/lib` 是通用约定，不含任何库名。
pub fn lib_search_dirs(include_dirs: &[String], link_flags: &[String]) -> Vec<PathBuf> {
    let mut dirs: Vec<PathBuf> = Vec::new();
    let mut push = |d: PathBuf| {
        if d.is_dir() && !dirs.contains(&d) {
            dirs.push(d);
        }
    };
    for f in link_flags {
        if let Some(d) = f.strip_prefix("-L") {
            push(PathBuf::from(d.trim_matches('"').trim_matches('\'')));
        }
    }
    for inc in include_dirs {
        let p = PathBuf::from(inc.trim_matches('"').trim_matches('\''));
        if p.file_name().and_then(|x| x.to_str()) == Some("include") {
            if let Some(prefix) = p.parent() {
                push(prefix.join("lib"));
            }
        }
        // 多级 include（`<prefix>/include/<lib>`）也退一层
        if let Some(parent) = p.ancestors().find(|a| {
            a.file_name().and_then(|x| x.to_str()) == Some("include")
        }) {
            if let Some(prefix) = parent.parent() {
                push(prefix.join("lib"));
            }
        }
    }
    for d in [
        "/usr/lib/x86_64-linux-gnu",
        "/usr/lib",
        "/usr/local/lib",
        "/lib/x86_64-linux-gnu",
    ] {
        push(PathBuf::from(d));
    }
    dirs
}

/// 为"找不到的 `-lX`"补齐 `-L<dir>`（目录里得有 dev 软链 `libX.so`）。
///
/// 只补**能链接**的目录：只有版本化的 `libX.so.N` 时补 `-L` 没用，那种情况交给
/// `resolve()`（按符号解析、给绝对路径）处理。
pub fn missing_lib_dirs(link_flags: &[String], include_dirs: &[String]) -> Vec<String> {
    let wanted: Vec<&str> = link_flags
        .iter()
        .filter_map(|f| f.strip_prefix("-l"))
        .filter(|n| !n.is_empty())
        .collect();
    if wanted.is_empty() {
        return Vec::new();
    }
    // "已可解析"只能按**已声明**目录（`-L` + 系统默认）判：include 推出来的
    // `<prefix>/lib` 对 clang 来说还不存在（没进 `-L`），拿它当"已覆盖"会漏补。
    let declared = lib_search_dirs(&[], link_flags);
    let mut extra: Vec<String> = Vec::new();
    for name in wanted {
        let dev = format!("lib{name}.so");
        let already = declared.iter().any(|d| d.join(&dev).is_file());
        if already {
            continue;
        }
        // 在"没被声明"的前缀目录里找（include 推出来的那批）
        for inc in include_dirs {
            let p = PathBuf::from(inc.trim_matches('"').trim_matches('\''));
            let Some(idx) = p
                .ancestors()
                .position(|a| a.file_name().and_then(|x| x.to_str()) == Some("include"))
            else {
                continue;
            };
            let prefix = p.ancestors().nth(idx).and_then(|a| a.parent());
            let Some(prefix) = prefix else { continue };
            let libdir = prefix.join("lib");
            if libdir.join(&dev).is_file() {
                let flag = format!("-L{}", libdir.display());
                if !extra.contains(&flag) {
                    extra.push(flag);
                }
                break;
            }
        }
    }
    extra
}

#[cfg(test)]
mod tests {
    use super::*;

    const GPAC_ERR: &str = "
/usr/bin/ld: /src/build/libx.a(downloader_ssl.o): in function `gf_ssl_new':
downloader_ssl.c:(.text+0x29): undefined reference to `SSL_new'
/usr/bin/ld: downloader_ssl.c:(.text+0x43): undefined reference to `SSL_set_fd'
/usr/bin/ld: downloader_ssl.c:(.text+0x4b): undefined reference to `SSL_new'
/usr/bin/ld: harness.c:(.text): undefined reference to `ffz_mirror_record'
/usr/bin/ld: harness.c:(.text): undefined reference to `LLVMFuzzerTestOneInput'
";

    /// 回归（2026-11-24）：动态库导出符号带版本后缀，必须剥掉再比较。
    #[test]
    fn defined_symbols_strips_version_suffix() {
        let nm = "00000000000382f0 T SSL_ctrl@@OPENSSL_3.0.0\n\
                  0000000000001234 T deflate@ZLIB_1.2.0\n\
                  0000000000000000 T plain_symbol\n";
        let got = defined_symbols(nm);
        assert!(got.contains(&"SSL_ctrl".to_string()), "{got:?}");
        assert!(got.contains(&"deflate".to_string()), "{got:?}");
        assert!(got.contains(&"plain_symbol".to_string()), "{got:?}");
        assert!(!got.iter().any(|s| s.contains('@')), "不得保留版本后缀：{got:?}");
    }

    #[test]
    fn extracts_external_symbols_only() {
        let syms = undefined_symbols(GPAC_ERR);
        assert_eq!(syms, vec!["SSL_new".to_string(), "SSL_set_fd".to_string()]);
        assert!(!syms.iter().any(|s| s.starts_with("ffz_")));
        assert!(!syms.iter().any(|s| s.starts_with("LLVMFuzzer")));
    }

    #[test]
    fn resolves_a_system_library() {
        let flags = resolve(&["deflate".to_string()], &[]);
        if flags.is_empty() {
            return; // 环境里没有 zlib 时跳过
        }
        assert!(flags.iter().any(|f| f.contains('z') || f.contains("libz")), "{flags:?}");
    }

    #[test]
    fn defined_symbols_ignores_undefined_rows() {
        let nm = "0000 T deflate\n                 U deflateInit_\n";
        let got = defined_symbols(nm);
        assert_eq!(got, vec!["deflate".to_string()]);
    }

    #[test]
    fn no_symbols_no_flags() {
        assert!(resolve(&[], &[]).is_empty());
        assert!(undefined_symbols("all good").is_empty());
    }
}

#[cfg(test)]
mod lib_search_dirs_tests {
    use super::*;

    fn tmpdir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("ff-libdirs-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    /// `-lX` 的可链接目录只能在 `<prefix>/lib` 找到时，必须补 `-L<prefix>/lib`。
    #[test]
    fn adds_dash_l_for_prefix_derived_from_include_dirs() {
        let root = tmpdir("add");
        let inc = root.join("include");
        let lib = root.join("lib");
        std::fs::create_dir_all(&inc).unwrap();
        std::fs::create_dir_all(&lib).unwrap();
        std::fs::write(lib.join("libfftestxyz.so"), b"x").unwrap();
        let include_dirs = vec![inc.display().to_string()];
        let link_flags = vec!["-lfftestxyz".to_string()];
        let extra = missing_lib_dirs(&link_flags, &include_dirs);
        assert_eq!(extra, vec![format!("-L{}", lib.display())]);
        let _ = std::fs::remove_dir_all(&root);
    }

    /// 已经在默认路径里可链接的 `-l`（例如 libz）不得产生多余参数。
    #[test]
    fn leaves_default_dir_libs_alone() {
        let extra = missing_lib_dirs(&["-lz".to_string()], &[]);
        assert!(extra.is_empty(), "默认目录可解析就不该补：{extra:?}");
    }

    /// 只有版本化 `libX.so.N`（没有 dev 软链）时补 `-L` 也没用 → 不补（交给 resolve）。
    #[test]
    fn does_not_add_useless_dash_l_for_versioned_only() {
        let root = tmpdir("veronly");
        let inc = root.join("include");
        let lib = root.join("lib");
        std::fs::create_dir_all(&inc).unwrap();
        std::fs::create_dir_all(&lib).unwrap();
        std::fs::write(lib.join("libffonly.so.3"), b"x").unwrap();
        let extra = missing_lib_dirs(
            &["-lffonly".to_string()],
            &[inc.display().to_string()],
        );
        assert!(extra.is_empty(), "只有 .so.N 时不该补 -L：{extra:?}");
        let _ = std::fs::remove_dir_all(&root);
    }
}
