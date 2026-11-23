//! 把链接器报的 `undefined reference` 解析成"该补哪个库"。
//!
//! 为什么需要（2026-11-23 GPAC 实测）：目标库的构建系统启用了 OpenSSL，
//! 但 LLM 写的 `facts.json` 只列了 `-lm -lpthread -ldl -lz -lstdc++`，
//! 于是 harness 链接时报 56 个 `undefined reference to SSL_* / EVP_* / RAND_*`。
//! 这类"外部库缺失"是可机械判定的 —— 不该交给 LLM 猜 `-l`。
//!
//! 做法：符号 → 提供者库 的索引（`nm -D --defined-only`），命中后补
//! `-L<dir> -l<name>`；若目录里只有版本化的 `libX.so.N`（没有 dev 软链），
//! 直接给绝对路径。**不含任何具体库名**。

use std::collections::BTreeSet;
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
        // 形如： `SSL_CTX_new'  /  `SSL_CTX_new`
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

/// 候选库目录：`-L` 参数 + 每个 `-I<prefix>/include` 推出的 `<prefix>/lib` + 系统默认。
pub fn candidate_dirs(link_flags: &[String]) -> Vec<PathBuf> {
    let mut dirs: Vec<PathBuf> = Vec::new();
    for f in link_flags {
        if let Some(d) = f.strip_prefix("-L") {
            let d = d.trim_matches('"').trim_matches('\'');
            if !d.is_empty() {
                dirs.push(PathBuf::from(d));
            }
        }
    }
    for f in link_flags {
        if let Some(d) = f.strip_prefix("-I") {
            let d = d.trim_matches('"').trim_matches('\'');
            if let Some(prefix) = Path::new(d).parent() {
                dirs.push(prefix.join("lib"));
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

/// 在一个目录里找定义了 `sym` 的库文件（`.so*` 优先，其次 `.a`）。
fn find_provider(dir: &Path, sym: &str) -> Option<PathBuf> {
    let rd = std::fs::read_dir(dir).ok()?;
    let mut cands: Vec<PathBuf> = Vec::new();
    for e in rd.flatten() {
        let p = e.path();
        let name = p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        if name.starts_with("lib") && (name.contains(".so") || name.ends_with(".a")) {
            cands.push(p);
        }
    }
    // .so 优先（动态库便宜），同优先级按名字稳定排序
    cands.sort_by_key(|p| {
        let s = p.to_string_lossy().into_owned();
        (if s.contains(".so") { 0 } else { 1 }, s)
    });
    for p in cands {
        let flag = if p.to_string_lossy().contains(".so") { "-D" } else { "" };
        let out = std::process::Command::new("nm")
            .args(if flag.is_empty() { vec!["--defined-only", "-A"] } else { vec!["-D", "--defined-only"] })
            .arg(&p)
            .output();
        if let Ok(o) = out {
            let text = String::from_utf8_lossy(&o.stdout);
            // 只认**已定义**符号：`nm` 输出形如 `<addr> <type> <name>`，
            // 未定义是 `U`（2026-11-23 实测：只看"最后一段等于符号名"会把
            // `libarchive.so.13` 里对 `deflate` 的 U 引用误判成提供者）。
            let defined = text.lines().any(|l| {
                let mut it = l.split_whitespace();
                let (Some(_addr), Some(ty), Some(name)) = (it.next(), it.next(), it.next()) else {
                    return false;
                };
                if ty == "U" || ty == "w" || ty == "v" {
                    return false;
                }
                name == sym
            });
            if defined {
                return Some(p);
            }
        }
    }
    None
}

/// 为未定义符号解析出链接参数（`-L dir -lname` 或绝对路径）。
pub fn resolve(symbols: &[String], link_flags: &[String]) -> Vec<String> {
    let dirs = candidate_dirs(link_flags);
    let mut extra: Vec<String> = Vec::new();
    let mut used: BTreeSet<PathBuf> = BTreeSet::new();
    for sym in symbols {
        let mut hit: Option<PathBuf> = None;
        for d in &dirs {
            if let Some(p) = find_provider(d, sym) {
                hit = Some(p);
                break;
            }
        }
        let Some(lib) = hit else { continue };
        if !used.insert(lib.clone()) {
            continue;
        }
        let name = lib.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        let dir = lib.parent().map(|p| p.to_path_buf()).unwrap_or_default();
        // 有 dev 软链（libX.so）→ -L dir -lX；只有版本化（libX.so.N）→ 绝对路径
        let dev_link = dir.join(format!("lib{}.so", name.trim_start_matches("lib").split(".so").next().unwrap_or("")));
        if dev_link.is_file() {
            extra.push(format!("-L{}", dir.display()));
            if let Some(stem) = name.trim_start_matches("lib").split(".so").next() {
                extra.push(format!("-l{stem}"));
            }
        } else {
            extra.push(lib.display().to_string());
        }
    }
    // 去重（保持顺序）
    let mut seen = BTreeSet::new();
    extra.retain(|f| seen.insert(f.clone()));
    extra
}

#[cfg(test)]
mod tests {
    use super::*;

    const GPAC_ERR: &str = "
/usr/bin/ld: /src/build/libgpac_static.a(downloader_ssl.o): in function `gf_ssl_new':
downloader_ssl.c:(.text+0x29): undefined reference to `SSL_new'
/usr/bin/ld: downloader_ssl.c:(.text+0x43): undefined reference to `SSL_set_fd'
/usr/bin/ld: downloader_ssl.c:(.text+0x4b): undefined reference to `SSL_new'
/usr/bin/ld: harness_0001.c:(.text): undefined reference to `ffz_mirror_record'
/usr/bin/ld: harness_0001.c:(.text): undefined reference to `LLVMFuzzerTestOneInput'
";

    #[test]
    fn extracts_external_symbols_only() {
        let syms = undefined_symbols(GPAC_ERR);
        assert_eq!(syms, vec!["SSL_new".to_string(), "SSL_set_fd".to_string()]);
        assert!(!syms.iter().any(|s| s.starts_with("ffz_")), "运行时符号必须被剔除");
        assert!(!syms.iter().any(|s| s.starts_with("LLVMFuzzer")), "入口符号必须被剔除");
    }

    #[test]
    fn resolves_a_system_library() {
        // 用系统必然存在的符号（zlib）；不存在就跳过，不误报
        let syms = vec!["deflate".to_string()];
        let flags = resolve(&syms, &[]);
        if flags.is_empty() {
            return; // 环境里没有 zlib 时不算失败
        }
        assert!(
            flags.iter().any(|f| f.contains("z") || f.contains("libz")),
            "应解析到 zlib：{flags:?}"
        );
    }

    #[test]
    fn no_symbols_no_flags() {
        assert!(resolve(&[], &[]).is_empty());
        assert!(undefined_symbols("all good").is_empty());
    }
}
