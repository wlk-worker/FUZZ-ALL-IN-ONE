//! 确定性 Seed / Dictionary 组件。
//!
//! 这两个位置**不需要 LLM**：种子和词典的答案就在 crate 源码里（字面量、公开 API 名），
//! 机械生成即可。生成是幂等的：已存在的种子/词典不重写。
//!
//! 为什么需要它们：空 corpus 起步时 libFuzzer 只能从零字节开始长输入；
//! 对"字节流当状态机指令"的 harness，先给几组边界种子能更早进入有效状态空间。

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

/// 生成 seeds/ 与 dictionary/；返回（新写种子数，词典路径）。
pub fn ensure(src: &Path, root: &Path) -> (usize, Option<PathBuf>) {
    let seeds = ensure_seeds(root);
    let dict = ensure_dictionary(src, root);
    if seeds > 0 || dict.is_some() {
        tracing::info!(seeds, dictionary = ?dict, "确定性种子/词典已生成");
    }
    (seeds, dict)
}

fn ensure_seeds(root: &Path) -> usize {
    let dir = root.join("seeds");
    let _ = std::fs::create_dir_all(&dir);
    let seeds: Vec<(&str, Vec<u8>)> = vec![
        ("seed_empty", Vec::new()),
        ("seed_nul", vec![0]),
        ("seed_ff", vec![0xff]),
        ("seed_00_ff", vec![0, 255]),
        ("seed_zeros", vec![0; 16]),
        ("seed_ffs", vec![255; 16]),
        ("seed_ascii", b"0123456789".to_vec()),
        ("seed_text", b"ArrayVec TinyVec SliceVec push pop insert remove".to_vec()),
        ("seed_ramp", (0..=255u8).collect()),
        (
            "seed_alt",
            (0..64)
                .map(|i| if i % 2 == 0 { 0x00 } else { 0xff })
                .collect(),
        ),
        // 统一输入协议 = arbitrary::Unstructured：`arbitrary_len` 从**末尾**取长度字节，
        // 所以这里把长度放在最后（不是前缀）。
        ("seed_u_len0", vec![0]),
        ("seed_u_len1", vec![7, 1]),
        ("seed_u_len3", vec![1, 2, 3, 4, 5, 6, 3]),
        ("seed_u_len8", {
            let mut v: Vec<u8> = (0..24).map(|i| (i * 11) as u8).collect();
            v.push(8);
            v
        }),
        ("seed_u_len16", {
            let mut v: Vec<u8> = (0..48).map(|i| (i * 7) as u8).collect();
            v.push(16);
            v
        }),
    ];
    let mut n = 0;
    for (name, bytes) in seeds {
        let p = dir.join(name);
        if !p.is_file() && std::fs::write(&p, &bytes).is_ok() {
            n += 1;
        }
    }
    n
}

fn ensure_dictionary(src: &Path, root: &Path) -> Option<PathBuf> {
    let dir = root.join("dictionary");
    let path = dir.join("tokens.dict");
    if path.is_file() {
        return Some(path);
    }
    let mut toks = BTreeSet::new();
    let base = if src.join("src").is_dir() {
        src.join("src")
    } else {
        src.to_path_buf()
    };
    collect(&base, &mut toks);
    if toks.is_empty() {
        return None;
    }
    let mut body = String::new();
    for t in toks.iter().take(256) {
        body.push('"');
        for c in t.chars() {
            match c {
                '\\' => body.push_str("\\\\"),
                '"' => body.push_str("\\\""),
                _ => body.push(c),
            }
        }
        body.push_str("\"\n");
    }
    let _ = std::fs::create_dir_all(&dir);
    std::fs::write(&path, body).ok()?;
    Some(path)
}

fn collect(dir: &Path, out: &mut BTreeSet<String>) {
    let Ok(it) = std::fs::read_dir(dir) else {
        return;
    };
    for e in it.flatten() {
        let p = e.path();
        if p.is_dir() {
            let name = p
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_default();
            if matches!(name.as_str(), "target" | ".git" | "tests" | "benches") {
                continue;
            }
            collect(&p, out);
        } else if p.extension().map(|x| x == "rs").unwrap_or(false) {
            if let Ok(text) = std::fs::read_to_string(&p) {
                scan(&text, out);
            }
        }
    }
}

fn scan(text: &str, out: &mut BTreeSet<String>) {
    for line in text.lines() {
        let t = line.trim();
        if let Some(rest) = t.strip_prefix("pub fn ") {
            if let Some(name) = rest.split(['(', '<']).next() {
                if (3..=24).contains(&name.len())
                    && name
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || c == '_')
                {
                    out.insert(name.to_string());
                }
            }
        }
        // 简单字面量扫描（不处理跨行）；只收可打印 ASCII，保证 dict 文件合法。
        let parts: Vec<&str> = line.split('"').collect();
        for lit in parts.iter().skip(1).step_by(2) {
            let s = lit.trim();
            if (3..=32).contains(&s.len()) && s.chars().all(|c| c.is_ascii_graphic() || c == ' ') {
                out.insert(s.to_string());
            }
        }
    }
}

/// 逐 harness 验证种子的结果。`matrix[id]` 只含该 harness 实际 exit=0 的种子。
#[derive(Debug, Clone, Default)]
pub struct SeedAcceptance {
    pub matrix: std::collections::BTreeMap<String, Vec<String>>,
    pub total: usize,
    pub usable: usize,
}

/// 逐 harness 验证 `seeds/` 下的普通文件，得到 seed × harness 矩阵。
///
/// 这个函数**不含 LLM**：SeedAgent 生成的种子与确定性种子走同一套验证，
/// `ff campaign-set` 与 `agent-round` 也因此不会再出现两套口径（M4）。
pub async fn accept_seeds(
    runner: &dyn crate::tool::CommandRunner,
    seeds_dir: &Path,
    bins: &[(String, PathBuf)],
) -> SeedAcceptance {
    let mut out = SeedAcceptance::default();
    if bins.is_empty() {
        return out;
    }
    let Ok(it) = std::fs::read_dir(seeds_dir) else {
        return out;
    };
    for e in it.flatten() {
        let path = e.path();
        if !path.is_file() {
            continue;
        }
        let name = e.file_name().to_string_lossy().to_string();
        if name == "accepted.json" || name.ends_with(".tmp") {
            continue;
        }
        out.total += 1;
        let mut any = false;
        for (id, bin) in bins {
            let spec = crate::tool::ShellSpec {
                command: format!("'{}' '{}' 2>&1", bin.display(), path.display()),
                cwd: bin.parent().unwrap_or(Path::new(".")).to_path_buf(),
                timeout: std::time::Duration::from_secs(10),
            };
            if let Ok(o) = runner.run(&spec).await {
                if o.status == 0 {
                    out.matrix.entry(id.clone()).or_default().push(name.clone());
                    any = true;
                }
            }
        }
        if any {
            out.usable += 1;
        }
    }
    out
}

/// 原子写 `seeds/accepted.json`（tmp + rename），避免截断 JSON 被下一轮当成"无种子"。
pub fn write_accepted(
    seeds_dir: &Path,
    matrix: &std::collections::BTreeMap<String, Vec<String>>,
) -> Result<(), String> {
    let _ = std::fs::create_dir_all(seeds_dir);
    let path = seeds_dir.join("accepted.json");
    let tmp = seeds_dir.join("accepted.json.tmp");
    let body = serde_json::to_vec_pretty(matrix).map_err(|e| e.to_string())?;
    std::fs::write(&tmp, body).map_err(|e| e.to_string())?;
    std::fs::rename(&tmp, &path).map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seeds_are_written_once_and_dictionary_comes_from_source() {
        let d = std::env::temp_dir().join(format!("ff-seed-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join("src")).expect("dir");
        std::fs::write(
            d.join("src/lib.rs"),
            "/// Panics if full.\npub fn try_push(x: u8) {}\nconst MSG: &str = \"capacity overflow\";\n",
        )
        .expect("write src");

        let (n, dict) = ensure(&d, &d);
        assert!(n >= 5, "应写入通用种子，实际 {n}");
        let dict = dict.expect("字典应生成");
        let body = std::fs::read_to_string(&dict).expect("read dict");
        assert!(body.contains("\"try_push\""), "{body}");
        assert!(body.contains("\"capacity overflow\""), "{body}");

        // 幂等：第二次不应重复写入
        let (n2, _) = ensure(&d, &d);
        assert_eq!(n2, 0);
        let _ = std::fs::remove_dir_all(&d);
    }
}
