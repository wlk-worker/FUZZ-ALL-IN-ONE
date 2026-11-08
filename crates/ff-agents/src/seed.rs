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
    // canonical 协议 v1：每 3 字节一条记录 (code, a, b)，所有 harness 共用。
    fn rec(out: &mut Vec<u8>, code: u8, a: u8, b: u8) {
        out.extend_from_slice(&[code, a, b]);
    }
    fn push_n(n: usize, b: u8) -> Vec<u8> {
        let mut v = Vec::with_capacity(n * 3);
        for i in 0..n {
            rec(&mut v, 0, 0, b.wrapping_add(i as u8));
        }
        v
    }
    let mut seeds: Vec<(String, Vec<u8>)> = Vec::new();
    // 每种 op 单独一条，先保证 code 全覆盖
    for code in 0u8..16 {
        let mut v = Vec::new();
        rec(&mut v, code, 0, 1);
        seeds.push((format!("seed_op_{code:02}"), v));
    }
    seeds.push(("seed_ops_empty".to_string(), Vec::new()));
    seeds.push(("seed_ops_push8".to_string(), push_n(9, 1)));
    seeds.push(("seed_ops_push32".to_string(), push_n(33, 7)));
    let mut v = push_n(3, 1);
    rec(&mut v, 2, 3, 9);
    rec(&mut v, 2, 0, 5);
    seeds.push(("seed_ops_insert".to_string(), v));
    let mut v = push_n(3, 1);
    rec(&mut v, 3, 0, 0);
    rec(&mut v, 3, 2, 0);
    seeds.push(("seed_ops_remove".to_string(), v));
    let mut v = push_n(5, 1);
    rec(&mut v, 10, 1, 4);
    rec(&mut v, 10, 4, 2);
    seeds.push(("seed_ops_drain".to_string(), v));
    let mut v = push_n(4, 1);
    rec(&mut v, 11, 0, 2);
    rec(&mut v, 11, 3, 4);
    seeds.push(("seed_ops_splice".to_string(), v));
    let mut v = push_n(6, 1);
    rec(&mut v, 9, 0, 0);
    rec(&mut v, 9, 0, 7);
    seeds.push(("seed_ops_retain".to_string(), v));
    let mut v = push_n(5, 1);
    rec(&mut v, 4, 1, 0);
    rec(&mut v, 4, 4, 0);
    seeds.push(("seed_ops_truncate".to_string(), v));
    let mut v = push_n(4, 1);
    rec(&mut v, 8, 0, 0);
    rec(&mut v, 14, 0, 0);
    rec(&mut v, 15, 0, 0);
    seeds.push(("seed_ops_swap_sort_rev".to_string(), v));
    let mut v = Vec::new();
    for i in 0..24u8 {
        rec(&mut v, i % 16, i, i.wrapping_mul(7));
    }
    seeds.push(("seed_ops_mixed".to_string(), v));
    let mut n = 0;
    for (name, bytes) in seeds {
        let p = dir.join(name);
        if !p.is_file() && std::fs::write(&p, &bytes).is_ok() {
            n += 1;
        }
    }
    n
}

/// `seeds/` 下所有普通种子文件名（不含 accepted.json / 临时文件），按名字排序。
pub fn seed_names(dir: &Path) -> Vec<String> {
    let mut out = Vec::new();
    if let Ok(it) = std::fs::read_dir(dir) {
        for e in it.flatten() {
            let name = e.file_name().to_string_lossy().to_string();
            if name == "accepted.json" || name.ends_with(".tmp") || !e.path().is_file() {
                continue;
            }
            out.push(name);
        }
    }
    out.sort();
    out
}

/// 把指定的种子文件复制进 `dst`（同名已存在则跳过）。返回新复制数量。
pub fn copy_seed_files(dir: &Path, names: &[String], dst: &Path) -> u64 {
    let _ = std::fs::create_dir_all(dst);
    let mut n = 0;
    for name in names {
        let src = dir.join(name);
        if !src.is_file() {
            continue;
        }
        let to = dst.join(name);
        if to.exists() {
            continue;
        }
        if std::fs::copy(&src, &to).is_ok() {
            n += 1;
        }
    }
    n
}

/// 把 `src` 目录里的语料并入 `dst`（按文件名去重）。返回新增数量。
///
/// canonical 协议下所有 harness 的输入语义一致，语料可以跨 harness 合并；
/// 这取代了旧的全局 `corpus_merged`（那时协议不一致，并集是污染源）。
pub fn merge_corpus(src: &Path, dst: &Path) -> u64 {
    let _ = std::fs::create_dir_all(dst);
    let mut n = 0;
    if let Ok(it) = std::fs::read_dir(src) {
        for e in it.flatten() {
            let p = e.path();
            if !p.is_file() {
                continue;
            }
            if let Some(name) = p.file_name() {
                let to = dst.join(name);
                if to.exists() {
                    continue;
                }
                if std::fs::copy(&p, &to).is_ok() {
                    n += 1;
                }
            }
        }
    }
    n
}

/// 共享语料目录（跨 harness / 跨轮）。
pub fn shared_corpus_dir(root: &Path) -> PathBuf {
    // campaign 的轮目录是 <base>/rN：共享池必须放在 <base>/corpus_shared，
    // 否则 build_plans（轮首）读的目录和 run_campaign_set（轮末）写的目录不是同一个，
    // 跨轮共享就是死代码。
    let is_round = root
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .map(|n| {
            n.strip_prefix('r')
                .map(|r| !r.is_empty() && r.chars().all(|c| c.is_ascii_digit()))
                .unwrap_or(false)
        })
        .unwrap_or(false);
    if is_round {
        root.parent().unwrap_or(root).join("corpus_shared")
    } else {
        root.join("corpus_shared")
    }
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
    #[test]
    fn canonical_seeds_are_three_byte_records_and_merge_is_idempotent() {
        let d = std::env::temp_dir().join(format!("ff-seed-canon-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).expect("dir");
        ensure(&d, &d);
        let seeds_dir = d.join("seeds");
        let names = seed_names(&seeds_dir);
        assert!(names.len() >= 16, "canonical 种子不足: {names:?}");
        for n in &names {
            let bytes = std::fs::read(seeds_dir.join(n)).expect("read seed");
            assert_eq!(bytes.len() % 3, 0, "种子必须是 3 字节记录的整数倍: {n}");
        }
        for code in 0..16 {
            assert!(names.iter().any(|n| n == &format!("seed_op_{code:02}")));
        }
        let src = &seeds_dir;
        let dst = d.join("corpus_shared");
        assert_eq!(merge_corpus(&src, &dst), names.len() as u64);
        assert_eq!(merge_corpus(&src, &dst), 0, "重复合并必须幂等");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn shared_corpus_lives_at_base_for_round_dirs() {
        let base = std::path::Path::new("/tmp/ff-base");
        assert_eq!(
            shared_corpus_dir(&base.join("r2")),
            base.join("corpus_shared")
        );
        assert_eq!(
            shared_corpus_dir(&base.join("out")),
            base.join("out").join("corpus_shared")
        );
    }

}
