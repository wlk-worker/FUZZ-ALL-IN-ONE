//! 从仓库自己的历史文档里提取"脆弱区"，注入 Manager 的轮次目标。
//!
//! 动因：轮次目标原来是硬编码的通用文案，Harness agent 只能平均地扫所有 API。
//! 但库的 `NEWS` / `ChangeLog` / `SECURITY.md` 里通常已经写明了历史漏洞落在哪：
//!
//! ```text
//! CVE-2026-40386: An unsigned integer underflow in Fuji and Olympus makernote handling
//! CVE-2026-40385: An unsigned integer overflow on 32bit systems in Nikon makernote handling
//! ```
//!
//! 这一步是**机械可提取**的，不该每次换目标都靠人手写方向。提取结果只作为
//! 提示注入，不改变任何门控——判断漏洞真假仍然只看 sanitizer 证据。

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// 按优先级查找的历史文档名。
const HISTORY_FILES: &[&str] = &["NEWS", "NEWS.md", "ChangeLog", "CHANGELOG.md", "SECURITY.md"];

/// 注入时最多列几条 CVE。
const MAX_CVES: usize = 4;
/// 最多推荐几个源码文件。
const MAX_FILES: usize = 6;
/// 关键词最少长度（太短的词没有区分度）。
const MIN_KEYWORD_LEN: usize = 6;
/// 扫源码的总字节上限，防止在大目标上拖慢启动。
const MAX_SCAN_BYTES: u64 = 8 * 1024 * 1024;

/// 从历史文档里提出来的脆弱区。
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Focus {
    /// (CVE 编号, 描述)，按文档出现顺序（NEWS 一般新的在前）。
    pub cves: Vec<(String, String)>,
    /// 从描述里提出的、且在源码中真实出现过的词。
    pub keywords: Vec<String>,
    /// (相对路径, 命中次数)，按命中次数降序。
    pub files: Vec<(PathBuf, usize)>,
}

/// 读历史文档、提 CVE、映射到源码文件。没有历史记录时返回 `None`
/// （调用方退回原来的通用轮次目标）。
pub fn derive(src_root: &Path) -> Option<Focus> {
    let mut text = String::new();
    for name in HISTORY_FILES {
        if let Ok(t) = std::fs::read_to_string(src_root.join(name)) {
            text.push_str(&t);
            text.push('\n');
        }
    }
    let cves = extract_cves(&text);
    if cves.is_empty() {
        return None;
    }
    let keywords = extract_keywords(&cves);
    let files = match_sources(src_root, &keywords);
    Some(Focus { cves, keywords, files })
}

/// 从任意文本里提 `CVE-<年>-<号>: <描述>`。纯函数，便于单测。
pub fn extract_cves(text: &str) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = Vec::new();
    for line in text.lines() {
        let Some(pos) = line.find("CVE-") else {
            continue;
        };
        let tail = &line[pos..];
        // id 到冒号或空白为止
        let id_end = tail
            .find(|c: char| c == ':' || c.is_whitespace())
            .unwrap_or(tail.len());
        let raw = &tail[..id_end];
        let parts: Vec<&str> = raw.split('-').collect();
        if parts.len() != 3 || parts[0] != "CVE" {
            continue;
        }
        let (year, num) = (parts[1], parts[2]);
        if year.len() != 4 || !year.chars().all(|c| c.is_ascii_digit()) {
            continue;
        }
        if num.len() < 4 || !num.chars().all(|c| c.is_ascii_digit()) {
            continue;
        }
        let desc = tail[id_end..]
            .trim_start_matches([':', '-', ' ', '\t'])
            .trim();
        if desc.len() < 8 {
            continue;
        }
        let id = format!("CVE-{year}-{num}");
        if out.iter().any(|(i, _)| *i == id) {
            continue;
        }
        out.push((id, desc.chars().take(180).collect()));
        if out.len() >= MAX_CVES {
            break;
        }
    }
    out
}

/// 从 CVE 描述里提关键词（小写、够长、有区分度）。
fn extract_keywords(cves: &[(String, String)]) -> Vec<String> {
    const STOP: &[&str] = &[
        "security", "vulnerability", "vulnerabilities", "attacker", "attackers", "remote",
        "buffer", "overflow", "underflow", "integer", "unsigned", "signed", "memory", "could",
        "allow", "allows", "caused", "causes", "which", "there", "these", "those", "fixed",
        "before", "through", "version", "handling", "parsing", "processes", "processing",
        "systems", "system", "service", "denial", "crash", "crashes", "leading", "possibly",
        "potentially", "arbitrary", "information", "disclosure", "execution", "malicious",
        "crafted", "invalid", "untrusted", "support", "supports", "functional",
    ];
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    for (_, desc) in cves {
        for w in desc
            .split(|c: char| !c.is_ascii_alphanumeric())
            .map(|w| w.to_ascii_lowercase())
            .filter(|w| w.len() >= MIN_KEYWORD_LEN && w.chars().all(|c| c.is_ascii_alphabetic()))
        {
            if STOP.contains(&w.as_str()) {
                continue;
            }
            *counts.entry(w).or_insert(0) += 1;
        }
    }
    let mut v: Vec<(String, usize)> = counts.into_iter().collect();
    v.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    v.into_iter().take(3).map(|(k, _)| k).collect()
}

/// 在源码里找关键词出现在哪些文件。按命中次数排序，最多 `MAX_FILES` 个。
fn match_sources(src_root: &Path, keywords: &[String]) -> Vec<(PathBuf, usize)> {
    if keywords.is_empty() {
        return Vec::new();
    }
    let mut hits: Vec<(PathBuf, usize)> = Vec::new();
    let mut budget = MAX_SCAN_BYTES;
    let mut stack: Vec<PathBuf> = vec![src_root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        if budget == 0 {
            break;
        }
        let Ok(rd) = std::fs::read_dir(&dir) else { continue };
        for entry in rd.flatten() {
            let p = entry.path();
            let name = entry.file_name();
            let name = name.to_string_lossy();
            if name.starts_with('.') {
                continue;
            }
            if p.is_dir() {
                if matches!(name.as_ref(), "test" | "tests" | "doc" | "docs" | "po" | "contrib") {
                    continue;
                }
                stack.push(p);
                continue;
            }
            let ext = p.extension().and_then(|e| e.to_str()).unwrap_or("");
            if !matches!(ext, "c" | "h" | "cc" | "cpp" | "hpp") {
                continue;
            }
            let Ok(meta) = entry.metadata() else { continue };
            if meta.len() > budget {
                continue;
            }
            let Ok(body) = std::fs::read_to_string(&p) else { continue };
            budget = budget.saturating_sub(meta.len());
            let lower = body.to_ascii_lowercase();
            let n: usize = keywords.iter().map(|k| lower.matches(k).count()).sum();
            if n > 0 {
                let rel = p
                    .strip_prefix(src_root)
                    .map(Path::to_path_buf)
                    .unwrap_or_else(|_| p.clone());
                hits.push((rel, n));
            }
        }
    }
    hits.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    hits.truncate(MAX_FILES);
    hits
}

/// 渲染成注入 Manager 目标里的一段文字。
pub fn render(f: &Focus) -> String {
    let mut out = String::from("## 历史脆弱区（从仓库文档自动提取，供派 harness 时参考）\n");
    out.push_str("来源：仓库文档里的 CVE 记录（最近几轮修复）\n");
    for (id, desc) in &f.cves {
        out.push_str(&format!("- `{id}`：{desc}\n"));
    }
    if !f.keywords.is_empty() {
        out.push_str(&format!("\n关键词：{}\n", f.keywords.join("、")));
    }
    if !f.files.is_empty() {
        out.push_str("\n命中源码（按出现次数）：\n");
        for (p, n) in &f.files {
            out.push_str(&format!("- `{}`（{n} 次）\n", p.display()));
        }
    }
    out.push_str(
        "\n用法：优先围绕这些文件暴露的公开 API 构造用例，而不是平均地扫全部 API。历史同类缺陷多为「整数溢出/下溢 → 越界读写」，所以重点变异长度与偏移类字段（offset / size / count / type）。\n",
    );
    out
}

/// 给日志用的一行摘要。
pub fn summarize(f: &Focus) -> String {
    format!(
        "cves={} keywords=[{}] files={}",
        f.cves.len(),
        f.keywords.join(","),
        f.files.len()
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    const LIBEXIF_NEWS: &str = "\
Version 0.6.26
* Security issues fixed:
  * CVE-2026-40386: An unsigned integer underflow in Fuji and Olympus makernote handling
  * CVE-2026-40385: An unsigned integer overflow on 32bit systems in Nikon makernote handling
  * CVE-2026-32775: A buffer overwrite via integer underflow in makernote handling

Version 0.6.25
  * CVE-2026-40386: duplicate mention should be ignored
";

    #[test]
    fn extract_cves_reads_id_and_description_and_dedupes() {
        let cves = extract_cves(LIBEXIF_NEWS);
        assert_eq!(cves.len(), 3, "{cves:?}");
        assert_eq!(cves[0].0, "CVE-2026-40386");
        assert!(cves[0].1.contains("makernote"), "{:?}", cves[0].1);
        assert_eq!(cves[1].0, "CVE-2026-40385");
        assert_eq!(cves[2].0, "CVE-2026-32775");
    }

    #[test]
    fn extract_cves_ignores_text_without_cve() {
        assert!(extract_cves("just a changelog\nnothing here").is_empty());
        assert!(extract_cves("CVE-2026-12: too short").is_empty());
    }

    #[test]
    fn keywords_drop_stopwords_and_keep_distinctive_terms() {
        let cves = extract_cves(LIBEXIF_NEWS);
        let kw = extract_keywords(&cves);
        assert!(kw.contains(&"makernote".to_string()), "{kw:?}");
        assert!(!kw.iter().any(|k| k == "unsigned"), "{kw:?}");
        assert!(!kw.iter().any(|k| k == "integer"), "{kw:?}");
    }

    #[test]
    fn derive_maps_keywords_to_real_source_files() {
        let dir = std::env::temp_dir().join(format!("ff_focus_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("src")).unwrap();
        std::fs::write(dir.join("NEWS"), LIBEXIF_NEWS).unwrap();
        std::fs::write(
            dir.join("src/exif-mnote-data-fuji.c"),
            "/* parse Fuji MakerNote */\nint fuji_makernote_parse(void){return 0;}\n",
        )
        .unwrap();
        std::fs::write(dir.join("src/unrelated.c"), "int foo(void){return 1;}\n").unwrap();

        let f = derive(&dir).expect("应当提取到 focus");
        assert!(f.keywords.contains(&"makernote".to_string()), "{:?}", f.keywords);
        assert!(
            f.files.iter().any(|(p, _)| p.ends_with("exif-mnote-data-fuji.c")),
            "{:?}",
            f.files
        );
        let text = render(&f);
        assert!(text.contains("CVE-2026-40386"), "{text}");
        assert!(text.contains("exif-mnote-data-fuji.c"), "{text}");

        let empty = dir.join("empty");
        std::fs::create_dir_all(&empty).unwrap();
        assert!(derive(&empty).is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 对着真实源码树跑一遍，人工看一眼提取结果：
    /// `FOCUS_PROBE_SRC=/path/to/src cargo test -p faio-agents focus_probe -- --ignored --nocapture`
    #[test]
    #[ignore]
    fn focus_probe_on_real_tree() {
        let Ok(src) = std::env::var("FOCUS_PROBE_SRC") else {
            return;
        };
        match derive(Path::new(&src)) {
            Some(f) => println!("\n{}\n[summary] {}", render(&f), summarize(&f)),
            None => println!("没有提取到历史 CVE（退回通用目标）"),
        }
    }

    #[test]
    fn summary_is_one_line() {
        let f = Focus {
            cves: vec![("CVE-2026-40386".into(), "x".into())],
            keywords: vec!["makernote".into()],
            files: vec![(PathBuf::from("src/a.c"), 3)],
        };
        let s = summarize(&f);
        assert!(s.contains("cves=1") && s.contains("makernote") && s.contains("files=1"), "{s}");
    }
}
