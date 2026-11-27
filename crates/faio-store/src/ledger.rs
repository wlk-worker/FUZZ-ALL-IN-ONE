//! 派生账本：`state/evidence.jsonl` 只 append，不参与 resume 语义。
//!
//! 视图可随时从 artifacts 重建；这里只提供追加、读取和按 signature 去重。

use faio_core::evidence::Evidence;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

pub fn ledger_path(root: &Path) -> PathBuf {
    root.join("state/evidence.jsonl")
}

/// append-only：任何模块只能 push，不能改旧行。
pub fn append(root: &Path, ev: &Evidence) -> std::io::Result<()> {
    use std::io::Write;
    let path = ledger_path(root);
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let mut f = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)?;
    writeln!(f, "{}", serde_json::to_string(ev).unwrap_or_default())
}

pub fn read_all(root: &Path) -> Vec<Evidence> {
    std::fs::read_to_string(ledger_path(root))
        .map(|t| {
            t.lines()
                .filter_map(|l| serde_json::from_str::<Evidence>(l).ok())
                .collect()
        })
        .unwrap_or_default()
}

/// 归一化 crash signature（sanitizer/类型/top3 frame），用于去重。
pub fn crash_signature(parts: &[&str]) -> String {
    parts
        .iter()
        .map(|p| p.trim().replace('\\', "/"))
        .collect::<Vec<_>>()
        .join("|")
}

/// 按 signature 去重，保留第一次出现的顺序。
pub fn dedupe_by_signature<'a>(
    items: impl IntoIterator<Item = (&'a str, &'a str)>,
) -> Vec<(String, String)> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for (sig, id) in items {
        if seen.insert(sig.to_string()) {
            out.push((sig.to_string(), id.to_string()));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use faio_core::evidence::{EvidenceKind, EvidenceScope};

    #[test]
    fn append_and_read_roundtrip() {
        let root = std::env::temp_dir().join(format!("ff-ledger-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).expect("root");
        let ev = Evidence::new(
            "e1",
            EvidenceKind::CoverageDelta,
            EvidenceScope::Target("t".into()),
            "coverage/profile.json",
            serde_json::json!({"new_sites": 2}),
            1,
        );
        append(&root, &ev).expect("append");
        let all = read_all(&root);
        assert_eq!(all.len(), 1);
        assert_eq!(all[0].id, "e1");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn signature_dedupe_keeps_first() {
        let got = dedupe_by_signature(vec![("sig-a", "1"), ("sig-a", "2"), ("sig-b", "3")]);
        assert_eq!(got, vec![("sig-a".into(), "1".into()), ("sig-b".into(), "3".into())]);
    }
}
