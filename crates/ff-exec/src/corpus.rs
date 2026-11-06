//! corpus 快照与 artifact 扫描。
//!
//! `union_new_units` 是判断"实例开多了没"的核心指标，所以它必须落在
//! **真实文件内容**上，而不是各实例自己报的 `new_units` 之和。
//!
//! 做法：跑之前给 corpus 目录做一次内容 hash 快照，跑完之后再做一次，
//! 差集大小就是本轮真实新增的 去重后 unit 数。

use ff_core::{CrashArtifact, FuzzForgeError, InstanceId};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::path::{Path, PathBuf};

/// 目录递归的最大深度（libFuzzer 的 corpus / artifact 都是平的，深度只是防御）。
const MAX_DEPTH: usize = 4;

/// 单个文件的内容指纹（SHA-256 十六进制）。
pub fn file_content_hash(path: &Path) -> Result<String, FuzzForgeError> {
    let bytes = std::fs::read(path).map_err(|error| FuzzForgeError::io(path, error))?;
    Ok(hex::encode(Sha256::digest(&bytes)))
}

/// 给目录下所有普通文件做内容 hash 快照（不跟随符号链接）。
pub fn corpus_hashes(dir: &Path) -> Result<HashSet<String>, FuzzForgeError> {
    let mut hashes = HashSet::new();
    if !dir.exists() {
        return Ok(hashes);
    }
    let mut files = Vec::new();
    walk_files(dir, 0, &mut files)?;
    for file in files {
        hashes.insert(file_content_hash(&file)?);
    }
    Ok(hashes)
}

/// `after` 里有多少个 hash 是 `before` 里没有的 —— 本轮真实新增的 unit 数。
pub fn new_hashes_since(before: &HashSet<String>, after: &HashSet<String>) -> u64 {
    after.difference(before).count() as u64
}

/// 扫描一个实例的 artifact 目录，产出 crash artifact 列表。
///
/// `stack_hash` 本轮留 `None`（归因在 triage 阶段做）。
pub fn collect_artifacts(
    dir: &Path,
    instance: &InstanceId,
) -> Result<Vec<CrashArtifact>, FuzzForgeError> {
    let mut files = Vec::new();
    if dir.exists() {
        walk_files(dir, 0, &mut files)?;
    }
    files.sort();
    Ok(files
        .into_iter()
        .map(|path| CrashArtifact {
            path,
            instance: instance.clone(),
            stack_hash: None,
        })
        .collect())
}

fn walk_files(dir: &Path, depth: usize, out: &mut Vec<PathBuf>) -> Result<(), FuzzForgeError> {
    if depth > MAX_DEPTH {
        return Ok(());
    }
    let entries = std::fs::read_dir(dir).map_err(|error| FuzzForgeError::io(dir, error))?;
    for entry in entries {
        let entry = entry.map_err(|error| FuzzForgeError::io(dir, error))?;
        let path = entry.path();
        let file_type = entry
            .file_type()
            .map_err(|error| FuzzForgeError::io(&path, error))?;
        if file_type.is_dir() {
            walk_files(&path, depth + 1, out)?;
        } else if file_type.is_file() {
            out.push(path);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::TestDir;

    #[test]
    fn duplicate_content_counts_once() {
        let dir = TestDir::new("corpus-dedup");
        let corpus = dir.join("corpus");
        std::fs::create_dir_all(&corpus).unwrap();
        std::fs::write(corpus.join("a"), b"same-content").unwrap();
        std::fs::write(corpus.join("b"), b"same-content").unwrap();
        std::fs::write(corpus.join("c"), b"other-content").unwrap();

        let hashes = corpus_hashes(&corpus).unwrap();

        // 内容相同、文件名不同：只算一个 unit。
        assert_eq!(hashes.len(), 2);
    }

    #[test]
    fn new_hashes_since_only_counts_delta() {
        let dir = TestDir::new("corpus-delta");
        let before_dir = dir.join("before");
        let after_dir = dir.join("after");
        std::fs::create_dir_all(&before_dir).unwrap();
        std::fs::create_dir_all(&after_dir).unwrap();
        std::fs::write(before_dir.join("old"), b"old").unwrap();
        std::fs::write(after_dir.join("old"), b"old").unwrap();
        std::fs::write(after_dir.join("new"), b"new").unwrap();
        std::fs::write(after_dir.join("new-dup"), b"new").unwrap();

        let before = corpus_hashes(&before_dir).unwrap();
        let after = corpus_hashes(&after_dir).unwrap();

        assert_eq!(new_hashes_since(&before, &after), 1);
    }

    #[test]
    fn artifacts_are_sorted_with_instance_and_no_stack_hash() {
        let dir = TestDir::new("corpus-artifacts");
        let instance = InstanceId::new("target-a-00");
        std::fs::write(dir.join("crash-b"), b"b").unwrap();
        std::fs::write(dir.join("crash-a"), b"a").unwrap();

        let artifacts = collect_artifacts(dir.path(), &instance).unwrap();

        assert_eq!(artifacts.len(), 2);
        assert!(artifacts[0].path.ends_with("crash-a"));
        assert!(artifacts.iter().all(|a| a.stack_hash.is_none()));
        assert!(artifacts.iter().all(|a| a.instance == instance));
    }
}
