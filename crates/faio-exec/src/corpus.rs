//! corpus 快照与 artifact 扫描。
//!
//! `union_new_units` 是判断"实例开多了没"的核心指标，所以它必须落在
//! **真实文件内容**上，而不是各实例自己报的 `new_units` 之和。
//!
//! 做法：跑之前给 corpus 目录做一次内容 hash 快照，跑完之后再做一次，
//! 差集大小就是本轮真实新增的 去重后 unit 数。

use faio_core::{CrashArtifact, FuzzForgeError, InstanceId};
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

/// libFuzzer artifact 文件名前缀的语义。
///
/// | 前缀 | 含义 | 是否 finding |
/// |---|---|---|
/// | `crash-*` | 真崩溃（signal / abort） | 是 |
/// | `leak-*` | LSan 泄漏 | 是（路径保留前缀，便于 triage 区分） |
/// | `oom-*` | 内存超限被杀 | **否**（资源问题，不是崩溃） |
/// | `timeout-*` | 单输入超时 | 否（计入 `FuzzRunReport::timeouts`） |
/// | 其他（如 `slow-unit-*`） | 未知/非崩溃产物 | 否 |
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArtifactKind {
    /// `crash-*`：真崩溃。
    Crash,
    /// `leak-*`：内存泄漏，也是 finding。
    Leak,
    /// `oom-*`：内存超限被杀。
    Oom,
    /// `timeout-*`：单输入超时。
    Timeout,
    /// 未知前缀（例如 `slow-unit-*`）：不算 finding。
    Other,
}

impl ArtifactKind {
    /// 按文件名前缀判定 artifact 语义。
    pub fn of(path: &Path) -> Self {
        let name = path.file_name().and_then(|name| name.to_str()).unwrap_or("");
        if name.starts_with("crash-") {
            Self::Crash
        } else if name.starts_with("leak-") {
            Self::Leak
        } else if name.starts_with("oom-") {
            Self::Oom
        } else if name.starts_with("timeout-") {
            Self::Timeout
        } else {
            Self::Other
        }
    }

    /// 是否算"发现"：只有真崩溃与泄漏算。
    pub fn is_finding(self) -> bool {
        matches!(self, Self::Crash | Self::Leak)
    }
}

/// 一个实例 artifact 目录的分类结果。
///
/// 关键约束：`crashes` **只**包含 `crash-*` / `leak-*`。`oom-*` 与 `timeout-*`
/// 各自单列，绝不能混进崩溃计数——把 OOM 当 crash 上报会直接污染实验结论。
#[derive(Debug, Clone, Default)]
pub struct InstanceArtifacts {
    /// `crash-*` + `leak-*`（finding）。
    pub crashes: Vec<CrashArtifact>,
    /// `oom-*`。
    pub oom: Vec<CrashArtifact>,
    /// `timeout-*`。
    pub timeouts: Vec<CrashArtifact>,
    /// 未知前缀（`slow-unit-*` 等），不参与 finding / 超时统计。
    pub other: Vec<CrashArtifact>,
}

impl InstanceArtifacts {
    /// 四类都为空。
    pub fn is_empty(&self) -> bool {
        self.crashes.is_empty()
            && self.oom.is_empty()
            && self.timeouts.is_empty()
            && self.other.is_empty()
    }

    /// 所有 artifact 路径（分类前）。
    pub fn all_paths(&self) -> impl Iterator<Item = &Path> {
        self.crashes
            .iter()
            .chain(&self.oom)
            .chain(&self.timeouts)
            .chain(&self.other)
            .map(|artifact| artifact.path.as_path())
    }

    /// 丢掉 `existing` 里已经存在的文件（重试复用时只保留本轮新产物）。
    pub fn retain_not_in(&mut self, existing: &HashSet<PathBuf>) {
        self.crashes.retain(|artifact| !existing.contains(&artifact.path));
        self.oom.retain(|artifact| !existing.contains(&artifact.path));
        self.timeouts
            .retain(|artifact| !existing.contains(&artifact.path));
        self.other.retain(|artifact| !existing.contains(&artifact.path));
    }

    fn push(&mut self, artifact: CrashArtifact) {
        match ArtifactKind::of(&artifact.path) {
            ArtifactKind::Crash | ArtifactKind::Leak => self.crashes.push(artifact),
            ArtifactKind::Oom => self.oom.push(artifact),
            ArtifactKind::Timeout => self.timeouts.push(artifact),
            ArtifactKind::Other => self.other.push(artifact),
        }
    }
}

/// 扫描一个实例的 artifact 目录，**按文件名前缀分类**。
///
/// `stack_hash` 本轮留 `None`（归因在 triage 阶段做）。
pub fn collect_artifacts(
    dir: &Path,
    instance: &InstanceId,
) -> Result<InstanceArtifacts, FuzzForgeError> {
    let mut files = Vec::new();
    if dir.exists() {
        walk_files(dir, 0, &mut files)?;
    }
    files.sort();
    let mut artifacts = InstanceArtifacts::default();
    for path in files {
        artifacts.push(CrashArtifact {
            path,
            instance: instance.clone(),
            stack_hash: None,
        });
    }
    Ok(artifacts)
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

        assert_eq!(artifacts.crashes.len(), 2);
        assert!(artifacts.crashes[0].path.ends_with("crash-a"));
        assert!(artifacts.crashes.iter().all(|a| a.stack_hash.is_none()));
        assert!(artifacts.crashes.iter().all(|a| a.instance == instance));
        assert!(artifacts.oom.is_empty());
        assert!(artifacts.timeouts.is_empty());
        assert!(artifacts.other.is_empty());
    }

    #[test]
    fn artifacts_are_classified_by_prefix() {
        let dir = TestDir::new("corpus-kinds");
        let instance = InstanceId::new("target-a-00");
        std::fs::write(dir.join("crash-aaa"), b"c").unwrap();
        std::fs::write(dir.join("oom-bbb"), b"o").unwrap();
        std::fs::write(dir.join("timeout-ccc"), b"t").unwrap();
        std::fs::write(dir.join("leak-ddd"), b"l").unwrap();

        let artifacts = collect_artifacts(dir.path(), &instance).unwrap();

        // crash-* 与 leak-* 才是 finding；oom-* / timeout-* 绝不能混进来。
        let crash_names: Vec<&str> = artifacts
            .crashes
            .iter()
            .filter_map(|a| a.path.file_name().and_then(|n| n.to_str()))
            .collect();
        assert_eq!(crash_names, vec!["crash-aaa", "leak-ddd"]);

        assert_eq!(artifacts.oom.len(), 1);
        assert!(artifacts.oom[0].path.ends_with("oom-bbb"));
        assert_eq!(artifacts.timeouts.len(), 1);
        assert!(artifacts.timeouts[0].path.ends_with("timeout-ccc"));
        assert!(artifacts.other.is_empty());

        // 前缀必须保留在路径里，triage 才能区分 crash 与 leak。
        assert!(artifacts.crashes[1].path.to_string_lossy().contains("leak-"));

        // 分类谓词本身。
        assert_eq!(ArtifactKind::of(&dir.join("crash-x")), ArtifactKind::Crash);
        assert_eq!(ArtifactKind::of(&dir.join("leak-x")), ArtifactKind::Leak);
        assert_eq!(ArtifactKind::of(&dir.join("oom-x")), ArtifactKind::Oom);
        assert_eq!(ArtifactKind::of(&dir.join("timeout-x")), ArtifactKind::Timeout);
        assert_eq!(
            ArtifactKind::of(&dir.join("slow-unit-x")),
            ArtifactKind::Other
        );
        assert!(ArtifactKind::Crash.is_finding());
        assert!(ArtifactKind::Leak.is_finding());
        assert!(!ArtifactKind::Oom.is_finding());
        assert!(!ArtifactKind::Timeout.is_finding());
        assert!(!ArtifactKind::Other.is_finding());
    }

    #[test]
    fn retain_not_in_drops_previous_files() {
        let dir = TestDir::new("corpus-retain");
        let instance = InstanceId::new("target-a-00");
        std::fs::write(dir.join("crash-old"), b"old").unwrap();
        std::fs::write(dir.join("oom-old"), b"old").unwrap();
        std::fs::write(dir.join("crash-new"), b"new").unwrap();

        let mut artifacts = collect_artifacts(dir.path(), &instance).unwrap();
        let previous: HashSet<PathBuf> = [
            dir.join("crash-old"),
            dir.join("oom-old"),
        ]
        .into_iter()
        .collect();
        artifacts.retain_not_in(&previous);

        assert_eq!(artifacts.crashes.len(), 1);
        assert!(artifacts.crashes[0].path.ends_with("crash-new"));
        assert!(artifacts.oom.is_empty());
    }
}
