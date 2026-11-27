//! run 状态目录的读写入口：[`RunStore`] 与单轮句柄 [`RoundDir`]。

use crate::atomic::{atomic_write, atomic_write_json, sync_dir};
use crate::events::{self, Event};
use crate::resume::{self, ResumeReport, RoundScan, RunIndex};
use faio_core::error::{FuzzForgeError, Result};
use faio_core::ids::{CrateId, RoundId};
use faio_core::state::{layout, RoundState, RunManifest};
use serde::de::DeserializeOwned;
use serde::Serialize;
use std::fs;
use std::path::{Component, Path, PathBuf};

use crate::CRATES_DIR;

/// 当前状态文件格式版本。`manifest.json` 与 `COMMIT` 都带这个字段。
pub const SCHEMA_VERSION: u32 = 1;

/// `COMMIT` 标记的内容。
///
/// 标记文件存在即代表该轮已完整提交；内容仅用于排障与 `status` 展示。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, serde::Deserialize)]
pub struct CommitInfo {
    /// 状态格式版本。
    pub schema_version: u32,
    /// 所属 crate。
    pub crate_id: CrateId,
    /// 轮次。
    pub round: RoundId,
    /// 提交时间（RFC 3339）。
    pub committed_at: String,
}

/// run 目录的根句柄。
///
/// `root` 对应计划书里的 `run/`，其下布局为：
///
/// ```text
/// run/
///   manifest.json
///   crates/<crate_id>/round-0001/{progress.json, events.jsonl, COMMIT, ...}
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunStore {
    root: PathBuf,
}

impl RunStore {
    /// 打开一个 run 目录（纯构造，不产生 I/O）。
    pub fn open(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    /// run 根目录。
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// `manifest.json` 的路径。
    pub fn manifest_path(&self) -> PathBuf {
        self.root.join(layout::MANIFEST)
    }

    /// `crates/` 目录。
    pub fn crates_root(&self) -> PathBuf {
        self.root.join(CRATES_DIR)
    }

    /// 某个 crate 的目录：`crates/<crate_id>/`。
    ///
    /// 这里不做 id 合法性校验（返回 `PathBuf` 无法失败）；真正的写入入口
    /// [`RunStore::begin_round`] 会校验。
    pub fn crate_root(&self, crate_id: &CrateId) -> PathBuf {
        self.crates_root().join(crate_id.as_str())
    }

    /// 创建 run 根目录与 `crates/` 目录（幂等）。
    pub fn create(&self) -> Result<()> {
        fs::create_dir_all(&self.root).map_err(|e| FuzzForgeError::io(&self.root, e))?;
        let crates_root = self.crates_root();
        fs::create_dir_all(&crates_root).map_err(|e| FuzzForgeError::io(&crates_root, e))?;
        sync_dir(&self.root)
    }

    /// 原子写 `manifest.json`。
    ///
    /// `schema_version` 以本 crate 的 [`SCHEMA_VERSION`] 为准（写入时覆盖调用方
    /// 传入的值），避免不同进程写出不一致的版本号。
    pub fn write_manifest(&self, manifest: &RunManifest) -> Result<()> {
        let mut current = manifest.clone();
        current.schema_version = SCHEMA_VERSION;
        atomic_write_json(&self.manifest_path(), &current)
    }

    /// 读 `manifest.json`。版本不受支持时返回 [`FuzzForgeError::State`]。
    pub fn read_manifest(&self) -> Result<RunManifest> {
        let path = self.manifest_path();
        let bytes = fs::read(&path).map_err(|e| FuzzForgeError::io(&path, e))?;
        let manifest: RunManifest = serde_json::from_slice(&bytes)?;
        if manifest.schema_version != SCHEMA_VERSION {
            return Err(FuzzForgeError::state(format!(
                "manifest.json 的 schema_version={} 不受支持（当前 {}）: {}",
                manifest.schema_version,
                SCHEMA_VERSION,
                path.display()
            )));
        }
        Ok(manifest)
    }

    /// 构造某一轮的句柄（纯路径计算）。
    pub fn round(&self, crate_id: &CrateId, round: RoundId) -> RoundDir {
        RoundDir::new(self.root.clone(), crate_id.clone(), round)
    }

    /// 开始一轮：必要时创建目录。
    ///
    /// - 该轮**已提交**：拒绝（防止 resume 语义被破坏）；
    /// - 该轮目录存在但没有 `COMMIT`：按"未完成"整目录删除后重建；
    /// - 返回的 [`RoundDir`] 上所有写入完成后，必须调用 [`RoundDir::commit`]。
    pub fn begin_round(&self, crate_id: &CrateId, round: RoundId) -> Result<RoundDir> {
        validate_crate_id(crate_id)?;
        if round.0 == 0 {
            return Err(FuzzForgeError::state("RoundId 从 1 开始，不能是 0"));
        }
        let dir = self.round(crate_id, round);
        if dir.is_committed() {
            return Err(FuzzForgeError::state(format!(
                "轮次 {} 已提交，拒绝重新开始",
                dir.path().display()
            )));
        }
        if dir.path().exists() {
            fs::remove_dir_all(dir.path())
                .map_err(|e| FuzzForgeError::io(dir.path(), e))?;
        }
        fs::create_dir_all(dir.path()).map_err(|e| FuzzForgeError::io(dir.path(), e))?;
        sync_dir(&self.crate_root(crate_id))?;
        Ok(dir)
    }

    /// 扫描某个 crate 的轮次目录。
    pub fn scan_rounds(&self, crate_id: &CrateId) -> Result<RoundScan> {
        resume::scan_rounds(&self.crate_root(crate_id))
    }

    /// 删除该 crate 下所有没有 `COMMIT` 的轮次目录，返回被删除的轮次。
    ///
    /// 幂等；目录不存在时返回空表。
    pub fn recover_incomplete(&self, crate_id: &CrateId) -> Result<Vec<RoundId>> {
        let scan = self.scan_rounds(crate_id)?;
        discard_rounds(&self.crate_root(crate_id), &scan.incomplete)?;
        Ok(scan.incomplete)
    }

    /// resume：丢弃未完成轮次，给出下一次该跑的轮次。
    ///
    /// 已提交的轮次原样保留；`next_round` 是最小的未提交轮次，因此中间缺轮会
    /// 被补上，而不是从最大轮次之后硬续。
    pub fn resume(&self, crate_id: &CrateId) -> Result<ResumeReport> {
        let scan = self.scan_rounds(crate_id)?;
        discard_rounds(&self.crate_root(crate_id), &scan.incomplete)?;
        Ok(ResumeReport {
            next_round: resume::first_missing_round(&scan.committed),
            committed: scan.committed,
            discarded: scan.incomplete,
        })
    }

    /// 从磁盘重建派生索引（不落盘，随时可重建）。
    pub fn rebuild_index(&self) -> Result<RunIndex> {
        resume::rebuild_index(&self.root)
    }

    /// 读取某一轮的 `progress.json`；不存在返回 `None`。
    pub fn read_progress(&self, crate_id: &CrateId, round: RoundId) -> Result<Option<RoundState>> {
        self.round(crate_id, round).read_progress()
    }

    /// 最新一个**已提交**轮次的 `(RoundId, RoundState)`。
    ///
    /// 供 `faio status` 使用；没有已提交轮次时返回 `None`。
    pub fn latest_progress(&self, crate_id: &CrateId) -> Result<Option<(RoundId, RoundState)>> {
        let scan = self.scan_rounds(crate_id)?;
        for round in scan.committed.iter().rev() {
            if let Some(state) = self.read_progress(crate_id, *round)? {
                return Ok(Some((*round, state)));
            }
        }
        Ok(None)
    }
}

/// 单个轮次目录的句柄。
///
/// 写入顺序约定：先写轮次产物（progress / events / signals / ...），**最后**
/// 调 [`RoundDir::commit`] 写 `COMMIT`。`COMMIT` 不允许通过普通写入接口写，
/// 避免顺序被绕过。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoundDir {
    store_root: PathBuf,
    crate_id: CrateId,
    round: RoundId,
    path: PathBuf,
}

impl RoundDir {
    pub(crate) fn new(store_root: PathBuf, crate_id: CrateId, round: RoundId) -> Self {
        let path = store_root
            .join(CRATES_DIR)
            .join(crate_id.as_str())
            .join(round.dir_name());
        Self {
            store_root,
            crate_id,
            round,
            path,
        }
    }

    /// 轮次目录路径。
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// 所属 run 根目录。
    pub fn store_root(&self) -> &Path {
        &self.store_root
    }

    /// 所属 crate。
    pub fn crate_id(&self) -> &CrateId {
        &self.crate_id
    }

    /// 轮次编号。
    pub fn round(&self) -> RoundId {
        self.round
    }

    /// `COMMIT` 标记的路径。
    pub fn commit_path(&self) -> PathBuf {
        self.path.join(layout::COMMIT_MARKER)
    }

    /// `progress.json` 的路径。
    pub fn progress_path(&self) -> PathBuf {
        self.path.join(layout::PROGRESS)
    }

    /// `events.jsonl` 的路径。
    pub fn events_path(&self) -> PathBuf {
        self.path.join(layout::EVENTS)
    }

    /// 某个固定子目录/文件的路径（传入 layout 常量，例如 `signals`）。
    pub fn child(&self, name: &str) -> PathBuf {
        self.path.join(name)
    }

    /// 某个 target 的 fuzzer 目录：`fuzzers/<target>/`。
    pub fn fuzzer_dir(&self, target: &str) -> PathBuf {
        layout::fuzzer_dir(&self.path, target)
    }

    /// 是否已提交（`COMMIT` 存在）。
    pub fn is_committed(&self) -> bool {
        self.commit_path().is_file()
    }

    /// 读取 `COMMIT` 内容；未提交返回 `None`。
    pub fn commit_info(&self) -> Result<Option<CommitInfo>> {
        let path = self.commit_path();
        match fs::read(&path) {
            Ok(bytes) => Ok(Some(serde_json::from_slice(&bytes)?)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(FuzzForgeError::io(&path, e)),
        }
    }

    /// 原子写一个轮次内文件。
    ///
    /// `rel` 必须是相对路径；禁止 `..`、绝对路径与 `COMMIT`。
    pub fn write_bytes(&self, rel: impl AsRef<Path>, bytes: &[u8]) -> Result<()> {
        let path = self.resolve(rel.as_ref())?;
        atomic_write(&path, bytes)
    }

    /// 原子写一个轮次内 JSON 文件。
    pub fn write_json<T>(&self, rel: impl AsRef<Path>, value: &T) -> Result<()>
    where
        T: Serialize + ?Sized,
    {
        let path = self.resolve(rel.as_ref())?;
        atomic_write_json(&path, value)
    }

    /// 读取轮次内 JSON 文件。
    pub fn read_json<T>(&self, rel: impl AsRef<Path>) -> Result<T>
    where
        T: DeserializeOwned,
    {
        let path = self.resolve(rel.as_ref())?;
        let bytes = fs::read(&path).map_err(|e| FuzzForgeError::io(&path, e))?;
        serde_json::from_slice(&bytes).map_err(FuzzForgeError::from)
    }

    /// 读取轮次内 JSON 文件；不存在返回 `None`。
    pub fn read_json_opt<T>(&self, rel: impl AsRef<Path>) -> Result<Option<T>>
    where
        T: DeserializeOwned,
    {
        let path = self.resolve(rel.as_ref())?;
        match fs::read(&path) {
            Ok(bytes) => Ok(Some(serde_json::from_slice(&bytes)?)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(FuzzForgeError::io(&path, e)),
        }
    }

    /// 写 `progress.json`。
    ///
    /// 会校验 `state` 的 `crate_id` / `round` 与目录一致，防止写串轮次。
    pub fn write_progress(&self, state: &RoundState) -> Result<()> {
        if state.crate_id != self.crate_id || state.round != self.round {
            return Err(FuzzForgeError::state(format!(
                "progress 与轮次目录不匹配：state=({}, {}) dir=({}, {})",
                state.crate_id, state.round, self.crate_id, self.round
            )));
        }
        self.write_json(Path::new(layout::PROGRESS), state)
    }

    /// 读 `progress.json`；不存在返回 `None`。
    pub fn read_progress(&self) -> Result<Option<RoundState>> {
        self.read_json_opt(Path::new(layout::PROGRESS))
    }

    /// 追加一条事件到 `events.jsonl`。
    pub fn append_event(&self, event: &Event) -> Result<()> {
        events::append(&self.events_path(), event)
    }

    /// 读取全部事件（末尾半行容忍，见 [`crate::events::read`]）。
    pub fn read_events(&self) -> Result<Vec<Event>> {
        events::read(&self.events_path())
    }

    /// **最后一步**：原子写 `COMMIT` 标记。
    ///
    /// 调用后该轮视为完成，resume 不会再删除它。可以重复调用（内容刷新）。
    pub fn commit(&self) -> Result<()> {
        fs::create_dir_all(&self.path).map_err(|e| FuzzForgeError::io(&self.path, e))?;
        let info = CommitInfo {
            schema_version: SCHEMA_VERSION,
            crate_id: self.crate_id.clone(),
            round: self.round,
            committed_at: crate::now_rfc3339(),
        };
        atomic_write_json(&self.commit_path(), &info)
    }

    /// 把 `rel` 解析为轮次目录内的真实路径，并做越界与 `COMMIT` 保护。
    fn resolve(&self, rel: &Path) -> Result<PathBuf> {
        if rel.as_os_str().is_empty() {
            return Err(FuzzForgeError::state("轮次内路径不能为空"));
        }
        if rel.is_absolute() {
            return Err(FuzzForgeError::state(format!(
                "轮次内路径必须是相对路径: {}",
                rel.display()
            )));
        }
        let mut path = self.path.clone();
        for component in rel.components() {
            match component {
                Component::Normal(part) => path.push(part),
                Component::CurDir => {}
                _ => {
                    return Err(FuzzForgeError::state(format!(
                        "轮次内路径不允许包含 '..' 或前缀: {}",
                        rel.display()
                    )));
                }
            }
        }
        if path == self.commit_path() {
            return Err(FuzzForgeError::state(
                "COMMIT 只能通过 RoundDir::commit 写入",
            ));
        }
        Ok(path)
    }
}

fn discard_rounds(crate_root: &Path, rounds: &[RoundId]) -> Result<()> {
    if rounds.is_empty() {
        return Ok(());
    }
    for round in rounds {
        let path = crate_root.join(round.dir_name());
        // 并发场景下别的进程可能已经删掉了，NotFound 视为成功。
        match fs::remove_dir_all(&path) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(FuzzForgeError::io(&path, e)),
        }
    }
    // 目录项删除也要落盘，否则断电后可能"复活"。
    sync_dir(crate_root)
}

fn validate_crate_id(crate_id: &CrateId) -> Result<()> {
    let id = crate_id.as_str();
    if id.is_empty() {
        return Err(FuzzForgeError::state("crate_id 不能为空"));
    }
    if id == "." || id == ".." || id.contains('/') || id.contains('\\') {
        return Err(FuzzForgeError::state(format!(
            "crate_id 不能包含路径分隔符: {id}"
        )));
    }
    Ok(())
}
