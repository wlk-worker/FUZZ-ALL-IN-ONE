//! 轮次目录扫描与派生索引。
//!
//! 只认两种状态：目录里有 `COMMIT` = 已提交；没有 = 未完成（断电残留）。
//! 索引完全由扫描得出，不落盘，可随时重建。

use faio_core::error::{FuzzForgeError, Result};
use faio_core::ids::{CrateId, RoundId};
use faio_core::state::layout;
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use crate::CRATES_DIR;

/// 一次扫描的结果。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RoundScan {
    /// 带 `COMMIT` 的轮次，升序。
    pub committed: Vec<RoundId>,
    /// 没有 `COMMIT` 的轮次（断电残留），升序。
    pub incomplete: Vec<RoundId>,
}

impl RoundScan {
    /// 是否一个轮次目录都没有。
    pub fn is_empty(&self) -> bool {
        self.committed.is_empty() && self.incomplete.is_empty()
    }

    /// 已提交轮次的个数。
    pub fn committed_count(&self) -> usize {
        self.committed.len()
    }
}

/// resume 的结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResumeReport {
    /// 保留的已提交轮次，升序。
    pub committed: Vec<RoundId>,
    /// 被判定为未完成、已删除的轮次，升序。
    pub discarded: Vec<RoundId>,
    /// 下一次应该从哪一轮开始：最小的未提交轮次（会补洞）。
    pub next_round: RoundId,
}

impl ResumeReport {
    /// 计划轮次（1..=planned）是否全部已提交。
    pub fn is_complete(&self, planned: u32) -> bool {
        self.remaining(planned) == 0
    }

    /// 还差多少轮。
    pub fn remaining(&self, planned: u32) -> u32 {
        (1..=planned)
            .filter(|n| !self.committed.contains(&RoundId(*n)))
            .count() as u32
    }
}

/// 派生索引：整个 run 下每个 crate 的轮次状态。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RunIndex {
    /// crate -> 轮次扫描结果。只包含至少有一个轮次目录的 crate。
    pub crates: BTreeMap<CrateId, RoundScan>,
}

impl RunIndex {
    /// 是否存在任何 crate。
    pub fn is_empty(&self) -> bool {
        self.crates.is_empty()
    }

    /// 所有 crate id。
    pub fn crate_ids(&self) -> impl Iterator<Item = &CrateId> {
        self.crates.keys()
    }

    /// 某个 crate 的扫描结果。
    pub fn scan_of(&self, crate_id: &CrateId) -> Option<&RoundScan> {
        self.crates.get(crate_id)
    }

    /// 某个 crate 已提交的轮次。
    pub fn committed_rounds(&self, crate_id: &CrateId) -> Vec<RoundId> {
        self.crates
            .get(crate_id)
            .map(|scan| scan.committed.clone())
            .unwrap_or_default()
    }
}

/// 扫描 `<run>/crates/<id>/` 下的 `round-*` 目录。
pub(crate) fn scan_rounds(crate_dir: &Path) -> Result<RoundScan> {
    let mut scan = RoundScan::default();
    let entries = match fs::read_dir(crate_dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(scan),
        Err(e) => return Err(FuzzForgeError::io(crate_dir, e)),
    };

    for entry in entries {
        let entry = entry.map_err(|e| FuzzForgeError::io(crate_dir, e))?;
        let file_type = entry
            .file_type()
            .map_err(|e| FuzzForgeError::io(entry.path(), e))?;
        if !file_type.is_dir() {
            continue;
        }
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        let Some(round) = parse_round_dir(&name) else {
            continue;
        };
        if entry.path().join(layout::COMMIT_MARKER).is_file() {
            scan.committed.push(round);
        } else {
            scan.incomplete.push(round);
        }
    }

    scan.committed.sort_unstable();
    scan.committed.dedup();
    scan.incomplete.sort_unstable();
    scan.incomplete.dedup();
    Ok(scan)
}

/// 扫描整个 run 根目录，重建索引。
pub(crate) fn rebuild_index(run_root: &Path) -> Result<RunIndex> {
    let mut index = RunIndex::default();
    let crates_dir = run_root.join(CRATES_DIR);
    let entries = match fs::read_dir(&crates_dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(index),
        Err(e) => return Err(FuzzForgeError::io(&crates_dir, e)),
    };

    for entry in entries {
        let entry = entry.map_err(|e| FuzzForgeError::io(&crates_dir, e))?;
        let file_type = entry
            .file_type()
            .map_err(|e| FuzzForgeError::io(entry.path(), e))?;
        if !file_type.is_dir() {
            continue;
        }
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        let scan = scan_rounds(&entry.path())?;
        if !scan.is_empty() {
            index.crates.insert(CrateId::new(name), scan);
        }
    }
    Ok(index)
}

/// 解析 `round-0007` 形态的目录名；不合法返回 `None`。
pub(crate) fn parse_round_dir(name: &str) -> Option<RoundId> {
    let digits = name.strip_prefix("round-")?;
    if digits.len() < 4 || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let value: u32 = digits.parse().ok()?;
    if value == 0 {
        return None;
    }
    Some(RoundId(value))
}

/// 最小的未提交轮次（从 1 开始，会补洞）。
pub(crate) fn first_missing_round(committed: &[RoundId]) -> RoundId {
    let mut expected = 1u32;
    for round in committed {
        if round.0 == expected {
            expected = expected.saturating_add(1);
        } else if round.0 > expected {
            break;
        }
    }
    RoundId(expected)
}
