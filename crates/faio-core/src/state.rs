use crate::ids::{CrateId, RoundId, TargetId};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::Duration;

/// 一次运行里固定不变的七个阶段。顺序即执行顺序。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum Stage {
    Recon,
    Harness,
    Build,
    Fuzz,
    Coverage,
    Triage,
    Report,
}

impl Stage {
    pub const ALL: [Stage; 7] = [
        Stage::Recon,
        Stage::Harness,
        Stage::Build,
        Stage::Fuzz,
        Stage::Coverage,
        Stage::Triage,
        Stage::Report,
    ];

    pub fn as_str(&self) -> &'static str {
        match self {
            Stage::Recon => "recon",
            Stage::Harness => "harness",
            Stage::Build => "build",
            Stage::Fuzz => "fuzz",
            Stage::Coverage => "coverage",
            Stage::Triage => "triage",
            Stage::Report => "report",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum StageStatus {
    Pending,
    Running,
    Done,
    Failed,
    Skipped,
}

/// 某个 crate 某一轮的进度。落盘粒度 = (crate, round, stage)。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RoundState {
    pub crate_id: CrateId,
    pub round: RoundId,
    pub stages: BTreeMap<Stage, StageStatus>,
    pub targets: Vec<TargetId>,
    pub started_at: Option<String>,
    pub finished_at: Option<String>,
}

impl RoundState {
    pub fn new(crate_id: CrateId, round: RoundId) -> Self {
        let mut stages = BTreeMap::new();
        for s in Stage::ALL {
            stages.insert(s, StageStatus::Pending);
        }
        Self {
            crate_id,
            round,
            stages,
            targets: Vec::new(),
            started_at: None,
            finished_at: None,
        }
    }

    pub fn status(&self, stage: Stage) -> StageStatus {
        self.stages.get(&stage).copied().unwrap_or(StageStatus::Pending)
    }

    pub fn set(&mut self, stage: Stage, status: StageStatus) {
        self.stages.insert(stage, status);
    }

    /// 下一个未完成的阶段。全完成则返回 None。
    pub fn next_pending(&self) -> Option<Stage> {
        Stage::ALL
            .iter()
            .copied()
            .find(|s| matches!(self.status(*s), StageStatus::Pending | StageStatus::Running))
    }
}

/// 整个 run 的清单，写在 run/manifest.json。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RunManifest {
    pub schema_version: u32,
    pub crate_id: CrateId,
    pub rounds_planned: u32,
    pub started_at: String,
    pub fuzz_duration_secs: u64,
    pub instances_per_target: u16,
    pub contract_version: u32,
}

impl RunManifest {
    pub fn fuzz_duration(&self) -> Duration {
        Duration::from_secs(self.fuzz_duration_secs)
    }
}

/// 目录布局的唯一定义处（faio-store 按它落盘，其它 crate 只读这些常量）。
pub mod layout {
    pub const MANIFEST: &str = "manifest.json";
    pub const SIGNALS: &str = "signals";
    pub const HARNESSES: &str = "harnesses";
    pub const FUZZERS: &str = "fuzzers";
    pub const COVERAGE: &str = "coverage";
    pub const CRASHES: &str = "crashes";
    pub const REPORT: &str = "report.md";
    pub const PROGRESS: &str = "progress.json";
    pub const COMMIT_MARKER: &str = "COMMIT";
    pub const EVENTS: &str = "events.jsonl";

    pub fn fuzzer_dir(root: &std::path::Path, target: &str) -> std::path::PathBuf {
        root.join(FUZZERS).join(target)
    }
}
