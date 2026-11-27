use crate::ids::{InstanceId, TargetId};
use crate::outcome::TargetObservation;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::time::Duration;

/// 一条待执行的命令。所有语言相关的命令都由 `LanguageAdapter` 产出成这个。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandSpec {
    pub program: String,
    pub args: Vec<String>,
    pub cwd: PathBuf,
    pub env: Vec<(String, String)>,
    pub timeout: Duration,
}

impl CommandSpec {
    pub fn new(program: impl Into<String>, cwd: impl Into<PathBuf>) -> Self {
        Self {
            program: program.into(),
            args: Vec::new(),
            cwd: cwd.into(),
            env: Vec::new(),
            timeout: Duration::from_secs(900),
        }
    }
    pub fn arg(mut self, a: impl Into<String>) -> Self {
        self.args.push(a.into());
        self
    }
    pub fn env(mut self, k: impl Into<String>, v: impl Into<String>) -> Self {
        self.env.push((k.into(), v.into()));
        self
    }
    pub fn timeout(mut self, d: Duration) -> Self {
        self.timeout = d;
        self
    }
}

#[derive(Debug, Clone)]
pub struct BuildContext {
    pub workspace: PathBuf,
    pub fuzz_dir: PathBuf,
    pub target: TargetId,
    pub target_dir: PathBuf,
}

#[derive(Debug, Clone)]
pub struct InstanceContext {
    pub binary: PathBuf,
    pub corpus: PathBuf,
    pub artifact_dir: PathBuf,
    pub instance: InstanceId,
    pub seed: u64,
    pub duration: Duration,
    pub dictionary: Option<PathBuf>,
    pub max_len: Option<usize>,
}

#[derive(Debug, Clone)]
pub struct CoverageContext {
    pub workspace: PathBuf,
    pub fuzz_dir: PathBuf,
    pub target: TargetId,
    pub binary: PathBuf,
    pub profdata: PathBuf,
}

/// 一轮 fuzz 的整体描述。
#[derive(Debug, Clone)]
pub struct FuzzRunContext {
    pub target: TargetId,
    pub binary: PathBuf,
    pub corpus: PathBuf,
    pub artifact_root: PathBuf,
    pub instances: u16,
    pub duration: Duration,
    pub dictionary: Option<PathBuf>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InstanceReport {
    pub id: InstanceId,
    pub observation: TargetObservation,
    pub execs: u64,
    pub exec_per_sec: u64,
    pub peak_rss_kb: u64,
    pub new_units: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CrashArtifact {
    pub path: PathBuf,
    pub instance: InstanceId,
    pub stack_hash: Option<String>,
}

/// 一轮 fuzz 的汇总。`duplication` 是我们衡量实例配额是否合理的核心指标。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FuzzRunReport {
    pub target: TargetId,
    pub instances: Vec<InstanceReport>,
    pub total_execs: u64,
    pub total_exec_per_sec: u64,
    pub total_new_units: u64,
    pub union_new_units: u64,
    pub crashes: Vec<CrashArtifact>,
    pub timeouts: u32,
}

impl FuzzRunReport {
    /// 1 - union/sum。> 0.8 说明同 harness 实例开太多了。
    pub fn duplication(&self) -> f32 {
        if self.total_new_units == 0 {
            return 0.0;
        }
        1.0 - (self.union_new_units as f32 / self.total_new_units as f32).clamp(0.0, 1.0)
    }
}
