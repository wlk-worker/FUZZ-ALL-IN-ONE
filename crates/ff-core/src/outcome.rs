use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::time::Duration;

/// 一次子进程执行的统一结果。所有 subprocess 都必须归一化成这个。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessOutcome {
    pub kind: ProcessKind,
    pub duration: Duration,
    pub stderr_tail: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProcessKind {
    Exited(i32),
    Signaled(i32),
    TimedOut,
    SpawnFailed,
}

impl ProcessOutcome {
    pub fn success(&self) -> bool {
        matches!(self.kind, ProcessKind::Exited(0))
    }
    pub fn timed_out(&self) -> bool {
        matches!(self.kind, ProcessKind::TimedOut)
    }
}

/// 单个 fuzz 实例跑完之后的观察结果。**这是数据，不是错误。**
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum TargetObservation {
    Completed {
        execs: u64,
        exec_per_sec: u64,
        peak_rss_kb: u64,
        new_units: u64,
    },
    Crashed {
        artifacts: Vec<PathBuf>,
    },
    TimedOut,
    Oom,
    /// 我们自己的问题（路径错、参数错、二进制不存在）
    Infra {
        reason: String,
    },
}

impl TargetObservation {
    pub fn is_finding(&self) -> bool {
        matches!(self, TargetObservation::Crashed { .. })
    }
}

/// libFuzzer 日志里解析出来的统计。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FuzzStats {
    pub execs: u64,
    pub exec_per_sec: u64,
    pub peak_rss_kb: u64,
    pub new_units: u64,
    pub crashes: u32,
    pub timeouts: u32,
}
