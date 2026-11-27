use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::time::Duration;

/// 一次子进程执行的统一结果。所有 subprocess 都必须归一化成这个。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessOutcome {
    pub kind: ProcessKind,
    pub duration: Duration,
    pub stderr_tail: String,
    /// 有界日志捕获的账本（`FAIO_LOG_CAP=0` 或 stdio 为 None 时是 None）。
    #[serde(default)]
    pub log_stats: Option<crate::logbudget::LogStats>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProcessKind {
    Exited(i32),
    Signaled(i32),
    TimedOut,
    SpawnFailed,
}

impl ProcessKind {
    /// 退出码 → **统一结局码**（见 [`faio_core::exitcode`]）。
    ///
    /// 信号致死是 `-信号号`，基础设施失败是固定码；`is_crash` 是唯一判据。
    pub fn exit_code(&self) -> i32 {
        match self {
            ProcessKind::Exited(code) => *code,
            ProcessKind::Signaled(signal) => crate::exitcode::from_signal(*signal),
            ProcessKind::TimedOut => crate::exitcode::TIMED_OUT,
            ProcessKind::SpawnFailed => crate::exitcode::CANNOT_EXEC,
        }
    }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn process_kind_maps_to_unified_exit_code() {
        assert_eq!(ProcessKind::Exited(0).exit_code(), 0);
        assert_eq!(ProcessKind::Exited(1).exit_code(), 1);
        assert_eq!(ProcessKind::Signaled(8).exit_code(), -8); // SIGFPE
        assert_eq!(ProcessKind::TimedOut.exit_code(), crate::exitcode::TIMED_OUT);
        assert_eq!(ProcessKind::SpawnFailed.exit_code(), crate::exitcode::CANNOT_EXEC);
        assert!(crate::exitcode::is_crash(ProcessKind::Signaled(11).exit_code()));
        assert!(!crate::exitcode::is_crash(ProcessKind::TimedOut.exit_code()));
    }
}
