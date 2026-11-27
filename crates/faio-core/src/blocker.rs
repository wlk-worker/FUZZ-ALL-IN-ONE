//! Fuzzer blocker：从“没打到”到“为什么没打到”的最小分类。

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum BlockerKind {
    Unreached,
    EntryNotSynthesized,
    HarnessRejected,
    SanitizerSilent,
    OracleMissing,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum BlockerState {
    Open,
    SeedRelated,
    HarnessRelated,
    LibraryRelated,
    Closed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Blocker {
    pub id: String,
    pub target: String,
    pub kind: BlockerKind,
    pub state: BlockerState,
    pub evidence: Vec<String>,
    pub attempts: u32,
    pub last_attempt_round: u32,
    pub detail: String,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct Observation {
    pub compiled: bool,
    pub early_crash: bool,
    pub target_entered: bool,
    pub branch_delta: u64,
    pub seed_variants: u32,
    pub sanitizer_silent: bool,
    pub documented_panic: bool,
}

impl Blocker {
    /// 纯函数分类：先判断是否进得去，再判断进去后为什么没有增量。
    pub fn classify(target: &str, round: u32, o: Observation) -> Self {
        let (kind, state) = if !o.compiled {
            (BlockerKind::HarnessRejected, BlockerState::HarnessRelated)
        } else if o.early_crash {
            (BlockerKind::HarnessRejected, BlockerState::HarnessRelated)
        } else if !o.target_entered && o.seed_variants >= 5 {
            (BlockerKind::EntryNotSynthesized, BlockerState::SeedRelated)
        } else if !o.target_entered {
            (BlockerKind::EntryNotSynthesized, BlockerState::Open)
        } else if o.branch_delta == 0 {
            if o.sanitizer_silent {
                (BlockerKind::SanitizerSilent, BlockerState::LibraryRelated)
            } else if o.documented_panic {
                (BlockerKind::OracleMissing, BlockerState::Open)
            } else {
                (BlockerKind::Unreached, BlockerState::HarnessRelated)
            }
        } else {
            (BlockerKind::Unreached, BlockerState::Closed)
        };
        Self {
            id: format!("{target}#r{round}"),
            target: target.to_string(),
            kind,
            state,
            evidence: Vec::new(),
            attempts: 1,
            last_attempt_round: round,
            detail: format!(
                "compiled={} early_crash={} entered={} delta={} seeds={}",
                o.compiled, o.early_crash, o.target_entered, o.branch_delta, o.seed_variants
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn obs() -> Observation {
        Observation {
            compiled: true,
            target_entered: true,
            branch_delta: 0,
            seed_variants: 8,
            ..Default::default()
        }
    }

    #[test]
    fn compile_failure_is_harness_related() {
        let b = Blocker::classify("t", 1, Observation { compiled: false, ..obs() });
        assert_eq!(b.kind, BlockerKind::HarnessRejected);
        assert_eq!(b.state, BlockerState::HarnessRelated);
    }

    #[test]
    fn seed_matrix_decides_entry_blocker() {
        let b = Blocker::classify("t", 1, Observation { target_entered: false, ..obs() });
        assert_eq!(b.kind, BlockerKind::EntryNotSynthesized);
        assert_eq!(b.state, BlockerState::SeedRelated);
    }

    #[test]
    fn zero_delta_without_sanitizer_is_harness_related() {
        let b = Blocker::classify("t", 1, obs());
        assert_eq!(b.kind, BlockerKind::Unreached);
        assert_eq!(b.state, BlockerState::HarnessRelated);
    }

    #[test]
    fn positive_delta_closes_blocker() {
        let b = Blocker::classify("t", 1, Observation { branch_delta: 2, ..obs() });
        assert_eq!(b.state, BlockerState::Closed);
    }
}
