//! Suspicious Point：把“假设”做成有生命周期的一级对象。

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum OracleSpec {
    ContractPanic,
    Overflow,
    Invariant(String),
    Differential,
    Sanitizer,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SpLifecycle {
    Proposed,
    Fuzzed,
    Reproduced,
    Triaged,
    Confirmed,
    Refuted,
    Dormant,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Sp {
    pub id: String,
    pub target: String,
    pub blocker: String,
    /// 只写“哪个不变量会破”，不写实现建议。
    pub hypothesis: String,
    pub oracle: OracleSpec,
    pub lifecycle: SpLifecycle,
    pub attempts: u32,
    pub cost_tokens: u64,
    pub evidence: Vec<String>,
}

impl Sp {
    pub fn new(
        id: impl Into<String>,
        target: impl Into<String>,
        blocker: impl Into<String>,
        hypothesis: impl Into<String>,
        oracle: OracleSpec,
    ) -> Self {
        Self {
            id: id.into(),
            target: target.into(),
            blocker: blocker.into(),
            hypothesis: hypothesis.into(),
            oracle,
            lifecycle: SpLifecycle::Proposed,
            attempts: 0,
            cost_tokens: 0,
            evidence: Vec::new(),
        }
    }
}
