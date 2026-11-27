//! 证据原子：append-only，按 scope 投影；confirmed 只能从这里长出来。

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum EvidenceScope {
    Global,
    Target(String),
    Sp(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum EvidenceKind {
    CoverageDelta,
    SanitizerReport,
    ContractPanic,
    OracleAssert,
    DifferentialMismatch,
    Overflow,
    ReplaySet,
    SourceAnchor,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Producer {
    Deterministic,
    Llm,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Evidence {
    pub id: String,
    pub kind: EvidenceKind,
    pub scope: EvidenceScope,
    pub sha256: String,
    pub artifact_path: String,
    pub payload: serde_json::Value,
    pub binary_sha256: String,
    pub harness_sha256: String,
    pub crate_commit: String,
    pub producer: Producer,
    pub produced_at_round: u32,
}

impl Evidence {
    pub fn new(
        id: impl Into<String>,
        kind: EvidenceKind,
        scope: EvidenceScope,
        artifact_path: impl Into<String>,
        payload: serde_json::Value,
        produced_at_round: u32,
    ) -> Self {
        Self {
            id: id.into(),
            kind,
            scope,
            sha256: String::new(),
            artifact_path: artifact_path.into(),
            payload,
            binary_sha256: String::new(),
            harness_sha256: String::new(),
            crate_commit: String::new(),
            producer: Producer::Deterministic,
            produced_at_round,
        }
    }
}
