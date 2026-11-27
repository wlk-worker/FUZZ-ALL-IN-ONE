use crate::coverage::Gap;
use crate::ids::{RoundId, TargetId};
use crate::signals::Signals;
use serde::{Deserialize, Serialize};

/// harness 的两种形态。**不要试图用一个兼顾两者。**
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum HarnessFlavor {
    /// 单 op，吃分支覆盖与 exec/s
    Shallow,
    /// 状态机 ≤8 op，吃交互序列
    Deep,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum OracleKind {
    None,
    /// parse -> serialize -> parse 一致性
    RoundTrip,
    /// 重复操作不改变可观察状态
    Idempotent,
    /// Drop 后计数应归零
    LeakCount,
    /// 从字段关系推导的不变量（len <= cap 等）
    Invariant,
}

/// 状态机里的一个操作。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OpSpec {
    pub opcode: u8,
    pub method: String,
    pub args: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HarnessSpec {
    pub target: TargetId,
    pub flavor: HarnessFlavor,
    pub ops: Vec<OpSpec>,
    pub oracles: Vec<OracleKind>,
    pub max_ops: u8,
}

/// 生成 harness 的输入（owned，避免 async trait 里的生命周期麻烦）。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HarnessContext {
    pub round: RoundId,
    pub flavor: HarnessFlavor,
    pub signals: Signals,
    pub gaps: Vec<Gap>,
    pub existing_targets: Vec<TargetId>,
    pub max_targets: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HarnessProposal {
    pub target: TargetId,
    pub flavor: HarnessFlavor,
    /// 由 ff-harness 渲染出的完整 Rust 源码
    pub source: String,
    pub oracles: Vec<OracleKind>,
    /// 给报告用：为什么这么造
    pub rationale: String,
}
