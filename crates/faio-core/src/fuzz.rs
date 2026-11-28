//! 一次投放的"停链原因 → 干没干 → 方向状态"的唯一映射。
//!
//! 为什么要收在一处（2026-11-28 架构复核）：`StopReason` 原来在 `faio-exec`、
//! `fuzz_state` 在 `faio-agents`，而 `faio-exec` 只依赖 `faio-core`，**无法复用上层判据**，
//! 于是同一语义有两份实现 —— 实测已经反向过一次：`novelty_exhausted` 在 exec 侧
//! `is_dry() == false`，在 agents 侧却被并进饱和分支判成 `Dry`（方向被永久消费）。
//!
//! 现在两者相邻，且有一条测试逐条断言 `is_dry()` 与 `fuzz_state()` 口径一致。

use serde::{Deserialize, Serialize};

/// campaign 为什么停。
///
/// 2026-11-26：以前 10 个停机点全压成一个 `plateau.reached: bool`，下游无法区分
/// "挖干净了"和"崩了/撞 artifact 上限了"——而这是判断"方向是否已被充分 fuzz"的
/// 唯一证据源（专家复核：没有 stop_reason 的任何"充分"定义都是在猜）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StopReason {
    /// 边际收敛（本片新边 < 上一片 10% 且无新 artifact）——政策判干
    Marginal,
    /// judge_plateau 判饱和（尾窗零边 / 速率远低于均值）
    Saturated,
    /// 连续 3 片零新边（慢 harness 兜底）
    ZeroEdgeStreak,
    /// ETR / 语料速率收敛（已测够）
    Converged,
    /// 跑满切片上限：预算花完了，**不代表挖干**
    #[default]
    SliceCeiling,
    /// 崩溃 / 超时 / spawn 失败 / 守恒熔断
    Interrupted,
    /// 种子语料自崩（入口/语料问题，不是 fuzz 结论）
    SeedSelfCrash,
    /// 撞 artifact 上限（真正的洪泛：还在不断出现**新**指纹）
    ArtifactCap,
    /// 新证据枯竭：撞上限时，取证重放里只剩同一处崩溃。
    /// 必须与 `ArtifactCap` 分开，否则报告会把"重复输入"写成"崩溃太多"。
    NoveltyExhausted,
}

impl StopReason {
    pub fn label(self) -> &'static str {
        match self {
            StopReason::Marginal => "marginal",
            StopReason::Saturated => "saturated",
            StopReason::ZeroEdgeStreak => "zero_edge_streak",
            StopReason::Converged => "converged",
            StopReason::SliceCeiling => "slice_ceiling",
            StopReason::Interrupted => "interrupted",
            StopReason::SeedSelfCrash => "seed_self_crash",
            StopReason::ArtifactCap => "artifact_cap",
            StopReason::NoveltyExhausted => "novelty_exhausted",
        }
    }

    pub fn from_label(label: &str) -> Option<Self> {
        Some(match label.trim() {
            "marginal" => StopReason::Marginal,
            "saturated" => StopReason::Saturated,
            "zero_edge_streak" => StopReason::ZeroEdgeStreak,
            "converged" => StopReason::Converged,
            "slice_ceiling" => StopReason::SliceCeiling,
            "interrupted" => StopReason::Interrupted,
            "seed_self_crash" => StopReason::SeedSelfCrash,
            "artifact_cap" => StopReason::ArtifactCap,
            "novelty_exhausted" => StopReason::NoveltyExhausted,
            _ => return None,
        })
    }

    /// 是否属于"政策判干"（可以当"这个方向不值得再投"的证据）。
    ///
    /// **这是唯一的判干口径**：`fuzz_state` 必须与它一致（有测试逐条断言）。
    pub fn is_dry(self) -> bool {
        matches!(
            self,
            StopReason::Marginal
                | StopReason::Saturated
                | StopReason::ZeroEdgeStreak
                | StopReason::Converged
        )
    }
}

/// 一次投放的"干没干"结论。
///
/// 判据（缺一不可）：Measured ∧ 政策判干 ∧ 有效片 ≥3 ∧ 覆盖 >0。
/// "不知道"必须和"没进展"分开：旧数据/无覆盖一律 Unknown/Interrupted，绝不判 Dry。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FuzzState {
    /// 政策判定"不值得再投"（sat/marginal/zero_edge/converged）→ 消费方向
    Dry,
    /// 预算花完了（跑满切片上限）——**不算干**
    BudgetSpent,
    /// 崩溃/超时/种子自崩/artifact 上限/新证据枯竭——**永不算干**
    Interrupted,
    /// 旧数据、没测到、或者证据不足以判干
    Unknown,
}

impl FuzzState {
    pub fn label(self) -> &'static str {
        match self {
            FuzzState::Dry => "dry",
            FuzzState::BudgetSpent => "budget_spent",
            FuzzState::Interrupted => "interrupted",
            FuzzState::Unknown => "unknown",
        }
    }

    /// 能不能据此"消费"这个方向（不再投）。
    pub fn consumed(self) -> bool {
        matches!(self, FuzzState::Dry)
    }
}

/// 判干的证据门槛：至少这么多**有效片**（片数不足时"收敛"只是噪声）。
pub const DRY_MIN_VALID_SLICES: u32 = 3;

/// 把一次 campaign 的结果映射成"干没干"。
///
/// 输入是 `StopReason::label()` 的字符串（跨 crate / 跨轮落盘形态）；
/// 未知标签一律 `Unknown`（旧数据不能猜）。
pub fn fuzz_state(
    measured: bool,
    stop_reason: Option<&str>,
    valid_slices: u32,
    coverage: Option<u64>,
) -> FuzzState {
    if !measured {
        return FuzzState::Interrupted;
    }
    let Some(reason) = stop_reason.and_then(StopReason::from_label) else {
        return FuzzState::Unknown;
    };
    if reason.is_dry() {
        // 证据门槛：片数不够或零覆盖都不算干
        if valid_slices < DRY_MIN_VALID_SLICES || coverage.unwrap_or(0) == 0 {
            FuzzState::Unknown
        } else {
            FuzzState::Dry
        }
    } else {
        match reason {
            StopReason::SliceCeiling => FuzzState::BudgetSpent,
            StopReason::Interrupted | StopReason::SeedSelfCrash | StopReason::ArtifactCap => {
                FuzzState::Interrupted
            }
            // `novelty_exhausted`：撞上限且取证重放只剩同一处崩溃。**不判干** ——
            // "这批输入重复多"不等于"这个方向挖干了"，判干会让方向永久停止投放。
            _ => FuzzState::Unknown,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALL: [StopReason; 9] = [
        StopReason::Marginal,
        StopReason::Saturated,
        StopReason::ZeroEdgeStreak,
        StopReason::Converged,
        StopReason::SliceCeiling,
        StopReason::Interrupted,
        StopReason::SeedSelfCrash,
        StopReason::ArtifactCap,
        StopReason::NoveltyExhausted,
    ];

    /// **这条是收敛的目的**：`is_dry()` 与 `fuzz_state()` 不许再反着。
    #[test]
    fn is_dry_and_fuzz_state_cannot_disagree() {
        for r in ALL {
            let state = fuzz_state(true, Some(r.label()), DRY_MIN_VALID_SLICES, Some(10));
            let dry_state = state == FuzzState::Dry;
            assert_eq!(
                r.is_dry(),
                dry_state,
                "{}: is_dry={} 但 fuzz_state={:?}",
                r.label(),
                r.is_dry(),
                state
            );
        }
    }

    #[test]
    fn labels_round_trip() {
        for r in ALL {
            assert_eq!(StopReason::from_label(r.label()), Some(r));
        }
        assert_eq!(StopReason::from_label("nope"), None);
    }

    #[test]
    fn novelty_exhausted_is_not_dry() {
        assert!(!StopReason::NoveltyExhausted.is_dry());
        // 片数/覆盖都够也不判干（这是 2026-11-28 修的那个反向 bug）
        assert_eq!(
            fuzz_state(true, Some("novelty_exhausted"), 4, Some(10)),
            FuzzState::Unknown
        );
    }

    #[test]
    fn dry_needs_evidence_threshold() {
        for r in [StopReason::Marginal, StopReason::Saturated] {
            assert_eq!(fuzz_state(true, Some(r.label()), 2, Some(10)), FuzzState::Unknown);
            assert_eq!(fuzz_state(true, Some(r.label()), 3, Some(0)), FuzzState::Unknown);
            assert_eq!(fuzz_state(true, Some(r.label()), 3, Some(1)), FuzzState::Dry);
        }
    }

    #[test]
    fn not_measured_is_interrupted_and_missing_reason_is_unknown() {
        assert_eq!(fuzz_state(false, Some("marginal"), 4, Some(10)), FuzzState::Interrupted);
        assert_eq!(fuzz_state(true, None, 4, Some(10)), FuzzState::Unknown);
        assert_eq!(fuzz_state(true, Some("legacy_label"), 4, Some(10)), FuzzState::Unknown);
    }

    #[test]
    fn budget_and_interrupt_buckets() {
        assert_eq!(
            fuzz_state(true, Some("slice_ceiling"), 1, None),
            FuzzState::BudgetSpent
        );
        for r in ["interrupted", "seed_self_crash", "artifact_cap"] {
            assert_eq!(fuzz_state(true, Some(r), 4, Some(10)), FuzzState::Interrupted);
        }
    }

    #[test]
    fn consumed_is_only_dry() {
        assert!(FuzzState::Dry.consumed());
        assert!(!FuzzState::BudgetSpent.consumed());
        assert!(!FuzzState::Interrupted.consumed());
        assert!(!FuzzState::Unknown.consumed());
    }
}
