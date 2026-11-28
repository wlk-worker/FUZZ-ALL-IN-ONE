//! 方向账本 + 三段式提交状态机（2026-11-26，用户拍板的流程）。
//!
//! 规则（用户确认，不允许改流程）：
//! - 每方向最多 5 次验收提交：Edit1 → Edit2 → Rewrite → EditAfterRewrite1 → EditAfterRewrite2；
//! - 任何一步成功即进 campaign；5 步全失败才换方向；
//! - 换方向后重复同样的 5 步；直到某方向成功，或所有方向都已被"充分 fuzz"。
//!
//! "充分"的定义（2026-11-26 专家复核后改）：**不再用 `saturated` 标签**——
//! 实测 r4 四路 0/4 满足旧 C1（3 路卡 ETR=0.755、1 路卡 improving），
//! 那会把"跑得高效"判成"不够充分"，且 0003 这类慢目标结构上永不可达。
//! 现在是"政策判干"：`stop_reason` 属于干涸类 + 有效片 ≥3 + 有覆盖 + 未中断。
//!
//! 本模块只放**纯逻辑**（状态转移、判据、账本读写），不碰 fanout/LLM。

use crate::campaign::FuzzState;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// 三段式里的五次提交，顺序固定。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    Edit1,
    Edit2,
    Rewrite,
    EditAfterRewrite1,
    EditAfterRewrite2,
}

impl Step {
    pub fn label(self) -> &'static str {
        match self {
            Step::Edit1 => "edit1",
            Step::Edit2 => "edit2",
            Step::Rewrite => "rewrite",
            Step::EditAfterRewrite1 => "edit_after_rewrite1",
            Step::EditAfterRewrite2 => "edit_after_rewrite2",
        }
    }

    pub fn is_rewrite(self) -> bool {
        matches!(self, Step::Rewrite)
    }

    /// 第一步（换方向/新方向时用）。
    pub fn first() -> Self {
        Step::Edit1
    }

    /// 下一次提交；`None` = 本方向 5 次用尽，该换方向了。
    pub fn next(self) -> Option<Self> {
        match self {
            Step::Edit1 => Some(Step::Edit2),
            Step::Edit2 => Some(Step::Rewrite),
            Step::Rewrite => Some(Step::EditAfterRewrite1),
            Step::EditAfterRewrite1 => Some(Step::EditAfterRewrite2),
            Step::EditAfterRewrite2 => None,
        }
    }

    /// 1..=5（写进 slot_attempts.jsonl 的 submission 字段）。
    pub fn index(self) -> u8 {
        match self {
            Step::Edit1 => 1,
            Step::Edit2 => 2,
            Step::Rewrite => 3,
            Step::EditAfterRewrite1 => 4,
            Step::EditAfterRewrite2 => 5,
        }
    }
}

/// 方向在账本里的状态。
///
/// 2026-11-26 重定义（专家复核）：以前 `ZeroHit` 被用在"5 次验收全废"上，
/// 把一个**从没跑过**的方向记成"零覆盖"；而真正跑过的方向永远不消耗。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DirectionStatus {
    /// 还没被任何槽领走。
    Pooled,
    /// 正在被某个槽使用（**不可再领**）。
    Leased,
    /// 本次投放被政策判干（`FuzzState::Dry`）→ 消费。
    Dry,
    /// 预算跑满（`slice_ceiling`）→ 不算干，下轮可再投。
    BudgetSpent,
    /// 崩溃/超时/种子自崩/artifact 上限 → 永不算干。
    Interrupted,
    /// 验收 5 次全废、从未进 campaign（以前误叫 `zero_hit`）→ 消费。
    GateRejected,
}

impl DirectionStatus {
    pub fn label(self) -> &'static str {
        match self {
            DirectionStatus::Pooled => "pooled",
            DirectionStatus::Leased => "leased",
            DirectionStatus::Dry => "dry",
            DirectionStatus::BudgetSpent => "budget_spent",
            DirectionStatus::Interrupted => "interrupted",
            DirectionStatus::GateRejected => "gate_rejected",
        }
    }

    /// 是否已从可领池里移除。
    pub fn consumed(self) -> bool {
        matches!(self, DirectionStatus::Dry | DirectionStatus::GateRejected)
    }
}

/// 一个方向的账本行。
#[derive(Debug, Clone, Default)]
pub struct DirectionRow {
    pub fingerprint: String,
    pub label: String,
    pub status: Option<DirectionStatus>,
    pub valid_slices: u32,
    pub fuzz_wall_secs: u64,
    pub execs_charged: u64,
    pub edges_seen: u64,
    pub plateau: Option<String>,
    pub etr: Option<f64>,
    pub sfi: Option<f64>,
}

impl DirectionRow {
    pub fn status(&self) -> DirectionStatus {
        self.status.unwrap_or(DirectionStatus::Pooled)
    }
}

/// 方向账本（`state/direction_state.json`）。
#[derive(Debug, Default)]
pub struct DirectionLedger {
    pub path: PathBuf,
    pub rows: BTreeMap<String, DirectionRow>,
}

impl DirectionLedger {
    pub fn path(round_root: &Path) -> PathBuf {
        round_root.join("state/direction_state.json")
    }

    /// 读账本；不存在就空账本。
    pub fn load(round_root: &Path) -> Self {
        let path = Self::path(round_root);
        let rows = std::fs::read_to_string(&path)
            .ok()
            .and_then(|t| serde_json::from_str::<serde_json::Value>(&t).ok())
            .and_then(|v| v.get("directions").cloned())
            .and_then(|d| d.as_object().cloned())
            .map(|m| {
                m.into_iter()
                    .map(|(fp, v)| {
                        let status = v
                            .get("status")
                            .and_then(|s| s.as_str())
                            .and_then(parse_status);
                        (
                            fp.clone(),
                            DirectionRow {
                                fingerprint: fp,
                                label: v
                                    .get("label")
                                    .and_then(|s| s.as_str())
                                    .unwrap_or("")
                                    .to_string(),
                                status,
                                valid_slices: v
                                    .get("valid_slices")
                                    .and_then(|x| x.as_u64())
                                    .unwrap_or(0) as u32,
                                fuzz_wall_secs: v
                                    .get("fuzz_wall_secs")
                                    .and_then(|x| x.as_u64())
                                    .unwrap_or(0),
                                execs_charged: v
                                    .get("execs_charged")
                                    .and_then(|x| x.as_u64())
                                    .unwrap_or(0),
                                edges_seen: v
                                    .get("edges_seen")
                                    .and_then(|x| x.as_u64())
                                    .unwrap_or(0),
                                plateau: v
                                    .get("plateau")
                                    .and_then(|s| s.as_str())
                                    .map(|s| s.to_string()),
                                etr: v.get("etr").and_then(|x| x.as_f64()),
                                sfi: v.get("sfi").and_then(|x| x.as_f64()),
                            },
                        )
                    })
                    .collect()
            })
            .unwrap_or_default();
        Self { path, rows }
    }

    pub fn save(&self) -> std::io::Result<()> {
        if let Some(dir) = self.path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let dirs: serde_json::Map<String, serde_json::Value> = self
            .rows
            .iter()
            .map(|(fp, r)| {
                (
                    fp.clone(),
                    serde_json::json!({
                        "label": r.label,
                        "status": r.status().label(),
                        "valid_slices": r.valid_slices,
                        "fuzz_wall_secs": r.fuzz_wall_secs,
                        "execs_charged": r.execs_charged,
                        "edges_seen": r.edges_seen,
                        "plateau": r.plateau,
                        "etr": r.etr,
                        "sfi": r.sfi,
                    }),
                )
            })
            .collect();
        let body = serde_json::json!({"schema": "direction_state_v2", "directions": dirs});
        std::fs::write(&self.path, serde_json::to_vec_pretty(&body).unwrap_or_default())
    }

    pub fn register(&mut self, fingerprint: &str, label: &str) {
        let e = self.rows.entry(fingerprint.to_string()).or_default();
        if e.fingerprint.is_empty() {
            e.fingerprint = fingerprint.to_string();
        }
        if e.label.is_empty() {
            e.label = label.to_string();
        }
        if e.status.is_none() {
            e.status = Some(DirectionStatus::Pooled);
        }
    }

    /// 领走一个方向；已消费或**已在别人手里**的不可领。
    pub fn lease(&mut self, fingerprint: &str) -> bool {
        let e = self.rows.entry(fingerprint.to_string()).or_default();
        if e.fingerprint.is_empty() {
            e.fingerprint = fingerprint.to_string();
        }
        if e.status().consumed() || e.status() == DirectionStatus::Leased {
            return false;
        }
        e.status = Some(DirectionStatus::Leased);
        true
    }

    /// 验收 5 次全废（从未进 campaign）：消费，但**不叫零命中**。
    pub fn mark_gate_rejected(&mut self, fingerprint: &str) {
        let e = self.rows.entry(fingerprint.to_string()).or_default();
        e.status = Some(DirectionStatus::GateRejected);
    }

    /// 轮末回填：把一次 campaign 的实测结论写进方向账本。
    ///
    /// `state` 只认 `FuzzState`（由 `campaign::fuzz_state` 从 stop_reason 推导）；
    /// `Unknown` 不改变已有状态（"不知道"不能覆盖"已知"）。
    pub fn settle_fuzz(
        &mut self,
        fingerprint: &str,
        state: FuzzState,
        valid_slices: u32,
        execs: u64,
        edges_seen: u64,
        plateau: Option<String>,
        etr: Option<f64>,
        sfi: Option<f64>,
        wall_secs: u64,
    ) {
        let e = self.rows.entry(fingerprint.to_string()).or_default();
        if e.fingerprint.is_empty() {
            e.fingerprint = fingerprint.to_string();
        }
        // 证据字段一律回填（诊断用，与状态无关）
        e.valid_slices = valid_slices;
        e.execs_charged = e.execs_charged.saturating_add(execs);
        e.edges_seen = e.edges_seen.saturating_add(edges_seen);
        e.fuzz_wall_secs = e.fuzz_wall_secs.saturating_add(wall_secs);
        if plateau.is_some() {
            e.plateau = plateau;
        }
        if etr.is_some() {
            e.etr = etr;
        }
        if sfi.is_some() {
            e.sfi = sfi;
        }
        e.status = Some(match state {
            FuzzState::Dry => DirectionStatus::Dry,
            FuzzState::BudgetSpent => DirectionStatus::BudgetSpent,
            FuzzState::Interrupted => DirectionStatus::Interrupted,
            // 不知道就不覆盖已知状态（Dry/GateRejected/BudgetSpent 都保留）；
            // **但必须释放租约**：`Leased` 是死状态 —— `lease()` 拒绝它、
            // `available()` 排除它、`register()` 也不会重置 —— 留在 `Leased` 的方向
            // 从此既不会再被投放，也不叫已消费（2026-11-28 复核 B：
            // `novelty_exhausted → Unknown` 就是这样把方向永久卡住的）。
            FuzzState::Unknown => match e.status() {
                DirectionStatus::Leased => DirectionStatus::Pooled,
                other => other,
            },
        });
    }

    /// 可领的方向（按登记顺序）：排除已消费与**已被领走**的。
    pub fn available(&self) -> Vec<String> {
        self.rows
            .iter()
            .filter(|(_, r)| {
                let s = r.status();
                !s.consumed() && s != DirectionStatus::Leased
            })
            .map(|(fp, _)| fp.clone())
            .collect()
    }
}

fn parse_status(s: &str) -> Option<DirectionStatus> {
    Some(match s {
        "pooled" => DirectionStatus::Pooled,
        "leased" => DirectionStatus::Leased,
        "dry" => DirectionStatus::Dry,
        "budget_spent" => DirectionStatus::BudgetSpent,
        "interrupted" => DirectionStatus::Interrupted,
        "gate_rejected" => DirectionStatus::GateRejected,
        // 旧 schema 迁移：sufficient/exhausted 都是"消费"，归 Dry；
        // zero_hit 当时被误用在 gate 拒上，归 GateRejected；partial 不消费。
        "sufficient" | "exhausted" => DirectionStatus::Dry,
        "zero_hit" => DirectionStatus::GateRejected,
        "partial" => DirectionStatus::BudgetSpent,
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn steps_are_five_and_ordered() {
        let mut s = Step::first();
        let mut got = vec![s.index()];
        while let Some(n) = s.next() {
            s = n;
            got.push(s.index());
        }
        assert_eq!(got, vec![1, 2, 3, 4, 5]);
        assert_eq!(Step::Edit1.next(), Some(Step::Edit2));
        assert_eq!(Step::EditAfterRewrite2.next(), None);
    }

    #[test]
    fn rewrite_is_the_third_submission() {
        assert!(Step::Rewrite.is_rewrite());
        assert!(!Step::Edit2.is_rewrite());
        assert_eq!(Step::Rewrite.index(), 3);
    }

    #[test]
    fn dryness_comes_from_stop_reason_not_saturated() {
        // 政策判干：边际/饱和/零边/收敛 + ≥3 有效片 + 有覆盖
        for reason in ["marginal", "saturated", "zero_edge_streak", "converged"] {
            assert_eq!(
                crate::campaign::fuzz_state(true, Some(reason), 3, Some(10)),
                FuzzState::Dry,
                "{reason} 应判干"
            );
            // 片数不足 → 不够"干"的证据
            assert_eq!(
                crate::campaign::fuzz_state(true, Some(reason), 2, Some(10)),
                FuzzState::Unknown,
                "{reason}+2 片不该判干"
            );
        }
        // 预算跑满 ≠ 干
        assert_eq!(
            crate::campaign::fuzz_state(true, Some("slice_ceiling"), 4, Some(10)),
            FuzzState::BudgetSpent
        );
        // 新证据枯竭**不判干**（与 StopReason::is_dry() 同一口径）：它只说明"这批输入
        // 重复多"，不是"这个方向挖干了"。判干会让方向分配永久停止投放。
        for slices in [1u32, 4u32] {
            assert_eq!(
                crate::campaign::fuzz_state(true, Some("novelty_exhausted"), slices, Some(10)),
                FuzzState::Unknown,
                "novelty_exhausted 不得判干（slices={slices}）"
            );
        }
        // 中断类永不算干
        for reason in ["interrupted", "seed_self_crash", "artifact_cap"] {
            assert_eq!(
                crate::campaign::fuzz_state(true, Some(reason), 4, Some(10)),
                FuzzState::Interrupted,
                "{reason} 不该算干"
            );
        }
        assert_eq!(
            crate::campaign::fuzz_state(false, None, 0, None),
            FuzzState::Interrupted
        );
    }

    #[test]
    fn settle_consumes_dry_and_keeps_budget_spent_available() {
        let dir = std::env::temp_dir().join(format!("ffdir_settle_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut l = DirectionLedger::load(&dir);
        l.register("fp_dry", "dir-dry");
        l.register("fp_budget", "dir-budget");
        l.lease("fp_dry");
        l.lease("fp_budget");
        l.settle_fuzz(
            "fp_dry",
            FuzzState::Dry,
            3,
            1000,
            42,
            Some("marginal".into()),
            Some(0.75),
            Some(0.0),
            1766,
        );
        assert_eq!(l.rows["fp_dry"].status(), DirectionStatus::Dry);
        assert!(l.rows["fp_dry"].status().consumed());
        assert_eq!(l.rows["fp_dry"].valid_slices, 3);
        assert_eq!(l.rows["fp_dry"].edges_seen, 42);
        l.settle_fuzz("fp_budget", FuzzState::BudgetSpent, 4, 9, 7, None, None, None, 10);
        assert_eq!(l.rows["fp_budget"].status(), DirectionStatus::BudgetSpent);
        assert!(!l.rows["fp_budget"].status().consumed(), "预算跑满不算干");
        // available 只含未消费且未被领走的
        let avail = l.available();
        assert!(avail.contains(&"fp_budget".to_string()), "{avail:?}");
        assert!(!avail.contains(&"fp_dry".to_string()));
        // Unknown 不覆盖已知状态
        l.settle_fuzz("fp_budget", FuzzState::Unknown, 0, 0, 0, None, None, None, 0);
        assert_eq!(l.rows["fp_budget"].status(), DirectionStatus::BudgetSpent);
        l.save().unwrap();
        let back = DirectionLedger::load(&dir);
        assert_eq!(back.rows["fp_dry"].status(), DirectionStatus::Dry);
        assert_eq!(back.rows["fp_budget"].status(), DirectionStatus::BudgetSpent);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// `Unknown` 必须把租约放回池子：否则方向永久停在 `Leased`（不可领、也不叫已消费）。
    #[test]
    fn settle_unknown_releases_lease_instead_of_parking_it() {
        let mut l = DirectionLedger::default();
        l.register("fp", "dir");
        assert!(l.lease("fp"));
        assert_eq!(l.rows["fp"].status(), DirectionStatus::Leased);
        assert!(!l.available().contains(&"fp".to_string()), "租出中不可再领");

        // novelty_exhausted / 旧数据 / 测不到 → Unknown
        l.settle_fuzz("fp", FuzzState::Unknown, 1, 10, 0, None, None, None, 10);
        assert_eq!(
            l.rows["fp"].status(),
            DirectionStatus::Pooled,
            "Unknown 必须释放租约，不能留在 Leased"
        );
        assert!(
            l.available().contains(&"fp".to_string()),
            "释放后应回到可领池"
        );

        // 已消费的状态不许被 Unknown 复活
        l.settle_fuzz("fp", FuzzState::Dry, 4, 10, 5, None, None, None, 10);
        l.settle_fuzz("fp", FuzzState::Unknown, 1, 0, 0, None, None, None, 0);
        assert_eq!(l.rows["fp"].status(), DirectionStatus::Dry);
    }

    /// 租约是"同一方向不许同时派给两个槽"的唯一拦截点：第二次必须失败。
    #[test]
    fn lease_refuses_a_second_holder() {
        let mut l = DirectionLedger::default();
        l.register("fp", "dir");
        assert!(l.lease("fp"), "第一次领走");
        assert!(!l.lease("fp"), "已在别人手里，不能再领");
        assert!(!l.available().contains(&"fp".to_string()));
        // 结算成 Unknown 之后可以再领
        l.settle_fuzz("fp", FuzzState::Unknown, 1, 1, 0, None, None, None, 1);
        assert!(l.lease("fp"), "释放后可以再领");
    }

    #[test]
    fn gate_rejected_is_consumed_but_never_called_zero_hit() {
        let mut l = DirectionLedger::default();
        l.register("a", "a");
        l.lease("a");
        l.mark_gate_rejected("a");
        assert_eq!(l.rows["a"].status(), DirectionStatus::GateRejected);
        assert!(l.rows["a"].status().consumed());
        assert!(!l.lease("a"), "已消费的方向不能再领");
        assert!(l.available().is_empty());
    }

    #[test]
    fn legacy_status_migrates() {
        assert_eq!(parse_status("sufficient"), Some(DirectionStatus::Dry));
        assert_eq!(parse_status("exhausted"), Some(DirectionStatus::Dry));
        assert_eq!(
            parse_status("zero_hit"),
            Some(DirectionStatus::GateRejected)
        );
        assert_eq!(
            parse_status("partial"),
            Some(DirectionStatus::BudgetSpent)
        );
    }
}
