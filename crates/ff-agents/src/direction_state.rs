//! 方向账本 + 三段式提交状态机（2026-11-26，用户拍板的流程）。
//!
//! 规则（用户确认，不允许改流程）：
//! - 每方向最多 5 次验收提交：Edit1 → Edit2 → Rewrite → EditAfterRewrite1 → EditAfterRewrite2；
//! - 任何一步成功即进 campaign；5 步全失败才换方向；
//! - 换方向后重复同样的 5 步；直到某方向成功，或所有方向都已被"充分 fuzz"。
//!
//! 本模块只放**纯逻辑**（状态转移、充分判据、账本读写），不碰 fanout/LLM；
//! 便于单测，也便于之后集成时保持流程原样。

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
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DirectionStatus {
    /// 还没被任何槽领走。
    Pooled,
    /// 正在被某个槽使用。
    Leased,
    /// 已充分 fuzz（满足 C1）→ 消耗。
    Sufficient,
    /// 跑过一部分就被换掉：不算消耗，但累计墙钟 ≥1 片时升级为 Exhausted。
    Partial,
    /// 零命中（Z1<10 或 coverage=0）→ 直接消耗 + 冷却。
    ZeroHit,
    /// 累计预算到 1 片、未判充分 → 视同消耗，防止"每方向跑一会儿就换"刷穿池子。
    Exhausted,
}

impl DirectionStatus {
    pub fn label(self) -> &'static str {
        match self {
            DirectionStatus::Pooled => "pooled",
            DirectionStatus::Leased => "leased",
            DirectionStatus::Sufficient => "sufficient",
            DirectionStatus::Partial => "partial",
            DirectionStatus::ZeroHit => "zero_hit",
            DirectionStatus::Exhausted => "exhausted",
        }
    }

    /// 是否已从可领池里移除。
    pub fn consumed(self) -> bool {
        matches!(
            self,
            DirectionStatus::Sufficient | DirectionStatus::ZeroHit | DirectionStatus::Exhausted
        )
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

/// "充分 fuzz"判据（C1，2026-11-26 复核）。
///
/// `Saturated`（不是 `certified`：后者要求 4 片零边尾窗）+ ≥3 有效片 + ETR≥0.8 +
/// SFI<0.5 + 覆盖>0。阈值可用环境变量覆盖，便于实测标定。
pub fn sufficiently_fuzzed(
    plateau: Option<&str>,
    certified: bool,
    valid_slices: u32,
    etr: f64,
    sfi: f64,
    coverage: u64,
) -> bool {
    // 真实标签形如 `saturated(窗口N片, μ下一片=1.50)`（campaign.rs），
    // 精确相等会让 C1 永不成立（2026-11-26 复核 blocker）。
    if !plateau.map(|p| p.starts_with("saturated")).unwrap_or(false) {
        return false;
    }
    let min_slices = env_f64("FF_DIRECTION_MIN_SLICES", 3.0) as u32;
    let min_etr = env_f64("FF_DIRECTION_MIN_ETR", 0.8);
    let max_sfi = env_f64("FF_DIRECTION_MAX_SFI", 0.5);
    if valid_slices < min_slices.max(1) {
        return false;
    }
    if etr < min_etr || sfi >= max_sfi {
        return false;
    }
    if coverage == 0 {
        return false;
    }
    // `certified` 只用于留痕：严格判据下也接受（它本身就意味着 4 片零边）。
    let _ = certified;
    true
}

fn env_f64(name: &str, default: f64) -> f64 {
    std::env::var(name)
        .ok()
        .and_then(|v| v.parse::<f64>().ok())
        .filter(|v| *v > 0.0)
        .unwrap_or(default)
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
        let body = serde_json::json!({"schema": "direction_state_v1", "directions": dirs});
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

    /// 领走一个方向；已被消耗的不可领。
    pub fn lease(&mut self, fingerprint: &str) -> bool {
        let e = self.rows.entry(fingerprint.to_string()).or_default();
        if e.fingerprint.is_empty() {
            e.fingerprint = fingerprint.to_string();
        }
        if e.status().consumed() {
            return false;
        }
        e.status = Some(DirectionStatus::Leased);
        true
    }

    /// 一个方向已被充分 fuzz：消耗。
    pub fn mark_sufficient(&mut self, fingerprint: &str) {
        let e = self.rows.entry(fingerprint.to_string()).or_default();
        e.status = Some(DirectionStatus::Sufficient);
    }

    pub fn mark_zero_hit(&mut self, fingerprint: &str) {
        let e = self.rows.entry(fingerprint.to_string()).or_default();
        e.status = Some(DirectionStatus::ZeroHit);
    }

    /// 记录一次不充分的使用：`Partial`（**不算消耗**）。
    ///
    /// 2026-11-26 复核 blocker：旧实现"累计墙钟 ≥1 片就升级 Exhausted"：
    /// (a) 与 C1 的 `min_slices=3` 自相矛盾（3 片之前就被消耗）；
    /// (b) 实质给"换方向"加了一条用户明确禁止的额外限制。
    /// 现在只记账：够不够充分由 C1 / zero_hit 判，不用墙钟替代。
    pub fn mark_partial(&mut self, fingerprint: &str, wall_secs: u64) {
        let e = self.rows.entry(fingerprint.to_string()).or_default();
        e.fuzz_wall_secs = e.fuzz_wall_secs.saturating_add(wall_secs);
        if e.status().consumed() {
            return;
        }
        e.status = Some(DirectionStatus::Partial);
    }

    /// 可领的方向（按登记顺序）。
    pub fn available(&self) -> Vec<String> {
        self.rows
            .iter()
            .filter(|(_, r)| !r.status().consumed())
            .map(|(fp, _)| fp.clone())
            .collect()
    }
}

fn parse_status(s: &str) -> Option<DirectionStatus> {
    Some(match s {
        "pooled" => DirectionStatus::Pooled,
        "leased" => DirectionStatus::Leased,
        "sufficient" => DirectionStatus::Sufficient,
        "partial" => DirectionStatus::Partial,
        "zero_hit" => DirectionStatus::ZeroHit,
        "exhausted" => DirectionStatus::Exhausted,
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
    fn c1_requires_all_conditions() {
        assert!(sufficiently_fuzzed(Some("saturated(窗口2片, μ下一片=1.50)"), false, 3, 0.9, 0.1, 10));
        // 不是 saturated
        assert!(!sufficiently_fuzzed(Some("improving"), false, 3, 0.9, 0.1, 10));
        // 片数不足
        assert!(!sufficiently_fuzzed(Some("saturated"), false, 2, 0.9, 0.1, 10));
        // ETR 低
        assert!(!sufficiently_fuzzed(Some("saturated"), false, 3, 0.5, 0.1, 10));
        // SFI 高
        assert!(!sufficiently_fuzzed(Some("saturated"), false, 3, 0.9, 0.8, 10));
        // 零覆盖
        assert!(!sufficiently_fuzzed(Some("saturated"), false, 3, 0.9, 0.1, 0));
    }

    #[test]
    fn partial_stays_partial_and_never_consumes() {
        let dir = std::env::temp_dir().join(format!("ffdir_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut l = DirectionLedger::load(&dir);
        l.register("fp_a", "dir-a");
        assert!(l.lease("fp_a"));
        l.mark_partial("fp_a", 1766);
        l.mark_partial("fp_a", 5000);
        assert_eq!(l.rows["fp_a"].status(), DirectionStatus::Partial);
        assert!(!l.rows["fp_a"].status().consumed(), "partial 不算消耗");
        assert_eq!(l.rows["fp_a"].fuzz_wall_secs, 6766);
        assert_eq!(l.available(), vec!["fp_a".to_string()]);
        l.save().unwrap();
        let back = DirectionLedger::load(&dir);
        assert_eq!(back.rows["fp_a"].status(), DirectionStatus::Partial);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn sufficient_and_zero_hit_are_consumed() {
        let mut l = DirectionLedger::default();
        l.register("a", "a");
        l.register("b", "b");
        l.register("c", "c");
        l.mark_sufficient("a");
        l.mark_zero_hit("b");
        assert!(l.rows["a"].status().consumed());
        assert!(l.rows["b"].status().consumed());
        assert!(!l.rows["c"].status().consumed());
        assert_eq!(l.available(), vec!["c".to_string()]);
        assert!(!l.lease("a"), "已消耗的方向不能再领");
    }
}
