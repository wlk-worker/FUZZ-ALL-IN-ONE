//! 精英保留 + 定向补丁 + 选择：让 harness 真正"按结果进化"。
//!
//! 回路（每轮）：
//! 1. **ELITE**：上一轮按固定分母覆盖选出的最优个体（不是重写，而是保留源码）；
//! 2. **MUTATE**：对精英做 K-1 个**方向不同**的定向补丁（补丁必须互不相同）；
//! 3. **EVALUATE**：每个变体各跑 campaign；
//! 4. **SELECT**：按（覆盖分支数, execs）选最优，成为下一轮精英；
//! 5. **CARRY**：写入 lineage，下一轮继续。
//!
//! 这里只放**纯决策**（不含 IO）：方向规划、去重、钳制、选择、lineage 行。
//! 真正的文件读写与派活由 orchestrator / campaign_driver 调用这些函数。

use serde::{Deserialize, Serialize};

/// 定向补丁的方向。**必须两两不同**，否则"多样性"是假的。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Direction {
    /// 补一个覆盖 gap：目标 API 组（来自六级覆盖的 blocker）。
    CoverageGap { api: String },
    /// 把崩溃路径变成非崩溃（只修前置条件，不删操作）。
    FixCrashPath { anchor: String },
    /// 加状态深度：更长的操作序列 / 更多状态切换。
    DeeperSequence,
    /// 加 oracle：对返回值做不变式断言（value oracle）。
    AddOracle { invariant: String },
    /// 无 coverage guidance 时的互斥 fallback 方向（带可执行指令）。
    Custom { label: String, instruction: String },
}

impl Direction {
    pub fn label(&self) -> String {
        match self {
            Direction::CoverageGap { api } => format!("coverage-gap:{api}"),
            Direction::FixCrashPath { anchor } => format!("fix-crash:{anchor}"),
            Direction::DeeperSequence => "deeper-sequence".to_string(),
            Direction::AddOracle { invariant } => format!("oracle:{invariant}"),
            Direction::Custom { label, .. } => label.clone(),
        }
    }

    /// 给 Harness agent 的补丁指令（一句话，可执行）。
    pub fn patch_instruction(&self) -> String {
        match self {
            Direction::CoverageGap { api } => format!(
                "只针对 `{api}` 补操作：保留精英的其它所有操作与常量，\
                 新增的调用必须先满足它的前置条件（索引 clamp / 容量 guard / char boundary）"
            ),
            Direction::FixCrashPath { anchor } => format!(
                "只修 `{anchor}` 这一处前置条件（不删任何操作、不 catch_unwind 整段），\
                 让该路径从崩溃变成继续执行"
            ),
            Direction::DeeperSequence => {
                "只加深状态序列：在精英基础上增加状态切换与操作步数（上限 +50%），\
                 其余逻辑不动"
                    .to_string()
            }
            Direction::AddOracle { invariant } => format!(
                "只加一个 value oracle：断言 `{invariant}`；不许改已有操作。\
                 在文件顶部写 `// ORACLE: {invariant}`"
            ),
            Direction::Custom { instruction, .. } => instruction.clone(),
        }
    }
}

/// 一个变体的派活规格。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VariantSpec {
    /// 这是第几路（0 = 精英本体，原样保留；1.. = 定向补丁）。
    pub slot: u32,
    pub parent: String,
    pub direction: Option<Direction>,
}

/// 规划本轮变体：
/// - slot 0 永远保留精英（原样，只允许修编译）；
/// - slot 1..k-1 各拿一个**不同**方向；
/// - 方向不够时**显式降 K** 并给出原因（不静默重复方向）。
pub fn plan_variants(parent: &str, directions: Vec<Direction>, k: u32) -> (Vec<VariantSpec>, u32, String) {
    let k = k.max(1);
    if k == 1 {
        return (
            vec![VariantSpec {
                slot: 0,
                parent: parent.to_string(),
                direction: None,
            }],
            1,
            "K=1：只保留精英，不做补丁".to_string(),
        );
    }
    // 去重（同样的方向重复出现没有意义）
    let mut uniq: Vec<Direction> = Vec::new();
    for d in directions {
        if !uniq.contains(&d) {
            uniq.push(d);
        }
    }
    let wanted = (k - 1) as usize;
    let mut reason = String::new();
    let used: Vec<Direction> = if uniq.len() >= wanted {
        uniq.into_iter().take(wanted).collect()
    } else {
        reason = format!(
            "方向只有 {} 个 < 需要的 {} 个：显式降 K 到 {}（不重复方向）",
            uniq.len(),
            wanted,
            uniq.len() + 1
        );
        uniq
    };

    let mut specs = vec![VariantSpec {
        slot: 0,
        parent: parent.to_string(),
        direction: None,
    }];
    for (i, d) in used.iter().enumerate() {
        specs.push(VariantSpec {
            slot: (i + 1) as u32,
            parent: parent.to_string(),
            direction: Some(d.clone()),
        });
    }
    let actual = specs.len() as u32;
    (specs, actual, reason)
}

/// 一个变体的评测结果（选择用）。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VariantResult {
    pub slot: u32,
    pub harness_id: String,
    pub direction: Option<String>,
    /// 固定分母下覆盖到的分支数（拿不到就是 None）。
    pub covered_branches: Option<u64>,
    pub execs: u64,
    pub crashed: bool,
}

/// 选择：先比覆盖分支数（None 视为最低），再比 execs；崩溃的变体不能当精英。
pub fn select_best<'a>(results: &'a [VariantResult]) -> Option<&'a VariantResult> {
    results
        .iter()
        .filter(|r| !r.crashed && r.execs > 0)
        .max_by_key(|r| (r.covered_branches.unwrap_or(0), r.execs))
}

/// lineage 的一行（JSONL）。**每轮必须写**，否则"进化"不可归因。
pub fn lineage_line(
    round: u32,
    elite_parent: &str,
    selected: &VariantResult,
    coverage_delta: i64,
) -> String {
    let v = serde_json::json!({
        "round": round,
        "parent": elite_parent,
        "selected_harness": selected.harness_id,
        "slot": selected.slot,
        "direction": selected.direction,
        "covered_branches": selected.covered_branches,
        "execs": selected.execs,
        "coverage_delta": coverage_delta,
    });
    serde_json::to_string(&v).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slots_keep_elite_and_directions_are_distinct() {
        let dirs = vec![
            Direction::CoverageGap { api: "ArrayVec::try_insert".into() },
            Direction::DeeperSequence,
            Direction::AddOracle { invariant: "capacity()==16".into() },
        ];
        let (specs, k, reason) = plan_variants("0002", dirs, 4);
        assert_eq!(k, 4, "{reason}");
        assert_eq!(specs[0].slot, 0);
        assert!(specs[0].direction.is_none(), "slot 0 必须是精英本体");
        let dirs: Vec<String> = specs[1..].iter().map(|s| s.direction.clone().unwrap().label()).collect();
        let uniq: std::collections::BTreeSet<_> = dirs.iter().collect();
        assert_eq!(uniq.len(), dirs.len(), "方向不许重复: {dirs:?}");
    }

    #[test]
    fn insufficient_directions_lower_k_explicitly() {
        let dirs = vec![Direction::DeeperSequence];
        let (specs, k, reason) = plan_variants("0002", dirs, 4);
        assert_eq!(k, 2, "{reason}");
        assert!(reason.contains("显式降 K"), "{reason}");
    }

    #[test]
    fn selection_prefers_coverage_then_execs_and_skips_crashed() {
        let results = vec![
            VariantResult { slot: 0, harness_id: "0001".into(), direction: None, covered_branches: Some(14), execs: 900_000, crashed: false },
            VariantResult { slot: 1, harness_id: "0002".into(), direction: Some("coverage-gap:x".into()), covered_branches: Some(17), execs: 500_000, crashed: false },
            VariantResult { slot: 2, harness_id: "0003".into(), direction: Some("deeper".into()), covered_branches: Some(30), execs: 10, crashed: true },
        ];
        let best = select_best(&results).expect("best");
        assert_eq!(best.harness_id, "0002", "崩溃的不能当精英");
        // 覆盖相同再比 execs
        let mut r2 = results.clone();
        r2[0].covered_branches = Some(17);
        let best = select_best(&r2).expect("best");
        assert_eq!(best.harness_id, "0001", "同覆盖取 execs 更高者");
    }
}
