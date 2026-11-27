//! Phase 0 受控审计：guidance 的 A/B 开关（默认关闭）。
//!
//! 要回答的问题只有一个：**guidance 第 1 节列出的靶点，是否真的把下一轮 harness
//! 引向这些站点**？如果答案是否，那么再好的"提示词工程"也只是在噪声里调参，
//! 应该先补可达性信息（静态 briefing）而不是继续加引导。
//!
//! 方法（同轮内配对，控制预算/提示词/执行层）：
//! - 方向规格先按**难度**排序（入口是否从未被合成 + 未覆盖分支数），再两两配对；
//!   每对里一份走 `Real`（现状），另一份走 `Placebo`（同形状、同条数，靶点换成
//!   **已覆盖** API）。偶数对取 (Real, Placebo)、奇数对取 (Placebo, Real)，
//!   避免"Real 臂专吃深靶点"这种系统性混淆（audit-1 的奇偶分臂就踩了这个坑：
//!   r1→r2 里 Placebo 反而 48.7% vs Real 25.0%，纯粹是 Real 拿到的是需要
//!   `read_image` 才能到达的深靶点）。
//! - 两臂 harness 生成 prompt、token 预算、执行层、分母完全相同；唯一差异是
//!   第 1 节写的是不是真靶点。
//! - 真实靶点集合在两臂都记进 `state/audit_guidance.json`；事后用真实覆盖算
//!   "靶点翻绿率"：Real 臂 = 看过真靶点，Placebo 臂 = 真靶点被藏起来。
//!
//! 约束：
//! - 只在 `FAIO_AUDIT_GUIDANCE=1` 时启用，关闭时行为逐字节不变（`decide` 不被调用）。
//! - 只读覆盖档案，不写分母、不改预算、不改账本口径。
//! - placebo 绝不包含 real 的靶点；池子不够就退回 Real 并在记录里写明原因。

use crate::evolve::{ApiId, DirectionSpec};
use serde::Serialize;
use std::cmp::Reverse;
use std::path::Path;

/// 开关环境变量：`FAIO_AUDIT_GUIDANCE=1` 启用两臂实验。
pub const ENV_AUDIT: &str = "FAIO_AUDIT_GUIDANCE";

/// 审计臂。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Arm {
    /// 现状：渲染真实未覆盖靶点。
    Real,
    /// 对照：同形状占位（已覆盖 API）。
    Placebo,
}

impl Arm {
    pub fn as_str(self) -> &'static str {
        match self {
            Arm::Real => "real",
            Arm::Placebo => "placebo",
        }
    }
}

/// 纯函数版本的开关判定（便于测试，不读环境）。
pub fn enabled_from(raw: Option<&str>) -> bool {
    let Some(v) = raw else { return false };
    let v = v.trim();
    !(v.is_empty()
        || v == "0"
        || v.eq_ignore_ascii_case("false")
        || v.eq_ignore_ascii_case("off"))
}

pub fn enabled() -> bool {
    enabled_from(std::env::var(ENV_AUDIT).ok().as_deref())
}

/// 难度代理：`(入口是否从未被合成, 未覆盖分支数)`。越大越难。
///
/// `EntryNotSynthesized` 表示"现有 harness 从来没有调用过这个 owner"，
/// 它必须靠新 helper 才能打通；`Unreached` 只是没打到分支。两者的可达性差一个量级，
/// 分臂时不能混在一边。
fn difficulty(spec: &DirectionSpec) -> (u8, u32) {
    let entry = u8::from(
        spec.targets
            .iter()
            .any(|t| t.blocker.starts_with("EntryNotSynthesized")),
    );
    let unc: u32 = spec
        .targets
        .iter()
        .map(|t| t.branches_total.saturating_sub(t.branches_covered))
        .sum();
    (entry, unc)
}

/// 按难度排序后两两配对，返回与 `specs` 同序的臂分配。
///
/// 不变量（有单测）：
/// - 两臂数量差 ≤ 1；
/// - 每个完整配对里恰好一 Real 一 Placebo；
/// - 难度最高的两份**不会**同时落在同一臂。
pub fn plan_arms(specs: &[DirectionSpec]) -> Vec<Arm> {
    let mut idx: Vec<usize> = (0..specs.len()).collect();
    idx.sort_by_key(|i| {
        let (e, u) = difficulty(&specs[*i]);
        (Reverse(e), Reverse(u), *i)
    });
    let mut arms = vec![Arm::Real; specs.len()];
    for (pair, chunk) in idx.chunks(2).enumerate() {
        match chunk {
            [a, b] => {
                if pair % 2 == 0 {
                    arms[*a] = Arm::Real;
                    arms[*b] = Arm::Placebo;
                } else {
                    arms[*a] = Arm::Placebo;
                    arms[*b] = Arm::Real;
                }
            }
            [a] => arms[*a] = Arm::Real,
            _ => {}
        }
    }
    arms
}

/// slot 0/2/4… = Real，1/3/5… = Placebo（保留给 `plan_arms` 之外的调用方；
/// 真实跑用 `plan_arms`，不再用这个奇偶规则）。
pub fn arm_for_slot(slot_idx: usize) -> Arm {
    if slot_idx % 2 == 0 {
        Arm::Real
    } else {
        Arm::Placebo
    }
}

/// 从"已覆盖池"给 placebo 挑 `real.len()` 个靶点。
///
/// - 顺序稳定：按 key 排序后从 `cursor` 起环绕取，同一轮不同 slot 拿到不同集合；
/// - 跳过 real 的靶点；池子不足或为空时返回空（调用方退回 Real）。
pub fn placebo_targets(real: &[ApiId], covered: &[ApiId], cursor: usize) -> Vec<ApiId> {
    let want = real.len();
    if want == 0 || covered.is_empty() {
        return Vec::new();
    }
    let real_keys: std::collections::BTreeSet<String> = real.iter().map(|a| a.key()).collect();
    let mut pool: Vec<ApiId> = covered
        .iter()
        .filter(|a| !a.uncovered && a.branches_covered > 0 && !real_keys.contains(&a.key()))
        .cloned()
        .map(sanitize)
        .collect();
    pool.sort_by(|a, b| a.key().cmp(&b.key()));
    pool.dedup_by(|a, b| a.key() == b.key());
    if pool.len() < want {
        return Vec::new();
    }
    let mut out: Vec<ApiId> = Vec::with_capacity(want);
    for step in 0..pool.len() {
        if out.len() == want {
            break;
        }
        let a = pool[(cursor + step) % pool.len()].clone();
        if !out.iter().any(|x| x.key() == a.key()) {
            out.push(a);
        }
    }
    if out.len() < want {
        Vec::new()
    } else {
        out
    }
}

/// 占位靶点必须是"看起来正常"的 API：不带 blocker 标签、不带未覆盖 branch site。
fn sanitize(mut a: ApiId) -> ApiId {
    a.uncovered = false;
    a.blocker = String::new();
    a.branch_sites.clear();
    a
}

/// 单个 slot 的审计决定。
#[derive(Debug, Clone)]
pub struct SlotDecision {
    /// 实际渲染给 agent 的规格（Placebo 时是替换过 targets 的副本）。
    pub shown: DirectionSpec,
    pub arm: Arm,
    /// 为什么是这个臂（空串 = 正常分配）。
    pub note: &'static str,
}

/// 决定一个 slot 走哪个臂。`arm` 由 [`plan_arms`] 预先算好。
pub fn decide(real: &DirectionSpec, covered: &[ApiId], slot_idx: usize, arm: Arm) -> SlotDecision {
    if real.targets.is_empty() {
        // fallback 方向没有具体 API 靶点，无法做对照。
        return SlotDecision {
            shown: real.clone(),
            arm: Arm::Real,
            note: "no_targets",
        };
    }
    match arm {
        Arm::Real => SlotDecision {
            shown: real.clone(),
            arm: Arm::Real,
            note: "",
        },
        Arm::Placebo => {
            let placebo = placebo_targets(&real.targets, covered, slot_idx * 3);
            if placebo.is_empty() {
                return SlotDecision {
                    shown: real.clone(),
                    arm: Arm::Real,
                    note: "covered_pool_exhausted",
                };
            }
            let mut shown = real.clone();
            shown.targets = placebo;
            SlotDecision {
                shown,
                arm: Arm::Placebo,
                note: "placebo",
            }
        }
    }
}

/// 落盘一条 slot 记录（两臂都记真实靶点，便于事后配对比较）。
pub fn slot_record(
    slot: usize,
    harness_id: &str,
    file: &str,
    d: &SlotDecision,
    real: &DirectionSpec,
) -> serde_json::Value {
    let keys = |s: &DirectionSpec| s.targets.iter().map(|t| t.key()).collect::<Vec<_>>();
    let sites = |s: &DirectionSpec| {
        s.targets
            .iter()
            .flat_map(|t| t.branch_sites.iter().cloned())
            .collect::<Vec<_>>()
    };
    let (entry_blocked, uncovered_sum) = difficulty(real);
    serde_json::json!({
        "slot": slot,
        "harness_id": harness_id,
        "file": file,
        "arm": d.arm,
        "note": d.note,
        "difficulty": {"entry_not_synthesized": entry_blocked, "uncovered_branches": uncovered_sum},
        "shown": keys(&d.shown),
        "real": keys(real),
        "shown_sites": sites(&d.shown),
        "real_sites": sites(real),
        "real_branches_covered": real.targets.iter().map(|t| t.branches_covered).collect::<Vec<_>>(),
        "real_branches_total": real.targets.iter().map(|t| t.branches_total).collect::<Vec<_>>(),
    })
}

/// 把 slot 记录包成一轮的审计内容（**含真实靶点，只能写封存文件**）。
pub fn round_record(
    round: &str,
    harness_id: &str,
    slots: &[serde_json::Value],
) -> serde_json::Value {
    let placebo = slots
        .iter()
        .filter(|s| s.get("arm").and_then(|v| v.as_str()) == Some(Arm::Placebo.as_str()))
        .count();
    serde_json::json!({
        "mode": "ab-paired",
        "round": round,
        "harness_id": harness_id,
        "slots": slots.len(),
        "real": slots.len().saturating_sub(placebo),
        "placebo": placebo,
        "records": slots,
    })
}

/// 写进轮目录（agent 可读）的版本：**删掉** `real` / `real_sites` /
/// `real_branches_*`，只留 `arm` / `shown` / `difficulty`。
///
/// 不删的话，Placebo 臂"被藏起来的靶点"就写在 agent 能 `open` 的文件里；
/// 分析要用的真实靶点在 `<base>/audit_sealed/`（沙箱读白名单只到轮目录）。
pub fn public_round_record(
    round: &str,
    harness_id: &str,
    slots: &[serde_json::Value],
) -> serde_json::Value {
    const SECRET_KEYS: [&str; 4] = [
        "real",
        "real_sites",
        "real_branches_covered",
        "real_branches_total",
    ];
    let stripped: Vec<serde_json::Value> = slots
        .iter()
        .map(|s| {
            let mut obj = s.clone();
            if let Some(map) = obj.as_object_mut() {
                for k in SECRET_KEYS {
                    map.remove(k);
                }
            }
            obj
        })
        .collect();
    let placebo = stripped
        .iter()
        .filter(|s| s.get("arm").and_then(|v| v.as_str()) == Some(Arm::Placebo.as_str()))
        .count();
    serde_json::json!({
        "mode": "ab-paired",
        "round": round,
        "harness_id": harness_id,
        "slots": stripped.len(),
        "real": stripped.len().saturating_sub(placebo),
        "placebo": placebo,
        "records": stripped,
    })
}

/// 封存记录：`<base>/audit_sealed/<round>.json`。轮目录之外，agent 读不到。
pub fn write_sealed(
    base: &Path,
    round: &str,
    value: &serde_json::Value,
) -> std::io::Result<()> {
    let dir = base.join("audit_sealed");
    std::fs::create_dir_all(&dir)?;
    let bytes = serde_json::to_vec_pretty(value).unwrap_or_default();
    std::fs::write(dir.join(format!("{round}.json")), bytes)
}

/// 写 `<round>/state/audit_guidance.json`（原子性不敏感：写坏只影响事后分析）。
pub fn write_round(root: &Path, value: &serde_json::Value) -> std::io::Result<()> {
    let dir = root.join("state");
    std::fs::create_dir_all(&dir)?;
    let bytes = serde_json::to_vec_pretty(value).unwrap_or_default();
    std::fs::write(dir.join("audit_guidance.json"), bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::evolve::Direction;

    fn api(owner: &str, method: &str, uncovered: bool, covered: u32, total: u32) -> ApiId {
        let mut a = ApiId::new("m", owner, method, format!("src/{method}.rs"), uncovered);
        a.branches_total = total;
        a.branches_covered = covered;
        if uncovered {
            a.branch_sites = vec![format!("src/{method}.rs:{}:{}", total, covered)];
        }
        a
    }

    fn spec(targets: Vec<ApiId>) -> DirectionSpec {
        DirectionSpec::new(
            Direction::CoverageGap {
                api: targets[0].key(),
            },
            targets,
            Vec::new(),
        )
    }

    /// 构造一份规格：3 个 API、指定 blocker 与未覆盖分支数。
    fn spec_with(owner: &str, blocker: &str, unc: u32) -> DirectionSpec {
        let targets = (0..3)
            .map(|i| {
                let mut a = api(owner, &format!("m{i}"), true, 0, unc);
                a.blocker = blocker.to_string();
                a
            })
            .collect::<Vec<_>>();
        spec(targets)
    }

    #[test]
    fn env_switch_is_off_by_default_and_parses_truthy() {
        assert!(!enabled_from(None));
        for v in ["", "0", "false", "FALSE", "off", " Off "] {
            assert!(!enabled_from(Some(v)), "{v} 不该启用审计");
        }
        for v in ["1", "true", "on", "yes", " 2 "] {
            assert!(enabled_from(Some(v)), "{v} 应该启用审计");
        }
    }

    #[test]
    fn paired_arms_are_balanced_and_mix_difficulty() {
        // 6 份规格：3 份入口未打通（最难），3 份只是分支未到。
        let specs = vec![
            spec_with("Deep", "EntryNotSynthesized/SeedRelated", 9),
            spec_with("Deep", "EntryNotSynthesized/SeedRelated", 8),
            spec_with("Deep", "EntryNotSynthesized/SeedRelated", 7),
            spec_with("Shallow", "Unreached/HarnessRelated", 3),
            spec_with("Shallow", "Unreached/HarnessRelated", 2),
            spec_with("Shallow", "Unreached/HarnessRelated", 1),
        ];
        let arms = plan_arms(&specs);
        let real = arms.iter().filter(|a| **a == Arm::Real).count();
        assert_eq!(real, 3, "6 份规格必须 3/3 平衡: {arms:?}");
        // 难度最高的两份不能同臂（否则又是 audit-1 那种混淆）。
        assert_ne!(arms[0], arms[1], "最难的两份必须分属两臂: {arms:?}");
        // 深规格最多 2 份在 Real（3 份里至少 1 份进 Placebo）。
        let deep_real = arms[0..3].iter().filter(|a| **a == Arm::Real).count();
        assert!(deep_real <= 2, "Real 臂吃下全部深靶点 = 混淆: {arms:?}");
        // 两臂都应拿到至少 1 份深规格之一（跨层）。
        assert!(deep_real >= 1 && arms[3..6].contains(&Arm::Real));
    }

    #[test]
    fn paired_arms_put_one_of_each_in_every_pair() {
        let specs: Vec<DirectionSpec> = (0..6)
            .map(|i| spec_with(&format!("O{i}"), "Unreached/HarnessRelated", i as u32 + 1))
            .collect();
        let arms = plan_arms(&specs);
        // 按难度排序 = 5,4,3,2,1,0；配对 (0,5) (1,4) (2,3) 各一对一错。
        for i in 0..3 {
            let a = arms[i];
            let b = arms[5 - i];
            assert_ne!(a, b, "配对 ({i},{}) 必须一 Real 一 Placebo: {arms:?}", 5 - i);
        }
    }

    #[test]
    fn single_unpaired_spec_goes_real() {
        let arms = plan_arms(&[spec_with("Only", "Unreached/HarnessRelated", 1)]);
        assert_eq!(arms, vec![Arm::Real]);
    }

    #[test]
    fn placebo_never_contains_a_real_target() {
        let real = spec(vec![
            api("A", "push", true, 0, 4),
            api("A", "pop", true, 1, 3),
            api("A", "insert", true, 2, 5),
        ]);
        let covered = vec![
            api("A", "push", false, 4, 4), // 同名但已覆盖：也必须被排除
            api("B", "get", false, 3, 3),
            api("B", "len", false, 2, 2),
            api("B", "clear", false, 1, 1),
        ];
        let got = placebo_targets(&real.targets, &covered, 0);
        assert_eq!(got.len(), 3);
        let real_keys: std::collections::BTreeSet<String> =
            real.targets.iter().map(|t| t.key()).collect();
        for t in &got {
            assert!(!real_keys.contains(&t.key()), "placebo 复用了真靶点: {}", t.key());
            assert!(!t.uncovered && t.branches_covered > 0);
            assert!(t.blocker.is_empty(), "占位靶点不该带 blocker 标签");
            assert!(t.branch_sites.is_empty());
        }
    }

    #[test]
    fn placebo_is_deterministic_and_rotates_across_slots() {
        let real = spec(vec![
            api("A", "push", true, 0, 4),
            api("A", "pop", true, 1, 3),
            api("A", "insert", true, 2, 5),
        ]);
        let covered: Vec<ApiId> = (0..6)
            .map(|i| api("B", &format!("m{i}"), false, 1, 1))
            .collect();
        let a = placebo_targets(&real.targets, &covered, 0);
        let b = placebo_targets(&real.targets, &covered, 0);
        assert_eq!(
            a.iter().map(|x| x.key()).collect::<Vec<_>>(),
            b.iter().map(|x| x.key()).collect::<Vec<_>>(),
            "同一 seed 必须确定性"
        );
        let c = placebo_targets(&real.targets, &covered, 3);
        assert_ne!(
            a.iter().map(|x| x.key()).collect::<Vec<_>>(),
            c.iter().map(|x| x.key()).collect::<Vec<_>>(),
            "不同 slot 应拿到不同占位集合"
        );
    }

    #[test]
    fn placebo_falls_back_when_pool_is_too_small() {
        let real = spec(vec![
            api("A", "push", true, 0, 4),
            api("A", "pop", true, 1, 3),
            api("A", "insert", true, 2, 5),
        ]);
        // 只有 2 个已覆盖候选 → 凑不满 3 → 必须退回 Real（而不是少写两条）。
        let covered = vec![
            api("B", "get", false, 3, 3),
            api("B", "len", false, 2, 2),
        ];
        let d = decide(&real, &covered, 1, Arm::Placebo);
        assert_eq!(d.arm, Arm::Real);
        assert_eq!(d.note, "covered_pool_exhausted");
        assert_eq!(d.shown.targets, real.targets);
    }

    #[test]
    fn placebo_arm_rewrites_targets_but_keeps_direction() {
        let real = spec(vec![
            api("A", "push", true, 0, 4),
            api("A", "pop", true, 1, 3),
            api("A", "insert", true, 2, 5),
        ]);
        let covered: Vec<ApiId> = (0..4)
            .map(|i| api("B", &format!("m{i}"), false, 1, 1))
            .collect();
        let d = decide(&real, &covered, 1, Arm::Placebo);
        assert_eq!(d.arm, Arm::Placebo);
        assert_eq!(d.shown.targets.len(), 3, "占位必须与真靶点同条数");
        assert_ne!(d.shown.targets, real.targets);
        assert_eq!(d.shown.direction, real.direction, "方向规格本身不变");
    }

    #[test]
    fn fallback_spec_without_targets_stays_real() {
        let s = DirectionSpec::new(
            Direction::Custom {
                label: "fallback-1".into(),
                instruction: "x".into(),
            },
            Vec::new(),
            Vec::new(),
        );
        let d = decide(&s, &[api("B", "m0", false, 1, 1)], 1, Arm::Placebo);
        assert_eq!(d.arm, Arm::Real);
        assert_eq!(d.note, "no_targets");
    }

    #[test]
    fn record_carries_real_targets_for_both_arms() {
        let real = spec(vec![
            api("A", "push", true, 0, 4),
            api("A", "pop", true, 1, 3),
            api("A", "insert", true, 2, 5),
        ]);
        let covered: Vec<ApiId> = (0..4)
            .map(|i| api("B", &format!("m{i}"), false, 1, 1))
            .collect();
        let d = decide(&real, &covered, 1, Arm::Placebo);
        let rec = slot_record(2, "0007", "harness_0007_s2_guidance.md", &d, &real);
        assert_eq!(rec["arm"], "placebo");
        assert_eq!(rec["real"].as_array().map(|a| a.len()), Some(3));
        assert_eq!(rec["shown"].as_array().map(|a| a.len()), Some(3));
        assert!(rec["difficulty"]["uncovered_branches"].as_u64().is_some());
        let round = round_record("r3", "0007", &[rec]);
        assert_eq!(round["placebo"], 1);
        assert_eq!(round["real"], 0);
        assert_eq!(round["mode"], "ab-paired");
    }

    #[test]
    fn public_record_strips_real_targets_while_sealed_keeps_them() {
        let real = spec(vec![
            api("A", "push", true, 0, 4),
            api("A", "pop", true, 1, 3),
            api("A", "insert", true, 2, 5),
        ]);
        let covered: Vec<ApiId> = (0..4)
            .map(|i| api("B", &format!("m{i}"), false, 1, 1))
            .collect();
        let d = decide(&real, &covered, 1, Arm::Placebo);
        let rec = slot_record(2, "0007", "harness_0007_s2_guidance.md", &d, &real);
        let slots = std::slice::from_ref(&rec);

        let full = round_record("r3", "0007", slots);
        assert_eq!(
            full["records"][0]["real"].as_array().map(|a| a.len()),
            Some(3),
            "封存记录必须保留真实靶点"
        );
        let public = public_round_record("r3", "0007", slots);
        for k in ["real", "real_sites", "real_branches_covered", "real_branches_total"] {
            assert!(
                public["records"][0].get(k).is_none(),
                "agent 可读的记录不能带 {k}: {public}"
            );
        }
        assert_eq!(public["records"][0]["arm"], "placebo");
        assert_eq!(
            public["records"][0]["shown"].as_array().map(|a| a.len()),
            Some(3),
            "shown 必须保留（否则分析无法复核）"
        );
        assert_eq!(public["mode"], "ab-paired");
    }

    #[test]
    fn sealed_record_is_written_outside_round_dir() {
        let base = std::env::temp_dir().join(format!("ff-sealed-{}", std::process::id()));
        let rec = serde_json::json!({"records": [{"real": ["a::b"]}]});
        write_sealed(&base, "r3", &rec).expect("write sealed");
        let p = base.join("audit_sealed/r3.json");
        assert!(p.is_file(), "封存文件必须落在 <base>/audit_sealed/ 下");
        let got: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&p).expect("read")).expect("json");
        assert_eq!(got["records"][0]["real"][0], "a::b");
        let _ = std::fs::remove_dir_all(&base);
    }
}
