//! 精英选举裁决（纯函数、零 I/O）。
//!
//! ## 为什么换判据
//!
//! 旧判据是**存量覆盖**（`covered + banked` 的绝对分支数）+ 同轮 `execs` 破平。
//! 但每轮每 lane 的 fork 数由上一轮实测 RSS 推导、上轮精英再拿 1.5× 加成，
//! 于是形成自我强化环：**fork 多 → execs 多 → 覆盖高 → 继续当选 → 下轮 fork 更多**。
//! 覆盖面被资源差而非 harness 质量决定。
//!
//! ## 判据
//!
//! 主判据换成**边际增量** `Δ_i = |H_i ∩ 𝒟 \ B|`（本候选相对"现任精英冻结的命中集合"
//! 新覆盖的站点数）。`B` 就是现任 `elite.json` 里冻结的 `hit_set`，它在相位内不变，
//! 所有候选共用同一参照，因此可比。
//!
//! 被否掉的两种基线：
//! - **本 lane 上一轮**：harness 每轮重生成、id 从 0001 重置、语料被统一继承，
//!   "同一 lane"不是同一个体；且上轮高分的 lane 基线高 → Δ 低，判据会系统性
//!   奖励上轮的输家（自强化环反号复现，变成震荡轮换）。
//! - **开跑前 `-runs=0` 回放实测的 `cov_start`**：统一继承精英语料后四路起点几乎相同，
//!   `cov_end - cov_start` 的排序与 `covered` 排序同构 —— 付了一次回放的钱，
//!   却没有改变任何结论。
//!
//! ## 四道闸门（任一不满足就退回旧判据，绝不静默降级）
//!
//! 1. 必须是 Election 相位（Exploit 相位有 1.5× 资源加成，Δ 被资源污染）；
//! 2. 各 lane 实际 fork 必须相等（编排层给的是**上限**，执行层会按实测 RSS 重算，
//!    重 harness 的 lane 可能被降到 min 以下）；
//! 3. 量纲必须统一（edges 兜底值不许与 branches 混比）；
//! 4. 至少两个候选（只有一个候选时无从"选举"）。
//!
//! ## 为什么保留棘轮
//!
//! 本模块只决定"在可换人的范围内选谁"，不决定"能不能换"。候选仍要过调用方的
//! 覆盖棘轮（`regressed_beyond_noise`）：实测过"30 命中、novelty=10 顶掉 42 命中"
//! 把 12 个已冻结站点打包丢掉的案例。Δ 高但存量回退的候选必须被棘轮拦下。

/// 卫冕上限：同一血脉连续当选不得超过这么多次。
pub const REIGN_CAP: u32 = 2;

/// band 的相对下限：5% 的当前覆盖。
const BAND_REL_PCT: u64 = 5;
/// band 的绝对下限（站点数）。低于这个量级的差是单轮噪声。
const BAND_ABS_MIN: u64 = 5;

/// 一个参选候选。
#[derive(Debug, Clone)]
pub struct Ballot {
    /// 本轮 harness id（`0001`…）。只用于排序确定性，不跨轮比较。
    pub harness: String,
    /// `Δ_i = |H_i \ B|`：相对现任冻结命中集合的新增站点数。
    pub cov_delta: u64,
    /// 本候选的存量覆盖（分支站点数）。只用于否决，不用于排序。
    pub covered: u64,
    /// harness 源码行数（同覆盖下越短越好，防膨胀）。
    pub lines: u64,
    /// 轮转欠账：该血脉距上次当选的轮数（从未当选 = 轮次号）。
    pub debt: u32,
    /// 本候选是否就是现任精英的逐字节复制体（同一血脉）。
    pub is_incumbent: bool,
    /// `covered` 的量纲是否为 branches（false = edges 兜底，不可比）。
    pub unit_is_branches: bool,
}

/// 裁决所需的外部条件。
#[derive(Debug, Clone)]
pub struct Context {
    /// 当前轮号（只用于日志，不参与判定）。
    pub round: u32,
    /// 是否 Election 相位。
    pub election_phase: bool,
    /// 各 lane 实际 fork 是否完全相等。
    pub forks_uniform: bool,
    /// `|B|`：现任精英冻结命中集合的大小。
    pub covered_base: u64,
    /// 历史最高覆盖水位（不能拿现任当锚：卫冕上限每 2 轮换一个 band 内更弱的，
    /// 会把锚一起拉低，5% 逐相位单调侵蚀）。
    pub covered_hwm: u64,
    /// 冻结分母的站点总数；0 = 未知（不做 headroom 夹子）。
    pub denominator_total: u64,
    /// 现任已连任次数（0 = 上轮刚换人）。
    pub reign: u32,
}

/// 裁决结论。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    /// 前置条件不满足：调用方**保持原判据**（存量覆盖）的结果，不做任何替换。
    Fallback(&'static str),
    /// 明确保留现任（例如全轮候选都比历史水位退得更多）。
    Keep(&'static str),
    /// 选出一名新候选（`winner` 是 `ballots` 的下标）。
    Elect {
        winner: usize,
        reason: &'static str,
        /// 冠军与最大 Δ 的差距（0 = 就是最大）。
        margin: u64,
        /// 本轮实际使用的 band。
        band: u64,
        /// 冠军是否只是"落在 band 内"（而非独立领先）。
        band_hit: bool,
    },
}

/// `band = clamp(ceil(5% × |B|), 5, headroom/4)`。
///
/// 分母取 `|B|` 而不是冻结分母总量：`Δ` 只有几十条量级，而分母总量是几千到几万，
/// 按总量取 5% 会让 band 比 `Δ` 大一个数量级 → 全员平局，判据失去分辨率。
///
/// 上限 `headroom/4` 是死锁保护：残差只剩 40 个站点时 band=100 会吞掉所有候选，
/// 永远平局就是判据死掉。
pub fn band(covered_base: u64, covered_hwm: u64, denominator_total: u64) -> u64 {
    let rel = (covered_base * BAND_REL_PCT).div_ceil(100);
    let raw = rel.max(BAND_ABS_MIN);
    if denominator_total > covered_hwm {
        let cap = ((denominator_total - covered_hwm) / 4).max(1);
        raw.min(cap).max(1)
    } else {
        raw
    }
}

/// 在 band 内排序用的键：欠账高者优先，其次 Δ、存量、行数少、名字（确定性）。
fn band_key(b: &Ballot) -> (u32, u64, u64, u64, &str) {
    (b.debt, b.cov_delta, b.covered, u64::MAX - b.lines, b.harness.as_str())
}

/// 执行一次选举。
pub fn elect(ballots: &[Ballot], ctx: &Context) -> Verdict {
    if !ctx.election_phase {
        return Verdict::Fallback("exploit_phase_unequal_forks");
    }
    if !ctx.forks_uniform {
        return Verdict::Fallback("forks_unequal");
    }
    if ballots.len() < 2 {
        return Verdict::Fallback("no_contest");
    }
    if ballots.iter().any(|b| !b.unit_is_branches) {
        return Verdict::Fallback("unit_mismatch");
    }
    let b = band(ctx.covered_base, ctx.covered_hwm, ctx.denominator_total);
    // 否决锚在**历史最高水位**，不是现任：见 `Context::covered_hwm` 的注释。
    let survivors: Vec<usize> = (0..ballots.len())
        .filter(|i| ballots[*i].covered.saturating_add(b) >= ctx.covered_hwm)
        .collect();
    if survivors.is_empty() {
        return Verdict::Keep("all_regressed");
    }
    let dmax = survivors
        .iter()
        .map(|i| ballots[*i].cov_delta)
        .max()
        .unwrap_or(0);
    // 单领带：以 max 为参照，保证全序。两两差 `|Δi−Δj| ≤ band` 不满足传递性，
    // 四个候选可以出现循环偏好，结论会依赖比较顺序。
    let mut pool: Vec<usize> = survivors
        .iter()
        .copied()
        .filter(|i| dmax.saturating_sub(ballots[*i].cov_delta) <= b)
        .collect();
    // 卫冕上限：连任已满，只要有非现任候选在 band 内就必须让位。
    let mut capped = false;
    if ctx.reign >= REIGN_CAP {
        let challengers: Vec<usize> = pool
            .iter()
            .copied()
            .filter(|i| !ballots[*i].is_incumbent)
            .collect();
        if !challengers.is_empty() {
            pool = challengers;
            capped = true;
        }
    }
    let band_hit = pool.len() > 1;
    // 迟滞：现任仍在 band 内就留任。换人必须由"Δ 超出 band"或"卫冕上限"或
    // "现任跌破否决线"触发 —— 否则每轮都会因为单轮噪声换一次人，语料每轮重置。
    let winner = match pool.iter().copied().find(|i| ballots[*i].is_incumbent) {
        Some(i) => i,
        None => *pool
            .iter()
            .max_by_key(|i| band_key(&ballots[**i]))
            .expect("pool 非空"),
    };
    let reason = if ballots[winner].is_incumbent {
        "incumbent_holds"
    } else if capped {
        "reign_cap"
    } else if band_hit {
        "band_rotation"
    } else {
        "unique_best"
    };
    Verdict::Elect {
        winner,
        reason,
        margin: dmax.saturating_sub(ballots[winner].cov_delta),
        band: b,
        band_hit,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ballot(name: &str, delta: u64, covered: u64) -> Ballot {
        Ballot {
            harness: name.to_string(),
            cov_delta: delta,
            covered,
            lines: 100,
            debt: 0,
            is_incumbent: false,
            unit_is_branches: true,
        }
    }

    fn ctx() -> Context {
        Context {
            round: 2,
            election_phase: true,
            forks_uniform: true,
            covered_base: 1_000,
            covered_hwm: 1_000,
            denominator_total: 4_000,
            reign: 1,
        }
    }

    #[test]
    fn band_scales_with_base_and_is_clamped_by_headroom() {
        assert_eq!(band(100, 100, 10_000), 5, "5% × 100 = 5 → 绝对下限");
        assert_eq!(band(1_000, 1_000, 10_000), 50, "5% × 1000");
        // 残差只有 40：headroom/4 = 10，band 被夹到 10，否则永远平局。
        assert_eq!(band(1_000, 9_960, 10_000), 10);
        // 分母未知时不夹。
        assert_eq!(band(1_000, 1_000, 0), 50);
    }

    #[test]
    fn fallback_when_gates_fail() {
        let bs = [ballot("0001", 30, 1_000), ballot("0002", 10, 1_000)];
        let mut c = ctx();
        c.election_phase = false;
        assert_eq!(elect(&bs, &c), Verdict::Fallback("exploit_phase_unequal_forks"));
        let mut c = ctx();
        c.forks_uniform = false;
        assert_eq!(elect(&bs, &c), Verdict::Fallback("forks_unequal"));
        assert_eq!(elect(&bs[..1], &ctx()), Verdict::Fallback("no_contest"));
        let mut bad = ballot("0003", 99, 1_000);
        bad.unit_is_branches = false;
        assert_eq!(
            elect(&[ballot("0001", 1, 1_000), bad], &ctx()),
            Verdict::Fallback("unit_mismatch")
        );
    }

    #[test]
    fn candidate_must_beat_incumbent_by_more_than_band() {
        let mut inc = ballot("0001", 0, 1_000);
        inc.is_incumbent = true;
        // band = 50；挑战者 Δ=40 落在 band 内 → 现任留任（迟滞）。
        let close = [inc.clone(), ballot("0002", 40, 1_020)];
        assert_eq!(
            elect(&close, &ctx()),
            Verdict::Elect {
                winner: 0,
                reason: "incumbent_holds",
                margin: 40,
                band: 50,
                band_hit: true
            }
        );
        // Δ=120 超出 band → 换人。
        let clear = [inc, ballot("0002", 120, 1_120)];
        match elect(&clear, &ctx()) {
            Verdict::Elect { winner, reason, .. } => {
                assert_eq!(winner, 1);
                assert_eq!(reason, "unique_best");
            }
            other => panic!("应为 Elect，实际 {other:?}"),
        }
    }

    #[test]
    fn reign_cap_forces_yield_only_to_a_qualified_challenger() {
        let mut inc = ballot("0001", 0, 1_000);
        inc.is_incumbent = true;
        let mut c = ctx();
        c.reign = REIGN_CAP;
        // 挑战者 Δ 在 band 内但通过否决 → 必须让位。
        match elect(&[inc.clone(), ballot("0002", 10, 990)], &c) {
            Verdict::Elect { winner, reason, .. } => {
                assert_eq!(winner, 1);
                assert_eq!(reason, "reign_cap");
            }
            other => panic!("应为 Elect，实际 {other:?}"),
        }
        // 挑战者跌破否决线（990 + 50 < 1000？否 → 仍通过）。真正跌破的是 900。
        // hwm=1000、band=50 → 900 + 50 = 950 < 1000 → 被否决，现任留任。
        match elect(&[inc, ballot("0002", 50, 900)], &c) {
            Verdict::Elect { winner, reason, .. } => {
                assert_eq!(winner, 0);
                assert_eq!(reason, "incumbent_holds");
            }
            other => panic!("应为 Elect，实际 {other:?}"),
        }
    }

    #[test]
    fn rotation_debt_breaks_band_ties_deterministically() {
        let mut a = ballot("0001", 60, 1_060);
        let mut b = ballot("0002", 60, 1_060);
        a.debt = 1;
        b.debt = 7;
        // 现任已满任期 → 两个挑战者平手，欠账高者当选。
        let mut c = ctx();
        c.reign = REIGN_CAP;
        match elect(&[a.clone(), b.clone()], &c) {
            Verdict::Elect { winner, reason, .. } => {
                assert_eq!(winner, 1, "欠账高的应当选");
                assert_eq!(reason, "reign_cap");
            }
            other => panic!("应为 Elect，实际 {other:?}"),
        }
        // 平手且欠账相同 → 用名字做确定性尾键（同一输入同一结论，台账可 replay）。
        let x = ballot("0002", 60, 1_060);
        let y = ballot("0001", 60, 1_060);
        match elect(&[x, y], &c) {
            Verdict::Elect { winner, .. } => assert_eq!(winner, 0, "同分取名字序最大的，保证确定性"),
            other => panic!("应为 Elect，实际 {other:?}"),
        }
    }

    #[test]
    fn veto_uses_high_water_mark_not_incumbent() {
        // 现任本身已经掉到水位之下：给它一次翻盘机会，但候选仍须过否决线。
        let mut inc = ballot("0001", 0, 800);
        inc.is_incumbent = true;
        let c = Context {
            covered_hwm: 1_000,
            covered_base: 800,
            ..ctx()
        };
        // band = clamp(5%×800=40, 5, 3000/4) = 40。候选 900 < 1000-40 → 否决，
        // 现任 800 也被否决 → 全员跌破 → Keep（保留现任并记账，不换更差的）。
        assert_eq!(elect(&[inc, ballot("0002", 5, 900)], &c), Verdict::Keep("all_regressed"));
    }

    #[test]
    fn veto_threshold_is_inclusive() {
        // covered + band == hwm 恰好通过（边界不许把一个候选无理由地拒掉）。
        let mut inc = ballot("0001", 0, 1_000);
        inc.is_incumbent = true;
        let c = Context { covered_hwm: 1_050, ..ctx() };
        // band = clamp(5%×1000=50,5,..) = 50 → 1000+50 = 1050 == hwm → 通过。
        match elect(&[inc, ballot("0002", 80, 1_050)], &c) {
            Verdict::Elect { winner, .. } => assert_eq!(winner, 1),
            other => panic!("应为 Elect，实际 {other:?}"),
        }
    }
}
