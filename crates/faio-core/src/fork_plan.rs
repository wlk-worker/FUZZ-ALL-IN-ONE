//! fork 内存调速器（2026-11-24，B′ 改造）。
//!
//! 背景：本机实测（gpac-v2 R1）单个 ASan fuzz 进程 RSS 232–629MB（**同轮不同
//! harness 差 2.7 倍**），fork worker ~490MB；机器 32 核但只有 15GB 内存
//! （可用 ~10GB）。"每路都开 fork=8"= 32 进程 ≈15.7GB → 必然触发内核 OOM，
//! 而内核 SIGKILL 不留 `oom-` artifact —— **真实崩溃输入无声消失**（误伤红线）。
//!
//! 规则（纯函数、零 I/O、不含任何库名）：
//! 1. 总预算 = MemAvailable × 75%（留 25% 给 OS/页缓存/编排进程）；
//! 2. 每 lane 的 RSS 用**上一轮实测**（`peak_rss_kb`）；无历史 → 保守默认值；
//! 3. `N_i = clamp(per_lane_budget / rss_i, 1, cap)`；精英加成 ≤1.5×，同样受预算约束；
//! 4. 超预算时从 worker 最多的 lane 开始降档，**绝不降到 0**（宁可慢，不可饿死）。

/// 每 lane 的 fork worker 数推导。
///
/// * `measured_rss_mb`：每 lane 上一轮实测峰值 RSS（MB）；`None` = 无历史，用 `default_rss_mb`。
/// * `elite_bonus`：该 lane 是否为上轮精英（fork 数 ×1.5，仍受总预算约束）。
/// 返回与输入等长的 fork 数（≥1）。
/// 相位：只有 **Election** 相位产生的覆盖差才允许换精英。
///
/// 2026-11-28 专家裁决：资源差（fork ×1.5）不得影响精英选择，否则
/// "fork 更多 → execs 更多 → 覆盖更高 → 继续当选" 是自我强化环。
/// 选举相位一律均等；加成只在 Exploit 相位、且**只吃内存 slack**，绝不从别人身上扣。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ElectionPhase {
    Election,
    Exploit,
}

pub fn plan_lane_forks(
    measured_rss_mb: &[Option<u64>],
    mem_available_mb: u64,
    default_rss_mb: u64,
    fork_cap: u32,
    elite_bonus: &[bool],
) -> Vec<u32> {
    plan_lane_forks_phased(
        measured_rss_mb,
        mem_available_mb,
        default_rss_mb,
        fork_cap,
        elite_bonus,
        ElectionPhase::Exploit,
    )
}

/// 带相位的版本：`Election` 相位强制全体等 fork 且忽略加成。
/// Election 相位用：把**执行层**也会压出来的差异一起算平，返回全体共用的 fork。
///
/// 为什么需要（2026-11-30）：`plan_lane_forks_phased` 只保证**计划值**相等（取 min）；
/// 执行层还会算 `eff = min(per_lane_budget_mb / 实测RSS, cap)` —— 重 harness 的 lane
/// 实测 RSS 高 → 实际 fork 更少，于是"资源对等"在执行层被打破，精英选举的 Δ 判据
/// 不可用（`forks_uniform=false`），只能退回被资源差污染的存量覆盖判据。
///
/// 这里返回 `min_i(min(planned_i, budget/rss_i))`：所有 lane 用它作为固定 fork
/// （调用方把 `auto_fork_budget_mb` 置 None，避免执行层再逐 lane 重算）。
pub fn equalized_fork(
    planned: &[u32],
    measured_rss_mb: &[Option<u64>],
    per_lane_budget_mb: u64,
    default_rss_mb: u64,
) -> u32 {
    let mut out = u32::MAX;
    for (i, f) in planned.iter().enumerate() {
        let rss = measured_rss_mb
            .get(i)
            .copied()
            .flatten()
            .filter(|v| *v > 0)
            .unwrap_or(default_rss_mb)
            .max(1);
        let by_mem = (per_lane_budget_mb / rss).max(1) as u32;
        out = out.min((*f).min(by_mem).max(1));
    }
    if out == u32::MAX {
        1
    } else {
        out.max(1)
    }
}

pub fn plan_lane_forks_phased(
    measured_rss_mb: &[Option<u64>],
    mem_available_mb: u64,
    default_rss_mb: u64,
    fork_cap: u32,
    elite_bonus: &[bool],
    phase: ElectionPhase,
) -> Vec<u32> {
    let k = measured_rss_mb.len();
    if k == 0 || mem_available_mb == 0 {
        return vec![1; k];
    }
    let budget = mem_available_mb / 4 * 3; // 75%
    let per_lane = budget / k as u64;
    let rss: Vec<u64> = measured_rss_mb
        .iter()
        .map(|m| m.filter(|v| *v > 0).unwrap_or(default_rss_mb).max(1))
        .collect();
    let cap = fork_cap.max(1);
    let mut n: Vec<u32> = rss
        .iter()
        .map(|r| {
            let base = ((per_lane / r).max(1) as u32).min(cap);
            base
        })
        .collect();
    if phase == ElectionPhase::Election {
        // 选举相位：全体取最小值 → 资源完全对等，加成一律 0。
        let min_n = n.iter().copied().min().unwrap_or(1).max(1);
        for v in n.iter_mut() {
            *v = min_n;
        }
        return n;
    }
    // Exploit 相位：加成 ×1.5，但**只吃 slack**（不缩减别人，超预算就跳过）。
    for (i, bonus) in elite_bonus.iter().enumerate().take(k) {
        if !*bonus {
            continue;
        }
        let want = ((n[i] * 3) / 2).clamp(1, cap);
        if want == n[i] {
            continue;
        }
        let used: u64 = n.iter().zip(rss.iter()).map(|(ni, r)| *ni as u64 * r).sum();
        let extra = (want - n[i]) as u64 * rss[i];
        if used + extra <= budget {
            n[i] = want;
        }
        // 无 slack 就**跳过**（不缩减别人）。本 crate 是零 I/O 纯函数层，不打日志；
        // 调用方对比 budget_decision.json 的 fork 计划即可看出是否吃到了加成。
    }
    // 收缩：超预算就从 worker 最多的 lane 降一档，直到装得下（每路至少 1）。
    loop {
        let used: u64 = n.iter().zip(rss.iter()).map(|(ni, r)| *ni as u64 * r).sum();
        if used <= budget {
            break;
        }
        let Some(victim) = n
            .iter()
            .enumerate()
            .filter(|(_, ni)| **ni > 1)
            .max_by_key(|(_, ni)| **ni)
            .map(|(i, _)| i)
        else {
            break; // 全是 1 仍超预算：交给 -rss_limit_mb 与熔断兜底，不再降
        };
        n[victim] -= 1;
    }
    n
}

#[cfg(test)]
mod tests {

    /// 同质目标（POCO 实测 RSS 451/452/455/463，预算 2666）：全体都能拿 5，
    /// 所以 B 方案在真实同质目标上**代价为零**。
    #[test]
    fn equalized_fork_matches_real_poco_rss() {
        let planned = [8u32, 8, 8, 8];
        let rss = [Some(451u64), Some(452), Some(455), Some(463)];
        assert_eq!(super::equalized_fork(&planned, &rss, 2666, 600), 5);
    }

    /// 离群 lane（1400MB）会把全体压到 1：宁可少跑，也要可比。
    #[test]
    fn equalized_fork_outlier_forces_one() {
        let planned = [8u32, 8, 8, 8];
        let rss = [Some(451u64), Some(1400), Some(452), Some(463)];
        assert_eq!(super::equalized_fork(&planned, &rss, 2666, 600), 1);
    }


    /// 2026-11-30：Election 相位要连**执行层**的 RSS 差异一起算平。
    #[test]
    fn equalized_fork_takes_rss_into_account() {
        // 计划都是 8，但第二个 lane 的 RSS 只有一半预算 → 执行层本来会给它 2
        let planned = [8u32, 8, 8];
        let rss = [Some(300u64), Some(1400), Some(300)];
        // 2676/1400 = 1 → 全体压到 1
        assert_eq!(super::equalized_fork(&planned, &rss, 2676, 600), 1);
        // 预算足够时不该压：2676/300 = 8
        assert_eq!(super::equalized_fork(&planned, &[Some(300), Some(300), Some(300)], 2676, 600), 8);
        // 缺 RSS 的 lane 用默认值 600：2676/600 = 4
        assert_eq!(super::equalized_fork(&planned, &[None, None, None], 2676, 600), 4);
        // 计划值本身更小时取计划值
        assert_eq!(super::equalized_fork(&[2u32, 2], &[Some(100), Some(100)], 2676, 600), 2);
    }

    use super::*;

    /// 2026-11-24 实测数据回归：232/482/495/629MB、可用 10GB。
    #[test]
    fn plans_within_memory_budget_with_measured_rss() {
        let rss = [Some(232), Some(482), Some(495), Some(629)];
        let n = plan_lane_forks(&rss, 10_240, 600, 8, &[false, false, false, false]);
        let used: u64 = n.iter().zip(rss.iter()).map(|(ni, r)| *ni as u64 * r.unwrap()).sum();
        assert!(used <= 10_240 / 4 * 3, "超预算: {used}");
        assert!(n.iter().all(|x| *x >= 1), "任何 lane 不得为 0: {n:?}");
        // 轻的 lane 应该拿到不少于重的 lane
        assert!(n[0] >= n[3], "{n:?}");
    }

    /// 4×fork=8 的历史提案在 15GB 机器上必须被此函数自动挡下。
    #[test]
    fn never_exceeds_memory_even_with_big_cap() {
        let rss = [Some(490), Some(490), Some(490), Some(490)];
        let n = plan_lane_forks(&rss, 10_240, 600, 8, &[false; 4]);
        let workers: u32 = n.iter().sum();
        assert!((workers as u64) * 490 <= 10_240 / 4 * 3, "{n:?}");
        assert!(workers < 32, "32 worker 会 OOM，必须被挡下");
    }

    /// 精英加成 ≤1.5×，且不突破预算。
    #[test]
    fn elite_bonus_is_bounded() {
        let rss = [Some(400), Some(400), Some(400), Some(400)];
        let plain = plan_lane_forks(&rss, 10_240, 600, 8, &[false; 4]);
        let bonus = plan_lane_forks(&rss, 10_240, 600, 8, &[true, false, false, false]);
        assert!(bonus[0] * 2 <= plain[0] * 3, "加成超过 1.5×: {bonus:?} vs {plain:?}");
        let used: u64 = bonus.iter().map(|x| *x as u64 * 400).sum();
        assert!(used <= 10_240 / 4 * 3);
    }

    /// 选举相位：**精英身份不得改变 fork**，且全体等 fork。
    ///
    /// 这是"覆盖差 = 资源差"这条自我强化环的唯一结构性解药：如果选举相位
    /// 还让上轮精英拿加成，那么 Δcov 判据再干净也白算。
    #[test]
    fn election_phase_forces_equal_forks_and_ignores_bonus() {
        let rss = [Some(200), Some(400), Some(400), Some(600)];
        let plain = plan_lane_forks_phased(&rss, 10_240, 600, 8, &[false; 4], ElectionPhase::Election);
        let bonus =
            plan_lane_forks_phased(&rss, 10_240, 600, 8, &[true, false, false, false], ElectionPhase::Election);
        assert_eq!(plain, bonus, "选举相位不得因精英身份改变 fork");
        assert!(
            plain.windows(2).all(|w| w[0] == w[1]),
            "选举相位 fork 必须全等: {plain:?}"
        );
    }

    /// 开发相位：加成**只吃 slack**，绝不从其它 lane 身上扣。
    #[test]
    fn exploit_bonus_never_shrinks_other_lanes() {
        let rss = [Some(200); 4];
        let plain = plan_lane_forks_phased(&rss, 3_000, 600, 8, &[false; 4], ElectionPhase::Exploit);
        let bonus =
            plan_lane_forks_phased(&rss, 3_000, 600, 8, &[true, false, false, false], ElectionPhase::Exploit);
        assert_eq!(bonus[1..], plain[1..], "精英加成不得缩减其它 lane: {bonus:?} vs {plain:?}");
        assert!(bonus[0] >= plain[0], "有 slack 时精英应当拿到加成: {bonus:?}");
        let used: u64 = bonus.iter().map(|n| *n as u64 * 200).sum();
        assert!(used <= 3_000 / 4 * 3, "加成后仍须在预算内: {used}");
    }

    #[test]
    fn no_history_uses_default_and_degenerate_inputs_are_safe() {
        let n = plan_lane_forks(&[None, None], 4_096, 600, 8, &[false, false]);
        assert_eq!(n.len(), 2);
        assert!(n.iter().all(|x| *x >= 1));
        assert!(plan_lane_forks(&[], 4_096, 600, 8, &[]).is_empty());
        assert_eq!(plan_lane_forks(&[Some(100)], 0, 600, 8, &[false]), vec![1]);
    }
}
