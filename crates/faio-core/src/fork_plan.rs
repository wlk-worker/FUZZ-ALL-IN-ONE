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
pub fn plan_lane_forks(
    measured_rss_mb: &[Option<u64>],
    mem_available_mb: u64,
    default_rss_mb: u64,
    fork_cap: u32,
    elite_bonus: &[bool],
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
    // 精英加成：×1.5（上限 cap），随后统一按预算收缩。
    for (i, bonus) in elite_bonus.iter().enumerate().take(k) {
        if *bonus {
            n[i] = ((n[i] * 3) / 2).clamp(1, cap);
        }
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

    #[test]
    fn no_history_uses_default_and_degenerate_inputs_are_safe() {
        let n = plan_lane_forks(&[None, None], 4_096, 600, 8, &[false, false]);
        assert_eq!(n.len(), 2);
        assert!(n.iter().all(|x| *x >= 1));
        assert!(plan_lane_forks(&[], 4_096, 600, 8, &[]).is_empty());
        assert_eq!(plan_lane_forks(&[Some(100)], 0, 600, 8, &[false]), vec![1]);
    }
}
