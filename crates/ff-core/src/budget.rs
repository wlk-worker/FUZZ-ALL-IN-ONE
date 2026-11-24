//! 双层 fuzz 预算：全局层（ONE 共享 corpus + `-fork=8`）与 SP 层
//! （每个 Suspicious Point 独立 binary + 独立 corpus + 短预算）。
//!
//! # 为什么是两层
//!
//! 32 核机器上，K 路并行各起 1 个 libFuzzer 进程是把核浪费在"同一份状态"上
//! （K=1/8/16/32 的覆盖完全相同，见 `docs/anti-duplicate.md`）。正确形态是：
//!
//! 1. **全局层**：只跑一个 harness，所有 worker 共享一份 corpus（libFuzzer `-fork=8`
//!    由父进程做工作分区），把长预算放在这里；
//! 2. **SP 层**：每个 Suspicious Point 有独立 binary（只针对一个假设）和自己的
//!    corpus，预算短，失败互不污染。
//!
//! # 铁律（本模块的可断言不变量）
//!
//! 1. **两层 corpus 永不混用**：`BudgetLayer::Global` 的切片永远只有共享 corpus；
//!    `BudgetLayer::Sp` 的每个切片各自独立 corpus。混用会让"这个新分支是谁跑出来的"
//!    永远算不清（`docs/anti-duplicate.md` §1）。
//! 2. **每个 SP 的预算随 k 单调不增**：SP 池子是固定的 `round_secs * 2/5`，
//!    分配只做整数除法；`k` 变大时 `sp_secs` 只可能变小或不变。
//! 3. **每层切片秒数之和不超过本轮预算，也不超过剩余总预算**：
//!    `global_secs + sp_count * sp_secs <= round_secs` 且
//!    `round_secs * max(1, rounds_left) <= total_fuzz_secs`。
//! 4. **零预算/零轮次必须安全**：`total_fuzz_secs == 0` 或
//!    `rounds_left == 0` 时返回禁用计划（全 0、无 fork），绝不除零、绝不凭空发预算。
//! 5. **本模块零 I/O**：只做算术；落盘与起进程分别在编排层/执行层。

use serde::{Deserialize, Serialize};

/// 计划的契约版本。字段语义变化必须递增。
pub const BUDGET_PLAN_VERSION: u32 = 1;

/// 全局层的 libFuzzer worker 数：32 核机器上 1 个 harness × 8 worker。
pub const GLOBAL_FORK: u32 = 8;

/// 全局层 fork 数（可配）。内存重的目标（ASan 下单次执行数百 MB）应调小，
/// 否则 8 个并发子进程会互相抢内存、并刷出大量"启动即崩"的假 artifact。
pub fn global_fork() -> u32 {
    std::env::var("FF_GLOBAL_FORK")
        .ok()
        .and_then(|v| v.parse::<u32>().ok())
        .unwrap_or_else(adaptive_fork)
}

/// 按机器实际能力推导 fork 数（2026-11-20 评审 P0-4）。
///
/// 为什么需要：固定值两头都会错 ——
///   - 固定 2：32 核上只跑 2 个 worker，实测 duty cycle 只有 21-48%；
///   - 固定 8：15GB 内存下 ASan 子进程单吃 500-900MB，8×0.9=7.2GB 已经贴近上限。
///
/// 通用做法：取 `min(核数/2, 可用内存GB/0.9, 8)`，再夹到 [1, 8]。
/// 这是任何目标都成立的资源约束，不含任何库名。
fn adaptive_fork() -> u32 {
    let cores = std::thread::available_parallelism()
        .map(|n| n.get() as u32)
        .unwrap_or(4);
    // 可用内存（MB）：读 /proc/meminfo 的 MemAvailable（Linux/WSL）
    let mem_mb: u64 = std::fs::read_to_string("/proc/meminfo")
        .ok()
        .and_then(|s| {
            s.lines()
                .find(|l| l.starts_with("MemAvailable:"))
                .and_then(|l| l.split_whitespace().nth(1))
                .and_then(|v| v.parse::<u64>().ok())
        })
        .map(|kb| kb / 1024)
        .unwrap_or(2048);
    // 单个 ASan worker 的保守估计：900MB
    let by_mem = (mem_mb / 900).max(1) as u32;
    let by_core = (cores / 2).max(1);
    by_core.min(by_mem).min(GLOBAL_FORK).max(1)
}

/// SP 层占本轮预算的比例：2/5 = 40%。
pub const SP_SHARE_NUM: u64 = 2;
/// 见 [`SP_SHARE_NUM`]。
pub const SP_SHARE_DEN: u64 = 5;

/// 把 SP 秒预算换算成 execs 上限时的保守 exec/s 估计。
/// **仅用于计划侧估算**，不是实测值：实测约 1,000 exec/s（GPAC）。
/// 生产路径已改为按 `LaneSample::exec_per_sec()` 推导（见 orchestrator 的
/// `sp.max_execs`），这里只保留给 `BudgetPlan.sp_max_execs` 的初值/测试用。
pub const SP_EXECS_PER_SEC: u64 = 2_000;

/// 单个 SP 的 execs 上限硬顶：短预算再长也不该把 SP 跑成第二个全局层。
pub const SP_MAX_EXECS_CAP: u64 = 20_000_000;

/// 单个 SP 切片的**最短**秒数。低于它的分配没有意义：libFuzzer 初始化阶段
/// 要把该路 corpus 逐条跑一遍，zune-jpeg 实测 8.3k 条语料就要 594s。
/// 分不到这个数就减少 SP 路数，而不是把每路压成"摸一下就超时"。
pub const SP_MIN_SECS: u64 = 60;

/// 一轮里的一层。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum BudgetLayer {
    /// 全局层：一个 harness，一份共享 corpus，`-fork=global_fork`。
    Global,
    /// SP 层：一个 Suspicious Point 一份独立 corpus，**绝不加 `-fork`**。
    Sp,
}

impl BudgetLayer {
    pub fn label(self) -> &'static str {
        match self {
            BudgetLayer::Global => "global",
            BudgetLayer::Sp => "sp",
        }
    }
}

/// 一层的一次执行切片。执行层按它构造 argv；`fork<=1` 必须解释为"不加 `-fork`"。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SliceBudget {
    pub layer: BudgetLayer,
    /// 本切片最多跑多少秒。
    pub secs: u64,
    /// libFuzzer `-fork=N`；0/1 = 关闭。SP 切片永远是 0。
    pub fork: u32,
    /// 可选 execs 上限（SP 短预算用）。
    pub max_execs: Option<u64>,
}

/// 一次 [`plan_budget`] 的结果。字段都是可审计的纯数字，不含路径。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct BudgetPlan {
    /// 调用方给的总 fuzz 秒数（剩余预算，不是单轮预算）。
    pub total_fuzz_secs: u64,
    /// 调用方给的剩余轮数；0 按 1 轮处理（安全兜底）。
    pub rounds_left: u32,
    /// 调用方给的有效 SP 数（k_effective）；0 表示本轮没有 SP。
    pub k_effective: u32,
    /// 本轮可用 fuzz 秒数 = `total_fuzz_secs / max(1, rounds_left)`。
    pub round_secs: u64,
    /// 全局层秒数。
    pub global_secs: u64,
    /// 全局层 `-fork` 数；全局层为空时是 0。
    pub global_fork: u32,
    /// 每个 SP 的秒数；0 表示本轮显式关闭 SP 层。
    pub sp_secs: u64,
    /// 每个 SP 的 execs 上限。
    pub sp_max_execs: u64,
    /// 本轮实际开几个 SP；`sp_secs == 0` 时是 0。
    pub sp_count: u32,
}

impl BudgetPlan {
    /// 全零计划：无全局层、无 SP 层、无 fork。
    pub fn disabled() -> Self {
        Self {
            total_fuzz_secs: 0,
            rounds_left: 0,
            k_effective: 0,
            round_secs: 0,
            global_secs: 0,
            global_fork: 0,
            sp_secs: 0,
            sp_max_execs: 0,
            sp_count: 0,
        }
    }

    /// 本轮是否有任何可执行的 fuzz 预算。
    pub fn is_enabled(&self) -> bool {
        self.round_secs > 0
    }

    /// 本轮是否开 SP 层。
    pub fn sp_enabled(&self) -> bool {
        self.sp_count > 0 && self.sp_secs > 0
    }

    /// 全局层切片；`global_secs == 0` 时没有。
    pub fn global_slice(&self) -> Option<SliceBudget> {
        (self.global_secs > 0).then_some(SliceBudget {
            layer: BudgetLayer::Global,
            secs: self.global_secs,
            fork: self.global_fork,
            max_execs: None,
        })
    }

    /// SP 层切片：每个 SP 一份独立切片（独立 corpus），永不 fork。
    pub fn sp_slices(&self) -> Vec<SliceBudget> {
        if !self.sp_enabled() {
            return Vec::new();
        }
        (0..self.sp_count)
            .map(|_| SliceBudget {
                layer: BudgetLayer::Sp,
                secs: self.sp_secs,
                fork: 0,
                max_execs: Some(self.sp_max_execs),
            })
            .collect()
    }

    /// 本轮全部切片：先全局，后 SP。
    pub fn slices(&self) -> Vec<SliceBudget> {
        let mut out = Vec::new();
        if let Some(g) = self.global_slice() {
            out.push(g);
        }
        out.extend(self.sp_slices());
        out
    }

    /// 本轮切片秒数之和。不变量：`<= round_secs`。
    pub fn slice_secs_sum(&self) -> u64 {
        self.global_secs
            .saturating_add(self.sp_secs.saturating_mul(u64::from(self.sp_count)))
    }

    /// 校验本计划是否满足模块文档里的不变量。给上游一个机械可断言的入口。
    pub fn invariants_hold(&self) -> bool {
        if !self.is_enabled() {
            return self.slice_secs_sum() == 0 && self.global_fork == 0 && self.sp_count == 0;
        }
        let rounds = u64::from(self.rounds_left.max(1));
        let total_bound = self
            .round_secs
            .saturating_mul(rounds)
            .le(&self.total_fuzz_secs)
            || self.total_fuzz_secs == 0;
        // 轮内两层之和不超过本轮预算；SP 切片绝不 fork。
        self.slice_secs_sum() <= self.round_secs
            && total_bound
            && self.sp_slices().iter().all(|s| s.fork == 0)
            && self
                .global_slice()
                .map(|s| s.fork == self.global_fork)
                .unwrap_or(self.global_fork == 0)
    }
}

/// 在给定轮预算下，最多能开几路 SP（保证每路至少 [`SP_MIN_SECS`]）。
///
/// 这是"预算感知"的唯一入口：k_effective 是**想要**几路，返回的是**负担得起**几路。
/// 调用方要把差额显式记录进轮报告，不许静默降 K。
pub fn affordable_sp_count(round_secs: u64, k_effective: u32) -> u32 {
    if k_effective == 0 {
        return 0;
    }
    let global_target = (round_secs / 4).max(1);
    let sp_total = round_secs.saturating_sub(global_target);
    let by_time = sp_total / SP_MIN_SECS;
    u32::try_from(by_time).unwrap_or(u32::MAX).min(k_effective)
}

/// 把剩余总预算拆成"本轮一层全局 + k 个 SP"的确定性计划。
///
/// 纯函数：同一组输入永远得到同一份计划。调用方负责把 `k_effective` 算对
/// （只数真正的新方向，不含精英槽）。
pub fn plan_budget(total_fuzz_secs: u64, rounds_left: u32, k_effective: u32) -> BudgetPlan {
    // 0 轮按 1 轮处理：绝不除零，也绝不因为调用方传 0 就凭空多发预算。
    let rounds = u64::from(rounds_left.max(1));
    let round_secs = total_fuzz_secs / rounds;
    if round_secs == 0 {
        return BudgetPlan {
            total_fuzz_secs,
            rounds_left,
            k_effective,
            round_secs: 0,
            global_secs: 0,
            global_fork: 0,
            sp_secs: 0,
            sp_max_execs: 0,
            sp_count: 0,
        };
    }

    // 全局层**只拿 round/4**（不再封顶 180s）；其余全给 SP。旧公式让全局层吃掉
    // 3/5，而它是串行墙钟、SP 是并行——SP 每路只剩 20s。`180` 是 2026-11-11
    // （fc229c7）为"12 路 SP 不被饿死"拍的格局常量，与 k=4、2 小时墙钟已脱钩：
    // 实测 180s 的全局层买到 38,089 条边（占计数器 98.8%），而 SP 层 70 万 execs
    // 只涨 1,383 条 —— 按墙钟切分与按产出切分方向相反。
    // 余数仍归全局层（见下方 global_secs 计算）；有实测样本后由 `policy::allocate`
    // 接管（ADR-0001 Phase 2）。
    let global_target = (round_secs / 4).max(1);
    let sp_total = round_secs.saturating_sub(global_target);
    // 先按"每路至少 SP_MIN_SECS"压分支数：zune-jpeg 在 600s/12 路下每路只有
    // 37s，而它的 init 要 594s——结果 11/11 槽 zero-mutation。宁可少开几路，
    // 也不要让每一路都变成"跑不完初始化"的空转。
    let sp_count = affordable_sp_count(round_secs, k_effective);
    let per_sp = if sp_count == 0 {
        0
    } else {
        sp_total / u64::from(sp_count)
    };

    // 连一路都负担不起：显式关掉 SP 层，把预算还给全局层。
    if per_sp == 0 {
        return BudgetPlan {
            total_fuzz_secs,
            rounds_left,
            k_effective,
            round_secs,
            global_secs: round_secs,
            global_fork: global_fork(),
            sp_secs: 0,
            sp_max_execs: 0,
            sp_count: 0,
        };
    }

    let sp_used = per_sp.saturating_mul(u64::from(sp_count));
    // 余数全部归全局层：两层之和恰好等于本轮预算（不会超，也不浪费）。
    let global_secs = round_secs.saturating_sub(sp_used);
    BudgetPlan {
        total_fuzz_secs,
        rounds_left,
        k_effective,
        round_secs,
        global_secs,
        global_fork: if global_secs > 0 { global_fork() } else { 0 },
        sp_secs: per_sp,
        sp_max_execs: per_sp
            .saturating_mul(SP_EXECS_PER_SEC)
            .min(SP_MAX_EXECS_CAP),
        sp_count,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_invariants(plan: &BudgetPlan) {
        assert!(
            plan.invariants_hold(),
            "计划不满足不变量: {plan:?}（slice_sum={}）",
            plan.slice_secs_sum()
        );
    }

    #[test]
    fn zero_total_disables_every_layer() {
        let plan = plan_budget(0, 3, 8);
        assert!(!plan.is_enabled());
        assert!(!plan.sp_enabled());
        assert_eq!(plan.global_fork, 0);
        assert_eq!(plan.global_secs, 0);
        assert_eq!(plan.slice_secs_sum(), 0);
        assert!(plan.slices().is_empty());
        assert_invariants(&plan);
    }

    #[test]
    fn zero_or_one_round_never_divides_by_zero() {
        // rounds_left = 0：按 1 轮处理，本轮拿到全部预算。
        let zero = plan_budget(600, 0, 4);
        assert_eq!(zero.round_secs, 600);
        assert_invariants(&zero);
        // rounds_left = 1：同样。
        let one = plan_budget(600, 1, 4);
        assert_eq!(one.round_secs, 600);
        assert_invariants(&one);
        // 总预算小于轮数时，每轮可能分到 0：安全禁用，不是负数。
        let tiny = plan_budget(2, 5, 4);
        assert_eq!(tiny.round_secs, 0);
        assert!(!tiny.is_enabled());
        assert_invariants(&tiny);
    }

    #[test]
    fn sp_budget_shrinks_as_k_grows() {
        let mut previous = u64::MAX;
        for k in 1..=32u32 {
            let plan = plan_budget(3_600, 2, k);
            assert_invariants(&plan);
            assert!(
                plan.sp_secs <= previous,
                "k={k} 的 sp_secs={} 不应大于 k-1 的 {previous}",
                plan.sp_secs
            );
            previous = plan.sp_secs;
        }
        // k=0 时没有 SP 层，全局层独享预算。
        let none = plan_budget(3_600, 2, 0);
        assert_eq!(none.sp_count, 0);
        assert_eq!(none.global_secs, none.round_secs);
        assert_invariants(&none);
    }

    #[test]
    fn slice_sum_does_not_exceed_round_or_total() {
        for total in [0u64, 1, 7, 60, 599, 3_600, 86_400] {
            for rounds in [0u32, 1, 2, 3, 8, 100] {
                for k in [0u32, 1, 4, 8, 16, 64] {
                    let plan = plan_budget(total, rounds, k);
                    assert_invariants(&plan);
                    assert!(
                        plan.slice_secs_sum() <= plan.round_secs,
                        "total={total} rounds={rounds} k={k}: slice_sum={} > round={}",
                        plan.slice_secs_sum(),
                        plan.round_secs
                    );
                    assert!(
                        plan.round_secs * u64::from(rounds.max(1)) <= total,
                        "total={total} rounds={rounds} k={k}: 轮预算超过总预算"
                    );
                }
            }
        }
    }

    #[test]
    fn fork_is_only_on_the_global_layer() {
        let plan = plan_budget(3_600, 2, 8);
        assert_eq!(plan.global_fork, GLOBAL_FORK);
        let global = plan.global_slice().expect("全局切片");
        assert_eq!(global.layer, BudgetLayer::Global);
        assert_eq!(global.fork, GLOBAL_FORK);
        // SP 层每个切片都必须独立、无 fork、带 execs 上限。
        let sp = plan.sp_slices();
        assert_eq!(sp.len(), 8);
        assert!(sp.iter().all(|s| s.layer == BudgetLayer::Sp));
        assert!(sp.iter().all(|s| s.fork == 0), "SP 绝不允许 -fork");
        assert!(sp.iter().all(|s| s.max_execs.unwrap_or(0) > 0));
        assert_eq!(
            plan.slices().first().map(|s| s.layer),
            Some(BudgetLayer::Global),
            "切片顺序必须先是全局层"
        );
    }

    #[test]
    fn sp_layer_is_skipped_when_each_sp_cannot_get_a_second() {
        // 本轮 10 秒，SP 池子 4 秒；k=64 时每个 SP 分不到 1 秒 -> 显式关闭。
        let plan = plan_budget(10, 1, 64);
        assert!(!plan.sp_enabled());
        assert_eq!(plan.sp_count, 0);
        assert_eq!(plan.global_secs, plan.round_secs);
        assert_invariants(&plan);
    }

    #[test]
    fn sp_execs_cap_is_bounded_and_monotone() {
        let small = plan_budget(600, 1, 8);
        let big = plan_budget(60_000, 1, 8);
        assert!(small.sp_max_execs > 0);
        assert!(big.sp_max_execs >= small.sp_max_execs);
        assert!(big.sp_max_execs <= SP_MAX_EXECS_CAP);
        // cap 生效：巨量预算也不会让 SP 变成无限跑。
        let huge = plan_budget(10_000_000, 1, 1);
        assert!(huge.sp_max_execs <= SP_MAX_EXECS_CAP);
    }

    #[test]
    fn plan_is_deterministic() {
        assert_eq!(plan_budget(3_600, 3, 8), plan_budget(3_600, 3, 8));
    }

    #[test]
    fn global_layer_takes_round_quarter_so_sp_slices_get_real_time() {
        let plan = plan_budget(1_200, 1, 12);
        assert_eq!(plan.round_secs, 1_200);
        // 2026-11-24：不再封顶 180s，全局层固定 round/4（这里 300s）
        assert_eq!(plan.global_secs, 300, "global={}", plan.global_secs);
        assert!(plan.sp_secs >= 40, "per_sp={}", plan.sp_secs);
        assert_eq!(
            plan.global_secs + plan.sp_secs * u64::from(plan.sp_count),
            plan.round_secs
        );
        assert_invariants(&plan);
    }
}
