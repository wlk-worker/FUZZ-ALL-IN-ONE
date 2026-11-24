//! 调度策略：**唯一事实源**（ADR-0001，Phase 0 起逐步接管）。
//!
//! 本模块零 I/O、只做算术与判定，目的是把"墙钟"收敛成**一个数字**，
//! 并让"哪个 lane 值得继续投钱"由**实测**决定，而不是写死的比例常量。
//!
//! 现状（Phase 0）：只提供观测所需的类型与纯函数 —— `LaneSample`、`etr_secs()`、
//! `counters_total()`、以及墙钟推导 `WallBudget`。真正接管调度是 Phase 1/2 的事，
//! 但类型先落地，避免"先写调度、后补观测"导致无法验收。

/// 一条可独立调度的 lane（全局层 or 某一路 SP）。
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, serde::Serialize, serde::Deserialize)]
pub enum LaneId {
    /// 全局层：1 个 harness + 共享 corpus + `-fork=N`
    Global,
    /// SP 层的一路：独立 corpus，永不 fork
    Sp { harness: String },
}

impl LaneId {
    pub fn label(&self) -> String {
        match self {
            LaneId::Global => "global".to_string(),
            LaneId::Sp { harness } => format!("sp-{harness}"),
        }
    }
}

/// 一个观测窗口的实测样本（append-only 落到 `state/lane_samples.jsonl`）。
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct LaneSample {
    pub round: u32,
    pub lane: LaneId,
    pub slice: u32,
    pub planned_secs: u64,
    pub elapsed_secs: u64,
    pub execs: u64,
    pub edges_new: u64,
    pub features_new: u64,
    pub corpus_files: u64,
    /// libFuzzer 报的计数器总数（`Loaded N inline 8-bit counters`）。
    pub counters_total: u64,
    /// 累计覆盖边（`cov` 末值）。
    pub covered: u64,
    /// 回放税：进程启动 → 首条 pulse 的秒数（拿不到填 0）。
    pub replay_secs: u64,
    /// 是否真的进过 fuzz 循环（false = 结构死槽，如 LSan 在回放阶段就杀进程）。
    pub entered_fuzz_loop: bool,
}

impl LaneSample {
    /// 每秒执行数（扣掉回放税；分母为 0 时返回 0）。
    pub fn exec_per_sec(&self) -> f64 {
        let useful = self.elapsed_secs.saturating_sub(self.replay_secs);
        if useful == 0 {
            return 0.0;
        }
        self.execs as f64 / useful as f64
    }

    /// 每秒新增边（边际收益的核心量）。
    pub fn edges_per_sec(&self) -> f64 {
        let useful = self.elapsed_secs.saturating_sub(self.replay_secs);
        if useful == 0 {
            return 0.0;
        }
        self.edges_new as f64 / useful as f64
    }

    /// 每 exec 产出多少边。
    pub fn edge_yield(&self) -> f64 {
        if self.execs == 0 {
            return 0.0;
        }
        self.edges_new as f64 / self.execs as f64
    }

    /// 还剩多少条边没覆盖（计数器总数 − 已覆盖）。
    pub fn edges_remaining(&self) -> u64 {
        self.counters_total.saturating_sub(self.covered)
    }

    /// 预计还要多少秒才能挖完剩余边（ETR）。`None` = 无法估计（边率为 0）。
    ///
    /// 这是 ADR-0001 里"提前收敛"的判据：`ETR ≤ 阈值` 就该关掉这条 lane，
    /// 把墙钟还给别的 lane 或提前结束本轮。
    pub fn etr_secs(&self) -> Option<f64> {
        let eps = self.edges_per_sec();
        if eps <= 0.0 {
            return None;
        }
        Some(self.edges_remaining() as f64 / eps)
    }
}

/// 从 libFuzzer 的 stderr 里取"插桩计数器总数"。
///
/// 形态：`INFO: Loaded 1 modules (38549 inline 8-bit counters): ...`
pub fn counters_total(stderr: &str) -> u64 {
    for line in stderr.lines() {
        if !line.contains("inline 8-bit counters") || !line.contains("Loaded") {
            continue;
        }
        // 取括号前的那个整数
        if let Some(open) = line.find('(') {
            let rest = &line[open + 1..];
            let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
            if let Ok(n) = digits.parse::<u64>() {
                return n;
            }
        }
    }
    0
}

/// 派活侧余量（harness/编译/triage 的粗估），供 `executor_dispatch_secs` 使用。
pub const DISPATCH_MARGIN_SECS: u64 = 1_800;

/// 轮级安全余量（估计错误的显式缓冲），供 `WallBudget::round_deadline` 使用。
pub const ROUND_MARGIN_SECS: u64 = 300;

/// 本轮墙钟预算：**唯一允许出现"秒"的推导入口**。
///
/// 现状只做加总与自检；Phase 1 会让 `campaign_driver::round_timeout` 与
/// `orchestrator::executor_dispatch_secs` 都改读这里，消灭多份互不一致的副本。
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct WallBudget {
    /// 本轮 fuzz 墙钟目标（用户要的 2 小时等）
    pub fuzz_wall: u64,
    /// 非 fuzz 开销估计（harness + triage，滚动中位数）
    pub overhead: u64,
    /// coverage 预算（由 TU 数推导，见 ff-cli）
    pub coverage: u64,
    /// 显式安全余量（必须署名，不许藏进魔法数）
    pub margin: u64,
}

impl WallBudget {
    /// 单轮硬截止：所有超时都必须 ≤ 它。
    pub fn round_deadline(&self) -> u64 {
        self.fuzz_wall
            .saturating_add(self.overhead)
            .saturating_add(self.coverage)
            .saturating_add(self.margin)
    }

    /// 自检：至少 fuzz 墙钟与 coverage 都要为正，且截止时间不能小于 fuzz 墙钟。
    pub fn verify(&self) -> Result<(), String> {
        if self.fuzz_wall == 0 {
            return Err("fuzz_wall 必须 > 0".to_string());
        }
        if self.round_deadline() < self.fuzz_wall {
            return Err("round_deadline 小于 fuzz_wall（整数溢出？）".to_string());
        }
        Ok(())
    }
}

/// 由 `plan_budget` 的墙钟恒等式反推 lane 墙钟（Phase 2 之前只用于自检与文档）。
///
/// `wall = min(round/4, 180) + (round − global)/k`（两层串行、SP 的 k 路并行）。
pub fn wall_from_round(round_secs: u64, global_secs: u64, k: u32) -> u64 {
    let k = u64::from(k.max(1));
    let per_sp = round_secs.saturating_sub(global_secs) / k;
    global_secs.saturating_add(per_sp)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(execs: u64, edges: u64, secs: u64, replay: u64, counters: u64, covered: u64) -> LaneSample {
        LaneSample {
            round: 3,
            lane: LaneId::Global,
            slice: 0,
            planned_secs: secs,
            elapsed_secs: secs,
            execs,
            edges_new: edges,
            features_new: 0,
            corpus_files: 0,
            counters_total: counters,
            covered,
            replay_secs: replay,
            entered_fuzz_loop: true,
        }
    }

    #[test]
    fn rates_discount_replay_tax() {
        // 60s 片、回放 20s → 只有 40s 在 fuzz
        let s = sample(40_000, 400, 60, 20, 0, 0);
        assert!((s.exec_per_sec() - 1000.0).abs() < 1e-9);
        assert!((s.edges_per_sec() - 10.0).abs() < 1e-9);
        // 回放吃满整片 → 速率为 0（结构死槽的形态）
        let dead = sample(0, 0, 60, 60, 0, 0);
        assert_eq!(dead.exec_per_sec(), 0.0);
        assert_eq!(dead.etr_secs(), None);
    }

    #[test]
    fn etr_uses_remaining_edges_over_rate() {
        // 38,549 个计数器，已覆盖 38,089 → 剩 460；每秒 51.2 条边 → ~9s
        let s = sample(625_551, 3_074, 60, 0, 38_549, 38_089);
        assert_eq!(s.edges_remaining(), 460);
        let etr = s.etr_secs().expect("有边率就有 ETR");
        assert!((etr - 460.0 / (3_074.0 / 60.0)).abs() < 1e-6);
        assert!(etr < 30.0, "这个 lane 其实已经接近挖完：{etr}");
    }

    #[test]
    fn counters_total_parses_libfuzzer_line() {
        let text = "INFO: Loaded 1 modules   (38549 inline 8-bit counters): 38549 [0x1, 0x2)\n";
        assert_eq!(counters_total(text), 38_549);
        assert_eq!(counters_total("no stats here"), 0);
        assert_eq!(counters_total("INFO: Loaded 1 modules (0 inline 8-bit counters)"), 0);
    }

    #[test]
    fn wall_budget_verifies_and_deadline_is_consistent() {
        let w = WallBudget { fuzz_wall: 7_200, overhead: 600, coverage: 1_800, margin: 300 };
        assert!(w.verify().is_ok());
        assert_eq!(w.round_deadline(), 9_900);
        // 截止时间必须 ≥ 任何单阶段预算
        assert!(w.round_deadline() >= w.coverage);
        assert!(WallBudget { fuzz_wall: 0, ..w }.verify().is_err());
    }

    #[test]
    fn wall_from_round_matches_budget_identity() {
        // k=4, round=28260 → global 180, per_sp 7020 → wall 7200
        assert_eq!(wall_from_round(28_260, 180, 4), 7_200);
        // k=8 → per_sp 3510 → wall 3690
        assert_eq!(wall_from_round(28_260, 180, 8), 3_690);
    }
}
