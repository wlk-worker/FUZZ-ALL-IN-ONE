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
    /// 全局层（B' 已删除：仅为旧快照保留，`global_secs` 恒 0）
    Global,
    /// SP 层的一路：独立 corpus；fork 由 `fork_plan` 按实测 RSS 逐 lane 决定，与 corpus 归属无关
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
    /// 本片新增 artifact 数（crash + leak + timeout + oom）。
    #[serde(default)]
    pub artifacts_new: u64,
    /// 实测耗时（不是计划时长；崩退/续跑会让它远小于 planned）。
    #[serde(default)]
    pub elapsed_real_secs: u64,
    /// harness 源码 sha256（前 16 位）。**跨轮身份键**：lane 名（"0001"）每轮指向
    /// 不同代码，只有 sha 相同的历史样本才能用于本轮的拒绝/加权判定（2026-11-24 B'）。
    #[serde(default)]
    pub binary_sha: String,
    /// 本片实际 fork worker 数（0/1 = 单进程）。审计与"审计席归一化"用。
    #[serde(default)]
    pub fork: u32,
    /// 本片实测峰值 RSS（KB），下一轮 fork 调速器的输入。
    #[serde(default)]
    pub peak_rss_kb: u64,
    /// 子进程 stderr 实际写出字节（有界捕获的账本；0 = 旧数据/未捕获）。
    #[serde(default)]
    pub stderr_bytes_total: u64,
    /// 落盘保留的 stderr 字节（head+marker+tail）。
    #[serde(default)]
    pub stderr_bytes_kept: u64,
    /// 洪泛分类：none/repeat_storm/burst/slow_leak。空串 = 旧数据。
    #[serde(default)]
    pub stderr_flood: String,
    /// 本次日志被截断到"指标不可信"：下游**不许**把 execs=0 当真。
    #[serde(default)]
    pub metrics_degraded: bool,
    /// 本次生效的单文件上限（审计"为什么截在这"）。
    #[serde(default)]
    pub stderr_cap_effective: u64,
}


impl LaneSample {
    /// 有效秒：**真实 fuzz 时间**（`elapsed_real_secs`，已不含 M4 的 `-runs=0` 回放）。
    ///
    /// 2026-11-24 专家复核 R3：旧的 `elapsed_secs - replay_secs` 用**计划时长**做分母，
    /// 崩退/续跑多的 lane 分母被系统性高估 → 速率低估 → ETR 误判 + 下一轮
    /// `-max_execs` 被压低（真实探索被截）。旧账本（无 `elapsed_real_secs`）回退旧口径。
    fn useful_secs(&self) -> u64 {
        if self.elapsed_real_secs > 0 {
            self.elapsed_real_secs
        } else {
            self.elapsed_secs.saturating_sub(self.replay_secs)
        }
    }

    /// 每秒执行数（分母 = 真实 fuzz 秒）。
    pub fn exec_per_sec(&self) -> f64 {
        let useful = self.useful_secs();
        if useful == 0 {
            return 0.0;
        }
        self.execs as f64 / useful as f64
    }

    /// 每秒新增边（边际收益的核心量）。
    pub fn edges_per_sec(&self) -> f64 {
        let useful = self.useful_secs();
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

    /// 出洞能力：每百万 exec 新增的 artifact 数。
    ///
    /// 为什么需要（2026-11-24 实测）：0001 是 6.96M execs / 0 crash，
    /// 0004 是 12.3k execs / 12 crash —— execs 只反映"拒绝路径跑得多快"。
    pub fn artifacts_per_million(&self) -> f64 {
        if self.execs == 0 {
            return 0.0;
        }
        self.artifacts_new as f64 * 1e6 / self.execs as f64
    }

    /// "有产出但慢"（用实测耗时，不用计划时长）。
    pub fn productive_but_slow(&self) -> bool {
        self.elapsed_real_secs > 0 && self.artifacts_new > 0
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
    /// coverage 预算（由 TU 数推导，见 faio-cli）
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

/// 一条 lane 的墙钟授予。
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct Grant {
    pub lane: LaneId,
    pub wall: u64,
    /// 决策时的预测（用于事后校准控制器，不参与本轮执行）
    pub expect_edges: f64,
}

/// 拒绝理由：**必须具名**，不许静默降 k。
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum DenyReason {
    /// 回放税 + 最小窗口 > 公平份额（给它也不够热身）
    ReplayTaxExceeds,
    /// 上一窗口根本没进 fuzz 循环（LSan 在回放阶段就杀进程 / 零 execs）
    NeverEnteredFuzzLoop,
    /// 边际边率为 0 且已跑过窗口（继续投钱没有回报）
    NoEdgeYield,
}

/// 一次分配的结果（落 `state/budget_decision.json`，可审计）。
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct Allocation {
    pub budget: u64,
    pub grants: Vec<Grant>,
    pub denied: Vec<(LaneId, DenyReason)>,
}

/// 最小有用窗口（秒）：低于它的窗口，启动+收尾开销会把收益吃掉。
pub const MIN_USEFUL_WINDOW_SECS: u64 = 120;

/// 反馈控制：把墙钟按**实测边际边率**分给各 lane（ADR-0001 Phase 2 的决策核心）。
///
/// 规则（纯函数、可单测）：
/// 1. 上一窗口 `entered_fuzz_loop == false` 或 `execs == 0` → `Deny::NeverEnteredFuzzLoop`；
/// 2. 边际边率为 0（且已有样本）→ `Deny::NoEdgeYield`；
/// 3. 回放税 + MIN_USEFUL_WINDOW > 公平份额 → `Deny::ReplayTaxExceeds`；
/// 4. 其余按 `edges_per_sec` 加权分配；没有样本的 lane 拿公平份额（探针）。
///
/// 这条函数**取代**“全局层固定拿 min(round/4,180)”与“固定切 N 片”两个常量：
/// 全局层拿多少取决于它自己的边际边率，而不是一个和 k/墙钟无关的数字。
/// 该 lane **末尾连续**"零新边且零 artifact"的片数（按 `slice` 排序后从尾部数）。
///
/// 为什么不用整轮聚合（2026-11-29 R1 实测）：`agg()` 把首片产出的边摊到后面每一片，
/// 于是一条"首片之后 8 亿次执行零新边"的 lane 仍有正的 `eta` → `NoEdgeYield` 永不触发
/// → 下一轮继续给它满预算。整轮聚合本来是为 crash-restart 设计的（低 execs 但出洞的槽
/// 最后一片可能在重启里打转），那条保护现在由"**出过 artifact 的片算有产出**"精确表达，
/// 不需要靠摊平历史。
pub fn trailing_flat_slices(samples: &[LaneSample], lane: &LaneId) -> u32 {
    let mut mine: Vec<&LaneSample> = samples.iter().filter(|s| &s.lane == lane).collect();
    if mine.is_empty() {
        return 0;
    }
    mine.sort_by_key(|s| s.slice);
    let mut streak = 0u32;
    for s in mine.iter().rev() {
        if s.edges_new == 0 && s.artifacts_new == 0 {
            streak += 1;
        } else {
            break;
        }
    }
    streak
}

pub fn allocate(budget: u64, lanes: &[LaneId], samples: &[LaneSample]) -> Allocation {
    let mut denied: Vec<(LaneId, DenyReason)> = Vec::new();

    // **按整轮聚合，不能只看最后一片**（2026-11-24 实测）：低 execs 但出洞的槽
    // （0004：12.3k execs / 12 crash）最后一片可能正好在 crash-restart 里打转，
    // 单片判死会把唯一出洞的槽关掉。
    let agg = |lane: &LaneId| -> Option<Agg> {
        let mut a = Agg::default();
        let mut seen = false;
        for x in samples.iter().filter(|x| &x.lane == lane) {
            seen = true;
            a.execs += x.execs;
            a.edges += x.edges_new;
            a.artifacts += x.artifacts_new;
            // 旧账本没有 elapsed_real_secs（=0）：退回计划时长，保证历史样本仍可用。
            a.real += if x.elapsed_real_secs > 0 {
                x.elapsed_real_secs
            } else {
                x.elapsed_secs
            };
            a.entered |= x.entered_fuzz_loop;
            a.replay = a.replay.max(x.replay_secs);
        }
        seen.then_some(a)
    };

    let mut live: Vec<(LaneId, f64, u64, u64)> = Vec::new(); // (lane, weight, replay, artifacts)
    for lane in lanes {
        match agg(lane) {
            Some(a) => {
                if !a.entered || a.execs == 0 {
                    denied.push((lane.clone(), DenyReason::NeverEnteredFuzzLoop));
                    continue;
                }
                let eta = a.edges_per_sec();
                // ① 整轮一条边都没出、也没有 artifact → 零产出
                if eta <= 0.0 && a.artifacts == 0 {
                    denied.push((lane.clone(), DenyReason::NoEdgeYield));
                    continue;
                }
                // ② **末尾连续 2 片零新边且零 artifact** → 边际已耗尽。
                //    用末尾窗口（不是整轮聚合），否则首片的边会把后面的零片摊平。
                //    有 artifact 的片算有产出：crash-restart 期间看不到新边是正常的，
                //    这条精确替代了原来"整轮聚合"那层保护。
                if trailing_flat_slices(samples, lane) >= 2 {
                    denied.push((lane.clone(), DenyReason::NoEdgeYield));
                    continue;
                }
                let w = if eta > 0.0 { eta } else { 1.0 };
                live.push((lane.clone(), w, a.replay, a.artifacts));
            }
            None => live.push((lane.clone(), 1.0, 0, 0)), // 探针
        }
    }
    let n = live.len().max(1) as u64;
    let fair = budget / n;
    live.retain(|(lane, _, replay, _)| {
        if replay.saturating_add(MIN_USEFUL_WINDOW_SECS) > fair {
            denied.push((lane.clone(), DenyReason::ReplayTaxExceeds));
            false
        } else {
            true
        }
    });
    if live.is_empty() {
        return Allocation { budget, grants: Vec::new(), denied };
    }
    let total_w: f64 = live.iter().map(|(_, w, _, _)| *w).sum();
    let usable = budget.saturating_sub(live.iter().map(|(_, _, r, _)| *r).sum::<u64>());
    let mut grants = Vec::new();
    for (lane, w, replay, artifacts) in &live {
        let share = if total_w > 0.0 { (usable as f64) * (w / total_w) } else { 0.0 };
        let mut wall = (share as u64).saturating_add(*replay).max(MIN_USEFUL_WINDOW_SECS);
        // 出洞保底：有 artifact 的 lane 至少拿公平份额一半
        if *artifacts > 0 {
            wall = wall.max(fair / 2);
        }
        grants.push(Grant { lane: lane.clone(), wall, expect_edges: *w * (share as f64) });
    }
    // **公平护栏**（2026-11-24 安全线 S9）：权重无上限 + 等比收缩会压破地板 →
    // 一个高边率 lane 能把挑战者饿到 120s，选择压消失。三条一起：
    // ① 硬地板 = max(MIN_USEFUL_WINDOW, fair/4)；② 收缩后重新夹回地板；
    // ③ max/min ≤ 4（超出的削平，宁可少花预算也不内定赢家）。
    let floor = (budget / n / 4).max(MIN_USEFUL_WINDOW_SECS).min(budget / n);
    for g in grants.iter_mut() {
        g.wall = g.wall.max(floor);
    }
    let sum: u64 = grants.iter().map(|g| g.wall).sum();
    if sum > budget && sum > 0 {
        for g in grants.iter_mut() {
            g.wall = ((g.wall as u128 * budget as u128 / sum as u128) as u64).max(floor);
        }
    }
    if let Some(min_wall) = grants.iter().map(|g| g.wall).min() {
        let cap = min_wall.saturating_mul(4);
        for g in grants.iter_mut() {
            g.wall = g.wall.min(cap);
        }
    }
    Allocation { budget, grants, denied }
}

/// 把 grants 收进**串行墙钟**：全局层串行、SP 各路并行，真实墙钟是
/// `global + max(sp)`，不是 grants 求和（求和那个是"总 fuzz 秒数"预算口径）。
///
/// 为什么必须有（2026-11-24 验收复核 B2）：分配一旦真的生效（读上轮样本之后），
/// 高产出 lane 可能拿到接近全部 `campaign_budget_s` → 串行墙钟超过
/// `FAIO_ROUND_DEADLINE_SECS` → 整轮被看门狗砍掉，把一次好轮变成 0 产出。
///
/// 收的顺序：先压全局层（它是串行独占的那一半），SP 只在全局压到底还不够时跟着压。
/// 返回是否发生了收缩（调用方据此 warn，不许静默）。
pub fn cap_serial_wall(alloc: &mut Allocation, serial_wall: u64) -> bool {
    if serial_wall == 0 || alloc.grants.is_empty() {
        return false;
    }
    let global = alloc
        .grants
        .iter()
        .filter(|g| matches!(g.lane, LaneId::Global))
        .map(|g| g.wall)
        .max()
        .unwrap_or(0);
    let sp = alloc
        .grants
        .iter()
        .filter(|g| matches!(g.lane, LaneId::Sp { .. }))
        .map(|g| g.wall)
        .max()
        .unwrap_or(0);
    if global.saturating_add(sp) <= serial_wall {
        return false;
    }
    let target_global = serial_wall.saturating_sub(sp).max(MIN_USEFUL_WINDOW_SECS);
    let target_sp = serial_wall.saturating_sub(target_global).max(MIN_USEFUL_WINDOW_SECS);
    for g in alloc.grants.iter_mut() {
        match g.lane {
            LaneId::Global => g.wall = g.wall.min(target_global),
            LaneId::Sp { .. } => g.wall = g.wall.min(target_sp),
        }
    }
    true
}

/// 一条 lane 的整轮聚合（allocate 内部用）。
#[derive(Debug, Default, Clone, Copy)]
struct Agg {
    execs: u64,
    edges: u64,
    artifacts: u64,
    real: u64,
    replay: u64,
    entered: bool,
}

impl Agg {
    fn edges_per_sec(&self) -> f64 {
        // 2026-11-24 专家复核 R3（新引入）：`real` 是真实 fuzz 秒之和，**已不含**
        // M4 的 `-runs=0` 回放；再减一次 `replay` 就是双重扣减 —— 崩退多、回放久的
        // lane 会算出 useful=0 → eta=0 → 被 `NoEdgeYield` 误杀。
        if self.real == 0 || self.edges == 0 {
            return 0.0;
        }
        self.edges as f64 / self.real as f64
    }
}

#[cfg(test)]
mod tests {

    /// 回归（2026-11-29 R1 实测）：判定必须看**末尾连续零片**，不能被整轮聚合摊平。
    #[test]
    fn trailing_flat_slices_ignores_early_edges() {
        let lane = |h: &str| LaneId::Sp { harness: h.to_string() };
        let mk = |slice: u32, edges: u64, artifacts: u64| LaneSample {
            round: 1,
            lane: LaneId::Sp { harness: "0002".to_string() },
            slice,
            planned_secs: 1766,
            elapsed_secs: 1766,
            execs: 60_000_000,
            edges_new: edges,
            features_new: 0,
            corpus_files: 1500,
            counters_total: 0,
            covered: 5731,
            replay_secs: 5,
            entered_fuzz_loop: true,
            artifacts_new: artifacts,
            elapsed_real_secs: 1766,
            binary_sha: String::new(),
            fork: 4,
            peak_rss_kb: 0,
            stderr_bytes_total: 0,
            stderr_bytes_kept: 0,
            stderr_flood: String::new(),
            metrics_degraded: false,
            stderr_cap_effective: 0,
        };
        let samples = vec![mk(0, 587, 0), mk(1, 0, 0), mk(2, 0, 0)];
        assert_eq!(trailing_flat_slices(&samples, &lane("0002")), 2);
        // 末片出了 artifact → streak 归零（crash-restart 不当零产出）
        let with_artifact = vec![mk(0, 587, 0), mk(1, 0, 0), mk(2, 0, 1)];
        assert_eq!(trailing_flat_slices(&with_artifact, &lane("0002")), 0);
        // 首片的边不算"末尾"
        let grew_late = vec![mk(0, 0, 0), mk(1, 0, 0), mk(2, 12, 0)];
        assert_eq!(trailing_flat_slices(&grew_late, &lane("0002")), 0);
    }

    /// 末尾连续两片零新边 + 零 artifact → 拒绝；还在长的 lane 保留权重。
    #[test]
    fn allocate_denies_trailing_flat_lane_but_keeps_growing_one() {
        let mk = |h: &str, slice: u32, edges: u64, execs: u64| LaneSample {
            round: 1,
            lane: LaneId::Sp { harness: h.to_string() },
            slice,
            planned_secs: 1766,
            elapsed_secs: 1766,
            execs,
            edges_new: edges,
            features_new: 0,
            corpus_files: 1000,
            counters_total: 0,
            covered: 5000,
            replay_secs: 5,
            entered_fuzz_loop: true,
            artifacts_new: 0,
            elapsed_real_secs: 1766,
            binary_sha: String::new(),
            fork: 4,
            peak_rss_kb: 0,
            stderr_bytes_total: 0,
            stderr_bytes_kept: 0,
            stderr_flood: String::new(),
            metrics_degraded: false,
            stderr_cap_effective: 0,
        };
        let growing = LaneId::Sp { harness: "0001".to_string() };
        let flat = LaneId::Sp { harness: "0002".to_string() };
        let samples = vec![
            mk("0001", 0, 5058, 8_000_000),
            mk("0001", 1, 257, 12_000_000),
            mk("0002", 0, 587, 64_000_000),
            mk("0002", 1, 0, 148_000_000),
            mk("0002", 2, 0, 150_000_000),
        ];
        let a = allocate(28_260, &[growing.clone(), flat.clone()], &samples);
        assert!(
            a.denied.iter().any(|(l, r)| l == &flat && matches!(r, DenyReason::NoEdgeYield)),
            "末尾两片零新边的 lane 必须被拒：{:?}",
            a.denied
        );
        assert!(
            !a.denied.iter().any(|(l, _)| l == &growing),
            "还在长的 lane 不能被拒：{:?}",
            a.denied
        );
    }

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
            artifacts_new: 0,
            // 真实 fuzz 秒 = 片长 − 回放税（旧口径靠减法，新口径直接记）
            elapsed_real_secs: secs.saturating_sub(replay),
            binary_sha: String::new(),
            fork: 1,
            peak_rss_kb: 0,
            stderr_bytes_total: 0,
            stderr_bytes_kept: 0,
            stderr_flood: String::new(),
            metrics_degraded: false,
            stderr_cap_effective: 0,
        }
    }


    fn r3_lanes() -> (Vec<LaneId>, Vec<LaneSample>) {
        let global = LaneId::Global;
        let sp1 = LaneId::Sp { harness: "0001".into() };
        let sp2 = LaneId::Sp { harness: "0002".into() };
        let mk = |lane: LaneId, execs: u64, edges: u64, secs: u64, entered: bool| LaneSample {
            round: 3, lane, slice: 0,
            planned_secs: secs, elapsed_secs: secs,
            execs, edges_new: edges, features_new: 0, corpus_files: 0,
            counters_total: 38_549, covered: 38_089, replay_secs: 0,
            entered_fuzz_loop: entered,
            artifacts_new: 0,
            elapsed_real_secs: secs,
            binary_sha: String::new(),
            fork: 1,
            peak_rss_kb: 0,
            stderr_bytes_total: 0,
            stderr_bytes_kept: 0,
            stderr_flood: String::new(),
            metrics_degraded: false,
            stderr_cap_effective: 0,
        };
        // 实测：global 3,475 exec/s、60s 拿到 3,074 边；sp-0001 464 exec/s；
        // sp-0002 0 execs（LSan 在回放阶段就杀进程）
        (
            vec![global.clone(), sp1.clone(), sp2.clone()],
            vec![
                mk(global, 625_551, 3_074, 60, true),
                mk(sp1, 27_840, 35, 60, true),
                mk(sp2, 0, 0, 60, false),
            ],
        )
    }

    #[test]
    fn allocate_denies_dead_lane_and_favours_higher_yield() {
        let (lanes, samples) = r3_lanes();
        let a = allocate(7_200, &lanes, &samples);
        assert!(
            a.denied.iter().any(|(l, r)| *l == LaneId::Sp { harness: "0002".into() } && *r == DenyReason::NeverEnteredFuzzLoop),
            "零 execs 的 lane 必须被拒：{:?}",
            a.denied
        );
        assert_eq!(a.grants.len(), 2, "两条活 lane 各拿一笔：{:?}", a.grants);
        let g = a.grants.iter().find(|g| g.lane == LaneId::Global).expect("global");
        let s = a.grants.iter().find(|g| g.lane == LaneId::Sp { harness: "0001".into() }).expect("sp1");
        assert!(g.wall > s.wall, "边际边率高 48 倍的 lane 必须拿更多：global={} sp={}", g.wall, s.wall);
        let sum: u64 = a.grants.iter().map(|g| g.wall).sum();
        assert!(sum <= 7_200, "Σwall 不得超预算：{sum}");
    }

    #[test]
    fn allocate_keeps_low_exec_but_productive_lane() {
        // 2026-11-24 实测形态：0004 = 12.3k execs / 12 artifact / 1,755s 每片
        // 若只看"最后一片 edges_new==0"，它会被判零产出关掉 —— 必须被保住。
        let global = LaneId::Global;
        let slow = LaneId::Sp { harness: "0004".into() };
        let mk = |lane: LaneId, execs: u64, edges: u64, arts: u64| LaneSample {
            round: 3, lane, slice: 0,
            planned_secs: 1755, elapsed_secs: 1755,
            execs, edges_new: edges, features_new: 0, corpus_files: 0,
            counters_total: 38_549, covered: 38_089, replay_secs: 0,
            entered_fuzz_loop: true, artifacts_new: arts, elapsed_real_secs: 1755,
            binary_sha: String::new(),
            fork: 1,
            peak_rss_kb: 0,
            stderr_bytes_total: 0,
            stderr_bytes_kept: 0,
            stderr_flood: String::new(),
            metrics_degraded: false,
            stderr_cap_effective: 0,
        };
        let samples = vec![
            mk(global.clone(), 600_000, 3_000, 0),
            mk(slow.clone(), 12_305, 0, 12), // 最后一片零边、但有 12 个 artifact
        ];
        let a = allocate(7_200, &[global.clone(), slow.clone()], &samples);
        assert!(a.denied.is_empty(), "有 artifact 的慢槽不得被拒：{:?}", a.denied);
        let g = a.grants.iter().find(|g| g.lane == slow).expect("slow lane 必须有额度");
        assert!(g.wall >= MIN_USEFUL_WINDOW_SECS, "保底窗口：{}", g.wall);
        assert!(g.wall >= 7_200 / 2 / 2, "至少拿公平份额一半：{}", g.wall);
    }

    #[test]
    fn allocate_probe_lane_gets_fair_share_when_no_sample() {
        let lanes = vec![LaneId::Global, LaneId::Sp { harness: "0099".into() }];
        let (_, samples) = r3_lanes();
        let only_global: Vec<LaneSample> = samples.into_iter().filter(|s| s.lane == LaneId::Global).collect();
        let a = allocate(1_000, &lanes, &only_global);
        assert_eq!(a.grants.len(), 2, "没样本的 lane 必须给探针机会：{:?}", a.denied);
    }

    /// R3 回归（2026-11-24 专家复核）：M4 回放发生在 fuzz 进程之外，
    /// 已不在 `elapsed_real_secs` 里；聚合速率**不得**再减一次。
    #[test]
    fn aggregate_rate_does_not_double_deduct_replay() {
        let mut s = sample(300_000, 3_000, 300, 400, 0, 0);
        s.elapsed_real_secs = 300;
        assert!((s.exec_per_sec() - 1000.0).abs() < 1e-9, "{}", s.exec_per_sec());
        assert!((s.edges_per_sec() - 10.0).abs() < 1e-9);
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

#[cfg(test)]
mod acceptance_fixes_2026_11_24 {
    use super::*;

    fn grant(lane: LaneId, wall: u64) -> Grant {
        Grant { lane, wall, expect_edges: 0.0 }
    }

    fn alloc_of(grants: Vec<Grant>) -> Allocation {
        Allocation { budget: grants.iter().map(|g| g.wall).sum(), grants, denied: Vec::new() }
    }

    /// B2 回归：全局层拿到接近全部预算时，串行墙钟会超过轮截止 → 必须先压全局。
    #[test]
    fn cap_serial_wall_clamps_global_first() {
        let mut a = alloc_of(vec![
            grant(LaneId::Global, 24_000),
            grant(LaneId::Sp { harness: "0001".into() }, 1_000),
            grant(LaneId::Sp { harness: "0002".into() }, 1_000),
        ]);
        let serial = 12_366;
        assert!(cap_serial_wall(&mut a, serial), "必须报告发生过收缩");
        let g = a.grants.iter().find(|g| matches!(g.lane, LaneId::Global)).unwrap().wall;
        let sp = a
            .grants
            .iter()
            .filter(|g| matches!(g.lane, LaneId::Sp { .. }))
            .map(|g| g.wall)
            .max()
            .unwrap();
        assert_eq!(g, serial - 1_000, "全局层应被压到 serial - max(sp)");
        assert!(g + sp <= serial, "收缩后串行墙钟必须装得下：{g} + {sp} > {serial}");
        assert_eq!(sp, 1_000, "SP 没超标就不该被压");
    }

    /// 装得下时一个字都不许改。
    #[test]
    fn cap_serial_wall_noop_when_it_fits() {
        let mut a = alloc_of(vec![
            grant(LaneId::Global, 7_068),
            grant(LaneId::Sp { harness: "0001".into() }, 5_298),
        ]);
        let before = a.clone();
        assert!(!cap_serial_wall(&mut a, 12_366));
        assert_eq!(a, before);
    }

    /// 压到底也不能把 lane 缩到无用的窗口以下（否则等于静默删 lane）。
    #[test]
    fn cap_serial_wall_keeps_min_useful_window() {
        let mut a = alloc_of(vec![
            grant(LaneId::Global, 30_000),
            grant(LaneId::Sp { harness: "0001".into() }, 30_000),
        ]);
        assert!(cap_serial_wall(&mut a, 100));
        for g in &a.grants {
            assert!(
                g.wall >= MIN_USEFUL_WINDOW_SECS,
                "grant 被压到 {:?} 低于最小窗口",
                g.wall
            );
        }
    }
}

#[cfg(test)]
mod acceptance_fixes_fairness {
    use super::*;

    fn sample(lane: &str, edges: u64, secs: u64) -> LaneSample {
        LaneSample {
            round: 1,
            lane: LaneId::Sp { harness: lane.into() },
            slice: 0,
            planned_secs: secs,
            elapsed_secs: secs,
            execs: 100_000,
            edges_new: edges,
            features_new: edges,
            corpus_files: 10,
            counters_total: 1_000_000,
            covered: edges,
            replay_secs: 0,
            entered_fuzz_loop: true,
            artifacts_new: 0,
            elapsed_real_secs: secs,
            binary_sha: String::new(),
            fork: 1,
            peak_rss_kb: 0,
            stderr_bytes_total: 0,
            stderr_bytes_kept: 0,
            stderr_flood: String::new(),
            metrics_degraded: false,
            stderr_cap_effective: 0,
        }
    }

    /// S9 回归：一个数量级更强的 lane 不许把挑战者饿死。
    #[test]
    fn allocate_keeps_challengers_alive() {
        let lanes = vec![
            LaneId::Sp { harness: "0001".into() },
            LaneId::Sp { harness: "0002".into() },
            LaneId::Sp { harness: "0003".into() },
            LaneId::Sp { harness: "0004".into() },
        ];
        let samples = vec![
            sample("0001", 100_000, 1_000), // eta=100/s，碾压级
            sample("0002", 1_000, 1_000),
            sample("0003", 1_000, 1_000),
            sample("0004", 1_000, 1_000),
        ];
        let a = allocate(10_000, &lanes, &samples);
        assert!(a.denied.is_empty(), "健康 lane 不得被拒: {:?}", a.denied);
        let walls: Vec<u64> = a.grants.iter().map(|g| g.wall).collect();
        let min = *walls.iter().min().unwrap();
        let max = *walls.iter().max().unwrap();
        assert!(min >= 625, "挑战者地板 fair/4=625，实际 {walls:?}");
        assert!(max <= min * 4, "比值超过 4:1（内定赢家）: {walls:?}");
    }
}
