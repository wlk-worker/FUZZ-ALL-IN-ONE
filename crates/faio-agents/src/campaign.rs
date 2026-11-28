//! 并发 campaign 的**缝**：faio-agents 不依赖 faio-exec，实际执行由集成层注入。
//!
//! 这样编排层（Manager / 归因 / Repair 指令）与执行层（进程、corpus、超时）各管一摊：
//! - `CampaignRunner` 的实现者在 faio-cli 里，内部调 `faio_exec::campaign_set`；
//! - faio-agents 只认下面这些纯数据类型，测试里可以用假 runner 精确构造故障。

use crate::panic_table::CrashClass;
use async_trait::async_trait;
use std::path::PathBuf;

/// 一路 campaign 的执行计划。
#[derive(Debug, Clone)]
pub struct CampaignPlan {
    pub id: String,
    pub binary: PathBuf,
    pub cwd: PathBuf,
    /// 该路独占的 corpus 目录（轮内隔离，轮末合并）。
    pub corpus: PathBuf,
    pub artifacts: PathBuf,
    pub log_dir: PathBuf,
    pub duration_secs: u64,
    pub slices: u32,
    pub dictionary: Option<PathBuf>,
    /// 准入报告 key 的 hash（P0-A gate）；执行器会用它做二次校验。
    pub gate_key: String,
    /// libFuzzer `-fork=N`；0/1 = 关闭。**与语料是否独立无关**：N>1 就下发 `-fork`（B'）。
    /// 默认 0，由编排层按实测 RSS 逐 lane 填入。
    pub fork: u32,
    /// true = SP/独立 corpus（默认）：该路独占自己的 corpus。**不影响 `-fork`**。
    pub independent_corpus: bool,
    /// 可选 execs 上限（SP 的短预算）；None = 只按 duration 收口。
    pub max_execs: Option<u64>,
    /// harness 源码 sha256（前 16 位）——跨轮身份键（分配器只认同身份的历史样本）。
    pub identity: String,
    /// 显式 `-rss_limit_mb`（P-3 红线：不传则内核 OOM 杀进程且丢证据）。
    pub rss_limit_mb: Option<u64>,
    /// 每 lane 内存预算（MB）：Some 时 fork 数由实测 RSS 逐片推导（B'）。
    pub auto_fork_budget_mb: Option<u64>,
}

/// 一路的结局。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CampaignState {
    /// 拿到汇总统计。
    Measured,
    /// 进程在汇总前退出（崩溃/deadly signal）。**槽位释放，不参与归因。**
    Aborted,
    TimedOut,
    SpawnFailed,
}

impl CampaignState {
    pub fn is_measured(self) -> bool {
        matches!(self, CampaignState::Measured)
    }
}

/// 一路的结果。归因表的一行。
#[derive(Debug, Clone)]
pub struct CampaignResult {
    pub id: String,
    pub state: CampaignState,
    pub execs: u64,
    /// 未测量必须是 `None`，不能是 0。
    pub coverage: Option<u64>,
    pub features: Option<u64>,
    pub corpus_files: u64,
    pub crashes: Vec<PathBuf>,
    /// panic 位置原文（`file:line:col`）。
    pub panic_at: Option<String>,
    /// 按 panic 站点表的分类：ContractPanic / HarnessCode / Candidate / Unknown。
    pub class: Option<CrashClass>,
    /// 是否已经平台期。**真实取值是 `plat_v2` 三态**：
    /// `saturated(窗口N片, μ下一片=x.xx)` / `improving(第N片仍有新边)` /
    /// `insufficient(原因)`。
    /// （`plateau@3片` 是另一条展示链路 `CampaignOutcome::render_row` 的格式，
    ///   不会回流本字段 —— 2026-11-21 评审指出文档写错了。）
    pub plateau: Option<String>,
    /// 准入/探针侧的补充原因（gate 拒绝、慢 harness、早崩等）；成功路径为 None。
    pub gate_reason: Option<String>,
    /// 为什么停片（`marginal` / `saturated` / `zero_edge_streak` / `converged` /
    /// `slice_ceiling` / `interrupted` / `seed_self_crash` / `artifact_cap`）。
    /// 这是判断"方向是否已被充分 fuzz"的唯一证据源；`None` = 旧数据。
    pub stop_reason: Option<String>,
    /// 参与判定的有效片数（不是 `slices_run`）。
    pub valid_slices: u32,
}

impl CampaignResult {
    pub fn render_row(&self) -> String {
        fn n(v: Option<u64>) -> String {
            match v {
                Some(x) => x.to_string(),
                None => "未测量".to_string(),
            }
        }
        format!(
            "| {} | {:?} | {} | {} | {} | {} | {} | {} |",
            self.id,
            self.state,
            self.execs,
            n(self.coverage),
            n(self.features),
            self.corpus_files,
            self.crashes.len(),
            self.plateau.clone().unwrap_or_else(|| "未收敛".to_string())
        )
    }

    /// 变异放大倍数：总 execs / 语料文件数。
    ///
    /// libFuzzer 初始化阶段会把每条语料跑一遍，所以这个比值 ≈ 1 意味着
    /// 「整个 campaign 都在做初始化，一次变异都没发生」。真实跑起来的槽位
    /// 通常在几十到几百（pltx r1 = 170，tiff r1 = 66）。
    pub fn amplification(&self) -> f64 {
        if self.corpus_files == 0 {
            return 0.0;
        }
        self.execs as f64 / self.corpus_files as f64
    }

    /// 是否属于「零变异」槽：execs 没有显著超过语料条数。
    ///
    /// **注意：这个指标只能发现"libFuzzer 连初始化都没跑完"，
    /// 发现不了"跑得飞快但一条新边都没学到"。** 后者用 [`is_dead_slot`]。
    pub fn is_zero_mutation(&self) -> bool {
        self.corpus_files > 0 && self.amplification() < 2.0
    }
    /// 是否属于「结构性死路」槽：**跑了很多 exec，但一条新边都没学到**。
    ///
    /// 为什么必须与 `is_zero_mutation` 分开（2026-11-21 实测）：
    /// `amplification = execs / corpus` 与语料大小**单调负相关** ——
    /// 语料越空得分越高。某 C/C++ 媒体库 v11 实测：
    ///   r3/0004: 2,052,276 execs / 6 条语料 = **342,046×** → 判"有效变异"
    ///   r5/0004:   980,375 execs / 4 条语料 = **245,093×** → 判"有效变异"
    /// 而这两个槽**一个新边都没学到**（cov 恒定：314 / 963），
    /// 合计吃掉 3,032,651 execs（全部 execs 的 **39.7%**）。
    /// 它们早退在"取 encoder 失败"那一行（插件未编），与输入无关。
    ///
    /// 判据三条同时成立：
    ///   ① execs 足够多（> 10 万，排除刚启动）
    ///   ② 语料几乎没长（`corpus_files < 20`）—— 健康槽跑 10 万 execs 后通常几百上千
    ///   ③ 不是在 improving（`improving` 是唯一"还在持续学"的信号，必须放过）

    ///
    /// 三条一起才判死 —— 只凭 ① 会误杀"慢但有效"的目标。
    pub fn is_dead_slot(&self) -> bool {
        // 三条同时成立才判死（只凭其中一条会误杀"慢但有效"的目标）：
        //   ① execs 足够多（> 10 万，排除刚启动）
        //   ② 语料几乎没长（< 20 个）—— 健康槽跑 10 万 execs 后通常有几百上千
        //   ③ plateau 已饱和（libFuzzer 自己说没得挖了）
        //
        // 判据依据（某 C/C++ 媒体库 v11 实测）：
        //   r3/0004: 2,052,276 execs / **6** 条语料 / saturated → 死
        //   r5/0004:   980,375 execs / **4** 条语料 / saturated → 死
        //   对照健壮槽 r1/0003: 783,210 execs / 540 条语料 → 活
        //
        // 注意：这与 `is_zero_mutation` 是**互补**的两种病 ——
        //   is_zero_mutation：execs 太少（连初始化都没跑完）
        //   is_dead_slot    ：execs 很多但一条新边都没学到（早退在某个 return）
        // 后者正是本次吃掉 39.7% 预算的那种。
        // **阈值从 10 万提到 30 万**（2026-11-21 评审）：
        // 这个判据的唯一防线是 `corpus < 20`。v11 里有 5 个槽已经踩到
        // `insufficient(边际已很低)`（execs 12.4万–18.3万，刚过 10 万门），
        // 只因语料上千才没被判死。换到一个**输入空间本来就小**的目标
        // （格式只接受极少数结构，语料天然停在个位数），它会在 10 万 execs
        // 就被判死 —— 很可能是真的没进展，但也可能是"慢而有效"。
        // v11 两个真阳分别是 98 万和 205 万，30 万仍有足够余量。
        const DEAD_EXECS: u64 = 300_000;
        const DEAD_CORPUS: u64 = 20;
        // **只有"明确判死"的状态才算死**（2026-11-21 评审 A）：
        // `campaign_set.rs` 自己写着「三态，不许压成一个布尔：
        // **「不知道」必须和「没进展」分开**」。所以：
        //
        //   saturated(...)                      → 明确"没进展" → 判死
        //   insufficient(边际已很低...)         → 明确"没进展但 execs 不够" → 判死
        //   insufficient(切片不足N片)           → **不知道**（片太少）→ 不判
        //   improving(...)                      → 还在学 → 不判
        //   plateau = None                      → **没测** → 不判
        //   state = Aborted/TimedOut/...        → 崩了/超时，不是"早退死槽" → 不判
        if self.execs <= DEAD_EXECS || self.corpus_files == 0 || self.corpus_files >= DEAD_CORPUS
        {
            return false;
        }
        // 崩掉/超时的槽不是"早退死槽"，它们有自己的降级通道
        if !matches!(self.state, CampaignState::Measured) {
            return false;
        }
        let Some(p) = self.plateau.as_deref() else {
            return false; // 没测 = 不知道，不能判死
        };
        let clear_no_progress = p.starts_with("saturated")
            || (p.starts_with("insufficient") && p.contains("边际已很低"));
        clear_no_progress
    }
}

/// 判定阈值：放大倍数低于它就算"没有真的在 fuzz"。
pub const MIN_MUTATION_AMPLIFICATION: f64 = 2.0;

/// 把各种称呼归一到三个规范名（Manager 可能写 `CoverageAnalyzerAgent`）。
pub fn canonical_agent(raw: &str) -> Option<&'static str> {
    let key = raw.trim().to_ascii_lowercase().replace(['-', ' '], "_");
    match key.as_str() {
        "harness" | "harnessgeneratoragent" | "harness_generator" | "harnessagent" => {
            Some("harness")
        }
        "executor" | "fuzzer_executor" | "fuzzerexecutoragent" | "fuzzer" | "fuzzer_executor_agent" => {
            Some("executor")
        }
        "coverage" | "coverage_analyzer" | "coverageanalyzeragent" | "coverageagent"
        | "coverage_analyzer_agent" => Some("coverage"),
        _ => None,
    }
}

/// 一次补丁式 repair 的请求。
#[derive(Debug, Clone)]
pub struct RepairRequest {
    pub harness_id: String,
    pub crash_input: Option<PathBuf>,
    /// **墙钟预算**：整个 repair（会话 + 编译 + replay + 验证 campaign）的上限。
    ///
    /// 为什么需要：原来这条链上**没有任何截止时间** —— `repairer.repair(req).await`
    /// 是裸 await，`repair_cmd` 只有 max_epochs / max_tokens，而 `campaign_secs`
    /// 约束的是"验证 campaign 跑多久 fuzz"，不是 repair 本身。
    /// 实际后果（2026-11-18 某 C/C++ 媒体库）：repair 挂死 42 分钟无人喊停，整轮卡住。
    pub budget: std::time::Duration,
}

/// 补丁式 repair 的结果（**包含它自己的确定性验收**）。
#[derive(Debug, Clone)]
pub struct RepairResult {
    pub harness_id: String,
    pub compiled: bool,
    /// 该 crash 输入是否已不崩。
    pub crash_resolved: bool,
    pub measured: bool,
    pub execs: u64,
    pub tokens: u64,
    pub patch_sha: String,
    pub notes: String,
}

/// "0 measured 之后先做一次有界 repair" 的能力。
///
/// 为什么需要这条缝：规则 1（0 measured 立即止损）和"每轮必须产出 guidance"互相拉扯——
/// 一旦止损就永远没有下一轮 guidance。正确顺序是：0 measured → 单槽 repair（有界）
/// → 仍 0 才止损。
#[async_trait]
pub trait RepairRunner: Send + Sync {
    async fn repair(&self, req: RepairRequest) -> Result<RepairResult, String>;
}

/// 执行 K 路 campaign 的能力。真实实现见 faio-cli（调 faio_exec::campaign_set）。
#[async_trait]
pub trait CampaignRunner: Send + Sync {
    async fn run_set(&self, plans: Vec<CampaignPlan>) -> Result<Vec<CampaignResult>, String>;
}

/// 崩溃槽位 → 给 Harness Generator 的 Repair 指令。
///
/// **不做因果裁决**：只给事实（panic 位置、artifact、日志、覆盖缺失）。
/// 第 4 轮的教训是 agent 会自信地给出可被一条命令推翻的归因（CFE，见 PROGRESS）。
/// 判断留给下一轮 Harness Generator，并要求它用一次真实 campaign 自证。
pub fn render_repair(r: &CampaignResult) -> String {
    let mut s = String::new();
    s.push_str(&format!("# Repair 指令：harness_{}\n\n", r.id));
    s.push_str(&format!("- 状态：{:?}\n", r.state));
    s.push_str(&format!(
        "- panic 位置：{}\n",
        r.panic_at.as_deref().unwrap_or("未捕获到 panic 行")
    ));
    s.push_str(&format!(
        "- crash artifact：{}\n",
        r.crashes
            .first()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| "无".to_string())
    ));
    s.push_str(&format!(
        "- 崩溃分类（按 panic 站点表）：{}\n",
        r.class
            .as_ref()
            .map(|c| c.label())
            .unwrap_or_else(|| "Unknown".to_string())
    ));
    s.push_str(&format!(
        "- 覆盖统计：{}\n",
        if r.coverage.is_none() {
            "缺失（进程在汇总前退出，未测量）"
        } else {
            "有"
        }
    ));
    s.push_str(
        "\n## 给 Harness Generator 的要求\n\n\
         1. 上一轮的 harness 在很早期就终止了，没有产出任何覆盖数字。\n\
         2. 先读 panic 位置对应的源码（用 open/goto），确认这个 panic 是：\n\
         \x20  - 落在 harness 自己的源文件里 → harness 的索引/长度/边界检查缺失；\n\
         \x20  - 落在 crate 源码里 → 先读该 API 的文档，看它是否**明文承诺**会 panic；\n\
         \x20  - 两者都不确定 → 在 harness 里加 guard 或 catch_unwind，并写清判据。\n\
         3. 不要只删掉触发 panic 的那个操作——那是把问题藏起来；要么加边界检查，\n\
         \x20  要么明确记录该 panic 是契约行为并用 catch_unwind 让 campaign 继续跑。\n\
         4. 下一轮必须让该 harness 至少跑满 1e4 execs 并有正常汇总统计，否则视为未修复。\n",
    );
    s
}

/// 一次投放的"干没干"结论（2026-11-26 用户裁决 + 专家复核）。
///
/// 以前用 `saturated` 标签当"充分"，实测 r4 四路 0/4 满足（3 路卡 ETR=0.755，
/// 1 路卡 improving）——那是把"跑得高效"判成"不够充分"。现在改为看**政策为什么
/// 停**：只有"政策判干"的停机原因 + ≥3 个有效片 + 有覆盖 才算 Dry。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FuzzState {
    /// 本次投放已被政策判定"不值得再投"（sat/marginal/zero_edge/converged）
    Dry,
    /// 预算花完了（跑满切片上限）——**不算干**
    BudgetSpent,
    /// 崩溃/超时/种子自崩/artifact 上限——**永不算干**
    Interrupted,
    /// 旧数据或没测到
    Unknown,
}

impl FuzzState {
    pub fn label(self) -> &'static str {
        match self {
            FuzzState::Dry => "dry",
            FuzzState::BudgetSpent => "budget_spent",
            FuzzState::Interrupted => "interrupted",
            FuzzState::Unknown => "unknown",
        }
    }

    /// 能不能据此"消费"这个方向（不再投）。
    pub fn consumed(self) -> bool {
        matches!(self, FuzzState::Dry)
    }
}

/// 把一次 campaign 的结果映射成"干没干"。
///
/// 判据（缺一不可）：Measured ∧ 政策判干的停机原因 ∧ 有效片 ≥3 ∧ 覆盖 >0。
/// "不知道"必须和"没进展"分开：旧数据/无覆盖一律 Unknown/Interrupted，绝不判 Dry。
pub fn fuzz_state(
    measured: bool,
    stop_reason: Option<&str>,
    valid_slices: u32,
    coverage: Option<u64>,
) -> FuzzState {
    if !measured {
        return FuzzState::Interrupted;
    }
    let Some(reason) = stop_reason else {
        return FuzzState::Unknown;
    };
    match reason {
        "slice_ceiling" => FuzzState::BudgetSpent,
        "interrupted" | "seed_self_crash" | "artifact_cap" => FuzzState::Interrupted,
        // `novelty_exhausted`（新证据枯竭）**不在这里**：它与 `StopReason::is_dry()`
        // 保持同一口径（false）。"这批输入重复多"不等于"这个方向挖干了"——判干会让
        // 方向分配永久停止投放，而证据只是"取证重放里同一处崩溃被撞 >=4 次"。
        "marginal" | "saturated" | "zero_edge_streak" | "converged" => {
            if valid_slices < 3 || coverage.unwrap_or(0) == 0 {
                // 片数不足/零覆盖：不够"干"的证据
                FuzzState::Unknown
            } else {
                FuzzState::Dry
            }
        }
        _ => FuzzState::Unknown,
    }
}

/// 归因表：每路一行，**不是并集**。
pub fn render_attribution(results: &[CampaignResult]) -> String {
    let measured: Vec<&CampaignResult> = results.iter().filter(|r| r.state.is_measured()).collect();
    let aborted: Vec<&CampaignResult> = results.iter().filter(|r| !r.state.is_measured()).collect();
    let mut s = String::from("# K 路 campaign 归因表\n\n");
    s.push_str(&format!(
        "- 槽位 {} 个：成功 {} / 失败 {}\n",
        results.len(),
        measured.len(),
        aborted.len()
    ));
    s.push_str(&format!(
        "- 成功槽位合计：execs={} 新增语料={}\n",
        measured.iter().map(|r| r.execs).sum::<u64>(),
        measured.iter().map(|r| r.corpus_files).sum::<u64>()
    ));
    s.push_str(
        "\n| harness | 状态 | execs | edges | ft | corpus | crashes | plateau |\n\
         |---|---|---|---|---|---|---|---|\n",
    );
    for r in results {
        s.push_str(&r.render_row());
        s.push('\n');
    }
    // Z1：先把"到底有没有在 fuzz"机械地量出来。没有这一节，覆盖涨了也说不清
    // 是搜索能力还是 harness 接线面变大。
    let mut zero_mutation = 0usize;
    let mut dead = 0usize;
    let mut dead_execs = 0u64;
    let mut rows = String::new();
    let mut total_execs = 0u64;
    for r in &measured {
        total_execs = total_execs.saturating_add(r.execs);
        let amp = r.amplification();
        let zero = r.is_zero_mutation();
        let is_dead = r.is_dead_slot();
        if zero {
            zero_mutation += 1;
        }
        if is_dead {
            dead += 1;
            dead_execs = dead_execs.saturating_add(r.execs);
        }
        // **一列不够**（2026-11-21 评审 B/A）：`execs/corpus` 与语料大小
        // 单调负相关 —— 语料越空得分越高，方向反了。
        // 实测 r3/0004 = 342,046× 被判"有效"，实际零新边。
        // 所以这一列必须同时给出「零变异」与「结构性死槽」两个独立判定，
        // 并且死槽的 execs 要单独汇总（它是**纯浪费**）。
        let tag = if is_dead {
            "**死槽**"
        } else if zero {
            "**零变异**"
        } else {
            "有效"
        };
        rows.push_str(&format!(
            "| {} | {} | {} | {:.2}× | {} |\n",
            r.id, r.execs, r.corpus_files, amp, tag
        ));
    }
    s.push_str(&format!(
        "\n## 有效变异（Z1）\n\n\
         - 判据：放大倍数 = `execs / corpus`。libFuzzer 初始化会把每条语料跑一遍，\
         所以 ≈1.00 意味着整个 campaign 都在初始化、一次变异都没发生。\n\
         - 阈值：< {MIN_MUTATION_AMPLIFICATION:.1}× 记「零变异」。\n\
         - **有效槽位 {}/{}**；成功槽位合计 execs={}\n\
         - **结构性死槽 {}/{}**，吃掉 execs={}（占总量 {:.1}%）——这些 execs 应视为纯浪费\n\n\
         | harness | execs | corpus | 放大倍数 | 判定 |\n\
         |---|---|---|---|---|\n",
        measured.len().saturating_sub(zero_mutation.max(dead)),
        measured.len(),
        total_execs,
        dead,
        measured.len(),
        dead_execs,
        if total_execs > 0 {
            dead_execs as f64 * 100.0 / total_execs as f64
        } else {
            0.0
        }
    ));
    s.push_str(&rows);
    if zero_mutation > 0 {
        s.push_str(&format!(
            "\n> {} 个槽位没有真的在 fuzz。它们贡献的覆盖来自语料继承与新 harness 的\
             接线面，不是搜索能力——这类槽位的覆盖增量不能归因给「进化」。\n",
            zero_mutation
        ));
    }
    // **死槽必须写进归因表**（2026-11-21 评审 B）：
    // 原来只打一条 `tracing::warn!`，`gate_reason` 既不进 `render_row`
    // 也不进本表，于是"39.7% 的 execs 是浪费"这个事实在报表上完全不可见。
    if dead > 0 {
        s.push_str(&format!(
            "\n> ⚠️ **{} 个结构性死槽吃掉 {} execs（{:.1}%）**：它们跑了大量 exec、\
             语料却几乎没长、且不是在 improving —— 大概率早退在某个 `return`\
             （典型：取 encoder/decoder 失败、依赖没编进去）。\n>\
             \n> 这些 execs **不能算作搜索投入**，也不能用来支撑「覆盖在涨」的叙事。\n",
            dead,
            dead_execs,
            if total_execs > 0 {
                dead_execs as f64 * 100.0 / total_execs as f64
            } else {
                0.0
            }
        ));
        for r in measured.iter().filter(|r| r.is_dead_slot()) {
            s.push_str(&format!(
                ">\n> - `{}`: execs={} corpus={} plateau={}\n",
                r.id,
                r.execs,
                r.corpus_files,
                r.plateau.as_deref().unwrap_or("无")
            ));
        }
    }
    if !aborted.is_empty() {
        s.push_str("\n## 失败槽位（不参与归因）\n\n");
        for r in &aborted {
            s.push_str(&format!(
                "- `{}`：{:?} 分类={} panic={} artifact={}\n",
                r.id,
                r.state,
                r.class
                    .as_ref()
                    .map(|c| c.label())
                    .unwrap_or_else(|| "Unknown".to_string()),
                r.panic_at.as_deref().unwrap_or("-"),
                r.crashes
                    .first()
                    .map(|p| p.display().to_string())
                    .unwrap_or_else(|| "无".to_string())
            ));
        }
    }
    s
}

#[cfg(test)]
mod tests {
    /// 回归：**"跑了很多 exec 但一条新边都没学到"的槽必须被判死**。
    ///
    /// 2026-11-21 某 C/C++ 媒体库 v11 实测（被 `execs/corpus` 指标误判成"有效"）：
    ///   r3/0004: 2,052,276 execs / 6 条语料 / saturated
    ///   r5/0004:   980,375 execs / 4 条语料 / saturated
    /// 两个槽合计吃掉 3,032,651 execs（**全部 execs 的 39.7%**），零新边。
    /// 它们早退在"取 encoder 失败"那一行，与输入完全无关。
    ///
    /// 旧的 `amplification = execs/corpus` 把它们算成 342,046× / 245,093×，
    /// 判"有效变异" —— 因为**语料越空得分越高**，指标方向反了。
    #[test]
    fn dead_slot_detects_early_return_slot() {
        let mk = |execs: u64, corpus: u64, plateau: &str| CampaignResult {
            id: "0004".into(),
            state: CampaignState::Measured,
            execs,
            coverage: Some(314),
            features: Some(314),
            corpus_files: corpus,
            crashes: vec![],
            panic_at: None,
            class: None,
            plateau: Some(plateau.to_string()),
            gate_reason: None,
            stop_reason: None,
            valid_slices: 0,
        };
        // **用 attribution.md 里的真实 plateau 字符串**（不是手写的 "saturated"）
        assert!(
            mk(2_052_276, 6, "saturated(窗口2片, μ下一片=1.50)").is_dead_slot(),
            "r3/0004 应判死（真实值 saturated(...)）"
        );
        assert!(
            mk(980_375, 4, "insufficient(边际已很低但 execs 不足)").is_dead_slot(),
            "r5/0004 应判死（真实值 insufficient(...)，因为 need_execs 硬下限 100 万）"
        );
        // 健壮槽：语料涨到几百 → 不能判死
        assert!(
            !mk(783_210, 540, "saturated(窗口2片, μ下一片=1.50)").is_dead_slot(),
            "语料 540 的槽不能判死"
        );
        // **还在 improving → 不能判死**（这是唯一"在学"的信号）
        assert!(
            !mk(500_253, 6, "improving(第6片仍有新边)").is_dead_slot(),
            "improving 的槽必须放过"
        );
        // **"不知道"不能判死**（评审 A：三态不许压成一个布尔）
        assert!(
            !mk(2_052_276, 6, "insufficient(切片不足2片)").is_dead_slot(),
            "切片不足 = 不知道，不能判死"
        );
        assert!(
            !mk(2_052_276, 6, "未收敛").is_dead_slot(),
            "未知 plateau 形态不能判死"
        );
        // execs 太少（< 30 万）→ 不判死
        assert!(
            !mk(5_000, 6, "saturated(窗口2片, μ下一片=1.50)").is_dead_slot(),
            "启动阶段不能判死"
        );
        assert!(
            !mk(200_000, 6, "saturated(窗口2片, μ下一片=1.50)").is_dead_slot(),
            "20 万 execs 仍低于 30 万门，不能判死"
        );
        // 崩掉/超时的槽不是"早退死槽"
        let mut aborted = mk(2_052_276, 6, "saturated(窗口2片, μ下一片=1.50)");
        aborted.state = CampaignState::Aborted;
        assert!(!aborted.is_dead_slot(), "Aborted 不该走死槽通道");
        // 旧的 amplification 指标仍然会把 r3/0004 判成"有效"（证明方向反了）
        assert!(
            mk(2_052_276, 6, "saturated").amplification() > 100_000.0,
            "旧的 amplification 会给出极大值 → 误判为有效"
        );
    }

    use super::*;

    fn measured(id: &str, cov: u64) -> CampaignResult {
        CampaignResult {
            id: id.to_string(),
            state: CampaignState::Measured,
            execs: 1000,
            coverage: Some(cov),
            features: Some(10),
            corpus_files: 5,
            crashes: Vec::new(),
            panic_at: None,
            class: None,
            plateau: None,
            gate_reason: None,
            stop_reason: None,
            valid_slices: 0,
        }
    }

    fn aborted(id: &str) -> CampaignResult {
        CampaignResult {
            id: id.to_string(),
            state: CampaignState::Aborted,
            execs: 2,
            coverage: None,
            features: None,
            corpus_files: 0,
            crashes: vec![PathBuf::from("/tmp/crash-0a")],
            panic_at: Some("/src/array_string.rs:374:21".to_string()),
            class: Some(CrashClass::ContractPanic {
                file: "array_string.rs".to_string(),
                line: 374,
                kind: crate::panic_table::PanicKind::PanicOob,
            }),
            plateau: None,
            gate_reason: None,
            stop_reason: None,
            valid_slices: 0,
        }
    }

    #[test]
    fn attribution_is_per_slot_not_union() {
        let rows = vec![measured("0001", 498), aborted("0002"), measured("0003", 471)];
        let text = render_attribution(&rows);
        assert!(text.contains("槽位 3 个：成功 2 / 失败 1"), "{text}");
        // 每行各自的 cov，不会出现并集
        assert!(text.contains("| 0001 | Measured | 1000 | 498 |"), "{text}");
        assert!(text.contains("| 0003 | Measured | 1000 | 471 |"), "{text}");
        // 失败槽位单列，且不参与合计
        assert!(text.contains("失败槽位（不参与归因）"), "{text}");
        assert!(text.contains("array_string.rs:374:21"), "{text}");
        assert!(text.contains("成功槽位合计：execs=2000"), "{text}");
    }

    #[test]
    fn repair_directive_states_facts_not_verdicts() {
        let text = render_repair(&aborted("0008"));
        assert!(text.contains("harness_0008"), "{text}");
        assert!(text.contains("array_string.rs:374:21"), "{text}");
        // 不许替模型下结论
        for forbidden in ["这是库的 bug", "这是 harness 的 bug", "确定是"] {
            assert!(!text.contains(forbidden), "Repair 不该下因果结论: {forbidden}");
        }
        // 必须要求下一轮自证
        assert!(text.contains("1e4 execs"), "{text}");
    }

    #[test]
    fn measured_flag_is_honest() {
        assert!(CampaignState::Measured.is_measured());
        for s in [
            CampaignState::Aborted,
            CampaignState::TimedOut,
            CampaignState::SpawnFailed,
        ] {
            assert!(!s.is_measured());
        }
    }
}
