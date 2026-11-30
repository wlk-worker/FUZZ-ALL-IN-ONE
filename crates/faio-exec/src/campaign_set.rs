//! K 个 harness × 各 1 次 campaign：轮内并发的真实实现（M3）。
//!
//! 与 [`crate::executor`] 的分工必须分清：
//!
//! - `executor` 是**同一个 harness** 起 N 个实例，共享 corpus，靠 union 去重判断
//!   "实例开太多了"。实测证明这条路在覆盖率上是死的（K=1/8/16/32 完全相同），
//!   而且 32 路在 30 秒吃掉 14.8 GB。
//! - 本模块是 **K 个不同 harness**，每个 1 个进程，**各自独立 corpus**，
//!   各自判 plateau，失败互不影响。这才是并发该待的地方。
//!
//! 三条硬约束：
//!
//! 1. **campaign 之间不共享 corpus**：`snapshot_corpus` 给每路复制一份，
//!    否则归因失效（跑出啥都算不清是谁的）。
//! 2. **一路崩了不影响别的路**：每路的失败被收敛成 [`CampaignStatus::Aborted`]，
//!    槽位释放，**不参与后续归因**。
//! 3. **没测到不是 0**：`coverage`/`features` 是 `Option`；进程在汇总前退出时是 `None`。

use crate::process::run_command;
use crate::tail::read_tail;
use faio_core::exec::CommandSpec;
use faio_core::outcome::ProcessKind;
use faio_core::FaioError;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// 硬上限。依据：单 ASan worker 峰值 ~541 MB，8 路实测 ~3.5 GB，32 路 30 秒 14.8 GB。
pub const MAX_CAMPAIGNS: usize = 12;

/// 一个 harness 的一次 campaign。
#[derive(Debug, Clone)]
pub struct CampaignSpec {
    /// harness 编号（"0001"），也是归因表的键。
    pub id: String,
    pub binary: PathBuf,
    /// 工作目录（一般是 fuzz 目录）。
    pub cwd: PathBuf,
    /// **该 campaign 独占的** corpus 目录。
    pub corpus: PathBuf,
    pub artifact_root: PathBuf,
    pub log_dir: PathBuf,
    /// 每片跑多少秒。
    pub duration: Duration,
    /// 跑几片（片间共享同一 corpus，用于判 plateau）。
    pub slices: u32,
    pub dictionary: Option<PathBuf>,
    /// libFuzzer `-fork=N` 的 N；0/1 = 关闭。**与语料是否独立无关**：N>1 就下发 `-fork`（B'，2026-11-24）。
    pub fork: u32,
    /// true = SP/独立 corpus（默认）：独占自己的 corpus。**不影响 `-fork`**（fork 由 `fork_plan` 按实测 RSS 逐 lane 决定）。
    pub independent_corpus: bool,
    /// 可选 execs 上限（写成 `-runs=N`）；None = 只按 `-max_total_time` 收口。
    pub max_execs: Option<u64>,
    /// 显式下发的 `-rss_limit_mb`（P-3）。None = 回退 `FAIO_FUZZ_RSS_MB`。
    /// **必须由编排层按实测 RSS 推导后填入**：默认不传时聚合内存先耗尽，
    /// 内核 OOM killer 直接 SIGKILL，来不及写 `oom-` artifact = 崩溃输入永久丢失。
    pub rss_limit_mb: Option<u64>,
    /// **A 方案只在 Exploit 相位生效**（2026-11-30 评审）：Election 相位的
    /// `fork_plan` 本来就把全体 lane 的 fork 取最小值（资源完全对等），
    /// `yield_fork_cap` 在它之后覆盖会让 `forks_uniform=false` →
    /// 精英选举退回"存量覆盖"判据 = 把模块文档点名要消灭的自强化环装回去。
    pub fork_adaptive: bool,
    /// harness 源码 sha256（前 16 位）——跨轮身份键，写进 `LaneSample.binary_sha`。
    pub identity: String,
    /// 每 lane 的内存预算（MB）。Some 时本 lane 的 fork 数由**实测 RSS**逐片推导：
    /// 首片 N=1 探测，之后 N = clamp(预算/实测RSS, 1, fork)。None = 用 `fork` 固定值。
    pub auto_fork_budget_mb: Option<u64>,
}

impl CampaignSpec {
    /// 默认 6 片 × 10s。
    pub fn new(
        id: impl Into<String>,
        binary: impl Into<PathBuf>,
        cwd: impl Into<PathBuf>,
        corpus: impl Into<PathBuf>,
        artifact_root: impl Into<PathBuf>,
    ) -> Self {
        let id = id.into();
        let binary = binary.into();
        Self {
            id,
            binary,
            cwd: cwd.into(),
            corpus: corpus.into(),
            artifact_root: artifact_root.into(),
            log_dir: PathBuf::new(),
            duration: Duration::from_secs(10),
            slices: 6,
            dictionary: None,
            fork: 0,
            // 默认允许 A 方案；**Election 相位由编排层显式置 false**（资源对等是判决前提）。
            fork_adaptive: true,
            independent_corpus: true,
            max_execs: None,
            rss_limit_mb: None,
            identity: String::new(),
            auto_fork_budget_mb: None,
        }
    }

    pub fn duration(mut self, d: Duration) -> Self {
        self.duration = d;
        self
    }

    pub fn slices(mut self, n: u32) -> Self {
        self.slices = n.max(1);
        self
    }

    pub fn log_dir(mut self, p: impl Into<PathBuf>) -> Self {
        self.log_dir = p.into();
        self
    }

    /// 全局共享 corpus 层：允许 `-fork=N`（N>1 时执行层才会真的追加）。
    pub fn shared_global(mut self, fork: u32) -> Self {
        self.independent_corpus = false;
        self.fork = fork;
        self
    }

    /// 显式独立 corpus（SP 路径）。
    ///
    /// **B'（2026-11-24）**：不再清掉 fork 请求 —— fork 数与"语料是否独立"无关，
    /// 而是由内存调速器（`faio_core::fork_plan`）逐 lane 推导。旧行为是
    /// `-fork` 被 `!independent_corpus` 硬挡住，导致 B' 静默退化成 4 路单进程。
    pub fn independent(mut self) -> Self {
        self.independent_corpus = true;
        self
    }

    /// 可选 execs 上限（SP 的短预算）。
    pub fn max_execs(mut self, n: u64) -> Self {
        self.max_execs = Some(n);
        self
    }

    /// 显式 `-rss_limit_mb`（P-3 红线：不传 = 内核 OOM 杀进程且丢证据）。
    pub fn rss_limit_mb(mut self, mb: u64) -> Self {
        self.rss_limit_mb = Some(mb.max(256));
        self
    }

    /// 跨轮身份键（harness 源码哈希）。
    pub fn identity(mut self, sha: impl Into<String>) -> Self {
        self.identity = sha.into();
        self
    }

    /// 每 lane 内存预算：开则 fork 数由实测 RSS 逐片推导（B' 默认路径）。
    pub fn auto_fork_budget_mb(mut self, mb: u64) -> Self {
        self.auto_fork_budget_mb = Some(mb.max(256));
        self
    }
}

/// 一路 campaign 的结局。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CampaignStatus {
    /// 跑完并拿到了汇总统计。
    Measured,
    /// 进程在汇总前退出（崩溃 / deadly signal）。**槽位释放，不参与归因。**
    Aborted,
    /// 被硬超时砍掉。
    TimedOut,
    /// 连进程都起不来（二进制不存在、cwd 不对）。
    SpawnFailed,
}

impl CampaignStatus {
    pub fn is_measured(self) -> bool {
        matches!(self, CampaignStatus::Measured)
    }
}

/// 一路的 plateau 判定。
///
/// ## 为什么用「边际发现率」而不是「有没有新语料」
///
/// 旧判据是「连续两片新增语料 == 0」。它对快目标几乎永不触发：
/// 2026-11-13 expat 实测 200 秒就新增 8880 条语料，每片都有新发现，
/// 计数永远被清零 → 永远「未收敛」，哪怕再加 1 小时也没用。
///
/// 新判据看**单位执行的边际发现率** `新增语料 / 新增 execs`：
/// 连续两片低于「已见峰值的 1%」即判收敛。它自缩放——快目标阈值高、
/// 慢目标阈值低——不需要为每个库手调绝对值，也能回答「再加时间还有没有用」。
#[derive(Debug, Clone, Copy, PartialEq, Default, Serialize, Deserialize)]
pub struct Plateau {
    pub slices: u32,
    /// 连续没有新增语料的片数（旧判据，保留：零增长一定算收敛）。
    pub flat_slices: u32,
    /// 已见的最大边际发现率（新增语料 / 新增 execs）。
    pub peak_rate: f64,
    /// 连续「边际发现率低于阈值」的片数。
    pub rate_flat: u32,
    pub reached: bool,
}

// ------------------------------------------------------------------
// 收敛判据 v2（2026-11-14 专家评审）
//
// 旧判据看 `新增语料 / 新增 execs`。但 libFuzzer 在**边覆盖已冻结**之后仍会因
// feature 桶继续保存新 unit：实测某路后两片 Δcov=0，而 new_units 仍是 103/104，
// 于是 rate 永远高于「峰值 1%」，判据在数学上不可能触发。
//
// 新判据只看两件事：**新增边**（Δcov）和 **fuzz execs**。
// 「饱和」= 末尾连续 ≥2 片零新增边，且这段累计 execs 足以让
// 「边际边率 ≤ campaign 平均边率的 1%」在 95% 置信下成立。
//
// 三态，不许压成一个布尔：Saturated / Improving / Insufficient。
// 「不知道」必须和「没进展」分开——否则没测到的轮次会被记成挖干净了。
// ------------------------------------------------------------------

/// campaign 为什么停（**定义在 `faio_core::fuzz`**：判据与 `fuzz_state` 必须同层，
/// 否则 exec 侧 `is_dry()` 与 agents 侧 `fuzz_state()` 会各写一份、互相打架）。
pub use faio_core::fuzz::StopReason;

/// 切片是否继续（2026-11-26 用户裁决）。
///
/// - 前 `floor` 片必跑："政策判干"（见 `crate::campaign::fuzz_state`）要求
///   **≥3 个有效片**，少于 3 片的方向永远判不出"干"，方向池就永远不消耗；
/// - 之后只看两条，**满足任一即继续**：
///   ① 本片新边 ≥ 上一片新边的 10%（相对上一片的边际率）；
///   ② 本片出了新 artifact（崩溃不许被"省时间"省掉）。
fn slice_should_continue(
    completed: usize,
    floor: usize,
    cur_new: u64,
    prev_new: u64,
    new_artifacts: u64,
) -> bool {
    slice_should_continue_pct(completed, floor, cur_new, prev_new, new_artifacts, 10)
}

/// 与 [`slice_should_continue`] 同逻辑，但收敛比例可配。
///
/// 2026-11-30 实测（POCO）：片 0 合计 7596 新边、片 1 只有 100（**1.3%**），
/// 片 2 合计 9、片 3 合计 5；且第 5 片续跑 1787s / 7.6M execs **新覆盖 0 边**。
/// 旧规则"前 3 片是地板、第 4 片起才判 10%"意味着在 1.3% 的数据上仍要多烧 1 小时。
/// 现在默认：**片 1 结束就判**（floor=2）、阈值 **25%**——即"第二片还不到第一片
/// 四分之一就收轮"。两者都可用 `FAIO_MARGINAL_FLOOR_SLICES` /
/// `FAIO_MARGINAL_RATIO_PCT` 回退（设 3 / 10 即旧行为）。
fn slice_should_continue_pct(
    completed: usize,
    floor: usize,
    cur_new: u64,
    prev_new: u64,
    new_artifacts: u64,
    ratio_pct: u64,
) -> bool {
    if completed < floor {
        return true;
    }
    // 崩溃永远优先：有 artifact 就不许省片。
    if new_artifacts > 0 {
        return true;
    }
    if prev_new == 0 {
        return cur_new > 0;
    }
    (cur_new as f64) >= (prev_new as f64) * (ratio_pct as f64) / 100.0
}

/// 边际收敛的两个旋钮（env 可回退到旧行为 3 片 / 10%）。
fn marginal_floor_and_ratio(slices: u32) -> (usize, u64) {
    let floor = std::env::var("FAIO_MARGINAL_FLOOR_SLICES")
        .ok()
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(2)
        .max(1)
        .min(slices as usize);
    let ratio = std::env::var("FAIO_MARGINAL_RATIO_PCT")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(25)
        .clamp(1, 100);
    (floor, ratio)
}

/// 一片的观测。全部来自该片日志，**不读 corpus 目录**（目录会因 reduce/compact 变小）。
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct SliceStat {
    /// 本片新增边（`cov` 末值 − 本片起点）。
    pub covered_new: u64,
    /// 本片 fuzz execs。
    pub execs: u64,
    /// 本片新增 feature（诊断 + 次级门，不单独决定收敛）。
    pub features_new: u64,
    /// 该片是否可用于判定（正常退出、有汇总、execs>0）。
    pub valid: bool,
}

/// 收敛判定三态。
#[derive(Debug, Clone, PartialEq)]
pub enum PlateauVerdict {
    /// 已饱和。`certified` = 95% 置信下「再加一片 < 1 条新边」也成立。
    Saturated {
        certified: bool,
        mu_next: f64,
        e_gap: u64,
        window: usize,
    },
    /// 还在发现新边。
    Improving { last_edge_slice: usize },
    /// 数据不足（片数不够 / 没有有效片 / execs 太少），**不是**「没进展」。
    Insufficient(&'static str),
}

impl PlateauVerdict {
    /// 一句话标签，写进报告。
    pub fn label(&self) -> String {
        match self {
            PlateauVerdict::Saturated {
                certified,
                mu_next,
                window,
                ..
            } => format!(
                "saturated{}(窗口{window}片, μ下一片={mu_next:.2})",
                if *certified { "+certified" } else { "" }
            ),
            PlateauVerdict::Improving { last_edge_slice } => {
                format!("improving(第{last_edge_slice}片仍有新边)")
            }
            PlateauVerdict::Insufficient(w) => format!("insufficient({w})"),
        }
    }
}

/// 判据主体。纯函数（不碰 I/O），便于用真实日志做黄金用例。
///
/// **速率型**：`λ_尾部 < λ_平均 × frac` 即饱和，不再要求"恰好 0 条新边"。
/// 原因见上方注释：真实目标每片偶发捡 1~3 条边，"恰好 0" 永远不命中。
pub fn judge_plateau(stats: &[SliceStat]) -> PlateauVerdict {
    let valid: Vec<&SliceStat> = stats.iter().filter(|s| s.valid).collect();
    if valid.len() < 2 {
        return PlateauVerdict::Insufficient("切片不足2片");
    }
    let cov_total: u64 = valid.iter().map(|s| s.covered_new).sum();
    let execs_total: u64 = valid.iter().map(|s| s.execs).sum();
    if execs_total == 0 {
        return PlateauVerdict::Insufficient("没有解析到 execs");
    }
    let lambda_mean = cov_total as f64 / execs_total as f64;
    // **零覆盖 = 从没进过目标**，此时任何"速率低"都是假饱和（2026-11-26 复核）。
    // 旧实现让 lambda_mean=0 走 `c_gap==0` 分支，只要跑满 5 万 execs 就判 Saturated。
    if lambda_mean <= 0.0 {
        return PlateauVerdict::Insufficient("零覆盖：从未命中目标，不能判饱和");
    }

    // 尾部窗口 = 最近 2 片（切片时长固定，所以"每片几条边"就是速率本身）。
    let tail_from = valid.len().saturating_sub(2);
    let window = &valid[tail_from..];
    let c_gap: u64 = window.iter().map(|s| s.covered_new).sum();
    let e_gap: u64 = window.iter().map(|s| s.execs).sum();
    let f_gap: u64 = window.iter().map(|s| s.features_new).sum();
    let ft_total: u64 = valid.iter().map(|s| s.features_new).sum();

    let lambda_tail = if e_gap > 0 {
        c_gap as f64 / e_gap as f64
    } else {
        f64::INFINITY
    };
    // 95% 单侧泊松：0 事件的上界 λU ≈ 3/E  ⇔  边际率 ≤ 平均的 frac ⇔ E ≥ 3/(frac·λ_mean)
    let frac = std::env::var("FAIO_PLATEAU_TAIL_FRAC")
        .ok()
        .and_then(|v| v.parse::<f64>().ok())
        .filter(|f| *f > 0.0 && *f < 1.0)
        .unwrap_or(0.01);
    // **绝对 execs 门槛在"慢目标"上会永久失效**（2026-11-22 实测）：
    // 插桩后的解码器目标只有 ~9 exec/s，`max(1_000_000)` 意味着要跑 30 小时才够，
    // 于是每一轮都判 `insufficient(边际已很低但 execs 不足)` —— 判据永远给不出结论。
    //
    // 改成**速率相对量**：所需样本量仍由泊松上界决定（3/(frac·λ)），
    // 但下限改为"至少观测到 30 倍平均每秒新增语料"的样本，且用
    // `FAIO_PLATEAU_MIN_EXECS`（默认 5 万）兜底，而不是 100 万。
    let min_execs = std::env::var("FAIO_PLATEAU_MIN_EXECS")
        .ok()
        .and_then(|v| v.parse::<f64>().ok())
        .filter(|n| *n >= 1000.0)
        .unwrap_or(50_000.0);
    let need_execs = if lambda_mean > 0.0 {
        (3.0 / (frac * lambda_mean)).max(min_execs)
    } else {
        min_execs
    };
    // 速率低：零新增边是它的特例（λ_tail = 0）。
    let rate_low = if lambda_mean > 0.0 {
        lambda_tail < lambda_mean * frac
    } else {
        c_gap == 0
    };
    // feature 翻新只影响"能不能声称收敛"，**不阻止停**：
    // 实测 jq fuzzer_0003 的边已冻结到 0.314 条/百万次，但 feature 还有 2.67% 翻新，
    // 旧实现因此判 Insufficient 继续空烧。边不长 = 该停；feature 只是"还有东西在动"。
    let feature_quiet = ft_total == 0 || (f_gap as f64 / ft_total as f64) <= 0.01;
    let saturated = rate_low && (e_gap as f64) >= need_execs;

    if !saturated {
        let last_edge_slice = valid
            .iter()
            .rposition(|s| s.covered_new > 0)
            .map(|i| i + 1)
            .unwrap_or(0);
        // 速率还不够低 → 可能真的还在发现新分支
        if !rate_low {
            return PlateauVerdict::Improving { last_edge_slice };
        }
        // 速率已经很低，但样本不足以支持结论。
        return PlateauVerdict::Insufficient("边际已很低但 execs 不足");
    }
    // 下一片预期新增边数：(事件数 + 3) × 单片 execs / 窗口 execs（泊松上界）
    let mut es: Vec<u64> = window.iter().map(|s| s.execs).collect();
    es.sort_unstable();
    let median = if es.len() % 2 == 1 {
        es[es.len() / 2] as f64
    } else {
        (es[es.len() / 2 - 1] as f64 + es[es.len() / 2] as f64) / 2.0
    };
    let mu_next = (c_gap as f64 + 3.0) * median / e_gap.max(1) as f64;
    // **认证窗口 = 最近 4 片**（2026-11-26 复核）：2 片窗口的 median 恰为 e_gap/2，
    // 于是 mu_next = (c_gap+3)*median/e_gap >= 1.5 恒成立 —— 旧实现里
    // `certified: mu_next < 1.0` 数学上永不可达。改用 4 片窗口后，
    // 4 片全零边时 mu ≈ 0.75，才可能达到。
    let cert_window: &[&SliceStat] = if valid.len() >= 4 {
        &valid[valid.len() - 4..]
    } else {
        window
    };
    let c_cert: u64 = cert_window.iter().map(|s| s.covered_new).sum();
    let e_cert: u64 = cert_window.iter().map(|s| s.execs).sum();
    let mut es_cert: Vec<u64> = cert_window.iter().map(|s| s.execs).collect();
    es_cert.sort_unstable();
    let median_cert = if es_cert.len() % 2 == 1 {
        es_cert[es_cert.len() / 2] as f64
    } else {
        (es_cert[es_cert.len() / 2 - 1] as f64 + es_cert[es_cert.len() / 2] as f64) / 2.0
    };
    let mu_cert = (c_cert as f64 + 3.0) * median_cert / e_cert.max(1) as f64;
    let certified = valid.len() >= 4 && c_cert == 0 && mu_cert < 1.0 && feature_quiet;
    PlateauVerdict::Saturated {
        // 认证还要再加一条：feature 也安静（否则只是边暂时没长，可能还会爆）。
        certified,
        mu_next,
        e_gap,
        window: window.len(),
    }
}

/// 一路 campaign 的结果。归因表的最小单元。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CampaignOutcome {
    /// 本槽观测到的 UBSan 站点（`file:line` → 出现片数/次数）。
    ///
    /// 2026-11-22：UBSan 从 hard-fail 改成 recover 之后，**它不再产生 crash artifact**，
    /// 于是 `artifact → triage → findings` 那条链对它完全瞎。这里把它从 stderr 捞回来。
    pub ub_sites: std::collections::BTreeMap<String, u64>,
    /// **ETR**（预算利用率）= 实际花在 fuzz 上的墙钟 / 计划预算（片数 × 片长）。
    ///
    /// 2026-11-22 评审：这是唯一能戳破"跑满 65 分钟"假象的指标 ——
    /// 实测某槽 0.18（一片 148s 被同一处良性 UB 啃成 37s）、另一槽 0.006。
    pub budget_utilization: f64,
    /// **SFI**（站点淤积度）= 最高频 UBSan 站点次数 / 该槽 UBSan 总次数。
    /// =1.0 说明整槽都在撞同一处（tripwire，不是探索）。
    pub site_share: f64,
    /// 种子语料自己就崩（首片 0 execs 且已产出 artifact）→ 24 片空转没有意义。
    pub seed_self_crash: bool,
    /// **首个崩溃 artifact 出现时的累计 execs**（2026-11-26）。
    ///
    /// 一个整数就能区分"崩在探索之前"（<1e3，典型是 harness 前置条件缺失）与
    /// "跑了很多之后才崩"（探索驱动）。旧 schema 只有整槽 execs，无法区分，
    /// 于是"3 个确认站点 / 3.79M execs"把崩槽的崩溃算进了健康槽的探索量。
    #[serde(default)]
    pub execs_at_first_crash: Option<u64>,
    /// `slow-unit-*` 慢输入（不是崩溃，是性能/复杂度信号）。
    ///
    /// 2026-11-22：这类 artifact 原来完全没有读者 —— 而"单输入几十秒"正是
    /// 资源耗尽类发现的入口（上游对 CPU 放大发过 advisory）。这里单独收一份，
    /// 不与 crash 混为一谈。
    pub slow_units: Vec<PathBuf>,
    pub id: String,
    pub status: CampaignStatus,
    pub slices_run: u32,
    pub execs: u64,
    pub last_exec_per_sec: u64,
    pub corpus_files: u64,
    /// 片间新增语料数（去重后）。
    pub new_units: u64,
    /// 汇总缺失时为 `None`——**不是 0**。
    pub coverage: Option<u64>,
    pub features: Option<u64>,
    pub peak_rss_kb: u64,
    pub crashes: Vec<PathBuf>,
    pub plateau: Plateau,
    /// 收敛判据 v2 的结论（字符串，直接进报告）。
    pub plateau_v2: String,
    pub exit_code: Option<i32>,
    /// 崩溃位置原文（`<file>:<line>:<col>`），交给 Harness Generator 当 Repair 线索。
    pub panic_at: Option<String>,
    pub log: PathBuf,
    pub elapsed_ms: u128,
    /// 为什么停片（见 `StopReason`）。
    #[serde(default)]
    pub stop_reason: StopReason,
    /// 参与判定的有效片数（`valid` 的片数，不是 `slices_run`）。
    #[serde(default)]
    pub valid_slices: u32,
}

impl CampaignOutcome {
    pub fn render_row(&self) -> String {
        fn n(v: Option<u64>) -> String {
            match v {
                Some(x) => x.to_string(),
                None => "未测量".to_string(),
            }
        }
        format!(
            "| {} | {:?} | {} | {} | {} | {} | {} | {} | {} |",
            self.id,
            self.status,
            self.slices_run,
            self.execs,
            n(self.coverage),
            n(self.features),
            self.corpus_files,
            self.crashes.len(),
            if self.plateau.reached {
                format!("plateau@{}片", self.plateau.slices)
            } else {
                "未收敛".to_string()
            }
        )
    }
}

/// 把基准 corpus 复制一份到 `dst`，返回复制的文件数。
///
/// 每路 campaign 必须有自己的 corpus：共享 corpus 会让"这个新分支是谁跑出来的"永远算不清。
pub fn snapshot_corpus(src: &Path, dst: &Path) -> Result<u64, FaioError> {
    std::fs::create_dir_all(dst).map_err(|e| FaioError::io(dst, e))?;
    let mut n = 0;
    if src.is_dir() {
        let entries = std::fs::read_dir(src).map_err(|e| FaioError::io(src, e))?;
        for entry in entries.flatten() {
            let p = entry.path();
            if !p.is_file() {
                continue;
            }
            let name = match p.file_name() {
                Some(n) => n.to_owned(),
                None => continue,
            };
            let to = dst.join(name);
            if to.exists() {
                continue;
            }
            std::fs::copy(&p, &to).map_err(|e| FaioError::io(&p, e))?;
            n += 1;
        }
    }
    Ok(n)
}

/// 并发跑 K 路 campaign。**一路失败不影响其他路。**
pub async fn run_campaign_set(
    specs: Vec<CampaignSpec>,
) -> Result<Vec<CampaignOutcome>, FaioError> {
    // 新的 campaign：重置跨文件共享的日志轮预算（同一进程内可能跑多轮）。
    crate::logsink::reset_round_budget();
    if specs.is_empty() {
        return Err(FaioError::config("campaign 集合不能为空"));
    }
    if specs.len() > MAX_CAMPAIGNS {
        return Err(FaioError::config(format!(
            "campaign 数 {} 超过硬上限 {MAX_CAMPAIGNS}（32 路实测 30 秒吃掉 14.8 GB）",
            specs.len()
        )));
    }

    // 落盘错误的根目录要在 specs 被 move 之前取
    let err_root: Option<std::path::PathBuf> = specs
        .first()
        .map(|s| s.log_dir.clone())
        .filter(|p| !p.as_os_str().is_empty());
    let mut tasks = tokio::task::JoinSet::new();
    for spec in specs {
        tasks.spawn(async move { run_one(spec).await });
    }
    // **单路失败不能带走其它路**（2026-11-22 审计 P0-2）：
    // 原来 `joined...??` 会在第一路出错时提前 return，`JoinSet` 被 drop 时
    // 其余任务被 abort —— 11 条路的产物与证据一起丢。
    // 现在把错误收起来，保留已完成的结果；只有"一路都没成"才整体报错。
    let mut outcomes = Vec::new();
    let mut errors: Vec<String> = Vec::new();
    while let Some(joined) = tasks.join_next().await {
        match joined {
            Ok(Ok(outcome)) => outcomes.push(outcome),
            Ok(Err(e)) => errors.push(e.to_string()),
            Err(e) => errors.push(format!("campaign 任务 panic 或取消: {e}")),
        }
    }
    if !errors.is_empty() {
        tracing::warn!(
            failed = errors.len(),
            ok = outcomes.len(),
            first = %errors[0],
            "部分 campaign failed：保留已完成路的结果，不再整体中断"
        );
        // **错误必须落盘**（2026-11-22 验收 R-06）：只 warn 的话，12 路里 1 路
        // spawn 失败会被上层记成"这轮 measured 了"，磁盘/运行时问题被洗成进展。
        if let Some(base) = specs_first_out_dir(&outcomes, err_root.as_deref()) {
            let state = base.join("state");
            let _ = std::fs::create_dir_all(&state);
            let payload = serde_json::json!({
                "ok": outcomes.len(),
                "failed": errors.len(),
                "errors": errors,
            });
            let p = state.join("campaign_errors.json");
            let tmp = p.with_extension(format!("tmp.{}", std::process::id()));
            if let Ok(bytes) = serde_json::to_vec_pretty(&payload) {
                if std::fs::write(&tmp, &bytes).is_ok() && std::fs::rename(&tmp, &p).is_err() {
                    let _ = std::fs::remove_file(&tmp);
                }
            }
        }
    }
    if outcomes.is_empty() && !errors.is_empty() {
        return Err(FaioError::Process(format!(
            "全部 {} 路 campaign 都失败：{}",
            errors.len(),
            errors.join(" | ")
        )));
    }
    outcomes.sort_by(|a, b| a.id.cmp(&b.id));
    Ok(outcomes)
}

/// 读一个正整数环境变量；缺省/0/非法值时用默认。
fn env_u64(name: &str, default: u64) -> u64 {
    std::env::var(name)
        .ok()
        .and_then(|s| s.parse::<u64>().ok())
        .filter(|n| *n > 0)
        .unwrap_or(default)
}

/// 复制一份命令，把 `-max_total_time=` 换成指定时长（其余参数原样）。
///
/// 用于"同一片内续跑"：argv 由 `fuzz_argv()` 一次生成，续跑只改时长，
/// 不重新拼参数，避免两种拼法漂移。
fn cmd_with_duration(base: &CommandSpec, spec: &CampaignSpec, duration: Duration) -> CommandSpec {
    let mut c = base.clone();
    let want = format!("-max_total_time={}", duration.as_secs().max(1));
    if let Some(pos) = c.args.iter().position(|a| a.starts_with("-max_total_time=")) {
        c.args[pos] = want;
    } else {
        c.args.push(want);
    }
    // 单输入超时也要跟着本片时长走（否则续跑时 timeout 还是老值）
    let to = format!("-timeout={}", input_timeout_secs(duration.as_secs().max(1)));
    if let Some(pos) = c.args.iter().position(|a| a.starts_with("-timeout=")) {
        c.args[pos] = to;
    }
    // 规格里没用到 spec 的其他字段，占位保持签名清晰
    let _ = spec;
    c
}

/// 单输入的 libFuzzer 超时。必须**显著小于** `-max_total_time`，否则永远不触发
/// （历史：从没传过 `-timeout`，默认 1200s > 600s 片长，`timeout-*` artifact 为 0）。
///
/// 默认取片长的 1/2，夹在 [30, 180]（`FAIO_FUZZ_INPUT_TIMEOUT_SECS` 可覆盖）：zune-jpeg 单条解码 ~71ms，
/// 30s 足够宽松；长片给挂住输入留识别窗口，定值上限 180s 避免单个输入吃掉半片预算。
fn input_timeout_secs(duration_secs: u64) -> u64 {
    // 默认片长的一半，夹在 [30, 1200]：短片（30~60s）里 timeout≈片长，等价于
    // "不单独判超时"（本来也没有检测价值）；长片里给真正的挂住输入留出识别窗口。
    // **不随片长放大**（2026-11-23 评审）：片长拉到 710s 后，`duration/2` 会让单输入
    // timeout 变成 355s —— 一个病理输入就能吃掉半片预算，而且它同时把
    // "全片 TimedOut" 的假故障重新引回来。定值上限 180s（足够覆盖慢样本，
    // 又不会让单个输入吃掉整片）。
    env_u64(
        "FAIO_FUZZ_INPUT_TIMEOUT_SECS",
        (duration_secs / 2).clamp(30, 180),
    )
}

/// `setarch` 是否可用。可用就用它包住 fuzz 二进制。
///
/// ASan 的影子内存与高熵 ASLR 冲突会让二进制**随机**启动即 SIGSEGV（零输出），
/// WSL 实测 12.5%。`setarch -R` 进程级关闭 ASLR 后 0/8，且**不需要 root** ——
/// 所以这个修法能进代码、别人也能复现；`sysctl vm.mmap_rnd_bits` 不行。
fn setarch_path() -> Option<&'static str> {
    // 必须返回**绝对路径**：run_command 起的子进程不保证继承 PATH，
    // 用相对名 `setarch` 会直接 SpawnFailed（2026-11-13 expat 实测：
    // 二进制在、logs/ 目录都没建，槽位记 SpawnFailed）。
    ["/usr/bin/setarch", "/bin/setarch"]
        .into_iter()
        .find(|p| std::path::Path::new(p).is_file())
}

/// libFuzzer 以非 0 退出、但这是"单输入超时/OOM"且已经跑出统计 → 仍然算测量成功。
///
/// 单进程（SP 层）模式下 `-ignore_timeouts` 不生效，一个病态输入就会让进程退出；
/// 但它已经把 `stat::number_of_executed_units` 打出来了，那批 execs 是真实数据。
pub fn timeout_exit_is_measurable(combined: &str, execs: u64) -> bool {
    if execs == 0 {
        return false;
    }
    // libFuzzer 的汇总串是 `out-of-memory`（不是 `oom`）：漏了它，OOM 退出会落到
    // "非 0 退出且没有 crash artifact"分支，被误判成没测量。
    let summary = combined.contains("SUMMARY: libFuzzer: timeout")
        || combined.contains("SUMMARY: libFuzzer: oom")
        || combined.contains("out-of-memory");
    let has_stats = combined.contains("stat::number_of_executed_units")
        || combined.contains("stat::average_exec_per_sec");
    summary && has_stats
}

/// libFuzzer 产出的 artifact 种类（**通用分类**，不看具体目标）。
///
/// 为什么要分类（2026-11-22 体检）：原来只有 `crash-` / `leak-` 算证据，
/// `timeout-` / `oom-` / `slow-unit-` / `seed_*` 一律被无视 —— 于是
/// "资源耗尽类"（上游照样发 advisory 的那一类）在证据链里完全不存在。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArtifactKind {
    /// `crash-*`：确定性崩溃（sanitizer/信号）
    Crash,
    /// `leak-*`：LeakSanitizer 报告
    Leak,
    /// `timeout-*`：单输入超时（hang）
    Timeout,
    /// `oom-*`：单输入 OOM
    Oom,
    /// `slow-unit-*`：慢输入（不是崩溃，是性能/复杂度信号）
    SlowUnit,
    /// `seed_*` / `crash-da39a3ee…` 之外的种子自崩（libFuzzer 用 `seed_` 前缀）
    SeedCrash,
    Other,
}

/// 按文件名判定 artifact 种类（libFuzzer 的命名约定是公开且稳定的）。
pub fn artifact_kind(name: &str) -> ArtifactKind {
    if name.starts_with("crash-") {
        ArtifactKind::Crash
    } else if name.starts_with("leak-") {
        ArtifactKind::Leak
    } else if name.starts_with("timeout-") {
        ArtifactKind::Timeout
    } else if name.starts_with("oom-") {
        ArtifactKind::Oom
    } else if name.starts_with("slow-unit-") {
        ArtifactKind::SlowUnit
    } else if name.starts_with("seed_") {
        ArtifactKind::SeedCrash
    } else {
        ArtifactKind::Other
    }
}

/// 是否算"崩溃类证据"（进确认/账本链路）。
///
/// 2026-11-22：把 `timeout-` / `oom-` 也纳入 —— 资源类证据同样是可交付的发现
/// （上游对 CPU/内存放大给过 advisory）。`slow-unit-` 不进这里：
/// 它不是崩溃，是"性能信号"，由单独的 slow-unit 通道记账。
pub fn is_crash_evidence(name: &str) -> bool {
    // 口径只在 `faio_core::artifact` 定义一次：三处读者（artifact 上限、指纹账本的
    // inputs、round_outcome 的 crash_inputs）曾经各写一份前缀表，同一轮给出互相矛盾的
    // "输入数"。`seed_*` 也算崩溃（种子自己就崩，责任交 triage 判）。
    faio_core::artifact::is_crash_evidence(name)
}

/// 把语料收敛到 `cap` 份（保留体积最小的），其余移入 `<corpus>.cold/`。
///
/// 不删除任何文件；写 `manifest.json`（原文件名 + 字节数）方便回取与审计。
/// 体积只是"单条回放代价"的弱代理 —— 真正的排序需要实测 t_i（后续 P1），
/// 但作为**廉价门**它已经能砍掉尾部（大样本是 u 的主要来源）。
pub fn condense_hot_corpus(corpus: &std::path::Path, cap: usize) -> usize {
    let Ok(rd) = std::fs::read_dir(corpus) else {
        return 0;
    };
    let mut files: Vec<(u64, std::path::PathBuf)> = Vec::new();
    for e in rd.flatten() {
        let p = e.path();
        if !p.is_file() {
            continue;
        }
        if let Ok(m) = std::fs::metadata(&p) {
            files.push((m.len(), p));
        }
    }
    if cap == usize::MAX || files.len() <= cap {
        return 0;
    }
    // 体积升序：小文件回放便宜且更容易被变异
    files.sort_by_key(|(len, _)| *len);
    let cold = corpus.with_extension("cold");
    if std::fs::create_dir_all(&cold).is_err() {
        return 0;
    }
    let mut moved = 0usize;
    let mut manifest: Vec<serde_json::Value> = Vec::new();
    for (len, p) in files.iter().skip(cap) {
        let name = match p.file_name() {
            Some(n) => n.to_owned(),
            None => continue,
        };
        if std::fs::rename(p, cold.join(&name)).is_ok() {
            moved += 1;
            manifest.push(serde_json::json!({"file": name.to_string_lossy(), "bytes": len}));
        }
    }
    if moved > 0 {
        let doc = serde_json::json!({
            "kept_in_hot": files.len() - moved,
            "moved_to_cold": moved,
            "cap": cap,
            "files": manifest,
        });
        if let Ok(bytes) = serde_json::to_vec_pretty(&doc) {
            let dst = cold.join("manifest.json");
            let tmp = dst.with_extension("json.tmp");
            if std::fs::write(&tmp, &bytes).is_ok() {
                let _ = std::fs::rename(&tmp, &dst);
            }
        }
        tracing::warn!(
            hot = files.len() - moved,
            cold = moved,
            cap,
            "热语料收敛：大样本移入 corpus_cold（可回取，带 manifest）"
        );
    }
    moved
}

/// 把"单条执行极慢"的输入从热语料里挪走（不删除，移到 `<corpus>_slow/`）。
///
/// 为什么（2026-11-22 实测）：libFuzzer 每片启动都要把整份语料跑一遍，
/// 一份 718KB 的样本单独就要 36 秒 —— 24 片 × 4 槽意味着这条样本被重放 ~96 次，
/// 吃掉数十分钟预算，而它对变异的贡献接近零（变异几乎必然毁掉它的结构）。
///
/// 质量不受影响：文件仍在 `corpus_slow/`（可被"深度阶段"或下一轮显式取回），
/// 只是不再参与每片的热路径回放。
///
/// 匹配方式：`slow-unit-*` artifact 的内容就是那条输入，按 (大小, 内容) 精确比对。
pub fn park_slow_inputs(corpus: &std::path::Path, artifact_root: &std::path::Path) -> usize {
    let Ok(rd) = std::fs::read_dir(artifact_root) else {
        return 0;
    };
    let mut slow: Vec<Vec<u8>> = Vec::new();
    for e in rd.flatten() {
        let p = e.path();
        let name = p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        if artifact_kind(&name) != ArtifactKind::SlowUnit || !p.is_file() {
            continue;
        }
        // 只取不太大的（>8MB 的慢输入不值得读进内存）
        if std::fs::metadata(&p).map(|m| m.len()).unwrap_or(0) > 8 * 1024 * 1024 {
            continue;
        }
        if let Ok(b) = std::fs::read(&p) {
            slow.push(b);
        }
    }
    if slow.is_empty() {
        return 0;
    }
    let park = corpus.with_extension("slow");
    let _ = std::fs::create_dir_all(&park);
    let Ok(rd) = std::fs::read_dir(corpus) else {
        return 0;
    };
    let mut moved = 0usize;
    for e in rd.flatten() {
        let p = e.path();
        if !p.is_file() {
            continue;
        }
        let Ok(meta) = std::fs::metadata(&p) else { continue };
        if !slow.iter().any(|b| b.len() as u64 == meta.len()) {
            continue;
        }
        let Ok(contents) = std::fs::read(&p) else { continue };
        if !slow.iter().any(|b| *b == contents) {
            continue;
        }
        let name = p.file_name().map(|n| n.to_owned()).unwrap_or_default();
        if std::fs::rename(&p, park.join(&name)).is_ok() {
            moved += 1;
        }
    }
    if moved > 0 {
        tracing::warn!(
            moved,
            corpus = %corpus.display(),
            parked = %park.display(),
            "慢输入已移出热语料（仍保留在 corpus_slow/，不再每片重放）"
        );
    }
    moved
}

/// 这一片是否产出了"崩溃证据"（crash-/leak- artifact）。
///
/// 有证据 = 这一片真的跑过、真的抓到了东西 → 即使进程非 0 退出也算测量成功。
/// 反例（2026-11-16 基准 D1）：注入的 OOB 让每个输入都崩，进程立刻退出，
/// 被判 Aborted → 1685 个 artifact 没进 findings。
pub fn crash_artifacts_in(dir: &std::path::Path) -> u64 {
    std::fs::read_dir(dir)
        .map(|it| {
            it.flatten()
                .filter(|e| {
                    let n = e.file_name().to_string_lossy().into_owned();
                    e.path().is_file() && is_crash_evidence(&n)
                })
                .count() as u64
        })
        .unwrap_or(0)
}

/// 崩溃证据的**三分判定**（2026-11-18 评审 P0-2，按用户口径调整）。
///
/// 背景：`-fork=N` + `-ignore_crashes` 下，artifact 内容与实际崩溃输入不保证对应，
/// 实测 277 个 artifact **逐个重放全都不复现**。而确认发生在 triage 的 3 次重放里
/// —— 那时 campaign 早已判定 measured 并触发了 repair，白烧一遍。
///
/// 本函数在 campaign 出口就把 artifact 过一遍，三分：
///   Confirmed       ≥2/3 崩且栈顶一致  → 计入 crashes
///   NotReproduced   0 次崩              → **不计入 crashes**，但保留在 suspected
///   Flaky           1/3 崩              → 不计入 crashes，保留在 suspected
///
/// **不丢证据**：后两类都留在 `suspected` 列表里由调用方落盘，
/// 报告可以单列"疑似"，只是不驱动 repair / measured。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CrashVerdict {
    Confirmed { top: String },
    NotReproduced,
    Flaky,
    /// 超出确认上限、根本没验（与"验了不稳定"必须区分开）。
    Unverified,
}

/// `setarch -R` 前缀（关 ASLR）。faio-exec 不依赖 faio-agents，所以本地实现。
///
/// 为什么必须（2026-11-20 评审 P0-1）：ASan 在高熵 ASLR 下会随机启动即
/// SIGSEGV（WSL 实测 15-25%）。不关 ASLR，每次重放都是抽签：
/// 一个稳定复现的真崩溃会被判成 flaky/not-reproduced。
fn setarch_prefix() -> Option<std::path::PathBuf> {
    let p = std::path::PathBuf::from("/usr/bin/setarch");
    if p.is_file() {
        Some(p)
    } else {
        None
    }
}

/// 单输入重放，**带超时**（不引入新依赖：轮询 try_wait）。
///
/// 为什么必须有：确认阶段是同步 `Command::output()`，cap×tries 最坏几百次 spawn（256×3）。
/// 一个"回放时会 hang"的崩溃输入（fuzz 阶段被 `-ignore_timeouts=1` 吞掉的那类）
/// 会让确认阶段无限阻塞，而且阻塞在 tokio worker 上（2026-11-19 评审 P0-2 隐患 1）。
///
/// 返回 `None` = 没跑起来；`Some((crashed, stderr))` = 跑完了。
/// 一次崩溃重放的**三态**结果。
///
/// 2026-11-22 审计 P0-1：原来只有 `Option<(bool, String)>`，spawn 失败与超时都塌成
/// `None`/`false`，最后和"跑完但没崩"合并成 {@link CrashVerdict::NotReproduced} ——
/// **确认机制自身失败，会把真崩溃静默丢掉**（评审实测 277 个 artifact 全判不复现）。
#[derive(Debug, Clone, PartialEq, Eq)]
enum ReplayOutcome {
    /// 崩溃复现了，附 stderr（用于提取栈顶）。
    Crashed(String),
    /// 进程正常跑完、没有崩溃证据。
    Clean,
    /// **没跑起来**：spawn 失败 / 超时 / 等待出错。既不能算复现，也不能算不复现。
    Inconclusive,
}

/// 三次重放的指纹键是否一致（`None` = 解析不出，用 stderr 指纹兜底比较）。
///
/// 判据：**三次都崩**且指纹键相同。任何一次 Clean/Inconclusive 或键不同 → 不稳定。
fn stable_triplet(keys: &[Option<String>]) -> bool {
    if keys.len() != 3 {
        return false;
    }
    match (&keys[0], &keys[1], &keys[2]) {
        (Some(a), Some(b), Some(c)) => a == b && b == c,
        _ => false,
    }
}

/// 对同一个 artifact 做 3 次重放，要求指纹一致（防"环境敏感"噪声进账本）。
fn replay_three_stable(
    binary: &std::path::Path,
    artifact: &std::path::Path,
    first_text: &str,
    limit: std::time::Duration,
) -> (bool, u32) {
    let key = |t: &str| faio_core::fingerprint::of_replay(t).map(|f| f.key().to_string());
    let first = key(first_text);
    let mut keys = vec![first.clone()];
    for _ in 0..2 {
        match replay_with_timeout(binary, artifact, limit) {
            ReplayOutcome::Crashed(t) => keys.push(key(&t)),
            _ => return (false, keys.len() as u32),
        }
    }
    (stable_triplet(&keys), keys.len() as u32)
}

fn replay_with_timeout(
    binary: &std::path::Path,
    artifact: &std::path::Path,
    limit: std::time::Duration,
) -> ReplayOutcome {
    use std::io::Read;
    use std::process::{Command, Stdio};
    // 关 ASLR 再跑（P0-1）：否则 ASan 启动期随机 SIGSEGV 会把
    // 真崩溃判成 NotReproduced —— 正好抵消整个崩溃确认闸门。
    let mut cmd = match setarch_prefix() {
        Some(sa) => {
            let mut c = Command::new(sa);
            c.arg("-R").arg(binary);
            c
        }
        None => Command::new(binary),
    };
    // **独立进程组**（2026-11-23 实测）：libFuzzer 在 fork 模式下会再 fork，
    // 只 kill 直接子进程会留下孤儿（现场：父进程被看门狗 exit(71) 杀掉后，
    // 一个 harness 子进程 100% CPU 继续重放超时样本 2 分 46 秒）。
    // 建组后 `kill(-pid)` 能把整棵树带走。
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt as _;
        cmd.process_group(0);
    }
    let mut child = match cmd
        .arg(artifact)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        // 不能在 ff 的工作目录里跑：libFuzzer 崩溃会往 cwd 写 crash-*，
        // 确认 50 个 artifact 就往工作目录写 50 次（评审 P2）。
        .current_dir(std::env::temp_dir())
        .spawn()
    {
        Ok(c) => c,
        // spawn 失败 = 重放机制自身的问题，**不是"没复现"**
        Err(_) => return ReplayOutcome::Inconclusive,
    };
    // **必须并发读 stderr**：大 ASan 报告/深递归栈轻易超过 64KB 管道缓冲，
    // 只 try_wait 不读管道会让子进程卡在 write() → 60s 后被 kill →
    // 记成 NotReproduced，**把真崩溃判成不复现**（正好抵消本轮的 oracle 修复）。
    // 仓库在 runner.rs 里已经踩过同一个坑，这里不能再犯。
    let stderr_handle = child.stderr.take().map(|mut e| {
        std::thread::spawn(move || {
            use std::io::Read;
            let mut buf = String::new();
            let _ = e.read_to_string(&mut buf);
            buf
        })
    });
    let deadline = std::time::Instant::now() + limit;
    // **退出状态先存起来，判定推迟到读完 stderr**（2026-11-20 实测 P0）：
    // 原来 `crashed = !success() && code != Some(1)` 一刀切地把 exit=1 排除，
    // 但 **UBSan 在 `-fno-sanitize-recover=all` 下的退出码就是 1** ——
    // 于是一个 6/6 次稳定复现的 UB 报告被判成 `not_reproduced`：
    //   codec_enc.cc:53:29: runtime error: load of value 4294967295,
    //   which is not a valid value for type 'codec_format'
    // 这正是"误伤"：真信号被丢掉。必须看 stderr 再定。
    let exit_status;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                exit_status = status;
                break;
            }
            Ok(None) => {
                if std::time::Instant::now() >= deadline {
                    // 杀整组（含 fork 出来的后代），再回收。
                    // 复用 `process::kill_group`（2026-11-23 审计 P4）：那里有
                    // "别 shell out 到 kill（-pid 会被吃成 pid 0）"的既有教训与 SAFETY 说明。
                    crate::process::kill_group(child.id());
                    let _ = child.kill();
                    let _ = child.wait();
                    // **超时不能算"没复现"**：那是重放环境的问题，不是崩溃性质的问题
                    return ReplayOutcome::Inconclusive;
                }
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            Err(_) => return ReplayOutcome::Inconclusive,
        }
    }
    let buf = stderr_handle
        .and_then(|h| h.join().ok())
        .unwrap_or_default();
    // 崩溃判定：
    //   - 信号致死（code() == None）或 exit != 1 → 崩
    //   - exit == 1：可能是 harness 自己 exit(1)，也可能是 sanitizer 报告
    //     → **只有 stderr 里有 sanitizer 证据时才算崩**
    let crashed = if exit_status.code() == Some(1) {
        sanitizer_evidence(&buf)
    } else {
        !exit_status.success()
    };
    if crashed {
        ReplayOutcome::Crashed(buf)
    } else {
        ReplayOutcome::Clean
    }
}

/// stderr 里有没有 sanitizer 的**确定性崩溃证据**。
///
/// 单独抽出来是因为 UBSan 的形态和 ASan 不同：UBSan 不开 recover 时
/// 只打 `<file>:<line>:<col>: runtime error: ...` + `SUMMARY: UndefinedBehaviorSanitizer`，
/// **没有** `==PID==ERROR:` 这种前缀，退出码是 1。
fn sanitizer_evidence(stderr: &str) -> bool {
    stderr.contains("runtime error:")
        || stderr.contains("UndefinedBehaviorSanitizer")
        // 2026-11-25 专家复核：leak/MSan/TSan 也必须算硬证据。旧白名单里没有它们，
        // 目标若以 exit 1 报告 leak，`success()` 为假但 `sanitizer_evidence` 为假 →
        // 判 Clean → NotReproduced → **真崩溃静默消失**。
        || stderr.contains("ERROR: LeakSanitizer")
        || stderr.contains("LeakSanitizer: detected memory leaks")
        || stderr.contains("ERROR: MemorySanitizer")
        || stderr.contains("ERROR: ThreadSanitizer")
        || stderr.contains("ERROR: AddressSanitizer")
        || stderr.contains("AddressSanitizer: SEGV")
        || stderr.contains("AddressSanitizer: heap-")
        || stderr.contains("AddressSanitizer: stack-")
        || stderr.contains("Assertion `")
}

/// 纯判定：由"命中次数 / 不同栈顶数"决定 verdict（便于单测，不碰进程）。
///
/// 判据：命中 ≥ 2/3 **且** 归一化后的栈顶唯一才算 Confirmed。
/// 栈顶必须用 `normalize_top` 归一化过 —— 否则 `==PID== ERROR:` 每次都不同，
/// `uniq` 恒等于 tries，所有崩溃（含真实复现的）都会被判 Flaky。
fn verdict_from_hits(
    hits: u32,
    inconclusive: u32,
    uniq: usize,
    tries: u32,
    top: Option<String>,
) -> CrashVerdict {
    let tries = tries.max(1);
    if hits == 0 {
        // 一次都没跑起来 ≠ 没复现（2026-11-22 审计 P0-1）
        if inconclusive > 0 {
            CrashVerdict::Unverified
        } else {
            CrashVerdict::NotReproduced
        }
    } else if inconclusive > 0 {
        // 2026-11-22 验收：只要有一次没跑起来，就不能声称"确定性复现"——
        // 重放环境本身不稳时判 Confirmed，PoC 到人手里复现不出来。
        CrashVerdict::Unverified
    } else if hits * 3 >= tries * 2 && uniq <= 1 {
        CrashVerdict::Confirmed { top: top.unwrap_or_default() }
    } else {
        CrashVerdict::Flaky
    }
}

/// 撞 artifact 上限而提前结束的片，**也必须**记饱和与 park。
///
/// 2026-11-23 审计：上限分支直接 `continue` / `break`，跳过了
/// `park_slow_inputs` 与 plateau 记账 → "每片都撞上限"的槽位永远不被判饱和、
/// 慢输入永远留在热语料，白烧满预算（是漏账，不是死锁）。
fn account_capped_slice(
    corpus: &std::path::Path,
    artifact_root: &std::path::Path,
    plateau: &mut Plateau,
    grew: i64,
) {
    let parked = park_slow_inputs(corpus, artifact_root);
    if parked > 0 {
        tracing::info!(parked, "上限片：慢输入已移出热语料");
    }
    plateau.slices += 1;
    // **按实际语料增量判 flat**（2026-11-23 审计）：原来无条件记零增长，
    // 而 `plateau.reached` 现在会让调用方 `break` —— 一个"产出 16+ artifact
    // 但语料仍在长"的槽位会在 2 片后被误判饱和停掉。
    if grew <= 0 {
        plateau.flat_slices += 1;
        plateau.rate_flat += 1;
    } else {
        plateau.flat_slices = 0;
        plateau.rate_flat = 0;
    }
    // **记账不等于停**（2026-11-23 审计 P5）：`plateau.reached` 原来只在正常
    // 尾部路径设置，撞上限的片 `continue/break` 把那个判断跳过了 →
    // "每片都撞上限"的槽位仍然跑到 `slices_effective` 尽头，白烧预算只解决一半。
    if plateau.rate_flat >= 2 {
        plateau.reached = true;
    }
}

/// 未确认样本的账本条目：**必须带 site 与 reason**，否则 97,343 行完全相同的
/// `{"verdict":"unverified"}` 等于没有信息（2026-11-25 专家复核）。
#[derive(Debug, Clone)]
pub struct SuspectedArtifact {
    pub artifact: std::path::PathBuf,
    pub verdict: CrashVerdict,
    /// 站点键（`kind:file:line`）；资源类或无法解析时为 None。
    pub site: Option<String>,
    /// 未确认原因：resource / budget / cap / same_site / not_probed / not_reproduced / flaky。
    pub reason: &'static str,
}

/// 确认阶段的结果（含探测覆盖率，供账本明示残余风险）。
#[derive(Debug, Clone, Default)]
pub struct ConfirmReport {
    pub confirmed: Vec<std::path::PathBuf>,
    pub suspected: Vec<SuspectedArtifact>,
    /// 实际探测数 / 候选数；洪泛时 < 1.0。
    pub probe_coverage: f64,
    /// (站点, 探测样本数, 是否确认)
    pub sites: Vec<(String, u64, bool)>,
    /// 重放口径指纹：`指纹键 → 首次探测命中次数`。报告口径只认这个。
    pub fingerprints: std::collections::BTreeMap<String, u64>,
    /// 探测到崩溃但解析不出指纹的次数（保守计为一个"未知类别"）。
    pub unparsed: u64,
    /// **3/3 重放不稳定**、被判为噪声并移出 crashes/ 的 artifact 数。
    ///
    /// 2026-11-28 openssl 实测：7 个 artifact 里 5 个重放 exit 0、2 个只在改
    /// `ASAN_OPTIONS` 后才崩 —— 这类"环境敏感"的输入不能进账本。
    pub unstable: u64,
    /// 参与探测分母的 artifact 总数（`probe_coverage` 的分母，写进账本供打折）。
    pub probe_total: u64,
    /// 被判为"站点洪泛"、不再消耗探测名额的类别（`crash` / `leak` …）。
    pub flooded_kinds: Vec<String>,
    /// 因洪泛而**主动跳过**的 artifact 数（证据保留，reason=not_probed）。
    pub flood_skipped: u64,
}

/// 分区键（确定顺序 + 可读）：崩溃证据按类别各自配额，避免 `crash-` 洪泛饿死 `leak-`。
fn kind_label(kind: ArtifactKind) -> &'static str {
    match kind {
        ArtifactKind::Crash => "crash",
        ArtifactKind::Leak => "leak",
        ArtifactKind::SeedCrash => "seed",
        ArtifactKind::Timeout => "timeout",
        ArtifactKind::Oom => "oom",
        ArtifactKind::SlowUnit => "slow",
        ArtifactKind::Other => "other",
    }
}

/// 一次重放的 stderr → 站点键。
///
/// **先走指纹解析**（`faio_core::fingerprint`）：Rust panic 的报告只有
/// `panicked at file:line:col`，既没有 `#0 ` 也没有 `ERROR:` 行，
/// `fuzzlog::first_site` 对它返回 None → 所有崩溃被并成一组的 `<unknown-site>`。
/// 实测（2026-11-28）：arrayvec 618 个 artifact 撞了两个站点，`sites` 只有 1 条、
/// 第二组永远进不了 confirmed（证据没丢，但确认被压制）。
fn site_key(text: &str) -> Option<String> {
    if let Some(fp) = faio_core::fingerprint::of_replay(text) {
        // 指纹的 site 是 `file:line`（已去掉列号），可直接当聚类键。
        return Some(fp.site);
    }
    let raw_top = text
        .lines()
        .find(|l| l.trim_start().starts_with("#0 "))
        .or_else(|| text.lines().find(|l| l.contains("ERROR:")))
        .map(|s| s.to_string());
    faio_core::fuzzlog::location_from_top(raw_top.as_deref())
        .or_else(|| faio_core::fuzzlog::first_site(text))
        .or_else(|| {
            let norm = faio_core::fuzzlog::normalize_top(raw_top.as_deref());
            (!norm.trim().is_empty() && norm != "<no-stack>").then_some(norm)
        })
}

/// 等距覆盖：从 `0..n` 取 `k` 个下标，含首尾，单调去重；`k >= n` 时退化为全量。
///
/// 为什么不用前缀：实测前缀会把尾部结构性排除——第二个站点若只在尾部出现就永远不被看到。
pub fn stride_indices(n: usize, k: usize) -> Vec<usize> {
    if n == 0 || k == 0 {
        return Vec::new();
    }
    if k >= n {
        return (0..n).collect();
    }
    let mut v: Vec<usize> = (0..k).map(|j| j * n / k).collect();
    v.dedup();
    v
}

/// 由预算与**实测**重放成本推导确认上限，而不是硬编码 50。
fn derived_cap(
    budget: std::time::Duration,
    tries: u32,
    p95_cost_secs: f64,
    hard_cap: usize,
) -> usize {
    let per = (p95_cost_secs * tries.max(1) as f64).max(0.01);
    let n = (budget.as_secs_f64() / per).floor() as usize;
    n.clamp(3, hard_cap.max(3))
}

fn percentile95(mut costs: Vec<f64>) -> f64 {
    if costs.is_empty() {
        return 0.0;
    }
    costs.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let idx = ((costs.len() as f64 * 0.95).ceil() as usize).saturating_sub(1);
    costs[idx.min(costs.len() - 1)]
}

/// 在 campaign 出口确认 crash artifact。
///
/// `tries`：每个 artifact 重放几次（调用方默认 3）。`cap`：上限的硬值（调用方默认 256）；
/// 真正的上限由 `预算 / (tries × 实测 p95)` 推导（见 [`derived_cap`]），其余原样留在 suspected。
///
/// 崩溃确认：分区配额 + 等距探测 + 站点聚类 + 按站点补足重放。
///
/// 与旧实现的区别（2026-11-25 专家复核）：
/// - 不再"按文件名排序取前 cap 个"：那会让 `leak-*` 永远排在 `crash-*` 后面而饿死；
/// - 站点键来自**1 次重放**的 stderr（日志只是超集先验，`crash_reports` 是下游产物不能用）；
/// - 确认上限由 `预算 / (tries × 实测 p95)` 推导，硬上限默认 256；
/// - 预算检查**下移到每次重放前**（一个 hang 样本能吃掉 180s）；
/// - 未确认样本带 `site` + `reason`，账本可读。
pub fn confirm_crash_artifacts(
    binary: &std::path::Path,
    artifact_root: &std::path::Path,
    tries: u32,
    hard_cap: usize,
) -> ConfirmReport {
    let replay_timeout = std::time::Duration::from_secs(
        std::env::var("FAIO_CRASH_CONFIRM_TIMEOUT_SECS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(60),
    );
    let budget = std::time::Duration::from_secs(
        std::env::var("FAIO_CRASH_CONFIRM_BUDGET_SECS")
            .ok()
            .and_then(|v| v.parse().ok())
            .filter(|n: &u64| *n > 0)
            .unwrap_or(300),
    );
    let probe_budget = std::time::Duration::from_secs(
        std::env::var("FAIO_CRASH_CONFIRM_PROBE_SECS")
            .ok()
            .and_then(|v| v.parse().ok())
            .filter(|n: &u64| *n > 0)
            .unwrap_or(120),
    );
    confirm_crash_artifacts_with(binary, artifact_root, tries, hard_cap, replay_timeout, budget, probe_budget)
}

/// 显式参数版（测试用；避免并行测试改进程级环境变量互相干扰）。
pub(crate) fn confirm_crash_artifacts_with(
    binary: &std::path::Path,
    artifact_root: &std::path::Path,
    tries: u32,
    hard_cap: usize,
    replay_timeout: std::time::Duration,
    budget: std::time::Duration,
    probe_budget: std::time::Duration,
) -> ConfirmReport {
    let started = std::time::Instant::now();
    let mut report = ConfirmReport::default();
    let Ok(rd) = std::fs::read_dir(artifact_root) else {
        return report;
    };
    let mut arts: Vec<std::path::PathBuf> = rd
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            let n = p.file_name().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
            p.is_file() && is_crash_evidence(&n)
        })
        .collect();
    arts.sort();

    // ---- 分区：资源类直接记账，其余按 kind 分桶 ----
    // 用字符串键排序（既有 ArtifactKind 没有 Ord，且分区顺序必须确定）。
    let mut by_kind: std::collections::BTreeMap<&'static str, Vec<std::path::PathBuf>> =
        std::collections::BTreeMap::new();
    for p in &arts {
        let name = p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        let kind = artifact_kind(&name);
        // 资源类（timeout/oom）不做 3 次重放：每重放一次要等满 timeout，
        // 实测 16 个 timeout × 3 × 60s 会触发看门狗（2026-11-23）。
        if matches!(kind, ArtifactKind::Timeout | ArtifactKind::Oom) {
            report.suspected.push(SuspectedArtifact {
                artifact: p.clone(),
                verdict: CrashVerdict::Unverified,
                site: None,
                reason: "resource",
            });
        } else {
            by_kind
                .entry(kind_label(kind))
                .or_default()
                .push(p.clone());
        }
    }
    let n_total: usize = by_kind.values().map(|v| v.len()).sum();

    // ---- 探测列表：**两段式**（2026-11-30 评审）----
    // 阶段 A（发现）：每 kind 最多 `DISCOVERY_PER_KIND` 个等距样本 —— 足以看清
    // "站点是否洪泛"；阶段 B（补探）在发现之后按站点分布重新分配名额。
    // 旧实现按 artifact 占比一次性发满 256 个名额 → 2442 个同站点样本各占一个，
    // 探测覆盖率 10.5% 全是同一站点。
    const DISCOVERY_PER_KIND: usize = 16;
    let mut probe_list: Vec<(&'static str, std::path::PathBuf)> = Vec::new();
    for (kind, items) in &by_kind {
        let quota = DISCOVERY_PER_KIND.min(items.len());
        for idx in stride_indices(items.len(), quota) {
            probe_list.push((*kind, items[idx].clone()));
        }
    }

    // ---- 探测：每个候选 1 次重放，按 (kind, site) 聚类 ----
    struct Group {
        representative: std::path::PathBuf,
        members: Vec<std::path::PathBuf>,
        site: String,
        hits: u32,
        inconclusive: u32,
        tops: Vec<String>,
    }
    let mut groups: std::collections::BTreeMap<(&'static str, String), Group> =
        std::collections::BTreeMap::new();
    let mut order: Vec<(&'static str, String)> = Vec::new();
    let mut probed_paths: std::collections::BTreeSet<std::path::PathBuf> =
        std::collections::BTreeSet::new();
    let mut costs: Vec<f64> = Vec::new();
    // **3/3 判定按指纹去重缓存**：同站点洪泛时只付一次 3 次重放的代价，
    // 否则 100 个同站点样本会从 100 次重放膨胀到 300 次（T3 测试即此约束）。
    let mut stable_cache: std::collections::BTreeMap<Option<String>, bool> =
        std::collections::BTreeMap::new();
    let discovery_len = probe_list.len();
    let mut qi = 0usize;
    let mut phase2_done = false;
    // 第二发现窗口：第一窗口 16 个全落在同一站点时，第二站点可能藏在尾部；
    // 先补一轮等距样本，再判洪泛（2026-11-30 评审 R3）。
    let mut window2_done = false;
    let mut phase2_from = usize::MAX;
    while qi < probe_list.len() {
        let (kind, art) = probe_list[qi].clone();
        qi += 1;
        if started.elapsed() >= probe_budget {
            continue;
        }
        let t0 = std::time::Instant::now();
        match replay_with_timeout(binary, &art, replay_timeout) {
            ReplayOutcome::Crashed(text) => {
                costs.push(t0.elapsed().as_secs_f64());
                probed_paths.insert(art.clone());
                // **3/3 重放门槛**（2026-11-28）：单次崩不代表可复现。
                // 实测同一输入仅改 `ASAN_OPTIONS` 就能从 139 变 0，所以必须三次同指纹；
                // 不稳定的移出 `crashes/`（不删，进 `crashes_unreproducible/`）且不计指纹。
                let fp_key = faio_core::fingerprint::of_replay(&text).map(|f| f.key().to_string());
                // 预算耗尽时不再追加两次重放（否则慢样本会把整轮确认预算吃光）；
                // 此时按"可复现"放行，交给确认阶段用 tries 预算判。
                let stable = match stable_cache.get(&fp_key) {
                    Some(v) => *v,
                    None => {
                        if started.elapsed() >= budget {
                            true
                        } else {
                            let (ok, _tries) =
                                replay_three_stable(binary, &art, &text, replay_timeout);
                            stable_cache.insert(fp_key.clone(), ok);
                            ok
                        }
                    }
                };
                if !stable {
                    report.unstable += 1;
                    if let Some(dir) = art.parent().and_then(|p| p.parent()) {
                        let q = dir.join("crashes_unreproducible");
                        let _ = std::fs::create_dir_all(&q);
                        let name = art
                            .file_name()
                            .map(|n| n.to_os_string())
                            .unwrap_or_default();
                        let _ = std::fs::rename(&art, q.join(name));
                    }
                    report.suspected.push(SuspectedArtifact {
                        artifact: art.clone(),
                        verdict: CrashVerdict::Unverified,
                        site: None,
                        reason: "unstable_replay",
                    });
                    continue;
                }
                // **重放口径的指纹**（P0-4）：日志只是提示，这里才是实测。
                match faio_core::fingerprint::of_replay(&text) {
                    Some(fp) => *report.fingerprints.entry(fp.key()).or_insert(0) += 1,
                    None => report.unparsed += 1,
                }
                let site = site_key(&text).unwrap_or_else(|| "<unknown-site>".to_string());
                let key = (kind, site.clone());
                if let Some(g) = groups.get_mut(&key) {
                    g.members.push(art.clone());
                } else {
                    order.push(key.clone());
                    groups.insert(
                        key,
                        Group {
                            representative: art.clone(),
                            members: vec![art.clone()],
                            site,
                            hits: 1,
                            inconclusive: 0,
                            tops: vec![site_key(&text).unwrap_or_else(|| "<unknown-site>".to_string())],
                        },
                    );
                }
            }
            ReplayOutcome::Clean => {
                costs.push(t0.elapsed().as_secs_f64());
                probed_paths.insert(art.clone());
                report.suspected.push(SuspectedArtifact {
                    artifact: art.clone(),
                    verdict: CrashVerdict::NotReproduced,
                    site: None,
                    reason: "not_reproduced",
                });
            }
            ReplayOutcome::Inconclusive => {
                costs.push(t0.elapsed().as_secs_f64());
                report.suspected.push(SuspectedArtifact {
                    artifact: art.clone(),
                    verdict: CrashVerdict::Unverified,
                    site: None,
                    reason: "flaky",
                });
            }
        }
        // **第二窗口**：每 kind 再补一轮等距样本，专门用来发现被 dominant 站点
        // 遮住的第二站点。只有两轮都显示"单站点主导"才允许停补探。
        if !window2_done && qi >= discovery_len {
            window2_done = true;
            for (k, items) in &by_kind {
                let unprobed: Vec<std::path::PathBuf> = items
                    .iter()
                    .filter(|p| !probed_paths.contains(*p))
                    .cloned()
                    .collect();
                let quota = DISCOVERY_PER_KIND.min(unprobed.len());
                if quota == 0 {
                    continue;
                }
                // **尾部显式取一半**：第二站点常藏在尾部，等距抽样（stride）在
                // "总长 400、只取 16"时到不了最后 20 个（实测 stride 只到 0375）。
                let tail = (quota / 2).max(1).min(unprobed.len());
                let mut picks: Vec<std::path::PathBuf> = Vec::new();
                for p in unprobed.iter().rev().take(tail) {
                    picks.push(p.clone());
                }
                let head_len = unprobed.len().saturating_sub(tail);
                let rest = quota.saturating_sub(picks.len());
                for idx in stride_indices(head_len, rest) {
                    picks.push(unprobed[idx].clone());
                }
                for p in picks {
                    probe_list.push((*k, p));
                }
            }
            phase2_from = probe_list.len();
        }
        // **自适应补探**：两轮发现之后看站点分布。某 kind 的 top 站点占已探样本
        // ≥85% 且已探 ≥24 → 判洪泛：不再为它消耗名额，剩余额度按未洪泛 kind 的
        // 未探样本比例分配（等距抽样，避免结构性排除尾部站点）。
        if !phase2_done && phase2_from != usize::MAX && qi >= phase2_from {
            phase2_done = true;
            let mut per_kind: std::collections::BTreeMap<&'static str, (usize, usize)> =
                std::collections::BTreeMap::new();
            for ((k, _site), g) in &groups {
                let e = per_kind.entry(*k).or_insert((0, 0));
                e.0 += g.members.len();
                e.1 = e.1.max(g.members.len());
            }
            let flooded: std::collections::BTreeSet<&'static str> = per_kind
                .iter()
                .filter(|(_, (total, top))| *total >= 24 && *top * 100 >= *total * 85)
                .map(|(k, _)| *k)
                .collect();
            report.flooded_kinds = flooded.iter().map(|k| k.to_string()).collect();
            report.flood_skipped = flooded
                .iter()
                .map(|k| {
                    let total = by_kind.get(*k).map(|v| v.len()).unwrap_or(0);
                    let done = by_kind
                        .get(*k)
                        .map(|v| v.iter().filter(|p| probed_paths.contains(*p)).count())
                        .unwrap_or(0);
                    total.saturating_sub(done) as u64
                })
                .sum();
            let mut rest = hard_cap.saturating_sub(qi);
            let non_flooded: Vec<(&'static str, &Vec<std::path::PathBuf>)> = by_kind
                .iter()
                .filter(|(k, _)| !flooded.contains(*k))
                .map(|(k, v)| (*k, v))
                .collect();
            let left_total: usize = non_flooded.iter().map(|(_, v)| v.len()).sum();
            for (k, items) in non_flooded {
                let quota = if left_total == 0 || rest == 0 {
                    0
                } else {
                    ((rest as f64 * items.len() as f64 / left_total as f64).round() as usize)
                        .max(1)
                        .min(items.len())
                        .min(rest)
                };
                rest = rest.saturating_sub(quota);
                let unprobed: Vec<std::path::PathBuf> = items
                    .iter()
                    .filter(|p| !probed_paths.contains(*p))
                    .cloned()
                    .collect();
                for idx in stride_indices(unprobed.len(), quota) {
                    probe_list.push((k, unprobed[idx].clone()));
                }
            }
        }
    }
    let probed = probed_paths.len();
    report.probe_total = n_total as u64;
    report.probe_coverage = if n_total == 0 {
        1.0
    } else {
        probed as f64 / n_total as f64
    };

    // 未被探测到的（超出预算 / 等距未覆盖）→ 明示 reason=not_probed
    for items in by_kind.values() {
        for p in items {
            if !probed_paths.contains(p)
                && !report.suspected.iter().any(|s| &s.artifact == p)
            {
                report.suspected.push(SuspectedArtifact {
                    artifact: p.clone(),
                    verdict: CrashVerdict::Unverified,
                    site: None,
                    reason: "not_probed",
                });
            }
        }
    }

    // ---- 确认：按站点补足到 tries，预算每次重放前检查 ----
    let p95 = percentile95(costs.clone());
    let cap_eff = derived_cap(budget, tries, p95, hard_cap);
    let mut confirmed_groups = 0usize;
    for key in &order {
        let Some(g) = groups.get(key) else { continue };
        if confirmed_groups >= cap_eff || started.elapsed() >= budget {
            let reason = if confirmed_groups >= cap_eff { "cap" } else { "budget" };
            for m in &g.members {
                report.suspected.push(SuspectedArtifact {
                    artifact: m.clone(),
                    verdict: CrashVerdict::Unverified,
                    site: Some(g.site.clone()),
                    reason,
                });
            }
            continue;
        }
        let mut hits = g.hits;
        let mut inconclusive = g.inconclusive;
        let mut tops = g.tops.clone();
        let mut budget_hit = false;
        for _ in 1..tries.max(1) {
            if started.elapsed() >= budget {
                budget_hit = true;
                break;
            }
            let t0 = std::time::Instant::now();
            match replay_with_timeout(binary, &g.representative, replay_timeout) {
                ReplayOutcome::Crashed(text) => {
                    costs.push(t0.elapsed().as_secs_f64());
                    hits += 1;
                    if let Some(s) = site_key(&text) {
                        tops.push(s);
                    }
                }
                ReplayOutcome::Clean => {
                    costs.push(t0.elapsed().as_secs_f64());
                }
                ReplayOutcome::Inconclusive => {
                    costs.push(t0.elapsed().as_secs_f64());
                    inconclusive += 1;
                }
            }
        }
        let uniq = tops.iter().collect::<std::collections::BTreeSet<_>>().len();
        let v = verdict_from_hits(hits, inconclusive, uniq, tries, tops.first().cloned());
        match v {
            CrashVerdict::Confirmed { .. } if !budget_hit => {
                report.confirmed.push(g.representative.clone());
                report.sites.push((g.site.clone(), g.members.len() as u64, true));
                confirmed_groups += 1;
                // 同站点其余样本不重复确认（它们不是独立证据），但保留可见。
                for m in g.members.iter().filter(|m| **m != g.representative) {
                    report.suspected.push(SuspectedArtifact {
                        artifact: m.clone(),
                        verdict: CrashVerdict::Unverified,
                        site: Some(g.site.clone()),
                        reason: "same_site",
                    });
                }
            }
            other => {
                report.sites.push((g.site.clone(), g.members.len() as u64, false));
                let reason = if budget_hit { "budget" } else { "not_reproduced" };
                for m in &g.members {
                    report.suspected.push(SuspectedArtifact {
                        artifact: m.clone(),
                        verdict: other.clone(),
                        site: Some(g.site.clone()),
                        reason,
                    });
                }
            }
        }
    }
    report
}


/// campaign 的 libFuzzer argv（不含 binary；corpus 永远是最后一个位置参数）。
///
/// argv 契约：
/// - fork 与"语料是否独立"**无关**：任何 lane 只要 `spec.fork > 1` 就追加 `-fork=N`（B'，2026-11-24）；
///   N 由编排层的 `fork_plan` 按实测 RSS 逐 lane 推导（见 [`CampaignSpec::auto_fork_budget_mb`]）；
/// - N<=1 绝不追加（不会写 `-fork=1`）；
/// - `max_execs` 落成 `-runs=N`（SP 的短预算上限）。
pub fn fuzz_argv(spec: &CampaignSpec) -> Vec<String> {
    fuzz_argv_for(spec, spec.duration)
}

/// 同 [`fuzz_argv`]，但可以指定本片的实际时长（用于"崩溃早退后把剩余时间补回来"）。
pub fn fuzz_argv_for(spec: &CampaignSpec, duration: Duration) -> Vec<String> {
    let secs = duration.as_secs().max(1);
    let mut args = vec![
        format!("-max_total_time={secs}"),
        "-print_final_stats=1".to_string(),
        format!("-artifact_prefix={}/", spec.artifact_root.display()),
        format!("-timeout={}", input_timeout_secs(secs)),
    ];
    // 下面两个默认不传（沿用 libFuzzer 默认 4096 / 2048MB），只提供通道：
    // 长格式目标需要更大的 max_len，慢/大内存目标需要不同的 rss 上限。
    // **不设上限**（默认 0 = 交给 libFuzzer）：libFuzzer 不给 `-max_len` 时
    // 用"语料里最大的文件"当上限 —— 这正是我们要的（有 718KB 的 HEIC 就能变异到 718KB）。
    //
    // 2026-11-22 验收：我先把它写成 65536 是错的 —— 那会把 718KB 真样本的
    // 解码负载**切在变异范围之外**，等于主动缩小攻击面。
    // 需要硬顶时用 `FAIO_FUZZ_MAX_LEN`。
    let max_len = env_u64("FAIO_FUZZ_MAX_LEN", 0);
    if max_len > 0 {
        args.push(format!("-max_len={max_len}"));
    }
    // **P-3 红线**：优先用编排层按实测 RSS 推导出的上限（1.5×实测），
    // 让 libFuzzer 自己在内核介入前停下来并写 `oom-` artifact；否则聚合内存
    // 先耗尽 → 内核 SIGKILL 随机杀 worker → 崩溃输入永久丢失、无法审计。
    // **rss_limit 必须永远下发**（2026-11-30 评审 R4）：编排层在"首轮无实测 RSS"
    // 时会传 None，于是这里不下发，回到内核 OOM killer 随机杀 worker、证据丢失。
    // 兜底值按 lane 预算/并发 fork 推：每个 worker 至少 256MB，最低 1024MB。
    let rss_mb = spec
        .rss_limit_mb
        .or_else(|| {
            let per_worker = spec
                .auto_fork_budget_mb
                .map(|b| b / u64::from(spec.fork.max(1)))
                .unwrap_or(0);
            Some(per_worker.max(1024))
        })
        .or_else(|| {
            let v = env_u64("FAIO_FUZZ_RSS_MB", 0);
            (v > 0).then_some(v)
        })
        .unwrap_or(1024);
    if rss_mb > 0 {
        args.push(format!("-rss_limit_mb={rss_mb}"));
    }
    if let Some(dict) = &spec.dictionary {
        args.push(format!("-dict={}", dict.display()));
    }
    if let Some(max_execs) = spec.max_execs {
        if max_execs > 0 {
            args.push(format!("-runs={max_execs}"));
        }
    }
    // **比较反馈**（2026-11-22）：把 `trace-cmp` 的比较操作数变成覆盖反馈。
    // 默认开；`FAIO_VALUE_PROFILE=0` 可回退（A/B 对照用）。
    // 代价：exec 成本涨 5~15%，所以预算要按 exec/s 重新校准，不能只看 exec 数。
    let vp = std::env::var("FAIO_VALUE_PROFILE")
        .map(|v| v != "0")
        .unwrap_or(true);
    if vp {
        args.push("-use_value_profile=1".to_string());
    }
    // 单输入超时/OOM 默认**不**中断整片：一个病态输入会让几十万次执行作废，
    // 而 timeout artifact 照常落盘、照样进 triage。
    // （2026-11-16 readline r1 实测：1,684,234 execs + 8387 新语料，被一次 timeout 全部作废。）
    args.push("-ignore_timeouts=1".to_string());
    // **OOM 不再忽略**（2026-11-30 评审 R2）：`-ignore_ooms=1` 让 libFuzzer 检测到
    // OOM 后既不写 `oom-` artifact 也不报错，与上一段 `-rss_limit_mb` 的既定目的
    //（"让 libFuzzer 在内核介入前停下来并写 artifact"）正好相反 —— 资源类问题
    // 会变成零证据。改成 0：一个病态输入中止本片，但 `oom-` artifact 落盘，
    // triage 侧按 `FaultClass::Resource` 收（不进 confirmed）。
    args.push("-ignore_ooms=0".to_string());
    // **stderr 限流**（2026-11-24 专家测算）：被测目标解析失败时每条约 75 字节，
    // 实测 SP 槽 stderr 达 3.05 MB/s，4 路 ≈7 MB/s → 2 小时 ≈ **50 GB/轮**。
    // `FAIO_STDERR_QUIET=1` 时给 libFuzzer 加 `-close_fd_mask=2`（关掉 stderr 写）。
    //
    // **代价必须说清**：关掉 stderr 会同时失去 `ub_sightings.json` 的 UB 站点采集
    // （那是从 stderr 尾部解析出来的）。所以默认**关**，只在"磁盘吃紧、且本目标
    // 不靠 UBSan 站点做判据"时开。
    if std::env::var("FAIO_STDERR_QUIET").map(|v| v != "0").unwrap_or(false) {
        args.push("-close_fd_mask=2".to_string());
    }
    // **B'（2026-11-24）**：fork 与"是否共享 corpus"解耦 —— 任何 lane 只要 N>1
    // 就下发 `-fork`。旧条件 `!spec.independent_corpus` 会让 B' 静默退化成单进程
    // （安全线 S1：无告警、照常判 measured）。
    if spec.fork > 1 {
        args.push(format!("-fork={}", spec.fork));
        // 全局层共享 corpus 一旦命中 crash 就整体退出，720s 预算直接作废
        // （tiff-1 实测 r3 只跑 26s、r4 只有 615 execs）。fork 模式下让父进程继续，
        // artifact 照常落盘；1000 次封顶只是防同一确定性 crash 无限重放。
        args.push("-ignore_crashes=1000".to_string());
    }
    // 位置参数必须最后：libFuzzer 把非 `-` 开头的参数当 corpus。
    args.push(spec.corpus.to_string_lossy().into_owned());
    args
}

/// 部分失败的错误写到哪里：优先 "outcome.log 的上级目录"，退化到第一个 spec 的 log_dir。
fn specs_first_out_dir(
    outcomes: &[CampaignOutcome],
    fallback: Option<&std::path::Path>,
) -> Option<std::path::PathBuf> {
    if let Some(o) = outcomes.first() {
        // log 形如 `<out>/fuzzers/fuzzer_<id>/logs`（或 artifact_root/logs）
        if let Some(p) = o.log.parent().and_then(|p| p.parent()) {
            return Some(p.to_path_buf());
        }
    }
    fallback.map(|p| p.to_path_buf())
}

/// 按**边际产出**决定下一片的 fork 数（2026-11-29 用户定稿的 A 方案）。
///
/// A 方案的前提是不改墙钟、不改片数（延长轮长会失去"多轮进化"的意义），
/// 所以能动的只有 CPU：把已经平掉的路的进程让给还在长边的路。
///
/// 阶梯（`streak` = 末尾连续零新边**且零 artifact**的片数）：
/// - `streak >= 2` → **2 fork**（不是 1）：同一墙钟里 fork 数近似线性决定变异次数，
///   压到 1 等于把稀有 crash 的命中率砍掉 75%；留 2 个 worker 仍能省下一半核，
///   命中率损失压到 50% 以内（2026-11-29 第二轮复审）。
///   注：`campaign_set` 的 per-lane 早停（`rate_flat >= 2`）通常在同一个片边界
///   就把进程收掉，所以这一支多数时候是"兜底"；
/// - `streak == 1` → **base**：刚变平，不加速也不减（单片零边是噪声）；
/// - `streak == 0` 且上一片有新边 → **GROW_CAP**：真正在长的路允许吃满 8 个 worker；
/// - 其余 → base。
///
/// `nproc` 传的是**这一路可用的核**（`nproc / 存活路数`），所以 k>4 时不会超订。
/// 上限仍受"每 lane 内存预算 / 实测 RSS"约束（调用点里 `min(budget/seen, cap)`）。
/// 相位门：**只有 Exploit 相位允许 A 方案**（fork 随边际产出浮动）。
///
/// Election 相位的 `plan_lane_forks_phased` 已经把全体 lane 的 fork 取最小值
/// （资源完全对等，`fork_plan.rs` 的注释原文）；若 `yield_fork_cap` 在它之后覆盖，
/// `forks_uniform` 会变 false → 精英选举退回"存量覆盖"判据 → 把 `elite_elect`
/// 模块文档点名要消灭的"fork 多者当选"自强化环装回去（2026-11-30 评审）。
fn phase_aware_fork_cap(adaptive: bool, streak: u32, last_edges: u64, base: u32, nproc: u32) -> u32 {
    if adaptive {
        yield_fork_cap(streak, last_edges, base, nproc)
    } else {
        base.max(1).min(8)
    }
}

fn yield_fork_cap(streak: u32, last_edges: u64, base: u32, nproc: u32) -> u32 {
    const GROW_CAP: u32 = 8;
    let base = base.max(1);
    if streak >= 2 {
        return 2.min(base);
    }
    if streak == 1 {
        return base;
    }
    if last_edges > 0 {
        return GROW_CAP.min(nproc.max(1)).max(base);
    }
    base
}

async fn run_one(spec: CampaignSpec) -> Result<CampaignOutcome, FaioError> {
    let started = Instant::now();
    let log_dir = if spec.log_dir.as_os_str().is_empty() {
        spec.artifact_root.join("logs")
    } else {
        spec.log_dir.clone()
    };
    for dir in [&spec.corpus, &spec.artifact_root, &log_dir] {
        std::fs::create_dir_all(dir).map_err(|e| FaioError::io(dir, e))?;
    }

    let mut execs = 0u64;
    let mut last_eps = 0u64;
    let mut coverage: Option<u64> = None;
    let mut features: Option<u64> = None;
    let mut peak_rss_kb = 0u64;
    let mut plateau = Plateau::default();
    let mut status = CampaignStatus::Measured;
    let mut seed_self_crash = false;
    let mut execs_at_first_crash: Option<u64> = None;
    let mut exit_code: Option<i32> = None;
    let mut panic_at: Option<String> = None;
    let mut slices_run = 0u32;
    // `None` = 还没读到过（或读失败）：下一片读到数字之前不做增量判断
    let mut prev_files: Option<u64> = count_files(&spec.corpus);
    let mut new_units = 0u64;

    // 单片 artifact 上限：一个切片就产出几十个 artifact = 卡在同一个输入类上，
    // 继续在同一片续跑只是烧时间（2026-11-22 评审：按片限流）。
    let max_artifacts_per_slice: u64 = std::env::var("FAIO_MAX_ARTIFACTS_PER_SLICE")
        .ok()
        .and_then(|v| v.parse().ok())
        .filter(|n| *n > 0)
        .unwrap_or(16);
    // 实际花在 fuzz 上的墙钟（含片内续跑），用于 ETR
    let mut spent_total = Duration::ZERO;
    // UBSan 站点计数（stderr 里 `runtime error:` 行的 file:line）
    let mut ub_sites: std::collections::BTreeMap<String, u64> = std::collections::BTreeMap::new();
    let mut slice_stats: Vec<SliceStat> = Vec::new();
    // 连续零新边的片数：慢 harness 的兜底早停（不依赖 execs 充分性）
    let mut zero_edge_streak: u32 = 0;
    let mut crashed_slices: u32 = 0;
    // **切片数自适应**（2026-11-22 实测）：libFuzzer **没有**"跳过语料回放"的开关，
    // 每片都要把整份语料跑一遍；插桩后单条解码慢 10~20 倍，24 片 × 148s 里
    // 每片要付一次重放成本（实测 94 份语料/1MB 的那片，149s 只跑到 1348 次执行）。
    //
    // 规则：片长不得低于 `FAIO_MIN_SLICE_SECS`（默认 1200s，下限 60、非法值回退默认）；片数 = 预算/片长，
    // 夹在 [3, spec.slices]（"连续两片零增长"要 3 片才凑得齐）。
    // **不动语料、不动 argv、不动判据** —— 所以变异质量按定义不变，只是少付回放税。
    let min_slice = std::env::var("FAIO_MIN_SLICE_SECS")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .filter(|n| *n >= 60)
        .unwrap_or(1200);
    // 用 Duration 运算，避免"亚秒片长"被整秒截断（测试里就是亚秒）
    let budget = spec.duration.saturating_mul(spec.slices as u32);
    let min_slice_d = Duration::from_secs(min_slice).min(budget / 2);
    // 最少 3 片：plateau 判据要"连续两片零增长"，2 片永远凑不齐。
    let floor_slices = 3.min(spec.slices);
    let mut slices_effective = (budget.as_millis() as u64
        / min_slice_d.as_millis().max(1) as u64)
        .max(floor_slices as u64)
        .min(spec.slices as u64) as u32;
    slices_effective = slices_effective.min(spec.slices).max(1);
    let slice_duration = budget / slices_effective;
    if slices_effective != spec.slices {
        tracing::info!(
            configured = spec.slices,
            effective = slices_effective,
            slice_secs = slice_duration.as_secs(),
            min_slice_secs = min_slice,
            "切片数自适应：片长不足下限，合并切片以减少语料回放税"
        );
    }

    // **热语料收敛**（2026-11-23 专家评审）：语料是"并集"结构（精英 ∪ 共享池），
    // 每轮只增不减 —— 实测一轮内从 900 涨到 1771 份，而每片都要把整份语料回放一遍，
    // 回放税 = N·u（u≈0.4s 时 900 份就要 360s，占满 710s 片长的一半）。
    //
    // 学理依据（两条约束取小）：回放税上限 f≈0.2 → N ≤ f·S/u；
    // 学习账要求每个种子每片至少被变异 k_min≈20 次 → N ≤ (1-f)·S/(u·k_min)。
    // u=0.4s、S=710s 时后者给 71 份，所以 900 份是超配一个数量级。
    //
    // 这里的剪法是**廉价门**：按体积升序保留 N 份（体积只是 t_i 的弱代理），
    // 其余移入 `<corpus>.cold/`（带 manifest，可回取、不删除）。
    // 真正的"按独有边/回放秒"排序是后续 P1，需要离线测 t_i。
    // **默认不收敛**（2026-11-23 实测纠正）：按体积收敛到 200 份后，同一槽的
    // UBSan 站点从 9 个掉到 3 个、edges 从 62k 掉到 47~56k、hot 里最大文件只剩
    // 258 字节 —— 深路径被整体消灭，吞吐提升（~5×）无法补偿。
    // 结论：语料去留只能由"边际特征"决定，不能由体积决定。
    // 保留这个旋钮仅供**磁盘熔断**（盘要满时临时压一下），默认关闭。
    let hot_cap: usize = std::env::var("FAIO_HOT_CORPUS")
        .ok()
        .and_then(|v| v.parse::<usize>().ok())
        .filter(|n| *n >= 16)
        .unwrap_or(usize::MAX);
    condense_hot_corpus(&spec.corpus, hot_cap);

    // **P-7 守恒对账**（2026-11-24 验收 M5）：fork 父进程累计报告的崩溃次数
    // 与磁盘上真实出现的 `crash-*` 文件数对不上 = 证据正在丢失，必须熔断。
    let mut reported_crashes_total: u64 = 0;
    // 停片原因：默认"跑满上限"，各停机点覆盖（见 StopReason 注释）。
    let mut stop_reason = StopReason::SliceCeiling;
    // **是否真的因为 artifact 上限停的**。plateau 分支也写 `ArtifactCap`（片级限流），
    // 那不是"撞上限"，不能拿 stop_reason 反推——否则 plateau 停的 lane 会被贴成
    // `novelty_exhausted`。
    let mut capped_by_artifact_limit = false;
    for slice in 0..slices_effective {
        let execs_before_slice = execs;
        // **两个量，各有各的读者**（别拿洪泛数当"抓到东西了吗"）：
        // - `evidence_before_slice`：全类崩溃证据（crash/leak/timeout/oom/seed），
        //   用来判"这一片有没有产出"；
        // - `flood_before_slice`：只 crash/leak，用来判"是不是同一个崩溃反复撞"
        //   （上限/片级限流）。`oom-`/`timeout-` 是合法的资源型探索面，用它们停链就是误伤。
        let evidence_before_slice = crash_artifacts_in(&spec.artifact_root);
        let flood_before_slice = count_crash_flood(&spec.artifact_root);
        // 本片起点：`coverage`/`features` 此时还是上一片的末值。
        let cov_before = coverage;
        let ft_before = features;
        // **B' fork 调速**（2026-11-24）：给了内存预算时首片 N=1 探测实测 RSS，
        // 之后按 预算/实测RSS 推导 —— 本机 15GB 装不下"4 路 × fork=8"（32 进程≈15.7GB），
        // 硬开必触发内核 OOM 且丢证据。
        let mut eff_fork = spec.fork;
        let mut eff_rss_mb = spec.rss_limit_mb;
        if let Some(budget_mb) = spec.auto_fork_budget_mb {
            // **A 方案：按边际产出重新分 CPU**（墙钟/片数不变）。
            // 上一片有新边 → 允许长到 8 个 worker；连续两片零新边 → 压到 1 个。
            let last_edges = slice_stats.last().map(|s| s.covered_new).unwrap_or(0);
            let nproc = std::thread::available_parallelism()
                .map(|n| n.get() as u32)
                .unwrap_or(4);
            // **每路可用核**：`FAIO_LIVE_LANES` 由编排器在本轮开跑前写入（默认 4）。
            // 不除的话 k=8 时 8×8=64 个进程在 32 核上超订 2×。
            let lanes = std::env::var("FAIO_LIVE_LANES")
                .ok()
                .and_then(|v| v.parse::<u32>().ok())
                .filter(|n| *n >= 1)
                .unwrap_or(4);
            let cores_per_lane = (nproc / lanes).max(1);
            // Election 相位不跑 A 方案：资源对等是"用 Δ 判人"的结构前提。
            let cap = phase_aware_fork_cap(
                spec.fork_adaptive,
                zero_edge_streak,
                last_edges,
                spec.fork,
                cores_per_lane,
            );
            if cap != spec.fork {
                tracing::info!(
                    streak = zero_edge_streak,
                    last_edges,
                    fork_cap = cap,
                    planned = spec.fork,
                    "B' 产出调速：按边际产出调整 fork（A 方案）"
                );
            }
            if peak_rss_kb == 0 {
                eff_fork = 1; // 探测片：只开 1 个进程量饭量
            } else {
                let seen_mb = (peak_rss_kb / 1024).max(1);
                eff_fork = ((budget_mb / seen_mb).max(1) as u32).min(cap);
            }
            let base_mb = if peak_rss_kb > 0 {
                (peak_rss_kb / 1024).max(1)
            } else {
                600
            };
            // P-3：留 1.5× 余量，让 libFuzzer 先于内核自尽并写出 `oom-` artifact。
            eff_rss_mb = Some((base_mb * 3 / 2).max(512));
        }
        let mut slice_spec = spec.clone();
        slice_spec.fork = eff_fork;
        slice_spec.rss_limit_mb = eff_rss_mb;
        let stdout_log = log_dir.join(format!("slice_{slice}.stdout.log"));
        let stderr_log = log_dir.join(format!("slice_{slice}.stderr.log"));
        let bin = spec.binary.to_string_lossy().to_string();
        let mut cmd = if let Some(sa) = setarch_path() {
            // `setarch -R <bin> <libFuzzer 参数...>`
            // **必须用实际片长**（2026-11-22 实测）：切片自适应把片长从 148s 拉到
            // 710s 之后，命令超时仍按配置的 spec.duration+120s = 268s 走 →
            // 进程在 268s 被抓掉（`libFuzzer: run interrupted`）→ 槽位判 TimedOut
            // （实测 2/3 槽位作废、execs 只有 1216/1761）。
            let mut c = CommandSpec::new(sa.to_string(), &spec.cwd)
                .timeout(slice_duration + Duration::from_secs(120));
            c = c.arg("-R".to_string());
            c.arg(bin)
        } else {
            CommandSpec::new(bin, &spec.cwd)
                .timeout(slice_duration + Duration::from_secs(120))
        };
        // libFuzzer 参数（含 corpus 位置参数、artifact 前缀、-max_total_time…）
        // 必须在这里拼好；续跑只改时长（见下面的 cmd_with_duration）。
        // 用本片的 `slice_spec`（fork/rss 已按实测调速），不是全局 spec。
        for arg in fuzz_argv(&slice_spec) {
            cmd = cmd.arg(arg);
        }
        // **崩溃早退要把时间还给这一片**（2026-11-21 实测）：libFuzzer 非 fork 模式
        // 遇到第一个 crash 就退出，而一片预算是 148s —— 实测 20~40s 就退出，
        // 24 片下来真正 fuzz 的时间不足预算的三分之一。
        // 这里在同一片内重跑，把"没花完的时间"继续用掉（硬上限 `FAIO_SLICE_RESTARTS` 默认 8，
        // 同一点位连撞 3 次即停本片）；语料/归因口径完全不变（还是这一片、这一份 corpus）。
        let mut remaining = slice_duration;
        // 本片累计耗时（含崩退重启的每一轮）：样本里的 elapsed_real_secs 必须是它，
        // 不是最后一次运行的 `out.duration`（2026-11-24 实测：0001 首片记成 0）。
        let mut slice_spent = Duration::ZERO;
        let mut out = run_command(&cmd_with_duration(&cmd, &slice_spec, remaining), Some(&stdout_log), Some(&stderr_log)).await?;
        slice_spent += out.duration;
        let mut restarts = 0u32;
        // 续跑策略（2026-11-22 评审）：固定 3 次会把 148s 的片啃成 ~37s（ETR 0.18），
        // "每片第 1 次执行就崩"的形态更是只用掉 0.6%。改成：
        //   硬上限 `FAIO_SLICE_RESTARTS`（默认 8）
        //   但**同一点位连续重复** `FAIO_SAME_ANCHOR_RESTARTS`（默认 3）就停本片 ——
        //   继续撞同一个点位不叫探索，预算应该让给下一片/下一槽。
        let restart_cap: u32 = std::env::var("FAIO_SLICE_RESTARTS")
            .ok()
            .and_then(|v| v.parse().ok())
            .filter(|n| *n > 0)
            .unwrap_or(8);
        let same_anchor_cap: u32 = std::env::var("FAIO_SAME_ANCHOR_RESTARTS")
            .ok()
            .and_then(|v| v.parse().ok())
            .filter(|n| *n > 0)
            .unwrap_or(3);
        let mut last_site: Option<String> = None;
        let mut same_site_streak = 0u32;
        loop {
            let crashed_early = !matches!(out.kind, ProcessKind::Exited(0))
                && crash_artifacts_in(&spec.artifact_root) > 0;
            let spent = out.duration;
            // 剩余时间不足本片的 1/4（或不足 5s）就不再续跑：续跑一次要付进程启动成本。
            let floor = std::cmp::max(slice_duration / 4, Duration::from_secs(5));
            let site = faio_core::fuzzlog::first_site(
                &read_tail(&stderr_log, 64 * 1024).unwrap_or_default(),
            );
            if let (Some(now), Some(prev)) = (site.as_deref(), last_site.as_deref()) {
                if now == prev {
                    same_site_streak += 1;
                } else {
                    same_site_streak = 0;
                }
            }
            if site.is_some() {
                last_site = site;
            }
            // **按证据种类分流**（2026-11-28 rig 实测）：harness 自己的断言 panic
            // 每次都会 `deadly signal`，重启必然秒撞同一行 —— 续跑只是把预算烧在同一处。
            // 库侧 panic / sanitizer / oom / timeout 仍按"归还剩余时间"续跑（那是探索成果）。
            let harness_panic = faio_core::fuzzlog::panic_in_harness(
                &read_tail(&stderr_log, 64 * 1024).unwrap_or_default(),
            );
            if let Some(site) = &harness_panic {
                tracing::warn!(
                    slice,
                    site = %site,
                    restarts,
                    "harness 自 panic（不是库缺陷）→ 不续跑本片；artifact 保留供复核"
                );
                break;
            }
            if !crashed_early
                || restarts >= restart_cap
                || same_site_streak >= same_anchor_cap
                || remaining <= spent + floor
            {
                if same_site_streak >= same_anchor_cap {
                    tracing::warn!(
                        slice,
                        same_site_streak,
                        site = last_site.as_deref().unwrap_or("-"),
                        "同一点位反复撞：停止本片续跑（预算留给下一片/下一槽）"
                    );
                }
                break;
            }
            remaining -= spent;
            restarts += 1;
            tracing::warn!(
                slice,
                restarts,
                remaining_secs = remaining.as_secs(),
                "本片崩溃早退：把剩余时间还给同一片（不换片、不换 corpus）"
            );
            out = run_command(&cmd_with_duration(&cmd, &slice_spec, remaining), Some(&stdout_log), Some(&stderr_log)).await?;
            slice_spent += out.duration;
        }
        slices_run += 1;
        // R5（专家复核）：与 elapsed_real_secs 同源，必须计入本片全部运行。
        spent_total += slice_spent;

        let stdout = read_tail(&stdout_log, 128 * 1024).unwrap_or_default();
        let stderr = read_tail(&stderr_log, 128 * 1024).unwrap_or_default();
        // UBSan 站点采集（recover 模式下它是唯一载体）：每次出现 +1，
        // 键是 `file:line`（同一点位不同输入合并）。
        for line in stderr.lines() {
            if !line.contains("runtime error:") {
                continue;
            }
            if let Some(site) = faio_core::fuzzlog::first_site(line) {
                *ub_sites.entry(site).or_insert(0) += 1;
            }
        }
        let combined = format!("{stdout}\n{stderr}");

        execs = execs.saturating_add(parse_execs(&combined).unwrap_or(0));
        if let Some(v) = last_metric(&combined, "exec/s") {
            last_eps = v;
        }
        if let Some(v) = last_metric(&combined, "cov:") {
            coverage = Some(v);
        }
        if let Some(v) = last_metric(&combined, "ft:") {
            features = Some(v);
        }
        // 本片峰值 RSS 先落账（下面 sample 要写它；末尾那条 max 更新保持幂等）。
        if let Some(v) = last_stat(&combined, "peak_rss_mb") {
            peak_rss_kb = peak_rss_kb.max(v.saturating_mul(1024));
        }
        // **M4（2026-11-24 验收实测）**：fork 模式下父进程报的 `cov:` 是"job 累积计数"，
        // 不是覆盖并集（实测同一 corpus：单进程 3,559 vs fork=8 21,277，虚高 6×；
        // 生产账本里真覆盖 3,852 却记了 26,359）。决策（边率/plateau/ETR/分配）绝不能
        // 吃这个数 —— fork 片的覆盖一律用**单进程 `-runs=0` 回放**测真实并集，
        // 顺带把这次回放的耗时记进 `replay_secs`（M3：回放税从此不再恒 0）。
        let mut replay_secs = 0u64;
        if eff_fork > 1 {
            let mut mcmd = if let Some(sa) = setarch_path() {
                let mut c = CommandSpec::new(sa.to_string(), &spec.cwd)
                    .timeout(Duration::from_secs(600));
                c = c.arg("-R".to_string());
                c.arg(spec.binary.to_string_lossy().into_owned())
            } else {
                CommandSpec::new(spec.binary.to_string_lossy().into_owned(), &spec.cwd)
                    .timeout(Duration::from_secs(600))
            };
            mcmd = mcmd.arg("-runs=0".to_string());
            mcmd = mcmd.arg(spec.corpus.to_string_lossy().into_owned());
            let mlog = log_dir.join(format!("slice_{slice}.measure.log"));
            let mstdout = log_dir.join(format!("slice_{slice}.measure.stdout.log"));
            match run_command(&mcmd, Some(&mstdout), Some(&mlog)).await {
                Ok(mout) => {
                    replay_secs = mout.duration.as_secs();
                    let mtext = read_tail(&mlog, 256 * 1024).unwrap_or_default();
                    if let Some(v) = last_metric(&mtext, "cov:") {
                        coverage = Some(v);
                    }
                    if let Some(v) = last_metric(&mtext, "ft:") {
                        features = Some(v);
                    }
                }
                Err(e) => tracing::warn!(
                    slice,
                    error = %e,
                    "fork 覆盖并集测量失败：本片沿用父进程自报值（该数不可跨 lane 比）"
                ),
            }
        }

        // 判据 v2 的观测量：只看本片新增边与 fuzz execs。
        let mut etr_converged = false;
        {
            let cov_after = coverage.unwrap_or(0);
            let ft_after = features.unwrap_or(0);
            let slice_execs = execs.saturating_sub(execs_before_slice);
            let ok_exit = matches!(out.kind, ProcessKind::Exited(0));
            let covered_new = cov_after.saturating_sub(cov_before.unwrap_or(0));
            slice_stats.push(SliceStat {
                covered_new,
                execs: slice_execs,
                features_new: ft_after.saturating_sub(ft_before.unwrap_or(0)),
                valid: ok_exit && coverage.is_some() && slice_execs > 0,
            });


            // **ADR-0001 Phase 0：观测点**（2026-11-24）。每片落一条样本，
            // 供后续反馈控制（按边际边/秒分配墙钟、ETR 判收敛）使用。
            // 以前这些量只在内存里算完就丢，导致"该不该继续投这条 lane"
            // 只能靠人看日志 —— 这是 180s 封顶与固定切片这类常量的来源。
            let lane = if spec.independent_corpus {
                faio_core::policy::LaneId::Sp { harness: spec.id.clone() }
            } else {
                faio_core::policy::LaneId::Global
            };
            let round = spec
                .artifact_root
                .ancestors()
                .filter_map(|p| p.file_name().and_then(|n| n.to_str()))
                .find_map(|n| n.strip_prefix('r').and_then(|d| d.parse::<u32>().ok()))
                .unwrap_or(0);
            let sample = faio_core::policy::LaneSample {
                round,
                lane,
                slice,
                planned_secs: slice_duration.as_secs(),
                elapsed_secs: slice_duration.as_secs(),
                execs: slice_execs,
                edges_new: covered_new,
                features_new: ft_after.saturating_sub(ft_before.unwrap_or(0)),
                corpus_files: count_files(&spec.corpus).unwrap_or(0),
                counters_total: faio_core::policy::counters_total(&combined),
                covered: cov_after,
                replay_secs,
                entered_fuzz_loop: slice_execs > 0,
                artifacts_new: crash_artifacts_in(&spec.artifact_root)
                    .saturating_sub(evidence_before_slice),
                // **实测耗时**，不是计划时长（2026-11-24 实测）：崩退/续跑会让它
                // 远小于 slice_duration，用计划值会把"出洞多、崩得多、早退多"的槽
                // 的边际率系统性低估。
                elapsed_real_secs: slice_spent.as_secs(),
                stderr_bytes_total: out
                    .log_stats
                    .as_ref()
                    .map(|l| l.bytes_total)
                    .unwrap_or(0),
                stderr_bytes_kept: out.log_stats.as_ref().map(|l| l.bytes_kept).unwrap_or(0),
                stderr_flood: out
                    .log_stats
                    .as_ref()
                    .map(|l| l.flood.clone())
                    .unwrap_or_default(),
                metrics_degraded: out
                    .log_stats
                    .as_ref()
                    .map(|l| l.metrics_degraded)
                    .unwrap_or(false),
                stderr_cap_effective: out
                    .log_stats
                    .as_ref()
                    .map(|l| l.cap_effective)
                    .unwrap_or(0),
                binary_sha: spec.identity.clone(),
                fork: eff_fork,
                peak_rss_kb,
            };
            // **ETR 早停**（ADR-0001 Phase 2/3）：剩余未覆盖边 / 边际边率 ≤ 阈值
            // 时，继续投钱买不到东西 → 关该 lane，把墙钟还给别的 lane 或提前结束本轮。
            // 以前只有 `--fuzz-secs` 到点这一种停法（固定切片是它的替代品）。
            let etr_stop = std::env::var("FAIO_ETR_STOP_SECS")
                .ok()
                .and_then(|v| v.parse::<f64>().ok())
                .unwrap_or(30.0);
            if let Some(etr) = sample.etr_secs() {
                if etr <= etr_stop && sample.edges_remaining() > 0 {
                    tracing::info!(
                        harness = %spec.id,
                        slice,
                        etr_secs = etr,
                        remaining_edges = sample.edges_remaining(),
                        "ETR 达标：这条 lane 已接近挖完，提前收口"
                    );
                    etr_converged = true;
                }
            }
            if let Ok(line) = serde_json::to_string(&sample) {
                let state = spec
                    .log_dir
                    .ancestors()
                    .find(|p| p.file_name().and_then(|n| n.to_str()) == Some("state"))
                    .map(|p| p.to_path_buf())
                    .or_else(|| {
                        // log_dir = <round>/fuzzers/fuzzer_XXXX/logs → 上溯到轮根
                        // `log_dir = <round>/fuzzers/fuzzer_XXXX/logs`：
                        // ancestors 0=logs,1=fuzzer_XXXX,2=fuzzers,3=<round>,4=<base>
                        // **轮根是 nth(3)**，写 nth(4) 会落到 <base>/state，
                        // 而读侧（orchestrator）读的是 `<round>/state` → 样本永远为空。
                        spec.log_dir
                            .ancestors()
                            .nth(3)
                            .map(|p| p.join("state"))
                    });
                if let Some(dir) = state {
                    let _ = std::fs::create_dir_all(&dir);
                    use std::io::Write as _;
                    if let Ok(mut f) = std::fs::OpenOptions::new()
                        .create(true)
                        .append(true)
                        .open(dir.join("lane_samples.jsonl"))
                    {
                        let _ = writeln!(f, "{line}");
                    }
                }
            }
        }
            // **边际收敛提前结束**（2026-11-26 用户裁决）：前 3 片是地板，
            // 第 4 片起"新边 ≥ 上一片 10%"或"出了新 artifact"才继续。
            // 实测 r4-0004：片1 8072 边 / 片2 534 / 片3 237 / 片4 9 —— 第 4 片
            // 花 29 分钟换 9 条边（首片的 0.1%）；旧规则是"有 1 条新边就再跑一片"。
            {
                let completed = slice_stats.len();
                // 本片新边：块被搬到 lane_sample 写完之后，原局部变量已不在作用域，
                // 直接读刚 push 的那条（口径完全相同）。
                let cur_new = slice_stats.last().map(|s| s.covered_new).unwrap_or(0);
                let prev_new = if completed >= 2 {
                    slice_stats[completed - 2].covered_new
                } else {
                    0
                };
                let new_artifacts = crash_artifacts_in(&spec.artifact_root)
                    .saturating_sub(evidence_before_slice);
                let (floor, ratio) = marginal_floor_and_ratio(spec.slices);
                if !slice_should_continue_pct(completed, floor, cur_new, prev_new, new_artifacts, ratio) {
                    plateau.reached = true;
                    tracing::info!(
                        slices_run,
                        completed,
                        cur_new,
                        prev_new,
                        new_artifacts,
                        "边际收敛：新边不足上一片 {}% 且无新 artifact → 停止切片（floor={}，上限 {}）",
                        ratio,
                        floor,
                        spec.slices
                    );
                    // 显示口径：这条 break 早于下面统一的 `plateau.slices = slices_run`，
                    // 不补会把"跑了 4 片"显示成 3 片（专家复核观察 ①）。
                    plateau.slices = slices_run;
                    stop_reason = StopReason::Marginal;
                    break;
                }
            }

        if let Some(v) = last_stat(&combined, "peak_rss_mb") {
            peak_rss_kb = peak_rss_kb.max(v.saturating_mul(1024));
        }

        // **P-7 熔断**（2026-11-24 验收 M5 红线）：fork 父进程报崩溃、磁盘上却没有任何
        // `crash-*` 样本 —— 证据正在丢失。停这一路（其余 lane 不受影响）并落盘告警。
        if eff_fork > 1 {
            if let Some(n) = last_fork_crash_count(&combined) {
                reported_crashes_total = reported_crashes_total.saturating_add(n);
                let disk = count_crash_files(&spec.artifact_root);
                if reported_crashes_total >= 3 && disk == 0 {
                    tracing::error!(
                        harness = %spec.id,
                        slice,
                        reported = reported_crashes_total,
                        disk,
                        "守恒律违反：fork 父进程报告了崩溃但磁盘上没有任何 crash-* 样本 → 停止该 lane"
                    );
                    if let Some(state) = spec.log_dir.ancestors().nth(3).map(|p| p.join("state"))
                    {
                        let _ = std::fs::create_dir_all(&state);
                        let _ = std::fs::write(
                            state.join(format!("artifact_conservation_{}.json", spec.id)),
                            format!(
                                "{{\"harness\":\"{}\",\"slice\":{},\"reported\":{},\"disk\":{}}}\n",
                                spec.id, slice, reported_crashes_total, disk
                            ),
                        );
                    }
                    stop_reason = StopReason::Interrupted;
                    break;
                }
            }
        }

        // **artifact 上限（片末对账）**：旧检查挂在"进程非 0 退出"分支上，
        // fork 模式（-ignore_crashes=1000）跑满时间正常退出 → 上限从未生效
        // （2026-11-24 实测：0001 槽两片写了 6 万+ 个 crash-*，上限 64 形同虚设）。
        if let Some(cap) = artifact_cap() {
            // **谓词**（专家复核 R1）：只数 `crash-*` + `leak-*` —— 它们才是
            // "同一个崩溃反复撞"的证据。`oom-`/`timeout-` 是**合法的资源型探索面**
            // （上一轮 slot-3 就有 179 个 oom），按文件数额度停掉它等于误伤 DoS 发现。
            let n = count_crash_flood(&spec.artifact_root);
            if n > cap {
                tracing::warn!(
                    harness = %spec.id,
                    slice,
                    artifacts = n,
                    cap,
                    "artifact 超上限（大概率在反复撞同一个崩溃）→ 停止该 lane"
                );
                if let Some(state) = spec.log_dir.ancestors().nth(3).map(|p| p.join("state")) {
                    let _ = std::fs::create_dir_all(&state);
                    let _ = std::fs::write(
                        state.join(format!("artifact_cap_{}.json", spec.id)),
                        format!(
                            "{{\"harness\":\"{}\",\"slice\":{},\"artifacts\":{},\"cap\":{}}}\n",
                            spec.id, slice, n, cap
                        ),
                    );
                }
                stop_reason = StopReason::ArtifactCap;
                capped_by_artifact_limit = true;
                break;
            }
        }

        match out.kind {
            ProcessKind::Exited(0) => {}
            ProcessKind::Exited(code) => {
                exit_code = Some(code);
                // 单输入超时会让 libFuzzer 以非 0 退出，但统计已经打出来了：
                // 那批 execs/覆盖是真实数据，不能因为一次病态输入就判整路失败。
                let slice_execs = execs.saturating_sub(execs_before_slice);
                if timeout_exit_is_measurable(&combined, slice_execs) {
                    tracing::warn!(
                        code,
                        execs = slice_execs,
                        "libFuzzer 因单输入超时退出，但已产出统计：按 Measured 记，继续下一片"
                    );
                    // **不 break**（2026-11-21）：一次病态输入不该结束整个槽位。
                    // 本片的 execs/覆盖是真实数据，标 valid 后继续用剩余预算切下一片。
                    if let Some(last) = slice_stats.last_mut() {
                        last.valid = true;
                    }
                    continue;
                }
                // 有 crash artifact = 真的抓到了东西：这是最有价值的结果，
                // 不能因为"进程非 0 退出"就判成没测量（2026-11-16 基准 D1 实测：
                // 1685 个 artifact 全被丢掉）。
                //
                // **两个量不能混**（2026-11-28 复评）：`evidence` 判"抓到没有"（全类，
                // 只产出 oom-/timeout- 的轮次也是抓到了资源耗尽类证据）；
                // `flood` 只判"是不是同一个崩溃反复撞"（crash/leak）。
                // 用 flood 判"抓到没有"会把 OOM 退出直接判成 Aborted 并终止 lane。
                let evidence = crash_artifacts_in(&spec.artifact_root);
                let flood = count_crash_flood(&spec.artifact_root);
                if evidence > 0 {
                    // 单片限流：本片新增洪泛 artifact 超过上限 → 本片到此为止
                    let slice_new = flood.saturating_sub(flood_before_slice);
                    if slice_new > max_artifacts_per_slice {
                        tracing::warn!(
                            code,
                            slice,
                            slice_new,
                            cap = max_artifacts_per_slice,
                            "单片 artifact 超上限 → 结束本片（若已判饱和则整个槽位停；否则继续下一片）"
                        );
                        if let Some(last) = slice_stats.last_mut() {
                            last.valid = last.execs > 0;
                        }
                        // **`prev_files` 必须在这里推进**（2026-11-23 审计 P5 收尾）：
                        // 它原来只在正常尾部更新，capped 分支直接 continue →
                        // 第二次撞上限时 `grew_now` 变成"自上次正常片以来的累计增量"，
                        // 只要之前长过语料就永远算"有增长" → flat 永不累计 →
                        // `reached` 永不置位 → 早停失效，仍跑满剩余切片。
                        let now_files = count_files(&spec.corpus);
                        let grew_now = match (now_files, prev_files) {
                            (Some(now), Some(prev)) => now.saturating_sub(prev),
                            _ => 0,
                        };
                        prev_files = now_files;
                        new_units = new_units.saturating_add(grew_now);
                        account_capped_slice(
                            &spec.corpus,
                            &spec.artifact_root,
                            &mut plateau,
                            grew_now as i64,
                        );
                        // P5 闭环：判到饱和就停，而不是继续跑满剩余切片
                        if plateau.reached {
                            // 片级限流不是"新证据枯竭"：它只说明这一片写太多，
                            // 其余片还会继续跑（除非已判饱和）。
                            stop_reason = StopReason::ArtifactCap;
                            break;
                        }
                        continue;
                    }
                    // **artifact 上限**（2026-11-21 实测）：允许"崩一次继续跑"之后，
                    // 一个槽位会反复撞同一个崩溃（r4 实测每片新增 ~35 个 artifact，
                    // 全是同一处 aom UB 的不同输入）。三个切片就能堆到 260 个，
                    // 轮末 triage 会被这类重复证据淹没。
                    //
                    // 上限之内继续跑（有机会发现**别的**崩溃），超过就停这个槽位，
                    // 把剩余预算留给其它槽位/下一轮。`FAIO_MAX_ARTIFACTS_PER_SLOT` 可调。
                    // 上限与 `artifact_cap()` 同源（默认 256）：这里曾经写死 64，
                    // 于是"每片 50~60 个不同崩溃"的健康槽位会被误停。
                    // `FAIO_MAX_ARTIFACTS_PER_SLOT=0` = **关闭上限**（返回 None），
                    // 不能当成"停链"：那会让关掉开关的轮次在第一次崩溃就结束，
                    // 而且不设 stop_reason，最后被上报成 `slice_ceiling`（预算跑完）。
                    let cap = artifact_cap().unwrap_or(u64::MAX);
                    if flood > cap {
                        tracing::warn!(
                            code,
                            artifacts = flood,
                            cap,
                            "本槽位 artifact 已超上限（大概率在反复撞同一个崩溃）→ 停止该槽位"
                        );
                        if let Some(last) = slice_stats.last_mut() {
                            last.valid = last.execs > 0;
                        }
                        let now_files = count_files(&spec.corpus);
                        let grew_now = match (now_files, prev_files) {
                            (Some(now), Some(prev)) => now.saturating_sub(prev),
                            _ => 0,
                        };
                        prev_files = now_files;
                        new_units = new_units.saturating_add(grew_now);
                        account_capped_slice(
                            &spec.corpus,
                            &spec.artifact_root,
                            &mut plateau,
                            grew_now as i64,
                        );
                        stop_reason = StopReason::ArtifactCap;
                        capped_by_artifact_limit = true;
                        break;
                    }
                    tracing::warn!(
                        code,
                        evidence,
                        flood,
                        "本片产出了崩溃证据：按 Measured 记，继续下一片（不因一次崩溃结束整个槽位）"
                    );
                    // **不 break**（2026-11-21 实测）：libFuzzer 默认遇到第一个 crash 就退出，
                    // 原来这里直接 break → 一个解码器崩溃就把整路槽位结束（r3 的 0001 只跑了
                    // 17.7K execs，同轮其它槽位 54 万）。改成继续切下一片：每片一次崩溃机会，
                    // 剩下的预算仍然用来找**其它**崩溃。artifact 会累积，轮末统一 triage。
                    if let Some(last) = slice_stats.last_mut() {
                        // 崩溃片的 execs/覆盖是真实的，别让它把 plateau 判据算成无效片
                        last.valid = last.execs > 0;
                    }
                    continue;
                }
                status = CampaignStatus::Aborted;
                panic_at = parse_panic(&stderr).or_else(|| parse_panic(&stdout));
                break;
            }
            ProcessKind::Signaled(sig) => {
                status = CampaignStatus::Aborted;
                exit_code = Some(-sig);
                panic_at = parse_panic(&stderr);
                break;
            }
            ProcessKind::TimedOut => {
                status = CampaignStatus::TimedOut;
                break;
            }
            ProcessKind::SpawnFailed => {
                status = CampaignStatus::SpawnFailed;
                panic_at = Some(out.stderr_tail.lines().next().unwrap_or("spawn failed").to_string());
                break;
            }
        }

        // 首次崩溃 artifact 出现时记下当时的累计 execs（探索前 vs 探索后）。
        if execs_at_first_crash.is_none() && crash_artifacts_in(&spec.artifact_root) > 0 {
            execs_at_first_crash = Some(execs);
        }

        // **种子自崩冒烟**（2026-11-22 评审）：首片 0 execs 且已产出 artifact，
        // 说明崩在"种子语料自带的输入"上（实测 0004：每片第 1 次执行就崩、
        // 24 片 × 1 exec、预算利用率 0.006）。这不是 fuzz 失败，是**语料/入口问题**，
        // 继续空转 23 片没有任何价值。
        if slices_run == 1 && execs == 0 && crash_artifacts_in(&spec.artifact_root) > 0 {
            seed_self_crash = true;
            tracing::warn!(
                harness = %spec.id,
                "首片 0 execs 且已产 artifact：判定『种子语料自崩』，提前结束该槽（避免空转剩余切片）"
            );
            stop_reason = StopReason::SeedSelfCrash;
            break;
        }

        // ETR 达标 → 本 lane 提前收口（不再跑剩余切片）
        if etr_converged {
            plateau.reached = true;
            stop_reason = StopReason::Converged;
            break;
        }

        // 慢输入移出热语料：只在下一条 slow-unit 出现时生效（幂等）
        park_slow_inputs(&spec.corpus, &spec.artifact_root);

        // plateau：边际发现率（新增语料 / 新增 execs）连续两片低于峰值的 1%。
        //
        // 零增长仍然直接算（`flat_slices`），避免速率在 execs 极小时除零。
        // **语料数读不到时不能当成"零增长"**：那会让 plateau 误判饱和、整轮提前停火
        // （2026-11-22 审计 P0-3）。这一片跳过增量统计，只保留 execs/覆盖数据。
        let now_files = count_files(&spec.corpus);
        if now_files.is_none() {
            tracing::warn!(
                slice,
                dir = %spec.corpus.display(),
                "语料目录读失败：本片不参与 plateau 判据（既不记增长也不记零增长）"
            );
        }
        let grew = match (now_files, prev_files) {
            (Some(now), Some(prev)) => now.saturating_sub(prev),
            _ => 0,
        };
        let grew_known = now_files.is_some() && prev_files.is_some();
        new_units = new_units.saturating_add(grew);
        if let Some(now) = now_files {
            prev_files = Some(now);
        }
        let delta_execs = execs.saturating_sub(execs_before_slice);
        let rate = if delta_execs > 0 {
            grew as f64 / delta_execs as f64
        } else {
            0.0
        };
        plateau.peak_rate = plateau.peak_rate.max(rate);

        // 阈值：峰值的 1%，可用 `FAIO_PLATEAU_RATE_FRAC` 覆盖（0.01 = 1%）。
        let frac = std::env::var("FAIO_PLATEAU_RATE_FRAC")
            .ok()
            .and_then(|v| v.parse::<f64>().ok())
            .filter(|f| *f > 0.0 && *f < 1.0)
            .unwrap_or(0.01);
        let saturated = grew == 0 || (plateau.peak_rate > 0.0 && rate < plateau.peak_rate * frac);

        if !grew_known {
            // 未知片：不动 flat/rate_flat，也不允许它单独把某一路判成饱和
        } else if grew == 0 {
            plateau.flat_slices += 1;
        } else {
            plateau.flat_slices = 0;
        }
        if grew_known {
            if saturated {
                plateau.rate_flat += 1;
            } else {
                plateau.rate_flat = 0;
            }
        }
        plateau.slices = slices_run;

        if plateau.rate_flat >= 2 {
            plateau.reached = true;
            stop_reason = StopReason::Converged;
            break;
        }

        // 判据 v2 驱动提前停：末尾连续两片零新增边，且 95% 置信下「下一片 < 1 条
        // 新边」都成立 → 继续跑只是烧时间，停。
        //
        // 注意只认 `certified`：刚饱和但还没认证时会**再多跑一片**把它坐实，
        // 这是刻意的（专家口径：SATURATED 是政策停，CERTIFIED 才是可机械声明的停）。
        // 用 SATURATED（连续两片零新边）就停，不要求 CERTIFIED。
        //
        // `certified` 只回答"能不能对外声称可机械验证的收敛"（95% 置信下一片 <1 条边），
        // 那是**报告口径**；而"要不要继续跑同一个 harness"是**政策**问题——
        // 连续两片零新边之后，边际收益已经低到不值得继续烧时间。
        //
        // 之前这里只认 certified，导致「末尾偶发捡到 1~3 条边」时永远判 improving、
        // 跑满全部切片（2026-11-14 jq 实测：slice_1 480 万次执行零新边，
        // 但 slice_2 捡到 3 条，于是被判 improving）。
        // 兜底：连续 3 片零新边就停，不看 execs。
        // 慢 harness（jq 0002：44 exec/s）永远达不到速率判据的样本下限，
        // 只能按**墙钟**判断——3 片 = 15 分钟一条新边都没有，不值得继续。
        // **streak 必须同时看 artifact**（2026-11-29 第二轮复审）：crash-restart 的 lane
        // 每片 `covered_new` 都是 0，只看边就会把它判成"平台"并降 fork —— 而它恰恰是
        // 唯一有深语料的那条。口径与"零产出"一致：零新边**且**零新 artifact 才算平台。
        let slice_artifacts =
            crash_artifacts_in(&spec.artifact_root).saturating_sub(evidence_before_slice);
        if let Some(last) = slice_stats.last() {
            if last.covered_new == 0 && slice_artifacts == 0 {
                zero_edge_streak += 1;
            } else {
                zero_edge_streak = 0;
            }
        }
        if zero_edge_streak >= 3 {
            plateau.reached = true;
            tracing::info!(
                slices_run,
                zero_edge_streak,
                "覆盖判据v2：连续 {} 片零新边 → 停止切片（慢 harness 兜底，上限 {}）",
                zero_edge_streak,
                spec.slices
            );
            stop_reason = StopReason::ZeroEdgeStreak;
            break;
        }
        match judge_plateau(&slice_stats) {
            PlateauVerdict::Saturated {
                certified, mu_next, ..
            } => {
                plateau.reached = true;
                tracing::info!(
                    slices_run,
                    certified,
                    mu_next,
                    "覆盖判据v2：边际速率低于平均的 frac → 停止切片（上限 {}）",
                    spec.slices
                );
                stop_reason = StopReason::Saturated;
                break;
            }
            _ => {}
        }
    }

    // 崩溃 / 超时 / spawn 失败：停片原因一律记 Interrupted（永不算"挖干"）
    if !matches!(status, CampaignStatus::Measured) {
        stop_reason = StopReason::Interrupted;
    }
    let valid_slices = slice_stats.iter().filter(|s| s.valid).count() as u32;

    // 崩溃/超时时，"有没有测到"以有没有解析到汇总为准
    if matches!(status, CampaignStatus::Aborted | CampaignStatus::TimedOut) {
        coverage = None;
        features = None;
    }

    // 落盘：每槽一份（并发安全），轮末由上层汇总。
    if !ub_sites.is_empty() {
        let work = spec.artifact_root.parent().unwrap_or(&spec.cwd);
        let _ = std::fs::create_dir_all(work);
        let payload = serde_json::json!({
            "harness": spec.id,
            "ub_sites": ub_sites.iter().map(|(k, v)| (k.clone(), *v)).collect::<std::collections::BTreeMap<_, _>>(),
        });
        let p = work.join("ub_sightings.json");
        let tmp = p.with_extension(format!("tmp.{}", std::process::id()));
        if let Ok(bytes) = serde_json::to_vec_pretty(&payload) {
            if std::fs::write(&tmp, &bytes).is_ok() && std::fs::rename(&tmp, &p).is_err() {
                let _ = std::fs::remove_file(&tmp);
            }
        }
        tracing::warn!(
            harness = %spec.id,
            sites = ub_sites.len(),
            total = ub_sites.values().sum::<u64>(),
            top = ub_sites.iter().max_by_key(|(_, v)| **v).map(|(k, v)| format!("{k}×{v}")).unwrap_or_default(),
            "UBSan 观测（recover 模式不产生 artifact）：已记账到 ub_sightings.json"
        );
    }
    // **崩溃确认闸门**（2026-11-18 评审 P0-2，按「不丢证据」口径）：
    // fork 模式下的 artifact 不保证可复现（实测 277 个全都不复现），若不确认就让它们
    // 驱动 repair/measured，会白烧一整轮。三分后：只有 Confirmed 进 crashes，其余写
    // `suspected_crashes.json` 保留证据。
    //
    // **指纹账本也在这里产出**（P0-4，重放口径）：日志里能看到几条 panic 是下界
    // （实测 618 个输入只留 9 条），不能用它判"没有新证据"。
    let confirm = {
            let all = list_artifacts(&spec.artifact_root);
            if all.is_empty() {
                None
            } else {
                let tries: u32 = std::env::var("FAIO_CRASH_CONFIRM_TRIES")
                    .ok()
                    .and_then(|v| v.parse().ok())
                    .unwrap_or(3);
                // 硬上限（可用 FAIO_CRASH_CONFIRM_CAP 覆盖）；**真正的上限由预算推导**：
                // 实测单次重放 0.19s、3 次/样本、300s 预算 → 526 → 夹到 256。
                let hard_cap: usize = std::env::var("FAIO_CRASH_CONFIRM_CAP")
                    .ok()
                    .and_then(|v| v.parse().ok())
                    .unwrap_or(256);
                // **挪进 spawn_blocking**：确认阶段是同步重放，直接在 async fn 里跑会占住
                // tokio worker；预算与逐次检查已在 confirm_crash_artifacts 内部负责。
                let (bin, root) = (spec.binary.clone(), spec.artifact_root.clone());
                let report = tokio::task::spawn_blocking(move || {
                    confirm_crash_artifacts(&bin, &root, tries, hard_cap)
                })
                .await
                .unwrap_or_default();
                if !report.suspected.is_empty() || report.probe_coverage < 1.0 {
                    tracing::warn!(
                        total = all.len(),
                        confirmed = report.confirmed.len(),
                        suspected = report.suspected.len(),
                        probe_coverage = report.probe_coverage,
                        "崩溃确认：{} 个可复现；{} 个进 suspected（带 site/reason，保留证据）",
                        report.confirmed.len(),
                        report.suspected.len()
                    );
                    if !report.flooded_kinds.is_empty() {
                        tracing::warn!(
                            flooded = report.flooded_kinds.join("|"),
                            skipped = report.flood_skipped,
                            "站点洪泛：已停止为同站点样本消耗探测名额（证据保留为 not_probed）"
                        );
                    }
                    // faio-exec 不依赖 serde_json：手写 JSON（转义只需引号与反斜杠）
                    fn esc(s: &str) -> String {
                        s.replace('\\', "\\\\").replace('"', "\\\"")
                    }
                    let mut items = String::new();
                    for (i, item) in report.suspected.iter().enumerate() {
                        let verdict = match item.verdict {
                            CrashVerdict::NotReproduced => "not_reproduced",
                            CrashVerdict::Flaky => "flaky",
                            CrashVerdict::Unverified => "unverified",
                            CrashVerdict::Confirmed { .. } => "confirmed",
                        };
                        if i > 0 {
                            items.push(',');
                        }
                        items.push_str(&format!(
                            "\n    {{\"artifact\": \"{}\", \"verdict\": \"{}\", \"site\": {}, \"reason\": \"{}\"}}",
                            esc(&item.artifact.display().to_string()),
                            verdict,
                            match &item.site {
                                Some(site) => format!("\"{}\"", esc(site)),
                                None => "null".to_string(),
                            },
                            item.reason
                        ));
                    }
                    let sites = report
                        .sites
                        .iter()
                        .map(|(site, n, ok)| {
                            format!(
                                "\n    {{\"site\": \"{}\", \"samples\": {}, \"confirmed\": {}}}",
                                esc(site),
                                n,
                                ok
                            )
                        })
                        .collect::<Vec<_>>()
                        .join(",");
                    let body = format!(
                        "{{\n  \"total\": {},\n  \"confirmed\": {},\n  \"probe_coverage\": {:.3},\n  \"sites\": [{}],\n  \"items\": [{}]\n}}\n",
                        all.len(),
                        report.confirmed.len(),
                        report.probe_coverage,
                        sites,
                        items
                    );
                    // **不能写进 artifact_root**：那是 libFuzzer 的产目录，任何
                    // 非 artifact 文件都会被下游的文件计数当成一条崩溃
                    // （2026-11-28 实测：618 个输入 + 这本账 = 报出 619）。
                    let ledger = spec
                        .log_dir
                        .ancestors()
                        .nth(1)
                        .map(Path::to_path_buf)
                        .unwrap_or_else(|| spec.artifact_root.clone());
                    let _ = std::fs::write(ledger.join("suspected_crashes.json"), body);
                }
            Some(report)
        }
    };

    // 撞 artifact 上限时，用**重放取证**判"新证据枯竭"（不看日志）：
    // 同一处崩溃在取证重放里平均被撞 >=4 次 → 那不是洪泛，是一次崩溃的重复输入。
    // 证据不足（探测数 <8、或解析不出指纹）一律保持 `artifact_cap`。
    if let Some(report) = &confirm {
        let probed = report.fingerprints.values().copied().sum::<u64>() + report.unparsed;
        let distinct = report.fingerprints.len() as u64 + u64::from(report.unparsed > 0);
        if capped_by_artifact_limit
            && novelty_is_exhausted(probed, distinct, report.unparsed, report.probe_total)
        {
            tracing::warn!(
                harness = %spec.id,
                probed,
                distinct,
                "artifact 上限：取证重放里平均每条指纹被撞 >=4 次 → 记 novelty_exhausted"
            );
            stop_reason = StopReason::NoveltyExhausted;
        }
    }

    // **指纹账本（重放口径）**：报告只读这个文件，不读日志。
    // `schema_version` / `round` 是给 P1 的跨轮升级缝：当前站点可能落在 harness 行号上，
    // 跨轮去重要先换成库侧锚点（`api@file:line`）。
    if let Some(report) = &confirm {
        if !report.fingerprints.is_empty() {
            if let Some(fdir) = spec.log_dir.ancestors().nth(1) {
                let round = spec
                    .log_dir
                    .ancestors()
                    .nth(3)
                    .and_then(|p| p.file_name())
                    .map(|n| n.to_string_lossy().to_string())
                    .unwrap_or_default();
                let inputs = count_crash_inputs(&spec.artifact_root);
                let probed =
                    report.fingerprints.values().copied().sum::<u64>() + report.unparsed;
                let items = report
                    .fingerprints
                    .iter()
                    .map(|(key, n)| {
                        let escaped = key.replace('\\', "\\\\").replace('"', "\\\"");
                        format!("{{\"key\": \"{escaped}\", \"probes\": {n}}}")
                    })
                    .collect::<Vec<_>>()
                    .join(",");
                let body = format!(
                    "{{\n  \"schema_version\": 1,\n  \"harness\": \"{}\",\n  \"round\": \"{}\",\n  \"source\": \"replays\",\n  \"sampled\": \"stride-over-sha1-order\",\n  \"inputs\": {},\n  \"unique_fingerprints\": {},\n  \"crashed_probes\": {},\n  \"probed\": {},\n  \"probe_total\": {},\n  \"unparsed\": {},\n  \"probe_coverage\": {:.3},\n  \"stop_reason\": \"{}\",\n  \"fingerprints\": [{}]\n}}\n",
                    spec.id,
                    round,
                    inputs,
                    report.fingerprints.len(),
                    probed,
                    probed,
                    report.probe_total,
                    report.unparsed,
                    report.probe_coverage,
                    stop_reason.label(),
                    items
                );
                let _ = std::fs::write(fdir.join("crash_fingerprints.json"), body);
            }
        }
    }

    Ok(CampaignOutcome {
        id: spec.id,
        status,
        slices_run,
        execs,
        last_exec_per_sec: last_eps,
        budget_utilization: {
            let planned = spec.duration.as_secs_f64() * spec.slices as f64;
            if planned > 0.0 {
                (spent_total.as_secs_f64() / planned).min(1.0)
            } else {
                0.0
            }
        },
        site_share: {
            let total: u64 = ub_sites.values().sum();
            let top = ub_sites.values().copied().max().unwrap_or(0);
            if total > 0 { top as f64 / total as f64 } else { 0.0 }
        },
        seed_self_crash,
        stop_reason,
        valid_slices,
        execs_at_first_crash,
        slow_units: {
            let mut v: Vec<PathBuf> = std::fs::read_dir(&spec.artifact_root)
                .map(|rd| {
                    rd.flatten()
                        .map(|e| e.path())
                        .filter(|p| {
                            p.is_file()
                                && artifact_kind(
                                    &p.file_name()
                                        .map(|n| n.to_string_lossy().into_owned())
                                        .unwrap_or_default(),
                                ) == ArtifactKind::SlowUnit
                        })
                        .collect()
                })
                .unwrap_or_default();
            v.sort();
            v
        },
        ub_sites: ub_sites.clone(),
        corpus_files: count_files(&spec.corpus).unwrap_or_else(|| {
            tracing::warn!(dir = %spec.corpus.display(), "语料目录读失败：corpus_files 记为 0（仅展示用）");
            0
        }),
        new_units,
        coverage,
        features,
        peak_rss_kb,
        // 只有 Confirmed 进 crashes（其余进 suspected_crashes.json）。
        crashes: confirm
            .as_ref()
            .map(|r| r.confirmed.clone())
            .unwrap_or_default(),
        plateau,
        plateau_v2: judge_plateau(&slice_stats).label(),
        exit_code,
        panic_at,
        log: log_dir.clone(),
        elapsed_ms: started.elapsed().as_millis(),
    })
}

/// 语料文件数；**读不到目录返回 `None`，不是 0**（2026-11-22 审计 P0-3）。
///
/// 原来 `Err(_) => 0`：目录权限/IO 抖动会被当成"这一片零新语料"，
/// 于是 plateau 判据认为已饱和 → 提前停火，整轮结果被记成"收敛"。
/// 现在把"未知"和"0"分开：未知的片不参与 plateau 计数。
fn count_files(dir: &Path) -> Option<u64> {
    match std::fs::read_dir(dir) {
        Ok(it) => Some(it.flatten().filter(|e| e.path().is_file()).count() as u64),
        Err(_) => None,
    }
}

fn list_artifacts(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    if let Ok(it) = std::fs::read_dir(dir) {
        for e in it.flatten() {
            let name = e.file_name().to_string_lossy().to_string();
            // **口径必须与 `is_crash_evidence` 一致**（2026-11-23 审计）：
            // 旧实现只认 crash/leak，而片级限流与确认块用的是 is_crash_evidence
            // （含 timeout/oom/seed）→ 只产出 timeout 的片会触发限流却永远进不了确认块，
            // 两个谓词各自"正确"却互相拆台。
            if is_crash_evidence(&name) {
                out.push(e.path());
            }
        }
    }
    out.sort();
    out
}

// 解析实现统一在 faio-core::fuzzlog（M9）；这里只保留薄包装，避免又一份漂移的解析器。
fn parse_execs(text: &str) -> Option<u64> {
    faio_core::fuzzlog::parse_execs(text)
}

fn last_metric(text: &str, key: &str) -> Option<u64> {
    faio_core::fuzzlog::last_metric(text, key)
}

fn last_stat(text: &str, key: &str) -> Option<u64> {
    faio_core::fuzzlog::last_stat(text, key)
}

/// 从日志里抽 `panicked at <file>:<line>:<col>` 的原文。
pub fn parse_panic(text: &str) -> Option<String> {
    faio_core::fuzzlog::panic_location(text)
}

#[cfg(test)]
mod replay_stability_tests {
    use super::*;

    /// 2026-11-28 openssl：只有**三次同指纹**才算可复现。
    #[test]
    fn stable_triplet_requires_three_identical_keys() {
        let k = |s: &str| Some(s.to_string());
        assert!(stable_triplet(&[k("a"), k("a"), k("a")]));
        assert!(!stable_triplet(&[k("a"), k("a"), k("b")]));
        assert!(!stable_triplet(&[k("a"), None, k("a")]));
        assert!(!stable_triplet(&[k("a"), k("a")]), "少于三次不算");
    }
}

#[cfg(test)]
mod tests {

    /// 回归（2026-11-30）：Election 相位（adaptive=false）**不许**被 A 方案抬 fork。
    #[test]
    fn election_phase_does_not_adapt_fork() {
        // A 方案本来会把它抬到 8
        assert_eq!(super::yield_fork_cap(0, 5000, 4, 32), 8);
        // 相位门关掉后必须回到基础值
        assert_eq!(super::phase_aware_fork_cap(false, 0, 5000, 4, 32), 4);
        // Exploit 相位（adaptive=true）才允许抬
        assert_eq!(super::phase_aware_fork_cap(true, 0, 5000, 4, 32), 8);
        // 连续零边时 A 压到 1；相位门关闭时保持基础值
        assert_eq!(super::yield_fork_cap(2, 0, 4, 32), 2);
        assert_eq!(super::phase_aware_fork_cap(false, 2, 0, 4, 32), 4);
    }


    /// 回归（2026-11-29 用户定稿 A 方案）：墙钟与片数不变，只按边际产出挪 CPU。
    #[test]
    fn yield_fork_cap_ladder() {
        // 还在长边 → 允许吃满 8
        assert_eq!(super::yield_fork_cap(0, 257, 4, 32), 8);
        // 机器核少时不超过核数
        assert_eq!(super::yield_fork_cap(0, 257, 4, 3), 4);
        // 刚变平（单片零边）→ 保持原样，不加速也不减
        assert_eq!(super::yield_fork_cap(1, 0, 4, 32), 4);
        // 连续两片零边 → 压到 2（不压到 1：fork 数近似线性决定稀有 crash 命中率）
        assert_eq!(super::yield_fork_cap(2, 0, 4, 32), 2);
        assert_eq!(super::yield_fork_cap(5, 0, 8, 32), 2);
        // base 已经是 1 时不抬高
        assert_eq!(super::yield_fork_cap(3, 0, 1, 32), 1);
        // 没测到边（首片）→ 保持原样
        assert_eq!(super::yield_fork_cap(0, 0, 4, 32), 4);
    }


    /// 回归（2026-11-24）：stderr 限流是**显式开关**，默认不能悄悄改变行为。
    #[test]
    fn stderr_quiet_is_opt_in() {
        let spec = CampaignSpec {
            id: "0001".into(),
            binary: "/bin/true".into(),
            cwd: std::env::temp_dir(),
            corpus: std::env::temp_dir().join("c"),
            artifact_root: std::env::temp_dir().join("a"),
            log_dir: std::env::temp_dir().join("l"),
            duration: std::time::Duration::from_secs(10),
            slices: 1,
            dictionary: None,
            fork: 0,
            // 默认允许 A 方案；**Election 相位由编排层显式置 false**（资源对等是判决前提）。
            fork_adaptive: true,
            independent_corpus: true,
            max_execs: None,
            rss_limit_mb: None,
            identity: String::new(),
            auto_fork_budget_mb: None,
        };
        std::env::remove_var("FAIO_STDERR_QUIET");
        let a = super::fuzz_argv(&spec);
        assert!(!a.iter().any(|x| x.contains("close_fd_mask")), "默认不得关 stderr");
        std::env::set_var("FAIO_STDERR_QUIET", "1");
        let b = super::fuzz_argv(&spec);
        std::env::remove_var("FAIO_STDERR_QUIET");
        assert!(b.iter().any(|x| x == "-close_fd_mask=2"), "开关打开时必须加：{b:?}");
    }
    /// 回归：UBSan 的报错形态必须被认成崩溃证据。
    ///
    /// 2026-11-20 某 C/C++ 媒体库 v8 实测：`-fno-sanitize-recover=all` 下 UBSan
    /// **退出码就是 1**，而原来的判据 `code != Some(1)` 一刀切排除 exit=1
    /// → 一个 6/6 次稳定复现的 UB 报告被判 `not_reproduced`（误伤）：
    ///   codec_enc.cc:53:29: runtime error: load of value 4294967295,
    ///   which is not a valid value for type 'codec_format'
    /// 回归（2026-11-23 审计 C）：撞 artifact 上限的片必须记饱和（flat_slices）。
    /// 原来上限分支直接 continue/break，plateau 永远不动 → 该槽位永不判饱和。
    /// 回归（2026-11-23 审计）：`list_artifacts` 必须与 `is_crash_evidence` 同口径。
    /// 旧实现只认 crash/leak → 只产出 timeout 的片触发限流却永不进确认块。
    /// 回归（2026-11-23 审计 P8）：确认链**只重放内存安全类 artifact**。
    ///
    /// 之前这条链零测试覆盖：把 timeout/oom 加进 `is_crash_evidence` 后，
    /// 16 个 timeout × 3 次 × 60s = 2880s 静默，直接触发看门狗误杀整轮。
    #[test]
    fn confirm_skips_resource_artifacts() {
        let d = std::env::temp_dir().join(format!("ff_confirm_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let crashes = d.join("crashes");
        std::fs::create_dir_all(&crashes).unwrap();
        for n in ["crash-aaa", "timeout-bbb", "oom-ccc"] {
            std::fs::write(crashes.join(n), b"x").unwrap();
        }
        let spawns = d.join("spawns.txt");
        let fake = d.join("fake_bin.sh");
        std::fs::write(
            &fake,
            format!(
                "#!/bin/sh\nfor a in \"$@\"; do echo \"$a\" >> '{}'; done\n\
                 case \"$1 $2 $3\" in *timeout-*|*oom-*) sleep 30;; esac\n\
                 echo '==1==ERROR: AddressSanitizer: heap-buffer-overflow' >&2\nexit 2\n",
                spawns.display()
            ),
        )
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let started = std::time::Instant::now();
        let report = super::confirm_crash_artifacts_with(
            &fake,
            &crashes,
            1,
            50,
            std::time::Duration::from_secs(1),
            std::time::Duration::from_secs(300),
            std::time::Duration::from_secs(120),
        );
        let suspected = &report.suspected;
        let elapsed = started.elapsed();
        let log = std::fs::read_to_string(&spawns).unwrap_or_default();
        assert!(log.contains("crash-aaa"), "内存安全 artifact 必须重放：{log}");
        assert!(!log.contains("timeout-bbb"), "timeout 不得进重放链：{log}");
        assert!(!log.contains("oom-ccc"), "oom 不得进重放链：{log}");
        assert!(
            elapsed < std::time::Duration::from_secs(5),
            "资源类被跳过时不该等待：{elapsed:?}"
        );
        assert!(
            suspected.iter().any(|s| s.artifact.ends_with("timeout-bbb")),
            "资源类必须进账本（带 reason=resource）"
        );
        assert!(suspected.iter().any(|s| s.reason == "resource"));
        let _ = std::fs::remove_dir_all(&d);
    }

// ================= 崩溃确认：分区 / 等距 / 站点聚类 / 推导上限 =================

    fn mk_artifacts(dir: &Path, names: &[String]) {
        std::fs::create_dir_all(dir).unwrap();
        for n in names {
            std::fs::write(dir.join(n), b"x").unwrap();
        }
    }

    fn fake_bin(dir: &Path, script: &str) -> std::path::PathBuf {
        let p = dir.join("fake_confirm.sh");
        std::fs::write(&p, script).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        p
    }

    /// 2026-11-30 yalantinglibs 实测：2442 个 artifact 同一个站点，旧实现把 256 个
    /// 名额全发出去，10.5% 的探测覆盖率全是同一站点。发现阶段判洪泛后必须**停止**
    /// 为它消耗名额，只留确认所需的 3 次重放。
    #[test]
    fn flood_short_circuits_extra_probes() {
        let d = std::env::temp_dir().join(format!("ff_flood_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let crashes = d.join("crashes");
        let names: Vec<String> = (0..400).map(|i| format!("crash-{i:04}")).collect();
        mk_artifacts(&crashes, &names);
        let log = d.join("spawns.txt");
        let fake = fake_bin(
            &d,
            &format!(
                "#!/bin/sh\nfor a in \"$@\"; do echo \"$a\" >> '{}'; done\n\
                 echo '==1==ERROR: AddressSanitizer: heap-buffer-overflow' >&2\n\
                 echo '    #0 0x1 in __asan_memcpy (/b/h+0x1)' >&2\n\
                 echo '    #1 0x2 in memcpy /usr/include/x/bits/string_fortified.h:29:10' >&2\n\
                 echo '    #2 0x3 in void iguana::detail::from_pb_impl<std::vector<iguana::fixed32_t> >(std::vector<iguana::fixed32_t>&, std::string_view)' >&2\n\
                 exit 2\n",
                log.display()
            ),
        );
        let report = super::confirm_crash_artifacts_with(
            &fake,
            &crashes,
            3,
            50,
            std::time::Duration::from_secs(5),
            std::time::Duration::from_secs(300),
            std::time::Duration::from_secs(120),
        );
        let spawned = std::fs::read_to_string(&log).unwrap_or_default();
        let n_spawn = spawned.lines().filter(|l| !l.trim().is_empty()).count();
        assert!(
            n_spawn <= 64,
            "同站点洪泛不得继续烧探测名额（实际重放 {n_spawn} 次）：{spawned}"
        );
        assert_eq!(report.confirmed.len(), 1, "同站点只留一个代表");
        assert!(
            !report.flooded_kinds.is_empty(),
            "洪泛类别必须记账：{:?}",
            report.flooded_kinds
        );
        assert!(report.flood_skipped >= 300, "跳过数必须可审计：{}", report.flood_skipped);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// 2026-11-30 评审 R3：第二站点藏在尾部时，第一窗口（16/kind）看不到它。
    /// 必须补第二窗口再判洪泛——否则"探不完"被换成"不探了"。
    #[test]
    fn second_site_in_tail_is_still_probed() {
        let d = std::env::temp_dir().join(format!("ff_twosite_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let crashes = d.join("crashes");
        let names: Vec<String> = (0..400).map(|i| format!("crash-{i:04}")).collect();
        mk_artifacts(&crashes, &names);
        let log = d.join("spawns.txt");
        let fake = fake_bin(
            &d,
            &format!(
                "#!/bin/sh\nfor a in \"$@\"; do echo \"$a\" >> '{}'; done\n\
                 echo '==1==ERROR: AddressSanitizer: heap-buffer-overflow' >&2\n\
                 case \"$(basename \"$1\")\" in\n\
                   crash-038*|crash-039*) echo '    #0 0x1 in b /src/tail/b.c:20:5' >&2;;\n\
                   *) echo '    #0 0x1 in a /src/head/a.c:10:5' >&2;;\n\
                 esac\n\
                 exit 2\n",
                log.display()
            ),
        );
        let report = super::confirm_crash_artifacts_with(
            &fake,
            &crashes,
            3,
            50,
            std::time::Duration::from_secs(5),
            std::time::Duration::from_secs(300),
            std::time::Duration::from_secs(120),
        );
        let spawned = std::fs::read_to_string(&log).unwrap_or_default();
        assert!(
            spawned.contains("crash-038") || spawned.contains("crash-039"),
            "尾部第二站点必须被探到（第一窗口 stride=16 只到 0375）：{spawned}"
        );
        assert!(
            report.sites.len() >= 2,
            "两个站点都要进账本：{:?}",
            report.sites
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    /// T1：`leak-*` 不得被 `crash-*` 洪泛结构性饿死（旧实现按文件名前缀取 50，leak 永远排不到）。
    #[test]
    fn cap_does_not_starve_leaks() {
        let d = std::env::temp_dir().join(format!("ff_leak_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let crashes = d.join("crashes");
        let mut names: Vec<String> = (0..60).map(|i| format!("crash-{i:04}")).collect();
        names.extend((0..40).map(|i| format!("leak-{i:04}")));
        mk_artifacts(&crashes, &names);
        let log = d.join("spawns.txt");
        let fake = fake_bin(
            &d,
            &format!(
                "#!/bin/sh\nfor a in \"$@\"; do echo \"$a\" >> '{}'; done\n\
                 echo '==1==ERROR: AddressSanitizer: heap-buffer-overflow' >&2\n\
                 echo '    #0 0x1 in f /src/src/a.c:10:5' >&2\nexit 2\n",
                log.display()
            ),
        );
        let report = super::confirm_crash_artifacts_with(
            &fake,
            &crashes,
            3,
            50,
            std::time::Duration::from_secs(2),
            std::time::Duration::from_secs(300),
            std::time::Duration::from_secs(120),
        );
        let spawned = std::fs::read_to_string(&log).unwrap_or_default();
        assert!(spawned.contains("leak-"), "leak 必须被探测：{spawned}");
        assert!(
            report.confirmed.iter().any(|p| p.to_string_lossy().contains("leak-")),
            "至少一个 leak 必须被确认：{:?}",
            report.confirmed
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    /// T2：等距覆盖必须触及尾部站点（旧的前缀策略只覆盖前 cap 个，尾部站点永远看不到）。
    #[test]
    fn stride_covers_tail_site() {
        let d = std::env::temp_dir().join(format!("ff_tail_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let crashes = d.join("crashes");
        // 150 个 aaa（站点 A）+ 50 个 zzz（站点 B）；排序后 B 全在尾部。
        let mut names: Vec<String> = (0..150).map(|i| format!("crash-aaa-{i:04}")).collect();
        names.extend((0..50).map(|i| format!("crash-zzz-{i:04}")));
        mk_artifacts(&crashes, &names);
        let fake = fake_bin(
            &d,
            "#!/bin/sh\ncase \"$1\" in\n  *zzz*) echo '==1==ERROR: AddressSanitizer: heap-buffer-overflow' >&2; \
             echo '    #0 0x1 in f /src/src/b.c:20:5' >&2 ;;\n  *) echo '==1==ERROR: AddressSanitizer: heap-buffer-overflow' >&2; \
             echo '    #0 0x1 in f /src/src/a.c:10:5' >&2 ;;\nesac\nexit 2\n",
        );
        let report = super::confirm_crash_artifacts_with(
            &fake,
            &crashes,
            3,
            60,
            std::time::Duration::from_secs(2),
            std::time::Duration::from_secs(300),
            std::time::Duration::from_secs(120),
        );
        let sites: Vec<&str> = report.sites.iter().map(|(s, _, _)| s.as_str()).collect();
        assert!(
            sites.iter().any(|s| s.contains("b.c:20")),
            "尾部站点必须被探测到：{sites:?}"
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    /// T3：同站点去重——100 个同站点样本的重放次数应约等于探测配额+tries，而不是 300。
    #[test]
    fn site_dedup_bounds_replays() {
        let d = std::env::temp_dir().join(format!("ff_dedup_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let crashes = d.join("crashes");
        let names: Vec<String> = (0..100).map(|i| format!("crash-{i:04}")).collect();
        mk_artifacts(&crashes, &names);
        let log = d.join("spawns.txt");
        let fake = fake_bin(
            &d,
            &format!(
                "#!/bin/sh\nfor a in \"$@\"; do echo \"$a\" >> '{}'; done\n\
                 echo '==1==ERROR: AddressSanitizer: heap-buffer-overflow' >&2\n\
                 echo '    #0 0x1 in f /src/src/a.c:10:5' >&2\nexit 2\n",
                log.display()
            ),
        );
        let report = super::confirm_crash_artifacts_with(
            &fake,
            &crashes,
            3,
            40,
            std::time::Duration::from_secs(2),
            std::time::Duration::from_secs(300),
            std::time::Duration::from_secs(120),
        );
        let spawns = std::fs::read_to_string(&log).unwrap_or_default().lines().count();
        assert_eq!(report.confirmed.len(), 1, "同一站点只该确认 1 个代表");
        // 40（探测配额）+ 3（确认 tries）+ 2（**3/3 稳定性检查**：首放已在探测里，
        // 只补 2 次；同指纹走缓存，100 个同站点样本也只付这一次）。
        assert!(
            spawns <= 40 + 3 + 2,
            "同站点去重失败：重放 {spawns} 次（应是探测配额 + tries + 稳定性 2 次）"
        );
        assert!(
            report.suspected.iter().any(|s| s.reason == "same_site"),
            "同站点其余样本必须带 reason=same_site 可见"
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    /// T4：预算必须在每次重放前检查——单个慢样本不得把整轮确认掐死。
    #[test]
    fn budget_checked_inside_tries() {
        let d = std::env::temp_dir().join(format!("ff_budget_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let crashes = d.join("crashes");
        mk_artifacts(&crashes, &["crash-slow".to_string(), "crash-fast".to_string()]);
        let fake = fake_bin(
            &d,
            "#!/bin/sh\ncase \"$1\" in\n  *slow*) sleep 3; echo '==1==ERROR: AddressSanitizer: heap-buffer-overflow' >&2; \
             echo '    #0 0x1 in f /src/src/a.c:10:5' >&2 ;;\n  *) echo '==1==ERROR: AddressSanitizer: heap-buffer-overflow' >&2; \
             echo '    #0 0x1 in f /src/src/a.c:10:5' >&2 ;;\nesac\nexit 2\n",
        );
        let started = std::time::Instant::now();
        let report = super::confirm_crash_artifacts_with(
            &fake,
            &crashes,
            3,
            10,
            std::time::Duration::from_secs(10),
            std::time::Duration::from_secs(1),
            std::time::Duration::from_secs(120),
        );
        let elapsed = started.elapsed();
        assert!(elapsed.as_secs() < 8, "预算未生效，耗时 {elapsed:?}");
        assert!(
            report
                .suspected
                .iter()
                .any(|s| s.reason == "budget" || s.reason == "not_probed"),
            "预算耗尽必须带 reason 记账：{:?}",
            report.suspected.iter().map(|s| s.reason).collect::<Vec<_>>()
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    /// T5：账本条目必须带 site/reason，且 probe_coverage 可解释。
    #[test]
    fn unverified_keeps_site_and_reason() {
        let d = std::env::temp_dir().join(format!("ff_ledger_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let crashes = d.join("crashes");
        let mut names: Vec<String> = (0..80).map(|i| format!("crash-{i:04}")).collect();
        names.push("oom-res".to_string());
        names.push("timeout-res".to_string());
        mk_artifacts(&crashes, &names);
        let fake = fake_bin(
            &d,
            "#!/bin/sh\ncase \"$1\" in\n  *oom*|*timeout*) sleep 5 ;;\nesac\n\
             echo '==1==ERROR: AddressSanitizer: heap-buffer-overflow' >&2\n\
             echo '    #0 0x1 in f /src/src/a.c:10:5' >&2\nexit 2\n",
        );
        let report = super::confirm_crash_artifacts_with(
            &fake,
            &crashes,
            3,
            5,
            std::time::Duration::from_secs(2),
            std::time::Duration::from_secs(1),
            std::time::Duration::from_secs(120),
        );
        assert!(!report.suspected.is_empty());
        for s in &report.suspected {
            assert!(!s.reason.is_empty(), "每条都必须有 reason");
        }
        assert!(report.suspected.iter().any(|s| s.reason == "resource"));
        assert!(report.probe_coverage > 0.0 && report.probe_coverage <= 1.0);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// T6：等距覆盖纯函数：首尾都含、无重复、单调；k>=n 退化为全量。
    #[test]
    fn stride_indices_is_covering_and_deterministic() {
        let v = super::stride_indices(415, 50);
        assert_eq!(v.len(), 50);
        assert_eq!(v[0], 0);
        assert!(v.last().copied().unwrap_or(0) >= 400, "必须覆盖尾部：{v:?}");
        assert!(v.windows(2).all(|w| w[0] < w[1]), "必须单调：{v:?}");
        assert_eq!(super::stride_indices(3, 50), vec![0, 1, 2]);
        assert!(super::stride_indices(0, 10).is_empty());
    }

    /// T7：LeakSanitizer / MSan / TSan 也是硬证据（旧白名单缺失会导致真崩溃被判 Clean）。
    #[test]
    fn leak_sanitizer_counts_as_evidence() {
        assert!(super::sanitizer_evidence(
            "==1==ERROR: LeakSanitizer: detected memory leaks"
        ));
        assert!(super::sanitizer_evidence("ERROR: MemorySanitizer: use-of-uninitialized-value"));
        assert!(super::sanitizer_evidence("ERROR: ThreadSanitizer: data race"));
    }

    /// 推导上限：300s / 3 次 / 0.19s → 夹到硬上限 256（不是硬编码 50）。
    #[test]
    fn derived_cap_follows_budget_not_a_constant() {
        let cap = super::derived_cap(std::time::Duration::from_secs(300), 3, 0.19, 256);
        assert_eq!(cap, 256);
        let small = super::derived_cap(std::time::Duration::from_secs(30), 3, 1.0, 256);
        assert!(small >= 3 && small <= 30);
    }

    #[test]
    fn list_artifacts_matches_evidence_predicate() {
        let d = std::env::temp_dir().join(format!("ff_list_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        for n in ["crash-a", "leak-b", "timeout-c", "oom-d", "slow-unit-e", "other-f"] {
            std::fs::write(d.join(n), b"x").unwrap();
        }
        let got: Vec<String> = super::list_artifacts(&d)
            .iter()
            .map(|p| p.file_name().unwrap().to_string_lossy().into_owned())
            .collect();
        assert!(got.contains(&"crash-a".to_string()), "{got:?}");
        assert!(got.contains(&"timeout-c".to_string()), "timeout 必须算证据：{got:?}");
        assert!(got.contains(&"oom-d".to_string()), "oom 必须算证据：{got:?}");
        assert!(!got.contains(&"slow-unit-e".to_string()), "慢输入不算崩溃证据：{got:?}");
        assert!(!got.contains(&"other-f".to_string()), "{got:?}");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn capped_slice_counts_as_flat() {
        let d = std::env::temp_dir().join(format!("ff_cap_{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let corpus = d.join("corpus");
        let arts = d.join("crashes");
        std::fs::create_dir_all(&corpus).unwrap();
        std::fs::create_dir_all(&arts).unwrap();
        let mut p = Plateau::default();
        let before = p.flat_slices;
        super::account_capped_slice(&corpus, &arts, &mut p, 0);
        assert_eq!(p.flat_slices, before + 1, "撞上限的片必须记一次 flat");
        assert!(p.rate_flat >= 1, "速率也必须记平");
        // **语料仍在长时不得记零增长**（否则 reached 会误停槽位）
        let mut p2 = Plateau::default();
        super::account_capped_slice(&corpus, &arts, &mut p2, 7);
        assert_eq!(p2.flat_slices, 0, "语料有增长就不能记 flat：{p2:?}");
        assert!(!p2.reached, "有增长时不得判饱和");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn sanitizer_evidence_detects_ubsan_exit1() {
        let ubsan = "\
/home/x/src/libheif/api/libheif/heif_encoding.cc:53:29: runtime error: \
load of value 4294967295, which is not a valid value for type 'heif_compression_format'\n\
SUMMARY: UndefinedBehaviorSanitizer: undefined-behavior /home/x/src/libheif/api/libheif/heif_encoding.cc:53:29 in \n";
        assert!(sanitizer_evidence(ubsan), "UBSan 报告必须被认成崩溃证据");

        // ASan 形态
        assert!(sanitizer_evidence("==123==ERROR: AddressSanitizer: heap-buffer-overflow"));
        // assert 形态
        assert!(sanitizer_evidence("harness: file.c:12: Assertion `x` failed."));

        // 纯 harness 自己 exit(1)、无 sanitizer 文本 → 不算崩溃
        assert!(!sanitizer_evidence("something went wrong\n"), "无 sanitizer 证据不能算崩");
        assert!(!sanitizer_evidence(""));
    }

    /// 回归：稳定复现的崩溃必须判 Confirmed。
    ///
    /// 这条正是本轮 P0 的病根——原来用未归一化的 `==PID== ERROR:` 当栈顶，
    /// 三次重放的 pid 不同 → uniq=3 → 恒判 Flaky → crashes 恒空
    /// （2026-11-19 评审抓到）。归一化后 uniq=1。
    #[test]
    fn verdict_confirms_stable_crash_after_pid_normalization() {
        // **必须喂原始行**：上一版三个串完全相同且已归一化，
        // normalize_top 即使退化成恒等函数也照样通过（评审 R2 指出）。
        let raw = [
            "==10567== ERROR: libFuzzer: deadly signal",
            "==10571== ERROR: libFuzzer: deadly signal",
            "==10575== ERROR: libFuzzer: deadly signal",
        ];
        let tops: Vec<String> = raw
            .iter()
            .map(|s| faio_core::fuzzlog::normalize_top(Some(s)))
            .collect();
        let uniq: std::collections::BTreeSet<&String> = tops.iter().collect();
        let raw_owned: Vec<String> = raw.iter().map(|s| s.to_string()).collect();
        let raw_uniq: std::collections::BTreeSet<&String> = raw_owned.iter().collect();
        assert_eq!(raw_uniq.len(), 3, "原始行因 PID 不同应当有 3 种（这是回归的根源）");
        assert_eq!(uniq.len(), 1, "归一化后应当只剩一种栈顶");
        let v = verdict_from_hits(3, 0, uniq.len(), 3, tops.first().cloned());
        assert!(matches!(v, CrashVerdict::Confirmed { .. }), "稳定复现必须 Confirmed，实际 {v:?}");
    }

    #[test]
    fn verdict_marks_unreproduced_and_flaky() {
        assert_eq!(verdict_from_hits(0, 0, 0, 3, None), CrashVerdict::NotReproduced);
        // 只崩 1/3：不稳定，既不算确认也不算"不复现"
        assert!(matches!(verdict_from_hits(1, 0, 1, 3, None), CrashVerdict::Flaky));
        // 崩 3/3 但栈顶不一致：判 Flaky
        assert!(matches!(verdict_from_hits(3, 0, 3, 3, None), CrashVerdict::Flaky));
    }

    use super::*;
    use std::io::Write;
    use std::os::unix::fs::PermissionsExt;

    fn script(dir: &Path, name: &str, body: &str) -> PathBuf {
        std::fs::create_dir_all(dir).expect("dir");
        let p = dir.join(name);
        let mut f = std::fs::File::create(&p).expect("create");
        f.write_all(body.as_bytes()).expect("write");
        drop(f);
        let mut perm = std::fs::metadata(&p).expect("meta").permissions();
        perm.set_mode(0o755);
        std::fs::set_permissions(&p, perm).expect("chmod");
        p
    }

    fn base(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("ff-campaign-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).expect("base");
        d
    }

    /// 一片新增一个语料，之后不再增长 → 第 3 片判定 plateau。
    const GOOD: &str = r##"#!/bin/bash
corpus="${@: -1}"
mkdir -p "$corpus"
n=$(ls "$corpus" | wc -l)
if [ "$n" -lt 1 ]; then echo x > "$corpus/seed_1"; fi
echo "#1	DONE	cov: 42 ft: 90 corp: 1/4b exec/s: 100"
echo "Done 1000 runs in 1 second(s)"
echo "stat::number_of_executed_units: 1000"
echo "stat::peak_rss_mb: 120"
exit 0
"##;

    const BAD: &str = r##"#!/bin/bash
echo "thread '<unnamed>' (7) panicked at /home/wlk/fuzz/harness_0002.rs:12:5:"
echo "cannot remove a char from the end of a string"
echo "== ERROR: libFuzzer: deadly signal"
exit 77
"##;

    fn spec(binary: PathBuf, base: &Path, id: &str, slices: u32) -> CampaignSpec {
        CampaignSpec::new(
            id,
            binary,
            base,
            base.join(format!("corpus_{id}")),
            base.join(format!("artifacts_{id}")),
        )
        .duration(Duration::from_secs(1))
        .slices(slices)
        .log_dir(base.join(format!("logs_{id}")))
    }

    #[tokio::test]
    async fn crashed_campaign_does_not_stop_the_others() {
        let dir = base("isolate");
        let good = script(&dir, "good.sh", GOOD);
        let bad = script(&dir, "bad.sh", BAD);
        let specs = vec![
            spec(good, &dir, "0001", 2),
            spec(bad, &dir, "0002", 2),
        ];
        let out = run_campaign_set(specs).await.expect("set");
        assert_eq!(out.len(), 2);

        let a = &out[0];
        assert_eq!(a.id, "0001");
        assert_eq!(a.status, CampaignStatus::Measured, "{a:?}");
        assert_eq!(a.execs, 2000, "两片各 1000: {a:?}");
        assert_eq!(a.coverage, Some(42));
        assert_eq!(a.features, Some(90));
        assert!(a.peak_rss_kb >= 120 * 1024);

        let b = &out[1];
        assert_eq!(b.id, "0002");
        assert_eq!(b.status, CampaignStatus::Aborted, "崩溃路必须标 Aborted: {b:?}");
        assert_eq!(b.exit_code, Some(77));
        assert_eq!(b.coverage, None, "崩溃早退：覆盖是未测量，不是 0");
        assert!(
            b.panic_at.as_deref().unwrap_or("").ends_with("harness_0002.rs:12:5"),
            "panic 位置要能拿到: {:?}",
            b.panic_at
        );
    }

    /// 回归（2026-11-21 实测）：libFuzzer 非 fork 模式遇 crash 立刻退出，
    /// 一片 148s 只用了 20~40s。必须**在同一片内续跑**，把剩余时间用完。
    /// 回归（2026-11-22 审计 P0-1）：重放机制自身失败时，**不能**判成"没复现"。
    ///
    /// 原来 spawn 失败/超时都被压成"这次没崩"，3 次全失败 → NotReproduced →
    /// 真崩溃被静默丢弃（评审实测 277 个 artifact 全判不复现）。
    #[test]
    fn inconclusive_replay_is_not_reproduced() {
        // 三次都跑不起来：既不能确认，也不能说"不复现"
        assert_eq!(
            verdict_from_hits(0, 3, 0, 3, None),
            CrashVerdict::Unverified,
            "spawn/超时 全部失败时必须 Unverified"
        );
        // 真跑完 3 次都没崩：这才是 NotReproduced
        assert_eq!(verdict_from_hits(0, 0, 0, 3, None), CrashVerdict::NotReproduced);
        // 有一次崩、两次没跑起来：**不能**判 Flaky（那会抹掉唯一一次证据），
        // 也不能判 Confirmed（环境不稳）→ Unverified，交给人复核
        assert!(matches!(
            verdict_from_hits(1, 2, 1, 3, None),
            CrashVerdict::Unverified
        ));
    }

    /// 回归：语料目录读失败必须是 `None`，不能是 0（否则 plateau 误判饱和、提前停火）。
    #[test]
    fn count_files_distinguishes_empty_from_unreadable() {
        let dir = std::env::temp_dir().join(format!("ffcount_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        assert_eq!(count_files(&dir), Some(0), "空目录 = 0 个文件");
        std::fs::write(dir.join("a"), b"x").unwrap();
        assert_eq!(count_files(&dir), Some(1));
        let missing = dir.join("不存在");
        assert_eq!(count_files(&missing), None, "读不到必须是 None，不是 0");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 回归（2026-11-23 专家评审）：热语料必须收敛到 cap，其余进 corpus_cold
    /// （不删除、带 manifest、保留的是小文件）。
    #[test]
    fn hot_corpus_condenses_to_cap_without_losing_files() {
        let d = std::env::temp_dir().join(format!("ff_hot_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let corpus = d.join("corpus");
        std::fs::create_dir_all(&corpus).unwrap();
        for i in 0..40u32 {
            std::fs::write(corpus.join(format!("f{i:02}")), vec![0u8; (i as usize + 1) * 10]).unwrap();
        }
        let moved = condense_hot_corpus(&corpus, 10);
        assert_eq!(moved, 30, "40 份留 10 份，应挪走 30");
        let hot = std::fs::read_dir(&corpus).unwrap().count();
        assert_eq!(hot, 10, "热语料必须正好 cap 份");
        let cold = corpus.with_extension("cold");
        let cold_files = std::fs::read_dir(&cold)
            .unwrap()
            .filter(|e| e.as_ref().map(|x| x.path().is_file()).unwrap_or(false))
            .count();
        assert_eq!(cold_files, 31, "冷存 30 份 + manifest.json");
        assert!(cold.join("manifest.json").is_file(), "必须有 manifest");
        // 保留的必须是最小的 10 份
        for i in 0..10u32 {
            assert!(corpus.join(format!("f{i:02}")).exists(), "f{i:02} 应留在热语料");
        }
        // 幂等：已经 ≤ cap 时不再动
        assert_eq!(condense_hot_corpus(&corpus, 10), 0);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// 回归（2026-11-22 吞吐修复）：慢输入必须被**移出**热语料（不是删除）。
    #[test]
    fn slow_inputs_are_parked_not_deleted() {
        let d = std::env::temp_dir().join(format!("ff_park_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let corpus = d.join("corpus");
        let arts = d.join("crashes");
        std::fs::create_dir_all(&corpus).unwrap();
        std::fs::create_dir_all(&arts).unwrap();
        let slow = b"SLOW-INPUT-BYTES";
        let keep = b"normal";
        std::fs::write(arts.join("slow-unit-abc"), slow).unwrap();
        std::fs::write(corpus.join("hash_slow"), slow).unwrap();
        std::fs::write(corpus.join("hash_fast"), keep).unwrap();

        let moved = park_slow_inputs(&corpus, &arts);
        assert_eq!(moved, 1, "只应挪走那条慢输入");
        assert!(!corpus.join("hash_slow").exists(), "慢输入必须离开热语料");
        assert!(
            corpus.with_extension("slow").join("hash_slow").exists(),
            "慢输入必须保留在 corpus_slow/（不许删）"
        );
        assert!(corpus.join("hash_fast").exists(), "其它语料不许动");
        // 幂等：再跑一次没有可挪的
        assert_eq!(park_slow_inputs(&corpus, &arts), 0);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// 回归（2026-11-22 体检）：资源类 artifact 必须算证据。
    /// 原来只认 `crash-` / `leak-`，`timeout-` / `oom-` 被整条链路无视。
    #[test]
    fn resource_artifacts_are_evidence() {
        use ArtifactKind::*;
        assert_eq!(artifact_kind("crash-abc"), Crash);
        assert_eq!(artifact_kind("leak-abc"), Leak);
        assert_eq!(artifact_kind("timeout-abc"), Timeout);
        assert_eq!(artifact_kind("oom-abc"), Oom);
        assert_eq!(artifact_kind("slow-unit-abc"), SlowUnit);
        assert_eq!(artifact_kind("seed_1"), SeedCrash);
        assert_eq!(artifact_kind("something"), Other);
        // 证据口径：崩溃 + 泄漏 + 超时 + OOM
        for n in ["crash-x", "leak-x", "timeout-x", "oom-x"] {
            assert!(is_crash_evidence(n), "{n} 必须算证据");
        }
        // 慢输入不算崩溃证据（走单独的 slow-unit 通道）
        // 慢输入不算崩溃证据（走单独的 slow-unit 通道）
        assert!(!is_crash_evidence("slow-unit-x"));
        // 种子自崩**算**证据（种子语料自己就能崩 = 真实崩溃，责任交给 triage）
        assert!(is_crash_evidence("seed_1"));
    }

    #[tokio::test]
    async fn crash_early_restarts_same_slice() {
        let dir = base("restart");
        // 脚本：每次运行写一个 artifact、打一行统计、以 1 退出（模拟 crash 早退）
        // 计数文件用绝对路径写死：脚本运行时的 cwd/env 不可控。
        let counter = dir.join("count");
        let body = format!(
            r##"#!/bin/bash
prefix=""
for a in "$@"; do case "$a" in -artifact_prefix=*) prefix="${{a#-artifact_prefix=}}";; esac; done
[ -n "$prefix" ] && mkdir -p "$prefix" && touch "$prefix/crash-$$"
echo run >> "{}"
echo "stat::number_of_executed_units: 10"
exit 1
"##,
            counter.display()
        );
        let path = script(&dir, "crashy.sh", &body);
        let mut s = spec(path, &dir, "0007", 1);
        s.duration = Duration::from_secs(5);
        s.slices = 1;
        let out = run_campaign_set(vec![s]).await.expect("set");
        let o = &out[0];
        let runs = std::fs::read_to_string(dir.join("count"))
            .unwrap_or_default()
            .lines()
            .count();
        assert!(
            runs >= 2,
            "崩溃早退必须续跑同一片（实际只跑了 {runs} 次）: {o:?}"
        );
        assert_eq!(o.slices_run, 1, "续跑不增加切片数: {o:?}");

    }

    /// 只产出 `oom-`/`timeout-` 的轮次**不得**判 Aborted。
    ///
    /// 这条分支（`ProcessKind::Exited(code)` → `evidence > 0` → Measured/continue）
    /// 被"把 flood 当证据"的改动破过两次：`flood` 只数 crash/leak，用它判
    /// "抓到东西了吗"，只产出资源型产物的轮次会直接进 `Aborted; break`。
    /// 字符串级测试守不住分支结构，所以这里造一个真的只产 `oom-` 的靶跑端到端。
    /// 站点聚类必须能分开 Rust panic 的两个行号：否则 `sites` 塌成一条，
    /// 第二组只进 same_site，永远不会被确认。
    #[test]
    fn site_key_separates_rust_panic_lines() {
        let a = "thread '<unnamed>' panicked at fuzz_targets/harness_0004.rs:150:17:\nassertion `left == right` failed: x\n";
        let b = "thread '<unnamed>' panicked at fuzz_targets/harness_0004.rs:208:9:\nindex out of bounds: the len is 0\n";
        let ka = site_key(a).expect("site a");
        let kb = site_key(b).expect("site b");
        assert!(ka.ends_with("harness_0004.rs:150"), "{ka}");
        assert!(kb.ends_with("harness_0004.rs:208"), "{kb}");
        assert_ne!(ka, kb, "两个站点不能被并成一组");
    }

    #[tokio::test]
    async fn oom_only_exit_is_measured_not_aborted() {
        let dir = base("oom-only");
        let body = r##"#!/bin/bash
prefix=""
for a in "$@"; do case "$a" in -artifact_prefix=*) prefix="${a#-artifact_prefix=}";; esac; done
[ -n "$prefix" ] && mkdir -p "$prefix" && touch "$prefix/oom-$$"
echo "stat::number_of_executed_units: 10"
echo "stat::average_exec_per_sec: 5"
echo "SUMMARY: libFuzzer: out-of-memory"
exit 71
"##;
        let path = script(&dir, "oom.sh", body);
        let mut s = spec(path, &dir, "0008", 1);
        s.duration = Duration::from_secs(1);
        s.slices = 1;
        let out = run_campaign_set(vec![s]).await.expect("set");
        let o = &out[0];
        assert_ne!(
            o.status,
            CampaignStatus::Aborted,
            "只产 oom- 的轮次不能判 Aborted（资源类证据被丢了）: {o:?}"
        );
        assert!(o.execs > 0, "统计行必须被读到: {o:?}");
    }

    #[tokio::test]
    async fn corpus_stops_growing_triggers_plateau() {
        let dir = base("plateau");
        let good = script(&dir, "good.sh", GOOD);
        let mut s = spec(good, &dir, "0003", 6);
        // 脚本每片只可能新增 1 个文件，第 1 片后不再增长。
        // 2026-11-30：边际判据前移到片 1 结束（floor=2 / 25%），所以第 2 片收敛。
        s.duration = Duration::from_secs(1);
        let out = run_campaign_set(vec![s]).await.expect("set");
        let o = &out[0];
        assert!(o.plateau.reached, "{o:?}");
        assert_eq!(o.slices_run, 2);
        assert_eq!(o.new_units, 1);
    }

    const BARRIER: &str = r##"#!/bin/bash
corpus="${@: -1}"
mkdir -p "$corpus"
mkdir -p "$BARRIER"
touch "$BARRIER/$$"
seen=0
for i in $(seq 1 100); do
  n=$(ls "$BARRIER" | grep -c '^[0-9]')
  if [ "$n" -ge 3 ]; then seen=1; break; fi
  sleep 0.05
done
echo "$seen" > "$BARRIER/result_$$"
echo "#1	DONE	cov: 7 ft: 7 corp: 1/4b exec/s: 10"
echo "Done 10 runs in 1 second(s)"
exit 0
"##;

    #[tokio::test]
    async fn three_campaigns_really_run_concurrently() {
        let dir = base("barrier");
        let bin = script(&dir, "barrier.sh", BARRIER);
        let barrier = dir.join("barrier");
        // run_command 继承父进程环境，三个子脚本用 $BARRIER 互相报到
        std::env::set_var("BARRIER", &barrier);
        let mut launched = Vec::new();
        for id in ["0011", "0012", "0013"] {
            let mut s = spec(bin.clone(), &dir, id, 1);
            s.duration = Duration::from_secs(1);
            launched.push(s);
        }
        let out = run_campaign_set(launched).await.expect("set");
        assert_eq!(out.len(), 3);
        for o in &out {
            assert_eq!(o.status, CampaignStatus::Measured, "{o:?}");
        }
        let results: Vec<String> = std::fs::read_dir(&barrier)
            .expect("barrier")
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().starts_with("result_"))
            .filter_map(|e| std::fs::read_to_string(e.path()).ok())
            .map(|s| s.trim().to_string())
            .collect();
        assert_eq!(results.len(), 3, "三个进程都该留下结果: {results:?}");
        assert!(
            results.iter().all(|r| r == "1"),
            "三个 campaign 必须同时在跑（barrier 未同时到达）: {results:?}"
        );
    }

    #[tokio::test]
    async fn over_cap_is_rejected() {
        let dir = base("cap");
        let good = script(&dir, "good.sh", GOOD);
        let specs = (0..13)
            .map(|i| spec(good.clone(), &dir, &format!("{i:04}"), 1))
            .collect();
        let err = run_campaign_set(specs).await.expect_err("应拒绝");
        assert!(err.to_string().contains("硬上限"), "{err}");
    }

    #[tokio::test]
    async fn snapshot_corpus_copies_each_file() {
        let dir = base("snap");
        let src = dir.join("base");
        std::fs::create_dir_all(&src).expect("src");
        std::fs::write(src.join("a"), "1").expect("a");
        std::fs::write(src.join("b"), "2").expect("b");
        let dst = dir.join("copy");
        let n = snapshot_corpus(&src, &dst).expect("snapshot");
        assert_eq!(n, 2);
        assert!(dst.join("a").is_file() && dst.join("b").is_file());
        // 再快照一次不重复复制
        assert_eq!(snapshot_corpus(&src, &dst).expect("again"), 0);
    }

    #[test]
    fn panic_location_is_extracted() {
        let text = "thread '<unnamed>' (7) panicked at /tmp/x/harness_0001.rs:12:5:\ncannot remove\n";
        assert_eq!(parse_panic(text).as_deref(), Some("/tmp/x/harness_0001.rs:12:5"));
        assert_eq!(parse_panic("nothing here"), None);
    }

    /// 崩溃/资源证据计数（2026-11-22 口径：crash/leak/timeout/oom 都算，
    /// slow-unit 不算 —— 它是性能信号，走单独通道）。
    #[test]
    fn crash_artifacts_count_includes_resource_evidence() {
        let d = std::env::temp_dir().join(format!("ff_crashcnt_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        for n in ["crash-a", "crash-b", "leak-c", "timeout-d", "slow-unit-e", "oom-f"] {
            std::fs::write(d.join(n), b"x").unwrap();
        }
        // crash(2) + leak(1) + timeout(1) + oom(1) = 5；slow-unit 不算。
        assert_eq!(crash_artifacts_in(&d), 5);
        let _ = std::fs::remove_dir_all(&d);
        // 目录不存在 → 0
        assert_eq!(crash_artifacts_in(std::path::Path::new("/nonexistent/x")), 0);
    }

    #[test]
    fn timeout_exit_with_stats_still_counts() {
        // 真实样本（readline r1 slice_0.stderr 尾部）
        let real = "SUMMARY: libFuzzer: timeout\nstat::number_of_executed_units: 153340\nstat::average_exec_per_sec: 1762\n";
        assert!(timeout_exit_is_measurable(real, 153340));
        // 没跑起来就崩的（0 execs）不算
        assert!(!timeout_exit_is_measurable("SUMMARY: libFuzzer: timeout\n", 0));
        // 真的内存错误（无 stat）也不算
        assert!(!timeout_exit_is_measurable(
            "==ERROR: AddressSanitizer: heap-buffer-overflow",
            12345
        ));
    }

    #[test]
    fn default_campaign_argv_has_no_fork_and_corpus_last() {
        let mut spec = CampaignSpec::new(
            "0001",
            "/bin/fuzz",
            "/work/fuzz",
            "/work/fuzzer/corpus",
            "/work/fuzzer/crashes",
        )
        .duration(Duration::from_secs(30));
        spec.dictionary = Some(PathBuf::from("/work/tokens.dict"));

        let argv = fuzz_argv(&spec);
        // 契约（2026-11-13 起）：单输入超时**必须**显式给出。此前从未传 `-timeout`，
        // libFuzzer 默认 1200s > 片长，`timeout-*` artifact 一次都没产出过。
        // 30s 片的默认值 = 片长本身（短片不单独判超时）。
        assert_eq!(
            argv,
            vec![
                "-max_total_time=30".to_string(),
                "-print_final_stats=1".to_string(),
                "-artifact_prefix=/work/fuzzer/crashes/".to_string(),
                "-timeout=30".to_string(),
                // 2026-11-30（R4）：rss 上限永远下发，None 时兜底 max(预算/fork,1024)
                "-rss_limit_mb=1024".to_string(),
                "-dict=/work/tokens.dict".to_string(),
                // 2026-11-22：比较反馈默认开（FAIO_VALUE_PROFILE=0 可回退）
                "-use_value_profile=1".to_string(),
                // 2026-11-16 起：超时/OOM 不再中断整片（一个病态输入不该作废几十万次执行）
                // 说明：detect_stack_use_after_return 通过 ASAN_OPTIONS 下发（见 executor）
                "-ignore_timeouts=1".to_string(),
                // 2026-11-30（R2）：OOM 不再忽略，否则 `oom-` artifact 永不落盘
                "-ignore_ooms=0".to_string(),
                "/work/fuzzer/corpus".to_string(),
            ],
            "默认 argv 必须与今天的执行路径逐字节一致"
        );
        assert_eq!(argv.last().map(String::as_str), Some("/work/fuzzer/corpus"));
    }

    /// 只有全局共享 corpus 层才允许 -fork；N>1 才追加。
    #[test]
    fn fork_is_decided_by_n_alone_after_bprime() {
        let base = CampaignSpec::new(
            "0001",
            "/bin/fuzz",
            "/work/fuzz",
            "/work/lane/corpus",
            "/work/lane/crashes",
        )
        .duration(Duration::from_secs(30));

        // B'（2026-11-24）：fork 与"语料是否共享"解耦 —— 独立 corpus 的 lane 只要
        // N>1 就必须拿到 `-fork`（旧实现这里静默退化，是 B' 的 blocker）。
        let mut forked = base.clone();
        forked.fork = 8;
        let argv = fuzz_argv(&forked);
        assert!(argv.contains(&"-fork=8".to_string()), "独立 corpus 也必须 fork: {argv:?}");
        assert!(argv.contains(&"-ignore_crashes=1000".to_string()), "{argv:?}");
        assert_eq!(argv.last().map(String::as_str), Some("/work/lane/corpus"));

        // N≤1 时绝不追加（单进程路径保持原样）。
        let mut single = base.clone();
        single.fork = 1;
        assert!(!fuzz_argv(&single).iter().any(|a| a.starts_with("-fork")));

        // N=1 / N=0 是关闭，不是 -fork=1。
        for n in [0u32, 1] {
            let off = base.clone().shared_global(n);
            assert!(
                !fuzz_argv(&off).iter().any(|a| a.starts_with("-fork")),
                "fork={n} 必须解释为关闭: {:?}",
                fuzz_argv(&off)
            );
        }
    }

    /// SP 的 execs 上限落成 -runs=N；0 不写（避免 libFuzzer 把 0 当"跑 0 次"之外的含义）。
    #[test]
    fn max_execs_becomes_runs_flag() {
        let spec = CampaignSpec::new(
            "0002",
            "/bin/fuzz",
            "/work/fuzz",
            "/work/sp/corpus",
            "/work/sp/crashes",
        )
        .max_execs(123_456);
        let argv = fuzz_argv(&spec);
        assert!(argv.contains(&"-runs=123456".to_string()), "{argv:?}");

        let zero = CampaignSpec::new(
            "0003",
            "/bin/fuzz",
            "/work/fuzz",
            "/work/sp/corpus",
            "/work/sp/crashes",
        )
        .max_execs(0);
        assert!(!fuzz_argv(&zero).iter().any(|a| a.starts_with("-runs=")));
    }

    /// 显式独立 corpus 的 builder 必须清掉 fork，防止上游把全局模式复制给 SP。
    #[test]
    fn independent_builder_keeps_fork() {
        let spec = CampaignSpec::new(
            "0004",
            "/bin/fuzz",
            "/work/fuzz",
            "/work/sp/corpus",
            "/work/sp/crashes",
        )
        .shared_global(8)
        .independent();
        // B'：independent() 只声明语料独立，不再清零 fork 请求，argv 也必须带上。
        assert_eq!(spec.fork, 8);
        assert!(spec.independent_corpus);
        assert!(fuzz_argv(&spec).iter().any(|a| a == "-fork=8"));
    }
    /// 全局 fork 层必须忽略已知 crash 继续跑；SP 层绝不能带 ignore_*。
    #[test]
    fn global_fork_argv_ignores_crashes() {
        let global = CampaignSpec::new(
            "0001",
            "/bin/fuzz",
            "/work/fuzz",
            "/work/global/corpus",
            "/work/global/crashes",
        )
        .shared_global(8);
        let argv = fuzz_argv(&global);
        assert!(argv.contains(&"-fork=8".to_string()), "{argv:?}");
        assert!(
            argv.contains(&"-ignore_crashes=1000".to_string()),
            "{argv:?}"
        );
        // 2026-11-30（R2）：OOM 必须落 artifact → `-ignore_ooms=0`
        assert!(argv.contains(&"-ignore_ooms=0".to_string()), "{argv:?}");
        assert!(
            argv.contains(&"-ignore_timeouts=1".to_string()),
            "{argv:?}"
        );

        let sp = CampaignSpec::new(
            "0002",
            "/bin/fuzz",
            "/work/fuzz",
            "/work/sp/corpus",
            "/work/sp/crashes",
        )
        .independent();
        let sp_argv = fuzz_argv(&sp);
        // SP 层也忽略超时/OOM（否则一片作废），但不忽略 crash（crash 是证据，必须停）。
        assert!(
            !sp_argv.contains(&"-ignore_crashes=1000".to_string()),
            "{sp_argv:?}"
        );
        assert!(
            sp_argv.contains(&"-ignore_timeouts=1".to_string()),
            "{sp_argv:?}"
        );
    }
}

#[cfg(test)]
mod plateau_v2_tests {
    use super::*;

    fn s(cov: u64, execs: u64, ft: u64) -> SliceStat {
        SliceStat {
            covered_new: cov,
            execs,
            features_new: ft,
            valid: true,
        }
    }

    #[test]
    fn stop_reason_dry_set_is_explicit() {
        // 政策判干的四类
        for r in [
            StopReason::Marginal,
            StopReason::Saturated,
            StopReason::ZeroEdgeStreak,
            StopReason::Converged,
        ] {
            assert!(r.is_dry(), "{} 应算干", r.label());
        }
        // 预算跑满 / 中断 / 自崩 / 撞上限 都不算干
        for r in [
            StopReason::SliceCeiling,
            StopReason::Interrupted,
            StopReason::SeedSelfCrash,
            StopReason::ArtifactCap,
        ] {
            assert!(!r.is_dry(), "{} 不该算干", r.label());
        }
        assert_eq!(StopReason::default(), StopReason::SliceCeiling);
        assert_eq!(StopReason::Marginal.label(), "marginal");
    }

    #[test]
    fn slice_margin_rule_keeps_floor_and_crash_valve() {
        // 前 3 片是地板：即使第 2 片就掉到 0 也要跑（否则永远判不出"充分"）
        assert!(slice_should_continue(2, 3, 0, 1000, 0));
        // 地板之后：≥ 上一片 10% 继续
        assert!(slice_should_continue(3, 3, 100, 1000, 0));
        // 掉到 9% 且无新 artifact → 停
        assert!(!slice_should_continue(3, 3, 90, 1000, 0));
        // 掉到 0 但有新 artifact → 继续（崩溃不许被省掉）
        assert!(slice_should_continue(3, 3, 0, 1000, 1));
        // 上一片 0 新边：本片只要有新边就继续，否则停
        assert!(slice_should_continue(3, 3, 1, 0, 0));
        assert!(!slice_should_continue(3, 3, 0, 0, 0));
        // 恰好 10% 继续（边界不抖动）
        assert!(slice_should_continue(3, 3, 100, 1000, 0));
    }

    /// 2026-11-30 新默认口径：**片 1 结束就判**（floor=2）、阈值 25%。
    /// 用 POCO 实测序列回放：片 0=2578、片 1=78（3.0%）→ 必须停；
    /// 而旧口径（floor=3）会再跑两片（片 2=9、片 3=5），白烧约 1 小时。
    #[test]
    fn marginal_default_stops_after_one_extra_slice() {
        // 片 1 完成时（completed=2）
        assert!(
            !slice_should_continue_pct(2, 2, 78, 2578, 0, 25),
            "78/2578 = 3% < 25% → 必须停"
        );
        // 旧口径（floor=3、10%）在同一数据上继续
        assert!(slice_should_continue_pct(2, 3, 78, 2578, 0, 10));
        // 若片 1 仍长出 30%（671 边），继续
        assert!(slice_should_continue_pct(2, 2, 800, 2578, 0, 25));
        // 有 artifact 一律继续
        assert!(slice_should_continue_pct(2, 2, 0, 2578, 1, 25));
        // 上一片为 0：本片有新边才继续
        assert!(slice_should_continue_pct(2, 2, 1, 0, 0, 25));
        assert!(!slice_should_continue_pct(2, 2, 0, 0, 0, 25));
    }

    /// 第 5 片实测（1787s / 7.6M execs / 0 新边）——这条序列在新口径下
    /// 第一片之后就该停，而不是跑到上限。
    #[test]
    fn poco_saturated_sequence_stops_at_two_slices() {
        // (completed, cur, prev)：片 0=2578、片 1=78、片 2=9、片 3=5
        let seq = [(1usize, 2578u64, 0u64), (2, 78, 2578), (3, 9, 78), (4, 5, 9)];
        let mut ran = 0;
        for (completed, cur, prev) in seq {
            ran = completed;
            if !slice_should_continue_pct(completed, 2, cur, prev, 0, 25) {
                break;
            }
        }
        assert_eq!(ran, 2, "应在片 1 结束（completed=2）就停，实际跑到 {ran}");
    }

    #[test]
    fn real_saturated_sequence_is_saturated_not_certified() {
        // fuzzer_0003 的真实逐片数据：后两片 Δcov=0，但语料仍在长。
        // 旧判据（看语料）对这条序列永远判「未收敛」。
        let v = judge_plateau(&[
            s(1125, 1_925_077, 6284),
            s(20, 1_926_084, 67),
            s(0, 1_209_670, 12),
            s(0, 1_829_299, 10),
        ]);
        match &v {
            PlateauVerdict::Saturated {
                certified: false,
                mu_next,
                window,
                ..
            } => {
                assert_eq!(*window, 2);
                assert!(*mu_next > 1.0 && *mu_next < 2.0, "μ={mu_next}");
            }
            other => panic!("应为 saturated 且未认证，实际 {other:?}"),
        }
    }

/// 2026-11-26 复核：零覆盖（从没进过目标）不能被判饱和，否则"没测到"会变成"测够了"。
    #[test]
    fn zero_coverage_is_never_saturated() {
        let v = judge_plateau(&[
            s(0, 5_000_000, 0),
            s(0, 5_000_000, 0),
            s(0, 5_000_000, 0),
            s(0, 5_000_000, 0),
        ]);
        match v {
            PlateauVerdict::Insufficient(msg) => assert!(msg.contains("零覆盖"), "{msg}"),
            other => panic!("零覆盖必须是 Insufficient，实际 {other:?}"),
        }
    }

    /// 2026-11-26 复核：`certified` 需要 4 片零边尾窗（旧 2 片窗口下 μ 恒 ≥1.5）。
    #[test]
    fn certified_requires_four_zero_edge_slices() {
        let v = judge_plateau(&[
            s(4000, 1_000_000, 0),
            s(1000, 1_000_000, 0),
            s(0, 1_000_000, 0),
            s(0, 1_000_000, 0),
            s(0, 1_000_000, 0),
            s(0, 1_000_000, 0),
        ]);
        match v {
            PlateauVerdict::Saturated { certified, .. } => {
                assert!(certified, "4 片零边应可认证");
            }
            other => panic!("应为 Saturated，实际 {other:?}"),
        }
    }

    #[test]
    fn real_slow_creep_sequence_is_not_saturated() {
        // fuzzer_0001 的真实数据：+739/+2/+1/+1，尾部速率 8.2e-7
        // 已经低于平均的 1%（9.3e-7），但 95% 泊松要求尾部至少 3.2M execs，
        // 实际只有 2.4M → 判 Insufficient（证据不足），而不是 Improving。
        //
        // 这条测试锁住"没有足够样本时不许声称收敛"。
        let v = judge_plateau(&[
            s(739, 4_312_118, 4204),
            s(2, 1_253_239, 24),
            s(1, 1_212_140, 23),
            s(1, 1_222_020, 17),
        ]);
        assert!(
            !matches!(v, PlateauVerdict::Saturated { .. }),
            "样本不足时不许判饱和，实际 {v:?}"
        );
        assert!(matches!(v, PlateauVerdict::Insufficient(_)), "实际 {v:?}");
    }

    #[test]
    fn still_climbing_sequence_is_improving() {
        // 尾部速率 ≈ 平均速率（+40/+35 对 +100/+50）：还没到 1% 以下 → Improving
        let v = judge_plateau(&[
            s(100, 4_000_000, 100),
            s(50, 1_250_000, 50),
            s(40, 1_212_140, 40),
            s(35, 1_222_020, 35),
        ]);
        assert!(matches!(v, PlateauVerdict::Improving { .. }), "实际 {v:?}");
    }

    #[test]
    fn one_slice_is_insufficient_not_converged() {
        let v = judge_plateau(&[s(0, 5_000_000, 0)]);
        assert!(matches!(v, PlateauVerdict::Insufficient(_)), "实际 {v:?}");
    }

    #[test]
    fn zero_edges_with_too_few_execs_is_insufficient() {
        let v = judge_plateau(&[s(100, 1000, 10), s(0, 500, 1), s(0, 500, 1)]);
        assert!(matches!(v, PlateauVerdict::Insufficient(_)), "实际 {v:?}");
    }

    #[test]
    fn feature_churn_blocks_saturation() {
        // 边不动但 feature 大量翻新（比如 cmp 桶）→ 不许判饱和。
        let v = judge_plateau(&[
            s(100, 1_000_000, 100),
            s(0, 2_000_000, 5000),
            s(0, 2_000_000, 5000),
        ]);
        assert!(!matches!(v, PlateauVerdict::Saturated { .. }), "实际 {v:?}");
    }

    #[test]
    fn invalid_slices_do_not_count() {
        let mut bad = s(0, 5_000_000, 0);
        bad.valid = false;
        let v = judge_plateau(&[s(100, 1_000_000, 10), bad, bad]);
        assert!(matches!(v, PlateauVerdict::Insufficient(_)), "实际 {v:?}");
    }
}

/// 崩溃洪泛上限（`FAIO_MAX_ARTIFACTS_PER_SLOT`，默认 256，0 = 关闭）。
///
/// 2026-11-24 专家复核：旧默认 64 是"每片计数"，现在按槽累计且只数 crash-/leak-，
/// 256 = 4 × 确认上限（50）×余量 —— 既能在洪泛片后立刻停（本轮 0001 首片 33k），
/// 又不误停"每片 50~60 个不同崩溃"的健康槽。
fn artifact_cap() -> Option<u64> {
    let cap: u64 = std::env::var("FAIO_MAX_ARTIFACTS_PER_SLOT")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(256);
    (cap > 0).then_some(cap)
}

/// "崩溃洪泛"计数（artifact cap 判据）：`crash-*` + `leak-*`。
///
/// 2026-11-24 专家复核 R1：`is_crash_evidence` 五类合数会把 `oom-`/`timeout-`
/// （合法资源型探索）当作"同一崩溃反复撞"停掉；`slow-unit-` 是性能信号，同样不参与。
fn count_crash_flood(dir: &std::path::Path) -> u64 {
    std::fs::read_dir(dir)
        .map(|rd| {
            rd.flatten()
                .filter(|e| {
                    faio_core::artifact::is_flood_evidence(&e.file_name().to_string_lossy())
                })
                .count() as u64
        })
        .unwrap_or(0)
}

/// "撞上限时是否只是同一处崩溃的重复输入"——**重放口径**的判据。
///
/// - `probed`：取证重放里崩掉的输入数
/// - `distinct`：这些崩溃解析出的指纹种数
/// - `unparsed`：崩了但解析不出指纹的次数
/// - `probe_total`：参与探测分母的 artifact 总数
///
/// 四道闸（缺一不可）：
/// 1. `unparsed == 0`：只要有一个崩溃解析不出指纹，就**不能**说"没有新证据"——
///    SIGSEGV 无 ASan 文本、abort 无消息、单输入超时都算这一类。
/// 2. `1 <= distinct <= 3`：几十种独立崩溃还判枯竭是最强的假阴性。
/// 3. `probed >= 8`：样本太少时"重复"没有统计意义。
/// 4. `probed / probe_total >= 0.4`：只探了 20% 就断言"没有新证据"站不住。
///    分子只含**重放崩溃成功**的样本（resource/not_probed/flaky 进分母不进分子），
///    所以这个比值是覆盖率的下界 —— 方向保守，不会伪造枯竭。
///    （618 个 artifact 的确认上限是 256 → 0.414，刚好够）。
///    抽样按 artifact 名（输入 sha1）排序取前 `hard_cap` 个，等价于对全体输入做随机抽样：
///    一个占比 >=5% 的指纹在 256 个随机样本里被漏掉的概率约 `0.95^256 ≈ 2e-6`。
///    **注意与 hard_cap 的耦合**：输入数 > 640 时 256/inputs < 0.4，这路永远判不出枯竭，
///    只会落 `artifact_cap` —— 那是保守方向，不是 bug。
///
/// 满足后还要"平均每条指纹被撞 >=4 次"（`distinct * 4 <= probed`）。
pub fn novelty_is_exhausted(
    probed: u64,
    distinct: u64,
    unparsed: u64,
    probe_total: u64,
) -> bool {
    if unparsed > 0 {
        return false;
    }
    if distinct == 0 || distinct > 3 {
        return false;
    }
    if probed < 8 {
        return false;
    }
    // 整数比较，避免 0.4 的浮点边界抖动：probed/probe_total < 0.4 ⇔ probed*10 < total*4
    if probe_total == 0 || probed.saturating_mul(10) < probe_total.saturating_mul(4) {
        return false;
    }
    distinct.saturating_mul(4) <= probed
}

/// 崩溃证据文件数（`faio_core::artifact::is_crash_evidence`：crash/leak/timeout/oom/seed）。
///
/// 与 artifact 上限用的 [`count_crash_flood`] **不是同一个量**：后者只数 crash/leak
/// （洪泛判据），这里数的是"可交付的崩溃证据"（报告口径）。
fn count_crash_inputs(dir: &std::path::Path) -> u64 {
    std::fs::read_dir(dir)
        .map(|rd| {
            rd.flatten()
                .filter(|e| {
                    faio_core::artifact::is_crash_evidence(&e.file_name().to_string_lossy())
                })
                .count() as u64
        })
        .unwrap_or(0)
}

/// fork 父进程统计行的崩溃累计数：取文本里**最后一条** `oom/timeout/crash: X/Y/Z` 的 Z。
///
/// 2026-11-24（验收线 M5）实测：60s 的 fork=8 试验里父进程报 `crash: 9`，
/// `-artifact_prefix` 目录里 0 个文件 —— 账和货对不上（机制未查明）。
/// 在"误伤零容忍"下按最坏处理：累计报告 ≥3 次而磁盘上从未出现任何 `crash-*`
/// 即判守恒破，熔断该 lane 并落盘告警（其余 lane 不受影响）。
pub fn last_fork_crash_count(text: &str) -> Option<u64> {
    text.lines().rev().find_map(|line| {
        let idx = line.find("oom/timeout/crash:")?;
        let rest = &line[idx + "oom/timeout/crash:".len()..];
        let z = rest.trim().split('/').nth(2)?;
        z.split_whitespace().next()?.parse::<u64>().ok()
    })
}

/// 磁盘上 `crash-*` 文件数（守恒对账用；`oom-`/`timeout-`/`leak-` 不计入）。
pub fn count_crash_files(dir: &std::path::Path) -> u64 {
    std::fs::read_dir(dir)
        .map(|rd| {
            rd.flatten()
                .filter(|e| {
                    e.file_name()
                        .to_string_lossy()
                        .starts_with("crash-")
                })
                .count() as u64
        })
        .unwrap_or(0)
}

#[cfg(test)]
mod artifact_fingerprint_tests {
    use super::*;

    /// libFuzzer 的 OOM 汇总是 `out-of-memory`（不是 `oom`）：漏了它，OOM 退出会落到
    /// "非 0 退出且没有 crash artifact"分支被判成没测量。
    #[test]
    fn oom_summary_is_measurable() {
        let log = "SUMMARY: libFuzzer: out-of-memory\nstat::number_of_executed_units: 120\n";
        assert!(timeout_exit_is_measurable(log, 120));
        assert!(!timeout_exit_is_measurable(log, 0), "零 execs 仍不算测量");
    }

    /// 撞上限时，"同一处崩溃的 618 个输入"不算新证据；真洪泛与新证据不足都不算枯竭。
    #[test]
    fn novelty_rule_needs_replay_evidence() {
        // arrayvec 实录：探了 256/618、2 种指纹、全部可解析 → 枯竭
        assert!(novelty_is_exhausted(256, 2, 0, 618));
        // 真洪泛：还有几十种独立崩溃 → 保持 artifact_cap
        assert!(!novelty_is_exhausted(256, 60, 0, 256));
        assert!(!novelty_is_exhausted(256, 100, 0, 256));
        // 指纹种数上限：4 种以上不再算"同一处崩溃的重复输入"
        assert!(!novelty_is_exhausted(256, 4, 0, 256));
        // 样本太少 / 一种指纹都没有
        assert!(!novelty_is_exhausted(4, 1, 0, 4));
        assert!(!novelty_is_exhausted(256, 0, 0, 256));
    }

    /// 有一个崩溃解析不出指纹就**不许**判枯竭：SIGSEGV / abort / 单输入超时都算这一类。
    #[test]
    fn novelty_rule_rejects_unparsed_crashes() {
        assert!(!novelty_is_exhausted(256, 1, 1, 256));
        // 8 条重放全解析不出 → 以前会被当成 distinct=1 判枯竭
        assert!(!novelty_is_exhausted(8, 1, 8, 8));
    }

    /// 探测覆盖率不足时不许判枯竭：没探到的输入里可能还有新缺陷。
    #[test]
    fn novelty_rule_requires_probe_coverage() {
        assert!(!novelty_is_exhausted(256, 2, 0, 1280));
        assert!(!novelty_is_exhausted(64, 1, 0, 161));
        assert!(novelty_is_exhausted(64, 1, 0, 160));
        // 输入数 > 640 时 256/hard_cap 覆盖不到 0.4 → 只落 artifact_cap（保守）
        assert!(!novelty_is_exhausted(256, 2, 0, 700));
    }

    /// 报告口径的 inputs 只数崩溃证据：账本 JSON 与 slow-unit 都不是证据
    /// （旧实现把 618 个输入 + 1 本账算成 619）。
    #[test]
    fn crash_inputs_exclude_ledgers_and_slow_units() {
        let d = std::env::temp_dir().join(format!("faio-inputs-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).expect("mkdir");
        for n in [
            "crash-0011",
            "crash-0012",
            "leak-0013",
            "oom-0014",
            "slow-unit-0015",
            "suspected_crashes.json",
            "crash_fingerprints.json",
            "seed_0016",
        ] {
            std::fs::write(d.join(n), b"x").expect("write");
        }
        // crash×2 + leak + oom + seed = 5
        assert_eq!(count_crash_inputs(&d), 5);
        // 洪泛判据只认 crash/leak = 3
        assert_eq!(count_crash_flood(&d), 3);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// 槽位上限的分子与片级洪泛必须同源：200 个 timeout + 60 个 crash 不该被上限截断。
    #[test]
    fn slot_cap_counts_only_floods() {
        let d = std::env::temp_dir().join(format!("faio-slotcap-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).expect("mkdir");
        for i in 0..200 {
            std::fs::write(d.join(format!("timeout-{i:04}")), b"x").expect("write");
        }
        for i in 0..60 {
            std::fs::write(d.join(format!("crash-{i:04}")), b"x").expect("write");
        }
        // 上限 256：全类证据 260 > 256 会误停，洪泛证据 60 不该停。
        assert_eq!(count_crash_inputs(&d), 260);
        assert_eq!(count_crash_flood(&d), 60);
        assert!(count_crash_flood(&d) <= 256, "资源型产物不该触发槽位上限");
        let _ = std::fs::remove_dir_all(&d);
    }
}

#[cfg(test)]
mod acceptance_fixes_bprime {
    use super::*;

    fn spec(fork: u32) -> CampaignSpec {
        CampaignSpec {
            id: "0001".into(),
            binary: PathBuf::from("/bin/true"),
            cwd: PathBuf::from("/tmp"),
            corpus: PathBuf::from("/tmp/corpus"),
            artifact_root: PathBuf::from("/tmp/crashes"),
            log_dir: PathBuf::new(),
            duration: Duration::from_secs(10),
            slices: 2,
            dictionary: None,
            fork,
            fork_adaptive: true,
            independent_corpus: true,
            max_execs: None,
            rss_limit_mb: None,
            identity: "abc".into(),
            auto_fork_budget_mb: None,
        }
    }

    /// S1 回归：独立 corpus 的 lane 也必须拿到 `-fork`（旧代码在这里静默退化）。
    #[test]
    fn independent_corpus_lane_gets_fork() {
        let a = fuzz_argv(&spec(4));
        assert!(a.iter().any(|x| x == "-fork=4"), "{a:?}");
        assert!(a.iter().any(|x| x == "-ignore_crashes=1000"), "{a:?}");
    }

    /// P-3 回归：spec 推导出的 rss 上限必须真正出现在命令行里。
    /// 2026-11-30（R2）：`-ignore_ooms` 必须是 0 —— 否则 OOM 不写 `oom-` artifact，
    /// 资源类问题变成零证据（与 `-rss_limit_mb` 的既定目的相反）。
    #[test]
    fn ooms_are_not_ignored_so_artifacts_land() {
        let a = fuzz_argv(&spec(4));
        assert!(a.iter().any(|x| x == "-ignore_ooms=0"), "{a:?}");
        assert!(!a.iter().any(|x| x == "-ignore_ooms=1"), "{a:?}");
    }

    /// 2026-11-30（R4）：编排层给 None（首轮无实测 RSS）时也必须下发一个兜底值，
    /// 否则回落内核 OOM killer、证据丢失。
    #[test]
    fn rss_limit_defaults_when_unspecified() {
        let a = fuzz_argv(&spec(4));
        let v = a
            .iter()
            .find_map(|x| x.strip_prefix("-rss_limit_mb="))
            .expect("必须下发 -rss_limit_mb");
        let n: u64 = v.parse().expect("数值");
        assert!(n >= 1024, "兜底值太小: {n}");
    }

    #[test]
    fn rss_limit_is_pushed_down() {
        let a = fuzz_argv(&spec(4).rss_limit_mb(768));
        assert!(a.iter().any(|x| x == "-rss_limit_mb=768"), "{a:?}");
    }

    #[test]
    fn independent_builder_keeps_fork() {
        let s = spec(4).independent();
        assert_eq!(s.fork, 4, "independent() 不得再清零 fork");
        assert!(s.independent_corpus);
    }

    #[test]
    fn fork_crash_count_parses_last_line() {
        let text = "oom/timeout/crash: 0/0/1\n...\noom/timeout/crash: 0/1/9\n#done\n";
        assert_eq!(last_fork_crash_count(text), Some(9));
        assert_eq!(last_fork_crash_count("no stats here"), None);
    }

    #[test]
    fn crash_file_counter_ignores_other_kinds() {
        let d = std::env::temp_dir().join(format!("ff-crashcount-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join("crash-aaa"), b"x").unwrap();
        std::fs::write(d.join("crash-bbb"), b"y").unwrap();
        std::fs::write(d.join("oom-ccc"), b"z").unwrap();
        std::fs::write(d.join("README.txt"), b"r").unwrap();
        assert_eq!(count_crash_files(&d), 2);
        let _ = std::fs::remove_dir_all(&d);
    }
}

#[cfg(test)]
mod expert_review_fixes {
    use super::*;

    /// R1：cap 判据只数 crash-/leak-，oom/timeout/slow 不参与。
    #[test]
    fn crash_flood_counts_only_crash_and_leak() {
        let d = std::env::temp_dir().join(format!("ff-flood-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        for i in 0..5 {
            std::fs::write(d.join(format!("crash-{i}")), b"x").unwrap();
            std::fs::write(d.join(format!("oom-{i}")), b"x").unwrap();
            std::fs::write(d.join(format!("timeout-{i}")), b"x").unwrap();
            std::fs::write(d.join(format!("slow-unit-{i}")), b"x").unwrap();
        }
        for i in 0..3 {
            std::fs::write(d.join(format!("leak-{i}")), b"x").unwrap();
        }
        assert_eq!(count_crash_flood(&d), 8, "crash 5 + leak 3");
        assert_eq!(crash_artifacts_in(&d), 18, "全类证据 = crash5+oom5+timeout5+leak3，仍用于其它统计");
        let _ = std::fs::remove_dir_all(&d);
    }

    /// cap 三态：未设 / 0=关闭 / 有值。
    #[test]
    fn artifact_cap_three_states() {
        std::env::remove_var("FAIO_MAX_ARTIFACTS_PER_SLOT");
        assert_eq!(super::artifact_cap(), Some(256));
        std::env::set_var("FAIO_MAX_ARTIFACTS_PER_SLOT", "0");
        assert_eq!(super::artifact_cap(), None);
        std::env::set_var("FAIO_MAX_ARTIFACTS_PER_SLOT", "64");
        assert_eq!(super::artifact_cap(), Some(64));
        std::env::remove_var("FAIO_MAX_ARTIFACTS_PER_SLOT");
    }
}
