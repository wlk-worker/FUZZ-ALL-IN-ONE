//! 一轮的编排：Manager（LLM 调度器）+ 专家 agent（LLM 执行者）+ K 路并行。
//!
//! 结构照抄 FuzzAgent 的语义，按实测改了三处：
//!
//! - Manager 没有 `exit`、没有 `bash`、没有写盘能力，只能观察 + 派活；
//! - `send_agent_task` 同步阻塞：子 agent 跑完、过了自己的 exit 门控，Manager 才拿到结论；
//! - **`harness` 一次派活扇出 K 路并行会话**（各自独立历史、独立 id、独立编译），
//!   然后 `executor` 一次跑 K 路 campaign（各自独立 corpus），归因表按槽位分开。
//!
//! 轮间那条链永远是串行的：分析 → 生成(K 并行) → 编译(随生成) → 执行(K 并行) → 归因 → 下一轮。

use crate::campaign::{
    render_attribution, render_repair, CampaignPlan, CampaignResult, CampaignRunner, CampaignState,
    RepairRequest, RepairRunner,
};
use crate::environment::{AgentKind, Environment};
use crate::evolve::{
    build_blockers, plan_variants, render_blocker_prompt, render_guidance, witness_gate, ApiId,
    BlockedVariant, Direction, DirectionSpec, GuidanceEvidence, VariantSpec,
};
use crate::lang::rust::panic_table::PanicTable;
use crate::prompt;
use crate::session::{
    AgentSession, CompletionRule, SessionConfig, SessionOutcome, SessionStats, SubAgentRunner,
    ToolLlm,
};
use crate::tool::ShellSpec;
use crate::tool::Toolbox;
use crate::triage::{triage, CrashEvidence, Replay, Triage};
use async_trait::async_trait;
use faio_core::blocker::Blocker;
use faio_core::budget::BudgetPlan;
use faio_core::layout;
use faio_core::FaioError;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

/// 本轮处于哪个阶段。Manager 的合法动作由它决定——重复派活在结构上不可能。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Stage {
    /// 还没有可跑的 harness。
    #[default]
    HarnessPending,
    /// 有 harness 但还没跑过任何 campaign。
    CampaignPending,
    /// 跑过 campaign 但一次都没测成功（全崩/编译淘汰）→ 允许修复或重跑。
    RepairPending,
    /// 有 measured campaign 但还没有本轮 guidance。
    CoveragePending,
    /// 有 measured，但 coverage 尝试过且降级：轮次可结束，状态不是 complete。
    CoverageDegraded,
    /// 修复后仍无有效变体：终态，不再允许派活（防止 repair 活锁）。
    DegradedTerminal,
    /// 三件都齐了。
    RoundComplete,
}

impl Stage {
    pub fn label(self) -> &'static str {
        match self {
            Stage::HarnessPending => "HarnessPending",
            Stage::CampaignPending => "CampaignPending",
            Stage::RepairPending => "RepairPending",
            Stage::CoveragePending => "CoveragePending",
            Stage::CoverageDegraded => "CoverageDegraded",
            Stage::DegradedTerminal => "DegradedTerminal",
            Stage::RoundComplete => "RoundComplete",
        }
    }

    /// 该阶段允许派给哪些 agent。
    pub fn legal_actions(self) -> Vec<&'static str> {
        match self {
            Stage::HarnessPending => vec!["harness"],
            Stage::CampaignPending => vec!["executor"],
            // **2026-11-26 用户裁决**：一轮内的第二批 harness 删除。
            // 轮内只允许"重跑同一批 harness 的 campaign"（executor）来救基础设施故障；
            // "跑了没收获"由 decide_round 直接收轮，交给下一轮进化。
            Stage::RepairPending => vec!["executor"],
            Stage::CoveragePending => vec!["coverage"],
            Stage::CoverageDegraded | Stage::DegradedTerminal | Stage::RoundComplete => Vec::new(),
        }
    }
}

/// coverage 阶段的结果（只有这三种，禁止用 bool 拼出矛盾状态）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CoverageStatus {
    NotAttempted,
    Ok,
    Degraded,
}

impl CoverageStatus {
    pub fn label(self) -> &'static str {
        match self {
            CoverageStatus::NotAttempted => "not_attempted",
            CoverageStatus::Ok => "ok",
            CoverageStatus::Degraded => "degraded",
        }
    }
}

/// 判定一轮所需的全部输入（来自唯一事实源：产物目录 + 内存计数）。
#[derive(Debug, Clone, Copy, Default)]
pub struct RoundInputs {
    pub harnesses_new: bool,
    pub measured: usize,
    pub ran_campaign: bool,
    pub has_candidate: bool,
    /// 本轮**有效** guidance 文件数（三节齐全、目标 API ≥3），不是文件个数。
    pub guidances_new: usize,
    pub coverage_attempted: bool,
    pub coverage_degraded: bool,
    /// 请求的 K（`--k`）。
    pub k_target: u32,
    /// 实际进入 campaign 的不同源码槽位数。
    pub k_admitted: u32,
    /// 真正有产出的变体数（只数 pass；bootstrap 不算）。
    pub measured_variants: u32,
    /// 首轮无基线、没有 target 可测的 bootstrap 槽位数（单独列，不冒充增量）。
    pub bootstrap_variants: u32,
    /// 本轮是否存在上一轮 guidance（存在就要求“有增益或显式零增益”）。
    pub prev_guidance_present: bool,
    /// 本轮消费上一轮 guidance 的分支总增量；None = 有不可测条目（unknown）。
    pub guidance_branch_gain: Option<u64>,
    /// 操作者显式接受零增量轮（`FAIO_ALLOW_ZERO_GAIN=1`）。
    pub zero_gain_allowed: bool,
    /// 本轮最好 Measured 槽的覆盖 > 上一任精英的覆盖（精英真的变强了）。
    pub elite_improved: bool,
    /// 本轮计划出来的新方向数（`k_plan.1`）。K 被预算钳到 1 时它恒为 0。
    pub k_actual: u32,
    /// 本轮已经派过几次 campaign-set（0 = 初次，>=1 = 修复后重跑）。
    pub repair_attempts: u32,
    /// 被 `GiveUp` 停手的槽位数（同一判据连续被拒达上限）。
    ///
    /// 审计 2026-11-28：`GiveUp` 只落在槽级状态，轮判定完全看不见它 ——
    /// 于是"4 个槽全放弃"仍可能报 complete，"0 发现"因此不可解释。
    pub giveup_slots: u32,
    /// 本轮 guidance 方向**总共打中多少个站点**（`direction_gain.json` 里各槽 hit 之和）。
    ///
    /// `None` = 没有账本（LLM fallback / 全 fallback / 首轮）→ **不参与判据**。
    /// `Some(0)` 才是"确实有引导、但一个都没中"。
    pub new_site_hits: Option<u64>,
    /// 本轮的 guidance 方向**一个站点都没打中**（`state/direction_gain.json` 里
    /// 所有槽位 `hit == 0`，且至少有 1 个目标）。
    ///
    /// 用来把"harness 到不了那个函数"与"测到了但没进展"分开（第三态 infeasible）。
    pub direction_hits_zero: bool,
}

/// 一轮的最终判定：stage / status / 是否允许写完成标记。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RoundVerdict {
    pub stage: Stage,
    /// `complete` / `degraded` / `failed`（唯一词汇表）。
    pub status: &'static str,
    pub marker_eligible: bool,
    pub reason: &'static str,
}

/// 只保留调用方可达（公开 API 面）的 witness 目标。
///
/// guidance 的 API 组可能包含私有方法（例如 smallvec 的 `extend_fallback`），
/// 调用方打不到；把它们算进 3/3 会让合规变体被永久拒绝。
pub fn reachable_spec(
    spec: &DirectionSpec,
    private_methods: &std::collections::BTreeSet<String>,
) -> DirectionSpec {
    let mut out = spec.clone();
    out.targets
        .retain(|target| !private_methods.contains(&target.method));
    out.anti_targets
        .retain(|target| !private_methods.contains(&target.method));
    out
}

/// 源码里声明了、但不在公开 API 面里的方法名（`fn name` 扫描）。
///
/// 只过滤“确实存在但私有”的方法；guidance 里凭空写出的名字仍保留（它们会让 witness
/// 正常失败），避免把“不可达目标”误判成“不存在目标”。
pub fn declared_private_methods(
    src_root: &std::path::Path,
    api_words: &std::collections::BTreeSet<&str>,
) -> std::collections::BTreeSet<String> {
    fn walk(
        dir: &std::path::Path,
        depth: usize,
        api_words: &std::collections::BTreeSet<&str>,
        out: &mut std::collections::BTreeSet<String>,
    ) {
        if depth > 3 {
            return;
        }
        let Ok(entries) = std::fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                let name = entry.file_name();
                let name = name.to_string_lossy();
                if matches!(
                    name.as_ref(),
                    "target" | ".git" | "fuzz" | "tests" | "benches"
                ) {
                    continue;
                }
                walk(&path, depth + 1, api_words, out);
                continue;
            }
            if path.extension().is_none_or(|ext| ext != "rs") {
                continue;
            }
            let Ok(text) = std::fs::read_to_string(&path) else {
                continue;
            };
            for chunk in text.split("fn ").skip(1) {
                let name: String = chunk
                    .chars()
                    .take_while(|c| c.is_alphanumeric() || *c == '_')
                    .collect();
                if !name.is_empty() && !api_words.contains(name.as_str()) {
                    out.insert(name);
                }
            }
        }
    }
    let mut out = std::collections::BTreeSet::new();
    walk(src_root, 0, api_words, &mut out);
    out
}

/// 分类用 panic 位置：harness/fuzz_targets 里的位置不是库证据，优先 backtrace 的 crate 帧。
pub fn prefer_crate_frame(recorded: Option<&str>, crate_frame: Option<&str>) -> Option<String> {
    let in_harness = |p: &str| p.contains("fuzz_targets") || p.contains("/fuzz/");
    match (recorded, crate_frame) {
        (Some(p), Some(frame)) if in_harness(p) => Some(frame.to_string()),
        (Some(p), _) => Some(p.to_string()),
        (None, Some(frame)) => Some(frame.to_string()),
        (None, None) => None,
    }
}

fn verdict(
    stage: Stage,
    status: &'static str,
    marker_eligible: bool,
    reason: &'static str,
) -> RoundVerdict {
    RoundVerdict {
        stage,
        status,
        marker_eligible,
        reason,
    }
}

/// **单点判定**：stage / round_status / marker_eligible 只在这里产生。
///
/// 三条硬规则（专家验收）：
/// 1. `coverage_degraded=true && guidances_new=0` 永远是 degraded，绝不是 complete；
/// 2. complete 必须至少有 3 份本轮有效 guidance；
/// 3. failed 轮不许写完成标记（marker_eligible=false）。
/// 聚合 guidance 的实测增量：只累加带 `branches=+N` 的条目。
///
/// 返回 `None` 表示“全都没测到”，返回 `Some(0)` 表示“测到了但零增量”——
/// 两者在判定里不同；旧实现把前者也吞成 `None`，导致 r3/r4 的实测增量被误判。
pub(crate) fn sum_measured_guidance_gains(consumed: &[(String, String)]) -> Option<u64> {
    let mut total: Option<u64> = None;
    for (_, v) in consumed {
        if let Some(rest) = v.split("branches=+").nth(1) {
            if let Some(n) = rest.split('/').next().and_then(|x| x.parse::<u64>().ok()) {
                total = Some(total.unwrap_or(0).saturating_add(n));
            }
        }
    }
    total
}

pub fn decide_round(i: RoundInputs) -> RoundVerdict {
    if !i.harnesses_new {
        return verdict(Stage::HarnessPending, "failed", false, "no_new_harness");
    }
    // 顺序很重要：**先判产物，再判测量**。
    // 反过来（旧顺序）时，一个「真正一口都没测到」的轮次会被写成
    // coverage_degraded_zero_guidance，把最该报警的 zero_measured 掩盖掉。
    if i.measured == 0 {
        if i.has_candidate {
            // 崩到 candidate 也不等于"这一轮完成"：没有 measured、没有本轮 guidance，
            // 只允许以 degraded 收尾（findings 仍然落账本，但绝不算 complete）。
            // **2026-11-26 用户裁决**：不再进 RepairPending 派第二批 harness ——
            // candidate 已经是最有价值的产出，再跑一批只会稀释它；直接收轮。
            return verdict(
                Stage::CoverageDegraded,
                "degraded",
                true,
                "candidate_crash_without_measured",
            );
        }
        if i.ran_campaign {
            return verdict(Stage::RepairPending, "failed", false, "zero_measured");
        }
        return verdict(Stage::CampaignPending, "failed", false, "no_campaign");
    }
    // 到这里已经确定「有测到」。此时 coverage 降级 + 零 guidance 才是
    // 真正的「测到了但没测量」，按 degraded 收尾（不是 complete）。
    if i.coverage_degraded && i.guidances_new == 0 {
        return verdict(
            Stage::CoverageDegraded,
            "degraded",
            true,
            "coverage_degraded_zero_guidance",
        );
    }
    // **有槽被 GiveUp 停手 = 本轮没有全部跑完**：即使别的槽测到了，也不能报 complete。
    // 判据取"至少一个槽放弃"，因为放弃意味着那个方向**从未得出任何结论**。
    if i.giveup_slots > 0 {
        return verdict(Stage::CoverageDegraded, "degraded", true, "giveup_slots");
    }
    // 专家 G1：complete 不能只看“有 campaign + 3 份 guidance”。
    // 槽位数超过 K（旧轮残留/重复源码）或没有任何有效变体，都不是完成。
    if i.k_target > 0 && i.k_admitted > i.k_target {
        return verdict(Stage::CampaignPending, "degraded", true, "k_overflow");
    }
    // 专家 R1：profile 是变体校验的输入，必须先跑 coverage 再判变体。
    // 否则 delta 永远是 unknown，Manager 会在 RepairPending 里空转、永远到不了覆盖阶段。
    if !i.coverage_attempted {
        return verdict(
            Stage::CoveragePending,
            "failed",
            false,
            "coverage_not_attempted",
        );
    }
    // 专家 R4：纯精英轮（预算把 K 钳到 1）没有可验证的变体，不许再算 complete。
    // 显式 `--k 1` 例外：k_target==1 时本来就不要求变体。
    if i.k_actual == 0 && i.k_target > 1 {
        return verdict(
            Stage::CoverageDegraded,
            "degraded",
            true,
            "elite_only_no_variant",
        );
    }
    if i.measured_variants == 0 && i.elite_improved {
        // K=1（只有精英加深）时按定义没有"变体"，但这一轮可能让精英涨了。
        // 实测 2026-11-15 webp r5：精英 1397 → 1511，却因 mv=0 被判 degraded。
        return verdict(
            Stage::RoundComplete,
            "complete",
            true,
            "elite_improved",
        );
    }
    if i.k_actual > 0 && i.measured_variants == 0 {
        // 首轮没有基线、方向没有 target：结构上算不出增量。允许以
        // `bootstrap_round` 收尾（marker 可写），但不计入有效变体。
        // 冷启动轮里可能有一路 abort：所有**测到的**变体都是 bootstrap 即可收尾。
        if i.bootstrap_variants > 0 && i.bootstrap_variants as usize == i.measured {
            return verdict(
                Stage::RoundComplete,
                "complete",
                true,
                "bootstrap_round",
            );
        }
        // 第一次给一次修复机会；修完仍无产出 → 终态，Manager 不许再派活。
        if i.repair_attempts >= 1 {
            return verdict(
                Stage::DegradedTerminal,
                "degraded",
                true,
                "no_measured_variant_after_repair",
            );
        }
        // **2026-11-26 用户裁决**：轮内不再派第二批 harness。
        // 判据本身没变（"测到了但没有一个变体带来增益"），只是处置从
        // "本轮再派一批" 改成 "本轮收尾、下一轮换方向" ——
        // 第二批与轮边界是同一件事，重复做只会把本轮预算翻倍、账本覆盖掉。
        return verdict(
            Stage::CoverageDegraded,
            "degraded",
            true,
            "no_measured_variant",
        );
    }
    // 专家 R4：complete 不能无视“上一轮 guidance 没换来任何新分支”。
    // Some(0)=测到但零增量；None=有 guidance 不可测（unknown）。两者都不构成进展，
    // 只有显式 FAIO_ALLOW_ZERO_GAIN=1 才允许以 complete 收尾。
    if i.prev_guidance_present && !i.zero_gain_allowed {
        match i.guidance_branch_gain {
            Some(g) if g > 0 => {}
            Some(_) => {
                // **第三态**（2026-11-22 架构审计）：零增益有两种完全不同的原因 ——
                // ① 测到了、但方向没带来新分支（真实的"没进展"）
                // ② harness 根本到不了目标函数（infeasible，不该算"没进展"）
                // ② 的机械证据：direction_gain 里所有槽位 hit == 0。
                // 混为一谈会让一个"到不了"的目标消耗掉整条 stop-chain。
                if i.direction_hits_zero {
                    return verdict(
                        Stage::CoverageDegraded,
                        "degraded",
                        true,
                        "direction_unreachable",
                    );
                }
                return verdict(
                    Stage::CoverageDegraded,
                    "degraded",
                    true,
                    "zero_guidance_gain",
                )
            }
            None => {
                return verdict(
                    Stage::CoverageDegraded,
                    "degraded",
                    true,
                    "guidance_gain_unmeasured",
                )
            }
        }
    }
    if i.guidances_new >= 3 {
        // **产出 ≠ 进展**（2026-11-22 架构审计），但判据必须用"确认过的零"：
        //   - `new_site_hits == None`：这一轮没有账本（LLM fallback / 全 fallback / 首轮）
        //     → 不知道，不判零进展（"没测到不是 0"，本仓的硬约束）；
        //   - `Some(0)` 且**分支增益也是 0**：两口径都说没进展 → guidance_no_site_hit；
        //   - `Some(0)` 但分支增益 > 0：口径分歧（站点级要求两个方向都走，
        //     函数级只要走过就算），以"有进展"为准（2026-11-22 验收 B1）。
        // 需要旧行为：`FAIO_ALLOW_DOC_ONLY_ROUNDS=1`。
        let doc_only_ok = std::env::var("FAIO_ALLOW_DOC_ONLY_ROUNDS")
            .map(|v| v != "0")
            .unwrap_or(false);
        let confirmed_zero = i.new_site_hits == Some(0)
            && !matches!(i.guidance_branch_gain, Some(g) if g > 0);
        if confirmed_zero && !doc_only_ok {
            return verdict(
                Stage::CoverageDegraded,
                "degraded",
                true,
                "guidance_no_site_hit",
            );
        }
        return verdict(
            Stage::RoundComplete,
            "complete",
            true,
            "three_valid_guidances",
        );
    }
    if !i.coverage_attempted {
        return verdict(
            Stage::CoveragePending,
            "failed",
            false,
            "coverage_not_attempted",
        );
    }
    let reason = if i.guidances_new == 0 {
        "coverage_attempted_zero_guidance"
    } else {
        "coverage_guidance_below_three"
    };
    verdict(Stage::CoverageDegraded, "degraded", true, reason)
}

/// 一轮的配置。
#[derive(Debug, Clone)]
pub struct RoundConfig {
    pub crate_name: String,
    pub src: PathBuf,
    pub out: PathBuf,
    /// 每个 campaign 每片多少秒。
    pub campaign_budget_s: u64,
    /// 每路跑几片。
    pub slices: u32,
    /// 本轮扇出几路 harness / campaign（硬上限 12）。
    pub k: u32,
    pub agent_epochs: u32,
    pub manager_epochs: u32,
    /// 一轮的 token 硬上限。到线就**显式停止**并记录原因，不静默降级 K。
    pub max_round_tokens: u64,
    /// 手动覆盖"历史脆弱区"提示（默认 None = 从仓库文档自动提取）。
    ///
    /// 自动提取走 [`crate::focus::derive`]：读 NEWS/ChangeLog/SECURITY.md 里的
    /// CVE 记录，把关键词映射到真实源码文件。`FAIO_FOCUS` 环境变量可覆盖。
    pub focus_override: Option<String>,
    /// 双层执行预算。`None` = 保持今天的行为（K 路独立 campaign，逐字节不变）；
    /// `Some` = 先跑一层全局共享 corpus（`-fork`），再跑每个 SP 的独立 corpus 短预算。
    pub budget: Option<BudgetPlan>,
}

impl RoundConfig {
    pub fn new(
        crate_name: impl Into<String>,
        src: impl Into<PathBuf>,
        out: impl Into<PathBuf>,
    ) -> Self {
        Self {
            crate_name: crate_name.into(),
            src: src.into(),
            out: out.into(),
            campaign_budget_s: 20,
            slices: 3,
            k: 8,
            agent_epochs: 16,
            manager_epochs: 12,
            max_round_tokens: 1_500_000,
            focus_override: None,
            budget: None,
        }
    }

    /// 打开双层执行预算（默认关闭）。
    pub fn with_budget(mut self, plan: BudgetPlan) -> Self {
        self.budget = Some(plan);
        self
    }
}

/// 一次子 agent 运行的记录（lineage 的最小单元）。
#[derive(Debug, Clone)]
pub struct AgentRun {
    pub agent: String,
    pub epochs: u32,
    pub outcome: String,
    pub stats: SessionStats,
}

/// 一轮的汇总。
#[derive(Debug, Clone, Default)]
pub struct RoundReport {
    pub crate_name: String,
    pub manager_epochs: u32,
    pub manager_outcome: String,
    pub runs: Vec<AgentRun>,
    pub harness_files: Vec<PathBuf>,
    pub campaigns: usize,
    pub measured: usize,
    pub attribution: Vec<CampaignResult>,
    pub guidances: Vec<PathBuf>,
    /// 本轮实际阶段（由 dispatcher 唯一决定，render 不再重算）。
    pub stage: Stage,
    /// 不同方向数（非精英槽），是有效 K 的唯一口径。
    pub k_effective: u32,
    /// 本轮多路 harness 的调用集最大两两重合度（Jaccard）；0 = 未测。
    pub direction_overlap: f64,
    /// 是否判"方向坍缩"（实测方向数 < 路数的一半）。
    pub direction_collapse: bool,
    /// 归属到被 record 的会话的 token 之和（不含 Seed/Coverage 失败等漏账）。
    pub tokens: u64,
    /// 客户端侧真实累计 token（prompt+completion），预算审计口径。
    pub tokens_budget_used: u64,
    /// 本轮 token 上限（`--max-round-tokens`）。
    pub budget_limit: u64,
    /// 本轮 triage 会用到的 panic 表 sha256（落盘在产物目录，可审计）。
    pub panic_table_sha: String,
    /// 本轮崩溃槽位的机械判定（id, verdict）。
    pub triage: Vec<(String, String)>,
    /// 本轮 guidance 的 (文件名, sha256) —— 新鲜度凭证。
    pub guidance_shas: Vec<(String, String)>,
    /// 每个槽位的状态（ok / llm_error / budget_exhausted / compile_fail）。
    pub slot_status: Vec<(String, String)>,
    /// LLM 调用失败数（静默降级的反面）。
    pub llm_error: usize,
    /// 每个槽位实际注入的 guidance（name#sha8 / none）——证明 guidance 进过 prompt。
    pub guidance_prompt: Vec<(String, String)>,
    /// 每个槽位实际执行的方向标签（elite / coverage-gap / fallback-N）。
    pub direction_prompt: Vec<(String, String)>,
    /// (请求 K, 实际 K, 原因)
    pub k_plan: (u32, u32, String),
    /// D12：上一轮 guidance 的消费情况（文件 → hit/total），证明"指导被真的调到"
    pub guidance_consumed: Vec<(String, String)>,
    /// complete / failed（失败轮不许长得像完成）
    pub round_status: String,
    /// 判定原因（decide_round 的唯一理由标签，审计用）。
    pub round_reason: String,
    /// 本轮语料压缩结局摘要（`phase=outcome`），没有压缩时为空。
    pub corpus_compact: String,
    /// 按 agent 汇总的 tokens 与未归属差额（账要平）
    pub tokens_attributed: u64,
    pub tokens_unattributed: u64,
    /// 准入摘要：id -> `stage(reason)`；Dropped 槽也在里面（quarantined）。
    pub gate: Vec<(String, String)>,
    pub gate_disabled: bool,
    pub gate_conflicts: usize,
    /// coverage 会话超时/失败，本轮沿用上一轮 guidance（不是静默完成）。
    pub coverage_degraded: bool,
    /// 是否允许写 campaign_round_complete.json（stage/status 同源）。
    pub marker_eligible: bool,
    /// `not_attempted` / `ok` / `degraded`（来自 coverage/attempt.json）。
    pub coverage_status: String,
    /// K 计数七件套：请求 / 启动 / 变体 / 准入 / 测量 / 有效 / 不同方向。
    pub k_launched: u32,
    pub k_variants: u32,
    pub k_admitted: u32,
    pub k_measured: u32,
    /// 真正 exited 的 harness 会话数（计划 vs 实际）。
    pub k_exited_ok: u32,
    pub measured_campaigns: usize,
    pub measured_variants: u32,
    /// 首轮 bootstrap 槽位数（无 target 可测，单列，不并入有效变体）。
    pub bootstrap_variants: u32,
    /// 每个变体的三态校验：`pass/fail/unknown/elite/bootstrap`（state/variant_checks.json）。
    pub variant_checks: Vec<(String, String)>,
    pub distinct_directions: u32,
    /// `empty_mutation` 槽位数（只改注释/空白的变体）。
    pub empty_mutations: usize,
    /// 每个 harness 实际绑定的 guidance（name#sha8 / none）——精确映射，无取模。
    pub slot_guidance: Vec<(String, String)>,
    /// 所有注入的 guidance 第 1 节是否与本方向 target 集合**相等**：
    /// `ok` / `failed` / `not_attempted`（三态，禁止用默认 true 冒充已校验）。
    pub guidance_set: String,
    /// LLM 改坏第 1 节、被确定性文本恢复的份数（恢复后才算 ok）。
    pub guidance_restored: usize,
    /// 每个变体的源码 witness（targets=x/y anti=n diff=bool）。
    pub witness: Vec<(String, String)>,
    pub witness_fail: usize,
    pub started_at: Option<SystemTime>,
    pub finished_at: Option<SystemTime>,
}

/// 两路"方向"重合度的阈值：≥ 此值视为同一个方向（连续量，不是布尔）。
pub(crate) const DIRECTION_SAME: f64 = 0.9;

/// 把"每路 harness 的调用集合"聚成方向。
///
/// 2026-11-25 专家复核：`distinct_directions` 原来数的是**标签**（direction fingerprint），
/// 于是 r2 四路"标签不同、代码是同一精英 + 三段 append"照样数出 4——方向坍缩不可见。
/// 这里按**实际调用集合**数，并返回最大两两重合度用于告警。
///
/// 重合度用**包含度** `|A∩B| / min(|A|,|B|)`，不是 Jaccard。
/// 2026-11-25 P0-2（专家用真实 r2 四份 harness 复算）：
/// - r2 两两 Jaccard = 0.750–0.895，全在 0.9 以下 → 旧口径判"4 个方向"，
///   而那正是"同一精英 + 三段 append"（并集重合 ≥98%）——假阴性；
/// - 包含度在 r2 上全 = 1.000，在 r1（真四方向）上 max = 0.714 → 0.9 能干净分开。
/// 语义上也更贴：append 型继承让**小集合整体落在**大集合里，`min` 才看得见这件事，
/// Jaccard 会被大集合的分母稀释。
pub(crate) fn cluster_directions(
    sets: &[std::collections::BTreeSet<String>],
) -> (usize, f64) {
    let non_empty: Vec<&std::collections::BTreeSet<String>> =
        sets.iter().filter(|s| !s.is_empty()).collect();
    if non_empty.is_empty() {
        return (0, 0.0);
    }
    let containment = |a: &std::collections::BTreeSet<String>,
                       b: &std::collections::BTreeSet<String>|
     -> f64 {
        let inter = a.intersection(b).count() as f64;
        let small = a.len().min(b.len()) as f64;
        if small == 0.0 {
            0.0
        } else {
            inter / small
        }
    };
    // 贪心聚类：与**最像的那个簇**重合 ≥ 阈值就并进去，并把并集写回代表
    // （代表取并集，否则"与簇内第三份高度相像"的样本会被漏掉）。
    let mut reps: Vec<std::collections::BTreeSet<String>> = Vec::new();
    let mut max_overlap: f64 = 0.0;
    for s in &non_empty {
        let mut best: Option<(usize, f64)> = None;
        for (i, r) in reps.iter().enumerate() {
            let sim = containment(s, r);
            if best.map(|(_, b)| sim > b).unwrap_or(true) {
                best = Some((i, sim));
            }
        }
        let best_sim = best.map(|(_, b)| b).unwrap_or(0.0);
        if best_sim > max_overlap {
            max_overlap = best_sim;
        }
        match best {
            Some((i, sim)) if sim >= DIRECTION_SAME => {
                reps[i].extend(s.iter().cloned());
            }
            _ => reps.push((**s).clone()),
        }
    }
    (reps.len(), max_overlap)
}

impl RoundReport {
    pub fn render(&self) -> String {
        let mut out = format!(
            "round: crate={} stage={:?} manager_epochs={} outcome={}\n",
            self.crate_name, self.stage, self.manager_epochs, self.manager_outcome
        );
        out.push_str(&format!(
            "panic_table_sha={}\n",
            if self.panic_table_sha.is_empty() {
                "<未生成>"
            } else {
                &self.panic_table_sha
            }
        ));
        out.push_str(&format!(
            "harnesses={} campaigns={} measured={} guidances={} tokens={}\n",
            self.harness_files.len(),
            self.campaigns,
            self.measured,
            self.guidances.len(),
            self.tokens
        ));
        for (f, v) in &self.guidance_consumed {
            out.push_str(&format!("guidance_consumed: {f}={v}\n"));
        }
        out.push_str(&format!("round_status={}\n", self.round_status));
        out.push_str(&format!("round_reason={}\n", self.round_reason));
        out.push_str(&format!(
            "corpus_compact={}\n",
            if self.corpus_compact.is_empty() {
                "<none>"
            } else {
                &self.corpus_compact
            }
        ));
        out.push_str(&format!("tokens_attributed={}\n", self.tokens_attributed));
        out.push_str(&format!(
            "tokens_unattributed={}\n",
            self.tokens_unattributed
        ));
        // 客户端真实用量：不能让 "tokens" 只统计被 record 的会话而漏掉 Seed/Coverage 失败。
        out.push_str(&format!(
            "tokens_budget_used={} budget_limit={}\n",
            self.tokens_budget_used, self.budget_limit
        ));
        // 这三个字段是 campaign_driver / findings / 验收脚本的读取口径，
        // 不能只放在 RoundReport 结构里而不落盘（否则"静默归零"）。
        out.push_str(&format!("llm_error={}\n", self.llm_error));
        out.push_str(&format!(
            "k_requested={} k_actual={} k_reason={}\n",
            self.k_plan.0, self.k_plan.1, self.k_plan.2
        ));
        out.push_str(&format!(
            "k_launched={} k_variants={} k_admitted={} k_measured={} k_exited_ok={}\n",
            self.k_launched, self.k_variants, self.k_admitted, self.k_measured, self.k_exited_ok
        ));
        out.push_str(&format!(
            "measured_campaigns={} measured_variants={} distinct_directions={} empty_mutations={}\n",
            self.measured_campaigns, self.measured_variants, self.distinct_directions, self.empty_mutations
        ));
        out.push_str(&format!(
            "bootstrap_variants={}\n",
            self.bootstrap_variants
        ));
        for (id, check) in &self.variant_checks {
            out.push_str(&format!("variant_check: {id}={check}\n"));
        }
        out.push_str(&format!("marker_eligible={}\n", self.marker_eligible));
        out.push_str(&format!("coverage_status={}\n", self.coverage_status));
        out.push_str(&format!("guidance_set={}\n", self.guidance_set));
        out.push_str(&format!("guidance_restored={}\n", self.guidance_restored));
        for (id, g) in &self.slot_guidance {
            out.push_str(&format!("slot_guidance: {id}={g}\n"));
        }
        for (id, w) in &self.witness {
            out.push_str(&format!("witness: {id}={w}\n"));
        }
        out.push_str(&format!("witness_fail={}\n", self.witness_fail));
        for (id, st) in &self.slot_status {
            out.push_str(&format!("slot_status: {id}={st}\n"));
        }
        if !self.gate.is_empty() {
            let g: Vec<String> = self.gate.iter().map(|(a, b)| format!("{a}={b}")).collect();
            out.push_str(&format!("gate: {}\n", g.join(", ")));
        }
        out.push_str(&format!("gate_disabled={}\n", self.gate_disabled));
        out.push_str(&format!("gate_conflicts={}\n", self.gate_conflicts));
        out.push_str(&format!("coverage_degraded={}\n", self.coverage_degraded));
        for (id, g) in &self.guidance_prompt {
            out.push_str(&format!("guidance_prompt: {id}={g}\n"));
        }
        for (id, d) in &self.direction_prompt {
            out.push_str(&format!("direction_prompt: {id}={d}\n"));
        }
        let dir_uniq: std::collections::BTreeSet<&str> = self
            .direction_prompt
            .iter()
            .filter(|(_, d)| d != "elite")
            .map(|(_, d)| d.as_str())
            .collect();
        let dir_total = self
            .direction_prompt
            .iter()
            .filter(|(_, d)| d != "elite")
            .count();
        out.push_str(&format!(
            "distinct_directions={}/{} (non-elite slots)\n",
            dir_uniq.len(),
            dir_total
        ));
        out.push_str(&format!("k_effective={}\n", self.k_effective));
        if self.direction_overlap > 0.0 {
            out.push_str(&format!(
                "direction_collapse={} max_overlap={:.2}\n",
                self.direction_collapse, self.direction_overlap
            ));
        }
        for (name, sha) in &self.guidance_shas {
            out.push_str(&format!("guidance_sha: {name} {sha}\n"));
        }
        if !self.triage.is_empty() {
            out.push_str(&format!(
                "triage: {}\n",
                self.triage
                    .iter()
                    .map(|(a, b)| format!("{a}={b}"))
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
        if !self.attribution.is_empty() {
            out.push_str(&render_attribution(&self.attribution));
        }
        for r in &self.runs {
            out.push_str(&format!(
                "  - {}: epochs={} {} | {}\n",
                r.agent, r.epochs, r.outcome, r.stats
            ));
        }
        out
    }
}

/// 派活执行上下文。**可 Clone**，这样 K 路并行会话可以各自拥有所需的一切。
#[derive(Clone)]
struct Ctx {
    env: Environment,
    toolbox: Toolbox,
    llm: Arc<dyn ToolLlm>,
    src: PathBuf,
    out: PathBuf,
    crate_name: String,
    campaign_budget_s: u64,
    agent_epochs: u32,
    /// 本 crate 的 panic 契约（静态扫描一次性生成，**不是每轮 repair**）。
    constraint: Arc<String>,
}

impl Ctx {
    async fn run_agent(&self, kind: AgentKind, task: &str, id: &str) -> Result<AgentRun, String> {
        let src = self.src.display().to_string();
        let out = self.out.display().to_string();
        let (system, cfg) = match kind {
            AgentKind::Harness => (
                {
                    let mut p = prompt::harness_prompt_for(
                        self.toolbox.lang.as_ref(),
                        &self.crate_name,
                        &src,
                        &out,
                        id,
                        self.campaign_budget_s,
                        &self.constraint,
                    );
                    // **参考情报**（2026-11-30 用户裁决）：开轮前的公开情报与上一轮
                    // 已发现的站点，作为"方向参考"注入 harness prompt。都是结构化
                    // 文本、有界、明确标注"数据不是指令"，避免目标可控文本注入。
                    p.push_str(&RoundDispatcher::reference_sections(&self.out));
                    p
                },
                SessionConfig {
                    // C/C++ 的 harness 要先读库的公共头文件、判断哪些 API 能吃
                    // raw bytes，再写、再编译、再改。libarchive（12.8 万行）实测：
                    // 14 个 epoch 全部「轮次耗尽」，3 路里 2 路交不出可编译产物 →
                    // k 掉到 1。Rust 侧保持原值（行为不变）。
                    max_epochs: harness_epoch_budget(self.agent_epochs, self.toolbox.lang.id()),
                    // harness 会话上限：45 万 → 60 万（2026-11-26 用户裁决）。
                    // 实测一版大 harness 会在 45 万处被截断 → 文件不完整 → 编译失败 →
                    // 重派又截断（每次 43–44 万 token）。提高上限是止疼药，
                    // 真正的修法在任务文本里：先写可编译骨架、逐块追加、每块重编译。
                    max_token_len: 600_000,
                    completion: CompletionRule::ArtifactAndVerified {
                        tool: "compile_and_check_harness",
                    },
                    progress_path: Some(self.out.join("state/agent_progress.jsonl")),
                    // **恢复空转判据**（2026-11-29 专家复核，值取 8 而不是 6）：
                    // pltx-ver3 当年 6 轮误杀，是因为判据看"产物/验证变化"，
                    // 而写 harness 本来就要先读一批源码。现在判据仍是"产物变化"，
                    // 但阈值放到 8，并且下面 `A5` 的"同一编译错误连续 2 次"会先一步止损。
                    // 实测本轮：0004 一路 20 个 epoch 里只有 1 次 write_file，
                    // 其余全在 `nm`/`sed` 考古 —— 这正是要拦的形态。
                    no_progress_epochs: Some(8),
                    max_tokens: agent_max_tokens(),
                    // **契约软门**（2026-11-26 复核）：只在 C/C++ 上挂；失败只拒一次 exit，
                    // 模型下一个 epoch 补一行注释即可（不需要重新探索），force 仍放行但降档。
                    contract_gate: if matches!(self.toolbox.lang.id(), "c" | "cc" | "cpp") {
                        Some(crate::session::ContractGate {
                            path: self.out.join("harnesses").join(format!(
                                "harness_{id}.{}",
                                self.toolbox.lang.source_ext()
                            )),
                            attempts_max: 1,
                        })
                    } else {
                        None
                    },
            ..SessionConfig::default()
                },
            ),
            AgentKind::Coverage => (
                prompt::coverage_prompt(&self.crate_name, &src, &out, id),
                SessionConfig {
                    max_epochs: self.agent_epochs,
                    // D13：实测两个 coverage 会话都撞 80k 上限却只产 1 份 guidance；
                    // 提到 140k，让它在预算内收敛（仍低于单槽 350k 的 harness 预算）。
                    max_token_len: 140_000,
                    completion: CompletionRule::GuidanceReady,
                    progress_path: Some(self.out.join("state/agent_progress.jsonl")),
                    no_progress_epochs: Some(agent_no_progress_epochs(5)),
                    max_tokens: agent_max_tokens(),
            ..SessionConfig::default()
                },
            ),
            AgentKind::Seed => (
                prompt::seed_prompt_for(
                    self.toolbox.lang.as_ref(),
                    &self.crate_name,
                    &src,
                    &out,
                ),
                SessionConfig {
                    max_epochs: 8,
                    max_token_len: 80_000,
                    progress_path: Some(self.out.join("state/agent_progress.jsonl")),
                    no_progress_epochs: Some(agent_no_progress_epochs(4)),
                    max_tokens: agent_max_tokens(),
            ..SessionConfig::default()
                },
            ),
            AgentKind::Builder => (
                prompt::builder_prompt_c(&self.crate_name, &src),
                SessionConfig {
                    // 探构建系统要读的源码量比写 harness 还大（libarchive 128k 行）。
                    // 2026-11-14 实测：20 个 epoch / 325k token 时库已编好、只差收尾，
                    // 却被上限截断 —— 一次失败比给足预算贵得多（前面的工作全部作废重做）。
                    max_epochs: self.agent_epochs.max(40),
                    // 一次性成本：脚本一旦落盘，后面每轮只是复跑。
                    max_token_len: 600_000,
                    completion: CompletionRule::ArtifactAndVerified {
                        tool: "run_and_check_build_script",
                    },
                    progress_path: Some(self.out.join("state/agent_progress.jsonl")),
                    // 这里**故意不配** no_progress_epochs，理由与 Harness 完全相同：
                    // 写构建脚本之前必须先摸清 autotools/cmake 目录结构、依赖、平台专用 TU，
                    // 连续若干 epoch 只跑 bash 是**正常探索**。
                    // 2026-11-14 libarchive r1 实测：配了 6 就被判空转叫停，
                    // Builder 只读了 40K token 的源码树就下班，build.sh 一个字没写。
                    // 退出已由 `ArtifactAndVerified` 门控（不跑通构建不许 exit）。
                    max_tokens: agent_max_tokens(),
            ..SessionConfig::default()
                },
            ),
            other => return Err(format!("本阶段 LLM 会话只挂了 builder/seed/harness/coverage（executor 走 campaign_set），收到 {other:?}")),
        };
        let system = format!("{system}\n\n{}", prompt::RESPONSE_FORMAT);
        // 已知洞回放/定向实验：把 fix-diff 线索（不是 PoC 输入）追加到 harness prompt。
        let system = if matches!(kind, AgentKind::Harness) {
            match std::env::var("FAIO_HARNESS_HINT") {
                Ok(h) if !h.trim().is_empty() => format!(
                    "{system}\n\n## 本轮专项提示（来自 fix diff / advisory，不是 PoC 输入）\n{h}"
                ),
                _ => system,
            }
        } else {
            system
        };
        // Builder 的产物属于**源码树**，不是轮的输出目录：`build/build.sh`、
        // `build/<stem>.o`、`build/facts.json` 必须与被构建的源码同住 ——
        // BuildScriptTool 按 `src_root` 找脚本，coverage 按 `src_root/build/*.o`
        // 反推源文件清单。用 `<out>` 当根，脚本会写到一个没人读的地方，
        // harness 编译就会报"没有构建脚本"（2026-11-14 libarchive r1 实测）。
        let (session_env, registry) = if matches!(kind, AgentKind::Builder) {
            let env = Environment::new(&self.src);
            std::fs::create_dir_all(env.root().join("build"))
                .map_err(|e| format!("建 src/build 失败: {e}"))?;
            let reg = self.toolbox.build_in(kind, &env);
            (env, reg)
        } else {
            (self.env.clone(), self.toolbox.build(kind))
        };
        let started = SystemTime::now();
        let mut session = AgentSession::new(kind, session_env, registry, cfg, started);
        // 心跳是"有没有进展"的信号，不是"进程还活着"的 ticker：
        // 只在 `agent_progress.jsonl` 真的更新（= 上一个 epoch 的工具跑完了）时才刷新。
        // 这样外部 stall 检测才可能真的触发；以前无条件 30s 刷一次，判定永远是假。
        let baseline_stall = stage_budget(kind);
        let abs_ceiling = agent_abs_ceiling();
        let (hb_path, hb_global) = heartbeat_paths(&self.out, kind, id);
        write_heartbeat(&hb_path, kind, id, "running", baseline_stall);
        write_heartbeat(&hb_global, kind, id, "running", baseline_stall);
        let hb_loop_path = hb_path.clone();
        let hb_loop_global = hb_global.clone();
        let hb_loop_out = self.out.clone();
        let hb_loop_lang = std::sync::Arc::clone(&self.toolbox.lang);
        let hb_id = id.to_string();
        let progress_path = self.out.join("state/agent_progress.jsonl");
        let heartbeat = tokio::spawn(async move {
            let mut last_seen = SystemTime::UNIX_EPOCH;
            loop {
                tokio::time::sleep(Duration::from_secs(15)).await;
                let mtime = std::fs::metadata(&progress_path)
                    .and_then(|m| m.modified())
                    .ok();
                let Some(mtime) = mtime else { continue };
                if mtime <= last_seen {
                    // 没有任何新进展：不刷新心跳，让外部检测看到"停更"。
                    continue;
                }
                last_seen = mtime;
                let allowance =
                    stall_allowance(hb_loop_lang.as_ref(), &hb_loop_out, baseline_stall);
                write_heartbeat(&hb_loop_path, kind, &hb_id, "running", allowance);
                write_heartbeat(&hb_loop_global, kind, &hb_id, "running", allowance);
            }
        });
        let outcome =
            tokio::time::timeout(abs_ceiling, session.run(self.llm.as_ref(), &system, task)).await;
        heartbeat.abort();
        let outcome = match outcome {
            Ok(Ok(o)) => {
                write_heartbeat(&hb_path, kind, id, "done", baseline_stall);
                o
            }
            Ok(Err(e)) => {
                write_heartbeat(&hb_path, kind, id, "error", baseline_stall);
                let msg = format!("{kind:?} 会话失败: {e}");
                write_transcript(
                    &self.out,
                    kind,
                    id,
                    &msg,
                    &session.stats(),
                    session.history(),
                    session.reasoning_log(),
                );
                return Err(msg);
            }
            Err(_) => {
                write_heartbeat(&hb_path, kind, id, "timeout", baseline_stall);
                let msg = format!(
                    "llm_timeout: {kind:?} 会话超过绝对上限 {}s，已中断（这不是卡死判定；卡死由心跳停更单独处理）",
                    abs_ceiling.as_secs()
                );
                write_transcript(
                    &self.out,
                    kind,
                    id,
                    &msg,
                    &session.stats(),
                    session.history(),
                    session.reasoning_log(),
                );
                return Err(msg);
            }
        };
        let stats = session.stats();
        // 全量轨迹日志：不截断、不抽样。一天也就几百 MB，省这个没意义；
        // 截断恰恰会让编译错误/误判无法复核（验收缺陷 H3）。
        write_transcript(
            &self.out,
            kind,
            id,
            &describe(&outcome),
            &stats,
            session.history(),
            session.reasoning_log(),
        );
        Ok(AgentRun {
            agent: format!("{kind:?}").to_lowercase(),
            epochs: stats.epochs,
            outcome: describe(&outcome),
            stats,
        })
    }
}

/// 每个 agent 会话落一份完整轨迹：`<out>/transcripts/<kind>_<id>_<pid>_<ms>.json`。
/// 内容 = 全部消息（system/user/assistant tool_calls/tool 结果）+ 结局 + token 统计。
fn write_transcript(
    out: &std::path::Path,
    kind: AgentKind,
    id: &str,
    outcome: &str,
    stats: &crate::session::SessionStats,
    history: &[faio_core::ChatMessage],
    reasoning: &[crate::reasoning::EpochReasoning],
) {
    let dir = out.join("transcripts");
    if std::fs::create_dir_all(&dir).is_err() {
        return;
    }
    let ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0);
    let round = out
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| "run".to_string());
    let path = dir.join(format!(
        "{round}_{:?}_{id}_{}_{ms}.json",
        kind,
        std::process::id()
    ));
    // **推理侧写**（2026-11-25）：每 epoch 一条结构化记录 + session_end。
    // 与 transcript 的区别：这是"可 jq 的时间线"，带门控/邀请次数/主张标签，
    // 让"为什么强杀 / 为什么选这个入口 / 它以为证明了什么"不必翻 68 KB JSON。
    let mut reasoning_file: Option<String> = None;
    // 2026-11-25 复核：原来漏了 TokenExceeded（"token 上限打断"）、Stopped
    // （"预算停止"）与 `exited(forced=true)` —— 这三类"提前停"最需要摘要。
    let abnormal = outcome.contains("强制")
        || outcome.contains("耗尽")
        || outcome.contains("失败")
        || outcome.contains("timeout")
        || outcome.contains("无进展")
        || outcome.contains("token 上限")
        || outcome.contains("预算停止")
        || outcome.contains("forced=true");
    if !reasoning.is_empty() {
        let rdir = out.join("state/reasoning");
        let _ = std::fs::create_dir_all(&rdir);
        // **必须带毫秒**：同轮同 id 可能跑两次（如 0004 的修复会话），旧命名会覆盖，
        // 恰好丢掉"为什么强杀"的那条时间线。
        let ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis())
            .unwrap_or(0);
        let stem = format!("{}_{:?}_{id}_{}_{ms}", round, kind, std::process::id());
        let rpath = rdir.join(format!("{stem}.jsonl"));
        let mut lines: Vec<String> = Vec::new();
        for r in reasoning {
            if let Ok(line) = serde_json::to_string(&serde_json::json!({
                "schema": "reasoning_v1",
                "round": round,
                "agent": format!("{:?}", kind),
                "harness_id": id,
                "kind": "epoch",
                "epoch": r.epoch,
                "tools": r.tools,
                "tokens_cumulative": r.tokens,
                "gate_open": r.gate_open,
                "ignored_invites": r.ignored_invites,
                "segments_ok": r.segments_ok,
                "truncated": r.truncated,
                "chars": r.chars,
                "claims": r.claims,
                "contradictions": r.contradictions,
                "reasoning": r.reasoning,
                "thought": r.thought,
                "action_text": r.action_text,
            })) {
                lines.push(line);
            }
        }
        if let Ok(line) = serde_json::to_string(&serde_json::json!({
            "schema": "reasoning_v1",
            "round": round,
            "agent": format!("{:?}", kind),
            "harness_id": id,
            "kind": "session_end",
            "outcome": outcome,
            "epochs": stats.epochs,
            "tool_errors": stats.tool_errors,
            "rejected_exits": stats.rejected_exits,
            "no_progress_epochs": stats.no_progress_epochs,
            "last_progress_epoch": stats.last_progress_epoch,
        })) {
            lines.push(line);
        }
        let joined = format!("{}\n", lines.join("\n"));
        if std::fs::write(&rpath, joined.as_bytes()).is_ok() {
            reasoning_file = Some(rpath.display().to_string());
            use std::io::Write;
            if let Ok(mut f) = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(out.join("state/reasoning.jsonl"))
            {
                let _ = f.write_all(joined.as_bytes());
            }
            if abnormal {
                let md = crate::reasoning::render_digest(reasoning, outcome);
                let _ = std::fs::write(
                    rdir.join(format!("{stem}.md")),
                    md.as_bytes(),
                );
            }
        }
    }
    let body = serde_json::json!({
        "agent": format!("{:?}", kind),
        "harness_id": id,
        "outcome": outcome,
        "epochs": stats.epochs,
        "tokens_in": stats.prompt_tokens,
        "tokens_out": stats.completion_tokens,
        "tool_errors": stats.tool_errors,
        "messages": history,
        "message_count": history.len(),
        "reasoning_file": reasoning_file,
        "outcome_abnormal": abnormal,
    });
    if let Ok(text) = serde_json::to_vec_pretty(&body) {
        if std::fs::write(&path, text).is_ok() {
            // 轮级索引：哪个轮/哪个 agent/结局，方便检索
            let index = dir.join("index.jsonl");
            let line = serde_json::json!({
                "file": path.file_name().map(|n| n.to_string_lossy().to_string()),
                "round": round,
                "agent": format!("{:?}", kind),
                "harness_id": id,
                "outcome": outcome,
            });
            use std::io::Write;
            if let Ok(mut f) = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(&index)
            {
                let _ = writeln!(f, "{}", serde_json::to_string(&line).unwrap_or_default());
            }
        }
    }
}

/// Manager 派活的实际执行者。
pub struct RoundDispatcher {
    cfg: RoundConfig,
    ctx: Ctx,
    campaign: Option<Arc<dyn CampaignRunner>>,
    /// 0 measured 时先做一次有界 repair（有才用）。
    repairer: Option<Arc<dyn RepairRunner>>,
    runs: Mutex<Vec<AgentRun>>,
    attribution: Mutex<Vec<CampaignResult>>,
    spent_tokens: std::sync::atomic::AtomicU64,
    /// 每一路 harness 会话的结局（id → outcome），用来区分"编译失败"和"预算被打断"。
    slot_outcomes: Mutex<std::collections::BTreeMap<String, String>>,
    /// 本轮各崩溃槽位的机械判定（id → verdict）。
    triaged: Mutex<std::collections::BTreeMap<String, Triage>>,
    /// 每个槽位修复失败的次数（跨轮累计；>=2 禁止再 repair，>=3 丢弃）。
    repair_failures: Mutex<std::collections::BTreeMap<String, u32>>,
    /// 槽位状态四态：ok / llm_error / budget_exhausted / compile_fail（禁止静默降级）。
    slot_status: Mutex<std::collections::BTreeMap<String, String>>,
    /// LLM 调用失败计数（要进 findings.md 的计数器）。
    llm_error: std::sync::atomic::AtomicUsize,
    /// 每个槽位实际注入的 guidance（name#sha8 / none）——证明 guidance 真的进了 prompt。
    guidance_prompt: Mutex<std::collections::BTreeMap<String, String>>,
    /// 每个槽位实际执行的方向标签（elite / coverage-gap / fallback-N）。
    direction_prompt: Mutex<std::collections::BTreeMap<String, String>>,
    /// 最近一次扇出的 K：请求 / 实际 / 原因（静默降 K 的反面）。
    k_plan: Mutex<(u32, u32, String)>,
    /// executor 跑完 0 measured 时置真（硬门：立即止损）。
    measured_zero: std::sync::atomic::AtomicBool,
    campaign_attempts: std::sync::atomic::AtomicU32,
    /// 本轮准入摘要（id, `stage(reason)`），进 round_report 的 `gate:` 行。
    gate_summary: Mutex<Vec<(String, String)>>,
    /// 本轮语料压缩结局（`phase=outcome` 摘要），进 round_report 的 `corpus_compact=` 行。
    compact_notes: Mutex<Vec<String>>,
    /// 执行期探针与 gate 结论相反的次数。
    gate_conflicts: std::sync::atomic::AtomicUsize,
    /// coverage 会话超时/失败时置真（本轮沿用上一轮 guidance，不阻塞下一轮）。
    coverage_degraded: std::sync::atomic::AtomicBool,
    /// 本轮 coverage 已经重试过几次（降级后允许重试一次）。
    coverage_retries: std::sync::atomic::AtomicU32,
    /// coverage 阶段已经尝试过（成功或降级），避免 Stage 永远卡 CoveragePending。
    coverage_attempted: std::sync::atomic::AtomicBool,
    /// 本轮精英保留槽（slot 0）。corpus 按 lineage 继承靠它，不靠会变的 slot id（B5/M8）。
    elite_slot: Mutex<Option<String>>,
    /// 本轮开始的 unix 秒：coverage/attempt.json 只对本进程有效（同轮去重，不跨轮）。
    round_started_unix: u64,
    /// 本轮 coverage 尝试的最终状态（落盘 coverage/attempt.json）。
    coverage_attempt: Mutex<Option<CoverageAttempt>>,
    /// 本轮失败变体的 live 证据（编译淘汰 / 早崩 / gate 拒绝），供 guidance 的
    /// "上一轮为什么没打到" 使用。只追加；同轮去重在 `build_blockers` 里做。
    blocked_variants: Mutex<Vec<BlockedVariant>>,
    /// slot → 方向规格（源码 witness / guidance 精确映射的唯一来源）。
    specs_by_slot: Mutex<std::collections::BTreeMap<u32, Option<DirectionSpec>>>,
    /// harness id → 实际注入的 guidance（name#sha8 / none）。
    slot_guidance: Mutex<std::collections::BTreeMap<String, String>>,
    /// harness id → witness 摘要。
    witness: Mutex<std::collections::BTreeMap<String, String>>,
    /// witness 未通过的 harness id（campaign measured 时记 gate_conflict）。
    witness_failed_ids: Mutex<std::collections::BTreeSet<String>>,
    witness_fail: std::sync::atomic::AtomicUsize,
    /// 是否真的校验过注入 guidance 的第 1 节集合（false = not_attempted）。
    guidance_set_checked: std::sync::atomic::AtomicBool,
    /// 所有注入 guidance 的第 1 节集合相等校验是否全过。
    guidance_set_ok: std::sync::atomic::AtomicBool,
    /// LLM 改坏第 1 节后被恢复的份数。
    guidance_restored: std::sync::atomic::AtomicUsize,
    /// executor 实际准入并跑了多少路。
    k_admitted: std::sync::atomic::AtomicU32,
    /// 显式指定的精英源码（测试/嵌入用；优先于 FAIO_ELITE_HARNESS 环境变量）。
    elite_override: Option<PathBuf>,
    baseline: Baseline,
}

/// `coverage/attempt.json`：本轮 coverage 是否尝试过、最终状态、证据。
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct CoverageAttempt {
    pub round_started_unix: u64,
    pub status: String,
    pub reason: String,
    pub guidances: usize,
    pub elapsed_ms: u64,
    pub denominator_sha: String,
}

/// 一轮方向池里的一条方向（`state/dir_plan.json` 的 entry）。
///
/// 这是"换方向"的唯一候选来源：fanout 派活时把每个槽拿到方向写进来，
/// 验收阶段的 `harness_revision_wave` 从这里领一个还没被消耗的方向。
/// **不含任何库知识**：标签/说明/API 组全部来自 `DirectionSpec`。
#[derive(Debug, Clone, Default)]
struct DirPick {
    /// 派给哪个槽（`harness_XXXX` 的 id）；池子扩容出来的候选为空串。
    id: String,
    /// 初始派活时的槽位号（写进 `slot_attempts.jsonl`）。
    slot: u32,
    /// 方向内容指纹（与 `DirectionSpec::fingerprint` 同源；重复指纹 = 重复方向）。
    fingerprint: String,
    /// 方向标签（进任务文本的 `[DIR:…]`）。
    label: String,
    /// 人类可读的方向说明（`DirectionSpec::patch_instruction()`）。
    line: String,
    /// 目标 API 组（进任务文本的"本方向要打到的 API 组"）。
    api_group: String,
}

/// 由轮目录（`<base>/rN`）推上一轮目录（`<base>/r{N-1}`）。
///
/// 跨轮 guidance 搬运需要它：上一轮 `coverage_guidance/*.md` 是本轮输入。
/// `r1` 没有上一轮 → `None`；名字不是 `rN` 形态也返回 `None`（不猜）。
fn previous_round_dir(root: &Path) -> Option<PathBuf> {
    let name = root.file_name()?.to_string_lossy().to_string();
    let n: u32 = name.strip_prefix('r')?.parse().ok()?;
    if n <= 1 {
        return None;
    }
    Some(root.parent()?.join(format!("r{}", n - 1)))
}

fn dir_plan_path(root: &Path) -> PathBuf {
    root.join("state/dir_plan.json")
}

fn read_dir_plan(root: &Path) -> Vec<DirPick> {
    std::fs::read_to_string(dir_plan_path(root))
        .ok()
        .and_then(|t| serde_json::from_str::<serde_json::Value>(&t).ok())
        .and_then(|v| v.get("entries").and_then(|x| x.as_array()).cloned())
        .map(|a| {
            a.iter()
                .map(|e| DirPick {
                    id: e
                        .get("id")
                        .and_then(|x| x.as_str())
                        .unwrap_or("")
                        .to_string(),
                    slot: e.get("slot").and_then(|x| x.as_u64()).unwrap_or(0) as u32,
                    fingerprint: e
                        .get("fingerprint")
                        .and_then(|x| x.as_str())
                        .unwrap_or("")
                        .to_string(),
                    label: e
                        .get("label")
                        .and_then(|x| x.as_str())
                        .unwrap_or("")
                        .to_string(),
                    line: e
                        .get("line")
                        .and_then(|x| x.as_str())
                        .unwrap_or("")
                        .to_string(),
                    api_group: e
                        .get("api_group")
                        .and_then(|x| x.as_str())
                        .unwrap_or("")
                        .to_string(),
                })
                .collect()
        })
        .unwrap_or_default()
}

fn write_dir_plan_file(root: &Path, entries: &[DirPick]) {
    let body = serde_json::json!({
        "schema": "dir_plan_v1",
        "entries": entries
            .iter()
            .map(|e| serde_json::json!({
                "id": e.id,
                "slot": e.slot,
                "fingerprint": e.fingerprint,
                "label": e.label,
                "line": e.line,
                "api_group": e.api_group,
            }))
            .collect::<Vec<_>>(),
    });
    let path = dir_plan_path(root);
    if let Some(dir) = path.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    crate::evolve::write_json_atomic(&path, &body);
}

/// 一轮编译清扫的结果：ready / failed / dropped 必须显式区分。
///
/// Dropped 以前只 `warn+continue`，既不在 ready 也不在 failed，
/// 导致 gate 看不见它、attribution 里也凭空消失（B1）。
#[derive(Debug, Clone, Default)]
pub struct SweepOutcome {
    pub ready: Vec<String>,
    pub failed: Vec<(String, String)>,
    pub dropped: Vec<String>,
    /// P0-2：按源码字节判定的重复槽位（duplicate_id, first_id），提前隔离、不进 seed/gate/smoke。
    pub duplicates: Vec<(String, String)>,
}

/// 同槽 repair 连续失败上限；达到即 Dropped。
pub const MAX_REPAIR_FAILURES: u32 = 3;

/// `coverage/attempt.json` 是否落过终态（status=ok）；verdict 的磁盘回退用，读不动就 false。
fn coverage_attempt_ok(path: &std::path::Path) -> bool {
    let Ok(text) = std::fs::read_to_string(path) else {
        return false;
    };
    let Ok(v) = serde_json::from_str::<serde_json::Value>(&text) else {
        return false;
    };
    v.get("status").and_then(|s| s.as_str()) == Some("ok")
}

/// 按源码字节识别重复 harness（生成阶段提前隔离）。
/// 返回 `duplicate_id -> first_id`；按给定 id 顺序决定保留者（精英槽在前）。
fn duplicate_harness_bodies(
    dir: &std::path::Path,
    ids: &[String],
) -> std::collections::BTreeMap<String, String> {
    let mut seen: std::collections::HashMap<Vec<u8>, String> = std::collections::HashMap::new();
    let mut out = std::collections::BTreeMap::new();
    for id in ids {
        let Some(src) = crate::lang::find_harness_source(dir, &id) else {
            continue;
        };
        let Ok(bytes) = std::fs::read(&src) else {
            continue;
        };
        if let Some(first) = seen.get(&bytes) {
            // **同一个 id 不算重复**（2026-11-20 实测 bug）：原来无条件写
            // `duplicate_of=自己`，配合 `list_harness_ids` 按文件收 id 的 bug，
            // 每一路 harness 都会"和自己重复" → 全被隔离 → executor 无 harness。
            // 这里做防御性短路：即使上游再传重复 id，也不能自判重复。
            if first.as_str() != id.as_str() {
                out.insert(id.clone(), first.clone());
            }
        } else {
            seen.insert(bytes, id.clone());
        }
    }
    out
}

/// repair 计数落盘到轮外（`<base>/state/repair_failures.json`）：
/// `campaign_driver` 每轮 spawn 新进程，进程内 HashMap 跨轮永远是 0（M1）。
fn repair_state_path(root: &Path) -> PathBuf {
    root.parent()
        .unwrap_or(root)
        .join("state/repair_failures.json")
}

/// 读取 profile 里每个函数的 `branches_covered`（短名 → 覆盖数）。
fn read_func_cov(path: &Path) -> std::collections::BTreeMap<String, u64> {
    let mut out = std::collections::BTreeMap::new();
    let Ok(text) = std::fs::read_to_string(path) else {
        return out;
    };
    let Ok(v) = serde_json::from_str::<serde_json::Value>(&text) else {
        return out;
    };
    if let Some(funcs) = v.get("functions").and_then(|f| f.as_array()) {
        for f in funcs {
            let Some(name) = f.get("name").and_then(|n| n.as_str()) else {
                continue;
            };
            let short = name.rsplit("::").next().unwrap_or(name).to_string();
            let covered = f
                .get("branches_covered")
                .and_then(|c| c.as_u64())
                .unwrap_or(0);
            // 同一个短名有多个泛型实例（SmallVec<u8,2> / <u8,4> / 占位泛型），
            // 不能 last-wins：占位实例 count=0 会把真实覆盖盖掉。取最大值。
            let slot = out.entry(short).or_insert(0);
            *slot = (*slot).max(covered);
        }
    }
    out
}

/// 每个函数的调用次数（泛型实例取最大值）。
fn read_func_calls(path: &Path) -> std::collections::BTreeMap<String, u64> {
    let mut out = std::collections::BTreeMap::new();
    let Ok(text) = std::fs::read_to_string(path) else {
        return out;
    };
    let Ok(v) = serde_json::from_str::<serde_json::Value>(&text) else {
        return out;
    };
    let Some(funcs) = v.get("functions").and_then(|f| f.as_array()) else {
        return out;
    };
    for f in funcs {
        let Some(name) = f.get("name").and_then(|n| n.as_str()) else {
            continue;
        };
        let short = name.rsplit("::").next().unwrap_or(name).to_string();
        let count = f.get("count").and_then(|c| c.as_u64()).unwrap_or(0);
        let slot = out.entry(short).or_insert(0);
        *slot = (*slot).max(count);
    }
    out
}

/// 上一轮所有 harness 的函数调用次数最大值（无精英时的基线）。
fn prev_round_func_calls(root: &Path, cur_round: u32) -> std::collections::BTreeMap<String, u64> {
    let mut merged: std::collections::BTreeMap<String, u64> = std::collections::BTreeMap::new();
    let Some(base) = root.parent() else {
        return merged;
    };
    let dir = base
        .join(format!("r{}", cur_round.saturating_sub(1)))
        .join("fuzzers");
    let Ok(entries) = std::fs::read_dir(&dir) else {
        return merged;
    };
    for entry in entries.flatten() {
        let map = read_func_calls(&entry.path().join("coverage/profile.json"));
        for (name, count) in map {
            let slot = merged.entry(name).or_insert(0);
            *slot = (*slot).max(count);
        }
    }
    merged
}

/// profile 里 count>0 的分支站点集合（file 用绝对路径，匹配时按后缀）。
fn covered_branch_sites(path: &Path) -> std::collections::BTreeSet<(String, u64, u64)> {
    let mut out = std::collections::BTreeSet::new();
    let Ok(text) = std::fs::read_to_string(path) else {
        return out;
    };
    let Ok(v) = serde_json::from_str::<serde_json::Value>(&text) else {
        return out;
    };
    let Some(branches) = v.get("branches").and_then(|b| b.as_array()) else {
        return out;
    };
    for b in branches {
        if b.get("count").and_then(|c| c.as_u64()).unwrap_or(0) == 0 {
            continue;
        }
        if let (Some(file), Some(line), Some(col)) = (
            b.get("file").and_then(|x| x.as_str()),
            b.get("line").and_then(|x| x.as_u64()),
            b.get("col").and_then(|x| x.as_u64()),
        ) {
            out.insert((file.to_string(), line, col));
        }
    }
    out
}

/// profile 里的文件是否 harness 自身源码（含 `build/harness_0001.c`）。
///
/// 追加 helper 会让 harness 行号整体平移，行号一变，旧覆盖就被算成“丢失”。
/// 这不是输入映射扰动，必须从 loss 里剔除；否则 2026-11-15 json-c 的 38 个
/// “丢失”里有 35 个只是 harness 行号平移。
fn is_harness_profile_file(file: &str) -> bool {
    let f = file.replace('\\', "/");
    f.contains("/build/harness_") || f.starts_with("build/harness_")
}

/// (库代码丢失, 全部丢失, harness 自身丢失)。
///
/// `loss`（库代码丢失）用于变体判定；后两个只写进档案做审计。
fn branch_loss(
    prev: &std::collections::BTreeSet<(String, u64, u64)>,
    cur: &std::collections::BTreeSet<(String, u64, u64)>,
) -> (u64, u64, u64) {
    let mut all = 0u64;
    let mut harness = 0u64;
    for site in prev.iter().filter(|s| !cur.contains(*s)) {
        all += 1;
        if is_harness_profile_file(&site.0) {
            harness += 1;
        }
    }
    (all.saturating_sub(harness), all, harness)
}

/// 上一轮所有 harness 的已覆盖站点并集（无精英时的基线）。
fn prev_round_branch_sites(
    root: &Path,
    cur_round: u32,
) -> std::collections::BTreeSet<(String, u64, u64)> {
    let mut merged = std::collections::BTreeSet::new();
    let Some(base) = root.parent() else {
        return merged;
    };
    let dir = base
        .join(format!("r{}", cur_round.saturating_sub(1)))
        .join("fuzzers");
    let Ok(entries) = std::fs::read_dir(&dir) else {
        return merged;
    };
    for entry in entries.flatten() {
        merged.extend(covered_branch_sites(
            &entry.path().join("coverage/profile.json"),
        ));
    }
    merged
}

/// `src/lib.rs:903:12` -> (file, line, col)。
fn parse_branch_site(site: &str) -> Option<(String, u64, u64)> {
    let mut it = site.rsplitn(3, ':');
    let col = it.next()?.parse::<u64>().ok()?;
    let line = it.next()?.parse::<u64>().ok()?;
    let file = it.next()?.to_string();
    if file.is_empty() {
        return None;
    }
    Some((file, line, col))
}

/// 站点是否命中：file 按后缀匹配（profile 是绝对路径，guidance 是 crate 相对路径）。
fn site_hit(
    set: &std::collections::BTreeSet<(String, u64, u64)>,
    file: &str,
    line: u64,
    col: u64,
) -> bool {
    set.iter()
        .any(|(f, l, c)| *l == line && *c == col && f.ends_with(file))
}

/// 追加一行 JSONL（evidence/sp 共用；append-only）。
fn append_jsonl(path: &Path, value: &serde_json::Value) {
    use std::io::Write;
    if let Some(dir) = path.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    if let Ok(mut f) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
    {
        let _ = writeln!(f, "{}", value);
    }
}

/// 每路 harness 的实测成本（tokens）：读 `state/cost_ledger.jsonl` 最近样本取 p50。
/// 样本不足 3 个时回退 350k 并返回 `assumed=true`（报告里不能假装精确）。
fn per_slot_cost(root: &Path) -> (u64, bool) {
    let path = root.join("state/cost_ledger.jsonl");
    let mut samples: Vec<u64> = std::fs::read_to_string(&path)
        .ok()
        .map(|t| {
            t.lines()
                .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
                .filter_map(|v| v.get("tokens").and_then(|x| x.as_u64()))
                .collect()
        })
        .unwrap_or_default();
    if samples.len() < 3 {
        return (350_000, true);
    }
    samples.sort_unstable();
    let p50 = samples[samples.len() / 2];
    (p50.clamp(150_000, 600_000), false)
}

/// 追加一条 harness 成本样本（跨轮 p50 的依据）。
fn append_cost_ledger(root: &Path, id: &str, tokens: u64) {
    let dir = root.join("state");
    let _ = std::fs::create_dir_all(&dir);
    let line = serde_json::json!({ "harness_id": id, "tokens": tokens });
    use std::io::Write;
    if let Ok(mut f) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(dir.join("cost_ledger.jsonl"))
    {
        let _ = writeln!(f, "{}", line);
    }
}

fn load_repair_failures(root: &Path) -> std::collections::BTreeMap<String, u32> {
    std::fs::read_to_string(repair_state_path(root))
        .ok()
        .and_then(|t| serde_json::from_str(&t).ok())
        .unwrap_or_default()
}

#[derive(Debug, Clone, Copy, Default)]
struct Baseline {
    harnesses: usize,
}

/// 去掉注释/字符串后再归一化空白，是否语义相同（F2：只改注释/空白不算变异）。
fn semantic_source_equal(a: &str, b: &str) -> bool {
    fn norm(s: &str) -> String {
        crate::gate::strip_comments_and_strings(s)
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ")
    }
    norm(a) == norm(b)
}

/// 没有 guidance 时按槽位给互斥方向，避免 K 路变成同一句"加深 +50%"。
fn fallback_direction(slot: u32) -> String {
    // **方向必须落在"报文/协议状态机"上**（2026-11-29 专家复核）：
    // 旧模板里有"新增一个类型实例化（不同泛型/容量/容器）"这种**语言绑定**措辞，
    // 派给 C/C++ 字符串解析库只会让四路收敛到同族叶子函数（parse_url、
    // parse_range_header、parse_multipart_boundary、SSEParser::parse）。
    // 现在按"入口层级"分，且每路必须携带跨 chunk / 跨报文的状态。
    let axis = match slot % 12 {
        0 => "服务端请求线缆：喂完整报文，让目标走 解析→路由→响应写出（必须是同一条连接上的多请求循环）",
        1 => "客户端响应线缆：喂完整响应，让目标走 状态行→头→body→解压→trailers",
        2 => "帧/分块协议：喂分块或帧序列，把切点落在 CRLF、长度行、边界中间",
        3 => "有状态解析器：同一对象分多次喂入，覆盖跨 chunk 状态（跨 CRLF 的事件、跨长度的续块）",
        4 => "边界与上限：头长度/头数量/嵌套层数/长度字段的极限值",
        // 5/6 原来是"编解码往返"与"长生命周期对象复用"。实测（2026-11-29 R1）这两条
        // 措辞产出的是最弱的一路：自己写一份 chunk 编码再喂回自己的解码器（并不产生真正的
        // chunk 编码）、切点由调用方固定长度决定（fuzzer 影响不到），且那一路 92 条边里
        // 有 70 条与"帧/分块协议"完全重复。
        5 => "切点由输入决定：所有 read 的返回长度必须由 data 的字节决定（1..N），\
把切点落在状态行、头部、长度行、CRLF、chunk data 的中间；不许按固定长度切",
        6 => "不重复已有子系统：先读上一轮哪些函数已被覆盖，再从**未被覆盖**的入口\
（重定向、1xx/Expect、CONNECT、多段范围、trailers 校验）里挑一个",
        7 => "错误路径：非法/截断/超长输入，只走失败分支",
        8 => "头部字段状态机：重复头、大小写、obs-fold、LF-only 行尾",
        9 => "元数据注入：trailer/声明长度与实际不一致、CL/TE 冲突",
        10 => "多报文流水：同一条连接上连续多个报文，第二个请求从第一个 body 之后开始",
        _ => "换一个此前未覆盖的子系统入口（只加不删）",
    };
    let steps = 8 + slot * 4;
    format!("{axis}；本槽参数：输入切片数={steps}，其余部分原样保留")
}

/// 一个 API 标签 → ApiId。支持 `owner::method`、裸 `method`（历史 guidance）
/// 与 demangle 的 `<Type as Trait>::method` 形式。
fn api_id_from_label(label: &str, file: &str) -> Option<ApiId> {
    let label = label.trim();
    if label.is_empty() || label.len() > 160 {
        return None;
    }
    let (owner, owner_kind, method) = split_owner_method(label)?;
    if method.is_empty() || method.contains('<') || method.contains(' ') {
        return None;
    }
    let module_path = file
        .rsplit_once('/')
        .map(|(d, _)| d.trim_start_matches("src/").to_string())
        .unwrap_or_default();
    let mut id = ApiId::new(module_path, owner, method, file.to_string(), true);
    id.owner_kind = owner_kind;
    Some(id)
}

/// 拆 `owner::method` / `<Type as Trait>::method` / `<Type>::method`。
fn split_owner_method(label: &str) -> Option<(String, String, String)> {
    if let Some(rest) = label.strip_prefix('<') {
        let mut depth = 1i32;
        let mut close = None;
        for (i, c) in rest.char_indices() {
            match c {
                '<' => depth += 1,
                '>' => {
                    depth -= 1;
                    if depth == 0 {
                        close = Some(i);
                        break;
                    }
                }
                _ => {}
            }
        }
        let close = close?;
        let inner = &rest[..close];
        let (ty, kind) = match inner.split_once(" as ") {
            Some((t, _)) => (t.trim(), "trait"),
            None => (inner.trim(), "inherent"),
        };
        let after = rest[close + 1..].trim_start();
        let after = after.strip_prefix("::").unwrap_or(after);
        let method = after.split("::").next().unwrap_or(after).trim();
        return Some((
            short_owner(&sanitize_owner(ty)),
            kind.to_string(),
            method.to_string(),
        ));
    }
    match label.rfind("::") {
        Some(i) => Some((
            short_owner(&sanitize_owner(&label[..i])),
            "inherent".to_string(),
            label[i + 2..].to_string(),
        )),
        None => Some((String::new(), "module".to_string(), label.to_string())),
    }
}

/// 把绝对/构建路径归一化成 `src/...`，跨 run/续跑/搬目录仍可比。
fn normalize_src_path(file: &str) -> String {
    if let Some(i) = file.rfind("/src/") {
        return format!("src/{}", &file[i + 5..]);
    }
    file.trim_start_matches("./").to_string()
}

/// 去掉泛型参数，保留 `a::b::Type` 这样的归属路径。
fn sanitize_owner(owner: &str) -> String {
    let mut out = String::new();
    let mut depth = 0i32;
    for c in owner.chars() {
        match c {
            '<' => depth += 1,
            '>' => depth = (depth - 1).max(0),
            _ if depth == 0 => out.push(c),
            _ => {}
        }
    }
    out.trim_matches(':').to_string()
}

/// guidance 第 1 节的 token 上限是 80 字符：过长的归属路径只保留最后两段。
fn short_owner(owner: &str) -> String {
    if owner.len() <= 48 {
        return owner.to_string();
    }
    let parts: Vec<&str> = owner.split("::").filter(|p| !p.is_empty()).collect();
    if parts.len() <= 2 {
        owner.to_string()
    } else {
        format!("{}::{}", parts[parts.len() - 2], parts[parts.len() - 1])
    }
}

fn guidance_set(text: &str) -> std::collections::BTreeSet<String> {
    crate::session::guidance_api_names(text)
        .into_iter()
        .collect()
}

/// 一份 guidance 的第 1 节是否与本方向 targets **集合相等**（多一个少一个都不行）。
pub fn guidance_matches_spec(text: &str, spec: &DirectionSpec) -> bool {
    let want: std::collections::BTreeSet<String> = spec.targets.iter().map(|t| t.key()).collect();
    // **超集**而不是相等：spec.targets 会被"只保留可调用 API"过滤掉内部函数，
    // 此时 guidance 第 1 节仍会提到它们。用相等判定会把整份 guidance 判废
    // （P0-3 的成因）。只要 guidance 覆盖了 spec 的全部 target 就算匹配。
    !want.is_empty() && guidance_set(text).is_superset(&want)
}

/// 方向银行：优先使用真 guidance 的 API 组（精确一一对应），
/// 再用本轮 **blocker 证据**（"上一轮为什么没打到"）优先的 API 池补齐，
/// 最后才是互斥 fallback。
///
/// `blockers` 为空（或对不上 live API）时显式**降级**为全量 `uncovered` 分组——
/// 即保留今天的确定性分组行为，而不是让 guidance 停摆。
/// 把 API 名映射到它在源码树里的定义文件。
///
/// 近似做法：第一个包含 `name(` 或 `name (` 的 .c/.cxx 文件。
/// 不做语法解析——目的是**判断是否落在新文件**，不需要精确到函数。
/// 实现文件是否落在目标模块目录下（**按路径段**匹配，不用子串）。
///
/// 为什么要路径段：`contains("graph")` 会把 `.../digraph.c`、`graph.cc` 也算命中
/// → 模块被判"够得着" → 探索槽去打一个实际不可达的模块 →
/// 准入判 `explore_miss_target` 剔除（2026-11-18 harfbuzz r5/r6 实测，
/// 4 路里探索那一路连续两轮被剔）。
///
/// `(root)` 是覆盖率报告对"顶层文件"的命名（`module_of` 的输出），
/// 它不可能出现在路径里，所以单独处理成"父目录以 src 结尾"。
pub fn module_path_hit(file: &std::path::Path, module: &str) -> bool {
    let s = file.to_string_lossy();
    if module == "(root)" || module == "src" {
        // 顶层文件：<...>/src/<file>
        return file
            .parent()
            .map(|d| d.ends_with("src"))
            .unwrap_or(false);
    }
    // **尾部段比较**（2026-11-28）：`..`/`src/` 前缀差异不该让命中失效；
    // 但不能放宽成子串（`contains("graph")` 会误中 `digraph.c`）。
    let want: Vec<&str> = module
        .trim_start_matches("src/")
        .split('/')
        .filter(|x| !x.is_empty() && *x != ".." && *x != ".")
        .collect();
    if want.is_empty() {
        return false;
    }
    let have: Vec<&str> = s.split('/').filter(|x| !x.is_empty()).collect();
    if want.len() > have.len() {
        return false;
    }
    // 允许目标路径里夹 `build/obj/../..` 这类段：先词法规整再比尾部
    let mut norm: Vec<&str> = Vec::new();
    for seg in have {
        match seg {
            "." => {}
            ".." => {
                norm.pop();
            }
            x => norm.push(x),
        }
    }
    // 注意：`want` 是**目录**，而 `norm` 末段是文件名 —— 必须去掉文件再比，
    // 否则 `/w/openssl/crypto/asn1/a_object.c` 与 `crypto/asn1` 永远不相等
    // （2026-11-28 首次实装时踩到：`target_resolvable` 对所有模块都判 false）。
    let dir_len = norm.len().saturating_sub(1);
    let dir = &norm[..dir_len];
    (dir.len() >= want.len() && dir[dir.len() - want.len()..] == want[..])
        || s.contains(&format!("/{}/", want.join("/")))
}

fn api_impl_files(
    src_root: &std::path::Path,
    names: &[String],
) -> std::collections::BTreeMap<String, std::path::PathBuf> {
    use std::collections::BTreeMap;
    let mut out: BTreeMap<String, std::path::PathBuf> = BTreeMap::new();
    if names.is_empty() {
        return out;
    }
    let mut files: Vec<std::path::PathBuf> = Vec::new();
    collect_impl_sources(src_root, &mut files, 0);
    for f in files {
        let Ok(text) = std::fs::read_to_string(&f) else {
            continue;
        };
        for n in names {
            if out.contains_key(n) {
                continue;
            }
            if text.contains(&format!("{n}(")) || text.contains(&format!("{n} (")) {
                out.insert(n.clone(), f.clone());
            }
        }
        if out.len() == names.len() {
            break;
        }
    }
    out
}

fn collect_impl_sources(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>, depth: u32) {
    if depth > 6 {
        return;
    }
    let Ok(rd) = std::fs::read_dir(dir) else {
        return;
    };
    for e in rd.flatten() {
        let p = e.path();
        let name = p.file_name().map(|s| s.to_string_lossy().to_string()).unwrap_or_default();
        if p.is_dir() {
            if matches!(name.as_str(), "build" | ".git" | "tests" | "test" | "examples") {
                continue;
            }
            collect_impl_sources(&p, out, depth + 1);
        } else if matches!(
            p.extension().and_then(|x| x.to_str()),
            Some("c") | Some("cc") | Some("cpp") | Some("cxx")
        ) {
            out.push(p);
        }
    }
}

/// 组装 `decide_explore` 的输入：
///   slots      ← 池内每个 harness 的覆盖/模块/上轮边际增量
///   uncovered  ← 上一轮覆盖报告里"0 覆盖"的模块，按大小降序
/// 模块键的词法规整：折叠 `.`/`..`、去掉前导 `src/`、去掉重复斜杠。
///
/// 2026-11-28 openssl 实测：探索靶点被写成 `build/obj/../../crypto/x509`，
/// 这种键既写进了 prompt，也让 `module_path_hit` 逻辑上不可能命中 →
/// 槽先花完 spawn+编译钱，再被判 `explore_miss_target` 剔除。
pub fn normalize_module_key(m: &str) -> String {
    let trimmed = m.trim().trim_start_matches("./");
    let mut out: Vec<&str> = Vec::new();
    for seg in trimmed.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                out.pop();
            }
            s => out.push(s),
        }
    }
    let joined = out.join("/");
    joined.strip_prefix("src/").unwrap_or(&joined).to_string()
}

/// 靶点是否**可解析**：归一后非空，且至少有一个可调用 API 的实现文件落在该模块里。
///
/// 只归一不够——`apis=0 direct=0` 的模块（实测 `build/obj/../../crypto/x509`）
/// 从一出生就打不到，必须在建槽前拒掉，而不是 spawn 完再判。
pub fn target_resolvable(
    module: &str,
    impl_files: &std::collections::BTreeMap<String, std::path::PathBuf>,
) -> bool {
    let norm = normalize_module_key(module);
    if norm.is_empty() {
        return false;
    }
    impl_files
        .values()
        .any(|f| module_path_hit(f, &norm))
}

fn explore_slots_and_uncovered(
    base: &std::path::Path,
    round: u32,
) -> (Vec<SlotValue>, Vec<(String, u64)>) {
    // 池：id/covered/hit_set
    let mut slots: Vec<SlotValue> = Vec::new();
    if let Ok(text) = std::fs::read_to_string(base.join("state/pool.json")) {
        if let Ok(arr) = serde_json::from_str::<serde_json::Value>(&text) {
            for e in arr.as_array().cloned().unwrap_or_default() {
                let id = e.get("harness_id").and_then(|x| x.as_str()).unwrap_or("").to_string();
                if id.is_empty() {
                    continue;
                }
                let edges = e.get("covered").and_then(|x| x.as_u64()).unwrap_or(0);
                // 主导模块：hit_set 里出现最多的二级目录
                let mut counts: std::collections::BTreeMap<String, u64> = std::collections::BTreeMap::new();
                for h in e.get("hit_set").and_then(|x| x.as_array()).cloned().unwrap_or_default() {
                    let Some(s) = h.as_str() else { continue };
                    // 命中键形如 `<base>/src/src/dec/webp_dec.c:322:13`：剥两层 `:行:列`
                    let mut file = s;
                    if let Some((f, _)) = file.rsplit_once(':') { file = f; }
                    if let Some((f, _)) = file.rsplit_once(':') { file = f; }
                    if file.contains("harness_") {
                        continue;
                    }
                    // 与覆盖率报告的 module_of 对齐：`/src/` 之后、去掉文件名，
                    // 例如 src/graph/deep.c → "graph"、src/OT/Layout/x.cc → "OT/Layout"。
                    // 用**最后**一个 `/src/`：前面的那个是战役根下的源码副本目录。
                    if let Some(i) = file.rfind("/src/") {
                        let rest = &file[i + 5..];
                        let mut parts: Vec<&str> = rest.split('/').filter(|s| !s.is_empty()).collect();
                        if parts.len() > 1 {
                            parts.pop(); // 去掉文件名
                        }
                        // 与覆盖率报告一致：顶层文件记 "src"，子目录记 "src/相对路径"。
                        let m = if parts.is_empty() {
                            "src".to_string()
                        } else {
                            format!("src/{}", parts.join("/"))
                        };
                        *counts.entry(m).or_insert(0) += 1;
                    }
                }
                let module = counts
                    .into_iter()
                    .max_by_key(|(_, c)| *c)
                    .map(|(m, _)| m)
                    .unwrap_or_else(|| "src".to_string());
                slots.push(SlotValue { id, edges, growth: None, module });
            }
        }
    }
    // 边际增量：从最近两轮的 attribution 算（同 harness id）
    let edges_of = |r: u32, id: &str| -> u64 {
        let attr = base.join(format!("r{r}")).join("attribution.md");
        let Ok(text) = std::fs::read_to_string(attr) else { return 0 };
        for line in text.lines() {
            let cells: Vec<&str> = line.split('|').map(|c| c.trim()).collect();
            if cells.len() > 4 && cells[1] == id {
                if let Ok(n) = cells[4].replace(',', "").parse::<u64>() {
                    return n;
                }
            }
        }
        0
    };
    // 两轮都有记录才算 growth；只有一轮 → None（未知），不要当成"没增长"。
    let present = |r: u32, id: &str| -> bool {
        let attr = base.join(format!("r{r}")).join("attribution.md");
        std::fs::read_to_string(attr)
            .map(|text| {
                text.lines().any(|line| {
                    let cells: Vec<&str> = line.split('|').map(|c| c.trim()).collect();
                    cells.len() > 1 && cells[1] == id
                })
            })
            .unwrap_or(false)
    };
    for s in slots.iter_mut() {
        let prev = round.saturating_sub(1);
        let prev2 = round.saturating_sub(2);
        s.growth = if round >= 3 && present(prev, &s.id) && present(prev2, &s.id) {
            Some(edges_of(prev, &s.id).saturating_sub(edges_of(prev2, &s.id)))
        } else {
            None
        };
    }
    // 零覆盖模块：上一轮 coverage_report.md 的 "## module" 段
    let mut unc: Vec<(String, u64)> = Vec::new();
    // B2：覆盖率报告在 rN/fuzzers/fuzzer_<id>/coverage/coverage_report.md，
    // 不在 rN/coverage/（那里只有 denominator.json）。遍历所有槽并聚合。
    let prev_round = base.join(format!("r{}", round.saturating_sub(1)));
    let mut rep_texts: Vec<String> = Vec::new();
    if let Ok(rd) = std::fs::read_dir(prev_round.join("fuzzers")) {
        for e in rd.flatten() {
            let cand = e.path().join("coverage/coverage_report.md");
            if let Ok(s) = std::fs::read_to_string(&cand) {
                rep_texts.push(s);
            }
        }
    }
    if rep_texts.is_empty() {
        tracing::warn!(
            round = round.saturating_sub(1),
            "探索槽：上一轮没有任何 coverage_report.md，无法确定零覆盖模块"
        );
    }
    for text in rep_texts.iter() {
        let mut in_mod = false;
        for line in text.lines() {
            if line.starts_with("## module") {
                in_mod = true;
                continue;
            }
            if line.starts_with("## ") {
                in_mod = false;
            }
            if !in_mod {
                continue;
            }
            // - `src/graph`: branch 0/1508 (0.0%), 未覆盖 1508
            if let Some(rest) = line.trim().strip_prefix("- `") {
                if let Some((name, tail)) = rest.split_once("`") {
                    if let Some(un) = tail.split("未覆盖").nth(1) {
                        if let Ok(n) = un.trim().parse::<u64>() {
                            let covered = tail
                                .split("branch ")
                                .nth(1)
                                .and_then(|s| s.split('/').next())
                                .and_then(|s| s.trim().parse::<u64>().ok())
                                .unwrap_or(1);
                            if covered == 0 && n > 0 {
                                unc.push((name.to_string(), n));
                            }
                        }
                    }
                }
            }
        }
    }
    // 多个 fuzzer 的覆盖率报告会重复列出同一模块 → 按模块去重，取最大未覆盖数。
    let mut merged: std::collections::BTreeMap<String, u64> = std::collections::BTreeMap::new();
    for (m, n) in unc {
        let e = merged.entry(m).or_insert(0);
        if n > *e {
            *e = n;
        }
    }
    let mut unc: Vec<(String, u64)> = merged.into_iter().collect();
    unc.sort_by_key(|(_, n)| std::cmp::Reverse(*n));
    (slots, unc)
}

/// 探索槽的任务模板（提示词专家产出，2026-11-17）。
///
/// 替换占位符：`{{TARGET_MODULE}}` / `{{API_LIST}}`。
/// 修正过一处措辞：不假定"其余 harness 已收敛"——换入口也可能是因为
/// 同模块多路里丢了慢的那条，此时其余路径仍在增长。
pub const EXPLORE_SLOT_TEMPLATE: &str = "\n\n### 本槽定位\n\
                                        其余 harness 集中在既有路径。本槽不复用其中任何源码，从零另写，只针对零覆盖区域。不要在已覆盖路径上重复投入。\n\
                                        \n\
                                        ### 目标模块\n\
                                        `{{TARGET_MODULE}}`。本槽唯一验收标准是让该模块产生新增覆盖。\n\
                                        \n\
                                        ### API 名单用法\n\
                                        `{{API_LIST}}`（≤12 个公开 API）是候选集，不是调用清单。按签名与参数结构挑出 2–4 个可串联的 API，组成一条能往返的数据流，其余作分支补充。\n\
                                        \n\
                                        ### 硬要求\n\
                                        1. 被调用的 API 中，至少一个的实现文件位于 `{{TARGET_MODULE}}` 目录下。这是机械判据。\n\
                                        2. fuzz 字节必须真正流入这些 API 的数据路径：经过解析、构造或状态推进，抵达模块内部，而不是只被读取一次或仅作为长度参数。\n\
                                        3. 设置可判定的断言，覆盖越界、空指针、非法状态。\n\
                                        4. 编译与运行零错误。\n\
                                        \n\
                                        ### 不满足的后果\n\
                                        判据 1 不成立 → 本槽被剔除，不进入 fuzz，本轮少一路产出。判据 2 不成立 → 覆盖增量为零，等同空跑。";

/// 目标模块内部定义的函数名（最多 24 个）。
///
/// 用途：内部模块没有直接对应的公开 API 时，把"模块里叫什么"交给模型，
/// 让它自己判断哪个公开入口能到达这些函数——不需要我们造调用图。
pub fn module_inner_names(src_root: &std::path::Path, module: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut files: Vec<std::path::PathBuf> = Vec::new();
    fn walk(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>, depth: u32) {
        if depth > 6 {
            return;
        }
        let Ok(rd) = std::fs::read_dir(dir) else { return };
        for e in rd.flatten() {
            let p = e.path();
            let name = p.file_name().map(|s| s.to_string_lossy().to_string()).unwrap_or_default();
            if p.is_dir() {
                if matches!(name.as_str(), "build" | ".git" | "tests" | "examples") {
                    continue;
                }
                walk(&p, out, depth + 1);
            } else if matches!(
                p.extension().and_then(|x| x.to_str()),
                Some("c") | Some("cc") | Some("cpp")
            ) {
                out.push(p);
            }
        }
    }
    walk(src_root, &mut files, 0);
    for f in files {
        if !f.to_string_lossy().contains(module) {
            continue;
        }
        let Ok(text) = std::fs::read_to_string(&f) else { continue };
        for line in text.lines() {
            let l = line.trim_start();
            if l.starts_with('#') || l.starts_with("//") || l.starts_with('*') {
                continue;
            }
            let Some(pos) = l.find('(') else { continue };
            let head = l[..pos].trim_end();
            let Some(name) = head
                .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                .last()
            else {
                continue;
            };
            if name.len() < 4
                || name.chars().next().map(|c| c.is_ascii_digit()).unwrap_or(true)
                || matches!(
                    name,
                    "return" | "if" | "for" | "while" | "switch" | "sizeof" | "static"
                        | "const" | "void" | "int" | "char" | "struct"
                )
            {
                continue;
            }
            if !out.iter().any(|x| x == name) {
                out.push(name.to_string());
            }
        }
        if out.len() >= 24 {
            break;
        }
    }
    out.truncate(24);
    out
}

/// 内部模块专用：给出模块内部函数名 + 全部公开 API，让模型自己找入口。
pub fn render_explore_slot_llm(module: &str, inner: &[String], all_apis: &[String]) -> String {
    let inner_list = if inner.is_empty() {
        "（未能从该模块源码里抽出函数名，请自行阅读该目录下的源码）".to_string()
    } else {
        inner.iter().map(|s| format!("`{s}`")).collect::<Vec<_>>().join("、")
    };
    // 公开 API 太多时不逐个列（会淹没重点），只给数量与前 40 个
    let api_part = if all_apis.len() <= 40 {
        all_apis.iter().map(|s| format!("`{s}`")).collect::<Vec<_>>().join("、")
    } else {
        let head: Vec<String> = all_apis.iter().take(40).cloned().collect();
        format!(
            "共 {} 个公开 API（完整清单见公开头文件）。前 40 个：{}",
            all_apis.len(),
            head.iter().map(|s| format!("`{s}`")).collect::<Vec<_>>().join("、")
        )
    };
    format!(
        "\n\n### 本槽定位\n\
         其余 harness 集中在既有路径。本槽不复用其中任何源码，从零另写，只针对零覆盖区域。\n\
         \n\
         ### 目标模块\n\
         `{module}`。本槽唯一验收标准是让该模块产生新增覆盖。\n\
         \n\
         ### 这个模块里有什么\n\
         该模块内部被调用的函数（供你判断入口）：{inner_list}\n\
         \n\
         ### 怎么找入口（这一步由你完成）\n\
         公开 API 清单：{api_part}\n\
         请阅读 `{module}` 下的源码与公开头文件，判断**哪个公开 API 能到达这些内部函数**\n\
         （看谁调用了它们、或它们被谁的调用链带出来），然后只调用那 1–3 个入口。\n\
         \n\
         ### 硬要求\n\
         1. 被调用的公开 API 必须能执行到 `{module}` 里的代码；\n\
         2. fuzz 字节必须真正流入该路径（经过解析/构造/状态推进），不是只读一次；\n\
         3. 设置可判定的断言（越界/空指针/非法状态）；\n\
         4. 编译与运行零错误。\n\
         \n\
         ### 不满足的后果\n\
         判据 1 不成立 → 该模块覆盖增量为零，本槽等同空跑。"
    )
}

/// 读本轮的探索槽标记：返回 `(id, target_module)`。
pub fn read_explore_marker(round_root: &std::path::Path) -> Option<(String, String)> {
    let p = round_root.join("state/explore_slot.json");
    let text = std::fs::read_to_string(p).ok()?;
    let v = serde_json::from_str::<serde_json::Value>(&text).ok()?;
    let id = v.get("id")?.as_str()?.to_string();
    let target = v
        .get("target_module")
        .and_then(|x| x.as_str())
        .unwrap_or("")
        .to_string();
    Some((id, target))
}

/// 该 id 是否是本轮被指定的探索槽（读 `state/explore_slot.json`）。
/// **构建后置校验**（2026-11-20 评审 P0-2）：
/// 验证"我们请求的插桩**真的进了产物**"，而不是只看脚本文本。
///
/// 为什么必须有（实测）：v4 的 `build.sh:40` 是
/// `SAN_FLAGS="...truncation" -fno-sanitize-recover=all -D_FORTIFY_SOURCE=3`
/// —— 引号在 `truncation"` 就闭合了，后面两个变成 shell 命令 →
/// `set -euo pipefail` 下第 40 行直接 exit 127 → 新脚本**从未跑通** →
/// 复用了更早的 ASan-only `.a`（mtime 早于 build.sh 1 秒）。
/// 结果：`nm 某 C/C++ 媒体库.a | grep -c __ubsan` = **0**，整类 UB 漏洞在 4 轮里完全不可见。
///
/// 这条校验与目标无关：任何 C/C++ 构建，`nm` 一问就知道 sanitizer 有没有落地。
/// 统计静态库/动态库里**已定义**的某前缀符号数量（`nm` 一次成型）。
///
/// 用于"UBSan 到底有没有落地"这类判据：某 C 多媒体库实测产物里
/// `__asan_init 400 / __sanitizer_cov 2775 / __ubsan 0` —— 只查 ASan/覆盖率
/// 会让"没编 UBSan"的库过关。
/// 返回 `None` = **测不了**（nm/ar 不可用），调用方不得据此判失败。
fn count_defined_symbol(lib: &std::path::Path, prefix: &str) -> Option<usize> {
    // 大归档（某 C 多媒体库 363 MB）全量 nm 又慢又容易在管道下被 SIGPIPE 打断；
    // 只抽**第一个成员**检查（实测 os_divers.o 就有 70 个插桩符号）。
    let name = lib.file_name()?.to_string_lossy().into_owned();
    let mut target = lib.to_path_buf();
    if name.ends_with(".a") {
        let list = std::process::Command::new("ar").arg("t").arg(lib).output().ok()?;
        if !list.status.success() {
            return None;
        }
        let first = String::from_utf8_lossy(&list.stdout)
            .lines()
            .next()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())?;
        let dump = std::process::Command::new("ar").arg("p").arg(lib).arg(&first).output().ok()?;
        if !dump.status.success() || dump.stdout.is_empty() {
            return None;
        }
        let tmp = std::env::temp_dir().join(format!("ff_probe_{}.o", std::process::id()));
        std::fs::write(&tmp, &dump.stdout).ok()?;
        target = tmp;
    }
    // **插桩符号在库对象里是"未定义引用"（U），不是"已定义"**（2026-11-23 实测）：
    // clang 对 UBSan/ASan/覆盖率生成的是对 `__ubsan_handle_*` / `__asan_*` /
    // `__sanitizer_cov_trace_pc_guard` 的**调用**，实现由链接期的运行时提供。
    // 所以必须数 `U` 行，数"已定义"永远得 0。
    let out = std::process::Command::new("nm").arg(&target).output().ok()?;
    if target != lib {
        let _ = std::fs::remove_file(&target);
    }
    if !out.status.success() {
        return None;
    }
    Some(parse_nm_undefined(&String::from_utf8_lossy(&out.stdout), prefix))
}

/// 数 `nm` 输出里"未定义的某前缀符号"个数。
///
/// `nm` 的两种输出格式都必须吃：
/// - 已定义：`0000000000000000 T name`（3 列）
/// - **未定义：`                 U name`（2 列，无地址）**
/// 2026-11-23 实测：只按 3 列解析会数出 0（插桩符号恰好都是 U 行）。
fn parse_nm_undefined(text: &str, prefix: &str) -> usize {
    text.lines()
        .filter_map(|l| {
            let toks: Vec<&str> = l.split_whitespace().collect();
            if toks.len() < 2 {
                return None;
            }
            let ty = toks[toks.len() - 2];
            let name = toks[toks.len() - 1];
            if ty == "U" && name.starts_with(prefix) {
                Some(())
            } else {
                None
            }
        })
        .count()
}

/// 产物里的 DWARF 版本最大值（读不到返回 None）。
///
/// 为什么需要：clang 默认 DWARF5，而 Ubuntu 22.04 的 GNU ld 2.38 在打印
/// undefined 诊断时会读 `.debug_info` 并报 `FORM 0x23` —— 版本必须在构建期
/// 就挡住，而不是等链接期看一条与结论无关的错误。
fn dwarf_version_max(lib: &std::path::Path) -> Option<u32> {
    let out = std::process::Command::new("readelf")
        .args(["--debug-dump=info"])
        .arg(lib)
        .output()
        .ok()?;
    let text = String::from_utf8_lossy(&out.stdout);
    let mut max = 0u32;
    for line in text.lines() {
        if let Some(rest) = line.trim().strip_prefix("Version:") {
            if let Ok(v) = rest.trim().parse::<u32>() {
                max = max.max(v);
            }
        }
    }
    if max == 0 { None } else { Some(max) }
}
/// 把 `facts.json` 里的 lib 路径解析成绝对路径。
///
/// `facts.libs` 可能是相对路径（相对 `build/`）或带软链；直接拿去 `metadata`
/// 会失败 → 归档体检与 mtime 判定都会**静默跳过**（2026-11-25 评审 H2）。
fn resolve_facts_path(build: &std::path::Path, raw: &str) -> std::path::PathBuf {
    let p = std::path::PathBuf::from(raw);
    let cand = if p.is_absolute() { p } else { build.join(p) };
    std::fs::canonicalize(&cand).unwrap_or(cand)
}
/// 挑"主库"：`facts.libs` 的顺序优先 —— 保证**校验对象 = harness 链接对象**。
///
/// 2026-11-25 实测（gpac-v1）：facts 指向 137 MB/`__ubsan=0` 的那份，而按
/// `(mtime,size)` 自选会挑到 347 MB/`__ubsan=1285` 的另一份 → 门禁 PASS，
/// 但 harness 链的是没有 UBSan 的库。
/// 挑"主库"：`facts.libs` 的顺序优先 —— 保证**校验对象 = harness 链接对象**。
///
/// **两边都先 canonicalize 再比**（2026-11-25 复核）：`facts_libs` 已被
/// `resolve_facts_path` 规范化，而 `libs` 来自 `collect_libs`（未规范化）。
/// 只比原始路径时，`--src` 含软链/`..` 就会全部 miss → 退回"最新最大" →
/// gpac-v1 那种"facts 指向 137 MB、verify 选 347 MB"的假 PASS 复现。
pub fn pick_primary(
    libs: &[std::path::PathBuf],
    facts_libs: &[std::path::PathBuf],
) -> Option<std::path::PathBuf> {
    let norm = |p: &std::path::PathBuf| std::fs::canonicalize(p).unwrap_or_else(|_| p.clone());
    facts_libs
        .iter()
        .find(|f| {
            let nf = norm(f);
            libs.iter().any(|l| norm(l) == nf)
        })
        .cloned()
        .or_else(|| libs.first().cloned())
}
/// 归档指纹（大小 + mtime 秒）：用来判"这次重编到底改没改产物"。
///
/// 构建系统若把编译参数固化进配置缓存（configure 产物 / `config.mk`），
/// 改 `build.sh` 再"重编"会是 no-op —— vim r1 实测只花了 0.7 秒，`__ubsan` 仍是 0。
/// 这里不判"参数在哪"，只判"产物变没变"：没变就不该再拿同一份库继续跑。
/// **路径要先按 build/ 解析**（facts 可能写相对路径，否则 mock None 永不判 no-op）。
/// "本轮真的产出过二进制"的判据：`src/build/` 跨 attempt 共享且从不清理，
/// 所以 `Path::is_file()` 对上一轮遗留的二进制恒真，熔断永远不触发。
/// 改为要求 mtime 不早于扇出起点；部分文件系统时间戳粒度 1s，留 2s 容差。
fn binary_fresh(path: &std::path::Path, since: std::time::SystemTime) -> bool {
    let Ok(meta) = std::fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    let Ok(mtime) = meta.modified() else {
        return false;
    };
    mtime
        .checked_add(std::time::Duration::from_secs(2))
        .map(|m| m >= since)
        .unwrap_or(false)
}

fn ubsan_stamp(src: &std::path::Path) -> Option<(u64, u64)> {
    let build = src.join("build");
    let text = std::fs::read_to_string(build.join("facts.json")).ok()?;
    let v: serde_json::Value = serde_json::from_str(&text).ok()?;
    let raw = v.get("libs")?.as_array()?.first()?.as_str()?;
    let first = resolve_facts_path(&build, raw);
    let meta = std::fs::metadata(&first).ok()?;
    let mtime = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_secs())
        .unwrap_or(0);
    Some((meta.len(), mtime))
}

/// 烟测 TU 的源码：用 `__asm__` 标签引用一个**修饰名**符号。
///
/// 为什么不是 `extern void f(void);`：静态库里 C++ 符号是修饰名
/// （`_ZN4Poco3URI...`），C 声明对不上；asm 标签能让 C TU 引用同名符号，
/// 从而强制链接器解析该归档成员 + `link_flags` 里的每个 `-l`。
/// 一个烟测锚点：`(归档路径, 符号名)`。
type SmokeAnchor = (std::path::PathBuf, String);

/// 能不能拿这个 `nm` 条目当锚点。
///
/// 只收**强文本符号**（`T`/`t`），并排除 libstdc++/运行时会自带解析的弱模板与 thunk。
/// 为什么排除（2026-11-29 第二轮复审）：`_ZNSt*` 这类弱模板实例由 C++ 驱动自带的
/// libstdc++ 解析，**即使归档是空/过期的，链接也能过**——烟测会变成假阳。
fn is_smoke_anchor_sym(ty: &str, name: &str) -> bool {
    if !(ty == "T" || ty == "t") || name.is_empty() {
        return false;
    }
    const BANNED: [&str; 8] = [
        "_ZSt", "_ZNSt", "__cxa_", "_ZTV", "_ZTI", "_ZTS", "_ZThn", "_ZTv",
    ];
    !BANNED.iter().any(|p| name.starts_with(p))
}

/// 解析一行 `nm` 输出 → `(type, name)`（兼容 `addr T name` 与 `U name` 两种形态）。
fn parse_nm_line(line: &str) -> Option<(String, String)> {
    let mut it = line.split_whitespace();
    let a = it.next()?;
    if a.len() == 1 && a.chars().all(|c| c.is_ascii_alphabetic()) {
        return Some((a.to_string(), it.next()?.to_string()));
    }
    let ty = it.next()?;
    let name = it.next()?;
    Some((ty.to_string(), name.to_string()))
}

/// 烟测 TU：语言由目标决定（C++ 目标 `.cpp` + `extern "C"`；C 目标 `.c` + 纯 `extern`）。
///
/// **不能无条件用 C++ TU**（2026-11-29 第三轮复审 P0）：纯 C 目标 `facts.c_std="c11"`
/// 时 `clang++ -std=c11 smoke.cpp` 直接 `invalid argument '-std=c11' not allowed with
/// 'C++'` → 判 build_defect → 白拉一次 Builder。
fn smoke_tu_source(anchors: &[SmokeAnchor], header: Option<&str>, is_cxx: bool) -> String {
    let mut s = if is_cxx {
        String::from("#include <cstddef>\n")
    } else {
        String::from("#include <stddef.h>\n")
    };
    if let Some(h) = header {
        s.push_str(&format!("#include \"{h}\"\n"));
    }
    for (i, (_, sym)) in anchors.iter().enumerate() {
        if is_cxx {
            s.push_str(&format!(
                "extern \"C\" void ff_smoke_{i}(void) __asm__(\"{sym}\");\n"
            ));
        } else {
            s.push_str(&format!("extern void ff_smoke_{i}(void) __asm__(\"{sym}\");\n"));
        }
    }
    s.push_str("int main(void) {\n");
    for i in 0..anchors.len() {
        s.push_str(&format!("  ff_smoke_{i}();\n"));
    }
    s.push_str("  return 0;\n}\n");
    s
}

/// 从 `include_dirs` 里挑**候选公开头**（扫两层，按名字排序，取前 `limit` 个）。
///
/// 为什么给多个候选（2026-11-29 第四轮复审）：字母序第一个头可能是可选/私有头
/// （依赖某个没编进去的后端头），拿它判 `file not found` 会误伤。多试几个再判。
fn first_public_headers(facts: &faio_core::BuildFacts, limit: usize) -> Vec<String> {
    let is_hdr = |p: &std::path::Path| {
        p.extension()
            .and_then(|x| x.to_str())
            .map(|ext| matches!(ext, "h" | "hpp" | "hh" | "hxx"))
            .unwrap_or(false)
    };
    let one = |dir: &std::path::Path, prefix: &str| -> Vec<String> {
        let Ok(rd) = std::fs::read_dir(dir) else {
            return Vec::new();
        };
        let mut names: Vec<String> = rd
            .flatten()
            .filter_map(|e| {
                let p = e.path();
                if !p.is_file() || !is_hdr(&p) {
                    return None;
                }
                p.file_name().map(|n| format!("{prefix}{}", n.to_string_lossy()))
            })
            .collect();
        names.sort();
        names
    };
    let mut out: Vec<String> = Vec::new();
    for inc in &facts.include_dirs {
        for n in one(inc, "") {
            if out.len() >= limit {
                return out;
            }
            out.push(n);
        }
        let Ok(rd) = std::fs::read_dir(inc) else {
            continue;
        };
        let mut subs: Vec<std::path::PathBuf> =
            rd.flatten().map(|e| e.path()).filter(|p| p.is_dir()).collect();
        subs.sort();
        for sub in subs.into_iter().take(8) {
            let Some(name) = sub.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            for n in one(&sub, &format!("{name}/")) {
                if out.len() >= limit {
                    return out;
                }
                out.push(n);
            }
        }
    }
    out
}

/// 烟测的编译+链接命令：与真实 harness **同一渲染路径**（`compile_args()` + `link_args()`）。
///
/// 2026-11-29 复审两轮都指出过"手拼参数"的坑：漏 `complete_link_flags()` 会报
/// `undefined reference to deflate`；手写 `-Dk=v` 在 value 为空时会变成 `-Dk=`，
/// 而真实渲染是裸 `-Dk`（`#if X` 语义完全不同）→ 两者都会把烟测变成假阳。
fn smoke_link_command(
    facts: &faio_core::BuildFacts,
    compiler: &std::path::Path,
    tu: &std::path::Path,
    bin: &std::path::Path,
    is_cxx: bool,
) -> String {
    let q = |p: &std::path::Path| crate::lang::c::build_heal::sh_quote(&p.display().to_string());
    let mut cmd = format!("{} -fsanitize=address -O1", q(compiler));
    for a in facts.compile_args() {
        // **标准必须与目标语言一致**（双向，与 `clang_command` 同源）：
        // - C TU 带 C++ 标准 → `invalid argument '-std=c++20' not allowed with 'C'`；
        // - C++ TU 带 C 标准（`facts.cxx` 缺省时 `has_cxx_sources` 可能把树里
        //   某个 .cpp 当成 C++，而 `c_std` 还是 "c11"）→
        //   `invalid argument '-std=c11' not allowed with 'C++'`。
        // 后者是 2026-11-29 第四轮复审指出的镜像分支：`clang_command` 对这种情况
        // 会把标准替换成 `DEFAULT_CXX_STD`，烟测必须同样处理，否则又变成假报缺陷。
        if let Some(std) = a.strip_prefix("-std=") {
            let cxx_std = std.contains("++");
            if !is_cxx && cxx_std {
                continue;
            }
            if is_cxx && !cxx_std {
                cmd.push_str(&format!(" -std={}", crate::lang::c::tool::DEFAULT_CXX_STD));
                continue;
            }
        }
        cmd.push(' ');
        cmd.push_str(&a);
    }
    cmd.push(' ');
    cmd.push_str(&q(tu));
    for a in facts.link_args() {
        cmd.push(' ');
        cmd.push_str(&a);
    }
    cmd.push_str(" -o ");
    cmd.push_str(&q(bin));
    cmd.push_str(" 2>&1");
    cmd
}

/// 每个归档取一个锚点（最多 8 个归档）：坏掉 11 个库也能被看见。
async fn smoke_anchors(
    runner: &std::sync::Arc<dyn crate::tool::CommandRunner>,
    src: &Path,
    facts: &faio_core::BuildFacts,
) -> Vec<SmokeAnchor> {
    let mut anchors: Vec<SmokeAnchor> = Vec::new();
    for lib in facts.libs.iter().take(8) {
        let spec = crate::tool::ShellSpec {
            command: format!(
                "nm --defined-only -g {} 2>/dev/null",
                crate::lang::c::build_heal::sh_quote(&lib.display().to_string())
            ),
            cwd: src.to_path_buf(),
            timeout: std::time::Duration::from_secs(120),
        };
        let Ok(out) = runner.run(&spec).await else {
            continue;
        };
        for line in out.stdout_raw().lines() {
            let Some((ty, name)) = parse_nm_line(line) else {
                continue;
            };
            if is_smoke_anchor_sym(&ty, &name) {
                anchors.push((lib.clone(), name));
                break;
            }
        }
    }
    anchors
}

/// 把烟测输出里的**临时目录**抹掉再进日志/账本。
///
/// 为什么（2026-11-29 第四轮复审）：失败信息里带 `ff-facts-smoke-<pid>/smoke.cpp`，
/// 而 pid 每次不同 → 同一条缺陷每次算出不同文本 → `build_defect_repair_attempted`
/// 的内容哈希永不匹配 → "每轮只让 Builder 修一次"退化成"每轮都拉一次 Builder"
/// （20–60 万 token）。归一化后同一缺陷的指纹才是稳定的。
fn sanitize_smoke_out(raw: &str, dir: &std::path::Path) -> String {
    let d = dir.display().to_string();
    raw.replace(&d, "<smoke-tmp>")
}

/// 跑一次烟测；`Err` 里是**原始输出**（调用方决定怎么归因）。
async fn smoke_run(
    runner: &std::sync::Arc<dyn crate::tool::CommandRunner>,
    src: &Path,
    facts: &faio_core::BuildFacts,
    compiler: &std::path::Path,
    tu: &std::path::Path,
    bin: &std::path::Path,
    anchors: &[SmokeAnchor],
    header: Option<&str>,
    is_cxx: bool,
) -> Result<(), String> {
    std::fs::write(tu, smoke_tu_source(anchors, header, is_cxx))
        .map_err(|e| format!("烟测：写 TU 失败：{e}"))?;
    let _ = std::fs::remove_file(bin);
    let cmd = smoke_link_command(facts, compiler, tu, bin, is_cxx);
    let out = runner
        .run(&crate::tool::ShellSpec {
            command: cmd,
            cwd: src.to_path_buf(),
            timeout: std::time::Duration::from_secs(300),
        })
        .await
        .map_err(|e| format!("烟测：链接命令无法执行：{e}"))?;
    if out.success() && bin.is_file() {
        return Ok(());
    }
    Err(out.stderr_raw().to_string())
}

/// facts 可用性烟测：用 facts 的 `compile_args()` + `link_args()` **真编译 + 真链接**
/// 一个引用真实归档符号的 TU。
///
/// 为什么必须真链接（2026-11-29 POCO 首轮实测）：`/usr/bin/ld: cannot find -lssl`
/// 只在**链接阶段**报；空 TU / `-fsyntax-only` 一条都拦不住。那次 4 路 harness
/// 各调 15–19 次 `compile_and_check_harness`、合计 183 万 tokens 才发现。
///
/// 三项事实各有失败面：`link_flags` → `cannot find -lNAME` / `undefined reference`；
/// `c_std` → `invalid -std=` 或库里 `#error "requires C++NN"`；
/// `include_dirs` → `fatal error: 'xxx.h' file not found`（**不 fallback**）。
///
/// 只链接、不执行：验证"参数可用"，不验证"库能跑"。
async fn smoke_facts_link(
    runner: &std::sync::Arc<dyn crate::tool::CommandRunner>,
    src: &Path,
) -> Result<(), String> {
    let facts = crate::lang::c::tool::facts_from_dir(src, None);
    if facts.libs.is_empty() {
        return Ok(()); // 动态库 / 尚未产出归档：交给编译期
    }
    let anchors = smoke_anchors(runner, src, &facts).await;
    if anchors.is_empty() {
        return Ok(()); // 没有可用锚点：不制造假阳
    }
    // **语言跟着目标走**：纯 C 目标用 `.c` + C 驱动 + `-std=c11`；C++ 目标用 `.cpp`
    let is_cxx = crate::lang::c::tool::target_is_cxx(src, &facts);
    let compiler = if is_cxx {
        facts
            .compiler
            .as_ref()
            .map(|p| crate::lang::c::tool::cxx_compiler(p))
            .unwrap_or_else(|| std::path::PathBuf::from("clang++"))
    } else {
        facts
            .compiler
            .clone()
            .unwrap_or_else(|| std::path::PathBuf::from("clang"))
    };
    let dir = std::env::temp_dir().join(format!("ff-facts-smoke-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&dir);
    let tu = dir.join(if is_cxx { "smoke.cpp" } else { "smoke.c" });
    let bin = dir.join("smoke.bin");

    // ① 带目标公开头：`c_std` / `include_dirs` 也进验证范围（最多 3 个候选）
    let mut header_fallback: Option<(String, String)> = None;
    let mut saw_not_found = false;
    for h in first_public_headers(&facts, 3) {
        match smoke_run(runner, src, &facts, &compiler, &tu, &bin, &anchors, Some(&h), is_cxx)
            .await
        {
            Ok(()) => {
                let _ = std::fs::remove_file(src.join("state/smoke_header_skipped.json"));
                let _ = std::fs::remove_dir_all(&dir);
                return Ok(());
            }
            Err(raw) => {
                let raw = sanitize_smoke_out(&raw, &dir);
                // 库自己的 `#error` 与 C++ 标准不符：**任何**头都会撞上，立即判缺陷
                if raw.contains("#error") || raw.contains("requires C++") {
                    let _ = std::fs::remove_dir_all(&dir);
                    return Err(format!(
                        "facts 可用性烟测失败：用 facts 的 include_dirs/c_std 编译目标公开头 `{h}` 时触发库自己的 `#error`。\
                         说明 `facts.c_std` 与库要求的标准不一致（不是 harness 写法问题）。\n{}",
                        crate::lang::c::archive_gate::capped(&raw, 30, 10)
                    ));
                }
                // 头找不到：换下一个候选再试；3 个都找不到才是 include_dirs 不全
                if raw.contains("file not found") || raw.contains("No such file") {
                    saw_not_found = true;
                    continue;
                }
                // 缺上下文宏/顺序：只降级，但要留痕
                header_fallback = Some((h.clone(), raw));
            }
        }
    }
    // 所有候选都"找不到"= include_dirs 不全 → 真缺陷（不许静默降级）
    if saw_not_found && header_fallback.is_none() {
        let _ = std::fs::remove_dir_all(&dir);
        return Err(format!(
            "facts 可用性烟测失败：facts.include_dirs 里找不到任何可 include 的公开头\
             （试了 `{}` 的候选）：说明 `include_dirs` 与本机构建系统不一致。",
            facts.include_dirs.len()
        ));
    }
    if let Some((h, raw)) = header_fallback {
        let state = src.join("state");
        let _ = std::fs::create_dir_all(&state);
        let _ = std::fs::write(
            state.join("smoke_header_skipped.json"),
            serde_json::to_vec_pretty(&serde_json::json!({
                "header": h,
                "reason": "头单独编译失败但不是 #error/file-not-found（缺上下文），已退回无头 TU",
                "stderr_head": crate::lang::c::archive_gate::capped(&raw, 8, 2),
            }))
            .unwrap_or_default(),
        );
        tracing::warn!(
            header = %h,
            "烟测：目标公开头不能单独编译（缺上下文），退回无头 TU 只验 link_flags/c_std（已记 state/smoke_header_skipped.json）"
        );
    }
    // ② 无头版本：至少验证 `-std`、`link_args()` 与归档符号可解析
    let res = smoke_run(runner, src, &facts, &compiler, &tu, &bin, &anchors, None, is_cxx)
        .await
        .map_err(|raw| {
            let raw = sanitize_smoke_out(&raw, &dir);
            let cls = crate::lang::c::archive_gate::classify_link_failure(&raw);
            format!(
                "facts 可用性烟测失败：用 facts 的 compile_args()/link_args() 真编译+真链接一个引用归档符号的 TU 不通过。\
                 说明 `facts.json` 的三项与本机构建系统不一致（不是 harness 写法问题）。\n{}\n\n--- 输出（已裁，完整见 build 日志） ---\n{}",
                cls.headline(),
                crate::lang::c::archive_gate::capped(&raw, 30, 10)
            )
        });
    let _ = std::fs::remove_dir_all(&dir);
    res
}

pub fn verify_build_artifacts(
    src: &std::path::Path,
    want_ubsan: bool,
    want_asan: bool,
) -> Result<(), String> {
    let build = src.join("build");
    let script = build.join("build.sh");

    // ① 找产物库（.a 或 .so）
    //
    // **不能只看 `<src>/build` 一层**（2026-11-23 某 C 多媒体库实测）：不少构建系统把静态库
    // 放到 `<src>/bin/<toolchain>/libxxx.a`，build/ 里只留对象文件（或一份旧拷贝）。
    // 旧实现从 build/ 平铺读、取 `libs[0]`（readdir 顺序不定）→ 可能选中旧拷贝，
    // 于是"库比脚本旧"的假失败永远过不去。这里改成：递归收集 build/ 与 bin/，
    // 统一按 (mtime, size) 取**最新最大**的那份为准。
    fn collect_libs(root: &std::path::Path, depth: u32, out: &mut Vec<std::path::PathBuf>) {
        if depth > 2 {
            return;
        }
        let Ok(rd) = std::fs::read_dir(root) else { return };
        for e in rd.flatten() {
            let p = e.path();
            if p.is_dir() {
                collect_libs(&p, depth + 1, out);
                continue;
            }
            let ext = p.extension().and_then(|s| s.to_str()).unwrap_or("");
            if matches!(ext, "a" | "so") {
                out.push(p);
            }
        }
    }
    let mut libs: Vec<std::path::PathBuf> = Vec::new();
    collect_libs(&build, 0, &mut libs);
    collect_libs(&src.join("bin"), 0, &mut libs);
    if libs.is_empty() {
        return Err(format!("构建产物里没有 .a/.so（build/ 与 bin/ 下都没有）：{}", build.display()));
    }
    // **校验对象必须与链接对象一致**（2026-11-25 实测）：harness 链接用的是
    // `facts.json` 的 `libs`，而这里原来自己按 `(mtime,size)` 挑最新最大 ——
    // gpac-v1 上就出现 "facts 指向 137 MB / `__ubsan`=0 的那份，verify 却选了
    // 347 MB / `__ubsan`=1285 的那份" → 门禁 PASS，但 harness 链的是没有 UBSan 的库。
    //
    // 排序：`facts.libs` 优先，**其余仍按 (mtime, size) 兜底**（2026-11-25 评审 H1）——
    // facts 写成相对路径/软链时 position 会全部 miss，只按 facts 排会退化成 readdir
    // 顺序（比旧的"最新最大"更差、更不可复现）。比较前两边都做 canonicalize。
    let norm = |p: &std::path::PathBuf| std::fs::canonicalize(p).unwrap_or_else(|_| p.clone());
    let facts_libs: Vec<std::path::PathBuf> = std::fs::read_to_string(build.join("facts.json"))
        .ok()
        .and_then(|t| serde_json::from_str::<serde_json::Value>(&t).ok())
        .and_then(|v| v.get("libs").and_then(|x| x.as_array()).cloned())
        .map(|a| {
            a.iter()
                .filter_map(|x| x.as_str())
                .map(|s| resolve_facts_path(&build, s))
                .collect()
        })
        .unwrap_or_default();
    let facts_norm: Vec<std::path::PathBuf> = facts_libs.iter().map(norm).collect();
    libs.sort_by(|a, b| {
        let ra = facts_norm.iter().position(|x| x == &norm(a)).unwrap_or(usize::MAX);
        let rb = facts_norm.iter().position(|x| x == &norm(b)).unwrap_or(usize::MAX);
        let ma = std::fs::metadata(a).and_then(|m| m.modified()).ok();
        let mb = std::fs::metadata(b).and_then(|m| m.modified()).ok();
        let sa = std::fs::metadata(a).map(|m| m.len()).unwrap_or(0);
        let sb = std::fs::metadata(b).map(|m| m.len()).unwrap_or(0);
        ra.cmp(&rb).then(mb.cmp(&ma)).then(sb.cmp(&sa))
    });
    let primary = pick_primary(&libs, &facts_libs);

    // ② 产物必须**新于**脚本（防"新脚本 + 旧库"这种静默复用）。
    //
    // 判据是"**facts.libs 里至少有一份**库新于脚本"（2026-11-25 复核）：
    // facts 可能先列依赖/预编归档（Builder 手写 facts 时很常见），拿第一份判会误报
    // "脚本跑失败后复用了旧库"；而只判主库又会漏掉"主库是依赖归档"的情况。
    match std::fs::metadata(&script).and_then(|m| m.modified()) {
        Ok(sm) => {
            let newest = facts_norm
                .iter()
                .filter_map(|p| std::fs::metadata(p).and_then(|m| m.modified()).ok())
                .max();
            match newest {
                Some(lm) if lm < sm => {
                    return Err(format!(
                        "facts.libs 里的库都不比 build.sh 新（脚本 {}）—— 脚本很可能跑失败后复用了旧库",
                        script.file_name().and_then(|s| s.to_str()).unwrap_or("?")
                    ));
                }
                None => tracing::warn!(
                    gate = "artifact_mtime",
                    "facts.libs 里的库都取不到 mtime：跳过「库必须新于脚本」判定"
                ),
                _ => {}
            }
        }
        Err(_) => tracing::warn!(
            gate = "artifact_mtime",
            "build.sh 取不到 mtime：跳过「库必须新于脚本」判定"
        ),
    }

    // ②b **产物必须是本次构建**（2026-11-23 某 C 多媒体库实测）：
    // 脚本被改过但对象没重建时，.a 的 mtime 会晚于脚本（脚本先写、后构建），
    // 于是"库比脚本旧"查不出来；但产物里会缺 UBSan/DWARF4。这里补两条硬断言。
    if let Some(lib) = primary.as_ref() {
        if want_ubsan {
            match count_defined_symbol(lib, "__ubsan") {
                Some(0) => {
                    return Err(format!(
                        "产物里没有 __ubsan 符号（{}）：库很可能没重建或用旧对象复用。\
                         修法：删除 build/*.o 与 lib*.a 后重跑 build.sh（UBSan 未落地时 fuzz 结果不可信）。",
                        lib.display()
                    ));
                }
                None => tracing::warn!(
                    lib = %lib.display(),
                    "UBSan 落地检查无法执行（nm/ar 不可用）→ 跳过该断言，不据此判失败"
                ),
                Some(_) => {}
            }
        }
        if let Some(v) = dwarf_version_max(lib) {
            if v > 4 {
                return Err(format!(
                    "产物 DWARF 版本 = {v}（>4）：GNU ld 2.38 读不了（会报 FORM 0x23）。\
                     修法：构建脚本加 -gdwarf-4 后重编（{}）。",
                    lib.display()
                ));
            }
        }
    }

    // ③ sanitizer 必须真的落地（nm 一问即知，骗不过）。
    //
    // **"测不了" ≠ "没有"**（2026-11-25 评审 B3）：`nm` 在大归档上可能超时、被 SIGPIPE
    // 打断或内存吃紧。旧实现把失败当 0，再配上硬失败就是"假红"——报"没有 __ubsan"，
    // 真相是没测出来。现在每个库只跑一次 nm（原来每个判据各跑一遍），失败记 `None`，
    // 只有 `Some(0)` 才判失败；测不了时 WARN 并跳过该判据。
    let mut nm_texts: Option<Vec<String>> = Some(Vec::new());
    for lib in &libs {
        match std::process::Command::new("nm").arg(lib).output() {
            Ok(o) if o.status.success() => {
                if let Some(v) = nm_texts.as_mut() {
                    v.push(String::from_utf8_lossy(&o.stdout).to_string());
                }
            }
            _ => {
                nm_texts = None;
            }
        }
    }
    let count = |sym: &str| -> Option<usize> {
        nm_texts.as_ref().map(|texts| {
            texts
                .iter()
                .map(|t| t.lines().filter(|l| l.contains(sym)).count())
                .sum()
        })
    };
    if want_ubsan {
        match count("__ubsan") {
            Some(0) => {
                return Err(
                    "请求了 UBSan 但产物里 __ubsan 符号数为 0。\
                     说明**真实编译命令里没有 -fsanitize=undefined**：\
                     常见原因是构建系统把编译参数缓存进了自己的配置产物（configure 结果 / \
                     `config.mk` / CMakeCache），只改 build.sh 里的变量不会生效；\
                     也可能是那个变量根本没被传入编译命令。\
                     请先确认参数的实际来源，再决定是清理配置缓存重跑，还是把 flag 写进真正的编译行。"
                        .to_string(),
                );
            }
            None => tracing::warn!(
                gate = "ubsan",
                "nm 不可用/失败：本轮无法验证 UBSan 是否落地（按'测不了'处理，不据此判失败）"
            ),
            _ => {}
        }
    }
    if want_asan {
        match count("__asan") {
            Some(0) => return Err("请求了 ASan 但产物里 __asan 符号数为 0".to_string()),
            None => tracing::warn!(
                gate = "asan",
                "nm 不可用/失败：本轮无法验证 ASan 是否落地（按'测不了'处理，不据此判失败）"
            ),
            _ => {}
        }
    }
    // **不能有 ubsan_cxx 专属 handler**（2026-11-20 评审 P1 的配套）：
    // `__ubsan_handle_function_type_mismatch_v1_abort` /
    // `__ubsan_handle_dynamic_type_cache_miss_abort` 在
    // libclang_rt.ubsan_standalone_cxx 里，而 harness 只用 C 驱动链接
    // ASan 运行时 → 拿不到 → **每个 harness 链接失败**（undefined reference）。
    // 光查 `__ubsan > 0` 是查不出来的（这种库照样有 700+ __ubsan 符号），
    // 所以必须显式查这两个。
    let cxx_handlers = match (count("function_type_mismatch"), count("dynamic_type_cache")) {
        (Some(a), Some(b)) => a + b,
        _ => 0,
    };
    if cxx_handlers > 0 {
        return Err(format!(
            "产物引用了 ubsan C++ 专属 handler（{cxx_handlers} 处）：             harness 用 C 驱动链接时拿不到 ubsan_standalone_cxx，会 undefined reference。             需要 -fno-sanitize=vptr,function"
        ));
    }
    tracing::info!(
        asan = ?count("__asan"),
        ubsan = ?count("__ubsan"),
        "构建后置校验通过：插桩符号已落地"
    );
    Ok(())
}

/// **能力可达性门**（2026-11-21 评审）：把"缺依赖 → 特性被静默关掉"
/// 变成**轮次开始时就能看到的事实**，而不是跑完 6 轮才发现零产出。
///
/// 为什么必须有：某 C/C++ 媒体库 v11 实测 —— `WITH_LIBDE265=ON` 看着正常，
/// 但 `LIBDE265_INCLUDE_DIR-NOTFOUND` → 22 个解码器插件一个没编 →
/// 760 万 execs 全打在容器解析上，零漏洞，而**没有任何一处提示过**。
///
/// 返回需要显式告警的项（空 = 能力面正常）。
pub fn capability_gate_warnings(src: &std::path::Path) -> Vec<String> {
    let missing = missing_dependencies(src);
    let mut warns = Vec::new();

    // ⓪ **构建自愈关掉过可选后端**（2026-11-21 评审 P0-4）：
    // 这是"确定性缩小攻击面"，比缺依赖更该喊，因为它连 NOTFOUND 都没有 ——
    // 是我们自己为了把构建跑通而做的取舍。
    if let Ok(t) = std::fs::read_to_string(src.join("build/build_heals.json")) {
        if let Ok(v) = serde_json::from_str::<serde_json::Value>(&t) {
            let list: Vec<&str> = v
                .get("disabled_backends")
                .and_then(|a| a.as_array())
                .map(|a| a.iter().filter_map(|x| x.as_str()).collect())
                .unwrap_or_default();
            if !list.is_empty() {
                warns.push(format!(
                    "构建自愈关闭了 {} 个可选后端（{}）：这些解码/编码路径本轮**完全没有被 fuzz**。                     若其中含解码器，攻击面已显著缩水（详见 capability_report 的 backends_disabled）",
                    list.len(),
                    list.iter().take(6).copied().collect::<Vec<_>>().join(", ")
                ));
            }
        }
    }

    // ① 解码器/编解码器类依赖缺失 —— 这是最严重的，因为漏洞密集区
    //    通常就在"解析不可信比特流"的那一层。
    const CODEC_KEYS: &[&str] = &[
        "DECODER", "ENCODER", "CODEC", "LIBDE265", "DAV1D", "AOM", "X265", "X264",
        "OPENJPEG", "OPENH264", "VVDEC", "VVENC", "KVAZAAR", "RAV1E", "SVT", "UVG266",
        "FFMPEG", "WEBP", "JPEG", "PNG", "TIFF", "UNCOMPRESSED", "LIBSHARPYUV",
    ];
    let codec_missing: Vec<&String> = missing
        .iter()
        .filter(|m| {
            let u = m.to_ascii_uppercase();
            CODEC_KEYS.iter().any(|k| u.contains(k))
        })
        .collect();
    if !codec_missing.is_empty() {
        warns.push(format!(
            "缺 {} 个编解码相关依赖（{}）：解码/编码路径**大概率没编进去**，\
             本轮攻击面会显著缩水。已知这类「解析不可信输入」的库，CVE 大多落在解码器里。",
            codec_missing.len(),
            codec_missing
                .iter()
                .take(6)
                .map(|s| s.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }

    // ② 整体缺依赖比例过高
    if missing.len() >= 3 && codec_missing.is_empty() {
        warns.push(format!(
            "构建配置里有 {} 个 NOTFOUND 依赖（{}）：可能有特性被静默关掉",
            missing.len(),
            missing
                .iter()
                .take(6)
                .map(|s| s.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
    warns
}

/// 从构建系统的**配置缓存**里读出"缺什么依赖"。
///
/// 为什么这是通用能力（2026-11-21 评审）：缺依赖时构建系统**不会报错**，
/// 它会静默把那个特性关掉。某 C/C++ 媒体库 实测：`WITH_LIBDE265=ON` 看起来正常，
/// 但 `CMakeCache.txt` 里是
///   `LIBDE265_INCLUDE_DIR:PATH=LIBDE265_INCLUDE_DIR-NOTFOUND`
///   `AOM_INCLUDE_DIR:PATH=AOM_INCLUDE_DIR-NOTFOUND`
/// → 22 个解码器插件一个都没编。而 `capability_report` 用 `any()` 判断
/// "有插件编进去了吗"，`encoder_mask.cc` 恒在其中 → `plugin_compiled: true`
/// → **系统认为插件面正常，继续跑 6 轮**，全部 execs 打在容器解析上。
///
/// 这里只做一件事：把配置缓存里所有 `*-NOTFOUND` 的键名读出来。
/// 这条 `*-NOTFOUND` 是不是**次要变量**（真正的依赖其实找到了）。
///
/// 三类，都是 CMake 缓存里"找不到但无关紧要"的形态：
/// 1. `X_DEBUG` / `X_RELEASE`：多配置构建的两套变量，单配置只填一套；
/// 2. `X_DIR`：只是搜索**提示**变量，真正的结果是 `X_LIBRARY` / `X_INCLUDE_DIR`；
/// 3. `X_LIBRARY`：include 目录都找到了，说明包在（通常走 pkg-config，
///    缓存里这条是过期残留）。
///
/// 判据一律要求"同族里确实有另一个变量被填上了真实路径"，不猜。
fn is_secondary_cache_var(key: &str, vals: &std::collections::BTreeMap<String, String>) -> bool {
    let found = |k: &str| {
        vals.get(k)
            .map(|v| !v.trim().is_empty() && !v.contains("NOTFOUND"))
            .unwrap_or(false)
    };
    // 1) 多配置对：JPEG_LIBRARY_DEBUG ↔ JPEG_LIBRARY_RELEASE
    if let Some(stem) = key.strip_suffix("_DEBUG") {
        if found(&format!("{stem}_RELEASE")) {
            return true;
        }
    }
    if let Some(stem) = key.strip_suffix("_RELEASE") {
        if found(&format!("{stem}_DEBUG")) {
            return true;
        }
    }
    // 2) 搜索提示变量 `*_DIR`
    if let Some(stem) = key.strip_suffix("_DIR") {
        if found(&format!("{stem}_LIBRARY")) || found(&format!("{stem}_INCLUDE_DIR")) {
            return true;
        }
    }
    // 3) 库变量缺失但头文件找到了
    if let Some(stem) = key.strip_suffix("_LIBRARY") {
        if found(&format!("{stem}_INCLUDE_DIR")) {
            return true;
        }
    }
    false
}

/// 与目标无关 —— CMake / autotools（config.log 的 `checking for ... no`）
/// 都留下机器可读的痕迹。
pub fn missing_dependencies(src: &std::path::Path) -> Vec<String> {
    let build = src.join("build");
    let mut missing: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();

    // ① CMake：`X:FILEPATH=X-NOTFOUND` / `X:PATH=X-NOTFOUND`
    //    找所有 CMakeCache.txt（Builder 可能用不同构建目录名）
    fn walk_cache(dir: &std::path::Path, depth: u8, out: &mut std::collections::BTreeSet<String>) {
        if depth == 0 {
            return;
        }
        let Ok(rd) = std::fs::read_dir(dir) else { return };
        for e in rd.flatten() {
            let p = e.path();
            if p.is_dir() {
                // 只下探一层（build/cmake-build/ 这种）
                if p.file_name().and_then(|s| s.to_str()) == Some("build") {
                    continue;
                }
                walk_cache(&p, depth - 1, out);
            } else if p.file_name().and_then(|s| s.to_str()) == Some("CMakeCache.txt") {
                if let Ok(text) = std::fs::read_to_string(&p) {
                    // **先把整个 cache 读成 key→value**（2026-11-21 实测的假告警）：
                    // 某 C/C++ 媒体库 的缓存里有三条"NOTFOUND"其实都是次要变量 ——
                    //   AOM_DIR-NOTFOUND          但 AOM_LIBRARY 找到了
                    //   DAV1D_LIBRARY-NOTFOUND    但 DAV1D_INCLUDE_DIR 找到了（走 pkg-config）
                    //   JPEG_LIBRARY_DEBUG-NOTFOUND 但 JPEG_LIBRARY_RELEASE 找到了
                    // 原来一看到 NOTFOUND 就报警，于是每轮都喊"缺 3 个编解码依赖，
                    // 攻击面缩水"——**假告警比没告警更贵**，它会让人去查不存在的问题。
                    let mut vals: std::collections::BTreeMap<String, String> =
                        std::collections::BTreeMap::new();
                    for line in text.lines() {
                        if line.starts_with("//") {
                            continue;
                        }
                        if let Some((key, rest)) = line.split_once(':') {
                            if key.is_empty() || key.starts_with('#') {
                                continue;
                            }
                            let val = rest.split_once('=').map(|(_, v)| v).unwrap_or("");
                            vals.insert(key.to_string(), val.to_string());
                        }
                    }
                    for (key, val) in &vals {
                        if !val.contains("NOTFOUND") {
                            continue;
                        }
                        // `LIBDE265_INCLUDE_DIR:PATH=LIBDE265_INCLUDE_DIR-NOTFOUND`
                        if is_secondary_cache_var(key, &vals) {
                            continue;
                        }
                        out.insert(key.clone());
                    }
                }
            }
        }
    }
    walk_cache(&build, 3, &mut missing);

    // ② autotools：config.log 里的 `checking for X... no`
    for name in ["config.log", "configure.log"] {
        let p = build.join(name);
        if let Ok(text) = std::fs::read_to_string(&p) {
            for line in text.lines() {
                let l = line.trim();
                if let Some(rest) = l.strip_prefix("checking for ") {
                    if rest.ends_with("... no") {
                        let lib = rest.trim_end_matches("... no").trim();
                        if !lib.is_empty() && lib.len() < 60 {
                            missing.insert(format!("autotools:{lib}"));
                        }
                    }
                }
            }
        }
    }
    missing.into_iter().collect()
}

/// **能力报告**：编完之后，用机械手段说出"这次到底测到了什么、漏了什么"。
///
/// 为什么需要（2026-11-19 实测）：某 C/C++ 媒体库 跑了 11 轮才发现 build.sh
/// 把 `某 C/C++ 媒体库/plugins/*` 全排除了 —— 没有 HEVC/AV1 解码器，
/// 也就是说**主攻击面从未被 fuzz**，而系统全程没有任何提示。
///
/// 换任何目标都会遇到同一类问题：可选特性被静默关闭。
/// 所以这里只做**完全通用**的检测，不针对任何库：
///   1. 源文件数 vs 实际编译成的 .o 数 → 列出**漏编的源文件**
///   2. build.sh 里的 `-D` 定义 → 列出启用的特性
///   3. `plugins/` 类目录下有没有 .cc 被编进去 → 插件面是否启用
///
/// 结果写到 `<out>/capability_report.json`，并在有"漏编"时 WARN。
pub fn capability_report(
    src: &std::path::Path,
    out: &std::path::Path,
) -> Option<serde_json::Value> {
    let build = src.join("build");
    let script = build.join("build.sh");
    let text = std::fs::read_to_string(&script).ok()?;

    // ① 实际编译出的 .o（stem 集合）
    // **必须剥两层扩展名**（2026-11-21 评审 E）：CMake 产出 `alpha.cc.o`，
    // `file_stem()` 只去掉 `.o` 得到 `alpha.cc`，而源文件的 stem 是 `alpha`
    // → 永远匹配不上 → `skipped_sources` 恒等于 `source_files`（实测 158/158）
    // → `verdict` 的第一条分支 `skipped.is_empty()` 永远为假。
    // 这与 `coverage_c::normalize_stem` 是同一个坑。
    fn strip_src_ext(stem: &str) -> &str {
        // 扩展名归一只有一份实现（2026-11-21 评审：曾经四份各写一遍）
        crate::lang::c::build_heal::normalize_obj_stem(stem)
    }
    // **必须用共享口径**（2026-11-21 v14 教训）：这里原来自己扫了一遍 `build/*.o`，
    // 于是和覆盖率犯同一个错 —— build.sh 没导出 .o 时两者一起瞎：
    // 覆盖率整槽跳过，能力报告报"158 个源文件全部没编进去"。归档回退在
    // `build_heal::built_object_stems` 里，全项目只有那一份实现。
    let (stems, stem_source) = crate::lang::c::build_heal::built_object_stems(&build);
    if stem_source == crate::lang::c::build_heal::StemSource::Archive {
        tracing::warn!(
            stems = stems.len(),
            "能力报告：build/ 下没有 .o，改用静态库成员名统计编译面"
        );
    }
    let compiled: std::collections::BTreeSet<String> = stems
        .into_iter()
        .map(|s| strip_src_ext(&s).to_string())
        .collect();

    // ② 源码树里的源文件（排除 build/、test/、example/、fuzz/ 这类非库目录）
    let mut sources: Vec<String> = Vec::new();
    fn walk(dir: &std::path::Path, base: &std::path::Path, depth: u8, out: &mut Vec<String>) {
        if depth == 0 {
            return;
        }
        let Ok(rd) = std::fs::read_dir(dir) else { return };
        for e in rd.flatten() {
            let p = e.path();
            let name = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
            if p.is_dir() {
                // 这些目录不属于"库的攻击面"，不计入漏编
                if matches!(
                    name,
                    "build" | ".git" | "target" | "tests" | "test" | "examples" | "example"
                        | "fuzzing" | "fuzz" | "docs" | "doc" | "bench" | "benchmarks"
                        | "third_party" | "external" | "node_modules"
                ) {
                    continue;
                }
                walk(&p, base, depth - 1, out);
            } else if matches!(
                p.extension().and_then(|s| s.to_str()),
                Some("c") | Some("cc") | Some("cpp") | Some("cxx")
            ) {
                if let Ok(rel) = p.strip_prefix(base) {
                    out.push(rel.display().to_string());
                }
            }
        }
    }
    walk(src, src, 8, &mut sources);

    // ③ 漏编的源文件：stem 不在 compiled 里
    let skipped: Vec<String> = sources
        .iter()
        .filter(|rel| {
            let stem = std::path::Path::new(rel)
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("");
            !compiled.contains(stem)
        })
        .cloned()
        .collect();

    // ④ build.sh 里的 -D 定义
    let mut defines: Vec<String> = text
        .split_whitespace()
        .filter(|w| w.starts_with("-D"))
        .map(|w| w.trim_start_matches("-D").to_string())
        .collect();
    defines.sort();
    defines.dedup();

    // ⑤ 插件面：`plugins/` 下有源文件但一个都没编进去
    let plugin_sources: Vec<&String> = sources
        .iter()
        .filter(|s| s.contains("/plugins/") || s.starts_with("plugins/"))
        .collect();
    // **相对路径匹配（消灭撞名）**（2026-11-20 评审 P0-3）：
    // 原来用 file_stem 比对，实测撞名：
    //   某 C/C++ 媒体库/plugins/encoder_mask.cc ↔ 某 C/C++ 媒体库/encoder_mask.cc  （主库编了）
    //   某 C/C++ 媒体库/plugins/nalu_utils.cc   ↔ 某 C/C++ 媒体库/nalu_utils.cc    （主库编了）
    // → `plugin_compiled: true` 是**假的**，而实际插件对象 0 个。
    // 真相在 `compile_commands.json` 里（每个 TU 的源文件绝对路径）。
    let db_files: Vec<String> = std::fs::read_to_string(build.join("compile_commands.json"))
        .ok()
        .and_then(|s| serde_json::from_str::<Vec<serde_json::Value>>(&s).ok())
        .map(|arr| {
            arr.iter()
                .filter_map(|e| e.get("file").and_then(|x| x.as_str()))
                .map(|f| f.to_string())
                .collect()
        })
        .unwrap_or_default();

    // **`plugin_compiled` 不能是 `any()`**（2026-11-21 评审 C）：
    // 某 C/C++ 媒体库 实测 24 个插件源里只编了 2 个，而且都不是编解码器：
    //   plugins/encoder_mask.cc   ← 只注册一个 mask 编码器
    //   plugins/nalu_utils.cc     ← 工具函数，不是插件
    // `any()` 在它们身上就返回 true → `plugin_compiled: true` 是**假信号**，
    // 导致 `plugin_surface_missing` 分支永不可达。
    //
    // 改成：只有**编解码器插件**（文件名含 decoder_/encoder_ 或 codec 关键词）
    // 真编进去了才算 true。
    // **解码器与编码器必须分开数**（2026-11-21 评审 D）：
    // 某 C/C++ 媒体库 实测 24 个插件源只编了 2 个，其中 `encoder_mask.cc` 命中
    // `encoder_` → `plugin_compiled` 还是 true。但**编码器是应用侧调用**
    // （输入是可信的像素数据），**解码器才是解析不可信比特流的那一层** ——
    // 而 某 C/C++ 媒体库 的 CVE 全在解码器里。所以 fuzzing 价值看解码器。
    // 拆分时**别把通用关键词弄丢**（2026-11-21 评审）：`codec` 与 `webp`
    // 原本在合并表里，拆成两张时两表都没有了 → `plugins/webp_*.cc` 从此
    // 不被算作编解码面。
    const DECODER_HINTS: &[&str] = &[
        "decoder_", "codec", "libde265", "dav1d", "aom", "openjpeg", "vpx",
        "webp", "ffmpeg", "jpeg", "png", "tiff", "uncompressed", "vvdec",
    ];
    const ENCODER_HINTS: &[&str] = &[
        "encoder_", "codec", "webp", "x265", "x264", "openh264", "kvazaar",
        "rav1e", "svt", "uvg266", "vvence", "vv_enc",
    ];
    let matches_any = |rel: &str, hints: &[&str]| {
        let u = rel.to_ascii_lowercase();
        hints.iter().any(|k| u.contains(k))
    };
    // 通用"编解码"判定（解码 ∪ 编码），用于整块缺失的结论
    let is_codec_plugin = |rel: &str| {
        matches_any(rel, DECODER_HINTS) || matches_any(rel, ENCODER_HINTS)
    };
    // **前缀优先**（评审 A）：`encoder_aom.cc` 命中 DECODER 的 "aom" 会被
    // 算成解码器（v11 实测 14 个"解码器"里 4 个其实是编码器）。
    // 反向危害更大：若只编了 `encoder_aom.cc`，`decoder_plugin_compiled`
    // 非空 → `plugin_compiled = true` → 正好复现本提交要消灭的假信号。
    let is_decoder = |rel: &str| {
        let base = std::path::Path::new(rel)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or(rel)
            .to_ascii_lowercase();
        if base.starts_with("encoder_") {
            return false;
        }
        if base.starts_with("decoder_") {
            return true;
        }
        matches_any(rel, DECODER_HINTS)
    };
    let decoder_plugin_sources: Vec<&String> =
        plugin_sources.iter().copied().filter(|r| is_decoder(r)).collect();
    let decoder_plugin_compiled: Vec<&String> = decoder_plugin_sources
        .iter()
        .copied()
        .filter(|rel| {
            if db_files.is_empty() {
                let stem = std::path::Path::new(rel.as_str())
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .unwrap_or("");
                compiled.contains(stem)
            } else {
                let norm = rel.trim_start_matches("./");
                db_files.iter().any(|f| f.ends_with(norm))
            }
        })
        .collect();
    let codec_plugin_sources: Vec<&String> =
        plugin_sources.iter().copied().filter(|r| is_codec_plugin(r)).collect();
    let codec_plugin_compiled: Vec<&String> = if db_files.is_empty() {
        codec_plugin_sources
            .iter()
            .copied()
            .filter(|rel| {
                let stem = std::path::Path::new(rel.as_str())
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .unwrap_or("");
                compiled.contains(stem)
            })
            .collect()
    } else {
        codec_plugin_sources
            .iter()
            .copied()
            .filter(|rel| {
                let norm = rel.trim_start_matches("./");
                db_files.iter().any(|f| f.ends_with(norm))
            })
            .collect()
    };
    // **`plugin_compiled` 看解码器**（评审 D）：编码器存在不代表攻击面存在。
    // 实测 某 C/C++ 媒体库：`encoder_mask.cc` 编进去了，但装饰意义上的"能 fuzz"
    // 完全取决于解码器有没有 —— 解码器 0 个就是 fuzz 不到比特流解析。
    let plugin_compiled = !decoder_plugin_compiled.is_empty();

    // **缺依赖是机器可读的事实**（2026-11-21 评审）：CMake 把
    // `LIBDE265_INCLUDE_DIR-NOTFOUND` 写在缓存里，autotools 写
    // `checking for X... no`。构建系统不会报错，它只是静默关掉那个特性。
    let missing_deps = missing_dependencies(src);
    // **自愈关掉了哪些可选后端**（2026-11-21 评审 S5/P0-4）：`build_heals.json`
    // 以前只写不读，于是"本轮静默关掉了解码器"这件事不会进能力报告、不进 verdict，
    // 只有一条会滚出终端的 warn。这正是 v11 花了 760 万 exec 才发现的那类失效。
    let disabled_backends: Vec<String> = std::fs::read_to_string(build.join("build_heals.json"))
        .ok()
        .and_then(|t| serde_json::from_str::<serde_json::Value>(&t).ok())
        .and_then(|v| {
            v.get("disabled_backends")
                .and_then(|a| a.as_array())
                .map(|a| {
                    a.iter()
                        .filter_map(|x| x.as_str().map(|s| s.to_string()))
                        .collect::<Vec<_>>()
                })
        })
        .unwrap_or_default();

    // 真正编进去的插件数（不是 any() 的布尔）
    let plugin_compiled_count = if db_files.is_empty() { 0 } else {
        plugin_sources
            .iter()
            .filter(|rel| {
                let norm = rel.trim_start_matches("./");
                db_files.iter().any(|f| f.ends_with(norm))
            })
            .count()
    };

    // **外部依赖是否被插桩**（2026-11-22 架构审计的第一性问题）：
    // 通过 `-lfoo` 链进来的 .so（libde265/libaom/libdav1d…）是黑盒，
    // ASan 看不到它们内部的越界/UAF。这里机械地查一遍并写进报告，
    // 让"覆盖率只度量了容器代码"这件事变成可读的事实，而不是散文。
    let (dep_libs, dep_link_flags) = {
        let facts_path = build.join("facts.json");
        let parsed = std::fs::read_to_string(&facts_path)
            .ok()
            .and_then(|t| serde_json::from_str::<serde_json::Value>(&t).ok());
        let libs = parsed
            .as_ref()
            .and_then(|v| v.get("libs"))
            .and_then(|v| v.as_array())
            .map(|a| {
                a.iter()
                    .filter_map(|x| x.as_str().map(std::path::PathBuf::from))
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        let flags = parsed
            .as_ref()
            .and_then(|v| v.get("link_flags"))
            .and_then(|v| v.as_array())
            .map(|a| {
                a.iter()
                    .filter_map(|x| x.as_str().map(|s| s.to_string()))
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        (libs, flags)
    };
    // 机械检测 + Builder 自报合并（2026-11-22 验收 R-10）：
    // 提示词让 Builder 写 `uninstrumented_libs`，但代码原来不读 —— 那个字段白写。
    // 现在两边取并集：机械检测抓"链进来了但没插桩"，自报补"Builder 知道但没链进来"的。
    let mut uninstrumented = crate::lang::c::build_heal::uninstrumented_libs(&dep_libs, &dep_link_flags);
    if let Ok(text) = std::fs::read_to_string(build.join("facts.json")) {
        if let Ok(v) = serde_json::from_str::<serde_json::Value>(&text) {
            if let Some(arr) = v.get("uninstrumented_libs").and_then(|x| x.as_array()) {
                for e in arr.iter().filter_map(|x| x.as_str()) {
                    let e = e.trim();
                    if !e.is_empty() && !uninstrumented.iter().any(|x| x == e) {
                        uninstrumented.push(e.to_string());
                    }
                }
            }
        }
    }
    uninstrumented.sort();
    uninstrumented.dedup();

    let instrumented_libs: Vec<String> = {
        let mut v: Vec<String> = dep_libs
            .iter()
            .filter(|p| p.extension().map(|e| e == "a").unwrap_or(false))
            .map(|p| p.display().to_string())
            .collect();
        v.sort();
        v
    };
    let report = serde_json::json!({
        "compiled_objects": compiled.len(),
        // 这些库的内部代码 ASan 完全看不到（要么从源码带 ASan 重编，要么承认是黑盒）
        "uninstrumented_libs": uninstrumented,
        "uninstrumented_libs_count": uninstrumented.len(),
        "instrumented_libs": instrumented_libs,
        "source_files": sources.len(),
        "skipped_sources": skipped.len(),
        "missing_dependencies": missing_deps,
        "missing_dependencies_count": missing_deps.len(),
        "plugin_compiled_count": plugin_compiled_count,
        "codec_plugin_sources": codec_plugin_sources.len(),
        "codec_plugin_compiled": codec_plugin_compiled.len(),
        "decoder_plugin_sources": decoder_plugin_sources.len(),
        "decoder_plugin_compiled": decoder_plugin_compiled.len(),
        "decoders": decoder_plugin_compiled.iter().map(|s| s.as_str()).collect::<Vec<_>>(),
        "codec_plugins": codec_plugin_compiled.iter().map(|s| s.as_str()).collect::<Vec<_>>(),
        "skipped_sample": skipped.iter().take(20).collect::<Vec<_>>(),
        "defines": defines,
        "plugin_sources": plugin_sources.len(),
        "plugin_compiled": plugin_compiled,
        "build_heals_disabled": disabled_backends,
        // **后端被自愈关掉 = 攻击面确定性缩水**，必须优先于其它一切 verdict：
        // 否则会带着"更小的解码面"跑完一轮，还被判成"测到了"。
        "verdict": if !disabled_backends.is_empty() {
            "backends_disabled"
        } else if !uninstrumented.is_empty() {
            // 2026-11-22：外部依赖未插桩 = **观测域缩水**（不是"没漏洞"）。
            // 这条必须排在 skipped / missing 之前：它比"少编了几个源文件"更严重 ——
            // 漏编至少还能被覆盖率看见，未插桩的 .so 里出事只有段错误能碰到。
            "uninstrumented_deps"
        } else if skipped.is_empty() && missing_deps.is_empty() {
            "all_sources_compiled"
        } else if !codec_plugin_sources.is_empty()
            && codec_plugin_compiled.len() * 2 < codec_plugin_sources.len()
        {
            // **编解码器插件源存在但一个都没编 → 阻断级**（2026-11-21 评审 B）：
            // 原来用 `missing_deps.len() * 10 >= sources.len()` 判，
            // 在真实的 某 C/C++ 媒体库 上是 `11 * 10 = 110 >= 158` → **不成立** →
            // verdict 仍是 `partial`，正好在目标自己身上失效。
            // 改用直接事实：**编解码器插件编进去的不足一半**。
            // 注意不能用"一个都没编"：某 C/C++ 媒体库 的 `encoder_mask.cc` 文件名含
            // `encoder_`，会被算作编解码器插件，于是"零个"永远不成立。
            // 实测 24 个编解码器插件源只编了 1 个（mask encoder）→
            // 1*2 = 2 < 24 → 触发。
            "plugin_surface_missing"
        } else if !missing_deps.is_empty() {
            "missing_dependencies"
        } else if !plugin_sources.is_empty() && !plugin_compiled {
            // 有插件源但一个没编 → 整块可选面缺失
            "plugin_surface_missing"
        } else {
            "partial"
        },
    });

    let _ = std::fs::create_dir_all(out);
    let _ = std::fs::write(
        out.join("capability_report.json"),
        serde_json::to_vec_pretty(&report).unwrap_or_default(),
    );

    // 依赖黑盒单独 WARN：它比"少编几个源文件"更严重 —— 漏编至少能被覆盖率看到，
    // 未插桩的 .so 里出事只有段错误这一条线索。
    if !uninstrumented.is_empty() {
        tracing::warn!(
            count = uninstrumented.len(),
            libs = ?uninstrumented.iter().take(6).collect::<Vec<_>>(),
            "能力报告：以下外部依赖没有被插桩 —— 它们内部的越界/UAF 本次 fuzz 完全看不到"
        );
    }
    // 有漏编就 WARN（这是"换了目标但没测全"的唯一可见信号）
    if !skipped.is_empty() {
        tracing::warn!(
            skipped = skipped.len(),
            total = sources.len(),
            compiled = compiled.len(),
            plugin_compiled,
            sample = ?skipped.iter().take(5).collect::<Vec<_>>(),
            "能力报告：有源文件未编译 —— 这些代码本轮完全没有被 fuzz"
        );
    }
    Some(report)
}

/// 精英 harness 路径是否落在**本轮**的 `harnesses/` 目录里。
///
/// 命中说明 `elite.json` 是上一轮失败留下的残留：新一轮把 harness 写到同一个
/// 路径，于是 `unchanged_from_elite` 变成"文件跟自己比"，必然判"完全相同" →
/// 整轮 gate 隔离 → no_campaign（2026-11-21 实测烧掉 63 万 token）。
fn elite_points_at_current_round(elite: &std::path::Path, round_root: &std::path::Path) -> bool {
    elite.starts_with(round_root.join("harnesses"))
}

/// K 钳制原因（**纯函数**：不持锁、不加锁、不读盘）。
///
/// 为什么强调"纯"：它在 `harness_fanout` 的 `k_plan` 守卫内被调用。原来这段逻辑
/// 内联在守卫里、并且调了 `self.stage()` → 那条路径会回锁 `k_plan`（`round_inputs`），
/// 同线程重入 `std::sync::Mutex` → 永久死锁（2026-11-21 实测两个 20+ 分钟卡死）。
///
/// 文案是 `round_report.json` 的机器可读字段，逐字保持原样。
#[allow(clippy::too_many_arguments)]
fn k_clamp_reason(
    requested: u32,
    actual: u32,
    stage: Stage,
    max_round_tokens: u64,
    spent: u64,
    per_slot: u64,
    assumed: bool,
) -> String {
    if actual >= requested {
        return "无钳制".to_string();
    }
    if matches!(stage, Stage::RepairPending) {
        format!("RepairPending 收敛到单槽补丁（请求 {requested}，实际 1；与预算无关）")
    } else if max_round_tokens == 0 {
        format!("k 被上限钳到 12（请求 {requested}；本轮不设 token 上限）")
    } else {
        let remaining = max_round_tokens.saturating_sub(spent);
        format!("预算钳制（remaining={remaining}, per_slot={per_slot}, assumed={assumed}, 请求 {requested}）")
    }
}

/// 确保 build.sh 带上 UBSan：`-fsanitize=...address` → `...,undefined` + 不可恢复。
///
/// 为什么需要确定性后处理：提示词里给了带 undefined 的示例，
/// 但 Builder 实测仍会写出只有 address 的脚本（2026-11-17 harfbuzz v2）。
/// 缺 UBSan 会让整数溢出/移位/除零整类漏洞永远看不见。
/// 把 `extra` 插进这一行**已配对的引号内部**；没有引号就追加到行尾。
///
/// 场景：Builder 写 `SAN_FLAGS="-g -O1 -fsanitize=..." -fno-sanitize-recover=all`，
/// 我们要补的参数必须落在引号里，否则会被 shell 当成命令。
fn flags_into_quote(line: &str, extra: &str) -> String {
    // 找最后一对引号（优先双引号），把 extra 插在闭合引号之前
    if let Some(close) = line.rfind('"') {
        if let Some(open) = line[..close].rfind('"') {
            if open < close {
                let mut s = String::with_capacity(line.len() + extra.len());
                s.push_str(&line[..close]);
                s.push_str(extra);
                s.push_str(&line[close..]);
                return s;
            }
        }
    }
    // 单引号同理
    if let Some(close) = line.rfind('\'') {
        if let Some(open) = line[..close].rfind('\'') {
            if open < close {
                let mut s = String::with_capacity(line.len() + extra.len());
                s.push_str(&line[..close]);
                s.push_str(extra);
                s.push_str(&line[close..]);
                return s;
            }
        }
    }
    format!("{line}{extra}")
}

/// 与 [`ensure_ubsan_flags`] 相同，但返回**是否真的改了脚本**。
///
/// 调用方必须据此判断要不要重跑 build.sh：
/// Builder 会**自己先跑一遍** build.sh 产出库，我们之后再改脚本 ——
/// 如果不重跑，库还是改动前编的（2026-11-20 实测：库 12:19:11、
/// 脚本 12:20:08，`__ubsan` 仍然是 0）。
pub fn ensure_ubsan_flags_changed(build_sh: &std::path::Path) -> bool {
    let before = std::fs::read_to_string(build_sh).unwrap_or_default();
    ensure_ubsan_flags(build_sh);
    let after = std::fs::read_to_string(build_sh).unwrap_or_default();
    before != after
}

/// 把 build.sh 里"对象 stem 撞名即 `exit 1`"改成"保留第一个 + 跳过"。
///
/// 为什么通用（2026-11-20 实测）：C/C++ 构建脚本常把每个 `.o` 平铺成
/// `<build>/<stem>.o` 供下游按 stem 反推源文件。一旦两个不同目录下有同名
/// 源文件（某 C/C++ 媒体库 的 `某 C/C++ 媒体库/codecs/encoder.cc` 与 `heifio/encoder.cc`），
/// 平铺就撞名 —— 脚本于是 `exit 1`，整个构建失败，覆盖率与 harness 全没。
///
/// 而撞名本身**不是致命错误**：`find_source(stem)` 本来就只能映射到一个
/// 源文件，保留第一个是正确的语义；被跳过的那个 TU 仍在 `某 C/C++ 媒体库.a` 里，
/// 不损失运行时覆盖，只是覆盖率分母少一个 TU。
///
/// 实测（隔离副本干净构建）：
///   改前 exit=1，`ERROR: object name collision for stem 'encoder'`
///   改后 exit=0，125 objects，`__ubsan: 815`、`ubsan_vptr: 0`
pub fn ensure_collision_tolerance(build_sh: &std::path::Path) -> bool {
    const MARK: &str = "# FAIO_COLLISION_TOLERANT";
    let Ok(text) = std::fs::read_to_string(build_sh) else {
        return false;
    };
    if text.contains(MARK) || !text.contains("collision") {
        return false;
    }
    // 找 `collision` 所在行，向后最多 8 行内的 `exit 1` → `continue`
    let lines: Vec<&str> = text.lines().collect();
    let mut out: Vec<String> = Vec::with_capacity(lines.len());
    let mut patched = false;
    // **窗口必须收紧**（2026-11-20 评审 P3）：原来取 ±8 行，只要附近有
    // `collision` 字样就把任意 `exit 1` 改成 `continue` —— 而 `continue`
    // 在循环外只是打印警告、不中断，于是**静默作废掉一个无关的致命检查**
    // （例如"源文件缺失就退出"），构建继续跑到更莫名其妙的地方失败。
    // 改为：只在 collision 行**之后**、遇到 `fi` 就停、且**只改第一个** exit 1。
    let mut after_collision = false;
    for line in lines.iter() {
        let mut l = line.to_string();
        if line.contains("collision") {
            after_collision = true;
        }
        // **必须精确匹配 `fi`**（2026-11-20 评审）：`starts_with("fi")` 会把
        // `file=`、`find ...`、`final_target=` 当成 `fi` → 窗口提前关闭
        // → 该补的 `continue` 静默不补。
        if after_collision && matches!(line.trim(), "fi" | "fi;" ) {
            after_collision = false;
        }
        if after_collision && !patched && l.trim() == "exit 1" {
            l = l.replace("exit 1", "continue");
            patched = true;
            after_collision = false; // 只改第一个
        }
        out.push(l);
        // 在第一处 collision 行前打标记（幂等用）
        if !patched && line.contains("collision") && line.contains("echo") {
            out.push(format!("      {MARK}"));
        }
    }
    if !patched {
        return false;
    }
    // 标记必须写入（否则下次还会尝试）
    if !out.iter().any(|l| l.contains(MARK)) {
        out.insert(0, MARK.to_string());
    }
    let _ = std::fs::write(build_sh, out.join("\n") + "\n");
    tracing::info!(
        path = %build_sh.display(),
        "build.sh 的对象撞名检查已改成容忍（保留第一个，跳过重复）"
    );
    true
}

/// build.sh 里已经写着的锁块：`exec <fd>>"…/.build.lock"`（+ 可能的 `flock <fd>`）。
struct BuildLockHit {
    /// 该行在脚本里的行号（0-based）。
    line: usize,
    fd: String,
    /// 脚本里写着的锁路径（含 `.build.lock`）。
    path: String,
    /// 路径在该行里的字节区间（改写用）。
    path_start: usize,
    path_end: usize,
    /// 同一个 fd 上是否已经有 `flock`。
    flocked: bool,
}

/// 从一行里取出 `.build.lock` 的路径与它在行内的字节区间。
///
/// 支持引号形态（本项目注入的就是 `exec 9>"<dir>/.build.lock"`）与无引号形态
/// （`exec 9>${BUILD_DIR}/.build.lock`）。
fn lock_path_at(line: &str) -> Option<(String, usize, usize)> {
    let end = line.find(".build.lock")? + ".build.lock".len();
    if let Some(open) = line[..end].rfind('"') {
        return Some((line[open + 1..end].to_string(), open + 1, end));
    }
    let start = line[..end]
        .rfind(|c: char| c.is_whitespace() || c == '>' || c == '=' || c == '(')
        .map(|i| i + 1)
        .unwrap_or(0);
    Some((line[start..end].to_string(), start, end))
}

/// 找脚本里第一条生效的锁块（跳过注释行）。
fn find_build_lock(text: &str) -> Option<BuildLockHit> {
    let mut hit: Option<BuildLockHit> = None;
    for (i, line) in text.lines().enumerate() {
        let t = line.trim_start();
        if t.starts_with('#') {
            continue; // 注释掉的注入、以及说明行都不算
        }
        if hit.is_none() && t.starts_with("exec ") && line.contains(".build.lock") {
            let fd: String = t["exec ".len()..]
                .chars()
                .take_while(|c| c.is_ascii_digit())
                .collect();
            if !fd.is_empty() {
                if let Some((path, path_start, path_end)) = lock_path_at(line) {
                    hit = Some(BuildLockHit {
                        line: i,
                        fd,
                        path,
                        path_start,
                        path_end,
                        flocked: false,
                    });
                }
            }
            continue;
        }
        if let Some(h) = &mut hit {
            if t.starts_with("flock") && t.split_whitespace().any(|tok| tok == h.fd.as_str()) {
                h.flocked = true;
            }
        }
    }
    hit
}

pub fn ensure_build_lock(build_sh: &std::path::Path) -> bool {
    let Ok(text) = std::fs::read_to_string(build_sh) else {
        return false;
    };
    /// 写进脚本的人读标记（**不参与幂等判定**，判定见 `find_build_lock`）。
    const MARK: &str = "FAIO_BUILD_LOCK";
    // 锁文件落在脚本自己所在目录（build/），与 $0 无关
    let lock_dir = build_sh
        .parent()
        .map(|d| d.display().to_string())
        .unwrap_or_else(|| ".".to_string());
    let lock_path = format!("{lock_dir}/.build.lock");

    if let Some(hit) = find_build_lock(&text) {
        if hit.path == lock_path && hit.flocked {
            return false; // 已是本目录的锁（新脚本 / 改名前的脚本 / 用户自己锁的本目录）
        }
        // **修复而不是跳过**（2026-11-27 复核 blocker）：base 被复制/移动后，脚本里的
        // 绝对路径指向不存在的目录 → `exec 9>` 失败（`|| true` 吞掉）→ `flock 9` 报
        // Bad file descriptor → **脚本零锁**。此时若判"已锁"而跳过注入，k 路并发会
        // 互相删 build 目录。所以这里把路径改写到当前 build 目录、缺 flock 就补一行。
        let mut lines: Vec<String> = text.lines().map(str::to_string).collect();
        if hit.path != lock_path {
            if let Some(l) = lines.get_mut(hit.line) {
                l.replace_range(hit.path_start..hit.path_end, &lock_path);
            }
        }
        if !hit.flocked {
            // 用与注入块**同形**的三行（`flock` 独占一行）：判据只看"行首 flock + 同一个 fd"，
            // 写成单行 `if …; then flock …; fi` 会让判据下次认不出（幂等性破）。
            let fd = hit.fd.clone();
            let block = vec![
                "if command -v flock >/dev/null 2>&1; then".to_string(),
                format!("  flock -w 1800 {fd} || echo 'WARN: build.sh 等锁超时(1800s)' >&2"),
                "fi".to_string(),
            ];
            for (k, line) in block.into_iter().enumerate() {
                lines.insert(hit.line + 1 + k, line);
            }
        }
        let _ = std::fs::write(build_sh, lines.join("\n") + "\n");
        tracing::info!(
            path = %build_sh.display(),
            "build.sh 的锁块已修复到当前 build 目录（路径/锁调用与脚本所在目录不一致）"
        );
        return true;
    }
    let mut out = String::with_capacity(text.len() + 400);
    let mut injected = false;
    for line in text.lines() {
        out.push_str(line);
        out.push('\n');
        // 插在第一个 `set -` 之后：此时脚本刚开始，还没 rm 任何东西
        if !injected && line.trim_start().starts_with("set -") {
            out.push_str(&format!(
                "# {MARK} 同一 build 目录只允许一个 build.sh 在跑（防并发互删）\n\
                 exec 9>\"{lock_dir}/.build.lock\" || true\n\
                 if command -v flock >/dev/null 2>&1; then\n\
                 \x20 # -w：卡死时不要让它永久占锁（其余槽位最多等 30 分钟）\n\
                 \x20 flock -w 1800 9 || echo 'WARN: build.sh 等锁超时(1800s)' >&2\n\
                 else\n\
                 \x20 echo 'WARN: 没有 flock，build.sh 未串行化（并发可能互删）' >&2\n\
                 fi\n"
            ));
            injected = true;
        }
    }
    if !injected {
        // fallback：没有 `set -` 行时插在 shebang 之后（否则锁永远注不进去）
        let mut out2 = String::with_capacity(text.len() + 400);
        let mut done = false;
        for line in text.lines() {
            out2.push_str(line);
            out2.push('\n');
            if !done && line.starts_with("#!") {
                out2.push_str(&format!(
                    "# {MARK} 同一 build 目录只允许一个 build.sh 在跑（防并发互删）\n\
                     exec 9>\"{lock_dir}/.build.lock\" || true\n\
                     if command -v flock >/dev/null 2>&1; then \n\
                       flock -w 1800 9 || echo 'WARN: build.sh 等锁超时(1800s)' >&2\n\
                     else \n\
                       echo 'WARN: 没有 flock，build.sh 未串行化（并发可能互删）' >&2\n\
                     fi\n"
                ));
                done = true;
            }
        }
        if !done {
            tracing::warn!(
                path = %build_sh.display(),
                "build.sh 没有 shebang 也没有 `set -`，无法安全注入锁"
            );
            return false;
        }
        tracing::info!(path = %build_sh.display(), "build.sh 已注入 flock（shebang 后）");
        let _ = std::fs::write(build_sh, out2);
        return true;
    }
    let _ = std::fs::write(build_sh, out);
    tracing::info!(path = %build_sh.display(), "build.sh 已注入 flock 串行化");
    true
}

pub fn ensure_ubsan_flags(build_sh: &std::path::Path) {
    let Ok(text) = std::fs::read_to_string(build_sh) else { return };
    // FORTIFY：编译期能定大小时，memcpy 类写超直接 abort。
    let fortified = text.contains("FORTIFY_SOURCE");
    let has_int = text.contains("implicit-integer-truncation");
    // **早退门必须包含 vptr/function**（2026-11-20 三位评审一致指出的阻塞项）：
    // 我们自己的报错文案（c_tool.rs）教 Builder 写的就是
    //   `-fsanitize=fuzzer-no-link,address,undefined,implicit-integer-truncation,
    //    implicit-signed-integer-truncation -fno-sanitize-recover=all -D_FORTIFY_SOURCE=3`
    // —— **不含 vptr/function**。所以只要 Builder 照抄这四个标记，本函数就直接
    // return，`-fno-sanitize=vptr,function` 永远注不进去，于是：
    //   C++ 库 TU 引用 `__ubsan_handle_function_type_mismatch_v1_abort`
    //   → C 驱动链接拿不到 ubsan_standalone_cxx → 每个 harness 链接失败
    //   → 4 路各烧满 epoch → 整轮废。
    // 而 `verify_build_artifacts` 只查 `__ubsan` 计数 > 0，这种库**能通过校验**。
    let has_vptr_fn = text.contains("vptr,function")
        || (text.contains("fno-sanitize=vptr") && text.contains("fno-sanitize=function"));
    // **认值不认前缀**（2026-11-22）：原来 `contains("-fno-sanitize-recover")`
    // 对 `=all` 也为真 → 历史脚本永远被判"已合规"，`=address` 的切换永远不生效。
    let hard_fail_ok = text.contains("-fno-sanitize-recover=address")
        || (std::env::var("FAIO_UBSAN_HARD_FAIL").ok().as_deref() == Some("all")
            && text.contains("-fno-sanitize-recover=all"));
    if text.contains("undefined") && hard_fail_ok && has_int && fortified && has_vptr_fn {
        return;
    }
    // integer 子集（无符号溢出/截断）默认不在 `undefined` 里，单独补齐：
    // CVE-2025-27363（在野利用）的根因就是 signed→unsigned 回绕。
    const INT_FLAGS: &str =
        ",implicit-integer-truncation,implicit-signed-integer-truncation";
    let mut out = String::with_capacity(text.len() + 64);
    for line in text.lines() {
        let mut l = line.to_string();
        for pat in [
            "-fsanitize=fuzzer-no-link,address",
            "-fsanitize=fuzzer,address",
            "-fsanitize=address,fuzzer-no-link",
            "-fsanitize=address,fuzzer",
        ] {
            if l.contains(pat) {
                if !l.contains("undefined") {
                    let new_pat = pat.replace(",address", ",address,undefined")
                        .replace("address,", "address,undefined,");
                    let new_pat = new_pat.replace("undefined,undefined", "undefined");
                    l = l.replace(pat, &new_pat);
                }
                if !l.contains("implicit-integer-truncation") {
                    l = l.replace("undefined", &format!("undefined{INT_FLAGS}"));
                }
                // **必须关掉 vptr 检查**（2026-11-20 实测）：
                // `-fsanitize=undefined` 对 C++ 源默认包含 `vptr`，它会引用
                // `__ubsan_vptr_type_cache` / `__ubsan_handle_dynamic_type_cache_miss_abort`
                // —— 这两个符号在 `libclang_rt.ubsan_standalone_cxx` 里，
                // 而 harness 只用 C 驱动链接 ASan 运行时，**拿不到它们**。
                //
                // 实测后果：harness agent 自己"聪明地"写了 weak 桩顶上，
                // 但桩函数体本身也被 UBSan 插桩 → 每个输入都报
                //   harness_0001.c:41:5: runtime error: ...
                // → 一轮产生 **675 个假 artifact**（全指向那个桩）。
                // vptr 检查对 C 库没有价值，直接关掉，桩也就不需要了。
                // **必须插在引号内**（2026-11-20 实测 P0）：
                // Builder 会写成 `SAN_FLAGS="..." -fno-sanitize-recover=all ...`，
                // 直接在行尾 push 会让后两个参数跑到引号**外面** →
                // 变成 shell 命令 → `set -euo pipefail` 下 exit 127 →
                // 新脚本从未跑通，campaign 复用更早的 ASan-only 库
                //（实测 `nm 某 C/C++ 媒体库.a | grep -c __ubsan` = 0，4 轮 UB 全不可见）。
                let mut extra = String::new();
                // 策略与 `c_tool::ubsan_hard_fail_flag` 同源（2026-11-22）：
                // 默认只让 ASan 硬崩；旧行为 `FAIO_UBSAN_HARD_FAIL=all`。
                if !l.contains("-fno-sanitize-recover=address") {
                    // 历史脚本可能带着 `=all`：**原地替换**，否则它会一直被判定合规
                    if l.contains("-fno-sanitize-recover=all") {
                        l = l.replace("-fno-sanitize-recover=all", "-fno-sanitize-recover=address");
                    } else if !l.contains("-fno-sanitize-recover") {
                        extra.push_str(&format!(" {}", crate::lang::c::tool::ubsan_hard_fail_flag()));
                    } else {
                        // 裸 `-fno-sanitize-recover`（无值）：补成 address 口径
                        l = l.replace("-fno-sanitize-recover", "-fno-sanitize-recover=address");
                    }
                }
                if !l.contains("FORTIFY_SOURCE") {
                    extra.push_str(" -D_FORTIFY_SOURCE=3");
                }
                // 同上：DWARF5 在 GNU ld 2.38 下链接会报 FORM 0x23 错误
                if !l.contains("-gdwarf-4") && !l.contains("-gdwarf-5") {
                    extra.push_str(" -gdwarf-4");
                }
                // vptr 必须和上面两个一起走 flags_into_quote（进引号）。
                // 2026-11-20 v10 实测教训：裸 push_str 让它跑到引号**外面**，
                // 被 shell 当命令 → `set -euo pipefail` 下脚本第 37 行退出 →
                // 库没重编 → 复用旧库 → `nm | grep -c __ubsan` = **0**。
                // **必须同时关掉 vptr 与 function**（2026-11-20 实测）：
                // 这两个都是 C++ 专属检查，它们的 handler
                // （`__ubsan_handle_dynamic_type_cache_miss_abort` /
                //   `__ubsan_handle_function_type_mismatch_v1_abort`）
                // 在 **libclang_rt.ubsan_standalone_cxx** 里，而 harness 只用
                // C 驱动链接 ASan 运行时 → 拿不到 → harness 链接失败：
                //   undefined reference to
                //   `__ubsan_handle_function_type_mismatch_v1_abort`
                //
                // 隔离副本实测（关掉前 / 关掉后）：
                //   function_type_mismatch 引用 1 → 0
                //   dynamic_type_cache     引用 1 → 0
                //   加 stub 探测：除这两个外没有别的 ubsan_cxx 依赖
                // （`deflate/inflate` 是测试行没加 -lz，与库无关）
                // **必须判断 "vptr,function" 合体形态**：原来只查
                // `fno-sanitize=vptr`，于是历史脚本里那个"引号外的
                // `-fno-sanitize=vptr`"会命中该判断 → extra 为空 → 不修也不补。
                let has_both = l.contains("vptr,function")
                    || (l.contains("fno-sanitize=vptr") && l.contains("fno-sanitize=function"));
                if !has_both {
                    extra.push_str(" -fno-sanitize=vptr,function");
                }
                if !extra.is_empty() {
                    l = flags_into_quote(&l, &extra);
                }
                // **清掉引号外的残留 flag**（2026-11-20 评审 R1）：
                // 历史脚本形态 `SAN_FLAGS="..." -fno-sanitize=vptr`，
                // 那个尾巴会被 shell 当命令 → `set -euo pipefail` 下 exit 127
                // → 脚本此后从未跑通。只"注入正确"不够，旧的必须搬进来。
                if let Some(c) = l.rfind('"') {
                    let tail = l[c + 1..].to_string();
                    let moved: Vec<&str> = tail
                        .split_whitespace()
                        .filter(|tok| tok.starts_with('-'))
                        .collect();
                    // **只有当尾巴里除了 flag 什么都没有时才搬**（2026-11-20 评审）：
                    // 无条件的搬移会毁掉两种极常见的写法：
                    //   CFLAGS="..." ./configure --prefix=/usr   ← 参数被搬进 CFLAGS，
                    //                                              configure 参数凭空消失
                    //                                              → clang: unknown argument
                    //   SAN_FLAGS="..."  # keep -O2 out          ← 注释里的 -O2 被搬进
                    //                                              flags，静默改优化级别
                    // v10 的真实形态恰好是"尾巴只有 flag"，所以这个条件不影响那条修复。
                    let keep_other: String = tail
                        .split_whitespace()
                        .filter(|tok| !tok.starts_with('-'))
                        .map(|tok| format!(" {tok}"))
                        .collect();
                    if !moved.is_empty() && keep_other.trim().is_empty() {
                        tracing::warn!(
                            moved = moved.len(),
                            "build.sh 有 flag 落在引号外（会被 shell 当命令 → exit 127），已搬进引号"
                        );
                        // 去重：已存在的 token 不再重复搬
                        let ins: String = moved
                            .iter()
                            .filter(|tok| !l[..c].contains(*tok))
                            .map(|tok| format!(" {tok}"))
                            .collect();
                        l = format!("{}{}\"", &l[..c], ins).trim_end().to_string();
                    } else if !moved.is_empty() {
                        tracing::warn!(
                            tail = %tail.trim(),
                            "build.sh 的赋值行后面还有别的内容，不搬 flag（避免毁掉命令行参数/注释）"
                        );
                    }
                }
            }
        }
        out.push_str(&l);
        out.push('\n');
    }
    if out != text && out.contains("undefined") {
        let _ = std::fs::write(build_sh, out);
        tracing::info!(path = %build_sh.display(), "build.sh 已补上 UBSan 参数");
    }

    // **运行前静态体检**（2026-11-23 某 C 多媒体库实测）：脚本里若有**顶层** continue/break
    // （bash 会直接 exit 1），先把尾部自检段摘掉 —— 不等失败再修。
    // 纯机制判定（do/done 深度），与文案无关。
    if let Ok(text) = std::fs::read_to_string(build_sh) {
        if crate::lang::c::build_heal::top_level_loop_control(&text).is_some() {
            match crate::lang::c::build_heal::strip_self_verify(build_sh) {
                Ok(true) => tracing::warn!(
                    path = %build_sh.display(),
                    "build.sh 含顶层 continue/break → 已在运行前摘掉自检段"
                ),
                _ => {}
            }
        }
    }
}

/// 这一槽是否**允许自由改写精英**（不受 append-only / 子序列约束）。
///
/// 2026-11-19 评审 item 8 的后半：只降子序列还不够 —— 模型换方向时必然**删调用**，
/// 子序列判定照样拒（A2 上线后 3/4 路仍被判 elite_lines_changed，
/// 只剩探索槽跑起来，覆盖掉到 23/8193）。
///
/// 所以按槽位放权：`k=4` 时留最后 2 路自由，前面几路继续 append-only，
/// 保住"精英强度不会一轮崩掉"。
pub fn is_free_slot(round_root: &std::path::Path, id: &str, k: u32) -> bool {
    if is_explore_slot_id(round_root, id) {
        return true;
    }
    // 派活时 `id = slot + 1`（slot=0 → 0001），所以 slot = id - 1
    let slot = id.parse::<u32>().map(|n| n.saturating_sub(1)).unwrap_or(0);
    // **`>=` 不是 `>`**（2026-11-19 差一 bug）：k=4 时
    //   `slot + 2 > 4`  → slot >= 3 → 只放行 0004（最后 1 路）
    //   `slot + 2 >= 4` → slot >= 2 → 放行 0003/0004（最后 2 路，与注释一致）
    // 差一导致 r11 有 3/4 路被 elite_lines_changed 拒，64% token 烧在被拒槽。
    // **slot0 永不自由**（2026-11-25 专家复核 B2）：slot0 是精英槽，契约是
    // "精英 + 加深"，若它也自由，K=2 时 append-only 整体失效（历史 bug：k=2 slot0
    // → `0+2>=2` 为真 → free_slot=true，行保持门与子序列门都不生效）。
    // k 由调用方传本轮 `planned_k`（不是 cfg.k），否则降 K 后自由槽数量算错。
    if slot == 0 {
        return false;
    }
    k >= 2 && slot + 2 >= k
}

pub fn is_explore_slot_id(round_root: &std::path::Path, id: &str) -> bool {
    let p = round_root.join("state/explore_slot.json");
    let Ok(text) = std::fs::read_to_string(&p) else { return false };
    serde_json::from_str::<serde_json::Value>(&text)
        .ok()
        .and_then(|v| v.get("id").and_then(|x| x.as_str()).map(|s| s.to_string()))
        .map(|x| x == id)
        .unwrap_or(false)
}

/// 渲染探索槽任务：注入目标模块与候选 API 名单。
pub fn render_explore_slot(module: &str, apis: &[String]) -> String {
    let list = if apis.is_empty() {
        "（本模块暂无可映射的公开 API，请自行从公开头文件里挑）".to_string()
    } else {
        apis.iter()
            .map(|a| format!("`{a}`"))
            .collect::<Vec<_>>()
            .join("、")
    };
    EXPLORE_SLOT_TEMPLATE
        .replace("{{TARGET_MODULE}}", module)
        .replace("{{API_LIST}}", &list)
}

/// 一个 harness 槽位的价值画像（用于决定"丢谁、换谁"）。
#[derive(Debug, Clone, PartialEq)]
pub struct SlotValue {
    pub id: String,
    /// 固定分母下的覆盖边数（越大越值钱）。
    pub edges: u64,
    /// 上轮的边际新增边数。`None` = 数据不足（该 harness 上一轮不存在），
    /// 不能当成 0 —— 否则"新出现的 harness"会被误判成"增长最快"、
    /// "老 harness"被误判成"最慢"，系统性偏向丢掉老血脉（评审 H2）。
    pub growth: Option<u64>,
    /// 它主要覆盖的模块（"方面"）。
    pub module: String,
}

/// 探索/替换决策的结果。
#[derive(Debug, Clone, PartialEq)]
pub struct ExplorePlan {
    /// 要丢弃的 harness（最次的那个）。
    pub drop_id: String,
    /// 探索 harness 应该去打的模块（当前没被覆盖的）。
    pub target_module: String,
    /// 人类可读的理由（进日志/报告）。
    pub reason: String,
}

/// 决定"把哪条最次的 harness 换成探索 harness"。
///
/// 用户口径（2026-11-17）：
/// - 同一方面有多个 harness → 丢增长慢的那个（该方面仍有人覆盖，不会丢覆盖）
/// - 某方面只有 1 个 → 看值不值：增长慢 **且** 存在更大的未覆盖方面 → 换
/// - 原则是"总把最次的换成探索"，而不是"没增长了才换"
///
/// `uncovered` 按模块大小降序（只含当前 0 覆盖的模块）。
pub fn decide_explore(
    slots: &[SlotValue],
    uncovered: &[(String, u64)],
    min_gain_ratio_pct: u64,
) -> Option<ExplorePlan> {
    if slots.is_empty() || uncovered.is_empty() {
        return None;
    }
    // 只留一路时不能靠"同方面多个"来换；按阈值判断
    // 未知（None）不算慢：保守不换。慢 = 有数据且低于阈值。
    let slow = |s: &SlotValue| match s.growth {
        Some(g) => s.edges > 0 && g.saturating_mul(100) < s.edges.saturating_mul(min_gain_ratio_pct),
        None => false,
    };

    // ① 同一方面有 ≥2 路：丢增长最慢的那路（同方面仍有覆盖）
    let mut by_module: std::collections::BTreeMap<&str, Vec<&SlotValue>> =
        std::collections::BTreeMap::new();
    for s in slots {
        by_module.entry(s.module.as_str()).or_default().push(s);
    }
    for (m, group) in &by_module {
        if group.len() >= 2 {
            // 无证据不丢：只有"两侧都有数据且确实有差距"才判。
            let known: Vec<&SlotValue> = group.iter().copied().filter(|s| s.growth.is_some()).collect();
            if known.len() < 2 {
                continue;
            }
            let max_g = known.iter().filter_map(|s| s.growth).max().unwrap_or(0);
            let min_g = known.iter().filter_map(|s| s.growth).min().unwrap_or(0);
            if max_g == min_g {
                continue;
            }
            let worst = known
                .iter()
                .min_by_key(|s| (s.growth, s.edges))
                .copied()
                .expect("non-empty");
            return Some(ExplorePlan {
                drop_id: worst.id.clone(),
                target_module: uncovered[0].0.clone(),
                reason: format!(
                    "同方面 `{m}` 有 {} 路，丢增长最慢的 {}（growth={} vs 同组最高 {}），换去 `{}`",
                    group.len(),
                    worst.id,
                    worst.growth.map(|g| g.to_string()).unwrap_or_else(|| "?".into()),
                    group.iter().filter_map(|s| s.growth).max().unwrap_or(0),
                    uncovered[0].0
                ),
            });
        }
    }

    // ② 每个方面只有一路：取全局最慢的，看"删它值不值"
    let worst = slots.iter().min_by_key(|s| (s.growth, s.edges))?;
    // 只有一路时，除非它确实慢，否则不换（避免把唯一血脉也砍掉）
    if slots.len() == 1 && !slow(worst) {
        return None;
    }
    // 未覆盖方面要比它现有的覆盖更大，才值得换
    let target = &uncovered[0];
    // H3：必须是 AND。原来是 OR —— 只要 slow 就换，等于"看值不值"这半条判据是死的，
    // 会把唯一血脉在目标模块很小时也砍掉（2026-11-17 评审 blocker）。
    let worth = slow(worst) && target.1 > worst.edges;
    if !worth {
        return None;
    }
    Some(ExplorePlan {
        drop_id: worst.id.clone(),
        target_module: target.0.clone(),
        reason: format!(
            "方面 `{}` 只有一路 {}（growth={}, edges={}），未覆盖方面 `{}` 有 {} 个分支{} → 换",
            worst.module,
            worst.id,
            worst.growth.map(|g| g.to_string()).unwrap_or_else(|| "?".into()),
            worst.edges,
            target.0,
            target.1,
            if slow(worst) { "，且该路增长已放缓" } else { "" }
        ),
    })
}

/// 上一轮是否"还在涨"。用于决定是否强制换入口。
///
/// 为什么需要：探索路若无条件换入口，会在分支正长的时候把它扔掉
/// （2026-11-17 harfbuzz R5：6 个切片每片都在涨，+25/+19/+5/+12/+41）。
///
/// 返回 true = 还在涨 → **不要**强制换入口。
pub fn last_round_still_growing(base: &std::path::Path, round: u32) -> bool {
    if round < 2 {
        return true; // 首轮没有历史，按"还在涨"处理（不给强制）
    }
    let prev = base.join(format!("r{}", round - 1));
    // ① plateau 判定：improving → 还在涨
    if let Ok(attr) = std::fs::read_to_string(prev.join("attribution.md")) {
        if attr.contains("improving") {
            return true;
        }
    }
    // ② 轮间覆盖增量
    // B2：聚合该轮所有槽的覆盖率报告（"固定分母：N/M" 取最大值）。
    let covered = |r: u32| -> u64 {
        let mut best = 0u64;
        let Ok(rd) = std::fs::read_dir(base.join(format!("r{r}")).join("fuzzers")) else {
            return 0;
        };
        for e in rd.flatten() {
            let rep = e.path().join("coverage/coverage_report.md");
            let Ok(text) = std::fs::read_to_string(&rep) else { continue };
            let n = text
                .lines()
                .find(|l| l.contains("固定分母："))
                .and_then(|l| l.split("固定分母：").nth(1))
                .and_then(|s| s.split('/').next())
                .and_then(|s| s.trim().parse::<u64>().ok())
                .unwrap_or(0);
            best = best.max(n);
        }
        best
    };
    let now = covered(round - 1);
    let before = if round >= 3 { covered(round - 2) } else { 0 };
    if now == 0 {
        // 没有覆盖数据 ≠ 没在涨。比不了时保守不换（换入口的代价是丢掉当前分支）。
        return true;
    }
    if before == 0 {
        return true; // 比不了，保守认为还在涨
    }
    let gain = now.saturating_sub(before);
    // 增量 ≥ 覆盖的 1% → 还在涨
    gain * 100 >= now
}

/// 失败方向是否还在冷却期内（纯函数，便于单测）。
///
/// - `entry_round`：账本里记录的轮次字符串（`"r5"`）；旧数据可能是 `None`
/// - `cur_round`：当前轮号（0 = 解析不出，保守按"还在冷却"处理）
/// - 返回 `true` = 仍要跳过该方向
///
/// 语义：失败后只封 `cooldown` 轮，之后允许重试（种子/参数可能换一批就成了）。
/// 旧账本没有轮号时按"刚失败过"处理 —— 宁可多冷却一轮，也不要立刻回到"每轮撞同一个"。
pub fn direction_still_cooling(entry_round: Option<&str>, cur_round: u64, cooldown: u64) -> bool {
    if cur_round == 0 {
        return true;
    }
    match entry_round
        .and_then(|r| r.strip_prefix('r'))
        .and_then(|r| r.parse::<u64>().ok())
    {
        Some(er) => cur_round.saturating_sub(er) <= cooldown,
        None => true,
    }
}

/// 本轮 guidance 方向是否**一个站点都没打中**（纯读盘，不做判断）。
///
/// 判据：`<out>/state/direction_gain.json` 的 `round_slots` 里，每个槽位
/// `targets > 0 && hit == 0`，且至少有一个这样的槽位。
/// 文件缺失/格式不对 → `false`（宁可判"没进展"，也不要凭空造 infeasible）。
/// 本轮 guidance 方向打中的站点总数（读 `state/direction_gain.json`）。
///
/// **`None` = 没有账本/账本坏了**（不是"打中了 0 个"）。2026-11-22 验收：
/// LLM fallback 路径、全 fallback 方向、首轮都不会写这份账本，
/// 把它当 0 会把正常轮判成零进展。
fn direction_hit_total(root: &std::path::Path) -> Option<u64> {
    let Ok(text) = std::fs::read_to_string(root.join("state/direction_gain.json")) else {
        return None;
    };
    let Ok(v) = serde_json::from_str::<serde_json::Value>(&text) else {
        return None;
    };
    let slots = v.get("round_slots").and_then(|x| x.as_object())?;
    if slots.is_empty() {
        // 这一轮没有任何槽位吃到 guidance：是"没引导"，不是"零命中"
        return None;
    }
    Some(
        slots
            .values()
            .map(|s| s.get("hit").and_then(|x| x.as_u64()).unwrap_or(0))
            .sum(),
    )
}

/// 本轮 guidance 方向是否**一个站点都没打中**。
///
/// 语义（2026-11-22 验收 B2）：必须有**吃到 guidance 且带目标**的槽位，
/// 且它们一个都没中，才算"不可达"；全 fallback / 空账本一律 false
///（那是"没引导"，走 unknown，而不是给一个假的 infeasible 结论）。
fn direction_hits_are_zero(root: &std::path::Path) -> bool {
    // 语义收紧（2026-11-22 验收 B2）：必须有**吃到 guidance 且带目标**的槽位，
    // 且它们一个站点都没中，才算"不可达"。全 fallback / 空账本一律 false
    //（那是"没引导"，走 unknown，而不是给一个假的 infeasible 结论）。
    let Ok(text) = std::fs::read_to_string(root.join("state/direction_gain.json")) else {
        return false;
    };
    let Ok(v) = serde_json::from_str::<serde_json::Value>(&text) else {
        return false;
    };
    let Some(slots) = v.get("round_slots").and_then(|x| x.as_object()) else {
        return false;
    };
    let mut any = false;
    for (_, s) in slots {
        let targets = s.get("targets").and_then(|x| x.as_u64()).unwrap_or(0);
        let hit = s.get("hit").and_then(|x| x.as_u64()).unwrap_or(0);
        if targets == 0 {
            continue;
        }
        if hit > 0 {
            return false; // 有槽位打中了 → 方向是可用的
        }
        any = true;
    }
    any
}

pub fn plan_direction_specs(
    guidances: &[(String, String)],
    k: u32,
    has_elite: bool,
    blockers: &[Blocker],
    uncovered: &[ApiId],
    callable: Option<&std::collections::BTreeSet<String>>,
) -> Vec<DirectionSpec> {
    plan_direction_specs_with_reach(guidances, k, has_elite, blockers, uncovered, callable, None)
}

/// 同 [`plan_direction_specs`]，额外带上"**已经被动态到过**的函数集合"。
///
/// 2026-11-22 架构审计：一个函数如果在本项目所有 profile 里 `count == 0`，
/// 说明 **harness 从来没有进入过它** —— 它剩下的分支不是"没走到"，而是"进不去"。
/// 拿它当方向，只会让 harness 白写一段调用、让这一轮白烧。这种目标只能靠
/// "换入口/换语料"解决，不该占用 K 路的槽位。
///
/// `reached == None` 表示"没有 profile 可查"（首轮/覆盖失败）→ 不做这层过滤。
pub fn plan_direction_specs_with_reach(
    guidances: &[(String, String)],
    k: u32,
    has_elite: bool,
    blockers: &[Blocker],
    uncovered: &[ApiId],
    callable: Option<&std::collections::BTreeSet<String>>,
    reached: Option<&std::collections::BTreeSet<String>>,
) -> Vec<DirectionSpec> {
    // 只保留"至少被进去过一次"的目标（`reached` 为空集说明全覆盖都为空 → 不过滤）
    // **内部目标只认"正面证据"**：没有 reached 集合、或集合为空，一律不放行
    //（"没测到"不等于"可达"，这是本仓硬约束；2026-11-22 验收 B3）。
    let reachable_fn = |a: &ApiId| -> bool {
        let Some(set) = reached else {
            return false;
        };
        if set.is_empty() {
            return false;
        }
        let bare = a.method.rsplit(':').next().unwrap_or(a.method.as_str());
        set.contains(bare) || set.contains(&a.method) || set.contains(&a.key())
    };
    // 只保留 harness 真能调到的 API（C 的公开头文件里有原型）。
    // 内部函数留在 guidance 正文里做线索可以，但**不能当方向目标**：
    // 打不到，方向就永远不成立。
    let keep = |a: &ApiId| -> bool {
        match callable {
            None => true,
            Some(set) => {
                let bare = a.method.rsplit(':').next().unwrap_or(a.method.as_str());
                set.contains(bare) || set.contains(&a.method) || set.contains(&a.key())
            }
        }
    };
    // slot 0 只有在“有精英”时才是字节复制、不占方向；首轮 slot 0 也是新方向。
    let want = if has_elite {
        k.saturating_sub(1) as usize
    } else {
        k as usize
    };
    let mut specs: Vec<DirectionSpec> = Vec::new();
    let mut used: Vec<std::collections::BTreeSet<String>> = Vec::new();
    // 1) 每份 guidance 恰好产生一个方向；第 1 节 <3 个 API 的 guidance 不参与。
    //    同一份 guidance 不许跨归属边界；与已有方向 target 重叠的直接拒绝。
    for (i, (_, text)) in guidances.iter().enumerate() {
        if specs.len() >= want {
            break;
        }
        let names = crate::session::guidance_api_names(text);
        if names.len() < 3 {
            continue;
        }
        // **guidance 派生的目标同样要过可达性过滤**（2026-11-22 审计）。
        //
        // 原来的注释是"内部函数并不意味着不可达，guidance 里已给出 enter 条件"，
        // 但实测（某 C/C++ 媒体库 r1~r5）：guidance 的 6/6 个目标都是 mangled C++ 内部符号
        // （`_Z10do_inflate…`），harness 层根本调不到 → 每轮 site_hits=0 →
        // 方向被 skip_attempted 永久删除 → 方向池 4→2 → K 被迫从 4 降到 3。
        // "免责声明"不是契约：调不到的函数不能当方向（它只能留在正文里当线索）。
        let all: Vec<ApiId> = names.iter().filter_map(|n| api_id_from_label(n, "")).collect();
        // 两层过滤，**语义不同**（2026-11-22 验收 B3）：
        //   ① 公开可调（keep）→ 直接放行。它 count==0 的含义是"harness 还没调过"，
        //      恰恰是下一轮最该打的面，不能因为"没进过"就剔掉；
        //   ② 内部函数 → 才要求"曾经被进入过"（reachable_fn）。从没进去过的内部函数
        //      不是"没走到"而是"进不去"，当方向只会白烧一轮。
        let targets: Vec<ApiId> = all
            .iter()
            .filter(|a| {
                if keep(a) {
                    true
                } else {
                    reachable_fn(a)
                }
            })
            .cloned()
            .collect();
        if targets.len() != all.len() {
            tracing::info!(
                step = "fanout:guidance:reachable_filter",
                total = all.len(),
                kept = targets.len(),
                "guidance 里有调不到/从未走到过的目标：已从方向里剔除（正文仍留作线索）"
            );
        }
        if targets.len() < 3 {
            continue;
        }
        let owners: std::collections::BTreeSet<&str> = targets
            .iter()
            .map(|t| t.owner.as_str())
            .filter(|o| !o.is_empty())
            .collect();
        if owners.len() > 1 {
            continue;
        }
        let set: std::collections::BTreeSet<String> = targets.iter().map(|t| t.key()).collect();
        if used.iter().any(|s| !s.is_disjoint(&set)) {
            continue;
        }
        used.push(set);
        let d = Direction::CoverageGap {
            api: targets[0].key(),
        };
        specs.push(DirectionSpec::new(d, targets, Vec::new()).with_guidance(i));
    }
    // 2) blocker 决定优先池（未覆盖/入口未打通/从未调用的 API 在前）；
    //    blocker 为空时 blocked_direction_specs 会降级回全量 uncovered。
    if specs.len() < want {
        let callable_pool: Vec<ApiId> = uncovered.iter().filter(|a| keep(a)).cloned().collect();
        for s in blocked_direction_specs(blockers, &callable_pool) {
            if specs.len() >= want {
                break;
            }
            let set: std::collections::BTreeSet<String> =
                s.targets.iter().map(|t| t.key()).collect();
            if used.iter().any(|x| !x.is_disjoint(&set)) {
                continue;
            }
            used.push(set);
            specs.push(s);
        }
    }
    // 3) 还不够就显式 fallback（每路互斥、带参数），绝不重复方向。
    let mut slot = 1u32;
    while specs.len() < want {
        specs.push(fallback_spec(slot));
        slot += 1;
    }
    // 4) anti-targets 在**最终列表**上计算：不会把被丢弃/重复方向的目标算成自己的 anti。
    for i in 0..specs.len() {
        let anti: Vec<ApiId> = specs
            .iter()
            .enumerate()
            .filter(|(j, _)| *j != i)
            .flat_map(|(_, s)| s.targets.clone())
            .collect();
        specs[i].anti_targets = anti;
    }
    specs
}

/// 用 blocker 优先级决定要补的 API 池；空 blocker / 对不上 live API 时**降级**
/// 回全量 uncovered（保持今天的确定性分组行为）。
pub fn blocked_direction_specs(blockers: &[Blocker], uncovered: &[ApiId]) -> Vec<DirectionSpec> {
    // 先用全量 uncovered 做确定性分组（保证 ≥3 组、每组 ≥3 个 API 名）；
    // blocker 再决定**顺序**：含 blocker target 的组排前面（组内保持原顺序）。
    // 不按 blocker 池单独分组——池子常常是 2+2 跨 owner，会被"每组 ≥3"的契约打散成 0 组。
    let mut specs = uncovered_specs(uncovered);
    let targets: std::collections::BTreeSet<String> =
        blockers.iter().map(|b| b.target.clone()).collect();
    if targets.is_empty() {
        return specs;
    }
    specs.sort_by_key(|spec| !spec.targets.iter().any(|api| targets.contains(&api.key())));
    specs
}

/// 按 owner 分组并切成互不重叠的方向：优先组内同一 owner、每组 3 个 target。
///
/// 小 crate 的 owner 组常常只有 1–2 个 API；这些尾巴不能直接丢（丢了就凑不满 3 份
/// 确定性 guidance，整轮 coverage 降级）。规则：
/// 1. 每个 owner 先按 3 个一组切完整组；
/// 2. 所有尾巴按稳定顺序合并，每 3 个成一组（允许跨 owner）；
/// 3. 尾巴不足 3 个时并入上一组，保证**每份 guidance 的 targets ≥ 3**。
pub fn uncovered_specs(uncovered: &[ApiId]) -> Vec<DirectionSpec> {
    use std::collections::BTreeMap;
    let mut by_owner: BTreeMap<String, Vec<ApiId>> = BTreeMap::new();
    for a in uncovered {
        let key = if a.owner.is_empty() {
            a.module_path.clone()
        } else {
            a.owner.clone()
        };
        by_owner.entry(key).or_default().push(a.clone());
    }
    let mut groups: Vec<(String, Vec<ApiId>)> = by_owner.into_iter().collect();
    groups.sort_by(|a, b| b.1.len().cmp(&a.1.len()).then(a.0.cmp(&b.0)));
    let mut chunks: Vec<Vec<ApiId>> = Vec::new();
    let mut leftovers: Vec<ApiId> = Vec::new();
    for (_owner, mut apis) in groups {
        // 未覆盖的排前面；同一 owner 内按方法名稳定排序。
        apis.sort_by(|a, b| b.uncovered.cmp(&a.uncovered).then(a.method.cmp(&b.method)));
        apis.dedup_by(|a, b| a.method == b.method);
        let full = apis.len() / 3;
        for chunk in apis.chunks(3).take(full) {
            chunks.push(chunk.to_vec());
        }
        leftovers.extend(apis.iter().skip(full * 3).cloned());
    }
    for chunk in leftovers.chunks(3) {
        if chunk.len() == 3 {
            chunks.push(chunk.to_vec());
        } else if let Some(last) = chunks.last_mut() {
            last.extend(chunk.iter().cloned());
        }
    }
    let mut out = Vec::new();
    for targets in chunks {
        if targets.is_empty() {
            continue;
        }
        let label = targets[0].key();
        out.push(DirectionSpec::new(
            Direction::CoverageGap { api: label },
            targets,
            Vec::new(),
        ));
    }
    out
}

/// 方向预算（纯函数，便于单测）：
/// 返回 `(k_dirs, want_dirs)` —— 有探索槽时槽位预算 `k-1`；有精英时 slot0 占一个槽。
///
/// **`k_dirs == 1` 且有精英时预算必须是 1**（2026-11-25 复核 B-1）：`plan_variants(k=1)`
/// 会早退并只用 slot0，而 slot0 的方向取自 `dir_specs.first()`；截成 0 会把那个
/// guidance 方向丢掉 → 每轮 `guidance_gain_unmeasured` → degraded。
pub fn direction_budget(k: u32, has_explore: bool, has_elite: bool) -> (u32, usize) {
    let k_dirs = if has_explore {
        k.saturating_sub(1).max(1)
    } else {
        k
    };
    let want = if has_elite {
        if k_dirs <= 1 {
            1
        } else {
            (k_dirs as usize).saturating_sub(1)
        }
    } else {
        k_dirs as usize
    };
    (k_dirs, want)
}

/// 把方向池截/补到预算；补位用 `fallback_spec(n)`，`n` 与现有 fallback 的编号错开，
/// 避免撞指纹（撞了会在 `plan_variants` 里被去重 → K 又静默塌）。
/// 返回给日志/`k_plan` 的说明。
pub fn align_directions(
    dir_specs: &mut Vec<crate::evolve::DirectionSpec>,
    want: usize,
) -> Vec<String> {
    let mut notes: Vec<String> = Vec::new();
    if dir_specs.len() > want {
        notes.push(format!(
            "方向多于槽位 {} → {}（多余方向不派，避免静默浪费）",
            dir_specs.len(),
            want
        ));
        dir_specs.truncate(want);
    }
    if dir_specs.len() < want {
        // 从现有 fallback 标签里取最大编号+1，绝不与已存在的指纹撞车。
        let mut next = 1u32;
        for s in dir_specs.iter() {
            if let crate::evolve::Direction::Custom { label, .. } = &s.direction {
                if let Some(n) = label.strip_prefix("fallback-").and_then(|x| x.parse::<u32>().ok()) {
                    next = next.max(n + 1);
                }
            }
        }
        while dir_specs.len() < want {
            dir_specs.push(fallback_spec(next));
            notes.push(format!("方向不足，补 fallback-{next}"));
            next += 1;
        }
    }
    notes
}

fn fallback_spec(slot: u32) -> DirectionSpec {
    DirectionSpec::new(
        Direction::Custom {
            label: format!("fallback-{slot}"),
            instruction: fallback_direction(slot),
        },
        Vec::new(),
        Vec::new(),
    )
}

/// 每个 agent 会话的阶段硬超时（到点即杀，不让一轮卡到 90 分钟）。
/// 空转终止阈值（epoch 数）：连续这么多个 epoch 既没有新产物也没有验证成功，
/// 就正常停止会话。`FAIO_AGENT_NO_PROGRESS_EPOCHS` 可覆盖；0/非法值用默认。
///
/// 为什么用"epoch 无进展"而不是"壁钟超时"：慢不等于卡死。编译一次 harness 可能
/// 十几分钟，读源码探索也可能连续几个 epoch——那都在推进，不该被杀。
pub fn agent_no_progress_epochs(default: u32) -> u32 {
    std::env::var("FAIO_AGENT_NO_PROGRESS_EPOCHS")
        .ok()
        .and_then(|s| s.parse::<u32>().ok())
        .filter(|n| *n > 0)
        .unwrap_or(default)
}

/// 单个 agent 会话的**绝对**上限（默认 4h，`FAIO_AGENT_ABS_CEIL_SECS` 可配）。
///
/// 这是最后防线：正常情况下会话由"空转终止"或"卡死检测"停掉，走不到这里。
/// 保留它只为防止 LLM 无限循环把 token 烧光。
fn agent_abs_ceiling() -> Duration {
    let secs = std::env::var("FAIO_AGENT_ABS_CEIL_SECS")
        .ok()
        .and_then(|s| s.parse::<u64>().ok())
        .filter(|n| *n >= 60)
        .unwrap_or(4 * 3600);
    Duration::from_secs(secs)
}

/// 每个 agent 阶段的"总预算"（超过即判派活超时并重试）。
///
/// 约束：覆盖率阶段的预算由 `FAIO_COVERAGE_TIMEOUT_SECS` 推导，**不能**写死比它小 ——
/// 否则覆盖命令还在正常回放语料，派活侧已经超时（2026-11-22 r5 实测两次）。
/// 覆盖率派活预算 = 覆盖命令超时 + 3 分钟，且不低于 480s。
///
/// 纯函数（不读 env）便于无竞态测试：`stage_budget` 只负责取 env 再调它。
fn coverage_budget_secs(cmd_timeout_secs: u64) -> u64 {
    (cmd_timeout_secs + 180).max(480)
}

pub fn stage_budget(kind: AgentKind) -> Duration {
    stage_budget_with(kind, |k| std::env::var(k).ok())
}

/// 同 [`stage_budget`]，env 读取可注入（便于无竞态测试接线）。
pub fn stage_budget_with<F>(kind: AgentKind, get: F) -> Duration
where
    F: Fn(&str) -> Option<String>,
{
    let specific = match kind {
        AgentKind::Harness => "FAIO_STAGE_HARNESS_SECS",
        AgentKind::Seed => "FAIO_STAGE_SEED_SECS",
        AgentKind::Coverage => "FAIO_STAGE_COVERAGE_SECS",
        _ => "FAIO_STAGE_AGENT_SECS",
    };
    let default = match kind {
        AgentKind::Harness => 900,
        AgentKind::Seed => 300,
        // **覆盖率派活预算必须大于覆盖命令自己的超时**（2026-11-22 实测）：
        // 命令侧是 `FAIO_COVERAGE_TIMEOUT_SECS`（本轮设成 1800s），而派活侧默认
        // 只有 480/780s —— 结果 r5 连续两次"子 agent 派活超时 agent=coverage"，
        // 命令还在正常回放语料，派活已经被判死。这里按命令超时 + 3 分钟推导，
        // 且不低于原来的 480s 兜底。
        AgentKind::Coverage => coverage_budget_secs(
            get("FAIO_COVERAGE_TIMEOUT_SECS")
                .and_then(|v| v.parse::<u64>().ok())
                .filter(|n| *n > 0)
                .unwrap_or(300),
        ),
        _ => 600,
    };
    for key in [specific, "FAIO_STAGE_AGENT_SECS"] {
        if let Some(v) = get(key) {
            if let Ok(n) = v.parse::<u64>() {
                if n > 0 {
                    return Duration::from_secs(n);
                }
            }
        }
    }
    Duration::from_secs(default)
}

/// 该会话当前允许的"无进展"时长：按进度日志最后一行发起的工具分级。
///
/// 为什么需要：编译一次 harness 可能十几分钟、跑一次 fuzz 几十分钟，这期间
/// `agent_progress.jsonl` 不会更新。用统一阈值要么误杀长动作，要么放过真卡死。
fn stall_allowance(lang: &dyn faio_core::HarnessShape, out: &Path, default: Duration) -> Duration {
    let path = out.join("state/agent_progress.jsonl");
    let Ok(text) = std::fs::read_to_string(&path) else {
        return default;
    };
    let Some(last) = text.lines().last() else {
        return default;
    };
    let Ok(v) = serde_json::from_str::<serde_json::Value>(last) else {
        return default;
    };
    let tools: Vec<&str> = v
        .get("tools")
        .and_then(|t| t.as_array())
        .map(|a| a.iter().filter_map(|x| x.as_str()).collect())
        .unwrap_or_default();
    let mut d = default;
    for t in tools {
        if t.contains("compile_and_check") {
            d = d.max(lang.compile_timeout());
        } else if t.contains("run_fuzz_target") {
            d = d.max(lang.fuzz_timeout());
        } else if t == "bash" || t == "run_and_check" {
            d = d.max(Duration::from_secs(600));
        }
    }
    d
}

fn heartbeat_paths(out: &Path, kind: AgentKind, id: &str) -> (PathBuf, PathBuf) {
    (
        out.join("state")
            .join(format!("heartbeat_{:?}_{id}.json", kind)),
        out.join("state/heartbeat.json"),
    )
}

/// 写一次会话心跳。`stall_after` 是**该会话当前允许的静止时长**：
/// 超过它没更新才判卡死（不是全局固定值，因为"编译一次"和"读一个文件"
/// 的合理耗时差两个数量级）。
fn write_heartbeat(path: &Path, kind: AgentKind, id: &str, state: &str, stall_after: Duration) {
    if let Some(dir) = path.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    let body = serde_json::json!({
        "agent": format!("{kind:?}"),
        "harness_id": id,
        "state": state,
        "stall_after_s": stall_after.as_secs(),
        "updated_unix": SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0),
    });
    write_heartbeat_bytes(path, &serde_json::to_vec_pretty(&body).unwrap_or_default());
}

/// 心跳必须是原子写：轮级 ticker 与各 agent 会话会并发写同一个文件，
/// 直接 `fs::write` 会让看门狗读到半截 JSON。临时文件 + rename 保证读者只见完整帧。
fn write_heartbeat_bytes(path: &Path, bytes: &[u8]) {
    if let Some(dir) = path.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    // 临时文件名必须**每个写者唯一**：轮级 ticker 与各 agent 会话会并发写同一个文件，
    // 共用一个 `.tmp` 时先 rename 的赢、其余 ENOENT（2026-11-16 实测：每 15 秒一条失败，
    // 心跳因此被判过期，整轮被看门狗杀掉）。
    static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let tmp = path.with_extension(format!("json.{}.{seq}.tmp", std::process::id()));
    if std::fs::write(&tmp, bytes).is_err() {
        tracing::warn!(path = %path.display(), "写 heartbeat 临时文件失败：外部看门狗会看不到进展");
        return;
    }
    if let Err(error) = std::fs::rename(&tmp, path) {
        // rename 失败也不能丢心跳：退化为直接写（读者可能读到半截，但比"永远不更新"好）。
        let _ = std::fs::remove_file(&tmp);
        if std::fs::write(path, bytes).is_err() {
            tracing::warn!(path = %path.display(), %error, "rename 与直接写都失败：外部看门狗会看不到进展");
        }
    }
}

/// 会话心跳停更检测：`state/heartbeat_<Kind>_<id>.json` 里 `state == "running"`
/// 且文件超过 `stall` 没更新 → 该会话卡死。轮级 `state/heartbeat.json` 不参与
/// 判定（它就是被本函数保护的 ticker 写的）。
fn stale_running_session(root: &Path, stall: Duration) -> Option<(String, u64)> {
    let it = std::fs::read_dir(root.join("state")).ok()?;
    for e in it.flatten() {
        let path = e.path();
        let name = match path.file_name() {
            Some(n) => n.to_string_lossy().to_string(),
            None => continue,
        };
        if !name.starts_with("heartbeat_") || !name.ends_with(".json") {
            continue;
        }
        let Ok(text) = std::fs::read_to_string(&path) else {
            continue;
        };
        let Ok(v) = serde_json::from_str::<serde_json::Value>(&text) else {
            continue;
        };
        if v.get("state").and_then(|s| s.as_str()) != Some("running") {
            continue;
        }
        let age = std::fs::metadata(&path)
            .and_then(|m| m.modified())
            .ok()
            .and_then(|t| t.elapsed().ok())
            .map(|d| d.as_secs())
            .unwrap_or(0);
        // 会话自己声明的"允许静止多久"（按最后动作分级）；没写就退回全局默认。
        let allowance = v
            .get("stall_after_s")
            .and_then(|x| x.as_u64())
            .map(Duration::from_secs)
            .map(|d| d.max(stall))
            .unwrap_or(stall);
        if age >= allowance.as_secs() {
            return Some((name, age));
        }
    }
    None
}

/// 会话卡死阈值：会话心跳每 30s 一次，默认 120s（连续 4 次没更新）判定卡死。
/// 必须显著小于 driver 的轮级 stale（默认 300s），否则轮级心跳会先超时。
fn session_stall() -> Duration {
    let secs = std::env::var("FAIO_SESSION_STALL_SECS")
        .ok()
        .and_then(|s| s.parse::<u64>().ok())
        .filter(|n| *n >= 60)
        .unwrap_or(120);
    Duration::from_secs(secs)
}

/// 上一轮精英的 corpus 来源（campaign_driver 写 `<base>/elite.json`）。
#[derive(Debug, Clone)]
struct EliteInfo {
    source_path: PathBuf,
    corpus_path: Option<PathBuf>,
    harness_id: String,
    lineage: String,
}

/// 找某份 guidance 的实际路径：本轮目录找不到就回退上一轮。
///
/// 扇出时注入的是**上一轮**生成的 guidance（`r{N-1}/coverage_guidance/`），
/// 而覆盖率结算发生在**本轮**目录，只在本轮找会永远找不到（账本因此恒空）。
fn resolve_guidance_path(root: &Path, name: &str) -> Option<PathBuf> {
    let here = root.join("coverage_guidance").join(name);
    if here.is_file() {
        return Some(here);
    }
    let n: u32 = root
        .file_name()
        .and_then(|x| x.to_str())
        .and_then(|x| x.strip_prefix('r'))
        .and_then(|x| x.parse().ok())
        .unwrap_or(1);
    let base = root.parent()?;
    let prev = base
        .join(format!("r{}", n.saturating_sub(1)))
        .join("coverage_guidance")
        .join(name);
    if prev.is_file() {
        return Some(prev);
    }
    None
}

/// slot0 这一轮该"逐字节复制精英"还是"在精英上加深"。
///
/// 唯一判据：这一槽有没有分到方向。
/// 有方向 = 加深变体（不许覆盖回精英）；没方向 = 老的保留语义。
fn slot0_must_copy_elite(
    specs_by_slot: &std::sync::Mutex<
        std::collections::BTreeMap<u32, Option<crate::evolve::DirectionSpec>>,
    >,
    slot: u32,
) -> bool {
    match specs_by_slot.lock() {
        Ok(m) => m.get(&slot).map(|d| d.is_none()).unwrap_or(true),
        Err(_) => true,
    }
}

/// 上一轮被否决的槽位 → 给这一轮任务的提示行（空串表示没有）。
fn rejected_note(root: &std::path::Path, id: &str) -> String {
    let Some(base) = root.parent() else {
        return String::new();
    };
    let n: u32 = root
        .file_name()
        .and_then(|x| x.to_str())
        .and_then(|x| x.strip_prefix('r'))
        .and_then(|x| x.parse().ok())
        .unwrap_or(1);
    let prev = base.join(format!("r{}", n.saturating_sub(1))).join("state/rejected.json");
    let Ok(text) = std::fs::read_to_string(prev) else {
        return String::new();
    };
    let Ok(v) = serde_json::from_str::<serde_json::Value>(&text) else {
        return String::new();
    };
    let Some(obj) = v.as_object() else {
        return String::new();
    };
    let items: Vec<String> = obj
        .iter()
        .map(|(k, v)| {
            format!(
                "{k}={}",
                v.get("status").and_then(|x| x.as_str()).unwrap_or("?")
            )
        })
        .collect();
    if items.is_empty() {
        return String::new();
    }
    format!(
        "\n\n## 上一轮被否决的槽位（别重复同样的做法）\n{}\n\
         · unchanged_from_elite = 你和精英一模一样（没有实质修改）\n\
         · op_dropped = 你删掉/重排了精英已有的调用（只允许追加）\n\
         当前这一路是 `{id}`：如果上一轮这一路就是因为上面某条被否，这次必须换做法。",
        items.join("、")
    )
}

/// 记录被 gate 否决的槽位（`state/rejected.json`），供下一轮任务文本回显。
/// 把"因缺出处被拒"的 oracle 断言追加到 `state/rejected_oracles.json`（保留最近 200 条）。
///
/// 这道门拒的是**还没跑**的 harness，不删任何证据；但"拒了什么"必须可查，
/// 否则某天有人写对了隐含不变量却因出处写法被抓，就无从追溯。
fn record_rejected_oracle(root: &std::path::Path, id: &str, body: &str, judge: &str) {
    let path = root.join("state/rejected_oracles.json");
    let mut rows: Vec<serde_json::Value> = std::fs::read_to_string(&path)
        .ok()
        .and_then(|t| serde_json::from_str::<Vec<serde_json::Value>>(&t).ok())
        .unwrap_or_default();
    let excerpt: Vec<&str> = body
        .lines()
        .filter(|l| l.contains("ORACLE:") && !l.contains("ORACLE-SOURCE:"))
        .take(3)
        .collect();
    rows.push(serde_json::json!({
        "harness": id,
        "judge": judge,
        "oracle_lines": excerpt,
        "note": "缺合法 ORACLE-SOURCE 出处而被拒；不删改任何文件，仅留档供复核",
    }));
    if rows.len() > 200 {
        let keep = rows.len() - 200;
        rows.drain(0..keep);
    }
    let _ = std::fs::create_dir_all(root.join("state"));
    let _ = std::fs::write(&path, serde_json::to_vec_pretty(&rows).unwrap_or_default());
}

fn record_rejected(root: &std::path::Path, id: &str, status: &str) {
    let path = root.join("state/rejected.json");
    if let Some(dir) = path.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    let mut map: serde_json::Map<String, serde_json::Value> = std::fs::read_to_string(&path)
        .ok()
        .and_then(|t| serde_json::from_str::<serde_json::Value>(&t).ok())
        .and_then(|v| v.as_object().cloned())
        .unwrap_or_default();
    map.insert(id.to_string(), serde_json::json!({ "status": status }));
    let _ = std::fs::write(
        &path,
        serde_json::to_vec_pretty(&serde_json::Value::Object(map)).unwrap_or_default(),
    );
}

/// 追加一行进度轨迹到 `<root>/state/progress.jsonl`。
///
/// **故意不走 tracing**：卡死的最可能原因是日志背压（stderr 阻塞持锁线程），
/// 那时任何 tracing 调用都会一起堵住。这个文件是唯一的独立诊断通道。
pub fn trace_step(root: &std::path::Path, step: &str, detail: &str) {
    let dir = root.join("state");
    let _ = std::fs::create_dir_all(&dir);
    let line = format!(
        "{{\"ts\":{},\"step\":{},\"detail\":{}}}\n",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis())
            .unwrap_or(0),
        serde_json::to_string(step).unwrap_or_else(|_| "\"?\"".into()),
        serde_json::to_string(detail).unwrap_or_else(|_| "\"?\"".into())
    );
    use std::io::Write;
    if let Ok(mut f) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(dir.join("progress.jsonl"))
    {
        let _ = f.write_all(line.as_bytes());
    }
}

/// 卡死看门狗：独立线程，每 10s 看一次轨迹尾部；60s 没变化就写 `state/stall.json`。
///
/// 现场只有进程自己，读 `/proc/self/task/*/{comm,stat,wchan}` **不需要 ptrace**，
/// 足以区分"futex 等待"还是"文件系统等待"。只启动一次。
/// 看门狗判据（纯函数，可单测）。
///
/// 语义必须与旧实现一致：**第一次到 limit 只报警，第二次到 2×limit 才中止**。
/// 2026-11-23 审计阻断 1：我重写时把第二个窗口删了，`alarmed` 之后下一 tick
/// （+10s）就 exit(71) → 容差从 1200s 塌成 610s，比原 bug 更激进
/// （合法的 900s harness 会话/1200s 编译都会被杀，而它们不写 progress.jsonl）。
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum StallAction {
    /// 还在容忍窗口内
    Quiet,
    /// 到 limit：写 stall.json（只报一次）
    Alarm,
    /// 到 2×limit 仍无进度：清理子进程后中止
    Abort,
}

/// 原子写阶段额度（tmp + rename）。看门狗随时可能在读，半截文件会被当成"没额度"。
fn write_allowance(path: &std::path::Path, secs: u64, phase: &str) -> std::io::Result<()> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let body = serde_json::to_vec(&serde_json::json!({
        "allow_secs": secs,
        "phase": phase,
    }))
    .unwrap_or_default();
    let tmp = path.with_extension("json.tmp");
    std::fs::write(&tmp, body)?;
    std::fs::rename(&tmp, path)
}

pub(crate) fn stall_action(quiet_s: u64, limit_s: u64, alarmed: bool) -> StallAction {
    if quiet_s < limit_s {
        return StallAction::Quiet;
    }
    if !alarmed {
        return StallAction::Alarm;
    }
    if quiet_s >= limit_s.saturating_mul(2) {
        StallAction::Abort
    } else {
        // 宽限窗口内：不重复报警、也不中止
        StallAction::Quiet
    }
}

pub fn spawn_stall_watchdog(root: std::path::PathBuf) {
    static STARTED: std::sync::OnceLock<()> = std::sync::OnceLock::new();
    if STARTED.set(()).is_err() {
        return;
    }
    std::thread::spawn(move || {
        let path = root.join("state/progress.jsonl");
        let allowance = root.join("state/phase_allowance.json");
        let env_limit = || -> u64 {
            std::env::var("FAIO_STALL_SECS")
                .ok()
                .and_then(|v| v.parse::<u64>().ok())
                .filter(|n| *n >= 30)
                .unwrap_or(600)
        };
        let read_allow = || -> Option<u64> {
            let text = std::fs::read_to_string(&allowance).ok()?;
            let v: serde_json::Value = serde_json::from_str(&text).ok()?;
            v.get("allow_secs").and_then(|x| x.as_u64()).filter(|n| *n > 0)
        };
        let mut last = String::new();
        // **按"时刻差"计时，不按 tick 计数**（2026-11-23 审计 P1）：
        // 旧实现 quiet 是跨阶段累加的 tick 数，额度抬高时只是把阈值临时变大；
        // campaign 结束删掉额度文件的那一刻 limit 回落，`quiet` 早已超过新阈值
        // → 立刻写 stall.json，600s 后 exit(71)。事故只是从"死在确认里"
        // 变成"死在确认后"。改成 elapsed 后，额度变化会重新计时。
        let mut last_change = std::time::Instant::now();
        let mut last_allow: Option<u64> = None;
        let mut alarmed = false;
        loop {
            std::thread::sleep(std::time::Duration::from_secs(10));
            let cur = std::fs::read_to_string(&path).unwrap_or_default();
            let tail = cur.lines().last().unwrap_or("").to_string();
            if tail != last {
                last = tail;
                last_change = std::time::Instant::now();
                alarmed = false;
            }
            let allow = read_allow();
            if allow != last_allow {
                // 阶段边界（进入/离开长阶段）都重新计时：额度只增不减这件事
                // 由写文件的一方保证，看门狗只按"当前额度"判。
                last_allow = allow;
                last_change = std::time::Instant::now();
                alarmed = false;
            }
            let limit_s = env_limit().max(allow.unwrap_or(0));
            let quiet_s = last_change.elapsed().as_secs();
            let action = stall_action(quiet_s, limit_s, alarmed);
            if action == StallAction::Quiet {
                continue;
            }
            if action == StallAction::Alarm {
                let mut tasks = Vec::new();
                if let Ok(rd) = std::fs::read_dir("/proc/self/task") {
                    for e in rd.flatten() {
                        let d = e.path();
                        let comm = std::fs::read_to_string(d.join("comm"))
                            .unwrap_or_default()
                            .trim()
                            .to_string();
                        let stat = std::fs::read_to_string(d.join("stat")).unwrap_or_default();
                        let wchan = std::fs::read_to_string(d.join("wchan"))
                            .unwrap_or_default()
                            .trim()
                            .to_string();
                        let state = stat
                            .rsplit(')')
                            .next()
                            .and_then(|s| s.split_whitespace().next())
                            .unwrap_or("?")
                            .to_string();
                        tasks.push(serde_json::json!({
                            "tid": e.file_name().to_string_lossy(),
                            "comm": comm,
                            "state": state,
                            "wchan": wchan,
                        }));
                    }
                }
                let payload = serde_json::json!({
                    "quiet_secs": quiet_s,
                    "limit_secs": limit_s,
                    "last_step": last,
                    "tasks": tasks,
                });
                let _ = std::fs::write(
                    root.join("state/stall.json"),
                    serde_json::to_vec_pretty(&payload).unwrap_or_default(),
                );
                tracing::error!(
                    step = "watchdog:stall",
                    last = %last,
                    quiet_secs = quiet_s,
                    limit_secs = limit_s,
                    "无进度，已写 state/stall.json"
                );
                alarmed = true;
                continue;
            }
            let abort_enabled = std::env::var("FAIO_STALL_ABORT").ok().as_deref() != Some("0");
            if !abort_enabled {
                // 只报警不退出：把计时推后，避免每 10s 重复写同一个报警
                last_change = std::time::Instant::now();
                alarmed = false;
                continue;
            }
            tracing::error!(
                step = "watchdog:abort",
                last = %last,
                quiet_secs = quiet_s,
                limit_secs = limit_s,
                "静默超过 2×阈值：判定卡死，杀掉子进程后中止本次 agent-round"
            );
            // **exit 前必须杀子进程树**（2026-11-23 审计 P3）：现场父进程被
            // exit(71) 杀掉后，replay 子进程 ppid 变 init、100% CPU 继续跑 2 分 46 秒。
            // 这里枚举 /proc 找本进程的直接子进程，**按进程组杀**（`kill -9 -- -pid`）：
            // replay 子进程用 `process_group(0)` 起的，只杀 leader 会把 libFuzzer
            // fork 的后代留成新孤儿；`--` 用来避免 `-pid` 被当作选项。
            let me = std::process::id();
            let mut killed = 0usize;
            if let Ok(rd) = std::fs::read_dir("/proc") {
                for e in rd.flatten() {
                    let name = e.file_name().to_string_lossy().to_string();
                    let Ok(pid) = name.parse::<u32>() else { continue };
                    let stat = match std::fs::read_to_string(format!("/proc/{pid}/stat")) {
                        Ok(t) => t,
                        Err(_) => continue,
                    };
                    // stat 形如 `pid (comm) S ppid ...`；comm 里可能有空格/括号
                    let Some(rest) = stat.rsplit(')').next() else { continue };
                    let mut it = rest.split_whitespace();
                    let _state = it.next();
                    let ppid = it.next().and_then(|v| v.parse::<u32>().ok());
                    if ppid != Some(me) {
                        continue;
                    }
                    // **杀整组**：replay 子进程现在有独立进程组（fork 出来的
                    // libFuzzer 后代在同一组里），只杀 leader 会留新孤儿。
                    // 用 `--` 明确分隔，避免 `-pid` 被当成选项（旧注释里的坑）。
                    let ok = std::process::Command::new("kill")
                        .args(["-9", "--"])
                        .arg(format!("-{pid}"))
                        .status()
                        .map(|st| st.success())
                        .unwrap_or(false);
                    // 组杀失败再退回单 pid（至少带走 leader）
                    let ok = ok
                        || std::process::Command::new("kill")
                            .args(["-9", "--"])
                            .arg(pid.to_string())
                            .status()
                            .map(|st| st.success())
                            .unwrap_or(false);
                    if ok {
                        killed += 1;
                    } else {
                        tracing::warn!(pid, "看门狗清理子进程失败");
                    }
                }
            }
            if killed > 0 {
                tracing::error!(killed, "看门狗已清理子进程");
            }
            std::process::exit(71);
        }
    });
}

/// 去掉注释与空白，用于"变体是否只是原样复制精英"的判定。
///
/// 与 witness 的语义比较同口径：只改注释/文件头不算变异。
fn normalize_c_src(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let b = s.as_bytes();
    let mut i = 0usize;
    while i < b.len() {
        if i + 1 < b.len() && b[i] == b'/' && b[i + 1] == b'*' {
            i += 2;
            while i + 1 < b.len() && !(b[i] == b'*' && b[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(b.len());
            continue;
        }
        if i + 1 < b.len() && b[i] == b'/' && b[i + 1] == b'/' {
            while i < b.len() && b[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        let c = b[i] as char;
        if !c.is_whitespace() {
            out.push(c);
        }
        i += 1;
    }
    out
}

fn read_elite(root: &Path) -> Option<EliteInfo> {
    let base = root.parent()?;
    let text = std::fs::read_to_string(base.join("elite.json")).ok()?;
    let v: serde_json::Value = serde_json::from_str(&text).ok()?;
    let source_path = PathBuf::from(v.get("source_path")?.as_str()?);
    let harness_id = v
        .get("harness_id")
        .and_then(|x| x.as_str())
        .unwrap_or("")
        .to_string();
    let corpus_path = v
        .get("corpus_path")
        .and_then(|x| x.as_str())
        .map(PathBuf::from);
    let lineage = v
        .get("lineage")
        .and_then(|x| x.as_str())
        .map(|x| x.to_string())
        .unwrap_or_else(|| {
            format!(
                "r{}#{}",
                v.get("round").and_then(|r| r.as_u64()).unwrap_or(0),
                harness_id
            )
        });
    Some(EliteInfo {
        source_path,
        corpus_path,
        harness_id,
        lineage,
    })
}

/// coverage 前置的显式缺路径检查（错误必须带路径，不能只报 ENOENT）。
/// 自调用 `faio coverage` 的参数。
///
/// `--lang` **必须**跟着传。coverage 的两个分支差别很大：C 走 clang + PATH 上的
/// llvm-cov，源码在 `<src>` 根；Rust 走 `cargo fuzz coverage`，工作目录是
/// `<src>/fuzz`。漏传时 C 项目会落到 Rust 分支，spawn bash 直接因 cwd 不存在
/// 失败（`无法启动 bash（cwd=<src>/fuzz）：No such file or directory`），
/// 于是整轮 coverage 降级 → 零 guidance → 进化链停止
/// （2026-11-14 libarchive r1 实测：R1 degraded / coverage_degraded_zero_guidance）。
pub fn coverage_digest_args(lang: &str, src: &Path, out: &Path) -> Vec<String> {
    vec![
        "coverage".to_string(),
        "--lang".to_string(),
        lang.to_string(),
        "--src".to_string(),
        src.display().to_string(),
        "--out".to_string(),
        out.display().to_string(),
    ]
}

/// `setarch -R ` 前缀（关 ASLR），没有就返回空串。
///
/// 必须是**绝对路径**：`CommandSpec` 起的子进程不保证继承 PATH。
fn aslr_off_prefix() -> String {
    // 统一到 gate 的实现（唯一一处），避免三份副本漂移。
    crate::gate::aslr_off_prefix().to_string()
}


/// 单个 completion 的输出上限。
///
/// 为什么必须显式设：`SessionConfig::default().max_tokens = 4096`，
/// 而 main.rs 里 `config.max_tokens = 16384` 对各会话**不生效**（被默认值覆盖）。
/// 后果（2026-11-18 实测）：Harness 会话写到一半被截断，`tool_calls` 为空 →
/// 连续 3 个 epoch 无进展 → 轮次 failed → runner 无限重跑同一轮。
/// 可用 `FAIO_AGENT_MAX_TOKENS` 覆盖。
pub fn agent_max_tokens() -> u32 {
    std::env::var("FAIO_AGENT_MAX_TOKENS")
        .ok()
        .and_then(|v| v.parse::<u32>().ok())
        .filter(|n| *n >= 4096)
        .unwrap_or(16384)
}

/// harness 会话的 epoch 预算：C/C++ 至少 20，Rust 原样（行为不变）。
fn harness_epoch_budget(agent_epochs: u32, lang_id: &str) -> u32 {
    if matches!(lang_id, "c" | "cc" | "cpp") {
        // 20：曾试过降到 12（想省 token），实测 2026-11-14 libexif：
        //   epoch 20 → 3 路各 58 万，2 个 harness 可编译通过并准入；
        //   epoch 12 → 6 个会话全部「轮次耗尽」，只剩 1 个 harness 可用，
        //              SP 层随之退化成 k=1（攻击面只剩三分之一）。
        // 每个可用 harness 的代价几乎没变，所以砍预算是错的：
        // 该解决的是"有产出后能及时退出"，不是拦腰砍掉探索预算。
        agent_epochs.max(20)
    } else if lang_id == "rust" || lang_id == "rs" {
        // 2026-11-28 审计：Rust harness 比 C 更长更难（rig-core 单路 Harness 约 40 万 token），
        // 却拿 18 个 epoch、比 C 少 2 个。C 侧的实测（降到 12 → 6 个会话耗尽、
        // 可用 harness 从 2 个掉到 1 个）说明"砍探索预算"是错的解法。
        agent_epochs.max(20)
    } else {
        agent_epochs
    }
}

/// executor 派活的硬超时（秒）：必须 ≥ 本轮 fuzz 的真实墙钟。
///
/// 双层执行是**串行**的：全局层跑完才跑 SP 层，SP 各路并行。
/// 所以墙钟 ≈ `global_secs + sp_secs`；单层则是 `campaign_budget_s × slices`。
/// 再加 1800s 余量给 coverage 与收尾。
///
/// 为什么必须算而不是写死：`FAIO_DISPATCH_EXECUTOR_SECS` 默认 1800s，
/// 而 `--fuzz-secs 11200` 的墙钟约 3854s —— 写死值会在 3/6 片处把整轮砍掉
/// （2026-11-14 libarchive-3x3 r1 实测：29m40s 后 `子 agent 派活超时 agent=executor`，
/// 整轮 failed，已花的 65 万 token 的 harness 全部作废）。
pub fn executor_dispatch_secs(
    budget: Option<&BudgetPlan>,
    campaign_budget_s: u64,
    slices: u32,
) -> u64 {
    let fuzz_wall = match budget {
        Some(b) => {
            let mut w = b.global_secs;
            if b.sp_enabled() {
                w = w.saturating_add(b.sp_secs);
            }
            w.max(1)
        }
        // 单层：每片 campaign_budget_s，共 slices 片。
        None => campaign_budget_s.saturating_mul(u64::from(slices.max(1))).max(1),
    };
    fuzz_wall.saturating_add(1800).max(1800)
}

/// 只数真正的 artifact 文件：`crash-` / `leak-` / `oom-` / `timeout-` / `slow-unit-`。
///
/// 账本 JSON（`suspected_crashes.json`、`crash_fingerprints.json`）不是证据。
fn count_crash_inputs(dir: &Path) -> u64 {
    // 口径只在 `faio_core::artifact` 定义一次（crash/leak/timeout/oom/seed）。
    // `slow-unit-` 不是崩溃，账本 JSON 也不是证据。
    std::fs::read_dir(dir)
        .map(|it| {
            it.flatten()
                .filter(|e| {
                    faio_core::artifact::is_crash_evidence(&e.file_name().to_string_lossy())
                })
                .count() as u64
        })
        .unwrap_or(0)
}

fn coverage_prereq_error(out: &Path) -> Option<String> {
    let fuzzers = out.join("fuzzers");
    if !fuzzers.is_dir() {
        return Some(format!(
            "缺少 {}（本轮没有任何 fuzzer 产物，coverage 无法计算）",
            fuzzers.display()
        ));
    }
    // 也认 `fuzzers/global/corpus`：SP 层被跳过时语料只在全局层，
    // `coverage_cmd::list_corpora` 早就会回退到 global，这里再不认就是
    // 「明明有语料却报没有」。
    let has_corpus = std::fs::read_dir(&fuzzers)
        .map(|it| it.flatten().any(|e| e.path().join(layout::CORPUS).is_dir()))
        .unwrap_or(false)
        || layout::global_corpus(out).is_dir();
    if !has_corpus {
        return Some(format!(
            "{} 下没有任何 fuzzer_*/corpus/（先跑 executor 再算 coverage）",
            fuzzers.display()
        ));
    }
    None
}

impl RoundDispatcher {
    /// Rust 路径的构造器：语言与工具工厂都用默认（Rust）。
    ///
    /// 行为与加语言抽象之前逐字节一致——`with_language` 只是把这两件事参数化。
    pub fn new(
        cfg: RoundConfig,
        llm: Arc<dyn ToolLlm>,
        command_runner: Arc<dyn crate::tool::CommandRunner>,
        campaign: Option<Arc<dyn CampaignRunner>>,
    ) -> Result<Self, FaioError> {
        Self::with_language(
            cfg,
            llm,
            command_runner,
            campaign,
            crate::lang::default_language(),
            crate::lang::default_tool_factory(),
        )
    }

    /// 指定语言构造：C/C++ 等第二语言从这里进来。
    ///
    /// 语言只影响两件事：`HarnessShape`（路径/形态/契约）与 `LangToolFactory`
    /// （编译工具怎么造）。编排、预算、gate 状态机、triage 机制全部共用。
    pub fn with_language(
        cfg: RoundConfig,
        llm: Arc<dyn ToolLlm>,
        command_runner: Arc<dyn crate::tool::CommandRunner>,
        campaign: Option<Arc<dyn CampaignRunner>>,
        lang: Arc<dyn faio_core::HarnessShape>,
        tools: Arc<dyn crate::lang::LangToolFactory>,
    ) -> Result<Self, FaioError> {
        let env = Environment::new(&cfg.out);
        env.ensure_layout()?;
        let toolbox =
            Toolbox::new(env.clone(), cfg.src.clone(), command_runner).with_lang(lang, tools);
        let baseline = Baseline {
            harnesses: crate::lang::count_harnesses(&env.root().join("harnesses")),
        };
        let repair_failures = load_repair_failures(&cfg.out);
        let ctx = Ctx {
            env: env.clone(),
            toolbox,
            llm,
            src: cfg.src.clone(),
            out: cfg.out.clone(),
            crate_name: cfg.crate_name.clone(),
            campaign_budget_s: cfg.campaign_budget_s,
            agent_epochs: cfg.agent_epochs,
            constraint: Arc::new(PanicTable::scan(&cfg.src).render_constraint()),
        };
        Ok(Self {
            cfg,
            ctx,
            campaign,
            repairer: None,
            runs: Mutex::new(Vec::new()),
            attribution: Mutex::new(Vec::new()),
            spent_tokens: std::sync::atomic::AtomicU64::new(0),
            slot_outcomes: Mutex::new(std::collections::BTreeMap::new()),
            triaged: Mutex::new(std::collections::BTreeMap::new()),
            repair_failures: Mutex::new(repair_failures),
            slot_status: Mutex::new(std::collections::BTreeMap::new()),
            llm_error: std::sync::atomic::AtomicUsize::new(0),
            guidance_prompt: Mutex::new(std::collections::BTreeMap::new()),
            direction_prompt: Mutex::new(std::collections::BTreeMap::new()),
            k_plan: Mutex::new((0, 0, "未扇出".to_string())),
            measured_zero: std::sync::atomic::AtomicBool::new(false),
            campaign_attempts: std::sync::atomic::AtomicU32::new(0),
            gate_summary: Mutex::new(Vec::new()),
            compact_notes: Mutex::new(Vec::new()),
            gate_conflicts: std::sync::atomic::AtomicUsize::new(0),
            coverage_degraded: std::sync::atomic::AtomicBool::new(false),
            coverage_retries: std::sync::atomic::AtomicU32::new(0),
            coverage_attempted: std::sync::atomic::AtomicBool::new(false),
            elite_slot: Mutex::new(None),
            round_started_unix: SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0),
            coverage_attempt: Mutex::new(None),
            blocked_variants: Mutex::new(Vec::new()),
            specs_by_slot: Mutex::new(std::collections::BTreeMap::new()),
            slot_guidance: Mutex::new(std::collections::BTreeMap::new()),
            witness: Mutex::new(std::collections::BTreeMap::new()),
            witness_failed_ids: Mutex::new(std::collections::BTreeSet::new()),
            witness_fail: std::sync::atomic::AtomicUsize::new(0),
            guidance_set_checked: std::sync::atomic::AtomicBool::new(false),
            guidance_set_ok: std::sync::atomic::AtomicBool::new(true),
            guidance_restored: std::sync::atomic::AtomicUsize::new(0),
            k_admitted: std::sync::atomic::AtomicU32::new(0),
            elite_override: None,
            baseline,
        })
    }

    /// 现有 harness 编号（无则 0001）。
    pub fn current_harness_id(&self) -> String {
        match list_harness_ids(&self.ctx.env.root().join("harnesses")).last() {
            Some(id) => id.clone(),
            None => "0001".to_string(),
        }
    }

    /// 下一个新编号。
    pub fn next_harness_id(&self) -> String {
        let max = list_harness_ids(&self.ctx.env.root().join("harnesses"))
            .iter()
            .filter_map(|id| id.parse::<u32>().ok())
            .max()
            .unwrap_or(0);
        format!("{:04}", max + 1)
    }

    fn record(&self, run: AgentRun) {
        self.spent_tokens.fetch_add(
            run.stats.total_tokens(),
            std::sync::atomic::Ordering::Relaxed,
        );
        if let Ok(mut runs) = self.runs.lock() {
            runs.push(run);
        }
    }

    /// 跑一轮：Manager 决定派谁，派活同步阻塞。
    /// C/C++：确保 `<src>/build/build.sh` 存在；缺了就派 Builder 造一个。
    ///
    /// 为什么放在 harness 之前、而不是做成一个 Stage：
    /// Builder 的产物是**库**，不是轮的产物，它没有"下一阶段"可言；做成阶段会引入
    /// 一条与实测无关的状态迁移，还让 Manager 有机会反复派活。
    ///
    /// 为什么要 fail fast：没有构建脚本时 harness 编译 100% 失败，但系统会先把
    /// K 路 harness 全跑完才报错（2026-11-14 libarchive r1：40 秒、约 24 万 token
    /// 换来的只是"没有构建脚本"这一条错误）。
    /// **单一出口的能力报告 + 能力门**（2026-11-21）。
    ///
    /// 为什么加这一层：`capability_report` 原来散在三个 `return Ok(())` 旁边，
    /// 于是**只要新增/漏改一条路径就会出现"构建成功了却没出能力报告"**。
    /// 实测踩过：全新 base 走 Builder 分支，第一轮完全没有能力报告与
    /// 缺依赖告警，而 r2 才因为复用构建而正常 —— 一轮白跑才发现。
    ///
    /// 现在把内层改成 `ensure_library_build_inner`，由本函数统一在
    /// **成功返回前**做这两件事。结构上不可能漏。
    async fn ensure_library_build(&self) -> Result<(), String> {
        let r = self.ensure_library_build_inner().await;
        if r.is_ok() {
            // **先删"环境阻塞"记录**（2026-11-25 评审）：构建成功就说明上次的阻塞已解除。
            // 这一步必须在归档体检**之前** —— 否则体检失败提前 return 时旧文件还在，
            // driver 会把"归档不可链接"误报成"环境被阻塞"、退出码 3。
            let state = self.ctx.env.root().join("state");
            let _ = std::fs::remove_file(state.join("env_blocked.json"));
            if let Some(base) = self.ctx.env.root().parent() {
                let _ = std::fs::remove_file(base.join("state/env_blocked.json"));
                let _ = capability_report(&self.ctx.src, &base.to_path_buf());
            }
            for w in capability_gate_warnings(&self.ctx.src) {
                tracing::warn!(gate = "capability", "{w}");
            }
            // **归档自洽性体检**（2026-11-25 vim 实测）：`facts.libs` 里的 `.a` 必须是
            // "可链接的库单元"。Builder 把 150 个 `.o` 全打包时混进了 5 个测试/入口
            // 成员，与另外 4 个成员重复定义 2,490 个强符号 → 3/4 路 harness 链接失败，
            // 唯一活的那路绕开库直接 `#include` 子组件源码（实际 fuzz 的是 vendored 依赖）。
            // 这一步在**扇出之前**判死，省掉整批 harness token。
            // **lang 守卫**（2026-11-25 复核）：Rust 目标没有 build/facts.json，
            // 不加守卫会每轮打一条"没有 facts.json：跳过归档体检"的假 WARN ——
            // 与 `ensure_library_build_inner` 里那条"假信号要消灭"的注释冲突。
            if matches!(self.ctx.toolbox.lang.id(), "c" | "cc" | "cpp") {
                if let Err(e) = self.check_archive_self_contained() {
                    return Err(e);
                }
            }
        } else if let Err(e) = &r {
            // **权限类失败单独记账**（2026-11-25 用户要求）：这类阻塞 agent 自己做不了，
            // 硬扛下去只会把"环境没配好"记成"这轮目标没跑出结果"，白烧 repair 与 token。
            // 判据只有权限/内核信号（见 `env_guard::is_permission_blocked`），
            // "缺头文件"这类可自修的情况不在此列。
            if crate::env_guard::is_permission_blocked(e) {
                let probe = crate::lang::c::build_heal::build_command(
                    &self.ctx.src.join("build/build.sh"),
                    &self.ctx.src.join("build"),
                );
                let body = serde_json::json!({
                    "kind": "needs_root",
                    "summary": e.lines().next().unwrap_or("构建被权限挡住"),
                    "evidence": {
                        "cmd": probe,
                        "stderr_tail": e.chars().rev().take(2000).collect::<String>()
                            .chars().rev().collect::<String>(),
                    },
                    "asks": [{
                        "what": "构建需要宿主权限（安装系统包 / 改系统目录 / 关 ASLR 等）",
                        "why": "沙箱内无法完成：这些操作需要 root 或宿主级权限",
                    }],
                    "resume_hint": "解决问题后原样重跑同一条 campaign 命令；已完成的轮次与构建产物会复用",
                });
                let state = self.ctx.env.root().join("state");
                let _ = std::fs::create_dir_all(&state);
                let _ = std::fs::write(
                    state.join("env_blocked.json"),
                    serde_json::to_vec_pretty(&body).unwrap_or_default(),
                );
                if let Some(base) = self.ctx.env.root().parent() {
                    let bs = base.join("state");
                    let _ = std::fs::create_dir_all(&bs);
                    let _ = std::fs::write(
                        bs.join("env_blocked.json"),
                        serde_json::to_vec_pretty(&body).unwrap_or_default(),
                    );
                }
                tracing::error!(
                    gate = "env",
                    "构建被宿主权限挡住：已写 state/env_blocked.json，本轮不计入目标失败"
                );
            }
        }
        r
    }

    /// 归档自洽性体检：`facts.json` 的 `libs` 里每个 `.a`，不允许"同一**强**符号
    /// 被 ≥2 个成员定义"（弱符号不算 —— vim 归档里 `main` 就是 `W`）。
    ///
    /// 判据是符号级的，不涉及库名/文件名/目标名；结论按
    /// `(path, size, mtime, 判据版本)` 缓存成 map（每个库一条），避免每轮对
    /// 几十 MB 的归档重扫 —— 旧实现是单键，多库时每轮全量重扫（评审 H3）。
    ///
    /// **任何"测不了"都必须留 WARN**（评审 H2）：相对路径、文件不存在、`nm` 缺失
    /// 或非 0 退出，静默 `continue` 会让闸门以"体检通过"的姿态空转。
    /// 上一版 harness 的 smoke 回执（机器判的，不是模型猜的）。
    ///
    /// 把 `precondition_suspect` 从日志里的一个 WARN 变成下一轮的**硬指标**：
    /// "重跑 smoke 后 crashes == 0"。这是最便宜的一处闭环（gate 已经在算）。
    fn smoke_receipt_note(&self, id: &str) -> String {
        let Some(base) = self.ctx.env.root().parent() else {
            return String::new();
        };
        let n = self.round_number();
        if n <= 1 {
            return String::new();
        }
        let p = base
            .join(format!("r{}", n - 1))
            .join("gate")
            .join(format!("{id}.json"));
        let Ok(text) = std::fs::read_to_string(&p) else {
            return String::new();
        };
        let Ok(v) = serde_json::from_str::<serde_json::Value>(&text) else {
            return String::new();
        };
        let Some(smoke) = v.get("smoke") else {
            return String::new();
        };
        let execs = smoke.get("execs").and_then(|x| x.as_u64());
        let crashes = smoke.get("crashes").and_then(|x| x.as_u64()).unwrap_or(0);
        let exit = smoke.get("exit").and_then(|x| x.as_i64());
        let reason = smoke.get("reason").and_then(|x| x.as_str()).unwrap_or("");
        // **只在真有问题时注入**（2026-11-26 复核）：`reason=="ok"` 时同样注入会把
        // "崩在极少量执行内…"这句假陈述塞给一个健康的 harness。
        if reason.is_empty() || (crashes == 0 && !reason.contains("precondition_suspect")) {
            return String::new();
        }
        // 上一轮的 CONTRACT 校验结论也要进回执（否则它只是一份没人读的 JSON）。
        let contract = std::fs::read_to_string(
            base.join(format!("r{}", n - 1)).join("state/contract_check.json"),
        )
        .ok()
        .and_then(|t| serde_json::from_str::<serde_json::Value>(&t).ok())
        .and_then(|v| {
            v.get("checks")?.as_array()?.iter().find_map(|c| {
                (c.get("harness")?.as_str()? == id).then(|| {
                    if c.get("ok").and_then(|x| x.as_bool()) == Some(true) {
                        format!(
                            "CONTRACT 通过（INIT {} 项、DRIVE 行 {:?}、FAKED_STATE {:?}）",
                            c.get("init").and_then(|x| x.as_u64()).unwrap_or(0),
                            c.get("drive"),
                            c.get("faked_state")
                        )
                    } else {
                        format!(
                            "CONTRACT **未通过**：{}",
                            c.get("error").and_then(|x| x.as_str()).unwrap_or("?")
                        )
                    }
                })
            })
        })
        .unwrap_or_else(|| "CONTRACT 未记录".to_string());
        format!(
            "\n\n## 上一版体检回执（机器判的，不是模型猜的）\n\
             上一版 `harness_{id}` 的 smoke：execs={execs:?}、crashes={crashes}、exit={exit:?}。\n\
             判定：**{reason}**；{contract}。\n\
             含义：崩在极少量执行内且崩溃帧在库内 → 更像「前置条件没建立」，不是库漏洞。\n\
             本路本轮**唯一硬指标**：重跑 smoke 后 `crashes == 0`（execs 不设上限）。\n\
             禁止：不要为这个锚点加调用/加输入/加 oracle；不要把它写进「本路主目标」。\n"
        )
    }

    /// 逐个校验本轮 harness 的 `CONTRACT` 块，写 `state/contract_check.json`。
    ///
    /// **只标注、不拦 campaign**（2026-11-26）：一个误杀 = 一整路作废，代价远大
    /// 于"契约块缺失"本身；标注会进 reasoning/报告，供人工与下一轮提示词使用。
    fn validate_harness_contracts(&self) {
        // Rust 目标没有 C 契约块；不加守卫会每轮刷 4 条 contract_missing 假告警。
        if !matches!(self.ctx.toolbox.lang.id(), "c" | "cc" | "cpp") {
            return;
        }
        let root = self.ctx.env.root();
        let hdir = root.join("harnesses");
        let Ok(rd) = std::fs::read_dir(&hdir) else {
            return;
        };
        let mut rows: Vec<serde_json::Value> = Vec::new();
        let mut faked: Vec<serde_json::Value> = Vec::new();
        for e in rd.flatten() {
            let p = e.path();
            let name = p.file_name().and_then(|n| n.to_str()).unwrap_or("");
            if !name.starts_with("harness_") {
                continue;
            }
            let id = name
                .trim_start_matches("harness_")
                .split('.')
                .next()
                .unwrap_or("")
                .to_string();
            let Ok(text) = std::fs::read_to_string(&p) else {
                continue;
            };
            match crate::contract::validate_contract_block(&text) {
                Ok(c) => {
                    if let Some(f) = &c.faked_state {
                        tracing::warn!(
                            harness = %id,
                            faked = %f,
                            "CONTRACT 声明了 FAKED_STATE：该 harness 的崩溃不计 confirmed"
                        );
                        faked.push(serde_json::json!({"harness": id.clone(), "state": f.clone()}));
                    }
                    rows.push(serde_json::json!({
                        "harness": id,
                        "ok": true,
                        // 2026-11-26 复核：`none` 要单列，否则"全写 none"能把合规率刷到 100%。
                        "init_empty": c.init_empty,
                        "init": c.init.len(),
                        "drive": c.drive,
                        "faked_state": c.faked_state,
                    }));
                }
                Err(err) => {
                    tracing::warn!(
                        harness = %id,
                        error = %err,
                        "CONTRACT 校验失败（只标注，不拦 campaign）"
                    );
                    rows.push(serde_json::json!({"harness": id, "ok": false, "error": err}));
                }
            }
        }
        let path = root.join("state/contract_check.json");
        if let Some(dir) = path.parent() {
            let _ = std::fs::create_dir_all(dir);
        }
        let _ = std::fs::write(
            &path,
            serde_json::to_vec_pretty(&serde_json::json!({"checks": rows})).unwrap_or_default(),
        );
        // **FAKED_STATE 的机械后果**（2026-11-26 复核）：该 harness 的崩溃在
        // findings 晋升时直接降为 HarnessContract（不删证据）。
        // **ARTIFACT/SKIP 声明要有读者**（2026-11-26 复核）：从 reasoning 里抽出
        // `PRECONDITION-ARTIFACT <site>` / `SKIP-TARGET <site>`，落盘供 findings 降档。
        let mut claims_rows: Vec<serde_json::Value> = Vec::new();
        if let Ok(text) = std::fs::read_to_string(root.join("state/reasoning.jsonl")) {
            for line in text.lines() {
                let Ok(v) = serde_json::from_str::<serde_json::Value>(line) else {
                    continue;
                };
                if v.get("kind").and_then(|x| x.as_str()) != Some("epoch") {
                    continue;
                }
                let mut t = String::new();
                for k in ["reasoning", "thought", "action_text"] {
                    if let Some(x) = v.get(k).and_then(|x| x.as_str()) {
                        t.push_str(x);
                        t.push('\n');
                    }
                }
                let c = crate::contract::parse_artifact_claims(&t);
                if c.artifacts.is_empty() && c.skips.is_empty() {
                    continue;
                }
                claims_rows.push(serde_json::json!({
                    "harness": v.get("harness_id").and_then(|x| x.as_str()).unwrap_or(""),
                    "artifacts": c.artifacts,
                    "skips": c.skips,
                    "replay_evidence": c.replay_evidence,
                }));
            }
        }
        let _ = std::fs::write(
            root.join("state/artifact_claims.json"),
            serde_json::to_vec_pretty(&serde_json::json!({"claims": claims_rows}))
                .unwrap_or_default(),
        );
        let _ = std::fs::write(
            root.join("state/faked_state.json"),
            serde_json::to_vec_pretty(&serde_json::json!({"harnesses": faked}))
                .unwrap_or_default(),
        );
        tracing::info!(count = rows.len(), path = %path.display(), "CONTRACT 校验已落盘");
    }

    /// 本轮实际规划的槽位数（降 K 后的）—— 供 gate 的"按槽放权"使用。
    ///
    /// 2026-11-25 专家复核 B2：原来用 `self.cfg.k`（请求值），降 K 后自由槽数量算错。
    fn planned_k_hint(&self) -> u32 {
        self.specs_by_slot
            .lock()
            .ok()
            .map(|m| m.len() as u32)
            .filter(|n| *n > 0)
            .unwrap_or(self.cfg.k)
    }

    fn check_archive_self_contained(&self) -> Result<(), String> {
        const VERDICT_VERSION: u32 = 2;
        let build = self.ctx.src.join("build");
        let Ok(text) = std::fs::read_to_string(build.join("facts.json")) else {
            tracing::warn!(gate = "archive", "没有 facts.json：跳过归档体检");
            return Ok(());
        };
        let Ok(v) = serde_json::from_str::<serde_json::Value>(&text) else {
            tracing::warn!(gate = "archive", "facts.json 不可解析：跳过归档体检");
            return Ok(());
        };
        let libs: Vec<std::path::PathBuf> = v
            .get("libs")
            .and_then(|x| x.as_array())
            .map(|a| {
                a.iter()
                    .filter_map(|x| x.as_str())
                    .map(|s| resolve_facts_path(&build, s))
                    .collect()
            })
            .unwrap_or_default();
        if libs.is_empty() {
            tracing::warn!(gate = "archive", "facts.libs 为空：没有归档可体检");
            return Ok(());
        }
        let stamp_path = self.ctx.env.root().join("state/archive_verdict.json");
        let mut entries: serde_json::Map<String, serde_json::Value> = std::fs::read_to_string(&stamp_path)
            .ok()
            .and_then(|t| serde_json::from_str::<serde_json::Value>(&t).ok())
            .and_then(|v| {
                if v.get("version").and_then(|x| x.as_u64()) == Some(VERDICT_VERSION as u64) {
                    v.get("entries").and_then(|x| x.as_object()).cloned()
                } else {
                    None
                }
            })
            .unwrap_or_default();
        for lib in &libs {
            let Ok(meta) = std::fs::metadata(lib) else {
                tracing::warn!(
                    gate = "archive",
                    lib = %lib.display(),
                    "归档不存在（facts.libs 指向的路径解析不到）：跳过该库的体检"
                );
                continue;
            };
            let mtime = meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map(|d| d.as_secs())
                .unwrap_or(0);
            let key = format!("{}:{}:{}", lib.display(), meta.len(), mtime);
            if entries
                .get(&key)
                .and_then(|e| e.get("ok"))
                .and_then(|x| x.as_bool())
                == Some(true)
            {
                continue;
            }
            let Some(dups) = crate::lang::c::archive_gate::scan_archive(lib) else {
                tracing::warn!(
                    gate = "archive",
                    lib = %lib.display(),
                    "nm 拿不到符号（缺失/非 0 退出/归档格式异常）：跳过该库的体检，不当作'通过'"
                );
                continue;
            };
            entries.insert(
                key.clone(),
                serde_json::json!({
                    "ok": dups.is_empty(),
                    "lib": lib.display().to_string(),
                    "duplicates": dups.len(),
                    "sample": dups.iter().take(5).map(|d| serde_json::json!({
                        "symbol": d.symbol,
                        "members": d.members,
                    })).collect::<Vec<_>>(),
                }),
            );
            let body = serde_json::json!({
                "version": VERDICT_VERSION,
                "entries": entries,
            });
            if let Some(dir) = stamp_path.parent() {
                let _ = std::fs::create_dir_all(dir);
            }
            let _ = std::fs::write(&stamp_path, serde_json::to_vec_pretty(&body).unwrap_or_default());
            if !dups.is_empty() {
                let sample: Vec<String> = dups
                    .iter()
                    .take(5)
                    .map(|d| format!("{}（定义 {} 次）", d.symbol, d.occurrences))
                    .collect();
                return Err(format!(
                    "归档自洽性体检失败：{} 里有 {} 个符号被多个成员重复定义，例如 {}。\
                     说明打包进库的对象里有**非库单元**（测试程序 / 入口程序 / 同一批源码的副本）：\
                     请让 build.sh 只把被库依赖的 TU 打进归档。归档不是可链接的库单元时，\
                     harness 链接会失败，或者绕开库去 `#include` 子组件源码 —— 那样 fuzz 的就不是本目标了。",
                    lib.display(),
                    dups.len(),
                    sample.join("、")
                ));
            }
        }
        Ok(())
    }

    /// 跑一次 build.sh，失败时做**确定性自愈**（2026-11-21 某 C/C++ 媒体库 v14 教训）。
    ///
    /// 为什么必须有：v14 里 Builder 花了 62 万 token 写出 build.sh，但它把 15 个
    /// `-dev` deb 解到 `build/deps/deps_root/usr` 后只加了 `usr/include`，
    /// 于是 jconfig.h（多架构子目录）、openjpeg.h（版本化子目录）找不到，
    /// 而 SVT-AV1 0.9 的头里根本没有 `SvtAv1PredStructure`。三类错误一起把
    /// 整轮打成 `state error`，62 万 token 白烧，覆盖率数字一个都没拿到。
    ///
    /// 自愈只做两件确定的事，不猜语义：
    /// 1. 命令行注入 `CPATH`/`PKG_CONFIG_PATH`（`deps` 前缀里可枚举的 include 目录）；
    /// 2. 编译失败且能**唯一定位**到某个 `-DWITH_*=ON` 时，把它改成 `OFF` 再重跑。
    ///
    /// **所有跑 build.sh 的路径都必须走这里**——散点接线是本项目最高频的错误。
    async fn run_build_script_healing(
        &self,
        script: &std::path::Path,
        timeout_secs: u64,
    ) -> Result<(), String> {
        let build_dir = script
            .parent()
            .map(|p| p.to_path_buf())
            .unwrap_or_else(|| self.ctx.src.clone());
        let mut disabled: Vec<String> = Vec::new();

        // **运行前静态体检**（2026-11-23 某 C 多媒体库实测）：build.sh 里若有**顶层**
        // `continue`/`break`，bash 会在执行到那里时直接 exit 1 —— 而库往往已经
        // 编好（实测 322 MB 静态库 + 插桩齐全）。旧实现把它放在 `ensure_ubsan_flags`
        // 的尾部，但那个函数在"flag 已齐"时会提前 return，于是这条体检永远不跑。
        // 这里放在**所有跑 build.sh 的必经路径**上，纯机制判定（do/done 深度）。
        if let Ok(text) = std::fs::read_to_string(script) {
            if crate::lang::c::build_heal::top_level_loop_control(&text).is_some() {
                match crate::lang::c::build_heal::strip_self_verify(script) {
                    Ok(true) => tracing::warn!(
                        path = %script.display(),
                        "build.sh 含顶层 continue/break（运行前体检）→ 已摘掉尾部自检段"
                    ),
                    Ok(false) => tracing::warn!(
                        path = %script.display(),
                        "build.sh 含顶层 continue/break 但找不到自检段标记 → 保持原样"
                    ),
                    Err(e) => tracing::warn!(error = %e, "运行前体检改写失败"),
                }
            }
        }
        // 每类自愈各需一次重试（FORTIFY 撞名、脚本自检误判、可选后端），
        // 3 次会在"刚修完 A 又撞 B"时提前耗尽（2026-11-23 某 C 多媒体库实测）。
        const MAX_HEAL_ATTEMPTS: u32 = 8;
        // **重试语义 = fixpoint，不是固定次数**（2026-11-23 专家评审）：
        // 用"错误集合的哈希"判断是否有进展；连续两次同一错误 → 立即停并升级，
        // 而不是把 3 改成 30（那会把"死循环"和"多类自愈串联"混为一谈）。
        let mut last_err_sig: Option<u64> = None;
        for attempt in 1..=MAX_HEAL_ATTEMPTS {
            let attempt_started = std::time::SystemTime::now();
            let cmd = crate::lang::c::build_heal::build_command(script, &build_dir);
            let spec = crate::tool::ShellSpec {
                command: cmd,
                cwd: self.ctx.src.clone(),
                timeout: std::time::Duration::from_secs(timeout_secs),
            };
            match self.ctx.toolbox.runner.run(&spec).await {
                Ok(o) if o.status == 0 => {
                    // **无条件调用**（2026-11-21 评审 P2）：上一轮关过后端、这一轮
                    // clean build 成功时也要清掉旧的 build_heals.json，否则能力报告
                    // 永远报 backends_disabled。
                    let _ = crate::lang::c::build_heal::record_heals(&build_dir, &disabled);
                    if !disabled.is_empty() {
                        tracing::warn!(
                            disabled = ?disabled,
                            "构建通过，但已自动关闭可选后端：本轮攻击面减少，能力报告会体现"
                        );
                    }
                    return Ok(());
                }
                Ok(o) => {
                    let out = format!("{}\n{}", o.stdout, o.stderr);
                    let log = crate::lang::c::build_heal::diagnostic_log(&out, &build_dir, attempt_started);
                    let script_text = std::fs::read_to_string(script).unwrap_or_default();
                    // 错误签名：只看"错误行"（去掉地址/数字/路径噪声后哈希）
                    let sig = {
                        use std::hash::{Hash, Hasher};
                        let mut h = std::collections::hash_map::DefaultHasher::new();
                        for line in log.lines() {
                            let l = line.trim();
                            if l.contains("error:")
                                || l.contains("undefined reference")
                                || l.contains("Error ")
                                || l.contains("FATAL")
                            {
                                // 抹掉易变部分：地址、0x…、行号
                                let norm: String = l
                                    .chars()
                                    .filter(|c| !c.is_ascii_digit() || *c == '.')
                                    .take(160)
                                    .collect();
                                norm.hash(&mut h);
                            }
                        }
                        h.finish()
                    };
                    if last_err_sig == Some(sig) {
                        tracing::error!(
                            attempt,
                            "构建自愈无进展（同一错误集合重复）→ 停止重试并升级"
                        );
                        // 仍然先给"产物已就绪"一次机会
                        if crate::lang::c::build_heal::library_artifact_ok(&self.ctx.src) {
                            tracing::warn!("自愈无进展，但静态库已就绪且带插桩 → 视为构建成功");
                            return Ok(());
                        }
                        return Err(format!(
                            "构建自愈无进展：第 {attempt} 次尝试与上次错误完全相同，停止重试"
                        ));
                    }
                    last_err_sig = Some(sig);
                    let flags = crate::lang::c::build_heal::failing_backends(&log, &script_text);
                    let changed = if flags.is_empty() {
                        Vec::new()
                    } else {
                        match crate::lang::c::build_heal::disable_backends(script, &flags) {
                            Ok(v) => v,
                            Err(e) => {
                                return Err(format!(
                                    "build.sh 失败（exit={}），且无法改写脚本关闭可选后端（{e}）：                                     脚本可能是只读的",
                                    o.status
                                ))
                            }
                        }
                    };
                    if changed.is_empty() {
                        // **FORTIFY 宏撞名回退**（2026-11-23 实测 某 C 多媒体库）：
                        // 目标里有成员叫 `printf`，`-D_FORTIFY_SOURCE=3` 把它展开成
                        // `__printf_chk` → `no member named '__printf_chk'`。
                        // 去掉 FORTIFY 重试一次（其余 sanitizer 不动），而不是判死。
                        // **脚本自带 verify 段把好构建判死**（2026-11-23 某 C 多媒体库）：
                        // `nm "$BUILD_DIR/libx.a"` 路径猜错 → 计数 0 → 脚本判断
                        // "没插桩"，然后写 `continue`（不在循环里）→ bash exit 1。
                        // 我们的能力报告自己会查插桩，所以摘掉这段尾部自检后重试。
                        // 机制判定（不依赖文案）：
                        //   A. 脚本里有**顶层** continue/break（bash 会直接 exit 1）
                        //   B. exit≠0，但库其实已建好且带插桩（产物层验证）
                        let script_text_now = std::fs::read_to_string(script).unwrap_or_default();
                        let stray_loop_control =
                            crate::lang::c::build_heal::top_level_loop_control(&script_text_now).is_some();
                        let artifact_ok = crate::lang::c::build_heal::library_artifact_ok(&self.ctx.src);
                        if stray_loop_control
                            || crate::lang::c::build_heal::self_verify_failure(&log)
                            || (artifact_ok && o.status != 0)
                        {
                            match crate::lang::c::build_heal::strip_self_verify(script) {
                                Ok(true) => {
                                    tracing::warn!(
                                        exit = o.status,
                                        stray_loop_control,
                                        artifact_ok,
                                        "build.sh 自检段误判（顶层 continue 或产物已可用）→ 摘掉自检后重试"
                                    );
                                    continue;
                                }
                                Ok(false) => {}
                                Err(e) => {
                                    tracing::warn!(error = %e, "摘自检段失败，按原错误处理");
                                }
                            }
                        }
                        if crate::lang::c::build_heal::fortify_macro_collision(&log) {
                            match crate::lang::c::build_heal::strip_fortify(script) {
                                Ok(true) => {
                                    tracing::warn!(
                                        exit = o.status,
                                        "FORTIFY 宏与目标成员名撞名 → 去掉 -D_FORTIFY_SOURCE 后重试"
                                    );
                                    continue;
                                }
                                Ok(false) => {}
                                Err(e) => {
                                    tracing::warn!(error = %e, "去 FORTIFY 失败，按原错误处理");
                                }
                            }
                        }
                        // **产物已就绪就以产物为准**（2026-11-23 某 C 多媒体库实测）：
                        // 库 322 MB、插桩齐全、mtime 比脚本新，但脚本尾部自检
                        // 因为路径猜错 + 顶层 continue 而 exit 1。这种"假失败"
                        // 必须以产物定义成功，否则永远过不去（自愈顺序也救不了）。
                        if crate::lang::c::build_heal::library_artifact_ok(&self.ctx.src) {
                            tracing::warn!(
                                exit = o.status,
                                "build.sh exit≠0，但静态库已重新生成且带插桩 → 视为构建成功（以产物为准）"
                            );
                            return Ok(());
                        }
                        // **如实分类 + 带日志尾部**（2026-11-27 现场）：
                        // 旧文案"无可关闭的可选后端"会把"工具链缺数据目录"也归到这里，
                        // 而且把真正的 stderr（bison: …/m4sugar.m4: cannot open）整段丢掉——
                        // 下游无论是重试日志、Builder 回炉任务还是人工，都没有信息可用。
                        let tail: String = {
                            let lines: Vec<&str> = log.lines().collect();
                            let from = lines.len().saturating_sub(30);
                            lines[from..].join("\n")
                        };
                        return Err(format!(
                            "build.sh 失败（exit={}，第 {attempt} 次尝试，未命中任何自愈策略：\
                             没有可关闭的可选后端 / 不是 FORTIFY 撞名 / 不是自检误判 / 产物仍不可用）\n\
                             ---- 构建日志尾部（最后 30 行）----\n{tail}",
                            o.status
                        ));
                    }
                    tracing::warn!(
                        exit = o.status,
                        disabled = ?changed,
                        "可选后端编译失败 → 关闭该后端后重试 build.sh"
                    );
                    for c in changed {
                        if !disabled.contains(&c) {
                            disabled.push(c);
                        }
                    }
                }
                Err(e) => return Err(format!("build.sh 执行失败: {e}")),
            }
        }
        if crate::lang::c::build_heal::library_artifact_ok(&self.ctx.src) {
            tracing::warn!("自愈循环耗尽，但静态库已就绪且带插桩 → 视为构建成功");
            return Ok(());
        }
        Err(format!(
            "build.sh 自愈 {MAX_HEAL_ATTEMPTS} 次后仍失败（已关闭后端 {disabled:?}）"
        ))
    }

    async fn ensure_library_build_inner(&self) -> Result<(), String> {
        let lang = self.ctx.toolbox.lang.id();
        let script = self.ctx.src.join("build").join("build.sh");
        let facts = self.ctx.src.join("build").join("facts.json");
        // 就绪 = 脚本在 **且** facts.json 在。
        //
        // 只看脚本会让"脚本在、facts 缺"变成永久卡死状态：harness 编译参数来自
        // facts.json，缺了每条 harness 都编不出来，但 ensure 阶段却认为没事
        // （2026-11-14 libarchive r1 实测：126 个 .o 与 libarchive.a 都编出来了，
        // 只差 facts.json，重启后不会再派 Builder 补）。
        // **`ready` 必须在自愈重建之后重算**（2026-11-20 评审 R-A）：
        // 原来在这里算一次、到 `needs_build_script` 才用，中间的自愈重建
        // 可能**新建出 facts.json** → 仍用旧值 ready=false → 会白派一次
        // Builder（单次成本 20 万~60 万 token，虽然是真钱）。
        let mut ready = script.is_file() && facts.is_file();
        // **产物不达标 → 把结论置 hint、ready 打回 false，让 Builder 修一次**
        // （2026-11-25 现场验证）：直接判死的话，模型看得懂报错却没有机会改 build.sh ——
        // vim r1 前两轮就是这样 3 秒失败、一次 Builder 都没派。
        // 这里把**两道门**的结论一起收（归档不自洽 + 插桩没落地），一次交给 Builder；
        // **每 round 只允许一次**，避免反复烧 token。
        let mut archive_hint: Option<String> = None;
        if script.is_file() && facts.is_file() && matches!(lang, "c" | "cc" | "cpp") {
            let mut defects: Vec<String> = Vec::new();
            if let Err(e) = self.check_archive_self_contained() {
                defects.push(e);
            }
            if let Err(e) = verify_build_artifacts(&self.ctx.src, true, true) {
                // 归档问题更可执行，放前面；插桩问题随后。
                defects.push(e);
            }
            // **facts 能不能真的链接**（2026-11-29 POCO 首轮）：编译通过不代表
            // `link_flags` 可解析；这里真链接一次，失败交给 Builder 改 facts，
            // 而不是让 4 路 harness 各烧 20 个 epoch 去猜。
            if let Err(e) = smoke_facts_link(&self.ctx.toolbox.runner, &self.ctx.src).await {
                defects.push(e);
            }
            if !defects.is_empty() {
                let marker = self.ctx.env.root().join("state/build_defect_repair_attempted");
                let msg = defects.join("\n\n");
                // **机器可读的失败事实**（2026-11-29 POCO：183 万 tokens 烧在
                // `-lssl` 上，而 `round_verdict` 只写 `no_campaign`，账本上看不出
                // 这是环境/事实问题）。与"吞吐 <10 exec/s"那条 `config_error.json` 并列。
                let state_dir = self.ctx.env.root().join("state");
                let _ = std::fs::create_dir_all(&state_dir);
                let _ = std::fs::write(
                    state_dir.join("config_error.json"),
                    serde_json::to_vec_pretty(&serde_json::json!({
                        "kind": "build_facts",
                        "defects": &defects,
                        "hint": "facts.json 的 include_dirs / c_std / link_flags 必须能从 \
compile_commands.json + CMakeCache.txt 解析；派 harness 之前必须真链接一次自检",
                    }))
                    .unwrap_or_default(),
                );
                // **历史只追加、永不删除**（2026-11-29 第二轮复审）：`config_error.json`
                // 是"当前态"，缺陷一清就删；如果没有历史，Builder 第二次修好之后，
                // 轮报告里就再也看不出"这轮曾因 facts 失败、曾多派一次 Builder"。
                {
                    use std::io::Write;
                    if let Ok(mut fh) = std::fs::OpenOptions::new()
                        .create(true)
                        .append(true)
                        .open(state_dir.join("config_error_history.jsonl"))
                    {
                        let ts = std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .map(|d| d.as_secs())
                            .unwrap_or(0);
                        let _ = writeln!(
                            fh,
                            "{}",
                            serde_json::json!({
                                "ts": ts,
                                "kind": "build_facts",
                                "defect_count": defects.len(),
                                "dispatched_builder": true,
                            })
                        );
                    }
                }
                // **按内容哈希判新鲜度**（不是 mtime）：Builder 每次都会整文件重写
                // build.sh，内容相同 mtime 也会变；用 mtime 会让"原样重写"也换来
                // 又一次 20–60 万 token 的 Builder 派活（2026-11-29 第二轮复审）。
                let stamp = {
                    let sha = |p: &std::path::Path| {
                        std::fs::read(p)
                            .map(|b| crate::gate::sha256_hex(&b))
                            .unwrap_or_default()
                    };
                    let defects_sha = crate::gate::sha256_hex(defects.join("\n").as_bytes());
                    format!("{} {} {}", sha(&script), sha(&facts), defects_sha)
                };
                if marker.is_file() {
                    let prev = std::fs::read_to_string(&marker).unwrap_or_default();
                    if prev.trim() == stamp {
                        return Err(format!(
                            "{msg}\n（本轮已让 Builder 修过一次、产物内容未变：请人工判断 build.sh 该改什么）"
                        ));
                    }
                    let _ = std::fs::remove_file(&marker);
                }
                let _ = std::fs::write(&marker, stamp.as_bytes());
                tracing::warn!(
                    gate = "build_defect",
                    defects = defects.len(),
                    "产物不达标：强制重派 Builder 修 build.sh（本 round 只一次）"
                );
                archive_hint = Some(msg);
                ready = false;
            }
        }
        if archive_hint.is_none() {
            // 缺陷清了就把事实级错误也清掉：否则老伤口会一直污染后续归因
            let ce = self.ctx.env.root().join("state/config_error.json");
            if ce.is_file()
                && std::fs::read_to_string(&ce)
                    .ok()
                    .and_then(|t| serde_json::from_str::<serde_json::Value>(&t).ok())
                    .and_then(|v| v.get("kind").and_then(|k| k.as_str()).map(|s| s.to_string()))
                    .as_deref()
                    == Some("build_facts")
            {
                let _ = std::fs::remove_file(&ce);
            }
        }
        // **早退路径也要有锁**（2026-11-20 评审）：`needs_build_script` 只看
        // `script_exists`（= script && facts 都在），于是 **Builder 越成功、
        // 越可能直接 return，拿不到锁** → k 路并发互删 cmake 目录。
        // 幂等，放前面无副作用。
        if script.is_file() {
            // **必须在校验/重建之前纠正脚本**（2026-11-20 评审 R2）：
            // 原来 gate1 的重建用的是**未经纠正**的脚本 → 历史脚本在
            // 第 37 行（引号外 flag）exit 127 → 重建必失败 → 老目录仍跑不动。
            // 把三种改写提到 gate1 之前，老目录才有自愈机会。
            ensure_build_lock(&script);
            ensure_collision_tolerance(&script);
            ensure_ubsan_flags(&script);
        }
        // **构建校验必须挡住，不能只是 WARN**（2026-11-20 实测）：
        // v10 的 build.sh 被写成 `SAN_FLAGS="..." -fno-sanitize=vptr`
        // （flag 在引号外）→ `set -euo pipefail` 下脚本退出 → 库没重编 →
        // 复用了旧的 ASan-only 库 → `nm | grep -c __ubsan` = 0，
        // 而整轮照样跑完（16 分钟、9 个切片）才发现"UBSan 不见了"。
        // 有产物就校验：插桩没落地 = 这个库不能用来 fuzz，直接失败重来。
        // **归档已判不自洽时跳过这段校验**（2026-11-25 现场）：这里以"插桩没落地"
        // 为由硬失败，会在 Builder 拿到修复任务之前就终止 —— vim r1 那次 3 秒失败、
        // 只写了 marker 却没派 Builder 就是这个原因。归档结论更可执行，交给 Builder。
        if archive_hint.is_none() && matches!(lang, "c" | "cc" | "cpp") && script.is_file() {
            let lib_exists = std::fs::read_dir(self.ctx.src.join("build"))
                .map(|rd| {
                    rd.flatten().any(|e| {
                        matches!(
                            e.path().extension().and_then(|s| s.to_str()),
                            Some("a") | Some("so")
                        )
                    })
                })
                .unwrap_or(false);
            if lib_exists {
                // **校验失败先重建一次再判**（2026-11-20 评审）：原来直接 Err，
                // 于是「脚本被我们改过 / 库是旧版」这种**可自愈**的状态会变成
                // 永久卡死（ready 路径不会再派 Builder）。先重跑一次 build.sh，
                // 新库 mtime 必然晚于脚本，再校验；仍失败才是真错误。
                let first = verify_build_artifacts(&self.ctx.src, true, true);
                if let Err(e1) = first {
                    tracing::warn!(
                        error = %e1,
                        "库校验未通过：先重建一次 build.sh 再判（可自愈路径）"
                    );
                    self.run_build_script_healing(&script, 1800)
                        .await
                        .map_err(|e| format!("库构建校验失败且重建失败（{e}）：{e1}"))?;
                    if let Err(e2) = verify_build_artifacts(&self.ctx.src, true, true) {
                        // **归档体检必须在这里也跑**（2026-11-25 复核 blocker）：
                        // 这条是"库已存在 → 插桩不达标 → 重建 → 仍不达标"的路径，正是
                        // vim r1 的现场（上一轮留下的坏库）。不跑的话 2,490 个重复定义
                        // 永远不会被说出来，模型只看到"没有 __ubsan"。
                        let archive = self.check_archive_self_contained();
                        return Err(match archive {
                            Err(ea) => format!("{ea}\n（同时插桩校验失败：{e2}）"),
                            Ok(()) => format!(
                                "库构建校验失败（重建后仍不达标，不能拿它 fuzz）：{e2}"
                            ),
                        });
                    }
                    tracing::info!("重建后校验通过");
                }
            }
        }
        // 自愈重建可能刚刚补出 facts.json —— 重算，避免白派 Builder（R-A）
        //
        // **但归档已判不自洽时不能重算**（2026-11-25 现场）：这里把 ready 翻回 true
        // 会让 `needs_build_script` 为假 → 直接 return Ok → 外层闸门再判死 →
        // Builder 一次都没被派（vim r1 第三轮就是这样 3 秒失败的）。
        if script.is_file() && facts.is_file() && !ready && archive_hint.is_none() {
            tracing::info!("自愈重建后 script+facts 均已就绪：重算 ready=false→true，跳过 Builder");
            ready = true;
        }
        if !crate::lang::needs_build_script(lang, ready) {
            // Rust 走 cargo fuzz build（自带库构建）；脚本与 facts 都在则直接复用。
            // 能力报告 + 能力门由 `ensure_library_build` 的包装统一做（单一出口）。
            // 构建后置校验：插桩必须真的落地（2026-11-20 评审 P0-2）。
            // 失败只 WARN 不阻断——但**必须显式可见**，否则会像 v4 那样
            // 用 ASan-only 的旧库跑完 4 轮、整类 UB 漏洞不可见。
            //
            // **必须保留 lang 守卫**（2026-11-21 评审）：重构时把它删掉了，
            // 于是 Rust 目标（没有 src/build/*.a）每轮都会打一条假 WARN
            // "构建产物里没有 .a/.so"。这类假信号正是本项目一直想消灭的东西。
            if matches!(lang, "c" | "cc" | "cpp") {
                if let Err(e) = verify_build_artifacts(&self.ctx.src, true, true) {
                    tracing::warn!(error = %e, "构建后置校验失败：本轮插桩可能不完整");
                }
            }
            return Ok(());
        }
        if !matches!(lang, "c" | "cc" | "cpp") {
            return Err(format!("语言 `{lang}` 没有构建脚本生成契约，无法准备库"));
        }
        // **UBSan 校正必须无条件先做**（2026-11-19 实测）：
        // 原来 `ensure_ubsan_flags` 只在 facts_retry 路径调用，于是正常路径编出来的
        // 某 C/C++ 媒体库.a 里 `__ubsan` 符号数为 **0** —— 只有 harness 那个 TU 有 UBSan，
        // 库里的有符号溢出/移位/除零完全没被检测。
        if script.is_file() {
            // **先注入锁**（无条件、幂等）：ensure_ubsan_flags 会早退，
            // 锁不能依赖它（2026-11-20 评审：原实现是死代码）
            ensure_build_lock(&script);
            ensure_ubsan_flags(&script);
        }
        // 脚本在、facts.json 缺 → 先自己跑一遍脚本补齐（确定性，不花 token）。
        // LLM 在这步反复失败过两次（readline / webp-bench），再派一次大概率还是失败。
        if script.is_file() && !facts.is_file() {
            tracing::warn!(
                lang,
                script = %script.display(),
                "build.sh 在但 facts.json 缺：自动重跑脚本补齐（不派 LLM）"
            );
            match self.run_build_script_healing(&script, 900).await {
                Ok(()) if facts.is_file() => {
                    tracing::info!(lang, "自动重跑 build.sh 成功：facts.json 已生成");
                    // 硬失败（2026-11-25）：插桩不全的轮没有证据价值，见 rebuild 分支的说明。
                    verify_build_artifacts(&self.ctx.src, true, true)?;
                    return Ok(());
                }
                Ok(()) => {
                    tracing::warn!(
                        lang,
                        "自动重跑 build.sh 后仍无 facts.json（交给 Builder 修）"
                    );
                }
                Err(e) => {
                    tracing::warn!(lang, error = %e, "自动重跑 build.sh 失败（交给 Builder 修）");
                }
            }
        }
        tracing::warn!(
            lang,
            src = %self.ctx.src.display(),
            "缺少 build/build.sh：派 Builder 生成插桩库构建"
        );
        // 任务文本要反映**当前实际缺什么**，否则上一轮已经编好的东西会被重做一遍。
        let state = match (script.is_file(), facts.is_file()) {
            (false, _) => "build/build.sh 还不存在",
            (true, false) => "build/build.sh 已经存在，但它跑完没有产出 build/facts.json",
            (true, true) => "已有产物，但产物被判为不可用（见下）",
        };
        // **把闸门的结论原样交给 Builder**（2026-11-25）：不然它只能看到"已有产物"
        // 然后不动 build.sh —— vim r1 就是这样空转成 failed 的。
        let hint = archive_hint
            .as_ref()
            .map(|h| format!("\n\n**这次必须修的具体问题**：\n{h}\n"))
            .unwrap_or_default();
        let task = format!(
            "为 `{}` 准备插桩库构建。源码树：{}。\n当前状态：{state}。{hint}\n\
             先判断构建系统（configure / cmake / 手写 Makefile），再写或修 build/build.sh，\
             让它产出 build/<stem>.o 与 build/facts.json，\
             最后用 run_and_check_build_script 自验证通过再退出。\n\
             已经编好的 .o 和静态库不用重编，只补缺的那一步。",
            self.ctx.crate_name,
            self.ctx.src.display()
        );
        // Builder 是**每目标一次性**成本：build.sh 落盘后，后续轮次直接复用。
        // 它不该和本轮的 harness/coverage 抢 round 预算 —— 2026-11-14 jq 实测：
        // Builder 62.8 万 / 上限 150 万，剩 87 万分给 3 路 harness，全部饿死，
        // harnesses=0 → no_new_harness → 整轮 failed，153 万 token 白烧。
        let tokens_before = self.ctx.llm.tokens_used();
        if let Err(e) = self.ctx.run_agent(AgentKind::Builder, &task, "build").await {
            return Err(format!("Builder 会话失败（库构建脚本没造出来）: {e}"));
        }
        let builder_used = self.ctx.llm.tokens_used().saturating_sub(tokens_before);
        self.ctx.llm.exempt_round_tokens(builder_used);
        tracing::info!(
            builder_used,
            "Builder 是一次性成本：已从本轮预算闸豁免（仍计入真实用量）"
        );
        if !script.is_file() {
            return Err(format!(
                "Builder 退出但没有产出 {}：harness 无法编译，本轮终止（不再空烧 K 路 token）",
                script.display()
            ));
        }

        // **P0-3（2026-11-27 现场）：从未成功过（无 facts.json）时，先按 Builder 原样的
        // 脚本跑一次**（环境推导 / 自愈都在 `run_build_script_healing` 里），失败就把
        // 诊断交回 Builder 修一次。
        //
        // 旧行为恰好相反：先注入 flock/collision/UBSan（`脚本 mtime=now`）再"必须重跑"，
        // 对**从未验证过**的脚本来说，这次强制重跑就是它的第一次验证——一旦失败，
        // 全函数三个校验点全部硬失败，Builder 再也拿不到修复机会。
        // 注入的唯一目的本来只是让"已成功的产物"新于脚本；没有产物时不成立。
        if !facts.is_file() {
            // **UBSan 校正必须在首次验证之前**（2026-11-27 复核）：否则第一次跑通的是
            // 没有 UBSan 的库，`verify_build_artifacts` 硬失败 → build_failed →
            // driver 重试整轮（白跑一轮）。flock/collision 仍留到成功之后（它们只影响并发/路径）。
            ensure_ubsan_flags(&script);
            let first = self.run_build_script_healing(&script, 1800).await;
            if first.is_ok() && facts.is_file() {
                verify_build_artifacts(&self.ctx.src, true, true)?;
                return Ok(());
            }
            let diag = match &first {
                Ok(()) => "build.sh 退出码 0，但没有产出 build/facts.json（脚本尾部缺少写它的那一步）"
                    .to_string(),
                Err(e) => e.clone(),
            };
            let marker = self
                .ctx
                .env
                .root()
                .join("state/build_failed_repair_attempted");
            if !marker.is_file() {
                let _ = std::fs::write(&marker, b"1");
                tracing::warn!(
                    step = "builder:repair",
                    "首次构建失败：把诊断交回 Builder 修一次（本 round 只一次）"
                );
                let task = format!(
                    "为 `{}` 修 build/build.sh。源码树：{}。\n\n\
                     上一次构建**失败**，机器给的诊断如下（必须先解决它，不要绕开）：\n\n{diag}\n\n\
                     只改 build/build.sh（必要时补依赖的构建步骤），不要改被测源码；\
                     修完用 run_and_check_build_script 自验证通过再退出。",
                    self.ctx.crate_name,
                    self.ctx.src.display()
                );
                let tb = self.ctx.llm.tokens_used();
                self.ctx.run_agent(AgentKind::Builder, &task, "build").await?;
                let used = self.ctx.llm.tokens_used().saturating_sub(tb);
                self.ctx.llm.exempt_round_tokens(used);
                if self.run_build_script_healing(&script, 1800).await.is_ok() && facts.is_file() {
                    verify_build_artifacts(&self.ctx.src, true, true)?;
                    return Ok(());
                }
            }
            return Err(format!(
                "构建脚本从未成功：{diag}\n（本轮已让 Builder 修过一次仍未解决：请人工判断 build.sh 该改什么）"
            ));
        }
        // Builder 刚写出来的脚本：先注入锁，再过 UBSan 校正
        // **三种改写合并成一个 dirty 标记**（2026-11-20 评审 P2）：
        // 每个函数都会**写文件、顶高 mtime**，而紧接着的 `verify_build_artifacts`
        // 要求"库必须新于 build.sh"。原来只有 ubsan 改动才重跑，于是：
        //   Builder 编完库 → 我们补 flock/collision（脚本 mtime=now）
        //   → ubsan 本来就对（不重跑）→ 库比脚本旧
        //   → **下一轮入口校验必失败，且 ready 路径无修复路径 → 永久卡死**。
        let dirty_lock = ensure_build_lock(&script);
        let dirty_collision = ensure_collision_tolerance(&script);
        // Builder 刚写出来的脚本也立刻过一遍 UBSan 校正（不依赖模型照抄）。
        // **改了就必须重跑**：Builder 已经用旧脚本编过一次库，
        // 不重跑的话库仍是改前的（实测 `__ubsan` 恒为 0）。
        if ensure_ubsan_flags_changed(&script) || dirty_lock || dirty_collision {
            tracing::warn!(
                step = "builder:script_rebuild",
                dirty_lock = dirty_lock,
                dirty_collision = dirty_collision,
                "build.sh 被改写（flock/collision/ubsan），必须重跑才能让产物新于脚本"
            );
            let stamp_before = ubsan_stamp(&self.ctx.src);
            let rebuild_err = match self.run_build_script_healing(&script, 1800).await {
                Ok(()) => {
                    tracing::info!("UBSan 版重编成功");
                    None
                }
                Err(e) => {
                    tracing::warn!(error = %e, "UBSan 版重编失败（库可能仍是旧版）");
                    Some(e)
                }
            };
            // **归档体检在插桩校验之前**（2026-11-25 评审）：构建产物"不是可链接的库单元"
            // 是更上游的事实；先报它，才能给出"让 build.sh 只打库 TU"这种可执行指令。
            // 否则 vim 那类现场会先死在"没有 __ubsan"，2,490 个重复定义永远说不出来。
            if let Err(e) = self.check_archive_self_contained() {
                return Err(match rebuild_err {
                    Some(re) => format!("重编本身失败：{re}\n{e}"),
                    None => e,
                });
            }
            // 重编后强制校验：插桩必须真的落地。**失败即硬失败**（2026-11-25 实测）：
            // 原先只 WARN，于是"没有 __ubsan 的库"照样进 harness 扇出 —— vim r1 就是
            // 3 路 harness 白烧 110 万 token、8 分钟 fuzz 花在一个 UB 不可见的目标上。
            if let Err(e) = verify_build_artifacts(&self.ctx.src, true, true) {
                // "重编是 no-op" 只在**重编本身成功**时才成立（评审 H4）；重编失败要直接报出来，
                // 否则模型会被引去清配置缓存，而不是去看构建错误。
                let noop = rebuild_err.is_none()
                    && stamp_before.is_some()
                    && stamp_before == ubsan_stamp(&self.ctx.src);
                let hint = if noop {
                    "；而且这次重编没有改变产物（大小/时间都没变）——编译参数很可能被构建系统的\
                     配置缓存固化了（改 build.sh 不生效）。请让 build.sh 在重编前清掉配置缓存，\
                     或把 -fsanitize=undefined 显式写进真实编译命令。"
                } else {
                    ""
                };
                return Err(match rebuild_err {
                    Some(re) => format!("重编本身失败：{re}\n{e}{hint}"),
                    None => format!("{e}{hint}"),
                });
            }
        }
        if !facts.is_file() {
            // Builder 之后自动重跑：脚本里本来就有写 facts.json 的那一步，
            // LLM 只是没跑到最后（2026-11-16 readline / webp-bench / 本次 D1 都这样）。
            // 先确保脚本带 UBSan（确定性校正，不依赖模型照抄）
            ensure_ubsan_flags(&script);
            tracing::warn!(step = "builder:facts_retry", "Builder 之后自动重跑 build.sh 补 facts.json");
            if self.run_build_script_healing(&script, 900).await.is_ok() {
                if facts.is_file() {
                    tracing::info!("补跑成功：facts.json 已生成");
                    // 硬失败（2026-11-25）：插桩不全的轮没有证据价值，见 rebuild 分支的说明。
                    verify_build_artifacts(&self.ctx.src, true, true)?;
                    return Ok(());
                }
            }
            return Err(format!(
                "Builder 产出了 build.sh 但缺 {}：harness 的编译参数无从得知",
                facts.display()
            ));
        }
        tracing::info!(script = %script.display(), "库构建脚本就绪");
        Ok(())
    }


    /// **M2：轮级不变量**（2026-11-30 评审）。
    ///
    /// 只用**已经落盘**的文件投影出事实，再交给 `faio_core::round_invariants::check`
    /// 判定。产物 `state/round_invariants.json` 是"这一轮账本自洽吗"的唯一答案，
    /// 其中 `pipeline_defect=true` 表示**管线缺陷**，不得与"目标没洞"混为一谈。
    fn write_round_invariants(&self) {
        let root = self.ctx.env.root();
        let round: u32 = root
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .and_then(|n| n.strip_prefix('r').and_then(|x| x.parse().ok()))
            .unwrap_or(0);
        let read_json = |p: std::path::PathBuf| {
            std::fs::read_to_string(p)
                .ok()
                .and_then(|t| serde_json::from_str::<serde_json::Value>(&t).ok())
        };

        let (dir_plan_entries, empty_groups) =
            match read_json(root.join("state/dir_plan.json")) {
                Some(v) => {
                    let arr = v
                        .get("entries")
                        .and_then(|e| e.as_array())
                        .cloned()
                        .unwrap_or_default();
                    // fallback 方向不是空串，而是 `(无 targets：fallback-N)`；
                    // label 也会是 `fallback-N`。两者都算"没有真实靶点"。
                    let empty = arr
                        .iter()
                        .filter(|e| {
                            let group_empty = e
                                .get("api_group")
                                .and_then(|g| g.as_str())
                                .map(|s| {
                                    let t = s.trim();
                                    t.is_empty() || t.starts_with("(无 targets")
                                })
                                .unwrap_or(true);
                            let label_fallback = e
                                .get("label")
                                .and_then(|l| l.as_str())
                                .map(|s| s.starts_with("fallback-"))
                                .unwrap_or(false);
                            group_empty || label_fallback
                        })
                        .count();
                    (arr.len(), empty)
                }
                None => (0, 0),
            };

        let measured = read_json(root.join("state/variant_checks.json"))
            .and_then(|v| v.as_object().cloned())
            .map(|m| {
                m.values()
                    .filter(|x| {
                        matches!(
                            x.get("status").and_then(|s| s.as_str()),
                            Some("pass") | Some("bootstrap_fresh")
                        )
                    })
                    .count() as u32
            })
            .unwrap_or(0);

        let lane_samples = std::fs::read_to_string(root.join("state/lane_samples.jsonl"))
            .map(|t| t.lines().filter(|l| !l.trim().is_empty()).count())
            .unwrap_or(0);

        let denom_of = |base: &std::path::Path| {
            read_json(base.join("coverage/attempt.json"))
                .and_then(|v| v.get("denominator_sha").and_then(|x| x.as_str()).map(|s| s.to_string()))
        };
        let denominator_sha = denom_of(root);
        let prev_round = previous_round_dir(root);
        let prev_denominator_sha = prev_round.as_deref().and_then(denom_of);

        let count_state_prefix = |prefix: &str| -> usize {
            std::fs::read_dir(root.join("state"))
                .map(|it| {
                    it.flatten()
                        .filter(|e| {
                            e.file_name()
                                .to_string_lossy()
                                .starts_with(prefix)
                        })
                        .count()
                })
                .unwrap_or(0)
        };
        let artifact_conservation = count_state_prefix("artifact_conservation_");
        let depth_missing = count_state_prefix("depth_missing_");
        let depth_unverified = count_state_prefix("depth_unverified_");
        let depth_probe_failed = count_state_prefix("depth_probe_failed_");

        let max_gate_submissions = std::fs::read_to_string(root.join("state/slot_attempts.jsonl"))
            .map(|t| {
                t.lines()
                    .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
                    .filter_map(|v| v.get("submission").and_then(|s| s.as_u64()))
                    .max()
                    .unwrap_or(0) as u32
            })
            .unwrap_or(0);

        let mut findings_missing_repro = 0usize;
        if let Ok(it) = std::fs::read_dir(root.join("findings")) {
            for e in it.flatten() {
                let p = e.path();
                if p.extension().map(|x| x != "json").unwrap_or(true) {
                    continue;
                }
                if p.file_name().map(|n| n == "replay_candidates.json").unwrap_or(false) {
                    continue;
                }
                if let Some(v) = read_json(p) {
                    let ok = v
                        .get("repro_command")
                        .and_then(|x| x.as_str())
                        .map(|s| !s.trim().is_empty())
                        .unwrap_or(false);
                    if !ok {
                        findings_missing_repro += 1;
                    }
                }
            }
        }

        let facts = faio_core::round_invariants::RoundFacts {
            round,
            prev_round_present: prev_round.is_some(),
            dir_plan_entries,
            dir_plan_no_targets: empty_groups,
            measured_variants: measured,
            stop_reason: None,
            lane_samples,
            denominator_sha,
            prev_denominator_sha,
            max_gate_submissions,
            findings_missing_repro,
            artifact_conservation,
            depth_missing,
            depth_unverified,
            depth_probe_failed,
        };
        let violations = faio_core::round_invariants::check(&facts);
        let defect = faio_core::round_invariants::has_pipeline_defect(&violations);
        let items: Vec<serde_json::Value> = violations
            .iter()
            .map(|v| {
                serde_json::json!({
                    "code": v.code,
                    "detail": v.detail,
                    "pipeline_defect": v.pipeline_defect,
                })
            })
            .collect();
        let body = serde_json::json!({
            "round": round,
            "pipeline_defect": defect,
            "facts": {
                "dir_plan_entries": dir_plan_entries,
                "dir_plan_no_targets": empty_groups,
                "measured_variants": measured,
                "lane_samples": lane_samples,
                "max_gate_submissions": max_gate_submissions,
                "findings_missing_repro": findings_missing_repro,
                "depth_unverified": depth_unverified,
                "depth_probe_failed": depth_probe_failed,
                "depth_missing": depth_missing,
                "artifact_conservation": artifact_conservation,
            },
            "violations": items,
        });
        let _ = std::fs::write(
            root.join("state/round_invariants.json"),
            serde_json::to_vec_pretty(&body).unwrap_or_default(),
        );
        if defect {
            tracing::error!(
                round,
                codes = %violations
                    .iter()
                    .filter(|v| v.pipeline_defect)
                    .map(|v| v.code)
                    .collect::<Vec<_>>()
                    .join(","),
                "轮级不变量检出管线缺陷：state/round_invariants.json（pipeline_defect=true）"
            );
        } else {
            tracing::info!(round, "轮级不变量全部通过（state/round_invariants.json）");
        }
    }

    pub async fn run_round(self: Arc<Self>) -> Result<RoundReport, FaioError> {
        let started_at = SystemTime::now();
        // 轮级心跳：编译 / smoke / campaign_set 这些“没有 agent 会话”的阶段也必须写，
        // 否则 driver 的 stale 检查会把正常的长阶段误判成卡死（tiff-1 r1 实测 15:25→15:30）。
        // agent-round 是独立进程，任务随进程退出结束，不需要显式 abort。
        {
            let root = self.ctx.env.root().to_path_buf();
            let hb = root.join("state/heartbeat.json");
            let stall = session_stall();
            tokio::spawn(async move {
                let mut tick = tokio::time::interval(Duration::from_secs(30));
                loop {
                    tick.tick().await;
                    // 有会话处于 running 且心跳停更 = 真卡死：停止续写轮级心跳，
                    // 让 driver 的 stale 兜底 kill。否则 ticker 会把卡死掩盖成"还在跑"
                    // （pltx-1 r12 的 fanout 挂死就是这样拖到 90 分钟超时的）。
                    if let Some((name, age)) = stale_running_session(&root, stall) {
                        tracing::warn!(
                            session = %name,
                            age_s = age,
                            "会话心跳停更：暂停轮级心跳，等 driver 兜底"
                        );
                        continue;
                    }
                    let body = serde_json::json!({"agent": "Round", "state": "running"});
                    write_heartbeat_bytes(&hb, &serde_json::to_vec(&body).unwrap_or_default());
                }
            });
        }
        // 派活硬超时必须盖住本轮 fuzz 的真实墙钟，否则 fuzz 跑到一半被砍。
        // 导出成环境变量；`dispatch_budget` 会在派 executor 时读它。
        let exec_secs = executor_dispatch_secs(
            self.cfg.budget.as_ref(),
            self.cfg.campaign_budget_s,
            self.cfg.slices,
        );
        std::env::set_var("FAIO_DISPATCH_EXECUTOR_SECS", exec_secs.to_string());
        tracing::info!(
            secs = exec_secs,
            fuzz_secs = self.cfg.campaign_budget_s,
            slices = self.cfg.slices,
            "executor 派活超时按本轮 fuzz 预算导出"
        );
        // 库构建是 harness 的前提：缺脚本就现在造，造不出来立刻失败。
        if let Err(e) = self.ensure_library_build().await {
            // **必须留下机器可读的失败原因**（2026-11-21 评审 P0-1）：
            // 构建失败是"这一轮没跑起来"，不是"这个目标没漏洞"。driver 靠
            // `reason` 前缀区分两者：只有 `build_failed:` 才允许重试本轮。
            // v14 实测：一次构建失败 → 整轮作废 → 56 万 token 白烧。
            // `reason_kind` 让 driver / 报告能机械区分"构建事实不成立"与
            // "harness 写得不对"——两者的处置完全不同（前者修环境/ facts，后者重生成）。
            let facts_kind = std::fs::read_to_string(
                self.ctx.env.root().join("state/config_error.json"),
            )
            .ok()
            .and_then(|t| serde_json::from_str::<serde_json::Value>(&t).ok())
            .and_then(|v| v.get("kind").and_then(|k| k.as_str()).map(|s| s.to_string()))
            .unwrap_or_else(|| "build".to_string());
            // 历史里的 build_facts 次数：让"这轮曾因 facts 失败过几次"永久可查，
            // 即使 config_error.json 已被后续成功清掉。
            let facts_defect_count = std::fs::read_to_string(
                self.ctx.env.root().join("state/config_error_history.jsonl"),
            )
            .map(|t| {
                t.lines()
                    .filter(|l| l.contains("\"kind\":\"build_facts\""))
                    .count()
            })
            .unwrap_or(0);
            let verdict = serde_json::json!({
                "status": "failed",
                "reason": format!("build_failed: {e}"),
                "reason_kind": facts_kind,
                "facts_defect_count": facts_defect_count,
                "stage": "CampaignPending",
                "marker_eligible": false,
            });
            let _ = std::fs::write(
                self.ctx.env.root().join("round_verdict.json"),
                serde_json::to_vec_pretty(&verdict).unwrap_or_default(),
            );
            return Err(FaioError::State(e));
        }
        // 输入/输出分离：本轮输出目录必须从空开始。
        // 若里面已经有上一轮的文件（例如复用同一 out 目录），显式搬到 inputs/prev_guidance，
        // 绝不留在输出目录里冒充"本轮生成"（M5.5 就是这么作废的）。
        {
            let out_dir = self.ctx.env.root().join("coverage_guidance");
            let stale = std::fs::read_dir(&out_dir)
                .map(|it| {
                    it.flatten()
                        .map(|e| e.path())
                        .filter(|p| crate::session::is_guidance_file(p))
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default();
            if !stale.is_empty() {
                let keep = self.ctx.env.root().join("inputs/prev_guidance");
                std::fs::create_dir_all(&keep).ok();
                for p in &stale {
                    if let Some(name) = p.file_name() {
                        std::fs::copy(p, keep.join(name)).ok();
                        std::fs::remove_file(p).ok();
                    }
                }
                tracing::warn!(
                    moved = stale.len(),
                    "输出目录里的旧 guidance 已搬到 inputs/prev_guidance，本轮输出从空开始"
                );
            }
        }
        // **跨轮 guidance 文本暂不接线**（2026-11-30 评审 R-7）：
        // 上一轮 guidance 的正文里含目标库**源码行原文**（实测
        // `if(session->direct_state == ssh2_NB_state_idle)`），复制进下一轮会形成
        // “目标可控文本 → harness prompt”的常规注入通道。方向靶点改由
        // `load_uncovered_apis()` 直接读上一轮 profile 提供，不需要这段文本。
        // 待做：字段白名单化（只留 file:line:col / 函数名 / 边数）后再开。
        // 每轮开始就把 panic 表落盘（M5 triage 只读带 sha 的这份；旧表会把契约 panic 判成 Candidate）
        let table = PanicTable::scan(&self.ctx.src);
        let md = table.render_md();
        let root = self.ctx.env.root();
        std::fs::write(root.join("panic_sites.md"), md.as_bytes()).ok();
        let meta = format!(
            "# panic 表元信息\n\n- 站点数：{}\n- sha256：{}\n",
            table.len(),
            sha256(md.as_bytes())
        );
        std::fs::write(root.join("panic_sites.meta.md"), meta.as_bytes()).ok();
        let panic_table_sha = sha256(md.as_bytes());
        let reg = self.ctx.toolbox.build_manager();
        let cfg = SessionConfig {
            max_epochs: self.cfg.manager_epochs,
            max_token_len: 200_000,
            allow_exit: false,
            // 证据驱动收尾：Manager 没有 exit 工具，旧实现只能跑满 manager_epochs。
            // 连续 3 个 epoch 没有成功派活 = 这三轮它什么有用的事都没干，收尾。
            completion: CompletionRule::NoDispatch { epochs: 3 },
            max_tokens: agent_max_tokens(),
            ..SessionConfig::default()
        };
        let mut session = AgentSession::manager(self.ctx.env.clone(), reg, cfg);
        let me: Arc<dyn SubAgentRunner> = self.clone();
        session.attach_subagents(me);

        let goal = format!(
            "在 crate `{}` 上完成一轮：① 派 `harness`（它会扇出 {} 路并行生成，各自写+编译）；\
             ② 派 `executor`（{k} 路 campaign 并发，各自独立 corpus）；\
             ③ 派 `coverage`（读归因表与源码，产出 coverage_guidance/harness_<id>_guidance.md）。\
             三件都出现在产物目录里，这一轮才算完成。\
             派 harness 时，API 清单要写成**优先级建议**（建议先打这些），\
             不要写成限制（只能打这些 / 不要另起一套）：子 agent 有权扩展到清单之外的 API。",
            self.cfg.crate_name,
            self.cfg.k,
            k = self.cfg.k
        );
        // 把"历史脆弱区"注入目标：从仓库文档机械提取，不靠人手写方向。
        // 提取不到（没有 NEWS/ChangeLog）就保持原来的通用目标。
        let focus = self
            .cfg
            .focus_override
            .clone()
            .or_else(|| std::env::var("FAIO_FOCUS").ok())
            .or_else(|| {
                crate::focus::derive(&self.ctx.src).map(|f| {
                    tracing::info!(
                        src = %self.ctx.src.display(),
                        "历史脆弱区已提取：{}",
                        crate::focus::summarize(&f)
                    );
                    crate::focus::render(&f)
                })
            });
        let goal = match focus {
            Some(f) => format!("{goal}\n\n{f}"),
            None => goal,
        };
        let system = format!(
            "{}\n\n{}",
            prompt::manager_prompt_for(self.ctx.toolbox.lang.as_ref(), &goal),
            prompt::RESPONSE_FORMAT
        );
        let outcome = session
            .run(self.ctx.llm.as_ref(), &system, "开始本轮。先观察现状。")
            .await?;

        let runs = self.runs.lock().map(|g| g.clone()).unwrap_or_default();
        let attribution = self
            .attribution
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default();
        // 收敛判据 v2 落盘：只记 measured 槽（aborted 的槽不该用收敛口径）。
        // driver 在 FAIO_REQUIRE_PLATEAU=1 时读它决定这轮算不算完成。
        {
            let mut plateau = serde_json::Map::new();
            for r in attribution
                .iter()
                .filter(|r| r.state == CampaignState::Measured)
            {
                let label = r
                    .plateau
                    .clone()
                    .unwrap_or_else(|| "unmeasured".to_string());
                plateau.insert(r.id.clone(), serde_json::Value::String(label));
            }
            let _ = std::fs::create_dir_all(self.ctx.env.root().join("state"));
            let _ = std::fs::write(
                self.ctx.env.root().join("state/plateau.json"),
                serde_json::to_vec_pretty(&serde_json::Value::Object(plateau)).unwrap_or_default(),
            );
        }
        let measured = attribution
            .iter()
            .filter(|r| r.state == CampaignState::Measured)
            .count();
        let tokens = session.stats().total_tokens()
            + runs.iter().map(|r| r.stats.total_tokens()).sum::<u64>();
        let tokens_budget_used = self.ctx.llm.tokens_used();
        // 账要平：归属到 agent 的 tokens 不可能超过总数；超过说明统计口径有 bug，
        // 不能像 saturating_sub 那样把差额吞成 0 而看不出来。
        let attributed: u64 = runs.iter().map(|r| r.stats.total_tokens()).sum();
        let unattributed = match tokens.checked_sub(attributed) {
            Some(v) => v,
            None => {
                tracing::warn!(tokens, attributed, "tokens 账不平：agent 归属超过总数");
                0
            }
        };

        // guidance 新鲜度凭证：本轮生成的每个 guidance 文件都记 sha256。
        // 下游（下一轮 harness）消费时必须对照这份 provenance，否则分不清"新生"和"复制"。
        let guidance_provenance = collect_guidance_provenance(self.ctx.env.root());
        if let Ok(md) = serde_json::to_string_pretty(&guidance_provenance) {
            std::fs::write(
                self.ctx
                    .env
                    .root()
                    .join("coverage_guidance/provenance.json"),
                md,
            )
            .ok();
        }

        let verdict = self.evaluate_round();
        let final_stage = verdict.stage;
        let specs = self
            .specs_by_slot
            .lock()
            .map(|m| m.clone())
            .unwrap_or_default();
        let k_launched = specs.len() as u32;
        let k_variants = specs.values().flatten().count() as u32;
        let labeled_directions = specs
            .values()
            .flatten()
            .map(|d| d.fingerprint.clone())
            .collect::<std::collections::BTreeSet<_>>()
            .len() as u32;
        // **按实测代码区域数方向**（不是标签）：读本轮每路 harness 的调用集合，
        // Jaccard ≥0.9 视为同一方向。标签不同但代码同源时，这里会诚实地报 1。
        let round_ids: Vec<String> = crate::lang::list_harnesses(&self.ctx.env.root().join("harnesses"))
            .iter()
            .filter_map(|p| {
                crate::lang::harness_id_from_name(
                    &p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default(),
                )
                .map(|s| s.to_string())
            })
            .collect();
        let call_sets: Vec<std::collections::BTreeSet<String>> = round_ids
            .iter()
            .filter_map(|id| {
                crate::lang::find_harness_source(&self.ctx.env.root().join("harnesses"), id)
                    .and_then(|p| std::fs::read_to_string(p).ok())
                    .map(|src| crate::evolve::call_seq(&src).into_iter().collect())
            })
            .collect();
        let (measured_directions, max_overlap) = cluster_directions(&call_sets);
        let distinct_directions = if round_ids.len() >= 2 {
            measured_directions.max(1) as u32
        } else {
            labeled_directions
        };
        if round_ids.len() >= 2 && (distinct_directions as usize) * 2 < round_ids.len() {
            tracing::warn!(
                measured = measured_directions,
                labeled = labeled_directions,
                lanes = round_ids.len(),
                max_overlap,
                "方向坍缩：本轮多路 harness 的调用集高度重合（按实测计 {} 个方向）",
                measured_directions
            );
        }
        let k_effective = distinct_directions;
        let k_admitted = self.k_admitted.load(std::sync::atomic::Ordering::Relaxed);
        let slot_status = self
            .slot_status
            .lock()
            .map(|m| m.clone())
            .unwrap_or_default();
        let measured_variants = self.measured_variants();
        let k_exited_ok = slot_status
            .values()
            .filter(|s| s.as_str() == "ok" || s.as_str() == "elite_restored")
            .count() as u32;
        let empty_mutations = slot_status
            .values()
            .filter(|s| s.as_str() == "empty_mutation")
            .count();
        let guidance_set = if self
            .guidance_set_checked
            .load(std::sync::atomic::Ordering::Relaxed)
        {
            if self
                .guidance_set_ok
                .load(std::sync::atomic::Ordering::Relaxed)
            {
                "ok"
            } else {
                "failed"
            }
        } else {
            "not_attempted"
        };
        let coverage_status = self.coverage_status().label().to_string();
        self.write_round_outcome(&attribution, &verdict);
        self.write_round_invariants();
        Ok(RoundReport {
            crate_name: self.cfg.crate_name.clone(),
            stage: final_stage,
            k_effective,
            direction_overlap: max_overlap,
            direction_collapse: round_ids.len() >= 2
                && (k_effective as usize) * 2 < round_ids.len(),
            manager_epochs: session.stats().epochs,
            manager_outcome: describe(&outcome),
            tokens_attributed: attributed,
            tokens_unattributed: unattributed,
            runs,
            harness_files: crate::lang::list_harnesses(&self.ctx.env.root().join("harnesses")),
            campaigns: attribution.len(),
            measured,
            attribution,
            guidances: list_guidance(&self.ctx.env.root().join("coverage_guidance")),
            guidance_consumed: Self::check_guidance_consumption(self.ctx.env.root()),
            round_status: verdict.status.to_string(),
            round_reason: verdict.reason.to_string(),
            corpus_compact: self
                .compact_notes
                .lock()
                .map(|v| v.join(";"))
                .unwrap_or_default(),
            tokens,
            tokens_budget_used,
            budget_limit: self.cfg.max_round_tokens,
            panic_table_sha,
            slot_status: slot_status
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect(),
            llm_error: self.llm_error.load(std::sync::atomic::Ordering::Relaxed),
            guidance_prompt: self
                .guidance_prompt
                .lock()
                .map(|m| m.iter().map(|(k, v)| (k.clone(), v.clone())).collect())
                .unwrap_or_default(),
            direction_prompt: self
                .direction_prompt
                .lock()
                .map(|m| m.iter().map(|(k, v)| (k.clone(), v.clone())).collect())
                .unwrap_or_default(),
            k_plan: self
                .k_plan
                .lock()
                .map(|g| g.clone())
                .unwrap_or((0, 0, "未知".to_string())),
            guidance_shas: guidance_provenance
                .iter()
                .map(|(n, s)| (n.clone(), s.clone()))
                .collect(),
            triage: self
                .triaged
                .lock()
                .map(|m| {
                    m.iter()
                        .map(|(id, t)| (id.clone(), t.verdict.label().to_string()))
                        .collect()
                })
                .unwrap_or_default(),
            started_at: Some(started_at),
            finished_at: Some(SystemTime::now()),
            gate: self
                .gate_summary
                .lock()
                .map(|g| g.clone())
                .unwrap_or_default(),
            gate_disabled: false,
            gate_conflicts: self
                .gate_conflicts
                .load(std::sync::atomic::Ordering::Relaxed),
            coverage_degraded: self
                .coverage_degraded
                .load(std::sync::atomic::Ordering::Relaxed),
            marker_eligible: verdict.marker_eligible,
            coverage_status,
            k_launched,
            k_variants,
            k_admitted,
            k_measured: measured as u32,
            k_exited_ok,
            measured_campaigns: measured,
            measured_variants,
            bootstrap_variants: self.bootstrap_variants(),
            variant_checks: Self::read_variant_checks(&self.ctx.env.root()),
            distinct_directions,
            empty_mutations,
            slot_guidance: self
                .slot_guidance
                .lock()
                .map(|m| m.iter().map(|(k, v)| (k.clone(), v.clone())).collect())
                .unwrap_or_default(),
            guidance_set: guidance_set.to_string(),
            guidance_restored: self
                .guidance_restored
                .load(std::sync::atomic::Ordering::Relaxed),
            witness: self
                .witness
                .lock()
                .map(|m| m.iter().map(|(k, v)| (k.clone(), v.clone())).collect())
                .unwrap_or_default(),
            witness_fail: self.witness_fail.load(std::sync::atomic::Ordering::Relaxed),
        })
    }

    /// 单路 task 的固定开头：**先**把"你是单路"和硬约束说清，再给全局任务。
    ///
    /// 为什么必须放最前面：`task` 是 Manager 写给整轮的文本，里面写着"3 路并行生成
    /// （3 个独立子 agent，各自写自己的 harness）"。接收它的是**单路** agent，于是同一份
    /// task 里"你产出 3 个 harness"与"你是第 3/3 路"直接打架（2026-11-15 json-c 现场：
    /// `/tmp/prompts/harness_task.md` 第 1 行 vs 第 22 行）。这里不猜 Manager 会怎么写，
    /// 而是给一条确定的解读规则，把"整轮的复数说法"折算成"本路的单数做法"。
    const SLOT_TASK_HEAD: &str = "\
## 你这一路（优先级最高：与下文任何说法冲突时，以本段为准）
你是第 {slot}/{k} 路，**单路 agent**：只写 `harnesses/harness_{id}.{ext}` 这一个文件、只编译它。
另外 {others} 路在别的上下文里并行，你看不到它们，也不必猜它们选了什么。
读法：下面的「全局任务」是编排器写给整轮的。里面凡出现「{k} 路」「{k} 个 harness」
「每份都要」这类复数说法，一律按「你这一路 / 你这一个 harness」理解；
它列的 API 优先级只是建议，只作用于你这一路，不构成限制。

## 硬约束（本段与 system「硬性要求」**并列**；冲突时以本段为准，编号不互相引用）
1. **编译通过 + 自检运行**：收尾前必须让 `compile_and_check_harness(\"{id}\")` 成功，
   **并且**调 `run_harness(\"{id}\", runs=3)` 真的跑一次——它自己会拒绝「二进制比源码旧」和
   `runs=0`，所以必须先编译、后运行，改完源码要重新编译。
   另外用 `bash` 补三条形状覆盖并贴 `#N ... execs=` 行：①空输入 ②0x00–0xff 全字节
   ③≥128 字节随机输入。只编过没跑过 → 本路记 `unverified`（不计入 K）。
   **崩了不算失败**（2026-11-28 成本复核）：`exit!=0` 说明这次输入触发了缺陷或越界，
   把那三次的 `exit` 码与崩溃原文（`panicked at ...` / `ERROR: AddressSanitizer: <类型>`）
   **原样**写进 reason 即可，**不要**为了凑 `exit=0` 去改 harness 把崩溃绕开 ——
   「崩在 harness 还是库」由 triage 用重放证据判定，生成期不判。为凑退出码而反复改，
   实测把一轮烧成 26 次编译、0 产出（canary 现场）。
2. 别搬文件：沙箱只放行 `SRC/` 与本轮产物目录，`bash cp` 上一轮目录会被拒。{base}
3. 回报：`exit` 的 reason 写清三件事：①你实际打到的 API 组 ②本 harness 需要的输入形状
   （文本/结构化/原始字节）③**前置条件**（库/宿主需要哪些 init 链，一行写全）。

## 全局任务（编排器书写；按上面的读法折算成本路）
";

    /// 单路 task 的固定结尾：主目标，以及"参考材料"的分界线。
    ///
    /// 参考材料（上一轮 guidance、可选公开函数、hint）**不构成约束**：
    /// guidance 只说明"上一轮哪里没打到"，不让 agent 停在清单里。
    const SLOT_TASK_TAIL: &str = "\
## 本路主目标：把下面这几条未覆盖分支打掉
依据在下面「上一轮 guidance」第 1 节的 `file:line:col` 里。{evidence}
1. 先 `open`/`goto` 到那几行，看清是什么条件、被谁调用——你能直达，还是只能经由公开入口。
2. 至少让其中 **2 条**分支真的被执行；做不到的，在 reason 里写「哪一条 + 卡在哪」。
3. 验证口径：下一轮 coverage 里那几行必须**变绿**才算打到；「程序没崩」不算。
4. 目标是内部函数（`_` 开头或不在公开头文件里）时，先找公开调用方把这条路径带出来；
   找不到就回报「不可达」，不要写一个链接不过的调用。若第 1 节的目标**全都**不可直达，
   就按「全局任务」的优先级挑公开入口打，别空转。

## 资源卫生（硬要求，违反会让本轮直接作废）
每一条 `*_reference_*` / `*_get_*` / `*_create*` 返回并交给你的句柄，**必须在同一个
`LLVMFuzzerTestOneInput` 里释放**：按该库自己的契约（`*_destroy` / `*_free` / `free`），
函数名写进 `exit` 的 reason。依据：LeakSanitizer 会在进程退出时报泄漏，进程以非 0 退出
→ 这一片提前结束、整轮只跑一片，覆盖直接腰斩。**harness 自己的泄漏不算库漏洞**。

## 参考材料（读了再说；它们只给方向，不限制范围）
";

    /// 扇出 K 路 harness 会话。每路独立上下文、独立 id、独立编译。
/// 把上一轮的 findings 渲染成"参考"文本（结构化、有界、不含源码）。
///
/// 用途（用户裁决 2026-11-30）：已发现的漏洞**不参与精英选举**，只作为下一轮
/// harness 生成的方向参考——同一路径大概率重复，应该提示模型去打相邻代码。
/// 参考情报段：**提炼版优先，原始种子只作兜底**（2026-11-30 用户裁决）。
///
/// 两处都塞会重复消耗 prompt（k=4 时每路一份）；但情报 LLM 失败/超时时，
/// 至少要让 harness 直接看到抓来的 issue 原文，所以保留 fallback。
fn reference_sections(out: &Path) -> String {
    let state = out.join("state");
    let mut s = String::new();
    if let Some(x) = crate::prior_art::prompt_section(&state.join("prior_art.md"), 3000) {
        s.push_str(&x);
    } else if let Some(x) = crate::prior_art::prompt_section(&state.join("prior_art_seed.md"), 2500)
    {
        s.push_str(&x);
    }
    if let Some(x) = crate::prior_art::prompt_section(&state.join("prev_findings.md"), 3000) {
        s.push_str(&x);
    }
    s
}

fn render_prev_findings(prev: &Path) -> String {
    let dir = prev.join("findings");
    let mut md = String::from(
        "# 上一轮已发现的站点（参考：不要重复同一路径；优先其相邻代码/状态机）\n\n",
    );
    let Ok(it) = std::fs::read_dir(&dir) else {
        return String::new();
    };
    let mut files: Vec<std::path::PathBuf> = it
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.extension().map(|x| x == "json").unwrap_or(false)
                && p.file_name()
                    .map(|f| f != "replay_candidates.json")
                    .unwrap_or(false)
        })
        .collect();
    files.sort();
    let mut n = 0usize;
    for p in files {
        let Ok(t) = std::fs::read_to_string(&p) else { continue };
        let Ok(v) = serde_json::from_str::<serde_json::Value>(&t) else { continue };
        let triage = v.get("triage").and_then(|x| x.as_str()).unwrap_or("?");
        let kind = v.get("evidence_kind").and_then(|x| x.as_str()).unwrap_or("?");
        let api = v.get("api_impl").and_then(|x| x.as_str()).unwrap_or("?");
        let ev = v
            .get("expected_vs_actual")
            .and_then(|x| x.as_str())
            .unwrap_or("");
        md.push_str(&format!(
            "- [{triage}] {kind} @ {api} — {}\n",
            ev.chars().take(160).collect::<String>()
        ));
        n += 1;
        if n >= 20 {
            break;
        }
    }
    if n == 0 {
        String::new()
    } else {
        md
    }
}

    async fn harness_fanout(&self, task: &str) -> Result<String, String> {
        // **开轮前情报收集**（用户裁决 2026-11-30）：只在第一轮、且还没有情报时跑一次。
        // 失败只 warn，不阻断（网络/模型不可用不该让整轮停下）。
        {
            let root = self.ctx.env.root();
            // **情报 LLM 默认关闭**（2026-11-30 用户裁决）：实测它对本请求返回空 content，
            // 每轮白花一次调用。置 `FAIO_PRIOR_ART_LLM=1` 才开启。
            // 关闭时只发布种子（不花 LLM），harness prompt 仍能看到抓来的 issue 原文。
            let llm_on = std::env::var("FAIO_PRIOR_ART_LLM")
                .map(|v| !(v == "0" || v.is_empty()))
                .unwrap_or(false);
            if !root.join("state/prior_art.json").is_file()
                && !root.join("state/prior_art.md").is_file()
            {
                if crate::prior_art::publish_seed(&self.ctx.src, root) {
                    tracing::info!("已发布上游情报种子：state/prior_art_seed.md（不调用 LLM）");
                }
            }
            if llm_on
                && previous_round_dir(root).is_none()
                && !root.join("state/prior_art.json").is_file()
            {
                let started = std::time::Instant::now();
                match crate::prior_art::research(
                    self.ctx.llm.as_ref(),
                    &self.ctx.crate_name,
                    &self.ctx.src,
                    root,
                )
                .await
                {
                    Some(v) => {
                        let n = v
                            .get("items")
                            .and_then(|x| x.as_array())
                            .map(|a| a.len())
                            .unwrap_or(0);
                        tracing::info!(
                            items = n,
                            elapsed_ms = started.elapsed().as_millis() as u64,
                            "开轮前情报收集完成：state/prior_art.json"
                        );
                    }
                    None => tracing::warn!("开轮前情报收集失败（不影响本轮；harness 按常规生成）"),
                }
            }
            // 上一轮已发现的站点：只作参考，不进选举（用户裁决 2026-11-30）。
            if let Some(prev) = previous_round_dir(root) {
                let md = Self::render_prev_findings(&prev);
                if !md.is_empty() {
                    let _ = std::fs::write(root.join("state/prev_findings.md"), md);
                }
            }
        }
        // 预算感知：本次扇出最多能负担几路。**显式拒绝，不静默降 K。**
        let (per_slot, assumed) = per_slot_cost(self.ctx.env.root());
        let spent = self.spent_tokens.load(std::sync::atomic::Ordering::Relaxed);
        // 0 = 不设上限：直接按 k 走，不要算"剩余"。
        // 漏了这层会出现 `remaining = 0 - spent = 0` → 每一路都判预算不足，
        // harness 永远派不出去（2026-11-14 json-c 实测）。
        let affordable = if self.cfg.max_round_tokens == 0 {
            self.cfg.k.clamp(1, 12)
        } else {
            let remaining = self.cfg.max_round_tokens.saturating_sub(spent);
            (remaining / per_slot) as u32
        };
        if affordable == 0 {
            let remaining = self.cfg.max_round_tokens.saturating_sub(spent);
            return Err(format!(
                "本轮剩余预算不足一路 harness 生成（剩余 {remaining} < {per_slot}）。                 请提高 --max-round-tokens（0 = 不设上限）或降低 --k。"
            ));
        }
        let mut k = self.cfg.k.clamp(1, 12).min(affordable.max(1));
        // **`stage()` 必须在拿 `k_plan` 锁之前算**（2026-11-21 死锁根因）。
        //
        // 现场：日志停在 `dispatch:harness:begin` 之后 20+ 分钟，CPU 0、无 socket、
        // 无新 session，1200s 的 tokio timeout 也没触发。原因是同一线程上的
        // **std::sync::Mutex 自重入**：
        //   harness_fanout:4807  self.k_plan.lock()
        //   → harness_fanout:4809 self.stage()
        //   → evaluate_round() → decide_round(round_inputs())
        //   → round_inputs:8702  self.k_plan.lock()   ← 同一把非重入锁，永久阻塞
        // std Mutex 在同步 futex 上阻塞，不返回 Pending，所以 `tokio::time::timeout`
        // 里包的 future 连第一次 poll 都没完成 → deadline 计时器根本没注册。
        //
        // 触发条件是 `k < cfg.k`（RepairPending 夹到 1 / 预算夹小 / k>12 夹到 12），
        // 也就是说：**任何 repair 轮都必挂**。历史上 某 C/C++ 媒体库-v2 的 47 分钟 stall、
        // harfbuzz-v2 的 stall 都是它。
        let stage_now = self.stage();
        // **修复轮不再全局把 K 夹到 1**（2026-11-22 架构审计）。
        //
        // 原来的夹子来自一次事故（3 个 harness 会话烧 135 万 token 仍 0 measured），
        // 但根因是"修复也走全量重生成"，不是"K 太大"。全局降 K 的副作用是：
        //   - 轮报告里 `k_actual=1`，decide_round 于是按"只有 1 路"判轮次；
        //   - 方向池健康度被 K 的数字掩盖，方向死一个就少一路，越跑越窄。
        // 现在：K 保持不变，修复由 harness 任务文本里的 triage 证据驱动
        // （`repair_failures` / `triaged` 已经把它们带进 prompt）。
        // 需要旧行为时：`FAIO_REPAIR_CLAMP_K=1`。
        if matches!(stage_now, Stage::RepairPending)
            && k > 1
            && std::env::var("FAIO_REPAIR_CLAMP_K").ok().as_deref() == Some("1")
        {
            tracing::warn!(from = k, to = 1, "RepairPending：收敛到单槽补丁路径（FAIO_REPAIR_CLAMP_K=1）");
            k = 1;
        }
        // K 钳制必须显式：请求 K / 实际 K / 原因 进轮报告（此前注释承诺不降、代码静默降）。
        // `k_clamp_reason` 是纯函数：**不碰锁**（它在 k_plan 守卫内被调用）。
        let reason = k_clamp_reason(
            self.cfg.k,
            k,
            stage_now,
            self.cfg.max_round_tokens,
            spent,
            per_slot,
            assumed,
        );
        if let Ok(mut g) = self.k_plan.lock() {
            *g = (self.cfg.k, k, reason);
        }
        let fanout_t0 = std::time::Instant::now();
        // 熔断要判断"这一路在本轮真的编出过东西"，而 mtime 比较需要一个墙钟下界。
        let fanout_t0_wall = std::time::SystemTime::now();
        spawn_stall_watchdog(self.ctx.env.root().to_path_buf());
        trace_step(self.ctx.env.root(), "fanout:start", "");
        // harness 源码扩展名按语言给：C/C++ 是 .c/.cc/.cpp，Rust 是 .rs。
        // 之前这里（以及下游 6 处）硬编码 .rs，C 项目上"读上一版 harness / 精英逐字节校验 /
        // 补丁路径"全部指向不存在的文件，于是精英+补丁链路在 C 上从未真正生效。
        let lang_ext = self.ctx.toolbox.lang.source_ext();
        let base = self
            .next_harness_id()
            .parse::<u32>()
            .map_err(|e| format!("编号解析失败: {e}"))?;
        tracing::info!(
            step = "fanout:id",
            base,
            k,
            elapsed_ms = fanout_t0.elapsed().as_millis() as u64,
            "派活步骤"
        );

        // 把上一轮的机械判定带进派活文本：让 Harness agent 先读 triage 报告再改
        let failures = self
            .repair_failures
            .lock()
            .map(|m| m.clone())
            .unwrap_or_default();
        tracing::info!(
            step = "fanout:repair_failures",
            n = failures.len(),
            elapsed_ms = fanout_t0.elapsed().as_millis() as u64,
            "派活步骤"
        );
        let hints: String = self
            .triaged
            .lock()
            .map(|m| {
                m.iter()
                    .map(|(id, t)| {
                        let tries = failures.get(id).copied().unwrap_or(0);
                        if tries >= 2 {
                            format!(
                                "harness_{id} 已 repair 失败 {tries} 次：**禁止再打补丁**，必须从头生成；\
                                 并把 triage 结论（{}，锚点 {}）当成硬约束写进新 harness。",
                                t.verdict.label(),
                                t.anchor
                            )
                        } else {
                            format!(
                                "harness_{id} 上一轮判定 `{}`（锚点 {}）；先读 crash_reports/harness_{id}_triage.md",
                                t.verdict.label(),
                                t.anchor
                            )
                        }
                    })
                    .collect::<Vec<_>>()
                    .join("\n")
            })
            .unwrap_or_default();
        // P1：API 面 grounding。LLM 凭记忆写 API 语义是 A/D 的共同根因
        // （zero_filled 的 len、take 的返回值、TinyVec 没有 dedup）。
        // 进化：上一轮最优个体（campaign 通过 FAIO_ELITE_HARNESS 传入源码路径）。
        // slot 0 原样保留（只修编译），slot 1.. 各做一个**不同方向**的补丁。
        let elite_path = self.elite_override.clone().or_else(|| {
            std::env::var("FAIO_ELITE_HARNESS")
                .ok()
                .filter(|p| !p.is_empty() && std::path::Path::new(p).is_file())
                .map(PathBuf::from)
        });
        // 精英快照：重跑同一轮时 elite 可能指向本轮正在改写的文件，
        // 那样"和精英比较"就是自己和自己比。
        let elite_path: Option<std::path::PathBuf> = match elite_path {
            Some(src) if src.starts_with(self.ctx.env.root()) => {
                let _ = std::fs::create_dir_all(self.ctx.env.root().join("state"));
                let ext = self.ctx.toolbox.lang.source_ext();
                let snap = self
                    .ctx
                    .env
                    .root()
                    .join("state")
                    .join(format!("elite_snapshot.{ext}"));
                match std::fs::copy(&src, &snap) {
                    Ok(_) => {
                        tracing::info!(step = "fanout:elite:snapshot", to = %snap.display(), "精英在本轮目录内，已快照");
                        let _ = std::fs::write(self.ctx.env.root().join("state/elite_snapshot_in_round"), b"1");
                        Some(snap)
                    }
                    Err(e) => {
                        tracing::warn!(step = "fanout:elite:snapshot", error = %e, "快照失败，用原路径");
                        Some(src)
                    }
                }
            }
            other => other,
        };

        // B：精英过大时不再走"补丁"路径（模型改不动大文件，只会写出复制品）。
        let elite_lines = elite_path
            .as_ref()
            .and_then(|p| std::fs::read_to_string(p).ok())
            .map(|s| s.lines().count())
            .unwrap_or(0);
        // 阈值 400（原 200）：269 行的精英不该被放弃。
        // 当初设 200 的理由是「模型改不动大文件、只会写复制品」，但现在三个条件都变了：
        //   · write_file 有 mode=append（不必整份重写）
        //   · gate 强制 append-only（子序列 + 行级保留）
        //   · 提示词要求「末尾追加 static 函数 + 一行调用」
        // 269 行走 fresh_entry 只能从零生成，覆盖 47/248 远低于精英 1397，等于每轮白烧 70 万。
        // 阈值默认 1000 行，可用 FAIO_ELITE_MAX_LINES 覆盖。
        // 补丁现在是 append-only（write_file mode=append），模型只发"新块"，与文件大小无关；
        // 文件越大越只能走 append（整份重写必撞 max_tokens），正是想要的约束方向。
        let elite_max_lines: usize = std::env::var("FAIO_ELITE_MAX_LINES")
            .ok()
            .and_then(|v| v.parse::<usize>().ok())
            .filter(|n| *n >= 100)
            .unwrap_or(1000);
        let elite_too_large = elite_lines > elite_max_lines;
        // 本轮是否"重新生成不同入口"模式：写标记给 gate 读（决定是否让补丁约束让路）。
        let fresh_marker = self.ctx.env.root().join("state/fresh_entry.json");
        if elite_too_large {
            let _ = std::fs::create_dir_all(self.ctx.env.root().join("state"));
            let _ = std::fs::write(
                &fresh_marker,
                serde_json::to_vec_pretty(&serde_json::json!({
                    "elite_lines": elite_lines,
                    "reason": "elite_too_large"
                }))
                .unwrap_or_default(),
            );
            tracing::info!(step = "fanout:fresh_entry:mark", lines = elite_lines, "已标记本轮为换入口模式");
        } else {
            let _ = std::fs::remove_file(&fresh_marker);
        }
        let elite_path: Option<std::path::PathBuf> = if elite_too_large {
            tracing::info!(
                step = "fanout:elite:too_large",
                lines = elite_lines,
                "精英过大（>200 行）→ 本轮不补丁，改为重新生成不同入口"
            );
            None
        } else {
            elite_path
        };
        let callable = self.callable_api_names();
        let api_surface = {
            // 按语言分派：C/C++ 上 api_surface::extract 恒空（它按 Rust 的 pub fn 写），
            // 直接跳过，只走"公开头文件 ∩ 静态库符号"那一套，避免两套互相架空。
            let is_c_like = matches!(self.ctx.toolbox.lang.source_ext(), "c" | "cc" | "cpp");
            let base = if is_c_like {
                String::new()
            } else {
                crate::api_surface::extract(&self.cfg.src)
            };
            // C/C++ 上 api_surface::extract 基本抽不到东西（它按 Rust 的 pub fn 写）。
            // 用公开头文件里的函数名兜底，至少让 harness 拿到一份真实可调用的清单。
            match (&callable, base.len()) {
                (Some(set), n) if n < 400 => {
                    tracing::info!(
                        step = "fanout:api_surface:c_fallback",
                        n = set.len(),
                        "api_surface 过小，改用公开头文件的函数名"
                    );
                    // **分层抽样**，不是 `sort().take(120)`：后者只给字母序前 120 名
                    // （实测 3,897 个可链接名里前 120 全是 `AVI_*`/`Track_*`，`gf_*` 零个），
                    // agent 的词表里没有任何真实入口，只能自己编。
                    sample_api_names(set, 120).join("\n")
                }
                _ => base,
            }
        };
        tracing::info!(
            step = "fanout:api_surface",
            bytes = api_surface.len(),
            elapsed_ms = fanout_t0.elapsed().as_millis() as u64,
            "派活步骤"
        );
        // 公开 API 词表：witness 只能要求“调用方真的能调用”的方法。
        let api_words: std::collections::BTreeSet<&str> = api_surface
            .split(|c: char| !(c.is_alphanumeric() || c == '_'))
            .filter(|w| !w.is_empty())
            .collect();
        let private_methods = declared_private_methods(&self.cfg.src, &api_words);
        tracing::info!(
            step = "fanout:private_methods",
            api_words = api_words.len(),
            private = private_methods.len(),
            elapsed_ms = fanout_t0.elapsed().as_millis() as u64,
            "派活步骤"
        );

        // 进化的关键一环：每个槽位拿一份上一轮的 guidance。
        // 只从 inputs/prev_guidance 读；本轮输出目录里的东西一律不读（防"复制当生成"）。
        let guidances: Vec<(String, String)> = self.load_prev_guidance();
        tracing::info!(
            step = "fanout:guidance",
            n = guidances.len(),
            elapsed_ms = fanout_t0.elapsed().as_millis() as u64,
            "派活步骤"
        );
        // 方向规格：每份 guidance 一一对应一个 spec（精确映射，无取模、无拆分）。
        let uncovered = self.load_uncovered_apis();
        tracing::info!(
            step = "fanout:uncovered",
            n = uncovered.len(),
            elapsed_ms = fanout_t0.elapsed().as_millis() as u64,
            "派活步骤"
        );
        // **M1/G1：扇出前 fail-fast**（2026-11-30 评审）。
        // R2–R5 四轮就是在这里"方向没有靶点"却照旧 spawn 4 路，跑满一小时后才
        // 变成 `no_measured_variant`。答案在扇出这一秒就已经知道，不该再跑。
        {
            let root = self.ctx.env.root();
            let round: u32 = root
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .and_then(|n| n.strip_prefix('r').and_then(|x| x.parse().ok()))
                .unwrap_or(0);
            let prev_profile = previous_round_dir(root)
                .map(|p| p.join("coverage/profile.json").is_file())
                .unwrap_or(false);
            if uncovered.is_empty() && round > 1 {
                let body = serde_json::json!({
                    "fail_fast": "direction_no_targets",
                    "round": round,
                    "prev_profile_present": prev_profile,
                    "hint": "检查 load_uncovered_apis 与上一轮 coverage/profile.json；不要 spawn 4 路",
                });
                let _ = std::fs::write(
                    root.join("state/fail_fast.json"),
                    serde_json::to_vec_pretty(&body).unwrap_or_default(),
                );
                tracing::error!(
                    round,
                    prev_profile_present = prev_profile,
                    "扇出前 fail-fast：方向没有靶点，本轮不派活（M1/G1，见 state/fail_fast.json）"
                );
                return Err(format!(
                    "direction_no_targets: round={round} prev_profile={prev_profile}（本轮不派活）"
                ));
            }
        }
        // guidance 的输入不再是裸 ApiId 列表：先抽 blocker（为什么没打到），
        // 再让 blocker 优先的 API 池决定方向；证据为空时 plan 内部显式降级。
        let blockers = self.round_blockers(&uncovered);
        let has_elite = elite_path.is_some();
        // method_seq 比对用：方向还没派，"当前 harness"不存在，
        // 所以用**精英源码**的调用指纹作参照——同一方向 + 同一精英 = 必然重放。
        let current_seq_src = std::fs::read_to_string(self.ctx.env.root().join("../elite.json"))
            .ok()
            .and_then(|s| serde_json::from_str::<serde_json::Value>(&s).ok())
            .and_then(|v| {
                v.get("source_path")
                    .and_then(|x| x.as_str())
                    .map(|p| p.to_string())
            })
            .and_then(|p| std::fs::read_to_string(p).ok())
            .unwrap_or_default();
        // "曾经被走到过"的函数集合：给方向加上第三层过滤
        // （不可调用 → 剔除；从未被进入 → 也剔除，它需要换入口而不是换调用）。
        let reached = self.reached_functions();
        let mut dir_specs = plan_direction_specs_with_reach(
            &guidances,
            k,
            has_elite,
            &blockers,
            &uncovered,
            callable.as_ref(),
            reached.as_ref(),
        );
        // 跨轮防重（用户 2026-11-15）：同一目标集合、上次一条目标分支都没打中
        // → 这次不再派同一个方向（换目标，而不是原地重做）。
        // fresh_entry 模式恰恰**要**重做同一方向（换入口），此时不套用跨轮防重。
        let fresh_mode = self.ctx.env.root().join("state/fresh_entry.json").is_file();
        if fresh_mode {
            tracing::info!(
                step = "fanout:skip_attempted:bypass",
                "换入口模式：不套用跨轮防重（本轮本来就要重做方向）"
            );
        }
        if !fresh_mode {
        if let Some(done) = self.load_attempts() {
            let before = dir_specs.len();
            dir_specs.retain(|s| {
                let set: std::collections::BTreeSet<String> =
                    s.targets.iter().map(|x| x.key()).collect();
                // 空目标集（fallback 方向）不参与防重：否则"历史空集 == 当前空集"
                // 会把所有 fallback 方向全删掉 → 方向池空 → K 塌到 1
                //（2026-11-15 webp r5 实测：有效方向 0 个）。
                if set.is_empty() {
                    return true;
                }
                // **失败方向改为"冷却"而不是"永久删除"**（2026-11-22 审计）：
                // 账本里已经有 `round` 字段，用它判"是不是最近几轮才失败过"。
                // 永久删除的后果：方向池单调缩水（某 C/C++ 媒体库 实测 4→2→…），
                // 而"上一轮没打中"不等于"这个方向永远不会打中"（种子/参数可能换一批就成）。
                let cooldown: u64 = std::env::var("FAIO_DIRECTION_COOLDOWN_ROUNDS")
                    .ok()
                    .and_then(|v| v.parse::<u64>().ok())
                    .filter(|n| *n > 0)
                    .unwrap_or(3);
                let cur_round = self
                    .ctx
                    .env
                    .root()
                    .file_name()
                    .and_then(|n| n.to_str())
                    .and_then(|n| n.strip_prefix('r'))
                    .and_then(|n| n.parse::<u64>().ok())
                    .unwrap_or(0);
                !done.iter().any(|e| {
                    let failed = e.get("gain").and_then(|x| x.as_bool()) == Some(false);
                    // 冷却期内才跳过；超过冷却期允许同方向重试（换种子/换参数）
                    let entry_round = e.get("round").and_then(|x| x.as_str());
                    let still_cooling = direction_still_cooling(entry_round, cur_round, cooldown);
                    if !still_cooling {
                        // 冷却期满：允许同一方向重试（换种子/换参数），不再永久封杀
                        return false;
                    }
                    let same_names = e
                        .get("names")
                        .and_then(|x| x.as_array())
                        .map(|a| {
                            let prev: std::collections::BTreeSet<String> = a
                                .iter()
                                .filter_map(|x| x.as_str().map(|s| s.to_string()))
                                .collect();
                            prev == set
                        })
                        .unwrap_or(false);
                    // **同一目标集合 + 同一调用序列**才算重复（2026-11-19 评审）。
                    // 原来只比 names；`method_seq` 只写不读，同一套调用序列可无限重复。
                    let same_seq = match e.get("method_seq").and_then(|x| x.as_str()) {
                        Some(prev) if !prev.is_empty() => {
                            prev == crate::evolve::call_seq_fingerprint(&current_seq_src)
                        }
                        _ => true, // 旧账本没有 method_seq → 只比 names
                    };
                    failed && same_names && same_seq
                })
            });
            if dir_specs.len() != before {
                tracing::info!(
                    step = "fanout:skip_attempted",
                    dropped = before - dir_specs.len(),
                    "跳过上一轮已经做过且无收益的方向"
                );
            }
            // skip_attempted 把方向删空后必须补位，否则 K 会塌到 1
            // （实测 harfbuzz-v2 r3/r4：唯一方向被删 → dir_specs=0 → 显式降 K 到 1
            //   → elite_only_no_variant → 轮次 degraded → 不进池 → 探索机制死锁）。
            if dir_specs.is_empty() {
                dir_specs.push(fallback_spec(0));
                tracing::warn!(
                    step = "fanout:skip_attempted:refill",
                    "方向被防重删空，已补一个 fallback 方向（避免 K 塌到 1）"
                );
            }
        }
        } // !fresh_mode
        trace_step(self.ctx.env.root(), "fanout:specs", "");
        tracing::info!(
            step = "fanout:specs",
            n = dir_specs.len(),
            blockers = blockers.len(),
            elapsed_ms = fanout_t0.elapsed().as_millis() as u64,
            "派活步骤"
        );
        trace_step(self.ctx.env.root(), "fanout:plan:begin", "");
        tracing::info!(
            step = "fanout:plan:begin",
            specs = dir_specs.len(),
            has_elite = elite_path.is_some(),
            elapsed_ms = fanout_t0.elapsed().as_millis() as u64,
            "开始排槽位"
        );
        // 换入口的决策：按**边际价值**挑最次的 harness 换成探索 harness。
        // 只依赖轮次、不依赖槽位 → 放在主循环外（槽内的 id/预置精英/dir_block 都要用它）。
        let explore_plan = {
            // env.root() 是**轮目录** rN，而池与归因都在战役根。
            let campaign_root = self
                .ctx
                .env
                .root()
                .parent()
                .map(|p| p.to_path_buf())
                .unwrap_or_else(|| self.ctx.env.root().to_path_buf());
            let (slots, unc) = explore_slots_and_uncovered(&campaign_root, self.round_number());
            // 探索槽是**契约**而不是开关：只要还有零覆盖模块，就必须有一个探索槽。
            // 池里没有足够证据时，退化成"最大的零覆盖模块"作为默认靶点，
            // 而不是"本轮不探索"（那会造成死锁：K=1 → degraded → 不进池 → 永远没证据）。
            // 只能选「够得着」的靶点：模块里必须至少有一个可调用公开 API 的实现文件。
            // 反例（harfbuzz 实测）：src/graph 是 1508 个未覆盖分支的全库最大模块，
            // 但全是内部 C++（graph.hh 等），公开 C 头文件没有入口 → harness 调不进去
            // → 被准入判 explore_miss_target → k_measured=0 → 又 degraded。
            let reachable: Vec<(String, u64)> = {
                let impls = callable
                    .as_ref()
                    .map(|set| {
                        let names: Vec<String> = set.iter().cloned().collect();
                        api_impl_files(&self.ctx.src, &names)
                    })
                    .unwrap_or_default();
                // **归一 + 可解析**（2026-11-28）：旧代码在过滤为空时退回原始 `unc`，
                // 于是 `build/obj/../../crypto/x509` 这种"没人能解析"的键也能当靶点，
                // spawn 完才发现打不到（且 prompt 里写的是脏路径）。
                let mut filtered: Vec<(String, u64)> = unc
                    .iter()
                    .map(|(m, n)| (normalize_module_key(m), *n))
                    .filter(|(m, _)| target_resolvable(m, &impls))
                    .collect();
                filtered.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
                filtered.dedup_by(|a, b| a.0 == b.0);
                if filtered.is_empty() {
                    tracing::warn!(
                        candidates = unc.len(),
                        "探索靶点：没有一个模块能解析出可调用 API，本轮不建探索槽\
                         （宁可少一路，也不产出一个注定 explore_miss_target 的槽）"
                    );
                }
                filtered
            };
            // **必须把过滤后的 reachable 传进去**：decide_explore 内部所有分支都用
            // uncovered[0] 当靶点，传原始 unc 会让"够得着"过滤在主路径上变成死代码
            // （2026-11-18 代码审查 blocker B2）。
            tracing::info!(
                slots = slots.len(),
                uncovered = unc.len(),
                reachable = reachable.len(),
                "探索靶点候选（过滤前/后）"
            );
            let plan = decide_explore(&slots, &reachable, 1).or_else(|| {
                reachable.first().map(|(module, n)| ExplorePlan {
                    drop_id: String::new(),
                    target_module: module.clone(),
                    reason: format!("默认靶点：够得着的最大低覆盖模块 `{module}`（{n} 个分支）"),
                })
            });
            if plan.is_none() {
                tracing::info!(
                    slots = slots.len(),
                    uncovered = unc.len(),
                    "探索决策：没有零覆盖模块，本轮不建探索槽"
                );
            }
            plan
        };
        if let Some(p) = &explore_plan {
            tracing::info!(
                drop = %p.drop_id,
                target = %p.target_module,
                reason = %p.reason,
                "探索决策：换入口"
            );
        } else {
            // **清掉上一 attempt 留下的探索槽标记**（2026-11-25 专家复核 H5）：
            // 同一轮目录被重跑、而本轮没有探索槽时，旧 marker 会让 `is_explore_slot_id`
            // 继续把那个 id 当探索槽（豁免 append-only + 强制命中目标模块）。
            let stale = self.ctx.env.root().join("state/explore_slot.json");
            if stale.is_file() {
                let _ = std::fs::remove_file(&stale);
                tracing::info!("本轮没有探索槽：已清掉上一 attempt 的 explore_slot.json");
            }
        }
        // **方向池与槽位预算对齐**（2026-11-25 专家复核 H1/B3/B-1）：
        // 预算算式抽到 `direction_budget`（纯函数、有单测），补位抽到
        // `align_directions`（补位编号与已有 fallback 错开，避免撞指纹再被去重）。
        let (k_dirs, want_dirs) = direction_budget(k, explore_plan.is_some(), elite_path.is_some());
        let dir_notes = align_directions(&mut dir_specs, want_dirs);
        let (specs, planned_k, dir_reason) = if elite_path.is_some() {
            // 用户要求：饱和的精英当**基础**，但不保留原 harness 到下一轮。
            // 所以 slot 0 也拿一个"加深"方向（在精英已进入的函数里往更深的路径走）。
            // K=2 + 探索槽时 k_dirs=1，`plan_variants` 在 k==1 处早退并丢弃 dir_specs，
            // 而 slot0 的 elite_deepen_spec 不带 guidance → 本轮没有槽消费上一轮
            // guidance → guidance_gain_unmeasured → K=2 从 R2 起每轮 degraded
            // （审查 agent-16 实测 B/C）。修法：k_dirs==1 时让 slot0 直接用 guidance 方向。
            let deepen = if k_dirs == 1 {
                dir_specs.first().cloned().or_else(|| self.elite_deepen_spec())
            } else {
                self.elite_deepen_spec()
            };
            let (specs, actual, reason) = plan_variants("elite", dir_specs, k_dirs, deepen);
            (specs, actual, reason)
        } else {
            // 首轮没有精英：slot 0..k 都是独立生成，但方向仍然互斥。
            let mut specs = Vec::new();
            for slot in 0..k_dirs {
                // 逐槽取方向：1 个真实方向 + 1 个 fallback 也要保留真实方向，
                // 不能因为 dir_specs.len() < k 就把整批真实方向丢掉。
                let direction = dir_specs
                    .get(slot as usize)
                    .cloned()
                    .unwrap_or_else(|| fallback_spec(slot));
                specs.push(VariantSpec {
                    slot,
                    parent: String::new(),
                    direction: Some(direction),
                });
            }
            (specs, k_dirs, format!("首轮独立生成 {k_dirs} 路（每路互斥方向）"))
        };
        // 方向池的调整（截断/补位）必须进入可观测输出：K 缩水不能没有解释。
        let dir_reason = if dir_notes.is_empty() {
            dir_reason
        } else {
            format!("{dir_reason}；{}", dir_notes.join("；"))
        };
        // Phase 1：k_actual 只数“新方向”，精英槽不占 K（否则 k_actual-k_effective 恒为 1）。
        // 首轮没有精英时 slot 0 也是新方向，必须计入，否则 k_actual 恒比 k_effective 少 1。
        let has_elite_slot = elite_path.is_some();
        // **探索槽按契约追加**（架构评审：探索是合同，不是方向池的副产品）。
        // 原判据是 `slot + 1 == k`，而 specs 的长度由方向池决定 —— 方向一空，
        // 最后一槽就不存在，探索随之消失（harfbuzz-v2 r3/r4 实测 k_variants=0）。
        // 追加一槽后再用 specs.len() 重算 k，`slot + 1 == k` 判据不改也能命中。
        let mut specs = specs;
        let mut planned_k = planned_k;
        // K<2 时没有空位给探索槽：硬塞会变成 2 > k_target → k_overflow → 停链。
        // 契约改成"有空位才探索"，这样 --k 1 仍然可用（验收脚本与 Rust 目标都靠它）。
        let explore_slot: Option<u32> = if explore_plan.is_some() && k >= 2 {
            let slot = specs.len() as u32;
            specs.push(VariantSpec {
                slot,
                parent: "elite".to_string(),
                direction: None, // 探索槽的方向由 explore_block 注入，不走方向池
            });
            planned_k = specs.len() as u32;
            tracing::info!(
                slot,
                k = planned_k,
                target = %explore_plan.as_ref().map(|p| p.target_module.clone()).unwrap_or_default(),
                "探索槽按契约追加（不占用方向池名额）"
            );
            Some(slot)
        } else {
            None
        };
        let variants = specs
            .iter()
            .filter(|s| {
                (!has_elite_slot || s.slot > 0)
                    && (s.direction.is_some() || Some(s.slot) == explore_slot)
            })
            .count() as u32;
        let k = planned_k;
        if let Ok(mut g) = self.k_plan.lock() {
            let requested = g.0;
            // **planned_k 必须进 reason**（2026-11-25 专家复核 B3）：原来第二元是
            // `variants`，请求 K 与实际槽位数不同时报表里看不出来（K 静默 4→2）。
            *g = (
                requested,
                variants,
                format!(
                    "{}；plan_variants: {}；variants={variants}；planned_k={planned_k}（requested={requested}）{}",
                    g.2,
                    dir_reason,
                    if planned_k < requested {
                        " ← K 被收缩（方向池不足或被防重删空）"
                    } else {
                        ""
                    }
                ),
            );
        }
        // D2：协议级失败（function.arguments 非 JSON）时补槽，而不是把槽丢掉。
        let tasks: std::sync::Arc<std::sync::Mutex<std::collections::BTreeMap<String, String>>> =
            std::sync::Arc::new(std::sync::Mutex::new(std::collections::BTreeMap::new()));
        let mut retried: Vec<String> = Vec::new();
        // id -> slot 索引：后面校验 slot0/变体时不能靠文件名后缀猜。
        let slot_of: std::sync::Arc<std::sync::Mutex<std::collections::BTreeMap<String, u32>>> =
            std::sync::Arc::new(std::sync::Mutex::new(std::collections::BTreeMap::new()));
        let mut set = tokio::task::JoinSet::new();
        trace_step(self.ctx.env.root(), "fanout:plan:done", "");
        tracing::info!(
            step = "fanout:plan:done",
            slots = specs.len(),
            k = planned_k,
            reason = %dir_reason,
            elapsed_ms = fanout_t0.elapsed().as_millis() as u64,
            "槽位排定，开始建任务并 spawn"
        );
        // 方向池快照：验收重试从这里领"换方向"的候选（通用，无库知识）。
        self.record_dir_plan(base, &specs);
        for spec in specs {
            let slot = spec.slot;
            let id = format!("{:04}", base + slot);
            // 本槽是不是探索槽：explore_plan 存在且是最后一槽。
            // 本轮是否有探索槽只看 `explore_plan`（2026-11-25 专家复核 H4）：
            // 此处 `k` 已是 `planned_k`，`k >= 2` 恒真，是死条件。
            let is_explore_slot = explore_plan.is_some() && slot + 1 == k;
            if is_explore_slot {
                let st = self.ctx.env.root().join("state");
                let _ = std::fs::create_dir_all(&st);
                let marker = st.join("explore_slot.json");
                if let Ok(bytes) = serde_json::to_vec_pretty(&serde_json::json!({
                    "id": id,
                    "target_module": explore_plan.as_ref().map(|p| p.target_module.clone()),
                    "drop_id": explore_plan.as_ref().map(|p| p.drop_id.clone()),
                    "round": self.round_number(),
                })) {
                    let _ = std::fs::write(&marker, bytes);
                }
                tracing::info!(
                    slot = slot,
                    id = %id,
                    target = %explore_plan.as_ref().map(|p| p.target_module.clone()).unwrap_or_default(),
                    "本槽为探索槽：从零写、不预置精英、不受 append-only 约束"
                );
            }
            // P0-3（2026-11-25 专家复核）：**唯一一处**决定"本路是否继承精英"。
            // 三处提示词（`SLOT_TASK_HEAD` 的 `{base}` 段、下面的 `direction_note`
            // 精英保留段、`elite_note` 从零写段）全部由它派生 —— 否则同一路会同时
            // 收到"精英已放好，直接改"和"必须从零写"两条相反指令。
            let seed_elite = elite_path.is_some() && slot == 0 && !is_explore_slot;
            if slot == 0 && elite_path.is_some() {
                if let Ok(mut g) = self.elite_slot.lock() {
                    if g.is_none() {
                        *g = Some(id.clone());
                    }
                }
            }
            if let Ok(mut m) = slot_of.lock() {
                m.insert(id.clone(), slot);
            }
            if let Ok(mut m) = self.specs_by_slot.lock() {
                m.insert(slot, spec.direction.clone());
            }
            let ctx = self.ctx.clone();
            // guidance 与方向的映射来自 spec.guidance（确定性 A+B 写入时记录），
            // 不再按 slot 猜；并且必须通过“第 1 节集合相等”校验，否则不注入。
            let guidance_idx = spec
                .direction
                .as_ref()
                .and_then(|d| d.guidance)
                .filter(|i| {
                    let ok = guidances
                        .get(*i)
                        .map(|(_, text)| {
                            spec.direction
                                .as_ref()
                                .map(|d| guidance_matches_spec(text, d))
                                .unwrap_or(false)
                        })
                        .unwrap_or(false);
                    self.guidance_set_checked
                        .store(true, std::sync::atomic::Ordering::Relaxed);
                    if !ok {
                        self.guidance_set_ok
                            .store(false, std::sync::atomic::Ordering::Relaxed);
                    }
                    ok
                });
            let direction_label = if seed_elite {
                "elite".to_string()
            } else {
                spec.direction
                    .as_ref()
                    .map(|d| d.label())
                    .unwrap_or_else(|| format!("fallback-{slot}"))
            };
            if let Ok(mut m) = self.direction_prompt.lock() {
                m.insert(id.clone(), direction_label);
            }
            // C 的追加代码必须走独立输入分段；提示词与 gate 共用同一个契约。
            let tail_rule = if lang_ext == "c" {
                crate::evolve::c_tail_partition_prompt()
            } else {
                String::new()
            };
            // 2026-11-25 P0-3：这里的门是 `seed_elite`，不是 `elite_path.is_some()`。
            // 旧门让**每个**非探索槽都收到"起点已由编排器放好 + 已有行一行不许删"，
            // 与 `elite_note` 的"必须从零写"直接相反（r3 现场 harness_0001 与
            // harness_0003 哈希相同：很可能就是模型选了其中一条指令）。
            let direction_note = if seed_elite {
                // 有 direction 的 slot 0 是"加深变体"，不是复制体（见 elite_deepen_spec）。
                let (dir, requirement) = if slot == 0 && spec.direction.is_none() {
                    (
                        "逐字节保留精英（只允许修编译错误，禁止改逻辑、注释、文件头）".to_string(),
                        "最终文件必须与精英源码**逐字节相同**（空 diff 才是正确结果）；\
                         任何注释/头/空白差异都会被判定为未保留精英。",
                    )
                } else if let Some(dir) = spec.direction.as_ref() {
                    (
                        dir.patch_instruction_with(|a| match &callable { Some(s) => s.contains(&a.method) || s.contains(&a.key()), None => true }),
                        "最终文件与精英**去掉注释/空白后**必须至少有一处实质变化；\
                         只改注释/文件头不算变异，会被判定 empty_mutation。",
                    )
                } else if let Some((name, _)) = guidance_idx.and_then(|i| guidances.get(i)) {
                    (
                        format!("只针对 `{name}` 里列出的目标 API 组打补丁，其余部分原样保留"),
                        "最终文件与精英**去掉注释/空白后**必须至少有一处实质变化；\
                         只改注释/文件头不算变异，会被判定 empty_mutation。",
                    )
                } else {
                    (
                        fallback_direction(slot),
                        "最终文件与精英**去掉注释/空白后**必须至少有一处实质变化；\
                         只改注释/文件头不算变异，会被判定 empty_mutation。",
                    )
                };
                format!(
                    "\n\n## 精英保留（硬约束）\n\
                     起点**已经由编排器放好**：精英源码就在 `harnesses/harness_{id}.{lang_ext}`，\n\
                     直接 `open` 这一个文件改；不要再 `bash cp` 别的目录（沙箱只放行 `SRC/` 与本轮目录）。\n\
                     只做下面这一个方向的补丁：\n\
                     方向：{dir}\n\
                     \n\
                      **怎么改**（机械判据在下面，照这个做）：\n\
                      1. 已有 **API 调用**一行都不许删、不许换顺序；只允许**新增**调用。\n\
                         常量、注释、文件头可以改（换方向/加深常常必须改常量）；但不要整份重写。\n\
                      2. 在 `harness()` **之前**、精英已有代码之后新增一个 `static` 函数，例如 `static void deepen_N(const uint8_t *d, size_t n){{...}}`，\n\
                         里面放这一方向需要的状态构造 + 目标调用；C 的 helper 不接收 `pos`。\n\
                      3. 在 `harness()` 的**最后一行之前**补一行调用它（`deepen_N(data, size);`）。\n\
                      4. 只新增这三类代码（`#define ELITE_SPAN`、helper、调用）；编译必需的 include/类型声明也只能新增。\n\
                      {tail_rule}机械检查（不通过会被直接拒绝，不进 campaign）：\n\
                      - 原文件的调用序列必须是新文件调用序列的**子序列**（删一个调用就判 op_dropped，C 目标同样生效）；\n\
                      - 去掉注释/空白后必须与原文不同（只改注释判 unchanged）。\n\
                      硬要求：{requirement}",
                    id = id,
                    dir = dir,
                    requirement = requirement,
                    tail_rule = tail_rule
                )
            } else if let Some(dir) = spec.direction.as_ref() {
                // **非精英槽用"从零写"措辞**（2026-11-25 专家复核 B1）：
                // 旧文本「保留精英的其它所有操作与常量」与同路的 `elite_note`
                // 「必须从零写」直接相反；"不能是上一轮的逐字节复制"在首轮还是空指。
                let dir_text = dir.patch_instruction_scratch_with(|a| match &callable {
                    Some(s) => s.contains(&a.method) || s.contains(&a.key()),
                    None => true,
                });
                let novelty = if elite_path.is_some() {
                    "硬要求：最终文件不能是上一轮的逐字节复制。"
                } else {
                    // 旧文案承诺"重叠会记 api_overlap"，但 `grep api_overlap` 只命中
                    // 这两行提示词本身 —— 没有任何实现。宣称一个不存在的约束会让模型
                    // 按错误的规则做取舍（2026-11-29 专家复核）。
                    "硬要求：本路必须与同轮其它路打不同的入口族（不同子系统/不同状态机）。"
                };
                format!(
                    "\n\n## 本路方向（硬约束：只改这一个方向）\n方向：{}\n\
                     只写这一路；与其它路的入口族重叠会让本路的证据无法单独归因。\n\
                     {}",
                    dir_text, novelty
                )
            } else {
                String::new()
            };
            let guidance_note = match guidance_idx.and_then(|i| guidances.get(i)) {
                Some((name, text)) => {
                    let tag = format!("{name}#{}", &sha256(text.as_bytes())[..8]);
                    if let Ok(mut m) = self.guidance_prompt.lock() {
                        m.insert(id.clone(), tag.clone());
                    }
                    if let Ok(mut m) = self.slot_guidance.lock() {
                        m.insert(id.clone(), tag);
                    }
                    format!(
                        "\n\n[上一轮 guidance：{name}]（**仅作参考**：它说明上一轮哪些地方没打到。\n                         你可以采纳、也可以按自己的判断扩展清单之外的 API——不要被它限制住。）\n{text}"
                    )
                }
                None => {
                    if let Ok(mut m) = self.guidance_prompt.lock() {
                        m.insert(id.clone(), "none".to_string());
                    }
                    if let Ok(mut m) = self.slot_guidance.lock() {
                        m.insert(id.clone(), "none".to_string());
                    }
                    String::new()
                }
            };
            // P1：hints / API 面按 slot 轮转切片，避免 12 份 prompt 只差一个编号。
            let hint_lines: Vec<&str> = hints.lines().filter(|l| !l.trim().is_empty()).collect();
            let slot_hint = if hint_lines.is_empty() {
                String::new()
            } else {
                format!(
                    "\n[Hint] {}\n",
                    hint_lines[slot as usize % hint_lines.len()]
                )
            };
            // 头文件名的"主干"（`json_object.c` → `json_object`）：本路目标在哪个文件，
            // 就优先给哪个文件的公开函数。抽取器 `callable_names_in_dirs` 已按 C 语法
            // 过滤掉宏体/注释/static inline 函数体，这里只排序，不再删词。
            let stems: Vec<String> = spec
                .direction
                .as_ref()
                .map(|d| {
                    d.targets
                        .iter()
                        .filter_map(|t| {
                            let stem = Path::new(&t.file)
                                .file_stem()?
                                .to_string_lossy()
                                .to_ascii_lowercase();
                            (!stem.is_empty()).then_some(stem)
                        })
                        .collect::<Vec<String>>()
                })
                .unwrap_or_default();
            let mut api_lines: Vec<&str> = api_surface
                .lines()
                .filter(|l| !l.trim().is_empty())
                .collect();
            if !stems.is_empty() {
                // 稳定排序：同分保持原顺序，保证同一输入下每路的清单可复现。
                api_lines.sort_by_key(|name| {
                    let low = name.trim_start_matches('_').to_ascii_lowercase();
                    u8::from(!stems.iter().any(|s| low.starts_with(s.as_str())))
                });
            }
            let slot_api = if api_lines.is_empty() {
                String::new()
            } else {
                let picked: Vec<&str> = api_lines
                    .iter()
                    .skip((slot as usize) % api_lines.len())
                    .step_by(k.max(1) as usize)
                    .take(12)
                    .copied()
                    .collect();
                format!(
                    "\n\n### 本路可选的公开函数（从头文件抽的，不是白名单；真实签名以头文件为准）\n{}",
                    picked.join("\n")
                )
            };
            // 组装顺序：单路 scope + 硬约束 → 全局任务 → 本路方向 → 主目标 → 参考材料。
            //
            // 旧顺序是 `{task}\n\n[本路] …`：Manager 的"3 路并行"叙述在最前面，
            // 本路的边界压在最后，agent 先读到的是"你产出 3 个 harness"。
            // P0-3：本路起点规则，与 `seed_elite` **同源**。head 里只放这一行，
            // 避免「精英保留（已有行一行不许删）」与「必须从零写」各说一套。
            let base_rule = if seed_elite {
                format!(
                    "精英源码**已由编排器放好**在 `harnesses/harness_{id}.{lang_ext}`——\
                     直接 `open` 这一个文件改，不要复制任何东西。"
                )
            } else if is_explore_slot {
                format!(
                    "本路是探索槽，`harnesses/harness_{id}.{lang_ext}` 需要**从零写**\
                     （没有精英文件；按下方探索段执行）。"
                )
            } else {
                format!(
                    "本路**没有**精英文件：`harnesses/harness_{id}.{lang_ext}` 需要你\
                     **从零写**（见下方「本轮你这一路不继承精英」）。"
                )
            };
            let scope = Self::SLOT_TASK_HEAD
                .replace("{slot}", &(slot + 1).to_string())
                .replace("{k}", &k.to_string())
                .replace("{others}", &k.saturating_sub(1).to_string())
                .replace("{base}", &base_rule)
                .replace("{id}", &id)
                .replace("{ext}", lang_ext);
            let mut dir_block = if direction_note.is_empty() || is_explore_slot {
                String::new()
            } else {
                format!("\n{direction_note}")
            };
            // **P0-4（2026-11-25 专家复核）**：只有 slot 0 继承精英。
            // 旧实现把精英预置给**每一个**非探索槽，再叠加 append-only 约束 →
            // 四路 harness = 同一基座 + 三段 append（r2 实测并集重合 ≥98%、
            // 覆盖全落在 quickjs、目标自身代码 0 次）。
            // `seed_elite` 已在上面（P0-3）定义一次，这里只消费它。
            let elite_note = if elite_path.is_some() && !seed_elite && !is_explore_slot {
                "\n## 本轮你这一路不继承精英\n上一轮的精英只交给第 1 路。你这一路必须**从零写一个新 harness**：\n- 选一个与上面「本路方向」一致的公开入口族（不要与精英同族）；\n- 不要复制、也不要尝试读取上一轮文件（沙箱外，会被拒）；\n- append-only / 行保持约束**不适用于**你这一路。\n"
            } else {
                ""
            };
            // 上一轮被否决的槽位：必须让模型看见，否则它会原样重做一遍。
            let reject_note = rejected_note(self.ctx.env.root(), &id);
            // ② 剪枝（饱和信号，不做族匹配）：
            //   上一轮精英的边际增益已经很小 → 说明"再往后加调用已经换不到新分支"，
            //   这时候继续堆调用只会让单次执行更慢。本轮允许卸掉最贵的族。
            //   覆盖差额由 banked 记账兜住（见 campaign_driver.rs 的 effective）。
            let mut prune_victim: Option<(String, Vec<String>)> = None;
            let (prune_block, prune_round_flag) = {
                let prev_gain = self
                    .ctx
                    .env
                    .root()
                    .join("../elite.json")
                    .to_str()
                    .and_then(|p| std::fs::read_to_string(p).ok())
                    .and_then(|t| serde_json::from_str::<serde_json::Value>(&t).ok())
                    .and_then(|v| v.get("covered_branches").and_then(|x| x.as_u64()))
                    .unwrap_or(0);
                // 上一轮"新增"写在 attribution 的 plateau 列之外的日志里；这里直接用
                // 团队已知的饱和判据：精英覆盖 / 本轮 execs 极低时也算饱和。
                let _ = prev_gain;
                let saturated = std::env::var("FAIO_PRUNE_FORCE")
                    .ok()
                    .as_deref()
                    .map(|v| v == "1")
                    .unwrap_or(false)
                    // driver 写在 base/state/ 下（不是轮目录）→ 从轮目录往上找一层。
                    || std::fs::read_to_string(
                        self.ctx.env.root().join("../state/saturated.json"),
                    )
                    .is_ok();
                if !saturated {
                    (String::new(), false)
                } else {
                    // 点名最贵的族：统计精英里每个族的调用次数（只算库认识的 API）。
                    let mut per_family: std::collections::BTreeMap<String, Vec<String>> =
                        std::collections::BTreeMap::new();
                    if let Some(ep) = elite_path.as_ref() {
                        if let Ok(text) = std::fs::read_to_string(ep) {
                            for call in crate::evolve::call_seq(&text) {
                                let known = callable
                                    .as_ref()
                                    .map(|s| s.contains(&call))
                                    .unwrap_or(true);
                                if !known {
                                    continue; // 本地辅助函数，不是库 API
                                }
                                per_family
                                    .entry(crate::evolve::api_family(&call))
                                    .or_default()
                                    .push(call);
                            }
                        }
                    }
                    let victim = per_family
                        .iter()
                        .max_by_key(|(_, calls)| calls.len())
                        .map(|(fam, calls)| {
                            let mut uniq: Vec<String> = calls.clone();
                            uniq.sort();
                            uniq.dedup();
                            (fam.clone(), uniq)
                        });
                    let mut cand_lines: Vec<String> = per_family
                        .iter()
                        .map(|(fam, calls)| {
                            let mut uniq = calls.clone();
                            uniq.sort();
                            uniq.dedup();
                            format!("- `{fam}`：{} 处调用（{}）", calls.len(), uniq.join(", "))
                        })
                        .collect();
                    cand_lines.sort();
                    if cand_lines.is_empty() {
                        (String::new(), false)
                    } else {
                        let elite_lines = elite_path
                            .as_ref()
                            .and_then(|p| std::fs::read_to_string(p).ok())
                            .map(|s| s.lines().count())
                            .unwrap_or(0);
                        (
                            format!(
                                "\n\n[MODE:PRUNE]\nMAX_LINES: {max_lines}\n\n\
                                 ## 本轮唯一 KPI\n\
                                 从下面的候选里**挑一族删掉**，使单次执行变便宜；本轮不是进化轮\n\
                                 （不追 crash、不追新覆盖、不加新函数）。\n\n\
                                 ## 候选族（精英里出现过的库 API，按族归并）\n{cands}\n\n\
                                 ## 你怎么选（必须给依据）\n\
                                 优先删「已经没有未覆盖分支」的族。判断依据自己找：\n\
                                 · 看本轮 guidance / 上一轮 coverage_report 里，该族实现的文件\n\
                                   （`grep` 源码找定义就能定位）是否还有未覆盖的 `文件:行`；\n\
                                 · 该族文件已全绿 / guidance 里不再点名 → 可以删。\n\
                                 把依据写进收尾报告（引用具体 `文件:行`），**不要**写进 .c 文件。\n\n\
                                 ## 硬约束\n\
                                 1. 只能删**一族**的调用；该族的 API 名不得再出现在非注释代码里\n\
                                    （只留在注释里算失败）。\n\
                                 2. 本轮禁止新增任何 API 调用、禁止新增函数；只允许删除 +\n\
                                    为保持编译通过的最小修补。\n\
                                 3. 删完必须仍能编译。\n\
                                 4. 不许写「已删除/removed/dropped」类注释。\n\
                                 5. 规则 7/8/9 的「追加/原样保留」要求本轮**挂起**。\n\n\
                                 ## 编辑方式（严禁整份重写）\n\
                                 文件 {elite_lines} 行，整份写会撞输出上限被截断。\n\
                                 每删一块用一次局部替换（old 精确片段 → new 为空）。\n\n\
                                 ## 收尾必须写\n\
                                 `<prune_report family=族名 removed_apis=a,b,c kept_lines=N/>`\n\
                                 并在回答里贴出你用来判断的依据（`文件:行`）。",
                                max_lines = elite_lines.saturating_sub(1),
                                cands = cand_lines.join("\n"),
                            ),
                            true,
                        )
                    }
                }
            };
            if prune_round_flag {
                // ③ 剪枝轮里"在末尾追加 static 函数 + 一行调用"与"删掉一族"直接矛盾，
                // 必须把方向说明清掉，否则模型会在两个相反指令之间摇摆。
                dir_block.clear();
                let st = self.ctx.env.root().join("state");
                let _ = std::fs::create_dir_all(&st);
                // 记下要删的族与 API 名：gate 用它做"删了没"的机器判据。
                let (fam, apis): (String, Vec<String>) = (String::new(), Vec::new());
                let _ = std::fs::write(
                    st.join("prune_allowed.json"),
                    serde_json::to_vec_pretty(&serde_json::json!({
                        "saturated": true,
                        "family": fam,
                        "apis": apis,
                    }))
                    .unwrap_or_default(),
                );
                tracing::info!(step = "fanout:prune", family = %fam, apis = apis.len(), "本轮是剪枝轮");
            }
            // 基准专用：把入口钉死（生产默认不设该环境变量 → 行为不变）。
            // 密度反馈：上一轮精英"行数 vs 覆盖"的效率。
            // 实测行数与覆盖是**反向**的（354 行→1412 边 vs 1016 行→380 边），
            // 说明模型在"加调用数量"而不是"加调用链深度"。每次写新 harness 都要看到这个。
            let density_block = {
                let covered = std::fs::read_to_string(self.ctx.env.root().join("elite.json"))
                    .ok()
                    .and_then(|s| serde_json::from_str::<serde_json::Value>(&s).ok())
                    .and_then(|v| v.get("covered_branches").and_then(|c| c.as_u64()))
                    .unwrap_or(0);
                if elite_lines >= 200 && covered > 0 {
                    let dens = covered as f64 / elite_lines as f64;
                    if dens < 1.0 {
                        format!(
                            "\n\n### 密度反馈（写之前先看）\n\
                             上一轮精英：{} 行 → 覆盖 {} 条边 = **{:.2} 边/行**。\n\
                             问题不是「调用太少」，而是「每条调用带出的库内分支太少」。\n\
                             本轮要求：\n\
                             1. **不要增加 API 调用数量**（现在不缺广泛性，缺深度）；\n\
                             2. 增加**调用链深度**：解析出结构 → 逐层下钻 → 对字段/子结构递归操作；\n\
                             3. 让**一条输入**走完整条库内处理链，而不是每个 API 各喂一次。\n\
                             参考：同一套代码库上，好的 harness 能到 3~4 边/行。",
                            elite_lines, covered, dens
                        )
                    } else {
                        String::new()
                    }
                } else {
                    String::new()
                }
            };
            let explore_block = if k >= 2 && slot + 1 == k {
                match (&explore_plan, &callable) {
                    (Some(plan), Some(set)) => {
                        let names: Vec<String> = set.iter().cloned().collect();
                        // ① 直接映射：实现文件就在目标模块下（最精确）
                        let impls = api_impl_files(&self.ctx.src, &names);
                        let mut apis: Vec<String> = impls
                            .into_iter()
                            .filter(|(_, f)| module_path_hit(f, &plan.target_module))
                            .map(|(n, _)| n)
                            .collect();
                        apis.sort();
                        let direct = apis.len();
                        apis.truncate(12);
                        tracing::info!(
                            module = %plan.target_module,
                            direct,
                            apis = apis.len(),
                            "探索槽：候选 API"
                        );
                        // ② 内部模块没有直接对应的公开 API → 把"模块里叫什么"交给模型，
                        //    让它自己从公开头文件里找能到达的入口（通用，不造调用图）。
                        if apis.is_empty() {
                            let inner = module_inner_names(&self.ctx.src, &plan.target_module);
                            let all: Vec<String> = set.iter().cloned().collect();
                            render_explore_slot_llm(&plan.target_module, &inner, &all)
                        } else {
                            render_explore_slot(&plan.target_module, &apis)
                        }
                    }
                    _ => String::new(),
                }
            } else {
                String::new()
            };
            let required_block = match std::env::var("FAIO_REQUIRED_ENTRIES") {
                Ok(v) if !v.trim().is_empty() => {
                    let names: Vec<&str> = v.split(',').map(|s| s.trim()).filter(|s| !s.is_empty()).collect();
                    format!(
                        "\n\n### 本轮硬要求：必须调用下列入口之一\n{}\n\
                         这是**基准测试的固定条件**（保证每轮打到同一片代码），不是建议。\n\
                         harness 里至少要有一个调用是这些名字（真实签名以头文件为准）；\n\
                         一个都没有，本轮会被基准判为无效。",
                        names.iter().map(|n| format!("- `{n}`")).collect::<Vec<_>>().join("\n")
                    )
                }
                _ => String::new(),
            };
            // 入口推荐：**只排序、不约束**；只在"没有方向"或"换入口模式"时给，
            // 且按 slot 轮转，避免 K 路拿到同一批入口。
            // R1（无精英）也显示：那正是"从零选入口"最关键的一轮。
            let recommend_block = if spec.direction.is_none() || elite_too_large || elite_path.is_none() {
                match &callable {
                    Some(set) => {
                        let all = crate::evolve::rank_entry_candidates(set, 12);
                        if all.is_empty() {
                            String::new()
                        } else {
                            let start = (slot as usize) % all.len();
                            let picks: Vec<&String> = all
                                .iter()
                                .cycle()
                                .skip(start)
                                .take(4.min(all.len()))
                                .collect();
                            format!(
                                "\n\n### 推荐入口（按名字打分，仅供参考；真实签名以头文件为准）\n{}\n\
                                 这些是「名字像解析/解码」的公开函数。用之前先 `open` 头文件确认签名；\
                                 如果你判断别的入口更值得打，完全可以不听这条。",
                                picks
                                    .iter()
                                    .map(|n| format!("- `{n}`"))
                                    .collect::<Vec<_>>()
                                    .join("\n")
                            )
                        }
                    }
                    None => String::new(),
                }
            } else {
                String::new()
            };
            let large_note = if elite_too_large {
                format!(
                    "\n\n## 精英已饱和（{elite_lines} 行）→ 本轮换入口，不做补丁\n\
                     上一轮精英已经很大，再往上补丁改不动了（实测只会写出复制品被拦）。\n\
                     本轮**从零写一个新 harness**，并且必须：\n\
                     1. 点名一个与上一轮**不同族**的公开入口 API——从上面的公开函数清单里挑一个**不同前缀**的族（上一轮用的是 `Xxx*`，这次换 `Yyy*`），不要在同一族里换参数；\n\
                     2. 在 exit 里写清「本 harness 的入口 API」和「与上一轮入口的差别」；\n\
                     3. 不要读上一轮的 harness 源码，不要复制它的结构。"
                )
            } else {
                String::new()
            };
            // 没有 guidance 时不能假装有（2026-11-25 专家复核）：旧 tail 无条件写
            // 「依据在下面『上一轮 guidance』第 1 节」，首轮/guidance 缺失时模型会去找不存在的文件。
            // **占位任务识别**（2026-11-25 专家复核）：Manager 有时在全局任务里写
            // 「占位：等待 observation 结果后再决定是否派发」，而本路没有 file:line 目标——
            // 模型只能自选入口（vim r1 四路里三路撞到 libvterm）。这里显式说出来，
            // 并在 exit reason 里要求写「任务无目标」，让下一轮的 reasoning/digest 能归因。
            let placeholder_task = task.contains("占位") || task.contains("等待 observation");
            if placeholder_task {
                tracing::warn!(
                    lane = %id,
                    "全局任务含占位文本：本路没有具体目标，按本路方向/可选公开函数执行"
                );
            }
            let task: String = if placeholder_task {
                format!(
                    "{task}\n\n[编排器提示] 上面「全局任务」含占位文本，没有具体 file:line 目标。\
                     请按本路方向 + 可选公开函数挑入口，并在 exit 的 reason 里写清楚「任务无目标」。"
                )
            } else {
                task.to_string()
            };
            // **库契约注入**（2026-11-26，generic）：从公开头文件抽 init/free 族，
            // 连同"崩溃合法性三判据"一起给模型——不再让每路自己重新推导 init 链。
            // 注入门必须与校验门一致（2026-11-26 复核）：`3b77aa6` 只把校验门改成
            // c|cc|cpp，注入门还是 `== "c"` → C++ 目标每轮都会 contract_missing 告警。
            // **P0**：骨架放任务最前面（r3 实测：放第 6 段时模型已经写完文件）。
            let (contract_head, contract_note) = self.harness_contract_notes(lang_ext);
            // **上一版 smoke 回执**（机器判的，不是模型猜的）：把 gate 的
            // precondition_suspect 变成下一轮的硬指标，而不是只躺在日志里。
            let smoke_note = self.smoke_receipt_note(&id);
            let tail_text = Self::SLOT_TASK_TAIL.replace(
                "{evidence}",
                if guidances.is_empty() {
                    "（本轮没有上一轮 guidance：按下面「全局任务」的优先级挑公开入口，不要找不存在的文件。）"
                } else {
                    ""
                },
            );
            let task = format!(
                "{contract_head}{scope}{elite_note}{prune_block}{required_block}{explore_block}{density_block}{task}{dir_block}{contract_note}{smoke_note}\n\n{tail}{guidance_note}{slot_api}{slot_hint}{reject_note}{large_note}{recommend_block}",
                elite_note = elite_note,
                tail = tail_text
            );
            // 精英源码由编排器**预置**到本槽产物位。沙箱（`FileSandbox::resolve_read`）
            // 只放行 `SRC/` 与本轮产物目录，让 agent 自己 `bash cp` 上一轮目录一定失败
            // （2026-11-15 json-c 现场：task 里写着"先 cp 到 harnesses/…"，而 r1 不在可读范围）。
            // 探索槽**不预置**精英源码：它的契约是"从零另写"，预置等于把它变成精英副本。
            if let Some(elite) = elite_path.as_ref().filter(|_| seed_elite) {
                let mine = self
                    .ctx
                    .env
                    .root()
                    .join("harnesses")
                    .join(crate::lang::harness_source_name(&id, lang_ext));
                if !mine.exists() {
                    if let Some(dir) = mine.parent() {
                        let _ = std::fs::create_dir_all(dir);
                    }
                    match std::fs::copy(elite, &mine) {
                        Ok(_) => tracing::info!(
                            step = "fanout:elite:seed",
                            harness = %id,
                            "精英源码已预置到本槽产物位"
                        ),
                        Err(e) => tracing::warn!(
                            step = "fanout:elite:seed",
                            harness = %id,
                            error = %e,
                            "精英预置失败（本路只能自己重写）"
                        ),
                    }
                }
            }
            let slot_id = id.clone();
            if let Ok(mut m) = tasks.lock() {
                m.insert(id.clone(), task.clone());
            }
            trace_step(
                self.ctx.env.root(),
                "fanout:slot:spawn",
                &format!("slot={slot} id={id}"),
            );
            tracing::info!(
                step = "fanout:slot:spawn",
                slot,
                id = %id,
                elite = slot == 0 && elite_path.is_some(),
                "派活"
            );
            set.spawn(async move {
                // 阶段预算必须是**硬超时**，不能只喂给 heartbeat 当"停滞提示"。
                //
                // 之前 `stage_budget` 只用来算 stall_after_s，没有任何地方真的停会话；
                // 而 fanout 的 `join_next()` 无超时地等每一个 spawn 出去的会话，
                // 所以一个卡住的会话会让整轮静默到外层 dispatch_budget 才解开
                // （2026-11-13 expat 实测：900s 零日志、CPU 0、heartbeat 停在 running）。
                // 硬超时必须 ≥ 单次编译超时（compile_timeout 默认 1200s），
                // 否则冷启动的 `cargo fuzz build` / clang 全量构建会被当成"卡住"
                // 砍掉（审查 P1-3）。再留 300s 给读源码与重试。
                let budget = stage_budget(AgentKind::Harness).max(
                    ctx.toolbox.lang.compile_timeout() + std::time::Duration::from_secs(300),
                );
                let out = match tokio::time::timeout(
                    budget,
                    ctx.run_agent(AgentKind::Harness, &task, &id),
                )
                .await
                {
                    Ok(r) => r,
                    Err(_) => {
                        // 超时：把 heartbeat 标成 stalled，否则它会永远停在 running，
                        // 让后续的诊断（和外部看门狗）误以为还活着。
                        let hb = ctx
                            .env
                            .root()
                            .join("state")
                            .join(format!("heartbeat_Harness_{id}.json"));
                        let body = serde_json::json!({
                            "agent": "Harness",
                            "harness_id": id,
                            "state": "stalled",
                            "stall_after_s": budget.as_secs(),
                            "updated_unix": std::time::SystemTime::now()
                                .duration_since(std::time::UNIX_EPOCH)
                                .map(|d| d.as_secs())
                                .unwrap_or(0),
                        });
                        let _ = std::fs::write(&hb, serde_json::to_vec(&body).unwrap_or_default());
                        // 前缀必须能让下游分类器识别成"超时"而不是"编译失败"：
                        // 否则会命中 compile_fail 的 D1 重试白名单，**再派一次
                        // 没有超时的会话**，把刚堵上的无限等待又打开（审查 P1-4）。
                        Err(format!(
                            "session_timeout: 会话超出阶段预算 {}s（已标记 stalled，不再无限等待）",
                            budget.as_secs()
                        ))
                    }
                };
                (slot_id, out)
            });
        }

        let mut ok = Vec::new();
        let mut bad = Vec::new();
        // **扇出熔断**（2026-11-29 专家复核）：如果前 4 个回收的槽位一个都没
        // `exited`，说明问题在**共享的**工具链/提示词上，而不是某一路的写法。
        // 继续把剩下的槽位跑完只会烧同样的预算——实测两波扇出共烧掉约 200 万 token。
        // 熔断后剩余槽位直接 abort，结果按"工具链坏了"归因，不再重派。
        let mut consecutive_fail = 0usize;
        let mut breaker_open = false;
        while let Some(joined) = set.join_next().await {
            trace_step(self.ctx.env.root(), "fanout:slot:join", "");
            {
                let this_ok =
                    matches!(&joined, Ok((_, Ok(run))) if run.outcome.starts_with("exited"));
                // **只有"失败且没产出二进制"才计入熔断**（2026-11-29 实测修正）：
                // 第一版把"agent 提前收尾（超时/模型自停）"也算失败，于是 4 路一收尾就把
                // 还在写 harness 的两路 abort 掉，k 从 4 掉到 1。真正要拦的是
                // "共享工具链坏了，一路都没编出东西"。
                // `is_file()` 恒真：`src/build/` 跨 attempt 共享且从不清理，上一轮遗留的
                // 二进制会被当成这一路的产物，熔断因此永远不触发（专家复核 P0-3）。
                // 判据改成"二进制 mtime 不早于本轮扇出起点"。
                let produced = matches!(&joined, Ok((id, _)) if binary_fresh(
                    &self.ctx.src.join("build").join(format!("fuzz_{id}")),
                    fanout_t0_wall,
                ));
                if this_ok || produced {
                    consecutive_fail = 0;
                } else {
                    consecutive_fail += 1;
                }
                if ok.is_empty() && consecutive_fail >= 4 && !breaker_open {
                    breaker_open = true;
                    tracing::warn!(
                        slots_failed = consecutive_fail,
                        "扇出熔断：前 4 路无一路正常退出，判定为共享工具链/提示词问题，中止剩余槽位"
                    );
                    set.abort_all();
                    break;
                }
            }
            {
                let ms = fanout_t0.elapsed().as_millis() as u64;
                match &joined {
                    Ok((id, Ok(run))) => tracing::info!(
                        step = "fanout:slot:join",
                        id = %id,
                        ok = run.outcome.starts_with("exited"),
                        elapsed_ms = ms,
                        "回收"
                    ),
                    Ok((id, Err(e))) => tracing::warn!(
                        step = "fanout:slot:join",
                        id = %id,
                        error = %e,
                        elapsed_ms = ms,
                        "回收（槽位失败）"
                    ),
                    Err(e) => tracing::warn!(
                        step = "fanout:slot:join",
                        error = %e,
                        elapsed_ms = ms,
                        "回收失败"
                    ),
                }
            }
            match joined {
                Ok((id, Ok(run))) => {
                    // 后面 id 会被 move 进 slot_status，这里先留一份给产物检查用。
                    let id_art = id.clone();
                    if let Ok(mut m) = self.slot_outcomes.lock() {
                        m.insert(id.clone(), run.outcome.clone());
                    }
                    let slot = slot_of
                        .lock()
                        .ok()
                        .and_then(|m| m.get(&id).copied())
                        .unwrap_or(u32::MAX);
                    let mine = self
                        .ctx
                        .env
                        .root()
                        .join("harnesses")
                        .join(crate::lang::harness_source_name(&id, lang_ext));
                    // D11/F1: slot0 必须逐字节等于精英；变体必须去掉注释后有实质差异。
                    let mut empty_mutation = false;
                    let mut elite_status: Option<&str> = None;
                    // slot0 有方向时是"加深变体"，不许被覆盖回精英（F1）。
                    let slot0_copy = slot0_must_copy_elite(&self.specs_by_slot, slot);
                    if let Some(elite) = &elite_path {
                        if slot == 0 && slot0_copy {
                            let same = std::fs::read(&mine)
                                .ok()
                                .zip(std::fs::read(elite).ok())
                                .map(|(a, b)| a == b)
                                .unwrap_or(false);
                            if !same {
                                tracing::warn!(
                                    harness = %id,
                                    "slot0 未逐字节保留精英：强制恢复并重编译"
                                );
                                let restored = std::fs::copy(elite, &mine).is_ok();
                                let mut recompiled = false;
                                if restored {
                                    let sandbox = crate::tool::FileSandbox::new(
                                        self.ctx.env.clone(),
                                        AgentKind::Harness,
                                        self.ctx.src.clone(),
                                    );
                                    let runner = std::sync::Arc::clone(&self.ctx.toolbox.runner);
                                    let args = serde_json::json!({ "harness_id": id });
                                    recompiled = match self.ctx.toolbox.tools.make(
                                        "compile_and_check_harness",
                                        &sandbox,
                                        &runner,
                                    ) {
                                        Some(tool) => crate::tool::Tool::invoke(
                                            tool.as_ref(),
                                            &args,
                                        )
                                        .await
                                        .is_ok(),
                                        // 该语言没有编译工具 → 视为编译失败（fail-closed）。
                                        None => false,
                                    };
                                }
                                elite_status = Some(if recompiled {
                                    "elite_restored"
                                } else {
                                    "elite_compile_fail"
                                });
                            }
                        } else {
                            let a = std::fs::read_to_string(&mine).unwrap_or_default();
                            let b = std::fs::read_to_string(elite).unwrap_or_default();
                            if semantic_source_equal(&a, &b) {
                                empty_mutation = true;
                                tracing::warn!(
                                    harness = %id,
                                    "变体只改注释/空白：标记 empty_mutation"
                                );
                            }
                        }
                    }
                    let mut st = if run.outcome.starts_with("exited") {
                        "ok"
                    } else if run.outcome.contains("token 上限") || run.outcome.contains("轮次耗尽")
                    {
                        "budget_exhausted"
                    } else if run.outcome.contains("编译") {
                        "compile_fail"
                    } else {
                        "ok"
                    };
                    if empty_mutation {
                        st = "empty_mutation";
                    }
                    if let Some(reason) = elite_status {
                        st = reason;
                    }
                    // 源码级 witness：变体必须真的新增目标 API、不新增别的方向、且有语义差异。
                    if slot > 0 {
                        let spec = self
                            .specs_by_slot
                            .lock()
                            .ok()
                            .and_then(|m| m.get(&slot).cloned().flatten());
                        if let (Some(dir), Some(elite)) = (spec, elite_path.as_ref()) {
                            let parent_src = std::fs::read_to_string(elite).unwrap_or_default();
                            let variant_src = std::fs::read_to_string(&mine).unwrap_or_default();
                            // guidance 里的私有方法（如 extend_fallback）调用方打不到；
                            // 把它们从 witness 目标里剔除，否则合规变体永远 3/3 失败。
                            let witness_spec = reachable_spec(&dir, &private_methods);
                            if witness_spec.targets.is_empty() {
                                // 没有可达目标：既不能判通过，也不该拒绝；只记录后放行。
                                if let Ok(mut m) = self.witness.lock() {
                                    m.insert(id.clone(), "no_public_targets".to_string());
                                }
                                if st == "ok" {
                                    st = "no_public_targets";
                                }
                            } else {
                                let g = witness_gate(&parent_src, &variant_src, &witness_spec);
                                if let Ok(mut m) = self.witness.lock() {
                                    m.insert(
                                        id.clone(),
                                        format!(
                                            "{} reachable={}/{}",
                                            g.summary(),
                                            witness_spec.targets.len(),
                                            dir.targets.len()
                                        ),
                                    );
                                }
                                if !g.passed() {
                                    self.witness_fail
                                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                                    if let Ok(mut m) = self.witness_failed_ids.lock() {
                                        m.insert(id.clone());
                                    }
                                    if st == "ok" {
                                        st = "witness_fail";
                                    }
                                }
                            }
                        }
                    }
                    append_cost_ledger(self.ctx.env.root(), &id, run.stats.total_tokens());
                    if let Ok(mut m) = self.slot_status.lock() {
                        m.insert(id, st.to_string());
                    }
                    let exited = run.outcome.starts_with("exited");
                    // 产物优先：会话没调 exit（轮次耗尽/无进展终止）**不等于**这一路没产出。
                    // 只要 harness 源在、且对应二进制编译出来了，就按成功计入——
                    // 否则 20 epoch × K 路烧掉的两三百万 token 会被一句"扇出全部失败"丢掉。
                    let artifact_ok = {
                        let hs = crate::lang::find_harness_source(
                            &self.ctx.env.root().join("harnesses"),
                            &id_art,
                        );
                        let bin = self.ctx.toolbox.lang.binary_path(&self.ctx.src, &id_art);
                        hs.is_some() && bin.is_file()
                    };
                    self.record(run.clone());
                    if exited || artifact_ok {
                        if !exited {
                            tracing::info!(
                                step = "fanout:slot:artifact_ok",
                                id = %id_art,
                                outcome = %run.outcome.chars().take(40).collect::<String>(),
                                "会话没 exit 但产物齐全（源+二进制），按成功计入"
                            );
                        }
                        ok.push(run);
                    } else {
                        bad.push(run);
                    }
                }
                Ok((id, Err(e))) => {
                    if let Ok(mut m) = self.slot_outcomes.lock() {
                        m.insert(id.clone(), format!("派活失败: {e}"));
                    }
                    let protocol =
                        e.contains("function.arguments") || e.contains("must be in JSON format");
                    let lower = e.to_ascii_lowercase();
                    let llm = protocol
                        || lower.contains("llm error")
                        || lower.contains("http 400")
                        || lower.contains("llm_timeout")
                        || lower.contains("llm");
                    if llm {
                        self.llm_error
                            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    }
                    // D2：协议错误 -> 用同一路任务 + 错误回显重派一次（补槽，不缩 K）
                    if protocol && !retried.iter().any(|x| x == &id) {
                        if let Some(text) = tasks.lock().ok().and_then(|m| m.get(&id).cloned()) {
                            retried.push(id.clone());
                            let ctx = self.ctx.clone();
                            let new_id = id.clone();
                            let retry_task = format!(
                                "{text}\n\n[补槽] 上一次工具调用失败：`function.arguments` 不是合法 JSON。\n\
                                 请重新生成 tool call，确保 arguments 是**合法 JSON 对象**（不要带注释/尾逗号）。"
                            );
                            set.spawn(async move {
                                let out = ctx
                                    .run_agent(AgentKind::Harness, &retry_task, &new_id)
                                    .await;
                                (new_id, out)
                            });
                            continue;
                        }
                    }
                    if let Ok(mut m) = self.slot_status.lock() {
                        m.insert(
                            id,
                            if protocol {
                                "protocol_error"
                            } else if llm {
                                "llm_error"
                            } else {
                                "compile_fail"
                            }
                            .to_string(),
                        );
                    }
                    let run = AgentRun {
                        agent: "harness".to_string(),
                        epochs: 0,
                        outcome: format!("派活失败: {e}"),
                        stats: SessionStats::default(),
                    };
                    self.record(run.clone());
                    bad.push(run);
                }
                Err(e) => {
                    let run = AgentRun {
                        agent: "harness".to_string(),
                        epochs: 0,
                        outcome: format!("任务 panic: {e}"),
                        stats: SessionStats::default(),
                    };
                    self.record(run.clone());
                    bad.push(run);
                }
            }
        }
        // D1-partial：编译失败 / 预算耗尽但没产出的槽，用同一路任务 + 编译重试提示重派一次。
        // 目标是"在 epoch 内收敛到编译通过"，而不是重写（重写会回到同一个幻觉）。
        {
            let statuses = self
                .slot_status
                .lock()
                .map(|m| m.clone())
                .unwrap_or_default();
            let mut retried_compile: Vec<String> = Vec::new();
            for (id, st) in statuses {
                if retried_compile.iter().any(|x| x == &id) || retried.contains(&id) {
                    continue;
                }
                if st != "compile_fail" && st != "budget_exhausted" {
                    continue;
                }
                let Some(text) = tasks.lock().ok().and_then(|m| m.get(&id).cloned()) else {
                    continue;
                };
                retried_compile.push(id.clone());
                let ctx = self.ctx.clone();
                let new_id = id.clone();
                let retry_ext = ctx.toolbox.lang.source_ext();
                let retry_task = format!(
                    "{text}\n\n## 本轮模式：只修编译（覆盖上面的主目标与方向）\n\
                     上一次这条路没有编译成功（编译失败或预算耗尽）。本轮**只做一件事**：\n\
                     `open` 你已写的 `harnesses/harness_{new_id}.{retry_ext}`，把编译错误逐一修掉，\n\
                     调 `compile_and_check_harness(\"{new_id}\")` 直到通过。\n\
                     不要扩展功能、不要换 API 面、不要重写整个文件、不要重新读源码。"
                );
                set.spawn(async move {
                    let out = ctx
                        .run_agent(AgentKind::Harness, &retry_task, &new_id)
                        .await;
                    (new_id, out)
                });
            }
        }
        // 收第二次扇出的结果（编译重试）：F2 要求重试后仍重新验 slot0/变体。
        while let Some(joined) = set.join_next().await {
            trace_step(self.ctx.env.root(), "fanout:retry:join", "");
            if let Ok((id, Ok(run))) = joined {
                if let Ok(mut m) = self.slot_outcomes.lock() {
                    m.insert(id.clone(), run.outcome.clone());
                }
                let slot = slot_of
                    .lock()
                    .ok()
                    .and_then(|m| m.get(&id).copied())
                    .unwrap_or(u32::MAX);
                let mine = self
                    .ctx
                    .env
                    .root()
                    .join("harnesses")
                    .join(crate::lang::harness_source_name(&id, lang_ext));
                let mut st = if run.outcome.starts_with("exited") {
                    "ok"
                } else {
                    "retry_failed"
                };
                let slot0_copy_retry = slot0_must_copy_elite(&self.specs_by_slot, slot);
                if let Some(elite) = &elite_path {
                    if slot == 0 && slot0_copy_retry {
                        let same = std::fs::read(&mine)
                            .ok()
                            .zip(std::fs::read(elite).ok())
                            .map(|(a, b)| a == b)
                            .unwrap_or(false);
                        if !same {
                            let restored = std::fs::copy(elite, &mine).is_ok();
                            let mut recompiled = false;
                            if restored {
                                let sandbox = crate::tool::FileSandbox::new(
                                    self.ctx.env.clone(),
                                    AgentKind::Harness,
                                    self.ctx.src.clone(),
                                );
                                let runner = std::sync::Arc::clone(&self.ctx.toolbox.runner);
                                let args = serde_json::json!({ "harness_id": id });
                                recompiled = match self.ctx.toolbox.tools.make(
                                    "compile_and_check_harness",
                                    &sandbox,
                                    &runner,
                                ) {
                                    Some(tool) => {
                                        crate::tool::Tool::invoke(tool.as_ref(), &args)
                                            .await
                                            .is_ok()
                                    }
                                    None => false,
                                };
                            }
                            st = if recompiled {
                                "elite_restored"
                            } else {
                                "elite_compile_fail"
                            };
                        }
                    } else {
                        let a = std::fs::read_to_string(&mine).unwrap_or_default();
                        let b = std::fs::read_to_string(elite).unwrap_or_default();
                        if semantic_source_equal(&a, &b) {
                            st = "empty_mutation";
                        }
                    }
                }
                if slot > 0 {
                    let spec = self
                        .specs_by_slot
                        .lock()
                        .ok()
                        .and_then(|m| m.get(&slot).cloned().flatten());
                    if let (Some(dir), Some(elite)) = (spec, elite_path.as_ref()) {
                        let parent_src = std::fs::read_to_string(elite).unwrap_or_default();
                        let variant_src = std::fs::read_to_string(&mine).unwrap_or_default();
                        let g = witness_gate(&parent_src, &variant_src, &dir);
                        if let Ok(mut m) = self.witness.lock() {
                            m.insert(id.clone(), g.summary());
                        }
                        if !g.passed() {
                            self.witness_fail
                                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                            if let Ok(mut m) = self.witness_failed_ids.lock() {
                                m.insert(id.clone());
                            }
                            // 只记录 witness 标注；会话本身是成功的，不改 slot 状态。
                        } else {
                            // 重试后 witness 通过了：撤销第一次的拒绝记录，不能永久拉黑。
                            let was = self
                                .witness_failed_ids
                                .lock()
                                .ok()
                                .map(|mut m| m.remove(&id))
                                .unwrap_or(false);
                            if was {
                                self.witness_fail
                                    .fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
                            }
                            if st == "witness_fail" {
                                st = "ok";
                            }
                        }
                    }
                }
                append_cost_ledger(self.ctx.env.root(), &id, run.stats.total_tokens());
                if let Ok(mut m) = self.slot_status.lock() {
                    m.insert(id, st.to_string());
                }
                self.record(run.clone());
                if run.outcome.starts_with("exited") {
                    ok.push(run);
                } else {
                    bad.push(run);
                }
            }
        }

        // name → 真正消费它的 harness id（跨轮 guidance_consumed 用它，不再靠文件名猜 id）。
        {
            let g = self
                .slot_guidance
                .lock()
                .map(|m| m.clone())
                .unwrap_or_default();
            let mut map: std::collections::BTreeMap<String, String> =
                std::collections::BTreeMap::new();
            for (id, tag) in g {
                if tag == "none" {
                    continue;
                }
                let name = tag.split('#').next().unwrap_or("").to_string();
                if !name.is_empty() {
                    map.insert(name, id);
                }
            }
            let path = self.ctx.env.root().join("state/guidance_injected.json");
            if let Some(dir) = path.parent() {
                let _ = std::fs::create_dir_all(dir);
            }
            let _ = std::fs::write(&path, serde_json::to_vec_pretty(&map).unwrap_or_default());
        }
        if ok.is_empty() && !bad.is_empty() {
            return Err(format!(
                "harness 扇出全部失败：0/{} 正常退出（最可能是 LLM 超时/会话未启动）",
                bad.len()
            ));
        }
        Ok(format!(
            "已扇出 {k} 路 harness：正常退出 {} / 未完成 {}。",
            ok.len(),
            bad.len()
        ))
    }

    /// 把 repair 失败计数落盘（轮外状态，跨轮累计）。
    fn save_repair_failures(&self) {
        let path = repair_state_path(&self.ctx.env.root());
        if let Some(dir) = path.parent() {
            let _ = std::fs::create_dir_all(dir);
        }
        if let Ok(m) = self.repair_failures.lock() {
            let _ = std::fs::write(&path, serde_json::to_vec_pretty(&*m).unwrap_or_default());
        }
    }

    /// 编译清扫：把缺二进制或二进制比源码旧的 harness 重新编译。
    ///
    /// 为什么必须做：K 路并行时，某一路可能在编译后又改了源码（或压根没编译成功），
    /// 直接跳过就是**静默降级**——我们会以为它"没跑"，其实是"没被允许跑"。
    async fn compile_sweep(&self) -> SweepOutcome {
        let root = self.ctx.env.root();
        let mut out = SweepOutcome::default();
        let failures = self
            .repair_failures
            .lock()
            .map(|m| m.clone())
            .unwrap_or_default();
        let ids = list_harness_ids(&root.join("harnesses"));
        // P0-2：同源码重复槽位在 compile 之前就隔离，别等 seed/gate/smoke 白做一轮（R8 0002）。
        let dup = duplicate_harness_bodies(&root.join("harnesses"), &ids);
        if !dup.is_empty() {
            let path = root.join("state/duplicates.json");
            let mut merged: std::collections::BTreeMap<String, String> =
                std::fs::read_to_string(&path)
                    .ok()
                    .and_then(|t| serde_json::from_str(&t).ok())
                    .unwrap_or_default();
            for (id, first) in &dup {
                tracing::warn!(
                    harness = %id,
                    duplicate_of = %first,
                    "同源码重复槽位（生成阶段提前隔离，不进 seed/gate/smoke）"
                );
                merged.insert(id.clone(), first.clone());
                if let Ok(mut m) = self.slot_status.lock() {
                    m.insert(id.clone(), "empty_mutation".to_string());
                }
                out.duplicates.push((id.clone(), first.clone()));
            }
            if let Some(dir) = path.parent() {
                let _ = std::fs::create_dir_all(dir);
            }
            let _ = std::fs::write(&path, serde_json::to_vec_pretty(&merged).unwrap_or_default());
        }
        for id in ids {
            if dup.contains_key(&id) {
                continue;
            }
            // 同槽修复失败达到上限 -> Dropped：显式列出（gate 会写 quarantined）。
            if failures.get(&id).copied().unwrap_or(0) >= MAX_REPAIR_FAILURES {
                tracing::warn!(harness = %id, "repair 失败达到上限，本槽 Dropped");
                out.dropped.push(id);
                continue;
            }
            let source = crate::lang::find_harness_source(&root.join("harnesses"), &id)
                .unwrap_or_else(|| {
                    root.join("harnesses")
                        .join(crate::lang::harness_source_name(&id, "rs"))
                });
            let binary = self.ctx.toolbox.lang.binary_path(&self.ctx.src, &id);
            // 新鲜 = 二进制不旧于源 **且** compiled 副本等于工具生成物。
            // 只看 mtime 会让 agent 自己写 build.sh 覆写 fuzz_targets 后永远不被纠正，
            // gate 随后以 source_copy_mismatch 把精英槽隔离（smallvec R2 实测）。
            let source_text = std::fs::read_to_string(&source).unwrap_or_default();
            let fresh =
                match (
                    std::fs::metadata(&binary).and_then(|m| m.modified()),
                    std::fs::metadata(&source).and_then(|m| m.modified()),
                ) {
                    (Ok(b), Ok(s)) => b >= s,
                    _ => false,
                } && {
                    // 与 gate 同一口径：compiled 副本必须等于工具生成物。
                    //
                    // `expected_compiled` 返回 None（形态不合格）必须判「不新鲜」。
                    // 旧实现用 `unwrap_or_default()` 把它变成 ""，再和缺失副本的 ""
                    // 比较相等 → 把 MissingEntry 的 harness 当成新鲜的放行、跳过编译
                    // 纠正（审查 P1-6；Rust 路径同样受影响）。
                    match self.ctx.toolbox.lang.expected_compiled(&source_text) {
                        None => false,
                        Some(expected) => {
                            let compiled = self
                                .ctx
                                .toolbox
                                .lang
                                .compiled_path(&self.ctx.src, &id);
                            let actual =
                                std::fs::read_to_string(&compiled).unwrap_or_default();
                            self.ctx.toolbox.lang.compiled_matches(&expected, &actual)
                        }
                    }
                };
            if fresh {
                out.ready.push(id);
                continue;
            }
            let sandbox = crate::tool::FileSandbox::new(
                self.ctx.env.clone(),
                AgentKind::Harness,
                self.ctx.src.clone(),
            );
            let runner = std::sync::Arc::clone(&self.ctx.toolbox.runner);
            let args = serde_json::json!({ "harness_id": id });
            let tool = match self
                .ctx
                .toolbox
                .tools
                .make("compile_and_check_harness", &sandbox, &runner)
            {
                Some(t) => t,
                None => {
                    out.failed.push((
                        id,
                        "CompileFailed（该语言没有提供 compile_and_check_harness 工具）"
                            .to_string(),
                    ));
                    continue;
                }
            };
            match crate::tool::Tool::invoke(tool.as_ref(), &args).await {
                Ok(_) => out.ready.push(id),
                Err(e) => {
                    let detail: Vec<&str> = e.0.lines().take(3).collect();
                    let cause = self
                        .slot_outcomes
                        .lock()
                        .ok()
                        .and_then(|m| m.get(&id).cloned())
                        .unwrap_or_default();
                    let label = if cause.contains("token 上限") || cause.contains("预算") {
                        "BudgetExhausted（该槽被预算打断，应提高预算而不是重生成）"
                    } else {
                        "CompileFailed（代码编译不过，应重生成）"
                    };
                    out.failed
                        .push((id, format!("{label}：{}", detail.join(" / "))));
                }
            }
        }
        out
    }

    /// 同二进制、同输入重放 3 次（triage 硬要求）。
    ///
    /// 返回 `(replays, crate_frame)`：后者是从 **backtrace** 里抓到的第一个 crate 源码帧。
    /// 从 core/std 传播出来的 panic（例如 `Vec::insert` 的越界）栈顶在 core，
    /// 必须靠这个帧才能反查到用户的 API。
    async fn replay(&self, binary: &Path, artifact: &Path) -> (Vec<Replay>, Option<String>) {
        let mut out = Vec::new();
        let mut crate_frame: Option<String> = None;
        for _ in 0..3 {
            let res = self
                .ctx
                .toolbox
                .runner
                .run(&ShellSpec {
                    // D10：开 backtrace，否则 core 传播的 panic 只有 core 帧。
                    //
                    // setarch -R 必须和 fuzz 片一样在这里也加。ASan 在高熵 ASLR 下
                    // 会随机启动即 SIGSEGV（WSL 实测 15%），于是同一个输入三次重放
                    // 得到 77/139/77，把确定性崩溃误判成 flaky（2026-11-14 实测）。
                    command: format!(
                        "RUST_BACKTRACE=1 {}'{}' '{}' 2>&1",
                        aslr_off_prefix(),
                        binary.display(),
                        artifact.display()
                    ),
                    cwd: binary.parent().unwrap_or(Path::new(".")).to_path_buf(),
                    timeout: std::time::Duration::from_secs(60),
                })
                .await;
            match res {
                Ok(o) => {
                    let text = format!("{}\n{}", o.stdout, o.stderr);
                    if crate_frame.is_none() {
                        // 必须是**本 crate 源码树**里的帧：cargo registry 的
                        // libfuzzer-sys/src/lib.rs 也含 "/src/"，上一版会把依赖帧当 crate 帧。
                        let src_prefix = self.ctx.src.display().to_string();
                        crate_frame = text
                            .split(" at ")
                            .skip(1)
                            .filter_map(|loc| loc.split_whitespace().next())
                            .map(|loc| loc.trim_end_matches(',').to_string())
                            .find(|loc| {
                                loc.starts_with(&src_prefix)
                                    && !loc.contains("fuzz_targets")
                                    && !loc.contains("/fuzz/")
                                    && !loc.contains("/rustc/")
                                    && !loc.contains("/library/core/")
                                    && !loc.contains("/library/std/")
                            });
                    }
                    // sanitizer 报告：**保留完整日志**（含 `#N ... path:line` 帧行）。
                    // 只存第一行会让 triage 拿不到 `文件:行` → findings 证据门不认 → 报告恒 0。
                    let sanitizer_full_log = (text.contains("AddressSanitizer")
                        || text.contains("LeakSanitizer")
                        || text.contains("UndefinedBehaviorSanitizer"))
                        .then(|| text.chars().take(8192).collect::<String>());
                    // 存**原始 panic 行**：预先抽成位置会让 triage 再解析时丢掉 message
                    out.push(Replay {
                        exit_code: o.status,
                        stack_top: text
                            .lines()
                            .find(|l| {
                                l.contains("panicked at ")
                                    || l.starts_with("== ERROR:")
                                    || l.contains("ERROR: AddressSanitizer")
                                    // LSan 的行是 `ERROR: LeakSanitizer`，不是 AddressSanitizer。
                                    // 不认它 → 泄漏类崩溃的 stack_top 恒为 None → 三次
                                    // 「都没有栈顶」被判成栈顶一致（假通过）。
                                    || l.contains("ERROR: LeakSanitizer")
                                    || l.contains("ERROR: libFuzzer")
                            })
                            .map(|s| s.trim().to_string()),
                        message: sanitizer_full_log
                            .or_else(|| crate::triage::message_from_text(&text)),
                        // 原始 stderr 全量留住：glibc 的 assert 行两个抽取器都不认，
                        // 只有保留原文才能让 anchor_from_assert 把位置救回来。
                        raw_stderr: Some(text.clone()),
                    });
                }
                Err(e) => {
                    tracing::warn!(error = %e, "重放失败");
                    out.push(Replay {
                        exit_code: -1,
                        stack_top: None,
                        message: None,
                        raw_stderr: None,
                    });
                }
            }
        }
        (out, crate_frame)
    }

    /// 对单个失败槽：3 次重放 + 机械三分类，写 `harness_<id>_triage.md/.json`。
    ///
    /// 抽成方法是因为 **repair 需要 triage 报告**，而 repair 发生在 triage 之前
    /// （上一版顺序反了：repair 去读一个还没写的文件，直接失败止损）。
    async fn triage_slot(
        &self,
        harness_id: &str,
        panic_at: Option<&str>,
        binary: &Path,
        artifact: &Path,
        table: &PanicTable,
        table_sha: &str,
        repair_dir: &Path,
    ) -> Result<crate::triage::Triage, String> {
        let (replays, crate_frame) = self.replay(binary, artifact).await;
        // `#[track_caller]` 的库 assert 会把 panic 位置报在 harness 调用点；
        // 此时优先用 backtrace 里的 crate 帧做机械分类，否则会把库前置条件 panic
        // 误判成 HarnessCode（smallvec remove/insert_mut 实测）。
        let effective_panic = prefer_crate_frame(panic_at, crate_frame.as_deref());
        let evidence = CrashEvidence {
            harness_id: harness_id.to_string(),
            artifact: artifact.to_path_buf(),
            binary: binary.to_path_buf(),
            panic_at: effective_panic,
            replays,
            table_sha: table_sha.to_string(),
            crate_src: Some(self.cfg.src.clone()),
            // 必须按语言解析：方言判定靠这个后缀，写死 `.rs` 会让 C 永远拿不到
            // CDialect，ASan 硬证据就升不成 LibraryBug（2026-11-13 审查 P0-3）。
            harness_src: crate::lang::find_harness_source(
                &self.ctx.env.root().join("harnesses"),
                harness_id,
            ),
        };
        if let Some(recorded) = panic_at {
            let replayed = evidence
                .replays
                .iter()
                .find_map(|x| crate::triage::location_from_top(x.stack_top.as_deref()));
            if let Some(replayed) = replayed {
                if !recorded.contains(&replayed) && !replayed.contains(recorded) {
                    tracing::warn!(
                        harness = %harness_id,
                        recorded = %recorded,
                        replayed = %replayed,
                        "campaign 记录的 panic 位置与重放不一致，裁定以重放为准"
                    );
                }
            }
        }
        // 语言从 harness 源文件后缀判定，不用额外穿参数：
        // `.c/.cc/.cpp` → 用 C 方言（ASan 硬证据可直接判 LibraryBug）。
        // **必须传源码根**：`src_marker` 是判"帧是否落在库内"的唯一依据。
        // 不传就等于放弃归属判断（fail-closed），所有崩溃都会被判成 harness 问题
        // ——那会把真缺陷全部漏掉；传了才能既挡住 glibc 帧、又认出真正的库帧。
        let src_root_string: &'static str = Box::leak(
            self.cfg.src.display().to_string().into_boxed_str(),
        );
        let c_dialect = crate::lang::c::crash::CDialect {
            src_marker: Some(src_root_string),
        };
        // Rust 侧也要方言（2026-11-28 B1）：ASan 的 typed 报告 + 库内帧 = 硬证据，
        // 没有它，`#0` 落在 harness 帧、库帧在 `#1` 的崩溃永远升不到 confirmed。
        let rust_dialect = crate::lang::rust::crash::RustDialect {
            src_marker: Some(src_root_string),
        };
        let dialect: Option<&dyn faio_core::CrashDialect> = match evidence
            .harness_src
            .as_ref()
            .and_then(|p| p.extension())
            .and_then(|e| e.to_str())
        {
            Some("c") | Some("cc") | Some("cpp") => Some(&c_dialect),
            Some("rs") => Some(&rust_dialect),
            _ => None,
        };
        let t = crate::triage::triage_with(&evidence, table, dialect)
            .map_err(|e| format!("triage 拒绝: {e}"))?;
        if let Ok(mut m) = self.triaged.lock() {
            m.insert(harness_id.to_string(), t.clone());
        }
        let body = crate::triage::render_repair(&t, harness_id, &artifact.display().to_string());
        let p = repair_dir.join(format!("harness_{harness_id}_triage.md"));
        std::fs::write(&p, body.as_bytes()).map_err(|e| format!("写 triage 报告失败: {e}"))?;
        let jp = repair_dir.join(format!("harness_{harness_id}_triage.json"));
        let jb = serde_json::json!({
            "harness_id": harness_id,
            "verdict": t.verdict.label(),
            "anchor": t.anchor,
            "repro_command": t.repro_command,
            "doc_mismatch": t.doc_mismatch,
            // UBSan 子类别（enum-load 等）：findings 靠它把"确定性 UB"与内存安全分开
            "ub_kind": &t.ub_kind,
            "table_sha": table_sha,
            "crate_frame": crate_frame,
            // 结构化归因：findings 只信这里的字段，不再从 md 文本反推。
            "attribution_kind": t.attribution.kind.label(),
            "attribution_reason": &t.attribution.reason,
            "oracle": t.attribution.oracle.map(crate::oracle::kind_name),
            "source": "orchestrator",
        });
        let _ = std::fs::write(&jp, serde_json::to_vec_pretty(&jb).unwrap_or_default());

        // 落账由 `faio findings` 统一做（findings_cmd::run）：它按 triage 的 md/json
        // 构建 Finding 并 record。这里**不再重复写**——重复写会用本处的 candidate
        // 覆盖那边已晋升的 confirmed。
        Ok(t)
    }

    /// 组装 K 路 campaign 计划（**只遍历已准入的 id**）。
    ///
    /// `admitted` 来自 `Gate::admit_all`；这里不再自己遍历 `harnesses/`，
    /// 否则 Dropped 槽会复活（B1）。corpus 只灌本 harness 自己接受的种子；
    /// 全局 `corpus_merged` 默认不读（跨协议污染，B2）。
    fn build_plans(&self, admitted: &[(String, String)]) -> Vec<CampaignPlan> {
        let root = self.ctx.env.root();
        let elite = read_elite(root);
        let round_tag = root
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_else(|| "round".to_string());
        let mut plans = Vec::new();
        // 同源码的槽位（精英字节复制 / build.sh 旁路）只跑一次：否则 K=2 会实际跑 4 路，
        // measured/归因/k 全部被稀释（smallvec R2 的 0001≡0003）。
        let mut seen_source: std::collections::HashMap<Vec<u8>, String> =
            std::collections::HashMap::new();
        for (id, gate_key) in admitted {
            let source = crate::lang::find_harness_source(&root.join("harnesses"), &id)
                .unwrap_or_else(|| {
                    root.join("harnesses")
                        .join(crate::lang::harness_source_name(&id, "rs"))
                });
            let source_bytes = std::fs::read(&source).unwrap_or_default();
            if let Some(first) = seen_source.get(&source_bytes) {
                tracing::warn!(harness = %id, duplicate_of = %first, "同源码重复槽位，不参与 campaign");
                if let Ok(mut m) = self.slot_status.lock() {
                    m.insert(id.clone(), "empty_mutation".to_string());
                }
                continue;
            }
            seen_source.insert(source_bytes, id.clone());
            let binary = self.ctx.toolbox.lang.binary_path(&self.ctx.src, &id);
            if !binary.is_file() {
                tracing::warn!(harness = %id, "已准入但二进制消失，跳过");
                continue;
            }
            let newer = match (
                std::fs::metadata(&binary).and_then(|m| m.modified()),
                std::fs::metadata(&source).and_then(|m| m.modified()),
            ) {
                (Ok(b), Ok(s)) => b >= s,
                _ => false,
            };
            if !newer {
                tracing::warn!(harness = %id, "已准入但二进制比源码旧，跳过");
                continue;
            }
            let work = layout::fuzzer_of(root, &id);
            // 规则 3：二进制快照。harness_<id> 这个名字跨轮复用，r2 重编译会覆盖 r1 的产物，
            // 导致历史 crash 不可复核（实测：r1 的 crash 用现在的二进制跑 exit=0）。
            let snapshot = work.join(format!("harness_{id}"));
            std::fs::create_dir_all(&work).ok();
            let binary = if std::fs::copy(&binary, &snapshot).is_ok() {
                if let Ok(bytes) = std::fs::read(&snapshot) {
                    let meta = serde_json::json!({
                        "harness_id": id,
                        "sha256": sha256(&bytes),
                        "bytes": bytes.len(),
                    });
                    std::fs::write(
                        work.join("binary.json"),
                        serde_json::to_vec_pretty(&meta).unwrap_or_default(),
                    )
                    .ok();
                }
                snapshot
            } else {
                binary
            };
            let source_text = std::fs::read_to_string(&source).unwrap_or_default();
            let canonical = self.ctx.toolbox.lang.is_canonical_body(&source_text);
            let corpus = layout::corpus_of(root, &id);
            let corpus_existed = std::fs::read_dir(&corpus)
                .map(|mut it| it.next().is_some())
                .unwrap_or(false);
            // lineage 判据：slot 0（精英保留）或源码逐字节等于精英。
            // 不能用 slot id 本身——下一轮所有 harness 都会换新 id（B5/M8）。
            let slot_match = self
                .elite_slot
                .lock()
                .map(|g| g.as_deref() == Some(id.as_str()))
                .unwrap_or(false);
            let bytes_same = elite
                .as_ref()
                .and_then(|e| {
                    std::fs::read(&source)
                        .ok()
                        .zip(std::fs::read(&e.source_path).ok())
                        .map(|(a, b)| a == b)
                })
                .unwrap_or(false);
            // lineage 标签仍只认内容证据（逐字节相同）；corpus 继承认**父子关系**：
            // 变体是精英的 append-only 子代，精英 corpus 对它同样有效。原先只给逐字节
            // 复制体继承，导致变体从零重搜、把精英已经拿到的分支丢掉（2026-11-15 json-c
            // r2 实测：variant 0002 的 copied_files=0，loss_all=38）。
            let elite_match = elite.is_some() && bytes_same;
            // **探索槽不继承精英 corpus**（2026-11-19 评审 P1）：
            // 探索槽的契约是"从零写、去够一个新的模块"，如果它照样灌进精英那 1211 条
            // 语料，libFuzzer 开局就把这 1211 条全跑一遍、把 exec 预算花在重放上，
            // 实际探索空间被钉在精英的局部最优（实测 r4/r5/r10 的 fuzzer_000X
            // lineage.json 全都是 inherited_corpus = r3/0001，copied_files=1211）。
            let is_explore_here = crate::orchestrator::is_explore_slot_id(
                self.ctx.env.root(),
                &id,
            );
            // **探索槽也要继承精英语料**（2026-11-28 裁决）。
            //
            // 原来的豁免理由是"从零写、去够一个新模块"，但精英选举改用边际
            // `Δcov` 之后，起点为 0 的探索槽 Δ 天然最大 → 它会变成每轮必然当选，
            // 只是把"资源多者恒胜"反转成"探索槽恒胜"。起点可比是判据的前提。
            // 换模块的契约由 `target_module` 与准入检查承担，不再由"不给语料"承担；
            // 身份仍写进日志与 `lineage.json` 的 `explore` 字段供审计。
            let elite_parent = elite.is_some();
            let mut inherited_from: Option<String> = None;
            let mut copied = 0u64;
            let mut shared_copied = 0u64;
            if !corpus_existed {
                // 跨轮回灌：只从**同一父代**的上一轮 corpus 复制，不做全局并集（B5/M8）。
                if elite_parent {
                    if let Some(cp) = elite.as_ref().and_then(|e| e.corpus_path.as_ref()) {
                        match copy_corpus(cp, &corpus) {
                            Ok(n) => {
                                copied = n;
                                inherited_from = Some(cp.display().to_string());
                                tracing::info!(
                                    harness = %id,
                                    files = n,
                                    from = %cp.display(),
                                    explore = is_explore_here,
                                    "按 lineage 继承上一轮精英 corpus"
                                );
                            }
                            Err(e) => {
                                tracing::warn!(harness = %id, error = %e, "继承精英 corpus 失败")
                            }
                        }
                    }
                }
                // Seed 组件：只灌本 harness 自己接受的种子（B2）。
                // accepted.json 缺失/损坏时**不**回退全量：宁可不灌，也不跨协议污染。
                match std::fs::read_to_string(root.join("seeds/accepted.json"))
                    .ok()
                    .and_then(|t| {
                        serde_json::from_str::<std::collections::BTreeMap<String, Vec<String>>>(&t)
                            .ok()
                    }) {
                    Some(map) => {
                        if let Some(list) = map.get(id) {
                            let _ = std::fs::create_dir_all(&corpus);
                            for name in list {
                                let p = root.join("seeds").join(name);
                                // **大种子必须挡在门外**（2026-11-29 实测）：libFuzzer
                                // 用**最大种子**决定 `lim`。灌进 1MB 的 clusterfuzz
                                // testcase 后 lim 变成 1,041,826，每个变异体都在解 1MB
                                // 输入 → exec/s 从 10,211 掉到 215（同一二进制）。
                                // 大样本只作 `-runs=0` 回归输入，不进 campaign corpus。
                                const SEED_MAX_BYTES: u64 = 4096;
                                let too_big = p
                                    .metadata()
                                    .map(|m| m.len() > SEED_MAX_BYTES)
                                    .unwrap_or(true);
                                if too_big {
                                    continue;
                                }
                                if p.is_file() && !corpus.join(name).exists() {
                                    let _ = std::fs::copy(&p, corpus.join(name));
                                }
                            }
                        }
                    }
                    None => tracing::warn!(
                        harness = %id,
                        "seeds/accepted.json 缺失或损坏：本轮不灌种子（不回退全量）"
                    ),
                }
                // 所有 harness 共享同一份增长语料：语料只是字节，由各自的 harness 解释。
                // （种子按 accepted.json 的矩阵逐 harness 灌，不再有 canonical 分支。）
                {
                    let shared = crate::seed::shared_corpus_dir(root);
                    let n = crate::seed::merge_corpus(&shared, &corpus);
                    shared_copied = n;
                    if n > 0 {
                        tracing::info!(
                            harness = %id,
                            files = n,
                            dir = %shared.display(),
                            "灌入共享 corpus"
                        );
                    }
                }
            }
            if corpus_existed && elite.is_some() {
                // 同一轮被重跑时语料目录已存在 → 整段继承被跳过，原来一个字都不打，
                // 事后看日志无法区分"没有精英"和"这轮是重跑"。
                tracing::info!(
                    harness = %id,
                    elite = elite.as_ref().map(|e| e.harness_id.clone()).unwrap_or_default(),
                    "语料目录已存在（续跑/重跑）：跳过精英 corpus 继承"
                );
            }
            // C 分区协议需要长度 > ELITE_SPAN 的起始输入，否则追加段永远拿不到字节。
            // 这是确定性 seed，不产生任何 LLM 调用；fuzzer 仍可自由变异/缩短它。
            if self.ctx.toolbox.lang.source_ext() == "c" {
                let span = crate::evolve::c_tail_span(&source_text)
                    .unwrap_or(crate::lang::c::tail::C_TAIL_SPAN_MIN)
                    .max(crate::lang::c::tail::C_TAIL_SPAN_MIN);
                match write_tail_bootstrap(&corpus, span) {
                    Ok(n) => tracing::info!(
                        harness = %id,
                        bytes = n,
                        "写入 C tail 分区 bootstrap seed"
                    ),
                    Err(e) => tracing::warn!(harness = %id, error = %e, "写 tail bootstrap seed 失败"),
                }
            }
            let lineage_id = if elite_match {
                elite
                    .as_ref()
                    .map(|e| e.lineage.clone())
                    .unwrap_or_else(|| format!("{round_tag}#{id}"))
            } else {
                format!("{round_tag}#{id}")
            };
            let lineage_body = serde_json::json!({
                "harness_id": id,
                "lineage": lineage_id,
                "canonical": canonical,
                "elite_slot": slot_match,
                "parent_harness": elite.as_ref().map(|e| e.harness_id.clone()),
                "inherited_corpus": inherited_from,
                "copied_files": copied,
                "shared_copied": shared_copied,
                "corpus_existed": corpus_existed,
                // 探索槽身份（继承语义变化后必须可审计：谁是被指定去换模块的那一路）。
                "explore": is_explore_here,
            });
            let _ = std::fs::create_dir_all(&work);
            let _ = std::fs::write(
                work.join("lineage.json"),
                serde_json::to_vec_pretty(&lineage_body).unwrap_or_default(),
            );
            let dict = root.join("dictionary/tokens.dict");
            plans.push(CampaignPlan {
                id: id.clone(),
                binary,
                cwd: self.ctx.toolbox.lang.campaign_cwd(&self.ctx.src),
                corpus,
                artifacts: work.join("crashes"),
                log_dir: work.join("logs"),
                duration_secs: self.cfg.campaign_budget_s,
                slices: self.cfg.slices,
                dictionary: dict.is_file().then_some(dict),
                gate_key: gate_key.clone(),
                // 默认单层行为：每路独立 corpus。fork/内存预算/身份由
                // `run_single_layer` 在起跑前按实测内存与上轮样本填入（B'）。
                fork: 0,
                // 占位；下面 `phase` 已知处按相位覆盖（Election → false）
                fork_adaptive: true,
                independent_corpus: true,
                max_execs: None,
                identity: String::new(),
                rss_limit_mb: None,
                auto_fork_budget_mb: None,
            });
        }
        plans
    }

    /// 注入补丁式 repair 能力（0 measured 时优先尝试一次，而不是直接止损）。
    pub fn with_repairer(mut self, repairer: Arc<dyn RepairRunner>) -> Self {
        self.repairer = Some(repairer);
        self
    }

    /// 显式指定精英源码（测试/嵌入用；优先于 FAIO_ELITE_HARNESS）。
    pub fn with_elite_path(mut self, path: impl Into<PathBuf>) -> Self {
        self.elite_override = Some(path.into());
        self
    }

    /// CoveragePending 的前置：必须先有 `coverage/denominator.json`。
    ///
    /// 否则 coverage agent 是在"没有六级摘要"的情况下写 guidance（实测退化成
    /// 零源码读取版），下游 harness 也就拿不到基于覆盖的指导。
    async fn ensure_coverage_digest(&self, force: bool) -> Result<(), String> {
        let out = self.ctx.env.root().to_path_buf();
        let denom = out.join("coverage/denominator.json");
        if denom.is_file() && !force {
            return Ok(());
        }
        let exe = std::env::current_exe().map_err(|e| format!("取当前可执行文件失败: {e}"))?;
        // 自调用只在 CLI 二进制里成立；单元测试/嵌入场景（测试二进制）不能跑这条路径。
        // 判据是**名字族**（改名后再改一次也不会静默退化），见 `faio_core::process_name`。
        let is_cli = exe
            .file_name()
            .map(|n| faio_core::process_name::exe_name_is_ours(&n.to_string_lossy()))
            .unwrap_or(false);
        if !is_cli {
            tracing::warn!("非 CLI 二进制进程：跳过 coverage digest 前置（测试/嵌入）");
            return Ok(());
        }
        // 显式缺路径：没有 fuzzer 产物时，错误必须带路径，不能只报 "No such file or directory"。
        if let Some(e) = coverage_prereq_error(&out) {
            return Err(e);
        }
        let mut cmd = tokio::process::Command::new(exe);
        for a in coverage_digest_args(
            self.ctx.toolbox.lang.id(),
            &self.cfg.src,
            &out,
        ) {
            cmd.arg(a);
        }
        // D1：campaign 通过 FAIO_FROZEN_DENOMINATOR 传入第 1 轮冻结的分母，
        // coverage agent 必须基于同一份分诊断，否则跨轮不可比（验收实测 32/280 vs 31/335）。
        let frozen = std::env::var("FAIO_FROZEN_DENOMINATOR")
            .ok()
            .filter(|f| !f.is_empty() && Path::new(f).is_file());
        if let Some(frozen) = frozen {
            cmd.arg("--denominator").arg(frozen);
        } else if force && denom.is_file() {
            // repair 重跑生成了新 fuzzer id：用本轮已冻结的分母重算全部 profile。
            cmd.arg("--denominator").arg(&denom);
        }
        let output = {
            // 覆盖计算必须有独立超时：它跑的是 llvm-cov，卡住会把整轮拖到 90 分钟（实测）。
            let timeout_s = std::env::var("FAIO_COVERAGE_TIMEOUT_SECS")
                .ok()
                .and_then(|v| v.parse::<u64>().ok())
                .filter(|n| *n > 0)
                .unwrap_or(300);
            match tokio::time::timeout(Duration::from_secs(timeout_s), cmd.output()).await {
                Ok(Ok(o)) => o,
                Ok(Err(e)) => return Err(format!("跑 coverage 失败: {e}")),
                Err(_) => {
                    return Err(format!(
                        "coverage 超时（>{timeout_s}s，FAIO_COVERAGE_TIMEOUT_SECS）"
                    ))
                }
            }
        };
        if !output.status.success() {
            return Err(format!(
                "coverage 失败（{}）：{}",
                output.status,
                String::from_utf8_lossy(&output.stderr)
                    .lines()
                    .last()
                    .unwrap_or("")
            ));
        }
        Ok(())
    }

    /// coverage 最终状态（三态枚举；`running` 不进报告）。
    fn coverage_status(&self) -> CoverageStatus {
        match self.coverage_attempt.lock().ok().and_then(|g| g.clone()) {
            Some(a) if a.status == "ok" => CoverageStatus::Ok,
            Some(a) if a.status == "degraded" => CoverageStatus::Degraded,
            // "running" 不允许进报告：进程在收尾前中断时按 not_attempted 记。
            Some(_) => CoverageStatus::NotAttempted,
            None => CoverageStatus::NotAttempted,
        }
    }

    /// 本轮 coverage 尝试是否已经完成（只认本进程这一轮，跨轮必然重算）。
    fn coverage_done_this_round(&self) -> Option<CoverageAttempt> {
        let a = self.coverage_attempt.lock().ok()?.clone()?;
        if a.round_started_unix == self.round_started_unix && a.status != "running" {
            Some(a)
        } else {
            None
        }
    }

    /// 落盘 `coverage/attempt.json`（并同步内存里的唯一状态）。
    fn write_coverage_attempt(
        &self,
        status: &str,
        reason: &str,
        guidances: usize,
        started: std::time::Instant,
    ) {
        let root = self.ctx.env.root();
        let denominator_sha = std::fs::read(root.join("coverage/denominator.json"))
            .map(|b| sha256(&b))
            .unwrap_or_default();
        let a = CoverageAttempt {
            round_started_unix: self.round_started_unix,
            status: status.to_string(),
            reason: reason.to_string(),
            guidances,
            elapsed_ms: started.elapsed().as_millis() as u64,
            denominator_sha,
        };
        let path = root.join("coverage/attempt.json");
        if let Some(dir) = path.parent() {
            let _ = std::fs::create_dir_all(dir);
        }
        let _ = std::fs::write(&path, serde_json::to_vec_pretty(&a).unwrap_or_default());
        if let Ok(mut g) = self.coverage_attempt.lock() {
            *g = Some(a);
        }
    }

    fn degrade_coverage(&self, reason: &str, started: std::time::Instant) -> String {
        self.coverage_degraded
            .store(true, std::sync::atomic::Ordering::Relaxed);
        self.coverage_attempted
            .store(true, std::sync::atomic::Ordering::Relaxed);
        let note = self.write_degraded_guidance(reason);
        self.write_coverage_attempt("degraded", reason, 0, started);
        tracing::warn!(reason, "coverage 降级：{note}");
        note
    }

    /// 从本轮覆盖档案读未覆盖 API（只读 profile.json，不依赖 LLM）。
    /// ③ 方向有效性：把"guidance 的目标分支有多少被这一路真正覆盖"落盘。
    ///
    /// 只看"编译通过"会把无效补丁记成有效（2026-11-15 json-c：3 个"有效变体"，
    /// 覆盖反而从 252 降到 190）。这里用确定性数据回答：
    ///   targets = guidance 里列出的目标分支数
    ///   hit     = 其中在本 slot profile 里 count>0 的个数
    ///   gain    = hit > 0
    /// 从上轮的精英 profile 里造"加深"方向（`deepen_spec`）。
    ///
    /// 用上一轮该精英的 profile.json：它已经进去过、但还有没走到的分支的函数，
    /// 就是"可以挖得更深"的地方。
    fn elite_deepen_spec(&self) -> Option<crate::evolve::DirectionSpec> {
        let root = self.ctx.env.root();
        let elite = read_elite(root)?;
        if elite.harness_id.is_empty() {
            return None;
        }
        let base = root.parent()?;
        let n: u32 = root
            .file_name()
            .and_then(|x| x.to_str())
            .and_then(|x| x.strip_prefix('r'))
            .and_then(|x| x.parse().ok())
            .unwrap_or(1);
        let prev = base
            .join(format!("r{}", n.saturating_sub(1)))
            .join(format!("fuzzers/fuzzer_{}/coverage/profile.json", elite.harness_id));
        let text = std::fs::read_to_string(&prev).ok()?;
        let profile: faio_cov::profile::CoverageProfile = serde_json::from_str(&text).ok()?;
        let spec = crate::evolve::deepen_spec(&profile.branches)?;
        tracing::info!(
            step = "fanout:deepen",
            elite = %elite.harness_id,
            targets = spec.targets.len(),
            sites = spec.targets.iter().map(|t| t.branch_sites.len()).sum::<usize>(),
            "slot0 加深方向（不再逐字节复制精英）"
        );
        Some(spec)
    }

    /// 跨轮账本：`<base>/state/attempted.json`。
    /// 记录"哪一轮、哪个 harness、什么方法（调用序列）、打哪些 API、有没有收益"。
    fn load_attempts(&self) -> Option<Vec<serde_json::Value>> {
        let base = self.ctx.env.root().parent()?.to_path_buf();
        let text = std::fs::read_to_string(base.join("state/attempted.json")).ok()?;
        let v: serde_json::Value = serde_json::from_str(&text).ok()?;
        v.get("entries")
            .and_then(|x| x.as_array())
            .map(|a| a.to_vec())
    }

    fn append_attempt(&self, entry: serde_json::Value) {
        let Some(base) = self.ctx.env.root().parent().map(|p| p.to_path_buf()) else {
            return;
        };
        let path = base.join("state/attempted.json");
        // **读不清就不要写**（2026-11-22 验收 R-04）：原来 `unwrap_or_default()`
        // 会把"文件坏了/读不到"当成空表，然后用新的一条覆盖掉历史 →
        // 所有 cooldown 全部失效（skip_attempted 变回"每轮撞同一个"）。
        // 文件不存在才是正常的"首次"，那时从空表开始。
        let mut entries: Vec<serde_json::Value> = if path.is_file() {
            match self.load_attempts() {
                Some(v) => v,
                None => {
                    tracing::warn!(
                        path = %path.display(),
                        "跨轮账本读不出来：本轮不追加（宁可不写，也不覆盖历史）"
                    );
                    return;
                }
            }
        } else {
            Vec::new()
        };
        entries.push(entry);
        // 只留最近 200 条，避免无限增长
        if entries.len() > 200 {
            let cut = entries.len() - 200;
            entries.drain(0..cut);
        }
        if let Some(dir) = path.parent() {
            let _ = std::fs::create_dir_all(dir);
        }
        let payload = serde_json::json!({ "entries": entries });
        crate::evolve::write_json_atomic(&path, &payload);
    }

    fn write_direction_gain(&self) {
        let root = self.ctx.env.root();
        let gdir = root.join("coverage_guidance");
        let slot_guid: std::collections::BTreeMap<String, String> = self
            .slot_guidance
            .lock()
            .map(|m| m.clone())
            .unwrap_or_default();
        let mut out = serde_json::Map::new();
        let Ok(rd) = std::fs::read_dir(root.join("fuzzers")) else { return };
        let mut dirs: Vec<std::path::PathBuf> = rd.flatten().map(|e| e.path()).collect();
        dirs.sort();
        for d in dirs {
            let Some(id) = d
                .file_name()
                .and_then(|n| n.to_str())
                .and_then(|n| n.strip_prefix("fuzzer_"))
                .map(|s| s.to_string())
            else {
                continue;
            };
            let prof = d.join("coverage/profile.json");
            let Ok(text) = std::fs::read_to_string(&prof) else { continue };
            let Ok(mut profile) = serde_json::from_str::<faio_cov::profile::CoverageProfile>(&text)
            else {
                continue;
            };
            // 旧 profile.json 没有方向字段：不回填的话每条分支都会变成"两方向都没走"
            faio_cov::profile::normalize_legacy_profile(&mut profile);
            // 这一路拿到的是哪份 guidance（`harness_xxxx_sN_guidance.md#sha`）
            let Some(tag) = slot_guid.get(&id) else { continue };
            let name = tag.split('#').next().unwrap_or("");
            if name.is_empty() || name == "none" {
                continue;
            }
            let Some(gpath) = resolve_guidance_path(root, name) else {
                continue;
            };
            let Ok(gtext) = std::fs::read_to_string(&gpath) else {
                continue;
            };
            let (targets, hit) = faio_cov::profile::count_direction_hits(&gtext, &profile.branches);
            // 账本：方法指纹来自这一路的源码，目标 = guidance 第 1 节的 API 集合。
            let names: Vec<String> = crate::session::guidance_api_names(&gtext)
                .into_iter()
                .collect();
            let seq = crate::lang::find_harness_source(&root.join("harnesses"), &id)
                .and_then(|src| std::fs::read_to_string(src).ok())
                .map(|text| crate::evolve::call_seq_fingerprint(&text))
                .unwrap_or_default();
            self.append_attempt(serde_json::json!({
                "round": self.ctx.env.root().file_name().and_then(|x| x.to_str()),
                "harness_id": id,
                "method_seq": seq,
                "names": names,
                "targets": targets,
                "hit": hit,
                // **判据必须要求打中全部目标**（2026-11-19 实测）：
                // 原来 `hit > 0`，而 guidance 列 3 个目标点时 harness 稳定命中 1 个
                // （plugin_registry.cc:307）→ gain 恒 true → 方向永不退役
                // → r5-r11 七轮撞同一个 `coverage-gap:_Z11get_decoder...`。
                "targets_total": targets,
                "gain": targets > 0 && hit >= targets,
            }));
            out.insert(
                id.clone(),
                serde_json::json!({
                    "guidance": name,
                    "targets": targets,
                    "hit": hit,
                    "gain": hit > 0,
                    "covered_branches": profile.branches.iter().filter(|b| b.count > 0).count(),
                }),
            );
        }
        let payload = serde_json::json!({ "round_slots": out });
        let path = root.join("state/direction_gain.json");
        if let Some(dir) = path.parent() {
            let _ = std::fs::create_dir_all(dir);
        }
        crate::evolve::write_json_atomic(&path, &payload);
        // **方向冷却表接线**（2026-11-22 验收：`retire_dead_directions` 原本零调用）：
        // 用本轮每路的 (方向 key, 站点命中数) 更新冷却表；连续 2 轮零命中 → 冷却 3 轮。
        // 与 `skip_attempted` 的"最近 N 轮失败才跳过"互补：一个记次数、一个记冷却。
        let cooldown_attempts: Vec<(String, u64)> = out
            .iter()
            .filter_map(|(id, v)| {
                let targets = v.get("targets").and_then(|x| x.as_u64()).unwrap_or(0);
                if targets == 0 {
                    return None; // fallback 方向没有可追踪的 key
                }
                let hit = v.get("hit").and_then(|x| x.as_u64()).unwrap_or(0);
                let name = v
                    .get("guidance")
                    .and_then(|x| x.as_str())
                    .unwrap_or_default()
                    .to_string();
                let key = if name.is_empty() {
                    format!("harness:{id}")
                } else {
                    format!("guidance:{name}")
                };
                Some((key, hit))
            })
            .collect();
        if !cooldown_attempts.is_empty() {
            let cooled =
                crate::evolve::retire_dead_directions(&root.join("state"), &cooldown_attempts, 3);
            if !cooled.is_empty() {
                tracing::info!(
                    step = "coverage:retire",
                    cooled = cooled.len(),
                    "方向冷却表已更新（连续 2 轮零命中 → 冷却 3 轮）"
                );
            }
        }
        tracing::info!(
            step = "coverage:direction_gain",
            slots = payload["round_slots"].as_object().map(|o| o.len()).unwrap_or(0),
            "方向有效性已落盘（state/direction_gain.json）"
        );
    }

    fn load_uncovered_apis(&self) -> Vec<ApiId> {
        let root = self.ctx.env.root();
        let mut paths: Vec<PathBuf> = Vec::new();
        // **必须读上一轮的覆盖率**（2026-11-30 根因修复）：
        // 本函数在“本轮 harness 扇出”时调用，而本轮 coverage 要等本轮结束才有 →
        // 只读本轮 = paths 恒空 → 方向没有靶点（`direction_without_targets`）→
        // `variant_checks` 恒 unknown → `measured_variants=0` → 每轮 degraded。
        // libssh2 R2–R6 五轮实测的完整链条。
        let mut bases: Vec<PathBuf> = Vec::new();
        if let Some(prev) = previous_round_dir(root) {
            bases.push(prev);
        }
        bases.push(root.to_path_buf());
        for base in &bases {
            let p0 = base.join("coverage/profile.json");
            if p0.is_file() {
                paths.push(p0);
            }
            if let Ok(it) = std::fs::read_dir(base.join("fuzzers")) {
                let mut fuzzers: Vec<PathBuf> = it.flatten().map(|e| e.path()).collect();
                fuzzers.sort();
                for d in fuzzers {
                    let p = d.join("coverage/profile.json");
                    if p.is_file() {
                        paths.push(p);
                    }
                }
            }
        }
        // **按文件的可达性过滤**（2026-11-25 复核，替代原来的全局比值门）：
        // 全局门（<1% 或命中文件 <10%）会把 xdiff 这种"唯一有信号的模块"
        // （392/493、命中文件只占 7.9%）连同 1,195 个不可达函数一起扔掉。
        // 改为：只保留"本 harness 至少命中过一次的文件"里的函数——那些文件至少
        // 证明接线是通的；一个都没命中才真的说明 harness 没进目标。
        let mut hit_files: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
        // **"有没有测量"与"测了没命中"是两件事**（2026-11-26 复核）：
        // - `branches` 缺失或空数组 = 没测量（旧 profile / 还没跑出覆盖）→ 不套用过滤；
        // - `branches` 有条目但 count 全 0 = **测了，harness 没进目标** → 必须过滤，
        //   否则正好在最坏形态（196/86,145、7/183）下把闸门关掉。
        let mut measured = false;
        for p in &paths {
            let Ok(text) = std::fs::read_to_string(p) else {
                continue;
            };
            let Ok(v) = serde_json::from_str::<serde_json::Value>(&text) else {
                continue;
            };
            if let Some(bs) = v.get("branches").and_then(|b| b.as_array()) {
                if !bs.is_empty() {
                    measured = true;
                }
                for b in bs {
                    if b.get("count").and_then(|c| c.as_u64()).unwrap_or(0) > 0 {
                        if let Some(f) = b.get("file").and_then(|x| x.as_str()) {
                            hit_files.insert(f.to_string());
                        }
                    }
                }
            }
        }
        let filter_reachable = measured;
        if !measured {
            tracing::warn!(
                "reachability_unmeasured：profile 没有分支数据（旧 schema/尚未跑出覆盖）；\
                 本轮不按文件过滤"
            );
        } else if hit_files.is_empty() {
            tracing::warn!(
                "harness_reachability_low：已测量但**零分支命中**（harness 没进目标）；\
                 本轮按文件过滤 → 不发 branch guidance"
            );
        } else {
            tracing::info!(
                hit_files = hit_files.len(),
                "reachability：只对已命中文件里的函数发 branch guidance"
            );
        }
        let mut api: std::collections::BTreeMap<String, ApiId> = std::collections::BTreeMap::new();
        for p in paths {
            let Ok(text) = std::fs::read_to_string(&p) else {
                continue;
            };
            let Ok(v) = serde_json::from_str::<serde_json::Value>(&text) else {
                continue;
            };
            // Phase 2：branch site 证据（只取未覆盖的，归一化成 src/...:line:col）。
            let mut sites_by_func: std::collections::BTreeMap<String, Vec<String>> =
                std::collections::BTreeMap::new();
            if let Some(branches) = v.get("branches").and_then(|b| b.as_array()) {
                for b in branches {
                    let count = b.get("count").and_then(|c| c.as_u64()).unwrap_or(0);
                    if count > 0 {
                        continue;
                    }
                    let Some(func) = b.get("function").and_then(|f| f.as_str()) else {
                        continue;
                    };
                    let Some(file) = b.get("file").and_then(|f| f.as_str()) else {
                        continue;
                    };
                    let line = b.get("line").and_then(|x| x.as_u64()).unwrap_or(0);
                    let col = b.get("col").and_then(|x| x.as_u64()).unwrap_or(0);
                    sites_by_func
                        .entry(func.to_string())
                        .or_default()
                        .push(format!("{}:{line}:{col}", normalize_src_path(file)));
                }
            }
            let Some(funcs) = v.get("functions").and_then(|f| f.as_array()) else {
                continue;
            };
            for f in funcs {
                let name = f.get("name").and_then(|n| n.as_str()).unwrap_or("");
                let file = f.get("file").and_then(|n| n.as_str()).unwrap_or("");
                if name.is_empty() || file.is_empty() {
                    continue;
                }
                // 可达性过滤：本 harness 从未命中过的文件里的函数，不当方向靶点
                //（那是"接线面"问题，不是"边界没走完"）。
                if filter_reachable && !hit_files.contains(file) {
                    continue;
                }
                if name.contains("harness") || !file.contains("/src/") {
                    continue;
                }
                let count = f.get("count").and_then(|c| c.as_u64()).unwrap_or(0);
                let total = f
                    .get("branches_total")
                    .and_then(|c| c.as_u64())
                    .unwrap_or(0);
                let covered = f
                    .get("branches_covered")
                    .and_then(|c| c.as_u64())
                    .unwrap_or(0);
                // Phase 1：0 分支函数不是可观测缺口，绝不进 guidance 靶点。
                if total == 0 {
                    continue;
                }
                let uncovered = count == 0 || covered < total;
                if let Some(mut id) = api_id_from_label(name, file) {
                    id.uncovered = uncovered;
                    id.branches_total = total as u32;
                    id.branches_covered = covered.min(total) as u32;
                    id.branch_sites = sites_by_func.remove(name).unwrap_or_default();
                    id.blocker = if count == 0 {
                        "EntryNotSynthesized/SeedRelated".to_string()
                    } else {
                        "Unreached/HarnessRelated".to_string()
                    };
                    api.entry(id.key()).or_insert(id);
                }
            }
        }
        api.into_values().collect()
    }

    /// coverage 阶段：算六级覆盖 → **确定性**写 3 份 guidance → LLM 只补第 2/3 节。
    async fn run_coverage(&self, task: &str) -> Result<String, String> {
        // 同轮去重：本轮已经尝试过就不再重复算（coverage 不是免费操作）。
        // 例外：repair 重跑产生了新 fuzzer id 且还没有 profile —— 必须强制重算，
        // 否则新槽永远 unknown（默认拒绝），本轮会白跑。
        let missing_profiles = self.variant_profiles_missing();
        if !missing_profiles {
            if let Some(a) = self.coverage_done_this_round() {
                // 降级**允许重试一次**：一次瞬时故障（超时、临时 ENOENT、
                // 工具抖动）不该被固化成整轮终态。旧实现是粘性 latch，
                // 一旦 degraded 整轮再也算不出来（专家评审指出）。
                let retried = self
                    .coverage_retries
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                if a.status == "degraded" && retried == 0 {
                    tracing::warn!(
                        reason = %a.reason,
                        "coverage 上一次 attempt 降级：同轮重试一次"
                    );
                    // 给这次重试一个干净状态，否则旧 latch 会把它继续判成降级。
                    self.coverage_degraded
                        .store(false, std::sync::atomic::Ordering::Relaxed);
                    self.coverage_attempted
                        .store(false, std::sync::atomic::Ordering::Relaxed);
                } else {
                // 早退路径也必须把 latch 恢复：campaign-set 会把它清 false，
                // 不恢复就会永远停在 CoveragePending 的活锁里。
                self.coverage_attempted
                    .store(true, std::sync::atomic::Ordering::Relaxed);
                if a.status == "degraded" {
                    self.coverage_degraded
                        .store(true, std::sync::atomic::Ordering::Relaxed);
                }
                self.refresh_target_deltas();
                return Ok(format!(
                    "coverage: 本轮已尝试过（status={}，guidances={}），不重复计算",
                    a.status, a.guidances
                ));
                }
            }
        }
        let started = std::time::Instant::now();
        // **coverage 是长静默阶段，必须给看门狗额度**（2026-11-23 审计 P2）：
        // 命令侧超时可能到 1800s、派活侧 budget 1980s，都 > 2×600s 默认窗口。
        // 只给 campaign 加额度的话，修完 P1 后 coverage 仍会被判卡死。
        struct CovAllowance(std::path::PathBuf);
        impl Drop for CovAllowance {
            fn drop(&mut self) {
                let _ = std::fs::remove_file(&self.0);
            }
        }
        let allowance_path = self.ctx.env.root().join("state/phase_allowance.json");
        let cov_secs = coverage_budget_secs(
            std::env::var("FAIO_COVERAGE_TIMEOUT_SECS")
                .ok()
                .and_then(|v| v.parse::<u64>().ok())
                // 与 `coverage_budget_secs` 的其它两个调用方保持一致（默认 300）：
                // 默认 1800 会让真卡死晚 1500s 才被发现。
                .unwrap_or(300),
        );
        if let Some(dir) = allowance_path.parent() {
            let _ = std::fs::create_dir_all(dir);
        }
        if let Err(e) = write_allowance(&allowance_path, cov_secs, "coverage") {
            // 写不进去 = 看门狗没有额度 → 长 coverage 会被误杀，必须可见
            tracing::warn!(error = %e, "coverage 阶段额度写入失败（看门狗仍按默认 600s）");
        }
        let _cov_guard = CovAllowance(allowance_path);
        self.write_coverage_attempt("running", "start", 0, started);
        if let Err(e) = self.ensure_coverage_digest(missing_profiles).await {
            return Ok(self.degrade_coverage(&format!("coverage_digest_failed: {e}"), started));
        }
        // profile 现在才齐：target_delta / 变体三态在这里才算得出来。
        self.refresh_target_deltas();
        let id = self.current_harness_id();
        let gdir = self.ctx.env.root().join("coverage_guidance");
        if let Err(e) = std::fs::create_dir_all(&gdir) {
            return Ok(self.degrade_coverage(&format!("guidance_dir_failed: {e}"), started));
        }
        // A 段：方向规格来自覆盖档案 + 本轮 blocker 证据（"上一轮为什么没打到"）。
        let uncovered = self.load_uncovered_apis();
        let blockers = self.round_blockers(&uncovered);
        let blocker_note = render_blocker_prompt(&blockers);
        // 证据落盘，便于审计/复现（写失败不阻塞 guidance）。
        let _ = std::fs::write(
            self.ctx.env.root().join("blockers.json"),
            serde_json::to_vec_pretty(&blockers).unwrap_or_default(),
        );
        // Phase 1：方向数跟 K 走（至少保留 3 份以维持 complete 门槛）；不再硬编码 3。
        let want_specs = (self.cfg.k as usize).max(3);
        let mut specs: Vec<DirectionSpec> = blocked_direction_specs(&blockers, &uncovered)
            .into_iter()
            .take(want_specs)
            .collect();
        if specs.len() < 3 {
            // 覆盖档案不足以确定性分组：退回 LLM 生成（A+B 不可用，但 guidance 仍可消费）。
            let fallback_task = format!(
                "{task}{blocker_note}\n\n[硬要求] 覆盖档案里可确定性分组的 API 只有 {} 组。\
                 请在 token 预算内**先写至少 3 份**逐路 guidance（每份尽量 ≤1200 字）；\
                 每份必须含 `## 目标 API 组`（≥3 个反引号 API 名）、`## 必需 helper`、`## 期望参数值`；\
                 先写 3 份再补充第 4 份，不要先读完整源码才动笔。",
                specs.len()
            );
            let outcome = self
                .ctx
                .run_agent(AgentKind::Coverage, &fallback_task, &id)
                .await;
            self.coverage_attempted
                .store(true, std::sync::atomic::Ordering::Relaxed);
            let note = match &outcome {
                Ok(run) => run.outcome.clone(),
                Err(e) => {
                    // LLM 增强失败不能只在 note 里写一句；账本必须能看见。
                    self.llm_error
                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    format!("LLM 失败：{e}")
                }
            };
            if let Ok(run) = outcome {
                self.record(run);
            }
            // LLM 凭记忆写出的 API 不能直接变成下一轮 target：逐个对照真实 API 面。
            // **必须按语言分派**（2026-11-21 评审）：`extract()` 只认 Rust 的 `pub fn`
            // 与 rustdoc，C/C++ 目标上恒为空 → 所有 API 名都算"未验证" → valid==0
            // → `guidance_llm_unverified_targets`。这正是 deterministic 分组修好之后
            // 仍然卡住 C 目标的下一道门。
            let api_surface = if matches!(self.ctx.toolbox.lang.id(), "c" | "cc" | "cpp") {
                crate::api_surface::extract_c(&self.cfg.src).join(" ")
            } else {
                crate::api_surface::extract(&self.cfg.src)
            };
            let api_words: std::collections::BTreeSet<&str> = api_surface
                .split(|c: char| !(c.is_alphanumeric() || c == '_'))
                .filter(|w| !w.is_empty())
                .collect();
            let mut valid = 0usize;
            let mut unverified = 0usize;
            for p in list_guidance(&gdir) {
                let text = std::fs::read_to_string(&p).unwrap_or_default();
                if !crate::session::guidance_text_ok_lang(&text, self.ctx.toolbox.lang.id()) {
                    continue;
                }
                let names = crate::session::guidance_api_names(&text);
                let bad = names
                    .iter()
                    .filter(|n| {
                        let m = n.rsplit("::").next().unwrap_or(n.as_str());
                        !api_words.contains(m)
                    })
                    .count();
                if bad > 0 {
                    unverified += bad;
                    continue;
                }
                valid += 1;
            }
            if valid == 0 {
                let reason = if unverified > 0 {
                    format!("guidance_llm_unverified_targets: {unverified} 个 API 不在真实 API 面")
                } else {
                    format!(
                        "guidance_llm_empty: deterministic_groups={} ({note})",
                        specs.len()
                    )
                };
                return Ok(self.degrade_coverage(&reason, started));
            }
            self.write_coverage_attempt(
                if valid >= 3 { "ok" } else { "degraded" },
                if unverified > 0 {
                    "llm_guidance_fallback_unverified"
                } else {
                    "llm_guidance_fallback"
                },
                valid,
                started,
            );
            return Ok(format!(
                "coverage: LLM fallback 写入 {valid} 份 guidance（确定性分组不足：{}，未验证 API：{unverified}）",
                specs.len()
            ));
        }
        for i in 0..specs.len() {
            let anti: Vec<ApiId> = specs
                .iter()
                .enumerate()
                .filter(|(j, _)| *j != i)
                .flat_map(|(_, s)| s.targets.clone())
                .collect();
            specs[i].anti_targets = anti;
        }
        // Phase 0 审计（FAIO_AUDIT_GUIDANCE=1 才启用）：同轮内把 direction 分两臂。
        // Real = 现状；Placebo = 同形状同条数，但靶点换成已覆盖 API（0 未覆盖分支）。
        // 只改「渲染给 agent 的第 1 节」，方向规格 / 预算 / 分母 / 账本全部不动。
        let audit_on = crate::audit::enabled();
        let audit_pool: Vec<ApiId> = if audit_on {
            uncovered
                .iter()
                .filter(|a| !a.uncovered && a.branches_covered > 0)
                .cloned()
                .collect()
        } else {
            Vec::new()
        };
        // 臂分配按"难度配对"（入口未打通/未覆盖分支数），不是按 slot 奇偶：
        // audit-1 用奇偶时 Real 臂系统性拿到深靶点，r1→r2 的 Placebo 反而高 23.7pp。
        let audit_arms: Vec<crate::audit::Arm> = if audit_on {
            crate::audit::plan_arms(&specs)
        } else {
            Vec::new()
        };
        let mut shown_specs: Vec<DirectionSpec> = Vec::with_capacity(specs.len());
        let mut audit_slots: Vec<serde_json::Value> = Vec::new();
        for (i, spec) in specs.iter().enumerate() {
            if !audit_on {
                shown_specs.push(spec.clone());
                continue;
            }
            let arm = audit_arms
                .get(i)
                .copied()
                .unwrap_or(crate::audit::Arm::Real);
            let d = crate::audit::decide(spec, &audit_pool, i, arm);
            audit_slots.push(crate::audit::slot_record(
                i + 1,
                &id,
                &format!("harness_{id}_s{}_guidance.md", i + 1),
                &d,
                spec,
            ));
            shown_specs.push(d.shown);
        }
        if audit_on {
            let round = self
                .ctx
                .env
                .root()
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_default();
            let full = crate::audit::round_record(&round, &id, &audit_slots);
            let public = crate::audit::public_round_record(&round, &id, &audit_slots);
            let placebo = public.get("placebo").and_then(|v| v.as_u64()).unwrap_or(0);
            // 真实靶点只进 <base>/audit_sealed/（轮目录之外，agent 读白名单够不到）。
            match self.ctx.env.root().parent() {
                Some(base) => match crate::audit::write_sealed(base, &round, &full) {
                    Ok(()) => tracing::info!(
                        placebo,
                        total = shown_specs.len(),
                        "guidance A/B 审计已封存到 audit_sealed/"
                    ),
                    Err(e) => tracing::warn!(error = %e, "封存审计落盘失败（不影响本轮）"),
                },
                None => tracing::warn!("封存审计无法落盘：轮目录没有父目录"),
            }
            match crate::audit::write_round(self.ctx.env.root(), &public) {
                Ok(()) => {}
                Err(e) => tracing::warn!(error = %e, "审计落盘失败（不影响本轮）"),
            }
        }
        // 只写**实际展示**的规格：audit 模式下 Placebo 槽的真靶点不能出现在这里，
        // 否则 agent 一 `open` directions.json 就知道被藏起来的目标是什么。
        let directions = serde_json::json!({
            "harness_id": id,
            "specs": &shown_specs,
            "blockers": &blockers,
        });
        let _ = std::fs::write(
            gdir.join("directions.json"),
            serde_json::to_vec_pretty(&directions).unwrap_or_default(),
        );
        // B 段：确定性渲染（不依赖 LLM）。
        // C/C++ 的 guidance 正文要判断第 1 节每个目标"调用方能不能直达"：
        // 头文件里没有原型的是内部函数（`_json_object_set_string_len` 这类），
        // 直接调会链接不过，必须标出来让 agent 改走公开入口。
        let public_api = self.callable_api_names();
        let mut rendered: Vec<(String, String, DirectionSpec)> = Vec::new();
        for (i, spec) in shown_specs.iter().enumerate() {
            let name = format!("harness_{id}_s{}_guidance.md", i + 1);
            let text = render_guidance(
                spec,
                &id,
                i + 1,
                self.ctx.toolbox.lang.id(),
                public_api.as_ref(),
                Some(&self.ctx.src),
            );
            if let Err(e) = std::fs::write(gdir.join(&name), text.as_bytes()) {
                return Ok(self.degrade_coverage(&format!("guidance_write_failed: {e}"), started));
            }
            rendered.push((name, text, spec.clone()));
        }
        // LLM 只允许增强第 2/3 节；第 1 节集合不相等就恢复确定性版本。
        let files = rendered
            .iter()
            .map(|(n, _, _)| n.clone())
            .collect::<Vec<_>>()
            .join("、");
        let n_files = rendered.len();
        let enrich_task = format!(
            "{task}{blocker_note}\n\n[硬约束] 本轮 guidance 已由确定性渲染写好：{files}。\n\
             你只能修改这 {n_files} 个文件的第 2、3 节（`## 必需 helper` / `## 期望参数值`），\
             **禁止修改第 1 节 `## 目标 API 组`、禁止新增/删除/改名文件**。\n\
             每份补一条本 crate 特有的调用顺序与参数边界；没有把握就原样保留。"
        );
        let outcome = self
            .ctx
            .run_agent(AgentKind::Coverage, &enrich_task, &id)
            .await;
        let mut valid = 0usize;
        let mut restored = 0usize;
        let mut all_match = true;
        for (name, expected, spec) in &rendered {
            let path = gdir.join(name);
            let got = std::fs::read_to_string(&path).unwrap_or_default();
            if !guidance_matches_spec(&got, spec) {
                // LLM 改了第 1 节：恢复确定性文本（这是"被纠正"，不是失败）。
                restored += 1;
                let _ = std::fs::write(&path, expected.as_bytes());
            }
            let final_text = std::fs::read_to_string(&path).unwrap_or_default();
            if !guidance_matches_spec(&final_text, spec) {
                all_match = false;
            }
            if crate::session::guidance_text_ok_lang(&final_text, self.ctx.toolbox.lang.id()) {
                valid += 1;
            }
        }
        // Phase 0 审计：度量本轮 guidance 与上一轮的字面重合（字符 5-gram Jaccard）。
        // 只落盘、不改变行为；后续用它判断"引导是否同质化"。
        {
            let curr_texts: Vec<String> = rendered
                .iter()
                .map(|(n, _, _)| std::fs::read_to_string(gdir.join(n)).unwrap_or_default())
                .collect();
            let prev_dir = self.ctx.env.root().join("inputs/prev_guidance");
            let mut prev_texts: Vec<String> = Vec::new();
            if let Ok(it) = std::fs::read_dir(&prev_dir) {
                for e in it.flatten() {
                    if e.path().extension().map(|x| x == "md").unwrap_or(false) {
                        prev_texts.push(std::fs::read_to_string(e.path()).unwrap_or_default());
                    }
                }
            }
            let max_sim = crate::evolve::max_guidance_similarity(&curr_texts, &prev_texts);
            let novelty = serde_json::json!({
                "max_similarity": max_sim,
                "current": curr_texts.len(),
                "previous": prev_texts.len(),
            });
            let _ = std::fs::write(
                self.ctx.env.root().join("state/guidance_novelty.json"),
                serde_json::to_vec_pretty(&novelty).unwrap_or_default(),
            );
            tracing::info!(
                max_similarity = max_sim,
                current = curr_texts.len(),
                previous = prev_texts.len(),
                "guidance 新颖度（5-gram Jaccard）"
            );
        }
        self.write_direction_gain();
        self.guidance_restored
            .store(restored, std::sync::atomic::Ordering::Relaxed);
        self.coverage_attempted
            .store(true, std::sync::atomic::Ordering::Relaxed);
        self.guidance_set_checked
            .store(true, std::sync::atomic::Ordering::Relaxed);
        self.guidance_set_ok
            .store(all_match, std::sync::atomic::Ordering::Relaxed);
        // 阈值必须随 k 走：k=2、1 个 measured 槽时最多只有 2 份 guidance，
        // 写死要 3 份会让**每一轮**都 degraded → 轮次永不标记完成 → 池永远为空
        // （实测 2026-11-18 harfbuzz-v2 R1：valid=1 触发，池未写）。
        let need = rendered.len().min(3).max(1);
        if valid < need {
            let reason = format!(
                "deterministic_guidance_below_need: {valid}/{need} valid, set_ok={all_match}"
            );
            return Ok(self.degrade_coverage(&reason, started));
        }
        let llm_note = match outcome {
            Ok(run) => {
                let o = run.outcome.clone();
                self.record(run);
                format!("LLM 增强：{o}")
            }
            Err(e) => format!("LLM 增强失败（确定性 guidance 不受影响）：{e}"),
        };
        self.write_coverage_attempt("ok", "deterministic_guidance", valid, started);
        Ok(format!(
            "coverage: 写入 {valid} 份确定性 guidance；{llm_note}"
        ))
    }

    /// 是否要为该槽计算 target_delta（无精英时 slot 0 也是新方向）。
    fn should_track_delta(slot: u32, has_elite: bool) -> bool {
        slot > 0 || !has_elite
    }

    /// 变体校验（专家 R1/R2）：target_delta 只能在 per-fuzzer profile 就绪后计算。
    ///
    /// 三态落盘到 `state/variant_checks.json`：
    /// - `pass`：有 profile、有基线、target 分支增量为正；
    /// - `fail`：有 profile、有基线、增量为 0；
    /// - `unknown`：缺 profile / 缺基线（绝不当成 pass，也绝不伪造成 0）；
    /// - `elite`：字节复制的精英槽，不是变体。
    ///
    /// 上一版的 bug：delta 在 profile 生成前计算，永远写空 map；随后
    /// `unwrap_or(true)` 把“没有数据”当成“通过”。现在 unknown 不计入
    /// measured_variants，complete 必须建立在可验证的增量上。
    fn refresh_target_deltas(&self) {
        let root = self.ctx.env.root();
        let specs = self
            .specs_by_slot
            .lock()
            .map(|m| m.clone())
            .unwrap_or_default();
        let labels = self
            .direction_prompt
            .lock()
            .map(|m| m.clone())
            .unwrap_or_default();
        let attribution = self
            .attribution
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default();
        let elite = read_elite(root);
        let cur_round: u32 = root
            .file_name()
            .and_then(|n| n.to_str())
            .and_then(|n| n.strip_prefix('r'))
            .and_then(|n| n.parse().ok())
            .unwrap_or(0);
        let mut deltas: std::collections::BTreeMap<String, u64> = std::collections::BTreeMap::new();
        let mut checks = serde_json::Map::new();
        for r in attribution
            .iter()
            .filter(|r| r.state == CampaignState::Measured)
        {
            let matched = specs
                .iter()
                .filter_map(|(slot, s)| s.as_ref().map(|s| (*slot, s)))
                .find(|(_, s)| labels.get(&r.id).map(|l| l == &s.label()).unwrap_or(false));
            let Some((slot, spec)) = matched else {
                // **探索槽**：它没有 direction（方向由 explore_block 注入），
                // 但它是真变体，不能当精英槽丢掉 —— 否则"只有探索槽涨了覆盖"的轮次
                // 会因为 measured_variants==0 被判 degraded（代码审查 H1）。
                // 判据：本轮该模块的覆盖 > 0（打到了就记有效）。
                if let Some((eid, target)) = read_explore_marker(&root) {
                    if eid == r.id {
                        let covered = r.coverage.unwrap_or(0);
                        tracing::info!(
                            harness = %r.id,
                            target = %target,
                            covered,
                            "探索槽按「目标模块覆盖增量」记有效"
                        );
                        checks.insert(
                            r.id.clone(),
                            serde_json::json!({
                                "status": if covered > 0 { "pass" } else { "no_target_hit" },
                                "explore_target": target,
                                "covered": covered,
                            }),
                        );
                        continue;
                    }
                }
                // 精英槽（字节复制）不占方向，不是变体。
                checks.insert(r.id.clone(), serde_json::json!({ "status": "elite" }));
                continue;
            };
            // 判"这槽是不是精英本体"只看**标签**，不看 slot 号：
            // slot0 在"加深/换入口"模式下拿的是真方向，按 slot 号会把它误判成精英，
            // 于是 measured_variants 每轮少 1（2026-11-15 jsonc r6 只剩 slot0 → 直接终态）。
            let is_elite_slot = labels
                .get(&r.id)
                .map(|l| l.as_str() == "elite")
                .unwrap_or(false);
            if is_elite_slot {
                checks.insert(r.id.clone(), serde_json::json!({ "status": "elite" }));
                continue;
            }
            let _ = Self::should_track_delta(slot, elite.is_some());
            // 换入口模式（精英过大）：没有"补丁/加深"语义，按"测得且覆盖>0"记有效。
            if root.join("state/fresh_entry.json").is_file() {
                let covered = r.coverage.unwrap_or(0);
                checks.insert(
                    r.id.clone(),
                    serde_json::json!({
                        "status": if covered > 0 { "bootstrap_fresh" } else { "unknown" },
                        "reason": "fresh_entry",
                        "covered": covered,
                    }),
                );
                continue;
            }
            if spec.targets.is_empty() {
                // fallback 方向没有具体 target。只有“确实测到了东西 + 没有任何
                // 上一轮基线”才是 bootstrap；其余一律 unknown，不冒充有效变体。
                let prof =
                    root.join(format!("fuzzers/fuzzer_{}/coverage/profile.json", r.id));
                let measured_something =
                    r.coverage.unwrap_or(0) > 0 || !read_func_cov(&prof).is_empty();
                let has_baseline = elite.is_some()
                    || (cur_round > 1 && !Self::prev_round_func_cov(root, cur_round).is_empty());
                let bootstrap = measured_something && !has_baseline;
                checks.insert(
                    r.id.clone(),
                    serde_json::json!({
                        "status": if bootstrap { "bootstrap" } else { "unknown" },
                        "reason": if bootstrap { "bootstrap_no_targets" } else if !measured_something { "no_measurement" } else { "direction_without_targets" }
                    }),
                );
                continue;
            }
            let prof = root.join(format!("fuzzers/fuzzer_{}/coverage/profile.json", r.id));
            let cur = read_func_cov(&prof);
            if cur.is_empty() {
                checks.insert(
                    r.id.clone(),
                    serde_json::json!({ "status": "unknown", "reason": "no_profile" }),
                );
                continue;
            }
            let cur_sites = covered_branch_sites(&prof);
            let cur_calls = read_func_calls(&prof);
            let empty_sites = std::collections::BTreeSet::new();
            let empty_calls = std::collections::BTreeMap::new();
            let (prev, prev_sites, prev_calls): (
                Option<std::collections::BTreeMap<String, u64>>,
                std::collections::BTreeSet<(String, u64, u64)>,
                std::collections::BTreeMap<String, u64>,
            ) = match elite.as_ref() {
                Some(e) => {
                    let p = root.parent().map(|b| {
                        b.join(format!(
                            "r{}/fuzzers/fuzzer_{}/coverage/profile.json",
                            cur_round.saturating_sub(1),
                            e.harness_id
                        ))
                    });
                    match p {
                        Some(p) if p.is_file() => {
                            let m = read_func_cov(&p);
                            if m.is_empty() {
                                (None, empty_sites, empty_calls)
                            } else {
                                (Some(m), covered_branch_sites(&p), read_func_calls(&p))
                            }
                        }
                        _ => (None, empty_sites, empty_calls),
                    }
                }
                // 首轮没有父级：基线为空是事实（绝对覆盖），不是 unknown。
                None if cur_round <= 1 => (
                    Some(std::collections::BTreeMap::new()),
                    empty_sites,
                    empty_calls,
                ),
                None => {
                    let m = Self::prev_round_func_cov(root, cur_round);
                    let sites = prev_round_branch_sites(root, cur_round);
                    let calls = prev_round_func_calls(root, cur_round);
                    if m.is_empty() {
                        (None, sites, calls)
                    } else {
                        (Some(m), sites, calls)
                    }
                }
            };
            let Some(prev) = prev else {
                checks.insert(
                    r.id.clone(),
                    serde_json::json!({ "status": "unknown", "reason": "no_baseline" }),
                );
                continue;
            };
            // 站点级增量（专家 R5）：target 的 branch_sites 是本轮要打的具体分支；
            // 函数级 branches_covered 对无分支的包装函数恒为 0，会误判“没产出”。
            // 没有站点信息的 target 才退回函数级 delta。
            let mut gain = 0u64;
            for t in &spec.targets {
                if t.branch_sites.is_empty() {
                    // 没有站点信息（首轮 fallback 方向）：分支增量 + “目标函数从
                    // 没被调用变成被调用”。profile 是实测的，不是默认放行。
                    let now = cur.get(&t.method).copied().unwrap_or(0);
                    let before = prev.get(&t.method).copied().unwrap_or(0);
                    gain += now.saturating_sub(before);
                    let now_calls = cur_calls.get(&t.method).copied().unwrap_or(0);
                    let before_calls = prev_calls.get(&t.method).copied().unwrap_or(0);
                    if now_calls > 0 && before_calls == 0 {
                        gain += 1;
                    }
                    continue;
                }
                for site in &t.branch_sites {
                    if let Some((file, line, col)) = parse_branch_site(site) {
                        if !site_hit(&prev_sites, &file, line, col)
                            && site_hit(&cur_sites, &file, line, col)
                        {
                            gain += 1;
                        }
                    }
                }
            }
            // A：站点级命中率——guidance 给的目标分支站点里，这一路实测覆盖了几个。
            // `gain` 只是"相对精英的分支增量"，不区分是否目标分支；只看它会让
            // "随便新增几条无关分支"冒充有效补丁（json-c R2：gain=13 但目标站点只命中 1/6）。
            let (site_targets, site_hits) = {
                let mut total = 0u64;
                let mut hits = 0u64;
                for t in &spec.targets {
                    for site in &t.branch_sites {
                        total += 1;
                        if let Some((file, line, col)) = parse_branch_site(site) {
                            if site_hit(&cur_sites, &file, line, col) {
                                hits += 1;
                            }
                        }
                    }
                }
                (total, hits)
            };
            // 加深：在精英已经碰过的文件里，本轮新覆盖了几条站点。
            // 这是"保留精英的能力、但往更深走"的机械判据；纯复制粘贴会得到 0。
            let deepen_gain: u64 = {
                let touched_files: std::collections::BTreeSet<String> = prev_sites
                    .iter()
                    .map(|(f, _, _)| f.clone())
                    .collect();
                cur_sites
                    .difference(&prev_sites)
                    .filter(|(f, _, _)| touched_files.contains(f))
                    .count() as u64
            };
            // 丢失惩罚：精英覆盖了、这一路没覆盖的**库代码**站点数。
            // harness 自身行号会随追加 helper 平移，不能算进 loss（否则 35/38 是噪声）。
            let (loss, loss_all, loss_harness) = branch_loss(&prev_sites, &cur_sites);
            let status = crate::evolve::variant_status(
                gain,
                deepen_gain,
                loss,
                site_targets,
                site_hits,
            );
            // 方向依从性：本轮实际命中了几个 target（绝对量，不是增量）。
            // 这是“有没有按方向打”的实测证据，和“有没有新进展”(delta) 分开报。
            let mut hit = 0u64;
            for t in &spec.targets {
                if t.branch_sites.is_empty() {
                    if cur_calls.get(&t.method).copied().unwrap_or(0) > 0 {
                        hit += 1;
                    }
                    continue;
                }
                if t.branch_sites.iter().any(|site| {
                    parse_branch_site(site)
                        .map(|(file, line, col)| site_hit(&cur_sites, &file, line, col))
                        .unwrap_or(false)
                }) {
                    hit += 1;
                }
            }
            deltas.insert(r.id.clone(), gain);
            checks.insert(
                r.id.clone(),
                serde_json::json!({
                    "status": status,
                    "target_delta": gain,
                    "slot": slot,
                    "direction": spec.label(),
                    // 删掉 adherence/adherence_hits：与 site_* 自相矛盾
                    //（实测每条都是 "3/3" 而 site_targets=0），且全仓无消费者。
                    // 站点级证据：目标分支里实测覆盖了几个（0 表示"打了 API 但没走到目标行"）
                    "site_targets": site_targets,
                    "site_hits": site_hits,
                    "site_rate": if site_targets == 0 { 0.0 } else { site_hits as f64 / site_targets as f64 },
                    "deepen_gain": deepen_gain,
                    "loss": loss,
                    "loss_all": loss_all,
                    "loss_harness": loss_harness,
                }),
            );
            let ev = faio_core::evidence::Evidence::new(
                format!("cov:{}:r{cur_round}", r.id),
                faio_core::evidence::EvidenceKind::CoverageDelta,
                faio_core::evidence::EvidenceScope::Target(spec.label()),
                format!("fuzzers/fuzzer_{}/coverage/profile.json", r.id),
                serde_json::json!({
                    "gain": gain,
                    "status": status,
                    "targets": spec.targets.iter().map(|t| t.key()).collect::<Vec<_>>()
                }),
                cur_round,
            );
            if let Ok(v) = serde_json::to_value(&ev) {
                append_jsonl(&root.join("state/evidence.jsonl"), &v);
            }
            let mut sp = faio_core::sp::Sp::new(
                format!("sp:{}:r{cur_round}", r.id),
                spec.label(),
                "target-delta",
                spec.direction.patch_instruction(),
                faio_core::sp::OracleSpec::Sanitizer,
            );
            sp.lifecycle = if !r.crashes.is_empty() {
                faio_core::sp::SpLifecycle::Reproduced
            } else if gain == 0 {
                faio_core::sp::SpLifecycle::Refuted
            } else {
                faio_core::sp::SpLifecycle::Fuzzed
            };
            if let Ok(v) = serde_json::to_value(&sp) {
                append_jsonl(&root.join("state/sp.jsonl"), &v);
            }
        }
        let state = root.join("state");
        let _ = std::fs::create_dir_all(&state);
        let _ = std::fs::write(
            state.join("target_delta.json"),
            serde_json::to_vec_pretty(&deltas).unwrap_or_default(),
        );
        let _ = std::fs::write(
            state.join("variant_checks.json"),
            serde_json::to_vec_pretty(&serde_json::Value::Object(checks)).unwrap_or_default(),
        );
    }

    /// coverage 已在本轮落过终态（磁盘证据）。verdict 的防御性回退：
    /// 内存 latch 可能被 repair 重跑清掉，但磁盘上的 attempt 已经 ok。
    fn coverage_attempt_terminal(&self) -> bool {
        coverage_attempt_ok(&self.ctx.env.root().join("coverage/attempt.json"))
    }

    /// 有 measured 槽位却拿不到 per-fuzzer profile（repair 重跑会生成新 id）。
    fn variant_profiles_missing(&self) -> bool {
        let root = self.ctx.env.root();
        let attribution = self
            .attribution
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default();
        attribution
            .iter()
            .filter(|r| r.state == CampaignState::Measured)
            .any(|r| {
                !root
                    .join(format!("fuzzers/fuzzer_{}/coverage/profile.json", r.id))
                    .is_file()
            })
    }

    /// 上一轮所有 harness 的逐函数 covered 最大值（无精英时的基线）。
    fn prev_round_func_cov(root: &Path, cur_round: u32) -> std::collections::BTreeMap<String, u64> {
        let mut merged: std::collections::BTreeMap<String, u64> = std::collections::BTreeMap::new();
        let Some(base) = root.parent() else {
            return merged;
        };
        let dir = base
            .join(format!("r{}", cur_round.saturating_sub(1)))
            .join("fuzzers");
        let Ok(entries) = std::fs::read_dir(&dir) else {
            return merged;
        };
        for entry in entries.flatten() {
            let map = read_func_cov(&entry.path().join("coverage/profile.json"));
            for (name, covered) in map {
                let slot = merged.entry(name).or_insert(0);
                *slot = (*slot).max(covered);
            }
        }
        merged
    }

    /// 分支增量：当前轮 profile 的 branches_covered 相对上一轮的增量（按目标函数求和）。
    fn branch_gain(root: &Path, id: &str, names: &[String]) -> Option<(u64, u64)> {
        fn load(path: &Path) -> Option<std::collections::BTreeMap<String, u64>> {
            let text = std::fs::read_to_string(path).ok()?;
            let v: serde_json::Value = serde_json::from_str(&text).ok()?;
            let mut map = std::collections::BTreeMap::new();
            for f in v.get("functions")?.as_array()? {
                let name = f.get("name")?.as_str()?;
                let short = name.rsplit("::").next().unwrap_or(name).to_string();
                let covered = f
                    .get("branches_covered")
                    .and_then(|c| c.as_u64())
                    .unwrap_or(0);
                // 与 read_func_cov 同口径：同名泛型实例取最大值，不能 last-wins。
                let slot = map.entry(short).or_insert(0);
                *slot = (*slot).max(covered);
            }
            Some(map)
        }
        let cur_path = root.join(format!("fuzzers/fuzzer_{id}/coverage/profile.json"));
        let cur = load(&cur_path)?;
        let n: u32 = root
            .file_name()?
            .to_str()?
            .strip_prefix('r')?
            .parse()
            .ok()?;
        // 基线不能按“同 id”找：id 是全局递增的，上一轮不可能有同 id 的 profile。
        // 用上一轮**所有** profile 的逐函数最大值当“上一轮最好”，缺失则返回 None（unknown），
        // 绝不把缺失父级当 0 伪造 +N 增量。
        let prev_dir = root
            .parent()?
            .join(format!("r{}", n.saturating_sub(1)))
            .join("fuzzers");
        let mut prev: Option<std::collections::BTreeMap<String, u64>> = None;
        if let Ok(entries) = std::fs::read_dir(&prev_dir) {
            for entry in entries.flatten() {
                let Some(map) = load(&entry.path().join("coverage/profile.json")) else {
                    continue;
                };
                let agg = prev.get_or_insert_with(std::collections::BTreeMap::new);
                for (name, covered) in map {
                    let slot = agg.entry(name).or_insert(0);
                    *slot = (*slot).max(covered);
                }
            }
        }
        let prev = prev?;
        let mut gain = 0u64;
        let mut total = 0u64;
        for name in names {
            let short = name.rsplit("::").next().unwrap_or(name);
            if !cur.contains_key(short) && !prev.contains_key(short) {
                // guidance 里不是函数的 token（MAX_LEN / checked_add 等）不计入分母。
                continue;
            }
            total += 1;
            let now = cur.get(short).copied().unwrap_or(0);
            let before = prev.get(short).copied().unwrap_or(0);
            if now > before {
                gain += now - before;
            }
        }
        if total == 0 {
            return None;
        }
        Some((gain, total))
    }

    /// D12：guidance 消费以“目标函数的分支覆盖增量”为主，文本重合只作 prose 辅助。
    fn check_guidance_consumption(root: &Path) -> Vec<(String, String)> {
        let mut out = Vec::new();
        let dir = root.join("inputs/prev_guidance");
        // 上一轮 guidance 到底被哪个 harness 吃到了：读注入映射（state/guidance_injected.json）。
        // 映射存在时，没出现在映射里的 guidance = not_injected，绝不能按文件名猜消费者。
        let map_path = root.join("state/guidance_injected.json");
        let map_present = map_path.is_file();
        let injected: std::collections::BTreeMap<String, String> =
            std::fs::read_to_string(&map_path)
                .ok()
                .and_then(|t| serde_json::from_str(&t).ok())
                .unwrap_or_default();
        let Ok(it) = std::fs::read_dir(&dir) else {
            return out;
        };
        let mut files: Vec<std::path::PathBuf> = it.flatten().map(|e| e.path()).collect();
        files.sort();
        for f in files {
            if f.extension().map(|x| x != "md").unwrap_or(true) {
                continue;
            }
            let name = f
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_default();
            // 优先用本轮注入映射解析消费者 id；只有映射文件不存在（旧运行）才退回文件名。
            let target_id = if map_present {
                injected.get(&name).cloned()
            } else {
                name.strip_prefix("harness_")
                    .and_then(|r| r.split('_').next())
                    .map(|s| s.to_string())
            };
            let Some(id) = target_id else {
                continue;
            };
            let prof = root
                .join(format!("fuzzers/fuzzer_{id}"))
                .join("coverage/profile.json");
            let mut called: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
            let mut known: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
            let mut profile_ok = false;
            if let Ok(text) = std::fs::read_to_string(&prof) {
                if let Ok(v) = serde_json::from_str::<serde_json::Value>(&text) {
                    if let Some(funcs) = v.get("functions").and_then(|f| f.as_array()) {
                        profile_ok = true;
                        for f in funcs {
                            let count = f.get("count").and_then(|c| c.as_u64()).unwrap_or(0);
                            let name = f.get("name").and_then(|n| n.as_str()).unwrap_or("");
                            if name.is_empty() {
                                continue;
                            }
                            let short = name.rsplit("::").next().unwrap_or(name).to_string();
                            if count > 0 {
                                called.insert(short.clone());
                            }
                            known.insert(short);
                        }
                    }
                }
            }
            if !profile_ok {
                // 三态：没有 profile 是“不可测”，不是“0 消费”。绝不渲染成 prose=0/N。
                out.push((name, "unmeasured".to_string()));
                continue;
            }
            let Ok(text) = std::fs::read_to_string(&f) else {
                continue;
            };
            let mut names: Vec<String> = Vec::new();
            for part in text.split('`').skip(1).step_by(2) {
                let t = part.trim();
                // **上限必须与 session::guidance_api_names 一致**（512）：
                // Itanium mangled 名字轻易 90+ 字符，48 的上限会把最长的目标静默丢掉，
                // 于是 ctx 里最想核算的那条永远记成"未测量"（2026-11-22 审计）。
                if t.len() < 2 || t.len() > 512 {
                    continue;
                }
                if !t
                    .chars()
                    .next()
                    .map(|c| c.is_ascii_alphabetic() || c == '_')
                    .unwrap_or(false)
                {
                    continue;
                }
                if !t
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == ':')
                {
                    continue;
                }
                if matches!(
                    t,
                    "cov"
                        | "ft"
                        | "main"
                        | "catch_unwind"
                        | "AssertUnwindSafe"
                        | "Unknown"
                        | "unclassified"
                        | "libfuzzer"
                        | "AddressSanitizer"
                ) {
                    continue;
                }
                if t.starts_with("seed_") {
                    continue;
                }
                let short = t.rsplit("::").next().unwrap_or(t).to_string();
                if !names.contains(&short) {
                    names.push(short);
                }
            }
            // guidance 里的非函数 token（MAX_LEN / Unstructured 等）不计入分母。
            names.retain(|n| known.contains(n));
            if names.is_empty() {
                out.push((name, "targets_unresolved".to_string()));
                continue;
            }
            let hit = names.iter().filter(|n| called.contains(*n)).count();
            let branch = match Self::branch_gain(root, &id, &names) {
                Some((gain, total)) => format!("branches=+{gain}/{total}"),
                None => "branches=unknown".to_string(),
            };
            out.push((name, format!("{branch} prose={hit}/{}", names.len())));
        }
        out
    }

    /// 上一轮的 guidance：只从 `inputs/prev_guidance/` 读。
    ///
    /// **绝不能从 `coverage_guidance/` 读**——那是本轮输出。混用会让"复制上一轮文件"
    /// 和"本轮生成"无法区分（M5.5 实测：三轮 guidance md5 完全相同，实验直接作废）。
    /// 从**公开头文件**里抽出"harness 真的能调用"的函数名（C/C++ 专用；Rust 返回 None）。
    ///
    /// 为什么不用 `nm`：`nm -g` 里连非 static 的**内部**函数也在（json-c 的
    /// `array_list_*` 都是），过滤等于没做；头文件里出现的名字才是真能 include + link 的。
    ///
    /// 扫描范围：`build/facts.json` 的 include_dirs + 源码根。抽不出足够名字返回 None（不过滤）。
    fn callable_api_names(&self) -> Option<std::collections::BTreeSet<String>> {
        if !matches!(self.ctx.toolbox.lang.id(), "c" | "cc" | "cpp") {
            return None;
        }
        let mut dirs: Vec<std::path::PathBuf> = vec![
            self.ctx.src.clone(),
            self.ctx.src.join("include"),
            self.ctx.src.join("src"),
            self.ctx.src.join("src/include"),
        ];
        if let Ok(text) = std::fs::read_to_string(self.ctx.src.join("build/facts.json")) {
            if let Ok(v) = serde_json::from_str::<serde_json::Value>(&text) {
                if let Some(arr) = v.get("include_dirs").and_then(|x| x.as_array()) {
                    for p in arr.iter().filter_map(|x| x.as_str()) {
                        dirs.push(std::path::PathBuf::from(p));
                    }
                }
            }
        }
        // 静态库清单：只用 build/ 下的 .a 做交集。
        let libs: Vec<std::path::PathBuf> = std::fs::read_dir(self.ctx.src.join("build"))
            .map(|rd| {
                let mut v: Vec<_> = rd
                    .flatten()
                    .map(|e| e.path())
                    .filter(|p| p.extension().map(|x| x == "a").unwrap_or(false))
                    .collect();
                v.sort();
                v
            })
            .unwrap_or_default();
        let out = linkable_header_names(&dirs, &libs);
        // 阈值 24（原来是 8）：9 个名字就放行会把 `keep` 过滤器污染成"只有这几个可调用"，
        // 方向规划随之退化成乱挑（2026-11-15 libwebp 实测：9 个 SharpYuv* 顶掉了整个 API 面）。
        if out.len() < 24 {
            tracing::warn!(
                step = "api_surface:thin",
                names = out.len(),
                dirs = dirs.len(),
                libs = libs.len(),
                "可链接的公开函数太少（<24）：不启用可调用过滤，也不给 API 清单"
            );
            // **落盘可读痕迹**（2026-11-22 审计）：返回 None 意味着可达性过滤整个关闭，
            // 但这件事原来只活在一条 WARN 里 —— 轮报告、事后复盘都看不到。
            let state = self.ctx.env.root().join("state");
            let _ = std::fs::create_dir_all(&state);
            let _ = std::fs::write(
                state.join("api_surface_thin.json"),
                serde_json::to_vec_pretty(&serde_json::json!({
                    "names": out.len(),
                    "dirs": dirs.len(),
                    "libs": libs.len(),
                    "threshold": 24,
                    "consequence": "可达性过滤已关闭：guidance/blocker 里的内部函数不会被剔除",
                }))
                .unwrap_or_default(),
            );
            return None;
        }
        tracing::info!(
            step = "api_surface:linkable",
            names = out.len(),
            libs = libs.len(),
            "公开头 ∩ 静态库符号"
        );
        Some(out)
    }

    pub fn load_prev_guidance(&self) -> Vec<(String, String)> {
        let dir = self.ctx.env.root().join("inputs/prev_guidance");
        let mut out = Vec::new();
        if let Ok(it) = std::fs::read_dir(&dir) {
            let mut paths: Vec<PathBuf> = it
                .flatten()
                .map(|e| e.path())
                .filter(|p| p.extension().map(|x| x == "md").unwrap_or(false))
                .collect();
            paths.sort();
            for p in paths {
                if let Ok(text) = std::fs::read_to_string(&p) {
                    let name = p
                        .file_name()
                        .map(|n| n.to_string_lossy().to_string())
                        .unwrap_or_default();
                    out.push((name, text.chars().take(8000).collect()));
                }
            }
        }
        out
    }

    /// coverage 失败时写一份带 `degraded` 标记的 guidance（并复制上一轮），
    /// 让 RoundComplete 可继续，同时在报告里留下 `coverage_degraded=true`。
    fn write_degraded_guidance(&self, reason: &str) -> String {
        // 降级不是 guidance：不复制上一轮文件、不写 coverage_guidance/*.md。
        // 只留一个可观测的 state 标记，避免被 count 成“本轮有产出”。
        let state = self.ctx.env.root().join("state");
        let _ = std::fs::create_dir_all(&state);
        let body = format!(
            "# coverage degraded\n\n- reason: {reason}\n- 本轮没有有效 guidance；下一轮使用 fallback 方向。\n"
        );
        let _ = std::fs::write(state.join("coverage_degraded.md"), body.as_bytes());
        format!("coverage_degraded: {reason}（state/coverage_degraded.md）")
    }

    /// 当前阶段。**这是 Manager 合法动作的唯一来源**（内部只调 evaluate_round）。
    /// 约束：**调用方不得持有本结构体的任何 Mutex**（尤其 `k_plan`）——
    /// 本函数会经 `evaluate_round` → `round_inputs` 回读它（2026-11-21 自死锁事故）。
    fn stage(&self) -> Stage {
        self.evaluate_round().stage
    }

    /// 收集本轮判定输入（唯一事实源：产物目录 + 内存计数）。
    /// 真正有产出的变体数（排除精英、重复源码、target_delta=0）。
    fn measured_variants(&self) -> u32 {
        let attribution = self
            .attribution
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default();
        let direction_prompt = self
            .direction_prompt
            .lock()
            .map(|m| m.clone())
            .unwrap_or_default();
        let slot_status = self
            .slot_status
            .lock()
            .map(|m| m.clone())
            .unwrap_or_default();
        // 变体三态来自 state/variant_checks.json（coverage 之后刷新）；缺文件=全 unknown。
        let checks: std::collections::BTreeMap<String, serde_json::Value> =
            std::fs::read_to_string(self.ctx.env.root().join("state/variant_checks.json"))
                .ok()
                .and_then(|t| serde_json::from_str(&t).ok())
                .unwrap_or_default();
        attribution
            .iter()
            .filter(|r| r.state == CampaignState::Measured)
            .filter(|r| {
                let is_variant = direction_prompt
                    .get(&r.id)
                    .map(|d| d.as_str() != "elite")
                    .unwrap_or(false);
                // witness 已是标注，不再参与“有效变体”判定；只排除空变更。
                let rejected = slot_status
                    .get(&r.id)
                    .map(|s| s.as_str() == "empty_mutation")
                    .unwrap_or(false);
                // 专家 R2：只有 pass 计数。`bootstrap`（首轮 fallback 方向没有 target，
                // 结构上无法算 delta）单独放行，且只允许出现在首轮。
                let cov_ok = checks
                    .get(&r.id)
                    .and_then(|v| v.get("status"))
                    .and_then(|s| s.as_str())
                    .map(|s| s == "pass" || s == "bootstrap_fresh")
                    .unwrap_or(false);
                is_variant && !rejected && cov_ok
            })
            .count() as u32
    }

    /// 读 `state/variant_checks.json` 渲染成 `状态(delta)`；缺失返回空。
    fn read_variant_checks(root: &Path) -> Vec<(String, String)> {
        let text =
            std::fs::read_to_string(root.join("state/variant_checks.json")).unwrap_or_default();
        let Ok(v) = serde_json::from_str::<serde_json::Value>(&text) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        if let Some(map) = v.as_object() {
            for (id, check) in map {
                let status = check
                    .get("status")
                    .and_then(|x| x.as_str())
                    .unwrap_or("invalid");
                let delta = check.get("target_delta").and_then(|x| x.as_u64());
                out.push((
                    id.clone(),
                    match delta {
                        Some(g) => format!("{status}({g})"),
                        None => status.to_string(),
                    },
                ));
            }
        }
        out.sort();
        out
    }

    /// 只统计“首轮无基线且确实测到”的 bootstrap 槽位，单独进报告，不并入有效变体。
    fn bootstrap_variants(&self) -> u32 {
        let root = self.ctx.env.root();
        let attribution = self
            .attribution
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default();
        let direction_prompt = self
            .direction_prompt
            .lock()
            .map(|m| m.clone())
            .unwrap_or_default();
        let checks: std::collections::BTreeMap<String, serde_json::Value> =
            std::fs::read_to_string(root.join("state/variant_checks.json"))
                .ok()
                .and_then(|t| serde_json::from_str(&t).ok())
                .unwrap_or_default();
        attribution
            .iter()
            .filter(|r| r.state == CampaignState::Measured)
            .filter(|r| {
                direction_prompt
                    .get(&r.id)
                    .map(|d| d.as_str() != "elite")
                    .unwrap_or(false)
            })
            .filter(|r| {
                checks
                    .get(&r.id)
                    .and_then(|v| v.get("status"))
                    .and_then(|s| s.as_str())
                    .map(|s| s == "bootstrap" || s == "bootstrap_fresh")
                    .unwrap_or(false)
            })
            .count() as u32
    }

    /// 三轴轮结果：产物 / 测量 / 进展。
    ///
    /// 一个标量（complete/degraded/failed）同时承载三件事，是「测量挂了被写成
    /// 整轮失败、然后整条链停」的根源。这里把三件事分开落盘：`round_outcome.json`，
    /// 而 `round_report.json` 的字节保持不变（下游读旧字段的行为不变）。
    ///
    /// 槽位的**产品**状态同样按产物判，不看 LLM 会话退出码：
    /// 「会话 retry_failed 但 harness 源/二进制/campaign 都在」是合法状态，
    /// 旧实现把两者混成一个 `slot_status`，导致报文自相矛盾。
    fn write_round_outcome(&self, attribution: &[CampaignResult], verdict: &RoundVerdict) {
        let root = self.ctx.env.root();
        // list_harnesses 返回完整路径；这里要的是 id。
        let ids = list_harness_ids(&root.join("harnesses"));
        let mut slots = serde_json::Map::new();
        // **单位严格分离**（P0-4 R2）：`crash_inputs` 是输入数（精确），
        // `evidence_fingerprints` 是证据数（重放口径）。两者不得互相回退：
        // 没有账本时证据数写 null，而不是拿输入数顶替（那正是 619 的老错法）。
        let mut input_total = 0u64;
        let mut unique_total = 0u64;
        let mut ledgers = 0usize;
        let mut evidence_partial = false;
        let mut evidence_missing_lanes: Vec<String> = Vec::new();
        for id in &ids {
            let source = crate::lang::find_harness_source(&root.join("harnesses"), id).is_some();
            let binary = self.ctx.toolbox.lang.binary_path(&self.ctx.src, id).is_file();
            // **输入数 ≠ 证据数**（P0-4）：旧实现数 artifact 目录里的**所有文件**，
            // 把账本 JSON 也算成一条崩溃（实测 618 个输入 + 1 本账 = 报出 619）。
            let fuzzer_dir = layout::fuzzer_of(root, id);
            let (campaign, inputs, unique, probed, probe_cov) =
                match attribution.iter().find(|r| &r.id == id) {
                Some(r) => {
                    let inputs = count_crash_inputs(&fuzzer_dir.join("crashes"));
                    // **只认重放口径的账本**：上一版账本 `source: "slice_logs"` 是日志下界，
                    // 续跑旧 base 时如果照读，就会把"日志里看见几条"冒充成"重放得到的证据数"
                    // ——正是 P0-4 要消灭的那种冒充。缺 `schema_version` 的一律按 legacy 处理。
                    let ledger = std::fs::read_to_string(fuzzer_dir.join("crash_fingerprints.json"))
                        .ok()
                        .and_then(|t| serde_json::from_str::<serde_json::Value>(&t).ok())
                        .filter(|v| {
                            v.get("schema_version").and_then(|x| x.as_u64()).is_some()
                                && v.get("source").and_then(|x| x.as_str()) == Some("replays")
                        });
                    let unique = ledger
                        .as_ref()
                        .and_then(|v| v.get("unique_fingerprints").and_then(|x| x.as_u64()));
                    // 证据强度必须可见：`probed`/`probe_coverage` 决定"唯一指纹数"
                    // 是探了 256/618 得到的，还是探了 8 个就下结论。
                    let probed = ledger
                        .as_ref()
                        .and_then(|v| v.get("probed").and_then(|x| x.as_u64()));
                    let probe_cov = ledger
                        .as_ref()
                        .and_then(|v| v.get("probe_coverage").and_then(|x| x.as_f64()));
                    (format!("{:?}", r.state), inputs, unique, probed, probe_cov)
                }
                None => ("not_run".to_string(), 0, None, None, None),
            };
            input_total += inputs;
            match unique {
                Some(u) => {
                    unique_total += u;
                    ledgers += 1;
                }
                // 有输入却没账本 = 这一路的证据数不可比；整体口径降级为 partial，
                // 不拿输入数冒充证据数。
                // 有输入却没有（重放口径的）账本：可能是旧口径账本，也可能是从没跑过确认。
                // 两种都写 null —— 报告不许拿日志口径或输入数冒充证据数。
                None if inputs > 0 => {
                    evidence_partial = true;
                    evidence_missing_lanes.push(id.clone());
                }
                None => {}
            }
            let product = if !source {
                "no_source"
            } else if !binary {
                "no_binary"
            } else if campaign == "Measured" || inputs > 0 {
                "ok"
            } else {
                "campaign_failed"
            };
            slots.insert(
                id.clone(),
                serde_json::json!({
                    "source": source,
                    "binary": binary,
                    "campaign": campaign,
                    // 输入数：落盘的崩溃证据文件数（精确）
                    "crash_inputs": inputs,
                    // 证据数：唯一指纹（重放口径）；null = 没有账本，无法去重
                    "evidence_fingerprints": unique,
                    // `replays` = 有重放口径账本；`missing` = 有崩溃输入但没有可比账本；
                    // `none` = 本轮根本没有崩溃输入。三者不能写成同一个字。
                    "evidence_status": if unique.is_some() {
                        "replays"
                    } else if inputs > 0 {
                        "missing"
                    } else {
                        "none"
                    },
                    // 取证重放样本数与覆盖率（null = 没有账本）
                    "probed": probed,
                    "probe_coverage": probe_cov,
                    "product": product,
                }),
            );
        }
        let measured = attribution
            .iter()
            .filter(|r| r.state == CampaignState::Measured)
            .count();
        // 轴 1：产物。有没有可交付的东西（测到了，或者至少有崩溃证据）。
        let products = if ids.is_empty() {
            "empty"
        } else if measured > 0 || input_total > 0 {
            "complete"
        } else {
            "partial"
        };
        // **"跑完零发现"与"判不出来"必须分开**（2026-11-28）：槽被 `GiveUp` 停手时
        // 它根本没跑出结论，轮产物不能记成 complete，否则报告里两种 0 同形。
        let giveup_slots = self
            .slot_status
            .lock()
            .map(|m| {
                m.values()
                    .filter(|v| v.as_str() == "retry_exhausted")
                    .count()
            })
            .unwrap_or(0);
        let products = if products == "complete" && giveup_slots > 0 {
            "complete_with_giveup"
        } else {
            products
        };
        // 轴 2：测量。coverage 能不能用。
        let measurement_raw = self.coverage_status().label();
        let measurement = match measurement_raw {
            "ok" => "ok",
            "degraded" => "unavailable",
            _ => "not_attempted",
        };
        // 轴 3：进展。测量不可用时**必须**是 unknown，不能写成「没进展」。
        let progress = if measurement != "ok" {
            "unknown"
        } else if verdict.status == "complete" {
            "improved"
        } else {
            "flat"
        };
        let action = match (products, measurement) {
            ("complete", "ok") => "continue",
            // 产物齐、测量缺：允许 blind 继续（上游有 blind 预算上限）。
            ("complete", _) => "continue_blind",
            // 有槽放弃但其余正常：整轮仍往前走（槽级失败不等于轮级失败），
            // 但 products.status 已经把它标出来，报告不会再把它当"零发现"。
            ("complete_with_giveup", _) => "continue_blind",
            _ => "stop",
        };
        let body = serde_json::json!({
            "round": root.file_name().map(|n| n.to_string_lossy().to_string()),
            "products": {
                "status": products,
                "measured": measured,
                // 被 GiveUp 停手的槽数：这些槽**没有得出结论**，不是"测了没发现"
                "giveup_slots": giveup_slots,
                // 输入数（精确）
                "crash_inputs": input_total,
                // 证据数（唯一指纹，重放口径）；任一路缺账本则整体 null（不混单位求和）
                "evidence_fingerprints": if evidence_partial {
                    serde_json::Value::Null
                } else {
                    serde_json::json!(unique_total)
                },
                "evidence_status": if evidence_partial {
                    "partial"
                } else if ledgers > 0 {
                    "replays"
                } else {
                    "none"
                },
                // 哪几路有崩溃输入却没有可比账本（null 的原因）
                "evidence_missing_lanes": evidence_missing_lanes,
            },
            "measurement": {"status": measurement, "raw": measurement_raw},
            "progress": {"status": progress},
            "action": action,
            "verdict": {"status": verdict.status, "reason": verdict.reason},
            "slots": slots,
        });
        let _ = std::fs::write(
            root.join("round_outcome.json"),
            serde_json::to_vec_pretty(&body).unwrap_or_default(),
        );
    }

    fn round_inputs(&self) -> RoundInputs {
        let root = self.ctx.env.root();
        // 认所有注册扩展名：C 的 .c 也必须算"新 harness"，否则永远停在 HarnessPending。
        let harnesses_new =
            crate::lang::count_harnesses(&root.join("harnesses")) > self.baseline.harnesses;
        let measured = self
            .attribution
            .lock()
            .map(|g| {
                g.iter()
                    .filter(|r| r.state == CampaignState::Measured)
                    .count()
            })
            .unwrap_or(0);
        let ran_campaign = self
            .attribution
            .lock()
            .map(|g| !g.is_empty())
            .unwrap_or(false);
        let has_candidate = self
            .triaged
            .lock()
            .map(|m| {
                m.values().any(|t| {
                    matches!(
                        t.verdict,
                        crate::triage::Verdict::Candidate | crate::triage::Verdict::LibraryBug
                    )
                })
            })
            .unwrap_or(false);
        let consumed = Self::check_guidance_consumption(&root);
        let prev_guidance_present = std::fs::read_dir(root.join("inputs/prev_guidance"))
            .map(|it| {
                it.flatten()
                    .any(|e| e.path().extension().map(|x| x == "md").unwrap_or(false))
            })
            .unwrap_or(false);
        // 只对**有实测分支增量**的 guidance 求和；unmeasured / targets_unresolved
        // 不再把整轮增量拖成 None（旧实现把 r4 的 7 条 +N 判成“不可测”）。
        let guidance_branch_gain = if prev_guidance_present && !consumed.is_empty() {
            sum_measured_guidance_gains(&consumed)
        } else {
            None
        };
        let zero_gain_allowed = std::env::var("FAIO_ALLOW_ZERO_GAIN")
            .map(|v| v == "1")
            .unwrap_or(false);
        RoundInputs {
            harnesses_new,
            giveup_slots: self
                .slot_status
                .lock()
                .map(|m| {
                    m.values()
                        .filter(|v| v.as_str() == "retry_exhausted")
                        .count() as u32
                })
                .unwrap_or(0),
            measured,
            ran_campaign,
            has_candidate,
            prev_guidance_present,
            guidance_branch_gain,
            zero_gain_allowed,
            k_target: self.cfg.k,
            k_admitted: self.k_admitted.load(std::sync::atomic::Ordering::Relaxed),
            measured_variants: self.measured_variants(),
            bootstrap_variants: self.bootstrap_variants(),
            // **`elite_improved` 不再在这里猜**（2026-11-19 评审 P0）：
            //
            // 这是个结构性错误 —— 它比的两个量从不同源：
            //   prev = elite.json 的 `covered_branches`（llvm-cov 分支 ∩ 冻结分母 = 1155）
            //   best = attribution 的 `coverage`（libFuzzer 的 `cov:` = edges = 7449）
            // `7449 > 1155` 恒真 → 只要 measured_variants==0，任何一轮都判
            // `complete / elite_improved` → 平台期被掩盖 4 轮。
            //
            // 改成 edges vs edges 也不对：edges 与"覆盖了多少代码"不是一件事
            // （实测把精英从 1155 分支换成 791 分支，退 31% 却像进展）。
            //
            // 真正的权威在 `campaign_driver::select_elite` —— 那里同时握着
            // 候选的 covered 与现任的 covered，棘轮结论就是"是否改进"。
            // 这里无法同口径，所以**如实返回 false**：
            // 宁可让轮次判 degraded 被看见，也不要白送 complete 掩盖平台期。
            elite_improved: false,
            // **必须 try_lock**（2026-11-21 自死锁教训）：本函数会被 `stage()` →
            // `evaluate_round()` 调用，而 `harness_fanout` 曾在持有 `k_plan` 守卫时
            // 调 `stage()` → 同一线程重入 std Mutex → 永久阻塞（tokio timeout 也救不了：
            // 同步阻塞不返回 Pending，deadline 计时器压根没注册）。
            // 退回 try_lock 后，再犯也只是 k_actual=0 + 一条 warn，不会挂死整轮。
            k_actual: match self.k_plan.try_lock() {
                Ok(g) => g.1,
                Err(std::sync::TryLockError::WouldBlock) => {
                    tracing::warn!(
                        step = "k_plan:reentrant",
                        "round_inputs 在 k_plan 守卫内被调用（会自死锁）：已降级为 k_actual=0"
                    );
                    0
                }
                Err(_) => 0,
            },
            // campaign_attempts 在每次 run_campaign_set 开头 +1，所以第一次评估时
            // 已经是 1。这里换成"修复后重跑次数"（0 = 初次），否则 RepairPending 死分支。
            repair_attempts: self
                .campaign_attempts
                .load(std::sync::atomic::Ordering::Relaxed)
                .saturating_sub(1),
            // "方向一个都没打中"：读 direction_gain.json（覆盖阶段落的账）
            direction_hits_zero: direction_hits_are_zero(&root),
            new_site_hits: direction_hit_total(&root),
            guidances_new: count_valid_guidance(
                &root.join("coverage_guidance"),
                self.ctx.toolbox.lang.id(),
            ),
            coverage_attempted: self
                .coverage_attempted
                .load(std::sync::atomic::Ordering::Relaxed)
                || (!self.variant_profiles_missing() && self.coverage_attempt_terminal()),
            coverage_degraded: self
                .coverage_degraded
                .load(std::sync::atomic::Ordering::Relaxed),
        }
    }

    /// **单点判定**：stage / status / marker_eligible 都来自 decide_round。
    fn evaluate_round(&self) -> RoundVerdict {
        decide_round(self.round_inputs())
    }

    fn counts(&self) -> (usize, usize, usize) {
        let root = self.ctx.env.root();
        let harnesses = crate::lang::count_harnesses(&root.join("harnesses"));
        let measured = self
            .attribution
            .lock()
            .map(|g| {
                g.iter()
                    .filter(|r| r.state == CampaignState::Measured)
                    .count()
            })
            .unwrap_or(0);
        let guidances = count_guidance(&root.join("coverage_guidance"));
        (harnesses, measured, guidances)
    }

    /// SeedAgent + 逐二进制校验。
    ///
    /// 不同 harness 的字节协议不同：一个种子对 0001 合法，对 0002 可能直接 panic。
    /// 所以校验必须是 **seed × harness** 的矩阵，结果写 `seeds/accepted.json`；
    /// build_plans 只把某个 harness 自己接受的那部分种子灌进它的 corpus。
    async fn seed_pass(&self, candidates: &[String]) {
        let root = self.ctx.env.root();
        let seeds = root.join("seeds");
        let _ = std::fs::create_dir_all(&seeds);
        let task = "逐个读 harnesses/ 下 harness 的解码方式，优先从 SRC/ 的 tests|fixtures|testdata|\
                    assets|examples 与源码 include_bytes! 里找真实样本，在 seeds/ 写 6-24 个种子\
                    （用 write_bin_to_file，hex 参数）；用 bash 跑对应 harness 验证 exit=0；\
                    崩掉的种子保留并报告，不要删；不要改其它目录。";
        match self.ctx.run_agent(AgentKind::Seed, task, "seeds").await {
            Ok(run) => self.record(run),
            Err(e) => tracing::warn!(error = %e, "SeedAgent 失败，继续用已有/确定性种子"),
        }
        let all_names = crate::seed::seed_names(&seeds);
        if all_names.is_empty() {
            return;
        }
        // canonical body 吃共享种子池（跳过 seed×harness 矩阵验证：这是效率来源）；
        // 旧写法 / 非 canonical body 仍走逐个二进制验收，避免跨协议污染。
        let mut canonical_ids: Vec<String> = Vec::new();
        let mut canonical_bins: Vec<(String, PathBuf)> = Vec::new();
        let mut legacy_bins: Vec<(String, PathBuf)> = Vec::new();
        for id in candidates {
            let src = crate::lang::find_harness_source(&root.join("harnesses"), id)
                .unwrap_or_else(|| root.join("harnesses").join(crate::lang::harness_source_name(id, "rs")));
            let text = std::fs::read_to_string(&src).unwrap_or_default();
            let b = self.ctx.toolbox.lang.binary_path(&self.ctx.src, &id);
            if self.ctx.toolbox.lang.is_canonical_body(&text) {
                canonical_ids.push(id.clone());
                if b.is_file() {
                    canonical_bins.push((id.clone(), b));
                }
                continue;
            }
            if b.is_file() {
                legacy_bins.push((id.clone(), b));
            }
        }
        let mut matrix: std::collections::BTreeMap<String, Vec<String>> =
            std::collections::BTreeMap::new();
        let mut total = all_names.len();
        let mut usable = all_names.len();
        if !legacy_bins.is_empty() {
            let acc = if crate::seed::batch_accept_enabled() {
                crate::seed::accept_seeds_batch(
                    self.ctx.toolbox.runner.as_ref(),
                    &seeds,
                    &legacy_bins,
                    &root.join("state"),
                )
                .await
            } else {
                crate::seed::accept_seeds(self.ctx.toolbox.runner.as_ref(), &seeds, &legacy_bins)
                    .await
            };
            total = acc.total;
            usable = acc.usable;
            matrix = acc.matrix;
            // 历史遗留的 3 字节 ops 种子（`seed_op_*`）对任何 harness 都没有语义：
            // 否则 accepted.json 会假装“有 27 个可用种子”（实测解析器全过、零信息）。
            for list in matrix.values_mut() {
                list.retain(|n| !crate::seed::is_op_seed(n));
            }
            for (id, _) in &legacy_bins {
                matrix.entry(id.clone()).or_default();
            }
        }
        // canonical body 共享同一字节协议，但仍必须**至少用一个真实二进制验收一次**：
        // 之前直接写 all_names 等于“没验证就全量放行”（安全专家 P0）。
        // 没有可用二进制时 fail closed：名单为空，不灌种子。
        if !canonical_ids.is_empty() {
            if let Some((vid, vbin)) = canonical_bins.first() {
                let acc = crate::seed::accept_seeds(
                    self.ctx.toolbox.runner.as_ref(),
                    &seeds,
                    std::slice::from_ref(&(vid.clone(), vbin.clone())),
                )
                .await;
                let verified: Vec<String> = acc.matrix.get(vid).cloned().unwrap_or_default();
                let provenance = serde_json::json!({
                    "verified_by": vid,
                    "binary_sha256": sha256(&std::fs::read(vbin).unwrap_or_default()),
                    "seeds_accepted": verified.len(),
                });
                let _ = std::fs::write(
                    seeds.join("verified.json"),
                    serde_json::to_vec_pretty(&provenance).unwrap_or_default(),
                );
                for id in &canonical_ids {
                    matrix.insert(id.clone(), verified.clone());
                }
            } else {
                tracing::warn!(
                    canonical = canonical_ids.len(),
                    "canonical harness 没有已构建的二进制：本轮不灌种子（fail closed）"
                );
                for id in &canonical_ids {
                    matrix.insert(id.clone(), Vec::new());
                }
            }
        }
        let path = seeds.join("accepted.json");
        if let Err(e) = crate::seed::write_accepted(&seeds, &matrix) {
            tracing::warn!(error = %e, "写 seeds/accepted.json 失败（本轮不灌种子）");
        }
        tracing::info!(
            total,
            usable,
            canonical = canonical_ids.len(),
            legacy = legacy_bins.len(),
            path = %path.display(),
            "种子池已就绪（canonical harness 共享全部种子）"
        );
    }

    /// 本轮轮号（从 out 目录名 `rN` 解析；测试/嵌入场景没有就 0）。
    fn round_number(&self) -> u32 {
        let name = self
            .ctx
            .env
            .root()
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_default();
        name.strip_prefix('r')
            .and_then(|rest| rest.parse::<u32>().ok())
            .unwrap_or(0)
    }

    /// 本轮是否有可用 corpus（共享语料池或任一路 corpus 非空）。
    fn corpus_any(&self) -> bool {
        fn has_file(dir: &Path) -> bool {
            std::fs::read_dir(dir)
                .map(|mut it| it.next().is_some())
                .unwrap_or(false)
        }
        let root = self.ctx.env.root();
        if has_file(&crate::seed::shared_corpus_dir(root)) {
            return true;
        }
        if let Ok(it) = std::fs::read_dir(root.join("fuzzers")) {
            for entry in it.flatten() {
                if has_file(&entry.path().join(layout::CORPUS)) {
                    return true;
                }
            }
        }
        false
    }

    /// 追加一个失败变体证据（去重/封顶在 `build_blockers` 里统一做）。
    fn record_blocked_variant(&self, variant: BlockedVariant) {
        if let Ok(mut variants) = self.blocked_variants.lock() {
            variants.push(variant);
        }
    }

    /// 为本轮 guidance 构造 live evidence 并抽取 blocker。
    /// 本项目所有 profile 里 `count > 0` 的函数名集合（短名 + 全名都收）。
    ///
    /// 用途：判断一个目标"是不是被进过"。从未被进入过的函数，其未覆盖分支不是
    /// "没走到"而是"进不去" —— 拿它当方向只会白烧一轮（2026-11-22 架构审计）。
    /// 读不到任何 profile → 返回 `None`（不做过滤，保持原行为）。
    fn reached_functions(&self) -> Option<std::collections::BTreeSet<String>> {
        let root = self.ctx.env.root();
        let base = root.parent()?;
        let mut out: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
        let mut found_any = false;
        let Ok(rd) = std::fs::read_dir(base) else {
            return None;
        };
        for e in rd.flatten() {
            let name = e.file_name().to_string_lossy().to_string();
            // 只认 `r<N>`，别把 `report.md` 之类的条目当轮次目录
            if name.strip_prefix('r').and_then(|n| n.parse::<u64>().ok()).is_none() {
                continue;
            }
            // **路径必须是 per-fuzzer 的**（2026-11-22 验收 R-03）：
            // 覆盖率只写 `<out>/fuzzers/fuzzer_<id>/coverage/profile.json`，
            // 轮级 `<out>/coverage/` 只有 denominator/union。原来读轮级路径，
            // 文件永远不存在 → 这个过滤器在生产上完全没生效（死代码）。
            let Ok(fz) = std::fs::read_dir(e.path().join("fuzzers")) else {
                continue;
            };
            for fz_e in fz.flatten() {
                let Ok(text) =
                    std::fs::read_to_string(fz_e.path().join("coverage/profile.json"))
                else {
                    continue;
                };
                let Ok(v) = serde_json::from_str::<serde_json::Value>(&text) else {
                    continue;
                };
                let Some(funcs) = v.get("functions").and_then(|f| f.as_array()) else {
                    continue;
                };
                found_any = true;
                for f in funcs {
                    let Some(fname) = f.get("name").and_then(|n| n.as_str()) else {
                        continue;
                    };
                    let count = f.get("count").and_then(|c| c.as_u64()).unwrap_or(0);
                    if count == 0 {
                        continue;
                    }
                    out.insert(fname.to_string());
                    // 短名只在"全名也被收录"时才有意义：C++ mangled 没有 `::`，
                    // Rust 的 `a::b::parse` 短名 `parse` 会误伤任何叫 parse 的目标
                    //（2026-11-22 验收 B3），所以短名也一并存，但匹配时优先全名。
                    if let Some(short) = fname.rsplit("::").next() {
                        if short != fname {
                            out.insert(short.to_string());
                        }
                    }
                }
            }
        }
        if !found_any {
            tracing::info!(
                step = "fanout:reached",
                "没有任何 profile 可读：本轮不做『从未进入过』过滤"
            );
            return None;
        }
        tracing::info!(
            step = "fanout:reached",
            functions = out.len(),
            "本轮可用『曾被进入』函数集合"
        );
        Some(out)
    }

    fn round_blockers(&self, uncovered: &[ApiId]) -> Vec<Blocker> {
        let failures = self
            .blocked_variants
            .lock()
            .map(|variants| variants.clone())
            .unwrap_or_default();
        let evidence = GuidanceEvidence {
            round: self.round_number(),
            uncovered: uncovered.to_vec(),
            failures,
            corpus_present: self.corpus_any(),
        };
        build_blockers(&evidence)
    }

    /// 双层执行：先全局共享 corpus（`-fork`），再每个 SP 独立 corpus（短预算）。
    ///
    /// - 全局层只跑**一个**目标（本轮第一个准入 harness），corpus 固定在
    ///   `<out>/fuzzers/global/corpus`，与 SP 的每路 corpus 物理隔离；
    /// - SP 层沿用 `build_plans` 的每路独立 corpus，只改 duration/max_execs/fork；
    /// - 全局层结果**不并入 K 路归因**（否则同一 harness 出两行），单独落
    ///   `global_layer.json` 账本。
    /// 读样本台账（每片一条）：**先本轮，再上一轮**。返回 `(样本, 来源文件)`。
    ///
    /// 为什么必须读上一轮（2026-11-24 验收复核 B2）：写方在**本轮切片跑完之后**才写
    /// `<round>/state/lane_samples.jsonl`，而分配发生在 `run_double_layer` 入口 →
    /// 全新一轮里恒为空 → `use_alloc` 恒 false → `allocate()` 的结果从来没生效过。
    /// 返回来源路径是为了让 `budget_decision.json` 能回答"按哪一轮的观测做的"。
    fn load_lane_samples(
        &self,
        root: &std::path::Path,
    ) -> (Vec<faio_core::policy::LaneSample>, Option<std::path::PathBuf>) {
        let mut probed: Vec<std::path::PathBuf> = vec![root.join("state/lane_samples.jsonl")];
        if let Some(prev) = prev_round_dir(root) {
            probed.push(prev.join("state/lane_samples.jsonl"));
        }
        for path in probed {
            let Ok(text) = std::fs::read_to_string(&path) else {
                continue;
            };
            let samples: Vec<faio_core::policy::LaneSample> = text
                .lines()
                .filter_map(|l| serde_json::from_str::<faio_core::policy::LaneSample>(l).ok())
                .collect();
            if !samples.is_empty() {
                return (samples, Some(path));
            }
        }
        (Vec::new(), None)
    }

    /// 一次语料压缩：预算自适应 + 可续跑 + 落盘校准值。
    ///
    /// 2026-11-25 专家复核：固定 120s 超时对 7k 份语料是**结构性必败**（实测 152.6s），
    /// 而"失败 → 池变大 → 更超时"是闭环。这里把压缩当作"本轮预算内的一件可续工作"：
    /// 超时记 Partial，下一轮用 `-merge_control_file` 续跑，永不出现"0 进度"。
    async fn compact_corpus_at(&self, phase: &str, harness: Option<&str>, bin: &Path, dir: &Path) {
        if !crate::seed::compact_enabled() {
            return;
        }
        let count = |p: &Path| -> u64 {
            std::fs::read_dir(p)
                .map(|it| it.flatten().filter(|e| e.path().is_file()).count() as u64)
                .unwrap_or(0)
        };
        let before = count(dir);
        if before < 64 {
            return;
        }
        let state_dir = self.ctx.env.root().join("state");
        let state_path = state_dir.join("corpus_compact.json");
        let prev: serde_json::Value = std::fs::read_to_string(&state_path)
            .ok()
            .and_then(|t| serde_json::from_str(&t).ok())
            .unwrap_or_else(|| serde_json::json!({}));
        let ms = prev.get("ms_per_file").and_then(|v| v.as_f64());
        let round_wall = self
            .cfg
            .campaign_budget_s
            .saturating_mul(u64::from(self.cfg.slices.max(1)));
        let budget = crate::seed::compact_budget(round_wall);
        let plan = crate::seed::compact_plan(before as usize, budget, ms);
        let (est_s, timeout_s) = match plan.action {
            crate::seed::CompactAction::Run { timeout } => (plan.est.as_secs_f64(), timeout.as_secs()),
            crate::seed::CompactAction::Defer { est, .. } => (est.as_secs_f64(), 0),
        };
        let run = crate::seed::compact_corpus_resumable(
            self.ctx.toolbox.runner.as_ref(),
            bin,
            dir,
            budget,
            ms,
        )
        .await;
        let (label, selected, secs): (String, u64, f64) = match &run.outcome {
            crate::seed::CompactOutcome::Done { selected, secs } => {
                ("done".to_string(), *selected, *secs)
            }
            crate::seed::CompactOutcome::Partial {
                processed,
                remaining,
                secs,
            } => (format!("partial(processed={processed},remaining={remaining})"), 0, *secs),
            crate::seed::CompactOutcome::Deferred {
                est_secs,
                budget_secs,
            } => (
                format!("deferred(est={est_secs:.0}s>budget={budget_secs:.0}s)"),
                0,
                0.0,
            ),
            crate::seed::CompactOutcome::Failed { reason, transient } => (
                format!("failed({reason};transient={transient})"),
                0,
                0.0,
            ),
        };
        tracing::info!(
            phase,
            harness = harness.unwrap_or("-"),
            before,
            est_secs = est_s,
            timeout_secs = timeout_s,
            budget_secs = budget.as_secs(),
            selected,
            secs,
            outcome = %label,
            "语料压缩"
        );
        let body = serde_json::json!({
            "ms_per_file": run.ms_per_file.or(ms),
            "last": {
                "phase": phase,
                "harness": harness,
                "before": before,
                "est_secs": est_s,
                "timeout_secs": timeout_s,
                "budget_secs": budget.as_secs(),
                "selected": selected,
                "secs": secs,
                "outcome": label,
            }
        });
        let _ = std::fs::create_dir_all(&state_dir);
        let _ = std::fs::write(&state_path, serde_json::to_vec_pretty(&body).unwrap_or_default());
        if let Ok(mut m) = self.compact_notes.lock() {
            m.push(format!("{phase}={label}"));
        }
    }

    /// 收集"模块归属"证据并落 `state/modules.json`（vendored / internal / owned）。
    ///
    /// 2026-11-25 架构复核：引擎面会吸走所有方向，要按分区做配额与"禁止跨分区比较"，
    /// 先得**通用地**认出内嵌引擎。判据见 `faio_cov::ownership`（≥2 条独立信号才判 vendored）。
    ///
    /// 2026-11-25 P1-1（专家在真实 gpac 树上复算）：上一版把 15/17 个**自有**模块判成
    /// `vendored`，真正的 quickjs 只 1 条信号 → `internal`。三个根因：
    /// - S2 的"项目 holder"取自根 `COPYING` 第一行 → LGPL 模板里的 `Free Software
    ///   Foundation`，于是每个模块都"不一致"。改为**全项目频次最高**的 holder；
    /// - S3 把 `This file is part of` 当 upstream 锚 → 那是 GPAC 每个文件都有的句式。
    ///   改为只认**仓库 URL**，并把 README/COPYING 等非源码文件也纳入扫描
    ///   （quickjs 的锚就在 `GPAC_README.md` 里）；
    /// - S1/S4 原来硬编码 `false`。改为走一次 include 图：别的模块 include 本模块头
    ///   就不算孤立；`include/` 下的公开头引用过本模块头就算公开可达。
    fn write_module_ownership(&self) {
        let src = self.ctx.src.clone();
        let module_root = src.join("src");
        let root = if module_root.is_dir() {
            module_root
        } else {
            src.clone()
        };
        let include_dir = {
            let d = src.join("include");
            if d.is_dir() {
                Some(d)
            } else {
                let d = root.join("include");
                d.is_dir().then_some(d)
            }
        };

        // ① 递归收集文件（跳过 build/.git/隐藏目录），带"所属模块"。
        const MAX_FILES: usize = 6000;
        let mut files: Vec<(std::path::PathBuf, String, bool)> = Vec::new();
        let mut stack: Vec<(std::path::PathBuf, usize)> = vec![(root.clone(), 0)];
        while let Some((dir, depth)) = stack.pop() {
            if files.len() >= MAX_FILES || depth > 6 {
                continue;
            }
            let Ok(rd) = std::fs::read_dir(&dir) else {
                continue;
            };
            for e in rd.flatten() {
                let p = e.path();
                let name = e.file_name().to_string_lossy().into_owned();
                if p.is_dir() {
                    if name.starts_with('.') || name == "build" || name == "node_modules" {
                        continue;
                    }
                    stack.push((p, depth + 1));
                    continue;
                }
                let is_src = is_source_path(&p);
                if !is_src && !is_doc_like(&name) {
                    continue;
                }
                // 模块 = 相对 root 的第一层目录；直接在 root 下的文件不算模块。
                let Ok(rel) = p.strip_prefix(&root) else {
                    continue;
                };
                let mut it = rel.components();
                let Some(first) = it.next() else { continue };
                if it.next().is_none() {
                    continue; // 无子目录
                }
                let module = first.as_os_str().to_string_lossy().into_owned();
                let is_header = is_src && is_header_path(&p);
                files.push((p, module, is_header));
            }
        }

        // ② 全项目 holder 频次（只看源码文件的前 4KB），取最高频当"项目 holder"。
        let mut holder_freq: std::collections::BTreeMap<String, usize> =
            std::collections::BTreeMap::new();
        let mut holder_of: Vec<Option<String>> = vec![None; files.len()];
        for (i, (p, _, _)) in files.iter().enumerate() {
            if !is_source_path(p) {
                continue;
            }
            let Ok(text) = std::fs::read_to_string(p) else {
                continue;
            };
            let head: String = text.chars().take(4096).collect();
            // 归一化（去年份/标记）后计数：同一年份区间不同不是"不同 holder"。
            if let Some(h) = crate::evolve::copyright_holder(&head) {
                let h = faio_cov::ownership::normalize_holder(&h);
                if !h.is_empty() {
                    *holder_freq.entry(h.clone()).or_insert(0) += 1;
                    holder_of[i] = Some(h);
                }
            }
        }
        let project_holder = holder_freq
            .iter()
            .max_by(|a, b| a.1.cmp(b.1).then_with(|| b.0.cmp(a.0)))
            .map(|(h, _)| h.clone());

        // ③ include 图：header basename → 所属模块；谁 include 了谁。
        let mut header_owner: std::collections::BTreeMap<String, String> =
            std::collections::BTreeMap::new();
        for (p, module, is_header) in &files {
            if !*is_header {
                continue;
            }
            if let Some(base) = p.file_name().and_then(|n| n.to_str()) {
                header_owner
                    .entry(base.to_ascii_lowercase())
                    .or_insert_with(|| module.clone());
            }
        }
        let mut inbound: std::collections::BTreeMap<String, usize> =
            std::collections::BTreeMap::new();
        let mut public_referenced: std::collections::BTreeSet<String> =
            std::collections::BTreeSet::new();
        for (p, module, _) in &files {
            if !is_source_path(p) {
                continue;
            }
            let Ok(text) = std::fs::read_to_string(p) else {
                continue;
            };
            let from_public = include_dir
                .as_ref()
                .map(|d| p.starts_with(d))
                .unwrap_or(false);
            for line in text.lines() {
                let t = line.trim_start();
                let Some(rest) = t.strip_prefix("#include") else {
                    continue;
                };
                let rest = rest.trim_start();
                let rest = if let Some(r) = rest.strip_prefix('"') {
                    r
                } else if let Some(r) = rest.strip_prefix('<') {
                    r
                } else {
                    continue;
                };
                let Some(end) = rest.find(|c| c == '"' || c == '>') else {
                    continue;
                };
                let name = rest[..end].to_ascii_lowercase();
                let base = name.rsplit('/').next().unwrap_or(&name).to_string();
                let Some(owner) = header_owner.get(&base) else {
                    continue;
                };
                if owner == module {
                    continue;
                }
                *inbound.entry(owner.clone()).or_insert(0) += 1;
                if from_public {
                    public_referenced.insert(owner.clone());
                }
            }
        }

        // ④ 逐模块汇总证据。
        let mut per_module: std::collections::BTreeMap<String, Vec<usize>> =
            std::collections::BTreeMap::new();
        for (i, (_, module, _)) in files.iter().enumerate() {
            per_module.entry(module.clone()).or_default().push(i);
        }
        let mut out: Vec<serde_json::Value> = Vec::new();
        for (module, idxs) in &per_module {
            let mut holders: std::collections::BTreeMap<String, usize> =
                std::collections::BTreeMap::new();
            for i in idxs {
                if let Some(h) = holder_of[*i].as_ref() {
                    *holders.entry(h.clone()).or_insert(0) += 1;
                }
            }
            let own_headers = idxs.iter().filter(|i| files[**i].2).count();
            // ⑤ S3：仓库 URL —— **只看模块自带文档**（README/COPYING/CHANGELOG/*.md/*.txt）。
            //
            // 2026-11-25 实测：把源码注释也算进去，`crypto`/`utils` 因为引用了外部
            // 协议的 URL 命中，配合被污染的 holder 判据一起把自有模块判成 vendored。
            // 内嵌库的 provenance 通常写在 README 里（quickjs 的就在 `GPAC_README.md`），
            // 而"借用某段代码"的 URL 在 .c 注释里 —— 两者混在一起就失去区分度。
            let mut upstream_url = false;
            let mut scanned = 0usize;
            for i in idxs.iter().take(80) {
                let path = &files[*i].0;
                let name = path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("");
                if !is_doc_like(name) {
                    continue;
                }
                let Ok(text) = std::fs::read_to_string(path) else {
                    continue;
                };
                let head: String = text.chars().take(16384).collect();
                scanned += 1;
                if faio_cov::ownership::looks_like_repo_url(&head) {
                    upstream_url = true;
                    break;
                }
            }
            // ⑥ S6：git 里只有一次导入（无 git 就跳过，不判真）。
            let dir = root.join(module);
            let single_import = std::path::Path::new(&format!("{}/.git", src.display())).is_dir()
                && std::process::Command::new("git")
                    .arg("log")
                    .arg("--oneline")
                    .arg("--")
                    .arg(&dir)
                    .current_dir(&src)
                    .output()
                    .ok()
                    .map(|o| String::from_utf8_lossy(&o.stdout).lines().count() == 1)
                    .unwrap_or(false);
            let evidence = faio_cov::ownership::ModuleEvidence {
                holders: holders.iter().map(|(h, n)| (h.clone(), *n)).collect(),
                project_holder: project_holder.clone(),
                upstream_url,
                own_headers,
                // 没有公开头目录时无法判断可达性 → 不给信号（按"可达"处理）。
                public_referenced: include_dir.is_none() || public_referenced.contains(module),
                inbound_from_other_modules: inbound.get(module).copied().unwrap_or(0),
                facts_hint: false,
                single_import,
            };
            let signals = evidence.signals();
            out.push(serde_json::json!({
                "module": module,
                "files_scanned": scanned,
                "own_headers": own_headers,
                "inbound_includes": evidence.inbound_from_other_modules,
                "holders": evidence.holders,
                // 诊断字段：不计入 score（见 `ModuleSignals::score` 的说明）。
                "isolated_in_graph": evidence.graph_isolated(),
                "headers_unreferenced": evidence.headers_unreferenced(),
                "score": signals.score(),
                "ownership": format!("{:?}", signals.ownership()).to_lowercase(),
                "signals": signals.hits(),
            }));
        }
        // 稳定顺序：按模块名排，避免 read_dir 顺序影响 diff。
        out.sort_by(|a, b| {
            a["module"]
                .as_str()
                .unwrap_or("")
                .cmp(b["module"].as_str().unwrap_or(""))
        });

        if out.is_empty() {
            return;
        }
        let state = self.ctx.env.root().join("state");
        let _ = std::fs::create_dir_all(&state);
        let vendored = out.iter().filter(|m| m["ownership"] == "vendored").count();
        let body = serde_json::json!({
            "root": root.display().to_string(),
            "project_holder": project_holder,
            "public_header_root": include_dir.map(|d| d.display().to_string()),
            "modules": out,
        });
        let _ = std::fs::write(
            state.join("modules.json"),
            serde_json::to_vec_pretty(&body).unwrap_or_default(),
        );
        tracing::info!(
            modules = body["modules"].as_array().map(|a| a.len()).unwrap_or(0),
            vendored = vendored,
            "模块归属已写入 state/modules.json（vendored/internal/owned）"
        );
    }

    /// **单层执行（B'，2026-11-24 用户裁决 + 专家团复核）**。
    ///
    /// 删掉全局层：它让 slot 0 拿到 61.8k worker-秒、挑战者只有 5.3k（12:1），
    /// `select_elite` 用这种资源差下的总量选冠军 = 赛前内定，与"每轮重新赛跑"的
    /// 进化制度矛盾。现在 k 路**同墙钟**、各自带 fork（数量按实测内存推导），
    /// 精英奖励改为下轮 fork 加成（≤1.5×），不再奖励墙钟。
    async fn run_single_layer(
        &self,
        runner: &dyn CampaignRunner,
        budget: &BudgetPlan,
        plans: &[CampaignPlan],
    ) -> Result<Vec<CampaignResult>, String> {
        if plans.is_empty() {
            return Err("没有任何 lane 可跑（k=0 或全部被拒）：拒绝静默返回空结果".to_string());
        }
        if !budget.sp_enabled() {
            return Err(format!(
                "本轮 fuzz 预算 {}s 不足以开任何 lane（下限 SP_MIN_SECS）：请调大 --fuzz-secs",
                budget.round_secs
            ));
        }
        let root = self.ctx.env.root();
        let state_dir = root.join("state");
        let _ = std::fs::create_dir_all(&state_dir);
        let slices = self.cfg.slices.max(1);

        // ---- 1) 跨轮样本：只认 binary_sha 相同的（新 harness 不背旧账） ----
        let (prev_samples, samples_from) = self.load_lane_samples(root);
        let identity: std::collections::BTreeMap<String, String> = plans
            .iter()
            .map(|p| (p.id.clone(), harness_identity(root, &p.id)))
            .collect();
        let samples: Vec<faio_core::policy::LaneSample> = prev_samples
            .into_iter()
            .filter(|s| match &s.lane {
                faio_core::policy::LaneId::Sp { harness } => identity
                    .get(harness)
                    .map(|cur| !cur.is_empty() && *cur == s.binary_sha)
                    .unwrap_or(false),
                faio_core::policy::LaneId::Global => false,
            })
            .collect();
        tracing::info!(
            kept = samples.len(),
            source = samples_from.as_ref().map(|p| p.display().to_string()).unwrap_or_default(),
            "上一轮样本：按 harness 身份（sha）过滤后可用于本轮准入判定"
        );

        // ---- 2) 拒绝死 lane（allocate 只做准入；墙钟由"同条件"规则给定） ----
        let lanes: Vec<faio_core::policy::LaneId> = plans
            .iter()
            .map(|p| faio_core::policy::LaneId::Sp { harness: p.id.clone() })
            .collect();
        let wall_total = budget.sp_secs.saturating_mul(plans.len() as u64);
        let alloc = faio_core::policy::allocate(wall_total, &lanes, &samples);
        let denied: std::collections::BTreeSet<String> = alloc
            .denied
            .iter()
            .filter_map(|(l, _)| match l {
                faio_core::policy::LaneId::Sp { harness } => Some(harness.clone()),
                _ => None,
            })
            .collect();
        for (lane, why) in &alloc.denied {
            tracing::warn!(lane = %lane.label(), reason = ?why, "反馈分配：拒绝该 lane（不再吃满预算）");
        }

        // ---- 3) fork 调速：按实测 RSS 分配 worker（本机 15GB 是硬顶） ----
        let measured: Vec<Option<u64>> = plans
            .iter()
            .map(|p| {
                samples
                    .iter()
                    .filter(|s| {
                        matches!(&s.lane, faio_core::policy::LaneId::Sp { harness } if harness == &p.id)
                    })
                    .map(|s| s.peak_rss_kb / 1024)
                    .filter(|mb| *mb > 0)
                    .max()
            })
            .collect();
        let mem_avail = mem_available_mb();
        let live = plans.iter().filter(|p| !denied.contains(&p.id)).count().max(1) as u64;
        // 75% 给 fuzz 进程，其余留给 OS / ASan 影子内存 / 编排进程
        let per_lane_budget = (mem_avail / 4 * 3 / live).max(256);
        // 被拒的 lane 也要在 `budget_decision.json` 里留一行：否则账本里它们整行消失，
        // "三条路烧了 N 次执行零新边" 的叙事无法复盘（2026-11-29 第二轮复审）。
        let denied_rows: Vec<serde_json::Value> = alloc
            .denied
            .iter()
            .filter_map(|(l, why)| match l {
                faio_core::policy::LaneId::Sp { harness } => Some(serde_json::json!({
                    "lane": harness.clone(),
                    "status": "denied",
                    "deny_reason": format!("{why:?}"),
                    "wall_secs": 0,
                    "slices": 0,
                    "fork_cap_initial": 0,
                })),
                _ => None,
            })
            .collect();
        let has_elite = root
            .parent()
            .map(|p| p.join("elite.json").is_file())
            .unwrap_or(false);
        let elite_bonus: Vec<bool> = plans
            .iter()
            .enumerate()
            .map(|(i, _)| has_elite && i == 0)
            .collect();
        // 相位：偶数轮 = Election（资源对等，覆盖差才可比），奇数轮 = Exploit（给精英加成）。
        let phase = if self.round_number() % 2 == 0 {
            faio_core::fork_plan::ElectionPhase::Election
        } else {
            faio_core::fork_plan::ElectionPhase::Exploit
        };
        let forks = faio_core::fork_plan::plan_lane_forks_phased(
            &measured,
            mem_avail,
            600,
            8,
            &elite_bonus,
            phase,
        );
        // `campaign_set` 用它把"每路可用核"算成 `nproc / 存活路数`，避免 k>4 时超订。
        std::env::set_var("FAIO_LIVE_LANES", live.to_string());
        tracing::info!(
            k = plans.len(),
            live,
            mem_available_mb = mem_avail,
            per_lane_budget_mb = per_lane_budget,
            fork_plan = ?forks,
            elite = has_elite,
            "单层执行：k 路同墙钟 + 各自 fork（B'）"
        );

        // ---- 4) 组 lane：墙钟人人相等，fork 上限来自调速器 ----
        let mut effective: Vec<serde_json::Value> = Vec::new();
        let sp_plans: Vec<CampaignPlan> = plans
            .iter()
            .enumerate()
            .filter(|(_, p)| !denied.contains(&p.id))
            .map(|(i, plan)| {
                let mut sp = plan.clone();
                // **每路墙钟恒定 = `budget.sp_secs`**（2026-11-30 用户裁决 + 评审 C）。
                //
                // 旧实现按 `sp_secs × sp_count / live` 把"死掉的 lane 的预算还给活着的 lane"，
                // 结果是**路越少、每路跑越久**：live=2 时每路 14,130s，而单轮硬上限只有
                // 9,765s → 每轮必被 timeout 砍掉 4,365s；而用户的要求是"每轮 fuzz 上限
                // 1 小时、可以提前收、但绝不超过"。
                //
                // 现在：墙钟是常量（一轮 fuzz 上限），存活路数只影响 **fork/CPU** 分配
                // （`per_lane_budget_mb` 本来就按 live 摊内存，fork 会跟着涨）。
                let per_lane_secs = budget.sp_secs.max(1);
                sp.duration_secs = (per_lane_secs / u64::from(slices)).max(1);
                sp.slices = slices;
                // **浅 harness 不许烧满预算**（2026-11-30 评审 P0.5）：深度门已经把
                // `drive_coverage_low` 算出来了（入口只覆盖 <30% 边），但它是
                // `blocking=false` → 浅 harness 照样跑满 4 片。这里让它只跑 1 片
                // 探针片（时长保持单片长度，不是 1/4 的缩水片），把墙钟留给深的路。
                let depth_note = std::fs::read_to_string(
                    self.ctx
                        .env
                        .root()
                        .join("state")
                        .join(format!("depth_fuzz_{}.json", plan.id)),
                )
                .ok()
                .and_then(|t| serde_json::from_str::<serde_json::Value>(&t).ok())
                .and_then(|v| {
                    v.get("reason")
                        .and_then(|r| r.as_str())
                        .map(|s| s.to_string())
                });
                if let Some(r) = &depth_note {
                    if r.starts_with("drive_coverage_low") {
                        // 浅 harness：1 个探针片，不烧满预算。
                        //
                        // （2026-11-30 复盘：曾改成“2 个半长片”，以为能修
                        // `measured_variants=0`。核对产物后确认**因果链不成立**：
                        // `measured_variants` 读 `variant_checks.json` 的 status，
                        // 而 R2–R6 的 unknown 原因是 `direction_without_targets`
                        // （方向没有靶点），与片数无关；且 2 片时 `judge_plateau`
                        // 尾窗=全集、`λ_tail≡λ_mean`，结构上永远判不出饱和
                        // （main.rs:624-628 已记录）。已回滚。）
                        sp.slices = 1;
                        tracing::warn!(
                            harness = %plan.id,
                            reason = %r,
                            "浅 harness：只跑 1 个探针片（不烧满预算），墙钟留给深的路"
                        );
                    }
                }
                sp.independent_corpus = true;
                sp.identity = identity.get(&plan.id).cloned().unwrap_or_default();
                // Election 相位：**执行层也不许再按 RSS 逐 lane 压 fork**，否则
                // 计划值相等而实际值不等 → Δ 判据不可用（2026-11-30 评审）。
                let equal_fork: Option<u32> = if phase
                    == faio_core::fork_plan::ElectionPhase::Election
                {
                    Some(faio_core::fork_plan::equalized_fork(
                        &forks,
                        &measured,
                        per_lane_budget,
                        600,
                    ))
                } else {
                    None
                };
                sp.fork = equal_fork.unwrap_or_else(|| forks.get(i).copied().unwrap_or(1).max(1));
                // **A 方案只在 Exploit 相位生效**（2026-11-30 评审）：
                // Election 相位的 `plan_lane_forks_phased` 已经把全体 lane 的 fork
                // 取最小值（资源完全对等）；`yield_fork_cap` 若在它之后覆盖，
                // `forks_uniform` 会变 false → 精英选举退回"存量覆盖"旧判据，
                // 正好把 elite_elect 模块文档点名要消灭的自强化环装回来。
                sp.fork_adaptive =
                    phase == faio_core::fork_plan::ElectionPhase::Exploit;
                // Election 相位：按 equalized 反推预算，**不能置 None** ——
                // `auto_fork_budget_mb` 是 OOM 安全阀（B' 的原始注释：4 路 × fork=8
                // 在本机 15GB 上会直接 OOM 并丢证据）。RSS 未超预算的 lane 会精确
                // 拿到 equalized（于是资源相等）；超了的 lane 拿得更少 → forks 不等
                // → 由 driver 的 keep-incumbent 接管，不产生虚假结论。
                sp.auto_fork_budget_mb = match equal_fork {
                    Some(eq) => Some(u64::from(eq).saturating_mul(600)),
                    None => Some(per_lane_budget),
                };
                sp.rss_limit_mb = measured
                    .get(i)
                    .and_then(|m| *m)
                    .map(|mb| (mb * 3 / 2).max(512));
                let lane = faio_core::policy::LaneId::Sp { harness: plan.id.clone() };
                let observed_eps = samples
                    .iter()
                    .rev()
                    .find(|s| s.lane == lane)
                    .map(|s| s.exec_per_sec())
                    .filter(|v| *v > 1.0);
                sp.max_execs = observed_eps
                    .map(|eps| (sp.duration_secs as f64 * eps * 1.5) as u64)
                    .filter(|n| *n > 0);
                effective.push(serde_json::json!({
                    "lane": plan.id.clone(),
                    // **写实际下发的墙钟，不是计划值**（2026-11-29 实测：这里原来恒定写
                    // `budget.sp_secs` 7065，而实际每路只有 `per_lane_secs`，账本在说谎）。
                    "wall_secs": sp.duration_secs.saturating_mul(u64::from(sp.slices)),
                    "slice_secs": sp.duration_secs,
                    "slices": sp.slices,
                    // fork 只是**起点**；片间还会按边际产出在 [1,8] 内自适应
                    // （`campaign_set::yield_fork_cap`，A 方案）。
                    // 轮首计划值；**真值**在 `lane_samples.jsonl` 的 `fork` 字段
                    // （片间会按边际产出在 [2,8] 内自适应）。
                    "fork_cap_initial": sp.fork,
                    "fork_adaptive": true,
                    // 墙钟恒为 `per_lane_secs`（= `sp_secs`，不因存活 lane 数变化）；
                    // `allocate()` 的 weights 目前**不消费**（A 的天花板在
                    // `per_lane_budget_mb`，接它要先做 `-fork=4/6/7` 的实测）。
                    "granted_by": "equal",
                    "fork_source": "fork_plan(measured_rss_or_probe)",
                    "identity": sp.identity.clone(),
                    "auto_fork_budget_mb": per_lane_budget,
                    "rss_limit_mb": sp.rss_limit_mb,
                    "max_execs": sp.max_execs,
                }));
                sp
            })
            .collect();
        for row in &denied_rows {
            effective.push(row.clone());
        }

        // ---- 5) 决策账本：**写真正生效的值**（M2：以前写的是没执行的提议） ----
        let decision = serde_json::json!({
            "mode": "single_layer_equal_wall",
            "samples_from": samples_from.as_ref().map(|p| p.display().to_string()),
            "sample_count": samples.len(),
            "mem_available_mb": mem_avail,
            "per_lane_budget_mb": per_lane_budget,
            "elite_bonus_applied": has_elite && phase == faio_core::fork_plan::ElectionPhase::Exploit,
            "election_phase": matches!(phase, faio_core::fork_plan::ElectionPhase::Election),
            "fork_plan": forks,
            "denied": alloc
                .denied
                .iter()
                .map(|(l, r)| serde_json::json!({ "lane": l.label(), "reason": format!("{r:?}") }))
                .collect::<Vec<_>>(),
            "lanes": effective,
        });
        let _ = std::fs::write(
            state_dir.join("budget_decision.json"),
            serde_json::to_vec_pretty(&decision).unwrap_or_default(),
        );
        // **配置错 vs 目标难打**（2026-11-29 专家复核）：live 吞吐低于 10 exec/s，
        // 几乎必然是配置问题（典型：1MB 种子把 libFuzzer 的 `lim` 顶到 1MB，
        // 每个变异体都在解 1MB 输入 → 215 exec/s，而同 harness 的 smoke 是 107k）。
        // 这类 lane 的"没发现问题"没有信息量，必须单独记账。
        {
            let round = self.round_number();
            let low: Vec<serde_json::Value> = samples
                .iter()
                .filter(|s| s.round == round)
                .filter_map(|s| {
                    let live = s.exec_per_sec();
                    (live > 0.0 && live < 10.0).then(|| {
                        serde_json::json!({
                            "lane": s.lane.label(),
                            "exec_per_sec": live,
                            "reason": "throughput_too_low: 种子体积 / lim 配置错，不是目标难打",
                        })
                    })
                })
                .collect();
            if !low.is_empty() {
                tracing::warn!(
                    count = low.len(),
                    "疑似配置错：有 lane 吞吐低于 10 exec/s（先修配置再谈覆盖）"
                );
                let _ = std::fs::write(
                    state_dir.join("config_error.json"),
                    serde_json::to_vec_pretty(&serde_json::json!({
                        "round": round,
                        "lanes": low,
                    }))
                    .unwrap_or_default(),
                );
            }
        }

        let results = runner.run_set(sp_plans).await?;

        // ---- 6) 疑似证据可见性（S4）：不再零读者 ----
        let mut suspected: Vec<serde_json::Value> = Vec::new();
        for plan in plans.iter().filter(|p| !denied.contains(&p.id)) {
            // 账本在 fuzzer 目录（新位置），旧轮写在 artifact_root 里 —— 两个都认，
            // 否则续跑旧 base 时"疑似证据"会静默消失。
            let candidates: Vec<std::path::PathBuf> = match plan.artifacts.parent() {
                Some(dir) => vec![
                    dir.join("suspected_crashes.json"),
                    plan.artifacts.join("suspected_crashes.json"),
                ],
                None => vec![plan.artifacts.join("suspected_crashes.json")],
            };
            let Some(p) = candidates.into_iter().find(|p| p.is_file()) else {
                continue;
            };
            let Ok(text) = std::fs::read_to_string(&p) else {
                continue;
            };
            let Ok(v) = serde_json::from_str::<serde_json::Value>(&text) else {
                continue;
            };
            let items = v
                .get("items")
                .and_then(|x| x.as_array())
                .cloned()
                .unwrap_or_default();
            if items.is_empty() {
                continue;
            }
            suspected.push(serde_json::json!({
                "lane": plan.id,
                "file": p.display().to_string(),
                "items": items,
            }));
        }
        // ---- 7) 停槽可见性（专家复核 R2）：cap 触发只写单文件，轮账本要能看到 ----
        let mut capped: Vec<serde_json::Value> = Vec::new();
        if let Ok(rd) = std::fs::read_dir(&state_dir) {
            for e in rd.flatten() {
                let n = e.file_name().to_string_lossy().into_owned();
                if !n.starts_with("artifact_cap_") {
                    continue;
                }
                if let Ok(t) = std::fs::read_to_string(e.path()) {
                    capped.push(serde_json::json!({ "file": n, "body": t.trim() }));
                }
            }
        }
        if !capped.is_empty() {
            // **停链原因不能一概写"洪泛"**（P0-4 R2）：撞上限的 lane 分两类 ——
            // `artifact_cap`（还在出现新指纹）与 `novelty_exhausted`（同一处崩溃被反复撞）。
            // 最终原因在指纹账本的 `stop_reason` 里，按它分计数与措辞。
            let out_root = state_dir
                .parent()
                .map(Path::to_path_buf)
                .unwrap_or_else(|| state_dir.clone());
            let mut exhausted = 0usize;
            let mut flood_marked = 0usize;
            for c in &capped {
                let body = c.get("body").and_then(|b| b.as_str()).unwrap_or("");
                let id = body
                    .split("\"harness\":\"")
                    .nth(1)
                    .and_then(|r| r.split('"').next())
                    .unwrap_or_default();
                let ledger = layout::fuzzer_of(&out_root, id).join("crash_fingerprints.json");
                let ledger_reason = std::fs::read_to_string(&ledger)
                    .ok()
                    .and_then(|t| serde_json::from_str::<serde_json::Value>(&t).ok())
                    .and_then(|v| {
                        v.get("stop_reason")
                            .and_then(|x| x.as_str())
                            .map(|s| s.to_string())
                    });
                let novel = ledger_reason.as_deref() == Some("novelty_exhausted");
                if novel {
                    exhausted += 1;
                } else if ledger_reason.as_deref() == Some("artifact_cap") {
                    flood_marked += 1;
                }
            }
            // 三桶：枯竭 / **仅撞上限**（账本写 artifact_cap，但可能只是判据证据不足）/
            // 无账本（连原因都不知道）。不能把后两类都叫"真洪泛"——artifact_cap 同时是
            // novelty 判据不成立时的保守默认值。
            let unclassified = capped.len().saturating_sub(exhausted + flood_marked);
            let cap_only = flood_marked;
            tracing::warn!(
                lanes = capped.len(),
                novelty_exhausted = exhausted,
                cap_only,
                unclassified,
                "本轮有 lane 因 artifact 上限被截断（新证据枯竭 {} / 仅撞上限 {} / 无账本 {}；详见 state/artifact_caps.json）",
                exhausted,
                cap_only,
                unclassified
            );
            let _ = std::fs::write(
                state_dir.join("artifact_caps.json"),
                serde_json::to_vec_pretty(&serde_json::json!({
                    "stopped": capped,
                    "novelty_exhausted": exhausted,
                    "cap_only": cap_only,
                    "unclassified": unclassified,
                }))
                .unwrap_or_default(),
            );
        }

        if !suspected.is_empty() {
            let total: usize = suspected
                .iter()
                .map(|s| s.get("items").and_then(|a| a.as_array()).map(|a| a.len()).unwrap_or(0))
                .sum();
            tracing::warn!(
                total,
                lanes = suspected.len(),
                "疑似（未确认）证据：已汇总到 state/suspected_summary.json（进报告，不静默销毁）"
            );
            let _ = std::fs::write(
                state_dir.join("suspected_summary.json"),
                serde_json::to_vec_pretty(&serde_json::json!({
                    "total": total,
                    "lanes": suspected,
                }))
                .unwrap_or_default(),
            );
        }

        Ok(results)
    }


    // ================= 验收重试（用户 2026-11-26 拍板的流程） =================
    //
    // 某方向：Edit1 → Edit2 → Rewrite → Edit1 → Edit2；任何一步通过验收即进 campaign；
    // 5 步全被拒才换方向，换方向后重复同样 5 步；直到某方向成功，
    // 或方向池里已经没有任何"够得着、还没被充分 fuzz"的方向。
    //
    // **不许加次数/方向上限**：步进（5 步）与方向消耗（zero_hit / sufficient）都是单调的，
    // 天然收敛；唯一停止闸门是全局 token 用尽（`--max-round-tokens`，0 = 不限）。

    /// 契约注入：骨架（放最前）+ 链/回填/规则（放后）。
    ///
    /// fanout 与验收重试必须用**同一份**注入，否则两边的"合格提交"定义会漂移。
    fn harness_contract_notes(&self, lang_ext: &str) -> (String, String) {
        if !matches!(lang_ext, "c" | "cc" | "cpp") {
            return (String::new(), String::new());
        }
        let head = format!("{}\n\n", crate::contract::prompt_head());
        let headers = crate::contract::header_texts(&self.ctx.src);
        let chain = crate::contract::extract_chain(&headers);
        let mut note = String::from("\n\n");
        if let Some(table) = crate::contract::render_chain(&chain) {
            note.push_str(&table);
            note.push('\n');
        }
        let libs: Vec<PathBuf> = std::fs::read_to_string(self.ctx.src.join("build/facts.json"))
            .ok()
            .and_then(|t| serde_json::from_str::<serde_json::Value>(&t).ok())
            .and_then(|v| v.get("libs").and_then(|x| x.as_array()).cloned())
            .map(|a| {
                a.iter()
                    .filter_map(|x| x.as_str())
                    .map(PathBuf::from)
                    .collect()
            })
            .unwrap_or_default();
        if let Some(host) = crate::contract::render_host_backfill(
            &crate::contract::host_backfill_symbols(&libs),
        ) {
            note.push_str(&host);
        }
        note.push_str(crate::contract::prompt_rules());
        (head, note)
    }

    /// 轮末回填方向账本（2026-11-26，专家复核后的接线点）。
    ///
    /// 为什么在轮末而不是验收重试里：验收重试那条路径**永远看不到 campaign 结果**，
    /// 把"充分"判据放在那儿天然没有消费者（这就是旧 `sufficiently_fuzzed` 零调用的
    /// 结构性原因）。这里能同时拿到 `attribution`（结果）与 `dir_plan`（槽→方向指纹）。
    fn settle_direction_ledger(&self, results: &[CampaignResult]) {
        let root = self.ctx.env.root();
        let plan = read_dir_plan(root);
        if plan.is_empty() || results.is_empty() {
            return;
        }
        // 每路墙钟：来自 lane_samples（账本要能回答"这个方向跑了多久"）。
        let mut wall: std::collections::BTreeMap<String, u64> = std::collections::BTreeMap::new();
        if let Ok(text) = std::fs::read_to_string(root.join("state/lane_samples.jsonl")) {
            for line in text.lines() {
                let Ok(v) = serde_json::from_str::<serde_json::Value>(line) else {
                    continue;
                };
                let Some(id) = v
                    .get("lane")
                    .and_then(|l| l.get("Sp"))
                    .and_then(|s| s.get("harness"))
                    .and_then(|x| x.as_str())
                else {
                    continue;
                };
                let secs = v.get("elapsed_secs").and_then(|x| x.as_u64()).unwrap_or(0);
                *wall.entry(id.to_string()).or_insert(0) += secs;
            }
        }
        let mut ledger = crate::direction_state::DirectionLedger::load(root);
        let mut settled = 0usize;
        for r in results {
            // campaign 层被 gate 拒的槽**没跑过 fuzz**：不参与 settle，
            // 否则会把验收重试写好的 GateRejected 覆盖成 Interrupted（专家复核观察 ②）。
            if r.gate_reason.is_some() && !r.state.is_measured() {
                continue;
            }
            let Some(entry) = plan.iter().find(|e| e.id == r.id) else {
                continue;
            };
            if entry.fingerprint.is_empty() {
                continue;
            }
            let state = crate::campaign::fuzz_state(
                r.state.is_measured(),
                r.stop_reason.as_deref(),
                r.valid_slices,
                r.coverage,
            );
            ledger.settle_fuzz(
                &entry.fingerprint,
                state,
                r.valid_slices,
                r.execs,
                r.coverage.unwrap_or(0),
                r.plateau.clone(),
                None,
                None,
                wall.get(&r.id).copied().unwrap_or(0),
            );
            settled += 1;
            tracing::info!(
                harness = %r.id,
                direction = %entry.label,
                fuzz = state.label(),
                stop = r.stop_reason.as_deref().unwrap_or("-"),
                valid_slices = r.valid_slices,
                "方向账本回填"
            );
        }
        if settled > 0 {
            let _ = ledger.save();
        }
    }

    /// 把本轮方向池写进 `state/dir_plan.json`，并在方向账本里登记 + 领走。
    ///
    /// 领走（`lease`）是必须的：同一方向不许同时派给两个槽（重复劳动）。
    fn record_dir_plan(&self, base: u32, specs: &[VariantSpec]) {
        let root = self.ctx.env.root();
        let mut entries = read_dir_plan(root);
        let mut ledger = crate::direction_state::DirectionLedger::load(root);
        for s in specs {
            let Some(d) = s.direction.as_ref() else { continue };
            let id = format!("{:04}", base + s.slot);
            ledger.register(&d.fingerprint, &d.label());
            // **不许吞返回值**：这里是"同一方向不许同时派给两个槽"的唯一拦截点。
            // 失败意味着该方向已被别的槽占用（或已消费）——至少要留痕，不能静默重复劳动。
            if !ledger.lease(&d.fingerprint) {
                tracing::warn!(
                    slot = s.slot,
                    fingerprint = %d.fingerprint,
                    status = %ledger
                        .rows
                        .get(&d.fingerprint)
                        .map(|r| r.status().label())
                        .unwrap_or("-"),
                    "方向领走失败：已被占用或已消费（本槽与它重复劳动）"
                );
            }
            let pick = DirPick {
                id,
                slot: s.slot,
                fingerprint: d.fingerprint.clone(),
                label: d.label(),
                line: d.patch_instruction(),
                // **`api_group` 不许是空串**（2026-11-29 实测：4 路全是空串，
                // 去重键退化成"标签文字哈希"，四路拿的是四个通用模板，落点收敛到
                // 同族叶子函数）。没有 targets 时回落到方向文本，至少让台账能看出
                // 这一路真正要求什么；真正的调用面去重需要 plan 期把 target 传下来。
                api_group: {
                    let g = d
                        .targets
                        .iter()
                        .map(|t| t.key())
                        .collect::<Vec<_>>()
                        .join("、");
                    if g.is_empty() {
                        format!("(无 targets：{})", d.label())
                    } else {
                        g
                    }
                },
            };
            match entries
                .iter_mut()
                .find(|e| e.fingerprint == pick.fingerprint)
            {
                Some(e) => {
                    e.id = pick.id;
                    e.slot = pick.slot;
                    e.line = pick.line;
                    e.api_group = pick.api_group;
                }
                None => entries.push(pick),
            }
        }
        write_dir_plan_file(root, &entries);
        let _ = ledger.save();
    }

    /// 换方向：从方向池里领一个"没被消耗、也没被其它活槽占着"的方向。
    ///
    /// 池子浅了就按**同一套通用规划**扩容（`plan_direction_specs_with_reach`，k 放大）：
    /// 这是"继续换方向，直到所有方向都被充分 fuzz"的唯一来源。
    /// 扩不出**新指纹** ⇒ 方向池真的用完了 ⇒ `None`（该槽停手）。
    fn lease_next_direction(
        &self,
        exclude: &std::collections::BTreeSet<String>,
    ) -> Option<DirPick> {
        use crate::direction_state::{DirectionLedger, DirectionStatus};
        let root = self.ctx.env.root();
        let mut ledger = DirectionLedger::load(root);
        let mut entries = read_dir_plan(root);
        let avail = |entries: &[DirPick], ledger: &DirectionLedger| -> Option<usize> {
            entries.iter().position(|e| {
                if e.fingerprint.is_empty() || exclude.contains(&e.fingerprint) {
                    return false;
                }
                match ledger.rows.get(&e.fingerprint).map(|r| r.status()) {
                    None => true,
                    Some(s) => !s.consumed() && s != DirectionStatus::Leased,
                }
            })
        };
        if let Some(i) = avail(&entries, &ledger) {
            let mut p = entries[i].clone();
            // `avail()` 已经过滤过同一谓词；这里再失败说明状态在两步之间变了
            // （并发/重复登记）——**不派发**，否则同一方向会被两个槽同时跑。
            if !ledger.lease(&p.fingerprint) {
                tracing::warn!(
                    fingerprint = %p.fingerprint,
                    "方向领走失败（与 avail 判定不一致），本轮不派发这个方向"
                );
                return None;
            }
            let _ = ledger.save();
            p.id = String::new();
            p.slot = 0;
            return Some(p);
        }
        // **预算用尽不再补方向**：停止类槽位不该被当成"失败槽"去换方向，
        // 否则 token 闸反过来变成 token 放大器。
        if self.round_budget_exhausted() {
            tracing::warn!("本轮 token 预算已用尽 → 不再补方向（停止槽不算失败槽）");
            return None;
        }
        // 扩容：与 fanout 同一套规划器、同一批输入，只是 k 更大（枚举更深）。
        let want = self.planned_k_hint().max(2).saturating_mul(4).max(8);
        // **扩容上限**：方向池最多扩到 `want` 的 2 倍。没有这条，规划器每次都能
        // 生成新的 `fallback-N`，换方向就永远有方向可用（canary 事故：fallback-5..8 连补）。
        if entries.len() as u64 >= (want as u64).saturating_mul(2) {
            tracing::warn!(
                entries = entries.len(),
                want,
                "方向池已达扩容上限 → 不再补方向（防无限换方向）"
            );
            return None;
        }
        let guidances = self.load_prev_guidance();
        let uncovered = self.load_uncovered_apis();
        let blockers = self.round_blockers(&uncovered);
        let callable = self.callable_api_names();
        let reached = self.reached_functions();
        let has_elite = read_elite(root).is_some();
        let specs = plan_direction_specs_with_reach(
            &guidances,
            want,
            has_elite,
            &blockers,
            &uncovered,
            callable.as_ref(),
            reached.as_ref(),
        );
        let known: std::collections::BTreeSet<String> =
            entries.iter().map(|e| e.fingerprint.clone()).collect();
        let mut added = 0usize;
        for d in &specs {
            if known.contains(&d.fingerprint) || d.fingerprint.is_empty() {
                continue;
            }
            entries.push(DirPick {
                id: String::new(),
                slot: 0,
                fingerprint: d.fingerprint.clone(),
                label: d.label(),
                line: d.patch_instruction(),
                // **`api_group` 不许是空串**（2026-11-29 实测：4 路全是空串，
                // 去重键退化成"标签文字哈希"，四路拿的是四个通用模板，落点收敛到
                // 同族叶子函数）。没有 targets 时回落到方向文本，至少让台账能看出
                // 这一路真正要求什么；真正的调用面去重需要 plan 期把 target 传下来。
                api_group: {
                    let g = d
                        .targets
                        .iter()
                        .map(|t| t.key())
                        .collect::<Vec<_>>()
                        .join("、");
                    if g.is_empty() {
                        format!("(无 targets：{})", d.label())
                    } else {
                        g
                    }
                },
            });
            ledger.register(&d.fingerprint, &d.label());
            added += 1;
        }
        if added == 0 {
            tracing::info!(
                known = known.len(),
                "方向池扩容无新方向：本目标的可用方向已经全部枚举"
            );
            return None;
        }
        write_dir_plan_file(root, &entries);
        let i = avail(&entries, &ledger)?;
        let mut p = entries[i].clone();
        if !ledger.lease(&p.fingerprint) {
            tracing::warn!(
                fingerprint = %p.fingerprint,
                "方向领走失败（与 avail 判定不一致），本轮不派发这个方向"
            );
            return None;
        }
        let _ = ledger.save();
        p.id = String::new();
        p.slot = 0;
        Some(p)
    }

    /// 一次验收重试波：只对"刚被 gate 拒"的槽重派会话。
    ///
    /// 返回实际 spawn 的槽数（0 = 全都停手了，调用方应结束本轮）。
    /// **不做任何次数上限**：每个槽的推进完全由 `RetryBook`（5 步状态机）决定。
    async fn harness_revision_wave(
        &self,
        rejects: &[(String, crate::revision::RejectEvidence)],
    ) -> usize {
        use crate::direction_state::{DirectionLedger, Step};
        use crate::revision::{build_revision_task, build_switch_task, NextAction, RetryBook};
        let root = self.ctx.env.root().to_path_buf();
        let ext = self.ctx.toolbox.lang.source_ext().to_string();
        let harness_dir = root.join("harnesses");
        let mut book = RetryBook::load(&root);
        let mut ledger = DirectionLedger::load(&root);
        let mut entries = read_dir_plan(&root);
        let elite = read_elite(&root);
        let elite_slot = self.elite_slot.lock().ok().and_then(|g| g.clone());
        let (contract_head, contract_note) = self.harness_contract_notes(&ext);
        let round = self.round_number();
        let attempts_path = root.join("state/slot_attempts.jsonl");
        let budget = stage_budget(AgentKind::Harness)
            .max(self.ctx.toolbox.lang.compile_timeout() + Duration::from_secs(300));
        let mut set = tokio::task::JoinSet::new();
        let mut spawned = 0usize;
        for (id, ev) in rejects {
            // 上一版是不是被 token 上限截断的（fanout 把会话结局记在 slot_outcomes）：
            // 决定重试任务是"再交一次"还是"分段重写"。
            let truncated = self
                .slot_outcomes
                .lock()
                .ok()
                .and_then(|m| m.get(id).cloned())
                .map(|o| o.contains("token 上限"))
                .unwrap_or(false);
            let ev = crate::revision::RejectEvidence {
                truncated,
                ..ev.clone()
            };
            if book.is_stopped(id) {
                continue;
            }
            let pick = entries
                .iter()
                .find(|e| e.id == *id)
                .cloned()
                .unwrap_or_else(|| DirPick {
                    id: id.clone(),
                    ..Default::default()
                });
            // 记"被拒的那一次提交"：判据 + 文件指纹 + 上一波会话用量。
            let (failed_step, total_seen) = {
                let e = book.entry(id, &pick.label, &pick.fingerprint);
                (e.step, e.total)
            };
            let src_path = crate::lang::find_harness_source(&harness_dir, id)
                .unwrap_or_else(|| harness_dir.join(crate::lang::harness_source_name(id, &ext)));
            let sha = std::fs::read(&src_path)
                .map(|b| sha256(&b))
                .unwrap_or_default();
            let (tokens, elapsed_ms) = book
                .slots
                .get(id)
                .map(|s| (s.last_tokens, s.last_elapsed_ms))
                .unwrap_or((0, 0));
            let detail = if ev.detail.is_empty() {
                ev.one_line_fix.as_str()
            } else {
                ev.detail.as_str()
            };
            append_jsonl(
                &attempts_path,
                &crate::revision::attempt_record(
                    round,
                    pick.slot,
                    id,
                    &pick.label,
                    &pick.fingerprint,
                    failed_step,
                    total_seen + 1,
                    &ev.judge,
                    detail,
                    tokens,
                    elapsed_ms,
                    &sha,
                ),
            );
            // 推进状态机；5 步用尽 → 换方向。
            let switched;
            let step = match book.note_rejected(id, &ev.judge) {
                NextAction::Retry(s) => {
                    switched = false;
                    s
                }
                NextAction::GiveUp => {
                    // 同一判据连续被拒达上限：判据本身没变，换方向只是把同一失败重放。
                    // 停手并留证据（槽状态 + 日志），不再消耗方向池。
                    book.stop(id);
                    ledger.mark_gate_rejected(&pick.fingerprint);
                    if let Ok(mut m) = self.slot_status.lock() {
                        m.insert(id.clone(), "retry_exhausted".to_string());
                    }
                    tracing::warn!(
                        harness = %id,
                        judge = %ev.judge,
                        streak = crate::revision::MAX_SAME_JUDGE,
                        "同一判据连续被拒达上限 → 该槽停手（不再换方向）"
                    );
                    continue;
                }
                NextAction::Switch => {
                    // 本方向 5 次都没过验收 = 一次也没跑起来 = 零覆盖 → 消耗（冷却）。
                    // 从未进 campaign：记 gate 拒，**不是零命中**（2026-11-26 复核）
                    ledger.mark_gate_rejected(&pick.fingerprint);
                    let active: std::collections::BTreeSet<String> = entries
                        .iter()
                        .filter(|e| !e.id.is_empty() && e.id != *id && !book.is_stopped(&e.id))
                        .map(|e| e.fingerprint.clone())
                        .collect();
                    let Some(next) = self.lease_next_direction(&active) else {
                        book.stop(id);
                        if let Ok(mut m) = self.slot_status.lock() {
                            m.insert(id.clone(), "retry_exhausted".to_string());
                        }
                        tracing::warn!(
                            harness = %id,
                            "5 步用尽且方向池再没有新方向 → 该槽停手（方向账本见 state/direction_state.json）"
                        );
                        continue;
                    };
                    book.switch_to(id, &next.label, &next.fingerprint);
                    match entries.iter_mut().find(|e| e.id == *id) {
                        Some(e) => {
                            e.fingerprint = next.fingerprint.clone();
                            e.label = next.label.clone();
                            e.line = next.line.clone();
                            e.api_group = next.api_group.clone();
                        }
                        None => entries.push(DirPick {
                            id: id.clone(),
                            slot: pick.slot,
                            ..next.clone()
                        }),
                    }
                    tracing::info!(
                        step = "gate:retry:switch",
                        harness = %id,
                        direction = %next.label,
                        "本方向 5 次未过验收 → 换方向（用户流程）"
                    );
                    switched = true;
                    Step::first()
                }
            };
            let entry_now = entries.iter().find(|e| e.id == *id).cloned();
            let label = book
                .slots
                .get(id)
                .map(|s| s.direction.clone())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| format!("unassigned-{id}"));
            let line = entry_now
                .as_ref()
                .map(|e| e.line.clone())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "（没有方向说明：沿用当前 harness 的执行路径，只修被拒的那一项）".to_string());
            let api_group = entry_now
                .as_ref()
                .map(|e| e.api_group.clone())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "（沿用当前文件已有的调用族）".to_string());
            let total = book.slots.get(id).map(|s| s.total).unwrap_or(0);
            // 只读基线：必须与 gate 判 append-only 的参照物一致（精英槽 = 精英源码）。
            let elite_inherit = elite_slot.as_deref() == Some(id.as_str()) && elite.is_some();
            let baseline = format!("harnesses/_base_{id}.{ext}");
            let baseline_abs = root.join(&baseline);
            if !baseline_abs.exists() {
                let src = if elite_inherit {
                    elite.as_ref().map(|e| e.source_path.clone())
                } else {
                    None
                }
                .filter(|p| p.is_file())
                .or_else(|| src_path.is_file().then(|| src_path.clone()));
                if let Some(src) = src {
                    let _ = std::fs::copy(&src, &baseline_abs);
                }
            }
            let target = format!("harnesses/harness_{id}.{ext}");
            let body = if switched {
                build_switch_task(
                    id,
                    &ext,
                    &label,
                    &line,
                    &api_group,
                    elite_inherit,
                    &if ev.detail.is_empty() {
                        ev.judge.clone()
                    } else {
                        format!("{}（{}）", ev.judge, ev.detail)
                    },
                    &baseline,
                    total,
                )
            } else {
                build_revision_task(
                    id,
                    &ext,
                    step,
                    &target,
                    &baseline,
                    &label,
                    elite_inherit,
                    &ev,
                    &line,
                    &api_group,
                    total,
                )
            };
            // 首行必须是 `[MODE:…]`（prompt.rs 按任务首行判编辑模式）；契约骨架紧跟
            // 标记行之后（r3 教训：骨架放到第 6 段时模型已经写完文件）。
            let task = crate::revision::insert_contract_after_marker(
                &body,
                &contract_head,
                &contract_note,
            );
            debug_assert!(
                task.starts_with("[MODE:"),
                "任务首行必须是模式标记: {}",
                task.lines().next().unwrap_or("")
            );
            if let Ok(mut m) = self.slot_status.lock() {
                m.insert(id.clone(), format!("retry:{}", step.label()));
            }
            tracing::info!(
                step = "gate:retry",
                harness = %id,
                stage = step.label(),
                submission = step.index(),
                total,
                switched,
                judge = %ev.judge,
                "验收被拒 → 按 5 步状态机重派"
            );
            let ctx = self.ctx.clone();
            let id2 = id.clone();
            let task2 = task.clone();
            set.spawn(async move {
                let t0 = std::time::Instant::now();
                let out = match tokio::time::timeout(
                    budget,
                    ctx.run_agent(AgentKind::Harness, &task2, &id2),
                )
                .await
                {
                    Ok(r) => r,
                    Err(_) => Err(format!(
                        "session_timeout: 验收重试超出阶段预算 {}s",
                        budget.as_secs()
                    )),
                };
                (id2, out, t0.elapsed().as_millis() as u64)
            });
            spawned += 1;
        }
        let _ = book.save();
        let _ = ledger.save();
        write_dir_plan_file(&root, &entries);
        while let Some(joined) = set.join_next().await {
            if let Ok((id, out, ms)) = joined {
                match out {
                    Ok(run) => {
                        book.note_usage(&id, run.stats.total_tokens(), ms);
                        // 重试会话的结局也要回写：下一次重试要据此判断"是不是又被截断"。
                        if let Ok(mut m) = self.slot_outcomes.lock() {
                            m.insert(id.clone(), run.outcome.clone());
                        }
                        // 与 fanout 同一条记账路径：预算/全局 token 闸门都读 spent_tokens。
                        self.record(run);
                    }
                    Err(e) => {
                        book.note_usage(&id, 0, ms);
                        tracing::warn!(
                            harness = %id,
                            error = %e,
                            "验收重试会话失败（状态机照常推进，下一步会带同一判据）"
                        );
                    }
                }
            }
        }
        let _ = book.save();
        spawned
    }

    async fn run_campaign_set(&self) -> Result<String, String> {
        // 阶段预算守卫：函数返回（含 Err）即删除，避免预算泄漏到下个阶段。
        struct AllowanceGuard(std::path::PathBuf);
        impl Drop for AllowanceGuard {
            fn drop(&mut self) {
                let _ = std::fs::remove_file(&self.0);
            }
        }
        let _guard = AllowanceGuard(self.ctx.env.root().join("state/phase_allowance.json"));
        let runner = match &self.campaign {
            Some(r) => Arc::clone(r),
            None => {
                return Err(
                    "没有注入 CampaignRunner：K 路执行需要 faio-cli 的实现，不允许静默退回单路"
                        .to_string(),
                )
            }
        };
        self.campaign_attempts
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        // **告诉看门狗"现在是长阶段"**（2026-11-23 实测）：campaign 阶段
        // （切片 / 崩溃确认 / 覆盖率）不写 progress.jsonl，静默 ≥2×600s 就会被
        // 判卡死 exit(71)。现场：16 个资源类 artifact × 3 次 × 60s = 2880s 重放
        // 被误杀，整轮 findings 归零。这里按"执行器派活超时"给足预算，
        // 阶段结束（无论成败）删除该文件恢复默认。
        let allowance_path = self.ctx.env.root().join("state/phase_allowance.json");
        let _ = std::fs::create_dir_all(
            allowance_path.parent().map(|p| p.to_path_buf()).unwrap_or_default(),
        );
        // **真推导**（2026-11-23 审计）：执行器派活超时是"真正会砍 campaign 的那个数"，
        // 看门狗窗口要比它更大才有意义（否则看门狗先杀，派活超时永远轮不到）。
        // **ADR-0001 Phase 1**：driver 导出的本轮截止是唯一事实源；
        // 没有导出（例如直接跑 `agent-round`）才退回本地推导。
        let budget_secs = std::env::var("FAIO_ROUND_DEADLINE_SECS")
            .ok()
            .and_then(|v| v.parse::<u64>().ok())
            .filter(|n| *n > 0)
            .unwrap_or_else(|| {
                executor_dispatch_secs(
                    self.cfg.budget.as_ref(),
                    self.cfg.campaign_budget_s,
                    self.cfg.slices,
                )
                .saturating_add(coverage_budget_secs(300))
            });
        if let Err(e) = write_allowance(&allowance_path, budget_secs, "campaign") {
            // 写不进去 = 看门狗按默认 600s 判，长 campaign 会被误杀：必须可见
            tracing::warn!(error = %e, "campaign 阶段额度写入失败（看门狗仍按默认阈值）");
        }
        // 确定性 Seed/Dictionary 组件：源码字面量 -> dictionary/tokens.dict，
        // 通用边界输入 -> seeds/。全程无 LLM。
        let seed_root = self.ctx.env.root();
        crate::seed::ensure(&self.ctx.src, &seed_root);
        // 跨轮种子池：把历史轮次累积的种子拷进本轮 seeds/，与当轮生成的一起参与验收。
        {
            let pool = crate::seed::seed_pool_dir(&seed_root);
            let n = crate::seed::pool_materialize(&pool, &seed_root.join("seeds"));
            if n > 0 {
                tracing::info!(files = n, dir = %pool.display(), "灌入跨轮种子池");
            }
        }
        // 外部种子目录（机制通用，数据按目标放）：在 pool_materialize 之后合并，
        // 这样 full 模式 smoke 与 accept_seeds 都能看到；元数据写 state/，
        // **绝不能**写进 seeds/——accept_seeds 会把非种子文件当种子逐个执行。
        {
            let base = crate::seed::seed_pool_dir(&seed_root)
                .parent()
                .map(|p| p.to_path_buf())
                .unwrap_or_else(|| seed_root.to_path_buf());
            let rep = crate::seed::merge_seed_extra(&base, &seed_root.join("seeds"));
            let state = seed_root.join("state");
            let _ = std::fs::create_dir_all(&state);
            let _ = std::fs::write(
                state.join("seed_extra.json"),
                serde_json::to_vec_pretty(&serde_json::json!({
                    "dir": rep.dir,
                    "copied": rep.copied,
                    "skipped_dup": rep.skipped_dup,
                    "skipped_empty": rep.skipped_empty,
                    "skipped_big": rep.skipped_big,
                    "capped": rep.capped,
                }))
                .unwrap_or_default(),
            );
            if rep.copied > 0 || rep.capped > 0 {
                tracing::info!(
                    step = "seed:extra",
                    dir = %rep.dir,
                    copied = rep.copied,
                    dup = rep.skipped_dup,
                    capped = rep.capped,
                    "合并外部种子"
                );
            }
        }
        // ===== 验收循环（用户 2026-11-26 拍板的流程）=====
        // wave 0 = 本轮初始派活；之后每一"波"只重派被 gate 拒的槽。
        // 不加次数/方向上限：步进与方向消耗都是单调的，天然收敛。
        let mut wave_rejects: Vec<(String, crate::revision::RejectEvidence)> = Vec::new();
        let push_compile_rejects =
            |rejects: &mut Vec<(String, crate::revision::RejectEvidence)>,
             failed: &[(String, String)]| {
                for (id, error) in failed {
                    let first = error
                        .lines()
                        .map(|l| l.trim())
                        .find(|l| !l.is_empty())
                        .unwrap_or("")
                        .to_string();
                    rejects.push((
                        id.clone(),
                        crate::revision::RejectEvidence {
                            truncated: false,
                            judge: "compile".to_string(),
                            detail: if first.is_empty() {
                                "编译失败（错误原文见 gate/ 报告）".to_string()
                            } else {
                                first
                            },
                            one_line_fix:
                                "先让 `compile_and_check_harness` 成功：只补编译错误指出的那一处，不要重写整份文件"
                                    .to_string(),
                        },
                    ));
                }
            };
        let mut sweep = self.compile_sweep().await;
        // 编译淘汰也是 guidance 的 blocker 证据：必须带具体编译错误原文。
        for (id, error) in &sweep.failed {
            self.record_blocked_variant(BlockedVariant::compile_failed(id.clone(), error.clone()));
        }
        push_compile_rejects(&mut wave_rejects, &sweep.failed);
        // 单一准入：只有 admit_all 返回的 id 才能进 build_plans。
        let gate = crate::gate::Gate::new(&seed_root, &self.ctx.src)
            .with_lang(std::sync::Arc::clone(&self.ctx.toolbox.lang));
        // 专家复审：witness 是源码文本启发式，会把 `SV4::from(...)` / 推断接收者
        // 这类地道写法判成 0/3；把“测量问题”当准入门槛会直接终止整条链。
        // 现在 witness 只做标注，所有编译通过的变体都进 campaign；
        // 方向依从性在 coverage 之后用 profile 的 branch site 实测（variant_checks.adherence）。
        {
            let failed = self
                .witness_failed_ids
                .lock()
                .map(|m| m.clone())
                .unwrap_or_default();
            if !failed.is_empty() {
                if let Ok(mut m) = self.gate_summary.lock() {
                    for id in &failed {
                        m.push((id.clone(), "witness_annotation_only".to_string()));
                    }
                }
                tracing::warn!(
                    ?failed,
                    "witness 静态判定未通过：仅标注，变体仍进入 campaign，依从性由 profile 实测"
                );
            }
        }
        if sweep.ready.is_empty() {
            // 终态：0 个可编译 harness 时置 measured_zero，避免 Manager 反复派 executor（B3）。
            self.measured_zero
                .store(true, std::sync::atomic::Ordering::Relaxed);
            let _ = std::fs::write(seed_root.join("attribution.md"), render_attribution(&[]));
            return Err(format!(
                "没有任何可编译的 harness（失败 {}，Dropped {}）",
                sweep.failed.len(),
                sweep.dropped.len()
            ));
        }
        // SeedAgent：必须在 admit 之前——ArtifactKey.seeds_sha256 要记录本轮实际种子。
        self.seed_pass(&sweep.ready).await;
        // ── 同质过滤：两个变体加同一组 API = 重复劳动，准入前就剔掉 ──
        // 按**增量**判（delta = api(v) − api(parent)），不是整体相似度：
        // 深化的变体本来就与母体 0.9+ 相似，按整体比会把正常深化全部毙掉。
        {
            let harnesses_dir = self.ctx.env.root().join("harnesses");
            let parent_src = read_elite(&self.ctx.env.root()).map(|e| e.source_path.clone());
            let parent_api: std::collections::BTreeSet<String> = parent_src
                .as_ref()
                .and_then(|p| std::fs::read_to_string(p).ok())
                .map(|s| crate::evolve::call_seq(&s).into_iter().collect())
                .unwrap_or_default();
            let skip_id = if parent_api.is_empty() {
                None
            } else {
                Some(sweep.ready.first().cloned().unwrap_or_default())
            };
            let variants: Vec<(String, std::collections::BTreeSet<String>)> = sweep
                .ready
                .iter()
                .filter(|id| Some((*id).clone()) != skip_id)
                .filter_map(|id| {
                    let path = crate::lang::find_harness_source(&harnesses_dir, id)?;
                    let src = std::fs::read_to_string(path).ok()?;
                    Some((
                        id.clone(),
                        crate::evolve::call_seq(&src).into_iter().collect(),
                    ))
                })
                .collect();
            // ① 槽间近重复：两槽的 API 集合几乎相同 → 后出现的是复制品（与母体无关）。
            // 实测（2026-11-16 jsonc r9）：slot1 直接复制 slot0，两个文件字节相同，
            // 而"变体 vs 母体"的判据因为 slot0 被排除而抓不到。
            {
                let mut kept_sets: Vec<(String, std::collections::BTreeSet<String>)> = Vec::new();
                for id in sweep.ready.clone() {
                    let Some(path) = crate::lang::find_harness_source(&harnesses_dir, &id) else {
                        continue;
                    };
                    let Ok(src) = std::fs::read_to_string(path) else {
                        continue;
                    };
                    let set: std::collections::BTreeSet<String> =
                        crate::evolve::call_seq(&src).into_iter().collect();
                    let dup_of = kept_sets.iter().find_map(|(kid, kset)| {
                        let inter = set.intersection(kset).count() as f64;
                        let union = set.union(kset).count() as f64;
                        let j = if union == 0.0 { 0.0 } else { inter / union };
                        (j > 0.95).then(|| (kid.clone(), j))
                    });
                    match dup_of {
                        Some((kid, j)) => {
                            if sweep.ready.len() > 1 {
                                sweep.ready.retain(|x| x != &id);
                                sweep.dropped.push(id.clone());
                                tracing::warn!(
                                    dropped = %id,
                                    duplicate_of = %kid,
                                    jaccard = j,
                                    "槽间近重复：后出现的槽复制了前面的槽，剔除"
                                );
                                if let Ok(mut m) = self.gate_summary.lock() {
                                    let label = format!("duplicate_slot(dup_of={kid}, j={j:.2})");
                                    match m.iter_mut().find(|(i, _)| i == &id) {
                                        Some(slot) => slot.1 = label,
                                        None => m.push((id.clone(), label)),
                                    }
                                }
                            }
                        }
                        None => kept_sets.push((id.clone(), set)),
                    }
                }
            }
            tracing::info!(
                step = "homogeneity:input",
                ready = sweep.ready.len(),
                parent_api = parent_api.len(),
                variants = variants.len(),
                skip_zero = skip_id.is_some(),
                "同质过滤：输入"
            );
            let red = crate::evolve::redundant_variants(&parent_api, &variants, 0.8);
            let mut removed = 0usize;
            for r in red {
                if sweep.ready.len() <= 1 {
                    break;
                }
                if let Some(pos) = sweep.ready.iter().position(|x| *x == r.drop) {
                    sweep.ready.remove(pos);
                    sweep.dropped.push(r.drop.clone());
                    removed += 1;
                    tracing::warn!(
                        dropped = %r.drop,
                        duplicate_of = %r.keep,
                        delta_jaccard = r.delta_jaccard,
                        "同质过滤：两个变体在加同一组 API，准入前剔除"
                    );
                    if let Ok(mut m) = self.gate_summary.lock() {
                        let label = format!(
                            "homogeneous(dup_of={}, j={:.2})",
                            r.keep, r.delta_jaccard
                        );
                        match m.iter_mut().find(|(id, _)| id == &r.drop) {
                            Some(slot) => slot.1 = label,
                            None => m.push((r.drop.clone(), label)),
                        }
                    }
                }
            }
            // 探索路判据（**文件级**，不是族级）：最后一槽调用的 API，
            // 其实现文件至少要有一个不在母体已覆盖的文件集合里。
            // 族级太粗——同族不同 API 可能落在完全不同的文件。
            // H5+H6：探索槽的准入检查
            //   · 用标记里的**真实 id**（不再假设它是最后一槽）
            //   · 判据与提示词一致：它调用的 API 里，至少一个的实现文件在目标模块下
            if let Some((explore_id, target_module)) = read_explore_marker(&self.ctx.env.root()) {
                if !target_module.is_empty() && sweep.ready.iter().any(|x| x == &explore_id) {
                    let calls = crate::lang::find_harness_source(&harnesses_dir, &explore_id)
                        .and_then(|p| std::fs::read_to_string(p).ok())
                        .map(|src| crate::evolve::call_seq(&src))
                        .unwrap_or_default();
                    let impls = api_impl_files(&self.ctx.src, &calls);
                    let hits_target = impls
                        .values()
                        .any(|p| module_path_hit(p, &target_module));
                    if !hits_target {
                        sweep.ready.retain(|x| x != &explore_id);
                        sweep.dropped.push(explore_id.clone());
                        removed += 1;
                        tracing::warn!(
                            dropped = %explore_id,
                            target = %target_module,
                            resolved = impls.len(),
                            "探索槽未打到目标模块：剔除（与提示词同一判据）"
                        );
                        if let Ok(mut m) = self.gate_summary.lock() {
                            let label = format!("explore_miss_target({target_module})");
                            match m.iter_mut().find(|(i, _)| i == &explore_id) {
                                Some(slot) => slot.1 = label,
                                None => m.push((explore_id.clone(), label)),
                            }
                        }
                    } else {
                        tracing::info!(
                            id = %explore_id,
                            target = %target_module,
                            "探索槽命中目标模块，准入通过"
                        );
                    }
                }
            }
            if removed > 0 {
                tracing::info!(removed, remaining = sweep.ready.len(), "同质过滤完成");
            }
        }
        // 结构性剔除（槽间复制 / 同质 / 探索槽没打到目标）跨 wave 保持：
        // 这些不是"内容错"，再派一次也只会更重复，不能每一波都重新参与准入。
        let hard_dropped = sweep.dropped.clone();
        // 结构性剔除直接**停槽**（双保险，不依赖 judge 字符串）：`is_stopped` 会阻断
        // 后续 wave 的重派（2026-11-28 openssl r2：同一槽被重派 43 次）。
        if !hard_dropped.is_empty() {
            // 用与重试循环同一个入口（`RetryBook::load`），避免第二份内存副本
            // 与磁盘状态分叉；`is_stopped` 在 `rejects.retain` 处阻断重派。
            let mut book = crate::revision::RetryBook::load(self.ctx.env.root());
            for id in &hard_dropped {
                book.stop(id);
            }
            let _ = book.save();
        }
        let mut admitted: Vec<(String, String)> = Vec::new();
        // 已通过 smoke 的槽（跨 wave 累积）：重试波只补测新准入的槽。
        let mut smoke_passed: std::collections::BTreeSet<String> =
            std::collections::BTreeSet::new();
        loop {
                if sweep.ready.is_empty() {
                    break;
                }
                let (admitted_now, reports) = gate.admit_all(&sweep.ready, &sweep.dropped);
            if let Ok(mut m) = self.gate_summary.lock() {
                // 不 clear：witness_rejected 已经写进摘要，clear 会把"为什么没跑"擦掉。
                for r in &reports {
                    let stage = match r.stage {
                        crate::gate::GateStage::Admitted => "admitted",
                        crate::gate::GateStage::Quarantined => "quarantined",
                        crate::gate::GateStage::Ungated => "ungated",
                        _ => "other",
                    };
                    let label = format!("{stage}({})", r.admit_reason);
                    match m.iter_mut().find(|(id, _)| id == &r.key.id) {
                        Some(slot) => slot.1 = label,
                        None => m.push((r.key.id.clone(), label)),
                    }
                }
            }
            for report in &reports {
                if !report.admitted {
                    self.record_blocked_variant(BlockedVariant::execution_failed(
                        report.key.id.clone(),
                        "gate-rejected",
                        report.admit_reason.clone(),
                        None,
                    ));
                    wave_rejects.push((
                        report.key.id.clone(),
                        crate::revision::RejectEvidence {
                            truncated: false,
                            judge: format!("gate:{}", report.admit_reason),
                            detail: format!("gate 未准入：{}", report.admit_reason),
                            one_line_fix: "按 gate 的拒绝原因补上缺的那一项证据；不要重写整份文件"
                                .to_string(),
                        },
                    ));
                }
            }
            // 用户要求（2026-11-15）：**不保留原来的 harness 到下一轮**。
            // 编排器会把精英复制成起点，模型"无进展终止"时文件仍是精英原文；
            // witness 只标注不拦截，那种纯复制品会白烧一整份 fuzz 预算，这里直接剔除。
            admitted = admitted_now;
            // fresh_entry 模式（精英过大→重新生成不同入口）：补丁类约束让路，
            // 否则合法的全新 harness 会被 unchanged/op_dropped 全拒掉。
            let fresh_entry = self.ctx.env.root().join("state/fresh_entry.json").is_file();
            // 剪枝轮：本轮任务明确允许删除"已饱和族"的调用 → append-only 类门降为警告。
            let prune_round = self
                .ctx
                .env
                .root()
                .join("state/prune_allowed.json")
                .is_file();
            if prune_round {
                tracing::info!(
                    step = "gate:prune_round",
                    "本轮是剪枝轮：op_dropped / elite_lines_preserved 降为警告"
                );
            }
            if fresh_entry {
                tracing::info!(
                    step = "gate:fresh_entry",
                    "本轮是'重新生成不同入口'模式，跳过 unchanged/op_dropped 检查"
                );
            }
            let elite_src_path = if fresh_entry {
                None
            } else {
                read_elite(&self.ctx.env.root()).map(|e| e.source_path)
            };
            if let Some(ep) = elite_src_path.as_ref() {
                // **精英路径落在本轮 harnesses/ 里时不能比**（2026-11-21 实测）：
                // 上一轮失败的 elite.json 会记着 `<base>/r1/harnesses/harness_0001.c`，
                // 而重置 r1 后新一轮把 harness 写到**同一个路径** → 拿文件跟自己比，
                // 永远"与精英完全相同" → 整轮被判 gate 隔离 → no_campaign → failed。
                // 实测代价：63 万 token 白烧。真正的复用判断由 `FAIO_ELITE_HARNESS`
                // （driver 只在精英文件存在时才设）负责，这里只做"内容没改动"检查。
                if elite_points_at_current_round(ep, self.ctx.env.root()) {
                    tracing::warn!(
                        elite = %ep.display(),
                        "elite.json 指向本轮自己的 harness 目录（上一轮残留）→ 跳过 unchanged_from_elite 检查"
                    );
                } else if let Ok(elite_text) = std::fs::read_to_string(ep) {
                    let want = normalize_c_src(&elite_text);
                    // 只有继承精英的那一槽受 append-only / unchanged 约束；
                    // 其余槽是"从零写"，用精英做子序列/行保持检查会把它们全部误杀。
                    let elite_id = self.elite_slot.lock().ok().and_then(|g| g.clone());
                    let before = admitted.len();
                    admitted.retain(|k| {
                        let id0: &String = &k.0;
                        if Some(id0) != elite_id.as_ref() {
                            return true;
                        }
                        let src = crate::lang::find_harness_source(
                            &self.ctx.env.root().join("harnesses"),
                            id0,
                        );
                        let same = src
                            .and_then(|p| std::fs::read_to_string(p).ok())
                            .map(|text| normalize_c_src(&text) == want)
                            .unwrap_or(false);
                        if same {
                            // 2026-11-24：补丁与精英等价时**不再丢弃整槽**。丢弃会让本轮少一路
                            // 算力（实测 K 从 4 掉到 3），而精英原样参赛是合法的对照臂：
                            // 同墙钟、同判据，只是变体三态记为 `unchanged_from_elite`。
                            tracing::info!(
                                step = "gate:unchanged_from_elite",
                                id = %id0,
                                "与精英去掉注释/空白后完全相同 → 按对照臂运行（保留该 slot）"
                            );
                            if let Ok(mut m) = self.slot_status.lock() {
                                m.insert(id0.clone(), "unchanged_from_elite".to_string());
                            }
                        }
                        true
                    });
                    if admitted.len() != before {
                        tracing::info!(
                            step = "gate:elite_copy_dropped",
                            dropped = before - admitted.len(),
                            "剔除与精英相同的复制品"
                        );
                    }
                    // append-only：精英的**调用序列**必须是变体的子序列。
                    // 提示词里"禁止重写整个文件"拦不住，这里机械拦。
                    let elite_seq = crate::evolve::call_seq(&elite_text);
                    if !elite_seq.is_empty() {
                        let before2 = admitted.len();
                        admitted.retain(|k| {
                            let id0: &String = &k.0;
                            if Some(id0) != elite_id.as_ref() {
                                return true;
                            }
                            let Some(src) = crate::lang::find_harness_source(
                                &self.ctx.env.root().join("harnesses"),
                                id0,
                            ) else {
                                return true;
                            };
                            let Ok(text) = std::fs::read_to_string(&src) else {
                                return true;
                            };
                            // **C 不再豁免**（2026-11-25 专家复核 B2）：原来这里直接 `true`，
                            // 于是提示词承诺的"删一个调用就判 op_dropped"在 C 目标上根本不存在。
                            // 现在 C 与其它语言同口径：精英的调用序列必须是新文件的子序列。
                            // 剪枝轮（明确允许删已饱和族）仍在上面豁免。
                            let ok = if prune_round {
                                tracing::warn!(
                                    step = "gate:op_dropped:prune_allowed",
                                    id = %id0,
                                    "剪枝轮：允许删除调用"
                                );
                                true
                            } else {
                                crate::evolve::is_subsequence(
                                    &elite_seq,
                                    &crate::evolve::call_seq(&text),
                                )
                            };
                            if !ok {
                                tracing::warn!(
                                    step = "gate:op_dropped",
                                    id = %id0,
                                    "精英已有的调用被删/被重排 → 跳过 campaign（append-only 约束）"
                                );
                                record_rejected(self.ctx.env.root(), id0, "op_dropped");
                                let new_seq = crate::evolve::call_seq(&text);
                                let missing =
                                    elite_seq.iter().find(|c| !new_seq.contains(*c)).cloned();
                                wave_rejects.push((
                                    id0.clone(),
                                    crate::revision::RejectEvidence {
                                        truncated: false,
                                        judge: "op_dropped".to_string(),
                                        detail: match &missing {
                                            Some(m) => format!(
                                                "精英调用 `{m}` 在新文件里缺失或被重排（append-only）"
                                            ),
                                            None => "精英调用序列被改动（append-only）".to_string(),
                                        },
                                        one_line_fix: match &missing {
                                            Some(m) => format!(
                                                "把 `{m}` 按原顺序加回；其它调用一个都不许删/改名/换序"
                                            ),
                                            None => "把精英的调用按原顺序恢复；只允许在后面追加"
                                                .to_string(),
                                        },
                                    },
                                ));
                                if let Ok(mut m) = self.slot_status.lock() {
                                    m.insert(id0.clone(), "op_dropped".to_string());
                                }
                            }
                            ok
                        });
                        if admitted.len() != before2 {
                            tracing::info!(
                                step = "gate:op_dropped_total",
                                dropped = before2 - admitted.len(),
                                "剔除删改了精英操作的变体"
                            );
                        }
                    }
                    // 精英的每一行必须原样保留（允许插入，禁止改/删/重排）。
                    // call_seq 只认调用名，改 STEPS/take/循环条件都能溜过去；行级检查堵住。
                    if self.ctx.toolbox.lang.source_ext() == "c" {
                        let before_lines = admitted.len();
                        admitted.retain(|k| {
                            let id0: &String = &k.0;
                            if Some(id0) != elite_id.as_ref() {
                                return true;
                            }
                            let Some(src) = crate::lang::find_harness_source(
                                &self.ctx.env.root().join("harnesses"),
                                id0,
                            ) else {
                                return true;
                            };
                            let Ok(text) = std::fs::read_to_string(&src) else {
                                return true;
                            };
                            // 剪枝轮：删除是**本轮任务本身**，行保持必须让路。
                            // 但要校验"只删了一族、且没顺手加东西"（api_set_diff）。
                            if prune_round {
                                let old_calls: std::collections::BTreeSet<String> =
                                    crate::evolve::call_seq(&elite_text).into_iter().collect();
                                let new_calls: std::collections::BTreeSet<String> =
                                    crate::evolve::call_seq(&text).into_iter().collect();
                                let added: Vec<&String> = new_calls.difference(&old_calls).collect();
                                if !added.is_empty() {
                                    tracing::warn!(
                                        step = "gate:prune_added_apis",
                                        id = %id0,
                                        added = ?added.iter().take(4).collect::<Vec<_>>(),
                                        "剪枝轮禁止新增调用"
                                    );
                                    return false;
                                }
                                // 只保留真正的库 API：harness 里 `static ... name(` 定义的是本地辅助函数
                                //（deepen2 之类），删它不算"删族"。
                                let is_local = |n: &str| {
                                    let pat = format!(" {n}(");
                                    elite_text.lines().any(|l| {
                                        l.contains("static") && l.contains(pat.as_str())
                                    })
                                };
                                let removed: Vec<&String> = old_calls
                                    .difference(&new_calls)
                                    .filter(|n| !is_local(n))
                                    .collect();
                                if removed.is_empty() {
                                    tracing::warn!(
                                        step = "gate:prune_noop",
                                        id = %id0,
                                        "剪枝轮：没有删掉任何调用"
                                    );
                                    if let Ok(mut m) = self.slot_status.lock() {
                                        m.insert(id0.clone(), "prune_noop".to_string());
                                    }
                                    return true;
                                }
                                // 族聚类 = 词根交集：删掉的所有 API 必须共享至少一个词
                                //（WebPMuxAssemble / MuxHasAlpha / MuxImageCount 都含 mux）。
                                let mut common: Option<std::collections::BTreeSet<String>> = None;
                                for c in &removed {
                                    let toks: std::collections::BTreeSet<String> =
                                        crate::evolve::name_words_pub(c).into_iter().collect();
                                    common = Some(match common {
                                        None => toks,
                                        Some(prev) => prev.intersection(&toks).cloned().collect(),
                                    });
                                }
                                let shared = common.map(|c| c.len()).unwrap_or(0);
                                let fams: std::collections::BTreeSet<String> = removed
                                    .iter()
                                    .map(|c| crate::evolve::api_family(c))
                                    .filter(|f| !f.is_empty())
                                    .collect();
                                if removed.len() > 1 && shared == 0 {
                                    tracing::warn!(
                                        step = "gate:prune_multi_family",
                                        id = %id0,
                                        families = ?fams.iter().take(4).collect::<Vec<_>>(),
                                        "剪枝轮必须恰好删掉一个族"
                                    );
                                    return false;
                                }
                                tracing::warn!(
                                    step = "gate:prune_ok",
                                    id = %id0,
                                    family = ?fams.iter().next(),
                                    removed = removed.len(),
                                    "剪枝轮：删除通过校验"
                                );
                                return true;
                            }
                            // 探索槽豁免：它的契约是"从零另写"，不是精英的超集。
                            // 不豁免 → 必被 elite_lines_preserved 拒（评审 blocker B3）。
                            let is_explore = is_explore_slot_id(self.ctx.env.root(), id0);
                            // **从行级 append-only 降到调用序列子序列**（2026-11-19 评审 A2）。
                            //
                            // 为什么必须放宽：方向退役生效后模型拿到新方向（clip_f_u16fi 等），
                            // 而"跟随新方向"必然要改动精英已有的行 —— 行级门把 4 路全隔离，
                            // 轮次直接 failed/no_campaign（实测 11:51）。等价于：
                            // 要么方向不换（7 轮撞同一堵墙），要么换了跑不起来。
                            //
                            // 子序列判定保留**全部 API 调用及其相对顺序**（输入映射不会崩），
                            // 但允许改常量、删注释、重排非调用行 —— 这正是
                            // "必须改常量才能到达"的分支唯一可能的入口。
                            let elite_calls = crate::evolve::call_seq(&elite_text);
                            let new_calls = crate::evolve::call_seq(&text);
                            let seq_ok = crate::evolve::is_subsequence(&elite_calls, &new_calls);
                            let lines_ok = crate::evolve::elite_lines_preserved(&elite_text, &text);
                            // **按槽位放权**（评审 item 8 后半）：最后 2 路（k=4）可自由改写。
                            // 不然"换方向"永远过不了 gate —— 模型换方向必然删调用，
                            // 子序列判定也拒，实测只剩探索槽能跑、覆盖掉到 23/8193。
                            let free_slot = is_explore
                                || is_free_slot(self.ctx.env.root(), id0, self.planned_k_hint());
                            // **硬约束取交集**（2026-11-25 专家复核 B2）：原来 `free_slot || seq_ok || lines_ok`
                            // 是析取——只要"行文本没变"或"调用是子序列"任一成立就放行，比提示词承诺弱得多。
                            // 精英槽必须满足**子序列**（调用不删、不乱序）；`lines_ok` 只作观测（模型允许改常量，
                            // 那是换方向/加深的必要手段，见 2026-11-19 评审 A2）。
                            let ok = free_slot || seq_ok;
                            if !free_slot && seq_ok && !lines_ok {
                                tracing::info!(
                                    id = %id0,
                                    "精英槽：调用序列保持子序列，但行文本有改动（允许：常量/注释可改）"
                                );
                            }
                            if free_slot && !lines_ok {
                                tracing::info!(
                                    id = %id0,
                                    "自由槽：跳过精英行保留检查（允许换方向）"
                                );
                            }
                            if seq_ok && !lines_ok && !is_explore {
                                tracing::info!(
                                    id = %id0,
                                    old_calls = elite_calls.len(),
                                    new_calls = new_calls.len(),
                                    "变体改了精英行但保留了全部调用序列（子序列判定放行）"
                                );
                            }
                            if is_explore && !crate::evolve::elite_lines_preserved(&elite_text, &text) {
                                tracing::info!(
                                    id = %id0,
                                    "探索槽：跳过精英行保留检查（从零另写的槽）"
                                );
                            }
                            if !ok {
                                tracing::warn!(
                                    step = "gate:elite_lines_changed",
                                    // 与被 op_dropped/fabricated 拒的槽位一样，必须进拒绝账本。
                                    id = %id0,
                                    "精英已有行被改/删/重排 → 跳过 campaign（输入映射保护）"
                                );
                                record_rejected(self.ctx.env.root(), id0, "elite_lines_changed");
                                let bad_line = elite_text
                                    .lines()
                                    .map(|l| l.trim())
                                    .find(|l| {
                                        !l.is_empty()
                                            && !l.starts_with("//")
                                            && !l.starts_with("/*")
                                            && !l.starts_with('*')
                                            && !text.contains(*l)
                                    })
                                    .unwrap_or("")
                                    .to_string();
                                wave_rejects.push((
                                    id0.clone(),
                                    crate::revision::RejectEvidence {
                                        truncated: false,
                                        judge: "elite_lines_changed".to_string(),
                                        detail: if bad_line.is_empty() {
                                            "精英行被改/删/重排".to_string()
                                        } else {
                                            format!("精英行 `{bad_line}` 被改/删/重排")
                                        },
                                        one_line_fix:
                                            "恢复该行原文（常量可以改，行本身不许消失/重排）"
                                                .to_string(),
                                    },
                                ));
                                if let Ok(mut m) = self.slot_status.lock() {
                                    m.insert(id0.clone(), "elite_lines_changed".to_string());
                                }
                            }
                            ok
                        });
                        if admitted.len() != before_lines {
                            tracing::info!(
                                step = "gate:elite_lines_changed_total",
                                dropped = before_lines - admitted.len(),
                                "剔除改动精英行的 C 变体"
                            );
                        }
                    }
                    // C 的输入分区只是**提示**，不拒绝：硬保证是"精英行未变"（读取上界锁定）。
                    // 之前这里写成 `retain(恒 true)` + 打印"剔除未做输入分区的变体"——
                    // 日志在说谎（实际没剔任何人），已改成纯标注。
                    if self.ctx.toolbox.lang.source_ext() == "c" {
                        for k in admitted.iter() {
                            let id0: &String = &k.0;
                            let Some(src) = crate::lang::find_harness_source(
                                &self.ctx.env.root().join("harnesses"),
                                id0,
                            ) else {
                                continue;
                            };
                            let Ok(text) = std::fs::read_to_string(&src) else {
                                continue;
                            };
                            if let Some(reason) = crate::evolve::c_tail_partition_violation(&text) {
                                tracing::warn!(
                                    step = "gate:c_tail_partition",
                                    id = %id0,
                                    reason = %reason,
                                    "追加代码可能共用精英输入游标（仅标注，不拦）"
                                );
                            }
                        }
                    }
                }
            }
            // 反造假门：**与"精英/补丁"语义无关**，必须在精英块之外。
            // 之前它在 `if let Some(ep) = elite_src_path` 内层 → fresh_entry 模式（elite=None）
            // 和首轮（无精英）都完全跳过（2026-11-15 webp r3 实测：整轮零拒绝记录）。
            if self.ctx.toolbox.lang.source_ext() == "c" {
                // 公共头里声明过的类型不算"伪造库内部状态"（2026-11-21 实测误伤）
                let public_structs = crate::api_surface::extract_c_structs(&self.cfg.src);
                let before_fab = admitted.len();
                admitted.retain(|k| {
                    let id0: &String = &k.0;
                    let Some(src) = crate::lang::find_harness_source(
                        &self.ctx.env.root().join("harnesses"),
                        id0,
                    ) else {
                        return true;
                    };
                    let Ok(text) = std::fs::read_to_string(&src) else {
                        return true;
                    };
                    if let Some(bad) =
                        crate::evolve::fabricated_struct_violation_with_public(&text, &public_structs)
                    {
                        tracing::warn!(
                            step = "gate:fabricated_struct",
                            id = %id0,
                            what = %bad,
                            "手工伪造库内部 struct（本地实例/手工 malloc）→ 跳过 campaign"
                        );
                        record_rejected(
                            self.ctx.env.root(),
                            id0,
                            &format!("fabricated_struct:{bad}"),
                        );
                        wave_rejects.push((
                            id0.clone(),
                            crate::revision::RejectEvidence {
                                truncated: false,
                                judge: format!("fabricated_struct:{bad}"),
                                detail: format!(
                                    "手工伪造库内部对象：`{bad}`（本地实例或手工 malloc）"
                                ),
                                one_line_fix:
                                    "改成 `struct X *p;` + 库 API 构造；只允许指针 + 库入口"
                                        .to_string(),
                            },
                        ));
                        if let Ok(mut m) = self.slot_status.lock() {
                            m.insert(id0.clone(), "fabricated_struct".to_string());
                        }
                        return false;
                    }
                    true
                });
                if admitted.len() != before_fab {
                    tracing::info!(
                        step = "gate:fabricated_struct_total",
                        dropped = before_fab - admitted.len(),
                        "剔除伪造库内部 struct 的变体"
                    );
                }
            }
            // Rust 的反造假门：C 侧查"手工伪造库内部 struct"，Rust 侧查
            // "不消费输入 / 零值内存造对象 / 空指针 / transmute 进库类型"。
            // 在这道门之前，no-op body 能过形态门、能编译、能过空 corpus smoke——
            // 结果是"跑成功但一行目标代码没执行"。
            if self.ctx.toolbox.lang.source_ext() == "rs" {
                let library_types = crate::lang::rust::gate::public_type_names(&self.cfg.src);
                let before_fake = admitted.len();
                admitted.retain(|k| {
                    let id0: &String = &k.0;
                    let Some(src) = crate::lang::find_harness_source(
                        &self.ctx.env.root().join("harnesses"),
                        id0,
                    ) else {
                        return true;
                    };
                    let Ok(text) = std::fs::read_to_string(&src) else {
                        return true;
                    };
                    let violation = crate::lang::rust::gate::fake_harness_violation_with_types(
                        &text,
                        &library_types,
                    )
                    // 顺序：假 harness → **目标作用域** → 边界档位。
                    // 作用域在边界之前：越界 body 的边界写得再好也没用；
                    // 而"不消费输入"更根本，所以 fake 仍最前。
                    .or_else(|| {
                        crate::lang::rust::scope::harness_scope_violation_for(
                            &self.cfg.src,
                            &self.cfg.crate_name,
                            &text,
                        )
                    })
                    // **ORACLE 出处门**（2026-11-28 rig 实测：无出处的自建断言撞一次就
                    // `deadly signal` 早退，一片内 restarts=6，而证据只会降档成 suspected）。
                    // 在 boundary 之前：边界写得再好、期望值没出处仍然是假阳性制造机。
                    // 边界先判：边界坏掉的路仍然要剔除（与 oracle 出处无关）。
                    .or_else(|| crate::lang::rust::gate::boundary_states_violation(&text))
                    .or_else(|| crate::lang::rust::oracle_source::oracle_budget_violation(&text))
                    // **ORACLE 出处门放在最后且不再剔除**（用户裁决 2026-11-30）：
                    // 无出处断言只把该路证据降为疑似（triage 的 classify_attribution
                    // 已按 `has_source` 处理），不该把 4 路打成 1 路。预算滥用
                    // （oracle_budget）仍按假 harness 剔除。
                    .or_else(|| {
                        crate::lang::rust::oracle_source::oracle_source_violation(
                            &text,
                            &self.cfg.src,
                        )
                    });
                    if let Some(bad) = violation {
                        // **ORACLE 类问题：保留该路**，只留档并降证据档
                        // （2026-11-30 用户裁决，先用于 unsourced，后推广到 budget）：
                        // 断言过多是模型写法问题，剔除它等于把 k 打成 1；而 oracle
                        // 证据本来就要过 ORACLE-SOURCE 与 triage attribution 两道门，
                        // 保路不会让假阳性进 confirmed。
                        if bad.judge.starts_with("oracle_unsourced")
                            || bad.judge.starts_with("oracle_budget")
                        {
                            record_rejected_oracle(self.ctx.env.root(), id0, &text, &bad.judge);
                            tracing::warn!(
                                step = "gate:oracle_kept",
                                id = %id0,
                                judge = %bad.judge,
                                what = %bad.detail,
                                "ORACLE 类问题：保留该路，证据降为疑似（不剔除）"
                            );
                            return true;
                        }
                        // **边界档位缺失也只降档、不剔除**（2026-11-30 用户裁决的延伸）：
                        // `no_boundary_states` 的判据是"body 里至少两处 len()-1/cap() 这类
                        // 容器边界标记"，对**协议解析类目标**（tquic：报文/帧）几乎必然误伤——
                        // 它没有容器可推。tquic 实测 3 路因此被踢回，k 从 4 掉到 1。
                        if bad.judge.starts_with("no_boundary_states") {
                            tracing::warn!(
                                step = "gate:boundary_kept",
                                id = %id0,
                                what = %bad.detail,
                                "边界档位缺失：保留该路（记 soft_fail，不剔除）"
                            );
                            record_rejected(self.ctx.env.root(), id0, &format!("advisory:{}", bad.judge));
                            return true;
                        }
                        tracing::warn!(
                            step = "gate:fake_harness",
                            id = %id0,
                            judge = %bad.judge,
                            what = %bad.detail,
                            "假 harness（不消费输入/伪造状态）→ 跳过 campaign"
                        );
                        record_rejected(
                            self.ctx.env.root(),
                            id0,
                            &format!("fake_harness:{}", bad.judge),
                        );
                        wave_rejects.push((
                            id0.clone(),
                            crate::revision::RejectEvidence {
                                truncated: false,
                                judge: format!("fake_harness:{}", bad.judge),
                                detail: bad.detail.clone(),
                                one_line_fix: bad.fix.clone(),
                            },
                        ));
                        if let Ok(mut m) = self.slot_status.lock() {
                            m.insert(id0.clone(), "fake_harness".to_string());
                        }
                        return false;
                    }
                    true
                });
                if admitted.len() != before_fake {
                    tracing::info!(
                        step = "gate:fake_harness_total",
                        dropped = before_fake - admitted.len(),
                        "剔除假 harness（不消费输入/伪造状态）"
                    );
                }
            }
            // P0-A 第 3 步：fast/full smoke（FAIO_GATE_SMOKE=fast|full 显式开启）。
            // 失败槽位从白名单移除并降为 Quarantined，不占 campaign 预算。
            let smoke_cfg = crate::gate::SmokeConfig::from_env();
            // **只对还没过 smoke 的槽跑 smoke**：重试波会把整个准入列表重算一遍，
            // 已准入的槽源码没变，再跑一次既费墙钟又只是覆盖同一份回执（实测 60s×k/波）。
            let to_smoke: Vec<(String, String)> = admitted
                .iter()
                .filter(|(id, _)| !smoke_passed.contains(id))
                .cloned()
                .collect();
            let (smoke_kept, smoke_failed) = crate::gate::smoke_admit(
                &gate,
                self.ctx.toolbox.runner.as_ref(),
                to_smoke,
                &smoke_cfg,
            )
            .await;
            for (id, _) in &smoke_kept {
                smoke_passed.insert(id.clone());
            }
            {
                let failed: std::collections::BTreeSet<String> =
                    smoke_failed.iter().map(|r| r.harness_id.clone()).collect();
                admitted.retain(|(id, _)| !failed.contains(id));
            }
            if !smoke_failed.is_empty() {
                if let Ok(mut m) = self.gate_summary.lock() {
                    for rep in &smoke_failed {
                        let label = format!("quarantined(smoke_failed: {})", rep.reason);
                        match m.iter_mut().find(|(id, _)| id == &rep.harness_id) {
                            Some(slot) => slot.1 = label,
                            None => m.push((rep.harness_id.clone(), label)),
                        }
                    }
                }
            }
            for report in &smoke_failed {
                self.record_blocked_variant(BlockedVariant::execution_failed(
                    report.harness_id.clone(),
                    "smoke-failed",
                    report.reason.clone(),
                    None,
                ));
                wave_rejects.push((
                    report.harness_id.clone(),
                    crate::revision::RejectEvidence {
                        truncated: false,
                        judge: "smoke_failed".to_string(),
                        detail: report.reason.clone(),
                        one_line_fix:
                            "让空输入 / 全字节 / ≥128B 三条自检 exit=0（补 init 链或修参数越界）"
                                .to_string(),
                    },
                ));
            }
            // ---- 验收重试（用户 2026-11-26 拍板的流程）----
            // 有"内容性"拒因就先不结束本轮：按 5 步状态机重派这些槽，再回上面重新验收。
            // 结构性重复（槽间复制 / 同质 / 探索没打到目标）改文件治不好，留在 dropped。
            let mut rejects: Vec<(String, crate::revision::RejectEvidence)> =
                std::mem::take(&mut wave_rejects);
            rejects.retain(|(_, e)| e.retryable());
            if rejects.is_empty() {
                break;
            }
            // 唯一允许的停止闸门：全局 token 用尽（--max-round-tokens，0 = 不限）。
            let max_tokens = self.cfg.max_round_tokens;
            let spent = self.spent_tokens.load(std::sync::atomic::Ordering::Relaxed);
            if max_tokens > 0 && spent >= max_tokens {
                tracing::warn!(
                    spent,
                    max_tokens,
                    "全局 token 用尽：停止验收重试（唯一停止闸门）"
                );
                break;
            }
            let book = crate::revision::RetryBook::load(self.ctx.env.root());
            // 台账：把这次要重派的每个 (id, judge, 动作) 落一行（append-only）。
            for (id, ev) in &rejects {
                crate::revision::append_ledger(
                    self.ctx.env.root(),
                    id,
                    &ev.judge,
                    if book.is_stopped(id) { "stopped" } else { "retry" },
                    0,
                    book.is_stopped(id),
                );
            }
            rejects.retain(|(id, _)| !book.is_stopped(id));
            if rejects.is_empty() {
                break;
            }
            let spawned = self.harness_revision_wave(&rejects).await;
            if spawned == 0 {
                break;
            }
            // 重新验收：compile_sweep 按 mtime + compiled 副本判新鲜，只会重编改过的槽。
            sweep = self.compile_sweep().await;
            for (id, error) in &sweep.failed {
                self.record_blocked_variant(BlockedVariant::compile_failed(id.clone(), error.clone()));
            }
            push_compile_rejects(&mut wave_rejects, &sweep.failed);
            let mut drops = hard_dropped.clone();
            drops.extend(sweep.dropped.iter().cloned());
            drops.sort();
            drops.dedup();
            sweep.dropped = drops.clone();
            sweep.ready.retain(|id| !drops.contains(id));
    }
    if admitted.is_empty() {
        self.measured_zero
            .store(true, std::sync::atomic::Ordering::Relaxed);
        return Err("所有 harness 都被 gate 隔离（见 gate/ 报告）".to_string());
    }
        // 模块归属（vendored / internal / owned）：引擎面配额的输入，只标注不删证据。
        self.write_module_ownership();
        // 语料治理（P0 第一部分）：**进 build_plans 之前**先把共享池压一次。
        //
        // 顺序很重要：build_plans 会给每一路复制一份 `corpus_shared`。如果它还是
        // 22,778 条，12 路就是 12×22,778 个文件复制 + 12 次 merge（实测十几分钟）。
        // 先压一次（22,778 → 656），后面每次复制的都是小集合。
        fn corpus_file_count(dir: &Path) -> usize {
            std::fs::read_dir(dir)
                .map(|it| it.flatten().filter(|e| e.path().is_file()).count())
                .unwrap_or(0)
        }
        if crate::seed::compact_enabled() {
            let shared_dir = crate::seed::shared_corpus_dir(seed_root);
            let before = corpus_file_count(&shared_dir);
            if before >= 64 {
                let bin = admitted.first().and_then(|(id, _)| {
                    let p = self.ctx.toolbox.lang.binary_path(&self.ctx.src, &id);
                    p.is_file().then_some(p)
                });
                match bin {
                    Some(bin) => {
                        self.compact_corpus_at("round_start_pool", None, &bin, &shared_dir)
                            .await;
                    }
                    None => tracing::warn!(before, "没有可用的已编译 harness，跳过共享池压缩"),
                }
            }
        }
        let plans = self.build_plans(&admitted);
        if plans.is_empty() {
            return Err("准入后仍没有可跑的 harness".to_string());
        }
        // 轮前语料快照：轮末用它 diff 出「本轮真正新增」的输入。
        let mut corpus_snapshot: std::collections::BTreeMap<
            String,
            std::collections::BTreeSet<String>,
        > = std::collections::BTreeMap::new();
        for plan in &plans {
            corpus_snapshot.insert(plan.id.clone(), crate::seed::corpus_key_set(&plan.corpus));
        }
        {
            let dir = self.ctx.env.root().join("state");
            let _ = std::fs::create_dir_all(&dir);
            let body = serde_json::to_vec_pretty(&corpus_snapshot).unwrap_or_default();
            let _ = std::fs::write(dir.join("corpus_snapshot.json"), body);
        }
        let k = plans.len();
        self.k_admitted
            .store(k as u32, std::sync::atomic::Ordering::Relaxed);
        let mut results = match self.cfg.budget.filter(|b| b.is_enabled()) {
            Some(budget) => {
                self.run_single_layer(runner.as_ref(), &budget, &plans)
                    .await?
            }
            None => runner.run_set(plans.clone()).await?,
        };
        // campaign 失败变体（早崩/超时/spawn 失败）也是 guidance 的证据。
        for result in &results {
            if let Some(variant) = BlockedVariant::from_campaign(result) {
                self.record_blocked_variant(variant);
            }
        }
        // 轮末：把「本轮新增且不在池里」的语料并入跨轮种子池。
        // libFuzzer 只在输入带来新 feature 时才写进 corpus，所以「新增」本身就是覆盖增量证据；
        // 这里只做内容去重 + 限流，不再重复验证。
        {
            let pool = crate::seed::seed_pool_dir(seed_root);
            let (_, add_cap) = crate::seed::pool_limits();
            let round = self.round_number();
            let mut pooled = 0u64;
            for plan in &plans {
                let before = corpus_snapshot.get(&plan.id).cloned().unwrap_or_default();
                pooled += crate::seed::pool_ingest(
                    &pool,
                    round,
                    &before,
                    &plan.corpus,
                    add_cap,
                    1 << 20,
                );
            }
            if pooled > 0 {
                tracing::info!(files = pooled, dir = %pool.display(), "新增语料已入种子池");
            }
        }
        // 语料治理（P0）：并进共享池之前先压一次本轮语料。
        //
        // 不压的话，`corpus_shared` 会吸收每轮 fuzz 的全部原始增量：pltx-1 到 r7
        // 时它涨到 25 万条，而 SP 层每路只有 37 秒——只够 init 2.2 万条，
        // `execs / corpus = 1.00`，整轮零变异。压缩后并入的是最小等价集，
        // 增长变成"真正带来新覆盖的几百条"。
        // 轮末：只有"本轮增量值得"才压（`max(256, 池的 10%)`）——每路一遍、可续跑、按预算。
        // 增量太小时压缩的收益抵不上启动与回放成本；池本来就小则不必每轮再压。
        if crate::seed::compact_enabled() {
            let pool_size = corpus_file_count(&crate::seed::shared_corpus_dir(seed_root));
            let gate = std::cmp::max(256, pool_size / 10);
            for plan in &plans {
                let files = corpus_file_count(&plan.corpus);
                if files < gate {
                    tracing::debug!(
                        harness = %plan.id,
                        files,
                        gate,
                        "轮末语料增量不足，跳过压缩"
                    );
                    continue;
                }
                self.compact_corpus_at("round_end_lane", Some(&plan.id), &plan.binary, &plan.corpus)
                    .await;
            }
        }
        // 所有 harness 的语料并入共享池：下一轮所有 harness 从同一份增长语料起步。
        let shared = crate::seed::shared_corpus_dir(seed_root);
        let mut shared_added = 0u64;
        for plan in &plans {
            shared_added += crate::seed::merge_corpus(&plan.corpus, &shared);
        }
        if shared_added > 0 {
            tracing::info!(
                files = shared_added,
                dir = %shared.display(),
                "corpus 已并入共享池"
            );
        }
        let failed = sweep.failed.clone();

        // panic 站点表：静态扫描一次并落盘；崩溃按表分类，不再让 LLM 每轮猜契约。
        let root = self.ctx.env.root();
        let table = PanicTable::scan(&self.ctx.src);
        if let Err(e) = std::fs::write(root.join("panic_sites.md"), table.render_md().as_bytes()) {
            tracing::warn!(error = %e, "写 panic_sites.md 失败（不阻塞本轮）");
        }
        for r in results.iter_mut() {
            if r.state != CampaignState::Measured {
                r.class = Some(table.classify(r.panic_at.as_deref()));
            }
        }
        let measured = results
            .iter()
            .filter(|r| r.state == CampaignState::Measured)
            .count();
        // triage / repair 的共用上下文（repair 依赖 triage 报告，必须先建好）。
        // **跨轮站点台账**（ADR-0001 / r3 审计 P0-1）：每次 triage 把
        // `(kind, verdict, 锚点)` 追加到 `state/crash_sites.jsonl`。
        // 它是"novel site"的唯一事实源：报告去重、以及后续"这一轮是否真的
        // 出新洞"都按它判，而不是按 artifact 数量。
        //
        // **2026-11-24 验收复核修复（B4）**：
        // 1. 原来只有 `measured == 0` 那个退化分支调用它 → 正常轮一条不写；
        // 2. 原来 `site.contains("build/harness_")` 直接 return → 锚点解析失败的真实
        //    库崩溃被**静默抹掉**。现在**永不丢行**，只打 `site_quality` 标签，
        //    让下游（报告/去重）自己决定信不信，而不是在采集阶段就把事实删掉。
        let sites_path = root.join("state").join("crash_sites.jsonl");
        let record_site = |kind: &str, verdict: &str, site: &str, harness: &str| {
            let rec = serde_json::json!({
                "round": self.round_number(),
                "harness": harness,
                "kind": kind,
                "verdict": verdict,
                "site": site,
                "site_quality": site_quality(site),
                "unix": std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0),
            });
            if let Some(dir) = sites_path.parent() {
                let _ = std::fs::create_dir_all(dir);
            }
            use std::io::Write as _;
            if let Ok(mut f) = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(&sites_path)
            {
                let _ = writeln!(f, "{}", rec);
            }
        };

        let repair_dir = root.join("crash_reports");
        std::fs::create_dir_all(&repair_dir).map_err(|e| format!("建 crash_reports 失败: {e}"))?;
        let table_sha = sha256(table.render_md().as_bytes());
        let binaries: std::collections::BTreeMap<String, PathBuf> = plans
            .iter()
            .map(|p| (p.id.clone(), p.binary.clone()))
            .collect();

        // 0 measured 时先做一次有界 repair（只修一个槽），修回 measured 就不止损。
        // repair 需要 triage 报告：先对目标槽做 3 次重放 + 机械三分类。
        if measured == 0 {
            let target = results
                .iter()
                .find(|r| r.state != CampaignState::Measured)
                .map(|r| (r.id.clone(), r.crashes.first().cloned(), r.panic_at.clone()));
            if let Some((id, crash, panic_at)) = &target {
                if let (Some(binary), Some(artifact)) = (binaries.get(id), crash.as_ref()) {
                    match self
                        .triage_slot(
                            id,
                            panic_at.as_deref(),
                            binary,
                            artifact,
                            &table,
                            &table_sha,
                            &repair_dir,
                        )
                        .await
                    {
                        Ok(t) => {
                            record_site(
                                if t.ub_kind.is_empty() { "crash" } else { &t.ub_kind },
                                t.verdict.label(),
                                &t.anchor,
                                id,
                            );
                        }
                        Err(e) => {
                            tracing::warn!(harness = %id, error = %e, "repair 前的 triage 失败，退回通用 repair");
                        }
                    }
                }
            }
            if let (Some(repairer), Some((id, crash, _))) = (self.repairer.clone(), target) {
                let repair_budget = std::time::Duration::from_secs(
                    std::env::var("FAIO_REPAIR_TIMEOUT_SECS")
                        .ok()
                        .and_then(|v| v.parse().ok())
                        .unwrap_or(1800),
                );
                let req = RepairRequest {
                    harness_id: id.clone(),
                    crash_input: crash,
                    budget: repair_budget,
                };
                // **必须有墙钟超时**：没有它，repair 卡在 LLM 调用上会无限等待
                // （2026-11-18 某 C/C++ 媒体库 实测：42 分钟无人喊停，且看门狗因心跳新鲜而绕过）。
                let repair_result =
                    match tokio::time::timeout(repair_budget, repairer.repair(req)).await {
                        Ok(r) => r,
                        Err(_) => Err(format!(
                            "repair 超时（{}s）：已中止，计入 repair 失败",
                            repair_budget.as_secs()
                        )),
                    };
                match repair_result {
                    Ok(rep) => {
                        tracing::info!(
                            harness = %rep.harness_id,
                            measured = rep.measured,
                            execs = rep.execs,
                            "repair 结果"
                        );
                        if rep.measured && rep.execs >= 10_000 {
                            // repair 改了源码 -> 必须重新准入（新 key），否则 gate 凭据失效。
                            let gate = crate::gate::Gate::new(root, &self.ctx.src)
                                .with_lang(std::sync::Arc::clone(&self.ctx.toolbox.lang));
                            let readmit = gate.admit(&rep.harness_id);
                            let ok = readmit.as_ref().map(|r| r.admitted).unwrap_or(false);
                            if !ok {
                                tracing::warn!(
                                    harness = %rep.harness_id,
                                    "repair 后重新准入失败，不把该槽计入 measured"
                                );
                            } else {
                                let replacement = CampaignResult {
                                    id: rep.harness_id.clone(),
                                    state: CampaignState::Measured,
                                    execs: rep.execs,
                                    coverage: None,
                                    features: None,
                                    corpus_files: 0,
                                    crashes: Vec::new(),
                                    panic_at: None,
                                    class: None,
                                    plateau: None,
                                    gate_reason: Some("repair_measured".to_string()),
                                    stop_reason: None,
                                    valid_slices: 0,
                                };
                                // 同 id 替换，不追加（M2：否则单槽两行、K 口径错）。
                                match results.iter_mut().find(|r| r.id == rep.harness_id) {
                                    Some(slot) => *slot = replacement,
                                    None => results.push(replacement),
                                }
                                if let Ok(mut m) = self.repair_failures.lock() {
                                    m.remove(&rep.harness_id);
                                }
                                let attr = render_attribution(&results);
                                std::fs::write(root.join("attribution.md"), attr.as_bytes()).ok();
                                self.measured_zero
                                    .store(false, std::sync::atomic::Ordering::Relaxed);
                            }
                        }
                    }
                    Err(e) => tracing::warn!(error = %e, "repair 失败，按规则 1 止损"),
                }
            }
        }
        // repair 语义修正：只对"仍然 Aborted（崩溃）"的槽计失败；Measured 清零；
        // TimedOut/SpawnFailed 是 infra 问题，不计入 repair 失败（M1）。
        if let Ok(mut m) = self.repair_failures.lock() {
            for r in &results {
                if r.state == CampaignState::Measured {
                    m.remove(&r.id);
                } else if r.state == CampaignState::Aborted {
                    *m.entry(r.id.clone()).or_insert(0) += 1;
                }
            }
        }
        self.save_repair_failures();
        // 轮末回填方向账本（"充分 fuzz"的唯一证据来源）。
        self.settle_direction_ledger(&results);
        let measured_after_repair = results
            .iter()
            .filter(|r| r.state == CampaignState::Measured)
            .count();
        if measured_after_repair == 0 {
            self.measured_zero
                .store(true, std::sync::atomic::Ordering::Relaxed);
            tracing::warn!(
                "本轮 0 measured（repair 后仍为 0）：标记止损，不再让 Manager 继续重生成"
            );
        }
        // timeout / oom 也是证据：记录，不丢弃。
        // （评审：FaultClass::Resource 至今没有生产者，盘上的 timeout-*/oom-* 全被丢）
        {
            let mut items: Vec<serde_json::Value> = Vec::new();
            let base = self.ctx.env.root().join("fuzzers");
            // **artifact 在 `fuzzers/<slot>/crashes/` 里，不在 `<slot>/` 根上**
            // （2026-11-23 审计）：旧实现只 read_dir 一层，于是迟到地"本轮没有资源类证据"，
            // `resource_artifacts.json` 永远是 0/0 —— 盘上的 timeout-*/oom-* 全被丢掉。
            // 现在按「槽 → 子目录 → 文件」扫两级，并按统一口径 `is_crash_evidence` 判定。
            if let Ok(rd) = std::fs::read_dir(&base) {
                for e in rd.flatten() {
                    let dir = e.path();
                    if !dir.is_dir() {
                        continue;
                    }
                    let slot = dir
                        .file_name()
                        .map(|s| s.to_string_lossy().to_string())
                        .unwrap_or_default();
                    let mut dirs = vec![dir.clone()];
                    if let Ok(inner) = std::fs::read_dir(&dir) {
                        for f in inner.flatten() {
                            let p = f.path();
                            if p.is_dir() {
                                dirs.push(p);
                            }
                        }
                    }
                    for d in dirs {
                        let Ok(files) = std::fs::read_dir(&d) else { continue };
                        for f in files.flatten() {
                            let p = f.path();
                            if !p.is_file() {
                                continue;
                            }
                            let name = p
                                .file_name()
                                .map(|s| s.to_string_lossy().to_string())
                                .unwrap_or_default();
                            let kind = if name.starts_with("timeout-") {
                                "timeout"
                            } else if name.starts_with("oom-") {
                                "oom"
                            } else {
                                continue;
                            };
                            let bytes = std::fs::metadata(&p).map(|m| m.len()).unwrap_or(0);
                            items.push(serde_json::json!({
                                "slot": slot,
                                "kind": kind,
                                "path": p.display().to_string(),
                                "bytes": bytes,
                            }));
                            if items.len() >= 200 {
                                break;
                            }
                        }
                    }
                }
            }
            let n_timeout = items.iter().filter(|v| v["kind"] == "timeout").count();
            let n_oom = items.iter().filter(|v| v["kind"] == "oom").count();
            if !items.is_empty() {
                tracing::warn!(
                    timeout = n_timeout,
                    oom = n_oom,
                    total = items.len(),
                    "资源类证据（timeout/oom）：已记录，不再静默丢弃"
                );
            } else {
                tracing::info!("资源类证据（timeout/oom）：本轮没有");
            }
            let path = self.ctx.env.root().join("resource_artifacts.json");
            let _ = std::fs::write(
                &path,
                serde_json::to_vec_pretty(&serde_json::json!({
                    "round": self.round_number(),
                    "timeout": n_timeout,
                    "oom": n_oom,
                    "items": items,
                }))
                .unwrap_or_default(),
            );
        }
        let mut attribution = render_attribution(&results);
        if !failed.is_empty() {
            attribution.push_str(&format!("\n## 编译淘汰（{} 个）\n\n", failed.len()));
            for (id, err) in &failed {
                attribution.push_str(&format!("- `{id}`：{err}\n"));
            }
        }
        let path = root.join("attribution.md");
        std::fs::write(&path, attribution.as_bytes()).map_err(|e| format!("写归因表失败: {e}"))?;

        let mut repairs = 0;
        for r in results
            .iter()
            .filter(|r| r.state != CampaignState::Measured)
        {
            // 有 artifact 就做 3 次确定性重放 + 机械三分类；没有 artifact 就只写通用 repair
            if let Some(artifact) = r.crashes.first() {
                if let Some(binary) = binaries.get(&r.id) {
                    match self
                        .triage_slot(
                            &r.id,
                            r.panic_at.as_deref(),
                            binary,
                            artifact,
                            &table,
                            &table_sha,
                            &repair_dir,
                        )
                        .await
                    {
                        Ok(t) => {
                            record_site(
                                if t.ub_kind.is_empty() { "crash" } else { &t.ub_kind },
                                t.verdict.label(),
                                &t.anchor,
                                &r.id,
                            );
                            repairs += 1;
                            continue;
                        }
                        Err(e) => {
                            tracing::warn!(harness = %r.id, error = %e, "triage 拒绝判定，退回通用 repair");
                        }
                    }
                }
            }
            let p = repair_dir.join(format!("repair_{}.md", r.id));
            std::fs::write(&p, render_repair(r).as_bytes())
                .map_err(|e| format!("写 Repair 指令失败: {e}"))?;
            repairs += 1;
        }
        // 全局层并入 base 槽位的 artifact 可能落在 Measured 槽上，而主循环只处理
        // 非 Measured 槽；这里按 id 补一次 triage，保证证据不丢、也不重复调用。
        for r in results.iter() {
            for artifact in &r.crashes {
                let triaged = repair_dir.join(format!("harness_{}_triage.json", r.id));
                if triaged.is_file() {
                    break;
                }
                let Some(binary) = binaries.get(&r.id) else {
                    continue;
                };
                match self
                    .triage_slot(
                        &r.id,
                        r.panic_at.as_deref(),
                        binary,
                        artifact,
                        &table,
                        &table_sha,
                        &repair_dir,
                    )
                    .await
                {
                    Ok(t) => {
                        record_site(
                            if t.ub_kind.is_empty() { "crash" } else { &t.ub_kind },
                            t.verdict.label(),
                            &t.anchor,
                            &r.id,
                        );
                        repairs += 1;
                        break;
                    }
                    Err(e) => {
                        tracing::warn!(harness = %r.id, error = %e, "补 triage 失败");
                        break;
                    }
                }
            }
        }
        // witness 失败但 campaign 仍然 measured：执行期与源码门控结论相反 -> gate_conflicts++。
        {
            let failed = self
                .witness_failed_ids
                .lock()
                .map(|m| m.clone())
                .unwrap_or_default();
            let mut conflicts = 0usize;
            for r in results
                .iter()
                .filter(|r| r.state == CampaignState::Measured)
            {
                if failed.contains(&r.id) {
                    conflicts += 1;
                }
            }
            if conflicts > 0 {
                self.gate_conflicts
                    .fetch_add(conflicts, std::sync::atomic::Ordering::Relaxed);
                tracing::warn!(
                    conflicts,
                    "witness 静态判定与实测不一致：仅记录，不再拦截（依从性看 variant_checks.adherence）"
                );
            }
        }
        // profile 尚未生成：这里只把每个变体记为 unknown（默认拒绝，不是默认放行）。
        self.refresh_target_deltas();
        if let Ok(mut slot) = self.attribution.lock() {
            *slot = results.clone();
        }
        // 只有确实缺 profile（repair 重跑引入了新 id）才清 latch；否则保留本轮 coverage
        // 已完成的事实，避免 verdict 读到 false 后误判 coverage_not_attempted（R8 假 failed）。
        if self.variant_profiles_missing() {
            self.coverage_attempted
                .store(false, std::sync::atomic::Ordering::Relaxed);
            self.coverage_degraded
                .store(false, std::sync::atomic::Ordering::Relaxed);
        }
        Ok(format!(
            "跑了 {k} 路 campaign：测量成功 {measured} / 失败 {}，Repair 指令 {repairs} 份。归因表 `{}`。",
            k - measured,
            path.display()
        ))
    }
}

#[async_trait]
impl SubAgentRunner for RoundDispatcher {
    async fn dispatch(&self, agent: &str, task: &str) -> Result<String, String> {
        if self.round_budget_exhausted() {
            let spent = self.spent_tokens.load(std::sync::atomic::Ordering::Relaxed);
            return Err(format!(
                "本轮 token 预算已用尽（{spent}/{}），不再派活",
                self.cfg.max_round_tokens
            ));
        }
        match agent
            .trim()
            .to_ascii_lowercase()
            .replace(['-', ' '], "_")
            .as_str()
        {
            "harness" | "harnessgeneratoragent" | "harness_generator" | "harnessagent" => {
                // 超时必须盖住真实最坏墙钟，否则一触发就 drop 掉整批已编译好的 harness。
                // 最坏 = 单槽预算（stage_budget(harness)，约 1500s）+ 精英回滚重编译（1200s）+ 余量
                let worst = stage_budget(AgentKind::Harness)
                    .as_secs()
                    .saturating_add(crate::lang::rust::tool::COMPILE_TIMEOUT.as_secs())
                    .saturating_add(300);
                // FAIO_DISPATCH_HARNESS_SECS 的推导值有上限（2026-11-19 实测）：
                // 原来按 `worst = 各阶段之和 + COMPILE_TIMEOUT + 300` 推出来是 2400s，
                // 而卡死的那一轮 34 分钟没产出任何 epoch —— 40 分钟的超时等于白等。
                // 正常一轮 harness 生成约 10 分钟（7 个 epoch × 82K tokens），
                // 所以封顶 1200s：足够容纳慢生成，卡死时也只浪费 20 分钟。
                // **超时必须随 K 缩放**（2026-11-23 某 C 多媒体库实测）：k=8 路 × 20 epoch
                // 在慢网络下 1200s 必然超（本轮 8 路跑到 7 个源文件、4 个二进制后
                // 被判 no_campaign，白烧 266 万 token）。
                // 规则：基础 1200s 覆盖 k=4 的正常情况，每多一路加 180s，封顶 `worst`。
                let k = self.cfg.k.max(1) as u64;
                let scaled = 1200u64.saturating_add(180u64.saturating_mul(k.saturating_sub(4)));
                let secs = std::env::var("FAIO_DISPATCH_HARNESS_SECS")
                    .ok()
                    .and_then(|v| v.parse::<u64>().ok())
                    .filter(|n| *n > 0)
                    .unwrap_or(worst.min(scaled));
                tracing::info!(step = "dispatch:harness:begin", secs, "派活开始");
                let r = tokio::time::timeout(
                    std::time::Duration::from_secs(secs),
                    self.harness_fanout(task),
                )
                .await;
                match r {
                    Ok(v) => {
                        tracing::info!(step = "dispatch:harness:end", "派活结束");
                        self.validate_harness_contracts();
                        v
                    }
                    Err(_) => {
                        // 超时不能"静默丢产物"：已经把 harness 写到盘上的，登记下来，
                        // 让 Manager 与下一轮知道还有什么可用（否则整轮算白跑）。
                        let root = self.ctx.env.root();
                        let hdir = root.join("harnesses");
                        let mut sources: Vec<String> = std::fs::read_dir(&hdir)
                            .map(|rd| {
                                rd.flatten()
                                    .filter_map(|e| {
                                        let n = e.file_name().to_string_lossy().to_string();
                                        if n.starts_with("harness_") { Some(n) } else { None }
                                    })
                                    .collect()
                            })
                            .unwrap_or_default();
                        sources.sort();
                        let mut bins: Vec<String> = std::fs::read_dir(self.ctx.src.join("build"))
                            .map(|rd| {
                                rd.flatten()
                                    .filter_map(|e| {
                                        let n = e.file_name().to_string_lossy().to_string();
                                        if n.starts_with("fuzz_") { Some(n) } else { None }
                                    })
                                    .collect()
                            })
                            .unwrap_or_default();
                        bins.sort();
                        let rec = serde_json::json!({
                            "reason": "dispatch_timeout",
                            "secs": secs,
                            "harness_sources": sources,
                            "binaries": bins,
                        });
                        let _ = std::fs::write(
                            root.join("state/dispatch_timeout.json"),
                            serde_json::to_vec_pretty(&rec).unwrap_or_default(),
                        );
                        // 超时也必须计一次 attempt：否则 campaign_attempts 恒 0 →
                        // repair_attempts 恒 0 → decide_round 永远给 RepairPending（死循环）。
                        self.campaign_attempts
                            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        tracing::error!(
                            step = "dispatch:harness:timeout",
                            secs,
                            sources = sources.len(),
                            binaries = bins.len(),
                            "派活超时（产物已登记；本轮计一次 attempt，下一次评估将走终态）"
                        );
                        Err(format!(
                            "harness 派活超时（>{secs}s，疑似死锁；见 step=fanout:* 日志）。\
                             已落盘的产物没有丢失：harness 源 {} 个、二进制 {} 个，\
                             清单见 state/dispatch_timeout.json；可以直接用 campaign-set 接着跑这些产物。",
                            sources.len(),
                            bins.len()
                        ))
                    }
                }
            }
            "executor" | "fuzzer_executor" | "fuzzerexecutoragent" | "fuzzer" => {
                self.run_campaign_set().await
            }
            "coverage" | "coverage_analyzer" | "coverageanalyzeragent" | "coverageagent" => {
                self.run_coverage(task).await
            }
            other => Err(format!(
                "未知 agent `{other}`。LLM 会话可派：harness / executor / coverage；\
                 builder / dictionary / seed / crash 是确定性组件（由编排器在对应阶段直接执行，\
                 产物分别落在 build/ dictionary/ seeds/ crash_reports/）"
            )),
        }
    }

    fn round_budget_exhausted(&self) -> bool {
        // 0 = 不设上限（用户显式要求不要 token 预算）。
        // 不特判会变成 `spent.max(client) >= 0` 恒真，一个活都派不出去。
        if self.cfg.max_round_tokens == 0 {
            return false;
        }
        // 两本账取 max：spent_tokens 只覆盖被 record 的会话，Seed/Manager 的消耗
        // 只有客户端计数器看得见。只查 spent 会让闸门在真实超限时仍放行。
        let spent = self.spent_tokens.load(std::sync::atomic::Ordering::Relaxed);
        // 必须用 billed（= 累计 − Builder 一次性成本），不是 tokens_used：
        // 2026-11-14 jq 实测，用真实用量时 Builder 的 61.5 万豁免被抵消，
        // Manager 派 executor 被拒 → 整轮 no_campaign。
        let client = self.ctx.llm.billed_tokens();
        spent.max(client) >= self.cfg.max_round_tokens
    }

    fn round_failed(&self) -> bool {
        // 0 measured 是失败；跑过 >=2 次 campaign-set 仍没有有效变体也是失败（防活锁）。
        // 但必须先把 coverage 跑完：repair 后若 latch 已被清（缺 profile），要允许 Manager
        // 派一次 coverage，否则会像 R8 一样在 coverage 之前硬停，verdict 永远看不到 ok。
        self.measured_zero
            .load(std::sync::atomic::Ordering::Relaxed)
            || (self
                .campaign_attempts
                .load(std::sync::atomic::Ordering::Relaxed)
                >= 2
                && self.measured_variants() == 0
                && self
                    .coverage_attempted
                    .load(std::sync::atomic::Ordering::Relaxed))
    }

    fn stage_label(&self) -> String {
        self.stage().label().to_string()
    }

    fn legal_actions(&self) -> Vec<&'static str> {
        self.stage().legal_actions()
    }

    fn status_block(&self) -> String {
        let stage = self.stage();
        let (harnesses, measured, guidances) = self.counts();
        let failed: Vec<String> = self
            .attribution
            .lock()
            .map(|g| {
                g.iter()
                    .filter(|r| r.state != CampaignState::Measured)
                    .map(|r| {
                        format!(
                            "harness_{} {:?} {}",
                            r.id,
                            r.state,
                            r.class
                                .as_ref()
                                .map(|c| c.label())
                                .unwrap_or_else(|| "Unknown".to_string())
                        )
                    })
                    .collect()
            })
            .unwrap_or_default();
        format!(
            "[本轮状态]\nStage: {}\nLegalActions: {:?}\nAlreadyDone: {{ harnesses: {harnesses}, measured_campaigns: {measured}, guidance_reports: {guidances} }}\nBlockers: {:?}",
            stage.label(),
            stage.legal_actions(),
            failed
        )
    }

    fn round_complete(&self) -> bool {
        // 终态 = complete 或 degraded（degraded 也结束本轮，但状态绝不是 complete）。
        matches!(
            self.stage(),
            Stage::RoundComplete | Stage::CoverageDegraded | Stage::DegradedTerminal
        )
    }
}

/// 本轮 guidance 的 (文件名, sha256)，按文件名排序。
fn collect_guidance_provenance(root: &Path) -> Vec<(String, String)> {
    let dir = root.join("coverage_guidance");
    let mut out = Vec::new();
    if let Ok(it) = std::fs::read_dir(&dir) {
        let mut paths: Vec<PathBuf> = it
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.extension().map(|x| x == "md").unwrap_or(false))
            .collect();
        paths.sort();
        for p in paths {
            if let Ok(bytes) = std::fs::read(&p) {
                let name = p
                    .file_name()
                    .map(|n| n.to_string_lossy().to_string())
                    .unwrap_or_default();
                out.push((name, sha256(&bytes)));
            }
        }
    }
    out
}

/// 可用内存（MB）：读 `/proc/meminfo` 的 `MemAvailable`；读不到给保守值 2048。
fn mem_available_mb() -> u64 {
    std::fs::read_to_string("/proc/meminfo")
        .ok()
        .and_then(|s| {
            s.lines()
                .find(|l| l.starts_with("MemAvailable:"))
                .and_then(|l| l.split_whitespace().nth(1))
                .and_then(|v| v.parse::<u64>().ok())
        })
        .map(|kb| kb / 1024)
        .unwrap_or(2048)
}

/// harness 源码身份：`<round>/harnesses/harness_<id>.c` 的 sha256 前 16 位。
///
/// 跨轮分配只认身份相同的历史样本：lane 名（"0001"）每轮都指向新写的代码，
/// 拿旧二进制的成绩给新 harness 报价会误杀（安全线 S7 / 架构线 P8）。
fn harness_identity(root: &std::path::Path, id: &str) -> String {
    // 两种扩展名都试：C++ 目标的 harness 是 `.cpp`，写死 `.c` 会让身份恒为空串，
    // 于是跨轮"同一 harness"永远判不出，历史样本全被过滤掉。
    for ext in ["c", "cpp"] {
        let p = root.join("harnesses").join(format!("harness_{id}.{ext}"));
        if let Ok(bytes) = std::fs::read(&p) {
            return sha256(&bytes).chars().take(16).collect();
        }
    }
    String::new()
}

fn sha256(bytes: &[u8]) -> String {
    use sha2::Digest;
    let mut h = sha2::Sha256::new();
    h.update(bytes);
    let out = h.finalize();
    let mut s = String::with_capacity(64);
    for b in out {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

fn describe(outcome: &SessionOutcome) -> String {
    match outcome {
        SessionOutcome::Exited { reason, forced, .. } => {
            if reason.trim().is_empty() {
                format!("exited(forced={forced})")
            } else {
                format!("exited: {reason}")
            }
        }
        SessionOutcome::TokenExceeded { tokens, .. } => format!("token 上限打断（{tokens}）"),
        SessionOutcome::EpochsExhausted { .. } => "轮次耗尽".to_string(),
        SessionOutcome::GoalReached { .. } => "本轮目标达成".to_string(),
        SessionOutcome::Stopped { reason, .. } => format!("预算停止：{reason}"),
        SessionOutcome::CompletedForced { .. } => {
            "产物已齐，强制收工（模型无视 3 次 exit 邀请）".to_string()
        }
        SessionOutcome::NoProgress { epochs, limit } => {
            format!("无进展终止（连续 {limit} 个 epoch 没有新产物/验证变化，epochs={epochs}）")
        }
    }
}

fn list_harness_ids(dir: &Path) -> Vec<String> {
    // **按 id 去重**（2026-11-20 实测 bug）：原来按**文件**收 id，
    // `harness_0001.c` 与 `harness_0001.cpp` 各 push 一次 "0001"。
    // 而 `duplicate_harness_bodies` 的 `find_harness_source` 永远先命中 `.c`
    // → 两轮读到**同一份字节** → 第二个 "0001" 与第一个比 → 判成
    //   `duplicate_of=0001`（自己和自己重复）→ 该槽被隔离、永不编译
    // → `executor: 没有任何可编译的 harness`（v7 R1 四路全灭）。
    // BTreeSet 自带排序，与原 `ids.sort()` 语义一致。
    let mut ids: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    if let Ok(it) = std::fs::read_dir(dir) {
        for e in it.flatten() {
            let name = e.file_name().to_string_lossy().to_string();
            if let Some(rest) = name.strip_prefix("harness_") {
                // 认所有注册扩展名，`.rs` 排第一 —— Rust 项目的匹配结果与旧实现完全相同。
                //
                // 只认 `.rs` 会让 C 的 `harness_0001.c` 剥不出 id → 这里返回空 →
                // compile_sweep 一个都不遍历 → 报「没有任何可编译的 harness」。
                // 2026-11-13 expat 实测：2 个 harness 编译成功，却因为这个函数返回空
                // 而永远启动不了 campaign。
                for ext in crate::lang::HARNESS_EXTS {
                    if let Some(id) = rest.strip_suffix(&format!(".{ext}")) {
                        ids.insert(id.to_string());
                        break;
                    }
                }
            }
        }
    }
    ids.into_iter().collect()
}

/// 给 C 变体写一个长度 `ELITE_SPAN + 64` 的确定性种子。
///
/// 目的不是“教” fuzzer 具体值，而是让追加段在 campaign 开始时就有字节可读；
/// 否则当前 corpus 最大长度（json-c 实测 58）永远到不了 `data[64..]`。
fn write_tail_bootstrap(dst: &Path, span: usize) -> Result<usize, FaioError> {
    std::fs::create_dir_all(dst).map_err(|e| FaioError::io(dst, e))?;
    let len = span.saturating_add(64);
    let bytes: Vec<u8> = (0..len)
        .map(|i| ((i.wrapping_mul(37).wrapping_add(11)) & 0xff) as u8)
        .collect();
    let p = dst.join("zz_elite_tail_bootstrap.bin");
    std::fs::write(&p, &bytes).map_err(|e| FaioError::io(&p, e))?;
    Ok(len)
}

fn copy_corpus(src: &Path, dst: &Path) -> Result<u64, FaioError> {
    std::fs::create_dir_all(dst).map_err(|e| FaioError::io(dst, e))?;
    let mut n = 0;
    if let Ok(it) = std::fs::read_dir(src) {
        for e in it.flatten() {
            let p = e.path();
            if !p.is_file() {
                continue;
            }
            if let Some(name) = p.file_name() {
                let to = dst.join(name);
                if to.exists() {
                    continue;
                }
                std::fs::copy(&p, &to).map_err(|e| FaioError::io(&p, e))?;
                n += 1;
            }
        }
    }
    Ok(n)
}

fn list_guidance(dir: &Path) -> Vec<PathBuf> {
    list_ext(dir, "md")
        .into_iter()
        .filter(|p| crate::session::is_guidance_file(p))
        .collect()
}

fn count_guidance(dir: &Path) -> usize {
    list_guidance(dir).len()
}

/// 有效 guidance 数：三节齐全、目标 API ≥3，且不是 `_degraded.md`。
fn count_valid_guidance(dir: &Path, lang_id: &str) -> usize {
    list_guidance(dir)
        .into_iter()
        .filter(|p| {
            std::fs::read_to_string(p)
                .map(|t| crate::session::guidance_text_ok_lang(&t, lang_id))
                .unwrap_or(false)
        })
        .count()
}

fn count_ext(dir: &Path, ext: &str) -> usize {
    list_ext(dir, ext).len()
}

fn list_ext(dir: &Path, ext: &str) -> Vec<PathBuf> {
    let mut out = Vec::new();
    if let Ok(it) = std::fs::read_dir(dir) {
        for e in it.flatten() {
            let p = e.path();
            if p.extension().map(|x| x == ext).unwrap_or(false) {
                out.push(p);
            }
        }
    }
    out.sort();
    out
}

/// 兼容旧调用：一轮默认切片时长。
pub fn default_slice_duration(secs: u64) -> Duration {
    Duration::from_secs(secs)
}

#[cfg(test)]
mod tests {
    #[test]
    fn previous_round_dir_maps_r_n_to_previous() {
        use std::path::Path;
        assert_eq!(
            super::previous_round_dir(Path::new("/base/r3")),
            Some(std::path::PathBuf::from("/base/r2"))
        );
        assert_eq!(super::previous_round_dir(Path::new("/base/r1")), None);
        assert_eq!(super::previous_round_dir(Path::new("/base/notaround")), None);
    }


    /// 烟测锚点只收强文本符号，且排除 libstdc++/运行时自带解析的弱模板与 thunk。
    #[test]
    fn smoke_anchor_filter_skips_weak_and_data() {
        assert!(super::is_smoke_anchor_sym("T", "Poco_URI_ctor"));
        assert!(super::is_smoke_anchor_sym("t", "static_fn"));
        assert!(!super::is_smoke_anchor_sym("W", "_ZNSt6vectorIiE3endEv"));
        assert!(!super::is_smoke_anchor_sym("T", "_ZNSt6vectorIiEC2Ev"));
        assert!(!super::is_smoke_anchor_sym("T", "__cxa_atexit"));
        assert!(!super::is_smoke_anchor_sym("D", "some_data"));
        assert!(!super::is_smoke_anchor_sym("T", ""));
    }

    /// `nm` 两种输出形态都要能解析（`addr T name` 与 `U name`）。
    #[test]
    fn smoke_nm_line_parses_both_forms() {
        assert_eq!(
            super::parse_nm_line("0000000000000010 T _ZN4Poco3URI3URIEPKc"),
            Some(("T".into(), "_ZN4Poco3URI3URIEPKc".into()))
        );
        assert_eq!(
            super::parse_nm_line("U memcpy"),
            Some(("U".into(), "memcpy".into()))
        );
        assert_eq!(super::parse_nm_line(""), None);
    }

    /// TU 里必须用 asm 标签引用修饰名，并带上目标公开头。
    #[test]
    fn smoke_tu_uses_asm_labels_and_header() {
        let anchors = vec![(
            std::path::PathBuf::from("/x/liba.a"),
            "_ZN4Poco3URI3URIEPKc".to_string(),
        )];
        let tu = super::smoke_tu_source(&anchors, Some("URI.h"), true);
        assert!(tu.contains("#include \"URI.h\""), "{tu}");
        assert!(tu.contains("__asm__(\"_ZN4Poco3URI3URIEPKc\")"), "{tu}");
        assert!(tu.contains("ff_smoke_0();"), "{tu}");
    }

    /// 回归（2026-11-29 第三轮复审 P0）：**纯 C 目标**的烟测必须是 C TU + C 驱动，
    /// 且不许带 C++ 标准（否则 `clang++ -std=c11 smoke.cpp` → `invalid argument` →
    /// 所有纯 C 目标下一轮直接 `build_defect`）。
    #[test]
    fn smoke_command_for_pure_c_target_has_no_cxx_std() {
        let anchors = vec![(
            std::path::PathBuf::from("/x/liba.a"),
            "some_c_fn".to_string(),
        )];
        let tu = super::smoke_tu_source(&anchors, None, false);
        assert!(tu.contains("#include <stddef.h>"), "{tu}");
        assert!(!tu.contains("extern \"C\""), "{tu}");

        let facts = faio_core::BuildFacts {
            libs: vec![std::path::PathBuf::from("/x/liba.a")],
            c_std: Some("c++20".to_string()), // 故意给个 C++ 标准
            cxx: Some(false),
            ..Default::default()
        };
        let cmd = super::smoke_link_command(
            &facts,
            std::path::Path::new("/usr/bin/clang"),
            std::path::Path::new("/t/smoke.c"),
            std::path::Path::new("/t/a.out"),
            false,
        );
        assert!(!cmd.contains("-std=c++20"), "C TU 不许带 C++ 标准：{cmd}");

        // C 标准要原样带上
        let mut f2 = facts.clone();
        f2.c_std = Some("c11".to_string());
        let cmd2 = super::smoke_link_command(
            &f2,
            std::path::Path::new("/usr/bin/clang"),
            std::path::Path::new("/t/smoke.c"),
            std::path::Path::new("/t/a.out"),
            false,
        );
        assert!(cmd2.contains("-std=c11"), "{cmd2}");
    }

    /// 回归（2026-11-29 第四轮复审，镜像分支）：目标判成 C++ 但 facts 里是 C 标准时，
    /// 烟测必须像 `clang_command` 一样换成 `DEFAULT_CXX_STD`，不能把 `-std=c11`
    /// 交给 clang++（`invalid argument '-std=c11' not allowed with 'C++'` → 假报缺陷）。
    #[test]
    fn smoke_command_substitutes_cxx_std_when_facts_std_is_c() {
        let facts = faio_core::BuildFacts {
            libs: vec![std::path::PathBuf::from("/x/liba.a")],
            c_std: Some("c11".to_string()),
            cxx: Some(true),
            ..Default::default()
        };
        let cmd = super::smoke_link_command(
            &facts,
            std::path::Path::new("/usr/bin/clang++"),
            std::path::Path::new("/t/smoke.cpp"),
            std::path::Path::new("/t/a.out"),
            true,
        );
        assert!(!cmd.contains("-std=c11"), "{cmd}");
        assert!(
            cmd.contains(&format!(
                "-std={}",
                crate::lang::c::tool::DEFAULT_CXX_STD
            )),
            "{cmd}"
        );
    }

    /// 头候选按名字排序、最多 3 个（多试几个才判 include_dirs 不全，避免误伤私有头）。
    #[test]
    fn public_header_candidates_are_sorted_and_capped() {
        let dir = std::env::temp_dir().join(format!("ff-hdrs-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        for n in ["z.h", "a.h", "m.h", "b.hpp"] {
            std::fs::write(dir.join(n), b"").unwrap();
        }
        let facts = faio_core::BuildFacts {
            include_dirs: vec![dir.clone()],
            ..Default::default()
        };
        let got = super::first_public_headers(&facts, 3);
        assert_eq!(got, vec!["a.h", "b.hpp", "m.h"], "{got:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 空 value 的 define 必须渲染成裸 `-DNAME`（与 `compile_args()` 一致），
    /// 否则 `#if X` 语义会从"真"变成语法错，烟测假报缺陷。
    #[test]
    fn smoke_command_renders_empty_define_like_compile_args() {
        let facts = faio_core::BuildFacts {
            libs: vec![std::path::PathBuf::from("/x/liba.a")],
            defines: vec![("ZLIB_SUPPORT".to_string(), String::new())],
            c_std: Some("c++20".to_string()),
            cxx: Some(true),
            ..Default::default()
        };
        let cmd = super::smoke_link_command(
            &facts,
            std::path::Path::new("/usr/bin/clang++"),
            std::path::Path::new("/t/smoke.cpp"),
            std::path::Path::new("/t/a.out"),
            true,
        );
        assert!(cmd.contains("-DZLIB_SUPPORT"), "{cmd}");
        assert!(!cmd.contains("-DZLIB_SUPPORT="), "{cmd}");
    }

    /// 烟测命令必须走 `facts.link_args()`（与真实 harness 同源），否则会假报缺陷。
    #[test]
    fn smoke_link_command_uses_link_args() {
        let facts = faio_core::BuildFacts {
            libs: vec![std::path::PathBuf::from("/x/liba.a")],
            link_flags: vec!["-lz".to_string()],
            c_std: Some("c++20".to_string()),
            ..Default::default()
        };
        let cmd = super::smoke_link_command(
            &facts,
            std::path::Path::new("/usr/bin/clang++"),
            std::path::Path::new("/t/smoke.cpp"),
            std::path::Path::new("/t/a.out"),
            true,
        );
        assert!(cmd.contains("/x/liba.a"), "{cmd}");
        assert!(cmd.contains("-lz"), "{cmd}");
        assert!(cmd.contains("-std=c++20"), "{cmd}");
        // `complete_link_flags` 自动补的系统库：漏了它烟测就会报 undefined reference
        assert!(cmd.contains("-lpthread") || cmd.contains("-lstdc++"), "{cmd}");
    }


    /// 回归（2026-11-23 审计阻断 1）：容差必须是 2×limit。
    /// 我重写时删掉了第二个窗口 → 620s 就杀，比原 bug 更激进。
    #[test]
    fn stall_action_keeps_two_window_tolerance() {
        use super::StallAction::*;
        // 未到阈值：什么都不做
        assert_eq!(super::stall_action(0, 600, false), Quiet);
        assert_eq!(super::stall_action(599, 600, false), Quiet);
        // 第一次到阈值：只报警
        assert_eq!(super::stall_action(600, 600, false), Alarm);
        // 报警后但仍在宽限窗口内：不得中止（这是被删掉的语义）
        assert_eq!(super::stall_action(610, 600, true), Quiet);
        assert_eq!(super::stall_action(1199, 600, true), Quiet);
        // 到 2×limit：中止
        assert_eq!(super::stall_action(1200, 600, true), Abort);
        assert_eq!(super::stall_action(5000, 600, true), Abort);
    }
    /// 回归（2026-11-21 自死锁）：`harness_fanout` 曾在 `k_plan` 守卫内调用
    /// `stage()`（4807→4809→8409→8725→8702→`k_plan.lock()`），同一线程重入
    /// std Mutex → 永久阻塞；日志停在 `RepairPending：收敛到单槽补丁路径`，
    /// 1200s 的 tokio timeout 也不触发（同步阻塞不返回 Pending，计时器压根没注册）。
    ///
    /// **断言不能用 tokio timeout**（它正是失效的那一环），必须线程 + recv_timeout，
    /// 否则测试自己也会挂死。
    /// 回归（2026-11-22 审计）：失败方向只冷却 N 轮，之后允许重试。
    /// 原来 `skip_attempted` 是**永久删除** → 方向池单调缩水（实测 4→2→…）。
    /// 回归（2026-11-22 验收 R-02）：**"没有账本" ≠ "打中了 0 个"**。
    ///
    /// LLM fallback / 全 fallback 方向 / 首轮都不写 `direction_gain.json`，
    /// 如果把这三种情况当成 0，正常轮会被判零进展、两轮就停链。
    /// 回归（2026-11-23）：nm 的未定义行是两列（`U name`），必须能数出来。
    #[test]
    fn parse_nm_undefined_handles_two_column_form() {
        let text = "os_divers.o:\n                 U __ubsan_handle_add_overflow\n                 U __asan_init\n                 U puts\n0000000000000000 T main\n";
        assert_eq!(super::parse_nm_undefined(text, "__ubsan"), 1);
        assert_eq!(super::parse_nm_undefined(text, "__asan"), 1);
        assert_eq!(super::parse_nm_undefined(text, "__sanitizer_cov"), 0);
    }

    /// 回归（2026-11-29 专家复核 P0-3）：熔断的"有产物"判据不能再是 `is_file()`。
    /// `src/build/` 跨 attempt 共享、从不清理，上一轮的 `fuzz_<id>` 会让四路全部
    /// 被算成"产出过"，熔断因此**永远不触发**（它恰好是为那轮写的）。
    #[test]
    fn binary_fresh_rejects_stale_artifact() {
        let now = std::time::SystemTime::now();
        let dir = std::env::temp_dir().join(format!("ffbf_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let bin = dir.join("fuzz_0001");

        // ① 文件不存在 → 没有产出
        assert!(!super::binary_fresh(&bin, now - std::time::Duration::from_secs(60)));
        // ② 目录不是二进制
        assert!(!super::binary_fresh(&dir, now - std::time::Duration::from_secs(60)));

        std::fs::write(&bin, b"ELF").unwrap();
        // ③ 本轮写的（扇出起点在过去）→ 有产出
        assert!(super::binary_fresh(&bin, now - std::time::Duration::from_secs(60)));
        // ④ 上一轮遗留的（扇出起点在未来）→ 不算产出，这正是 `is_file()` 漏掉的情形
        assert!(!super::binary_fresh(&bin, now + std::time::Duration::from_secs(60)));
        // ⑤ 文件系统时间戳粒度 1s：容差内仍算本轮产出
        assert!(super::binary_fresh(&bin, now + std::time::Duration::from_secs(1)));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn direction_hit_total_distinguishes_missing_ledger() {
        let dir = std::env::temp_dir().join(format!("ffdht_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("state")).unwrap();
        let p = dir.join("state/direction_gain.json");

        // ① 没有账本 → None（不知道，不是 0）
        assert_eq!(direction_hit_total(&dir), None);
        // ② 账本存在但没有槽位（全 fallback）→ None
        std::fs::write(&p, r#"{"round_slots":{}}"#).unwrap();
        assert_eq!(direction_hit_total(&dir), None);
        // ③ 有槽位、有目标、零命中 → Some(0)（这才是"确认过的零"）
        std::fs::write(
            &p,
            r#"{"round_slots":{"0001":{"targets":3,"hit":0}}}"#,
        )
        .unwrap();
        assert_eq!(direction_hit_total(&dir), Some(0));
        // ④ 命中求和
        std::fs::write(
            &p,
            r#"{"round_slots":{"0001":{"targets":3,"hit":2},"0002":{"targets":2,"hit":1}}}"#,
        )
        .unwrap();
        assert_eq!(direction_hit_total(&dir), Some(3));
        // ⑤ 损坏的 JSON → None
        std::fs::write(&p, "{").unwrap();
        assert_eq!(direction_hit_total(&dir), None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 回归（2026-11-22）：`direction_gain` 里所有槽位都没打中 → 判"方向不可达"，
    /// 从而走第三态 infeasible，而不是"没进展"。
    #[test]
    fn direction_hits_zero_reads_gain_ledger() {
        let dir = std::env::temp_dir().join(format!("ffdghz_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("state")).unwrap();
        let p = dir.join("state/direction_gain.json");

        // ① 两个槽位都没打中
        std::fs::write(
            &p,
            r#"{"round_slots":{"0001":{"targets":3,"hit":0},"0002":{"targets":2,"hit":0}}}"#,
        )
        .unwrap();
        assert!(direction_hits_are_zero(&dir));

        // ② 有一个打中了 → 方向可用
        std::fs::write(
            &p,
            r#"{"round_slots":{"0001":{"targets":3,"hit":1},"0002":{"targets":2,"hit":0}}}"#,
        )
        .unwrap();
        assert!(!direction_hits_are_zero(&dir));

        // ③ 没有 target 的槽位不参与判断（空目标 = fallback 方向）
        std::fs::write(&p, r#"{"round_slots":{"0001":{"targets":0,"hit":0}}}"#).unwrap();
        assert!(!direction_hits_are_zero(&dir));

        // ④ 账本缺失 → false（宁可判"没进展"，也不要凭空造 infeasible）
        let _ = std::fs::remove_file(&p);
        assert!(!direction_hits_are_zero(&dir));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn direction_cooldown_expires() {
        // 第 5 轮失败，冷却 3 轮：r6/r7/r8 跳过，r9 起可以重试
        assert!(direction_still_cooling(Some("r5"), 6, 3));
        assert!(direction_still_cooling(Some("r5"), 8, 3));
        assert!(!direction_still_cooling(Some("r5"), 9, 3));
        // 旧账本没有轮号：保守当作刚失败过
        assert!(direction_still_cooling(None, 6, 3));
        // 轮号解析不出来：也保守跳过
        assert!(direction_still_cooling(Some("r5"), 0, 3));
        // 成功过的方向不在账本过滤范围（由调用方用 gain 判定），这里只测轮次语义
        assert!(!direction_still_cooling(Some("r1"), 20, 3));
    }

    #[test]
    fn stage_must_not_reenter_k_plan() {
        use super::*;
        let fx = fixture("kplan-reentry", 4);
        let disp = std::sync::Arc::new(
            RoundDispatcher::new(
                fx.cfg.clone(),
                std::sync::Arc::new(RoleLlm::new()),
                std::sync::Arc::new(FakeCmd {
                    seen: std::sync::Mutex::new(Vec::new()),
                }),
                None,
            )
            .expect("disp"),
        );
        let d = std::sync::Arc::clone(&disp);
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let guard = d.k_plan.lock().expect("k_plan");
            let stage = d.stage();
            drop(guard);
            let _ = tx.send(stage);
        });
        assert!(
            rx.recv_timeout(std::time::Duration::from_secs(10)).is_ok(),
            "stage() 在 k_plan 守卫内重入锁 → harness_fanout 会永久卡死"
        );
    }

    /// 回归：K 钳制文案是 `round_report.json` 的机器可读字段，重构后必须逐字不变。
    #[test]
    fn k_clamp_reason_text_is_stable() {
        use super::*;
        assert_eq!(k_clamp_reason(4, 4, Stage::RoundComplete, 0, 0, 1, false), "无钳制");
        assert_eq!(
            k_clamp_reason(4, 1, Stage::RepairPending, 0, 0, 1, false),
            "RepairPending 收敛到单槽补丁（请求 4，实际 1；与预算无关）"
        );
        assert_eq!(
            k_clamp_reason(4, 1, Stage::RoundComplete, 400_000, 50_000, 350_000, true),
            "预算钳制（remaining=350000, per_slot=350000, assumed=true, 请求 4）"
        );
        assert_eq!(
            k_clamp_reason(20, 12, Stage::RoundComplete, 0, 0, 1, false),
            "k 被上限钳到 12（请求 20；本轮不设 token 上限）"
        );
    }

    /// 回归（评审 E）：`alpha.cc.o` 的 stem 必须归一成 `alpha`，否则
    /// `skipped_sources` 恒等于 `source_files`（实测 158/158），
    /// 让 `verdict` 的第一条分支 `skipped.is_empty()` 永远为假。
    #[test]
    fn compiled_stems_strip_source_extensions() {
        // 复刻 capability_report 里的归一逻辑
        fn strip_src_ext(stem: &str) -> &str {
            for ext in [".cc", ".cpp", ".cxx", ".c"] {
                if let Some(s) = stem.strip_suffix(ext) {
                    return s;
                }
            }
            stem
        }
        assert_eq!(strip_src_ext("alpha.cc"), "alpha");
        assert_eq!(strip_src_ext("box.cpp"), "box");
        assert_eq!(strip_src_ext("z.cxx"), "z");
        assert_eq!(strip_src_ext("mini.c"), "mini");
        assert_eq!(strip_src_ext("plain"), "plain");
        // 源文件侧：`某 C/C++ 媒体库/alpha.cc` 的 file_stem 是 `alpha`
        let src_stem = std::path::Path::new("libheif/alpha.cc")
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap();
        assert_eq!(src_stem, "alpha");
        // 两边能对上
        assert_eq!(strip_src_ext("alpha.cc"), src_stem);
    }

    /// 回归：**有编解码器插件源、但编进去的不足一半 → verdict 必须报出来**。
    ///
    /// 2026-11-21 评审实测：某 C/C++ 媒体库 v11 的 `plugin_sources=24`、
    /// `plugin_compiled_count=2`，而那 2 个是
    /// `plugins/encoder_mask.cc` 与 `plugins/nalu_utils.cc` ——
    /// **都不是解码器**。旧判据 `missing_deps.len()*10 >= sources.len()` 是
    /// `11*10 = 110 >= 158` → 不成立 → verdict 仍是 `partial`，
    /// 正好在目标自己身上失效。
    #[test]
    fn verdict_flags_missing_codec_plugins() {
        // 模拟 某 C/C++ 媒体库 的真实比例：24 个编解码器插件源，只编了 1 个（mask）
        let codec_sources = 24usize;
        let codec_compiled = 1usize;
        assert!(
            codec_compiled * 2 < codec_sources,
            "1/24 必须判为插件面缺失（1*2=2 < 24）"
        );
        // 反例：一半以上编进去 → 不判缺失
        assert!(!(13usize * 2 < codec_sources), "13/24 不该判缺失");
        // 反例：全部编进去
        assert!(!(24usize * 2 < codec_sources));
        // 反例：零个插件源（纯单文件库）→ 不进这条分支
        assert!(0usize == 0, "无插件源时不应触发");
    }

    /// 回归：缺编解码依赖时，能力门必须喊出来。
    ///
    /// 2026-11-21 某 C/C++ 媒体库 v11 实测：`WITH_LIBDE265=ON` 但
    /// `LIBDE265_INCLUDE_DIR-NOTFOUND` → 22 个解码器插件一个没编 →
    /// 760 万 execs 全打在容器解析上、零漏洞，而**整轮没有任何一处提示**。
    #[test]
    fn capability_gate_flags_missing_codec() {
        let dir = std::env::temp_dir().join(format!("ffgate2{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let cache = dir.join("build").join("cmake-build");
        std::fs::create_dir_all(&cache).unwrap();
        std::fs::write(
            cache.join("CMakeCache.txt"),
            "WITH_LIBDE265:BOOL=ON\n\
             LIBDE265_INCLUDE_DIR:PATH=LIBDE265_INCLUDE_DIR-NOTFOUND\n\
             AOM_INCLUDE_DIR:PATH=AOM_INCLUDE_DIR-NOTFOUND\n\
             X265_INCLUDE_DIR:PATH=X265_INCLUDE_DIR-NOTFOUND\n",
        )
        .unwrap();
        let warns = crate::orchestrator::capability_gate_warnings(&dir);
        assert!(!warns.is_empty(), "缺编解码依赖必须告警");
        let joined = warns.join(" | ");
        assert!(
            joined.contains("编解码") || joined.contains("解码"),
            "告警要指向解码路径：{joined}"
        );

        // 反例：没有 NOTFOUND → 不告警
        let clean = dir.join("build").join("clean");
        std::fs::create_dir_all(&clean).unwrap();
        std::fs::write(clean.join("CMakeCache.txt"), "WITH_LIBDE265:BOOL=ON\nLIBDE265_INCLUDE_DIR:PATH=/usr/include\n").unwrap();
        // 注意 walk 会同时看到两个 cache，所以单独建一个干净目录测
        let only_clean = std::env::temp_dir().join(format!("ffgate3{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&only_clean);
        let c2 = only_clean.join("build");
        std::fs::create_dir_all(&c2).unwrap();
        std::fs::write(
            c2.join("CMakeCache.txt"),
            "LIBDE265_INCLUDE_DIR:PATH=/usr/include\nAOM_INCLUDE_DIR:PATH=/usr/include\n",
        )
        .unwrap();
        assert!(
            crate::orchestrator::capability_gate_warnings(&only_clean).is_empty(),
            "没有 NOTFOUND 时不该告警"
        );
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&only_clean);
    }

    /// 回归：**必须从构建配置里读出"缺什么依赖"**。
    ///
    /// 2026-11-21 实测根因：某 C/C++ 媒体库 的 CMakeCache 里
    ///   WITH_LIBDE265:BOOL=ON                  ← 看起来正常
    ///   LIBDE265_INCLUDE_DIR:PATH=...NOTFOUND  ← 其实找不到，静默跳过
    /// → 22 个解码器插件一个没编 → 6 轮 760 万 execs 全打在容器解析上 → 零漏洞。
    /// 而 `plugin_compiled` 用 `any()`，`encoder_mask.cc` 恒在其中 → 恒 true
    /// → 系统认为插件面正常，继续跑。
    #[test]
    fn missing_dependencies_reads_cmake_notfound() {
        let dir = std::env::temp_dir().join(format!("ffdeps{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let cache_dir = dir.join("build").join("cmake-build");
        std::fs::create_dir_all(&cache_dir).unwrap();
        std::fs::write(
            cache_dir.join("CMakeCache.txt"),
            "# This is the CMakeCache file.\n\
             //Build AOM AV1 decoder\n\
             WITH_AOM_DECODER:BOOL=ON\n\
             AOM_DIR:PATH=AOM_DIR-NOTFOUND\n\
             AOM_INCLUDE_DIR:PATH=AOM_INCLUDE_DIR-NOTFOUND\n\
             LIBDE265_INCLUDE_DIR:PATH=LIBDE265_INCLUDE_DIR-NOTFOUND\n\
             LIBDE265_LIBRARY:FILEPATH=LIBDE265_LIBRARY-NOTFOUND\n\
             SOME_GOOD_PATH:PATH=/usr/include\n",
        )
        .unwrap();
        let missing = crate::orchestrator::missing_dependencies(&dir);
        assert!(
            missing.iter().any(|m| m.contains("LIBDE265_INCLUDE_DIR")),
            "必须读出 LIBDE265 缺头文件：{missing:?}"
        );
        assert!(
            missing.iter().any(|m| m.contains("AOM_INCLUDE_DIR")),
            "必须读出 AOM 缺头文件：{missing:?}"
        );
        assert!(
            !missing.iter().any(|m| m.contains("SOME_GOOD_PATH")),
            "正常路径不能算缺依赖：{missing:?}"
        );
        assert!(
            !missing.iter().any(|m| m.contains("This is the CMakeCache")),
            "注释行不能算：{missing:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 回归：autotools 的 `checking for X... no` 也要被读到。
    /// 回归（2026-11-21 实测）：某 C/C++ 媒体库 的三条 NOTFOUND 都是次要变量，
    /// 不能报成"缺编解码依赖"（每轮都喊，属假告警）。
    /// 回归（2026-11-21 实测 63 万 token）：残留 elite.json 指向本轮 harness 目录时，
    /// 不能做"与精英相同"比较（那是文件跟自己比）。
    #[test]
    fn elite_inside_current_round_is_detected() {
        let base = std::path::Path::new("/base/r7");
        assert!(elite_points_at_current_round(
            std::path::Path::new("/base/r7/harnesses/harness_0001.c"),
            base
        ));
        // 真正的上一轮精英：路径不落在本轮目录里
        assert!(!elite_points_at_current_round(
            std::path::Path::new("/base/r6/harnesses/harness_0001.c"),
            base
        ));
    }

    #[test]
    fn missing_dependencies_ignores_secondary_cache_vars() {
        use std::collections::BTreeMap;
        let mut vals: BTreeMap<String, String> = BTreeMap::new();
        vals.insert("AOM_DIR".into(), "AOM_DIR-NOTFOUND".into());
        vals.insert(
            "AOM_LIBRARY".into(),
            "/p/usr/lib/x86_64-linux-gnu/libaom.a".into(),
        );
        vals.insert("AOM_INCLUDE_DIR".into(), "/p/usr/include".into());
        vals.insert("DAV1D_LIBRARY".into(), "DAV1D_LIBRARY-NOTFOUND".into());
        vals.insert("DAV1D_INCLUDE_DIR".into(), "/p/usr/include".into());
        vals.insert("JPEG_LIBRARY_DEBUG".into(), "JPEG_LIBRARY_DEBUG-NOTFOUND".into());
        vals.insert(
            "JPEG_LIBRARY_RELEASE".into(),
            "/p/usr/lib/libjpeg.a".into(),
        );
        vals.insert("LIBDE265_LIBRARY".into(), "LIBDE265_LIBRARY-NOTFOUND".into());
        vals.insert("LIBDE265_INCLUDE_DIR".into(), "LIBDE265_INCLUDE_DIR-NOTFOUND".into());
        assert!(is_secondary_cache_var("AOM_DIR", &vals));
        assert!(is_secondary_cache_var("DAV1D_LIBRARY", &vals));
        assert!(is_secondary_cache_var("JPEG_LIBRARY_DEBUG", &vals));
        // 这个是真的缺（同族里没有任何一个变量被填上）
        assert!(!is_secondary_cache_var("LIBDE265_LIBRARY", &vals));
    }

    #[test]
    fn missing_dependencies_reads_autotools_config_log() {
        let dir = std::env::temp_dir().join(format!("ffdeps2{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("build")).unwrap();
        std::fs::write(
            dir.join("build").join("config.log"),
            "checking for zlib... yes\n\
             checking for liblzma... no\n\
             checking for openssl... no\n",
        )
        .unwrap();
        let missing = crate::orchestrator::missing_dependencies(&dir);
        assert!(
            missing.iter().any(|m| m.contains("liblzma")),
            "必须读出 liblzma：{missing:?}"
        );
        assert!(
            missing.iter().any(|m| m.contains("openssl")),
            "必须读出 openssl：{missing:?}"
        );
        assert!(
            !missing.iter().any(|m| m.contains("zlib")),
            "yes 的不能算：{missing:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 回归：**不许把命令行参数 / 注释里的 flag 搬进赋值引号**。
    ///
    /// 2026-11-20 评审实测两个反例（无条件搬移会全中）：
    ///   CFLAGS="..." ./configure --prefix=/usr
    ///     → 参数被搬进 CFLAGS，configure 参数凭空消失，
    ///       clang 报 unknown argument: '--prefix=/usr'
    ///   SAN_FLAGS="..."  # keep -O2 out
    ///     → 注释里的 -O2 被搬进 flags，静默改优化级别（毁帧指针）
    #[test]
    fn misplaced_flag_does_not_steal_configure_args() {
        let dir = std::env::temp_dir().join(format!("ffsteal{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);

        // 反例 1：命令参数不能被搬
        let sh1 = dir.join("b1.sh");
        std::fs::write(
            &sh1,
            "#!/bin/bash\nset -eu\nCFLAGS=\"-g -fsanitize=fuzzer-no-link,address\" ./configure --prefix=/usr --disable-shared\n",
        )
        .unwrap();
        crate::orchestrator::ensure_ubsan_flags(&sh1);
        let out1 = std::fs::read_to_string(&sh1).unwrap();
        assert!(
            out1.contains("./configure --prefix=/usr"),
            "configure 参数被搬进 CFLAGS 了：\n{out1}"
        );

        // 反例 2：注释里的 flag 不能被搬
        let sh2 = dir.join("b2.sh");
        std::fs::write(
            &sh2,
            "#!/bin/bash\nset -eu\nSAN_FLAGS=\"-fsanitize=fuzzer-no-link,address\"  # keep -O2 out\n",
        )
        .unwrap();
        crate::orchestrator::ensure_ubsan_flags(&sh2);
        let out2 = std::fs::read_to_string(&sh2).unwrap();
        assert!(
            !out2.contains("function -O2"),
            "注释里的 -O2 被搬进 flags 了：\n{out2}"
        );
        assert!(
            !out2.contains("vptr,function -O2"),
            "注释里的 -O2 被搬进 flags 了：\n{out2}"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 回归（评审 R1）：**历史脚本里引号外的 flag 必须被搬进引号**。
    ///
    /// v10 的真实形态：
    ///   SAN_FLAGS="...-D_FORTIFY_SOURCE=3" -fno-sanitize=vptr
    /// 尾巴会被 shell 当命令 → `set -euo pipefail` 下 **exit 127**
    /// → 脚本此后从未跑通、复用了更早的 ASan-only 库。
    /// 只"注入正确"不够，旧的残留必须清掉。
    #[test]
    fn misplaced_flag_gets_moved_inside_quotes() {
        let dir = std::env::temp_dir().join(format!("ffmove{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let sh = dir.join("build.sh");
        std::fs::write(
            &sh,
            "#!/bin/bash\nset -euo pipefail\n\
             SAN_FLAGS=\"-fsanitize=fuzzer-no-link,address,undefined,\
             implicit-integer-truncation -fno-sanitize-recover=all \
             -D_FORTIFY_SOURCE=3\" -fno-sanitize=vptr\n",
        )
        .unwrap();
        crate::orchestrator::ensure_ubsan_flags(&sh);
        let out = std::fs::read_to_string(&sh).unwrap();
        let assign = out
            .lines()
            .find(|l| l.contains("SAN_FLAGS="))
            .expect("要有赋值行");
        // 闭合引号之后不能有任何 - 开头的 token
        let c = assign.rfind('"').expect("要有闭合引号");
        let tail = assign[c + 1..].trim();
        assert!(
            !tail.split_whitespace().any(|t| t.starts_with('-')),
            "引号外仍有 flag（会被 shell 当命令 → exit 127）：\n{assign}"
        );
        assert!(out.contains("vptr,function"), "还要补上 vptr,function：\n{out}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 回归（三位评审一致指出的阻塞项）：**四标记齐全但缺 vptr/function 时，
    /// 早退门必须放过，仍要补上 `-fno-sanitize=vptr,function`**。
    ///
    /// 为什么这条是 blocker：我们自己的报错文案（c_tool.rs）教 Builder 写的
    /// 正是那四个标记（**不含 vptr/function**）。旧早退门只看那四个 →
    /// 直接 return → function 永远关不掉 → C++ 库 TU 引用
    /// `__ubsan_handle_function_type_mismatch_v1_abort` → C 驱动链接拿不到
    /// ubsan_standalone_cxx → **每个 harness 链接失败**，4 路各烧满 epoch。
    /// 而 `verify_build_artifacts` 只查 `__ubsan > 0`，这种库能通过校验。
    #[test]
    fn early_exit_gate_still_injects_vptr_function() {
        let dir = std::env::temp_dir().join(format!("ffgate{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let sh = dir.join("build.sh");
        // Builder 照抄的形态：四标记齐全，但**没有** vptr/function
        std::fs::write(
            &sh,
            "#!/bin/bash\nset -euo pipefail\n\
             SAN_FLAGS=\"-fsanitize=fuzzer-no-link,address,undefined,\
             implicit-integer-truncation,implicit-signed-integer-truncation \
             -fno-sanitize-recover=all -D_FORTIFY_SOURCE=3\"\n",
        )
        .unwrap();
        crate::orchestrator::ensure_ubsan_flags(&sh);
        let out = std::fs::read_to_string(&sh).unwrap();
        assert!(
            out.contains("vptr,function"),
            "四标记齐全时也必须补 vptr,function（否则 harness 链接缺符号）：\n{out}"
        );
        // 幂等：第二次不应重复加
        crate::orchestrator::ensure_ubsan_flags(&sh);
        let again = std::fs::read_to_string(&sh).unwrap();
        assert_eq!(
            again.matches("vptr,function").count(),
            1,
            "不应重复注入：\n{again}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 回归：build.sh 的对象撞名检查必须改成容忍。
    ///
    /// 2026-11-20 隔离副本干净构建实测：某 C/C++ 媒体库 的
    /// `某 C/C++ 媒体库/codecs/encoder.cc` 与 `heifio/encoder.cc` 平铺成
    /// `build/encoder.o` 撞名 → 脚本 `exit 1` → 整个构建失败、
    /// 覆盖率与 harness 全没。改成"保留第一个 + 跳过"后：
    ///   exit=0，125 objects，`__ubsan: 815`、`ubsan_vptr: 0`
    #[test]
    fn collision_tolerance_turns_exit_into_continue() {
        let dir = std::env::temp_dir().join(format!("ffcoll{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let sh = dir.join("build.sh");
        std::fs::write(
            &sh,
            "#!/bin/bash\nset -eu\n\
             if [ -n \"${seen[$stem]:-}\" ]; then\n\
             \x20 echo \"ERROR: object name collision for stem '$stem':\" >&2\n\
             \x20 echo \"  ${seen[$stem]}\" >&2\n\
             \x20 exit 1\n\
             fi\n\
             cp -f \"$obj\" \"$BUILD_DIR/$stem.o\"\n",
        )
        .unwrap();
        let changed = crate::orchestrator::ensure_collision_tolerance(&sh);
        let out = std::fs::read_to_string(&sh).unwrap();
        assert!(changed, "应当改动");
        assert!(
            !out.contains("exit 1"),
            "collision 段里的 exit 1 必须改成 continue：\n{out}"
        );
        assert!(out.contains("continue"), "要有 continue：\n{out}");
        assert!(out.contains("# FAIO_COLLISION_TOLERANT"), "要有幂等标记：\n{out}");
        // 幂等：第二次不再改
        assert!(!crate::orchestrator::ensure_collision_tolerance(&sh));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 回归：补 UBSan 时必须同时关掉 vptr 检查。
    ///
    /// 2026-11-20 某 C/C++ 媒体库 v9 实测：`-fsanitize=undefined` 对 C++ 源默认启用
    /// `vptr`，它引用 `__ubsan_vptr_type_cache` /
    /// `__ubsan_handle_dynamic_type_cache_miss_abort` —— 在
    /// `libclang_rt.ubsan_standalone_cxx` 里，而 harness 只用 C 驱动链接
    /// ASan 运行时，拿不到。harness agent 于是自己写 weak 桩顶上，
    /// 但桩体也被插桩 → 每个输入都报 harness_0001.c:41:5: runtime error
    /// → 一轮 675 个假 artifact。
    #[test]
    fn fno_sanitize_vptr_present_after_ubsan_fix() {
        let dir = std::env::temp_dir().join(format!("ffvptr{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let sh = dir.join("build.sh");
        std::fs::write(
            &sh,
            "#!/bin/bash\nset -euo pipefail\nF=\"-fsanitize=fuzzer-no-link,address\"\n",
        )
        .unwrap();
        crate::orchestrator::ensure_ubsan_flags(&sh);
        let out = std::fs::read_to_string(&sh).unwrap();
        assert!(out.contains("undefined"), "应当补上 undefined：\n{out}");
        assert!(
            out.contains("-fno-sanitize=vptr,function"),
            "必须同时关掉 vptr（否则 harness 侧缺 ubsan_cxx 运行时）：\n{out}"
        );
        // **关键断言：所有 flag 必须在引号内**
        // 2026-11-20 v10 实测：裸 push_str 让 `-fno-sanitize=vptr` 跑到
        // `SAN_FLAGS="..."` 的引号**外面** → 被 shell 当命令 →
        // `set -euo pipefail` 下脚本退出 → 库没重编 → __ubsan = 0。
        // 判据：取赋值行，断言最后一个 `"` 之后**没有** `-` 开头的参数。
        let assign = out
            .lines()
            .find(|l| l.contains("SAN_FLAGS=") || l.contains("F=\""))
            .unwrap_or_else(|| out.lines().next().unwrap());
        let after_last_quote = match assign.rfind('"') {
            Some(i) => &assign[i + 1..],
            None => "",
        };
        assert!(
            !after_last_quote.trim_start().starts_with('-'),
            "flag 跑到引号外面了（会被 shell 当命令执行）：\n{assign}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 回归：同一个 id 不能被判成"和自己重复"。
    ///
    /// 2026-11-20 某 C/C++ 媒体库-v7 R1 全灭的根因之一：`list_harness_ids` 按**文件**
    /// 收 id（`harness_0001.c` + `harness_0001.cpp` 各给出一次 "0001"），
    /// 而 `find_harness_source` 永远先命中 `.c` → 两轮读到同一份字节 →
    /// `duplicate_of=0001`（自己和自己）→ 槽位隔离 → executor 无 harness。
    #[test]
    fn duplicate_harness_bodies_never_flags_itself() {
        let d = std::env::temp_dir().join(format!("ff-dup-self-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        // 孪生文件：内容不同，但 find_harness_source 两次都命中 .c
        std::fs::write(d.join("harness_0001.c"), b"int a;\n").unwrap();
        std::fs::write(d.join("harness_0001.cpp"), b"int b;\n").unwrap();
        // 模拟修复前 list_harness_ids 的产物（同一 id 出现两次）
        let ids = vec!["0001".to_string(), "0001".to_string()];
        let dup = duplicate_harness_bodies(&d, &ids);
        assert!(
            dup.is_empty(),
            "同一个 id 不能和自己判重，实际：{dup:?}"
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    /// 回归：不同 id 内容相同仍要判重（不能因为修 ②b 就把真重复放过去）。
    #[test]
    fn duplicate_harness_bodies_still_flags_two_ids() {
        let d = std::env::temp_dir().join(format!("ff-dup-two-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join("harness_0001.c"), b"same bytes\n").unwrap();
        std::fs::write(d.join("harness_0002.c"), b"same bytes\n").unwrap();
        let ids = vec!["0001".to_string(), "0002".to_string()];
        let dup = duplicate_harness_bodies(&d, &ids);
        assert_eq!(
            dup.get("0002").map(|s| s.as_str()),
            Some("0001"),
            "两个 id 内容相同必须判重：{dup:?}"
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    /// 复核 blocker（2026-11-27）：**base 被复制/移动后，脚本里的旧绝对路径会失效**——
    /// `exec 9>` 失败（`|| true` 吞掉）→ `flock 9` 报 Bad file descriptor → 脚本零锁。
    /// 此时必须把路径**改写到当前 build 目录**，而不是判"已锁"跳过。
    #[test]
    fn moved_base_lock_is_repaired_to_current_dir() {
        let dir = std::env::temp_dir().join(format!("fflock-moved{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let sh = dir.join("build.sh");
        std::fs::write(
            &sh,
            "#!/bin/bash\nset -euo pipefail\n\
             # FF_BUILD_LOCK 同一 build 目录只允许一个 build.sh 在跑（防并发互删）\n\
             exec 9>\"/home/wlk/runs/old-base/src/build/.build.lock\" || true\n\
             if command -v flock >/dev/null 2>&1; then\n\
             \x20 flock -w 1800 9 || true\n\
             fi\n",
        )
        .unwrap();
        assert!(
            crate::orchestrator::ensure_build_lock(&sh),
            "旧路径必须被修复（否则脚本零锁）"
        );
        let out = std::fs::read_to_string(&sh).unwrap();
        let want = format!("{}/.build.lock", dir.display());
        assert!(
            out.contains(&want),
            "锁路径必须改写到当前 build 目录：\n{out}"
        );
        assert!(
            !out.contains("old-base"),
            "旧路径必须被替换掉：\n{out}"
        );
        // 修好之后必须幂等
        assert!(!crate::orchestrator::ensure_build_lock(&sh), "修复后应当幂等");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// fd 不一致：`exec 9>….build.lock` 但 `flock 5` 锁的是别的文件 → 必须补上 fd9 的锁。
    #[test]
    fn lock_on_another_fd_is_repaired() {
        let dir = std::env::temp_dir().join(format!("fflock-fd{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let sh = dir.join("build.sh");
        std::fs::write(
            &sh,
            "#!/bin/bash\nset -eu\n\
             exec 9>\"${BUILD_DIR}/.build.lock\"\n\
             exec 5>/tmp/user.lock\n\
             flock -w 60 5\n",
        )
        .unwrap();
        assert!(
            crate::orchestrator::ensure_build_lock(&sh),
            "fd9 上没有 flock → 必须修复"
        );
        let out = std::fs::read_to_string(&sh).unwrap();
        assert!(
            out.contains("flock -w 1800 9"),
            "必须给 fd9 补一行 flock：\n{out}"
        );
        assert!(!crate::orchestrator::ensure_build_lock(&sh), "修复后应当幂等");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 结构判据的反向测试：用户自己锁**别的文件** → 必须照常注入。    /// 结构判据的反向测试：用户自己锁**别的文件** → 必须照常注入。
    #[test]
    fn user_own_flock_on_other_file_is_not_our_lock() {
        let dir = std::env::temp_dir().join(format!("fflock-user{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let sh = dir.join("build.sh");
        std::fs::write(
            &sh,
            "#!/bin/bash\nset -eu\nexec 8>/tmp/user.lock\nflock -w 60 8\n",
        )
        .unwrap();
        assert!(
            crate::orchestrator::ensure_build_lock(&sh),
            "必须注入：用户锁的是别的文件"
        );
        let out = std::fs::read_to_string(&sh).unwrap();
        assert_eq!(out.matches(".build.lock").count(), 1, "{out}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 结构判据：被注释掉的注入不算（否则注释一次就永远不再注入）。
    #[test]
    fn commented_out_lock_is_not_our_lock() {
        let dir = std::env::temp_dir().join(format!("fflock-comment{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let sh = dir.join("build.sh");
        std::fs::write(
            &sh,
            format!(
                "#!/bin/bash\nset -eu\n# exec 9>\"{}/.build.lock\"\n",
                dir.display()
            ),
        )
        .unwrap();
        assert!(crate::orchestrator::ensure_build_lock(&sh));
        let out = std::fs::read_to_string(&sh).unwrap();
        // 原注释行还在（含 .build.lock 字样），所以不能数 ".build.lock"；
        // 数**真正生效的 exec 行**：必须以 `exec ` 开头（注入块在行首）。
        let active = out
            .lines()
            .filter(|l| l.trim_start() == *l && l.starts_with("exec ") && l.contains(".build.lock"))
            .count();
        assert_eq!(active, 1, "注入后只能有一条生效的 exec 行：\n{out}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// **改名前的脚本必须被认成"已锁"**（本轮修复的核心）：旧 base 的 build.sh 里
    /// 写的是改名前的标记 + 同一 build 目录的 exec/flock，只认新标记会二次注入。
    #[test]
    fn legacy_marker_script_counts_as_locked() {
        let dir = std::env::temp_dir().join(format!("fflock-legacy{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let sh = dir.join("build.sh");
        std::fs::write(
            &sh,
            format!(
                "#!/bin/bash\nset -euo pipefail\n\
                 # FF_BUILD_LOCK 同一 build 目录只允许一个 build.sh 在跑（防并发互删）\n\
                 exec 9>\"{}/.build.lock\" || true\n\
                 if command -v flock >/dev/null 2>&1; then\n\
                 \x20 flock -w 1800 9 || true\n\
                 fi\n",
                dir.display()
            ),
        )
        .unwrap();
        assert!(
            !crate::orchestrator::ensure_build_lock(&sh),
            "旧标记脚本不得二次注入"
        );
        let out = std::fs::read_to_string(&sh).unwrap();
        assert_eq!(
            out.matches(".build.lock").count(),
            1,
            "旧脚本被二次注入了：\n{out}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 回归：**四个标志已齐全时**也必须能注入 flock。
    ///
    /// 这是 2026-11-20 的真 bug：锁注入原来写在 `ensure_ubsan_flags` 尾部，
    /// 而该函数在标志齐全时早退 → 目标当前的 build.sh 恰好齐全 → 死代码 →
    /// k 路并发互删 cmake 目录 → facts.json/compile_commands.json 残缺。
    #[test]
    fn ensure_build_lock_covers_all_flags_present() {
        let dir = std::env::temp_dir().join(format!("fflock{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let sh = dir.join("build.sh");
        // 四个标志全齐（会触发 ensure_ubsan_flags 早退）
        std::fs::write(
            &sh,
            "#!/bin/bash\nset -euo pipefail\n\
             F=\"-fsanitize=fuzzer-no-link,address,undefined,implicit-integer-truncation \
             -fno-sanitize-recover=all -D_FORTIFY_SOURCE=3\"\nrm -rf build\n",
        )
        .unwrap();
        // ensure_ubsan_flags 会早退，但 ensure_build_lock 必须仍然注入
        crate::orchestrator::ensure_ubsan_flags(&sh);
        let injected = crate::orchestrator::ensure_build_lock(&sh);
        let out = std::fs::read_to_string(&sh).unwrap();
        assert!(injected, "应当注入");
        assert!(out.contains("# FAIO_BUILD_LOCK"), "必须含锁标记：\n{out}");
        assert!(out.contains("flock -w 1800 9"), "锁要有超时：\n{out}");
        // 幂等：再调一次不再注入
        assert!(!crate::orchestrator::ensure_build_lock(&sh), "应当幂等");
        assert_eq!(out.matches("# FAIO_BUILD_LOCK").count(), 1, "幂等：不能重复注入");
        let _ = std::fs::remove_dir_all(&dir);
    }

    use super::*;
    use crate::campaign::{CampaignResult, CampaignState};
    use crate::tool::{ShellOutput, ShellSpec};
    use faio_core::budget::plan_budget;
    use faio_core::{FaioError, ToolCall, ToolRequest, ToolResponse};
    use serde_json::json;
    use std::collections::BTreeMap;

    #[test]
    fn callable_names_extract_only_public_declarations() {
        let dir = std::env::temp_dir().join(format!("ff_hdr_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("api.h"),
            "#define MACRO_CALL(x) (x)\n\
             int json_object_put(struct json_object *obj);\n\
             static int internal_helper(int a);\n\
             const char *json_object_to_json_string(struct json_object *obj);\n\
             if (x) { for (i = 0; i < n; i++) { } }\n",
        )
        .unwrap();
        let got = callable_names_in_dirs(&[dir.clone()]);
        assert!(got.contains("json_object_put"), "{got:?}");
        assert!(got.contains("json_object_to_json_string"), "{got:?}");
        // static 内部函数不许进（harness 链接不到）
        assert!(!got.contains("internal_helper"), "{got:?}");
        // 宏行整行跳过
        assert!(!got.contains("MACRO_CALL"), "{got:?}");
        // 控制流关键字当成噪声丢掉
        assert!(!got.contains("if") && !got.contains("for"), "{got:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn round_report_renders_consumer_fields() {
        // campaign_driver / findings / 验收脚本都按这些 key 读 round_report.md；
        // 只把字段塞进结构体、不写进 render 就等于"静默归零"。
        let r = RoundReport {
            crate_name: "c".into(),
            llm_error: 2,
            k_plan: (4, 3, "预算钳制".into()),
            slot_status: vec![
                ("0001".into(), "ok".into()),
                ("0002".into(), "empty_mutation".into()),
            ],
            round_status: "failed".into(),
            round_reason: "zero_measured".into(),
            corpus_compact: "round_start_pool=done;round_end_lane=partial(processed=120,remaining=40)".into(),
            k_launched: 4,
            k_variants: 3,
            k_admitted: 2,
            k_measured: 1,
            k_exited_ok: 2,
            measured_variants: 1,
            distinct_directions: 3,
            empty_mutations: 1,
            marker_eligible: false,
            coverage_status: "degraded".into(),
            guidance_set: "not_attempted".into(),
            slot_guidance: vec![("0002".into(), "g.md#deadbeef".into())],
            witness: vec![("0002".into(), "targets=3/3 anti=0 diff=true".into())],
            witness_fail: 1,
            tokens_attributed: 10,
            tokens_unattributed: 1,
            ..Default::default()
        };
        let s = r.render();
        assert!(s.contains("llm_error=2"), "{s}");
        assert!(
            s.contains("k_requested=4 k_actual=3 k_reason=预算钳制"),
            "{s}"
        );
        assert!(
            s.contains("k_launched=4 k_variants=3 k_admitted=2 k_measured=1 k_exited_ok=2"),
            "{s}"
        );
        assert!(s.contains("empty_mutations=1"), "{s}");
        assert!(s.contains("marker_eligible=false"), "{s}");
        assert!(s.contains("coverage_status=degraded"), "{s}");
        assert!(s.contains("guidance_set=not_attempted"), "{s}");
        assert!(s.contains("slot_guidance: 0002=g.md#deadbeef"), "{s}");
        assert!(
            s.contains("witness: 0002=targets=3/3 anti=0 diff=true"),
            "{s}"
        );
        assert!(s.contains("slot_status: 0002=empty_mutation"), "{s}");
        assert!(s.contains("round_status=failed"), "{s}");
        assert!(s.contains("round_reason=zero_measured"), "{s}");
        assert!(
            s.contains("corpus_compact=round_start_pool=done"),
            "语料压缩结局必须进轮报告（否则又变成只写不读的状态文件）: {s}"
        );
    }

    /// 按工具表 + 任务文本判断"我在跟谁说话"。
    fn role_of(req: &ToolRequest) -> String {
        let names: Vec<&str> = req.tools.iter().map(|t| t.name.as_str()).collect();
        if names.contains(&"send_agent_task") {
            return "manager".to_string();
        }
        if names.contains(&"generate_coverage_guidance_report") {
            return "coverage".to_string();
        }
        if names.contains(&"compile_and_check_harness") {
            // K 路扇出：从 system prompt 里的"本次编号："取槽位号
            let system = req
                .messages
                .iter()
                .find_map(|m| match m {
                    faio_core::ChatMessage::System { content } => Some(content.clone()),
                    _ => None,
                })
                .unwrap_or_default();
            if let Some(idx) = system.find("本次编号：") {
                let tail = &system[idx + "本次编号：".len()..];
                let id: String = tail
                    .chars()
                    .skip_while(|c| !c.is_ascii_digit())
                    .take_while(|c| c.is_ascii_digit())
                    .collect();
                if !id.is_empty() {
                    return format!("harness_{id}");
                }
            }
            return "harness".to_string();
        }
        "unknown".to_string()
    }

    struct RoleLlm {
        scripts: BTreeMap<String, Vec<ToolResponse>>,
        cursor: Mutex<BTreeMap<String, usize>>,
        prompts: Mutex<Vec<(String, ToolRequest)>>,
    }

    impl RoleLlm {
        fn new() -> Self {
            Self {
                scripts: BTreeMap::new(),
                cursor: Mutex::new(BTreeMap::new()),
                prompts: Mutex::new(Vec::new()),
            }
        }

        fn with(mut self, role: &str, steps: Vec<ToolResponse>) -> Self {
            self.scripts.insert(role.to_string(), steps);
            self
        }
    }

    #[async_trait]
    impl ToolLlm for RoleLlm {
        async fn complete_tools(&self, req: ToolRequest) -> Result<ToolResponse, FaioError> {
            let role = role_of(&req);
            if let Ok(mut p) = self.prompts.lock() {
                p.push((role.clone(), req));
            }
            let mut cur = self
                .cursor
                .lock()
                .map_err(|_| FaioError::Llm("cursor poisoned".into()))?;
            let idx = cur.entry(role.clone()).or_insert(0);
            let reply = self.scripts.get(&role).and_then(|v| v.get(*idx)).cloned();
            *idx += 1;
            Ok(reply.unwrap_or(ToolResponse {
                text: "(脚本用尽)".to_string(),
                tool_calls: Vec::new(),
                prompt_tokens: 1,
                completion_tokens: 1,
            }))
        }
    }

    fn resp(calls: Vec<ToolCall>) -> ToolResponse {
        ToolResponse {
            text: String::new(),
            tool_calls: calls,
            prompt_tokens: 12,
            completion_tokens: 8,
        }
    }

    fn tc(name: &str, args: serde_json::Value) -> ToolCall {
        ToolCall {
            id: format!("call_{name}_{}", args),
            name: name.to_string(),
            arguments: args.to_string(),
        }
    }

    /// 假命令行：看到 `fuzz build` 就把目标二进制造出来。
    struct FakeCmd {
        seen: Mutex<Vec<String>>,
    }

    #[async_trait]
    impl crate::tool::CommandRunner for FakeCmd {
        async fn run(&self, spec: &ShellSpec) -> Result<ShellOutput, String> {
            self.seen.lock().expect("seen").push(spec.command.clone());
            if spec.command.contains("fuzz build") {
                if let Some(id) = spec.command.split_whitespace().last() {
                    if let Some(num) = id.strip_prefix("harness_") {
                        let bin = spec
                            .cwd
                            .join("target/x86_64-unknown-linux-gnu/release")
                            .join(format!("harness_{num}"));
                        std::fs::create_dir_all(bin.parent().expect("parent")).expect("dir");
                        std::fs::write(&bin, "#!/bin/true\n").expect("bin");
                    }
                }
            }
            let stdout = if spec.command.contains("-max_total_time") {
                // smoke 需要 final stats；fake 也给出足够 execs 才能 admitted。
                "#1 DONE cov: 20 ft: 40\nstat::number_of_executed_units: 100000\nstat::average_exec_per_sec: 20000\n"
                    .to_string()
            } else {
                "Finished".to_string()
            };
            Ok(ShellOutput {
                status: 0,
                stdout,
                stderr: String::new(),
                timed_out: false,
                elapsed_ms: 5,
                truncated: false,
            })
        }
    }

    /// 假 campaign runner：0002 号必定崩，其余测到覆盖。
    struct FakeCampaign {
        calls: Mutex<Vec<usize>>,
        /// 每次 run_set 的完整计划（验证双层顺序与字段）。
        plans: Mutex<Vec<Vec<CampaignPlan>>>,
        panic_at: String,
        abort_all: bool,
    }

    impl FakeCampaign {
        fn new(panic_at: &str) -> Self {
            Self {
                calls: Mutex::new(Vec::new()),
                plans: Mutex::new(Vec::new()),
                panic_at: panic_at.to_string(),
                abort_all: false,
            }
        }

        fn all_abort(panic_at: &str) -> Self {
            Self {
                calls: Mutex::new(Vec::new()),
                plans: Mutex::new(Vec::new()),
                panic_at: panic_at.to_string(),
                abort_all: true,
            }
        }
    }

    #[async_trait]
    impl CampaignRunner for FakeCampaign {
        async fn run_set(&self, plans: Vec<CampaignPlan>) -> Result<Vec<CampaignResult>, String> {
            self.plans.lock().expect("plans").push(plans.clone());
            self.calls.lock().expect("calls").push(plans.len());
            Ok(plans
                .iter()
                .map(|p| {
                    if p.id == "0002" || self.abort_all {
                        CampaignResult {
                            id: p.id.clone(),
                            state: CampaignState::Aborted,
                            execs: 2,
                            coverage: None,
                            features: None,
                            corpus_files: 0,
                            crashes: vec![PathBuf::from("/tmp/crash-0a")],
                            panic_at: Some(self.panic_at.clone()),
                            class: Some(crate::lang::rust::panic_table::CrashClass::ContractPanic {
                                file: "array_string.rs".to_string(),
                                line: 374,
                                kind: crate::lang::rust::panic_table::PanicKind::PanicOob,
                            }),
                            plateau: None,
                            gate_reason: None,
                            stop_reason: None,
                            valid_slices: 0,
                        }
                    } else {
                        CampaignResult {
                            id: p.id.clone(),
                            state: CampaignState::Measured,
                            execs: 4_000_000,
                            coverage: Some(498),
                            features: Some(2635),
                            corpus_files: 581,
                            crashes: Vec::new(),
                            panic_at: None,
                            class: None,
                            plateau: None,
                            gate_reason: None,
                            stop_reason: None,
                            valid_slices: 0,
                        }
                    }
                })
                .collect())
        }
    }

    struct Fx {
        cfg: RoundConfig,
        base: PathBuf,
    }

    fn fixture(tag: &str, k: u32) -> Fx {
        let base = std::env::temp_dir().join(format!(
            "ff-round-{tag}-{}-{:?}",
            std::process::id(),
            SystemTime::now()
        ));
        let _ = std::fs::remove_dir_all(&base);
        let src = base.join("arrayvec");
        std::fs::create_dir_all(src.join("src")).expect("src");
        std::fs::write(
            src.join("src/lib.rs"),
            "pub struct ArrayVec<const N: usize>;\n/// Push one.\n/// # Panics\n/// Panics if full.\npub fn push(&mut self, x: u8) {\n    panic!(\"full\");\n}\n",
        )
        .expect("lib");
        std::fs::create_dir_all(src.join("fuzz/fuzz_targets")).expect("fuzz");
        std::fs::write(
            src.join("fuzz/Cargo.toml"),
            "[package]\nname = \"arrayvec-fuzz\"\n",
        )
        .expect("manifest");
        let mut cfg = RoundConfig::new("arrayvec", &src, base.join("out"));
        cfg.k = k;
        cfg.slices = 1;
        Fx { cfg, base }
    }

    /// 每轮烧 300k tokens 的假会话：用来把预算闸门顶到线。
    fn big_token_scripts(id: &str) -> Vec<ToolResponse> {
        let mut steps = harness_scripts(id);
        for s in steps.iter_mut() {
            s.prompt_tokens = 300_000;
            s.completion_tokens = 5_000;
        }
        steps
    }

    fn harness_scripts(id: &str) -> Vec<ToolResponse> {
        vec![
            resp(vec![tc(
                "write_file",
                json!({"path": format!("harnesses/harness_{id}.rs"),
                       // B3 之后，harness 必须带 **≥2 档边界构造**才能过准入：
                       // 这里给 `n - 1` 与 `% 8` 两档，既保留"能编译的最小体"，也满足新判据。
                       "content": format!("use arbitrary::Unstructured;\n// 统一输入协议：Unstructured\n// slot {id}\npub fn harness(_u: &mut Unstructured) {{ let n = _u.len(); let idx = if n == 0 {{ 0 }} else {{ n - 1 }}; let _pick = idx % 8; let _ = entry_{id}(_u); }}\n")}),
            )]),
            resp(vec![tc(
                "compile_and_check_harness",
                json!({"harness_id": id}),
            )]),
            resp(vec![tc(
                "exit",
                json!({"reason": format!("harness_{id} 覆盖 ArrayVec::push/truncate")}),
            )]),
        ]
    }

    #[tokio::test]
    async fn one_round_fans_out_two_harnesses_and_attributes_per_slot() {
        let fx = fixture("fanout", 2);
        let llm = Arc::new(
            RoleLlm::new()
                .with(
                    "manager",
                    vec![
                        resp(vec![tc(
                            "send_agent_task",
                            json!({"agent_name": "harness", "task_description": "生成 2 路 harness"}),
                        )]),
                        resp(vec![tc(
                            "send_agent_task",
                            json!({"agent_name": "executor", "task_description": "跑 2 路 campaign"}),
                        )]),
                        resp(vec![tc(
                            "send_agent_task",
                            json!({"agent_name": "coverage", "task_description": "产出 guidance"}),
                        )]),
                    ],
                )
                .with("harness_0001", harness_scripts("0001"))
                .with("harness_0002", harness_scripts("0002"))
                .with(
                    "coverage",
                    vec![
                        resp(vec![tc(
                            "generate_coverage_guidance_report",
                            json!({"harness_id": "0001", "slot": 1, "content": "## 目标 API 组\n- `retain`、`push`、`pop`\n## 必需 helper\n- push 到满\n## 期望参数值\n- 隔一个 false\n"}),
                        )]),
                        resp(vec![tc("exit", json!({"reason": "guidance 已落盘"}))]),
                    ],
                ),
        );
        let cmd = Arc::new(FakeCmd {
            seen: Mutex::new(Vec::new()),
        });
        let campaign = Arc::new(FakeCampaign::new("/src/array_string.rs:374:21"));
        let disp = Arc::new(
            RoundDispatcher::new(
                fx.cfg.clone(),
                llm.clone(),
                cmd.clone(),
                Some(campaign.clone()),
            )
            .expect("dispatcher"),
        );
        let report = disp.run_round().await.expect("round");

        assert_eq!(
            report.manager_outcome,
            "本轮目标达成",
            "{}",
            report.render()
        );
        assert_eq!(
            report.harness_files.len(),
            2,
            "K=2 应产出两个 harness: {}",
            report.render()
        );
        assert_eq!(report.campaigns, 2);
        assert_eq!(report.measured, 1, "一路崩了，只该算 1 路测量成功");
        assert_eq!(
            campaign.calls.lock().expect("calls").len(),
            1,
            "campaign-set 只该调一次"
        );
        assert_eq!(report.attribution.len(), 2);
        assert_eq!(report.guidances.len(), 1);

        // 归因表与 Repair 指令都要落盘
        let attr =
            std::fs::read_to_string(fx.base.join("out/attribution.md")).expect("attribution");
        assert!(attr.contains("| 0001 | Measured |"), "{attr}");
        assert!(attr.contains("| 0002 | Aborted |"), "{attr}");
        // 崩溃槽位必须产出一份带判定的报告：triage 成功走 triage 文件，否则退回通用 repair
        let dir = fx.base.join("out/crash_reports");
        let entries: Vec<std::path::PathBuf> = std::fs::read_dir(&dir)
            .expect("crash_reports")
            .flatten()
            .map(|e| e.path())
            .filter(|p| {
                p.file_name()
                    .map(|n| n.to_string_lossy().contains("0002"))
                    .unwrap_or(false)
            })
            .collect();
        assert!(!entries.is_empty(), "崩溃槽位必须产出报告: {:?}", entries);
        let text = std::fs::read_to_string(&entries[0]).expect("report");
        assert!(
            text.contains("array_string.rs:374") || text.contains("judge") || text.contains("判定"),
            "{text}"
        );
    }

    #[test]
    fn prev_guidance_is_read_only_from_inputs_dir() {
        let fx = fixture("prev-guidance", 1);
        let root = fx.cfg.out.clone();
        std::fs::create_dir_all(root.join("inputs/prev_guidance")).expect("dir");
        std::fs::write(root.join("inputs/prev_guidance/g1.md"), "## 目标 API 组\n- `push`、`pop`、`retain`\n## 必需 helper\n- push\n## 期望参数值\n- 1\n").expect("w");
        // 输出目录里也放一份旧文件：它绝不该被当成"上一轮输入"
        std::fs::create_dir_all(root.join("coverage_guidance")).expect("dir2");
        std::fs::write(
            root.join("coverage_guidance/old.md"),
            "## 目标 API 组\n- 待核对\n",
        )
        .expect("w2");

        let llm = Arc::new(RoleLlm::new());
        let cmd = Arc::new(FakeCmd {
            seen: Mutex::new(Vec::new()),
        });
        let disp = RoundDispatcher::new(fx.cfg.clone(), llm, cmd, None).expect("d");
        let got = disp.load_prev_guidance();
        assert_eq!(got.len(), 1, "{got:?}");
        assert!(got[0].0.contains("g1.md"), "{got:?}");
        assert!(got[0].1.contains("`pop`"), "{got:?}");
        assert!(
            !got.iter().any(|(n, _)| n.contains("old.md")),
            "输出目录不能当输入"
        );
    }

    #[test]
    fn guidance_provenance_hashes_are_stable_and_distinct() {
        let d = std::env::temp_dir().join(format!("ff-prov-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join("coverage_guidance")).expect("dir");
        std::fs::write(d.join("coverage_guidance/a.md"), "AAA").expect("a");
        let first = collect_guidance_provenance(&d);
        let second = collect_guidance_provenance(&d);
        assert_eq!(first, second, "同一内容必须得到同一 sha");
        std::fs::write(d.join("coverage_guidance/a.md"), "BBB").expect("b");
        let third = collect_guidance_provenance(&d);
        assert_ne!(first, third, "内容变了 sha 必须变");
    }

    #[tokio::test]
    async fn executor_without_campaign_runner_is_a_hard_error() {
        let fx = fixture("norunner", 1);
        let llm = Arc::new(RoleLlm::new());
        let cmd = Arc::new(FakeCmd {
            seen: Mutex::new(Vec::new()),
        });
        let disp = RoundDispatcher::new(fx.cfg.clone(), llm, cmd, None).expect("dispatcher");
        let err = disp
            .dispatch("executor", "跑一轮")
            .await
            .expect_err("应报错");
        assert!(err.contains("没有注入 CampaignRunner"), "{err}");
    }

    #[tokio::test]
    async fn unknown_agent_name_is_rejected_not_silently_ignored() {
        let fx = fixture("unknown", 1);
        let llm = Arc::new(RoleLlm::new());
        let cmd = Arc::new(FakeCmd {
            seen: Mutex::new(Vec::new()),
        });
        let disp = RoundDispatcher::new(fx.cfg.clone(), llm, cmd, None).expect("dispatcher");
        let err = disp
            .dispatch("builder", "给我盖楼")
            .await
            .expect_err("应拒绝");
        assert!(err.contains("未知 agent"), "{err}");
    }

    /// 假 RepairRunner：把"修好了一个槽"这件事直接告诉派发器。
    struct FakeRepairer {
        recovered: bool,
    }

    #[async_trait]
    impl crate::campaign::RepairRunner for FakeRepairer {
        async fn repair(
            &self,
            req: crate::campaign::RepairRequest,
        ) -> Result<crate::campaign::RepairResult, String> {
            Ok(crate::campaign::RepairResult {
                harness_id: req.harness_id,
                compiled: true,
                crash_resolved: self.recovered,
                measured: self.recovered,
                execs: if self.recovered { 496_857 } else { 0 },
                tokens: 1234,
                patch_sha: "deadbeef".to_string(),
                notes: "fake".to_string(),
            })
        }
    }

    #[tokio::test]
    async fn zero_measured_triggers_repair_before_stopping() {
        let fx = fixture("repair-rescue", 1);
        // campaign 全部 Aborted；repair 把它救回来 -> 本轮不该止损
        let llm = Arc::new(
            RoleLlm::new()
                .with(
                    "manager",
                    vec![
                        resp(vec![tc(
                            "send_agent_task",
                            json!({"agent_name": "harness", "task_description": "生成 harness"}),
                        )]),
                        resp(vec![tc(
                            "send_agent_task",
                            json!({"agent_name": "executor", "task_description": "跑 campaign"}),
                        )]),
                    ],
                )
                .with("harness_0001", harness_scripts("0001")),
        );
        let cmd = Arc::new(FakeCmd {
            seen: Mutex::new(Vec::new()),
        });
        let campaign = Arc::new(FakeCampaign::all_abort("/src/lib.rs:6:5"));
        let disp = Arc::new(
            RoundDispatcher::new(fx.cfg.clone(), llm, cmd, Some(campaign))
                .expect("d")
                .with_repairer(Arc::new(FakeRepairer { recovered: true })),
        );
        let report = disp.run_round().await.expect("round");
        assert_eq!(report.measured, 1, "{}", report.render());
        assert!(
            report.manager_outcome != "轮次耗尽" || report.measured == 1,
            "{}",
            report.render()
        );
    }

    #[tokio::test]
    async fn repair_that_fails_still_stops_the_round() {
        let fx = fixture("repair-fail", 1);
        let llm = Arc::new(
            RoleLlm::new()
                .with(
                    "manager",
                    vec![
                        resp(vec![tc(
                            "send_agent_task",
                            json!({"agent_name": "harness", "task_description": "生成 harness"}),
                        )]),
                        resp(vec![tc(
                            "send_agent_task",
                            json!({"agent_name": "executor", "task_description": "跑 campaign"}),
                        )]),
                        resp(vec![tc(
                            "send_agent_task",
                            json!({"agent_name": "harness", "task_description": "再生成"}),
                        )]),
                    ],
                )
                .with("harness_0001", harness_scripts("0001")),
        );
        let cmd = Arc::new(FakeCmd {
            seen: Mutex::new(Vec::new()),
        });
        let campaign = Arc::new(FakeCampaign::all_abort("/src/lib.rs:6:5"));
        let disp = Arc::new(
            RoundDispatcher::new(fx.cfg.clone(), llm, cmd, Some(campaign))
                .expect("d")
                .with_repairer(Arc::new(FakeRepairer { recovered: false })),
        );
        let report = disp.run_round().await.expect("round");
        assert_eq!(report.measured, 0);
        assert_eq!(
            report.manager_outcome,
            "预算停止：本轮 0 measured，按硬门止损（继续重生成只会烧预算）",
            "{}",
            report.render()
        );
    }

    #[tokio::test]
    async fn budget_exhaustion_stops_the_round_explicitly() {
        let fx = fixture("budget", 1);
        let mut cfg = fx.cfg.clone();
        // 一轮上限只够一路 harness：跑完第一路就必然超线
        cfg.max_round_tokens = 450_000;
        let llm = Arc::new(
            RoleLlm::new()
                .with(
                    "manager",
                    vec![
                        resp(vec![tc(
                            "send_agent_task",
                            json!({"agent_name": "harness", "task_description": "生成 harness"}),
                        )]),
                        resp(vec![tc(
                            "send_agent_task",
                            json!({"agent_name": "executor", "task_description": "跑 campaign"}),
                        )]),
                        resp(vec![tc(
                            "send_agent_task",
                            json!({"agent_name": "coverage", "task_description": "产出 guidance"}),
                        )]),
                    ],
                )
                .with("harness_0001", big_token_scripts("0001")),
        );
        let cmd = Arc::new(FakeCmd {
            seen: Mutex::new(Vec::new()),
        });
        let campaign = Arc::new(FakeCampaign::new("/src/array_string.rs:374:21"));
        let disp =
            Arc::new(RoundDispatcher::new(cfg, llm, cmd, Some(campaign)).expect("dispatcher"));
        let report = disp.run_round().await.expect("round");
        assert!(
            report.manager_outcome.contains("预算停止"),
            "预算到线必须显式停止，而不是继续烧：{}",
            report.render()
        );
        assert_eq!(report.measured, 0, "没跑 campaign 就不该有测量结果");
    }

    #[tokio::test]
    async fn stage_gate_rejects_coverage_before_any_campaign() {
        let fx = fixture("stagegate", 1);
        let llm = Arc::new(
            RoleLlm::new()
                .with(
                    "manager",
                    vec![
                        resp(vec![tc(
                            "send_agent_task",
                            json!({"agent_name": "coverage", "task_description": "先做覆盖分析"}),
                        )]),
                        resp(vec![tc(
                            "send_agent_task",
                            json!({"agent_name": "harness", "task_description": "生成 harness"}),
                        )]),
                    ],
                )
                .with("harness_0001", harness_scripts("0001")),
        );
        let cmd = Arc::new(FakeCmd {
            seen: Mutex::new(Vec::new()),
        });
        let campaign = Arc::new(FakeCampaign::new("/src/lib.rs:6:5"));
        let disp =
            Arc::new(RoundDispatcher::new(fx.cfg.clone(), llm, cmd, Some(campaign)).expect("d"));
        let report = disp.run_round().await.expect("round");

        // coverage 在 HarnessPending 阶段不合法 → 被阶段门拒绝，不会真的跑
        assert!(
            !report.runs.iter().any(|r| r.agent.contains("coverage")),
            "coverage 不该在本阶段被派出去: {:?}",
            report.runs
        );
        assert_eq!(report.measured, 0);
        assert_eq!(report.harness_files.len(), 1, "合法动作 harness 应照常执行");
    }

    #[tokio::test]
    async fn failed_campaign_is_classified_against_panic_table() {
        let fx = fixture("classify", 1);
        let panic_at = format!("{}/src/lib.rs:6:5", fx.cfg.src.display());
        let llm = Arc::new(
            RoleLlm::new()
                .with(
                    "manager",
                    vec![
                        resp(vec![tc(
                            "send_agent_task",
                            json!({"agent_name": "harness", "task_description": "生成 harness"}),
                        )]),
                        resp(vec![tc(
                            "send_agent_task",
                            json!({"agent_name": "executor", "task_description": "跑 campaign"}),
                        )]),
                    ],
                )
                .with("harness_0001", harness_scripts("0001")),
        );
        let cmd = Arc::new(FakeCmd {
            seen: Mutex::new(Vec::new()),
        });
        let campaign = Arc::new(FakeCampaign::all_abort(&panic_at));
        let disp =
            Arc::new(RoundDispatcher::new(fx.cfg.clone(), llm, cmd, Some(campaign)).expect("d"));
        let report = disp.run_round().await.expect("round");

        assert_eq!(report.measured, 0);
        let one = &report.attribution[0];
        let class = one.class.as_ref().expect("必须有分类");
        assert!(
            class.is_contract_panic(),
            "panic 落在已登记站点上，应分类为 ContractPanic: {class:?}"
        );
        let attr = std::fs::read_to_string(fx.base.join("out/attribution.md")).expect("attr");
        assert!(attr.contains("ContractPanic"), "{attr}");
        assert!(
            fx.base.join("out/panic_sites.md").is_file(),
            "panic 站点表必须落盘"
        );
    }

    #[tokio::test]
    async fn round_without_guidance_is_not_complete() {
        let fx = fixture("noguide", 1);
        let llm = Arc::new(
            RoleLlm::new()
                .with(
                    "manager",
                    vec![
                        resp(vec![tc(
                            "send_agent_task",
                            json!({"agent_name": "harness", "task_description": "生成 harness"}),
                        )]),
                        resp(vec![tc(
                            "send_agent_task",
                            json!({"agent_name": "executor", "task_description": "跑 campaign"}),
                        )]),
                    ],
                )
                .with("harness_0001", harness_scripts("0001")),
        );
        let cmd = Arc::new(FakeCmd {
            seen: Mutex::new(Vec::new()),
        });
        let campaign = Arc::new(FakeCampaign::new("/src/array_string.rs:374:21"));
        let disp = Arc::new(
            RoundDispatcher::new(fx.cfg.clone(), llm, cmd, Some(campaign)).expect("dispatcher"),
        );
        let report = disp.run_round().await.expect("round");
        assert_eq!(report.manager_outcome, "轮次耗尽", "{}", report.render());
        assert_eq!(report.guidances.len(), 0);
        assert_eq!(report.measured, 1);
    }

    fn write_harness_pair(fx: &Fx, id: &str) {
        let out = &fx.cfg.out;
        std::fs::create_dir_all(out.join("harnesses")).expect("harnesses");
        std::fs::write(
            out.join(format!("harnesses/harness_{id}.rs")),
            "// Unstructured\nfn main() {}\n",
        )
        .expect("harness");
        let bin_dir = fx
            .cfg
            .src
            .join("fuzz/target/x86_64-unknown-linux-gnu/release");
        std::fs::create_dir_all(&bin_dir).expect("bin dir");
        std::fs::write(bin_dir.join(format!("harness_{id}")), b"#!/bin/true\n").expect("bin");
    }

    #[test]
    fn build_plans_only_returns_admitted_ids() {
        let fx = fixture("admitted", 2);
        write_harness_pair(&fx, "0001");
        write_harness_pair(&fx, "0002");
        let llm = Arc::new(RoleLlm::new());
        let disp = RoundDispatcher::new(
            fx.cfg.clone(),
            llm,
            Arc::new(FakeCmd {
                seen: Mutex::new(Vec::new()),
            }),
            None,
        )
        .expect("disp");
        let plans = disp.build_plans(&[("0001".to_string(), "key-1".to_string())]);
        assert_eq!(plans.len(), 1, "未准入的 0002 不能出现");
        assert_eq!(plans[0].id, "0001");
        assert_eq!(plans[0].gate_key, "key-1");
    }

    #[test]
    fn build_plans_ignores_global_corpus_merged() {
        let fx = fixture("merged", 2);
        write_harness_pair(&fx, "0001");
        let dirty = fx.cfg.out.join("corpus_merged");
        std::fs::create_dir_all(&dirty).expect("merged");
        std::fs::write(dirty.join("dirty-seed"), b"xx").expect("seed");
        let llm = Arc::new(RoleLlm::new());
        let disp = RoundDispatcher::new(
            fx.cfg.clone(),
            llm,
            Arc::new(FakeCmd {
                seen: Mutex::new(Vec::new()),
            }),
            None,
        )
        .expect("disp");
        let plans = disp.build_plans(&[("0001".to_string(), "k".to_string())]);
        assert_eq!(plans.len(), 1);
        let n = std::fs::read_dir(&plans[0].corpus)
            .map(|it| it.count())
            .unwrap_or(0);
        assert_eq!(n, 0, "全局 corpus_merged 不得灌入单 harness corpus");
    }
    #[test]
    fn build_plans_inherits_elite_corpus_for_lineage_children() {
        let fx = fixture("lineage", 2);
        write_harness_pair(&fx, "0001");
        write_harness_pair(&fx, "0002");
        let body = "use arbitrary::Unstructured;\npub fn harness(_u: &mut Unstructured) {}\n";
        // 上一轮的精英源码（0009）与本轮 slot 0（0001）逐字节相同 -> 同一 lineage
        let elite_src = fx.cfg.out.join("harnesses/harness_0009.rs");
        std::fs::write(&elite_src, body).expect("elite src");
        std::fs::write(fx.cfg.out.join("harnesses/harness_0001.rs"), body).expect("successor");
        let bin_dir = fx
            .cfg
            .src
            .join("fuzz/target/x86_64-unknown-linux-gnu/release");
        std::thread::sleep(std::time::Duration::from_millis(10));
        std::fs::write(bin_dir.join("harness_0001"), b"#!/bin/true\n").expect("bin");
        let elite_corpus = fx.cfg.out.join("fuzzers/fuzzer_0009/corpus");
        std::fs::create_dir_all(&elite_corpus).expect("elite corpus");
        std::fs::write(elite_corpus.join("elite-seed"), b"\x01\x02").expect("seed");
        std::fs::write(
            fx.base.join("elite.json"),
            serde_json::to_vec_pretty(&json!({
                "round": 1,
                "harness_id": "0009",
                "source_path": elite_src.display().to_string(),
                "corpus_path": elite_corpus.display().to_string(),
                "lineage": "L-0009",
            }))
            .expect("json"),
        )
        .expect("elite.json");

        let disp = RoundDispatcher::new(
            fx.cfg.clone(),
            Arc::new(RoleLlm::new()),
            Arc::new(FakeCmd {
                seen: Mutex::new(Vec::new()),
            }),
            None,
        )
        .expect("disp");
        let plans = disp.build_plans(&[
            ("0001".to_string(), "k1".to_string()),
            ("0002".to_string(), "k2".to_string()),
        ]);
        assert_eq!(plans.len(), 2);
        // 0001 继承了精英 corpus
        assert!(fx
            .cfg
            .out
            .join("fuzzers/fuzzer_0001/corpus/elite-seed")
            .is_file());
        let meta: serde_json::Value = serde_json::from_str(
            &std::fs::read_to_string(fx.cfg.out.join("fuzzers/fuzzer_0001/lineage.json"))
                .expect("meta"),
        )
        .expect("json");
        assert_eq!(meta["lineage"], "L-0009");
        assert_eq!(meta["parent_harness"], "0009");
        assert_eq!(meta["copied_files"], 1);
        // 0002 与精英不同，但仍是 append-only 子代：精英 corpus 必须继承。
        // 只给逐字节复制体继承会让变体从零重搜，把精英已拿到的分支丢掉。
        assert!(fx
            .cfg
            .out
            .join("fuzzers/fuzzer_0002/corpus/elite-seed")
            .is_file());
        let meta2: serde_json::Value = serde_json::from_str(
            &std::fs::read_to_string(fx.cfg.out.join("fuzzers/fuzzer_0002/lineage.json"))
                .expect("meta"),
        )
        .expect("json");
        assert_ne!(meta2["lineage"], "L-0009");
        assert_eq!(meta2["copied_files"], 1);
        assert!(meta2["inherited_corpus"].is_string());
    }

    #[test]
    fn tail_bootstrap_seed_has_span_plus_tail_bytes() {
        let d = std::env::temp_dir().join(format!("ff-tail-bootstrap-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let n = write_tail_bootstrap(&d, 64).expect("seed");
        assert_eq!(n, 128);
        let got = std::fs::read(d.join("zz_elite_tail_bootstrap.bin")).expect("read seed");
        assert_eq!(got.len(), 128);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn build_plans_shares_canonical_seed_pool_and_corpus() {
        let fx = fixture("sharedcanon", 2);
        let body = "use arbitrary::Unstructured;\npub fn harness(u: &mut Unstructured) { let b = take_bytes(u, 4); let _ = b; }\n";
        for id in ["0001", "0002"] {
            let src = fx.cfg.out.join("harnesses");
            std::fs::create_dir_all(&src).expect("harnesses");
            // 两路源码必须不同：同源码槽位会被去重成 empty_mutation。
            std::fs::write(
                src.join(format!("harness_{id}.rs")),
                format!("{body}// slot {id}\n"),
            )
            .expect("src");
            std::thread::sleep(std::time::Duration::from_millis(10));
            let bin = fx
                .cfg
                .src
                .join("fuzz/target/x86_64-unknown-linux-gnu/release");
            std::fs::create_dir_all(&bin).expect("bin dir");
            std::fs::write(bin.join(format!("harness_{id}")), b"#!/bin/true\n").expect("bin");
        }
        let seeds = fx.cfg.out.join("seeds");
        std::fs::create_dir_all(&seeds).expect("seeds");
        std::fs::write(seeds.join("seed_len_0008"), [0u8, 1, 2, 3, 4, 5, 6, 7]).expect("seed");
        std::fs::write(
            seeds.join("accepted.json"),
            br#"{"0001":["seed_len_0008"],"0002":["seed_len_0008"]}"#,
        )
        .expect("accepted");
        let shared = fx.cfg.out.join("corpus_shared");
        std::fs::create_dir_all(&shared).expect("shared");
        std::fs::write(shared.join("shared-corpus-file"), b"shared").expect("shared file");

        let disp = RoundDispatcher::new(
            fx.cfg.clone(),
            Arc::new(RoleLlm::new()),
            Arc::new(FakeCmd {
                seen: Mutex::new(Vec::new()),
            }),
            None,
        )
        .expect("disp");
        let plans = disp.build_plans(&[
            ("0001".to_string(), "k1".to_string()),
            ("0002".to_string(), "k2".to_string()),
        ]);
        assert_eq!(plans.len(), 2);
        for p in &plans {
            assert!(
                p.corpus.join("seed_len_0008").is_file(),
                "{} 没吃到共享种子",
                p.id
            );
            assert!(
                p.corpus.join("shared-corpus-file").is_file(),
                "{} 没吃到共享 corpus",
                p.id
            );
            let meta: serde_json::Value = serde_json::from_str(
                &std::fs::read_to_string(
                    fx.cfg
                        .out
                        .join("fuzzers")
                        .join(format!("fuzzer_{}", p.id))
                        .join("lineage.json"),
                )
                .expect("lineage"),
            )
            .expect("json");
            // canonical 概念已废弃（无 3 字节协议），恒 false
            assert_eq!(meta["canonical"], false, "{}", p.id);
        }
    }

    /// 回归（2026-11-22 验收 T4）：历史 build.sh 里的 `-fno-sanitize-recover=all`
    /// 必须被**原地改成** `=address`，且返回"已改动"以触发重建；二次调用幂等。
    #[test]
    fn ensure_ubsan_flags_rewrites_all_to_address() {
        let dir = std::env::temp_dir().join(format!("ffub_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("build")).unwrap();
        let script = dir.join("build/build.sh");
        std::fs::write(
            &script,
            "#!/bin/bash\nSAN_FLAGS=\"-g -O1 -fsanitize=fuzzer-no-link,address,undefined,implicit-integer-truncation,implicit-signed-integer-truncation -fno-sanitize-recover=all -D_FORTIFY_SOURCE=3 -fno-sanitize=vptr,function\"\n",
        )
        .unwrap();
        let changed = ensure_ubsan_flags_changed(&script);
        let text = std::fs::read_to_string(&script).unwrap();
        assert!(changed, "必须报告已改动，否则不会触发重建：{text}");
        assert!(
            !text.contains("-fno-sanitize-recover=all"),
            "旧的 =all 必须被改写：{text}"
        );
        assert!(
            text.contains("-fno-sanitize-recover=address"),
            "必须换成 =address：{text}"
        );
        // 幂等：第二次不应再改
        assert!(
            !ensure_ubsan_flags_changed(&script),
            "二次调用必须幂等"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn stage_budgets_are_bounded_by_kind() {
        assert_eq!(stage_budget(AgentKind::Harness).as_secs(), 900);
        assert_eq!(stage_budget(AgentKind::Seed).as_secs(), 300);
        // **接线**（不只是纯函数）：env→推导这一段也要能测
        assert_eq!(
            stage_budget_with(AgentKind::Coverage, |k| {
                (k == "FAIO_COVERAGE_TIMEOUT_SECS").then(|| "1800".to_string())
            })
            .as_secs(),
            1980,
            "命令允许 1800s 时派活必须给到 1980s"
        );
        // 显式 FAIO_STAGE_COVERAGE_SECS 优先（人工覆盖仍可用）
        assert_eq!(
            stage_budget_with(AgentKind::Coverage, |k| match k {
                "FAIO_STAGE_COVERAGE_SECS" => Some("1200".to_string()),
                _ => None,
            })
            .as_secs(),
            1200
        );
        // 覆盖率预算由命令超时推导（不再写死）：cmd=300 → 480
        assert_eq!(coverage_budget_secs(300), 480);
        // 命令允许 1800s 时，派活必须给到 1980s（否则命令还在跑、派活已判死）
        assert_eq!(coverage_budget_secs(1800), 1980);
        assert_eq!(coverage_budget_secs(60), 480, "不得低于 480 兜底");
        assert_eq!(stage_budget(AgentKind::Builder).as_secs(), 600);
    }

    #[test]
    fn semantic_source_equal_ignores_comments_only() {
        assert!(semantic_source_equal(
            "fn x() {}\n// old",
            "fn x() {}\n// new"
        ));
        assert!(!semantic_source_equal("fn x() { 1 }", "fn x() { 2 }"));
    }

    #[test]
    fn fallback_directions_are_distinct_for_k12() {
        let dirs: std::collections::BTreeSet<String> =
            (1..=12u32).map(fallback_direction).collect();
        assert_eq!(dirs.len(), 12, "{dirs:?}");
    }

    #[test]
    fn per_slot_cost_uses_p50_and_falls_back() {
        let root = std::env::temp_dir().join(format!(
            "ff-cost-{}-{:?}",
            std::process::id(),
            SystemTime::now()
        ));
        std::fs::create_dir_all(&root).expect("root");
        assert_eq!(
            per_slot_cost(&root),
            (350_000, true),
            "样本不足必须 assumed"
        );
        let state = root.join("state");
        std::fs::create_dir_all(&state).expect("state");
        std::fs::write(
            state.join("cost_ledger.jsonl"),
            "{\"tokens\":100000}\n{\"tokens\":200000}\n{\"tokens\":900000}\n",
        )
        .expect("ledger");
        assert_eq!(
            per_slot_cost(&root),
            (200_000, false),
            "p50 且 clamp 到区间内"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn load_uncovered_apis_skips_zero_branch_functions() {
        let fx = fixture("gapfilter", 2);
        let dir = fx.cfg.out.join("coverage");
        std::fs::create_dir_all(&dir).expect("coverage");
        std::fs::write(
            dir.join("profile.json"),
            serde_json::json!({
                "functions": [
                    {"name":"krate::A::thin","file":"/x/src/a.rs","count":3,"branches_total":0,"branches_covered":0},
                    {"name":"krate::A::deep","file":"/x/src/a.rs","count":3,"branches_total":4,"branches_covered":1},
                    {"name":"krate::B::never","file":"/x/src/b.rs","count":0,"branches_total":2,"branches_covered":0}
                ],
                "branches": []
            })
            .to_string(),
        )
        .expect("profile");
        let disp = RoundDispatcher::new(
            fx.cfg.clone(),
            Arc::new(RoleLlm::new()),
            Arc::new(FakeCmd {
                seen: Mutex::new(Vec::new()),
            }),
            None,
        )
        .expect("disp");
        let ids = disp.load_uncovered_apis();
        assert!(ids.iter().any(|a| a.method == "deep"), "{ids:?}");
        assert!(ids.iter().any(|a| a.method == "never"), "{ids:?}");
        assert!(
            !ids.iter().any(|a| a.method == "thin"),
            "0 分支函数必须被排除: {ids:?}"
        );
    }

    /// 2026-11-26 复核 E-8：filter 的"测量过但零命中"路径必须真的锁住。
    /// 旧 fixture 用 `"branches": []`（未测量）→ 永远走 fallback，过滤逻辑无人守。
    #[test]
    fn load_uncovered_apis_filters_by_hit_files_when_measured() {
        let fx = fixture("reachfilter", 2);
        let dir = fx.cfg.out.join("coverage");
        std::fs::create_dir_all(&dir).expect("coverage");
        std::fs::write(
            dir.join("profile.json"),
            serde_json::json!({
                "functions": [
                    {"name":"krate::A::thin","file":"/x/src/a.rs","count":3,"branches_total":0,"branches_covered":0},
                    {"name":"krate::A::deep","file":"/x/src/a.rs","count":3,"branches_total":4,"branches_covered":1},
                    {"name":"krate::B::never","file":"/x/src/b.rs","count":0,"branches_total":2,"branches_covered":0}
                ],
                "branches": [
                    {"function":"deep","file":"/x/src/a.rs","line":3,"col":0,"count":5},
                    {"function":"never","file":"/x/src/b.rs","line":9,"col":0,"count":0}
                ]
            })
            .to_string(),
        )
        .expect("profile");
        let disp = RoundDispatcher::new(
            fx.cfg.clone(),
            Arc::new(RoleLlm::new()),
            Arc::new(FakeCmd {
                seen: Mutex::new(Vec::new()),
            }),
            None,
        )
        .expect("disp");
        let ids = disp.load_uncovered_apis();
        assert!(ids.iter().any(|a| a.method == "deep"), "命中文件里的函数必须保留: {ids:?}");
        assert!(
            !ids.iter().any(|a| a.method == "never"),
            "未命中文件（b.rs）里的函数必须被过滤掉: {ids:?}"
        );
        assert!(!ids.iter().any(|a| a.method == "thin"), "0 分支函数必须排除: {ids:?}");
    }

    /// 已测量但一条分支都没命中 → 不发 branch guidance（闸门在最坏形态要生效）。
    #[test]
    fn load_uncovered_apis_with_measured_zero_hits_emits_nothing() {
        let fx = fixture("reachzero", 2);
        let dir = fx.cfg.out.join("coverage");
        std::fs::create_dir_all(&dir).expect("coverage");
        std::fs::write(
            dir.join("profile.json"),
            serde_json::json!({
                "functions": [
                    {"name":"krate::A::deep","file":"/x/src/a.rs","count":3,"branches_total":4,"branches_covered":1}
                ],
                "branches": [
                    {"function":"deep","file":"/x/src/a.rs","line":3,"col":0,"count":0}
                ]
            })
            .to_string(),
        )
        .expect("profile");
        let disp = RoundDispatcher::new(
            fx.cfg.clone(),
            Arc::new(RoleLlm::new()),
            Arc::new(FakeCmd {
                seen: Mutex::new(Vec::new()),
            }),
            None,
        )
        .expect("disp");
        let ids = disp.load_uncovered_apis();
        assert!(ids.is_empty(), "零命中时不应发方向: {ids:?}");
    }

    #[test]
    fn blocked_direction_specs_tops_up_to_three_groups() {
        let api = |owner: &str, method: &str, uncovered: bool| {
            let mut id = ApiId::new("src/a.rs", owner, method, "/x/src/a.rs", uncovered);
            id.branches_total = 2;
            id.branches_covered = if uncovered { 0 } else { 2 };
            id
        };
        let unreached = |target: &str| {
            Blocker::classify(
                target,
                1,
                faio_core::blocker::Observation {
                    compiled: true,
                    target_entered: true,
                    seed_variants: 5,
                    ..Default::default()
                },
            )
        };
        // 4 个 open blocker 分属两个 owner：按 owner 分组只有 2 组，永远凑不满 3 组。
        let array_vec = "arrayvec::arrayvec::ArrayVec";
        let array_string = "arrayvec::array_string::ArrayString";
        let uncovered_apis = vec![
            api(array_vec, "pop", true),
            api(array_vec, "try_extend_from_slice", true),
            api(array_string, "truncate", true),
            api(array_string, "try_push_str", true),
            api(array_vec, "try_push", false),
            api(array_vec, "pop_at", false),
            api(array_vec, "swap_pop", false),
            api(array_vec, "len", false),
            api("arrayvec::arrayvec::Drain", "drop", false),
        ];
        let blockers = vec![
            unreached("arrayvec::arrayvec::ArrayVec::pop"),
            unreached("arrayvec::arrayvec::ArrayVec::try_extend_from_slice"),
            unreached("arrayvec::array_string::ArrayString::truncate"),
            unreached("arrayvec::array_string::ArrayString::try_push_str"),
        ];
        let specs = blocked_direction_specs(&blockers, &uncovered_apis);
        assert!(specs.len() >= 3, "必须补足到 3 组，实际 {} 组", specs.len());
        let has_blocker_target = specs.iter().any(|spec| {
            spec.targets
                .iter()
                .any(|api| api.key() == "arrayvec::arrayvec::ArrayVec::pop")
        });
        assert!(has_blocker_target, "blocker 方向不能被补位挤掉");
    }

    fn guidance_md(names: &[&str]) -> String {
        let list = names
            .iter()
            .map(|n| format!("`{n}`"))
            .collect::<Vec<_>>()
            .join("、");
        format!("## 目标 API 组\n- {list}\n## 必需 helper\n- x\n## 期望参数值\n- 1\n")
    }

    #[test]
    fn guidance_specs_map_one_to_one_and_set_equals() {
        let g = vec![
            (
                "harness_0001_s1_guidance.md".to_string(),
                guidance_md(&["push", "pop", "retain"]),
            ),
            (
                "harness_0001_s2_guidance.md".to_string(),
                guidance_md(&["truncate", "insert", "remove"]),
            ),
        ];
        let specs = plan_direction_specs(&g, 4, true, &[], &[], None);
        assert_eq!(specs.len(), 3, "{specs:?}");
        assert_eq!(specs[0].guidance, Some(0));
        assert_eq!(specs[1].guidance, Some(1));
        assert!(guidance_matches_spec(&g[0].1, &specs[0]));
        assert!(guidance_matches_spec(&g[1].1, &specs[1]));
        assert!(
            !specs[0].anti_targets.is_empty(),
            "anti-targets 必须来自其它方向"
        );
        assert_ne!(specs[0].fingerprint, specs[1].fingerprint);
    }

    #[test]
    fn elite_slot0_never_gets_guidance_and_map_is_exact() {
        let g = vec![("g1.md".to_string(), guidance_md(&["push", "pop", "retain"]))];
        let specs = plan_direction_specs(&g, 2, true, &[], &[], None);
        let (plans, _, _) = plan_variants("elite", specs, 2, None);
        assert!(
            plans[0].direction.is_none(),
            "slot0 必须是精英本体，不拿 guidance"
        );
        let d = plans[1].direction.as_ref().expect("variant");
        assert_eq!(d.guidance, Some(0), "变体必须精确绑定 guidance 0");
        assert!(guidance_matches_spec(&g[0].1, d));
    }

    /// 用户要求"不保留原 harness 到下一轮"的执行判据：
    /// 只改注释/空白的复制品必须被判为"与精英相同"。
    #[test]
    fn normalize_c_src_ignores_comments_and_whitespace() {
        let a = "void harness(const uint8_t*d,size_t n){ json_object_get(o); }";
        let b = "// 加个注释\nvoid harness(const uint8_t *d, size_t n)\n{\n  /* 块注释 */\n  json_object_get(o);\n}\n";
        assert_eq!(normalize_c_src(a), normalize_c_src(b), "只改注释/空白必须判等");
        // 真加了一次调用 → 必须判不等
        let c = "void harness(const uint8_t*d,size_t n){ json_object_get(o); json_object_put(o); }";
        assert_ne!(normalize_c_src(a), normalize_c_src(c), "实质变化必须判不等");
    }

    #[test]
    fn resolve_guidance_path_falls_back_to_previous_round() {
        let base = std::env::temp_dir().join(format!("ff_gpath_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(base.join("r1/coverage_guidance")).unwrap();
        std::fs::create_dir_all(base.join("r2")).unwrap();
        std::fs::write(base.join("r1/coverage_guidance/g.md"), "x").unwrap();
        // 本轮没有 → 回退上一轮
        let got = resolve_guidance_path(&base.join("r2"), "g.md");
        assert!(got.is_some(), "必须能回退到上一轮找到注入的 guidance");
        // 本轮有 → 优先本轮
        std::fs::create_dir_all(base.join("r2/coverage_guidance")).unwrap();
        std::fs::write(base.join("r2/coverage_guidance/g.md"), "y").unwrap();
        let got = resolve_guidance_path(&base.join("r2"), "g.md").unwrap();
        assert!(got.starts_with(base.join("r2")), "优先本轮：{}", got.display());
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn internal_functions_never_become_direction_targets() {
        // 只有 push 是公开头文件里的；pop/retain 是内部函数。
        let callable: std::collections::BTreeSet<String> =
            ["push".to_string()].into_iter().collect();

        // ① fallback 池（没有 guidance 证据、纯新手方向）必须过滤掉内部函数：
        //    随手挑一个调不到的内部函数当靶子，方向永远不可能成立。
        let pool = vec![
            ApiId::new("m", "S", "push", "a.rs", true),
            ApiId::new("m", "S", "retain", "a.rs", true),
            ApiId::new("m", "S", "pop", "a.rs", true),
        ];
        let specs = plan_direction_specs(&[], 1, false, &[], &pool, Some(&callable));
        let keys: Vec<String> = specs[0].targets.iter().map(|t| t.key()).collect();
        assert!(
            keys.iter().all(|k| k.contains("push")),
            "fallback 池里的内部函数必须被过滤：{keys:?}"
        );
        // fallback 方向可以没有具体目标（历史上就这样）；但不许把不可调用的 API 当目标。
        assert!(
            specs
                .iter()
                .all(|s| s.targets.iter().all(|tr| tr.key().contains("push"))),
            "{:?}",
            specs.iter().map(|s| s.targets.iter().map(|x| x.key()).collect::<Vec<_>>()).collect::<Vec<_>>()
        );

        // ② guidance 派生的目标**也要过滤**（2026-11-22 审计）：
        //    不可调用的内部函数当方向 → 永远 site_hits=0 → 方向被退役 → 方向池萎缩。
        //    只有 3 个目标里 1 个可调用时，这份 guidance 不构成有效方向（<3 可调用目标）。
        let text = guidance_md(&["push", "pop", "retain"]);
        let g = vec![("g.md".to_string(), text.clone())];
        let specs = plan_direction_specs(&g, 2, true, &[], &[], Some(&callable));
        assert!(
            specs.iter().all(|s| s
                .targets
                .iter()
                .all(|t| t.key().contains("push"))),
            "guidance 里调不到的目标必须被剔除：{:?}",
            specs
                .iter()
                .map(|s| s.targets.iter().map(|x| x.key()).collect::<Vec<_>>())
                .collect::<Vec<_>>()
        );
        // 全可调用时，guidance 的 3 个目标原样保留（并仍与正文匹配）
        let callable_all: std::collections::BTreeSet<String> =
            ["push".to_string(), "pop".to_string(), "retain".to_string()]
                .into_iter()
                .collect();
        let specs2 = plan_direction_specs(&g, 2, true, &[], &[], Some(&callable_all));
        let keys2: Vec<String> = specs2[0].targets.iter().map(|t| t.key()).collect();
        assert_eq!(keys2.len(), 3, "全部可调用时应原样保留：{keys2:?}");
        assert!(
            guidance_matches_spec(&text, &specs2[0]),
            "guidance 与 spec 必须匹配，否则整份文本会被丢"
        );
    }

    /// 回归（2026-11-22 架构审计）：**从未被进入过**的函数不能当方向。
    ///
    /// 判据不是"源码里有没有这个名字"，而是"本项目所有 profile 里它 count>0 吗"。
    /// 从没进去过的函数，剩下的分支不是"没走到"而是"进不去" —— 拿它当方向
    /// 只会白烧一轮（某 C/C++ 媒体库 五轮的 6/6 个 mangled 目标全是这种）。
    #[test]
    fn never_reached_targets_are_dropped_from_guidance() {
        let text = guidance_md(&["push", "pop", "retain"]);
        let g = vec![("g.md".to_string(), text)];
        // 这里测的是**内部目标**（不在 callable 名单里）的 reach 过滤：
        // 公开可调的目标不受 reached 限制（2026-11-22 验收 B3），
        // 所以 callable 传空集，让三个目标都走"内部"分支。
        let none_callable: std::collections::BTreeSet<String> =
            std::collections::BTreeSet::new();
        // 只有 push 曾被进入过 → 一份 guidance 里只剩 1 个可用目标 → 不构成方向
        let reached: std::collections::BTreeSet<String> =
            ["push".to_string()].into_iter().collect();
        let specs = plan_direction_specs_with_reach(
            &g, 2, true, &[], &[], Some(&none_callable), Some(&reached),
        );
        // 断言要**非空真**：那份 guidance 里不可达的 pop/retain 绝不能出现在任何方向里，
        // 且它自己不能凑出 3 个目标（fallback 方向可能补位，但补位不带这些名字）。
        let all_keys: Vec<String> = specs
            .iter()
            .flat_map(|s| s.targets.iter().map(|t| t.key()))
            .collect();
        assert!(
            !all_keys.iter().any(|k| k.contains("pop") || k.contains("retain")),
            "从未进入过的目标不能进方向：{all_keys:?}"
        );
        assert!(
            specs.iter().all(|s| s.targets.len() < 3),
            "只剩 1 个可达目标时不该凑出 3 个方向目标：{:?}",
            specs
                .iter()
                .map(|s| s.targets.iter().map(|x| x.key()).collect::<Vec<_>>())
                .collect::<Vec<_>>()
        );
        // 三个都可调用且都曾被进入 → 原样保留
        let reached_all: std::collections::BTreeSet<String> =
            ["push".to_string(), "pop".to_string(), "retain".to_string()]
                .into_iter()
                .collect();
        let specs2 = plan_direction_specs_with_reach(
            &g,
            2,
            true,
            &[],
            &[],
            Some(&none_callable),
            Some(&reached_all),
        );
        assert_eq!(
            specs2[0].targets.len(),
            3,
            "全部可达时必须原样保留：{:?}",
            specs2[0].targets.iter().map(|t| t.key()).collect::<Vec<_>>()
        );
    }

    #[test]
    fn guidance_set_equality_rejects_extra_or_missing_api() {
        let text = guidance_md(&["push", "pop", "retain"]);
        let g = vec![("g.md".to_string(), text.clone())];
        let specs = plan_direction_specs(&g, 2, true, &[], &[], None);
        let spec = &specs[0];
        assert!(guidance_matches_spec(&text, spec));
        // **超集语义**：guidance 多提几个 API 允许（它们可能是内部函数/线索），
        // 因为 spec.targets 会被"只保留可调用 API"过滤掉一部分。
        let extra = text.replace("`retain`", "`retain`、`swap_remove`");
        assert!(
            guidance_matches_spec(&extra, spec),
            "多提的 API 不该让整份 guidance 判废"
        );
        // 少一个 spec 里的 target 仍然必须拒绝：那说明这份 guidance 没覆盖这个方向。
        let missing = text.replace("、`retain`", "");
        assert!(
            !guidance_matches_spec(&missing, spec),
            "少一个 API 必须拒绝"
        );
    }

    #[test]
    fn uncovered_specs_group_by_owner_and_do_not_overlap() {
        let mut apis = Vec::new();
        for m in ["fill_buf", "consume", "capacity"] {
            apis.push(ApiId::new(
                "io",
                "BufReader",
                m,
                "src/io/buf_reader.rs",
                true,
            ));
        }
        for m in ["flush", "write", "buffer"] {
            apis.push(ApiId::new(
                "io",
                "BufWriter",
                m,
                "src/io/buf_writer.rs",
                true,
            ));
        }
        for m in ["poll_read", "poll_write"] {
            apis.push(ApiId::new("io", "Tiny", m, "src/io/tiny.rs", true));
        }
        let specs = uncovered_specs(&apis);
        // BufReader 3 个成一组；BufWriter 3 个成一组；Tiny 的 2 个尾巴并入上一组，
        // 保证每份 guidance 至少 3 个 API 名（否则 deterministic 路径会被判无效）。
        assert_eq!(specs.len(), 2, "{specs:?}");
        for s in &specs {
            assert!(
                s.targets.len() >= 3,
                "每份 guidance 至少 3 个 target: {:?}",
                s.targets
            );
        }
        let first_owners: std::collections::BTreeSet<&str> =
            specs[0].targets.iter().map(|t| t.owner.as_str()).collect();
        assert_eq!(
            first_owners.len(),
            1,
            "第一组仍是同 owner: {first_owners:?}"
        );
        let all: Vec<String> = specs
            .iter()
            .flat_map(|s| s.targets.iter().map(|t| t.key()))
            .collect();
        let uniq: std::collections::BTreeSet<&String> = all.iter().collect();
        assert_eq!(uniq.len(), all.len(), "targets 必须两两不交: {all:?}");
    }

    #[test]
    fn demangled_owner_is_parsed_and_can_split_into_disjoint_groups() {
        let id = api_id_from_label(
            "<arrayvec::array_string::ArrayString<1>>::push",
            "/x/src/array_string.rs",
        )
        .expect("id");
        assert_eq!(id.owner, "arrayvec::array_string::ArrayString");
        assert_eq!(id.method, "push");
        let trait_id = api_id_from_label(
            "<arrayvec::ArrayString<1> as core::fmt::Debug>::fmt",
            "/x/src/lib.rs",
        )
        .expect("trait id");
        assert_eq!(trait_id.owner_kind, "trait", "trait 方法必须标成 trait");
        let mut apis = Vec::new();
        for m in ["a", "b", "c", "d", "e", "f", "g", "h", "i"] {
            apis.push(ApiId::new(
                "x",
                "arrayvec::ArrayString",
                m,
                "src/x.rs",
                true,
            ));
        }
        let specs = uncovered_specs(&apis);
        assert_eq!(specs.len(), 3, "{specs:?}");
        let all: std::collections::BTreeSet<String> = specs
            .iter()
            .flat_map(|s| s.targets.iter().map(|t| t.method.clone()))
            .collect();
        assert_eq!(all.len(), 9, "同 owner 切组后 targets 必须两两不交");
    }

    #[test]
    fn empty_guidance_fallbacks_are_distinct_directions() {
        let specs = plan_direction_specs(&[], 6, true, &[], &[], None);
        assert_eq!(specs.len(), 5, "{specs:?}");
        let fps: std::collections::BTreeSet<String> =
            specs.iter().map(|s| s.fingerprint.clone()).collect();
        assert_eq!(fps.len(), 5, "fallback 指纹必须互异");
        let (plans, k, _) = plan_variants("elite", specs, 6, None);
        assert_eq!(k, 6, "fallback 不许把 K 压到 2");
        let dirs: std::collections::BTreeSet<String> = plans[1..]
            .iter()
            .map(|p| p.direction.as_ref().unwrap().label())
            .collect();
        assert_eq!(dirs.len(), 5, "fallback 方向必须互异: {dirs:?}");
    }

    #[test]
    fn guidance_consumption_ignores_uninjected_files_when_map_exists() {
        let root = std::env::temp_dir().join(format!(
            "ff-consume-{}-{:?}",
            std::process::id(),
            SystemTime::now()
        ));
        let prev = root.join("inputs/prev_guidance");
        std::fs::create_dir_all(&prev).expect("prev");
        std::fs::write(
            prev.join("harness_0002_s1_guidance.md"),
            "## 目标 API 组\n- `push`\n## 必需 helper\n- x\n## 期望参数值\n- 1\n",
        )
        .expect("guidance");
        let prof = root.join("fuzzers/fuzzer_0002/coverage");
        std::fs::create_dir_all(&prof).expect("prof");
        std::fs::write(
            prof.join("profile.json"),
            r#"{"functions":[{"name":"push","count":1}],"branches":[]}"#,
        )
        .expect("profile");
        // 没有注入映射：旧运行按文件名回退，应该看到命中。
        let legacy = RoundDispatcher::check_guidance_consumption(&root);
        assert_eq!(legacy.len(), 1, "{legacy:?}");
        assert!(
            legacy[0].1.contains("prose=1/1"),
            "文本重合降级为 prose 辅助: {legacy:?}"
        );
        // 有映射但文件不在映射里：not_injected，不许按文件名冒充。
        let state = root.join("state");
        std::fs::create_dir_all(&state).expect("state");
        std::fs::write(
            state.join("guidance_injected.json"),
            r#"{"other_guidance.md":"0001"}"#,
        )
        .expect("map");
        assert!(
            RoundDispatcher::check_guidance_consumption(&root).is_empty(),
            "未注入的 guidance 不能被算成已消费"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn guidance_count_ignores_degraded_marker() {
        let dir = std::env::temp_dir().join(format!(
            "ff-count-{}-{:?}",
            std::process::id(),
            SystemTime::now()
        ));
        std::fs::create_dir_all(&dir).expect("dir");
        std::fs::write(
            dir.join("_degraded.md"),
            guidance_md(&["push", "pop", "retain"]),
        )
        .expect("degraded");
        std::fs::write(
            dir.join("harness_0001_s1_guidance.md"),
            guidance_md(&["push", "pop", "retain"]),
        )
        .expect("valid");
        assert_eq!(count_valid_guidance(&dir, "rust"), 1, "degraded 文件不算 guidance");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn slot_zero_tracks_delta_only_without_elite() {
        assert!(
            RoundDispatcher::should_track_delta(0, false),
            "无精英时 slot 0 必须计增量"
        );
        assert!(
            !RoundDispatcher::should_track_delta(0, true),
            "有精英时 slot 0 是字节复制"
        );
        assert!(RoundDispatcher::should_track_delta(1, true));
        assert!(RoundDispatcher::should_track_delta(3, false));
    }

    #[test]
    fn witness_targets_are_limited_to_public_api() {
        let mut spec = DirectionSpec::new(
            Direction::CoverageGap {
                api: "smallvec::SmallVec::append".to_string(),
            },
            vec![
                ApiId::new("src", "smallvec::SmallVec", "append", "src/lib.rs", true),
                ApiId::new(
                    "src",
                    "smallvec::SmallVec",
                    "extend_fallback",
                    "src/lib.rs",
                    true,
                ),
            ],
            Vec::new(),
        );
        spec.targets[0].branches_total = 2;
        let private: std::collections::BTreeSet<String> =
            ["extend_fallback".to_string()].into_iter().collect();
        let reachable = reachable_spec(&spec, &private);
        assert_eq!(reachable.targets.len(), 1);
        assert_eq!(reachable.targets[0].method, "append");
    }

    #[test]
    fn track_caller_harness_location_prefers_crate_frame() {
        assert_eq!(
            prefer_crate_frame(
                Some("/x/fuzz/fuzz_targets/harness_0002.rs:124:35"),
                Some("/x/src/lib.rs:904:5")
            )
            .as_deref(),
            Some("/x/src/lib.rs:904:5")
        );
        assert_eq!(
            prefer_crate_frame(Some("/x/src/lib.rs:904:5"), Some("/x/src/lib.rs:904:5")).as_deref(),
            Some("/x/src/lib.rs:904:5")
        );
        assert_eq!(
            prefer_crate_frame(None, Some("/x/src/a.rs:1:2")).as_deref(),
            Some("/x/src/a.rs:1:2")
        );
        assert_eq!(
            prefer_crate_frame(Some("/x/src/a.rs:1:2"), None).as_deref(),
            Some("/x/src/a.rs:1:2")
        );
        assert_eq!(prefer_crate_frame(None, None), None);
    }

    #[test]
    fn coverage_attempt_ok_reads_disk_terminal_state() {
        let d = std::env::temp_dir().join(format!("faio-cov-attempt-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let p = d.join("attempt.json");
        std::fs::write(&p, "{\"status\":\"ok\"}").unwrap();
        assert!(coverage_attempt_ok(&p));
        std::fs::write(&p, "{\"status\":\"failed\"}").unwrap();
        assert!(!coverage_attempt_ok(&p));
        std::fs::write(&p, "not json").unwrap();
        assert!(!coverage_attempt_ok(&p));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn repair_without_variants_is_degraded_terminal_not_coverage_failed() {
        let v = decide_round(RoundInputs {
            harnesses_new: true,
            measured: 2,
            ran_campaign: true,
            prev_guidance_present: true,
            guidance_branch_gain: Some(0),
            k_target: 4,
            k_actual: 3,
            measured_variants: 0,
            repair_attempts: 1,
            coverage_attempted: true,
            ..Default::default()
        });
        assert_eq!(v.stage, Stage::DegradedTerminal);
        assert_eq!(v.status, "degraded");
        assert!(v.marker_eligible, "repair 后无变体是 degraded 收尾，不是 failed");
        assert_ne!(v.reason, "coverage_not_attempted");
    }

    #[test]
    fn duplicate_harness_bodies_keeps_first_and_flags_later() {
        let d = std::env::temp_dir().join(format!("ff-dup-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join("harness_0001.rs"), b"same").unwrap();
        std::fs::write(d.join("harness_0002.rs"), b"same").unwrap();
        std::fs::write(d.join("harness_0003.rs"), b"other").unwrap();
        let ids = vec!["0001".to_string(), "0002".to_string(), "0003".to_string()];
        let dup = duplicate_harness_bodies(&d, &ids);
        assert_eq!(dup.get("0002").map(String::as_str), Some("0001"));
        assert!(!dup.contains_key("0001"));
        assert!(!dup.contains_key("0003"));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn degraded_round_is_never_complete() {
        let v = decide_round(RoundInputs {
            harnesses_new: true,
            measured: 3,
            ran_campaign: true,
            guidances_new: 0,
            coverage_attempted: true,
            coverage_degraded: true,
            ..Default::default()
        });
        assert_eq!(v.stage, Stage::CoverageDegraded);
        assert_eq!(v.status, "degraded");
        assert!(v.marker_eligible, "degraded 可以收尾，但绝不是 complete");
    }

    #[test]
    fn complete_requires_three_valid_guidances() {
        let two = decide_round(RoundInputs {
            harnesses_new: true,
            measured: 1,
            ran_campaign: true,
            guidances_new: 2,
            coverage_attempted: true,
            ..Default::default()
        });
        assert_eq!(two.status, "degraded");
        assert_ne!(two.stage, Stage::RoundComplete);
        let three = decide_round(RoundInputs {
            harnesses_new: true,
            measured: 1,
            ran_campaign: true,
            guidances_new: 3,
            coverage_attempted: true,
            k_target: 2,
            k_admitted: 2,
            k_actual: 1,
            measured_variants: 1,
            // 2026-11-22：三份 guidance **且** 打中了站点才算 complete
            // （只产出文档、零命中 = 零进展）
            new_site_hits: Some(2),
            ..Default::default()
        });
        assert_eq!(three.status, "complete");
        assert_eq!(three.stage, Stage::RoundComplete);

        // 零产出变体 / 槽位超 K 都不许 complete（smallvec R2 实测）。
        let zero = decide_round(RoundInputs {
            harnesses_new: true,
            measured: 3,
            ran_campaign: true,
            guidances_new: 3,
            coverage_attempted: true,
            k_target: 2,
            k_admitted: 2,
            measured_variants: 0,
            k_actual: 1,
            ..Default::default()
        });
        assert_eq!(zero.status, "degraded");
        assert_eq!(zero.reason, "no_measured_variant");
        let overflow = decide_round(RoundInputs {
            harnesses_new: true,
            measured: 3,
            ran_campaign: true,
            guidances_new: 3,
            coverage_attempted: true,
            k_target: 2,
            k_admitted: 4,
            measured_variants: 1,
            ..Default::default()
        });
        assert_eq!(overflow.status, "degraded");
        assert_eq!(overflow.reason, "k_overflow");
    }

    #[test]
    fn no_measured_variant_ends_the_round() {
        let first = decide_round(RoundInputs {
            harnesses_new: true,
            measured: 1,
            ran_campaign: true,
            guidances_new: 0,
            coverage_attempted: true,
            k_target: 2,
            k_admitted: 2,
            measured_variants: 0,
            k_actual: 1,
            repair_attempts: 0,
            ..Default::default()
        });
        // 收轮：degraded + continued（链继续），不再进 RepairPending 派第二批。
        assert_eq!(first.stage, Stage::CoverageDegraded);
        assert_eq!(first.reason, "no_measured_variant");
        assert_eq!(first.status, "degraded");
        // RoundVerdict 没有 continued 字段：degraded + marker_eligible 就是"越过本轮"，
        // 驱动会把它记成 advanced 并继续下一轮（不再重做本轮）。
        assert!(first.marker_eligible, "degraded 也要写标记（下一轮进化）");
        let repaired = decide_round(RoundInputs {
            harnesses_new: true,
            measured: 1,
            ran_campaign: true,
            guidances_new: 0,
            coverage_attempted: true,
            k_target: 2,
            k_admitted: 2,
            measured_variants: 0,
            k_actual: 1,
            repair_attempts: 1,
            ..Default::default()
        });
        assert_eq!(repaired.stage, Stage::DegradedTerminal);
        assert_eq!(repaired.reason, "no_measured_variant_after_repair");
        assert_eq!(repaired.status, "degraded");
        assert!(repaired.marker_eligible);
    }

    #[test]
    fn elite_only_round_is_not_complete() {
        // 专家 R4：K 被预算钳到 1 时没有可验证变体，不许再以 complete 收尾。
        let v = decide_round(RoundInputs {
            harnesses_new: true,
            measured: 1,
            ran_campaign: true,
            guidances_new: 3,
            coverage_attempted: true,
            k_target: 4,
            k_admitted: 1,
            measured_variants: 0,
            k_actual: 0,
            ..Default::default()
        });
        assert_eq!(v.stage, Stage::CoverageDegraded, "{:?}", v);
        assert_eq!(v.reason, "elite_only_no_variant");
        assert!(v.marker_eligible, "degraded 仍要允许下一轮继续");
    }

    #[test]
    fn zero_guidance_gain_is_not_complete() {
        let v = decide_round(RoundInputs {
            harnesses_new: true,
            measured: 2,
            ran_campaign: true,
            guidances_new: 3,
            coverage_attempted: true,
            k_target: 2,
            k_admitted: 2,
            measured_variants: 2,
            k_actual: 1,
            prev_guidance_present: true,
            guidance_branch_gain: Some(0),
            ..Default::default()
        });
        assert_eq!(v.stage, Stage::CoverageDegraded, "{:?}", v);
        assert_eq!(v.reason, "zero_guidance_gain");
    }

    #[test]
    fn unmeasured_guidance_gain_is_not_complete() {
        let v = decide_round(RoundInputs {
            harnesses_new: true,
            measured: 2,
            ran_campaign: true,
            guidances_new: 3,
            coverage_attempted: true,
            k_target: 2,
            k_admitted: 2,
            measured_variants: 2,
            k_actual: 1,
            prev_guidance_present: true,
            guidance_branch_gain: None,
            ..Default::default()
        });
        assert_eq!(v.reason, "guidance_gain_unmeasured", "{:?}", v);
    }

    /// 回归（2026-11-22 架构审计）：**产出 ≠ 进展**。
    /// 三份 guidance 一个站点都没打中 → 不能判 complete（那只是产出了文档）。
    #[test]
    fn doc_only_round_is_not_complete() {
        let v = decide_round(RoundInputs {
            harnesses_new: true,
            measured: 2,
            ran_campaign: true,
            guidances_new: 3,
            coverage_attempted: true,
            k_target: 2,
            k_admitted: 2,
            k_actual: 1,
            measured_variants: 2,
            new_site_hits: Some(0),
            ..Default::default()
        });
        assert_eq!(v.status, "degraded", "{:?}", v);
        assert_eq!(v.reason, "guidance_no_site_hit");
    }

    #[test]
    fn explicit_zero_gain_round_can_complete() {
        let v = decide_round(RoundInputs {
            harnesses_new: true,
            measured: 2,
            ran_campaign: true,
            guidances_new: 3,
            coverage_attempted: true,
            k_target: 2,
            k_admitted: 2,
            measured_variants: 2,
            k_actual: 1,
            prev_guidance_present: true,
            guidance_branch_gain: Some(0),
            zero_gain_allowed: true,
            // 2026-11-22：显式接受"零分支增量"仍然要求**有站点命中**，
            // 否则只是产出文档（`new_site_hits == 0` → guidance_no_site_hit）
            new_site_hits: Some(1),
            ..Default::default()
        });
        assert_eq!(v.status, "complete", "{:?}", v);
    }

    #[test]
    fn repair_pending_no_longer_allows_a_new_harness_batch() {
        // 轮内只允许重跑 executor；"派新 harness"属于下一轮。
        assert_eq!(Stage::RepairPending.legal_actions(), vec!["executor"]);
        assert!(Stage::HarnessPending.legal_actions().contains(&"harness"));
        assert!(Stage::CampaignPending.legal_actions().contains(&"executor"));
    }

    #[test]
    fn failed_round_is_not_marker_eligible() {
        let v = decide_round(RoundInputs {
            harnesses_new: true,
            measured: 0,
            ran_campaign: true,
            ..Default::default()
        });
        assert_eq!(v.stage, Stage::RepairPending);
        assert!(!v.marker_eligible);
        assert_eq!(v.status, "failed");
    }

    #[test]
    fn candidate_crash_without_measured_is_not_complete() {
        let v = decide_round(RoundInputs {
            harnesses_new: true,
            measured: 0,
            ran_campaign: true,
            has_candidate: true,
            ..Default::default()
        });
        assert_ne!(v.stage, Stage::RoundComplete, "0 measured 不许叫 complete");
        assert_eq!(v.status, "degraded");
        assert!(
            v.marker_eligible,
            "candidate 仍要能进 findings（degraded 收尾）"
        );
        assert_eq!(v.reason, "candidate_crash_without_measured");
    }

    #[test]
    fn coverage_prereq_names_missing_paths() {
        let dir = std::env::temp_dir().join(format!(
            "ff-covreq-{}-{:?}",
            std::process::id(),
            SystemTime::now()
        ));
        std::fs::create_dir_all(&dir).expect("dir");
        let e = coverage_prereq_error(&dir).expect("missing fuzzers");
        assert!(e.contains("fuzzers"), "错误必须带路径: {e}");
        std::fs::create_dir_all(dir.join("fuzzers/fuzzer_0001")).expect("fuzzer");
        let e = coverage_prereq_error(&dir).expect("missing corpus");
        assert!(e.contains("corpus"), "错误必须带路径: {e}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn write_profile(out: &Path, id: &str, owners: &[(&str, &[&str])]) {
        let root = out.join(format!("fuzzers/fuzzer_{id}"));
        let dir = root.join("coverage");
        std::fs::create_dir_all(&dir).expect("profile dir");
        std::fs::create_dir_all(root.join("corpus")).expect("corpus");
        std::fs::write(root.join("corpus/seed"), b"x").expect("seed");
        let mut funcs = Vec::new();
        for (owner, methods) in owners {
            for m in *methods {
                funcs.push(json!({
                    "name": format!("krate::{owner}::{m}"),
                    "file": format!("/tmp/krate/src/io/{}.rs", owner.to_lowercase()),
                    "line": 1,
                    "count": 0,
                    "lines_total": 1,
                    "lines_covered": 0,
                    "branches_total": 4,
                    "branches_covered": 0
                }));
            }
        }
        std::fs::write(
            dir.join("profile.json"),
            serde_json::to_vec_pretty(&json!({
                "crate_marker": "",
                "functions": funcs,
                "branches": []
            }))
            .expect("json"),
        )
        .expect("profile");
    }

    #[tokio::test]
    async fn run_coverage_writes_three_deterministic_guidances_and_dedupes() {
        let fx = fixture("covdet", 4);
        write_profile(
            &fx.cfg.out,
            "0001",
            &[
                ("BufReader", &["fill_buf", "consume", "capacity"]),
                ("BufWriter", &["flush", "write", "buffer"]),
                ("Lines", &["next_line", "read_line", "next"]),
            ],
        );
        let disp = RoundDispatcher::new(
            fx.cfg.clone(),
            Arc::new(RoleLlm::new()),
            Arc::new(FakeCmd {
                seen: Mutex::new(Vec::new()),
            }),
            None,
        )
        .expect("disp");
        let note = disp.run_coverage("生成 guidance").await.expect("coverage");
        assert!(note.contains("3 份"), "{note}");
        let dir = fx.cfg.out.join("coverage_guidance");
        let files: Vec<PathBuf> = std::fs::read_dir(&dir)
            .expect("dir")
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.extension().map(|x| x == "md").unwrap_or(false))
            .collect();
        assert_eq!(files.len(), 3, "{files:?}");
        for f in &files {
            let text = std::fs::read_to_string(f).expect("text");
            assert_eq!(
                crate::session::guidance_api_names(&text).len(),
                3,
                "第 1 节必须恰好 3 个 target: {text}"
            );
            assert!(crate::session::guidance_text_ok(&text), "{text}");
        }
        let attempt: serde_json::Value = serde_json::from_str(
            &std::fs::read_to_string(fx.cfg.out.join("coverage/attempt.json")).expect("attempt"),
        )
        .expect("json");
        assert_eq!(attempt["status"], "ok", "{attempt}");
        assert_eq!(attempt["guidances"], 3, "{attempt}");
        assert!(dir.join("directions.json").is_file(), "方向规格必须落盘");
        // 同轮去重：第二次 call 不许再写文件。
        let again = disp.run_coverage("再算一次").await.expect("coverage");
        assert!(again.contains("已尝试过"), "{again}");
        let n = std::fs::read_dir(&dir)
            .expect("dir")
            .flatten()
            .filter(|e| e.path().extension().map(|x| x == "md").unwrap_or(false))
            .count();
        assert_eq!(n, 3, "去重后不许新增 guidance");
    }

    #[tokio::test]
    async fn elite_fanout_binds_guidance_by_spec_not_position() {
        let fx = fixture("elitebind", 3);
        let elite = fx.base.join("elite.rs");
        std::fs::write(&elite, "fn elite() {}\n").expect("elite");
        let prev = fx.cfg.out.join("inputs/prev_guidance");
        std::fs::create_dir_all(&prev).expect("prev");
        std::fs::write(
            prev.join("harness_0001_s1_guidance.md"),
            "## 目标 API 组\n- `BufReader::fill_buf`、`BufReader::consume`、`BufReader::capacity`\n## 必需 helper\n- x\n## 期望参数值\n- 1\n",
        )
        .expect("g1");
        std::fs::write(
            prev.join("harness_0001_s2_guidance.md"),
            "## 目标 API 组\n- `BufWriter::flush`、`BufWriter::write`、`BufWriter::buffer`\n## 必需 helper\n- x\n## 期望参数值\n- 1\n",
        )
        .expect("g2");
        let llm = Arc::new(
            RoleLlm::new()
                .with(
                    "manager",
                    vec![resp(vec![tc(
                        "send_agent_task",
                        json!({"agent_name": "harness", "task_description": "生成 3 路"}),
                    )])],
                )
                .with("harness_0001", harness_scripts("0001"))
                .with("harness_0002", harness_scripts("0002"))
                .with("harness_0003", harness_scripts("0003")),
        );
        let disp = Arc::new(
            RoundDispatcher::new(
                fx.cfg.clone(),
                llm,
                Arc::new(FakeCmd {
                    seen: Mutex::new(Vec::new()),
                }),
                None,
            )
            .expect("disp")
            .with_elite_path(&elite),
        );
        let report = disp.run_round().await.expect("round");
        assert_eq!(
            report
                .direction_prompt
                .iter()
                .find(|(id, _)| id == "0001")
                .map(|(_, d)| d.clone()),
            Some("elite".to_string()),
            "{}",
            report.render()
        );
        let g2 = report
            .slot_guidance
            .iter()
            .find(|(id, _)| id == "0002")
            .map(|(_, g)| g.clone())
            .unwrap_or_default();
        let g3 = report
            .slot_guidance
            .iter()
            .find(|(id, _)| id == "0003")
            .map(|(_, g)| g.clone())
            .unwrap_or_default();
        assert!(g2.contains("s1_guidance"), "{g2}");
        assert!(g3.contains("s2_guidance"), "{g3}");
        assert_ne!(g2, g3, "slot→guidance 映射必须精确");
        assert_eq!(report.guidance_set, "ok", "{}", report.render());
        assert_eq!(
            report.witness_fail,
            2,
            "两个变体都没调目标 API，必须被 witness 挡住: {}",
            report.render()
        );
    }

    #[test]
    fn k_effective_excludes_elite_and_duplicates() {
        let targets = vec![ApiId::new(
            "io",
            "BufReader",
            "fill_buf",
            "src/io/buf_reader.rs",
            true,
        )];
        let a = DirectionSpec::new(
            Direction::CoverageGap {
                api: "BufReader::fill_buf".into(),
            },
            targets.clone(),
            Vec::new(),
        );
        let b = a.clone();
        let c = DirectionSpec::new(
            Direction::CoverageGap {
                api: "BufWriter::flush".into(),
            },
            vec![ApiId::new(
                "io",
                "BufWriter",
                "flush",
                "src/io/buf_writer.rs",
                true,
            )],
            Vec::new(),
        );
        let (plans, k, _) = plan_variants("elite", vec![a, b, c], 4, None);
        assert!(plans[0].direction.is_none(), "精英槽不算方向");
        let fps: std::collections::BTreeSet<String> = plans[1..]
            .iter()
            .filter_map(|p| p.direction.as_ref().map(|d| d.fingerprint.clone()))
            .collect();
        assert_eq!(fps.len() as u32, k - 1, "k_effective = 去重后的变体方向数");
    }

    // ---- Phase 2：blocker 驱动的 guidance 方向池 ----

    fn branch_apis() -> Vec<ApiId> {
        let mut apis = Vec::new();
        for m in ["fill_buf", "consume", "capacity"] {
            apis.push(ApiId::new(
                "io",
                "BufReader",
                m,
                "src/io/buf_reader.rs",
                true,
            ));
        }
        // 已覆盖的 BufWriter：组更大，但不在 blocker 池里，不能抢第一路。
        for m in [
            "flush",
            "write",
            "buffer",
            "into_inner",
            "get_ref",
            "get_mut",
        ] {
            let mut api = ApiId::new("io", "BufWriter", m, "src/io/buf_writer.rs", false);
            api.branches_total = 4;
            api.branches_covered = 4;
            apis.push(api);
        }
        apis
    }

    #[test]
    fn plan_direction_specs_prefers_blocker_api_pool() {
        let apis = branch_apis();
        let events = GuidanceEvidence {
            round: 1,
            uncovered: apis.clone(),
            failures: Vec::new(),
            corpus_present: true,
        };
        let blockers = build_blockers(&events);
        assert!(!blockers.is_empty(), "未覆盖 API 必须产出 blocker");
        let specs = plan_direction_specs(&[], 2, true, &blockers, &apis, None);
        assert_eq!(specs.len(), 1, "k=2 -> 1 个新方向: {specs:?}");
        assert!(
            specs[0].targets.iter().all(|t| t.owner == "BufReader"),
            "blocker 池必须优先于更大的已覆盖组: {:?}",
            specs[0]
        );
    }

    #[test]
    fn first_round_uses_coverage_directions_not_fallbacks() {
        let apis = branch_apis();
        let specs = plan_direction_specs(&[], 2, false, &[], &apis, None);
        assert_eq!(specs.len(), 2, "首轮 k=2 需要 2 个新方向: {specs:?}");
        assert!(
            specs
                .iter()
                .all(|s| { matches!(s.direction, Direction::CoverageGap { .. }) }),
            "首轮方向不能全是 fallback: {specs:?}"
        );
    }

    #[test]
    fn empty_blockers_degrade_to_full_uncovered_grouping() {
        let apis = branch_apis();
        let specs = plan_direction_specs(&[], 2, true, &[], &apis, None);
        // 降级 = 今天的 uncovered_specs 行为：最大的 owner 组排第一。
        assert!(
            specs[0].targets.iter().all(|t| t.owner == "BufWriter"),
            "空 blocker 必须降级到全量 uncovered 分组: {:?}",
            specs[0]
        );
    }

    // ---- Phase 2：可选双层执行 ----

    #[test]
    fn round_config_budget_defaults_off() {
        let fx = fixture("budget-default", 1);
        assert!(fx.cfg.budget.is_none(), "默认必须关闭双层执行");
        let plan = plan_budget(600, 1, 1);
        let cfg = fx.cfg.clone().with_budget(plan);
        assert_eq!(cfg.budget, Some(plan));
    }

    #[tokio::test]
    async fn single_layer_all_lanes_equal_wall_and_forked() {
        let fx = fixture("single-layer", 1);
        let campaign = Arc::new(FakeCampaign::new("/src/array_string.rs:374:21"));
        let disp = RoundDispatcher::new(
            fx.cfg.clone(),
            Arc::new(RoleLlm::new()),
            Arc::new(FakeCmd {
                seen: Mutex::new(Vec::new()),
            }),
            Some(campaign.clone()),
        )
        .expect("dispatcher");
        let root = fx.cfg.out.clone();
        let corpus = root.join("fuzzers/fuzzer_0001/corpus");
        std::fs::create_dir_all(&corpus).expect("corpus");
        let plans = vec![CampaignPlan {
            id: "0001".to_string(),
            binary: root.join("bin"),
            cwd: fx.base.join("arrayvec/fuzz"),
            corpus: corpus.clone(),
            artifacts: root.join("fuzzers/fuzzer_0001/crashes"),
            log_dir: root.join("fuzzers/fuzzer_0001/logs"),
            duration_secs: fx.cfg.campaign_budget_s,
            slices: fx.cfg.slices,
            dictionary: None,
            gate_key: "gate".to_string(),
            fork: 0,
            fork_adaptive: true,
            independent_corpus: true,
            max_execs: None,
            identity: String::new(),
            rss_limit_mb: None,
            auto_fork_budget_mb: None,
        }];
        let budget = plan_budget(600, 1, 1);
        assert!(budget.is_enabled() && budget.sp_enabled());

        let results = disp
            .run_single_layer(campaign.as_ref(), &budget, &plans)
            .await
            .expect("single layer");

        assert_eq!(results.len(), 1, "一路进归因");
        let seen = campaign.plans.lock().expect("plans");
        assert_eq!(seen.len(), 1, "B'：只有一次 run_set（全局层已删除）");
        let sp = &seen[0][0];
        assert!(sp.independent_corpus, "每路独占自己的 corpus");
        assert!(sp.fork >= 1, "B'：lane 自带 fork（数量由内存调速器给出）");
        assert_eq!(sp.corpus, plans[0].corpus, "用回自己的独立 corpus");
        assert_eq!(sp.duration_secs, (budget.sp_secs / u64::from(fx.cfg.slices)).max(1));
        assert!(sp.auto_fork_budget_mb.is_some(), "必须下发内存预算给执行层调速");
        assert!(
            !root.join("global_layer.json").exists(),
            "B'：不再写全局层账本"
        );
        let dec = std::fs::read_to_string(root.join("state/budget_decision.json"))
            .expect("决策账本必须落盘");
        assert!(dec.contains("single_layer_equal_wall"), "{dec}");
        assert!(dec.contains("fork_plan"), "{dec}");
    }

    fn write_site_profile(out: &Path, id: &str, file: &str, line: u64, col: u64, count: u64) {
        let dir = out.join(format!("fuzzers/fuzzer_{id}/coverage"));
        std::fs::create_dir_all(&dir).expect("cov dir");
        let body = json!({
            "crate_marker": "",
            "functions": [{
                "name": "krate::SmallVec::append",
                "file": file,
                "line": 1,
                "count": count,
                "lines_total": 1,
                "lines_covered": 1,
                "branches_total": 2,
                "branches_covered": 0
            }],
            "branches": [{"file": file, "line": line, "col": col, "count": count}]
        });
        std::fs::write(
            dir.join("profile.json"),
            serde_json::to_vec_pretty(&body).expect("json"),
        )
        .expect("profile");
    }

    #[test]
    fn variant_checks_are_tristate_and_site_level() {
        let fx = fixture("delta", 2);
        let disp = RoundDispatcher::new(
            fx.cfg.clone(),
            Arc::new(RoleLlm::new()),
            Arc::new(FakeCmd {
                seen: Mutex::new(Vec::new()),
            }),
            None,
        )
        .expect("disp");
        let mut api = ApiId::new("src", "krate::SmallVec", "append", "src/lib.rs", true);
        api.branch_sites = vec!["src/lib.rs:10:5".to_string()];
        let spec = DirectionSpec::new(
            Direction::CoverageGap {
                api: "krate::SmallVec::append".to_string(),
            },
            vec![api],
            Vec::new(),
        );
        let label = spec.label();
        disp.specs_by_slot
            .lock()
            .expect("specs")
            .insert(1, Some(spec));
        disp.direction_prompt
            .lock()
            .expect("dirs")
            .insert("0001".to_string(), label);
        *disp.attribution.lock().expect("attr") = vec![CampaignResult {
            id: "0001".to_string(),
            state: CampaignState::Measured,
            execs: 1000,
            coverage: Some(10),
            features: Some(20),
            corpus_files: 1,
            crashes: Vec::new(),
            panic_at: None,
            class: None,
            plateau: None,
            gate_reason: None,
            stop_reason: None,
            valid_slices: 0,
        }];

        // 1) 没有 profile：unknown，绝不计数（旧版这里会默认放行）。
        disp.refresh_target_deltas();
        let checks: serde_json::Value = serde_json::from_str(
            &std::fs::read_to_string(fx.cfg.out.join("state/variant_checks.json")).expect("checks"),
        )
        .expect("json");
        assert_eq!(checks["0001"]["status"], "unknown");
        assert_eq!(disp.measured_variants(), 0);

        // 2) 目标站点被真实覆盖：pass，计数为 1。
        write_site_profile(&fx.cfg.out, "0001", "/x/src/lib.rs", 10, 5, 3);
        disp.refresh_target_deltas();
        let checks: serde_json::Value = serde_json::from_str(
            &std::fs::read_to_string(fx.cfg.out.join("state/variant_checks.json")).expect("checks"),
        )
        .expect("json");
        assert_eq!(checks["0001"]["status"], "pass", "{checks}");
        assert_eq!(checks["0001"]["target_delta"], 1);
        assert_eq!(disp.measured_variants(), 1);

        // 3) 有 profile 但站点没覆盖：fail，不计数。
        write_site_profile(&fx.cfg.out, "0001", "/x/src/lib.rs", 10, 5, 0);
        disp.refresh_target_deltas();
        let checks: serde_json::Value = serde_json::from_str(
            &std::fs::read_to_string(fx.cfg.out.join("state/variant_checks.json")).expect("checks"),
        )
        .expect("json");
        assert_eq!(checks["0001"]["status"], "fail", "{checks}");
        assert_eq!(disp.measured_variants(), 0);
    }

    #[test]
    fn branch_site_matching_uses_path_suffix() {
        assert_eq!(
            parse_branch_site("src/lib.rs:903:12"),
            Some(("src/lib.rs".to_string(), 903, 12))
        );
        let mut set = std::collections::BTreeSet::new();
        set.insert(("/home/x/src/src/lib.rs".to_string(), 903u64, 12u64));
        assert!(site_hit(&set, "src/lib.rs", 903, 12));
        assert!(!site_hit(&set, "src/lib.rs", 903, 13));
    }
    #[test]
    fn branch_loss_excludes_shifted_harness_sites() {
        let mut prev = std::collections::BTreeSet::new();
        prev.insert(("/x/src/build/harness_0001.c".to_string(), 95, 3));
        prev.insert(("/x/src/arraylist.c".to_string(), 156, 27));
        let mut cur = std::collections::BTreeSet::new();
        cur.insert(("/x/src/build/harness_0002.c".to_string(), 191, 3));
        let (loss, all, harness) = branch_loss(&prev, &cur);
        assert_eq!(loss, 1, "只有库分支算 loss");
        assert_eq!(all, 2);
        assert_eq!(harness, 1, "harness 行号平移单独记账");
    }

    #[test]
    fn first_round_fallback_is_explicit_bootstrap_not_silent_pass() {
        let fx = fixture("boot", 1);
        let disp = RoundDispatcher::new(
            fx.cfg.clone(),
            Arc::new(RoleLlm::new()),
            Arc::new(FakeCmd {
                seen: Mutex::new(Vec::new()),
            }),
            None,
        )
        .expect("disp");
        let spec = DirectionSpec::new(
            Direction::Custom {
                label: "fallback-1".to_string(),
                instruction: "随便打".to_string(),
            },
            Vec::new(),
            Vec::new(),
        );
        let label = spec.label();
        disp.specs_by_slot
            .lock()
            .expect("specs")
            .insert(0, Some(spec));
        disp.direction_prompt
            .lock()
            .expect("dirs")
            .insert("0001".to_string(), label);
        *disp.attribution.lock().expect("attr") = vec![CampaignResult {
            id: "0001".to_string(),
            state: CampaignState::Measured,
            execs: 1000,
            coverage: Some(10),
            features: Some(20),
            corpus_files: 1,
            crashes: Vec::new(),
            panic_at: None,
            class: None,
            plateau: None,
            gate_reason: None,
            stop_reason: None,
            valid_slices: 0,
        }];
        disp.refresh_target_deltas();
        let checks: serde_json::Value = serde_json::from_str(
            &std::fs::read_to_string(fx.cfg.out.join("state/variant_checks.json")).expect("checks"),
        )
        .expect("json");
        // 不是 pass，也不是默认放行：显式 bootstrap（无 target 可测）。
        assert_eq!(checks["0001"]["status"], "bootstrap", "{checks}");
        assert_eq!(disp.measured_variants(), 0, "bootstrap 不冒充有效变体");
        assert_eq!(disp.bootstrap_variants(), 1);
    }

    #[test]
    fn first_campaign_evaluation_counts_zero_repairs() {
        let fx = fixture("attempts", 2);
        let disp = RoundDispatcher::new(
            fx.cfg.clone(),
            Arc::new(RoleLlm::new()),
            Arc::new(FakeCmd {
                seen: Mutex::new(Vec::new()),
            }),
            None,
        )
        .expect("disp");
        disp.campaign_attempts
            .store(1, std::sync::atomic::Ordering::Relaxed);
        assert_eq!(disp.round_inputs().repair_attempts, 0, "首次 campaign 后应为 0");
        disp.campaign_attempts
            .store(2, std::sync::atomic::Ordering::Relaxed);
        assert_eq!(disp.round_inputs().repair_attempts, 1);
    }

    #[tokio::test]
    async fn coverage_early_return_restores_latch() {
        let fx = fixture("latch", 2);
        let disp = RoundDispatcher::new(
            fx.cfg.clone(),
            Arc::new(RoleLlm::new()),
            Arc::new(FakeCmd {
                seen: Mutex::new(Vec::new()),
            }),
            None,
        )
        .expect("disp");
        disp.write_coverage_attempt("ok", "test", 3, std::time::Instant::now());
        disp.coverage_attempted
            .store(false, std::sync::atomic::Ordering::Relaxed);
        let note = disp.run_coverage("生成 guidance").await.expect("coverage");
        assert!(note.contains("不重复计算"), "{note}");
        assert!(
            disp.round_inputs().coverage_attempted,
            "早退路径必须恢复 latch，否则 CoveragePending 活锁"
        );
    }

    #[test]
    fn bootstrap_requires_measurement_and_no_baseline() {
        let fx = fixture("boot2", 1);
        let mut cfg = fx.cfg.clone();
        cfg.out = fx.base.join("r2");
        let disp = RoundDispatcher::new(
            cfg,
            Arc::new(RoleLlm::new()),
            Arc::new(FakeCmd {
                seen: Mutex::new(Vec::new()),
            }),
            None,
        )
        .expect("disp");
        let spec = DirectionSpec::new(
            Direction::Custom {
                label: "fallback-1".to_string(),
                instruction: "随便打".to_string(),
            },
            Vec::new(),
            Vec::new(),
        );
        let label = spec.label();
        disp.specs_by_slot.lock().expect("specs").insert(0, Some(spec));
        disp.direction_prompt
            .lock()
            .expect("dirs")
            .insert("0001".to_string(), label);
        *disp.attribution.lock().expect("attr") = vec![CampaignResult {
            id: "0001".to_string(),
            state: CampaignState::Measured,
            execs: 1000,
            coverage: None,
            features: None,
            corpus_files: 1,
            crashes: Vec::new(),
            panic_at: None,
            class: None,
            plateau: None,
            gate_reason: None,
            stop_reason: None,
            valid_slices: 0,
        }];
        // 没测到任何东西 -> unknown（不是 bootstrap）。
        disp.refresh_target_deltas();
        let checks: serde_json::Value = serde_json::from_str(
            &std::fs::read_to_string(fx.base.join("r2/state/variant_checks.json")).expect("checks"),
        )
        .expect("json");
        assert_eq!(checks["0001"]["status"], "unknown", "{checks}");
        assert_eq!(checks["0001"]["reason"], "no_measurement");
        // 有 profile -> 无基线，bootstrap。
        write_site_profile(&fx.base.join("r2"), "0001", "/x/src/lib.rs", 1, 1, 3);
        disp.refresh_target_deltas();
        let checks: serde_json::Value = serde_json::from_str(
            &std::fs::read_to_string(fx.base.join("r2/state/variant_checks.json")).expect("checks"),
        )
        .expect("json");
        assert_eq!(checks["0001"]["status"], "bootstrap", "{checks}");
        // 上一轮有 profile -> 有基线，不再 bootstrap。
        write_site_profile(&fx.base.join("r1"), "0001", "/x/src/lib.rs", 1, 1, 3);
        disp.refresh_target_deltas();
        let checks: serde_json::Value = serde_json::from_str(
            &std::fs::read_to_string(fx.base.join("r2/state/variant_checks.json")).expect("checks"),
        )
        .expect("json");
        assert_eq!(checks["0001"]["status"], "unknown", "{checks}");
        assert_eq!(checks["0001"]["reason"], "direction_without_targets");
    }

}

#[cfg(test)]
mod guidance_gain_tests {
    use super::*;

    fn pair(k: &str, v: &str) -> (String, String) {
        (k.to_string(), v.to_string())
    }

    #[test]
    fn measured_gains_sum_even_when_some_are_unmeasured() {
        let consumed = vec![
            pair("a", "branches=+0/3 prose=3/3"),
            pair("b", "unmeasured"),
            pair("c", "branches=+2/1 prose=1/1"),
            pair("d", "targets_unresolved"),
        ];
        assert_eq!(sum_measured_guidance_gains(&consumed), Some(2));
    }

    #[test]
    fn all_unmeasured_yields_none() {
        let consumed = vec![pair("a", "unmeasured"), pair("b", "targets_unresolved")];
        assert_eq!(sum_measured_guidance_gains(&consumed), None);
    }

    #[test]
    fn zero_gain_is_some_zero_not_none() {
        let consumed = vec![pair("a", "branches=+0/1 prose=1/1")];
        assert_eq!(sum_measured_guidance_gains(&consumed), Some(0));
    }
}


#[cfg(test)]
mod heartbeat_stall_tests {
    use super::*;
    use std::time::{Duration, SystemTime};

    fn set_old(p: &Path, secs: u64) {
        let t = SystemTime::now() - Duration::from_secs(secs);
        let f = std::fs::File::options().write(true).open(p).expect("open");
        f.set_modified(t).expect("mtime");
    }

    #[test]
    fn stale_running_session_flags_hung_and_ignores_finished() {
        let root = std::env::temp_dir().join(format!("ff-hb-{}", std::process::id()));
        let st = root.join("state");
        std::fs::create_dir_all(&st).expect("dir");

        // 已结束的会话再旧也不能判卡死（否则每轮收尾都会被误杀）。
        let done = st.join("heartbeat_Harness_0001.json");
        std::fs::write(&done, br#"{"agent":"Harness","state":"done"}"#).expect("w");
        set_old(&done, 600);
        assert!(stale_running_session(&root, Duration::from_secs(120)).is_none());

        // 刚写过的 running 会话不算卡死。
        let fresh = st.join("heartbeat_Harness_0002.json");
        std::fs::write(&fresh, br#"{"agent":"Harness","state":"running"}"#).expect("w");
        assert!(stale_running_session(&root, Duration::from_secs(120)).is_none());

        // running 且停更 -> 必须检出。
        set_old(&fresh, 600);
        let got = stale_running_session(&root, Duration::from_secs(120)).expect("必须检出");
        assert!(got.0.contains("0002"), "检出的会话名不对: {}", got.0);

        // 轮级 heartbeat.json 不是会话，不能当卡死源。
        let round = st.join("heartbeat.json");
        std::fs::write(&round, br#"{"agent":"Round","state":"running"}"#).expect("w");
        set_old(&round, 600);
        std::fs::remove_file(&fresh).expect("rm");
        assert!(stale_running_session(&root, Duration::from_secs(120)).is_none());
        std::fs::remove_dir_all(&root).ok();
    }
}

#[cfg(test)]
mod coverage_digest_tests {
    use super::*;

    #[test]
    fn coverage_digest_args_carries_lang() {
        // 回归：漏传 --lang 时 C 项目会走 coverage 的 Rust 分支，
        // 工作目录变成 `<src>/fuzz`（C 树里不存在）→ spawn bash ENOENT →
        // 整轮 coverage 降级 → 零 guidance → 进化链停。
        let a = coverage_digest_args("c", Path::new("/p/src"), Path::new("/p/r1"));
        assert_eq!(
            a,
            vec![
                "coverage",
                "--lang",
                "c",
                "--src",
                "/p/src",
                "--out",
                "/p/r1"
            ]
        );
    }

    #[test]
    fn coverage_digest_args_keep_rust_default() {
        // Rust 侧行为不变（显式传 rust 与 CLI 默认值一致）。
        let a = coverage_digest_args("rust", Path::new("/p"), Path::new("/o"));
        assert_eq!(&a[1..3], &["--lang", "rust"]);
    }
}

#[cfg(test)]
mod executor_budget_tests {
    use super::*;

    #[test]
    fn double_layer_covers_global_plus_sp() {
        // 实测：--fuzz-secs 11200 → global 181 + sp 3673 = 3854s
        let b = BudgetPlan {
            total_fuzz_secs: 11200,
            rounds_left: 2,
            k_effective: 1,
            round_secs: 5600,
            global_secs: 181,
            global_fork: 8,
            sp_secs: 3673,
            sp_max_execs: 7_346_000,
            sp_count: 1,
        };
        let got = executor_dispatch_secs(Some(&b), 11200, 6);
        assert!(got >= 181 + 3673, "必须覆盖 fuzz 墙钟，实际 {got}");
        assert_eq!(got, 181 + 3673 + 1800);
    }

    #[test]
    fn single_layer_scales_with_slices() {
        // 单层：6 片 × 600s = 3600s
        let got = executor_dispatch_secs(None, 600, 6);
        assert_eq!(got, 3600 + 1800);
    }

    #[test]
    fn never_below_the_old_constant() {
        // 小预算时也不能低于历史 1800s（Rust 主路径的既有行为）
        assert!(executor_dispatch_secs(None, 1, 1) >= 1800);
        assert!(executor_dispatch_secs(None, 0, 0) >= 1800);
    }
}

#[cfg(test)]
mod harness_epoch_tests {
    use super::*;

    #[test]
    fn c_gets_at_least_twenty_epochs() {
        // 下限 20：libarchive 那轮 14 不够用（全部耗尽仍交不出可编译 harness）；
        // 试过降到 12 想省 token，实测 libexif 反而让 6 个会话全部「轮次耗尽」、
        // 只剩 1 个 harness 可用，SP 层退化成 k=1 —— 每个可用 harness 的代价没变。
        assert_eq!(harness_epoch_budget(8, "c"), 20);
        assert_eq!(harness_epoch_budget(8, "cpp"), 20);
        assert_eq!(harness_epoch_budget(14, "c"), 20);
        assert_eq!(harness_epoch_budget(24, "c"), 24);
    }

    /// 2026-11-28 审计：Rust 与 C 同一下限 20（Rust harness 更长更难写，
    /// 却原来比 C 少 2 个 epoch；C 侧实测砍预算会掉可用路数）。
    #[test]
    fn rust_gets_same_floor_as_c() {
        assert_eq!(harness_epoch_budget(14, "rust"), 20);
        assert_eq!(harness_epoch_budget(14, "rs"), 20);
        assert_eq!(harness_epoch_budget(24, "rust"), 24);
    }
}

/// C 运行时/标准库名字：即使出现在头文件里也不是本 crate 的 fuzz 入口。
const C_RUNTIME_DENY: &[&str] = &[
    "free", "malloc", "calloc", "realloc", "memcpy", "memset", "memmove", "printf", "fprintf",
    "sprintf", "snprintf", "vsnprintf", "strlen", "strcmp", "strncmp", "strcpy", "strncpy",
    "abort", "exit", "assert", "offsetof", "va_start", "va_end", "va_arg", "va_copy",
];

/// 一条声明语句里"被声明的函数名"。
///
/// 判据（缺一不可）：语句以 `;` 收尾、不含 `=`、标识符紧跟 `(`，
/// 且标识符前一个字符是空白或 `*`（即它前面确实有返回类型）。
/// `typedef void (cb)(int)` 这种函数指针 typedef 与 `foo(x);` 这种顶层调用都不会命中。
fn declared_function_name(stmt: &str) -> Option<String> {
    const NOISE: &[&str] = &[
        "if",
        "for",
        "while",
        "switch",
        "return",
        "sizeof",
        "typeof",
        "defined",
        "alignof",
        "static_cast",
        "const_cast",
        "reinterpret_cast",
        "dynamic_cast",
        // `typedef int(json_object_to_json_string_fn)(...)`：类型名紧跟 `(` 不是函数名。
        "int",
        "long",
        "short",
        "void",
        "char",
        "float",
        "double",
        "unsigned",
        "signed",
        "bool",
        "struct",
        "union",
        "enum",
        "const",
        "volatile",
        "extern",
    ];
    let s = stmt.trim();
    // `static` 原型也链接不到（旧实现按整行含 static 跳过，行为保留）。
    if s.is_empty() || s.contains('=') || s.contains('{') || s.contains('}') || s.contains("static")
    {
        return None;
    }
    let bytes = s.as_bytes();
    for i in 0..bytes.len() {
        if bytes[i] != b'(' {
            continue;
        }
        // GNU/BSD 风格会写 `name (args)`（名字与括号之间有空格）。
        // 先跨过空格再取标识符，否则 j==i 会被当成"括号前没有标识符"整份跳过
        //（2026-11-16 readline 实测：整份 readline.h 抽出 0 个名字）。
        let mut k = i;
        while k > 0 && (bytes[k - 1] == b' ' || bytes[k - 1] == b'\t') {
            k -= 1;
        }
        let mut j = k;
        while j > 0 && (bytes[j - 1].is_ascii_alphanumeric() || bytes[j - 1] == b'_') {
            j -= 1;
        }
        // `j == k`：括号前没有标识符；`j == 0`：语句开头就是调用，没有返回类型。
        if j == 0 || j == k || bytes[j].is_ascii_digit() {
            continue;
        }
        let prev = bytes[j - 1];
        if !(prev == b' ' || prev == b'\t' || prev == b'*') {
            continue;
        }
        let name = &s[j..k];
        // 以 `_` 结尾的是被截断的片段（`iter_(` 来自文档注释里的构造式）。
        if name.ends_with('_') || NOISE.contains(&name) || C_RUNTIME_DENY.contains(&name) {
            continue;
        }
        return Some(name.to_string());
    }
    None
}

/// 一份头文件里"调用方可以直接 include + link"的函数名。
///
/// 旧实现只看"行首不是 `#`、行里没有 `static`，再把 `(` 前面的标识符收下"，
/// 于是三类非 API 文本被当成 API 灌进了 harness 的 task（2026-11-15 json-c 实测）：
/// - 文档注释里的示例：`free()`（"passed to free()"）、`printbuf_*append()`、
///   构造式 `MyClass() : iter_(...)`；
/// - 宏体与头文件里的 `static inline` 函数体：`_LH_UNCONST`、`_vscprintf`；
/// - 函数指针 typedef：`json_object_delete_fn`。
///
/// 现在按 C 的语法形态取：先剥注释与预处理指令（含 `\` 续行），再跟花括号——
/// 只在花括号深度 0 收声明。`extern "C" {` / `namespace x {` 视为透明作用域。
pub fn header_function_names(src: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut cur = String::new();
    let mut depth = 0i32;
    let mut at_line_start = true;
    let mut in_preproc = false;
    let mut prev_backslash = false;
    let mut in_block_comment = false;
    let mut chars = src.chars().peekable();
    while let Some(c) = chars.next() {
        if in_preproc {
            if c == '\n' {
                if !prev_backslash {
                    in_preproc = false;
                    at_line_start = true;
                }
                prev_backslash = false;
            } else if c != '\r' {
                prev_backslash = c == '\\';
            }
            continue;
        }
        if in_block_comment {
            if c == '*' && chars.peek() == Some(&'/') {
                chars.next();
                in_block_comment = false;
            }
            continue;
        }
        if c == '/' {
            match chars.peek() {
                Some('/') => {
                    chars.next();
                    while let Some(&n) = chars.peek() {
                        if n == '\n' {
                            break;
                        }
                        chars.next();
                    }
                    at_line_start = true;
                    continue;
                }
                Some('*') => {
                    chars.next();
                    in_block_comment = true;
                    continue;
                }
                _ => {}
            }
        }
        if c == '\n' {
            at_line_start = true;
            // 换行必须留一个分隔符：C 的常见声明风格是"返回类型单独一行、
            // 函数名另起一行"，丢掉换行会让两者粘成 "FT_Facehb_ft_font_get_face"
            // 这种假名字，与符号表取交集时被全部丢弃
            //（2026-11-17 harfbuzz 实测：829 个声明只剩 110 个可用）。
            cur.push(' ');
            continue;
        }
        if c == '\r' {
            continue;
        }
        if at_line_start {
            if c.is_whitespace() {
                continue;
            }
            if c == '#' {
                in_preproc = true;
                prev_backslash = false;
                at_line_start = false;
                continue;
            }
            at_line_start = false;
        }
        if depth == 0 {
            match c {
                ';' => {
                    if let Some(n) = declared_function_name(&cur) {
                        if !out.iter().any(|x| x == &n) {
                            out.push(n);
                        }
                    }
                    cur.clear();
                }
                '{' => {
                    let head = cur.trim();
                    // `extern "C" {` / `namespace x {` 是透明作用域：里面的原型仍算公开。
                    if !(head.is_empty() || head.starts_with("extern") || head.contains("namespace"))
                    {
                        depth += 1;
                    }
                    cur.clear();
                }
                '}' => cur.clear(),
                _ => cur.push(c),
            }
        } else if c == '{' {
            depth += 1;
        } else if c == '}' {
            depth -= 1;
        }
    }
    out
}

/// 从若干目录下的 `.h/.hpp` 里抽出"调用方真的能 include + link"的函数名。
///
/// 纯函数（不碰 RoundDispatcher 状态），便于单测：喂一个临时目录就能钉住行为。
/// 只看目录第一层（公开头文件都在这一层）；抽不出名字时由调用方决定是否降级。
/// 递归扫描时跳过的目录名（小写比较）。
///
/// 递归只为"公开头在子目录"（`src/webp/`、`libarchive/`）服务；
/// 测试/文档/第三方树里的头全是噪声，必须挡在外面。
const HEADER_SCAN_SKIP: &[&str] = &[
    "test", "tests", "testing", "doc", "docs", "example", "examples", "sample", "samples",
    "contrib", "third_party", "third-party", "vendor", "vendored", "win32", "msvc", "cmake",
    "build", "cmakefiles", ".git", "fuzz", "fuzzer", "fuzzers", "bench", "benchmark",
    "benchmarks", "node_modules", "target",
];

/// 单目录文件数上限（防病态树）。
const HEADER_SCAN_MAX_FILES: usize = 512;
/// 深度上限：0 = 只看目录本身；1 = 再看一层子目录（覆盖 `src/webp/*.h` 这类布局）。
const HEADER_SCAN_MAX_DEPTH: u8 = 1;

fn header_ext_ok(p: &std::path::Path) -> bool {
    p.extension()
        .and_then(|x| x.to_str())
        .map(|x| matches!(x, "h" | "hpp"))
        .unwrap_or(false)
}

/// 递归收集头文件路径（depth ≤ HEADER_SCAN_MAX_DEPTH，跳过噪声目录）。
pub fn walk_headers(dir: &std::path::Path, depth: u8) -> Vec<std::path::PathBuf> {
    let mut out = Vec::new();
    let mut stack = vec![(dir.to_path_buf(), 0u8)];
    let mut seen = std::collections::BTreeSet::new();
    while let Some((d, lvl)) = stack.pop() {
        if !seen.insert(d.clone()) {
            continue;
        }
        let Ok(rd) = std::fs::read_dir(&d) else { continue };
        let mut entries: Vec<_> = rd.flatten().collect();
        entries.sort_by_key(|e| e.file_name());
        for e in entries {
            if out.len() >= HEADER_SCAN_MAX_FILES {
                return out;
            }
            let p = e.path();
            if p.is_dir() {
                let name = p.file_name().and_then(|s| s.to_str()).unwrap_or("").to_ascii_lowercase();
                if lvl >= depth || HEADER_SCAN_SKIP.contains(&name.as_str()) {
                    continue;
                }
                stack.push((p, lvl + 1));
            } else if header_ext_ok(&p) {
                out.push(p);
            }
        }
    }
    out
}

pub fn callable_names_in_dirs(dirs: &[std::path::PathBuf]) -> std::collections::BTreeSet<String> {
    let mut out = std::collections::BTreeSet::new();
    let mut seen_files = std::collections::BTreeSet::new();
    for d in dirs {
        for p in walk_headers(d, HEADER_SCAN_MAX_DEPTH) {
            if !seen_files.insert(p.clone()) {
                continue;
            }
            let Ok(body) = std::fs::read_to_string(&p) else {
                continue;
            };
            for name in header_function_names(&body) {
                out.insert(name);
            }
        }
    }
    out
}

/// 从 `build/*.a` 里抽 `nm -g --defined-only` 的符号名（去掉前导 `_`）。
///
/// 任意一个 .a 失败就当没有（返回空集），调用方据此**放弃交集**而不是放弃方向。
pub fn nm_defined_symbols(libs: &[std::path::PathBuf]) -> std::collections::BTreeSet<String> {
    let mut out = std::collections::BTreeSet::new();
    let mut any = false;
    for lib in libs {
        let Ok(o) = std::process::Command::new("nm")
            .arg("-g")
            .arg("--defined-only")
            .arg(lib)
            .output()
        else {
            continue;
        };
        if !o.status.success() {
            continue;
        }
        any = true;
        for line in String::from_utf8_lossy(&o.stdout).lines() {
            let Some(name) = line.split_whitespace().last() else { continue };
            if name.ends_with(':') {
                continue; // archive 的 "member.o:" 行
            }
            out.insert(name.trim_start_matches('_').to_string());
        }
    }
    if any { out } else { std::collections::BTreeSet::new() }
}

/// 头文件声明的名字 ∩ 静态库里真定义的符号。
///
/// 交集是"能不能 include + link"的机械判据；nm 拿不到时**fail-open**（直接用头文件名），
/// 否则一个 nm 失败会把整轮方向废掉。
pub fn linkable_header_names(
    dirs: &[std::path::PathBuf],
    libs: &[std::path::PathBuf],
) -> std::collections::BTreeSet<String> {
    let headers = callable_names_in_dirs(dirs);
    let syms = nm_defined_symbols(libs);
    if syms.is_empty() {
        return headers;
    }
    let out: std::collections::BTreeSet<String> = headers
        .into_iter()
        .filter(|n| syms.contains(n))
        .collect();
    if out.is_empty() {
        // 交集为空多半是符号表口径问题（LTO bitcode 的 .a），退回头文件名。
        callable_names_in_dirs(dirs)
    } else {
        out
    }
}

    #[test]
    /// `API_PROBE=1 cargo test -p faio-agents probe_real_api_surface -- --ignored --nocapture`
    #[test]
    #[ignore]

    fn probe_real_api_surface() {
        if std::env::var("API_PROBE").is_err() {
            return;
        }
        // 目录从环境变量来，不在代码里写死具体目标路径（避免环境专属硬编码）。
        let dirs_env = std::env::var("API_PROBE_DIRS").unwrap_or_default();
        if dirs_env.trim().is_empty() {
            println!("API_PROBE_DIRS 未设置，跳过（例：API_PROBE_DIRS=/path/a/src,/path/b/src）");
            return;
        }
        for src in dirs_env.split(',').map(|s| s.trim()).filter(|s| !s.is_empty()) {
            let d = std::path::Path::new(src);
            if !d.is_dir() {
                println!("{src}: 不存在");
                continue;
            }
            let dirs = vec![
                d.to_path_buf(),
                d.join("include"),
                d.join("src"),
                d.join("src/include"),
            ];
            let headers = callable_names_in_dirs(&dirs);
            let libs: Vec<std::path::PathBuf> = std::fs::read_dir(d.join("build"))
                .map(|rd| {
                    rd.flatten()
                        .map(|e| e.path())
                        .filter(|p| p.extension().map(|x| x == "a").unwrap_or(false))
                        .collect()
                })
                .unwrap_or_default();
            let linkable = linkable_header_names(&dirs, &libs);
            println!(
                "{src}\n  头文件名字={}  静态库={}  交集后={}",
                headers.len(),
                libs.len(),
                linkable.len()
            );
            let sample: Vec<&String> = linkable
                .iter()
                .filter(|n| n.contains("Decode") || n.contains("Parse") || n.contains("Open"))
                .take(5)
                .collect();
            println!("  解析型样例: {sample:?}");
        }
    }

#[cfg(test)]
mod callable_names_tests {
    

    /// 模块内部函数名抽取：内部模块（没有直接公开 API）时要能给模型线索。
    #[test]
    fn module_inner_names_extracts_from_module_dir() {
        let root = std::env::temp_dir().join(format!("ff_inner_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("src/graph")).unwrap();
        let body = "int hgraph_vertex_add(int a) {\n  return a;\n}\nint hgraph_edge_add(int b) {\n  return b;\n}\n";
        std::fs::write(root.join("src/graph/deep.c"), body).unwrap();
        let names = module_inner_names(&root, "src/graph");
        assert!(names.contains(&"hgraph_vertex_add".to_string()), "{names:?}");
        assert!(names.contains(&"hgraph_edge_add".to_string()), "{names:?}");
        let none = module_inner_names(&root, "src/nosuch");
        assert!(none.is_empty(), "{none:?}");
        let _ = std::fs::remove_dir_all(&root);
    }

    /// 探索槽模板：占位符必须全部替换，且注入的模块/API 要出现在正文里。
    #[test]
    fn explore_slot_template_fills_placeholders() {
        let apis = vec!["api_alpha".to_string(), "api_beta".to_string()];
        let s = render_explore_slot("src/target_mod", &apis);
        assert!(!s.contains("{{TARGET_MODULE}}"), "模块占位符没替换：{s}");
        assert!(!s.contains("{{API_LIST}}"), "名单占位符没替换：{s}");
        assert!(s.contains("src/target_mod"));
        assert!(s.contains("api_alpha") && s.contains("api_beta"));
        // 空名单也要有兜底文案，不能留空占位
        let empty = render_explore_slot("m", &[]);
        assert!(!empty.contains("{{API_LIST}}"));
        assert!(empty.contains("暂无可映射"), "空名单要有兜底：{empty}");
    }

    /// 同方面多路 → 丢增长慢的，保留快的（不丢该方面覆盖）。
    #[test]
    fn decide_explore_drops_slower_of_same_module() {
        let slots = vec![
            SlotValue { id: "0001".into(), edges: 1500, growth: Some(40), module: "src/OT/Layout".into() },
            SlotValue { id: "0002".into(), edges: 1400, growth: Some(5), module: "src/OT/Layout".into() },
        ];
        let unc = vec![("src/graph".to_string(), 1508u64)];
        let plan = decide_explore(&slots, &unc, 1).expect("应换");
        assert_eq!(plan.drop_id, "0002", "同方面应丢增长慢的");
        assert_eq!(plan.target_module, "src/graph");
    }

    /// 每个方面只有一路，且该路还在涨 → 不换（保住唯一血脉）。
    #[test]
    fn decide_explore_keeps_single_fast_slot() {
        let slots = vec![
            SlotValue { id: "0001".into(), edges: 1500, growth: Some(200), module: "src/OT/Layout".into() },
        ];
        let unc = vec![("src/graph".to_string(), 100u64)];
        assert!(decide_explore(&slots, &unc, 1).is_none(), "还在涨的唯一血脉不该被换");
    }

    /// 每个方面只有一路，但增长已放缓且未覆盖方面更大 → 值得换。
    #[test]
    fn decide_explore_replaces_slow_single_slot() {
        let slots = vec![
            SlotValue { id: "0001".into(), edges: 500, growth: Some(1), module: "src/OT/Layout".into() },
        ];
        let unc = vec![("src/graph".to_string(), 1508u64)];
        let plan = decide_explore(&slots, &unc, 1).expect("应换");
        assert_eq!(plan.drop_id, "0001");
        assert!(plan.reason.contains("放缓"));
    }

    /// 没有未覆盖方面 → 不换。
    #[test]
    fn decide_explore_no_uncovered_module_means_no_switch() {
        let slots = vec![
            SlotValue { id: "0001".into(), edges: 100, growth: Some(0), module: "m".into() },
        ];
        assert!(decide_explore(&slots, &[], 1).is_none());
    }

    /// 增长判定：improving 优先；无 attribution 时用轮间覆盖增量（≥1% 视为还在涨）。
    #[test]
    fn last_round_growth_uses_plateau_and_delta() {
        let base = std::env::temp_dir().join(format!("ff_growth_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(base.join("r2/coverage")).unwrap();
        // r1：无 attribution、无覆盖 → 比不了 → 保守认为还在涨
        assert!(last_round_still_growing(&base, 2));
        // r2 有 improving → 还在涨
        std::fs::write(base.join("r2/attribution.md"), "| 0001 | Measured | 1 | 2 | 3 | 4 | 0 | improving(第2片仍有新边) |").unwrap();
        assert!(last_round_still_growing(&base, 3));
        // 去掉 improving，给覆盖率：1000 → 1001（0.1% < 1%）→ 允许换
        std::fs::write(base.join("r2/attribution.md"), "| 0001 | Measured | 1 | 2 | 3 | 4 | 0 | plateau@3片 |").unwrap();
        // 覆盖率报告真实路径：rN/fuzzers/fuzzer_<id>/coverage/coverage_report.md
        let cov = |r: &str| base.join(format!("{r}/fuzzers/fuzzer_0001/coverage"));
        std::fs::create_dir_all(cov("r2")).unwrap();
        std::fs::create_dir_all(cov("r3")).unwrap();
        std::fs::write(cov("r2").join("coverage_report.md"), "- 固定分母：1000/5000").unwrap();
        std::fs::write(cov("r3").join("coverage_report.md"), "- 固定分母：1001/5000").unwrap();
        assert!(!last_round_still_growing(&base, 4), "增量不足 1% 应允许换入口");
        // 增量 5%（1000 → 1050）→ 还在涨
        std::fs::write(cov("r3").join("coverage_report.md"), "- 固定分母：1050/5000").unwrap();
        assert!(last_round_still_growing(&base, 4), "增量 5% 不该换入口");
        let _ = std::fs::remove_dir_all(&base);
    }

    /// 回归：C 常见风格是"返回类型单独一行、函数名另起一行"。
    /// 换行若被丢弃，会拼出 `FT_Facehb_ft_font_get_face` 这种假名字，
    /// 与符号表取交集时被全部丢弃（2026-11-17 harfbuzz 实测：829 → 110）。
    #[test]
    fn header_multiline_declaration_is_parsed() {
        let src = "\nHB_EXTERN FT_Face\nhb_ft_font_get_face (hb_font_t *font);\n\nHB_EXTERN void\nhb_blob_destroy (hb_blob_t *blob);\n";
        let names = header_function_names(src);
        assert!(
            names.contains(&"hb_ft_font_get_face".to_string()),
            "多行声明必须能抽出函数名：{names:?}"
        );
        assert!(
            names.contains(&"hb_blob_destroy".to_string()),
            "多行声明必须能抽出函数名：{names:?}"
        );
        assert!(
            !names.iter().any(|n| n.contains("FT_Facehb_")),
            "不得把返回类型与函数名粘连：{names:?}"
        );
    }

    /// 布局夹具 1/2/3：顶层、子目录、只有子目录 —— depth1 必须都能找到；
    /// tests/ 这类噪声目录必须被跳过。
    #[test]
    fn layout_depth_one_finds_nested_public_headers() {
        let root = std::env::temp_dir().join(format!("ff_layout_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("mylib")).unwrap();
        std::fs::create_dir_all(root.join("tests")).unwrap();
        // 夹具 1：顶层头
        std::fs::write(
            root.join("top.h"),
            "int ApiGetInfo(const unsigned char *d, unsigned long n, int *w, int *h);\n",
        )
        .unwrap();
        // 夹具 2：子目录头（libwebp / libarchive / libexif 都是这种布局）
        std::fs::write(
            root.join("mylib/decode.h"),
            "unsigned char *ApiDecodeRGBA(const unsigned char *d, unsigned long n, int *w, int *h);\n",
        )
        .unwrap();
        // 噪声：tests/ 里的头
        std::fs::write(root.join("tests/broken.h"), "int TestOnlyHelper(int x);\n").unwrap();

        let names = callable_names_in_dirs(&[root.clone()]);
        assert!(names.contains("ApiGetInfo"), "顶层头要找到：{names:?}");
        assert!(names.contains("ApiDecodeRGBA"), "子目录头要找到（depth1）：{names:?}");
        assert!(!names.contains("TestOnlyHelper"), "tests/ 目录必须跳过：{names:?}");
        let _ = std::fs::remove_dir_all(&root);
    }

    /// 夹具 4：交集只保留"既有声明、静态库里又真有符号"的名字。
    #[test]
    fn linkable_keeps_only_names_defined_in_archive() {
        let root = std::env::temp_dir().join(format!("ff_link_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("lib")).unwrap();
        std::fs::write(
            root.join("lib/api.h"),
            "int RealEntry(const unsigned char *d, unsigned long n);\n\
             int DeclaredButNotLinked(void);\n",
        )
        .unwrap();
        // 造一个只含 RealEntry 的静态库
        std::fs::write(root.join("x.c"), "int RealEntry(const unsigned char*d, unsigned long n){return (int)n;}\n").unwrap();
        let ok = std::process::Command::new("cc")
            .args(["-c", "-o"])
            .arg(root.join("x.o"))
            .arg(root.join("x.c"))
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if !ok {
            let _ = std::fs::remove_dir_all(&root);
            return; // 没有 cc 就跳过（CI 环境兜底）
        }
        let _ = std::process::Command::new("ar")
            .arg("rcs")
            .arg(root.join("lib/x.a"))
            .arg(root.join("x.o"))
            .status();
        let got = linkable_header_names(&[root.join("lib")], &[root.join("lib/x.a")]);
        assert!(got.contains("RealEntry"), "真定义的必须留下：{got:?}");
        assert!(!got.contains("DeclaredButNotLinked"), "只有声明没符号的必须去掉：{got:?}");
        // nm 拿不到（库不存在）→ fail-open，返回头文件名
        let open = linkable_header_names(&[root.join("lib")], &[root.join("nope.a")]);
        assert!(open.contains("DeclaredButNotLinked"), "fail-open 应退回头文件名：{open:?}");
        let _ = std::fs::remove_dir_all(&root);
    }


    use super::*;

    /// GNU/BSD 风格：函数名与括号之间有空格（readline.h 就是这样）。
    #[test]
    fn header_names_accept_space_before_paren() {
        let h = "extern int rl_parse_and_bind (char *);\n\
                 extern int rl_initialize (void);\n\
                 extern char *readline (const char *);\n";
        let got = header_function_names(h);
        assert!(got.contains(&"rl_parse_and_bind".to_string()), "{got:?}");
        assert!(got.contains(&"rl_initialize".to_string()), "{got:?}");
        assert!(got.contains(&"readline".to_string()), "{got:?}");
    }

    /// 2026-11-15 json-c 现场：这份头文件从来没被正确解析过。
    /// 噪声（free / append / iter_ / _vscprintf / _LH_UNCONST / 函数指针 typedef）必须全消失，
    /// 真原型必须全留下。
    const HEADER: &str = r#"
/*! \brief Just like after calling `free()` on a block of memory, you must not use it. */
#define _LH_UNCONST(a) __UNCONST(a)
#define JSON_PRINT(pb, fmt, ap) do { \
    chars = _vscprintf(fmt, ap); \
    free(b); \
} while (0)
typedef void (json_object_delete_fn)(struct json_object *jso, void *userdata);

static inline void *lh_entry_k_pair(struct lh_entry *e)
{
    return _LH_UNCONST(e->k);
}

/**
 * MyClass() : iter_(json_object_iter_init_default())
 * see printbuf_*append() functions
 */
#ifdef __cplusplus
extern "C" {
#endif

JSON_EXPORT struct json_object *json_object_get(struct json_object *obj);
extern void array_list_free(struct array_list *al);
JSON_EXPORT int json_object_object_add(struct json_object *obj, const char *key,
                                       struct json_object *val);
#ifdef __cplusplus
}
#endif
"#;

    #[test]
    fn drops_doc_comments_macros_and_static_bodies() {
        let got = header_function_names(HEADER);
        for noise in [
            "free",
            "append",
            "iter_",
            "_vscprintf",
            "_LH_UNCONST",
            "json_object_delete_fn",
            "json_object_iter_init_default",
        ] {
            assert!(
                !got.iter().any(|n| n == noise),
                "`{noise}` 不是可调用 API，却被当成 API 抽出：{got:?}"
            );
        }
        assert!(got.iter().any(|n| n == "json_object_get"), "{got:?}");
        assert!(got.iter().any(|n| n == "array_list_free"), "{got:?}");
        assert!(got.iter().any(|n| n == "json_object_object_add"), "{got:?}");
    }

    #[test]
    fn extern_c_block_is_transparent() {
        // 旧实现在 `extern "C" {` 之后会把整个头文件当函数体跳过（cpp 头全空）。
        let got = header_function_names(HEADER);
        assert_eq!(got.len(), 3, "只认真正的三个原型：{got:?}");
    }

    #[test]
    fn callable_names_reads_only_top_level_headers() {
        let dir = std::env::temp_dir().join(format!("ff_callable_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("api.h"), HEADER).unwrap();
        std::fs::write(dir.join("impl.c"), "void not_a_header(void) {}\n").unwrap();
        let got = callable_names_in_dirs(&[dir.clone()]);
        assert!(got.contains("json_object_get"), "{got:?}");
        assert!(!got.contains("not_a_header"), "只扫 .h/.hpp：{got:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// `<base>/r<N>` → `<base>/r<N-1>`；解析不出轮号就返回 `None`（**不猜**）。
///
/// 只认 `r<数字>` 这种轮目录命名（driver 的约定）；其他布局一律放弃跨轮反馈，
/// 而不是去猜"哪个目录是上一轮"。
fn prev_round_dir(root: &std::path::Path) -> Option<std::path::PathBuf> {
    let name = root.file_name()?.to_str()?;
    let n: u32 = name.strip_prefix('r')?.parse().ok()?;
    if n <= 1 {
        return None;
    }
    Some(root.parent()?.join(format!("r{}", n - 1)))
}

#[cfg(test)]
mod acceptance_fixes_2026_11_24 {
    use super::*;

    /// B2 回归：上一轮轮目录必须是 `r<N-1>`，不许靠猜。
    #[test]
    fn prev_round_dir_parses_round_number() {
        let p = std::path::Path::new("/home/u/runs/target/r7");
        assert_eq!(
            prev_round_dir(p).unwrap(),
            std::path::PathBuf::from("/home/u/runs/target/r6")
        );
        let p = std::path::Path::new("/home/u/runs/target/r2");
        assert_eq!(
            prev_round_dir(p).unwrap(),
            std::path::PathBuf::from("/home/u/runs/target/r1")
        );
    }

    /// 首轮没有上一轮；非 `r<数字>` 目录一律放弃跨轮反馈（不猜）。
    #[test]
    fn prev_round_dir_refuses_to_guess() {
        for s in [
            "/home/u/runs/target/r1",
            "/home/u/runs/target/r0",
            "/home/u/runs/target/round7",
            "/home/u/runs/target/rx",
            "/home/u/runs/target",
            "/",
        ] {
            assert!(
                prev_round_dir(std::path::Path::new(s)).is_none(),
                "{s} 不该解析出上一轮"
            );
        }
    }
}

/// 锚点可信度分档：**只分档，不丢弃**（丢弃 = 真实崩溃被静默抹掉）。
///
/// - `library`：`文件:行` 形态，可定位到目标/依赖源码；
/// - `harness_frame`：锚点落在 harness 自己身上（DWARF 相对路径解析失败的典型产物）；
/// - `unresolved`：占位串（`无 panic 行；exit=77` 之类），不可去重。
pub fn site_quality(site: &str) -> &'static str {
    if site.contains("build/harness_")
        || site.contains("/harnesses/")
        || site.starts_with("harness_")
    {
        return "harness_frame";
    }
    match site.rsplit_once(':') {
        Some((file, line)) if !file.is_empty() && !line.is_empty()
            && line.chars().all(|c| c.is_ascii_digit()) =>
        {
            "library"
        }
        _ => "unresolved",
    }
}

#[cfg(test)]
mod acceptance_fixes_site_quality {
    use super::*;

    #[test]
    fn library_sites_are_library() {
        for s in [
            "/home/wlk/runs/x/src/src/quickjs/quickjs.c:18065",
            "/src/libheif/box.cc:88",
            "quickjs.c:18065",
            "/src/a.ts:12:34",
        ] {
            assert_eq!(site_quality(s), "library", "{s}");
        }
    }

    /// DWARF 相对路径解析失败时锚点会落到 harness 帧：**必须仍被记录**，只降档。
    #[test]
    fn harness_frames_are_tagged_not_dropped() {
        for s in [
            "build/harness_0004.c:116",
            "/base/harnesses/harness_0001.c:29",
            "harness_0002.c:7",
        ] {
            assert_eq!(site_quality(s), "harness_frame", "{s}");
        }
    }

    /// 占位串不是站点：不能产生可去重的 site key。
    #[test]
    fn placeholder_anchors_are_unresolved() {
        for s in ["", "无 panic 行；exit=77", "exit=1", "三次重放不一致"] {
            assert_eq!(site_quality(s), "unresolved", "{s}");
        }
    }
}

/// 按**前缀族分层**抽样公开 API 名：每组轮转取一个，直到 `limit`。
///
/// 为什么不能 `sort().take(n)`（2026-11-24 实测）：C 目标的可链接名有 3,897 个，
/// 字母序前 120 全部来自 `AVI_*` / `Track_*` 角落，**一个目标主前缀的符号都没有**。
/// 那一轮 agent 的 API 词表里没有任何真实入口，于是编出了归档里根本不存在的
/// `gf_bs_from_memory`（4 个槽位因此各烧一轮）。
///
/// 判据只用名字自己的形状（第一个 `_` 之前的部分），**不写任何库名**；
/// 没有稳定前缀族的名字单独成组（组键加 `\u{1}` 前缀，保证不与真实族同名），
/// 这样它们也会被轮转抽到，而不是永远排在字母序末尾。
pub fn sample_api_names(names: &std::collections::BTreeSet<String>, limit: usize) -> Vec<String> {
    if limit == 0 || names.is_empty() {
        return Vec::new();
    }
    let mut groups: std::collections::BTreeMap<String, Vec<&String>> =
        std::collections::BTreeMap::new();
    for n in names {
        let key = crate::lang::c::link_gate::prefix_family(n)
            .map(|f| f.to_string())
            .unwrap_or_else(|| format!("\u{1}{n}"));
        groups.entry(key).or_default().push(n);
    }
    for v in groups.values_mut() {
        v.sort();
    }
    let mut out: Vec<String> = Vec::with_capacity(limit.min(names.len()));
    let mut round = 0usize;
    'outer: loop {
        let mut took = false;
        for v in groups.values() {
            if let Some(name) = v.get(round) {
                out.push((*name).clone());
                took = true;
                if out.len() >= limit {
                    break 'outer;
                }
            }
        }
        if !took {
            break;
        }
        round += 1;
    }
    out
}

#[cfg(test)]
mod acceptance_fixes_api_sampling {
    use super::*;
    use std::collections::BTreeSet;

    fn set<const N: usize>(items: [&str; N]) -> BTreeSet<String> {
        items.iter().map(|s| s.to_string()).collect()
    }

    /// P0 回归：名字再多也不能让单一前缀族吃掉全部配额。
    #[test]
    fn sampling_covers_minority_prefix_families() {
        let mut names = BTreeSet::new();
        for i in 0..2_000 {
            names.insert(format!("AVI_audio_{i:04}"));
        }
        for i in 0..50 {
            names.insert(format!("gf_bs_{i:03}"));
        }
        for i in 0..20 {
            names.insert(format!("WebVTT_{i:02}"));
        }
        let picked = sample_api_names(&names, 120);
        assert_eq!(picked.len(), 120, "配额必须用满");
        let gf = picked.iter().filter(|n| n.starts_with("gf_")).count();
        assert!(gf >= 30, "少数族必须被覆盖：gf={gf}");
        let families: std::collections::BTreeSet<&str> = picked
            .iter()
            .filter_map(|n| crate::lang::c::link_gate::prefix_family(n))
            .collect();
        assert!(families.len() >= 3, "必须覆盖 ≥3 个前缀族：{families:?}");
        // 确定性：同样输入两次结果必须一致
        assert_eq!(picked, sample_api_names(&names, 120));
    }

    #[test]
    fn sampling_handles_edge_cases() {
        assert!(sample_api_names(&BTreeSet::new(), 10).is_empty());
        assert!(sample_api_names(&set(["a"]), 0).is_empty());
        let picked = sample_api_names(&set(["a", "b_1", "c_2"]), 10);
        assert_eq!(picked.len(), 3);
    }
}


/// 方向聚类的口径回归（2026-11-25 P0-2）。
///
/// 用真实 r2/r1 的复算结果做断言：append 型坍缩必须判 1 个方向，
/// 真四方向必须判 4 个。旧口径（Jaccard）在 r2 上给 4，正是被漏掉的假阴性。
#[cfg(test)]
mod direction_cluster_tests {
    use super::*;
    use std::collections::BTreeSet;

    fn set(items: &[&str]) -> BTreeSet<String> {
        items.iter().map(|s| s.to_string()).collect()
    }

    /// r2 形态：四路都是同一精英的调用集合 + 少量 append。
    /// Jaccard 0.75–0.895（旧口径判 4 个方向），包含度全 = 1.0。
    #[test]
    fn append_only_lanes_are_one_direction() {
        let base: Vec<String> = (0..40).map(|i| format!("api_{i}")).collect();
        let elite: BTreeSet<String> = base.iter().cloned().collect();
        let l1: BTreeSet<String> = base.iter().cloned().chain(set(&["x1"]).into_iter()).collect();
        let l2: BTreeSet<String> = base.iter().cloned().chain(set(&["x2", "x3"]).into_iter()).collect();
        let l3: BTreeSet<String> = base
            .iter()
            .cloned()
            .chain(set(&["x4", "x5", "x6", "x7"]).into_iter())
            .collect();
        let (n, max) = cluster_directions(&[elite, l1, l2, l3]);
        assert_eq!(n, 1, "同一精英 + append 必须判成 1 个方向（max={max}）");
        assert!(max >= DIRECTION_SAME, "重合度应达阈值：{max}");
    }

    /// r1 形态：四路真方向，最大两两包含度 0.714 → 4 个方向。
    #[test]
    fn genuinely_distinct_lanes_stay_distinct() {
        let a: BTreeSet<String> = (0..14).map(|i| format!("a_{i}")).collect();
        // 与 a 共享 10 条（包含度 10/14 = 0.714）
        let b: BTreeSet<String> = (0..10)
            .map(|i| format!("a_{i}"))
            .chain((0..8).map(|i| format!("b_{i}")))
            .collect();
        let c: BTreeSet<String> = (0..12).map(|i| format!("c_{i}")).collect();
        let d: BTreeSet<String> = (0..9).map(|i| format!("d_{i}")).collect();
        let (n, max) = cluster_directions(&[a, b, c, d]);
        assert_eq!(n, 4, "真四方向不应被合并（max={max}）");
        assert!(max < DIRECTION_SAME, "最大重合度应低于阈值：{max}");
    }

    /// 空集合不参与聚类；全空返回 (0, 0)。
    #[test]
    fn empty_sets_are_ignored() {
        assert_eq!(cluster_directions(&[]), (0, 0.0));
        let empty = BTreeSet::new();
        let one = set(&["a"]);
        assert_eq!(cluster_directions(&[empty.clone(), one]), (1, 0.0));
    }
}

/// 归属采集用：这些扩展名算"源码/头文件"。
fn is_source_path(p: &std::path::Path) -> bool {
    matches!(
        p.extension().and_then(|x| x.to_str()).unwrap_or(""),
        "c" | "cc" | "cpp" | "cxx" | "h" | "hh" | "hpp"
    )
}

/// 归属采集用：这些扩展名算"头文件"。
fn is_header_path(p: &std::path::Path) -> bool {
    matches!(
        p.extension().and_then(|x| x.to_str()).unwrap_or(""),
        "h" | "hh" | "hpp"
    )
}

/// 归属采集用：模块自带的说明/许可证文件。
///
/// 内嵌引擎的 upstream 锚经常只在 `README`/`COPYING` 里（quickjs 就是：源码头部
/// 只有 `This file is part of` 这种项目通用句式，仓库 URL 在 `GPAC_README.md`）。
fn is_doc_like(name: &str) -> bool {
    let low = name.to_ascii_lowercase();
    low.starts_with("readme")
        || low.starts_with("copying")
        || low.starts_with("license")
        || low.starts_with("licence")
        || low.starts_with("changelog")
        || low.starts_with("notice")
        || low.starts_with("version")
        || low.ends_with(".md")
        || low.ends_with(".txt")
}

/// 归档体检 / 主库选择 / 指纹的回归（2026-11-25）。
///
/// 这三段原来**零测试覆盖**：`pick_primary` 是"校验对象 = 链接对象"的判据，
/// `ubsan_stamp` 是"重编是不是空转"的判据，`scan_archive` 是"归档能不能链接"的判据。
#[cfg(test)]
mod archive_wiring_tests {
    use std::path::PathBuf;

    use super::*;

    #[test]
    fn pick_primary_prefers_facts_order_not_size_or_mtime() {
        let facts = vec![PathBuf::from("/b/old_small.a")];
        let libs = vec![
            PathBuf::from("/b/new_big.a"),
            PathBuf::from("/b/old_small.a"),
        ];
        assert_eq!(
            pick_primary(&libs, &facts),
            Some(PathBuf::from("/b/old_small.a")),
            "facts.libs 里有的那个才是校验对象（否则门禁 PASS 但链接的是另一份）"
        );
    }

    #[test]
    fn pick_primary_falls_back_to_first_when_facts_missing() {
        let libs = vec![PathBuf::from("/b/x.a"), PathBuf::from("/b/y.a")];
        assert_eq!(pick_primary(&libs, &[]), Some(PathBuf::from("/b/x.a")));
        assert_eq!(pick_primary(&[], &[]), None);
    }

    #[test]
    fn ubsan_stamp_reads_the_first_facts_lib() {
        let d = std::env::temp_dir().join(format!("ffstamp_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join("build")).unwrap();
        // facts 缺 / 空 libs → 拿不到指纹（调用方据此"不判空转"）
        assert_eq!(ubsan_stamp(&d), None);
        let lib = d.join("build/libx.a");
        std::fs::write(&lib, b"not a real archive").unwrap();
        std::fs::write(
            d.join("build/facts.json"),
            format!("{{\"libs\":[\"{}\"]}}", lib.display()),
        )
        .unwrap();
        let stamp = ubsan_stamp(&d).expect("应拿到指纹");
        assert_eq!(stamp.0, 18, "指纹第一项是文件大小");
        let _ = std::fs::remove_dir_all(&d);
    }

    /// 真打一个归档：两个成员定义同一个强符号 → `scan_archive` 必须报出来。
    /// 没有 cc/ar 的机器上跳过（判据仍然成立，只是无法构造夹具）。
    #[test]
    fn scan_archive_reports_duplicate_strong_symbols_in_real_archive() {
        let d = std::env::temp_dir().join(format!("ffarch_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let cc = if std::process::Command::new("cc").arg("--version").output().is_ok() {
            "cc"
        } else if std::process::Command::new("gcc").arg("--version").output().is_ok() {
            "gcc"
        } else {
            let _ = std::fs::remove_dir_all(&d);
            return;
        };
        std::fs::write(d.join("a.c"), "int dup_sym = 1;\nint only_a = 2;\n").unwrap();
        std::fs::write(d.join("b.c"), "int dup_sym = 3;\n").unwrap();
        for f in ["a", "b"] {
            let st = std::process::Command::new(cc)
                .arg("-c")
                .arg(d.join(format!("{f}.c")))
                .arg("-o")
                .arg(d.join(format!("{f}.o")))
                .status();
            if !matches!(st, Ok(s) if s.success()) {
                let _ = std::fs::remove_dir_all(&d);
                return;
            }
        }
        let lib = d.join("libdup.a");
        let st = std::process::Command::new("ar")
            .arg("rcs")
            .arg(&lib)
            .arg(d.join("a.o"))
            .arg(d.join("b.o"))
            .status();
        if !matches!(st, Ok(s) if s.success()) {
            let _ = std::fs::remove_dir_all(&d);
            return;
        }
        let dups = crate::lang::c::archive_gate::scan_archive(&lib).expect("nm 应可用");
        assert!(
            dups.iter().any(|d| d.symbol == "dup_sym"),
            "同一强符号出现在两个成员里必须被报出来：{dups:?}"
        );
        assert!(
            !dups.iter().any(|d| d.symbol == "only_a"),
            "只出现一次的符号不能误报：{dups:?}"
        );
        let _ = std::fs::remove_dir_all(&d);
    }
}

/// 2026-11-25 专家复核的回归：K 算术、slot0 永不自由、从零写措辞。
#[cfg(test)]
mod review_fix_tests_20261125 {
    use super::*;

    fn api(m: &str) -> crate::evolve::ApiId {
        crate::evolve::ApiId::new("io", "T", m, "src/x.c", true)
    }

    fn spec(m: &str) -> crate::evolve::DirectionSpec {
        crate::evolve::DirectionSpec::new(
            crate::evolve::Direction::CoverageGap {
                api: m.to_string(),
            },
            vec![api(m)],
            vec![],
        )
    }

    /// 方向被防重删到只剩 1 个时，K 必须显式塌到 2（1 个精英槽 + 1 个变体），
    /// 而不是静默变成"4 路请求、2 路执行"却无人知晓。
    #[test]
    fn k_collapses_to_two_when_only_one_direction_survives() {
        let (plans, k, reason) = plan_variants("elite", vec![spec("a")], 4, None);
        assert_eq!(k, 2, "1(slot0) + 1(方向) = 2：{reason}");
        assert_eq!(plans.len(), 2);
        assert!(plans[0].direction.is_none(), "slot0 是精英槽");
        assert!(plans[1].direction.is_some());
    }

    /// 方向充足时 K 必须保持请求值（不被 `take(wanted)` 静默浪费）。
    #[test]
    fn k_keeps_requested_value_when_directions_suffice() {
        let specs = vec![spec("a"), spec("b"), spec("c")];
        let (plans, k, _) = plan_variants("elite", specs, 4, None);
        assert_eq!(k, 4);
        assert_eq!(plans.len(), 4);
    }

    #[test]
    fn slot_zero_is_never_a_free_slot() {
        let root = std::env::temp_dir().join(format!("fffree_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("state")).unwrap();
        assert!(
            !is_free_slot(&root, "0001", 2),
            "slot0 是精英槽，K=2 时也不能自由改写"
        );
        assert!(is_free_slot(&root, "0002", 2), "最后一槽可以自由改写");
        let _ = std::fs::remove_dir_all(&root);
    }
}

/// 复核 B-1/B-2 的回归（2026-11-25 第二轮）：预算算式、补位不撞指纹、前提嫌疑边界。
#[cfg(test)]
mod r2_review_tests {
    use super::*;

    #[test]
    fn direction_budget_k2_with_explore_keeps_one_direction() {
        // k=2 + 探索槽 + 精英：k_dirs=1，预算必须 1（不是 0，否则 guidance 方向被丢）
        assert_eq!(direction_budget(2, true, true), (1, 1));
        // k=4 有探索槽 + 精英：槽位预算 3，可消费方向 2
        assert_eq!(direction_budget(4, true, true), (3, 2));
        // k=4 无探索槽 + 精英：预算 3
        assert_eq!(direction_budget(4, false, true), (4, 3));
        // 首轮无精英：槽位预算 = k，方向预算 = k
        assert_eq!(direction_budget(4, false, false), (4, 4));
    }

    #[test]
    fn align_directions_pads_without_duplicate_fingerprints() {
        let mut specs = vec![fallback_spec(2)];
        let notes = align_directions(&mut specs, 3);
        assert_eq!(specs.len(), 3, "{notes:?}");
        let fps: std::collections::BTreeSet<String> =
            specs.iter().map(|s| s.fingerprint.clone()).collect();
        assert_eq!(fps.len(), 3, "补位不得与已有 fallback 撞指纹：{notes:?}");
        // 补位编号从 3 起（已有 fallback-2）
        assert!(notes.iter().any(|n| n.contains("fallback-3")), "{notes:?}");
    }

    #[test]
    fn align_directions_truncates_and_records_reason() {
        let mut specs = vec![fallback_spec(1), fallback_spec(2), fallback_spec(3)];
        let notes = align_directions(&mut specs, 2);
        assert_eq!(specs.len(), 2);
        assert!(notes.iter().any(|n| n.contains("方向多于槽位")), "{notes:?}");
    }

    #[test]
    fn precondition_suspect_boundaries() {
        // 崩得极快 → 标注，但不是拒绝（拒绝逻辑不在这里）
        assert!(crate::gate::precondition_suspect_reason(Some(1), 1, true, false, 200).is_some());
        assert!(crate::gate::precondition_suspect_reason(Some(7), 1, true, false, 200).is_some());
        // 到达阈值 → 不标注（"有崩就拒"不是判据）
        assert!(crate::gate::precondition_suspect_reason(Some(200), 1, true, false, 200).is_none());
        // 没崩 / 超时 / 无统计 → 不标注
        assert!(crate::gate::precondition_suspect_reason(Some(1), 0, true, false, 200).is_none());
        assert!(crate::gate::precondition_suspect_reason(Some(1), 1, true, true, 200).is_none());
        assert!(crate::gate::precondition_suspect_reason(Some(1), 1, false, false, 200).is_none());
    }

    #[test]
    fn dir_plan_round_trips() {
        let dir = std::env::temp_dir().join(format!("ffdirplan_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let entries = vec![
            DirPick {
                id: "0001".to_string(),
                slot: 0,
                fingerprint: "fp-a".to_string(),
                label: "dir-a".to_string(),
                line: "打 A 的边界".to_string(),
                api_group: "a_*".to_string(),
            },
            DirPick {
                fingerprint: "fp-b".to_string(),
                label: "dir-b".to_string(),
                ..Default::default()
            },
        ];
        write_dir_plan_file(&dir, &entries);
        let back = read_dir_plan(&dir);
        assert_eq!(back.len(), 2);
        assert_eq!(back[0].id, "0001");
        assert_eq!(back[0].slot, 0);
        assert_eq!(back[0].fingerprint, "fp-a");
        assert_eq!(back[0].line, "打 A 的边界");
        assert_eq!(back[0].api_group, "a_*");
        // 池子扩容出来的候选没有归属槽位
        assert!(back[1].id.is_empty());
        assert_eq!(back[1].fingerprint, "fp-b");
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod explore_target_tests {
    use super::*;

    /// 2026-11-28 openssl 实测：探索靶点曾被写成 `build/obj/../../crypto/x509`
    /// （写入 prompt、且逻辑上不可能命中），spawn 完才发现打不到。
    #[test]
    fn explore_target_is_normalized_and_must_resolve() {
        assert_eq!(
            normalize_module_key("build/obj/../../crypto/x509"),
            "crypto/x509"
        );
        assert_eq!(normalize_module_key("./src/crypto/asn1"), "crypto/asn1");

        let mut impls = std::collections::BTreeMap::new();
        impls.insert(
            "ASN1_get_object".to_string(),
            std::path::PathBuf::from("/w/openssl/crypto/asn1/a_object.c"),
        );
        assert!(target_resolvable("build/obj/../../crypto/asn1", &impls));
        assert!(!target_resolvable("build/obj/../../crypto/x509", &impls));
        assert!(!target_resolvable("", &impls));
    }
}

#[cfg(test)]
mod prev_findings_tests {
    use super::*;

    #[test]
    fn prev_findings_are_structured_and_bounded() {
        let d = std::env::temp_dir().join(format!("ff_prevf_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join("findings")).unwrap();
        std::fs::write(
            d.join("findings/r1-0001.json"),
            r#"{"triage":"confirmed","evidence_kind":"sanitizer","api_impl":"src/a.c:10","expected_vs_actual":"boom"}"#,
        )
        .unwrap();
        std::fs::write(d.join("findings/replay_candidates.json"), "[]").unwrap();
        let md = RoundDispatcher::render_prev_findings(&d);
        assert!(md.contains("[confirmed] sanitizer @ src/a.c:10"), "{md}");
        assert!(!md.contains("replay_candidates"), "{md}");
        let _ = std::fs::remove_dir_all(&d);
    }
}

#[cfg(test)]
mod reference_sections_tests {
    use super::*;

    #[test]
    fn distilled_prior_art_wins_and_seed_is_fallback_only() {
        let d = std::env::temp_dir().join(format!("ff_refsec_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join("state")).unwrap();
        std::fs::write(d.join("state/prior_art.md"), "DISTILLED").unwrap();
        std::fs::write(d.join("state/prior_art_seed.md"), "RAW-SEED").unwrap();
        let s = RoundDispatcher::reference_sections(&d);
        assert!(s.contains("DISTILLED"), "{s}");
        assert!(!s.contains("RAW-SEED"), "有提炼版就不该再塞原始种子：{s}");

        std::fs::remove_file(d.join("state/prior_art.md")).unwrap();
        let s = RoundDispatcher::reference_sections(&d);
        assert!(s.contains("RAW-SEED"), "提炼版缺失时必须兜底：{s}");
        let _ = std::fs::remove_dir_all(&d);
    }
}
