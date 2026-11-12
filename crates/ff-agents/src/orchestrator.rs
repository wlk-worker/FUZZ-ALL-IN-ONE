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
use crate::panic_table::PanicTable;
use crate::prompt;
use crate::session::{
    AgentSession, CompletionRule, SessionConfig, SessionOutcome, SessionStats, SubAgentRunner,
    ToolLlm,
};
use crate::tool::ShellSpec;
use crate::tool::Toolbox;
use crate::triage::{triage, CrashEvidence, Replay, Triage};
use async_trait::async_trait;
use ff_core::blocker::Blocker;
use ff_core::budget::BudgetPlan;
use ff_core::FuzzForgeError;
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
            Stage::RepairPending => vec!["harness", "executor"],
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
    /// 操作者显式接受零增量轮（`FF_ALLOW_ZERO_GAIN=1`）。
    pub zero_gain_allowed: bool,
    /// 本轮计划出来的新方向数（`k_plan.1`）。K 被预算钳到 1 时它恒为 0。
    pub k_actual: u32,
    /// 本轮已经派过几次 campaign-set（0 = 初次，>=1 = 修复后重跑）。
    pub repair_attempts: u32,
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
    if i.coverage_degraded && i.guidances_new == 0 {
        return verdict(
            Stage::CoverageDegraded,
            "degraded",
            true,
            "coverage_degraded_zero_guidance",
        );
    }
    if i.measured == 0 {
        if i.has_candidate {
            // 崩到 candidate 也不等于"这一轮完成"：没有 measured、没有本轮 guidance，
            // 只允许以 degraded 收尾（findings 仍然落账本，但绝不算 complete）。
            return verdict(
                Stage::RepairPending,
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
        return verdict(
            Stage::RepairPending,
            "degraded",
            true,
            "no_measured_variant",
        );
    }
    // 专家 R4：complete 不能无视“上一轮 guidance 没换来任何新分支”。
    // Some(0)=测到但零增量；None=有 guidance 不可测（unknown）。两者都不构成进展，
    // 只有显式 FF_ALLOW_ZERO_GAIN=1 才允许以 complete 收尾。
    if i.prev_guidance_present && !i.zero_gain_allowed {
        match i.guidance_branch_gain {
            Some(g) if g > 0 => {}
            Some(_) => {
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
                prompt::harness_prompt(
                    &self.crate_name,
                    &src,
                    &out,
                    id,
                    self.campaign_budget_s,
                    &self.constraint,
                ),
                SessionConfig {
                    max_epochs: self.agent_epochs,
                    max_token_len: 450_000,
                    completion: CompletionRule::ArtifactAndVerified {
                        tool: "compile_and_check_harness",
                    },
                    progress_path: Some(self.out.join("state/agent_progress.jsonl")),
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
                    ..SessionConfig::default()
                },
            ),
            AgentKind::Seed => (
                prompt::seed_prompt(&self.crate_name, &src, &out),
                SessionConfig {
                    max_epochs: 8,
                    max_token_len: 80_000,
                    progress_path: Some(self.out.join("state/agent_progress.jsonl")),
                    ..SessionConfig::default()
                },
            ),
            other => return Err(format!("本阶段 LLM 会话只挂了 seed/harness/coverage（executor 走 campaign_set），收到 {other:?}")),
        };
        let system = format!("{system}\n\n{}", prompt::RESPONSE_FORMAT);
        // 已知洞回放/定向实验：把 fix-diff 线索（不是 PoC 输入）追加到 harness prompt。
        let system = if matches!(kind, AgentKind::Harness) {
            match std::env::var("FF_HARNESS_HINT") {
                Ok(h) if !h.trim().is_empty() => format!(
                    "{system}\n\n## 本轮专项提示（来自 fix diff / advisory，不是 PoC 输入）\n{h}"
                ),
                _ => system,
            }
        } else {
            system
        };
        let registry = self.toolbox.build(kind);
        let started = SystemTime::now();
        let mut session = AgentSession::new(kind, self.env.clone(), registry, cfg, started);
        let budget = stage_budget(kind);
        let (hb_path, hb_global) = heartbeat_paths(&self.out, kind, id);
        write_heartbeat(&hb_path, kind, id, "running", budget);
        write_heartbeat(&hb_global, kind, id, "running", budget);
        let hb_loop_path = hb_path.clone();
        let hb_loop_global = hb_global.clone();
        let hb_id = id.to_string();
        let heartbeat = tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(30)).await;
                write_heartbeat(&hb_loop_path, kind, &hb_id, "running", budget);
                write_heartbeat(&hb_loop_global, kind, &hb_id, "running", budget);
            }
        });
        let outcome =
            tokio::time::timeout(budget, session.run(self.llm.as_ref(), &system, task)).await;
        heartbeat.abort();
        let outcome = match outcome {
            Ok(Ok(o)) => {
                write_heartbeat(&hb_path, kind, id, "done", budget);
                o
            }
            Ok(Err(e)) => {
                write_heartbeat(&hb_path, kind, id, "error", budget);
                let msg = format!("{kind:?} 会话失败: {e}");
                write_transcript(
                    &self.out,
                    kind,
                    id,
                    &msg,
                    &session.stats(),
                    session.history(),
                );
                return Err(msg);
            }
            Err(_) => {
                write_heartbeat(&hb_path, kind, id, "timeout", budget);
                let msg = format!(
                    "llm_timeout: {kind:?} 阶段超过 {}s 无进展，已中断会话",
                    budget.as_secs()
                );
                write_transcript(
                    &self.out,
                    kind,
                    id,
                    &msg,
                    &session.stats(),
                    session.history(),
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
    history: &[ff_core::ChatMessage],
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
    /// 执行期探针与 gate 结论相反的次数。
    gate_conflicts: std::sync::atomic::AtomicUsize,
    /// coverage 会话超时/失败时置真（本轮沿用上一轮 guidance，不阻塞下一轮）。
    coverage_degraded: std::sync::atomic::AtomicBool,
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
    /// 显式指定的精英源码（测试/嵌入用；优先于 FF_ELITE_HARNESS 环境变量）。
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
        let Ok(bytes) = std::fs::read(dir.join(format!("harness_{id}.rs"))) else {
            continue;
        };
        if let Some(first) = seen.get(&bytes) {
            out.insert(id.clone(), first.clone());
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
    let axis = match slot % 12 {
        0 => "加深状态序列（操作步数 +25%）",
        1 => "加深状态序列（操作步数 +50%）",
        2 => "互相交叉的两个对象（A 的输入由 B 的状态决定）",
        3 => "新增一个类型实例化（不同泛型/容量/容器类型）",
        4 => "增加一组满/空边界操作对（len==cap、首尾索引往返）",
        5 => "新增一个此前未覆盖的 API 组（只加不删）",
        6 => "构造一个长生命周期对象并跨 reset/clear 复用",
        7 => "增加大对象与对齐组合（不同尺寸、不同对齐）",
        8 => "只测构造/失败路径（try_*、空输入、容量不足）",
        9 => "增加 drop/析构顺序与多对象交叉释放",
        10 => "把单步操作改成短序列（3–5 步一组）",
        _ => "换一个 trait/迭代器入口（只加不删）",
    };
    let cap = 1u32 << (slot % 8);
    let steps = 8 + slot * 4;
    format!("{axis}；本槽参数：容量={cap}，步数={steps}，其余部分原样保留")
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
    !want.is_empty() && guidance_set(text) == want
}

/// 方向银行：优先使用真 guidance 的 API 组（精确一一对应），
/// 再用本轮 **blocker 证据**（"上一轮为什么没打到"）优先的 API 池补齐，
/// 最后才是互斥 fallback。
///
/// `blockers` 为空（或对不上 live API）时显式**降级**为全量 `uncovered` 分组——
/// 即保留今天的确定性分组行为，而不是让 guidance 停摆。
pub fn plan_direction_specs(
    guidances: &[(String, String)],
    k: u32,
    has_elite: bool,
    blockers: &[Blocker],
    uncovered: &[ApiId],
) -> Vec<DirectionSpec> {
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
        let targets: Vec<ApiId> = names
            .iter()
            .filter_map(|n| api_id_from_label(n, ""))
            .collect();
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
        for s in blocked_direction_specs(blockers, uncovered) {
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
pub fn stage_budget(kind: AgentKind) -> Duration {
    let specific = match kind {
        AgentKind::Harness => "FF_STAGE_HARNESS_SECS",
        AgentKind::Seed => "FF_STAGE_SEED_SECS",
        AgentKind::Coverage => "FF_STAGE_COVERAGE_SECS",
        _ => "FF_STAGE_AGENT_SECS",
    };
    let default = match kind {
        AgentKind::Harness => 900,
        AgentKind::Seed => 300,
        AgentKind::Coverage => 480,
        _ => 600,
    };
    for key in [specific, "FF_STAGE_AGENT_SECS"] {
        if let Ok(v) = std::env::var(key) {
            if let Ok(n) = v.parse::<u64>() {
                if n > 0 {
                    return Duration::from_secs(n);
                }
            }
        }
    }
    Duration::from_secs(default)
}

fn heartbeat_paths(out: &Path, kind: AgentKind, id: &str) -> (PathBuf, PathBuf) {
    (
        out.join("state")
            .join(format!("heartbeat_{:?}_{id}.json", kind)),
        out.join("state/heartbeat.json"),
    )
}

fn write_heartbeat(path: &Path, kind: AgentKind, id: &str, state: &str, budget: Duration) {
    if let Some(dir) = path.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    let body = serde_json::json!({
        "agent": format!("{kind:?}"),
        "harness_id": id,
        "state": state,
        "stage_budget_s": budget.as_secs(),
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
    let tmp = path.with_extension("json.tmp");
    if std::fs::write(&tmp, bytes).is_err() {
        tracing::warn!(path = %path.display(), "写 heartbeat 临时文件失败：外部看门狗会看不到进展");
        return;
    }
    if let Err(error) = std::fs::rename(&tmp, path) {
        tracing::warn!(path = %path.display(), %error, "rename heartbeat 失败：外部看门狗会看不到进展");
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
        if age >= stall.as_secs() {
            return Some((name, age));
        }
    }
    None
}

/// 会话卡死阈值：会话心跳每 30s 一次，默认 120s（连续 4 次没更新）判定卡死。
/// 必须显著小于 driver 的轮级 stale（默认 300s），否则轮级心跳会先超时。
fn session_stall() -> Duration {
    let secs = std::env::var("FF_SESSION_STALL_SECS")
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
fn coverage_prereq_error(out: &Path) -> Option<String> {
    let fuzzers = out.join("fuzzers");
    if !fuzzers.is_dir() {
        return Some(format!(
            "缺少 {}（本轮没有任何 fuzzer 产物，coverage 无法计算）",
            fuzzers.display()
        ));
    }
    let has_corpus = std::fs::read_dir(&fuzzers)
        .map(|it| it.flatten().any(|e| e.path().join("corpus").is_dir()))
        .unwrap_or(false);
    if !has_corpus {
        return Some(format!(
            "{} 下没有任何 fuzzer_*/corpus/（先跑 executor 再算 coverage）",
            fuzzers.display()
        ));
    }
    None
}

impl RoundDispatcher {
    pub fn new(
        cfg: RoundConfig,
        llm: Arc<dyn ToolLlm>,
        command_runner: Arc<dyn crate::tool::CommandRunner>,
        campaign: Option<Arc<dyn CampaignRunner>>,
    ) -> Result<Self, FuzzForgeError> {
        let env = Environment::new(&cfg.out);
        env.ensure_layout()?;
        let toolbox = Toolbox::new(env.clone(), cfg.src.clone(), command_runner);
        let baseline = Baseline {
            harnesses: count_ext(&env.root().join("harnesses"), "rs"),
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
            gate_conflicts: std::sync::atomic::AtomicUsize::new(0),
            coverage_degraded: std::sync::atomic::AtomicBool::new(false),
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
    pub async fn run_round(self: Arc<Self>) -> Result<RoundReport, FuzzForgeError> {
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
            ..SessionConfig::default()
        };
        let mut session = AgentSession::manager(self.ctx.env.clone(), reg, cfg);
        let me: Arc<dyn SubAgentRunner> = self.clone();
        session.attach_subagents(me);

        let goal = format!(
            "在 crate `{}` 上完成一轮：① 派 `harness`（它会扇出 {} 路并行生成，各自写+编译）；\
             ② 派 `executor`（{k} 路 campaign 并发，各自独立 corpus）；\
             ③ 派 `coverage`（读归因表与源码，产出 coverage_guidance/harness_<id>_guidance.md）。\
             三件都出现在产物目录里，这一轮才算完成。",
            self.cfg.crate_name,
            self.cfg.k,
            k = self.cfg.k
        );
        let system = format!(
            "{}\n\n{}",
            prompt::manager_prompt(&goal),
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
        let distinct_directions = specs
            .values()
            .flatten()
            .map(|d| d.fingerprint.clone())
            .collect::<std::collections::BTreeSet<_>>()
            .len() as u32;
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
        Ok(RoundReport {
            crate_name: self.cfg.crate_name.clone(),
            stage: final_stage,
            k_effective,
            manager_epochs: session.stats().epochs,
            manager_outcome: describe(&outcome),
            tokens_attributed: attributed,
            tokens_unattributed: unattributed,
            runs,
            harness_files: list_ext(&self.ctx.env.root().join("harnesses"), "rs"),
            campaigns: attribution.len(),
            measured,
            attribution,
            guidances: list_guidance(&self.ctx.env.root().join("coverage_guidance")),
            guidance_consumed: Self::check_guidance_consumption(self.ctx.env.root()),
            round_status: verdict.status.to_string(),
            round_reason: verdict.reason.to_string(),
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

    /// 扇出 K 路 harness 会话。每路独立上下文、独立 id、独立编译。
    async fn harness_fanout(&self, task: &str) -> Result<String, String> {
        // 预算感知：本次扇出最多能负担几路。**显式拒绝，不静默降 K。**
        let (per_slot, assumed) = per_slot_cost(self.ctx.env.root());
        let spent = self.spent_tokens.load(std::sync::atomic::Ordering::Relaxed);
        let remaining = self.cfg.max_round_tokens.saturating_sub(spent);
        let affordable = (remaining / per_slot) as u32;
        if affordable == 0 {
            return Err(format!(
                "本轮剩余预算不足一路 harness 生成（剩余 {remaining} < {per_slot}）。                 请提高 --max-round-tokens 或降低 --k。"
            ));
        }
        let mut k = self.cfg.k.clamp(1, 12).min(affordable.max(1));
        // 规则 2：RepairPending 阶段只走补丁路径（单槽），不再 K 路全量重生成。
        // 实测（M5.5 R2）：3 个 harness 会话烧掉 135 万 tokens 仍 0 measured。
        if matches!(self.stage(), Stage::RepairPending) && k > 1 {
            tracing::warn!(from = k, to = 1, "RepairPending：收敛到单槽补丁路径");
            k = 1;
        }
        // K 钳制必须显式：请求 K / 实际 K / 原因 进轮报告（此前注释承诺不降、代码静默降）
        if let Ok(mut g) = self.k_plan.lock() {
            let reason = if k < self.cfg.k {
                if matches!(self.stage(), Stage::RepairPending) {
                    format!(
                        "RepairPending 收敛到单槽补丁（请求 {}，实际 1；与预算无关）",
                        self.cfg.k
                    )
                } else {
                    format!(
                        "预算钳制（remaining={remaining}, per_slot={per_slot}, assumed={assumed}, 请求 {}）",
                        self.cfg.k
                    )
                }
            } else {
                "无钳制".to_string()
            };
            *g = (self.cfg.k, k, reason);
        }
        let base = self
            .next_harness_id()
            .parse::<u32>()
            .map_err(|e| format!("编号解析失败: {e}"))?;

        // 把上一轮的机械判定带进派活文本：让 Harness agent 先读 triage 报告再改
        let failures = self
            .repair_failures
            .lock()
            .map(|m| m.clone())
            .unwrap_or_default();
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
        // 进化：上一轮最优个体（campaign 通过 FF_ELITE_HARNESS 传入源码路径）。
        // slot 0 原样保留（只修编译），slot 1.. 各做一个**不同方向**的补丁。
        let elite_path = self.elite_override.clone().or_else(|| {
            std::env::var("FF_ELITE_HARNESS")
                .ok()
                .filter(|p| !p.is_empty() && std::path::Path::new(p).is_file())
                .map(PathBuf::from)
        });
        let api_surface = crate::api_surface::extract(&self.cfg.src);
        // 公开 API 词表：witness 只能要求“调用方真的能调用”的方法。
        let api_words: std::collections::BTreeSet<&str> = api_surface
            .split(|c: char| !(c.is_alphanumeric() || c == '_'))
            .filter(|w| !w.is_empty())
            .collect();
        let private_methods = declared_private_methods(&self.cfg.src, &api_words);

        // 进化的关键一环：每个槽位拿一份上一轮的 guidance。
        // 只从 inputs/prev_guidance 读；本轮输出目录里的东西一律不读（防"复制当生成"）。
        let guidances: Vec<(String, String)> = self.load_prev_guidance();
        // 方向规格：每份 guidance 一一对应一个 spec（精确映射，无取模、无拆分）。
        let uncovered = self.load_uncovered_apis();
        // guidance 的输入不再是裸 ApiId 列表：先抽 blocker（为什么没打到），
        // 再让 blocker 优先的 API 池决定方向；证据为空时 plan 内部显式降级。
        let blockers = self.round_blockers(&uncovered);
        let has_elite = elite_path.is_some();
        let dir_specs = plan_direction_specs(&guidances, k, has_elite, &blockers, &uncovered);
        let (specs, planned_k, dir_reason) = if elite_path.is_some() {
            let (specs, actual, reason) = plan_variants("elite", dir_specs, k);
            (specs, actual, reason)
        } else {
            // 首轮没有精英：slot 0..k 都是独立生成，但方向仍然互斥。
            let mut specs = Vec::new();
            for slot in 0..k {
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
            (specs, k, format!("首轮独立生成 {k} 路（每路互斥方向）"))
        };
        // Phase 1：k_actual 只数“新方向”，精英槽不占 K（否则 k_actual-k_effective 恒为 1）。
        // 首轮没有精英时 slot 0 也是新方向，必须计入，否则 k_actual 恒比 k_effective 少 1。
        let has_elite_slot = elite_path.is_some();
        let variants = specs
            .iter()
            .filter(|s| (!has_elite_slot || s.slot > 0) && s.direction.is_some())
            .count() as u32;
        let k = planned_k;
        if let Ok(mut g) = self.k_plan.lock() {
            let requested = g.0;
            *g = (
                requested,
                variants,
                format!(
                    "{}；plan_variants: {}；variants={variants}",
                    g.2, dir_reason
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
        for spec in specs {
            let slot = spec.slot;
            let id = format!("{:04}", base + slot);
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
            let direction_label = if slot == 0 && elite_path.is_some() {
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
            let direction_note = if let Some(elite) = &elite_path {
                let (dir, requirement) = if slot == 0 {
                    (
                        "逐字节保留精英（只允许修编译错误，禁止改逻辑、注释、文件头）".to_string(),
                        "最终文件必须与精英源码**逐字节相同**（空 diff 才是正确结果）；\
                         任何注释/头/空白差异都会被判定为未保留精英。",
                    )
                } else if let Some(dir) = spec.direction.as_ref() {
                    (
                        dir.patch_instruction(),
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
                    "\n\n## 精英保留（本轮必须遵守）\n\
                     上一轮最优 harness 在 `{elite}`。**先用 bash `cp` 把它复制到 \n\
                     `harnesses/harness_{id}.rs`，然后只做下面这一个方向的补丁：\n\
                     方向：{dir}\n\
                     禁止：重写整个文件、换一套操作、删掉已有 API 覆盖。\n\
                     硬要求：{requirement}",
                    elite = elite.display(),
                    id = id,
                    dir = dir,
                    requirement = requirement
                )
            } else if let Some(dir) = spec.direction.as_ref() {
                format!(
                    "\n\n## 本轮方向（必须遵守）\n方向：{}\n\
                     只写这一路；不要与其它槽共享同一组 API。\n\
                     硬要求：最终文件不能是上一轮的逐字节复制。",
                    dir.patch_instruction()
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
                        "\n\n[上一轮 guidance：{name}]（照着它选 API 与参数，不要另起一套）\n{text}"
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
            let api_lines: Vec<&str> = api_surface
                .lines()
                .filter(|l| !l.trim().is_empty())
                .collect();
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
                    "\n\n## 本槽 API 提示（不是白名单；真实签名以源码为准）\n{}",
                    picked.join("\n")
                )
            };
            let task = format!(
                "{task}\n\n[本路] 你是本轮 {k} 路并行生成中的第 {}/{k} 路，harness_id 固定为 `{id}`。\
                 只负责这一路：独立读源码、独立写 `harnesses/harness_{id}.rs`、独立编译。\
                 尽量选一组与其他路不重叠的 API（不知道别人选了什么，就选你判断最能展开状态的）。\
                 在 exit 的 reason 里**明确写出你覆盖的 API 组**，后续归因要靠它。\n\
                 {slot_hint}{guidance_note}{direction_note}{slot_api}",
                slot + 1
            );
            let slot_id = id.clone();
            if let Ok(mut m) = tasks.lock() {
                m.insert(id.clone(), task.clone());
            }
            set.spawn(async move {
                let out = ctx.run_agent(AgentKind::Harness, &task, &id).await;
                (slot_id, out)
            });
        }

        let mut ok = Vec::new();
        let mut bad = Vec::new();
        while let Some(joined) = set.join_next().await {
            match joined {
                Ok((id, Ok(run))) => {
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
                        .join(format!("harness_{id}.rs"));
                    // D11/F1: slot0 必须逐字节等于精英；变体必须去掉注释后有实质差异。
                    let mut empty_mutation = false;
                    let mut elite_status: Option<&str> = None;
                    if let Some(elite) = &elite_path {
                        if slot == 0 {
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
                                    let tool = crate::tool_rust::CompileHarnessTool::new(
                                        sandbox,
                                        std::sync::Arc::clone(&self.ctx.toolbox.runner),
                                    );
                                    let args = serde_json::json!({ "harness_id": id });
                                    recompiled =
                                        crate::tool::Tool::invoke(&tool, &args).await.is_ok();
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
                    self.record(run.clone());
                    if exited {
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
                let retry_task = format!(
                    "{text}\n\n[编译重试] 上一次这条路没有编译成功（编译失败或预算耗尽）。\n\
                     本轮**只做一件事**：打开你已写的 `harnesses/harness_{new_id}.rs`，\n\
                     把编译错误逐一修掉并调用 `compile_and_check_harness(\"{new_id}\")` 直到通过；\n\
                     不要扩展功能、不要换 API 面、不要重写整个文件。"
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
                    .join(format!("harness_{id}.rs"));
                let mut st = if run.outcome.starts_with("exited") {
                    "ok"
                } else {
                    "retry_failed"
                };
                if let Some(elite) = &elite_path {
                    if slot == 0 {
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
                                let tool = crate::tool_rust::CompileHarnessTool::new(
                                    sandbox,
                                    std::sync::Arc::clone(&self.ctx.toolbox.runner),
                                );
                                let args = serde_json::json!({ "harness_id": id });
                                recompiled = crate::tool::Tool::invoke(&tool, &args).await.is_ok();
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
            let source = root.join("harnesses").join(format!("harness_{id}.rs"));
            let binary = self
                .ctx
                .src
                .join("fuzz/target/x86_64-unknown-linux-gnu/release")
                .join(format!("harness_{id}"));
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
                } && crate::tool_rust::compiled_source_matches(&self.ctx.src, &id, &source_text);
            if fresh {
                out.ready.push(id);
                continue;
            }
            let sandbox = crate::tool::FileSandbox::new(
                self.ctx.env.clone(),
                AgentKind::Harness,
                self.ctx.src.clone(),
            );
            let tool = crate::tool_rust::CompileHarnessTool::new(
                sandbox,
                std::sync::Arc::clone(&self.ctx.toolbox.runner),
            );
            let args = serde_json::json!({ "harness_id": id });
            match crate::tool::Tool::invoke(&tool, &args).await {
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
                    command: format!(
                        "RUST_BACKTRACE=1 '{}' '{}' 2>&1",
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
                    // 存**原始 panic 行**：预先抽成位置会让 triage 再解析时丢掉 message
                    out.push(Replay {
                        exit_code: o.status,
                        stack_top: text
                            .lines()
                            .find(|l| {
                                l.contains("panicked at ")
                                    || l.starts_with("== ERROR:")
                                    || l.contains("ERROR: AddressSanitizer")
                                    || l.contains("ERROR: libFuzzer")
                            })
                            .map(|s| s.trim().to_string()),
                        message: crate::triage::message_from_text(&text),
                    });
                }
                Err(e) => {
                    tracing::warn!(error = %e, "重放失败");
                    out.push(Replay {
                        exit_code: -1,
                        stack_top: None,
                        message: None,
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
            harness_src: Some(
                self.ctx
                    .env
                    .root()
                    .join("harnesses")
                    .join(format!("harness_{harness_id}.rs")),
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
        let t = triage(&evidence, table).map_err(|e| format!("triage 拒绝: {e}"))?;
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
            "table_sha": table_sha,
            "crate_frame": crate_frame,
            // 结构化归因：findings 只信这里的字段，不再从 md 文本反推。
            "attribution_kind": t.attribution.kind.label(),
            "attribution_reason": &t.attribution.reason,
            "oracle": t.attribution.oracle.map(crate::oracle::kind_name),
            "source": "orchestrator",
        });
        let _ = std::fs::write(&jp, serde_json::to_vec_pretty(&jb).unwrap_or_default());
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
            let source = root.join("harnesses").join(format!("harness_{id}.rs"));
            let source_bytes = std::fs::read(&source).unwrap_or_default();
            if let Some(first) = seen_source.get(&source_bytes) {
                tracing::warn!(harness = %id, duplicate_of = %first, "同源码重复槽位，不参与 campaign");
                if let Ok(mut m) = self.slot_status.lock() {
                    m.insert(id.clone(), "empty_mutation".to_string());
                }
                continue;
            }
            seen_source.insert(source_bytes, id.clone());
            let binary = self
                .ctx
                .src
                .join("fuzz/target/x86_64-unknown-linux-gnu/release")
                .join(format!("harness_{id}"));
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
            let work = root.join("fuzzers").join(format!("fuzzer_{id}"));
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
            let canonical = crate::tool_rust::is_canonical_body(&source_text);
            let corpus = work.join("corpus");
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
            // F8：lineage 只认内容证据（逐字节相同）。位置 slot 只用于报告，不用于授予 corpus。
            let elite_match = elite.is_some() && bytes_same;
            let mut inherited_from: Option<String> = None;
            let mut copied = 0u64;
            let mut shared_copied = 0u64;
            if !corpus_existed {
                // 跨轮回灌：只从**同一 lineage** 的上一轮 corpus 复制，不做全局并集（B5/M8）。
                if elite_match {
                    if let Some(cp) = elite.as_ref().and_then(|e| e.corpus_path.as_ref()) {
                        match copy_corpus(cp, &corpus) {
                            Ok(n) => {
                                copied = n;
                                inherited_from = Some(cp.display().to_string());
                                tracing::info!(
                                    harness = %id,
                                    files = n,
                                    from = %cp.display(),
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
                // （不再按 canonical 门控：否则不用 `next_op` 的 harness 会被饿死。）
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
                cwd: self.ctx.src.join("fuzz"),
                corpus,
                artifacts: work.join("crashes"),
                log_dir: work.join("logs"),
                duration_secs: self.cfg.campaign_budget_s,
                slices: self.cfg.slices,
                dictionary: dict.is_file().then_some(dict),
                gate_key: gate_key.clone(),
                // 默认就是今天的单层行为：每路独立 corpus、不 fork。
                fork: 0,
                independent_corpus: true,
                max_execs: None,
            });
        }
        plans
    }

    /// 注入补丁式 repair 能力（0 measured 时优先尝试一次，而不是直接止损）。
    pub fn with_repairer(mut self, repairer: Arc<dyn RepairRunner>) -> Self {
        self.repairer = Some(repairer);
        self
    }

    /// 显式指定精英源码（测试/嵌入用；优先于 FF_ELITE_HARNESS）。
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
        // 自调用只在 ff-cli 里成立；单元测试/嵌入场景（测试二进制）不能跑这条路径。
        let is_cli = exe
            .file_name()
            .map(|n| n.to_string_lossy().starts_with("ff-cli"))
            .unwrap_or(false);
        if !is_cli {
            tracing::warn!("非 ff-cli 进程：跳过 coverage digest 前置（测试/嵌入）");
            return Ok(());
        }
        // 显式缺路径：没有 fuzzer 产物时，错误必须带路径，不能只报 "No such file or directory"。
        if let Some(e) = coverage_prereq_error(&out) {
            return Err(e);
        }
        let mut cmd = tokio::process::Command::new(exe);
        cmd.arg("coverage")
            .arg("--src")
            .arg(&self.cfg.src)
            .arg("--out")
            .arg(&out);
        // D1：campaign 通过 FF_FROZEN_DENOMINATOR 传入第 1 轮冻结的分母，
        // coverage agent 必须基于同一份分诊断，否则跨轮不可比（验收实测 32/280 vs 31/335）。
        let frozen = std::env::var("FF_FROZEN_DENOMINATOR")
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
            let timeout_s = std::env::var("FF_COVERAGE_TIMEOUT_SECS")
                .ok()
                .and_then(|v| v.parse::<u64>().ok())
                .filter(|n| *n > 0)
                .unwrap_or(300);
            match tokio::time::timeout(Duration::from_secs(timeout_s), cmd.output()).await {
                Ok(Ok(o)) => o,
                Ok(Err(e)) => return Err(format!("跑 coverage 失败: {e}")),
                Err(_) => {
                    return Err(format!(
                        "coverage 超时（>{timeout_s}s，FF_COVERAGE_TIMEOUT_SECS）"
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
    fn load_uncovered_apis(&self) -> Vec<ApiId> {
        let root = self.ctx.env.root();
        let mut paths: Vec<PathBuf> = Vec::new();
        if root.join("coverage/profile.json").is_file() {
            paths.push(root.join("coverage/profile.json"));
        }
        if let Ok(it) = std::fs::read_dir(root.join("fuzzers")) {
            let mut fuzzers: Vec<PathBuf> = it.flatten().map(|e| e.path()).collect();
            fuzzers.sort();
            for d in fuzzers {
                let p = d.join("coverage/profile.json");
                if p.is_file() {
                    paths.push(p);
                }
            }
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
        let started = std::time::Instant::now();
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
            let api_surface = crate::api_surface::extract(&self.cfg.src);
            let api_words: std::collections::BTreeSet<&str> = api_surface
                .split(|c: char| !(c.is_alphanumeric() || c == '_'))
                .filter(|w| !w.is_empty())
                .collect();
            let mut valid = 0usize;
            let mut unverified = 0usize;
            for p in list_guidance(&gdir) {
                let text = std::fs::read_to_string(&p).unwrap_or_default();
                if !crate::session::guidance_text_ok(&text) {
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
        // Phase 0 审计（FF_AUDIT_GUIDANCE=1 才启用）：同轮内把 direction 分两臂。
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
        let mut rendered: Vec<(String, String, DirectionSpec)> = Vec::new();
        for (i, spec) in shown_specs.iter().enumerate() {
            let name = format!("harness_{id}_s{}_guidance.md", i + 1);
            let text = render_guidance(spec, &id, i + 1);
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
        let enrich_task = format!(
            "{task}{blocker_note}\n\n[硬约束] 本轮 guidance 已由确定性渲染写好：{files}。\n\
             你只能修改这三个文件的第 2、3 节（`## 必需 helper` / `## 期望参数值`），\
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
            if crate::session::guidance_text_ok(&final_text) {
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
        self.guidance_restored
            .store(restored, std::sync::atomic::Ordering::Relaxed);
        self.coverage_attempted
            .store(true, std::sync::atomic::Ordering::Relaxed);
        self.guidance_set_checked
            .store(true, std::sync::atomic::Ordering::Relaxed);
        self.guidance_set_ok
            .store(all_match, std::sync::atomic::Ordering::Relaxed);
        if valid < 3 {
            let reason =
                format!("deterministic_guidance_below_three: {valid}/3 valid, set_ok={all_match}");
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
                // 精英槽（字节复制）不占方向，不是变体。
                checks.insert(r.id.clone(), serde_json::json!({ "status": "elite" }));
                continue;
            };
            if !Self::should_track_delta(slot, elite.is_some()) {
                checks.insert(r.id.clone(), serde_json::json!({ "status": "elite" }));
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
            let status = if gain > 0 { "pass" } else { "fail" };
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
                    "adherence": format!("{hit}/{}", spec.targets.len()),
                    "adherence_hits": hit,
                }),
            );
            let ev = ff_core::evidence::Evidence::new(
                format!("cov:{}:r{cur_round}", r.id),
                ff_core::evidence::EvidenceKind::CoverageDelta,
                ff_core::evidence::EvidenceScope::Target(spec.label()),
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
            let mut sp = ff_core::sp::Sp::new(
                format!("sp:{}:r{cur_round}", r.id),
                spec.label(),
                "target-delta",
                spec.direction.patch_instruction(),
                ff_core::sp::OracleSpec::Sanitizer,
            );
            sp.lifecycle = if !r.crashes.is_empty() {
                ff_core::sp::SpLifecycle::Reproduced
            } else if gain == 0 {
                ff_core::sp::SpLifecycle::Refuted
            } else {
                ff_core::sp::SpLifecycle::Fuzzed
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
                if t.len() < 2 || t.len() > 48 {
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
                        | "next_op"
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
                    .map(|s| s == "pass")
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
                    .map(|s| s == "bootstrap")
                    .unwrap_or(false)
            })
            .count() as u32
    }

    fn round_inputs(&self) -> RoundInputs {
        let root = self.ctx.env.root();
        let harnesses_new = count_ext(&root.join("harnesses"), "rs") > self.baseline.harnesses;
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
        let zero_gain_allowed = std::env::var("FF_ALLOW_ZERO_GAIN")
            .map(|v| v == "1")
            .unwrap_or(false);
        RoundInputs {
            harnesses_new,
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
            k_actual: self.k_plan.lock().map(|g| g.1).unwrap_or(0),
            // campaign_attempts 在每次 run_campaign_set 开头 +1，所以第一次评估时
            // 已经是 1。这里换成"修复后重跑次数"（0 = 初次），否则 RepairPending 死分支。
            repair_attempts: self
                .campaign_attempts
                .load(std::sync::atomic::Ordering::Relaxed)
                .saturating_sub(1),
            guidances_new: count_valid_guidance(&root.join("coverage_guidance")),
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
        let harnesses = count_ext(&root.join("harnesses"), "rs");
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
            let src = root.join("harnesses").join(format!("harness_{id}.rs"));
            let text = std::fs::read_to_string(&src).unwrap_or_default();
            let b = self
                .ctx
                .src
                .join("fuzz/target/x86_64-unknown-linux-gnu/release")
                .join(format!("harness_{id}"));
            if crate::tool_rust::is_canonical_body(&text) {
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
            // 3 字节 ops 种子只对调用 `next_op` 的 harness 有语义；非 canonical 槽不灌，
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
                if has_file(&entry.path().join("corpus")) {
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
    async fn run_double_layer(
        &self,
        runner: &dyn CampaignRunner,
        budget: &BudgetPlan,
        plans: &[CampaignPlan],
    ) -> Result<Vec<CampaignResult>, String> {
        let Some(base) = plans.first() else {
            return Ok(Vec::new());
        };
        let root = self.ctx.env.root();
        let work = root.join("fuzzers").join("global");
        let corpus = work.join("corpus");
        std::fs::create_dir_all(&corpus).map_err(|e| format!("建全局 corpus 失败: {e}"))?;
        // 用共享语料池灌全局 corpus；SP 的独立 corpus 绝不读这份。
        let seeded = crate::seed::merge_corpus(&crate::seed::shared_corpus_dir(root), &corpus);
        tracing::info!(
            seeded,
            fork = budget.global_fork,
            secs = budget.global_secs,
            "双层执行：全局层（共享 corpus）"
        );
        let global = CampaignPlan {
            id: base.id.clone(),
            binary: base.binary.clone(),
            cwd: base.cwd.clone(),
            corpus: corpus.clone(),
            artifacts: work.join("crashes"),
            log_dir: work.join("logs"),
            duration_secs: budget.global_secs,
            slices: 1,
            dictionary: base.dictionary.clone(),
            gate_key: base.gate_key.clone(),
            fork: budget.global_fork,
            independent_corpus: false,
            max_execs: None,
        };
        let global_results = runner.run_set(vec![global]).await?;
        let ledger = serde_json::json!({
            "layer": "global",
            "fork": budget.global_fork,
            "secs": budget.global_secs,
            "corpus": corpus.display().to_string(),
            "results": global_results
                .iter()
                .map(|r| serde_json::json!({
                    "id": r.id,
                    "state": format!("{:?}", r.state),
                    "execs": r.execs,
                    "coverage": r.coverage,
                    "features": r.features,
                    "corpus_files": r.corpus_files,
                    "crashes": r.crashes.len(),
                }))
                .collect::<Vec<_>>(),
        });
        let _ = std::fs::write(
            root.join("global_layer.json"),
            serde_json::to_vec_pretty(&ledger).unwrap_or_default(),
        );
        // 预算太小、分不出任何一个 SP 的 1 秒时，计划会显式关闭 SP 层：
        // 此时全局层就是唯一一层，直接返回它的结果，绝不凭空跑 0 秒 SP。
        if !budget.sp_enabled() {
            return Ok(global_results);
        }
        // SP 层：每路独立 corpus + 短预算 + 可选 execs 上限；永不 fork。
        let sp_plans: Vec<CampaignPlan> = plans
            .iter()
            .map(|plan| {
                let mut sp = plan.clone();
                sp.duration_secs = budget.sp_secs;
                sp.slices = 1;
                sp.fork = 0;
                sp.independent_corpus = true;
                sp.max_execs = None;
                sp
            })
            .collect();
        if sp_plans.is_empty() {
            return Ok(Vec::new());
        }
        tracing::info!(
            k = sp_plans.len(),
            secs = budget.sp_secs,
            max_execs = budget.sp_max_execs,
            "双层执行：SP 层（独立 corpus）"
        );
        let mut sp_results = runner.run_set(sp_plans).await?;
        // 全局层的 crash 也要进账：并入同一二进制（base.id）的槽位结果，
        // 供归因与补 triage 使用；按文件名（内容哈希）去重。
        if let Some(g) = global_results.first() {
            if let Some(target) = sp_results.iter_mut().find(|r| r.id == base.id) {
                for c in &g.crashes {
                    if !target
                        .crashes
                        .iter()
                        .any(|x| x.file_name() == c.file_name())
                    {
                        target.crashes.push(c.clone());
                    }
                }
            }
        }
        Ok(sp_results)
    }

    async fn run_campaign_set(&self) -> Result<String, String> {
        let runner = match &self.campaign {
            Some(r) => Arc::clone(r),
            None => {
                return Err(
                    "没有注入 CampaignRunner：K 路执行需要 ff-cli 的实现，不允许静默退回单路"
                        .to_string(),
                )
            }
        };
        self.campaign_attempts
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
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
        let mut sweep = self.compile_sweep().await;
        // 编译淘汰也是 guidance 的 blocker 证据：必须带具体编译错误原文。
        for (id, error) in &sweep.failed {
            self.record_blocked_variant(BlockedVariant::compile_failed(id.clone(), error.clone()));
        }
        // 单一准入：只有 admit_all 返回的 id 才能进 build_plans。
        let gate = crate::gate::Gate::new(&seed_root, &self.ctx.src);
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
        let (admitted, reports) = gate.admit_all(&sweep.ready, &sweep.dropped);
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
            }
        }
        // P0-A 第 3 步：fast/full smoke（FF_GATE_SMOKE=fast|full 显式开启）。
        // 失败槽位从白名单移除并降为 Quarantined，不占 campaign 预算。
        let smoke_cfg = crate::gate::SmokeConfig::from_env();
        let (admitted, smoke_failed) = crate::gate::smoke_admit(
            &gate,
            self.ctx.toolbox.runner.as_ref(),
            admitted,
            &smoke_cfg,
        )
        .await;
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
        }
        if admitted.is_empty() {
            self.measured_zero
                .store(true, std::sync::atomic::Ordering::Relaxed);
            return Err("所有 harness 都被 gate 隔离（见 gate/ 报告）".to_string());
        }
        let mut plans = self.build_plans(&admitted);
        if plans.is_empty() {
            return Err("准入后仍没有可跑的 harness".to_string());
        }
        // 物化完成后立刻用 libFuzzer 自己的 cmin 压一遍：一次批量 merge 换掉
        // 之后每路 init 把上万个文件执行一遍的成本（实测 12k → 1k 选中）。
        for plan in plans.iter_mut().filter(|_| crate::seed::compact_enabled()) {
            let bin = self
                .ctx
                .env
                .root()
                .join("fuzzers")
                .join(format!("fuzzer_{}", plan.id))
                .join(format!("harness_{}", plan.id));
            if !bin.is_file() {
                continue;
            }
            let files = std::fs::read_dir(&plan.corpus)
                .map(|it| it.flatten().filter(|e| e.path().is_file()).count())
                .unwrap_or(0);
            // 少于 64 个文件时 merge 的收益抵不上启动开销。
            if files < 64 {
                continue;
            }
            match crate::seed::compact_corpus(self.ctx.toolbox.runner.as_ref(), &bin, &plan.corpus).await {
                Ok(n) => {
                    tracing::info!(harness = %plan.id, selected = n, "语料已最小化（batch merge）")
                }
                Err(e) => {
                    tracing::warn!(harness = %plan.id, error = %e, "语料最小化失败，保留原样")
                }
            }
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
                self.run_double_layer(runner.as_ref(), &budget, &plans)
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
                    if let Err(e) = self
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
                        tracing::warn!(harness = %id, error = %e, "repair 前的 triage 失败，退回通用 repair");
                    }
                }
            }
            if let (Some(repairer), Some((id, crash, _))) = (self.repairer.clone(), target) {
                let req = RepairRequest {
                    harness_id: id.clone(),
                    crash_input: crash,
                };
                match repairer.repair(req).await {
                    Ok(rep) => {
                        tracing::info!(
                            harness = %rep.harness_id,
                            measured = rep.measured,
                            execs = rep.execs,
                            "repair 结果"
                        );
                        if rep.measured && rep.execs >= 10_000 {
                            // repair 改了源码 -> 必须重新准入（新 key），否则 gate 凭据失效。
                            let gate = crate::gate::Gate::new(root, &self.ctx.src);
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
                        Ok(_) => {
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
                    Ok(_) => {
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
                self.harness_fanout(task).await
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
        // 两本账取 max：spent_tokens 只覆盖被 record 的会话，Seed/Manager 的消耗
        // 只有客户端计数器看得见。只查 spent 会让闸门在真实超限时仍放行。
        let spent = self.spent_tokens.load(std::sync::atomic::Ordering::Relaxed);
        let client = self.ctx.llm.tokens_used();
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
    let mut ids = Vec::new();
    if let Ok(it) = std::fs::read_dir(dir) {
        for e in it.flatten() {
            let name = e.file_name().to_string_lossy().to_string();
            if let Some(rest) = name.strip_prefix("harness_") {
                if let Some(id) = rest.strip_suffix(".rs") {
                    ids.push(id.to_string());
                }
            }
        }
    }
    ids.sort();
    ids
}

fn copy_corpus(src: &Path, dst: &Path) -> Result<u64, FuzzForgeError> {
    std::fs::create_dir_all(dst).map_err(|e| FuzzForgeError::io(dst, e))?;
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
                std::fs::copy(&p, &to).map_err(|e| FuzzForgeError::io(&p, e))?;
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
fn count_valid_guidance(dir: &Path) -> usize {
    list_guidance(dir)
        .into_iter()
        .filter(|p| {
            std::fs::read_to_string(p)
                .map(|t| crate::session::guidance_text_ok(&t))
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
    use super::*;
    use crate::campaign::{CampaignResult, CampaignState};
    use crate::tool::{ShellOutput, ShellSpec};
    use ff_core::budget::plan_budget;
    use ff_core::{FuzzForgeError, ToolCall, ToolRequest, ToolResponse};
    use serde_json::json;
    use std::collections::BTreeMap;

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
                    ff_core::ChatMessage::System { content } => Some(content.clone()),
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
        async fn complete_tools(&self, req: ToolRequest) -> Result<ToolResponse, FuzzForgeError> {
            let role = role_of(&req);
            if let Ok(mut p) = self.prompts.lock() {
                p.push((role.clone(), req));
            }
            let mut cur = self
                .cursor
                .lock()
                .map_err(|_| FuzzForgeError::Llm("cursor poisoned".into()))?;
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
                            class: Some(crate::panic_table::CrashClass::ContractPanic {
                                file: "array_string.rs".to_string(),
                                line: 374,
                                kind: crate::panic_table::PanicKind::PanicOob,
                            }),
                            plateau: None,
                            gate_reason: None,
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
                       "content": format!("use arbitrary::Unstructured;\n// 统一输入协议：Unstructured\n// slot {id}\npub fn harness(_u: &mut Unstructured) {{}}\n")}),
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
    fn build_plans_inherits_elite_corpus_by_lineage_not_slot_id() {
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
        // 0002 与精英不同 -> 自己的 lineage，不继承
        assert!(!fx
            .cfg
            .out
            .join("fuzzers/fuzzer_0002/corpus/elite-seed")
            .exists());
        let meta2: serde_json::Value = serde_json::from_str(
            &std::fs::read_to_string(fx.cfg.out.join("fuzzers/fuzzer_0002/lineage.json"))
                .expect("meta"),
        )
        .expect("json");
        assert_ne!(meta2["lineage"], "L-0009");
        assert!(meta2["inherited_corpus"].is_null());
    }

    #[test]
    fn build_plans_shares_canonical_seed_pool_and_corpus() {
        let fx = fixture("sharedcanon", 2);
        let body = "use arbitrary::Unstructured;\npub fn harness(u: &mut Unstructured) { while let Some(op) = next_op(u) { let _ = op.code; } }\n";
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
        std::fs::write(seeds.join("seed_ops_mixed"), [0u8, 1, 2, 3, 4, 5]).expect("seed");
        std::fs::write(
            seeds.join("accepted.json"),
            br#"{"0001":["seed_ops_mixed"],"0002":["seed_ops_mixed"]}"#,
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
                p.corpus.join("seed_ops_mixed").is_file(),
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
            assert_eq!(meta["canonical"], true, "{}", p.id);
        }
    }

    #[test]
    fn stage_budgets_are_bounded_by_kind() {
        assert_eq!(stage_budget(AgentKind::Harness).as_secs(), 900);
        assert_eq!(stage_budget(AgentKind::Seed).as_secs(), 300);
        assert_eq!(stage_budget(AgentKind::Coverage).as_secs(), 480);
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
                ff_core::blocker::Observation {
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
        let specs = plan_direction_specs(&g, 4, true, &[], &[]);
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
        let specs = plan_direction_specs(&g, 2, true, &[], &[]);
        let (plans, _, _) = plan_variants("elite", specs, 2);
        assert!(
            plans[0].direction.is_none(),
            "slot0 必须是精英本体，不拿 guidance"
        );
        let d = plans[1].direction.as_ref().expect("variant");
        assert_eq!(d.guidance, Some(0), "变体必须精确绑定 guidance 0");
        assert!(guidance_matches_spec(&g[0].1, d));
    }

    #[test]
    fn guidance_set_equality_rejects_extra_or_missing_api() {
        let text = guidance_md(&["push", "pop", "retain"]);
        let g = vec![("g.md".to_string(), text.clone())];
        let specs = plan_direction_specs(&g, 2, true, &[], &[]);
        let spec = &specs[0];
        assert!(guidance_matches_spec(&text, spec));
        let extra = text.replace("`retain`", "`retain`、`swap_remove`");
        assert!(!guidance_matches_spec(&extra, spec), "多一个 API 必须拒绝");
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
        let specs = plan_direction_specs(&[], 6, true, &[], &[]);
        assert_eq!(specs.len(), 5, "{specs:?}");
        let fps: std::collections::BTreeSet<String> =
            specs.iter().map(|s| s.fingerprint.clone()).collect();
        assert_eq!(fps.len(), 5, "fallback 指纹必须互异");
        let (plans, k, _) = plan_variants("elite", specs, 6);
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
        assert_eq!(count_valid_guidance(&dir), 1, "degraded 文件不算 guidance");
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
        let d = std::env::temp_dir().join(format!("ff-cov-attempt-{}", std::process::id()));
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
    fn no_measured_variant_is_terminal_after_one_repair() {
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
        assert_eq!(first.stage, Stage::RepairPending);
        assert_eq!(first.reason, "no_measured_variant");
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
            ..Default::default()
        });
        assert_eq!(v.status, "complete", "{:?}", v);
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
        let (plans, k, _) = plan_variants("elite", vec![a, b, c], 4);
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
        let specs = plan_direction_specs(&[], 2, true, &blockers, &apis);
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
        let specs = plan_direction_specs(&[], 2, false, &[], &apis);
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
        let specs = plan_direction_specs(&[], 2, true, &[], &apis);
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
    async fn double_layer_budget_runs_global_then_sp() {
        let fx = fixture("dual-layer", 1);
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
            independent_corpus: true,
            max_execs: None,
        }];
        let budget = plan_budget(600, 1, 1);
        assert!(budget.is_enabled() && budget.sp_enabled());

        let results = disp
            .run_double_layer(campaign.as_ref(), &budget, &plans)
            .await
            .expect("double layer");

        assert_eq!(results.len(), 1, "只有 SP 层进 K 路归因");
        let seen = campaign.plans.lock().expect("plans");
        assert_eq!(seen.len(), 2, "先全局层、后 SP 层，各一次 run_set");
        assert_eq!(seen[0].len(), 1, "全局层只跑一个目标");
        let global = &seen[0][0];
        assert_eq!(global.fork, budget.global_fork);
        assert!(!global.independent_corpus, "全局层是共享 corpus");
        assert_eq!(global.duration_secs, budget.global_secs);
        assert!(
            global.corpus.ends_with("fuzzers/global/corpus"),
            "全局 corpus 必须独立目录: {:?}",
            global.corpus
        );
        assert_eq!(seen[1].len(), 1, "SP 层每个变体一路");
        let sp = &seen[1][0];
        assert_eq!(sp.fork, 0, "SP 绝不 fork");
        assert!(sp.independent_corpus);
        assert_eq!(sp.duration_secs, budget.sp_secs);
        assert_eq!(sp.max_execs, None);
        assert_eq!(sp.corpus, plans[0].corpus, "SP 用回自己的独立 corpus");
        assert!(
            root.join("global_layer.json").is_file(),
            "全局层必须单独落账本，不能污染 K 路归因"
        );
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
