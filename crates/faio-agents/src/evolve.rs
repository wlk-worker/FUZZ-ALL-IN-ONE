//! 精英保留 + 定向补丁 + 选择：让 harness 真正"按结果进化"。
//!
//! 回路（每轮）：
//! 1. **ELITE**：上一轮按固定分母覆盖选出的最优个体（不是重写，而是保留源码）；
//! 2. **MUTATE**：对精英做 K-1 个**方向不同**的定向补丁（补丁必须互不相同）；
//! 3. **EVALUATE**：每个变体各跑 campaign；
//! 4. **SELECT**：按（覆盖分支数, execs）选最优，成为下一轮精英；
//! 5. **CARRY**：写入 lineage，下一轮继续。
//!
//! 这里只放**纯决策**（不含 IO）：方向规划、去重、钳制、选择、lineage 行、
//! 源码级 witness gate 与确定性 guidance 渲染。真正的文件读写与派活由
//! orchestrator / campaign_driver 调用这些函数。

use crate::campaign::{CampaignResult, CampaignState};
use faio_core::blocker::{Blocker, BlockerKind, BlockerState};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// 一个可定向的 API 身份。
///
/// 约束（来自专家评审）：
/// - `owner` 是**归属边界**，一个方向里的 targets 不能跨 owner；
/// - `targets` 两两不交，否则 K 路会互相抢同一组 API；
/// - `uncovered` 记录"这个 API 在当前覆盖里确实还有没打到的分支"。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, PartialOrd, Ord)]
pub struct ApiId {
    /// 源码文件所属的模块路径（例如 `io/buf_reader`）。
    pub module_path: String,
    /// 归属者（类型 / 模块），例如 `tokio::io::BufReader`。
    pub owner: String,
    /// `inherent` / `trait` / `module` / `unknown`。
    pub owner_kind: String,
    /// 方法名（不含 owner），例如 `fill_buf`。
    pub method: String,
    /// 源码文件（相对 crate 根）。
    pub file: String,
    /// 是否还有未覆盖分支 / 从未被调用。
    pub uncovered: bool,
    /// 该函数的 branch 总数（0 表示没有可观测缺口，不能做靶点）。
    #[serde(default)]
    pub branches_total: u32,
    #[serde(default)]
    pub branches_covered: u32,
    /// 未覆盖分支的稳定 key（`src/...:line:col`）。
    #[serde(default)]
    pub branch_sites: Vec<String>,
    /// Phase 2：Blocker 分类（入口未打通 / 深路径 / harness / oracle）。
    #[serde(default)]
    pub blocker: String,
}

impl ApiId {
    pub fn new(
        module_path: impl Into<String>,
        owner: impl Into<String>,
        method: impl Into<String>,
        file: impl Into<String>,
        uncovered: bool,
    ) -> Self {
        Self {
            module_path: module_path.into(),
            owner: owner.into(),
            owner_kind: "unknown".to_string(),
            method: method.into(),
            file: file.into(),
            uncovered,
            branches_total: 0,
            branches_covered: 0,
            branch_sites: Vec::new(),
            blocker: String::new(),
        }
    }

    /// 稳定的身份键：owner + method（不带泛型参数）。
    /// 没有 owner 的裸方法名（历史 guidance 只有 `push` 这种写法）就只用 method，
    /// 保证"渲染 → 反解"的集合相等校验可往返。
    pub fn key(&self) -> String {
        if self.owner.is_empty() {
            self.method.clone()
        } else {
            format!("{}::{}", self.owner, self.method)
        }
    }

    /// 写进 guidance / prompt 的形式。
    pub fn label(&self) -> String {
        self.key()
    }
}

// ---------------------------------------------------------------------------
// Blocker：把"上一轮为什么没打到"变成 guidance 的一等输入
// ---------------------------------------------------------------------------

/// 一轮 guidance 输入里最多保留多少个 open blocker（防止 prompt 被日志淹没）。
pub const MAX_OPEN_BLOCKERS: usize = 50;

/// 单个 blocker 保留的证据条数上限。
pub const MAX_BLOCKER_EVIDENCE: usize = 4;

/// 一个失败变体的 live 证据（编译淘汰 / 早崩 / gate 拒绝 / 超时）。
///
/// 刻意与 [`CampaignResult`] 解耦：编排层既能把"编译失败"（根本没有
/// `CampaignResult`）也能把"campaign 跑挂"塞进同一套 blocker 输入。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockedVariant {
    pub harness_id: String,
    /// **具体原因原文**（编译错误 / panic 位置 / gate 拒绝理由），不许只写标签。
    pub reason: String,
    /// true = 编译失败（campaign 还没开始），false = 跑挂/超时/被 gate 拒绝。
    pub compile_error: bool,
    /// 崩溃锚点（有就带上）。
    pub panic_at: Option<String>,
    /// campaign 状态标签（compile / aborted / timed-out / spawn-failed / gate-rejected）。
    pub state: String,
}

impl BlockedVariant {
    pub fn compile_failed(harness_id: impl Into<String>, error: impl Into<String>) -> Self {
        let error = error.into();
        Self {
            harness_id: harness_id.into(),
            reason: format!("编译失败: {error}"),
            compile_error: true,
            panic_at: None,
            state: "compile".to_string(),
        }
    }

    pub fn execution_failed(
        harness_id: impl Into<String>,
        state: impl Into<String>,
        reason: impl Into<String>,
        panic_at: Option<String>,
    ) -> Self {
        let state = state.into();
        let reason = reason.into();
        Self {
            harness_id: harness_id.into(),
            reason: if reason.is_empty() {
                format!("campaign 状态 {state}")
            } else {
                reason
            },
            compile_error: false,
            panic_at,
            state,
        }
    }

    /// 从 campaign 结果抽取；`Measured` 不是失败，返回 None。
    pub fn from_campaign(result: &CampaignResult) -> Option<Self> {
        if result.state == CampaignState::Measured {
            return None;
        }
        let state = format!("{:?}", result.state).to_ascii_lowercase();
        let reason = result
            .gate_reason
            .clone()
            .or_else(|| result.panic_at.clone())
            .unwrap_or_else(|| format!("campaign 状态 {:?}", result.state));
        Some(Self::execution_failed(
            result.id.clone(),
            state,
            reason,
            result.panic_at.clone(),
        ))
    }
}

/// 本轮 guidance 的全部 live 证据。
#[derive(Debug, Clone, Default)]
pub struct GuidanceEvidence {
    pub round: u32,
    /// 覆盖档案里"有分支且未覆盖"的 API（live evidence 的 API 面）。
    pub uncovered: Vec<ApiId>,
    /// 本轮失败变体（编译淘汰 + campaign 失败 + gate 拒绝）。
    pub failures: Vec<BlockedVariant>,
    /// 本轮是否有可用 corpus（共享池或任一路 corpus 非空）。
    pub corpus_present: bool,
}

/// `ApiId.blocker` 字符串 -> 核心 `BlockerKind`/`BlockerState`。
fn classify_api_blocker(raw: &str, uncovered: bool) -> (BlockerKind, BlockerState) {
    let kind = if raw.starts_with("HarnessRejected") {
        BlockerKind::HarnessRejected
    } else if raw.starts_with("EntryNotSynthesized") {
        BlockerKind::EntryNotSynthesized
    } else if raw.starts_with("SanitizerSilent") {
        BlockerKind::SanitizerSilent
    } else if raw.starts_with("OracleMissing") {
        BlockerKind::OracleMissing
    } else {
        BlockerKind::Unreached
    };
    let state = match kind {
        BlockerKind::EntryNotSynthesized => BlockerState::SeedRelated,
        BlockerKind::HarnessRejected => BlockerState::HarnessRelated,
        BlockerKind::SanitizerSilent => BlockerState::LibraryRelated,
        BlockerKind::Unreached => BlockerState::HarnessRelated,
        BlockerKind::OracleMissing => BlockerState::Open,
    };
    // 已经有覆盖增量的 API 不是开放 blocker：显式 Closed，dedupe 时丢掉。
    if uncovered {
        (kind, state)
    } else {
        (kind, BlockerState::Closed)
    }
}

/// 一个未覆盖、有分支的 API -> 一个 Blocker。
pub fn blocker_for_uncovered_api(api: &ApiId, round: u32) -> Blocker {
    let (kind, state) = classify_api_blocker(&api.blocker, api.uncovered);
    let mut evidence: Vec<String> = api
        .branch_sites
        .iter()
        .take(MAX_BLOCKER_EVIDENCE)
        .cloned()
        .collect();
    if !api.file.is_empty() {
        evidence.push(format!("file={}", api.file));
    }
    let uncovered_branches = api
        .branches_total
        .saturating_sub(api.branches_covered);
    let detail = if api.branches_covered == 0 {
        format!(
            "从未被调用（0/{} 分支未覆盖，file {}）",
            api.branches_total, api.file
        )
    } else {
        format!(
            "未覆盖分支 {uncovered_branches}/{}（file {}）",
            api.branches_total, api.file
        )
    };
    Blocker {
        id: format!("{}#r{round}", api.key()),
        target: api.key(),
        kind,
        state,
        evidence,
        attempts: 1,
        last_attempt_round: round,
        detail,
    }
}

/// 一个失败变体 -> `HarnessRejected` blocker，`detail` 必须带**原文原因**。
pub fn blocker_for_failed_variant(variant: &BlockedVariant, round: u32) -> Blocker {
    let mut evidence = vec![format!("state={}", variant.state)];
    if let Some(anchor) = &variant.panic_at {
        evidence.push(format!("panic_at={anchor}"));
    }
    if !variant.reason.is_empty() {
        evidence.push(variant.reason.clone());
    }
    Blocker {
        id: format!("{}#r{round}", variant.harness_id),
        target: format!("harness_{}", variant.harness_id),
        kind: BlockerKind::HarnessRejected,
        state: BlockerState::HarnessRelated,
        detail: variant.reason.clone(),
        evidence,
        attempts: 1,
        last_attempt_round: round,
    }
}

/// 没有 corpus 也是 blocker：入口只能从空输入起步，长路径不可能被走到。
pub fn blocker_for_missing_corpus(round: u32) -> Blocker {
    Blocker {
        id: format!("corpus#r{round}"),
        target: "corpus".to_string(),
        kind: BlockerKind::EntryNotSynthesized,
        state: BlockerState::SeedRelated,
        evidence: vec!["本轮没有可用 corpus 文件".to_string()],
        attempts: 1,
        last_attempt_round: round,
        detail: "corpus 缺失/为空：入口只能从空输入起步，长路径不可能被走到".to_string(),
    }
}

fn kind_rank(kind: BlockerKind) -> u8 {
    match kind {
        BlockerKind::HarnessRejected => 0,
        BlockerKind::EntryNotSynthesized => 1,
        BlockerKind::Unreached => 2,
        BlockerKind::SanitizerSilent => 3,
        BlockerKind::OracleMissing => 4,
    }
}

pub fn blocker_kind_label(kind: BlockerKind) -> &'static str {
    match kind {
        BlockerKind::Unreached => "unreached",
        BlockerKind::EntryNotSynthesized => "entry-not-synthesized",
        BlockerKind::HarnessRejected => "harness-rejected",
        BlockerKind::SanitizerSilent => "sanitizer-silent",
        BlockerKind::OracleMissing => "oracle-missing",
    }
}

/// 按 `(target, kind)` 去重、合并证据、只留 open、并按可执行性排序后封顶。
pub fn dedupe_blockers(blockers: Vec<Blocker>) -> Vec<Blocker> {
    let mut map: BTreeMap<(String, u8), Blocker> = BTreeMap::new();
    for blocker in blockers {
        if blocker.state == BlockerState::Closed {
            continue;
        }
        let key = (blocker.target.clone(), kind_rank(blocker.kind));
        match map.get_mut(&key) {
            Some(old) => {
                old.evidence.extend(blocker.evidence);
                old.evidence.sort();
                old.evidence.dedup();
                old.evidence.truncate(MAX_BLOCKER_EVIDENCE);
                old.attempts = old.attempts.saturating_add(blocker.attempts);
                old.last_attempt_round =
                    old.last_attempt_round.max(blocker.last_attempt_round);
                if !blocker.detail.is_empty() {
                    old.detail = blocker.detail;
                }
                // 状态取更"开放"的一方：Closed 已在上面丢弃。
                if old.state == BlockerState::Closed {
                    old.state = blocker.state;
                }
            }
            None => {
                map.insert(key, blocker);
            }
        }
    }
    let mut out: Vec<Blocker> = map.into_values().collect();
    // HarnessRejected 最可执行，排最前；同 kind 按 target 稳定排序。
    out.sort_by(|a, b| (kind_rank(a.kind), &a.target).cmp(&(kind_rank(b.kind), &b.target)));
    out.truncate(MAX_OPEN_BLOCKERS);
    out
}

/// 从 live evidence 构建本轮 guidance 的 blocker 输入。
///
/// 每个未覆盖且带分支的 API 一个 Blocker；每个失败变体一个 HarnessRejected
/// Blocker；没有 corpus 时再加一个入口 blocker。最后按 `(api, kind)` 去重并封顶。
pub fn build_blockers(evidence: &GuidanceEvidence) -> Vec<Blocker> {
    let mut out = Vec::new();
    for api in &evidence.uncovered {
        if !api.uncovered {
            continue;
        }
        out.push(blocker_for_uncovered_api(api, evidence.round));
    }
    for failure in &evidence.failures {
        out.push(blocker_for_failed_variant(failure, evidence.round));
    }
    if !evidence.corpus_present {
        out.push(blocker_for_missing_corpus(evidence.round));
    }
    dedupe_blockers(out)
}

/// 把 blocker 映射回 live API 索引（只保留能对上 branch-bearing API 的）。
///
/// 返回顺序由 blocker 顺序决定（HarnessRejected 在前，但通常对不上 API；
/// EntryNotSynthesized / Unreached 的 API 会按 blocker 优先级进入方向池）。
pub fn blocked_api_pool(blockers: &[Blocker], uncovered: &[ApiId]) -> Vec<ApiId> {
    let index: BTreeMap<String, &ApiId> = uncovered.iter().map(|a| (a.key(), a)).collect();
    let mut out: Vec<ApiId> = Vec::new();
    let mut seen: BTreeSet<String> = BTreeSet::new();
    for blocker in blockers {
        if let Some(api) = index.get(&blocker.target) {
            if seen.insert(api.key()) {
                out.push((*api).clone());
            }
        }
    }
    out
}

/// 渲染"上一轮为什么没打到"的确定性 prompt 片段。
///
/// 空 blocker 不是错误：显式降级为"只按覆盖缺口给方向"，并禁止模型编造原因。
pub fn render_blocker_prompt(blockers: &[Blocker]) -> String {
    let mut out = String::from("\n\n## 上一轮为什么没打到（blocker 证据）\n");
    if blockers.is_empty() {
        out.push_str(
            "- （本轮没有可用的 blocker 证据：降级为只按覆盖缺口给方向；不要凭空编造原因）\n",
        );
        return out;
    }
    out.push_str(&format!(
        "- open blocker {} 个（上限 {}，按 (api, kind) 去重）\n",
        blockers.len(),
        MAX_OPEN_BLOCKERS
    ));
    for blocker in blockers {
        out.push_str(&format!(
            "- [{}] `{}`：{}（尝试 {} 次，最近第 {} 轮）\n",
            blocker_kind_label(blocker.kind),
            blocker.target,
            if blocker.detail.is_empty() {
                "无具体原因"
            } else {
                &blocker.detail
            },
            blocker.attempts,
            blocker.last_attempt_round
        ));
        for evidence in blocker.evidence.iter().take(3) {
            out.push_str(&format!("  - 证据：{evidence}\n"));
        }
    }
    out.push_str(
        "\n把上面的具体原因写进第 2/3 节：编译失败就改签名/前置条件，早崩就补 guard，\
         corpus 缺失就先造/合并种子；禁止只重复第 1 节的 API 名。\n",
    );
    out
}

/// 一个方向的完整规格。`plan_variants` 只接受规格，不再接受裸标签。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirectionSpec {
    pub direction: Direction,
    /// 本方向必须调到的 API（同一 owner）。
    pub targets: Vec<ApiId>,
    /// 本方向**不许**新增的 API（来自其它方向的目标）。
    pub anti_targets: Vec<ApiId>,
    /// 内容指纹：方向标签 + 排序后的 target key。重复指纹 = 重复方向。
    pub fingerprint: String,
    /// 该方向对应的上一轮 guidance 下标（确定性 A+B 的精确映射）。
    #[serde(default)]
    pub guidance: Option<usize>,
}

impl DirectionSpec {
    pub fn new(direction: Direction, targets: Vec<ApiId>, anti_targets: Vec<ApiId>) -> Self {
        let fingerprint = direction_fingerprint(&direction, &targets);
        Self {
            direction,
            targets,
            anti_targets,
            fingerprint,
            guidance: None,
        }
    }

    pub fn with_guidance(mut self, idx: usize) -> Self {
        self.guidance = Some(idx);
        self
    }

    pub fn label(&self) -> String {
        self.direction.label()
    }

    /// 给 Harness agent 的补丁指令（可执行、带目标清单）。
    pub fn patch_instruction(&self) -> String {
        self.patch_instruction_with(|_| true)
    }

    /// 同上，但只显示 `keep` 允许的 target。
    ///
    /// 用途：coverage guidance 的目标里混着 harness **链接不到**的内部符号；
    /// 过滤只影响**展示**，不改 `targets` 本身——因为 `guidance_matches_spec` 要求
    /// "spec.targets 与 guidance 第 1 节集合相等"，改 targets 会让整份 guidance 被丢掉。
    pub fn patch_instruction_with(&self, keep: impl Fn(&ApiId) -> bool) -> String {
        let shown: Vec<&ApiId> = self.targets.iter().filter(|t| keep(t)).collect();
        if shown.is_empty() {
            return self.direction.patch_instruction();
        }
        let targets = shown
            .iter()
            .map(|t| format!("`{}`", t.key()))
            .collect::<Vec<_>>()
            .join("、");
        let anti = if self.anti_targets.is_empty() {
            String::new()
        } else {
            let list = self
                .anti_targets
                .iter()
                .take(6)
                .map(|t| format!("`{}`", t.key()))
                .collect::<Vec<_>>()
                .join("、");
            format!("；其它方向的目标（{list}）可以顺便碰，但**不许替代**本路目标")
        };
        format!(
            "只针对目标 API 组 {targets} 补操作（blocker={blockers}）：保留精英的其它所有操作与常量，\
             新增的调用必须先满足前置条件（索引/长度先 clamp 到合法范围，容量与边界先确认）{anti}",
            blockers = self
                .targets
                .iter()
                .map(|t| t.blocker.as_str())
                .filter(|b| !b.is_empty())
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect::<Vec<_>>()
                .join(",")
        )
    }

    /// 给**不继承精英**的槽用的补丁指令（2026-11-25 专家复核 B1）。
    ///
    /// 旧实现让非 slot0 槽也拿到 `patch_instruction_with` 的正文
    /// （「保留精英的其它所有操作与常量」），而同一路又收到 `elite_note`
    /// 「必须从零写」—— 一条提示词里两条相反硬约束。
    /// 这里给"从零写"的独立措辞：不再提"保留精英"，只约束本方向要打的 API 组。
    pub fn patch_instruction_scratch_with(&self, keep: impl Fn(&ApiId) -> bool) -> String {
        let shown: Vec<&ApiId> = self.targets.iter().filter(|t| keep(t)).collect();
        if shown.is_empty() {
            return self.direction.patch_instruction();
        }
        let targets = shown
            .iter()
            .map(|t| format!("`{}`", t.key()))
            .collect::<Vec<_>>()
            .join("、");
        let blockers = self
            .targets
            .iter()
            .map(|t| t.blocker.as_str())
            .filter(|b| !b.is_empty())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect::<Vec<_>>()
            .join(",");
        format!(
            "这一路**从零写**（不继承任何已有 harness）：本方向要求打到的目标 API 组是 {targets}\
             （blocker={blockers}）。新增调用必须先满足前置条件（索引/长度先 clamp 到合法范围、\
             容量与边界先确认）；不要依赖任何「已有操作」——没有父代可保留。"
        )
    }
}

/// 方向指纹：方向标签 + 排序后的 target key（重复指纹 = 重复方向）。
/// 过滤 target 之后必须重算，否则会误判成"重复方向"。
pub fn direction_fingerprint(direction: &Direction, targets: &[ApiId]) -> String {
    let mut keys: Vec<String> = targets.iter().map(|t| t.key()).collect();
    keys.sort();
    keys.dedup();
    let mut h = String::new();
    for k in &keys {
        h.push_str(k);
        h.push('\u{1f}');
    }
    // 只有 CoverageGap 的目标集合可规范化顺序；其它方向必须带上自己的参数，
    // 否则所有 fallback / oracle / crash 方向会撞成同一个指纹（K 被静默压到 2）。
    let tag = match direction {
        Direction::CoverageGap { .. } => "coverage-gap".to_string(),
        Direction::FixCrashPath { anchor } => format!("fix-crash:{anchor}"),
        Direction::DeeperSequence => "deeper-sequence".to_string(),
        Direction::AddOracle { invariant } => format!("oracle:{invariant}"),
        Direction::Custom { label, instruction } => format!("custom:{label}:{instruction}"),
    };
    h.push_str(&tag);
    crate::gate::sha256_hex(h.as_bytes())
}

/// 定向补丁的方向。**必须两两不同**，否则"多样性"是假的。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Direction {
    /// 补一个覆盖 gap：目标 API 组（来自六级覆盖的 blocker）。
    CoverageGap { api: String },
    /// 把崩溃路径变成非崩溃（只修前置条件，不删操作）。
    FixCrashPath { anchor: String },
    /// 加状态深度：更长的操作序列 / 更多状态切换。
    DeeperSequence,
    /// 加 oracle：对返回值做不变式断言（value oracle）。
    AddOracle { invariant: String },
    /// 无 coverage guidance 时的互斥 fallback 方向（带可执行指令）。
    Custom { label: String, instruction: String },
}

impl Direction {
    /// 方向种类（指纹用；不含参数顺序，避免同一目标集因顺序不同被当成两个方向）。
    pub fn kind_label(&self) -> &'static str {
        match self {
            Direction::CoverageGap { .. } => "coverage-gap",
            Direction::FixCrashPath { .. } => "fix-crash",
            Direction::DeeperSequence => "deeper-sequence",
            Direction::AddOracle { .. } => "oracle",
            Direction::Custom { .. } => "custom",
        }
    }

    pub fn label(&self) -> String {
        match self {
            Direction::CoverageGap { api } => format!("coverage-gap:{api}"),
            Direction::FixCrashPath { anchor } => format!("fix-crash:{anchor}"),
            Direction::DeeperSequence => "deeper-sequence".to_string(),
            Direction::AddOracle { invariant } => format!("oracle:{invariant}"),
            Direction::Custom { label, .. } => label.clone(),
        }
    }

    /// 给 Harness agent 的补丁指令（一句话，可执行）。
    pub fn patch_instruction(&self) -> String {
        match self {
            Direction::CoverageGap { api } => format!(
                "只针对 `{api}` 补操作：保留精英的其它所有操作与常量，\
                 新增的调用必须先满足它的前置条件（索引/长度先 clamp 到合法范围，容量与边界先确认）"
            ),
            Direction::FixCrashPath { anchor } => format!(
                "只修 `{anchor}` 这一处前置条件（不删任何操作、不整段跳过或吞掉崩溃），\
                 让该路径从崩溃变成继续执行"
            ),
            Direction::DeeperSequence => {
                "只加深状态序列：在精英基础上增加状态切换与操作步数（上限 +50%），\
                 其余逻辑不动"
                    .to_string()
            }
            Direction::AddOracle { invariant } => format!(
                "只加一个 value oracle：断言 `{invariant}`；不许改已有操作。\
                 在文件顶部写 `// ORACLE: {invariant}`"
            ),
            Direction::Custom { instruction, .. } => instruction.clone(),
        }
    }
}

/// 一个变体的派活规格。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VariantSpec {
    /// 这是第几路（0 = 精英本体，原样保留；1.. = 定向补丁）。
    pub slot: u32,
    pub parent: String,
    pub direction: Option<DirectionSpec>,
}

/// 规划本轮变体（只接受规格）：
/// - slot 0 永远保留精英（原样，只允许修编译）；
/// - slot 1..k-1 各拿一个**指纹不同**的方向；
/// - 重复指纹直接拒绝；有效方向不足时**显式降 K** 并给出原因。
/// `slot0`：给 slot 0 的**方向**（`None` = 老行为，slot 0 逐字节复制精英）。
///
/// 2026-11-15 起，有精英时调用方会传 `Some(deepen_spec)`：用户要求"饱和的精英当基础，
/// 但不保留原 harness 到下一轮"，所以 slot 0 也必须产出比精英更深的变体。
/// 方向退役（2026-11-19 评审 D4）。
///
/// 实测：某 C/C++ 媒体库 r5-r11 **七轮**都用同一个 `coverage-gap:_Z11get_decoder...`，
/// `site_targets=0 / site_hits=0` 七轮未变，`deepen_gain` 250-450 与
/// `loss` 270-470 打平——净负，然后同一目标再来一轮。
///
/// 规则：同一方向连续 2 轮 `site_hits == 0` → 冷却 N 轮（默认 3）不再选。
/// 冷却而非永久：一个目标可能只是种子没到位，过几轮换批语料还有机会。
/// 同目录 `tmp` + `rename` 的原子写（rename 在同一文件系统内是原子的）。
///
/// 为什么不能直接 `fs::write`：写到一半崩掉会留下半截 JSON，读回时被当成
/// "空表" → 冷却/退役状态**永久清零**（2026-11-22 审计 P0-4）。
pub(crate) fn write_json_atomic<T: serde::Serialize>(path: &std::path::Path, value: &T) {
    let tmp = path.with_extension(format!("tmp.{}", std::process::id()));
    let Ok(bytes) = serde_json::to_vec_pretty(value) else {
        return;
    };
    if std::fs::write(&tmp, &bytes).is_ok() && std::fs::rename(&tmp, path).is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
}

pub fn retire_dead_directions(
    state_dir: &std::path::Path,
    attempts: &[(String, u64)], // (direction key, site_hits)
    cooldown: u32,
) -> std::collections::BTreeSet<String> {
    let p = state_dir.join("target_attempts.json");
    let mut table: std::collections::BTreeMap<String, serde_json::Value> = std::fs::read_to_string(&p)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default();
    for (key, hits) in attempts {
        let e = table.entry(key.clone()).or_insert_with(|| {
            serde_json::json!({"attempts": 0, "zero_streak": 0, "cool_until": 0})
        });
        let attempts_now = e.get("attempts").and_then(|x| x.as_u64()).unwrap_or(0) + 1;
        let mut zs = e.get("zero_streak").and_then(|x| x.as_u64()).unwrap_or(0);
        let mut cool = e.get("cool_until").and_then(|x| x.as_u64()).unwrap_or(0);
        if *hits == 0 {
            zs += 1;
        } else {
            zs = 0;
        }
        if zs >= 2 && cool == 0 {
            cool = attempts_now + cooldown as u64;
            tracing::warn!(direction = %key, zero_streak = zs, "方向退役：连续零命中，冷却 {} 轮", cooldown);
        }
        // 冷却期满自动解封重新给机会
        if cool > 0 && attempts_now >= cool {
            cool = 0;
            zs = 0;
        }
        *e = serde_json::json!({"attempts": attempts_now, "zero_streak": zs, "cool_until": cool});
    }
    let _ = std::fs::create_dir_all(state_dir);
    // 原子写：冷却表被截断会让"方向退役"永久失效（2026-11-22 审计 P0-4）。
    // faio-agents 按设计不依赖 faio-store（见 Cargo.toml 注释），所以本地写同目录 tmp 再 rename。
    write_json_atomic(&p, &table);
    table
        .iter()
        .filter(|(_, v)| v.get("cool_until").and_then(|x| x.as_u64()).unwrap_or(0) > 0)
        .map(|(k, _)| k.clone())
        .collect()
}

pub fn plan_variants(
    parent: &str,
    specs: Vec<DirectionSpec>,
    k: u32,
    slot0: Option<DirectionSpec>,
) -> (Vec<VariantSpec>, u32, String) {
    let k = k.max(1);
    if k == 1 {
        return (
            vec![VariantSpec {
                slot: 0,
                parent: parent.to_string(),
                direction: slot0,
            }],
            1,
            "K=1：只保留一个变体".to_string(),
        );
    }
    let mut seen: BTreeSet<String> = BTreeSet::new();
    let mut uniq: Vec<DirectionSpec> = Vec::new();
    let mut rejected_dup = 0usize;
    let mut rejected_empty = 0usize;
    for s in specs {
        if matches!(s.direction, Direction::CoverageGap { .. }) && s.targets.is_empty() {
            rejected_empty += 1;
            continue;
        }
        if !seen.insert(s.fingerprint.clone()) {
            rejected_dup += 1;
            continue;
        }
        uniq.push(s);
    }
    let wanted = (k - 1) as usize;
    let mut reason = String::new();
    let used: Vec<DirectionSpec> = if uniq.len() >= wanted {
        uniq.into_iter().take(wanted).collect()
    } else {
        reason = format!(
            "有效方向只有 {} 个 < 需要的 {} 个：显式降 K 到 {}（重复指纹 {} 个、空目标 {} 个，均不重复使用）",
            uniq.len(),
            wanted,
            uniq.len() + 1,
            rejected_dup,
            rejected_empty
        );
        uniq
    };

    let mut specs = vec![VariantSpec {
        slot: 0,
        parent: parent.to_string(),
        direction: slot0,
    }];
    for (i, d) in used.iter().enumerate() {
        specs.push(VariantSpec {
            slot: (i + 1) as u32,
            parent: parent.to_string(),
            direction: Some(d.clone()),
        });
    }
    let actual = specs.len() as u32;
    if reason.is_empty() && (rejected_dup > 0 || rejected_empty > 0) {
        reason = format!(
            "填入 {} 个方向（拒绝重复指纹 {} 个、空目标 {} 个）",
            used.len(),
            rejected_dup,
            rejected_empty
        );
    }
    (specs, actual, reason)
}

/// "方法"指纹：harness 源码里出现的**调用序列**（按出现顺序，连续去重）。
///
/// 用途：跨轮防重。目标相同 + 方法也相同 = 上一次已经做过的事；
/// 任一不同就算新方面（用户 2026-11-15 的要求）。
///
/// 只认 `标识符 (` 形式，跳过控制流关键字与类型转换，取前 40 个调用。
/// 一个变体被判为"与另一个变体重复"。
#[derive(Debug, Clone, PartialEq)]
pub struct Redundant {
    pub drop: String,
    pub keep: String,
    /// 两者**增量集合**的 Jaccard（不是整体 API 集合）。
    pub delta_jaccard: f64,
}

/// 同质过滤：按**新增 API 集合**判重复，而不是整体 API 集合。
///
/// 实测依据（2026-11-16，跨 35 个 run）：
///   两路 harness 的 API 集合 Jaccard 随轮数单调上升：
///   r1 0.02~0.45 → r3 0.59 → r5+ 0.72~0.93（webp r6/r7 = 0.90/0.91）。
///   两路覆盖同一片 API 面 = 一半 fuzz 预算做重复劳动。
///
/// 但**不能**直接比整体集合：深化的变体是"母体 + 少量新增"，
/// 与母体的 Jaccard 天然 0.9+，按整体比会把正常深化全部毙掉。
/// 所以只比 delta = api(v) − api(parent)：
///   · delta 为空           → 变体没加任何新调用（该由 gate 的 unchanged 抓，这里也剔）
///   · 两个 delta 高度重叠  → 两个变体在加同一组东西 → 保留先出现的，剔除后者
pub fn redundant_variants(
    parent_api: &std::collections::BTreeSet<String>,
    variants: &[(String, std::collections::BTreeSet<String>)],
    threshold: f64,
) -> Vec<Redundant> {
    fn jaccard(a: &std::collections::BTreeSet<String>, b: &std::collections::BTreeSet<String>) -> f64 {
        if a.is_empty() && b.is_empty() {
            return 1.0;
        }
        let inter = a.intersection(b).count() as f64;
        let union = a.union(b).count() as f64;
        if union == 0.0 { 0.0 } else { inter / union }
    }
    // delta[i]
    let deltas: Vec<std::collections::BTreeSet<String>> = variants
        .iter()
        .map(|(_, api)| api.difference(parent_api).cloned().collect())
        .collect();
    let mut kept: Vec<usize> = Vec::new();
    let mut out: Vec<Redundant> = Vec::new();
    for (i, (id, _)) in variants.iter().enumerate() {
        // 空 delta：没加新调用，不算"新方向"
        if deltas[i].is_empty() {
            out.push(Redundant {
                drop: id.clone(),
                keep: "<parent>".to_string(),
                delta_jaccard: 1.0,
            });
            continue;
        }
        let mut dup_of: Option<(usize, f64)> = None;
        for &k in &kept {
            let j = jaccard(&deltas[i], &deltas[k]);
            if j > threshold {
                dup_of = Some((k, j));
                break;
            }
        }
        match dup_of {
            Some((k, j)) => out.push(Redundant {
                drop: id.clone(),
                keep: variants[k].0.clone(),
                delta_jaccard: j,
            }),
            None => kept.push(i),
        }
    }
    out
}

pub fn call_seq_fingerprint(src: &str) -> String {
    // 指纹要短：只取前 40 条足够区分"方法"。
    call_seq(src)
        .into_iter()
        .take(40)
        .collect::<Vec<_>>()
        .join(">")
}

/// 剥掉 C 注释与字符串/字符字面量，避免把注释里的 `foo(` 当成调用。
///
/// 2026-11-26 复核（r3 0001 假 op_dropped）：CONTRACT 注释块里的
/// `INIT: 1:foo_new(42)` 会被旧实现当成一次调用；模型按契约门调整 INIT 顺序 →
/// 被判“精英调用被重排”。注释/字符串里的括号不是代码。
fn strip_comments_and_strings(src: &str) -> String {
    let b = src.as_bytes();
    let mut out = String::with_capacity(src.len());
    let mut i = 0usize;
    let mut in_block = false;
    while i < b.len() {
        if in_block {
            if i + 1 < b.len() && b[i] == b'*' && b[i + 1] == b'/' {
                in_block = false;
                i += 2;
                continue;
            }
            i += 1;
            continue;
        }
        if i + 1 < b.len() && b[i] == b'/' && b[i + 1] == b'/' {
            while i < b.len() && b[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if i + 1 < b.len() && b[i] == b'/' && b[i + 1] == b'*' {
            in_block = true;
            i += 2;
            continue;
        }
        if b[i] == b'"' || b[i] == b'\'' {
            let quote = b[i];
            i += 1;
            while i < b.len() {
                if b[i] == b'\\' {
                    i += 2;
                    continue;
                }
                if b[i] == quote {
                    i += 1;
                    break;
                }
                i += 1;
            }
            continue;
        }
        out.push(b[i] as char);
        i += 1;
    }
    out
}

/// 调用序列本身（有序）。用于"精英的操作必须被保留"的子序列检查。
pub fn call_seq(src: &str) -> Vec<String> {
    let cleaned = strip_comments_and_strings(src);
    let src = cleaned.as_str();
    const SKIP: &[&str] = &[
        "if", "for", "while", "switch", "return", "sizeof", "typeof",
        "static_cast", "reinterpret_cast", "const_cast", "dynamic_cast",
        "assert", "memcpy", "memset", "malloc", "free", "printf",
    ];
    let bytes = src.as_bytes();
    let mut seq: Vec<String> = Vec::new();
    let mut i = 0usize;
    // 注意：这里**不能**按 40 截断。子序列检查要靠完整序列，
    // 变体多插几个调用就会把尾部挤出窗口，导致误判 op_dropped
    // （2026-11-15 实测：变体 6603B、序列被截到 40 条，末尾 json_object_put 丢失）。
    while i < bytes.len() && seq.len() < 5000 {
        if bytes[i] == b'(' {
            let mut j = i;
            while j > 0 && (bytes[j - 1].is_ascii_alphanumeric() || bytes[j - 1] == b'_') {
                j -= 1;
            }
            if j < i {
                let name = &src[j..i];
                if !name.is_empty()
                    && !name.chars().next().map(|c| c.is_ascii_digit()).unwrap_or(true)
                    && !SKIP.contains(&name)
                    && seq.last().map(|l| l != name).unwrap_or(true)
                {
                    seq.push(name.to_string());
                }
            }
        }
        i += 1;
    }
    seq
}

/// `needle` 是否是 `hay` 的子序列（保持顺序，允许中间插入别的东西）。
///
/// 用途：变体必须**保留精英已有的全部调用**（可插入新的），只允许追加，
/// 不允许删除或重排。提示词里"禁止重写整个文件"拦不住（实测 loss=38）。
pub fn is_subsequence(needle: &[String], hay: &[String]) -> bool {
    let mut j = 0usize;
    for want in needle {
        while j < hay.len() && &hay[j] != want {
            j += 1;
        }
        if j == hay.len() {
            return false;
        }
        j += 1;
    }
    true
}

/// 精英源码的每一行（非空）必须按原顺序出现在变体里。
///
/// 比 `call_seq` 更强：改 `STEPS`、改 `take`、改循环条件都不会改变调用序列，
/// 但会改变输入映射。这里按**原始行**做子序列检查：允许插入，不允许改/删/重排。
pub fn elite_lines_preserved(elite: &str, candidate: &str) -> bool {
    let cand: Vec<&str> = candidate.lines().collect();
    let mut j = 0usize;
    for line in elite.lines() {
        if line.trim().is_empty() {
            continue;
        }
        while j < cand.len() && cand[j] != line {
            j += 1;
        }
        if j == cand.len() {
            return false;
        }
        j += 1;
    }
    true
}

/// C 追加代码的输入分区常量：精英最多消费 12 步 × 每步 5 字节 = 60 字节，
/// 向上取整到 64。追加代码只能读 `data[64..]`，不得复用精英的 `pos`。
pub const C_TAIL_SPAN_MIN: usize = 64;

/// 去掉 C 注释和字符串/字符字面量，避免把说明文字里的 `pos` 当成代码。
fn c_code_only(src: &str) -> String {
    let b = src.as_bytes();
    let mut out = String::with_capacity(src.len());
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
        if b[i] == b'"' || b[i] == b'\'' {
            let quote = b[i];
            i += 1;
            while i < b.len() {
                if b[i] == b'\\' {
                    i = (i + 2).min(b.len());
                    continue;
                }
                if b[i] == quote {
                    i += 1;
                    break;
                }
                i += 1;
            }
            out.push(' ');
            continue;
        }
        out.push(b[i] as char);
        i += 1;
    }
    out
}

/// `#define NAME <plain integer>`；表达式/引用一律返回 None，防止 `size/2` 冒充常量。
fn c_define_usize(code: &str, name: &str) -> Option<usize> {
    for line in code.lines() {
        let mut it = line.split_whitespace();
        if it.next() != Some("#define") {
            continue;
        }
        if it.next() != Some(name) {
            continue;
        }
        let raw = it.next()?;
        let digits: String = raw.chars().take_while(|c| c.is_ascii_digit()).collect();
        if digits.is_empty() {
            return None;
        }
        return digits.parse().ok();
    }
    None
}

fn c_has_ident(src: &str, want: &str) -> bool {
    src.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .any(|t| t == want)
}

/// 在压平空白的 C 代码里找 `static void deepen_` 函数体，返回 (起, 止, 函数体)。
fn c_deepen_body(compact: &str) -> Option<(usize, usize, String)> {
    let start = compact.find("static void deepen_")?;
    let open = start + compact[start..].find('{')?;
    let mut depth = 0usize;
    for (off, ch) in compact[open..].char_indices() {
        match ch {
            '{' => depth += 1,
            '}' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    let end = open + off + 1;
                    return Some((start, end, compact[open..end].to_string()));
                }
            }
            _ => {}
        }
    }
    None
}

/// 读 C 源码里的 `ELITE_SPAN`（没有或不是纯整数就返回 None）。
pub fn c_tail_span(src: &str) -> Option<usize> {
    c_define_usize(&c_code_only(src), "ELITE_SPAN")
}

/// C 追加代码的输入分区契约（纯函数，gate 与单测共用）。
///
/// 返回 `Some(reason)` 表示不合格；`None` 表示追加代码只能读
/// `data[C_TAIL_SPAN_MIN..]`，且没有碰精英的 `pos`。
pub fn c_tail_partition_violation(src: &str) -> Option<&'static str> {
    let code = c_code_only(src);
    let compact = code.split_whitespace().collect::<Vec<_>>().join(" ");
    let Some(span) = c_tail_span(src) else {
        return Some("missing_elite_span");
    };
    if span < C_TAIL_SPAN_MIN {
        return Some("elite_span_too_small");
    }
    if compact.find("#define ELITE_SPAN").unwrap_or(usize::MAX)
        > compact.find("static void deepen_").unwrap_or(usize::MAX)
    {
        return Some("elite_span_after_helper");
    }
    let Some((_, end, body)) = c_deepen_body(&compact) else {
        return Some("missing_tail_helper");
    };
    let signature = compact[..]
        .split("static void deepen_")
        .nth(1)
        .and_then(|s| s.split('{').next())
        .unwrap_or("");
    if c_has_ident(signature, "pos") {
        return Some("tail_helper_takes_pos");
    }
    let args = signature
        .split('(')
        .nth(1)
        .and_then(|s| s.split(')').next())
        .unwrap_or("");
    if args.split(',').count() != 2 {
        return Some("tail_helper_bad_signature");
    }
    let body_norm: String = body.split_whitespace().collect();
    if body_norm.contains("d[") {
        return Some("tail_direct_index");
    }
    if !body_norm.contains("size_t") || !body_norm.contains("=ELITE_SPAN") {
        return Some("tail_cursor_not_span");
    }
    if c_has_ident(&body_norm, "pos") {
        return Some("tail_helper_uses_elite_pos");
    }
    let after = &compact[end..];
    let mut seen_call = false;
    let mut at = 0usize;
    while let Some(rel) = after[at..].find("deepen_") {
        let p = at + rel;
        let Some(open_rel) = after[p..].find('(') else {
            break;
        };
        let open = p + open_rel;
        let Some(close_rel) = after[open..].find(')') else {
            break;
        };
        let close = open + close_rel;
        let raw_args = &after[open + 1..close];
        if raw_args.contains("pos") {
            return Some("tail_call_passes_pos");
        }
        let normalized: String = raw_args.split_whitespace().collect();
        if normalized != "data,size" && normalized != "d,n" {
            return Some("tail_call_bad_args");
        }
        seen_call = true;
        at = close + 1;
    }
    if !seen_call {
        return Some("tail_call_missing");
    }
    None
}

/// 写进任务模板的 C 分区措辞（与 gate 共用同一常量）。
pub fn c_tail_partition_prompt() -> String {
    format!(
        "\n\n## 输入分区（C 追加代码的硬约束）\n\
         精英的 12 步只消费 `data[0..]`；追加代码必须消费**另一段** `data[ELITE_SPAN..]`，两段不许共用游标。\n\
         - 在新增 helper 的正上方写 `#define ELITE_SPAN {span}u`（{span} = 12 步 × 每步最多 5 字节 = 60 向上取整；只能改大，不能改小，也不要用输入字节或 `size` 推导）。\n\
         - helper 签名固定为 `static void deepen_N(const uint8_t *d, size_t n)`；函数内第一行写 `size_t tp = ELITE_SPAN;`。\n\
         - helper 内所有取字节都写 `take(d, n, &tp)`；**不许出现 `pos`**，不许直接写 `d[0..]`，不许读回精英段。\n\
         - 调用行固定写 `deepen_N(data, size);`；不许传 `&pos`。\n\
         - `n <= ELITE_SPAN` 时 `take` 返回 0，继续执行确定性调用；不要为了拿字节去读精英段。\n\
         代码形状：\n\
         ```c\n\
         #define ELITE_SPAN {span}u\n\
         static void deepen_N(const uint8_t *d, size_t n)\n\
         {{\n\
             size_t tp = ELITE_SPAN;\n\
             uint8_t b = take(d, n, &tp);\n\
             /* ... 确定性调用 + b 驱动的目标调用 ... */\n\
         }}\n\
         ```\n",
        span = C_TAIL_SPAN_MIN
    )
}

/// 变体三态判定的纯函数（便于单测）。
///
/// - `gain`：目标分支站点相对精英的增量
/// - `deepen_gain`：在精英碰过的文件里新覆盖的站点数
/// - `loss`：精英覆盖了、这一路**没覆盖**的站点数
///
/// 规则（2026-11-15 验收后补的第三条）：
/// 丢了精英的分支、且新补的不够多 → `no_progress`。
/// 否则"加 19 条、丢 40 条"也会被判 pass，覆盖越进化越低。
pub fn variant_status(gain: u64, deepen_gain: u64, loss: u64, site_targets: u64, site_hits: u64) -> &'static str {
    if gain == 0 && deepen_gain == 0 {
        return "fail";
    }
    if site_targets > 0 && site_hits == 0 && deepen_gain == 0 {
        return "no_deepen";
    }
    if loss > 0 && deepen_gain < loss {
        return "no_progress";
    }
    "pass"
}

/// 检出"手工伪造库内部 struct"（值实例 / malloc(sizeof(struct X))）。
///
/// 只允许通过 API 拿到指针；`struct foo v;` 这种本地实例等于自己编造库状态，
/// 会让 memmove/解引用基于假字段，产出全是假崩溃（2026-11-15 实测）。
pub fn fabricated_struct_violation(src: &str) -> Option<String> {
    fabricated_struct_violation_with_public(src, &std::collections::BTreeSet::new())
}

/// 带"公开类型白名单"的版本：只要该 struct 声明在**公共头文件**里，就不算伪造。
///
/// 2026-11-21 实测：`struct opaque_struct_t t;` 被判"手工伪造库内部 struct" →
/// 整轮唯一 harness 被 gate 隔离 → no_campaign → 整轮 failed。而它声明在
/// `某 C/C++ 媒体库/api/某 C/C++ 媒体库/tiling.h`，是 `handle_get_tiling`
/// 的 out 参数类型。**误伤一个合法 harness，比放过一个可疑 harness 贵得多**。
pub fn fabricated_struct_violation_with_public(
    src: &str,
    public: &std::collections::BTreeSet<String>,
) -> Option<String> {
    // harness 自己定义过的 struct 不算（那是它自己的类型）。
    let mut own: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    let bytes = src.as_bytes();
    let mut i = 0usize;
    let is_ident = |b: u8| b.is_ascii_alphanumeric() || b == b'_';
    fn read_ident(s: &str, mut i: usize) -> (String, usize) {
        let b = s.as_bytes();
        let start = i;
        while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'_') {
            i += 1;
        }
        (s[start..i].to_string(), i)
    }
    while let Some(pos) = src[i..].find("struct ") {
        let at = i + pos;
        let (name, mut j) = read_ident(src, at + "struct ".len());
        if name.is_empty() {
            i = at + 7;
            continue;
        }
        // 定义：`struct X {` 或 `struct X\n{`
        let mut k = j;
        while k < bytes.len() && (bytes[k] == b' ' || bytes[k] == b'\t') {
            k += 1;
        }
        if k < bytes.len() && bytes[k] == b'{' {
            own.insert(name.clone());
            i = k + 1;
            continue;
        }
        i = j;
        let _ = &mut j;
    }
    // 值用法扫描
    let mut i = 0usize;
    while let Some(pos) = src[i..].find("struct ") {
        let at = i + pos;
        let (name, mut j) = read_ident(src, at + "struct ".len());
        i = at + 7;
        if name.is_empty() || own.contains(&name) || public.contains(&name) {
            continue;
        }
        // 跳过空白，看是否 '*'（指针 → 允许）
        while j < bytes.len() && (bytes[j] == b' ' || bytes[j] == b'\t' || bytes[j] == b'\n' || bytes[j] == b'*') {
            if bytes[j] == b'*' {
                j = usize::MAX; // 指针，放过
                break;
            }
            j += 1;
        }
        if j == usize::MAX {
            continue;
        }
        // 读变量名；后面紧跟 ; = [ , 就是值实例
        let (var, k) = read_ident(src, j);
        if var.is_empty() {
            continue;
        }
        let mut m = k;
        while m < bytes.len() && (bytes[m] == b' ' || bytes[m] == b'\t') {
            m += 1;
        }
        if m < bytes.len() && matches!(bytes[m], b';' | b'=' | b'[' | b',') {
            return Some(format!("{name} {var}"));
        }
    }
    // malloc(sizeof(struct X))
    for pat in ["malloc(sizeof(struct ", "calloc(1, sizeof(struct ", "calloc(sizeof(struct "] {
        if let Some(p0) = src.find(pat) {
            let (name, _) = read_ident(src, p0 + pat.len());
            if !name.is_empty() && !own.contains(&name) && !public.contains(&name) {
                return Some(format!("{name} (malloc)"));
            }
        }
    }
    None
}

/// 把标识符切成小写词：`WebPDecodeRGBA` → [webp, decode, rgba]，
/// `image_load_from_memory` → [image, load, from, memory]。
///
/// 必须按词匹配而不是子串：`Compute` 含 `put`、`Widget` 含 `get`，
/// 子串规则会把它们全误杀（2026-11-15 自查发现）。
/// 给 gate 用的公开包装（词根聚类）。
pub fn name_words_pub(name: &str) -> Vec<String> {
    name_words(name)
}

fn name_words(name: &str) -> Vec<String> {
    let chars: Vec<char> = name.chars().collect();
    let mut words = Vec::new();
    let mut cur = String::new();
    for (i, ch) in chars.iter().copied().enumerate() {
        if ch == '_' || ch == '-' || ch == '.' || ch == ':' {
            if !cur.is_empty() {
                words.push(cur.to_lowercase());
                cur.clear();
            }
            continue;
        }
        if ch.is_uppercase() && !cur.is_empty() {
            let prev = chars[i - 1];
            let next = chars.get(i + 1).copied();
            let prev_lower = prev.is_lowercase() || prev.is_ascii_digit();
            // 两种边界：小写→大写（fooBar），以及缩写结尾（WebPDecode 的 P|D）。
            let acronym_end = prev.is_uppercase()
                && next.map(|n| n.is_lowercase()).unwrap_or(false);
            if prev_lower || acronym_end {
                words.push(cur.to_lowercase());
                cur.clear();
            }
        }
        cur.push(ch);
    }
    if !cur.is_empty() {
        words.push(cur.to_lowercase());
    }
    words
}

/// API 族：标识符的前两个词（驼峰/下划线切词后取前 2 个）。
///
/// `WebPDecodeRGBA` → `webp.decode`；`rl_parse_and_bind` → `rl.parse`；
/// `cmsOpenProfileFromMem` → `cms.open`。用于判断"哪一族已经打透了"。
pub fn api_family(name: &str) -> String {
    let words = name_words(name);
    if words.is_empty() {
        return String::new();
    }
    // 驼峰里的缩写会被切成单字母（WebP → web|p），先把这些碎片并回首词，
    // 再取「之后第一个长度>1 的词」当第二段：WebPDecodeRGBA → webp.decode。
    let mut base = words[0].clone();
    let mut i = 1;
    while i < words.len() && words[i].len() == 1 {
        base.push_str(&words[i]);
        i += 1;
    }
    let mut out = vec![base];
    if let Some(w) = words.iter().skip(i).find(|w| w.len() > 1) {
        out.push(w.clone());
    }
    out.join(".")
}

/// 已饱和的族：在 harness 里被调用过，但**没有任何未覆盖目标**属于它。
///
/// `covered`  = harness 里出现过的族
/// `uncovered`= 当前 guidance 里仍未覆盖的目标所属的族
/// 返回按名字排序（稳定），供"允许卸掉"名单使用。
pub fn saturated_families(
    covered: &std::collections::BTreeSet<String>,
    uncovered: &std::collections::BTreeSet<String>,
) -> Vec<String> {
    covered
        .iter()
        .filter(|f| !f.is_empty() && !uncovered.contains(*f))
        .cloned()
        .collect()
}

/// 解析型入口的打分（名字优先，不做签名解析）。
///
/// 只用来**排序**候选入口，不参与任何判据；调用方必须保证它不决定方向目标。
pub fn entry_score(name: &str) -> i32 {
    let words = name_words(name);
    let has = |w: &str| words.iter().any(|x| x == w);
    // 明确不是入口的词：初始化/设置/取值/释放/内部
    for bad in [
        "init", "set", "get", "free", "delete", "destroy", "options", "internal", "create",
        "write", "encode", "put", "add", "insert", "lookup", "find",
    ] {
        if has(bad) {
            return -1;
        }
    }
    let mut score = 0;
    for good in [
        "decode", "parse", "read", "load", "token", "unpack", "inflate", "scan", "import",
        "process",
    ] {
        if has(good) {
            score += 2;
        }
    }
    // `XxxFromMemory` / `XxxFromFile` / `XxxFromMem` 是最强的解析入口形状
    //（"从一块内存构造对象"= 直接吃 fuzzer 输入的入口）。
    if has("from")
        && (has("memory")
            || has("mem")
            || has("file")
            || has("buf")
            || has("buffer")
            || has("data")
            || has("blob")
            || has("bytes")
            || has("str")
            || has("string"))
    {
        score += 2;
    }
    if has("open") {
        score += 1;
    }
    score
}

/// 按"像不像解析入口"排序，取前 `limit` 个（稳定：同分按名字）。
pub fn rank_entry_candidates(
    names: &std::collections::BTreeSet<String>,
    limit: usize,
) -> Vec<String> {
    let mut scored: Vec<(i32, String)> = names
        .iter()
        .map(|n| (entry_score(n), n.clone()))
        .filter(|(s, _)| *s > 0)
        .collect();
    // 高分在前；同分按名字，保证可复现
    scored.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    scored.into_iter().take(limit).map(|(_, n)| n).collect()
}

/// 从精英的覆盖档案里造一个"加深"方向：**同一个函数里，进去过但还没走到的分支**。
///
/// 为什么不换方向：用户的要求是"饱和的精英当基础，在它基础上改、挖得更深"。
/// 换新方向等于丢掉这个 harness 已经掌握的状态构造能力；
/// 而在同一个函数里往深走才是"加深"。
///
/// 取法：函数级 `0 < covered < total` 的（说明入口已打通、但还有路径没走到），
/// 按剩余未覆盖数降序取前 3 个，把它们的未覆盖站点当目标。
pub fn deepen_spec(branches: &[faio_cov::profile::BranchCov]) -> Option<DirectionSpec> {
    use std::collections::BTreeMap;
    // function -> (file, total, covered, 未覆盖站点)
    let mut by_fn: BTreeMap<String, (String, u32, u32, Vec<String>)> = BTreeMap::new();
    for b in branches {
        let e = by_fn
            .entry(b.function.clone())
            .or_insert_with(|| (b.file.clone(), 0, 0, Vec::new()));
        e.1 += 1;
        if b.count > 0 {
            e.2 += 1;
        } else {
            // 站点格式与其它地方一致：`src/x.c:line:col`
            let file = b.file.rsplit('/').take(2).collect::<Vec<_>>();
            let short = file.into_iter().rev().collect::<Vec<_>>().join("/");
            e.3.push(format!("{short}:{}:{}", b.line, b.col));
        }
    }
    let mut cand: Vec<(String, String, u32, u32, Vec<String>)> = by_fn
        .into_iter()
        .filter(|(_, (_, total, covered, sites))| *total > 1 && *covered > 0 && !sites.is_empty())
        .map(|(f, (file, total, covered, sites))| (f, file, total, covered, sites))
        .collect();
    // 剩余未覆盖多的优先（= 还有更多路可走）
    cand.sort_by_key(|(f, _, total, covered, _)| (std::cmp::Reverse(total - covered), f.clone()));
    if cand.is_empty() {
        return None;
    }
    let targets: Vec<ApiId> = cand
        .into_iter()
        .take(3)
        .map(|(func, file, total, covered, mut sites)| {
            sites.truncate(12);
            let mut a = ApiId::new("", "", func, file, true);
            a.owner_kind = "module".to_string();
            a.branches_total = total;
            a.branches_covered = covered;
            a.branch_sites = sites;
            a.blocker = "Deepen".to_string();
            a
        })
        .collect();
    if targets.is_empty() {
        return None;
    }
    let d = Direction::CoverageGap {
        api: targets[0].method.clone(),
    };
    Some(DirectionSpec::new(d, targets, Vec::new()))
}

/// 源码级 witness gate 的判定结果。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WitnessGate {
    pub targets_hit: u32,
    pub targets_total: u32,
    pub anti_hits: u32,
    /// 变体与精英去掉注释/字符串后是否仍有实质差异。
    pub semantic_diff: bool,
    /// 命中的 target key（审计用）。
    pub hit: Vec<String>,
    /// 被新增的 anti target key（审计用）。
    pub anti: Vec<String>,
}

impl WitnessGate {
    /// 通过条件：与精英有语义差异 + 本路每个 target 都有真实调用点。
    ///
    /// `anti_hits`（碰到**别的方向**的 target）不再一票否决：
    /// 2026-11-15 定调——提示词鼓励"扩展到清单之外的 API"，再用 anti_hits==0 卡住
    /// 就是自相矛盾（模型照做反而被判失败）。只在"把自己的方向整个丢了、
    /// 全去打别人的目标"时才判无效。
    pub fn passed(&self) -> bool {
        let lost_own_direction = self.targets_total > 0
            && self.targets_hit == 0
            && self.anti_hits > 0;
        self.semantic_diff
            && !lost_own_direction
            && (self.targets_total == 0 || self.targets_hit == self.targets_total)
    }

    pub fn summary(&self) -> String {
        format!(
            "targets={}/{} anti={} diff={}",
            self.targets_hit, self.targets_total, self.anti_hits, self.semantic_diff
        )
    }
}

fn is_ident_char(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

/// owner 的最后一段类型名（去掉泛型），用于在源码里定位该类型的调用点。
fn owner_marker(owner: &str) -> String {
    let last = owner.rsplit("::").next().unwrap_or(owner);
    let cut = last.split('<').next().unwrap_or(last);
    cut.trim_matches(|c: char| !is_ident_char(c)).to_string()
}

/// 跳过空白与一个平衡的 `<...>`（泛型实参）。
fn skip_generics(s: &str) -> &str {
    let t = s.trim_start();
    if !t.starts_with('<') {
        return t;
    }
    let mut depth = 0i32;
    for (i, c) in t.char_indices() {
        match c {
            '<' => depth += 1,
            '>' => {
                depth -= 1;
                if depth == 0 {
                    return t[i + 1..].trim_start();
                }
            }
            _ => {}
        }
    }
    t
}

/// `Owner::method(...)` / `Owner::<T>::method(...)` 形式的限定调用。
fn qualified_call(src: &str, marker: &str, method: &str) -> bool {
    if marker.is_empty() || method.is_empty() {
        return false;
    }
    let mut from = 0usize;
    while let Some(rel) = src[from..].find(marker) {
        let i = from + rel;
        let j = i + marker.len();
        let before_ok = !src[..i]
            .chars()
            .next_back()
            .map(is_ident_char)
            .unwrap_or(false);
        let after_ok = !src[j..]
            .chars()
            .next()
            .map(is_ident_char)
            .unwrap_or(false);
        if before_ok && after_ok {
            let mut rest = &src[j..];
            for _ in 0..3 {
                rest = rest.trim_start();
                rest = rest.strip_prefix("::").map(|r| r.trim_start()).unwrap_or(rest);
                rest = skip_generics(rest);
            }
            if let Some(tail) = rest.strip_prefix(method) {
                if !tail.chars().next().map(is_ident_char).unwrap_or(false)
                    && tail.trim_start().starts_with('(')
                {
                    return true;
                }
            }
        }
        from = j;
    }
    false
}

/// 从 `let x = Owner...` / `fn f(x: Owner)` 里取接收者变量名。
fn receiver_before(src: &str, marker_at: usize) -> Option<String> {
    let start = marker_at.saturating_sub(160);
    let head = &src[start..marker_at];
    let sep = head.rfind(['=', ':'])?;
    let before = head[..sep].trim_end();
    let ident: String = before
        .chars()
        .rev()
        .take_while(|c| is_ident_char(*c))
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect();
    if ident.is_empty()
        || matches!(
            ident.as_str(),
            "let" | "mut" | "fn" | "const" | "static" | "pub" | "ref" | "return"
        )
    {
        None
    } else {
        Some(ident)
    }
}

/// `type Alias = Owner...;` 声明的别名（只认 RHS 以 owner marker 起头的）。
fn type_aliases(src: &str, marker: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for stmt in src.split(';') {
        let Some(pos) = stmt.rfind("type ") else {
            continue;
        };
        let rest = &stmt[pos + "type ".len()..];
        let Some((lhs, rhs)) = rest.split_once('=') else {
            continue;
        };
        let alias = lhs.split('<').next().unwrap_or(lhs).trim();
        let rhs = rhs.trim();
        if alias.is_empty() || alias.chars().any(|c| !is_ident_char(c)) {
            continue;
        }
        // 别名 RHS 可能是 `smallvec::SmallVec<...>`（带完整路径），
        // 不能只比 `starts_with(marker)`，否则最常见的 `type V = crate::Type<..>`
        // 全部识别不到（专家复现的 R2 假阴性根因之一）。
        let base = rhs.split('<').next().unwrap_or(rhs).trim();
        let seg = base.rsplit("::").next().unwrap_or(base).trim();
        if seg == marker {
            out.push(alias.to_string());
        }
    }
    out.sort();
    out.dedup();
    out
}

/// `let v: Alias` / `fn f(v: Alias)` 里的变量名（接收者）。
/// `<Ty as Trait>::method(...)` / `<Ty>::method(...)`（UFCS）。
fn ufcs_call(src: &str, ty: &str, method: &str) -> bool {
    if ty.is_empty() || method.is_empty() {
        return false;
    }
    for pat in [format!("<{ty} as "), format!("<{ty}>")] {
        let mut from = 0usize;
        while let Some(rel) = src[from..].find(&pat) {
            let i = from + rel;
            let end = (i + 400).min(src.len());
            if src[i..end].contains(&format!(">::{method}(")) {
                return true;
            }
            from = i + pat.len();
        }
    }
    false
}

/// `let mut v = Alias::new();` / `let v = &Alias { .. };` 这类没写类型注解的接收者。
fn constructed_receivers(src: &str, ty: &str) -> Vec<String> {
    let mut out = Vec::new();
    if ty.is_empty() {
        return out;
    }
    let mut from = 0usize;
    while let Some(rel) = src[from..].find("let ") {
        let i = from + rel;
        let rest = &src[i + 4..];
        let Some(eq) = rest.find('=') else {
            from = i + 4;
            continue;
        };
        let lhs = &rest[..eq];
        let rhs = rest[eq + 1..].trim_start();
        let rhs = rhs.strip_prefix('&').map(|r| r.trim_start()).unwrap_or(rhs);
        let boundary = rhs
            .strip_prefix(ty)
            .map(|tail| {
                tail.chars()
                    .next()
                    .map(|c| !is_ident_char(c))
                    .unwrap_or(true)
            })
            .unwrap_or(false);
        if boundary {
            let tail = rhs.strip_prefix(ty).unwrap_or(rhs).trim_start();
            if tail.starts_with("::") || tail.starts_with('{') {
                let name: String = lhs
                    .trim_start()
                    .trim_start_matches("mut ")
                    .chars()
                    .take_while(|c| is_ident_char(*c))
                    .collect();
                if !name.is_empty() {
                    out.push(name);
                }
            }
        }
        from = i + 4;
    }
    out.sort();
    out.dedup();
    out
}

fn alias_receivers(src: &str, alias: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut from = 0usize;
    while let Some(rel) = src[from..].find(alias) {
        let i = from + rel;
        let j = i + alias.len();
        let before_ok = !src[..i]
            .chars()
            .next_back()
            .map(is_ident_char)
            .unwrap_or(false);
        let after_ok = !src[j..]
            .chars()
            .next()
            .map(is_ident_char)
            .unwrap_or(false);
        if before_ok && after_ok {
            let head = src[..i].trim_end();
            if let Some(cut) = head.strip_suffix(':') {
                let before = cut.trim_end();
                let ident: String = before
                    .chars()
                    .rev()
                    .take_while(|c| is_ident_char(*c))
                    .collect::<Vec<_>>()
                    .into_iter()
                    .rev()
                    .collect();
                if !ident.is_empty()
                    && !matches!(ident.as_str(), "let" | "mut" | "fn" | "ref" | "pub")
                {
                    out.push(ident);
                }
            }
        }
        from = j;
    }
    out.sort();
    out.dedup();
    out
}

/// `recv.method(...)` 形式的调用。
fn method_call(src: &str, recv: &str, method: &str) -> bool {
    if recv.is_empty() || method.is_empty() {
        return false;
    }
    let mut from = 0usize;
    while let Some(rel) = src[from..].find(recv) {
        let i = from + rel;
        let j = i + recv.len();
        let before_ok = !src[..i]
            .chars()
            .next_back()
            .map(is_ident_char)
            .unwrap_or(false);
        let after_ok = !src[j..]
            .chars()
            .next()
            .map(is_ident_char)
            .unwrap_or(false);
        if before_ok && after_ok {
            let rest = src[j..].trim_start();
            if let Some(rest) = rest.strip_prefix('.') {
                let rest = rest.trim_start();
                if let Some(tail) = rest.strip_prefix(method) {
                    if !tail.chars().next().map(is_ident_char).unwrap_or(false)
                        && tail.trim_start().starts_with('(')
                    {
                        return true;
                    }
                }
            }
        }
        from = j;
    }
    false
}

/// 不带 owner 的裸方法名（历史 guidance）：退化为任意调用点匹配。
fn any_call(src: &str, method: &str) -> bool {
    if method.is_empty() {
        return false;
    }
    let mut from = 0usize;
    while let Some(rel) = src[from..].find(method) {
        let i = from + rel;
        let j = i + method.len();
        let before_ok = !src[..i]
            .chars()
            .next_back()
            .map(is_ident_char)
            .unwrap_or(false);
        let after_ok = !src[j..]
            .chars()
            .next()
            .map(is_ident_char)
            .unwrap_or(false);
        let tail = src[j..].trim_start();
        let head = src[..i].trim_end();
        if before_ok
            && after_ok
            && (tail.starts_with('(') || tail.starts_with("::<"))
            && !head.ends_with("fn")
        {
            return true;
        }
        from = j;
    }
    false
}

/// 该 owner 的 method 是否在源码里被调用（限定调用或带类型接收者的方法调用）。
fn calls_owner_method(src: &str, owner: &str, method: &str) -> bool {
    if owner.is_empty() {
        return any_call(src, method);
    }
    let marker = owner_marker(owner);
    if marker.is_empty() {
        return false;
    }
    if qualified_call(src, &marker, method) || ufcs_call(src, &marker, method) {
        return true;
    }
    // `type V = SmallVec<...>; let mut v: V = SmallVec::new(); v.insert_mut(...)`
    // 这种最常见写法里接收者被解析成别名 V，必须再解析一层到真实变量名。
    let aliases = type_aliases(src, &marker);
    // 别名限定静态调用 `SV4::from(...)`、UFCS `<SV4 as Trait>::from(...)`。
    for alias in &aliases {
        if qualified_call(src, alias, method) || ufcs_call(src, alias, method) {
            return true;
        }
    }
    // 没写类型注解的接收者：`let mut g = SV4::new(); g.push_mut(..)`。
    for ty in std::iter::once(marker.as_str()).chain(aliases.iter().map(|a| a.as_str())) {
        if constructed_receivers(src, ty)
            .iter()
            .any(|var| method_call(src, var, method))
        {
            return true;
        }
    }
    let mut from = 0usize;
    while let Some(rel) = src[from..].find(&marker) {
        let i = from + rel;
        let j = i + marker.len();
        let before_ok = !src[..i]
            .chars()
            .next_back()
            .map(is_ident_char)
            .unwrap_or(false);
        let after_ok = !src[j..]
            .chars()
            .next()
            .map(is_ident_char)
            .unwrap_or(false);
        if before_ok && after_ok {
            if let Some(recv) = receiver_before(src, i) {
                if method_call(src, &recv, method) {
                    return true;
                }
                if aliases.iter().any(|alias| alias == &recv)
                    && alias_receivers(src, &recv)
                        .iter()
                        .any(|var| method_call(src, var, method))
                {
                    return true;
                }
            }
        }
        from = j;
    }
    false
}

/// 去掉注释/字符串后再归一化空白：行内注释只会留下空格差异，不能算语义变化。
fn semantic_normalized(src: &str) -> String {
    crate::gate::strip_comments_and_strings(src)
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

/// 源码级 witness：变体是否真的调了每个目标（按 owner::method）、没碰别的方向、
/// 且与精英有语义差异。
pub fn witness_gate(parent_src: &str, variant_src: &str, spec: &DirectionSpec) -> WitnessGate {
    let parent = semantic_normalized(parent_src);
    let variant = semantic_normalized(variant_src);
    let mut hit = Vec::new();
    let mut targets_hit = 0u32;
    for t in &spec.targets {
        if calls_owner_method(&variant, &t.owner, &t.method) {
            targets_hit += 1;
            hit.push(t.key());
        }
    }
    let mut anti = Vec::new();
    let mut anti_hits = 0u32;
    for a in &spec.anti_targets {
        if a.method.is_empty() || a.method == a.owner {
            continue;
        }
        if calls_owner_method(&variant, &a.owner, &a.method)
            && !calls_owner_method(&parent, &a.owner, &a.method)
        {
            anti_hits += 1;
            anti.push(a.key());
        }
    }
    WitnessGate {
        targets_hit,
        targets_total: spec.targets.len() as u32,
        anti_hits,
        semantic_diff: parent != variant,
        hit,
        anti,
    }
}

/// guidance 第 2、3 节（Rust 版）：逐字节等于旧实现，保持不变。
const GUIDANCE_BODY_RUST: &str = "\
\n## 必需 helper\n\
- 输入是任意字节：需要什么就从 `u` 里解码；`next_op` 只是可选的 3 字节 helper。\n\
- 状态准备：构造对象后先做 0/1/2 次预置操作，再调用目标 API；失败路径用 `try_*`/空输入。\n\
- 每个目标至少保留一条**成功路径**和一条**边界路径**，不要只测 panic。\n\
\n## 期望参数值\n\
- 容量/长度：0、1、2、cap-1、cap；越界索引先 clamp 到合法范围再调用。\n\
- 字符串：按 char boundary 切分（`is_char_boundary`），混合 ASCII 与多字节字符。\n\
- 每个目标固定两组参数：空/最小输入、满容量/最大输入；两组都必须被调用。\n";

/// guidance 开头的"这只是参考"声明（C 版）。
///
/// 它必须出现在 `## 目标 API 组` **之前**：`session::guidance_api_names` 只解析
/// 该标题之后的正文，放在前面就不会污染"第 1 节集合相等"的校验。
const GUIDANCE_INTRO_C: &str = "\
> 上一轮覆盖率的机械摘要。**只作参考**：它指出哪些分支没打到，不限制你这一轮打什么。
> 第 1 节的 `file:line:col` 就是验证口径：下一轮 coverage 里这些行变绿 = 真的打到了。
";

/// guidance 第 2、3 节（C/C++ 版）。
///
/// 旧正文是按 Rust harness 写的：`u` / `next_op` / `try_*` / `is_char_boundary` /
/// char boundary 在 C 里一个都不存在。2026-11-15 json-c 现场：3 路 harness 的 task 里
/// 都带着这段 Rust 词汇（`/tmp/prompts/harness_task.md` 第 38-45 行），agent 无法据此
/// 准备前置状态，只能自己猜参数。
///
/// 标题必须保持 `## 必需 helper` / `## 期望参数值` 原文：
/// `session::guidance_text_ok` 按标题判合格，Coverage 的"只能改第 2、3 节"也按标题定位。
const GUIDANCE_BODY_C: &str = "\
\n## 必需 helper\n\
- 输入是任意字节：`data`/`size` 没有预定义格式，**你的 harness 就是解码器**。\n\
- 取标量先看长度：`size >= sizeof(T)` 才 `memcpy` 出来再用；不够就**不要读**，直接 return。\n\
- 前置状态照真实调用序列写（`init → 设置 → 目标调用 → free`）：先 `open` `examples/`、`tests/` 里的用例，别凭空猜。\n\
- 返回值是数据：解析失败、返回 NULL/负码都是正常路径，走完再 return，不要 `abort()`。\n\
- 目标是内部函数（`_` 开头或不在公开头文件里）时**直接调不到**：先找公开调用方把这条路径带出来；\n\
  找不到就回报「不可达」，不要写一个链接不过的调用。\n\
\n## 期望参数值\n\
- 长度/偏移类字段优先：0、1、2、len-1、len、`SIZE_MAX`、`INT_MAX`/`INT_MIN`，以及「声明长度 ≠ 实际字节数」的组合。\n\
- 边界形态：`size == 0`、单字节、恰好最小合法长度、合法前缀后截断、超深嵌套。\n\
- 字符串：用 `memchr`/`strnlen` 在 `size` 内找 NUL 与分隔符，**不要假设以 NUL 结尾**；非 UTF-8 字节必须能走通。\n\
- 每个目标固定两组：最小/空输入、满/最大输入；两组都必须真的被调用。\n";

/// 确定性 guidance 渲染（A+B 的 B 段）。
///
/// 第 1 节必须**恰好**是本方向的 target 集合：调用方渲染后再用
/// `guidance_api_names` 反解做集合相等校验，任何增删都视为作弊。
/// 所以只有正文（第 2、3 节）按语言换，第 1 节只换"一条目标怎么描述"。
///
/// `public_api`：公开头文件里的函数名（C/C++ 才有；Rust 传 `None`）。
/// 用它标注每个目标"调用方能不能直达"——guidance 里混着 `_json_object_set_string_len`
/// 这种内部函数时，不标注就等于让 agent 写一个链接不过的调用。
/// 从源码里抽"走到这个分支点需要满足的条件"。
///
/// 做法：从 `site`（形如 `src/x.c:275:6`）取出文件与行号，向上最多 60 行找最近的
/// `if (` / `while (` / `for (`，把括号内表达式抄出来（可跨行）。
///
/// 只是**启发式**：拿不到就返回 None，渲染层跳过这一行，不编造。
pub fn enter_condition(src_root: &std::path::Path, site: &str) -> Option<String> {
    let mut parts = site.rsplitn(3, ':');
    let _col = parts.next()?;
    let line: u32 = parts.next()?.trim().parse().ok()?;
    let file = parts.next()?.trim();
    if file.is_empty() || line == 0 {
        return None;
    }
    // 路径可能带 `src/` 前缀，而 src_root 本身就是源码根（json-c 的源码直接在根下）。
    let candidates = [
        src_root.join(file),
        src_root.join(file.trim_start_matches("src/")),
        src_root.join(file.rsplit('/').next().unwrap_or(file)),
    ];
    let body = candidates
        .iter()
        .find(|p| p.is_file())
        .and_then(|p| std::fs::read_to_string(p).ok())?;
    let lines: Vec<&str> = body.lines().collect();
    let upto = (line as usize).min(lines.len());
    for i in (0..upto).rev().take(60) {
        let l = lines[i].trim();
        // 目标行本身、以及紧邻的说明/空行都不含关键字：必须 `continue` 继续往上找，
        // 用 `?` 会在第一行就返回 None（2026-11-15 单测抓到）。
        let Some(kw) = ["if (", "if(", "while (", "while(", "for (", "for("]
            .iter()
            .find(|k| l.contains(**k))
        else {
            continue;
        };
        let Some(start) = l.find(kw) else { continue };
        let tail = &l[start..];
        // 括号配平（可能跨行）
        let mut depth = 0i32;
        let mut s = String::new();
        let mut closed = false;
        'outer: for (off, cur) in lines[i..].iter().enumerate() {
            let text = if off == 0 { tail } else { cur.trim() };
            for ch in text.chars() {
                s.push(ch);
                match ch {
                    '(' => depth += 1,
                    ')' => {
                        depth -= 1;
                        if depth == 0 {
                            closed = true;
                            break 'outer;
                        }
                    }
                    _ => {}
                }
            }
            s.push(' ');
            if s.len() > 200 {
                break;
            }
        }
        if !closed {
            return None;
        }
        let cond = s.trim();
        if cond.len() < 4 || cond.len() > 160 {
            return None;
        }
        return Some(cond.replace("  ", " "));
    }
    None
}

pub fn render_guidance(
    spec: &DirectionSpec,
    harness_id: &str,
    seq: usize,
    lang_id: &str,
    public_api: Option<&std::collections::BTreeSet<String>>,
    src_root: Option<&std::path::Path>,
) -> String {
    let c_like = matches!(lang_id, "c" | "cc" | "cpp");
    let mut out = format!("# coverage guidance {harness_id} s{seq}\n");
    if c_like {
        out.push_str(GUIDANCE_INTRO_C);
    }
    out.push_str("\n## 目标 API 组\n");
    for t in &spec.targets {
        if c_like {
            // C 的 method 可能是 `json_object.c:_json_object_set_string_len` 这种
            // "文件:函数"形式（`api_id_from_label` 对没有 `::` 的标签把整串当 method），
            // 所以按最后一个 `:` 取裸函数名再查公开头文件。
            let bare = t.method.rsplit(':').next().unwrap_or(t.method.as_str());
            let reach = match public_api {
                Some(set) if set.contains(bare) || set.contains(&t.method) => {
                    "（可直达：公开头文件里有原型）"
                }
                Some(_) => "（内部函数，调用方不可直达：要经由公开入口带出来）",
                None => "",
            };
            out.push_str(&format!(
                "- `{}`{}；文件 `{}`，未覆盖分支 {}/{}，blocker={}\n",
                t.key(),
                reach,
                t.file,
                t.branches_total.saturating_sub(t.branches_covered),
                t.branches_total,
                if t.blocker.is_empty() { "unknown" } else { &t.blocker }
            ));
            if let Some(site) = t.branch_sites.first() {
                out.push_str(&format!("  - 分支点：`{}`\n", site));
                // 进入条件：从源码里机械抄出那个 if/while/for，别让 agent 猜。
                if let Some(cond) = src_root.and_then(|r| enter_condition(r, site)) {
                    out.push_str(&format!("  - 进入条件：`{}`\n", cond));
                }
            }
        } else {
            out.push_str(&format!(
                "- `{}`（{}，文件 `{}`，未覆盖分支 {}/{}，blocker={}）\n",
                t.key(),
                if t.owner_kind.is_empty() {
                    "unknown"
                } else {
                    &t.owner_kind
                },
                t.file,
                t.branches_total.saturating_sub(t.branches_covered),
                t.branches_total,
                if t.blocker.is_empty() { "unknown" } else { &t.blocker }
            ));
            if let Some(site) = t.branch_sites.first() {
                out.push_str(&format!("  - branch: `{}`\n", site));
            }
        }
    }
    if spec.targets.is_empty() {
        out.push_str("- （本方向没有具体 API 目标）\n");
    }
    out.push_str(if c_like {
        GUIDANCE_BODY_C
    } else {
        GUIDANCE_BODY_RUST
    });
    out
}

/// 一个变体的评测结果（选择用）。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VariantResult {
    pub slot: u32,
    pub harness_id: String,
    pub direction: Option<String>,
    /// 固定分母下覆盖到的分支数（拿不到就是 None）。
    pub covered_branches: Option<u64>,
    pub execs: u64,
    pub crashed: bool,
}

/// 选择：先比覆盖分支数（None 视为最低），再比 execs；崩溃的变体不能当精英。
pub fn select_best<'a>(results: &'a [VariantResult]) -> Option<&'a VariantResult> {
    results
        .iter()
        .filter(|r| !r.crashed && r.execs > 0)
        .max_by_key(|r| (r.covered_branches.unwrap_or(0), r.execs))
}

/// lineage 的一行（JSONL）。**每轮必须写**，否则"进化"不可归因。
pub fn lineage_line(
    round: u32,
    elite_parent: &str,
    selected: &VariantResult,
    coverage_delta: i64,
) -> String {
    let v = serde_json::json!({
        "round": round,
        "parent": elite_parent,
        "selected_harness": selected.harness_id,
        "slot": selected.slot,
        "direction": selected.direction,
        "covered_branches": selected.covered_branches,
        "execs": selected.execs,
        "coverage_delta": coverage_delta,
    });
    serde_json::to_string(&v).unwrap_or_default()
}

    #[test]
    fn enter_condition_reads_enclosing_if() {
        let d = std::env::temp_dir().join(format!("ff_enter_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(
            d.join("x.c"),
            "void foo(int n) {\n\
             \x20   if (n > 0 && buf != NULL) {\n\
             \x20       target();\n\
             \x20   }\n\
             }\n",
        )
        .unwrap();
        // 目标行是 target();（第 3 行）→ 应抄出上面那行 if
        let got = enter_condition(&d, "x.c:3:6").expect("应能抽到 if 条件");
        assert!(got.starts_with("if ("), "{got}");
        assert!(got.contains("n > 0"), "{got}");
        assert!(got.contains("buf != NULL"), "{got}");
        // 路径带 src/ 前缀也要能找到（json-c 的源码直接在根下）
        assert!(enter_condition(&d, "src/x.c:3:6").is_some(), "要兼容 src/ 前缀");
        // 文件不存在 → None（不编造）
        assert!(enter_condition(&d, "nope.c:3:6").is_none());
        let _ = std::fs::remove_dir_all(&d);
    }

    /// 用真实源码验证：`ENTER_PROBE=1 cargo test -p faio-agents print_real_enter_conditions -- --ignored --nocapture`
    #[test]
    #[ignore]
    fn print_real_enter_conditions() {
        if std::env::var("ENTER_PROBE").is_err() {
            return;
        }
        let root = std::path::Path::new("/home/wlk/runs/jsonc-3r3/src");
        for site in [
            "src/json_object.c:1573:6",
            "src/arraylist.c:189:6",
            "src/arraylist.c:219:6",
            "src/random_seed.c:344:7",
            "src/json_object.c:1147:7",
        ] {
            match enter_condition(root, site) {
                Some(c) => println!("{site}\n    => {c}"),
                None => println!("{site}\n    => (未抽到)"),
            }
        }
    }

    #[test]
    fn elite_lines_preserved_rejects_edits_but_allows_insertions() {
        let elite = "void harness(void) {\n    int steps = 12;\n    take(data, size, &pos);\n}\n";
        let inserted = "/* new */\nvoid harness(void) {\n    int steps = 12;\n    take(data, size, &pos);\n    deepen(data, size);\n}\n";
        let edited = "void harness(void) {\n    int steps = 11;\n    take(data, size, &pos);\n}\n";
        assert!(elite_lines_preserved(elite, inserted));
        assert!(!elite_lines_preserved(elite, edited));
    }

    #[test]
    fn c_tail_partition_accepts_span_cursor_and_two_arg_call() {
        let ok = r#"
#define ELITE_SPAN 64u
static void deepen_2(const uint8_t *d, size_t n)
{
    size_t tp = ELITE_SPAN;
    uint8_t b = take(d, n, &tp);
    (void)b;
}
void harness(const uint8_t *data, size_t size)
{
    size_t pos = 0;
    take(data, size, &pos);
    deepen_2(data, size);
}
"#;
        assert_eq!(c_tail_partition_violation(ok), None);
    }

    #[test]
    fn c_tail_partition_rejects_shared_pos_and_small_span() {
        let shared_cursor = r#"
#define ELITE_SPAN 64u
static void deepen_2(const uint8_t *d, size_t n)
{
    size_t tp = ELITE_SPAN;
    take(d, n, &pos);
}
void harness(const uint8_t *data, size_t size)
{
    deepen_2(data, size);
}
"#;
        assert_eq!(
            c_tail_partition_violation(shared_cursor),
            Some("tail_helper_uses_elite_pos")
        );

        let small = shared_cursor.replace("ELITE_SPAN 64u", "ELITE_SPAN 32u");
        assert_eq!(
            c_tail_partition_violation(&small),
            Some("elite_span_too_small")
        );

        let call_pos = shared_cursor
            .replace("take(d, n, &pos);", "(void)tp;")
            .replace("deepen_2(data, size);", "deepen_2(data, size, &pos);");
        assert_eq!(
            c_tail_partition_violation(&call_pos),
            Some("tail_call_passes_pos")
        );
    }

    #[test]
    fn c_tail_partition_rejects_zero_cursor_and_direct_index() {
        let zero = r#"
#define ELITE_SPAN 64u
static void deepen_2(const uint8_t *d, size_t n)
{
    size_t tp = 0;
    uint8_t b = take(d, n, &tp);
    (void)b;
}
void harness(const uint8_t *data, size_t size)
{
    deepen_2(data, size);
}
"#;
        assert_eq!(
            c_tail_partition_violation(zero),
            Some("tail_cursor_not_span")
        );

        let direct = zero
            .replace("size_t tp = 0;", "size_t tp = ELITE_SPAN;")
            .replace("uint8_t b = take(d, n, &tp);", "uint8_t b = d[0];");
        assert_eq!(
            c_tail_partition_violation(&direct),
            Some("tail_direct_index")
        );
    }

    #[test]
    fn c_tail_partition_requires_define_before_helper() {
        let late = r#"
static void deepen_2(const uint8_t *d, size_t n)
{
    size_t tp = ELITE_SPAN;
    (void)take(d, n, &tp);
}
#define ELITE_SPAN 64u
void harness(const uint8_t *data, size_t size)
{
    deepen_2(data, size);
}
"#;
        // 宏在使用点之后才定义：C 编译会失败，这里也提前拦下。
        assert_eq!(
            c_tail_partition_violation(late),
            Some("elite_span_after_helper")
        );
    }

    #[test]
    fn c_tail_partition_prompt_matches_gate_contract() {
        let p = c_tail_partition_prompt();
        assert!(p.contains("ELITE_SPAN 64u"), "{p}");
        assert!(p.contains("size_t tp = ELITE_SPAN;"), "{p}");
        assert!(p.contains("deepen_N(data, size);"), "{p}");
        assert!(p.contains("不许出现 `pos`"), "{p}");
    }

/// 2026-11-26：注释/字符串里的 `name(` 不算调用（r3 0001 假 op_dropped 的回归）。
    #[test]
    fn call_seq_ignores_comments_and_strings() {
        let a = "foo_new();\nbar_reset();\nbaz();\n";
        let b = "/* CONTRACT v1\n * INIT: 1:baz(3) 2:foo_new(9)\n */\n\
                 // bar_reset() 在注释里\n\
                 const char *s = \"foo_new()\";\n\
                 foo_new();\nbar_reset();\nbaz();\n";
        assert_eq!(call_seq(a), call_seq(b), "注释/字符串不应改变调用序列");
    }

    #[test]
    fn call_seq_fingerprint_tracks_order_not_just_set() {
        let a = "void harness(const uint8_t*d,size_t n){ json_tokener_new_ex(8); json_tokener_parse_ex(t,d,n); json_object_put(o); }";
        let b = "void harness(const uint8_t*d,size_t n){ json_object_put(o); json_tokener_parse_ex(t,d,n); json_tokener_new_ex(8); }";
        let fa = call_seq_fingerprint(a);
        let fb = call_seq_fingerprint(b);
        assert!(fa.contains("json_tokener_new_ex"), "{fa}");
        assert!(fa.contains("json_tokener_parse_ex"), "{fa}");
        // 集合相同但顺序不同 → 指纹不同（用户要求：方法变了就算新方面）
        assert_ne!(fa, fb);
        // 只改注释不改变调用序列
        let c = format!("{a} // 随便改注释");
        assert_eq!(fa, call_seq_fingerprint(&c));
    }

    /// `DEEPEN_PROBE=1 cargo test -p faio-agents print_deepen_from_real_profile -- --ignored --nocapture`
    #[test]
    #[ignore]
    fn print_deepen_from_real_profile() {
        if std::env::var("DEEPEN_PROBE").is_err() {
            return;
        }
        let p = "/home/wlk/runs/jsonc-3r3/r1/fuzzers/fuzzer_0003/coverage/profile.json";
        let text = match std::fs::read_to_string(p) {
            Ok(t) => t,
            Err(e) => {
                println!("读不到 {p}: {e}");
                return;
            }
        };
        let prof: faio_cov::profile::CoverageProfile = serde_json::from_str(&text).unwrap();
        match deepen_spec(&prof.branches) {
            None => println!("没有可加深的函数"),
            Some(spec) => {
                println!("加深方向：{} 个目标", spec.targets.len());
                for t in &spec.targets {
                    println!(
                        "  {}  {}  ({}/{} 已覆盖，剩 {} 条未走，站点 {} 个)",
                        t.method,
                        t.file,
                        t.branches_covered,
                        t.branches_total,
                        t.branches_total - t.branches_covered,
                        t.branch_sites.len()
                    );
                    for s in t.branch_sites.iter().take(2) {
                        println!("      - {s}");
                    }
                }
            }
        }
        // 方法指纹：R1 精英 vs R2 的 0001（逐字节复制）应完全相同
        let r1 = "/home/wlk/runs/jsonc-3r3/r1/harnesses/harness_0003.c";
        let r2 = "/home/wlk/runs/jsonc-3r3/r2/harnesses/harness_0001.c";
        for f in [r1, r2] {
            match std::fs::read_to_string(f) {
                Ok(s) => println!("{f}\n    seq = {}", call_seq_fingerprint(&s)),
                Err(_) => println!("{f} 读不到"),
            }
        }
    }

    #[test]
    fn variant_status_penalises_losing_elite_branches() {
        // 加了 19 条、但丢了 40 条 → 不算进步
        assert_eq!(variant_status(0, 19, 40, 3, 0), "no_progress");
        // 加 19 丢 10 → 允许
        assert_eq!(variant_status(0, 19, 10, 3, 1), "pass");
        // 一条新分支都没有 → fail
        assert_eq!(variant_status(0, 0, 5, 0, 0), "fail");
        // 有目标但一条没打中、也没加深 → no_deepen
        assert_eq!(variant_status(0, 0, 0, 3, 0), "fail");
        // gain>0 但 site_hits==0 是自相矛盾的组合：先命中"没打中目标也没加深"。
        assert_eq!(variant_status(1, 0, 99, 3, 0), "no_deepen");
        // 真正该罚的情形：确实加深了，但丢的比补的多
        assert_eq!(variant_status(2, 3, 99, 3, 1), "no_progress");
    }

    #[test]
    fn variant_must_preserve_elite_calls_as_subsequence() {
        // 用不同的 API，否则连续重复调用会被合并（那是允许的重构，不是删操作）。
        let elite = "void harness(const uint8_t*d,size_t n){ new_array(2); put_idx(a,1); set_idx(a,2); del_idx(a,0); put(a); }";
        let appended = "void harness(const uint8_t*d,size_t n){ new_array(2); put_idx(a,1); insert_idx(a,3); set_idx(a,2); del_idx(a,0); put(a); }";
        assert!(is_subsequence(&call_seq(elite), &call_seq(appended)), "只插入是合法的");
        let dropped = "void harness(const uint8_t*d,size_t n){ new_array(2); put_idx(a,1); put(a); }";
        assert!(!is_subsequence(&call_seq(elite), &call_seq(dropped)), "删掉不同 API 必须判非法");
        assert!(is_subsequence(&call_seq(elite), &call_seq(elite)));
    }

    /// `SEQ_PROBE=1 cargo test -p faio-agents probe_real_subsequence -- --ignored --nocapture`
    #[test]
    #[ignore]
    fn probe_real_subsequence() {
        if std::env::var("SEQ_PROBE").is_err() {
            return;
        }
        let elite = std::fs::read_to_string(
            "/home/wlk/runs/jsonc-final/r1/harnesses/harness_0001.c",
        )
        .unwrap_or_default();
        let a = call_seq(&elite);
        println!("elite seq ({}): {}", a.len(), a.join(">"));
        for id in ["0001", "0002"] {
            let p = format!("/home/wlk/runs/jsonc-final/r2/harnesses/harness_{id}.c");
            let Ok(text) = std::fs::read_to_string(&p) else {
                println!("{id}: 读不到");
                continue;
            };
            let b = call_seq(&text);
            println!(
                "{id}: seq={} 子序列={}",
                b.len(),
                is_subsequence(&a, &b)
            );
            if !is_subsequence(&a, &b) {
                println!("  变体 seq: {}", b.join(">"));
            }
        }
    }

    #[test]
    fn call_seq_is_not_truncated_at_forty() {
        // 45 个不同的调用；变体在后面多插一个
        let mut elite = String::from("void harness(void){");
        for i in 0..45 {
            elite.push_str(&format!("api_{i}(x);"));
        }
        elite.push_str("}");
        let mut variant = String::from("void harness(void){");
        variant.push_str("extra(x);");
        for i in 0..45 {
            variant.push_str(&format!("api_{i}(x);"));
        }
        variant.push_str("}");
        let a = call_seq(&elite);
        let b = call_seq(&variant);
        assert!(a.len() > 40, "不能截断到 40：{}", a.len());
        assert!(is_subsequence(&a, &b), "多插一个调用不该判 op_dropped");
        // 指纹仍然短
        assert!(call_seq_fingerprint(&elite).split('>').count() <= 40);
    }

    #[test]
    /// 回归（2026-11-21 实测）：**公共头文件里声明过的 struct 不算伪造**。
    ///
    /// 场景：`struct opaque_struct_t t;` 是 `handle_get_tiling`
    /// 的合法 out 参数，却曾被 gate 判"手工伪造库内部 struct"→ 整轮唯一 harness
    /// 被隔离 → no_campaign → failed。
    #[test]
    fn public_struct_from_header_is_not_fabricated() {
        use std::collections::BTreeSet;
        let src = "void f(void){ struct heif_image_tiling t; memset(&t, 0, sizeof(t)); }";
        // 没有白名单时仍按旧逻辑判违规（防止把内部类型放进来）
        assert!(fabricated_struct_violation(src).is_some());
        // 声明在公共头里 → 放行
        let mut public = BTreeSet::new();
        public.insert("heif_image_tiling".to_string());
        assert!(fabricated_struct_violation_with_public(src, &public).is_none());
        // 真正内部的类型（不在公共头）依旧要拦
        let src2 = "void g(void){ struct heif_internal_ctx c; }";
        assert!(fabricated_struct_violation_with_public(src2, &public).is_some());
    }

    fn fabricated_internal_struct_is_rejected_but_pointers_are_fine() {
        // 伪造值实例 → 必须检出
        let bad = "void harness(const uint8_t*d,size_t n){ struct array_list fake; memset(&fake,0,sizeof(fake)); array_list_del_idx(&fake,0,0); }";
        assert_eq!(
            fabricated_struct_violation(bad).as_deref(),
            Some("array_list fake")
        );
        // 指针句柄（API 返回）→ 允许
        let good = "void harness(const uint8_t*d,size_t n){ struct array_list *a = array_list_new2(free,1); array_list_free(a); }";
        assert_eq!(fabricated_struct_violation(good), None, "{:?}", fabricated_struct_violation(good));
        // malloc(sizeof(struct X)) → 也是伪造
        let heap = "void h(void){ struct json_object *o = malloc(sizeof(struct json_object)); }";
        assert!(fabricated_struct_violation(heap).is_some());
        // harness 自己定义的结构 → 允许
        let own = "struct my_ctx { int a; }; void h(void){ struct my_ctx c; (void)c; }";
        assert_eq!(fabricated_struct_violation(own), None);
    }

    #[test]
    fn api_family_groups_by_first_two_words() {
        assert_eq!(api_family("WebPDecodeRGBA"), "webp.decode");
        assert_eq!(api_family("WebPEncode"), "webp.encode");
        assert_eq!(api_family("rl_parse_and_bind"), "rl.parse");
        assert_eq!(api_family("cmsOpenProfileFromMem"), "cms.open");
        assert_eq!(api_family("single"), "single");
    }

    #[test]
    fn saturated_families_are_covered_but_untargeted() {
        let covered: std::collections::BTreeSet<String> = ["webp.decode", "webp.encode", "sharpyuv.convert"]
            .iter().map(|s| s.to_string()).collect();
        let uncovered: std::collections::BTreeSet<String> = ["webp.decode"]
            .iter().map(|s| s.to_string()).collect();
        let got = saturated_families(&covered, &uncovered);
        assert_eq!(got, vec!["sharpyuv.convert".to_string(), "webp.encode".to_string()], "{got:?}");
        // 全都有未覆盖目标 → 一个都不饱和
        assert!(saturated_families(&covered, &covered).is_empty());
    }

    #[test]
    fn entry_ranking_prefers_parsers_and_skips_setters() {
        let names: std::collections::BTreeSet<String> = [
            "WebPDecodeRGBA",
            "WebPGetInfo",
            "WebPInitDecoderConfig",
            "WebPFree",
            "ImageLoadFromMemory",
            "BufferReadAll",
            "SomethingElse",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        let got = rank_entry_candidates(&names, 5);
        assert!(got.contains(&"WebPDecodeRGBA".to_string()), "{got:?}");
        assert!(got.contains(&"ImageLoadFromMemory".to_string()), "{got:?}");
        assert!(got.contains(&"BufferReadAll".to_string()), "{got:?}");
        // 按词匹配：Compute 含 "put"、Widget 含 "get"，但它们不是 setter 类，
        // 不该被 -1 排除（只是不加分）。
        assert_eq!(entry_score("ComputeConversionMatrix"), 0, "pute 不该命中 put");
        assert_eq!(entry_score("WidgetDraw"), 0, "idget 不该命中 get");
        // 真实场景：cmsOpenProfileFromMem（吃 ptr+len 的解析入口）应高于数学函数
        assert!(
            entry_score("cmsOpenProfileFromMem") > entry_score("ComputeConversionMatrix"),
            "从内存构造的入口应高于纯数学函数"
        );
        assert_eq!(entry_score("cmsCIECAM02Init"), -1, "Init 类仍应排除");
        // 初始化/取信息/释放 不该被推荐
        assert!(!got.contains(&"WebPInitDecoderConfig".to_string()), "{got:?}");
        assert!(!got.contains(&"WebPFree".to_string()), "{got:?}");
        assert!(!got.contains(&"WebPGetInfo".to_string()), "{got:?}");
        // 具体第一名不固定（load+frommemory 与 decode 都是强解析信号），
        // 但 decode/parse 类必须落在前列，setter/free 必须不在。
        let top2: Vec<&str> = got.iter().take(2).map(|s| s.as_str()).collect();
        assert!(
            top2.iter().any(|n| n.contains("Decode") || n.contains("Load")),
            "前列应是解析型：{top2:?}"
        );
    }

/// 从版权声明里抽 holder：`Copyright (C) 2002-2024 Fabrice Bellard` → `Fabrice Bellard`。
///
/// 只用于"模块归属"的 S2 信号（模块文件的 holder 与根 COPYING 不一致 ⇒ vendored 候选）。
/// 宁可抽不出来（返回 None）也不猜：错判会把自有代码当内嵌引擎，影响配额。
pub fn copyright_holder(text: &str) -> Option<String> {
    for line in text.lines().take(80) {
        let Some(pos) = line.find("Copyright") else {
            continue;
        };
        let mut s = line[pos + "Copyright".len()..].trim_start();
        // "(C)" / "(c)" 这类标记
        if s.starts_with('(') {
            if let Some(end) = s.find(')') {
                s = s[end + 1..].trim_start();
            }
        }
        // 前导年份/区间
        loop {
            let first = s.chars().next();
            match first {
                Some(c) if c.is_ascii_digit() || c == '-' || c == ',' || c == ' ' => {
                    s = &s[1..];
                }
                _ => break,
            }
        }
        let holder: String = s
            .chars()
            .take(60)
            .collect::<String>()
            .trim_end_matches(|c: char| c == '.' || c == ',')
            .trim()
            .to_string();
        // 至少两字且含字母，避免把 "Copyright (C) 2020" 抽成空
        if holder.chars().filter(|c| c.is_alphabetic()).count() >= 2 {
            return Some(holder);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn witness_resolves_type_alias_receiver() {
        let src = "type V = SmallVec<u8, 2>;\nfn harness() {\n    let mut v: V = SmallVec::new();\n    v.insert_mut(0, 1);\n}\n";
        assert!(
            calls_owner_method(src, "smallvec::SmallVec", "insert_mut"),
            "type alias 接收者必须能解析"
        );
        assert!(!calls_owner_method(src, "smallvec::SmallVec", "truncate"));
    }


    fn api(owner: &str, method: &str) -> ApiId {
        ApiId::new("io", owner, method, format!("src/{method}.rs"), true)
    }

    fn spec(owner: &str, methods: &[&str]) -> DirectionSpec {
        let targets = methods.iter().map(|m| api(owner, m)).collect();
        DirectionSpec::new(
            Direction::CoverageGap {
                api: format!("{owner}::{}", methods[0]),
            },
            targets,
            Vec::new(),
        )
    }

    #[test]
    fn slots_keep_elite_and_fingerprints_are_distinct() {
        let specs = vec![
            spec("BufReader", &["fill_buf", "consume"]),
            spec("BufReader", &["fill_buf", "consume"]),
            spec("BufWriter", &["flush", "write"]),
        ];
        let (plans, k, reason) = plan_variants("0002", specs, 4, None);
        assert_eq!(k, 3, "{reason}");
        assert_eq!(plans[0].slot, 0);
        assert!(plans[0].direction.is_none(), "slot 0 必须是精英本体");
        let fps: BTreeSet<&str> = plans[1..]
            .iter()
            .map(|s| s.direction.as_ref().unwrap().fingerprint.as_str())
            .collect();
        assert_eq!(fps.len(), plans.len() - 1, "指纹不许重复: {reason}");
        assert!(reason.contains("重复指纹"), "{reason}");
    }

    #[test]
    fn insufficient_directions_lower_k_explicitly() {
        let specs = vec![spec("BufReader", &["fill_buf"])];
        let (_plans, k, reason) = plan_variants("0002", specs, 4, None);
        assert_eq!(k, 2, "{reason}");
        assert!(reason.contains("显式降 K"), "{reason}");
    }

    #[test]
    fn empty_target_coverage_gap_is_rejected() {
        let empty = DirectionSpec::new(
            Direction::CoverageGap {
                api: "nothing".into(),
            },
            Vec::new(),
            Vec::new(),
        );
        let (_, k, reason) = plan_variants("0002", vec![empty], 4, None);
        assert_eq!(k, 1, "{reason}");
        assert!(reason.contains("空目标"), "{reason}");
    }

    #[test]
    fn witness_gate_requires_new_target_and_no_anti_and_diff() {
        let s = DirectionSpec::new(
            Direction::CoverageGap {
                api: "BufReader::fill_buf".into(),
            },
            vec![api("BufReader", "fill_buf")],
            vec![api("BufWriter", "flush")],
        );
        let parent = "fn f() { let r = BufReader::new(); }";
        let same = witness_gate(parent, parent, &s);
        assert_eq!(same.targets_hit, 0);
        assert!(!same.semantic_diff);
        assert!(!same.passed());
        let good = "fn f() { let r = BufReader::new(); r.fill_buf(); }";
        let g = witness_gate(parent, good, &s);
        assert_eq!(g.targets_hit, 1);
        assert_eq!(g.anti_hits, 0);
        assert!(g.semantic_diff);
        assert!(g.passed(), "{}", g.summary());
        // 打了自己的目标 + 顺便碰了别的方向的目标 → **允许**（提示词鼓励扩展）。
        let expanded = "fn f() { let r = BufReader::new(); r.fill_buf(); BufWriter::flush(); }";
        let b = witness_gate(parent, expanded, &s);
        assert_eq!(b.anti_hits, 1);
        assert!(b.passed(), "扩展不该被判失败：{}", b.summary());
        // 但把自己的方向整个丢了、只打别人的目标 → 无效。
        let lost = "fn f() { let r = BufReader::new(); BufWriter::flush(); }";
        let l = witness_gate(parent, lost, &s);
        assert!(l.anti_hits > 0);
        assert_eq!(l.targets_hit, 0);
        assert!(!l.passed(), "丢了本路方向必须失败：{}", l.summary());
    }

    #[test]
    fn witness_gate_ignores_comment_only_changes() {
        let s = DirectionSpec::new(
            Direction::CoverageGap {
                api: "BufReader::fill_buf".into(),
            },
            vec![api("BufReader", "fill_buf")],
            Vec::new(),
        );
        let parent = "fn f() { let r = BufReader::new(); r.fill_buf(); }";
        let commented = "fn f() { let r = BufReader::new(); r.fill_buf(); } // new comment";
        let g = witness_gate(parent, commented, &s);
        assert!(g.targets_hit >= 1, "调用点本来就在");
        assert!(!g.semantic_diff, "只改注释不算语义变化");
        assert!(!g.passed());
    }

    #[test]
    fn fallback_fingerprints_are_distinct_and_keep_k() {
        let specs: Vec<DirectionSpec> = (0..5)
            .map(|i| {
                DirectionSpec::new(
                    Direction::Custom {
                        label: format!("fallback-{i}"),
                        instruction: format!("direction {i}"),
                    },
                    Vec::new(),
                    Vec::new(),
                )
            })
            .collect();
        let fps: BTreeSet<String> = specs.iter().map(|s| s.fingerprint.clone()).collect();
        assert_eq!(fps.len(), 5, "Custom 方向必须按 label/instruction 区分指纹");
        let (_plans, k, reason) = plan_variants("elite", specs, 6, None);
        assert_eq!(k, 6, "fallback 不能因指纹相同被压 K: {reason}");
    }

    #[test]
    fn witness_owner_mismatch_is_not_a_call() {
        let s = DirectionSpec::new(
            Direction::CoverageGap {
                api: "ArrayString::from".into(),
            },
            vec![api("arrayvec::array_string::ArrayString", "from")],
            Vec::new(),
        );
        let fake = "fn f() { let s = String::from(\"x\"); }";
        let g = witness_gate("fn f() {}", fake, &s);
        assert_eq!(g.targets_hit, 0, "String::from 不是 ArrayString::from: {}", g.summary());
    }

    #[test]
    fn anti_target_same_method_different_owner_is_not_rejected() {
        let s = DirectionSpec::new(
            Direction::CoverageGap {
                api: "BufReader::read".into(),
            },
            vec![api("std::io::BufReader", "read")],
            vec![api("std::io::BufWriter", "read")],
        );
        let src = "fn f() { let r = BufReader::new(); r.read(); }";
        let g = witness_gate("fn f() {}", src, &s);
        assert_eq!(g.targets_hit, 1, "{}", g.summary());
        assert_eq!(g.anti_hits, 0, "BufWriter::read 才是 anti: {}", g.summary());
        assert!(g.passed(), "{}", g.summary());
    }

    #[test]
    fn rendered_guidance_section_one_equals_target_set() {
        let s = spec("BufReader", &["fill_buf", "consume", "capacity"]);
        let text = render_guidance(&s, "0003", 1, "rs", None, None);
        let parsed = crate::session::guidance_api_names(&text);
        let want: BTreeSet<String> = s.targets.iter().map(|t| t.key()).collect();
        let got: BTreeSet<String> = parsed.into_iter().collect();
        assert_eq!(got, want, "{text}");
        assert!(crate::session::guidance_text_ok(&text), "{text}");
    }

    #[test]
    fn c_guidance_drops_rust_vocabulary_and_marks_unreachable() {
        let s = spec(
            "json_object.c",
            &["_json_object_set_string_len", "json_object_get", "indent"],
        );
        let public: std::collections::BTreeSet<String> =
            ["json_object_get".to_string()].into_iter().collect();
        let text = render_guidance(&s, "0003", 2, "c", Some(&public), None);
        for rust_only in ["next_op", "is_char_boundary", "char boundary", "try_*"] {
            assert!(
                !text.contains(rust_only),
                "C 版 guidance 混入 Rust 词汇 `{rust_only}`:\n{text}"
            );
        }
        assert!(text.contains("可直达"), "{text}");
        assert!(text.contains("内部函数"), "{text}");
        // 标题与第 1 节集合是下游契约（guidance_text_ok / guidance_api_names），不能变。
        assert!(crate::session::guidance_text_ok(&text), "{text}");
        let got: BTreeSet<String> = crate::session::guidance_api_names(&text).into_iter().collect();
        let want: BTreeSet<String> = s.targets.iter().map(|t| t.key()).collect();
        assert_eq!(got, want, "{text}");
    }

    #[test]
    fn rust_guidance_body_is_unchanged() {
        let s = spec("BufReader", &["fill_buf", "consume", "capacity"]);
        let text = render_guidance(&s, "0003", 1, "rs", None, None);
        assert!(text.contains("`next_op` 只是可选的 3 字节 helper"), "{text}");
        assert!(text.contains("char boundary"), "{text}");
        assert!(!text.contains("可直达"), "Rust 版不该出现 C 的可达性标注:\n{text}");
    }

    #[test]
    fn witness_requires_every_target_called() {
        let s = DirectionSpec::new(
            Direction::CoverageGap {
                api: "ArrayString::fill_buf".into(),
            },
            vec![
                api("arrayvec::ArrayString", "fill_buf"),
                api("arrayvec::ArrayString", "consume"),
            ],
            Vec::new(),
        );
        let parent = "fn f() {}";
        let one = "fn f() { let a = ArrayString::new(); a.fill_buf(); }";
        let g = witness_gate(parent, one, &s);
        assert_eq!(g.targets_hit, 1);
        assert!(!g.passed(), "只调一个 target 不算通过: {}", g.summary());
        let both = "fn f() { let a = ArrayString::new(); a.fill_buf(); a.consume(); }";
        assert!(witness_gate(parent, both, &s).passed());
    }

    #[test]
    fn witness_ignores_substring_mentions() {
        let s = DirectionSpec::new(
            Direction::CoverageGap {
                api: "ArrayString::push".into(),
            },
            vec![api("arrayvec::ArrayString", "push")],
            Vec::new(),
        );
        let parent = "fn f() {}";
        let fake =
            "fn f() { let v = ArrayString::new(); v.try_push(1); let s = \"push\"; }";
        let g = witness_gate(parent, fake, &s);
        assert_eq!(
            g.targets_hit, 0,
            "try_push / 字符串里的 push 不算调用: {}",
            g.summary()
        );
        assert!(!g.passed());
    }

    #[test]
    fn selection_prefers_coverage_then_execs_and_skips_crashed() {
        let results = vec![
            VariantResult { slot: 0, harness_id: "0001".into(), direction: None, covered_branches: Some(14), execs: 900_000, crashed: false },
            VariantResult { slot: 1, harness_id: "0002".into(), direction: Some("coverage-gap:x".into()), covered_branches: Some(17), execs: 500_000, crashed: false },
            VariantResult { slot: 2, harness_id: "0003".into(), direction: Some("deeper".into()), covered_branches: Some(30), execs: 10, crashed: true },
        ];
        let best = select_best(&results).expect("best");
        assert_eq!(best.harness_id, "0002", "崩溃的不能当精英");
        let mut r2 = results.clone();
        r2[0].covered_branches = Some(17);
        let best = select_best(&r2).expect("best");
        assert_eq!(best.harness_id, "0001", "同覆盖取 execs 更高者");
    }

    // ---- Blocker 驱动的 guidance 输入 ----

    fn failed_campaign() -> CampaignResult {
        CampaignResult {
            id: "0002".to_string(),
            state: CampaignState::Aborted,
            execs: 2,
            coverage: None,
            features: None,
            corpus_files: 0,
            crashes: Vec::new(),
            panic_at: Some("/src/array_string.rs:374:21".to_string()),
            class: None,
            plateau: None,
            gate_reason: Some("早期崩溃: index out of bounds".to_string()),
            stop_reason: None,
            valid_slices: 0,
        }
    }

    #[test]
    fn blocker_extraction_from_failed_variant_carries_concrete_reason() {
        let variant = BlockedVariant::from_campaign(&failed_campaign()).expect("非 Measured");
        assert_eq!(variant.state, "aborted");
        let blocker = blocker_for_failed_variant(&variant, 3);
        assert_eq!(blocker.kind, BlockerKind::HarnessRejected);
        assert_eq!(blocker.state, BlockerState::HarnessRelated);
        assert!(
            blocker.detail.contains("index out of bounds"),
            "必须带具体原因原文: {blocker:?}"
        );
        assert!(blocker.evidence.iter().any(|e| e.contains("panic_at=")));
        assert_eq!(blocker.last_attempt_round, 3);
        assert_eq!(blocker.target, "harness_0002");
    }

    #[test]
    fn blocked_variant_ignores_measured_campaign() {
        let mut measured = failed_campaign();
        measured.state = CampaignState::Measured;
        assert!(BlockedVariant::from_campaign(&measured).is_none());
    }

    #[test]
    fn blocker_per_uncovered_api_uses_branch_and_file_evidence() {
        let mut a = api("BufReader", "fill_buf");
        a.branches_total = 4;
        a.branches_covered = 1;
        a.branch_sites = vec!["src/io.rs:10:2".to_string()];
        let b = blocker_for_uncovered_api(&a, 2);
        assert_eq!(b.target, a.key());
        assert_eq!(b.kind, BlockerKind::Unreached);
        assert_eq!(b.state, BlockerState::HarnessRelated);
        assert!(b.detail.contains("3/4"), "{}", b.detail);
        assert!(b.detail.contains("src/fill_buf.rs"), "{}", b.detail);
        assert!(b.evidence.iter().any(|e| e.contains("src/io.rs:10:2")));
        assert_eq!(b.id, format!("{}#r2", a.key()));
    }

    #[test]
    fn covered_api_is_not_an_open_blocker() {
        let mut covered = api("BufReader", "capacity");
        covered.uncovered = false;
        covered.branches_total = 3;
        covered.branches_covered = 3;
        let events = GuidanceEvidence {
            round: 1,
            uncovered: vec![covered],
            failures: Vec::new(),
            corpus_present: true,
        };
        assert!(build_blockers(&events).is_empty(), "已覆盖 API 不该进 guidance");
    }

    #[test]
    fn blockers_dedupe_by_api_and_kind_then_cap_at_fifty() {
        // 同一个 API 的同类 blocker 重复 3 次 -> 合并成 1 个，证据/尝试次数累加。
        let a = api("BufReader", "fill_buf");
        let events = GuidanceEvidence {
            round: 5,
            uncovered: vec![a.clone(), a.clone(), a.clone()],
            failures: Vec::new(),
            corpus_present: true,
        };
        let blockers = build_blockers(&events);
        assert_eq!(blockers.len(), 1, "{blockers:?}");
        assert_eq!(blockers[0].attempts, 3);
        assert!(blockers[0].evidence.len() <= MAX_BLOCKER_EVIDENCE);

        // 60 个不同 API -> 封顶 50。
        let many: Vec<ApiId> = (0..60)
            .map(|i| api("Owner", &format!("method_{i}")))
            .collect();
        let events = GuidanceEvidence {
            round: 1,
            uncovered: many,
            failures: Vec::new(),
            corpus_present: true,
        };
        let blockers = build_blockers(&events);
        assert_eq!(blockers.len(), MAX_OPEN_BLOCKERS, "open blocker 必须封顶");
    }

    #[test]
    fn missing_corpus_is_an_entry_blocker() {
        let events = GuidanceEvidence {
            round: 2,
            uncovered: Vec::new(),
            failures: Vec::new(),
            corpus_present: false,
        };
        let blockers = build_blockers(&events);
        assert_eq!(blockers.len(), 1);
        assert_eq!(blockers[0].kind, BlockerKind::EntryNotSynthesized);
        assert!(blockers[0].detail.contains("corpus"));
    }

    #[test]
    fn blocker_prompt_states_why_and_contains_reason() {
        let variant = BlockedVariant::compile_failed("0003", "error[E0308]: mismatched types");
        let a = api("BufReader", "fill_buf");
        let events = GuidanceEvidence {
            round: 1,
            uncovered: vec![a],
            failures: vec![variant],
            corpus_present: true,
        };
        let text = render_blocker_prompt(&build_blockers(&events));
        assert!(text.contains("上一轮为什么没打到"), "{text}");
        assert!(text.contains("E0308"), "必须带编译错误原文: {text}");
        assert!(text.contains("harness-rejected"), "{text}");
        assert!(text.contains("第 2/3 节"), "必须指导模型写进 2/3 节: {text}");
    }

    #[test]
    fn empty_blocker_prompt_degrades_honestly() {
        let text = render_blocker_prompt(&[]);
        assert!(text.contains("上一轮为什么没打到"), "{text}");
        assert!(text.contains("降级"), "空 blocker 必须显式降级: {text}");
        assert!(text.contains("不要凭空编造原因"), "{text}");
    }

    #[test]
    fn blocked_api_pool_only_keeps_live_api_targets() {
        let a = api("BufReader", "fill_buf");
        // 已覆盖的 API 不产出 blocker，因此不能进 blocker 优先池。
        let mut other = api("BufWriter", "flush");
        other.uncovered = false;
        other.branches_total = 2;
        other.branches_covered = 2;
        let events = GuidanceEvidence {
            round: 1,
            uncovered: vec![a.clone(), other.clone()],
            failures: vec![BlockedVariant::compile_failed("0009", "E0308")],
            corpus_present: true,
        };
        let blockers = build_blockers(&events);
        let pool = blocked_api_pool(&blockers, &[a.clone(), other.clone()]);
        assert_eq!(pool.len(), 1, "{pool:?}");
        assert_eq!(pool[0].key(), a.key());
    }
    fn spec_with(owner: &str, method: &str) -> DirectionSpec {
        let mut api = ApiId::new("src", owner, method, "src/lib.rs", true);
        api.branches_total = 2;
        DirectionSpec::new(
            Direction::CoverageGap {
                api: api.key(),
            },
            vec![api],
            Vec::new(),
        )
    }

    #[test]
    fn witness_accepts_alias_qualified_ufcs_and_inferred_receivers() {
        let owner = "smallvec::SmallVec";
        let variant = r#"
type SV4 = smallvec::SmallVec<u8, 4>;
fn h() {
    let a = SV4::from(&[1u8][..]);
    let b = <SV4 as From<&[u8]>>::from(&[2u8][..]);
    let mut g = SV4::new();
    g.push_mut(3);
    let d = <SV4>::from(&[4u8][..]);
    let _ = (a, b, d);
}
"#;
        let from_gate = witness_gate("", variant, &spec_with(owner, "from"));
        assert_eq!(from_gate.summary(), "targets=1/1 anti=0 diff=true", "{}", from_gate.summary());
        let push_gate = witness_gate("", variant, &spec_with(owner, "push_mut"));
        assert_eq!(push_gate.summary(), "targets=1/1 anti=0 diff=true", "{}", push_gate.summary());
    }

    #[test]
    fn witness_still_rejects_missing_calls() {
        let owner = "smallvec::SmallVec";
        let variant = "fn h() { let _ = 1; }";
        let gate = witness_gate("", variant, &spec_with(owner, "try_grow"));
        assert!(gate.summary().starts_with("targets=0/1"), "{}", gate.summary());
    }

}

/// 字符 5-gram 的 Jaccard 相似度（0.0–1.0）。
///
/// 用于 Phase 0 审计：度量本轮 guidance 与上一轮的字面重合。
/// 只看可打印字符并折叠空白，避免格式差异掩盖内容重复。
pub fn text_ngram_similarity(a: &str, b: &str) -> f64 {
    fn grams(s: &str) -> std::collections::BTreeSet<Vec<char>> {
        let chars: Vec<char> = s
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect();
        let mut out = std::collections::BTreeSet::new();
        if chars.len() < 5 {
            out.insert(chars);
            return out;
        }
        for w in chars.windows(5) {
            out.insert(w.to_vec());
        }
        out
    }
    let ga = grams(a);
    let gb = grams(b);
    if ga.is_empty() && gb.is_empty() {
        return 1.0;
    }
    let inter = ga.intersection(&gb).count() as f64;
    let union = ga.union(&gb).count() as f64;
    if union == 0.0 {
        0.0
    } else {
        inter / union
    }
}

/// 本轮每份 guidance 与上一轮所有 guidance 的最大相似度（取全体的最大值）。
pub fn max_guidance_similarity(current: &[String], previous: &[String]) -> f64 {
    let mut max = 0.0f64;
    for cur in current {
        for prev in previous {
            let s = text_ngram_similarity(cur, prev);
            if s > max {
                max = s;
            }
        }
    }
    max
}

#[cfg(test)]
mod redundant_tests {
    use super::*;
    use std::collections::BTreeSet;

    fn s(items: &[&str]) -> BTreeSet<String> {
        items.iter().map(|x| x.to_string()).collect()
    }

    #[test]
    fn variants_adding_same_apis_are_redundant() {
        let parent = s(&["WebPMuxCreate", "WebPMuxAssemble"]);
        let v = vec![
            ("0001".to_string(), s(&["WebPMuxCreate", "WebPMuxAssemble", "WebPDemuxInternal"])),
            ("0002".to_string(), s(&["WebPMuxCreate", "WebPMuxAssemble", "WebPDemuxInternal"])),
        ];
        let r = redundant_variants(&parent, &v, 0.8);
        assert_eq!(r.len(), 1, "两个变体加同一组 API → 第二个冗余：{r:?}");
        assert_eq!(r[0].drop, "0002");
        assert_eq!(r[0].keep, "0001");
    }

    /// 关键：两个变体整体上跟母体都很像（0.9+），但**加的东西不同** → 都保留。
    #[test]
    fn variants_adding_different_apis_are_kept_even_if_close_to_parent() {
        let parent = s(&["a", "b", "c", "d", "e", "f", "g", "h", "i", "j"]);
        let v = vec![
            ("0001".to_string(), s(&["a", "b", "c", "d", "e", "f", "g", "h", "i", "j", "k"])),
            ("0002".to_string(), s(&["a", "b", "c", "d", "e", "f", "g", "h", "i", "j", "z"])),
        ];
        let r = redundant_variants(&parent, &v, 0.8);
        assert!(r.is_empty(), "增量不同就不算冗余：{r:?}");
    }

    #[test]
    fn variant_without_new_api_is_dropped() {
        let parent = s(&["a", "b"]);
        let v = vec![("0001".to_string(), s(&["a", "b"]))];
        let r = redundant_variants(&parent, &v, 0.8);
        assert_eq!(r.len(), 1);
        assert_eq!(r[0].keep, "<parent>");
    }

    #[test]
    fn threshold_is_respected() {
        let parent = s(&[]);
        let v = vec![
            ("a".to_string(), s(&["x", "y", "z", "w"])),
            ("b".to_string(), s(&["x", "y", "z", "q"])), // 与 a 的 delta 相似度 3/5=0.6
        ];
        assert!(redundant_variants(&parent, &v, 0.8).is_empty(), "0.6 < 0.8 不该拦");
        assert_eq!(redundant_variants(&parent, &v, 0.5).len(), 1, "0.6 > 0.5 应拦");
    }
}

#[cfg(test)]
mod similarity_tests {
    use super::*;

    #[test]
    fn identical_texts_are_one() {
        assert!((text_ngram_similarity("abcde abcde", "abcdeabcde") - 1.0).abs() < 1e-9);
    }

    #[test]
    fn disjoint_texts_are_zero() {
        assert_eq!(text_ngram_similarity("abcde", "vwxyz"), 0.0);
    }

    #[test]
    fn max_over_pairs() {
        let cur = vec!["hello world guidance".to_string()];
        let prev = vec!["completely different".to_string(), "hello world guidance".to_string()];
        assert!((max_guidance_similarity(&cur, &prev) - 1.0).abs() < 1e-9);
        assert_eq!(max_guidance_similarity(&cur, &[]), 0.0);
    }

    #[test]
    fn copyright_holder_parses_common_forms() {
        assert_eq!(
            copyright_holder("Copyright (C) 2002-2024 Fabrice Bellard").as_deref(),
            Some("Fabrice Bellard")
        );
        assert_eq!(
            copyright_holder(" * Copyright 2020 Jean Le Feuvre").as_deref(),
            Some("Jean Le Feuvre")
        );
        assert_eq!(copyright_holder("no copyright here"), None);
    }
}

/// 2026-11-25 专家复核 B1 的回归：非精英槽的指令不能提"保留精英"。
#[cfg(test)]
mod scratch_instruction_tests {
    use super::*;

    #[test]
    fn scratch_instruction_never_mentions_preserving_the_elite() {
        let spec = DirectionSpec::new(
            Direction::CoverageGap {
                api: "f".to_string(),
            },
            vec![ApiId::new("io", "T", "f", "src/x.c", true)],
            vec![],
        );
        let text = spec.patch_instruction_scratch_with(|_| true);
        assert!(text.contains("从零写"), "{text}");
        assert!(!text.contains("保留精英"), "非精英槽不能承诺保留精英：{text}");
        assert!(text.contains('f'), "目标 API 必须在正文里：{text}");
    }

    /// 反之，继承精英的那条路径必须继续承诺"保留其它操作"（两种口径不能互换）。
    #[test]
    fn elite_instruction_keeps_the_preserve_wording() {
        let spec = DirectionSpec::new(
            Direction::CoverageGap {
                api: "f".to_string(),
            },
            vec![ApiId::new("io", "T", "f", "src/x.c", true)],
            vec![],
        );
        let text = spec.patch_instruction_with(|_| true);
        assert!(text.contains("保留精英"), "{text}");
    }
}
