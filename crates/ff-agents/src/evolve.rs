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
use ff_core::blocker::{Blocker, BlockerKind, BlockerState};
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
        if self.targets.is_empty() {
            return self.direction.patch_instruction();
        }
        let targets = self
            .targets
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
            format!("；禁止新增其它方向的目标（{list}）")
        };
        format!(
            "只针对目标 API 组 {targets} 补操作（blocker={blockers}）：保留精英的其它所有操作与常量，\
             新增的调用必须先满足前置条件（索引 clamp / 容量 guard / char boundary）{anti}",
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
}

fn direction_fingerprint(direction: &Direction, targets: &[ApiId]) -> String {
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
                 新增的调用必须先满足它的前置条件（索引 clamp / 容量 guard / char boundary）"
            ),
            Direction::FixCrashPath { anchor } => format!(
                "只修 `{anchor}` 这一处前置条件（不删任何操作、不 catch_unwind 整段），\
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
pub fn plan_variants(
    parent: &str,
    specs: Vec<DirectionSpec>,
    k: u32,
) -> (Vec<VariantSpec>, u32, String) {
    let k = k.max(1);
    if k == 1 {
        return (
            vec![VariantSpec {
                slot: 0,
                parent: parent.to_string(),
                direction: None,
            }],
            1,
            "K=1：只保留精英，不做补丁".to_string(),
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
        direction: None,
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
    /// 通过条件：每个 target 至少有一个真实调用点、没有新增其它方向的调用、且与精英有语义差异。
    pub fn passed(&self) -> bool {
        self.anti_hits == 0
            && self.semantic_diff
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

/// 确定性 guidance 渲染（A+B 的 B 段）。
///
/// 第 1 节必须**恰好**是本方向的 target 集合：调用方渲染后再用
/// `guidance_api_names` 反解做集合相等校验，任何增删都视为作弊。
pub fn render_guidance(spec: &DirectionSpec, harness_id: &str, seq: usize) -> String {
    let mut out = format!("# coverage guidance {harness_id} s{seq}\n\n## 目标 API 组\n");
    for t in &spec.targets {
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
    if spec.targets.is_empty() {
        out.push_str("- （本方向没有具体 API 目标）\n");
    }
    out.push_str("\n## 必需 helper\n");
    out.push_str("- 输入是任意字节：需要什么就从 `u` 里解码；`next_op` 只是可选的 3 字节 helper。\n");
    out.push_str("- 状态准备：构造对象后先做 0/1/2 次预置操作，再调用目标 API；失败路径用 `try_*`/空输入。\n");
    out.push_str("- 每个目标至少保留一条**成功路径**和一条**边界路径**，不要只测 panic。\n");
    out.push_str("\n## 期望参数值\n");
    out.push_str("- 容量/长度：0、1、2、cap-1、cap；越界索引先 clamp 到合法范围再调用。\n");
    out.push_str("- 字符串：按 char boundary 切分（`is_char_boundary`），混合 ASCII 与多字节字符。\n");
    out.push_str("- 每个目标固定两组参数：空/最小输入、满容量/最大输入；两组都必须被调用。\n");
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
        let (plans, k, reason) = plan_variants("0002", specs, 4);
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
        let (_plans, k, reason) = plan_variants("0002", specs, 4);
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
        let (_, k, reason) = plan_variants("0002", vec![empty], 4);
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
        let bad = "fn f() { let r = BufReader::new(); r.fill_buf(); BufWriter::flush(); }";
        let b = witness_gate(parent, bad, &s);
        assert_eq!(b.anti_hits, 1);
        assert!(!b.passed(), "{}", b.summary());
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
        let (_plans, k, reason) = plan_variants("elite", specs, 6);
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
        let text = render_guidance(&s, "0003", 1);
        let parsed = crate::session::guidance_api_names(&text);
        let want: BTreeSet<String> = s.targets.iter().map(|t| t.key()).collect();
        let got: BTreeSet<String> = parsed.into_iter().collect();
        assert_eq!(got, want, "{text}");
        assert!(crate::session::guidance_text_ok(&text), "{text}");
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
}
