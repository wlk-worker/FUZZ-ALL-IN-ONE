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

use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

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
    if qualified_call(src, &marker, method) {
        return true;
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
    out.push_str("- 统一输入协议：`Unstructured`；每一步用 `next_op` 取操作码，禁止手写随机数。\n");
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
}
