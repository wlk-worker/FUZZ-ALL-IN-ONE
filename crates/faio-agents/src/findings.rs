//! finding 账本：**只有满足全部字段的发现才允许写进 `findings/`**。
//!
//! 为什么这么严：这套流程已经三次被"看起来像结论的陈旧/不完整证据"咬过
//! （run.json 的 0、panic 表 22 条、guidance 三轮 md5 相同）。finding 是最终产物，
//! 门槛只能更高——缺一个字段就不叫 finding，叫 near miss。
//!
//! 字段（15 项，缺一不可）：
//! crate / version / api / trigger_input(sha256+path) / expected_vs_actual /
//! repro_command / replays×3 / triage / oracle_type / cost_tokens / commit /
//! harness_sha256 / binary_sha256 / round_id / harness_id
//!
//! 被拒收的进 `near_misses/<id>/`，带 `missing_fields` 与原始 artifact——
//! 否则"0 findings"分不清是"没洞"还是"被拒收"。

use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

/// 最小化后的触发输入。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TriggerInput {
    pub path: PathBuf,
    pub sha256: String,
    pub bytes: u64,
}

/// 一次重放。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FindingReplay {
    pub exit_code: i32,
    pub stack_top: String,
}

/// findings 的**词表**。headline 只数 confirmed*；candidate 单列，不计入。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum FindingTriage {
    /// 真 crate：可复现 + 非文档化 panic。
    Confirmed,
    /// 注入靶子：地面真值已知，**必须和真 crate 分开计**。
    ConfirmedInjected,
    /// 发布版可达的确定性 panic（DoS）。
    ///
    /// 判据（见 findings_cmd 的晋升块）：triage 判 `Candidate`（库帧、文档没承诺
    /// `# Panics`）+ 3/3 重放 + 锚点在 crate 源文件 + 不是算术溢出（那是 opt-in 的
    /// `panic-arithmetic`）。它和 `Confirmed` 分开计，因为「暴露面」和「是否已知」
    /// 仍要人工核。
    ConfirmedDos,
    /// **待人工核查**：可复现 + 崩溃帧在库内，但证据类型不足以判"真"。
    ///
    /// 2026-11-19 评审引入。存在的理由是一条硬约束：
    /// **可以接受误报，不能接受误伤（真的被丢掉）。**
    ///
    /// 它承接的文件类型：
    /// - `SEGV on unknown address`（ASan 说不出类型 —— 远距离越界恰恰没类型）
    /// - 库内 assert/abort（可能是真不变量被破，也可能是调用方违约）
    /// - leak 且分配帧在库内（可能是库在错误路径泄漏）
    /// - 锚点解析失败（选到了 glibc 帧，不能因此判死）
    ///
    /// 与 `Candidate` 的区别：Candidate 是"证据不足"，
    /// NeedsManualTriage 是"证据充分到必须有人看，但机械判据不敢认"。
    /// **两者都不计入 headline，但都必须在报表里逐条列出。**
    NeedsManualTriage,
    /// **harness 契约违约**（2026-11-26）：崩溃可复现，但触发前提是 harness 没按库的
    /// 使用契约（缺 init/callbacks、手搓全局、对象生命周期错位）。它不是库漏洞，
    /// 但 evidence/artifact/repro 全部保留，单独一档呈现（降档不删除）。
    HarnessContract,
    /// 可复现但无法定性（例如无 panic 行）。不计入 headline。
    Candidate,
}

/// 是否应把这条 finding 降为 `HarnessContract`（纯函数，可单测）。
///
/// 2026-11-26 复核：这是本批改动的核心卖点（"harness 违约不进漏洞账本"），
/// 但晋升分支原本没有任何测试。把判定抽出来，让"删掉降档"必然变红。
pub fn contract_downgrade(
    injected: bool,
    faked_state: bool,
    artifact_or_skip_claim: bool,
    attribution_harness_violation: bool,
) -> bool {
    // 注入靶子是地面真值实验，不受契约降档影响。
    !injected && (faked_state || artifact_or_skip_claim || attribution_harness_violation)
}

/// 从崩溃文本判「证据种类」（纯函数，可单测）。
///
/// **类型擦除修正**（2026-11-26 复核）：旧实现只要文本里出现 `AddressSanitizer`
/// 就写 `sanitizer`，把 `FaultClass::is_hard_evidence()` 已经判对的
/// 「未知类型内存错误（`SEGV on unknown address`）」又抬回硬证据——vim r1 的
/// 3 条契约崩溃就是这样被写成 `confirmed` 的。现在：
/// - 说得出类型 → `sanitizer`（进硬证据白名单）；
/// - ASan 报告但说不出类型 / 只是 leak → `sanitizer-untyped`（不进白名单）；
/// - 库断言/致命错误 → `contract-assert`（多半是调用方违约）；
/// - 其余 → `signal`。
pub fn base_evidence_kind(panic_line: &str) -> &'static str {
    let is_assert = panic_line.contains("Assertion")
        || panic_line.contains("__assert_fail")
        // 库自己的 fatal 处理器（2026-11-23 某 C 多媒体库实测）：
        // `Fatal error <expr> file <path> line <n>, exiting`
        // 这类是**契约违约/加固拦截**，不是内存破坏 → 归 contract-assert。
        || panic_line.contains("Fatal error")
        || panic_line.contains("assertion failed");
    if is_assert {
        return "contract-assert";
    }
    let sanitizer = panic_line.contains("AddressSanitizer")
        || panic_line.contains("LeakSanitizer")
        || panic_line.contains("MemorySanitizer");
    if !sanitizer {
        // **裸信号单独一档**（2026-11-28）：无 ASan 文本 = 拿不到类型化四要素，
        // 默认只到 candidate。SIGSEGV/SIGABRT 与其它信号分开，便于统计与取证。
        // 注意：这类崩溃**可能是环境敏感**（实测同一输入仅改 ASAN_OPTIONS 就 exit 0），
        // 所以落盘前必须过 3/3 重放 + 环境稳定性，不能直接进账本。
        let segv = panic_line.contains("SIGSEGV")
            || panic_line.contains("Segmentation fault")
            || panic_line.contains("SIGABRT")
            || panic_line.contains("Aborted");
        return if segv { "signal-segv" } else { "signal" };
    }
    let typed_mem = matches!(
        faio_core::crash::MemoryFault::parse(panic_line),
        Some(m)
            if !matches!(
                m,
                faio_core::crash::MemoryFault::Unknown
                    | faio_core::crash::MemoryFault::MemoryLeak
            )
    );
    if typed_mem {
        "sanitizer"
    } else {
        "sanitizer-untyped"
    }
}

/// 硬证据白名单：只有这些 evidence_kind 允许把 candidate 晋升成 confirmed。
///
/// - `sanitizer`：ASan 内存错误的硬证据（double-free / UAF / buffer-overflow）；
/// - `oracle-assert`：语义 oracle 断言失败（值/不变量被破坏）。
///
/// **`contract-panic` 不在白名单**：库帧里的无文档 panic 也可能只是调用方违反
/// 前置条件（如 `Vec::insert` 越界 assert）。它保留为 candidate 证据，不直接进
/// headline；要晋升必须由人工对照 upstream advisory 确认。
///
/// 其余（`panic`、`contract-panic`、空字符串等）只能留在 candidate。
pub const HARD_EVIDENCE_KINDS: [&str; 2] = ["sanitizer", "oracle-assert"];

/// 算术溢出证据：`attempt to multiply/add/... with overflow`。
///
/// 它**不是** sanitizer：panic 由 overflow-checks 触发（cargo-fuzz 的构建默认带
/// debug-assertions，实测 `attempt to multiply with overflow` 稳定复现）。
/// 默认不计入硬证据；`FAIO_CONFIRM_ARITHMETIC=1` 时才计入——"算术溢出算不算漏洞"
/// 是产品口径选择（对标 UBSan 的 integer-overflow），不能由代码替用户决定。
pub const ARITHMETIC_EVIDENCE_KIND: &str = "panic-arithmetic";

/// UB 前置条件违反证据：`unsafe precondition(s) violated: ...`。
///
/// 这是 rustc 的 UB 运行时检查（`-Zub-checks`），覆盖 `get_unchecked` 越界、
/// `unreachable_unchecked`、空指针解引用、未对齐读写、`transmute` 出无效值等。
///
/// 为什么它和算术溢出不同、默认就算硬证据：
/// - 算术溢出在 release 下是**有定义的回绕**，所以「会不会崩」取决于构建口径；
/// - UB 在 release 下**仍然是 UB**，只是 `-Zub-checks` 不在 release 构建里注入检查。
///   这和 ASan 的关系一样：ASan 只在 ASan 构建里报，但 UAF 是真的。
///
/// 为什么不需要额外构造成本：cargo-fuzz 强制 `-Cdebug-assertions`，而 `-Zub-checks`
/// 跟随它 → 这个检查**已经在每次 fuzz 构建里生效**（Rust 专家实测：
/// `get_unchecked` 越界 / `unreachable_unchecked` / 空指针 / 未对齐都 panic）。
pub const UB_PRECONDITION_KIND: &str = "ub-precondition";

/// 重放输出里是否是 rustc 的 UB 前置条件检查报告。
pub fn is_ub_precondition_panic(text: &str) -> bool {
    text.contains("unsafe precondition(s) violated")
}

/// `evidence_kind` 是否属于硬证据（不含算术溢出，保持历史语义）。
pub fn is_hard_evidence(kind: &str) -> bool {
    HARD_EVIDENCE_KINDS.contains(&kind.trim())
}

/// 带口径开关的硬证据判定：`allow_arithmetic=false` 时与 [`is_hard_evidence`] 相同。
pub fn is_hard_evidence_with(kind: &str, allow_arithmetic: bool) -> bool {
    is_hard_evidence(kind)
        // UB 不需要 opt-in：检查器已经随 debug-assertions 默认开启（见常量注释）。
        || kind.trim() == UB_PRECONDITION_KIND
        || (allow_arithmetic && kind.trim() == ARITHMETIC_EVIDENCE_KIND)
}

/// 重放输出里是否是 overflow-checks 触发的算术溢出 panic。
pub fn is_arithmetic_overflow_panic(text: &str) -> bool {
    const PATTERNS: [&str; 8] = [
        "attempt to multiply with overflow",
        "attempt to add with overflow",
        "attempt to subtract with overflow",
        "attempt to negate with overflow",
        "attempt to divide with overflow",
        "attempt to calculate the remainder with overflow",
        "attempt to shift left with overflow",
        "attempt to shift right with overflow",
    ];
    let lowered = text.to_lowercase();
    PATTERNS.iter().any(|p| lowered.contains(p))
}

impl FindingTriage {
    pub fn label(self) -> &'static str {
        match self {
            FindingTriage::Confirmed => "confirmed",
            FindingTriage::ConfirmedInjected => "confirmed-injected",
            FindingTriage::ConfirmedDos => "confirmed-dos",
            FindingTriage::NeedsManualTriage => "needs-triage",
            FindingTriage::HarnessContract => "harness-contract",
            FindingTriage::Candidate => "candidate",
        }
    }

    pub fn counted(self) -> bool {
        matches!(
            self,
            FindingTriage::Confirmed
                | FindingTriage::ConfirmedInjected
                | FindingTriage::ConfirmedDos
        )
    }

    /// 是否 `confirmed` 家族（headline 的一行）。`Candidate` 不是。
    pub fn is_confirmed(self) -> bool {
        self.counted()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    pub crate_name: String,
    pub crate_version: String,
    /// 崩在哪（实现位置所属函数，如 `ArrayVecImpl::truncate`）。
    pub api_impl: String,
    /// 用户调什么（公开 API，如 `ArrayVec::truncate`）。
    /// **解析不出来就是 null**——不许填一个形状正确的假值（`truncate::truncate` 那种）。
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub api_public: Option<String>,
    pub trigger_input: TriggerInput,
    pub expected_vs_actual: String,
    pub repro_command: String,
    pub replays: Vec<FindingReplay>,
    pub triage: FindingTriage,
    pub oracle_type: String,
    /// Phase 3：证据种类（sanitizer / oracle-assert / contract-panic / panic），对外单列。
    #[serde(default)]
    pub evidence_kind: String,
    /// UBSan 子类别（`enum-load` 等）。非空 = **确定性 UB 但不是内存安全缺陷**，
    /// 报告必须单列，不能混进"已确认的内存安全缺陷"（2026-11-21 实测）。
    #[serde(default)]
    pub ub_kind: String,
    pub cost_tokens: Option<u64>,
    pub commit: String,
    pub harness_sha256: String,
    pub binary_sha256: String,
    pub round_id: String,
    pub harness_id: String,
    /// 因 harness 契约未通过而降档为 `HarnessContract` 时写明原因；正常条目为 null。
    /// （2026-11-26：让"降档"可反查，而不是只看到 tier 变了。）
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub downgraded_by_contract: Option<String>,
}

impl Finding {
    /// 把一次 triage 结论转成账本记录。
    ///
    /// 返回 `None`：说明这次崩溃不该入账（harness 自身缺陷 / flaky / 无证据）。
    #[allow(clippy::too_many_arguments)]
    pub fn from_triage(
        round_root: &Path,
        crate_name: &str,
        crate_version: &str,
        commit: &str,
        triage: &crate::triage::Triage,
        evidence: &crate::triage::CrashEvidence,
    ) -> Option<Finding> {
        // 只有 **harness 自身缺陷** 才不入账（那不是目标库的问题）。
        // 其余一律入账：「宁可错杀，不放过」——Flaky/Unclassified 也先记下来，
        // 用 evidence_kind 标出置信度，由人工复核（2026-11-18 用户口径）。
        if matches!(triage.verdict, crate::triage::Verdict::HarnessError) {
            return None;
        }
        let artifact = &evidence.artifact;
        let sha = sha256_file(artifact).unwrap_or_default();
        let bytes = std::fs::metadata(artifact).map(|m| m.len()).unwrap_or(0);
        if sha.is_empty() || bytes == 0 {
            return None;
        }
        let repro = triage.repro_command.clone().unwrap_or_else(|| {
            format!("'{}' '{}'", evidence.binary.display(), artifact.display())
        });
        let replays: Vec<FindingReplay> = evidence
            .replays
            .iter()
            .map(|r| FindingReplay {
                exit_code: r.exit_code,
                stack_top: r.stack_top.clone().unwrap_or_default(),
            })
            .collect();
        let panic_line = evidence
            .replays
            .iter()
            .find_map(|r| r.stack_top.clone())
            .unwrap_or_default();
        // 证据种类 = 「是哪类证据」+「置信度」，让人工一眼看出该不该细看。
        // 库断言（`Assertion ... failed`）单独标 contract-assert：
        // 它多半是**调用方违约**（传了非法参数），不是库的内存安全缺陷；
        // 不在 HARD_EVIDENCE_KINDS 里 → 不会被升成"确定"（评审口径）。
        let base_kind = base_evidence_kind(&panic_line);
        let ub_kind = triage.ub_kind.clone();
        let evidence_kind = match triage.verdict {
            crate::triage::Verdict::Flaky => format!("{base_kind}-flaky"),
            crate::triage::Verdict::Unclassified => format!("{base_kind}-unclassified"),
            _ => base_kind.to_string(),
        };
        Some(Finding {
            crate_name: crate_name.to_string(),
            crate_version: crate_version.to_string(),
            // 锚点就是"崩在哪"：修好之后它是 `文件:行`。
            api_impl: triage.anchor.clone(),
            api_public: None,
            trigger_input: TriggerInput {
                path: artifact.to_path_buf(),
                sha256: sha,
                bytes,
            },
            expected_vs_actual: format!(
                "expected: 进程正常退出且无 sanitizer 报告；actual: {}",
                truncate_line(&panic_line, 160)
            ),
            repro_command: repro,
            replays,
            triage: if evidence_kind == "leak-harness" {
                FindingTriage::HarnessContract
            } else {
                FindingTriage::Candidate
            },
            // 账本要求非空：ASan 记为 asan，其余记 panic（不是"没有 oracle"）。
            oracle_type: if evidence_kind == "sanitizer" {
                "asan".to_string()
            } else {
                "panic".to_string()
            },
            evidence_kind: evidence_kind.to_string(),
            ub_kind,
            // 账本要求有值；campaign 侧暂无精确归属，记 0（未知而不是伪造）。
            cost_tokens: Some(0),
            commit: commit.to_string(),
            harness_sha256: evidence
                .harness_src
                .as_ref()
                .and_then(|p| sha256_file(p))
                .unwrap_or_default(),
            binary_sha256: sha256_file(&evidence.binary).unwrap_or_default(),
            round_id: round_root
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_default(),
            harness_id: evidence.harness_id.clone(),
            downgraded_by_contract: None,
        })
    }
}

fn truncate_line(s: &str, max: usize) -> String {
    let s = s.trim();
    if s.chars().count() <= max {
        return s.to_string();
    }
    s.chars().take(max).collect::<String>() + "…"
}

impl Finding {
    /// 返回缺失字段名；空表示可以进 findings/。
    pub fn missing_fields(&self) -> Vec<&'static str> {
        let mut missing = Vec::new();
        let blank = |s: &str| s.trim().is_empty();
        if blank(&self.crate_name) {
            missing.push("crate_name");
        }
        if blank(&self.crate_version) {
            missing.push("crate_version");
        }
        if blank(&self.api_impl) {
            missing.push("api_impl");
        }
        // api_public 允许为 None（解析失败写 null），不因此拒收 finding

        if !self.trigger_input.path.is_file() {
            missing.push("trigger_input.path");
        }
        if blank(&self.trigger_input.sha256) {
            missing.push("trigger_input.sha256");
        }
        if blank(&self.expected_vs_actual) {
            missing.push("expected_vs_actual");
        }
        if blank(&self.repro_command) {
            missing.push("repro_command");
        }
        // cost 类 finding（资源/复杂度 DoS）：崩溃类要求 3/3 重放，
        // 但"超阈值"类缺陷重放 3 次成立的是"超过阈值"，不是"字节一致的崩溃"。
        // 所以只要求 1 次确定性重放（AppSec：不拆这条，缺口 6 永远进不了账本）。
        let is_cost = self.evidence_kind.starts_with("cost-");
        if is_cost {
            if self.replays.is_empty() {
                missing.push("replays(>=1)");
            } else if self.replays.iter().all(|r| r.exit_code == 0) {
                missing.push("replays.cost(no-signal)");
            }
        } else if self.replays.len() != 3 {
            missing.push("replays(3)");
        } else {
            // 三次重放必须都崩、且栈顶一致（否则不是确定性 finding）
            if self.replays.iter().any(|r| r.exit_code == 0) {
                missing.push("replays.deterministic(exit)");
            }
            let tops: std::collections::BTreeSet<&str> = self
                .replays
                .iter()
                .map(|r| r.stack_top.trim())
                .filter(|s| !s.is_empty() && !s.starts_with("<no-stack"))
                .collect();
            if tops.len() > 1 {
                missing.push("replays.deterministic(stack)");
            }
            // 三次都崩却**一个栈顶都没抽到**：`<no-stack>` 彼此相等是假一致。
            // 2026-11-14 实测：LSan 的行不被识别 → 三个 None 归一成 `<no-stack>` →
            // 「栈顶一致」无效通过，一个不确定的泄漏被当成确定性崩溃。
            if tops.is_empty() {
                missing.push("replays.stack_top(empty)");
            }
        }
        if blank(&self.oracle_type) {
            missing.push("oracle_type");
        }
        if blank(&self.commit) || self.commit == "unknown" {
            missing.push("commit");
        }
        // D21：None = 未知（没有轮报告），必须进 near_misses；Some(0) = 真无 LLM，合法
        if self.cost_tokens.is_none() {
            missing.push("cost_tokens");
        }
        // D6：真 crate 的 confirmed 不能拿 harness 内部路径当 API
        if self.triage == FindingTriage::Confirmed
            && (self.api_impl.contains("fuzz_targets")
                || self.api_impl.contains("harness_")
                || self.api_impl.contains('!')
                || self.api_impl.contains("_mirrored")
                || self.api_impl.is_empty())
        {
            missing.push("api_impl(crate-api)");
        }
        if self.triage == FindingTriage::Confirmed
            && (self.crate_version == "unknown" || self.crate_version.is_empty())
        {
            missing.push("crate_version");
        }
        if blank(&self.harness_sha256) {
            missing.push("harness_sha256");
        }
        if blank(&self.binary_sha256) {
            missing.push("binary_sha256");
        }
        if blank(&self.round_id) {
            missing.push("round_id");
        }
        if blank(&self.harness_id) {
            missing.push("harness_id");
        }
        missing
    }

    /// 账本主键。
    ///
    /// **必须带证据种类与锚点**（2026-11-22 评审）：原来是 `{round}-{harness}`，
    /// 同一个 harness 在同一轮里的**第二条发现会覆盖第一条**（落盘是 `<id>.json`）。
    /// 只要 UBSan 不再 abort，一个 harness 同轮出现多个点位就是常态，
    /// 覆盖式丢发现会立刻变成规模问题。
    ///
    /// 锚点里含 `/` `:`，压平成文件名安全字符；保留 `.` `-` 以便肉眼可读。
    pub fn id(&self) -> String {
        let site: String = self
            .api_impl
            .chars()
            .map(|c| {
                if c.is_alphanumeric() || c == '.' || c == '-' {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        format!(
            "{}-{}-{}-{}",
            self.round_id, self.harness_id, self.evidence_kind, site
        )
    }
}

/// 被拒收的草稿。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NearMiss {
    pub id: String,
    pub missing_fields: Vec<String>,
    pub note: String,
    pub draft: Finding,
}

pub fn sha256(bytes: &[u8]) -> String {
    use sha2::Digest;
    let mut h = sha2::Sha256::new();
    h.update(bytes);
    let mut s = String::with_capacity(64);
    for b in h.finalize() {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

pub fn sha256_file(path: &Path) -> Option<String> {
    std::fs::read(path).ok().map(|b| sha256(&b))
}

#[derive(Debug)]
pub struct LedgerResult {
    pub accepted: Vec<String>,
    pub rejected: Vec<(String, Vec<String>)>,
}

/// 写入账本：完整的进 findings/，缺字段的进 near_misses/（带原始 artifact 拷贝）。
pub fn record(out: &Path, finding: Finding, raw_artifact: Option<&Path>) -> LedgerResult {
    let id = finding.id();
    let missing = finding.missing_fields();
    let mut res = LedgerResult {
        accepted: Vec::new(),
        rejected: Vec::new(),
    };

    if missing.is_empty() {
        let dir = out.join("findings");
        std::fs::create_dir_all(&dir).ok();
        let path = dir.join(format!("{id}.json"));
        if let Ok(text) = serde_json::to_string_pretty(&finding) {
            let _ = std::fs::write(&path, text);
            // 同 id 之前可能在 near_misses 里（例如 replays 归一化修好之前），接受时清掉
            let stale = out.join("near_misses").join(&id);
            if stale.is_dir() {
                let _ = std::fs::remove_dir_all(&stale);
            }
            res.accepted.push(id);
        }
    } else {
        // 幂等：同一 id 已经有一条合格记录时，这次字段不全的重建不许把它降级，
        // 也不许在 near_misses 里重复计数（历史 bug：同一 harness 既在 findings 里被
        // headline 数一次，又在 near_misses 里单列一次，accepted=0/rejected=1 同时出现）。
        let accepted = out.join("findings").join(format!("{id}.json"));
        if accepted.is_file() {
            let stale = out.join("near_misses").join(&id);
            if stale.is_dir() {
                let _ = std::fs::remove_dir_all(&stale);
            }
            return res;
        }
        let dir = out.join("near_misses").join(&id);
        std::fs::create_dir_all(&dir).ok();
        let miss: Vec<String> = missing.iter().map(|s| s.to_string()).collect();
        let near = NearMiss {
            id: id.clone(),
            missing_fields: miss.clone(),
            note: "字段不全：不进 findings 总数，只进 near_misses".to_string(),
            draft: finding,
        };
        if let Ok(text) = serde_json::to_string_pretty(&near) {
            let _ = std::fs::write(dir.join("draft.json"), text);
        }
        if let Some(raw) = raw_artifact {
            if let Some(name) = raw.file_name() {
                let _ = std::fs::copy(raw, dir.join(name));
            }
        }
        res.rejected.push((id, miss));
    }
    res
}

/// findings.md：headline 只数 confirmed；unclassified / near_misses 单列。
pub fn render_index(out: &Path, unclassified: usize, llm_error: usize) -> String {
    let findings = list_json(&out.join("findings"));
    let near = list_dirs(&out.join("near_misses"));
    let mut missing_total: std::collections::BTreeMap<String, usize> =
        std::collections::BTreeMap::new();
    for d in &near {
        if let Ok(text) = std::fs::read_to_string(d.join("draft.json")) {
            if let Ok(nm) = serde_json::from_str::<NearMiss>(&text) {
                for m in nm.missing_fields {
                    *missing_total.entry(m).or_insert(0) += 1;
                }
            }
        }
    }
    let missing_note: Vec<String> = missing_total
        .iter()
        .map(|(k, v)| format!("{k}×{v}"))
        .collect();

    let mut real = 0usize;
    let mut injected = 0usize;
    let mut dos = 0usize;
    let mut candidate = 0usize;
    // needs_triage：可复现 + 崩在库帧，但证据类型不足以判真。
    // **不计入 headline，但必须在报表里逐条列出**（L4 可见性）。
    let mut needs_triage = 0usize;
    // harness 契约违约：可复现但触发前提是 harness 用错库；单列，不计入 headline。
    let mut harness_contract = 0usize;
    // 漏洞计分（影子口径，**不接选举**）：把机械可判的类别聚合成一个可审计的量。
    let mut vuln_items: Vec<faio_core::vuln_account::VulnItem> = Vec::new();
    for p in &findings {
        if let Ok(text) = std::fs::read_to_string(p) {
            if let Ok(f) = serde_json::from_str::<Finding>(&text) {
                // 幂等：当前门槛不接受的条目不进 headline、也不出现在清单里
                if !f.missing_fields().is_empty() {
                    continue;
                }
                let triage_name = format!("{:?}", f.triage);
                if let Some(cat) = faio_core::vuln_account::classify(
                    &f.evidence_kind,
                    &triage_name,
                    &f.ub_kind,
                ) {
                    vuln_items.push(faio_core::vuln_account::VulnItem {
                        category: cat,
                        impact: faio_core::vuln_account::impact_for(cat),
                        dedup_key: faio_core::vuln_account::dedup_key_for(
                            &f.api_impl,
                            &f.evidence_kind,
                        ),
                        // 归因门（2026-11-30 评审 R-5）：只有**证据种类本身**能指向库侧
                        // 才计分；`downgraded_by_contract.is_none()` 只是“没被契约降档”，
                        // 覆盖不到“归因不明”，会把 score() 的归因归零规则旁路掉。
                        attributed_to_library: f.downgraded_by_contract.is_none()
                            && matches!(
                                f.evidence_kind.as_str(),
                                "sanitizer" | "oracle-assert" | "leak"
                                    | "ub-precondition" | "tsan-race"
                            ),
                    });
                }
                match f.triage {
                    FindingTriage::Confirmed => real += 1,
                    FindingTriage::ConfirmedInjected => injected += 1,
                    FindingTriage::ConfirmedDos => dos += 1,
                    FindingTriage::NeedsManualTriage => needs_triage += 1,
                    FindingTriage::HarnessContract => harness_contract += 1,
                    FindingTriage::Candidate => candidate += 1,
                }
            }
        }
    }
    let vuln_cfg = faio_core::vuln_account::VulnCfg::default();
    let vuln = faio_core::vuln_account::score(&vuln_items, &vuln_cfg);
    let vuln_total = vuln.total;
    let vuln_counted = vuln.counted;
    let mut s = format!(
        "findings_real={real}  findings_injected={injected}  findings_dos={dos}  needs_triage={needs_triage}  harness_contract={harness_contract}  candidate={candidate}  near_misses={}{}  unclassified={}  llm_error={}  vuln_score={vuln_total:.2}  vuln_items={vuln_counted}\n",
        near.len(),
        if missing_note.is_empty() {
            String::new()
        } else {
            format!(" (missing: {})", missing_note.join(", "))
        },
        unclassified,
        llm_error
    );
    s.push_str(
        "\n> headline 只数 confirmed（真 crate）与 confirmed-injected（注入靶子，单列）；\n\
         > candidate / unclassified / near_misses 都不计入。\n\n",
    );
    if findings.is_empty() {
        s.push_str("- （没有 confirmed finding）\n");
    } else {
        for f in &findings {
            let parsed = std::fs::read_to_string(f)
                .ok()
                .and_then(|t| serde_json::from_str::<Finding>(&t).ok());
            let Some(x) = parsed else { continue };
            if !x.missing_fields().is_empty() {
                continue; // 被当前门槛拒收的条目不投影进清单
            }
            s.push_str(&format!("- `{}` [{}]\n", f.display(), x.triage.label()));
        }
    }
    s
}

fn list_json(dir: &Path) -> Vec<PathBuf> {
    let mut v = Vec::new();
    if let Ok(it) = std::fs::read_dir(dir) {
        for e in it.flatten() {
            let p = e.path();
            if p.extension().map(|x| x == "json").unwrap_or(false) {
                v.push(p);
            }
        }
    }
    v.sort();
    v
}

fn list_dirs(dir: &Path) -> Vec<PathBuf> {
    let mut v = Vec::new();
    if let Ok(it) = std::fs::read_dir(dir) {
        for e in it.flatten() {
            if e.path().is_dir() {
                v.push(e.path());
            }
        }
    }
    v.sort();
    v
}

#[cfg(test)]
mod from_triage_tests {
    /// 资源/成本类 finding：只要求 1 次确定性重放，不要求 3/3 崩溃。
    #[test]
    fn cost_finding_accepts_single_replay() {
        let dir = std::env::temp_dir().join(format!("ff_cost_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::create_dir_all(&dir);
        let input = dir.join("artifact");
        std::fs::write(&input, b"x").unwrap();
        let mut f = Finding::from_triage(&dir, "hb", "1", "s", &triage(Verdict::Candidate), &fixture(&dir))
            .expect("fixture 应能产出 finding");
        f.evidence_kind = "cost-timeout".to_string();
        f.trigger_input.path = input.clone();
        f.trigger_input.bytes = 1;
        f.trigger_input.sha256 = crate::findings::sha256_file(&input).unwrap_or_default();
        f.replays = vec![crate::findings::FindingReplay {
            exit_code: 124,
            stack_top: "<timeout>".to_string(),
        }];
        let missing = f.missing_fields();
        assert!(
            !missing.iter().any(|m| m.contains("replays(3)")),
            "成本类不该要求 3/3：{missing:?}"
        );
        // 崩溃类仍然要求 3/3（回归保护）
        f.evidence_kind = "sanitizer".to_string();
        assert!(
            f.missing_fields().iter().any(|m| m.contains("replays(3)")),
            "崩溃类必须仍然要求 3/3"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    use super::*;
    use crate::triage::{CrashEvidence, Replay, Triage, Verdict};
    use std::path::PathBuf;

    fn fixture(dir: &std::path::Path) -> CrashEvidence {
        std::fs::create_dir_all(dir).unwrap();
        let artifact = dir.join("crash-abc");
        std::fs::write(&artifact, b"RIFF\xff\xff....").unwrap();
        let binary = dir.join("fuzz_0001");
        std::fs::write(&binary, b"bin").unwrap();
        CrashEvidence {
            harness_id: "0001".into(),
            artifact,
            binary,
            panic_at: None,
            replays: (0..3)
                .map(|_| Replay {
                    exit_code: 1,
                    stack_top: Some(
                        "==1==ERROR: AddressSanitizer: heap-buffer-overflow".into(),
                    ),
                    message: None,
                    raw_stderr: None,
                })
                .collect(),
            table_sha: "t".into(),
            crate_src: None,
            harness_src: {
                let hs = dir.join("harness_0001.c");
                std::fs::write(&hs, b"int harness(void){return 0;}").unwrap();
                Some(hs)
            },
        }
    }

    fn triage(verdict: Verdict) -> Triage {
        Triage {
            verdict,
            anchor: "/src/src/dec/webp_dec.c:322".into(),
            repro_command: Some("'./fuzz_0001' 'crash-abc'".into()),
            replay_summary: None,
            rationale: "ASan 内存错误".into(),
            hint: String::new(),
            ub_kind: String::new(),
            doc_mismatch: false,
            attribution: Default::default(),
        }
    }

    /// 回归（2026-11-22 评审）：同一 harness 同一轮的两条发现不能共用 id，
    /// 否则后写的会覆盖先写的（落盘是 `<id>.json`）。
    #[test]
    fn finding_id_distinguishes_sites_on_same_harness() {
        let dir = std::env::temp_dir().join(format!("ff_fid_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let ev = fixture(&dir);
        let mut triage = triage(Verdict::Candidate);
        triage.anchor = "src/a.cc:48:20".to_string();
        let f1 = Finding::from_triage(
            &dir, "crate", "1.0", "deadbeef", &triage, &ev,
        )
        .expect("第一条");
        let mut t2 = triage.clone();
        t2.anchor = "src/b.cc:9:1".to_string();
        let f2 = Finding::from_triage(&dir, "crate", "1.0", "deadbeef", &t2, &ev)
            .expect("第二条");
        assert_ne!(f1.id(), f2.id(), "不同锚点必须不同 id：{} vs {}", f1.id(), f2.id());
        assert!(f1.id().contains("src_a.cc_48_20"), "{}", f1.id());
        // 同锚点 + 同 kind → 同 id（重复命中应该合并，不是无限增长）
        let f3 = Finding::from_triage(&dir, "crate", "1.0", "deadbeef", &triage, &ev)
            .expect("重复");
        assert_eq!(f1.id(), f3.id());
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn from_triage_builds_record_for_library_candidate() {
        let dir = std::env::temp_dir().join(format!("ff_ft_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let ev = fixture(&dir);
        let f = Finding::from_triage(&dir, "webp", "1.3.1", "sha", &triage(Verdict::Candidate), &ev)
            .expect("候选应能转成记录");
        assert!(
            f.missing_fields().is_empty(),
            "字段不全：{:?}",
            f.missing_fields()
        );
        assert_eq!(f.triage, FindingTriage::Candidate);
        assert_eq!(f.evidence_kind, "sanitizer");
        assert_eq!(f.harness_id, "0001");
        assert!(f.api_impl.contains("webp_dec.c:322"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 「宁可错杀不放过」：Flaky 也要入账（标 -flaky），由人工复核。
    #[test]
    fn from_triage_keeps_flaky_as_suspect() {
        let dir = std::env::temp_dir().join(format!("ff_ft3_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let ev = fixture(&dir);
        let f = Finding::from_triage(&dir, "webp", "1", "s", &triage(Verdict::Flaky), &ev);
        let f = f.expect("Flaky 不应被丢弃（人工复核前宁可保留）");
        assert_eq!(f.triage, FindingTriage::Candidate, "只能进疑似，不能进确定");
        assert!(f.evidence_kind.ends_with("-flaky"), "{}", f.evidence_kind);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn from_triage_skips_harness_defect() {
        let dir = std::env::temp_dir().join(format!("ff_ft2_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let ev = fixture(&dir);
        assert!(
            Finding::from_triage(&dir, "webp", "1", "s", &triage(Verdict::HarnessError), &ev)
                .is_none(),
            "harness 自身缺陷不该入账"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn artifact(dir: &Path) -> PathBuf {
        std::fs::create_dir_all(dir).expect("dir");
        let p = dir.join("crash-0a");
        std::fs::write(&p, b"\x0a").expect("w");
        p
    }

    fn complete(_out: &Path, artifact: &Path) -> Finding {
        Finding {
            crate_name: "arrayvec".to_string(),
            crate_version: "0.7.8".to_string(),
            api_impl: "ArrayStringImpl::remove".to_string(),
            api_public: Some("ArrayString::remove".to_string()),
            trigger_input: TriggerInput {
                path: artifact.to_path_buf(),
                sha256: sha256_file(artifact).unwrap_or_default(),
                bytes: 1,
            },
            expected_vs_actual: "expected exit=0，actual panic at array_string.rs:374".to_string(),
            repro_command: format!("/tmp/harness_0001 {}", artifact.display()),
            replays: vec![
                FindingReplay { exit_code: 77, stack_top: "array_string.rs:374".to_string() },
                FindingReplay { exit_code: 77, stack_top: "array_string.rs:374".to_string() },
                FindingReplay { exit_code: 77, stack_top: "array_string.rs:374".to_string() },
            ],
            triage: FindingTriage::ConfirmedInjected,
            oracle_type: "panic/asan".to_string(),
            evidence_kind: "sanitizer".to_string(),
            ub_kind: String::new(),
            cost_tokens: Some(1234),
            commit: "abc123".to_string(),
            harness_sha256: "h".to_string(),
            binary_sha256: "b".to_string(),
            round_id: "r1".to_string(),
            harness_id: "0001".to_string(),
            downgraded_by_contract: None,
        }
    }

    #[test]
    fn arithmetic_overflow_is_opt_in_hard_evidence() {
        assert!(is_arithmetic_overflow_panic(
            "panicked at src/decoder/image.rs:373:20: attempt to multiply with overflow"
        ));
        assert!(!is_arithmetic_overflow_panic("panicked at capacity overflow"));
        assert!(!is_hard_evidence(ARITHMETIC_EVIDENCE_KIND));
        assert!(!is_hard_evidence_with(ARITHMETIC_EVIDENCE_KIND, false));
        assert!(is_hard_evidence_with(ARITHMETIC_EVIDENCE_KIND, true));
        // 原有两类不受开关影响
        assert!(is_hard_evidence_with("sanitizer", false));
        assert!(is_hard_evidence_with("oracle-assert", false));
    }

    #[test]
    fn ub_precondition_is_hard_evidence_without_opt_in() {
        // rustc 的 UB 运行时检查报告（位于 `panicked at` 之后）。
        let text = "thread 'main' panicked at src/lib.rs:42:9:\n\
                    unsafe precondition(s) violated: slice::get_unchecked requires that the index is within the slice";
        assert!(is_ub_precondition_panic(text));
        assert!(!is_ub_precondition_panic(
            "panicked at src/lib.rs:1:1: capacity overflow"
        ));
        // 与算术溢出不同：不需要 opt-in（检查器随 debug-assertions 默认开启）。
        assert!(is_hard_evidence_with(UB_PRECONDITION_KIND, false));
        assert!(is_hard_evidence_with(UB_PRECONDITION_KIND, true));
        // 但它不该污染历史语义的 is_hard_evidence（那两类保持原样）。
        assert!(!is_hard_evidence(UB_PRECONDITION_KIND));
        // 契约 panic / 普通 panic 仍不是硬证据。
        assert!(!is_hard_evidence_with("contract-panic", true));
        assert!(!is_hard_evidence_with("panic", true));
    }

    #[test]
    fn hard_evidence_whitelist_covers_contract_panic_and_oracle_assert() {
        assert!(is_hard_evidence("sanitizer"));
        assert!(is_hard_evidence("oracle-assert"));
        // 契约 panic 只作 candidate：库帧 assert 可能只是调用方违反前置条件。
        assert!(!is_hard_evidence("contract-panic"));
        assert!(!is_hard_evidence("panic"));
        assert!(!is_hard_evidence(""));
        assert_eq!(HARD_EVIDENCE_KINDS.len(), 2);
    }

    #[test]
    fn complete_finding_goes_to_findings_dir() {
        let d = std::env::temp_dir().join(format!("ff-find-ok-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let a = artifact(&d.join("raw"));
        let f = complete(&d, &a);
        // 先取 id：`record` 会 move 掉 f
        let id = f.id();
        let res = record(&d, f, Some(&a));
        assert_eq!(res.accepted.len(), 1, "{res:?}");
        // 2026-11-22：主键改成 `{round}-{harness}-{kind}-{site}`，测试不再写死文件名
        assert!(
            d.join(format!("findings/{id}.json")).is_file(),
            "落盘文件名必须等于 Finding::id()：{id}"
        );
    }

    #[test]
    fn missing_binary_sha_becomes_near_miss_with_original_artifact() {
        let d = std::env::temp_dir().join(format!("ff-find-miss-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let a = artifact(&d.join("raw"));
        let mut f = complete(&d, &a);
        let id_before = f.id();
        f.binary_sha256 = String::new(); // 就是 r1 那次"二进制没快照"
        let res = record(&d, f, Some(&a));
        assert_eq!(res.accepted.len(), 0);
        assert_eq!(res.rejected.len(), 1);
        assert!(res.rejected[0].1.iter().any(|m| m == "binary_sha256"));
        let id = id_before;
        assert!(d.join(format!("near_misses/{id}/draft.json")).is_file());
        assert!(
            d.join(format!("near_misses/{id}/crash-0a")).is_file(),
            "原始 artifact 必须保存"
        );
    }

    #[test]
    fn nondeterministic_replays_are_rejected() {
        let d = std::env::temp_dir().join(format!("ff-find-flaky-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let a = artifact(&d.join("raw"));
        let mut f = complete(&d, &a);
        let id_before = f.id();
        f.replays[2].exit_code = 0;
        let res = record(&d, f, Some(&a));
        assert_eq!(res.accepted.len(), 0);
        assert!(res.rejected[0].1.iter().any(|m| m.starts_with("replays.deterministic")));
    }

    #[test]
    fn candidate_is_not_counted_in_headline() {
        let d = std::env::temp_dir().join(format!("ff-find-cand-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let a = artifact(&d.join("raw"));
        let mut f = complete(&d, &a);
        let id_before = f.id();
        f.triage = FindingTriage::Candidate;
        let res = record(&d, f, Some(&a));
        assert_eq!(res.accepted.len(), 1, "可复现的 candidate 仍落盘");
        let text = render_index(&d, 0, 0);
        assert!(text.contains("findings_real=0"), "{text}");
        assert!(text.contains("findings_injected=0"), "{text}");
        assert!(text.contains("candidate=1"), "{text}");
        // 2026-11-30：这个档位曾被「计数但格式串漏掉」吞掉过，必须可见。
        assert!(text.contains("harness_contract=0"), "{text}");
    }

    #[test]
    fn headline_counts_only_confirmed() {
        let d = std::env::temp_dir().join(format!("ff-find-index-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let a = artifact(&d.join("raw"));
        let mut bad = complete(&d, &a);
        bad.binary_sha256 = String::new();
        let _ = record(&d, bad, Some(&a));
        let text = render_index(&d, 1, 0);
        // 2026-11-30：索引行现在以 `vuln_score=` 开头（影子计分），
        // 这里只约束 headline 的三个计数，不再约束行首。
        assert!(text.contains("findings_real=0  findings_injected=0"), "{text}");
        assert!(text.contains("vuln_score=0.00"), "{text}");
        assert!(text.contains("near_misses=1"), "{text}");
        assert!(text.contains("unclassified=1"), "{text}");
        assert!(text.contains("missing: binary_sha256×1"), "{text}");
    }

    #[test]
    fn record_is_idempotent_when_an_accepted_record_exists() {
        // 历史 bug：同一 harness 的旧合格记录留在 findings/，重跑这次字段不全的
        // 重建又写进 near_misses/，于是同一条 finding 既被 headline 数了一次、
        // 又在 near_misses 里单列一次（accepted=0 / rejected=1 同时出现）。
        let d = std::env::temp_dir().join(format!("ff-find-idem-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let a = artifact(&d.join("raw"));
        let f = complete(&d, &a);
        assert_eq!(record(&d, f, None).accepted.len(), 1);

        let mut bad = complete(&d, &a);
        bad.crate_name = String::new(); // 同一 id（r1-0001）的重建缺字段
        let res = record(&d, bad, None);
        assert!(res.accepted.is_empty());
        assert!(res.rejected.is_empty(), "已有合格记录时不应再记 near_miss: {res:?}");
        let id = complete(&d, &a).id();
        assert!(!d.join(format!("near_misses/{id}")).exists());
        assert!(
            d.join(format!("findings/{id}.json")).is_file(),
            "旧记录不许被降级"
        );
    }
}

/// 2026-11-26 复核（Reality Checker E3）：`sanitizer-untyped` 是把 vim 那 3 条
/// 从 confirmed 摘下来的唯一机械动作，必须有测试固定它。
#[cfg(test)]
mod base_evidence_kind_tests {
    use super::*;

    #[test]
    fn untyped_asan_is_not_hard_evidence() {
        let kind = base_evidence_kind("AddressSanitizer: SEGV on unknown address 0x000000000040");
        assert_eq!(kind, "sanitizer-untyped");
        assert!(!is_hard_evidence_with(kind, false), "无类型 ASan 不能进 headline");
    }

    #[test]
    fn typed_asan_is_hard_evidence() {
        let kind = base_evidence_kind(
            "==1==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x602000",
        );
        assert_eq!(kind, "sanitizer");
        assert!(is_hard_evidence_with(kind, false));
    }

    #[test]
    fn leak_and_assert_are_not_sanitizer() {
        assert_eq!(
            base_evidence_kind("==1==ERROR: LeakSanitizer: detected memory leaks"),
            "sanitizer-untyped"
        );
        assert_eq!(
            base_evidence_kind("Assertion `x != NULL' failed."),
            "contract-assert"
        );
        assert_eq!(
            base_evidence_kind("Fatal error utf8_to_utf32_unsafe file x.c line 41, exiting"),
            "contract-assert"
        );
        assert_eq!(base_evidence_kind("plain text without sanitizer"), "signal");
    }
}

/// 2026-11-26 复核：降档判定必须有守门人（删掉任何一路都会红）。
#[cfg(test)]
mod contract_downgrade_tests {
    use super::*;

    #[test]
    fn each_path_alone_downgrades() {
        assert!(contract_downgrade(false, true, false, false), "FAKED_STATE");
        assert!(contract_downgrade(false, false, true, false), "ARTIFACT/SKIP");
        assert!(contract_downgrade(false, false, false, true), "harness-violation");
    }

    #[test]
    fn injected_target_is_never_downgraded() {
        assert!(!contract_downgrade(true, true, true, true));
    }

    #[test]
    fn clean_library_bug_is_not_downgraded() {
        assert!(!contract_downgrade(false, false, false, false));
    }
}
