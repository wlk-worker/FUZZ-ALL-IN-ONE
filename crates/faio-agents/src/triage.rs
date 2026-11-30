//! 崩溃三分类：`HarnessError` / `LibraryBug` / `Flaky`（外加 `Candidate`）。
//!
//! M5 的风险和前几轮不同：**它有权判定"这是 harness 的错"，判错就会把真 bug 埋掉。**
//! 所以每条判定都必须机械锚定，规则写死在代码里，不交给 LLM：
//!
//! - `HarnessError`：必须锚到 panic 表的 `文件:行`（契约内 panic）或 harness 源码行；
//! - `LibraryBug`：必须给出一条**可执行复现命令** + 期望栈顶；
//! - `Flaky`：必须给三次同二进制同输入的退出码/栈顶对比；
//! - 三次重放里只要有 1 次不崩，就不是"确定性崩溃"，判 `Flaky`；
//! - 崩了但三次栈顶不同 → `Flaky`（很可能是 UB）；
//! - 落在表外又没有复现命令 → `Candidate`（可能是真缺陷，交给下一轮深挖）。
//!
//! 另有一条硬纪律（audit 裁决 2）：`Candidate` 的 repair **不许加 guard 吞掉崩溃**，
//! 必须保留触发路径。

use crate::oracle::{self, OracleFailure};
use crate::lang::rust::panic_table::{documented_panic_at, CrashClass, PanicTable};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

/// 一次重放的结果（同一二进制、同一输入）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Replay {
    pub exit_code: i32,
    /// 栈顶符号化行（拿不到就是 None）。
    pub stack_top: Option<String>,
    /// panic 原文（`panicked at` 下一行）。**这是最有信息量的一行**：
    /// `called Result::unwrap() on an Err value: CapacityError: insufficient capacity`
    /// 直接说明"容量不够"，比位置更能指导修复。
    pub message: Option<String>,
    /// **原始 stderr**：`stack_top`/`message` 都是抽出来的两行，
    /// glibc 的 `prog: file:line: … Assertion 'x' failed.` 两者都不匹配 →
    /// 被整份丢掉 → assert 型崩溃拿不到位置（2026-11-19 评审 R3）。
    pub raw_stderr: Option<String>,
}

impl Replay {
    pub fn crashed(&self) -> bool {
        // 排除基础设施失败：`-1` spawn 失败、124 超时、126 不可执行、127 找不到、
        // 137 被 kill。把它们算成「崩了」会伪造"3/3 确定性"（评审实测 8/30 是启动即崩）。
        // 注意：**不是丢弃**——上层会把这种轮次判 Flaky 并记原因，仍进账本。
        faio_core::exitcode::is_crash(self.exit_code)
    }

    /// 有没有**真正可用**的栈顶行。`<no-stack>` 是抽取失败占位，不算。
    pub fn has_stack_top(&self) -> bool {
        self.stack_top
            .as_deref()
            .map(|s| !s.trim().is_empty() && !s.starts_with("<no-stack"))
            .unwrap_or(false)
    }
}

/// 一次崩溃的全部证据。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CrashEvidence {
    pub harness_id: String,
    pub artifact: PathBuf,
    pub binary: PathBuf,
    pub panic_at: Option<String>,
    /// 必须正好 3 次。
    pub replays: Vec<Replay>,
    /// triage 读的那份 panic 表的 sha256（可审计）。
    pub table_sha: String,
    /// crate 源码根（用来查"panic 位置所属函数是否文档承诺 panic"）；None 则跳过第三判据。
    pub crate_src: Option<std::path::PathBuf>,
    /// 产生该 crash 的 harness 源文件；用来识别 `// ORACLE:` 声明的语义 oracle。
    pub harness_src: Option<std::path::PathBuf>,
}

/// 判定结果。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Verdict {
    HarnessError,
    LibraryBug,
    Flaky,
    Candidate,
    /// 没有 panic 原文（可能只是信号/ASan），**禁止推断病因**。
    Unclassified,
}

impl Verdict {
    pub fn label(self) -> &'static str {
        match self {
            Verdict::HarnessError => "harness-error",
            Verdict::LibraryBug => "library-bug",
            Verdict::Flaky => "flaky",
            Verdict::Candidate => "candidate",
            Verdict::Unclassified => "unclassified",
        }
    }
}

/// 语义归因种类。**与机械 `Verdict` 分离**：Verdict 只回答"三次重放是否确定性、
/// 锚点在哪"；归因回答"这更像 harness 违约还是库的契约问题"。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum AttributionKind {
    /// harness 自身问题：编译失败、只在 harness 帧崩、早期崩溃。
    HarnessViolation,
    /// 库的契约问题：库帧 panic 且文档未承诺（# Panics），或 oracle 断言失败。
    LibraryContract,
    /// 证据不足，不做语义归因。
    #[default]
    Unknown,
}

impl AttributionKind {
    pub fn label(self) -> &'static str {
        match self {
            AttributionKind::HarnessViolation => "harness-violation",
            AttributionKind::LibraryContract => "library-contract",
            AttributionKind::Unknown => "unknown",
        }
    }

    pub fn from_label(label: &str) -> Option<Self> {
        match label.trim() {
            "harness-violation" => Some(AttributionKind::HarnessViolation),
            "library-contract" => Some(AttributionKind::LibraryContract),
            "unknown" => Some(AttributionKind::Unknown),
            _ => None,
        }
    }
}

/// 语义归因。旧 JSON 没有该字段时按 Unknown 解析（`#[serde(default)]`）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct Attribution {
    pub kind: AttributionKind,
    /// oracle-assert 时记录触发断言的 oracle 种类。
    #[serde(default)]
    pub oracle: Option<faio_core::OracleKind>,
    /// 归因的**原因码**（机器可路由）：`library_frame` / `harness_frame` /
    /// `harness_model_expected` / `no_library_frame` / `early_signal` / `flaky` /
    /// `no_text` / `unknown`（旧数据为空串）。
    ///
    /// 为什么需要：`unknown` 是两种完全不同的情况——"证据不足，不知道"与"期望值可能来自
    /// harness 自建模型，不敢下结论"。都写成一句人读的话，P1 的通道拆分与 repair 路由
    /// 无法按类别处理。
    #[serde(default)]
    pub code: String,
    /// 人读的归因理由（不是机械判据）。
    #[serde(default)]
    pub reason: String,
}

impl Attribution {
    pub fn harness_violation(reason: impl Into<String>) -> Self {
        Self {
            kind: AttributionKind::HarnessViolation,
            oracle: None,
            code: "harness_frame".to_string(),
            reason: reason.into(),
        }
    }

    pub fn library_contract(reason: impl Into<String>) -> Self {
        Self {
            kind: AttributionKind::LibraryContract,
            oracle: None,
            code: "library_frame".to_string(),
            reason: reason.into(),
        }
    }

    pub fn unknown(reason: impl Into<String>) -> Self {
        Self {
            kind: AttributionKind::Unknown,
            oracle: None,
            code: "unknown".to_string(),
            reason: reason.into(),
        }
    }

    /// `unknown` 带原因码：证据不足也要能按类别路由。
    pub fn unknown_code(code: &str, reason: impl Into<String>) -> Self {
        Self {
            kind: AttributionKind::Unknown,
            oracle: None,
            code: code.to_string(),
            reason: reason.into(),
        }
    }
}

/// 带证据的判定。缺锚点直接报错，不允许"看起来像"。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Triage {
    pub verdict: Verdict,
    /// 机械锚点：`文件:行`（契约 panic / harness 源码行）或三次重放的对比摘要。
    pub anchor: String,
    /// `library-bug` 必填：可执行复现命令。
    pub repro_command: Option<String>,
    /// `flaky` 必填：三次重放对比（退出码 + 栈顶）。
    pub replay_summary: Option<String>,
    /// 人读的理由（不是判据）。
    pub rationale: String,
    /// 针对 panic 原文的修复提示（容量/越界/UB 等）。
    pub hint: String,
    /// 文档承诺了 Panics，但**类别与本次 panic 不符** —— 这是"文档没覆盖的 panic"，
    /// 仍然保留为 candidate（假阴性比假阳性贵）。
    pub doc_mismatch: bool,
    /// Phase 3：语义归因；旧 JSON 缺该字段时按 Unknown 解析。
    #[serde(default)]
    pub attribution: Attribution,
    /// UBSan 子类别（`enum-load` / `null-argument` / …）；空 = 不是 UBSan 报告。
    /// 有值时它是**确定性 UB 但不是内存安全缺陷**，报告必须单列。
    #[serde(default)]
    pub ub_kind: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TriageError(pub String);

impl std::fmt::Display for TriageError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for TriageError {}

/// 机械三分类 + 语义归因（Phase 3）。
///
/// `Verdict` 仍是纯机械判据（需要正好 3 次重放）；`Attribution` 是语义建议，
/// 不改变 Verdict，避免把推断混进"可复现/确定性"这类硬判据。
/// 从 glibc 的 assert 失败行取 `path:line`，且必须落在被测源码里。
///
/// 形如：`harness_0002: /src/某 C/C++ 媒体库/pixel_image.cc:2729: void X::f(): Assertion `desc' failed.`
fn anchor_from_assert(text: &str) -> Option<String> {
    for line in text.lines() {
        if !(line.contains("Assertion") || line.contains("assert")) {
            continue;
        }
        for tok in line.split_whitespace() {
            let tok = tok.trim_end_matches(':');
            let Some((path, line_no)) = tok.rsplit_once(':') else {
                continue;
            };
            if !path.contains('/') {
                continue;
            }
            if line_no.is_empty() || !line_no.chars().all(|c| c.is_ascii_digit()) {
                continue;
            }
            return Some(tok.to_string());
        }
    }
    None
}

pub fn triage(ev: &CrashEvidence, table: &PanicTable) -> Result<Triage, TriageError> {
    let mut mechanical = mechanical_triage(ev, table)?;
    mechanical.attribution = classify_attribution(ev, &mechanical);
    Ok(mechanical)
}

/// 带崩溃方言的 triage。
///
/// `dialect == None` 时**完全等价于** [`triage`]（Rust 路径逐字节不变）。
///
/// 传了方言时（C/C++），多一条判据：**sanitizer 报的内存错误 + 崩溃帧落在被测源码里
/// → `LibraryBug`（确定）**。理由：ASan 的 `heap-buffer-overflow` / `use-after-free`
/// 本身就是硬证据，不需要"文档承诺 panic"那种契约表——而 C 恰好没有契约表，
/// 不补这条判据，所有 C 崩溃都会停在 `Candidate`（疑似）。
pub fn triage_with(
    ev: &CrashEvidence,
    table: &PanicTable,
    dialect: Option<&dyn faio_core::CrashDialect>,
) -> Result<Triage, TriageError> {
    let mut mechanical = mechanical_triage(ev, table)?;
    mechanical.attribution = classify_attribution(ev, &mechanical);

    let Some(d) = dialect else {
        return Ok(mechanical);
    };
    // 只升级"确定性崩溃但没定性"的两档：Candidate 与 Unclassified。
    //
    // C 没有 `panicked at`，mechanical_triage 会走到 Unclassified（"没有 panic 原文
    // 禁止推断病因"那条分支）——如果只放行 Candidate，C 的崩溃永远升不上来。
    // Flaky / HarnessError / 已判 LibraryBug 的一律不动。
    if !matches!(mechanical.verdict, Verdict::Candidate | Verdict::Unclassified) {
        return Ok(mechanical);
    }
    // 拼一段可供方言解析的文本：栈顶通常是 ASan 的 ERROR 行，message 是摘要。
    let joined = {
        let top = ev
            .replays
            .iter()
            .find_map(|r| r.stack_top.clone())
            .unwrap_or_default();
        let msg = ev
            .replays
            .iter()
            .find_map(|r| r.message.clone())
            .unwrap_or_default();
        let raw = ev
            .replays
            .iter()
            .find_map(|r| r.raw_stderr.clone())
            .unwrap_or_default();
        format!("{top}\n{msg}\n{raw}")
    };

    let Some(fault) = d.fault(&joined) else {
        return Ok(mechanical);
    };
    if !fault.class.is_hard_evidence() {
        // **assert/abort 型崩溃也要能定锚**：这类走 Signal（非 hard evidence），
        // 原来直接提前返回 → `CDialect` 算出的 anchor 被丢弃，报告写"无 panic 行"
        // （2026-11-19 实测：某 C/C++ 媒体库 的 `pixel_image.cc:2729: Assertion 'desc' failed`
        //  位置就这么丢了；而 findings 的 confirmed 判据要求 anchor 在源码内）。
        //
        // glibc 的 assert 失败行本身带 `file:line`，直接从行里取，
        // 再用 frame_is_owned 判是否落在被测源码里。
        // **非硬证据也提取 CDialect 的 anchor**（2026-11-19 评审 L2 身份守恒）：
        // 原来这里什么都不做就返回 → `fault.anchor`（从真实栈帧算出来的）
        // 和 `fault.crate_frame` 全被丢弃，报告只剩"无 panic 行"。
        // 实测后果：9 条库内 assert 的锚点落到 glibc 的
        // `nptl/pthread_kill.c:43`，进而被 findings 判"不在 src 内"跳过。
        if mechanical.anchor.is_empty() {
            if let Some(a) = fault.anchor.clone() {
                mechanical.anchor = a;
            }
        }
        // （`Triage` 没有 crate_frame 字段——那是 `Fault` 的；这里只需要 anchor）
        // assert 行优先（它带的是"断言所在行"，比 abort 链更贴近根因）
        if let Some(anchor) = anchor_from_fatal(&joined) {
            // 库自己的 fatal 处理器：确定性崩溃，是"契约违约"或"库内部不变量被破坏"
            mechanical.anchor = anchor.clone();
            mechanical.rationale = format!(
                "库内 fatal 处理器触发（Fatal error … exiting），位置 {anchor}：\
                 确定性崩溃；需先判定是调用方违约还是库自身不变量被破坏"
            );
            mechanical.ub_kind = "contract-assert".to_string();
        } else if let Some(anchor) = anchor_from_assert(&joined) {
            mechanical.anchor = anchor.clone();
            mechanical.rationale = format!(
                "库内断言失败（assert/abort），位置 {anchor}：确定性崩溃，\
                 由调用方违约或库内部不变量被破坏"
            );
        } else if let Some(anchor) = anchor_from_ubsan(&joined) {
            // **UBSan 必须有自己的一条分支**（2026-11-21 实测）：
            // UBSan 输出 `<file>:<line>:<col>: runtime error: ...`，
            // 既没有 `panicked at` 也没有 `==PID==ERROR:` 前缀 → 原来落到
            // `unclassified`、锚点写"无 panic 行"。
            // 代价：某 C/C++ 媒体库 v11 唯一 3/3 稳定复现的确定性 UB
            // （`regions.cc:48` 的 memcpy(nullptr,0)）被丢掉；
            // v8 的 `codec_enc.cc:53` 也一样。
            mechanical.anchor = anchor.clone();
            mechanical.ub_kind = ub_kind(&joined).unwrap_or("other-ub").to_string();
            // **锚点落在被测库里 → 晋升 Candidate**（2026-11-21 评审：
            // 只修锚点不修判决，等于"看见了但不敢认"）。
            //
            // 判据：崩溃点是被测库的源文件，且**不是 harness 自己**。
            // library-UB 必须进 findings 账本等人工核查，不能停在
            // unclassified（那等于丢弃）。
            let in_lib = d.owned(&anchor);
            let in_harness = d.in_harness(&anchor);
            if in_lib && !in_harness {
                mechanical.verdict = Verdict::Candidate;
                // **attribution 必须跟着改**（2026-11-21 评审 C）：
                // 否则同一个 Triage 里出现
                //   verdict = Candidate
                //   attribution.kind = HarnessViolation
                // 自相矛盾 —— `classify_attribution` 的第 3 条
                // 「没有 panic 原文 → harness 侧」先命中，它不看 UBSan 文本。
                mechanical.attribution = Attribution {
                    kind: AttributionKind::LibraryContract,
                    oracle: None,
                    code: "library_frame".to_string(),
                    reason: format!(
                        "UBSan 报告位置 {anchor} 落在被测库内，且不是 harness 文件"
                    ),
                };
                mechanical.rationale = format!(
                    "UndefinedBehaviorSanitizer 报告，位置 {anchor}（被测库内）：\
                     确定性 UB，需核查是否由文件输入驱动；已晋升 candidate 以免证据丢失"
                );
            } else {
                mechanical.rationale = format!(
                    "UndefinedBehaviorSanitizer 报告，位置 {anchor}（不在被测库内或属 harness）：\
                     确定性 UB，但更可能是 harness 违约"
                );
            }
        } else {
            mechanical.rationale = format!(
                "非内存安全硬证据的确定性崩溃（{}），位置 {}：需人工核查可达性",
                fault.class, mechanical.anchor
            );
        }
        return Ok(mechanical);
    }
    // 必须有落在被测源码里的帧，否则可能是 harness 自己的错。
    let Some(crate_frame) = fault.crate_frame.as_deref() else {
        return Ok(mechanical);
    };
    if d.in_harness(crate_frame) {
        return Ok(mechanical);
    }

    mechanical.verdict = Verdict::LibraryBug;
    mechanical.anchor = fault
        .anchor
        .clone()
        .unwrap_or_else(|| crate_frame.to_string());
    mechanical.rationale = format!(
        "sanitizer 报的确定性内存错误（{}），帧落在被测源码 {}：硬证据，不需要文档契约",
        fault.class, crate_frame
    );
    mechanical.hint = "按 ASan 报告的类型修边界检查；先用最小化输入确认能稳定复现".to_string();
    mechanical.attribution = Attribution {
        kind: AttributionKind::LibraryContract,
        code: "library_frame".to_string(),
        reason: format!("sanitizer 硬证据：{}", fault.class),
        ..Attribution::default()
    };
    Ok(mechanical)
}

/// 从"库自己的 fatal 处理器"输出里取锚点。
///
/// 形态（2026-11-23 某 C 多媒体库实测，`库的 fatal_assert` 的固定格式）：
///   `Fatal error bs->nbBits==8 file utils/bitstream.c line 621, exiting`
/// 这类输出既没有 `panicked at`、也没有 `ERROR: AddressSanitizer` →
/// 旧实现落到 `unclassified`、锚点写"无 panic 行"，78 个同因 artifact 全部丢失定位。
///
/// 通用性：只依赖 "Fatal error … file <path> line <n>" 这个**自报格式**，
/// 不含任何库名；解析不到就返回 None（由其它分支处理）。
pub fn anchor_from_fatal(text: &str) -> Option<String> {
    for line in text.lines() {
        let Some(idx) = line.find("Fatal error") else {
            continue;
        };
        let rest = &line[idx..];
        let Some(fpos) = rest.find(" file ") else { continue };
        let after_file = &rest[fpos + " file ".len()..];
        let Some(lpos) = after_file.find(" line ") else { continue };
        let path = after_file[..lpos].trim();
        let digits: String = after_file[lpos + " line ".len()..]
            .chars()
            .take_while(|c| c.is_ascii_digit())
            .collect();
        if path.is_empty() || digits.is_empty() {
            continue;
        }
        return Some(format!("{path}:{digits}"));
    }
    None
}

/// 从 UBSan 报告里取出 `<file>:<line>:<col>` 作为锚点。
///
/// 为什么需要独立函数（2026-11-21 实测）：UBSan 的输出形态和 ASan/panic 都不同：
///   `/path/codec_enc.cc:53:29: runtime error: load of value 65535, ...`
///   `SUMMARY: UndefinedBehaviorSanitizer: undefined-behavior ...`
/// 它**没有** `panicked at`、也没有 `==PID==ERROR:` 前缀 → 走不到任何既有分支
/// → 判 `unclassified`、锚点写"无 panic 行"。
///
/// 实测代价：某 C/C++ 媒体库 v11 唯一一个 3/3 稳定复现的确定性 UB
/// （`regions.cc:48` 的 `memcpy(dst, nullptr, 0)`）就这样被丢掉了；
/// v8 那个 `codec_enc.cc:53` 也一样。
///
/// 只取**落在被测源码树里**的那一行（`owned` 过滤在调用方做）。
/// UBSan 报告的子类别（**非内存安全** UB 的细分）。
///
/// 为什么要有（2026-11-21 实测）：`decoder_aom.cc:260` 的
/// `load of value 70, which is not a valid value for type 'aom_matrix_coefficients_t'`
/// 被当成"已确认的**内存安全**缺陷"写进报告 —— 过头了。这类负载没有越界、
/// 没有释放后使用，某 C/C++ 媒体库 随后还会 `color_profile_set_*` 校验失败返回
/// `Invalid_input`。单独分级既不丢掉真实 UB，也不谎报内存破坏。
///
/// 返回 `None` 表示不是 UBSan 报告（ASan/SIGSEGV 由别的分支处理）。
pub fn ub_kind(text: &str) -> Option<&'static str> {
    if !text.contains("runtime error:") {
        return None;
    }
    if text.contains("not a valid value for type") || text.contains("load of value") {
        return Some("enum-load");
    }
    if text.contains("null pointer passed as argument")
        || text.contains("null pointer passed to")
        || text.contains("null pointer arithmetic")
    {
        return Some("null-argument");
    }
    if text.contains("signed integer overflow") {
        return Some("signed-overflow");
    }
    if text.contains("shift exponent") || text.contains("left shift of") {
        return Some("shift");
    }
    if text.contains("misaligned address") || text.contains("misaligned pointer") {
        return Some("alignment");
    }
    if text.contains("applying non-zero offset") || text.contains("pointer index expression") {
        return Some("pointer-overflow");
    }
    if text.contains("division by zero") {
        return Some("div-by-zero");
    }
    if text.contains("out of bounds") {
        return Some("array-bounds");
    }
    Some("other-ub")
}

pub fn anchor_from_ubsan(text: &str) -> Option<String> {
    for line in text.lines() {
        // 形态：`<path>:<line>:<col>: runtime error: ...`
        let Some((head, _rest)) = line.split_once(": runtime error:") else {
            continue;
        };
        // head 形如 `/a/b/c.cc:53:29`
        let mut it = head.rsplitn(3, ':');
        let col = it.next()?;
        let lineno = it.next()?;
        let path = it.next()?;
        if !path.contains('/') {
            continue;
        }
        if !lineno.chars().all(|c| c.is_ascii_digit()) || lineno.is_empty() {
            continue;
        }
        if !col.chars().all(|c| c.is_ascii_digit()) || col.is_empty() {
            continue;
        }
        let path = path.trim();
        return Some(format!("{path}:{lineno}"));
    }
    None
}

/// 这条 stderr 是不是 UBSan 报告。
pub fn is_ubsan_report(text: &str) -> bool {
    text.contains("runtime error:") || text.contains("UndefinedBehaviorSanitizer")
}

/// 机械三分类（不附加语义归因）。
fn mechanical_triage(ev: &CrashEvidence, table: &PanicTable) -> Result<Triage, TriageError> {
    if ev.replays.len() != 3 {
        return Err(TriageError(format!(
            "必须有且正好 3 次重放，实际 {}",
            ev.replays.len()
        )));
    }
    let repro_command = format!(
        "{} {}",
        ev.binary.display(),
        ev.artifact.display()
    );
    let message = ev
        .replays
        .iter()
        .find_map(|r| r.message.clone())
        .unwrap_or_default();
    // 没有 panic 原文时**禁止**给病因提示：可能是信号/ASan，而不是 Rust panic，
    // 给"容量前置条件"这种提示会把人带错方向（audit 实测踩过）。
    let hint = if message.trim().is_empty() {
        "未定性：没有 panic 原文（可能只是信号/ASan），先做最小化与 gdb 栈，禁止推断病因".to_string()
    } else {
        hint_for(&message)
    };
    let replay_summary = format_replays(&ev.replays);

    let crashed = ev.replays.iter().filter(|r| r.crashed()).count();
    // 栈顶比较必须归一化：线程 id `(700)`、地址 `0x7f..` 每次都不同，
    // 直接比会把确定性崩溃误判成 flaky（实测踩过）。
    let tops: std::collections::BTreeSet<String> = ev
        .replays
        .iter()
        .filter(|r| r.crashed())
        .map(|r| normalize_top(r.stack_top.as_deref()))
        .collect();

    // 1) 非确定性优先判：1 次不崩、或栈顶不一致
    if crashed != 3 {
        return Ok(Triage {
            verdict: Verdict::Flaky,
            anchor: replay_summary.clone(),
            repro_command: None,
            replay_summary: Some(replay_summary),
            rationale: format!("3 次重放只有 {crashed} 次崩：不是确定性崩溃"),
            hint: "非确定性：先固定输入重放 10 次看栈顶分布".to_string(),
            attribution: Attribution::default(),
            ub_kind: String::new(),
            doc_mismatch: false,
        });
    }
    if tops.len() > 1 {
        return Ok(Triage {
            verdict: Verdict::Flaky,
            anchor: replay_summary.clone(),
            repro_command: None,
            replay_summary: Some(replay_summary),
            rationale: format!("3 次都崩但栈顶有 {} 种（很可能是 UB）", tops.len()),
            hint: "栈顶不一致：优先找未初始化读 / UB，不要用 guard 掩盖".to_string(),
            attribution: Attribution::default(),
            ub_kind: String::new(),
            doc_mismatch: false,
        });
    }

    // 1.4) `unimplemented!`/`not implemented`：crate 明确声明不支持该 API，
    // 是 harness 选错了调用面，不是 crate 缺陷；隔离成 harness-error，避免污染 candidate。
    let lower = message.to_lowercase();
    if lower.contains("not implemented") || lower.contains("unimplemented") {
        let loc = ev.panic_at
            .clone()
            .or_else(|| ev.replays.iter().find_map(|r| location_from_top(r.stack_top.as_deref())))
            .unwrap_or_else(|| "crate unimplemented".to_string());
        return Ok(Triage {
            verdict: Verdict::HarnessError,
            anchor: loc,
            repro_command: Some(repro_command),
            replay_summary: Some(replay_summary),
            rationale: format!("crate 明确未实现该 API（unimplemented），是 harness 选错调用面：{}", truncate(&message)),
            hint: "换一个已实现的 API 或 no-op；不要把这个计入 crate 缺陷".to_string(),
            attribution: Attribution::default(),
            ub_kind: String::new(),
            doc_mismatch: false,
        });
    }

    // 1.5) ASan 硬证据：double-free / UAF / OOB 没有 `panicked at`，但同样是确定性 crate 崩溃。
    if lower.contains("addresssanitizer") || lower.contains("leaksanitizer") {
        // 触发帧在 harness 自己身上 → harness 缺陷，不进 candidate。
        if let Some(frame) = crash_is_harness_defect(&message) {
            return Ok(Triage {
                verdict: Verdict::HarnessError,
                anchor: frame.clone(),
                repro_command: Some(repro_command),
                replay_summary: Some(replay_summary),
                rationale: format!(
                    "sanitizer 报错的触发帧落在 harness 自身（{frame}），不是库代码：判 harness 缺陷。原文：{}",
                    truncate(&message)
                ),
                hint: "这是 harness 自己的边界/释放错误：修 harness，不要当成库漏洞。".to_string(),
                attribution: Attribution::harness_violation(format!("触发帧在 harness：{frame}")),
                ub_kind: String::new(),
                doc_mismatch: false,
            });
        }
        // 真实 ASan 报告的锚点必须能落回 crate 源码，否则 findings 的 anchor_in_src
        // 会判 false，真 bug 永远进不了 confirmed（假阴性）。
        let anchor = ev
            .panic_at
            .clone()
            .or_else(|| first_user_frame_location(ev))
            .or_else(|| ev.replays.iter().find_map(|r| location_from_top(r.stack_top.as_deref())))
            .unwrap_or_else(|| message.chars().take(120).collect());
        return Ok(Triage {
            verdict: Verdict::Candidate,
            anchor,
            repro_command: Some(repro_command),
            replay_summary: Some(replay_summary),
            rationale: format!("确定性 ASan 内存错误（没有 panic 原文，按 ASan 报告判定）：{message}"),
            hint: "ASan 报告是硬证据：先最小化输入，再核对分配/释放栈是否落在 crate 源码；不要加 guard 掩盖。"
                .to_string(),
            attribution: Attribution::default(),
            ub_kind: String::new(),
            doc_mismatch: false,
        });
    }

    // 2) 确定性崩溃：按 panic 表分类。
    // 调用方没给 panic 位置时，从三次重放的栈顶里推导——不能让"没填参数"退化成 Candidate。
    let panic_at = ev
        .panic_at
        .clone()
        .or_else(|| ev.replays.iter().find_map(|r| location_from_top(r.stack_top.as_deref())));
    let class = table.classify(panic_at.as_deref());
    match &class {
        CrashClass::ContractPanic { file, line, kind } => Ok(Triage {
            verdict: Verdict::HarnessError,
            anchor: format!("{file}:{line}"),
            repro_command: Some(repro_command),
            replay_summary: Some(replay_summary),
            rationale: format!(
                "panic 落在 crate 已登记的契约站点（{}，{}），是 harness 违约。原文：{}",
                kind.label(),
                file,
                truncate(&message)
            ),
            hint,
            attribution: Attribution::default(),
            ub_kind: String::new(),
            doc_mismatch: false,
        }),
        CrashClass::HarnessCode { file, line } => {
            // oracle 标记：harness 顶部写了 `// ORACLE: <不变式>` 时，断言失败是**语义发现**，
            // 不是 harness 写错——按 candidate 处理（value oracle），否则逻辑类缺陷永远进不了账本。
            let oracle = ev.harness_src.as_ref().and_then(|p| {
                let text = std::fs::read_to_string(p).ok()?;
                text.lines()
                    .find(|l| l.trim_start().starts_with("// ORACLE:"))
                    .map(|l| l.trim_start().trim_start_matches("// ORACLE:").trim().to_string())
            });
            if let Some(inv) = oracle {
                return Ok(Triage {
                    verdict: Verdict::Candidate,
                    anchor: format!("{file}:{line}"),
                    repro_command: Some(repro_command),
                    replay_summary: Some(replay_summary),
                    rationale: format!("oracle 断言失败（value oracle）：{inv}。原文：{}", truncate(&message)),
                    hint: "这是语义 oracle 抓到的值错误：去查被调用 API 的返回值/不变量，不要改 oracle".to_string(),
                    attribution: Attribution::default(),
                    ub_kind: String::new(),
                    doc_mismatch: false,
                });
            }
            Ok(Triage {
            verdict: Verdict::HarnessError,
            anchor: format!("{file}:{line}"),
            repro_command: Some(repro_command),
            replay_summary: Some(replay_summary),
            rationale: format!("panic 落在 harness 自己的源文件里。原文：{}", truncate(&message)),
            hint,
            attribution: Attribution::default(),
            ub_kind: String::new(),
            doc_mismatch: false,
            })
        }
        // 未文档化 panic：位置在 crate 源码里，但函数文档没有 # Panics 承诺。
        // 保留为 candidate（contract-panic 候选），绝不吸收成契约站点。
        CrashClass::UndocumentedPanic { file, line } => Ok(Triage {
            verdict: Verdict::Candidate,
            anchor: format!("{file}:{line}（未文档化 panic）"),
            repro_command: Some(repro_command),
            replay_summary: Some(replay_summary),
            rationale: format!(
                "panic 落在 crate 源码 {}:{}，但该函数文档没有 # Panics 承诺：按未文档化契约候选处理。原文：{}",
                file,
                line,
                truncate(&message)
            ),
            hint,
            attribution: Attribution::default(),
            ub_kind: String::new(),
            doc_mismatch: false,
        }),
        CrashClass::Candidate { file, line } => {
            // 第三判据（与 Unknown 分支同一判据）：表外 panic 如果落在
            // "文档承诺会 panic" 的函数上，那仍是有文档的契约 —— 按 harness 违约处理。
            // 这一类正是 14 条表扫不到的 core 传播 panic（切片索引/`unwrap`/溢出）。
            if let Some(src) = &ev.crate_src {
                let conds = documented_panic_at(&src.display().to_string(), file, *line);
                let cat = panic_category(&message);
                let matched = cat.map(|c| conds.contains(&c)).unwrap_or(false);
                if matched {
                    return Ok(Triage {
                        verdict: Verdict::HarnessError,
                        anchor: format!("{file}:{line}（文档承诺会 panic 的 API）"),
                        repro_command: Some(repro_command),
                        replay_summary: Some(replay_summary),
                        rationale: format!(
                            "表外 panic，但 {file}:{line} 所在函数的文档承诺会 panic（***Panics***）：契约违约按 harness 处理。原文：{}",
                            truncate(&message)
                        ),
                        hint,
                        attribution: Attribution::default(),
                        ub_kind: String::new(),
                        doc_mismatch: false,
                    });
                }
            }
            // 文档承诺了 Panics 但类别不匹配 -> 仍保留 candidate，并标记 doc_mismatch
            let doc_mismatch = match (&ev.crate_src, &message) {
                (Some(src), msg) => {
                    let conds = documented_panic_at(&src.display().to_string(), file, *line);
                    !conds.is_empty() && panic_category(msg).map(|c| !conds.contains(&c)).unwrap_or(true)
                }
                _ => false,
            };
            Ok(Triage {
                verdict: Verdict::Candidate,
                anchor: format!("{file}:{line}"),
                repro_command: Some(repro_command),
                replay_summary: Some(replay_summary),
                rationale: format!(
                    "确定性崩溃，但 {}:{} 不在已知契约站点表里（表 sha {}），且文档承诺的类别与本次 panic 不匹配：可能是真缺陷。原文：{}",
                    file,
                    line,
                    ev.table_sha,
                    truncate(&message)
                ),
                hint,
                attribution: Attribution::default(),
                ub_kind: String::new(),
                doc_mismatch,
            })
        }
        // 第三判据：表外 panic 若落在"文档承诺会 panic"的函数上，仍是契约（harness-error）。
        // 只对 crate 源码内的位置生效；找不到源码就保持原判。
        CrashClass::Unknown => {
            let loc = ev
                .replays
                .iter()
                .find_map(|r| location_from_top(r.stack_top.as_deref()));
            if let (Some(src), Some(loc)) = (&ev.crate_src, loc.clone()) {
                if let Some((looked, line)) = split_location(&loc) {
                    let conds = crate::lang::rust::panic_table::documented_panic_at(
                        &src.display().to_string(),
                        &looked,
                        line,
                    );
                    if !looked.contains("fuzz_targets")
                        && panic_category(&message).map(|c| conds.contains(&c)).unwrap_or(false)
                    {
                        return Ok(Triage {
                            verdict: Verdict::HarnessError,
                            anchor: format!("{loc}（文档承诺会 panic 的 API）"),
                            repro_command: Some(repro_command),
                            replay_summary: Some(replay_summary),
                            rationale: format!(
                                "panic 落在 {} 的文档承诺范围内（***Panics***）：契约违约按 harness 处理。原文：{}",
                                looked,
                                truncate(&message)
                            ),
                            hint,
                            attribution: Attribution::default(),
                            ub_kind: String::new(),
                            doc_mismatch: false,
                        });
                    }
                }
            }
            Ok(Triage {
                verdict: Verdict::Unclassified,
                anchor: format!("无 panic 行；exit={:?}", ev.replays[0].exit_code),
                repro_command: Some(repro_command),
                replay_summary: Some(replay_summary),
                rationale: "没有 panic 位置，无法锚定契约；**未定性**，不得当成真缺陷也不得吞掉"
                    .to_string(),
                hint,
                attribution: Attribution::default(),
                ub_kind: String::new(),
                doc_mismatch: false,
            })
        }
    }
}

/// 无 `panicked at` 的崩溃（Rust `-C panic=abort`、C 的 SEGV / `abort()`）的归因。
///
/// 判据只有一条：**第一个用户帧**（ASan 帧，已过滤运行时帧）。落在 harness →
/// harness 违约；落在其它源码 → 库契约候选。没有帧就返回 `None`（交给上层按
/// "证据不足"处理，绝不默认判 harness）。
///
/// 为什么必须单独一条：这类崩溃不打印 `panicked at`，而"没有 panic 原文"很容易被
/// 当成"harness 写错了"——真崩溃会因此被静默吞掉。
fn abort_attribution(ev: &CrashEvidence) -> Option<Attribution> {
    // 注意不能用 `first_user_frame_location`：它会跳过 harness 帧（那是"库锚点"的语义），
    // 而这里要判的恰恰是"第一帧是不是 harness"。
    let mut loc: Option<String> = None;
    'replays: for replay in &ev.replays {
        for text in [
            replay.message.as_deref(),
            replay.stack_top.as_deref(),
            replay.raw_stderr.as_deref(),
        ] {
            let Some(text) = text else { continue };
            if let Some(frame) = asan_user_frames(text).into_iter().next() {
                loc = Some(frame);
                break 'replays;
            }
        }
    }
    let loc = loc?;
    if is_harness_path(&loc) {
        return Some(Attribution::harness_violation(format!(
            "无 panic 行；崩溃帧只在 harness：{loc}"
        )));
    }
    Some(Attribution::library_contract(format!(
        "无 panic 行（abort/信号型崩溃）；按 ASan 帧归因到库帧 {loc}"
    )))
}

/// 语义归因：只看证据，不改变机械 Verdict。
fn classify_attribution(ev: &CrashEvidence, t: &Triage) -> Attribution {
    // 1) oracle 断言失败：断言本身写在 harness 里，所以失败帧在 `fuzz_targets/` 是常态。
    //    它只证明"期望值与实际值不等"，证明不了"库违反了契约"——期望值可能来自
    //    harness 自建模型（std 参照实现、手写期望）。2026-11-28 arrayvec 实测：
    //    `pop_at` 是 drain/shift 语义，harness 拿 `Vec::swap_remove` 当期望值，
    //    却被判成 library-contract（假阳性）。没有库侧帧就只到 suspected。
    if let Some(failure) = detect_oracle_failure(ev) {
        let marker_only = failure.marker_only;
        // **收紧自声明通道**（2026-11-28 复核 agent-136）：`ORACLE:` 前缀是 LLM 自己写进
        // 断言消息的，任意断言都能带；而 `oracle-assert` 在 `HARD_EVIDENCE_KINDS` 白名单里，
        // 于是一条"模型认为这该成立"的断言可以冒充结构化硬证据。要求 harness 源码里
        // 有 `ORACLE-SOURCE:` 出处（库文档/测试），否则只到 suspected。
        let has_source = ev
            .harness_src
            .as_ref()
            .and_then(|p| std::fs::read_to_string(p).ok())
            // 判据只有一份：`lang/rust/oracle_source::has_wellformed_source`
            // （自由文本 `docs: …` 不算出处；形态合法的 `path:line` 才算）。
            .map(|t| crate::lang::rust::oracle_source::has_wellformed_source(&t))
            .unwrap_or(false);
        if !marker_only && !has_source {
            return Attribution {
                kind: AttributionKind::Unknown,
                oracle: None,
                code: "oracle_no_source".to_string(),
                reason: format!(
                    "oracle 断言失败（{}）但 harness 里没有 `ORACLE-SOURCE:` 出处：\
                     期望值是模型自声明，不能升格成硬证据，进 suspected",
                    oracle::kind_name(failure.kind)
                ),
            };
        }
        // **机械判决优先**（2026-11-28 复评 B5）：ContractPanic / harness 源码行已经被
        // 机械判定成 harness 违约时，oracle 启发式不能把它降级成 unknown —— 那会让
        // "该重写 harness"和"该上报库"两个动作失去判据。
        if t.verdict == Verdict::HarnessError {
            return Attribution {
                kind: AttributionKind::HarnessViolation,
                oracle: Some(failure.kind),
                code: "harness_frame".to_string(),
                reason: format!(
                    "oracle 断言失败（{}）但机械判定已是 harness 违约（锚点 {}）",
                    oracle::kind_name(failure.kind),
                    t.anchor
                ),
            };
        }
        let locations = panic_locations(ev);
        if !locations.iter().any(|loc| !is_harness_path(loc)) {
            return Attribution {
                kind: AttributionKind::Unknown,
                // marker-only 不给 oracle 盖章：`findings` 一见 oracle 就晋升成
                // `oracle-assert` 可信证据种类，用注释盖章是同一类"无证据冒充证据"。
                oracle: if marker_only { None } else { Some(failure.kind) },
                code: if marker_only {
                    "oracle_marker_only".to_string()
                } else {
                    "harness_model_expected".to_string()
                },
                reason: format!(
                    "oracle 断言失败（{}）但失败帧在 harness（{}）：期望值可能来自 harness 自建模型，缺库侧证据，进 suspected",
                    oracle::kind_name(failure.kind),
                    locations.first().map(String::as_str).unwrap_or("<无位置>")
                ),
            };
        }
        return Attribution {
            kind: AttributionKind::LibraryContract,
            oracle: Some(failure.kind),
            code: "library_frame".to_string(),
            reason: format!(
                "oracle 断言失败（{}）：{}",
                oracle::kind_name(failure.kind),
                failure.message
            ),
        };
    }

    let message = ev
        .replays
        .iter()
        .find_map(|r| r.message.clone())
        .unwrap_or_default();
    let lowered = message.to_lowercase();
    if lowered.contains("could not compile") || message.contains("error[E") {
        return Attribution::harness_violation("编译失败：harness 源码不可编译");
    }

    let locations = panic_locations(ev);
    // 2) 只在 harness 帧崩：harness 自己的问题。
    if !locations.is_empty() && locations.iter().all(|loc| is_harness_path(loc)) {
        return Attribution::harness_violation(format!(
            "panic 只出现在 harness 帧：{}",
            locations.first().map(String::as_str).unwrap_or("<未知>")
        ));
    }
    // 3) 有 ASan/abort 帧但没有 panic 行：Rust `-C panic=abort`、C 的 SEGV/abort() 都不打印
    //    `panicked at`。位置照样能锚定——**不能因为"没有 panic 原文"就判 harness 违约**，
    //    那是把真崩溃误伤成 harness 错（红线）。
    if locations.is_empty() {
        if let Some(a) = abort_attribution(ev) {
            return a;
        }
    }
    // 4) 早期崩溃：没有 panic 原文也没有栈。**被信号打断**只说明证据不足，
    //    不能据此判 harness 违约（真崩溃会被静默吞掉）。
    if message.trim().is_empty() && locations.is_empty() {
        let exit = ev.replays.first().map(|r| r.exit_code).unwrap_or(0);
        if exit < 0 || exit >= 128 {
            return Attribution::unknown_code(
                "early_signal",
                format!("被信号打断（exit={exit}）但没有可定位的原文：证据不足，进 suspected"),
            );
        }
        return Attribution::harness_violation("没有 panic 原文/栈（early crash），视为 harness 侧问题");
    }
    // 4) 已机械判为 harness 违约（文档契约 panic / harness 源码）。
    if t.verdict == Verdict::HarnessError {
        return Attribution::harness_violation("机械判定为 harness 违约（契约 panic 或 harness 源码）");
    }
    // 5) Flaky：语义不定，保持 Unknown。
    if t.verdict == Verdict::Flaky {
        return Attribution::unknown_code("flaky", "非确定性崩溃，语义归因待定");
    }
    // 6) 库帧 panic：文档没有 # Panics => 库契约候选。
    if let Some(loc) = locations.first() {
        if !is_harness_path(loc) {
            if let Some((file, line)) = location_file_line(loc) {
                let documented = match &ev.crate_src {
                    Some(src) => !documented_panic_at(&src.display().to_string(), &file, line)
                        .is_empty(),
                    None => false,
                };
                if documented {
                    return Attribution::harness_violation(format!(
                        "库帧 {loc} 的文档声明了 # Panics：调用方违约"
                    ));
                }
                return Attribution::library_contract(format!(
                    "panic 落在库帧 {loc}，且该函数文档未声明 # Panics"
                ));
            }
        }
    }
    // 7) 机械判了 candidate/library-bug，但一个库帧都解析不出来：位置证据不足。
    //    以前这里直接判 library-contract —— 那等于"没有库内证据也算库的缺陷"。
    if matches!(t.verdict, Verdict::Candidate | Verdict::LibraryBug) {
        return Attribution::unknown_code(
            "no_library_frame",
            "机械判定为疑似库缺陷，但没有任何可解析的库帧：位置证据不足，进 suspected",
        );
    }
    Attribution::unknown_code("no_text", "证据不足，无法做语义归因")
}

/// 从重放日志里取**第一个用户帧**的 `文件:行`。
///
/// ASan 报告的头一行是 `==PID==ERROR: AddressSanitizer: ...`，不含位置；
/// 真正的定位在 `#N 0x... in func path:line` 的帧行里。
fn first_user_frame_location(ev: &CrashEvidence) -> Option<String> {
    for replay in &ev.replays {
        // **必须也扫 raw_stderr**：ASan 的栈在完整输出里，`stack_top` 只有 ERROR 行
        // （2026-11-30 实测：漏了它 → `first_user_frame_location` 恒 None → 锚点退化成
        // ASan 标题 → findings 判 anchor_in_src=false → 真库越界写永远进不了 confirmed）。
        for text in [
            replay.message.as_deref(),
            replay.stack_top.as_deref(),
            replay.raw_stderr.as_deref(),
        ] {
            let Some(text) = text else { continue };
            for frame in asan_user_frames(text) {
                // 只认**库帧**：harness 源码行不是"库漏洞的位置"。
                if is_harness_path(&frame) {
                    continue;
                }
                if let Some((file, line)) = location_file_line(&frame) {
                    return Some(format!("{file}:{line}"));
                }
            }
        }
    }
    None
}

/// 从证据里找 oracle 失败：优先 canonical 日志消息，其次老 harness 的源码标记。
fn detect_oracle_failure(ev: &CrashEvidence) -> Option<OracleFailure> {
    let mut log = String::new();
    for replay in &ev.replays {
        if let Some(message) = &replay.message {
            log.push_str(message);
            log.push('\n');
        }
        if let Some(top) = &replay.stack_top {
            log.push_str(top);
            log.push('\n');
        }
    }
    if let Some(failure) = oracle::parse_oracle_failures(&log).into_iter().next() {
        return Some(failure);
    }

    // 老 harness 只有 `// ORACLE:<kind>` 标记、没有 canonical 消息：
    // 只有 panic 确实落在 harness 帧时才认（否则标记可能只是没被触发的意图）。
    let locations = panic_locations(ev);
    if !locations.iter().any(|loc| is_harness_path(loc)) {
        return None;
    }
    let path = ev.harness_src.as_ref()?;
    let source = std::fs::read_to_string(path).ok()?;
    let kind = *oracle::markers_in_source(&source).first()?;
    Some(OracleFailure {
        kind,
        // **不合成 canonical 消息**：源码注释不是本次失败的消息，合成出来的字符串
        // 会让人以为"消息里真出现了 ORACLE 前缀"。
        message: format!("（仅源码标记 / 无 ORACLE 消息）{}", oracle::kind_name(kind)),
        location: locations.first().cloned(),
        marker_only: true,
    })
}

/// 收集 panic 位置（显式 panic_at + 三次重放栈顶），去重保序。
/// 从 ASan/crash 日志里按顺序抽"用户帧"（`file:line`），跳过 sanitizer/运行时帧。
///
/// ASan 行格式：`    #1 0x5555 in json_object_new /path/x.c:464:30`
/// 是不是 C 运行时/系统库的帧（不是"库自己的代码"）。
///
/// libc 的内联路径不带 `/lib/` 前缀（例如 `nptl/./nptl/pthread_kill.c:43`、
/// `assert/./assert/assert.c:94`、`stdlib/./stdlib/abort.c:79`），
/// 只挡 `/lib/` 会把 abort/assert 的 libc 帧当成库帧——锚点就会指向 libc。
fn is_runtime_frame(loc: &str) -> bool {
    if loc.contains("libclang_rt")
        || loc.contains("/lib/")
        || loc.contains("/usr/lib/")
        || loc.contains("/lib64/")
        || loc.contains(".so")
        // **libc/libstdc++ 的内联包装帧**（2026-11-30 yalantinglibs 实测）：
        // `memcpy /usr/include/x86_64-linux-gnu/bits/string_fortified.h:29` 被当成
        // "库帧"锚点 → `anchor_in_src=false` → 一条真实的 iguana 堆越界写永远停在
        // candidate。这类帧必须跳过，锚点才会落到 `iguana/pb_reader.hpp:244`。
        || loc.contains("/usr/include/")
        || loc.contains("string_fortified")
        || loc.to_ascii_lowercase().contains(".s:")
    {
        return true;
    }
    const GLIBC_PREFIXES: &[&str] = &[
        "nptl/",
        "assert/",
        "stdlib/",
        "signal/",
        "sysdeps/",
        "stdio-common/",
        "malloc/",
        "csu/",
        "string/",
        "include/",
        "../sysdeps/",
        "sysdeps/",
        "bits/",
    ];
    GLIBC_PREFIXES.iter().any(|p| loc.starts_with(p))
}

fn asan_user_frames(log: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for line in log.lines() {
        let Some(pos) = line.find(" in ") else { continue };
        let rest = &line[pos + 4..];
        // **按最后一个 `" /"` 切分**（C++ demangle 后的函数名里可以有空格：
        // `void iguana::from_pb<Mixed>(...)  /src/.../pb_reader.hpp:244`）。
        // 旧实现取 `split_whitespace()` 的前两个词，遇到 C++ 函数名就把
        // `iguana::from_pb<...>` 当成"位置"→ 无法解析 → 整帧被丢掉，最终锚点
        // 落到 harness 帧或 libc 包装帧（2026-11-30 yalantinglibs 实测）。
        let Some(slash) = rest.rfind(" /") else { continue };
        let func = rest[..slash].trim();
        let loc = rest[slash + 1..].trim();
        if func.starts_with("__asan")
            || func.starts_with("__ubsan")
            || func.starts_with("__interceptor")
            || func.starts_with("__lsan")
            || func.contains("fuzzer::")
            || func == "main"
            || func == "_start"
        {
            continue;
        }
        if is_runtime_frame(loc) {
            continue;
        }
        // 只要 `文件:行`（去掉列）
        let mut parts = loc.rsplitn(3, ':');
        let (_col, line_no, file) = (parts.next(), parts.next(), parts.next());
        let (Some(line_no), Some(file)) = (line_no, file) else { continue };
        if !line_no.chars().all(|c| c.is_ascii_digit()) || file.is_empty() {
            continue;
        }
        let norm = format!("{file}:{line_no}");
        if !out.contains(&norm) {
            out.push(norm);
        }
    }
    out
}

#[cfg(test)]
mod libc_frame_anchor_tests {
    use super::*;

    #[test]
    fn asan_user_frames_skip_libc_wrapper_and_pick_library_frame() {
        // 2026-11-30 yalantinglibs 真实形态：memcpy 的 libc 包装帧不能被当成库锚点。
        let log = "    #0 0x1 in __asan_memcpy (/h+0x1)\n\
    #1 0x2 in memcpy /usr/include/x86_64-linux-gnu/bits/string_fortified.h:29:10\n\
    #2 0x3 in iguana::from_pb /src/include/ylt/iguana/pb_reader.hpp:244:5\n";
        let frames = asan_user_frames(log);
        assert_eq!(
            frames,
            vec!["/src/include/ylt/iguana/pb_reader.hpp:244".to_string()],
            "{frames:?}"
        );
    }

    #[test]
    fn assembly_frames_are_runtime() {
        assert!(is_runtime_frame("memmove-vec-unaligned-erms.S:373"));
        assert!(!is_runtime_frame("pb_reader.hpp:244"));
    }
}

/// 崩溃是不是 **harness 自己的锅**。
///
/// 判据：第一个用户帧落在 harness 源里 → 是。
/// 泄漏特例：分配栈里前几帧出现 harness（库只是分配器包装）→ 是（调用方没释放）。
pub fn crash_is_harness_defect(log: &str) -> Option<String> {
    let frames = asan_user_frames(log);
    if frames.is_empty() {
        return None;
    }
    if is_harness_path(&frames[0]) {
        return Some(frames[0].clone());
    }
    let is_leak = log.contains("LeakSanitizer") || log.contains("leaked in");
    if is_leak {
        if let Some(f) = frames.iter().take(4).find(|f| is_harness_path(f)) {
            return Some(f.clone());
        }
    }
    // UAF：如果**释放点**在 harness 里，很可能是 harness 释放了库的借用指针
    //（例：readline 的 get_history_event 在部分路径 return e->line，不是拷贝）。
    // 使用点在库、释放点在 harness → 归属可疑，不能算库漏洞。
    if log.contains("heap-use-after-free") {
        if let Some(free_at) = freed_by_frame(log) {
            if is_harness_path(&free_at) {
                return Some(free_at);
            }
        }
    }
    // **对象归属**（2026-11-26 复核）：`stack-use-after-scope` / `stack-buffer-*` 会打印
    // `Address … located in stack of thread T0 … in frame #N <path>` —— 这是**对象所有者**
    // 的栈帧，不是使用点。使用点在库内、对象属于 harness 栈帧，就是 harness 生命周期缺陷
    //（vim r1 第 4 路：`VTermScreenCallbacks cbs` 声明在块内，使用点在 libvterm）。
    // 旧实现没有这一路，所以这种"帧全在库内"的 harness 缺陷永远判不出来。
    //
    // **只对 `stack-use-after-scope` 做对象归属判定**（2026-11-26 复核 blocker）：
    // `stack-buffer-overflow` / `underflow` 的"对象所有者=harness 栈帧"**不能**单独
    // 作为归咎依据——库写入调用方提供的定长栈缓冲越界，恰恰是**真漏洞**（真实调用方
    // 也会这么传）。这类仍按"证据不足 → 待人工核查"处理，不降成契约档。
    if log.contains("stack-use-after-scope") {
        if let Some(owner) = frame_after_marker(log, &["located in stack of thread", "in frame #"]) {
            if is_harness_path(&owner) {
                return Some(owner);
            }
        }
        // 有的版本只写 `Address ... is located in stack of thread`，用更宽的标记兜底。
        if let Some(owner) = frame_after_marker(log, &["is located in stack"]) {
            if is_harness_path(&owner) {
                return Some(owner);
            }
        }
    }
    // MSan 的 origin：`Uninitialized value was created by an allocation of 'x' in the stack
    // frame of ...`；对象在 harness 栈上、使用在库内 → harness 缺陷。
    if log.contains("Uninitialized value was created by") {
        if let Some(owner) = frame_after_marker(log, &["Uninitialized value was created by"]) {
            if is_harness_path(&owner) {
                return Some(owner);
            }
        }
    }
    None
}

/// 从某个标记之后的若干行里取第一个用户帧（`path.c:line` 形式的 token）。
///
/// 用于 ASan 的 `located in stack of thread`（对象所有者）与 MSan 的
/// `Uninitialized value was created by`（origin）——两者语法同构：
/// 标记行之后是 `#N 0x... in <fn> <path>:<line>`。
fn frame_after_marker(log: &str, markers: &[&str]) -> Option<String> {
    let mut armed = false;
    for line in log.lines() {
        if !armed && markers.iter().any(|m| line.contains(m)) {
            armed = true;
            // 标记行本身可能就带帧（`… in frame #3 /path/x.c:12`），先就地试一次。
            if let Some(f) = source_token(line) {
                return Some(f);
            }
            continue;
        }
        if armed {
            if let Some(f) = source_token(line) {
                return Some(f);
            }
            if line.trim().is_empty() {
                return None;
            }
        }
    }
    None
}

/// 从一行里取第一个 `*.c:行` / `*.cc:行` / `*.cpp:行` / `*.rs:行` token。
fn source_token(line: &str) -> Option<String> {
    line.split_whitespace().find_map(|w| {
        let t = w.trim_matches(|c: char| c == ',' || c == ')' || c == ';');
        if (t.contains(".c:") || t.contains(".cc:") || t.contains(".cpp:") || t.contains(".rs:"))
            && t.rsplit(':').next().map(|n| n.chars().all(|c| c.is_ascii_digit())).unwrap_or(false)
        {
            Some(t.to_string())
        } else {
            None
        }
    })
}

/// 从 ASan 报告的 `freed by thread ... #N` 段里取第一个用户帧。
fn freed_by_frame(log: &str) -> Option<String> {
    let mut in_freed = false;
    for line in log.lines() {
        if line.contains("freed by thread") {
            in_freed = true;
            continue;
        }
        if in_freed {
            if let Some(f) = line.split_whitespace().find(|w| w.contains(".c:") || w.contains(".cc:"))
            {
                return Some(f.to_string());
            }
            // 下一段开始就停
            if line.contains("previously allocated by")
                || line.contains("==ERROR")
                || line.trim().is_empty()
            {
                return None;
            }
        }
    }
    None
}


/// 栈耗尽崩溃的归属：是库自己无界递归，还是 harness 自己递归/大栈块。
///
/// 为什么需要单开一条（2026-11-18 评审）：栈溢出时进程裸死，没有 panic 文本，
/// `crash_is_harness_defect` 是纯文本判据、永远返回 None，`stack_top` 也抽不到。
/// 必须用**确认重放后的 backtrace** 来判，而不是看日志文本。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StackOwner {
    /// 重复帧全是库符号 → 库自己递归无界（可上报的 CWE-674）。
    Library,
    /// 重复帧里有 harness 自己的符号 → harness 递归/大栈块，不是库的问题。
    Harness,
    /// 拿不到足够信息。
    Unknown,
}

/// 从 backtrace 文本判断栈耗尽的归属。
///
/// `library_markers`：库的源码路径片段（如 `src/`、crate 名）。
/// `harness_markers`：harness 的符号/路径片段（如 `LLVMFuzzerTestOneInput`、`harness_`）。
///
/// 判据（按专家给的顺序）：
/// 1. 找**连续重复的帧**（同一 PC/同一函数），那是递归本体；
/// 2. 重复帧里只要出现 harness 标记 → Harness；
/// 3. 重复帧全是库标记 → Library；
/// 4. 没有重复帧或标记都不匹配 → Unknown（不猜）。
pub fn classify_stack_exhaustion(
    backtrace: &str,
    library_markers: &[&str],
    harness_markers: &[&str],
) -> StackOwner {
    // 抽出所有帧行：形如 "#12 0x... in func file:line"
    let frames: Vec<&str> = backtrace
        .lines()
        .filter(|l| l.trim_start().starts_with('#'))
        .collect();
    if frames.len() < 3 {
        return StackOwner::Unknown;
    }
    // 找最长的"相邻重复"区段：用函数名（帧里第一个 `in` 之后到 `(` 之前）比较。
    let name_of = |line: &str| -> String {
        let after = line.splitn(2, " in ").nth(1).unwrap_or(line);
        after.split(['(', ' ']).next().unwrap_or("").trim().to_string()
    };
    let mut best: (usize, usize) = (0, 0); // (起点, 长度)
    let mut i = 0;
    while i < frames.len() {
        let mut j = i + 1;
        while j < frames.len() && name_of(frames[j]) == name_of(frames[i]) && !name_of(frames[i]).is_empty() {
            j += 1;
        }
        if j - i > best.1 {
            best = (i, j - i);
        }
        i = j;
    }
    // 递归至少要重复几次才算
    if best.1 < 3 {
        return StackOwner::Unknown;
    }
    let region: Vec<&str> = frames[best.0..best.0 + best.1].to_vec();
    let has_harness = region.iter().any(|l| harness_markers.iter().any(|m| l.contains(m)));
    if has_harness {
        return StackOwner::Harness;
    }
    let has_library = region.iter().any(|l| library_markers.iter().any(|m| l.contains(m)));
    if has_library {
        return StackOwner::Library;
    }
    StackOwner::Unknown
}


#[cfg(test)]
mod freed_by_tests {
    use super::*;

    /// 真实样本（readline r1）：释放点在 harness_0001.c:119，使用点在 history.c:208。
    #[test]
    fn uaf_freed_by_harness_is_ownership_suspect() {
        let log = "==ERROR: AddressSanitizer: heap-use-after-free on address 0x602000010c90\n\
                    #0 0x5555 in __interceptor_strlen\n\
                    #1 0x5555 in history_total_bytes /x/src/history.c:208:15\n\
                    #2 0x5555 in harness /x/build/harness_0001.c:165:4\n\
                    freed by thread T0 here:\n\
                    #0 0x5555 in __interceptor_free\n\
                    #1 0x5555 in harness /x/build/harness_0001.c:119:6\n";
        let got = crash_is_harness_defect(log);
        assert!(got.is_some(), "释放点在 harness → 应判归属可疑：{got:?}");
        assert!(got.unwrap().contains("harness_0001.c"));
    }

    /// 释放点也在库里 → 保持判库漏洞（返回 None）。
    #[test]
    fn uaf_freed_by_library_is_not_harness_defect() {
        let log = "==ERROR: AddressSanitizer: heap-use-after-free on address 0x6020\n\
                    #0 0x5555 in __interceptor_strlen\n\
                    #1 0x5555 in histexpand /x/src/histexpand.c:900:1\n\
                    freed by thread T0 here:\n\
                    #0 0x5555 in __interceptor_free\n\
                    #1 0x5555 in do_expand /x/src/histexpand.c:500:3\n";
        assert!(crash_is_harness_defect(log).is_none());
    }
}

#[cfg(test)]
mod runtime_frame_tests {
    use super::*;

    /// 真实样本（2026-11-16 CVE 复现）：abort 路径的 libc 帧不能被当库帧。
    #[test]
    fn libc_frames_are_not_library_frames() {
        assert!(is_runtime_frame("nptl/./nptl/pthread_kill.c:43"));
        assert!(is_runtime_frame("assert/./assert/assert.c:94"));
        assert!(is_runtime_frame("stdlib/./stdlib/abort.c:79"));
        assert!(is_runtime_frame("/lib/x86_64-linux-gnu/libc.so.6"));
        // 库自己的帧必须留下
        assert!(!is_runtime_frame("src/mux/muxinternal.c:193"));
        assert!(!is_runtime_frame("src/dec/webp_dec.c:322"));
    }
}

#[cfg(test)]
mod asan_anchor_tests {
    use super::*;
    use std::path::PathBuf;

    fn ev_with(text: &str) -> CrashEvidence {
        CrashEvidence {
            harness_id: "0002".into(),
            artifact: PathBuf::from("/x/crash-1"),
            binary: PathBuf::from("/x/fuzz_0002"),
            panic_at: None,
            replays: (0..3)
                .map(|i| Replay {
                    exit_code: 1,
                    stack_top: None,
                    message: Some(format!("=={}=={}
{text}", 2000 + i, "")),
                    raw_stderr: None,
                })
                .collect(),
            table_sha: "sha".into(),
            crate_src: None,
            harness_src: None,
        }
    }

    /// abort 型（Rust `panic=abort` / C 的 SEGV）：没有 panic 行，但有 ASan 帧 →
    /// 按帧归因到库；**不许**因为"没有 panic 原文"就判 harness 违约。
    #[test]
    fn abort_crash_without_panic_line_is_attributed_by_frame() {
        let stack = "==ERROR: AddressSanitizer: SEGV on unknown address 0x000000000000\n\
                     #0 0x5555 in decode_frame /x/src/dec/frame.c:88:7\n\
                     #1 0x5556 in harness_0002 /x/build/harness_0002.c:12:3\n";
        let ev = ev_with(stack);
        let a = abort_attribution(&ev).expect("有 ASan 帧就必须给出归因");
        assert_eq!(a.kind, AttributionKind::LibraryContract, "{a:?}");
        assert!(a.reason.contains("frame.c:88"), "{a:?}");
    }

    /// 帧只在 harness → harness 违约（真实 harness 的 unsafe 崩了，别赖库）。
    #[test]
    fn abort_crash_in_harness_is_harness_violation() {
        let stack = "==ERROR: AddressSanitizer: SEGV on unknown address\n\
                     #0 0x5555 in uh /x/build/fuzz_targets/harness_0002.rs:33:9\n";
        let ev = ev_with(stack);
        let a = abort_attribution(&ev).expect("有帧");
        assert_eq!(a.kind, AttributionKind::HarnessViolation, "{a:?}");
    }

    /// 没有帧 → 不给归因（上层按证据不足处理），不能凭空判 harness。
    #[test]
    fn abort_crash_without_frames_is_not_attributed() {
        let ev = ev_with("==ERROR: libFuzzer: deadly signal\n");
        assert!(abort_attribution(&ev).is_none());
    }

    /// 真实样本（2026-11-16 基准 D1，注入的 OOB 在 webp_dec.c:322）。
    #[test]
    fn asan_anchor_uses_first_user_frame() {
        let stack = "==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x6110\n\
                     #0 0x5555 in ParseHeadersInternal /x/src/dec/webp_dec.c:322:13\n\
                     #1 0x5555 in GetFeatures /x/src/dec/webp_dec.c:757:10\n";
        let got = first_user_frame_location(&ev_with(stack));
        assert_eq!(got.as_deref(), Some("/x/src/dec/webp_dec.c:322"), "{got:?}");
    }

    /// 只有 harness 帧 → 不产生库锚点。
    #[test]
    fn asan_anchor_ignores_harness_only_frames() {
        let stack = "#0 0x5555 in harness /x/build/harness_0002.c:33:10\n";
        assert!(first_user_frame_location(&ev_with(stack)).is_none());
    }
}

fn panic_locations(ev: &CrashEvidence) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut push = |candidate: Option<String>| {
        if let Some(text) = candidate {
            let normalized = normalize_location(&text);
            if !normalized.is_empty() && !out.contains(&normalized) {
                out.push(normalized);
            }
        }
    };
    push(ev.panic_at.clone());
    for replay in &ev.replays {
        push(replay.stack_top.clone());
    }
    out.retain(|loc| location_file_line(loc).is_some());
    out
}

/// 归一化位置串：去掉 `thread ... panicked at ` 前缀与尾随冒号。
fn normalize_location(raw: &str) -> String {
    let tail = match raw.rfind("panicked at ") {
        Some(idx) => raw
            .get(idx.saturating_add("panicked at ".len())..)
            .unwrap_or(raw),
        None => raw,
    };
    tail.trim().trim_end_matches(':').to_string()
}

/// `file:line` / `file:line:col` -> `(file, line)`。
fn location_file_line(loc: &str) -> Option<(String, usize)> {
    let raw = normalize_location(loc);
    let mut parts = raw.rsplitn(3, ':');
    let col = parts.next()?;
    let maybe_line = parts.next()?;
    let maybe_file = parts.next();
    if let (Some(file), Ok(_col), Ok(line)) = (
        maybe_file,
        col.parse::<usize>(),
        maybe_line.parse::<usize>(),
    ) {
        return Some((file.to_string(), line));
    }
    let (file, line) = raw.rsplit_once(':')?;
    let line = line.parse::<usize>().ok()?;
    Some((file.to_string(), line))
}

/// 是否是 harness 自己的源码帧。
fn is_harness_path(loc: &str) -> bool {
    let normalized = loc.replace('\\', "/");
    normalized.contains("fuzz_targets")
        || normalized.contains("harness_")
        || normalized.contains("/harnesses/")
}

/// 从 panic 原文推修复提示（**只做提示，不改判决**）。
pub fn hint_for(message: &str) -> String {
    let m = message.to_lowercase();
    if m.contains("capacityerror") || m.contains("insufficient capacity") || m.contains("capacity") {
        return "违反容量前置条件：调用前用 `remaining_capacity()` / `try_*` 判断，\n\
                不要用 `is_full()`（剩余 1 字节时它不算满，塞 2 字节就溢出）"
            .to_string();
    }
    if m.contains("out of bounds") || m.contains("index") {
        return "索引越界：调用前 clamp 到 `0..=len`（插入类）或 `< len`（索引类）".to_string();
    }
    if m.contains("utf-8") || m.contains("utf8") || m.contains("char boundary") {
        return "UTF-8 边界：先 `is_char_boundary(idx)`，或只按整字符推进".to_string();
    }
    if m.contains("unreachable") || m.contains("slice index") {
        return "切片索引越界：检查范围端点与 len 的关系".to_string();
    }
    "按 panic 原文定位失败的前置条件，不要绕过".to_string()
}

fn truncate(s: &str) -> String {
    let t: String = s.chars().take(200).collect();
    if t.is_empty() {
        "<无 message>".to_string()
    } else {
        t
    }
}

// 解析实现统一在 faio-core::fuzzlog（M9），这里只保留对外 re-export。
pub use faio_core::fuzzlog::{location_from_top, message_from_text, normalize_top};

/// panic message -> 类别（用于与文档承诺比对）。
pub fn panic_category(message: &str) -> Option<crate::lang::rust::panic_table::DocCondition> {
    use crate::lang::rust::panic_table::DocCondition;
    let m = message.to_lowercase();
    if m.contains("index") || m.contains("out of bounds") || m.contains("range") || m.contains("slice") {
        return Some(DocCondition::Index);
    }
    if m.contains("capacity") || m.contains("insufficient") || m.contains("full") {
        return Some(DocCondition::Capacity);
    }
    if m.contains("char boundary") || m.contains("utf-8") || m.contains("utf8") {
        return Some(DocCondition::Utf8);
    }
    if m.contains("overflow") || m.contains("underflow") || m.contains("attempt to") {
        return Some(DocCondition::Arithmetic);
    }
    None
}

/// `file:line[:col]` -> `(file, line)`。
fn split_location(anchor: &str) -> Option<(String, usize)> {
    let (file, rest) = anchor.rsplit_once(':')?;
    let (file, line) = match rest.parse::<usize>() {
        Ok(n) => (file, n),
        Err(_) => {
            let (f, l) = file.rsplit_once(':')?;
            (f, l.parse::<usize>().ok()?)
        }
    };
    Some((file.to_string(), line))
}

fn format_replays(replays: &[Replay]) -> String {
    replays
        .iter()
        .enumerate()
        .map(|(i, r)| {
            format!(
                "#{} exit={} top={}",
                i + 1,
                r.exit_code,
                // 必须归一化：否则报告里打印的是 `==16524==`、`==16533==`（pid 不同），
                // 人读会以为"三次栈顶不同 = 不稳定"，实际判定走的是归一化后的值。
                normalize_top(r.stack_top.as_deref())
            )
        })
        .collect::<Vec<_>>()
        .join(" | ")
}

/// Repair 指令（M5 版）：带 diff 摘要栏，并对 Candidate 明确"不许加 guard"。
pub fn render_repair(t: &Triage, harness_id: &str, crash_artifact: &str) -> String {
    let mut s = format!("# Repair 指令：harness_{harness_id}\n\n");
    s.push_str(&format!("- 判定：`{}`\n", t.verdict.label()));
    s.push_str(&format!("- 语义归因：`{}`\n", t.attribution.kind.label()));
    match t.attribution.oracle {
        Some(oracle) => s.push_str(&format!("- oracle：`{}`\n", crate::oracle::kind_name(oracle))),
        None => s.push_str("- oracle：无\n"),
    }
    s.push_str(&format!("- 归因理由：{}\n", t.attribution.reason));
    s.push_str(&format!("- 机械锚点：{}\n", t.anchor));
    s.push_str(&format!(
        "- 复现命令：{}\n",
        t.repro_command.as_deref().unwrap_or("<无>")
    ));
    s.push_str(&format!(
        "- 三次重放：{}\n",
        t.replay_summary.as_deref().unwrap_or("<无>")
    ));
    s.push_str(&format!("- crash artifact：{crash_artifact}\n"));
    s.push_str(&format!("- 理由：{}\n", t.rationale));

    s.push_str(&format!("- 修复提示：{}\n", t.hint));
    s.push_str(&format!(
        "- panic 原文：{}\n",
        t.anchor // anchor 里没有原文，原文在 rationale
    ));
    s.push_str("\n## Repair 硬约束（验收目标按判定分开，**互为镜像**）\n\n");
    match t.verdict {
        Verdict::HarnessError => {
            s.push_str(
                "1. 这是 harness 违约：按锚点改 harness（容量判断 / clamp 索引 / 边界检查）。\n\
                 2. **验收：该 crash 输入必须 exit=0 不再崩**，且新 campaign `execs >= 1e4` 且有汇总统计。\n\
                 3. 不许为了「保住崩溃」加 guard——那是把问题藏起来。\n",
            );
        }
        Verdict::Candidate | Verdict::LibraryBug => {
            s.push_str(
                "1. **不许加 guard 把崩溃吞掉**：这是疑似真缺陷，必须保留触发路径。\n\
                 2. 修复只能是「让 campaign 继续跑」（catch_unwind 包住该调用），同时把复现命令写进报告。\n\
                 3. **验收：该 crash 输入必须仍可复现**；如果不再崩溃，立即按「缺陷复现失效」上报，不要当成修好了。\n",
            );
        }
        Verdict::Flaky => {
            s.push_str(
                "1. 非确定性：先固定输入重放 10 次，记录栈顶分布。\n\
                 2. 不要用 guard 掩盖；优先找未初始化读 / UB。\n",
            );
        }
        Verdict::Unclassified => {
            s.push_str(
                "1. **未定性**：没有 panic 原文，可能是信号/ASan 而不是 Rust panic。\n\
                 2. 先做最小化 + `gdb --args` 取栈；**不许**给出病因判断（容量/越界/UB 都不许猜）。\n\
                 3. 在定性之前，harness 只能加 catch_unwind 让 campaign 继续，并保留复现命令。\n",
            );
        }
    }
    s.push_str(
        "\n## 改动摘要（必须填写）\n\n\
         - 改了哪几行：\n\
         - 为什么：\n\
         - 触发路径是否仍可复现（是/否）：\n",
    );
    s
}

/// 修复后自证：下一轮该槽必须 `Measured` 且 `execs >= 1e4`。
pub fn verify_fixed(measured: bool, execs: u64) -> bool {
    measured && execs >= 10_000
}

    #[test]
    fn crash_in_harness_frame_is_harness_defect_not_candidate() {
        // 真实 libwebp 栈：触发帧是 harness 自己的 build()
        let log = "==1==ERROR: AddressSanitizer: stack-buffer-overflow on address 0x7fff\n\
    #0 0x55 in __asan_memcpy (/x+0x1) (BuildId: aa)\n\
    #1 0x55 in build /runs/x/src/build/harness_0002.c:123:14\n\
    #2 0x55 in harness /runs/x/src/build/harness_0002.c:184:5\n";
        let f = crash_is_harness_defect(log).expect("应判 harness 缺陷");
        assert!(f.contains("harness_0002.c"), "{f}");
        // 库帧触发 → 不是 harness 缺陷
        let lib = "ERROR: AddressSanitizer: heap-buffer-overflow\n\
    #0 0x55 in __asan_memcpy (/x+0x1)\n\
    #1 0x55 in WebPDecode /runs/x/src/dec/vp8_dec.c:900:3\n";
        assert_eq!(crash_is_harness_defect(lib), None);
        // 泄漏特例：分配栈里出现 harness → 调用方没释放
        let leak = "ERROR: LeakSanitizer: detected memory leaks\n\
    #0 0x55 in malloc (/x+0x1)\n\
    #1 0x55 in json_object_new /runs/x/src/json_object.c:464:30\n\
    #4 0x55 in deepen_2 /runs/x/src/build/harness_0002.c:138:44\n";
        assert!(crash_is_harness_defect(leak).is_some(), "泄漏应判 harness");
    }

#[cfg(test)]
mod tests {

    /// 回归（2026-11-23 某 C 多媒体库实测）：库自己的 fatal 输出必须能取到锚点。
    #[test]
    fn anchor_from_fatal_parses_library_fatal_handler() {
        let t = "Fatal error bs->nbBits==8 file utils/bitstream.c line 621, exiting\n";
        assert_eq!(anchor_from_fatal(t).as_deref(), Some("utils/bitstream.c:621"));
        assert_eq!(anchor_from_fatal("no fatal here"), None);
        assert_eq!(anchor_from_fatal("Fatal error x file  line 1"), None);
    }

    /// 回归：UBSan 报告必须能定锚（2026-11-21 实测）。
    ///
    /// UBSan 输出形态：`<file>:<line>:<col>: runtime error: ...`
    /// 既没有 `panicked at` 也没有 `==PID==ERROR:` 前缀 → 原来落到
    /// `unclassified`、锚点写"无 panic 行"。
    #[test]
    fn anchor_from_ubsan_extracts_location() {
        let real = "/home/wlk/runs/libheif-v11/src/libheif/api/libheif/heif_encoding.cc:53:29: \
                    runtime error: load of value 65535, which is not a valid value for type \
                    'heif_compression_format'\n\
                    SUMMARY: UndefinedBehaviorSanitizer: undefined-behavior \
                    /home/wlk/runs/libheif-v11/src/libheif/api/libheif/heif_encoding.cc:53:29 in \n";
        assert!(crate::triage::is_ubsan_report(real));
        assert_eq!(
            crate::triage::anchor_from_ubsan(real).as_deref(),
            Some("/home/wlk/runs/libheif-v11/src/libheif/api/libheif/heif_encoding.cc:53"),
            "必须取出 file:line"
        );

        // 反例：普通 assert / ASan 报告不该被当 UBSan
        let asan = "==123==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x50\n";
        assert!(!crate::triage::is_ubsan_report(asan));
        assert!(crate::triage::anchor_from_ubsan(asan).is_none());

        // 反例：没有路径的 runtime error 不能瞎定锚
        assert!(crate::triage::anchor_from_ubsan("runtime error: division by zero").is_none());
    }

    /// 回归：glibc 的 assert 失败行要能把 `file:line` 救回来。
    ///
    /// 原来 Signal 类崩溃在 `!is_hard_evidence()` 处提前返回，
    /// CDialect 算出的位置全被丢弃 → 报告写"无 panic 行"
    /// （2026-11-19 实测：某 C/C++ 媒体库 的 pixel_image.cc:2729 就是这么丢的）。
    #[test]
    fn assert_anchor_is_recovered_from_glibc_line() {
        let text = "harness_0002: /src/libheif/pixelimage.cc:2729: void X::f(): \
                    Assertion `desc' failed.";
        let a = anchor_from_assert(text);
        assert_eq!(a.as_deref(), Some("/src/libheif/pixelimage.cc:2729"));
    }

    #[test]
    fn assert_anchor_ignores_lines_without_location() {
        assert_eq!(anchor_from_assert("==1== ERROR: libFuzzer: deadly signal"), None);
        assert_eq!(anchor_from_assert("no assert here"), None);
    }

    /// 归属判据：重复帧全是库符号 → 库；出现 harness 符号 → harness。
    #[test]
    fn stack_owner_separates_library_from_harness() {
        let lib_bt = "\
#0  0x1 in hb_ot_layout_apply (/src/hb-ot-layout.cc:100)
#1  0x2 in hb_ot_layout_apply (/src/hb-ot-layout.cc:101)
#2  0x3 in hb_ot_layout_apply (/src/hb-ot-layout.cc:102)
#3  0x4 in hb_ot_layout_apply (/src/hb-ot-layout.cc:103)
#4  0x5 in main (/main.c:1)
";
        assert_eq!(
            classify_stack_exhaustion(lib_bt, &["/src/"], &["LLVMFuzzerTestOneInput"]),
            StackOwner::Library
        );

        let h_bt = "\
#0  0x1 in recurse (/harnesses/harness_0001.c:9)
#1  0x2 in recurse (/harnesses/harness_0001.c:9)
#2  0x3 in recurse (/harnesses/harness_0001.c:9)
#3  0x4 in recurse (/harnesses/harness_0001.c:9)
";
        assert_eq!(
            classify_stack_exhaustion(h_bt, &["/src/"], &["harness_"]),
            StackOwner::Harness
        );

        // 帧太少 / 没有重复 → 不猜
        assert_eq!(
            classify_stack_exhaustion("#0 0x1 in a (a.c:1)\n", &["/src/"], &["harness_"]),
            StackOwner::Unknown
        );
    }

    fn c_evidence_with_asan() -> CrashEvidence {
        let top = "==1234==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x6020000000d0";
        CrashEvidence {
            harness_id: "0001".to_string(),
            artifact: PathBuf::from("/out/crash-1"),
            binary: PathBuf::from("/src/build/fuzz_0001"),
            panic_at: None,
            replays: (0..3)
                .map(|_| Replay {
                    exit_code: 1,
                    stack_top: Some(top.to_string()),
                    message: Some(
                        "    #0 0x1 in parse /src/src/parse.c:77:11".to_string(),
                    ),
                    raw_stderr: None,
                })
                .collect(),
            table_sha: "x".to_string(),
            crate_src: Some(PathBuf::from("/src")),
            harness_src: Some(PathBuf::from("/src/build/harness_0001.c")),
        }
    }

    #[test]
    fn c_sanitizer_memory_error_becomes_library_bug_with_dialect() {
        let ev = c_evidence_with_asan();
        let table = PanicTable::default();
        let d = crate::lang::c::crash::CDialect { src_marker: Some("/src") };

        // 没有方言时：没有 panic 原文 → Unclassified（现状）
        let plain = triage_with(&ev, &table, None).expect("triage");
        assert_eq!(plain.verdict, Verdict::Unclassified);

        // 带 C 方言：ASan 内存错误 + 库帧 → LibraryBug（确定）
        let upgraded = triage_with(&ev, &table, Some(&d)).expect("triage");
        assert_eq!(
            upgraded.verdict,
            Verdict::LibraryBug,
            "ASan 堆溢出是硬证据，不该停在疑似：{}",
            upgraded.rationale
        );
        assert!(upgraded.anchor.contains("parse.c:77"), "{}", upgraded.anchor);
        assert!(upgraded.rationale.contains("heap-buffer-overflow"));
    }

    /// D2 的替身：heap-buffer-overflow **WRITE** 也必须判库缺陷，锚点落在库文件。
    /// （省掉一次 campaign：campaign 只多验证了"能跑"，分类逻辑用日志就能钉死。）
    #[test]
    fn write_oob_is_library_bug() {
        let top = "==1==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x6020";
        let mut ev = c_evidence_with_asan();
        for r in ev.replays.iter_mut() {
            r.stack_top = Some(top.to_string());
            r.message = Some(
                "==1==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x6020\n\
                 WRITE of size 8 at 0x602000000010 thread T0\n\
                 #0 0x1 in ParseHeadersInternal /src/src/dec/webp_dec.c:322:13\n"
                    .to_string(),
            );
        }
        let d = crate::lang::c::crash::CDialect { src_marker: Some("/src") };
        let t = triage_with(&ev, &PanicTable::default(), Some(&d)).expect("triage");
        assert_eq!(t.verdict, Verdict::LibraryBug, "{}", t.rationale);
        assert!(t.anchor.contains("webp_dec.c:322"), "锚点={}", t.anchor);
    }

    /// D3 的替身：UAF 且**释放点也在库内** → 库缺陷（不是 harness 误用）。
    #[test]
    fn uaf_freed_in_library_is_library_bug() {
        let ev = c_evidence_with_asan();
        let log = "==1==ERROR: AddressSanitizer: heap-use-after-free on address 0x6020\n\
                   #0 0x1 in build_table /src/src/utils/huffman_utils.c:180:5\n\
                   freed by thread T0 here:\n\
                   #0 0x1 in free (/x+0x1)\n\
                   #1 0x1 in VP8LBuildHuffmanTable /src/src/utils/huffman_utils.c:214:9\n";
        // 释放点在库里 → 不是 harness 缺陷
        assert_eq!(crash_is_harness_defect(log), None, "释放点在库内不该判 harness");
        // 锚点应能抽到库帧
        let mut ev2 = ev;
        for r in ev2.replays.iter_mut() {
            r.stack_top = Some("==1==ERROR: AddressSanitizer: heap-use-after-free".to_string());
            r.message = Some(log.to_string());
        }
        let d = crate::lang::c::crash::CDialect { src_marker: Some("/src") };
        let t = triage_with(&ev2, &PanicTable::default(), Some(&d)).expect("triage");
        assert_eq!(t.verdict, Verdict::LibraryBug, "{}", t.rationale);
        assert!(
            t.anchor.contains("huffman_utils.c"),
            "锚点应落在库文件：{}",
            t.anchor
        );
    }

    #[test]
    fn c_plain_signal_is_not_upgraded() {
        let mut ev = c_evidence_with_asan();
        let top = "==1== ERROR: libFuzzer: deadly signal";
        for r in ev.replays.iter_mut() {
            r.stack_top = Some(top.to_string());
            r.message = Some("    #0 0x1 in parse /src/src/parse.c:77:11".to_string());
        }
        let d = crate::lang::c::crash::CDialect { src_marker: Some("/src") };
        let t = triage_with(&ev, &PanicTable::default(), Some(&d)).expect("triage");
        assert_eq!(
            t.verdict,
            Verdict::Unclassified,
            "裸信号不是内存错误，不该升级成确定"
        );
    }

    #[test]
    fn c_harness_frame_is_not_upgraded() {
        let mut ev = c_evidence_with_asan();
        let top = "==1==ERROR: AddressSanitizer: heap-use-after-free on address 0x1";
        for r in ev.replays.iter_mut() {
            r.stack_top = Some(top.to_string());
            r.message =
                Some("    #0 0x1 in LLVMFuzzerTestOneInput /out/build/harness_0001.c:9:3".to_string());
        }
        let d = crate::lang::c::crash::CDialect { src_marker: Some("/src") };
        let t = triage_with(&ev, &PanicTable::default(), Some(&d)).expect("triage");
        assert_eq!(
            t.verdict,
            Verdict::Unclassified,
            "只有 harness 帧 → 不是库缺陷"
        );
    }

    fn _unused_placeholder() {}

    use super::*;
    use crate::lang::rust::panic_table::PanicTable;

    /// 临时源码树：只放一个契约 panic 站点（arrayvec.rs:4）。
    /// 每次调用用独立目录——并行测试共用同一个目录会互相删掉对方刚建的文件。
    fn table() -> PanicTable {
        use std::sync::atomic::{AtomicU64, Ordering};
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let d = std::env::temp_dir().join(format!("ff-triage-{}-{n}", std::process::id()));
        std::fs::create_dir_all(d.join("src")).expect("dir");
        std::fs::write(
            d.join("src/arrayvec.rs"),
            "/// Insert.\n/// ***Panics*** if out of bounds.\nfn try_insert(&mut self) {\n    panic_oob!(\"try_insert\");\n}\n",
        )
        .expect("write");
        PanicTable::scan(&d)
    }

    fn ev(panic_at: Option<&str>, replays: Vec<(i32, Option<&str>)>) -> CrashEvidence {
        CrashEvidence {
            harness_id: "0001".to_string(),
            artifact: PathBuf::from("/tmp/crash-0a"),
            binary: PathBuf::from("/tmp/harness_0001"),
            panic_at: panic_at.map(str::to_string),
            replays: replays
                .into_iter()
                .map(|(c, s)| Replay {
                    exit_code: c,
                    stack_top: s.map(str::to_string),
                    message: Some("called `Result::unwrap()` on an `Err` value: CapacityError: insufficient capacity".to_string()),
                    raw_stderr: None,
                })
                .collect(),
            table_sha: "deadbeef".to_string(),
            crate_src: None,
            harness_src: None,
        }
    }

    #[test]
    fn contract_panic_is_harness_error_with_file_line_anchor() {
        let e = ev(
            Some("/x/arrayvec/src/arrayvec.rs:4:5"),
            vec![(77, Some("arrayvec::try_insert")), (77, Some("arrayvec::try_insert")), (77, Some("arrayvec::try_insert"))],
        );
        let t = triage(&e, &table()).expect("triage");
        assert_eq!(t.verdict, Verdict::HarnessError);
        assert!(t.anchor.ends_with("arrayvec.rs:4"), "{}", t.anchor);
    }

    #[test]
    fn harness_file_panic_is_harness_error() {
        let e = ev(
            Some("/w/fuzz_targets/harness_0008.rs:6:9"),
            vec![(77, Some("fuzz_target")), (77, Some("fuzz_target")), (77, Some("fuzz_target"))],
        );
        let t = triage(&e, &table()).expect("triage");
        assert_eq!(t.verdict, Verdict::HarnessError);
        assert!(t.anchor.contains("harness_0008.rs:6"));
    }

    /// 2026-11-28 arrayvec 实测（假阳性回归）：harness 用 `Vec::swap_remove` 当期望值，
    /// 而 `arrayvec::pop_at` 是 drain/shift 语义 → 断言在 harness 帧失败。
    /// 机械判定（candidate）不变，归因必须是 unknown：断言在 harness 里，库侧没有证据。
    #[test]
    fn oracle_assert_failing_in_harness_frame_is_unknown() {
        let d = std::env::temp_dir().join(format!("faio-oracle-frame-{}", std::process::id()));
        std::fs::create_dir_all(&d).expect("tmp");
        let hsrc = d.join("harness_0004.rs");
        std::fs::write(&hsrc, "// ORACLE:Invariant: len <= capacity\n").expect("write");
        let e = CrashEvidence {
            harness_id: "0004".to_string(),
            artifact: PathBuf::from("/tmp/crash-00123e18"),
            binary: PathBuf::from("/tmp/harness_0004"),
            panic_at: Some("fuzz_targets/harness_0004.rs:150:17".to_string()),
            replays: (0..3)
                .map(|_| Replay {
                    exit_code: 77,
                    stack_top: Some(
                        "thread '<unnamed>' panicked at fuzz_targets/harness_0004.rs:150:17:"
                            .to_string(),
                    ),
                    message: Some(
                        "assertion `left == right` failed: ORACLE:Invariant: len <= capacity\n  left: Some(47)\n right: Some(160)"
                            .to_string(),
                    ),
                    raw_stderr: None,
                })
                .collect(),
            table_sha: "deadbeef".to_string(),
            crate_src: None,
            harness_src: Some(hsrc),
        };
        let t = triage(&e, &table()).expect("triage");
        assert_eq!(t.verdict, Verdict::Candidate, "机械判定不该被改：{t:?}");
        assert_eq!(
            t.attribution.kind,
            AttributionKind::Unknown,
            "harness 帧的 oracle 断言不能判 library-contract：{}",
            t.attribution.reason
        );
        // 没有 `ORACLE-SOURCE:` 出处 → 自声明，连 oracle 字段都不盖章
        assert_eq!(t.attribution.code, "oracle_no_source", "{}", t.attribution.reason);
        assert_eq!(t.attribution.oracle, None);
    }

    /// 有 `ORACLE-SOURCE:` 出处、但失败帧仍在 harness → 归因 harness_model_expected，
    /// oracle 种类保留（可供人工复核），但不进库契约。
    #[test]
    fn oracle_with_source_but_harness_frame_is_model_expected() {
        let d = std::env::temp_dir().join(format!("faio-oracle-src-{}", std::process::id()));
        std::fs::create_dir_all(&d).expect("tmp");
        let hsrc = d.join("harness_0004.rs");
        std::fs::write(
            &hsrc,
            "// ORACLE:Invariant: len <= capacity\n// ORACLE-SOURCE: type:ArrayVec::len<=capacity\n",
        )
        .expect("write");
        let e = CrashEvidence {
            harness_id: "0004".to_string(),
            artifact: PathBuf::from("/tmp/crash-src"),
            binary: PathBuf::from("/tmp/harness_0004"),
            panic_at: Some("fuzz_targets/harness_0004.rs:150:17".to_string()),
            replays: (0..3)
                .map(|_| Replay {
                    exit_code: 77,
                    stack_top: Some(
                        "thread '<unnamed>' panicked at fuzz_targets/harness_0004.rs:150:17:"
                            .to_string(),
                    ),
                    message: Some(
                        "assertion `left == right` failed: ORACLE:Invariant: len <= capacity"
                            .to_string(),
                    ),
                    raw_stderr: None,
                })
                .collect(),
            table_sha: "deadbeef".to_string(),
            crate_src: None,
            harness_src: Some(hsrc),
        };
        let t = triage(&e, &table()).expect("triage");
        assert_eq!(t.attribution.code, "harness_model_expected", "{}", t.attribution.reason);
        assert_eq!(t.attribution.oracle, Some(faio_core::OracleKind::Invariant));
    }

    /// 机械判了 candidate，但 ASan 报告里一个可解析帧都没有 → 证据不足，只能 suspected。
    #[test]
    fn candidate_without_any_library_frame_is_unknown() {
        let e = CrashEvidence {
            harness_id: "0005".to_string(),
            artifact: PathBuf::from("/tmp/crash-0005"),
            binary: PathBuf::from("/tmp/harness_0005"),
            panic_at: None,
            replays: (0..3)
                .map(|i| Replay {
                    exit_code: 1,
                    stack_top: None,
                    message: Some(format!(
                        "=={}==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x0",
                        2000 + i
                    )),
                    raw_stderr: None,
                })
                .collect(),
            table_sha: "deadbeef".to_string(),
            crate_src: None,
            harness_src: None,
        };
        let t = triage(&e, &table()).expect("triage");
        assert_eq!(t.verdict, Verdict::Candidate, "{t:?}");
        assert_eq!(
            t.attribution.kind,
            AttributionKind::Unknown,
            "没有库帧不能判 library-contract：{}",
            t.attribution.reason
        );
        assert!(t.attribution.reason.contains("库帧"), "{}", t.attribution.reason);
    }

    #[test]
    fn panic_location_is_derived_from_replay_when_missing() {
        let e = ev(
            None,
            vec![
                (77, Some("thread '<unnamed>' (1) panicked at fuzz_targets/harness_0008.rs:6:9:")),
                (77, Some("thread '<unnamed>' (2) panicked at fuzz_targets/harness_0008.rs:6:9:")),
                (77, Some("thread '<unnamed>' (3) panicked at fuzz_targets/harness_0008.rs:6:9:")),
            ],
        );
        let t = triage(&e, &table()).expect("triage");
        assert_eq!(t.verdict, Verdict::HarnessError, "{t:?}");
        assert!(t.anchor.contains("harness_0008.rs:6"), "{}", t.anchor);
    }

    #[test]
    fn intermittent_crash_is_flaky() {
        let e = ev(
            Some("/w/src/x.rs:1:1"),
            vec![(77, Some("a")), (0, None), (77, Some("a"))],
        );
        let t = triage(&e, &table()).expect("triage");
        assert_eq!(t.verdict, Verdict::Flaky);
        assert!(t.replay_summary.is_some());
    }

    #[test]
    fn thread_id_differences_are_not_flaky() {
        let e = ev(
            Some("/x/arrayvec/src/arrayvec.rs:4:5"),
            vec![
                (77, Some("thread '<unnamed>' (700) panicked at /x/src/arrayvec.rs:4:5:")),
                (77, Some("thread '<unnamed>' (708) panicked at /x/src/arrayvec.rs:4:5:")),
                (77, Some("thread '<unnamed>' (716) panicked at /x/src/arrayvec.rs:4:5:")),
            ],
        );
        let t = triage(&e, &table()).expect("triage");
        assert_eq!(t.verdict, Verdict::HarnessError, "{t:?}");
    }

    #[test]
    fn differing_stack_tops_are_flaky() {
        let e = ev(
            Some("/w/src/x.rs:1:1"),
            vec![(77, Some("a")), (77, Some("b")), (77, Some("b"))],
        );
        let t = triage(&e, &table()).expect("triage");
        assert_eq!(t.verdict, Verdict::Flaky);
    }

    #[test]
    fn off_table_crash_is_candidate_with_repro() {
        let e = ev(
            Some("/x/arrayvec/src/arrayvec.rs:9999:1"),
            vec![(77, Some("x")), (77, Some("x")), (77, Some("x"))],
        );
        let t = triage(&e, &table()).expect("triage");
        assert_eq!(t.verdict, Verdict::Candidate);
        assert!(t.repro_command.as_deref().unwrap_or("").contains("harness_0001"));
    }

    #[test]
    fn documented_panic_site_downgrades_candidate_to_harness_error() {
        // 第三判据：core 传播的 panic（表外）若落在"文档承诺会 panic"的函数上，仍是契约。
        let d = std::env::temp_dir().join(format!("ff-doc-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join("src")).expect("dir");
        std::fs::write(
            d.join("src/lib.rs"),
            "/// Truncate.\n/// ***Panics*** if the index is out of bounds.\npub fn truncate(&mut self, new_len: usize) {\n    let _ = &self.as_slice()[new_len..];\n}\n",
        )
        .expect("write");

        let mk = |line: usize| CrashEvidence {
            harness_id: "0001".to_string(),
            artifact: PathBuf::from("/tmp/crash"),
            binary: PathBuf::from("/tmp/harness_0001"),
            panic_at: None,
            replays: vec![
                Replay {
                    exit_code: 77,
                    stack_top: Some(format!("{}:{}:5", d.join("src/lib.rs").display(), line)),
                    message: Some("range start index 44 out of range for slice of length 2".to_string()),
                    raw_stderr: None,
                },
                Replay {
                    exit_code: 77,
                    stack_top: Some(format!("{}:{}:5", d.join("src/lib.rs").display(), line)),
                    message: Some("range start index 44 out of range for slice of length 2".to_string()),
                    raw_stderr: None,
                },
                Replay {
                    exit_code: 77,
                    stack_top: Some(format!("{}:{}:5", d.join("src/lib.rs").display(), line)),
                    message: Some("range start index 44 out of range for slice of length 2".to_string()),
                    raw_stderr: None,
                },
            ],
            table_sha: "sha".to_string(),
            crate_src: Some(d.clone()),
            harness_src: None,
        };

        // 行 4 在 documented truncate 里 -> harness-error
        let t = triage(&mk(4), &table()).expect("triage");
        assert_eq!(t.verdict, Verdict::HarnessError, "{t:?}");

        // 行 1 在文档注释里（不属于函数体之前）-> 仍按未定性/候选处理
        let t2 = triage(&mk(1), &table()).expect("triage");
        assert_ne!(t2.verdict, Verdict::HarnessError, "{t2:?}");
    }

    #[test]
    fn doc_condition_mismatch_keeps_candidate_and_marks_mismatch() {
        // 文档只说"容量超了会 panic"，实际崩的是"减法溢出" —— 文档没承诺这一类，
        // 必须保留 candidate（假阴性比假阳性贵），并标记 doc_mismatch。
        let d = std::env::temp_dir().join(format!("ff-doc-mm-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join("src")).expect("dir");
        std::fs::write(
            d.join("src/lib.rs"),
            "/// Push.\n/// ***Panics*** if the capacity is exceeded.\npub fn push(&mut self, x: u8) {\n    self.len = self.len - 3;\n}\n",
        )
        .expect("write");
        let replays: Vec<Replay> = (0..3)
            .map(|_| Replay {
                exit_code: 77,
                stack_top: Some(format!("{}:4:5", d.join("src/lib.rs").display())),
                message: Some("attempt to subtract with overflow".to_string()),
                    raw_stderr: None,
            })
            .collect();
        let e = CrashEvidence {
            harness_id: "0001".to_string(),
            artifact: PathBuf::from("/tmp/crash"),
            binary: PathBuf::from("/tmp/harness_0001"),
            panic_at: None,
            replays,
            table_sha: "sha".to_string(),
            crate_src: Some(d.clone()),
            harness_src: None,
        };
        let t = triage(&e, &table()).expect("triage");
        assert_eq!(t.verdict, Verdict::Candidate, "{t:?}");
        assert!(t.doc_mismatch, "类别不符必须标记 doc_mismatch: {t:?}");
    }

    #[test]
    fn no_panic_line_is_unclassified_and_forbids_causal_hints() {
        let e = CrashEvidence {
            harness_id: "0001".to_string(),
            artifact: PathBuf::from("/tmp/crash"),
            binary: PathBuf::from("/tmp/harness_0001"),
            panic_at: None,
            replays: vec![
                Replay { exit_code: 77, stack_top: None, message: None, raw_stderr: None },
                Replay { exit_code: 77, stack_top: None, message: None, raw_stderr: None },
                Replay { exit_code: 77, stack_top: None, message: None, raw_stderr: None },
            ],
            table_sha: "deadbeef".to_string(),
            crate_src: None,
            harness_src: None,
        };
        let t = triage(&e, &table()).expect("triage");
        assert_eq!(t.verdict, Verdict::Unclassified, "{t:?}");
        assert!(t.hint.contains("未定性"), "{}", t.hint);
        assert!(!t.hint.contains("remaining_capacity"), "没有原文时不许推断容量: {}", t.hint);
    }

    #[test]
    fn less_than_three_replays_is_rejected() {
        let e = ev(Some("/w/src/x.rs:1:1"), vec![(77, Some("a"))]);
        assert!(triage(&e, &table()).is_err());
    }

    #[test]
    fn candidate_repair_must_not_swallow_the_crash() {
        let t = Triage {
            verdict: Verdict::Candidate,
            anchor: "arrayvec.rs:9999".to_string(),
            repro_command: Some("/tmp/harness_0001 /tmp/crash".to_string()),
            replay_summary: Some("#1 exit=77".to_string()),
            rationale: "非契约站点".to_string(),
            hint: hint_for("CapacityError: insufficient capacity"),
            attribution: Attribution::default(),
            ub_kind: String::new(),
            doc_mismatch: false,
        };
        let text = render_repair(&t, "0001", "/tmp/crash");
        assert!(text.contains("不许加 guard"), "{text}");
        assert!(text.contains("改动摘要"), "{text}");
        assert!(text.contains("改动摘要") && text.contains("改了哪几行"), "{text}");
    }

    #[test]
    fn capacity_message_drives_the_hint() {
        let e = ev(
            Some("/x/arrayvec/src/arrayvec.rs:4:5"),
            vec![(77, Some("a")), (77, Some("a")), (77, Some("a"))],
        );
        let t = triage(&e, &table()).expect("triage");
        assert!(
            t.hint.contains("remaining_capacity") || t.hint.contains("try_"),
            "容量类 panic 的提示必须指向容量判断: {}",
            t.hint
        );
        assert!(t.rationale.contains("CapacityError"), "理由里要带 panic 原文");
    }

    #[test]
    fn harness_error_acceptance_is_exit_zero_not_repro_dance() {
        let t = Triage {
            verdict: Verdict::HarnessError,
            anchor: "harness_0008.rs:284".to_string(),
            repro_command: Some("/tmp/h /tmp/c".to_string()),
            replay_summary: Some("#1".to_string()),
            rationale: "harness 自身".to_string(),
            hint: "容量".to_string(),
            attribution: Attribution::default(),
            ub_kind: String::new(),
            doc_mismatch: false,
        };
        let text = render_repair(&t, "0008", "/tmp/c");
        assert!(text.contains("exit=0 不再崩"), "harness-error 的验收是「不再崩」: {text}");
        // 镜像规则：harness-error 绝不能要求"保持可复现"（那是 Candidate 的验收）
        assert!(!text.contains("必须仍可复现"), "harness-error 不该要求保持可复现: {text}");
    }

    #[test]
    fn verify_fixed_requires_execs_threshold() {
        assert!(verify_fixed(true, 10_000));
        assert!(!verify_fixed(true, 9_999));
        assert!(!verify_fixed(false, 1_000_000));
    }
    #[test]
    fn labeled_fixture_precision_at_least_80_percent() {
        // P-gate 的 triage 精度门槛：10 条带标签样本（5 decode / 3 model / 2 library）。
        // decode/model 都落在 harness 源文件里 -> HarnessError；library 是表外 crate 位置 -> Candidate。
        struct Case {
            label: &'static str,
            panic_at: &'static str,
            message: &'static str,
            expect: Verdict,
        }
        let cases = [
            Case { label: "decode-slice-start", panic_at: "/w/fuzz_targets/harness_0001.rs:10:5", message: "range start index 2 out of range for slice of length 1", expect: Verdict::HarnessError },
            Case { label: "decode-slice-end", panic_at: "/w/fuzz_targets/harness_0002.rs:11:5", message: "range end index 9 out of range for slice of length 3", expect: Verdict::HarnessError },
            Case { label: "decode-index", panic_at: "/w/fuzz_targets/harness_0003.rs:12:5", message: "index out of bounds: the len is 1 but the index is 5", expect: Verdict::HarnessError },
            Case { label: "decode-unwrap", panic_at: "/w/fuzz_targets/harness_0004.rs:13:5", message: "called `Option::unwrap()` on a `None` value", expect: Verdict::HarnessError },
            Case { label: "decode-sub-overflow", panic_at: "/w/fuzz_targets/harness_0005.rs:14:5", message: "attempt to subtract with overflow", expect: Verdict::HarnessError },
            Case { label: "model-len", panic_at: "/w/fuzz_targets/harness_0006.rs:20:5", message: "assertion `left == right` failed: len", expect: Verdict::HarnessError },
            Case { label: "model-order", panic_at: "/w/fuzz_targets/harness_0007.rs:21:5", message: "assertion failed: w == model", expect: Verdict::HarnessError },
            Case { label: "model-truncate", panic_at: "/w/fuzz_targets/harness_0008.rs:22:5", message: "assertion `left == right` failed: truncate", expect: Verdict::HarnessError },
            Case { label: "library-remove", panic_at: "/x/arrayvec/src/arrayvec.rs:9999:1", message: "removal index (is 0) should be < len (is 0)", expect: Verdict::Candidate },
            Case { label: "library-index", panic_at: "/x/smallvec/src/lib.rs:8888:1", message: "index out of bounds: the len is 2 but the index is 9", expect: Verdict::Candidate },
        ];
        let table = table();
        let mut correct = 0usize;
        let mut wrong: Vec<String> = Vec::new();
        for c in &cases {
            let e = CrashEvidence {
                harness_id: "0001".to_string(),
                artifact: PathBuf::from("/tmp/crash"),
                binary: PathBuf::from("/tmp/harness_0001"),
                panic_at: Some(c.panic_at.to_string()),
                replays: (0..3)
                    .map(|_| Replay {
                        exit_code: 77,
                        stack_top: Some(c.panic_at.to_string()),
                        message: Some(c.message.to_string()),
                    raw_stderr: None,
                    })
                    .collect(),
                table_sha: "deadbeef".to_string(),
                crate_src: None,
                harness_src: None,
            };
            let got = triage(&e, &table).expect("triage").verdict;
            if got == c.expect {
                correct += 1;
            } else {
                wrong.push(format!("{}: got {} want {}", c.label, got.label(), c.expect.label()));
            }
        }
        let precision = correct as f64 / cases.len() as f64;
        assert!(
            precision >= 0.8,
            "triage 精度 {:.2} < 0.80；错例：{:?}",
            precision,
            wrong
        );
        assert!(wrong.is_empty(), "10 条标注样本必须全对；错例：{:?}", wrong);
    }

    #[test]
    fn asan_double_free_is_candidate_not_unclassified() {
        let asan = "==5732==ERROR: AddressSanitizer: attempting double-free on 0x1 in thread T0:";
        let mut e = ev(
            None,
            vec![(1, Some(asan)), (1, Some(asan)), (1, Some(asan))],
        );
        for r in e.replays.iter_mut() {
            r.message = Some(asan.to_string());
        }
        let t = triage(&e, &table()).expect("triage");
        assert_eq!(t.verdict, Verdict::Candidate, "{t:?}");
        assert!(t.anchor.contains("AddressSanitizer"), "{}", t.anchor);
    }

    #[test]
    fn unimplemented_api_is_harness_error_not_candidate() {
        let mut e = ev(
            Some("/x/src/array_vec.rs:62:9"),
            vec![(77, Some("harness_0002")), (77, Some("harness_0002")), (77, Some("harness_0002"))],
        );
        for r in &mut e.replays {
            r.message = Some("not implemented".to_string());
        }
        let t = triage(&e, &table()).expect("triage");
        assert_eq!(t.verdict, Verdict::HarnessError, "{t:?}");
    }

    fn attribution_evidence(
        panic_at: Option<&str>,
        message: &str,
        exits: [i32; 3],
    ) -> CrashEvidence {
        CrashEvidence {
            harness_id: "0001".to_string(),
            artifact: PathBuf::from("/tmp/crash"),
            binary: PathBuf::from("/tmp/harness_0001"),
            panic_at: panic_at.map(str::to_string),
            replays: exits
                .iter()
                .map(|code| Replay {
                    exit_code: *code,
                    stack_top: panic_at.map(str::to_string),
                    message: Some(message.to_string()),
                    raw_stderr: None,
                })
                .collect(),
            table_sha: "sha".to_string(),
            crate_src: None,
            harness_src: None,
        }
    }

    #[test]
    fn attribution_harness_violation_for_harness_only_frames() {
        let e = attribution_evidence(
            Some("/w/fuzz_targets/harness_0008.rs:6:9"),
            "called `Option::unwrap()` on a `None` value",
            [77, 77, 77],
        );
        let t = triage(&e, &PanicTable::default()).expect("triage");
        assert_eq!(t.verdict, Verdict::HarnessError, "{t:?}");
        assert_eq!(
            t.attribution.kind,
            AttributionKind::HarnessViolation,
            "{t:?}"
        );
        assert!(!t.attribution.reason.is_empty(), "{t:?}");
    }

    #[test]
    fn attribution_library_contract_for_undocumented_library_frame() {
        let d = std::env::temp_dir().join(format!("ff-attr-lib-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join("src")).expect("dir");
        let src_file = d.join("src/lib.rs");
        std::fs::write(&src_file, "pub fn truncate() {\n    panic!(\"boom\");\n}\n")
            .expect("write");
        let loc = format!("{}:2:5", src_file.display());
        let mut e = attribution_evidence(Some(&loc), "index out of bounds", [77, 77, 77]);
        e.crate_src = Some(d.clone());
        let t = triage(&e, &PanicTable::default()).expect("triage");
        assert_eq!(t.verdict, Verdict::Candidate, "{t:?}");
        assert_eq!(
            t.attribution.kind,
            AttributionKind::LibraryContract,
            "{t:?}"
        );
        assert!(!t.attribution.reason.is_empty(), "{t:?}");
        let _ = std::fs::remove_dir_all(&d);
    }

    /// `ORACLE:` 前缀是模型自声明：没有 `ORACLE-SOURCE:` 出处时**不能**升格成库契约，
    /// 即使失败帧落在库行（2026-11-28 复核 agent-136：它在 `HARD_EVIDENCE_KINDS` 白名单里）。
    #[test]
    fn attribution_oracle_without_source_is_unknown() {
        let e = attribution_evidence(
            Some("/w/src/lib.rs:10:5"),
            crate::oracle::canonical_message(faio_core::OracleKind::Invariant),
            [77, 77, 77],
        );
        let t = triage(&e, &PanicTable::default()).expect("triage");
        assert_eq!(t.attribution.kind, AttributionKind::Unknown, "{t:?}");
        assert_eq!(t.attribution.oracle, None, "自声明不盖章");
        assert_eq!(t.attribution.code, "oracle_no_source", "{t:?}");
    }

    /// 有 `ORACLE-SOURCE:` 出处、且失败帧在库行 → 仍是库契约（收紧不等于删通道）。
    #[test]
    fn attribution_oracle_with_source_and_library_frame_is_library_contract() {
        let d = std::env::temp_dir().join(format!("ff-oracle-src2-{}", std::process::id()));
        std::fs::create_dir_all(&d).expect("dir");
        let hsrc = d.join("harness_0001.rs");
        std::fs::write(&hsrc, "// ORACLE-SOURCE: type:Vec::len<=capacity\n").expect("write");
        let mut e = attribution_evidence(
            Some("/w/src/lib.rs:10:5"),
            crate::oracle::canonical_message(faio_core::OracleKind::Invariant),
            [77, 77, 77],
        );
        e.harness_src = Some(hsrc);
        let t = triage(&e, &PanicTable::default()).expect("triage");
        assert_eq!(
            t.attribution.kind,
            AttributionKind::LibraryContract,
            "{t:?}"
        );
        assert_eq!(t.attribution.oracle, Some(faio_core::OracleKind::Invariant));
    }

    #[test]
    fn attribution_unknown_for_flaky() {
        let e = attribution_evidence(Some("/w/src/lib.rs:10:5"), "boom", [77, 0, 77]);
        let t = triage(&e, &PanicTable::default()).expect("triage");
        assert_eq!(t.verdict, Verdict::Flaky, "{t:?}");
        assert_eq!(t.attribution.kind, AttributionKind::Unknown, "{t:?}");
    }

    #[test]
    fn old_triage_json_without_attribution_still_parses() {
        let json = r#"{"verdict":"Candidate","anchor":"x:1","repro_command":null,"replay_summary":null,"rationale":"r","hint":"h","doc_mismatch":false}"#;
        let t: Triage = serde_json::from_str(json).expect("old json");
        assert_eq!(t.attribution.kind, AttributionKind::Unknown);
        assert_eq!(t.attribution.oracle, None);
    }
}

/// 2026-11-26 复核：对象归属帧（`located in stack of thread`）必须能把
/// "使用点在库内、对象属于 harness 栈帧"的崩溃判成 harness 缺陷。
#[cfg(test)]
mod object_owner_tests {
    use super::*;

    #[test]
    fn stack_use_after_scope_with_harness_owner_is_harness_defect() {
        let log = "==1==ERROR: AddressSanitizer: stack-use-after-scope on address 0x7ffe\n\
                   READ of size 8 at 0x7ffe thread T0\n\
                   #0 0x4d1a2b in vterm_screen_get_state /src/libvterm/src/screen.c:425:3\n\
                   #1 0x4d3c4d in harness_inner /run/harnesses/harness_0004.c:120:5\n\
                   Address 0x7ffe is located in stack of thread T0 at offset 32 in frame\n\
                   #0 0x4d556f in LLVMFuzzerTestOneInput /run/harnesses/harness_0004.c:31:1\n";
        let who = crash_is_harness_defect(log).expect("应判成 harness 缺陷");
        assert!(who.contains("harness_0004.c"), "{who}");
    }

    #[test]
    fn stack_use_after_scope_without_harness_owner_is_not_blamed() {
        let log = "==1==ERROR: AddressSanitizer: stack-use-after-scope on address 0x7ffe\n\
                   #0 0x4d1a2b in foo_use /src/foo/state.c:340:2\n\
                   Address 0x7ffe is located in stack of thread T0 at offset 32 in frame\n\
                   #0 0x4d556f in foo_inner /src/foo/parse.c:88:9\n";
        assert!(crash_is_harness_defect(log).is_none());
    }

    #[test]
    fn msan_origin_in_harness_counts_as_harness_defect() {
        let log = "==1==WARNING: MemorySanitizer: use-of-uninitialized-value\n\
                   #0 0x4d1a2b in foo_use /src/foo/state.c:10:1\n\
                   Uninitialized value was created by an allocation of 'buf' in the stack frame\n\
                   #0 0x4d556f in LLVMFuzzerTestOneInput /run/harnesses/harness_0009.c:44:1\n";
        let who = crash_is_harness_defect(log).expect("origin 在 harness");
        assert!(who.contains("harness_0009.c"), "{who}");
    }

    /// 复核 blocker 回归：`stack-buffer-overflow` 的对象在 harness 栈上**不能**
    /// 单独归咎 harness——库写调用方的定长栈缓冲越界是真漏洞。
    #[test]
    fn stack_buffer_overflow_with_harness_owner_is_not_blamed() {
        let log = "==1==ERROR: AddressSanitizer: stack-buffer-overflow on address 0x7ffe\n\
                   WRITE of size 32 at 0x7ffe thread T0\n\
                   #0 0x4d1a2b in foo_write /src/foo/io.c:88:3\n\
                   Address 0x7ffe is located in stack of thread T0 at offset 32 in frame\n\
                   #0 0x4d556f in LLVMFuzzerTestOneInput /run/harnesses/harness_0002.c:31:1\n";
        assert!(
            crash_is_harness_defect(log).is_none(),
            "库写调用方栈缓冲越界是真漏洞，不能降成契约档"
        );
    }
}
