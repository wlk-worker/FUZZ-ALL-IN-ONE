//! AgentSession：FuzzAgent `BaseAgent` 的 Rust 等价物。
//!
//! 一次 `run(system, task)` 就是一个 agent 的完整生命周期：
//!
//! 1. 独立历史（system + task），不与其他 agent 共享任何上下文。
//! 2. 最多 `max_epochs` 轮原生 function calling。
//! 3. **`exit` 可以被拒绝**：退出前查 Environment 产物门控 + 本 agent 的完成判据，
//!    不满足就把提醒塞回历史继续跑，而不是结束。
//! 4. token 两级处理：到 80% 注入"立刻总结并 exit"的紧急提醒；到 100% 强制终止。
//! 5. 工具执行失败不是崩溃：错误文本作为 observation 回灌。
//!
//! 观察文本模板与 FuzzAgent 一致，改成会漂模型行为的。

use crate::environment::{AgentKind, Environment, ExitGate};
use crate::tool::{ToolError, ToolRegistry};
use async_trait::async_trait;
use faio_core::{ChatMessage, FaioError, LlmClient, ToolCall, ToolChoice, ToolRequest, ToolResponse};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

/// 读取秒级环境变量；0/非法值回退默认值。
fn env_secs(name: &str, default: u64) -> Duration {
    let secs = std::env::var(name)
        .ok()
        .and_then(|s| s.parse::<u64>().ok())
        .filter(|n| *n > 0)
        .unwrap_or(default);
    Duration::from_secs(secs)
}

/// 单次 LLM 请求的硬超时（外层兜底，独立于 reqwest 的 client timeout）。
fn llm_request_budget() -> Duration {
    env_secs("FAIO_LLM_REQUEST_SECS", 120)
}

/// 派活用的规范名 → [`AgentKind`]。未知名字走 `stage_budget` 的默认分支（600s）。
fn kind_for(canonical: Option<&str>) -> AgentKind {
    match canonical {
        Some("harness") => AgentKind::Harness,
        Some("seed") => AgentKind::Seed,
        Some("coverage") => AgentKind::Coverage,
        // Executor/Crash 等没有独立软预算，走 stage_budget 的默认 600s 分支。
        _ => AgentKind::Crash,
    }
}

/// 一次 send_agent_task 派活的硬超时；必须大于单个 agent 的 stage budget。
fn dispatch_budget(canonical: Option<&str>) -> Duration {
    // 硬超时 = 该 agent 的阶段软预算 + 余量。
    //
    // 不能用一个全局常数：各阶段预算差 3 倍（Seed 300s / Coverage 480s / Harness 900s）。
    // 写死 1800 的话，Seed agent 卡住也要干等 30 分钟——它本来只该干 5 分钟。
    //
    // `FAIO_DISPATCH_TIMEOUT_SECS` 仍可整体覆盖（调试/长会话需要时）。
    if let Ok(raw) = std::env::var("FAIO_DISPATCH_TIMEOUT_SECS") {
        if let Ok(n) = raw.parse::<u64>() {
            if n >= 60 {
                return Duration::from_secs(n);
            }
        }
    }
    // executor 跑的是 campaign 本体，墙钟 ≈ `--fuzz-secs`，可能远超任何 agent 的
    // 阶段预算。之前 `kind_for` 把它落到 `_ => Crash`（600+300=900s），
    // `--fuzz-secs > 900` 时会把 Rust 主路径的合法 campaign 腰斩（审查 P1-5）。
    if matches!(canonical, Some("executor")) {
        return env_secs("FAIO_DISPATCH_EXECUTOR_SECS", 1800);
    }
    crate::orchestrator::stage_budget(kind_for(canonical)) + env_secs("FAIO_DISPATCH_MARGIN_SECS", 300)
}

/// 注入给 agent 的"下一步必须给出三段式推理"提醒。
pub const NEXT_ACTION_PLANNING: &str = "**ACTION PLANNING**: 用 Reasoning / Thought / Action 三段说明下一步；一次只做一个动作。";

/// 连续多少轮"一次工具都没调用"就终止会话。
///
/// 3 而不是 2：2026-11-14 实测，3 路 harness 在 epoch 13（已花 162K/450K 预算）时
/// 只因连续 2 轮没调工具就被判死，还剩 7 个 epoch 没用上——属过早误杀。
/// 3 轮给"先想清楚再动手"留出余地，同时仍能止住真空转。
pub(crate) const EMPTY_TOOL_EPOCH_LIMIT: u32 = 3;

/// 模型只说话不动作时的提醒。
pub const NO_ACTION_REMINDER: &str =
    "你没有发起任何工具调用。不要空转：要么调用工具推进任务，要么在确实完成后调用 exit。";

/// `exit` 不是一个真工具：它由会话拦截，先过退出门控，再决定是否结束。
/// guidance 是否可执行：本轮新文件里，三节齐全且目标 API 组有具体名字。
///
/// 返回 `(是否就绪, 提醒文本)`；读目录失败也算未就绪（不静默放行）。

/// 真 guidance 的判据：三节齐全、目标 API 组里至少 3 个反引号 API 名、
/// 且不是“待核对/待补”的占位。`_degraded.md` 永远不是 guidance。
/// C/C++ 正文里不该出现的 Rust 词汇（Coverage LLM 改写第 2/3 节时会带进来）。
const RUST_ONLY_WORDS: &[&str] = &[
    "try_", "catch_unwind", "is_char_boundary", "char boundary", "next_op",
    "Vec<", "&mut ", "unwrap()", "cargo fuzz", "fuzz_target!",
];

/// C 版 guidance 是否混进了 Rust 词汇。
pub fn guidance_has_rust_vocabulary(text: &str) -> bool {
    RUST_ONLY_WORDS.iter().any(|w| text.contains(w))
}

pub fn guidance_text_ok(text: &str) -> bool {
    guidance_text_ok_lang(text, "rust")
}

/// 带语言判断的版本：C/C++ 额外禁止 Rust 词汇。
pub fn guidance_text_ok_lang(text: &str, lang_id: &str) -> bool {
    let c_like = matches!(lang_id, "c" | "cc" | "cpp");
    if c_like && guidance_has_rust_vocabulary(text) {
        return false;
    }
    guidance_text_ok_inner(text)
}

fn guidance_text_ok_inner(text: &str) -> bool {
    const SECTIONS: [&str; 3] = ["目标 API 组", "必需 helper", "期望参数值"];
    if SECTIONS.iter().any(|s| !text.contains(s)) {
        return false;
    }
    if text.contains("待核对") || text.contains("待补") {
        return false;
    }
    // 必须给出至少 3 个具体 API。
    //
    // 这里曾重复实现了一遍"扫第 1 节 + 字符白名单"，白名单写死成
    // `[字母数字 : _]`，于是 C 的 `exif-content.c:func`（含 `.`/`-`）全被丢弃，
    // 每轮都判 `0/3 valid`。现在统一走 guidance_api_names，只有一处需要维护。
    guidance_api_names(text).len() >= 3
}

/// 从 guidance 的“目标 API 组”提取反引号 API 名（用于方向银行与集合相等校验）。
pub fn guidance_api_names(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut in_section = false;
    for line in text.lines() {
        let tr = line.trim();
        if tr.starts_with("## ") {
            in_section = tr.contains("目标 API");
            continue;
        }
        if !in_section {
            continue;
        }
        for part in line.split('`').skip(1).step_by(2) {
            let tok = part.trim();
            // 512 而不是 80：Itanium ABI 修饰过的 C++ 符号很长
            // （实测 harfbuzz 有两个 83 / 141 字节的模板实例化名，80 会把它们整条丢掉，
            //  导致 guidance 校验 1/3 valid → 有效方向 0 个 → K 被降到 1 → 轮次 degraded）。
            if tok.is_empty() || tok.len() > 512 {
                continue;
            }
            // C/C++ 的 `file.c:func` 需要 `.` `-` `/`；Rust 的 `module::item` 不受影响。
            if !tok
                .chars()
                // `$` 必须允许：C++ 局部实体修饰名形如 `_ZNK3$_0cl...`
                // （实测 harfbuzz 三个这样的符号被整条丢掉 → s3 的 got 集合为 0）。
                .all(|c| c.is_alphanumeric() || matches!(c, ':' | '_' | '.' | '-' | '/' | '$'))
            {
                continue;
            }
            // 文件路径与 `src/x.c:275:6` 这类 branch 引用不是 API 名。
            // 历史 bug：C 项目下这些被当成 API 名，或（字符集过窄时）API 名被整条丢掉，
            // 两种都会让第 1 节集合与 targets 键集合永不相等 → 0/3 valid。
            if tok.contains('/') {
                continue;
            }
            if !tok.chars().any(|c| c.is_alphabetic()) {
                continue;
            }
            let colons = tok.matches(':').count();
            if colons >= 2
                && tok
                    .rsplit(':')
                    .next()
                    .map(|s| s.chars().all(|c| c.is_ascii_digit()))
                    .unwrap_or(false)
            {
                continue;
            }
            if !out.iter().any(|x: &String| x == tok) {
                out.push(tok.to_string());
            }
        }
    }
    out
}

pub fn is_guidance_file(path: &std::path::Path) -> bool {
    if path.extension().map(|x| x != "md").unwrap_or(true) {
        return false;
    }
    if path
        .file_name()
        .map(|n| n.to_string_lossy().starts_with('_'))
        .unwrap_or(true)
    {
        return false;
    }
    std::fs::read_to_string(path)
        .map(|t| guidance_text_ok(&t))
        .unwrap_or(false)
}

fn guidance_ready(
    dir: &std::path::Path,
    baseline: &std::collections::BTreeMap<std::path::PathBuf, (SystemTime, u64)>,
) -> Result<(bool, String), String> {
    const SECTIONS: [&str; 3] = ["目标 API 组", "必需 helper", "期望参数值"];
    let mut checked = 0usize;
    if let Ok(it) = std::fs::read_dir(dir) {
        for e in it.flatten() {
            let p = e.path();
            let meta = match e.metadata() {
                Ok(m) => m,
                Err(_) => continue,
            };
            let now = (
                meta.modified().unwrap_or(SystemTime::UNIX_EPOCH),
                meta.len(),
            );
            // 用快照差异判"本轮新写/改过"：WSL 上 mtime 可能比 now() 早几毫秒
            let fresh = match baseline.get(&p) {
                None => true,
                Some(old) => *old != now,
            };
            if !fresh
                || p.extension().map(|x| x != "md").unwrap_or(true)
                || p.file_name()
                    .map(|n| n.to_string_lossy().starts_with('_'))
                    .unwrap_or(true)
            {
                continue;
            }
            checked += 1;
            let text = std::fs::read_to_string(&p).unwrap_or_default();
            let missing: Vec<&str> = SECTIONS
                .iter()
                .copied()
                .filter(|s| !text.contains(s))
                .collect();
            if !missing.is_empty() {
                return Ok((
                    false,
                    format!(
                        "退出被拒绝：`{}` 缺小节 {:?}。guidance 必须含目标 API 组 / 必需 helper / 期望参数值。",
                        p.display(),
                        missing
                    ),
                ));
            }
            // 目标 API 组里必须出现至少一个反引号名字，且不是"待核对/待补"
            let mut in_section = false;
            let mut names = 0usize;
            for line in text.lines() {
                let tr = line.trim();
                if tr.starts_with("## ") {
                    in_section = tr.contains("目标 API");
                    continue;
                }
                if !in_section {
                    continue;
                }
                if tr.contains("待核对") || tr.contains("待补") {
                    return Ok((
                        false,
                        "退出被拒绝：「目标 API 组」里是待核对/待补的占位，下游拿不到 API。\
                         必须写出具体函数名（先读源码确认签名）。"
                            .to_string(),
                    ));
                }
                let parts: Vec<&str> = line.split('`').collect();
                let mut i = 1;
                while i < parts.len() {
                    let tok = parts[i].trim();
                    if !tok.is_empty()
                        && tok.len() <= 80
                        && tok.chars().all(|c| c.is_alphanumeric() || c == ':' || c == '_')
                    {
                        names += 1;
                    }
                    i += 2;
                }
            }
            if names == 0 {
                return Ok((
                    false,
                    "退出被拒绝：「目标 API 组」里没有任何具体 API 名（反引号形式）。".to_string(),
                ));
            }
        }
    }
    if checked == 0 {
        return Ok((
            false,
            "退出被拒绝：本轮没有产出 coverage_guidance/*.md。".to_string(),
        ));
    }
    Ok((true, String::new()))
}

fn snapshot_dir(
    dir: &std::path::Path,
) -> std::collections::BTreeMap<std::path::PathBuf, (SystemTime, u64)> {
    let mut map = std::collections::BTreeMap::new();
    if let Ok(it) = std::fs::read_dir(dir) {
        for e in it.flatten() {
            // **账本目录不算进展**（2026-11-29 实测）：`transcripts/` / `state/` / `logs/`
            // 每个 epoch 都会写，把它们算进快照会让"空转判据"永远认为有进展 ——
            // 4 路 harness 里 3 路读满 20 个 epoch，A4（8 轮无进展止损）一次都没触发。
            let name = e.file_name().to_string_lossy().to_string();
            if matches!(name.as_str(), "transcripts" | "state" | "logs") {
                continue;
            }
            if let Ok(m) = e.metadata() {
                map.insert(
                    e.path(),
                    (m.modified().unwrap_or(SystemTime::UNIX_EPOCH), m.len()),
                );
            }
        }
    }
    map
}

fn exit_schema() -> faio_core::ToolSchema {
    faio_core::ToolSchema {
        name: "exit".to_string(),
        description: "结束本次任务。产物缺失或改完没重新验证时会被拒绝，拒绝理由会返回给你。"
            .to_string(),
        parameters: serde_json::json!({
            "type": "object",
            "properties": {
                "reason": {
                    "type": "string",
                    "description": "你完成了什么：产物路径、用到的 API/命令、关键数字"
                },
                "force": {
                    "type": "boolean",
                    "description": "仅在产物确实无法产出时使用；默认 false"
                }
            },
            "required": ["reason"]
        }),
    }
}

/// 对象安全的 LLM 适配器。
///
/// `faio-core` 的 [`LlmClient`] 用 RPITIT（`-> impl Future`），不能直接当 trait 对象；
/// 这里沿用 `manager.rs` 里 `Adapter` / `HarnessGen` 的同一套包装手法。
#[async_trait]
pub trait ToolLlm: Send + Sync {
    async fn complete_tools(&self, req: ToolRequest) -> Result<ToolResponse, FaioError>;

    /// 客户端累计 token（真实预算用量）；默认 0。
    fn tokens_used(&self) -> u64 {
        0
    }

    /// 把每目标一次性的成本（Builder 建库）从本轮预算闸里豁免。
    ///
    /// 不豁免的话它会和本轮的 harness/coverage 抢额度：2026-11-14 jq 实测，
    /// Builder 62.8 万 / 上限 150 万，剩 87 万分给 3 路 harness 全部饿死。
    fn exempt_round_tokens(&self, _n: u64) {}

    /// 计入本轮预算闸的用量（默认 = 真实用量）。
    fn billed_tokens(&self) -> u64 {
        self.tokens_used()
    }
}

#[async_trait]
impl<T: LlmClient + ?Sized> ToolLlm for T {
    async fn complete_tools(&self, req: ToolRequest) -> Result<ToolResponse, FaioError> {
        LlmClient::complete_tools(self, req).await
    }

    fn tokens_used(&self) -> u64 {
        LlmClient::tokens_used(self)
    }

    fn exempt_round_tokens(&self, n: u64) {
        LlmClient::exempt_round_tokens(self, n)
    }

    fn billed_tokens(&self) -> u64 {
        LlmClient::billed_tokens(self)
    }
}

/// Manager 派活的实际执行者：一次 `send_agent_task` = 一次完整的子 agent 运行。
///
/// 派活是**同步阻塞**的（照抄 FuzzAgent）：子 agent 跑完、过了它自己的 exit 门控，
/// Manager 才拿得到 observation。
#[async_trait]
pub trait SubAgentRunner: Send + Sync {
    /// 返回子 agent 的退出理由（或失败原因）。
    async fn dispatch(&self, agent: &str, task: &str) -> Result<String, String>;
    /// 本轮目标是否已经达成。达成后 Manager 不再需要派活。
    fn round_complete(&self) -> bool;
    /// 本轮预算是否已经用尽。用尽后 Manager 必须停下（不再派活）。
    fn round_budget_exhausted(&self) -> bool {
        false
    }
    /// 本轮是否已经"注定失败"（例如 executor 跑完 0 measured）。
    /// 为真时立即止损，不让 Manager 在 RepairPending 里继续烧预算。
    fn round_failed(&self) -> bool {
        false
    }
    /// 当前阶段名（写进 observation，让 Manager 看到自己在哪）。
    fn stage_label(&self) -> String {
        "Unknown".to_string()
    }
    /// 当前阶段允许派给哪些 agent（规范名：harness / executor / coverage）。
    /// 空表示本轮不允许再派活。
    fn legal_actions(&self) -> Vec<&'static str> {
        Vec::new()
    }
    /// 结构化的状态块（阶段 + 合法动作 + 已完成），注入给 Manager 的观察。
    fn status_block(&self) -> String {
        String::new()
    }
}

/// LLM 错误是否属于超时（用于连续超时熔断）。
pub fn is_timeout_error(text: &str) -> bool {
    let t = text.to_ascii_lowercase();
    t.contains("timed out")
        || t.contains("timeout")
        || t.contains("超时")
        || t.contains("operation timed out")
}

/// 会话参数（默认值照抄 FuzzAgent 的 config）。
#[derive(Debug, Clone)]
pub struct SessionConfig {
    /// FuzzAgent 的 `MAX_AGENT_EPOCHS`：单个会话最多几个 epoch（FuzzAgent 配置名，本仓库无同名常量）。
    pub max_epochs: u32,
    /// FuzzAgent 的 `MAX_TOKEN_LEN`：prompt + completion 累计上限。
    pub max_token_len: u64,
    /// FuzzAgent 的 `REMINDER_TOKEN_RATIO`：提醒注入占 token 预算的比例。
    pub reminder_ratio: f32,
    pub max_tokens: u32,
    pub temperature: f32,
    /// 本 agent 是否拥有 `exit` 工具（Manager 没有）。
    pub allow_exit: bool,
    /// 退出判据。
    pub completion: CompletionRule,
    /// 每 epoch 追加进度日志的路径（None = 不写）。
    pub progress_path: Option<std::path::PathBuf>,
    /// SBFT 式空转终止：连续 N 个 epoch 既没有新产物、也没有验证成功就正常停止。
    ///
    /// 与 `completion` **正交**：`completion` 管"退出时要不要过门控"，
    /// 本字段管"模型在空转时什么时候由系统叫停"。配了它就不必再靠壁钟硬超时
    /// （`stage_budget`）来终止——那是"时间到了"，这是"没有进展"。
    pub no_progress_epochs: Option<u32>,
    /// **契约软门**（2026-11-26 复核）：Harness 的 exit 时校验 `/* CONTRACT v1 */` 块，
    /// 失败只拒一次（下一个 epoch 补注释即可，不需要重新探索）。
    pub contract_gate: Option<ContractGate>,
}

/// 契约软门的配置。
#[derive(Debug, Clone)]
pub struct ContractGate {
    /// harness 源文件路径（`harnesses/harness_XXXX.c`）。
    pub path: std::path::PathBuf,
    /// 最多拒绝几次（默认 1：只拒一次，第二次无论对错都放行并降档）。
    pub attempts_max: u32,

}

impl Default for SessionConfig {
    fn default() -> Self {
        Self {
            max_epochs: 100,
            max_token_len: 1_000_000,
            reminder_ratio: 0.8,
            max_tokens: 4096,
            temperature: 0.6,
            allow_exit: true,
            completion: CompletionRule::Artifact,
            progress_path: None,
            no_progress_epochs: None,
            contract_gate: None,
        }
    }
}

/// 退出判据。
/// 「连续 N 个 epoch 没派活」的纯判据（便于单测）。
///
/// `last_dispatch` = 最近一次成功派活的 epoch；`None` 表示还没派过。
fn dispatch_starved(completion: &CompletionRule, last_dispatch: Option<u32>, epoch: u32) -> bool {
    let CompletionRule::NoDispatch { epochs } = completion else {
        return false;
    };
    let limit = (*epochs).max(1);
    let idle = match last_dispatch {
        Some(e) => epoch.saturating_sub(e),
        // 从没派过活：从第 1 个 epoch 起就在计数。
        None => epoch.saturating_add(1),
    };
    idle >= limit
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CompletionRule {
    /// 只查 Environment：本轮该 agent 目录里必须出现新文件。
    Artifact,
    /// 产物门控 + "最后一次写之后必须成功过一次 `tool`"（Builder / Harness 用）。
    ///
    /// 这是 FuzzAgent 的 `is_agent_task_completed()`：改完不重建，不许走。
    ArtifactAndVerified { tool: &'static str },
    /// 产物门控 + "guidance 必须可执行"：三节齐全，且「目标 API 组」里至少有一个具体名字。
    ///
    /// 动因（M5.5 实测）：退出邀请 + 只查"有没有新文件"，会让 coverage agent 交一份
    /// 「待核对：公开方法清单」的骨架就下班——下游 harness 拿不到任何 API，进化链条断掉。
    GuidanceReady,
    /// 连续 `epochs` 个 epoch **没有成功派过活**就正常收尾（Manager 用）。
    ///
    /// Manager 没有 `exit` 工具，旧实现只能跑满 `--manager-epochs`：即使它第 2 个
    /// epoch 就无事可做，也要空转到第 8 个。而 Manager 的派活是**同步**的
    /// （`handle_dispatch` 把子 agent 跑完才返回），所以"一个 epoch 没派活"
    /// 就是"那一轮它什么有用的事都没干"。
    NoDispatch { epochs: u32 },
    /// SBFT 式 agent 引导终止：连续 `epochs` 个 epoch **没有任何进展**（没有新产物、
    /// 也没有验证状态变化）就正常停止。
    ///
    /// 与 `max_epochs` 的区别：这是"模型在空转"的语义停止，不是预算用尽；
    /// 任何一次进展（新产物 / 验证成功）都会把连续计数清零。
    NoProgress { epochs: u32 },
}

/// 会话结局。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionOutcome {
    /// agent 主动退出，且通过了门控。
    Exited {
        reason: String,
        forced: bool,
        epochs: u32,
    },
    /// Manager 的本轮目标已达成（子 agent 派完后由 runner 自动判定）。
    GoalReached { epochs: u32 },
    /// 本轮 token 预算用尽，被显式停止（**不是**目标达成，也不是静默降级）。
    Stopped { reason: String, epochs: u32 },
    /// 产物已齐、连续 N 次无视"请 exit"的邀请 -> 强制收工。
    /// 这与"失败"不同：产物是齐全的，只是模型不肯下班。
    CompletedForced { epochs: u32 },
    /// SBFT 式空转终止：连续 `limit` 个 epoch 没有新产物/验证变化，**正常停止**。
    ///
    /// 这不是失败，也不是轮次耗尽：继续跑只会烧 token，不会产生新信息。
    NoProgress { epochs: u32, limit: u32 },
    /// token 上限打断。
    TokenExceeded { epochs: u32, tokens: u64 },
    /// 轮次耗尽（模型一直在动作但没收尾）。
    EpochsExhausted { epochs: u32 },
}

impl SessionOutcome {
    pub fn is_exited(&self) -> bool {
        matches!(self, SessionOutcome::Exited { .. })
    }

    pub fn epochs(&self) -> u32 {
        match self {
            SessionOutcome::Exited { epochs, .. }
            | SessionOutcome::GoalReached { epochs }
            | SessionOutcome::Stopped { epochs, .. }
            | SessionOutcome::CompletedForced { epochs }
            | SessionOutcome::NoProgress { epochs, .. }
            | SessionOutcome::TokenExceeded { epochs, .. }
            | SessionOutcome::EpochsExhausted { epochs } => *epochs,
        }
    }

    pub fn exit_reason(&self) -> Option<&str> {
        match self {
            SessionOutcome::Exited { reason, .. } => Some(reason.as_str()),
            _ => None,
        }
    }
}

/// 这一 epoch 的非-exit 动作**算不算**"无视收尾邀请"。
///
/// 2026-11-25 复核 B2：写文件/改代码/编译/跑 bash 自检都是"在干活"（硬约束 1 就是
/// 用 bash 跑三条自检）；只读探索（open/find/goto）才算空转。全白名单判据要可单测。
pub fn counts_as_ignored_invite(tools: &[String]) -> bool {
    const WORK: &[&str] = &[
        "write_file",
        "edit",
        "patch",
        "apply_patch",
        "compile_and_check_harness",
        "run_and_check_build_script",
        "bash",
    ];
    if tools.is_empty() {
        return false;
    }
    !tools.iter().any(|t| WORK.contains(&t.as_str()))
}

/// 一次会话的用量账本。必须能写进 report.md。
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct SessionStats {
    pub epochs: u32,
    pub prompt_tokens: u64,
    pub completion_tokens: u64,
    pub tool_calls: u64,
    pub rejected_exits: u32,
    pub tool_errors: u64,
    /// NoProgress 规则下终止时的连续无进展 epoch 数（其它规则恒 0）。
    pub no_progress_epochs: u32,
    /// 最近一次被判定为"有进展"的 epoch（0 = 从未）。
    pub last_progress_epoch: u32,
}

impl SessionStats {
    pub fn total_tokens(&self) -> u64 {
        self.prompt_tokens + self.completion_tokens
    }
}

impl std::fmt::Display for SessionStats {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "epochs={} tools={} rejected_exits={} tool_errors={} tokens={}+{}={}",
            self.epochs,
            self.tool_calls,
            self.rejected_exits,
            self.tool_errors,
            self.prompt_tokens,
            self.completion_tokens,
            self.total_tokens()
        )
    }
}

/// 一个 agent 的一次运行。
pub struct AgentSession {
    kind: Option<AgentKind>,
    env: Environment,
    gate: Option<ExitGate>,
    registry: ToolRegistry,
    cfg: SessionConfig,
    started: SystemTime,
    history: Vec<ChatMessage>,
    stats: SessionStats,
    /// 每个 epoch 的推理侧写（见 `reasoning.rs`）：写进 `state/reasoning/*.jsonl`。
    reasoning_log: Vec<crate::reasoning::EpochReasoning>,
    /// 本会话执行过多少次 `bash`（门控/诊断用：C harness 的三条自检都靠它）。
    bash_runs: u32,
    /// 连续多少次 bash 之后仍没有一次验证（确定性 nudge 用，验证后清零）。
    bash_streak_since_verify: u32,
    /// 最近一次写盘成功的轮次。
    last_write_epoch: Option<u32>,
    /// 最近一次"验证类工具"成功的轮次。
    last_verified_epoch: Option<u32>,
    /// 上一次编译失败的**归一化错误签名**（去地址/去行号/截断）。
    ///
    /// 2026-11-29 实测：0001 连续 3 次撞同一条 `ff_harness_body` 错误，
    /// 每次都花掉一整个 epoch。同一错误重复出现说明"改的方式不对或工具链坏了"，
    /// 再试一次没有信息增益。
    last_compile_err: Option<String>,
    /// 同一错误签名连续出现的次数。
    same_compile_err: u32,
    /// 最近一次 **fixed-input 自检**（`./fuzz -runs=N`）成功的轮次。
    ///
    /// 2026-11-29 cpp-httplib R1：`exit` 的唯一完成判据绑在 `compile_and_check_harness`
    /// 上，而那条链在 C++ 目标上曾因符号匹配恒失败（见 `link_gate::bare_symbol_name`）
    /// → 四路 agent 永远无法收尾，各烧 40–52 万 token 后撞 epoch 上限。
    /// 现在"写完文件之后真跑过一次执行"也算一个可观测的完成事实。
    last_selfcheck_epoch: Option<u32>,
    /// 最近一次成功派活的 epoch（`send_agent_task` 成功）。Manager 的证据驱动判据用。
    last_dispatch_epoch: Option<u32>,
    token_reminded: bool,
    /// 轮次预算 nudge 是否已经注入过。
    epoch_nudged: bool,
    /// 连续多少轮**一次工具都没调用**。空转两轮就停：那不是探索，是死循环。
    empty_tool_epochs: u32,
    /// 产物已齐后，模型无视"请 exit"邀请的连续次数。
    ignored_invites: u32,
    /// GuidanceReady 的基线：会话开始时 coverage_guidance 的快照
    /// （WSL 上 mtime 可能比 now() 早几毫秒，不能拿 started 比）。
    guidance_baseline: Option<std::collections::BTreeMap<std::path::PathBuf, (SystemTime, u64)>>,
    /// NoProgress 的基线：上一 epoch 结束时本 agent 产物目录的快照。
    /// None = 未启用该规则（其它规则零开销）。
    progress_snapshot: Option<BTreeMap<PathBuf, (SystemTime, u64)>>,
    /// NoProgress：上一次观察到的验证 epoch（Option 区分"从未验证"）。
    progress_verified: Option<u32>,
    /// NoProgress：连续无进展 epoch 数；任何进展清零。
    no_progress_streak: u32,
    /// 挂载的子 agent 运行器（只有 Manager 会挂）。
    runner: Option<Arc<dyn SubAgentRunner>>,
    /// 由运行器注入的额外工具声明（`send_agent_task`）。
    extra_schemas: Vec<faio_core::ToolSchema>,
    /// 契约软门已经拒绝过几次 exit。
    contract_attempts: u32,
    /// 契约校验结果（None = 没跑过这道门）。
    contract_ok: Option<bool>,
    /// 最近一次契约错误原文（落盘/回执用）。
    contract_error: Option<String>,
}

/// 读 harness 源文件并校验 CONTRACT 块（文件缺失也是失败）。
fn validate_contract_file(
    path: &std::path::Path,
) -> Result<crate::contract::ContractCheck, String> {
    let text = std::fs::read_to_string(path)
        .map_err(|e| format!("contract_file_missing: 读不到 {}（{e}）", path.display()))?;
    crate::contract::validate_contract_block(&text)
}

/// 软门拒绝时的反馈：期望格式 + 收到的东西 + 最小改法。
fn contract_rejection_text(path: &std::path::Path, err: &str) -> String {
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| "harness.c".to_string());
    format!(
        "退出被拒绝一次（契约软门）：本轮只提醒这一次，下次 exit 会直接放行。\n\
         校验器说：{err}\n\
         我要的是：文件第 1 个字符起 `/* CONTRACT v1` 块，且括号里是**本文件行号**：\n\
             1:foo_new(88)  ← {name} 第 88 行写着 foo_new(\n\
         不是头文件声明行（foo.h:344），不是库源码行（src/io.c:469）。\n\
         最小改法：只改 CONTRACT 注释块（不要动代码），跑一次 bash 自检看到 `CONTRACT-OK`，然后再次 exit。"
    )
}

impl AgentSession {

    /// 专家 agent 的会话。
    pub fn new(
        kind: AgentKind,
        env: Environment,
        registry: ToolRegistry,
        cfg: SessionConfig,
        started: SystemTime,
    ) -> Self {
        let gate = Some(env.gate(kind, started));
        let allow_exit = cfg.allow_exit;
        let guidance_baseline = if matches!(cfg.completion, CompletionRule::GuidanceReady) {
            Some(snapshot_dir(&env.root().join("coverage_guidance")))
        } else {
            None
        };
        // NoProgress：只在启用时建快照，其它规则保持零 I/O 开销。
        let progress_snapshot = if cfg.no_progress_epochs.is_some()
            || matches!(
                cfg.completion,
                CompletionRule::NoProgress { .. } | CompletionRule::NoDispatch { .. }
            )
        {
            Some(snapshot_progress_dir(&env.dir(kind)))
        } else {
            None
        };
        let mut me = Self {
            kind: Some(kind),
            env,
            gate,
            registry,
            cfg,
            started,
            history: Vec::new(),
            stats: SessionStats::default(),
            reasoning_log: Vec::new(),
            bash_runs: 0,
            bash_streak_since_verify: 0,
            contract_attempts: 0,
            contract_ok: None,
            contract_error: None,
            last_write_epoch: None,
            last_verified_epoch: None,
            last_compile_err: None,
            same_compile_err: 0,
            last_selfcheck_epoch: None,
            last_dispatch_epoch: None,
            token_reminded: false,
            epoch_nudged: false,
            empty_tool_epochs: 0,
            ignored_invites: 0,
            guidance_baseline,
            progress_snapshot,
            progress_verified: None,
            no_progress_streak: 0,
            runner: None,
            extra_schemas: Vec::new(),
        };
        if allow_exit {
            me.extra_schemas.push(exit_schema());
        }
        me
    }

    /// Manager 的会话：没有 `exit`，也没有产物门控。
    pub fn manager(env: Environment, registry: ToolRegistry, cfg: SessionConfig) -> Self {
        let started = SystemTime::now();
        Self {
            kind: None,
            env,
            gate: None,
            registry,
            cfg: SessionConfig {
                allow_exit: false,
                completion: CompletionRule::Artifact,
                ..cfg
            },
            started,
            history: Vec::new(),
            stats: SessionStats::default(),
            reasoning_log: Vec::new(),
            bash_runs: 0,
            bash_streak_since_verify: 0,
            contract_attempts: 0,
            contract_ok: None,
            contract_error: None,
            last_write_epoch: None,
            last_verified_epoch: None,
            last_compile_err: None,
            same_compile_err: 0,
            last_selfcheck_epoch: None,
            last_dispatch_epoch: None,
            token_reminded: false,
            epoch_nudged: false,
            empty_tool_epochs: 0,
            ignored_invites: 0,
            guidance_baseline: None,
            progress_snapshot: None,
            progress_verified: None,
            no_progress_streak: 0,
            runner: None,
            extra_schemas: Vec::new(),
        }
    }

    pub fn kind(&self) -> Option<AgentKind> {
        self.kind
    }

    /// 给 Manager 挂上"派活"能力：注入 `send_agent_task` 工具声明。
    ///
    /// Manager 仍然没有 `exit`、没有 `write_file`——派活是它唯一的行动方式。
    pub fn attach_subagents(&mut self, runner: Arc<dyn SubAgentRunner>) {
        self.extra_schemas.push(faio_core::ToolSchema {
            name: "send_agent_task".to_string(),
            description: "把一个子任务派给专家 agent，等它完整跑完后返回它的结论。".to_string(),
            parameters: serde_json::json!({
                "type": "object",
                "properties": {
                    "agent_name": {
                        "type": "string",
                        "description": "harness / executor / coverage"
                    },
                    "task_description": {
                        "type": "string",
                        "description": "具体任务：写哪个文件、覆盖哪些 API、成功判据"
                    }
                },
                "required": ["agent_name", "task_description"]
            }),
        });
        self.runner = Some(runner);
    }

    /// 每个 epoch 的推理侧写（顺序 = epoch 递增）。
    pub fn reasoning_log(&self) -> &[crate::reasoning::EpochReasoning] {
        &self.reasoning_log
    }

    pub fn stats(&self) -> SessionStats {
        self.stats.clone()
    }

    pub fn history(&self) -> &[ChatMessage] {
        &self.history
    }

    /// 本会话对外广播的全部工具名（注册表 + 会话注入的 exit / send_agent_task）。
    ///
    /// 这是"白名单即隔离"的可断言面：测试直接对比它和 `whitelist(kind)`。
    pub fn tool_schema_names(&self) -> Vec<String> {
        let mut names: Vec<String> = self
            .registry
            .names()
            .into_iter()
            .map(|n| n.to_string())
            .collect();
        names.extend(self.extra_schemas.iter().map(|s| s.name.clone()));
        names.sort();
        names
    }

    pub fn started(&self) -> SystemTime {
        self.started
    }

    /// 跑一次完整的 agent 生命周期。
    pub async fn run(
        &mut self,
        llm: &dyn ToolLlm,
        system: &str,
        task: &str,
    ) -> Result<SessionOutcome, FaioError> {
        self.history.push(ChatMessage::System {
            content: system.to_string(),
        });
        self.history.push(ChatMessage::User {
            content: task.to_string(),
        });

        let mut epoch: u32 = 0;
        let mut consecutive_timeouts: u32 = 0;
        loop {
            if epoch >= self.cfg.max_epochs {
                return Ok(SessionOutcome::EpochsExhausted {
                    epochs: self.stats.epochs,
                });
            }
            epoch += 1;
            self.stats.epochs = epoch;
            // **轮内 token 硬上限**（2026-11-28 事故）：预算用尽就停这次会话，
            // 不再靠"下一次派活时拦"——派活间隙可以烧掉整轮预算。
            if let Some(runner) = &self.runner {
                if runner.round_budget_exhausted() {
                    return Ok(SessionOutcome::Stopped {
                        reason: "本轮 token 预算用尽（epoch 级硬停）".to_string(),
                        epochs: self.stats.epochs,
                    });
                }
            }

            repair_tool_pairing(&mut self.history);
            let req = ToolRequest {
                messages: self.history.clone(),
                tools: {
                    let mut v = self.registry.schemas();
                    v.extend(self.extra_schemas.iter().cloned());
                    v
                },
                max_tokens: self.cfg.max_tokens,
                temperature: self.cfg.temperature,
                tool_choice: ToolChoice::Auto,
            };
            let req_budget = llm_request_budget();
            let resp = match tokio::time::timeout(req_budget, llm.complete_tools(req)).await {
                Ok(Ok(r)) => {
                    consecutive_timeouts = 0;
                    r
                }
                Ok(Err(e)) => {
                    let text = e.to_string();
                    if is_timeout_error(&text) {
                        consecutive_timeouts += 1;
                        self.stats.tool_errors += 1;
                        if consecutive_timeouts >= 3 {
                            return Err(FaioError::Llm(format!(
                                "llm_timeout: 连续 3 次 LLM 请求超时（{text}）"
                            )));
                        }
                        self.history.push(ChatMessage::User {
                            content: format!(
                                "【LLM 超时】上一次请求超时（第 {consecutive_timeouts}/3 次）。\
                                 请缩小输出、直接给出下一步动作；连续 3 次超时会终止本 agent。"
                            ),
                        });
                        continue;
                    }
                    return Err(e);
                }
                Err(_) => {
                    // 外层请求级超时：即使 reqwest 层卡住，也必须变成可分类的 llm_timeout。
                    let text = format!(
                        "llm_timeout: request timeout after {}s",
                        req_budget.as_secs()
                    );
                    consecutive_timeouts += 1;
                    self.stats.tool_errors += 1;
                    if consecutive_timeouts >= 3 {
                        return Err(FaioError::Llm(format!(
                            "llm_timeout: 连续 3 次 LLM 请求超时（{text}）"
                        )));
                    }
                    self.history.push(ChatMessage::User {
                        content: format!(
                            "【LLM 超时】上一次请求超时（第 {consecutive_timeouts}/3 次）。\
                             请缩小输出、直接给出下一步动作；连续 3 次超时会终止本 agent。"
                        ),
                    });
                    continue;
                }
            };

            self.stats.prompt_tokens += resp.prompt_tokens;
            self.stats.completion_tokens += resp.completion_tokens;
            self.history.push(ChatMessage::Assistant {
                content: resp.text.clone(),
                tool_calls: resp.tool_calls.clone(),
            });

            // 提醒先入缓冲，等本批 tool 结果全部写回后再插入；
            // 否则历史会变成 assistant(tool_calls) -> user -> tool，服务端直接 400。
            let mut pending_user: Vec<String> = Vec::new();
            let total = self.stats.total_tokens();
            // 到线仍要让本批 tool 执行完（否则最后一份 guidance 永远写不出去）；
            // 执行完再返回 TokenExceeded。
            let hard_stop = total >= self.cfg.max_token_len;
            if hard_stop && resp.tool_calls.is_empty() {
                return Ok(SessionOutcome::TokenExceeded {
                    epochs: self.stats.epochs,
                    tokens: total,
                });
            }
            let threshold = (self.cfg.max_token_len as f64 * self.cfg.reminder_ratio as f64) as u64;
            if !self.token_reminded && total >= threshold {
                self.token_reminded = true;
                pending_user.push(format!(
                    "【紧急】你的上下文已用掉 {total}/{} tokens（超过 {:.0}%）。\
                     立刻把你已经确认的事实压缩成结论，不要开启新的探索；\
                     如果任务已经完成就调用 exit，否则把当前进度写成文件再 exit。",
                    self.cfg.max_token_len,
                    self.cfg.reminder_ratio * 100.0
                ));
            }

            // 轮次预算提醒：到 60% 还没收尾，就明确要求模型收尾，避免烧完整个预算
            if !self.epoch_nudged
                && self.cfg.max_epochs >= 6
                && epoch * 5 >= self.cfg.max_epochs * 3
            {
                self.epoch_nudged = true;
                pending_user.push(format!(
                    "【收尾】你已经用了 {epoch}/{} 轮。\
                     如果产物已经落盘，立刻调用 exit 并写清结果；\
                     如果卡住，直接说明卡在哪一步，不要继续盲试。",
                    self.cfg.max_epochs
                ));
            }

            tracing::info!(
                agent = ?self.kind,
                epoch,
                tools = ?resp.tool_calls.iter().map(|c| c.name.as_str()).collect::<Vec<_>>(),
                tokens = total,
                "agent epoch"
            );
            self.append_progress(epoch, total, &resp);
            if resp.tool_calls.iter().any(|c| c.name == "bash") {
                self.bash_runs = self.bash_runs.saturating_add(1);
            }
            // **推理侧写**（2026-11-25）：把这一步的思考与机械证据一起落盘。
            // 没有它，事后只能翻 68 KB transcript，且无法回答"为什么强杀/为什么选这个入口"。
            {
                let tools: Vec<String> =
                    resp.tool_calls.iter().map(|c| c.name.clone()).collect();
                let gate_open = self.rejection_reason().is_none();
                let entry = crate::reasoning::EpochReasoning::build(
                    epoch,
                    &resp.text,
                    tools,
                    self.stats.prompt_tokens + self.stats.completion_tokens,
                    gate_open,
                    self.ignored_invites,
                );
                self.reasoning_log.push(entry);
            }

            // 退出邀请的计数：产物已齐但本回合没有调用 exit -> 记一次无视
            //
            // **修复动作不算"无视"**（2026-11-25 复核）：0001 的真实轨迹是
            // 自检崩溃 → 判断"这是 harness 缺陷" → 正在写补丁时被第 3 次邀请强杀；
            // 把 write/patch/compile 也算成无视，等于杀掉正确的修复。
            if self.cfg.allow_exit {
                let called_exit = resp.tool_calls.iter().any(|c| c.name == "exit");
                // **`bash` 也豁免**（2026-11-25 复核 B2）：硬约束 1 要求用 bash 跑三条
                // 自检，而门在第一次 write 后就开了 —— 把 bash 算成"无视邀请"，
                // 合规会话必然在第 3 次自检/诊断时被强杀（r1 四路实测 3/5 仍被杀）。
                // 反复只读（open/find_file/goto）才计入；这类空转由 max_epochs/token 兜底。
                let tools: Vec<String> =
                    resp.tool_calls.iter().map(|c| c.name.clone()).collect();
                let repairing = crate::session::counts_as_ignored_invite(&tools) == false;
                if self.rejection_reason().is_none() && !called_exit && !repairing {
                    self.ignored_invites += 1;
                    if self.ignored_invites >= 3 {
                        self.answer_unhandled(&resp.tool_calls, &std::collections::BTreeSet::new(), "未执行：会话被强制收尾");
                        return Ok(SessionOutcome::CompletedForced {
                            epochs: self.stats.epochs,
                        });
                    }
                } else if called_exit {
                    self.ignored_invites = 0;
                }
            }

            if resp.tool_calls.is_empty() {
                // NoProgress：只说话/不动作的 epoch 一定没有产物进展，必须计数。
                if let Some(outcome) = self.note_epoch_progress(epoch) {
                    return Ok(outcome);
                }
                for note in pending_user.drain(..) {
                    self.history.push(ChatMessage::User { content: note });
                }
                // 空转计数：连着两轮只说话不干活就停，别把 epoch 烧光。
                // 2026-11-14 实测：libarchive 的 3 路 harness 全部「轮次耗尽」，
                // transcript 末尾正是「你没有发起任何工具调用」。
                self.empty_tool_epochs = self.empty_tool_epochs.saturating_add(1);
                // 只对**具体 agent**（kind=Some）且**有 exit 工具**的会话生效。
                // Manager 的 kind 是 None，"先观察几轮再派活"是它的正常节奏；
                // Manager 的收尾由 `CompletionRule::NoDispatch` 负责。
                if self.kind.is_some()
                    && self.cfg.allow_exit
                    && self.empty_tool_epochs >= EMPTY_TOOL_EPOCH_LIMIT
                {
                    return Ok(SessionOutcome::NoProgress {
                        epochs: self.stats.epochs,
                        limit: self.empty_tool_epochs,
                    });
                }
                self.history.push(ChatMessage::User {
                    content: NO_ACTION_REMINDER.to_string(),
                });
                continue;
            }

            self.empty_tool_epochs = 0;
            let mut handled: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
            for call in resp.tool_calls.clone() {
                if call.name == "send_agent_task" {
                    self.handle_dispatch(&call).await;
                    handled.insert(call.id.clone());
                    if let Some(runner) = &self.runner {
                        if runner.round_failed() {
                            self.answer_unhandled(&resp.tool_calls, &handled, "未执行：本轮 0 measured 止损");
                            return Ok(SessionOutcome::Stopped {
                                reason: "本轮 0 measured，按硬门止损（继续重生成只会烧预算）".to_string(),
                                epochs: self.stats.epochs,
                            });
                        }
                        if runner.round_budget_exhausted() {
                            self.answer_unhandled(&resp.tool_calls, &handled, "未执行：本轮 token 预算用尽");
                            return Ok(SessionOutcome::Stopped {
                                reason: "本轮 token 预算用尽，按上限停止（不是完成）".to_string(),
                                epochs: self.stats.epochs,
                            });
                        }
                        if runner.round_complete() {
                            self.answer_unhandled(&resp.tool_calls, &handled, "未执行：本轮已完成");
                            return Ok(SessionOutcome::GoalReached {
                                epochs: self.stats.epochs,
                            });
                        }
                    }
                    continue;
                }
                if call.name == "exit" {
                    handled.insert(call.id.clone());
                    match self.handle_exit(&call, epoch) {
                        Ok(Some(outcome)) => {
                            self.push_tool_result(&call, "exit 已接受，会话结束。");
                            self.answer_unhandled(&resp.tool_calls, &handled, "未执行：会话已 exit");
                            return Ok(outcome);
                        }
                        Ok(None) => continue,
                        Err(e) => return Err(e),
                    }
                }
                self.execute_and_record(&call, epoch).await;
                handled.insert(call.id.clone());
            }
            for note in pending_user.drain(..) {
                self.history.push(ChatMessage::User { content: note });
            }
            // NoProgress：本 epoch 的工具都执行完了，现在才可判定进展。
            let no_progress = self.note_epoch_progress(epoch);
            if hard_stop {
                return Ok(SessionOutcome::TokenExceeded {
                    epochs: self.stats.epochs,
                    tokens: total,
                });
            }
            // **预算检查点**（2026-11-27 现场）：Builder 花掉 ≥50% 预算却从未验证 →
            // 停下并交回编排器。`Stopped` 而不是 `Exited`：它**没有**完成任务；
            // 编排器（c7fe133）会走"首次构建失败 → 回炉 Builder"的路径。
            // 依据：本轮 604,997/600,000 撞线时，唯一一次构建验证的结果模型根本没读到。
            // 这是"钱花到一半还没验证"的机械事实，不是次数上限。
            if builder_verify_checkpoint(
                self.kind,
                self.last_verified_epoch.is_some(),
                self.stats.total_tokens(),
                self.cfg.max_token_len,
                builder_checkpoint_frac(),
            ) {
                return Ok(SessionOutcome::Stopped {
                    reason: format!(
                        "budget_checkpoint_no_verify: 已用 {}/{} token 且从未跑过构建验证，交回编排器重派",
                        self.stats.total_tokens(),
                        self.cfg.max_token_len
                    ),
                    epochs: self.stats.epochs,
                });
            }
            if let Some(outcome) = no_progress {
                return Ok(outcome);
            }
        }
    }

    fn answer_unhandled(
        &mut self,
        calls: &[ToolCall],
        handled: &std::collections::BTreeSet<String>,
        reason: &str,
    ) {
        for call in calls {
            if !handled.contains(&call.id) {
                self.push_tool_result(call, reason);
            }
        }
    }

    /// 每个 epoch 追加一行进度（外部 watchdog/运维可实时看到卡在哪一步）。
    fn append_progress(&self, epoch: u32, tokens: u64, resp: &ToolResponse) {
        let Some(path) = &self.cfg.progress_path else {
            return;
        };
        if let Some(dir) = path.parent() {
            let _ = std::fs::create_dir_all(dir);
        }
        let line = serde_json::json!({
            "agent": self.kind.map(|k| format!("{k:?}")),
            "epoch": epoch,
            "tokens": tokens,
            "tools": resp.tool_calls.iter().map(|c| c.name.clone()).collect::<Vec<_>>(),
            "unix": std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0),
        });
        if let Ok(mut f) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
        {
            use std::io::Write;
            let _ = writeln!(f, "{}", serde_json::to_string(&line).unwrap_or_default());
        }
    }

    /// 把契约软门事件追加到 `state/contract_gate.jsonl`（可审计，不靠日志 grep）。
    fn record_contract_gate(&self, event: &str, path: &std::path::Path) {
        let line = serde_json::json!({
            "schema": "contract_gate_v1",
            "agent": self.kind.map(|k| format!("{k:?}")),
            "harness_file": path.file_name().map(|n| n.to_string_lossy().to_string()),
            "event": event,
            "attempts": self.contract_attempts,
            "ok": self.contract_ok,
            "error": self.contract_error,
            "unix": std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0),
        });
        let dir = self.env.root().join("state");
        let _ = std::fs::create_dir_all(&dir);
        if let Ok(mut f) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(dir.join("contract_gate.jsonl"))
        {
            use std::io::Write;
            let _ = writeln!(f, "{}", serde_json::to_string(&line).unwrap_or_default());
        }
    }

    /// 契约软门结果：`(尝试次数, 是否通过, 错误原文)`。
    pub fn contract_status(&self) -> (u32, Option<bool>, Option<String>) {
        (
            self.contract_attempts,
            self.contract_ok,
            self.contract_error.clone(),
        )
    }

    /// 处理 `exit`：返回 `Some` 表示真的退出了，`None` 表示被拒绝、继续跑。
    fn handle_exit(
        &mut self,
        call: &ToolCall,
        epoch: u32,
    ) -> Result<Option<SessionOutcome>, FaioError> {
        if !self.cfg.allow_exit {
            self.push_tool_result(
                call,
                "本 agent 没有 exit 工具：Manager 靠观察状态与派活推进，不允许自行结束。",
            );
            self.stats.tool_errors += 1;
            return Ok(None);
        }

        let args: serde_json::Value = serde_json::from_str(if call.arguments.trim().is_empty() {
            "{}"
        } else {
            &call.arguments
        })
        .unwrap_or(serde_json::Value::Null);
        let reason = args
            .get("reason")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        // **Builder 的 `force` 不豁免完成闸**（2026-11-27）：构建脚本必须真的验证通过；
        // 否则模型在预算压力下用 force 退出，编排器只看到一个"脚本在、产物无"的现场。
        let forced = args
            .get("force")
            .and_then(|v| v.as_bool())
            .unwrap_or(false)
            && !matches!(self.kind, Some(AgentKind::Builder));

        if forced {
            // **force 不豁免降档**（2026-11-26 复核）：逃得掉软门、逃不掉 findings 降档。
            if let Some(gate) = self.cfg.contract_gate.clone() {
                self.contract_ok = Some(false);
                self.contract_error = Some("contract_forced: 用 force 跳过契约校验".to_string());
                self.record_contract_gate("forced", &gate.path);
            }
            return Ok(Some(SessionOutcome::Exited {
                reason,
                forced: true,
                epochs: self.stats.epochs,
            }));
        }

        if let Some(reminder) = self.rejection_reason() {
            self.stats.rejected_exits += 1;
            self.push_tool_result(call, &reminder);
            return Ok(None);
        }

        // **契约软门**（2026-11-26 复核）：只拒一次。
        // 放在 completion 判据**之后**：否则模型还没编译成功就被契约拦住，
        // 会同时收到两条拒绝理由，最容易把会话推进死循环。
        if let Some(gate) = self.cfg.contract_gate.clone() {
            match validate_contract_file(&gate.path) {
                Ok(_) => {
                    self.contract_ok = Some(true);
                    self.record_contract_gate("ok", &gate.path);
                }
                Err(err) => {
                    self.contract_ok = Some(false);
                    self.contract_error = Some(err.clone());
                    if self.contract_attempts < gate.attempts_max {
                        self.contract_attempts += 1;
                        self.stats.rejected_exits += 1;
                        self.record_contract_gate("rejected", &gate.path);
                        let hint = contract_rejection_text(&gate.path, &err);
                        self.push_tool_result(call, &hint);
                        return Ok(None);
                    }
                    // 已拒过：放行，但结果落盘（findings 会降档）。
                    self.record_contract_gate("released_after_retry", &gate.path);
                }
            }
        }

        let _ = epoch;
        Ok(Some(SessionOutcome::Exited {
            reason,
            forced: false,
            epochs: self.stats.epochs,
        }))
    }

    /// 退出被拒的理由；`None` 表示可以退出。
    fn rejection_reason(&self) -> Option<String> {
        if let Some(gate) = &self.gate {
            if let Err(reminder) = gate.check() {
                return Some(reminder);
            }
        }
        if let CompletionRule::GuidanceReady = self.cfg.completion {
            let dir = self.env.root().join("coverage_guidance");
            let baseline = self
                .guidance_baseline
                .clone()
                .unwrap_or_else(|| snapshot_dir(&dir));
            let ok = match guidance_ready(&dir, &baseline) {
                Ok(v) => v,
                Err(msg) => return Some(msg),
            };
            if !ok.0 {
                return Some(ok.1);
            }
        }
        if let CompletionRule::ArtifactAndVerified { tool } = self.cfg.completion {
            // 两条独立事实任一成立即可收尾（2026-11-29 实测：只认编译成功时，
            // 一个工具链 bug 就能让整轮 4 路 × 20 epoch 全部无法退出）：
            //   ① 最后一次写盘之后编译成功；
            //   ② 最后一次写盘之后真的用 fixed-input 跑过一次（`-runs=N` 回执）。
            let selfchecked = match (self.last_selfcheck_epoch, self.last_write_epoch) {
                (Some(s), Some(w)) => s >= w,
                _ => false,
            };
            if selfchecked {
                return None;
            }
            match (self.last_verified_epoch, self.last_write_epoch) {
                (None, _) => {
                    return Some(format!(
                        "退出被拒绝：你还没有成功运行过 `{tool}`。\
                         必须先验证（编译/构建）通过再退出，不要只交源码。"
                    ))
                }
                (Some(v), Some(w)) if w > v => {
                    return Some(format!(
                        "退出被拒绝：你在第 {w} 轮改过文件，但最后一次成功 `{tool}` 是第 {v} 轮。\
                         改完必须重新验证，验证通过才能退出。"
                    ))
                }
                _ => {}
            }
        }
        None
    }

    /// NoProgress 规则的每 epoch 判定：`Some` = 达到阈值，应立即正常停止。
    ///
    /// 进展 = 本 agent 产物目录新增/内容变化（复用 ExitGate 的目录快照判据），
    /// 或验证类工具成功（复用 `last_verified_epoch` 路径）。任何进展都清零连续计数。
    fn note_epoch_progress(&mut self, epoch: u32) -> Option<SessionOutcome> {
        // **同一编译错误连续 2 次 → 止损**（2026-11-29 专家复核）。
        // 这类重复不是"再试一次就好"，而是"改法/工具链有问题"；继续试只会烧预算。
        // **第一次写盘之前不算空转**（2026-11-29 专家复核，实测代价最大的一处）：
        // 上一条把 `no_progress_epochs` 配成 8 之后，9 个 session 里有 8 个在
        // "读源码阶段"就被判空转杀掉（`harness_0001` 连续 8 个 epoch 全是 sed/grep，
        // 一次 write_file 都没有），于是 4 路里只有 1 路活到能写 —— k 从 4 掉到 1。
        // 读源码是写 harness 的前置工作（httplib.h 就有 18k 行），不该被死刑对待。
        // 写盘之后如果还连续 8 轮不动，那才是真空转。
        // 例外：显式声明 `CompletionRule::NoProgress` 的调用方（老行为/测试）保持原语义，
        // 它们本来就是"什么都不做也该停"的场景；这条守卫只针对
        // `ArtifactAndVerified + no_progress_epochs` 这个组合（harness 会话）。
        if self.last_write_epoch.is_none()
            && !matches!(self.cfg.completion, CompletionRule::NoProgress { .. })
        {
            return None;
        }
        if self.same_compile_err >= 2 {
            return Some(SessionOutcome::Stopped {
                reason: format!(
                    "同一编译错误连续 {} 次（{}）；改法没有变化，止损",
                    self.same_compile_err,
                    self.last_compile_err.clone().unwrap_or_default()
                ),
                epochs: epoch,
            });
        }
        // Manager：连续 N 个 epoch 没成功派活就收尾（证据驱动，不再靠 epoch 用完）。
        if dispatch_starved(&self.cfg.completion, self.last_dispatch_epoch, epoch) {
            let limit = match &self.cfg.completion {
                CompletionRule::NoDispatch { epochs } => (*epochs).max(1),
                _ => 1,
            };
            return Some(SessionOutcome::NoProgress {
                epochs: self.stats.epochs,
                limit,
            });
        }
        // 新字段优先；旧的 `CompletionRule::NoProgress` 变体仍兼容。
        let limit = match (self.cfg.no_progress_epochs, &self.cfg.completion) {
            (Some(n), _) => n.max(1),
            (None, CompletionRule::NoProgress { epochs }) => (*epochs).max(1),
            _ => return None,
        };
        let mut progressed = false;
        if let (Some(before), Some(kind)) = (self.progress_snapshot.as_ref(), self.kind) {
            let now = snapshot_progress_dir(&self.env.dir(kind));
            if now != *before {
                progressed = true;
                self.progress_snapshot = Some(now);
            }
        }
        if self.last_verified_epoch != self.progress_verified {
            progressed = true;
            self.progress_verified = self.last_verified_epoch;
        }
        if progressed {
            self.no_progress_streak = 0;
            self.stats.no_progress_epochs = 0;
            self.stats.last_progress_epoch = epoch;
            return None;
        }
        self.no_progress_streak = self.no_progress_streak.saturating_add(1);
        self.stats.no_progress_epochs = self.no_progress_streak;
        if self.no_progress_streak >= limit {
            return Some(SessionOutcome::NoProgress {
                epochs: self.stats.epochs,
                limit,
            });
        }
        None
    }

    /// 处理 `send_agent_task`：同步跑完子 agent，把结论作为 observation 回灌。
    async fn handle_dispatch(&mut self, call: &ToolCall) {
        self.stats.tool_calls += 1;
        let runner = match self.runner.clone() {
            Some(r) => r,
            None => {
                self.stats.tool_errors += 1;
                self.push_tool_result(call, "本会话没有挂载子 agent 运行器，无法派活。");
                return;
            }
        };
        let args: serde_json::Value = match serde_json::from_str(if call.arguments.trim().is_empty() {
            "{}"
        } else {
            &call.arguments
        }) {
            Ok(v) => v,
            Err(e) => {
                self.stats.tool_errors += 1;
                self.push_tool_result(call, &format!("参数不是合法 JSON：{e}"));
                return;
            }
        };
        let agent = args
            .get("agent_name")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let task = args
            .get("task_description")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        if agent.trim().is_empty() || task.trim().is_empty() {
            self.stats.tool_errors += 1;
            self.push_tool_result(call, "agent_name 与 task_description 都不能为空。");
            return;
        }

        // 阶段门：不在 LegalActions 里的派活直接被拒绝。
        // 这是结构性的——Manager 数不清"已经做过几次"，阶段机不会数错。
        let legal = runner.legal_actions();
        let canonical = crate::campaign::canonical_agent(&agent);
        let allowed = match canonical {
            Some(c) => legal.contains(&c),
            None => false,
        };
        tracing::info!(
            agent = %agent,
            stage = %runner.stage_label(),
            legal = ?legal,
            allowed,
            "send_agent_task 派活"
        );
        if !allowed {
            self.stats.tool_errors += 1;
            let obs = format!(
                "派活被拒绝：当前阶段 `{}`，合法动作是 {:?}。\
                 `{agent}` 现在不允许派（可能已完成，或前置没满足）。请先 observe_current_states 看状态。",
                runner.stage_label(),
                legal
            );
            self.push_tool_result(call, &obs);
            return;
        }
        // 硬超时按该 agent 的阶段预算算，不按派活顺序算。
        let budget = dispatch_budget(canonical);
        let dispatched =
            tokio::time::timeout(budget, runner.dispatch(&agent, &task)).await;
        match dispatched {
            Ok(Ok(reason)) => {
                tracing::info!(agent = %agent, reason = %reason, "子 agent 已结束");
                let obs = format!("子 agent `{agent}` 已结束：{reason}");
                self.push_tool_result(call, &obs);
            }
            Ok(Err(e)) => {
                tracing::warn!(agent = %agent, error = %e, "子 agent 派活失败");
                self.stats.tool_errors += 1;
                self.push_tool_result(call, &format!("派活失败：{e}"));
            }
            Err(_) => {
                tracing::warn!(agent = %agent, "子 agent 派活超时");
                self.stats.tool_errors += 1;
                self.push_tool_result(
                    call,
                    &format!(
                        "派活超时（>{}s）：该子 agent 未在预算内结束，按失败处理",
                        budget.as_secs()
                    ),
                );
            }
        }
    }

    /// 执行一个普通工具，并把 observation 写回历史。
    async fn execute_and_record(&mut self, call: &ToolCall, epoch: u32) {
        self.stats.tool_calls += 1;

        let tool = match self.registry.get(&call.name) {
            Some(t) => Arc::clone(t),
            None => {
                self.stats.tool_errors += 1;
                let msg = format!(
                    "工具 `{}` 不在本 agent 的白名单里，已被拒绝。可用工具：{}",
                    call.name,
                    self.registry.names().join(", ")
                );
                self.push_tool_result(call, &msg);
                return;
            }
        };

        let parsed: Result<serde_json::Value, _> = serde_json::from_str(if call.arguments
            .trim()
            .is_empty()
        {
            "{}"
        } else {
            &call.arguments
        });

        let (text, ok): (String, bool) = match parsed {
            Ok(serde_json::Value::Object(_)) => {
                let args = parsed.unwrap_or(serde_json::Value::Null);
                match tool.invoke(&args).await {
                    Ok(text) => (text, true),
                    Err(ToolError(msg)) => (format!("Error: {msg}"), false),
                }
            }
            _ => (
                format!("Error: 参数不是合法的 JSON 对象：{}", call.arguments),
                false,
            ),
        };

        if ok && tool.mutates_files() {
            self.last_write_epoch = Some(epoch);
        }
        // Manager 的证据驱动判据：成功派活就是"这一轮干了有用的事"。
        if ok && call.name == "send_agent_task" {
            self.last_dispatch_epoch = Some(epoch);
        }
        if let CompletionRule::ArtifactAndVerified { tool: verified } = self.cfg.completion {
            if ok && call.name == verified {
                self.last_verified_epoch = Some(epoch);
            }
        }
        // **同一编译错误连续 2 次就止损**：归一化（去地址/去行号/截断）后相同
        // 即视为同一错误。判定在 `note_epoch_progress` 里。
        if call.name == "compile_and_check_harness" {
            if ok {
                self.last_compile_err = None;
                self.same_compile_err = 0;
            } else {
                let sig = compile_error_signature(&text);
                if self.last_compile_err.as_deref() == Some(sig.as_str()) {
                    self.same_compile_err += 1;
                } else {
                    self.same_compile_err = 1;
                    self.last_compile_err = Some(sig);
                }
            }
        }
        // fixed-input 自检回执。**可信来源是专用工具 `run_harness`**：它自己校验
        // 二进制比源码新、拒绝 `-runs=0`、并要求 libFuzzer 的执行统计出现。
        // 旧实现只匹配 bash 输出里的字样（2026-11-29 专家复核 P1-6）：
        // `echo "stat::number_of_executed_units"` 就能伪造回执，`-runs=0` 也算。
        // 兼容：该语言没有 `run_harness` 工具时（Rust 走 `cargo fuzz`）保留旧判据。
        if ok {
            let has_run_tool = self.registry.get("run_harness").is_some();
            let by_tool = call.name == "run_harness";
            let by_bash = !has_run_tool
                && call.name == "bash"
                && (text.contains("executed the target code on a fixed set of inputs")
                    || text.contains("stat::number_of_executed_units"));
            if by_tool || by_bash {
                self.last_selfcheck_epoch = Some(epoch);
            }
        }
        // NoProgress：验证类工具成功就是一次"验证状态变化"，复用同一字段。
        if (self.cfg.no_progress_epochs.is_some()
            || matches!(self.cfg.completion, CompletionRule::NoProgress { .. }))
            && ok
            && is_verification_tool(&call.name)
        {
            self.last_verified_epoch = Some(epoch);
        }
        if !ok {
            self.stats.tool_errors += 1;
        }
        self.push_tool_result(call, &text);

        // **确定性 nudge**（2026-11-27 现场）：连续 N 次 bash 且从未验证 →
        // 在本次 observation 末尾插一行。不依赖模型"记得"——本轮 80%/60% 两条软提醒
        // 都发过了，模型照样把唯一一次构建验证留到最后一个 epoch。
        if call.name == "bash" {
            self.bash_streak_since_verify = self.bash_streak_since_verify.saturating_add(1);
        } else if is_verification_tool(&call.name) {
            self.bash_streak_since_verify = 0;
        }
        let nudge_at = builder_nudge_bash();
        if matches!(self.kind, Some(AgentKind::Builder))
            && self.last_verified_epoch.is_none()
            && self.bash_streak_since_verify == nudge_at
        {
            if let Some(ChatMessage::Tool { content, .. }) = self.history.last_mut() {
                content.push_str(&format!(
                    "\n[编排器] 你已经连续 {nudge_at} 个动作在 bash 探查，但还没有一次构建验证返回。\n\
                     装依赖 / configure / 编一两个 TU 就足以暴露只有真跑才会出现的错误；\n\
                     先跑一次 run_and_check_build_script，再继续补全。"
                ));
            }
        }

        // Manager 的观察必须带"阶段 + 合法动作 + 已完成"，否则它会重复派活。
        if call.name == "observe_current_states" {
            if let Some(runner) = self.runner.clone() {
                let block = runner.status_block();
                if !block.is_empty() {
                    if let Some(ChatMessage::Tool { content, .. }) = self.history.last_mut() {
                        content.push_str("\n\n");
                        content.push_str(&block);
                    }
                }
            }
        }

        // 产物就绪就把"现在可以退出"直接写进 observation。
        // 这不是替模型做决定，而是把门控状态告诉它——否则模型不知道自己已经完成任务。
        if ok && self.cfg.allow_exit && self.rejection_reason().is_none() {
            if let Some(ChatMessage::Tool { content, .. }) = self.history.last_mut() {
                content.push_str(
                    &format!(
                        "\n（门控状态：产物已落盘。exit 前请确认已满足 SLOT_TASK_HEAD 硬约束 1：\n \
                         用 bash 跑过三条自检（空输入 / 全字节区间 / ≥128 字节随机），都 exit=0 并贴出 execs 行。\n \
                         只编过没跑过的路会被记 unverified（不计入 K）；崩过的路请在 reason 里写清崩在 harness 还是库。\n \
                         这是第 {}/3 次非 exit 收尾邀请（本会话已跑 {} 次 bash）：写文件/改代码/编译/跑自检\n \
                         这类「在干活」的动作不再计数，只有连续三次纯探索动作（读文件、查找、跳转）才会被强制收尾。）",
                        self.ignored_invites + 1,
                        self.bash_runs
                    ),
                );
            }
        }
    }

    fn push_tool_result(&mut self, call: &ToolCall, text: &str) {
        self.history.push(ChatMessage::Tool {
            tool_call_id: call.id.clone(),
            // **不再回显 `<TOOL_CALL>`**（2026-11-29 专家复核）：历史里已经有
            // assistant 那一轮的 tool_call，回显纯属重复。实测工具回包占输入 token
            // 的 43%，其中这部分是纯冗余。
            content: format!(
                "<OBSERVATION>\n{}\n</OBSERVATION>\n(Current directory: {})\n\n{}",
                text,
                self.env.root().display(),
                NEXT_ACTION_PLANNING
            ),
        });
    }
}

/// 编译错误的归一化签名：去掉地址/行号抖动，只留"错误行"。
///
/// 目的不是精确比较，而是回答"这是不是同一个错"：同一类错误连续出现两次
/// 就说明改法没变（或工具链坏了），再试一次没有信息增益。
fn compile_error_signature(text: &str) -> String {
    let mut sig = String::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        if !(line.contains("error:") || line.contains("Error:") || line.contains("undefined reference"))
        {
            continue;
        }
        let mut cleaned = String::new();
        let mut prev_digit = false;
        for ch in line.chars() {
            if ch.is_ascii_digit() {
                if !prev_digit {
                    cleaned.push('#');
                }
                prev_digit = true;
                continue;
            }
            prev_digit = false;
            cleaned.push(ch);
        }
        sig.push_str(&cleaned);
        sig.push('\n');
        if sig.len() > 240 {
            break;
        }
    }
    sig
}

use std::sync::Arc;


/// 连续多少个 bash 之后在 observation 里注入一次"先跑构建验证"的提醒。
///
/// 0 = 关闭。阈值走环境变量是为了不同目标能调，而不是把数字写进提示词
///（模型数不清自己的 token，写数字只会让它猜）。
fn builder_nudge_bash() -> u32 {
    std::env::var("FAIO_BUILDER_NUDGE_BASH")
        .ok()
        .and_then(|v| v.parse::<u32>().ok())
        .unwrap_or(6)
}

/// 预算检查点的阈值比例（服务启动时读一次，避免每 epoch 读环境变量）。
fn builder_checkpoint_frac() -> f64 {
    std::env::var("FAIO_VERIFY_CHECKPOINT_FRAC")
        .ok()
        .and_then(|v| v.parse::<f64>().ok())
        .filter(|f| *f > 0.0 && *f < 1.0)
        .unwrap_or(0.5)
}

/// 是否该以"从未验证却已花掉大半预算"为由结束 Builder 会话。
///
/// 只有 Builder + 从未验证 + 已用比例 ≥ frac 三条同时成立才停。
/// 非 Builder（Harness/Coverage/Seed/Manager）完全不受影响。
fn builder_verify_checkpoint(
    kind: Option<AgentKind>,
    verified: bool,
    total_tokens: u64,
    max_tokens: u64,
    frac: f64,
) -> bool {
    matches!(kind, Some(AgentKind::Builder))
        && !verified
        && max_tokens > 0
        && (total_tokens as f64) >= (max_tokens as f64) * frac
}

/// 哪些工具的成功表示"验证状态变化"（NoProgress 的第二种进展来源）。
///
/// 与 `ArtifactAndVerified` 的检测路径一致：编译/构建/真实跑 fuzz 都算验证；
/// 纯读取（open/find_file）不算。
fn is_verification_tool(name: &str) -> bool {
    name.starts_with("compile_and_check")
        || name.starts_with("run_and_check")
        || name == "run_fuzz_target"
        // `run_harness` 会自己校验二进制新鲜度并拒绝 `-runs=0`，是真正的"跑过"
        || name == "run_harness"
}

/// NoProgress 的产物快照：与 `ExitGate` 同一判据（新增文件 / mtime 变 / 长度变）。
///
/// 只看本 agent 自己的产物目录（`env.dir(kind)`），不越界读别的 agent 目录。
fn snapshot_progress_dir(dir: &Path) -> BTreeMap<PathBuf, (SystemTime, u64)> {
    let mut map = BTreeMap::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        let entries = match std::fs::read_dir(&d) {
            Ok(it) => it,
            Err(_) => continue,
        };
        for entry in entries.flatten() {
            let p = entry.path();
            if p.is_dir() {
                stack.push(p);
            } else if let Ok(meta) = entry.metadata() {
                let now = (
                    meta.modified().unwrap_or(SystemTime::UNIX_EPOCH),
                    meta.len(),
                );
                map.insert(p, now);
            }
        }
    }
    map
}

/// 兜底：任何 `assistant(tool_calls)` 后缺少的 tool 回复都补占位，
/// 保证请求永远不会因为历史结构不合法被服务端 400 拒绝。
fn repair_tool_pairing(history: &mut Vec<ChatMessage>) {
    let mut i = 0usize;
    while i < history.len() {
        let calls = match &history[i] {
            ChatMessage::Assistant { tool_calls, .. } => tool_calls.clone(),
            _ => {
                i += 1;
                continue;
            }
        };
        if calls.is_empty() {
            i += 1;
            continue;
        }
        let mut answered: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
        let mut j = i + 1;
        while j < history.len() {
            match &history[j] {
                ChatMessage::Tool { tool_call_id, .. } => {
                    answered.insert(tool_call_id.clone());
                    j += 1;
                }
                _ => break,
            }
        }
        let mut insert_at = j;
        for call in calls {
            if !answered.contains(&call.id) {
                history.insert(
                    insert_at,
                    ChatMessage::Tool {
                        tool_call_id: call.id,
                        content: "[placeholder] 工具未执行：会话提前结束。".to_string(),
                    },
                );
                insert_at += 1;
            }
        }
        i = insert_at;
    }
}

#[cfg(test)]
mod timeout_budget_tests {
    use super::*;

    #[test]
    fn env_secs_parses_and_falls_back() {
        assert_eq!(env_secs("FAIO_TEST_UNSET_ENV_XYZ", 7).as_secs(), 7);
        std::env::set_var("FAIO_TEST_ENV_SECS_XYZ", "3");
        assert_eq!(env_secs("FAIO_TEST_ENV_SECS_XYZ", 7).as_secs(), 3);
        std::env::remove_var("FAIO_TEST_ENV_SECS_XYZ");
    }
}

    #[test]
    fn c_guidance_section_one_parses_file_colon_func() {
        // 真实渲染格式（libexif R1 的 harness_0003_s1_guidance.md）：
        // 第 1 节每条是 `file.c:func`，后面括号里有文件路径和 branch 引用。
        // 旧解析器字符集只有 [字母数字 : _]，会把 API 名整条丢掉 → 0/3 valid。
        let text = "\
## 目标 API 组
- `exif-content.c:remove_not_recorded`（module，文件 `/home/x/src/libexif/exif-content.c`，未覆盖分支 1/2，blocker=Unreached/HarnessRelated）
  - branch: `src/libexif/exif-content.c:275:6`
- `exif-data.c:exif_data_alloc`（module，文件 `/home/x/src/libexif/exif-data.c`，未覆盖分支 2/3）
## 必需 helper
- `u` 是输入
";
        let names = guidance_api_names(text);
        assert_eq!(
            names,
            vec![
                "exif-content.c:remove_not_recorded".to_string(),
                "exif-data.c:exif_data_alloc".to_string()
            ],
            "路径与 branch 引用不能混进来，API 名不能被丢掉"
        );
    }

    #[test]
    fn c_guidance_passes_text_ok() {
        // 今天两次栽在同一个地方：`guidance_text_ok` 曾自带一份字符白名单
        // `[字母数字 : _]`，把 C 的 `file.c:func` 全丢掉 → names=0 → 判无效。
        // 这条锁住"C 形态的 3 个目标必须判有效"。
        let text = "\
## 目标 API 组
- `exif-content.c:remove_not_recorded`（module，文件 `/x/exif-content.c`）
- `exif-data.c:cmp_func`（module，文件 `/x/exif-data.c`）
- `exif-data.c:entry_set_byte_order`（module，文件 `/x/exif-data.c`）
## 必需 helper
- 先构造对象再调用
## 期望参数值
- 空输入 / 满容量各一组
";
        assert!(guidance_text_ok(text), "C 形态的 3 个 API 必须判有效");
        // 少于 3 个仍然无效
        let few = "\
## 目标 API 组
- `exif-content.c:only_one`（module）
## 必需 helper
- x
## 期望参数值
- 1
";
        assert!(!guidance_text_ok(few));
    }

#[cfg(test)]
mod builder_budget_tests {
    use super::*;

    #[test]
    fn checkpoint_only_fires_for_unverified_builder_over_half_budget() {
        // 三条同时成立才停：Builder + 从未验证 + 已用 ≥ 阈值
        assert!(builder_verify_checkpoint(
            Some(AgentKind::Builder),
            false,
            301_000,
            600_000,
            0.5
        ));
        // 验证过 → 不停（哪怕花得更多）
        assert!(!builder_verify_checkpoint(
            Some(AgentKind::Builder),
            true,
            599_000,
            600_000,
            0.5
        ));
        // 没到阈值 → 不停
        assert!(!builder_verify_checkpoint(
            Some(AgentKind::Builder),
            false,
            299_000,
            600_000,
            0.5
        ));
        // 非 Builder（Harness/Coverage/Seed/Manager）完全不受影响
        for k in [
            Some(AgentKind::Harness),
            Some(AgentKind::Coverage),
            Some(AgentKind::Seed),
            None,
        ] {
            assert!(!builder_verify_checkpoint(k, false, 599_000, 600_000, 0.5));
        }
        // 未设预算（0）不能除零/误停
        assert!(!builder_verify_checkpoint(
            Some(AgentKind::Builder),
            false,
            100,
            0,
            0.5
        ));
    }

    #[test]
    fn checkpoint_fraction_defaults_inside_unit_interval() {
        let f = builder_checkpoint_frac();
        assert!(f > 0.0 && f < 1.0, "{f}");
    }

    #[test]
    fn nudge_threshold_is_positive_by_default() {
        // 0 = 关闭；默认值必须 ≥1（否则这条确定性提醒永不触发）
        if std::env::var("FAIO_BUILDER_NUDGE_BASH").is_err() {
            assert!(builder_nudge_bash() >= 1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tool::{ShellOutput, ShellSpec, Tool, Toolbox, CommandRunner};
    use serde_json::{json, Value};
    use std::path::PathBuf;
    use std::sync::Mutex;

    // ---- 脚本化 LLM ----

    struct Scripted {
        steps: Mutex<Vec<ToolResponse>>,
        seen: Mutex<Vec<ToolRequest>>,
    }

    impl Scripted {
        fn new(steps: Vec<ToolResponse>) -> Arc<Self> {
            Arc::new(Self {
                steps: Mutex::new(steps),
                seen: Mutex::new(Vec::new()),
            })
        }

    }

    #[async_trait]
    impl ToolLlm for Scripted {
        async fn complete_tools(&self, req: ToolRequest) -> Result<ToolResponse, FaioError> {
            if let Ok(mut seen) = self.seen.lock() {
                seen.push(req);
            }
            let mut steps = self
                .steps
                .lock()
                .map_err(|_| FaioError::Llm("script poisoned".into()))?;
            if steps.is_empty() {
                Ok(ToolResponse {
                    text: "(脚本用尽)".to_string(),
                    tool_calls: Vec::new(),
                    prompt_tokens: 1,
                    completion_tokens: 1,
                })
            } else {
                Ok(steps.remove(0))
            }
        }
    }

    fn response(calls: Vec<ToolCall>, tokens: (u64, u64)) -> ToolResponse {
        ToolResponse {
            text: String::new(),
            tool_calls: calls,
            prompt_tokens: tokens.0,
            completion_tokens: tokens.1,
        }
    }

    fn call(name: &str, args: Value) -> ToolCall {
        ToolCall {
            id: format!("call_{name}"),
            name: name.to_string(),
            arguments: args.to_string(),
        }
    }

    // ---- 环境 ----

    struct NullRunner;

    #[async_trait]
    impl CommandRunner for NullRunner {
        async fn run(&self, _spec: &ShellSpec) -> Result<ShellOutput, String> {
            Ok(ShellOutput::default())
        }
    }

    struct FakeCompile {
        fail_first: Mutex<bool>,
    }

    #[async_trait]
    impl Tool for FakeCompile {
        fn name(&self) -> &'static str {
            "compile_and_check_harness"
        }
        fn description(&self) -> &str {
            "假编译"
        }
        fn parameters(&self) -> Value {
            json!({"type": "object", "properties": {}})
        }
        async fn invoke(&self, _args: &Value) -> Result<String, ToolError> {
            let mut fail = self.fail_first.lock().map_err(|_| ToolError::new("poison"))?;
            if *fail {
                *fail = false;
                return Err(ToolError::new("编译失败: E0308"));
            }
            Ok("编译通过".to_string())
        }
    }

    struct Fixture {
        env: Environment,
        toolbox: Toolbox,
        _base: PathBuf,
    }

    fn fixture(tag: &str) -> Fixture {
        let base = std::env::temp_dir().join(format!("ff-session-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let src = base.join("arrayvec");
        std::fs::create_dir_all(src.join("src")).expect("src");
        std::fs::write(src.join("src/lib.rs"), "pub struct ArrayVec;\n").expect("lib");
        let env = Environment::new(base.join("out"));
        env.ensure_layout().expect("layout");
        let toolbox = Toolbox::new(env.clone(), src, Arc::new(NullRunner));
        Fixture {
            env,
            toolbox,
            _base: base,
        }
    }

    // ---- 测试 ----

    #[tokio::test]
    async fn gate_sees_file_written_by_write_tool() {
        let fx = fixture("gatesee");
        // 门控必须先建（快照是"本轮开始时的目录"）
        let gate = fx.env.gate(AgentKind::Harness, SystemTime::now());
        let reg = fx.toolbox.build(AgentKind::Harness);
        let tool = reg.get("write_file").expect("write_file in whitelist");
        let obs = tool
            .invoke(&json!({"path": "harnesses/x.rs", "content": "y"}))
            .await
            .expect("write ok");
        assert!(obs.contains("已写入"), "{obs}");
        assert!(gate.check().is_ok(), "{:?}", gate.check());
        assert!(fx.env.dir(AgentKind::Harness).join("x.rs").exists());
    }

    #[tokio::test]
    async fn exit_is_rejected_then_accepted_after_writing_artifact() {
        let fx = fixture("gate");
        let llm = Scripted::new(vec![
            response(vec![call("exit", json!({"reason": "done"}))], (10, 5)),
            response(
                vec![call(
                    "write_file",
                    json!({"path": "harnesses/hand_000.rs", "content": "fn main(){}"}),
                )],
                (10, 5),
            ),
            response(vec![call("exit", json!({"reason": "done"}))], (10, 5)),
        ]);
        let started = SystemTime::now();
        let reg = fx.toolbox.build(AgentKind::Harness);
        let mut s = AgentSession::new(
            AgentKind::Harness,
            fx.env.clone(),
            reg,
            SessionConfig::default(),
            started,
        );
        let outcome = s.run(llm.as_ref(), "sys", "task").await.expect("run");
        assert!(outcome.is_exited(), "{outcome:?}\n{:#?}", s.history());
        assert_eq!(s.stats().rejected_exits, 1);
        let history = format!("{:?}", s.history());
        assert!(history.contains("退出被拒绝"), "{history}");
        assert!(fx.env.dir(AgentKind::Harness).join("hand_000.rs").exists());
    }

    #[tokio::test]
    async fn tool_outside_whitelist_is_rejected() {
        let fx = fixture("wlist");
        let llm = Scripted::new(vec![
            response(
                vec![call(
                    "write_file",
                    json!({"path": "coverage_guidance/x.md", "content": "x"}),
                )],
                (1, 1),
            ),
            response(
                vec![call(
                    "write_file",
                    json!({"path": "x", "content": "y"}),
                )],
                (1, 1),
            ),
        ]);
        let reg = fx.toolbox.build(AgentKind::Coverage);
        let mut s = AgentSession::new(
            AgentKind::Coverage,
            fx.env.clone(),
            reg,
            SessionConfig {
                max_epochs: 3,
                ..SessionConfig::default()
            },
            SystemTime::now(),
        );
        let outcome = s.run(llm.as_ref(), "sys", "task").await.expect("run");
        assert!(matches!(outcome, SessionOutcome::EpochsExhausted { .. }));
        let history = format!("{:?}", s.history());
        assert!(history.contains("不在本 agent 的白名单里"), "{history}");
    }

    #[tokio::test]
    async fn model_that_only_talks_gets_nudged_then_exhausts_epochs() {
        let fx = fixture("idle");
        let llm = Scripted::new(vec![
            response(Vec::new(), (1, 1)),
            response(Vec::new(), (1, 1)),
        ]);
        let reg = fx.toolbox.build(AgentKind::Harness);
        let mut s = AgentSession::new(
            AgentKind::Harness,
            fx.env.clone(),
            reg,
            SessionConfig {
                max_epochs: 2,
                ..SessionConfig::default()
            },
            SystemTime::now(),
        );
        let outcome = s.run(llm.as_ref(), "sys", "task").await.expect("run");
        // 阈值是 3：只有 2 轮空转时不该停（max_epochs=2 所以走到 EpochsExhausted）。
        // 这条同时锁住"别又把阈值悄悄改回 2"——2026-11-14 那次误杀就是这么来的。
        assert!(
            matches!(outcome, SessionOutcome::EpochsExhausted { .. }),
            "2 轮空转不该终止，实际 {outcome:?}"
        );
        let history = format!("{:?}", s.history());
        assert!(history.contains("没有发起任何工具调用"), "{history}");
    }

    #[tokio::test]
    async fn token_reminder_then_hard_stop() {
        let fx = fixture("tokens");
        let llm = Scripted::new(vec![
            response(Vec::new(), (500, 300)),
            response(Vec::new(), (500, 300)),
        ]);
        let reg = fx.toolbox.build(AgentKind::Harness);
        let mut s = AgentSession::new(
            AgentKind::Harness,
            fx.env.clone(),
            reg,
            SessionConfig {
                max_epochs: 10,
                max_token_len: 1000,
                ..SessionConfig::default()
            },
            SystemTime::now(),
        );
        let outcome = s.run(llm.as_ref(), "sys", "task").await.expect("run");
        assert_eq!(
            outcome,
            SessionOutcome::TokenExceeded {
                epochs: 2,
                tokens: 1600
            }
        );
        let history = format!("{:?}", s.history());
        assert!(history.contains("紧急"), "{history}");
    }

    #[tokio::test]
    async fn write_then_compile_rule_blocks_exit_after_late_edit() {
        let fx = fixture("verified");
        let llm = Scripted::new(vec![
            // 1 写
            response(
                vec![call(
                    "write_file",
                    json!({"path": "harnesses/a.rs", "content": "v1"}),
                )],
                (1, 1),
            ),
            // 2 编译通过
            response(vec![call("compile_and_check_harness", json!({}))], (1, 1)),
            // 3 又改了一行
            response(
                vec![call(
                    "write_file",
                    json!({"path": "harnesses/a.rs", "content": "v2"}),
                )],
                (1, 1),
            ),
            // 4 想直接退出 → 必须被拒
            response(vec![call("exit", json!({"reason": "done"}))], (1, 1)),
            // 5 重新编译
            response(vec![call("compile_and_check_harness", json!({}))], (1, 1)),
            // 6 再退出 → 放行
            response(vec![call("exit", json!({"reason": "done"}))], (1, 1)),
        ]);
        let mut reg = fx.toolbox.build(AgentKind::Harness);
        reg.insert(Arc::new(FakeCompile {
            fail_first: Mutex::new(false),
        }));
        let mut s = AgentSession::new(
            AgentKind::Harness,
            fx.env.clone(),
            reg,
            SessionConfig {
                completion: CompletionRule::ArtifactAndVerified {
                    tool: "compile_and_check_harness",
                },
                ..SessionConfig::default()
            },
            SystemTime::now(),
        );
        let outcome = s.run(llm.as_ref(), "sys", "task").await.expect("run");
        assert!(outcome.is_exited(), "{outcome:?}\n{:#?}", s.history());
        assert_eq!(s.stats().rejected_exits, 1);
        let history = format!("{:?}", s.history());
        assert!(history.contains("改完必须重新验证"), "{history}");
    }

    #[tokio::test]
    async fn artifacts_ready_invites_exit_and_forces_after_three_ignores() {
        let fx = fixture("invite");
        // 1) 写产物（门控就绪）  2/3/4) 连续三次做别的事，无视邀请
        let llm = Scripted::new(vec![
            response(
                vec![call(
                    "write_file",
                    json!({"path": "harnesses/hand_000.rs", "content": "fn main(){}"}),
                )],
                (1, 1),
            ),
            response(vec![call("open", json!({"path": "SRC/src/lib.rs"}))], (1, 1)),
            response(vec![call("find_file", json!({"pattern": "lib"}))], (1, 1)),
            response(vec![call("open", json!({"path": "SRC/src/lib.rs"}))], (1, 1)),
            // 第五个脚本用不到；如果真跑到这里说明强制收工没生效
            response(vec![call("find_file", json!({"pattern": "x"}))], (1, 1)),
        ]);
        let reg = fx.toolbox.build(AgentKind::Harness);
        let mut s = AgentSession::new(
            AgentKind::Harness,
            fx.env.clone(),
            reg,
            SessionConfig::default(),
            SystemTime::now(),
        );
        let outcome = s.run(llm.as_ref(), "sys", "task").await.expect("run");
        assert_eq!(
            outcome,
            SessionOutcome::CompletedForced { epochs: 4 },
            "产物齐后连续 3 次无视邀请应强制收工"
        );
        // 邀请文案必须真的进过 observation（2026-11-25：改成"exit 合法 + 三条自检要求"，
        // 不再无条件催 exit —— 那会把"只编过没跑过"的 harness 推成成功）
        let history = format!("{:?}", s.history());
        assert!(history.contains("三条自检"), "{history}");
    }

    #[tokio::test]
    async fn guidance_placeholder_is_rejected_then_concrete_one_passes() {
        let fx = fixture("guidance-gate");
        // Coverage agent 的写盘工具是 generate_coverage_guidance_report（不是 write_file）
        let llm = Scripted::new(vec![
            response(
                vec![call(
                    "generate_coverage_guidance_report",
                    json!({"harness_id": "0001", "slot": 1,
                           "content": "## 目标 API 组\n- 待核对：公开方法清单\n\n## 必需 helper\n- 待补\n\n## 期望参数值或序列\n- 待补\n"}),
                )],
                (1, 1),
            ),
            response(vec![call("exit", json!({"reason": "done"}))], (1, 1)),
            response(
                vec![call(
                    "generate_coverage_guidance_report",
                    json!({"harness_id": "0001", "slot": 1,
                           "content": "## 目标 API 组\n- `try_insert`、`insert`、`pop`\n\n## 必需 helper\n- push 到满\n\n## 期望参数值或序列\n- index = len+1\n"}),
                )],
                (1, 1),
            ),
            response(vec![call("exit", json!({"reason": "done"}))], (1, 1)),
        ]);
        let reg = fx.toolbox.build(AgentKind::Coverage);
        let mut s = AgentSession::new(
            AgentKind::Coverage,
            fx.env.clone(),
            reg,
            SessionConfig {
                completion: CompletionRule::GuidanceReady,
                ..SessionConfig::default()
            },
            SystemTime::now(),
        );
        let outcome = s.run(llm.as_ref(), "sys", "task").await.expect("run");
        let history = format!("{:?}", s.history());
        let dir = fx.env.root().join("coverage_guidance");
        let listing: Vec<String> = std::fs::read_dir(&dir)
            .map(|it| {
                it.flatten()
                    .map(|e| {
                        format!(
                            "{} len={:?}",
                            e.file_name().to_string_lossy(),
                            e.metadata().ok().map(|m| m.len())
                        )
                    })
                    .collect()
            })
            .unwrap_or_default();
        let rejects: Vec<String> = history
            .split("退出被拒绝")
            .skip(1)
            .map(|s| s.chars().take(80).collect::<String>())
            .collect();
        assert!(
            outcome.is_exited(),
            "写了具体 API 后应放行: {outcome:?}\nlisting={listing:?}\nrejects={rejects:?}"
        );
        assert!(!rejects.is_empty(), "骨架必须被拒: {history}");
    }

    #[tokio::test]
    async fn manager_session_has_no_exit() {
        let fx = fixture("mgr");
        let llm = Scripted::new(vec![
            response(vec![call("exit", json!({"reason": "done"}))], (1, 1)),
            response(
                vec![call(
                    "observe_current_states",
                    json!({}),
                )],
                (1, 1),
            ),
        ]);
        let reg = fx.toolbox.build_manager();
        let mut s = AgentSession::manager(fx.env.clone(), reg, SessionConfig::default());
        let outcome = s.run(llm.as_ref(), "sys", "task").await.expect("run");
        assert!(matches!(outcome, SessionOutcome::EpochsExhausted { .. }));
        let history = format!("{:?}", s.history());
        assert!(history.contains("没有 exit 工具"), "{history}");
    }

    #[tokio::test]
    async fn tool_error_text_is_fed_back_not_fatal() {
        let fx = fixture("err");
        let llm = Scripted::new(vec![
            response(vec![call("open", json!({"path": "SRC/nope.rs"}))], (1, 1)),
            response(
                vec![call(
                    "write_file",
                    json!({"path": "harnesses/ok.rs", "content": "x"}),
                )],
                (1, 1),
            ),
            response(vec![call("exit", json!({"reason": "ok"}))], (1, 1)),
        ]);
        let reg = fx.toolbox.build(AgentKind::Harness);
        let mut s = AgentSession::new(
            AgentKind::Harness,
            fx.env.clone(),
            reg,
            SessionConfig::default(),
            SystemTime::now(),
        );
        let outcome = s.run(llm.as_ref(), "sys", "task").await.expect("run");
        assert!(outcome.is_exited());
        assert_eq!(s.stats().tool_errors, 1);
        let history = format!("{:?}", s.history());
        assert!(history.contains("读取失败"), "{history}");
    }

    #[tokio::test]
    async fn every_expert_agent_broadcasts_exit_and_only_whitelisted_tools() {
        let fx = fixture("schema");
        for kind in [
            AgentKind::Builder,
            AgentKind::Dictionary,
            AgentKind::Seed,
            AgentKind::Harness,
            AgentKind::Crash,
            AgentKind::Coverage,
        ] {
            let reg = fx.toolbox.build(kind);
            let session = AgentSession::new(
                kind,
                fx.env.clone(),
                reg,
                SessionConfig::default(),
                SystemTime::now(),
            );
            let names = session.tool_schema_names();
            assert!(
                names.iter().any(|n| n == "exit"),
                "{kind:?} 必须能看见 exit，否则模型无法收尾: {names:?}"
            );
            let allowed = crate::tool::whitelist(kind);
            for n in &names {
                assert!(
                    allowed.contains(&n.as_str()),
                    "{kind:?} 广播了白名单外的工具 `{n}`；白名单={allowed:?}"
                );
            }
        }
    }

    #[tokio::test]
    async fn coverage_agent_broadcasts_no_write_or_build_tools() {
        let fx = fixture("schema-cov");
        let session = AgentSession::new(
            AgentKind::Coverage,
            fx.env.clone(),
            fx.toolbox.build(AgentKind::Coverage),
            SessionConfig::default(),
            SystemTime::now(),
        );
        let names = session.tool_schema_names();
        for forbidden in [
            "write_file",
            "compile_and_check_harness",
            "run_fuzz_target",
            "run_and_check_build_script",
        ] {
            assert!(
                !names.iter().any(|n| n == forbidden),
                "Coverage agent 不该有 `{forbidden}`: {names:?}"
            );
        }
    }

    #[tokio::test]
    async fn manager_broadcasts_no_write_execute_or_exit_tools() {
        let fx = fixture("schema-mgr");
        let mut session = AgentSession::manager(
            fx.env.clone(),
            fx.toolbox.build_manager(),
            SessionConfig::default(),
        );
        session.attach_subagents(Arc::new(NoopRunner));
        let names = session.tool_schema_names();
        assert!(names.iter().any(|n| n == "send_agent_task"), "{names:?}");
        for forbidden in [
            "write_file",
            "bash",
            "exit",
            "compile_and_check_harness",
            "run_fuzz_target",
            "generate_coverage_guidance_report",
        ] {
            assert!(
                !names.iter().any(|n| n == forbidden),
                "Manager 不该有 `{forbidden}`：Manager 不做实事: {names:?}"
            );
        }
    }

    struct NoopRunner;

    #[async_trait]
    impl SubAgentRunner for NoopRunner {
        async fn dispatch(&self, _agent: &str, _task: &str) -> Result<String, String> {
            Ok("noop".to_string())
        }
        fn round_complete(&self) -> bool {
            false
        }
    }

    #[tokio::test]
    async fn scripted_llm_sees_tools_and_growing_history() {
        let fx = fixture("hist");
        let llm = Scripted::new(vec![
            response(
                vec![call(
                    "write_file",
                    json!({"path": "harnesses/h.rs", "content": "x"}),
                )],
                (1, 1),
            ),
            response(vec![call("exit", json!({"reason": "ok"}))], (1, 1)),
        ]);
        let reg = fx.toolbox.build(AgentKind::Harness);
        let mut s = AgentSession::new(
            AgentKind::Harness,
            fx.env.clone(),
            reg,
            SessionConfig::default(),
            SystemTime::now(),
        );
        let _ = s.run(llm.as_ref(), "sys", "task").await.expect("run");
        assert_eq!(s.stats().epochs, 2, "{:?}", s.stats());
        // 第二次请求的历史里必须同时有 assistant 的 tool_calls 和 tool 结果
        // （这个断言只能靠 seen 里的请求来验，看不到就说明 template 没回灌）
        assert!(s.history().len() >= 4);
    }
    #[tokio::test]
    async fn three_consecutive_llm_timeouts_abort_with_llm_timeout() {
        struct TimeoutLlm {
            calls: Mutex<u32>,
        }
        #[async_trait]
        impl ToolLlm for TimeoutLlm {
            async fn complete_tools(
                &self,
                _req: ToolRequest,
            ) -> Result<ToolResponse, FaioError> {
                *self.calls.lock().expect("calls") += 1;
                Err(FaioError::Llm("operation timed out".to_string()))
            }
        }
        let fx = fixture("timeoutllm");
        let mut session = AgentSession::new(
            AgentKind::Harness,
            fx.env.clone(),
            fx.toolbox.build(AgentKind::Harness),
            SessionConfig {
                max_epochs: 10,
                ..SessionConfig::default()
            },
            SystemTime::now(),
        );
        let llm = TimeoutLlm {
            calls: Mutex::new(0),
        };
        let err = session
            .run(&llm, "sys", "task")
            .await
            .expect_err("连续超时必须熔断");
        assert!(err.to_string().contains("llm_timeout"), "{err}");
        assert_eq!(*llm.calls.lock().expect("calls"), 3, "必须在第 3 次超时终止");
    }

    #[tokio::test]
    async fn token_reminder_never_splits_tool_pairing() {
        let fx = fixture("pairing");
        let llm = Scripted::new(vec![
            response(
                vec![call(
                    "write_file",
                    json!({"path": "harnesses/a.rs", "content": "v1"}),
                )],
                (500, 300),
            ),
            response(Vec::new(), (1, 1)),
        ]);
        let reg = fx.toolbox.build(AgentKind::Harness);
        let mut s = AgentSession::new(
            AgentKind::Harness,
            fx.env.clone(),
            reg,
            SessionConfig {
                max_epochs: 2,
                max_token_len: 1000,
                ..SessionConfig::default()
            },
            SystemTime::now(),
        );
        let _ = s.run(llm.as_ref(), "sys", "task").await.expect("run");
        let seen = llm.seen.lock().expect("seen");
        assert!(seen.len() >= 2, "应当发出第二次请求");
        let msgs = &seen[1].messages;
        let ai = msgs
            .iter()
            .position(|m| matches!(m, ChatMessage::Assistant { tool_calls, .. } if !tool_calls.is_empty()))
            .expect("assistant with tool_calls");
        let id = match &msgs[ai] {
            ChatMessage::Assistant { tool_calls, .. } => tool_calls[0].id.clone(),
            _ => unreachable!(),
        };
        match &msgs[ai + 1] {
            ChatMessage::Tool { tool_call_id, .. } => assert_eq!(tool_call_id, &id),
            other => panic!("tool_calls 后必须紧跟 tool，实际 {other:?}"),
        }
        let history = format!("{:?}", s.history());
        assert!(history.contains("紧急"), "提醒必须存在: {history}");
    }

    #[test]
    fn degraded_marker_is_not_guidance() {
        let d = std::env::temp_dir().join(format!("ff-guidance-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).expect("dir");
        let real = d.join("harness_0001_s1_guidance.md");
        std::fs::write(
            &real,
            "## 目标 API 组\n- `a`、`b`、`c`\n## 必需 helper\n- helper\n## 期望参数值\n- 1\n",
        )
        .expect("real");
        let degraded = d.join("_degraded.md");
        std::fs::write(&degraded, "# coverage degraded\n").expect("deg");
        assert!(is_guidance_file(&real));
        assert!(!is_guidance_file(&degraded));
    }

    // ---- NoProgress（SBFT 式空转终止）----

    #[tokio::test]
    async fn no_progress_stops_after_n_epochs_without_progress() {
        let fx = fixture("noprogress-stop");
        let llm = Scripted::new(vec![
            response(vec![call("open", json!({"path": "SRC/src/lib.rs"}))], (1, 1)),
            response(vec![call("find_file", json!({"pattern": "lib"}))], (1, 1)),
            // 用不到：如果真跑到这里说明终止阈值没生效。
            response(vec![call("open", json!({"path": "SRC/src/lib.rs"}))], (1, 1)),
        ]);
        let mut s = AgentSession::new(
            AgentKind::Harness,
            fx.env.clone(),
            fx.toolbox.build(AgentKind::Harness),
            SessionConfig {
                completion: CompletionRule::NoProgress { epochs: 2 },
                ..SessionConfig::default()
            },
            SystemTime::now(),
        );
        let outcome = s.run(llm.as_ref(), "sys", "task").await.expect("run");
        assert_eq!(
            outcome,
            SessionOutcome::NoProgress { epochs: 2, limit: 2 },
            "连续 2 个无进展 epoch 必须正常停止"
        );
        assert_eq!(s.stats().epochs, 2);
        assert_eq!(s.stats().no_progress_epochs, 2, "终止原因必须落账");
    }

    #[tokio::test]
    async fn progress_resets_no_progress_counter() {
        let fx = fixture("noprogress-reset");
        let llm = Scripted::new(vec![
            // 1：只读，无进展 -> streak=1
            response(vec![call("open", json!({"path": "SRC/src/lib.rs"}))], (1, 1)),
            // 2：写出新产物 -> 进展，清零
            response(
                vec![call(
                    "write_file",
                    json!({"path": "harnesses/a.rs", "content": "fn main() {}\n"}),
                )],
                (1, 1),
            ),
            // 3：无进展 -> streak=1
            response(vec![call("open", json!({"path": "SRC/src/lib.rs"}))], (1, 1)),
            // 4：无进展 -> streak=2 -> 停
            response(vec![call("find_file", json!({"pattern": "lib"}))], (1, 1)),
        ]);
        let mut s = AgentSession::new(
            AgentKind::Harness,
            fx.env.clone(),
            fx.toolbox.build(AgentKind::Harness),
            SessionConfig {
                completion: CompletionRule::NoProgress { epochs: 2 },
                ..SessionConfig::default()
            },
            SystemTime::now(),
        );
        let outcome = s.run(llm.as_ref(), "sys", "task").await.expect("run");
        assert_eq!(
            outcome,
            SessionOutcome::NoProgress { epochs: 4, limit: 2 },
            "有进展时必须重置计数，不能在第 2 个 epoch 就停"
        );
        assert_eq!(s.stats().last_progress_epoch, 2, "进展 epoch 要落账");
        assert!(
            fx.env.dir(AgentKind::Harness).join("a.rs").is_file(),
            "进展确实来自新产物"
        );
    }

    #[tokio::test]
    async fn verified_state_change_also_counts_as_progress() {
        let fx = fixture("noprogress-verified");
        let mut reg = fx.toolbox.build(AgentKind::Harness);
        reg.insert(Arc::new(FakeCompile {
            fail_first: Mutex::new(false),
        }));
        let llm = Scripted::new(vec![
            // 1：无进展 -> streak=1
            response(vec![call("open", json!({"path": "SRC/src/lib.rs"}))], (1, 1)),
            // 2：编译成功 = 验证状态变化 -> 进展，清零（没有新产物也算）
            response(vec![call("compile_and_check_harness", json!({}))], (1, 1)),
            // 3/4：无进展 -> 停
            response(vec![call("open", json!({"path": "SRC/src/lib.rs"}))], (1, 1)),
            response(vec![call("find_file", json!({"pattern": "lib"}))], (1, 1)),
        ]);
        let mut s = AgentSession::new(
            AgentKind::Harness,
            fx.env.clone(),
            reg,
            SessionConfig {
                completion: CompletionRule::NoProgress { epochs: 2 },
                ..SessionConfig::default()
            },
            SystemTime::now(),
        );
        let outcome = s.run(llm.as_ref(), "sys", "task").await.expect("run");
        assert_eq!(
            outcome,
            SessionOutcome::NoProgress { epochs: 4, limit: 2 },
            "验证成功也必须算进展"
        );
        assert_eq!(s.stats().last_progress_epoch, 2);
    }

    #[tokio::test]
    async fn existing_artifact_rule_still_ignores_no_progress_state() {
        // 回归：没有显式配置 NoProgress 时，空转仍然走原来的 Artifact/轮次耗尽路径。
        let fx = fixture("noprogress-off");
        let llm = Scripted::new(vec![
            response(vec![call("open", json!({"path": "SRC/src/lib.rs"}))], (1, 1)),
            response(vec![call("open", json!({"path": "SRC/src/lib.rs"}))], (1, 1)),
        ]);
        let mut s = AgentSession::new(
            AgentKind::Harness,
            fx.env.clone(),
            fx.toolbox.build(AgentKind::Harness),
            SessionConfig {
                max_epochs: 2,
                ..SessionConfig::default()
            },
            SystemTime::now(),
        );
        let outcome = s.run(llm.as_ref(), "sys", "task").await.expect("run");
        assert_eq!(outcome, SessionOutcome::EpochsExhausted { epochs: 2 });
        assert_eq!(s.stats().no_progress_epochs, 0);
    }
}

#[cfg(test)]
mod dispatch_starved_tests {
    use super::*;

    #[test]
    fn manager_stops_after_idle_epochs() {
        let rule = CompletionRule::NoDispatch { epochs: 3 };
        assert!(!dispatch_starved(&rule, None, 0));
        assert!(!dispatch_starved(&rule, None, 1));
        assert!(dispatch_starved(&rule, None, 2));
        assert!(!dispatch_starved(&rule, Some(3), 4));
        assert!(!dispatch_starved(&rule, Some(3), 5));
        assert!(dispatch_starved(&rule, Some(3), 6));
    }

    #[test]
    fn other_rules_are_untouched() {
        for rule in [
            CompletionRule::Artifact,
            CompletionRule::ArtifactAndVerified { tool: "x" },
            CompletionRule::GuidanceReady,
            CompletionRule::NoProgress { epochs: 2 },
        ] {
            assert!(!dispatch_starved(&rule, None, 99));
        }
    }
}

#[cfg(test)]
mod empty_tool_threshold_tests {
    use super::*;

    #[test]
    fn threshold_is_three() {
        // 与 `session.rs` 里的判定同源；改阈值必须同时改这里，否则测试会红。
        assert_eq!(EMPTY_TOOL_EPOCH_LIMIT, 3);
    }
}

/// 2026-11-25 复核 B2 的回归：bash / 修复动作不算"无视邀请"，只读探索才算。
#[cfg(test)]
mod invite_count_tests {
    use super::*;

    fn t(names: &[&str]) -> Vec<String> {
        names.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn bash_and_repair_are_work_not_ignoring() {
        assert!(!counts_as_ignored_invite(&t(&["bash"])));
        assert!(!counts_as_ignored_invite(&t(&["write_file"])));
        assert!(!counts_as_ignored_invite(&t(&["compile_and_check_harness"])));
        assert!(!counts_as_ignored_invite(&t(&["open", "bash"])), "同一 epoch 有 bash 也算干活");
    }

    #[test]
    fn pure_exploration_is_ignoring() {
        assert!(counts_as_ignored_invite(&t(&["open"])));
        assert!(counts_as_ignored_invite(&t(&["find_file", "goto"])));
        assert!(!counts_as_ignored_invite(&[]), "空 epoch 由 NoProgress 规则处理");
    }
}

/// 2026-11-26：契约软门/反馈文案的单测（不启 LLM）。
#[cfg(test)]
mod contract_gate_tests {
    use super::*;

    #[test]
    fn missing_file_is_an_error_not_a_pass() {
        let e = validate_contract_file(std::path::Path::new("/nonexistent/harness_9999.c"))
            .unwrap_err();
        assert!(e.contains("contract_file_missing"), "{e}");
    }

    #[test]
    fn rejection_text_anchors_to_this_file() {
        let hint = contract_rejection_text(
            std::path::Path::new("/run/harnesses/harness_0002.c"),
            "contract_line_mismatch: 第 3 行不含 `foo(`",
        );
        assert!(hint.contains("contract_line_mismatch"), "{hint}");
        assert!(hint.contains("本文件行号"), "{hint}");
        assert!(hint.contains("只提醒这一次"), "{hint}");
    }
}
