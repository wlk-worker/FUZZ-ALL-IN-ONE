use crate::coverage::{CoverageRaw, CoverageSnapshot, Gap};
use crate::error::FaioError;
use serde::{Deserialize, Serialize};
use crate::exec::{BuildContext, CommandSpec, CoverageContext, FuzzRunContext, FuzzRunReport, InstanceContext};
use crate::harness::{HarnessContext, HarnessProposal};
use crate::lex::Dialect;
use crate::outcome::{FuzzStats, ProcessOutcome};
use crate::signals::{ReconRequest, Signals};
use std::path::{Path, PathBuf};
use std::time::Duration;

/// 一段 harness 源码的形态。
///
/// 三种形态对应三种证据资格：`Body` 会被工具包成带统一入口的 target（gate 可准入）；
/// `LegacyFuzzTarget` 是 agent 自己写入口（放行但 `evidence_eligible=false`）；
/// `MissingEntry` 是无法建立输入协议（gate 直接拒）。
///
/// 放在 faio-core 而不是各语言实现里：`gate` / `orchestrator` 要按它分流，
/// 换语言时不应该改这两个模块。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SourceShape {
    /// 只写了语言约定的 harness 函数（Rust：`pub fn harness(&mut Unstructured)`）。
    Body,
    /// 自己写了 fuzz 入口（Rust：`fuzz_target!`）。兼容，但无 P-gate 证据资格。
    LegacyFuzzTarget,
    /// 既没有 harness 函数也没有入口：无法建立输入协议。
    MissingEntry,
}

/// 语言适配器。换语言只换它。
/// 唯一允许"知道 Rust 怎么编译"的地方。
///
/// # 两段历史
///
/// 前半段（`detect` / `extract_signals` / `scaffold` / `build_spec` / `instance_spec` /
/// `parse_stats` / `coverage_spec` / `coverage_raw_path`）服务 `faio run`：cargo-fuzz 的
/// “命名 target” 模型，每一步产出一条命令。
///
/// 后半段（`detect_shape` / `wrap_body` / `is_canonical_body` / `expected_compiled` /
/// `compiled_matches` / `compile_timeout` / `fuzz_timeout`）服务 `faio campaign`：
/// LLM 写 harness **body**，工具把它注入成入口再编译。
///
/// 两段共用一个实现是刻意的：它们描述的是同一件事（这门语言怎么把一段源码变成
/// 可执行的 fuzz target），拆成两个 trait 只会让换语言要实现两遍。
///
/// 后半段全部有 **fail-closed 默认实现**：不支持的语言会被 gate 判 `MissingEntry`，
/// 而不是静默当成 `Body` 放行。
pub trait LanguageAdapter: Send + Sync {
    fn id(&self) -> &'static str;

    /// 这个 workspace 是不是本语言的项目。默认 `false`（fail-closed）。
    fn detect(&self, _workspace: &Path) -> bool {
        false
    }

    /// 语言无关的 recon。默认报错——只有实现了的语言才能跑 `faio run`。
    fn extract_signals(
        &self,
        _req: &ReconRequest,
    ) -> impl std::future::Future<Output = Result<Signals, FaioError>> + Send {
        async {
            Err(FaioError::config(format!(
                "该语言适配器（{}）未实现 extract_signals",
                self.id()
            )))
        }
    }

    /// 把 proposal 变成最终源码（加 forbid(unsafe_code)、加 oracle 断言）
    fn scaffold(&self, _proposal: &HarnessProposal) -> Result<String, FaioError> {
        Err(FaioError::config(format!(
            "该语言适配器（{}）未实现 scaffold",
            self.id()
        )))
    }

    fn build_spec(&self, _ctx: &BuildContext) -> Result<CommandSpec, FaioError> {
        Err(FaioError::config(format!(
            "该语言适配器（{}）未实现 build_spec",
            self.id()
        )))
    }

    fn instance_spec(&self, _ctx: &InstanceContext) -> Result<CommandSpec, FaioError> {
        Err(FaioError::config(format!(
            "该语言适配器（{}）未实现 instance_spec",
            self.id()
        )))
    }

    /// 从单实例日志里解析统计。解析失败返回 None，不能 panic。
    fn parse_stats(&self, _log: &str) -> Option<FuzzStats> {
        None
    }

    fn coverage_spec(&self, _ctx: &CoverageContext) -> Result<CommandSpec, FaioError> {
        Err(FaioError::config(format!(
            "该语言适配器（{}）未实现 coverage_spec",
            self.id()
        )))
    }

    /// coverage.profdata 生成后，原始覆盖数据落在哪个文件
    fn coverage_raw_path(&self, _ctx: &CoverageContext) -> PathBuf {
        PathBuf::new()
    }

}

/// `faio campaign` 路径需要的语言能力：把 agent 写的 harness body 变成可执行的 fuzz target。
///
/// 单独成 trait 而不是并进 [`LanguageAdapter`]：后者有 RPITIT 方法
/// （`extract_signals` 返回 `impl Future`），**不是 dyn-safe**，`Arc<dyn LanguageAdapter>`
/// 编译不过。产品路径要按运行时选择语言，所以需要这个 `dyn` 友好的窄口。
///
/// 一个语言实现同时 impl 两者；不是两套抽象。
///
/// 所有方法都有 **fail-closed 默认实现**：不支持的语言会被 gate 判 `MissingEntry`，
/// 而不是静默当成 `Body` 放行。
pub trait HarnessShape: Send + Sync {
    /// 语言 id（`"rust"` / `"c"` …）。写进报告与 gate 的协议标识。
    fn id(&self) -> &'static str;

    /// 该语言**有没有深度探针**（写 `state/depth_fuzz_<id>.json`）。
    ///
    /// gate 用它区分两种"没有台账"（2026-11-30 评审 R1）：
    /// - `false`（Rust 现状）→ `NotApplicable`：账本记 `depth_unverified`，不惩罚；
    /// - `true` 但台账读不到 → `Missing`：**有探针却没结论**，降证据资格并记管线缺陷。
    /// 旧实现把两者都当 `None` 静默放行，于是 C 的台账写失败也被当成"该语言无探针"。
    fn has_depth_probe(&self) -> bool {
        false
    }

    /// 判定源码形态。默认 `MissingEntry`：没显式实现的语言不会被当成可准入。
    fn detect_shape(&self, _source: &str) -> SourceShape {
        SourceShape::MissingEntry
    }

    /// 把 agent 写的 body 包成完整可编译源码。
    fn wrap_body(&self, body: &str) -> String {
        body.to_string()
    }

    /// body 是否已用该语言的规范解码器（Rust：`next_op`）。决定能否共享种子/corpus。
    fn is_canonical_body(&self, _source: &str) -> bool {
        false
    }

    /// 工具按 body 应写出的 compiled 副本；`None` = 无法预期（gate 会拒）。
    fn expected_compiled(&self, _source: &str) -> Option<String> {
        None
    }

    /// 编译前对生成的 wrapper 施加运行期探针注入（C：`ffz_mirror_record` 崩溃前落盘）。
    ///
    /// gate 用它对期望值施加**同一个**注入再比对；否则"编译源"永远比"从 body 推出的
    /// wrapper"多一行，会判 `source_copy_mismatch` 把整批 harness 隔离
    /// （2026-11-23 某 C 多媒体库实测）。默认恒等：没有这一层的语言什么都不做。
    fn inject_runtime_probe(&self, source: String) -> String {
        source
    }

    /// 已编译副本是否与工具生成物逐字节一致。
    ///
    /// 纯函数（不在 faio-core 里做 I/O）：调用方负责把文件读成 `actual`。
    /// 默认 `false`——这是防止 agent 自己覆写 target 绕过协议的闸门，默认必须关死。
    fn compiled_matches(&self, _expected: &str, _actual: &str) -> bool {
        false
    }

    /// 工具生成的 compiled 副本落在哪（相对 src 根）。
    ///
    /// gate 用它判断"编译源是不是工具生成物"；`compile_sweep` 用它判断新鲜度。
    /// 默认空路径 → 任何路径检查都会失败（fail-closed）。
    fn compiled_path(&self, _src_root: &Path, _id: &str) -> PathBuf {
        PathBuf::new()
    }

    /// fuzz 二进制落在哪（相对 src 根）。
    ///
    /// 默认空路径 → 二进制检查失败，槽位不会进 campaign（fail-closed）。
    fn binary_path(&self, _src_root: &Path, _id: &str) -> PathBuf {
        PathBuf::new()
    }

    /// campaign 子进程的工作目录。
    ///
    /// 它只是"进程启动时脚踩在哪里"：二进制 / corpus / artifact 传的都是**绝对路径**，
    /// 所以目录里有没有东西不影响取证。但目录**必须存在**——`Command::spawn` 在 cwd
    /// 不存在时返回 `ENOENT`，而错误文案点名的是 program，会把人往完全错的方向带。
    ///
    /// 2026-11-14 tomlc99 实测：`/usr/bin/setarch` 明明在，报的却是
    /// ``spawn `/usr/bin/setarch` 失败: No such file or directory (os error 2)``，
    /// 两个槽位全记 `SpawnFailed`、measured=0、整轮 failed；真正缺的是 `<src>/fuzz`
    /// ——那是 cargo-fuzz 的目录，C 树里根本没有。
    ///
    /// 默认 `<src>/fuzz`：Rust 现有行为逐字节不变。C/C++ 必须覆盖。
    fn campaign_cwd(&self, src_root: &Path) -> PathBuf {
        src_root.join("fuzz")
    }

    /// 单次编译的硬超时。
    fn compile_timeout(&self) -> Duration {
        Duration::from_secs(1200)
    }

    /// 单次 fuzz 的硬超时。
    fn fuzz_timeout(&self) -> Duration {
        Duration::from_secs(3900)
    }

    // ------------------------------------------------------------------
    // 多语言扩展。
    //
    // 三项全部有默认实现，且默认值**就是当前 Rust 行为**：
    // `RustLanguage` 一行不改也能编译、行为不变。C/C++ 实现覆盖它们。
    // ------------------------------------------------------------------

    /// 源码文件扩展名（不含点）。`harness_<id>.<ext>` 用它拼。
    ///
    /// 默认 `"rs"`：现有产品只有 Rust，未显式声明的路径行为不变。
    fn source_ext(&self) -> &'static str {
        "rs"
    }

    /// 源码词法方言：`strip` 用它决定怎么剥注释与字面量。
    ///
    /// 默认 [`Dialect::Rust`]。C/C++ 必须覆盖——Rust 方言不认 `'x'` 字符字面量，
    /// 会把 `char c = '/';` 之后整段代码当注释吞掉。
    fn dialect(&self) -> Dialect {
        Dialect::Rust
    }

    /// body 契约文本（注入 harness prompt）。
    ///
    /// `None` = 用语言默认（当前是 Rust 的 `tool_rust::body_contract`）。
    /// 之所以用 `Option` 而不是 `&'static str`：默认文本住在 faio-agents，
    /// faio-core 不该反向依赖它；C 的实现直接返回 `Some(自己的契约)`。
    fn body_contract(&self) -> Option<&'static str> {
        None
    }
}

/// harness 生成器（LLM 或模板）。
pub trait HarnessGenerator: Send + Sync {
    fn propose(
        &self,
        ctx: &HarnessContext,
    ) -> impl std::future::Future<Output = Result<Vec<HarnessProposal>, FaioError>> + Send;
}

/// 覆盖率分析：原始数据 -> 快照 -> 缺口。
pub trait CoverageAnalyzer: Send + Sync {
    fn ingest(&self, raw: &CoverageRaw) -> Result<CoverageSnapshot, FaioError>;
    fn gaps(&self, snapshot: &CoverageSnapshot, limit: usize) -> Vec<Gap>;
}

pub struct LlmRequest {
    pub system: String,
    pub prompt: String,
    pub max_tokens: u32,
    pub temperature: f32,
}

pub struct LlmResponse {
    pub text: String,
    pub prompt_tokens: u64,
    pub completion_tokens: u64,
}


/// 模型发起的一次工具调用。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolCall {
    pub id: String,
    pub name: String,
    /// 原始 JSON 字符串，交给工具自己解释。
    pub arguments: String,
}

/// 给模型看的工具声明（参数是 JSON Schema）。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ToolSchema {
    pub name: String,
    pub description: String,
    pub parameters: serde_json::Value,
}

/// 多轮对话消息。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "role", rename_all = "lowercase")]
pub enum ChatMessage {
    System {
        content: String,
    },
    User {
        content: String,
    },
    Assistant {
        #[serde(default)]
        content: String,
        #[serde(default)]
        tool_calls: Vec<ToolCall>,
    },
    Tool {
        tool_call_id: String,
        content: String,
    },
}

/// `tool_choice` 取值。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ToolChoice {
    #[default]
    Auto,
    None,
    Required,
}

/// 带工具的多轮请求。
#[derive(Debug, Clone)]
pub struct ToolRequest {
    pub messages: Vec<ChatMessage>,
    pub tools: Vec<ToolSchema>,
    pub max_tokens: u32,
    pub temperature: f32,
    pub tool_choice: ToolChoice,
}

/// 带工具的响应。
#[derive(Debug, Clone, PartialEq)]
pub struct ToolResponse {
    pub text: String,
    pub tool_calls: Vec<ToolCall>,
    pub prompt_tokens: u64,
    pub completion_tokens: u64,
}

/// LLM 客户端。实现里必须带 Replay/Record，以便离线测试。
pub trait LlmClient: Send + Sync {
    fn complete(
        &self,
        req: LlmRequest,
    ) -> impl std::future::Future<Output = Result<LlmResponse, FaioError>> + Send;

    /// 带工具的多轮调用。默认实现直接报错，旧 client 不用改。
    fn complete_tools(
        &self,
        _req: ToolRequest,
    ) -> impl std::future::Future<Output = Result<ToolResponse, FaioError>> + Send {
        async {
            Err(FaioError::Llm(
                "该 LLM 客户端不支持 function calling".to_string(),
            ))
        }
    }

    /// 客户端自创建以来成功响应的累计 token（prompt + completion）。
    ///
    /// 编排层用它报告**真实预算用量**；`SessionStats` 只覆盖被 `record` 的会话，
    /// Seed/Coverage 失败会漏账。默认 0：旧 client 不实现也不影响行为。
    fn tokens_used(&self) -> u64 {
        0
    }

    /// 把 `n` 个 token 从**本轮预算闸**里豁免（仍计入真实用量）。
    ///
    /// 每目标一次性的成本（Builder 建库）必须走这里：否则它会和本轮的
    /// harness/coverage 抢额度，把后者饿死（2026-11-14 jq 实测：62.8 万 / 150 万）。
    fn exempt_round_tokens(&self, _n: u64) {}

    /// 计入**本轮预算闸**的用量（= 累计 − 一次性成本豁免）。
    ///
    /// 默认等于 `tokens_used()`：不实现也不改变行为。报告要用 `tokens_used()`
    /// （真实账），只有预算闸用这个。
    fn billed_tokens(&self) -> u64 {
        self.tokens_used()
    }
}

/// 编译与 fuzz 的执行器。**唯一允许 Command::new 的地方。**
pub trait FuzzExecutor: Send + Sync {
    fn build(
        &self,
        spec: &CommandSpec,
    ) -> impl std::future::Future<Output = Result<ProcessOutcome, FaioError>> + Send;

    fn run(
        &self,
        ctx: &FuzzRunContext,
    ) -> impl std::future::Future<Output = Result<FuzzRunReport, FaioError>> + Send;
}
