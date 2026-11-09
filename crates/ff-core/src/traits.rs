use crate::coverage::{CoverageRaw, CoverageSnapshot, Gap};
use crate::error::FuzzForgeError;
use serde::{Deserialize, Serialize};
use crate::exec::{BuildContext, CommandSpec, CoverageContext, FuzzRunContext, FuzzRunReport, InstanceContext};
use crate::harness::{HarnessContext, HarnessProposal};
use crate::outcome::{FuzzStats, ProcessOutcome};
use crate::signals::{ReconRequest, Signals};
use std::path::{Path, PathBuf};

/// 语言适配器。换语言只换它。
/// 唯一允许"知道 Rust 怎么编译"的地方。
pub trait LanguageAdapter: Send + Sync {
    fn id(&self) -> &'static str;
    fn detect(&self, workspace: &Path) -> bool;

    fn extract_signals(
        &self,
        req: &ReconRequest,
    ) -> impl std::future::Future<Output = Result<Signals, FuzzForgeError>> + Send;

    /// 把 proposal 变成最终源码（加 forbid(unsafe_code)、加 oracle 断言）
    fn scaffold(&self, proposal: &HarnessProposal) -> Result<String, FuzzForgeError>;

    fn build_spec(&self, ctx: &BuildContext) -> Result<CommandSpec, FuzzForgeError>;

    fn instance_spec(&self, ctx: &InstanceContext) -> Result<CommandSpec, FuzzForgeError>;

    /// 从单实例日志里解析统计。解析失败返回 None，不能 panic。
    fn parse_stats(&self, log: &str) -> Option<FuzzStats>;

    fn coverage_spec(&self, ctx: &CoverageContext) -> Result<CommandSpec, FuzzForgeError>;

    /// coverage.profdata 生成后，原始覆盖数据落在哪个文件
    fn coverage_raw_path(&self, ctx: &CoverageContext) -> PathBuf;
}

/// harness 生成器（LLM 或模板）。
pub trait HarnessGenerator: Send + Sync {
    fn propose(
        &self,
        ctx: &HarnessContext,
    ) -> impl std::future::Future<Output = Result<Vec<HarnessProposal>, FuzzForgeError>> + Send;
}

/// 覆盖率分析：原始数据 -> 快照 -> 缺口。
pub trait CoverageAnalyzer: Send + Sync {
    fn ingest(&self, raw: &CoverageRaw) -> Result<CoverageSnapshot, FuzzForgeError>;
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
    ) -> impl std::future::Future<Output = Result<LlmResponse, FuzzForgeError>> + Send;

    /// 带工具的多轮调用。默认实现直接报错，旧 client 不用改。
    fn complete_tools(
        &self,
        _req: ToolRequest,
    ) -> impl std::future::Future<Output = Result<ToolResponse, FuzzForgeError>> + Send {
        async {
            Err(FuzzForgeError::Llm(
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
}

/// 编译与 fuzz 的执行器。**唯一允许 Command::new 的地方。**
pub trait FuzzExecutor: Send + Sync {
    fn build(
        &self,
        spec: &CommandSpec,
    ) -> impl std::future::Future<Output = Result<ProcessOutcome, FuzzForgeError>> + Send;

    fn run(
        &self,
        ctx: &FuzzRunContext,
    ) -> impl std::future::Future<Output = Result<FuzzRunReport, FuzzForgeError>> + Send;
}
