use crate::coverage::{CoverageRaw, CoverageSnapshot, Gap};
use crate::error::FuzzForgeError;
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

/// LLM 客户端。实现里必须带 Replay/Record，以便离线测试。
pub trait LlmClient: Send + Sync {
    fn complete(
        &self,
        req: LlmRequest,
    ) -> impl std::future::Future<Output = Result<LlmResponse, FuzzForgeError>> + Send;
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
