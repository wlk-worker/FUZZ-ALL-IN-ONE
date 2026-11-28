//! faio-agents — 轮次编排、确定性判定表与 harness 模板渲染。
//!
//! 设计约束：
//! - 只依赖 `faio-core` 的契约类型与 trait，**不 import** `faio-store` / `faio-exec` /
//!   `faio-cov` / `faio-llm` 的具体类型；真实实现由集成层注入。
//! - 判定表（[`dispatch`]）与模板渲染（[`render`]）是纯函数，不依赖 LLM、不做 I/O。
//! - 编排骨架（[`manager`]）把每个阶段委托给注入的 trait 对象，负责循环、
//!   轮次推进与错误传播。
//!
//! 关于 `&dyn`：`faio-core` 的 `LanguageAdapter` / `HarnessGenerator` /
//! `FuzzExecutor` 使用了 RPITIT（`-> impl Future`），**不能直接构成 trait 对象**。
//! `manager` 因此提供对象安全的包装 trait（`Adapter` / `HarnessGen` / `Executor`），
//! 并对所有 `faio-core` 实现提供 blanket impl；调用方仍然以 `&dyn ...` 注入。
#![forbid(unsafe_code)]
#![cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)
)]

pub mod api_surface;
#[path = "lang/c/archive_gate.rs"]
pub mod archive_gate;
pub mod audit;
#[path = "lang/c/build_heal.rs"]
pub mod build_heal;
pub mod contract;
pub mod direction_state;
pub mod revision;
#[path = "lang/rust/gate.rs"]
pub mod rust_gate;
pub mod env_guard;
pub mod environment;
pub mod evolve;
pub mod findings;
pub mod focus;
pub mod gate;
pub mod lang;
#[path = "lang/c/link_gate.rs"]
pub mod link_gate;
#[path = "lang/c/link_resolve.rs"]
pub mod link_resolve;
#[path = "lang/c/crash.rs"]
pub mod c_crash;
#[path = "lang/c/lang.rs"]
pub mod c_lang;
#[path = "lang/c/tool.rs"]
pub mod c_tool;
pub mod campaign;
pub mod dispatch;
pub mod entry;
pub mod manager;
pub mod oracle;
pub mod orchestrator;
#[path = "lang/rust/panic_table.rs"]
pub mod panic_table;
pub mod prompt;
pub mod reasoning;
pub mod session;
pub mod tool;
pub mod triage;
#[path = "lang/rust/tool.rs"]
pub mod tool_rust;
#[path = "lang/rust/render.rs"]
pub mod render;
#[path = "lang/rust/render_profile.rs"]
pub mod render_profile;
pub mod report;
pub mod seed;
pub mod sp_lifecycle;

pub use dispatch::{decide, Action, WorkspaceState};
pub use manager::{drive, Deps, NullSink, ProgressSink, RunSummary};
pub use session::{AgentSession, CompletionRule, SessionConfig, SessionOutcome, SessionStats, SubAgentRunner, ToolLlm};
pub use oracle::{
    canonical_message as oracle_canonical_message, is_oracle_failure, marker as oracle_marker,
    markers_in_source as oracle_markers_in_source, parse_oracle_failures, OracleFailure,
};
pub use panic_table::{CrashClass, PanicKind, PanicSite, PanicTable};
pub use triage::{
    render_repair as render_triage_repair, triage, triage_with, verify_fixed, Attribution, AttributionKind,
    CrashEvidence, Replay, Triage, TriageError, Verdict,
};
pub use campaign::{render_attribution, render_repair, CampaignPlan, CampaignResult, CampaignRunner, CampaignState};
pub use orchestrator::{AgentRun, RoundConfig, RoundDispatcher, RoundReport};
pub use tool::{CommandRunner, FileSandbox, ShellOutput, ShellSpec, Tool, ToolError, ToolRegistry, Toolbox};
pub use tool_rust::{CampaignReport, CompileHarnessTool, GuidanceReportTool, ObserveStatesTool, RunFuzzTargetTool};
pub use render::render_harness;
pub use render_profile::render_profile_harness;
pub use report::{render as render_report, ReportData};
