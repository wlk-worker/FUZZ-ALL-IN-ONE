//! faio-testkit —— 确定性测试替身。
//!
//! 为 `faio-core::traits` 里的四个 seam（[`faio_core::traits::LlmClient`]、
//! [`faio_core::traits::CoverageAnalyzer`]、[`faio_core::traits::HarnessGenerator`]、
//! [`faio_core::traits::FuzzExecutor`]）提供**纯内存、零 I/O、可复现**的实现，
//! 外加一个能跑 N 轮编排的 helper [`run_rounds`]，供 `faio-agents` 的单元测试
//! 在没有编译器、没有 LLM、没有 libFuzzer 的环境里跑完整闭环。
//!
//! # 确定性
//!
//! 所有替身都不读系统时间、不读环境变量、不随机：
//!
//! - [`FakeLlmClient`]：脚本队列优先，队列空时用请求内容的 FNV-1a 摘要生成回复；
//! - [`FakeHarnessGenerator`]：同一 `HarnessContext` 产出完全相同的 proposal；
//! - [`FakeCoverageAnalyzer`]：按调用序号在预设快照序列里前进；
//! - [`FakeFuzzExecutor`]：报告由 target id 的摘要决定，同一上下文结果稳定。
//!
//! 需要断言的调用记录都能通过 `recorded_*` / `call_count` 取到。

pub mod fakes;
pub mod orchestrate;

pub use fakes::{
    FakeCoverageAnalyzer, FakeFuzzExecutor, FakeHarnessGenerator, FakeLlmClient,
    RecordedLlmRequest,
};
pub use orchestrate::{
    run_rounds, OrchestrationConfig, OrchestrationReport, RoundReport,
};

#[cfg(test)]
mod tests;
