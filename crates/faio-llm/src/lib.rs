//! faio-llm — OpenAI 兼容 `/chat/completions` 客户端，带重试、token 计数与离线回放。
//!
//! 三种实现，全部满足 [`faio_core::traits::LlmClient`]：
//!
//! - [`OpenAiLlmClient`]：真实 HTTP 客户端。超时 90 秒；网络/HTTP 失败后
//!   指数退避重试（首次等 **2 秒**，默认共 6 次尝试），仍失败返回 [`faio_core::error::FaioError::Llm`]；
//! - [`ReplayLlmClient`]：从本地 JSON 文件按顺序回放响应，**完全不联网**，
//!   供单测与离线回归使用；
//! - [`RecordLlmClient`]：包装任意客户端，把每条响应追加录制到 JSON 文件，
//!   之后可直接交给 [`ReplayLlmClient`]。
//!
//! 安全约束：API key 只保存在 [`OpenAiLlmClient`] 的内存字段里，**不写日志、
//! 不落盘**；手写的 `Debug` 实现会把它替换成 `<redacted>`。
//!
//! lib 代码不使用 `unwrap` / `expect` / `panic!`。

pub mod counter;
pub mod openai;
pub mod replay;

pub use counter::TokenCounter;
pub use openai::{
    OpenAiLlmClient, API_KEY_ENV_VARS, BASE_URL_ENV_VARS, MODEL_ENV_VARS,
};
pub use replay::{RecordLlmClient, RecordedResponse, ReplayLlmClient};
