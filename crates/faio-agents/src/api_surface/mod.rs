//! 有界的 crate API 面：给 Harness agent 一份"只能照这里写"的清单。
//!
//! 动因（验收实测）：LLM 凭记忆写 API 语义——
//! `zero_filled()` 的 len 是 CAP 不是 0、`take()` 返回被取走的容器、`TinyVec` 根本没有 `dedup`。
//! 这三类错误的共同修法不是"编译失败重试"（会收敛到同一个幻觉），而是**先把真实签名给它**。
//!
//! 语言分支分开放（2026-11-28 布局整理）：
//! - [`rust::extract`] / [`rust::extract_rustdoc`]：Rust（rustdoc JSON 优先，回退行扫描）
//! - [`c::extract_c`] / [`c::extract_c_structs`]：C/C++（公共头文件里的声明与结构体）
//!
//! 这里是**唯一入口**：调用方只写 `api_surface::extract` / `extract_c`，不关心实现文件。

pub mod c;
pub mod rust;

pub use c::{extract_c, extract_c_structs};
pub use rust::{extract, extract_rustdoc};
