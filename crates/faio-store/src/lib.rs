//! faio-store —— 磁盘状态层。
//!
//! 本 crate 是**唯一允许写状态目录**的地方（参见 `PROGRESS.md` 的契约要点），
//! 负责：
//!
//! - 按 [`faio_core::state::layout`] 的常量落盘目录布局；
//! - 原子写（`tmp -> fsync(file) -> rename -> fsync(dir)`）；
//! - 一轮的所有产物写完后**最后**写 `COMMIT` 标记；
//! - resume：没有 `COMMIT` 的轮次目录一律视为未完成，删除后重建；
//! - `RunManifest`、`events.jsonl`、`progress.json`（[`faio_core::state::RoundState`]）的读写。
//!
//! # 耐久性模型
//!
//! 单个文件要么是完整的旧版本，要么是完整的新版本（依赖同目录 `rename`）。
//! 一个轮次目录只有在 `COMMIT` 落盘后才被视为"已提交"。因此崩溃恢复只需要
//! 看这个标记：没有标记就整目录丢弃，索引（[`RunIndex`]）是纯派生数据，
//! 随时可以由磁盘内容重建。
//!
//! # 并发模型
//!
//! 本层**不加锁**。并发写同一个文件时遵循 last-writer-wins，但任何时刻
//! 读到的都是完整版本（不会读到写了一半的 JSON）。需要"不重复跑同一轮"的
//! 语义由 [`RunStore::begin_round`] 的已提交检查保证，而不是文件锁。

pub mod atomic;
pub mod events;
pub mod ledger;
pub mod resume;
pub mod store;

pub use atomic::{atomic_write, atomic_write_json, sync_dir};
pub use events::Event;
pub use resume::{ResumeReport, RoundScan, RunIndex};
pub use store::{CommitInfo, RoundDir, RunStore, SCHEMA_VERSION};

/// [`RunStore`] 的便捷别名。
pub type Store = RunStore;

/// `run/` 下的 crate 目录名。
///
/// `faio_core::state::layout` 没有定义它，但 run 布局（`run/crates/<id>/round-*/`）
/// 是本 crate 的职责，因此在这里补齐。
pub const CRATES_DIR: &str = "crates";

/// 当前 UTC 时间的 RFC 3339 表示。
///
/// 单独暴露出来是为了让上层（包括测试替身）能以与状态文件一致的时间格式
/// 填写 `started_at` / `finished_at`。
pub fn now_rfc3339() -> String {
    chrono::Utc::now().to_rfc3339()
}

#[cfg(test)]
mod tests;
