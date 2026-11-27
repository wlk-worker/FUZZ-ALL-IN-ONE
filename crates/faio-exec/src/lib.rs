//! faio-exec — FUZZ-ALL-IN-ONE 中**唯一允许启动子进程**的层。
//!
//! 本 crate 只做三件事：
//!
//! 1. 把一次子进程执行归一化成 [`faio_core::ProcessOutcome`]：`Exited` / `Signaled` /
//!    `TimedOut` / `SpawnFailed`，同时记录耗时与 stderr 尾部（最多 64 KiB）；
//! 2. 实现 [`faio_core::FuzzExecutor`]：编译池（默认并发 8）与 fuzz 池（默认并发 16）
//!    两个信号量，许可 RAII，panic 展开时也会释放；
//! 3. 起 `ctx.instances` 个 libFuzzer 实例：**共享同一个 corpus 目录**，每个实例独立的
//!    `artifact_dir`、独立的 stdout/stderr 日志文件、不同的 `-seed`。
//!
//! # 硬约束（来自 `docs/plan-v1.md` §5.8 / §5.9）
//!
//! - **绝不用 PTY**：stdout/stderr 直接重定向到文件。PTY 命令结束标记丢失会死锁，
//!   这是 FuzzAgent 上卡死 57 分钟的根因；
//! - Unix 上 `process_group(0)`，超时先对**进程组**发 `SIGTERM`，5 秒后 `SIGKILL`，
//!   最后一定 `wait()` 回收（避免僵尸进程与孙子进程泄漏）；
//! - `kill_on_drop(true)`：即使外层 panic，子进程也不会被遗弃；
//! - lib 代码禁止 `unwrap()` / `expect()` / `panic!`。被测对象的崩溃是**数据**
//!   （[`faio_core::TargetObservation`]），不是错误；
//! - 单实例日志解析失败不是灾难：返回 `None`、把该实例标成
//!   [`faio_core::TargetObservation::Infra`]，整轮仍然产出报告。
//!
//! # 用法
//!
//! ```ignore
//! let executor = ProcessExecutor::new(Arc::new(RustAdapter::default()));
//! let outcome = executor.build(&build_spec).await?;   // 编译走 compile 信号量
//! let report  = executor.run(&run_context).await?;     // fuzz 走 fuzz 信号量
//! ```
#![cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)
)]

pub mod campaign_set;
pub mod corpus;
pub mod executor;
pub mod logsink;
pub mod mirror;
pub mod process;
pub mod tail;

#[cfg(test)]
mod test_support;

pub use campaign_set::{
    fuzz_argv, run_campaign_set, snapshot_corpus, CampaignOutcome, CampaignSpec, CampaignStatus,
    Plateau, MAX_CAMPAIGNS,
};
pub use corpus::{
    collect_artifacts, corpus_hashes, new_hashes_since, ArtifactKind, InstanceArtifacts,
};
pub use executor::{
    apply_fork_flag, apply_independent_corpus, apply_instance_flags, enforce_min_timeout,
    instance_seed, ProcessExecutor, LOG_TAIL_LIMIT, MIN_TIMEOUT_MARGIN,
};
pub use process::{run_command, STDERR_TAIL_LIMIT, TERM_GRACE};
pub use tail::read_tail;
