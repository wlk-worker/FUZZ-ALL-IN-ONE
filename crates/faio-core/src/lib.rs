//! faio-core — 领域类型、契约与状态机。
//!
//! 铁律：本 crate 零 I/O、不依赖 tokio。
//! 所有跨 crate 的接口都定义在 `traits` 模块里，**只有 Lead 能改**。

pub mod artifact;
pub mod blocker;
#[path = "lang/c/build.rs"]
pub mod build;
pub mod budget;
pub mod fork_plan;
pub mod exitcode;
pub mod config;
pub mod coverage;
pub mod crash;
pub mod error;
pub mod evidence;
pub mod fingerprint;
pub mod exec;
pub mod fuzz;
pub mod fuzzlog;
pub mod harness;
pub mod ids;
pub mod lex;
pub mod logbudget;
pub mod outcome;
pub mod policy;
pub mod process_name;
pub mod profile;
#[path = "lang/rust/target.rs"]
pub mod rust_target;
pub mod signals;
pub mod sp;
pub mod state;
pub mod target;
pub mod traits;
pub mod unsafe_sites;

pub use build::*;
pub use budget::*;
pub use config::*;
pub use coverage::*;
pub use crash::*;
pub use error::*;
pub use exec::*;
pub use harness::*;
pub use ids::*;
pub use lex::Dialect;
pub use logbudget::{LogCaps, LogStats, LogTier};
pub use outcome::*;
pub use profile::*;
pub use signals::*;
pub use state::*;
pub use traits::*;

/// 契约版本。任何字段/方法签名变更都必须递增。
pub const CONTRACT_VERSION: u32 = 4;
