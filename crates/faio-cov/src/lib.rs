//! faio-cov — 覆盖率原始数据解析、快照归一化与缺口打分。
//!
//! 本 crate 只做纯计算：不启动子进程、不访问网络、不写磁盘。
//! 输入是 [`faio_core::coverage::CoverageRaw`]（lcov 文本或 llvm-cov export JSON），
//! 输出是 [`faio_core::coverage::CoverageSnapshot`] 与按启发式排序的
//! [`faio_core::coverage::Gap`]，供 LLM 决定"下一轮往哪里打"。
//!
//! 设计原则：
//! - 解析对畸形输入必须健壮：跳过无法识别的行，**绝不 panic**；
//! - 缺口排序必须确定性（同一输入必然得到同一顺序），便于回放与单测；
//! - lib 代码不使用 `unwrap` / `expect` / `panic!`，全部错误走
//!   [`faio_core::error::FaioError`]。
//!
//! 典型用法：
//!
//! ```
//! use faio_core::coverage::{CoverageRaw, RawKind};
//! use faio_core::traits::CoverageAnalyzer;
//! use faio_cov::CoverageEngine;
//!
//! let engine = CoverageEngine::new();
//! let raw = CoverageRaw {
//!     kind: RawKind::Lcov,
//!     text: "SF:/src/lib.rs\nFN:3,foo\nFNDA:0,foo\nend_of_record\n".to_string(),
//! };
//! let snapshot = engine.ingest(&raw).unwrap_or_default();
//! assert_eq!(snapshot.functions_total, 1);
//! let gaps = engine.gaps(&snapshot, 10);
//! assert_eq!(gaps.len(), 1);
//! assert_eq!(gaps[0].function, "foo");
//! ```

pub mod unsafe_cov;
pub mod analyzer;
pub mod ownership;
pub mod gaps;
#[path = "lang/c/lcov.rs"]
pub mod lcov;
#[path = "lang/rust/llvmcov.rs"]
pub mod llvmcov;
pub mod profile;
pub mod scope;

pub use analyzer::CoverageEngine;
pub use gaps::{compute_gaps, MAX_REACHABLE_NEIGHBOURS};
pub use lcov::parse_lcov;
pub use llvmcov::parse_llvm_cov_json;
