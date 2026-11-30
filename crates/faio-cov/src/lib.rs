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

/// **容错 JSON 解析**：`llvm-cov export` 有时会在 JSON 之前打印 warning/日志
/// （tquic 实测：`expected ident at line 2 column 0`），直接 `from_str` 会失败。
/// 先按原样解析；失败则从第一个 `{` 到最后一个 `}` 截取再试。
pub(crate) fn parse_json_tolerant(text: &str) -> Result<serde_json::Value, serde_json::Error> {
    if let Ok(v) = serde_json::from_str(text) {
        return Ok(v);
    }
    // 有前缀日志 → 从第一个 `{` 开始；用**流式解析器取第一个完整 JSON 值**，
    // 这样后面再跟一个 JSON 文档/日志也不会把前一个拖坏（tquic 实测：输出头是
    // `{"data":...` 但整段解析报 line 2 column 0，说明两侧还有别的文本/双文档）。
    let start = text.find('{').unwrap_or(0);
    let mut it = serde_json::Deserializer::from_str(&text[start..])
        .into_iter::<serde_json::Value>();
    match it.next() {
        Some(Ok(v)) => Ok(v),
        Some(Err(e)) => Err(e),
        None => serde_json::from_str(text),
    }
}


pub mod lang;
pub mod unsafe_cov;
pub mod analyzer;
pub mod ownership;
pub mod gaps;


pub mod profile;
pub mod scope;

pub use analyzer::CoverageEngine;
pub use gaps::{compute_gaps, MAX_REACHABLE_NEIGHBOURS};
pub use lang::c::lcov::parse_lcov;
pub use lang::rust::llvmcov::parse_llvm_cov_json;

#[cfg(test)]
mod tolerant_json_tests {
    use super::*;

    #[test]
    fn first_json_value_is_taken_when_two_documents_follow() {
        let t = "{\"data\":[1],\"type\":\"a\"}\n{\"data\":[2]}";
        let v = parse_json_tolerant(t).expect("first doc");
        assert_eq!(v.get("data").and_then(|x| x.as_array()).map(|a| a.len()), Some(1));
    }

    #[test]
    fn json_after_warning_line_is_tolerated() {
        let t = "warning: some llvm-cov notice\n{\"data\":[],\"type\":\"llvm.coverage.json.export\"}";
        let v = parse_json_tolerant(t).expect("should parse tail JSON");
        assert!(v.get("data").is_some());
    }

    #[test]
    fn plain_json_still_parses() {
        let v = parse_json_tolerant("{\"a\": 1}").expect("parse");
        assert_eq!(v.get("a").and_then(|x| x.as_u64()), Some(1));
    }

    #[test]
    fn garbage_still_errors() {
        assert!(parse_json_tolerant("not json at all").is_err());
    }
}
