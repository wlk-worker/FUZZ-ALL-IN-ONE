//! [`CoverageAnalyzer`] 的默认实现：按 [`RawKind`] 分派到具体解析器。
//!
//! 本结构无状态、可自由 `Clone`/`Copy`，适合放进 `Arc` 或直接按值传递。

use crate::gaps::compute_gaps;
use crate::lang::c::lcov::parse_lcov;
use crate::lang::rust::llvmcov::parse_llvm_cov_json;
use faio_core::coverage::{CoverageRaw, CoverageSnapshot, Gap, RawKind};
use faio_core::error::FaioError;
use faio_core::traits::CoverageAnalyzer;

/// 覆盖率分析器：`ingest` 把原始数据归一化成快照，`gaps` 计算下一轮目标。
#[derive(Debug, Clone, Copy, Default)]
pub struct CoverageEngine;

impl CoverageEngine {
    /// 构造一个无状态分析器。
    pub fn new() -> Self {
        Self
    }

    /// 直接按原始文本 + 格式解析，省去构造 [`CoverageRaw`] 的样板代码。
    pub fn ingest_text(
        &self,
        kind: RawKind,
        text: &str,
    ) -> Result<CoverageSnapshot, FaioError> {
        match kind {
            RawKind::Lcov => Ok(parse_lcov(text)),
            RawKind::LlvmCovJson => parse_llvm_cov_json(text),
        }
    }
}

impl CoverageAnalyzer for CoverageEngine {
    /// 解析原始覆盖率数据。
    ///
    /// - lcov 畸形行被跳过，始终返回 `Ok`（空输入 → 空快照）；
    /// - llvm-cov JSON 非法时返回 [`FaioError::Coverage`]。
    fn ingest(&self, raw: &CoverageRaw) -> Result<CoverageSnapshot, FaioError> {
        self.ingest_text(raw.kind, &raw.text)
    }

    /// 计算缺口，按启发式分数降序返回，最多 `limit` 条。
    fn gaps(&self, snapshot: &CoverageSnapshot, limit: usize) -> Vec<Gap> {
        compute_gaps(snapshot, limit)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dispatches_lcov_raw_kind() {
        let engine = CoverageEngine::new();
        let raw = CoverageRaw {
            kind: RawKind::Lcov,
            text: "SF:/src/lib.rs\nFN:1,foo\nFNDA:0,foo\nend_of_record\n".to_string(),
        };
        let snapshot = engine.ingest(&raw).expect("lcov 应当解析成功");
        assert_eq!(snapshot.functions_total, 1);
        assert_eq!(snapshot.functions_hit, 0);

        let gaps = engine.gaps(&snapshot, 5);
        assert_eq!(gaps.len(), 1);
        assert_eq!(gaps[0].function, "foo");
    }

    #[test]
    fn dispatches_llvm_cov_json_raw_kind() {
        let engine = CoverageEngine::new().ingest_text(
            RawKind::LlvmCovJson,
            r#"{"data":[{"files":[{"filename":"/src/lib.rs"}],
                 "functions":[{"name":"foo","regions":[[1,1,2,2,4,0]]}]}]}"#,
        )
        .expect("llvm-cov JSON 应当解析成功");
        assert_eq!(engine.functions_total, 1);
        assert_eq!(engine.functions_hit, 1);

        let lcov = CoverageEngine::new()
            .ingest_text(RawKind::Lcov, "")
            .expect("空 lcov 不是错误");
        assert_eq!(lcov.functions_total, 0);
    }
}
