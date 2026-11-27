use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RawKind {
    /// llvm-cov export -format=text 的 JSON
    LlvmCovJson,
    /// lcov 文本（SF/FN/FNDA）
    Lcov,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CoverageRaw {
    pub kind: RawKind,
    pub text: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FunctionCoverage {
    pub file: PathBuf,
    pub name: String,
    pub line: u32,
    pub hits: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CoverageSnapshot {
    pub functions_total: u32,
    pub functions_hit: u32,
    pub functions: Vec<FunctionCoverage>,
    pub taken_at: Option<String>,
}

impl CoverageSnapshot {
    pub fn ratio(&self) -> f32 {
        if self.functions_total == 0 {
            0.0
        } else {
            self.functions_hit as f32 / self.functions_total as f32
        }
    }
    pub fn uncovered(&self) -> impl Iterator<Item = &FunctionCoverage> {
        self.functions.iter().filter(|f| f.hits == 0)
    }
}

/// 覆盖率缺口：给 LLM 的"下一轮打这里"指令。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Gap {
    pub function: String,
    pub file: PathBuf,
    pub line: u32,
    /// 谁调用它（帮助 LLM 决定从哪个入口进）
    pub callers: Vec<String>,
    /// 已知能到达的邻近函数（说明"我们到得了附近"）
    pub reachable_neighbours: Vec<String>,
    pub score: f32,
}
