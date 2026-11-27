use crate::ids::CrateId;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

/// 抽取信号时的输入。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReconRequest {
    pub crate_id: CrateId,
    pub workspace: PathBuf,
    pub max_candidates: usize,
}

/// 为什么这个入口值得打。按信噪比排序，分数由 faio-agents 的评分表决定。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SignalKind {
    /// 私有字段 + 公开 mutator：不变量由方法维护
    PrivateFieldWithMutator,
    /// 裸指针 / NonNull 与相邻 len/cap
    RawPointerPair,
    /// Drop / ManuallyDrop / forget / into_raw
    DropOwnership,
    /// MaybeUninit / set_len / from_raw_parts / transmute
    UninitOrTransmute,
    /// unsafe fn 的 `# Safety` 文档
    SafetyDoc,
    /// with_capacity / set_len / truncate / shrink_to_fit 这类命名配对
    NamingPair,
    /// Clone / Deref / Index 造成的别名风险
    AliasRisk,
    /// 简单可解析的入口（低分兜底，保证有东西可打）
    PlainParser,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Candidate {
    pub id: String,
    /// 例如 `smallvec::SmallVec::insert`
    pub public_path: String,
    pub score: f32,
    pub signals: Vec<SignalKind>,
    pub safety_doc: Option<String>,
    pub unsafe_blocks: u32,
    /// 源码位置，供 LLM 读上下文
    pub file: Option<PathBuf>,
    pub line: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Signals {
    pub crate_id: CrateId,
    pub candidates: Vec<Candidate>,
    /// 公共 API 三跳内可达的 unsafe 块数 / 公共 API 数
    pub unsafe_density: f32,
    pub crate_age_days: Option<u64>,
    pub has_existing_fuzz_dir: bool,
}

impl Signals {
    pub fn top(&self, n: usize) -> Vec<Candidate> {
        let mut v = self.candidates.clone();
        v.sort_by(|a, b| b.score.partial_cmp(&a.score).unwrap_or(std::cmp::Ordering::Equal));
        v.into_iter().take(n).collect()
    }
}
