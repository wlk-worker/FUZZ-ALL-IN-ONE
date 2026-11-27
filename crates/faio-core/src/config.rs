use crate::ids::RoundId;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

fn default_start_round() -> RoundId {
    RoundId::first()
}

/// 资源上限。默认值来自实测：编译峰值内存高，fuzz 实例约 500MB。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Limits {
    pub compile_concurrency: usize,
    pub fuzz_concurrency: usize,
    pub mem_budget_mb: u64,
    pub per_instance_mem_mb: u64,
    pub process_timeout_secs: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            compile_concurrency: 8,
            fuzz_concurrency: 16,
            mem_budget_mb: 8192,
            per_instance_mem_mb: 512,
            process_timeout_secs: 900,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LlmConfig {
    pub base_url: String,
    pub model: String,
    /// 从环境变量读，绝不落盘
    #[serde(skip)]
    pub api_key: Option<String>,
    pub max_tokens: u32,
    pub temperature: f32,
    /// 单轮 token 硬上限。**默认不设限（u64::MAX）**：
    /// 预算的唯一事实源是 CLI 的 `--max-round-tokens`，由 agent-round 赋值到这里。
    /// （此前默认 2_000_000 + CLI 只传给 orchestrator，导致"传 3M 实际 2M"的静默钳制。）
    pub max_tokens_per_round: u64,
}

impl Default for LlmConfig {
    fn default() -> Self {
        Self {
            base_url: String::new(),
            model: String::new(),
            api_key: None,
            max_tokens: 8192,
            temperature: 0.2,
            max_tokens_per_round: u64::MAX,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RunConfig {
    /// 从第几轮开始（resume 用；默认 1）。
    #[serde(default = "default_start_round")]
    pub start_round: RoundId,
    pub crate_name: String,
    pub workspace: PathBuf,
    pub workdir: PathBuf,
    pub rounds: u32,
    pub fuzz_duration_secs: u64,
    /// 每个 target 起几个实例。默认 3：多 harness × 少实例，避免同 harness 重复率过高。
    pub instances_per_target: u16,
    pub max_targets: usize,
    pub limits: Limits,
    pub llm: LlmConfig,
}

impl RunConfig {
    pub fn validate(&self) -> crate::error::Result<()> {
        use crate::error::FuzzForgeError;
        if self.rounds == 0 {
            return Err(FuzzForgeError::config("rounds must be >= 1"));
        }
        if self.fuzz_duration_secs == 0 {
            return Err(FuzzForgeError::config("fuzz_duration_secs must be > 0"));
        }
        if self.instances_per_target == 0 {
            return Err(FuzzForgeError::config("instances_per_target must be >= 1"));
        }
        if self.limits.fuzz_concurrency < self.instances_per_target as usize {
            return Err(FuzzForgeError::config(
                "fuzz_concurrency must be >= instances_per_target",
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod token_budget_tests {
    use super::*;

    #[test]
    fn default_round_budget_is_unlimited_single_source() {
        assert_eq!(LlmConfig::default().max_tokens_per_round, u64::MAX);
    }
}
