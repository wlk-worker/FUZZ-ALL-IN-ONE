//! `CampaignRunner` 的真实实现：把 ff-agents 的计划翻译成 ff-exec 的 campaign-set。
//!
//! 这一层就是"编排层不依赖执行层"的缝：ff-agents 只认纯数据类型，
//! 进程/corpus/超时全部落在 ff-exec。

use async_trait::async_trait;
use ff_agents::campaign::{CampaignPlan, CampaignResult, CampaignRunner, CampaignState};
use ff_exec::campaign_set::{run_campaign_set, CampaignSpec, CampaignStatus};
use std::time::Duration;

#[derive(Debug, Default, Clone)]
pub struct CliCampaignRunner;

fn state_of(status: CampaignStatus) -> CampaignState {
    match status {
        CampaignStatus::Measured => CampaignState::Measured,
        CampaignStatus::Aborted => CampaignState::Aborted,
        CampaignStatus::TimedOut => CampaignState::TimedOut,
        CampaignStatus::SpawnFailed => CampaignState::SpawnFailed,
    }
}

#[async_trait]
impl CampaignRunner for CliCampaignRunner {
    async fn run_set(&self, plans: Vec<CampaignPlan>) -> Result<Vec<CampaignResult>, String> {
        let specs: Vec<CampaignSpec> = plans
            .into_iter()
            .map(|p| {
                let mut spec = CampaignSpec::new(p.id, p.binary, p.cwd, p.corpus, p.artifacts)
                    .duration(Duration::from_secs(p.duration_secs.max(1)))
                    .slices(p.slices.max(1))
                    .log_dir(p.log_dir);
                spec.dictionary = p.dictionary;
                spec
            })
            .collect();
        let outcomes = run_campaign_set(specs).await.map_err(|e| e.to_string())?;
        Ok(outcomes
            .into_iter()
            .map(|o| CampaignResult {
                id: o.id,
                state: state_of(o.status),
                execs: o.execs,
                coverage: o.coverage,
                features: o.features,
                corpus_files: o.corpus_files,
                crashes: o.crashes,
                panic_at: o.panic_at,
                class: None,
                plateau: if o.plateau.reached {
                    Some(format!("plateau@{}片", o.plateau.slices))
                } else {
                    None
                },
            })
            .collect())
    }
}
