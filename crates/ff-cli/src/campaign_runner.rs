//! `CampaignRunner` 的真实实现：把 ff-agents 的计划翻译成 ff-exec 的 campaign-set。
//!
//! 这一层就是"编排层不依赖执行层"的缝：ff-agents 只认纯数据类型，
//! 进程/corpus/超时全部落在 ff-exec。

use async_trait::async_trait;
use ff_agents::tool::CommandRunner;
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
        // G1：产品路径也走准入（此前只有 campaign-set 有门，agent-round 没有）。
        let mut admitted = Vec::new();
        let mut rejected = Vec::new();
        for plan in plans {
            let spec = ff_agents::tool::ShellSpec {
                command: format!("'{}' /proc/self/cmdline 2>&1", plan.binary.display()),
                cwd: plan
                    .binary
                    .parent()
                    .unwrap_or(std::path::Path::new("."))
                    .to_path_buf(),
                timeout: std::time::Duration::from_secs(20),
            };
            let probe = crate::runner::TokioRunner.run(&spec);
            match probe.await {
                Ok(o) if o.status == 0 => admitted.push(plan),
                Ok(o) => rejected.push((plan.id.clone(), o.status)),
                Err(e) => {
                    tracing::warn!(harness = %plan.id, error = %e, "准入探测失败");
                    rejected.push((plan.id.clone(), -1));
                }
            }
        }
        for (id, code) in &rejected {
            tracing::warn!(harness = %id, status = code, "准入被拒：空输入即崩");
        }
        let plans = admitted;
        if plans.is_empty() {
            return Err("所有 harness 都没通过准入（空输入即崩）".to_string());
        }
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
