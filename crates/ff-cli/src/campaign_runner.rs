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
        // 探针必须是**真空文件**：喂 `/proc/self/cmdline` 根本不是空输入（上一版）。
        let mut admitted = Vec::new();
        let mut rejected = Vec::new();
        for plan in plans {
            let empty = std::env::temp_dir().join(format!(
                "ff-empty-{}-{}",
                std::process::id(),
                plan.id
            ));
            let _ = std::fs::write(&empty, b"");
            let src_root = plan
                .cwd
                .parent()
                .unwrap_or(std::path::Path::new("."))
                .to_path_buf();
            let spec = ff_agents::tool::ShellSpec {
                command: format!(
                    "'{}' '{}' 2>&1",
                    plan.binary.display(),
                    empty.display()
                ),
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
                Ok(o) => {
                    let text = format!("{}\n{}", o.stdout, o.stderr);
                    // 空输入就崩，但崩在 crate 源码里 -> 是真实脆弱入口，放行；
                    // 崩在 harness 自己（fuzz_targets/）-> harness 写错了，拒绝。
                    if crash_in_src(&text, &src_root) {
                        tracing::warn!(
                            harness = %plan.id,
                            status = o.status,
                            "空输入崩在 crate 源码内：放行（真实脆弱入口）"
                        );
                        admitted.push(plan);
                    } else {
                        rejected.push((plan.id.clone(), o.status));
                    }
                }
                Err(e) => {
                    tracing::warn!(harness = %plan.id, error = %e, "准入探测失败");
                    rejected.push((plan.id.clone(), -1));
                }
            }
            let _ = std::fs::remove_file(&empty);
        }
        for (id, code) in &rejected {
            tracing::warn!(harness = %id, status = code, "准入被拒：空输入即崩（且不在 crate 源码内）");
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

/// 崩溃是否落在 crate 源码内（排除 harness 自己的 fuzz_targets / fuzz 目录）。
fn crash_in_src(text: &str, src_root: &std::path::Path) -> bool {
    let root = src_root.display().to_string();
    text.lines().any(|l| {
        let line = l.trim();
        if !(line.contains(&root) && line.contains(".rs")) {
            return false;
        }
        !line.contains("fuzz_targets") && !line.contains("/fuzz/")
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn admission_accepts_crate_panic_and_rejects_harness_panic() {
        let root = std::path::Path::new("/work/src");
        let in_crate = "thread 'x' panicked at /work/src/src/arrayvec.rs:78:33: index out of range";
        assert!(crash_in_src(in_crate, root));
        let in_harness = "thread 'x' panicked at /work/src/fuzz/fuzz_targets/harness_0001.rs:11:5: assertion failed";
        assert!(!crash_in_src(in_harness, root), "harness 自己的断言不该放行");
        assert!(!crash_in_src("no crash here", root));
    }
}
