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
        // G1：产品路径也走准入。gate 是权威前提；这里再做二次校验 + 空输入探针。
        // 两种拒绝都必须产出 CampaignResult（B3：不能从账本里静默消失）。
        let mut admitted = Vec::new();
        let mut gate_rejected: Vec<CampaignResult> = Vec::new();
        for plan in plans {
            let (out, src) = gate_ctx(&plan);
            let gate = ff_agents::gate::Gate::new(&out, &src);
            if let Err(e) = gate.verify_plan(&plan) {
                gate_rejected.push(failed_result(&plan.id, format!("gate-key-mismatch: {e}")));
                continue;
            }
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
                command: format!("'{}' '{}' 2>&1", plan.binary.display(), empty.display()),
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
                    if crash_in_src(&text, &src_root) {
                        tracing::warn!(
                            harness = %plan.id,
                            status = o.status,
                            "空输入崩在 crate 源码内：放行（真实脆弱入口）"
                        );
                        admitted.push(plan);
                    } else {
                        gate_rejected.push(failed_result(
                            &plan.id,
                            "early-crash-in-harness".to_string(),
                        ));
                    }
                }
                Err(e) => {
                    // 慢/hang 不再硬拒：交给 libFuzzer 的 -timeout 变成 crash 进 triage。
                    tracing::warn!(harness = %plan.id, error = %e, "探针超时/失败：放行（slow-or-hang）");
                    admitted.push(plan);
                }
            }
            let _ = std::fs::remove_file(&empty);
        }
        let plans = admitted;
        let specs: Vec<CampaignSpec> = plans
            .into_iter()
            .map(|p| {
                let mut spec = CampaignSpec::new(p.id, p.binary, p.cwd, p.corpus, p.artifacts)
                    .duration(Duration::from_secs(p.duration_secs.max(1)))
                    .slices(p.slices.max(1))
                    .log_dir(p.log_dir);
                spec.dictionary = p.dictionary;
                // Phase 2：把计划里的双层执行字段原样转给执行层。
                // 全局层 fork>1（共享 corpus），SP 层 independent_corpus=true 且 fork=0。
                spec.fork = p.fork;
                spec.independent_corpus = p.independent_corpus;
                spec.max_execs = p.max_execs;
                spec
            })
            .collect();
        let outcomes = if specs.is_empty() {
            Vec::new()
        } else {
            run_campaign_set(specs).await.map_err(|e| e.to_string())?
        };
        let mut results: Vec<CampaignResult> = outcomes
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
                gate_reason: None,
            })
            .collect();
        results.extend(gate_rejected);
        Ok(results)
    }
}

fn failed_result(id: &str, reason: String) -> CampaignResult {
    CampaignResult {
        id: id.to_string(),
        state: CampaignState::SpawnFailed,
        execs: 0,
        coverage: None,
        features: None,
        corpus_files: 0,
        crashes: Vec::new(),
        panic_at: None,
        class: None,
        plateau: None,
        gate_reason: Some(reason),
    }
}

/// 从 plan 推导 `<out>` 与 `<src>`：corpus = <out>/fuzzers/fuzzer_<id>/corpus。
fn gate_ctx(plan: &CampaignPlan) -> (std::path::PathBuf, std::path::PathBuf) {
    let out = plan
        .corpus
        .parent()
        .and_then(|p| p.parent())
        .and_then(|p| p.parent())
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| plan.corpus.clone());
    let src = plan
        .cwd
        .parent()
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| plan.cwd.clone());
    (out, src)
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
