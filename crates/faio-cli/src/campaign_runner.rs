//! `CampaignRunner` 的真实实现：把 faio-agents 的计划翻译成 faio-exec 的 campaign-set。
//!
//! 这一层就是"编排层不依赖执行层"的缝：faio-agents 只认纯数据类型，
//! 进程/corpus/超时全部落在 faio-exec。

use async_trait::async_trait;
use faio_agents::tool::CommandRunner;
use faio_agents::campaign::{CampaignPlan, CampaignResult, CampaignRunner, CampaignState};
use faio_exec::campaign_set::{run_campaign_set, CampaignSpec, CampaignStatus};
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
            let gate = faio_agents::gate::Gate::new(&out, &src);
            if let Err(e) = gate.verify_plan(&plan) {
                // 必须留痕：verify_plan 失败会被合成成 SpawnFailed，
                // 而 round_outcome 只写 state，事后完全看不出原因
                // （2026-11-18 某 C/C++ 媒体库 实测：3 个槽静默失败，排了很久才定位到 gate key 失效）。
                tracing::warn!(harness = %plan.id, error = %e, "二次准入失败（gate key/二进制已失效）");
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
            // 探针也必须关 ASLR：它同样是"起 fuzz 二进制"。漏了就会 15% 概率撞上
            // ASan 启动 SIGSEGV，把健康 harness 判成 early-crash 直接拒掉。
            // 2026-11-14 实测：global 层整层被拒（账本 SpawnFailed/execs=0），
            // 而同一路 harness 在 SP 层跑得好好的——差别只有这一个前缀。
            let spec = faio_agents::tool::ShellSpec {
                command: format!(
                    "{}'{}' '{}' 2>&1",
                    faio_agents::gate::aslr_off_prefix(),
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
            // 探针失败要**重试一次**再判死：ASan 在高熵 ASLR 下会随机启动即
            // SIGSEGV（实测 15%），一次非零退出不代表 harness 有问题。
            // 2026-11-14 实测：global 层就是因为探针撞上这个被整层丢弃
            // （账本只有 SpawnFailed/execs=0，真实原因被吞掉）。
            let mut reject_reason: Option<String> = None;
            for attempt in 0..2 {
                match crate::runner::TokioRunner.run(&spec).await {
                    Ok(o) if o.status == 0 => {
                        reject_reason = None;
                        break;
                    }
                    Ok(o) => {
                        let text = format!("{}\n{}", o.stdout, o.stderr);
                        if crash_in_src(&text, &src_root) {
                            tracing::warn!(
                                harness = %plan.id,
                                status = o.status,
                                "空输入崩在 crate 源码内：放行（真实脆弱入口）"
                            );
                            reject_reason = None;
                            break;
                        }
                        if attempt == 0 {
                            tracing::warn!(
                                harness = %plan.id,
                                status = o.status,
                                "空输入探针非零退出，重试一次（ASan+ASLR 抖动会误杀健康 harness）"
                            );
                            continue;
                        }
                        reject_reason = Some("early-crash-in-harness".to_string());
                    }
                    Err(e) => {
                        // 慢/hang 不再硬拒：交给 libFuzzer 的 -timeout 变成 crash 进 triage。
                        tracing::warn!(harness = %plan.id, error = %e, "探针超时/失败：放行（slow-or-hang）");
                        reject_reason = None;
                        break;
                    }
                }
            }
            match reject_reason {
                None => admitted.push(plan),
                Some(reason) => gate_rejected.push(failed_result(&plan.id, reason)),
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
                // B'（2026-11-24）：身份键 / rss 上限 / 内存预算原样透传执行层。
                spec.identity = p.identity.clone();
                spec.rss_limit_mb = p.rss_limit_mb;
                spec.auto_fork_budget_mb = p.auto_fork_budget_mb;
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
                // v2 三态（saturated/improving/insufficient）。
                // 旧口径把「语料还在长但边已冻结」也写成「未收敛」，对这条
                // 实测序列永远不触发（见 campaign_set::judge_plateau）。
                plateau: Some(o.plateau_v2.clone()),
                gate_reason: None,
                stop_reason: Some(o.stop_reason.label().to_string()),
                valid_slices: o.valid_slices,
            })
            .collect();
        results.extend(gate_rejected);
        // **结构性死槽必须在这里被识别并落盘**（2026-11-21 评审：`is_dead_slot`
        // 之前是纯死代码，零生产调用点，39.7% 的预算一分都救不回来）。
        //
        // 判据：跑了大量 execs 但语料几乎没长、且不是在 improving。
        // 实测：某 C/C++ 媒体库 v11 的 r3/0004（205 万 execs / 6 条语料）与
        // r5/0004（98 万 / 4 条）都中招，合计 3,032,651 execs
        // = 全部 execs 的 39.7%，零新边 —— 它们早退在"取 encoder 失败"。
        for r in results.iter_mut() {
            if r.is_dead_slot() {
                let reason = format!(
                    "dead_slot: {} execs 只留下 {} 条语料且未在 improving（{}）                     —— 大概率早退在某个 return，本槽的 execs 应视为无效",
                    r.execs,
                    r.corpus_files,
                    r.plateau.clone().unwrap_or_else(|| "无".to_string())
                );
                tracing::warn!(harness = %r.id, reason = %reason, "检测到结构性死槽");
                // 用 gate_reason 承载（已有字段，下游报表会打印），不新增字段
                if r.gate_reason.is_none() {
                    r.gate_reason = Some(reason);
                }
            }
        }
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
        stop_reason: None,
        valid_slices: 0,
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
        // 不能只认 `.rs`：C 的崩溃帧是 `foo.c:12`。只认 .rs 会把 C 的
        // 真空输入崩溃（最高价值那类）判成 harness 错并静默丢弃（审查 P1-2）。
        let looks_c = line.contains(&root)
            && [".rs", ".c:", ".cc:", ".cpp:", ".h:"]
                .iter()
                .any(|e| line.contains(e));
        if !looks_c {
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
