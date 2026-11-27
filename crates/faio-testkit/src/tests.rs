//! faio-testkit 的自身测试：既验证替身的确定性，也用替身跑通 N 轮编排。

use crate::{
    run_rounds, FakeCoverageAnalyzer, FakeFuzzExecutor, FakeHarnessGenerator, FakeLlmClient,
    OrchestrationConfig,
};
use faio_core::coverage::{CoverageRaw, CoverageSnapshot, FunctionCoverage, RawKind};
use faio_core::error::FuzzForgeError;
use faio_core::exec::{CommandSpec, FuzzRunContext};
use faio_core::harness::{HarnessContext, HarnessFlavor};
use faio_core::ids::{CrateId, RoundId, TargetId};
use faio_core::signals::{Candidate, SignalKind, Signals};
use faio_core::state::{Stage, StageStatus};
use faio_core::traits::{
    CoverageAnalyzer, FuzzExecutor, HarnessGenerator, LlmClient, LlmRequest, LlmResponse,
};
use faio_store::RunStore;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

type TestResult = Result<(), Box<dyn std::error::Error>>;

static COUNTER: AtomicU64 = AtomicU64::new(0);

/// 测试用临时根目录。
struct TempRoot {
    path: PathBuf,
}

impl TempRoot {
    fn new(tag: &str) -> std::io::Result<Self> {
        let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let path = std::env::temp_dir().join(format!(
            "faio-testkit-test-{tag}-{}-{seq}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&path)?;
        Ok(Self { path })
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempRoot {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn request(system: &str, prompt: &str) -> LlmRequest {
    LlmRequest {
        system: system.to_string(),
        prompt: prompt.to_string(),
        max_tokens: 64,
        temperature: 0.0,
    }
}

fn sample_signals() -> Signals {
    Signals {
        crate_id: CrateId::new("smallvec"),
        candidates: vec![Candidate {
            id: "c1".to_string(),
            public_path: "smallvec::SmallVec::insert".to_string(),
            score: 0.9,
            signals: vec![SignalKind::RawPointerPair],
            safety_doc: None,
            unsafe_blocks: 3,
            file: None,
            line: None,
        }],
        unsafe_density: 0.2,
        crate_age_days: Some(30),
        has_existing_fuzz_dir: false,
    }
}

fn harness_context(round: u32, max_targets: usize) -> HarnessContext {
    HarnessContext {
        round: RoundId(round),
        flavor: HarnessFlavor::Shallow,
        signals: sample_signals(),
        gaps: Vec::new(),
        existing_targets: Vec::new(),
        max_targets,
    }
}

fn fuzz_context(target: &str) -> FuzzRunContext {
    FuzzRunContext {
        target: TargetId::new(target),
        binary: PathBuf::from("fuzz-target"),
        corpus: PathBuf::from("corpus"),
        artifact_root: PathBuf::from("artifacts"),
        instances: 2,
        duration: Duration::from_secs(1),
        dictionary: None,
    }
}

#[tokio::test]
async fn fake_llm_is_deterministic_and_records_requests() -> TestResult {
    let client = FakeLlmClient::with_replies(vec![LlmResponse {
        text: "scripted".to_string(),
        prompt_tokens: 3,
        completion_tokens: 1,
    }]);

    let first = client.complete(request("sys", "p1")).await?;
    assert_eq!(first.text, "scripted");

    let second = client.complete(request("sys", "p2")).await?;
    let third = client.complete(request("sys", "p2")).await?;
    assert_eq!(
        second.text, third.text,
        "同一请求的兜底回复必须逐字节一致"
    );

    assert_eq!(client.call_count(), 3);
    let recorded = client.recorded_requests();
    assert_eq!(recorded.len(), 3);
    assert_eq!(recorded[0].max_tokens, 64);
    assert_eq!(recorded[2].prompt, "p2");
    Ok(())
}

#[tokio::test]
async fn fake_generator_is_deterministic_and_respects_max_targets() -> TestResult {
    let generator = FakeHarnessGenerator::new();
    let context = harness_context(3, 2);

    let first = generator.propose(&context).await?;
    let second = generator.propose(&context).await?;
    assert_eq!(first.len(), 2);
    assert_eq!(
        serde_json::to_string(&first)?,
        serde_json::to_string(&second)?,
        "同一 HarnessContext 必须产出相同 proposal"
    );
    assert!(first
        .iter()
        .all(|proposal| proposal.source.contains("forbid(unsafe_code)")));
    assert_eq!(first[0].target, TargetId::new("t3-0"));

    let empty = generator.propose(&harness_context(4, 0)).await?;
    assert!(empty.is_empty(), "max_targets=0 时不应产出 proposal");
    assert_eq!(generator.call_count(), 3);
    Ok(())
}

#[test]
fn fake_analyzer_walks_snapshot_sequence_and_derives_gaps() -> TestResult {
    let snapshot = CoverageSnapshot {
        functions_total: 2,
        functions_hit: 0,
        functions: vec![
            FunctionCoverage {
                file: "src/lib.rs".into(),
                name: "reserve".to_string(),
                line: 42,
                hits: 0,
            },
            FunctionCoverage {
                file: "src/lib.rs".into(),
                name: "drop_impl".to_string(),
                line: 77,
                hits: 0,
            },
        ],
        taken_at: None,
    };
    let analyzer = FakeCoverageAnalyzer::new().with_snapshots(vec![snapshot]);
    let raw = CoverageRaw {
        kind: RawKind::Lcov,
        text: "SF:src/lib.rs".to_string(),
    };

    let first = analyzer.ingest(&raw)?;
    assert_eq!(first.taken_at.as_deref(), Some("fake-0"));
    let second = analyzer.ingest(&raw)?;
    assert_eq!(second.taken_at.as_deref(), Some("fake-1"));
    assert_eq!(second.functions_total, 2);
    assert_eq!(analyzer.ingest_calls(), 2);

    let gaps = analyzer.gaps(&second, 1);
    assert_eq!(gaps.len(), 1);
    assert_eq!(gaps[0].function, "reserve");
    Ok(())
}

#[tokio::test]
async fn fake_executor_reports_are_deterministic() -> TestResult {
    let executor = FakeFuzzExecutor::new().with_crash_targets(vec![TargetId::new("t1-0")]);
    let spec = CommandSpec::new("true", ".");
    assert!(executor.build(&spec).await?.success());

    let context = fuzz_context("t1-0");
    let first = executor.run(&context).await?;
    let second = executor.run(&context).await?;
    assert_eq!(first.crashes.len(), 1);
    assert_eq!(first.instances.len(), 2);
    assert_eq!(
        serde_json::to_string(&first)?,
        serde_json::to_string(&second)?,
        "同一上下文必须产出相同报告"
    );

    let clean = executor.run(&fuzz_context("t9-0")).await?;
    assert!(clean.crashes.is_empty());
    assert_eq!(executor.build_calls(), 1);
    assert_eq!(executor.run_calls(), 3);
    assert_eq!(executor.recorded_specs().len(), 1);
    assert_eq!(executor.recorded_contexts().len(), 3);
    Ok(())
}

#[tokio::test]
async fn run_rounds_persists_and_commits_every_round() -> TestResult {
    let temp = TempRoot::new("orchestrate-store")?;
    let store = RunStore::open(temp.path().join("run"));
    store.create()?;
    let crate_id = CrateId::new("smallvec");
    let config = OrchestrationConfig::default()
        .with_rounds(3)
        .with_max_targets(2);

    let report = run_rounds(
        Some(&store),
        &crate_id,
        &config,
        &sample_signals(),
        &FakeHarnessGenerator::new(),
        &FakeFuzzExecutor::new().with_crash_targets(vec![TargetId::new("t2-0")]),
        &FakeCoverageAnalyzer::new(),
    )
    .await?;

    assert_eq!(report.rounds_completed(), 3);
    assert_eq!(report.total_crashes(), 1);

    for number in 1..=3u32 {
        let dir = store.round(&crate_id, RoundId(number));
        assert!(dir.is_committed(), "第 {number} 轮必须提交");
        let state = dir.read_progress()?.ok_or("每轮都应有 progress.json")?;
        assert_eq!(state.status(Stage::Report), StageStatus::Done);
        assert_eq!(state.targets.len(), 2);
        assert!(!dir.read_events()?.is_empty());
        assert!(dir.path().join("coverage/snapshot.json").is_file());
    }

    let index = store.rebuild_index()?;
    assert_eq!(
        index.committed_rounds(&crate_id),
        vec![RoundId(1), RoundId(2), RoundId(3)]
    );
    Ok(())
}

#[tokio::test]
async fn run_rounds_is_reproducible_without_store() -> TestResult {
    let crate_id = CrateId::new("smallvec");
    let config = OrchestrationConfig::default().with_rounds(2);
    let signals = sample_signals();

    let first = run_rounds(
        None,
        &crate_id,
        &config,
        &signals,
        &FakeHarnessGenerator::new(),
        &FakeFuzzExecutor::new(),
        &FakeCoverageAnalyzer::new(),
    )
    .await?;
    let second = run_rounds(
        None,
        &crate_id,
        &config,
        &signals,
        &FakeHarnessGenerator::new(),
        &FakeFuzzExecutor::new(),
        &FakeCoverageAnalyzer::new(),
    )
    .await?;

    assert_eq!(
        first, second,
        "无 store 时编排也必须可复现"
    );
    assert!(first.rounds.iter().all(|round| !round.committed));
    Ok(())
}

#[tokio::test]
async fn build_failure_leaves_uncommitted_round_for_resume() -> TestResult {
    let temp = TempRoot::new("orchestrate-failure")?;
    let store = RunStore::open(temp.path().join("run"));
    store.create()?;
    let crate_id = CrateId::new("smallvec");
    let config = OrchestrationConfig::default().with_rounds(1);

    let result = run_rounds(
        Some(&store),
        &crate_id,
        &config,
        &sample_signals(),
        &FakeHarnessGenerator::new(),
        &FakeFuzzExecutor::new().with_build_failure(true),
        &FakeCoverageAnalyzer::new(),
    )
    .await;

    let error = result.err().ok_or("构建失败必须向上报错")?;
    assert!(
        matches!(
            &error,
            FuzzForgeError::Stage {
                stage: Stage::Build,
                ..
            }
        ),
        "实际错误: {error:?}"
    );

    let dir = store.round(&crate_id, RoundId(1));
    assert!(!dir.is_committed(), "失败轮次不能有 COMMIT");
    let state = dir.read_progress()?.ok_or("失败轮次应保留 progress")?;
    assert_eq!(state.status(Stage::Build), StageStatus::Failed);

    let resume = store.resume(&crate_id)?;
    assert_eq!(resume.discarded, vec![RoundId(1)]);
    assert_eq!(resume.next_round, RoundId(1));
    Ok(())
}
