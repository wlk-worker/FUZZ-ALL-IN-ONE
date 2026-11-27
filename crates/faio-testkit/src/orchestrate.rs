//! N 轮编排 helper：给 `faio-agents` 的单测用。
//!
//! 它把"生成 harness -> 构建 -> 跑 fuzz -> 分析覆盖 -> 记录缺口"串成一个
//! 确定性循环，并在提供 [`faio_store::RunStore`] 时**真正落盘**：每轮写
//! `progress.json`、`coverage/snapshot.json`、`events.jsonl`，最后写 `COMMIT`。
//! 这正是生产链路的状态协议，所以用它写出来的测试可以覆盖 resume、断点续跑
//! 与 `faio status` 的读取路径。

use faio_core::coverage::{CoverageRaw, RawKind};
use faio_core::error::{FuzzForgeError, Result};
use faio_core::exec::{CommandSpec, FuzzRunContext};
use faio_core::harness::{HarnessContext, HarnessFlavor, HarnessProposal};
use faio_core::ids::{CrateId, RoundId, TargetId};
use faio_core::signals::Signals;
use faio_core::state::{layout, RoundState, Stage, StageStatus};
use faio_core::traits::{CoverageAnalyzer, FuzzExecutor, HarnessGenerator};
use faio_store::{Event, RunStore};
use std::path::PathBuf;
use std::time::Duration;

/// 编排参数。
#[derive(Debug, Clone, PartialEq)]
pub struct OrchestrationConfig {
    /// 跑多少轮（必须 >= 1）。
    pub rounds: u32,
    /// 每轮最多保留几个 harness proposal。
    pub max_targets: usize,
    /// 每轮从覆盖率分析里取多少个缺口交给下一轮。
    pub gap_limit: usize,
    /// 每个 target 起几个 fuzz 实例。
    pub instances_per_target: u16,
    /// 每个实例的 fuzz 时长。
    pub duration: Duration,
    /// 编译与 fuzz 的工作目录（仿真路径，替身不会真的访问）。
    pub workdir: PathBuf,
}

impl Default for OrchestrationConfig {
    fn default() -> Self {
        Self {
            rounds: 3,
            max_targets: 2,
            gap_limit: 8,
            instances_per_target: 2,
            duration: Duration::from_secs(1),
            workdir: PathBuf::from("."),
        }
    }
}

impl OrchestrationConfig {
    /// 设置轮数。
    pub fn with_rounds(mut self, rounds: u32) -> Self {
        self.rounds = rounds;
        self
    }

    /// 设置每轮 target 上限。
    pub fn with_max_targets(mut self, max_targets: usize) -> Self {
        self.max_targets = max_targets;
        self
    }

    /// 设置工作目录。
    pub fn with_workdir(mut self, workdir: impl Into<PathBuf>) -> Self {
        self.workdir = workdir.into();
        self
    }

    /// 设置每实例 fuzz 时长。
    pub fn with_duration(mut self, duration: Duration) -> Self {
        self.duration = duration;
        self
    }
}

/// 单轮摘要。
#[derive(Debug, Clone, PartialEq)]
pub struct RoundReport {
    /// 轮次。
    pub round: RoundId,
    /// 本轮采用的 harness target。
    pub targets: Vec<TargetId>,
    /// 本轮覆盖率（0.0 ~ 1.0）。
    pub coverage_ratio: f32,
    /// 本轮新增崩溃数。
    pub crashes: usize,
    /// 传给下一轮的缺口数。
    pub gaps: usize,
    /// 本轮状态是否已落盘并提交。
    pub committed: bool,
}

/// N 轮编排的汇总。
#[derive(Debug, Clone, Default, PartialEq)]
pub struct OrchestrationReport {
    /// 每轮摘要，按执行顺序。
    pub rounds: Vec<RoundReport>,
}

impl OrchestrationReport {
    /// 已完成的轮数。
    pub fn rounds_completed(&self) -> usize {
        self.rounds.len()
    }

    /// 所有轮的崩溃总数。
    pub fn total_crashes(&self) -> usize {
        self.rounds.iter().map(|round| round.crashes).sum()
    }
}

/// 跑 N 轮确定性编排。
///
/// - `store` 为 `Some` 时每轮真实落盘并提交；
/// - `signals` 由调用方提供（真实链路来自 Recon）；
/// - `generator` / `executor` / `analyzer` 可以是任意 `faio-core` trait 实现，
///   测试里通常传 [`crate::FakeHarnessGenerator`] 等替身。
///
/// 构建失败会先把 `progress.json` 写成 `Failed`，再返回
/// [`FuzzForgeError::Stage`]；此时该轮没有 `COMMIT`，resume 会把它整目录丢弃。
pub async fn run_rounds<G, E, A>(
    store: Option<&RunStore>,
    crate_id: &CrateId,
    config: &OrchestrationConfig,
    signals: &Signals,
    generator: &G,
    executor: &E,
    analyzer: &A,
) -> Result<OrchestrationReport>
where
    G: HarnessGenerator,
    E: FuzzExecutor,
    A: CoverageAnalyzer,
{
    if config.rounds == 0 {
        return Err(FuzzForgeError::config("编排轮数必须 >= 1"));
    }

    let mut report = OrchestrationReport::default();
    let mut existing_targets: Vec<TargetId> = Vec::new();
    let mut gaps = Vec::new();

    for number in 1..=config.rounds {
        let round = RoundId(number);
        let round_dir = match store {
            Some(store) => Some(store.begin_round(crate_id, round)?),
            None => None,
        };

        let mut state = RoundState::new(crate_id.clone(), round);
        state.started_at = Some(faio_store::now_rfc3339());
        state.set(Stage::Recon, StageStatus::Done);
        state.set(Stage::Harness, StageStatus::Running);

        let flavor = if number % 2 == 0 {
            HarnessFlavor::Deep
        } else {
            HarnessFlavor::Shallow
        };
        let context = HarnessContext {
            round,
            flavor,
            signals: signals.clone(),
            gaps: gaps.clone(),
            existing_targets: existing_targets.clone(),
            max_targets: config.max_targets,
        };
        let proposals = generator.propose(&context).await?;
        let chosen: Vec<HarnessProposal> = proposals.into_iter().take(config.max_targets).collect();
        state.targets = chosen.iter().map(|proposal| proposal.target.clone()).collect();
        state.set(Stage::Harness, StageStatus::Done);
        state.set(Stage::Build, StageStatus::Running);

        for proposal in &chosen {
            let spec = CommandSpec::new("faio-testkit-fake-build", config.workdir.clone())
                .arg(proposal.target.as_str());
            let outcome = executor.build(&spec).await?;
            if !outcome.success() {
                state.set(Stage::Build, StageStatus::Failed);
                if let Some(dir) = &round_dir {
                    dir.write_progress(&state)?;
                }
                return Err(FuzzForgeError::stage(
                    Stage::Build,
                    format!(
                        "target {} 构建失败: {:?} {}",
                        proposal.target, outcome.kind, outcome.stderr_tail
                    ),
                ));
            }
        }
        state.set(Stage::Build, StageStatus::Done);
        state.set(Stage::Fuzz, StageStatus::Running);

        let mut crashes = 0usize;
        for proposal in &chosen {
            let fuzz_root = match &round_dir {
                Some(dir) => dir.fuzzer_dir(proposal.target.as_str()),
                None => PathBuf::from("fuzzers").join(proposal.target.as_str()),
            };
            let fuzz_context = FuzzRunContext {
                target: proposal.target.clone(),
                binary: config.workdir.join("fuzz-target"),
                corpus: fuzz_root.join("corpus"),
                artifact_root: fuzz_root.join("artifacts"),
                instances: config.instances_per_target,
                duration: config.duration,
                dictionary: None,
            };
            let run_report = executor.run(&fuzz_context).await?;
            crashes += run_report.crashes.len();
        }
        state.set(Stage::Fuzz, StageStatus::Done);
        state.set(Stage::Coverage, StageStatus::Running);

        let raw = CoverageRaw {
            kind: RawKind::Lcov,
            text: String::new(),
        };
        let snapshot = analyzer.ingest(&raw)?;
        gaps = analyzer.gaps(&snapshot, config.gap_limit);
        state.set(Stage::Coverage, StageStatus::Done);
        state.set(Stage::Triage, StageStatus::Done);
        state.set(Stage::Report, StageStatus::Done);
        state.finished_at = Some(faio_store::now_rfc3339());

        let committed = round_dir.is_some();
        if let Some(dir) = &round_dir {
            dir.write_progress(&state)?;
            dir.write_json(
                std::path::Path::new(layout::COVERAGE).join("snapshot.json"),
                &snapshot,
            )?;
            dir.append_event(
                &Event::new(
                    "round_completed",
                    format!("第 {number} 轮完成，crashes={crashes}"),
                )
                .with_stage(Stage::Report)
                .with_data(serde_json::json!({
                    "crashes": crashes,
                    "coverage_ratio": snapshot.ratio(),
                })),
            )?;
            dir.commit()?;
        }

        existing_targets.extend(state.targets.iter().cloned());
        report.rounds.push(RoundReport {
            round,
            targets: state.targets.clone(),
            coverage_ratio: snapshot.ratio(),
            crashes,
            gaps: gaps.len(),
            committed,
        });
    }

    Ok(report)
}
