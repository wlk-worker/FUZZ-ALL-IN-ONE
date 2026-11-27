//! 轮次编排骨架：循环调用确定性判定表，把每个阶段委托给注入的 trait 对象。
//!
//! 关于 trait 对象：`faio-core` 的 `LanguageAdapter` / `HarnessGenerator` /
//! `FuzzExecutor` 使用 RPITIT（`-> impl Future`），**不能直接构成 `&dyn`**。
//! 本模块因此提供对象安全的包装 trait（[`Adapter`] / [`HarnessGen`] /
//! [`Executor`]），并对所有 `faio-core` 实现提供 blanket impl：
//!
//! ```ignore
//! let adapter: &dyn Adapter = &my_language_adapter;
//! let harness: &dyn HarnessGen = &my_llm_generator;
//! ```
//!
//! 编排循环是真实的：读状态 → 判定动作 → 执行阶段 → 记录进度 → 下一动作，
//! 直到 `Done`；随后推进轮次，错误沿 `FuzzForgeError` 原样向上传播。
//! 各阶段的实现可以先很薄（例如 Build 只委托编译、Coverage 假设 llvm-cov
//! JSON），但接口与调用顺序即最终契约。

use crate::dispatch::{self, Action, WorkspaceState};
use crate::render::FORBID_ATTR;
use crate::report::{
    self, CoverageTotals, DuplicationNote, ReportData, ReproEntry, ReproGroup, TargetReport,
};
use async_trait::async_trait;
use faio_core::layout;
use faio_core::{
    BuildContext, CommandSpec, CoverageAnalyzer, CoverageContext, CoverageRaw, CoverageSnapshot,
    CrashArtifact, CrateId, FuzzExecutor, FuzzForgeError, FuzzRunContext, FuzzRunReport, FuzzStats,
    Gap, HarnessContext, HarnessFlavor, HarnessGenerator, HarnessProposal, InstanceContext,
    InstanceId, LanguageAdapter, OracleKind, ProcessOutcome, RawKind, ReconRequest, RoundId,
    RunConfig, Signals, Stage, TargetId,
};
use std::path::{Path, PathBuf};

/// 单轮内允许的最大 dispatch 步数，防止实现 bug 导致死循环。
pub const MAX_STEPS_PER_ROUND: u32 = 64;

/// 语言适配器的对象安全视图。blanket impl 覆盖所有 `faio-core::LanguageAdapter`。
#[async_trait]
pub trait Adapter: Send + Sync {
    /// 适配器标识。
    fn id(&self) -> &'static str;
    /// 是否认识这个 workspace。
    fn detect(&self, workspace: &Path) -> bool;
    /// 抽取入口信号。
    async fn extract_signals(&self, req: &ReconRequest) -> Result<Signals, FuzzForgeError>;
    /// 把 proposal 变成最终 harness 源码（加 forbid / oracle）。
    fn scaffold(&self, proposal: &HarnessProposal) -> Result<String, FuzzForgeError>;
    /// 编译 spec。
    fn build_spec(&self, ctx: &BuildContext) -> Result<CommandSpec, FuzzForgeError>;
    /// 单实例运行 spec。
    fn instance_spec(&self, ctx: &InstanceContext) -> Result<CommandSpec, FuzzForgeError>;
    /// 解析单实例日志统计。
    fn parse_stats(&self, log: &str) -> Option<FuzzStats>;
    /// 覆盖率采集 spec。
    fn coverage_spec(&self, ctx: &CoverageContext) -> Result<CommandSpec, FuzzForgeError>;
    /// 原始覆盖率数据路径。
    fn coverage_raw_path(&self, ctx: &CoverageContext) -> PathBuf;
}

#[async_trait]
impl<T: LanguageAdapter + ?Sized> Adapter for T {
    fn id(&self) -> &'static str {
        LanguageAdapter::id(self)
    }
    fn detect(&self, workspace: &Path) -> bool {
        LanguageAdapter::detect(self, workspace)
    }
    async fn extract_signals(&self, req: &ReconRequest) -> Result<Signals, FuzzForgeError> {
        LanguageAdapter::extract_signals(self, req).await
    }
    fn scaffold(&self, proposal: &HarnessProposal) -> Result<String, FuzzForgeError> {
        LanguageAdapter::scaffold(self, proposal)
    }
    fn build_spec(&self, ctx: &BuildContext) -> Result<CommandSpec, FuzzForgeError> {
        LanguageAdapter::build_spec(self, ctx)
    }
    fn instance_spec(&self, ctx: &InstanceContext) -> Result<CommandSpec, FuzzForgeError> {
        LanguageAdapter::instance_spec(self, ctx)
    }
    fn parse_stats(&self, log: &str) -> Option<FuzzStats> {
        LanguageAdapter::parse_stats(self, log)
    }
    fn coverage_spec(&self, ctx: &CoverageContext) -> Result<CommandSpec, FuzzForgeError> {
        LanguageAdapter::coverage_spec(self, ctx)
    }
    fn coverage_raw_path(&self, ctx: &CoverageContext) -> PathBuf {
        LanguageAdapter::coverage_raw_path(self, ctx)
    }
}

/// harness 生成器的对象安全视图。
#[async_trait]
pub trait HarnessGen: Send + Sync {
    /// 根据上下文生成若干 harness。
    async fn propose(
        &self,
        ctx: &HarnessContext,
    ) -> Result<Vec<HarnessProposal>, FuzzForgeError>;
}

#[async_trait]
impl<T: HarnessGenerator + ?Sized> HarnessGen for T {
    async fn propose(
        &self,
        ctx: &HarnessContext,
    ) -> Result<Vec<HarnessProposal>, FuzzForgeError> {
        HarnessGenerator::propose(self, ctx).await
    }
}

/// 执行器的对象安全视图（编译 + 运行）。
#[async_trait]
pub trait Executor: Send + Sync {
    /// 执行编译命令。
    async fn build(&self, spec: &CommandSpec) -> Result<ProcessOutcome, FuzzForgeError>;
    /// 执行一轮 fuzz。
    async fn run(&self, ctx: &FuzzRunContext) -> Result<FuzzRunReport, FuzzForgeError>;
}

#[async_trait]
impl<T: FuzzExecutor + ?Sized> Executor for T {
    async fn build(&self, spec: &CommandSpec) -> Result<ProcessOutcome, FuzzForgeError> {
        FuzzExecutor::build(self, spec).await
    }
    async fn run(&self, ctx: &FuzzRunContext) -> Result<FuzzRunReport, FuzzForgeError> {
        FuzzExecutor::run(self, ctx).await
    }
}

/// 编排过程中的进度落盘钩子。
///
/// 真实实现由 `faio-store` 提供（集成时注入）；本 crate 只定义接口与
/// [`NullSink`]，避免 import 具体类型。
#[async_trait]
pub trait ProgressSink: Send + Sync {
    /// 阶段开始。
    async fn stage_started(&self, round: RoundId, stage: Stage) -> Result<(), FuzzForgeError>;
    /// 阶段结束（成功）。
    async fn stage_finished(&self, round: RoundId, stage: Stage) -> Result<(), FuzzForgeError>;
    /// 一轮结束。
    async fn round_finished(&self, round: RoundId) -> Result<(), FuzzForgeError>;
    /// harness 源码已就绪，需要落盘（默认不做事，便于测试替身）。
    ///
    /// 集成层必须实现它，否则 `build_spec` 拿不到源码。
    async fn harness_ready(
        &self,
        _round: RoundId,
        _target: &TargetId,
        _source: &str,
    ) -> Result<(), FuzzForgeError> {
        Ok(())
    }

    /// 规划出一个新 target。
    async fn target_planned(
        &self,
        round: RoundId,
        target: &TargetId,
    ) -> Result<(), FuzzForgeError>;
    /// 发现 crash（归因前）。
    async fn crashes_found(
        &self,
        round: RoundId,
        crashes: &[CrashArtifact],
    ) -> Result<(), FuzzForgeError>;
    /// 报告已生成。
    async fn report_written(&self, round: RoundId, summary: &str) -> Result<(), FuzzForgeError>;
}

/// 什么都不做的 sink：占位与单测使用。
#[derive(Debug, Default)]
pub struct NullSink;

#[async_trait]
impl ProgressSink for NullSink {
    async fn stage_started(&self, _round: RoundId, _stage: Stage) -> Result<(), FuzzForgeError> {
        Ok(())
    }
    async fn stage_finished(&self, _round: RoundId, _stage: Stage) -> Result<(), FuzzForgeError> {
        Ok(())
    }
    async fn round_finished(&self, _round: RoundId) -> Result<(), FuzzForgeError> {
        Ok(())
    }
    async fn target_planned(
        &self,
        _round: RoundId,
        _target: &TargetId,
    ) -> Result<(), FuzzForgeError> {
        Ok(())
    }
    async fn crashes_found(
        &self,
        _round: RoundId,
        _crashes: &[CrashArtifact],
    ) -> Result<(), FuzzForgeError> {
        Ok(())
    }
    async fn report_written(
        &self,
        _round: RoundId,
        _summary: &str,
    ) -> Result<(), FuzzForgeError> {
        Ok(())
    }
}

/// 注入给 [`drive`] 的全部依赖。所有字段都是 trait 对象，便于集成层替换实现。
pub struct Deps<'a> {
    /// 语言适配器。
    pub adapter: &'a dyn Adapter,
    /// harness 生成器。
    pub harnesses: &'a dyn HarnessGen,
    /// 覆盖率分析器（faio-core 的 trait 本身已对象安全）。
    pub coverage: &'a dyn CoverageAnalyzer,
    /// 编译 / 运行执行器。
    pub executor: &'a dyn Executor,
    /// 进度落盘钩子。
    pub sink: &'a dyn ProgressSink,
}

/// 一次 run 的汇总。
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct RunSummary {
    /// 已完成的轮次数。
    pub rounds_completed: u32,
    /// 按顺序记录的动作轨迹（含每轮的 Done）。
    pub actions: Vec<Action>,
    /// 最近一次 Recon 得到的候选数。
    pub candidates: usize,
    /// 当前目标数。
    pub targets: usize,
    /// 累计 crash 数。
    pub crashes: usize,
    /// 最近一次覆盖率分析得到的缺口数。
    pub gaps: usize,
    /// 累计 exec 数。
    pub total_execs: u64,
}

impl RunSummary {
    fn record(&mut self, action: Action) {
        self.actions.push(action);
    }

    /// 给报告/CLI 的人类可读摘要。
    pub fn render(&self) -> String {
        let mut counts: std::collections::BTreeMap<&'static str, u32> =
            std::collections::BTreeMap::new();
        for action in &self.actions {
            *counts.entry(action.as_str()).or_insert(0) += 1;
        }
        let trail = counts
            .iter()
            .map(|(name, count)| format!("{name}×{count}"))
            .collect::<Vec<_>>()
            .join(", ");
        format!(
            "rounds={} targets={} candidates={} crashes={} gaps={} execs={} actions=[{trail}]",
            self.rounds_completed,
            self.targets,
            self.candidates,
            self.crashes,
            self.gaps,
            self.total_execs
        )
    }
}

/// 本轮内存工作集：不落盘，落盘由 [`ProgressSink`] 负责。
#[derive(Debug, Default)]
struct WorkingSet {
    signals: Option<Signals>,
    gaps: Vec<Gap>,
    targets: Vec<TargetId>,
    /// 每个 target 的 harness 元数据（flavor / oracle / 编译状态）。
    harness_meta: Vec<HarnessMeta>,
    pending_build: Vec<TargetId>,
    runnable: Vec<TargetId>,
    fuzzed: Vec<TargetId>,
    analyzed: Vec<TargetId>,
    /// 待归因的 crash。
    crashes: Vec<CrashArtifact>,
    /// 本轮 crash（Triage 会清空待归因列表，但报告仍需要）。
    round_crashes: Vec<CrashArtifact>,
    /// 本轮每个 target 的 fuzz 报告（报告取每 target 最后一次）。
    fuzz_reports: Vec<FuzzRunReport>,
    /// 本轮覆盖率快照（多 target 累加）。
    snapshots: Vec<CoverageSnapshot>,
    /// 本轮所有缺口（报告展示 Top 10）。
    gaps_found: Vec<Gap>,
}

/// harness 级元数据：报告里 per-target 段落的来源。
#[derive(Debug, Clone)]
struct HarnessMeta {
    target: TargetId,
    flavor: HarnessFlavor,
    oracles: Vec<OracleKind>,
    compiled: bool,
}

/// 驱动一次 run：真实循环 + 真实轮次推进 + 真实错误传播。
///
/// `initial` 是当前 run 目录的状态快照（由调用方从落盘事实构造）；返回的
/// [`WorkspaceState`] 变化通过 `sink` 落盘。`config.rounds == 0` 等非法配置
/// 会在入口处被 [`RunConfig::validate`] 拒绝。
pub async fn drive(
    initial: WorkspaceState,
    deps: Deps<'_>,
    config: &RunConfig,
) -> Result<RunSummary, FuzzForgeError> {
    config.validate()?;
    if config.max_targets == 0 {
        return Err(FuzzForgeError::config("max_targets must be >= 1"));
    }

    let mut state = initial;
    let mut set = WorkingSet::default();
    let mut summary = RunSummary::default();

    for index in 0..config.rounds {
        // resume 时从 start_round 继续，避免撞上已提交轮次。
        let round = RoundId(config.start_round.0.saturating_add(index));
        let mut steps = 0u32;

        loop {
            let action = dispatch::decide(&state);
            summary.record(action);
            if action.is_terminal() {
                break;
            }

            steps = steps.saturating_add(1);
            if steps > MAX_STEPS_PER_ROUND {
                return Err(FuzzForgeError::state(format!(
                    "第 {round} 轮超过 {MAX_STEPS_PER_ROUND} 个 dispatch 步仍未 Done；state={state:?}"
                )));
            }
            let Some(stage) = action.stage() else {
                return Err(FuzzForgeError::state("Done 不应进入阶段执行"));
            };
            tracing::debug!(round = %round, stage = stage.as_str(), "stage start");
            deps.sink.stage_started(round, stage).await?;

            match action {
                Action::Recon => {
                    stage_recon(&deps, config, &mut state, &mut set, &mut summary).await?;
                }
                Action::Harness => {
                    stage_harness(&deps, config, round, &mut state, &mut set, &mut summary).await?;
                }
                Action::Build => {
                    stage_build(&deps, config, &mut state, &mut set).await?;
                }
                Action::Fuzz => {
                    stage_fuzz(&deps, config, &mut state, &mut set, &mut summary).await?;
                }
                Action::Coverage => {
                    stage_coverage(&deps, config, &mut state, &mut set, &mut summary).await?;
                }
                Action::Triage => {
                    stage_triage(&deps, round, &mut state, &mut set).await?;
                }
                Action::Report => {
                    stage_report(&deps, config, round, &mut state, &mut set, &mut summary).await?;
                }
                Action::Done => {
                    return Err(FuzzForgeError::state("Done 不应进入阶段执行"));
                }
            }

            deps.sink.stage_finished(round, stage).await?;
            tracing::debug!(round = %round, stage = stage.as_str(), "stage finished");
        }

        summary.rounds_completed = summary.rounds_completed.saturating_add(1);
        deps.sink.round_finished(round).await?;
        advance_round(&mut state, &mut set);
    }

    Ok(summary)
}

/// Recon：抽取入口信号。没有候选视为编排失败（避免后续阶段空转）。
async fn stage_recon(
    deps: &Deps<'_>,
    config: &RunConfig,
    state: &mut WorkspaceState,
    set: &mut WorkingSet,
    summary: &mut RunSummary,
) -> Result<(), FuzzForgeError> {
    let request = ReconRequest {
        crate_id: CrateId::new(config.crate_name.clone()),
        workspace: config.workspace.clone(),
        max_candidates: config.max_targets,
    };
    let signals = deps.adapter.extract_signals(&request).await?;
    if signals.candidates.is_empty() {
        return Err(FuzzForgeError::stage(
            Stage::Recon,
            format!("crate {} 没有可用入口（signals.candidates 为空）", config.crate_name),
        ));
    }
    summary.candidates = signals.candidates.len();
    set.signals = Some(signals);
    state.has_signals = true;
    Ok(())
}

/// Harness：委托生成器，再用语言适配器 scaffold 并校验 forbid 契约。
async fn stage_harness(
    deps: &Deps<'_>,
    config: &RunConfig,
    round: RoundId,
    state: &mut WorkspaceState,
    set: &mut WorkingSet,
    summary: &mut RunSummary,
) -> Result<(), FuzzForgeError> {
    let Some(signals) = set.signals.clone() else {
        return Err(FuzzForgeError::stage(Stage::Harness, "缺少 signals，无法生成 harness"));
    };
    // 本轮的 harness 生成请求已被消费（无论后面是否真的新增 target）。
    state.pending_harness = false;

    if set.targets.len() >= config.max_targets {
        // 已达 target 上限：消费掉 gap，进入下一阶段，避免无谓的 LLM 预算。
        set.gaps.clear();
        state.gaps = 0;
        state.has_harnesses = !set.targets.is_empty();
        state.unrun_fuzzers = unrun_count(set);
        return Ok(());
    }

    let context = HarnessContext {
        round,
        flavor: HarnessFlavor::Deep,
        signals,
        gaps: set.gaps.clone(),
        existing_targets: set.targets.clone(),
        max_targets: config.max_targets,
    };
    let proposals = deps.harnesses.propose(&context).await?;
    if proposals.is_empty() {
        if set.targets.is_empty() {
            return Err(FuzzForgeError::stage(
                Stage::Harness,
                "生成器没有产出任何 harness，且当前没有可用 target",
            ));
        }
        set.gaps.clear();
        state.gaps = 0;
        state.unrun_fuzzers = unrun_count(set);
        return Ok(());
    }

    let mut added = 0usize;
    for proposal in proposals {
        if set.targets.contains(&proposal.target) {
            continue;
        }
        let source = deps.adapter.scaffold(&proposal)?;
        if !source.contains(FORBID_ATTR) {
            return Err(FuzzForgeError::stage(
                Stage::Harness,
                format!("harness {} 缺少 {FORBID_ATTR}", proposal.target),
            ));
        }
        set.targets.push(proposal.target.clone());
        set.pending_build.push(proposal.target.clone());
        set.harness_meta.push(HarnessMeta {
            target: proposal.target.clone(),
            flavor: proposal.flavor,
            oracles: proposal.oracles.clone(),
            compiled: false,
        });
        deps.sink
            .harness_ready(round, &proposal.target, &source)
            .await?;
        deps.sink.target_planned(round, &proposal.target).await?;
        added = added.saturating_add(1);
    }

    state.has_signals = true;
    state.has_harnesses = !set.targets.is_empty();
    state.needs_build = !set.pending_build.is_empty();
    state.unrun_fuzzers = unrun_count(set);
    state.gaps = 0;
    set.gaps.clear();
    summary.targets = set.targets.len();

    if added == 0 {
        // 全部 proposal 都已存在：不新增编译，继续走 Fuzz/Coverage。
        tracing::debug!(round = %round, "harness 生成器返回的 target 均已存在");
    }
    Ok(())
}

/// Build：委托 faio-core `build_spec` + 执行器编译，成功后才进入可跑集合。
async fn stage_build(
    deps: &Deps<'_>,
    config: &RunConfig,
    state: &mut WorkspaceState,
    set: &mut WorkingSet,
) -> Result<(), FuzzForgeError> {
    let Some(target) = set.pending_build.first().cloned() else {
        state.needs_build = false;
        return Ok(());
    };
    let fuzz_dir = layout::fuzzer_dir(&config.workdir, target.as_str());
    let context = BuildContext {
        workspace: config.workspace.clone(),
        fuzz_dir,
        target: target.clone(),
        target_dir: config.workdir.join("target"),
    };
    let spec = deps.adapter.build_spec(&context)?;
    let outcome = deps.executor.build(&spec).await?;
    if !outcome.success() {
        return Err(FuzzForgeError::stage(
            Stage::Build,
            format!(
                "target {target} 编译失败（{:?}）: {}",
                outcome.kind,
                outcome.stderr_tail.trim()
            ),
        ));
    }

    set.pending_build.remove(0);
    if let Some(meta) = set
        .harness_meta
        .iter_mut()
        .find(|meta| meta.target == target)
    {
        meta.compiled = true;
    }
    if !set.runnable.contains(&target) {
        set.runnable.push(target);
    }
    state.needs_build = !set.pending_build.is_empty();
    state.unrun_fuzzers = unrun_count(set);
    Ok(())
}

/// Fuzz：挑一个本轮还没跑过的 target 交给执行器。
async fn stage_fuzz(
    deps: &Deps<'_>,
    config: &RunConfig,
    state: &mut WorkspaceState,
    set: &mut WorkingSet,
    summary: &mut RunSummary,
) -> Result<(), FuzzForgeError> {
    let Some(target) = set
        .runnable
        .iter()
        .find(|candidate| !set.fuzzed.contains(candidate))
        .cloned()
    else {
        state.unrun_fuzzers = 0;
        return Ok(());
    };

    let fuzz_dir = layout::fuzzer_dir(&config.workdir, target.as_str());
    // 注意：`fuzz_duration()` 在 `RunManifest` 上；`RunConfig` 只存秒数。
    let duration = std::time::Duration::from_secs(config.fuzz_duration_secs);
    let instance_context = InstanceContext {
        binary: fuzz_dir.join("fuzz_target"),
        corpus: fuzz_dir.join("corpus"),
        artifact_dir: config.workdir.join(layout::CRASHES).join(target.as_str()),
        instance: InstanceId::new("plan"),
        seed: 0,
        duration,
        dictionary: None,
        max_len: None,
    };
    // 让适配器决定二进制/语料路径；执行器只认最终上下文。
    let planned = deps.adapter.instance_spec(&instance_context)?;
    let run_context = FuzzRunContext {
        target: target.clone(),
        binary: PathBuf::from(planned.program),
        corpus: instance_context.corpus,
        artifact_root: config.workdir.join(layout::CRASHES),
        instances: config.instances_per_target,
        duration,
        dictionary: None,
    };
    let report = deps.executor.run(&run_context).await?;

    summary.total_execs = summary.total_execs.saturating_add(report.total_execs);
    summary.crashes = summary.crashes.saturating_add(report.crashes.len());
    set.crashes.extend(report.crashes.iter().cloned());
    set.round_crashes.extend(report.crashes.iter().cloned());
    set.fuzzed.push(target);
    set.fuzz_reports.push(report);
    state.crashes = set.crashes.len();
    state.unrun_fuzzers = unrun_count(set);
    // 新跑出的覆盖数据必须被 Coverage 阶段消费，否则判定表会直接跳到 Report。
    state.unanalyzed_coverage = unanalyzed_count(set);
    Ok(())
}

/// Coverage：委托覆盖率命令、读取原始数据、交给分析器算缺口。
///
/// 骨架假设原始数据是 llvm-cov JSON（项目设计要求 `-format=text` 的 JSON 输出）；
/// 换格式只改这里与适配器的 `coverage_raw_path`。
async fn stage_coverage(
    deps: &Deps<'_>,
    config: &RunConfig,
    state: &mut WorkspaceState,
    set: &mut WorkingSet,
    summary: &mut RunSummary,
) -> Result<(), FuzzForgeError> {
    let Some(target) = set
        .fuzzed
        .iter()
        .find(|candidate| !set.analyzed.contains(candidate))
        .cloned()
    else {
        state.unanalyzed_coverage = 0;
        return Ok(());
    };

    let fuzz_dir = layout::fuzzer_dir(&config.workdir, target.as_str());
    let context = CoverageContext {
        workspace: config.workspace.clone(),
        fuzz_dir: fuzz_dir.clone(),
        target: target.clone(),
        binary: fuzz_dir.join("fuzz_target"),
        profdata: fuzz_dir.join("coverage.profdata"),
    };
    let spec = deps.adapter.coverage_spec(&context)?;
    let outcome = deps.executor.build(&spec).await?;
    if !outcome.success() {
        return Err(FuzzForgeError::stage(
            Stage::Coverage,
            format!(
                "target {target} 覆盖率采集失败（{:?}）: {}",
                outcome.kind,
                outcome.stderr_tail.trim()
            ),
        ));
    }

    let raw_path = deps.adapter.coverage_raw_path(&context);
    let text = std::fs::read_to_string(&raw_path)
        .map_err(|error| FuzzForgeError::io(&raw_path, error))?;
    let snapshot = deps.coverage.ingest(&CoverageRaw {
        kind: RawKind::LlvmCovJson,
        text,
    })?;
    let gaps = deps.coverage.gaps(&snapshot, config.max_targets);

    set.analyzed.push(target);
    set.snapshots.push(snapshot);
    set.gaps_found.extend(gaps.iter().cloned());
    summary.gaps = gaps.len();
    state.unanalyzed_coverage = unanalyzed_count(set);
    state.gaps = gaps.len();
    set.gaps = gaps;
    Ok(())
}

/// Triage：把 crash 交给 sink 记录。最小化/栈归因由集成层实现。
async fn stage_triage(
    deps: &Deps<'_>,
    round: RoundId,
    state: &mut WorkspaceState,
    set: &mut WorkingSet,
) -> Result<(), FuzzForgeError> {
    if !set.crashes.is_empty() {
        deps.sink.crashes_found(round, &set.crashes).await?;
        for crash in &set.crashes {
            tracing::warn!(artifact = %crash.path.display(), "crash pending triage");
        }
        set.crashes.clear();
    }
    state.crashes = 0;
    Ok(())
}

/// Report：把本轮的结构化状态渲染成人可读 markdown，交给 sink 落盘。
///
/// 注意：概览里的轮次用当前 `round`，而不是 `summary.rounds_completed` ——
/// 后者在本函数返回后才自增（历史 bug：报告里会写成 `rounds=0`）。
async fn stage_report(
    deps: &Deps<'_>,
    config: &RunConfig,
    round: RoundId,
    state: &mut WorkspaceState,
    set: &mut WorkingSet,
    summary: &mut RunSummary,
) -> Result<(), FuzzForgeError> {
    let data = build_report_data(deps, config, round, set, summary);
    let markdown = report::render(&data);
    deps.sink.report_written(round, &markdown).await?;
    state.report_written = true;
    Ok(())
}

/// 组装 report 渲染所需的全部结构化数据（不读盘、不 panic）。
fn build_report_data(
    deps: &Deps<'_>,
    config: &RunConfig,
    round: RoundId,
    set: &WorkingSet,
    summary: &RunSummary,
) -> ReportData {
    let mut targets = Vec::with_capacity(set.harness_meta.len());
    for meta in &set.harness_meta {
        let execs = set
            .fuzz_reports
            .iter()
            .rev()
            .find(|report| report.target == meta.target)
            .map(|report| report.total_execs);
        targets.push(TargetReport {
            target: meta.target.clone(),
            flavor: meta.flavor,
            oracles: meta.oracles.clone(),
            compiled: meta.compiled,
            execs,
        });
    }

    let coverage = set
        .snapshots
        .iter()
        .fold(CoverageTotals::default(), |mut totals, snapshot| {
            totals.functions_hit = totals.functions_hit.saturating_add(snapshot.functions_hit);
            totals.functions_total = totals
                .functions_total
                .saturating_add(snapshot.functions_total);
            totals
        });

    let duplication = set
        .fuzz_reports
        .iter()
        .map(|report| (report.target.clone(), report.duplication()))
        .max_by(|left, right| left.1.total_cmp(&right.1))
        .map(|(target, ratio)| DuplicationNote { target, ratio });

    let round_dir = config
        .workdir
        .join("crates")
        .join(&config.crate_name)
        .join(round.dir_name());
    let mut reproduction = vec![ReproGroup {
        title: "轮次目录".to_string(),
        entries: vec![ReproEntry {
            label: "round 目录".to_string(),
            exists: round_dir.exists(),
            path: round_dir,
        }],
    }];

    for meta in &set.harness_meta {
        let fuzz_dir = layout::fuzzer_dir(&config.workdir, meta.target.as_str());
        let harness_path = config
            .workdir
            .join(layout::HARNESSES)
            .join(format!("{}.rs", meta.target));
        let corpus = fuzz_dir.join("corpus");
        let profdata = fuzz_dir.join("coverage.profdata");
        let coverage_context = CoverageContext {
            workspace: config.workspace.clone(),
            fuzz_dir: fuzz_dir.clone(),
            target: meta.target.clone(),
            binary: fuzz_dir.join("fuzz_target"),
            profdata: profdata.clone(),
        };
        let raw = deps.adapter.coverage_raw_path(&coverage_context);
        let crash_dir = config
            .workdir
            .join(layout::CRASHES)
            .join(meta.target.as_str());
        let entries = vec![
            ReproEntry {
                label: "harness 源码".to_string(),
                exists: harness_path.exists(),
                path: harness_path,
            },
            ReproEntry {
                label: "corpus".to_string(),
                exists: corpus.exists(),
                path: corpus,
            },
            ReproEntry {
                label: "profdata".to_string(),
                exists: profdata.exists(),
                path: profdata,
            },
            ReproEntry {
                label: "cov.json".to_string(),
                exists: raw.exists(),
                path: raw,
            },
            ReproEntry {
                label: "crash 产物".to_string(),
                exists: crash_dir.exists(),
                path: crash_dir,
            },
        ];
        reproduction.push(ReproGroup {
            title: format!("target `{}`", meta.target),
            entries,
        });
    }

    ReportData {
        crate_name: config.crate_name.clone(),
        round,
        targets,
        candidates: summary.candidates,
        total_execs: summary.total_execs,
        crashes: set.round_crashes.clone(),
        coverage,
        gaps: set.gaps_found.clone(),
        reproduction,
        duplication,
    }
}

/// 轮次推进：保留 signals/harness，重置本轮的一次性进度。
fn advance_round(state: &mut WorkspaceState, set: &mut WorkingSet) {
    state.needs_build = !set.pending_build.is_empty();
    // 不要沿用上一轮的 runnable：新一轮按"生成变体 → 编译 → fuzz"重新开始，
    // unrun_fuzzers 由 Harness/Build 阶段自己填。否则第二轮会先跑旧 target，
    // 新计划的 target 轮不到 Build（历史 bug：两轮只 build 一次）。
    state.unrun_fuzzers = 0;
    // 第 2 轮起生成器按 round > 1 产出变体 harness；首轮由 `!has_harnesses` 触发。
    state.pending_harness = true;
    state.unanalyzed_coverage = 0;
    state.gaps = 0;
    state.crashes = 0;
    state.report_written = false;
    set.fuzzed.clear();
    set.analyzed.clear();
    set.crashes.clear();
    set.gaps.clear();
    set.round_crashes.clear();
    set.fuzz_reports.clear();
    set.snapshots.clear();
    set.gaps_found.clear();
}

/// 本轮尚未跑过的 target 数。
fn unrun_count(set: &WorkingSet) -> usize {
    set.runnable
        .iter()
        .filter(|target| !set.fuzzed.contains(target))
        .count()
}

/// 已跑但尚未分析覆盖率的 target 数。
fn unanalyzed_count(set: &WorkingSet) -> usize {
    set.fuzzed
        .iter()
        .filter(|target| !set.analyzed.contains(target))
        .count()
}

#[cfg(test)]
mod tests {
    use super::*;
    use faio_core::{
        Candidate, CoverageSnapshot, InstanceContext, LlmConfig, Limits, ProcessKind, SignalKind,
    };
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    struct FakeAdapter {
        raw: PathBuf,
    }

    impl LanguageAdapter for FakeAdapter {
        fn id(&self) -> &'static str {
            "fake"
        }
        fn detect(&self, _workspace: &Path) -> bool {
            true
        }
        async fn extract_signals(
            &self,
            req: &ReconRequest,
        ) -> Result<Signals, FuzzForgeError> {
            Ok(Signals {
                crate_id: req.crate_id.clone(),
                candidates: vec![Candidate {
                    id: "candidate-0".to_string(),
                    public_path: "demo::Thing::new".to_string(),
                    score: 1.0,
                    signals: vec![SignalKind::PlainParser],
                    safety_doc: None,
                    unsafe_blocks: 0,
                    file: None,
                    line: None,
                }],
                unsafe_density: 0.0,
                crate_age_days: None,
                has_existing_fuzz_dir: false,
            })
        }
        fn scaffold(&self, proposal: &HarnessProposal) -> Result<String, FuzzForgeError> {
            Ok(format!("{FORBID_ATTR}\n{}", proposal.source))
        }
        fn build_spec(&self, ctx: &BuildContext) -> Result<CommandSpec, FuzzForgeError> {
            Ok(CommandSpec::new("true", ctx.fuzz_dir.clone()))
        }
        fn instance_spec(&self, ctx: &InstanceContext) -> Result<CommandSpec, FuzzForgeError> {
            Ok(CommandSpec::new(
                ctx.binary.to_string_lossy().into_owned(),
                ctx.corpus.clone(),
            ))
        }
        fn parse_stats(&self, _log: &str) -> Option<FuzzStats> {
            None
        }
        fn coverage_spec(&self, ctx: &CoverageContext) -> Result<CommandSpec, FuzzForgeError> {
            Ok(CommandSpec::new("true", ctx.fuzz_dir.clone()))
        }
        fn coverage_raw_path(&self, _ctx: &CoverageContext) -> PathBuf {
            self.raw.clone()
        }
    }

    struct FakeHarness {
        calls: AtomicUsize,
        fail: bool,
    }

    impl HarnessGenerator for FakeHarness {
        async fn propose(
            &self,
            ctx: &HarnessContext,
        ) -> Result<Vec<HarnessProposal>, FuzzForgeError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            if self.fail {
                return Err(FuzzForgeError::stage(Stage::Harness, "fake generator failure"));
            }
            Ok(vec![HarnessProposal {
                target: TargetId::new(format!("t{}-0", ctx.round.0)),
                flavor: ctx.flavor,
                source: "pub fn run(_data: &[u8]) -> usize { 1 }".to_string(),
                oracles: vec![],
                rationale: "fake".to_string(),
            }])
        }
    }

    struct FakeCoverage;

    impl CoverageAnalyzer for FakeCoverage {
        fn ingest(&self, _raw: &CoverageRaw) -> Result<CoverageSnapshot, FuzzForgeError> {
            Ok(CoverageSnapshot {
                functions_total: 10,
                functions_hit: 7,
                functions: Vec::new(),
                taken_at: None,
            })
        }
        fn gaps(&self, _snapshot: &CoverageSnapshot, _limit: usize) -> Vec<faio_core::Gap> {
            Vec::new()
        }
    }

    #[derive(Default)]
    struct FakeExecutor {
        build_calls: AtomicUsize,
        run_calls: AtomicUsize,
    }

    impl FuzzExecutor for FakeExecutor {
        async fn build(&self, _spec: &CommandSpec) -> Result<ProcessOutcome, FuzzForgeError> {
            self.build_calls.fetch_add(1, Ordering::SeqCst);
            Ok(ProcessOutcome {
                kind: ProcessKind::Exited(0),
                duration: Duration::ZERO,
                stderr_tail: String::new(),
                log_stats: None,
            })
        }
        async fn run(&self, ctx: &FuzzRunContext) -> Result<FuzzRunReport, FuzzForgeError> {
            self.run_calls.fetch_add(1, Ordering::SeqCst);
            Ok(FuzzRunReport {
                target: ctx.target.clone(),
                instances: Vec::new(),
                total_execs: 100,
                total_exec_per_sec: 10,
                total_new_units: 5,
                union_new_units: 5,
                crashes: Vec::new(),
                timeouts: 0,
            })
        }
    }

    #[derive(Default)]
    struct FakeSink {
        started: AtomicUsize,
        finished: AtomicUsize,
        rounds: AtomicUsize,
        reports: AtomicUsize,
        report_texts: std::sync::Mutex<Vec<String>>,
        first_started_round: std::sync::Mutex<Option<RoundId>>,
    }

    #[async_trait]
    impl ProgressSink for FakeSink {
        async fn stage_started(
            &self,
            round: RoundId,
            _stage: Stage,
        ) -> Result<(), FuzzForgeError> {
            self.started.fetch_add(1, Ordering::SeqCst);
            if let Ok(mut first) = self.first_started_round.lock() {
                if first.is_none() {
                    *first = Some(round);
                }
            }
            Ok(())
        }
        async fn stage_finished(
            &self,
            _round: RoundId,
            _stage: Stage,
        ) -> Result<(), FuzzForgeError> {
            self.finished.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
        async fn round_finished(&self, _round: RoundId) -> Result<(), FuzzForgeError> {
            self.rounds.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
        async fn target_planned(
            &self,
            _round: RoundId,
            _target: &TargetId,
        ) -> Result<(), FuzzForgeError> {
            Ok(())
        }
        async fn crashes_found(
            &self,
            _round: RoundId,
            _crashes: &[CrashArtifact],
        ) -> Result<(), FuzzForgeError> {
            Ok(())
        }
        async fn report_written(
            &self,
            _round: RoundId,
            summary: &str,
        ) -> Result<(), FuzzForgeError> {
            self.reports.fetch_add(1, Ordering::SeqCst);
            if let Ok(mut texts) = self.report_texts.lock() {
                texts.push(summary.to_string());
            }
            Ok(())
        }
    }

    fn temp_dir(tag: &str) -> Result<PathBuf, String> {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|duration| duration.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "faio-agents-{tag}-{}-{nanos}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).map_err(|error| format!("create temp dir: {error}"))?;
        Ok(dir)
    }

    fn test_config(dir: &Path, rounds: u32) -> RunConfig {
        RunConfig {
            crate_name: "demo".to_string(),
            workspace: dir.to_path_buf(),
            workdir: dir.to_path_buf(),
            rounds,
            start_round: RoundId::first(),
            fuzz_duration_secs: 1,
            instances_per_target: 1,
            max_targets: 3,
            limits: Limits::default(),
            llm: LlmConfig::default(),
        }
    }

    async fn drive_with(
        dir: &Path,
        rounds: u32,
        harness_fails: bool,
    ) -> (
        Result<RunSummary, FuzzForgeError>,
        FakeExecutor,
        FakeHarness,
        FakeSink,
    ) {
        let raw = dir.join("raw.json");
        let _ = std::fs::write(&raw, "{}");
        let adapter = FakeAdapter { raw };
        let harness = FakeHarness {
            calls: AtomicUsize::new(0),
            fail: harness_fails,
        };
        let coverage = FakeCoverage;
        let executor = FakeExecutor::default();
        let sink = FakeSink::default();
        let config = test_config(dir, rounds);
        let deps = Deps {
            adapter: &adapter,
            harnesses: &harness,
            coverage: &coverage,
            executor: &executor,
            sink: &sink,
        };
        let result = drive(WorkspaceState::blank(), deps, &config).await;
        (result, executor, harness, sink)
    }

    #[tokio::test]
    async fn report_markdown_is_structured_and_uses_current_round() -> Result<(), String> {
        let dir = temp_dir("report-md")?;
        let (result, _executor, _harness, sink) = drive_with(&dir, 1, false).await;
        let _summary = result.map_err(|error| error.to_string())?;

        let texts = match sink.report_texts.lock() {
            Ok(texts) => texts.clone(),
            Err(poisoned) => poisoned.into_inner().clone(),
        };
        assert_eq!(texts.len(), 1, "每轮应只写一份 report");
        let markdown = texts
            .first()
            .ok_or_else(|| "sink 没有收到 report".to_string())?;

        for heading in [
            "## 概览",
            "## Targets",
            "## 覆盖率",
            "## Top gaps",
            "## Crash",
            "## 复现",
            "## 实例配额建议",
        ] {
            assert!(
                markdown.contains(heading),
                "缺少小节 {heading}，report=\n{markdown}"
            );
        }
        // 回归 rounds=0：概览必须用当前轮次 0001。
        assert!(
            markdown.contains("| 轮次 | 0001 |"),
            "report=\n{markdown}"
        );
        assert!(
            markdown.contains("本轮未发现崩溃"),
            "report=\n{markdown}"
        );
        // 复现路径来自 canonical 布局。
        assert!(markdown.contains("harness 源码"), "report=\n{markdown}");
        assert!(markdown.contains("fuzzers"), "report=\n{markdown}");

        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[tokio::test]
    async fn drive_reaches_done_and_touches_every_stage() -> Result<(), String> {
        let dir = temp_dir("done")?;
        let (result, executor, harness, sink) = drive_with(&dir, 1, false).await;
        let summary = result.map_err(|error| error.to_string())?;

        assert_eq!(summary.rounds_completed, 1);
        assert_eq!(summary.actions.first(), Some(&Action::Recon));
        assert_eq!(summary.actions.last(), Some(&Action::Done));
        for expected in [
            Action::Recon,
            Action::Harness,
            Action::Build,
            Action::Fuzz,
            Action::Coverage,
            Action::Report,
        ] {
            assert!(
                summary.actions.contains(&expected),
                "missing action {:?} in {:?}",
                expected,
                summary.actions
            );
        }
        assert_eq!(harness.calls.load(Ordering::SeqCst), 1);
        assert!(executor.build_calls.load(Ordering::SeqCst) >= 2);
        assert_eq!(executor.run_calls.load(Ordering::SeqCst), 1);
        assert_eq!(sink.started.load(Ordering::SeqCst), 6);
        assert_eq!(sink.finished.load(Ordering::SeqCst), 6);
        assert_eq!(sink.rounds.load(Ordering::SeqCst), 1);
        assert_eq!(sink.reports.load(Ordering::SeqCst), 1);
        assert_eq!(summary.targets, 1);
        assert_eq!(summary.total_execs, 100);

        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[tokio::test]
    async fn harness_error_propagates_with_stage() -> Result<(), String> {
        let dir = temp_dir("harness-error")?;
        let (result, _executor, _harness, _sink) = drive_with(&dir, 1, true).await;
        let error = match result {
            Ok(summary) => {
                return Err(format!("expected harness error, got {summary:?}"));
            }
            Err(error) => error,
        };
        match error {
            FuzzForgeError::Stage { stage, .. } => assert_eq!(stage, Stage::Harness),
            other => return Err(format!("unexpected error variant: {other:?}")),
        }
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[tokio::test]
    async fn second_round_builds_variant_before_fuzzing() -> Result<(), String> {
        let dir = temp_dir("two-rounds")?;
        let (result, executor, harness, sink) = drive_with(&dir, 2, false).await;
        let summary = result.map_err(|error| error.to_string())?;

        assert_eq!(summary.rounds_completed, 2);
        assert_eq!(
            harness.calls.load(Ordering::SeqCst),
            2,
            "第二轮必须重新生成变体 harness"
        );
        assert_eq!(
            executor.run_calls.load(Ordering::SeqCst),
            3,
            "第一轮 1 个 target + 第二轮旧 target + 新变体"
        );
        assert_eq!(sink.rounds.load(Ordering::SeqCst), 2);
        assert_eq!(summary.total_execs, 300);

        let second_round_start = summary
            .actions
            .iter()
            .position(|action| *action == Action::Done)
            .map(|index| index.saturating_add(1))
            .unwrap_or(0);
        let second_round = summary
            .actions
            .get(second_round_start..)
            .unwrap_or(&[]);
        assert!(!second_round.contains(&Action::Recon), "第二轮不应重跑 Recon");
        let first_harness = second_round
            .iter()
            .position(|action| *action == Action::Harness)
            .ok_or_else(|| "第二轮应先派 Harness".to_string())?;
        let first_build = second_round
            .iter()
            .position(|action| *action == Action::Build)
            .ok_or_else(|| "第二轮必须编译新变体".to_string())?;
        let first_fuzz = second_round
            .iter()
            .position(|action| *action == Action::Fuzz)
            .ok_or_else(|| "第二轮必须 fuzz".to_string())?;
        // 回归断言：Build 必须出现在 Fuzz 之前（历史 bug：build×1 + 空语料）。
        assert!(
            first_harness < first_build,
            "第二轮顺序应为 Harness→Build，实际: {second_round:?}"
        );
        assert!(
            first_build < first_fuzz,
            "第二轮 Build 必须先于 Fuzz，实际: {second_round:?}"
        );

        // 第二轮报告应包含 base + 变体两个 target。
        let texts = match sink.report_texts.lock() {
            Ok(texts) => texts.clone(),
            Err(poisoned) => poisoned.into_inner().clone(),
        };
        assert_eq!(texts.len(), 2);
        let second_report = texts
            .get(1)
            .ok_or_else(|| "缺少第二轮报告".to_string())?;
        assert!(
            second_report.contains("| target 数 | 2 |"),
            "第二轮报告应有 2 个 target: {second_report}"
        );

        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[tokio::test]
    async fn round_boundary_starts_with_harness_not_old_fuzzer() -> Result<(), String> {
        // 显式模拟失败场景：第一轮结束（runnable 有 1 个、fuzzed 清空），
        // 第二轮 Harness 产出新 target；断言 Build 在 Fuzz 之前。
        let dir = temp_dir("round-boundary")?;
        let (result, executor, harness, _sink) = drive_with(&dir, 2, false).await;
        let summary = result.map_err(|error| error.to_string())?;
        assert_eq!(harness.calls.load(Ordering::SeqCst), 2);
        assert!(
            executor.build_calls.load(Ordering::SeqCst) >= 4,
            "两轮必须都发生编译"
        );

        let second_round_start = summary
            .actions
            .iter()
            .position(|action| *action == Action::Done)
            .map(|index| index.saturating_add(1))
            .unwrap_or(0);
        let second_round = summary
            .actions
            .get(second_round_start..)
            .unwrap_or(&[]);
        assert_eq!(
            second_round.first(),
            Some(&Action::Harness),
            "第二轮第一步必须是 Harness（变体生成），实际: {second_round:?}"
        );
        let build_index = second_round
            .iter()
            .position(|action| *action == Action::Build)
            .ok_or_else(|| "第二轮没有 Build".to_string())?;
        let fuzz_index = second_round
            .iter()
            .position(|action| *action == Action::Fuzz)
            .ok_or_else(|| "第二轮没有 Fuzz".to_string())?;
        assert!(
            build_index < fuzz_index,
            "第二轮 Build 必须先于 Fuzz，实际: {second_round:?}"
        );

        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[tokio::test]
    async fn start_round_controls_first_round_and_report() -> Result<(), String> {
        let dir = temp_dir("start-round")?;
        let raw = dir.join("raw.json");
        let _ = std::fs::write(&raw, "{}");
        let adapter = FakeAdapter { raw };
        let harness = FakeHarness {
            calls: AtomicUsize::new(0),
            fail: false,
        };
        let coverage = FakeCoverage;
        let executor = FakeExecutor::default();
        let sink = FakeSink::default();
        let mut config = test_config(&dir, 1);
        config.start_round = RoundId(3);
        let deps = Deps {
            adapter: &adapter,
            harnesses: &harness,
            coverage: &coverage,
            executor: &executor,
            sink: &sink,
        };
        let summary = drive(WorkspaceState::blank(), deps, &config)
            .await
            .map_err(|error| error.to_string())?;
        assert_eq!(summary.rounds_completed, 1);

        let first = match sink.first_started_round.lock() {
            Ok(guard) => *guard,
            Err(poisoned) => *poisoned.into_inner(),
        };
        assert_eq!(first, Some(RoundId(3)), "drive 必须从 start_round 开始");

        let texts = match sink.report_texts.lock() {
            Ok(texts) => texts.clone(),
            Err(poisoned) => poisoned.into_inner().clone(),
        };
        let markdown = texts
            .first()
            .ok_or_else(|| "sink 没有收到 report".to_string())?;
        assert!(
            markdown.contains("round 0003"),
            "报告轮次应为 0003，实际:\n{markdown}"
        );

        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[tokio::test]
    async fn invalid_config_is_rejected_before_any_stage() -> Result<(), String> {
        let dir = temp_dir("invalid")?;
        let raw = dir.join("raw.json");
        let _ = std::fs::write(&raw, "{}");
        let adapter = FakeAdapter { raw };
        let harness = FakeHarness {
            calls: AtomicUsize::new(0),
            fail: false,
        };
        let coverage = FakeCoverage;
        let executor = FakeExecutor::default();
        let sink = FakeSink::default();
        let mut config = test_config(&dir, 0);
        config.rounds = 0;
        let deps = Deps {
            adapter: &adapter,
            harnesses: &harness,
            coverage: &coverage,
            executor: &executor,
            sink: &sink,
        };
        let result = drive(WorkspaceState::blank(), deps, &config).await;
        assert!(matches!(result, Err(FuzzForgeError::Config(_))));
        assert_eq!(sink.started.load(Ordering::SeqCst), 0);
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }
}
