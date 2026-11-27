//! 编译池 / fuzz 池：[`faio_core::FuzzExecutor`] 的唯一实现。
//!
//! # 资源模型
//!
//! * 编译与 fuzz 各一个 [`tokio::sync::Semaphore`]，容量来自 [`faio_core::Limits`]
//!   （默认 `compile=8`、`fuzz=16`）；
//! * 许可用 [`tokio::sync::OwnedSemaphorePermit`] 持有 —— 纯 RAII，正常返回、
//!   `?` 提前返回、panic 展开都会释放，不存在泄漏；
//! * 可用 fuzz 许可不足时，超出的实例在自己的任务里排队等待，不占进程、不占内存。
//!
//! # 多实例模型
//!
//! `ctx.instances` 个 libFuzzer 进程**共享同一个 corpus 目录**（每个实例 `-reload=1`，
//! 能读到别人新增的 unit），但每个实例有：
//!
//! * 独立的 artifact 目录：`<artifact_root>/instance-NN/`；
//! * 独立的 stdout / stderr 日志：`<artifact_root>/logs/instance-NN.{stdout,stderr}.log`；
//! * 不同的 `-seed`（由实例序号确定性派生，方便复现）。
//!
//! 每个实例的命令由 [`faio_core::LanguageAdapter::instance_spec`] 产出；本层在其基础上
//! **强制补齐**四个 flag（`-reload=1` / `-seed=<不同值>` / `-artifact_prefix=<自己目录>/` /
//! `-max_total_time=<duration>`），避免适配器漏传。
//!
//! # 日志解析兜底
//!
//! [`faio_core::LanguageAdapter::parse_stats`] 返回 `None` 时，本层**绝不 panic**：
//! 该实例记 `execs=0`，观察值置为 [`faio_core::TargetObservation::Infra`]；如果
//! artifact 目录里已经有东西，则优先保留可能是真 finding 的
//! [`faio_core::TargetObservation::Crashed`]（宁可多报一条，不丢 crash）。

use crate::corpus::{self, InstanceArtifacts};
use crate::process::run_command;
use crate::tail::read_tail;
use faio_core::{
    CommandSpec, CrashArtifact, FuzzForgeError, FuzzExecutor, FuzzRunContext, FuzzRunReport,
    FuzzStats, InstanceContext, InstanceId, InstanceReport, LanguageAdapter, Limits, ProcessKind,
    ProcessOutcome, TargetObservation,
};
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::task::JoinSet;

/// 单实例日志尾部读取上限（8 MiB）。
///
/// libFuzzer 的 `stat::` 行持续输出、最终统计在文件末尾，读尾部既能拿到统计又不会
/// 因日志过大吃内存。
pub const LOG_TAIL_LIMIT: usize = 8 * 1024 * 1024;

/// 适配器给出的单实例超时至少要比 `-max_total_time` 多这么多，避免在 libFuzzer
/// 正常退出前就被我们砍掉。
pub const MIN_TIMEOUT_MARGIN: Duration = Duration::from_secs(1);

/// 编译 / fuzz 执行器。
///
/// 泛型参数 `A` 是为了持有具体的 [`LanguageAdapter`]（该 trait 有 RPITIT 方法，
/// 不能直接 `dyn`）。同一个 executor 实例内部的信号量是共享的，所以**一个进程里
/// 应该只建一个 executor**（或者用同一个 `Arc<ProcessExecutor>`）。
pub struct ProcessExecutor<A: LanguageAdapter> {
    adapter: Arc<A>,
    limits: Limits,
    compile_semaphore: Arc<Semaphore>,
    fuzz_semaphore: Arc<Semaphore>,
}

impl<A: LanguageAdapter> ProcessExecutor<A> {
    /// 用默认 [`Limits`] 构造（编译并发 8、fuzz 并发 16）。
    pub fn new(adapter: Arc<A>) -> Self {
        Self::with_limits(adapter, Limits::default())
    }

    /// 用指定上限构造。`0` 会被夹到 `1`，避免信号量永远拿不到许可。
    pub fn with_limits(adapter: Arc<A>, limits: Limits) -> Self {
        let compile = limits.compile_concurrency.max(1);
        let fuzz = limits.fuzz_concurrency.max(1);
        Self {
            adapter,
            limits,
            compile_semaphore: Arc::new(Semaphore::new(compile)),
            fuzz_semaphore: Arc::new(Semaphore::new(fuzz)),
        }
    }

    /// 当前生效的资源上限。
    pub fn limits(&self) -> &Limits {
        &self.limits
    }

    /// 底层适配器（便于调用方复用同一个实例）。
    pub fn adapter(&self) -> &Arc<A> {
        &self.adapter
    }
}

impl<A: LanguageAdapter + 'static> FuzzExecutor for ProcessExecutor<A> {
    async fn build(&self, spec: &CommandSpec) -> Result<ProcessOutcome, FuzzForgeError> {
        // 编译许可：RAII，作用域结束（含 panic 展开）自动释放。
        let _permit = acquire_permit(&self.compile_semaphore, "compile").await?;
        let log = TempLog::new("build")?;
        // stdout 丢弃，stderr 落临时文件：run_command 会回读尾部 64 KiB。
        run_command(spec, None, Some(log.path())).await
    }

    async fn run(&self, ctx: &FuzzRunContext) -> Result<FuzzRunReport, FuzzForgeError> {
        if ctx.instances == 0 {
            return Err(FuzzForgeError::config(
                "FuzzRunContext.instances 必须 >= 1（否则这轮 fuzz 没有意义）",
            ));
        }
        create_dir(&ctx.corpus)?;
        create_dir(&ctx.artifact_root)?;

        // 跑之前的 corpus 快照：用于算 union_new_units（真实去重新增）。
        let before = {
            let corpus_dir = ctx.corpus.clone();
            tokio::task::spawn_blocking(move || corpus::corpus_hashes(&corpus_dir))
                .await
                .map_err(join_error)??
        };

        let mut tasks = JoinSet::new();
        for index in 0..ctx.instances {
            let run_ctx = ctx.clone();
            let adapter = Arc::clone(&self.adapter);
            let semaphore = Arc::clone(&self.fuzz_semaphore);
            tasks.spawn(async move { run_instance(adapter, semaphore, run_ctx, index).await });
        }

        // **单实例失败不能带走其它实例**（2026-11-22 审计 P0-2 同型）：
        // 原来 `joined.map_err(join_error)?` 一出错就 return，JoinSet drop 时
        // 其余实例被 abort，已完成的测量结果一起丢。
        let mut outcomes = Vec::with_capacity(ctx.instances as usize);
        let mut errors: Vec<String> = Vec::new();
        while let Some(joined) = tasks.join_next().await {
            match joined {
                Ok(outcome) => outcomes.push(outcome),
                Err(e) => errors.push(join_error(e).to_string()),
            }
        }
        if !errors.is_empty() {
            tracing::warn!(
                failed = errors.len(),
                ok = outcomes.len(),
                first = %errors[0],
                "部分实例失败：保留其它实例的结果"
            );
        }
        if outcomes.is_empty() && !errors.is_empty() {
            return Err(FuzzForgeError::Process(format!(
                "全部 {} 个实例都失败：{}",
                errors.len(),
                errors.join(" | ")
            )));
        }
        outcomes.sort_by(|a, b| a.report.id.as_str().cmp(b.report.id.as_str()));

        let after = {
            let corpus_dir = ctx.corpus.clone();
            tokio::task::spawn_blocking(move || corpus::corpus_hashes(&corpus_dir))
                .await
                .map_err(join_error)??
        };
        let union_new_units = corpus::new_hashes_since(&before, &after);

        let mut report = FuzzRunReport {
            target: ctx.target.clone(),
            instances: Vec::with_capacity(outcomes.len()),
            total_execs: 0,
            total_exec_per_sec: 0,
            total_new_units: 0,
            union_new_units,
            crashes: Vec::new(),
            timeouts: 0,
        };

        for outcome in outcomes {
            report.total_execs = report.total_execs.saturating_add(outcome.report.execs);
            report.total_exec_per_sec = report
                .total_exec_per_sec
                .saturating_add(outcome.report.exec_per_sec);
            report.total_new_units = report
                .total_new_units
                .saturating_add(outcome.report.new_units);
            report.timeouts = report.timeouts.saturating_add(outcome.stats_timeouts);
            // timeout-* artifact 单独计数（OOM 不计入超时，也不进 crashes）。
            report.timeouts = report.timeouts.saturating_add(outcome.artifact_timeouts);
            if outcome.hard_timeout {
                report.timeouts = report.timeouts.saturating_add(1);
            }
            report.crashes.extend(outcome.crashes);
            report.instances.push(outcome.report);
        }

        Ok(report)
    }
}

/// 单个实例的产出（`InstanceReport` + 不进入报告的辅助信息）。
struct InstanceOutcome {
    report: InstanceReport,
    /// 只有 `crash-*` / `leak-*`；`oom-*` / `timeout-*` 不在这里。
    crashes: Vec<CrashArtifact>,
    /// libFuzzer 自己统计到的 target 超时数。
    stats_timeouts: u32,
    /// artifact 目录里 `timeout-*` 的个数。
    artifact_timeouts: u32,
    /// 是不是被我们的硬超时砍掉的。
    hard_timeout: bool,
}

impl InstanceOutcome {
    fn infra(id: InstanceId, reason: String) -> Self {
        Self {
            report: InstanceReport {
                id,
                observation: TargetObservation::Infra { reason },
                execs: 0,
                exec_per_sec: 0,
                peak_rss_kb: 0,
                new_units: 0,
            },
            crashes: Vec::new(),
            stats_timeouts: 0,
            artifact_timeouts: 0,
            hard_timeout: false,
        }
    }
}

/// 跑一个 libFuzzer 实例。
async fn run_instance<A: LanguageAdapter>(
    adapter: Arc<A>,
    semaphore: Arc<Semaphore>,
    ctx: FuzzRunContext,
    index: u16,
) -> InstanceOutcome {
    let id = InstanceId::new(format!("{}-{index:02}", ctx.target));
    let artifact_dir = ctx.artifact_root.join(format!("instance-{index:02}"));
    let log_dir = ctx.artifact_root.join("logs");
    let stdout_path = log_dir.join(format!("instance-{index:02}.stdout.log"));
    let stderr_path = log_dir.join(format!("instance-{index:02}.stderr.log"));

    for dir in [&artifact_dir, &log_dir] {
        if let Err(error) = std::fs::create_dir_all(dir) {
            return InstanceOutcome::infra(
                id,
                format!("创建实例目录 {} 失败: {error}", dir.display()),
            );
        }
    }

    // 日志一律重建：同一 artifact_root 被重试复用时，不能让上一轮的日志混进解析。
    for path in [&stdout_path, &stderr_path] {
        if let Err(error) = std::fs::File::create(path) {
            return InstanceOutcome::infra(
                id,
                format!("创建实例日志 {} 失败: {error}", path.display()),
            );
        }
    }

    // 记录跑之前就存在的 artifact：重试复用时只报告本轮新产生的。
    let pre_existing: HashSet<PathBuf> = match corpus::collect_artifacts(&artifact_dir, &id) {
        Ok(artifacts) => artifacts.all_paths().map(Path::to_path_buf).collect(),
        Err(error) => {
            tracing::warn!(instance = %id, %error, "扫描初始 artifact_dir 失败，按空处理");
            HashSet::new()
        }
    };

    // fuzz 并发许可：RAII，drop（含 panic 展开）即释放。
    let _permit = match acquire_permit(&semaphore, "fuzz").await {
        Ok(permit) => permit,
        Err(error) => return InstanceOutcome::infra(id, error.to_string()),
    };

    let instance_ctx = InstanceContext {
        binary: ctx.binary.clone(),
        corpus: ctx.corpus.clone(),
        artifact_dir: artifact_dir.clone(),
        instance: id.clone(),
        seed: instance_seed(index),
        duration: ctx.duration,
        dictionary: ctx.dictionary.clone(),
        max_len: None,
    };

    let mut spec = match adapter.instance_spec(&instance_ctx) {
        Ok(spec) => spec,
        Err(error) => {
            return InstanceOutcome::infra(id, format!("instance_spec 失败: {error}"));
        }
    };
    apply_instance_flags(&mut spec, &instance_ctx);
    enforce_min_timeout(&mut spec, &ctx);

    // 共享内存镜像：给本实例一个槽位，崩溃前输入就落在里面。
    // 初始化失败一律静默降级（可选机制不能把 fuzz 搞挂）。
    let mirror_slot = crate::mirror::slot_path(&artifact_dir, &format!("{id}"));
    let mirror_on = crate::mirror::init_slot(
        &mirror_slot,
        crate::mirror::DEFAULT_RING,
        crate::mirror::DEFAULT_MAXLEN,
    )
    .is_ok();
    if mirror_on {
        spec.env.retain(|(k, _)| k != "FFZ_SLOT");
        spec.env.push((
            "FFZ_SLOT".to_string(),
            mirror_slot.display().to_string(),
        ));
    }

    let outcome = match run_command(&spec, Some(&stdout_path), Some(&stderr_path)).await {
        Ok(outcome) => outcome,
        Err(error) => {
            return InstanceOutcome::infra(id, format!("执行 fuzz 实例失败: {error}"));
        }
    };

    // 异常退出后读镜像：把最后几个候选输入落成 artifact（确认重放在上层做）。
    let crashed_exit = !matches!(outcome.kind, faio_core::outcome::ProcessKind::Exited(0));
    if mirror_on && crashed_exit {
        let recs = crate::mirror::read_records(&mirror_slot);
        for (n, rec) in recs.iter().take(3).enumerate() {
            let path = artifact_dir.join(format!("mirror-{:06}-{n}", rec.seq));
            let _ = std::fs::write(&path, &rec.bytes);
        }
        if !recs.is_empty() {
            tracing::warn!(
                instance = %id,
                recovered = recs.len(),
                "崩溃后从共享内存镜像恢复了候选输入"
            );
        }
    }

    // artifact 扫描失败只降级，不让整轮失败；只保留本轮新产生的文件。
    // 扫描结果按前缀分类：只有 crash-* / leak-* 会进 crashes，
    // oom-* 决定观察值 Oom、timeout-* 计入 report.timeouts。
    let artifacts = match corpus::collect_artifacts(&artifact_dir, &id) {
        Ok(mut artifacts) => {
            artifacts.retain_not_in(&pre_existing);
            artifacts
        }
        Err(error) => {
            tracing::warn!(instance = %id, %error, "扫描 artifact_dir 失败，按空处理");
            InstanceArtifacts::default()
        }
    };

    // 日志读失败按空日志处理 → parse_stats 会返回 None → Infra 兜底。
    let log_text = match read_tail(&stderr_path, LOG_TAIL_LIMIT) {
        Ok(text) => text,
        Err(error) => {
            tracing::warn!(instance = %id, %error, "读取实例 stderr 日志失败，按空日志处理");
            String::new()
        }
    };

    let stats = adapter.parse_stats(&log_text);
    let hard_timeout = outcome.timed_out();

    // 观察值分类顺序：Oom > Crashed > TimedOut > Completed/Infra。
    // libFuzzer 每次运行通常只落一个 artifact，混合目录按"资源类优先"归类，
    // 但 crash/leak 文件仍然会进入 report.crashes，不会被吞掉。
    let observation = classify_observation(&outcome, &artifacts, stats.as_ref());
    if matches!(observation, TargetObservation::Infra { .. }) {
        tracing::warn!(instance = %id, "实例被标记为 Infra（日志解析失败或 fuzzer 非正常退出）");
    }
    let effective_stats = stats.unwrap_or_default();

    let report = InstanceReport {
        id: id.clone(),
        observation,
        execs: effective_stats.execs,
        exec_per_sec: effective_stats.exec_per_sec,
        peak_rss_kb: effective_stats.peak_rss_kb,
        new_units: effective_stats.new_units,
    };

    // timeout-* 单独计数，不能混进 crashes。
    let artifact_timeouts = artifacts.timeouts.len() as u32;
    InstanceOutcome {
        report,
        crashes: artifacts.crashes,
        stats_timeouts: effective_stats.timeouts,
        artifact_timeouts,
        hard_timeout,
    }
}

/// 由实例序号确定性地派生 seed：不同实例必不同，同一输入可复现。
pub fn instance_seed(index: u16) -> u64 {
    0x5EED_0000_u64 ^ (u64::from(index) + 1)
}

/// 强制补齐 libFuzzer 的关键参数与位置参数。
///
/// 参数分两类：
///
/// * 旗标（`-reload=1` / `-seed=` / `-artifact_prefix=` / `-max_total_time=` /
///   `-print_final_stats=1`）：先删掉适配器可能给出的同名参数（避免重复时行为依赖
///   flag 解析顺序），再按我们的语义追加；
/// * **位置参数 `ctx.corpus`**：libFuzzer 只把非 `-` 开头的参数当 corpus 目录。
///   不传它，实例会从空 corpus 起步（"共享 corpus"直接失效，后续 coverage 也拿不到
///   输入文件）；传错/重复传，则会把语料写进多个目录。这里保证**有且只有一个**：
///   先 `retain` 掉与本次 corpus 完全相同的旧位置参数（重入/重试时不叠加），再在
///   参数末尾 push 一次。
///
/// 其余参数（`-dict=`、`-max_len=`、harness 自定义参数）原样保留。
///
/// **本函数走的是独立实例路径，绝不追加 `-fork`**：适配器若给了 `-fork=` 也在这里
/// 删掉。`-fork` 由 campaign 层按 lane 决定（见 [`apply_fork_flag`]）；本路径是
/// "单进程单实例"语义，必须清掉它。
pub fn apply_instance_flags(spec: &mut CommandSpec, ctx: &InstanceContext) {
    for prefix in [
        "-seed=",
        "-reload=",
        "-artifact_prefix=",
        "-max_total_time=",
        "-print_final_stats=",
        "-fork=",
    ] {
        spec.args.retain(|arg| !arg.starts_with(prefix));
    }
    // 适配器可能写成不带值的布尔形式；一并清掉，交给下面统一追加。
    spec.args.retain(|arg| arg != "-print_final_stats");
    // 布尔形式 `-fork`（不带值）同样清掉；fork 只由全局层显式开启。
    spec.args.retain(|arg| arg != "-fork");

    let corpus = ctx.corpus.to_string_lossy().into_owned();
    // 幂等：重试/重入时不能把同一个 corpus 目录叠加成多个位置参数。
    spec.args.retain(|arg| arg != &corpus);

    let artifact_prefix = format!(
        "{}/",
        ctx.artifact_dir.to_string_lossy().trim_end_matches('/')
    );
    // `-max_total_time` 以秒为单位，0 在 libFuzzer 里表示"无限跑"，这里兜底成 1。
    let max_total_time = ctx.duration.as_secs().max(1);

    spec.args.push("-reload=1".to_string());
    spec.args.push(format!("-seed={}", ctx.seed));
    spec.args.push(format!("-artifact_prefix={artifact_prefix}"));
    spec.args.push(format!("-max_total_time={max_total_time}"));
    // **崩溃后继续跑**（2026-11-21 实测）：libFuzzer 默认遇到第一个 crash 就退出，
    // 于是"解码器里一崩就整个槽位停"——r3 的 0001 只跑了 17.7K execs（其它槽位
    // 54 万），一轮里 3/4 的时间被浪费，而它本来能继续抓别的崩溃。
    // `-ignore_crashes=1` 让 libFuzzer 写完 artifact 后继续 fuzz；artifacts 会累积
    // 到 artifact_prefix 里，由轮末统一 triage（triage 本来就是按 artifact 逐条做的）。
    // 想回到"一崩就停"的行为：`FAIO_IGNORE_CRASHES=0`。
    let ignore_crashes = std::env::var("FAIO_IGNORE_CRASHES")
        .map(|v| v != "0")
        .unwrap_or(true);
    if ignore_crashes {
        spec.args.push("-ignore_crashes=1".to_string());
        // OOM / 超时同理：它们也是"证据"，不该让整个槽位停。
        spec.args.push("-ignore_ooms=1".to_string());
        spec.args.push("-ignore_timeouts=1".to_string());
    }
    // 没有这个旗标，libFuzzer 不会输出 `stat::number_of_executed_units` /
    // `stat::peak_rss_mb` / `stat::new_units_added` 等最终统计行，parse_stats 永远拿不到数据。
    spec.args.push("-print_final_stats=1".to_string());
    // 位置参数必须最后：libFuzzer 把非 `-` 开头的参数当 corpus。
    spec.args.push(corpus);

    // 栈上 use-after-return 默认不查（ASan 的 fake stack 开销大，但能补一个盲区）。
    // 与已有的 ASAN_OPTIONS 合并，不覆盖适配器显式给的值。
    let mut opt = spec
        .env
        .iter()
        .find(|(k, _)| k == "ASAN_OPTIONS")
        .map(|(_, v)| v.clone())
        .unwrap_or_default();
    if !opt.contains("detect_stack_use_after_return") {
        if !opt.is_empty() {
            opt.push(':');
        }
        opt.push_str("detect_stack_use_after_return=1");
    }
    spec.env.retain(|(k, _)| k != "ASAN_OPTIONS");
    spec.env.push(("ASAN_OPTIONS".to_string(), opt));

    // 关掉 ASLR：栈溢出时 artifact 的落盘率从 8/10 提到 20/20。
    // 不开的话崩溃点随栈偏移漂移，ASan 的信号帧投递不到备用栈，
    // 进程裸死、日志 0 行、artifact 全丢（2026-11-18 harfbuzz 实测 239 次零证据）。
    setarch_prefix(spec);
}

/// 在 program 前面套 `setarch -R`（关 ASLR）。
///
/// 只在 `setarch` 存在时生效；不存在就原样返回（不能因为可选机制让 fuzz 起不来）。
pub fn setarch_prefix(spec: &mut CommandSpec) {
    if spec.program.ends_with("setarch") {
        return; // 幂等（program 是完整路径 /usr/bin/setarch）
    }
    let Some(setarch) = ["/usr/bin/setarch", "/bin/setarch"]
        .iter()
        .find(|p| std::path::Path::new(p).is_file())
    else {
        return;
    };
    let old_program = std::mem::take(&mut spec.program);
    spec.program = (*setarch).to_string();
    let mut args = vec!["-R".to_string(), old_program];
    args.append(&mut spec.args);
    spec.args = args;
}

/// 给 libFuzzer 命令追加 `-fork=N`。
///
/// 双层执行的 argv 契约：
/// - **只有 N > 1 才追加**；N=0/1 表示关闭，绝不能写成 `-fork=1`；
/// - 幂等：先清掉旧的 `-fork=` / 布尔 `-fork`，再按本次语义追加；
/// - 只允许"全局共享 corpus"层调用。SP / 独立 corpus 路径必须走
///   [`apply_independent_corpus`]——`-fork` 会让 SP 的独立归因失效。
///
/// 返回是否实际启用了 fork。
pub fn apply_fork_flag(spec: &mut CommandSpec, fork: u32) -> bool {
    spec.args
        .retain(|arg| !arg.starts_with("-fork=") && arg != "-fork");
    if fork <= 1 {
        return false;
    }
    spec.args.push(format!("-fork={fork}"));
    true
}

/// 显式独立 corpus 模式：corpus 目录只作为唯一位置参数，且**永不携带 `-fork`**。
///
/// 用于 SP / 单 harness 独立跑：即使上游误给了 `-fork`，也在这里清掉，保证
/// "独立 corpus 的 campaign 不共享父进程的工作队列"（归因最小单元）。
pub fn apply_independent_corpus(spec: &mut CommandSpec, corpus: &Path) {
    spec.args
        .retain(|arg| !arg.starts_with("-fork=") && arg != "-fork");
    let corpus = corpus.to_string_lossy().into_owned();
    // 幂等：重入/重试时不叠加同一个位置参数。
    spec.args.retain(|arg| arg != &corpus);
    spec.args.push(corpus);
}

/// 保证单实例超时不会短于 `duration + MIN_TIMEOUT_MARGIN`。
///
/// 适配器在 `instance_spec` 里给超时；如果它给得太紧（<= duration），libFuzzer 还没
/// 跑到 `-max_total_time` 就被我们砍了，统计会失真。
pub fn enforce_min_timeout(spec: &mut CommandSpec, ctx: &FuzzRunContext) {
    let floor = ctx.duration.saturating_add(MIN_TIMEOUT_MARGIN);
    if spec.timeout < floor {
        spec.timeout = floor;
    }
}

/// 把"进程退出方式 + 已分类 artifact + 解析出的统计"归并成一个观察值。
///
/// 顺序很重要：
/// 1. **OOM 优先**：libFuzzer 因内存超限被杀时会写 `oom-*`，绝不能当崩溃上报。
///    即使同一目录里还有 `crash-*`（libFuzzer 正常每次只落一个 artifact），
///    该实例也标 `Oom`；crash 文件仍会进 `report.crashes`，不会丢。
/// 2. `crash-*` / `leak-*`：真 finding。
/// 3. `timeout-*` 或实例被我们的硬超时砍掉：`TimedOut`。
/// 4. 正常退出 + 统计：`Completed`；日志解析失败或非正常退出：`Infra`。
fn classify_observation(
    outcome: &ProcessOutcome,
    artifacts: &InstanceArtifacts,
    stats: Option<&FuzzStats>,
) -> TargetObservation {
    if !artifacts.oom.is_empty() {
        return TargetObservation::Oom;
    }
    if !artifacts.crashes.is_empty() {
        return TargetObservation::Crashed {
            artifacts: artifact_paths(&artifacts.crashes),
        };
    }
    if !artifacts.timeouts.is_empty() || outcome.timed_out() {
        return TargetObservation::TimedOut;
    }

    let Some(stats) = stats else {
        // 日志解析失败：artifact 里只剩未知前缀（如 slow-unit-*）时仍标 Infra。
        let mut reason = infra_reason(outcome);
        if !artifacts.other.is_empty() {
            reason.push_str(&format!(
                "；另有 {} 个未知前缀 artifact",
                artifacts.other.len()
            ));
        }
        reason.push_str("；实例日志解析失败");
        return TargetObservation::Infra { reason };
    };

    match outcome.kind {
        ProcessKind::Exited(0) => TargetObservation::Completed {
            execs: stats.execs,
            exec_per_sec: stats.exec_per_sec,
            peak_rss_kb: stats.peak_rss_kb,
            new_units: stats.new_units,
        },
        ProcessKind::SpawnFailed => TargetObservation::Infra {
            reason: outcome.stderr_tail.clone(),
        },
        _ => TargetObservation::Infra {
            reason: infra_reason(outcome),
        },
    }
}

fn artifact_paths(artifacts: &[CrashArtifact]) -> Vec<PathBuf> {
    artifacts.iter().map(|artifact| artifact.path.clone()).collect()
}

fn infra_reason(outcome: &ProcessOutcome) -> String {
    format!(
        "{}；stderr 尾部: {}",
        describe_kind(&outcome.kind),
        short(&outcome.stderr_tail, 512)
    )
}

fn describe_kind(kind: &ProcessKind) -> String {
    match kind {
        ProcessKind::Exited(code) => format!("非零退出（退出码 {code}）"),
        ProcessKind::Signaled(signal) => format!("被信号 {signal} 终止"),
        ProcessKind::TimedOut => "实例超时（已被 TERM/KILL 回收）".to_string(),
        ProcessKind::SpawnFailed => "spawn 失败（检查二进制路径与参数）".to_string(),
    }
}

fn short(text: &str, max_chars: usize) -> String {
    text.chars().take(max_chars).collect()
}

async fn acquire_permit(
    semaphore: &Arc<Semaphore>,
    kind: &str,
) -> Result<OwnedSemaphorePermit, FuzzForgeError> {
    Arc::clone(semaphore)
        .acquire_owned()
        .await
        .map_err(|error| FuzzForgeError::Process(format!("{kind} 信号量已关闭: {error}")))
}

fn create_dir(path: &Path) -> Result<(), FuzzForgeError> {
    std::fs::create_dir_all(path).map_err(|error| FuzzForgeError::io(path, error))
}

fn join_error(error: tokio::task::JoinError) -> FuzzForgeError {
    FuzzForgeError::Process(format!("并发任务 panic 或取消: {error}"))
}

/// 临时日志文件；Drop 时删除（panic 展开也会走 Drop）。
struct TempLog {
    path: PathBuf,
}

impl TempLog {
    fn new(tag: &str) -> Result<Self, FuzzForgeError> {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "faio-exec-{tag}-{}-{seq}.log",
            std::process::id()
        ));
        // 先建出来，确保 run_command 之前路径可用、Drop 时删得到。
        std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path)
            .map_err(|error| FuzzForgeError::io(&path, error))?;
        Ok(Self { path })
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempLog {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

#[cfg(test)]
mod tests {
    /// 关 ASLR 的包装：program 前面要出现 `setarch -R <原程序>`，且幂等。
    #[test]
    fn setarch_prefix_wraps_program() {
        let mut spec = CommandSpec::new("/tmp/harness_0001", "/tmp");
        spec.args.push("-x".into());
        setarch_prefix(&mut spec);
        if std::path::Path::new("/usr/bin/setarch").is_file()
            || std::path::Path::new("/bin/setarch").is_file()
        {
            assert!(spec.program.ends_with("setarch"), "{}", spec.program);
            assert_eq!(spec.args[0], "-R");
            assert_eq!(spec.args[1], "/tmp/harness_0001");
            assert_eq!(spec.args[2], "-x");
            // 幂等：重复调用不能再套一层
            setarch_prefix(&mut spec);
            assert_eq!(spec.args[0], "-R");
            assert_eq!(spec.args[1], "/tmp/harness_0001");
        }
    }

    use super::*;
    use crate::test_support::TestDir;
    use faio_core::{
        BuildContext, CoverageContext, HarnessProposal, ReconRequest, Signals, TargetId,
    };
    use std::collections::HashSet;
    use std::sync::Mutex;

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum MockBehavior {
        /// 写 corpus（一份内容相同、一份按 seed 唯一），并输出可解析统计。
        CorpusWriter,
        /// 输出不可解析日志。
        GarbageLog,
        /// 往 artifact_dir 写一个 crash 文件。
        CrashWriter,
        /// 往 artifact_dir 写 crash / oom / timeout / leak 四种 artifact。
        AllArtifacts,
        /// 长睡眠，触发硬超时。
        Sleeper,
        /// 短睡眠（0.3 秒），用来验证信号量串行化。
        SleeperShort,
    }

    struct SeenInstance {
        corpus: PathBuf,
        artifact_dir: PathBuf,
        seed: u64,
    }

    struct MockAdapter {
        behavior: MockBehavior,
        seen: Mutex<Vec<SeenInstance>>,
    }

    impl MockAdapter {
        fn new(behavior: MockBehavior) -> Arc<Self> {
            Arc::new(Self {
                behavior,
                seen: Mutex::new(Vec::new()),
            })
        }
    }

    impl LanguageAdapter for MockAdapter {
        fn id(&self) -> &'static str {
            "mock"
        }

        fn detect(&self, _workspace: &Path) -> bool {
            false
        }

        fn extract_signals(
            &self,
            _req: &ReconRequest,
        ) -> impl std::future::Future<Output = Result<Signals, FuzzForgeError>> + Send {
            async { Err(FuzzForgeError::config("mock adapter 不支持 recon")) }
        }

        fn scaffold(&self, _proposal: &HarnessProposal) -> Result<String, FuzzForgeError> {
            Err(FuzzForgeError::config("mock adapter 不支持 scaffold"))
        }

        fn build_spec(&self, _ctx: &BuildContext) -> Result<CommandSpec, FuzzForgeError> {
            Err(FuzzForgeError::config("mock adapter 不支持 build"))
        }

        fn instance_spec(&self, ctx: &InstanceContext) -> Result<CommandSpec, FuzzForgeError> {
            {
                let mut seen = self
                    .seen
                    .lock()
                    .map_err(|_| FuzzForgeError::Process("mock seen 锁中毒".to_string()))?;
                seen.push(SeenInstance {
                    corpus: ctx.corpus.clone(),
                    artifact_dir: ctx.artifact_dir.clone(),
                    seed: ctx.seed,
                });
            }

            let script = match self.behavior {
                MockBehavior::CorpusWriter => format!(
                    "mkdir -p '{corpus}'\n\
                     printf 'shared\\n' > '{corpus}/shared.txt'\n\
                     printf 'unique-{seed}\\n' > '{corpus}/unique-{seed}.txt'\n\
                     printf 'EXECS 100\\nNEW 2\\n' >&2\n",
                    corpus = ctx.corpus.display(),
                    seed = ctx.seed
                ),
                MockBehavior::GarbageLog => "printf 'not a libfuzzer log\\n' >&2\n".to_string(),
                MockBehavior::CrashWriter => format!(
                    "printf 'boom\\n' > '{dir}/crash-deadbeef'\n\
                     printf 'EXECS 10\\nNEW 1\\n' >&2\n",
                    dir = ctx.artifact_dir.display()
                ),
                MockBehavior::AllArtifacts => format!(
                    "printf 'crash\\n' > '{dir}/crash-aaa'\n\
                     printf 'oom\\n' > '{dir}/oom-bbb'\n\
                     printf 'timeout\\n' > '{dir}/timeout-ccc'\n\
                     printf 'leak\\n' > '{dir}/leak-ddd'\n\
                     printf 'EXECS 10\\nNEW 1\\n' >&2\n",
                    dir = ctx.artifact_dir.display()
                ),
                MockBehavior::Sleeper => "sleep 60\n".to_string(),
                MockBehavior::SleeperShort => "sleep 0.3\n".to_string(),
            };

            let mut spec = CommandSpec::new("sh", ctx.artifact_dir.clone())
                .arg("-c")
                .arg(script);
            // 故意给一个"够紧但合理"的超时：run 会把它抬到 duration + 1s。
            spec.timeout = Duration::from_millis(400);
            Ok(spec)
        }

        fn parse_stats(&self, log: &str) -> Option<FuzzStats> {
            let mut stats = FuzzStats::default();
            let mut found = false;
            for line in log.lines() {
                if let Some(rest) = line.strip_prefix("EXECS ") {
                    stats.execs = rest.trim().parse::<u64>().ok()?;
                    found = true;
                } else if let Some(rest) = line.strip_prefix("NEW ") {
                    stats.new_units = rest.trim().parse::<u64>().ok()?;
                    found = true;
                }
            }
            if found {
                stats.exec_per_sec = 50;
                stats.peak_rss_kb = 1024;
                Some(stats)
            } else {
                None
            }
        }

        fn coverage_spec(&self, _ctx: &CoverageContext) -> Result<CommandSpec, FuzzForgeError> {
            Err(FuzzForgeError::config("mock adapter 不支持 coverage"))
        }

        fn coverage_raw_path(&self, _ctx: &CoverageContext) -> PathBuf {
            PathBuf::new()
        }
    }

    fn run_ctx(dir: &Path, instances: u16, duration: Duration) -> FuzzRunContext {
        FuzzRunContext {
            target: TargetId::new("target-a"),
            binary: PathBuf::from("/bin/true"),
            corpus: dir.join("corpus"),
            artifact_root: dir.join("artifacts"),
            instances,
            duration,
            dictionary: None,
        }
    }

    #[tokio::test]
    async fn run_shares_corpus_and_reports_union_new_units() {
        let dir = TestDir::new("run-union");
        let adapter = MockAdapter::new(MockBehavior::CorpusWriter);
        let executor = ProcessExecutor::new(Arc::clone(&adapter));
        let ctx = run_ctx(dir.path(), 3, Duration::from_millis(200));

        let report = executor.run(&ctx).await.unwrap();

        assert_eq!(report.instances.len(), 3);
        assert_eq!(report.total_execs, 300);
        assert_eq!(report.total_exec_per_sec, 150);
        // 每个实例报 2 个新 unit，但 3 份 "shared" 内容相同 → 真实去重后是 4。
        assert_eq!(report.total_new_units, 6);
        assert_eq!(report.union_new_units, 4);
        let expected = 1.0 - (4.0_f32 / 6.0);
        assert!((report.duplication() - expected).abs() < 1e-6);
        assert!(report.crashes.is_empty());
        assert!(report
            .instances
            .iter()
            .all(|instance| !instance.observation.is_finding()));

        let seen = adapter.seen.lock().unwrap();
        assert_eq!(seen.len(), 3);
        let corpora: HashSet<PathBuf> = seen.iter().map(|s| s.corpus.clone()).collect();
        let artifact_dirs: HashSet<PathBuf> = seen.iter().map(|s| s.artifact_dir.clone()).collect();
        let seeds: HashSet<u64> = seen.iter().map(|s| s.seed).collect();
        // 共享同一个 corpus；artifact 目录与 seed 各自独立。
        assert_eq!(corpora.len(), 1);
        assert_eq!(artifact_dirs.len(), 3);
        assert_eq!(seeds.len(), 3);
    }

    #[tokio::test]
    async fn run_marks_unparsable_log_as_infra() {
        let dir = TestDir::new("run-infra");
        let adapter = MockAdapter::new(MockBehavior::GarbageLog);
        let executor = ProcessExecutor::new(Arc::clone(&adapter));
        let ctx = run_ctx(dir.path(), 2, Duration::from_millis(100));

        let report = executor.run(&ctx).await.unwrap();

        assert_eq!(report.instances.len(), 2);
        for instance in &report.instances {
            assert!(
                matches!(instance.observation, TargetObservation::Infra { .. }),
                "解析失败应标 Infra，实际 {:?}",
                instance.observation
            );
            assert_eq!(instance.execs, 0);
            assert_eq!(instance.new_units, 0);
        }
        assert_eq!(report.total_execs, 0);
        assert_eq!(report.union_new_units, 0);
    }

    #[tokio::test]
    async fn run_collects_crash_artifacts() {
        let dir = TestDir::new("run-crash");
        let adapter = MockAdapter::new(MockBehavior::CrashWriter);
        let executor = ProcessExecutor::new(Arc::clone(&adapter));
        let ctx = run_ctx(dir.path(), 2, Duration::from_millis(100));

        let report = executor.run(&ctx).await.unwrap();

        assert_eq!(report.crashes.len(), 2);
        for crash in &report.crashes {
            assert!(crash.stack_hash.is_none());
            assert!(crash
                .path
                .file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.starts_with("crash-")));
        }
        assert!(report.instances.iter().all(|i| i.observation.is_finding()));
    }

    /// 回归：libFuzzer 的 artifact 前缀有语义。
    ///
    /// `oom-*` 被 OOM kill 写出来，**不是崩溃**；`timeout-*` 计入 timeouts。
    /// 以前把它们一起塞进 `crashes`，导致实验报告把 OOM 当成"发现 1 个崩溃"。
    #[tokio::test]
    async fn run_classifies_oom_and_timeout_apart_from_crashes() {
        let dir = TestDir::new("run-artifact-kinds");
        let adapter = MockAdapter::new(MockBehavior::AllArtifacts);
        let executor = ProcessExecutor::new(Arc::clone(&adapter));
        let ctx = run_ctx(dir.path(), 1, Duration::from_millis(100));

        let report = executor.run(&ctx).await.unwrap();

        // crashes 只含 crash-aaa 与 leak-ddd。
        let crash_names: Vec<&str> = report
            .crashes
            .iter()
            .filter_map(|crash| crash.path.file_name().and_then(|name| name.to_str()))
            .collect();
        assert_eq!(crash_names, vec!["crash-aaa", "leak-ddd"]);
        // 前缀保留在路径里，triage 才能区分 crash / leak。
        assert!(report
            .crashes
            .iter()
            .any(|crash| crash.path.to_string_lossy().contains("leak-")));
        // oom-* / timeout-* 绝不能混进 crashes。
        assert!(!report
            .crashes
            .iter()
            .any(|crash| crash.path.to_string_lossy().contains("oom-")));
        assert!(!report
            .crashes
            .iter()
            .any(|crash| crash.path.to_string_lossy().contains("timeout-")));

        // oom-bbb 让该实例变成 Oom，而不是 Crashed。
        assert_eq!(report.instances.len(), 1);
        assert_eq!(report.instances[0].observation, TargetObservation::Oom);
        assert!(!report.instances[0].observation.is_finding());

        // timeout-* 计入 timeouts。
        assert_eq!(report.timeouts, 1);
    }

    #[tokio::test]
    async fn run_marks_hard_timeout() {
        let dir = TestDir::new("run-timeout");
        let adapter = MockAdapter::new(MockBehavior::Sleeper);
        let executor = ProcessExecutor::new(Arc::clone(&adapter));
        let ctx = run_ctx(dir.path(), 1, Duration::from_millis(100));

        let started = std::time::Instant::now();
        let report = executor.run(&ctx).await.unwrap();

        assert_eq!(report.instances.len(), 1);
        assert_eq!(
            report.instances[0].observation,
            TargetObservation::TimedOut
        );
        assert_eq!(report.timeouts, 1);
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "硬超时回收耗时异常: {:?}",
            started.elapsed()
        );
    }

    #[tokio::test]
    async fn fuzz_semaphore_serializes_instances_when_capacity_is_one() {
        let dir = TestDir::new("run-serial");
        let adapter = MockAdapter::new(MockBehavior::SleeperShort);
        let mut limits = Limits::default();
        limits.fuzz_concurrency = 1;
        let executor = ProcessExecutor::with_limits(Arc::clone(&adapter), limits);
        let ctx = run_ctx(dir.path(), 2, Duration::from_millis(100));

        let started = std::time::Instant::now();
        let report = executor.run(&ctx).await.unwrap();
        let elapsed = started.elapsed();

        assert_eq!(report.instances.len(), 2);
        // 两个实例各睡 0.3 秒；fuzz 并发为 1 时必须串行，总耗时 ≥ 0.5 秒。
        assert!(
            elapsed >= Duration::from_millis(500),
            "fuzz 并发为 1 时两个 0.3s 实例应串行，实际耗时 {elapsed:?}"
        );
    }

    #[test]
    fn instance_flags_are_enforced_exactly_once() {
        let ic = InstanceContext {
            binary: PathBuf::from("/bin/true"),
            corpus: PathBuf::from("/tmp/ff-corpus"),
            artifact_dir: PathBuf::from("/tmp/ff-artifacts"),
            instance: InstanceId::new("target-a-00"),
            seed: 4242,
            duration: Duration::from_secs(30),
            dictionary: None,
            max_len: None,
        };
        let mut spec = CommandSpec::new("fuzzer", "/tmp");
        spec.args = vec![
            "-seed=1".to_string(),
            "-reload=0".to_string(),
            "-artifact_prefix=/old/".to_string(),
            "-max_total_time=1".to_string(),
            "-print_final_stats".to_string(),
            "-fork=8".to_string(),
            "-kept=1".to_string(),
        ];

        apply_instance_flags(&mut spec, &ic);

        assert_eq!(
            spec.args
                .iter()
                .filter(|arg| arg.starts_with("-seed="))
                .count(),
            1
        );
        assert!(spec.args.contains(&"-seed=4242".to_string()));
        assert!(spec.args.contains(&"-reload=1".to_string()));
        assert!(spec
            .args
            .contains(&"-artifact_prefix=/tmp/ff-artifacts/".to_string()));
        assert!(spec.args.contains(&"-max_total_time=30".to_string()));
        assert!(spec.args.contains(&"-kept=1".to_string()));
        // 独立实例路径绝不 fork：适配器给了也要删掉。
        assert!(
            !spec.args.iter().any(|arg| arg.starts_with("-fork")),
            "独立实例路径不允许 -fork，实际 argv: {:?}",
            spec.args
        );

        // 两个真 bug 的回归断言：
        // 1) 没有这个旗标，libFuzzer 不输出最终 stat:: 行 → parse_stats 永远 None；
        assert!(spec.args.contains(&"-print_final_stats=1".to_string()));
        assert_eq!(
            spec.args
                .iter()
                .filter(|arg| *arg == "-print_final_stats")
                .count(),
            0,
            "无值形式必须被清掉，不能与 -print_final_stats=1 并存"
        );
        // 2) corpus 必须作为位置参数出现且只出现一次，并且排在最后。
        assert_eq!(
            spec.args
                .iter()
                .filter(|arg| *arg == "/tmp/ff-corpus")
                .count(),
            1
        );
        assert_eq!(spec.args.last().map(String::as_str), Some("/tmp/ff-corpus"));
    }

    /// 重入/重试时必须幂等：不能叠加第二个 corpus 位置参数或重复旗标。
    #[test]
    fn apply_instance_flags_is_idempotent() {
        let ic = InstanceContext {
            binary: PathBuf::from("/bin/true"),
            corpus: PathBuf::from("/tmp/ff-corpus"),
            artifact_dir: PathBuf::from("/tmp/ff-artifacts"),
            instance: InstanceId::new("target-a-00"),
            seed: 4242,
            duration: Duration::from_secs(30),
            dictionary: None,
            max_len: None,
        };
        let mut spec = CommandSpec::new("fuzzer", "/tmp");

        apply_instance_flags(&mut spec, &ic);
        apply_instance_flags(&mut spec, &ic);
        apply_instance_flags(&mut spec, &ic);

        assert_eq!(
            spec.args
                .iter()
                .filter(|arg| *arg == "/tmp/ff-corpus")
                .count(),
            1,
            "corpus 位置参数只能有一个，实际 argv: {:?}",
            spec.args
        );
        for prefix in [
            "-seed=",
            "-reload=",
            "-artifact_prefix=",
            "-max_total_time=",
            "-print_final_stats=",
        ] {
            assert_eq!(
                spec.args
                    .iter()
                    .filter(|arg| arg.starts_with(prefix))
                    .count(),
                1,
                "{prefix} 只应出现一次，实际 argv: {:?}",
                spec.args
            );
        }
    }

    #[test]
    fn instance_timeout_floor_is_applied() {
        let dir = TestDir::new("timeout-floor");
        let ctx = run_ctx(dir.path(), 1, Duration::from_secs(30));
        let mut spec = CommandSpec::new("fuzzer", "/tmp").timeout(Duration::from_secs(5));

        enforce_min_timeout(&mut spec, &ctx);

        assert_eq!(spec.timeout, Duration::from_secs(31));
    }

    /// `-fork` 是 opt-in：0/1 是关闭，绝不产生 `-fork=1`；重复调用幂等。
    #[test]
    fn apply_fork_flag_is_opt_in_and_idempotent() {
        let mut spec = CommandSpec::new("fuzzer", "/tmp");
        assert!(!apply_fork_flag(&mut spec, 0));
        assert!(!apply_fork_flag(&mut spec, 1));
        assert!(spec.args.is_empty(), "关闭 fork 时不许留下任何参数: {:?}", spec.args);

        assert!(apply_fork_flag(&mut spec, 8));
        assert!(apply_fork_flag(&mut spec, 8));
        assert_eq!(
            spec.args
                .iter()
                .filter(|arg| arg.starts_with("-fork="))
                .count(),
            1,
            "重复开启只能有一个 -fork: {:?}",
            spec.args
        );
        assert!(spec.args.contains(&"-fork=8".to_string()));

        // 再关掉：旧 flag 必须被清掉，而不是与 -fork=1 并存。
        assert!(!apply_fork_flag(&mut spec, 1));
        assert!(!spec.args.iter().any(|arg| arg.starts_with("-fork")));
    }

    /// 独立 corpus 模式：唯一位置参数 + 绝不 fork；其它旗标原样保留。
    #[test]
    fn independent_corpus_mode_strips_fork_and_keeps_one_positional() {
        let corpus = Path::new("/tmp/ff-sp-corpus");
        let mut spec = CommandSpec::new("fuzzer", "/tmp")
            .arg("-fork=8")
            .arg("/tmp/other-corpus")
            .arg("-kept=1");

        apply_independent_corpus(&mut spec, corpus);
        apply_independent_corpus(&mut spec, corpus);

        assert!(
            !spec.args.iter().any(|arg| arg.starts_with("-fork")),
            "独立 corpus 路径绝不能带 -fork: {:?}",
            spec.args
        );
        assert_eq!(
            spec.args
                .iter()
                .filter(|arg| *arg == "/tmp/ff-sp-corpus")
                .count(),
            1,
            "corpus 位置参数只能有一个: {:?}",
            spec.args
        );
        assert_eq!(spec.args.last().map(String::as_str), Some("/tmp/ff-sp-corpus"));
        assert!(spec.args.contains(&"-kept=1".to_string()));
    }
}
