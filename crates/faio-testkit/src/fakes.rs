//! 四个 trait 的内存替身。
//!
//! 全部实现都是 `Send + Sync`，可以被多线程 runtime 共享；内部可变状态用
//! `Mutex` / `AtomicU64` 保存，读接口只做克隆，不泄漏内部锁。

use faio_core::coverage::{CoverageRaw, CoverageSnapshot, FunctionCoverage, Gap};
use faio_core::error::Result;
use faio_core::exec::{
    CommandSpec, CrashArtifact, FuzzRunContext, FuzzRunReport, InstanceReport,
};
use faio_core::harness::{HarnessContext, HarnessProposal, OracleKind};
use faio_core::ids::{InstanceId, TargetId};
use faio_core::outcome::{ProcessKind, ProcessOutcome, TargetObservation};
use faio_core::traits::{
    CoverageAnalyzer, FuzzExecutor, HarnessGenerator, LlmClient, LlmRequest, LlmResponse,
};
use std::collections::{BTreeSet, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard};
use std::time::Duration;

/// 取锁，忽略 poisoning。
///
/// 替身不维护跨调用的不变量，某个线程 panic 后继续用旧数据比把整条测试拖垮
/// 更合理。
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    match mutex.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    }
}

/// FNV-1a 64 位摘要，用来把请求内容映射成稳定的"随机"输出。
fn fnv1a64(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in bytes {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

/// 被记录的一次 LLM 请求。
#[derive(Debug, Clone, PartialEq)]
pub struct RecordedLlmRequest {
    /// system prompt。
    pub system: String,
    /// user prompt。
    pub prompt: String,
    /// 请求的输出 token 上限。
    pub max_tokens: u32,
    /// 采样温度。
    pub temperature: f32,
}

/// 内存版 [`LlmClient`]。
///
/// 先消费脚本回复队列；队列空时根据 `system + prompt` 的摘要生成固定回复，
/// 因此同一请求重复调用结果一致。
pub struct FakeLlmClient {
    replies: Mutex<VecDeque<LlmResponse>>,
    requests: Mutex<Vec<RecordedLlmRequest>>,
    calls: AtomicU64,
}

impl FakeLlmClient {
    /// 创建一个没有脚本回复的客户端。
    pub fn new() -> Self {
        Self {
            replies: Mutex::new(VecDeque::new()),
            requests: Mutex::new(Vec::new()),
            calls: AtomicU64::new(0),
        }
    }

    /// 用脚本回复队列创建客户端；队列耗尽后回落到摘要生成的回复。
    pub fn with_replies(replies: Vec<LlmResponse>) -> Self {
        let client = Self::new();
        lock(&client.replies).extend(replies);
        client
    }

    /// 追加一条脚本回复。
    pub fn push_reply(&self, reply: LlmResponse) {
        lock(&self.replies).push_back(reply);
    }

    /// 已发生的调用次数。
    pub fn call_count(&self) -> u64 {
        self.calls.load(Ordering::SeqCst)
    }

    /// 按调用顺序记录的全部请求。
    pub fn recorded_requests(&self) -> Vec<RecordedLlmRequest> {
        lock(&self.requests).clone()
    }

    /// 取一条回复：脚本队列优先，否则由请求内容摘要生成。
    fn next_reply(&self, req: &LlmRequest) -> LlmResponse {
        let scripted = lock(&self.replies).pop_front();
        if let Some(reply) = scripted {
            return reply;
        }
        let digest = fnv1a64(format!("{}\u{0}{}", req.system, req.prompt).as_bytes());
        let text = format!("fake-llm:{digest:016x};max_tokens={}", req.max_tokens);
        LlmResponse {
            prompt_tokens: (req.system.len() + req.prompt.len()) as u64,
            completion_tokens: text.len() as u64,
            text,
        }
    }

    fn record(&self, req: &LlmRequest) {
        lock(&self.requests).push(RecordedLlmRequest {
            system: req.system.clone(),
            prompt: req.prompt.clone(),
            max_tokens: req.max_tokens,
            temperature: req.temperature,
        });
    }
}

impl Default for FakeLlmClient {
    fn default() -> Self {
        Self::new()
    }
}

impl LlmClient for FakeLlmClient {
    fn complete(
        &self,
        req: LlmRequest,
    ) -> impl std::future::Future<Output = Result<LlmResponse>> + Send {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.record(&req);
        let reply = self.next_reply(&req);
        async move { Ok(reply) }
    }
}

/// 内存版 [`HarnessGenerator`]。
///
/// 默认按 `HarnessContext` 确定性地产出 `min(max_targets, 2)` 个 proposal；
/// 也可以通过 [`FakeHarnessGenerator::with_proposals`] 注入脚本（按调用序号取，
/// 超出后重复最后一项）。
#[derive(Debug, Default)]
pub struct FakeHarnessGenerator {
    scripted: Option<Vec<Vec<HarnessProposal>>>,
    calls: AtomicU64,
}

impl FakeHarnessGenerator {
    /// 创建确定性生成器。
    pub fn new() -> Self {
        Self::default()
    }

    /// 注入脚本：第 n 次调用返回 `scripted[min(n, len-1)]`。
    pub fn with_proposals(mut self, scripted: Vec<Vec<HarnessProposal>>) -> Self {
        self.scripted = Some(scripted);
        self
    }

    /// 已发生的调用次数。
    pub fn call_count(&self) -> u64 {
        self.calls.load(Ordering::SeqCst)
    }

    fn build(&self, call: usize, ctx: &HarnessContext) -> Vec<HarnessProposal> {
        if let Some(scripted) = &self.scripted {
            if !scripted.is_empty() {
                let picked = match scripted.get(call) {
                    Some(batch) => batch.clone(),
                    None => scripted.last().map(Vec::clone).unwrap_or_default(),
                };
                return picked;
            }
        }
        let count = ctx.max_targets.min(2);
        (0..count)
            .map(|index| {
                let target = TargetId::new(format!("t{}-{}", ctx.round.0, index));
                let oracles = match ctx.flavor {
                    faio_core::harness::HarnessFlavor::Shallow => vec![OracleKind::None],
                    faio_core::harness::HarnessFlavor::Deep => {
                        vec![OracleKind::RoundTrip, OracleKind::Invariant]
                    }
                };
                HarnessProposal {
                    target: target.clone(),
                    flavor: ctx.flavor,
                    source: format!(
                        "#![forbid(unsafe_code)]\n// fake harness: round={} target={} flavor={:?}\n",
                        ctx.round.0, target, ctx.flavor
                    ),
                    oracles,
                    rationale: format!(
                        "确定性替身：第 {} 轮，已知缺口 {} 个",
                        ctx.round.0,
                        ctx.gaps.len()
                    ),
                }
            })
            .collect()
    }
}

impl HarnessGenerator for FakeHarnessGenerator {
    fn propose(
        &self,
        ctx: &HarnessContext,
    ) -> impl std::future::Future<Output = Result<Vec<HarnessProposal>>> + Send {
        let call = self.calls.fetch_add(1, Ordering::SeqCst) as usize;
        let proposals = self.build(call, ctx);
        async move { Ok(proposals) }
    }
}

/// 内存版 [`CoverageAnalyzer`]。
///
/// `ingest` 按调用序号在预设快照序列里前进（不回卷），并把 `taken_at` 填成
/// `fake-<n>`；`gaps` 返回预设缺口，没有预设时从快照的未覆盖函数派生。
#[derive(Debug)]
pub struct FakeCoverageAnalyzer {
    snapshots: Vec<CoverageSnapshot>,
    gaps: Vec<Gap>,
    cursor: AtomicU64,
}

impl FakeCoverageAnalyzer {
    /// 用一份默认快照创建分析器。
    pub fn new() -> Self {
        Self {
            snapshots: vec![default_snapshot()],
            gaps: Vec::new(),
            cursor: AtomicU64::new(0),
        }
    }

    /// 指定快照序列；耗尽后重复最后一个。
    pub fn with_snapshots(mut self, snapshots: Vec<CoverageSnapshot>) -> Self {
        self.snapshots = snapshots;
        self
    }

    /// 指定 `gaps` 的返回值（按 `limit` 截断）。
    pub fn with_gaps(mut self, gaps: Vec<Gap>) -> Self {
        self.gaps = gaps;
        self
    }

    /// 已发生的 `ingest` 次数。
    pub fn ingest_calls(&self) -> u64 {
        self.cursor.load(Ordering::SeqCst)
    }
}

impl Default for FakeCoverageAnalyzer {
    fn default() -> Self {
        Self::new()
    }
}

impl CoverageAnalyzer for FakeCoverageAnalyzer {
    fn ingest(&self, _raw: &CoverageRaw) -> Result<CoverageSnapshot> {
        let call = self.cursor.fetch_add(1, Ordering::SeqCst) as usize;
        let picked = if self.snapshots.is_empty() {
            default_snapshot()
        } else {
            let index = call.min(self.snapshots.len() - 1);
            self.snapshots
                .get(index)
                .map(|snapshot| snapshot.clone())
                .unwrap_or_else(default_snapshot)
        };
        let mut snapshot = picked;
        snapshot.taken_at = Some(format!("fake-{call}"));
        Ok(snapshot)
    }

    fn gaps(&self, snapshot: &CoverageSnapshot, limit: usize) -> Vec<Gap> {
        if !self.gaps.is_empty() {
            return self.gaps.iter().take(limit).cloned().collect();
        }
        snapshot
            .uncovered()
            .take(limit)
            .enumerate()
            .map(|(index, function)| Gap {
                function: function.name.clone(),
                file: function.file.clone(),
                line: function.line,
                callers: Vec::new(),
                reachable_neighbours: Vec::new(),
                score: 1.0 - (index as f32 * 0.01),
            })
            .collect()
    }
}

fn default_snapshot() -> CoverageSnapshot {
    let functions = vec![
        FunctionCoverage {
            file: "src/lib.rs".into(),
            name: "parse".to_string(),
            line: 10,
            hits: 5,
        },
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
    ];
    CoverageSnapshot {
        functions_total: functions.len() as u32,
        functions_hit: 1,
        functions,
        taken_at: None,
    }
}

/// 内存版 [`FuzzExecutor`]。
///
/// `build` 默认返回成功；`run` 的报告由 target id 的摘要派生，因此同一上下文
/// 重复调用结果一致。`crash_targets` 里的 target 会在第 0 个实例上产生一条
/// 确定性崩溃。
#[derive(Debug)]
pub struct FakeFuzzExecutor {
    crash_targets: BTreeSet<String>,
    fail_build: bool,
    build_calls: AtomicU64,
    run_calls: AtomicU64,
    specs: Mutex<Vec<CommandSpec>>,
    contexts: Mutex<Vec<FuzzRunContext>>,
}

impl FakeFuzzExecutor {
    /// 创建一个构建成功、不崩溃的执行器。
    pub fn new() -> Self {
        Self {
            crash_targets: BTreeSet::new(),
            fail_build: false,
            build_calls: AtomicU64::new(0),
            run_calls: AtomicU64::new(0),
            specs: Mutex::new(Vec::new()),
            contexts: Mutex::new(Vec::new()),
        }
    }

    /// 指定会崩溃的 target。
    pub fn with_crash_targets(
        mut self,
        targets: impl IntoIterator<Item = TargetId>,
    ) -> Self {
        self.crash_targets = targets
            .into_iter()
            .map(|target| target.as_str().to_string())
            .collect();
        self
    }

    /// 指定 `build` 是否失败（返回退出码 1）。
    pub fn with_build_failure(mut self, fail: bool) -> Self {
        self.fail_build = fail;
        self
    }

    /// `build` 被调用次数。
    pub fn build_calls(&self) -> u64 {
        self.build_calls.load(Ordering::SeqCst)
    }

    /// `run` 被调用次数。
    pub fn run_calls(&self) -> u64 {
        self.run_calls.load(Ordering::SeqCst)
    }

    /// 收到的全部 `CommandSpec`。
    pub fn recorded_specs(&self) -> Vec<CommandSpec> {
        lock(&self.specs).clone()
    }

    /// 收到的全部 `FuzzRunContext`。
    pub fn recorded_contexts(&self) -> Vec<FuzzRunContext> {
        lock(&self.contexts).clone()
    }

    fn make_report(&self, ctx: &FuzzRunContext) -> FuzzRunReport {
        let crashes_target = self.crash_targets.contains(ctx.target.as_str());
        let seconds = ctx.duration.as_secs().max(1);
        let mut instances = Vec::new();
        let mut crashes = Vec::new();
        let mut total_execs = 0u64;
        let mut total_new_units = 0u64;

        for index in 0..ctx.instances {
            let seed = fnv1a64(format!("{}:{index}", ctx.target).as_bytes());
            let execs = 1_000 + seed % 9_000;
            let new_units = 10 + u64::from(index);
            total_execs += execs;
            total_new_units += new_units;
            let id = InstanceId::new(format!("{}-{index}", ctx.target));

            let observation = if crashes_target && index == 0 {
                let artifact = ctx.artifact_root.join("crash-0");
                crashes.push(CrashArtifact {
                    path: artifact.clone(),
                    instance: id.clone(),
                    stack_hash: Some(format!("stack-{seed:016x}")),
                });
                TargetObservation::Crashed {
                    artifacts: vec![artifact],
                }
            } else {
                TargetObservation::Completed {
                    execs,
                    exec_per_sec: execs / seconds,
                    peak_rss_kb: 512 * 1024,
                    new_units,
                }
            };

            instances.push(InstanceReport {
                id,
                observation,
                execs,
                exec_per_sec: execs / seconds,
                peak_rss_kb: 512 * 1024,
                new_units,
            });
        }

        let union_new_units = total_new_units.saturating_sub(u64::from(ctx.instances) / 2);
        FuzzRunReport {
            target: ctx.target.clone(),
            instances,
            total_execs,
            total_exec_per_sec: total_execs / seconds,
            total_new_units,
            union_new_units,
            crashes,
            timeouts: 0,
        }
    }
}

impl Default for FakeFuzzExecutor {
    fn default() -> Self {
        Self::new()
    }
}

impl FuzzExecutor for FakeFuzzExecutor {
    fn build(
        &self,
        spec: &CommandSpec,
    ) -> impl std::future::Future<Output = Result<ProcessOutcome>> + Send {
        self.build_calls.fetch_add(1, Ordering::SeqCst);
        lock(&self.specs).push(spec.clone());
        let kind = if self.fail_build {
            ProcessKind::Exited(1)
        } else {
            ProcessKind::Exited(0)
        };
        let stderr_tail = if self.fail_build {
            "fake build failure".to_string()
        } else {
            String::new()
        };
        let outcome = ProcessOutcome {
            kind,
            duration: Duration::from_millis(1),
            stderr_tail,
            log_stats: None,
        };
        async move { Ok(outcome) }
    }

    fn run(
        &self,
        ctx: &FuzzRunContext,
    ) -> impl std::future::Future<Output = Result<FuzzRunReport>> + Send {
        self.run_calls.fetch_add(1, Ordering::SeqCst);
        lock(&self.contexts).push(ctx.clone());
        let report = self.make_report(ctx);
        async move { Ok(report) }
    }
}
