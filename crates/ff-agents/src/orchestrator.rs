//! 一轮的编排：Manager（LLM 调度器）+ 专家 agent（LLM 执行者）+ K 路并行。
//!
//! 结构照抄 FuzzAgent 的语义，按实测改了三处：
//!
//! - Manager 没有 `exit`、没有 `bash`、没有写盘能力，只能观察 + 派活；
//! - `send_agent_task` 同步阻塞：子 agent 跑完、过了自己的 exit 门控，Manager 才拿到结论；
//! - **`harness` 一次派活扇出 K 路并行会话**（各自独立历史、独立 id、独立编译），
//!   然后 `executor` 一次跑 K 路 campaign（各自独立 corpus），归因表按槽位分开。
//!
//! 轮间那条链永远是串行的：分析 → 生成(K 并行) → 编译(随生成) → 执行(K 并行) → 归因 → 下一轮。

use crate::campaign::{
    render_attribution, render_repair, CampaignPlan, CampaignResult, CampaignRunner, CampaignState,
};
use crate::environment::{AgentKind, Environment};
use crate::prompt;
use crate::session::{
    AgentSession, CompletionRule, SessionConfig, SessionOutcome, SessionStats, SubAgentRunner,
    ToolLlm,
};
use crate::tool::Toolbox;
use async_trait::async_trait;
use ff_core::FuzzForgeError;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

/// 一轮的配置。
#[derive(Debug, Clone)]
pub struct RoundConfig {
    pub crate_name: String,
    pub src: PathBuf,
    pub out: PathBuf,
    /// 每个 campaign 每片多少秒。
    pub campaign_budget_s: u64,
    /// 每路跑几片。
    pub slices: u32,
    /// 本轮扇出几路 harness / campaign（硬上限 12）。
    pub k: u32,
    pub agent_epochs: u32,
    pub manager_epochs: u32,
    /// 一轮的 token 硬上限。到线就**显式停止**并记录原因，不静默降级 K。
    pub max_round_tokens: u64,
}

impl RoundConfig {
    pub fn new(crate_name: impl Into<String>, src: impl Into<PathBuf>, out: impl Into<PathBuf>) -> Self {
        Self {
            crate_name: crate_name.into(),
            src: src.into(),
            out: out.into(),
            campaign_budget_s: 20,
            slices: 3,
            k: 8,
            agent_epochs: 16,
            manager_epochs: 12,
            max_round_tokens: 1_500_000,
        }
    }
}

/// 一次子 agent 运行的记录（lineage 的最小单元）。
#[derive(Debug, Clone)]
pub struct AgentRun {
    pub agent: String,
    pub epochs: u32,
    pub outcome: String,
    pub stats: SessionStats,
}

/// 一轮的汇总。
#[derive(Debug, Clone, Default)]
pub struct RoundReport {
    pub crate_name: String,
    pub manager_epochs: u32,
    pub manager_outcome: String,
    pub runs: Vec<AgentRun>,
    pub harness_files: Vec<PathBuf>,
    pub campaigns: usize,
    pub measured: usize,
    pub attribution: Vec<CampaignResult>,
    pub guidances: Vec<PathBuf>,
    pub tokens: u64,
    pub started_at: Option<SystemTime>,
    pub finished_at: Option<SystemTime>,
}

impl RoundReport {
    pub fn render(&self) -> String {
        let mut out = format!(
            "round: crate={} manager_epochs={} outcome={}\n",
            self.crate_name, self.manager_epochs, self.manager_outcome
        );
        out.push_str(&format!(
            "harnesses={} campaigns={} measured={} guidances={} tokens={}\n",
            self.harness_files.len(),
            self.campaigns,
            self.measured,
            self.guidances.len(),
            self.tokens
        ));
        if !self.attribution.is_empty() {
            out.push_str(&render_attribution(&self.attribution));
        }
        for r in &self.runs {
            out.push_str(&format!(
                "  - {}: epochs={} {} | {}\n",
                r.agent, r.epochs, r.outcome, r.stats
            ));
        }
        out
    }
}

/// 派活执行上下文。**可 Clone**，这样 K 路并行会话可以各自拥有所需的一切。
#[derive(Clone)]
struct Ctx {
    env: Environment,
    toolbox: Toolbox,
    llm: Arc<dyn ToolLlm>,
    src: PathBuf,
    out: PathBuf,
    crate_name: String,
    campaign_budget_s: u64,
    agent_epochs: u32,
}

impl Ctx {
    async fn run_agent(
        &self,
        kind: AgentKind,
        task: &str,
        id: &str,
    ) -> Result<AgentRun, String> {
        let src = self.src.display().to_string();
        let out = self.out.display().to_string();
        let (system, cfg) = match kind {
            AgentKind::Harness => (
                prompt::harness_prompt(
                    &self.crate_name,
                    &src,
                    &out,
                    id,
                    self.campaign_budget_s,
                ),
                SessionConfig {
                    max_epochs: self.agent_epochs,
                    max_token_len: 300_000,
                    completion: CompletionRule::ArtifactAndVerified {
                        tool: "compile_and_check_harness",
                    },
                    ..SessionConfig::default()
                },
            ),
            AgentKind::Executor => (
                prompt::executor_prompt(&self.crate_name, &out, self.campaign_budget_s),
                SessionConfig {
                    max_epochs: self.agent_epochs,
                    max_token_len: 250_000,
                    ..SessionConfig::default()
                },
            ),
            AgentKind::Coverage => (
                prompt::coverage_prompt(&self.crate_name, &src, &out, id),
                SessionConfig {
                    max_epochs: self.agent_epochs,
                    max_token_len: 250_000,
                    ..SessionConfig::default()
                },
            ),
            other => return Err(format!("本阶段只挂了 harness/executor/coverage，收到 {other:?}")),
        };
        let system = format!("{system}\n\n{}", prompt::RESPONSE_FORMAT);
        let registry = self.toolbox.build(kind);
        let started = SystemTime::now();
        let mut session = AgentSession::new(kind, self.env.clone(), registry, cfg, started);
        let outcome = session
            .run(self.llm.as_ref(), &system, task)
            .await
            .map_err(|e| format!("{kind:?} 会话失败: {e}"))?;
        let stats = session.stats();
        Ok(AgentRun {
            agent: format!("{kind:?}").to_lowercase(),
            epochs: stats.epochs,
            outcome: describe(&outcome),
            stats,
        })
    }
}

/// Manager 派活的实际执行者。
pub struct RoundDispatcher {
    cfg: RoundConfig,
    ctx: Ctx,
    campaign: Option<Arc<dyn CampaignRunner>>,
    runs: Mutex<Vec<AgentRun>>,
    attribution: Mutex<Vec<CampaignResult>>,
    spent_tokens: std::sync::atomic::AtomicU64,
    baseline: Baseline,
}

#[derive(Debug, Clone, Copy, Default)]
struct Baseline {
    harnesses: usize,
    guidances: usize,
}

impl RoundDispatcher {
    pub fn new(
        cfg: RoundConfig,
        llm: Arc<dyn ToolLlm>,
        command_runner: Arc<dyn crate::tool::CommandRunner>,
        campaign: Option<Arc<dyn CampaignRunner>>,
    ) -> Result<Self, FuzzForgeError> {
        let env = Environment::new(&cfg.out);
        env.ensure_layout()?;
        let toolbox = Toolbox::new(env.clone(), cfg.src.clone(), command_runner);
        let baseline = Baseline {
            harnesses: count_ext(&env.root().join("harnesses"), "rs"),
            guidances: count_ext(&env.root().join("coverage_guidance"), "md"),
        };
        let ctx = Ctx {
            env: env.clone(),
            toolbox,
            llm,
            src: cfg.src.clone(),
            out: cfg.out.clone(),
            crate_name: cfg.crate_name.clone(),
            campaign_budget_s: cfg.campaign_budget_s,
            agent_epochs: cfg.agent_epochs,
        };
        Ok(Self {
            cfg,
            ctx,
            campaign,
            runs: Mutex::new(Vec::new()),
            attribution: Mutex::new(Vec::new()),
            spent_tokens: std::sync::atomic::AtomicU64::new(0),
            baseline,
        })
    }

    /// 现有 harness 编号（无则 0001）。
    pub fn current_harness_id(&self) -> String {
        match list_harness_ids(&self.ctx.env.root().join("harnesses")).last() {
            Some(id) => id.clone(),
            None => "0001".to_string(),
        }
    }

    /// 下一个新编号。
    pub fn next_harness_id(&self) -> String {
        let max = list_harness_ids(&self.ctx.env.root().join("harnesses"))
            .iter()
            .filter_map(|id| id.parse::<u32>().ok())
            .max()
            .unwrap_or(0);
        format!("{:04}", max + 1)
    }

    fn record(&self, run: AgentRun) {
        self.spent_tokens.fetch_add(
            run.stats.total_tokens(),
            std::sync::atomic::Ordering::Relaxed,
        );
        if let Ok(mut runs) = self.runs.lock() {
            runs.push(run);
        }
    }

    /// 跑一轮：Manager 决定派谁，派活同步阻塞。
    pub async fn run_round(self: Arc<Self>) -> Result<RoundReport, FuzzForgeError> {
        let started_at = SystemTime::now();
        let reg = self.ctx.toolbox.build_manager();
        let cfg = SessionConfig {
            max_epochs: self.cfg.manager_epochs,
            max_token_len: 200_000,
            allow_exit: false,
            ..SessionConfig::default()
        };
        let mut session = AgentSession::manager(self.ctx.env.clone(), reg, cfg);
        let me: Arc<dyn SubAgentRunner> = self.clone();
        session.attach_subagents(me);

        let goal = format!(
            "在 crate `{}` 上完成一轮：① 派 `harness`（它会扇出 {} 路并行生成，各自写+编译）；\
             ② 派 `executor`（{k} 路 campaign 并发，各自独立 corpus）；\
             ③ 派 `coverage`（读归因表与源码，产出 coverage_guidance/harness_<id>_guidance.md）。\
             三件都出现在产物目录里，这一轮才算完成。",
            self.cfg.crate_name,
            self.cfg.k,
            k = self.cfg.k
        );
        let system = format!(
            "{}\n\n{}",
            prompt::manager_prompt(&goal),
            prompt::RESPONSE_FORMAT
        );
        let outcome = session
            .run(self.ctx.llm.as_ref(), &system, "开始本轮。先观察现状。")
            .await?;

        let runs = self.runs.lock().map(|g| g.clone()).unwrap_or_default();
        let attribution = self.attribution.lock().map(|g| g.clone()).unwrap_or_default();
        let measured = attribution
            .iter()
            .filter(|r| r.state == CampaignState::Measured)
            .count();
        let tokens = session.stats().total_tokens()
            + runs.iter().map(|r| r.stats.total_tokens()).sum::<u64>();

        Ok(RoundReport {
            crate_name: self.cfg.crate_name.clone(),
            manager_epochs: session.stats().epochs,
            manager_outcome: describe(&outcome),
            runs,
            harness_files: list_ext(&self.ctx.env.root().join("harnesses"), "rs"),
            campaigns: attribution.len(),
            measured,
            attribution,
            guidances: list_ext(&self.ctx.env.root().join("coverage_guidance"), "md"),
            tokens,
            started_at: Some(started_at),
            finished_at: Some(SystemTime::now()),
        })
    }

    /// 扇出 K 路 harness 会话。每路独立上下文、独立 id、独立编译。
    async fn harness_fanout(&self, task: &str) -> Result<String, String> {
        let k = self.cfg.k.clamp(1, 12);
        let base = self
            .next_harness_id()
            .parse::<u32>()
            .map_err(|e| format!("编号解析失败: {e}"))?;

        let mut set = tokio::task::JoinSet::new();
        for slot in 0..k {
            let id = format!("{:04}", base + slot);
            let ctx = self.ctx.clone();
            let task = format!(
                "{task}\n\n[本路] 你是本轮 {k} 路并行生成中的第 {}/{k} 路，harness_id 固定为 `{id}`。\
                 只负责这一路：独立读源码、独立写 `harnesses/harness_{id}.rs`、独立编译。\
                 尽量选一组与其他路不重叠的 API（不知道别人选了什么，就选你判断最能展开状态的）。\
                 在 exit 的 reason 里**明确写出你覆盖的 API 组**，后续归因要靠它。",
                slot + 1
            );
            set.spawn(async move { ctx.run_agent(AgentKind::Harness, &task, &id).await });
        }

        let mut ok = Vec::new();
        let mut bad = Vec::new();
        while let Some(joined) = set.join_next().await {
            match joined {
                Ok(Ok(run)) => {
                    let exited = run.outcome.starts_with("exited");
                    self.record(run.clone());
                    if exited {
                        ok.push(run);
                    } else {
                        bad.push(run);
                    }
                }
                Ok(Err(e)) => {
                    let run = AgentRun {
                        agent: "harness".to_string(),
                        epochs: 0,
                        outcome: format!("派活失败: {e}"),
                        stats: SessionStats::default(),
                    };
                    self.record(run.clone());
                    bad.push(run);
                }
                Err(e) => {
                    let run = AgentRun {
                        agent: "harness".to_string(),
                        epochs: 0,
                        outcome: format!("任务 panic: {e}"),
                        stats: SessionStats::default(),
                    };
                    self.record(run.clone());
                    bad.push(run);
                }
            }
        }
        Ok(format!(
            "已扇出 {k} 路 harness：正常退出 {} / 未完成 {}。",
            ok.len(),
            bad.len()
        ))
    }

    /// 编译清扫：把缺二进制或二进制比源码旧的 harness 重新编译。
    ///
    /// 为什么必须做：K 路并行时，某一路可能在编译后又改了源码（或压根没编译成功），
    /// 直接跳过就是**静默降级**——我们会以为它"没跑"，其实是"没被允许跑"。
    async fn compile_sweep(&self) -> (Vec<String>, Vec<(String, String)>) {
        let root = self.ctx.env.root();
        let mut ready = Vec::new();
        let mut failed = Vec::new();
        for id in list_harness_ids(&root.join("harnesses")) {
            let source = root.join("harnesses").join(format!("harness_{id}.rs"));
            let binary = self
                .ctx
                .src
                .join("fuzz/target/x86_64-unknown-linux-gnu/release")
                .join(format!("harness_{id}"));
            let fresh = match (
                std::fs::metadata(&binary).and_then(|m| m.modified()),
                std::fs::metadata(&source).and_then(|m| m.modified()),
            ) {
                (Ok(b), Ok(s)) => b >= s,
                _ => false,
            };
            if fresh {
                ready.push(id);
                continue;
            }
            let sandbox = crate::tool::FileSandbox::new(
                self.ctx.env.clone(),
                AgentKind::Harness,
                self.ctx.src.clone(),
            );
            let tool = crate::tool_rust::CompileHarnessTool::new(
                sandbox,
                std::sync::Arc::clone(&self.ctx.toolbox.runner),
            );
            let args = serde_json::json!({ "harness_id": id });
            match crate::tool::Tool::invoke(&tool, &args).await {
                Ok(_) => ready.push(id),
                Err(e) => {
                    let detail: Vec<&str> = e.0.lines().take(3).collect();
                    failed.push((id, detail.join(" / ")));
                }
            }
        }
        (ready, failed)
    }

    /// 组装 K 路 campaign 计划（只挑已编译且新鲜的 harness）。
    fn build_plans(&self) -> Vec<CampaignPlan> {
        let root = self.ctx.env.root();
        let mut plans = Vec::new();
        for id in list_harness_ids(&root.join("harnesses")) {
            let source = root.join("harnesses").join(format!("harness_{id}.rs"));
            let binary = self
                .ctx
                .src
                .join("fuzz/target/x86_64-unknown-linux-gnu/release")
                .join(format!("harness_{id}"));
            if !binary.is_file() {
                continue;
            }
            let newer = match (
                std::fs::metadata(&binary).and_then(|m| m.modified()),
                std::fs::metadata(&source).and_then(|m| m.modified()),
            ) {
                (Ok(b), Ok(s)) => b >= s,
                _ => false,
            };
            if !newer {
                continue;
            }
            let work = root.join("fuzzers").join(format!("fuzzer_{id}"));
            let corpus = work.join("corpus");
            let merged = root.join("corpus_merged");
            if merged.is_dir() {
                let _ = copy_corpus(&merged, &corpus);
            }
            plans.push(CampaignPlan {
                id,
                binary,
                cwd: self.ctx.src.join("fuzz"),
                corpus,
                artifacts: work.join("crashes"),
                log_dir: work.join("logs"),
                duration_secs: self.cfg.campaign_budget_s,
                slices: self.cfg.slices,
                dictionary: None,
            });
        }
        plans
    }

    /// 跑一轮 campaign：并发执行 + 写归因表 + 写 Repair 指令。
    async fn run_campaign_set(&self) -> Result<String, String> {
        let runner = match &self.campaign {
            Some(r) => Arc::clone(r),
            None => {
                return Err(
                    "没有注入 CampaignRunner：K 路执行需要 ff-cli 的实现，不允许静默退回单路"
                        .to_string(),
                )
            }
        };
        let (ready, failed) = self.compile_sweep().await;
        if ready.is_empty() {
            return Err(format!(
                "没有任何可编译的 harness（编译淘汰 {} 个）",
                failed.len()
            ));
        }
        let plans = self.build_plans();
        if plans.is_empty() {
            return Err("编译清扫后仍没有可跑的 harness".to_string());
        }
        let k = plans.len();
        let results = runner.run_set(plans).await?;
        let measured = results
            .iter()
            .filter(|r| r.state == CampaignState::Measured)
            .count();

        let root = self.ctx.env.root();
        let mut attribution = render_attribution(&results);
        if !failed.is_empty() {
            attribution.push_str(&format!("\n## 编译淘汰（{} 个）\n\n", failed.len()));
            for (id, err) in &failed {
                attribution.push_str(&format!("- `{id}`：{err}\n"));
            }
        }
        let path = root.join("attribution.md");
        std::fs::write(&path, attribution.as_bytes())
            .map_err(|e| format!("写归因表失败: {e}"))?;

        let repair_dir = root.join("crash_reports");
        std::fs::create_dir_all(&repair_dir).map_err(|e| format!("建 crash_reports 失败: {e}"))?;
        let mut repairs = 0;
        for r in results.iter().filter(|r| r.state != CampaignState::Measured) {
            let p = repair_dir.join(format!("repair_{}.md", r.id));
            std::fs::write(&p, render_repair(r).as_bytes())
                .map_err(|e| format!("写 Repair 指令失败: {e}"))?;
            repairs += 1;
        }
        if let Ok(mut slot) = self.attribution.lock() {
            *slot = results.clone();
        }
        Ok(format!(
            "跑了 {k} 路 campaign：测量成功 {measured} / 失败 {}，Repair 指令 {repairs} 份。归因表 `{}`。",
            k - measured,
            path.display()
        ))
    }
}

#[async_trait]
impl SubAgentRunner for RoundDispatcher {
    async fn dispatch(&self, agent: &str, task: &str) -> Result<String, String> {
        if self.round_budget_exhausted() {
            let spent = self
                .spent_tokens
                .load(std::sync::atomic::Ordering::Relaxed);
            return Err(format!(
                "本轮 token 预算已用尽（{spent}/{}），不再派活",
                self.cfg.max_round_tokens
            ));
        }
        match agent.trim().to_ascii_lowercase().replace(['-', ' '], "_").as_str() {
            "harness" | "harnessgeneratoragent" | "harness_generator" | "harnessagent" => {
                self.harness_fanout(task).await
            }
            "executor" | "fuzzer_executor" | "fuzzerexecutoragent" | "fuzzer" => {
                self.run_campaign_set().await
            }
            "coverage" | "coverage_analyzer" | "coverageanalyzeragent" | "coverageagent" => {
                let id = self.current_harness_id();
                let run = self
                    .ctx
                    .run_agent(AgentKind::Coverage, task, &id)
                    .await?;
                let outcome = run.outcome.clone();
                self.record(run);
                Ok(outcome)
            }
            other => Err(format!(
                "未知 agent `{other}`。本轮可派：harness / executor / coverage"
            )),
        }
    }

    fn round_budget_exhausted(&self) -> bool {
        self.spent_tokens.load(std::sync::atomic::Ordering::Relaxed)
            >= self.cfg.max_round_tokens
    }

    fn round_complete(&self) -> bool {
        let measured = self
            .attribution
            .lock()
            .map(|g| g.iter().filter(|r| r.state == CampaignState::Measured).count())
            .unwrap_or(0);
        count_ext(&self.ctx.env.root().join("harnesses"), "rs") > self.baseline.harnesses
            && measured > 0
            && count_ext(&self.ctx.env.root().join("coverage_guidance"), "md") > self.baseline.guidances
    }
}

fn describe(outcome: &SessionOutcome) -> String {
    match outcome {
        SessionOutcome::Exited { reason, forced, .. } => {
            if reason.trim().is_empty() {
                format!("exited(forced={forced})")
            } else {
                format!("exited: {reason}")
            }
        }
        SessionOutcome::TokenExceeded { tokens, .. } => format!("token 上限打断（{tokens}）"),
        SessionOutcome::EpochsExhausted { .. } => "轮次耗尽".to_string(),
        SessionOutcome::GoalReached { .. } => "本轮目标达成".to_string(),
        SessionOutcome::Stopped { reason, .. } => format!("预算停止：{reason}"),
    }
}

fn list_harness_ids(dir: &Path) -> Vec<String> {
    let mut ids = Vec::new();
    if let Ok(it) = std::fs::read_dir(dir) {
        for e in it.flatten() {
            let name = e.file_name().to_string_lossy().to_string();
            if let Some(rest) = name.strip_prefix("harness_") {
                if let Some(id) = rest.strip_suffix(".rs") {
                    ids.push(id.to_string());
                }
            }
        }
    }
    ids.sort();
    ids
}

fn copy_corpus(src: &Path, dst: &Path) -> Result<u64, FuzzForgeError> {
    std::fs::create_dir_all(dst).map_err(|e| FuzzForgeError::io(dst, e))?;
    let mut n = 0;
    if let Ok(it) = std::fs::read_dir(src) {
        for e in it.flatten() {
            let p = e.path();
            if !p.is_file() {
                continue;
            }
            if let Some(name) = p.file_name() {
                let to = dst.join(name);
                if to.exists() {
                    continue;
                }
                std::fs::copy(&p, &to).map_err(|e| FuzzForgeError::io(&p, e))?;
                n += 1;
            }
        }
    }
    Ok(n)
}

fn count_ext(dir: &Path, ext: &str) -> usize {
    list_ext(dir, ext).len()
}

fn list_ext(dir: &Path, ext: &str) -> Vec<PathBuf> {
    let mut out = Vec::new();
    if let Ok(it) = std::fs::read_dir(dir) {
        for e in it.flatten() {
            let p = e.path();
            if p.extension().map(|x| x == ext).unwrap_or(false) {
                out.push(p);
            }
        }
    }
    out.sort();
    out
}

/// 兼容旧调用：一轮默认切片时长。
pub fn default_slice_duration(secs: u64) -> Duration {
    Duration::from_secs(secs)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::campaign::{CampaignResult, CampaignState};
    use crate::tool::{ShellOutput, ShellSpec};
    use ff_core::{FuzzForgeError, ToolCall, ToolRequest, ToolResponse};
    use serde_json::json;
    use std::collections::BTreeMap;

    /// 按工具表 + 任务文本判断"我在跟谁说话"。
    fn role_of(req: &ToolRequest) -> String {
        let names: Vec<&str> = req.tools.iter().map(|t| t.name.as_str()).collect();
        if names.contains(&"send_agent_task") {
            return "manager".to_string();
        }
        if names.contains(&"generate_coverage_guidance_report") {
            return "coverage".to_string();
        }
        if names.contains(&"compile_and_check_harness") {
            // K 路扇出：从 system prompt 里的"本次编号："取槽位号
            let system = req
                .messages
                .iter()
                .find_map(|m| match m {
                    ff_core::ChatMessage::System { content } => Some(content.clone()),
                    _ => None,
                })
                .unwrap_or_default();
            if let Some(idx) = system.find("本次编号：") {
                let tail = &system[idx + "本次编号：".len()..];
                let id: String = tail
                    .chars()
                    .skip_while(|c| !c.is_ascii_digit())
                    .take_while(|c| c.is_ascii_digit())
                    .collect();
                if !id.is_empty() {
                    return format!("harness_{id}");
                }
            }
            return "harness".to_string();
        }
        "unknown".to_string()
    }

    struct RoleLlm {
        scripts: BTreeMap<String, Vec<ToolResponse>>,
        cursor: Mutex<BTreeMap<String, usize>>,
        prompts: Mutex<Vec<(String, ToolRequest)>>,
    }

    impl RoleLlm {
        fn new() -> Self {
            Self {
                scripts: BTreeMap::new(),
                cursor: Mutex::new(BTreeMap::new()),
                prompts: Mutex::new(Vec::new()),
            }
        }

        fn with(mut self, role: &str, steps: Vec<ToolResponse>) -> Self {
            self.scripts.insert(role.to_string(), steps);
            self
        }
    }

    #[async_trait]
    impl ToolLlm for RoleLlm {
        async fn complete_tools(&self, req: ToolRequest) -> Result<ToolResponse, FuzzForgeError> {
            let role = role_of(&req);
            if let Ok(mut p) = self.prompts.lock() {
                p.push((role.clone(), req));
            }
            let mut cur = self
                .cursor
                .lock()
                .map_err(|_| FuzzForgeError::Llm("cursor poisoned".into()))?;
            let idx = cur.entry(role.clone()).or_insert(0);
            let reply = self.scripts.get(&role).and_then(|v| v.get(*idx)).cloned();
            *idx += 1;
            Ok(reply.unwrap_or(ToolResponse {
                text: "(脚本用尽)".to_string(),
                tool_calls: Vec::new(),
                prompt_tokens: 1,
                completion_tokens: 1,
            }))
        }
    }

    fn resp(calls: Vec<ToolCall>) -> ToolResponse {
        ToolResponse {
            text: String::new(),
            tool_calls: calls,
            prompt_tokens: 12,
            completion_tokens: 8,
        }
    }

    fn tc(name: &str, args: serde_json::Value) -> ToolCall {
        ToolCall {
            id: format!("call_{name}_{}", args),
            name: name.to_string(),
            arguments: args.to_string(),
        }
    }

    /// 假命令行：看到 `fuzz build` 就把目标二进制造出来。
    struct FakeCmd {
        seen: Mutex<Vec<String>>,
    }

    #[async_trait]
    impl crate::tool::CommandRunner for FakeCmd {
        async fn run(&self, spec: &ShellSpec) -> Result<ShellOutput, String> {
            self.seen.lock().expect("seen").push(spec.command.clone());
            if spec.command.contains("fuzz build") {
                if let Some(id) = spec.command.split_whitespace().last() {
                    if let Some(num) = id.strip_prefix("harness_") {
                        let bin = spec
                            .cwd
                            .join("target/x86_64-unknown-linux-gnu/release")
                            .join(format!("harness_{num}"));
                        std::fs::create_dir_all(bin.parent().expect("parent")).expect("dir");
                        std::fs::write(&bin, "#!/bin/true\n").expect("bin");
                    }
                }
            }
            Ok(ShellOutput {
                status: 0,
                stdout: "Finished".to_string(),
                stderr: String::new(),
                timed_out: false,
                elapsed_ms: 5,
            })
        }
    }

    /// 假 campaign runner：0002 号必定崩，其余测到覆盖。
    struct FakeCampaign {
        calls: Mutex<Vec<usize>>,
    }

    #[async_trait]
    impl CampaignRunner for FakeCampaign {
        async fn run_set(&self, plans: Vec<CampaignPlan>) -> Result<Vec<CampaignResult>, String> {
            self.calls.lock().expect("calls").push(plans.len());
            Ok(plans
                .iter()
                .map(|p| {
                    if p.id == "0002" {
                        CampaignResult {
                            id: p.id.clone(),
                            state: CampaignState::Aborted,
                            execs: 2,
                            coverage: None,
                            features: None,
                            corpus_files: 0,
                            crashes: vec![PathBuf::from("/tmp/crash-0a")],
                            panic_at: Some("/src/array_string.rs:374:21".to_string()),
                            plateau: None,
                        }
                    } else {
                        CampaignResult {
                            id: p.id.clone(),
                            state: CampaignState::Measured,
                            execs: 4_000_000,
                            coverage: Some(498),
                            features: Some(2635),
                            corpus_files: 581,
                            crashes: Vec::new(),
                            panic_at: None,
                            plateau: None,
                        }
                    }
                })
                .collect())
        }
    }

    struct Fx {
        cfg: RoundConfig,
        base: PathBuf,
    }

    fn fixture(tag: &str, k: u32) -> Fx {
        let base = std::env::temp_dir().join(format!(
            "ff-round-{tag}-{}-{:?}",
            std::process::id(),
            SystemTime::now()
        ));
        let _ = std::fs::remove_dir_all(&base);
        let src = base.join("arrayvec");
        std::fs::create_dir_all(src.join("src")).expect("src");
        std::fs::write(src.join("src/lib.rs"), "pub struct ArrayVec<const N: usize>;\n").expect("lib");
        std::fs::create_dir_all(src.join("fuzz/fuzz_targets")).expect("fuzz");
        std::fs::write(
            src.join("fuzz/Cargo.toml"),
            "[package]\nname = \"arrayvec-fuzz\"\n",
        )
        .expect("manifest");
        let mut cfg = RoundConfig::new("arrayvec", &src, base.join("out"));
        cfg.k = k;
        cfg.slices = 1;
        Fx { cfg, base }
    }

    fn harness_scripts(id: &str) -> Vec<ToolResponse> {
        vec![
            resp(vec![tc(
                "write_file",
                json!({"path": format!("harnesses/harness_{id}.rs"),
                       "content": "#![no_main]\nuse libfuzzer_sys::fuzz_target;\nfuzz_target!(|d: &[u8]| { let _ = d; });\n"}),
            )]),
            resp(vec![tc("compile_and_check_harness", json!({"harness_id": id}))]),
            resp(vec![tc("exit", json!({"reason": format!("harness_{id} 覆盖 ArrayVec::push/truncate")}))]),
        ]
    }

    #[tokio::test]
    async fn one_round_fans_out_two_harnesses_and_attributes_per_slot() {
        let fx = fixture("fanout", 2);
        let llm = Arc::new(
            RoleLlm::new()
                .with(
                    "manager",
                    vec![
                        resp(vec![tc(
                            "send_agent_task",
                            json!({"agent_name": "harness", "task_description": "生成 2 路 harness"}),
                        )]),
                        resp(vec![tc(
                            "send_agent_task",
                            json!({"agent_name": "executor", "task_description": "跑 2 路 campaign"}),
                        )]),
                        resp(vec![tc(
                            "send_agent_task",
                            json!({"agent_name": "coverage", "task_description": "产出 guidance"}),
                        )]),
                    ],
                )
                .with("harness_0001", harness_scripts("0001"))
                .with("harness_0002", harness_scripts("0002"))
                .with(
                    "coverage",
                    vec![
                        resp(vec![tc(
                            "generate_coverage_guidance_report",
                            json!({"harness_id": "0001", "content": "# 下一轮\n- 目标 API: ArrayVec::retain\n- helper: push 到满\n- 参数: 隔一个 false\n"}),
                        )]),
                        resp(vec![tc("exit", json!({"reason": "guidance 已落盘"}))]),
                    ],
                ),
        );
        let cmd = Arc::new(FakeCmd {
            seen: Mutex::new(Vec::new()),
        });
        let campaign = Arc::new(FakeCampaign {
            calls: Mutex::new(Vec::new()),
        });
        let disp = Arc::new(
            RoundDispatcher::new(
                fx.cfg.clone(),
                llm.clone(),
                cmd.clone(),
                Some(campaign.clone()),
            )
            .expect("dispatcher"),
        );
        let report = disp.run_round().await.expect("round");

        assert_eq!(report.manager_outcome, "本轮目标达成", "{}", report.render());
        assert_eq!(report.harness_files.len(), 2, "K=2 应产出两个 harness: {}", report.render());
        assert_eq!(report.campaigns, 2);
        assert_eq!(report.measured, 1, "一路崩了，只该算 1 路测量成功");
        assert_eq!(campaign.calls.lock().expect("calls").len(), 1, "campaign-set 只该调一次");
        assert_eq!(report.attribution.len(), 2);
        assert_eq!(report.guidances.len(), 1);

        // 归因表与 Repair 指令都要落盘
        let attr = std::fs::read_to_string(fx.base.join("out/attribution.md")).expect("attribution");
        assert!(attr.contains("| 0001 | Measured |"), "{attr}");
        assert!(attr.contains("| 0002 | Aborted |"), "{attr}");
        let repair = fx.base.join("out/crash_reports/repair_0002.md");
        assert!(repair.is_file(), "崩溃槽位必须产出 Repair 指令");
        let repair_text = std::fs::read_to_string(repair).expect("repair");
        assert!(repair_text.contains("array_string.rs:374:21"), "{repair_text}");
    }

    #[tokio::test]
    async fn executor_without_campaign_runner_is_a_hard_error() {
        let fx = fixture("norunner", 1);
        let llm = Arc::new(RoleLlm::new());
        let cmd = Arc::new(FakeCmd {
            seen: Mutex::new(Vec::new()),
        });
        let disp = RoundDispatcher::new(fx.cfg.clone(), llm, cmd, None).expect("dispatcher");
        let err = disp.dispatch("executor", "跑一轮").await.expect_err("应报错");
        assert!(err.contains("没有注入 CampaignRunner"), "{err}");
    }

    #[tokio::test]
    async fn unknown_agent_name_is_rejected_not_silently_ignored() {
        let fx = fixture("unknown", 1);
        let llm = Arc::new(RoleLlm::new());
        let cmd = Arc::new(FakeCmd {
            seen: Mutex::new(Vec::new()),
        });
        let disp = RoundDispatcher::new(fx.cfg.clone(), llm, cmd, None).expect("dispatcher");
        let err = disp.dispatch("builder", "给我盖楼").await.expect_err("应拒绝");
        assert!(err.contains("未知 agent"), "{err}");
    }

    #[tokio::test]
    async fn budget_exhaustion_stops_the_round_explicitly() {
        let fx = fixture("budget", 1);
        let mut cfg = fx.cfg.clone();
        // 一轮上限设得很小：harness 跑完就必然超线
        cfg.max_round_tokens = 30;
        let llm = Arc::new(
            RoleLlm::new()
                .with(
                    "manager",
                    vec![
                        resp(vec![tc(
                            "send_agent_task",
                            json!({"agent_name": "harness", "task_description": "生成 harness"}),
                        )]),
                        resp(vec![tc(
                            "send_agent_task",
                            json!({"agent_name": "executor", "task_description": "跑 campaign"}),
                        )]),
                        resp(vec![tc(
                            "send_agent_task",
                            json!({"agent_name": "coverage", "task_description": "产出 guidance"}),
                        )]),
                    ],
                )
                .with("harness_0001", harness_scripts("0001")),
        );
        let cmd = Arc::new(FakeCmd {
            seen: Mutex::new(Vec::new()),
        });
        let campaign = Arc::new(FakeCampaign {
            calls: Mutex::new(Vec::new()),
        });
        let disp = Arc::new(
            RoundDispatcher::new(cfg, llm, cmd, Some(campaign)).expect("dispatcher"),
        );
        let report = disp.run_round().await.expect("round");
        assert!(
            report.manager_outcome.contains("预算停止"),
            "预算到线必须显式停止，而不是继续烧：{}",
            report.render()
        );
        assert_eq!(report.measured, 0, "没跑 campaign 就不该有测量结果");
    }

    #[tokio::test]
    async fn round_without_guidance_is_not_complete() {
        let fx = fixture("noguide", 1);
        let llm = Arc::new(
            RoleLlm::new()
                .with(
                    "manager",
                    vec![
                        resp(vec![tc(
                            "send_agent_task",
                            json!({"agent_name": "harness", "task_description": "生成 harness"}),
                        )]),
                        resp(vec![tc(
                            "send_agent_task",
                            json!({"agent_name": "executor", "task_description": "跑 campaign"}),
                        )]),
                    ],
                )
                .with("harness_0001", harness_scripts("0001")),
        );
        let cmd = Arc::new(FakeCmd {
            seen: Mutex::new(Vec::new()),
        });
        let campaign = Arc::new(FakeCampaign {
            calls: Mutex::new(Vec::new()),
        });
        let disp = Arc::new(
            RoundDispatcher::new(fx.cfg.clone(), llm, cmd, Some(campaign)).expect("dispatcher"),
        );
        let report = disp.run_round().await.expect("round");
        assert_eq!(report.manager_outcome, "轮次耗尽", "{}", report.render());
        assert_eq!(report.guidances.len(), 0);
        assert_eq!(report.measured, 1);
    }
}
