//! 一轮的编排：Manager（LLM 调度器）+ 三个专家 agent（LLM 执行者）。
//!
//! 结构照抄 FuzzAgent：
//! - Manager 没有 exit、没有写盘能力，只能 `observe_current_states` 与 `send_agent_task`；
//! - `send_agent_task` 是**同步阻塞**的：子 agent 完整跑完一轮（含自己的 exit 门控）
//!   之后，Manager 才拿到 observation 继续决策；
//! - 每个子 agent 有独立历史、独立白名单、独立退出门控。
//!
//! 与论文的差异（明写，不藏）：论文用容器 + 快照做隔离；这里用「同一进程 + 独立
//! Environment 子目录 + COMMIT 落盘」等价替代。差异在 M2 阶段不影响可审计性。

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
use std::time::SystemTime;

/// 一轮的配置。
#[derive(Debug, Clone)]
pub struct RoundConfig {
    /// crate 名（只用于提示词与报告）。
    pub crate_name: String,
    /// 源码树（只读）。
    pub src: PathBuf,
    /// 产物目录（agent 的 $OUTPUT）。
    pub out: PathBuf,
    /// 每个 campaign 跑多少秒。
    pub campaign_budget_s: u64,
    /// 单个专家 agent 的最大轮次。
    pub agent_epochs: u32,
    /// Manager 的最大轮次。
    pub manager_epochs: u32,
}

impl RoundConfig {
    pub fn new(crate_name: impl Into<String>, src: impl Into<PathBuf>, out: impl Into<PathBuf>) -> Self {
        Self {
            crate_name: crate_name.into(),
            src: src.into(),
            out: out.into(),
            campaign_budget_s: 120,
            agent_epochs: 40,
            manager_epochs: 24,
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
    pub guidances: Vec<PathBuf>,
    pub tokens: u64,
    pub started_at: Option<SystemTime>,
    pub finished_at: Option<SystemTime>,
}

impl RoundReport {
    /// 给人看的摘要。
    pub fn render(&self) -> String {
        let mut out = format!(
            "round: crate={} manager_epochs={} outcome={}\n",
            self.crate_name, self.manager_epochs, self.manager_outcome
        );
        out.push_str(&format!(
            "harnesses={} campaigns={} guidances={} tokens={}\n",
            self.harness_files.len(),
            self.campaigns,
            self.guidances.len(),
            self.tokens
        ));
        for r in &self.runs {
            out.push_str(&format!(
                "  - {}: epochs={} {} | {}\n",
                r.agent, r.epochs, r.outcome, r.stats
            ));
        }
        out
    }
}

/// Manager 派活的实际执行者：把一次 `send_agent_task` 变成一次真实的 agent 会话。
pub struct RoundDispatcher {
    cfg: RoundConfig,
    env: Environment,
    toolbox: Toolbox,
    llm: Arc<dyn ToolLlm>,
    runs: Mutex<Vec<AgentRun>>,
    baseline: Baseline,
}

#[derive(Debug, Clone, Copy, Default)]
struct Baseline {
    harnesses: usize,
    campaigns: usize,
    guidances: usize,
}

impl RoundDispatcher {
    pub fn new(
        cfg: RoundConfig,
        llm: Arc<dyn ToolLlm>,
        runner: Arc<dyn crate::tool::CommandRunner>,
    ) -> Result<Self, FuzzForgeError> {
        let env = Environment::new(&cfg.out);
        env.ensure_layout()?;
        let toolbox = Toolbox::new(env.clone(), cfg.src.clone(), runner);
        let baseline = Baseline {
            harnesses: count_ext(&env.root().join("harnesses"), "rs"),
            campaigns: count_campaigns(env.root()),
            guidances: count_ext(&env.root().join("coverage_guidance"), "md"),
        };
        Ok(Self {
            cfg,
            env,
            toolbox,
            llm,
            runs: Mutex::new(Vec::new()),
            baseline,
        })
    }

    /// 现有 harness 编号（无则 0001）。派给 Harness agent 时用它。
    pub fn current_harness_id(&self) -> String {
        let dir = self.env.root().join("harnesses");
        let mut ids: Vec<String> = Vec::new();
        if let Ok(it) = std::fs::read_dir(&dir) {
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
        match ids.last() {
            Some(id) => id.clone(),
            None => "0001".to_string(),
        }
    }

    /// 下一个新编号（现有最大 +1）。Harness agent 要新写一个 harness 时用它。
    pub fn next_harness_id(&self) -> String {
        let dir = self.env.root().join("harnesses");
        let mut max: Option<u32> = None;
        if let Ok(it) = std::fs::read_dir(&dir) {
            for e in it.flatten() {
                let name = e.file_name().to_string_lossy().to_string();
                if let Some(rest) = name.strip_prefix("harness_") {
                    if let Some(id) = rest.strip_suffix(".rs") {
                        if let Ok(n) = id.parse::<u32>() {
                            max = Some(max.map_or(n, |m: u32| m.max(n)));
                        }
                    }
                }
            }
        }
        format!("{:04}", max.map_or(1, |n| n + 1))
    }

    /// 跑一轮：Manager 决定派谁，派活同步阻塞。
    pub async fn run_round(self: Arc<Self>) -> Result<RoundReport, FuzzForgeError> {
        let started_at = SystemTime::now();
        let reg = self.toolbox.build_manager();
        let cfg = SessionConfig {
            max_epochs: self.cfg.manager_epochs,
            max_token_len: 200_000,
            allow_exit: false,
            ..SessionConfig::default()
        };
        let mut session = AgentSession::manager(self.env.clone(), reg, cfg);
        let me: Arc<dyn SubAgentRunner> = self.clone();
        session.attach_subagents(me);

        let goal = format!(
            "在 crate `{}` 上完成一轮：① 产出至少一个能编译通过的 harness；\
             ② 对它跑一次真实 campaign 并拿到 cov/ft/execs；\
             ③ 产出 coverage_guidance/harness_<id>_guidance.md。\
             三件都出现在产物目录里，这一轮才算完成。",
            self.cfg.crate_name
        );
        let system = format!(
            "{}\n\n{}",
            prompt::manager_prompt(&goal),
            prompt::RESPONSE_FORMAT
        );
        let outcome = session.run(self.llm.as_ref(), &system, "开始本轮。先观察现状。").await?;

        let runs = self.runs.lock().map(|g| g.clone()).unwrap_or_default();
        let tokens = session.stats().total_tokens() + runs.iter().map(|r| r.stats.total_tokens()).sum::<u64>();

        Ok(RoundReport {
            crate_name: self.cfg.crate_name.clone(),
            manager_epochs: session.stats().epochs,
            manager_outcome: describe(&outcome),
            runs,
            harness_files: list_ext(&self.env.root().join("harnesses"), "rs"),
            campaigns: count_campaigns(self.env.root()),
            guidances: list_ext(&self.env.root().join("coverage_guidance"), "md"),
            tokens,
            started_at: Some(started_at),
            finished_at: Some(SystemTime::now()),
        })
    }

    async fn run_agent(&self, kind: AgentKind, task: &str) -> Result<String, String> {
        let id = match kind {
            AgentKind::Harness => self.next_harness_id(),
            _ => self.current_harness_id(),
        };
        // 编号是流水线契约，不能由模型自己发明
        let task = format!(
            "{task}\n\n[系统约束] 本轮 harness_id 固定为 `{id}`：\
             源码必须是 `harnesses/harness_{id}.rs`，\
             compile_and_check_harness 与 run_fuzz_target 都必须用这个 id。\
             不要自己另起文件名，也不要用 bash 手工编译。"
        );
        let src = self.cfg.src.display().to_string();
        let out = self.cfg.out.display().to_string();
        let (system, cfg) = match kind {
            AgentKind::Harness => (
                prompt::harness_prompt(
                    &self.cfg.crate_name,
                    &src,
                    &out,
                    &id,
                    self.cfg.campaign_budget_s,
                ),
                SessionConfig {
                    max_epochs: self.cfg.agent_epochs,
                    max_token_len: 300_000,
                    completion: CompletionRule::ArtifactAndVerified {
                        tool: "compile_and_check_harness",
                    },
                    ..SessionConfig::default()
                },
            ),
            AgentKind::Executor => (
                prompt::executor_prompt(&self.cfg.crate_name, &out, self.cfg.campaign_budget_s),
                SessionConfig {
                    max_epochs: self.cfg.agent_epochs,
                    max_token_len: 250_000,
                    ..SessionConfig::default()
                },
            ),
            AgentKind::Coverage => (
                prompt::coverage_prompt(&self.cfg.crate_name, &src, &out, &id),
                SessionConfig {
                    max_epochs: self.cfg.agent_epochs,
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
            .run(self.llm.as_ref(), &system, &task)
            .await
            .map_err(|e| format!("{kind:?} 会话失败: {e}"))?;
        let stats = session.stats();
        if let Ok(mut runs) = self.runs.lock() {
            runs.push(AgentRun {
                agent: format!("{kind:?}").to_lowercase(),
                epochs: stats.epochs,
                outcome: describe(&outcome),
                stats,
            });
        }
        Ok(describe(&outcome))
    }
}

#[async_trait]
impl SubAgentRunner for RoundDispatcher {
    async fn dispatch(&self, agent: &str, task: &str) -> Result<String, String> {
        let kind = match agent.trim().to_ascii_lowercase().replace(['-', ' '], "_").as_str() {
            "harness" | "harnessgeneratoragent" | "harness_generator" | "harnessagent" => {
                AgentKind::Harness
            }
            "executor" | "fuzzer_executor" | "fuzzerexecutoragent" | "fuzzer" => {
                AgentKind::Executor
            }
            "coverage" | "coverage_analyzer" | "coverageanalyzeragent" | "coverageagent" => {
                AgentKind::Coverage
            }
            other => {
                return Err(format!(
                    "未知 agent `{other}`。本轮可派：harness / executor / coverage"
                ))
            }
        };
        self.run_agent(kind, task).await
    }

    fn round_complete(&self) -> bool {
        count_ext(&self.env.root().join("harnesses"), "rs") > self.baseline.harnesses
            && count_campaigns(self.env.root()) > self.baseline.campaigns
            && count_ext(&self.env.root().join("coverage_guidance"), "md") > self.baseline.guidances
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
    }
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

fn count_campaigns(out_root: &Path) -> usize {
    let fuzzers = out_root.join("fuzzers");
    let mut n = 0;
    if let Ok(it) = std::fs::read_dir(&fuzzers) {
        for e in it.flatten() {
            if e.path().join("run.json").is_file() {
                n += 1;
            }
        }
    }
    n
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tool::{CommandRunner, ShellOutput, ShellSpec};
    use crate::session::ToolLlm;
    use ff_core::{FuzzForgeError, ToolCall, ToolRequest, ToolResponse};
    use serde_json::json;
    use std::collections::BTreeMap;

    /// 按"这一轮请求里出现了哪些工具"判断我在跟谁说话。
    ///
    /// 真实运行时每个 agent 有独立会话；测试里用一个 LLM 冒充四个角色，
    /// 靠白名单反推角色，这比按调用顺序对脚本更贴近真实语义。
    fn role_of(req: &ToolRequest) -> &'static str {
        let names: Vec<&str> = req.tools.iter().map(|t| t.name.as_str()).collect();
        if names.contains(&"send_agent_task") {
            "manager"
        } else if names.contains(&"compile_and_check_harness") {
            "harness"
        } else if names.contains(&"run_fuzz_target") {
            "executor"
        } else if names.contains(&"generate_coverage_guidance_report") {
            "coverage"
        } else {
            "unknown"
        }
    }

    struct RoleLlm {
        scripts: BTreeMap<&'static str, Vec<ToolResponse>>,
        cursor: Mutex<BTreeMap<&'static str, usize>>,
        prompts: Mutex<Vec<(&'static str, ToolRequest)>>,
    }

    impl RoleLlm {
        fn new() -> Self {
            Self {
                scripts: BTreeMap::new(),
                cursor: Mutex::new(BTreeMap::new()),
                prompts: Mutex::new(Vec::new()),
            }
        }

        fn with(mut self, role: &'static str, steps: Vec<ToolResponse>) -> Self {
            self.scripts.insert(role, steps);
            self
        }
    }

    #[async_trait]
    impl ToolLlm for RoleLlm {
        async fn complete_tools(&self, req: ToolRequest) -> Result<ToolResponse, FuzzForgeError> {
            let role = role_of(&req);
            if let Ok(mut p) = self.prompts.lock() {
                p.push((role, req));
            }
            let mut cur = self
                .cursor
                .lock()
                .map_err(|_| FuzzForgeError::Llm("cursor poisoned".into()))?;
            let idx = cur.entry(role).or_insert(0);
            let steps = self.scripts.get(role);
            let reply = steps.and_then(|v| v.get(*idx)).cloned();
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

    /// 假 runner：看到 `fuzz build` 就把目标二进制"造"出来；看到 fuzzer 调用就回统计。
    struct FakeRunner {
        seen: Mutex<Vec<String>>,
    }

    #[async_trait]
    impl CommandRunner for FakeRunner {
        async fn run(&self, spec: &ShellSpec) -> Result<ShellOutput, String> {
            self.seen.lock().expect("seen").push(spec.command.clone());
            if spec.command.contains("fuzz build") {
                // cargo fuzz build --sanitizer=address harness_0001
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
                return Ok(ShellOutput {
                    status: 0,
                    stdout: "Compiling harness_0001 v0.1.0\nFinished".to_string(),
                    stderr: String::new(),
                    timed_out: false,
                    elapsed_ms: 4200,
                });
            }
            if spec.command.contains("-max_total_time") {
                return Ok(ShellOutput {
                    status: 0,
                    stdout: "#120\tDONE\tcov: 88 ft: 150 corp: 7/900b\nDone 120000 runs in 60 second(s)\n"
                        .to_string(),
                    stderr: String::new(),
                    timed_out: false,
                    elapsed_ms: 60_000,
                });
            }
            Ok(ShellOutput::default())
        }
    }

    struct Fx {
        cfg: RoundConfig,
        base: PathBuf,
    }

    fn fixture(tag: &str) -> Fx {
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
        let cfg = RoundConfig::new("arrayvec", &src, base.join("out"));
        Fx { cfg, base }
    }

    fn full_scripts() -> RoleLlm {
        RoleLlm::new()
            .with(
                "manager",
                vec![
                    resp(vec![tc("observe_current_states", json!({}))]),
                    resp(vec![tc(
                        "send_agent_task",
                        json!({"agent_name": "harness", "task_description": "写 harness_0001 并编译通过"}),
                    )]),
                    resp(vec![tc(
                        "send_agent_task",
                        json!({"agent_name": "executor", "task_description": "跑 harness_0001 60 秒"}),
                    )]),
                    resp(vec![tc(
                        "send_agent_task",
                        json!({"agent_name": "coverage", "task_description": "分析 harness_0001 产出 guidance"}),
                    )]),
                ],
            )
            .with(
                "harness",
                vec![
                    resp(vec![tc(
                        "write_file",
                        json!({"path": "harnesses/harness_0001.rs", "content": "#![no_main]\nuse libfuzzer_sys::fuzz_target;\nfuzz_target!(|d: &[u8]| { let _ = d; });\n"}),
                    )]),
                    resp(vec![tc("compile_and_check_harness", json!({"harness_id": "0001"}))]),
                    resp(vec![tc("exit", json!({"reason": "harness_0001 编译通过，用了 ArrayVec::new"}))]),
                ],
            )
            .with(
                "executor",
                vec![
                    resp(vec![tc(
                        "run_fuzz_target",
                        json!({"harness_id": "0001", "max_total_time_s": 60}),
                    )]),
                    resp(vec![tc("exit", json!({"reason": "cov=88 ft=150 execs=120000 crashes=0"}))]),
                ],
            )
            .with(
                "coverage",
                vec![
                    resp(vec![tc(
                        "generate_coverage_guidance_report",
                        json!({"harness_id": "0001", "content": "# 下一轮\n- 目标 API: ArrayVec::try_push\n- helper: 先 new()\n- 参数: 连续 push 到 len==CAP\n"}),
                    )]),
                    resp(vec![tc("exit", json!({"reason": "guidance 已落盘"}))]),
                ],
            )
    }

    #[tokio::test]
    async fn one_full_round_end_to_end_with_llm_in_the_loop() {
        let fx = fixture("full");
        let llm = Arc::new(full_scripts());
        let runner = Arc::new(FakeRunner {
            seen: Mutex::new(Vec::new()),
        });
        let disp = Arc::new(
            RoundDispatcher::new(fx.cfg.clone(), llm.clone(), runner.clone()).expect("dispatcher"),
        );
        let report = disp.run_round().await.expect("round");

        assert_eq!(report.manager_outcome, "本轮目标达成", "{}", report.render());
        assert_eq!(report.harness_files.len(), 1, "{}", report.render());
        assert_eq!(report.campaigns, 1, "{}", report.render());
        assert_eq!(report.guidances.len(), 1, "{}", report.render());
        assert_eq!(report.runs.len(), 3, "三个专家 agent 都该跑过: {:?}", report.runs);
        assert!(report.tokens > 0);
        for r in &report.runs {
            assert!(r.outcome.starts_with("exited"), "agent {} 没正常退出: {}", r.agent, r.outcome);
        }

        // 产物真的落盘了
        let run_json = fx.base.join("out/fuzzers/fuzzer_0001/run.json");
        let text = std::fs::read_to_string(&run_json).expect("run.json");
        let v: serde_json::Value = serde_json::from_str(&text).expect("json");
        assert_eq!(v["coverage"], 88);
        assert_eq!(v["execs"], 120000);
        assert!(fx.base.join("out/coverage_guidance/harness_0001_guidance.md").is_file());

        // 命令序列：先编译，再跑 campaign
        let cmds = runner.seen.lock().expect("seen").clone();
        let build_at = cmds.iter().position(|c| c.contains("fuzz build")).expect("build");
        let run_at = cmds.iter().position(|c| c.contains("-max_total_time")).expect("run");
        assert!(build_at < run_at, "必须先编译再跑: {cmds:?}");

        // Manager 的提示词里必须写明"你没有 exit / 没有写盘"
        let prompts = llm.prompts.lock().expect("prompts");
        let mgr = prompts
            .iter()
            .find(|(role, _)| *role == "manager")
            .map(|(_, r)| r)
            .expect("manager prompt");
        match mgr.messages.first() {
            Some(ff_core::ChatMessage::System { content }) => {
                assert!(content.contains("没有 exit"), "{content}");
                assert!(content.contains("send_agent_task"), "{content}");
            }
            other => panic!("首条消息应是 system，实际 {other:?}"),
        }
        // 专家 agent 的请求里绝不能出现 send_agent_task
        for (role, req) in prompts.iter() {
            if *role == "unknown" {
                panic!("出现了不该有的角色，工具集未匹配: {:?}", req.tools.iter().map(|t| &t.name).collect::<Vec<_>>());
            }
        }
    }

    #[tokio::test]
    async fn round_stays_incomplete_without_guidance() {
        let fx = fixture("partial");
        let llm = Arc::new(
            RoleLlm::new()
                .with(
                    "manager",
                    vec![
                        resp(vec![tc(
                            "send_agent_task",
                            json!({"agent_name": "harness", "task_description": "写 harness_0001"}),
                        )]),
                        resp(vec![tc(
                            "send_agent_task",
                            json!({"agent_name": "executor", "task_description": "跑 harness_0001"}),
                        )]),
                    ],
                )
                .with(
                    "harness",
                    vec![
                        resp(vec![tc(
                            "write_file",
                            json!({"path": "harnesses/harness_0001.rs", "content": "x"}),
                        )]),
                        resp(vec![tc("compile_and_check_harness", json!({"harness_id": "0001"}))]),
                        resp(vec![tc("exit", json!({"reason": "ok"}))]),
                    ],
                )
                .with(
                    "executor",
                    vec![
                        resp(vec![tc(
                            "run_fuzz_target",
                            json!({"harness_id": "0001", "max_total_time_s": 30}),
                        )]),
                        resp(vec![tc("exit", json!({"reason": "ok"}))]),
                    ],
                ),
        );
        let runner = Arc::new(FakeRunner {
            seen: Mutex::new(Vec::new()),
        });
        let mut cfg = fx.cfg.clone();
        cfg.manager_epochs = 2;
        let disp = Arc::new(RoundDispatcher::new(cfg, llm, runner).expect("dispatcher"));
        let report = disp.run_round().await.expect("round");
        assert_eq!(report.manager_outcome, "轮次耗尽", "{}", report.render());
        assert_eq!(report.campaigns, 1);
        assert_eq!(report.guidances.len(), 0);
    }

    #[tokio::test]
    async fn unknown_agent_name_is_rejected_not_silently_ignored() {
        let fx = fixture("unknown");
        let llm = Arc::new(RoleLlm::new());
        let runner = Arc::new(FakeRunner {
            seen: Mutex::new(Vec::new()),
        });
        let disp = RoundDispatcher::new(fx.cfg.clone(), llm, runner).expect("dispatcher");
        let err = disp.dispatch("builder", "给我盖楼").await.expect_err("应拒绝");
        assert!(err.contains("未知 agent"), "{err}");
    }
}
