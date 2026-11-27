//! `faio repair`：在**能跑的上一版 harness** 上打补丁（不是重写），并做确定性验收。
//!
//! 输入：
//! - `crash_reports/harness_<id>_triage.md`（含 panic 原文与修复提示）
//! - `harnesses/harness_<id>.rs` 的**崩溃行 ±40 行**（要让模型看到同文件里的正确模式）
//!
//! 验收（harness-error，三条互为镜像的一部分）：
//! 1. 编译通过（会话没来得及 compile 时由工具兜底）；
//! 2. 该 crash 输入 `exit=0` 不再崩；
//! 3. campaign `Measured` 且 `execs >= 1e4`。
//!
//! `--verify-only`：不调 LLM，只对现有产物重跑这三条。

use faio_agents::environment::{AgentKind, Environment};
use faio_agents::session::{AgentSession, CompletionRule, SessionConfig, ToolLlm};
use faio_agents::tool::{CommandRunner, FileSandbox, ShellSpec, Tool, Toolbox};
use faio_agents::tool_rust::CompileHarnessTool;
use faio_core::FuzzForgeError;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use crate::runner::TokioRunner;

pub struct RepairArgs {
    pub out: PathBuf,
    pub src: PathBuf,
    pub harness: String,
    pub agent_epochs: u32,
    pub max_tokens: u64,
    /// 崩溃输入（验证"修好后不再崩"）。
    pub crash_input: Option<PathBuf>,
    /// 修完后跑一次 campaign 的秒数；0 表示不跑。
    pub campaign_secs: u64,
    /// 只复验当前产物（不再调 LLM）。
    pub verify_only: bool,
}

/// 一次检查：名字、是否通过、证据。
struct Check {
    name: String,
    ok: bool,
    evidence: String,
}

pub async fn run(args: RepairArgs, llm: Arc<dyn ToolLlm>) -> Result<(), FuzzForgeError> {
    let triage_path = args
        .out
        .join("crash_reports")
        .join(format!("harness_{}_triage.md", args.harness));
    let triage = std::fs::read_to_string(&triage_path).map_err(|e| {
        FuzzForgeError::config(format!(
            "没有 triage 报告（{}）：先跑一轮让 triage 生成。{e}",
            triage_path.display()
        ))
    })?;
    if !triage.contains("harness-error") {
        return Err(FuzzForgeError::config(
            "这不是 harness-error：Candidate/LibraryBug 不许改 harness（会埋掉真缺陷）".to_string(),
        ));
    }

    let source_path = args
        .out
        .join("harnesses")
        .join(format!("harness_{}.rs", args.harness));
    let crash_line = parse_crash_line(&triage, &args.harness).unwrap_or(1);
    let env = Environment::new(&args.out);
    env.ensure_layout()?;
    let toolbox = Toolbox::new(
        env.clone(),
        args.src.clone(),
        Arc::new(TokioRunner) as Arc<dyn CommandRunner>,
    );

    let mut session_note = "未调用 LLM（verify-only）".to_string();
    if !args.verify_only {
        let source = std::fs::read_to_string(&source_path)
            .map_err(|e| FuzzForgeError::io(&source_path, e))?;
        let snippet = window_of(&source, crash_line, 40);
        let (system, task) = build_prompt(&args, &triage, &snippet, crash_line);
        let cfg = SessionConfig {
            max_epochs: args.agent_epochs,
            max_token_len: args.max_tokens,
            completion: CompletionRule::ArtifactAndVerified {
                tool: "compile_and_check_harness",
            },
            ..SessionConfig::default()
        };
        let registry = toolbox.build(AgentKind::Harness);
        let mut session =
            AgentSession::new(AgentKind::Harness, env.clone(), registry, cfg, SystemTime::now());
        let outcome = session
            .run(llm.as_ref(), &system, &task)
            .await
            .map_err(|e| FuzzForgeError::Llm(format!("repair 会话失败: {e}")))?;
        session_note = format!(
            "{}，{} tokens",
            if outcome.is_exited() {
                "正常退出"
            } else {
                "未主动 exit（预算到线，以下用工具兜底验收）"
            },
            session.stats().total_tokens()
        );
    }

    // ---- 三条确定性验收 ----
    let mut checks = Vec::new();

    let compile = compile_via_tool(&env, &args.src, &args.harness).await;
    checks.push(Check {
        name: "编译通过（工具兜底）".to_string(),
        ok: !compile.starts_with("编译失败"),
        evidence: compile,
    });

    let (guard_ok, window_note) = capacity_guard_near(&source_path, crash_line);
    checks.push(Check {
        name: "崩溃行附近出现容量/边界判断".to_string(),
        ok: guard_ok,
        evidence: window_note,
    });

    checks.push(replay_check(&args).await);

    let mut campaign_note = String::new();
    if args.campaign_secs > 0 {
        campaign_note = run_campaign(&args).await?;
        let ok = campaign_note.contains("measured=true") && execs_of(&campaign_note) >= 10_000;
        checks.push(Check {
            name: "campaign Measured 且 execs >= 1e4".to_string(),
            ok,
            evidence: campaign_note.clone(),
        });
    }

    let final_source = std::fs::read_to_string(&source_path).unwrap_or_default();
    let patch_sha = {
        use sha2::Digest;
        let mut h = sha2::Sha256::new();
        h.update(final_source.as_bytes());
        let out = h.finalize();
        let mut t = String::with_capacity(64);
        for b in out {
            t.push_str(&format!("{b:02x}"));
        }
        t
    };
    let mut md = format!(
        "# repair 验收：harness_{}\n\n\
         - 会话：{session_note}\n\
         - 修补后源码 sha256：`{patch_sha}`\n\
         - 验收方式：{}（`verify-only` = 未调用 LLM）\n\n",
        args.harness,
        if args.verify_only { "verify-only" } else { "repair 会话 + 工具兜底" }
    );
    md.push_str("| 检查 | 结果 | 证据 |\n|---|---|---|\n");
    for c in &checks {
        md.push_str(&format!(
            "| {} | {} | {} |\n",
            c.name,
            if c.ok { "通过" } else { "失败" },
            c.evidence
        ));
    }
    if !campaign_note.is_empty() {
        md.push_str(&format!("\n## campaign\n\n{campaign_note}\n"));
    }
    let path = args
        .out
        .join("crash_reports")
        .join(format!("harness_{}_repair.md", args.harness));
    std::fs::write(&path, md.as_bytes()).map_err(|e| FuzzForgeError::io(&path, e))?;
    println!("{md}");
    println!("repair 验收：{}", path.display());

    if checks.iter().any(|c| !c.ok) {
        return Err(FuzzForgeError::State("repair 验收未通过".to_string()));
    }
    Ok(())
}

fn build_prompt(
    args: &RepairArgs,
    triage: &str,
    snippet: &str,
    crash_line: usize,
) -> (String, String) {
    let system = format!(
        "你是 **HarnessRepairAgent**（Rust 版）。任务：在**现有 harness 上打最小补丁**，不要重写。\n\n\
         ## 规则\n\
         1. 只改导致崩溃的那一处（或极少数几行）；保留原来的 op 结构、API 覆盖与常量。\n\
         2. 先读下面的 triage 报告与源码片段；片段里往往已经有一个**正确模式**，照它改。\n\
         3. 改完必须调用 `compile_and_check_harness(harness_id=\"{id}\")` 编译通过再 exit。\n\
         4. 验收：**该 crash 输入必须 exit=0 不再崩**，且下一轮 campaign `execs >= 1e4`。\n\
         5. 不许加 guard 把整个 op 段吞掉——只修那一个前置条件。\n\n\
         ## triage 报告\n\n{triage}\n\n\
         ## 源码片段（崩溃行约 {crash_line}）\n\n```\n{snippet}\n```\n",
        id = args.harness,
        triage = triage,
        crash_line = crash_line,
        snippet = snippet
    );
    let task = format!(
        "修 harness_{}：按 triage 报告在崩溃前置条件上加判断（容量类用 remaining_capacity/try_*，\n\
         不要用 is_full()——剩余 1 字节时它不算满但塞 2 字节会溢出）。改完编译通过再 exit。",
        args.harness
    );
    (system, task)
}

fn window_of(source: &str, crash_line: usize, radius: usize) -> String {
    let lines: Vec<&str> = source.lines().collect();
    if lines.is_empty() {
        return String::new();
    }
    let lo = crash_line.saturating_sub(radius).max(1);
    let hi = (crash_line + radius).min(lines.len()).max(lo);
    lines
        .get(lo.saturating_sub(1)..hi)
        .unwrap_or(&[])
        .iter()
        .enumerate()
        .map(|(i, l)| format!("{:>4}│ {}", lo + i, l))
        .collect::<Vec<_>>()
        .join("\n")
}

async fn compile_via_tool(env: &Environment, src: &Path, harness: &str) -> String {
    let sandbox = FileSandbox::new(env.clone(), AgentKind::Harness, src.to_path_buf());
    let tool = CompileHarnessTool::new(sandbox, Arc::new(TokioRunner) as Arc<dyn CommandRunner>);
    match Tool::invoke(&tool, &serde_json::json!({ "harness_id": harness })).await {
        Ok(t) => t.lines().next().unwrap_or("编译通过").to_string(),
        Err(e) => format!("编译失败：{}", e.0.lines().next().unwrap_or("")),
    }
}

fn capacity_guard_near(source_path: &Path, crash_line: usize) -> (bool, String) {
    let src = std::fs::read_to_string(source_path).unwrap_or_default();
    let lines: Vec<&str> = src.lines().collect();
    let lo = crash_line.saturating_sub(40).max(1);
    let hi = (crash_line + 40).min(lines.len()).max(lo);
    let window = lines
        .get(lo.saturating_sub(1)..hi)
        .unwrap_or(&[])
        .join("\n");
    let ok = window.contains("remaining_capacity")
        || window.contains("try_push_str")
        || window.contains("try_push")
        || window.contains("is_char_boundary")
        || window.contains("len() >")
        || window.contains("len() <");
    (ok, format!("窗口 {lo}–{hi}"))
}

async fn replay_check(args: &RepairArgs) -> Check {
    let name = "该 crash 输入不再崩（exit=0）".to_string();
    let Some(input) = &args.crash_input else {
        return Check {
            name,
            ok: true,
            evidence: "未提供 crash 输入".to_string(),
        };
    };
    let binary = args
        .src
        .join("fuzz/target/x86_64-unknown-linux-gnu/release")
        .join(format!("harness_{}", args.harness));
    if !binary.is_file() {
        return Check {
            name,
            ok: false,
            evidence: format!("找不到二进制 {}", binary.display()),
        };
    }
    match TokioRunner
        .run(&ShellSpec {
            command: format!("'{}' '{}' 2>&1", binary.display(), input.display()),
            cwd: binary.parent().unwrap_or(Path::new(".")).to_path_buf(),
            timeout: Duration::from_secs(60),
        })
        .await
    {
        Ok(out) => Check {
            name,
            ok: out.status == 0,
            evidence: format!("exit={}", out.status),
        },
        Err(e) => Check {
            name,
            ok: false,
            evidence: format!("重放失败：{e}"),
        },
    }
}

fn execs_of(note: &str) -> u64 {
    note.split("execs=")
        .nth(1)
        .and_then(|s| s.split_whitespace().next())
        .and_then(|s| s.parse().ok())
        .unwrap_or(0)
}

fn parse_crash_line(triage: &str, id: &str) -> Option<usize> {
    let needle = format!("harness_{id}.rs:");
    for line in triage.lines() {
        if let Some(idx) = line.find(&needle) {
            let rest = &line[idx + needle.len()..];
            let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
            if let Ok(n) = digits.parse::<usize>() {
                return Some(n);
            }
        }
    }
    None
}

async fn run_campaign(args: &RepairArgs) -> Result<String, FuzzForgeError> {
    use faio_exec::campaign_set::{run_campaign_set, CampaignSpec, CampaignStatus};
    let binary = args
        .src
        .join("fuzz/target/x86_64-unknown-linux-gnu/release")
        .join(format!("harness_{}", args.harness));
    let work = args
        .out
        .join("fuzzers")
        .join(format!("fuzzer_{}", args.harness));
    let corpus = work.join("corpus");
    std::fs::create_dir_all(&corpus).map_err(|e| FuzzForgeError::io(&corpus, e))?;
    let spec = CampaignSpec::new(
        args.harness.clone(),
        binary,
        args.src.join("fuzz"),
        corpus,
        work.join("crashes"),
    )
    .duration(Duration::from_secs(args.campaign_secs))
    .slices(1)
    .log_dir(work.join("logs"));
    let out = run_campaign_set(vec![spec]).await?;
    match out.first() {
        Some(o) => Ok(format!(
            "campaign: status={:?} measured={} execs={} cov={:?}",
            o.status,
            o.status == CampaignStatus::Measured,
            o.execs,
            o.coverage
        )),
        None => Ok("campaign: 没有产出".to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn window_clamps_and_never_panics() {
        let w = window_of("a\nb\nc", 3, 1);
        assert!(w.contains("2│ b") && w.contains("3│ c"), "{w}");
        // crash_line 远大于文件行数：旧实现 lo > hi 会 panic
        assert_eq!(window_of("a\nb", 99, 10), "");
        assert_eq!(window_of("", 1, 1), "");
        // 不存在的源码也不能 panic
        let (ok, _) = capacity_guard_near(std::path::Path::new("/nonexistent-ff"), 999);
        assert!(!ok);
    }
}
