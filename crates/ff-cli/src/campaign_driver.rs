//! `ff campaign`：多轮驱动器（产品入口）。
//!
//! 它把以前的手工四步（建 rN / 拷 guidance / 跑 agent-round / 跑 coverage）收进一条命令：
//!
//! ```text
//! ff campaign --crate arrayvec --src ~/targets/arrayvec --base ~/runs/campaign1 \
//!             --rounds 3 --preset smoke
//! ```
//!
//! 行为：
//! - 每轮目录 `<base>/rN`；上一轮 guidance 只进 `rN/inputs/prev_guidance`（只读输入）；
//! - 第 1 轮冻结 crate 级分母，之后每轮 `--denominator` 复用（跨轮可比）；
//! - 每轮结束必跑一次 `ff coverage`（幂等）并生成 `findings.md`；
//! - **断点续跑**：`rN/round_report.md` 已存在就跳过该轮，从下一个未完成轮继续；
//! - 汇总写 `<base>/report.md`（每轮 measured/tokens/llm_error/分母 + 合计）。

use ff_core::FuzzForgeError;
use std::path::{Path, PathBuf};
use std::process::Stdio;

pub struct CampaignArgs {
    pub crate_name: String,
    pub src: PathBuf,
    pub base: PathBuf,
    pub rounds: u32,
    pub k: u32,
    pub fuzz_secs: u64,
    pub agent_epochs: u32,
    pub manager_epochs: u32,
    pub max_round_tokens: u64,
    pub crate_version: Option<String>,
}

fn exe() -> Result<PathBuf, FuzzForgeError> {
    std::env::current_exe().map_err(|e| FuzzForgeError::config(format!("取当前可执行文件失败: {e}")))
}

/// 跑一条子命令并把输出接出去；返回是否成功。
async fn run_ff(args: &[String]) -> Result<bool, FuzzForgeError> {
    let mut cmd = tokio::process::Command::new(exe()?);
    cmd.args(args)
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .stdin(Stdio::null());
    let status = cmd
        .status()
        .await
        .map_err(|e| FuzzForgeError::State(format!("子命令启动失败: {e}")))?;
    Ok(status.success())
}

pub async fn run(args: CampaignArgs) -> Result<(), FuzzForgeError> {
    std::fs::create_dir_all(&args.base).map_err(|e| FuzzForgeError::io(&args.base, e))?;
    let mut frozen_denominator: Option<PathBuf> = None;

    for n in 1..=args.rounds {
        let out = args.base.join(format!("r{n}"));
        let report = out.join("round_report.md");

        // 断点续跑：该轮已完成就跳过
        if report.is_file() {
            println!("[campaign] R{n} 已完成（发现 round_report.md），跳过");
            if frozen_denominator.is_none() {
                let d = out.join("coverage/denominator.json");
                if d.is_file() {
                    frozen_denominator = Some(d);
                }
            }
            continue;
        }

        std::fs::create_dir_all(out.join("inputs/prev_guidance"))
            .map_err(|e| FuzzForgeError::io(&out, e))?;
        // guidance 前递：上一轮 coverage_guidance -> 本轮 inputs/prev_guidance（只读输入）
        if n > 1 {
            let prev = args.base.join(format!("r{}", n - 1)).join("coverage_guidance");
            if let Ok(it) = std::fs::read_dir(&prev) {
                for e in it.flatten() {
                    let p = e.path();
                    if p.extension().map(|x| x == "md").unwrap_or(false) {
                        if let Some(name) = p.file_name() {
                            let _ = std::fs::copy(&p, out.join("inputs/prev_guidance").join(name));
                        }
                    }
                }
            }
        }

        println!("[campaign] ==== R{n}/{} start ====", args.rounds);
        let ok = run_ff(&[
            "agent-round".to_string(),
            "--crate".to_string(),
            args.crate_name.clone(),
            "--src".to_string(),
            args.src.display().to_string(),
            "--out".to_string(),
            out.display().to_string(),
            "--k".to_string(),
            args.k.to_string(),
            "--slices".to_string(),
            "1".to_string(),
            "--fuzz-secs".to_string(),
            args.fuzz_secs.to_string(),
            "--agent-epochs".to_string(),
            args.agent_epochs.to_string(),
            "--manager-epochs".to_string(),
            args.manager_epochs.to_string(),
            "--max-round-tokens".to_string(),
            args.max_round_tokens.to_string(),
        ])
        .await?;
        if !ok {
            return Err(FuzzForgeError::State(format!(
                "R{n} 的 agent-round 失败；已完成的轮次保留，可再次运行本命令断点续跑"
            )));
        }

        // 每轮必跑覆盖（幂等）；第 2 轮起复用冻结分母
        let mut cov = vec![
            "coverage".to_string(),
            "--src".to_string(),
            args.src.display().to_string(),
            "--out".to_string(),
            out.display().to_string(),
        ];
        if let Some(den) = &frozen_denominator {
            cov.push("--denominator".to_string());
            cov.push(den.display().to_string());
        }
        let _ = run_ff(&cov).await?;
        if frozen_denominator.is_none() {
            let d = out.join("coverage/denominator.json");
            if d.is_file() {
                frozen_denominator = Some(d);
            }
        }

        // 每轮落账本
        let _ = run_ff(&[
            "findings".to_string(),
            "--out".to_string(),
            out.display().to_string(),
            "--src".to_string(),
            args.src.display().to_string(),
            "--crate".to_string(),
            args.crate_name.clone(),
            "--crate-version".to_string(),
            args.crate_version.clone().unwrap_or_else(|| "unknown".to_string()),
            "--commit".to_string(),
            env!("CARGO_PKG_VERSION").to_string(),
        ])
        .await?;

        println!("[campaign] ==== R{n}/{} end ====", args.rounds);
    }

    write_report(&args)
}

fn write_report(args: &CampaignArgs) -> Result<(), FuzzForgeError> {
    let mut rows = Vec::new();
    for n in 1..=args.rounds {
        let out = args.base.join(format!("r{n}"));
        let text = std::fs::read_to_string(out.join("round_report.md")).unwrap_or_default();
        let get = |key: &str| -> String {
            text.split(&format!("{key}="))
                .nth(1)
                .and_then(|s| s.split_whitespace().next())
                .unwrap_or("—")
                .to_string()
        };
        let triage = if text.contains("triage: ") {
            text.split("triage: ")
                .nth(1)
                .and_then(|s| s.lines().next())
                .unwrap_or("")
                .to_string()
        } else {
            "—".to_string()
        };
        let denom = std::fs::read_to_string(out.join("coverage/denominator.json"))
            .ok()
            .and_then(|t| serde_json::from_str::<serde_json::Value>(&t).ok())
            .and_then(|v| v.get("branches").and_then(|b| b.as_array()).map(|a| a.len()))
            .map(|n| n.to_string())
            .unwrap_or_else(|| "—".to_string());
        let findings = std::fs::read_to_string(out.join("findings.md"))
            .ok()
            .and_then(|t| t.lines().next().map(|l| l.to_string()))
            .unwrap_or_else(|| "—".to_string());
        rows.push((n, get("measured"), get("tokens"), get("llm_error"), denom, triage, findings));
    }

    let mut md = format!(
        "# campaign 报告\n\n- crate: `{}`\n- 源码: `{}`\n- 轮数: {}\n- K: {}，每轮 fuzz {}s，单轮预算 {} tokens\n- 分母: crate 级冻结（第 1 轮确定，后续复用）\n\n",
        args.crate_name,
        args.src.display(),
        args.rounds,
        args.k,
        args.fuzz_secs,
        args.max_round_tokens
    );
    md.push_str("| 轮 | measured | tokens | llm_error | 分母 | triage | findings |\n|---|---|---|---|---|---|---|\n");
    for (n, m, t, e, d, tr, f) in &rows {
        md.push_str(&format!("| r{n} | {m} | {t} | {e} | {d} | {tr} | {f} |\n"));
    }
    md.push_str("\n> 断点续跑：再次运行同一命令时，已有 `round_report.md` 的轮次会被跳过。\n");
    let path: PathBuf = args.base.join("report.md");
    std::fs::write(&path, md.as_bytes()).map_err(|e| FuzzForgeError::io(&path, e))?;
    println!("[campaign] 报告：{}", path.display());
    println!("{md}");
    Ok(())
}

/// 分档默认参数：冒烟 vs 真跑（产品文档里要区分这两档）。
pub fn preset(name: &str) -> Option<(u32, u64, u32, u32, u64)> {
    match name {
        // (k, fuzz_secs, agent_epochs, manager_epochs, max_round_tokens)
        "smoke" => Some((8, 60, 16, 14, 3_000_000)),
        "campaign" => Some((8, 600, 18, 16, 6_000_000)),
        _ => None,
    }
}
