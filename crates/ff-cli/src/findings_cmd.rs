//! `ff findings`：把 `crash_reports/*_triage.md` 变成 finding 账本。
//!
//! 规则：
//! - `harness-error` / `flaky` → **不是 finding**，只计数；
//! - `candidate` / `library-bug` → 尝试构建 finding；字段不齐进 `near_misses/`；
//! - `unclassified` → 单列计数，**绝不进 findings 总数**（无法定性 ≠ 发现）。
//!
//! 字段来源尽量从盘上读，不靠手填：
//! harness_sha256 ← harnesses/harness_<id>.rs
//! binary_sha256  ← fuzzers/fuzzer_<id>/binary.json（规则 3 的快照）
//! cost_tokens    ← round_report.md 的 tokens=
//! round_id       ← 目录名

use ff_agents::findings::{
    record, render_index, sha256_file, Finding, FindingReplay, FindingTriage, TriggerInput,
};
use ff_core::FuzzForgeError;
use std::path::{Path, PathBuf};

pub struct FindingsArgs {
    pub out: PathBuf,
    /// crate 源码树（用于把锚点 file:line 反查成函数名）；没有就填锚点原文
    pub src: Option<PathBuf>,
    pub crate_name: Option<String>,
    pub crate_version: Option<String>,
    pub commit: Option<String>,
    /// 注入靶子 => confirmed-injected；真 crate => confirmed
    pub injected: bool,
}

pub fn run(args: FindingsArgs) -> Result<(), FuzzForgeError> {
    let out = &args.out;
    let round_id = out
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| "unknown".to_string());
    let crate_name = args
        .crate_name
        .clone()
        .unwrap_or_else(|| "unknown".to_string());
    let crate_version = args
        .crate_version
        .clone()
        .unwrap_or_else(|| read_crate_version(out).unwrap_or_else(|| "unknown".to_string()));
    let commit = args
        .commit
        .clone()
        .or_else(|| read_git_head(out))
        .unwrap_or_else(|| "unknown".to_string());
    let cost_tokens = read_round_tokens(out); // Option<u64>

    let mut unclassified = 0usize;
    let mut skipped = 0usize;
    let mut accepted = Vec::new();
    let mut rejected = Vec::new();

    let dir = out.join("crash_reports");
    let mut triages: Vec<PathBuf> = Vec::new();
    if let Ok(it) = std::fs::read_dir(&dir) {
        for e in it.flatten() {
            let p = e.path();
            let name = p.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
            if name.starts_with("harness_") && name.ends_with("_triage.md") {
                triages.push(p);
            }
        }
    }
    triages.sort();

    for path in triages {
        let text = std::fs::read_to_string(&path).unwrap_or_default();
        let Some(harness_id) = parse_harness_id(&text, &path) else {
            continue;
        };
        let verdict = parse_field(&text, "- 判定：`").unwrap_or_default();
        match verdict.as_str() {
            "candidate" | "library-bug" => {
                let crate_frame = std::fs::read_to_string(
                    dir.join(format!("harness_{harness_id}_triage.json")),
                )
                .ok()
                .and_then(|t| serde_json::from_str::<serde_json::Value>(&t).ok())
                .and_then(|v| v.get("crate_frame").and_then(|x| x.as_str()).map(|x| x.to_string()));
                let finding = build_finding(
                    out,
                    &round_id,
                    &harness_id,
                    &crate_name,
                    &crate_version,
                    &commit,
                    cost_tokens,
                    &text,
                    args.src.as_deref(),
                    args.injected,
                    crate_frame.as_deref(),
                );
                let artifact = finding.trigger_input.path.clone();
                let res = record(out, finding, Some(&artifact));
                accepted.extend(res.accepted);
                rejected.extend(res.rejected);
            }
            "unclassified" => unclassified += 1,
            _ => skipped += 1, // harness-error / flaky
        }
    }

    // G2b：被现行 triage 推翻的旧 finding 也要撤销（不只是"字段不全"的）。
    if let Ok(it) = std::fs::read_dir(out.join("findings")) {
        for e in it.flatten() {
            let path = e.path();
            if path.extension().map(|x| x == "json").unwrap_or(false) {
                if let Ok(text) = std::fs::read_to_string(&path) {
                    if let Ok(f) = serde_json::from_str::<ff_agents::findings::Finding>(&text) {
                        let json_path = dir.join(format!("harness_{}_triage.json", f.harness_id));
                        let ok = std::fs::read_to_string(&json_path)
                            .ok()
                            .and_then(|t| serde_json::from_str::<serde_json::Value>(&t).ok())
                            .and_then(|v| v.get("verdict").and_then(|x| x.as_str()).map(|s| s.to_string()))
                            .map(|v| v == "candidate" || v == "library-bug")
                            .unwrap_or_else(|| {
                                let md = dir.join(format!("harness_{}_triage.md", f.harness_id));
                                std::fs::read_to_string(&md)
                                    .map(|t| t.contains("candidate") || t.contains("library-bug"))
                                    .unwrap_or(false)
                            });
                        if !ok {
                            let revoked = path.with_extension("json.revoked");
                            let _ = std::fs::rename(&path, revoked);
                        }
                    }
                }
            }
        }
    }

    // 幂等：扫一遍 findings/*.json，凡当前门槛不接受的 -> 改名为 .revoked（不再进清单）
    if let Ok(it) = std::fs::read_dir(out.join("findings")) {
        for e in it.flatten() {
            let path = e.path();
            if path.extension().map(|x| x == "json").unwrap_or(false) {
                if let Ok(text) = std::fs::read_to_string(&path) {
                    if let Ok(f) = serde_json::from_str::<ff_agents::findings::Finding>(&text) {
                        if !f.missing_fields().is_empty() {
                            let revoked = path.with_extension("json.revoked");
                            let _ = std::fs::rename(&path, revoked);
                        }
                    }
                }
            }
        }
    }

    let llm_error = read_round_llm_error(out);
    let index = render_index(out, unclassified, llm_error);
    let md = out.join("findings.md");
    std::fs::write(&md, index.as_bytes()).map_err(|e| FuzzForgeError::io(&md, e))?;

    println!("{index}");
    println!(
        "accepted={} rejected={} unclassified={unclassified} not-a-finding={skipped}",
        accepted.len(),
        rejected.len()
    );
    for (id, missing) in &rejected {
        println!("  near_miss {id}: 缺 {missing:?}");
    }
    println!("账本：{}", md.display());
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn build_finding(
    out: &Path,
    round_id: &str,
    harness_id: &str,
    crate_name: &str,
    crate_version: &str,
    commit: &str,
    cost_tokens: Option<u64>,
    triage_text: &str,
    src: Option<&Path>,
    injected: bool,
    crate_frame: Option<&str>,
) -> Finding {
    let anchor = parse_field(triage_text, "- 机械锚点：").unwrap_or_default();
    let repro = parse_field(triage_text, "- 复现命令：").unwrap_or_default();
    let artifact = parse_field(triage_text, "- crash artifact：").unwrap_or_default();
    let artifact_path = PathBuf::from(&artifact);
    let trigger_sha = sha256_file(&artifact_path).unwrap_or_default();
    let bytes = std::fs::metadata(&artifact_path).map(|m| m.len()).unwrap_or(0);

    let harness_path = out
        .join("harnesses")
        .join(format!("harness_{harness_id}.rs"));
    let harness_sha = sha256_file(&harness_path).unwrap_or_default();

    let binary_sha = read_binary_sha(out, harness_id);

    let replays = parse_replays(triage_text);
    let verdict = parse_field(triage_text, "- 判定：`").unwrap_or_default();
    // 词表：注入靶子 -> confirmed-injected；真 crate 的 library-bug -> confirmed；
    // 其余（candidate）也可复现，但**不计入 headline**。
    let finding_triage = if injected {
        FindingTriage::ConfirmedInjected
    } else if verdict == "library-bug" {
        FindingTriage::Confirmed
    } else {
        FindingTriage::Candidate
    };

    // api：锚点是 file:line，要反查所属函数；公开 API 再沿委派走一跳（尽力而为）
    // D10：若 panic 锚点在 core/std 里，用 backtrace 抓到的 crate 帧来解析 API
    let api_anchor = match crate_frame {
        Some(f) if anchor.contains("/library/core/") || anchor.contains("/rustc/") => {
            f.to_string()
        }
        _ => anchor.clone(),
    };
    let (api_impl, api_public) = resolve_api(&api_anchor, src);

    Finding {
        crate_name: crate_name.to_string(),
        crate_version: crate_version.to_string(),
        api_impl,
        api_public,
        trigger_input: TriggerInput {
            path: artifact_path,
            sha256: trigger_sha,
            bytes,
        },
        expected_vs_actual: format!("expected exit=0；actual 崩溃于 {anchor}"),
        repro_command: repro,
        replays,
        triage: finding_triage,
        oracle_type: if triage_text.contains("ORACLE") || triage_text.contains("oracle 断言") {
            "invariant".to_string()
        } else {
            "panic/asan".to_string()
        },
        cost_tokens,
        commit: commit.to_string(),
        harness_sha256: harness_sha,
        binary_sha256: binary_sha,
        round_id: round_id.to_string(),
        harness_id: harness_id.to_string(),
    }
}

/// 把 `file:line` 反查成 `Impl::fn`，再尽力走一跳委派得到公开 API。
fn resolve_api(anchor: &str, src: Option<&Path>) -> (String, Option<String>) {
    let fallback = (anchor.to_string(), None);
    let Some(src) = src else {
        return fallback;
    };
    let Some((file, line)) = anchor.rsplit_once(':').and_then(|(f, l)| {
        l.trim().parse::<usize>().ok().map(|n| (f.to_string(), n))
    }) else {
        return fallback;
    };
    // 锚点可能是绝对路径；也允许相对 crate 根
    let path = if Path::new(&file).is_absolute() {
        PathBuf::from(&file)
    } else {
        src.join(&file)
    };
    let text = match std::fs::read_to_string(&path) {
        Ok(t) => t,
        Err(_) => return fallback,
    };
    let lines: Vec<&str> = text.lines().collect();
    if line == 0 || line > lines.len() {
        return fallback;
    }
    // 向上找最近的 fn
    let mut fn_name = None;
    for i in (0..line.min(lines.len())).rev() {
        let l = lines[i].trim();
        if l.starts_with("fn ") || l.contains(" fn ") || l.starts_with("pub fn ") || l.starts_with("pub(crate) fn ") {
            let name = l
                .split("fn ")
                .nth(1)
                .and_then(|s| s.split(['(', '<', ' ']).next())
                .unwrap_or("");
            if !name.is_empty() {
                fn_name = Some(name.to_string());
                break;
            }
        }
    }
    let Some(fn_name) = fn_name else {
        return fallback;
    };
    // 向上找最近的 impl 类型：impl 头可能跨多行（`impl<T, const CAP: usize>` / `Trait for Type {`）
    let mut ty = None;
    for i in (0..line.min(lines.len())).rev() {
        let l = lines[i].trim();
        if l.starts_with("//") || !l.starts_with("impl") {
            continue;
        }
        // 从 impl 行往下拼到 `{`，再取 ` for ` 之后的类型
        let mut head = String::new();
        for l2 in lines[i..line.min(lines.len())].iter() {
            head.push_str(l2.trim());
            head.push(' ');
            if l2.contains('{') {
                break;
            }
        }
        let after_for = head
            .split(" for ")
            .nth(1)
            .unwrap_or_else(|| head.trim_start_matches("impl"));
        let name = after_for
            .split(|c: char| c == '{' || c == '<' || c.is_whitespace())
            .find(|s| !s.is_empty())
            .unwrap_or("");
        if !name.is_empty() && name != "for" {
            ty = Some(name.trim().to_string());
        }
        break;
    }
    let api_impl = match &ty {
        Some(t) => format!("{t}::{fn_name}"),
        None => fn_name.clone(),
    };
    // 公开 API：同一个 fn 名在 ArrayVec/ArrayString 这类对外类型上的委派
    // 只有真解析到 impl 类型时才给 api_public；否则 null（不许造 `truncate::truncate`）
    let api_public = ty
        .as_deref()
        .map(|t| t.trim_end_matches("Impl").to_string())
        .filter(|t| !t.is_empty())
        .map(|t| format!("{t}::{fn_name}"));
    (api_impl, api_public)
}

/// triad 报告里的 `- 三次重放：#1 exit=77 top=... | #2 ... | #3 ...`
fn parse_replays(text: &str) -> Vec<FindingReplay> {
    let Some(line) = text.lines().find(|l| l.contains("- 三次重放：")) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for chunk in line.split('|') {
        let c = chunk.trim();
        let exit = c
            .split("exit=")
            .nth(1)
            .and_then(|s| s.split_whitespace().next())
            .and_then(|s| s.trim_end_matches(',').parse::<i32>().ok());
        // 栈顶必须归一化（线程 id/地址每次都变），否则会误判成非确定性
        let top = ff_agents::triage::normalize_top(
            c.split("top=").nth(1).map(|s| s.trim()),
        );
        if let Some(exit) = exit {
            out.push(FindingReplay {
                exit_code: exit,
                stack_top: top,
            });
        }
    }
    out
}

fn parse_harness_id(text: &str, path: &Path) -> Option<String> {
    if let Some(line) = text.lines().find(|l| l.starts_with("# Repair 指令：harness_")) {
        return Some(line.trim_start_matches("# Repair 指令：harness_").trim().to_string());
    }
    let name = path.file_name()?.to_string_lossy().to_string();
    let rest = name.strip_prefix("harness_")?.strip_suffix("_triage.md")?;
    Some(rest.to_string())
}

fn parse_field(text: &str, prefix: &str) -> Option<String> {
    text.lines()
        .find(|l| l.trim_start().starts_with(prefix))
        .map(|l| {
            let v = l.trim_start().trim_start_matches(prefix).trim().to_string();
            v.trim_end_matches('`').to_string()
        })
        .filter(|v| !v.is_empty())
}

fn read_binary_sha(out: &Path, harness_id: &str) -> String {
    let p = out
        .join("fuzzers")
        .join(format!("fuzzer_{harness_id}"))
        .join("binary.json");
    let Ok(text) = std::fs::read_to_string(&p) else {
        return String::new();
    };
    let Ok(v) = serde_json::from_str::<serde_json::Value>(&text) else {
        return String::new();
    };
    v.get("sha256")
        .and_then(|s| s.as_str())
        .unwrap_or_default()
        .to_string()
}

fn read_round_llm_error(out: &Path) -> usize {
    let Ok(text) = std::fs::read_to_string(out.join("round_report.md")) else {
        return 0;
    };
    text.split("llm_error=")
        .nth(1)
        .and_then(|s| s.split_whitespace().next())
        .and_then(|s| s.parse().ok())
        .unwrap_or(0)
}

fn read_round_tokens(out: &Path) -> Option<u64> {
    // None = 没有轮报告（未知）；Some(0) = 真 0
    let text = std::fs::read_to_string(out.join("round_report.md")).ok()?;
    text.split("tokens=")
        .nth(1)
        .and_then(|s| s.split_whitespace().next())
        .and_then(|s| s.parse().ok())
}

fn read_crate_version(out: &Path) -> Option<String> {
    // 产物目录里没有源码树；版本由调用方给，缺就标 unknown
    let _ = out;
    None
}

fn read_git_head(out: &Path) -> Option<String> {
    // 产物目录不一定在 git 仓库里；能读就读，读不到标 unknown
    let mut cur = out.to_path_buf();
    loop {
        let git = cur.join(".git/HEAD");
        if let Ok(head) = std::fs::read_to_string(&git) {
            let head = head.trim().to_string();
            if let Some(rest) = head.strip_prefix("ref: ") {
                if let Ok(sha) = std::fs::read_to_string(cur.join(".git").join(rest)) {
                    return Some(sha.trim().to_string());
                }
                return None;
            }
            return Some(head);
        }
        if !cur.pop() {
            return None;
        }
    }
}
