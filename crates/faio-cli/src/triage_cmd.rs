//! `faio triage`：对一个 crash artifact 做**确定性重放 + 机械三分类**。
//!
//! 判定规则写死在 `faio_agents::triage` 里，本命令只负责：
//! 1. 同二进制、同输入重放 **3 次**；
//! 2. 从输出里抽栈顶（第一行 `panicked at` / `ERROR:` / `SUMMARY:`）；
//! 3. 交给 triage，落盘 `crash_reports/harness_<id>_triage.md`（含锚点/复现命令/三次对比/
//!    改动摘要栏）；
//! 4. 记录读取的 panic 表 sha256。

use faio_agents::panic_table::PanicTable;
use faio_agents::tool::{CommandRunner, ShellSpec};
use faio_agents::triage::{render_repair, triage, triage_with, CrashEvidence, Replay};
use faio_core::FuzzForgeError;
use std::path::{Path, PathBuf};
use std::time::Duration;

pub struct TriageArgs {
    pub out: PathBuf,
    pub src: PathBuf,
    pub harness: String,
    pub artifact: PathBuf,
    pub binary: PathBuf,
    /// panic 位置（`file:line:col`）；从 attribution / 日志里抄，不要手编。
    pub panic_at: Option<String>,
}

pub async fn run(args: TriageArgs, runner: &dyn CommandRunner) -> Result<(), FuzzForgeError> {
    if !args.binary.is_file() {
        return Err(FuzzForgeError::config(format!(
            "二进制不存在：{}",
            args.binary.display()
        )));
    }
    if !args.artifact.is_file() {
        return Err(FuzzForgeError::config(format!(
            "artifact 不存在：{}",
            args.artifact.display()
        )));
    }

    // 读 panic 表 + 它的 sha（meta 文件由 `faio panic-table` 写）
    let table = PanicTable::scan(&args.src);
    let meta = std::fs::read_to_string(args.out.join("panic_sites.meta.md")).unwrap_or_default();
    let table_sha = meta
        .lines()
        .find_map(|l| l.strip_prefix("- sha256："))
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|| "<未记录>".to_string());

    let mut replays = Vec::new();
    let mut replay_texts: Vec<String> = Vec::new();
    for _ in 0..3 {
        let out = runner
            .run(&ShellSpec {
                // D10：开 backtrace，便于从 core 传播的 panic 回溯到 crate 帧
                // **必须关 ASLR**（2026-11-21 实测）：ASan 在高熵 ASLR 的内核上
                // 启动期就以 10~30% 概率 SIGSEGV，于是同一输入三次重放得到
                // 1/139/1 → 确定性崩溃被判成 flaky。裸跑 3/30，setarch -R 后 0/30。
                command: format!(
                    "RUST_BACKTRACE=1 {}'{}' '{}' 2>&1",
                    faio_agents::gate::aslr_off_prefix(),
                    args.binary.display(),
                    args.artifact.display()
                ),
                cwd: args.binary.parent().unwrap_or(Path::new(".")).to_path_buf(),
                timeout: Duration::from_secs(60),
            })
            .await
            .map_err(FuzzForgeError::Process)?;
        let text = format!("{}\n{}", out.stdout, out.stderr);
        replay_texts.push(text.clone());
        replays.push(Replay {
            exit_code: out.status,
            stack_top: extract_stack_top(&text),
            message: faio_agents::triage::message_from_text(&text),
            raw_stderr: Some(text.clone()),
        });
    }

    let evidence = CrashEvidence {
        harness_id: args.harness.clone(),
        artifact: args.artifact.clone(),
        binary: args.binary.clone(),
        panic_at: args.panic_at.clone(),
        replays,
        table_sha: table_sha.clone(),
        crate_src: Some(args.src.clone()),
        harness_src: Some(
            args.out
                .join("harnesses")
                .join(format!("harness_{}.rs", args.harness)),
        ),
    };
    // **必须走 triage_with 并传方言**：`triage()` 不传 dialect，
    // C 的全部方言逻辑（LibraryBug 升级、anchor_from_assert、crate_frame）
    // 在 CLI 路径上完全不生效 —— 运维看到的报告不是管线据以决策的那份
    // （2026-11-19 评审：两套判定）。
    let c_dialect = faio_agents::c_crash::CDialect {
        src_marker: Some(Box::leak(
            args.src.display().to_string().into_boxed_str(),
        )),
    };
    let verdict = triage_with(&evidence, &table, Some(&c_dialect))
        .map_err(|e| FuzzForgeError::State(format!("triage 拒绝：{e}")))?;

    let dir = args.out.join("crash_reports");
    std::fs::create_dir_all(&dir).map_err(|e| FuzzForgeError::io(&dir, e))?;
    let path = dir.join(format!("harness_{}_triage.md", args.harness));
    let body = format!(
        "{}\n\n## 证据\n\n- panic 表 sha256：`{table_sha}`\n- 二进制：`{}`\n- 输入：`{}`\n",
        render_repair(&verdict, &args.harness, &args.artifact.display().to_string()),
        args.binary.display(),
        args.artifact.display()
    );
    std::fs::write(&path, body.as_bytes()).map_err(|e| FuzzForgeError::io(&path, e))?;

    // D10：从重放里抓第一个 crate 源码帧（排除 rustc/core/std/fuzz_targets，
    // 以及 cargo registry——libfuzzer-sys/src/lib.rs 也含 "/src/"）。
    let src_prefix = args.src.display().to_string();
    let crate_frame: Option<String> = replay_texts
        .iter()
        .flat_map(|t| t.split(" at ").skip(1))
        .filter_map(|loc| loc.split_whitespace().next())
        .map(|loc| loc.trim_end_matches(',').to_string())
        .find(|loc| {
            loc.starts_with(&src_prefix)
                && !loc.contains("fuzz_targets")
                && !loc.contains("/fuzz/")
                && !loc.contains("/rustc/")
                && !loc.contains("/library/core/")
                && !loc.contains("/library/std/")
        });
    // D9：结构化落盘（账本撤销读 JSON，而不是 grep md 文本）
    let json_path = dir.join(format!("harness_{}_triage.json", args.harness));
    let json_body = serde_json::json!({
        "harness_id": args.harness,
        "verdict": verdict.verdict.label(),
        "anchor": verdict.anchor,
        "repro_command": verdict.repro_command,
        "doc_mismatch": verdict.doc_mismatch,
        // UBSan 子类别（enum-load 等）：findings 靠它把"确定性 UB"与内存安全分开
        "ub_kind": verdict.ub_kind,
        "table_sha": table_sha,
        "crate_frame": crate_frame,
        // Phase 3：机械 Verdict 与语义 Attribution 分开落盘，供 findings 证据分类使用。
        "attribution_kind": verdict.attribution.kind.label(),
        "attribution_reason": &verdict.attribution.reason,
        "oracle": verdict.attribution.oracle.map(faio_agents::oracle::kind_name),
        "source": "triage-cmd",
    });
    let _ = std::fs::write(
        &json_path,
        serde_json::to_vec_pretty(&json_body).unwrap_or_default(),
    );
    println!(
        "判定：{}（锚点 {}，归因 {}）→ {}",
        verdict.verdict.label(),
        verdict.anchor,
        verdict.attribution.kind.label(),
        path.display()
    );
    Ok(())
}

pub(crate) fn extract_stack_top(text: &str) -> Option<String> {
    for line in text.lines() {
        let t = line.trim();
        if t.contains("panicked at ")
            || t.starts_with("== ERROR:")
            || t.starts_with("SUMMARY:")
            || t.contains("ERROR: AddressSanitizer")
            || t.contains("SUMMARY: AddressSanitizer")
            || t.contains("ERROR: libFuzzer")
            || t.contains("SUMMARY: libFuzzer")
        {
            return Some(t.chars().take(180).collect());
        }
    }
    None
}
