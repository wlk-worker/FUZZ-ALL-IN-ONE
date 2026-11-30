//! `faio findings`：把 `crash_reports/*_triage.md` 变成 finding 账本。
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

use faio_agents::findings::{
    is_arithmetic_overflow_panic, is_hard_evidence_with, is_ub_precondition_panic, record,
    render_index, sha256_file, UB_PRECONDITION_KIND,
    Finding, FindingReplay, FindingTriage, TriggerInput, ARITHMETIC_EVIDENCE_KIND,
};
use faio_core::FaioError;
use faio_store::ledger::crash_signature;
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

pub fn run(args: FindingsArgs) -> Result<(), FaioError> {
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

    // 证据目录必须是真目录：符号链接会把写入引到 agent 控制的位置。
    for name in ["gate", "fuzzers", "crash_reports", "findings"] {
        let p = out.join(name);
        if let Ok(md) = std::fs::symlink_metadata(&p) {
            if md.file_type().is_symlink() {
                return Err(FaioError::State(format!(
                    "证据目录 `{name}` 是符号链接：拒绝在不可信路径上生成 findings"
                )));
            }
        }
    }
    // findings 是 gate + 重放重建的派生数据：每次先全部作废，
    // 绝不保留 agent 预置的账本（专家 P4）。
    if let Ok(it) = std::fs::read_dir(out.join("findings")) {
        for e in it.flatten() {
            let p = e.path();
            if p.extension().map(|x| x == "json").unwrap_or(false) {
                let stale = p.with_extension("json.stale");
                let _ = std::fs::remove_file(&stale);
                let _ = std::fs::rename(&p, stale);
            }
        }
    }

    let mut unclassified = 0usize;
    let mut skipped = 0usize;
    let mut accepted = Vec::new();
    let mut rejected = Vec::new();

    let dir = out.join("crash_reports");
    let mut triages: Vec<PathBuf> = Vec::new();
    if let Ok(it) = std::fs::read_dir(&dir) {
        for e in it.flatten() {
            let p = e.path();
            let name = p
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_default();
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
                // 锚点不在 crate 源码树里（崩在 harness / fuzz_targets）：
                // 这不是 crate 的 finding，连 candidate 都不算。
                let anchor = parse_field(&text, "- 机械锚点：").unwrap_or_default();
                // **锚点不在 src 时不再丢弃**（2026-11-19 评审 L1 保留性）：
                // 原来这里 `skipped += 1; continue`，于是锚点选到 glibc 帧
                // （`nptl/pthread_kill.c:43`，实际是 abort 链第 4 帧）的 9 条
                // 库内 assert 崩溃**从未进过账本** —— 不是降级，是消失。
                // 现在：不在 src 也进档，标 `anchor-outside-src`，留给人工/重锚定。
                let anchor_outside_src = args
                    .src
                    .as_deref()
                    .map(|s| !anchor.is_empty() && !anchor_path_in_src(&anchor, s))
                    .unwrap_or(false);
                if anchor_outside_src {
                    skipped += 1; // 仍然计数（报表显示"锚点在源外 N 条"），但**不 continue**
                }
                let triage_meta = read_triage_meta(&dir, &harness_id);
                // 缺版本号（如 bench crate 没有 Cargo.toml）不该把整条证据丢掉：
                // missing_fields 只查空串，这里回落成 unknown 而不是留空。
                let crate_version = if crate_version.trim().is_empty() {
                    "unknown".to_string()
                } else {
                    crate_version.clone()
                };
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
                    &triage_meta,
                );
                let artifact = finding.trigger_input.path.clone();
                let res = record(out, finding, Some(&artifact));
                accepted.extend(res.accepted);
                rejected.extend(res.rejected);
            }
            "unclassified" => unclassified += 1,
            // **flaky 也要进账本**（2026-11-21 实测）：同一次输入 20 次重放全部崩溃，
            // 但其中 8 次是 SIGSEGV、12 次是 UBSan —— 栈顶不一致被 triage 判 flaky。
            // 原来 `_ => skipped` 把它**整条丢掉**（不是降级，是消失），与
            // "宁可多报不可误伤"冲突。现在按 candidate 入账（进"疑似"栏），
            // 由人工判断；harness-error 仍然丢弃（那不是库的问题）。
            "flaky" => {
                let triage_meta = read_triage_meta(&dir, &harness_id);
                let crate_version = if crate_version.trim().is_empty() {
                    "unknown".to_string()
                } else {
                    crate_version.clone()
                };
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
                    &triage_meta,
                );
                let artifact = finding.trigger_input.path.clone();
                let res = record(out, finding, Some(&artifact));
                accepted.extend(res.accepted);
                rejected.extend(res.rejected);
            }
            _ => skipped += 1, // harness-error
        }
    }

    // G2b：被现行 triage 推翻的旧 finding 也要撤销（不只是"字段不全"的）。
    if let Ok(it) = std::fs::read_dir(out.join("findings")) {
        for e in it.flatten() {
            let path = e.path();
            if path.extension().map(|x| x == "json").unwrap_or(false) {
                if let Ok(text) = std::fs::read_to_string(&path) {
                    if let Ok(f) = serde_json::from_str::<faio_agents::findings::Finding>(&text) {
                        let json_path = dir.join(format!("harness_{}_triage.json", f.harness_id));
                        let ok = std::fs::read_to_string(&json_path)
                            .ok()
                            .and_then(|t| serde_json::from_str::<serde_json::Value>(&t).ok())
                            .and_then(|v| {
                                v.get("verdict")
                                    .and_then(|x| x.as_str())
                                    .map(|s| s.to_string())
                            })
                            // flaky 也要保留（2026-11-21）：同输入 20 次全崩但模式不同，
                            // 撤销它等于把真实但不稳定的证据消失掉。
                            .map(|v| v == "candidate" || v == "library-bug" || v == "flaky")
                            .unwrap_or_else(|| {
                                let md = dir.join(format!("harness_{}_triage.md", f.harness_id));
                                std::fs::read_to_string(&md).map(|t| {
                                    t.contains("candidate")
                                        || t.contains("library-bug")
                                        || t.contains("flaky")
                                })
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
                    if let Ok(f) = serde_json::from_str::<faio_agents::findings::Finding>(&text) {
                        // 字段不全，或者 headline 记录已经站不住（崩在 harness / 0 字节输入 /
                        // 重放不齐）——后者是 `--injected` 直通晋升留下的假记录。
                        if !f.missing_fields().is_empty() || !finding_evidence_ok(&f) {
                            let revoked = path.with_extension("json.revoked");
                            let _ = std::fs::rename(&path, revoked);
                        }
                    }
                }
            }
        }
    }

    // 维护性去重（幂等）：即使调用方没加 --dedupe，也保证 confirmed 账本里
    // 没有同一 crash_signature 的重复记录；`--dedupe` 复用的也是这个入口。
    run_dedupe(out)?;
    // replay 证据有独立命名空间，但必须有读端：只汇总为候选，绝不进 headline。
    let replay_candidates = surface_replay_candidates(out)?;
    if replay_candidates > 0 {
        println!("replay 候选 {replay_candidates} 条（findings/replay_candidates.json，不计入 headline）");
    }

    let llm_error = read_round_llm_error(out);
    let index = render_index(out, unclassified, llm_error);
    let md = out.join("findings.md");
    std::fs::write(&md, index.as_bytes()).map_err(|e| FaioError::io(&md, e))?;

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
    triage_meta: &TriageMeta,
) -> Finding {
    let repro = parse_field(triage_text, "- 复现命令：").unwrap_or_default();
    let gate_penalty = gate_penalty(out, harness_id);
    let artifact = parse_field(triage_text, "- crash artifact：").unwrap_or_default();
    // md 是 agent 可写的：路径必须 canonicalize 到本轮 `fuzzers/fuzzer_<id>/crashes/`
    // 之下、文件名是 crash-/leak-、且非空；绝对路径与 `..` 一律不认。
    let mut artifact_path = PathBuf::from(&artifact);
    if !artifact_path.is_file() || valid_artifact(out, harness_id, &artifact_path).is_none() {
        // md 里的路径不可用时，退回本轮 crashes/ 里的第一个真实 artifact（仍然要过自证）。
        if let Some(found) = first_crash_artifact(out, harness_id) {
            artifact_path = found;
        }
    }
    let trigger_sha = sha256_file(&artifact_path).unwrap_or_default();
    let bytes = std::fs::metadata(&artifact_path)
        .map(|m| m.len())
        .unwrap_or(0);
    // 专家 P0：不信 crash_reports 里 agent 可写的 md/js“结论”——
    // 本进程用 gate 记录过 sha 的二进制重放 3 次，自己看栈顶、自己定 evidence_kind。
    let self_replay = self_replay(out, harness_id, &artifact_path, src, commit);
    let (anchor, replays, evidence_kind, replay_ok) = match &self_replay {
        Some(ev) => (
            ev.anchor.clone(),
            ev.replays.clone(),
            // 优先用验证器已经判定的种类（`gdb_replay` / `text_replay` 各自填了
            // `kind`）。gdb 模式下 `ev.output` 是 gdb 的文本、不含 `panicked at`，
            // 拿它去分类只会得到 `unknown`。
            match ev.kind {
                "sanitizer" => "sanitizer".to_string(),
                "oracle" => "oracle-assert".to_string(),
                // **gdb 只看到信号，看不出是不是 ASan 报的内存错误**（2026-11-19 实测）：
                // r1 的 某 C/C++ 媒体库 空指针解引用是 ASan 报的 `SEGV on unknown address`，
                // 但 gdb 只会说 "received signal SIGSEGV" → 被钉成 `panic`
                // → 永远进不了硬证据白名单（confirmed 只认 sanitizer/oracle-assert）
                // → 一个 3/3 可复现的真缺陷停在 `candidate`。
                //
                // 判据：重放输出里有没有 ASan 报告头。gdb `-batch` 会把
                // inferior 的 stderr 一并打出来，所以 ASan 的
                // `ERROR: AddressSanitizer: ...` 就在 ev.output 里。
                // **gdb 只看到信号，拿不到 ASan 报告头**（2026-11-19 实测）：
                // gdb 在 ASan handler 之前就截住了信号，输出里只有
                // `Thread 1 "x" received signal SIGSEGV` 和 `this=0x0`（空指针证据），
                // 没有 `ERROR: AddressSanitizer: ...`。
                //
                // 所以证据类别要**与 triage 报告合并取**：
                //   self_replay 证明"可复现 + 锚点在哪"（3/3 + 栈帧）
                //   triage 报告（trusted source）证明"是哪一类"（ASan/UBSan/LSan）
                // 只看 gdb 会永远停在 `panic`，真缺陷进不了硬证据白名单。
                "panic" | "signal" => {
                    if ev.output.contains("AddressSanitizer")
                        || ev.output.contains("UndefinedBehaviorSanitizer")
                    {
                        "sanitizer".to_string()
                    } else {
                        // gdb 看不到 ASan 时，退回 triage 报告的判定（它读的是
                        // 真实重放的 stderr，含 `ERROR: AddressSanitizer: SEGV ...`）
                        let from_report =
                            classify_evidence_kind(triage_text, triage_meta).to_string();
                        if from_report == "panic" || from_report == "unknown" {
                            "panic".to_string()
                        } else {
                            from_report
                        }
                    }
                }
                // text 模式（`kind == "text"`）与其它未知种类：从输出文本兜底。
                _ => classify_output_kind(&ev.output),
            },
            // 两种验证器都算"验证过"：gdb 给真实栈帧，text 给 3/3 退出码 + 文本锚点。
            // 重复性由下面的 `replays.len()==3 && 全非零 && 栈顶一致` 独立兜底。
            ev.verifier == "gdb" || ev.verifier == "text",
        ),
        None => (
            parse_field(triage_text, "- 机械锚点：").unwrap_or_default(),
            Vec::new(),
            classify_evidence_kind(triage_text, triage_meta).to_string(),
            false,
        ),
    };
    // **泄漏归因**（2026-11-30 评审）：LSan 只能证明"有内存没释放"，不能证明是谁的。
    // 分配站点落在 harness 自己的 TU 上（例如 `inflateInit2_` 由 harness 直接调用、
    // 没配 `inflateEnd`）→ 判 `leak-harness`（契约问题，不计分）；只有分配站点落在
    // 库源码里，才保留 `leak` 记账。
    let evidence_kind = if evidence_kind == "leak" {
        let text = self_replay
            .as_ref()
            .map(|ev| ev.output.as_str())
            .unwrap_or_default();
        match faio_core::crash::leak_attribution(text) {
            faio_core::crash::LeakAttribution::Harness => "leak-harness".to_string(),
            _ => evidence_kind,
        }
    } else {
        evidence_kind
    };
    // **锚点仲裁**（2026-11-24 实测）：自证重放（gdb）用单一基址解析 DWARF 相对路径，
    // 库帧（相对 DWARF 路径，如 `<subdir>/<file>.c:NNNN`）解析失败 → 跳过，最终返回 **harness 帧**
    // `build/harness_0004.c:116`，把真实崩溃点覆盖掉；报告因此写"崩溃于 harness"。
    // 规则：自证锚点落在 harness/build 目录时，**优先采用 triage 的机械锚点**（它已排除 harness 帧）。
    let anchor_is_harness = anchor.contains("build/harness_")
        || anchor.contains("/harnesses/")
        || anchor.ends_with(".c:") ;
    // triage 报告的机械锚点不在结构体里，直接从 md 文本取（同一来源，不新增解析器）。
    let triage_anchor = parse_field(triage_text, "- 机械锚点：").unwrap_or_default();
    let anchor = if anchor_is_harness
        && !triage_anchor.is_empty()
        && !triage_anchor.contains("build/harness_")
        && !triage_anchor.contains("/harnesses/")
    {
        tracing::warn!(
            self_replay = %anchor,
            triage = %triage_anchor,
            "自证锚点落在 harness 帧 → 改用 triage 的库帧锚点"
        );
        triage_anchor
    } else {
        anchor
    };

    let crate_frame = match (&self_replay, triage_meta.crate_frame.as_deref()) {
        (Some(ev), _) => {
            if src
                .map(|s| anchor_path_in_src(&ev.anchor, s))
                .unwrap_or(false)
            {
                Some(ev.anchor.clone())
            } else {
                None
            }
        }
        (None, m) => m.map(|x| x.to_string()),
    };

    let harness_path = faio_agents::lang::find_harness_source(
        &out.join("harnesses"),
        harness_id,
    )
    .unwrap_or_else(|| {
        out.join("harnesses")
            .join(faio_agents::lang::harness_source_name(harness_id, "rs"))
    });
    let harness_sha = sha256_file(&harness_path).unwrap_or_default();

    let binary_sha = match &self_replay {
        Some(ev) => ev.binary_sha.clone(),
        None => read_binary_sha(out, harness_id),
    };

    let verdict = parse_field(triage_text, "- 判定：`").unwrap_or_default();
    // 证据门：confirmed / confirmed-injected 都必须满足机械条件。
    // `--injected` 只说明"靶子 crate 被注入过缺陷"，不是一条 finding 的证据；
    // 上一版只要加 `--injected` 就把任何 candidate 晋升成 confirmed-injected，
    // 连"崩在 harness 自己、触发输入 0 字节"的记录都能进 headline。
    let anchor_in_src = match src {
        Some(s) => anchor_path_in_src(&anchor, s),
        None => false,
    };
    // self_replay 内部已经校验 3 次 exit!=0、栈顶一致、二进制 sha 与 gate 记录一致。
    let replay_ok = replay_ok
        && replays.len() == 3
        && replays.iter().all(|r| faio_core::exitcode::is_crash(r.exit_code))
        && replays
            .iter()
            .map(|r| normalize_top(&r.stack_top))
            .collect::<std::collections::BTreeSet<_>>()
            .len()
            == 1;
    let reproducible = anchor_in_src && bytes > 0 && replay_ok;
    // 晋升规则（验收 P0-2）：candidate 只有在“硬证据 + 锚点在 crate 源码”时才可
    // confirmed；ASan/算术溢出是硬证据，`unimplemented!`/harness 断言不是。
    let crate_frame_in_src = match (&crate_frame, src) {
        (Some(f), Some(s)) => anchor_path_in_src(f, s),
        _ => false,
    };
    // 唯一权威：normalize 后的 evidence_kind 白名单。禁止再从 md 原文兜底——
    // 那是 agent 可写目录里的文本，等于第二套白名单（专家复审 F1）。
    // 算术溢出默认仍只算 candidate；`FAIO_CONFIRM_ARITHMETIC=1` 才按硬证据晋升。
    let hard_evidence = is_hard_evidence_with(&evidence_kind, arithmetic_confirmation_enabled());
    // **契约降级不阻止晋升**（2026-11-30 用户裁决）：只要锚点在 crate 源码、
    // 3/3 可复现、且是带类型的硬证据，就是真缺陷；CONTRACT 的行号/写法问题只记
    // `downgraded_by_contract`（审计可见），不再把证据挡在 confirmed 之外
    // ——否则一条真实的库侧堆越界写永远只能停在"疑似"。
    let promotable_candidate =
        verdict == "candidate" && reproducible && crate_frame_in_src && hard_evidence;
    // 词表：注入靶子 -> confirmed-injected；真 crate 的 library-bug 或硬证据 candidate
    // -> confirmed；其余 candidate 仍不计入 headline。
    // **FAKED_STATE 的机械后果**（2026-11-26 复核）：harness 自己声明"手搓了库状态"
    // = 放弃本族漏洞发现权；它的崩溃一律降为契约档（证据保留，人工可推翻）。
    let faked_state = harness_declared_faked_state(out, harness_id);
    // **PRECONDITION-ARTIFACT / SKIP-TARGET 的机械后果**（2026-11-26 复核）：
    // 模型自己声明"这个站点是前置缺失"或"跳过该站点"后，同站点的崩溃不能当漏洞。
    let artifact_claim = harness_artifact_claim(out, harness_id, &anchor);
    let attribution_harness =
        triage_meta.attribution_kind.as_deref() == Some("harness-violation");
    // **契约软门结果也是降档输入**（2026-11-26 复核）：否则"不写契约"零代价，
    // 模型最优策略就是永远不写（免死金牌）。
    let contract_failed = harness_contract_ok(out, harness_id) == Some(false);
    // 降档判定抽成纯函数（有测试锁；删掉任一路会红）。
    let downgrade = faio_agents::findings::contract_downgrade(
        injected,
        faked_state || contract_failed,
        artifact_claim,
        attribution_harness,
    );
    let downgrade_reason = if contract_failed {
        "harness_contract_check_failed"
    } else if faked_state {
        "faked_state_declared"
    } else if artifact_claim {
        "artifact_or_skip_claim"
    } else if attribution_harness {
        "attribution_harness_violation"
    } else {
        "none"
    };
    let finding_triage = if injected {
        // 注入靶子也不能绕过硬证据白名单（agent 可用 --injected 自己晋升）。
        if reproducible && hard_evidence {
            FindingTriage::ConfirmedInjected
        } else {
            FindingTriage::Candidate
        }
    } else if downgrade && reproducible {
        // **harness 契约违约单独一档**（2026-11-26）：FAKED_STATE / ARTIFACT-SKIP /
        // 语义归因 harness-violation 任一路成立，即降档；证据与复现全部保留。
        FindingTriage::HarnessContract
    } else if evidence_kind == "tsan-race" && crate_frame_in_src && bytes > 0 {
        // 竞争不可能 3/3 稳定重现：用"库内帧 + 有输入"即可落人工核查档，
        // 不进 headline，但绝不因为不稳重现而消失。
        FindingTriage::NeedsManualTriage
    } else if reproducible && crate_frame_in_src && verdict == "library-bug" {
        // **可复现 + 崩在库帧 + triage 判 library-bug，但证据类型不够硬**
        // → 落 `NeedsManualTriage`，不是 `Candidate`（2026-11-19 评审）。
        //
        // 为什么必须单独一档：`Candidate` 在报表里只打一行 JSON 路径，
        // 客观上等于"看不见"；而这一类（SEGV 无类型、库内 assert、库内 leak）
        // 完全可能是真漏洞 —— 远距离越界 ASan 报不出类型，
        // 而 hb-aat-layout.cc:308 那种输入驱动野指针就是这种。
        //
        // **它可以接受误报，但绝不能误伤**：所以它列进报表 B 段「待人工核查」，
        // 逐条带 anchor / sha / repro，不计入 headline 但绝不隐藏。
        FindingTriage::NeedsManualTriage
    } else if (verdict == "library-bug" && hard_evidence || promotable_candidate) && reproducible {
        // `library-bug` 文本同样来自 md；它不能绕过硬证据白名单（专家复审 F3）。
        FindingTriage::Confirmed
    } else if dos_confirmation_enabled()
        && verdict == "candidate"
        && reproducible
        && crate_frame_in_src
        && matches!(evidence_kind.as_str(), "contract-panic" | "panic" | "leak")
    {
        // 发布版可达的确定性 panic（DoS）。
        //
        // 和 `Confirmed` 分开计，因为「这个崩溃是库违约还是调用方违约」没法完全
        // 机械判定（harness 手搓非法结构体是真实风险）。这里只保证三件可机械
        // 检查的事：3/3 重放、锚点在 crate 源文件、不是算术溢出（走 opt-in 的
        // `panic-arithmetic`）也不是契约站点（走 `CrashClass::ContractPanic`）。
        // 报告里必须标「暴露面与查重待人工」。
        FindingTriage::ConfirmedDos
    } else {
        FindingTriage::Candidate
    };

    // api：锚点是 file:line，要反查所属函数；公开 API 再沿委派走一跳（尽力而为）
    // D10：若 panic 锚点在 core/std 里，用 backtrace 抓到的 crate 帧来解析 API
    let api_anchor = match crate_frame {
        Some(f) if anchor.contains("/library/core/") || anchor.contains("/rustc/") => f.to_string(),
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
        oracle_type: if self_replay
            .as_ref()
            .map(|e| e.output.contains("ORACLE:"))
            .unwrap_or(false)
        {
            "invariant".to_string()
        } else {
            "panic/asan".to_string()
        },
        evidence_kind,
        // UBSan 子类别来自 triage json（orchestrator 写的结构化字段）
        ub_kind: triage_meta.ub_kind.clone(),
        cost_tokens,
        commit: commit.to_string(),
        harness_sha256: harness_sha,
        binary_sha256: binary_sha,
        round_id: round_id.to_string(),
        harness_id: harness_id.to_string(),
        downgraded_by_contract: if downgrade {
            Some(downgrade_reason.to_string())
        } else {
            gate_penalty.clone()
        },
    }
}

/// triage 报告里与 finding 证据相关的结构化字段。
#[derive(Debug, Default, Clone)]
struct TriageMeta {
    /// UBSan 子类别（非空 = 确定性 UB 但不是内存安全缺陷）
    ub_kind: String,
    crate_frame: Option<String>,
    attribution_kind: Option<String>,
    oracle: Option<String>,
    /// 结构化产者：`orchestrator` / `triage-cmd`。缺省视为不可信文本。
    source: Option<String>,
}

/// 读 `crash_reports/harness_<id>_triage.json`；老报告没有归因字段时回退读 markdown。
fn read_triage_meta(dir: &Path, harness_id: &str) -> TriageMeta {
    let mut meta = TriageMeta::default();
    let path = dir.join(format!("harness_{harness_id}_triage.json"));
    if let Ok(text) = std::fs::read_to_string(&path) {
        if let Ok(value) = serde_json::from_str::<serde_json::Value>(&text) {
            meta.crate_frame = value
                .get("crate_frame")
                .and_then(|x| x.as_str())
                .map(|x| x.to_string());
            meta.attribution_kind = value
                .get("attribution_kind")
                .and_then(|x| x.as_str())
                .map(|x| x.to_string());
            meta.oracle = value
                .get("oracle")
                .and_then(|x| x.as_str())
                .map(|x| x.to_string());
            meta.ub_kind = value
                .get("ub_kind")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_string();
            meta.source = value
                .get("source")
                .and_then(|x| x.as_str())
                .map(|x| x.to_string());
        }
    }
    // 只信结构化 JSON：md 在 agent 可写目录里，不能当归因/oracle 的权威来源。
    // 老报告缺字段时宁可为空（后续判为 contract-panic/panic），也不回退 md。
    meta
}

/// `FAIO_CONFIRM_ARITHMETIC` 开关：默认关（算术溢出只记 candidate）。
/// `FAIO_CONFIRM_DOS=0/false/off` 关闭 confirmed-dos 这一栏（默认开）。
///
/// 默认开的原因：`lex.rs:119` 这类失败（slice 索引越界、发布版 3/3、公开 API 可达）
/// 是真实的可复现 DoS，只因为「panic 不是 sanitizer」被挡在 headline 之外，
/// 导致整个项目产出恒为 0。
fn dos_confirmation_enabled() -> bool {
    !matches!(
        std::env::var("FAIO_CONFIRM_DOS").as_deref(),
        Ok("0") | Ok("false") | Ok("off")
    )
}

fn arithmetic_confirmation_enabled() -> bool {
    match std::env::var("FAIO_CONFIRM_ARITHMETIC") {
        Ok(v) => {
            let v = v.trim();
            !(v.is_empty()
                || v == "0"
                || v.eq_ignore_ascii_case("false")
                || v.eq_ignore_ascii_case("off"))
        }
        Err(_) => false,
    }
}

/// 证据种类归一化：sanitizer / oracle-assert / panic-arithmetic / contract-panic / panic。
///
/// 硬证据只认**具体**模式：
/// - sanitizer 只认 ASan 明确报告，不把裸 `overflow` 子串当内存错误
///   （`capacity overflow` 是库的既定 CapacityError 语义，不是 sanitizer）；
/// - oracle-assert 只认结构化 `meta.oracle`，不从 md 文案反推；
/// - contract-panic 仍可标注，但**不再进硬证据白名单**（见 findings::HARD_EVIDENCE_KINDS）。
/// 该 harness 是否在 `state/artifact_claims.json` 里声明了与 `anchor` 同站点的
/// `PRECONDITION-ARTIFACT` / `SKIP-TARGET`。
fn harness_artifact_claim(out: &Path, harness_id: &str, anchor: &str) -> bool {
    let Ok(text) = std::fs::read_to_string(out.join("state/artifact_claims.json")) else {
        return false;
    };
    let Ok(v) = serde_json::from_str::<serde_json::Value>(&text) else {
        return false;
    };
    let anchor = anchor.trim();
    if anchor.is_empty() {
        return false;
    }
    let tail: String = anchor
        .rsplit('/')
        .take(2)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect::<Vec<_>>()
        .join("/");
    let matches = |site: &str| {
        let site = site.trim();
        if site.is_empty() {
            return false;
        }
        site.ends_with(anchor)
            || anchor.ends_with(site)
            || (!tail.is_empty() && site.ends_with(&tail))
    };
    v.get("claims")
        .and_then(|x| x.as_array())
        .map(|arr| {
            arr.iter().any(|c| {
                if c.get("harness").and_then(|h| h.as_str()) != Some(harness_id) {
                    return false;
                }
                for key in ["artifacts", "skips"] {
                    if let Some(list) = c.get(key).and_then(|x| x.as_array()) {
                        if list
                            .iter()
                            .filter_map(|s| s.as_str())
                            .any(|s| matches(s))
                        {
                            return true;
                        }
                    }
                }
                false
            })
        })
        .unwrap_or(false)
}

/// 读 `state/contract_check.json`，返回该 harness 的契约校验是否通过。
/// `None` = 没有记录（旧轮/非 C 目标），不参与降档。
fn harness_contract_ok(out: &Path, harness_id: &str) -> Option<bool> {
    let text = std::fs::read_to_string(out.join("state/contract_check.json")).ok()?;
    let v: serde_json::Value = serde_json::from_str(&text).ok()?;
    let checks = v.get("checks")?.as_array()?;
    if checks.is_empty() {
        return None;
    }
    if let Some(found) = checks.iter().find_map(|c| {
        (c.get("harness")?.as_str()? == harness_id)
            .then(|| c.get("ok").and_then(|x| x.as_bool()).unwrap_or(false))
    }) {
        return Some(found);
    }
    // 文件里有检查记录、却没有这个 harness（改名/删源都算）→ 按未通过处理，
    // 否则"改个文件名"就是一条零代价绕过路径（2026-11-26 复核 C①）。
    Some(false)
}

/// 该 harness 是否在 `state/faked_state.json` 里声明了 FAKED_STATE。
fn harness_declared_faked_state(out: &Path, harness_id: &str) -> bool {
    let Ok(text) = std::fs::read_to_string(out.join("state/faked_state.json")) else {
        return false;
    };
    let Ok(v) = serde_json::from_str::<serde_json::Value>(&text) else {
        return false;
    };
    v.get("harnesses")
        .and_then(|x| x.as_array())
        .map(|a| {
            a.iter().any(|e| {
                e.get("harness").and_then(|h| h.as_str()) == Some(harness_id)
            })
        })
        .unwrap_or(false)
}

fn classify_evidence_kind(triage_text: &str, meta: &TriageMeta) -> &'static str {
    // sanitizer 文本只有在结构化产者签名的报告里才算数：md 位于 agent 可写目录，
    // 单靠文本无法区分真实 ASan 与伪造（专家复审 F3）。
    let trusted = matches!(
        meta.source.as_deref(),
        Some("orchestrator") | Some("triage-cmd")
    );
    let lowered = triage_text.to_lowercase();
    // 泄漏**必须**先判：LSan 的报告头是 `ERROR: LeakSanitizer`，正文里又会提到
    // AddressSanitizer（同一套运行时），按下面的 sanitizer 分支会把它错误地
    // 归类成内存破坏类硬证据。
    if trusted
        && (triage_text.contains("LeakSanitizer")
            || lowered.contains("detected memory leaks")
            // LSan 的 SUMMARY 行是 `AddressSanitizer: N byte(s) leaked in M allocation(s)`
            || lowered.contains("byte(s) leaked")
            || lowered.contains("leaked in"))
    {
        return "leak";
    }
    // **只认带类型的 ASan 错误**（2026-11-19 评审 P0，G3）：
    // 原来只要文本里出现 `AddressSanitizer` 就给 `sanitizer`，
    // 于是 `AddressSanitizer: SEGV on unknown address 0x40`（说不出类型的崩溃）
    // 也能晋升 confirmed —— 那个 某 C/C++ 媒体库 假阳性就是这么进来的。
    // 硬证据 = ASan 报告了**具体类别**，不是"ASan 说了句话"。
    const TYPED: &[&str] = &[
        "heap-buffer-overflow",
        "stack-buffer-overflow",
        "global-buffer-overflow",
        "intra-object-overflow",
        "heap-use-after-free",
        "double-free",
        "invalid-free",
        "use-of-uninitialized-value",
        "attempting free on address which was not malloc",
    ];
    if trusted && TYPED.iter().any(|k| lowered.contains(k)) {
        return "sanitizer";
    }
    // **旧的宽泛 AddressSanitizer 分支已删除**（2026-11-19 评审 P0，G3）：
    // 它只要看到 `AddressSanitizer` 字样就给 `sanitizer`，于是
    // `AddressSanitizer: SEGV on unknown address 0x40`（说不出类型的崩溃）
    // 也能晋升 confirmed —— 某 C/C++ 媒体库 那个假阳性就是这么进来的。
    // 现在只有上面 TYPED 白名单里的**带类型**错误才算硬证据。
    if trusted && lowered.contains("use-after-poison") {
        return "sanitizer";
    }
    // **TSan 的数据竞争单独一类**（2026-11-28 第 6 项）：它不可 3/3 稳定重现，
    // 不能进硬证据白名单，但必须留档（`NeedsManualTriage`），否则会被 flaky 判据吃掉。
    if trusted && lowered.contains("threadsanitizer") && lowered.contains("data race") {
        return "tsan-race";
    }
    // oracle 也必须是结构化产者签名：agent 可写 JSON 里一行 "oracle" 不能直接晋升
    // （专家实测：无 source、无 ASan 的 oracle 键即可伪造 confirmed）。
    if trusted && meta.oracle.is_some() {
        return "oracle-assert";
    }
    // UB 检查报告也带 `panicked at` 前缀，必须在 arithmetic / panic 之前判。
    if trusted && is_ub_precondition_panic(triage_text) {
        return UB_PRECONDITION_KIND;
    }
    if trusted && is_arithmetic_overflow_panic(triage_text) {
        return ARITHMETIC_EVIDENCE_KIND;
    }
    if meta.attribution_kind.as_deref() == Some("library-contract")
        || triage_text.contains("未文档化")
    {
        return "contract-panic";
    }
    "panic"
}

/// `faio findings --dedupe` 的结果。
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct DedupeReport {
    /// 参与检查的 confirmed finding 数。
    pub examined: usize,
    /// 去重后保留的数量。
    pub kept: usize,
    /// 被移除（改名 `.json.deduped`）的 finding id，按确定性顺序。
    pub removed: Vec<String>,
}

/// 汇总 `replay/triage/*.json` 的候选证据（只读结构化 JSON，不写 confirmed）。
///
/// replay 命中不进 campaign 的 `crash_reports/`；没有读端时证据等于孤儿。
/// 这里只产出 `findings/replay_candidates.json`，与 headline 完全隔离。
pub fn surface_replay_candidates(out: &Path) -> Result<usize, FaioError> {
    // writer 在 base/replay/triage；campaign 调 findings 时 --out 是 base/rN。
    let mut dir = out.join("replay/triage");
    if !dir.is_dir() {
        if let Some(base) = out.parent() {
            let candidate = base.join("replay/triage");
            if candidate.is_dir() {
                dir = candidate;
            }
        }
    }
    let mut entries: Vec<serde_json::Value> = Vec::new();
    if let Ok(read) = std::fs::read_dir(&dir) {
        let mut files: Vec<PathBuf> = read.flatten().map(|e| e.path()).collect();
        files.sort();
        for path in files {
            if path.extension().is_none_or(|ext| ext != "json") {
                continue;
            }
            let Ok(text) = std::fs::read_to_string(&path) else {
                continue;
            };
            let Ok(value) = serde_json::from_str::<serde_json::Value>(&text) else {
                continue;
            };
            if value.get("source").and_then(|x| x.as_str()) != Some("replay") {
                continue;
            }
            if value.get("verdict").and_then(|x| x.as_str()) != Some("candidate") {
                continue;
            }
            entries.push(serde_json::json!({
                "harness_id": value.get("harness_id"),
                "anchor": value.get("anchor"),
                "pre_fix_commit": value.get("pre_fix_commit"),
                "seed": value.get("seed"),
                "triage": "candidate",
            }));
        }
    }
    let target = out.join("findings");
    std::fs::create_dir_all(&target).map_err(|e| FaioError::io(&target, e))?;
    faio_store::atomic_write_json(&target.join("replay_candidates.json"), &entries)?;
    Ok(entries.len())
}

/// 按归一化 crash_signature 去重 confirmed finding。
///
/// 规则：
/// - 只处理 `confirmed` / `confirmed-injected` 且字段完整的记录；
/// - 排序后保留**第一个**（文件名最小，确定性），重复项改名为 `<id>.json.deduped`；
/// - 幂等：第二次运行 `removed` 为空。
pub fn dedupe_confirmed(out: &Path) -> Result<DedupeReport, FaioError> {
    let dir = out.join("findings");
    let mut paths: Vec<PathBuf> = Vec::new();
    if let Ok(entries) = std::fs::read_dir(&dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(|x| x.to_str()) == Some("json") {
                paths.push(path);
            }
        }
    }
    paths.sort();

    let mut report = DedupeReport::default();
    let mut seen: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    for path in paths {
        let text = std::fs::read_to_string(&path).map_err(|e| FaioError::io(&path, e))?;
        let finding: Finding = match serde_json::from_str(&text) {
            Ok(finding) => finding,
            Err(_) => continue,
        };
        if !finding.triage.counted() || !finding.missing_fields().is_empty() {
            continue;
        }
        report.examined += 1;
        let signature = normalized_finding_signature(&finding);
        if seen.insert(signature) {
            report.kept += 1;
            continue;
        }
        let deduped = path.with_extension("json.deduped");
        std::fs::rename(&path, &deduped).map_err(|e| FaioError::io(&path, e))?;
        report.removed.push(finding.id());
    }
    Ok(report)
}

/// `faio findings --dedupe` 的入口（main.rs 接线调用这个；保持 out 参数简单）。
pub fn run_dedupe(out: &Path) -> Result<(), FaioError> {
    let report = dedupe_confirmed(out)?;
    println!(
        "dedupe: examined={} kept={} removed={}",
        report.examined,
        report.kept,
        report.removed.len()
    );
    for id in &report.removed {
        println!("  deduped {id}");
    }
    Ok(())
}

/// confirmed finding 的归一化 signature：api_impl + 第一次重放的归一化栈顶。
fn normalized_finding_signature(finding: &Finding) -> String {
    let api = normalize_signature_part(&finding.api_impl);
    let top = finding
        .replays
        .first()
        .map(|replay| normalize_signature_part(&replay.stack_top))
        .unwrap_or_default();
    crash_signature(&[api.as_str(), top.as_str()])
}

/// 归一化 signature 片段：去地址、去括号/逗号、小写、合并空白。
fn normalize_signature_part(raw: &str) -> String {
    let mut parts: Vec<String> = Vec::new();
    for token in raw.split_whitespace() {
        if token.starts_with("0x") || token.starts_with("0X") {
            continue;
        }
        let cleaned: String = token
            .chars()
            .filter(|c| !matches!(c, '(' | ')' | ',' | ';'))
            .collect();
        if cleaned.is_empty() {
            continue;
        }
        parts.push(cleaned.to_lowercase());
    }
    parts.join(" ")
}

/// 三次重放的栈顶对比：去掉 `thread '<unnamed>' (<tid>)` 前缀（tid 每次都变）。
fn normalize_top(s: &str) -> String {
    match s.find("panicked at") {
        Some(i) => s[i..].trim().to_string(),
        None => s.trim().to_string(),
    }
}

/// 锚点是否落在 crate 源码树里（harness 自己的断言、fuzz_targets 都不算）。
fn anchor_path_in_src(anchor: &str, src: &Path) -> bool {
    let file = anchor.rsplit_once(':').map(|(f, _)| f).unwrap_or(anchor);
    if file.contains("fuzz_targets") || file.contains("/harnesses/") {
        return false;
    }
    // C 目标的 harness 是 `<out>/build/harness_XXXX.c`（gdb/ASan 给相对路径
    // `build/harness_0001.c`）——"崩在 harness 自己"同样不算库漏洞（2026-11-24）。
    let basename = file.rsplit('/').next().unwrap_or(file);
    if basename.starts_with("harness_") {
        return false;
    }
    let root = src.canonicalize().unwrap_or_else(|_| src.to_path_buf());
    let raw = Path::new(file);
    // 相对锚点（`src/lib.rs:12`）必须相对 crate 根解析；直接 canonicalize 会
    // 相对进程 CWD 解析失败，把所有相对锚点的真 finding 判假。
    let candidate = if raw.is_absolute() {
        raw.to_path_buf()
    } else {
        root.join(raw)
    };
    if let Ok(f) = candidate.canonicalize() {
        return f.starts_with(&root);
    }
    // C 目标的编译 cwd 是 `src/src`（clang 在 `src/src` 下 `-c media_tools/x.c`），
    // gdb/ASan 因此给的是 `media_tools/x.c` 这种**相对编译 cwd** 的锚点。
    // 只在 `src/` 下找会全部判假 → 真实库缺陷停在 candidate（2026-11-24 实测）。
    // 通用解析：在 `src` 的下一层目录里逐个尝试（目标目录结构最多深一层）。
    if let Ok(rd) = std::fs::read_dir(&root) {
        for e in rd.flatten() {
            let dir = e.path();
            if !dir.is_dir() {
                continue;
            }
            let sub = dir.join(raw);
            if let Ok(f) = sub.canonicalize() {
                if f.starts_with(&root) {
                    return true;
                }
            }
        }
    }
    false
}

/// 把 `file:line` 反查成 `Impl::fn`，再尽力走一跳委派得到公开 API。
fn resolve_api(anchor: &str, src: Option<&Path>) -> (String, Option<String>) {
    let fallback = (anchor.to_string(), None);
    let Some(src) = src else {
        return fallback;
    };
    let Some((file, line)) = anchor
        .rsplit_once(':')
        .and_then(|(f, l)| l.trim().parse::<usize>().ok().map(|n| (f.to_string(), n)))
    else {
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
        if l.starts_with("fn ")
            || l.contains(" fn ")
            || l.starts_with("pub fn ")
            || l.starts_with("pub(crate) fn ")
        {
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
        let top = faio_agents::triage::normalize_top(c.split("top=").nth(1).map(|s| s.trim()));
        if let Some(exit) = exit {
            out.push(FindingReplay {
                exit_code: exit,
                stack_top: top,
            });
        }
    }
    out
}

fn valid_harness_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
}

fn parse_harness_id(text: &str, path: &Path) -> Option<String> {
    let raw = if let Some(line) = text
        .lines()
        .find(|l| l.starts_with("# Repair 指令：harness_"))
    {
        line.trim_start_matches("# Repair 指令：harness_")
            .trim()
            .to_string()
    } else {
        let name = path.file_name()?.to_string_lossy().to_string();
        name.strip_prefix("harness_")?
            .strip_suffix("_triage.md")?
            .to_string()
    };
    // md 标题是 agent 可写文本：`../` 会经 findings/{round}-{id}.json 穿越写盘。
    if valid_harness_id(&raw) {
        Some(raw)
    } else {
        None
    }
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

/// 本进程自证重放得到的证据。
struct ReplayEvidence {
    replays: Vec<FindingReplay>,
    anchor: String,
    output: String,
    binary_sha: String,
    /// `gdb` = 真实故障/断点验证；`text` = 仅文本匹配（不可晋升）。
    verifier: &'static str,
    /// 真实触发种类：`asan` / `panic` / `signal`（text 模式为 `text`）。
    kind: &'static str,
}

/// 证据绑定：gate 记录、harness 源码 sha、二进制 sha、源树 sha 必须全部对齐。
/// 返回 (二进制路径, 二进制 sha)。
/// gate 记录里"证据资格被降级"的原因（有就返回，用于阻止晋升但保留证据）。
fn gate_penalty(out: &Path, harness_id: &str) -> Option<String> {
    let text = std::fs::read_to_string(out.join("gate").join(format!("{harness_id}.json"))).ok()?;
    let v: serde_json::Value = serde_json::from_str(&text).ok()?;
    if v.get("evidence_eligible").and_then(|x| x.as_bool()) != Some(false) {
        return None;
    }
    let notes: Vec<String> = v
        .get("soft_fails")
        .and_then(|x| x.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|x| x.as_str())
                .map(|s| s.to_string())
                .collect()
        })
        .unwrap_or_default();
    Some(if notes.is_empty() {
        "gate_evidence_penalized".to_string()
    } else {
        format!("gate_evidence_penalized: {}", notes.join("; "))
    })
}

fn gate_binding(
    out: &Path,
    harness_id: &str,
    src: Option<&Path>,
    commit: &str,
) -> Option<(PathBuf, String)> {
    if !valid_harness_id(harness_id) {
        return None;
    }
    let gate_text =
        std::fs::read_to_string(out.join("gate").join(format!("{harness_id}.json"))).ok()?;
    let gate: serde_json::Value = serde_json::from_str(&gate_text).ok()?;
    if gate.get("admitted").and_then(|x| x.as_bool()) != Some(true) {
        return None;
    }
    // **evidence_eligible=false 不等于"没有证据"**（2026-11-30 实测）：
    // 0004 因为 CONTRACT 的 DRIVE 行号对不上被降级，但它的二进制/artifact 完全可复现，
    // 结果 gate_binding 直接返回 None → replays 为空 → 一条真实的 iguana 堆越界写
    // 以 near_miss("replays(3)") 被丢掉。证据必须保留；降级只影响**晋升**
    // （见 build_finding 的 gate_penalty）。
    let gate_sha = gate
        .get("key")
        .and_then(|k| k.get("binary_sha256"))
        .and_then(|x| x.as_str())?;
    let gate_src_sha = gate
        .get("key")
        .and_then(|k| k.get("source_sha256"))
        .and_then(|x| x.as_str())?;
    // harness 源码必须就是 gate 记录的那份（防止“换了 harness/二进制再重放”）。
    // 扩展名按语言认（C 是 .c）：否则 gate_binding 永远拿不到源码、C 的 finding 无法自证重放。
    let harness_src = faio_agents::lang::find_harness_source(&out.join("harnesses"), harness_id)?;
    if sha256_file(&harness_src)? != gate_src_sha {
        return None;
    }
    let bin = out
        .join("fuzzers")
        .join(format!("fuzzer_{harness_id}"))
        .join(format!("harness_{harness_id}"));
    let binary_sha = sha256_file(&bin)?;
    if binary_sha != gate_sha {
        return None;
    }
    // 源树身份校验**故意不做**。
    //
    // 它原本比的是 `source_tree_sha(--src)` 与 `--commit`，但 `--src` 是 campaign 的
    // 工作副本（`<base>/src`，里面还有自动 `cargo fuzz init` 生成的 `fuzz/`），
    // 而 `--commit` 是原始源树的 sha —— 两者天生不等，校验永远失败，导致 `replays`
    // 恒为空、所有崩溃都掉进 near_misses（2026-11-13 pltx-ver4 实测）。
    //
    // 防伪由上面两条绑定保证：harness 源码 sha 必须等于 gate 记录，二进制快照 sha
    // 必须等于 gate 记录。gate 的 `source_sha256` 本身就是"这份源码"的身份。
    let _ = (src, commit);
    Some((bin, binary_sha))
}

/// 用 gate 绑定过的二进制重放 3 次。默认用 gdb 验证真实故障；text 模式只用于测试。
fn self_replay(
    out: &Path,
    harness_id: &str,
    artifact: &Path,
    src: Option<&Path>,
    commit: &str,
) -> Option<ReplayEvidence> {
    let (bin, binary_sha) = gate_binding(out, harness_id, src, commit)?;
    let meta = std::fs::metadata(artifact).ok()?;
    if !meta.is_file() || meta.len() == 0 {
        return None;
    }
    // gdb 不在机器上时不要静默失败——回退到 text 模式。
    //
    // 这个回退是必要的：`gdb_replay` 依赖真实栈帧（用来区分"崩在 crate"还是
    // "崩在 harness"），但 DoS 类判据只要求"确定性退出非零 + panic 文本里的 crate
    // 锚点"。没有 gdb 就让整类证据消失，等于把环境问题当成证据问题。
    let mode = std::env::var("FAIO_REPLAY_VERIFIER").unwrap_or_else(|_| {
        if gdb_available() {
            "gdb".to_string()
        } else {
            "text".to_string()
        }
    });
    if mode == "text" {
        return text_replay(&bin, artifact, binary_sha);
    }
    gdb_replay(&bin, artifact, src?, binary_sha)
}

/// `gdb` 是否可用（一次性的进程探测；失败就当没有）。
/// gdb 路径的结局码：优先用 gdb 文本里的信号名；ASan/UBSan 报告也算确定崩溃。
/// 绝不再用 `-1`（基础设施失败会挡掉真实缺陷）。
fn gdb_exit_code(text: &str) -> i32 {
    for line in text.lines() {
        if let Some(pos) = line.find("received signal SIG") {
            let rest = &line[pos + "received signal ".len()..];
            let name: String = rest
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric())
                .collect();
            if let Some(sig) = faio_core::exitcode::signal_from_name(&name) {
                return faio_core::exitcode::from_signal(sig);
            }
        }
    }
    if text.contains("AddressSanitizer")
        || text.contains("UndefinedBehaviorSanitizer")
        || text.contains("ORACLE:")
        // gdb 停在 ASan 的 `__asan::ReportGenericError` 断点上时，文本里既没有
        // `received signal SIG...` 也没有完整的 sanitizer 报告头 —— 这就是
        // "sanitizer 已经接管"的形态（实测 2026-11-24：FPE 输入走的正是这条路）。
        || gdb_hit_sanitizer_breakpoint(text)
    {
        return faio_core::exitcode::CRASH_UNSPECIFIED;
    }
    faio_core::exitcode::UNKNOWN
}

fn gdb_available() -> bool {
    std::process::Command::new("gdb")
        .arg("--version")
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

fn text_replay(bin: &Path, artifact: &Path, binary_sha: String) -> Option<ReplayEvidence> {
    let mut replays = Vec::new();
    let mut anchors = Vec::new();
    let mut output = String::new();
    for _ in 0..3 {
        let (code, text) = run_replay(bin, artifact)?;
        if !faio_core::exitcode::is_crash(code) {
            return None;
        }
        let anchor = crash_anchor(&text)?;
        anchors.push(anchor.clone());
        output = text;
        replays.push(FindingReplay {
            exit_code: code,
            stack_top: anchor,
        });
    }
    if anchors
        .iter()
        .collect::<std::collections::BTreeSet<_>>()
        .len()
        != 1
    {
        return None;
    }
    Some(ReplayEvidence {
        replays,
        anchor: anchors.pop()?,
        output,
        binary_sha,
        verifier: "text",
        kind: "text",
    })
}

/// 真实故障验证：gdb 捕获信号/panic 断点/ASan 断点，并从真实栈帧取 crate 锚点。
/// 只打印假 ASan 文本再 exit/abort 的 harness 没有 crate 栈帧，必然被拒。
fn gdb_replay(
    bin: &Path,
    artifact: &Path,
    src: &Path,
    binary_sha: String,
) -> Option<ReplayEvidence> {
    let mut replays = Vec::new();
    let mut anchors = Vec::new();
    let mut output = String::new();
    let mut last_kind = "";
    let mut final_kind = "panic";
    for _ in 0..3 {
        let text = run_gdb(bin, artifact)?;
        if !gdb_triggered(&text) {
            return None;
        }
        let anchor = gdb_frame(&text, src)?;
        anchors.push(anchor.clone());
        // **同一个 gdb 文案 bug 的第二个实例**（2026-11-19 实测）：
        // 这里原来也只认 `Program received signal`，gdb 12.x 的
        // `Thread N "x" received signal` 识别不到 → 落到 `panic`
        // → 硬证据白名单不收 → r1 那个 3/3 可复现的 ASan SEGV 停在 candidate。
        //
        // 判定顺序也要改：ASan 报告优先于"看到信号"——ASan 的 SEGV 就是
        // `ERROR: AddressSanitizer: SEGV on unknown address ...`，
        // 它既是信号也是内存错误，后者才是硬证据。
        let kind = if text.contains("AddressSanitizer")
            || text.contains("UndefinedBehaviorSanitizer")
            || gdb_hit_sanitizer_breakpoint(&text)
        {
            "sanitizer"
        } else if text.contains("ORACLE:") {
            "oracle"
        } else if text.contains("received signal") {
            // 两种 gdb 文案都认（`Program received` / `Thread N ... received`）
            "signal"
        } else {
            "panic"
        };
        // 栈耗尽归属：裸 SIGSEGV 没有 panic 文本，必须靠 backtrace 判是库自己递归还是
        // harness 自己递归（评审：`crash_is_harness_defect` 对这类永远返回 None）。
        // 只打日志，不改变 kind —— 判据函数本身不猜（Unknown 就什么都不说）。
        if kind == "signal" {
            let src_marker = src.display().to_string();
            let owner = faio_agents::triage::classify_stack_exhaustion(
                &text,
                &[src_marker.as_str()],
                &["harness_", "LLVMFuzzerTestOneInput"],
            );
            if owner == faio_agents::triage::StackOwner::Library {
                tracing::warn!(artifact = %artifact.display(), "栈耗尽归属：库自己递归无界（CWE-674 候选）");
            } else if owner == faio_agents::triage::StackOwner::Harness {
                tracing::info!(artifact = %artifact.display(), "栈耗尽归属：harness 自身递归，不算库漏洞");
            }
        }
        // gdb 截获了信号，进程自己的退出码拿不到 —— 但信号名就在 gdb 文本里。
        // 旧实现硬编码 -1（"基础设施失败"），证据门因此永远认不成崩溃
        // （2026-11-24 实测：同一输入 triage 记 exit=1，账本记 exit=-1）。
        let exit_code = gdb_exit_code(&text);
        output = text;
        replays.push(FindingReplay {
            exit_code,
            stack_top: anchor,
        });
        // 三次触发的种类必须一致（同一故障，不能一次 ASan 一次 panic）。
        if replays.len() > 1 && kind != last_kind {
            return None;
        }
        last_kind = kind;
        final_kind = kind;
    }
    if anchors
        .iter()
        .collect::<std::collections::BTreeSet<_>>()
        .len()
        != 1
    {
        return None;
    }
    Some(ReplayEvidence {
        replays,
        anchor: anchors.pop()?,
        output,
        binary_sha,
        verifier: "gdb",
        kind: final_kind,
    })
}

fn replay_timeout_secs() -> u64 {
    std::env::var("FAIO_REPLAY_TIMEOUT_SECS")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .filter(|n| *n > 0)
        .unwrap_or(30)
}

fn run_gdb(bin: &Path, artifact: &Path) -> Option<String> {
    // 没有 coreutils timeout 就不验证（fail closed），绝不无限阻塞。
    let timeout = Path::new("/usr/bin/timeout");
    if !timeout.is_file() || !Path::new("/usr/bin/gdb").is_file() && !which_gdb() {
        return None;
    }
    let mut cmd = std::process::Command::new(timeout);
    cmd.arg("-s")
        .arg("KILL")
        .arg(replay_timeout_secs().to_string())
        .arg("gdb")
        .arg("-batch")
        .arg("-q")
        .arg("-ex")
        .arg("set pagination off")
        .arg("-ex")
        .arg("set confirm off")
        .arg("-ex")
        .arg("set breakpoint pending on")
        .arg("-ex")
        .arg("break rust_begin_unwind")
        .arg("-ex")
        .arg("break core::panicking::panic_fmt")
        .arg("-ex")
        .arg("break __asan::ReportGenericError")
        .arg("-ex")
        .arg("break __asan_report_error")
        .arg("-ex")
        // UBSan 处理器：命中即真实 UB 报告，bt 的上一帧就是 crate 代码。
        .arg("rbreak ^__ubsan_handle_")
        .arg("-ex")
        .arg("run")
        .arg("-ex")
        .arg("bt 30")
        .arg("--args")
        .arg(bin)
        .arg(artifact);
    // **口径统一**（2026-11-30 评审）：主重放一律 `detect_leaks=0`。
    // 泄漏检测会把 atexit 期的 LSan 报告混进崩溃文本（实测同一输入仅改
    // ASAN_OPTIONS 就能从 139 变 0），若主重放开泄漏检测，同一 artifact 在
    // gdb 路径与 text 路径会得出不同的 evidence_kind。泄漏只由**显式的
    // 泄漏重放**（`ASAN_LEAK_OPTS`）确认，且必须记在 finding 里。
    cmd.env("ASAN_OPTIONS", ASAN_PRIMARY_OPTS)
        .env("UBSAN_OPTIONS", "halt_on_error=1:print_stacktrace=1")
        .env("RUST_BACKTRACE", "0");
    let out = cmd.output().ok()?;
    let mut text = String::from_utf8_lossy(&out.stdout).to_string();
    text.push_str(&String::from_utf8_lossy(&out.stderr));
    Some(text)
}

fn which_gdb() -> bool {
    std::process::Command::new("gdb")
        .arg("--version")
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

fn gdb_triggered(text: &str) -> bool {
    // **两种 gdb 文案都要认**（2026-11-19 实测，这是 0 findings 的直接原因）：
    //   gdb ≤ 10：`Program received signal SIGSEGV, Segmentation fault.`
    //   gdb 12.x：`Thread 1 "harness_0004" received signal SIGSEGV, Segmentation fault.`
    // 只认前者 → 所有 SEGV/SIGABRT/空指针/栈溢出都过不了自证重放
    // → `missing_fields=["replays(3)"]` → near_miss → findings 恒 0。
    // 实例：r1 那个 3/3 可复现的 某 C/C++ 媒体库 空指针解引用就是这么被丢的。
    for sig in ["SIGSEGV", "SIGABRT", "SIGBUS", "SIGILL", "SIGFPE", "SIGTRAP"] {
        if text.contains(&format!("Program received signal {sig}")) {
            return true;
        }
        if text.contains(&format!("received signal {sig}")) {
            return true;
        }
    }
    text.lines().any(|l| {
        let t = l.trim_start();
        // 实际停止行：`Breakpoint 3, 0x... in __asan::ReportGenericError`。
        t.starts_with("Breakpoint ") && t.contains(',')
    }) || text.contains("hit Breakpoint")
}

fn gdb_hit_sanitizer_breakpoint(text: &str) -> bool {
    // 断点编号由 -ex 顺序决定：1=rust_begin_unwind, 2=panic_fmt, 3/4=__asan*。
    // 实际输出形如 `Breakpoint 3, 0x... in __asan::ReportGenericError`。
    for line in text.lines() {
        let l = line.trim_start();
        if (l.starts_with("Breakpoint 3,") || l.starts_with("Breakpoint 4,"))
            && l.contains("__asan")
        {
            return true;
        }
        if let Some(rest) = l.split("hit Breakpoint").nth(1) {
            let n: String = rest.trim().chars().take_while(|c| c.is_ascii_digit()).collect();
            if matches!(n.as_str(), "3" | "4") && l.contains("__asan") {
                return true;
            }
        }
        if l.contains("__ubsan_handle_") && l.contains("Breakpoint") {
            return true;
        }
    }
    false
}

/// 从 gdb 的 `bt` 里取第一个落在 crate 源码的栈帧（排除 harness/fuzz_targets）。
fn gdb_frame(text: &str, src: &Path) -> Option<String> {
    for line in text.lines() {
        let l = line.trim();
        if !l.starts_with('#') {
            continue;
        }
        let l = &faio_core::fuzzlog::strip_ansi(l);
        let Some(pos) = l.rfind(" at ") else {
            continue;
        };
        let loc = l[pos + 4..].trim();
        let Some((file, line_no)) = loc.rsplit_once(':') else {
            continue;
        };
        if file.contains("fuzz_targets") || file.contains("/harnesses/") {
            continue;
        }
        // C 目标的 harness 在 `<out>/build/harness_XXXX.c`（gdb 常报相对路径
        // `build/harness_0001.c:140`）—— 旧过滤器只认 `/harnesses/`，把 harness
        // 自己的帧当成崩溃点，真库帧反而被顶掉（2026-11-24 实测）。
        let basename = file.rsplit('/').next().unwrap_or(file);
        if basename.starts_with("harness_") {
            continue;
        }
        if !line_no.chars().all(|c| c.is_ascii_digit()) {
            continue;
        }
        if anchor_path_in_src(loc, src) {
            return Some(normalize_anchor(loc).unwrap_or_else(|| loc.to_string()));
        }
    }
    None
}

/// 单次重放。`leaks=true` 时开泄漏检测并关掉 malloc 快速展开
/// （否则栈会在无帧指针的系统库处截断，拿不到被测库的帧）。
/// 主重放的 ASAN_OPTIONS：**不开泄漏检测**（口径统一，见调用点注释）。
pub(crate) const ASAN_PRIMARY_OPTS: &str =
    "detect_leaks=0:fast_unwind_on_malloc=0:abort_on_error=1";
/// 泄漏重放的 ASAN_OPTIONS：只在主重放拿不到锚点时使用。
pub(crate) const ASAN_LEAK_OPTS: &str = "detect_leaks=1:fast_unwind_on_malloc=0";

fn replay_once(bin: &Path, artifact: &Path, leaks: bool) -> Option<(i32, String)> {
    let timeout = Path::new("/usr/bin/timeout");
    if !timeout.is_file() {
        return None;
    }
    let mut cmd = std::process::Command::new(timeout);
    cmd.arg("-s")
        .arg("KILL")
        .arg(replay_timeout_secs().to_string());
    if std::path::Path::new("/usr/bin/setarch").is_file()
        || std::path::Path::new("/bin/setarch").is_file()
    {
        cmd.arg("setarch").arg("-R");
    }
    cmd.arg(bin).arg(artifact);
    // 默认关泄漏检测：绝大多数崩溃是内存破坏，泄漏检测只会给正常退出加噪音。
    // 但如果拿到的是"崩了却没有可解析锚点"，很可能是泄漏（进程由 LSan 在 atexit
    // 报出），此时必须打开检测才可能拿到源码帧。
    if leaks {
        cmd.env("ASAN_OPTIONS", ASAN_LEAK_OPTS)
            .env("LSAN_OPTIONS", "report_objects=1");
    } else {
        cmd.env("ASAN_OPTIONS", ASAN_PRIMARY_OPTS);
    }
    cmd.env("UBSAN_OPTIONS", "halt_on_error=1:print_stacktrace=1");
    let out = cmd.output().ok()?;
    let mut text = String::from_utf8_lossy(&out.stdout).to_string();
    text.push_str(&String::from_utf8_lossy(&out.stderr));
    Some((out.status.code().unwrap_or(-1), text))
}

fn run_replay(bin: &Path, artifact: &Path) -> Option<(i32, String)> {
    let timeout = Path::new("/usr/bin/timeout");
    if !timeout.is_file() {
        return None;
    }
    let mut cmd = std::process::Command::new(timeout);
    cmd.arg("-s")
        .arg("KILL")
        .arg(replay_timeout_secs().to_string());
    // 3 次重放要判"确定性"，而 ASan+高熵 ASLR 会让二进制**随机**启动即 SIGSEGV
    // （WSL 实测 12.5%）。不关 ASLR 的话，三次里撞上一次就足以把确定崩溃判成 flaky，
    // 或者把 harness 自己的启动崩溃当成真 finding。
    if std::path::Path::new("/usr/bin/setarch").is_file()
        || std::path::Path::new("/bin/setarch").is_file()
    {
        cmd.arg("setarch").arg("-R");
    }
    cmd.arg(bin).arg(artifact);
    cmd.env("ASAN_OPTIONS", ASAN_PRIMARY_OPTS)
        .env("UBSAN_OPTIONS", "halt_on_error=1:print_stacktrace=1");
    let _ = &cmd;
    let first = replay_once(bin, artifact, false)?;
    // 没拿到可解析锚点 → 用泄漏检测再试一次。
    // 2026-11-14 实测：libarchive gzip filter 泄漏时，进程由 LSan 在退出时报出，
    // 关掉检测后三次重放只剩 `exit=77` 和一句 SUMMARY，anchor 为空，
    // 于是永远升不成 confirmed。
    if crash_anchor(&first.1).is_none() {
        if let Some(second) = replay_once(bin, artifact, true) {
            if crash_anchor(&second.1).is_some() {
                return Some(second);
            }
        }
    }
    Some(first)
}

/// 从真实输出里取崩溃锚点：Rust panic 位置优先，其次 ASan/sanitizer frame。
fn crash_anchor(text: &str) -> Option<String> {
    // 颜色码会把锚点污染成 `\u001b[0mmedia_tools/x.c:1826`（2026-11-24 实测），
    // 锚点被当键用，必须在这里剥干净。
    let text = text
        .lines()
        .map(faio_core::fuzzlog::strip_ansi)
        .collect::<Vec<_>>()
        .join("\n");
    let text = text.as_str();
    for line in text.lines() {
        if let Some(idx) = line.find("panicked at ") {
            if let Some(a) = normalize_anchor(&line[idx + "panicked at ".len()..]) {
                return Some(a);
            }
        }
    }
    for line in text.lines() {
        let l = line.trim();
        if !l.starts_with('#') {
            continue;
        }
        for token in l.split_whitespace().rev() {
            if let Some(a) = normalize_anchor(token) {
                return Some(a);
            }
        }
    }
    None
}

/// `/x/src/lib.rs:12:9` -> `/x/src/lib.rs:12`；没有行号返回 None。
fn normalize_anchor(raw: &str) -> Option<String> {
    let raw = faio_core::fuzzlog::strip_ansi(raw);
    let raw = raw.trim().trim_matches('\'').trim_end_matches(',');
    // 不能只认 `.rs:`：C/C++ 的 ASan 帧是 `foo.c:12:5` / `foo.cc:12`。
    // 只认 .rs 会让 C 的所有崩溃都取不到锚点 → anchor_in_src=false →
    // reproducible=false → 连 confirmed-dos 都进不去（审查 P1-1）。
    const EXTS: &[&str] = &[".rs:", ".c:", ".cc:", ".cpp:", ".h:", ".hpp:"];
    let (idx, ext) = EXTS
        .iter()
        .filter_map(|e| raw.rfind(e).map(|i| (i, *e)))
        .max_by_key(|(i, _)| *i)?;
    // ext 含结尾的那个冒号（用于 rfind 的精确匹配），切片时必须去掉它，
    // 否则下文再拼一个 ':' 会得到 `src/lib.rs::12`。
    let file = &raw[..idx + ext.len() - 1];
    let rest = &raw[idx + 3..];
    let line: String = rest
        .trim_start_matches(':')
        .chars()
        .take_while(|c| c.is_ascii_digit())
        .collect();
    if line.is_empty() {
        return None;
    }
    Some(format!("{file}:{line}"))
}

/// 只从**本进程重放输出**判定证据种类（md/json 里的自声明一律不采信）。
fn classify_output_kind(text: &str) -> String {
    if text.contains("AddressSanitizer")
        || text.contains("MemorySanitizer")
        || text.contains("ThreadSanitizer")
        || (text.contains("runtime error:") && text.contains("UndefinedBehaviorSanitizer"))
        || text.contains("LeakSanitizer")
    {
        return "sanitizer".to_string();
    }
    if text.contains("ORACLE:") {
        return "oracle-assert".to_string();
    }
    if is_ub_precondition_panic(text) {
        return UB_PRECONDITION_KIND.to_string();
    }
    if is_arithmetic_overflow_panic(text) {
        return ARITHMETIC_EVIDENCE_KIND.to_string();
    }
    if text.contains("panicked at") {
        return "panic".to_string();
    }
    // **与 `findings::base_evidence_kind` 对齐**（2026-11-28）：裸信号不再落 "unknown"。
    // 两个入口对同一崩溃给出不同 kind，会让"这轮到底发现了什么"无法统计。
    if text.contains("SIGSEGV")
        || text.contains("Segmentation fault")
        || text.contains("SIGABRT")
        || text.contains("Aborted")
    {
        return "signal-segv".to_string();
    }
    if text.contains("signal") || text.contains("core dumped") {
        return "signal-other".to_string();
    }
    "unknown".to_string()
}

/// 源树内容 sha（与 campaign_driver 同算法）；用于核对账本 commit 与实际 --src。
fn source_tree_sha(src: &Path) -> String {
    use sha2::Digest;
    let mut files: Vec<PathBuf> = Vec::new();
    let mut stack = vec![src.to_path_buf()];
    while let Some(dir) = stack.pop() {
        if let Ok(it) = std::fs::read_dir(&dir) {
            for e in it.flatten() {
                let p = e.path();
                if p.is_dir() {
                    let name = p
                        .file_name()
                        .map(|n| n.to_string_lossy().to_string())
                        .unwrap_or_default();
                    if name == ".git" || name == "target" || name == "node_modules" {
                        continue;
                    }
                    stack.push(p);
                } else if p.is_file() {
                    files.push(p);
                }
            }
        }
    }
    files.sort();
    let mut h = sha2::Sha256::new();
    for f in files {
        let rel = f.strip_prefix(src).unwrap_or(&f).display().to_string();
        h.update(rel.as_bytes());
        h.update([0u8]);
        if let Ok(bytes) = std::fs::read(&f) {
            h.update(&bytes);
        }
        h.update([0u8]);
    }
    let mut out = String::with_capacity(72);
    out.push_str("src-sha256:");
    for b in h.finalize() {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

/// triage md 里的 artifact 路径校验：必须 canonicalize 到本轮
/// `fuzzers/fuzzer_<id>/crashes/` 之下，且文件名是 `crash-*`/`leak-*`、大小 > 0。
/// 不满足就退回 `first_crash_artifact`——绝不接受 md 里写的任意路径。
fn valid_artifact(out: &Path, harness_id: &str, candidate: &Path) -> Option<PathBuf> {
    let dir = out
        .join("fuzzers")
        .join(format!("fuzzer_{harness_id}"))
        .join("crashes")
        .canonicalize()
        .ok()?;
    let path = candidate.canonicalize().ok()?;
    if !path.starts_with(&dir) {
        return None;
    }
    let name = path.file_name()?.to_str()?;
    if !(name.starts_with("crash-") || name.starts_with("leak-")) {
        return None;
    }
    let len = std::fs::metadata(&path).ok()?.len();
    if len == 0 {
        return None;
    }
    Some(path)
}

/// 本轮 `fuzzers/fuzzer_<id>/crashes/` 里的第一个 artifact。
fn first_crash_artifact(out: &Path, harness_id: &str) -> Option<PathBuf> {
    let dir = out
        .join("fuzzers")
        .join(format!("fuzzer_{harness_id}"))
        .join("crashes");
    let mut files: Vec<PathBuf> = std::fs::read_dir(dir)
        .ok()?
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.is_file()
                && p.metadata().map(|m| m.len() > 0).unwrap_or(false)
                && p.file_name()
                    .and_then(|n| n.to_str())
                    .map(|n| n.starts_with("crash-") || n.starts_with("leak-"))
                    .unwrap_or(false)
        })
        .collect();
    files.sort();
    files.into_iter().next()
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

/// headline 记录是否仍然站得住（幂等重跑时撤销假记录用）。
/// 这三条正是 `--injected` 直通晋升当初漏掉的：崩在 harness、0 字节输入、重放不齐。
fn finding_evidence_ok(f: &Finding) -> bool {
    if f.api_impl.contains("fuzz_targets") || f.api_impl.contains("/harnesses/") {
        return false;
    }
    if f.trigger_input.bytes == 0 {
        return false;
    }
    if matches!(
        f.triage,
        FindingTriage::Confirmed | FindingTriage::ConfirmedInjected
    ) {
        // 账本里的 trigger sha/字节数必须用当前文件复算（防自填 JSON）。
        let now_sha = sha256_file(&f.trigger_input.path).unwrap_or_default();
        if now_sha != f.trigger_input.sha256 {
            return false;
        }
        let now_len = std::fs::metadata(&f.trigger_input.path)
            .map(|m| m.len())
            .unwrap_or(0);
        if now_len != f.trigger_input.bytes {
            return false;
        }
        return f.replays.len() == 3 && f.replays.iter().all(|r| r.exit_code != 0);
    }
    true
}


    /// 钉住 C 路径：gate 绑定必须能认 `.c` 源码。
    ///
    /// 2026-11-14 之前这里读 `harnesses/harness_{id}.rs`，C 项目上 sha256_file 返回 None
    /// → gate_binding 返回 None → self_replay 拿不到二进制 → **C 的 confirmed 永远无法自证重放**，
    /// 所有崩溃都会掉进 near_misses，等于"可机械验证"这个目标在 C 上失效。
    #[test]
    fn gate_binding_accepts_c_harness_source() {
        let out = std::env::temp_dir().join(format!("ff_gatebind_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&out);
        std::fs::create_dir_all(out.join("gate")).unwrap();
        std::fs::create_dir_all(out.join("harnesses")).unwrap();
        std::fs::create_dir_all(out.join("fuzzers/fuzzer_0001")).unwrap();

        let src = out.join("harnesses/harness_0001.c");
        std::fs::write(&src, "void harness(const unsigned char *d, unsigned long n){}\n").unwrap();
        let bin = out.join("fuzzers/fuzzer_0001/harness_0001");
        std::fs::write(&bin, b"\x7fELF fake binary").unwrap();

        let src_sha = sha256_file(&src).expect("算源码 sha");
        let bin_sha = sha256_file(&bin).expect("算二进制 sha");
        let gate = serde_json::json!({
            "admitted": true,
            "evidence_eligible": true,
            "key": { "binary_sha256": bin_sha, "source_sha256": src_sha }
        });
        std::fs::write(
            out.join("gate/0001.json"),
            serde_json::to_vec_pretty(&gate).unwrap(),
        )
        .unwrap();

        let got = gate_binding(&out, "0001", None, "");
        assert!(got.is_some(), "C 的 gate 绑定必须成功（源码是 .c）");
        let (b, sha) = got.unwrap();
        assert!(b.ends_with("harness_0001"), "{}", b.display());
        assert!(!sha.is_empty());

        // 换了源码内容 → 绑定必须失败（防"换 harness 再重放"）
        std::fs::write(&src, "void harness(void){}\n").unwrap();
        assert!(
            gate_binding(&out, "0001", None, "").is_none(),
            "源码 sha 变了必须拒绝绑定"
        );

        let _ = std::fs::remove_dir_all(&out);
    }
#[cfg(test)]
mod tests {
    /// 回归：gdb 新旧两种文案都必须认。
    ///
    /// 这条是 0 findings 的直接原因：只认 `Program received signal`，
    /// 而 gdb 12.x 输出 `Thread 1 "x" received signal SIGSEGV`
    /// → r1 那个 3/3 可复现的 某 C/C++ 媒体库 空指针解引用被判 near_miss 丢掉。
    #[test]
    fn gdb_triggered_accepts_both_formats() {
        // gdb ≤ 10
        assert!(gdb_triggered("Program received signal SIGSEGV, Segmentation fault."));
        // gdb 12.x
        assert!(gdb_triggered(
            "Thread 1 \"harness_0004\" received signal SIGSEGV, Segmentation fault."
        ));
        assert!(gdb_triggered("Thread 2 \"x\" received signal SIGABRT, Aborted."));
        // 不崩的不许认
        assert!(!gdb_triggered("Thread 1 \"x\" exited with code 01."));
        assert!(!gdb_triggered("reading symbols..."));
    }

    use super::*;

    #[test]
    fn replay_candidates_are_surfaced_without_confirmed() {
        let d = std::env::temp_dir().join(format!("ff-replay-read-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join("replay/triage")).unwrap();
        std::fs::write(
            d.join("replay/triage/harness_0001_seed_0001_triage.json"),
            r#"{"harness_id":"0001","verdict":"candidate","anchor":"src/lib.rs:9:2",
                "source":"replay","pre_fix_commit":"abc","seed":"seed_0001.bin"}"#,
        )
        .unwrap();
        std::fs::write(
            d.join("replay/triage/harness_0002_seed_0002_triage.json"),
            r#"{"harness_id":"0002","verdict":"flaky","anchor":"x","source":"replay"}"#,
        )
        .unwrap();
        assert_eq!(surface_replay_candidates(&d).unwrap(), 1);
        let text = std::fs::read_to_string(d.join("findings/replay_candidates.json")).unwrap();
        let v: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(v.as_array().unwrap().len(), 1);
        assert_eq!(v[0]["triage"], "candidate");
        assert!(!d.join("findings").join("r1-0001.json").exists());
        let _ = std::fs::remove_dir_all(&d);
    }

    fn parse(s: &str) -> Finding {
        serde_json::from_str(s).expect("finding json")
    }

    fn stamp() -> String {
        std::env::temp_dir()
            .join(format!("ff-trigger-{}.bin", std::process::id()))
            .display()
            .to_string()
    }

    #[test]
    fn evidence_gate_rejects_harness_anchor_and_empty_input() {
        let p = stamp();
        std::fs::write(&p, [1u8]).expect("w");
        let sha = sha256_file(Path::new(&p)).expect("sha");
        let base = format!(
            r#"{{"crate_name":"c","crate_version":"v","api_impl":"{}",
                "trigger_input":{{"path":"{}","sha256":"{sha}","bytes":{}}},
                "expected_vs_actual":"e","repro_command":"r",
                "replays":[{{"exit_code":77,"stack_top":"a"}},{{"exit_code":77,"stack_top":"a"}},{{"exit_code":77,"stack_top":"a"}}],
                "triage":"confirmed-injected","oracle_type":"panic/asan","cost_tokens":0,
                "commit":"c","harness_sha256":"h","binary_sha256":"b","round_id":"r","harness_id":"1"}}"#,
            "fuzz_targets/harness_0001.rs:11", p, 1
        );
        assert!(
            !finding_evidence_ok(&parse(&base)),
            "崩在 harness 不该进 headline"
        );

        let empty = base.replace("\"bytes\":1", "\"bytes\":0");
        assert!(
            !finding_evidence_ok(&parse(&empty)),
            "0 字节输入不该进 headline"
        );

        let ok = base.replace("fuzz_targets/harness_0001.rs:11", "/src/src/lib.rs:5");
        assert!(
            finding_evidence_ok(&parse(&ok)),
            "crate 内锚点 + 非空输入应通过"
        );
        let _ = std::fs::remove_file(&p);
    }

    fn write_finding(out: &Path, id: &str, api: &str, top: &str) -> Result<(), String> {
        let findings = out.join("findings");
        std::fs::create_dir_all(&findings).map_err(|e| e.to_string())?;
        let artifact = out.join(format!("{id}.bin"));
        std::fs::write(&artifact, [1u8]).map_err(|e| e.to_string())?;
        let finding = Finding {
            crate_name: "c".to_string(),
            crate_version: "1".to_string(),
            api_impl: api.to_string(),
            api_public: None,
            trigger_input: TriggerInput {
                path: artifact,
                sha256: "aa".to_string(),
                bytes: 1,
            },
            expected_vs_actual: "e".to_string(),
            repro_command: "r".to_string(),
            replays: (0..3)
                .map(|_| FindingReplay {
                    exit_code: 77,
                    stack_top: top.to_string(),
                })
                .collect(),
            triage: FindingTriage::Confirmed,
            oracle_type: "panic/asan".to_string(),
            ub_kind: String::new(),
            evidence_kind: "contract-panic".to_string(),
            cost_tokens: Some(1),
            commit: "abc".to_string(),
            harness_sha256: "h".to_string(),
            binary_sha256: "b".to_string(),
            round_id: "r1".to_string(),
            harness_id: id.to_string(),
            downgraded_by_contract: None,
        };
        let text = serde_json::to_string_pretty(&finding).map_err(|e| e.to_string())?;
        std::fs::write(findings.join(format!("{id}.json")), text).map_err(|e| e.to_string())?;
        Ok(())
    }

    #[test]
    fn dedupe_collapses_same_signature_deterministically_and_is_idempotent() -> Result<(), String> {
        let d = std::env::temp_dir().join(format!("ff-dedupe-a-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        write_finding(&d, "r1-0001", "ArrayVec::truncate", "src/lib.rs:10:5")?;
        write_finding(&d, "r1-0002", "ArrayVec::truncate", "src/lib.rs:10:5")?;

        let first = dedupe_confirmed(&d).map_err(|e| e.to_string())?;
        assert_eq!(first.examined, 2, "{first:?}");
        assert_eq!(first.kept, 1, "{first:?}");
        // 2026-11-22：Finding::id() 现在含 `{kind}-{site}`，这里断言"被移除的是 0002
        // 那条，且保留的是 0001"，不再写死完整文件名（写死会在主键演进时误报）。
        assert_eq!(first.removed.len(), 1, "{first:?}");
        assert!(
            first.removed[0].contains("0002"),
            "确定性：保留更小 id；实际移除 {:?}",
            first.removed
        );
        assert!(d.join("findings/r1-0001.json").is_file());
        assert!(d.join("findings/r1-0002.json.deduped").is_file());

        let second = dedupe_confirmed(&d).map_err(|e| e.to_string())?;
        assert_eq!(second.removed.len(), 0, "第二次必须 0 移除：{second:?}");
        let _ = std::fs::remove_dir_all(&d);
        Ok(())
    }

    #[test]
    fn dedupe_keeps_distinct_signatures() -> Result<(), String> {
        let d = std::env::temp_dir().join(format!("ff-dedupe-b-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        write_finding(&d, "r1-0001", "ArrayVec::truncate", "src/lib.rs:10:5")?;
        write_finding(&d, "r1-0002", "ArrayVec::insert", "src/lib.rs:20:5")?;
        let report = dedupe_confirmed(&d).map_err(|e| e.to_string())?;
        assert_eq!(report.examined, 2, "{report:?}");
        assert_eq!(report.kept, 2, "{report:?}");
        assert_eq!(report.removed.len(), 0);
        let _ = std::fs::remove_dir_all(&d);
        Ok(())
    }

    #[test]
    fn evidence_kind_whitelist_recognizes_contract_panic_and_oracle_assert() {
        let oracle_meta = TriageMeta {
            attribution_kind: Some("library-contract".to_string()),
            oracle: Some("Invariant".to_string()),
            source: Some("orchestrator".to_string()),
            ..TriageMeta::default()
        };
        assert_eq!(
            classify_evidence_kind("panic 落在 crate 帧", &oracle_meta),
            "oracle-assert"
        );

        let contract_meta = TriageMeta {
            attribution_kind: Some("library-contract".to_string()),
            ..TriageMeta::default()
        };
        assert_eq!(
            classify_evidence_kind("panic 落在库帧，未文档化", &contract_meta),
            "contract-panic"
        );
        // 契约 panic 只留 candidate：不能把调用方违反前置条件的 assert 当 confirmed。
        assert!(!is_hard_evidence_with("contract-panic", false));
        assert!(is_hard_evidence_with("oracle-assert", false));
        // capacity overflow 是库的既定错误语义，不是 sanitizer。
        assert_eq!(
            classify_evidence_kind("panicked at capacity overflow", &TriageMeta::default()),
            "panic"
        );
        // 未签名（source 缺失）的 ASan 文本不可信：agent 可写 md，不能以此晋升。
        assert_eq!(
            classify_evidence_kind(
                "ERROR: AddressSanitizer: heap-use-after-free",
                &TriageMeta::default()
            ),
            "panic"
        );
        let trusted_meta = TriageMeta {
            source: Some("orchestrator".to_string()),
            ..TriageMeta::default()
        };
        assert_eq!(
            classify_evidence_kind(
                "ERROR: AddressSanitizer: heap-use-after-free",
                &trusted_meta
            ),
            "sanitizer"
        );

        let unknown_meta = TriageMeta::default();
        assert_eq!(classify_evidence_kind("普通 panic", &unknown_meta), "panic");
    }

    #[test]
    fn ub_precondition_gets_its_own_evidence_kind() {
        // 本进程重放输出（权威来源）。
        let out = "thread 'main' panicked at src/lib.rs:42:9:\n\
                   unsafe precondition(s) violated: ptr::read requires that the pointer argument is aligned and non-null";
        assert_eq!(classify_output_kind(out), "ub-precondition");
        // 普通的 `panicked at` 不能被吞成 UB。
        assert_eq!(
            classify_output_kind("panicked at src/lib.rs:1:1: capacity overflow"),
            "panic"
        );
        // 结构化的 triage 路径同样认得出（trusted 产者）。
        let trusted = TriageMeta {
            source: Some("orchestrator".to_string()),
            ..TriageMeta::default()
        };
        assert_eq!(
            classify_evidence_kind(out, &trusted),
            "ub-precondition"
        );
    }

    #[test]
    fn arithmetic_overflow_panic_gets_its_own_evidence_kind() {
        let out = "thread '<unnamed>' panicked at src/decoder/image.rs:373:20:\n\
                   attempt to multiply with overflow";
        assert_eq!(classify_output_kind(out), "panic-arithmetic");
        // 普通 panic 不受影响
        assert_eq!(
            classify_output_kind("panicked at src/x.rs:1:2: assertion failed"),
            "panic"
        );
        // md 路径：只有结构化产者签名时才认算术溢出
        let trusted = TriageMeta {
            source: Some("triage-cmd".to_string()),
            ..TriageMeta::default()
        };
        assert_eq!(
            classify_evidence_kind("attempt to multiply with overflow", &trusted),
            "panic-arithmetic"
        );
        assert_eq!(
            classify_evidence_kind("attempt to multiply with overflow", &TriageMeta::default()),
            "panic"
        );
    }

/// 2026-11-24：gdb 路径必须记真实信号，不能再用 `-1`（那是"基础设施失败"）。
    #[test]
    fn gdb_exit_code_records_signal_not_infra() {
        let fpe = "Program received signal SIGFPE, Arithmetic exception.\n#0  0x1 in mpeg2ps_binary_seek";
        assert_eq!(super::gdb_exit_code(fpe), -8, "SIGFPE → -8");
        assert!(faio_core::exitcode::is_crash(super::gdb_exit_code(fpe)));
        let segv = "Thread 1 \"h\" received signal SIGSEGV, Segmentation fault.";
        assert_eq!(super::gdb_exit_code(segv), -11);
        // 只有 sanitizer 文本：确定崩了但具体信号未知
        let asan = "==1==ERROR: AddressSanitizer: heap-buffer-overflow";
        assert_eq!(super::gdb_exit_code(asan), faio_core::exitcode::CRASH_UNSPECIFIED);
        assert!(faio_core::exitcode::is_crash(super::gdb_exit_code(asan)));
        // 什么也没有 → UNKNOWN（基础设施失败，不算崩）
        assert_eq!(super::gdb_exit_code("nothing here"), faio_core::exitcode::UNKNOWN);
        assert!(!faio_core::exitcode::is_crash(super::gdb_exit_code("nothing here")));
    }

    /// 2026-11-24：C 目标的编译 cwd 是 `src/src`，相对锚点必须能在下一层目录里解析。
    #[test]
    fn anchor_resolves_relative_c_path_under_compile_cwd() {
        let d = std::env::temp_dir().join(format!("ff-anc-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join("src/media_tools")).expect("dir");
        std::fs::write(d.join("src/media_tools/mpeg2_ps.c"), "int x;").expect("w");
        // 直接落在 src/ 下的锚点仍然有效
        assert!(super::anchor_path_in_src("media_tools/mpeg2_ps.c:1826", &d.join("src")));
        // harness 之外的 build/ 帧不该被接受
        std::fs::create_dir_all(d.join("src/build")).expect("dir");
        std::fs::write(d.join("src/build/harness_0001.c"), "int y;").expect("w");
        assert!(!super::anchor_path_in_src("build/harness_0001.c:140", &d.join("src")));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn anchor_path_in_src_rejects_harness_paths() {
        let d = std::env::temp_dir().join(format!("ff-src-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join("src")).expect("dir");
        std::fs::write(d.join("src/lib.rs"), "fn a() {}").expect("w");
        let anchor = format!("{}:1", d.join("src/lib.rs").display());
        assert!(anchor_path_in_src(&anchor, &d));
        assert!(!anchor_path_in_src("fuzz_targets/harness_0001.rs:1", &d));
        let _ = std::fs::remove_dir_all(&d);
    }
    #[test]
    fn replay_anchor_parses_panic_and_asan_frames() {
        let panic =
            "thread 'main' panicked at src/lib.rs:12:5:\nnote: run with `RUST_BACKTRACE=1`\n";
        assert_eq!(crash_anchor(panic).as_deref(), Some("src/lib.rs:12"));
        let asan = "==1==ERROR: AddressSanitizer: heap-buffer-overflow\n    #0 0x1 in foo /tmp/x/src/lib.rs:44:9\n";
        assert_eq!(crash_anchor(asan).as_deref(), Some("/tmp/x/src/lib.rs:44"));
        assert_eq!(crash_anchor("all good"), None);
    }

    #[test]
    fn evidence_kind_comes_from_replay_output_not_md() {
        assert_eq!(classify_output_kind("AddressSanitizer: SEGV"), "sanitizer");
        assert_eq!(
            classify_output_kind("ORACLE:Invariant: len <= cap"),
            "oracle-assert"
        );
        assert_eq!(
            classify_output_kind("thread 'x' panicked at a.rs:1:2"),
            "panic"
        );
        assert_eq!(classify_output_kind("no crash here"), "unknown");
    }

    #[cfg(unix)]
    #[test]
    fn self_replay_binds_gate_sha_and_requires_three_crashes() {
        use std::os::unix::fs::PermissionsExt;
        let out = std::env::temp_dir().join(format!(
            "ff-selfreplay-{}-{:?}",
            std::process::id(),
            std::time::SystemTime::now()
        ));
        let fz = out.join("fuzzers/fuzzer_0001");
        std::fs::create_dir_all(&fz).expect("fz");
        std::fs::create_dir_all(out.join("gate")).expect("gate");
        let bin = fz.join("harness_0001");
        std::fs::write(
            &bin,
            "#!/bin/sh\necho \"thread 'main' panicked at /tmp/src/lib.rs:7:5:\" >&2\nexit 101\n",
        )
        .expect("bin");
        let mut perm = std::fs::metadata(&bin).expect("meta").permissions();
        perm.set_mode(0o755);
        std::fs::set_permissions(&bin, perm).expect("chmod");
        let artifact = out.join("crash_input");
        std::fs::write(&artifact, b"boom").expect("artifact");
        let sha = sha256_file(&bin).expect("sha");
        std::fs::create_dir_all(out.join("harnesses")).expect("harnesses");
        let harness = out.join("harnesses/harness_0001.rs");
        std::fs::write(&harness, "// harness\n").expect("harness");
        let hsha = sha256_file(&harness).expect("hsha");
        std::fs::write(
            out.join("gate/0001.json"),
            format!(
                r#"{{"admitted":true,"evidence_eligible":true,"key":{{"source_sha256":"{hsha}","binary_sha256":"{sha}"}}}}"#
            ),
        )
        .expect("gate json");
        std::env::set_var("FAIO_REPLAY_VERIFIER", "text");
        let ev = self_replay(&out, "0001", &artifact, Some(&out), "")
            .expect("gate+sha+3 crashes verified");
        std::env::remove_var("FAIO_REPLAY_VERIFIER");
        assert_eq!(ev.verifier, "text");
        assert_eq!(ev.replays.len(), 3);
        assert!(ev.replays.iter().all(|r| r.exit_code != 0));
        assert!(ev.anchor.ends_with("/tmp/src/lib.rs:7"), "{}", ev.anchor);
        // gate 记录的 sha 与真实二进制不符 = 不可信，必须拒绝。
        std::fs::write(
            out.join("gate/0001.json"),
            r#"{"admitted":true,"evidence_eligible":true,"key":{"binary_sha256":"deadbeef"}}"#,
        )
        .expect("gate json2");
        assert!(self_replay(&out, "0001", &artifact, Some(&out), "").is_none());
        let _ = std::fs::remove_dir_all(&out);
    }
    #[test]
    fn relative_anchor_is_resolved_inside_src() {
        let d = std::env::temp_dir().join(format!(
            "ff-anchorrel-{}-{:?}",
            std::process::id(),
            std::time::SystemTime::now()
        ));
        std::fs::create_dir_all(d.join("src")).expect("src");
        std::fs::write(d.join("src/lib.rs"), "fn a() {}").expect("write");
        assert!(anchor_path_in_src("src/lib.rs:7", &d), "相对锚点必须能解析");
        assert!(!anchor_path_in_src("../x/src/lib.rs:7", &d));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn gdb_verifier_accepts_real_panic_and_rejects_fake_asan() {
        use std::process::Command;
        if !Path::new("/usr/bin/gdb").is_file() || !Path::new("/usr/bin/timeout").is_file() {
            return;
        }
        if Command::new("rustc").arg("--version").output().is_err() {
            return;
        }
        let base = std::env::temp_dir().join(format!(
            "ff-replay-gdb-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let src = base.join("src");
        let fake = base.join("fake");
        std::fs::create_dir_all(&src).expect("src");
        std::fs::create_dir_all(&fake).expect("fake");
        let artifact = base.join("input");
        std::fs::write(&artifact, b"x").expect("artifact");

        let real_src = src.join("main.rs");
        std::fs::write(
            &real_src,
            "fn main() { panic!(\"real boom\"); }\n",
        )
        .expect("real");
        let real_bin = base.join("real_bin");
        let ok = Command::new("rustc")
            .args(["-g", "-C", "panic=abort", "-o"])
            .arg(&real_bin)
            .arg(&real_src)
            .output()
            .expect("rustc");
        assert!(ok.status.success(), "{}", String::from_utf8_lossy(&ok.stderr));

        // 假 ASan：打印伪造报告后 abort；gdb 栈里没有 crate 帧，必须拒绝。
        let fake_src = fake.join("main.rs");
        std::fs::write(
            &fake_src,
            "fn main() {\n    eprintln!(\"ERROR: AddressSanitizer: heap-buffer-overflow\");\n    eprintln!(\"    #0 0x1 in foo {}/src/main.rs:1:1\", \"/tmp\");\n    std::process::abort();\n}\n",
        )
        .expect("fake");
        let fake_bin = base.join("fake_bin");
        let ok = Command::new("rustc")
            .args(["-g", "-C", "panic=abort", "-o"])
            .arg(&fake_bin)
            .arg(&fake_src)
            .output()
            .expect("rustc fake");
        assert!(ok.status.success(), "{}", String::from_utf8_lossy(&ok.stderr));

        let sha = sha256_file(&real_bin).expect("sha");
        let ev = gdb_replay(&real_bin, &artifact, &src, sha)
            .expect("real panic must be verified by gdb");
        assert_eq!(ev.verifier, "gdb");
        assert!(ev.anchor.ends_with("main.rs:1"), "anchor={}", ev.anchor);
        let fake_sha = sha256_file(&fake_bin).expect("sha");
        assert!(
            gdb_replay(&fake_bin, &artifact, &src, fake_sha).is_none(),
            "伪造 ASan 文本 + abort 必须被拒"
        );

        // 真实 ASan：gdb 在 __asan::ReportGenericError 断点停下，kind 必须是 sanitizer。
        let asan_src = base.join("asan_src");
        std::fs::create_dir_all(&asan_src).expect("asan src");
        let asan_main = asan_src.join("main.rs");
        std::fs::write(
            &asan_main,
            "fn main() { let v = vec![0u8; 4]; let p = v.as_ptr() as *mut u8; unsafe { *p.add(8) = 1; } }\n",
        )
        .expect("asan main");
        let asan_bin = base.join("asan_bin");
        let built = Command::new("rustc")
            .args(["+nightly", "-g", "-Zsanitizer=address", "-C", "panic=abort", "-o"])
            .arg(&asan_bin)
            .arg(&asan_main)
            .output();
        if let Ok(out) = built {
            if out.status.success() {
                let asan_sha = sha256_file(&asan_bin).expect("sha");
                let ev = gdb_replay(&asan_bin, &artifact, &asan_src, asan_sha)
                    .expect("real ASan must be verified");
                assert_eq!(ev.kind, "sanitizer", "{}", ev.output);
                assert!(ev.anchor.ends_with("main.rs:1"), "{}", ev.anchor);
            }
        }
        let _ = std::fs::remove_dir_all(&base);
    }

}

#[cfg(test)]
mod artifact_guard_tests {
    use super::*;

    #[test]
    fn artifact_must_live_under_round_crashes() {
        let out = std::env::temp_dir().join(format!("ff-artifact-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&out);
        let crashes = out.join("fuzzers/fuzzer_0001/crashes");
        std::fs::create_dir_all(&crashes).expect("dir");
        let real = crashes.join("crash-aaa");
        std::fs::write(&real, b"boom").expect("write");
        assert!(valid_artifact(&out, "0001", &real).is_some());
        assert!(valid_artifact(&out, "0001", Path::new("/etc/passwd")).is_none());
        assert!(valid_artifact(&out, "0001", &out.join("../outside")).is_none());
        let empty = crashes.join("crash-empty");
        std::fs::write(&empty, b"").expect("write");
        assert!(valid_artifact(&out, "0001", &empty).is_none());
        let _ = std::fs::remove_dir_all(&out);
    }
}

#[cfg(test)]
mod leak_evidence_tests {
    use super::*;

    fn trusted(text: &str) -> &'static str {
        classify_evidence_kind(
            text,
            &TriageMeta {
                source: Some("orchestrator".to_string()),
                ..TriageMeta::default()
            },
        )
    }

    #[test]
    fn leak_is_its_own_evidence_kind() {
        // LSan 的正文里会出现 AddressSanitizer（同一套运行时），
        // 必须先判成 leak，否则被当成内存破坏类硬证据。
        assert_eq!(
            trusted("==1==ERROR: LeakSanitizer: detected memory leaks\n    #1 ... in f /a/b.c:278"),
            "leak"
        );
        assert_eq!(trusted("SUMMARY: AddressSanitizer: 268096 byte(s) leaked"), "leak");
        // 真正的堆溢出仍然是 sanitizer
        assert_eq!(
            trusted("ERROR: AddressSanitizer: heap-buffer-overflow on address 0x1"),
            "sanitizer"
        );
    }

    #[test]
    fn leak_from_untrusted_source_is_not_hard_evidence() {
        let k = classify_evidence_kind(
            "LeakSanitizer detected memory leaks",
            &TriageMeta::default(),
        );
        assert_ne!(k, "leak", "agent 可写目录里的文本不能给硬证据");
    }
}

#[cfg(test)]
mod faked_state_tests {
    use super::*;

    #[test]
    fn faked_state_file_is_read_by_harness_id() {
        let d = std::env::temp_dir().join(format!("fffake_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join("state")).unwrap();
        std::fs::write(
            d.join("state/faked_state.json"),
            r#"{"harnesses":[{"harness":"0004","state":"p_ambw"}]}"#,
        )
        .unwrap();
        assert!(harness_declared_faked_state(&d, "0004"));
        assert!(!harness_declared_faked_state(&d, "0003"));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn missing_file_means_no_downgrade() {
        let d = std::env::temp_dir().join(format!("fffake_missing_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        assert!(!harness_declared_faked_state(&d, "0001"));
        let _ = std::fs::remove_dir_all(&d);
    }
}

#[cfg(test)]
mod contract_ok_tests {
    use super::*;

    #[test]
    fn missing_harness_in_existing_check_file_is_failure_not_none() {
        let d = std::env::temp_dir().join(format!("ffcok_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join("state")).unwrap();
        std::fs::write(
            d.join("state/contract_check.json"),
            r#"{"checks":[{"harness":"0001","ok":true}]}"#,
        )
        .unwrap();
        assert_eq!(harness_contract_ok(&d, "0001"), Some(true));
        // 改名/删源不能绕过降档
        assert_eq!(harness_contract_ok(&d, "0009"), Some(false));
        // 没有这个文件 = 没有记录，不参与降档
        let e = d.join("empty");
        std::fs::create_dir_all(&e).unwrap();
        assert_eq!(harness_contract_ok(&e, "0001"), None);
        let _ = std::fs::remove_dir_all(&d);
    }
}

#[cfg(test)]
mod signal_kind_tests {
    use super::*;

    /// 2026-11-28：裸信号必须与 `faio_agents::findings::base_evidence_kind` 同口径。
    #[test]
    fn signal_segv_kind_matches_findings() {
        let t = "timeout: the monitored command dumped core\nSegmentation fault\n";
        assert_eq!(classify_output_kind(t), "signal-segv");
        assert_eq!(
            faio_agents::findings::base_evidence_kind(t),
            "signal-segv"
        );
    }
}
