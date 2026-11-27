//! `faio campaign-set`：K 路 campaign 并发（M3 的实测入口，不花 LLM 钱）。
//!
//! 它做四件事，顺序是死的：
//! 1. 把 `harnesses/harness_<id>.rs` 逐个编译（ASan），编译不过的槽位直接淘汰并记录；
//! 2. 每条幸存 harness 建**独立 corpus 快照** + 独立 artifact/log 目录；
//! 3. `faio_exec::run_campaign_set` 并发跑 K 路（硬上限 12）；
//! 4. 轮末合并 corpus，写归因表（每路一行，**不是并集**）。
//!
//! 归因表是 M3 的验收物：崩溃槽位标 `Aborted` 且不参与统计；成功槽位各自独立。

use faio_agents::environment::{AgentKind, Environment};
use faio_agents::tool::{CommandRunner, FileSandbox, Tool};
use faio_core::FuzzForgeError;
use faio_exec::campaign_set::{
    run_campaign_set, snapshot_corpus, CampaignOutcome, CampaignSpec, CampaignStatus,
};
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::runner::TokioRunner;

pub struct CampaignSetArgs {
    pub src: PathBuf,
    pub out: PathBuf,
    pub slices: u32,
    pub slice_secs: u64,
    /// 目标语言：决定 harness 扩展名、编译工具与二进制路径。
    pub lang: String,
    pub dictionary: Option<PathBuf>,
    pub base_corpus: Option<PathBuf>,
}

pub async fn run(args: CampaignSetArgs) -> Result<(), FuzzForgeError> {
    if !args.src.is_dir() {
        return Err(FuzzForgeError::config(format!(
            "源码树不存在：{}",
            args.src.display()
        )));
    }
    if args.slices == 0 || args.slice_secs == 0 {
        return Err(FuzzForgeError::config("slices 与 slice-secs 都必须 >= 1"));
    }

    let env = Environment::new(&args.out);
    env.ensure_layout()?;
    let runner: std::sync::Arc<dyn CommandRunner> = std::sync::Arc::new(TokioRunner);
    // 语言决定三件事：harness 扩展名、编译工具、二进制落点。
    let (shape, factory) = crate::language::resolve(&args.lang)?;

    let ids = list_harness_ids(&env.root().join("harnesses"))?;
    if ids.is_empty() {
        return Err(FuzzForgeError::config(format!(
            "{} 里没有任何 harness_*.{{rs,c,cc,cpp}}，先让 Harness agent 产出",
            env.root().join("harnesses").display()
        )));
    }

    // 1) 编译
    let mut compiled: Vec<String> = Vec::new();
    let mut compile_failed: Vec<(String, String)> = Vec::new();
    for id in &ids {
        let sandbox = FileSandbox::new(env.clone(), AgentKind::Harness, args.src.clone());
        let tool = factory
            .make("compile_and_check_harness", &sandbox, &std::sync::Arc::clone(&runner))
            .ok_or_else(|| {
                FuzzForgeError::config(format!(
                    "语言 `{}` 没有 compile_and_check_harness 工具",
                    args.lang
                ))
            })?;
        let args_json = serde_json::json!({ "harness_id": id });
        match tool.invoke(&args_json).await {
            Ok(_) => compiled.push(id.clone()),
            Err(e) => {
                let first = e.0.lines().next().unwrap_or("编译失败").to_string();
                compile_failed.push((id.clone(), first));
            }
        }
    }
    if compiled.is_empty() {
        return Err(FuzzForgeError::config("全部 harness 编译失败，没有可跑的槽位"));
    }
    // M4：确定性 seed/dictionary 与 agent-round 走同一套。
    // canonical body 共享全部种子（跳过逐 harness 验证，这是效率来源）；
    // 旧写法仍走 seed × harness 验收矩阵。
    // 种子只在这里准备一次：orchestrator 的 run_campaign_set 里还会再 ensure/pool_materialize，
    // 那一步对本组件是重复劳动（每次 repair 重跑都会重扫 tests/ 与 include_bytes）。
    // 这里保留是为了 campaign-set 独立运行时也有种子；agent-round 路径以 orchestrator 那次为准。
    let (_, auto_dict) = faio_agents::seed::ensure(&args.src, &env.root());
    let seeds_dir = env.root().join("seeds");
    {
        let pool = faio_agents::seed::seed_pool_dir(&env.root());
        let n = faio_agents::seed::pool_materialize(&pool, &seeds_dir);
        if n > 0 {
            tracing::info!(files = n, dir = %pool.display(), "灌入跨轮种子池");
        }
    }
    let all_names = faio_agents::seed::seed_names(&seeds_dir);
    let mut canonical_ids: Vec<String> = Vec::new();
    let mut legacy_bins: Vec<(String, PathBuf)> = Vec::new();
    for id in &compiled {
        let src = env
            .root()
            .join("harnesses")
            .join(format!("harness_{id}.rs"));
        let text = std::fs::read_to_string(&src).unwrap_or_default();
        if faio_agents::tool_rust::is_canonical_body(&text) {
            canonical_ids.push(id.clone());
        } else {
            let b = shape.binary_path(&args.src, id);
            if b.is_file() {
                legacy_bins.push((id.clone(), b));
            }
        }
    }
    let mut acceptance = if legacy_bins.is_empty() {
        faio_agents::seed::SeedAcceptance::default()
    } else if faio_agents::seed::batch_accept_enabled() {
        faio_agents::seed::accept_seeds_batch(
            runner.as_ref(),
            &seeds_dir,
            &legacy_bins,
            &env.root().join("state"),
        )
        .await
    } else {
        faio_agents::seed::accept_seeds(runner.as_ref(), &seeds_dir, &legacy_bins).await
    };
    for id in &canonical_ids {
        acceptance.matrix.insert(id.clone(), all_names.clone());
    }
    // 3 字节 ops 种子只对调用 `next_op` 的 harness 有语义；非 canonical 槽不灌。
    for (id, list) in acceptance.matrix.iter_mut() {
        if !canonical_ids.iter().any(|x| x == id) {
            list.retain(|n| !faio_agents::seed::is_op_seed(n));
        }
    }
    if let Err(e) = faio_agents::seed::write_accepted(&seeds_dir, &acceptance.matrix) {
        tracing::warn!(error = %e, "写 seeds/accepted.json 失败（campaign-set 不灌种子）");
    }
    tracing::info!(
        total = all_names.len(),
        canonical = canonical_ids.len(),
        legacy = legacy_bins.len(),
        "campaign-set 种子池就绪（canonical harness 共享）"
    );

    // 与 agent-round 走同一个准入实现（不给 campaign-set 留第二个咽喉）。
    // 语言必须注入 gate：它按 `shape.binary_path` 找二进制，
    // 默认是 Rust 的 `fuzz/target/.../harness_<id>`；C 项目会在
    // `<src>/build/fuzz_<id>`，不注入就全判 missing_binary（实测 2026-11-14）。
    let gate = faio_agents::gate::Gate::new(&env.root(), &args.src).with_lang(shape.clone());
    let (admitted_pairs, gate_reports) = gate.admit_all(&compiled, &[]);
    let gate_rejected: Vec<String> = gate_reports
        .iter()
        .filter(|r| !r.admitted)
        .map(|r| format!("{}={}", r.key.id, r.admit_reason))
        .collect();
    if !gate_rejected.is_empty() {
        tracing::warn!(rejected = ?gate_rejected, "campaign-set 准入隔离（见 gate/）");
    }
    // P0-A 第 3 步：smoke（FAIO_GATE_SMOKE=fast|full 显式开启）。
    let smoke_cfg = faio_agents::gate::SmokeConfig::from_env();
    let (admitted_pairs, smoke_failed) =
        faio_agents::gate::smoke_admit(&gate, runner.as_ref(), admitted_pairs, &smoke_cfg).await;
    for r in &smoke_failed {
        tracing::warn!(reason = %r.reason, mode = %r.mode, "smoke 未通过：槽位已隔离");
    }
    let compiled: Vec<String> = admitted_pairs.into_iter().map(|(id, _)| id).collect();
    if compiled.is_empty() {
        return Err(FuzzForgeError::config("所有 harness 都被 gate 隔离，没有可跑的槽位"));
    }

    // 2) 每路独立 corpus 快照 + 目录
    let mut specs = Vec::new();
    for id in &compiled {
        let work = env.root().join("fuzzers").join(format!("fuzzer_{id}"));
        let corpus = work.join("corpus");
        std::fs::create_dir_all(&corpus).map_err(|e| FuzzForgeError::io(&corpus, e))?;
        // 默认不读全局 corpus：显式 --base-corpus 才复制（跨 harness 并集是污染源）。
        let copied = match &args.base_corpus {
            Some(base) => snapshot_corpus(base, &corpus)?,
            None => 0,
        };
        // 只灌本 harness 自己接受的种子：不同协议互灌 = 开局即崩（B2）。
        let mut seed_files = 0u64;
        if let Some(list) = acceptance.matrix.get(id) {
            for name in list {
                let p = seeds_dir.join(name);
                if p.is_file() && !corpus.join(name).exists() {
                    if std::fs::copy(&p, corpus.join(name)).is_ok() {
                        seed_files += 1;
                    }
                }
            }
        }
        // 所有 harness 共享同一份增长语料：它只是字节，由各自 harness 解释。
        let shared_seeds = {
            let shared = faio_agents::seed::shared_corpus_dir(&env.root());
            let n = faio_agents::seed::merge_corpus(&shared, &corpus);
            if n > 0 {
                tracing::info!(harness = %id, files = n, "灌入共享 corpus");
            }
            n
        };
        // 物化完成后用 libFuzzer 自己的 cmin 压一遍：一次批量 merge 换掉
        // 之后把上万个文件逐个 init 的成本（慢目标还会因此超时）。
        if faio_agents::seed::compact_enabled() {
            let files = std::fs::read_dir(&corpus)
                .map(|it| it.flatten().filter(|e| e.path().is_file()).count())
                .unwrap_or(0);
            if files >= 64 {
                let bin = shape.binary_path(&args.src, id);
                match faio_agents::seed::compact_corpus(runner.as_ref(), &bin, &corpus).await {
                    Ok(n) => {
                        tracing::info!(harness = %id, selected = n, "语料已最小化（batch merge）")
                    }
                    Err(e) => {
                        tracing::warn!(harness = %id, error = %e, "语料最小化失败，保留原样")
                    }
                }
            }
        }
        tracing::info!(harness = %id, seeded = copied, seeds = seed_files, shared = shared_seeds, "campaign 槽位就绪");
        // 规则 3：二进制快照。harness_<id> 这个名字跨轮复用，/target 里的会被下一轮覆盖，
        // 所以 campaign 一编译完就把产物复制到 fuzzer 目录并记 sha（finding 的必需字段）。
        let built = shape.binary_path(&args.src, id);
        std::fs::create_dir_all(&work).map_err(|e| FuzzForgeError::io(&work, e))?;
        let snapshot = work.join(format!("harness_{id}"));
        let binary = if std::fs::copy(&built, &snapshot).is_ok() {
            if let Ok(bytes) = std::fs::read(&snapshot) {
                let meta = serde_json::json!({
                    "harness_id": id,
                    "sha256": sha256_bytes(&bytes),
                    "bytes": bytes.len(),
                });
                let _ = std::fs::write(
                    work.join("binary.json"),
                    serde_json::to_vec_pretty(&meta).unwrap_or_default(),
                );
            }
            snapshot
        } else {
            built
        };
        // cwd 必须按语言给：Rust 是 `<src>/fuzz`，C/C++ 是 `<src>` 本身。
        // 硬编码 `fuzz` 会让 C 项目的 spawn 直接失败（cwd 不存在），
        // 归因表里只留一个 SpawnFailed，实测 2026-11-14。
        let mut spec = CampaignSpec::new(
            id.clone(),
            binary,
            shape.campaign_cwd(&args.src),
            corpus,
            work.join("crashes"),
        )
        .duration(Duration::from_secs(args.slice_secs))
        .slices(args.slices)
        .log_dir(work.join("logs"));
        spec.dictionary = args.dictionary.clone().or_else(|| auto_dict.clone());
        specs.push(spec);
    }

    // 3) 并发跑
    // G1 准入硬门：用**真实空文件**探测（`/dev/null` 会被 libFuzzer 当成目录，
    // 导致连 3.78M execs 的健康 harness 也被拒——验收实测的回归）。
    // 被拒槽位写进 admission.md，不只打日志（否则审计上直接消失）。
    let runner = crate::runner::TokioRunner;
    let empty = env.root().join("admission_empty_input");
    std::fs::write(&empty, b"").map_err(|e| FuzzForgeError::io(&empty, e))?;
    let mut admitted = Vec::new();
    let mut rejected: Vec<(String, i32)> = Vec::new();
    for spec in specs {
        use faio_agents::tool::{CommandRunner, ShellSpec};
        // 二进制路径按**语言**给：Rust 在 fuzz/target/.../harness_<id>，
        // C/C++ 在 <src>/build/fuzz_<id>。原实现硬编码 Rust 路径，C 项目
        // 探测的是不存在的文件。
        let bin = shape.binary_path(&args.src, &spec.id);
        let probe_spec = ShellSpec {
            command: format!("'{}' '{}' 2>&1", bin.display(), empty.display()),
            cwd: bin
                .parent()
                .unwrap_or(std::path::Path::new("."))
                .to_path_buf(),
            timeout: std::time::Duration::from_secs(20),
        };
        // 最多探测两次：并发下的一次性 SIGSEGV（**没有任何产物**）几乎都是
        // ASan 影子内存分配失败，不是 harness 违约。2026-11-14 jq 实测：
        // 两个 ASan 进程同时起，0002/0003 同一秒双双 exit=139，
        // 而同一命令单独重跑 3/3 全是 exit=0。
        let mut outcome = None;
        for attempt in 0..2u32 {
            let r = runner.run(&probe_spec).await;
            let passed = matches!(&r, Ok(o) if o.status == 0);
            if attempt == 0 && !passed {
                if let Ok(o) = &r {
                    tracing::warn!(
                        harness = %spec.id,
                        status = o.status,
                        "准入探测非零退出，重试一次（一次性 SIGSEGV 多为环境）"
                    );
                }
            }
            outcome = Some(r);
            if passed {
                break;
            }
        }
        match outcome.expect("至少探测一次") {
            Ok(o) if o.status == 0 => admitted.push(spec),
            Ok(o) => {
                // D3：空输入崩不一定是 harness 的错——先看崩点落在哪。
                let text = format!("{}{}", o.stdout, o.stderr);
                let in_harness = text
                    .lines()
                    .filter_map(|l| l.split("panicked at ").nth(1))
                    .any(|loc| loc.contains("fuzz_targets") || loc.contains("harness_"));
                let in_crate = text
                    .lines()
                    .filter_map(|l| l.split("panicked at ").nth(1))
                    .any(|loc| !loc.contains("fuzz_targets") && !loc.contains("harness_"));
                if in_crate && !in_harness {
                    tracing::warn!(
                        harness = %spec.id,
                        "准入：空输入崩在 crate 源码里——放行（可能是真缺陷），进 campaign"
                    );
                    admitted.push(spec);
                } else {
                    tracing::warn!(harness = %spec.id, status = o.status, "准入被拒：空输入即崩（harness 侧）");
                    rejected.push((spec.id.clone(), o.status));
                }
            }
            Err(e) => {
                tracing::warn!(harness = %spec.id, error = %e, "准入探测失败，按未准入处理");
                rejected.push((spec.id.clone(), -1));
            }
        }
    }
    if !rejected.is_empty() {
        let mut md = String::from("# 准入被拒的 harness\n\n> 空输入即崩：可能是 harness 自身断言，也可能是 crate 真缺陷；\n> 一律不进 campaign，但必须留档（不许静默消失）。\n\n");
        for (id, code) in &rejected {
            md.push_str(&format!("- `{id}`：空输入 exit={code}\n"));
        }
        let path = env.root().join("admission.md");
        let _ = std::fs::write(&path, &md);
        println!("{md}");
    }
    if admitted.is_empty() {
        return Err(FuzzForgeError::State(
            "所有 harness 都没通过准入（空输入即崩），详见 admission.md".to_string(),
        ));
    }
    // 轮前快照：轮末据此 diff 出「本轮真正新增」的输入。
    let corpus_snapshot: std::collections::BTreeMap<String, std::collections::BTreeSet<String>> =
        admitted
            .iter()
            .map(|s| (s.id.clone(), faio_agents::seed::corpus_key_set(&s.corpus)))
            .collect();
    let outcomes = run_campaign_set(admitted).await?;
    // 轮末：新增语料（libFuzzer 只写有 feature 增量的输入）并入跨轮种子池。
    {
        let pool = faio_agents::seed::seed_pool_dir(&env.root());
        let (_, add_cap) = faio_agents::seed::pool_limits();
        let mut pooled = 0u64;
        for o in &outcomes {
            let corpus = env
                .root()
                .join("fuzzers")
                .join(format!("fuzzer_{}", o.id))
                .join("corpus");
            let before = corpus_snapshot.get(&o.id).cloned().unwrap_or_default();
            pooled += faio_agents::seed::pool_ingest(&pool, 0, &before, &corpus, add_cap, 1 << 20);
        }
        if pooled > 0 {
            tracing::info!(files = pooled, dir = %pool.display(), "新增语料已入种子池");
        }
    }

    // 4) 轮末把所有 harness 的 corpus 并入共享池（下一个 campaign 从同一份语料起步）。
    let shared = faio_agents::seed::shared_corpus_dir(&env.root());
    let mut merged_files = 0u64;
    for o in outcomes.iter().filter(|o| o.status.is_measured()) {
        let corpus = env
            .root()
            .join("fuzzers")
            .join(format!("fuzzer_{}", o.id))
            .join("corpus");
        merged_files += faio_agents::seed::merge_corpus(&corpus, &shared);
    }
    if merged_files > 0 {
        tracing::info!(files = merged_files, dir = %shared.display(), "共享 corpus 已更新");
    }

    // 3.5) panic 回灌通道：崩溃槽位写成 Repair 指令，下一轮 Harness Generator 直接读
    let repair_dir = env.root().join("crash_reports");
    std::fs::create_dir_all(&repair_dir).map_err(|e| FuzzForgeError::io(&repair_dir, e))?;
    let mut repairs = 0usize;
    for o in outcomes.iter().filter(|o| !o.status.is_measured()) {
        let path = repair_dir.join(format!("repair_{}.md", o.id));
        let shared = faio_agents::campaign::CampaignResult {
            id: o.id.clone(),
            state: if o.status.is_measured() {
                faio_agents::campaign::CampaignState::Measured
            } else {
                faio_agents::campaign::CampaignState::Aborted
            },
            execs: o.execs,
            coverage: o.coverage,
            features: o.features,
            corpus_files: o.corpus_files,
            crashes: o.crashes.clone(),
            panic_at: o.panic_at.clone(),
            class: None,
            plateau: None,
            gate_reason: None,
            stop_reason: None,
            valid_slices: 0,
        };
        let body = faio_agents::campaign::render_repair(&shared);
        std::fs::write(&path, body.as_bytes()).map_err(|e| FuzzForgeError::io(&path, e))?;
        repairs += 1;
    }
    tracing::info!(repairs, "崩溃槽位已生成 Repair 指令");

    let shared: Vec<faio_agents::campaign::CampaignResult> = outcomes
        .iter()
        .map(|o| faio_agents::campaign::CampaignResult {
            id: o.id.clone(),
            state: match o.status {
                faio_exec::campaign_set::CampaignStatus::Measured => {
                    faio_agents::campaign::CampaignState::Measured
                }
                faio_exec::campaign_set::CampaignStatus::Aborted => {
                    faio_agents::campaign::CampaignState::Aborted
                }
                faio_exec::campaign_set::CampaignStatus::TimedOut => {
                    faio_agents::campaign::CampaignState::TimedOut
                }
                faio_exec::campaign_set::CampaignStatus::SpawnFailed => {
                    faio_agents::campaign::CampaignState::SpawnFailed
                }
            },
            execs: o.execs,
            coverage: o.coverage,
            features: o.features,
            corpus_files: o.corpus_files,
            crashes: o.crashes.clone(),
            panic_at: o.panic_at.clone(),
            class: None,
                plateau: Some(o.plateau_v2.clone()),
                gate_reason: None,
                stop_reason: Some(o.stop_reason.label().to_string()),
                valid_slices: o.valid_slices,
        })
        .collect();
    let mut table = faio_agents::campaign::render_attribution(&shared);
    if !compile_failed.is_empty() {
        table.push_str("\n## 编译淘汰\n\n");
        for (id, err) in &compile_failed {
            table.push_str(&format!("- `{id}`：{err}\n"));
        }
    }
    let md = env.root().join("attribution.md");
    std::fs::write(&md, table.as_bytes()).map_err(|e| FuzzForgeError::io(&md, e))?;
    let json = env.root().join("attribution.json");
    let payload = serde_json::json!({
        "slices": args.slices,
        "slice_secs": args.slice_secs,
        "merged_corpus_files": merged_files,
        "compiled": compiled,
        "compile_failed": compile_failed.iter().map(|(id, e)| serde_json::json!({"id": id, "error": e})).collect::<Vec<_>>(),
        "campaigns": outcomes,
    });
    std::fs::write(
        &json,
        serde_json::to_vec_pretty(&payload).unwrap_or_default(),
    )
    .map_err(|e| FuzzForgeError::io(&json, e))?;

    println!("{table}");
    println!("归因表：{}", md.display());
    println!("明细：{}", json.display());
    println!("合并 corpus：{} 个新文件", merged_files);
    Ok(())
}

fn sha256_bytes(bytes: &[u8]) -> String {
    use sha2::Digest;
    let mut h = sha2::Sha256::new();
    h.update(bytes);
    let mut out = String::with_capacity(64);
    for b in h.finalize() {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

fn list_harness_ids(dir: &Path) -> Result<Vec<String>, FuzzForgeError> {
    // **按 id 去重**（2026-11-20，与 faio-agents 的同名函数同款修复）：
    // 原来按**文件**收 id，`harness_0001.c` + `harness_0001.cpp`（agent 想
    // "复制一份换个扩展名"时会出现）各 push 一次 → 同一个 harness 被编译
    // 两次、`compiled` 里出现重复项、后续灌种子/编计划都按重复列表遍历。
    // BTreeSet 自带排序，与原 `ids.sort()` 语义一致。
    let mut ids: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    if dir.is_dir() {
        let it = std::fs::read_dir(dir).map_err(|e| FuzzForgeError::io(dir, e))?;
        for e in it.flatten() {
            let name = e.file_name().to_string_lossy().to_string();
            // 按语言的扩展名认：Rust 是 .rs，C/C++ 是 .c/.cc/.cpp。
            if let Some(rest) = name.strip_prefix("harness_") {
                for ext in faio_agents::lang::HARNESS_EXTS {
                    if let Some(id) = rest.strip_suffix(&format!(".{ext}")) {
                        ids.insert(id.to_string());
                        break;
                    }
                }
            }
        }
    }
    Ok(ids.into_iter().collect())
}


fn n(v: Option<u64>) -> String {
    match v {
        Some(x) => x.to_string(),
        None => "未测量".to_string(),
    }
}

/// 崩溃槽位 → 给 Harness Generator 的 Repair 指令。
///
/// 注意：这里**不做因果裁决**（不说"这是库的 bug"或"这是 harness 的 bug"）。
/// 第 4 轮的教训是 agent 会自信地给出错误归因；这里只给事实（panic 位置、artifact、
/// 日志），把判断留给下一轮 Harness Generator，并要求它用一次真实 campaign 自证。
fn render_repair(o: &CampaignOutcome) -> String {
    let mut s = String::new();
    s.push_str(&format!("# Repair 指令：harness_{}\n\n", o.id));
    s.push_str(&format!(
        "- 状态：{:?}，exit={:?}，跑了 {} 片\n",
        o.status, o.exit_code, o.slices_run
    ));
    s.push_str(&format!(
        "- panic 位置：{}\n",
        o.panic_at.as_deref().unwrap_or("未捕获到 panic 行")
    ));
    s.push_str(&format!(
        "- crash artifact：{}\n",
        o.crashes
            .first()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| "无".to_string())
    ));
    s.push_str(&format!("- 日志目录：{}\n", o.log.display()));
    s.push_str(&format!(
        "- 覆盖统计：{}（进程在汇总前退出，未测量）\n",
        if o.coverage.is_none() { "缺失" } else { "有" }
    ));
    s.push_str(
        "\n## 给 Harness Generator 的要求\n\n\
         1. 上一轮的 harness 在第 1 个 exec 就终止，没有产出任何覆盖数字。\n\
         2. 先读 panic 位置对应的源码（用 open/goto），确认这个 panic 是：\n\
         \x20  - 落在 harness 自己的源文件里 → harness 的索引/长度/边界检查缺失；\n\
         \x20  - 落在 crate 源码里 → 先读该 API 的文档，看它是否**明文承诺**会 panic；\n\
         \x20  - 两者都不确定 → 在 harness 里加 guard 或 catch_unwind，并在 guidance 里写清楚你的判据。\n\
         3. 不要只删掉触发 panic 的那个操作——那是把问题藏起来；要么加边界检查，要么明确记录\n\
         \x20  该 panic 是契约行为并用 catch_unwind 让 campaign 继续跑。\n\
         4. 下一轮必须让这个 harness 至少跑满 1e4 execs 并有正常汇总统计，否则视为未修复。\n",
    );
    s
}

/// 供外部脚本/测试使用：单个槽位是否算"测量成功"。
pub fn is_measured(status: CampaignStatus) -> bool {
    status == CampaignStatus::Measured
}

/// 兼容：把整轮结果渲染成一行摘要。
pub fn summary_line(outcomes: &[CampaignOutcome]) -> String {
    let ok = outcomes.iter().filter(|o| is_measured(o.status)).count();
    format!(
        "campaigns={} measured={ok} aborted={}",
        outcomes.len(),
        outcomes.len() - ok
    )
}
