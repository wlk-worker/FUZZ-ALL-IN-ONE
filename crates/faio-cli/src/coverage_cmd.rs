//! `faio coverage`：把一次真实 campaign 的 corpus 变成**六级覆盖档案**。
//!
//! 管线（每一步都可复现）：
//! 1. `cargo +nightly fuzz coverage <target> <corpus>`，带
//!    `RUSTFLAGS=-Zcoverage-options=branch`（否则没有 branch 记录）；
//! 2. `llvm-cov export -format=text` 导出 JSON；
//! 3. `faio_cov::profile::parse_export` 只保留 crate 源码树下的函数/分支；
//! 4. 落盘 `profile.json` + `digest.md`（给 LLM 的六级摘要）+ `coverage_report.md`。
//!
//! 归属过滤用 `<src>/src/` 作为 marker：harness 与依赖 crate 都不计入。

use faio_agents::tool::{CommandRunner, ShellSpec};
use faio_core::{layout, FaioError};
use faio_cov::profile::{parse_export, parse_lcov_profile, short_name, CoverageProfile};
use std::path::{Path, PathBuf};
use std::time::Duration;

fn sha256_bytes(bytes: &[u8]) -> String {
    use sha2::Digest;
    let mut h = sha2::Sha256::new();
    h.update(bytes);
    let out = h.finalize();
    let mut s = String::with_capacity(64);
    for b in out {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

pub struct CoverageArgs {
    /// 目标语言：rust（默认）或 c。
    pub lang: String,
    pub src: PathBuf,
    pub out: PathBuf,
    /// 只分析某一个 harness；None 表示全部有 corpus 的。
    pub harness: Option<String>,
    /// 复用已冻结的 crate 级分母（跨轮不变）；None 表示本轮现算。
    pub denominator: Option<PathBuf>,
}

/// 扫描源码里的 public API 名。
///
/// - Rust：`pub fn` / `pub const fn` / `pub unsafe fn` / `pub async fn`（`.rs`）
/// - C/C++：**公共头文件里的函数声明**（`.h/.hpp/.hxx/.hh`，且路径里有
///   `include` / `api` / `public` 目录段）
///
/// 为什么必须支持 C（2026-11-21 v14 实测）：原来只认 `pub fn`，于是
/// **所有 C/C++ 目标的 pub 名单恒为空** → 摘要的 `## api` 段恒为空
/// → `gap_candidates` 恒空 → `deterministic_groups=0`
/// → `guidance_llm_empty` → 每一轮都 degraded。
/// 这不是 某 C/C++ 媒体库 特有，是整条 guidance 链对 C 语言的通用缺口。
pub fn scan_pub_apis(src_root: &Path) -> Vec<String> {
    let mut names = scan_rust_pub_apis(src_root);
    names.extend(scan_header_apis(src_root));
    names.sort();
    names.dedup();
    names
}

/// C/C++ 公共头文件里的函数声明名（实现见 `faio_agents::api_surface::extract_c`）。
///
/// 2026-11-21 评审：这里原来自己写了一份扫描器，和 `orchestrator::header_function_names`
/// 重复；现在统一到 `api_surface`，CLI 只做薄封装。
pub fn scan_header_apis(src_root: &Path) -> Vec<String> {
    faio_agents::api_surface::extract_c(src_root)
}

fn scan_rust_pub_apis(src_root: &Path) -> Vec<String> {
    let mut names = Vec::new();
    let mut stack = vec![src_root.join("src")];
    while let Some(dir) = stack.pop() {
        let Ok(it) = std::fs::read_dir(&dir) else {
            continue;
        };
        for e in it.flatten() {
            let p = e.path();
            if p.is_dir() {
                stack.push(p);
                continue;
            }
            if p.extension().map(|x| x != "rs").unwrap_or(true) {
                continue;
            }
            let Ok(text) = std::fs::read_to_string(&p) else {
                continue;
            };
            for line in text.lines() {
                let t = line.trim_start();
                let rest = if let Some(r) = t.strip_prefix("pub fn ") {
                    r
                } else if let Some(r) = t.strip_prefix("pub const fn ") {
                    r
                } else if let Some(r) = t.strip_prefix("pub unsafe fn ") {
                    r
                } else if let Some(r) = t.strip_prefix("pub async fn ") {
                    r
                } else {
                    continue;
                };
                let name: String = rest
                    .chars()
                    .take_while(|c| c.is_alphanumeric() || *c == '_')
                    .collect();
                if !name.is_empty() {
                    names.push(name);
                }
            }
        }
    }
    names.sort();
    names.dedup();
    names
}

fn llvm_bin_dir() -> Option<PathBuf> {
    if let Ok(dir) = std::env::var("LLVM_BIN") {
        let p = PathBuf::from(dir);
        if p.join("llvm-cov").is_file() {
            return Some(p);
        }
    }
    let base = PathBuf::from(std::env::var("HOME").ok()?).join(".rustup/toolchains");
    let it = std::fs::read_dir(&base).ok()?;
    for e in it.flatten() {
        let cand = e
            .path()
            .join("lib/rustlib/x86_64-unknown-linux-gnu/bin");
        if cand.join("llvm-cov").is_file() {
            return Some(cand);
        }
    }
    None
}

fn list_corpora(out: &Path, only: Option<&str>) -> Vec<(String, PathBuf)> {
    let mut v = Vec::new();
    let Ok(it) = std::fs::read_dir(out.join("fuzzers")) else {
        return v;
    };
    for e in it.flatten() {
        let name = e.file_name().to_string_lossy().to_string();
        let Some(id) = name.strip_prefix("fuzzer_") else {
            continue;
        };
        if let Some(o) = only {
            if o != id {
                continue;
            }
        }
        // 优先用该槽自己的 corpus；空则回退到 global 层的 corpus。
        //
        // 为什么需要回退：预算不足时 SP 层会被整体跳过
        // （budget.rs 的 sp_layer_is_skipped_when_each_sp_cannot_get_a_second），
        // 语料只写在 `fuzzers/global/corpus`，`fuzzer_<id>/corpus` 是空的。
        // 以前只认后者 → coverage 报「没有带 corpus 的 fuzzer 目录」→ 整轮 degraded
        // （2026-11-13 expat 冒烟实测：global 有 833 个文件，fuzzer_0001 是 0）。
        let non_empty = |d: &Path| {
            d.is_dir() && std::fs::read_dir(d).map(|it| it.count()).unwrap_or(0) > 0
        };
        let own = e.path().join(layout::CORPUS);
        let corpus = if non_empty(&own) {
            own
        } else {
            let g = layout::global_corpus(out);
            if non_empty(&g) {
                g
            } else {
                continue;
            }
        };
        v.push((id.to_string(), corpus));
    }
    v.sort();
    v
}

/// 解析 `rustfilt`：`RUSTFILT` 覆盖 → `$HOME/.cargo/bin/rustfilt` → PATH。
/// 不能只靠 PATH：WSL/服务/非登录 shell 不加载 `~/.cargo/bin`。
fn rustfilt_path() -> Option<PathBuf> {
    if let Some(path) = std::env::var_os("RUSTFILT") {
        let path = PathBuf::from(path);
        if path.is_file() {
            return Some(path);
        }
    }
    if let Some(home) = std::env::var_os("HOME") {
        let path = PathBuf::from(home).join(".cargo/bin/rustfilt");
        if path.is_file() {
            return Some(path);
        }
    }
    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path)
        .map(|dir| dir.join("rustfilt"))
        .find(|candidate| candidate.is_file())
}

pub async fn run(args: CoverageArgs, runner: &dyn CommandRunner) -> Result<(), FaioError> {
    if !args.src.is_dir() {
        return Err(FaioError::config(format!(
            "源码树不存在：{}",
            args.src.display()
        )));
    }
    let is_c = args.lang.eq_ignore_ascii_case("c");
    // C 分支用的是 PATH 上的 llvm-cov（与 profdata 同源），不依赖 rustup 的
    // llvm-tools。若这里无条件要求它，没装 rustup 组件的机器上 C 覆盖率会直接
    // 失败，错误文案还把人指向 rustup（审查 P1-7）。
    let llvm = if is_c {
        std::path::PathBuf::new()
    } else {
        llvm_bin_dir().ok_or_else(|| {
            FaioError::config(
                "找不到 llvm-cov：需要 rustup 的 llvm-tools 组件（或设置 LLVM_BIN 指向它）"
                    .to_string(),
            )
        })?
    };
    let targets = list_corpora(&args.out, args.harness.as_deref());
    if targets.is_empty() {
        return Err(FaioError::config(format!(
            "{} 下没有带 corpus 的 fuzzer 目录",
            args.out.display()
        )));
    }

    let pub_apis = scan_pub_apis(&args.src);
    // Rust：源码在 <src>/src/；C：源码就在 <src> 根（zlib 这类项目没有 src/ 子目录）。
    // 这个前缀决定 parse_export 保留哪些函数，写死 "src/" 会让 C 得到空 profile。
    let marker = if is_c {
        format!("{}/", args.src.display())
    } else {
        format!("{}/", args.src.join("src").display())
    };

    let mut collected: Vec<(String, PathBuf, faio_cov::profile::CoverageProfile)> = Vec::new();
    let mut skipped: Vec<String> = Vec::new();
    // **unsafe 覆盖门**（2026-11-28 复核 agent-136/134）：每路的"无守卫 unchecked 站点
    // 被执行了几个"。0 不代表目标干净，只代表没进危险面。
    let mut per_lane_unsafe: Vec<(String, faio_cov::unsafe_cov::UnsafeCovReport)> = Vec::new();
    // 本轮覆盖率键的量纲：C 走 lcov，Rust 走 JSON。
    let mut key_kind = "json_v1";
    for (id, corpus) in targets {
        let target = format!("harness_{id}");
        let cov_root = args.out.join("fuzzers").join(format!("fuzzer_{id}")).join("coverage");
        std::fs::create_dir_all(&cov_root).map_err(|e| FaioError::io(&cov_root, e))?;

        // C：用 llvm-profdata + llvm-cov 自己造，不经 cargo。
        if is_c {
            // 口径必须与 harness 构建一致：那边用 facts.json 的 compiler（常是 clang++），
            // 这边原来用 $CC / 默认 clang —— 同一项目两条编译命令不同编译器，
            // 会出现"harness 编得过、coverage 编不过"的二分失败（2026-11-18 评审）。
            let compiler = std::path::PathBuf::from(
                std::env::var("CC")
                    .ok()
                    .or_else(|| {
                        crate::lang::c::coverage::load_facts(&args.src)
                            .and_then(|f| f.compiler.map(|c| c.to_string_lossy().into_owned()))
                    })
                    .unwrap_or_else(|| "clang".to_string()),
            );
            match crate::lang::c::coverage::prepare(
                &args.src, &cov_root, &id, &corpus, &compiler, runner,
            )
            .await
            {
                Some((profdata, covbin)) => {
                    // 必须用 PATH 上的 llvm-cov：profdata 是同一套 clang 的
                    // llvm-profdata 写的，混用 rustup 自带的 LLVM 版本会读不出来。
                    // 必须用 PATH 上的 llvm-cov：profdata 是同一套 clang 的
                    // llvm-profdata 写的，混用 rustup 自带的 LLVM 版本会读不出来。
                    //
                    // **为什么是 lcov 不是 text（2026-11-25 实测）**：同一份 vim 产物
                    // （147 TU / 84 MB 二进制），`-format=text` 的 JSON 导出峰值 **15.2 GB**
                    // 被内核 OOM（exit 137、stdout 空）；`-format=lcov` 只要 **140 MB / 0.6 s**，
                    // 且分支/函数数据一条不少（单 TU BRDA 15,434 == JSON 15,434）。
                    // 唯一损失是列号：键变成 (file, line, block)，由 `Denominator.key_kind` 标记。
                    let export = runner
                        .run(&ShellSpec {
                            command: format!(
                                "llvm-cov export --instr-profile='{}' '{}' -format=lcov",
                                profdata.display(),
                                covbin.display(),
                            ),
                            cwd: args.src.clone(),
                            timeout: Duration::from_secs(600),
                        })
                        .await
                        .map_err(FaioError::Process)?;
                    if !export.success() {
                        // **失败必须可诊断**（2026-11-25）：旧实现只打一句"失败"，
                        // 于是 4 路 OOM 只能靠 dmesg 才知道（exit=137、stderr 空）。
                        let tail: String = export
                            .stderr_raw()
                            .lines()
                            .rev()
                            .take(6)
                            .collect::<Vec<_>>()
                            .into_iter()
                            .rev()
                            .collect::<Vec<_>>()
                            .join(" | ");
                        tracing::warn!(
                            harness = %id,
                            status = export.status,
                            timed_out = export.timed_out,
                            stderr_tail = %tail,
                            "C 覆盖率：llvm-cov export 失败，跳过该槽位（若 status=137/被 KILL：多为 OOM，查 dmesg | grep -i oom）"
                        );
                        skipped.push(id.clone());
                        continue;
                    }
                    // 空输出按"跳过该槽位"处理（旧实现用 `?` 升级成整条命令失败，
                    // 与上面的失败分支语义不一致）。
                    let profile = match parse_lcov_profile(&export.stdout, &marker) {
                        Ok(p) => p,
                        Err(e) => {
                            tracing::warn!(
                                harness = %id,
                                error = %e,
                                out_bytes = export.stdout.len(),
                                "C 覆盖率：解析 lcov 失败，跳过该槽位"
                            );
                            skipped.push(id.clone());
                            continue;
                        }
                    };
                    key_kind = "lcov_v1";
                    collected.push((id, cov_root, profile));
                }
                None => skipped.push(id.clone()),
            }
            continue;
        }

        let cmd = format!(
            "RUSTFLAGS='-Zcoverage-options=branch' PATH='{}':$PATH cargo +nightly fuzz coverage {target} {}",
            llvm.display(),
            corpus.display()
        );
        let out = runner
            .run(&ShellSpec {
                command: cmd,
                cwd: args.src.join("fuzz"),
                timeout: Duration::from_secs(1200),
            })
            .await
            .map_err(FaioError::Process)?;
        if !out.success() {
            // 某个槽位的 corpus 里可能已有崩溃输入（campaign SpawnFailed/Aborted）；
            // coverage 是聚合步骤，不能因为一个坏槽位让整轮 marker 丢掉。
            tracing::warn!(
                harness = %id,
                status = out.status,
                "coverage 跳过该槽位（corpus 无法跑通）"
            );
            skipped.push(id.clone());
            continue;
        }

        // 两条路径都由唯一 layout 给出：profdata 在 fuzz 工程目录下，
        // 插桩二进制在 cargo-fuzz 自己的 coverage profile 目录下。
        let profdata = faio_core::lang::rust::target::profdata(&args.src, &target);
        let covbin = faio_core::lang::rust::target::coverage_binary(&args.src, &target);
        if !profdata.is_file() || !covbin.is_file() {
            tracing::warn!(harness = %id, "coverage 跳过：缺 profdata 或插桩二进制");
            skipped.push(id.clone());
            continue;
        }

        // llvm-cov export 的 name 字段是 v0 mangled；`-Xdemangler` 对 export 不生效，
        // 所以整段 JSON 过一遍 rustfilt。rustfilt 常装在 ~/.cargo/bin，而 ff 可能从
        // 非登录 shell（WSL / cron / 服务）启动，PATH 里没有它——显式解析，别靠 shell。
        let rustfilt = rustfilt_path();
        let demangle = match &rustfilt {
            Some(path) => format!(" | '{}'", path.display()),
            None => {
                tracing::warn!(
                    "rustfilt 未找到（cargo install rustfilt）：函数名保持 mangled，API 匹配可能退化"
                );
                String::new()
            }
        };
        let export = runner
            .run(&ShellSpec {
                command: format!(
                    "'{}' export --instr-profile='{}' '{}' -format=text{}",
                    llvm.join("llvm-cov").display(),
                    profdata.display(),
                    covbin.display(),
                    demangle
                ),
                cwd: args.src.join("fuzz"),
                timeout: Duration::from_secs(600),
            })
            .await
            .map_err(FaioError::Process)?;
        if !export.success() {
            tracing::warn!(harness = %id, "llvm-cov export 失败，跳过该槽位");
            skipped.push(id.clone());
            continue;
        }

        let profile = parse_export(&export.stdout, &marker)?;
        // unsafe 覆盖率：llvm-cov 的**区域命中** × 站点清单。
        // 分支覆盖率回答不了这个（`get_unchecked` 那类行通常没有分支）。
        let uncov = faio_cov::unsafe_cov::report_for(&args.src, &export.stdout);
        if uncov.total > 0 {
            let body = faio_cov::unsafe_cov::to_json(&uncov, &id, &cov_root.join("unsafe.json"));
            let _ = std::fs::write(
                cov_root.join("unsafe.json"),
                serde_json::to_vec_pretty(&body).unwrap_or_default(),
            );
            tracing::info!(
                harness = %id,
                total = uncov.total,
                unguarded_total = uncov.unguarded_total,
                unguarded_hit = uncov.unguarded_hit,
                "unsafe 覆盖（无守卫站点被执行个数）"
            );
        }
        per_lane_unsafe.push((id.clone(), uncov));
        collected.push((id, cov_root, profile));
    }

    // **unsafe 覆盖门**：红灯（无守卫站点一个都没被执行）只触发重写指令，不判死。
    // 判死会让整轮零产出；重写才会把"没进危险面"变成下一轮的输入约束。
    if !per_lane_unsafe.is_empty() {
        let merged = faio_cov::unsafe_cov::merge(
            &per_lane_unsafe.iter().map(|(_, r)| r.clone()).collect::<Vec<_>>(),
        );
        // **部分命中也出红灯**：只要还有未命中的无守卫站点，就写重写指令。
        let failures = faio_cov::unsafe_cov::guidance_lanes(&per_lane_unsafe);
        let state_dir = args.out.join("state");
        let _ = std::fs::create_dir_all(&state_dir);
        let gate = serde_json::json!({
            "schema_version": 1,
            "total": merged.total,
            "unguarded_total": merged.unguarded_total,
            "unguarded_hit": merged.unguarded_hit,
            "danger_zone_entered": merged.danger_zone_entered(),
            "failed_lanes": failures.iter().map(|(id, r)| serde_json::json!({
                "harness": id,
                "unguarded_total": r.unguarded_total,
                "unguarded_hit": r.unguarded_hit,
                // 原文随账本一起落盘：下一轮前递 guidance 时直接追加这段，
                // 不需要在 driver 里重新算一遍站点清单。
                "instruction": r.render_gate_instruction(),
            })).collect::<Vec<_>>(),
        });
        let _ = std::fs::write(
            state_dir.join("unsafe_gate.json"),
            serde_json::to_vec_pretty(&gate).unwrap_or_default(),
        );
        if !failures.is_empty() {
            let mut text = String::from(
                "# 覆盖门：本轮有 lane 没有进入危险面（这是重写指令，不是判决）\n\n",
            );
            for (id, r) in &failures {
                text.push_str(&format!("## harness_{id}\n\n"));
                text.push_str(&r.render_gate_instruction());
                text.push('\n');
            }
            let gdir = args.out.join("coverage_guidance");
            let _ = std::fs::create_dir_all(&gdir);
            // 下划线前缀：`session::is_guidance_file` 会跳过它 —— 这是**人读记录**，
            // 真正进下一轮的是追加进 guidance 的那份文本（见 campaign_driver::forward_guidance）。
            let _ = std::fs::write(gdir.join("_unsafe_gate.md"), &text);
            tracing::warn!(
                lanes = failures.len(),
                unguarded_total = merged.unguarded_total,
                unguarded_hit = merged.unguarded_hit,
                "unsafe 覆盖门：有 lane 没进危险面 → 重写指令会追加进下一轮 guidance（记录见 coverage_guidance/_unsafe_gate.md）"
            );
        }
    }

    // 固定 crate 级分母：所有已测 harness 的并集，冻结一次。
    // 不固定分母的话，一个"链接更少"的 harness 会拿到更高的百分比（100% 只是分母缩水）。
    if collected.is_empty() {
        // **不能 Err**：coverage 是观测环节，它失败不该让整轮判死并反复重试。
        // 实际后果（2026-11-18 某 C/C++ 媒体库 实测）：coverage 全失败 → rc=1 →
        // runner 重跑同一轮 7 次，每次同样失败（确定性），白烧 4 路 fuzz。
        // 正确语义（架构评审）：记 null + degraded，轮次仍算"已执行"，下一轮继续。
        tracing::warn!(
            skipped = skipped.len(),
            "所有槽位 coverage 都失败：本轮覆盖记 null（degraded），不阻塞后续轮次"
        );
        let _ = std::fs::write(
            args.out.join("coverage/attempt.json"),
            serde_json::to_vec_pretty(&serde_json::json!({
                "status": "degraded",
                "reason": format!("coverage_all_slots_failed({})", skipped.len()),
                "guidances": 0,
            }))
            .unwrap_or_default(),
        );
        return Ok(());
    }
    if !skipped.is_empty() {
        tracing::warn!(skipped = ?skipped, "coverage 有槽位被跳过（见各 fuzzer 日志）");
    }
    let refs: Vec<&faio_cov::profile::CoverageProfile> =
        collected.iter().map(|(_, _, p)| p).collect();
    let ids: Vec<String> = collected.iter().map(|(id, _, _)| id.clone()).collect();
    // 规则 4：分母是 **crate 级**、只在第一次冻结；后续轮次必须复用，
    // 否则"函数分母 538→382"这种变化会被误读成退化。
    let mut denominator = match &args.denominator {
        Some(path) => {
            let text = std::fs::read_to_string(path)
                .map_err(|e| FaioError::io(path, e))?;
            let d: faio_cov::profile::Denominator = serde_json::from_str(&text)
                .map_err(|e| FaioError::Serde(format!("分母 {} 解析失败: {e}", path.display())))?;
            println!(
                "复用冻结分母：{} 条分支（{}），本轮不重冻",
                d.branch_total(),
                path.display()
            );
            d
        }
        None => {
            let mut d = faio_cov::profile::Denominator::freeze(&ids, &refs);
            d.key_kind = key_kind.to_string();
            d
        }
    };
    // **量纲守卫**（2026-11-25）：旧分母是 (file,line,col)（json_v1），本轮是
    // (file,line,block)（lcov_v1）。形状一样、语义不同，混着求交集会把 covered 算成 0 或错值。
    // **旧分母（无 `key_kind`）不能猜成本轮量纲**（2026-11-25 复核 B3）：那等于把
    // provenance 抹掉，随后的 (file,line,block)×(file,line,col) 会算出一个看起来
    // 合理的错数。这里标 `unknown_legacy`，让所有下游守卫按"未测量"处理。
    if denominator.key_kind.is_empty() {
        denominator.key_kind = "unknown_legacy".to_string();
    }
    let kind_mismatch = denominator.key_kind != key_kind;
    if kind_mismatch {
        tracing::warn!(
            denom_kind = %denominator.key_kind,
            current_kind = key_kind,
            "分母量纲与本轮 coverage 不一致：本轮覆盖按未测量处理（禁止跨量纲求交集）"
        );
    }
    let denom_dir = args.out.join("coverage");
    std::fs::create_dir_all(&denom_dir).map_err(|e| FaioError::io(&denom_dir, e))?;
    let denom_json = denom_dir.join("denominator.json");
    std::fs::write(
        &denom_json,
        serde_json::to_vec_pretty(&denominator).unwrap_or_default(),
    )
    .map_err(|e| FaioError::io(&denom_json, e))?;
    let denom_sha = sha256_bytes(&serde_json::to_vec_pretty(&denominator).unwrap_or_default());
    let denom_md = denom_dir.join("denominator.md");
    std::fs::write(&denom_md, denominator.render_md(&denom_sha).as_bytes())
        .map_err(|e| FaioError::io(&denom_md, e))?;
    println!(
        "固定 crate 级分母：{} 条分支站点（{}）",
        denominator.branch_total(),
        denom_md.display()
    );

    for (id, cov_root, profile) in collected {
        write_report(
            &cov_root,
            &profile,
            &pub_apis,
            &id,
            &denominator,
            !kind_mismatch,
        )?;
    }
    Ok(())
}

fn write_report(
    cov_root: &Path,
    profile: &CoverageProfile,
    pub_apis: &[String],
    id: &str,
    denominator: &faio_cov::profile::Denominator,
    kind_ok: bool,
) -> Result<(), FaioError> {
    let json_path = cov_root.join("profile.json");
    let body = serde_json::to_vec_pretty(profile).unwrap_or_default();
    std::fs::write(&json_path, body).map_err(|e| FaioError::io(&json_path, e))?;

    // **量纲不一致时不许给出数字**（复核 B3）：写"未测量"，否则下游
    // `covered_from_text` 会把这个错数当第二级回退喂给精英选择。
    let (covered_fixed, total_fixed) = if kind_ok {
        (denominator.covered_by(profile), denominator.branch_total())
    } else {
        (0, 0)
    };
    let covered_line = if kind_ok {
        format!(
            "- 本 harness 覆盖分支 {covered_fixed}/{total_fixed} ({:.1}%)\n",
            if total_fixed == 0 {
                0.0
            } else {
                covered_fixed as f32 * 100.0 / total_fixed as f32
            }
        )
    } else {
        "- 本 harness 覆盖分支：**未测量**（分母量纲 `{}` 与当前 profile 不一致，禁止跨量纲求交集）\n"
            .replace("{}", &denominator.key_kind)
    };
    let mut digest = format!(
        "# 六级覆盖摘要\n\n## project（**固定 crate 级分母**，跨 harness 可比）\n\
         {covered_line}\
         - 注意：下面各级的 branch 数字是**本二进制**的实例化结果，只在同一 harness 内可比。\n\n"
    );
    // D25：digest_md 自带「# 六级覆盖摘要」标题，这里再拼一次会出现重复标题
    let body = profile.digest_md(pub_apis, 12);
    let body = body
        .strip_prefix("# 六级覆盖摘要\n")
        .map(|s| s.to_string())
        .unwrap_or(body);
    digest.push_str(&body);
    let digest_path = cov_root.join("digest.md");
    std::fs::write(&digest_path, digest.as_bytes())
        .map_err(|e| FaioError::io(&digest_path, e))?;

    let (bt, bc) = profile.branch_totals();
    let (ft, fc) = profile.function_totals();
    let fixed_line = if kind_ok {
        format!("{covered_fixed}/{total_fixed}")
    } else {
        "未测量（量纲不一致）".to_string()
    };
    let mut md = format!(
        "# 六级覆盖报告 harness_{id}\n\n- 固定分母：{fixed_line}\n- 本二进制：branch {bc}/{bt}，function {fc}/{ft}\n\n{digest}\n"
    );
    md.push_str("\n## branch 明细（未覆盖，最多 60 条）\n\n");
    for b in profile.branches.iter().filter(|b| b.count == 0).take(60) {
        md.push_str(&format!(
            "- `{}` {}:{}:{} \n",
            short_name(&b.function),
            b.file.rsplit('/').next().unwrap_or(&b.file),
            b.line,
            b.col
        ));
    }
    let md_path = cov_root.join("coverage_report.md");
    std::fs::write(&md_path, md.as_bytes()).map_err(|e| FaioError::io(&md_path, e))?;

    println!(
        "harness_{id}: 固定分母 {covered_fixed}/{total_fixed}；本二进制 branch {bc}/{bt} → {}",
        md_path.display()
    );
    Ok(())
}

#[cfg(test)]
mod header_scan_tests {
    use super::*;

    #[test]
    fn scan_header_apis_reads_public_headers_only() {
        let d = std::env::temp_dir().join(format!("ffhdr{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let inc = d.join("libheif/api/libheif");
        std::fs::create_dir_all(&inc).unwrap();
        std::fs::write(
            inc.join("heif.h"),
            "LIBHEIF_API struct heif_context* heif_context_alloc(void);\nvoid heif_free(int);\n",
        )
        .unwrap();
        // 非公共目录的头文件不该进名单
        std::fs::create_dir_all(d.join("libheif/internal")).unwrap();
        std::fs::write(d.join("libheif/internal/x.h"), "void internal_only(void);\n").unwrap();
        let names = scan_header_apis(&d);
        assert!(names.contains(&"heif_context_alloc".to_string()), "{names:?}");
        assert!(names.contains(&"heif_free".to_string()), "{names:?}");
        assert!(!names.contains(&"internal_only".to_string()), "{names:?}");
        let _ = std::fs::remove_dir_all(&d);
    }
}
