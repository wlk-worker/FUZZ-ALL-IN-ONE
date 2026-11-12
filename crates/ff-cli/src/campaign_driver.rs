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
use std::time::SystemTime;

pub struct CampaignArgs {
    pub crate_name: String,
    pub src: PathBuf,
    pub base: PathBuf,
    pub k: u32,
    pub fuzz_secs: u64,
    pub agent_epochs: u32,
    pub manager_epochs: u32,
    pub max_round_tokens: u64,
    pub crate_version: Option<String>,
    /// 显式 provenance；缺省用 --src 的源码树 sha256
    pub commit: Option<String>,
    /// 跨轮总预算（tokens）；None = 不限
    pub total_budget: Option<u64>,
    /// 总时长（秒）；Some 时忽略 rounds，按 fuzz_secs 自动算轮数
    pub total_secs: Option<u64>,
}

impl CampaignArgs {
    /// 有 total_secs：按“每轮 fuzz + 固定开销”估算轮数；没有则不设上限（无限进化）。
    fn planned_rounds(&self) -> Option<u32> {
        self.total_secs.map(|total| {
            let per = self.fuzz_secs.saturating_add(240).max(60);
            ((total / per).max(1)).min(1000) as u32
        })
    }
}

/// 把 `r{n-1}/coverage_guidance` 前递到 `rN/inputs/prev_guidance`。
///
/// 历史 bug（2026-11-12 定位）：这里曾把 r1..r(n-1) 全池拷进来、同名只拷第一个；
/// guidance 文件名是 `harness_<id>_s<n>_guidance.md`，而 harness id 每轮从 0001
/// 重新编号 → 跨轮文件名相撞 → r3 之后消费的全是 r1 的 guidance
/// （pltx-1 的 r3/r5/r11 实测 11/12 份 sha 等于 r1）。注释里承诺的
/// `state/guidance_used.json` 过滤从未实现，不要再依赖它。
fn forward_guidance(
    base: &Path,
    n: u32,
    out: &Path,
) -> Result<(), FuzzForgeError> {
    if n <= 1 {
        return Ok(());
    }
    let prev = base.join(format!("r{}", n - 1)).join("coverage_guidance");
    let it = std::fs::read_dir(&prev).map_err(|e| {
        FuzzForgeError::State(format!(
            "R{n} 需要上一轮 guidance，但 `{}` 读不到：{e}",
            prev.display()
        ))
    })?;
    let dest_dir = out.join("inputs/prev_guidance");
    for e in it.flatten() {
        let p = e.path();
        let is_md = p.extension().map(|x| x == "md").unwrap_or(false);
        let is_meta = p
            .file_name()
            .map(|x| x.to_string_lossy() == "provenance.json")
            .unwrap_or(false);
        if is_md
            && p.file_name()
                .map(|x| x.to_string_lossy().starts_with('_'))
                .unwrap_or(true)
        {
            continue;
        }
        if (is_md && ff_agents::session::is_guidance_file(&p)) || is_meta {
            if let Some(name) = p.file_name() {
                // 覆盖写：目标目录里若残留旧的同名文件，用上一轮的正确内容纠正它。
                std::fs::copy(&p, dest_dir.join(name)).map_err(|e| {
                    FuzzForgeError::State(format!("R{n} 拷贝 guidance `{}` 失败：{e}", p.display()))
                })?;
            }
        }
    }
    verify_forwarded_guidance(&prev, &dest_dir)
        .map_err(|e| FuzzForgeError::State(format!("R{n} guidance 前递校验失败：{e}")))
}

/// 本轮输入必须与上一轮产物逐字节一致，否则"进化链"是假的。
///
/// 只比 guidance 文件（`_degraded.md` 和 `provenance.json` 不参与）：
/// - 文件名集合必须相同 → 不允许"少拷/多拷/改名"；
/// - 每个文件逐字节相同 → 不允许"来自别的轮次"。
fn verify_forwarded_guidance(prev: &Path, dest: &Path) -> Result<(), String> {
    let list = |dir: &Path| -> Result<Vec<String>, String> {
        let it = std::fs::read_dir(dir).map_err(|e| format!("读 {} 失败：{e}", dir.display()))?;
        let mut names: Vec<String> = it
            .flatten()
            .map(|e| e.path())
            .filter(|p| ff_agents::session::is_guidance_file(p))
            .filter_map(|p| p.file_name().map(|n| n.to_string_lossy().to_string()))
            .collect();
        names.sort();
        Ok(names)
    };
    let src = list(prev)?;
    let got = list(dest)?;
    if src != got {
        return Err(format!("文件名集合不一致：上一轮={src:?}，本轮输入={got:?}"));
    }
    for name in src {
        let a = std::fs::read(prev.join(&name)).map_err(|e| format!("读 {name} 失败：{e}"))?;
        let b = std::fs::read(dest.join(&name)).map_err(|e| format!("读 {name} 失败：{e}"))?;
        if a != b {
            return Err(format!("{name} 字节不一致（前递被改写或来自别的轮次）"));
        }
    }
    Ok(())
}

fn exe() -> Result<PathBuf, FuzzForgeError> {
    std::env::current_exe()
        .map_err(|e| FuzzForgeError::config(format!("取当前可执行文件失败: {e}")))
}

/// 跑一条子命令并把输出接出去；返回是否成功。
/// 计算本轮所有 fuzzer profile 的分支并集（分母内 / 分母外分开报）。
///
/// “本轮最好”回答的是单个 harness 的覆盖；验收要的是并集，否则多路互补被抹掉。
fn union_coverage(out: &Path) -> Option<(usize, usize, usize)> {
    let text = std::fs::read_to_string(out.join("coverage/denominator.json")).ok()?;
    let denom: serde_json::Value = serde_json::from_str(&text).ok()?;
    let denom_set: std::collections::BTreeSet<(String, u64, u64)> = denom
        .get("branches")?
        .as_array()?
        .iter()
        .filter_map(|b| {
            let arr = b.as_array()?;
            Some((
                arr.first()?.as_str()?.to_string(),
                arr.get(1)?.as_u64()?,
                arr.get(2)?.as_u64()?,
            ))
        })
        .collect();
    let mut raw: std::collections::BTreeSet<(String, u64, u64)> = std::collections::BTreeSet::new();
    if let Ok(entries) = std::fs::read_dir(out.join("fuzzers")) {
        for entry in entries.flatten() {
            let path = entry.path().join("coverage/profile.json");
            let Ok(text) = std::fs::read_to_string(&path) else {
                continue;
            };
            let Ok(profile) = serde_json::from_str::<serde_json::Value>(&text) else {
                continue;
            };
            let Some(branches) = profile.get("branches").and_then(|b| b.as_array()) else {
                continue;
            };
            for b in branches {
                if b.get("count").and_then(|c| c.as_u64()).unwrap_or(0) == 0 {
                    continue;
                }
                let (Some(file), Some(line), Some(col)) = (
                    b.get("file").and_then(|x| x.as_str()),
                    b.get("line").and_then(|x| x.as_u64()),
                    b.get("col").and_then(|x| x.as_u64()),
                ) else {
                    continue;
                };
                raw.insert((file.to_string(), line, col));
            }
        }
    }
    if denom_set.is_empty() {
        return None;
    }
    // 分母存在但一个 profile 都没解析到 = 没测到，不能写成 0/N。
    if raw.is_empty() {
        return None;
    }
    let inside = raw.intersection(&denom_set).count();
    let payload = serde_json::json!({
        "union_in_denominator": inside,
        "denominator_total": denom_set.len(),
        "raw_union": raw.len(),
        "out_of_denominator": raw.len().saturating_sub(inside),
    });
    let _ = ff_store::atomic_write_json(&out.join("coverage/union.json"), &payload);
    Some((inside, denom_set.len(), raw.len()))
}

/// 跨轮累计并集（同一冻结分母）：回答“到目前为止总共打到了多少站点”。
/// 逐轮并集是趋势，累计并集是总量——报告必须分开写，不能拿一个冒充另一个。
fn cumulative_union(base: &Path) -> Option<(usize, usize, usize, usize)> {
    let mut denom_set: std::collections::BTreeSet<(String, u64, u64)> =
        std::collections::BTreeSet::new();
    // 首轮 coverage 可能失败（允许），找第一个真正有冻结分母的轮；找不到才返回 None。
    let first = round_dirs(base).into_iter().find(|n| {
        base.join(format!("r{n}"))
            .join("coverage/denominator.json")
            .is_file()
    })?;
    let text = std::fs::read_to_string(
        base.join(format!("r{first}"))
            .join("coverage/denominator.json"),
    )
    .ok()?;
    let denom: serde_json::Value = serde_json::from_str(&text).ok()?;
    for b in denom.get("branches")?.as_array()? {
        let arr = b.as_array()?;
        if let (Some(f), Some(l), Some(c)) = (
            arr.first().and_then(|x| x.as_str()),
            arr.get(1).and_then(|x| x.as_u64()),
            arr.get(2).and_then(|x| x.as_u64()),
        ) {
            denom_set.insert((f.to_string(), l, c));
        }
    }
    if denom_set.is_empty() {
        return None;
    }
    let mut raw: std::collections::BTreeSet<(String, u64, u64)> = std::collections::BTreeSet::new();
    let mut rounds = 0usize;
    for n in round_dirs(base) {
        let dir = base.join(format!("r{n}")).join("fuzzers");
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        let mut any = false;
        for entry in entries.flatten() {
            let Ok(text) = std::fs::read_to_string(entry.path().join("coverage/profile.json"))
            else {
                continue;
            };
            let Ok(profile) = serde_json::from_str::<serde_json::Value>(&text) else {
                continue;
            };
            let Some(branches) = profile.get("branches").and_then(|b| b.as_array()) else {
                continue;
            };
            for b in branches {
                if b.get("count").and_then(|c| c.as_u64()).unwrap_or(0) == 0 {
                    continue;
                }
                if let (Some(f), Some(l), Some(c)) = (
                    b.get("file").and_then(|x| x.as_str()),
                    b.get("line").and_then(|x| x.as_u64()),
                    b.get("col").and_then(|x| x.as_u64()),
                ) {
                    raw.insert((f.to_string(), l, c));
                    any = true;
                }
            }
        }
        if any {
            rounds += 1;
        }
    }
    let inside = raw.intersection(&denom_set).count();
    Some((inside, denom_set.len(), rounds, raw.len()))
}

/// 未完成轮重试前，把上一 attempt 的产物整体移到 `<base>/attempts/r<n>-<unix>/`。
///
/// 一轮的不变式是“一个 attempt = 一个空输出目录”；移动而非删除，保留取证。
fn archive_attempt(base: &Path, round: u32, out: &Path) -> Option<PathBuf> {
    if !out.exists() {
        return None;
    }
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let dst = base.join("attempts").join(format!("r{round}-{stamp}"));
    if std::fs::create_dir_all(dst.parent()?).is_err() {
        return None;
    }
    match std::fs::rename(out, &dst) {
        Ok(()) => Some(dst),
        Err(error) => {
            // 绝不删证据：归档失败时保留原目录，让调用方看到“本轮未清理”的后果。
            tracing::warn!(round, path = %out.display(), %error, "归档失败：保留原目录，不删除证据");
            None
        }
    }
}

async fn run_ff(args: &[String], timeout: std::time::Duration) -> Result<bool, FuzzForgeError> {
    run_ff_env(args, &[], timeout, None).await
}

/// 每轮子进程硬超时：harness 生成 + campaign + coverage 的最坏情况给足，但绝不无限等。
///
/// `FF_ROUND_TIMEOUT_SECS` 可显式覆盖——运维需要按机器调，验收也需要用短超时验证
/// "超时真的杀进程"（90 分钟没法在测试里等）。
/// coverage 是聚合步骤，必须有独立短超时；不能复用 agent-round 的 90 分钟下限。
fn coverage_timeout() -> std::time::Duration {
    let secs = std::env::var("FF_COVERAGE_TIMEOUT_SECS")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .filter(|n| *n > 0)
        .unwrap_or(300);
    std::time::Duration::from_secs(secs)
}

fn round_timeout(args: &CampaignArgs) -> std::time::Duration {
    if let Ok(s) = std::env::var("FF_ROUND_TIMEOUT_SECS") {
        if let Ok(n) = s.parse::<u64>() {
            if n > 0 {
                return std::time::Duration::from_secs(n);
            }
        }
    }
    let fuzz = args.fuzz_secs.saturating_mul(args.k as u64 * 2 + 2);
    // 下限 90 分钟；fuzz 时长调大时按实际规模放大，避免误杀长轮。
    std::time::Duration::from_secs(fuzz.saturating_add(45 * 60).max(90 * 60))
}

async fn run_ff_env(
    args: &[String],
    envs: &[(&str, String)],
    timeout: std::time::Duration,
    heartbeat: Option<PathBuf>,
) -> Result<bool, FuzzForgeError> {
    let mut cmd = tokio::process::Command::new(exe()?);
    for (k, v) in envs {
        cmd.env(k, v);
    }
    cmd.args(args)
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .stdin(Stdio::null())
        // 双保险：即便下面显式 start_kill 失败，drop 时也会带走子进程。
        .kill_on_drop(true);
    // D19：看门狗。超时视为本轮失败（会写 report 且不写完成标记）。
    // 关键：`cmd.status()` 超时只会丢弃 future，子进程仍然活着并继续写同一个 --base；
    // 必须 spawn 出来、显式 kill、再 wait 回收。
    let mut child = cmd
        .spawn()
        .map_err(|e| FuzzForgeError::State(format!("子命令启动失败: {e}")))?;
    // D19 + 心跳看门狗：tokio::time::timeout 只能包住"子进程正常等待"，
    // 对同步死锁/执行器卡死不可靠；用父进程轮询心跳做真正的兜底。
    let stale_after = heartbeat_stale_secs();
    let started = tokio::time::Instant::now();
    loop {
        match tokio::time::timeout(std::time::Duration::from_secs(15), child.wait()).await {
            Ok(Ok(status)) => return Ok(status.success()),
            Ok(Err(e)) => return Err(FuzzForgeError::State(format!("子命令等待失败: {e}"))),
            Err(_) => {
                if started.elapsed() >= timeout {
                    kill_child_tree(&mut child).await;
                    return Err(FuzzForgeError::State(format!(
                        "子命令超时（{}s）：已 kill 子进程及其后代，本轮判失败",
                        timeout.as_secs()
                    )));
                }
                if let Some(hb) = &heartbeat {
                    if heartbeat_stale(hb, stale_after, started) {
                        kill_child_tree(&mut child).await;
                        return Err(FuzzForgeError::State(format!(
                            "子命令心跳停更（>{}s 无更新）：判定卡死，已 kill 子进程及其后代",
                            stale_after.as_secs()
                        )));
                    }
                }
            }
        }
    }
}

fn heartbeat_stale_secs() -> std::time::Duration {
    let secs = std::env::var("FF_HEARTBEAT_STALE_SECS")
        .ok()
        .and_then(|s| s.parse::<u64>().ok())
        .filter(|n| *n > 0)
        .unwrap_or(300);
    std::time::Duration::from_secs(secs)
}

/// 心跳文件是否停更。文件不存在时给启动宽限 `stale`：Manager 首次派活前本来就没有心跳。
fn heartbeat_stale(
    path: &Path,
    stale: std::time::Duration,
    started: tokio::time::Instant,
) -> bool {
    match std::fs::metadata(path).and_then(|m| m.modified()) {
        Ok(t) => t.elapsed().map(|e| e > stale).unwrap_or(true),
        Err(_) => started.elapsed() > stale,
    }
}

async fn kill_child_tree(child: &mut tokio::process::Child) {
    if let Some(pid) = child.id() {
        let kids = descendants_of(pid);
        for p in &kids {
            let _ = std::process::Command::new("kill")
                .args(["-9", &p.to_string()])
                .status();
        }
        if !kids.is_empty() {
            tracing::warn!(pid, descendants = kids.len(), "看门狗：已 kill 后代进程");
        }
    }
    let _ = child.start_kill();
    let _ = child.wait().await;
}

/// 进程树里所有后代（按 /proc 的 PPid 链）。
///
/// 只看直接子进程不够：fuzz 进程被 ff-exec 放进独立进程组，父进程被 kill 后
/// 它们会变成孤儿继续写同一个 --base。Linux 上用 /proc 机械遍历。
#[cfg(target_os = "linux")]
fn descendants_of(root: u32) -> Vec<u32> {
    use std::collections::{HashMap, HashSet};
    let mut parent: HashMap<u32, u32> = HashMap::new();
    if let Ok(it) = std::fs::read_dir("/proc") {
        for e in it.flatten() {
            let Ok(pid) = e.file_name().to_string_lossy().parse::<u32>() else {
                continue;
            };
            let status = std::fs::read_to_string(e.path().join("status")).unwrap_or_default();
            let ppid = status
                .lines()
                .find(|l| l.starts_with("PPid:"))
                .and_then(|l| l.split_whitespace().nth(1))
                .and_then(|s| s.parse::<u32>().ok());
            if let Some(ppid) = ppid {
                parent.insert(pid, ppid);
            }
        }
    }
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    let mut stack = vec![root];
    while let Some(p) = stack.pop() {
        for (&pid, &ppid) in &parent {
            if ppid == p && pid != root && seen.insert(pid) {
                out.push(pid);
                stack.push(pid);
            }
        }
    }
    out
}

#[cfg(not(target_os = "linux"))]
fn descendants_of(_root: u32) -> Vec<u32> {
    Vec::new()
}

fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::Digest;
    let mut h = sha2::Sha256::new();
    h.update(bytes);
    let mut s = String::with_capacity(64);
    for b in h.finalize() {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

/// 证据用：当前二进制是哪个、什么时候构建的、仓库 HEAD 是什么。
/// 验收时要能回答"这份产物是哪个 commit 的二进制跑出来的"。
fn provenance_fields() -> serde_json::Value {
    let exe = std::env::current_exe().ok();
    let (binary, sha, built) = match &exe {
        Some(p) => (
            p.display().to_string(),
            std::fs::read(p).map(|b| sha256_hex(&b)).unwrap_or_default(),
            std::fs::metadata(p)
                .and_then(|m| m.modified())
                .ok()
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map(|d| d.as_secs())
                .unwrap_or(0),
        ),
        None => (String::new(), String::new(), 0),
    };
    let git_head = std::process::Command::new("git")
        .args(["rev-parse", "HEAD"])
        .current_dir(std::env::current_dir().unwrap_or_default())
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_default();
    serde_json::json!({
        "binary": binary,
        "binary_sha256": sha,
        "binary_mtime": built,
        "git_head": git_head,
    })
}

/// 已完成轮次里最晚的完成时间（从 marker 里读，不靠内存状态）。
fn round_dirs(base: &Path) -> Vec<u32> {
    let mut ns: Vec<u32> = std::fs::read_dir(base)
        .map(|it| {
            it.flatten()
                .filter_map(|e| {
                    let n = e.file_name().to_string_lossy().to_string();
                    n.strip_prefix('r').and_then(|x| x.parse::<u32>().ok())
                })
                .collect()
        })
        .unwrap_or_default();
    ns.sort_unstable();
    ns
}

fn last_marker_time(base: &Path) -> Option<String> {
    round_dirs(base)
        .into_iter()
        .filter_map(|n| {
            std::fs::read_to_string(base.join(format!("r{n}/campaign_round_complete.json")))
                .ok()
                .and_then(|t| serde_json::from_str::<serde_json::Value>(&t).ok())
                .and_then(|v| {
                    v.get("completed_at")
                        .and_then(|x| x.as_str())
                        .map(|s| s.to_string())
                })
        })
        .max()
}

/// `<base>/manifest.json`：每轮结束后重写一次，记录**已完成轮次**。
/// 只写一次的话，"跑到 r2 崩了"和"根本没开始"在盘上分不出来。
/// 启动时不能把已完成轮次重置成 0 —— 续跑会把历史抹掉。
fn write_manifest(args: &CampaignArgs, completed: u32) {
    let last = last_marker_time(&args.base);
    let mut manifest = serde_json::json!({
        "crate": args.crate_name,
        "src": args.src.display().to_string(),
        "planned_rounds": args.planned_rounds(),
        "rounds_total": round_dirs(&args.base).len(),
        "rounds_completed": completed,
        "k": args.k,
        "fuzz_secs": args.fuzz_secs,
        "max_round_tokens": args.max_round_tokens,
        "total_budget": args.total_budget,
        "updated_at": chrono_now(),
        "last_round_completed_at": last,
    });
    if let Some(obj) = manifest.as_object_mut() {
        if let Some(prov) = provenance_fields().as_object() {
            for (k, v) in prov {
                obj.insert(k.clone(), v.clone());
            }
        }
    }
    let path = args.base.join("manifest.json");
    let _ = std::fs::write(
        &path,
        serde_json::to_vec_pretty(&manifest).unwrap_or_default(),
    );
}

/// 机器可读判定：有 verdict 文件就**只**认它（缺失字段/坏 JSON = false）；
/// 只有 verdict 文件不存在（旧运行）才退回 round_report.md 的显式 marker_eligible=true。
fn round_marker_eligible(out: &Path) -> bool {
    let vpath = out.join("round_verdict.json");
    if vpath.is_file() {
        return std::fs::read_to_string(&vpath)
            .ok()
            .and_then(|t| serde_json::from_str::<serde_json::Value>(&t).ok())
            .and_then(|v| v.get("marker_eligible").and_then(|x| x.as_bool()))
            .unwrap_or(false);
    }
    let rr = std::fs::read_to_string(out.join("round_report.md")).unwrap_or_default();
    rr.contains("marker_eligible=true") && !rr.contains("round_status=failed")
}

/// 只数 status=complete 的标记；degraded 不算完成轮次。
fn completed_rounds(base: &Path) -> u32 {
    round_dirs(base)
        .into_iter()
        .filter(|n| {
            let marker = base
                .join(format!("r{n}"))
                .join("campaign_round_complete.json");
            std::fs::read_to_string(marker)
                .ok()
                .and_then(|t| serde_json::from_str::<serde_json::Value>(&t).ok())
                .and_then(|v| {
                    v.get("status")
                        .and_then(|s| s.as_str())
                        .map(|s| s == "complete")
                })
                .unwrap_or(false)
        })
        .count() as u32
}

pub async fn run(args: CampaignArgs) -> Result<(), FuzzForgeError> {
    std::fs::create_dir_all(&args.base).map_err(|e| FuzzForgeError::io(&args.base, e))?;
    let already = completed_rounds(&args.base);
    write_manifest(&args, already);
    // P1-2：工作副本。所有 fuzz 写入（fuzz/、fuzz_targets/、target/）都落在 <base>/src，
    // 用户给的 --src 全程只读；同一 crate 并发跑多个 campaign 也不会互踩 [[bin]]。
    let work_src = args.base.join("src");
    let src_sha = args
        .commit
        .clone()
        .unwrap_or_else(|| source_tree_sha(&args.src));
    let stamp = work_src.join(".ff_src_sha");
    let stale_worktree = work_src.join("Cargo.toml").is_file()
        && std::fs::read_to_string(&stamp)
            .map(|s| s.trim() != src_sha)
            .unwrap_or(true);
    if stale_worktree {
        println!("[campaign] 工作副本与 --src 不一致，重建");
        let _ = std::fs::remove_dir_all(&work_src);
    }
    if !work_src.join("Cargo.toml").is_file() {
        copy_tree(&args.src, &work_src)?;
        println!("[campaign] 工作副本：{}（源树只读）", work_src.display());
        let _ = std::fs::write(&stamp, format!("{src_sha}\n"));
    }
    // G4：干净 crate 没有 fuzz bundle——自动 bootstrap（此前要人手工 cargo fuzz init，
    // 且报错文案指向永远不会被派出的 BuilderAgent）。
    if !work_src.join("fuzz/Cargo.toml").is_file() {
        let out = tokio::process::Command::new("cargo")
            .arg("+nightly")
            .arg("fuzz")
            .arg("init")
            .current_dir(&work_src)
            .output()
            .await
            .map_err(|e| FuzzForgeError::State(format!("cargo fuzz init 启动失败: {e}")))?;
        if !out.status.success() {
            return Err(FuzzForgeError::State(format!(
                "cargo fuzz init 失败：{}",
                String::from_utf8_lossy(&out.stderr)
                    .lines()
                    .rev()
                    .take(3)
                    .collect::<Vec<_>>()
                    .join(" | ")
            )));
        }
        println!("[campaign] 已 bootstrap fuzz bundle（工作副本内）");
    }
    // D1：尽力生成 rustdoc JSON（真实签名），失败不影响主流程（回退行扫描）。
    let rustdoc_json = work_src.join("target/doc.json");
    if !rustdoc_json.is_file() {
        let out = tokio::process::Command::new("cargo")
            .arg("+nightly")
            .arg("rustdoc")
            .arg("--lib")
            .arg("--")
            .arg("-Z")
            .arg("unstable-options")
            .arg("--output-format")
            .arg("json")
            .current_dir(&work_src)
            .output()
            .await;
        if let Ok(o) = out {
            if o.status.success() {
                // rustdoc 输出在 target/doc/<crate>.json
                if let Ok(it) = std::fs::read_dir(work_src.join("target/doc")) {
                    for e in it.flatten() {
                        let p = e.path();
                        if p.extension().map(|x| x == "json").unwrap_or(false) {
                            let _ = std::fs::copy(&p, &rustdoc_json);
                            break;
                        }
                    }
                }
            }
        }
    }
    let mut frozen_denominator: Option<PathBuf> = None;

    let started = std::time::Instant::now();
    // 断点续跑时 streak 必须从已完成轮次恢复，否则重启即清零（实测 4 连 degraded 才停）。
    let (mut degraded_streak, mut unmeasured_streak) = initial_streaks(&args.base);
    for n in 1..=u32::MAX {
        if let Some(total) = args.total_secs {
            if n > 1 && started.elapsed().as_secs() >= total {
                break;
            }
        }
        let out = args.base.join(format!("r{n}"));
        // D4：只有**完整成功**的轮次才写 campaign_round_complete.json；
        // 续跑只认这个标记，不再只看 round_report.md（后者在 0 measured 时也会被写）。
        let marker = out.join("campaign_round_complete.json");

        let current_sha = args
            .commit
            .clone()
            .unwrap_or_else(|| source_tree_sha(&args.src));
        let marker_sha = std::fs::read_to_string(&marker)
            .ok()
            .and_then(|t| serde_json::from_str::<serde_json::Value>(&t).ok())
            .and_then(|v| {
                v.get("target_commit")
                    .and_then(|x| x.as_str())
                    .map(|x| x.to_string())
            });
        // 续跑判定：sha 一致才跳过；不一致（或标记损坏）才删标记重跑。
        // 这两件事必须互斥——上一版把两段叠在一起，出现了"先打印跳过、再删标记"。
        if marker.is_file() {
            let marker_status = std::fs::read_to_string(&marker)
                .ok()
                .and_then(|t| serde_json::from_str::<serde_json::Value>(&t).ok())
                .and_then(|v| {
                    v.get("status")
                        .and_then(|s| s.as_str())
                        .map(|s| s.to_string())
                });
            let marker_continued = std::fs::read_to_string(&marker)
                .ok()
                .and_then(|t| serde_json::from_str::<serde_json::Value>(&t).ok())
                .and_then(|v| v.get("continued").and_then(|x| x.as_bool()))
                .unwrap_or(false);
            let reusable = marker_status.as_deref() == Some("complete")
                || (marker_status.as_deref() == Some("degraded") && marker_continued);
            if marker_sha.as_deref() == Some(current_sha.as_str()) && reusable {
                println!("[campaign] R{n} 已完成且源树未变（sha 一致），跳过");
                if frozen_denominator.is_none() {
                    let d = out.join("coverage/denominator.json");
                    if d.is_file() {
                        frozen_denominator = Some(d);
                    }
                }
                continue;
            }
            if marker_status.as_deref() != Some("complete") {
                println!(
                    "[campaign] R{n} 标记不是 complete（{}）：重跑该轮",
                    marker_status.unwrap_or_else(|| "missing".to_string())
                );
            } else {
                println!("[campaign] R{n} 标记存在但源树 sha 已变（或标记损坏）：重跑该轮");
            }
            let _ = std::fs::remove_file(&marker);
        }
        // 失败轮根本没有 marker：归档必须覆盖所有“未 complete 的轮”。
        // complete 轮已在上面的 continue 跳过；否则旧 harnesses/ 会被当成本轮产物。
        if let Some(archived) = archive_attempt(&args.base, n, &out) {
            println!("[campaign] R{n} 上一 attempt 已移到 {}", archived.display());
        } else if out.exists() {
            // 归档失败仍继续 = 旧 harness 冒充本轮产物；宁可停下。
            return Err(FuzzForgeError::State(format!(
                "R{n} 归档上一 attempt 失败且目录仍存在：拒绝在脏目录继续"
            )));
        }
        std::fs::create_dir_all(&out).map_err(|e| FuzzForgeError::io(&out, e))?;

        std::fs::create_dir_all(out.join("inputs/prev_guidance"))
            .map_err(|e| FuzzForgeError::io(&out, e))?;
        forward_guidance(&args.base, n, &out)?;

        println!(
            "[campaign] ==== R{n}/{} start ====",
            args.planned_rounds()
                .map(|x| x.to_string())
                .unwrap_or_else(|| "∞".into())
        );
        // 进化：把上一轮选出的精英源码路径传给 agent-round（slot 0 原样保留）
        let elite_file = args.base.join("elite.json");
        let mut elite_env: Vec<(&str, String)> = Vec::new();
        if let Ok(text) = std::fs::read_to_string(&elite_file) {
            if let Ok(v) = serde_json::from_str::<serde_json::Value>(&text) {
                if let Some(p) = v.get("source_path").and_then(|x| x.as_str()) {
                    if std::path::Path::new(p).is_file() {
                        elite_env.push(("FF_ELITE_HARNESS", p.to_string()));
                    }
                }
            }
        }
        let rustdoc_env: Vec<(&str, String)> = if rustdoc_json.is_file() {
            vec![("FF_RUSTDOC_JSON", rustdoc_json.display().to_string())]
        } else {
            vec![]
        };
        let frozen_env: Vec<(&str, String)> = frozen_denominator
            .iter()
            .map(|d| ("FF_FROZEN_DENOMINATOR", d.display().to_string()))
            .collect();
        let round_deadline = round_timeout(&args);
        let ok = match run_ff_env(
            &[
                "agent-round".to_string(),
                "--crate".to_string(),
                args.crate_name.clone(),
                "--src".to_string(),
                work_src.display().to_string(),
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
            ],
            &[frozen_env, elite_env.clone(), rustdoc_env.clone()].concat(),
            round_deadline,
            Some(out.join("state/heartbeat.json")),
        )
        .await
        {
            Ok(v) => v,
            Err(e) => {
                // 看门狗/启动失败也要落 report（缺测记 null），并且留下机器可读的 verdict。
                let _ = write_report(&args);
                let verdict = serde_json::json!({
                    "status": "timeout",
                    "reason": format!("agent-round 超时或被看门狗终止：{e}"),
                    "stage": "Timeout",
                    "marker_eligible": false,
                });
                let _ = ff_store::atomic_write_json(&out.join("round_verdict.json"), &verdict);
                return Err(e);
            }
        };
        if !ok {
            let _ = write_report(&args);
            return Err(FuzzForgeError::State(format!(
                "R{n} 的 agent-round 失败；已写 report.md（缺测记 null）；已完成的轮次保留，可重跑本命令续跑"
            )));
        }
        // 失败轮（round_status=failed 或 marker_eligible=false）不许写完成标记：
        // 否则续跑会把它当成功跳过，永远没有修复机会。
        let rr = std::fs::read_to_string(out.join("round_report.md")).unwrap_or_default();
        if !round_marker_eligible(&out) {
            let _ = write_report(&args);
            return Err(FuzzForgeError::State(format!(
                "R{n} 的 round_status/marker_eligible 判定为失败（见 round_verdict.json）：已写 report.md，不写完成标记，重跑即重试本轮"
            )));
        }

        // 每轮必跑覆盖（幂等）；第 2 轮起复用冻结分母
        let mut cov = vec![
            "coverage".to_string(),
            "--src".to_string(),
            work_src.display().to_string(),
            "--out".to_string(),
            out.display().to_string(),
        ];
        if let Some(den) = &frozen_denominator {
            cov.push("--denominator".to_string());
            cov.push(den.display().to_string());
        }
        // coverage 是“下一轮指导”，不是本轮 finding 的前置；失败/全槽崩溃时降级继续，
        // 否则真实的 confirmed 会被 coverage 单点故障挡在 marker 之外（验收 P1-1）。
        let cov_ok = run_ff(&cov, coverage_timeout()).await.unwrap_or(false);
        if !cov_ok {
            tracing::warn!(
                round = n,
                "ff coverage 失败/无可用槽位：本轮继续做 findings，覆盖记 null"
            );
        }
        if frozen_denominator.is_none() {
            let d = out.join("coverage/denominator.json");
            if d.is_file() {
                frozen_denominator = Some(d);
            }
        }

        // 每轮落账本
        // P0：provenance 必须是**机械可得**的。tarball crate 没有 git，
        // 所以用源码树内容 sha256 当主来源（git HEAD 只作可选补充）。
        let target_commit = args
            .commit
            .clone()
            .unwrap_or_else(|| source_tree_sha(&args.src)); // 用原始源树，不受副本影响
        if !run_ff(
            &[
                "findings".to_string(),
                "--out".to_string(),
                out.display().to_string(),
                "--src".to_string(),
                work_src.display().to_string(),
                "--crate".to_string(),
                args.crate_name.clone(),
                "--crate-version".to_string(),
                args.crate_version
                    .clone()
                    .unwrap_or_else(|| crate_version_of(&args.src)),
                "--commit".to_string(),
                target_commit.clone(),
            ],
            round_deadline,
        )
        .await?
        {
            let _ = write_report(&args);
            return Err(FuzzForgeError::State(format!(
                "R{n} 的 ff findings 失败；已写 report.md；不写完成标记"
            )));
        }

        // 进化选择：读 attribution 与各 harness 的固定分母覆盖，选出本轮最优。
        select_elite(&args, n)?;

        // D18：跨轮总预算。用尽即显式停止（写 report，返回错误码，不静默继续）。
        let used = sum_round_tokens(&args.base);
        if let Some(budget) = args.total_budget {
            if used >= budget {
                let _ = write_report(&args);
                return Err(FuzzForgeError::State(format!(
                    "总预算用尽（已用 {used} / 上限 {budget}）：停在 R{n}，report.md 已写"
                )));
            }
        }

        // 全部成功才写完成标记
        // 标记状态只认 verdict（机器可读）；没有 verdict 的旧运行才退回 round_report。
        let verdict_status = std::fs::read_to_string(out.join("round_verdict.json"))
            .ok()
            .and_then(|t| serde_json::from_str::<serde_json::Value>(&t).ok())
            .and_then(|v| {
                v.get("status")
                    .and_then(|s| s.as_str())
                    .map(|s| s.to_string())
            });
        let marker_status = verdict_status.unwrap_or_else(|| {
            if rr.contains("round_status=degraded") {
                "degraded".to_string()
            } else {
                "complete".to_string()
            }
        });
        // 专家 B：单轮 0 产出不再直接终止链；带方向池继续，最多连续 2 轮 degraded。
        let verdict_reason = std::fs::read_to_string(out.join("round_verdict.json"))
            .ok()
            .and_then(|t| serde_json::from_str::<serde_json::Value>(&t).ok())
            .and_then(|v| v.get("reason").and_then(|x| x.as_str()).map(|s| s.to_string()))
            .unwrap_or_default();
        let kind = classify_degraded(&verdict_reason);
        // 未判定（guidance 不可测）不是“没进展”，不计入停链 streak。
        let unmeasured_next = if marker_status == "degraded" && kind == DegradedKind::Unmeasured {
            unmeasured_streak + 1
        } else {
            unmeasured_streak
        };
        let can_continue = marker_status == "degraded"
            && match kind {
                DegradedKind::NoProgress => degraded_streak < 2,
                DegradedKind::Unmeasured => unmeasured_next < 3,
                DegradedKind::Other => false,
            };
        let marker_body = serde_json::json!({
            "round": n,
            "status": marker_status,
            "continued": can_continue,
            "reason": verdict_reason,
            "degraded_streak": degraded_streak,
            "unmeasured_streak": unmeasured_next,
            "denominator": frozen_denominator.as_ref().map(|p| p.display().to_string()),
            "target_commit": target_commit,
            "completed_at": chrono_now(),
        });
        std::fs::write(
            &marker,
            serde_json::to_vec_pretty(&marker_body).unwrap_or_default(),
        )
        .map_err(|e| FuzzForgeError::io(&marker, e))?;
        write_manifest(&args, completed_rounds(&args.base));
        if marker_status != "complete" {
            if can_continue {
                match kind {
                    DegradedKind::NoProgress => {
                        degraded_streak += 1;
                        unmeasured_streak = 0;
                    }
                    DegradedKind::Unmeasured => unmeasured_streak = unmeasured_next,
                    DegradedKind::Other => {}
                }
                println!(
                    "[campaign] R{n} degraded（{verdict_reason}）：按方向池继续下一轮（连续 degraded={degraded_streak}/2，unmeasured={unmeasured_streak}/3）"
                );
                continue;
            }
            let _ = write_report(&args);
            if kind == DegradedKind::Unmeasured && unmeasured_next >= 3 {
                return Err(FuzzForgeError::State(format!(
                    "R{n} 连续 {unmeasured_next} 轮 guidance 增量不可测：判定为度量管线故障（不是没有进展）；检查各轮 inputs/prev_guidance 与 harness_*_guidance.md 的 branches=+N 回填，修好后再续跑"
                )));
            }
            return Err(FuzzForgeError::State(format!(
                "R{n} 状态为 {marker_status}（{verdict_reason}），停止进化链；重跑本命令会归档并重做该轮"
            )));
        }
        degraded_streak = 0;
        unmeasured_streak = 0;

        println!(
            "[campaign] ==== R{n}/{} end ====",
            args.planned_rounds()
                .map(|x| x.to_string())
                .unwrap_or_else(|| "∞".into())
        );
    }

    write_report(&args)
}

fn write_report(args: &CampaignArgs) -> Result<(), FuzzForgeError> {
    let mut rows = Vec::new();
    let mut total_tokens: u64 = 0;
    let mut total_budget_used: u64 = 0;
    let mut budget_missing: u64 = 0;
    let mut total_measured: u64 = 0;
    let mut total_llm_error: u64 = 0;
    let mut bootstrap_total: u64 = 0;
    let mut elite_skipped: Vec<u32> = Vec::new();
    let mut all_have_denominator = true;
    let mut missing_rounds: u64 = 0;
    let mut empty_total: u64 = 0;
    for n in round_dirs(&args.base) {
        let out = args.base.join(format!("r{n}"));
        let text = std::fs::read_to_string(out.join("round_report.md")).unwrap_or_default();
        // 优先读机器可读 JSON；markdown 只作人读副本。旧轮没有 JSON 才退回文本。
        let rr_json: Option<serde_json::Value> = std::fs::read_to_string(
            out.join("round_report.json"),
        )
        .ok()
        .and_then(|t| serde_json::from_str(&t).ok());
        // 缺测写 null（不写 0）——"没测到"和"测到 0"必须是两个数
        let get = |key: &str| -> String {
            if let Some(v) = rr_json.as_ref().and_then(|j| j.get(key)) {
                return match v {
                    serde_json::Value::String(s) => s.clone(),
                    serde_json::Value::Number(n) => n.to_string(),
                    serde_json::Value::Bool(b) => b.to_string(),
                    _ => "null".to_string(),
                };
            }
            text.split(&format!("
{key}="))
                .nth(1)
                .or_else(|| text.split(&format!("{key}=")).nth(1))
                .and_then(|s| s.split_whitespace().next())
                .map(|s| s.to_string())
                .unwrap_or_else(|| "null".to_string())
        };
        // 专家 R6：triage 三态由产物判定——none / untriaged / done(N)。
        let triage = triage_cell(&out);
        let denom = std::fs::read_to_string(out.join("coverage/denominator.json"))
            .ok()
            .and_then(|t| serde_json::from_str::<serde_json::Value>(&t).ok())
            .and_then(|v| {
                v.get("branches")
                    .and_then(|b| b.as_array())
                    .map(|a| a.len())
            })
            .map(|n| n.to_string())
            .unwrap_or_else(|| "—".to_string());
        let findings = std::fs::read_to_string(out.join("findings.md"))
            .ok()
            .and_then(|t| t.lines().next().map(|l| l.to_string()))
            .unwrap_or_else(|| "—".to_string());
        if let Ok(t) = std::fs::read_to_string(out.join("empty_slots.json")) {
            if let Ok(v) = serde_json::from_str::<serde_json::Value>(&t) {
                if let Some(a) = v.get("empty_slots").and_then(|x| x.as_array()) {
                    empty_total += a.len() as u64;
                }
            }
        }
        let budget_cell = get("tokens_budget_used");
        if let Ok(v) = budget_cell.parse::<u64>() {
            total_budget_used += v;
        } else {
            budget_missing += 1;
        }
        // 专家 R6：合计必须用**归属**口径；`tokens` 是预算列，混用会把总成本算错。
        let attributed_now = {
            let v = get("tokens_attributed");
            if v == "null" {
                get("tokens")
            } else {
                v
            }
        };
        if let Ok(v) = attributed_now.parse::<u64>() {
            total_tokens += v;
        } else {
            missing_rounds += 1;
        }
        total_measured += get("measured").parse::<u64>().unwrap_or(0);
        total_llm_error += get("llm_error").parse::<u64>().unwrap_or(0);
        if out.join("elite_skipped.json").is_file() {
            elite_skipped.push(n);
        }
        bootstrap_total += text
            .lines()
            .filter(|l| l.starts_with("variant_check:") && l.contains("=bootstrap"))
            .count() as u64;
        if denom == "null" || denom == "—" {
            all_have_denominator = false;
        }
        // 覆盖列取**本轮最好**的 fuzzer，而不是 readdir 的第一个：
        // 上一版按目录顺序取第一个，evolve-verify r1 因此显示 0/32（真实最好 9/32）。
        let mut best_cov: Option<(u64, String)> = None;
        if let Ok(it) = std::fs::read_dir(out.join("fuzzers")) {
            for e in it.flatten() {
                let cr = e.path().join("coverage/coverage_report.md");
                let Ok(ct) = std::fs::read_to_string(&cr) else {
                    continue;
                };
                let Some(l) = ct.lines().find(|l| l.contains("固定分母")) else {
                    continue;
                };
                let Some(n) = l.split("固定分母").nth(1).and_then(|rest| {
                    rest.chars()
                        .skip_while(|c| !c.is_ascii_digit())
                        .take_while(|c| c.is_ascii_digit())
                        .collect::<String>()
                        .parse::<u64>()
                        .ok()
                }) else {
                    continue;
                };
                if best_cov.as_ref().map(|(b, _)| n > *b).unwrap_or(true) {
                    best_cov = Some((n, l.trim().to_string()));
                }
            }
        }
        let cov_line = best_cov
            .map(|(_, l)| l)
            .unwrap_or_else(|| "null".to_string());
        let union_cell = match union_coverage(&out) {
            Some((inside, total, raw)) => format!(
                "{inside}/{total}（raw={raw}，分母外{}）",
                raw.saturating_sub(inside)
            ),
            None => "null".to_string(),
        };
        let attributed_cell = attributed_now;
        rows.push((
            n,
            get("round_status"),
            get("measured"),
            get("measured_variants"),
            attributed_cell,
            budget_cell,
            get("llm_error"),
            denom,
            union_cell,
            cov_line,
            triage,
            findings,
        ));
    }

    let mut md = format!(
        "# campaign 报告\n\n- crate: `{}`\n- 源码: `{}`\n- 轮数: {}\n- K: {}，每轮 fuzz {}s，单轮预算 {} tokens\n- 分母: {}（第 1 轮确定，后续复用）\n- 分母口径：**参与并集的 harness 链接进二进制的分支并集**，不是 crate 全量分支；冻结后跨轮/跨 harness 比较才成立。\n\n",
        args.crate_name,
        args.src.display(),
        format!(
            "{}（complete {}）",
            round_dirs(&args.base).len(),
            std::fs::read_to_string(args.base.join("manifest.json"))
                .ok()
                .and_then(|t| serde_json::from_str::<serde_json::Value>(&t).ok())
                .and_then(|v| v.get("rounds_completed").and_then(|x| x.as_u64()))
                .unwrap_or(0)
        ),
        args.k,
        args.fuzz_secs,
        args.max_round_tokens,
        if all_have_denominator {
            "crate 级冻结"
        } else {
            "未冻结（有轮次缺分母，不可跨轮比较）"
        }
    );
    md.push_str("| 轮 | 状态 | measured | 有效变体 | tokens(归属) | tokens(预算) | llm_error | 分母 | 覆盖(并集/分母) | 覆盖(最好单路) | triage | findings |\n|---|---|---|---|---|---|---|---|---|---|---|---|\n");
    for (n, st, m, v, t, b, e, d, u, c, tr, f) in &rows {
        md.push_str(&format!(
            "| r{n} | {st} | {m} | {v} | {t} | {b} | {e} | {d} | {u} | {c} | {tr} | {f} |\n"
        ));
    }
    md.push_str("\n> `覆盖(并集/分母)` 括号里的“分母外N”是已覆盖但不在冻结分母中的分支（后续轮新链接进来的代码）；它不计入分子，避免把不可比的分支算成进展。\n");

    if empty_total > 0 {
        md.push_str(&format!(
            "\n**空转槽**：{empty_total} 个 measured 槽固定分母命中 0，不计入有效 K（见各轮 `empty_slots.json`）。\n"
        ));
    }
    if !elite_skipped.is_empty() {
        md.push_str(&format!(
            "\n**精英未更新**：轮次 {elite_skipped:?} 没有可选的 measured 个体（见 elite_skipped.json），进化链会使用上一任精英继续。\n"
        ));
    }
    if bootstrap_total > 0 {
        md.push_str(&format!(
            "\n**首轮 bootstrap**：{bootstrap_total} 个变体没有可测 target（首轮尚无覆盖可指导），状态记 `bootstrap`，不冒充分支增量。\n"
        ));
    }
    if std::env::var("FF_ALLOW_ZERO_GAIN").map(|v| v == "1").unwrap_or(false) {
        md.push_str("\n**零增益放行**：本轮链以 `FF_ALLOW_ZERO_GAIN=1` 运行；零增量轮不会被判 degraded，但 round_report 仍记录 `+0` 消费。\n");
    }
    if let Some((inside, total, rounds, raw)) = cumulative_union(&args.base) {
        md.push_str(&format!(
            "\n**累计并集**：{inside}/{total}（跨 {rounds} 轮，raw={raw}）。逐轮并集是趋势，累计并集是总量，二者不是同一指标。\n"
        ));
    }
    let tokens_cell = if missing_rounds > 0 {
        format!("null（{missing_rounds} 轮缺测，未计入）")
    } else {
        total_tokens.to_string()
    };
    let budget_cell_total = if budget_missing > 0 {
        format!("{total_budget_used}（{budget_missing} 轮缺预算字段）")
    } else {
        total_budget_used.to_string()
    };
    md.push_str(&format!(
        "\n**合计**：measured={total_measured}，tokens(归属)={tokens_cell}，tokens(预算)={budget_cell_total}，llm_error={total_llm_error}，缺测轮次={missing_rounds}\n"
    ));
    md.push_str(&format!(
        "\n- 源树身份：`{}`\n- crate 版本：`{}`\n",
        args.commit
            .clone()
            .unwrap_or_else(|| source_tree_sha(&args.src)),
        args.crate_version
            .clone()
            .unwrap_or_else(|| crate_version_of(&args.src))
    ));
    let (distinct, slots) = distinct_programs(&args.base);
    md.push_str(&format!(
        "\n- 程序数：{distinct} 个不同二进制 / {slots} 个槽位（同二进制重复槽位已合并；覆盖并集仍按槽位计）\n"
    ));
    let (attempt_tokens, attempt_n) = attempts_tokens(&args.base);
    if attempt_n > 0 {
        let grand = if missing_rounds > 0 {
            format!("null（{missing_rounds} 轮缺测，不能给出完整合计）")
        } else {
            (total_tokens + attempt_tokens).to_string()
        };
        md.push_str(&format!(
            "\n- 归档 attempts：{attempt_n} 次失败/重跑，tokens(归属)={attempt_tokens}；总成本（含 attempts）={grand}\n"
        ));
    }
    if let Some(b) = args.total_budget {
        md.push_str(&format!(
            "\n- 总预算：{} tokens（已用 {}）\n",
            b,
            sum_round_tokens(&args.base)
        ));
    }
    md.push_str("\n> 断点续跑：再次运行同一命令时，只有写了 `campaign_round_complete.json` 的轮次会被跳过（该标记在 agent-round + coverage + findings 全部成功后写入）。\n");
    let path: PathBuf = args.base.join("report.md");
    std::fs::write(&path, md.as_bytes()).map_err(|e| FuzzForgeError::io(&path, e))?;
    println!("[campaign] 报告：{}", path.display());
    println!("{md}");
    // 收尾：把全部轮次的 findings 归成人工核验清单（失败不影响 campaign 结果）。
    if let Err(e) = crate::review_cmd::run(crate::review_cmd::ReviewArgs {
        base: args.base.clone(),
    }) {
        tracing::warn!(error = %e, "review 生成失败（不影响 campaign 结果）");
    }
    Ok(())
}

/// 选择本轮最优个体：覆盖分支数优先，其次 execs；崩溃/未测的不能当选。
/// 写 elite.json（下一轮作为 slot 0 输入）与 lineage.jsonl（可归因）。
fn select_elite(args: &CampaignArgs, round: u32) -> Result<(), FuzzForgeError> {
    let out = args.base.join(format!("r{round}"));
    let attr = std::fs::read_to_string(out.join("attribution.md")).unwrap_or_default();
    let denom_path = out.join("coverage/denominator.json");
    let old = read_elite_json(&args.base);
    let old_hits: std::collections::BTreeSet<String> = old
        .as_ref()
        .and_then(|v| v.get("hit_set"))
        .and_then(|v| v.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|x| x.as_str().map(|s| s.to_string()))
                .collect()
        })
        .unwrap_or_default();
    let old_covered = if !old_hits.is_empty() {
        // Phase 1：ratchet 与 selection 用同一口径——denominator 的 branch-site 集合大小。
        old_hits.len() as u64
    } else {
        old.as_ref()
            .and_then(|v| v.get("covered_branches"))
            .and_then(|v| v.as_u64())
            .unwrap_or(0)
    };

    struct Cand {
        id: String,
        covered: u64,
        novelty: u64,
        execs: u64,
        hits: std::collections::BTreeSet<String>,
    }
    let mut best: Option<Cand> = None;
    let mut empty_slots: Vec<String> = Vec::new();
    for line in attr.lines() {
        let cells: Vec<&str> = line.split('|').map(|c| c.trim()).collect();
        if cells.len() < 6 || !cells[1].chars().all(|c| c.is_ascii_digit()) {
            continue;
        }
        if cells[2] != "Measured" {
            continue;
        }
        let id = cells[1].to_string();
        let execs: u64 = cells[3].replace(',', "").trim().parse().unwrap_or(0);
        let cov_dir = out.join(format!("fuzzers/fuzzer_{id}/coverage"));
        let hits =
            hit_set_from_structured(&denom_path, &cov_dir.join("profile.json")).unwrap_or_default();
        let covered = if hits.is_empty() {
            covered_from_text(&cov_dir.join("coverage_report.md")).unwrap_or(0)
        } else {
            hits.len() as u64
        };
        let novelty_absolute = old_hits.is_empty();
        let novelty = if novelty_absolute {
            covered
        } else {
            hits.difference(&old_hits).count() as u64
        };
        // 空转槽：固定分母命中 0 的“成功”槽不参与精英选择（不是有效 K）。
        if covered == 0 {
            tracing::warn!(harness = %id, "empty_slot：固定分母命中 0，移出精英候选");
            empty_slots.push(id.clone());
            continue;
        }
        let replace = match &best {
            None => true,
            // F3：先比新命中（novelty），再比总命中（covered）；execs 不再参与排序。
            Some(b) => (novelty, covered) > (b.novelty, b.covered),
        };
        if replace {
            best = Some(Cand {
                id,
                covered,
                novelty,
                execs,
                hits,
            });
        }
    }
    let _ = std::fs::write(
        out.join("empty_slots.json"),
        serde_json::to_vec_pretty(&serde_json::json!({
            "round": round,
            "empty_slots": empty_slots,
        }))
        .unwrap_or_default(),
    );
    let Some(cand) = best else {
        let _ = std::fs::write(
            out.join("elite_skipped.json"),
            serde_json::to_vec_pretty(&serde_json::json!({
                "round": round,
                "reason": "no_measured_candidate",
                "empty_slots": empty_slots,
            }))
            .unwrap_or_default(),
        );
        println!(
            "[campaign] R{round}：没有可选的 measured 个体（跳过精英更新；empty_slots={}）",
            empty_slots.len()
        );
        return Ok(());
    };
    // F3b + 专家 R3：ratchet 以**总覆盖**为硬约束。
    // 只要候选的总命中低于现任，就不许换人——哪怕它对现任有 novelty
    // （实测：30 命中 novelty=10 顶掉了 42 命中的现任，冻结站点丢了 12 个）。
    if let Some(old) = &old {
        let regressed = cand.covered < old_covered;
        let flat = cand.novelty == 0 && cand.covered <= old_covered;
        if regressed || flat {
            let old_id = old
                .get("harness_id")
                .and_then(|x| x.as_str())
                .unwrap_or("?");
            let reason = if regressed {
                "coverage_regression"
            } else {
                "no_novelty"
            };
            println!(
                "[campaign] R{round} 精英保持 harness_{old_id}（覆盖 {old_covered}；本轮最好 {}，{reason}）",
                cand.covered
            );
            append_lineage(
                &args.base,
                serde_json::json!({
                    "round": round,
                    "selected_harness": old_id,
                    "kept_incumbent": true,
                    "reason": reason,
                    "coverage_regression": regressed,
                    "covered_old": old_covered,
                    "covered_new": cand.covered,
                    "covered_branches": old_covered,
                    "novelty": cand.novelty,
                    "best_candidate": cand.id,
                    "best_covered": cand.covered,
                }),
            )?;
            return Ok(());
        }
    }
    let id = &cand.id;
    let src = out.join("harnesses").join(format!("harness_{id}.rs"));
    let corpus = out.join(format!("fuzzers/fuzzer_{id}")).join("corpus");
    let lineage = std::fs::read_to_string(
        out.join(format!("fuzzers/fuzzer_{id}"))
            .join("lineage.json"),
    )
    .ok()
    .and_then(|t| serde_json::from_str::<serde_json::Value>(&t).ok())
    .and_then(|v| {
        v.get("lineage")
            .and_then(|x| x.as_str())
            .map(|x| x.to_string())
    })
    .unwrap_or_else(|| format!("r{round}#{id}"));
    let hit_vec: Vec<&String> = cand.hits.iter().collect();
    let elite = serde_json::json!({
        "round": round,
        "harness_id": id,
        "source_path": src.display().to_string(),
        "corpus_path": corpus.display().to_string(),
        "lineage": lineage,
        "covered_branches": cand.covered,
        "novelty": cand.novelty,
        "novelty_kind": if old_hits.is_empty() { "absolute" } else { "delta" },
        "execs": cand.execs,
        "hit_set": hit_vec,
    });
    let elite_file = args.base.join("elite.json");
    std::fs::write(
        &elite_file,
        serde_json::to_vec_pretty(&elite).unwrap_or_default(),
    )
    .map_err(|e| FuzzForgeError::io(&elite_file, e))?;
    append_lineage(
        &args.base,
        serde_json::json!({
            "round": round,
            "selected_harness": id,
            "kept_incumbent": false,
            "coverage_regression": false,
            "covered_old": old_covered,
            "covered_new": cand.covered,
            "covered_branches": cand.covered,
            "novelty": cand.novelty,
            "execs": cand.execs,
        }),
    )?;
    println!(
        "[campaign] R{round} 精英：harness_{id}（覆盖 {}，新增 {}，execs {}）",
        cand.covered, cand.novelty, cand.execs
    );
    Ok(())
}

/// 源码树 `Cargo.toml` 的 package.version（缺省时不再把 confirmed 卡在 unknown）。
fn crate_version_of(src: &Path) -> String {
    let Ok(text) = std::fs::read_to_string(src.join("Cargo.toml")) else {
        return "unknown".to_string();
    };
    let mut in_pkg = false;
    for line in text.lines() {
        let t = line.trim();
        if t.starts_with('[') {
            in_pkg = t == "[package]";
            continue;
        }
        if in_pkg && t.starts_with("version") {
            if let Some(v) = t.split('=').nth(1) {
                let v = v.trim().trim_matches('"').trim();
                if !v.is_empty() {
                    return v.to_string();
                }
            }
        }
    }
    "unknown".to_string()
}

/// triage 三态：没有任何崩溃 = none；有崩溃但没 triage = untriaged；否则 done(N)。
fn triage_cell(out: &Path) -> String {
    let mut triaged = 0usize;
    if let Ok(it) = std::fs::read_dir(out.join("crash_reports")) {
        for e in it.flatten() {
            let n = e.file_name().to_string_lossy().to_string();
            if n.starts_with("harness_") && n.ends_with("_triage.json") {
                triaged += 1;
            }
        }
    }
    let mut crashes = 0usize;
    if let Ok(it) = std::fs::read_dir(out.join("fuzzers")) {
        for e in it.flatten() {
            if let Ok(c) = std::fs::read_dir(e.path().join("crashes")) {
                crashes += c
                    .flatten()
                    .filter(|f| f.path().is_file())
                    .filter(|f| f.file_name().to_string_lossy().strip_prefix('.').is_none())
                    .count();
            }
        }
    }
    if crashes == 0 {
        "none".to_string()
    } else if triaged > 0 {
        format!("done({triaged}/{crashes})")
    } else {
        "untriaged".to_string()
    }
}

/// 跨轮不同程序数（按二进制 sha 去重）与槽位数。
fn distinct_programs(base: &Path) -> (usize, usize) {
    let mut shas = std::collections::BTreeSet::new();
    let mut slots = 0usize;
    for n in round_dirs(base) {
        let dir = base.join(format!("r{n}")).join("fuzzers");
        let Ok(it) = std::fs::read_dir(&dir) else {
            continue;
        };
        for e in it.flatten() {
            let name = e.file_name().to_string_lossy().to_string();
            let Some(id) = name.strip_prefix("fuzzer_") else {
                continue;
            };
            let bin = e.path().join(format!("harness_{id}"));
            let Ok(bytes) = std::fs::read(&bin) else {
                continue;
            };
            shas.insert(sha256_hex(&bytes));
            slots += 1;
        }
    }
    (shas.len(), slots)
}

/// 被归档 attempts 的真实成本（失败轮不是免费）。
fn attempts_tokens(base: &Path) -> (u64, usize) {
    let mut total = 0u64;
    let mut n = 0usize;
    let Ok(it) = std::fs::read_dir(base.join("attempts")) else {
        return (0, 0);
    };
    for e in it.flatten() {
        if !e.path().is_dir() {
            continue;
        }
        let text = std::fs::read_to_string(e.path().join("round_report.md")).unwrap_or_default();
        let v = text
            .split("tokens_attributed=")
            .nth(1)
            .and_then(|s| s.split_whitespace().next())
            .and_then(|s| s.parse::<u64>().ok());
        if let Some(v) = v {
            total += v;
            n += 1;
        }
    }
    (total, n)
}

fn read_elite_json(base: &Path) -> Option<serde_json::Value> {
    serde_json::from_str(&std::fs::read_to_string(base.join("elite.json")).ok()?).ok()
}

fn append_lineage(base: &Path, line: serde_json::Value) -> Result<(), FuzzForgeError> {
    use std::io::Write;
    let path = base.join("lineage.jsonl");
    let mut f = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)
        .map_err(|e| FuzzForgeError::io(&path, e))?;
    writeln!(f, "{}", serde_json::to_string(&line).unwrap_or_default())
        .map_err(|e| FuzzForgeError::io(&path, e))
}

fn covered_from_text(report: &Path) -> Option<u64> {
    let t = std::fs::read_to_string(report).ok()?;
    let l = t.lines().find(|l| l.contains("固定分母"))?;
    let rest = l.split("固定分母").nth(1)?;
    let digits: String = rest
        .chars()
        .skip_while(|c| !c.is_ascii_digit())
        .take_while(|c| c.is_ascii_digit())
        .collect();
    digits.parse::<u64>().ok()
}

/// 命中集合：`denominator.json` 的 branches ∩ `profile.json` 中 count>0 的分支。
fn hit_set_from_structured(
    denom_path: &Path,
    profile_path: &Path,
) -> Option<std::collections::BTreeSet<String>> {
    fn key(v: &serde_json::Value) -> Option<String> {
        if let Some(a) = v.as_array() {
            return Some(format!(
                "{}:{}:{}",
                a.first()?.as_str()?,
                a.get(1)?.as_u64()?,
                a.get(2)?.as_u64()?
            ));
        }
        Some(format!(
            "{}:{}:{}",
            v.get("file")?.as_str()?,
            v.get("line")?.as_u64()?,
            v.get("col")?.as_u64()?
        ))
    }
    let denom: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(denom_path).ok()?).ok()?;
    let keys: std::collections::BTreeSet<String> = denom
        .get("branches")?
        .as_array()?
        .iter()
        .filter_map(key)
        .collect();
    if keys.is_empty() {
        return None;
    }
    let prof: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(profile_path).ok()?).ok()?;
    let hit: std::collections::BTreeSet<String> = prof
        .get("branches")?
        .as_array()?
        .iter()
        .filter(|b| b.get("count").and_then(|c| c.as_u64()).unwrap_or(0) > 0)
        .filter_map(key)
        .collect();
    Some(keys.intersection(&hit).cloned().collect())
}

/// 结构化覆盖：冻结分母（crate 级分支并集）与本次 profile（命中分支）取交集。
///
/// `denominator.json` 里 `Denominator.branches: Vec<(String,u32,u32)>` 被 serde 序列化成
/// **数组** `[file, line, col]`；`profile.json` 里的分支是对象 `{file,line,col,count}`。
/// 两种形状都要认——上一版只按对象读，32 条分母全塌成同一个 `::0:0`，命中恒 0，
/// 精英选择退化成"只比 execs"（D5 的实际回归）。
fn covered_from_structured(denom_path: &Path, profile_path: &Path) -> Option<u64> {
    hit_set_from_structured(denom_path, profile_path).map(|s| s.len() as u64)
}

/// 所有已完成轮次的 tokens 合计（用于总预算）。
fn sum_round_tokens(base: &Path) -> u64 {
    let mut total = 0u64;
    // 归档 attempt 的 token 也是真实花费，不能从总预算里消失。
    if let Ok(entries) = std::fs::read_dir(base.join("attempts")) {
        for entry in entries.flatten() {
            total += round_report_tokens(&entry.path());
        }
    }
    if let Ok(it) = std::fs::read_dir(base) {
        for e in it.flatten() {
            total += round_report_tokens(&e.path());
        }
    }
    total
}

fn round_report_tokens(dir: &Path) -> u64 {
    // 预算闸门要用**预算口径**，不能拿归属 tokens 少报 Seed/Coverage 的漏账。
    if let Ok(text) = std::fs::read_to_string(dir.join("round_report.json")) {
        if let Ok(v) = serde_json::from_str::<serde_json::Value>(&text) {
            for key in ["tokens_budget_used", "tokens"] {
                if let Some(n) = v.get(key).and_then(|x| x.as_u64()) {
                    return n;
                }
            }
        }
    }
    let text = std::fs::read_to_string(dir.join("round_report.md")).unwrap_or_default();
    for key in ["tokens_budget_used", "tokens_attributed", "tokens"] {
        let hit = text
            .lines()
            .find_map(|l| l.strip_prefix(&format!("{key}=")))
            .and_then(|s| s.split_whitespace().next())
            .and_then(|s| s.parse::<u64>().ok());
        if let Some(v) = hit {
            return v;
        }
    }
    0
}

fn chrono_now() -> String {
    SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs().to_string())
        .unwrap_or_default()
}

/// 递归复制源码树（跳过 target/.git 等构建产物），供 campaign 在 run 目录里构建。
fn copy_tree(from: &Path, to: &Path) -> Result<(), FuzzForgeError> {
    fn walk(from: &Path, to: &Path) -> Result<(), FuzzForgeError> {
        std::fs::create_dir_all(to).map_err(|e| FuzzForgeError::io(to, e))?;
        let it = std::fs::read_dir(from).map_err(|e| FuzzForgeError::io(from, e))?;
        for e in it.flatten() {
            let p = e.path();
            let name = p
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_default();
            if name == "target" || name == ".git" {
                continue;
            }
            let dest = to.join(&name);
            if p.is_dir() {
                // 跳过 fuzz/target（构建产物），但保留 fuzz 本身
                walk(&p, &dest)?;
            } else if let Ok(bytes) = std::fs::read(&p) {
                std::fs::write(&dest, bytes).map_err(|e| FuzzForgeError::io(&dest, e))?;
            }
        }
        Ok(())
    }
    walk(from, to)
}

/// 源码树内容 sha256：对 src 下所有文件按相对路径排序后逐个喂入哈希。
/// **机械可得**（tarball/无 git 也可），替代"必须 git commit"的假 provenance。
fn source_tree_sha(src: &Path) -> String {
    use sha2::Digest;
    let mut files: Vec<std::path::PathBuf> = Vec::new();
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

/// 分档默认参数：冒烟 vs 真跑（产品文档里要区分这两档）。
pub fn preset(name: &str) -> Option<(u32, u64, u32, u32, u64)> {
    match name {
        // (k, fuzz_secs, agent_epochs, manager_epochs, max_round_tokens)
        "smoke" => Some((8, 60, 16, 14, 3_000_000)),
        "campaign" => Some((8, 600, 18, 16, 6_000_000)),
        _ => None,
    }
}

/// degraded 的原因分三类：真的“测到了但没进展”、根本没测到、其它。
///
/// 只有 NoProgress 计入停链 streak；Unmeasured 计入 unmeasured_streak（度量管线问题），
/// 连续 3 次说明 guidance 回填坏了，应报管线故障而不是“进化链停”。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DegradedKind {
    NoProgress,
    Unmeasured,
    Other,
}

fn classify_degraded(reason: &str) -> DegradedKind {
    match reason {
        "zero_guidance_gain" | "no_measured_variant_after_repair" | "elite_only_no_variant" => {
            DegradedKind::NoProgress
        }
        "guidance_gain_unmeasured" => DegradedKind::Unmeasured,
        _ => DegradedKind::Other,
    }
}

/// 从已完成轮次的 marker 恢复连续 streak（断点续跑不能清零）。
fn initial_streaks(base: &Path) -> (u32, u32) {
    let mut degraded = 0u32;
    let mut unmeasured = 0u32;
    for n in round_dirs(base) {
        let marker = base
            .join(format!("r{n}"))
            .join("campaign_round_complete.json");
        let Ok(text) = std::fs::read_to_string(&marker) else {
            continue;
        };
        let Ok(v) = serde_json::from_str::<serde_json::Value>(&text) else {
            continue;
        };
        match v.get("status").and_then(|x| x.as_str()).unwrap_or("") {
            "complete" => {
                degraded = 0;
                unmeasured = 0;
            }
            "degraded" => {
                let reason = v.get("reason").and_then(|x| x.as_str()).unwrap_or("");
                match classify_degraded(reason) {
                    DegradedKind::NoProgress => {
                        degraded += 1;
                        unmeasured = 0;
                    }
                    DegradedKind::Unmeasured => unmeasured += 1,
                    DegradedKind::Other => {}
                }
            }
            _ => {}
        }
    }
    (degraded, unmeasured)
}

#[cfg(test)]
mod watchdog_tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn heartbeat_missing_within_grace_is_not_stale() {
        let started = tokio::time::Instant::now();
        let p = Path::new("/nonexistent/ff-hb-test.json");
        assert!(!heartbeat_stale(p, Duration::from_secs(300), started));
    }

    #[test]
    fn heartbeat_missing_after_grace_is_stale() {
        let started = tokio::time::Instant::now() - Duration::from_secs(400);
        let p = Path::new("/nonexistent/ff-hb-test.json");
        assert!(heartbeat_stale(p, Duration::from_secs(300), started));
    }

    #[test]
    fn heartbeat_existing_old_is_stale() {
        let d = std::env::temp_dir().join(format!("ff-hb-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&d);
        let p = d.join("heartbeat.json");
        std::fs::write(&p, "{}").unwrap();
        std::thread::sleep(Duration::from_millis(20));
        let started = tokio::time::Instant::now();
        assert!(heartbeat_stale(&p, Duration::ZERO, started));
        assert!(!heartbeat_stale(&p, Duration::from_secs(300), started));
        let _ = std::fs::remove_dir_all(&d);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn union_coverage_counts_in_and_out_of_denominator() {
        let base = std::env::temp_dir().join(format!("ff-union-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(base.join("coverage")).unwrap();
        std::fs::write(
            base.join("coverage/denominator.json"),
            r#"{"branches":[["/src/a.rs",1,2],["/src/a.rs",3,4]]}"#,
        )
        .unwrap();
        for (id, branches) in [
            (
                "0001",
                r#"[{"file":"/src/a.rs","line":1,"col":2,"count":1}]"#,
            ),
            (
                "0002",
                r#"[{"file":"/src/a.rs","line":3,"col":4,"count":5},{"file":"/src/b.rs","line":9,"col":1,"count":1}]"#,
            ),
        ] {
            let dir = base
                .join("fuzzers")
                .join(format!("fuzzer_{id}"))
                .join("coverage");
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(
                dir.join("profile.json"),
                format!(r#"{{"functions":[],"branches":{branches}}}"#),
            )
            .unwrap();
        }
        let (inside, total, raw) = union_coverage(&base).expect("union");
        assert_eq!((inside, total, raw), (2, 2, 3));
        let saved: serde_json::Value = serde_json::from_str(
            &std::fs::read_to_string(base.join("coverage/union.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(saved["out_of_denominator"], 1);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn archive_attempt_moves_incomplete_round_dir() {
        let base = std::env::temp_dir().join(format!("ff-attempt-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let out = base.join("r2");
        std::fs::create_dir_all(out.join("harnesses")).unwrap();
        std::fs::write(out.join("harnesses/harness_0001.rs"), b"x").unwrap();
        let archived = archive_attempt(&base, 2, &out).expect("应归档");
        assert!(!out.exists(), "旧轮目录必须被移走");
        assert!(archived.join("harnesses/harness_0001.rs").is_file());
        assert!(archived.starts_with(base.join("attempts")));
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn marker_gate_prefers_verdict_json_and_fails_closed() {
        let d = std::env::temp_dir().join(format!("ff-verdict-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).expect("dir");
        // verdict 说通过、markdown 说失败：只认 verdict。
        std::fs::write(
            d.join("round_report.md"),
            "round_status=failed\nmarker_eligible=false\n",
        )
        .expect("rr");
        std::fs::write(
            d.join("round_verdict.json"),
            r#"{"marker_eligible":true,"status":"degraded"}"#,
        )
        .expect("verdict");
        assert!(round_marker_eligible(&d), "verdict 存在时只认 verdict");
        // verdict 说失败、markdown 说通过：仍然拒绝（fail-closed）。
        std::fs::write(
            d.join("round_verdict.json"),
            r#"{"marker_eligible":false,"status":"failed"}"#,
        )
        .expect("verdict");
        std::fs::write(
            d.join("round_report.md"),
            "round_status=complete\nmarker_eligible=true\n",
        )
        .expect("rr");
        assert!(!round_marker_eligible(&d), "verdict=false 必须拒绝");
        // verdict 存在但坏 JSON / 缺字段：fail-closed，不许退回文本。
        std::fs::write(d.join("round_verdict.json"), "not json").expect("bad");
        assert!(!round_marker_eligible(&d), "坏 verdict 必须拒绝");
        std::fs::write(d.join("round_verdict.json"), r#"{"status":"complete"}"#).expect("nod");
        assert!(!round_marker_eligible(&d), "缺 marker_eligible 必须拒绝");
        // 没有 verdict 才退回文本判定（且必须显式 marker_eligible=true）。
        std::fs::remove_file(d.join("round_verdict.json")).expect("rm");
        assert!(round_marker_eligible(&d), "无 verdict 时退回文本");
        std::fs::write(d.join("round_report.md"), "round_status=complete\n").expect("rr");
        assert!(
            !round_marker_eligible(&d),
            "文本缺 marker_eligible=true 必须拒绝"
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn source_tree_sha_ignores_build_artifacts_and_git() {
        let d = std::env::temp_dir().join(format!("ff-sts-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join("src")).expect("dir");
        std::fs::create_dir_all(d.join("target")).expect("dir");
        std::fs::create_dir_all(d.join(".git")).expect("dir");
        std::fs::write(d.join("src/lib.rs"), "fn a() {}").expect("w");
        std::fs::write(d.join("target/junk"), "junk").expect("w");
        std::fs::write(d.join(".git/HEAD"), "ref: x").expect("w");

        let a = source_tree_sha(&d);
        // 构建产物/.git 变化不应改变身份
        std::fs::write(d.join("target/junk"), "changed").expect("w");
        std::fs::write(d.join(".git/HEAD"), "ref: y").expect("w");
        let b = source_tree_sha(&d);
        assert_eq!(a, b, "target/.git 不应计入源树身份");
        assert!(a.starts_with("src-sha256:"));

        // 源码变化必须改变身份
        std::fs::write(d.join("src/lib.rs"), "fn b() {}").expect("w");
        let c = source_tree_sha(&d);
        assert_ne!(a, c, "源码变化必须改变身份");
    }

    #[test]
    fn sum_round_tokens_only_counts_existing_round_reports() {
        let d = std::env::temp_dir().join(format!("ff-sum-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join("r1")).expect("r1");
        std::fs::create_dir_all(d.join("r2")).expect("r2");
        std::fs::write(d.join("r1/round_report.md"), "tokens=1000\n").expect("w");
        std::fs::write(d.join("r2/round_report.md"), "tokens=250\n").expect("w");
        assert_eq!(sum_round_tokens(&d), 1250);
    }

    #[test]
    fn structured_coverage_reads_tuple_denominator_and_object_profile() {
        // 真实形状：denominator.branches 是 [file,line,col] 数组（Vec<(String,u32,u32)>），
        // profile.branches 是 {file,line,col,count} 对象。二者必须能对上。
        let d = std::env::temp_dir().join(format!("ff-cov-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).expect("dir");
        let denom = d.join("denominator.json");
        let prof = d.join("profile.json");
        std::fs::write(
            &denom,
            r#"{"branches":[["/s/a.rs",1,2],["/s/a.rs",3,4],["/s/b.rs",5,6],["/s/b.rs",7,8]]}"#,
        )
        .expect("w");
        std::fs::write(
            &prof,
            r#"{"branches":[
                {"function":"f","file":"/s/a.rs","line":1,"col":2,"count":0},
                {"function":"f","file":"/s/a.rs","line":3,"col":4,"count":9},
                {"function":"g","file":"/s/b.rs","line":5,"col":6,"count":1},
                {"function":"g","file":"/s/b.rs","line":99,"col":0,"count":7}
            ]}"#,
        )
        .expect("w");
        // 命中 2 条（第 2、3 条）；第 4 条不在分母里，第 1 条 count=0。
        assert_eq!(covered_from_structured(&denom, &prof), Some(2));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn descendants_walks_the_process_tree() {
        // 直接子进程下面还有 sleep 孙进程；只看直接子进程会漏掉它们。
        let mut child = std::process::Command::new("sh")
            .args(["-c", "sleep 30 & sleep 30 & wait"])
            .spawn()
            .expect("spawn sh");
        std::thread::sleep(std::time::Duration::from_millis(400));
        let kids = descendants_of(child.id());
        assert!(!kids.is_empty(), "应能抓到 sleep 后代");
        for p in &kids {
            let _ = std::process::Command::new("kill")
                .args(["-9", &p.to_string()])
                .status();
        }
        let _ = child.kill();
        let _ = child.wait();
    }
    #[test]
    fn crate_version_comes_from_manifest_when_flag_missing() {
        let dir = std::env::temp_dir().join(format!(
            "ff-ver-{}-{:?}",
            std::process::id(),
            std::time::SystemTime::now()
        ));
        std::fs::create_dir_all(&dir).expect("dir");
        std::fs::write(
            dir.join("Cargo.toml"),
            "[package]\nname = \"krate\"\nversion = \"1.2.3\"\nedition = \"2021\"\n",
        )
        .expect("toml");
        assert_eq!(crate_version_of(&dir), "1.2.3");
        std::fs::write(dir.join("Cargo.toml"), "[package]\nname = \"krate\"\n").expect("toml2");
        assert_eq!(crate_version_of(&dir), "unknown");
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod streak_tests {
    use super::*;

    #[test]
    fn classify_separates_unmeasured_from_no_progress() {
        assert_eq!(classify_degraded("zero_guidance_gain"), DegradedKind::NoProgress);
        assert_eq!(
            classify_degraded("no_measured_variant_after_repair"),
            DegradedKind::NoProgress
        );
        assert_eq!(classify_degraded("elite_only_no_variant"), DegradedKind::NoProgress);
        assert_eq!(
            classify_degraded("guidance_gain_unmeasured"),
            DegradedKind::Unmeasured
        );
        assert_eq!(classify_degraded("something_else"), DegradedKind::Other);
    }

    #[test]
    fn initial_streaks_reads_markers_back() {
        let dir = std::env::temp_dir().join(format!("ff-streak-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("dir");
        let write = |n: u32, status: &str, reason: &str| {
            let out = dir.join(format!("r{n}"));
            std::fs::create_dir_all(&out).expect("round dir");
            std::fs::write(
                out.join("campaign_round_complete.json"),
                serde_json::json!({"round": n, "status": status, "reason": reason}).to_string(),
            )
            .expect("marker");
        };
        write(1, "complete", "bootstrap_round");
        write(2, "degraded", "guidance_gain_unmeasured");
        write(3, "degraded", "guidance_gain_unmeasured");
        assert_eq!(initial_streaks(&dir), (0, 2));
        write(4, "degraded", "zero_guidance_gain");
        assert_eq!(initial_streaks(&dir), (1, 0));
        write(5, "complete", "three_valid_guidances");
        assert_eq!(initial_streaks(&dir), (0, 0));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn forwarded_guidance_must_match_previous_round_bytes() {
        let text = "## 目标 API 组\n- `a::x`、`a::y`、`a::z`\n## 必需 helper\n- h\n## 期望参数值\n- 1\n";
        let root = std::env::temp_dir().join(format!("ff-fwd-{}", std::process::id()));
        let prev = root.join("r1");
        let dst = root.join("r2");
        std::fs::create_dir_all(&prev).expect("prev dir");
        std::fs::create_dir_all(&dst).expect("dst dir");
        std::fs::write(prev.join("harness_0006_s1_guidance.md"), text).expect("w");
        std::fs::copy(
            prev.join("harness_0006_s1_guidance.md"),
            dst.join("harness_0006_s1_guidance.md"),
        )
        .expect("copy");
        assert!(verify_forwarded_guidance(&prev, &dst).is_ok(), "逐字节一致必须通过");

        // 内容被改写（例如来自别的轮次）→ 必须失败。
        std::fs::write(dst.join("harness_0006_s1_guidance.md"), "## 目标 API 组\n- `b::x`、`b::y`、`b::z`\n## 必需 helper\n- h\n## 期望参数值\n- 1\n").expect("w");
        assert!(verify_forwarded_guidance(&prev, &dst).is_err(), "字节不一致必须拒绝");

        // 少拷一份 → 必须失败。
        std::fs::remove_file(dst.join("harness_0006_s1_guidance.md")).expect("rm");
        assert!(verify_forwarded_guidance(&prev, &dst).is_err(), "缺文件必须拒绝");
        let _ = std::fs::remove_dir_all(&root);
    }

    fn guidance_text(tag: &str) -> String {
        format!(
            "## 目标 API 组\n- `a::{tag}1`、`a::{tag}2`、`a::{tag}3`\n## 必需 helper\n- h\n## 期望参数值\n- 1\n"
        )
    }

    #[test]
    fn forwarding_takes_previous_round_when_names_collide() {
        // 回归：harness id 每轮重置 → 不同轮的 guidance 文件名完全相同。
        // 前递必须取 r2 的内容，而不是先到先得的 r1。
        let base = std::env::temp_dir().join(format!("ff-fwd2-{}", std::process::id()));
        let r1 = base.join("r1/coverage_guidance");
        let r2 = base.join("r2/coverage_guidance");
        std::fs::create_dir_all(&r1).expect("r1");
        std::fs::create_dir_all(&r2).expect("r2");
        let name = "harness_0006_s1_guidance.md";
        std::fs::write(r1.join(name), guidance_text("old")).expect("w1");
        std::fs::write(r2.join(name), guidance_text("new")).expect("w2");
        let out = base.join("r3");
        std::fs::create_dir_all(out.join("inputs/prev_guidance")).expect("out");
        // 目标目录里先放旧内容（模拟历史实现留下的脏文件）
        std::fs::write(out.join("inputs/prev_guidance").join(name), guidance_text("old")).expect("w3");

        forward_guidance(&base, 3, &out).expect("forward");
        let got = std::fs::read_to_string(out.join("inputs/prev_guidance").join(name)).expect("read");
        assert_eq!(got, guidance_text("new"), "必须用 r2 的内容覆盖旧文件");
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn forwarding_rejects_extra_stale_files() {
        let base = std::env::temp_dir().join(format!("ff-fwd3-{}", std::process::id()));
        let r2 = base.join("r2/coverage_guidance");
        std::fs::create_dir_all(&r2).expect("r2");
        let name = "harness_0006_s1_guidance.md";
        std::fs::write(r2.join(name), guidance_text("new")).expect("w2");
        let out = base.join("r3");
        let dst = out.join("inputs/prev_guidance");
        std::fs::create_dir_all(&dst).expect("out");
        // 残留一个上一轮不存在的 guidance：文件名集合不一致，必须报错。
        std::fs::write(dst.join("harness_0006_s9_guidance.md"), guidance_text("stale")).expect("w");
        assert!(forward_guidance(&base, 3, &out).is_err(), "多余文件必须拒绝");
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn forwarding_without_previous_round_fails_loudly() {
        let base = std::env::temp_dir().join(format!("ff-fwd4-{}", std::process::id()));
        let out = base.join("r3");
        std::fs::create_dir_all(&out).expect("out");
        assert!(forward_guidance(&base, 3, &out).is_err(), "缺上一轮目录必须报错");
        let _ = std::fs::remove_dir_all(&base);
    }
}
