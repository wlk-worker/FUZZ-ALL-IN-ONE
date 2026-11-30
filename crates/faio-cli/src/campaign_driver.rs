//! `faio campaign`：多轮驱动器（产品入口）。
//!
//! 它把以前的手工四步（建 rN / 拷 guidance / 跑 agent-round / 跑 coverage）收进一条命令：
//!
//! ```text
//! faio campaign --crate arrayvec --src ~/targets/arrayvec --base ~/runs/campaign1 \
//!             --rounds 3 --preset campaign
//! ```
//!
//! 行为：
//! - 每轮目录 `<base>/rN`；上一轮 guidance 只进 `rN/inputs/prev_guidance`（只读输入）；
//! - 第 1 轮冻结 crate 级分母，之后每轮 `--denominator` 复用（跨轮可比）；
//! - 每轮结束必跑一次 `faio coverage`（幂等）并生成 `findings.md`；
//! - **断点续跑**：`rN/round_report.md` 已存在就跳过该轮，从下一个未完成轮继续；
//! - 汇总写 `<base>/report.md`（每轮 measured/tokens/llm_error/分母 + 合计）。

use faio_core::{layout, FaioError};
use crate::lang::c::version::c_build_system_version;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::SystemTime;

pub struct CampaignArgs {
    pub crate_name: String,
    /// 目标语言（`rust` / `c`）。
    pub lang: String,
    pub src: PathBuf,
    pub base: PathBuf,
    pub k: u32,
    pub fuzz_secs: u64,
    /// 每层切成几片。>1 时片间判 plateau（连续两片无新语料就提前停），
    /// 这是"按是否还能深挖收口"的唯一入口；默认 1 保持历史行为。
    pub slices: u32,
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
        planned_rounds_from(self.total_secs, self.fuzz_secs)
    }
}

/// 轮数 = `total_secs / (fuzz_secs + 每轮固定开销 240s)`。
///
/// **这是唯一的轮数口径**：显示、报告、循环守卫都用它。历史 bug 是循环守卫
/// 另外按墙钟判，导致 `--total-secs 11200 --fuzz-secs 11200` 计划 1 轮却跑了 2 轮。
fn planned_rounds_from(total_secs: Option<u64>, fuzz_secs: u64) -> Option<u32> {
    total_secs.map(|total| {
        let per = fuzz_secs.saturating_add(240).max(60);
        ((total / per).max(1)).min(1000) as u32
    })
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
) -> Result<(), FaioError> {
    if n <= 1 {
        return Ok(());
    }
    let prev = base.join(format!("r{}", n - 1)).join("coverage_guidance");
    let it = std::fs::read_dir(&prev).map_err(|e| {
        FaioError::State(format!(
            "R{n} 需要上一轮 guidance，但 `{}` 读不到：{e}",
            prev.display()
        ))
    })?;
    let dest_dir = out.join("inputs/prev_guidance");
    // 自己建目标目录：调用方之前会先建（`write_report` 路径），但单测/复用入口
    // 没建就会在 copy 处报 "No such file or directory"，看起来像 guidance 丢了。
    let _ = std::fs::create_dir_all(&dest_dir);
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
        if (is_md && faio_agents::session::is_guidance_file(&p)) || is_meta {
            if let Some(name) = p.file_name() {
                // 覆盖写：目标目录里若残留旧的同名文件，用上一轮的正确内容纠正它。
                std::fs::copy(&p, dest_dir.join(name)).map_err(|e| {
                    FaioError::State(format!("R{n} 拷贝 guidance `{}` 失败：{e}", p.display()))
                })?;
            }
        }
    }
    verify_forwarded_guidance(&prev, &dest_dir)
        .map_err(|e| FaioError::State(format!("R{n} guidance 前递校验失败：{e}")))?;
    append_unsafe_gate(base, n, &dest_dir);
    Ok(())
}

/// 把上一轮的 unsafe 覆盖门红灯**追加进**已前递的 guidance 文件。
///
/// 为什么必须追加而不是新写一个 `.md`：`session::is_guidance_file` 只认带
/// `目标 API 组 / 必需 helper / 期望参数值` 三节的 guidance，且 `load_prev_guidance`
/// 把"每个文件 → 一个 spec"一一对应 —— 多写一个文件会让 slot 与 guidance 错位。
/// 追加到同一份文件里，slot 映射不变，红灯能真的到达 harness agent。
fn append_unsafe_gate(base: &Path, n: u32, dest_dir: &Path) {
    if n <= 1 {
        return;
    }
    let gate_path = base
        .join(format!("r{}", n - 1))
        .join("state/unsafe_gate.json");
    let Ok(text) = std::fs::read_to_string(&gate_path) else {
        return;
    };
    let Ok(v) = serde_json::from_str::<serde_json::Value>(&text) else {
        return;
    };
    let Some(lanes) = v.get("failed_lanes").and_then(|x| x.as_array()) else {
        return;
    };
    let mut appended = 0usize;
    for lane in lanes {
        let Some(id) = lane.get("harness").and_then(|x| x.as_str()) else {
            continue;
        };
        let Some(instr) = lane.get("instruction").and_then(|x| x.as_str()) else {
            continue;
        };
        if instr.trim().is_empty() {
            continue;
        }
        let Ok(rd) = std::fs::read_dir(dest_dir) else {
            continue;
        };
        for e in rd.flatten() {
            let p = e.path();
            let name = p.file_name().map(|x| x.to_string_lossy().to_string()).unwrap_or_default();
            if !name.starts_with(&format!("harness_{id}_")) || !name.ends_with(".md") {
                continue;
            }
            let Ok(existing) = std::fs::read_to_string(&p) else {
                continue;
            };
            if existing.contains("覆盖门：执行没有进入危险面") {
                continue;
            }
            let _ = std::fs::write(&p, format!("{existing}\n\n{instr}"));
            appended += 1;
        }
    }
    if appended > 0 {
        tracing::warn!(
            appended,
            round = n,
            "unsafe 覆盖门红灯已追加进下一轮 guidance（重写指令，不是判决）"
        );
    }
    append_reachability_gate(base, n, dest_dir);
}

/// 把上一轮"目标 API 一个都没执行到"的 lane 追加进下一轮 guidance。
///
/// 审计 #3 的消费端：`state/reachability.json` 若没人读，又变成"只写不读的死文件"。
/// 判据：`reached == 0`（这路在包装层空转，不是"没漏洞"）。
fn append_reachability_gate(base: &Path, n: u32, dest_dir: &Path) {
    if n <= 1 {
        return;
    }
    let path = base
        .join(format!("r{}", n - 1))
        .join("state/reachability.json");
    let Ok(text) = std::fs::read_to_string(&path) else {
        return;
    };
    let Ok(v) = serde_json::from_str::<serde_json::Value>(&text) else {
        return;
    };
    let Some(lanes) = v.get("lanes").and_then(|x| x.as_array()) else {
        return;
    };
    let mut appended = 0usize;
    for lane in lanes {
        if lane.get("reached").and_then(|x| x.as_u64()) != Some(0) {
            continue;
        }
        let Some(id) = lane.get("harness").and_then(|x| x.as_str()) else {
            continue;
        };
        let unreached: Vec<String> = lane
            .get("unreached")
            .and_then(|x| x.as_array())
            .map(|a| {
                a.iter()
                    .filter_map(|x| x.as_str())
                    .take(8)
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default();
        let instruction = format!(
            "## 可达性门：上轮一个目标 API 都没被执行到\n\n             harness `{id}` 调用的 API 中 **0 个**在覆盖率里出现过行命中 —— 这路是在包装层空转，\n             不是「目标没有漏洞」。必须做到：先用真实输入把下面任一个 API 执行到，再谈覆盖：\n{}\n             如果这些 API 确实不可达，在 reason 里写明「哪一个 + 卡在哪一步」。\n",
            unreached
                .iter()
                .map(|u| format!("- `{u}`"))
                .collect::<Vec<_>>()
                .join("\n")
        );
        let Ok(rd) = std::fs::read_dir(dest_dir) else {
            continue;
        };
        for e in rd.flatten() {
            let p = e.path();
            let name = p
                .file_name()
                .map(|x| x.to_string_lossy().to_string())
                .unwrap_or_default();
            if !name.starts_with(&format!("harness_{id}_")) || !name.ends_with(".md") {
                continue;
            }
            let Ok(existing) = std::fs::read_to_string(&p) else {
                continue;
            };
            if existing.contains("可达性门：上轮一个目标 API 都没被执行到") {
                continue;
            }
            let _ = std::fs::write(&p, format!("{existing}\n\n{instruction}"));
            appended += 1;
        }
    }
    if appended > 0 {
        tracing::warn!(
            appended,
            round = n,
            "可达性红灯已追加进下一轮 guidance（reached=0 ≠ 没有漏洞）"
        );
    }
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
            .filter(|p| faio_agents::session::is_guidance_file(p))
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

/// 自调用用的**稳定副本**路径。
static STABLE_EXE: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();

/// 取用于派生子命令的可执行文件。
///
/// **不能直接用 `current_exe()`**：运行中重建 `target/release/faio` 会把该路径
/// 换成新 inode，旧进程的 `current_exe()` 仍指向已被删除的旧 inode（Linux 上
/// 显示 "(deleted)"），随后每一次自调用 spawn 都会 ENOENT。
///
/// 2026-11-14 libexif 实测：R2 的 coverage 与 R3 的启动都因此挂掉，白丢一轮。
///
/// 做法：第一次调用时把自身复制到 `<base>/.run/faio`，之后一律用副本。
/// 这也保证了同一次 campaign 的每一轮跑的是**同一个二进制快照**。
fn exe() -> Result<PathBuf, FaioError> {
    if let Some(p) = STABLE_EXE.get() {
        return Ok(p.clone());
    }
    let src = std::env::current_exe()
        .map_err(|e| FaioError::config(format!("取当前可执行文件失败: {e}")))?;
    // 没有设置 base（老调用路径 / 单测）时退回原行为。
    let Some(base) = std::env::var_os("FAIO_RUN_BASE").map(PathBuf::from) else {
        return Ok(src);
    };
    let dir = base.join(".run");
    std::fs::create_dir_all(&dir)
        .map_err(|e| FaioError::io(&dir, e))?;
    let dst = dir.join("faio");
    // **不能原地 copy**（2026-11-21 实测）：`std::fs::copy` 是"截断 + 写入"
    // 同一个 inode，如果上一轮的 `.run/faio` 还在被执行（campaign 重启很快时
    // 常见），就会拿到
    //   `io error at .run/faio: Text file busy (os error 26)` (ETXTBSY)
    // → 整个 campaign 以 `status=timeout` 退出，一轮都没跑。
    //
    // 修法：写到临时名，再 rename。rename 换的是目录项（inode 不变的那份
    // 继续被已启动的进程用着），永远不会 ETXTBSY。
    let tmp = dir.join(format!("faio.tmp.{}", std::process::id()));
    std::fs::copy(&src, &tmp).map_err(|e| FaioError::io(&tmp, e))?;
    // 先设权限再 rename（rename 后旧进程可能立刻被启动）
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o755));
    }
    // rename 在同一目录内是原子操作；目标文件若正被执行也没关系
    //（POSIX：rename 不影响已打开该 inode 的进程）
    std::fs::rename(&tmp, &dst).map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        FaioError::io(&dst, e)
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(meta) = std::fs::metadata(&dst) {
            let mut perm = meta.permissions();
            perm.set_mode(0o755);
            let _ = std::fs::set_permissions(&dst, perm);
        }
    }
    tracing::info!(src = %src.display(), dst = %dst.display(), "自调用改用稳定副本（防止运行中重建导致 ENOENT）");
    let _ = STABLE_EXE.set(dst.clone());
    Ok(dst)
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
    let _ = faio_store::atomic_write_json(&out.join("coverage/union.json"), &payload);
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

async fn run_ff(args: &[String], timeout: std::time::Duration) -> Result<bool, FaioError> {
    run_ff_env(args, &[], timeout, None).await
}

/// 每个 TU 的覆盖率编译预算（秒）。
///
/// 依据：`coverage_c.rs` 记录的实测单 TU 耗时 0.3 s ～ 8.9 s；3 s/TU 是"串行且偏慢"
/// 的规划值（400 TU → 1200 s，正好等于 `build_cov_*.sh` 自己等插桩库锁的上限）。
const COVERAGE_SECS_PER_TU: u64 = 3;

/// 覆盖率超时的**下限**（秒）。
///
/// 为什么不能再用 300 s（2026-11-23 某 C 多媒体库实测）：
/// - 400 个 TU 的真实构建（串行或并行）+ 链接 136 MiB 静态库要 **12–20 分钟**；
/// - 覆盖率脚本自己等插桩库锁的上限就是 **1200 s**。
///
/// 于是 300 s 只做了一件事：在轮次里把本来能跑完的 coverage 判成"降级"，
/// 而子进程（`faio coverage` → `build_cov_*.sh` → clang/ar/`sleep 5`）继续空转 30 分钟。
/// 下限 = 脚本自身上限 1200 s + 6 分钟链接余量 = **1800 s（30 分钟）**。
const COVERAGE_TIMEOUT_FLOOR_SECS: u64 = 1800;

/// 推导上限（秒）：超过 2 小时还没跑完，问题不在预算，交给运维显式调。
const COVERAGE_TIMEOUT_CAP_SECS: u64 = 7200;

/// 覆盖率超时 = `max(下限 1800 s, TU 数 × 3 s)`，封顶 7200 s。
///
/// 为什么按 TU 数推导而不是写死：同一个 1800 s 在 40 TU 的小库上白等，在 2000 TU
/// 的巨型库上仍然不够；而 TU 数是覆盖率构建规模的**机械代理**——`compile_commands.json`
/// 的条目数就是覆盖率要重新编译的编译单元数。拿不到 db 时按 1800 s 兜底
/// （= "不知道规模，给足下限"），绝不退回 300 s。
///
/// `FAIO_COVERAGE_TIMEOUT_SECS` 仍然**显式覆盖一切**：运维按机器调，
/// 验收也要用短超时验证"超时真的杀进程"（90 分钟没法在测试里等）。
///
/// 纯函数（TU 数与环境变量都由调用方给），所以边界可测。
fn coverage_timeout_for(
    tu_count: Option<usize>,
    env_override: Option<&str>,
) -> std::time::Duration {
    if let Some(secs) = env_override
        .and_then(|v| v.trim().parse::<u64>().ok())
        .filter(|n| *n > 0)
    {
        return std::time::Duration::from_secs(secs);
    }
    let derived = tu_count
        .map(|n| (n as u64).saturating_mul(COVERAGE_SECS_PER_TU))
        .unwrap_or(COVERAGE_TIMEOUT_FLOOR_SECS)
        .min(COVERAGE_TIMEOUT_CAP_SECS);
    std::time::Duration::from_secs(COVERAGE_TIMEOUT_FLOOR_SECS.max(derived))
}

/// 覆盖率超时（读环境变量 + 数 TU），并把"为什么是这个数"写进日志。
fn coverage_timeout(out: &Path, src: &Path) -> std::time::Duration {
    let tu_count = coverage_tu_count(out, src);
    let env_raw = std::env::var("FAIO_COVERAGE_TIMEOUT_SECS").ok();
    let timeout = coverage_timeout_for(tu_count, env_raw.as_deref());
    let derived = coverage_timeout_for(tu_count, None);
    if timeout < derived {
        tracing::warn!(
            env = env_raw.as_deref().unwrap_or(""),
            timeout_s = timeout.as_secs(),
            derived_s = derived.as_secs(),
            tu_count = ?tu_count,
            "FAIO_COVERAGE_TIMEOUT_SECS 低于按 TU 数推导的下限：按显式配置执行，覆盖率可能被判超时"
        );
    }
    tracing::info!(
        tu_count = ?tu_count,
        timeout_s = timeout.as_secs(),
        "coverage 超时预算（下限 1800s / 每 TU 3s / 封顶 7200s）"
    );
    timeout
}

/// 覆盖率构建规模：`compile_commands.json` 的条目数（= 要重新编译的 TU 数）。
///
/// 查找顺序：`<out>/build/compile_commands.json`（产物目录），拿不到就退回
/// `crate::lang::c::coverage::discover_compile_db(src)` —— 必须是 **coverage 自己去发现的那份
/// db**，否则预算会按错的规模推导（CMake 项目常把 db 落在 `build/cmake-build/`）。
fn coverage_tu_count(out: &Path, src: &Path) -> Option<usize> {
    let direct = out.join("build").join("compile_commands.json");
    if let Some(n) = tu_count_in_db(&direct) {
        return Some(n);
    }
    let db = crate::lang::c::coverage::discover_compile_db(src)?;
    tu_count_in_db(&db)
}

/// 数一个 compile database 的条目；解析失败 / 空 db 一律 `None`（不猜）。
fn tu_count_in_db(path: &Path) -> Option<usize> {
    let raw = std::fs::read_to_string(path).ok()?;
    let entries: Vec<serde_json::Value> = serde_json::from_str(&raw).ok()?;
    (!entries.is_empty()).then_some(entries.len())
}

/// 单轮硬超时 = **fuzz 墙钟 + 非 fuzz 开销**，不再乘 `2k+2`。
///
/// 旧公式 `fuzz_secs × (2k+2) + 45min`（2026-11-07）在 k=4、fuzz_secs=28260 时
/// 推出 **78.5 小时** —— 也就是说"每轮 fuzz 上限 2 小时"从来没有被任何机制执行过
/// （2026-11-24 两位专家独立指出同一处）。
///
/// **2026-11-24 验收复核修复（B1）**：这里原先用 `(fuzz_secs/4).min(180)` 推墙钟，
/// 而真正干活的 `plan_budget` 已经去掉 180 封顶 → 同一轮三个数（导出截止 9,900 /
/// 计划串行墙钟 12,366 / 派活超时 14,166），SP 层被砍约 47%。现在**只从
/// `plan_budget` 反推**：`fuzz_wall = plan.global_secs + plan.sp_secs`
/// （全局串行、SP 各路并行 → 串行和），再加非 fuzz 开销。
fn round_timeout(args: &CampaignArgs) -> std::time::Duration {
    std::time::Duration::from_secs(round_deadline_secs(args.fuzz_secs, args.k))
}

/// 环境覆盖：显式设了 `FAIO_ROUND_TIMEOUT_SECS` 就**全程**用它。
///
/// 只改父进程 kill 超时、不改导出的子进程额度，等于又造一份副本
/// （复核实测：父进程 X、子进程 Y 才是最难查的那种不一致）。
fn round_timeout_override() -> Option<u64> {
    std::env::var("FAIO_ROUND_TIMEOUT_SECS")
        .ok()
        .and_then(|s| s.parse::<u64>().ok())
        .filter(|n| *n > 0)
}

/// 纯函数版（可单测）：由 `plan_budget` 的**同一份计划**推导，下限 90 分钟。
fn round_timeout_secs(fuzz_secs: u64, k: u32) -> u64 {
    let plan = faio_core::budget::plan_budget(fuzz_secs, 1, k);
    // 全局层已删除（B'）：`global_secs` 恒 0，墙钟 = sp_secs（k 路同墙钟并行）。
    let fuzz_wall = plan.global_secs.saturating_add(plan.sp_secs).max(1);
    // **单一事实源**（ADR-0001 Phase 1）：轮截止 = fuzz 墙钟 + 非 fuzz 开销 + 余量，
    // 由 `WallBudget` 一处算；driver 只把这个数导出给子进程（见 run 里的 set_var）。
    let budget = faio_core::policy::WallBudget {
        fuzz_wall,
        overhead: 600,
        coverage: 1_800,
        margin: faio_core::policy::ROUND_MARGIN_SECS,
    };
    budget.round_deadline().max(90 * 60)
}

/// 目录是不是**virtual workspace**（有 `[workspace]`、没有 `[package]`）。
///
/// 为什么重要（2026-11-28 salvo 实测）：virtual workspace 里 `cargo fuzz init` 会报
/// `failed to find a workspace root` —— 它要给"root package"加依赖，而根根本没有
/// package。必须先手工 bootstrap。
fn is_virtual_workspace(dir: &std::path::Path) -> bool {
    let Ok(text) = std::fs::read_to_string(dir.join("Cargo.toml")) else {
        return false;
    };
    text.lines().any(|l| l.trim() == "[workspace]")
        && !text.lines().any(|l| l.trim() == "[package]")
}

/// `--src` 若指向 workspace **成员**（自身有 `[package]` 但用 `{ workspace = true }`
/// 继承版本/edition），返回它的 workspace 根。
///
/// 单拷成员目录必然编译失败（继承的字段找不到 workspace），所以必须上溯。
fn workspace_root_of(src: &std::path::Path) -> Option<std::path::PathBuf> {
    let text = std::fs::read_to_string(src.join("Cargo.toml")).ok()?;
    let inherits = text.contains("workspace = true");
    if !inherits {
        return None;
    }
    let mut cur = src.parent();
    for _ in 0..3 {
        let dir = cur?;
        if is_virtual_workspace(dir) {
            return Some(dir.to_path_buf());
        }
        cur = dir.parent();
    }
    None
}

/// 在 workspace 里找 `[package] name = "<crate_name>"` 的成员目录（深度 ≤3）。
fn workspace_member(root: &std::path::Path, crate_name: &str) -> Option<std::path::PathBuf> {
    fn scan(dir: &std::path::Path, depth: usize, want: &str) -> Option<std::path::PathBuf> {
        if depth > 3 {
            return None;
        }
        // 中间目录（`crates/`）可能没有 Cargo.toml：不能因此中止递归，
        // 否则 workspace 的成员永远找不到（2026-11-28 salvo 实测）。
        let text = std::fs::read_to_string(dir.join("Cargo.toml")).unwrap_or_default();
        let mut in_package = false;
        for line in text.lines() {
            let t = line.trim();
            if t.starts_with('[') {
                in_package = t == "[package]";
                continue;
            }
            if in_package {
                if let Some(rest) = t.strip_prefix("name") {
                    let v = rest.trim_start().trim_start_matches('=').trim();
                    if v.trim_matches('"') == want {
                        return Some(dir.to_path_buf());
                    }
                }
            }
        }
        let Ok(rd) = std::fs::read_dir(dir) else {
            return None;
        };
        let mut subdirs: Vec<std::path::PathBuf> = rd
            .flatten()
            .map(|e| e.path())
            .filter(|p| {
                p.is_dir()
                    && p.file_name()
                        .and_then(|n| n.to_str())
                        .map(|n| !n.starts_with('.') && n != "target" && n != "fuzz")
                        .unwrap_or(false)
            })
            .collect();
        subdirs.sort();
        for d in subdirs {
            if let Some(hit) = scan(&d, depth + 1, want) {
                return Some(hit);
            }
        }
        None
    }
    scan(root, 0, crate_name)
}

/// `fuzz/Cargo.toml` 的依赖里有没有 `--crate` 对应的 **package**。
///
/// 判据是 Cargo 语义（2026-11-28 实测缺陷）：salvo 仓库自带 `fuzz/Cargo.toml`，同时依赖
/// `salvo-jwt-auth`/`salvo-oapi`/`salvo-tus`/`salvo_extra`；bootstrap 见文件已存在就跳过，
/// 于是 `--crate` 对依赖图**没有任何约束力**，harness 可以 `use salvo_jwt_auth::…`
/// 也能编译 —— 声称 fuzz `salvo_core`，实际打的是另一个成员。
///
/// 匹配规则：`[dependencies]`（与 `[dev-dependencies]`）里的**键名**或
/// `x = { package = "…" }` 的 package 值，`-`/`_` 归一后等于目标名。
pub fn fuzz_manifest_depends_on(manifest: &str, crate_name: &str) -> bool {
    let want = crate_name.trim().replace('-', "_");
    if want.is_empty() {
        return false;
    }
    let mut in_deps = false;
    for raw in manifest.lines() {
        let line = raw.trim();
        if line.starts_with('[') {
            let inner = line.trim_start_matches('[').trim_end_matches(']').trim();
            // **点号形式**（2026-11-30 tquic 实测）：`[dependencies.tquic]` 是 Cargo 的
            // 合法写法，`[dependencies]` 里没有 `tquic = …` 这一行。旧解析只看
            // 段内键名 → 判"没有依赖 tquic" → 一分钱没花就失败（误判目标身份）。
            if let Some(rest) = inner
                .strip_prefix("dependencies.")
                .or_else(|| inner.strip_prefix("dev-dependencies."))
                .or_else(|| inner.strip_prefix("build-dependencies."))
            {
                let name = rest.trim().trim_matches('"').replace('-', "_");
                if name == want {
                    return true;
                }
                in_deps = false;
                continue;
            }
            in_deps = inner == "dependencies" || inner == "dev-dependencies";
            continue;
        }
        if !in_deps || line.starts_with('#') || line.is_empty() {
            continue;
        }
        let Some(eq) = line.find('=') else { continue };
        let key = line[..eq].trim().replace('-', "_");
        let value = &line[eq + 1..];
        if key == want {
            return true;
        }
        // `x = { package = "目标名" }`
        if let Some(pkg) = value
            .split("package")
            .nth(1)
            .and_then(|r| r.split('"').nth(1))
        {
            if pkg.trim().replace('-', "_") == want {
                return true;
            }
        }
    }
    false
}

/// 已有 fuzz 工程时的预检：记 `state/preflight_scope.json`，不依赖目标 package 就报错。
///
/// **strict（默认）**：一分开 LLM 钱都不花就失败，并在错误里给出修法；
/// 不做静默降级 —— 静默降级的后果就是"目标身份被别的成员冒名"。
fn preflight_existing_fuzz(
    work_src: &std::path::Path,
    base: &std::path::Path,
    crate_name: &str,
) -> Result<(), FaioError> {
    let manifest_path = work_src.join("fuzz/Cargo.toml");
    let text = std::fs::read_to_string(&manifest_path)
        .map_err(|e| FaioError::io(&manifest_path, e))?;
    let depends = fuzz_manifest_depends_on(&text, crate_name);
    let body = serde_json::json!({
        "schema_version": 1,
        "target": crate_name,
        "fuzz_manifest": manifest_path.display().to_string(),
        "depends_on_target": depends,
        "note": "已有 fuzz 工程时，依赖集由它决定；不依赖目标 package 就无法保证打的是目标",
    });
    let state = base.join("state");
    let _ = std::fs::create_dir_all(&state);
    let _ = std::fs::write(
        state.join("preflight_scope.json"),
        serde_json::to_vec_pretty(&body).unwrap_or_default(),
    );
    if !depends {
        return Err(FaioError::State(format!(
            "已有 `{}` 但没有依赖 `{}`：它自己的依赖集决定了 harness 能调用谁，\
             继续跑会把别的 crate 的崩溃记到目标名下。\
             修法：把 `{} = {{ path = \"<成员目录>\" }}` 加进该 manifest，\
             或删掉 `fuzz/` 让流水线 bootstrap，或用 `--src <成员目录>` 单 crate 模式。",
            manifest_path.display(),
            crate_name,
            crate_name
        )));
    }
    Ok(())
}

/// 手工 bootstrap fuzz 工程（virtual workspace 下 `cargo fuzz init` 不可用）。
///
/// 只写 `fuzz/Cargo.toml` 与 `fuzz/fuzz_targets/`：`[[bin]]` 由写 harness 的工具
/// 幂等注册（`tool_rust::ensure_bin`），这里不预置，避免与它抢同一把 manifest 锁。
fn bootstrap_workspace_fuzz(
    work_src: &std::path::Path,
    member: &std::path::Path,
    crate_name: &str,
) -> Result<(), FaioError> {
    let fuzz = work_src.join("fuzz");
    std::fs::create_dir_all(fuzz.join("fuzz_targets"))
        .map_err(|e| FaioError::io(&fuzz, e))?;
    let rel = member
        .strip_prefix(work_src)
        .map(|p| p.display().to_string())
        .unwrap_or_else(|_| ".".to_string());
    let manifest = format!(
        "[package]\nname = \"{crate_name}-fuzz\"\nversion = \"0.0.0\"\nedition = \"2021\"\npublish = false\n\n\
         [package.metadata]\ncargo-fuzz = true\n\n\
         [dependencies]\nlibfuzzer-sys = \"0.4\"\narbitrary = {{ version = \"1\", features = [\"derive\"] }}\n\
         {crate_name} = {{ path = \"{rel}\" }}\n\n\
         [profile.release]\ndebug = 1\n"
    );
    std::fs::write(fuzz.join("Cargo.toml"), manifest)
        .map_err(|e| FaioError::io(&fuzz.join("Cargo.toml"), e))
}

/// 把"本轮截止"导出给子进程：agent-round 的派活超时与阶段额度都读它，
/// 不再各写一套 `+1800` / `+480`（ADR-0001 I1/I2）。
///
/// 与 `round_timeout()` 走同一个函数（含环境覆盖），保证父进程 kill 与子进程额度同源。
pub fn round_deadline_secs(fuzz_secs: u64, k: u32) -> u64 {
    round_timeout_override().unwrap_or_else(|| round_timeout_secs(fuzz_secs, k))
}

/// 让子进程自己当进程组组长（`pgid == pid`）。
///
/// 没有这一步，超时后只能按 `/proc` 快照逐个 kill 后代：父进程一被回收，
/// `/proc` 里的 PPid 链就断了，`build_cov_*.sh` 拉起的 clang/ar/`sleep 5`
/// 会被 init 收养并继续空转（2026-11-23 实测：轮次 300 s 判降级后，它们又跑了 30 分钟）。
/// 有了独立进程组，[`kill_child_tree`] 一次 `kill(-pgid, SIGKILL)` 就能带走整棵构建树。
///
/// 代价（明确写出）：子进程不再收到终端 Ctrl+C 的前台组信号。campaign 是长跑任务
/// （通常 nohup/systemd 起），而"轮次降级留孤儿"是实测过的真实损失，这里选后者优先。
#[cfg(unix)]
fn own_process_group(cmd: &mut tokio::process::Command) {
    cmd.process_group(0);
}

#[cfg(not(unix))]
fn own_process_group(_cmd: &mut tokio::process::Command) {}

async fn run_ff_env(
    args: &[String],
    envs: &[(&str, String)],
    timeout: std::time::Duration,
    heartbeat: Option<PathBuf>,
) -> Result<bool, FaioError> {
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
    own_process_group(&mut cmd);
    // D19：看门狗。超时视为本轮失败（会写 report 且不写完成标记）。
    // 关键：`cmd.status()` 超时只会丢弃 future，子进程仍然活着并继续写同一个 --base；
    // 必须 spawn 出来、显式 kill、再 wait 回收。
    let mut child = cmd
        .spawn()
        .map_err(|e| FaioError::State(format!("子命令启动失败: {e}")))?;
    // D19 + 心跳看门狗：tokio::time::timeout 只能包住"子进程正常等待"，
    // 对同步死锁/执行器卡死不可靠；用父进程轮询心跳做真正的兜底。
    let stale_after = heartbeat_stale_secs();
    let started = tokio::time::Instant::now();
    // **输出静默看门狗**（2026-11-21 实测）：心跳看门狗看不到"卡在派活前"的死锁 ——
    // 轮级心跳由 ticker 每 30s 照写，而 agent-round 自己一行日志都不出（实测卡了
    // 20+ 分钟：CPU 0、无 socket、无 session）。这里额外盯**父进程 stdout 指向的文件**
    // （campaign 日志）有没有长大：超过 FAIO_SILENCE_SECS（默认 900s）没长一个字节就 kill。
    // 只要 stdout 不是文件（终端/管道），这项自动跳过，不影响交互式使用。
    let silence_after = std::time::Duration::from_secs(
        std::env::var("FAIO_SILENCE_SECS")
            .ok()
            .and_then(|v| v.parse::<u64>().ok())
            .filter(|n| *n > 0)
            .unwrap_or(900),
    );
    let log_path: Option<PathBuf> = std::fs::read_link("/proc/self/fd/1")
        .ok()
        .filter(|p| p.starts_with("/"));
    let mut seen_len: u64 = log_path
        .as_ref()
        .and_then(|p| std::fs::metadata(p).ok())
        .map(|m| m.len())
        .unwrap_or(0);
    // **进度信号不只看日志**（2026-11-22 审计）：长编译（clang 一次 TU 可 10+ 分钟）
    // 期间日志不动，但编排器会往 `state/agent_progress.jsonl` 写"开始/结束"记录。
    // 只看日志会把合法长动作误杀（与"事故 2 超时分层错"同构）。
    // heartbeat 路径是 `<out>/state/heartbeat.json`，据此推出 out 目录。
    let progress_path: Option<PathBuf> = heartbeat
        .as_ref()
        .and_then(|hb| hb.parent())
        .and_then(|state| state.parent())
        .map(|out| out.join("state/agent_progress.jsonl"));
    let mut seen_progress: Option<u128> = progress_path
        .as_ref()
        .and_then(|p| newest_mtime_nanos(p));
    let mut last_growth = tokio::time::Instant::now();
    loop {
        match tokio::time::timeout(std::time::Duration::from_secs(15), child.wait()).await {
            Ok(Ok(status)) => return Ok(status.success()),
            Ok(Err(e)) => return Err(FaioError::State(format!("子命令等待失败: {e}"))),
            Err(_) => {
                if started.elapsed() >= timeout {
                    kill_child_tree(&mut child).await;
                    return Err(FaioError::State(format!(
                        "子命令超时（{}s）：已对子进程所在进程组 SIGKILL 并 wait 回收，本轮判失败",
                        timeout.as_secs()
                    )));
                }
                // 输出静默检查：日志文件没长大 **且** 进度文件没更新 → 判定卡死
                let progress_now = progress_path.as_ref().and_then(|p| newest_mtime_nanos(p));
                let progress_moved = progress_now.is_some() && progress_now != seen_progress;
                if progress_moved {
                    seen_progress = progress_now;
                    last_growth = tokio::time::Instant::now();
                }
                // **有活跃子进程就说明在干活**（2026-11-22 实测）：
                // fuzz 层一个切片 148s、连续几十分钟可能一行日志都不打（没崩溃就没 warn），
                // 而 900s 静默看门狗会把它当死锁杀掉 —— 刚跑的全新 base 第一轮就是这样
                // 被砍在 SP 层（44 分钟静默 → kill）。
                // 判据：campaign 还有后代进程 → 视为"正在跑"，重置静默计时。
                let has_children = child
                    .id()
                    .map(|pid| !descendants_of(pid).is_empty())
                    .unwrap_or(false);
                if has_children {
                    last_growth = tokio::time::Instant::now();
                }
                if let Some(lp) = &log_path {
                    let len = std::fs::metadata(lp).map(|m| m.len()).unwrap_or(seen_len);
                    if len != seen_len {
                        seen_len = len;
                        last_growth = tokio::time::Instant::now();
                    } else if !progress_moved
                        && !has_children
                        && last_growth.elapsed() >= silence_after
                    {
                        kill_child_tree(&mut child).await;
                        return Err(FaioError::State(format!(
                            "子命令 {}s 没有任何输出增长、也没有任何子进程（疑似死锁）：已 kill 子进程及其后代",
                            silence_after.as_secs()
                        )));
                    }
                }
                if let Some(hb) = &heartbeat {
                    if heartbeat_stale(hb, stale_after, started) {
                        kill_child_tree(&mut child).await;
                        return Err(FaioError::State(format!(
                            "子命令心跳停更（>{}s 无更新）：判定卡死，已 kill 子进程及其后代",
                            stale_after.as_secs()
                        )));
                    }
                }
            }
        }
    }
}

/// 从最近一个有完成标记的轮次里读回 `infra_streak`（读不到就是 0）。
///
/// 为什么要读回：基础设施止损（同一轮反复因为环境问题失败）必须跨进程累计，
/// 否则每次重启清零，止损形同虚设。
fn previous_infra_streak(base: &std::path::Path) -> u32 {
    let mut best: Option<(u64, u32)> = None;
    let Ok(rd) = std::fs::read_dir(base) else {
        return 0;
    };
    for e in rd.flatten() {
        let name = e.file_name().to_string_lossy().to_string();
        let Some(num) = name.strip_prefix('r').and_then(|n| n.parse::<u64>().ok()) else {
            continue;
        };
        let p = e.path().join("campaign_round_complete.json");
        let Ok(t) = std::fs::read_to_string(&p) else {
            continue;
        };
        let Ok(v) = serde_json::from_str::<serde_json::Value>(&t) else {
            continue;
        };
        let streak = v.get("infra_streak").and_then(|x| x.as_u64()).unwrap_or(0) as u32;
        if best.map(|(n, _)| num > n).unwrap_or(true) {
            best = Some((num, streak));
        }
    }
    best.map(|(_, s)| s).unwrap_or(0)
}

/// 文件最后修改时间（纳秒）；读不到返回 `None`。
///
/// 用来判断"编排器是否还在推进"：日志与 `state/agent_progress.jsonl`
/// 任意一个在动，就不算卡死。
fn newest_mtime_nanos(path: &std::path::Path) -> Option<u128> {
    let md = std::fs::metadata(path).ok()?;
    let t = md.modified().ok()?;
    t.duration_since(std::time::UNIX_EPOCH).ok().map(|d| d.as_nanos())
}

fn heartbeat_stale_secs() -> std::time::Duration {
    let secs = std::env::var("FAIO_HEARTBEAT_STALE_SECS")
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
    let Some(pid) = child.id() else {
        let _ = child.start_kill();
        let _ = child.wait().await;
        return;
    };
    // **先拍完整棵树，再杀**（2026-11-22 审计）。
    //
    // 旧实现只快照一次、按快照顺序 kill：父进程一死，孩子立刻被 init 收养，
    // PPid 链断开 → 后面那批再也找不到（实测留下过 4 小时孤儿 agent-round）。
    // 先拍整棵树就绕开了重挂问题；深度倒序保证"先杀叶子再杀父"，
    // 不会有新孤儿在中间产生。
    let kids = descendants_of_deep(pid);
    // **整组 SIGKILL**（2026-11-23 实测）：`run_ff_env` 用 `own_process_group` 起子进程，
    // 所以 pgid == pid，一次 `kill(-pgid, SIGKILL)` 就把 `bash build_cov_*.sh`、clang、
    // 链接器、`sleep 5` 这一整棵构建树带走 —— 它们都在组里，不会因为父进程被回收
    // 而变成 /init 的孤儿（旧实现只杀 leader，实测留了 30 分钟空转）。
    //
    // 复用 `faio_exec::process::kill_group`（系统调用）而不是外部 `kill -9 -<pid>`：
    // procps 会把 `-<pid>` 解析成 pid 0，实际发 `kill(0, SIGKILL)` = 杀调用者自己的
    // 整个进程组（`faio-exec/src/process.rs` 有 strace 实测记录）。本 crate 是
    // `#![forbid(unsafe_code)]`，那份带 `// SAFETY:` 的 unsafe 只能留在 faio-exec。
    #[cfg(unix)]
    if is_group_leader(pid) {
        faio_exec::process::kill_group(pid);
    } else {
        // 组号不是自己（不该发生：spawn 时就是 `process_group(0)`）：宁可不发组信号，
        // 也别误杀一个无关进程组。只按 /proc 快照收树。
        tracing::warn!(pid, "子进程不是进程组组长：跳过组信号，只按进程树收");
    }
    // 快照里补刀：自己 `setpgid` 逃出组的那批（faio-exec 的 fuzz/build 子进程就是这样）
    // 收不到组信号，只能按 pid 杀。已随组死掉的跳过，避免刷无意义的 warn。
    let mut killed = 0usize;
    for p in &kids {
        if proc_alive(*p) {
            kill_pid(*p);
            killed += 1;
        }
    }
    // 兜底收掉 leader 自己，并且**一定 wait 回收**（不留僵尸进程）。
    let _ = child.start_kill();
    let _ = child.wait().await;
    if !kids.is_empty() {
        tracing::warn!(
            pid,
            snapshot = kids.len(),
            extra_killed = killed,
            "看门狗：进程树已清理（进程组 SIGKILL + 逃逸后代补刀）"
        );
    }
}

/// 子进程是否真是自己进程组的组长（`pgid == pid`）。
///
/// 组信号必须打准：`kill(-pgid)` 里的 pgid 若不属于我们的子进程，就会误杀无关进程组
/// （`faio-exec/src/process.rs` 记录过 `kill(0, SIGKILL)` 把调用者自己整组干掉的事故）。
/// Linux 上直接读 `/proc/<pid>/stat` 核对；其它 unix 没有 `/proc`，按 spawn 时
/// `process_group(0)` 的契约信任。
#[cfg(target_os = "linux")]
fn is_group_leader(pid: u32) -> bool {
    std::fs::read_to_string(format!("/proc/{pid}/stat"))
        .ok()
        .and_then(|text| {
            let (_, rest) = text.rsplit_once(')')?;
            rest.split_whitespace().nth(2)?.parse::<u32>().ok()
        })
        == Some(pid)
}

#[cfg(all(unix, not(target_os = "linux")))]
fn is_group_leader(_pid: u32) -> bool {
    true
}

/// 进程是否还在（Linux 上 `/proc/<pid>` 存在即算在）。
///
/// 只用于"跳过已随组死掉的 pid"，避免对不存在的进程刷 `kill` 失败 warn；
/// 僵尸也会被当成在——那就多杀一刀，无副作用（它不会再执行）。
#[cfg(target_os = "linux")]
fn proc_alive(pid: u32) -> bool {
    Path::new(&format!("/proc/{pid}")).exists()
}

#[cfg(not(target_os = "linux"))]
fn proc_alive(_pid: u32) -> bool {
    false
}

/// 递归后代 + 按深度倒序（叶子在前），让"先杀叶子"成为默认。
fn descendants_of_deep(root: u32) -> Vec<u32> {
    let flat = descendants_of(root);
    // 深度用 PPid 链重算：一次 /proc 扫描即可
    let mut parent: std::collections::HashMap<u32, u32> = std::collections::HashMap::new();
    if let Ok(it) = std::fs::read_dir("/proc") {
        for e in it.flatten() {
            let Ok(pid) = e.file_name().to_string_lossy().parse::<u32>() else {
                continue;
            };
            let status = std::fs::read_to_string(e.path().join("status")).unwrap_or_default();
            if let Some(ppid) = status
                .lines()
                .find(|l| l.starts_with("PPid:"))
                .and_then(|l| l.split_whitespace().nth(1))
                .and_then(|s| s.parse::<u32>().ok())
            {
                parent.insert(pid, ppid);
            }
        }
    }
    fn depth(pid: u32, parent: &std::collections::HashMap<u32, u32>, root: u32) -> u32 {
        let mut d = 0;
        let mut cur = pid;
        while let Some(&p) = parent.get(&cur) {
            d += 1;
            if p == root || d > 64 {
                break;
            }
            cur = p;
        }
        d
    }
    let mut v: Vec<(u32, u32)> = flat.into_iter().map(|p| (depth(p, &parent, root), p)).collect();
    v.sort_by(|a, b| b.0.cmp(&a.0));
    v.into_iter().map(|(_, p)| p).collect()
}

/// `kill -9 <pid>`，**检查退出码**（旧实现完全忽略，失败也没人知道）。
///
/// 只对**单个** pid 用；进程组走 `faio_exec::process::kill_group`（见 [`kill_child_tree`]）。
fn kill_pid(pid: u32) {
    match std::process::Command::new("kill")
        .args(["-9", &pid.to_string()])
        .status()
    {
        Ok(st) if st.success() => {}
        Ok(st) => tracing::warn!(pid, code = ?st.code(), "kill 未成功（进程可能已退出）"),
        Err(e) => tracing::warn!(pid, error = %e, "kill 命令执行失败"),
    }
}

/// 进程树里所有后代（按 /proc 的 PPid 链）。
///
/// 只看直接子进程不够：fuzz 进程被 faio-exec 放进独立进程组，父进程被 kill 后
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
/// 本进程的二进制 / git 溯源。**只取一次**（`OnceLock`）。
///
/// 为什么必须缓存：manifest 是每轮结束才被重写的。若那时再从 `current_exe()` 现算，
/// 运行中重编过二进制就会写出 `binary: ".../faio (deleted)"`、`binary_sha256: ""`、
/// 以及"写报告那一刻的 git HEAD"——2026-11-28 实测 smoke4 的 manifest 就是这样，
/// 结果它无法证明自己是哪版二进制跑的。
fn provenance_fields() -> serde_json::Value {
    static ONCE: std::sync::OnceLock<serde_json::Value> = std::sync::OnceLock::new();
    ONCE.get_or_init(compute_provenance).clone()
}

fn compute_provenance() -> serde_json::Value {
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
///
/// 三个计数互斥、同源（`round_tally`）：`rounds_completed`（完成）/
/// `rounds_advanced`（推进，degraded+continued）/ `rounds_failed`（没越过本轮）。
/// 机器消费者不要自己再去数 marker，那会重演"三处各自解释同一个字段"。
/// 构建环境 provenance：cmake 版本 + OpenSSL 来源。
///
/// 为什么记（2026-11-29 POCO 首轮）：那一轮的关键事实是"cmake 是 pip --user 装的
/// 3.31.6（系统 3.22 低于 POCO 要求的 3.26）、OpenSSL 来自 conda 而不是 system
/// `libssl-dev`"，但这些只活在会话里 —— 换机器/重跑就静默回退，没人能从账本看出来。
fn build_env_fields(base: &std::path::Path) -> serde_json::Value {
    let cache = base.join("src/build/cmake-build/CMakeCache.txt");
    let text = std::fs::read_to_string(&cache).unwrap_or_default();
    let pick = |key: &str| -> Option<String> {
        text.lines()
            .find(|l| l.starts_with(key))
            .and_then(|l| l.split_once('=').map(|(_, v)| v.trim().to_string()))
            .filter(|v| !v.is_empty() && !v.contains("NOTFOUND"))
    };
    // **用 CMakeCache 里记录的那份 cmake，而不是 PATH 上的**（2026-11-29 复审）：
    // POCO 实际是被 `~/.local/bin`（pip --user 装的 3.31.6）构建的；守护进程启动时若
    // 没带上那个目录，记 `cmake: null` 恰好丢掉想留的 provenance。
    let cmake_path = text
        .lines()
        .find(|l| l.contains("It was generated by CMake:"))
        .and_then(|l| l.split_once("It was generated by CMake:"))
        .map(|(_, v)| v.trim().to_string())
        .filter(|v| !v.is_empty());
    let version_of = |p: &str| -> Option<String> {
        std::process::Command::new(p)
            .arg("--version")
            .output()
            .ok()
            .and_then(|o| String::from_utf8(o.stdout).ok())
            .and_then(|s| s.lines().next().map(|l| l.trim().to_string()))
    };
    let cmake = cmake_path.as_deref().and_then(version_of).or_else(|| version_of("cmake"));
    // **构建输入指纹**：cache 与 compile db 决定 facts 的三项，投毒必须事后可见
    // （2026-11-29 第二轮复审：证据链在这一环不能断）。
    let sha = |p: &std::path::Path| -> Option<String> {
        std::fs::read(p)
            .ok()
            .map(|b| faio_agents::gate::sha256_hex(&b))
    };
    let compile_db = base.join("src/build/compile_commands.json");
    // `-L` 的来源（哪个 CMakeCache 变量、哪个文件、文件 sha256）：没有任何地方
    // 记录"这个 harness 链的是哪个 libssl.so"时，证据链在这一环是断的。
    let prefix_sources = faio_agents::lang::c::tool::cmake_cache_lib_sources(&base.join("src/build"));
    serde_json::json!({
        "cmake": cmake,
        "cmake_path": cmake_path,
        "cmake_cache_present": cache.is_file(),
        "cmake_cache_sha256": sha(&cache),
        "compile_commands_sha256": sha(&compile_db),
        "openssl_ssl_library": pick("OPENSSL_SSL_LIBRARY:FILEPATH"),
        "openssl_crypto_library": pick("OPENSSL_CRYPTO_LIBRARY:FILEPATH"),
        "link_prefix_sources": prefix_sources,
    })
}

fn write_manifest(args: &CampaignArgs, tally: RoundTally) {
    let last = last_marker_time(&args.base);
    let mut manifest = serde_json::json!({
        "crate": args.crate_name,
        "src": args.src.display().to_string(),
        "planned_rounds": args.planned_rounds(),
        "rounds_total": round_dirs(&args.base).len(),
        "rounds_completed": tally.complete,
        "rounds_advanced": tally.advanced,
        "rounds_failed": tally.failed,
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
        // 构建环境（cmake 版本 / OpenSSL 来源）：换机器会静默回退，必须进账本
        obj.insert("build_env".to_string(), build_env_fields(&args.base));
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

/// 一轮的终态分类。**定义只在这里**：manifest 计数、report 文案、续跑判据
/// 共用同一份判定，不允许各自解释 marker 字段。
///
/// 三类互斥，合计恒等于 `round_dirs(base).len()`：
///
/// - `Complete`（完成）：marker `status=complete`。按 `faio_agents::decide_round` 的契约，
///   它意味着三道闸全绿：`measured > 0`；本轮有效 guidance ≥ 3（或显式契约轮
///   `bootstrap_round` / `elite_improved`）；coverage 没降级到挡路
///   （`coverage_degraded && guidances_new == 0` 一律判 degraded，**绝不**算 complete）。
/// - `Advanced`（推进）：marker `status=degraded && continued=true`。本轮**已落终态**、
///   进化链继续——下一轮建立在它的产物之上，不会重做这一轮。但至少有一道闸没过，
///   `reason` 说明是哪一道。它不是"完成"：覆盖率降级 / 传感器故障一旦并进完成数，
///   报告立刻失真（跨轮比较的前提是分母冻结，而降级轮往往连分母都没冻上）。
/// - `Failed`（失败）：其余全部——无 marker（中断/进行中）、marker 坏 JSON、
///   `status=failed|timeout`、`degraded && continued=false`（链在此停下）。
///   **没越过这一轮**：重跑本命令会归档并重做它。
///
/// 为什么**不**把 degraded 也算 complete（2026-11-23 决策）：
/// `/home/wlk/runs/该次运行` 的 r1/r2 是 `coverage_degraded_zero_guidance`
/// （coverage 全槽失败，连 `coverage/denominator.json` 都没生成）：measured=1、
/// 有效变体=0、本轮新 guidance=0。报告里的 `complete 0` 不是"一轮都没成"，
/// 而是"两轮都停在覆盖传感器上"——放宽 complete 只会把这个真故障埋进成功数。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RoundOutcome {
    Complete,
    Advanced,
    Failed,
}

impl RoundOutcome {
    /// 只认 marker 的两个字段：`status`（`None` = 无 marker / 坏 JSON）与 `continued`。
    fn of(status: Option<&str>, continued: bool) -> Self {
        match status {
            Some("complete") => RoundOutcome::Complete,
            // `continued=false` 的 degraded 是"链在这个点停下"的证据（续跑会重做），
            // 不能算越过这一轮的"推进"。
            Some("degraded") if continued => RoundOutcome::Advanced,
            _ => RoundOutcome::Failed,
        }
    }

    /// 链是否已越过这一轮（= 续跑会跳过它）。`Failed` 必须重做。
    fn moved_on(self) -> bool {
        !matches!(self, RoundOutcome::Failed)
    }

    fn label(self) -> &'static str {
        match self {
            RoundOutcome::Complete => "完成",
            RoundOutcome::Advanced => "推进",
            RoundOutcome::Failed => "失败",
        }
    }
}

/// `rN/campaign_round_complete.json` 解析结果（一次读取，替代原来的多次重复 parse）。
struct MarkerState {
    status: String,
    continued: bool,
    reason: String,
    target_commit: Option<String>,
    /// 生成这一轮时的环境指纹（旧标记没有这个字段 → `None`）。
    env_digest: Option<String>,
}

fn marker_state(base: &Path, n: u32) -> Option<MarkerState> {
    let text = std::fs::read_to_string(
        base.join(format!("r{n}"))
            .join("campaign_round_complete.json"),
    )
    .ok()?;
    let v: serde_json::Value = serde_json::from_str(&text).ok()?;
    Some(MarkerState {
        status: v.get("status").and_then(|s| s.as_str())?.to_string(),
        continued: v
            .get("continued")
            .and_then(|x| x.as_bool())
            .unwrap_or(false),
        reason: v
            .get("reason")
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .to_string(),
        target_commit: v
            .get("target_commit")
            .and_then(|x| x.as_str())
            .map(|x| x.to_string()),
        // 环境指纹（2026-11-25）：换编译器/换依赖前缀后旧轮不能被"源码没变"跳过。
        env_digest: v
            .get("env_digest")
            .and_then(|x| x.as_str())
            .map(|x| x.to_string()),
    })
}

fn round_outcome(base: &Path, n: u32) -> RoundOutcome {
    match marker_state(base, n) {
        Some(m) => RoundOutcome::of(Some(&m.status), m.continued),
        None => RoundOutcome::Failed,
    }
}

/// 轮次计数（三类互斥，`total()` = 轮目录数）。
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct RoundTally {
    complete: u32,
    advanced: u32,
    failed: u32,
}

impl RoundTally {
    fn total(self) -> u32 {
        self.complete + self.advanced + self.failed
    }
}

/// 从盘上的 marker 现算，**不**读 manifest：manifest 可能是上一版二进制写的
/// （`/home/wlk/runs/该次运行` 实测：manifest 没有 `rounds_advanced` 字段，
/// 报告因此写成"推进 0"，而盘上两轮都是 `degraded+continued`）。
fn round_tally(base: &Path) -> RoundTally {
    let mut t = RoundTally::default();
    for n in round_dirs(base) {
        match round_outcome(base, n) {
            RoundOutcome::Complete => t.complete += 1,
            RoundOutcome::Advanced => t.advanced += 1,
            RoundOutcome::Failed => t.failed += 1,
        }
    }
    t
}

/// 落在给定分类里的轮次原因直方图（按出现次数降序、同数按字典序），
/// 用于 report 的"推进原因"：**必须**能看出推进轮到底是"还在长"还是"传感器坏了"。
fn outcome_reasons(base: &Path, want: RoundOutcome) -> Vec<(String, u32)> {
    let mut map: std::collections::BTreeMap<String, u32> = std::collections::BTreeMap::new();
    for n in round_dirs(base) {
        if round_outcome(base, n) != want {
            continue;
        }
        let reason = marker_state(base, n)
            .map(|m| m.reason)
            .filter(|r| !r.is_empty())
            .unwrap_or_else(|| "(no reason)".to_string());
        *map.entry(reason).or_insert(0) += 1;
    }
    let mut out: Vec<(String, u32)> = map.into_iter().collect();
    out.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    out
}

/// report 的「推进原因」小节：把 `Advanced` 轮的原因按类聚合并附人读注解。
/// 没有推进轮时返回 `None`（不往报告里塞空小节）。
///
/// 为什么必须有：`推进 N` 单独一个数字会被读成"成功 N"。`该次运行` 的两轮推进
/// 实际是 `coverage_degraded_zero_guidance`（coverage 全槽失败），必须当场写明。
fn outcome_reason_block(base: &Path) -> Option<String> {
    let reasons = outcome_reasons(base, RoundOutcome::Advanced);
    if reasons.is_empty() {
        return None;
    }
    let mut s = String::from("\n**推进原因**（这些轮没有完成，不能当成功读）：\n");
    for (reason, count) in reasons {
        let kind = classify_degraded(&reason);
        let warn = if kind == DegradedKind::CapabilityOutage {
            "⚠ "
        } else {
            ""
        };
        s.push_str(&format!("- {warn}`{reason}` ×{count}：{}\n", kind.note()));
    }
    Some(s)
}

pub async fn run(args: CampaignArgs) -> Result<(), FaioError> {
    // 自调用必须用稳定快照，见 exe() 的注释。
    std::env::set_var("FAIO_RUN_BASE", &args.base);
    std::fs::create_dir_all(&args.base).map_err(|e| FaioError::io(&args.base, e))?;
    // 计数由盘上 marker 现算（见 `round_tally`）：启动时也要能说清"历史跑成什么样"。
    write_manifest(&args, round_tally(&args.base));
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
    // **workspace 成员 → 上溯到根**（2026-11-28 salvo 实测）：成员用
    // `{ workspace = true }` 继承版本/edition，单拷成员必然 "failed to find a workspace root"。
    let src_root = workspace_root_of(&args.src).unwrap_or_else(|| args.src.clone());
    if src_root != args.src {
        println!(
            "[campaign] --src 是 workspace 成员，改用 workspace 根 {}",
            src_root.display()
        );
    }
    // 语言探测：没有 Cargo.toml 但有 .c/.h 源文件 → 按 C 处理。
    // Rust 项目一定先命中 Cargo.toml，所以下面的分支对它恒为假。
    let c_project = !args.src.join("Cargo.toml").is_file() && has_c_sources(&args.src);

    if !work_src.join("Cargo.toml").is_file() && !stamp.is_file() {
        copy_tree(&args.src, &work_src)?;
        println!("[campaign] 工作副本：{}（源树只读）", work_src.display());
        let _ = std::fs::write(&stamp, format!("{src_sha}\n"));
    }
    // G4：干净 crate 没有 fuzz bundle——自动 bootstrap（此前要人手工 cargo fuzz init，
    // 且报错文案指向永远不会被派出的 BuilderAgent）。
    if c_project {
        // C 项目：不跑 cargo fuzz init，只要建好 agent 能写的两个目录。
        for d in ["harnesses", "build"] {
            std::fs::create_dir_all(work_src.join(d))
                .map_err(|e| FaioError::State(format!("建 {d}/ 失败: {e}")))?;
        }
        println!("[campaign] C 项目：已准备 harnesses/ 与 build/");
    } else if !work_src.join("fuzz/Cargo.toml").is_file() && is_virtual_workspace(&work_src) {
        // virtual workspace：没有 root package，`cargo fuzz init` 必然失败。
        // 找 `--crate` 对应的成员，手工建 fuzz 工程（依赖路径指到成员目录）。
        let Some(member) = workspace_member(&work_src, &args.crate_name) else {
            return Err(FaioError::State(format!(
                "workspace 里找不到包 `{}`：`--crate` 要填成员的 package 名（不是目录名）",
                args.crate_name
            )));
        };
        bootstrap_workspace_fuzz(&work_src, &member, &args.crate_name)?;
        println!(
            "[campaign] workspace 模式：已手工 bootstrap fuzz 工程（member={}）",
            member.display()
        );
    } else if work_src.join("fuzz/Cargo.toml").is_file() {
        // **已有 fuzz 工程**：依赖集是别人定的，先校验目标身份再花钱。
        preflight_existing_fuzz(&work_src, &args.base, &args.crate_name)?;
    } else if !work_src.join("fuzz/Cargo.toml").is_file() {
        let out = tokio::process::Command::new("cargo")
            .arg("+nightly")
            .arg("fuzz")
            .arg("init")
            .current_dir(&work_src)
            .output()
            .await
            .map_err(|e| FaioError::State(format!("cargo fuzz init 启动失败: {e}")))?;
        if !out.status.success() {
            return Err(FaioError::State(format!(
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
    if !c_project && !rustdoc_json.is_file() {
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
    // infra 单独一条 streak：`zero_measured`/`no_campaign` 这类"没跑成"
    // 不能算进"没进展"（2026-11-19 评审 P1-9）
    // **infra_streak 必须跨进程持久化**（2026-11-22 审计 P0-6）：
    // 原来每次启动都从 0 开始 → 基础设施止损在重启后清零，
    // 一个每轮都挂基础设施的目标可以无限重试。
    let mut infra_streak: u32 = previous_infra_streak(&args.base);
    let (mut degraded_streak, mut unmeasured_streak, mut blind_streak) =
        initial_streaks(&args.base);
    // 轮数上限：必须和 `planned_rounds()` 同源。
    //
    // 历史 bug：这里按**墙钟**判（`elapsed >= total_secs`），而显示与报告用的是
    // `total / (fuzz_secs + 240)`。两者不一致 → 日志里出现 "R2/1 start"
    // （第 2 轮 / 共 1 轮），而且真的继续烧钱（2026-11-14 实测多跑一轮 43 万 token）。
    let planned = args.planned_rounds();
    if let Some(p) = planned {
        println!("[campaign] 计划 {p} 轮（--total-secs / --fuzz-secs）");
    }
    for n in 1..=u32::MAX {
        if let Some(p) = planned {
            if n > p {
                println!("[campaign] 已达计划轮数 {p}，停止");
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
        // 续跑判定：sha 一致、且本轮**已越过**（`RoundOutcome::moved_on`，即
        // complete 或 degraded+continued）才跳过；其它情况一律删标记重跑。
        // 这两件事必须互斥——上一版把两段叠在一起，出现了"先打印跳过、再删标记"。
        if marker.is_file() {
            let state = marker_state(&args.base, n);
            let outcome = match state.as_ref() {
                Some(s) => RoundOutcome::of(Some(&s.status), s.continued),
                None => RoundOutcome::Failed,
            };
            let same_sha = state
                .as_ref()
                .and_then(|s| s.target_commit.as_deref())
                .map(|s| s == current_sha.as_str())
                .unwrap_or(false);
            // 环境指纹（2026-11-25）：源码没变但编译器/依赖前缀换了 → 不能跳过。
            // 旧标记没有这个字段（`None`）时按"无法判断"处理，保持老 base 的续跑语义。
            let current_env = env_digest_of(&args.src, &args.base.join("src/build"));
            let same_env = state
                .as_ref()
                .and_then(|s| s.env_digest.as_deref())
                .map(|d| d == current_env)
                .unwrap_or(true);
            if same_sha && same_env && outcome.moved_on() {
                println!(
                    "[campaign] R{n} 已{}且源树未变（sha 一致），跳过",
                    outcome.label()
                );
                if frozen_denominator.is_none() {
                    let d = out.join("coverage/denominator.json");
                    if d.is_file() {
                        frozen_denominator = Some(d);
                    }
                }
                continue;
            }
            // 源码一致但环境指纹不同（编译器/依赖前缀变了）：不复用旧轮证据。
            if same_sha && !same_env {
                println!(
                    "[campaign] R{n} 环境指纹变了（编译器或依赖前缀不同）：重跑该轮，不复用旧证据"
                );
            }
            match (&state, same_sha) {
                // 已越过本轮但源树变了：重做（否则旧产物会被当成本轮结果）。
                (Some(_), false) => println!(
                    "[campaign] R{n} 标记存在但源树 sha 已变（或标记损坏）：重跑该轮"
                ),
                // 没越过本轮（链停了 / 判失败 / 无 status）：必须重跑。
                (Some(s), true) => println!(
                    "[campaign] R{n} 没越过本轮（status={}，continued={}）：重跑该轮",
                    s.status, s.continued
                ),
                (None, _) => println!("[campaign] R{n} 标记损坏（读不出 status）：重跑该轮"),
            }
            let _ = std::fs::remove_file(&marker);
        }
        // 失败轮根本没有 marker：归档必须覆盖所有"没越过本轮的轮"。
        // 已越过（完成/推进）的轮在上面 continue 跳过；否则旧 harnesses/ 会被当成本轮产物。
        if let Some(archived) = archive_attempt(&args.base, n, &out) {
            println!("[campaign] R{n} 上一 attempt 已移到 {}", archived.display());
        } else if out.exists() {
            // 归档失败仍继续 = 旧 harness 冒充本轮产物；宁可停下。
            return Err(FaioError::State(format!(
                "R{n} 归档上一 attempt 失败且目录仍存在：拒绝在脏目录继续"
            )));
        }
        std::fs::create_dir_all(&out).map_err(|e| FaioError::io(&out, e))?;

        std::fs::create_dir_all(out.join("inputs/prev_guidance"))
            .map_err(|e| FaioError::io(&out, e))?;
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
                match v.get("source_path").and_then(|x| x.as_str()) {
                    Some(p) if std::path::Path::new(p).is_file() => {
                        println!("[campaign] 本轮加载精英：{p}");
                        elite_env.push(("FAIO_ELITE_HARNESS", p.to_string()));
                    }
                    Some(p) => println!(
                        "[campaign] WARN 精英丢失：elite.json 指向的文件不存在 → {p}（本轮退化为独立生成）"
                    ),
                    None => println!("[campaign] WARN 精英丢失：elite.json 没有 source_path"),
                }
            }
        }
        let rustdoc_env: Vec<(&str, String)> = if rustdoc_json.is_file() {
            vec![("FAIO_RUSTDOC_JSON", rustdoc_json.display().to_string())]
        } else {
            vec![]
        };
        // **把 coverage 超时导出给子进程**（ADR-0001 Phase 1）：
        // driver 侧按 TU 数推导出 1800s，但以前只写日志，agent-round 拿到的是
        // 自己那套 480s/300s 默认值 → 命令还在跑，派活侧先判死（7/7 轮实测）。
        let cov_secs = coverage_timeout(&out, &work_src).as_secs().to_string();
        // 同一个来源导出给子进程：派活超时/阶段额度都读它，不再各写 +1800 / +480。
        std::env::set_var(
            "FAIO_ROUND_DEADLINE_SECS",
            round_deadline_secs(args.fuzz_secs, args.k).to_string(),
        );
        std::env::set_var("FAIO_COVERAGE_TIMEOUT_SECS", &cov_secs);
        let frozen_env: Vec<(&str, String)> = frozen_denominator
            .iter()
            .map(|d| ("FAIO_FROZEN_DENOMINATOR", d.display().to_string()))
            .collect();
        let round_deadline = round_timeout(&args);
        // **构建/基础设施类失败可重试**（2026-11-21 评审 P0-1）：
        // 一次 build.sh 失败 = 一整轮作废（v14 实测 56 万 token 白烧）。
        // 只对"这一轮根本没跑起来"（reason 以 `build_failed:` 开头）给机会，
        // 且不吃轮次编号；业务失败（zero_measured / no_new_harness …）
        // 各有自己的 streak 预算，不在此列。
        let mut infra_attempt = 0u32;
        // 上一次构建失败的**错误签名**：签名不变说明重试没有新信息，不必再烧一轮。
        let mut last_build_sig: Option<String> = None;
        let ok = loop {
            infra_attempt += 1;
            // **无条件清掉上一 attempt 的 verdict**（2026-11-21 评审 P2）：
            // 重试保留现场，若不清，上一次（或 resume 之前）留下的 `build_failed:`
            // 会被当成这一次的失败原因 —— "构建成功但随后超时"会被误判成构建失败，
            // 再重试两次；resume 场景下第一次 attempt 同样会读到旧文件。
            let _ = std::fs::remove_file(out.join("round_verdict.json"));
            let attempt = run_ff_env(
            &[
                "agent-round".to_string(),
                "--crate".to_string(),
                args.crate_name.clone(),
                "--src".to_string(),
                work_src.display().to_string(),
                "--out".to_string(),
                out.display().to_string(),
                "--lang".to_string(),
                args.lang.clone(),
                "--k".to_string(),
                args.k.to_string(),
                "--slices".to_string(),
                args.slices.max(1).to_string(),
                "--fuzz-secs".to_string(),
                args.fuzz_secs.to_string(),
                "--agent-epochs".to_string(),
                args.agent_epochs.to_string(),
                "--manager-epochs".to_string(),
                args.manager_epochs.to_string(),
                "--max-round-tokens".to_string(),
                args.max_round_tokens.to_string(),
                // 父进程被外部 kill 时，孩子自己也退（见 main.rs::watch_parent）。
                "--parent-pid".to_string(),
                std::process::id().to_string(),
            ],
            &[frozen_env.clone(), elite_env.clone(), rustdoc_env.clone()].concat(),
            round_deadline,
            Some(out.join("state/heartbeat.json")),
            )
            .await;
            // **环境被权限挡住**：子进程已经写好 `state/env_blocked.json`。
            // 这时必须**立刻停整个 campaign**，而不是按"本轮失败"重试/推进 ——
            // 否则会把"机器没配好"记成"目标这轮没跑出结果"，白烧 repair 与 token。
            let blocked = out.join("state/env_blocked.json");
            if blocked.is_file() {
                if let Ok(text) = std::fs::read_to_string(&blocked) {
                    println!("[campaign] 环境被阻塞，需要宿主权限；已停止（不计入目标失败）");
                    println!("{text}");
                }
                let summary = std::fs::read_to_string(&blocked)
                    .ok()
                    .and_then(|t| serde_json::from_str::<serde_json::Value>(&t).ok())
                    .and_then(|v| v.get("summary").and_then(|s| s.as_str()).map(String::from))
                    .unwrap_or_else(|| "构建需要宿主权限".to_string());
                return Err(FaioError::EnvBlocked {
                    path: blocked,
                    summary,
                });
            }
            // **`Ok(false)`（正常退出但退出码非 0）也是失败**（2026-11-27 现场）：
            // 旧实现只把 `Err`（超时/看门狗/启动失败）当失败，`Ok(false)` 直接 break，
            // 于是 `build_failed` 的重试分支永远走不到。
            let (child_ok, spawn_err) = match attempt {
                Ok(v) => (v, None),
                Err(e) => (false, Some(e)),
            };
            if !child_ok {
                // 失败都要落 report（缺测记 null），并读回机器可读 verdict。
                let _ = write_report(&args);
            }
            let reason = if child_ok {
                String::new()
            } else {
                round_failure_reason(&out)
            };
            match decide_attempt(child_ok, &reason, infra_attempt) {
                AttemptVerdict::Done => break true,
                AttemptVerdict::Retry => {
                    // 构建脚本这一轮没跑通：保留现场（不删 out），先重试本轮。
                    // **不吃轮次编号**，因为这一轮根本没有任何测量结果。
                    // **同签名不再重试**：再跑一次同样的脚本只会得到同样的错，
                    // 那不是"重试"，是烧 token（终止依据是证据，不是次数）。
                    if last_build_sig.as_deref() == Some(reason.as_str()) {
                        println!(
                            "[campaign] R{n} 构建失败且错误签名未变（{}），停止重试本轮",
                            reason.lines().next().unwrap_or("")
                        );
                        break false;
                    }
                    println!(
                        "[campaign] R{n} 构建失败（{}），第 {infra_attempt}/{BUILD_RETRIES} 次重试本轮",
                        reason.lines().next().unwrap_or("")
                    );
                    last_build_sig = Some(reason.clone());
                    continue;
                }
                AttemptVerdict::Fail => {
                    // 超时/看门狗/启动失败：留下机器可读的 verdict 再抛原始错误。
                    if let Some(e) = spawn_err {
                        let verdict = serde_json::json!({
                            "status": "timeout",
                            "reason": if reason.is_empty() {
                                format!("agent-round 超时或被看门狗终止：{e}")
                            } else {
                                reason
                            },
                            "stage": "Timeout",
                            "marker_eligible": false,
                        });
                        let _ =
                            faio_store::atomic_write_json(&out.join("round_verdict.json"), &verdict);
                        return Err(e);
                    }
                    break false;
                }
            }
        };
        if !ok {
            let _ = write_report(&args);
            return Err(FaioError::State(format!(
                "R{n} 的 agent-round 失败；已写 report.md（缺测记 null）；已完成的轮次保留，可重跑本命令续跑"
            )));
        }
        // 失败轮（round_status=failed 或 marker_eligible=false）不许写完成标记：
        // 否则续跑会把它当成功跳过，永远没有修复机会。
        let rr = std::fs::read_to_string(out.join("round_report.md")).unwrap_or_default();
        if !round_marker_eligible(&out) {
            let _ = write_report(&args);
            return Err(FaioError::State(format!(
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
            "--lang".to_string(),
            args.lang.clone(),
        ];
        if let Some(den) = &frozen_denominator {
            cov.push("--denominator".to_string());
            cov.push(den.display().to_string());
        }
        // coverage 是“下一轮指导”，不是本轮 finding 的前置；失败/全槽崩溃时降级继续，
        // 否则真实的 confirmed 会被 coverage 单点故障挡在 marker 之外（验收 P1-1）。
        // **超时按 TU 数推导**（2026-11-23）：写死 300 s 会把大目标那种 12–20 分钟的
        // 覆盖率构建判成"降级"，然后留一堆空转子进程（见 `coverage_timeout_for`）。
        let cov_timeout = coverage_timeout(&out, &work_src);
        let cov_ok = run_ff(&cov, cov_timeout).await.unwrap_or(false);
        if !cov_ok {
            tracing::warn!(
                round = n,
                "faio coverage 失败/无可用槽位：本轮继续做 findings，覆盖记 null"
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
            return Err(FaioError::State(format!(
                "R{n} 的 faio findings 失败；已写 report.md；不写完成标记"
            )));
        }

        // **每轮重生成人读报告**（2026-11-24 实测）：报告原来只在 campaign 退出时写一次，
        // r1 的 finding 已入账本而 findings-report.md 还是几个小时前的旧文件。
        // 报告是"当前累计"的视图，必须跟着每轮走；失败只告警，不影响本轮结论。
        if let Err(e) = crate::findings_report::run(crate::findings_report::ReportArgs {
            base: args.base.clone(),
        }) {
            tracing::warn!(error = %e, round = n, "findings-report 重新生成失败（不影响本轮）");
        }

        // 进化选择：读 attribution 与各 harness 的固定分母覆盖，选出本轮最优。
        select_elite(&args, n)?;

        // D18：跨轮总预算。用尽即显式停止（写 report，返回错误码，不静默继续）。
        //
        // **必须先把本轮的完成标记写掉再返回**（2026-11-21 实测）：原来这个检查
        // 在 marker 之前，于是"这一轮全部成功、只是预算刚好用尽"的轮次**没有标记** →
        // 下次 resume 判定它未完成 → 整轮重做（r3 因此被重跑了一遍，白烧约 200 万 token）。
        let used = sum_round_tokens(&args.base);
        if let Some(budget) = args.total_budget {
            if used >= budget {
                let status = std::fs::read_to_string(out.join("round_verdict.json"))
                    .ok()
                    .and_then(|t| serde_json::from_str::<serde_json::Value>(&t).ok())
                    .and_then(|v| v.get("status").and_then(|s| s.as_str()).map(|s| s.to_string()))
                    .unwrap_or_else(|| "complete".to_string());
                let body = serde_json::json!({
                    "round": n,
                    "status": status,
                    "continued": false,
                    "reason": "budget_exhausted",
                    "completed_at": chrono_now(),
                });
                let _ = faio_store::atomic_write_json(
                    &out.join("campaign_round_complete.json"),
                    &body,
                );
                let _ = write_report(&args);
                return Err(FaioError::State(format!(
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
        // 收敛判据 v2 的执行点（默认关；`FAIO_REQUIRE_PLATEAU=1` 才生效）。
        // 关着时行为与历史逐字节一致；打开后「还有 measured 槽没收敛」→ 本轮 degraded。
        let (marker_status, verdict_reason) =
            if plateau_required(&args.lang) && marker_status == "complete" {
                match unplateaued_slots(&out) {
                    Some(bad) => {
                        println!(
                            "[campaign] R{n} 覆盖未收敛（{bad}）：按 degraded 收尾（FAIO_REQUIRE_PLATEAU=1）"
                        );
                        ("degraded".to_string(), "plateau_unreached".to_string())
                    }
                    None => (marker_status, verdict_reason),
                }
            } else {
                (marker_status, verdict_reason)
            };
        let kind = classify_degraded(&verdict_reason);
        // 未判定（guidance 不可测）不是“没进展”，不计入停链 streak。
        let unmeasured_next = if marker_status == "degraded" && kind == DegradedKind::Unmeasured {
            unmeasured_streak + 1
        } else {
            unmeasured_streak
        };
        // 传感器故障单独一条 streak：**不能**算进「没进展」，否则一次 coverage
        // 抖动会同时消耗掉两次进化机会。默认给 2 轮 blind（产物还在，只是没引导）。
        let blind_next = if marker_status == "degraded" && kind == DegradedKind::CapabilityOutage {
            blind_streak + 1
        } else {
            blind_streak
        };
        // 基础设施 streak：`zero_measured`/`no_campaign` 这类"没跑成"单独计数，
        // 不能算进"没进展"（否则一次基础设施抖动会消耗两次进化机会）。
        let infra_next = if marker_status == "degraded" && kind == DegradedKind::Infra {
            infra_streak + 1
        } else {
            infra_streak
        };
        let can_continue = marker_status == "degraded"
            && match kind {
                DegradedKind::Progressing => true,
                DegradedKind::NoProgress => degraded_streak < 2,
                DegradedKind::Unmeasured => unmeasured_next < 3,
                DegradedKind::CapabilityOutage => blind_next <= 2,
                // 基础设施没跑成：给 2 次机会（重试时应当带扰动，而不是原样重做）
                DegradedKind::Infra => infra_next < 3,
                // 契约没满足：不消耗任何 streak，允许继续
                DegradedKind::Contract => true,
                // 方向不可达：也不是"没进展"，不消耗 streak（2026-11-22 架构审计）
                DegradedKind::Infeasible => true,
                DegradedKind::Other => false,
            };
        let marker_body = serde_json::json!({
            "round": n,
            "status": marker_status,
            "continued": can_continue,
            "reason": verdict_reason,
            // **写"这一轮结束后的计数"**，不是进入本轮时的旧值（2026-11-22 验收 B4）：
            // 原来 complete 轮把上一轮的旧 infra_streak 写进 marker，
            // 重启后从陈旧基数继续算，一次抖动就可能停链。
            "degraded_streak": if marker_status == "complete" {
                0
            } else if kind == DegradedKind::NoProgress {
                degraded_streak + 1
            } else {
                degraded_streak
            },
            "unmeasured_streak": unmeasured_next,
            "blind_streak": blind_next,
            "infra_streak": if marker_status == "complete" {
                0
            } else {
                infra_next
            },
            "denominator": frozen_denominator.as_ref().map(|p| p.display().to_string()),
            "target_commit": target_commit,
            // 环境指纹：下次续跑要求"源码 + 环境"都一致才复用本轮的证据。
            "env_digest": env_digest_of(&args.src, &args.base.join("src/build")),
            "completed_at": chrono_now(),
        });
        // **必须原子写**（2026-11-22 审计 P0-4）：半截 JSON 会让下次读成"空标记"，
        // 于是整轮重做、台账被清零。仓库里 `faio_store::atomic_write_json` 就是干这个的。
        faio_store::atomic_write_json(&marker, &marker_body).map_err(|e| {
            FaioError::State(format!("写完成标记失败（{}）: {e}", marker.display()))
        })?;
        write_manifest(&args, round_tally(&args.base));
        if marker_status != "complete" {
            if can_continue {
                match kind {
                    // 还在长：不计入任何 streak（否则"连着涨"会被当成"连着没进展"）。
                    DegradedKind::Progressing => {
                        unmeasured_streak = 0;
                    }
                    DegradedKind::NoProgress => {
                        degraded_streak += 1;
                        unmeasured_streak = 0;
                    }
                    DegradedKind::Unmeasured => unmeasured_streak = unmeasured_next,
                    DegradedKind::CapabilityOutage => blind_streak = blind_next,
                    DegradedKind::Infra => infra_streak = infra_next,
                    // 契约没满足不算"没进展"：不动任何 streak
                    DegradedKind::Contract => {}
                    // 方向不可达也不算"没进展"（第三态）：不动任何 streak
                    DegradedKind::Infeasible => {}
                    DegradedKind::Other => {}
                }
                let tag = if kind == DegradedKind::Progressing {
                    "覆盖仍在增长，不计入失败"
                } else {
                    "按方向池继续下一轮"
                };
                println!(
                    "[campaign] R{n} degraded（{verdict_reason}）：{tag}（连续 degraded={degraded_streak}/2，unmeasured={unmeasured_streak}/3）"
                );
                continue;
            }
            let _ = write_report(&args);
            if kind == DegradedKind::Unmeasured && unmeasured_next >= 3 {
                return Err(FaioError::State(format!(
                    "R{n} 连续 {unmeasured_next} 轮 guidance 增量不可测：判定为度量管线故障（不是没有进展）；检查各轮 inputs/prev_guidance 与 harness_*_guidance.md 的 branches=+N 回填，修好后再续跑"
                )));
            }
            if kind == DegradedKind::Other {
                // fail-closed，但**不许静默**：未知原因必须被显式登记，
                // 否则下一个新 reason 又会以「默认致命」的方式吃掉一整轮。
                return Err(FaioError::State(format!(
                    "R{n} 的 degraded 原因 `{verdict_reason}` 未分级：按 fail-closed 停止进化链，                     但这不代表「没有进展」。请把它显式加进 classify_degraded                     （NoProgress / Unmeasured / CapabilityOutage 三选一）后再续跑"
                )));
            }
            return Err(FaioError::State(format!(
                "R{n} 状态为 {marker_status}（{verdict_reason}），停止进化链；重跑本命令会归档并重做该轮"
            )));
        }
        degraded_streak = 0;
        unmeasured_streak = 0;
        blind_streak = 0;
        infra_streak = 0;

        println!(
            "[campaign] ==== R{n}/{} end ====",
            args.planned_rounds()
                .map(|x| x.to_string())
                .unwrap_or_else(|| "∞".into())
        );
    }

    write_report(&args)
}

/// 把各槽的 `ub_sightings.json` 汇总成轮级文件，并附到 round_report.md。
///
/// 2026-11-22：UBSan 改成 recover 后不再产生 crash artifact，
/// `artifact → triage → findings` 那条链看不到它；每槽已经写了文件，
/// 但如果没人读，就又是一份 `suspected_crashes.json`（只写不读的死文件）。
fn aggregate_ub_sightings(base: &std::path::Path) {
    let Ok(rd) = std::fs::read_dir(base) else {
        return;
    };
    let mut rounds: Vec<std::path::PathBuf> = rd
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .and_then(|n| n.strip_prefix('r'))
                .and_then(|n| n.parse::<u64>().ok())
                .is_some()
        })
        .collect();
    rounds.sort();
    for out in rounds {
        let Ok(fz) = std::fs::read_dir(out.join("fuzzers")) else {
            continue;
        };
        let mut merged: std::collections::BTreeMap<String, u64> = std::collections::BTreeMap::new();
        let mut slots = 0u32;
        for e in fz.flatten() {
            let p = e.path().join("ub_sightings.json");
            let Ok(text) = std::fs::read_to_string(&p) else {
                continue;
            };
            let Ok(v) = serde_json::from_str::<serde_json::Value>(&text) else {
                continue;
            };
            if let Some(m) = v.get("ub_sites").and_then(|x| x.as_object()) {
                slots += 1;
                for (k, n) in m {
                    let c = n.as_u64().unwrap_or(0);
                    *merged.entry(k.clone()).or_insert(0) += c;
                }
            }
        }
        if merged.is_empty() {
            continue;
        }
        let state = out.join("state");
        let _ = std::fs::create_dir_all(&state);
        let payload = serde_json::json!({
            "slots": slots,
            "sites": merged,
        });
        let dst = state.join("ub_sightings.json");
        let _ = faio_store::atomic_write_json(&dst, &payload);

        // 附到 round_report.md（存在才追加；独立小节，避免污染既有 key=value 段）
        let rp = out.join("round_report.md");
        if let Ok(mut text) = std::fs::read_to_string(&rp) {
            if !text.contains("## UB 观测") {
                text.push_str("\n## UB 观测（recover 模式无 crash artifact，未确认复现）\n\n");
                let mut items: Vec<(&String, &u64)> = merged.iter().collect();
                items.sort_by(|a, b| b.1.cmp(a.1));
                for (site, n) in items.iter().take(20) {
                    text.push_str(&format!("- `{site}`：{n} 次\n"));
                }
                let _ = std::fs::write(&rp, text);
            }
        }
    }
}

/// 把各槽的 `crash_fingerprints.json`（重放口径）汇总成轮级文件，并附到 round_report.md。
///
/// 为什么必须有读者：`inputs`（输入数）与 `unique_fingerprints`（证据数）是两个量，
/// 只在 JSON 里躺着没人读，报告就仍然只会写"618 个 artifact"。
/// 这里同时把 `probed` / `probe_coverage` 打出来 —— 唯一指纹数是"探了 256/618"得到的
/// 还是"探了 8 个就下结论"，必须一眼可见。
fn aggregate_fingerprints(base: &std::path::Path) {
    let Ok(rd) = std::fs::read_dir(base) else {
        return;
    };
    let mut rounds: Vec<std::path::PathBuf> = rd
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .and_then(|n| n.strip_prefix('r'))
                .and_then(|n| n.parse::<u64>().ok())
                .is_some()
        })
        .collect();
    rounds.sort();
    for out in rounds {
        let Ok(fz) = std::fs::read_dir(out.join("fuzzers")) else {
            continue;
        };
        let mut lanes: Vec<(String, serde_json::Value)> = Vec::new();
        for e in fz.flatten() {
            let p = e.path().join("crash_fingerprints.json");
            let Ok(text) = std::fs::read_to_string(&p) else {
                continue;
            };
            let Ok(v) = serde_json::from_str::<serde_json::Value>(&text) else {
                continue;
            };
            let id = v
                .get("harness")
                .and_then(|x| x.as_str())
                .unwrap_or_default()
                .to_string();
            lanes.push((id, v));
        }
        if lanes.is_empty() {
            // **0 崩溃轮次也要在 .md 里留下口径**：否则读者看不出"口径已生效"，
            // 只会看到整节消失（smoke4 这类干净轮就是这种情况）。
            let rp = out.join("round_report.md");
            if let Ok(mut text) = std::fs::read_to_string(&rp) {
                if !text.contains("## 崩溃证据口径") {
                    text.push_str(
                        "\n## 崩溃证据口径（重放取证）\n\n\
                         本轮无崩溃输入：`crash_inputs = 0`、`evidence_status = none`（没有账本，\
                         不是漏写；`null` 表示\"有输入但不可加总\"）。\n",
                    );
                    let _ = std::fs::write(&rp, text);
                }
            }
            continue;
        }
        lanes.sort_by(|a, b| a.0.cmp(&b.0));
        let state = out.join("state");
        let _ = std::fs::create_dir_all(&state);
        let payload = serde_json::json!({
            "lanes": lanes
                .iter()
                .map(|(id, v)| serde_json::json!({
                    "harness": id,
                    "inputs": v.get("inputs"),
                    "unique_fingerprints": v.get("unique_fingerprints"),
                    "probed": v.get("probed"),
                    "unparsed": v.get("unparsed"),
                    "probe_coverage": v.get("probe_coverage"),
                    "stop_reason": v.get("stop_reason"),
                }))
                .collect::<Vec<_>>(),
        });
        let _ = faio_store::atomic_write_json(&state.join("crash_fingerprints.json"), &payload);

        let rp = out.join("round_report.md");
        if let Ok(mut text) = std::fs::read_to_string(&rp) {
            if !text.contains("## 崩溃证据口径") {
                text.push_str(
                    "\n## 崩溃证据口径（重放取证）\n\n\
                     `crash_inputs` 是落盘崩溃证据的**输入数**；`证据数` 只统计被重放探测到的\n\
                     崩溃解析出的唯一指纹，是**下界**、**不是独立缺陷数**，不能与输入数相加或互换。\n\
                     `证据数=null` 表示该槽有崩溃输入但没有可比账本。\n\n\
                     | harness | crash_inputs | 证据数 | crashed_probes | probe_total | probe_coverage | stop_reason |\n\
                     |---|---|---|---|---|---|---|\n",
                );
                for (id, v) in &lanes {
                    let num = |k: &str| {
                        v.get(k)
                            .and_then(|x| x.as_u64())
                            .map(|n| n.to_string())
                            .unwrap_or_else(|| "null".to_string())
                    };
                    let cov = v
                        .get("probe_coverage")
                        .and_then(|x| x.as_f64())
                        .map(|f| format!("{f:.3}"))
                        .unwrap_or_else(|| "null".to_string());
                    let reason = v
                        .get("stop_reason")
                        .and_then(|x| x.as_str())
                        .unwrap_or("-");
                    text.push_str(&format!(
                        "| {id} | {} | {} | {} | {} | {} | {} |\n",
                        num("inputs"),
                        num("unique_fingerprints"),
                        num("crashed_probes"),
                        num("probe_total"),
                        cov,
                        reason
                    ));
                }
                let _ = std::fs::write(&rp, text);
            }
        }
    }
}

fn write_report(args: &CampaignArgs) -> Result<(), FaioError> {
    aggregate_ub_sightings(&args.base);
    aggregate_fingerprints(&args.base);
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

    // 轮次计数直接从盘上 marker 现算：manifest 可能是**上一版二进制**写的
    //（`/home/wlk/runs/该次运行` 实测：manifest 没有 `rounds_advanced`，报告会静默写成"推进 0"）。
    let tally = round_tally(&args.base);
    debug_assert_eq!(
        tally.total(),
        round_dirs(&args.base).len() as u32,
        "三态必须覆盖全部轮目录（否则就是丢轮）"
    );
    let mut md = format!(
        "# campaign 报告\n\n- crate: `{}`\n- 源码: `{}`\n- 轮数: {}（完成 {} / 推进 {} / 失败 {}）\n- 轮次口径（三类互斥，合计 = 轮目录数）:\n  - 完成：三道闸全绿——`measured>0`、本轮有效 guidance ≥ 3（或契约轮 `bootstrap_round` / `elite_improved`）、coverage 没降级到挡路（`coverage_degraded && guidances_new==0` 必判 degraded）；\n  - 推进：本轮已落终态、进化链继续（下一轮建立在它的产物之上，不会重做），但至少一道闸没过。原因见下方「推进原因」，**不要读成成功**；\n  - 失败：没越过本轮——无终态标记（中断/进行中）、标记损坏、判 failed，或 degraded 且 `continued=false`（链在此停下）。重跑本命令会归档并重做。\n- K: {}，每轮 fuzz {}s，单轮预算 {} tokens\n- 分母: {}\n- 分母口径：**参与并集的 harness 链接进二进制的分支并集**，不是 crate 全量分支；冻结后跨轮/跨 harness 比较才成立。\n\n",
        args.crate_name,
        args.src.display(),
        tally.total(),
        tally.complete,
        tally.advanced,
        tally.failed,
        args.k,
        args.fuzz_secs,
        args.max_round_tokens,
        if all_have_denominator {
            "crate 级冻结（第 1 轮确定，后续复用）"
        } else {
            "未冻结（有轮次缺分母，不可跨轮比较；冻结那次是第 1 个真正测到覆盖的轮）"
        }
    );
    md.push_str("| 轮 | 状态 | measured | 有效变体 | tokens(归属) | tokens(预算) | llm_error | 分母 | 覆盖(并集/分母) | 覆盖(最好单路) | triage | findings |\n|---|---|---|---|---|---|---|---|---|---|---|---|\n");
    for (n, st, m, v, t, b, e, d, u, c, tr, f) in &rows {
        md.push_str(&format!(
            "| r{n} | {st} | {m} | {v} | {t} | {b} | {e} | {d} | {u} | {c} | {tr} | {f} |\n"
        ));
    }
    md.push_str("\n> `覆盖(并集/分母)` 括号里的“分母外N”是已覆盖但不在冻结分母中的分支（后续轮新链接进来的代码）；它不计入分子，避免把不可比的分支算成进展。\n");
    if let Some(block) = outcome_reason_block(&args.base) {
        md.push_str(&block);
    }
    if tally.failed > 0 {
        let failed: Vec<u32> = round_dirs(&args.base)
            .into_iter()
            .filter(|n| round_outcome(&args.base, *n) == RoundOutcome::Failed)
            .collect();
        md.push_str(&format!(
            "\n**失败轮**：{failed:?} 没有越过本轮（无终态标记/判失败/链停）；下次运行会归档到 attempts/ 并重做。\n"
        ));
    }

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
    if std::env::var("FAIO_ALLOW_ZERO_GAIN").map(|v| v == "1").unwrap_or(false) {
        md.push_str("\n**零增益放行**：本轮链以 `FAIO_ALLOW_ZERO_GAIN=1` 运行；零增量轮不会被判 degraded，但 round_report 仍记录 `+0` 消费。\n");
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
    // **契约合规率**（2026-11-26 复核）：从每轮 `state/contract_check.json` 与
    // `state/contract_gate.jsonl` 汇总，让"提示词改得有没有用"可审计，而不是 grep 日志。
    let (contract_total, contract_ok_n, contract_none_n, contract_rejected) =
        contract_compliance(&args.base);
    if contract_total > 0 {
        md.push_str(&format!(
            "\n- 契约合规（最近一轮）：{contract_ok_n}/{contract_total} 点名 INIT 通过（`INIT: 1:none` 单列 {contract_none_n} 条）；软门拒绝 exits={contract_rejected}（不通过的 harness 的 findings 降为「harness 契约违约」档）\n"
        ));
    }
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
    md.push_str("\n> 断点续跑：再次运行同一命令时，**已越过本轮**（完成 `status=complete`，或推进 `status=degraded && continued=true`）且源树 sha 未变的轮次会被跳过；其余（失败/链停/标记损坏）会归档到 `attempts/` 并重做。\n");
    let path: PathBuf = args.base.join("report.md");
    std::fs::write(&path, md.as_bytes()).map_err(|e| FaioError::io(&path, e))?;
    println!("[campaign] 报告：{}", path.display());
    println!("{md}");
    Ok(())
}

/// 选择本轮最优个体：覆盖分支数优先，其次 execs；崩溃/未测的不能当选。
/// 写 elite.json（下一轮作为 slot 0 输入）与 lineage.jsonl（可归因）。
/// 精英候选的排序键：覆盖 → 新颖性 → 执行数（同轮同预算 = 速度）→ 行数越短越好。
///
/// 后两项是为了防止「覆盖没涨、harness 越来越臃肿」：
/// 2026-11-16 实测 webp 精英 435 行只有 187 exec/s，而 354 行版本 26 exec/s——
/// 速度必须进评价函数，否则剪枝与防膨胀都没有依据。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Rank {
    effective: u64,
    novelty: u64,
    execs: u64,
    lines: u64,
}

impl Rank {
    fn better_than(&self, other: &Rank) -> bool {
        (self.effective, self.novelty, self.execs, u64::MAX - self.lines)
            > (
                other.effective,
                other.novelty,
                other.execs,
                u64::MAX - other.lines,
            )
    }
}

/// 池里的一个个体：一份 harness + 它的覆盖证据。
///
/// `hit_set` 里含 harness 自身的分支（`harness_0001.c:109:7`）——算独特贡献时
/// 必须滤掉，否则每个 harness 都"天然独特"。见 `crate_hits`。
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct PoolEntry {
    pub harness_id: String,
    /// 历史轮次的 harness 源文件（绝对路径）。可以指向 r3/harnesses/h0001.c。
    pub source_path: String,
    pub corpus_path: String,
    pub round: u32,
    pub covered: u64,
    pub banked: u64,
    pub effective: u64,
    pub execs: u64,
    /// `covered` 是否来自 edges 兜底（量纲不同，不进棘轮基线）。
    #[serde(default)]
    pub covered_from_edges: bool,
    /// libFuzzer 的 `cov:`（= edges）。
    ///
    /// **与 `covered` 是不同单位**：`covered` 是 llvm-cov 分支 ∩ 冻结分母，
    /// `edges` 是 libFuzzer 自己数的边。`elite_improved` 必须同口径比较，
    /// 所以两边都要留（2026-11-19 评审 P0：7449 edges > 1155 branches 恒真）。
    #[serde(default)]
    pub edges: u64,
    pub hit_set: std::collections::BTreeSet<String>,
    /// 上次当母体的轮次；-1 表示从未。用于轮换。
    #[serde(default = "minus_one")]
    pub last_parent_round: i64,
}

fn minus_one() -> i64 {
    -1
}

impl PoolEntry {
    /// 只保留**库侧**分支：滤掉 harness 自己的行。
    pub fn crate_hits(&self) -> std::collections::BTreeSet<String> {
        self.hit_set
            .iter()
            .filter(|e| !e.contains("harness_") && !e.contains("/harnesses/"))
            .cloned()
            .collect()
    }
}

pub fn pool_path(base: &Path) -> std::path::PathBuf {
    base.join("state/pool.json")
}

/// 读池；不存在时从 `elite.json` 迁移出**只有一个成员**的池（向后兼容）。
pub fn read_pool(base: &Path) -> Vec<PoolEntry> {
    if let Ok(text) = std::fs::read_to_string(pool_path(base)) {
        if let Ok(v) = serde_json::from_str::<Vec<PoolEntry>>(&text) {
            return v;
        }
    }
    // 迁移：老状态只有单精英
    let Some(old) = read_elite_json(base) else {
        return Vec::new();
    };
    let hit_set: std::collections::BTreeSet<String> = old
        .get("hit_set")
        .and_then(|v| v.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|x| x.as_str().map(|s| s.to_string()))
                .collect()
        })
        .unwrap_or_default();
    if hit_set.is_empty() {
        return Vec::new();
    }
    vec![PoolEntry {
        // 旧 elite.json 没有 covered_unit：按 covered_branches > 0 推断量纲
        covered_from_edges: old
            .get("covered_unit")
            .and_then(|v| v.as_str())
            .map(|u| u == "edges")
            .unwrap_or(false),
        // 旧 elite.json 没有 edges（本字段当天才加）→ 用 covered 兜底，
        // 让 elite_improved 至少不会因为缺字段就恒判「未改进」。
        edges: old.get("edges").and_then(|v| v.as_u64()).unwrap_or(0),
        harness_id: old
            .get("harness_id")
            .and_then(|v| v.as_str())
            .unwrap_or("?")
            .to_string(),
        source_path: old
            .get("source_path")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string(),
        corpus_path: old
            .get("corpus_path")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string(),
        round: old.get("round").and_then(|v| v.as_u64()).unwrap_or(0) as u32,
        covered: old
            .get("covered_branches")
            .and_then(|v| v.as_u64())
            .unwrap_or(0),
        banked: old.get("banked_branches").and_then(|v| v.as_u64()).unwrap_or(0),
        effective: old
            .get("covered_branches")
            .and_then(|v| v.as_u64())
            .unwrap_or(0)
            + old.get("banked_branches").and_then(|v| v.as_u64()).unwrap_or(0),
        execs: old.get("execs").and_then(|v| v.as_u64()).unwrap_or(0),
        hit_set,
        last_parent_round: old.get("round").and_then(|v| v.as_u64()).unwrap_or(0) as i64,
    }]
}

/// 合并：候选 ∪ 旧池 → 保留 m 个，并选出本轮母体。
///
/// 淘汰顺序：**独特贡献低**的先走（同分再比有效覆盖）。
/// 这保证"总数低但覆盖了别人没有的区域"的个体不会被总数大的重复个体挤掉。
pub fn merge_pool(
    pool: Vec<PoolEntry>,
    cands: Vec<PoolEntry>,
    m: usize,
    round: u32,
) -> (Vec<PoolEntry>, Option<PoolEntry>) {
    // 同 id 的候选替换池内旧记录（同一个 harness 被重新测量过，以新的为准）
    let mut all: Vec<PoolEntry> = Vec::new();
    for c in cands {
        all.push(c);
    }
    // 身份是 (round, harness_id)，不是 harness_id：
    // id 每轮从 0001 重来，只按 id 去重会把历史血脉整条顶掉（评审 H4）。
    // 只有"同一轮的同一个 id"（重跑场景）才需要被候选替换。
    for old in pool {
        if !all
            .iter()
            .any(|c| c.harness_id == old.harness_id && c.round == old.round)
        {
            all.push(old);
        }
    }
    if all.is_empty() {
        return (Vec::new(), None);
    }
    // 独特贡献相对**整个种群**算
    let hits: Vec<std::collections::BTreeSet<String>> =
        all.iter().map(|e| e.crate_hits()).collect();
    let uniques = unique_contributions(&hits);
    let mut rows: Vec<(usize, u64)> = uniques
        .iter()
        .enumerate()
        .map(|(i, u)| (i, *u))
        .collect();
    // 排序：独特贡献降序 → 有效覆盖降序 → 轮次降序（新的优先）
    rows.sort_by(|a, b| {
        uniques[b.0]
            .cmp(&uniques[a.0])
            .then(all[b.0].effective.cmp(&all[a.0].effective))
            .then(all[b.0].round.cmp(&all[a.0].round))
    });
    // 保留规则：unique>0 优先占位；unique==0 最多留 1 个（代表共享覆盖）。
    // 不填满也没关系——两个零贡献成员彼此冗余，占槽位是浪费。
    let min_pct = pool_min_unique_pct();
    let mut keep: Vec<usize> = Vec::new();
    let mut kept_negligible = false;
    for (i, u) in rows.iter() {
        let covered = all[*i].covered;
        // 副本判据：独享 0 条，或独享占自身覆盖不足 min_pct%
        let negligible = *u == 0 || (covered > 0 && *u * 100 < covered * min_pct);
        if negligible {
            if kept_negligible {
                continue;
            }
            kept_negligible = true;
        }
        keep.push(*i);
        if keep.len() >= m.max(1) {
            break;
        }
    }
    // 收紧：只要存在"非副本"成员，副本一个都不留（池允许不满）。
    let is_real = |i: usize| {
        let u = uniques[i];
        let c = all[i].covered;
        u > 0 && (c == 0 || u * 100 >= c * min_pct)
    };
    if keep.iter().any(|i| is_real(*i)) {
        keep.retain(|i| is_real(*i));
    }
    if keep.is_empty() {
        if let Some((i, _)) = rows.first() {
            keep.push(*i);
        }
    }

    // 母体：保持池内顺序（已按独特贡献排好），在 top-2 里挑最久没当过母体的
    let kept: Vec<PoolEntry> = keep.iter().map(|i| all[*i].clone()).collect();
    let top = kept.len().min(2);
    // 平手时取**靠前**的那个（kept 已按独特贡献降序，靠前 = 更独特）。
    // 反例（2026-11-16 lcms R7）：两个都从未当过母体时会平手，
    // 旧写法 Reverse(i) 取了排后面的（独享 16%），放着独享 40% 的不用。
    let parent_idx = (0..top)
        .min_by_key(|i| (kept[*i].last_parent_round, *i))
        .unwrap_or(0);
    let mut parent = kept[parent_idx].clone();
    parent.last_parent_round = round as i64;
    let mut out = kept;
    if let Some(slot) = out.iter_mut().find(|e| e.harness_id == parent.harness_id) {
        slot.last_parent_round = round as i64;
    }
    (out, Some(parent))
}

/// 入池的最低独享比例（百分比）。默认 2%：
/// 独享边少于自身覆盖 2% 的个体视为"副本"，不占池容量。
///
/// 实测依据（2026-11-16 lcms-pool）：3 个成员里 2 个只独享 1%（2-3 条边），
/// 合计贡献 5 条新边却占了池的 2/3 容量。
pub fn pool_min_unique_pct() -> u64 {
    std::env::var("FAIO_POOL_MIN_UNIQUE_PCT")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(2)
}

/// 池容量：m。默认 3（平衡"多条血脉"与"每条都能轮到"）。
pub fn pool_size() -> usize {
    std::env::var("FAIO_POOL_SIZE")
        .ok()
        .and_then(|v| v.parse::<usize>().ok())
        .filter(|n| *n > 0)
        .unwrap_or(3)
}

/// 把池里的历史成员直接写成 `elite.json`（有意切换血脉时用）。
/// 推进"饱和"计数（连续几轮边际增益很小）。
///
/// **必须与"是否换精英"解耦**：原来它只在写新精英时更新，
/// 于是棘轮冻住精英 → 计数永不涨 → 剪枝永不触发 → banked 恒 0
/// → effective 恒低于现任 → 精英永不换。剪枝是唯一能合法换掉精英的通道。
fn update_saturation(base: &std::path::Path, novelty: u64) {
    let st = base.join("state");
    let _ = std::fs::create_dir_all(&st);
    let gain: u64 = std::env::var("FAIO_PRUNE_GAIN")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(8);
    let streak_path = st.join("saturation.json");
    let mut streak: u32 = std::fs::read_to_string(&streak_path)
        .ok()
        .and_then(|t| serde_json::from_str::<serde_json::Value>(&t).ok())
        .and_then(|v| v.get("streak").and_then(|x| x.as_u64()))
        .unwrap_or(0) as u32;
    if novelty <= gain {
        streak += 1;
    } else {
        streak = 0;
    }
    let body = serde_json::json!({
        "streak": streak,
        "last_novelty": novelty,
        "gain_threshold": gain,
    });
    let _ = std::fs::write(
        &streak_path,
        serde_json::to_vec_pretty(&body).unwrap_or_default(),
    );
    if streak >= 2 {
        let _ = std::fs::write(st.join("saturated.json"), b"{}");
    }
}

pub fn write_elite_from_pool(
    base: &Path,
    round: u32,
    e: &PoolEntry,
) -> Result<(), FaioError> {
    let hits: Vec<&String> = e.hit_set.iter().collect();
    // 水位只增不减：换血脉换到更低的个体时，历史最高水位必须保留，
    // 否则下一次否决的锚会跟着降低（5% 逐相位单调侵蚀）。
    let prev_hwm = read_elite_json(base)
        .and_then(|v| v.get("covered_hwm").and_then(|x| x.as_u64()))
        .unwrap_or(0);
    let elite = serde_json::json!({
        "round": round,
        "harness_id": e.harness_id,
        "source_path": e.source_path,
        "corpus_path": e.corpus_path,
        "lineage": format!("r{}#{}", e.round, e.harness_id),
        // 池条目可能来自 edges 兜底 → 同样标注量纲
        "covered_branches": if e.covered_from_edges { 0 } else { e.covered },
        "covered_unit": if e.covered_from_edges { "edges" } else { "branches" },
        // **edges 必须一起写**：`elite_improved` 拿 libFuzzer 的 `cov:`（edges）
        // 跟 covered_branches（分支）比是量纲错误，恒为真（评审 P0）。
        // 两边都用 edges 才能判"本轮是否真的比精英强"。
        "edges": e.edges,
        "banked_branches": e.banked,
        "novelty": 0,
        "novelty_kind": "lineage_switch",
        "execs": e.execs,
        "hit_set": hits,
        "schema_version": 2,
        "covered_hwm": e.covered.max(prev_hwm),
        "cycle_phase": "lineage_switch",
        "reign": 1,
        "decision": serde_json::json!({
            "round": round,
            "primary": "lineage_switch",
            "winner": e.harness_id,
            "reason": "lineage_switch",
            "margin": 0,
            "band_hit": false,
        }),
        "switched_from_pool": true,
    });
    let path = base.join("elite.json");
    faio_store::atomic::atomic_write(
        &path,
        serde_json::to_vec_pretty(&elite).unwrap_or_default().as_slice(),
    )
    .map_err(|err| FaioError::state(format!("写 elite.json 失败: {err}")))?;
    println!(
        "[campaign] R{round} 切换血脉：母体 = harness_{}（来自 r{}，覆盖 {}）",
        e.harness_id, e.round, e.covered
    );
    Ok(())
}

/// 每个候选的**独特贡献**：只被它覆盖、其它候选都没覆盖的边数。
///
/// 用途：轮末入池/淘汰按这个排，而不是按总覆盖排。
/// 按总覆盖淘汰会把"总数低但覆盖了别人没有的区域"的血脉杀掉，
/// 池子退化成单精英（实测 webp r6/r7 的 Jaccard 0.90/0.91 就是这么来的）。
pub fn unique_contributions(hits: &[std::collections::BTreeSet<String>]) -> Vec<u64> {
    use std::collections::BTreeMap;
    // 每条边被几个候选覆盖
    let mut count: BTreeMap<&str, usize> = BTreeMap::new();
    for h in hits {
        for e in h {
            *count.entry(e.as_str()).or_insert(0) += 1;
        }
    }
    hits.iter()
        .map(|h| {
            h.iter()
                .filter(|e| count.get(e.as_str()).copied().unwrap_or(0) == 1)
                .count() as u64
        })
        .collect()
}

/// 同上，但把"池内已有成员"也算进对照面：
/// 独特贡献应当相对**整个种群**（候选 ∪ 池），不只是本轮候选。
pub fn unique_against(
    hits: &[std::collections::BTreeSet<String>],
    pool: &[std::collections::BTreeSet<String>],
) -> Vec<u64> {
    use std::collections::BTreeMap;
    let mut count: BTreeMap<&str, usize> = BTreeMap::new();
    for h in pool.iter().chain(hits.iter()) {
        for e in h {
            *count.entry(e.as_str()).or_insert(0) += 1;
        }
    }
    hits.iter()
        .map(|h| {
            h.iter()
                .filter(|e| count.get(e.as_str()).copied().unwrap_or(0) == 1)
                .count() as u64
        })
        .collect()
}

/// 本轵每 lane 的执行观测（来自 `state/lane_samples.jsonl`）。
///
/// 只干两件事：判断各 lane 的**实际** fork 是否相等（编排层下发的是上限，
/// 执行层会按实测 RSS 重算，重的 lane 可能被降到 min 以下），以及把冠军的
/// 资源账写进 `elite.json` v2。
#[derive(Debug, Clone, Default)]
struct LaneStat {
    fork_max: u32,
    /// **fork × 该片实测秒数** 的总和。判"资源是否对等"必须用它，不能用峰值：
    /// A 方案按片改 fork，`8/8/8/8` 与 `8/2/2/2` 的峰值都是 8，但后者 CPU 只有
    /// 前者的约 44%（2026-11-30 评审：用峰值会把不公平的比较**认证成公平**）。
    fork_secs: u64,
    execs: u64,
    wall_secs: u64,
    covered: u64,
}

fn lane_stats(out: &Path, round: u32) -> std::collections::BTreeMap<String, LaneStat> {
    let mut map: std::collections::BTreeMap<String, LaneStat> = std::collections::BTreeMap::new();
    let Ok(text) = std::fs::read_to_string(out.join("state/lane_samples.jsonl")) else {
        return map;
    };
    for line in text.lines() {
        let Ok(sample) = serde_json::from_str::<faio_core::policy::LaneSample>(line) else {
            continue;
        };
        if sample.round != round {
            continue;
        }
        // 只认 SP 层；`Global` 是已删除的旧快照，没有 harness 身份。
        let faio_core::policy::LaneId::Sp { harness } = sample.lane else {
            continue;
        };
        let e = map.entry(harness).or_default();
        // 同一轮被重跑时账本是 append-only：fork 取最大（历史片的最大实际值），
        // covered 取最大（末值），wall 累加（总墙钟）。
        e.fork_max = e.fork_max.max(sample.fork);
        e.fork_secs = e
            .fork_secs
            .saturating_add(u64::from(sample.fork).saturating_mul(sample.elapsed_real_secs.max(1)));
        e.execs = e.execs.max(sample.execs);
        e.wall_secs += sample.elapsed_real_secs;
        e.covered = e.covered.max(sample.covered);
    }
    map
}

/// 资源是否对等：按 **fork×秒总量** 判，不按峰值。
///
/// 峰值口径会把 `8/8/8/8` 与 `8/2/2/2` 判成同一资源（都是 max=8），
/// 从而让一次约 2 倍 CPU 差的选举在账本里"看起来公平"（2026-11-30 评审）。
fn forks_uniform_by_secs(fork_secs: &[u64]) -> bool {
    fork_secs.len() >= 2 && fork_secs.windows(2).all(|w| w[0] == w[1])
}

/// 本轮是否 Election 相位（`orchestrator` 写进 `budget_decision.json`）。
///
/// 返回 `None` = 旧 run 没有该字段 → 选举闸门不过 → 退回存量覆盖判据。
fn election_phase_of(out: &Path) -> Option<bool> {
    let text = std::fs::read_to_string(out.join("state/budget_decision.json")).ok()?;
    let v: serde_json::Value = serde_json::from_str(&text).ok()?;
    v.get("election_phase").and_then(|x| x.as_bool())
}

/// 冻结分母的站点总数（band 的 headroom 夹子用；0 = 未知）。
fn denominator_total(out: &Path) -> u64 {
    let Ok(text) = std::fs::read_to_string(out.join("coverage/denominator.json")) else {
        return 0;
    };
    let Ok(v) = serde_json::from_str::<serde_json::Value>(&text) else {
        return 0;
    };
    v.get("branches")
        .and_then(|b| b.as_array())
        .map(|a| a.len() as u64)
        .unwrap_or(0)
}

/// 血脉标识：该 harness 自己的 `fuzzers/fuzzer_{id}/lineage.json` 的 `lineage` 字段。
///
/// 空串 = 取不到（新槽未写 lineage 时）。调用方按"从未当选"处理。
fn candidate_lineage(out: &Path, id: &str) -> String {
    std::fs::read_to_string(layout::fuzzer_of(out, id).join("lineage.json"))
        .ok()
        .and_then(|t| serde_json::from_str::<serde_json::Value>(&t).ok())
        .and_then(|v| {
            v.get("lineage")
                .and_then(|x| x.as_str())
                .map(|s| s.to_string())
        })
        .unwrap_or_default()
}

/// 轮转欠账：每个血脉距上次当选过了几轮（从未当选 = 当前轮号）。
///
/// 只读 `lineage.jsonl`；旧条目没有 `lineage` 字段就跳过（不给凭空欠账）。
fn lineage_debt(base: &Path, round: u32) -> std::collections::BTreeMap<String, u32> {
    let mut last: std::collections::BTreeMap<String, u32> = std::collections::BTreeMap::new();
    let Ok(text) = std::fs::read_to_string(base.join("lineage.jsonl")) else {
        return last;
    };
    for line in text.lines() {
        let Ok(v) = serde_json::from_str::<serde_json::Value>(line) else {
            continue;
        };
        let (Some(l), Some(r)) = (
            v.get("lineage").and_then(|x| x.as_str()),
            v.get("round").and_then(|x| x.as_u64()),
        ) else {
            continue;
        };
        last.insert(l.to_string(), r as u32);
    }
    last.into_iter()
        .map(|(k, r)| (k, round.saturating_sub(r)))
        .collect()
}

/// 保留现任时刷新决策账本。
///
/// 只改 `reign`/`decision`/`schema_version`，**不动** `round`/`hit_set`/
/// `covered_branches`/`source_path`/`corpus_path` —— 那些是下一轮继续用的基线。
fn refresh_elite_decision(base: &Path, decision: serde_json::Value) -> Result<(), FaioError> {
    let path = base.join("elite.json");
    let Ok(text) = std::fs::read_to_string(&path) else {
        return Ok(());
    };
    let Ok(mut v) = serde_json::from_str::<serde_json::Value>(&text) else {
        return Ok(());
    };
    let Some(obj) = v.as_object_mut() else {
        return Ok(());
    };
    let reign = obj.get("reign").and_then(|x| x.as_u64()).unwrap_or(0);
    obj.insert("reign".to_string(), serde_json::json!(reign + 1));
    obj.insert("schema_version".to_string(), serde_json::json!(2));
    obj.insert("decision".to_string(), decision);
    faio_store::atomic_write_json(&path, &v)
        .map_err(|e| FaioError::state(format!("刷新 elite.json 决策失败: {e}")))?;
    Ok(())
}

fn select_elite(args: &CampaignArgs, round: u32) -> Result<(), FaioError> {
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
    // **量纲守卫**（2026-11-20 评审 3.2）：
    // elite.json 的 `covered_unit` 若为 "edges"，说明上一轮用的是兜底值，
    // 与今年的 branches 不同量纲 → **跳过覆盖回归判定**，只允许正常换人。
    // 否则 `800(branches) < 7793(edges)` 会让精英永久冻结。
    let old_unit_is_edges = old
        .as_ref()
        .and_then(|v| v.get("covered_unit"))
        .and_then(|v| v.as_str())
        .map(|u| u == "edges")
        .unwrap_or(false);
    if old_unit_is_edges {
        tracing::warn!(
            "上一轮精英的 covered 是 edges 兜底值（量纲不同）：本轮跳过覆盖回归判定"
        );
    }

    // **棘轮口径**（2026-11-19 对照实验结论）：
    //
    // 原来的 `hit_set ∩ 冻结分母` 有两个硬缺陷：
    //   ① 分母 8193 里约 510 条在当前构建里**根本不存在**（实测当前构建只有 7683 条分支）
    //   ② `src/` 是共享工作树、每轮重编，r3 的 1155 已无法复现（同一 harness+corpus
    //      今天重算是 725，不是 1155）—— 跨轮 covered 比较在数学上不成立
    //
    // 改用 libFuzzer 的 `cov:`（edges）：同构建内可比，且实测对预算不敏感
    // （120s/857K execs → 7280；300s/2.41M execs → 7398，3 倍预算只差 1.6%）。
    //
    // `FAIO_RATCHET_METRIC=covered` 可切回旧口径做 A/B。
    // **已回退为 covered**（2026-11-19 复盘）：改 edges 是错的 ——
    // 它把精英从 r3 的 1155 分支换成 r11 的 791 分支（覆盖退 31%），
    // 而"终于换人了"看起来像进展。edges 饱和稳定只说明它**对预算不敏感**，
    // 不说明它代表"覆盖了更多代码"。保留开关供实验，默认 covered。
    let ratchet_metric = std::env::var("FAIO_RATCHET_METRIC")
        .unwrap_or_else(|_| "covered".to_string());
    let use_edges = ratchet_metric == "edges";
    let elite_edges = old
        .as_ref()
        .and_then(|v| v.get("edges"))
        .and_then(|v| v.as_u64())
        .unwrap_or_else(|| {
            // 迁移：旧 elite.json 没有 edges 字段（本字段 2026-11-19 才加）。
            // 从它自己那一轮的 attribution.md 里把 edges 找回来，否则 edges 口径
            // 会因为基线缺失而退回旧的 covered 口径（等于没改）。
            let (er, eh) = old
                .as_ref()
                .and_then(|v| {
                    Some((
                        v.get("round").and_then(|x| x.as_u64())? as u32,
                        v.get("harness_id").and_then(|x| x.as_str())?.to_string(),
                    ))
                })
                .unwrap_or((0, String::new()));
            if er == 0 || eh.is_empty() {
                return 0;
            }
            let att = args.base.join(format!("r{er}")).join("attribution.md");
            let Ok(text) = std::fs::read_to_string(&att) else {
                return 0;
            };
            for line in text.lines() {
                // | 0001 | Measured | 611908 | 7238 | 20785 | ...
                if !line.starts_with(&format!("| {eh} ")) {
                    continue;
                }
                let cols: Vec<&str> = line.split('|').map(|s| s.trim()).collect();
                if let Some(v) = cols.get(4).and_then(|s| s.parse::<u64>().ok()) {
                    tracing::info!(
                        round = er,
                        harness = %eh,
                        edges = v,
                        "从 attribution.md 迁移 elite 的 edges 基线"
                    );
                    return v;
                }
            }
            0
        });
    let old_covered = if use_edges && elite_edges > 0 {
        elite_edges
    } else if !old_hits.is_empty() {
        // 旧口径：denominator 的 branch-site 集合大小
        old_hits.len() as u64
    } else {
        old.as_ref()
            .and_then(|v| v.get("covered_branches"))
            .and_then(|v| v.as_u64())
            .unwrap_or(0)
    };
    // 候选的对应值：edges 口径下用 cand.edges，否则用 effective（covered+banked）
    let cand_metric = move |c: &Cand| -> u64 {
        if use_edges {
            c.edges
        } else {
            c.effective
        }
    };

    #[derive(Clone)]


    struct Cand {
        id: String,
        /// 准入时被判"浅"（入口边覆盖不足 / 状态跨不出去）。浅 harness 可以跑、
        /// 可以有 finding，但**不得当选精英**（2026-11-30 评审 P2）。
        shallow: bool,
        covered: u64,
        /// 剪枝轮里主动卸掉、但历史上覆盖过的分支数（不参与 fuzz，只参与记账）。
        banked: u64,
        /// 有效覆盖 = covered + banked（棘轮与排序都用它）。
        effective: u64,
        novelty: u64,
        execs: u64,
        /// libFuzzer 的 `cov:`（edges）——与 `covered` 不同单位，供 elite_improved 同口径比较。
        edges: u64,
        /// **`covered` 是不是 edges 兜底值**（2026-11-20 评审 3.1）。
        ///
        /// 覆盖率不可用时会用 attribution 的 edges 兜底（否则整轮判空、链断）。
        /// 但 edges 与"分支站点数"是**不同量纲**，一旦混进 `covered_branches`
        /// 就会让棘轮永久错位：R1 兜底写入 7793(edges)，R2 覆盖率恢复后
        /// 真分支只有 ~800 → `800 < 7793` → 精英**永远不再更换**。
        covered_is_edges: bool,
        /// harness 源码行数（同覆盖下越短越好，防膨胀）。
        lines: u64,
        hits: std::collections::BTreeSet<String>,
    }

    /// 从该槽的 attribution 行里取 libFuzzer `cov:`（edges）。
    ///
    /// 为什么不复用 `covered`：`covered` 是 llvm-cov 分支 ∩ 冻结分母，
    /// `edges` 是 libFuzzer 自己的边计数——不同量纲，混比会让
    /// `elite_improved` 恒真（7449 > 1155）。
    fn edges_of(id: &str, out: &std::path::Path) -> u64 {
        let p = out.join("attribution.md");
        let Ok(text) = std::fs::read_to_string(&p) else {
            return 0;
        };
        for line in text.lines() {
            // | 0001 | Measured | 655215 | 7449 | 22882 | ...
            if !line.starts_with(&format!("| {id} ")) {
                continue;
            }
            let cols: Vec<&str> = line.split('|').map(|s| s.trim()).collect();
            if let Some(v) = cols.get(4).and_then(|s| s.parse::<u64>().ok()) {
                return v;
            }
        }
        0
    }
    let mut best: Option<Cand> = None;
    // 池化需要**全部**候选（不只是最好的那个）才能算独特贡献。
    let mut all_cands: Vec<Cand> = Vec::new();
    let mut empty_slots: Vec<String> = Vec::new();
    // 覆盖率「未测量」的槽：既不是空转，也不能参与覆盖排序。
    let mut unknown_slots: Vec<String> = Vec::new();
    // 崩得极快的槽（execs<200 且 crashes>0）：前置条件嫌疑，不参选。
    let mut suspect_slots: Vec<String> = Vec::new();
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
        // **前置条件嫌疑不参选**（2026-11-25 专家复核 H2）：表头是
        // `| harness | 状态 | execs | edges | ft | corpus | crashes | plateau |`，
        // cells[7] = crashes。崩得极快（execs<200 且 crashes>0）说明 harness 没把库
        // 带到可工作状态，把它当精英会把"必崩基座"复制给下一轮。
        let crashes: u64 = cells.get(7).map(|c| c.replace(',', "").trim().parse().unwrap_or(0)).unwrap_or(0);
        if crashes > 0 && execs < 200 {
            tracing::warn!(
                harness = %id,
                execs, crashes,
                "precondition_suspect：崩得极快，不作为精英候选（更像漏 init/callbacks）"
            );
            suspect_slots.push(id.clone());
            continue;
        }
        let cov_dir = out.join(format!("fuzzers/fuzzer_{id}/coverage"));
        let hits =
            hit_set_from_structured(&denom_path, &cov_dir.join("profile.json")).unwrap_or_default();
        // **三级回退：profile → 报告 → edges**（2026-11-20 评审 P2）：
        // 覆盖率是**观测**环节，它失败不代表这个 harness 没跑出东西。
        // 原来 covered 只认前两级，覆盖率一挂就是 covered==0 → empty_slot
        // → 整轮 `no_measured_candidate` → 棘轮断链。
        // 实测 v5 R1：3 路 campaign 明明跑成功（edges 7793/8069/7076、
        // execs 754K/824K/341K），却因为覆盖率失败被全部判空。
        // edges 是 libFuzzer 自报的真实信号，足以承担"排序权重"这个角色。
        let covered_report = covered_from_text(&cov_dir.join("coverage_report.md")).unwrap_or(0);
        // 是否用了 edges 兜底（决定这个 cand 的 covered 是什么量纲）
        let mut covered_is_edges_marker = false;
        // **"未测量" ≠ "测得 0"**（2026-11-25 专家复核 H3）：`coverage` 是 Option，
        // harness 崩在第一条 `cov:` 之前时三级来源都不可用。旧实现把它当 0 →
        // 判空转槽 → 有价值的崩溃证据被丢掉。这里记 `unknown`，不参与覆盖排序也不当 0。
        let mut covered_unknown = false;
        let covered = if !hits.is_empty() {
            hits.len() as u64
        } else if covered_report > 0 {
            covered_report
        } else {
            // edges 兜底：注意量纲与分支数不同，所以只在**前两级都失败**时用，
            // 且打 WARN 让口径可见（不能悄悄混用）。
            let e = edges_of(&id, &out);
            if e > 0 {
                covered_is_edges_marker = true; // ← 标记量纲，禁止污染棘轮基线
                tracing::warn!(
                    harness = %id,
                    edges = e,
                    "覆盖率不可用：用 attribution 的 edges 兜底（量纲不同，仅本轮排序，不进棘轮基线）"
                );
            } else {
                covered_unknown = true;
            }
            e
        };
        // ③ 银行：剪枝轮里主动卸掉的族，其历史覆盖记在 banked 里，不算退化。
        // ① prune_allowed.json 写在**本轮目录** rN/state/ 下；
        // 之前误读 base/state/ → banked 永远算不出来 → 剪枝后被判退化、精英不换。
        let prune_round = out.join("state/prune_allowed.json").is_file();
        let banked = if prune_round && covered < old_covered {
            old_covered - covered
        } else {
            0
        };
        let effective = covered + banked;
        let novelty_absolute = old_hits.is_empty();
        let novelty = if novelty_absolute {
            covered
        } else {
            hits.difference(&old_hits).count() as u64
        };
        // 空转槽：固定分母命中 0 的“成功”槽不参与精英选择（不是有效 K）。
        if covered == 0 {
            if covered_unknown {
                // 三级来源都不可用 = 没测出来，不是「覆盖 0」。记录但不判空转槽。
                tracing::warn!(
                    harness = %id,
                    "unknown_coverage：覆盖率三级来源都不可用，不当作 0 覆盖（保留为 unknown，不进排序）"
                );
                unknown_slots.push(id.clone());
                continue;
            }
            tracing::warn!(harness = %id, "empty_slot：固定分母命中 0，移出精英候选");
            empty_slots.push(id.clone());
            continue;
        }
        // 浅不浅：读本轮深度台账（gate 也用同一份文件）。
        let shallow = std::fs::read_to_string(
            out.join("state").join(format!("depth_fuzz_{id}.json")),
        )
        .ok()
        .and_then(|t| serde_json::from_str::<serde_json::Value>(&t).ok())
        .and_then(|v| v.get("shallow").and_then(|x| x.as_bool()))
        .unwrap_or(false);
        // harness 行数：同覆盖下更短的优先（防精英膨胀）。
        let cand_lines = faio_agents::lang::find_harness_source(&out.join("harnesses"), &id)
            .and_then(|p| std::fs::read_to_string(p).ok())
            .map(|s| s.lines().count() as u64)
            .unwrap_or(0);
        let replace = match &best {
            None => true,
            // F3：先比新命中（novelty），再比总命中（covered）；execs 不再参与排序。
            // **covered 优先**，novelty 只做平手裁决。
            // 反例（2026-11-15 libwebp r3）：0001 覆盖 1469、novelty 低；0002 覆盖 788、novelty 高。
            // novelty 优先会选 0002，再被棘轮（788 < 现任 1397）拒掉，
            // 于是明明有 1469 的 harness，精英永远停在 1397。
            Some(b) => {
                let mine = Rank { effective, novelty, execs, lines: cand_lines };
                let theirs = Rank { effective: b.effective, novelty: b.novelty, execs: b.execs, lines: b.lines };
                mine.better_than(&theirs)
            }
        };
        all_cands.push(Cand {
            id: id.clone(),
            shallow,
            covered,
            banked,
            effective,
            novelty,
            execs,
            edges: edges_of(&id, &out),
            covered_is_edges: covered_is_edges_marker,
            lines: cand_lines,
            hits: hits.clone(),
        });
        if replace {
            if banked > 0 {
                tracing::info!(
                    harness = %id,
                    covered,
                    banked,
                    effective,
                    "剪枝轮：卸掉的族记入 banked，不算退化"
                );
            }
            best = Some(Cand {
                id: id.clone(),
                shallow,
                covered,
                banked,
                effective,
                novelty,
                execs,
                edges: edges_of(&id, &out),
                covered_is_edges: covered_is_edges_marker,
                lines: cand_lines,
                hits,
            });
        }
    }
    let _ = std::fs::write(
        out.join("empty_slots.json"),
        serde_json::to_vec_pretty(&serde_json::json!({
            "round": round,
            "empty_slots": empty_slots,
            "unknown_slots": unknown_slots,
            "suspect_slots": suspect_slots,
        }))
        .unwrap_or_default(),
    );
    // **浅 harness 不得当选精英**（2026-11-30 评审 P2）：
    // 它可以跑、可以有 finding，但"进得浅"不该成为下一轮的母体——那会把
    // 只覆盖入口表层的映射复制到下一代。全浅时保持原判（否则整轮无精英）。
    if best.as_ref().map(|b| b.shallow).unwrap_or(false) {
        let ranks = |a: &Cand, b: &Cand| {
            let ra = Rank { effective: a.effective, novelty: a.novelty, execs: a.execs, lines: a.lines };
            let rb = Rank { effective: b.effective, novelty: b.novelty, execs: b.execs, lines: b.lines };
            if ra.better_than(&rb) {
                std::cmp::Ordering::Greater
            } else if rb.better_than(&ra) {
                std::cmp::Ordering::Less
            } else {
                std::cmp::Ordering::Equal
            }
        };
        if let Some(alt) = all_cands.iter().filter(|c| !c.shallow).max_by(|a, b| ranks(a, b)) {
            tracing::info!(
                round,
                shallow = %best.as_ref().map(|b| b.id.clone()).unwrap_or_default(),
                chosen = %alt.id,
                "精英候选是浅 harness → 改选非浅候选"
            );
            best = Some(alt.clone());
        } else {
            tracing::warn!(round, "本轮所有候选都是浅 harness：保持原判（无更好选择）");
        }
    }

    // ── 精英选举：Δcov 主判据（2026-11-28 裁决） ──────────────────────────
    //
    // 主判据从"存量覆盖（absolute）"换成边际增量 `Δ = |H_i ∩ 𝒟 \ B|`，
    // 其中 B = 现任精英 `elite.json` 冻结的 `hit_set`。闸门/带宽/轮转规则全在
    // `faio_core::elite_elect`（纯函数、有单测）。任一闸门不过 → `best` 保持
    // 旧判据的结果，**不静默降级**，并把原因写进 decision。
    let lane_stat = lane_stats(&out, round);
    let phase = election_phase_of(&out);
    let forks: Vec<u32> = lane_stat.values().map(|s| s.fork_max).collect();
    // **资源对等按 fork×秒判**（不是峰值）。峰值口径会把 `8/8/8/8` 与 `8/2/2/2`
    // 判成同一资源，从而让一次 8 倍差距的选举看起来"公平"（2026-11-30 评审）。
    let fork_secs: Vec<u64> = lane_stat.values().map(|s| s.fork_secs).collect();
    let forks_uniform = forks_uniform_by_secs(&fork_secs);
    let covered_base = if old_hits.is_empty() {
        old_covered
    } else {
        old_hits.len() as u64
    };
    let covered_hwm = old
        .as_ref()
        .and_then(|v| v.get("covered_hwm").and_then(|x| x.as_u64()))
        .unwrap_or(covered_base);
    let reign = old
        .as_ref()
        .and_then(|v| v.get("reign").and_then(|x| x.as_u64()))
        .unwrap_or(0) as u32;
    let debt = lineage_debt(&args.base, round);
    // 现任的源码身份：v1 的 elite.json 没有 `source_sha`，用它的 source_path 现算。
    let prev_sha = old
        .as_ref()
        .and_then(|v| v.get("source_sha").and_then(|x| x.as_str()))
        .map(|s| s.to_string())
        .or_else(|| {
            old.as_ref()
                .and_then(|v| v.get("source_path").and_then(|x| x.as_str()))
                .and_then(|p| std::fs::read(p).ok())
                .map(|b| sha256_hex(&b))
        });
    // 有非浅候选时，浅的不进选票；全浅时照旧（否则无候选可选）。
    let any_deep = all_cands.iter().any(|c| !c.shallow);
    let ballots: Vec<faio_core::elite_elect::Ballot> = all_cands
        .iter()
        .filter(|c| !any_deep || !c.shallow)
        .map(|c| {
            let lin = candidate_lineage(&out, &c.id);
            let cand_sha = faio_agents::lang::find_harness_source(&out.join("harnesses"), &c.id)
                .and_then(|p| std::fs::read(p).ok())
                .map(|b| sha256_hex(&b));
            let is_incumbent = match (&prev_sha, &cand_sha) {
                (Some(a), Some(b)) => a == b,
                _ => false,
            };
            faio_core::elite_elect::Ballot {
                harness: c.id.clone(),
                cov_delta: c.novelty,
                covered: c.covered,
                lines: c.lines,
                debt: *debt.get(&lin).unwrap_or(&round),
                is_incumbent,
                unit_is_branches: !c.covered_is_edges,
            }
        })
        .collect();
    let elect_ctx = faio_core::elite_elect::Context {
        round,
        election_phase: phase.unwrap_or(false),
        forks_uniform,
        covered_base,
        covered_hwm,
        denominator_total: denominator_total(&out),
        reign,
    };
    // 每路选举输入明细：回答"这次换人是不是因为 fork 多/execs 多"（2026-11-30 评审）。
    // 原来 fallback 路径只写 `forks` 这个**没有 harness id 的裸数组**，赢家也不记 →
    // "精英换了人"在账本里看似正常（有 reason），但不可复现。
    let lane_rows: Vec<serde_json::Value> = ballots
        .iter()
        .map(|b| {
            let st = lane_stat.get(&b.harness);
            serde_json::json!({
                "harness": b.harness,
                "fork_max": st.map(|s| s.fork_max).unwrap_or(0),
                "fork_secs": st.map(|s| s.fork_secs).unwrap_or(0),
                "execs": st.map(|s| s.execs).unwrap_or(0),
                "wall_secs": st.map(|s| s.wall_secs).unwrap_or(0),
                "covered": b.covered,
                "cov_delta": b.cov_delta,
                "debt": b.debt,
                "is_incumbent": b.is_incumbent,
                "lines": b.lines,
            })
        })
        .collect();
    let mut decision = serde_json::json!({
        "round": round,
        "primary": "covered_legacy",
        "reason": "not_evaluated",
        "lanes": lane_rows,
        "uniform_basis": "fork_secs",
        "forks_uniform": forks_uniform,
        "normalization": "none",
    });
    let mut election_keep: Option<&'static str> = None;
    match faio_core::elite_elect::elect(&ballots, &elect_ctx) {
        faio_core::elite_elect::Verdict::Fallback(why) => {
            decision = serde_json::json!({
                "round": round,
                "primary": "covered_legacy",
                "metric": "covered_legacy",
                "reason": why,
                "winner": best.as_ref().map(|c| c.id.clone()),
                "election_phase": phase,
                "forks": forks,
                "lanes": decision.get("lanes").cloned().unwrap_or_default(),
                "uniform_basis": "fork_secs",
                "forks_uniform": forks_uniform,
                "normalization": "none",
            });
            tracing::info!(round, reason = why, "选举闸门未通过：退回存量覆盖判据");
        }
        faio_core::elite_elect::Verdict::Keep(why) => {
            election_keep = Some(why);
            decision = serde_json::json!({
                "round": round,
                "primary": "delta",
                "reason": why,
                "band": faio_core::elite_elect::band(
                    covered_base,
                    covered_hwm,
                    denominator_total(&out),
                ),
                "covered_base": covered_base,
                "covered_hwm": covered_hwm,
                "election_phase": phase,
                "forks": forks,
                "lanes": decision.get("lanes").cloned().unwrap_or_default(),
                "uniform_basis": "fork_secs",
                "forks_uniform": forks_uniform,
                "metric": "delta",
            });
        }
        faio_core::elite_elect::Verdict::Elect {
            winner,
            reason,
            margin,
            band,
            band_hit,
        } => {
            if let Some(c) = all_cands.get(winner) {
                best = Some(c.clone());
            }
            decision = serde_json::json!({
                "round": round,
                "primary": "delta",
                "winner": ballots[winner].harness,
                "reason": reason,
                "margin": margin,
                "band": band,
                "band_hit": band_hit,
                "covered_base": covered_base,
                "covered_hwm": covered_hwm,
                "reign_before": reign,
                "election_phase": phase,
                "forks": forks,
                "lanes": decision.get("lanes").cloned().unwrap_or_default(),
                "uniform_basis": "fork_secs",
                "forks_uniform": forks_uniform,
                "metric": "delta",
                "normalization": "none",
            });
            tracing::info!(
                round,
                harness = %ballots[winner].harness,
                reason,
                margin,
                band,
                "选举：Δcov 判据"
            );
        }
    }
    // ── 池化：候选 ∪ 旧池 → 保留 m → 由池选母体 ──
    // 淘汰与选择都按**独特贡献**（相对整个种群），不是总覆盖。
    let mut lineage_switch = false;
    {
        let pool_old = read_pool(&args.base);
        let cands_pool: Vec<PoolEntry> = all_cands
            .iter()
            .map(|c| {
                let src = faio_agents::lang::find_harness_source(&out.join("harnesses"), &c.id)
                    .map(|p| p.display().to_string())
                    .unwrap_or_default();
                let corpus = layout::corpus_of(&out, &c.id);
                PoolEntry {
                    harness_id: c.id.clone(),
                    source_path: src,
                    corpus_path: corpus.display().to_string(),
                    round,
                    covered: c.covered,
                    banked: c.banked,
                    effective: c.effective,
                    execs: c.execs,
                    covered_from_edges: c.covered_is_edges,
                    edges: c.edges,
                    hit_set: c.hits.clone(),
                    last_parent_round: -1,
                }
            })
            .collect();
        // B4：执行探索决策里的"丢掉最次的 harness"。
    // orchestrator 在 fanout 时把决定写进 <轮目录>/state/explore_slot.json；
    // 这里把它从池里剔除，否则日志会声称"丢 X"而 X 仍在池里。
    let explore_drop: Option<String> = std::fs::read_to_string(
        out.join("state/explore_slot.json"),
    )
    .ok()
    .and_then(|s| serde_json::from_str::<serde_json::Value>(&s).ok())
    .and_then(|v| v.get("drop_id").and_then(|x| x.as_str()).map(|s| s.to_string()));
    let mut pool_old = pool_old;
    if let Some(drop_id) = &explore_drop {
        // **drop_id 是本轮 id，删除必须带上 round**（2026-11-19 评审 D5）：
        // 原来跨全轮按裸 harness_id 删，而每轮 id 从 0001 重置 ——
        // r7 的 drop_id="0001" 把 r3#0001（现任精英，1155）从池里删掉了。
        // 后果：精英不在池里 → 100 覆盖的僵尸个体被反复选成母体。
        let elite_id_now = std::fs::read_to_string(args.base.join("elite.json"))
            .ok()
            .and_then(|s| serde_json::from_str::<serde_json::Value>(&s).ok())
            .and_then(|v| {
                let r = v.get("round").and_then(|x| x.as_u64())?;
                let h = v.get("harness_id").and_then(|x| x.as_str())?.to_string();
                Some((r as u32, h))
            });
        let before = pool_old.len();
        pool_old.retain(|e| {
            // 只删**本轮**的那个 id，且绝不删现任精英
            let is_this_round = e.round == round && &e.harness_id == drop_id;
            let is_incumbent = elite_id_now
                .as_ref()
                .map(|(r, h)| e.round == *r && &e.harness_id == h)
                .unwrap_or(false);
            !(is_this_round && !is_incumbent)
        });
        if pool_old.len() < before {
            tracing::info!(
                drop_id = %drop_id,
                before,
                after = pool_old.len(),
                "探索决策：已把最次的 harness 移出池"
            );
        }
    }
    let (mut kept, parent) = merge_pool(pool_old.clone(), cands_pool, pool_size(), round);
    // **精英强制回注池**（2026-11-19 评审 D5）：
    // 池里没有现任精英时，merge_pool 的"独特贡献"排名失去最强对照面，
    // 实测会反复把 100 覆盖的僵尸个体选成母体（4 次被棘轮拦）。
    {
        let incumbent = std::fs::read_to_string(args.base.join("elite.json"))
            .ok()
            .and_then(|s| serde_json::from_str::<serde_json::Value>(&s).ok())
            .and_then(|v| {
                Some((
                    v.get("round").and_then(|x| x.as_u64())? as u32,
                    v.get("harness_id").and_then(|x| x.as_str())?.to_string(),
                ))
            });
        if let Some((er, eh)) = incumbent {
            let present = kept.iter().any(|e| e.round == er && e.harness_id == eh);
            if !present {
                // 从旧池里找得到就搬回来（保留原始 hit_set/covered）
                let from_old = pool_old
                    .iter()
                    .find(|e| e.round == er && e.harness_id == eh)
                    .cloned();
                if let Some(mut e) = from_old {
                    e.last_parent_round = -1;
                    tracing::warn!(
                        round = er,
                        harness = %eh,
                        covered = e.covered,
                        "精英回注池（原本不在池里，会导致母体选择退化）"
                    );
                    kept.push(e);
                }
            }
        }
    }
        let _ = std::fs::create_dir_all(args.base.join("state"));
        if let Ok(bytes) = serde_json::to_vec_pretty(&kept) {
            if let Err(e) = std::fs::write(pool_path(&args.base), bytes) {
                tracing::warn!(error = %e, "写 pool.json 失败（不影响本轮结论）");
            }
        }
        if let Some(p) = &parent {
            let old_id = old
                .as_ref()
                .and_then(|v| v.get("harness_id"))
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            if !old_id.is_empty() && old_id != p.harness_id {
                lineage_switch = true;
                tracing::info!(
                    harness = %p.harness_id,
                    previous = %old_id,
                    covered = p.covered,
                    "池：切换血脉（棘轮按血脉各自计算）"
                );
            }
            // **必须带 round**：harness_id 每轮从 0001 重置（next_harness_id 只看本轮目录），
            // 只比裸 id 会让"历史母体 r3#0002"永远匹配到"本轮 0002"（另一个 harness）
            // → 历史母体分支（含棘轮）永远不可达，"换血脉"这个池的核心功能等于不存在。
            // merge_pool 的身份定义本来就是 (round, harness_id)（见其注释）。
            // 只有当池选出的母体**属于本轮**时，才在本轮候选里找它；
            // 历史轮次的母体一律走 None 分支（`all_cands` 里全是本轮的 Cand，没有 round 字段）。
            // 不加这个判断，历史母体 r3#0002 会匹配到本轮 0002（另一个 harness），
            // 历史母体分支（含棘轮）永远不可达。
            match if p.round == round {
                all_cands.iter().find(|c| c.id == p.harness_id)
            } else {
                None
            } {
                Some(c) => {
                    // 与历史母体路径同口径（D）：母体不比本轮 best 强时才顶替它。
                    // 否则会出现"候选 42 被母体 30 顶掉，且 42 因独特贡献为 0 被踢出池"
                    // —— 本轮最高的那条同时失去精英位和池位（审查 agent-16 E）。
                    let best_stronger = best
                        .as_ref()
                        .map(|b| b.effective > c.effective)
                        .unwrap_or(false);
                    if best_stronger {
                        tracing::info!(
                            parent = %c.id,
                            parent_cov = c.effective,
                            best = %best.as_ref().map(|b| b.id.clone()).unwrap_or_default(),
                            best_cov = best.as_ref().map(|b| b.effective).unwrap_or(0),
                            "本轮 best 强于同轮母体：保留 best，不换轮换目标"
                        );
                    } else {
                        best = Some(c.clone());
                    }
                }
                None => {
                    let mut blocked_switch = false;
                    // 历史成员当母体：**也要过棘轮**。
                    // 原来这里直接 write_elite_from_pool 然后 return，棘轮一行都没跑，
                    // 于是"池里的旧个体覆盖更低"也能顶掉现任 —— harfbuzz-v2 r4→r5
                    // 就是被换回 453 那条，r5 覆盖掉到 512（代码审查 H3）。
                    if old.is_some() {
                        // 用**作用域里的 old_covered**，不要从 elite.json 猜字段名：
                        // elite.json 写的是 covered_branches / banked_branches，
                        // 原来读 "effective"/"covered" 两个都是 None → old_eff=0
                        // → `p_eff < 0` 永不成立 → 这段是死代码（审查 agent-16 实测）。
                        let old_eff = old_covered;
                        let p_eff = p.effective;
                        if p_eff < old_eff {
                            tracing::warn!(
                                old = old_eff,
                                cand = p_eff,
                                harness = %p.harness_id,
                                "换血脉被拦（历史母体覆盖更低）：只入池，不换精英"
                            );
                            append_lineage(
                                &args.base,
                                serde_json::json!({
                                    "round": round,
                                    "selected_harness": old
                        .as_ref()
                        .and_then(|o| o.get("harness_id"))
                        .and_then(|x| x.as_str())
                        .unwrap_or("?"),
                                    "lineage_switch": false,
                                    "blocked_by": "ratchet_on_historical_parent",
                                    "cand_covered": p_eff,
                                    "old_covered": old_eff,
                                    "kept_incumbent": true,
                                    "pool_size": kept.len(),
                                }),
                            )?;
                            // **不要 return**：只放弃"换血脉"，本轮 best 还要走主棘轮。
                            // 原来 return 会把本轮实测最好的候选一起丢掉（审查 agent-16 B-2）。
                            blocked_switch = true;
                            // 被拦 = 实际没有换血脉，必须复位：否则主棘轮的
                            // `(!lineage_switch || lineage_regressed)` 恒假，
                            // novelty==0 的等覆盖候选会被放行（审查 agent-16 #2）。
                            lineage_switch = false;
                        }
                    }
                    // 历史成员当母体：它的源码/语料都在历史目录里，直接用。
                    // D：换血脉只要求"≥ 现任"，但如果本轮有更强的 best，
                    // 直接换过去会把棘轮基线从 best 降到 parent（实测 20 顶掉 42），
                    // 下一轮的 deepen 目标与准入阈值都跟着变弱（审查 agent-16 D）。
                    let best_stronger = best
                        .as_ref()
                        .map(|b| b.effective > p.effective)
                        .unwrap_or(false);
                    if best_stronger {
                        // 与 blocked_switch 分支同口径：没换血脉就必须复位，
                        // 否则主棘轮的 flat（novelty==0）保护被关掉。
                        // 实际只在剪枝轮（banked>0）可达，但逻辑要一致。
                        lineage_switch = false;
                        tracing::info!(
                            best = %best.as_ref().map(|b| b.id.clone()).unwrap_or_default(),
                            best_cov = best.as_ref().map(|b| b.effective).unwrap_or(0),
                            parent_cov = p.effective,
                            "本轮 best 强于池母体：放弃换血脉，走主棘轮用 best"
                        );
                    }
                    // 选举已判定"保留现任"时不再换血脉：两条机制不能各说各话，
                    // 否则"全员跌破否决线"的结论会被池切换悄悄覆盖掉。
                    if !blocked_switch && !best_stronger && election_keep.is_none() {
                        write_elite_from_pool(&args.base, round, p)?;
                    append_lineage(
                        &args.base,
                        serde_json::json!({
                            "round": round,
                            "selected_harness": p.harness_id,
                            "lineage_switch": true,
                            "from_round": p.round,
                            "covered_branches": p.covered,
                                "pool_size": kept.len(),
                            }),
                        )?;
                        return Ok(());
                    }
                }
            }
        }
    }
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
        // 棘轮比的是**有效覆盖**：剪枝轮卸掉的族已经在 banked 里补回来了。
        // 量纲不同时不许判"退化"（会把 edges 基线当成 branches 基线）
        let regressed = !old_unit_is_edges && regressed_beyond_noise(cand_metric(&cand), old_covered);
        if !old_unit_is_edges && cand_metric(&cand) < old_covered && !regressed {
            tracing::info!(
                old = old_covered,
                cand = cand_metric(&cand),
                "覆盖回退在测量噪声内，不判退化"
            );
        }
        // 换血脉也要过棘轮 —— **只允许换到更好的**。
        //
        // 原逻辑在 lineage_switch 时整条跳过棘轮，理由是"池选出的另一个个体
        // 覆盖更低是有意的（去深化另一片区域）"。实测后果（harfbuzz-v2 r4→r5）：
        // 精英从 2635 被换回 453 那条，r5 覆盖直接掉到 512 —— 一次错误的换血脉
        // 把整轮成果打回 5%。
        //
        // 新语义：换血脉只允许"不更差"的方向，即 parent 的有效覆盖 ≥ 现任。
        // 更差的只能留在池里当候选，不能顶掉现任。
        // 换血脉时，候选的有效覆盖仍必须 ≥ 现任。`cand` 就是池选出的那个个体
        // （parent 只是它的来源标记），所以直接比 cand.effective。
        let lineage_regressed = !old_unit_is_edges
            && lineage_switch
            && regressed_beyond_noise(cand_metric(&cand), old_covered);
        if lineage_regressed {
            tracing::warn!(
                old = old_covered,
                "换血脉被拦：池选出的个体覆盖低于现任，只入池不换精英"
            );
        }
        if cand.banked > 0 {
            tracing::info!(
                harness = %cand.id,
                covered = cand.covered,
                banked = cand.banked,
                effective = cand.effective,
                old = old_covered,
                "剪枝轮记账：banked 已计入有效覆盖"
            );
        }
        let flat = cand.novelty == 0 && cand.covered <= old_covered;
        let election_block = election_keep.is_some();
        if (regressed || flat || election_block)
            && (!lineage_switch || lineage_regressed || election_block)
        {
            let old_id = old
                .get("harness_id")
                .and_then(|x| x.as_str())
                .unwrap_or("?");
            let reason = if election_block {
                election_keep.unwrap_or("all_regressed")
            } else if regressed {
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
            refresh_elite_decision(
                &args.base,
                serde_json::json!({
                    "round": round,
                    "primary": "delta",
                    "reason": reason,
                    "margin": 0,
                    "band_hit": false,
                }),
            )?;
            // 即便没换人也要推进饱和计数，否则剪枝通道永远打不开（死锁 1）
            update_saturation(&args.base, cand.novelty);
            return Ok(());
        }
    }
    let id = &cand.id;
    // 扩展名按语言认：C/C++ 是 .c/.cc/.cpp。硬编码 .rs 会让 elite.json 指向不存在的文件，
    // 下一轮 is_file() 过滤后静默退化成"首轮独立生成"，报告里与真正的第 1 轮无法区分。
    let harness_dir = out.join("harnesses");
    let Some(src) = faio_agents::lang::find_harness_source(&harness_dir, id) else {
        return Err(FaioError::state(format!(
            "精英 harness_{id} 在 {} 下找不到（.rs/.c/.cc/.cpp 都试过），拒绝写 elite.json",
            harness_dir.display()
        )));
    };
    let corpus = layout::corpus_of(&out, id);
    let lineage = std::fs::read_to_string(layout::fuzzer_of(&out, id).join("lineage.json"))
    .ok()
    .and_then(|t| serde_json::from_str::<serde_json::Value>(&t).ok())
    .and_then(|v| {
        v.get("lineage")
            .and_then(|x| x.as_str())
            .map(|x| x.to_string())
    })
    .unwrap_or_else(|| format!("r{round}#{id}"));
    let hit_vec: Vec<&String> = cand.hits.iter().collect();
    // ── v2 账本 ──
    let winner_stat = lane_stat.get(id).cloned().unwrap_or_default();
    let this_sha = sha256_hex(&std::fs::read(&src).unwrap_or_default());
    let prev_reign = old
        .as_ref()
        .and_then(|v| v.get("reign").and_then(|x| x.as_u64()))
        .unwrap_or(0) as u32;
    // 卫冕计数只认**源码逐字节相同**的连任；换血脉即重置为 1。
    let new_reign = if prev_sha.as_deref() == Some(this_sha.as_str()) {
        prev_reign + 1
    } else {
        1
    };
    let hwm_now = covered_hwm.max(cand.covered);
    let mexec = (cand.execs as f64) / 1_000_000.0;
    let cycle_phase = match phase {
        Some(true) => "election",
        Some(false) => "exploit",
        None => "unknown",
    };
    // 密度 = 边/行。实测（2026-11-16）行数与覆盖反向相关：
    // webp 354 行→1412 边(3.99)，json-c 1016 行→380 边(0.37)。
    // 记下来供下一轮 harness 任务做"密度反馈"。
    let density = if cand.lines > 0 {
        (cand.covered as f64) / (cand.lines as f64)
    } else {
        0.0
    };
    tracing::info!(
        harness = %id,
        lines = cand.lines,
        covered = cand.covered,
        density,
        "精英密度（边/行）"
    );
    let elite = serde_json::json!({
        "round": round,
        "harness_id": id,
        "source_path": src.display().to_string(),
        "corpus_path": corpus.display().to_string(),
        "lineage": lineage,
        // **兜底值不许进 covered_branches**（2026-11-20 评审 3.2）：
        // edges 兜底时写 0，真值进 `edges_fallback`，并标注量纲。
        // 否则下一轮棘轮会拿 branches(~800) 比 edges(7793) → 永远拒绝换人。
        "covered_branches": if cand.covered_is_edges { 0 } else { cand.covered },
        "covered_unit": if cand.covered_is_edges { "edges" } else { "branches" },
        "edges_fallback": if cand.covered_is_edges { Some(cand.covered) } else { None::<u64> },
        // **主写入路径也必须写 edges**（2026-11-19 评审）：
        // 只给 write_elite_from_pool 加是不够的 —— 现任精英走的是这条路径，
        // 缺了 edges 就会让 `elite_improved` 的 `prev_edges > 0` 恒假、
        // 判据永久为 false（r11 因此被判 degraded，其实不是真没改进）。
        "edges": cand.edges,
        "banked_branches": cand.banked,
        "lines": cand.lines,
        "density": density,
        "novelty": cand.novelty,
        "novelty_kind": if old_hits.is_empty() { "absolute" } else { "delta" },
        "execs": cand.execs,
        // ── schema v2（2026-11-28）：资源账 + 选举决策，供事后核对
        // "覆盖差是不是资源差"。旧字段全部保留，既有读者零改动。
        "schema_version": 2,
        "source_sha": this_sha,
        "covered_hwm": hwm_now,
        "cov_start": covered_base,
        "cov_delta": cand.novelty,
        "forks": winner_stat.fork_max,
        "wall": winner_stat.wall_secs,
        "mexec": mexec,
        "cycle_phase": cycle_phase,
        "reign": new_reign,
        "decision": decision.clone(),
        "hit_set": hit_vec,
    });
    let elite_file = args.base.join("elite.json");
    std::fs::write(
        &elite_file,
        serde_json::to_vec_pretty(&elite).unwrap_or_default(),
    )
    .map_err(|e| FaioError::io(&elite_file, e))?;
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
            "banked_branches": cand.banked,
            "novelty": cand.novelty,
            "execs": cand.execs,
            "lineage": lineage,
            "source_sha": this_sha,
            "decision": decision,
        }),
    )?;
    // ④ 饱和自动触发：连续两轮边际增益都很小 → 下轮进入剪枝模式。
    //   **必须每轮都更新**（2026-11-19 评审 D5 死锁 1）：
    //   原来这段只在"写出新精英"的路径上跑，而精英被棘轮冻住时根本走不到这里
    //   → saturation 永不更新 → prune 永不触发 → banked 恒 0
    //   → effective 恒 < old → 精英永不换。一个闭合环。
    update_saturation(&args.base, cand.novelty);

    // ⑦ 轮末清理剪枝标记：否则这一轮失败重跑时会一直处于剪枝模式。
    let _ = std::fs::remove_file(out.join("state/prune_allowed.json"));

    println!(
        "[campaign] R{round} 精英：harness_{id}（覆盖 {}，新增 {}，execs {}）",
        cand.covered, cand.novelty, cand.execs
    );
    Ok(())
}
fn crate_version_of(src: &Path) -> String {
    // ② C/C++ 先试：configure.ac / CMakeLists / meson（Cargo.toml 不存在时的主流来源）。
    if let Some(v) = c_build_system_version(src) {
        return v;
    }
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
                // 只数崩溃证据文件（与 `round_outcome.crash_inputs` 同一谓词）；
                // 以前数目录里所有文件，把账本 JSON 也算进去（实测报出 619）。
                crashes += c
                    .flatten()
                    .filter(|f| f.path().is_file())
                    .filter(|f| {
                        faio_core::artifact::is_crash_evidence(&f.file_name().to_string_lossy())
                    })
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
/// 契约合规率：**只统计最近一轮**（跨轮累计会稀释新提示词的效果），
/// 并把 `INIT: 1:none` 单列（否则"全写 none"能把合规率刷到 100%）。
/// 返回 `(检查总数, 通过数, 其中 none 数, 软门拒绝次数)`。
fn contract_compliance(base: &std::path::Path) -> (usize, usize, usize, usize) {
    let Ok(rd) = std::fs::read_dir(base) else {
        return (0, 0, 0, 0);
    };
    let mut rounds: Vec<(u32, std::path::PathBuf)> = rd
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.is_dir())
        .filter_map(|p| {
            let n = p.file_name()?.to_string_lossy().to_string();
            let rest = n.strip_prefix('r')?;
            if rest.is_empty() || !rest.chars().all(|c| c.is_ascii_digit()) {
                return None;
            }
            Some((rest.parse::<u32>().ok()?, p))
        })
        .collect();
    rounds.sort();
    let Some((_, d)) = rounds.last() else {
        return (0, 0, 0, 0);
    };
    let mut total = 0usize;
    let mut ok_n = 0usize;
    let mut none_n = 0usize;
    if let Ok(t) = std::fs::read_to_string(d.join("state/contract_check.json")) {
        if let Ok(v) = serde_json::from_str::<serde_json::Value>(&t) {
            if let Some(arr) = v.get("checks").and_then(|x| x.as_array()) {
                for c in arr {
                    total += 1;
                    let ok = c.get("ok").and_then(|x| x.as_bool()) == Some(true);
                    let empty = c.get("init_empty").and_then(|x| x.as_bool()) == Some(true);
                    if ok && !empty {
                        ok_n += 1;
                    }
                    if empty {
                        none_n += 1;
                    }
                }
            }
        }
    }
    let mut rejected = 0usize;
    if let Ok(t) = std::fs::read_to_string(d.join("state/contract_gate.jsonl")) {
        rejected += t
            .lines()
            .filter(|l| l.contains("\"event\":\"rejected\""))
            .count();
    }
    (total, ok_n, none_n, rejected)
}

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

fn append_lineage(base: &Path, line: serde_json::Value) -> Result<(), FaioError> {
    use std::io::Write;
    let path = base.join("lineage.jsonl");
    let mut f = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)
        .map_err(|e| FaioError::io(&path, e))?;
    writeln!(f, "{}", serde_json::to_string(&line).unwrap_or_default())
        .map_err(|e| FaioError::io(&path, e))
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
    // **量纲守卫**（2026-11-25）：`json_v1` 的键是 (file,line,col)、`lcov_v1` 是
    // (file,line,block)。形状相同、语义不同，混用会把交集算成 0 或错值。
    // **严格相等才放行**（2026-11-25 复核 B3）：旧分母没有 `key_kind`，
    // 旧实现"任一侧为空就放行"正好在最需要拦的迁移路径上失效。
    // 两边都空 = 都是旧 json 口径，仍然允许（历史轮次内部自洽）。
    let denom_kind = denom.get("key_kind").and_then(|k| k.as_str()).unwrap_or("");
    let prof_kind = prof.get("key_kind").and_then(|k| k.as_str()).unwrap_or("");
    if denom_kind != prof_kind {
        tracing::warn!(
            denom_kind,
            prof_kind,
            "覆盖率键量纲不一致：拒绝求交集（本轮按未测量处理）"
        );
        return None;
    }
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
fn copy_tree(from: &Path, to: &Path) -> Result<(), FaioError> {
    fn walk(from: &Path, to: &Path) -> Result<(), FaioError> {
        std::fs::create_dir_all(to).map_err(|e| FaioError::io(to, e))?;
        let it = std::fs::read_dir(from).map_err(|e| FaioError::io(from, e))?;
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
                std::fs::write(&dest, bytes).map_err(|e| FaioError::io(&dest, e))?;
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
///
/// 2026-11-24 按用户要求改默认值：
/// - `k = 4`：默认四路；
/// - `max_round_tokens = 0`：**不设 token 上限**（0 的语义见 `orchestrator` 的预算闸门）；
/// - `campaign` 的 `fuzz_secs = 14400`：**每轮 fuzz 墙钟上限 1 小时**（2026-11-30 用户裁决：
///   "可以提前收敛结束，但最多就一个小时"）。分配公式（`faio-core/src/budget.rs::plan_budget`；
///   B' 后单层：全局层已删除、`global_secs` 恒 0）：
///     sp_count = min(fuzz_secs/60, k) = 4
///     per_sp   = fuzz_secs / sp_count = 14400/4 = 3600
///     墙钟     = per_sp               = 3600s = 1h（k 路同墙钟并行，无全局层）
///   片长由 `FAIO_MIN_SLICE_SECS`（默认 1200s）派生：3600/1200 = **3 片 × 20 分钟**；
///   片 1 结束（40 分钟）即按边际判据判断，最多 3 片（60 分钟）。
///   `smoke` 的 60s 保持不变：它是"只验管道"的档位，不是用来挖洞的。
pub fn preset(name: &str) -> Option<(u32, u64, u32, u32, u64)> {
    match name {
        // (k, fuzz_secs, agent_epochs, manager_epochs, max_round_tokens)
        // 每轮 fuzz 上限 1 小时（4 路 × 3600s = 14400s）
        "campaign" => Some((4, 14_400, 18, 16, 0)),
        _ => None,
    }
}

/// degraded 的原因分三类：真的“测到了但没进展”、根本没测到、其它。
///
/// 只有 NoProgress 计入停链 streak；Unmeasured 计入 unmeasured_streak（度量管线问题），
/// 连续 3 次说明 guidance 回填坏了，应报管线故障而不是“进化链停”。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DegradedKind {
    /// 基础设施没跑成（0 测量 / 没 campaign）→ 可重试，带扰动
    Infra,
    /// 契约没满足（K 溢出 / guidance 数量不够）→ 只记录，不消耗 streak
    Contract,

    /// 覆盖**还没收敛**（plateau_unreached）= 还在长。
    ///
    /// 这不是失败：2026-11-15 libwebp 实测 r1 139 → r2 1397 → r3 1750，
    /// 三轮全被判 NoProgress，第 3 轮就把链停了。语义完全反了。
    Progressing,
    NoProgress,
    Unmeasured,
    /// **方向不可达 / 修复后仍无产出**：harness 到不了目标函数，或修完还是测不出东西。
    ///
    /// 它既不是"测到了但没进展"（NoProgress），也不是基础设施坏了（Infra）：
    /// 产物完好、测量成功，坏的是"这个方向本身够不着"。
    /// 与 `Contract` 一样**不消耗 streak**（2026-11-22 架构审计：第三态）。
    Infeasible,
    /// 测量能力整体不可用（coverage 自调用失败 / 超时 / 缺工具）。
    ///
    /// 它既不是「测到了但没进展」，也不是「不知道有没有进展」——产物可能
    /// 完好无损（measured、crash artifact 都在），坏的只是**传感器**。
    /// 归到 `Other` 会直接判死整条链：2026-11-14 libarchive r1 实测，
    /// coverage 自调用漏传 --lang 导致失败，2 路 measured + 1 个 crash artifact
    /// 全部被丢掉，第 2 轮根本没跑起来。
    CapabilityOutage,
    Other,
}

impl DegradedKind {
    /// 人读一句话（report「推进原因」用）：读者必须一眼看出这是"还在长"、
    /// "真没进展"，还是"传感器坏了"——三者都会被写成 degraded，但含义完全不同。
    fn note(self) -> &'static str {
        match self {
            DegradedKind::Infra => "这一轮没跑起来（基础设施故障），产物不完整",
            DegradedKind::Contract => "契约没满足（K 溢出 / guidance 数量不够），不是进展",
            DegradedKind::Progressing => "覆盖还在长、没收敛（是进展，但仍不算完成）",
            DegradedKind::NoProgress => "测到了但零增益（真没进展）",
            DegradedKind::Unmeasured => "guidance 增量不可测（度量管线问题）",
            DegradedKind::Infeasible => "方向不可达（harness 到不了目标函数）",
            DegradedKind::CapabilityOutage => {
                "覆盖能力故障（传感器坏了：本轮 measured/guidance 不可用，**不是进展**）"
            }
            DegradedKind::Other => "未分级原因（fail-closed，需显式登记）",
        }
    }
}

/// 本轮是否要求「所有 measured 槽都收敛」才算完成。
///
/// 默认：C/C++ 开、Rust 关。理由：Rust 侧现有行为不许变（历史轮次的可比性），
/// 而 C 侧是新增能力，直接按正确口径来。`FAIO_REQUIRE_PLATEAU=0/1` 可强制覆盖。
fn plateau_required(lang: &str) -> bool {
    match std::env::var("FAIO_REQUIRE_PLATEAU").as_deref() {
        Ok("1") | Ok("true") | Ok("on") => true,
        Ok("0") | Ok("false") | Ok("off") => false,
        _ => matches!(lang, "c" | "cc" | "cpp"),
    }
}

/// 读 `state/plateau.json`，返回**未收敛**槽位的摘要（文件不存在或全收敛则 `None`）。
fn unplateaued_slots(out: &Path) -> Option<String> {
    let text = std::fs::read_to_string(out.join("state/plateau.json")).ok()?;
    let v: serde_json::Value = serde_json::from_str(&text).ok()?;
    let map = v.as_object()?;
    let mut bad: Vec<String> = Vec::new();
    for (id, verdict) in map {
        let s = verdict.as_str().unwrap_or("unmeasured");
        // **只有"还在长"才算未收敛**（2026-11-24，ADR-0001 Phase 3）：
        // `insufficient(...)` 是**样本量不足**（例如片太短、或 exec/s 太低），
        // 它与"这轮质量不合格"是两件事。旧实现把两者一起判 `plateau_unreached`，
        // 于是 C 目标（`FAIO_REQUIRE_PLATEAU=1` 默认开）**结构上不可能写出 complete**。
        if s.starts_with("improving") {
            bad.push(format!("{id}={s}"));
        }
    }
    if bad.is_empty() {
        None
    } else {
        Some(bad.join(", "))
    }
}

/// 读本轮 `round_verdict.json` 的失败原因（拿不到就返回空串）。
///
/// 用途：区分"这一轮没跑起来"（构建失败，可重试）和"这个目标没漏洞"（不可重试）。
/// 构建失败时最多重试几次本轮（不吃轮次编号）。
const BUILD_RETRIES: u32 = 2;

/// 覆盖回退是否**超出测量噪声**。
///
/// 2026-11-21 评审 P2 实测：同一产物同一命令连跑三次，covered 在 1548/1564/1551
/// 之间抖（约 0.2% of denominator）。棘轮原来是"任何下降都算 regression"，
/// 这个量级足以把边缘进展判成退化（换掉精英、丢冻结站点）。
///
/// 容差 = 1% + 4 个计数（对 1550 的 covered 约 19 个，覆盖实测抖动）。
/// 真实回退（比如 5%）仍然会被抓住；被容差放行的回退必须留下日志。
fn regressed_beyond_noise(cand: u64, old: u64) -> bool {
    if cand >= old {
        return false;
    }
    let drop = old - cand;
    drop > (old / 100).saturating_add(4)
}

/// 一次 attempt 失败之后该做什么。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AttemptVerdict {
    /// 本轮成功（agent-round 返回 0）
    Done,
    /// 构建/基础设施类失败：保留现场、重试本轮（不吃轮次编号）
    Retry,
    /// 业务失败或重试预算用完：按失败轮处理
    Fail,
}

/// 这一轮的失败值不值得重试（构建/基础设施类，且没超过重试预算）。
///
/// 单独抽出来是为了可测：原来的重试逻辑埋在 async 循环里，只能靠"跑一次 campaign"
/// 验证，而每错一次就是 50 万 token（2026-11-21 评审要求补 driver 级测试）。
fn should_retry_round(reason: &str, attempt: u32) -> bool {
    reason.starts_with("build_failed") && attempt <= BUILD_RETRIES
}

/// **重试判定必须同时覆盖 `Ok(false)`**（2026-11-27 现场）：
/// `run_ff_env` 把"子进程正常跑完但退出码非 0"映射成 `Ok(false)`——构建失败
/// 恰恰就是这种"最健康的进程、最坏的结局"。旧实现只在 `Err`（超时/看门狗/启动失败）
/// 分支里调 `should_retry_round`，于是 `build_failed` 的重试路径是**死代码**：
/// tcpreplay r1 明明写了 `build_failed: …`，却一次都没重试就退出整条 campaign。
fn decide_attempt(child_ok: bool, reason: &str, attempt: u32) -> AttemptVerdict {
    if child_ok {
        return AttemptVerdict::Done;
    }
    if should_retry_round(reason, attempt) {
        AttemptVerdict::Retry
    } else {
        AttemptVerdict::Fail
    }
}

fn round_failure_reason(out: &std::path::Path) -> String {
    let Some(v) = std::fs::read_to_string(out.join("round_verdict.json"))
        .ok()
        .and_then(|t| serde_json::from_str::<serde_json::Value>(&t).ok())
    else {
        return String::new();
    };
    let reason = v
        .get("reason")
        .and_then(|r| r.as_str())
        .unwrap_or_default()
        .to_string();
    // **把失败类别折进 reason 前缀**（2026-11-29 第二轮复审）：`reason_kind` 是
    // orchestrator 新写的字段，但 driver 的重试判据只看 reason 前缀，于是它是个
    // "只写没人读"的字段。而两者处置**确实不同**：
    // - `build_facts`：facts 三项可从构建系统重新导出 → Builder 能修，值得重派；
    // - 其他 build 失败：多半是归档本身不可链 → 重试只会再烧一轮。
    // 前缀仍以 `build_failed` 开头，`should_retry_round` 的既有判据不变。
    let kind = v
        .get("reason_kind")
        .and_then(|k| k.as_str())
        .unwrap_or_default();
    if kind == "build_facts" && reason.starts_with("build_failed") {
        let rest = reason
            .trim_start_matches("build_failed:")
            .trim_start_matches("build_failed")
            .trim();
        return format!("build_failed_facts: {rest}");
    }
    reason
}

fn classify_degraded(reason: &str) -> DegradedKind {
    match reason {
        // 只产出 guidance、一个站点都没打中 = 零进展（2026-11-22 架构审计）
        "zero_guidance_gain"
        | "elite_only_no_variant"
        | "guidance_no_site_hit"
        // 修完仍无产出：最贵的故障，必须计入 NoProgress 才有重试上限
        //（2026-11-22 验收 R-01：放进 Infeasible 会无限重烧 K 路 harness）
        | "no_measured_variant_after_repair" => DegradedKind::NoProgress,
        // **第三态**（2026-11-22 架构审计）：方向一个站点都没打中 = harness 到不了目标。
        //
        // 注意（2026-11-22 验收 R-01）：`no_measured_variant_after_repair` **不**放这里。
        // 它是"修完仍无产出"，最贵的故障，必须仍然消耗 NoProgress streak 才有上限；
        // 放进 Infeasible 会让它永不停止重试（K 路 harness 每轮重烧）。
        "direction_unreachable" => DegradedKind::Infeasible,
        "guidance_gain_unmeasured" => DegradedKind::Unmeasured,
        // 覆盖没收敛 = **还在长**，是进展，不是停摆（2026-11-15 修正）。
        "plateau_unreached" => DegradedKind::Progressing,
        // 传感器故障按前缀识别：reason 会带上游附的细节（`coverage_digest_failed: …`）。
        r if r.starts_with("coverage_degraded") || r.starts_with("coverage_digest_failed") => {
            DegradedKind::CapabilityOutage
        }
        // **基础设施没跑成 ≠ 没有进展**（2026-11-19 评审 P1-9）。
        // 原来这 5 个 reason 全落进 `Other` → 命中 `DegradedKind::Other` 分支
        // → 直接 `return Err` 硬停，措辞还是"未分级"。
        // 它们是"这一轮没跑起来"，该走重试（带扰动），不是判死刑。
        "zero_measured" | "no_campaign" | "candidate_crash_without_measured" => {
            DegradedKind::Infra
        }
        // **构建没跑通 = 基础设施故障**（2026-11-21 评审 P0-1）：不是"这个目标没漏洞"。
        r if r.starts_with("build_failed") => DegradedKind::Infra,
        // 契约没满足（K 算法/guidance 数量）—— 只记录，不消耗 streak
        "k_overflow" | "no_measured_variant" | "coverage_attempted_zero_guidance"
        | "coverage_guidance_below_three" => DegradedKind::Contract,
        _ => DegradedKind::Other,
    }
}

/// 从已完成轮次的 marker 恢复连续 streak（断点续跑不能清零）。
fn initial_streaks(base: &Path) -> (u32, u32, u32) {
    let mut degraded = 0u32;
    let mut unmeasured = 0u32;
    let mut blind = 0u32;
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
                blind = 0;
            }
            "degraded" => {
                let reason = v.get("reason").and_then(|x| x.as_str()).unwrap_or("");
                match classify_degraded(reason) {
                    // 还在长：既不计失败，也不清空计数（保持其余 streak 原样）。
                    DegradedKind::Progressing => {}
                    DegradedKind::NoProgress => {
                        degraded += 1;
                        unmeasured = 0;
                    }
                    DegradedKind::Unmeasured => unmeasured += 1,
                    DegradedKind::CapabilityOutage => blind += 1,
                    // 基础设施/契约都不算"没进展"，历史恢复时不动 degraded 计数
                    DegradedKind::Infra => {}
                    DegradedKind::Contract => {}
                    DegradedKind::Infeasible => {}
                    DegradedKind::Other => {}
                }
            }
            _ => {}
        }
    }
    (degraded, unmeasured, blind)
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

    /// 超时/看门狗收树（2026-11-23 实测）：只杀 leader 会留下
    /// `bash build_cov_*.sh` + `sleep 5` 空转 30 分钟（PPID 变 /init）。
    /// 这里钉住"整组 SIGKILL + leader 被 wait 回收 + 后代不存活"。
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn kill_child_tree_reaps_the_whole_process_group() {
        let mut cmd = tokio::process::Command::new("sh");
        cmd.args(["-c", "sleep 30 & sleep 30 & wait"])
            .kill_on_drop(true);
        // 与生产路径（`run_ff_env`）同一个 helper：pgid 必须等于 pid，
        // 否则 `kill(-pgid)` 打的是空组/别人的组。
        own_process_group(&mut cmd);
        let mut child = cmd.spawn().expect("spawn sh");
        let pid = child.id().expect("pid");
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(pgrp_of(pid), Some(pid), "子进程必须是自己进程组的组长");
        let kids = descendants_of(pid);
        assert!(!kids.is_empty(), "应先抓到 sleep 后代");

        kill_child_tree(&mut child).await;

        assert!(child.id().is_none(), "leader 必须被 wait 回收（不留僵尸）");
        for p in kids {
            assert!(wait_gone(p).await, "后代 {p} 仍存活：整组 SIGKILL 没生效");
        }
    }

    /// `/proc/<pid>/stat` 的进程组 id（字段 5；comm 可能带空格/括号，从右括号后取）。
    #[cfg(target_os = "linux")]
    fn pgrp_of(pid: u32) -> Option<u32> {
        let text = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
        let (_, rest) = text.rsplit_once(')')?;
        rest.split_whitespace().nth(2)?.parse().ok()
    }

    /// 进程是否已经不在了（`/proc` 消失，或已是僵尸 Z/X：不会再执行）。
    #[cfg(target_os = "linux")]
    async fn wait_gone(pid: u32) -> bool {
        for _ in 0..150 {
            match std::fs::read_to_string(format!("/proc/{pid}/stat")) {
                Ok(text) => {
                    let state = text
                        .rsplit_once(')')
                        .and_then(|(_, rest)| rest.split_whitespace().next())
                        .and_then(|s| s.chars().next());
                    if matches!(state, None | Some('Z') | Some('X') | Some('x')) {
                        return true;
                    }
                }
                Err(_) => return true,
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        false
    }
}


/// 覆盖率超时推导（2026-11-23）：300 s 的旧默认值把 该目标 的 12–20 分钟覆盖率构建
/// 判成降级、并留下空转子进程。这里钉住的边界值就是这个 bug 的回归。
#[cfg(test)]
mod coverage_timeout_tests {
    use super::*;

    fn secs(tu: Option<usize>, env: Option<&str>) -> u64 {
        coverage_timeout_for(tu, env).as_secs()
    }

    #[test]
    fn unknown_scale_falls_back_to_the_floor() {
        // 没有 compile_commands.json（或空 db）→ 不猜规模，给足下限 1800 s（30 分钟）。
        assert_eq!(secs(None, None), 1800);
        // 0 个 TU 是"db 空/坏"的同一类事实，同样走下限，绝不退回 300 s。
        assert_eq!(secs(Some(0), None), 1800);
    }

    #[test]
    fn four_hundred_tu_gets_thirty_minutes_not_five() {
        // 大目标规模：400 TU × 3 s = 1200 s，仍低于下限 1800 s → 取 1800 s，
        // 覆盖实测 12–20 分钟的真实构建 + 链接。
        assert_eq!(secs(Some(400), None), 1800);
        // 推导项真正接管要等 TU 数 > 600（600 × 3 s = 1800 s）。
        assert_eq!(secs(Some(800), None), 2400);
        // 封顶 7200 s：再长的覆盖率是别处出了问题，不该无限放大预算。
        assert_eq!(secs(Some(1_000_000), None), 7200);
    }

    #[test]
    fn explicit_env_overrides_the_derivation() {
        // 验收要用短超时验证"超时真的杀进程"：显式值必须赢，包括比下限更小。
        assert_eq!(secs(Some(400), Some("90")), 90);
        assert_eq!(secs(Some(400), Some("1800")), 1800);
        // 非法 / 0 不算覆盖（否则 `FAIO_COVERAGE_TIMEOUT_SECS=abc` 会把预算打成 0）。
        assert_eq!(secs(Some(400), Some("abc")), 1800);
        assert_eq!(secs(Some(400), Some("0")), 1800);
        // 前后空白能容忍（环境变量里带空格是常见事故）。
        assert_eq!(secs(Some(400), Some(" 1200 ")), 1200);
    }

    #[test]
    fn tu_count_comes_from_compile_commands() {
        let base = std::env::temp_dir().join(format!("faio-cov-tu-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        // 1) `<out>/build/compile_commands.json`：3 个条目 → 3。
        let out = base.join("r1");
        std::fs::create_dir_all(out.join("build")).expect("dir");
        std::fs::write(
            out.join("build/compile_commands.json"),
            r#"[{"file":"a.c"},{"file":"b.c"},{"file":"c.c"}]"#,
        )
        .expect("db");
        assert_eq!(coverage_tu_count(&out, &base), Some(3));
        // 2) 空 db 不算规模（coverage 自己也会跳过空 db）→ 退回 src 侧的发现顺序。
        std::fs::write(out.join("build/compile_commands.json"), "[]").expect("empty");
        std::fs::create_dir_all(base.join("src/build")).expect("dir2");
        std::fs::write(
            base.join("src/build/compile_commands.json"),
            r#"[{"file":"a.c"},{"file":"b.c"}]"#,
        )
        .expect("db2");
        assert_eq!(coverage_tu_count(&out, &base.join("src")), Some(2));
        // 3) 哪儿都没有 → None（调用方用 1800 s 兜底）。
        let empty = base.join("nothing");
        std::fs::create_dir_all(&empty).expect("dir3");
        assert_eq!(coverage_tu_count(&empty, &empty), None);
        let _ = std::fs::remove_dir_all(&base);
    }
}

    /// 端到端钉住 P0-1：C 项目的精英 source_path 必须是 `.c` 且真实存在。
    ///
    /// 2026-11-14 之前这里硬编码 `harness_{id}.rs`，写进 elite.json 后下一轮
    /// `is_file()` 过滤掉 → 精英链路在 C 上**静默**退化成"首轮独立生成"，
    /// 而轮报告与真正的第 1 轮无法区分。这条测试如果在，当天就红了。
    #[test]
    fn rank_prefers_coverage_then_speed_then_brevity() {
        let base = Rank { effective: 100, novelty: 5, execs: 1000, lines: 400 };
        // 覆盖高者胜
        let more = Rank { effective: 120, novelty: 0, execs: 1, lines: 9999 };
        assert!(more.better_than(&base));
        // 覆盖相同 → 新颖性高者胜
        let novel = Rank { effective: 100, novelty: 9, execs: 1, lines: 9999 };
        assert!(novel.better_than(&base));
        // 覆盖、新颖性都相同 → 执行数（速度）高者胜
        let faster = Rank { effective: 100, novelty: 5, execs: 5000, lines: 9999 };
        assert!(faster.better_than(&base));
        // 前三项都相同 → 行数更短者胜（防膨胀）
        let shorter = Rank { effective: 100, novelty: 5, execs: 1000, lines: 120 };
        assert!(shorter.better_than(&base));
        assert!(!base.better_than(&shorter));
    }

    #[test]
    fn select_elite_records_c_source_path() {
        let base = std::env::temp_dir().join(format!("ff_elite_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let r1 = base.join("r1");
        std::fs::create_dir_all(r1.join("harnesses")).unwrap();
        std::fs::create_dir_all(r1.join("fuzzers/fuzzer_0001/coverage")).unwrap();
        std::fs::create_dir_all(r1.join("coverage")).unwrap();
        std::fs::write(r1.join("harnesses/harness_0001.c"), "void harness(void){}\n").unwrap();
        // attribution 行格式：| id | 状态 | execs | ... |（至少 6 个 cells）
        std::fs::write(
            r1.join("attribution.md"),
            "| harness | 状态 | execs | edges | ft | corpus |\n|---|---|---|---|---|---|\n| 0001 | Measured | 1000 | 42 | 7 | 3 |\n",
        )
        .unwrap();
        std::fs::write(
            r1.join("fuzzers/fuzzer_0001/coverage/coverage_report.md"),
            "固定分母 42/912\n",
        )
        .unwrap();
        std::fs::write(r1.join("coverage/denominator.json"), "{\"branches\":[]}").unwrap();

        let args = CampaignArgs {
            crate_name: "demo".into(),
            lang: "c".into(),
            src: base.join("src"),
            base: base.clone(),
            k: 1,
            fuzz_secs: 60,
            slices: 1,
            agent_epochs: 1,
            manager_epochs: 1,
            max_round_tokens: 0,
            crate_version: None,
            commit: None,
            total_budget: None,
            total_secs: None,
        };
        select_elite(&args, 1).expect("select_elite 应成功");

        let elite = std::fs::read_to_string(base.join("elite.json")).expect("elite.json 应存在");
        let v: serde_json::Value = serde_json::from_str(&elite).unwrap();
        let p = v
            .get("source_path")
            .and_then(|x| x.as_str())
            .expect("必须有 source_path");
        assert!(p.ends_with(".c"), "C 项目的 source_path 必须是 .c：{p}");
        assert!(
            std::path::Path::new(p).is_file(),
            "source_path 必须真实存在（否则下一轮静默退化）：{p}"
        );
        assert_eq!(v.get("harness_id").and_then(|x| x.as_str()), Some("0001"));

        let _ = std::fs::remove_dir_all(&base);
    }
/// 精英选举端到端用例（2026-11-28 Δcov 改造）。
///
/// 造一个"R1 已收口、进入 R2 选举"的 base：40 个分支站点作冻结分母，
/// 三个候选的命中集合分别覆盖前 20 / 25 / 35 个站点，v1 精英命中前 20 个。
#[cfg(test)]
mod election_tests {
    use super::*;

    fn site(i: u64) -> serde_json::Value {
        serde_json::json!({ "file": "src/a.c", "line": i, "col": 0 })
    }

    fn args_of(base: &std::path::Path) -> CampaignArgs {
        CampaignArgs {
            crate_name: "demo".into(),
            lang: "c".into(),
            src: base.join("src"),
            base: base.to_path_buf(),
            k: 3,
            fuzz_secs: 60,
            slices: 1,
            agent_epochs: 1,
            manager_epochs: 1,
            max_round_tokens: 0,
            crate_version: None,
            commit: None,
            total_budget: None,
            total_secs: None,
        }
    }

    fn write_round(base: &std::path::Path, round: u32, hits: &[(&str, Vec<u64>)]) {
        let r = base.join(format!("r{round}"));
        std::fs::create_dir_all(r.join("harnesses")).unwrap();
        std::fs::create_dir_all(r.join("coverage")).unwrap();
        std::fs::create_dir_all(r.join("state")).unwrap();
        let denom: Vec<serde_json::Value> = (1..=40u64).map(site).collect();
        std::fs::write(
            r.join("coverage/denominator.json"),
            serde_json::to_vec(&serde_json::json!({
                "key_kind": "json_v1",
                "branches": denom,
            }))
            .unwrap(),
        )
        .unwrap();
        let mut rows = String::from("| harness | 状态 | execs | edges | ft | corpus |\n|---|---|---|---|---|---|\n");
        for (id, sites) in hits {
            std::fs::write(
                r.join(format!("harnesses/harness_{id}.c")),
                format!("void harness_{id}(void){{}}\n"),
            )
            .unwrap();
            let dir = r.join(format!("fuzzers/fuzzer_{id}/coverage"));
            std::fs::create_dir_all(&dir).unwrap();
            let br: Vec<serde_json::Value> = sites
                .iter()
                .map(|i| {
                    let mut v = site(*i);
                    v["count"] = serde_json::json!(1);
                    v
                })
                .collect();
            std::fs::write(
                dir.join("profile.json"),
                serde_json::to_vec(&serde_json::json!({
                    "key_kind": "json_v1",
                    "branches": br,
                }))
                .unwrap(),
            )
            .unwrap();
            rows.push_str(&format!("| {id} | Measured | 1,000,000 | 900 | 10 | 5 |\n"));
        }
        std::fs::write(r.join("attribution.md"), rows).unwrap();
    }

    fn write_elite(base: &std::path::Path, sites: &[u64], covered: u64) {
        let r1h = base.join("r1/harnesses");
        std::fs::create_dir_all(&r1h).unwrap();
        std::fs::write(r1h.join("harness_0001.c"), "void r1_harness(void){}\n").unwrap();
        let hits: Vec<String> = sites
            .iter()
            .map(|i| format!("src/a.c:{i}:0"))
            .collect();
        // v1 形态：没有 schema_version/reign/source_sha（故意不升级，验 fail-open）
        std::fs::write(
            base.join("elite.json"),
            serde_json::to_vec_pretty(&serde_json::json!({
                "round": 1,
                "harness_id": "0001",
                "source_path": r1h.join("harness_0001.c").display().to_string(),
                "corpus_path": base.join("r1/corpus_0001").display().to_string(),
                "covered_branches": covered,
                "covered_unit": "branches",
                "edges": 900,
                "banked_branches": 0,
                "hit_set": hits,
            }))
            .unwrap(),
        )
        .unwrap();
    }

    /// lane 账本：四路等 fork（选举相位成立），没有它闸门不过。
    fn write_ledger(base: &std::path::Path, round: u32, ids: &[&str], fork: u32) {
        let mut text = String::new();
        for id in ids {
            for slice in 0..2u32 {
                text.push_str(
                    &serde_json::json!({
                        "round": round,
                        "lane": { "Sp": { "harness": id } },
                        "slice": slice,
                        "planned_secs": 100,
                        "elapsed_secs": 100,
                        "execs": 1_000_000,
                        "edges_new": 10,
                        "features_new": 10,
                        "corpus_files": 10,
                        "counters_total": 0,
                        "covered": 20,
                        "replay_secs": 0,
                        "entered_fuzz_loop": true,
                        "elapsed_real_secs": 100,
                        "fork": fork,
                    })
                    .to_string(),
                );
                text.push('\n');
            }
        }
        let dir = base.join(format!("r{round}/state"));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("lane_samples.jsonl"), text).unwrap();
        std::fs::write(
            dir.join("budget_decision.json"),
            serde_json::to_vec(&serde_json::json!({
                "mode": "single_layer_equal_wall",
                "election_phase": true,
                "fork_plan": [fork, fork, fork],
            }))
            .unwrap(),
        )
        .unwrap();
    }

    #[test]
    fn elects_by_marginal_delta_not_by_stored_coverage() {
        let base = std::env::temp_dir().join(format!("ff_elect_delta_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let all: Vec<u64> = (1..=40).collect();
        write_round(
            &base,
            2,
            &[
                ("0001", all[..20].to_vec()),
                ("0002", all[..25].to_vec()),
                ("0003", all[..35].to_vec()),
            ],
        );
        write_elite(&base, &all[..20], 20);
        write_ledger(&base, 2, &["0001", "0002", "0003"], 4);

        select_elite(&args_of(&base), 2).expect("select_elite 应成功");

        let v: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(base.join("elite.json")).unwrap()).unwrap();
        // Δ = {0, 5, 15}，band = 5 → 只有 0003 独立领先（超出 band）。
        assert_eq!(v.get("harness_id").and_then(|x| x.as_str()), Some("0003"));
        assert_eq!(v.get("schema_version").and_then(|x| x.as_u64()), Some(2));
        assert_eq!(v.get("cov_delta").and_then(|x| x.as_u64()), Some(15));
        assert_eq!(v.get("cov_start").and_then(|x| x.as_u64()), Some(20));
        assert_eq!(v.get("forks").and_then(|x| x.as_u64()), Some(4));
        assert_eq!(v.get("reign").and_then(|x| x.as_u64()), Some(1));
        assert_eq!(
            v.pointer("/decision/reason").and_then(|x| x.as_str()),
            Some("unique_best")
        );
        assert_eq!(
            v.pointer("/decision/primary").and_then(|x| x.as_str()),
            Some("delta")
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn keeps_incumbent_when_every_candidate_regresses() {
        let base = std::env::temp_dir().join(format!("ff_elect_keep_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let all: Vec<u64> = (1..=40).collect();
        // 三个候选都只覆盖前 10 个站点，远低于高水位 20 - band(5)。
        write_round(
            &base,
            2,
            &[
                ("0001", all[..10].to_vec()),
                ("0002", all[..10].to_vec()),
                ("0003", all[..10].to_vec()),
            ],
        );
        write_elite(&base, &all[..20], 20);
        write_ledger(&base, 2, &["0001", "0002", "0003"], 4);

        select_elite(&args_of(&base), 2).expect("select_elite 应成功");

        let v: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(base.join("elite.json")).unwrap()).unwrap();
        // 现任保留：harness/覆盖不动，只推进 reign 与决策账本。
        assert_eq!(v.get("harness_id").and_then(|x| x.as_str()), Some("0001"));
        assert_eq!(v.get("round").and_then(|x| x.as_u64()), Some(1));
        assert_eq!(v.get("covered_branches").and_then(|x| x.as_u64()), Some(20));
        assert_eq!(v.get("reign").and_then(|x| x.as_u64()), Some(1));
        assert_eq!(
            v.pointer("/decision/reason").and_then(|x| x.as_str()),
            Some("all_regressed")
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn falls_back_to_legacy_rank_without_phase_ledger() {
        let base = std::env::temp_dir().join(format!("ff_elect_fallback_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let all: Vec<u64> = (1..=40).collect();
        write_round(
            &base,
            2,
            &[
                ("0001", all[..20].to_vec()),
                ("0002", all[..30].to_vec()),
            ],
        );
        write_elite(&base, &all[..20], 20);
        // 故意不写 budget_decision.json → 相位未知 → 闸门不过 → 退回存量覆盖。
        let dir = base.join("r2/state");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("lane_samples.jsonl"),
            serde_json::json!({
                "round": 2,
                "lane": { "Sp": { "harness": "0001" } },
                "slice": 0,
                "planned_secs": 100,
                "elapsed_secs": 100,
                "execs": 1_000_000,
                "edges_new": 10,
                "features_new": 10,
                "corpus_files": 10,
                "counters_total": 0,
                "covered": 30,
                "replay_secs": 0,
                "entered_fuzz_loop": true,
                "fork": 4,
            })
            .to_string(),
        )
        .unwrap();

        select_elite(&args_of(&base), 2).expect("select_elite 应成功");

        let v: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(base.join("elite.json")).unwrap()).unwrap();
        // 旧判据按存量覆盖选 0002（30 > 20）；决策账本必须写明这是回退路径。
        assert_eq!(v.get("harness_id").and_then(|x| x.as_str()), Some("0002"));
        assert_eq!(v.get("schema_version").and_then(|x| x.as_u64()), Some(2));
        assert_eq!(
            v.pointer("/decision/primary").and_then(|x| x.as_str()),
            Some("covered_legacy")
        );
        assert_eq!(
            v.pointer("/decision/reason").and_then(|x| x.as_str()),
            Some("exploit_phase_unequal_forks")
        );
        let _ = std::fs::remove_dir_all(&base);
    }
}

#[cfg(test)]
mod pool_tests {
    use super::*;
    use std::collections::BTreeSet;

    fn e(id: &str, round: u32, covered: u64, hits: &[&str]) -> PoolEntry {
        let hit_set: BTreeSet<String> = hits.iter().map(|s| s.to_string()).collect();
        PoolEntry {
            harness_id: id.to_string(),
            source_path: format!("/x/r{round}/harnesses/harness_{id}.c"),
            corpus_path: format!("/x/r{round}/fuzzers/fuzzer_{id}/corpus"),
            round,
            covered,
            banked: 0,
            effective: covered,
            execs: 1000,
            covered_from_edges: false,
            edges: covered,
            hit_set,
            last_parent_round: -1,
        }
    }

    /// 核心规则：重复个体（独特贡献 0）必须先被淘汰，
    /// 哪怕它的总覆盖比"小众但独特"的个体更高。
    #[test]
    fn pool_evicts_duplicate_before_unique() {
        // 池里已有 {a,b,c,d}；候选 X 与它完全重复（总数高：加了 covered），
        // 候选 Y 只有 {z} 一条独特边
        let pool = vec![e("old", 1, 100, &["a", "b", "c", "d"])];
        let cands = vec![
            e("dup", 2, 400, &["a", "b", "c", "d"]), // 总数最高，但独特=0
            e("small", 2, 1, &["z"]),                // 总数最低，但独特=1
        ];
        let (kept, _) = merge_pool(pool, cands, 2, 2);
        let ids: Vec<&str> = kept.iter().map(|x| x.harness_id.as_str()).collect();
        assert!(ids.contains(&"small"), "独特个体必须留下：{ids:?}");
        // 零贡献成员最多留 1 个，且留覆盖更高的那个（dup 400 > old 100）
        let zeros: Vec<&PoolEntry> = kept
            .iter()
            .filter(|x| x.harness_id == "dup" || x.harness_id == "old")
            .collect();
        // 已有独特成员时，副本一个都不留
        assert_eq!(zeros.len(), 0, "有真血脉时副本不该占容量：{ids:?}");
    }

    /// 实测形状（lcms-pool）：3 个成员里 2 个只独享 1%，不该占池容量。
    #[test]
    fn pool_drops_members_below_unique_threshold() {
        // 0003 独享 44 条；0002/0001 只独享 1-2 条（< 2%）
        let mut big: Vec<String> = (0..284).map(|i| format!("e{i}")).collect();
        let mut mid: Vec<String> = (0..262).map(|i| format!("e{i}")).collect();
        let mut small: Vec<String> = (0..240).map(|i| format!("e{i}")).collect();
        // 各自有一条"独享"的边
        big.push("only_big_1".into());
        big.push("only_big_2".into());
        mid.push("only_mid".into());
        small.push("only_small".into());
        let pool = vec![
            e("big", 1, 286, &big.iter().map(|s| s.as_str()).collect::<Vec<_>>()),
            e("mid", 1, 263, &mid.iter().map(|s| s.as_str()).collect::<Vec<_>>()),
            e("small", 1, 241, &small.iter().map(|s| s.as_str()).collect::<Vec<_>>()),
        ];
        let (kept, _) = merge_pool(pool, vec![], 3, 2);
        let ids: Vec<&str> = kept.iter().map(|x| x.harness_id.as_str()).collect();
        assert!(ids.contains(&"big"), "独享充足的血脉必须保留：{ids:?}");
        assert_eq!(
            kept.len(),
            1,
            "只该留下 big（mid/small 独享 1 条 = 0.4% < 2%）：{ids:?}"
        );
    }

    /// 池可以不满：两个零贡献成员不会一起占槽。
    #[test]
    fn pool_never_keeps_two_redundant_members() {
        let pool = vec![e("a", 1, 100, &["1", "2"])];
        let cands = vec![
            e("b", 2, 99, &["1", "2"]),
            e("c", 2, 98, &["1", "2"]),
            e("d", 2, 1, &["9"]),
        ];
        let (kept, _) = merge_pool(pool, cands, 3, 2);
        let zeros = kept
            .iter()
            .filter(|x| x.harness_id != "d")
            .count();
        assert_eq!(zeros, 0, "冗余成员一个都不留：{:?}", kept.iter().map(|x| &x.harness_id).collect::<Vec<_>>());
        assert!(kept.iter().any(|x| x.harness_id == "d"), "独特个体在内");
    }

    #[test]
    fn pool_respects_capacity() {
        let pool = vec![e("p1", 1, 10, &["a"]), e("p2", 1, 10, &["b"])];
        let cands = vec![e("c1", 2, 10, &["c"]), e("c2", 2, 10, &["d"])];
        let (kept, _) = merge_pool(pool, cands, 2, 2);
        assert_eq!(kept.len(), 2, "不得超过 m");
    }

    #[test]
    fn parent_rotates_between_top_two() {
        // 两个独特个体，pool_size=2；第一次选后，第二次应当轮到另一个
        let pool = vec![e("a", 1, 100, &["1", "2"]), e("b", 1, 50, &["9"])];
        let (_kept, p1) = merge_pool(pool.clone(), vec![], 2, 2);
        let p1 = p1.expect("应选出母体");
        let (kept2, p2) = merge_pool(_kept, vec![], 2, 3);
        let p2 = p2.expect("应选出母体");
        assert_ne!(
            p1.harness_id, p2.harness_id,
            "母体应在 top-2 之间轮换（a={} b={}，kept={:?}）",
            p1.harness_id, p2.harness_id,
            kept2.iter().map(|x| &x.harness_id).collect::<Vec<_>>()
        );
    }

    /// 身份是 (round, harness_id)：同一轮同 id 才替换（重跑场景）。
    #[test]
    fn candidate_replaces_same_round_same_id() {
        let pool = vec![e("h1", 1, 10, &["a"])];
        let cands = vec![e("h1", 1, 20, &["a", "b"])];
        let (kept, _) = merge_pool(pool, cands, 3, 2);
        assert_eq!(kept.len(), 1, "同一轮同 id 应被替换：{kept:?}");
        assert_eq!(kept[0].covered, 20, "应以新测量为准");
    }

    /// 跨轮同号是**两个不同个体**（id 每轮从 0001 重来），不能互相顶替。
    #[test]
    fn cross_round_same_id_are_distinct() {
        let pool = vec![e("h1", 1, 10, &["a", "b", "c"])];
        let cands = vec![e("h1", 5, 20, &["d", "e", "f"])];
        let (kept, _) = merge_pool(pool, cands, 3, 5);
        assert_eq!(kept.len(), 2, "跨轮同号应共存：{kept:?}");
        let rounds: Vec<u32> = kept.iter().map(|x| x.round).collect();
        assert!(rounds.contains(&1) && rounds.contains(&5), "{rounds:?}");
    }

    /// `hit_set` 里混着 harness 自身分支；算独特贡献时必须滤掉，
    /// 否则每个 harness 都"天然独特"（各自身文件不同）。
    #[test]
    fn crate_hits_ignores_harness_lines() {
        let x = e("h1", 1, 2, &["/x/src/dec/webp_dec.c:322:13", "/x/src/build/harness_0001.c:59:7"]);
        let got = x.crate_hits();
        assert_eq!(got.len(), 1, "harness 自身行不算库覆盖：{got:?}");
        assert!(got.iter().next().unwrap().contains("webp_dec.c"));
    }
}

#[cfg(test)]
mod unique_tests {
    use super::*;
    use std::collections::BTreeSet;

    fn s(items: &[&str]) -> BTreeSet<String> {
        items.iter().map(|x| x.to_string()).collect()
    }

    #[test]
    fn unique_counts_only_exclusive_edges() {
        let a = s(&["1", "2", "3"]);
        let b = s(&["1", "2"]);
        let c = s(&["4"]);
        // a 独占 3；b 没有独占（1/2 都被 a 有）；c 独占 4
        assert_eq!(unique_contributions(&[a, b, c]), vec![1, 0, 1]);
    }

    #[test]
    fn identical_sets_have_zero_unique() {
        let a = s(&["1", "2"]);
        let b = s(&["1", "2"]);
        assert_eq!(unique_contributions(&[a, b]), vec![0, 0]);
    }

    #[test]
    fn disjoint_sets_each_fully_unique() {
        let a = s(&["1", "2"]);
        let b = s(&["3"]);
        assert_eq!(unique_contributions(&[a, b]), vec![2, 1]);
    }

    #[test]
    fn against_pool_discounts_edges_pool_already_has() {
        // 池里已有 {1,2}；候选 A={1,2,3} 只独享 3；候选 B={7} 独享 7
        let pool = vec![s(&["1", "2"])];
        let cands = vec![s(&["1", "2", "3"]), s(&["7"])];
        assert_eq!(unique_against(&cands, &pool), vec![1, 1]);
    }

    #[test]
    fn pool_can_reduce_unique_to_zero() {
        // 池里已有 {1,2,3}，候选 {1,2,3} 完全重复 → 独特贡献 0（该被淘汰/拒收）
        let pool = vec![s(&["1", "2", "3"])];
        let cands = vec![s(&["1", "2", "3"])];
        assert_eq!(unique_against(&cands, &pool), vec![0]);
    }
}

#[cfg(test)]
mod preflight_scope_tests {
    use super::*;

    #[test]
    fn manifest_dep_detects_target_package() {
        let with = "[dependencies]\nsalvo-jwt-auth = { path = \"../crates/jwt-auth\" }\nsalvo_core = { path = \"../crates/core\", default-features = false }\n";
        assert!(fuzz_manifest_depends_on(with, "salvo_core"));
        // `-`/`_` 归一
        assert!(fuzz_manifest_depends_on(with, "salvo-jwt-auth"));
        // alias: package = "…"
        let alias = "[dependencies]\ncore = { package = \"salvo_core\", path = \"../crates/core\" }\n";
        assert!(fuzz_manifest_depends_on(alias, "salvo_core"));
        // 只有兄弟成员 → 不算
        assert!(!fuzz_manifest_depends_on(with, "salvo_tus"));
        // 注释里的名字不算
        assert!(!fuzz_manifest_depends_on("# salvo_core = ...\n[dependencies]\nbase64 = \"0.22\"\n", "salvo_core"));
    }

    #[test]
    fn manifest_dep_detects_dot_section_form() {
        // Cargo 的点号写法（tquic 的实际形态，2026-11-30 实测）。
        let m = "[package]\nname = \"tquic-fuzz\"\n\n[dependencies]\nlibfuzzer-sys = \"0.4\"\n\n[dependencies.tquic]\npath = \"..\"\n";
        assert!(fuzz_manifest_depends_on(m, "tquic"));
        // 引号形式
        assert!(fuzz_manifest_depends_on("[dependencies.\"tquic\"]\npath = \"..\"\n", "tquic"));
        // 其它段里的同名键不能算
        assert!(!fuzz_manifest_depends_on("[features]\ntquic = [\"x\"]\n", "tquic"));
    }

    #[test]
    fn preflight_fails_fast_when_manifest_lacks_target() {
        let base = std::env::temp_dir().join(format!("faio-preflight-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(base.join("src/fuzz")).unwrap();
        std::fs::write(
            base.join("src/fuzz/Cargo.toml"),
            "[package]\nname = \"upstream-fuzz\"\n[dependencies]\nsalvo-jwt-auth = { path = \"../crates/jwt-auth\" }\n",
        )
        .unwrap();
        let err = preflight_existing_fuzz(&base.join("src"), &base, "salvo_core").unwrap_err();
        let msg = format!("{err}");
        assert!(msg.contains("没有依赖 `salvo_core`"), "{msg}");
        // 证据落盘
        let ev = std::fs::read_to_string(base.join("state/preflight_scope.json")).expect("证据");
        assert!(ev.contains("\"depends_on_target\": false"), "{ev}");
        // 依赖存在时放行
        std::fs::write(
            base.join("src/fuzz/Cargo.toml"),
            "[package]\nname = \"upstream-fuzz\"\n[dependencies]\nsalvo_core = { path = \"../crates/core\" }\n",
        )
        .unwrap();
        assert!(preflight_existing_fuzz(&base.join("src"), &base, "salvo_core").is_ok());
        let _ = std::fs::remove_dir_all(&base);
    }
}

#[cfg(test)]
mod tests {

    /// 回归（2026-11-30）：uniform 必须按 fork×秒判，峰值口径会把 8/2/2/2 认证成"公平"。
    #[test]
    fn forks_uniform_uses_fork_seconds_not_peak() {
        assert!(super::forks_uniform_by_secs(&[1767 * 4, 1767 * 4, 1767 * 4]));
        // 峰值同为 8，但总量差 2 倍 → 必须判不等
        assert!(!super::forks_uniform_by_secs(&[
            1767 * 8,
            1767 * 2,
            1767 * 2
        ]));
        // 单路不成"选举"
        assert!(!super::forks_uniform_by_secs(&[1767 * 8]));
    }


    /// 回归（2026-11-24）：单轮超时必须是"fuzz 墙钟 + 非 fuzz 开销"。
    /// 旧公式 `fuzz×(2k+2)+45min` 在 k=4、fuzz=28260 时给出 78.5 小时，
    /// 等于"每轮 fuzz 上限"没有任何机制执行。
    #[test]
    /// 回归（2026-11-24，Phase 3）：`insufficient` 不能被当成"未收敛"。
    /// 它是样本不足（片太短/exec/s 太低），与"这轮质量不合格"是两件事；
    /// 旧实现把两者一起判 `plateau_unreached`，导致 C 目标结构上不可能 complete。
    #[test]
    fn insufficient_slot_is_not_plateau_unreached() {
        // 唯一目录：同进程内其它测试也用 pid 命名会互删（2026-11-24 实测并行冲突）
        let uniq = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let d = std::env::temp_dir().join(format!("ff_plat_{}_{uniq}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join("state")).unwrap();
        std::fs::write(
            d.join("state/plateau.json"),
            r#"{"0001":"saturated(zero-growth)","0002":"insufficient(one-slice)","0003":"improving(new-edges)"}"#.as_bytes(),
        )
        .unwrap();
        let bad = super::unplateaued_slots(&d).expect("0003 还在长，必须报未收敛");
        assert!(bad.contains("0003"), "{bad}");
        assert!(!bad.contains("0002"), "insufficient 不得算未收敛：{bad}");
        assert!(!bad.contains("0001"), "{bad}");
        // 全是 saturated / insufficient → 不算未收敛
        std::fs::write(
            d.join("state/plateau.json"),
            r#"{"0001":"saturated(x)","0002":"insufficient(y)"}"#.as_bytes(),
        )
        .unwrap();
        assert!(super::unplateaued_slots(&d).is_none());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn round_timeout_covers_the_planned_wall_clock() {
        // **B1 回归**：截止必须装得下 `plan_budget` 给出的计划串行墙钟。
        // 2026-11-24 之前这里写死 9,900s，而计划墙钟是 12,366s → SP 层被砍约 47%。
        for (fuzz, k) in [(28_260u64, 4u32), (28_260, 8), (11_200, 4), (3_600, 2)] {
            let plan = faio_core::budget::plan_budget(fuzz, 1, k);
            let wall = plan.global_secs + plan.sp_secs;
            let deadline = super::round_timeout_secs(fuzz, k);
            assert!(
                deadline >= wall,
                "fuzz={fuzz} k={k}: 截止 {deadline}s 装不下计划墙钟 {wall}s（B1 复现）"
            );
            // 派活超时（父进程让 executor 干活的硬超时）也必须 ≤ 轮截止
            let dispatch = faio_agents::orchestrator::executor_dispatch_secs(
                Some(&plan),
                fuzz,
                4,
            );
            assert!(
                dispatch <= deadline,
                "fuzz={fuzz} k={k}: 派活 {dispatch}s 超过轮截止 {deadline}s"
            );
        }
        // 旧公式会给出 28260*10+2700 = 285300s（79h）——必须远离这个量级
        assert!(super::round_timeout_secs(28_260, 4) < 285_300 / 10);
        // 小预算也保底 90 分钟（harness+coverage 要留够）
        assert_eq!(super::round_timeout_secs(60, 4), 90 * 60);
        // k 越大墙钟越短（SP 并行），超时也应随之缩短
        let a = super::round_timeout_secs(28_260, 4);
        let b = super::round_timeout_secs(28_260, 8);
        assert!(b < a, "k=8 的墙钟应更短：{b} vs {a}");
    }

    fn write_marker(
        base: &std::path::Path,
        n: u32,
        status: &str,
        continued: bool,
        reason: &str,
    ) {
        let d = base.join(format!("r{n}"));
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(
            d.join("campaign_round_complete.json"),
            serde_json::to_vec(&serde_json::json!({
                "round": n,
                "status": status,
                "continued": continued,
                "reason": reason,
                "target_commit": "src-sha256:deadbeef",
            }))
            .unwrap(),
        )
        .unwrap();
    }

    fn test_args(base: &std::path::Path) -> CampaignArgs {
        CampaignArgs {
            crate_name: "demo".into(),
            lang: "c".into(),
            src: base.join("src"),
            base: base.to_path_buf(),
            k: 4,
            fuzz_secs: 60,
            slices: 1,
            agent_epochs: 1,
            manager_epochs: 1,
            max_round_tokens: 0,
            crate_version: None,
            commit: Some("src-sha256:deadbeef".into()),
            total_budget: None,
            total_secs: None,
        }
    }

    /// 回归（2026-11-23 复盘）：把"完成 / 推进 / 失败"钉成**一份**定义。
    ///
    /// 真实形状来自 `/home/wlk/runs/该次运行`：r1/r2 是 degraded+continued=true
    /// （coverage 传感器全挂，`coverage/` 里只有 attempt.json），续跑会跳过它们，
    /// 但它们不是"完成"；`degraded+continued=false` 是链停，续跑必须重做。
    /// 0 崩溃的轮次也要在 .md 里留下口径，否则读者以为整节被漏写。
    #[test]
    fn zero_crash_round_still_states_evidence_status() {
        let base = std::env::temp_dir().join(format!("faio-fp-zero-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(base.join("r1/fuzzers")).expect("dirs");
        std::fs::write(base.join("r1/round_report.md"), "# 报告\n").expect("report");

        aggregate_fingerprints(&base);

        let md = std::fs::read_to_string(base.join("r1/round_report.md")).expect("md");
        assert!(md.contains("本轮无崩溃输入"), "{md}");
        assert!(md.contains("evidence_status = none"), "{md}");
        let _ = std::fs::remove_dir_all(&base);
    }

    /// 溯源信息必须只取一次：运行中重编二进制时，后取的那次会得到
    /// `... (deleted)` 与空 sha（实测 smoke4 的 manifest 就是这样）。
    #[test]
    fn provenance_is_captured_once_and_complete() {
        let a = provenance_fields();
        let b = provenance_fields();
        assert_eq!(a, b, "两次调用必须完全一致（缓存）");
        let sha = a.get("binary_sha256").and_then(|x| x.as_str()).unwrap_or("");
        assert_eq!(sha.len(), 64, "二进制 sha 必须是 64 位十六进制: {a}");
        assert!(
            !a.get("binary")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .contains("(deleted)"),
            "不能记录已删除的路径: {a}"
        );
    }

    /// 指纹账本必须有 .md 读者：否则报告里只剩"618 个 artifact"。
    #[test]
    fn fingerprint_ledger_is_rendered_into_round_report() {
        let base = std::env::temp_dir().join(format!("faio-fp-report-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let lane = base.join("r1/fuzzers/fuzzer_0004");
        std::fs::create_dir_all(&lane).expect("lane");
        std::fs::create_dir_all(base.join("r1")).expect("round");
        std::fs::write(base.join("r1/round_report.md"), "# 报告\n").expect("report");
        std::fs::write(
            lane.join("crash_fingerprints.json"),
            r#"{"schema_version":1,"harness":"0004","round":"r1","source":"replays","sampled":"stride-over-sha1-order","inputs":618,"unique_fingerprints":2,"crashed_probes":256,"probed":256,"probe_total":618,"unparsed":0,"probe_coverage":0.414,"stop_reason":"novelty_exhausted","fingerprints":[]}"#,
        )
        .expect("ledger");

        aggregate_fingerprints(&base);

        let md = std::fs::read_to_string(base.join("r1/round_report.md")).expect("md");
        assert!(md.contains("## 崩溃证据口径"), "{md}");
        assert!(
            md.contains("| 0004 | 618 | 2 | 256 | 618 | 0.414 | novelty_exhausted |"),
            "{md}"
        );
        // 口径说明必须在 .md 里，不能只躺在注释
        assert!(md.contains("下界") && md.contains("不是独立缺陷数"), "{md}");
        let summary = std::fs::read_to_string(base.join("r1/state/crash_fingerprints.json"))
            .expect("summary");
        assert!(summary.contains("\"unique_fingerprints\": 2"), "{summary}");
        let _ = std::fs::remove_dir_all(&base);
    }

    /// unsafe 覆盖门红灯必须**真的到达**下一轮 guidance：只写一个 standalone
    /// `unsafe_gate.md` 是没用的 —— `is_guidance_file` 不认它，`load_prev_guidance`
    /// 又把"一个文件 → 一个 spec"一一对应，多一个文件会让 slot 错位。
    #[test]
    fn unsafe_gate_instruction_is_appended_into_forwarded_guidance() {
        let base = std::env::temp_dir().join(format!("faio-gate-fwd-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let r1 = base.join("r1");
        let gdir = r1.join("coverage_guidance");
        std::fs::create_dir_all(&gdir).expect("gdir");
        std::fs::create_dir_all(r1.join("state")).expect("state");
        let guidance = "## 目标 API 组\n- `a::x`、`a::y`、`a::z`\n## 必需 helper\n- h\n## 期望参数值\n- 1\n";
        std::fs::write(gdir.join("harness_0001_s1_guidance.md"), guidance).expect("w1");
        std::fs::write(gdir.join("harness_0002_s1_guidance.md"), guidance).expect("w2");
        std::fs::write(
            r1.join("state/unsafe_gate.json"),
            serde_json::json!({
                "failed_lanes": [{
                    "harness": "0001",
                    "unguarded_total": 3,
                    "unguarded_hit": 0,
                    "instruction": "## 覆盖门：执行没有进入危险面（必须重写 body）\n标量：`src/lib.rs:40`"
                }]
            })
            .to_string(),
        )
        .expect("gate");

        let r2 = base.join("r2");
        std::fs::create_dir_all(&r2).expect("r2");
        forward_guidance(&base, 2, &r2).expect("forward");

        let dst = r2.join("inputs/prev_guidance");
        let hit = std::fs::read_to_string(dst.join("harness_0001_s1_guidance.md")).expect("md1");
        assert!(hit.contains("覆盖门：执行没有进入危险面"), "{hit}");
        assert!(hit.contains("## 目标 API 组"), "原有三节必须保留：{hit}");
        let other = std::fs::read_to_string(dst.join("harness_0002_s1_guidance.md")).expect("md2");
        assert!(!other.contains("覆盖门"), "不相关的 lane 不能被追加：{other}");
        let _ = std::fs::remove_dir_all(&base);
    }

    /// workspace 支持（2026-11-28 salvo 实测）：virtual workspace 要能识别，
    /// 成员目录要能被找到，且 `--src` 指向成员时要上溯到根。
    #[test]
    fn virtual_workspace_is_detected_and_member_found() {
        let base = std::env::temp_dir().join(format!("faio-ws-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(base.join("crates/core")).unwrap();
        std::fs::write(base.join("Cargo.toml"), "[workspace]\nmembers = [\"crates/*\"]\n").unwrap();
        std::fs::write(
            base.join("crates/core/Cargo.toml"),
            "[package]\nname = \"salvo_core\"\nversion = { workspace = true }\n",
        )
        .unwrap();
        assert!(is_virtual_workspace(&base), "有 [workspace] 无 [package] 必须判为 virtual");
        let member = workspace_member(&base, "salvo_core").expect("应找到成员");
        assert!(member.ends_with("crates/core"), "{}", member.display());
        // 成员目录上溯到根
        assert_eq!(
            workspace_root_of(&base.join("crates/core")),
            Some(base.clone())
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    /// 手工 bootstrap 出来的 fuzz 工程必须把依赖路径指到成员目录（不是 `..`）。
    #[test]
    fn workspace_bootstrap_points_dependency_at_member() {
        let base = std::env::temp_dir().join(format!("faio-wsb-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let member = base.join("crates/core");
        std::fs::create_dir_all(&member).unwrap();
        bootstrap_workspace_fuzz(&base, &member, "salvo_core").expect("bootstrap");
        let m = std::fs::read_to_string(base.join("fuzz/Cargo.toml")).unwrap();
        assert!(m.contains("salvo_core = { path = \"crates/core\" }"), "{m}");
        assert!(m.contains("cargo-fuzz = true"), "{m}");
        assert!(base.join("fuzz/fuzz_targets").is_dir());
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn round_outcomes_are_complete_advanced_or_failed() {
        let base = std::env::temp_dir().join(format!("ff_outcome_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        write_marker(&base, 1, "complete", false, "three_valid_guidances");
        write_marker(&base, 2, "degraded", true, "coverage_degraded_zero_guidance");
        write_marker(&base, 3, "degraded", false, "zero_guidance_gain");
        write_marker(&base, 4, "failed", false, "build_failed: exit=1");
        // 中断/进行中：目录在、没有终态标记
        std::fs::create_dir_all(base.join("r5")).unwrap();
        write_marker(&base, 6, "complete", true, "");
        std::fs::write(base.join("r6/campaign_round_complete.json"), "{not json").unwrap();

        assert_eq!(round_outcome(&base, 1), RoundOutcome::Complete);
        assert_eq!(round_outcome(&base, 2), RoundOutcome::Advanced);
        assert_eq!(round_outcome(&base, 3), RoundOutcome::Failed, "链停不能算推进");
        assert_eq!(round_outcome(&base, 4), RoundOutcome::Failed);
        assert_eq!(round_outcome(&base, 5), RoundOutcome::Failed, "无终态标记 = 没越过");
        assert_eq!(round_outcome(&base, 6), RoundOutcome::Failed, "坏标记必须重做，不许当完成");

        let tally = round_tally(&base);
        assert_eq!(
            tally,
            RoundTally {
                complete: 1,
                advanced: 1,
                failed: 4
            }
        );
        assert_eq!(tally.total(), 6, "三态合计必须等于轮目录数");

        // 续跑判据 ⇔ `moved_on()`：只有"完成/推进"跳过，链停/失败一律重做。
        assert!(round_outcome(&base, 1).moved_on());
        assert!(round_outcome(&base, 2).moved_on());
        assert!(!round_outcome(&base, 3).moved_on(), "degraded 但链停 → 重做");
        assert_eq!(
            outcome_reasons(&base, RoundOutcome::Advanced),
            vec![("coverage_degraded_zero_guidance".to_string(), 1)]
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    /// 回归（2026-11-23）：report 抬头必须一眼给出三态，且推进轮要带原因。
    ///
    /// 旧文案 `轮数: 2（complete 0）` 会被读成"两轮都没跑成"；真相是两轮都停在
    /// 覆盖传感器上。计数还必须**从盘上 marker 现算**：manifest 可能是上一版二进制写的。
    #[test]
    fn report_headline_states_three_outcomes_and_advanced_reason() {
        let base = std::env::temp_dir().join(format!("ff_rept_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        write_marker(&base, 1, "degraded", true, "coverage_degraded_zero_guidance");
        write_marker(&base, 2, "degraded", true, "coverage_degraded_zero_guidance");
        write_marker(&base, 3, "degraded", false, "zero_guidance_gain");
        std::fs::create_dir_all(base.join("src")).unwrap();
        // 陈旧 manifest（上一版二进制写的）：报告不许信它。
        std::fs::write(
            base.join("manifest.json"),
            r#"{"rounds_completed":0,"rounds_advanced":0}"#,
        )
        .unwrap();

        write_report(&test_args(&base)).expect("write_report");

        let md = std::fs::read_to_string(base.join("report.md")).expect("report.md");
        assert!(
            md.contains("轮数: 3（完成 0 / 推进 2 / 失败 1）"),
            "抬头必须三态并重：\n{md}"
        );
        assert!(md.contains("完成：三道闸全绿"), "必须当场给出定义：\n{md}");
        assert!(md.contains("推进：本轮已落终态"), "{md}");
        assert!(md.contains("失败：没越过本轮"), "{md}");
        assert!(md.contains("**推进原因**"), "{md}");
        assert!(md.contains("`coverage_degraded_zero_guidance` ×2"), "{md}");
        assert!(
            md.contains("覆盖能力故障"),
            "必须点明这是传感器故障、不是进展：\n{md}"
        );
        assert!(md.contains("**失败轮**：[3]"), "{md}");
        assert!(!md.contains("complete 0"), "旧文案不许回来：\n{md}");
        let _ = std::fs::remove_dir_all(&base);
    }

    /// 回归（评审 P2）：覆盖率的测量噪声不能当成退化，但真实回退必须抓住。
    #[test]
    fn ratchet_ignores_measurement_noise_only() {
        // 实测抖动 1548/1564/1551 → 16 个计数，必须放过
        assert!(!regressed_beyond_noise(1548, 1564));
        assert!(!regressed_beyond_noise(1551, 1564));
        // 真实回退（5%）必须抓住
        assert!(regressed_beyond_noise(1400, 1564));
        // 进步永远不算退化
        assert!(!regressed_beyond_noise(1600, 1564));
    }

    /// 驱动级回归（评审 P0）：构建失败的前两次必须重试，第三次放弃；
    /// 其它原因一次都不重试。
    #[test]
    fn decide_attempt_covers_nonzero_exit_not_just_timeout() {
        // 这是 2026-11-27 现场的核心：`Ok(false)`（正常退出、退出码非 0）
        // 必须和 `Err` 一样进入重试判定。
        assert_eq!(
            decide_attempt(false, "build_failed: build.sh 失败（exit=2）", 1),
            AttemptVerdict::Retry
        );
        assert_eq!(
            decide_attempt(false, "build_failed: x", 2),
            AttemptVerdict::Retry
        );
        // 预算用完 → 不再重试
        assert_eq!(
            decide_attempt(false, "build_failed: x", 3),
            AttemptVerdict::Fail
        );
        // 业务失败不重试（各 streak 自己管）
        assert_eq!(
            decide_attempt(false, "zero_measured", 1),
            AttemptVerdict::Fail
        );
        assert_eq!(decide_attempt(true, "", 1), AttemptVerdict::Done);
    }

    #[test]
    fn build_failed_retries_twice_then_gives_up() {
        assert!(should_retry_round("build_failed: build.sh 失败（exit=1）", 1));
        assert!(should_retry_round("build_failed: x", 2));
        assert!(!should_retry_round("build_failed: x", 3));
        assert!(!should_retry_round("zero_measured", 1));
        assert!(!should_retry_round("state error: build.sh 失败", 1), "前缀不对不得重试");
    }

    /// 回归（评审 P0-1）：构建失败必须被判成基础设施故障（可重试），
    /// 而不是"未分级"→ 硬停 → 整轮作废。
    #[test]
    fn build_failure_is_infra_not_other() {
        assert_eq!(
            classify_degraded("build_failed: build.sh 失败（exit=1）"),
            DegradedKind::Infra
        );
        assert!(classify_degraded("build_failed").eq(&DegradedKind::Infra));
        // 业务失败不能被顺手归成 infra
        assert_ne!(classify_degraded("no_new_harness"), DegradedKind::Infra);
    }

    /// 回归：所有已知 degraded reason 都必须被显式归类。
    ///
    /// 为什么必须表驱动：原来 5 个 reason（zero_measured / no_campaign /
    /// k_overflow 等）全落进 `Other` → 命中硬停分支 → 基础设施抖动被当成
    /// "没有进展"判死刑（2026-11-19 评审 P1-9）。
    #[test]
    fn classify_degraded_covers_all_known_reasons() {
        // 第三态（2026-11-22）：不可达 ≠ 没进展
        assert!(matches!(
            classify_degraded("direction_unreachable"),
            DegradedKind::Infeasible
        ));
        // "修完仍无产出"留在 NoProgress：它必须有重试上限
        assert!(matches!(
            classify_degraded("no_measured_variant_after_repair"),
            DegradedKind::NoProgress
        ));
        // 基础设施没跑成 → 可重试
        for r in ["zero_measured", "no_campaign", "candidate_crash_without_measured"] {
            assert_eq!(classify_degraded(r), DegradedKind::Infra, "{r}");
        }
        // 契约没满足 → 只记录
        for r in [
            "k_overflow",
            "no_measured_variant",
            "coverage_attempted_zero_guidance",
            "coverage_guidance_below_three",
        ] {
            assert_eq!(classify_degraded(r), DegradedKind::Contract, "{r}");
        }
        // 真的没进展（测到了、方向也打中了，但没带来新分支）
        for r in ["zero_guidance_gain", "elite_only_no_variant", "guidance_no_site_hit"] {
            assert_eq!(classify_degraded(r), DegradedKind::NoProgress, "{r}");
        }
        // 第三态：**只有**"方向不可达"算 infeasible（不消耗 streak）
        assert_eq!(
            classify_degraded("direction_unreachable"),
            DegradedKind::Infeasible
        );
        // "修完仍无产出"是最贵的故障，必须留在 NoProgress 才有重试上限
        assert_eq!(
            classify_degraded("no_measured_variant_after_repair"),
            DegradedKind::NoProgress
        );
        // 传感器故障
        assert_eq!(
            classify_degraded("coverage_digest_failed: x"),
            DegradedKind::CapabilityOutage
        );
        // 未知 reason 仍然 fail-closed
        assert_eq!(classify_degraded("some_new_reason"), DegradedKind::Other);
    }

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
        let d = std::env::temp_dir().join(format!("faio-cov-{}", std::process::id()));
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
        // 第三态：不可达不算"没进展"；但"修完仍无产出"仍计入 NoProgress（有上限）
        assert_eq!(
            classify_degraded("no_measured_variant_after_repair"),
            DegradedKind::NoProgress
        );
        assert_eq!(
            classify_degraded("direction_unreachable"),
            DegradedKind::Infeasible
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
        assert_eq!(initial_streaks(&dir), (0, 2, 0));
        write(4, "degraded", "zero_guidance_gain");
        assert_eq!(initial_streaks(&dir), (1, 0, 0));
        // coverage 传感器故障单独计数，不能混进「没进展」
        write(5, "degraded", "coverage_degraded_zero_guidance");
        assert_eq!(initial_streaks(&dir), (1, 0, 1));
        write(6, "complete", "three_valid_guidances");
        assert_eq!(initial_streaks(&dir), (0, 0, 0));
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


/// 源码树里有没有 C/C++ 源文件（`.c` / `.h` / `.cc` / `.cpp`）。
///
/// 只看前两层目录：真实的 C 库入口都在 `include/`、`src/` 或根目录，
/// 深递归会在带 vendored 依赖的项目上白扫几万个文件。
fn has_c_sources(src: &std::path::Path) -> bool {
    fn scan(dir: &std::path::Path, depth: u8) -> bool {
        let Ok(rd) = std::fs::read_dir(dir) else {
            return false;
        };
        for e in rd.flatten() {
            let p = e.path();
            if p.is_dir() {
                if depth > 0
                    && !matches!(
                        p.file_name().and_then(|s| s.to_str()).unwrap_or(""),
                        "target" | ".git" | "node_modules"
                    )
                    && scan(&p, depth - 1)
                {
                    return true;
                }
            } else if matches!(
                p.extension().and_then(|s| s.to_str()),
                Some("c") | Some("h") | Some("cc") | Some("cpp") | Some("hpp")
            ) {
                return true;
            }
        }
        false
    }
    scan(src, 2)
}

#[cfg(test)]
mod degraded_class_tests {
    use super::*;

    #[test]
    fn coverage_outage_is_its_own_class() {
        // 2026-11-14 libarchive r1：这个 reason 落进 Other → 直接停链，
        // 2 路 measured + 1 个 crash artifact 全被丢掉。
        assert_eq!(
            classify_degraded("coverage_degraded_zero_guidance"),
            DegradedKind::CapabilityOutage
        );
        assert_eq!(
            classify_degraded("coverage_digest_failed: coverage 失败（exit status: 1）"),
            DegradedKind::CapabilityOutage
        );
        // 原有三分支行为不变
        assert_eq!(classify_degraded("zero_guidance_gain"), DegradedKind::NoProgress);
        assert_eq!(
            classify_degraded("guidance_gain_unmeasured"),
            DegradedKind::Unmeasured
        );
        assert_eq!(classify_degraded("something_new"), DegradedKind::Other);
    }
}

#[cfg(test)]
mod round_limit_tests {
    use super::*;

    #[test]
    fn planned_rounds_matches_the_loop_guard() {
        // 显示、报告、循环守卫同源：1 轮预算就只能跑 1 轮
        assert_eq!(planned_rounds_from(Some(11200), 11200), Some(1));
        // 2 轮要给足每轮 240s 开销
        assert_eq!(planned_rounds_from(Some(22880), 11200), Some(2));
        // 不设 total 就不限轮
        assert_eq!(planned_rounds_from(None, 11200), None);
        // 极小预算也至少 1 轮
        assert_eq!(planned_rounds_from(Some(1), 11200), Some(1));
    }
}

/// 环境指纹：编译器身份 + 允许前缀 + `facts.json` 里显式声明的第三方前缀。
///
/// 用途（2026-11-25）：续跑原来只比源码 sha。换编译器/换依赖前缀后源码没变，
/// 旧轮会被当成"已推进"跳过 —— 两个环境的证据混在同一本账上，而报告里看不出差别。
fn env_digest_of(src: &std::path::Path, build: &std::path::Path) -> String {
    let declared = faio_agents::env_guard::declared_prefixes(build);
    let policy = faio_agents::env_guard::EnvPolicy::new(src, build, &declared);
    let compiler = crate::lang::c::coverage::load_facts(src)
        .and_then(|f| f.compiler)
        .unwrap_or_else(|| std::path::PathBuf::from("clang"));
    policy.env_digest(&compiler)
}

/// 2026-11-25 复核 B3：旧分母（无 key_kind）与新 lcov profile 不得求交集。
#[cfg(test)]
mod key_kind_guard_tests {
    use super::*;

    #[test]
    fn legacy_denominator_vs_lcov_profile_is_measured_none() {
        let d = std::env::temp_dir().join(format!("ffkind_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        // 旧分母：没有 key_kind，键是 (file,line,col)
        let denom = serde_json::json!({
            "branches": [["/x/src/a.c", 10, 5]],
            "functions": ["f"],
            "sources": ["0001"]
        });
        std::fs::write(d.join("denominator.json"), denom.to_string()).unwrap();
        // 新 profile：lcov 量纲
        let prof = serde_json::json!({
            "crate_marker": "/x/src/",
            "key_kind": "lcov_v1",
            "functions": [],
            "branches": [{"function":"f","file":"/x/src/a.c","line":10,"col":0,"count":9,
                          "true_count":9,"false_count":0}]
        });
        std::fs::write(d.join("profile.json"), prof.to_string()).unwrap();
        assert!(
            hit_set_from_structured(&d.join("denominator.json"), &d.join("profile.json")).is_none(),
            "跨量纲必须返回 None（按未测量处理），不能给出一个看起来合理的错数"
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn same_kind_intersects_normally() {
        let d = std::env::temp_dir().join(format!("ffkind2_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let denom = serde_json::json!({
            "key_kind": "lcov_v1",
            "branches": [["/x/src/a.c", 10, 0]],
            "functions": [],
            "sources": ["0001"]
        });
        std::fs::write(d.join("denominator.json"), denom.to_string()).unwrap();
        let prof = serde_json::json!({
            "key_kind": "lcov_v1",
            "functions": [],
            "branches": [{"function":"f","file":"/x/src/a.c","line":10,"col":0,"count":3}]
        });
        std::fs::write(d.join("profile.json"), prof.to_string()).unwrap();
        let hits = hit_set_from_structured(&d.join("denominator.json"), &d.join("profile.json"))
            .expect("同量纲应当能求交");
        assert_eq!(hits.len(), 1);
        let _ = std::fs::remove_dir_all(&d);
    }
}

#[cfg(test)]
mod contract_compliance_tests {
    use super::*;

    #[test]
    fn counts_ok_total_and_rejections() {
        let base = std::env::temp_dir().join(format!("ffcomp_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(base.join("r1/state")).unwrap();
        std::fs::create_dir_all(base.join("r2/state")).unwrap();
        std::fs::write(
            base.join("r1/state/contract_check.json"),
            r#"{"checks":[{"harness":"0001","ok":true},{"harness":"0002","ok":false}]}"#,
        )
        .unwrap();
        std::fs::write(
            base.join("r2/state/contract_check.json"),
            r#"{"checks":[{"harness":"0001","ok":false}]}"#,
        )
        .unwrap();
        std::fs::write(
            base.join("r2/state/contract_gate.jsonl"),
            "{\"event\":\"rejected\"}\n{\"event\":\"ok\"}\n",
        )
        .unwrap();
        let (total, ok, none_n, rejected) = contract_compliance(&base);
        assert_eq!((total, ok, none_n, rejected), (1, 0, 0, 1));
        let _ = std::fs::remove_dir_all(&base);
    }
}
