//! `ff review`：把所有轮次的 findings 整理成**人工核验清单**。
//!
//! 工具只做机械分桶，不做"是不是漏洞"的最终判断。分桶依据是**账本里的证据**，
//! 不是本次重新跑出来的结果（review 不执行任何重放）：
//!
//! 1. **confirmed（确定）**：账本 triage 为 confirmed/confirmed-injected，**且**证据类别
//!    通过硬证据白名单（`sanitizer` / `oracle-assert`，或显式开 `FF_CONFIRM_ARITHMETIC`）。
//!    triage 说是 confirmed 但白名单不认的，**降级**到"待人工判定"并标注——本项目历史上
//!    就有绕过白名单直通晋升的记录，review 不能再把它标成"确定"。
//! 2. **suspected（待人工判定）**：可复现性由 `findings/` 入库门槛保证（3 次重放非 0、
//!    栈顶一致）；这里再要求锚点能解析、锚点落在 `<base>/src` 里、输入文件还在。
//!    需要人判断危害（尤其要在**发布版语义**下重放）。
//! 3. **undecided（无法判定）**：缺重放 / 缺输入 / 锚点解析不出 / 锚点不在源码。
//!    每条都带原因码，不并成一句"证据不足"。
//!
//! 三条硬约束：
//! - **不合并行**：同一锚点跨轮出现几次就列几行（加 `dup_group` 列供人工折叠），
//!   合并会丢复现命令、也会让"可复现"被旧的"无法判定"顶掉。
//! - **裁决只读**：人工裁决写 `<base>/review_decisions.jsonl`（append-only），
//!   review 只读它做 join，**永不改写**；每次 review 全量覆盖的只是派生视图。
//! - **不静默丢**：读失败/解析失败逐条计数并进 md，不能悄悄消失。

use clap::Args;
use ff_agents::findings::{is_hard_evidence_with, Finding};
use ff_core::FuzzForgeError;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use crate::findings_cmd::{
    anchor_path_in_src, arithmetic_confirmation_enabled, normalized_finding_signature,
};

/// `ff review` 的参数。
#[derive(Debug, Clone, Args)]
pub struct ReviewArgs {
    /// campaign 根目录（其下有 r1..rN）
    #[arg(long, value_name = "PATH")]
    pub base: PathBuf,
}

/// 三个机械分桶。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Bucket {
    Confirmed,
    Suspected,
    Undecided,
}

impl Bucket {
    pub fn label(self) -> &'static str {
        match self {
            Bucket::Confirmed => "确定",
            Bucket::Suspected => "待人工判定",
            Bucket::Undecided => "无法判定",
        }
    }
}

/// 无法判定/降级的原因码（每种对应不同的补救动作）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Reason {
    /// 重放不是 3 次、或有成功退出（入库门槛本应拦住）。
    MissingReplays,
    /// 触发输入文件不在了。
    ArtifactMissing,
    /// 栈顶解析不出源码锚点。
    NoAnchor,
    /// 锚点解析出来了，但不在 `<base>/src` 里（core/std/harness）。
    AnchorNotInSrc,
    /// triage=confirmed 但证据类别不在硬证据白名单（含 evidence_kind 缺失/unknown）。
    EvidenceNotWhitelisted,
}

impl Reason {
    pub fn code(self) -> &'static str {
        match self {
            Reason::MissingReplays => "missing_replays",
            Reason::ArtifactMissing => "artifact_missing",
            Reason::NoAnchor => "no_anchor",
            Reason::AnchorNotInSrc => "anchor_not_in_src",
            Reason::EvidenceNotWhitelisted => "evidence_not_whitelisted",
        }
    }
}

/// 人工裁决（读 `review_decisions.jsonl`；本程序只读不写）。
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub struct Decision {
    #[serde(default)]
    pub id: String,
    /// confirmed / excluded / downgraded
    #[serde(default)]
    pub verdict: String,
    #[serde(default)]
    pub note: String,
    #[serde(default)]
    pub by: String,
    #[serde(default)]
    pub at: String,
}

/// 清单里的一条（一次 finding 记录，不合并）。
#[derive(Debug, Clone, Serialize)]
pub struct ReviewEntry {
    /// 稳定身份：crate + 归一化锚点（无锚点退 trigger 输入 sha）。
    pub id: String,
    pub bucket: Bucket,
    pub reason: Option<Reason>,
    /// triage=confirmed 但被白名单降级。
    pub demoted: bool,
    pub triage: String,
    /// `confirmed-injected`：注入靶子的地面真值已知，不能和真 crate 漏洞混计。
    pub injected: bool,
    pub api_impl: String,
    pub api_public: Option<String>,
    pub evidence_kind: String,
    pub anchor: String,
    pub anchor_in_src: bool,
    pub round: String,
    pub round_no: u32,
    pub harness_id: String,
    pub replays: usize,
    pub input: String,
    pub repro: String,
    pub expected_vs_actual: String,
    /// 同组（同一崩溃签名）的展示用分组键；不用于合并。
    pub dup_group: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub decision: Option<Decision>,
}

/// 一次 review 的汇总（给 campaign 打日志/回写用）。
#[derive(Debug, Clone, Default, Serialize)]
pub struct ReviewSummary {
    pub confirmed: usize,
    /// 确定桶里属于**注入靶子**的条数（不计入真 crate 漏洞）。
    pub confirmed_injected: usize,
    pub suspected: usize,
    pub undecided: usize,
    pub parse_errors: usize,
    /// 能对上条目的裁决数。
    pub decisions: usize,
    /// 裁决文件里对不上任何条目的 id 数（人写错 id 时必须可见）。
    pub unmatched_decisions: usize,
    /// 裁决文件里解析失败的行数。
    pub bad_decisions: usize,
    pub md: String,
}

/// 容忍字段缺失的账本记录（不拿完整 `Finding` 当解析闸门，避免 schema 漂移丢条）。
#[derive(Debug, Clone, Default, Deserialize)]
struct Record {
    #[serde(default)]
    crate_name: String,
    #[serde(default)]
    api_impl: String,
    #[serde(default)]
    api_public: Option<String>,
    #[serde(default)]
    evidence_kind: String,
    #[serde(default)]
    triage: String,
    #[serde(default)]
    replays: Vec<Replay>,
    #[serde(default)]
    trigger_input: Input,
    #[serde(default)]
    repro_command: String,
    #[serde(default)]
    expected_vs_actual: String,
    #[serde(default)]
    round_id: String,
    #[serde(default)]
    harness_id: String,
}

#[derive(Debug, Clone, Default, Deserialize)]
struct Replay {
    #[serde(default)]
    exit_code: i32,
    #[serde(default)]
    stack_top: String,
}

#[derive(Debug, Clone, Default, Deserialize)]
struct Input {
    #[serde(default)]
    path: String,
    #[serde(default)]
    sha256: String,
}

/// 每轮的覆盖情况（清单完整性；缺轮/未完成轮要让人看见）。
#[derive(Debug, Clone, Default, Serialize)]
pub struct RoundStat {
    pub round: String,
    pub round_no: u32,
    /// marker 的 `status`：complete / degraded / failed / missing。
    /// **degraded 不算完成轮次**（与 campaign_driver 的 `completed_rounds` 口径一致）。
    pub status: String,
    /// marker 里的 reason（degraded/failed 时非空）。
    pub reason: String,
    /// `status == "complete"`。
    pub complete: bool,
    /// findings/*.json 的条数（含解析失败的）。
    pub findings: usize,
    pub candidate: usize,
    pub near_misses: usize,
    pub unclassified: usize,
    pub llm_error: usize,
}

/// 读一轮的状态：优先 `campaign_round_complete.json` 的 `status`/`reason`，
/// 没有 marker 时退回 `round_verdict.json`；两处都没有 = `missing`（不算完成）。
///
/// 注意：只有 `status == "complete"` 才算完成——`degraded` 的轮次 findings 仍然有效，
/// 但覆盖增益未被证实，不能在我的清单里显示成"完成"。
fn round_status(dir: &Path) -> (String, String) {
    let read = |name: &str| -> Option<serde_json::Value> {
        let text = std::fs::read_to_string(dir.join(name)).ok()?;
        serde_json::from_str(&text).ok()
    };
    if let Some(v) = read("campaign_round_complete.json") {
        let status = v
            .get("status")
            .and_then(|s| s.as_str())
            .unwrap_or("complete")
            .to_string();
        let reason = v
            .get("reason")
            .and_then(|s| s.as_str())
            .unwrap_or("")
            .to_string();
        return (status, reason);
    }
    if let Some(v) = read("round_verdict.json") {
        let status = v
            .get("status")
            .and_then(|s| s.as_str())
            .unwrap_or("missing")
            .to_string();
        let reason = v
            .get("reason")
            .and_then(|s| s.as_str())
            .unwrap_or("")
            .to_string();
        return (status, reason);
    }
    ("missing".to_string(), String::new())
}

/// 从 `findings.md` 里读计数行（缺失字段按 0）。
fn parse_findings_counts(text: &str) -> (usize, usize, usize, usize) {
    let get = |key: &str| -> usize {
        text.split_whitespace()
            .find_map(|tok| tok.strip_prefix(key))
            .and_then(|v| v.parse::<usize>().ok())
            .unwrap_or(0)
    };
    (
        get("candidate="),
        get("near_misses="),
        get("unclassified="),
        get("llm_error="),
    )
}

/// 扫描 `<base>/r*/findings/*.json`。返回条目 + 解析失败清单 + 每轮覆盖情况。
pub fn scan(
    base: &Path,
) -> Result<(Vec<ReviewEntry>, Vec<(String, String)>, Vec<RoundStat>), FuzzForgeError> {
    if !base.is_dir() {
        return Err(FuzzForgeError::config(format!(
            "review 需要 campaign 根目录，`{}` 不存在",
            base.display()
        )));
    }
    let src_root = base.join("src");
    let mut rounds: Vec<(u32, PathBuf)> = Vec::new();
    for e in std::fs::read_dir(base)
        .map_err(|e| FuzzForgeError::io(base, e))?
        .flatten()
    {
        let p = e.path();
        if !p.is_dir() {
            continue;
        }
        let name = p
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_default();
        let Some(rest) = name.strip_prefix('r') else {
            continue;
        };
        let Ok(n) = rest.parse::<u32>() else {
            continue;
        };
        rounds.push((n, p));
    }
    rounds.sort_by_key(|(n, _)| *n);

    let mut entries = Vec::new();
    let mut parse_errors = Vec::new();
    let mut round_stats: Vec<RoundStat> = Vec::new();
    for (n, dir) in rounds {
        let (status, reason) = round_status(&dir);
        let mut stat = RoundStat {
            round: format!("r{n}"),
            round_no: n,
            complete: status == "complete",
            status,
            reason,
            ..RoundStat::default()
        };
        if let Ok(text) = std::fs::read_to_string(dir.join("findings.md")) {
            let (candidate, near_misses, unclassified, llm_error) = parse_findings_counts(&text);
            stat.candidate = candidate;
            stat.near_misses = near_misses;
            stat.unclassified = unclassified;
            stat.llm_error = llm_error;
        }
        let fdir = dir.join("findings");
        let Ok(it) = std::fs::read_dir(&fdir) else {
            round_stats.push(stat);
            continue;
        };
        let mut files: Vec<PathBuf> = it
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.extension().map(|x| x == "json").unwrap_or(false))
            .filter(|p| {
                p.file_name()
                    .map(|x| x.to_string_lossy() != "replay_candidates.json")
                    .unwrap_or(false)
            })
            .collect();
        files.sort();
        for path in &files {
            stat.findings += 1;
            let text = match std::fs::read_to_string(path) {
                Ok(t) => t,
                Err(e) => {
                    parse_errors.push((path.display().to_string(), format!("读失败: {e}")));
                    continue;
                }
            };
            let rec: Record = match serde_json::from_str(&text) {
                Ok(r) => r,
                Err(e) => {
                    parse_errors.push((path.display().to_string(), format!("解析失败: {e}")));
                    continue;
                }
            };
            // dup_group 复用账本口径；完整 Finding 解析失败时退回 id。
            let dup_group = serde_json::from_str::<Finding>(&text)
                .map(|f| normalized_finding_signature(&f))
                .unwrap_or_default();
            entries.push(build_entry(rec, n, &src_root, dup_group));
        }
        round_stats.push(stat);
    }
    Ok((entries, parse_errors, round_stats))
}

fn build_entry(rec: Record, round_no: u32, src_root: &Path, dup_group: String) -> ReviewEntry {
    let anchor = rec
        .replays
        .iter()
        .find_map(|r| normalize_anchor(&r.stack_top, src_root))
        .unwrap_or_default();
    let in_src = !anchor.is_empty() && anchor_path_in_src(&anchor, src_root);
    let (bucket, reason, demoted) = classify_parts(&rec, &anchor, in_src);
    let id = entry_id(&rec, &anchor);
    ReviewEntry {
        id: id.clone(),
        bucket,
        reason,
        demoted,
        triage: rec.triage.clone(),
        injected: rec.triage == "confirmed-injected",
        api_impl: rec.api_impl.clone(),
        api_public: rec.api_public.clone(),
        evidence_kind: rec.evidence_kind.clone(),
        anchor,
        anchor_in_src: in_src,
        round: format!("r{round_no}"),
        round_no,
        harness_id: rec.harness_id.clone(),
        replays: rec.replays.len(),
        input: rec.trigger_input.path.clone(),
        repro: rec.repro_command.clone(),
        expected_vs_actual: rec.expected_vs_actual.clone(),
        dup_group: if dup_group.is_empty() {
            id
        } else {
            dup_group
        },
        decision: None,
    }
}

/// 分桶判据（纯函数）。
///
/// 顺序很重要：**先做完整性检查**（重放/输入/锚点/源码），再看证据白名单。
/// 否则一条 "confirmed 但锚点在 core/std、输入已删" 的记录会被标成
/// "待人工判定（原 confirmed 降级）"，与“待人工判定 = 锚点在 src”的定义冲突。
fn classify_parts(rec: &Record, anchor: &str, anchor_in_src: bool) -> (Bucket, Option<Reason>, bool) {
    // 与入库门槛一致：必须恰好 3 次重放且都非 0（review 读的是目录里所有 json，
    // 可能包含没走门禁的旧记录，所以要自己复核）。
    if rec.replays.len() != 3 || rec.replays.iter().any(|r| r.exit_code == 0) {
        return (Bucket::Undecided, Some(Reason::MissingReplays), false);
    }
    if !Path::new(&rec.trigger_input.path).is_file() {
        return (Bucket::Undecided, Some(Reason::ArtifactMissing), false);
    }
    if anchor.is_empty() {
        return (Bucket::Undecided, Some(Reason::NoAnchor), false);
    }
    if !anchor_in_src {
        return (Bucket::Undecided, Some(Reason::AnchorNotInSrc), false);
    }
    let counted = matches!(rec.triage.as_str(), "confirmed" | "confirmed-injected");
    let hard = is_hard_evidence_with(&rec.evidence_kind, arithmetic_confirmation_enabled());
    if counted && hard {
        return (Bucket::Confirmed, None, false);
    }
    if counted {
        // 历史记录里 confirmed 可能来自白名单之前的直通晋升：不认它，但保留标注。
        return (
            Bucket::Suspected,
            Some(Reason::EvidenceNotWhitelisted),
            true,
        );
    }
    (Bucket::Suspected, None, false)
}

/// 稳定 id：crate + 归一化锚点；没有锚点就用触发输入 sha。
fn entry_id(rec: &Record, anchor: &str) -> String {
    let key = if !anchor.is_empty() {
        format!("{}|{}", rec.crate_name, anchor)
    } else if !rec.trigger_input.sha256.is_empty() {
        format!("{}|input:{}", rec.crate_name, rec.trigger_input.sha256)
    } else {
        format!(
            "{}|unknown:{}:{}",
            rec.crate_name, rec.round_id, rec.harness_id
        )
    };
    sha256_hex(key.as_bytes())
}

fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::Digest;
    let mut h = sha2::Sha256::new();
    h.update(bytes);
    format!("{:x}", h.finalize())
}

/// 从重放栈顶提取并归一化锚点：`... panicked at /x/src/a.rs:56:39:` → `<base>/src/a.rs:56`
/// 或相对形式 `src/a.rs:56`。
fn normalize_anchor(raw: &str, src_root: &Path) -> Option<String> {
    let t = raw.trim();
    if t.is_empty() {
        return None;
    }
    let tail = t.rsplit(" at ").next().unwrap_or(t).trim();
    let tail = tail.trim_end_matches(':').trim();
    if !(tail.contains(".rs:") || tail.starts_with("src/")) {
        return None;
    }
    // 从右取 path:line[:col]；只保留到 line。
    let mut it = tail.rsplitn(3, ':');
    let last = it.next()?;
    let mid = it.next();
    let rest = it.next();
    let (path, line) = match (rest, mid) {
        // path:line:col（常见）与 path:line（部分 triage 记录）
        (Some(p), Some(m)) => (p, m),
        // 只有 file:line：rsplitn 只给出两段
        (None, Some(p)) if last.parse::<u32>().is_ok() => (p, last),
        _ => return None,
    };
    if path.is_empty() || line.parse::<u32>().is_err() {
        return None;
    }
    let rel = relativize(path, src_root);
    Some(format!("{rel}:{line}"))
}

/// 绝对路径在 `<base>/src` 下时改成 `src/...` 相对形式，避免 base 搬家后 id 变化。
fn relativize(path: &str, src_root: &Path) -> String {
    let root = src_root.canonicalize().unwrap_or_else(|_| src_root.to_path_buf());
    let p = Path::new(path);
    let abs = if p.is_absolute() {
        p.to_path_buf()
    } else {
        root.join(p)
    };
    let canon = abs.canonicalize().unwrap_or(abs);
    match canon.strip_prefix(&root) {
        // 相对 crate 根：crate 自己的源码在 `src/…`，strip 后已经带这一层，别再补前缀。
        Ok(rest) => rest.display().to_string(),
        Err(_) => path.to_string(),
    }
}

/// 读 `review_decisions.jsonl`：一行一个裁决，同 id 后写的覆盖先写的。
/// 文件不存在时返回空表（**不创建**，避免 review 写人工产物）。
pub fn read_decisions(base: &Path) -> (BTreeMap<String, Decision>, Vec<(usize, String)>) {
    let path = base.join("review_decisions.jsonl");
    let mut map = BTreeMap::new();
    let mut bad = Vec::new();
    let text = match std::fs::read_to_string(&path) {
        Ok(t) => t,
        // 文件不存在 = 还没人裁决，合法；其它读错误必须可见。
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return (map, bad),
        Err(e) => {
            bad.push((0, format!("读裁决文件失败: {e}")));
            return (map, bad);
        }
    };
    for (i, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        match serde_json::from_str::<Decision>(line) {
            Ok(d) if !d.id.is_empty() => {
                map.insert(d.id.clone(), d);
            }
            Ok(_) => bad.push((i + 1, "缺少 id".to_string())),
            Err(e) => bad.push((i + 1, format!("解析失败: {e}"))),
        }
    }
    (map, bad)
}

/// 渲染 md。
pub fn render_md(
    base: &Path,
    entries: &[ReviewEntry],
    parse_errors: &[(String, String)],
    round_stats: &[RoundStat],
    unmatched: &[String],
    bad_decisions: &[(usize, String)],
) -> String {
    let count = |b: Bucket| entries.iter().filter(|e| e.bucket == b).count();
    let mut out = String::new();
    out.push_str("# 人工核验清单（findings review）\n\n");
    out.push_str(&format!("- campaign: `{}`\n", base.display()));
    let confirmed_injected = entries
        .iter()
        .filter(|e| e.bucket == Bucket::Confirmed && e.injected)
        .count();
    out.push_str(&format!(
        "- 计数：确定 **{}**（其中注入靶子 {}）/ 待人工判定 **{}** / 无法判定 **{}**；解析失败 **{}** 条\n",
        count(Bucket::Confirmed).saturating_sub(confirmed_injected),
        confirmed_injected,
        count(Bucket::Suspected),
        count(Bucket::Undecided),
        parse_errors.len()
    ));
    out.push_str(
        "\n> 工具只按账本证据分桶，不执行重放、不做最终定性。\n\
         > “可复现”指入库时 3 次重放一致（门槛保证），**本次未重跑**；\n\
         > 待人工判定桶需要判断危害，并在发布版语义下重放（关 overflow-checks/debug-assertions）。\n\
         > 人工裁决写 `review_decisions.jsonl`（append-only），本清单只读它做 join。\n",
    );
    out.push_str(
        r#"> 一行一条：{"id":"<条目 id>","verdict":"confirmed|excluded|downgraded","note":"...","by":"...","at":"..."}
"#,
    );

    if !round_stats.is_empty() {
        out.push_str("\n## 轮次覆盖\n\n| 轮 | 状态 | findings | candidate | near_misses | unclassified | llm_error |\n");
        out.push_str("|---|---|---|---|---|---|---|\n");
        let mut sum = [0usize; 5];
        for r in round_stats {
            sum[0] += r.findings;
            sum[1] += r.candidate;
            sum[2] += r.near_misses;
            sum[3] += r.unclassified;
            sum[4] += r.llm_error;
            let state = if r.reason.is_empty() {
                escape_md(&r.status)
            } else {
                format!("{}（{}）", escape_md(&r.status), escape_md(&r.reason))
            };
            out.push_str(&format!(
                "| {} | {} | {} | {} | {} | {} | {} |\n",
                r.round, state, r.findings, r.candidate, r.near_misses, r.unclassified, r.llm_error
            ));
        }
        out.push_str(&format!(
            "| 合计 | - | {} | {} | {} | {} | {} |\n",
            sum[0], sum[1], sum[2], sum[3], sum[4]
        ));
        out.push_str(
            "\n> near_misses/unclassified 不进三桶，但必须可见；状态≠complete（degraded/failed/missing）\
             表示该轮覆盖增益未被证实或轮次未完成，findings 仍有效，但清单不完整。\n",
        );
    }

    for (bucket, title, hint) in [
        (
            Bucket::Confirmed,
            "一、确定是漏洞",
            "复核点：证据类别是否成立、三次重放栈顶是否一致、锚点是否真在 crate 源码里。",
        ),
        (
            Bucket::Suspected,
            "二、待人工判定（需要判断危害）",
            "复核点：发布版语义下是否真会出错、可达入口是否公开 API。只在调试断言下成立的应降级。",
        ),
        (
            Bucket::Undecided,
            "三、无法判定（证据不足，按原因码补救）",
            "missing_replays=补重放；artifact_missing=找回输入；no_anchor=重新 triage；\
             anchor_not_in_src=疑似崩在 core/std/harness；evidence_not_whitelisted=原 confirmed 但证据不达标。",
        ),
    ] {
        let rows: Vec<&ReviewEntry> = entries.iter().filter(|e| e.bucket == bucket).collect();
        let injected_n = rows.iter().filter(|e| e.injected).count();
        let extra = if bucket == Bucket::Confirmed && injected_n > 0 {
            format!("，其中注入靶子 {injected_n}（不计入真 crate 漏洞）")
        } else {
            String::new()
        };
        out.push_str(&format!("\n## {title}（{}{extra}）\n\n", rows.len()));
        out.push_str(hint);
        out.push_str("\n\n");
        if rows.is_empty() {
            out.push_str("- （空）\n");
            continue;
        }
        out.push_str("| # | API | 证据 | 重放 | 轮次 | 锚点 | 原因 | 裁决 |\n");
        out.push_str("|---|---|---|---|---|---|---|---|\n");
        for (i, e) in rows.iter().enumerate() {
            out.push_str(&format!(
                "| {} | `{}` | {} | {}/3 | {} | `{}` | {} | {} |\n",
                i + 1,
                escape_md(&format!(
                    "{}{}",
                    display_api(&e.api_impl),
                    if e.injected { "（注入靶子）" } else { "" }
                )),
                if e.evidence_kind.is_empty() {
                    "?"
                } else {
                    &e.evidence_kind
                },
                e.replays,
                e.round,
                escape_md(&e.anchor),
                match (e.reason, e.demoted) {
                    (Some(r), true) => format!("{}（原 confirmed 降级）", r.code()),
                    (Some(r), false) => r.code().to_string(),
                    (None, _) => "-".to_string(),
                },
                decision_label(&e.decision)
            ));
        }
        out.push_str("\n<details><summary>复现命令与期望/实际</summary>\n\n");
        for e in &rows {
            out.push_str(&format!(
                "- `{}`（id `{}`）\n  - 期望/实际：{}\n  - 复现：`{}`\n",
                e.api_impl,
                e.id,
                e.expected_vs_actual,
                e.repro
            ));
        }
        out.push_str("\n</details>\n");
    }

    // 人工裁决汇总（含未再出现的）
    let decided: Vec<&ReviewEntry> = entries.iter().filter(|e| e.decision.is_some()).collect();
    out.push_str(&format!("\n## 四、人工裁决已记录（{}）\n\n", decided.len()));
    if decided.is_empty() {
        out.push_str("- （空：`review_decisions.jsonl` 里没有能对上的 id）\n");
    } else {
        out.push_str("| 裁决 | id | API | 备注 |\n|---|---|---|---|\n");
        for e in decided {
            if let Some(d) = &e.decision {
                out.push_str(&format!(
                    "| {} | `{}` | `{}` | {} |\n",
                    escape_md(&d.verdict),
                    e.id,
                    escape_md(&e.api_impl),
                    escape_md(&d.note)
                ));
            }
        }
    }

    if !unmatched.is_empty() || !bad_decisions.is_empty() {
        out.push_str("\n## 裁决未生效（id 对不上或格式坏，必须处理）\n\n");
        for id in unmatched {
            out.push_str(&format!(
                "- 裁决 id `{id}` 对不上任何条目（请从上面 details 复制完整 id）\n"
            ));
        }
        for (line, err) in bad_decisions {
            out.push_str(&format!("- 裁决文件第 {line} 行解析失败：{err}\n"));
        }
    }

    if !parse_errors.is_empty() {
        out.push_str("\n## 解析失败（不计入三桶，但不能忽略）\n\n");
        for (path, err) in parse_errors {
            out.push_str(&format!("- `{path}`: {err}\n"));
        }
    }
    out
}

fn decision_label(d: &Option<Decision>) -> String {
    match d {
        None => "待裁决".to_string(),
        Some(d) => {
            let v = d.verdict.trim();
            if v.is_empty() {
                "已记录".to_string()
            } else {
                v.to_string()
            }
        }
    }
}

/// `api_impl` 是 `/path/src/x.rs:373` 这种路径时只显示末段，避免撑破表格。
fn display_api(s: &str) -> String {
    if s.contains('/') {
        s.rsplit('/').next().unwrap_or(s).to_string()
    } else {
        s.to_string()
    }
}

fn escape_md(s: &str) -> String {
    s.replace('|', "\\|").replace('`', "'")
}

/// 生成/刷新 `<base>/review.md`、`review.json`、`review_status.json`（原子写）。
/// 人工裁决文件只读。
pub fn run(args: ReviewArgs) -> Result<ReviewSummary, FuzzForgeError> {
    let (mut entries, parse_errors, round_stats) = scan(&args.base)?;
    let (decisions, bad_decisions) = read_decisions(&args.base);
    for e in &mut entries {
        e.decision = decisions.get(&e.id).cloned();
    }
    let entry_ids: std::collections::BTreeSet<&str> =
        entries.iter().map(|e| e.id.as_str()).collect();
    let unmatched: Vec<String> = decisions
        .keys()
        .filter(|k| !entry_ids.contains(k.as_str()))
        .cloned()
        .collect();
    let matched = decisions.len().saturating_sub(unmatched.len());
    let summary = ReviewSummary {
        confirmed: entries.iter().filter(|e| e.bucket == Bucket::Confirmed).count(),
        confirmed_injected: entries
            .iter()
            .filter(|e| e.bucket == Bucket::Confirmed && e.injected)
            .count(),
        suspected: entries.iter().filter(|e| e.bucket == Bucket::Suspected).count(),
        undecided: entries.iter().filter(|e| e.bucket == Bucket::Undecided).count(),
        parse_errors: parse_errors.len(),
        decisions: matched,
        unmatched_decisions: unmatched.len(),
        bad_decisions: bad_decisions.len(),
        md: args.base.join("review.md").display().to_string(),
    };

    let md = render_md(
        &args.base,
        &entries,
        &parse_errors,
        &round_stats,
        &unmatched,
        &bad_decisions,
    );
    let md_path = args.base.join("review.md");
    ff_store::atomic::atomic_write(&md_path, md.as_bytes())?;

    let payload = serde_json::json!({
        "schema_version": 2,
        "base": args.base.display().to_string(),
        "criteria": {
            "confirmed": "triage counted 且 evidence_kind 通过硬证据白名单",
            "suspected": "candidate + 3/3 非零重放 + 锚点在 src + 输入存在（可复现性由入库门槛保证，未重跑）",
            "undecided": "缺重放/缺输入/无锚点/锚点不在 src；含原 confirmed 但证据不达标的降级",
        },
        "counts": {
            "confirmed": summary.confirmed,
            "suspected": summary.suspected,
            "undecided": summary.undecided,
            "parse_errors": summary.parse_errors,
            "decisions": summary.decisions,
            "unmatched_decisions": summary.unmatched_decisions,
            "bad_decisions": summary.bad_decisions,
            "confirmed_injected": summary.confirmed_injected,
        },
        "rounds": &round_stats,
        "entries": &entries,
        "parse_errors": parse_errors.iter().map(|(p, e)| serde_json::json!({"path": p, "error": e})).collect::<Vec<_>>(),
        "decision_file": args.base.join("review_decisions.jsonl").display().to_string(),
        "bad_decisions": bad_decisions.iter().map(|(n, e)| serde_json::json!({"line": n, "error": e})).collect::<Vec<_>>(),
    });
    let json = serde_json::to_vec_pretty(&payload).unwrap_or_default();
    ff_store::atomic::atomic_write(&args.base.join("review.json"), &json)?;
    let status = serde_json::to_vec_pretty(&summary).unwrap_or_default();
    ff_store::atomic::atomic_write(&args.base.join("review_status.json"), &status)?;

    println!(
        "review: 确定 {}（注入 {}）/ 待人工判定 {} / 无法判定 {}（解析失败 {}；裁决 {}/未匹配 {}/坏行 {}）→ {}",
        summary.confirmed,
        summary.confirmed_injected,
        summary.suspected,
        summary.undecided,
        summary.parse_errors,
        summary.decisions,
        summary.unmatched_decisions,
        summary.bad_decisions,
        summary.md
    );
    Ok(summary)
}

/// 在 `report.md` 末尾追加/刷新一行 review 状态（幂等：先删旧行）。
pub fn append_report_line(base: &Path, summary: &ReviewSummary) {
    let path = base.join("report.md");
    let text = match std::fs::read_to_string(&path) {
        Ok(t) => t,
        Err(_) => {
            // report.md 还没写（例如 forward_guidance 早退）：建一份最小的，
            // 至少让"review 跑过"这件事在产物里可见。
            String::from("# campaign 报告\n")
        }
    };
    let filtered: String = text
        .lines()
        .filter(|l| !l.trim_start().starts_with("- review:"))
        .collect::<Vec<_>>()
        .join("\n");
    let line = format!(
        "\n- review: 确定 {}（其中注入 {}）/ 待人工判定 {} / 无法判定 {}（解析失败 {}）→ `review.md`\n",
        summary.confirmed.saturating_sub(summary.confirmed_injected),
        summary.confirmed_injected,
        summary.suspected,
        summary.undecided,
        summary.parse_errors
    );
    if let Err(e) = ff_store::atomic::atomic_write(&path, format!("{filtered}{line}").as_bytes()) {
        tracing::warn!(error = %e, "写 report.md 的 review 行失败");
    }
}

/// campaign 收尾：生成 review 并在 report.md 留一行。失败只 warn，不改 campaign 结果。
pub fn finish_review(base: &Path) -> Result<ReviewSummary, FuzzForgeError> {
    let summary = run(ReviewArgs {
        base: base.to_path_buf(),
    })?;
    append_report_line(base, &summary);
    Ok(summary)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::fs;

    /// 造一个带 crate 源码的 base：`src/src/decoder/image.rs` 存在，锚点校验才过。
    fn fixture(tag: &str) -> PathBuf {
        let base = std::env::temp_dir().join(format!("ff-review-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(base.join("src/src/decoder")).expect("src");
        fs::write(base.join("src/src/decoder/image.rs"), "pub fn f() {}\n").expect("w");
        base
    }

    fn anchor_of_fixture(base: &Path, line: u32) -> String {
        format!("{}/src/src/decoder/image.rs:{line}:9", base.display())
    }

    fn finding_json(
        triage: &str,
        evidence: Option<&str>,
        replays: usize,
        exit: i32,
        anchor: Option<&str>,
        input: &Path,
    ) -> serde_json::Value {
        let stack = anchor
            .map(|a| format!("thread '<unnamed>' panicked at {a}"))
            .unwrap_or_else(|| "panicked".to_string());
        let mut v = json!({
            "crate_name": "tiff",
            "api_impl": "Image::from_reader",
            "api_public": null,
            "trigger_input": {
                "path": input.display().to_string(),
                "sha256": "deadbeef",
                "bytes": 1
            },
            "expected_vs_actual": "expected exit=0",
            "repro_command": "harness input",
            "replays": (0..replays).map(|_| json!({"exit_code": exit, "stack_top": stack})).collect::<Vec<_>>(),
            "triage": triage,
            "oracle_type": "panic",
            "round_id": "r1",
            "harness_id": "0001",
            "cost_tokens": 1,
            "commit": "c",
            "harness_sha256": "h",
            "binary_sha256": "b"
        });
        if let Some(e) = evidence {
            v["evidence_kind"] = json!(e);
        }
        v
    }

    fn write_round(base: &Path, round: &str, name: &str, value: &serde_json::Value) {
        let dir = base.join(round).join("findings");
        fs::create_dir_all(&dir).expect("findings");
        fs::write(dir.join(name), serde_json::to_vec(value).expect("json")).expect("write");
    }

    #[test]
    fn anchor_normalization_equivalence() {
        let base = fixture("norm");
        let src = base.join("src");
        let abs = format!("{}/src/src/decoder/image.rs", base.display());
        let want = "src/decoder/image.rs:56".to_string();
        assert_eq!(
            normalize_anchor(&format!("thread  panicked at {abs}:56:39:"), &src),
            Some(want.clone()),
            "带列号/尾冒号/双空格必须归一化到同一个 key"
        );
        assert_eq!(normalize_anchor(&format!("{abs}:56"), &src), Some(want.clone()));
        assert_eq!(
            normalize_anchor("thread panicked at src/decoder/image.rs:56:39", &src),
            Some(want),
            "相对锚点与绝对锚点必须等价（base 搬家不影响 id）"
        );
        assert_eq!(normalize_anchor("panicked with no path", &src), None);
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn same_anchor_across_rounds_keeps_each_row() {
        let base = fixture("nomerge");
        let input = base.join("input.bin");
        fs::write(&input, b"x").expect("input");
        let a = anchor_of_fixture(&base, 373);
        let f = finding_json("candidate", None, 3, -1, Some(&a), &input);
        write_round(&base, "r1", "r1-0001.json", &f);
        write_round(&base, "r2", "r2-0001.json", &f);
        let (entries, errs, _rounds) = scan(&base).expect("scan");
        assert!(errs.is_empty());
        assert_eq!(entries.len(), 2, "跨轮同名不得合并: {entries:?}");
        assert_eq!(entries[0].id, entries[1].id, "同锚点必须同 id（裁决按 id 挂靠）");
        assert_eq!(entries[0].bucket, Bucket::Suspected);
        assert_eq!(entries[0].round, "r1");
        assert_eq!(entries[1].round, "r2");
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn artifact_missing_becomes_undecided_with_reason() {
        let base = fixture("artifact");
        let gone = base.join("no-such-input.bin");
        let a = anchor_of_fixture(&base, 373);
        let f = finding_json("candidate", None, 3, -1, Some(&a), &gone);
        write_round(&base, "r1", "r1-0001.json", &f);
        let (entries, _, _rounds) = scan(&base).expect("scan");
        assert_eq!(entries[0].bucket, Bucket::Undecided);
        assert_eq!(entries[0].reason, Some(Reason::ArtifactMissing));
        let md = render_md(&base, &entries, &[], &[], &[], &[]);
        assert!(md.contains("artifact_missing"), "{md}");
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn confirmed_with_unknown_evidence_is_demoted() {
        let base = fixture("demote");
        let input = base.join("input.bin");
        fs::write(&input, b"x").expect("input");
        let a = anchor_of_fixture(&base, 373);
        let f = finding_json("confirmed", Some("unknown"), 3, -1, Some(&a), &input);
        write_round(&base, "r1", "r1-0001.json", &f);
        let (entries, _, _rounds) = scan(&base).expect("scan");
        assert_eq!(entries[0].bucket, Bucket::Suspected, "证据不达白名单不能算确定");
        assert!(entries[0].demoted);
        assert_eq!(entries[0].reason, Some(Reason::EvidenceNotWhitelisted));
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn confirmed_with_sanitizer_stays_confirmed() {
        let base = fixture("hard");
        let input = base.join("input.bin");
        fs::write(&input, b"x").expect("input");
        let a = anchor_of_fixture(&base, 373);
        let f = finding_json("confirmed", Some("sanitizer"), 3, -1, Some(&a), &input);
        write_round(&base, "r1", "r1-0001.json", &f);
        let (entries, _, _rounds) = scan(&base).expect("scan");
        assert_eq!(entries[0].bucket, Bucket::Confirmed);
        assert!(!entries[0].demoted);
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn empty_anchor_falls_back_to_input_sha() {
        let base = fixture("nosha");
        let input = base.join("input.bin");
        fs::write(&input, b"x").expect("input");
        let f = finding_json("candidate", None, 3, -1, None, &input);
        write_round(&base, "r1", "r1-0001.json", &f);
        let (entries, _, _rounds) = scan(&base).expect("scan");
        assert_eq!(entries[0].bucket, Bucket::Undecided);
        assert_eq!(entries[0].reason, Some(Reason::NoAnchor));
        assert!(!entries[0].id.is_empty());
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn unparsable_json_is_counted_not_dropped() {
        let base = fixture("badjson");
        let dir = base.join("r1/findings");
        fs::create_dir_all(&dir).expect("dir");
        fs::write(dir.join("r1-0001.json"), b"{not json").expect("w");
        let (entries, errs, _rounds) = scan(&base).expect("scan");
        assert!(entries.is_empty());
        assert_eq!(errs.len(), 1, "解析失败必须计数: {errs:?}");
        let md = render_md(&base, &entries, &errs, &[], &[], &[]);
        assert!(md.contains("解析失败"), "{md}");
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn decisions_are_read_only_and_joined() {
        let base = fixture("decide");
        let input = base.join("input.bin");
        fs::write(&input, b"x").expect("input");
        let a = anchor_of_fixture(&base, 373);
        let f = finding_json("candidate", None, 3, -1, Some(&a), &input);
        write_round(&base, "r1", "r1-0001.json", &f);
        let (entries, _, _rounds) = scan(&base).expect("scan");
        let id = entries[0].id.clone();
        let decisions = base.join("review_decisions.jsonl");
        let line = json!({"id": id, "verdict": "excluded", "note": "debug-only", "by": "wlk", "at": "2026-11-12"});
        fs::write(&decisions, format!("{line}\n")).expect("decisions");
        let before = fs::read_to_string(&decisions).expect("read");

        run(ReviewArgs { base: base.clone() }).expect("run1");
        run(ReviewArgs { base: base.clone() }).expect("run2");

        assert_eq!(
            fs::read_to_string(&decisions).expect("read again"),
            before,
            "review 不得改写人工裁决文件"
        );
        let md = fs::read_to_string(base.join("review.md")).expect("md");
        assert!(md.contains("excluded"), "md 必须显示裁决: {md}");
        assert!(md.contains("debug-only"));
        let json: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(base.join("review.json")).expect("json"))
                .expect("parse");
        assert_eq!(json["schema_version"], 2);
        assert_eq!(json["counts"]["decisions"], 1);
        assert_eq!(json["entries"][0]["decision"]["verdict"], "excluded");
        assert!(json["criteria"]["suspected"].is_string());
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn missing_base_is_a_config_error() {
        let base = std::env::temp_dir().join("ff-review-not-exist-xyz");
        assert!(scan(&base).is_err());
    }
}

#[cfg(test)]
mod round_coverage_tests {
    use super::*;
    use std::fs;

    fn base_with_rounds(tag: &str) -> PathBuf {
        let base = std::env::temp_dir().join(format!("ff-review-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(base.join("src/src")).expect("src");
        fs::write(base.join("src/src/a.rs"), "pub fn f() {}\n").expect("w");
        base
    }

    #[test]
    fn incomplete_rounds_are_visible() {
        let base = base_with_rounds("rounds");
        fs::create_dir_all(base.join("r1/findings")).expect("r1");
        fs::write(base.join("r1/campaign_round_complete.json"), "{}").expect("marker");
        fs::write(
            base.join("r1/findings.md"),
            "findings_real=0  findings_injected=0  candidate=2  near_misses=3  unclassified=4  llm_error=1\n",
        )
        .expect("md");
        fs::create_dir_all(base.join("r2")).expect("r2");
        fs::create_dir_all(base.join("r10")).expect("r10");

        let (entries, errs, rounds) = scan(&base).expect("scan");
        assert!(entries.is_empty());
        assert!(errs.is_empty());
        assert_eq!(rounds.len(), 3);
        assert_eq!(rounds[0].round, "r1");
        assert!(rounds[0].complete);
        assert_eq!(rounds[0].candidate, 2);
        assert_eq!(rounds[0].near_misses, 3);
        assert_eq!(rounds[0].unclassified, 4);
        assert_eq!(rounds[0].llm_error, 1);
        assert_eq!(rounds[1].round, "r2");
        assert!(!rounds[1].complete);
        assert_eq!(rounds[1].findings, 0);
        assert_eq!(rounds[2].round, "r10", "轮次必须按数字排序");
        let md = render_md(&base, &entries, &errs, &rounds, &[], &[]);
        assert!(md.contains("轮次覆盖"), "{md}");
        assert!(md.contains("| r10 | missing |"), "{md}");
        assert!(md.contains("near_misses"), "{md}");
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn degraded_round_is_not_marked_complete() {
        let base = std::env::temp_dir().join(format!("ff-review-degraded-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(base.join("r1")).expect("r1");
        fs::write(
            base.join("r1/campaign_round_complete.json"),
            r#"{"status":"degraded","reason":"guidance_gain_unmeasured"}"#,
        )
        .expect("marker");
        let (_, _, rounds) = scan(&base).expect("scan");
        assert!(!rounds[0].complete, "degraded 不能算完成");
        assert_eq!(rounds[0].status, "degraded");
        let md = render_md(&base, &[], &[], &rounds, &[], &[]);
        assert!(
            md.contains("degraded（guidance_gain_unmeasured）"),
            "清单必须显示状态与原因: {md}"
        );
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn round_verdict_is_used_when_marker_missing() {
        let base = std::env::temp_dir().join(format!("ff-review-verdict-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(base.join("r1")).expect("r1");
        fs::write(
            base.join("r1/round_verdict.json"),
            r#"{"status":"failed","reason":"llm error"}"#,
        )
        .expect("verdict");
        let (_, _, rounds) = scan(&base).expect("scan");
        assert_eq!(rounds[0].status, "failed");
        assert!(!rounds[0].complete);
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn report_line_is_idempotent() {
        let base = base_with_rounds("repline");
        fs::write(base.join("report.md"), "# report\n\n- crate: `tiff`\n").expect("report");
        let s = ReviewSummary {
            confirmed: 0,
            confirmed_injected: 0,
            suspected: 5,
            undecided: 1,
            parse_errors: 0,
            decisions: 0,
            unmatched_decisions: 0,
            bad_decisions: 0,
            md: "x".into(),
        };
        append_report_line(&base, &s);
        append_report_line(&base, &s);
        let text = fs::read_to_string(base.join("report.md")).expect("read");
        assert_eq!(
            text.matches("- review:").count(),
            1,
            "重复调用不能追加多行: {text}"
        );
        assert!(text.contains("待人工判定 5"));
        assert!(text.contains("- crate: `tiff`"), "原有内容必须保留");
        let _ = fs::remove_dir_all(&base);
    }
}

#[cfg(test)]
mod review_fix_tests {
    use super::*;
    use serde_json::json;
    use std::fs;

    fn base(tag: &str) -> PathBuf {
        let b = std::env::temp_dir().join(format!("ff-review-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&b);
        fs::create_dir_all(b.join("src/src/decoder")).expect("src");
        fs::write(b.join("src/src/decoder/image.rs"), "pub fn f() {}\n").expect("w");
        b
    }

    fn record(b: &Path, triage: &str, evidence: Option<&str>, anchor_in_src: bool, input: &Path) -> serde_json::Value {
        let anchor = if anchor_in_src {
            format!("{}/src/src/decoder/image.rs:373:9", b.display())
        } else {
            "/rustc/abc/library/core/src/ptr/mod.rs:550:1".to_string()
        };
        let mut v = json!({
            "crate_name": "tiff",
            "api_impl": "Image::from_reader",
            "trigger_input": {"path": input.display().to_string(), "sha256": "aa", "bytes": 1},
            "expected_vs_actual": "x",
            "repro_command": "h i",
            "replays": (0..3).map(|_| json!({"exit_code": -1, "stack_top": format!("panicked at {anchor}")})).collect::<Vec<_>>(),
            "triage": triage,
            "oracle_type": "panic",
            "round_id": "r1",
            "harness_id": "0001",
            "cost_tokens": 1, "commit": "c", "harness_sha256": "h", "binary_sha256": "b"
        });
        if let Some(e) = evidence {
            v["evidence_kind"] = json!(e);
        }
        v
    }

    fn write(b: &Path, name: &str, v: &serde_json::Value) {
        let d = b.join("r1/findings");
        fs::create_dir_all(&d).expect("d");
        fs::write(d.join(name), serde_json::to_vec(v).expect("j")).expect("w");
    }

    #[test]
    fn m2_incomplete_beats_whitelist() {
        // counted + unknown evidence + 输入不存在：必须先报 artifact_missing，而不是降级到“待人工判定”。
        let b = base("m2");
        let gone = b.join("gone.bin");
        let v = record(&b, "confirmed", Some("unknown"), true, &gone);
        write(&b, "r1-0001.json", &v);
        let (entries, _, _) = scan(&b).expect("scan");
        assert_eq!(entries[0].bucket, Bucket::Undecided);
        assert_eq!(entries[0].reason, Some(Reason::ArtifactMissing));
        assert!(!entries[0].demoted);
        let _ = fs::remove_dir_all(&b);
    }

    #[test]
    fn m3_injected_is_flagged_not_counted_as_real() {
        let b = base("m3");
        let input = b.join("in.bin");
        fs::write(&input, b"x").expect("in");
        let v = record(&b, "confirmed-injected", Some("sanitizer"), true, &input);
        write(&b, "r1-0001.json", &v);
        run(ReviewArgs { base: b.clone() }).expect("run");
        let st: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(b.join("review_status.json")).expect("s"))
                .expect("j");
        assert_eq!(st["confirmed"], 1);
        assert_eq!(st["confirmed_injected"], 1, "注入靶子必须单列");
        let md = fs::read_to_string(b.join("review.md")).expect("md");
        assert!(md.contains("注入靶子"), "{md}");
        let _ = fs::remove_dir_all(&b);
    }

    #[test]
    fn m1_unmatched_decision_is_visible() {
        let b = base("m1");
        let input = b.join("in.bin");
        fs::write(&input, b"x").expect("in");
        let v = record(&b, "candidate", None, true, &input);
        write(&b, "r1-0001.json", &v);
        fs::write(b.join("review_decisions.jsonl"), "{\"id\":\"deadbeef\",\"verdict\":\"excluded\"}\n")
            .expect("d");
        run(ReviewArgs { base: b.clone() }).expect("run");
        let md = fs::read_to_string(b.join("review.md")).expect("md");
        assert!(md.contains("裁决未生效"), "{md}");
        assert!(md.contains("deadbeef"), "未匹配的 id 必须点名: {md}");
        let st: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(b.join("review_status.json")).expect("s"))
                .expect("j");
        assert_eq!(st["unmatched_decisions"], 1);
        let _ = fs::remove_dir_all(&b);
    }

    #[test]
    fn finish_review_creates_report_and_is_idempotent() {
        let b = base("finish");
        let input = b.join("in.bin");
        fs::write(&input, b"x").expect("in");
        let v = record(&b, "candidate", None, true, &input);
        write(&b, "r1-0001.json", &v);
        finish_review(&b).expect("first");
        assert!(b.join("report.md").is_file(), "report 缺失时必须补建");
        finish_review(&b).expect("second");
        let text = fs::read_to_string(b.join("report.md")).expect("report");
        assert_eq!(text.matches("- review:").count(), 1, "{text}");
        let _ = fs::remove_dir_all(&b);
    }
}
