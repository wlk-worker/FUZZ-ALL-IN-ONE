//! `ff review`：把所有轮次的 findings 归成**三个人工核验桶**。
//!
//! 工具只做机械分类，不做"是不是漏洞"的最终判断：
//!
//! 1. **confirmed（确定）**：账本里已经按硬证据晋升（sanitizer / oracle-assert，
//!    或显式打开 `FF_CONFIRM_ARITHMETIC` 后的算术溢出）。人只需复核证据链；
//! 2. **suspected（疑似）**：可复现（3 次重放都失败、锚点落在源码上、输入文件还在），
//!    但证据类别不够硬（panic / 契约 panic / 算术溢出）。需要人判断危害；
//! 3. **undecided（无法判定）**：缺重放、缺输入、锚点解析不出来——连"是不是漏洞"
//!    都判不了，需要补证据或重跑。
//!
//! 产物：`<base>/review.md`（给人看的清单）与 `<base>/review.json`（机器可读）。
//! 同一 API + 同一锚点的多条记录会合并（保留重放次数最多的那条）。

use clap::Args;
use ff_agents::findings::Finding;
use ff_core::FuzzForgeError;
use serde::Serialize;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// `ff review` 的参数。
#[derive(Debug, Clone, Args)]
pub struct ReviewArgs {
    /// campaign 根目录（其下有 r1..rN）
    #[arg(long, value_name = "PATH")]
    pub base: PathBuf,
}

/// 人工核验的三个桶。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Bucket {
    /// 已按硬证据晋升，人只需复核。
    Confirmed,
    /// 可复现但证据不够硬：需要人判断危害。
    Suspected,
    /// 证据不足，连是否漏洞都判不了。
    Undecided,
}

impl Bucket {
    pub fn label(self) -> &'static str {
        match self {
            Bucket::Confirmed => "确定",
            Bucket::Suspected => "疑似",
            Bucket::Undecided => "无法判定",
        }
    }
}

/// 清单里的一条（合并后的）。
#[derive(Debug, Clone, Serialize)]
pub struct ReviewEntry {
    pub bucket: Bucket,
    pub api_impl: String,
    pub api_public: Option<String>,
    pub evidence_kind: String,
    pub anchor: String,
    pub round_id: String,
    pub harness_id: String,
    pub replays: usize,
    pub input: String,
    pub repro: String,
    pub expected_vs_actual: String,
}

/// 单条 finding 的分桶规则（纯函数，便于测试）。
pub fn classify(f: &Finding) -> Bucket {
    if f.triage.counted() {
        return Bucket::Confirmed;
    }
    if reproducible(f) {
        Bucket::Suspected
    } else {
        Bucket::Undecided
    }
}

/// 可复现 = 3 次重放都非 0 退出 + 至少一条重放能解析出源码锚点 + 输入文件还在。
fn reproducible(f: &Finding) -> bool {
    f.replays.len() >= 3
        && f.replays.iter().all(|r| r.exit_code != 0)
        && f.replays.iter().any(|r| anchor_of(&r.stack_top).is_some())
        && f.trigger_input.path.is_file()
}

/// 从重放栈顶里取锚点：`... panicked at /path/src/x.rs:373:20` → `/path/src/x.rs:373:20`。
fn anchor_of(stack_top: &str) -> Option<String> {
    let t = stack_top.trim();
    if t.is_empty() {
        return None;
    }
    let tail = t.rsplit(" at ").next().unwrap_or(t).trim();
    if tail.contains(".rs:") || tail.starts_with("src/") {
        Some(tail.to_string())
    } else {
        None
    }
}

/// 去重键：同一实现位置 + 同一证据类别视为同一条。
fn dedupe_key(e: &ReviewEntry) -> String {
    format!("{}|{}|{}", e.api_impl, e.evidence_kind, e.anchor)
}

/// 扫描 `<base>/r*/findings/*.json`，合并成一条按桶排序的清单。
pub fn scan(base: &Path) -> Result<Vec<ReviewEntry>, FuzzForgeError> {
    if !base.is_dir() {
        return Err(FuzzForgeError::config(format!(
            "review 需要 campaign 根目录，`{}` 不存在",
            base.display()
        )));
    }
    let mut items: Vec<PathBuf> = Vec::new();
    let rounds = std::fs::read_dir(base).map_err(|e| FuzzForgeError::io(base, e))?;
    for e in rounds.flatten() {
        let p = e.path();
        if !p.is_dir() {
            continue;
        }
        let name = p
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_default();
        if !name.starts_with('r') || name[1..].chars().any(|c| !c.is_ascii_digit()) {
            continue;
        }
        let dir = p.join("findings");
        let Ok(it) = std::fs::read_dir(&dir) else {
            continue;
        };
        for f in it.flatten() {
            let fp = f.path();
            if fp.extension().map(|x| x != "json").unwrap_or(true) {
                continue;
            }
            if fp
                .file_name()
                .map(|n| n.to_string_lossy() == "replay_candidates.json")
                .unwrap_or(false)
            {
                continue;
            }
            items.push(fp);
        }
    }
    items.sort();

    let mut merged: BTreeMap<String, ReviewEntry> = BTreeMap::new();
    for path in items {
        let text = match std::fs::read_to_string(&path) {
            Ok(t) => t,
            Err(_) => continue,
        };
        let f: Finding = match serde_json::from_str(&text) {
            Ok(f) => f,
            Err(_) => continue,
        };
        let bucket = classify(&f);
        let anchor = f
            .replays
            .iter()
            .find_map(|r| anchor_of(&r.stack_top))
            .unwrap_or_default();
        let entry = ReviewEntry {
            bucket,
            api_impl: f.api_impl.clone(),
            api_public: f.api_public.clone(),
            evidence_kind: f.evidence_kind.clone(),
            anchor,
            round_id: f.round_id.clone(),
            harness_id: f.harness_id.clone(),
            replays: f.replays.len(),
            input: f.trigger_input.path.display().to_string(),
            repro: f.repro_command.clone(),
            expected_vs_actual: f.expected_vs_actual.clone(),
        };
        let key = dedupe_key(&entry);
        match merged.get(&key) {
            Some(old) if old.replays >= entry.replays => {}
            _ => {
                merged.insert(key, entry);
            }
        }
    }

    let mut out: Vec<ReviewEntry> = merged.into_values().collect();
    out.sort_by(|a, b| {
        a.bucket
            .cmp(&b.bucket)
            .then(a.api_impl.cmp(&b.api_impl))
            .then(a.anchor.cmp(&b.anchor))
    });
    Ok(out)
}

/// 渲染给人看的核验清单。
pub fn render_md(base: &Path, entries: &[ReviewEntry]) -> String {
    let count = |b: Bucket| entries.iter().filter(|e| e.bucket == b).count();
    let mut out = String::new();
    out.push_str("# 人工核验清单（findings review）\n\n");
    out.push_str(&format!("- campaign: `{}`\n", base.display()));
    out.push_str(&format!(
        "- 计数：确定 **{}** / 疑似 **{}** / 无法判定 **{}**\n",
        count(Bucket::Confirmed),
        count(Bucket::Suspected),
        count(Bucket::Undecided)
    ));
    out.push_str(
        "\n> 工具只按证据机械分桶。“是不是漏洞、危害多大”由人判断；\n\
         > 确定桶 = 只需复核证据链；疑似桶 = 需要判断危害；无法判定桶 = 需要补证据/重跑。\n",
    );

    for (bucket, title, hint) in [
        (
            Bucket::Confirmed,
            "一、确定是漏洞",
            "复核点：证据类别是否成立、三次重放栈顶是否一致、锚点是否真在 crate 源码里。",
        ),
        (
            Bucket::Suspected,
            "二、疑似（需要判断危害）",
            "复核点：在**发布版语义**下是否真会出错（关掉 overflow-checks / debug-assertions 重放），\
             以及可达入口是否是公开 API。只在调试断言下成立的，应降级而不是上报。",
        ),
        (
            Bucket::Undecided,
            "三、无法判定（证据不足）",
            "复核点：缺重放/缺输入/锚点解析失败。需要补跑重放或检查 artifact 是否被清理。",
        ),
    ] {
        let rows: Vec<&ReviewEntry> = entries.iter().filter(|e| e.bucket == bucket).collect();
        out.push_str(&format!("\n## {title}（{}）\n\n", rows.len()));
        out.push_str(hint);
        out.push_str("\n\n");
        if rows.is_empty() {
            out.push_str("- （空）\n");
            continue;
        }
        out.push_str("| # | API | 证据 | 重放 | 轮次 | 锚点 | 输入 |\n");
        out.push_str("|---|---|---|---|---|---|---|\n");
        for (i, e) in rows.iter().enumerate() {
            out.push_str(&format!(
                "| {} | `{}` | {} | {}/3 | {} | `{}` | `{}` |\n",
                i + 1,
                e.api_impl,
                if e.evidence_kind.is_empty() {
                    "?"
                } else {
                    &e.evidence_kind
                },
                e.replays,
                e.round_id,
                e.anchor,
                e.input
            ));
        }
        out.push_str("\n<details><summary>复现命令与期望/实际</summary>\n\n");
        for e in &rows {
            out.push_str(&format!(
                "- `{}`\n  - 期望/实际：{}\n  - 复现：`{}`\n",
                e.api_impl, e.expected_vs_actual, e.repro
            ));
        }
        out.push_str("\n</details>\n");
    }
    out
}

/// 写 `<base>/review.md` + `<base>/review.json`。
pub fn run(args: ReviewArgs) -> Result<(), FuzzForgeError> {
    let entries = scan(&args.base)?;
    let md = render_md(&args.base, &entries);
    let md_path = args.base.join("review.md");
    std::fs::write(&md_path, md.as_bytes()).map_err(|e| FuzzForgeError::io(&md_path, e))?;
    let payload = serde_json::json!({
        "base": args.base.display().to_string(),
        "confirmed": entries.iter().filter(|e| e.bucket == Bucket::Confirmed).count(),
        "suspected": entries.iter().filter(|e| e.bucket == Bucket::Suspected).count(),
        "undecided": entries.iter().filter(|e| e.bucket == Bucket::Undecided).count(),
        "entries": entries,
    });
    let json_path = args.base.join("review.json");
    std::fs::write(
        &json_path,
        serde_json::to_vec_pretty(&payload).unwrap_or_default(),
    )
    .map_err(|e| FuzzForgeError::io(&json_path, e))?;
    println!(
        "review: 确定 {} / 疑似 {} / 无法判定 {} → {}",
        payload["confirmed"],
        payload["suspected"],
        payload["undecided"],
        md_path.display()
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ff_agents::findings::{FindingReplay, FindingTriage, TriggerInput};

    fn finding(triage: FindingTriage, replays: usize, exit: i32) -> Finding {
        let path = std::env::temp_dir().join(format!(
            "ff-review-in-{}-{}-{}.bin",
            std::process::id(),
            replays,
            exit
        ));
        std::fs::write(&path, b"x").expect("write input");
        Finding {
            crate_name: "tiff".into(),
            crate_version: "0.11.3".into(),
            api_impl: "Image::from_reader".into(),
            api_public: Some("Image::from_reader".into()),
            trigger_input: TriggerInput {
                path,
                sha256: "abc".into(),
                bytes: 1,
            },
            expected_vs_actual: "expected exit=0".into(),
            repro_command: "harness /tmp/x".into(),
            replays: (0..replays)
                .map(|_| FindingReplay {
                    exit_code: exit,
                    stack_top: "panicked at /x/src/decoder/image.rs:373:20".into(),
                })
                .collect(),
            triage,
            oracle_type: "panic".into(),
            evidence_kind: "contract-panic".into(),
            cost_tokens: None,
            commit: "deadbeef".into(),
            harness_sha256: "h".into(),
            binary_sha256: "b".into(),
            round_id: "r2".into(),
            harness_id: "0002".into(),
        }
    }

    #[test]
    fn buckets_follow_evidence_not_vibes() {
        assert_eq!(classify(&finding(FindingTriage::Confirmed, 3, -1)), Bucket::Confirmed);
        assert_eq!(classify(&finding(FindingTriage::Candidate, 3, -1)), Bucket::Suspected);
        // 只有 2 次重放：证据不足
        assert_eq!(classify(&finding(FindingTriage::Candidate, 2, -1)), Bucket::Undecided);
        // 重放成功退出（不可复现）
        assert_eq!(classify(&finding(FindingTriage::Candidate, 3, 0)), Bucket::Undecided);
    }

    #[test]
    fn anchor_is_extracted_from_replay_top() {
        assert_eq!(
            anchor_of("thread '<unnamed>' panicked at /x/src/a.rs:10:4"),
            Some("/x/src/a.rs:10:4".to_string())
        );
        assert_eq!(anchor_of(""), None);
        assert_eq!(anchor_of("no anchor here"), None);
    }

    #[test]
    fn scan_merges_duplicates_and_writes_report() {
        let base = std::env::temp_dir().join(format!("ff-review-{}", std::process::id()));
        let d1 = base.join("r1/findings");
        let d2 = base.join("r2/findings");
        std::fs::create_dir_all(&d1).expect("r1");
        std::fs::create_dir_all(&d2).expect("r2");
        let f = finding(FindingTriage::Candidate, 3, -1);
        std::fs::write(
            d1.join("r1-0001.json"),
            serde_json::to_vec(&f).expect("json"),
        )
        .expect("w1");
        // 同一 API+锚点+证据：必须合并
        std::fs::write(
            d2.join("r2-0001.json"),
            serde_json::to_vec(&f).expect("json"),
        )
        .expect("w2");
        let entries = scan(&base).expect("scan");
        assert_eq!(entries.len(), 1, "重复 finding 必须合并: {entries:?}");
        assert_eq!(entries[0].bucket, Bucket::Suspected);
        let md = render_md(&base, &entries);
        assert!(md.contains("一、确定是漏洞"));
        assert!(md.contains("二、疑似"));
        assert!(md.contains("三、无法判定"));
        assert!(md.contains("Image::from_reader"));
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn missing_base_is_a_config_error() {
        let base = std::env::temp_dir().join("ff-review-not-exist-xyz");
        assert!(scan(&base).is_err());
    }
}
