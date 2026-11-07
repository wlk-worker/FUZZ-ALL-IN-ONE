//! 崩溃三分类：`HarnessError` / `LibraryBug` / `Flaky`（外加 `Candidate`）。
//!
//! M5 的风险和前几轮不同：**它有权判定"这是 harness 的错"，判错就会把真 bug 埋掉。**
//! 所以每条判定都必须机械锚定，规则写死在代码里，不交给 LLM：
//!
//! - `HarnessError`：必须锚到 panic 表的 `文件:行`（契约内 panic）或 harness 源码行；
//! - `LibraryBug`：必须给出一条**可执行复现命令** + 期望栈顶；
//! - `Flaky`：必须给三次同二进制同输入的退出码/栈顶对比；
//! - 三次重放里只要有 1 次不崩，就不是"确定性崩溃"，判 `Flaky`；
//! - 崩了但三次栈顶不同 → `Flaky`（很可能是 UB）；
//! - 落在表外又没有复现命令 → `Candidate`（可能是真缺陷，交给下一轮深挖）。
//!
//! 另有一条硬纪律（audit 裁决 2）：`Candidate` 的 repair **不许加 guard 吞掉崩溃**，
//! 必须保留触发路径。

use crate::panic_table::{CrashClass, PanicTable};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

/// 一次重放的结果（同一二进制、同一输入）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Replay {
    pub exit_code: i32,
    /// 栈顶符号化行（拿不到就是 None）。
    pub stack_top: Option<String>,
}

impl Replay {
    pub fn crashed(&self) -> bool {
        self.exit_code != 0
    }
}

/// 一次崩溃的全部证据。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CrashEvidence {
    pub harness_id: String,
    pub artifact: PathBuf,
    pub binary: PathBuf,
    pub panic_at: Option<String>,
    /// 必须正好 3 次。
    pub replays: Vec<Replay>,
    /// triage 读的那份 panic 表的 sha256（可审计）。
    pub table_sha: String,
}

/// 判定结果。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Verdict {
    HarnessError,
    LibraryBug,
    Flaky,
    Candidate,
}

impl Verdict {
    pub fn label(self) -> &'static str {
        match self {
            Verdict::HarnessError => "harness-error",
            Verdict::LibraryBug => "library-bug",
            Verdict::Flaky => "flaky",
            Verdict::Candidate => "candidate",
        }
    }
}

/// 带证据的判定。缺锚点直接报错，不允许"看起来像"。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Triage {
    pub verdict: Verdict,
    /// 机械锚点：`文件:行`（契约 panic / harness 源码行）或三次重放的对比摘要。
    pub anchor: String,
    /// `library-bug` 必填：可执行复现命令。
    pub repro_command: Option<String>,
    /// `flaky` 必填：三次重放对比（退出码 + 栈顶）。
    pub replay_summary: Option<String>,
    /// 人读的理由（不是判据）。
    pub rationale: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TriageError(pub String);

impl std::fmt::Display for TriageError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for TriageError {}

/// 机械三分类。
pub fn triage(ev: &CrashEvidence, table: &PanicTable) -> Result<Triage, TriageError> {
    if ev.replays.len() != 3 {
        return Err(TriageError(format!(
            "必须有且正好 3 次重放，实际 {}",
            ev.replays.len()
        )));
    }
    let repro_command = format!(
        "{} {}",
        ev.binary.display(),
        ev.artifact.display()
    );
    let replay_summary = format_replays(&ev.replays);

    let crashed = ev.replays.iter().filter(|r| r.crashed()).count();
    // 栈顶比较必须归一化：线程 id `(700)`、地址 `0x7f..` 每次都不同，
    // 直接比会把确定性崩溃误判成 flaky（实测踩过）。
    let tops: std::collections::BTreeSet<String> = ev
        .replays
        .iter()
        .filter(|r| r.crashed())
        .map(|r| normalize_top(r.stack_top.as_deref()))
        .collect();

    // 1) 非确定性优先判：1 次不崩、或栈顶不一致
    if crashed != 3 {
        return Ok(Triage {
            verdict: Verdict::Flaky,
            anchor: replay_summary.clone(),
            repro_command: None,
            replay_summary: Some(replay_summary),
            rationale: format!("3 次重放只有 {crashed} 次崩：不是确定性崩溃"),
        });
    }
    if tops.len() > 1 {
        return Ok(Triage {
            verdict: Verdict::Flaky,
            anchor: replay_summary.clone(),
            repro_command: None,
            replay_summary: Some(replay_summary),
            rationale: format!("3 次都崩但栈顶有 {} 种（很可能是 UB）", tops.len()),
        });
    }

    // 2) 确定性崩溃：按 panic 表分类。
    // 调用方没给 panic 位置时，从三次重放的栈顶里推导——不能让"没填参数"退化成 Candidate。
    let panic_at = ev
        .panic_at
        .clone()
        .or_else(|| ev.replays.iter().find_map(|r| location_from_top(r.stack_top.as_deref())));
    let class = table.classify(panic_at.as_deref());
    match &class {
        CrashClass::ContractPanic { file, line, kind } => Ok(Triage {
            verdict: Verdict::HarnessError,
            anchor: format!("{file}:{line}"),
            repro_command: Some(repro_command),
            replay_summary: Some(replay_summary),
            rationale: format!(
                "panic 落在 crate 已登记的契约站点（{}，{}），是 harness 违约",
                kind.label(),
                file
            ),
        }),
        CrashClass::HarnessCode { file, line } => Ok(Triage {
            verdict: Verdict::HarnessError,
            anchor: format!("{file}:{line}"),
            repro_command: Some(repro_command),
            replay_summary: Some(replay_summary),
            rationale: "panic 落在 harness 自己的源文件里".to_string(),
        }),
        CrashClass::Candidate { file, line } => Ok(Triage {
            verdict: Verdict::Candidate,
            anchor: format!("{file}:{line}"),
            repro_command: Some(repro_command),
            replay_summary: Some(replay_summary),
            rationale: format!(
                "确定性崩溃，但 {}:{} 不在已知契约站点表里（表 sha {}）：可能是真缺陷",
                file, line, ev.table_sha
            ),
        }),
        CrashClass::Unknown => Ok(Triage {
            verdict: Verdict::Candidate,
            anchor: format!("无 panic 行；exit={:?}", ev.replays[0].exit_code),
            repro_command: Some(repro_command),
            replay_summary: Some(replay_summary),
            rationale: "没有 panic 位置，无法锚定契约；按候选处理".to_string(),
        }),
    }
}

/// 从栈顶行里抽 `file:line:col`（`panicked at <file>:<line>:<col>:`）。
pub fn location_from_top(top: Option<&str>) -> Option<String> {
    let raw = top?;
    let idx = raw.find("panicked at ")?;
    let rest = &raw[idx + "panicked at ".len()..];
    let token = rest.split_whitespace().next()?.trim_end_matches(':');
    // 必须像 file:line:col，避免把整句当成位置
    let mut parts = token.rsplitn(3, ':');
    let _col = parts.next()?;
    let line = parts.next()?;
    let file = parts.next()?;
    if line.chars().all(|c| c.is_ascii_digit()) && !file.is_empty() {
        Some(format!("{file}:{line}:{_col}"))
    } else {
        None
    }
}

/// 归一化栈顶：去掉线程 id `(700)` 与地址 `0x7f...` 这类每次都变的部分。
pub fn normalize_top(top: Option<&str>) -> String {
    let raw = top.unwrap_or("<no-stack>");
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '(' {
            // 纯数字的括号 = 线程 id
            let mut buf = String::new();
            while let Some(&d) = chars.peek() {
                if d == ')' {
                    chars.next();
                    break;
                }
                buf.push(d);
                chars.next();
            }
            if !buf.is_empty() && buf.chars().all(|c| c.is_ascii_digit()) {
                out.push_str("(<tid>)");
            } else {
                out.push('(');
                out.push_str(&buf);
                out.push(')');
            }
            continue;
        }
        if c == '0' && chars.peek() == Some(&'x') {
            // 跳过 0x... 地址
            chars.next();
            while let Some(&d) = chars.peek() {
                if d.is_ascii_hexdigit() {
                    chars.next();
                } else {
                    break;
                }
            }
            out.push_str("<addr>");
            continue;
        }
        out.push(c);
    }
    out
}

fn format_replays(replays: &[Replay]) -> String {
    replays
        .iter()
        .enumerate()
        .map(|(i, r)| {
            format!(
                "#{} exit={} top={}",
                i + 1,
                r.exit_code,
                r.stack_top.clone().unwrap_or_else(|| "<none>".to_string())
            )
        })
        .collect::<Vec<_>>()
        .join(" | ")
}

/// Repair 指令（M5 版）：带 diff 摘要栏，并对 Candidate 明确"不许加 guard"。
pub fn render_repair(t: &Triage, harness_id: &str, crash_artifact: &str) -> String {
    let mut s = format!("# Repair 指令：harness_{harness_id}\n\n");
    s.push_str(&format!("- 判定：`{}`\n", t.verdict.label()));
    s.push_str(&format!("- 机械锚点：{}\n", t.anchor));
    s.push_str(&format!(
        "- 复现命令：{}\n",
        t.repro_command.as_deref().unwrap_or("<无>")
    ));
    s.push_str(&format!(
        "- 三次重放：{}\n",
        t.replay_summary.as_deref().unwrap_or("<无>")
    ));
    s.push_str(&format!("- crash artifact：{crash_artifact}\n"));
    s.push_str(&format!("- 理由：{}\n", t.rationale));

    s.push_str("\n## Repair 硬约束\n\n");
    match t.verdict {
        Verdict::HarnessError => {
            s.push_str(
                "1. 这是 harness 违约：按锚点改 harness（clamp 索引 / 加边界检查 / catch_unwind 包住契约 panic）。\n\
                 2. 改完必须**保留**能再次触发的最小输入作为回归用例。\n",
            );
        }
        Verdict::Candidate | Verdict::LibraryBug => {
            s.push_str(
                "1. **不许加 guard 把崩溃吞掉**：这是疑似真缺陷，必须保留触发路径。\n\
                 2. 修复只能是「让 campaign 继续跑」（catch_unwind 包住该调用），同时把复现命令写进报告。\n\
                 3. 如果下一轮该输入不再崩溃，立即按「缺陷复现失效」上报，不要当成修好了。\n",
            );
        }
        Verdict::Flaky => {
            s.push_str(
                "1. 非确定性：先固定种子/同二进制同输入重放 10 次，记录栈顶分布。\n\
                 2. 不要用 guard 掩盖；优先找未初始化读 / UB。\n",
            );
        }
    }
    s.push_str(
        "\n## 改动摘要（必须填写）\n\n\
         - 改了哪几行：\n\
         - 为什么：\n\
         - 触发路径是否仍可复现（是/否）：\n",
    );
    s
}

/// 修复后自证：下一轮该槽必须 `Measured` 且 `execs >= 1e4`。
pub fn verify_fixed(measured: bool, execs: u64) -> bool {
    measured && execs >= 10_000
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::panic_table::PanicTable;

    /// 临时源码树：只放一个契约 panic 站点（arrayvec.rs:4）。
    /// 每次调用用独立目录——并行测试共用同一个目录会互相删掉对方刚建的文件。
    fn table() -> PanicTable {
        use std::sync::atomic::{AtomicU64, Ordering};
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let d = std::env::temp_dir().join(format!("ff-triage-{}-{n}", std::process::id()));
        std::fs::create_dir_all(d.join("src")).expect("dir");
        std::fs::write(
            d.join("src/arrayvec.rs"),
            "/// Insert.\n/// ***Panics*** if out of bounds.\nfn try_insert(&mut self) {\n    panic_oob!(\"try_insert\");\n}\n",
        )
        .expect("write");
        PanicTable::scan(&d)
    }

    fn ev(panic_at: Option<&str>, replays: Vec<(i32, Option<&str>)>) -> CrashEvidence {
        CrashEvidence {
            harness_id: "0001".to_string(),
            artifact: PathBuf::from("/tmp/crash-0a"),
            binary: PathBuf::from("/tmp/harness_0001"),
            panic_at: panic_at.map(str::to_string),
            replays: replays
                .into_iter()
                .map(|(c, s)| Replay {
                    exit_code: c,
                    stack_top: s.map(str::to_string),
                })
                .collect(),
            table_sha: "deadbeef".to_string(),
        }
    }

    #[test]
    fn contract_panic_is_harness_error_with_file_line_anchor() {
        let e = ev(
            Some("/x/arrayvec/src/arrayvec.rs:4:5"),
            vec![(77, Some("arrayvec::try_insert")), (77, Some("arrayvec::try_insert")), (77, Some("arrayvec::try_insert"))],
        );
        let t = triage(&e, &table()).expect("triage");
        assert_eq!(t.verdict, Verdict::HarnessError);
        assert!(t.anchor.ends_with("arrayvec.rs:4"), "{}", t.anchor);
    }

    #[test]
    fn harness_file_panic_is_harness_error() {
        let e = ev(
            Some("/w/fuzz_targets/harness_0008.rs:6:9"),
            vec![(77, Some("fuzz_target")), (77, Some("fuzz_target")), (77, Some("fuzz_target"))],
        );
        let t = triage(&e, &table()).expect("triage");
        assert_eq!(t.verdict, Verdict::HarnessError);
        assert!(t.anchor.contains("harness_0008.rs:6"));
    }

    #[test]
    fn panic_location_is_derived_from_replay_when_missing() {
        let e = ev(
            None,
            vec![
                (77, Some("thread '<unnamed>' (1) panicked at fuzz_targets/harness_0008.rs:6:9:")),
                (77, Some("thread '<unnamed>' (2) panicked at fuzz_targets/harness_0008.rs:6:9:")),
                (77, Some("thread '<unnamed>' (3) panicked at fuzz_targets/harness_0008.rs:6:9:")),
            ],
        );
        let t = triage(&e, &table()).expect("triage");
        assert_eq!(t.verdict, Verdict::HarnessError, "{t:?}");
        assert!(t.anchor.contains("harness_0008.rs:6"), "{}", t.anchor);
    }

    #[test]
    fn intermittent_crash_is_flaky() {
        let e = ev(
            Some("/w/src/x.rs:1:1"),
            vec![(77, Some("a")), (0, None), (77, Some("a"))],
        );
        let t = triage(&e, &table()).expect("triage");
        assert_eq!(t.verdict, Verdict::Flaky);
        assert!(t.replay_summary.is_some());
    }

    #[test]
    fn thread_id_differences_are_not_flaky() {
        let e = ev(
            Some("/x/arrayvec/src/arrayvec.rs:4:5"),
            vec![
                (77, Some("thread '<unnamed>' (700) panicked at /x/src/arrayvec.rs:4:5:")),
                (77, Some("thread '<unnamed>' (708) panicked at /x/src/arrayvec.rs:4:5:")),
                (77, Some("thread '<unnamed>' (716) panicked at /x/src/arrayvec.rs:4:5:")),
            ],
        );
        let t = triage(&e, &table()).expect("triage");
        assert_eq!(t.verdict, Verdict::HarnessError, "{t:?}");
    }

    #[test]
    fn differing_stack_tops_are_flaky() {
        let e = ev(
            Some("/w/src/x.rs:1:1"),
            vec![(77, Some("a")), (77, Some("b")), (77, Some("b"))],
        );
        let t = triage(&e, &table()).expect("triage");
        assert_eq!(t.verdict, Verdict::Flaky);
    }

    #[test]
    fn off_table_crash_is_candidate_with_repro() {
        let e = ev(
            Some("/x/arrayvec/src/arrayvec.rs:9999:1"),
            vec![(77, Some("x")), (77, Some("x")), (77, Some("x"))],
        );
        let t = triage(&e, &table()).expect("triage");
        assert_eq!(t.verdict, Verdict::Candidate);
        assert!(t.repro_command.as_deref().unwrap_or("").contains("harness_0001"));
    }

    #[test]
    fn less_than_three_replays_is_rejected() {
        let e = ev(Some("/w/src/x.rs:1:1"), vec![(77, Some("a"))]);
        assert!(triage(&e, &table()).is_err());
    }

    #[test]
    fn candidate_repair_must_not_swallow_the_crash() {
        let t = Triage {
            verdict: Verdict::Candidate,
            anchor: "arrayvec.rs:9999".to_string(),
            repro_command: Some("/tmp/harness_0001 /tmp/crash".to_string()),
            replay_summary: Some("#1 exit=77".to_string()),
            rationale: "非契约站点".to_string(),
        };
        let text = render_repair(&t, "0001", "/tmp/crash");
        assert!(text.contains("不许加 guard"), "{text}");
        assert!(text.contains("改动摘要"), "{text}");
        assert!(text.contains("改动摘要") && text.contains("改了哪几行"), "{text}");
    }

    #[test]
    fn verify_fixed_requires_execs_threshold() {
        assert!(verify_fixed(true, 10_000));
        assert!(!verify_fixed(true, 9_999));
        assert!(!verify_fixed(false, 1_000_000));
    }
}
