//! finding 账本：**只有满足全部字段的发现才允许写进 `findings/`**。
//!
//! 为什么这么严：这套流程已经三次被"看起来像结论的陈旧/不完整证据"咬过
//! （run.json 的 0、panic 表 22 条、guidance 三轮 md5 相同）。finding 是最终产物，
//! 门槛只能更高——缺一个字段就不叫 finding，叫 near miss。
//!
//! 字段（15 项，缺一不可）：
//! crate / version / api / trigger_input(sha256+path) / expected_vs_actual /
//! repro_command / replays×3 / triage / oracle_type / cost_tokens / commit /
//! harness_sha256 / binary_sha256 / round_id / harness_id
//!
//! 被拒收的进 `near_misses/<id>/`，带 `missing_fields` 与原始 artifact——
//! 否则"0 findings"分不清是"没洞"还是"被拒收"。

use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

/// 最小化后的触发输入。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TriggerInput {
    pub path: PathBuf,
    pub sha256: String,
    pub bytes: u64,
}

/// 一次重放。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FindingReplay {
    pub exit_code: i32,
    pub stack_top: String,
}

/// findings 的**词表**。headline 只数 confirmed*；candidate 单列，不计入。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum FindingTriage {
    /// 真 crate：可复现 + 非文档化 panic。
    Confirmed,
    /// 注入靶子：地面真值已知，**必须和真 crate 分开计**。
    ConfirmedInjected,
    /// 可复现但无法定性（例如无 panic 行）。不计入 headline。
    Candidate,
}

/// 硬证据白名单：只有这些 evidence_kind 允许把 candidate 晋升成 confirmed。
///
/// - `sanitizer`：ASan 内存错误的硬证据（double-free / UAF / buffer-overflow）；
/// - `oracle-assert`：语义 oracle 断言失败（值/不变量被破坏）。
///
/// **`contract-panic` 不在白名单**：库帧里的无文档 panic 也可能只是调用方违反
/// 前置条件（如 `Vec::insert` 越界 assert）。它保留为 candidate 证据，不直接进
/// headline；要晋升必须由人工对照 upstream advisory 确认。
///
/// 其余（`panic`、`contract-panic`、空字符串等）只能留在 candidate。
pub const HARD_EVIDENCE_KINDS: [&str; 2] = ["sanitizer", "oracle-assert"];

/// 算术溢出证据：`attempt to multiply/add/... with overflow`。
///
/// 它**不是** sanitizer：panic 由 overflow-checks 触发（cargo-fuzz 的构建默认带
/// debug-assertions，实测 `attempt to multiply with overflow` 稳定复现）。
/// 默认不计入硬证据；`FF_CONFIRM_ARITHMETIC=1` 时才计入——"算术溢出算不算漏洞"
/// 是产品口径选择（对标 UBSan 的 integer-overflow），不能由代码替用户决定。
pub const ARITHMETIC_EVIDENCE_KIND: &str = "panic-arithmetic";

/// `evidence_kind` 是否属于硬证据（不含算术溢出，保持历史语义）。
pub fn is_hard_evidence(kind: &str) -> bool {
    HARD_EVIDENCE_KINDS.contains(&kind.trim())
}

/// 带口径开关的硬证据判定：`allow_arithmetic=false` 时与 [`is_hard_evidence`] 相同。
pub fn is_hard_evidence_with(kind: &str, allow_arithmetic: bool) -> bool {
    is_hard_evidence(kind) || (allow_arithmetic && kind.trim() == ARITHMETIC_EVIDENCE_KIND)
}

/// 重放输出里是否是 overflow-checks 触发的算术溢出 panic。
pub fn is_arithmetic_overflow_panic(text: &str) -> bool {
    const PATTERNS: [&str; 8] = [
        "attempt to multiply with overflow",
        "attempt to add with overflow",
        "attempt to subtract with overflow",
        "attempt to negate with overflow",
        "attempt to divide with overflow",
        "attempt to calculate the remainder with overflow",
        "attempt to shift left with overflow",
        "attempt to shift right with overflow",
    ];
    let lowered = text.to_lowercase();
    PATTERNS.iter().any(|p| lowered.contains(p))
}

impl FindingTriage {
    pub fn label(self) -> &'static str {
        match self {
            FindingTriage::Confirmed => "confirmed",
            FindingTriage::ConfirmedInjected => "confirmed-injected",
            FindingTriage::Candidate => "candidate",
        }
    }

    pub fn counted(self) -> bool {
        matches!(
            self,
            FindingTriage::Confirmed | FindingTriage::ConfirmedInjected
        )
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    pub crate_name: String,
    pub crate_version: String,
    /// 崩在哪（实现位置所属函数，如 `ArrayVecImpl::truncate`）。
    pub api_impl: String,
    /// 用户调什么（公开 API，如 `ArrayVec::truncate`）。
    /// **解析不出来就是 null**——不许填一个形状正确的假值（`truncate::truncate` 那种）。
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub api_public: Option<String>,
    pub trigger_input: TriggerInput,
    pub expected_vs_actual: String,
    pub repro_command: String,
    pub replays: Vec<FindingReplay>,
    pub triage: FindingTriage,
    pub oracle_type: String,
    /// Phase 3：证据种类（sanitizer / oracle-assert / contract-panic / panic），对外单列。
    #[serde(default)]
    pub evidence_kind: String,
    pub cost_tokens: Option<u64>,
    pub commit: String,
    pub harness_sha256: String,
    pub binary_sha256: String,
    pub round_id: String,
    pub harness_id: String,
}

impl Finding {
    /// 返回缺失字段名；空表示可以进 findings/。
    pub fn missing_fields(&self) -> Vec<&'static str> {
        let mut missing = Vec::new();
        let blank = |s: &str| s.trim().is_empty();
        if blank(&self.crate_name) {
            missing.push("crate_name");
        }
        if blank(&self.crate_version) {
            missing.push("crate_version");
        }
        if blank(&self.api_impl) {
            missing.push("api_impl");
        }
        // api_public 允许为 None（解析失败写 null），不因此拒收 finding

        if !self.trigger_input.path.is_file() {
            missing.push("trigger_input.path");
        }
        if blank(&self.trigger_input.sha256) {
            missing.push("trigger_input.sha256");
        }
        if blank(&self.expected_vs_actual) {
            missing.push("expected_vs_actual");
        }
        if blank(&self.repro_command) {
            missing.push("repro_command");
        }
        if self.replays.len() != 3 {
            missing.push("replays(3)");
        } else {
            // 三次重放必须都崩、且栈顶一致（否则不是确定性 finding）
            if self.replays.iter().any(|r| r.exit_code == 0) {
                missing.push("replays.deterministic(exit)");
            }
            let tops: std::collections::BTreeSet<&str> =
                self.replays.iter().map(|r| r.stack_top.as_str()).collect();
            if tops.len() > 1 {
                missing.push("replays.deterministic(stack)");
            }
        }
        if blank(&self.oracle_type) {
            missing.push("oracle_type");
        }
        if blank(&self.commit) || self.commit == "unknown" {
            missing.push("commit");
        }
        // D21：None = 未知（没有轮报告），必须进 near_misses；Some(0) = 真无 LLM，合法
        if self.cost_tokens.is_none() {
            missing.push("cost_tokens");
        }
        // D6：真 crate 的 confirmed 不能拿 harness 内部路径当 API
        if self.triage == FindingTriage::Confirmed
            && (self.api_impl.contains("fuzz_targets")
                || self.api_impl.contains("harness_")
                || self.api_impl.contains('!')
                || self.api_impl.contains("_mirrored")
                || self.api_impl.is_empty())
        {
            missing.push("api_impl(crate-api)");
        }
        if self.triage == FindingTriage::Confirmed
            && (self.crate_version == "unknown" || self.crate_version.is_empty())
        {
            missing.push("crate_version");
        }
        if blank(&self.harness_sha256) {
            missing.push("harness_sha256");
        }
        if blank(&self.binary_sha256) {
            missing.push("binary_sha256");
        }
        if blank(&self.round_id) {
            missing.push("round_id");
        }
        if blank(&self.harness_id) {
            missing.push("harness_id");
        }
        missing
    }

    pub fn id(&self) -> String {
        format!("{}-{}", self.round_id, self.harness_id)
    }
}

/// 被拒收的草稿。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NearMiss {
    pub id: String,
    pub missing_fields: Vec<String>,
    pub note: String,
    pub draft: Finding,
}

pub fn sha256(bytes: &[u8]) -> String {
    use sha2::Digest;
    let mut h = sha2::Sha256::new();
    h.update(bytes);
    let mut s = String::with_capacity(64);
    for b in h.finalize() {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

pub fn sha256_file(path: &Path) -> Option<String> {
    std::fs::read(path).ok().map(|b| sha256(&b))
}

#[derive(Debug)]
pub struct LedgerResult {
    pub accepted: Vec<String>,
    pub rejected: Vec<(String, Vec<String>)>,
}

/// 写入账本：完整的进 findings/，缺字段的进 near_misses/（带原始 artifact 拷贝）。
pub fn record(out: &Path, finding: Finding, raw_artifact: Option<&Path>) -> LedgerResult {
    let id = finding.id();
    let missing = finding.missing_fields();
    let mut res = LedgerResult {
        accepted: Vec::new(),
        rejected: Vec::new(),
    };

    if missing.is_empty() {
        let dir = out.join("findings");
        std::fs::create_dir_all(&dir).ok();
        let path = dir.join(format!("{id}.json"));
        if let Ok(text) = serde_json::to_string_pretty(&finding) {
            let _ = std::fs::write(&path, text);
            // 同 id 之前可能在 near_misses 里（例如 replays 归一化修好之前），接受时清掉
            let stale = out.join("near_misses").join(&id);
            if stale.is_dir() {
                let _ = std::fs::remove_dir_all(&stale);
            }
            res.accepted.push(id);
        }
    } else {
        // 幂等：同一 id 已经有一条合格记录时，这次字段不全的重建不许把它降级，
        // 也不许在 near_misses 里重复计数（历史 bug：同一 harness 既在 findings 里被
        // headline 数一次，又在 near_misses 里单列一次，accepted=0/rejected=1 同时出现）。
        let accepted = out.join("findings").join(format!("{id}.json"));
        if accepted.is_file() {
            let stale = out.join("near_misses").join(&id);
            if stale.is_dir() {
                let _ = std::fs::remove_dir_all(&stale);
            }
            return res;
        }
        let dir = out.join("near_misses").join(&id);
        std::fs::create_dir_all(&dir).ok();
        let miss: Vec<String> = missing.iter().map(|s| s.to_string()).collect();
        let near = NearMiss {
            id: id.clone(),
            missing_fields: miss.clone(),
            note: "字段不全：不进 findings 总数，只进 near_misses".to_string(),
            draft: finding,
        };
        if let Ok(text) = serde_json::to_string_pretty(&near) {
            let _ = std::fs::write(dir.join("draft.json"), text);
        }
        if let Some(raw) = raw_artifact {
            if let Some(name) = raw.file_name() {
                let _ = std::fs::copy(raw, dir.join(name));
            }
        }
        res.rejected.push((id, miss));
    }
    res
}

/// findings.md：headline 只数 confirmed；unclassified / near_misses 单列。
pub fn render_index(out: &Path, unclassified: usize, llm_error: usize) -> String {
    let findings = list_json(&out.join("findings"));
    let near = list_dirs(&out.join("near_misses"));
    let mut missing_total: std::collections::BTreeMap<String, usize> =
        std::collections::BTreeMap::new();
    for d in &near {
        if let Ok(text) = std::fs::read_to_string(d.join("draft.json")) {
            if let Ok(nm) = serde_json::from_str::<NearMiss>(&text) {
                for m in nm.missing_fields {
                    *missing_total.entry(m).or_insert(0) += 1;
                }
            }
        }
    }
    let missing_note: Vec<String> = missing_total
        .iter()
        .map(|(k, v)| format!("{k}×{v}"))
        .collect();

    let mut real = 0usize;
    let mut injected = 0usize;
    let mut candidate = 0usize;
    for p in &findings {
        if let Ok(text) = std::fs::read_to_string(p) {
            if let Ok(f) = serde_json::from_str::<Finding>(&text) {
                // 幂等：当前门槛不接受的条目不进 headline、也不出现在清单里
                if !f.missing_fields().is_empty() {
                    continue;
                }
                match f.triage {
                    FindingTriage::Confirmed => real += 1,
                    FindingTriage::ConfirmedInjected => injected += 1,
                    FindingTriage::Candidate => candidate += 1,
                }
            }
        }
    }
    let mut s = format!(
        "findings_real={real}  findings_injected={injected}  candidate={candidate}  near_misses={}{}  unclassified={}  llm_error={}\n",
        near.len(),
        if missing_note.is_empty() {
            String::new()
        } else {
            format!(" (missing: {})", missing_note.join(", "))
        },
        unclassified,
        llm_error
    );
    s.push_str(
        "\n> headline 只数 confirmed（真 crate）与 confirmed-injected（注入靶子，单列）；\n\
         > candidate / unclassified / near_misses 都不计入。\n\n",
    );
    if findings.is_empty() {
        s.push_str("- （没有 confirmed finding）\n");
    } else {
        for f in &findings {
            let parsed = std::fs::read_to_string(f)
                .ok()
                .and_then(|t| serde_json::from_str::<Finding>(&t).ok());
            let Some(x) = parsed else { continue };
            if !x.missing_fields().is_empty() {
                continue; // 被当前门槛拒收的条目不投影进清单
            }
            s.push_str(&format!("- `{}` [{}]\n", f.display(), x.triage.label()));
        }
    }
    s
}

fn list_json(dir: &Path) -> Vec<PathBuf> {
    let mut v = Vec::new();
    if let Ok(it) = std::fs::read_dir(dir) {
        for e in it.flatten() {
            let p = e.path();
            if p.extension().map(|x| x == "json").unwrap_or(false) {
                v.push(p);
            }
        }
    }
    v.sort();
    v
}

fn list_dirs(dir: &Path) -> Vec<PathBuf> {
    let mut v = Vec::new();
    if let Ok(it) = std::fs::read_dir(dir) {
        for e in it.flatten() {
            if e.path().is_dir() {
                v.push(e.path());
            }
        }
    }
    v.sort();
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    fn artifact(dir: &Path) -> PathBuf {
        std::fs::create_dir_all(dir).expect("dir");
        let p = dir.join("crash-0a");
        std::fs::write(&p, b"\x0a").expect("w");
        p
    }

    fn complete(_out: &Path, artifact: &Path) -> Finding {
        Finding {
            crate_name: "arrayvec".to_string(),
            crate_version: "0.7.8".to_string(),
            api_impl: "ArrayStringImpl::remove".to_string(),
            api_public: Some("ArrayString::remove".to_string()),
            trigger_input: TriggerInput {
                path: artifact.to_path_buf(),
                sha256: sha256_file(artifact).unwrap_or_default(),
                bytes: 1,
            },
            expected_vs_actual: "expected exit=0，actual panic at array_string.rs:374".to_string(),
            repro_command: format!("/tmp/harness_0001 {}", artifact.display()),
            replays: vec![
                FindingReplay { exit_code: 77, stack_top: "array_string.rs:374".to_string() },
                FindingReplay { exit_code: 77, stack_top: "array_string.rs:374".to_string() },
                FindingReplay { exit_code: 77, stack_top: "array_string.rs:374".to_string() },
            ],
            triage: FindingTriage::ConfirmedInjected,
            oracle_type: "panic/asan".to_string(),
            evidence_kind: "sanitizer".to_string(),
            cost_tokens: Some(1234),
            commit: "abc123".to_string(),
            harness_sha256: "h".to_string(),
            binary_sha256: "b".to_string(),
            round_id: "r1".to_string(),
            harness_id: "0001".to_string(),
        }
    }

    #[test]
    fn arithmetic_overflow_is_opt_in_hard_evidence() {
        assert!(is_arithmetic_overflow_panic(
            "panicked at src/decoder/image.rs:373:20: attempt to multiply with overflow"
        ));
        assert!(!is_arithmetic_overflow_panic("panicked at capacity overflow"));
        assert!(!is_hard_evidence(ARITHMETIC_EVIDENCE_KIND));
        assert!(!is_hard_evidence_with(ARITHMETIC_EVIDENCE_KIND, false));
        assert!(is_hard_evidence_with(ARITHMETIC_EVIDENCE_KIND, true));
        // 原有两类不受开关影响
        assert!(is_hard_evidence_with("sanitizer", false));
        assert!(is_hard_evidence_with("oracle-assert", false));
    }

    #[test]
    fn hard_evidence_whitelist_covers_contract_panic_and_oracle_assert() {
        assert!(is_hard_evidence("sanitizer"));
        assert!(is_hard_evidence("oracle-assert"));
        // 契约 panic 只作 candidate：库帧 assert 可能只是调用方违反前置条件。
        assert!(!is_hard_evidence("contract-panic"));
        assert!(!is_hard_evidence("panic"));
        assert!(!is_hard_evidence(""));
        assert_eq!(HARD_EVIDENCE_KINDS.len(), 2);
    }

    #[test]
    fn complete_finding_goes_to_findings_dir() {
        let d = std::env::temp_dir().join(format!("ff-find-ok-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let a = artifact(&d.join("raw"));
        let f = complete(&d, &a);
        let res = record(&d, f, Some(&a));
        assert_eq!(res.accepted.len(), 1, "{res:?}");
        assert!(d.join("findings/r1-0001.json").is_file());
    }

    #[test]
    fn missing_binary_sha_becomes_near_miss_with_original_artifact() {
        let d = std::env::temp_dir().join(format!("ff-find-miss-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let a = artifact(&d.join("raw"));
        let mut f = complete(&d, &a);
        f.binary_sha256 = String::new(); // 就是 r1 那次"二进制没快照"
        let res = record(&d, f, Some(&a));
        assert_eq!(res.accepted.len(), 0);
        assert_eq!(res.rejected.len(), 1);
        assert!(res.rejected[0].1.iter().any(|m| m == "binary_sha256"));
        assert!(d.join("near_misses/r1-0001/draft.json").is_file());
        assert!(d.join("near_misses/r1-0001/crash-0a").is_file(), "原始 artifact 必须保存");
    }

    #[test]
    fn nondeterministic_replays_are_rejected() {
        let d = std::env::temp_dir().join(format!("ff-find-flaky-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let a = artifact(&d.join("raw"));
        let mut f = complete(&d, &a);
        f.replays[2].exit_code = 0;
        let res = record(&d, f, Some(&a));
        assert_eq!(res.accepted.len(), 0);
        assert!(res.rejected[0].1.iter().any(|m| m.starts_with("replays.deterministic")));
    }

    #[test]
    fn candidate_is_not_counted_in_headline() {
        let d = std::env::temp_dir().join(format!("ff-find-cand-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let a = artifact(&d.join("raw"));
        let mut f = complete(&d, &a);
        f.triage = FindingTriage::Candidate;
        let res = record(&d, f, Some(&a));
        assert_eq!(res.accepted.len(), 1, "可复现的 candidate 仍落盘");
        let text = render_index(&d, 0, 0);
        assert!(text.contains("findings_real=0"), "{text}");
        assert!(text.contains("findings_injected=0"), "{text}");
        assert!(text.contains("candidate=1"), "{text}");
    }

    #[test]
    fn headline_counts_only_confirmed() {
        let d = std::env::temp_dir().join(format!("ff-find-index-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let a = artifact(&d.join("raw"));
        let mut bad = complete(&d, &a);
        bad.binary_sha256 = String::new();
        let _ = record(&d, bad, Some(&a));
        let text = render_index(&d, 1, 0);
        assert!(text.starts_with("findings_real=0  findings_injected=0"), "{text}");
        assert!(text.contains("near_misses=1"), "{text}");
        assert!(text.contains("unclassified=1"), "{text}");
        assert!(text.contains("missing: binary_sha256×1"), "{text}");
    }

    #[test]
    fn record_is_idempotent_when_an_accepted_record_exists() {
        // 历史 bug：同一 harness 的旧合格记录留在 findings/，重跑这次字段不全的
        // 重建又写进 near_misses/，于是同一条 finding 既被 headline 数了一次、
        // 又在 near_misses 里单列一次（accepted=0 / rejected=1 同时出现）。
        let d = std::env::temp_dir().join(format!("ff-find-idem-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let a = artifact(&d.join("raw"));
        let f = complete(&d, &a);
        assert_eq!(record(&d, f, None).accepted.len(), 1);

        let mut bad = complete(&d, &a);
        bad.crate_name = String::new(); // 同一 id（r1-0001）的重建缺字段
        let res = record(&d, bad, None);
        assert!(res.accepted.is_empty());
        assert!(res.rejected.is_empty(), "已有合格记录时不应再记 near_miss: {res:?}");
        assert!(!d.join("near_misses/r1-0001").exists());
        assert!(d.join("findings/r1-0001.json").is_file(), "旧记录不许被降级");
    }
}
