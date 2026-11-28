//! 共享 oracle 契约：harness 渲染与 triage 共用同一套标记与断言消息。
//!
//! 约定（**渲染器与 triage 必须共用这里的常量**，不许各自发明格式）：
//! - harness 源码在断言前写标记：`// ORACLE:<kind>`；
//! - 断言/panic 消息以 canonical 形式开头：`ORACLE:<kind>: <说明>`；
//! - triage 优先从日志里的 canonical 消息判定 oracle 失败；
//!   老 harness 只有源码标记（没有 canonical 消息）时，退化为
//!   [`markers_in_source`] + panic 落在 harness 帧的组合。
//!
//! 本模块是纯函数：不读盘、不调用 LLM、不 panic。安全代码。
//!
//! 为什么要共享契约：oracle 判定错一次就会把"值算错了"的语义缺陷
//! 当成 harness 自己的断言错误埋掉，或者反过来把 harness 写错当成库缺陷。
//! 标记与消息必须只有一个真源。

use faio_core::OracleKind;
use serde::{Deserialize, Serialize};

/// 源码标记前缀（注释形态）。
pub const MARKER_PREFIX: &str = "// ORACLE:";

/// 断言消息前缀（日志形态）。
pub const MESSAGE_PREFIX: &str = "ORACLE:";

/// `Invariant` 的 canonical 断言消息。
pub const MESSAGE_INVARIANT: &str = "ORACLE:Invariant: len <= capacity";

/// `RoundTrip` 的 canonical 断言消息。
pub const MESSAGE_ROUND_TRIP: &str = "ORACLE:RoundTrip: encode/decode 后快照不一致";

/// `Idempotent` 的 canonical 断言消息。
pub const MESSAGE_IDEMPOTENT: &str = "ORACLE:Idempotent: 重复操作改变了可观察状态";

/// `LeakCount` 的 canonical 断言消息。
pub const MESSAGE_LEAK_COUNT: &str = "ORACLE:LeakCount: 存活资源计数未归零";

/// 一次 oracle 断言失败的解析结果。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OracleFailure {
    /// 失败的 oracle 种类。
    pub kind: OracleKind,
    /// canonical 消息（解析不到时回退到 [`canonical_message`]）。
    pub message: String,
    /// `file:line:col`（日志里没有 `panicked at` 时为 None）。
    pub location: Option<String>,
    /// true = 只从**源码标记** `// ORACLE:<kind>` 推出来的（panic 消息里没有 ORACLE 前缀）。
    ///
    /// 它只证明"这个 harness 声明过某类 oracle"，**不证明哪条断言失败**：
    /// 不能据此给 `oracle` 字段盖章（那会把一条 unknown 升格成"结构化 oracle 证据"）。
    pub marker_only: bool,
}

/// oracle 种类的稳定名字（与标记/消息里的一致）。
pub fn kind_name(kind: OracleKind) -> &'static str {
    match kind {
        OracleKind::None => "None",
        OracleKind::RoundTrip => "RoundTrip",
        OracleKind::Idempotent => "Idempotent",
        OracleKind::LeakCount => "LeakCount",
        OracleKind::Invariant => "Invariant",
    }
}

/// 从名字解析 oracle 种类（大小写不敏感；未知返回 None）。
pub fn kind_from_name(name: &str) -> Option<OracleKind> {
    let needle = name.trim();
    [
        OracleKind::RoundTrip,
        OracleKind::Idempotent,
        OracleKind::LeakCount,
        OracleKind::Invariant,
        OracleKind::None,
    ]
    .into_iter()
    .find(|kind| kind_name(*kind).eq_ignore_ascii_case(needle))
}

/// 源码标记行；`OracleKind::None` 不生成标记。
pub fn marker(kind: OracleKind) -> Option<String> {
    match kind {
        OracleKind::None => None,
        other => Some(format!("{MARKER_PREFIX}{}", kind_name(other))),
    }
}

/// canonical 断言消息；`OracleKind::None` 返回空串。
pub fn canonical_message(kind: OracleKind) -> &'static str {
    match kind {
        OracleKind::None => "",
        OracleKind::RoundTrip => MESSAGE_ROUND_TRIP,
        OracleKind::Idempotent => MESSAGE_IDEMPOTENT,
        OracleKind::LeakCount => MESSAGE_LEAK_COUNT,
        OracleKind::Invariant => MESSAGE_INVARIANT,
    }
}

/// 从 harness 源码里收集 `// ORACLE:<kind>` 标记（去重、保序）。
///
/// 只认行内**注释标记**；`None` 被忽略，未知 kind 被忽略。
pub fn markers_in_source(source: &str) -> Vec<OracleKind> {
    let mut out = Vec::new();
    for line in source.lines() {
        let trimmed = line.trim_start();
        let Some(rest) = trimmed.strip_prefix(MARKER_PREFIX) else {
            continue;
        };
        let token: String = rest
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
            .collect();
        let Some(kind) = kind_from_name(&token) else {
            continue;
        };
        if matches!(kind, OracleKind::None) {
            continue;
        }
        if !out.contains(&kind) {
            out.push(kind);
        }
    }
    out
}

/// 从一段日志里解析所有 oracle 断言失败。
///
/// 识别形态：`ORACLE:<Kind>: <message>`，可带 `panicked at <file:line:col>:` 前缀。
/// 只有标记（`// ORACLE:Kind`）而没有消息的行不算失败——那是源码标记，
/// 由 [`markers_in_source`] 负责。
pub fn parse_oracle_failures(log: &str) -> Vec<OracleFailure> {
    let mut out: Vec<OracleFailure> = Vec::new();
    // Rust panic 的位置在 `panicked at ...:` 那一行，消息在下一行；
    // 因此解析 ORACLE 消息时要沿用最近一次看到的位置。
    let mut last_location: Option<String> = None;
    for line in log.lines() {
        if let Some(location) = extract_location(line) {
            last_location = Some(location);
        }
        let mut cursor = 0usize;
        while let Some(rel) = line.get(cursor..).and_then(|rest| rest.find(MESSAGE_PREFIX)) {
            let start = cursor.saturating_add(rel);
            let Some(payload) = line.get(start.saturating_add(MESSAGE_PREFIX.len())..) else {
                break;
            };
            let name: String = payload
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                .collect();
            let name_len = name.len();
            if name.is_empty() {
                cursor = start.saturating_add(MESSAGE_PREFIX.len());
                continue;
            }
            let Some(after_name) = payload.get(name_len..) else {
                break;
            };
            // 必须是 `ORACLE:<Kind>: <message>`；没有冒号的是源码标记，跳过。
            let Some(after_colon) = after_name.strip_prefix(':') else {
                cursor = start.saturating_add(MESSAGE_PREFIX.len() + name_len);
                continue;
            };
            let Some(kind) = kind_from_name(&name) else {
                cursor = start.saturating_add(MESSAGE_PREFIX.len() + name_len);
                continue;
            };
            let message = clean_message(after_colon);
            let message = if message.is_empty() {
                canonical_message(kind).to_string()
            } else {
                message
            };
            let failure = OracleFailure {
                kind,
                message,
                location: extract_location(line).or_else(|| last_location.clone()),
                marker_only: false,
            };
            if !out.contains(&failure) {
                out.push(failure);
            }
            cursor = start.saturating_add(MESSAGE_PREFIX.len() + name_len);
        }
    }
    out
}

/// 日志里是否存在 oracle 断言失败。
pub fn is_oracle_failure(log: &str) -> bool {
    !parse_oracle_failures(log).is_empty()
}

/// 断言消息去掉首尾空白与常见包裹符号（引号/反引号）。
fn clean_message(raw: &str) -> String {
    raw.trim()
        .trim_matches('"')
        .trim_matches('`')
        .trim()
        .to_string()
}

/// 从一行日志里抽 `panicked at` 的位置；没有就返回 None。
fn extract_location(line: &str) -> Option<String> {
    const NEEDLE: &str = "panicked at ";
    let idx = line.find(NEEDLE)?;
    let rest = line.get(idx.saturating_add(NEEDLE.len())..)?;
    let token = rest.split_whitespace().next()?;
    let token = token.trim_end_matches(',').trim_end_matches(':');
    if token.is_empty() {
        None
    } else {
        Some(token.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_message_roundtrips_through_parser() {
        let log = format!(
            "thread 'x' panicked at src/lib.rs:12:5:\n{}",
            canonical_message(OracleKind::Invariant)
        );
        let failures = parse_oracle_failures(&log);
        assert_eq!(failures.len(), 1, "{failures:?}");
        assert_eq!(failures[0].kind, OracleKind::Invariant);
        assert_eq!(failures[0].location.as_deref(), Some("src/lib.rs:12:5"));
        assert!(failures[0].message.contains("len <= capacity"));
        assert!(is_oracle_failure(&log));
    }

    #[test]
    fn parses_all_kinds_and_marker_excludes_none() {
        for kind in [
            OracleKind::RoundTrip,
            OracleKind::Idempotent,
            OracleKind::LeakCount,
            OracleKind::Invariant,
        ] {
            let log = canonical_message(kind);
            let failures = parse_oracle_failures(log);
            assert_eq!(failures.len(), 1, "{kind:?}");
            assert_eq!(failures[0].kind, kind);
            let marker = marker(kind).unwrap_or_default();
            assert!(marker.starts_with(MARKER_PREFIX));
            assert!(marker.ends_with(kind_name(kind)));
        }
        assert!(marker(OracleKind::None).is_none());
        assert!(canonical_message(OracleKind::None).is_empty());
    }

    #[test]
    fn plain_panic_is_not_an_oracle_failure() {
        let log = "thread 'x' panicked at src/lib.rs:1:1: index out of bounds";
        assert!(parse_oracle_failures(log).is_empty());
        assert!(!is_oracle_failure(log));
    }

    #[test]
    fn marker_line_alone_is_not_a_failure_but_is_detected_in_source() {
        let source = "fn f() {}\n// ORACLE:RoundTrip\n";
        assert!(parse_oracle_failures(source).is_empty());
        assert_eq!(markers_in_source(source), vec![OracleKind::RoundTrip]);
        // 重复标记去重
        let dup = "// ORACLE:RoundTrip\n// ORACLE:RoundTrip\n// ORACLE:LeakCount\n";
        assert_eq!(
            markers_in_source(dup),
            vec![OracleKind::RoundTrip, OracleKind::LeakCount]
        );
    }

    #[test]
    fn unknown_kind_and_lowercase_prefix_are_ignored() {
        assert!(parse_oracle_failures("ORACLE:Bogus: nope").is_empty());
        assert!(parse_oracle_failures("oracle:Invariant: 小写不算").is_empty());
        assert!(markers_in_source("// ORACLE:Bogus").is_empty());
    }

    #[test]
    fn message_without_text_falls_back_to_canonical() {
        let failures = parse_oracle_failures("ORACLE:Invariant:");
        assert_eq!(failures.len(), 1);
        assert_eq!(failures[0].message, canonical_message(OracleKind::Invariant));
    }

    #[test]
    fn kind_names_parse_case_insensitively() {
        assert_eq!(kind_from_name("invariant"), Some(OracleKind::Invariant));
        assert_eq!(kind_from_name("LEAKCOUNT"), Some(OracleKind::LeakCount));
        assert_eq!(kind_from_name("nope"), None);
    }
}
