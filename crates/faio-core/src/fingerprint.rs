//! 崩溃指纹：把"同一次崩溃的不同输入"收敛成一条证据。
//!
//! 为什么需要：一轮 campaign 里同一个断言可能被 618 个不同输入撞到。那 618 个是
//! **输入数**，不是证据数。按文件数记账的后果（2026-11-28 实测）：
//! - 报告写出"619 个崩溃"（618 个 `crash-*` 输入 + 1 个账本 JSON）；
//! - artifact 上限按文件数触发，停链原因写成 `artifact_cap`，看起来像"崩溃太多"，
//!   实际是同一个模型错误被反复撞到。
//!
//! 指纹 =（崩溃站点, 断言/报告类别）：站点回答"崩在哪"，类别回答"怎么崩的"。
//! 同一行的不同断言、不同 ASan 类型必须分开；同一个断言的数值差异必须合并
//! （`left: Some(47)` / `Some(160)` 是同一条指纹）。

use std::collections::BTreeMap;

/// 一条崩溃指纹。
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct CrashFingerprint {
    /// 崩溃站点 `file:line`（列号丢弃：同一行的不同列是同一个位置）。
    pub site: String,
    /// 断言/报告类别（稳定字符串，不含具体数值）。
    pub category: String,
}

impl CrashFingerprint {
    pub fn key(&self) -> String {
        format!("{}@{}", self.category, self.site)
    }

    fn new(category: &str, site: String) -> Self {
        Self {
            site,
            category: category.to_string(),
        }
    }
}

/// 这条帧/路径是不是运行时（不是被测代码）：libFuzzer、libc、sanitizer 自身。
fn is_runtime_path(site: &str) -> bool {
    const RUNTIME: [&str; 10] = [
        "libfuzzer",
        "libc.so",
        "libstdc++",
        "libc++",
        "assert/./assert",
        "stdlib/./stdlib",
        "nptl/./nptl",
        "sanitizer_common",
        "<unknown>",
        "::",
    ];
    let low = site.to_lowercase();
    RUNTIME.iter().any(|p| low.contains(p))
}

/// `file:line:col` → `file:line`；`file:line` 原样返回（**不能**把行号当列号丢掉）。
pub fn normalize_site(loc: &str) -> String {
    let loc = loc.trim_end_matches(':');
    let parts: Vec<&str> = loc.rsplitn(3, ':').collect();
    if parts.len() == 3 {
        let last = parts[0];
        let mid = parts[1];
        if !mid.is_empty()
            && mid.chars().all(|c| c.is_ascii_digit())
            && !last.is_empty()
            && last.chars().all(|c| c.is_ascii_digit())
        {
            // 去掉最后一段（列号）：`file:line:col` → `file:line`
            let cut = loc.len() - last.len() - 1;
            return loc[..cut].to_string();
        }
    }
    loc.to_string()
}

/// 从 `#N ... in fn file:line:col` 帧行里抽站点。
///
/// `fuzzlog::first_site` 只认 `#0`/`ERROR:`/`runtime error:` 行，ASan 报告里真正的
/// 库帧常是 `#1`/`#2`，所以这里单独抽一次。
fn site_in_frame(line: &str) -> Option<String> {
    let trimmed = line.trim_start();
    if !trimmed.starts_with('#') {
        return None;
    }
    for tok in trimmed.split_whitespace() {
        let t = tok.trim_end_matches(|c: char| c == ':' || c == ',' || c == ')');
        let parts: Vec<&str> = t.split(':').collect();
        if parts.len() < 2 {
            continue;
        }
        for i in 1..parts.len() {
            let d = parts[i];
            if d.is_empty() || !d.chars().all(|c| c.is_ascii_digit()) {
                continue;
            }
            let path = parts[..i].join(":");
            if path.contains('/') || path.contains('.') {
                return Some(normalize_site(&format!("{path}:{d}")));
            }
            break;
        }
    }
    None
}

/// 从一行里抽站点（`panicked at` / `#N ... in fn file:line:col` / UBSan 的 `file:line:col:`）。
pub fn site_of_line(line: &str) -> Option<String> {
    crate::fuzzlog::location_from_top(Some(line))
        .or_else(|| crate::fuzzlog::first_site(line))
        .map(|loc| normalize_site(&loc))
}

/// 断言/报告类别。**只认稳定语义，数值一律丢弃。**
pub fn category_of(message: &str) -> &'static str {
    let m = message.to_lowercase();

    // oracle 断言：类别就是 oracle 的种类（值比较的语义在这里）。
    if let Some(idx) = message.find("ORACLE:") {
        let rest = &message[idx + "ORACLE:".len()..];
        let kind: String = rest
            .chars()
            .take_while(|c| *c != ':' && !c.is_whitespace())
            .collect();
        return match kind.as_str() {
            "RoundTrip" => "oracle-roundtrip",
            "Idempotent" => "oracle-idempotent",
            "LeakCount" => "oracle-leakcount",
            "Invariant" => "oracle-invariant",
            _ => "oracle",
        };
    }

    // sanitizer 报告：类别是错误类型，不是具体地址。
    if m.contains("addresssanitizer") || m.contains("leaksanitizer") {
        for line in message.lines() {
            let Some(rest) = line.split("Sanitizer:").nth(1) else {
                continue;
            };
            let ty: String = rest
                .trim()
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '-')
                .collect();
            return match ty.as_str() {
                "heap-buffer-overflow" => "asan-heap-overflow",
                "stack-buffer-overflow" => "asan-stack-overflow",
                "heap-use-after-free" | "use-after-free" => "asan-use-after-free",
                "double-free" => "asan-double-free",
                "stack-use-after-return" => "asan-use-after-return",
                _ => "asan-other",
            };
        }
        return "asan-other";
    }
    if m.contains("runtime error:") {
        return "ubsan";
    }

    // Rust panic 的稳定分类。
    if m.contains("assertion `left == right` failed")
        || m.contains("assertion `left != right` failed")
    {
        return "assert-eq";
    }
    if m.contains("assertion failed") {
        return "assert";
    }
    if m.contains("index out of bounds") {
        return "index-oob";
    }
    if m.contains("range end index") || m.contains("range start index") || m.contains("slice index")
    {
        return "slice-range";
    }
    if m.contains("capacity") {
        return "capacity";
    }
    if m.contains("attempt to add with overflow")
        || m.contains("attempt to subtract with overflow")
        || m.contains("attempt to multiply with overflow")
        || m.contains("attempt to negate with overflow")
        || m.contains("attempt to shift")
    {
        return "arith-overflow";
    }
    if m.contains("not a char boundary") || m.contains("utf-8") || m.contains("utf8") {
        return "utf8-boundary";
    }
    if m.contains("called `option::unwrap()` on a `none`") {
        return "unwrap-none";
    }
    if m.contains("called `result::unwrap()` on an `err`") {
        return "unwrap-err";
    }
    if m.contains("out of memory") || m.contains("out-of-memory") {
        return "oom";
    }
    if m.contains("timeout") || m.contains("slow-unit") {
        return "timeout";
    }
    "panic"
}

/// 一段日志里出现的全部指纹，按指纹键排序：`[(指纹, 次数)]`。
///
/// 这是**片日志口径**：libFuzzer 崩一次打一段报告，日志里有几条就记几条；
/// 同一个崩溃的多次出现折叠成一条（次数累加）。
///
/// 注意这是**下界**：日志可能没把每次崩溃都打全（实测 618 个输入只留下 17 条
/// panic 行），所以它只能用来"减少"证据数，不能用来"增加"。
pub fn fingerprints_in(text: &str) -> Vec<(CrashFingerprint, u64)> {
    let lines: Vec<&str> = text.lines().collect();
    let mut counts: BTreeMap<CrashFingerprint, u64> = BTreeMap::new();
    let mut i = 0usize;
    while i < lines.len() {
        let line = lines[i];
        let mut site: Option<String> = None;
        let mut category: Option<&'static str> = None;

        if line.contains("panicked at ") {
            site = site_of_line(line);
            // 类别在紧随其后的消息行上（panic 头行只有位置）。
            let mut cat = category_of(line);
            if cat == "panic" {
                for next in lines.iter().skip(i + 1).take(4) {
                    if next.contains("panicked at ") || next.trim_start().starts_with("thread ") {
                        break;
                    }
                    let c = category_of(next);
                    if c != "panic" {
                        cat = c;
                        break;
                    }
                }
            }
            category = Some(cat);
        } else if line.contains("runtime error:") {
            site = site_of_line(line);
            category = Some("ubsan");
        } else if line.contains("ERROR: AddressSanitizer") || line.contains("ERROR: LeakSanitizer")
        {
            category = Some(category_of(line));
            for next in lines.iter().skip(i + 1).take(16) {
                if next.contains("ERROR:") {
                    break;
                }
                let Some(s) = site_of_line(next).or_else(|| site_in_frame(next)) else {
                    continue;
                };
                if is_runtime_path(&s) {
                    continue;
                }
                site = Some(s);
                break;
            }
        }

        if let (Some(site), Some(category)) = (site, category) {
            if !is_runtime_path(&site) {
                *counts
                    .entry(CrashFingerprint::new(category, site))
                    .or_insert(0) += 1;
            }
        }
        i += 1;
    }
    counts.into_iter().collect()
}

/// `指纹键 → 次数`（落盘/对账用）。
pub fn in_text(text: &str) -> BTreeMap<String, u64> {
    fingerprints_in(text)
        .into_iter()
        .map(|(fp, n)| (fp.key(), n))
        .collect()
}

/// 单条指纹（第一个可解析的报告）。
pub fn of_text(text: &str) -> Option<CrashFingerprint> {
    fingerprints_in(text).into_iter().next().map(|(fp, _)| fp)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 2026-11-28 arrayvec 实录：618 个输入、同一处断言。
    #[test]
    fn repeated_panics_at_one_site_collapse_to_one_fingerprint() {
        let log = "\
thread '<unnamed>' panicked at fuzz_targets/harness_0004.rs:150:17:
assertion `left == right` failed: ORACLE:Invariant: len <= capacity
  left: Some(47)
 right: Some(160)
note: run with `RUST_BACKTRACE=1` environment variable to display a backtrace
thread '<unnamed>' panicked at fuzz_targets/harness_0004.rs:150:17:
assertion `left == right` failed: ORACLE:Invariant: len <= capacity
  left: Some(12)
 right: Some(160)
thread '<unnamed>' panicked at fuzz_targets/harness_0004.rs:208:9:
index out of bounds: the len is 0 but the index is 3
";
        let fps = in_text(log);
        assert_eq!(fps.len(), 2, "同断言不同数值必须合并成一条：{fps:?}");
        assert_eq!(
            fps.get("oracle-invariant@fuzz_targets/harness_0004.rs:150"),
            Some(&2)
        );
        assert_eq!(
            fps.get("index-oob@fuzz_targets/harness_0004.rs:208"),
            Some(&1)
        );
    }

    /// 同一行、不同断言类别 → 必须是两条指纹（否则会把两种缺陷合成一条）。
    #[test]
    fn same_site_different_category_is_a_different_fingerprint() {
        let a = CrashFingerprint::new("assert-eq", "src/x.rs:10".to_string());
        let b = CrashFingerprint::new("capacity", "src/x.rs:10".to_string());
        assert_ne!(a.key(), b.key());
    }

    #[test]
    fn asan_category_and_library_frame_are_extracted() {
        let log = "\
==1234==ERROR: AddressSanitizer: heap-use-after-free on address 0x602000000010
READ of size 4 at 0x602000000010 thread T0
    #0 0x5555 in __interceptor_memcpy /lib/x86_64-linux-gnu/libc.so.6
    #1 0x5555 in arrayvec::pop_at /x/src/arrayvec.rs:443:9
";
        let fps = in_text(log);
        assert_eq!(fps.len(), 1, "{fps:?}");
        let (key, n) = fps.iter().next().expect("one");
        assert_eq!(*n, 1);
        assert_eq!(key, "asan-use-after-free@/x/src/arrayvec.rs:443");
    }

    #[test]
    fn column_is_dropped_but_line_is_kept() {
        assert_eq!(
            normalize_site("/x/src/a.rs:12:34"),
            "/x/src/a.rs:12".to_string()
        );
        assert_eq!(normalize_site("no-digits"), "no-digits".to_string());
    }

    #[test]
    fn empty_log_has_no_fingerprint() {
        assert!(in_text("").is_empty());
        assert!(in_text("INFO: Seed: 1\n#2 INITED cov: 73\n").is_empty());
        assert!(of_text("").is_none());
    }
}
