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
//!
//! **两个口径，别混用**：
//! - [`of_replay`]：一次重放的 stderr → 1 条指纹。**报告口径**（`crash_fingerprints.json`）
//!   只认这个：重放是实测，不是"日志里看见没有"。
//! - [`in_text`]/[`fingerprints_in`]：从一整段片日志里抽指纹，用于提示与趋势。
//!   它是**下界**（日志可能没把每次崩溃打全），不得单独用来判"没有新证据"。
//!
//! 已知限制（P1 待办）：站点可能是 harness 行号（`fuzz_targets/harness_0004.rs:150`），
//! 而 harness 每轮重写、行号会变 → 跨轮去重需要库侧锚点（`api@file:line`）。

use std::collections::BTreeMap;

/// 一条崩溃指纹。
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct CrashFingerprint {
    /// 崩溃站点 `file:line`（列号丢弃：同一行的不同列是同一个位置）。
    pub site: String,
    /// 断言/报告类别。通用 panic 类别会再拼上"消息模板"（数值已抹掉），
    /// 以便区分同一行的两个不同断言。
    pub category: String,
}

impl CrashFingerprint {
    pub fn key(&self) -> String {
        format!("{}@{}", self.category, self.site)
    }

    fn new(category: String, site: String) -> Self {
        Self { site, category }
    }
}

/// 这条帧/路径是不是运行时（不是被测代码）：libFuzzer、libc、sanitizer 自身。
///
/// **只用于 ASan 帧筛选**：panic 站点里出现 `::` 是正常 Rust 路径，不能按它丢指纹。
fn is_runtime_path(site: &str) -> bool {
    // **没有源码位置的 ASan 内联帧**：站点用 `fn:<函数名>` 表示。这类站点要按函数名判
    // 运行时（`__asan_*`/`memcpy`/`std::`），但不能按 `::` 一刀切——`iguana::from_pb`
    // 这种目标函数名里本来就有 `::`。
    if let Some(rest) = site.strip_prefix("fn:") {
        let low = rest.to_lowercase();
        return low.starts_with("__asan")
            || low.contains("__interceptor")
            || low.contains("sanitizer")
            || low.contains("memcpy")
            || low.contains("memmove")
            || low.contains("memset")
            || low.contains("strlen")
            || low.starts_with("std::")
            || low.contains("::__gnu_cxx::");
    }
    const RUNTIME: [&str; 15] = [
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
        // **libc/libstdc++ 的内联包装帧**（2026-11-30 yalantinglibs 实测）：
        // `memcpy /usr/include/.../string_fortified.h:29` 被当成站点，把一个 iguana
        // 的越界写拆成了 `string_fortified` / `memmove-…S:373` / `…S:375` 三个站点。
        "/usr/include/",
        "/usr/lib/",
        "/lib/x86_64-linux-gnu/",
        "string_fortified",
        "interceptor",
    ];
    let low = site.to_lowercase();
    // 汇编帧（`memmove-vec-unaligned-erms.S:373`）也算运行时。
    RUNTIME.iter().any(|p| low.contains(p)) || low.contains(".s:")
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
        .or_else(|| site_in_frame(line))
        .map(|loc| normalize_site(&loc))
        .or_else(|| site_from_frame_name(line))
}

/// 剥掉模板实参：`from_pb<Mixed>` → `from_pb`（`operator<` 保留）。
fn strip_template(s: &str) -> &str {
    match s.find('<') {
        Some(i) if !s[..i].trim_end().ends_with("operator") => s[..i].trim_end(),
        _ => s,
    }
}

/// 内联帧没有源码位置时的兜底站点：`fn:<函数名>`。
///
/// 2026-11-30 yalantinglibs 实测：`#2 0x… in void iguana::detail::from_pb_impl<…>(…)`
/// 这一帧没有 `file:line`（模板内联），旧逻辑会掉到下一个有路径的帧（`memcpy` 的
/// libc 包装）→ 同一个库 bug 被拆成多个站点。用**库侧函数名**当站点，既稳定又能
/// 区分不同函数。
fn site_from_frame_name(line: &str) -> Option<String> {
    let t = line.trim_start();
    if !t.starts_with('#') {
        return None;
    }
    let idx = t.find(" in ")?;
    let rest = &t[idx + 4..];
    // 去掉绝对路径与参数表
    let head = rest.split(" /").next().unwrap_or(rest);
    let head = head.split('(').next().unwrap_or(head);
    let head = strip_template(head).trim();
    // 去掉返回类型：从第一个带 `::` 的 token 开始
    let name = head
        .split_whitespace()
        .find(|w| w.contains("::"))
        .unwrap_or(head);
    // **只接受带命名空间的函数名**：裸名 `parse` 会把不同模块的同名函数塌成一个
    // 站点（少算），也可能被 harness 的同名 helper 冒名（多算）。拿不到 `::` 就返回
    // None，让调用方继续找下一个帧或落到 `<unknown-site>`（2026-11-30 AppSec R-3）。
    if name.is_empty() || name.starts_with("0x") || !name.contains("::") {
        return None;
    }
    Some(normalize_site(&format!("fn:{name}")))
}

/// 断言/报告**类别**（粗分类，稳定字符串，不含具体数值）。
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
                "global-buffer-overflow" => "asan-global-overflow",
                "container-overflow" => "asan-container-overflow",
                "dynamic-stack-buffer-overflow" => "asan-stack-overflow",
                "heap-use-after-free" | "use-after-free" => "asan-use-after-free",
                "stack-use-after-return" => "asan-use-after-return",
                "stack-use-after-scope" => "asan-use-after-scope",
                "double-free" | "attempting double-free" => "asan-double-free",
                "invalid-free" | "attempting free on address" | "bad-free" => "asan-invalid-free",
                "stack-overflow" => "asan-stack-overflow-crash",
                "SEGV" | "unknown-crash" | "DEADLYSIGNAL" => "asan-segv",
                "negative-size-param" => "asan-negative-size",
                "memcpy-param-overlap" => "asan-overlap",
                "initialization-order-fiasco" => "asan-init-order",
                "odr-violation" => "asan-odr",
                "alloc-dealloc-mismatch" => "asan-alloc-mismatch",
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

/// 消息模板：抹掉数字、折叠空白、截断。用于区分同一行的两个不同断言。
fn template_of(message: &str) -> String {
    let head = message.lines().find(|l| !l.trim().is_empty()).unwrap_or("");
    let mut out = String::new();
    let mut last_digit = false;
    for c in head.trim().chars() {
        if c.is_ascii_digit() {
            if !last_digit {
                out.push('#');
                last_digit = true;
            }
            continue;
        }
        last_digit = false;
        out.push(if c.is_whitespace() { ' ' } else { c });
    }
    let mut s = out.split_whitespace().collect::<Vec<_>>().join(" ");
    if s.chars().count() > 64 {
        s = s.chars().take(64).collect();
    }
    s
}

/// 类别键：通用 panic 类别拼上消息模板（`assert` 一行两条断言要能分开），
/// 其余类别本身已经足够具体（ASan 类型 / oracle 种类 / 越界类别）。
fn category_key(kind: &'static str, message: &str) -> String {
    let generic = matches!(kind, "assert" | "assert-eq" | "panic");
    if !generic {
        return kind.to_string();
    }
    let t = template_of(message);
    if t.is_empty() {
        kind.to_string()
    } else {
        format!("{kind}/{t}")
    }
}

/// 一段日志里出现的全部指纹，按指纹键排序：`[(指纹, 次数)]`。
///
/// **提示口径**：libFuzzer 崩一次打一段报告，日志里有几条就记几条；同一个崩溃的多次
/// 出现折叠成一条（次数累加）。这是**下界**（实测 618 个输入只留下 9 条 panic 行），
/// 只能用来提示趋势，不能用来判"没有新证据"——那要用 [`of_replay`]。
/// 扫描体：每发现一条**报告**就按日志出现顺序回调一次。
fn scan_reports(text: &str, mut sink: impl FnMut(CrashFingerprint)) {
    let lines: Vec<&str> = text.lines().collect();
    let mut i = 0usize;
    while i < lines.len() {
        let line = lines[i];
        let mut site: Option<String> = None;
        let mut category: Option<String> = None;

        if line.contains("panicked at ") {
            site = site_of_line(line);
            // 消息在紧随其后的行上（panic 头行只有位置）。
            let mut msg = String::new();
            for next in lines.iter().skip(i + 1).take(4) {
                if next.contains("panicked at ") || next.trim_start().starts_with("thread ") {
                    break;
                }
                if msg.is_empty() && !next.trim().is_empty() {
                    msg = next.trim().to_string();
                }
            }
            let mut kind = if msg.is_empty() {
                category_of(line)
            } else {
                category_of(&msg)
            };
            if kind == "panic" && !msg.is_empty() {
                kind = category_of(line);
            }
            category = Some(category_key(kind, &msg));
        } else if line.contains("runtime error:") {
            site = site_of_line(line);
            category = Some("ubsan".to_string());
        } else if line.contains("ERROR: AddressSanitizer") || line.contains("ERROR: LeakSanitizer")
        {
            category = Some(category_of(line).to_string());
            for next in lines.iter().skip(i + 1).take(16) {
                if next.contains("ERROR:") {
                    break;
                }
                let Some(s) = site_of_line(next) else {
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
            if !site.is_empty() {
                sink(CrashFingerprint::new(category, site));
            }
        }
        i += 1;
    }
}

/// 一段日志里出现的全部指纹，按指纹键排序：`[(指纹, 次数)]`。
///
/// **提示口径**：libFuzzer 崩一次打一段报告，日志里有几条就记几条；同一个崩溃的多次
/// 出现折叠成一条（次数累加）。这是**下界**（实测 618 个输入只留下 9 条 panic 行），
/// 只能用来提示趋势，不能用来判"没有新证据"——那要用 [`of_replay`]。
pub fn fingerprints_in(text: &str) -> Vec<(CrashFingerprint, u64)> {
    let mut counts: BTreeMap<CrashFingerprint, u64> = BTreeMap::new();
    scan_reports(text, |fp| {
        *counts.entry(fp).or_insert(0) += 1;
    });
    counts.into_iter().collect()
}

/// `指纹键 → 次数`（日志提示口径）。
pub fn in_text(text: &str) -> BTreeMap<String, u64> {
    fingerprints_in(text)
        .into_iter()
        .map(|(fp, n)| (fp.key(), n))
        .collect()
}

/// **一次重放**的 stderr → 1 条指纹。报告口径只用这个。
///
/// 必须按**日志出现顺序**取，不能取 `BTreeMap` 首项：键是 `类别@站点` 的字典序，
/// UBSan 的绝对路径会排在 `fuzz_targets/...` 之前，于是整个 run 塌成一条 ubsan 指纹。
///
/// 优先 panic / ASan 段：UBSan recover 模式下崩溃之前会先打一串 `runtime error:`。
pub fn of_replay(text: &str) -> Option<CrashFingerprint> {
    let mut first: Option<CrashFingerprint> = None;
    let mut panic_like: Option<CrashFingerprint> = None;
    scan_reports(text, |fp| {
        if first.is_none() {
            first = Some(fp.clone());
        }
        if panic_like.is_none() && fp.category != "ubsan" {
            panic_like = Some(fp);
        }
    });
    panic_like.or(first)
}

/// 单条指纹（第一个可解析的报告），旧名保留。
pub fn of_text(text: &str) -> Option<CrashFingerprint> {
    of_replay(text)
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

    /// 同一行、不同断言消息 → 必须是两条指纹（否则两种缺陷被合成一条）。
    #[test]
    fn same_line_different_assert_message_is_a_different_fingerprint() {
        let mk = |msg: &str| {
            let log = format!("thread 'x' panicked at src/x.rs:10:5:\n  {msg}\n");
            of_replay(&log).map(|f| f.key()).unwrap_or_default()
        };
        let a = mk("assertion failed: a.len() == 2");
        let b = mk("assertion failed: b.len() == 3");
        assert_ne!(a, b, "不同断言消息不能被合并");
        // 同一断言、不同数值 → 同一条
        assert_eq!(
            mk("assertion failed: a.len() == 2"),
            mk("assertion failed: a.len() == 5")
        );
    }

    #[test]
    fn asan_inline_frames_without_path_use_the_library_function_name() {
        // 2026-11-30 yalantinglibs 实测形态：`__asan_memcpy` → libc 的 memcpy 包装帧
        // → 内联的库函数（没有 file:line）。站点必须落到库函数上，而不是 memcpy 的
        // 包装头文件（否则同一 bug 会被拆成 string_fortified / memmove 多个站点）。
        let log = "==1==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x602000000059\n\
WRITE of size 39 at 0x602000000059 thread T0\n\
    #0 0x5e1 in __asan_memcpy (/b/harness_0004+0x103179)\n\
    #1 0x5e2 in memcpy /usr/include/x86_64-linux-gnu/bits/string_fortified.h:29:10\n\
    #2 0x5e3 in void iguana::detail::from_pb_impl<std::vector<iguana::fixed32_t> >(std::vector<iguana::fixed32_t>&, std::string_view)\n\
    #3 0x5e4 in try_pb<Mixed>(std::string_view) /b/build/harness_0004.cpp:106:5\n";
        let fps = in_text(log);
        assert_eq!(fps.len(), 1, "{fps:?}");
        let key = fps.iter().next().map(|(k, _)| k.clone()).unwrap_or_default();
        assert!(
            key.ends_with("@fn:iguana::detail::from_pb_impl"),
            "站点必须落到库函数名：{key}"
        );
    }

    #[test]
    fn asan_assembly_and_libc_frames_are_skipped() {
        let log = "==1==ERROR: AddressSanitizer: SEGV on unknown address 0x000000000000\n\
    #0 0x1 in memmove /lib/x86_64-linux-gnu/libc.so.6\n\
    #1 0x2 in memmove-vec-unaligned-erms.S:373\n\
    #2 0x3 in iguana::from_pb<Mixed> /src/include/ylt/iguana/pb_reader.hpp:244\n";
        let key = of_replay(log).map(|f| f.key()).unwrap_or_default();
        assert!(key.ends_with("@/src/include/ylt/iguana/pb_reader.hpp:244"), "{key}");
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

    /// 不同 ASan 类型不能合并（OOB 写 ≠ 空指针解引用）。
    #[test]
    fn asan_kinds_are_not_merged() {
        let segv = "==1==ERROR: AddressSanitizer: SEGV on unknown address 0x000000000008\n    #0 0x1 in foo /x/src/lib.rs:12:5\n";
        let oob = "==1==ERROR: AddressSanitizer: global-buffer-overflow on address 0x1\n    #0 0x1 in foo /x/src/lib.rs:12:5\n";
        let a = of_replay(segv).map(|f| f.key()).unwrap_or_default();
        let b = of_replay(oob).map(|f| f.key()).unwrap_or_default();
        assert!(a.contains("asan-segv"), "{a}");
        assert!(b.contains("asan-global-overflow"), "{b}");
        assert_ne!(a, b);
    }

    /// UBSan recover：崩溃前先打一串 `runtime error:`，指纹必须取 panic 段。
    #[test]
    fn replay_prefers_panic_over_ubsan_recover_lines() {
        let log = MakeLog::text();
        let fp = of_replay(&log).expect("fingerprint");
        assert!(
            fp.key().contains("fuzz_targets/harness_0004.rs:150"),
            "{}",
            fp.key()
        );
        assert_eq!(fp.category, "oracle-invariant");
    }

    struct MakeLog;
    impl MakeLog {
        fn text() -> String {
            String::from(
                "x.rs:12:5: runtime error: load of value 70, which is not a valid value\n\
                 x.rs:12:5: runtime error: load of value 71, which is not a valid value\n\
                 thread '<unnamed>' panicked at fuzz_targets/harness_0004.rs:150:17:\n\
                 assertion `left == right` failed: ORACLE:Invariant: len <= capacity\n",
            )
        }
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
        assert!(of_replay("").is_none());
        assert!(of_text("").is_none());
    }
}
