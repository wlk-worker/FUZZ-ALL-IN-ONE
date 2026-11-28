//! libFuzzer 日志的**单一解析实现**（M9）。
//!
//! 之前有三份互相漂移的解析器：`faio-exec/campaign_set.rs`、`faio-agents/tool_rust.rs`、
//! `faio-agents/triage.rs`。同一条日志在不同路径上会得到不同的 `execs` / `cov` / panic 位置，
//! 归因与验收就不可复核。所有解析只在这里实现一次；调用方只做薄包装。
//!
//! 纪律：解析不到就是 `None`，**不猜、不补 0**。

/// libFuzzer 最终汇总。缺任一字段都表示"没测到"。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FinalStats {
    pub execs: Option<u64>,
    pub coverage: Option<u64>,
    pub features: Option<u64>,
    pub elapsed_s: Option<u64>,
}

impl FinalStats {
    /// 是否拿到"完整汇总"（execs + cov）。缺任一都算没测到。
    pub fn present(&self) -> bool {
        self.execs.is_some() && self.coverage.is_some()
    }
}

/// 一行里 `key` 之后的第一个十进制数（允许空白）。
pub fn number_after(line: &str, key: &str) -> Option<u64> {
    let idx = line.find(key)? + key.len();
    let digits: String = line[idx..]
        .chars()
        .skip_while(|c| c.is_whitespace())
        .take_while(|c| c.is_ascii_digit())
        .collect();
    digits.parse::<u64>().ok()
}

/// `key` 之前紧邻的十进制数（例如 `Done 42000 runs in ...` 的 42000）。
pub fn digits_before(text: &str, idx: usize) -> Option<u64> {
    let head = &text[..idx];
    let digits: String = head
        .chars()
        .rev()
        .take_while(|c| c.is_ascii_digit())
        .collect::<String>()
        .chars()
        .rev()
        .collect();
    digits.parse::<u64>().ok()
}

/// 从整段日志里取执行数：`Done N runs in ...` 与
/// `stat::number_of_executed_units:` 都认，取最大值。
pub fn parse_execs(text: &str) -> Option<u64> {
    let mut best = None;
    for line in text.lines() {
        if let Some(idx) = line.find(" runs in ") {
            if let Some(v) = digits_before(line, idx) {
                best = Some(v);
            }
        }
        if let Some(rest) = line.strip_prefix("stat::number_of_executed_units:") {
            if let Ok(v) = rest.trim().parse::<u64>() {
                best = Some(best.map_or(v, |b: u64| b.max(v)));
            }
        }
    }
    if best.is_none() {
        // `-fork=N` 模式没有最终汇总行，只有 `#<execs>: cov: ...` 进度行。
        // 不认它，global_layer.json 就会把 2100 万次执行记成 0（专家 R6 实测）。
        for line in text.lines() {
            if let Some(rest) = line.strip_prefix('#') {
                let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
                if let Ok(v) = digits.parse::<u64>() {
                    best = Some(best.map_or(v, |b: u64| b.max(v)));
                }
            }
        }
    }
    best
}

/// 最后一次出现的 `<key> <digits>`（`cov:` / `ft:` / `exec/s`）。
pub fn last_metric(text: &str, key: &str) -> Option<u64> {
    let mut found = None;
    for line in text.lines() {
        if let Some(v) = number_after(line, key) {
            found = Some(v);
        }
    }
    found
}

/// 最后一次出现的 `stat::<key>:`（`-print_final_stats=1` 的稳定口径）。
pub fn last_stat(text: &str, key: &str) -> Option<u64> {
    let mut found = None;
    let prefix = format!("stat::{key}:");
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix(&prefix) {
            if let Ok(v) = rest.trim().parse::<u64>() {
                found = Some(v);
            }
        }
    }
    found
}

/// 解析 libFuzzer 最终汇总。解析不到返回 `None`，**不猜、不补 0**。
pub fn final_stats(text: &str) -> FinalStats {
    let mut stats = FinalStats {
        execs: parse_execs(text).or_else(|| last_stat(text, "number_of_executed_units")),
        coverage: last_metric(text, "cov:"),
        features: last_metric(text, "ft:"),
        elapsed_s: None,
    };
    for line in text.lines() {
        if let Some(idx) = line.find(" runs in ") {
            let secs = &line[idx + " runs in ".len()..];
            let digits: String = secs.chars().take_while(|c| c.is_ascii_digit()).collect();
            if let Ok(v) = digits.parse::<u64>() {
                stats.elapsed_s = Some(v);
            }
        }
    }
    stats
}

/// 从栈顶行/日志里抽 `file:line[:col]`。
///
/// 接受两种形态：完整 panic 行（`... panicked at file:line:col:`）或裸位置
/// （`file:line:col`）。早先 `triage` 只认前者、`campaign_set` 只认后者，
/// 导致同一条重放记录在一处能解析、另一处解析不出来。
pub fn location_from_top(top: Option<&str>) -> Option<String> {
    let raw = top?;
    let rest = match raw.find("panicked at ") {
        Some(idx) => &raw[idx + "panicked at ".len()..],
        None => raw.trim(),
    };
    let token = rest.split_whitespace().next()?.trim_end_matches(':');
    let mut parts = token.rsplitn(3, ':');
    let col = parts.next()?;
    let line = parts.next()?;
    let file = parts.next()?;
    if line.chars().all(|c| c.is_ascii_digit()) && !file.is_empty() && !col.is_empty() {
        Some(format!("{file}:{line}:{col}"))
    } else {
        None
    }
}

/// 从日志里抽 `panicked at <file>:<line>:<col>` 的原文（第一处）。
pub fn panic_location(text: &str) -> Option<String> {
    text.lines()
        .find(|l| l.contains("panicked at "))
        .and_then(|l| location_from_top(Some(l)))
}

/// ASan 的硬证据摘要：`ERROR: AddressSanitizer:` / `SUMMARY: AddressSanitizer:`。
pub fn asan_summary(text: &str) -> Option<String> {
    text.lines()
        .find(|l| {
            let t = l.trim();
            t.contains("ERROR: AddressSanitizer")
                || t.contains("SUMMARY: AddressSanitizer")
                || t.contains("ERROR: libFuzzer")
                || t.contains("SUMMARY: libFuzzer")
        })
        .map(|l| l.trim().chars().take(200).collect())
}

/// 从重放输出里抽 panic 原文：`panicked at ...:` 之后的第一个非空行；
/// 没有 panic 行时回退到 ASan 摘要（double-free / UAF / OOB 没有 `panicked at`）。
pub fn message_from_text(text: &str) -> Option<String> {
    let mut lines = text.lines();
    while let Some(line) = lines.next() {
        if line.contains("panicked at ") {
            for next in lines.by_ref() {
                let t = next.trim();
                if !t.is_empty() {
                    return Some(t.to_string());
                }
            }
        }
    }
    asan_summary(text)
}

/// 归一化栈顶：去掉线程 id `(700)` 与地址 `0x7f...` 这类每次都变的部分。
pub fn normalize_top(top: Option<&str>) -> String {
    let raw = top.unwrap_or("<no-stack>");
    // ASan 行形如 `==5732==ERROR: ...`；pid 每次都变，先归一化掉。
    let raw = {
        let mut s = String::with_capacity(raw.len());
        let mut it = raw.chars().peekable();
        while let Some(c) = it.next() {
            if c == '=' && it.peek() == Some(&'=') {
                let mut probe = it.clone();
                if probe.next() == Some('=') {
                    let mut digits = String::new();
                    while let Some(&d) = probe.peek() {
                        if d.is_ascii_digit() {
                            digits.push(d);
                            probe.next();
                        } else {
                            break;
                        }
                    }
                    if !digits.is_empty() && probe.next() == Some('=') && probe.next() == Some('=')
                    {
                        s.push_str("==<pid>==");
                        it = probe;
                        continue;
                    }
                }
            }
            s.push(c);
        }
        s
    };
    let raw = raw.as_str();
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '(' {
            // 只吞掉纯数字线程 id：`(700)`；其它括号原样保留。
            let rest: String = chars.clone().take_while(|x| x.is_ascii_digit()).collect();
            if !rest.is_empty() && chars.clone().nth(rest.len()) == Some(')') {
                for _ in 0..rest.len() + 1 {
                    chars.next();
                }
                continue;
            }
        }
        if c == '0' && chars.peek() == Some(&'x') {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn execs_cover_runs_line_and_final_stat() {
        let text = "#1 DONE cov: 42 ft: 90\nDone 1000 runs in 1 second(s)\nstat::number_of_executed_units: 1200\n";
        assert_eq!(parse_execs(text), Some(1200));
        let one = "Done 42000 runs in 60 second(s)\n";
        assert_eq!(final_stats(one).execs, Some(42000));
        // fork 模式：只有进度行，也要能读出执行数（不能记 0）。
        let fork = "#12032568: cov: 226 ft: 1006 corp: 418 exec/s: 99833\n\
                    #21295918: cov: 226 ft: 1015 corp: 425 exec/s: 106756\n";
        assert_eq!(parse_execs(fork), Some(21295918));
        assert_eq!(final_stats(one).elapsed_s, Some(60));
        assert_eq!(final_stats("no stats"), FinalStats::default());
    }

    #[test]
    fn panic_location_accepts_full_line_and_bare_location() {
        let full = "thread '<unnamed>' (7) panicked at /tmp/x/harness_0001.rs:12:5:";
        assert_eq!(
            panic_location(full).as_deref(),
            Some("/tmp/x/harness_0001.rs:12:5")
        );
        assert_eq!(
            location_from_top(Some("/tmp/x/harness_0001.rs:12:5")).as_deref(),
            Some("/tmp/x/harness_0001.rs:12:5")
        );
        assert_eq!(panic_location("nothing"), None);
        // 消息本身不能当成位置
        assert_eq!(
            location_from_top(Some("panicked at capacity overflow:")),
            None
        );
    }

    #[test]
    fn message_is_the_first_line_after_panic() {
        let text = "thread 'x' panicked at /x/src/lib.rs:4:5:\ncalled `Option::unwrap()` on a `None` value\nnote: run with RUST_BACKTRACE=1\n";
        assert_eq!(
            message_from_text(text).as_deref(),
            Some("called `Option::unwrap()` on a `None` value")
        );
    }

    #[test]
    fn normalize_top_strips_thread_ids_but_not_other_parens() {
        assert_eq!(
            normalize_top(Some("thread '<unnamed>' (700) panicked at x:1:2")),
            "thread '<unnamed>'  panicked at x:1:2"
        );
        assert!(normalize_top(Some("std::vec::Vec<u8> (slice)")).contains("(slice)"));
    }
    #[test]
    fn asan_summary_is_used_when_no_panic_line() {
        let text = "==5732==ERROR: AddressSanitizer: attempting double-free on 0x1 in thread T0\n    #0 0x1\nSUMMARY: AddressSanitizer: double-free\n";
        assert!(asan_summary(text).unwrap().contains("double-free"));
        assert!(message_from_text(text)
            .unwrap()
            .contains("AddressSanitizer"));
    }

    #[test]
    fn asan_pid_is_normalized_so_replays_are_not_flaky() {
        let a = normalize_top(Some(
            "==5732==ERROR: AddressSanitizer: attempting double-free on 0x1111 in thread T0:",
        ));
        let b = normalize_top(Some(
            "==9783==ERROR: AddressSanitizer: attempting double-free on 0x2222 in thread T0:",
        ));
        assert_eq!(a, b, "{a} != {b}");
        assert!(a.contains("==<pid>=="), "{a}");
        assert!(a.contains("<addr>"), "{a}");
    }
}


/// 从一段 sanitizer 输出里取第一个站点（`file:line`），用于"同一点位反复撞"的刹车。
///
/// 为什么需要：libFuzzer 在 `-fno-sanitize-recover=all` 下遇 UB 就 abort，
/// 一片预算里同一个点位可以反复撞几十次（实测 67 个 artifact 全是同一处）。
/// 只看 artifact 数量无法区分"在探索"和"在同一堵墙上撞"，所以必须拿到点位。
///
/// 通用实现：先找 `runtime error:` / `ERROR: AddressSanitizer` 行，
/// 再从中抽出最后一个 `路径:行` 形状的 token（路径可含 `/` `-` `_` `.`）。
/// 抽不到返回 `None`（调用方按"未知"处理，不要因此停掉任何东西）。
/// 剥掉 ANSI 颜色控制序列（`ESC[31m`、`ESC[0m` 等，含 CSI 与其它 ESC 序列）。
///
/// 2026-11-24 实测：带颜色的 ASan 报告让站点被记成 `\u001b[0mmedia_tools/x.c:1826`。
/// 这个字符串被当**键**用（同站点连撞计数、`crash_sites.jsonl` 跨轮去重、
/// repair anchor）：带码与不带码会被当成两个不同站点 → 去重/连撞上限失效。
/// 在提取层统一清洗一次，所有消费方自动变干净。
pub fn strip_ansi(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\u{1b}' {
            if chars.peek() == Some(&'[') {
                // CSI：吞到终止字节（0x40..=0x7E）
                chars.next();
                for c2 in chars.by_ref() {
                    if ('@'..='~').contains(&c2) {
                        break;
                    }
                }
                continue;
            }
            // 其它 ESC 序列：吞掉后一个字符
            chars.next();
            continue;
        }
        out.push(c);
    }
    out
}

/// panic 的落点是否在 **harness 自己**（`fuzz_targets/`）里。
///
/// 用途（2026-11-28 rig 实测）：harness 自建断言撞一次就 `deadly signal`，
/// 重启必然秒撞同一行 —— 这类崩溃不该"把剩余时间还给同一片"，应直接结束本片。
/// 只有库侧（`src/**`）的 panic 才是探索成果。
pub fn panic_in_harness(text: &str) -> Option<String> {
    for line in text.lines() {
        let clean = strip_ansi(line);
        let Some(pos) = clean.find("panicked at ") else {
            continue;
        };
        let rest = clean[pos + "panicked at ".len()..].trim();
        if !(rest.contains("fuzz_targets/") || rest.contains("harness_")) {
            continue;
        }
        if let Some(site) = first_site(&clean) {
            return Some(site);
        }
        return Some(rest.trim_end_matches(':').to_string());
    }
    None
}

pub fn first_site(text: &str) -> Option<String> {
    // 抽 token 里的第一个 `路径:数字` 片段（`file:line`），
    // 支持 `file:line:col:` 与 `#0 ... in fn file:line:col` 两种形态。
    fn site_in_line(line: &str) -> Option<String> {
        for tok in line.split_whitespace() {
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
                    return Some(format!("{path}:{d}"));
                }
                break;
            }
        }
        None
    }
    for line in text.lines() {
        // 先剥颜色码再判定与抽取：否则站点键里会粘 `\u001b[0m`（见 strip_ansi 注释）。
        let clean = strip_ansi(line);
        // **Rust 的 panic 也要认**（2026-11-28 rig 实测）：`panicked at
        // fuzz_targets/harness_0003.rs:78:29:` 一条都不匹配旧的三个 marker，
        // 于是 `site` 恒 None → `same_site_streak` 永不递增 → cap=3 的同点位刹车
        // 完全失效，只剩 `restart_cap=8` 兜底（现场 restarts=6）。
        let marker = clean.contains("runtime error:")
            || clean.contains("ERROR: AddressSanitizer")
            || clean.contains("panicked at ")
            || clean.trim_start().starts_with("#0 ");
        if !marker {
            continue;
        }
        if let Some(site) = site_in_line(&clean) {
            return Some(site);
        }
    }
    None
}


#[cfg(test)]
mod first_site_tests {
    use super::*;

/// 2026-11-24 回归：带 ANSI 颜色的报告必须与无颜色版本抽出**同一个**站点。
    #[test]
    fn strips_ansi_escapes_from_sites() {
        // UBSan 形态：颜色码粘在站点前面，行内含 "runtime error:"
        let colored =
            "\u{1b}[0mmedia_tools/mpeg2_ps.c:1826:48: \u{1b}[0mruntime error: division by zero\n";
        assert_eq!(first_site(colored).as_deref(), Some("media_tools/mpeg2_ps.c:1826"));
        let plain = "media_tools/mpeg2_ps.c:1826:48: runtime error: division by zero\n";
        assert_eq!(first_site(colored), first_site(plain), "颜色码不得改变站点键");
        // ASan 彩色行：ERROR: 前有颜色码也要能识别
        let asan = "\u{1b}[1m\u{1b}[31m==12==ERROR: AddressSanitizer: FPE on unknown address\u{1b}[0m\n    #0 0x1 in mpeg2ps_binary_seek /src/media_tools/mpeg2_ps.c:1826:48\n";
        assert_eq!(
            first_site(asan).as_deref(),
            Some("/src/media_tools/mpeg2_ps.c:1826")
        );
    }

    #[test]
    fn extracts_ubsan_and_asan_sites() {
        // UBSan（某 C/C++ 媒体库 实测形态）
        let u = "/src/libheif/api/libheif/heif_regions.cc:48:20: runtime error: null pointer passed as argument 2\n SUMMARY: UndefinedBehaviorSanitizer";
        assert_eq!(
            first_site(u).as_deref(),
            Some("/src/libheif/api/libheif/heif_regions.cc:48")
        );
        // ASan
        let a = "==123==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x60 at pc 0x1 bp 0x2 sp 0x3\n    #0 0x4 in foo /src/libheif/box.cc:88:7";
        assert_eq!(
            first_site(a).as_deref(),
            Some("/src/libheif/box.cc:88"),
            "ASan 的站点在栈顶行（#0 ... in fn file:line:col）"
        );
        // 没有 sanitizer 行
        assert_eq!(first_site("stat::number_of_executed_units: 100"), None);
        // 同一段里取第一个点位
        let two = "a.c:1:1: runtime error: x\nb.c:2:2: runtime error: y";
        assert_eq!(first_site(two).as_deref(), Some("a.c:1"));
    }
}

    /// 回归（2026-11-28 rig）：`panicked at fuzz_targets/x.rs:78:29:` 必须抽出站点点位，
    /// 否则同点位刹车（cap=3）对断言型崩溃失效。
    #[test]
    fn first_site_recognizes_rust_panic() {
        let line = "thread '<unnamed>' (9434) panicked at fuzz_targets/harness_0003.rs:78:29:";
        assert_eq!(
            first_site(line).as_deref(),
            Some("fuzz_targets/harness_0003.rs:78")
        );
    }


#[cfg(test)]
mod panic_site_tests {
    use super::*;

    #[test]
    fn detects_harness_side_panic_only() {
        let harness = "thread '<unnamed>' (9434) panicked at fuzz_targets/harness_0003.rs:78:29:\nORACLE:RoundTrip: x\n";
        assert_eq!(
            panic_in_harness(harness).as_deref(),
            Some("fuzz_targets/harness_0003.rs:78")
        );
        // 库侧的 panic 不是 harness 自撞
        let lib = "thread 'x' panicked at src/routing/state.rs:42:9:\nindex out of bounds\n";
        assert!(panic_in_harness(lib).is_none());
    }
}
