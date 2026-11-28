//! Rust 崩溃方言：把 `panicked at` / ASan 报告翻译成统一的 [`Fault`]。
//!
//! 为什么必须有（2026-11-28 复核 agent-134 的 B1）：C 侧有 `lang/c/crash.rs` 的
//! `CDialect`，Rust 侧没有实现 —— 归因只能靠 `triage.rs` 里的路径前缀猜。
//! 后果是结构性的：当 `#0` 是 harness 帧、库帧在 `#1` 时，`crate_frame_in_src`
//! 为假 → `findings_cmd` 的 `promotable_candidate` 恒假 → **真缺陷永远升不到 confirmed**。
//!
//! 本实现只做机械翻译，不判断"是不是漏洞"：
//! - `class`：ASan 报告 → `MemorySafety(..)`；`panicked at` → `Unknown`（panic 面）
//! - `anchor`：第一个**库内**帧（跳过 harness 与噪声帧）；ASan 报告优先
//! - `in_harness` / `owned`：按帧路径判定，两者互补且都 fail-closed

use faio_core::crash::{CrashDialect, Fault, FaultClass, MemoryFault};

/// Rust 方言。`src_marker` 是 crate 源码根（例如 `/home/u/targets/arrayvec`）。
#[derive(Debug, Clone, Default)]
pub struct RustDialect {
    pub src_marker: Option<&'static str>,
}

impl RustDialect {
    pub fn new(src_marker: &'static str) -> Self {
        Self {
            src_marker: Some(src_marker),
        }
    }

    fn frame_is_harness(frame: &str) -> bool {
        frame.contains("fuzz_targets/")
            || frame.contains("/fuzz/fuzz_targets/")
            || frame.contains("harness_")
    }

    fn frame_is_noise(frame: &str) -> bool {
        frame.contains("/rustc/")
            || frame.contains("/library/")
            || frame.contains("/lib/libfuzzer")
            || frame.contains("libc.so")
            || frame.contains("libstd-")
    }

    pub fn frame_is_owned(&self, frame: &str) -> bool {
        if Self::frame_is_harness(frame) || Self::frame_is_noise(frame) {
            return false;
        }
        match &self.src_marker {
            Some(marker) => frame.contains(marker),
            // 没有源码根时 fail-closed：不凭路径形状认领。
            None => false,
        }
    }
}

/// 从 ASan 帧行里抽位置：`#0 0x.. in sym /path/src/lib.rs:60:18`。
fn frame_location(line: &str) -> Option<String> {
    let idx = line.find(" in ")?;
    let rest = &line[idx + 4..];
    // 位置是末尾的 `path:line[:col]`（可能带 `(BuildId: ..)`）。
    let mut best = None;
    for tok in rest.split_whitespace() {
        let core = tok.split('(').next().unwrap_or(tok);
        let mut parts = core.rsplit(':');
        let col_and_line: Vec<&str> = parts.by_ref().take(2).collect();
        if col_and_line.len() == 2
            && col_and_line.iter().all(|p| p.chars().all(|c| c.is_ascii_digit()))
        {
            if let Some(path) = parts.next() {
                best = Some(format!("{}:{}:{}", path, col_and_line[1], col_and_line[0]));
            }
        }
    }
    best
}

/// sanitizer 报告里第一个**库内**帧（跳过 harness/噪声）。
fn summarised_frame(d: &RustDialect, output: &str) -> Option<String> {
    for line in output.lines() {
        let Some(loc) = frame_location(line) else {
            continue;
        };
        if d.frame_is_owned(&loc) {
            return Some(loc);
        }
    }
    None
}

/// panic 位置：`panicked at <path>:<line>:<col>:` 或 `panicked at <path>:<col>:`。
fn panic_location(output: &str) -> Option<String> {
    for line in output.lines() {
        let Some(i) = line.find("panicked at ") else {
            continue;
        };
        let rest = line[i + "panicked at ".len()..].trim();
        let loc = rest.trim_end_matches(':').split_whitespace().next()?;
        if loc.contains(':') {
            return Some(loc.to_string());
        }
    }
    None
}

impl CrashDialect for RustDialect {
    fn id(&self) -> &'static str {
        "rust"
    }

    fn fault(&self, output: &str) -> Option<Fault> {
        // ②' `-Zub-checks`：unsafe 前置条件被违反（ASan 静默的那一类）。
        // 输出形如 `error: Undefined Behavior: unsafe precondition(s) violated ... --> src/lib.rs:44:9`。
        if output.contains("unsafe precondition(s) violated") {
            let mut f = Fault::new(
                FaultClass::Undefined,
                "unsafe precondition(s) violated（-Zub-checks）",
            );
            if let Some(loc) = output
                .lines()
                .find_map(|l| l.trim().strip_prefix("--> ").map(|s| s.trim().to_string()))
            {
                if self.frame_is_owned(&loc) {
                    f = f.with_anchor(loc.clone()).with_crate_frame(loc);
                }
            }
            return Some(f);
        }
        // ②'' MSan / TSan：与 ASan 同属 sanitizer 证据，但 RustDialect 原来的文本
        //      识别只认 ASan 与 panic，会把它们判成 Unknown（等于白跑一轮）。
        if output.contains("MemorySanitizer: use-of-uninitialized-value")
            || output.contains("use-of-uninitialized-value")
        {
            let mut f = Fault::new(
                FaultClass::MemorySafety(MemoryFault::UseOfUninitialized),
                "MemorySanitizer: use-of-uninitialized-value",
            );
            if let Some(loc) = summarised_frame(self, output) {
                f = f.with_anchor(loc.clone()).with_crate_frame(loc);
            }
            return Some(f);
        }
        if output.contains("ThreadSanitizer: data race") || output.contains("WARNING: ThreadSanitizer") {
            let mut f = Fault::new(FaultClass::Undefined, "ThreadSanitizer: data race");
            if let Some(loc) = summarised_frame(self, output) {
                f = f.with_anchor(loc.clone()).with_crate_frame(loc);
            }
            return Some(f);
        }
        // ① ASan（可带类型）
        if let Some(memory) = MemoryFault::parse(output) {
            let mut anchor = None;
            let mut crate_frame = None;
            for line in output.lines() {
                let Some(loc) = frame_location(line) else {
                    continue;
                };
                if self.frame_is_owned(&loc) {
                    if crate_frame.is_none() {
                        crate_frame = Some(loc.clone());
                    }
                    if anchor.is_none() {
                        anchor = Some(loc);
                    }
                }
            }
            let summary = output
                .lines()
                .find(|l| l.contains("AddressSanitizer") || l.contains("SUMMARY"))
                .unwrap_or("sanitizer fault without summary")
                .trim()
                .to_string();
            let mut f = Fault::new(FaultClass::MemorySafety(memory), summary);
            if let Some(a) = anchor {
                f = f.with_anchor(a);
            }
            if let Some(c) = crate_frame {
                f = f.with_crate_frame(c);
            }
            return Some(f);
        }
        // ② panic 面：位置就是 `panicked at` 那一处；它可能落在 harness 里。
        let loc = panic_location(output)?;
        let mut f = Fault::new(FaultClass::Unknown, "rust panic");
        if self.frame_is_owned(&loc) {
            f = f.with_anchor(loc.clone()).with_crate_frame(loc);
        }
        // 落在 harness 里时不给 anchor：锚点必须是库位置，否则 confirmed 判据会被
        // harness 行号喂饱（这正是 B4 要修的方向）。
        Some(f)
    }

    fn in_harness(&self, frame: &str) -> bool {
        Self::frame_is_harness(frame)
    }

    fn owned(&self, frame: &str) -> bool {
        self.frame_is_owned(frame)
    }

    fn contracted(&self, _fault: &Fault) -> bool {
        // 判"文档承诺 panic"要读 crate 的 `# Panics`，那是 `panic_table` 的职责，
        // 不在方言层猜：默认不降级（与 C 一致，fail-closed）。
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn d() -> RustDialect {
        RustDialect::new("/w/crate")
    }

    const ASAN: &str = "\
==1==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x6020000000d0
    #0 0x55 in <crate::Parser>::peek /w/crate/src/lib.rs:60:18
    #1 0x56 in harness /w/crate/fuzz/fuzz_targets/harness_0001.rs:12:3
SUMMARY: AddressSanitizer: heap-buffer-overflow /w/crate/src/lib.rs:60:18
";

    #[test]
    fn typed_asan_lands_on_library_frame() {
        let f = d().fault(ASAN).expect("应识别 ASan");
        assert_eq!(f.class, FaultClass::MemorySafety(MemoryFault::HeapBufferOverflow));
        assert_eq!(f.anchor.as_deref(), Some("/w/crate/src/lib.rs:60:18"));
        assert_eq!(f.crate_frame.as_deref(), Some("/w/crate/src/lib.rs:60:18"));
    }

    #[test]
    fn harness_frame_is_never_owned() {
        let d = d();
        assert!(d.in_harness("/w/crate/fuzz/fuzz_targets/harness_0001.rs:150:17"));
        assert!(!d.owned("/w/crate/fuzz/fuzz_targets/harness_0001.rs:150:17"));
        assert!(d.owned("/w/crate/src/lib.rs:60:18"));
    }

    #[test]
    fn panic_in_harness_has_no_library_anchor() {
        let out = "thread '<unnamed>' panicked at fuzz_targets/harness_0004.rs:150:17:\n assertion failed";
        let f = d().fault(out).expect("应识别 panic");
        assert!(f.anchor.is_none(), "harness 里的 panic 不能给库锚点: {f:?}");
    }

    #[test]
    fn panic_in_library_gets_anchor() {
        let out = "thread 'main' panicked at /w/crate/src/lib.rs:42:9:\n index out of bounds";
        let f = d().fault(out).expect("应识别 panic");
        assert_eq!(f.anchor.as_deref(), Some("/w/crate/src/lib.rs:42:9"));
    }

    /// 专家方案第 4 项：`-Zub-checks` 的报告必须被认成 UB（带库锚点），不是 Unknown。
    #[test]
    fn ub_checks_report_is_undefined_with_anchor() {
        let out = "error: Undefined Behavior: unsafe precondition(s) violated: slice::get_unchecked\n  --> /w/crate/src/lib.rs:44:9\n";
        let f = d().fault(out).expect("应识别 ub-checks 报告");
        assert_eq!(f.class, FaultClass::Undefined);
        assert_eq!(f.anchor.as_deref(), Some("/w/crate/src/lib.rs:44:9"));
    }

    #[test]
    fn no_crash_returns_none() {
        assert!(d().fault("running 1000 inputs\nDone").is_none());
    }
}
