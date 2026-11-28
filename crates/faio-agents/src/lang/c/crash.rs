//! C/C++ 的崩溃方言：把 ASan/UBSan 报告与信号翻译成 [`faio_core::Fault`]。
//!
//! # 与 Rust 的差别
//!
//! Rust 有 `panicked at file:line:col` 一行就能定锚；C 没有等价物，必须从
//! ASan 的**栈帧**里取：
//!
//! ```text
//!     #0 0x55d2c1a2b3c0 in png_read_chunk /src/src/png.c:1234:5
//!     #1 0x55d2c1a2b3d0 in LLVMFuzzerTestOneInput /out/build/harness_0001.c:12:3
//! ```
//!
//! 所以本模块做三件事：解析帧、挑出「第一个落在被测代码里的帧」、判断某帧属于
//! harness 还是库。
//!
//! # 为什么 `contracted` 恒为 false
//!
//! `CrashDialect::contracted` 的语义是「该崩溃位置被库的文档明文承诺过」——
//! 即 Rust 的 `# Panics` 小节。C 的头文件没有这种结构化承诺，拿注释去猜
//! 会把真缺陷降级成 harness 错误。所以这里保守返回 false：**所有 C 崩溃都按
//! candidate 处理**，宁多一次人工核对，不吞掉一个真 bug。

use faio_core::{CrashDialect, Fault, FaultClass, MemoryFault};

/// 系统/运行时路径前缀：这些帧不是被测代码，也不算 harness。
const NOISE_PREFIXES: &[&str] = &[
    "/usr/include/",
    "/usr/lib/",
    "/lib/",
    "/opt/llvm",
    "libclang_rt",
    "/rustc/",
];

/// 编译产物目录的名字。harness 与库的 `.o` 都在这里。
const BUILD_DIR: &str = "/build/";

/// 从一行 ASan 栈帧里取出 `(函数名, "path:line")`。
///
/// 支持两种形态：
/// - 带源码信息：`#0 0x... in func /path/x.c:12:5`
/// - 只有地址：`#0 0x... (/path/bin+0x1234)`（没开 `-g`，取不到锚点）
fn parse_frame(line: &str) -> Option<(&str, Option<String>)> {
    let t = line.trim();
    if !t.starts_with('#') {
        return None;
    }
    // 跳过 `#N `
    let rest = t[1..].trim_start_matches(|c: char| c.is_ascii_digit()).trim_start();
    // 跳过地址
    let rest = if let Some(r) = rest.strip_prefix("0x") {
        r.trim_start_matches(|c: char| c.is_ascii_hexdigit()).trim_start()
    } else {
        rest
    };
    let rest = rest.strip_prefix("in ").unwrap_or(rest).trim_start();
    // 函数名到第一个空白为止
    let (func, after) = match rest.find(char::is_whitespace) {
        Some(i) => (&rest[..i], rest[i..].trim_start()),
        None => (rest, ""),
    };
    if func.is_empty() {
        return None;
    }
    let anchor = locate_in(after).or_else(|| locate_in(t));
    Some((func, anchor))
}

/// 在一段文本里找 `path:line`（可带 `:col`）。
///
/// 只认「含 `.c` / `.cc` / `.cpp` / `.h` 且后面跟着 `:数字`」的形态，
/// 避免把 `0x1234:5678` 之类的地址误当锚点。
fn locate_in(text: &str) -> Option<String> {
    let bytes = text.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        // 候选起点：一个看起来像路径的字符
        let starts = bytes[i] == b'/' || bytes[i].is_ascii_alphanumeric();
        if !starts {
            i += 1;
            continue;
        }
        // 取到下一个空白
        let mut j = i;
        while j < bytes.len() && !(bytes[j] as char).is_whitespace() {
            j += 1;
        }
        let tok = &text[i..j];
        if let Some(anchor) = split_file_line(tok) {
            return Some(anchor);
        }
        i = j + 1;
    }
    None
}

/// `path/file.c:12:5` → `Some("path/file.c:12")`；不是文件行号则 `None`。
fn split_file_line(tok: &str) -> Option<String> {
    let is_c = tok.ends_with(".c") || tok.contains(".c:")
        || tok.ends_with(".cc") || tok.contains(".cc:")
        || tok.ends_with(".cpp") || tok.contains(".cpp:")
        || tok.ends_with(".h") || tok.contains(".h:");
    if !is_c {
        return None;
    }
    let idx = tok.rfind(".c").or_else(|| tok.rfind(".h"))?;
    let tail = &tok[idx..];
    let colon = tail.find(':')?;
    let file = &tok[..idx + colon];
    let rest = &tail[colon + 1..];
    let line: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
    if line.is_empty() {
        return None;
    }
    Some(format!("{file}:{line}"))
}

/// ASan 报告里第一条 `ERROR:`/`SUMMARY:` 行，作为 `summary`。
fn summary_line(output: &str) -> Option<&str> {
    output
        .lines()
        .map(str::trim)
        .find(|l| l.contains("ERROR: AddressSanitizer") || l.contains("ERROR: MemorySanitizer")
            || l.contains("SUMMARY: AddressSanitizer") || l.contains("runtime error:"))
}

/// C 的崩溃方言。
#[derive(Debug, Default, Clone, Copy)]
pub struct CDialect {
    /// 被测源码根（用于判断某帧是否落在"库"里）。空 = 不做路径归属判断。
    pub src_marker: Option<&'static str>,
}

impl CDialect {
    pub fn new() -> Self {
        Self::default()
    }

    /// 这一帧是否落在编译产物目录里的 harness 文件上。
    fn frame_is_harness(frame: &str) -> bool {
        frame.contains("harness_") && (frame.contains(BUILD_DIR) || frame.starts_with("build/harness_"))
    }

    /// 这一帧是否**落在被测源码根下**（包含式归属）。
    ///
    /// 为什么必须包含式：原来的 crate_frame 用的是**否定判断**
    /// （"非 harness 且非噪声"），于是任何没被噪声表挡住的帧都当选 ——
    /// glibc 的 `nptl/./nptl/pthread_kill.c:43` 就是这么被当成了"被测源码里的帧"，
    /// 直接把 assert 失败升级成 library-bug（2026-11-18 某 C/C++ 媒体库 实测）。
    ///
    /// `src_marker` 为 None 时**一律不认库帧**（fail-closed）：
    /// 宁可判 HarnessError 让人复核，也不要凭空指认库。
    pub fn frame_is_owned(&self, frame: &str) -> bool {
        match self.src_marker {
            Some(root) if !root.is_empty() => frame.starts_with(root),
            _ => false,
        }
    }

    fn frame_is_noise(frame: &str) -> bool {
        // 前缀匹配保留（`/usr/lib/` 这类绝对路径）。
        // 但要**额外**挡 glibc 的**相对路径**帧：`nptl/./nptl/pthread_kill.c:43`
        // 一个前缀都不命中，于是被当成"库帧"（2026-11-18 某 C/C++ 媒体库 实测）。
        if NOISE_PREFIXES.iter().any(|p| frame.starts_with(p)) {
            return true;
        }
        const NOISE_FRAGMENTS: &[&str] = &[
            "nptl/",
            "pthread_kill",
            "libc.so",
            "ld-linux",
            "sysdeps/",
            "csu/",
            "libasan",
            "libFuzzer",
            // glibc 的 abort 链还有这两个前缀挡不住（评审验证 5）
            "stdlib/",
            "assert/",
            "__libc_start",
        ];
        NOISE_FRAGMENTS.iter().any(|f| frame.contains(f))
    }
}

impl CrashDialect for CDialect {
    fn id(&self) -> &'static str {
        "c"
    }

    fn fault(&self, output: &str) -> Option<Fault> {
        // 先判有没有 sanitizer 报告，再判有没有信号。两者可以同时出现
        // （libFuzzer 会打 "deadly signal"），sanitizer 信息更具体，优先。
        let memory = MemoryFault::parse(output);
        let has_sanitizer = memory.is_some();
        // UBSan 的 `runtime error:` 不带 AddressSanitizer 字样，必须单独认。
        let has_ubsan = output.contains("runtime error:")
            || output.contains("UndefinedBehaviorSanitizer");
        let has_signal = output.contains("libFuzzer: deadly signal")
            || output.contains("Program received signal")
            || output.contains("Segmentation fault")
            || output.contains("SEGV")
            || output.contains("== ERROR: libFuzzer");

        if !has_sanitizer && !has_ubsan && !has_signal {
            return None;
        }

        let class = if let Some(m) = memory {
            FaultClass::MemorySafety(m)
        } else if has_ubsan {
            FaultClass::Undefined
        } else {
            FaultClass::Signal
        };

        let summary = summary_line(output)
            .map(|s| s.to_string())
            .unwrap_or_else(|| {
                output
                    .lines()
                    .find(|l| l.contains("deadly signal"))
                    .unwrap_or("crash without diagnostic")
                    .trim()
                    .to_string()
            });

        // 栈帧：第一帧给出锚点；第一个不含 harness/噪声的帧当 crate 帧。
        let mut anchor = None;
        let mut crate_frame = None;
        for line in output.lines() {
            let Some((_func, loc)) = parse_frame(line) else {
                continue;
            };
            let Some(loc) = loc else { continue };
            // **anchor 也用包含式 + 噪声过滤**：原来 anchor 取"第一个带位置的帧"，
            // 而 glibc 的 abort 链（`nptl/./nptl/pthread_kill.c:43`）总是排在前面，
            // 于是报告里的"机械锚点"永远是 glibc —— 而 findings 的 confirmed 判据
            // 要求 `anchor_in_src`，这条直接导致真缺陷永远升不了级
            // （2026-11-19 评审 P1 只修了一半）。
            if !Self::frame_is_harness(&loc) && !Self::frame_is_noise(&loc) {
                if self.frame_is_owned(&loc) {
                    if crate_frame.is_none() {
                        crate_frame = Some(loc.clone());
                    }
                    if anchor.is_none() {
                        anchor = Some(loc.clone());
                    }
                }
                // **不设兜底**：取不到 owned 帧就不给 anchor。
                // 兜底会把 `stdlib/./stdlib/abort.c:79` 这类 glibc 帧钉成锚点，
                // 正是这轮要修的病（评审 P2）。
            }
        }

        let mut f = Fault::new(class, summary);
        if let Some(a) = anchor {
            f = f.with_anchor(a);
        }
        if let Some(c) = crate_frame {
            f = f.with_crate_frame(c);
        }
        Some(f)
    }

    fn in_harness(&self, frame: &str) -> bool {
        Self::frame_is_harness(frame)
    }

    fn owned(&self, frame: &str) -> bool {
        self.frame_is_owned(frame)
    }

    fn contracted(&self, _fault: &Fault) -> bool {
        // 见模块文档：C 没有结构化的 panic 承诺，一律不降级。
        false
    }
}

#[cfg(test)]
mod tests {
    /// 测试用：带上源码根的方言（生产路径同样是 Some）。
    fn dialect_with_src() -> CDialect {
        CDialect { src_marker: Some("/src") }
    }

    use super::*;

    const ASAN_HEAP_OOB: &str = "\
=================================================================
==1234==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x6020000000d0 at pc 0x55d2c1a2b3c0
WRITE of size 1 at 0x6020000000d0 thread T0
    #0 0x55d2c1a2b3c0 in png_read_chunk /src/src/png.c:1234:5
    #1 0x55d2c1a2b3d0 in LLVMFuzzerTestOneInput /out/build/harness_0001.c:12:3
    #2 0x55d2c1a2b3e0 in fuzzer::Fuzzer::ExecuteCallback /lib/libfuzzer.so
SUMMARY: AddressSanitizer: heap-buffer-overflow /src/src/png.c:1234:5 in png_read_chunk
";

    #[test]
    fn parses_heap_overflow_with_anchor_and_crate_frame() {
        let f = dialect_with_src().fault(ASAN_HEAP_OOB).expect("应当识别出崩溃");
        assert_eq!(
            f.class,
            FaultClass::MemorySafety(MemoryFault::HeapBufferOverflow)
        );
        assert_eq!(f.anchor.as_deref(), Some("/src/src/png.c:1234"));
        assert_eq!(f.crate_frame.as_deref(), Some("/src/src/png.c:1234"));
        assert!(f.summary.contains("heap-buffer-overflow"));
        assert!(f.looks_like_library_fault());
    }

    #[test]
    fn harness_frame_is_recognized_and_not_treated_as_library() {
        let d = dialect_with_src();
        assert!(d.in_harness("/out/build/harness_0001.c:12:3"));
        assert!(!d.in_harness("/src/src/png.c:1234:5"));
        assert!(!d.in_harness("/lib/libfuzzer.so"));
    }

    #[test]
    fn crate_frame_skips_harness_and_system_frames() {
        // 第一帧就是 harness：锚点仍是它（栈顶），但 crate 帧要往下找。
        let out = "\
==1==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x1
    #0 0x1 in LLVMFuzzerTestOneInput /out/build/harness_0002.c:9:3
    #1 0x2 in parse_header /src/src/parse.c:77:11
";
        let f = dialect_with_src().fault(out).unwrap();
        // anchor 现在也走包含式归属：跳过 harness 帧与噪声帧，取**库内**帧。
        // 理由：findings 的 confirmed 判据要求 `anchor_in_src`，anchor 落在 harness
        // 或 glibc 帧上会让真缺陷永远升不了级（2026-11-19 评审）。
        assert_eq!(f.anchor.as_deref(), Some("/src/src/parse.c:77"));
        assert_eq!(f.crate_frame.as_deref(), Some("/src/src/parse.c:77"));
    }

    #[test]
    fn no_crate_frame_when_everything_is_harness() {
        let out = "\
==1==ERROR: AddressSanitizer: heap-use-after-free on address 0x1
    #0 0x1 in LLVMFuzzerTestOneInput /out/build/harness_0001.c:5:3
";
        let f = CDialect::new().fault(out).unwrap();
        assert!(f.crate_frame.is_none(), "只有 harness 帧 → 不算库缺陷");
        assert!(!f.looks_like_library_fault());
    }

    #[test]
    fn plain_signal_without_sanitizer_is_signal_class() {
        let out = "INFO: Running with entropic power schedule\n==1234== ERROR: libFuzzer: deadly signal\n";
        let f = CDialect::new().fault(out).expect("信号也算崩溃");
        assert_eq!(f.class, FaultClass::Signal);
        assert!(!f.class.is_hard_evidence());
    }

    #[test]
    fn ubsan_runtime_error_is_undefined_not_memory() {
        let out = "src/x.c:10:3: runtime error: signed integer overflow: 2147483647 + 1\n";
        let f = CDialect::new().fault(out).expect("UBSan 也算崩溃");
        assert_eq!(f.class, FaultClass::Undefined);
    }

    #[test]
    fn clean_run_yields_none() {
        assert!(CDialect::new()
            .fault("INFO: Loaded 1 modules\nDone 100000 runs in 2 second(s)\n")
            .is_none());
    }

    #[test]
    fn contracted_is_always_false() {
        let f = CDialect::new().fault(ASAN_HEAP_OOB).unwrap();
        assert!(!CDialect::new().contracted(&f), "C 没有文档承诺，不得降级");
    }

    #[test]
    fn frame_without_debug_info_has_no_anchor() {
        let out = "\
==1==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x1
    #0 0x55d2c1a2b3c0 (/out/build/fuzz_0001+0x1cd441)
    #1 0x55d2c1a2b3d0 (/out/build/fuzz_0001+0x1cd442)
";
        let f = CDialect::new().fault(out).unwrap();
        assert!(f.anchor.is_none(), "没开 -g 时取不到锚点，不能瞎猜");
        assert!(f.crate_frame.is_none());
    }

    #[test]
    fn address_like_token_is_not_mistaken_for_an_anchor() {
        assert_eq!(split_file_line("0x55d2c1a2b3c0"), None);
        assert_eq!(split_file_line("/a/b.c:12"), Some("/a/b.c:12".to_string()));
        assert_eq!(split_file_line("/a/b.cc:12:5"), Some("/a/b.cc:12".to_string()));
    }

    #[test]
    fn dialect_id_is_c() {
        assert_eq!(CDialect::new().id(), "c");
    }
}
