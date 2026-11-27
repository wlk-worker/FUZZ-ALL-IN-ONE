//! 崩溃方言：把「一段崩溃输出」翻译成结构化 `Fault`。
//!
//! 为什么需要它：Rust 的判据锚定在 `panicked at file:line` 上，而 C/C++ 的
//! 崩溃是 ASan 报告或信号。`triage` 的机制（3 次重放、确定性、Candidate
//! 不许吞崩溃）是语言无关的，但它取锚点、判「崩在 harness 还是库」的方式
//! 是语言相关的——这就是本 trait 要抽出来的那一层。

use std::fmt;

/// 内存错误的细分类（ASan 报告里的类型名）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemoryFault {
    HeapBufferOverflow,
    StackBufferOverflow,
    /// 使用点与对象生命周期错位（对象在 harness 的栈帧里，使用点在其作用域外）。
    /// 2026-11-26 复核：这一类原本落到 `Unknown`，于是"不算硬证据"的原因是错的；
    /// 它的对象归属帧（`located in stack of thread`）能直接判 harness 缺陷。
    StackUseAfterScope,
    /// 向下越界（与 `stack-buffer-overflow` 对称）。
    StackBufferUnderflow,
    GlobalBufferOverflow,
    /// 落在同一分配对象内部的越界——ASan 默认**不报**，需要 `detect_container_overflow`
    IntraObjectOverflow,
    UseAfterFree,
    DoubleFree,
    InvalidFree,
    UseOfUninitialized,
    MemoryLeak,
    Unknown,
}

impl MemoryFault {
    /// 从 ASan 报告的错误行解析。
    ///
    /// 只认确定的映射；不认识的一律 `Unknown`，**不猜**。
    pub fn parse(report: &str) -> Option<Self> {
        // ASan 的错误行形如：
        //   ==1234==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x...
        //   SUMMARY: AddressSanitizer: heap-use-after-free ...
        let lower = report.to_ascii_lowercase();
        if !lower.contains("addresssanitizer")
            && !lower.contains("memorysanitizer")
            && !lower.contains("leaksanitizer")
        {
            return None;
        }
        // 顺序要紧：`use-after-free` 不能先被 `heap-buffer-overflow` 之类截走，
        // 但两者互不包含，按最长优先把 `heap-buffer-overflow` 放前面没有副作用。
        let table: &[(&str, MemoryFault)] = &[
            ("heap-buffer-overflow", MemoryFault::HeapBufferOverflow),
            ("stack-buffer-overflow", MemoryFault::StackBufferOverflow),
            ("stack-use-after-scope", MemoryFault::StackUseAfterScope),
            ("stack-buffer-underflow", MemoryFault::StackBufferUnderflow),
            ("global-buffer-overflow", MemoryFault::GlobalBufferOverflow),
            ("intra-object-overflow", MemoryFault::IntraObjectOverflow),
            ("heap-use-after-free", MemoryFault::UseAfterFree),
            ("double-free", MemoryFault::DoubleFree),
            ("attempting free on address which was not malloc", MemoryFault::InvalidFree),
            ("use-of-uninitialized-value", MemoryFault::UseOfUninitialized),
            ("memory leak", MemoryFault::MemoryLeak),
        ];
        for (needle, kind) in table {
            if lower.contains(needle) {
                return Some(*kind);
            }
        }
        Some(MemoryFault::Unknown)
    }

    /// 写进报告的名字（稳定，不随 ASan 文案变）。
    pub fn name(self) -> &'static str {
        match self {
            MemoryFault::HeapBufferOverflow => "heap-buffer-overflow",
            MemoryFault::StackBufferOverflow => "stack-buffer-overflow",
            MemoryFault::StackUseAfterScope => "stack-use-after-scope",
            MemoryFault::StackBufferUnderflow => "stack-buffer-underflow",
            MemoryFault::GlobalBufferOverflow => "global-buffer-overflow",
            MemoryFault::IntraObjectOverflow => "intra-object-overflow",
            MemoryFault::UseAfterFree => "use-after-free",
            MemoryFault::DoubleFree => "double-free",
            MemoryFault::InvalidFree => "invalid-free",
            MemoryFault::UseOfUninitialized => "use-of-uninitialized-value",
            MemoryFault::MemoryLeak => "memory-leak",
            MemoryFault::Unknown => "unknown-memory-fault",
        }
    }
}

impl fmt::Display for MemoryFault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// 一次崩溃的类别。这是 `triage` 的输入，不是它的判据。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FaultClass {
    /// sanitizer 报的内存错误（硬证据）
    MemorySafety(MemoryFault),
    /// 非内存的未定义行为（整数溢出、非法移位…）
    Undefined,
    /// 进程收到信号且没有 sanitizer 报告
    Signal,
    /// 超时 / OOM
    Resource,
    /// 说不清
    Unknown,
}

impl FaultClass {
    pub fn name(self) -> &'static str {
        match self {
            FaultClass::MemorySafety(m) => m.name(),
            FaultClass::Undefined => "undefined-behavior",
            FaultClass::Signal => "signal",
            FaultClass::Resource => "resource-exhaustion",
            FaultClass::Unknown => "unknown",
        }
    }

    /// 能否独立作为"硬证据"（不需要 oracle 或文档契约）。
    ///
    /// 只有 sanitizer 报的内存错误算。`Signal` 不等于内存错误——它可能只是
    /// harness 自己解引用空指针。
    pub fn is_hard_evidence(self) -> bool {
        match self {
            // **`MemorySafety(Unknown)` 不算硬证据**（2026-11-19 评审 P0）：
            // 它的语义是"ASan 说这里崩了，但说不出是哪一类"——
            // 例如 `SEGV on unknown address 0x40`，这既可能是库的越界，
            // 也可能是**调用方在非法状态上调用 API**。
            //
            // 实测后果：85 份 triage.json 里 library-bug 26 条，
            // 其中 18 条是 Unknown-memory-fault(SEGV)、6 条是 harness 泄漏，
            // 真阳性只有 2 条（都是注入靶子的**带类型** buffer overflow）。
            // 把 Unknown 当硬证据 → 误报率 ~92%。
            //
            // 真正的硬证据 = ASan 说出了**具体类型**（heap/UAF/double-free…）。
            FaultClass::MemorySafety(MemoryFault::Unknown) => false,
            // 泄漏同理：LSan 的分配点大多在 harness（没 free），不是库缺陷
            FaultClass::MemorySafety(MemoryFault::MemoryLeak) => false,
            FaultClass::MemorySafety(_) => true,
            _ => false,
        }
    }
}

impl fmt::Display for FaultClass {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// 一次崩溃的结构化描述。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fault {
    pub class: FaultClass,
    /// 栈顶锚点 `path:line`（能从帧里解析出来才有）
    pub anchor: Option<String>,
    /// 第一个落在目标源码里的帧
    pub crate_frame: Option<String>,
    /// 一行摘要（写进报告）
    pub summary: String,
}

impl Fault {
    pub fn new(class: FaultClass, summary: impl Into<String>) -> Self {
        Self {
            class,
            anchor: None,
            crate_frame: None,
            summary: summary.into(),
        }
    }

    pub fn with_anchor(mut self, anchor: impl Into<String>) -> Self {
        self.anchor = Some(anchor.into());
        self
    }

    pub fn with_crate_frame(mut self, frame: impl Into<String>) -> Self {
        self.crate_frame = Some(frame.into());
        self
    }

    /// 是否可当作"库缺陷"的候选：有 crate 帧，且类别够硬或至少不是说不清。
    pub fn looks_like_library_fault(&self) -> bool {
        self.crate_frame.is_some() && !matches!(self.class, FaultClass::Unknown)
    }
}

/// 崩溃方言：把语言特有的崩溃输出翻译成 [`Fault`]。
///
/// `Rust` 的实现保持现有 `panic_table` + `panicked at` 判据不变；
/// `C` 的实现解析 ASan/UBSan 报告与信号。
pub trait CrashDialect: Send + Sync {
    /// 语言 id，与 `HarnessShape::id()` 对齐。
    fn id(&self) -> &'static str;

    /// 从一次运行的完整输出里解析崩溃；没有崩溃返回 `None`。
    fn fault(&self, output: &str) -> Option<Fault>;

    /// 这一帧是否属于 harness（而不是被测库）。
    ///
    /// `triage` 用它在「库违约」和「harness 违约」之间划界。
    fn in_harness(&self, frame: &str) -> bool;

    /// 这一帧是否**落在被测源码里**（默认 `false` = fail-closed）。
    ///
    /// 为什么放在 trait 上：triage 拿到的是 `&dyn CrashDialect`，
    /// 但要判"assert 行里的路径是不是库自己的"就必须问方言。
    /// 默认 false 保证：没实现的方言不会凭空指认库。
    fn owned(&self, _frame: &str) -> bool {
        false
    }

    /// 该崩溃是否落在**库明文承诺**的位置（Rust 的 `# Panics` 文档）。
    ///
    /// C 没有等价物，默认 `false`——即所有 C 崩溃都按 candidate 处理，
    /// 不会被"文档说会 panic"降级成 harness 错误。
    fn contracted(&self, _fault: &Fault) -> bool {
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_heap_buffer_overflow() {
        let report = "==1==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x6020000000d0";
        assert_eq!(
            MemoryFault::parse(report),
            Some(MemoryFault::HeapBufferOverflow)
        );
    }

    #[test]
    fn parses_use_after_free_from_summary() {
        let report = "SUMMARY: AddressSanitizer: heap-use-after-free /src/x.c:12:5 in foo";
        assert_eq!(MemoryFault::parse(report), Some(MemoryFault::UseAfterFree));
    }

    #[test]
    fn parses_double_free_and_uninitialized() {
        assert_eq!(
            MemoryFault::parse("AddressSanitizer: attempting double-free on 0x1"),
            Some(MemoryFault::DoubleFree)
        );
        assert_eq!(
            MemoryFault::parse("MemorySanitizer: use-of-uninitialized-value"),
            Some(MemoryFault::UseOfUninitialized)
        );
    }

    #[test]
    fn unrecognized_asan_kind_is_unknown_not_guessed() {
        assert_eq!(
            MemoryFault::parse("AddressSanitizer: something brand new"),
            Some(MemoryFault::Unknown)
        );
    }

    #[test]
    fn non_sanitizer_text_yields_none() {
        assert_eq!(MemoryFault::parse("plain segfault, no sanitizer"), None);
    }

    #[test]
    fn signal_is_not_hard_evidence() {
        assert!(!FaultClass::Signal.is_hard_evidence());
        assert!(!FaultClass::Undefined.is_hard_evidence());
        assert!(FaultClass::MemorySafety(MemoryFault::HeapBufferOverflow).is_hard_evidence());
    }

    #[test]
    fn fault_names_are_stable() {
        assert_eq!(
            FaultClass::MemorySafety(MemoryFault::HeapBufferOverflow).name(),
            "heap-buffer-overflow"
        );
        assert_eq!(FaultClass::Signal.name(), "signal");
        assert_eq!(MemoryFault::Unknown.name(), "unknown-memory-fault");
    }

    #[test]
    fn library_fault_needs_crate_frame_and_known_class() {
        let f = Fault::new(FaultClass::Signal, "segv");
        assert!(!f.looks_like_library_fault(), "无 crate 帧不算库缺陷");

        let f = f.with_crate_frame("/src/x.c:12");
        assert!(f.looks_like_library_fault());

        let f = Fault::new(FaultClass::Unknown, "?").with_crate_frame("/src/x.c:12");
        assert!(!f.looks_like_library_fault(), "Unknown 类别不算");
    }

    #[test]
    fn default_contracted_is_false() {
        struct D;
        impl CrashDialect for D {
            fn id(&self) -> &'static str {
                "c"
            }
            fn fault(&self, _o: &str) -> Option<Fault> {
                None
            }
            fn in_harness(&self, _f: &str) -> bool {
                false
            }
        }
        let f = Fault::new(FaultClass::Signal, "x");
        assert!(!D.contracted(&f), "C 没有文档契约，默认不得降级");
    }
}
