//! 进程结局码的**单一语义**（零 I/O）。
//!
//! 2026-11-24 验收发现同一个 FPE 输入被两条重放路径记成两种结局：
//! triage 记 `exit=1`（ASan 把信号转成 exit 1），findings 账本记 `exit=-1`
//! （gdb 路径硬编码），而 `-1` 在 triage 判据里是"基础设施失败"——证据门只认
//! 其中一种，真实缺陷永远晋升不了。约定必须只有一处：
//!
//! - `Exited(c)`   → `c`；
//! - `Signaled(n)` → `-n`（信号致死永不是基础设施失败）；
//! - 基础设施失败（spawn 失败 / 超时 / 找不到 / 被 kill）用固定码；
//! - [`CRASH_UNSPECIFIED`]：确定崩了但拿不到具体结局（gdb 路径）。
//!
//! [`is_crash`] 是唯一判据；"`!= 0` 就算崩"或"排除若干魔法数字"的实现都必须改用它。

/// 拿不到结局（既无退出码也无信号 / 重放自身失败）。
pub const UNKNOWN: i32 = -1;
/// 确定崩了，但证据来源（gdb）拿不到具体信号号。
pub const CRASH_UNSPECIFIED: i32 = -2;
/// `timeout(1)` 的约定码。
pub const TIMED_OUT: i32 = 124;
/// 不可执行。
pub const CANNOT_EXEC: i32 = 126;
/// 找不到命令。
pub const NOT_FOUND: i32 = 127;
/// 被 SIGKILL 回收（shell 约定 128+9）。
pub const KILLED: i32 = 137;

/// 信号号 → 结局码（负号，与"基础设施失败"的负码区分开）。
pub fn from_signal(signal: i32) -> i32 {
    -signal.abs()
}

/// 是否基础设施失败（不是目标的错误，不能算"崩了"）。
pub fn is_infra(code: i32) -> bool {
    matches!(code, UNKNOWN | TIMED_OUT | CANNOT_EXEC | NOT_FOUND | KILLED)
}

/// **唯一**崩溃判据：非 0 且不是基础设施失败。信号码（负数）算崩。
pub fn is_crash(code: i32) -> bool {
    code != 0 && !is_infra(code)
}

/// gdb 文案里的信号名（`SIGFPE` / `FPE` / `SIGSEGV` …）→ 信号号。
pub fn signal_from_name(name: &str) -> Option<i32> {
    let name = name.trim().trim_start_matches("SIG").to_ascii_uppercase();
    Some(match name.as_str() {
        "HUP" => 1,
        "INT" => 2,
        "QUIT" => 3,
        "ILL" => 4,
        "TRAP" => 5,
        "ABRT" => 6,
        "BUS" => 7,
        "FPE" => 8,
        "KILL" => 9,
        "USR1" => 10,
        "SEGV" => 11,
        "USR2" => 12,
        "PIPE" => 13,
        "ALRM" => 14,
        "TERM" => 15,
        "XCPU" => 24,
        "XFSZ" => 25,
        "SYS" => 31,
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crash_predicate_covers_signals_and_exits() {
        assert!(is_crash(1));
        assert!(is_crash(77));
        assert!(is_crash(from_signal(8))); // SIGFPE → -8
        assert!(is_crash(from_signal(11))); // SIGSEGV → -11
        assert!(is_crash(CRASH_UNSPECIFIED));
        assert!(!is_crash(0));
        for infra in [UNKNOWN, TIMED_OUT, CANNOT_EXEC, NOT_FOUND, KILLED] {
            assert!(!is_crash(infra), "infra {infra} 不能算崩");
        }
    }

    #[test]
    fn signal_names_map_to_numbers() {
        assert_eq!(signal_from_name("SIGFPE"), Some(8));
        assert_eq!(signal_from_name("segv"), Some(11));
        assert_eq!(signal_from_name("SIGABRT"), Some(6));
        assert_eq!(signal_from_name("SIGWHATEVER"), None);
        assert_eq!(from_signal(8), -8);
    }
}
