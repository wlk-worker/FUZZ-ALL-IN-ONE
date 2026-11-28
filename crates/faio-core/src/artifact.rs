//! artifact 名称分类的**唯一口径**。
//!
//! 崩溃证据的计数有三处读者（artifact 上限、`crash_fingerprints.json` 的 `inputs`、
//! `round_outcome.crash_inputs`）。它们曾经各写一份前缀表：账本只数 `crash-`+`leak-`，
//! 报告数五类，上限又只认两类 —— 同一轮会给出互相矛盾的"输入数"。
//!
//! 两类语义必须分开命名：
//! - **崩溃证据**（[`is_crash_evidence`]）：`crash-` / `leak-` / `timeout-` / `oom-` /
//!   `seed_`。进确认链路与报告口径。
//! - **洪泛证据**（[`is_flood_evidence`]）：只有 `crash-` / `leak-`。它是"同一个崩溃
//!   反复撞"的判据；`oom-`/`timeout-` 是合法的资源型探索面，按它们停链就是误伤。
//!
//! `slow-unit-` 两类都不算：它不是崩溃，是性能信号，有单独的通道记账。

/// 是否算"崩溃类证据"（进确认/账本/报告口径）。
pub fn is_crash_evidence(name: &str) -> bool {
    is_flood_evidence(name)
        || name.starts_with("timeout-")
        || name.starts_with("oom-")
        || name.starts_with("seed_")
}

/// 是否算"洪泛证据"（artifact 上限的唯一分子）。
pub fn is_flood_evidence(name: &str) -> bool {
    name.starts_with("crash-") || name.starts_with("leak-")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crash_evidence_covers_resource_and_seed_kinds() {
        for n in [
            "crash-0011",
            "leak-0011",
            "timeout-0011",
            "oom-0011",
            "seed_abc",
        ] {
            assert!(is_crash_evidence(n), "{n} 应算崩溃证据");
        }
        // 性能信号与账本不算证据（账本曾被当成一条崩溃，报出 619）
        for n in [
            "slow-unit-0011",
            "suspected_crashes.json",
            "crash_fingerprints.json",
            "artifact_cap_0004.json",
        ] {
            assert!(!is_crash_evidence(n), "{n} 不算崩溃证据");
        }
    }

    #[test]
    fn flood_evidence_is_only_crash_and_leak() {
        assert!(is_flood_evidence("crash-1"));
        assert!(is_flood_evidence("leak-1"));
        // 资源型探索不能用来停链
        assert!(!is_flood_evidence("oom-1"));
        assert!(!is_flood_evidence("timeout-1"));
        assert!(!is_flood_evidence("seed_x"));
        assert!(!is_flood_evidence("slow-unit-1"));
    }
}
