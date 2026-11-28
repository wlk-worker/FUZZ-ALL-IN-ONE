//! 本轮该用哪个 sanitizer：address / memory / thread 的轮转规则。
//!
//! 为什么要有（2026-11-28 复核 agent-136 的 Rust 改进第 2/6 项）：MSan 与 TSan
//! 在 nightly 上可用（cargo-fuzz `-s memory` 会自动加 `-Zbuild-std`），但**不能同时开**，
//! 而且各自只在特定证据形态下有意义。轮转规则把"什么时候换检测器"写成可复核的判据，
//! 而不是让 agent 每次猜一个。

/// 上一轮的证据形态（调用方从 `round_outcome.json` / `state/unsafe_gate.json` 填）。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PlanInput {
    /// 上一轮有没有崩溃证据（crashes / crash_inputs > 0）。
    pub had_crash: bool,
    /// 上一轮无守卫 unchecked 站点命中数。
    pub unguarded_hit: u64,
    /// 上一轮已经跑过哪个 sanitizer（`address` / `memory` / `thread`）。
    pub ran: Option<&'static str>,
}

/// 选择本轮的 sanitizer。规则按优先级排列，**确定性**：
///
/// 1. 有崩溃证据 → `address`：先把已有信号确认干净，不要换检测器稀释证据；
/// 2. 从没跑过 → `address`（ASan 是唯一有类型的内存错误检测器，永远先跑）；
/// 3. 跑过 address、**有** unsafe 覆盖但**零崩溃** → `memory`：
///    这种形态说明"进到了危险面但 ASan 没看见"，未初始化读是下一个最可能的分支；
/// 4. 跑过 memory、零崩溃、且 address 轮也无崩溃 → `thread`：
///    字节驱动面已扫过两遍仍无信号，换并发面；
/// 5. 其它 → `address`（fail-safe）。
pub fn plan(input: PlanInput) -> &'static str {
    if input.had_crash {
        return "address";
    }
    match input.ran {
        None => "address",
        Some("address") => {
            if input.unguarded_hit > 0 {
                "memory"
            } else {
                // 连危险面都没进去：换检测器没意义，先把可达性做出来。
                "address"
            }
        }
        Some("memory") => "thread",
        _ => "address",
    }
}

/// 渲染成 `state/sanitizer_plan.json` 的内容。
pub fn render(input: PlanInput) -> serde_json::Value {
    let chosen = plan(input);
    serde_json::json!({
        "schema_version": 1,
        "sanitizer": chosen,
        "input": {
            "had_crash": input.had_crash,
            "unguarded_hit": input.unguarded_hit,
            "ran": input.ran,
        },
        "why": match chosen {
            "memory" => "address 轮有 unsafe 覆盖但零崩溃 → 换 MSan 找未初始化读",
            "thread" => "address/memory 两轮零崩溃 → 换 TSan 找数据竞争",
            _ => "先跑 ASan（有崩溃或还没跑过）",
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crash_evidence_pins_address() {
        let p = plan(PlanInput {
            had_crash: true,
            unguarded_hit: 10,
            ran: Some("memory"),
        });
        assert_eq!(p, "address", "有崩溃证据时不许换检测器");
    }

    #[test]
    fn first_round_is_always_address() {
        assert_eq!(plan(PlanInput::default()), "address");
    }

    #[test]
    fn unsafe_coverage_without_crash_switches_to_memory() {
        let p = plan(PlanInput {
            had_crash: false,
            unguarded_hit: 3,
            ran: Some("address"),
        });
        assert_eq!(p, "memory");
    }

    #[test]
    fn zero_coverage_stays_on_address() {
        let p = plan(PlanInput {
            had_crash: false,
            unguarded_hit: 0,
            ran: Some("address"),
        });
        assert_eq!(p, "address", "连危险面都没进，换检测器没意义");
    }

    #[test]
    fn after_memory_comes_thread() {
        let p = plan(PlanInput {
            had_crash: false,
            unguarded_hit: 1,
            ran: Some("memory"),
        });
        assert_eq!(p, "thread");
    }

    #[test]
    fn render_carries_the_reason() {
        let v = render(PlanInput {
            had_crash: false,
            unguarded_hit: 2,
            ran: Some("address"),
        });
        assert_eq!(v["sanitizer"], "memory");
        assert!(v["why"].as_str().unwrap().contains("MSan"));
    }
}
