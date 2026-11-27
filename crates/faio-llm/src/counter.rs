//! token 计数。
//!
//! 以 `Arc<AtomicU64>` 实现：多个句柄共享同一计数，`Relaxed` 足够（只做汇总，
//! 不参与同步决策）。真实 HTTP 客户端与回放客户端都复用它。

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

/// 累计 prompt + completion token 的原子计数器。
///
/// `Clone` 共享同一份计数；`tokens_used()` 读取当前累计值。
#[derive(Debug, Clone, Default)]
pub struct TokenCounter {
    used: Arc<AtomicU64>,
    /// 已豁免的量（一次性成本，如 Builder 建库）：报告仍算进 `get()`，
    /// 但不计入本轮预算闸。
    exempt: Arc<AtomicU64>,
}

impl TokenCounter {
    /// 新建一个归零的计数器。
    pub fn new() -> Self {
        Self::default()
    }

    /// 累加一次调用的用量，返回累加后的总量。
    pub fn add(&self, prompt_tokens: u64, completion_tokens: u64) -> u64 {
        let delta = prompt_tokens.saturating_add(completion_tokens);
        let previous = self.used.fetch_add(delta, Ordering::Relaxed);
        previous.saturating_add(delta)
    }

    /// 当前累计 token 数（**真实用量**，报告用）。
    pub fn get(&self) -> u64 {
        self.used.load(Ordering::Relaxed)
    }

    /// 豁免 `n` 个 token：它们仍然算"用过"，但不再计入本轮预算闸。
    ///
    /// 用于每目标一次性的成本（Builder 建库）：它和本轮的 harness/coverage 抢额度
    /// 会把后者饿死（2026-11-14 jq 实测：Builder 62.8 万 / 上限 150 万 → 3 路 harness 全灭）。
    pub fn exempt(&self, n: u64) {
        self.exempt.fetch_add(n, Ordering::Relaxed);
    }

    /// 计入预算闸的用量 = 累计 − 豁免（下限 0）。
    pub fn billed(&self) -> u64 {
        self.used
            .load(Ordering::Relaxed)
            .saturating_sub(self.exempt.load(Ordering::Relaxed))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accumulates_and_shares_across_clones() {
        let counter = TokenCounter::new();
        assert_eq!(counter.get(), 0);

        assert_eq!(counter.add(10, 5), 15);
        let clone = counter.clone();
        assert_eq!(clone.add(1, 2), 18);
        assert_eq!(counter.get(), 18);
    }

    #[test]
    fn saturates_instead_of_overflowing() {
        let counter = TokenCounter::new();
        counter.add(u64::MAX, 1);
        assert_eq!(counter.get(), u64::MAX);
    }
}

#[cfg(test)]
mod exempt_tests {
    use super::*;

    #[test]
    fn exempt_removes_from_budget_but_not_from_report() {
        let c = TokenCounter::new();
        c.add(600, 400); // used = 1000
        assert_eq!(c.get(), 1000);
        assert_eq!(c.billed(), 1000);
        c.exempt(600); // 一次性成本
        assert_eq!(c.get(), 1000, "报告仍要显示真实用量");
        assert_eq!(c.billed(), 400, "预算闸只算剩下的");
        // 豁免超过用量时不 panic、不为负
        c.exempt(10_000);
        assert_eq!(c.billed(), 0);
    }
}
