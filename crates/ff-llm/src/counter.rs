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

    /// 当前累计 token 数。
    pub fn get(&self) -> u64 {
        self.used.load(Ordering::Relaxed)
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
