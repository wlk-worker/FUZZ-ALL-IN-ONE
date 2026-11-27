//! 环境变量改名兼容：`FF_*` / `RUSTFUZZ_*` → `FAIO_*`。
//!
//! 2026-11-27 产品改名（RustFuzz → FUZZ-ALL-IN-ONE，前缀 `ff` → `faio`）后，
//! 所有读取点用 `FAIO_*`。用户 `.env`、历史脚本、部署 secret 里可能还写着旧名。
//! 旧名读不到时**静默回落到默认值**是最难查的一类故障（行为变了但零报错），
//! 所以进程启动时做**单向映射**：旧名存在且新名缺失时补上新名。
//!
//! 旧名不删除：子进程里若有旧代码/旧工具仍可读；映射是纯增量。
//!
//! 本模块只读写进程环境（`std::env`），没有文件/网络 I/O；告警由调用方打印，
//! 避免让 `faio-core` 依赖 `tracing`。

/// 旧前缀（`FF_` 是原缩写；`RUSTFUZZ_` 是初代产品名留下的 LLM 变量）。
pub const LEGACY_PREFIXES: &[&str] = &["FF_", "RUSTFUZZ_"];

/// 新前缀。
pub const PREFIX: &str = "FAIO_";

/// 映射结果（供调用方打一条告警）。
#[derive(Debug, Default, Clone)]
pub struct AliasReport {
    /// 本次补上的新键名（已排序）。
    pub mapped: Vec<String>,
}

impl AliasReport {
    pub fn is_empty(&self) -> bool {
        self.mapped.is_empty()
    }
}

/// `FF_LOG_CAP` → `Some("FAIO_LOG_CAP")`；`RUSTFUZZ_LLM_API_KEY` → `Some("FAIO_LLM_API_KEY")`。
///
/// 不是旧前缀（`PATH`、`FFZ_SLOT`、`FAIO_LOG_CAP`）或前缀后面为空（`FF_`）时返回 `None`。
pub fn map_key(key: &str) -> Option<String> {
    for prefix in LEGACY_PREFIXES {
        if let Some(rest) = key.strip_prefix(prefix) {
            if rest.is_empty() {
                return None;
            }
            return Some(format!("{PREFIX}{rest}"));
        }
    }
    None
}

/// 扫一遍进程环境，把缺失的新名字从旧名字补上。
pub fn install() -> AliasReport {
    let mut pending: Vec<(String, std::ffi::OsString)> = Vec::new();
    for (key, value) in std::env::vars_os() {
        let Some(key) = key.to_str() else {
            continue;
        };
        let Some(new_key) = map_key(key) else {
            continue;
        };
        // 新名优先：用户显式给出的新名永远不被旧名覆盖。
        if std::env::var_os(&new_key).is_some() {
            continue;
        }
        pending.push((new_key, value));
    }
    let mut mapped = Vec::with_capacity(pending.len());
    for (new_key, value) in pending {
        std::env::set_var(&new_key, &value);
        mapped.push(new_key);
    }
    mapped.sort();
    AliasReport { mapped }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 环境是进程级的，测试必须串行改它。
    static ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    #[test]
    fn keys_map_by_prefix() {
        assert_eq!(map_key("FF_LOG_CAP").as_deref(), Some("FAIO_LOG_CAP"));
        assert_eq!(
            map_key("RUSTFUZZ_LLM_API_KEY").as_deref(),
            Some("FAIO_LLM_API_KEY")
        );
        assert_eq!(
            map_key("RUSTFUZZ_LLM_BASE_URL").as_deref(),
            Some("FAIO_LLM_BASE_URL")
        );
    }

    #[test]
    fn unrelated_keys_do_not_map() {
        // 已经新名字
        assert_eq!(map_key("FAIO_LOG_CAP"), None);
        // C 运行时 ABI 前缀（FFZ_）不是 FF_*，不能误映射
        assert_eq!(map_key("FFZ_SLOT"), None);
        // 裸前缀
        assert_eq!(map_key("FF_"), None);
        assert_eq!(map_key("RUSTFUZZ_"), None);
        assert_eq!(map_key("PATH"), None);
        assert_eq!(map_key("OPENAI_API_KEY"), None);
    }

    #[test]
    fn install_fills_missing_new_keys_only() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let tag = std::process::id();
        let legacy = format!("FF_UNIT_TEST_ALIAS_{tag}");
        let missing = format!("FAIO_UNIT_TEST_ALIAS_{tag}");
        // 新名缺失 → 从旧名补上
        std::env::remove_var(&missing);
        std::env::set_var(&legacy, "42");
        let report = install();
        assert_eq!(std::env::var(&missing).ok().as_deref(), Some("42"));
        assert!(report.mapped.contains(&missing), "{:?}", report.mapped);
        // 旧名仍然在（单向映射，不删旧名）
        assert_eq!(std::env::var(&legacy).ok().as_deref(), Some("42"));

        // 新名已存在 → 不被旧名覆盖
        let legacy2 = format!("RUSTFUZZ_UNIT_TEST_ALIAS_{tag}");
        let new2 = format!("FAIO_UNIT_TEST_ALIAS_{tag}");
        std::env::set_var(&legacy2, "legacy");
        std::env::set_var(&new2, "explicit");
        let _ = install();
        assert_eq!(std::env::var(&new2).ok().as_deref(), Some("explicit"));

        std::env::remove_var(&legacy);
        std::env::remove_var(&missing);
        std::env::remove_var(&legacy2);
        std::env::remove_var(&new2);
    }
}
