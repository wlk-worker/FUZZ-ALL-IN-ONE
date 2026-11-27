//! 进程自称判定：**改名后仍要认出旧名字**。
//!
//! 锁的陈旧判定（`faio-cli` 抢 `.faio.lock` 前先看这个 pid 是不是本工具）与
//! coverage digest 的自调用判定（"当前进程是不是 CLI 二进制"）都依赖这句话。
//! 一旦把名字写死成某一个字面量，改名就会静默退化：锁可能被第二个进程抢走并
//! 并发写同一个 run root，或者 coverage 前置被悄悄跳过 —— 两种都不报错。
//!
//! 所以名字只在这里维护一份，且**保留历史名字**：历史 base 的 `.run/` 快照、
//! 旧的 `.ff.lock` 里记的都是改名前的 `ff-cli`。

/// 本工具用过的可执行文件名（新名在前；旧名用于识别历史进程与历史 base）。
pub const BINARY_NAMES: &[&str] = &["faio", "faio-cli", "fuzz-all-in-one", "ff-cli"];

/// `comm`（内核会截断到 15 字符）或可执行文件名是否属于本工具。
///
/// 允许后缀（`-` 或 `.`）是因为快照/临时副本叫 `faio.tmp.1234`、`faio-cli` 等。
pub fn exe_name_is_ours(name: &str) -> bool {
    let name = name.trim();
    if name.is_empty() {
        return false;
    }
    BINARY_NAMES.iter().any(|own| {
        name == *own
            || name
                .strip_prefix(own)
                .is_some_and(|rest| rest.starts_with('-') || rest.starts_with('.'))
    })
}

/// `cmdline`（`/proc/<pid>/cmdline`，NUL 分隔）里是否有本工具的可执行文件。
///
/// 只看每个 token 的 basename：`/home/wlk/runs/x/.run/ff-cli` → `ff-cli`。
pub fn cmdline_is_ours(cmdline: &str) -> bool {
    cmdline.split('\0').any(|token| {
        let token = token.trim();
        if token.is_empty() {
            return false;
        }
        let base = token.rsplit('/').next().unwrap_or(token);
        exe_name_is_ours(base)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_and_versioned_names_are_ours() {
        assert!(exe_name_is_ours("faio"));
        // comm 带换行（/proc/<pid>/comm 的读取结果）
        assert!(exe_name_is_ours("faio\n"));
        assert!(exe_name_is_ours("faio-cli"));
        // 改名前的名字：历史进程/历史锁里是它
        assert!(exe_name_is_ours("ff-cli"));
        // 自调用快照与临时副本
        assert!(exe_name_is_ours("faio.tmp.1234"));
        assert!(exe_name_is_ours("fuzz-all-in-one"));
    }

    #[test]
    fn other_binaries_are_not_ours() {
        assert!(!exe_name_is_ours(""));
        assert!(!exe_name_is_ours("harness_0001"));
        // 只是子串，不是我们
        assert!(!exe_name_is_ours("faiocli"));
        assert!(!exe_name_is_ours("my-faio"));
        assert!(!exe_name_is_ours("faio2"));
    }

    #[test]
    fn cmdline_is_matched_by_basename() {
        let snapshot = "/home/wlk/runs/tcpreplay-1/.run/ff-cli\0agent-round\0--out\0/tmp/x\0";
        assert!(cmdline_is_ours(snapshot));
        let rebuilt = "/home/wlk/fuzz-all-in-one/target/release/faio\0campaign\0";
        assert!(cmdline_is_ours(rebuilt));
        let fuzzer = "/home/wlk/runs/x/r1/fuzzers/fuzzer_0001/harness_0001\0-max_total_time=60\0";
        assert!(!cmdline_is_ours(fuzzer));
        assert!(!cmdline_is_ours(""));
    }
}
