//! 进程自称判定：锁活性与 coverage 自调用都靠它。
//!
//! 两个调用点：`main.rs` 抢 `.faio.lock` 前判"这个 pid 是不是本工具"（防 pid 复用），
//! 以及 `orchestrator` 判"当前进程是不是 CLI 二进制"（决定要不要自调用 `coverage`）。
//! 写死单名会让改名/改二进制名静默退化（锁被自己当成别人的锁 / coverage 前置被跳过），
//! 所以名字集中在这里维护一份。
//!
//! **只认当前名字，不认改名前的旧名**（2026-11-27 用户裁决：不做兼容）。
//! 改二进制名时，`Cargo.toml` 的 `[[bin]]` 与这里必须同批改。

/// 本工具的可执行文件名。
///
/// `fuzz-all-in-one` 是安装期软链的名字（`ln -sf faio fuzz-all-in-one`），
/// 通过它启动时 `comm` 就是这个名字，所以也必须认。
pub const BINARY_NAMES: &[&str] = &["faio", "fuzz-all-in-one"];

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
/// 只看每个 token 的 basename：`/home/wlk/runs/x/.run/faio` → `faio`。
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
        // 后缀规则覆盖包名形态（`faio-cli`），不需要单独列一项
        assert!(exe_name_is_ours("faio-cli"));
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
        let snapshot = "/home/wlk/runs/tcpreplay-1/.run/faio\0agent-round\0--out\0/tmp/x\0";
        assert!(cmdline_is_ours(snapshot));
        let rebuilt = "/home/wlk/fuzz-all-in-one/target/release/faio\0campaign\0";
        assert!(cmdline_is_ours(rebuilt));
        let fuzzer = "/home/wlk/runs/x/r1/fuzzers/fuzzer_0001/harness_0001\0-max_total_time=60\0";
        assert!(!cmdline_is_ours(fuzzer));
        assert!(!cmdline_is_ours(""));
    }
}
