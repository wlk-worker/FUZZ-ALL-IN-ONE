//! Rust 覆盖率采集：命令构造、插桩产物定位、demangle 工具解析。
//!
//! 为什么单独成文件（2026-11-28 布局收口）：这些是**语言知识**（`cargo +nightly fuzz
//! coverage`、rustup 的 llvm-tools 路径、`rustfilt`）。C 侧的同类知识在
//! `lang/c/coverage.rs`；`coverage_cmd` 只保留"取语料 → 逐槽跑 → 汇总分母"的编排。

use std::path::{Path, PathBuf};

/// rustup 的 llvm-tools 目录（`llvm-cov` / `llvm-profdata` 在这里）。
///
/// `LLVM_BIN` 显式覆盖优先；否则扫 `~/.rustup/toolchains/*/lib/rustlib/<triple>/bin`。
pub fn llvm_bin_dir() -> Option<PathBuf> {
    if let Ok(dir) = std::env::var("LLVM_BIN") {
        let p = PathBuf::from(dir);
        if p.join("llvm-cov").is_file() {
            return Some(p);
        }
    }
    let base = PathBuf::from(std::env::var("HOME").ok()?).join(".rustup/toolchains");
    let it = std::fs::read_dir(&base).ok()?;
    for e in it.flatten() {
        let cand = e
            .path()
            .join("lib/rustlib/x86_64-unknown-linux-gnu/bin");
        if cand.join("llvm-cov").is_file() {
            return Some(cand);
        }
    }
    None
}

/// `cargo fuzz coverage` 的命令行（语料目录直接作位置参数，不复制）。
pub fn coverage_command(llvm: &Path, corpus: &Path, target: &str) -> String {
    format!(
        "RUSTFLAGS='-Zcoverage-options=branch' PATH='{}':$PATH cargo +nightly fuzz coverage {target} {}",
        llvm.display(),
        corpus.display()
    )
}

/// `rustfilt` 的绝对路径（`RUSTFILT` → `~/.cargo/bin` → `PATH`）。
///
/// 为什么显式解析：`llvm-cov export` 的 `name` 是 v0 mangled，而 `-Xdemangler`
/// 对 export 不生效，必须整段 JSON 过一遍 rustfilt；ff 可能从非登录 shell 启动，
/// PATH 里没有 `~/.cargo/bin`。
pub fn rustfilt_path() -> Option<PathBuf> {
    if let Some(path) = std::env::var_os("RUSTFILT") {
        let path = PathBuf::from(path);
        if path.is_file() {
            return Some(path);
        }
    }
    if let Some(home) = std::env::var_os("HOME") {
        let path = PathBuf::from(home).join(".cargo/bin/rustfilt");
        if path.is_file() {
            return Some(path);
        }
    }
    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path)
        .map(|dir| dir.join("rustfilt"))
        .find(|candidate| candidate.is_file())
}

/// `llvm-cov export` 的命令行（含 demangle 管道）。
/// 导出到**文件**而不是 stdout：`llvm-cov export` 的 JSON 可达十几 MB，
/// 而 runner 有 8MB 有界读（头尾各 4MB + 截断标记）→ 拼出来的 JSON 必然非法
/// （tquic 实测：17.8MB → `expected ident at line 2 column 0`）。
pub fn export_command(llvm: &Path, profdata: &Path, covbin: &Path, out: &Path) -> String {
    let demangle = match rustfilt_path() {
        Some(path) => format!(" | '{}'", path.display()),
        None => {
            tracing::warn!(
                "rustfilt 未找到（cargo install rustfilt）：函数名保持 mangled，API 匹配可能退化"
            );
            String::new()
        }
    };
    format!(
        "'{}' export --instr-profile='{}' '{}' -format=text{} > '{}'",
        llvm.join("llvm-cov").display(),
        profdata.display(),
        covbin.display(),
        demangle,
        out.display()
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn coverage_command_keeps_corpus_as_positional_and_branch_flag() {
        let cmd = coverage_command(
            Path::new("/opt/llvm/bin"),
            Path::new("/r/fuzzers/fuzzer_0001/corpus"),
            "harness_0001",
        );
        assert!(cmd.contains("-Zcoverage-options=branch"), "{cmd}");
        assert!(cmd.contains("cargo +nightly fuzz coverage harness_0001"), "{cmd}");
        assert!(cmd.contains("/r/fuzzers/fuzzer_0001/corpus"), "{cmd}");
        assert!(cmd.contains("PATH='/opt/llvm/bin':$PATH"), "{cmd}");
    }

    #[test]
    fn export_command_quotes_paths() {
        let cmd = export_command(
            Path::new("/opt/llvm/bin"),
            Path::new("/src/fuzz/coverage/h/coverage.profdata"),
            Path::new("/src/fuzz/target/t/coverage/h"),
            Path::new("/tmp/out.json"),
        );
        assert!(cmd.contains("--instr-profile='/src/fuzz/coverage/h/coverage.profdata'"), "{cmd}");
        assert!(cmd.contains("'/src/fuzz/target/t/coverage/h'"), "{cmd}");
        assert!(cmd.contains("-format=text"), "{cmd}");
        assert!(cmd.contains("> '/tmp/out.json'"), "必须重定向到文件（绕开 8MB 截断）：{cmd}");
    }
}
