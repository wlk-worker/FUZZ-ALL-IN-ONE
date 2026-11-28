//! Rust 侧构建产物的唯一布局。
//!
//! 这些路径必须**只有一处定义**：编译（`tool_rust`）、二进制定位（`lang`）、
//! 覆盖率（`coverage_cmd`）三边不一致时会出现两类静默错误：
//!
//! 1. 每边各编一份 target 目录，一轮 campaign 里做三次全量编译；
//! 2. 新鲜度校验只认其中一条路径，于是旧二进制被当成这一轮的产物
//!    （2026-11-28 实测：`tool_rust` 编到 `fuzz/target`，适配器指到
//!    `<ws>/target/faio-fuzz`，覆盖率又按 `fuzz/target` 找插桩产物）。
//!
//! `cargo fuzz build` 在 cwd 不在 `fuzz/` 时依赖 `CARGO_TARGET_DIR`；显式给出
//! `<crate>/fuzz/target` 既防宿主环境变量污染，又与 cargo-fuzz 的默认位置一致。
//! `cargo fuzz coverage` 自己给 cargo 传 `--target-dir`（`<cwd>/target/<triple>/coverage`），
//! 所以它的插桩产物位置**不受** `CARGO_TARGET_DIR` 影响，见 `coverage_binary`。

use std::path::{Path, PathBuf};

/// 宿主机 triple。libFuzzer 产物只按它构建。
pub const TRIPLE: &str = "x86_64-unknown-linux-gnu";

/// `<crate>/fuzz/target`：Rust 侧 fuzz 构建的唯一 target 目录。
pub fn target_dir(src: &Path) -> PathBuf {
    src.join("fuzz").join("target")
}

/// `<crate>/fuzz/target/<triple>/release`：`cargo fuzz build` 的产物目录。
pub fn release_dir(src: &Path) -> PathBuf {
    target_dir(src).join(TRIPLE).join("release")
}

/// libFuzzer 二进制：`<crate>/fuzz/target/<triple>/release/<bin>`。
pub fn binary(src: &Path, bin: &str) -> PathBuf {
    release_dir(src).join(bin)
}

/// 插桩二进制：`<crate>/fuzz/target/<triple>/coverage/<triple>/release/<bin>`。
///
/// 这一层 `coverage/` 是 cargo-fuzz 为覆盖率构建单独开的 profile 目录，位置固定
/// （`project.rs::target_dir`：coverage 构建时 `--target-dir <cwd>/target/<triple>/coverage`）。
pub fn coverage_binary(src: &Path, bin: &str) -> PathBuf {
    target_dir(src)
        .join(TRIPLE)
        .join("coverage")
        .join(TRIPLE)
        .join("release")
        .join(bin)
}

/// profdata 目录：`<crate>/fuzz/coverage/<bin>`。
///
/// 按 fuzz 工程目录（不是 target 目录）推导：cargo-fuzz 的 `coverage_for()` 固定写
/// `<fuzz_dir>/coverage/<target>/coverage.profdata`。
pub fn coverage_dir(src: &Path, bin: &str) -> PathBuf {
    src.join("fuzz").join("coverage").join(bin)
}

/// profdata 文件：`<crate>/fuzz/coverage/<bin>/coverage.profdata`。
pub fn profdata(src: &Path, bin: &str) -> PathBuf {
    coverage_dir(src, bin).join("coverage.profdata")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn release_binary_lives_under_fuzz_target() {
        let src = Path::new("/w/arrayvec");
        assert_eq!(
            binary(src, "harness_0001"),
            Path::new("/w/arrayvec/fuzz/target/x86_64-unknown-linux-gnu/release/harness_0001")
        );
        // target_dir 必须是 release 的前缀：判新鲜度/删旧产物都用它。
        assert!(release_dir(src).starts_with(target_dir(src)));
    }

    #[test]
    fn coverage_binary_and_profdata_match_cargo_fuzz_layout() {
        let src = Path::new("/w/arrayvec");
        assert_eq!(
            coverage_binary(src, "harness_0001"),
            Path::new(
                "/w/arrayvec/fuzz/target/x86_64-unknown-linux-gnu/coverage/x86_64-unknown-linux-gnu/release/harness_0001"
            )
        );
        assert_eq!(
            profdata(src, "harness_0001"),
            Path::new("/w/arrayvec/fuzz/coverage/harness_0001/coverage.profdata")
        );
    }
}
