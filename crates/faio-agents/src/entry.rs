//! CLI 与编排器之间的入口。
//!
//! `run` / `resume` 的真实接线（注入 faio-store / faio-exec / faio-cov / faio-llm 实现）
//! 由集成层完成。这里**显式返回"未实现"错误**，保证 CLI 的参数校验、日志与
//! 非零退出码路径是真实的、可测的，而不是假装成功。
//!
//! 为什么不在这里塞占位成功：占位成功会让 `faio run` 返回 0 但什么都没跑，
//! 对调用脚本是更危险的失败模式。

use crate::manager::RunSummary;
use faio_core::layout;
use faio_core::{FuzzForgeError, RunConfig};
use std::path::Path;

/// 启动一次新的 run。
///
/// 当前阶段只做配置校验，然后把"未接线"作为明确的编排错误返回。
pub async fn run(config: RunConfig) -> Result<RunSummary, FuzzForgeError> {
    config.validate()?;
    Err(FuzzForgeError::state(format!(
        "run not implemented yet: crate={}（编排实现由集成层注入）",
        config.crate_name
    )))
}

/// 从 workdir 的落盘状态续跑。
///
/// 先确认 `manifest.json` 存在（否则是"没有 run"而不是"未实现"），
/// 再明确返回未接线错误。
pub async fn resume(workdir: &Path) -> Result<RunSummary, FuzzForgeError> {
    let manifest = workdir.join(layout::MANIFEST);
    if !manifest.is_file() {
        return Err(FuzzForgeError::state(format!(
            "no run found at {}（缺少 {}）",
            workdir.display(),
            manifest.display()
        )));
    }
    Err(FuzzForgeError::state(format!(
        "resume not implemented yet: {}",
        workdir.display()
    )))
}
