//! harness 生成器（M0 版本）：直接采用 `fuzz/fuzz_targets/*.rs` 里的手写 harness。
//!
//! M1 会换成"读信号 → LLM/模板生成"。现在这样做是为了先把**闭环**跑通：
//! 手写 harness 也能完整走 build → fuzz → coverage → gaps → 下一轮。

use ff_core::*;

#[derive(Debug, Clone)]
pub struct FileHarnessGenerator {
    pub workspace: std::path::PathBuf,
}

impl FileHarnessGenerator {
    pub fn new(workspace: impl Into<std::path::PathBuf>) -> Self {
        Self {
            workspace: workspace.into(),
        }
    }
}

impl HarnessGenerator for FileHarnessGenerator {
    fn propose(
        &self,
        ctx: &HarnessContext,
    ) -> impl std::future::Future<Output = Result<Vec<HarnessProposal>>> + Send
    {
        let dir = self.workspace.join("fuzz").join("fuzz_targets");
        let existing = ctx.existing_targets.clone();

        async move {
            let entries = match std::fs::read_dir(&dir) {
                Ok(entries) => entries,
                Err(error) => return Err(FuzzForgeError::io(&dir, error)),
            };

            let mut paths: Vec<std::path::PathBuf> = Vec::new();
            for entry in entries.flatten() {
                let path = entry.path();
                if path.extension().and_then(|e| e.to_str()) == Some("rs") {
                    paths.push(path);
                }
            }
            paths.sort();

            let mut proposals = Vec::new();
            for path in paths {
                let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
                    continue;
                };
                let target = TargetId::new(stem);
                if existing.contains(&target) {
                    continue;
                }
                let source =
                    std::fs::read_to_string(&path).map_err(|e| FuzzForgeError::io(&path, e))?;
                proposals.push(HarnessProposal {
                    target,
                    flavor: HarnessFlavor::Deep,
                    oracles: Vec::new(),
                    rationale: format!("hand-authored harness: {}", path.display()),
                    source,
                });
            }
            Ok(proposals)
        }
    }
}
