//! harness 生成器（M0 版本）：直接采用 `fuzz/fuzz_targets/*.rs` 里的手写 harness。
//!
//! M1 会换成"读信号 → LLM/模板生成"。现在这样做是为了先把**闭环**跑通：
//! 手写 harness 也能完整走 build → fuzz → coverage → gaps → 下一轮。

use faio_core::*;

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

// ===================== M1：画像驱动的 harness 生成 =====================

use std::path::{Path, PathBuf};

/// 从 `<workspace>/profile.json` 读目标画像，渲染成**真调用目标 crate** 的 harness，
/// 并写进 cargo-fuzz 工程（含 `[[bin]]` 登记，幂等）。
#[derive(Debug, Clone)]
pub struct ProfileHarnessGenerator {
    pub workspace: PathBuf,
}

impl ProfileHarnessGenerator {
    pub fn new(workspace: impl Into<PathBuf>) -> Self {
        Self {
            workspace: workspace.into(),
        }
    }

    pub fn profile_path(&self) -> PathBuf {
        self.workspace.join("profile.json")
    }
}

/// 把 harness 源写入 `fuzz/fuzz_targets/<target>.rs` 并确保 `fuzz/Cargo.toml`
/// 里有对应的 `[[bin]]`。重复调用不会重复登记。
pub(crate) fn ensure_fuzz_target(
    workspace: &Path,
    target: &str,
    source: &str,
) -> Result<()> {
    let fuzz = workspace.join("fuzz");
    let dir = fuzz.join("fuzz_targets");
    std::fs::create_dir_all(&dir).map_err(|e| FuzzForgeError::io(&dir, e))?;
    let file = dir.join(format!("{target}.rs"));
    std::fs::write(&file, source).map_err(|e| FuzzForgeError::io(&file, e))?;

    let manifest = fuzz.join("Cargo.toml");
    let mut text =
        std::fs::read_to_string(&manifest).map_err(|e| FuzzForgeError::io(&manifest, e))?;
    let mut changed = false;

    // 生成的 harness 一定 `use arbitrary::Unstructured;`，但不同 crate 的
    // cargo-fuzz 模板不一定带这个依赖（smallvec 带、arrayvec 就没带）。
    if !text.contains("arbitrary") {
        if let Some(pos) = text.find("[dependencies]") {
            let insert_at = pos + "[dependencies]".len();
            text.insert_str(
                insert_at,
                "\narbitrary = { version = \"1\", features = [\"derive\"] }",
            );
            changed = true;
        }
    }

    if !text.contains(&format!("name = \"{target}\"")) {
        text.push_str(&format!(
            "\n[[bin]]\nname = \"{target}\"\npath = \"fuzz_targets/{target}.rs\"\ntest = false\ndoc = false\nbench = false\n"
        ));
        changed = true;
    }

    if changed {
        std::fs::write(&manifest, text).map_err(|e| FuzzForgeError::io(&manifest, e))?;
    }
    Ok(())
}

impl HarnessGenerator for ProfileHarnessGenerator {
    fn propose(
        &self,
        ctx: &HarnessContext,
    ) -> impl std::future::Future<Output = Result<Vec<HarnessProposal>>> + Send {
        let workspace = self.workspace.clone();
        let existing = ctx.existing_targets.clone();
        let round = ctx.round;
        let crate_name = ctx.signals.crate_id.0.clone();

        async move {
            let path = workspace.join("profile.json");

            // 1) 有画像就直接读；2) 没有就自动推断并落盘；3) 推断失败回退到扫描手写 harness。
            let base = if path.is_file() {
                let text =
                    std::fs::read_to_string(&path).map_err(|e| FuzzForgeError::io(&path, e))?;
                let profile: TargetProfile = serde_json::from_str(&text)
                    .map_err(|e| FuzzForgeError::Serde(format!("profile.json: {e}")))?;
                Some(profile)
            } else {
                match crate::autoprofile::infer_profile(&workspace, &crate_name) {
                    Some(profile) => {
                        let text = serde_json::to_string_pretty(&profile)
                            .map_err(|e| FuzzForgeError::Serde(e.to_string()))?;
                        std::fs::write(&path, text)
                            .map_err(|e| FuzzForgeError::io(&path, e))?;
                        Some(profile)
                    }
                    None => None,
                }
            };

            let Some(base) = base else {
                tracing::warn!(
                    workspace = %workspace.display(),
                    "无法自动推断目标画像，回退到扫描 fuzz_targets/*.rs"
                );
                return FileHarnessGenerator::new(workspace).propose(ctx).await;
            };
            base.validate().map_err(FuzzForgeError::config)?;

            // M2：第 2 轮起扩出变体画像。
            let mut profile = base.clone();
            if round.0 > 1 {
                let (type_name, element) = crate::variant::split_type_path(&base.type_path);
                let existing_methods: Vec<String> =
                    base.ops.iter().map(|op| op.method.clone()).collect();
                let extra = crate::variant::discover_methods(
                    &workspace,
                    &type_name,
                    &element,
                    &existing_methods,
                    3,
                );
                if let Some(variant) = crate::variant::build_variant(&base, extra) {
                    variant.validate().map_err(FuzzForgeError::config)?;
                    profile = variant;
                }
            }

            let target = TargetId::new(format!("auto_{}", profile.target_suffix()));
            if existing.contains(&target) {
                return Ok(Vec::new());
            }
            let source = faio_agents::render_profile_harness(&profile)?;
            ensure_fuzz_target(&workspace, target.as_str(), &source)?;

            Ok(vec![HarnessProposal {
                target,
                flavor: HarnessFlavor::Deep,
                oracles: profile.oracles.clone(),
                rationale: format!("generated from profile: {}", profile.type_path),
                source,
            }])
        }
    }
}

/// 按 workspace 里有没有 `profile.json` 选择生成器。
pub enum AnyGenerator {
    Profile(ProfileHarnessGenerator),
    Files(FileHarnessGenerator),
    Llm(crate::llm_generator::LlmHarnessGenerator),
}

impl AnyGenerator {
    /// 默认走 Profile 生成器：内部处理"有画像 / 自动推断 / 回退扫描"三种情况。
    pub fn for_workspace(workspace: impl Into<PathBuf>) -> Self {
        Self::Profile(ProfileHarnessGenerator::new(workspace))
    }

    /// 接上 LLM：模型决定 ops 与 oracle，失败自动回退模板生成器。
    pub fn with_llm(
        workspace: impl Into<PathBuf>,
        client: crate::llm_generator::Client,
    ) -> Self {
        Self::Llm(crate::llm_generator::LlmHarnessGenerator {
            workspace: workspace.into(),
            client,
            max_attempts: 2,
        })
    }
}

impl HarnessGenerator for AnyGenerator {
    fn propose(
        &self,
        ctx: &HarnessContext,
    ) -> impl std::future::Future<Output = Result<Vec<HarnessProposal>>> + Send
    {
        let ctx = ctx.clone();
        async move {
            match self {
                Self::Profile(inner) => inner.propose(&ctx).await,
                Self::Files(inner) => inner.propose(&ctx).await,
                Self::Llm(inner) => inner.propose(&ctx).await,
            }
        }
    }
}
