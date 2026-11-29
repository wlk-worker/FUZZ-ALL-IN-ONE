//! 语言实现目录。
//!
//! 文件通过 `lib.rs` 的 `#[path]` 挂载，**模块名保持不变**（`crate::c_tool` 仍可用），
//! 所以搬目录不会牵动全仓 `use` 路径；`c/` 与 `rust/` 本身不是 Rust 模块。
//!
//! - `c/`：`c_lang`(lang.rs) / `c_tool`(tool.rs) / `c_crash`(crash.rs) /
//!   `archive_gate` / `link_gate` / `link_resolve` / `build_heal`
//! - `rust/`：`tool_rust`(tool.rs) / `rust_gate`(gate.rs) / `render` /
//!   `render_profile` / `panic_table`
//!
//! 共用层（编排/契约/判定/提示词）留在 `src/` 顶层：`gate`(准入咽喉)、`prompt`、
//! `evolve`、`orchestrator`、`triage`、`findings`、`api_surface`(两语言都抽)。
//! 语言专用的工具工厂（`faio campaign` 路径的第二个接缝）。
//!
//! # 为什么只留这一个东西
//!
//! 语言抽象的主体已经并进 `faio_core::LanguageAdapter`（`detect_shape` / `wrap_body` /
//! `is_canonical_body` / `expected_compiled` / `compiled_matches` / 超时）。
//! 剩下的唯一一件在这里：**agent 能调用的那几个工具怎么造**。
//!
//! 它不能并进 `LanguageAdapter`，因为 `Tool` 依赖 `FileSandbox` / `Environment` /
//! `CommandRunner`，这些在 `faio-agents`；trait 放 `faio-core` 会反向依赖。
//! 所以这里是一个「只做一件事」的窄 trait，而不是第二套语言抽象。
//!
//! 换语言时要做的事因此收敛成两件：
//! 1. 实现 `faio_core::LanguageAdapter`（纯逻辑 + 旧路径命令）；
//! 2. 实现本 trait 的 `make`（把该语言的 `compile_and_check_harness` 等工具造出来）。
//!
//! 如果某语言只需要跑现成的二进制、不需要 agent 自己编译，第 2 件可以完全不实现——
//! 用 [`NullToolFactory`] 即可。

use crate::tool::{CommandRunner, FileSandbox, Tool};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

/// 语言专用的工具工厂。
///
/// `Toolbox` 在按白名单造工具时，遇到通用工具（open/goto/write_file/bash…）之外的名字，
/// 就问它。这样换语言不用改 `tool.rs`。
pub trait LangToolFactory: Send + Sync {
    /// 造一个语言专用工具；`None` = 这个语言没有该工具（白名单里会静默少一个）。
    fn make(
        &self,
        name: &str,
        sb: &FileSandbox,
        runner: &Arc<dyn CommandRunner>,
    ) -> Option<Arc<dyn Tool>>;
}

/// Rust 的工具工厂：委托给 `tool_rust`，行为逐字节不变。
pub struct RustToolFactory;

impl LangToolFactory for RustToolFactory {
    fn make(
        &self,
        name: &str,
        sb: &FileSandbox,
        runner: &Arc<dyn CommandRunner>,
    ) -> Option<Arc<dyn Tool>> {
        crate::lang::rust::tool::make(name, sb, runner)
    }
}

/// 什么都不提供的工厂：用于「只跑现成二进制、agent 不负责编译」的语言或测试。
pub struct NullToolFactory;

impl LangToolFactory for NullToolFactory {
    fn make(
        &self,
        _name: &str,
        _sb: &FileSandbox,
        _runner: &Arc<dyn CommandRunner>,
    ) -> Option<Arc<dyn Tool>> {
        None
    }
}

/// harness 源文件可能用的扩展名，按优先级排序。
///
/// Rust 在前：这样所有既有调用点在任何情况下都先命中 `.rs`，
/// 行为与加多语言之前逐字节一致。
pub const HARNESS_EXTS: &[&str] = &["rs", "c", "cc", "cpp"];

/// 抽 dict token 时视为"源码"的扩展名（2026-11-29 POCO 复盘）。
///
/// 为什么单独一张表：`seed.rs` 里原来硬编码 `.rs`，于是纯 C/C++ 目标
/// `dictionary=None`（POCO 实测），而仓库自带的 `*/fuzzing/*.dict` 也没人读。
/// 这张表由语言层回答，**不许**在 seed.rs 里就地写死。
pub fn dict_source_exts() -> &'static [&'static str] {
    &["rs", "c", "cc", "cpp", "cxx", "h", "hh", "hpp", "hxx"]
}

/// 拼一个 harness 源文件名。
pub fn harness_source_name(id: &str, ext: &str) -> String {
    format!("harness_{id}.{ext}")
}

/// 列出 `dir` 下所有 harness 源文件（认 [`HARNESS_EXTS`] 的所有扩展名），按文件名排序。
///
/// 这是 Manager 观察"现在有哪些 harness"的来源。只认 `.rs` 会让 C 项目看到空列表，
/// 于是 Manager 以为没有 harness、继续派活。
pub fn list_harnesses(dir: &Path) -> Vec<std::path::PathBuf> {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut out: Vec<std::path::PathBuf> = rd
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.extension()
                .and_then(|s| s.to_str())
                .map(|ext| HARNESS_EXTS.contains(&ext))
                .unwrap_or(false)
        })
        .collect();
    out.sort();
    out
}

/// 从文件名剥出 harness id：`harness_0001.c` → `Some("0001")`。
///
/// 只剥注册过的扩展名——防止把 `harness_0001.bak` 之类的残留当成 harness。
pub fn harness_id_from_name(name: &str) -> Option<&str> {
    let (stem, ext) = name.rsplit_once('.')?;
    if !HARNESS_EXTS.contains(&ext) {
        return None;
    }
    stem.strip_prefix("harness_")
}

/// 数 `dir` 下有多少个 harness 源文件（认 [`HARNESS_EXTS`] 里的**所有**扩展名）。
///
/// 为什么不能用 `count_ext(dir, "rs")`：C/C++ 项目的 harness 是 `.c`，
/// 只数 `.rs` 会恒得 0，于是 `harnesses_new` 永远为假、`decide_round` 永远返回
/// `HarnessPending` —— Manager 就会无限重派 harness，一次 fuzz 都启动不了
/// （2026-11-13 expat 实测：2/2 编译成功仍然循环派活）。
///
/// Rust 项目里 `harnesses/` 只有 `.rs`，所以这个函数对 Rust 的返回值与旧实现完全相同。
pub fn count_harnesses(dir: &Path) -> usize {
    // **按 id 计数，不按文件**（2026-11-20 实测）：原来孪生文件
    // `harness_0001.c` + `harness_0001.cpp` 算 2 个，于是 agent 只要
    // "复制一份换个扩展名" 就会被读成"出现了新 harness"（
    // `orchestrator` 的 `count_harnesses(...) > baseline.harnesses` 判据）。
    // 而 `find_harness_source` 永远只认其中一个文件，另一份根本不参与编译
    // —— 计数虚增、真实数量不变，属纯副作用。
    let Ok(rd) = std::fs::read_dir(dir) else {
        return 0;
    };
    let mut ids: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    for e in rd.flatten() {
        let name = e.file_name().to_string_lossy().to_string();
        if let Some(rest) = name.strip_prefix("harness_") {
            for ext in HARNESS_EXTS {
                if let Some(id) = rest.strip_suffix(&format!(".{ext}")) {
                    ids.insert(id.to_string());
                    break;
                }
            }
        }
    }
    ids.len()
}

/// 在 `dir` 下找 `harness_<id>.<ext>`，按 [`HARNESS_EXTS`] 顺序。
///
/// 返回 `None` 表示四者都不存在——调用方据此走原来的报错路径。
pub fn find_harness_source(dir: &Path, id: &str) -> Option<std::path::PathBuf> {
    for ext in HARNESS_EXTS {
        let p = dir.join(harness_source_name(id, ext));
        if p.is_file() {
            return Some(p);
        }
    }
    None
}

/// `faio campaign` 路径的 Rust 语言实现。
///
/// 只实现产品路径需要的部分；旧路径那八个方法（`build_spec` / `instance_spec` /
/// `coverage_spec` …）用 trait 的默认实现——它们属于 `faio run`，由
/// `faio_agents::lang::rust::adapter::RustAdapter` 负责。默认实现是**显式报错**，所以哪天有人
/// 误从产品路径调到旧方法，会立刻失败而不是静默给出空命令。
pub struct RustLanguage;

impl faio_core::HarnessShape for RustLanguage {
    fn id(&self) -> &'static str {
        "rust"
    }

    fn detect_shape(&self, source: &str) -> faio_core::SourceShape {
        crate::lang::rust::tool::detect_shape(source)
    }

    fn wrap_body(&self, body: &str) -> String {
        crate::lang::rust::tool::wrap_body(body)
    }

    fn is_canonical_body(&self, source: &str) -> bool {
        crate::lang::rust::tool::is_canonical_body(source)
    }

    fn expected_compiled(&self, source: &str) -> Option<String> {
        crate::lang::rust::tool::expected_compiled(source)
    }

    fn compiled_matches(&self, expected: &str, actual: &str) -> bool {
        expected == actual
    }

    fn compiled_path(&self, src_root: &Path, id: &str) -> std::path::PathBuf {
        src_root
            .join("fuzz/fuzz_targets")
            .join(format!("harness_{id}.rs"))
    }

    fn binary_path(&self, src_root: &Path, id: &str) -> std::path::PathBuf {
        faio_core::lang::rust::target::binary(src_root, &format!("harness_{id}"))
    }

    fn compile_timeout(&self) -> Duration {
        crate::lang::rust::tool::COMPILE_TIMEOUT
    }

    fn fuzz_timeout(&self) -> Duration {
        crate::lang::rust::tool::FUZZ_TIMEOUT
    }
}

/// 默认语言（Rust）。移植时由 `faio` 按 `--src` 探测后注入。
pub fn default_language() -> Arc<dyn faio_core::HarnessShape> {
    Arc::new(RustLanguage)
}

/// 默认工具工厂（Rust）。移植时由 `faio` 按 `--src` 探测后注入。
pub fn default_tool_factory() -> Arc<dyn LangToolFactory> {
    Arc::new(RustToolFactory)
}

/// 这个语言是否**还需要**先造一个库构建脚本。
///
/// Rust 不需要：`cargo fuzz build` 一条命令把库和 target 一起编了。
/// C/C++ 需要：库要先插桩编成静态库，harness 只是链接上去。
///
/// 纯函数（不碰文件系统）——调用方传 `script_exists`，这样它可以被单测钉住：
/// 一旦有人把 C 也判成"不需要"，`<src>/build/build.sh` 缺失时就会继续往下走，
/// 然后 K 路 harness 全部编译失败，把预算烧在必然失败的一轮上
/// （2026-11-14 libarchive r1 实测：40 秒烧掉 24 万 token 后才暴露）。
pub fn needs_build_script(lang_id: &str, script_exists: bool) -> bool {
    !script_exists && matches!(lang_id, "c" | "cc" | "cpp")
}


    #[test]
    fn harness_names_cover_both_languages() {
        // 精英链路 / findings / replay 全部依赖这四个函数按语言认扩展名；
        // 2026-11-14 之前它们零测试覆盖，硬编码 .rs 一路漏到 C 项目上。
        assert_eq!(harness_source_name("0001", "rs"), "harness_0001.rs");
        assert_eq!(harness_source_name("0001", "c"), "harness_0001.c");
        assert_eq!(harness_source_name("0001", "cpp"), "harness_0001.cpp");

        assert_eq!(harness_id_from_name("harness_0007.c"), Some("0007"));
        assert_eq!(harness_id_from_name("harness_0007.rs"), Some("0007"));
        assert_eq!(harness_id_from_name("harness_0007.cc"), Some("0007"));
        // 非 harness 文件不认识
        assert_eq!(harness_id_from_name("main.c"), None);
        assert_eq!(harness_id_from_name("harness_0007.txt"), None);
        assert_eq!(harness_id_from_name("harness_0007.c.bak"), None);
    }

    #[test]
    fn find_harness_source_matches_by_extension_not_hardcoded_rs() {
        let dir = std::env::temp_dir().join(format!("ff_lang_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        // C 项目：只有 .c，必须能找到
        std::fs::write(dir.join("harness_0001.c"), "void harness(void){}
").unwrap();
        std::fs::write(dir.join("harness_0002.cpp"), "int x;
").unwrap();
        std::fs::write(dir.join("harness_0003.rs"), "fn main(){}
").unwrap();
        // 干扰项：备份/临时文件不该被认成 harness
        std::fs::write(dir.join("harness_0004.c.bak"), "x
").unwrap();

        let got = find_harness_source(&dir, "0001").expect("C 的 .c 必须被找到");
        assert!(got.ends_with("harness_0001.c"), "{}", got.display());
        assert!(find_harness_source(&dir, "0002").is_some(), ".cpp 也要认");
        assert!(find_harness_source(&dir, "0003").is_some(), ".rs 仍要认");
        assert!(find_harness_source(&dir, "0004").is_none(), ".bak 不许认");

        // 数量与 id 列表都要覆盖三种扩展名
        assert_eq!(count_harnesses(&dir), 3, "只数真 harness");
        let mut ids: Vec<String> = list_harnesses(&dir)
            .iter()
            .filter_map(|p| p.file_name().and_then(|n| n.to_str()).and_then(harness_id_from_name).map(|s| s.to_string()))
            .collect();
        ids.sort();
        assert_eq!(ids, vec!["0001", "0002", "0003"]);

        let _ = std::fs::remove_dir_all(&dir);
    }
#[cfg(test)]
mod tests {
    use super::*;
    use crate::environment::{AgentKind, Environment};
    use crate::tool::ShellOutput;
    use async_trait::async_trait;

    #[test]
    fn rust_campaign_cwd_keeps_the_cargo_fuzz_workspace() {
        // 默认实现必须与改动前完全一致：cargo-fuzz 的工作区 `<src>/fuzz`。
        // 这条测试的作用是防止"给 C 修 bug"顺手改掉 Rust 的 cwd。
        // 真 trait 是 `faio_core::HarnessShape`（本文件按全路径 impl，方法调用要先 import）。
        use faio_core::HarnessShape as _;
        let l = RustLanguage;
        assert_eq!(
            l.campaign_cwd(std::path::Path::new("/tmp/proj")),
            std::path::PathBuf::from("/tmp/proj/fuzz")
        );
    }

    #[test]
    fn rust_never_needs_a_build_script() {
        // cargo fuzz build 自带库构建；判成需要会让每轮多派一个 Builder。
        assert!(!needs_build_script("rust", false));
        assert!(!needs_build_script("rust", true));
    }

    #[test]
    fn c_needs_a_build_script_only_when_missing() {
        assert!(needs_build_script("c", false));
        assert!(needs_build_script("cpp", false));
        // 已经有脚本（预置的 / 上一轮造的）就不再派 Builder。
        assert!(!needs_build_script("c", true));
    }

    struct NoopRunner;

    #[async_trait]
    impl CommandRunner for NoopRunner {
        async fn run(&self, _spec: &crate::tool::ShellSpec) -> Result<ShellOutput, String> {
            Ok(ShellOutput {
                status: 0,
                stdout: String::new(),
                stderr: String::new(),
                timed_out: false,
                elapsed_ms: 0,
                truncated: false,
            })
        }
    }

    fn sandbox() -> FileSandbox {
        let env = Environment::new(std::env::temp_dir().join("ff-lang-test"));
        FileSandbox::new(env, AgentKind::Harness, std::env::temp_dir())
    }

    #[test]
    fn rust_factory_is_the_default() {
        let sb = sandbox();
        let runner: Arc<dyn CommandRunner> = Arc::new(NoopRunner);
        let f = default_tool_factory();
        // Rust 工厂认识 harness 路径用到的工具名。
        assert!(f.make("compile_and_check_harness", &sb, &runner).is_some());
        assert!(f.make("observe_current_states", &sb, &runner).is_some());
        // 不认识的返回 None，而不是 panic。
        assert!(f.make("no_such_tool", &sb, &runner).is_none());
    }

    #[test]
    fn null_factory_provides_nothing() {
        let sb = sandbox();
        let runner: Arc<dyn CommandRunner> = Arc::new(NoopRunner);
        let f = NullToolFactory;
        assert!(f.make("compile_and_check_harness", &sb, &runner).is_none());
    }
}

pub mod c;
pub mod rust;

/// 源码扩展名是否属于 C/C++ 家族。语言判定只在这一层，别散落到业务模块。
pub fn c_like(ext: &str) -> bool {
    matches!(ext, "c" | "cc" | "cpp" | "cxx" | "m" | "mm")
}
