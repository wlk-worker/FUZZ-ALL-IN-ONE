//! 语言选择：把 `--lang` 解析成 `(HarnessShape, LangToolFactory)`。
//!
//! 这是"换语言"在 CLI 层唯一需要改的地方。编排、预算、gate、triage 全部共用，
//! 差异只体现在这两个对象上。

use faio_agents::c_lang::CxxLanguage;
use faio_agents::c_tool::CToolFactory;
use faio_agents::lang::{default_language, default_tool_factory, LangToolFactory};
use faio_core::{FuzzForgeError, HarnessShape};
use std::path::PathBuf;
use std::sync::Arc;

/// 解析语言名。未知名字**报错**而不是静默回退——静默回退会让一次 typo
/// 变成"用错语言跑了一整轮"，那种错误事后极难察觉。
pub fn resolve(
    name: &str,
) -> Result<(Arc<dyn HarnessShape>, Arc<dyn LangToolFactory>), FuzzForgeError> {
    match name.trim().to_ascii_lowercase().as_str() {
        "" | "rust" | "rs" => Ok((default_language(), default_tool_factory())),
        "c" | "c11" => Ok((
            Arc::new(CxxLanguage),
            Arc::new(CToolFactory::new(
                Some(PathBuf::from("clang")),
                Some(PathBuf::from("nm")),
            )),
        )),
        other => Err(FuzzForgeError::config(format!(
            "未知语言 `{other}`；当前支持 rust / c"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rust_is_the_default() {
        for name in ["", "rust", "RUST", "rs"] {
            let (lang, _tools) = resolve(name).unwrap();
            assert_eq!(lang.id(), "rust", "name={name:?}");
        }
    }

    #[test]
    fn c_resolves_to_the_c_language() {
        let (lang, _tools) = resolve("c").unwrap();
        assert_eq!(lang.id(), "c");
        assert_eq!(lang.source_ext(), "c");
    }

    #[test]
    fn unknown_language_is_an_error_not_a_silent_fallback() {
        // 元组里两个 `dyn Trait` 不实现 Debug，所以不能 unwrap_err()，
        // 用 match 取错误。
        match resolve("golang") {
            Err(e) => {
                let msg = e.to_string();
                assert!(msg.contains("golang"), "{msg}");
                assert!(msg.contains("rust / c"), "{msg}");
            }
            Ok(_) => panic!("未知语言必须报错，不能静默回退"),
        }
    }
}
