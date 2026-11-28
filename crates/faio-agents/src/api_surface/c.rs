//! C/C++ API 面：公共头文件里的函数声明与结构体名。

use std::collections::BTreeSet;
use std::path::Path;

pub fn extract_c_structs(src_root: &Path) -> std::collections::BTreeSet<String> {
    let mut names = std::collections::BTreeSet::new();
    for text in public_header_texts(src_root) {
        let bytes = text.as_bytes();
        let mut i = 0usize;
        while let Some(pos) = text[i..].find("struct ") {
            let at = i + pos + "struct ".len();
            let mut j = at;
            while j < bytes.len() && (bytes[j].is_ascii_alphanumeric() || bytes[j] == b'_') {
                j += 1;
            }
            let name = &text[at..j];
            if name.is_empty() {
                i = at;
                continue;
            }
            // 必须真的是声明/定义：后面跟 `{` 或 `;`（跳过 `struct X* p` 这种用法）
            let mut k = j;
            while k < bytes.len() && (bytes[k] == b' ' || bytes[k] == b'\t' || bytes[k] == b'\n') {
                k += 1;
            }
            if k < bytes.len() && (bytes[k] == b'{' || bytes[k] == b';') {
                names.insert(name.to_string());
            }
            i = j.max(at);
        }
    }
    names
}

/// 公共头文件的文本（`include` / `api` / `public` 目录段，大小写不敏感）。
fn public_header_texts(src_root: &Path) -> Vec<String> {
    const SKIP_DIRS: [&str; 10] = [
        "build", "cmake-build", "target", ".git", "test", "tests", "example", "examples",
        "fuzz", "fuzzing",
    ];
    let mut out = Vec::new();
    let mut stack = vec![src_root.to_path_buf()];
    let mut guard = 0usize;
    while let Some(dir) = stack.pop() {
        guard += 1;
        if guard > 4000 {
            break;
        }
        let Ok(it) = std::fs::read_dir(&dir) else { continue };
        for e in it.flatten() {
            let p = e.path();
            if p.is_dir() {
                let skip = p
                    .file_name()
                    .and_then(|s| s.to_str())
                    .map(|n| SKIP_DIRS.contains(&n))
                    .unwrap_or(false);
                if !skip {
                    stack.push(p);
                }
                continue;
            }
            let ext = p.extension().and_then(|x| x.to_str()).unwrap_or("");
            if !matches!(ext, "h" | "hpp" | "hxx" | "hh") {
                continue;
            }
            let pl = p.to_string_lossy().to_ascii_lowercase();
            let public = pl.contains("/include/")
                || pl.contains("/api/")
                || pl.contains("/public/")
                || pl.ends_with("/include");
            if !public {
                continue;
            }
            if let Ok(t) = std::fs::read_to_string(&p) {
                out.push(t);
            }
        }
    }
    out
}

pub fn extract_c(src_root: &Path) -> Vec<String> {
    const SKIP_DIRS: [&str; 10] = [
        "build", "cmake-build", "target", ".git", "test", "tests", "example", "examples",
        "fuzz", "fuzzing",
    ];
    let mut names: Vec<String> = Vec::new();
    let mut stack = vec![src_root.to_path_buf()];
    let mut guard = 0usize;
    while let Some(dir) = stack.pop() {
        guard += 1;
        if guard > 4000 {
            break;
        }
        let Ok(it) = std::fs::read_dir(&dir) else { continue };
        for e in it.flatten() {
            let p = e.path();
            if p.is_dir() {
                let skip = p
                    .file_name()
                    .and_then(|s| s.to_str())
                    .map(|n| SKIP_DIRS.contains(&n))
                    .unwrap_or(false);
                if !skip {
                    stack.push(p);
                }
                continue;
            }
            let ext = p.extension().and_then(|x| x.to_str()).unwrap_or("");
            if !matches!(ext, "h" | "hpp" | "hxx" | "hh") {
                continue;
            }
            let pl = p.to_string_lossy().to_ascii_lowercase();
            let public = pl.contains("/include/")
                || pl.contains("/api/")
                || pl.contains("/public/")
                || pl.ends_with("/include");
            if !public {
                continue;
            }
            let Ok(text) = std::fs::read_to_string(&p) else { continue };
            names.extend(crate::orchestrator::header_function_names(&text));
        }
    }
    names.sort();
    names.dedup();
    names
}


#[cfg(test)]
mod extract_c_tests {
    use super::*;

    /// 回归（2026-11-21 评审 B1）：头文件里有中文/Doxygen 行时**不能 panic**，
    /// 且公共头里的声明必须被扫到、非公共目录的必须被排除。
    #[test]
    fn extract_c_skips_private_headers_and_survives_non_ascii() {
        let d = std::env::temp_dir().join(format!("ffapi{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let inc = d.join("libheif/api/libheif");
        std::fs::create_dir_all(&inc).unwrap();
        std::fs::write(
            inc.join("heif.h"),
            "/* \note 调用者必须释放内存 (见 heif_context_free) */\n\
             LIBHEIF_API struct heif_context* heif_context_alloc(void);\n\
             void heif_free(int);\n",
        )
        .unwrap();
        std::fs::create_dir_all(d.join("libheif/internal")).unwrap();
        std::fs::write(d.join("libheif/internal/x.h"), "void internal_only(void);\n").unwrap();
        let names = extract_c(&d);
        assert!(names.contains(&"heif_context_alloc".to_string()), "{names:?}");
        assert!(names.contains(&"heif_free".to_string()), "{names:?}");
        assert!(!names.contains(&"internal_only".to_string()), "{names:?}");
        let _ = std::fs::remove_dir_all(&d);
    }
}
