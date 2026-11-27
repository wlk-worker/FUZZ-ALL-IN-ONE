//! 给 LLM 喂**源码正文**，而不只是方法签名。
//!
//! 这是补齐"模型看不到契约"的关键：`insert(index)` 的语义（index 必须 <= len）
//! 只写在源码的断言和文档里，签名里看不出来。
//!
//! 实现是保守的行扫描（项目里没有 syn 依赖）：
//! 1. 找到方法签名所在行；
//! 2. 向上收集紧邻的文档注释（`///`、`#[doc]`、`#[cfg]`）；
//! 3. 向下按花括号配平截取函数体，最多 `body_limit` 行；
//! 4. 总量受字符预算约束，超预算就丢弃末尾的方法。

use std::path::{Path, PathBuf};

/// 一个方法的源码上下文。
#[derive(Debug, Clone)]
pub struct MethodContext {
    pub method: String,
    pub file: PathBuf,
    pub line: usize,
    pub snippet: String,
}

fn collect_rs(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            collect_rs(&path, out);
        } else if path.extension().and_then(|e| e.to_str()) == Some("rs") {
            out.push(path);
        }
    }
}

/// 从第 `sig_idx` 行开始，按花括号配平截取函数体。
fn extract_body(lines: &[&str], sig_idx: usize, limit: usize) -> Vec<String> {
    let mut out = Vec::new();
    let mut depth = 0i32;
    let mut started = false;
    for line in lines.iter().skip(sig_idx).take(limit) {
        out.push((*line).to_string());
        for ch in line.chars() {
            match ch {
                '{' => {
                    depth += 1;
                    started = true;
                }
                '}' => depth -= 1,
                _ => {}
            }
        }
        if started && depth <= 0 {
            return out;
        }
    }
    out
}

/// 向上收集紧邻的文档注释与属性。
fn extract_docs(lines: &[&str], sig_idx: usize, limit: usize) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut idx = sig_idx;
    while idx > 0 && out.len() < limit {
        idx -= 1;
        let trimmed = lines[idx].trim_start();
        if trimmed.starts_with("///")
            || trimmed.starts_with("//!")
            || trimmed.starts_with("#[doc")
            || trimmed.starts_with("#[cfg")
            || trimmed.starts_with("#[inline")
            || trimmed.starts_with("#[must_use")
        {
            out.push(lines[idx].to_string());
        } else if trimmed.is_empty() {
            // 允许注释与签名之间有空行，但不跨越空行继续找
            if !out.is_empty() {
                break;
            }
        } else {
            break;
        }
    }
    out.reverse();
    out
}

/// 为每个方法收集源码上下文，受 `budget_chars` 约束。
pub fn collect_context(
    workspace: &Path,
    methods: &[(String, Vec<String>)],
    budget_chars: usize,
    body_limit: usize,
) -> Vec<MethodContext> {
    let mut files = Vec::new();
    collect_rs(&workspace.join("src"), &mut files);
    files.sort();

    let mut out: Vec<MethodContext> = Vec::new();
    let mut used = 0usize;

    for (method, _args) in methods {
        // 只取第一处定义，避免重复
        if out.iter().any(|c| &c.method == method) {
            continue;
        }
        'file_loop: for file in &files {
            let Ok(text) = std::fs::read_to_string(file) else {
                continue;
            };
            let lines: Vec<&str> = text.lines().collect();
            for (idx, line) in lines.iter().enumerate() {
                let trimmed = line.trim_start();
                let is_sig = trimmed.starts_with(&format!("pub fn {method}("))
                    || trimmed.starts_with(&format!("pub const fn {method}("))
                    || trimmed.starts_with(&format!("pub unsafe fn {method}("));
                if !is_sig {
                    continue;
                }
                let docs = extract_docs(&lines, idx, 12);
                let body = extract_body(&lines, idx, body_limit);
                let mut snippet = String::new();
                for d in &docs {
                    snippet.push_str(d);
                    snippet.push('\n');
                }
                for b in &body {
                    snippet.push_str(b);
                    snippet.push('\n');
                }
                if used + snippet.len() > budget_chars {
                    return out;
                }
                used += snippet.len();
                out.push(MethodContext {
                    method: method.clone(),
                    file: file.clone(),
                    line: idx + 1,
                    snippet,
                });
                break 'file_loop;
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_workspace(name: &str, lib: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("ff-ctx-{}-{}", name, std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("src")).expect("mkdir");
        std::fs::write(dir.join("src/lib.rs"), lib).expect("write");
        dir
    }

    #[test]
    fn captures_docs_and_body() {
        let lib = "/// 在 index 处插入元素。\n\
                   /// # Safety\n\
                   /// index 必须 <= len。\n\
                   pub fn insert(&mut self, index: usize, value: u16) {\n\
                       assert!(index <= self.len);\n\
                       self.do_insert(index, value);\n\
                   }\n";
        let dir = make_workspace("a", lib);
        let ctx = collect_context(&dir, &[("insert".to_string(), vec!["usize".into()])], 8192, 40);
        assert_eq!(ctx.len(), 1);
        assert!(ctx[0].snippet.contains("# Safety"));
        assert!(ctx[0].snippet.contains("assert!(index <= self.len)"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn respects_budget() {
        let lib = "/// a\n/// b\n/// c\npub fn f(&mut self) {\n}\n";
        let dir = make_workspace("b", lib);
        // 预算极小 → 一个都放不下
        let ctx = collect_context(&dir, &[("f".to_string(), vec![])], 5, 40);
        assert!(ctx.is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn missing_method_yields_nothing() {
        let dir = make_workspace("c", "pub struct X;\n");
        let ctx = collect_context(&dir, &[("nope".to_string(), vec![])], 8192, 40);
        assert!(ctx.is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
