//! 有界的 crate API 面：给 Harness agent 一份"只能照这里写"的清单。
//!
//! 动因（验收实测）：LLM 凭记忆写 API 语义——
//! `zero_filled()` 的 len 是 CAP 不是 0、`take()` 返回被取走的容器、`TinyVec` 根本没有 `dedup`。
//! 这三类错误的共同修法不是"编译失败重试"（会收敛到同一个幻觉），而是**先把真实签名给它**。
//!
//! 实现故意不依赖 syn/rustdoc：按行扫描 `pub fn`，取签名 + 上方 `///` 首句 + 所属 impl 类型。
//! 这是**有界**的：最多 160 条、最多 12000 字符，避免把 prompt 撑爆。

use std::path::Path;

/// 从 crate 源码树抽取 API 面。
///
/// 优先读 `FF_RUSTDOC_JSON` 指向的 rustdoc JSON（真实签名，含泛型/宏展开后的公开项）；
/// 没有或解析失败时回退到行扫描（会漏泛型/宏/const fn）。
pub fn extract(src_root: &Path) -> String {
    if let Ok(path) = std::env::var("FF_RUSTDOC_JSON") {
        if !path.is_empty() {
            if let Ok(text) = std::fs::read_to_string(&path) {
                let from_json = extract_rustdoc(&text);
                if !from_json.trim().is_empty() {
                    return from_json;
                }
            }
        }
    }
    extract_by_scan(src_root)
}

/// 从 rustdoc JSON 里抽公开函数：`index` 里带 `name` + `docs` + `inner.function` 的条目。
/// 只做 best-effort（rustdoc JSON 的 schema 随 nightly 变动），失败返回空 -> 调用方回退。
pub fn extract_rustdoc(json: &str) -> String {
    let Ok(v) = serde_json::from_str::<serde_json::Value>(json) else {
        return String::new();
    };
    let Some(index) = v.get("index").and_then(|i| i.as_object()) else {
        return String::new();
    };
    let mut lines: Vec<String> = Vec::new();
    for item in index.values() {
        let Some(name) = item.get("name").and_then(|n| n.as_str()) else { continue };
        let Some(inner) = item.get("inner") else { continue };
        let Some(func) = inner.get("function") else { continue };
        // 只保留有签名的函数
        if func.get("sig").is_none() && func.get("decl").is_none() {
            continue;
        }
        let doc = item
            .get("docs")
            .and_then(|d| d.as_str())
            .unwrap_or("")
            .trim()
            .split(['.', '。'])
            .next()
            .unwrap_or("")
            .chars()
            .take(80)
            .collect::<String>();
        let owner = item
            .get("parent")
            .and_then(|p| index.get(p.as_str()?))
            .and_then(|p| p.get("name"))
            .and_then(|n| n.as_str())
            .unwrap_or("crate");
        lines.push(format!("- `{owner}::{name}()` — {doc}"));
    }
    lines.sort();
    lines.dedup();
    lines.truncate(200);
    let mut out = lines.join("\n");
    if !out.is_empty() {
        out.push('\n');
    }
    out
}

/// 行扫描回退实现（原逻辑）。
fn extract_by_scan(src_root: &Path) -> String {
    let mut files = Vec::new();
    collect_rs(&src_root.join("src"), &mut files);
    files.sort();

    let mut entries: Vec<String> = Vec::new();
    for f in files {
        let Ok(text) = std::fs::read_to_string(&f) else {
            continue;
        };
        let lines: Vec<&str> = text.lines().collect();
        let mut impl_ty: Option<String> = None;
        let mut depth: i32 = 0;

        for (i, raw) in lines.iter().enumerate() {
            let line = raw.trim();
            // 跟踪 impl 类型（`impl<T> Foo<T> {` / `impl Trait for Foo {`）
            if line.starts_with("impl") && !line.starts_with("impl //") {
                let head = line.split('{').next().unwrap_or(line);
                let after_for = head.split(" for ").nth(1).unwrap_or(head);
                let mut rest = after_for.trim().trim_start_matches("impl").trim();
                // `impl<T, const CAP: usize> ArrayVec<T, CAP>`：丢掉 impl 自己的泛型参数
                if rest.starts_with('<') {
                    let mut depth = 0i32;
                    let mut cut = 0usize;
                    for (pos, c) in rest.char_indices() {
                        if c == '<' {
                            depth += 1;
                        } else if c == '>' {
                            depth -= 1;
                            if depth == 0 {
                                cut = pos + 1;
                                break;
                            }
                        }
                    }
                    rest = rest[cut..].trim();
                }
                let name = rest
                    .split(['<', ' ', '('])
                    .find(|s| !s.is_empty())
                    .unwrap_or("")
                    .to_string();
                if !name.is_empty() && name != "for" {
                    impl_ty = Some(name.trim_end_matches("Impl").to_string());
                }
                depth += line.matches('{').count() as i32;
                depth -= line.matches('}').count() as i32;
                if depth <= 0 {
                    impl_ty = None;
                    depth = 0;
                }
                continue;
            }
            if line.starts_with('}') {
                depth -= line.matches('}').count() as i32;
                if depth <= 0 {
                    depth = 0;
                    impl_ty = None;
                }
                continue;
            }
            depth += line.matches('{').count() as i32 - line.matches('}').count() as i32;

            if !(line.starts_with("pub fn ") || line.starts_with("pub const fn ")) {
                continue;
            }
            let sig = line
                .split('{')
                .next()
                .unwrap_or(line)
                .trim_start_matches("pub ")
                .trim_end_matches(';')
                .trim()
                .to_string();
            let doc = doc_first_line(&lines, i);
            // D8：宏里展开出来的伪 owner（`_mirrored!`）不是真 API，注入 prompt 会误导模型
            if impl_ty.as_deref().map(|t| t.contains('!') || t.contains("_mirrored")).unwrap_or(false) {
                continue;
            }
            let owner = impl_ty.clone().unwrap_or_else(|| {
                f.file_stem()
                    .map(|s| s.to_string_lossy().to_string())
                    .unwrap_or_else(|| "crate".to_string())
            });
            entries.push(format!("- `{}` — {}", format_sig(&owner, &sig), doc));
        }
    }

    entries.sort();
    entries.dedup();
    let mut out = String::new();
    for e in entries.iter().take(160) {
        if out.len() + e.len() > 12_000 {
            out.push_str("- …（清单已截断：只保留前 160 条/12KB）\n");
            break;
        }
        out.push_str(e);
        out.push('\n');
    }
    if out.is_empty() {
        out.push_str("- （没有扫到 `pub fn`：请先读源码确认 API 再写 harness）\n");
    }
    out
}

fn collect_rs(dir: &Path, out: &mut Vec<std::path::PathBuf>) {
    if let Ok(it) = std::fs::read_dir(dir) {
        for e in it.flatten() {
            let p = e.path();
            if p.is_dir() {
                collect_rs(&p, out);
            } else if p.extension().map(|x| x == "rs").unwrap_or(false) {
                out.push(p);
            }
        }
    }
}

/// 上方最近的 `///` 注释块的首句（没有就空）。
fn doc_first_line(lines: &[&str], idx: usize) -> String {
    let mut docs: Vec<&str> = Vec::new();
    let mut i = idx;
    while i > 0 {
        let prev = lines[i - 1].trim();
        if let Some(rest) = prev.strip_prefix("///") {
            docs.push(rest.trim());
            i -= 1;
        } else if prev.starts_with("#[") || prev.is_empty() {
            i -= 1;
        } else {
            break;
        }
    }
    docs.reverse();
    let joined = docs.join(" ");
    let first = joined
        .split(['.', '。'])
        .next()
        .unwrap_or("")
        .trim()
        .to_string();
    first.chars().take(80).collect()
}

/// `Foo::bar(x: u8) -> bool`：参数与返回保留，去掉 `self` 之外的生命周期噪音。
fn format_sig(owner: &str, sig: &str) -> String {
    let name = sig
        .strip_prefix("const ")
        .unwrap_or(sig)
        .strip_prefix("fn ")
        .unwrap_or(sig)
        .split('(')
        .next()
        .unwrap_or("")
        .trim();
    let tail = sig.split_once('(').map(|x| x.1).unwrap_or("");
    format!("{owner}::{name}({tail}")
}


    #[test]
    fn extract_rustdoc_uses_parent_and_doc_first_line() {
        let json = r#"{
          "index": {
            "0": {"name": "push", "docs": "Push one element. Panics if full.", "parent": "1",
                  "inner": {"function": {"sig": {"inputs": []}}}},
            "1": {"name": "ArrayVec", "inner": {"struct": {}}},
            "2": {"name": "private", "inner": {"function": {"sig": {"inputs": []}}}}
          }
        }"#;
        let out = extract_rustdoc(json);
        assert!(out.contains("ArrayVec::push()"), "{out}");
        assert!(out.contains("Push one element"), "{out}");
        assert!(!out.contains("Panics if full"), "只取 doc 首句: {out}");
        assert!(out.contains("crate::private()"), "无 parent 归到 crate: {out}");
    }

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_pub_fn_with_doc_and_impl_type() {
        let d = std::env::temp_dir().join(format!("ff-api-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join("src")).expect("dir");
        std::fs::write(
            d.join("src/lib.rs"),
            "/// A zero-filled string.\n/// ***Panics*** never.\npub fn zero_filled() -> Self { Self { len: CAP } }\n\nimpl<T, const CAP: usize> ArrayVec<T, CAP> {\n    /// Push one element.\npub fn push(&mut self, x: T) { let _ = x; }\n    fn private(&self) {}\n}\n",
        )
        .expect("write");
        let s = extract(&d);
        assert!(s.contains("zero_filled"), "{s}");
        assert!(s.contains("A zero-filled string"), "{s}");
        assert!(s.contains("ArrayVec::push"), "{s}");
        assert!(s.contains("Push one element"), "{s}");
        assert!(!s.contains("private"), "私有 fn 不能进清单: {s}");
        assert!(!s.contains("Panics"), "只取 doc 首句: {s}");
    }
}