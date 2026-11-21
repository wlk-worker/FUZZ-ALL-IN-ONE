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

/// 从 rustdoc JSON 里抽公开函数：方法归属靠 `index` 里的 `impl` 条目
/// （`inner.impl.for` + `inner.impl.items` 的 id 列表），签名靠 `inner.function.sig`。
///
/// 只做 best-effort（rustdoc JSON 的 schema 随 nightly 变动），失败返回空 -> 调用方回退。
/// **不许返回降级清单**：如果 impl 存在却一个 owner 都解析不出来，说明 schema 变了，
/// 返回空让行扫描兜底（上一版返回 `crate::push()` 之类无 owner/无签名的名字，
/// 反而覆盖了原本可用的行扫描）。
/// C/C++ 的公共 API 面：**公共头文件里的函数声明名**。
///
/// 为什么必须有（2026-11-21 libheif v14）：`extract()` 只认 Rust 的 `pub fn`
/// 与 rustdoc，C/C++ 目标上恒为空。空 API 面的后果不是"少一条提示"，而是
/// `coverage_cmd` 的摘要 `## api` 段恒为空 → 确定性分组 0 →
/// `guidance_llm_empty`；以及 guidance 校验把所有 LLM 写出的 API 名判成"未验证"。
/// 这不是 libheif 特有，是整条链路对 C 语言的通用缺口。
///
/// "公共"的判定：路径里含 `include` / `api` / `public` 目录段（大小写不敏感）。
/// 只扫头文件，不扫 `.c/.cc`（实现文件里的 static 函数不是 API）。
/// 公共头文件里声明过的 struct 名（`typedef struct X {…} X;` / `struct X;`）。
///
/// 用途：`fabricated_struct_violation` 的门不能把**公开类型**当成"伪造库内部状态"。
/// 2026-11-21 实测：`struct heif_image_tiling t;` 被误判 → 整轮 harness 被 gate 隔离
/// → no_campaign → failed（还烧掉一次 harness 生成）。而 `heif_image_tiling` 就声明在
/// `libheif/api/libheif/heif_tiling.h` 里，是 `heif_image_handle_get_image_tiling`
/// 的 out 参数类型 —— 完全合法。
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

pub fn extract_rustdoc(json: &str) -> String {
    let Ok(v) = serde_json::from_str::<serde_json::Value>(json) else {
        return String::new();
    };
    let Some(index) = v.get("index").and_then(|i| i.as_object()) else {
        return String::new();
    };
    // rustdoc 用 crate_id 区分来源：0 是本 crate，其余是 core/std/依赖（不要）。
    let local = |item: &serde_json::Value| {
        item.get("crate_id").and_then(|x| x.as_u64()) == Some(0)
    };

    // 1) impl -> (方法 id -> owner 类型名)
    let mut owner_of: std::collections::HashMap<String, String> = std::collections::HashMap::new();
    let mut impl_count = 0usize;
    for item in index.values() {
        let Some(imp) = item.get("inner").and_then(|i| i.get("impl")) else { continue };
        if !local(item) {
            continue;
        }
        impl_count += 1;
        let owner = imp
            .get("for")
            .and_then(render_ty)
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "crate".to_string());
        if let Some(items) = imp.get("items").and_then(|x| x.as_array()) {
            for assoc in items {
                // rustdoc 的 items 是 id 数组（数字），不是对象。
                if let Some(aid) = assoc.as_u64() {
                    owner_of.insert(aid.to_string(), owner.clone());
                }
            }
        }
    }

    let mut lines: Vec<String> = Vec::new();
    let mut methods = 0usize;
    for (id, item) in index {
        if !local(item) {
            continue;
        }
        let Some(name) = item.get("name").and_then(|n| n.as_str()) else { continue };
        let Some(func) = item.get("inner").and_then(|i| i.get("function")) else { continue };
        let Some(sig) = func.get("sig") else { continue };
        let owner = owner_of.get(id).cloned().unwrap_or_else(|| "crate".to_string());
        if owner != "crate" {
            methods += 1;
        }
        let params = render_params(sig);
        let ret = sig
            .get("output")
            .and_then(render_ty)
            .map(|t| format!(" -> {t}"))
            .unwrap_or_default();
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
        lines.push(format!("- `{owner}::{name}({params}){ret}` — {doc}"));
    }
    if lines.is_empty() {
        return String::new();
    }
    // 有 impl 却解析不出任何方法的 owner：schema 不认识了，交给行扫描。
    if impl_count > 0 && methods == 0 {
        return String::new();
    }
    lines.sort();
    lines.dedup();
    let mut out = String::new();
    for l in lines.iter().take(160) {
        if out.len() + l.len() > 12_000 {
            out.push_str("- …（清单已截断：只保留前 160 条/12KB）\n");
            break;
        }
        out.push_str(l);
        out.push('\n');
    }
    out
}

/// 把 rustdoc 的类型 JSON 渲染成可读文本；不认识的形状返回空（调用方用 `_`）。
fn render_ty(v: &serde_json::Value) -> Option<String> {
    if let Some(g) = v.get("generic") {
        return g.as_str().map(|s| s.to_string());
    }
    if let Some(p) = v.get("primitive") {
        return p.as_str().map(|s| s.to_string());
    }
    if let Some(rp) = v.get("resolved_path") {
        return rp.get("path").and_then(|p| p.as_str()).map(|s| s.to_string());
    }
    if let Some(b) = v.get("borrowed_ref") {
        let inner = b.get("type").and_then(render_ty).unwrap_or_else(|| "_".into());
        let lt = b.get("lifetime").and_then(|l| l.as_str()).map(|l| format!("{l} ")).unwrap_or_default();
        let m = if b.get("is_mutable").and_then(|m| m.as_bool()).unwrap_or(false) { "mut " } else { "" };
        return Some(format!("&{lt}{m}{inner}"));
    }
    if let Some(s) = v.get("slice") {
        return Some(format!("[{}]", s.get("generic").and_then(|g| g.as_str()).unwrap_or("_")));
    }
    if let Some(a) = v.get("array") {
        let inner = a.get("type").and_then(render_ty).unwrap_or_else(|| "_".into());
        let len = a.get("len").and_then(|l| l.as_str()).unwrap_or("_");
        return Some(format!("[{inner}; {len}]"));
    }
    if let Some(t) = v.get("tuple") {
        let parts: Vec<String> = t
            .as_array()?
            .iter()
            .map(|x| render_ty(x).unwrap_or_else(|| "_".into()))
            .collect();
        return Some(format!("({})", parts.join(", ")));
    }
    if let Some(r) = v.get("raw_pointer") {
        let inner = r.get("type").and_then(render_ty).unwrap_or_else(|| "_".into());
        let m = if r.get("is_mutable").and_then(|m| m.as_bool()).unwrap_or(false) { "mut" } else { "const" };
        return Some(format!("*{m} {inner}"));
    }
    if v.get("impl_trait").is_some() {
        return Some("impl Trait".into());
    }
    if v.get("dyn_trait").is_some() {
        return Some("dyn Trait".into());
    }
    if let Some(q) = v.get("qualified_path") {
        return q.get("name").and_then(|n| n.as_str()).map(|s| s.to_string());
    }
    if v.get("infer").is_some() {
        return Some("_".into());
    }
    if v.get("function_pointer").is_some() {
        return Some("fn(..)".into());
    }
    None
}

/// `["self", {...}], ["x", {...}]` -> `self, x: T`
fn render_params(sig: &serde_json::Value) -> String {
    let Some(inputs) = sig.get("inputs").and_then(|x| x.as_array()) else {
        return String::new();
    };
    inputs
        .iter()
        .filter_map(|pair| {
            let a = pair.as_array()?;
            let name = a.first()?.as_str()?;
            let ty = a.get(1).and_then(render_ty).unwrap_or_else(|| "_".into());
            Some(if name == "self" {
                "self".to_string()
            } else {
                format!("{name}: {ty}")
            })
        })
        .collect::<Vec<_>>()
        .join(", ")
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


#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extract_rustdoc_uses_impl_items_for_owner_and_sig() {
        // 真实形状（tinyvec 实测）：函数条目没有 parent；owner 来自 impl 条目的
        // `inner.impl.for`，归属关系来自 `inner.impl.items`（id 数组）；签名在 `sig`。
        let json = r#"{
          "index": {
            "10": {"id":10,"crate_id":0,"name":"push","docs":"Push one element. Panics if full.",
                   "inner":{"function":{"sig":{"inputs":[["self",{"borrowed_ref":{"lifetime":null,"is_mutable":true,"type":{"generic":"Self"}}}],["x",{"generic":"T"}]],"output":null}}}},
            "11": {"id":11,"crate_id":0,"name":"len","docs":"Length.",
                   "inner":{"function":{"sig":{"inputs":[["self",{"generic":"Self"}]],"output":{"primitive":"usize"}}}}},
            "20": {"id":20,"crate_id":0,"name":null,
                   "inner":{"impl":{"for":{"resolved_path":{"path":"ArrayVec","id":19,"args":null}},"items":[10,11]}}},
            "30": {"id":30,"crate_id":0,"name":"free_fn","docs":"Free.",
                   "inner":{"function":{"sig":{"inputs":[],"output":null}}}},
            "40": {"id":40,"crate_id":1,"name":"foreign","docs":"外部条目。",
                   "inner":{"function":{"sig":{"inputs":[],"output":null}}}}
          }
        }"#;
        let out = extract_rustdoc(json);
        assert!(out.contains("ArrayVec::push(self, x: T)"), "{out}");
        assert!(out.contains("ArrayVec::len(self) -> usize"), "{out}");
        assert!(out.contains("crate::free_fn()"), "{out}");
        assert!(out.contains("Push one element"), "{out}");
        assert!(!out.contains("Panics if full"), "只取 doc 首句: {out}");
        assert!(!out.contains("foreign"), "crate_id!=0 的外部条目不应出现: {out}");
    }

    #[test]
    fn extract_rustdoc_returns_empty_when_schema_unknown() {
        // 有 impl、但 items 指向不存在的条目：不能给降级清单，必须回退行扫描。
        let json = r#"{"index":{
            "20":{"crate_id":0,"name":null,"inner":{"impl":{"for":{"resolved_path":{"path":"X"}},"items":[999]}}}
        }}"#;
        assert!(extract_rustdoc(json).is_empty());
    }

    #[test]
    fn real_rustdoc_output_if_provided() {
        // 手动验证钩子（CI 不跑）：FF_REAL_RUSTDOC_JSON=<tinyvec.json> cargo test ... 时，
        // 用真实 rustdoc 输出确认 owner/签名都抽得出来。tinyvec 的 JSON 不进仓库
        // （schema 随 nightly 变，且 400KB）。
        let Some(path) = std::env::var_os("FF_REAL_RUSTDOC_JSON") else {
            return;
        };
        let text = std::fs::read_to_string(path).expect("read json");
        let out = extract_rustdoc(&text);
        assert!(!out.is_empty(), "真实 rustdoc 应能抽出条目");
        assert!(out.contains("::push("), "应含带 owner 的方法签名: {out}");
        assert!(!out.contains("crate::push()"), "不应退化成无 owner 清单: {out}");
        eprintln!("{out}");
    }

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
