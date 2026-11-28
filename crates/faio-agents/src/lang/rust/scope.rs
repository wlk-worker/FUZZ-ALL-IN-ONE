//! harness 的目标作用域：只许调用 `--crate` 指的那个 workspace 成员。
//!
//! 为什么需要（2026-11-28 实测）：
//! 1. `salvo` 自带 `fuzz/Cargo.toml`，同时依赖 `salvo-jwt-auth`/`salvo-oapi`/`salvo-tus`，
//!    于是 harness 写 `use salvo_jwt_auth::…` 也能编译 —— 声称 fuzz `salvo_core`，实际打别的成员；
//! 2. `rig` 的 `members = ["crates/*", "examples/*", …]` 把 `examples/chain`（package `chain`）、
//!    `agent`、`documents`、`rag` 都列进成员集，于是按"词边界"匹配会把 `let chain = …`
//!    这种普通变量名判成越界 —— **误伤比漏放更贵**。
//!
//! 判据（纯文本，宁可 fail-open）：
//! - 禁集 F 的标识符 = 各成员的 `[package] name` **与** `[lib] name`，扣除目标；
//!   再叠加 `fuzz/Cargo.toml` 的依赖别名（`agent = { package = "rig-agent" }` → 代码里只写 `agent::`）
//!   以及"未列入 members 却被 path 依赖"的兄弟目录。
//! - 只在**路径根位置**判：`use F` / `use F as _` / `F::`（含 `<F::T>`、`::F::`）。
//!   裸标识符一律不算（这是 rig 那种 workspace 必须的收紧）。
//! - `std` / `core` / `alloc` / `arbitrary` / `libfuzzer_sys` / `crate` / `self` / `super` 永远放行。
//! - 没有 `[workspace]`、成员解析不出来、或 F 为空 → `None`（单 crate 仓库不能因此被判越界）。

use crate::lang::rust::gate::Violation;
use std::path::{Path, PathBuf};

/// 永远放行的根标识符：工具链与 harness 框架，不是被测库。
const ALWAYS_OK: [&str; 8] = [
    "std",
    "core",
    "alloc",
    "arbitrary",
    "libfuzzer_sys",
    "crate",
    "self",
    "super",
];

fn norm(name: &str) -> String {
    name.trim().replace('-', "_")
}

/// `id` 是否出现在**路径根位置**：`use id` / `use id as y` / `id::`。
///
/// 只认这两种形态是刻意的：rig 的成员里有 `chain`/`agent`/`documents` 这种普通词，
/// 按词边界匹配会把 `let chain = …` 判成越界（实测误伤面）。
fn mentions_path_root(hay: &str, id: &str) -> bool {
    if id.is_empty() {
        return false;
    }
    // ① `id::`（含 `<id::T>`、`::id::T`）
    let pat = format!("{id}::");
    let bytes = hay.as_bytes();
    let mut i = 0;
    while let Some(pos) = hay[i..].find(&pat) {
        let start = i + pos;
        let before_ok = start == 0
            || !(bytes[start - 1].is_ascii_alphanumeric() || bytes[start - 1] == b'_');
        if before_ok {
            return true;
        }
        i = start + id.len();
    }
    // ② `use id;` / `use id as y;`（没有 `::` 的整包引用）
    for line in hay.lines() {
        let l = line.trim();
        let Some(rest) = l.strip_prefix("use ") else {
            continue;
        };
        let rest = rest.trim();
        if rest == format!("{id};") || rest.starts_with(&format!("{id} as ")) {
            return true;
        }
    }
    false
}

/// 取 `<dir>/Cargo.toml` 里 `[package]` 段的 `name`（`[[bin]]` 的 name 不算）。
fn package_name(manifest: &str) -> Option<String> {
    table_value(manifest, "[package]", "name")
}

/// 取 `[lib]` 段的 `name`：代码里用的是 lib name，可能与 package name 不同。
fn lib_name(manifest: &str) -> Option<String> {
    table_value(manifest, "[lib]", "name")
}

fn table_value(manifest: &str, table: &str, key: &str) -> Option<String> {
    let mut in_table = false;
    for raw in manifest.lines() {
        let line = raw.trim();
        if line.starts_with('[') {
            in_table = line == table;
            continue;
        }
        if !in_table || line.starts_with('#') {
            continue;
        }
        if let Some(rest) = line.strip_prefix(key) {
            let v = rest.trim_start().trim_start_matches('=').trim().trim_matches('"');
            if !v.is_empty() {
                return Some(v.to_string());
            }
        }
    }
    None
}

/// 展开 `members` 里的简单 glob（只支持末尾 `*`，覆盖 `crates/*` / `examples/*`）。
fn expand_member(src_root: &Path, pat: &str) -> Vec<String> {
    let pat = pat.trim().trim_matches('"');
    if !pat.contains('*') {
        return vec![pat.to_string()];
    }
    let Some((dir, _)) = pat.rsplit_once('/') else {
        return Vec::new();
    };
    let Ok(rd) = std::fs::read_dir(src_root.join(dir)) else {
        return Vec::new();
    };
    let mut out: Vec<String> = rd
        .flatten()
        .filter(|e| e.path().is_dir())
        .map(|e| {
            e.file_name()
                .to_str()
                .map(|n| format!("{dir}/{n}"))
                .unwrap_or_default()
        })
        .filter(|s| !s.is_empty())
        .collect();
    out.sort();
    out
}

/// 解析 workspace 的成员目录（相对 src_root）。
fn member_dirs(src_root: &Path) -> Option<Vec<String>> {
    let text = std::fs::read_to_string(src_root.join("Cargo.toml")).ok()?;
    if !text.lines().any(|l| l.trim() == "[workspace]") {
        return None;
    }
    let mut collecting = false;
    let mut buf = String::new();
    for raw in text.lines() {
        let line = raw.trim();
        if !collecting {
            if let Some(rest) = line.strip_prefix("members") {
                let rest = rest.trim_start();
                if let Some(after) = rest.strip_prefix('=') {
                    collecting = true;
                    buf.push_str(after);
                }
            }
            continue;
        }
        buf.push_str(line);
        if line.contains(']') {
            break;
        }
    }
    let mut dirs: Vec<String> = Vec::new();
    for part in buf.split([',', '[', ']']) {
        // TOML 行内注释：`"crates/*" # 说明` —— 先切 `#` 再取引号内容。
        let p = part.split('#').next().unwrap_or("").trim().trim_matches('"');
        if !p.is_empty() && p != "=" && p != "+" {
            dirs.extend(expand_member(src_root, p));
        }
    }
    if dirs.is_empty() && package_name(&text).is_none() {
        None
    } else {
        Some(dirs)
    }
}

/// workspace 的成员包名集合（去重）。`None` = 不是 workspace（fail-open）。
pub fn workspace_members(src_root: &Path) -> Option<Vec<String>> {
    let dirs = member_dirs(src_root)?;
    let mut names: Vec<String> = Vec::new();
    if let Ok(root_manifest) = std::fs::read_to_string(src_root.join("Cargo.toml")) {
        if let Some(n) = package_name(&root_manifest) {
            names.push(n);
        }
    }
    for m in dirs {
        let dir = if m == "." {
            src_root.to_path_buf()
        } else {
            src_root.join(&m)
        };
        let Ok(text) = std::fs::read_to_string(dir.join("Cargo.toml")) else {
            continue;
        };
        if let Some(n) = package_name(&text) {
            names.push(n);
        }
    }
    names.sort();
    names.dedup();
    if names.is_empty() {
        None
    } else {
        Some(names)
    }
}

/// 禁集标识符：成员（package + lib name）、fuzz 依赖别名、非成员 path 兄弟；
/// 全部扣除目标，并剔除 [`ALWAYS_OK`]。
pub fn foreign_idents(src_root: &Path, target: &str) -> Option<Vec<String>> {
    let members = workspace_members(src_root)?;
    let t = norm(target);
    let mut idents: Vec<String> = Vec::new();

    // ① 成员：package name + [lib] name
    let dirs = member_dirs(src_root).unwrap_or_default();
    let mut member_pkgs: Vec<String> = Vec::new();
    for m in &dirs {
        let dir = if m == "." {
            src_root.to_path_buf()
        } else {
            src_root.join(m)
        };
        let Ok(text) = std::fs::read_to_string(dir.join("Cargo.toml")) else {
            continue;
        };
        if let Some(p) = package_name(&text) {
            member_pkgs.push(p.clone());
            if norm(&p) != t {
                idents.push(p);
            }
        }
        if let Some(l) = lib_name(&text) {
            if norm(&l) != t {
                idents.push(l);
            }
        }
    }
    for p in &members {
        if norm(p) != t {
            idents.push(p.clone());
        }
    }

    // ② fuzz/Cargo.toml：依赖别名 + 非成员 path 兄弟（含 workspace `exclude` 的目录）
    let fuzz_manifest = src_root.join("fuzz/Cargo.toml");
    if let Ok(text) = std::fs::read_to_string(&fuzz_manifest) {
        for (key, value) in dep_entries(&text) {
            // alias：`agent = { package = "rig-agent", path = ... }`
            if let Some(pkg) = value
                .split("package")
                .nth(1)
                .and_then(|r| r.split('"').nth(1))
            {
                let pkg = pkg.trim().to_string();
                if norm(&pkg) != t && !member_pkgs.iter().any(|m| norm(m) == norm(&pkg)) {
                    // 非成员包（可能是不在 members 里的 path 兄弟）
                    idents.push(pkg.clone());
                }
                if norm(&pkg) != t {
                    // 代码里只能写别名，别名同样要拦
                    idents.push(key.clone());
                }
            }
            // 非成员 path 兄弟：`x = { path = "../crates/other" }`
            if let Some(rel) = value.split("path").nth(1).and_then(|r| r.split('"').nth(1)) {
                let p = src_root.join("fuzz").join(rel.trim());
                let cand: PathBuf = p.canonicalize().unwrap_or(p);
                let Ok(mtext) = std::fs::read_to_string(cand.join("Cargo.toml")) else {
                    continue;
                };
                if let Some(pkg) = package_name(&mtext) {
                    if norm(&pkg) != t && !member_pkgs.iter().any(|m| norm(m) == norm(&pkg)) {
                        idents.push(pkg);
                    }
                }
            }
        }
    }

    idents.retain(|i| !i.trim().is_empty() && !ALWAYS_OK.contains(&i.trim()) && norm(i) != t);
    let mut out: Vec<String> = idents.iter().map(|i| norm(i)).collect();
    out.sort();
    out.dedup();
    if out.is_empty() {
        None
    } else {
        Some(out)
    }
}

/// 极简 `[dependencies]` 解析：返回 (键名, 值原文)。
fn dep_entries(manifest: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut in_deps = false;
    for raw in manifest.lines() {
        let line = raw.trim();
        if line.starts_with('[') {
            in_deps = line == "[dependencies]" || line == "[dev-dependencies]";
            continue;
        }
        if !in_deps || line.starts_with('#') || line.is_empty() {
            continue;
        }
        if let Some(eq) = line.find('=') {
            out.push((
                line[..eq].trim().to_string(),
                line[eq + 1..].trim().to_string(),
            ));
        }
    }
    out
}

/// 判 harness 是否越界调用其它成员。
pub fn target_scope_violation(body: &str, target: &str, foreign: &[String]) -> Option<Violation> {
    let _ = target;
    let cleaned = crate::gate::strip_comments_and_strings(body);
    for f in foreign {
        if mentions_path_root(&cleaned, f) {
            return Some(Violation::new(
                format!("foreign_package:{f}"),
                format!(
                    "harness 在路径位置引用了 `{f}`，而本轮目标不是它：\
                     打错包会把别的 crate 的崩溃记到目标名下"
                ),
                format!(
                    "删掉对 `{f}` 的引用，只用目标包的公开 API；\
                     如果确实需要它的类型，必须经目标包 re-export 使用，或说明理由"
                ),
            ));
        }
    }
    None
}

/// 从 `<src>/Cargo.toml` + `fuzz/Cargo.toml` 算禁集，再判越界；解析不出时 **fail-open**。
pub fn harness_scope_violation_for(
    src_root: &Path,
    target: &str,
    body: &str,
) -> Option<Violation> {
    let foreign = foreign_idents(src_root, target)?;
    target_scope_violation(body, target, &foreign)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn workspace_fixture(tag: &str) -> std::path::PathBuf {
        let base = std::env::temp_dir().join(format!("faio-scope-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(base.join("crates/core")).unwrap();
        std::fs::create_dir_all(base.join("crates/extra")).unwrap();
        std::fs::write(
            base.join("Cargo.toml"),
            "[workspace]\nmembers = [\"crates/*\"]\nresolver = \"2\"\n",
        )
        .unwrap();
        std::fs::write(
            base.join("crates/core/Cargo.toml"),
            "[package]\nname = \"salvo_core\"\nversion = \"0.1.0\"\n\n[[bin]]\nname = \"router_detect\"\n",
        )
        .unwrap();
        std::fs::write(
            base.join("crates/extra/Cargo.toml"),
            "[package]\nname = \"salvo-extra\"\nversion = \"0.1.0\"\n",
        )
        .unwrap();
        base
    }

    #[test]
    fn members_are_package_names_not_bin_names() {
        let base = workspace_fixture("members");
        let members = workspace_members(&base).expect("应识别 workspace");
        assert!(members.contains(&"salvo_core".to_string()), "{members:?}");
        assert!(
            members.iter().any(|m| norm(m) == "salvo_extra"),
            "{members:?}"
        );
        assert!(!members.iter().any(|m| m == "router_detect"), "{members:?}");
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn foreign_member_import_is_rejected() {
        let base = workspace_fixture("foreign");
        let body = "use salvo_core::http::HttpRange;\nuse salvo_extra::Foo;\nfn harness(u: &mut arbitrary::Unstructured<'_>) { let _ = u; }\n";
        let v = harness_scope_violation_for(&base, "salvo_core", body).expect("必须判越界");
        assert!(v.judge.starts_with("foreign_package:"), "{}", v.judge);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn target_only_body_passes() {
        let base = workspace_fixture("target-only");
        let body = "use salvo_core::http::HttpRange;\nfn harness(u: &mut arbitrary::Unstructured<'_>) { let _ = HttpRange::parse(\"\", 0); let _ = u; }\n";
        assert!(harness_scope_violation_for(&base, "salvo_core", body).is_none());
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn single_crate_repo_fails_open() {
        let base = std::env::temp_dir().join(format!("faio-scope-single-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(base.join("src")).unwrap();
        std::fs::write(base.join("Cargo.toml"), "[package]\nname = \"arrayvec\"\n").unwrap();
        let body = "fn harness(u: &mut arbitrary::Unstructured<'_>) { let _ = u; }\n";
        assert!(
            harness_scope_violation_for(&base, "arrayvec", body).is_none(),
            "单 crate 仓库必须 fail-open（否则所有目标都被判越界）"
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn rename_dash_underscore_and_alias_are_caught() {
        let base = workspace_fixture("alias");
        let body = "use salvo_extra as e;\nfn harness(u: &mut arbitrary::Unstructured<'_>) { let _ = u; }\n";
        assert!(harness_scope_violation_for(&base, "salvo_core", body).is_some());
        // 注释里的成员名不算
        let body2 = "// 参考 salvo_extra 的写法\nfn harness(u: &mut arbitrary::Unstructured<'_>) { let _ = u; }\n";
        assert!(harness_scope_violation_for(&base, "salvo_core", body2).is_none());
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn members_with_inline_comments_are_parsed() {
        let base = std::env::temp_dir().join(format!("faio-scope-comment-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(base.join("crates/rig-core")).unwrap();
        std::fs::create_dir_all(base.join("crates/rig-http")).unwrap();
        std::fs::write(
            base.join("Cargo.toml"),
            "[workspace]\nmembers = [\n    \"crates/*\" # 插件 crate\n]\nresolver = \"2\"\n",
        )
        .unwrap();
        std::fs::write(
            base.join("crates/rig-core/Cargo.toml"),
            "[package]\nname = \"rig-core\"\n",
        )
        .unwrap();
        std::fs::write(
            base.join("crates/rig-http/Cargo.toml"),
            "[package]\nname = \"rig-http\"\n",
        )
        .unwrap();
        let members = workspace_members(&base).expect("应识别 workspace");
        assert!(members.contains(&"rig-core".to_string()), "{members:?}");
        assert!(members.contains(&"rig-http".to_string()), "{members:?}");
        let _ = std::fs::remove_dir_all(&base);
    }

    /// rig 的误伤面：成员里有 `chain`/`documents` 这种普通词，裸标识符不能判越界。
    #[test]
    fn bare_word_member_name_is_not_a_violation() {
        let base = workspace_fixture("bare");
        std::fs::create_dir_all(base.join("examples/chain")).unwrap();
        std::fs::write(
            base.join("Cargo.toml"),
            "[workspace]\nmembers = [\"crates/*\", \"examples/*\"]\n",
        )
        .unwrap();
        std::fs::write(
            base.join("examples/chain/Cargo.toml"),
            "[package]\nname = \"chain\"\n",
        )
        .unwrap();
        let body = "fn harness(u: &mut arbitrary::Unstructured<'_>) {\n    let chain = 3usize;\n    let documents = \"a\";\n    let _ = (chain, documents, u);\n}\n";
        assert!(
            harness_scope_violation_for(&base, "salvo_core", body).is_none(),
            "裸变量名不能判越界（rig 有 chain/documents 这些成员）"
        );
        // 真引用才拦
        let body2 = "use chain::Chain;\nfn harness(u: &mut arbitrary::Unstructured<'_>) { let _ = u; }\n";
        assert!(harness_scope_violation_for(&base, "salvo_core", body2).is_some());
        let _ = std::fs::remove_dir_all(&base);
    }

    /// `[lib] name` 与 package 名不同：代码里写的是 lib name。
    #[test]
    fn lib_name_is_used_as_identifier() {
        let base = workspace_fixture("libname");
        std::fs::write(
            base.join("crates/extra/Cargo.toml"),
            "[package]\nname = \"salvo-extra\"\n\n[lib]\nname = \"salvo_extra_lib\"\n",
        )
        .unwrap();
        let body = "use salvo_extra_lib::Foo;\nfn harness(u: &mut arbitrary::Unstructured<'_>) { let _ = u; }\n";
        let v = harness_scope_violation_for(&base, "salvo_core", body).expect("必须按 [lib] name 判");
        assert!(v.judge.contains("salvo_extra_lib"), "{}", v.judge);
        let _ = std::fs::remove_dir_all(&base);
    }

    /// `fuzz/Cargo.toml` 的依赖别名：代码只写别名，成员名根本不出现。
    #[test]
    fn dependency_alias_is_foreign() {
        let base = workspace_fixture("aliasdep");
        std::fs::create_dir_all(base.join("fuzz")).unwrap();
        std::fs::write(
            base.join("fuzz/Cargo.toml"),
            "[package]\nname = \"x-fuzz\"\n\n[dependencies]\nagent = { package = \"salvo-extra\", path = \"../crates/extra\" }\n",
        )
        .unwrap();
        let body = "use agent::Thing;\nfn harness(u: &mut arbitrary::Unstructured<'_>) { let _ = u; }\n";
        let v = harness_scope_violation_for(&base, "salvo_core", body).expect("别名也要拦");
        assert!(v.judge.contains("agent"), "{}", v.judge);
        let _ = std::fs::remove_dir_all(&base);
    }
}
