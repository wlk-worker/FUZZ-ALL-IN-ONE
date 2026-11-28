//! harness 的目标作用域：只许调用 `--crate` 指的那个 workspace 成员。
//!
//! 为什么需要（2026-11-28 实测）：`salvo` 仓库自带 `fuzz/Cargo.toml`，里面同时依赖
//! `salvo-jwt-auth`/`salvo-oapi`/`salvo-tus`/`salvo_extra`；于是 harness 写了
//! `use salvo_jwt_auth::ConstDecoder` 也能编译 —— 声称 fuzz `salvo_core`，实际打的是
//! 另一个成员。`facts_rust_*.json` 里的 `linked=true` 还把这个错 crate 认证成"目标已链接"。
//!
//! 判据是**包名标识符**，不是 import 语法：
//! - 成员集 M 来自 `<src>/Cargo.toml` 的 `[workspace] members`（glob 展开后逐个读
//!   `[package] name`）；目标 T 来自 `--crate`。禁集 F = M \ {T}（`-`/`_` 归一）。
//! - harness body 里出现任一 `<f>` 的标识符即判越界。
//!   Rust 里不写包名就无法引用该包（`use X::T`、`X::f()`、`<X::T>::f()`、`use X as y`、
//!   `use X::*`、`type A = X::T`、`#[derive(X::D)]` 都留下完整包名；`use X as _` 也被
//!   "标识符出现"覆盖）。
//!
//! **fail-open**：没有 `[workspace]`（单 crate 仓库）、成员解析不出来、或 M 只有目标自己
//! 时返回 `None` —— 沿用 `gate.rs` 的取向"误伤一个合法 harness 比放过一个可疑 harness 贵得多"。

use crate::lang::rust::gate::Violation;
use std::path::Path;

/// `-`/`_` 归一：Cargo 允许两者互换。
fn norm(name: &str) -> String {
    name.trim().replace('-', "_")
}

/// 是否出现独立标识符 `want`（不做正则，按词边界手判）。
fn mentions_ident(hay: &str, want: &str) -> bool {
    if want.is_empty() {
        return false;
    }
    let bytes = hay.as_bytes();
    let w = want.as_bytes();
    let mut i = 0;
    while let Some(pos) = hay[i..].find(want) {
        let start = i + pos;
        let end = start + want.len();
        let before_ok = start == 0
            || !(bytes[start - 1].is_ascii_alphanumeric() || bytes[start - 1] == b'_');
        let after_ok = end >= bytes.len()
            || !(bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_');
        if before_ok && after_ok {
            return true;
        }
        i = end;
    }
    false
}

/// 取 `<dir>/Cargo.toml` 里 `[package]` 段的 `name`（只在 `[package]` 段里找；
/// `[[bin]]`/`[[example]]` 的 `name` 会造出假成员）。
fn package_name(manifest: &str) -> Option<String> {
    let mut in_package = false;
    for raw in manifest.lines() {
        let line = raw.trim();
        if line.starts_with('[') {
            in_package = line == "[package]";
            continue;
        }
        if !in_package || line.starts_with('#') {
            continue;
        }
        if let Some(rest) = line.strip_prefix("name") {
            let v = rest.trim_start().trim_start_matches('=').trim();
            let v = v.trim_matches('"');
            if !v.is_empty() {
                return Some(v.to_string());
            }
        }
    }
    None
}

/// 展开 `members` 里的简单 glob（只支持末尾 `*`，覆盖 `crates/*` 这种常见写法）。
fn expand_member(src_root: &Path, pat: &str) -> Vec<String> {
    let pat = pat.trim().trim_matches('"');
    if !pat.contains('*') {
        return vec![pat.to_string()];
    }
    let (dir, _) = match pat.rsplit_once('/') {
        Some((d, _)) => (d, ()),
        None => return Vec::new(),
    };
    let Ok(rd) = std::fs::read_dir(src_root.join(dir)) else {
        return Vec::new();
    };
    let mut out: Vec<String> = rd
        .flatten()
        .filter(|e| e.path().is_dir())
        .filter_map(|e| e.file_name().to_str().map(|n| format!("{dir}/{n}")))
        .collect();
    out.sort();
    out
}

/// workspace 的成员包名集合。`None` = 不是 workspace / 解析不出来（fail-open）。
pub fn workspace_members(src_root: &Path) -> Option<Vec<String>> {
    let text = std::fs::read_to_string(src_root.join("Cargo.toml")).ok()?;
    if !text.lines().any(|l| l.trim() == "[workspace]") {
        return None;
    }
    let mut members: Vec<String> = Vec::new();
    // 先收集 members 列表（支持跨行）。
    let mut collecting = false;
    let mut buf = String::new();
    for raw in text.lines() {
        let line = raw.trim();
        if !collecting {
            if let Some(rest) = line.strip_prefix("members") {
                // `members = [...]` 的 `=` 前可能有空格，必须先 trim_start。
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
    for part in buf.split([',', '[', ']']) {
        let p = part.trim().trim_matches('"');
        if !p.is_empty() && p != "=" {
            members.extend(expand_member(src_root, p));
        }
    }
    // `"."` / 根包：把根自己的 [package] name 也算进成员集。
    let mut names: Vec<String> = Vec::new();
    if let Some(root_name) = package_name(&text) {
        names.push(root_name);
    }
    for m in members {
        let dir = if m == "." {
            src_root.to_path_buf()
        } else {
            src_root.join(&m)
        };
        let Ok(mtext) = std::fs::read_to_string(dir.join("Cargo.toml")) else {
            continue;
        };
        if let Some(name) = package_name(&mtext) {
            names.push(name);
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

/// 判 harness 是否越界调用其它成员。
pub fn target_scope_violation(body: &str, target: &str, members: &[String]) -> Option<Violation> {
    let t = norm(target);
    let cleaned = crate::gate::strip_comments_and_strings(body);
    let foreign: Vec<&String> = members
        .iter()
        .filter(|m| norm(m) != t)
        .collect();
    for f in foreign {
        let f_norm = norm(f);
        if f_norm.is_empty() {
            continue;
        }
        if mentions_ident(&cleaned, &f_norm) {
            return Some(Violation::new(
                format!("foreign_package:{f_norm}"),
                format!(
                    "harness 引用了 workspace 成员 `{f}`，而本轮目标只有 `{target}`：\
                     打错包会把别的 crate 的崩溃记到目标名下"
                ),
                format!(
                    "删掉对 `{f}` 的引用，只用 `{target}` 的公开 API；\
                     如果确实需要 `{f}` 的类型，在 reason 里说明并在允许清单里登记"
                ),
            ));
        }
    }
    None
}

/// 从 `<src>/Cargo.toml` 里读成员集，再判越界；解析不出时 **fail-open**（返回 None）。
pub fn harness_scope_violation_for(
    src_root: &Path,
    target: &str,
    body: &str,
) -> Option<Violation> {
    let members = workspace_members(src_root)?;
    // 只有目标自己 → 没有"兄弟成员"可越界（单 crate / 单成员 workspace）。
    let foreign = members.iter().filter(|m| norm(m) != norm(target)).count();
    if foreign == 0 {
        return None;
    }
    target_scope_violation(body, target, &members)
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
        // `-` 归一后是 salvo_extra；`[[bin]] name = "router_detect"` 不能进成员集
        assert!(members.iter().any(|m| norm(m) == "salvo_extra"), "{members:?}");
        assert!(!members.iter().any(|m| m == "router_detect"), "{members:?}");
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn foreign_member_import_is_rejected() {
        let base = workspace_fixture("foreign");
        let members = workspace_members(&base).unwrap();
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
        let members = workspace_members(&base).unwrap();
        // `use salvo_extra as e;` 也要被抓到
        let body = "use salvo_extra as e;\nfn harness(u: &mut arbitrary::Unstructured<'_>) { let _ = u; }\n";
        assert!(target_scope_violation(body, "salvo_core", &members).is_some());
        // 注释里的成员名不算
        let body2 = "// 参考 salvo_extra 的写法\nfn harness(u: &mut arbitrary::Unstructured<'_>) { let _ = u; }\n";
        assert!(target_scope_violation(body2, "salvo_core", &members).is_none());
        let _ = std::fs::remove_dir_all(&base);
    }
}
