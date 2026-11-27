//! M1b：没有 `profile.json` 时，从源码自动推断出一份目标画像。
//!
//! 这是"任意 crate 全自动"的关键：找一个公开结构体，找到它的无参构造器，
//! 再收集参数可 fuzz 的实例方法，拼成 `TargetProfile`。
//!
//! 泛型实例化用保守启发式：
//! - `const` 泛型 → `4`
//! - 类型泛型 → `u16`
//! - 有默认值的参数直接省略
//!
//! 推断失败就返回 `None`，上层回退到"读 fuzz_targets/*.rs"。

use crate::variant::{discover_methods, split_type_path};
use faio_core::{OracleKind, ProfileOp, TargetProfile};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone)]
struct StructInfo {
    name: String,
    /// 非默认的泛型参数（已按 const/类型分别渲染好）
    args: Vec<String>,
    /// 是否是 const 泛型（决定构造器参数写法）
    _has_const: bool,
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

/// 从 `pub struct X<A, const N: usize, B = Y<A>>` 里取出名字与非默认泛型参数。
fn parse_struct_decl(line: &str) -> Option<StructInfo> {
    let trimmed = line.trim_start();
    let rest = trimmed.strip_prefix("pub struct ")?;
    let name: String = rest
        .chars()
        .take_while(|c| c.is_alphanumeric() || *c == '_')
        .collect();
    if name.is_empty() {
        return None;
    }

    let mut args = Vec::new();
    let mut has_const = false;
    if let Some(open) = rest.find('<') {
        let mut depth = 0i32;
        let mut end = None;
        for (idx, ch) in rest[open..].char_indices() {
            match ch {
                '<' => depth += 1,
                '>' => {
                    depth -= 1;
                    if depth == 0 {
                        end = Some(open + idx);
                        break;
                    }
                }
                _ => {}
            }
        }
        let close = end?;
        let inner = &rest[open + 1..close];

        // 顶层逗号切分
        let mut parts = Vec::new();
        let mut buf = String::new();
        let mut angle = 0i32;
        for ch in inner.chars() {
            match ch {
                '<' => angle += 1,
                '>' => angle -= 1,
                ',' if angle == 0 => {
                    parts.push(std::mem::take(&mut buf));
                    continue;
                }
                _ => {}
            }
            buf.push(ch);
        }
        if !buf.trim().is_empty() {
            parts.push(buf);
        }

        for part in parts {
            let p = part.trim();
            if p.is_empty() || p.contains('=') {
                // 有默认值 → 省略
                continue;
            }
            if p.starts_with("const ") {
                has_const = true;
                args.push("4".to_string());
            } else {
                args.push("u16".to_string());
            }
        }
    }

    Some(StructInfo {
        name,
        args,
        _has_const: has_const,
    })
}

/// 找这个类型在 impl 块里是否有无参、非 self 的 `new()`。
fn has_new(files: &[PathBuf], type_name: &str) -> bool {
    for file in files {
        let Ok(text) = std::fs::read_to_string(file) else {
            continue;
        };
        let mut in_impl = false;
        for line in text.lines() {
            let trimmed = line.trim_start();
            if trimmed.starts_with("impl") {
                in_impl = trimmed.contains(type_name);
                continue;
            }
            if line.starts_with('}') {
                in_impl = false;
                continue;
            }
            let is_new = trimmed.starts_with("pub fn new(")
                || trimmed.starts_with("pub const fn new(");
            if in_impl && is_new && trimmed.contains("new()") {
                return true;
            }
        }
    }
    false
}


/// 优先读 `profile.json`，没有就自动推断并落盘。两者都失败返回 None。
pub fn load_or_infer(workspace: &Path, crate_name: &str) -> Option<TargetProfile> {
    let path = workspace.join("profile.json");
    if path.is_file() {
        if let Ok(text) = std::fs::read_to_string(&path) {
            if let Ok(profile) = serde_json::from_str::<TargetProfile>(&text) {
                if profile.validate().is_ok() {
                    return Some(profile);
                }
            }
        }
    }
    let profile = infer_profile(workspace, crate_name)?;
    if let Ok(text) = serde_json::to_string_pretty(&profile) {
        let _ = std::fs::write(&path, text);
    }
    Some(profile)
}

/// 自动推断画像。`crate_name` 用于拼路径。
pub fn infer_profile(workspace: &Path, crate_name: &str) -> Option<TargetProfile> {
    let mut files = Vec::new();
    collect_rs(&workspace.join("src"), &mut files);
    files.sort();
    if files.is_empty() {
        return None;
    }

    let mut candidates: Vec<StructInfo> = Vec::new();
    for file in &files {
        let Ok(text) = std::fs::read_to_string(file) else {
            continue;
        };
        for line in text.lines() {
            if let Some(info) = parse_struct_decl(line) {
                if !candidates.iter().any(|c| c.name == info.name) {
                    candidates.push(info);
                }
            }
        }
    }

    // 优先挑"有 new() 且方法够多"的类型
    let mut best: Option<(usize, TargetProfile)> = None;
    for info in candidates {
        if !has_new(&files, &info.name) {
            continue;
        }
        let element = "u16";
        let existing: Vec<String> = ["new"].iter().map(|s| (*s).to_string()).collect();
        let discovered = discover_methods(workspace, &info.name, element, &existing, 24);
        // 只读方法（len/capacity/is_empty）单独挑，保证 Invariant 断言可用；
        // 其余优先挑"带参数"的写方法——只有读方法的 harness 覆盖率几乎不动。
        let mut with_args: Vec<ProfileOp> =
            discovered.iter().filter(|op| !op.args.is_empty()).cloned().collect();
        let mut no_args: Vec<ProfileOp> =
            discovered.iter().filter(|op| op.args.is_empty()).cloned().collect();
        with_args.truncate(6);
        // 保留最多 3 个无参方法（len/capacity 用于 oracle）
        no_args.retain(|op| matches!(op.method.as_str(), "len" | "capacity" | "is_empty"));
        no_args.truncate(3);

        let mut ops: Vec<ProfileOp> = with_args;
        ops.extend(no_args);
        for (i, op) in ops.iter_mut().enumerate() {
            op.opcode = i as u8;
        }
        if ops.len() < 3 {
            continue;
        }

        let type_args = if info.args.is_empty() {
            String::new()
        } else {
            format!("<{}>", info.args.join(", "))
        };
        let type_path = format!("{crate_name}::{}", info.name);
        let full_type = format!("{type_path}{type_args}");
        let (_, element_type) = split_type_path(&full_type);
        // turbofish 形式必须是 `Type::<A, B>::new()`，否则 `>new()` 不是合法路径。
        let ctor = if type_args.is_empty() {
            format!("{type_path}::new()")
        } else {
            format!("{type_path}::{type_args}::new()")
        };

        let profile = TargetProfile {
            crate_name: crate_name.to_string(),
            type_path: full_type,
            ctor,
            ops,
            oracles: vec![OracleKind::Invariant],
            max_ops: 16,
        };
        if profile.validate().is_err() {
            continue;
        }
        // 打分：方法数 + 带参方法数；名字与 crate 名匹配的强加权
        // （arrayvec 的 ArrayVec、smallvec 的 SmallVec 才是主类型）。
        let name_matches_crate = info
            .name
            .to_lowercase()
            .contains(&crate_name.to_lowercase());
        let score = profile.ops.len()
            + profile.ops.iter().filter(|o| !o.args.is_empty()).count()
            + if name_matches_crate { 100 } else { 0 };
        if best.as_ref().map(|(s, _)| score > *s).unwrap_or(true) {
            let _ = element_type;
            best = Some((score, profile));
        }
    }

    best.map(|(_, profile)| profile)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_generic_struct() {
        let line = "pub struct SmallVec<Item, const INLINE: usize, Heap: Allocator = Global> {";
        let info = parse_struct_decl(line).expect("should parse");
        assert_eq!(info.name, "SmallVec");
        assert_eq!(info.args, vec!["u16".to_string(), "4".to_string()]);
    }

    #[test]
    fn parses_plain_struct() {
        let line = "pub struct Foo {";
        let info = parse_struct_decl(line).expect("should parse");
        assert_eq!(info.name, "Foo");
        assert!(info.args.is_empty());
    }

    #[test]
    fn ignores_non_pub_struct() {
        assert!(parse_struct_decl("struct Hidden {").is_none());
    }
}
