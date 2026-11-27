//! M2：覆盖率响应的 harness 变体生成。
//!
//! 第一轮跑完后拿到的 `Gap` 大多落在私有内部类型上，公开 API 直接到不了。
//! 因此这里采用"扩大公开 API 覆盖面"的策略：从目标 crate 源码里扫描**该类型
//! 的其它 `&self` / `&mut self` 实例方法**，筛选出参数可 fuzz 的，扩成一个新画像，
//! 从而让第二轮 harness 探索第一轮没碰过的 API。
//!
//! 刻意保守：参数类型不认识的方法直接跳过，避免生成编译不过或必然 panic 的调用。

use faio_core::{ProfileOp, TargetProfile};
use std::path::{Path, PathBuf};


/// 这些方法吃"索引/指针"参数，随机值必然越界 => 目标库 panic，属调用者违约，
/// 报成 crash 就是假阳性。自动推断时一律排除。
pub fn is_index_taking(name: &str) -> bool {
    const DENY: [&str; 15] = [
        "remove",
        "swap_remove",
        "swap_pop",
        "pop_at",
        "insert",
        "swap_insert",
        "drain",
        "split_off",
        "splice",
        "swap",
        "get",
        "get_mut",
        "set_len",
        "as_ptr",
        "as_mut_ptr",
    ];
    DENY.contains(&name)
}

/// 能被安全地当作 fuzz 参数的类型。
fn map_arg_type(raw: &str, element_type: &str) -> Option<String> {
    let mut t = raw.trim().to_string();
    // 去引用、可变、生命周期
    while let Some(rest) = t.strip_prefix('&') {
        t = rest.trim().to_string();
    }
    t = t.strip_prefix("mut ").unwrap_or(&t).trim().to_string();
    if t.starts_with('\'') {
        // 形如 `'a str` 之类，直接放弃
        return None;
    }
    if t == element_type {
        return Some(element_type.to_string());
    }
    const SCALARS: [&str; 8] = ["u8", "u16", "u32", "u64", "usize", "i32", "i64", "isize"];
    if SCALARS.contains(&t.as_str()) {
        return Some(t);
    }
    None
}

/// 把 `impl` 块里的方法签名解析出来。返回 (方法名, 参数类型列表, 是否实例方法)。
fn parse_signature(line: &str) -> Option<(String, Vec<String>, bool, bool)> {
    let trimmed = line.trim_start();
    // 同时支持 `pub fn` 与 `pub const fn`（smallvec 2.0 的构造器就是 const fn）。
    let rest = trimmed
        .strip_prefix("pub const fn ")
        .or_else(|| trimmed.strip_prefix("pub fn "))?;
    let name: String = rest
        .chars()
        .take_while(|c| c.is_alphanumeric() || *c == '_')
        .collect();
    if name.is_empty() {
        return None;
    }
    let open = rest.find('(')?;
    let mut depth = 0usize;
    let mut end = None;
    for (idx, ch) in rest[open..].char_indices() {
        match ch {
            '(' => depth += 1,
            ')' => {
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
    let params_raw = &rest[open + 1..close];

    // 顶层逗号切分（忽略尖括号/圆括号里的逗号）
    let mut parts: Vec<String> = Vec::new();
    let mut buf = String::new();
    let mut angle = 0i32;
    let mut paren = 0i32;
    for ch in params_raw.chars() {
        match ch {
            '<' => angle += 1,
            '>' => angle -= 1,
            '(' => paren += 1,
            ')' => paren -= 1,
            ',' if angle == 0 && paren == 0 => {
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
    if parts.is_empty() {
        // 无参函数：合法签名，但不是实例方法（`fn new() -> Self`）。
        return Some((name, Vec::new(), false, false));
    }

    let receiver = parts[0].trim();
    let takes_self = receiver.contains("self");
    // `self` 按值（不是 `&self`/`&mut self`）= 消耗对象，循环里调用会把 obj move 掉，
    // 生成出来的 harness 必定编译失败（实测：into_vec / into_boxed_slice）。
    let consumes_self = receiver == "self" || receiver.starts_with("self:");
    let mut types = Vec::new();
    for p in parts.iter().skip(1) {
        // `name: Type`
        let Some(colon) = p.find(':') else {
            return None;
        };
        types.push(p[colon + 1..].trim().to_string());
    }
    Some((name, types, takes_self, consumes_self))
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

/// 从源码里找出 `impl <type_name>` 块中可 fuzz 的实例方法。
pub fn discover_methods(
    workspace: &Path,
    type_name: &str,
    element_type: &str,
    existing: &[String],
    limit: usize,
) -> Vec<ProfileOp> {
    let mut files = Vec::new();
    collect_rs(&workspace.join("src"), &mut files);
    files.sort();

    let mut found: Vec<(String, Vec<String>)> = Vec::new();
    for file in files {
        let Ok(text) = std::fs::read_to_string(&file) else {
            continue;
        };
        let mut current_impl: Option<String> = None;
        for line in text.lines() {
            let trimmed = line.trim_start();
            if trimmed.starts_with("impl") {
                // 先跳过 impl 自身的泛型参数 `<Item, const INLINE: usize, Heap: Allocator>`，
                // 再取被实现的类型名（形如 `SmallVec<Item, INLINE, Heap> {`）。
                let after = trimmed.trim_start_matches("impl").trim();
                let rest = if after.starts_with('<') {
                    let mut depth = 0i32;
                    let mut end = after.len();
                    for (idx, ch) in after.char_indices() {
                        match ch {
                            '<' => depth += 1,
                            '>' => {
                                depth -= 1;
                                if depth == 0 {
                                    end = idx + 1;
                                    break;
                                }
                            }
                            _ => {}
                        }
                    }
                    after[end..].trim()
                } else {
                    after
                };
                let type_part = rest.split('{').next().unwrap_or(rest).trim();
                let type_token = type_part.split('<').next().unwrap_or(type_part).trim();
                let last = type_token.split("::").last().unwrap_or(type_token).trim();
                current_impl = Some(last.to_string());
                continue;
            }
            // 只有顶格（列 0）的 `}` 才是 impl 块结束；方法体的 `}` 有缩进。
            if line.starts_with('}') {
                current_impl = None;
                continue;
            }
            let Some(current) = current_impl.as_deref() else {
                continue;
            };
            if current != type_name {
                continue;
            }
            let Some((name, types, takes_self, consumes_self)) = parse_signature(line) else {
                continue;
            };
            if !takes_self || consumes_self || existing.iter().any(|m| m == &name) {
                continue;
            }
            if is_index_taking(&name) {
                continue;
            }
            if types.len() > 2 {
                continue;
            }
            let mut mapped = Vec::with_capacity(types.len());
            let mut ok = true;
            for t in &types {
                match map_arg_type(t, element_type) {
                    Some(m) => mapped.push(m),
                    None => {
                        ok = false;
                        break;
                    }
                }
            }
            if !ok {
                continue;
            }
            if found.iter().any(|(n, _)| n == &name) {
                continue;
            }
            found.push((name, mapped));
            if found.len() >= limit {
                break;
            }
        }
        if found.len() >= limit {
            break;
        }
    }

    found
        .into_iter()
        .enumerate()
        .map(|(i, (name, args))| ProfileOp::new(80 + i as u8, name, args))
        .collect()
}


/// 给 LLM 的"方法菜单"：返回 (方法名, 参数类型) 列表。
/// 与 `discover_methods` 的区别：这里**不排除**已用过的方法（模型需要看到全貌），
/// 但仍然排除索引语义方法（否则必然越界 panic）。
pub fn method_signatures(
    workspace: &std::path::Path,
    type_name: &str,
    element_type: &str,
    existing: &[String],
) -> Vec<(String, Vec<String>)> {
    discover_methods(workspace, type_name, element_type, existing, 32)
        .into_iter()
        .map(|op| (op.method, op.args))
        .collect()
}

/// 在基础画像上追加新发现的方法，得到一个变体画像。没有新方法则返回 None。
pub fn build_variant(base: &TargetProfile, extra: Vec<ProfileOp>) -> Option<TargetProfile> {
    if extra.is_empty() {
        return None;
    }
    let mut variant = base.clone();
    variant.ops.extend(extra);
    // 变体多给一点操作预算，让新加的方法有机会被连续调用
    variant.max_ops = base.max_ops.saturating_add(8).min(32);
    Some(variant)
}

/// 从 `smallvec::SmallVec<u16, 4>` 里取出类型名与元素类型。
pub fn split_type_path(type_path: &str) -> (String, String) {
    let base = type_path.split('<').next().unwrap_or(type_path).trim();
    let type_name = base.rsplit("::").next().unwrap_or(base).trim().to_string();
    let element = type_path
        .split_once('<')
        .map(|(_, rest)| rest.split(',').next().unwrap_or("").trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "u8".to_string());
    (type_name, element)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits_type_path() {
        let (t, e) = split_type_path("smallvec::SmallVec<u16, 4>");
        assert_eq!(t, "SmallVec");
        assert_eq!(e, "u16");
    }

    #[test]
    fn parses_instance_method() {
        let line = "    pub fn insert(&mut self, index: usize, element: u16) -> u16 {";
        let (name, types, takes_self, _consumes) = parse_signature(line).expect("should parse");
        assert_eq!(name, "insert");
        assert_eq!(types, vec!["usize".to_string(), "u16".to_string()]);
        assert!(takes_self);
    }

    #[test]
    fn rejects_associated_function() {
        let line = "    pub fn new() -> Self {";
        let (_, _, takes_self, _consumes) = parse_signature(line).expect("should parse");
        assert!(!takes_self);
    }

    #[test]
    fn maps_known_types_only() {
        assert_eq!(map_arg_type("usize", "u16").as_deref(), Some("usize"));
        assert_eq!(map_arg_type("u16", "u16").as_deref(), Some("u16"));
        assert_eq!(map_arg_type("&mut T", "u16"), None);
        assert_eq!(map_arg_type("String", "u16"), None);
    }

    #[test]
    fn variant_requires_extra_ops() {
        let base = TargetProfile {
            crate_name: "c".into(),
            type_path: "c::T<u16, 4>".into(),
            ctor: "c::T::<u16, 4>::new()".into(),
            ops: vec![ProfileOp::new(0, "push", vec!["u16".into()])],
            oracles: vec![],
            max_ops: 8,
        };
        assert!(build_variant(&base, vec![]).is_none());
        let v = build_variant(&base, vec![ProfileOp::new(80, "insert", vec!["usize".into(), "u16".into()])])
            .expect("variant");
        assert_eq!(v.ops.len(), 2);
        assert_eq!(v.max_ops, 16);
    }
}
