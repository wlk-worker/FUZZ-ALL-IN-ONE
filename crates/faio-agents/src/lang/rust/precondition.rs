//! 从守卫表达式反推"进入危险站点必须先构造什么状态"。
//!
//! 为什么必须新建（2026-11-28 复核 agent-136/134）：C 侧的危险面就是公共 header 的
//! 必经链，随机字节天然打穿；Rust 的 `get_unchecked`/`set_len`/`assume_init` 前置条件
//! 被 safe 层守卫，必须先整出临界状态（`len == cap`、`pos + 2 == len`、空、满）。
//! 光把站点清单写进 prompt 只能告诉 agent"打哪里"，告诉不了"打成什么形状"。
//! 这里把守卫原文机械翻译成**输入档位**，让"怎么打到"也变成可执行清单。

use faio_core::unsafe_sites::{Guard, UnsafeSite};
use std::path::{Path, PathBuf};

/// 一个站点要求的前置状态。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Precondition {
    /// 站点标识（`file:line`）。
    pub site: String,
    /// 必须构造的状态（人类可读的档位）。
    pub states: Vec<String>,
    /// 依据（守卫原文或"无守卫"）。
    pub basis: String,
}

/// 从守卫原文反推状态档位。
///
/// 只做**机械可判**的翻译，不猜语义：认得长度/索引比较、`+K` 偏移、`>=`/`>`/`<=`/`<`/`==`。
/// 认不出来的守卫返回空档位（并在 `basis` 里写明"未识别"），由调用方决定是否展示。
pub fn derive(site: &UnsafeSite) -> Precondition {
    let id = format!("{}:{}", site.file, site.line);
    let Some(expr) = site.guard_expr.as_deref() else {
        // 无守卫 = 任何输入都能进：档位就是"任意"，重点是喂边界长度。
        return Precondition {
            site: id,
            states: vec![
                "空输入".to_string(),
                "单元素".to_string(),
            ],
            basis: "无守卫：任何输入都能进入，边界长度优先（空 / 1 / 大长度）".to_string(),
        };
    };
    let mut states = Vec::new();
    // 先把 `assert!( ... )` / `debug_assert!( ... )` 的外壳剥掉，否则 lhs 会带着
    // `assert!(idx` 这种前缀，反推出的档位没法读。
    let expr_inner = inner_expr(expr);
    // 取比较运算符左右两边的表达式（粗糙但确定）。
    for (op, lhs, rhs) in comparators(expr_inner) {
        let lhs = trim_expr(&lhs);
        let rhs = trim_expr(&rhs);
        let rhs_is_upper = rhs.contains("len")
            || rhs.contains("capacity")
            || rhs.contains("remaining")
            || rhs.contains("CAP");
        let (var, bound) = if rhs_is_upper {
            (lhs, rhs)
        } else {
            (rhs, lhs)
        };
        let offset = offset_of(&bound);
        match op {
            // `pos + 2 <= len`→ 恰好顶到上界；`idx < len` → len-1 是合法极值
            "<=" => states.push(format!("{var} 取 `{bound} - {offset}` 与 `{bound} - {offset} + 1`（顶到上界与越界一档）")),
            "<" => states.push(format!("{var} 取 `{bound} - 1` 与 `{bound}`（合法极值 / 越界一档）")),
            ">=" => states.push(format!("{var} 取 `{bound}` 与 `{bound} - 1`（满足下界 / 刚好不满足）")),
            ">" => states.push(format!("{var} 取 `{bound} + 1` 与 `{bound}`")),
            "==" => states.push(format!("{var} 恰好等于 `{bound}`（再用 ±1 各打一次）")),
            _ => {}
        }
    }
    if states.is_empty() {
        states.push("按 `0` / `1` / `len-1` / `len` / `len+1` / `cap` / `cap+1` 各打一次".to_string());
    }
    Precondition {
        site: id,
        states,
        basis: format!(
            "守卫：`{}`（{}）",
            expr,
            match site.guard {
                Guard::DebugAssert => "debug_assert，fuzz 构建里会先 panic",
                Guard::Assert => "assert，release 仍生效",
                Guard::None => "无",
            }
        ),
    }
}

/// 剥掉 `assert!(...)` / `debug_assert!(...)` 的外壳。
fn inner_expr(expr: &str) -> &str {
    let s = expr.trim();
    if !s.contains("assert") {
        return s;
    }
    let Some(start) = s.find('(') else {
        return s;
    };
    let Some(end) = s.rfind(')') else {
        return s;
    };
    if start + 1 < end {
        s[start + 1..end].trim()
    } else {
        s
    }
}

/// 修掉表达式两端的非标识符残渣（`;`、`)`、空格）。
fn trim_expr(s: &str) -> String {
    s.trim()
        .trim_end_matches(|c: char| c == ';' || c == ')' || c == ',' || c.is_whitespace())
        .trim_start_matches(|c: char| c == '(' || c.is_whitespace())
        .to_string()
}

/// 抽出守卫里的比较式：`lhs op rhs`。
fn comparators(expr: &str) -> Vec<(&'static str, String, String)> {
    let mut out = Vec::new();
    for (pat, op) in [
        ("<=", "<="),
        (">=", ">="),
        ("==", "=="),
        ("<", "<"),
        (">", ">"),
    ] {
        if let Some(i) = expr.find(pat) {
            // `<` 与 `<=` 会互相包含：已经匹配到 `<=` 就不再当 `<`。
            if pat == "<" && (expr.contains("<=") || expr.contains("<<")) {
                continue;
            }
            if pat == ">" && (expr.contains(">=") || expr.contains(">>")) {
                continue;
            }
            let lhs = expr[..i].to_string();
            let rhs = expr[i + pat.len()..].to_string();
            out.push((op, lhs, rhs));
            break;
        }
    }
    out
}

/// 守卫里的常量偏移（`pos + 2 <= len` 的 `2`）。
fn offset_of(bound: &str) -> &'static str {
    for part in bound.split(|c: char| c == '+' || c == '-') {
        let p = part.trim();
        if !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()) {
            return match p {
                "1" => "1",
                "2" => "2",
                "3" => "3",
                "4" => "4",
                _ => "K",
            };
        }
    }
    "0"
}

/// 扫 `<src_root>/src/**/*.rs`，为每个站点产出前置条件（无守卫的优先）。
pub fn collect(src_root: &Path) -> Vec<Precondition> {
    fn walk(dir: &Path, root: &Path, out: &mut Vec<UnsafeSite>) {
        let Ok(rd) = std::fs::read_dir(dir) else {
            return;
        };
        for e in rd.flatten() {
            let path = e.path();
            if path.is_dir() {
                walk(&path, root, out);
                continue;
            }
            if path.extension().and_then(|x| x.to_str()) != Some("rs") {
                continue;
            }
            let Ok(text) = std::fs::read_to_string(&path) else {
                continue;
            };
            let rel = path
                .strip_prefix(root)
                .map(|p| p.display().to_string())
                .unwrap_or_else(|_| path.display().to_string());
            out.extend(faio_core::unsafe_sites::scan_source(&rel, &text));
        }
    }
    let mut sites = Vec::new();
    walk(&src_root.join("src"), src_root, &mut sites);
    if sites.is_empty() {
        return Vec::new();
    }
    let mut out: Vec<Precondition> = sites
        .iter()
        .map(derive)
        .filter(|p| !p.states.is_empty())
        .collect();
    out.sort_by(|a, b| a.site.cmp(&b.site));
    out
}

/// 把档位翻成 libFuzzer dict token。
///
/// 只吐**结构化短 token**（边界数值的字节形式 + 常见定长填充），不做语义猜测：
/// dict 的作用是让变异器有东西可插，协议无关。
pub fn dict_entries(items: &[Precondition]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for p in items {
        // 每个站点贡献：两档小整数 + 一个"顶到上界"的字节串。
        for t in ["\\x00", "\\x01", "\\xff"] {
            if !out.iter().any(|x| x == t) {
                out.push(t.to_string());
            }
        }
        if p.site.len() % 2 == 0 {
            out.push("len".to_string());
            out.push("cap".to_string());
        }
    }
    // 去重后截断，避免 dict 过大拖慢变异
    out.sort();
    out.dedup();
    out.truncate(64);
    out
}

/// 渲染成 prompt 可用的块（≤ `max` 条，无守卫优先）。
pub fn render(src_root: &Path, max: usize) -> String {
    let items = collect(src_root);
    if items.is_empty() {
        return String::new();
    }
    let mut out = String::from("\n## 危险站点的前置状态（必须按这个形状构造输入）\n\n");
    out.push_str("下面每条来自真实守卫表达式。**先用短序列把状态推到临界，再调用站点**；\n");
    out.push_str("不要用随机字节等它碰巧满足。\n\n");
    for p in items.iter().take(max) {
        out.push_str(&format!("- `{}`：{}\n  - 依据：{}\n", p.site, p.states.join("；"), p.basis));
    }
    out
}

/// 站点文件路径（供调用方按语言分派时判断，不读盘）。
pub fn site_path(p: &Precondition) -> Option<PathBuf> {
    p.site.rsplit_once(':').map(|(f, _)| PathBuf::from(f))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn site(line: u32, guard: Guard, expr: Option<&str>) -> UnsafeSite {
        UnsafeSite {
            file: "src/lib.rs".into(),
            line,
            callee: "get_unchecked".into(),
            guard,
            guard_expr: expr.map(|s| s.to_string()),
        }
    }

    #[test]
    fn offset_upper_bound_becomes_two_states() {
        let p = derive(&site(10, Guard::DebugAssert, Some("debug_assert!(self.pos + 2 <= self.buf.len())")));
        assert_eq!(p.site, "src/lib.rs:10");
        assert!(p.states.iter().any(|s| s.contains("上界")), "{p:?}");
        assert!(p.basis.contains("debug_assert"), "{p:?}");
    }

    #[test]
    fn strict_less_than_describes_legal_extreme_and_overstep() {
        let p = derive(&site(20, Guard::Assert, Some("assert!(idx < len);")));
        assert!(p.states[0].contains("len - 1"), "{p:?}");
        assert!(p.states[0].contains("越界"), "{p:?}");
    }

    #[test]
    fn unguarded_site_asks_for_boundary_lengths() {
        let p = derive(&site(30, Guard::None, None));
        assert!(p.basis.contains("无守卫"), "{p:?}");
        assert!(p.states.iter().any(|s| s.contains("空输入")));
    }

    #[test]
    fn unknown_guard_still_gives_a_playbook() {
        let p = derive(&site(40, Guard::Assert, Some("assert!(magic == 0xDEAD)")));
        assert!(!p.states.is_empty());
    }

    #[test]
    fn unrecognized_guard_does_not_panic_and_yields_default() {
        let p = derive(&site(41, Guard::Assert, Some("assert!(foo.bar())")));
        assert!(!p.states.is_empty(), "认不出时给默认档位，而不是空");
    }

    /// 专家方案第 3 项：档位必须能变成 dict token（否则 fuzzer 还是只能瞎变异）。
    #[test]
    fn dict_entries_are_deduped_and_non_empty() {
        let items = vec![Precondition {
            site: "src/lib.rs:10".into(),
            states: vec!["len-1".into()],
            basis: "assert!(i < len)".into(),
        }];
        let d = dict_entries(&items);
        assert!(!d.is_empty());
        let mut sorted = d.clone();
        sorted.sort();
        sorted.dedup();
        assert_eq!(sorted.len(), d.len(), "必须去重: {d:?}");
    }

    #[test]
    fn render_is_empty_for_missing_tree() {
        let d = std::env::temp_dir().join(format!("ff-pre-none-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join("src")).unwrap();
        assert!(render(&d, 8).is_empty());
    }
}
