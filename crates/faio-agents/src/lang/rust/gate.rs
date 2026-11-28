//! Rust harness 的机械门：拦"假 harness"（不消费输入 / 伪造库内部状态）。
//!
//! C 路径有一整套"手工伪造库内部 struct / 手工 malloc"的检测
//! （[`crate::evolve::fabricated_struct_violation_with_public`]）。Rust 的等价风险
//! 不是"伪造 struct"——跨 crate 根本命名不到私有类型——而是：
//!
//! 1. **不消费输入**：body 根本没读 `Unstructured`，跑多久都碰不到目标代码；
//! 2. **伪造状态**：`mem::zeroed` / `mem::uninitialized` / `MaybeUninit::uninit` /
//!    `from_raw_parts` / `assume_init` 造出库对象或切片，绕过库的构造/解码路径；
//! 3. **transmute 进库类型**：把字节硬解释成目标 crate 的公开类型。
//!
//! **不判空指针**：`p.as_ptr().is_null()` 是合法 oracle 断言（2026-11-27 实测误伤过一次），
//! 而真正的空指针解引用会直接崩，smoke/证据链会抓到——不需要源码门。
//!
//! 判定在**去注释/去字符串**后的源码上做（防注释绕过），且只对 body 形态生效：
//! 旧形态（自己写 `fuzz_target!`）没有统一入口函数，判据不成立（gate 另有形态门）。
//!
//! 为什么要有这条门：no-op body（`fn harness(u: &mut Unstructured) {}`）能通过
//! 形态判定、能编译、能过空 corpus smoke——**在此门之前没有任何一道门能拦住它**，
//! 结果是一整轮"跑成功但一行目标代码没执行"。

use std::collections::BTreeSet;
use std::path::Path;

use crate::lang::rust::tool::{detect_shape, SourceShape};

/// 一条"这个 harness 是假的"的机械证据。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Violation {
    /// 账本里的判据名（进 `gate/*.json` 与拒绝记录，便于统计）。
    pub judge: String,
    /// 给人看的一句话（点名命中的写法）。
    pub detail: String,
    /// 一行可执行的修法（回灌给 agent）。
    pub fix: String,
}

impl Violation {
    pub fn new(judge: impl Into<String>, detail: impl Into<String>, fix: impl Into<String>) -> Self {
        Self {
            judge: judge.into(),
            detail: detail.into(),
            fix: fix.into(),
        }
    }
}

/// 硬性伪造写法：出现即拒（在 fuzz body 里没有合法用途）。
const FABRICATION: [(&str, &str); 5] = [
    ("mem::zeroed", "用 `std::mem::zeroed` 造对象"),
    (
        "mem::uninitialized",
        "用 `std::mem::uninitialized` 造对象",
    ),
    ("MaybeUninit::uninit", "用 `MaybeUninit::uninit` 造对象"),
    (
        "from_raw_parts",
        "用 `core::slice::from_raw_parts` 从裸指针造切片",
    ),
    (
        "assume_init",
        "用 `assume_init` 把未初始化内存当成值",
    ),
];

const FIX_FABRICATED: &str = "用目标库自己的构造/解码入口（`new` / `try_from` / `decode` / `from_*`）\
                              造对象；不要用零值内存、未初始化内存或 transmute 绕过库入口";

/// 边界档位的可识别构造（出现 **≥2** 个才放行）。
///
/// 为什么要有这条准入（2026-11-28 复核 agent-134 的 B3）：`precondition.rs` 只是把
/// "守卫 → 输入档位"写进 prompt，agent 仍可以写一个永远落在合法域的解码器；
/// 那种 harness 跑再多 execs 也碰不到 `len == cap` 这类临界态。
/// 这条判据把"档位"从建议变成**准入条件**：至少两档边界构造，否则按可修复违规重派。
pub const BOUNDARY_MARKERS: [&str; 10] = [
    "saturating_sub",
    "checked_sub",
    "checked_add",
    "len() - 1",
    "len() + 1",
    "cap()",
    "capacity()",
    "% 8",
    "% 16",
    "- 1",
];

/// 边界档位缺失 → 可修复违规（不是拒绝，是重派并给出明确修法）。
pub fn boundary_states_violation(body: &str) -> Option<Violation> {
    if detect_shape(body) != SourceShape::Body {
        return None;
    }
    let stripped = crate::gate::strip_comments_and_strings(body);
    let hits = BOUNDARY_MARKERS
        .iter()
        .filter(|m| stripped.contains(*m))
        .count();
    if hits >= 2 {
        return None;
    }
    Some(Violation::new(
        "no_boundary_states",
        "harness 没有任何边界档位构造：参数永远落在合法域，碰不到 len==cap 这类临界态",
        "用 `len()-1` / `len()` / `len()+1` / `cap()` / `saturating_sub(1)` 等至少 **两档**         构造参数；先把容器推到接近满，再做插入/删除/扩容",
    ))
}

/// 不带"库类型白名单"的判据（只查与具体库无关的硬写法）。
pub fn fake_harness_violation(body: &str) -> Option<Violation> {
    fake_harness_violation_with_types(body, &BTreeSet::new())
}

/// 带"目标 crate 公开类型名"的判据：`transmute` 只在硬解释库类型时才判违约。
///
/// 为什么不一刀切禁 `transmute`：harness 自己定义的小枚举用它做转换是合法的，
/// 误伤一个合法 harness 比放过一个可疑 harness 贵得多（C 侧 2026-11-21 的教训）。
pub fn fake_harness_violation_with_types(
    body: &str,
    library_types: &BTreeSet<String>,
) -> Option<Violation> {
    // 只判 body 形态：旧形态没有统一入口函数。
    if detect_shape(body) != SourceShape::Body {
        return None;
    }
    let stripped = crate::gate::strip_comments_and_strings(body);
    let Some(param) = harness_param(&stripped) else {
        return None;
    };
    let body_text = after_harness_signature(&stripped);
    if !consumes_input(body_text, &param) {
        return Some(Violation::new(
            "no_input_consumption",
            "harness body 没有从输入里读任何字节：跑多久都不会碰到目标代码",
            format!(
                "用 `{param}.arbitrary()` / `next_op(&mut {param})` 解码输入，\
                 再把解出的值喂给目标 API（body 里禁止空实现）"
            ),
        ));
    }
    for (needle, what) in FABRICATION {
        if stripped.contains(needle) {
            return Some(Violation::new(
                format!("fabricated_state:{needle}"),
                what,
                FIX_FABRICATED,
            ));
        }
    }
    if stripped.contains("transmute") && mentions_any_ident(&stripped, library_types) {
        return Some(Violation::new(
            "fabricated_state:transmute_library_type",
            "用 `transmute` 把字节硬解释成目标 crate 的类型",
            FIX_FABRICATED,
        ));
    }
    None
}

/// 从 `fn harness(<param>: &mut ...)` 里取参数名（body 协议不锁死参数名）。
///
/// 只剥 `mut ` 关键字：`_u` 这种下划线开头的参数名要**原样保留**——否则
/// `let _ = helper(_u);` 会被当成"没消费输入"，把一个合法 harness 误伤掉。
fn harness_param(stripped: &str) -> Option<String> {
    let at = stripped.find("fn harness")?;
    let open = stripped[at..].find('(')? + at;
    let rest = stripped[open + 1..].trim_start();
    let rest = rest.strip_prefix("mut ").unwrap_or(rest).trim_start();
    let name: String = rest
        .chars()
        .take_while(|c| c.is_alphanumeric() || *c == '_')
        .collect();
    if name.is_empty() {
        None
    } else {
        Some(name)
    }
}

/// body 的正文（签名后面的花括号内），用于"有没有读输入"的判定。
fn after_harness_signature(stripped: &str) -> &str {
    let Some(at) = stripped.find("fn harness") else {
        return stripped;
    };
    match stripped[at..].find('{') {
        Some(b) => &stripped[at + b + 1..],
        None => stripped,
    }
}

/// body 是否真的用到输入。
///
/// 判据故意宽松：只要**提到输入参数**（自己读、或整段交给 helper）就算消费。
/// 真正的 no-op 是"签名之后根本不提参数"（`{}` / 只做常量计算）。
/// 更严格的"读了输入但没用上"由运行期链接证明（`SymbolProof`）兜底——
/// 静态门宁可放过一个可疑 harness，也不能误伤一个合法 harness。
fn consumes_input(body_text: &str, param: &str) -> bool {
    mentions_ident(body_text, param)
        || body_text.contains("next_op(")
        || body_text.contains("as_slice(")
        || body_text.contains("as_bytes(")
        || body_text.contains("take_rest(")
}

/// 标识符是否按词边界出现（`u` 不命中 `u8` / `usize`）。
fn mentions_ident(text: &str, name: &str) -> bool {
    if name.is_empty() {
        return false;
    }
    let mut from = 0usize;
    while let Some(rel) = text[from..].find(name) {
        let start = from + rel;
        let before_ok = start == 0
            || !text[..start]
                .chars()
                .next_back()
                .map(|c| c.is_alphanumeric() || c == '_')
                .unwrap_or(false);
        let end = start + name.len();
        let after_ok = !text[end..]
            .chars()
            .next()
            .map(|c| c.is_alphanumeric() || c == '_')
            .unwrap_or(false);
        if before_ok && after_ok {
            return true;
        }
        from = end;
    }
    false
}

/// 目标 crate 的公开类型名（`pub struct` / `pub enum` / `pub type`）。
///
/// 只扫 `<src>/src` 下的 `.rs`，有文件预算（大仓库上不能为了一个判据扫全树）。
pub fn public_type_names(src_root: &Path) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    let mut budget = 4000usize;
    let mut stack = vec![src_root.join("src")];
    while let Some(dir) = stack.pop() {
        if budget == 0 {
            break;
        }
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
                continue;
            }
            if path.extension().map(|x| x != "rs").unwrap_or(true) {
                continue;
            }
            budget = budget.saturating_sub(1);
            let Ok(text) = std::fs::read_to_string(&path) else {
                continue;
            };
            for name in scan_public_types(&text) {
                out.insert(name);
            }
        }
    }
    out
}

fn scan_public_types(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    for kw in ["pub struct ", "pub enum ", "pub type "] {
        let mut rest = text;
        while let Some(i) = rest.find(kw) {
            let after = &rest[i + kw.len()..];
            let name: String = after
                .chars()
                .take_while(|c| c.is_alphanumeric() || *c == '_')
                .collect();
            if !name.is_empty() {
                out.push(name);
            }
            rest = after;
        }
    }
    out
}

/// `text` 里是否出现过这些标识符之一（按词边界，避免 `String` 命中 `to_string`）。
fn mentions_any_ident(text: &str, names: &BTreeSet<String>) -> bool {
    if names.is_empty() {
        return false;
    }
    for name in names {
        let mut from = 0usize;
        while let Some(rel) = text[from..].find(name.as_str()) {
            let start = from + rel;
            let before_ok = start == 0
                || !text[..start]
                    .chars()
                    .next_back()
                    .map(|c| c.is_alphanumeric() || c == '_')
                    .unwrap_or(false);
            let end = start + name.len();
            let after_ok = !text[end..]
                .chars()
                .next()
                .map(|c| c.is_alphanumeric() || c == '_')
                .unwrap_or(false);
            if before_ok && after_ok {
                return true;
            }
            from = end;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    fn body(inner: &str) -> String {
        format!("pub fn harness(u: &mut arbitrary::Unstructured<'_>) {{\n{inner}\n}}\n")
    }

    /// B3 回归：没有边界构造的 harness 必须被判可修复违规；有两档就放行。
    #[test]
    fn boundary_states_are_required_by_admission() {
        let flat = "pub fn harness(u: &mut arbitrary::Unstructured<'_>) {\n    let n = u.arbitrary::<u8>().unwrap_or(0) as usize;\n    let _ = parse(&[0u8; 4][..n.min(4)]);\n}\n";
        let v = boundary_states_violation(flat).expect("无边界档位必须被拒");
        assert_eq!(v.judge, "no_boundary_states");
        assert!(v.fix.contains("len()"), "{}", v.fix);
        let bounded = "pub fn harness(u: &mut arbitrary::Unstructured<'_>) {\n    let n = u.arbitrary::<u8>().unwrap_or(0) as usize;\n    let idx = match n % 8 { 0 => 0, 1 => v.len() - 1, 2 => v.len(), 3 => v.capacity(), _ => n % (v.len() + 1) };\n    let _ = v.get(idx);\n}\n";
        assert!(boundary_states_violation(bounded).is_none(), "两档以上必须放行");
    }

    #[test]
    fn noop_body_is_rejected() {
        let v = fake_harness_violation(&body("    // 什么都不做")).expect("no-op 必须被拒");
        assert_eq!(v.judge, "no_input_consumption");
        assert!(v.detail.contains("没有从输入里读"));
    }

    #[test]
    fn comment_bypass_does_not_help() {
        // 在注释里写 `u.arbitrary()` 不能骗过判定（先剥注释）。
        let v = fake_harness_violation(&body("    // u.arbitrary()\n    let _ = 1;"))
            .expect("注释绕过必须被拒");
        assert_eq!(v.judge, "no_input_consumption");
    }

    #[test]
    fn legitimate_body_passes() {
        let text = body(
            "    let op = next_op(u).unwrap();\n    let _ = arrayvec::ArrayVec::<u8, 8>::new().try_push(op.a);",
        );
        assert!(fake_harness_violation(&text).is_none(), "{text}");
    }

    #[test]
    fn zeroed_is_rejected() {
        let text = body("    let x: Foo = unsafe { std::mem::zeroed() };\n    let _ = x;\n    let _ = u.arbitrary::<u8>();");
        let v = fake_harness_violation(&text).expect("zeroed 必须被拒");
        assert!(v.judge.starts_with("fabricated_state"), "{}", v.judge);
        assert!(v.fix.contains("new") || v.fix.contains("try_from"));
    }

    /// 回归（2026-11-27 实测误伤）：合法 oracle 里的 `as_ptr().is_null()` 不是伪造。
    /// 真实 harness_0004 用了它，被"空指针"规则整条拒掉——误伤比放过贵，规则已删。
    #[test]
    fn null_pointer_check_in_oracle_is_allowed() {
        let text = body(
            "    let n = u.arbitrary::<u8>().unwrap();\n    let v = arrayvec::ArrayVec::<u8, 8>::new();\n    assert!(!v.as_ptr().is_null(), \"ORACLE:Invariant: as_ptr 非空\");\n    let _ = n;",
        );
        assert!(fake_harness_violation(&text).is_none(), "{text}");
    }

    #[test]
    fn transmute_of_library_type_is_rejected_but_local_transmute_is_not() {
        let types: BTreeSet<String> = ["ArrayVec", "ArrayString"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        let bad = body(
            "    let b = [0u8; 8];\n    let v: ArrayVec<u8, 8> = unsafe { std::mem::transmute(b) };\n    let _ = v;\n    let _ = u.arbitrary::<u8>();",
        );
        let v = fake_harness_violation_with_types(&bad, &types).expect("transmute 库类型必须被拒");
        assert!(v.judge.contains("transmute"), "{}", v.judge);

        // harness 自己的枚举：允许（误伤比放过贵）
        let ok = body(
            "    let n = u.arbitrary::<u8>().unwrap();\n    let local: Local = unsafe { std::mem::transmute(n) };\n    let _ = local;",
        );
        assert!(fake_harness_violation_with_types(&ok, &types).is_none());
    }

    #[test]
    fn legacy_shape_is_not_judged_here() {
        let legacy = "#![no_main]\nuse libfuzzer_sys::fuzz_target;\nfuzz_target!(|data: &[u8]| {});\n";
        assert!(fake_harness_violation(legacy).is_none());
    }

    #[test]
    fn parameter_rename_is_respected() {
        let text = "pub fn harness(data: &mut arbitrary::Unstructured<'_>) {\n    let _ = data.arbitrary::<u8>();\n}\n";
        assert!(fake_harness_violation(text).is_none(), "{text}");
    }

    #[test]
    fn public_type_scan_and_word_boundaries() {
        let dir = std::env::temp_dir().join(format!(
            "faio-rust-gate-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(dir.join("src")).unwrap();
        std::fs::write(
            dir.join("src/lib.rs"),
            "pub struct ArrayVec<T, const N: usize>(T, [T; N]);\npub enum Error { X }\nstruct Private;\n",
        )
        .unwrap();
        let names = public_type_names(&dir);
        assert!(names.contains("ArrayVec"));
        assert!(names.contains("Error"));
        assert!(!names.contains("Private"));
        let mut set = BTreeSet::new();
        set.insert("ArrayVec".to_string());
        assert!(mentions_any_ident("let v: ArrayVec<u8, 8>;", &set));
        assert!(!mentions_any_ident("let s = to_arrayvec_string();", &set));
        std::fs::remove_dir_all(&dir).ok();
    }
}
