//! 危险站点扫描：把"哪些函数吃 unchecked / 索引 / 裸指针"变成可复核清单。
//!
//! 为什么不是"unsafe 密度"（2026-11-28 复核 agent-133）：Rust 里绝大多数 `unsafe`
//! 块是在**维持不变量**，被 safe API 包着，所以密度高的模块往往是守卫最严的地方。
//! 有信号的是**没有守卫的 unchecked 调用点**——它们才可能被 safe 调用打穿。
//!
//! 守卫分三档，语义不同：
//! - [`Guard::None`]：完全没有检查 → 越界/无效指针**直接进内存不安全**（ASan 面）；
//! - [`Guard::DebugAssert`]：只有 `debug_assert!`。注意本仓库 fuzz 构建的
//!   `[profile.release]` 里 `debug-assertions = true`（cargo-fuzz 模板），所以这类
//!   站点在 fuzz 里会**先 panic**——是 panic-DoS 面，不是内存安全面；
//! - [`Guard::Assert`]：release 下仍生效 → 契约，不是缺陷面。
//!
//! 这个模块只做纯文本扫描（零 I/O），调用方负责读文件与注入 prompt。

/// 一段源码里发现的一个危险调用点。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnsafeSite {
    /// 相对 crate 根的路径（调用方给的，模块本身不改写）。
    pub file: String,
    /// 1-based 行号。
    pub line: u32,
    /// 命中的调用名（`get_unchecked` / `set_len` / …）。
    pub callee: String,
    /// 该站点附近的守卫强度。
    pub guard: Guard,
    /// 最近的守卫原文（没有守卫时为 `None`）。
    ///
    /// 用途：从 `if pos + 2 <= len` / `assert!(n <= remaining)` 这类表达式反推
    /// "要进入这个站点必须先构造什么状态"（见 `faio_agents::lang::rust::precondition`）。
    pub guard_expr: Option<String>,
}

/// 站点守卫强度。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Guard {
    /// 无守卫：唯一真正的内存安全面。
    None,
    /// 只有 `debug_assert!`：fuzz 构建里 debug-assertions 开着 → 会先 panic。
    DebugAssert,
    /// `assert!` 等 release 仍生效的检查：**不是内存破坏面，但是可达 panic（DoS）面**。
    ///
    /// 2026-11-28 修正：原来标签写成"契约，不是缺陷面"，并在清单里告诉模型"不改" ——
    /// 机制一边承认有 `confirmed-dos` 栏，一边禁止模型去打可达 panic，等于自己关掉一条
    /// 证据通道（rig-core 那轮 51 个 artifact 全是 harness 自建断言，库自己的 assert 从未被当目标）。
    Assert,
}

impl Guard {
    pub fn label(self) -> &'static str {
        match self {
            Guard::None => "无守卫",
            Guard::DebugAssert => "debug_assert（fuzz 构建里会先 panic → DoS 面）",
            Guard::Assert => "assert（release 仍生效 → 可达 panic / DoS 面，不是内存破坏）",
        }
    }

    /// 是不是内存安全面（只有无守卫的才算）。
    pub fn memory_safety_surface(self) -> bool {
        self == Guard::None
    }
}

/// 会被扫描的调用名。只收"绕过边界/有效性检查"这一类。
const CALLEES: [&str; 11] = [
    "get_unchecked",
    "get_unchecked_mut",
    "set_len",
    "assume_init",
    "transmute",
    "from_raw_parts",
    "copy_nonoverlapping",
    "unreachable_unchecked",
    "from_utf8_unchecked",
    "new_unchecked",
    "from_raw_parts_mut",
];

/// 守卫回溯行数：断言通常写在调用前 1~6 行。
const GUARD_LOOKBACK: usize = 6;

fn guard_before(lines: &[&str], idx: usize) -> Guard {
    guard_and_expr(lines, idx).0
}

/// 同时给出守卫强度与守卫原文（`precondition` 要用原文反推状态档位）。
/// 从一行代码里抽标识符（去掉数字字面量与常见关键字）。
fn identifiers(line: &str) -> Vec<String> {
    const STOP: [&str; 12] = [
        "let", "mut", "fn", "self", "Self", "unsafe", "return", "as", "if", "else", "for", "in",
    ];
    let mut out = Vec::new();
    let mut cur = String::new();
    for c in line.chars() {
        if c.is_ascii_alphanumeric() || c == '_' {
            cur.push(c);
        } else {
            if !cur.is_empty() && !cur.chars().all(|c| c.is_ascii_digit()) && !STOP.contains(&cur.as_str()) {
                out.push(cur.clone());
            }
            cur.clear();
        }
    }
    if !cur.is_empty() && !cur.chars().all(|c| c.is_ascii_digit()) && !STOP.contains(&cur.as_str()) {
        out.push(cur);
    }
    out
}

/// 断言与该调用行是否**有关联**（断言文本里出现调用行用到的标识符）。
///
/// 2026-11-28 收紧：原来"回溯 6 行里出现任意 assert 就算有守卫"，于是
/// `get_unchecked` 旁边只要有一句无关的 `assert!(x > 0)`，这个站点就从危险面消失
/// → 清单里不出现 → 永远不打。现在要求断言里出现调用行的索引/长度标识符。
fn assert_relates(call_line: &str, assert_text: &str) -> bool {
    let idents = identifiers(call_line);
    let word = |hay: &str, id: &str| -> bool {
        let b = hay.as_bytes();
        let mut i = 0;
        while let Some(pos) = hay[i..].find(id) {
            let s = i + pos;
            let e = s + id.len();
            let before = s == 0 || !(b[s - 1].is_ascii_alphanumeric() || b[s - 1] == b'_');
            let after = e >= b.len() || !(b[e].is_ascii_alphanumeric() || b[e] == b'_');
            if before && after {
                return true;
            }
            i = e;
        }
        false
    };
    idents.iter().any(|id| word(assert_text, id))
}

fn guard_and_expr(lines: &[&str], idx: usize) -> (Guard, Option<String>) {
    let start = idx.saturating_sub(GUARD_LOOKBACK);
    let mut saw_assert: Option<String> = None;
    for line in lines[start..idx].iter().rev() {
        let l = line.trim();
        if l.starts_with("//") {
            continue;
        }
        // **不跨函数**：回溯到 `fn ` 声明就停。否则会捡到上一个函数的断言，
        // 把"无守卫"的站点误判成"有守卫"（实测会把相邻函数的 debug_assert 算进来）。
        if l.contains("fn ") {
            break;
        }
        if l.contains("debug_assert") && assert_relates(lines[idx], l) {
            return (Guard::DebugAssert, Some(l.to_string()));
        }
        if l.contains("assert!(") || l.contains("assert_eq!(") || l.contains("assert_ne!(") {
            // 只认**与调用行相关**的断言（见 `assert_relates` 的注释：无关断言不算守卫）。
            if assert_relates(lines[idx], l) && saw_assert.is_none() {
                saw_assert = Some(l.to_string());
            }
        }
    }
    match saw_assert {
        Some(expr) => (Guard::Assert, Some(expr)),
        None => (Guard::None, None),
    }
}

/// 扫描一份源文件的文本。
pub fn scan_source(rel: &str, text: &str) -> Vec<UnsafeSite> {
    let lines: Vec<&str> = text.lines().collect();
    let mut out = Vec::new();
    for (i, line) in lines.iter().enumerate() {
        let Some(callee) = CALLEES.iter().find(|c| line.contains(**c)) else {
            continue;
        };
        // 注释里的调用不算站点。
        let trimmed = line.trim_start();
        if trimmed.starts_with("//") {
            continue;
        }
        let (guard, guard_expr) = guard_and_expr(&lines, i);
        out.push(UnsafeSite {
            file: rel.to_string(),
            line: u32::try_from(i + 1).unwrap_or(0),
            callee: callee.trim_end_matches('(').to_string(),
            guard,
            guard_expr,
        });
    }
    out
}

/// 渲染成 harness 生成用的清单（按风险排序：无守卫优先）。
///
/// `max` 限制条数（prompt 预算有限）；调用方应先按 [`risk_order`] 排序。
pub fn render_checklist(sites: &[UnsafeSite], max: usize) -> String {
    if sites.is_empty() {
        return String::new();
    }
    let mut sorted = sites.to_vec();
    sorted.sort_by_key(|s| (s.guard, s.file.clone(), s.line));
    let unguarded = sorted.iter().filter(|s| s.guard.memory_safety_surface()).count();
    let mut out = String::new();
    out.push_str("\n## 危险站点清单（源码扫描结果，必须覆盖；无守卫的优先）\n\n");
    out.push_str(&format!(
        "共 {} 个 unchecked 类调用点，其中**无守卫** {} 个（只有这些是内存安全面）。\n\n",
        sorted.len(),
        unguarded
    ));
    out.push_str("| 站点 | 调用 | 守卫 | 怎么打 |\n|---|---|---|---|\n");
    for s in sorted.iter().take(max) {
        out.push_str(&format!(
            "| `{}:{}` | `{}` | {} | {} |\n",
            s.file,
            s.line,
            s.callee,
            s.guard.label(),
            if s.guard.memory_safety_surface() {
                "索引/长度由输入决定，构造越界读或写"
            } else if s.guard == Guard::DebugAssert {
                "越界参数（会先 panic，记 DoS 不记内存破坏）"
            } else {
                "可以打：命中记 DoS / panic（不是内存破坏）；构造让断言为假的输入"
            }
        ));
    }
    out.push_str(
        "\n**参数分布必须包含边界值**：`0`、`len-1`、`len`、`len+1`、`cap`、`cap+1`、\
         空输入、全 `0x00`、全 `0xFF`；以及状态化序列（填满再 push、drain 中途插入、\
         自引用切片别名）。随机字节几乎不会落到这些点上。\n",
    );
    out
}

/// 风险排序：无守卫 → debug_assert → assert。
pub fn risk_order(sites: &[UnsafeSite]) -> Vec<UnsafeSite> {
    let mut v = sites.to_vec();
    v.sort_by_key(|s| (s.guard, s.file.clone(), s.line));
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scans_unchecked_family_and_classifies_guards() {
        let src = "\
pub fn a(buf: &[u8], i: usize) -> u8 {
    debug_assert!(i < buf.len());
    unsafe { *buf.get_unchecked(i) }
}

pub fn b(buf: &[u8], i: usize) -> u8 {
    unsafe { *buf.get_unchecked(i) }
}

pub fn c(v: &mut Vec<u8>, n: usize) {
    assert!(n <= v.capacity());
    unsafe { v.set_len(n) }
}

pub fn d(p: *const u8, n: usize) -> &'static [u8] {
    unsafe { std::slice::from_raw_parts(p, n) }
}
";
        let sites = scan_source("src/lib.rs", src);
        assert_eq!(sites.len(), 4, "{sites:?}");
        assert_eq!(sites[0].guard, Guard::DebugAssert);
        assert_eq!(sites[0].callee, "get_unchecked");
        assert_eq!(sites[1].guard, Guard::None, "无守卫才是内存安全面");
        assert_eq!(sites[2].guard, Guard::Assert);
        assert_eq!(sites[3].guard, Guard::None);
        assert!(sites[3].callee.starts_with("from_raw_parts"));
    }

    #[test]
    fn comments_are_not_sites() {
        let src = "// 不要写 get_unchecked\n/// 见 set_len\n";
        assert!(scan_source("src/lib.rs", src).is_empty());
    }

    #[test]
    fn checklist_is_risk_ordered_and_carries_boundary_values() {
        let sites = vec![
            UnsafeSite {
                file: "src/lib.rs".into(),
                line: 10,
                callee: "set_len".into(),
                guard: Guard::Assert,
                guard_expr: None,
            },
            UnsafeSite {
                file: "src/lib.rs".into(),
                line: 20,
                callee: "get_unchecked".into(),
                guard: Guard::None,
                guard_expr: None,
            },
        ];
        let text = render_checklist(&sites, 10);
        let unguarded_pos = text.find("get_unchecked").expect("unguarded");
        let assert_pos = text.find("set_len").expect("assert");
        assert!(unguarded_pos < assert_pos, "无守卫必须排在前面\n{text}");
        for v in ["`0`", "len-1", "len+1", "cap", "空输入", "全 `0xFF`"] {
            assert!(text.contains(v), "缺边界值 {v}\n{text}");
        }
        assert!(text.contains("无守卫** 1 个"), "{text}");
    }

    #[test]
    fn empty_sites_render_nothing() {
        assert!(render_checklist(&[], 10).is_empty());
        assert!(risk_order(&[]).is_empty());
    }
}
