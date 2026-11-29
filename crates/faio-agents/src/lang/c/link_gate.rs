//! H1 门禁的符号集来源与可达性判据（2026-11-24 验收复核 B3）。
//!
//! 旧实现把 `facts.libs` 归档里的**全部**导出符号当"目标符号"。目标一旦把第三方
//! 引擎静态内联进来（很常见），引擎符号也会进"目标集" → 门禁恒 PASS、判别力为 0：
//! 实测三个"一行目标代码都没执行"的 harness 命中 1,972 ≥ 100，**全部通过**。
//!
//! 新判据不看数量，看**可达性**：harness 直接引用的目标符号里，至少要有一个
//! 出现在**定义它的那个归档成员之外**的源文件里 —— 也就是"目标的其它代码真的会调它"。
//! 定义所在成员来自 `nm -A --defined-only`，不需要库名、不需要调用图。
//!
//! 纯函数全在这里，用固定输入钉住行为。

use std::collections::{BTreeMap, BTreeSet};

/// 一次编译最多检查这么多个引用符号（防病态 harness 把 grep 拉长）。
pub const MAX_REFS: usize = 64;

/// 扫描调用点时跳过的目录名（第三方/引擎/构建产物）。**通用命名，不含库名**。
pub const SKIP_DIRS: &[&str] = &[
    "third_party",
    "third-party",
    "thirdparty",
    "vendor",
    "vendored",
    "external",
    "extern",
    "deps",
    "subprojects",
    "contrib",
    "extra_lib",
    "node_modules",
    "build",
    ".git",
    "target",
    "CMakeFiles",
];

/// C/C++ 关键字：出现在 `(` 前面但显然不是函数调用。
const NOT_CALLS: &[&str] = &[
    "if",
    "while",
    "for",
    "switch",
    "return",
    "sizeof",
    "catch",
    "do",
    "else",
    "defined",
    "__attribute__",
    "__declspec",
    "alignof",
    "typeof",
    "__typeof__",
    "static_assert",
    "_Static_assert",
    "decltype",
    "alignas",
    "noexcept",
    "template",
    "operator",
    "new",
    "delete",
    "throw",
];

fn is_ident_start(b: u8) -> bool {
    b == b'_' || b.is_ascii_alphabetic()
}

fn is_ident_byte(b: u8) -> bool {
    b == b'_' || b.is_ascii_alphanumeric()
}

fn is_space(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\n' | b'\r')
}

/// 从 harness 源码里抽"直接调用的符号"，与目标符号集求交（排序去重，限 [`MAX_REFS`]）。
pub fn referenced_symbols(body: &str, target: &BTreeSet<String>) -> Vec<String> {
    let bytes = body.as_bytes();
    let mut out: BTreeSet<String> = BTreeSet::new();
    let mut i = 0usize;
    while i < bytes.len() {
        if !is_ident_start(bytes[i]) {
            i += 1;
            continue;
        }
        let start = i;
        while i < bytes.len() && is_ident_byte(bytes[i]) {
            i += 1;
        }
        let name = &body[start..i];
        let mut j = i;
        while j < bytes.len() && is_space(bytes[j]) {
            j += 1;
        }
        if j < bytes.len()
            && bytes[j] == b'('
            && !NOT_CALLS.contains(&name)
            && target.contains(name)
        {
            out.insert(name.to_string());
        }
    }
    out.into_iter().take(MAX_REFS).collect()
}

/// 从 demangle 后的符号文本里取"裸函数名"。
///
/// `httplib::detail::parse_query_text(char const*, unsigned long, ...)` → `parse_query_text`
///
/// 为什么需要（2026-11-29 cpp-httplib R1 实测）：H1 门禁拿 harness 源码里的**裸标识符**
/// 去和 `nm` 的符号表求交，而 C++ 的符号是 `_ZN7httplib6detail17parse_query_textEPKcm…`
/// —— `target.contains("parse_query_text")` 恒假 → `refs` 恒空 → 每次编译都被判
/// "没有调用目标库的任何导出符号" → 而 `exit` 的完成判据又绑在编译成功上
/// （`ArtifactAndVerified`）→ 四路 agent 永远无法收尾，只能烧满 20 epoch。
///
/// 只收长度 ≥4 的纯标识符：`get`/`add`/`run` 这类短名做裸名会误命中（`targetget`）。
pub fn bare_symbol_name(demangled: &str) -> Option<String> {
    let head = strip_param_list(demangled.trim());
    // 模板实参里可能还有 `::`（`prepare_content_receiver<httplib::Response>`）：
    // 先剥掉所有 `<…>` 组，否则 `rsplit("::")` 会停在模板实参里，裸名取成 `Response>`，
    // 这类目标符号（目标自己的模板实例）就永远进不了裸名索引。
    let head = strip_template_args(head);
    let last = head.rsplit("::").next()?.trim();
    let last = last.trim_start_matches('~');
    let last = last.split('<').next()?.trim();
    if last.len() < 4 {
        return None;
    }
    if !last.bytes().all(|b| b == b'_' || b.is_ascii_alphanumeric()) {
        return None;
    }
    if last.as_bytes()[0].is_ascii_digit() {
        return None;
    }
    // `operator<` / `operator<<` 的 `<` 会被模板剥离吃掉且永不闭合，剥完只剩
    // `operator` → 任何 `operator(`（`std::function`、仿函数、lambda）都会命中它，
    // 这是 H1 的一个后门（2026-11-29 专家复核 notes #5）。运算符本来也不是可用标识符。
    if last.starts_with("operator") {
        return None;
    }
    Some(last.to_string())
}

/// 去掉模板实参组（`a<b::c<d>>::e` → `a::e`）。
///
/// 只为取"裸标识符"，不追求还原成合法类型名：`->` 里的 `>` 不在 `<` 深度内，
/// 直接按深度计数即可。
fn strip_template_args(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut depth = 0usize;
    for c in s.chars() {
        match c {
            '<' => depth += 1,
            '>' if depth > 0 => depth -= 1,
            _ if depth == 0 => out.push(c),
            _ => {}
        }
    }
    out
}

/// 去掉 demangle 名末尾的参数表。
///
/// 不能简单 `split('(')`：`(anonymous namespace)::piece(...)` 里第一个 `(` 在名字**前面**。
/// 从尾部往前做括号配对，找到与最后 `)` 匹配的那个 `(` 再切。
fn strip_param_list(s: &str) -> &str {
    if !s.ends_with(')') {
        return s;
    }
    let b = s.as_bytes();
    let mut depth = 0i32;
    for i in (0..b.len()).rev() {
        match b[i] {
            b')' => depth += 1,
            b'(' => {
                depth -= 1;
                if depth == 0 {
                    return &s[..i];
                }
            }
            _ => {}
        }
    }
    s
}

/// 解析 `nm -A --defined-only -g -C` 的归档清单：`符号 -> 定义所在成员`。
///
/// 行格式：`lib.a:member.o:0000000000000000 T sym`（地址段可能为空）。
///
/// **必须配合 `-C`（demangle）**：demangle 后名字里可能带空格
/// （`(anonymous namespace)::piece`、`char const*`），所以不能再取"最后一个空白段"，
/// 而是取"地址 + 类型字符 + 其余全部"。同时把**裸名**也登记成键，
/// 供 `referenced_symbols` 用源码里的标识符直接命中。
/// demangle 名属于**标准库/编译器运行时**吗（只看最外层命名空间）。
///
/// 裸名索引必须排掉它们：目标归档里几乎必然含 STL 模板实例（`std::string::size()` 这类
/// 弱符号被内联进来），裸名 `size`/`find`/`clear`/`empty` 一旦登记，
/// 任何 C++ harness 只要写 `resp.size()` 就能过 H1（2026-11-29 专家复核 P1-5）。
/// 目标自己的模板（`httplib::detail::prepare_content_receiver<…>`）照旧登记。
pub fn is_runtime_symbol(demangled: &str) -> bool {
    /// 运行时/标准库的最外层命名空间。**不含 `boost` 之类可能真是目标的库**。
    const RUNTIME_ROOTS: &[&str] = &["std", "__gnu_cxx", "__cxx11", "__gnu_debug", "__debug"];
    let head = strip_param_list(demangled.trim());
    let head = head.trim_start_matches('(');
    let root = head
        .split("::")
        .next()
        .unwrap_or(head)
        .split('<')
        .next()
        .unwrap_or(head)
        .trim();
    RUNTIME_ROOTS.contains(&root)
}

pub fn parse_archive_symbols(listing: &str) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for line in listing.lines() {
        let line = line.trim_end();
        if line.is_empty() {
            continue;
        }
        // 前两个字段是 archive 与 member（成员头行只有两段，直接跳过）
        let mut parts = line.splitn(3, ':');
        let _archive = parts.next();
        let Some(member) = parts.next() else { continue };
        let Some(rest) = parts.next() else { continue };
        let rest = rest.trim_start();
        let mut it = rest.splitn(3, ' ');
        let _addr = it.next();
        let Some(ty) = it.next() else { continue };
        if ty.len() != 1 {
            continue;
        }
        let Some(name) = it.next() else { continue };
        let name = name.trim();
        if name.is_empty() || member.is_empty() || name.starts_with('.') {
            continue;
        }
        out.insert(name.to_string(), member.to_string());
        // 裸名只给**目标自己的**符号：STL 实例（`std::…::size`）登记成裸名等于
        // 给任何 C++ harness 一条 `resp.size()` 就能过 H1 的后门。
        if is_runtime_symbol(name) {
            continue;
        }
        if let Some(bare) = bare_symbol_name(name) {
            out.entry(bare).or_insert_with(|| member.to_string());
        }
    }
    out
}

/// 成员/文件名的"源文件 stem"：`quickjs.o` → `quickjs`，`foo.c.o` → `foo`。
///
/// 只剥已知的源/目标后缀，避免把 `foo.bar` 这类名字剥错。
pub fn member_stem(name: &str) -> String {
    let mut base = name.rsplit('/').next().unwrap_or(name).to_string();
    loop {
        let stripped = match base.rsplit_once('.') {
            Some((head, ext))
                if matches!(
                    ext,
                    "o" | "c" | "cc" | "cpp" | "cxx" | "m" | "mm" | "h" | "hpp"
                ) =>
            {
                Some(head.to_string())
            }
            _ => None,
        };
        match stripped {
            Some(s) if !s.is_empty() => base = s,
            _ => break,
        }
    }
    base
}

/// 解析 `grep -rnE` 输出（`file:line:content`）→ `符号 -> 出现在哪些 stem 里`。
pub fn parse_call_sites(listing: &str, syms: &[String]) -> BTreeMap<String, BTreeSet<String>> {
    let mut out: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for line in listing.lines() {
        let mut parts = line.splitn(3, ':');
        let Some(path) = parts.next() else { continue };
        let Some(_lineno) = parts.next() else { continue };
        let Some(content) = parts.next() else {
            continue;
        };
        if path.is_empty() {
            continue;
        }
        let stem = member_stem(path);
        for sym in syms {
            let Some(at) = content.find(sym.as_str()) else {
                continue;
            };
            // 词边界：前后都不能是标识符字符
            let before_ok = at == 0 || !is_ident_byte(content.as_bytes()[at - 1]);
            let after = at + sym.len();
            let after_ok = after >= content.len() || !is_ident_byte(content.as_bytes()[after]);
            if !before_ok || !after_ok {
                continue;
            }
            // 允许 `sym (` 这种写法
            let mut j = after;
            let cb = content.as_bytes();
            while j < cb.len() && is_space(cb[j]) {
                j += 1;
            }
            if j >= cb.len() || cb[j] != b'(' {
                continue;
            }
            out.entry(sym.clone()).or_default().insert(stem.clone());
        }
    }
    out
}

/// 可达：出现在**定义成员以外**的源文件里。
///
/// `def_member` 未知（`nm` 没给出）时退化为"只要有调用点就算可达" —— 宁可放过
/// 也不要凭空误拒一个合法 harness。
pub fn is_reachable(def_member: Option<&str>, sites: &BTreeSet<String>) -> bool {
    if sites.is_empty() {
        return false;
    }
    match def_member {
        Some(m) => {
            let def_stem = member_stem(m);
            sites.iter().any(|s| *s != def_stem)
        }
        None => true,
    }
}

#[cfg(test)]
mod acceptance_fixes_2026_11_24 {
    use super::*;

    fn target(names: &[&str]) -> BTreeSet<String> {
        names.iter().map(|s| s.to_string()).collect()
    }

    /// C++ 还原名 → 裸函数名（H1 门禁的匹配键）。
    #[test]
    fn bare_symbol_name_extracts_cxx_function() {
        assert_eq!(
            bare_symbol_name("httplib::detail::parse_query_text(char const*, unsigned long, ...)"),
            Some("parse_query_text".to_string())
        );
        assert_eq!(
            bare_symbol_name("(anonymous namespace)::piece(unsigned char const*, unsigned long)"),
            Some("piece".to_string())
        );
        // 短名与运算符不登记（做裸名会误命中）
        assert_eq!(bare_symbol_name("httplib::detail::get(int)"), None);
        assert_eq!(bare_symbol_name("httplib::operator==(a const&, a const&)"), None);
        // 纯 C 符号：没有 `::`、没有括号 → 原样
        assert_eq!(bare_symbol_name("parse_url"), Some("parse_url".to_string()));
        // 模板实参里的 `::` 不能把裸名截断在实参里（目标自己的模板实例也要能索引）
        assert_eq!(
            bare_symbol_name(
                "httplib::detail::prepare_content_receiver<httplib::Response>(httplib::Response&)"
            ),
            Some("prepare_content_receiver".to_string())
        );
        assert_eq!(
            bare_symbol_name("httplib::detail::from_chars<int>(char const*, char const*, int&)"),
            Some("from_chars".to_string())
        );
    }

    /// 归档清单必须同时登记**全名与裸名**，否则源码里的裸标识符永远对不上。
    #[test]
    fn parse_archive_symbols_indexes_bare_names() {
        let listing = "\
lib.a:h.o:0000000000000000 T httplib::detail::parse_query_text(char const*, unsigned long, ...)
lib.a:h.o:0000000000000000 T httplib::detail::parse_range_header(char const*, Ranges&)
lib.a:h.o:0000000000000000 T remove_dot_segments(std::string const&)
";
        let m = parse_archive_symbols(listing);
        // 裸名可查，且都指向同一个成员
        assert_eq!(m.get("parse_query_text").map(|s| s.as_str()), Some("h.o"));
        assert_eq!(m.get("parse_range_header").map(|s| s.as_str()), Some("h.o"));
        assert_eq!(m.get("remove_dot_segments").map(|s| s.as_str()), Some("h.o"));
        // 全名也在（含空格、括号）
        assert!(m.contains_key("httplib::detail::parse_query_text(char const*, unsigned long, ...)"));
        assert_eq!(m.len(), 6, "3 个全名 + 3 个裸名");
    }

    /// 回归（2026-11-29 专家复核 P1-5）：STL 实例不能登记裸名。
    ///
    /// 目标归档里带 STL 模板实例（弱符号）时，`size`/`find`/`clear`/`empty` 若进了
    /// 裸名索引，harness 写 `resp.size()` 就能骗过 H1 —— 实测四路全过。
    #[test]
    fn archive_symbols_do_not_index_stl_bare_names() {
        let listing = "\
lib.a:httplib.cc.o:0000000000000000 T httplib::detail::parse_query_text(char const*)
lib.a:httplib.cc.o:0000000000000000 W std::__cxx11::basic_string<char, std::char_traits<char>, std::allocator<char> >::size() const
lib.a:httplib.cc.o:0000000000000000 W std::__cxx11::basic_string<char, std::char_traits<char>, std::allocator<char> >::empty() const
lib.a:httplib.cc.o:0000000000000000 W __gnu_cxx::__normal_iterator<char const*, std::string>::operator++()
lib.a:httplib.cc.o:0000000000000000 W httplib::detail::prepare_content_receiver<httplib::Response>(httplib::Response&)
";
        let m = parse_archive_symbols(listing);
        // 目标符号照旧可查（含目标自己的模板实例）
        assert_eq!(m.get("parse_query_text").map(|s| s.as_str()), Some("httplib.cc.o"));
        assert_eq!(
            m.get("prepare_content_receiver").map(|s| s.as_str()),
            Some("httplib.cc.o")
        );
        // STL 裸名一个都不许有
        for bad in ["size", "empty", "operator++"] {
            assert!(!m.contains_key(bad), "`{bad}` 不该进裸名索引：{m:?}");
        }
        // 全名仍然在（它们不会和源码标识符撞上）
        assert!(m.keys().any(|k| k.contains("basic_string")), "{}", m.len());
        // 于是"只调 STL"的 harness 拿不到任何目标引用
        let body = "void h(const std::string& s) { (void)s.size(); (void)s.empty(); }";
        let target_set: std::collections::BTreeSet<String> = m.keys().cloned().collect();
        assert!(referenced_symbols(body, &target_set).is_empty());
    }

    #[test]
    fn is_runtime_symbol_only_matches_runtime_roots() {
        assert!(is_runtime_symbol("std::string::size() const"));
        assert!(is_runtime_symbol("__gnu_cxx::__normal_iterator<T*>::operator++()"));
        // 目标自己的模板与同名的 STL 名字必须分开判
        assert!(!is_runtime_symbol("httplib::detail::is_numeric(std::string const&)"));
        assert!(!is_runtime_symbol("(anonymous namespace)::piece(unsigned char const*, unsigned long)"));
        assert!(!is_runtime_symbol("parse_url"));
    }

    /// 单成员归档（header-only / 单 TU 库）在符号层判不了，必须放行而不是整轮全拒。
    #[test]
    fn single_member_archive_passes_even_without_refs() {
        let j = judge(1, &[], &BTreeMap::new(), None);
        assert!(j.pass, "单成员归档应放行：{j:?}");
        assert_eq!(j.reason, "single_member_archive");
        // 多成员归档没有可达符号仍然要拒（原有的保护不能丢）
        let j = judge(3, &[], &BTreeMap::new(), None);
        assert!(!j.pass);
        assert_eq!(j.reason, "no_reachable_symbol");
    }

    #[test]
    fn referenced_symbols_keeps_only_target_calls() {
        let body = "int h(llvm* x) { void *p = alloc_ctx(1); target_open(p, x); if (p) { free(p); } }";
        let t = target(&["target_open", "alloc_ctx"]);
        assert_eq!(
            referenced_symbols(body, &t),
            vec!["alloc_ctx".to_string(), "target_open".to_string()]
        );
    }

    #[test]
    fn referenced_symbols_skips_keywords_and_declarations() {
        let body = "if (x) { for (;;) { target_open (p); } } return sizeof(y);";
        let t = target(&["if", "for", "sizeof", "return", "target_open"]);
        assert_eq!(referenced_symbols(body, &t), vec!["target_open".to_string()]);
    }

    #[test]
    fn archive_symbols_map_to_defining_member() {
        let listing = "lib.a:quickjs.o:0000000000000000 T JS_ReadObject\n\
                       lib.a:isom_read.o:0000000000000000 T gf_isom_open\n\
                       lib.a:foo.o:\n";
        let m = parse_archive_symbols(listing);
        assert_eq!(m.get("JS_ReadObject").map(|s| s.as_str()), Some("quickjs.o"));
        assert_eq!(m.get("gf_isom_open").map(|s| s.as_str()), Some("isom_read.o"));
        assert_eq!(m.len(), 2, "成员头行不得当真符号");
    }

    #[test]
    fn stems_strip_source_and_object_suffixes() {
        assert_eq!(member_stem("quickjs.o"), "quickjs");
        assert_eq!(member_stem("foo.c.o"), "foo");
        assert_eq!(member_stem("/a/b/bar.cpp"), "bar");
        assert_eq!(member_stem("noext"), "noext");
    }

    /// **B3 回归**：调用点只出现在定义自己的文件里 → 不可达（r3 那种情况的本质）。
    #[test]
    fn call_in_own_definition_file_is_not_reachable() {
        let syms = vec!["engine_open".to_string()];
        let listing = "src/engine.c:12:  engine_open(ctx);";
        let sites = parse_call_sites(listing, &syms);
        assert!(!is_reachable(Some("engine.o"), sites.get("engine_open").unwrap()));
    }

    /// 调用点来自别的 TU → 可达（目标自己的入口就该长这样）。
    #[test]
    fn call_from_other_translation_unit_is_reachable() {
        let syms = vec!["target_open".to_string()];
        let listing = "src/app/main.c:40:  target_open(p);";
        let sites = parse_call_sites(listing, &syms);
        assert!(is_reachable(Some("isom_read.o"), sites.get("target_open").unwrap()));
    }

    #[test]
    fn no_call_site_at_all_is_not_reachable() {
        let sites = BTreeSet::new();
        assert!(!is_reachable(Some("quickjs.o"), &sites));
    }
}

/// 符号的"前缀族"：第一个 `_` 之前的部分（`gf_bs_new` → `gf`）。
///
/// C++ 还原名（`_Z...`）与拿不出稳定前缀的名字返回 `None`：不参与族比较。
pub fn prefix_family(sym: &str) -> Option<&str> {
    if sym.starts_with("_Z") || sym.starts_with("__") {
        return None;
    }
    let (head, rest) = sym.split_once('_')?;
    if head.len() < 2 || rest.is_empty() {
        return None;
    }
    if head.chars().all(|c| c.is_ascii_alphabetic()) {
        Some(head)
    } else {
        None
    }
}

/// 归档里占多数的前缀族（要求 ≥50%，否则 `None` = 没有主导族）。
pub fn dominant_family<'a>(syms: impl Iterator<Item = &'a str>) -> Option<String> {
    let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
    let mut total = 0usize;
    for s in syms {
        total += 1;
        if let Some(f) = prefix_family(s) {
            *counts.entry(f).or_default() += 1;
        }
    }
    if total == 0 {
        return None;
    }
    let mut ranked: Vec<(&str, usize)> = counts.into_iter().collect();
    ranked.sort_by(|a, b| b.1.cmp(&a.1));
    let (fam, top) = *ranked.first()?;
    // 实测口径（2026-11-24）：目标归档里主导族占 48.5%（不是 ≥50%），但它是第二族的
    // 22 倍。所以判"压倒性"而不是判"过半"。
    if top * 5 < total {
        return None; // 占比太小，谈不上主导
    }
    let second = ranked.get(1).map(|(_, n)| *n).unwrap_or(0);
    if second * 2 > top {
        return None; // 老二够大：命名混乱，不判
    }
    Some(fam.to_string())
}

/// 一个归档成员的符号里，多数是否属于 `family`。
pub fn member_in_family(
    member: &str,
    family: &str,
    def_member_of: &BTreeMap<String, String>,
) -> bool {
    let mut total = 0usize;
    let mut mine = 0usize;
    for (sym, mem) in def_member_of {
        // `member` 传进来的是 **stem**（`bitstream`），归档里是 `bitstream.o`
        if member_stem(mem) != member {
            continue;
        }
        total += 1;
        if prefix_family(sym) == Some(family) {
            mine += 1;
        }
    }
    total > 0 && mine * 2 >= total
}

/// 门禁最终判定（纯函数，可单测）。
#[derive(Debug, Clone, PartialEq)]
pub struct Judgement {
    pub pass: bool,
    /// 可达符号分布在几个归档成员上
    pub members: usize,
    pub reason: &'static str,
}

/// 判据（全部从归档自身数据推导，**不写任何库名**）：
/// - 可达符号跨 ≥2 个归档成员 → 通过（真的在跨模块走目标）；
/// - 只跨 1 个成员，且该成员属于归档的**主导前缀族** → 通过（单模块目标入口，
///   例如只 fuzz 位流解析器，这是合法姿势）；
/// - 只跨 1 个成员且不属于主导族 → 拒绝（那是被打包进来的依赖，不是目标自己的代码）；
/// - 归档只有 1 个成员（单 TU 库）→ 结构上无从区分，退化为"有可达符号即通过"。
pub fn judge(
    archive_members: usize,
    reachable: &[String],
    def_member_of: &BTreeMap<String, String>,
    dominant: Option<&str>,
) -> Judgement {
    // **单成员归档（header-only / 单 TU 库）提前放行**：这类归档在符号层无从判别
    // "是目标自己还是被打包进来的依赖"（判据注释见下），而误拒的代价是整轮全废
    // ——2026-11-29 cpp-httplib 四路就是这样被拦到 token 耗尽。
    // 深度由 `verify_harness` 的锚点覆盖接管（见 tool.rs 的门禁注释）。
    if reachable.is_empty() && archive_members <= 1 {
        return Judgement { pass: true, members: 0, reason: "single_member_archive" };
    }
    if reachable.is_empty() {
        return Judgement { pass: false, members: 0, reason: "no_reachable_symbol" };
    }
    let members: BTreeSet<String> = reachable
        .iter()
        .filter_map(|s| def_member_of.get(s).map(|m| member_stem(m)))
        .collect();
    if archive_members <= 1 {
        return Judgement { pass: true, members: members.len(), reason: "single_member_archive" };
    }
    if members.len() >= 2 {
        return Judgement { pass: true, members: members.len(), reason: "multi_module" };
    }
    let Some(fam) = dominant else {
        // 没有主导族（C++ 还原名 / 命名混杂）：结构上判不了，放行但留痕。
        return Judgement { pass: true, members: members.len(), reason: "no_dominant_family" };
    };
    let only = members.iter().next().cloned().unwrap_or_default();
    let own_module = def_member_of
        .values()
        .any(|m| member_stem(m) == only)
        && reachable.iter().all(|s| {
            def_member_of
                .get(s)
                .map(|m| member_stem(m) == only)
                .unwrap_or(false)
        })
        && member_in_family(&only, fam, def_member_of);
    if own_module {
        Judgement { pass: true, members: members.len(), reason: "own_module" }
    } else {
        Judgement { pass: false, members: members.len(), reason: "dependency_only" }
    }
}

#[cfg(test)]
mod acceptance_fixes_judge {
    use super::*;

    /// 目标归档的形状：一个压倒性的主导族 + 一些零散族 + 一个打包依赖的族。
    fn arch() -> BTreeMap<String, String> {
        let mut m: BTreeMap<String, String> = BTreeMap::new();
        for i in 0..10 {
            m.insert(format!("gf_bs_{i}"), "bitstream.o".to_string());
        }
        for i in 0..4 {
            m.insert(format!("gf_isom_{i}"), "isom.o".to_string());
        }
        for i in 0..3 {
            m.insert(format!("JS_Thing{i}"), "quickjs.o".to_string());
        }
        for i in 0..3 {
            m.insert(format!("misc{i}"), "misc.o".to_string());
        }
        m
    }

    /// 目标自己的模块（多数符号属于归档主导族）→ 单模块也放行。
    #[test]
    fn single_own_module_passes() {
        let a = arch();
        let fam = dominant_family(a.keys().map(|k| k.as_str()));
        assert_eq!(fam.as_deref(), Some("gf"));
        let j = judge(4, &["gf_bs_1".to_string(), "gf_bs_2".to_string()], &a, fam.as_deref());
        assert!(j.pass, "{j:?}");
        assert_eq!(j.reason, "own_module");
    }

    /// 只有被打包进来的依赖被可达（引擎族）→ 拒绝。r3 那种情况。
    #[test]
    fn dependency_only_single_module_is_rejected() {
        let a = arch();
        let fam = dominant_family(a.keys().map(|k| k.as_str()));
        let j = judge(4, &["JS_Thing0".to_string(), "JS_Thing1".to_string()], &a, fam.as_deref());
        assert!(!j.pass, "{j:?}");
        assert_eq!(j.reason, "dependency_only");
    }

    /// 跨多个模块（哪怕是依赖模块）→ 通过：跨模块说明在走目标的真实路径。
    #[test]
    fn multi_module_passes() {
        let a = arch();
        let fam = dominant_family(a.keys().map(|k| k.as_str()));
        let j = judge(4, &["gf_bs_1".to_string(), "JS_Thing0".to_string()], &a, fam.as_deref());
        assert!(j.pass, "{j:?}");
        assert_eq!(j.reason, "multi_module");
    }

    #[test]
    fn no_reachable_symbols_never_passes() {
        let a = arch();
        let j = judge(4, &[], &a, Some("gf"));
        assert!(!j.pass);
    }

    /// 单成员归档（单 TU 库）：结构上判不了，有可达符号就放行。
    #[test]
    fn single_member_archive_falls_back_to_lenient() {
        let mut a = BTreeMap::new();
        a.insert("lib_open".to_string(), "lib.o".to_string());
        let fam = dominant_family(a.keys().map(|k| k.as_str()));
        let j = judge(1, &["lib_open".to_string()], &a, fam.as_deref());
        assert!(j.pass);
        assert_eq!(j.reason, "single_member_archive");
    }

    /// 命名混乱（没有压倒性主导族）→ 不判，放行但留痕（宁可放过，不凭空误拒）。
    #[test]
    fn no_dominant_family_is_lenient() {
        let mut a = BTreeMap::new();
        for i in 0..5 {
            a.insert(format!("aa_x{i}"), "m1.o".to_string());
            a.insert(format!("bb_x{i}"), "m2.o".to_string());
        }
        let fam = dominant_family(a.keys().map(|k| k.as_str()));
        assert_eq!(fam, None);
        let j = judge(2, &["aa_x1".to_string()], &a, fam.as_deref());
        assert!(j.pass);
        assert_eq!(j.reason, "no_dominant_family");
    }
}
