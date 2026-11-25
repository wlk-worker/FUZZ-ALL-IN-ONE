//! 归档自洽性判定与链接失败分类。
//!
//! 2026-11-25 vim r1 实测：Builder 的 `build.sh` 把 `src/*.o` 全打包，归档里混进了
//! 5 个测试/入口成员（`json_test.o` 等），与另外 4 个成员**重复定义了 2,490 个强符号**。
//! 后果：3/4 路 harness 链接失败；唯一活下来那路绕开库直接 `#include` 子组件源码，
//! 实际 fuzz 的是 vendored 依赖。而本该拦住它的 `probe_link` 因为藏在 Builder 的
//! 可选工具里、**从未被调用**。
//!
//! 这里只做两件通用的事，判据全是**符号级**，不含库名/文件名/目标名：
//! 1. 归档自洽性：同一**强**符号出现在 ≥2 个成员 → 归档不是"可链接的库单元"；
//! 2. 链接失败分类：把"重复定义 / 未定义符号 / 找不到 -lX"分开，别把重复定义
//!    报成"构建脚本漏编源文件"（vim 那次 9,411 行重复定义 + 20 行 undefined，
//!    旧实现只留前 225 行、按 undefined 归因）。

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

/// 一个符号在多个成员里重复定义。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Duplicate {
    pub symbol: String,
    pub members: Vec<String>,
}

/// 链接失败的类别。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LinkFailure {
    /// 同一个符号被多个成员定义（归档里混了重复单元）。
    DuplicateDefinition { count: usize, sample: Vec<String> },
    /// 未定义引用（可能缺源文件、缺系统库）。
    UndefinedSymbols(Vec<String>),
    /// 找不到库（`cannot find -lX`）。
    MissingLibrary(Vec<String>),
    /// 其它（原文交回调用方）。
    Other,
}

impl LinkFailure {
    /// 给 LLM 看的一句话归因（不含库名/目标名）。
    pub fn headline(&self) -> String {
        match self {
            Self::DuplicateDefinition { count, sample } => format!(
                "归档里有 {} 个符号被多个成员重复定义（例如 {}）。\
                 这说明打包进库的对象里有**非库单元**（测试程序/入口程序/同一批源码的副本）——\
                 请让构建脚本只把被库依赖的 TU 打进归档，不要把测试或可执行文件的目标文件打进去。",
                count,
                sample.join(", ")
            ),
            Self::UndefinedSymbols(syms) => format!(
                "链接缺定义：{}（最多列 8 个）。可能是构建脚本漏编了源文件，或漏了系统库。",
                syms.iter().take(8).cloned().collect::<Vec<_>>().join(", ")
            ),
            Self::MissingLibrary(libs) => format!(
                "链接器找不到库：{}。需要补 `-L` 或安装对应开发包（后者要人工，属于环境准备）。",
                libs.join(", ")
            ),
            Self::Other => "链接失败（未分类）。".to_string(),
        }
    }
}

/// 解析 `nm -A --defined-only <lib>` 的输出。
///
/// 行格式：`/path/lib.a:member.o:0000000000000000 T symbol`
pub fn parse_nm_defined(text: &str) -> Vec<(String, char, String)> {
    let mut out = Vec::new();
    for line in text.lines() {
        let mut it = line.rsplitn(3, ' ');
        let Some(sym) = it.next() else { continue };
        let Some(ty) = it.next() else { continue };
        let Some(rest) = it.next() else { continue };
        let Some(ty) = ty.chars().next() else { continue };
        if sym.is_empty() || sym.contains(':') {
            continue;
        }
        // rest = "<path>:<member>:<addr>"；先砍掉地址，再取成员。
        let no_addr = match rest.rfind(':') {
            Some(i) => &rest[..i],
            None => rest,
        };
        let member = no_addr.rsplit(':').next().unwrap_or(no_addr);
        let member = member.rsplit('/').next().unwrap_or(member);
        out.push((member.to_string(), ty, sym.to_string()));
    }
    out
}

/// 找出"同一**强**符号出现在 ≥2 个成员"的项（按出现成员数降序）。
///
/// 强符号集合取 `T/D/B/R/S/C/G/V`；`W`（弱）与 `U`（未定义）不算 —— 实测 vim 归档里
/// `main` 是 `W`，若按 `T main` 判会误判成"没问题"。
pub fn duplicate_strong_symbols(defs: &[(String, char, String)]) -> Vec<Duplicate> {
    let mut map: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    for (member, ty, sym) in defs {
        if matches!(ty, 'T' | 'D' | 'B' | 'R' | 'S' | 'C' | 'G' | 'V') {
            map.entry(sym.as_str()).or_default().insert(member.as_str());
        }
    }
    let mut out: Vec<Duplicate> = map
        .into_iter()
        .filter(|(_, m)| m.len() >= 2)
        .map(|(sym, m)| Duplicate {
            symbol: sym.to_string(),
            members: m.into_iter().map(|s| s.to_string()).collect(),
        })
        .collect();
    out.sort_by(|a, b| b.members.len().cmp(&a.members.len()).then(a.symbol.cmp(&b.symbol)));
    out
}

/// 对一个归档做符号级体检。`None` = 拿不到符号（nm 缺失/归档不可读），不做判定。
pub fn scan_archive(lib: &Path) -> Option<Vec<Duplicate>> {
    let out = std::process::Command::new("nm")
        .arg("-A")
        .arg("--defined-only")
        .arg(lib)
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    Some(duplicate_strong_symbols(&parse_nm_defined(&text)))
}

/// 把链接器 stderr 分类。
pub fn classify_link_failure(stderr: &str) -> LinkFailure {
    let mut dup: BTreeSet<String> = BTreeSet::new();
    let mut undef: Vec<String> = Vec::new();
    let mut missing: BTreeSet<String> = BTreeSet::new();
    for line in stderr.lines() {
        if let Some(idx) = line.find("multiple definition of") {
            let rest = line[idx + "multiple definition of".len()..].trim();
            let name = rest
                .trim_start_matches('`')
                .trim_start_matches('\'')
                .chars()
                .take_while(|c| *c != '\'' && *c != '`' && !c.is_whitespace())
                .collect::<String>();
            if !name.is_empty() {
                dup.insert(name);
            }
        }
        if let Some(idx) = line.find("undefined reference to") {
            let rest = line[idx + "undefined reference to".len()..].trim();
            let name = rest
                .trim_start_matches('`')
                .trim_start_matches('\'')
                .chars()
                .take_while(|c| *c != '\'' && *c != '`' && !c.is_whitespace())
                .collect::<String>();
            if !name.is_empty() && !undef.contains(&name) {
                undef.push(name);
            }
        }
        if let Some(idx) = line.find("cannot find -l") {
            let rest = &line[idx + "cannot find -l".len()..];
            let name = rest
                .split_whitespace()
                .next()
                .unwrap_or("")
                .trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '-' && c != '_' && c != '.')
                .to_string();
            if !name.is_empty() {
                missing.insert(name);
            }
        }
    }
    if !dup.is_empty() {
        let mut sample: Vec<String> = dup.iter().take(6).cloned().collect();
        sample.sort();
        return LinkFailure::DuplicateDefinition {
            count: dup.len(),
            sample,
        };
    }
    if !missing.is_empty() {
        return LinkFailure::MissingLibrary(missing.into_iter().collect());
    }
    if !undef.is_empty() {
        return LinkFailure::UndefinedSymbols(undef);
    }
    LinkFailure::Other
}

#[cfg(test)]
mod tests {
    use super::*;

    /// vim r1 现场的形状：5 个成员重复定义同一批强符号。
    #[test]
    fn duplicate_strong_symbols_across_members() {
        let text = "\
/tmp/libvim.a:json_test.o:0000000000000000 T Columns
/tmp/libvim.a:kword_test.o:0000000000000000 T Columns
/tmp/libvim.a:main.o:0000000000000000 B IObuff
/tmp/libvim.a:json_test.o:0000000000000000 B IObuff
/tmp/libvim.a:json.o:0000000000000000 T json_decode
/tmp/libvim.a:json_test.o:0000000000000000 W main
/tmp/libvim.a:main.o:0000000000000000 W main
";
        let dups = duplicate_strong_symbols(&parse_nm_defined(text));
        assert_eq!(dups.len(), 2, "Columns/IObuff 各 2 次；弱符号 main 不算：{dups:?}");
        assert!(dups.iter().any(|d| d.symbol == "Columns"));
        assert!(dups.iter().any(|d| d.members.len() == 2));
        // 唯一的符号不算重复
        assert!(!dups.iter().any(|d| d.symbol == "json_decode"));
        // 弱符号 main 绝不能被当成"入口重复"
        assert!(!dups.iter().any(|d| d.symbol == "main"));
    }

    #[test]
    fn weak_symbols_never_count_as_duplicates() {
        let text = "\
/a.a:x.o:0 W main
/a.a:y.o:0 W main
/a.a:z.o:0 U puts
";
        assert!(duplicate_strong_symbols(&parse_nm_defined(text)).is_empty());
    }

    #[test]
    fn classify_duplicate_before_undefined() {
        // vim 现场：9,411 行重复定义，undefined 在 9,670 行才出现 —— 必须先判重复。
        let stderr = "\
/usr/bin/ld: /tmp/libvim.a(json_test.o): in function `json_encode':
json_test.o: multiple definition of `json_encode'; /tmp/libvim.a(json.o): first defined here
/usr/bin/ld: /tmp/libvim.a(json_test.o): in function `main_loop':
main_test.o: multiple definition of `main_loop'; /tmp/libvim.a(main.o): first defined here
/usr/bin/ld: /tmp/libvim.a(vterm.o): in function `vterm_input_write':
vterm.o: undefined reference to `im_set_active'
";
        match classify_link_failure(stderr) {
            LinkFailure::DuplicateDefinition { count, sample } => {
                assert_eq!(count, 2, "{sample:?}");
                assert!(sample.iter().any(|s| s == "json_encode"));
            }
            other => panic!("应判重复定义，实际 {other:?}"),
        }
    }

    #[test]
    fn classify_undefined_and_missing_library() {
        let undef = "vterm.o: undefined reference to `im_set_active'\nvterm.o: undefined reference to `vterm_new'\n";
        match classify_link_failure(undef) {
            LinkFailure::UndefinedSymbols(s) => assert_eq!(s.len(), 2),
            other => panic!("应判未定义，实际 {other:?}"),
        }
        let miss = "/usr/bin/ld: cannot find -lncursesw\n";
        match classify_link_failure(miss) {
            LinkFailure::MissingLibrary(l) => assert_eq!(l, vec!["ncursesw".to_string()]),
            other => panic!("应判缺库，实际 {other:?}"),
        }
        assert_eq!(classify_link_failure("something else entirely"), LinkFailure::Other);
    }

    #[test]
    fn headline_never_names_a_library() {
        let h = LinkFailure::DuplicateDefinition {
            count: 2490,
            sample: vec!["Columns".into()],
        }
        .headline();
        assert!(h.contains("2490"));
        for bad in ["vim", "json", "openssl", "zlib"] {
            assert!(!h.to_lowercase().contains(bad), "文案不得点名：{h}");
        }
    }
}
