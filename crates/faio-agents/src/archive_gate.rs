//! 归档自洽性判定与链接失败分类。
//!
//! 2026-11-25 vim r1 实测：Builder 的 `build.sh` 把 `src/*.o` 全打包，归档里混进了
//! 5 个测试/入口成员（`json_test.o` 等），与另外 4 个成员**重复定义了 2,490 个强符号**
//! （`main` 在归档里是弱符号 `W`，不是 `T`）。后果：3/4 路 harness 链接失败；唯一活下来
//! 那路绕开库直接 `#include` 子组件源码，实际 fuzz 的是 vendored 依赖。
//! 本该拦住它的 `probe_link` 只有**一个调用点**（`c_tool.rs` 的 `BuildScriptTool::invoke`），
//! 而那一轮 Builder 只跑了 `bash`/`write_file`、没调用它 —— 所以是"有调用面但没被调用"，
//! 不是"没有调用面"。
//!
//! 这里只做两件通用的事，判据全是**符号级**，不含库名/文件名/目标名：
//! 1. 归档自洽性：同一**强**符号出现在 ≥2 个成员 → 归档不是"可链接的库单元"。
//!    强符号 = `T D B R S G A i`；**不算** `C`（common，链接期合并）、`V`/`W`（弱）、`U`。
//! 2. 链接失败分类：把"重复定义 / 未定义符号 / 找不到 -lX"分开，别把重复定义
//!    报成"构建脚本漏编源文件"（vim 那次 9,411 行重复定义 + 20 行 undefined，
//!    旧实现只留前 225 行、按 undefined 归因）。GNU ld / lld / mold / ld64 的措辞都认。

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

/// 一个符号在多个成员里重复定义。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Duplicate {
    pub symbol: String,
    /// 去重后的成员名（`ar` 只存 basename，两个不同目录的同名对象会显示成一个名字）。
    pub members: Vec<String>,
    /// **定义出现次数**（判据用它，不用成员名个数）——两个不同目录下的 `json.o`
    /// 在 `nm -A` 里同名，按名字去重会漏判。
    pub occurrences: usize,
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

/// 找出"同一**强**符号被定义 ≥2 次"的项（按定义次数降序）。
///
/// 强符号集合取 `T D B R S G A i`：
/// - **不算** `C`（common / tentative definition）——链接期会合并，从来不是
///   "multiple definition"（`-fcommon` 编的老 C 项目会成片出现，算进去就是误杀）；
/// - **不算** `V`（weak object）与 `W`（weak）—— 语义同族，弱符号本来就可以重复；
/// - **不算** `U`（未定义）。
///
/// **判据看"定义出现次数"，不看"不同成员名个数"**（2026-11-25 复核）：
/// `ar` 只存 basename，`src/a/json.o` 与 `src/b/json.o` 在 `nm -A` 里同名，
/// 按名字去重会漏判 —— 而"build.sh 用 `src/*.o` 通配打库"恰好就会造出这种归档。
pub fn duplicate_strong_symbols(defs: &[(String, char, String)]) -> Vec<Duplicate> {
    let mut map: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for (member, ty, sym) in defs {
        if matches!(ty, 'T' | 'D' | 'B' | 'R' | 'S' | 'G' | 'A' | 'i') {
            map.entry(sym.as_str()).or_default().push(member.as_str());
        }
    }
    let mut out: Vec<Duplicate> = map
        .into_iter()
        .filter(|(_, occ)| occ.len() >= 2)
        .map(|(sym, occ)| {
            let mut uniq: Vec<String> = Vec::new();
            for m in &occ {
                if !uniq.iter().any(|x| x == m) {
                    uniq.push((*m).to_string());
                }
            }
            Duplicate {
                symbol: sym.to_string(),
                members: uniq,
                occurrences: occ.len(),
            }
        })
        .collect();
    out.sort_by(|a, b| {
        b.occurrences
            .cmp(&a.occurrences)
            .then(a.symbol.cmp(&b.symbol))
    });
    out
}

/// 把长输出裁成"头 N 行 + 省略提示 + 尾 M 行"，并保留完整长度提示。
///
/// 为什么必须（2026-11-25 评审 B4）：分类要用**全量** stderr（9,411 行重复定义、
/// undefined 在第 9,670 行），但把全量回灌给模型就是 2 MB ≈ 50 万 token/条。
/// 判据与"回话"必须分开：这里只给回话用。
pub fn capped(text: &str, head: usize, tail: usize) -> String {
    // **行数有界不等于字节有界**：链接器单行可以带两条长路径。行数在界内时也要过
    // 字节上限（2026-11-25 复核）。
    const MAX_BYTES: usize = 64 * 1024;
    let lines: Vec<&str> = text.lines().collect();
    let mut out = if lines.len() <= head + tail {
        text.to_string()
    } else {
        let mut s = String::new();
        for l in &lines[..head] {
            s.push_str(l);
            s.push('\n');
        }
        s.push_str(&format!(
            "… 省略 {} 行（原文 {} 行 / {} 字节；完整输出见构建日志）…\n",
            lines.len() - head - tail,
            lines.len(),
            text.len()
        ));
        for l in &lines[lines.len() - tail..] {
            s.push_str(l);
            s.push('\n');
        }
        s
    };
    if out.len() > MAX_BYTES {
        let mut cut = MAX_BYTES;
        while cut > 0 && !out.is_char_boundary(cut) {
            cut -= 1;
        }
        out.truncate(cut);
        out.push_str("\n… 已按 64 KiB 字节上限截断（完整输出见构建日志）…\n");
    }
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
///
/// 三种链接器的措辞不同，都要认（2026-11-25 评审 H6）：本项目一直用 clang，
/// `-fuse-ld=lld` 时重复定义报的是 `duplicate symbol: foo`，mold 同形，
/// `ld64` 是 `duplicate symbol '_foo'`；只认 GNU ld 的 `multiple definition of`
/// 会让换链接器后**又回到**"报成漏编源文件"的老归因。
pub fn classify_link_failure(stderr: &str) -> LinkFailure {
    let mut dup: BTreeSet<String> = BTreeSet::new();
    let mut undef: BTreeSet<String> = BTreeSet::new();
    let mut missing: BTreeSet<String> = BTreeSet::new();
    for line in stderr.lines() {
        let mut take_name = |prefix: &str, strip_colon: bool| -> Option<String> {
            let idx = line.find(prefix)?;
            let mut rest = line[idx + prefix.len()..].trim();
            if strip_colon {
                rest = rest.trim_start_matches(':').trim();
            }
            let name: String = rest
                .trim_start_matches('`')
                .trim_start_matches('\'')
                .chars()
                .take_while(|c| *c != '\'' && *c != '`' && !c.is_whitespace() && *c != ':')
                .collect();
            if name.is_empty() {
                None
            } else {
                Some(name)
            }
        };
        // GNU ld：multiple definition of `foo'
        if let Some(n) = take_name("multiple definition of", false) {
            dup.insert(n);
        }
        // lld / mold：duplicate symbol: foo ；ld64：duplicate symbol '_foo'
        if let Some(n) = take_name("duplicate symbol", true) {
            dup.insert(n);
        }
        if let Some(n) = take_name("undefined reference to", false) {
            undef.insert(n);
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
        return LinkFailure::UndefinedSymbols(undef.into_iter().collect());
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

/// 2026-11-25 评审回归：C/V 不是强符号、lld 措辞要认、长输出必须裁。
#[cfg(test)]
mod reviewer_fix_tests {
    use super::*;

    #[test]
    fn common_and_weak_object_are_not_strong() {
        // `-fcommon` 项目：两个成员各有同名 tentative definition（C），链接期会合并。
        // 把它当强符号 = 把健康构建判死（评审 B1）。
        let text = "\
/a.a:x.o:0 C shared_tentative
/a.a:y.o:0 C shared_tentative
/a.a:x.o:0 V weak_object_sym
/a.a:y.o:0 V weak_object_sym
";
        assert!(
            duplicate_strong_symbols(&parse_nm_defined(text)).is_empty(),
            "C/V 不得算强符号"
        );
    }

    #[test]
    fn lld_and_ld64_duplicate_symbol_wording_is_recognized() {
        let lld = "ld.lld: error: duplicate symbol: json_encode\n>>> defined at json.c\n";
        match classify_link_failure(lld) {
            LinkFailure::DuplicateDefinition { count, sample } => {
                assert_eq!(count, 1);
                assert_eq!(sample, vec!["json_encode".to_string()]);
            }
            other => panic!("lld 措辞应判重复定义，实际 {other:?}"),
        }
        let ld64 = "ld: duplicate symbol '_json_encode' in json.o and json_test.o\n";
        assert!(matches!(
            classify_link_failure(ld64),
            LinkFailure::DuplicateDefinition { .. }
        ));
    }

    #[test]
    fn capped_keeps_head_and_tail_but_bounds_size() {
        let big: String = (0..2000).map(|i| format!("line {i}\n")).collect();
        let out = capped(&big, 40, 20);
        assert!(out.contains("line 0"), "头保留");
        assert!(out.contains("line 1999"), "尾保留");
        assert!(out.contains("省略"), "必须有省略提示");
        assert!(
            out.lines().count() < 70,
            "回灌给模型的内容必须有界：{} 行",
            out.lines().count()
        );
        // 短文本原样返回
        assert_eq!(capped("a\nb\n", 40, 20), "a\nb\n");
    }
}

#[cfg(test)]
mod occurrence_tests {
    use super::*;

    /// `ar` 只存 basename：不同目录下的 `json.o` 在 `nm -A` 里同名。
    /// 判据必须按"定义出现次数"，不能按"不同成员名个数"（2026-11-25 复核）。
    #[test]
    fn same_basename_members_are_counted_by_occurrence() {
        let text = "\
/tmp/lib.a:json.o:0000000000000000 T json_encode
/tmp/lib.a:json.o:0000000000000000 T json_encode
";
        let dups = duplicate_strong_symbols(&parse_nm_defined(text));
        assert_eq!(dups.len(), 1, "{dups:?}");
        assert_eq!(dups[0].occurrences, 2, "同名成员也要按次数判");
        assert_eq!(dups[0].members.len(), 1, "展示侧去重");
    }
}
