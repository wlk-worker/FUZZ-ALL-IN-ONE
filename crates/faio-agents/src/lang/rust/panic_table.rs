//! panic 站点表：把"哪些 panic 是 crate 明文承诺的契约"变成数据，而不是每轮让 LLM 猜。
//!
//! 动因（实测，arrayvec 两轮）：
//!   第 4 轮 harness 在 `array_string.rs:374` 崩（`remove` 越界，doc 明文承诺 panic）；
//!   第 M3 轮 harness 在 `arrayvec.rs:311:13` 崩（`try_insert` 索引越界，doc 明文承诺 panic）。
//! 两次都是**模型读错 API 契约**：以为 `try_*` 会优雅处理越界，其实它只对容量返回 `Err`。
//!
//! 这类假阳性不需要 LLM 反复修 harness：`arrayvec` 全库只有 8 个 panic 站点
//! （`panic_oob!` 3 + `panic!` 5）。
//!
//! 把它扫出来做成表，崩溃位置在表内 = `ContractPanic`（harness 违约），
//! 表外才是 `Candidate`（值得深挖）。
//!
//! 诚实边界：
//! - `function` 与 `doc_promises` 是**启发式**（向上找最近的 `fn`、再往前找 `# Panics`），
//!   只用于分类提示，不作为因果结论；
//! - 分类只做"位置是否落在已知 panic 站点"，不判断"这个 panic 该不该发生"。

use std::path::{Path, PathBuf};

/// panic 站点的宏种类。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PanicKind {
    Panic,
    PanicOob,
    Assert,
    AssertEq,
    Unreachable,
}

impl PanicKind {
    pub fn label(self) -> &'static str {
        match self {
            PanicKind::Panic => "panic!",
            PanicKind::PanicOob => "panic_oob!",
            PanicKind::Assert => "assert!",
            PanicKind::AssertEq => "assert_eq!",
            PanicKind::Unreachable => "unreachable!",
        }
    }
}

/// 一个 panic 站点。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PanicSite {
    pub file: PathBuf,
    pub line: usize,
    pub kind: PanicKind,
    pub function: Option<String>,
    /// 该函数文档里是否有 `Panics` 一节（启发式）。
    pub doc_promises: bool,
}

/// 全库的 panic 站点表。
///
/// `sites` 只吸收**文档承诺 `# Panics`** 的站点（契约）；`undocumented` 单独保存，
/// 用于把"未文档化 panic"判定成 contract-panic 候选，而不是静默吸收成契约。
#[derive(Debug, Clone, Default)]
pub struct PanicTable {
    pub sites: Vec<PanicSite>,
    pub undocumented: Vec<PanicSite>,
}

/// 崩溃分类。**只基于位置**，不基于推理。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CrashClass {
    /// panic 落在 harness 自己生成的源文件里 → harness 代码错误。
    HarnessCode { file: String, line: usize },
    /// panic 落在 crate 已登记的 panic 站点上 → 契约内 panic（harness 违约）。
    ContractPanic {
        file: String,
        line: usize,
        kind: PanicKind,
    },
    /// panic 落在 crate 源码的 panic 站点上，但该函数文档没有 `# Panics` 承诺。
    /// **不吸收为契约**：是 contract-panic 候选（真缺陷概率高于普通 candidate）。
    UndocumentedPanic { file: String, line: usize },
    /// 表外位置 → 值得深挖的候选。
    Candidate { file: String, line: usize },
    /// 没有 panic 行（超时 / 被杀 / 没输出）。
    Unknown,
}

impl CrashClass {
    pub fn label(&self) -> String {
        match self {
            CrashClass::HarnessCode { file, line } => format!("HarnessCode({file}:{line})"),
            CrashClass::ContractPanic { file, line, kind } => {
                format!("ContractPanic({file}:{line} {})", kind.label())
            }
            CrashClass::UndocumentedPanic { file, line } => {
                format!("UndocumentedPanic({file}:{line})")
            }
            CrashClass::Candidate { file, line } => format!("Candidate({file}:{line})"),
            CrashClass::Unknown => "Unknown".to_string(),
        }
    }

    pub fn is_contract_panic(&self) -> bool {
        matches!(self, CrashClass::ContractPanic { .. })
    }

    /// 未文档化 panic：crate 源码里的真 panic，但文档没承诺。
    pub fn is_undocumented(&self) -> bool {
        matches!(self, CrashClass::UndocumentedPanic { .. })
    }
}

impl PanicTable {
    /// 扫描 crate 源码树（`src/**/*.rs` 与根 `lib.rs`/`main.rs`）。
    pub fn scan(src_root: &Path) -> Self {
        let mut files = Vec::new();
        collect_rs_files(&src_root.join("src"), &mut files);
        for extra in ["lib.rs", "main.rs"] {
            let p = src_root.join(extra);
            if p.is_file() {
                files.push(p);
            }
        }
        files.sort();
        files.dedup();

        let mut sites = Vec::new();
        for file in files {
            let text = match std::fs::read_to_string(&file) {
                Ok(t) => t,
                Err(_) => continue,
            };
            let lines: Vec<&str> = text.lines().collect();
            let masks = Masks::build(&lines);
            for (idx, line) in lines.iter().enumerate() {
                let kind = match panic_kind(line) {
                    Some(k) => k,
                    None => continue,
                };
                if line.trim_start().starts_with("//") {
                    continue;
                }
                // 宏定义体里的 panic! 是模板，不是调用点
                if masks.in_macro[idx] || masks.in_test_mod[idx] {
                    continue;
                }
                let enclosing = enclosing_fn(&lines, idx);
                // 测试函数里的 assert!/panic! 不算契约站点
                if enclosing.is_test {
                    continue;
                }
                sites.push(PanicSite {
                    file: file.clone(),
                    line: idx + 1,
                    kind,
                    function: enclosing.function,
                    doc_promises: enclosing.doc_promises,
                });
            }
        }
        sites.sort_by(|a, b| a.file.cmp(&b.file).then(a.line.cmp(&b.line)));
        let (documented, undocumented): (Vec<PanicSite>, Vec<PanicSite>) =
            sites.into_iter().partition(|site| site.doc_promises);
        Self {
            sites: documented,
            undocumented,
        }
    }

    /// 已吸收的契约站点数（只算文档承诺 # Panics 的）。
    pub fn len(&self) -> usize {
        self.sites.len()
    }

    /// 未文档化的 panic 站点数（**不吸收为契约**，只作为 contract-panic 候选）。
    pub fn undocumented_len(&self) -> usize {
        self.undocumented.len()
    }

    pub fn is_empty(&self) -> bool {
        self.sites.is_empty() && self.undocumented.is_empty()
    }

    /// 按崩溃位置分类。
    pub fn classify(&self, panic_at: Option<&str>) -> CrashClass {
        let raw = match panic_at {
            Some(p) if !p.trim().is_empty() => p.trim(),
            _ => return CrashClass::Unknown,
        };
        let (file, line) = match split_location(raw) {
            Some(v) => v,
            None => return CrashClass::Unknown,
        };
        if file.contains("fuzz_targets") || file.starts_with("harness_") {
            return CrashClass::HarnessCode { file, line };
        }
        let base = file.rsplit('/').next().unwrap_or(&file).to_string();
        let matches_site = |site: &PanicSite| {
            let site_base = site
                .file
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_default();
            site_base == base && site.line == line
        };
        for site in &self.sites {
            if matches_site(site) {
                return CrashClass::ContractPanic {
                    file,
                    line,
                    kind: site.kind,
                };
            }
        }
        for site in &self.undocumented {
            if matches_site(site) {
                return CrashClass::UndocumentedPanic {
                    file: file.clone(),
                    line,
                };
            }
        }
        CrashClass::Candidate { file, line }
    }

    /// 给 Harness Generator 的**常驻约束**（不是每轮 repair）。
    pub fn render_constraint(&self) -> String {
        let mut s = String::new();
        s.push_str(&format!(
            "## 本 crate 的 panic 契约（静态扫描 {} 个站点）\n\n\
             下面这些位置会 panic。**这不是缺陷，是契约**；你的 harness 不许踩到它们，\n\
             除非你明确要验证契约 panic，并且用 `catch_unwind` 把整段包住。\n\n",
            self.sites.len()
        ));
        for site in &self.sites {
            s.push_str(&format!(
                "- `{}:{}` {} {}（文档承诺 panic：{}）\n",
                site.file.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default(),
                site.line,
                site.kind.label(),
                site.function.clone().unwrap_or_else(|| "?".to_string()),
                if site.doc_promises { "是" } else { "未标注" }
            ));
        }
        if !self.undocumented.is_empty() {
            s.push_str(&format!(
                "\n另有 {} 个未文档化 panic 站点（没有 `# Panics`，**不是契约**，不在此约束内）。\n",
                self.undocumented.len()
            ));
        }
        s.push_str(
            "\n**通用陷阱**：`try_*` 系列（`try_push` / `try_insert` / `try_extend_from_slice`）\n\
             只对**容量**返回 `Err`；**索引越界照样 panic**。调用前必须 `index <= len` 守卫。\n",
        );
        s
    }

    /// 落盘成 markdown。
    pub fn render_md(&self) -> String {
        let mut s = String::from("# panic 站点表（静态扫描）\n\n");
        s.push_str(&format!("- 站点数：{}\n\n", self.sites.len()));
        s.push_str("| 文件 | 行 | 宏 | 函数 | 文档承诺 |\n|---|---|---|---|---|\n");
        for site in &self.sites {
            s.push_str(&format!(
                "| {} | {} | {} | {} | {} |\n",
                site.file.display(),
                site.line,
                site.kind.label(),
                site.function.clone().unwrap_or_else(|| "?".to_string()),
                if site.doc_promises { "是" } else { "未标注" }
            ));
        }
        if !self.undocumented.is_empty() {
            s.push_str(&format!(
                "\n## 未吸收（未文档化 panic，{} 条）\n\n",
                self.undocumented.len()
            ));
            s.push_str("| 文件 | 行 | 宏 | 函数 |\n|---|---|---|---|\n");
            for site in &self.undocumented {
                s.push_str(&format!(
                    "| {} | {} | {} | {} |\n",
                    site.file.display(),
                    site.line,
                    site.kind.label(),
                    site.function.clone().unwrap_or_else(|| "?".to_string())
                ));
            }
        }
        s
    }
}

fn panic_kind(line: &str) -> Option<PanicKind> {
    // 顺序重要：先匹配更长的宏名
    if line.contains("panic_oob!") {
        Some(PanicKind::PanicOob)
    } else if line.contains("panic!(") {
        Some(PanicKind::Panic)
    } else if line.contains("assert_eq!") {
        Some(PanicKind::AssertEq)
    } else if line.contains("assert!(") {
        Some(PanicKind::Assert)
    } else if line.contains("unreachable!(") {
        Some(PanicKind::Unreachable)
    } else {
        None
    }
}

/// 行级屏蔽表：宏定义体、`/// #[cfg(test)]` 模块体。
///
/// 用花括号计数（不解析字符串/注释里的花括号）——这是启发式，宁可漏屏蔽也
/// 不要错屏蔽；错屏蔽会让契约站点凭空消失。
#[derive(Debug, Default)]
struct Masks {
    in_macro: Vec<bool>,
    in_test_mod: Vec<bool>,
}

impl Masks {
    fn build(lines: &[&str]) -> Self {
        let mut in_macro = vec![false; lines.len()];
        let mut in_test_mod = vec![false; lines.len()];
        mask_block(lines, "macro_rules!", &mut in_macro);
        // `#[cfg(test)]` 紧跟的 mod（中间可能隔一行属性）
        for (i, line) in lines.iter().enumerate() {
            if line.trim() != "#[cfg(test)]" {
                continue;
            }
            for j in i + 1..lines.len().min(i + 4) {
                if lines[j].contains("mod ") && lines[j].contains('{') {
                    mask_from_brace(lines, j, &mut in_test_mod);
                    break;
                }
            }
        }
        Self {
            in_macro,
            in_test_mod,
        }
    }
}

fn mask_block(lines: &[&str], marker: &str, mask: &mut [bool]) {
    for (i, line) in lines.iter().enumerate() {
        if line.contains(marker) {
            mask_from_brace(lines, i, mask);
        }
    }
}

fn mask_from_brace(lines: &[&str], start: usize, mask: &mut [bool]) {
    let mut depth = 0i32;
    let mut opened = false;
    for (i, line) in lines.iter().enumerate().skip(start) {
        mask[i] = true;
        for c in line.chars() {
            match c {
                '{' => {
                    depth += 1;
                    opened = true;
                }
                '}' => depth -= 1,
                _ => {}
            }
        }
        if opened && depth <= 0 {
            break;
        }
    }
}

#[derive(Debug, Default)]
struct Enclosing {
    function: Option<String>,
    doc_promises: bool,
    is_test: bool,
}

/// 向上找最近的 `fn name(`，并检查它自己的文档块里是否写了 `Panics`。
fn enclosing_fn(lines: &[&str], site_idx: usize) -> Enclosing {
    let mut fn_idx = None;
    for i in (0..site_idx).rev() {
        let line = lines[i];
        if fn_name(line).is_some() {
            fn_idx = Some(i);
            break;
        }
        if line.trim_start().starts_with("mod ") && line.trim_end().ends_with('{') {
            break;
        }
    }
    let idx = match fn_idx {
        Some(i) => i,
        None => return Enclosing::default(),
    };

    // fn 上方：先跳过属性行，再收集连续的 `///` 文档块
    let mut doc_promises = false;
    let mut attrs: Vec<&str> = Vec::new();
    let mut i = idx;
    while i > 0 {
        i -= 1;
        let t = lines[i].trim_start();
        if t.starts_with("#[") {
            attrs.push(t);
            continue;
        }
        if t.starts_with("///") || t.starts_with("//!") {
            let lowered = t.to_lowercase();
            if lowered.contains("panics") {
                doc_promises = true;
            }
            continue;
        }
        break;
    }

    let name = fn_name(lines[idx]);
    let is_test = attrs.iter().any(|a| a.starts_with("#[test]"))
        || name.as_deref().map(|n| n.starts_with("test_")).unwrap_or(false);

    Enclosing {
        function: name,
        doc_promises,
        is_test,
    }
}

/// 从函数签名行取函数名（支持 `pub fn` / `pub(crate) fn` / `unsafe fn` 等）。
fn fn_name(line: &str) -> Option<String> {
    let trimmed = line.trim_start();
    let prefixes = [
        "pub fn ",
        "pub(crate) fn ",
        "pub(super) fn ",
        "pub(in ",
        "async fn ",
        "pub async fn ",
        "const fn ",
        "pub const fn ",
        "unsafe fn ",
        "pub unsafe fn ",
        "fn ",
    ];
    let mut rest = None;
    for p in prefixes {
        if let Some(r) = trimmed.strip_prefix(p) {
            rest = Some(r);
            break;
        }
    }
    let rest = rest?;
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

/// `"/a/b/src/lib.rs:311:13"` → `("a/b/src/lib.rs", 311)`。
fn split_location(raw: &str) -> Option<(String, usize)> {
    let mut parts = raw.rsplitn(3, ':');
    let _col = parts.next()?;
    let line: usize = parts.next()?.parse().ok()?;
    let file = parts.next()?.to_string();
    Some((file, line))
}

fn collect_rs_files(dir: &Path, out: &mut Vec<PathBuf>) {
    if let Ok(it) = std::fs::read_dir(dir) {
        for e in it.flatten() {
            let p = e.path();
            if p.is_dir() {
                collect_rs_files(&p, out);
            } else if p.extension().map(|x| x == "rs").unwrap_or(false) {
                out.push(p);
            }
        }
    }
}

/// 文档承诺的 panic 类别。**必须与 panic message 的类别匹配**才算契约。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DocCondition {
    Index,
    Capacity,
    Utf8,
    Arithmetic,
}

/// 从一段文档文本里抽出 Panics 的类别。
/// 只解析 `///`（`//!` 是模块级文档，不能给单个函数做担保）。
pub fn doc_conditions(doc_lines: &[&str]) -> Vec<DocCondition> {
    let mut out = Vec::new();
    for raw in doc_lines {
        let l = raw.trim().trim_start_matches("///").to_lowercase();
        if l.contains("panics") {
            // Panics 标题行本身不含条件，继续看后面的语义行
        }
        if l.contains("index") || l.contains("out of bounds") || l.contains("range") || l.contains("slice") {
            out.push(DocCondition::Index);
        }
        if l.contains("capacity") || l.contains("insufficient") || l.contains("full") {
            out.push(DocCondition::Capacity);
        }
        if l.contains("char boundary") || l.contains("utf-8") || l.contains("utf8") {
            out.push(DocCondition::Utf8);
        }
        if l.contains("overflow") || l.contains("underflow") || l.contains("attempt to add") {
            out.push(DocCondition::Arithmetic);
        }
    }
    out.sort_by_key(|c| *c as u8);
    out.dedup();
    out
}

/// 给定源码位置，返回**所属函数**文档承诺的 panic 类别（空 = 没承诺）。
///
/// 只对 `///` 文档生效；`//!` 模块文档不作数（否则 lib.rs 的模块文档会给整个文件担保）。
pub fn documented_panic_at(src_root: &str, file: &str, line: usize) -> Vec<DocCondition> {
    let path = if std::path::Path::new(file).is_absolute() {
        std::path::PathBuf::from(file)
    } else {
        std::path::Path::new(src_root).join(file)
    };
    let Ok(text) = std::fs::read_to_string(&path) else {
        return Vec::new();
    };
    enclosing_fn_doc(&text, line)
}

/// 向上找最近 `fn`（排除注释行），只收集紧邻的 `///` 文档块。
fn enclosing_fn_doc(text: &str, line: usize) -> Vec<DocCondition> {
    let lines: Vec<&str> = text.lines().collect();
    if line == 0 || line > lines.len() {
        return Vec::new();
    }
    let mut fn_idx = None;
    for i in (0..line).rev() {
        let l = lines[i].trim();
        // 注释行不是函数边界（`/// calls fn foo` 不能被当成 fn）
        if l.starts_with("//") {
            continue;
        }
        if l.contains("fn ")
            && (l.starts_with("fn ")
                || l.starts_with("pub ")
                || l.starts_with("pub(")
                || l.starts_with("unsafe ")
                || l.contains(" fn "))
        {
            fn_idx = Some(i);
            break;
        }
    }
    let Some(fn_idx) = fn_idx else {
        return Vec::new();
    };
    let mut docs: Vec<&str> = Vec::new();
    let mut i = fn_idx;
    while i > 0 {
        let prev = lines[i - 1].trim();
        if prev.starts_with("///") {
            docs.push(prev);
            i -= 1;
            continue;
        }
        // 文档与 fn 之间允许夹属性/空行
        if prev.starts_with("#[") || prev.is_empty() {
            i -= 1;
            continue;
        }
        break;
    }
    docs.reverse();
    doc_conditions(&docs)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn scratch(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("ff-panic-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join("src")).expect("src");
        d
    }

    fn write(p: PathBuf, body: &str) {
        let mut f = std::fs::File::create(p).expect("create");
        f.write_all(body.as_bytes()).expect("write");
    }

    #[test]
    fn scans_panic_sites_and_finds_enclosing_fn() {
        let root = scratch("scan");
        write(
            root.join("src/lib.rs"),
            "/// Push.\n/// # Panics\n/// Panics if full.\npub fn push(&mut self, x: u8) {\n    if self.full() {\n        panic!(\"full\");\n    }\n}\n\nfn helper() {\n    unreachable!();\n}\n",
        );
        let table = PanicTable::scan(&root);
        assert_eq!(table.len(), 1, "只吸收文档承诺的 push: {:?}", table.sites);
        assert_eq!(table.undocumented_len(), 1, "{:?}", table.undocumented);
        assert_eq!(table.sites[0].function.as_deref(), Some("push"));
        assert!(table.sites[0].doc_promises, "push 的文档有 Panics 节");
        // 同文件里没有 # Panics 的 helper 不被吸收
        assert_eq!(table.undocumented[0].function.as_deref(), Some("helper"));
        assert!(!table.undocumented[0].doc_promises);
    }

    #[test]
    fn documented_site_is_absorbed_undocumented_same_file_is_not() {
        let root = scratch("absorb");
        write(
            root.join("src/lib.rs"),
            "/// Documented.\n/// # Panics\n/// Panics if full.\npub fn documented() {\n    panic!(\"full\");\n}\n\nfn undocumented_same_file() {\n    panic!(\"boom\");\n}\n",
        );
        let table = PanicTable::scan(&root);
        assert_eq!(table.len(), 1, "只有 documented 被吸收: {:?}", table.sites);
        assert_eq!(table.sites[0].function.as_deref(), Some("documented"));
        assert_eq!(table.undocumented_len(), 1);
        assert_eq!(
            table.undocumented[0].function.as_deref(),
            Some("undocumented_same_file")
        );
        // 同文件两个位置分类不同：documented -> 契约；undocumented -> 未文档化候选
        assert!(table
            .classify(Some("/x/src/lib.rs:5:5"))
            .is_contract_panic());
        assert!(table
            .classify(Some("/x/src/lib.rs:9:5"))
            .is_undocumented());
    }

    #[test]
    fn ignores_commented_macros() {
        let root = scratch("comment");
        write(
            root.join("src/lib.rs"),
            "// 这里说明 panic! 不是站点\nfn f() { let _ = 1; }\n",
        );
        assert!(PanicTable::scan(&root).is_empty());
    }

    #[test]
    fn classifies_contract_panic_vs_candidate_vs_harness_code() {
        let root = scratch("classify");
        write(
            root.join("src/arrayvec.rs"),
            "/// Try insert.\n/// ***Panics*** if the index is out of bounds.\nfn try_insert(&mut self) {\n    panic_oob!(\"try_insert\");\n}\nfn raw_panic() {\n    panic!(\"raw\");\n}\n",
        );
        let table = PanicTable::scan(&root);

        let c = table.classify(Some("/x/arrayvec/src/arrayvec.rs:4:5"));
        assert!(c.is_contract_panic(), "{c:?}");
        assert!(c.label().contains("arrayvec.rs:4"), "{}", c.label());

        let cand = table.classify(Some("/x/arrayvec/src/arrayvec.rs:999:1"));
        assert!(matches!(cand, CrashClass::Candidate { .. }), "{cand:?}");

        // 同文件里未文档化的 panic 不吸收，单独判 UndocumentedPanic。
        let undoc = table.classify(Some("/x/arrayvec/src/arrayvec.rs:7:5"));
        assert!(undoc.is_undocumented(), "{undoc:?}");
        assert!(!undoc.is_contract_panic());

        let h = table.classify(Some(
            "/home/wlk/targets/arrayvec/fuzz/fuzz_targets/harness_0008.rs:6:9",
        ));
        assert!(matches!(h, CrashClass::HarnessCode { .. }), "{h:?}");

        assert_eq!(table.classify(None), CrashClass::Unknown);
    }

    #[test]
    fn constraint_text_carries_the_try_star_trap() {
        let root = scratch("constraint");
        write(
            root.join("src/lib.rs"),
            "fn try_push(&mut self) {\n    panic!(\"full\");\n}\n",
        );
        let text = PanicTable::scan(&root).render_constraint();
        assert!(text.contains("panic 契约"), "{text}");
        assert!(text.contains("try_*"), "必须带上通用陷阱: {text}");
        assert!(text.contains("索引越界照样 panic"), "{text}");
    }

    /// 对真实 crate 的验收（按需跑）：
    /// `ARRAYVEC_SRC=~/targets/arrayvec cargo test -p faio-agents --lib scan_real -- --ignored --nocapture`
    #[test]
    #[ignore]
    fn scan_real_crate_meets_contract_acceptance() {
        let root = std::env::var("ARRAYVEC_SRC").expect("ARRAYVEC_SRC 未设置");
        let table = PanicTable::scan(PathBuf::from(&root).as_path());
        println!("{}", table.render_md());

        // 1) 两个已知契约 panic 必须标"文档承诺 = 是"
        for (fname, line) in [("arrayvec.rs", 311usize), ("array_string.rs", 374usize)] {
            let site = table
                .sites
                .iter()
                .find(|s| s.file.ends_with(fname) && s.line == line)
                .unwrap_or_else(|| panic!("{fname}:{line} 不应缺席"));
            assert!(site.doc_promises, "{fname}:{line} 的文档承诺应为是");
        }
        // 2) 测试代码与宏定义体必须消失
        assert!(
            !table.sites.iter().any(|s| s.file.ends_with("char.rs")),
            "char.rs 的站点全是测试代码: {:?}",
            table
                .sites
                .iter()
                .filter(|s| s.file.ends_with("char.rs"))
                .collect::<Vec<_>>()
        );
        assert!(
            !table.sites.iter().any(|s| s.file.ends_with("lib.rs")),
            "lib.rs 的站点全在 macro_rules! 体内"
        );
        assert!(
            !table
                .sites
                .iter()
                .any(|s| s.file.ends_with("arrayvec.rs") && s.line == 59),
            "arrayvec.rs:59 是 panic_oob! 宏定义体"
        );
        // 3) 函数名必须解析出来
        for s in &table.sites {
            assert!(s.function.is_some(), "站点没解析出函数名: {s:?}");
        }
        // 3.5) 回归：k2b 那个已知的 try_insert 越界输入必须判 ContractPanic
        let k2b = table.classify(Some(
            "/home/wlk/targets/arrayvec/src/arrayvec.rs:311:13",
        ));
        assert!(
            k2b.is_contract_panic(),
            "k2b 的 try_insert 越界输入必须是 ContractPanic，实际 {k2b:?}"
        );

        // 4) documented 契约站点点数合理（只吸收有 # Panics 的）；未文档化必须被单列。
        assert!(
            (1..=20).contains(&table.len()),
            "documented 站点数 {} 不在预期区间",
            table.len()
        );
        assert!(
            table.undocumented_len() > 0,
            "真实 crate 里存在未文档化 panic 站点，必须单独归集"
        );
    }

    #[test]
    fn markdown_table_lists_every_site() {
        let root = scratch("md");
        write(
            root.join("src/lib.rs"),
            "/// A.\n/// # Panics\n/// Panics always.\nfn a() {\n    panic!(\"x\");\n}\nfn b() {\n    assert!(false);\n}\n",
        );
        let md = PanicTable::scan(&root).render_md();
        assert!(md.contains("| 文件 | 行 |"), "{md}");
        assert!(md.lines().filter(|l| l.starts_with("| ")).count() >= 3, "{md}");
    }
}
