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
#[derive(Debug, Clone, Default)]
pub struct PanicTable {
    pub sites: Vec<PanicSite>,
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
            CrashClass::Candidate { file, line } => format!("Candidate({file}:{line})"),
            CrashClass::Unknown => "Unknown".to_string(),
        }
    }

    pub fn is_contract_panic(&self) -> bool {
        matches!(self, CrashClass::ContractPanic { .. })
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
            for (idx, line) in lines.iter().enumerate() {
                let kind = match panic_kind(line) {
                    Some(k) => k,
                    None => continue,
                };
                // `//` 注释行里提到的宏不算站点
                if line.trim_start().starts_with("//") {
                    continue;
                }
                let (function, doc_promises) = enclosing_fn(&lines, idx);
                sites.push(PanicSite {
                    file: file.clone(),
                    line: idx + 1,
                    kind,
                    function,
                    doc_promises,
                });
            }
        }
        sites.sort_by(|a, b| a.file.cmp(&b.file).then(a.line.cmp(&b.line)));
        Self { sites }
    }

    pub fn len(&self) -> usize {
        self.sites.len()
    }

    pub fn is_empty(&self) -> bool {
        self.sites.is_empty()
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
        for site in &self.sites {
            let site_base = site
                .file
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_default();
            if site_base == base && site.line == line {
                return CrashClass::ContractPanic {
                    file,
                    line,
                    kind: site.kind,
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

/// 向上找最近的 `fn name(`，并检查它的文档里有没有 `Panics`。
fn enclosing_fn(lines: &[&str], site_idx: usize) -> (Option<String>, bool) {
    let mut fn_idx = None;
    for i in (0..site_idx).rev() {
        let line = lines[i];
        if let Some(_name) = fn_name(line) {
            fn_idx = Some(i);
            break;
        }
        // 遇模块边界就停
        if line.trim_start().starts_with("mod ") && line.trim_end().ends_with('{') {
            break;
        }
    }
    let idx = match fn_idx {
        Some(i) => i,
        None => return (None, false),
    };
    // 只认紧贴在 fn 上方的连续文档块：再往前就是别的函数的文档了
    let mut doc = false;
    let mut i = idx;
    while i > 0 {
        i -= 1;
        let l = lines[i].trim_start();
        if l.starts_with("///") || l.starts_with("//!") {
            let lowered = l.to_lowercase();
            if lowered.contains("# panics") {
                doc = true;
            }
            continue;
        }
        if l.starts_with("#[") {
            continue;
        }
        break;
    }
    (fn_name(lines[idx]), doc)
}

fn fn_name(line: &str) -> Option<String> {
    let trimmed = line.trim_start();
    if !(trimmed.starts_with("fn ")
        || trimmed.starts_with("pub fn ")
        || trimmed.starts_with("pub(crate) fn ")
        || trimmed.starts_with("pub(super) fn ")
        || trimmed.starts_with("async fn ")
        || trimmed.starts_with("pub async fn ")
        || trimmed.starts_with("const fn ")
        || trimmed.starts_with("pub const fn ")
        || trimmed.starts_with("unsafe fn ")
        || trimmed.starts_with("pub unsafe fn "))
    {
        return None;
    }
    let after = trimmed.split("fn ").nth(1)?;
    let name: String = after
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
        assert_eq!(table.len(), 2, "{:?}", table.sites);
        assert_eq!(table.sites[0].function.as_deref(), Some("push"));
        assert!(table.sites[0].doc_promises, "push 的文档有 Panics 节");
        assert_eq!(table.sites[1].function.as_deref(), Some("helper"));
        assert!(!table.sites[1].doc_promises);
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
            "fn try_insert(&mut self) {\n    panic_oob!(\"try_insert\");\n}\n",
        );
        let table = PanicTable::scan(&root);

        let c = table.classify(Some("/x/arrayvec/src/arrayvec.rs:2:5"));
        assert!(c.is_contract_panic(), "{c:?}");
        assert!(c.label().contains("arrayvec.rs:2"));

        let cand = table.classify(Some("/x/arrayvec/src/arrayvec.rs:999:1"));
        assert!(matches!(cand, CrashClass::Candidate { .. }), "{cand:?}");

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

    #[test]
    fn markdown_table_lists_every_site() {
        let root = scratch("md");
        write(
            root.join("src/lib.rs"),
            "fn a() {\n    panic!(\"x\");\n}\nfn b() {\n    assert!(false);\n}\n",
        );
        let md = PanicTable::scan(&root).render_md();
        assert!(md.contains("| 文件 | 行 |"), "{md}");
        assert!(md.lines().filter(|l| l.starts_with("| ")).count() >= 3, "{md}");
    }
}
