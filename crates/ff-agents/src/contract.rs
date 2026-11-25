//! 库使用契约（generic）：从公开头文件抽"创建/取句柄/设回调/复位/释放"链，
//! 并校验 harness 里的 `/* CONTRACT v1 */` 自证块。
//!
//! 为什么需要（2026-11-26 复核）：vim 上 3/4 路 harness "每输入必崩"，根因是
//! harness 没按库的使用契约建立状态（缺 `set_callbacks`、宿主全局未初始化），
//! 崩溃帧却全在库内 → 被当成库漏洞写进 findings。契约注入 + 自证块让这类问题
//! 在"写代码前"就显形，而不是靠 fuzz 打出来。
//!
//! 本模块**不含任何库名/目标名**：判据是函数名前缀族 + 行号一致性。

/// CONTRACT 块解析结果。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ContractCheck {
    /// `INIT` 项：`(序号, 函数名, 行号)`。
    pub init: Vec<(u32, String, u32)>,
    /// `DRIVE`：驱动入口 `(函数名, 行号)`。
    pub drive: Option<(String, u32)>,
    /// `TEARDOWN` 行号（可多个）。
    pub teardown: Vec<u32>,
    /// `FAKED_STATE`：非 none 表示"手搓状态"，该 harness 的崩溃不计 confirmed。
    pub faked_state: Option<String>,
}

/// 函数名前缀族（generic）：创建/取句柄/设回调/复位/释放。
const INIT_FAMILIES: &[&str] = &[
    "_new",
    "_create",
    "_init",
    "_open",
    "_alloc",
    "_obtain",
    "_set_callbacks",
    "_register",
    "_set_utf8",
    "_reset",
    "_start",
    "_enable",
];

/// 释放族。
const FREE_FAMILIES: &[&str] = &["_free", "_destroy", "_close", "_release_DEFAULT"];

/// 从一段 C 声明文本里抽 init/free 族的函数声明（`返回类型 名字(参数)`）。
///
/// 只做"名字 + 声明原文"的匹配，不解析 C 语义；目的只是给模型一份**可抄的清单**。
pub fn extract_chain(headers: &[(String, String)]) -> Vec<(String, String, String)> {
    let mut out: Vec<(String, String, String)> = Vec::new();
    for (path, text) in headers {
        for line in text.lines() {
            let t = line.trim();
            if t.is_empty() || t.starts_with('#') || t.starts_with("//") || t.starts_with("/*") {
                continue;
            }
            let Some(paren) = t.find('(') else { continue };
            let head = t[..paren].trim();
            let name = head
                .rsplit(|c: char| c.is_whitespace() || c == '*')
                .next()
                .unwrap_or("")
                .trim();
            if name.is_empty() || !name.chars().next().is_some_and(|c| c.is_ascii_alphabetic()) {
                continue;
            }
            // **排除宏/字段名**（2026-11-26 复核）：`PyObject_HEAD_INIT`、`FOO_INIT_TYPE`
            // 这类全大写或带 `_HEAD_` 的名字不是可调用的 init 链，混进来只会误导模型。
            let all_caps = name.chars().all(|c| !c.is_ascii_lowercase());
            if all_caps || name.contains("_HEAD_") || name.contains("__") {
                continue;
            }
            let low = name.to_ascii_lowercase();
            let is_init = INIT_FAMILIES.iter().any(|f| low.ends_with(f) || low.contains(f));
            let is_free = FREE_FAMILIES
                .iter()
                .filter(|f| **f != "_release_DEFAULT")
                .any(|f| low.ends_with(f));
            if !is_init && !is_free {
                continue;
            }
            if out.iter().any(|(n, _, _)| n == name) {
                continue;
            }
            out.push((name.to_string(), t.to_string(), path.clone()));
        }
    }
    out
}

/// 渲染给模型的契约清单（Markdown 片段，≤40 行量级）。
pub fn render_chain(chain: &[(String, String, String)]) -> Option<String> {
    if chain.is_empty() {
        return None;
    }
    // 稳定排序：创建/取句柄/回调/复位在前，释放在后（同族保持抽取顺序）。
    let mut ordered: Vec<&(String, String, String)> = chain.iter().collect();
    let free_rank = |name: &str| {
        let low = name.to_ascii_lowercase();
        if ["_free", "_destroy", "_close", "_release"]
            .iter()
            .any(|f| low.ends_with(f))
        {
            2
        } else if low.contains("_set_callbacks") || low.contains("_register") {
            1
        } else {
            0
        }
    };
    ordered.sort_by_key(|(name, _, _)| free_rank(name));
    let mut out = String::from("### 库契约链（机械抽取自公开头文件，**不是模型记忆**）\n");
    out.push_str("创建/取句柄/设回调/复位 在前，驱动调用在后；缺一步 = 非法状态（该状态下的崩溃不计漏洞）。\n\n");
    out.push_str("| 函数 | 声明（原文） | 来源 |\n|---|---|---|\n");
    // **不能只取前 24 条**（2026-11-26 复核）：vim 树上 78 个头文件抽出 70 条链，
    // 目标子系统的 `new→set_callbacks→reset` 落在索引 41–54，被旧 cap 全截掉，
    // 模型看到的是 `timer_start / PyObject_Init / MIDL_user_allocate` 这种噪声。
    // 120 条 ≈ 4–6 KB，相对每路 30 万 token 是噪声，但足以覆盖真实链。
    for (name, decl, path) in ordered.into_iter().take(120) {
        let short = path.rsplit('/').next().unwrap_or(path);
        out.push_str(&format!("| `{name}` | `{decl}` | `{short}` |\n"));
    }
    Some(out)
}

/// 校验 harness 源码里的 `/* CONTRACT v1 ... */` 块。
///
/// 规则（可机械判定，无主观项）：
/// 1. 恰好一个块；
/// 2. 每个 `INIT` 项写作 `序号:函数名(行号)`，行号必须落在文件内且该行含 `函数名(`；
/// 3. `INIT` 行号严格递增，且全部小于 `DRIVE` 行号；
/// 4. `TEARDOWN` 行号必须存在且含释放调用（不做符号校验，只查行号存在）。
pub fn validate_contract_block(source: &str) -> Result<ContractCheck, String> {
    let starts: Vec<usize> = source.match_indices("/* CONTRACT").map(|(i, _)| i).collect();
    if starts.is_empty() {
        return Err("contract_missing: 没有 /* CONTRACT v1 */ 块".to_string());
    }
    if starts.len() > 1 {
        return Err(format!(
            "contract_duplicate: 出现 {} 个 CONTRACT 块（只允许一个）",
            starts.len()
        ));
    }
    let begin = starts[0];
    let rest = &source[begin..];
    let Some(end_rel) = rest.find("*/") else {
        return Err("contract_unterminated: CONTRACT 块没有 `*/`".to_string());
    };
    let block = &rest[..end_rel];
    let lines: Vec<&str> = source.lines().collect();
    let total = lines.len() as u32;

    let mut check = ContractCheck::default();
    for raw in block.lines() {
        let line = raw.trim().trim_start_matches('*').trim();
        if let Some(rest) = line.strip_prefix("INIT:") {
            for item in rest.split_whitespace() {
                let Some((idx, tail)) = item.split_once(':') else {
                    continue;
                };
                let Ok(idx) = idx.parse::<u32>() else { continue };
                let (name, ln) = match tail.split_once('(') {
                    Some((n, l)) => (n, l.trim_end_matches(')')),
                    None => (tail, ""),
                };
                let Ok(ln) = ln.parse::<u32>() else {
                    return Err(format!("contract_line_mismatch: INIT {item} 缺行号"));
                };
                if ln == 0 || ln > total {
                    return Err(format!("contract_line_mismatch: INIT {item} 行号越界（共 {total} 行）"));
                }
                if !lines[(ln - 1) as usize].contains(&format!("{name}(")) {
                    return Err(format!(
                        "contract_line_mismatch: 第 {ln} 行不含 `{name}(`，实际是 `{}`",
                        lines[(ln - 1) as usize].trim()
                    ));
                }
                check.init.push((idx, name.to_string(), ln));
            }
        } else if let Some(rest) = line.strip_prefix("DRIVE:") {
            let rest = rest.trim();
            let (name, ln) = match rest.split_once('(') {
                Some((n, l)) => (n.trim(), l.trim_end_matches(')')),
                None => (rest, ""),
            };
            let Ok(ln) = ln.parse::<u32>() else {
                return Err(format!("contract_line_mismatch: DRIVE {rest} 缺行号"));
            };
            if ln == 0 || ln > total {
                return Err("contract_line_mismatch: DRIVE 行号越界".to_string());
            }
            if !lines[(ln - 1) as usize].contains(&format!("{name}(")) {
                return Err(format!("contract_line_mismatch: 第 {ln} 行不含 `{name}(`"));
            }
            check.drive = Some((name.to_string(), ln));
        } else if let Some(rest) = line.strip_prefix("TEARDOWN:") {
            for tok in rest.split(|c: char| c == ',' || c == ' ') {
                let tok = tok.trim();
                if let Some(open) = tok.find('(') {
                    if let Some(close) = tok.find(')') {
                        if let Ok(ln) = tok[open + 1..close].parse::<u32>() {
                            if ln > 0 && ln <= total {
                                check.teardown.push(ln);
                            }
                        }
                    }
                }
            }
        } else if let Some(rest) = line.strip_prefix("FAKED_STATE:") {
            let v = rest.trim();
            if !v.is_empty() && !v.eq_ignore_ascii_case("none") {
                check.faked_state = Some(v.to_string());
            }
        }
    }
    if check.init.is_empty() {
        return Err("contract_missing: CONTRACT 块里没有 INIT 项".to_string());
    }
    let Some((_, drive_line)) = check.drive.clone() else {
        return Err("contract_missing: CONTRACT 块里没有 DRIVE 项".to_string());
    };
    let mut last_idx = 0;
    let mut last_line = 0;
    for (idx, _, ln) in &check.init {
        if *idx <= last_idx {
            return Err(format!("contract_order_violation: INIT 序号必须递增（{idx} 在 {last_idx} 之后）"));
        }
        if *ln <= last_line {
            return Err(format!("contract_order_violation: INIT 行号必须递增（{ln} <= {last_line}）"));
        }
        if *ln >= drive_line {
            return Err(format!(
                "contract_order_violation: INIT 行号 {ln} 必须小于 DRIVE 行号 {drive_line}"
            ));
        }
        last_idx = *idx;
        last_line = *ln;
    }
    Ok(check)
}

/// 给模型的硬约束文案（generic，无库名）。
pub fn prompt_rules() -> &'static str {
    "## 库契约与崩溃合法性（硬约束，与上面各段并列；冲突时以本段为准）\n\
     1. 写代码前先写唯一一块 `/* CONTRACT v1` … `*/`：\n\
     `INIT: 1:fn_a(行号) 2:fn_b(行号) …` / `DRIVE: 驱动函数(行号)` / `TEARDOWN: 释放函数(行号)` /\n\
     `FAKED_STATE: none`（手搓了库状态就写清楚是哪个，等于放弃本族漏洞发现权）。\n\
     2. INIT 行号必须真实（该行含 `函数名(`）、递增、且全部小于 DRIVE 行号；缺一项 = `contract_*`，\n\
     该 harness 的崩溃只进“契约违约”档，不进漏洞账本。\n\
     3. **崩溃合法性三判据**（三条全满足才允许写进 exit 的疑似漏洞）：\n\
     ① INIT 链完整且崩溃在 DRIVE 之后；② 涉及的对象/全局由库自己的 init 建立（FAKED_STATE: none）；\n\
     ③ 补齐前置、重编、用同一条 crash 输入重放后**仍然崩在同一 file:line**（exit 里写两行：补前/补后）。\n\
     缺任意一条 → 记 `PRECONDITION-ARTIFACT <file:line> 缺 <哪一步>；已修：<动作>；重放 exit=0`，\n\
     并且**禁止**把它当目标追（不要加调用/加输入/加 oracle/加循环步数）。\n\
     4. 上一轮 guidance 里的 `file:line` 若只被“harness 前置缺失”触达（smoke 回执是\n\
     precondition_suspect），或该 harness 的 crashes/execs ≥ 0.1，则该行不是本路目标：\n\
     写 `SKIP-TARGET <file:line> 原因:PRECOND` 后按全局任务换入口族，不许用崩溃换覆盖率。\n\
     5. exit 里附逐行自证：`INIT 1/N <函数名> line <行号> ok` … `DRIVE <函数名> line <行号>`，\n\
     行号必须与 CONTRACT 块逐字一致；只写“已调用初始化”不算自证。\n"
}

/// 递归收集源码树里的公开头文件文本（跳过 build/、target/、.git/）。
///
/// 只给 `extract_chain` 用：拿"声明原文 + 路径"，不解析 C 语义。
pub fn header_texts(src_root: &std::path::Path) -> Vec<(String, String)> {
    const MAX_FILES: usize = 400;
    const MAX_BYTES: u64 = 2 * 1024 * 1024;
    fn walk(dir: &std::path::Path, depth: u32, out: &mut Vec<(String, String)>) {
        if depth > 4 || out.len() >= MAX_FILES {
            return;
        }
        let Ok(rd) = std::fs::read_dir(dir) else { return };
        let mut entries: Vec<std::path::PathBuf> = rd.flatten().map(|e| e.path()).collect();
        entries.sort();
        for p in entries {
            if out.len() >= MAX_FILES {
                return;
            }
            let name = p.file_name().and_then(|n| n.to_str()).unwrap_or("");
            if p.is_dir() {
                if matches!(name, "build" | "target" | ".git" | "deps" | "tests" | "test") {
                    continue;
                }
                walk(&p, depth + 1, out);
                continue;
            }
            if !name.ends_with(".h") && !name.ends_with(".hpp") {
                continue;
            }
            let Ok(meta) = std::fs::metadata(&p) else { continue };
            if meta.len() == 0 || meta.len() > MAX_BYTES {
                continue;
            }
            if let Ok(text) = std::fs::read_to_string(&p) {
                out.push((p.display().to_string(), text));
            }
        }
    }
    let mut out = Vec::new();
    walk(src_root, 0, &mut out);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    // 行号约定：1 /* CONTRACT v1, 2 INIT, 3 DRIVE, 4 TEARDOWN, 5 FAKED, 6 */,
    // 7 int x;, 8 foo_new(); 9 foo_reset(); 10 foo_write(); 11 foo_free();
    fn valid_source() -> String {
        [
            "/* CONTRACT v1",
            " * INIT: 1:foo_new(8) 2:foo_reset(9)",
            " * DRIVE: foo_write(10)",
            " * TEARDOWN: foo_free(11)",
            " * FAKED_STATE: none",
            " */",
            "int x;",
            "foo_new();",
            "foo_reset();",
            "foo_write();",
            "foo_free();",
        ]
        .join("\n")
    }

    #[test]
    fn valid_block_passes() {
        let c = validate_contract_block(&valid_source()).expect("应通过");
        assert_eq!(c.init.len(), 2);
        assert_eq!(c.drive.as_ref().unwrap().1, 10);
        assert_eq!(c.teardown, vec![11]);
        assert!(c.faked_state.is_none());
    }

    #[test]
    fn missing_block_is_reported() {
        let e = validate_contract_block("int main(){return 0;}\n").unwrap_err();
        assert!(e.contains("contract_missing"), "{e}");
    }

    #[test]
    fn wrong_line_is_reported() {
        // 第 8 行是 foo_new，却被声明成 foo_reset → 行号错位
        let src = valid_source().replace("1:foo_new(8) 2:foo_reset(9)", "1:foo_new(9) 2:foo_reset(8)");
        let e = validate_contract_block(&src).unwrap_err();
        assert!(e.contains("contract_line_mismatch"), "{e}");
    }

    #[test]
    fn drive_before_init_is_order_violation() {
        let src = valid_source().replace("2:foo_reset(9)", "2:foo_reset(10)");
        let e = validate_contract_block(&src).unwrap_err();
        assert!(
            e.contains("contract_order_violation") || e.contains("contract_line_mismatch"),
            "{e}"
        );
    }

    #[test]
    fn faked_state_is_flagged() {
        let src = valid_source().replace("FAKED_STATE: none", "FAKED_STATE: p_ambw");
        let c = validate_contract_block(&src).expect("块本身合法");
        assert_eq!(c.faked_state.as_deref(), Some("p_ambw"));
    }

    #[test]
    fn chain_extraction_picks_families_and_skips_dupes() {
        let headers = vec![(
            "/x/include/foo.h".to_string(),
            "Foo *foo_new(int a);\nvoid foo_set_callbacks(Foo*, Cb*);\nvoid foo_write(Foo*, const void*, int);\nvoid foo_free(Foo*);\nvoid foo_new(int a);\n".to_string(),
        )];
        let chain = extract_chain(&headers);
        let names: Vec<&str> = chain.iter().map(|(n, _, _)| n.as_str()).collect();
        assert!(names.contains(&"foo_new"));
        assert!(names.contains(&"foo_set_callbacks"));
        assert!(names.contains(&"foo_free"));
        assert!(!names.contains(&"foo_write"), "驱动入口不属于 init/free 族");
        assert_eq!(names.iter().filter(|n| **n == "foo_new").count(), 1);
    }

/// 2026-11-26 复核：不能只取前 24 条（真链会被截断），宏名要排除，释放族排最后。
    #[test]
    fn render_chain_does_not_truncate_real_chains() {
        let mut headers = vec![(
            "/x/include/foo.h".to_string(),
            "void foo_free(Foo*);\nvoid foo_write(Foo*);\n# define FOO_HEAD_INIT {0}\n".to_string(),
        )];
        let mut body = String::new();
        for i in 0..30 {
            body.push_str(&format!("Foo *foo_new_{i}(int);\n"));
        }
        body.push_str("void foo_set_callbacks(Foo*, Cb*);\n");
        headers.push(("/x/include/bar.h".to_string(), body));
        let chain = extract_chain(&headers);
        assert!(
            !chain.iter().any(|(n, _, _)| n == "FOO_HEAD_INIT"),
            "宏名不能进契约链：{chain:?}"
        );
        let rendered = render_chain(&chain).expect("有链");
        for i in [0usize, 15, 29] {
            assert!(
                rendered.contains(&format!("foo_new_{i}")),
                "第 {i} 条被截断：cap 太小"
            );
        }
        let free_pos = rendered.find("foo_free").unwrap_or(usize::MAX);
        let new_pos = rendered.find("foo_new_0").unwrap_or(0);
        assert!(new_pos < free_pos, "释放族必须排在创建族之后");
    }

    #[test]
    fn prompt_rules_never_name_a_library() {
        let t = prompt_rules();
        for bad in ["vim", "libvterm", "gpac", "json"] {
            assert!(!t.to_ascii_lowercase().contains(bad), "文案不得点名：{bad}");
        }
        assert!(t.contains("PRECONDITION-ARTIFACT"));
        assert!(t.contains("SKIP-TARGET"));
    }
}
