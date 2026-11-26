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

/// 该调用行是否落在"带 size/len 守卫且提前 return"的 if 块里；返回守卫条件片段。
///
/// 刻意窄：只有 if 条件里出现 size/len/count，且**该守卫在本行之前真的 return 过**才算。
/// 兼容两种写法：`if (size < 4) return;` 与 `if (size < 4) { ... return; ... }`。
fn guarded_by_early_return(lines: &[&str], call_line: u32) -> Option<String> {
    if call_line <= 1 || call_line as usize > lines.len() {
        return None;
    }
    let mut depth: i32 = 0;
    // (条件, 该 if 打开时的深度, 是否已见到 return)
    let mut guards: Vec<(String, i32, bool)> = Vec::new();
    for raw in lines.iter().take(call_line as usize - 1) {
        let t = raw.trim();
        let low = t.to_ascii_lowercase();
        if (low.starts_with("if ") || low.starts_with("if("))
            && (low.contains("size") || low.contains("len") || low.contains("count"))
        {
            let cond = t.split('{').next().unwrap_or(t).trim().to_string();
            let saw_return_same_line = low.contains("return");
            guards.push((cond, depth, saw_return_same_line));
        }
        if t.contains("return") {
            for (_, d, seen) in guards.iter_mut() {
                if depth >= *d {
                    *seen = true;
                }
            }
        }
        depth += t.matches('{').count() as i32;
        depth -= t.matches('}').count() as i32;
        guards.retain(|(_, d, _)| depth >= *d);
    }
    guards
        .iter()
        .rev()
        .find(|(_, _, seen)| *seen)
        .map(|(c, _, _)| c.clone())
}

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
    // **TEARDOWN 必须有可解析的行**（2026-11-26 复核）：旧实现把越界/缺失的
    // TEARDOWN 静默丢弃，文档承诺大于实现；泄漏类缺陷正是从"没释放"来的。
    if check.teardown.is_empty() {
        return Err("contract_teardown_missing: CONTRACT 块里没有可解析的 TEARDOWN 行（应为 `TEARDOWN: fn(行号)`）".to_string());
    }
    // **无条件性**（2026-11-26 复核）：最省事的作弊是把 INIT 塞进永不进入的
    // `if (size < N) return;` 之后。判据刻意窄：只看"该 if 条件里出现
    // size/len/count，且在本行之前真的 return 过"。
    let call_lines: Vec<u32> = check
        .init
        .iter()
        .map(|(_, _, ln)| *ln)
        .chain(check.drive.iter().map(|(_, ln)| *ln))
        .collect();
    for ln in call_lines {
        if let Some(reason) = guarded_by_early_return(&lines, ln) {
            return Err(format!(
                "contract_unconditional_violation: 第 {ln} 行被 `{reason}` 守卫（本行之前的 return 会跳过他）"
            ));
        }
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

/// 从归档里抽"库依赖但自己没定义"的符号（宿主回填层）。
///
/// 为什么需要（2026-11-26 复核）：`utf_char2cells → p_ambw` 这类
/// "库调用了只由宿主初始化的全局"在头文件里不可见；`nm` 的
/// `--undefined-only` 差集至少能把"必须由外部提供/初始化的符号"摆到台面上。
/// 拿不到 nm 时返回空（不猜）。
pub fn host_backfill_symbols(libs: &[std::path::PathBuf]) -> Vec<String> {
    let mut missing: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    for lib in libs {
        let undef = nm_symbols(lib, "--undefined-only");
        let defined = nm_symbols(lib, "--defined-only");
        for u in undef {
            if defined.contains(&u) {
                continue;
            }
            if u.starts_with("__")
                || u.starts_with("_Z")
                || u.starts_with("asan")
                || u.starts_with("ubsan")
                || u.starts_with("sanitizer")
                || u == "main"
            {
                continue;
            }
            missing.insert(u);
        }
    }
    missing.into_iter().take(60).collect()
}

fn nm_symbols(lib: &std::path::Path, flag: &str) -> std::collections::BTreeSet<String> {
    let Ok(out) = std::process::Command::new("nm").arg(flag).arg(lib).output() else {
        return Default::default();
    };
    if !out.status.success() {
        return Default::default();
    }
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(|l| l.split_whitespace().last())
        .filter(|s| !s.is_empty() && s.chars().any(|c| c.is_alphabetic()))
        .map(|s| s.to_string())
        .collect()
}

/// 渲染宿主回填清单（给模型看的一段）。
pub fn render_host_backfill(symbols: &[String]) -> Option<String> {
    if symbols.is_empty() {
        return None;
    }
    let mut out = String::from(
        "### 宿主回填层（归档里未定义的符号；必须由宿主提供或初始化，否则是非法状态）\n",
    );
    out.push_str(&symbols.join("、"));
    out.push_str("\n\n");
    Some(out)
}

/// exit reason 里模型声明的契约线索。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ArtifactClaims {
    /// `PRECONDITION-ARTIFACT <file:line> …`
    pub artifacts: Vec<String>,
    /// `SKIP-TARGET <file:line> …`
    pub skips: Vec<String>,
    /// 是否写了"补前/补后重放"证据（`重放 exit=0` / `重放仍崩`）。
    pub replay_evidence: bool,
}

/// 从 exit reason / 文本里解析 `PRECONDITION-ARTIFACT` 与 `SKIP-TARGET`。
pub fn parse_artifact_claims(text: &str) -> ArtifactClaims {
    let mut c = ArtifactClaims::default();
    for line in text.lines() {
        let t = line.trim();
        if let Some(rest) = t.strip_prefix("PRECONDITION-ARTIFACT") {
            if let Some(site) = first_site(rest) {
                c.artifacts.push(site);
            }
        } else if let Some(rest) = t.strip_prefix("SKIP-TARGET") {
            if let Some(site) = first_site(rest) {
                c.skips.push(site);
            }
        }
        if t.contains("重放 exit=0") || t.contains("重放仍崩") || t.contains("Replay exit=0") {
            c.replay_evidence = true;
        }
    }
    c
}

/// 取第一个 `path:line` / `path:line:col` 形式的站点（统一去掉列号）。
fn first_site(text: &str) -> Option<String> {
    for tok in text.split_whitespace() {
        let t = tok.trim_matches(|c: char| c == ',' || c == ';' || c == ')' || c == '`');
        if !(t.contains(".c:") || t.contains(".cc:") || t.contains(".cpp:") || t.contains(".rs:")) {
            continue;
        }
        let parts: Vec<&str> = t.split(':').collect();
        if parts.len() < 2 {
            continue;
        }
        let numeric = |s: &str| !s.is_empty() && s.chars().all(|c| c.is_ascii_digit());
        if parts.len() >= 3 && numeric(parts[parts.len() - 1]) && numeric(parts[parts.len() - 2]) {
            // path:line:col → path:line
            return Some(parts[..parts.len() - 1].join(":"));
        }
        if numeric(parts[parts.len() - 1]) {
            return Some(t.to_string());
        }
    }
    None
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
            // 头文件之外还有"原型清单"文件（`.pro`/`.inc`/`.def`）：vim 这类目标的
            // init 原型不在 `.h` 里（实测 `src/proto/*.pro` 5,845 条声明）。
            let decl_like = name.ends_with(".h")
                || name.ends_with(".hpp")
                || name.ends_with(".pro")
                || name.ends_with(".inc")
                || name.ends_with(".def");
            if !decl_like {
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
        // 两行都真实存在、都含对应调用，只是 INIT 行号 > DRIVE 行号：
        // 只有"INIT < DRIVE"这条检查能判红（旧版断言接受 line_mismatch，等于没锁）。
        let src = [
            "foo_write();",
            "foo_new();",
            "/* CONTRACT v1",
            " * INIT: 1:foo_new(2)",
            " * DRIVE: foo_write(1)",
            " * TEARDOWN: foo_free(1)",
            " */",
        ]
        .join("\n");
        let e = validate_contract_block(&src).unwrap_err();
        assert!(e.contains("contract_order_violation"), "{e}");
    }

    #[test]
    fn teardown_missing_is_reported() {
        let src = [
            "/* CONTRACT v1",
            " * INIT: 1:foo_new(5)",
            " * DRIVE: foo_write(6)",
            " */",
            "foo_new();",
            "foo_write();",
        ]
        .join("\n");
        let e = validate_contract_block(&src).unwrap_err();
        assert!(e.contains("contract_teardown_missing"), "{e}");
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

/// 2026-11-26 复核：无 early-return 守卫、宿主回填、ARTIFACT/SKIP 解析。
#[cfg(test)]
mod extra_tests {
    use super::*;

    #[test]
    fn init_after_size_guard_is_unconditional_violation() {
        let src = [
            "/* CONTRACT v1",
            " * INIT: 1:foo_new(9)",
            " * DRIVE: foo_write(10)",
            " * TEARDOWN: foo_free(11)",
            " */",
            "void h(int size){",
            "  if (size < 4) return;",
            "  {",
            "    foo_new();",
            "    foo_write();",
            "    foo_free();",
            "  }",
            "}",
        ]
        .join("\n");
        let e = validate_contract_block(&src).unwrap_err();
        assert!(
            e.contains("contract_unconditional_violation"),
            "INIT 落在 size 守卫之后必须报：{e}"
        );
    }

    #[test]
    fn init_outside_guard_passes() {
        let src = [
            "/* CONTRACT v1",
            " * INIT: 1:foo_new(7)",
            " * DRIVE: foo_write(8)",
            " * TEARDOWN: foo_free(7)",
            " */",
            "void h(int size){",
            "  foo_new();",
            "  foo_write();",
            "  if (size < 4) return;",
            "}",
        ]
        .join("\n");
        assert!(validate_contract_block(&src).is_ok());
    }

    #[test]
    fn artifact_and_skip_claims_are_parsed() {
        let text = "PRECONDITION-ARTIFACT src/mbyte.c:1615 缺 did_set_ambw；已修：补 init；重放 exit=0\n\
                    SKIP-TARGET src/libvterm/src/encoding.c:172 原因:PRECOND\n";
        let c = parse_artifact_claims(text);
        assert_eq!(c.artifacts, vec!["src/mbyte.c:1615".to_string()]);
        assert_eq!(c.skips, vec!["src/libvterm/src/encoding.c:172".to_string()]);
        assert!(c.replay_evidence);
    }

    #[test]
    fn host_backfill_render_is_generic() {
        let s = render_host_backfill(&["host_init_globals".to_string()]).expect("有内容");
        assert!(s.contains("host_init_globals"));
        assert!(!s.to_ascii_lowercase().contains("vim"));
    }
}

/// 2026-11-26 复核：`host_backfill_symbols` 原本一行未测（只测了渲染器）。
    /// 真编译一个小归档，确认"库依赖但未定义"的符号能被抽出来；工具缺失则跳过。
    #[test]
    fn host_backfill_finds_undefined_symbols() {
        let d = std::env::temp_dir().join(format!("ffhost_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let c = d.join("x.c");
        std::fs::write(
            &c,
            "extern int host_provided_global(void);\nint lib_call(void){ return host_provided_global(); }\n",
        )
        .unwrap();
        let obj = d.join("x.o");
        let ok = std::process::Command::new("cc")
            .args(["-c", c.to_str().unwrap(), "-o", obj.to_str().unwrap()])
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if !ok {
            let _ = std::fs::remove_dir_all(&d);
            return; // 没有编译器：跳过（不把环境缺失伪装成通过）
        }
        let lib = d.join("libx.a");
        let ok = std::process::Command::new("ar")
            .args(["rcs", lib.to_str().unwrap(), obj.to_str().unwrap()])
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if !ok {
            let _ = std::fs::remove_dir_all(&d);
            return;
        }
        let syms = host_backfill_symbols(&[lib.clone()]);
        assert!(
            syms.iter().any(|s| s == "host_provided_global"),
            "未定义符号必须被抽出: {syms:?}"
        );
        assert!(
            !syms.iter().any(|s| s == "lib_call"),
            "库内已定义的符号不该出现在宿主回填清单: {syms:?}"
        );
        let _ = std::fs::remove_dir_all(&d);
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
