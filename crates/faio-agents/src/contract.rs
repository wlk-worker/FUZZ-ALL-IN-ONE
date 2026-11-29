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
    /// 模型显式写了 `INIT: 1:none`（"本族没有专门 init"）。
    /// 2026-11-26 复核：探索槽/无 init 的库不该被判 missing；但要和"忘了写"区分开。
    pub init_empty: bool,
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

/// **强建状态族**：用于"INIT 完整性"扫描（`_reset/_start/_enable` 不算——它们常是驱动函数）。
const STRONG_INIT_FAMILIES: &[&str] = &[
    "_new",
    "_create",
    "_init",
    "_open",
    "_alloc",
    "_obtain",
    "_set_callbacks",
    "_register",
    "_set_utf8",
];

/// 释放族。
const FREE_FAMILIES: &[&str] = &["_free", "_destroy", "_close", "_release"];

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
                .filter(|f| **f != "_release_DEFAULT") // 旧拼写兼容：已无匹配项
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
/// 规则（可机械判定，无主观项），2026-11-26 复核后：
/// 1. **必须从文件第 1 个字符开始**；`/*` 或 `//` 都接受，但嵌在别的注释里判
///    `contract_nested`（r3 实测：2/4 路把块写在 ` * CONTRACT v1` 下，旧实现判 missing，
///    模型无从知道"位置"也是判据）；
/// 2. `INIT`/`DRIVE`/`TEARDOWN` 的括号里只能是**本文件行号**：
///    纯数字，或 `path/x.c:123` 取最后一个 `:` 后的数字（模型常用库坐标，容忍但归一）；
///    `INIT: 1:none` = 显式声明"本族没有 init"，记 `init_empty`，不算 missing；
/// 3. 行号必须**在本文件内、在 CONTRACT 块之外**（旧实现没排除块自身那几行，
///    于是 `INIT: 1:fn(2)` 可以用块内文字自证）；
/// 4. `INIT` 行号严格递增且全部小于 `DRIVE` 行号；`TEARDOWN` 可选，给了就必须可解析；
/// 5. INIT/DRIVE 不得落在"带 size/len 早退守卫"的 if 块之后。
/// 2026-11-26 复核 B：`none` 是否合法不再看"头文件里有没有 init 族"（vim 的 70 条链
/// 含 GTK/Python 噪声，会把 toml/xdiff 这类干净族判罚），而是看**本 harness 源码里
/// 有没有 init 族调用**——有就必须点名，没有才允许 `INIT: 1:none`。
pub fn validate_contract_block(source: &str) -> Result<ContractCheck, String> {
    validate_contract_impl(source)
}

fn validate_contract_impl(source: &str) -> Result<ContractCheck, String> {
    let lines: Vec<&str> = source.lines().collect();
    let total = lines.len() as u32;
    let first = lines.first().copied().unwrap_or("").trim_start();
    // 2026-11-26 复核 A3：`// CONTRACT` 与"块以 `*/` 结束"自相矛盾（必然 unterminated），
    // 所以只接受 `/* … */`，并用明确的报错把模型引回正确形式。
    if first.starts_with("// CONTRACT") {
        return Err("contract_unterminated: 第 1 行是 `// CONTRACT`，但块必须以 `*/` 结尾；请改用 `/* CONTRACT v1 … */`".to_string());
    }
    let header_ok = first.starts_with("/* CONTRACT");
    if !header_ok {
        if source.contains("CONTRACT v1") {
            return Err("contract_nested: CONTRACT 块被嵌在别的注释/行里；**必须从文件第 1 个字符开始**（`/* CONTRACT v1` 或 `// CONTRACT v1`）".to_string());
        }
        return Err("contract_missing: 没有 /* CONTRACT v1 */ 块（必须在文件第 1 行）".to_string());
    }

    // 块范围 = 第 1 行到第一个含 `*/` 的行。
    let mut block_end_line = 0u32;
    for (i, l) in lines.iter().enumerate() {
        if l.contains("*/") {
            block_end_line = (i + 1) as u32;
            break;
        }
    }
    if block_end_line == 0 {
        return Err("contract_unterminated: CONTRACT 块没有 `*/`".to_string());
    }
    let block_lines = &lines[..block_end_line as usize];

    let mut check = ContractCheck::default();
    for (i, raw) in block_lines.iter().enumerate() {
        let line_no = (i + 1) as u32;
        let mut line = raw.trim();
        if line_no == 1 {
            line = line
                .trim_start_matches("/*")
                .trim_start_matches("//")
                .trim();
        }
        line = line.trim_start_matches('*').trim();
        if let Some(rest) = line.strip_prefix("INIT:") {
            for item in rest.split_whitespace() {
                let Some((idx, tail)) = item.split_once(':') else {
                    continue;
                };
                let Ok(idx) = idx.parse::<u32>() else { continue };
                if tail.eq_ignore_ascii_case("none") || tail.starts_with("none(") {
                    check.init_empty = true;
                    continue;
                }
                let Some((name, arg)) = parse_call(tail) else {
                    return Err(format!(
                        "contract_line_unparsable: INIT {item} 应为 `序号:函数名(本文件行号)`"
                    ));
                };
                let Some(ln) = site_number(&arg) else {
                    return Err(format!(
                        "contract_line_unparsable: INIT {item} 的行号不是整数（括号里只能写本文件行号，例如 `{idx}:{name}(88)`）"
                    ));
                };
                check_site(&lines, total, block_end_line, ln, &name, "INIT")?;
                check.init.push((idx, name, ln));
            }
        } else if let Some(rest) = line.strip_prefix("DRIVE:") {
            let Some((name, arg)) = parse_call(rest.trim()) else {
                return Err(format!(
                    "contract_line_unparsable: DRIVE `{}` 应为 `函数名(本文件行号)`",
                    rest.trim()
                ));
            };
            let Some(ln) = site_number(&arg) else {
                return Err(format!(
                    "contract_line_unparsable: DRIVE {name}({arg}) 的行号不是整数（只写本文件行号）"
                ));
            };
            check_site(&lines, total, block_end_line, ln, &name, "DRIVE")?;
            check.drive = Some((name, ln));
        } else if let Some(rest) = line.strip_prefix("TEARDOWN:") {
            // 可选；给了就必须能解析。`none` 表示显式没有释放函数。
            for tok in rest.split([',', ' ']) {
                let tok = tok.trim();
                if tok.is_empty() || tok.eq_ignore_ascii_case("none") {
                    continue;
                }
                // `N:none`（带序号的 none）同样合法：INIT 分支接受 `1:none`，
                // 两处规则必须一致。2026-11-29 实测：一路 harness 只因为写了
                // `TEARDOWN: 1:none` 就被判 `contract_line_unparsable`，
                // 整路白丢（该路其实编过、也进了 campaign）。
                if tok
                    .rsplit(':')
                    .next()
                    .map(|t| t.trim().eq_ignore_ascii_case("none"))
                    .unwrap_or(false)
                {
                    continue;
                }
                // `N:fn(line)` 与 `fn(line)` 等价（2026-11-29 实测）：只把 `N:none`
                // 特判掉是不够的 —— 唯一跑满 20 epoch 的那条 lane 写了
                // `TEARDOWN: 1:reset(93)`，`parse_call` 拿到 `1:reset(93)` 解析失败，
                // exit 被判 unparsable 拒掉，44.6 万 token（本轮 32%）白烧。
                let tok = tok
                    .split_once(':')
                    .map(|(head, rest)| {
                        if !head.is_empty() && head.bytes().all(|b| b.is_ascii_digit()) {
                            rest.trim()
                        } else {
                            tok
                        }
                    })
                    .unwrap_or(tok);
                let Some((name, arg)) = parse_call(tok) else {
                    return Err(format!(
                        "contract_line_unparsable: TEARDOWN {tok} 应为 `函数名(本文件行号)` 或 `none`"
                    ));
                };
                let Some(ln) = site_number(&arg) else {
                    return Err(format!(
                        "contract_line_unparsable: TEARDOWN {tok} 的行号不是整数"
                    ));
                };
                check_site(&lines, total, block_end_line, ln, &name, "TEARDOWN")?;
                check.teardown.push(ln);
            }
        } else if let Some(rest) = line.strip_prefix("FAKED_STATE:") {
            let v = rest.trim();
            if !v.is_empty() && !v.eq_ignore_ascii_case("none") {
                check.faked_state = Some(v.to_string());
            }
        }
    }
    if check.init.is_empty() && !check.init_empty {
        return Err("contract_missing: CONTRACT 块里没有 INIT 项；把第一个建状态的调用写进 INIT（如 parse/new/open），不要留空".to_string());
    }
    // **INIT 完整性**（2026-11-26 复核 A2）：源码里每个建状态调用都必须在 INIT 点名。
    // 2026-11-26 二轮复核：只扫 **DRIVE 之前** 的行——"先喂字节、后 reset/后取状态"是合法
    // 用法（r3 0002 实测：input_write 在第 48 行、obtain_state 在 65 行），把驱动后的
    // setup 也要求进 INIT 会与"INIT<DRIVE"死锁。跳过 extern 原型/顶层定义/注释。
    let drive_line = check.drive.as_ref().map(|(_, ln)| *ln).unwrap_or(u32::MAX);
    let mut init_calls: Vec<(u32, String)> = Vec::new();
    for (i, raw) in lines.iter().enumerate() {
        let ln = (i + 1) as u32;
        if ln <= block_end_line || ln >= drive_line {
            continue;
        }
        let code = strip_comments(raw);
        let t = code.trim();
        if t.is_empty() || t.starts_with('#') || t.starts_with("extern ") {
            continue;
        }
        if is_pure_prototype(t) {
            continue;
        }
        for (name, _) in ident_calls(t) {
            let low = name.to_ascii_lowercase();
            // 只认"强建状态"族；`_reset/_start/_enable` 可能是驱动函数（reviewer 实测
            // `vterm_keyboard_start_paste`），不要求进 INIT。
            if STRONG_INIT_FAMILIES.iter().any(|f| low.contains(f)) {
                init_calls.push((ln, name));
            }
        }
    }
    if check.init_empty && !init_calls.is_empty() {
        return Err(
            "contract_init_none_not_allowed: 本 harness 在 DRIVE 之前有建状态调用，不能写 `INIT: 1:none`；把它们列进 INIT"
                .to_string(),
        );
    }
    let named: std::collections::BTreeSet<(u32, String)> = check
        .init
        .iter()
        .map(|(_, n, ln)| (*ln, n.clone()))
        .collect();
    for (ln, name) in &init_calls {
        if !named.contains(&(*ln, name.clone())) {
            return Err(format!(
                "contract_init_incomplete: 第 {ln} 行调用了 `{name}`（建状态族）但 INIT 里没点名；把第一次喂 data/size 之前的建状态调用都列进 INIT"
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
            return Err(format!(
                "contract_order_violation: INIT 序号必须递增（{idx} 在 {last_idx} 之后）"
            ));
        }
        if *ln <= last_line {
            return Err(format!(
                "contract_order_violation: INIT 行号必须递增（{ln} <= {last_line}）"
            ));
        }
        if *ln >= drive_line {
            return Err(format!(
                "contract_order_violation: INIT 行号 {ln} 必须小于 DRIVE 行号 {drive_line}"
            ));
        }
        last_idx = *idx;
        last_line = *ln;
    }
    // 无条件性（窄判据，见 `guarded_by_early_return`）。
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
    Ok(check)
}

/// 去掉行内注释（`//…` 与 `/* … */`），避免把注释里的调用当成真调用。
fn strip_comments(line: &str) -> String {
    let mut out = String::new();
    let b = line.as_bytes();
    let mut i = 0;
    let mut in_block = false;
    while i < b.len() {
        if in_block {
            if i + 1 < b.len() && b[i] == b'*' && b[i + 1] == b'/' {
                in_block = false;
                i += 2;
                continue;
            }
            i += 1;
            continue;
        }
        if i + 1 < b.len() && b[i] == b'/' && b[i + 1] == b'/' {
            break;
        }
        if i + 1 < b.len() && b[i] == b'/' && b[i + 1] == b'*' {
            in_block = true;
            i += 2;
            continue;
        }
        out.push(b[i] as char);
        i += 1;
    }
    out
}

/// 纯原型/声明行（`extern void foo_init(struct X *);`）——不是调用，跳过。
///
/// 2026-11-26 三轮复核 blocker：旧判定"第一个 `(` 前有空白或 `*`"把
/// `Foo *p = foo_new();`、`return foo_new();`、`if (c) foo_new();` 也当成定义 →
/// 完整性检查与 `none` 检测被整体绕过。现在只跳过"以 `;` 结尾、无 `=`、无 `{`、
/// 且函数名前有类型"的纯原型。
fn is_pure_prototype(t: &str) -> bool {
    if !t.ends_with(';') || t.contains('=') || t.contains('{') {
        return false;
    }
    // `if (c) foo_new();` / `return foo_new();` 是调用，不是原型。
    let first = t.split(|c: char| c.is_whitespace() || c == '(').next().unwrap_or("");
    if matches!(first, "if" | "for" | "while" | "switch" | "return" | "else" | "do") {
        return false;
    }
    let Some(open) = t.find('(') else {
        return false;
    };
    let head = &t[..open];
    head.trim().contains(char::is_whitespace) || head.contains('*')
}

/// 一行里所有 `identifier(` 形式的调用（跳过关键字/宏噪音）。
fn ident_calls(line: &str) -> Vec<(String, usize)> {
    let b = line.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        if b[i].is_ascii_alphabetic() || b[i] == b'_' {
            let start = i;
            while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'_') {
                i += 1;
            }
            let name = &line[start..i];
            let mut j = i;
            while j < b.len() && (b[j] == b' ' || b[j] == b'\t') {
                j += 1;
            }
            if j < b.len() && b[j] == b'(' && !matches!(name, "if" | "for" | "while" | "switch" | "return" | "sizeof") {
                out.push((name.to_string(), start));
            }
            continue;
        }
        i += 1;
    }
    out
}

/// 取 `fn(...)` 的 `(函数名, 括号内参数原文)`；`->` 之后的返回类型忽略。
fn parse_call(text: &str) -> Option<(String, String)> {
    let open = text.find('(')?;
    let name = text[..open].trim();
    if name.is_empty() || !name.chars().next()?.is_ascii_alphabetic() {
        return None;
    }
    let after = &text[open + 1..];
    let close = after.find(')')?;
    Some((name.to_string(), after[..close].trim().to_string()))
}

/// 行号：纯数字，或 `path/x.c:123` 取最后一个 `:` 后的数字。
fn site_number(arg: &str) -> Option<u32> {
    let a = arg.trim();
    if a.is_empty() {
        return None;
    }
    if let Ok(n) = a.parse::<u32>() {
        return Some(n);
    }
    let (_, tail) = a.rsplit_once(':')?;
    tail.trim().parse::<u32>().ok()
}

/// 行号必须在本文件内、在块之外，且该行真的包含 `name(`。
fn check_site(
    lines: &[&str],
    total: u32,
    block_end_line: u32,
    ln: u32,
    name: &str,
    kind: &str,
) -> Result<(), String> {
    if ln == 0 || ln > total {
        return Err(format!("contract_line_mismatch: {kind} {name} 行号 {ln} 越界（共 {total} 行）"));
    }
    if ln <= block_end_line {
        return Err(format!(
            "contract_line_mismatch: {kind} {name}({ln}) 落在 CONTRACT 块内（块占 1..{block_end_line} 行）；括号里要写**代码里**调用它的那一行"
        ));
    }
    let raw = lines[(ln - 1) as usize];
    // **注释与字符串字面量都要剥**：`std::string s = "parse_url(";` 这行含 `parse_url(`
    // 但根本没调用它。
    let text = crate::gate::strip_comments_and_strings(raw);
    if !mentions_call(&text, name) {
        // 自动纠错：往后找一个**看起来是**调用/构造的行，直接把行号告诉模型。
        // 实测 R1/0001 的 `DRIVE: read_response_head(118)` 真实调用在 126 行，
        // 这种偏一行如果只报"第 118 行不对"，模型要靠猜。
        // 取**离原行号最近**的候选，并跳过疑似"定义行"（以 `{` 收尾、不以 `;` 收尾）。
        // 旧写法取文件里第一处匹配：R1/0001 会指到 110 行的 `bool read_response_head(...) {`
        // 定义行，模型照改 → 该函数属于 harness 自己 → 判 Harness → `drive_anchor_missing`
        // → 把一路从准入推进隔离。指错比不指更糟。
        let hint = lines
            .iter()
            .enumerate()
            .skip(block_end_line as usize)
            .filter(|(_, l)| {
                let stripped = crate::gate::strip_comments_and_strings(l);
                if !mentions_call(&stripped, name) {
                    return false;
                }
                // 定义行判据：参数表跨行（`(` 多于 `)`）或以 `,`/`(`/`{` 收尾。
                // 实测 R1/0001 第 110 行的定义是以 `,` 收尾的多行签名，只判 `{` 会漏掉它。
                let t = stripped.trim_end();
                let opens = t.matches('(').count();
                let closes = t.matches(')').count();
                if opens > closes {
                    return false;
                }
                !(t.ends_with('{') || t.ends_with(',') || t.ends_with('('))
            })
            .min_by_key(|(i, _)| {
                let line = *i as i64 + 1;
                // 并列时优先取原行号**之后**的行：调用通常写在声明/定义之后。
                (
                    (line - ln as i64).abs(),
                    if line < ln as i64 { 1i64 } else { 0i64 },
                )
            })
            .map(|(i, _)| format!("；第 {} 行看起来才是对的", i + 1))
            .unwrap_or_default();
        return Err(format!(
            "contract_line_mismatch: 第 {ln} 行没有调用 `{name}`（也匹配不到 C++ 构造式 `{name} 变量(...)`），实际是 `{}`{hint}",
            raw.trim()
        ));
    }
    Ok(())
}

/// 这一行是否"用到了 `name` 并带实参"。
///
/// 两种形态都算：
/// - **调用**：`parse_url(s)`、`std::string sl = x.substr(0, i)`（含 `name(`）；
/// - **C++ 声明式构造**：`httplib::detail::ChunkedDecoder dec(strm);`、
///   `SSEParser parser(cb)` —— 行里根本没有 `ChunkedDecoder(` 这个子串。
///
/// 旧实现只认 `name(`，于是**任何构造类 CONTRACT 永远 `contract_line_mismatch`**
/// （实测 R1 的 0002/0003 两路就是这样），DRIVE/INIT 锚点判定整轮失效。
fn mentions_call(text: &str, name: &str) -> bool {
    if name.is_empty() {
        return false;
    }
    let is_ident = |b: u8| b == b'_' || b.is_ascii_alphanumeric();
    let is_space = |b: u8| matches!(b, b' ' | b'\t' | b'\n' | b'\r');
    let bytes = text.as_bytes();
    let n = bytes.len();
    let mut from = 0usize;
    while let Some(pos) = text[from..].find(name) {
        let at = from + pos;
        from = at + name.len();
        // **标识符边界先判**：`preparse_url(` 里含 `parse_url(`，`my_read_payload(` 同理。
        // 旧实现有一条无边界快路径 `text.contains("{name}(")`，会把它们全部假接受，
        // 下游于是去找一个不存在的函数 → `drive_anchor_not_hit` **误杀合法 harness**。
        let before_ok = at == 0 || !is_ident(bytes[at - 1]);
        if !before_ok {
            continue;
        }
        let mut j = at + name.len();
        if j < n && is_ident(bytes[j]) {
            continue;
        }
        // ① 调用形态：`name(` / `name (x)`；`name<int>(` 先跳过模板实参
        let mut k = j;
        while k < n && is_space(bytes[k]) {
            k += 1;
        }
        if k < n && bytes[k] == b'<' {
            let mut depth = 0i32;
            while k < n {
                match bytes[k] {
                    b'<' => depth += 1,
                    b'>' => {
                        depth -= 1;
                        if depth == 0 {
                            k += 1;
                            break;
                        }
                    }
                    _ => {}
                }
                k += 1;
            }
            while k < n && is_space(bytes[k]) {
                k += 1;
            }
        }
        if k < n && bytes[k] == b'(' {
            return true;
        }
        // ② 声明式构造：`Type var(...)` / `Type *var(...)` / `Type &var(...)`
        let mut k = j;
        while k < n && (is_space(bytes[k]) || bytes[k] == b'*' || bytes[k] == b'&') {
            k += 1;
        }
        let start = k;
        while k < n && is_ident(bytes[k]) {
            k += 1;
        }
        if k > start {
            while k < n && is_space(bytes[k]) {
                k += 1;
            }
            if k < n && bytes[k] == b'(' {
                return true;
            }
        }
    }
    false
}

/// CONTRACT 校验失败时，仍从原文里把 `DRIVE` 的函数名抠出来。
///
/// 为什么需要（2026-11-29 实战）：R1/0001 的 `DRIVE: read_response_head(118)` 行号偏了一行
/// （真实调用在 126），校验失败 → 锚点判定整轮失效。但**锚点要的是"哪个函数"**，
/// 行号只是给人定位的。抠不出来（真没写 DRIVE）才返回 `None`。
pub fn salvage_drive(body: &str) -> Option<String> {
    for line in body.lines() {
        // CONTRACT 块通常在注释里（`// DRIVE: parse(67)` / `/* DRIVE: … */`），
        // 先把注释标记剥掉，否则一行也抠不出来。
        let t = line.trim();
        let t = t
            .trim_start_matches("//")
            .trim_start_matches("/*")
            .trim_start_matches('*')
            .trim();
        let Some(rest) = t.strip_prefix("DRIVE:") else {
            continue;
        };
        let rest = rest.trim();
        // `read_response_head(118)` / `svr.process_request(...)` / `parse`
        let head = rest.split('(').next().unwrap_or(rest).trim();
        let head = head.trim_end_matches(|c: char| c.is_ascii_digit()).trim();
        if head.is_empty() {
            continue;
        }
        if !head
            .bytes()
            .all(|b| b == b'_' || b == b':' || b == b'.' || b == b'>' || b == b'-' || b.is_ascii_alphanumeric())
        {
            continue;
        }
        return Some(head.to_string());
    }
    None
}

/// 递归收集源码树里的公开头文件文本（跳过 build/、target/、.git/）。
///
/// 只给 `extract_chain` 用：拿"声明原文 + 路径"，不解析 C 语义。
/// 也收 `.pro/.inc/.def` 这类"原型清单"文件（vim 的 init 原型不在 `.h` 里）。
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
                // **非目标子树必须排除**（2026-11-29 实测）：任务书里混进了
                // `benchmark/crow/crow_all.h`、`docs-util/`、`docker/` 等示例/压测代码，
                // 把任务书撑到 16,698 字符，而单轮 20 个 epoch 会把它重读 20 遍
                // —— 占输入 token 的 36.8%。排除后约 7,000 字符（−24% 总 token）。
                if matches!(
                    name,
                    "build"
                        | "target"
                        | ".git"
                        | "deps"
                        | "tests"
                        | "test"
                        | "benchmark"
                        | "benchmarks"
                        | "bench"
                        | "docs"
                        | "docs-util"
                        | "doc"
                        | "docker"
                        | "example"
                        | "examples"
                        | "third_party"
                        | "vendor"
                        | "subprojects"
                ) {
                    continue;
                }
                walk(&p, depth + 1, out);
                continue;
            }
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
            // **系统/ABI 符号不是"宿主必须回填的状态"**（2026-11-29 实测）：
            // 之前把 80 个 OpenSSL/压缩库符号列成"库依赖但没有定义"，等于告诉
            // 模型"你必须自己造这些"，方向完全反了 —— 它们是链接期由系统库提供的。
            // 这里只按**前缀族**过滤，不写具体库名之外的语义。
            const SYSTEM_ABI_PREFIXES: [&str; 18] = [
                "SSL_", "EVP_", "BIO_", "X509_", "OPENSSL_", "CRYPTO_", "mbedtls_", "psa_",
                "wolfSSL_", "inflate", "deflate", "zstd", "BZ2_", "lzma_", "pthread_", "dl",
                "getaddrinfo", "inet_",
            ];
            if SYSTEM_ABI_PREFIXES.iter().any(|p| u.starts_with(p)) {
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
///
/// 2026-11-26 复核后重写：
/// - 删掉"exit 里逐行自证"（r3 实测它被写成 800 token 的叙事，既贵又不可验）；
/// - 行号锚定"本 harness 文件"，并给 BAD/GOOD 对照（模型在 3 种库坐标上翻车过）；
/// - 把校验折进原本就要跑的 bash 自检（输出 `CONTRACT-OK`/`CONTRACT-BAD`）。
pub fn prompt_rules() -> &'static str {
    "## 库契约与崩溃合法性（硬约束，与上面各段并列；冲突时以本段为准）\n\
     1. **文件第 1 个字符**就是 `/* CONTRACT v1`（不接受前导注释、空行、` * CONTRACT` 这种嵌套）。\n\
     2. 括号里只能是**本 harness 文件内的行号**（正整数，从 1 数）：\n\
     - GOOD: `INIT: 1:foo_new(88)` —— 你这份文件第 88 行写着 `foo_new(`；\n\
     - BAD:  `INIT: 1:foo_new(foo.h:344)`（这是头文件声明行）；\n\
     - BAD:  `INIT: 1:foo_new(src/io.c:469)`（这是库源码定义行）；\n\
     - 行号里不许出现 `:` `/` `.c` `.h`；要注明来源就写在 `*/` 之后的行尾注释。\n\
     3. `INIT` 项数 = 你实际调用的**建状态**函数个数（3 个就写 1、2、3 三项），且**全部在第一次喂 data/size 之前完成**；\n\
     第一次喂字节之后才调的 `*_reset / *_enable / *_start` 属于驱动，不要写进 INIT（写行尾注释）。\n\
     **DRIVE 之前的每个建状态调用都必须点名**（校验器逐行对照，漏一个 = contract_init_incomplete）。\n\
     赋值形式（`vt = foo_new(...)`）同样要逐个点名。只有 DRIVE 之前确实没有任何建状态调用\n\
     （parse+free 型目标）才写 `INIT: 1:none`。`DRIVE` 只能 1 项 = 第一处把 data/size 交给库的调用。\n\
     `TEARDOWN` 可选（给了就必须可解析）。`FAKED_STATE: none`（手搓了库状态就写清楚是哪个，等于放弃本族漏洞发现权）。\n\
     4. **崩溃合法性三判据**（三条全满足才允许写进 exit 的疑似漏洞）：① INIT 链完整且崩溃在 DRIVE 之后；\n\
     ② 涉及的对象/全局由库自己的 init 建立（FAKED_STATE: none）；③ 补齐前置、重编、用同一条 crash 输入重放后\n\
     **仍然崩在同一 file:line**。缺任意一条 → 记 `PRECONDITION-ARTIFACT <file:line> 缺 <哪一步>；已修：<动作>；重放 exit=0`，\n\
     并且**禁止**把它当目标追（不要加调用/加输入/加 oracle/加循环步数）。\n\
     5. 上一轮 guidance 里的 `file:line` 若只被“harness 前置缺失”触达（smoke 回执是 precondition_suspect），\n\
     或该 harness 的 crashes/execs ≥ 0.1，则该行不是本路目标：写 `SKIP-TARGET <file:line> 原因:PRECOND`\n\
     后按全局任务换入口族，不许用崩溃换覆盖率。\n\
     6. 编译通过后、exit 前，用一条 bash 跑契约自检，输出末尾必须是 `CONTRACT-OK`（不是 `CONTRACT-BAD`）：\n\
     `python3 - harnesses/<你的文件名>.c < 上面给出的命令`（命令在任务「第 0 步」给全）。\n"
}

/// 任务开头要贴的"第 0 步"骨架（P0，2026-11-26 复核）。
///
/// 放任务**最前面**而不是第 6 段：r3 实测模型读到契约段时已经写完文件；
/// 且骨架里显式写了"本文件行号"，避免它沿用全篇的库坐标。
///
/// 用 raw string 返回：内嵌的自检脚本依赖 Python 缩进，普通 Rust 字符串的
/// `\n\` 续行会吞掉前导空格（实测脚本因此跑不起来）；`PY` 必须在行首（heredoc 终止符）。
pub fn prompt_head() -> &'static str {
    r#"## 第 0 步：把下面 6 行原样贴成文件的**第 1 个字符**（不是第 55 行、不是塞进别的注释）
```c
/* CONTRACT v1
 * INIT: 1:__FN1__(__LN1__) 2:__FN2__(__LN2__) 3:__FN3__(__LN3__)
 * DRIVE: __FN_DRIVE__(__LN_DRIVE__)
 * TEARDOWN: __FN_FREE__(__LN_FREE__)
 * FAKED_STATE: none
 */
```
填法（机械）：
- `__LN_x__` = **本文件**里你调用 `__FN_x__` 的那一行的行号（整数，从 1 数）。
  不是头文件声明行，不是库源码行，不许出现 `:` `/` `.c` `.h`。
- `INIT` 项数 = 你实际调用的建状态函数个数（有几项写几项；上面骨架给了 3 项示例）；
  **赋值形式也算**：`vt = foo_new(...)` / `Foo *vt = foo_new(...)` / `st = bar_obtain_state(vt)`
  都是建状态调用，必须逐个点名，且**全部在第一次喂 data/size 之前**。
  驱动中途才调的 `*_reset / *_enable / *_start` 写行尾注释，不要进 INIT。
  只有 DRIVE 之前确实没有任何建状态调用（parse+free 型目标）才写 `INIT: 1:none`。
  若你第一处喂字节早于建状态调用，说明**顺序写错了**：把 setup 前移到第一处 feed 之前，不要因此写 `none`。
- `DRIVE` 只能 1 项 = 本 harness 里**第一处**把 `data/size` 交给库的调用（不是 helper 里更早的那次），
  且必须晚于所有 INIT 项。
- 块就是上面这 6 行（第 1–6 行），代码从第 7 行开始；多写一行也行，行号以真实为准。
- 行号不用手数：写完在 bash 里跑下面这条，它打印真实行号并直接判 CONTRACT-OK/BAD：
（行号不用手数：`compile_and_check_harness` 会把真实行号与 CONTRACT 判定一起回包；
   工具是唯一权威，不要自己写脚本复算。这条以前内联过一段 2.7KB 的 python 校验器，
   每轮被重读 20 遍——2026-11-29 移除。）
"#
}

#[cfg(test)]
    /// 回归（2026-11-29 实战）：CONTRACT 行号写错（R1/0001 的 118 vs 真实 126）不该让
    /// 锚点判定整轮失效——锚点要的是"哪个函数"，行号只是定位。
    #[test]
    fn salvage_drive_reads_name_even_when_validation_fails() {
        let body = "// CONTRACT\n// DRIVE: read_response_head(118)\nvoid harness(...) {}\n";
        assert_eq!(
            salvage_drive(body),
            Some("read_response_head".to_string()),
            "DRIVE 名必须能从注释块里抠出来"
        );
        assert_eq!(
            salvage_drive("  /* DRIVE: svr.process_request(strm, req) */"),
            Some("svr.process_request".to_string())
        );
        // 没有 DRIVE 就返回 None（不瞎猜）
        assert_eq!(salvage_drive("// INIT: 1:SSEParser(37)"), None);
        assert_eq!(salvage_drive("DRIVE:   "), None);
    }

    /// 回归（2026-11-29 实战）：C++ 的声明式构造 `类型 变量(实参)` 里没有
    /// `类型(` 这个子串，旧 `check_site` 只认 `name(` → 所有构造类 CONTRACT 永远
    /// `contract_line_mismatch`，DRIVE/INIT 锚点判定整轮失效（R1 的 0002/0003 就是）。
    #[test]
    fn mentions_call_accepts_declarative_construction() {
        // 调用形态
        assert!(mentions_call("  parse_url(sv, 0, sv.size(), url);", "parse_url"));
        assert!(mentions_call("  thr->read_payload(strm, buff, n);", "read_payload"));
        // C++ 声明式构造（旧实现必失败）
        assert!(mentions_call(
            "  httplib::detail::ChunkedDecoder dec(strm);",
            "ChunkedDecoder"
        ));
        assert!(mentions_call(
            "  httplib::detail::SSEParser parser(on_msg);",
            "SSEParser"
        ));
        assert!(mentions_call("  ChunkedDecoder *dec = new ChunkedDecoder(strm);", "ChunkedDecoder"));
        // 只在注释/字符串里出现 → 不认（注释已被 strip_comments 去掉，这里模拟空行）
        assert!(!mentions_call("  int x = 1;", "write_data"));
        // 注释与字符串字面量由调用方先剥；这里验证剥完之后的文本
        let stripped = crate::gate::strip_comments_and_strings("  // write_data() is the writer");
        assert!(!mentions_call(&stripped, "write_data"));
        let in_str = crate::gate::strip_comments_and_strings("  std::string s = \"parse_url(\";");
        assert!(!mentions_call(&in_str, "parse_url"));
        // 标识符边界：前缀含同名子串不能假接受（旧的无边界快路径会误判成 true）
        assert!(!mentions_call("  preparse_url(sv);", "parse_url"));
        assert!(!mentions_call("  preparse_url2(s);", "parse_url"));
        assert!(!mentions_call("  my_read_payload(x);", "read_payload"));
        assert!(!mentions_call("  my_write_data(p, n);", "write_data"));
        // 空格与模板实参形态不能假拒绝
        assert!(mentions_call("  parse_url (sv);", "parse_url"));
        assert!(mentions_call(
            "  httplib::detail::from_chars<int>(p, e, x);",
            "from_chars"
        ));
    }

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
            "/* CONTRACT v1",
            " * INIT: 1:foo_new(7)",
            " * DRIVE: foo_write(6)",
            " * TEARDOWN: none",
            " */",
            "foo_write();",
            "foo_new();",
        ]
        .join("\n");
        let e = validate_contract_block(&src).unwrap_err();
        assert!(e.contains("contract_order_violation"), "{e}");
    }

    #[test]
    fn teardown_missing_is_ok_but_bad_teardown_is_reported() {
        // 2026-11-26 复核：TEARDOWN 改为可选（不是所有 C 库都有显式释放）。
        let ok = [
            "/* CONTRACT v1",
            " * INIT: 1:foo_new(5)",
            " * DRIVE: foo_write(6)",
            " */",
            "foo_new();",
            "foo_write();",
        ]
        .join("\n");
        assert!(validate_contract_block(&ok).is_ok(), "没有 TEARDOWN 应可过");

        // 但给了就必须可解析、且行号真实。
        let bad = [
            "/* CONTRACT v1",
            " * INIT: 1:foo_new(5)",
            " * DRIVE: foo_write(6)",
            " * TEARDOWN: foo_free(999)",
            " */",
            "foo_new();",
            "foo_write();",
        ]
        .join("\n");
        let e = validate_contract_block(&bad).unwrap_err();
        assert!(e.contains("contract_line_mismatch"), "{e}");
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
            " * TEARDOWN: none",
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

/// 2026-11-26 复核：块内行号不能自证（旧实现 `lines[ln-1].contains(fn(` 会命中块自身）。
    #[test]
    fn block_self_reference_is_rejected() {
        let src = [
            "/* CONTRACT v1",
            " * INIT: 1:foo_new(2)",
            " * DRIVE: foo_write(8)",
            " */",
            "int x;",
            "void h(void){",
            "  foo_new();",
            "  foo_write();",
            "}",
        ]
        .join("\n");
        let e = validate_contract_block(&src).unwrap_err();
        assert!(e.contains("contract_line_mismatch"), "{e}");
        assert!(e.contains("CONTRACT 块内"), "{e}");
    }

    /// 容错：模型写库坐标 `fn(path:line)` 时取最后一个 `:` 后的数字（r3 0003 的实际写法）。
    #[test]
    fn library_coordinate_is_tolerated_and_normalized() {
        let src = [
            "/* CONTRACT v1",
            " * INIT: 1:foo_new(src/io.c:7)",
            " * DRIVE: foo_write(8)",
            " */",
            "int x;",
            "void h(void){",
            "  foo_new();",
            "  foo_write();",
            "}",
        ]
        .join("\n");
        let c = validate_contract_block(&src).expect("应容错并取行号");
        assert_eq!(c.init[0].2, 7);
    }

    /// 显式 `INIT: 1:none`（探索槽/无 init 的库）不算 missing。
    #[test]
    fn explicit_none_init_is_accepted() {
        let src = [
            "/* CONTRACT v1",
            " * INIT: 1:none",
            " * DRIVE: foo_write(7)",
            " */",
            "int x;",
            "void h(void){",
            "  foo_write();",
            "}",
        ]
        .join("\n");
        let c = validate_contract_block(&src).expect("none 应被接受");
        assert!(c.init_empty);
        assert!(c.init.is_empty());
    }

    /// 嵌套在别的注释里必须报 contract_nested，而不是含糊的 missing。
    #[test]
    fn nested_block_reports_nested() {
        let src = [
            "/* notes",
            " * CONTRACT v1",
            " * INIT: 1:foo_new(6)",
            " * DRIVE: foo_write(7)",
            " */",
            "foo_new();",
            "foo_write();",
        ]
        .join("\n");
        let e = validate_contract_block(&src).unwrap_err();
        assert!(e.contains("contract_nested"), "{e}");
    }

/// 2026-11-26 复核 B：`INIT: 1:none` 不能当免死金牌——头文件里存在 init 族时必须点名。
    #[test]
    fn none_init_is_rejected_when_harness_has_init_calls() {
        // DRIVE 之前有强建状态调用 → 不能写 none。
        let src = [
            "/* CONTRACT v1",
            " * INIT: 1:none",
            " * DRIVE: foo_write(8)",
            " */",
            "int x;",
            "void h(void){",
            "  foo_new();",
            "  foo_write();",
            "}",
        ]
        .join("\n");
        let e = validate_contract_block(&src).unwrap_err();
        assert!(e.contains("contract_init_none_not_allowed"), "{e}");

        // 没有任何建状态调用（纯 parse/free 型目标）→ none 合法，不会死锁。
        let plain = [
            "/* CONTRACT v1",
            " * INIT: 1:none",
            " * DRIVE: foo_write(7)",
            " */",
            "int x;",
            "void h(void){",
            "  foo_write();",
            "}",
        ]
        .join("\n");
        assert!(validate_contract_block(&plain).is_ok());
    }

/// 2026-11-26 复核 A2：源码里每个 init 族调用都必须点名，否则链不完整。
    #[test]
    fn init_completeness_requires_every_init_call() {
        // 同一函数在 DRIVE 前被调用两次、只点名一次：按 (行,函数) 对判红。
        let src = [
            "/* CONTRACT v1",
            " * INIT: 1:foo_new(7)",
            " * DRIVE: foo_write(10)",
            " */",
            "int x;",
            "void h(void){",
            "  foo_new();",
            "  foo_new();",
            "  int y = 0;",
            "  foo_write();",
            "}",
        ]
        .join("\n");
        let e = validate_contract_block(&src).unwrap_err();
        assert!(e.contains("contract_init_incomplete"), "{e}");
        assert!(e.contains("第 8 行"), "{e}");
    }

    /// 2026-11-26 复核 A3：`// CONTRACT` 与"块以 */ 结束"矛盾，必须给出明确错误。
    #[test]
    fn double_slash_header_is_rejected_with_clear_error() {
        let e = validate_contract_block("// CONTRACT v1\n// INIT: 1:foo_new(2)\n").unwrap_err();
        assert!(e.contains("contract_unterminated"), "{e}");
        assert!(e.contains("/* CONTRACT"), "{e}");
    }

/// 2026-11-26 二轮复核：驱动之后才做的 setup（如 reset/obtain_state）是合法用法，
    /// 不能因"INIT 必须在 DRIVE 之前"与"每个 init 调用都要点名"两条叠加而死锁。
    #[test]
    fn setup_after_drive_is_not_part_of_init_chain() {
        let src = [
            "/* CONTRACT v1",
            " * INIT: 1:foo_new(7)",
            " * DRIVE: foo_write(8)",
            " */",
            "int x;",
            "void h(void){",
            "  foo_new();",
            "  foo_write();",
            "  foo_reset();",
            "}",
        ]
        .join("\n");
        assert!(validate_contract_block(&src).is_ok(), "驱动后的 reset 不该被判 uncond/order");
    }

    /// 2026-11-26 二轮复核 C：行尾注释里的 init 调用不能被当成真调用。
    #[test]
    fn trailing_comment_calls_are_ignored() {
        let src = [
            "/* CONTRACT v1",
            " * INIT: 1:foo_open(7)",
            " * DRIVE: foo_write(8)",
            " */",
            "int x;",
            "void h(void){",
            "  foo_open(&x); /* foo_init() 不要重复调 */",
            "  foo_write();",
            "}",
        ]
        .join("\n");
        assert!(validate_contract_block(&src).is_ok(), "注释里的 foo_init 不该要求点名");
    }

    /// extern 原型行不算调用（r3 0002 的 `extern void vterm_state_reset(...)`）。
    #[test]
    fn extern_prototypes_are_not_calls() {
        let src = [
            "/* CONTRACT v1",
            " * INIT: 1:foo_new(8)",
            " * DRIVE: foo_write(9)",
            " */",
            "int x;",
            "extern void foo_init(struct X *);",
            "void h(void){",
            "  foo_new();",
            "  foo_write();",
            "}",
        ]
        .join("\n");
        let r = validate_contract_block(&src);
        assert!(r.is_ok(), "extern 原型不该要求点名: {:?}", r.err());
    }

/// 2026-11-26 四轮复核：赋值形式（`Foo *p = foo_new();`）也算建状态调用，
    /// 旧 `is_top_level_definition` 把它当定义跳过 → 完整性/ none 检测被绕过。
    #[test]
    fn assignment_form_counts_as_state_building() {
        // 写了 none、但源码里其实是赋值形式的建状态调用 → 必须拒
        let src = [
            "/* CONTRACT v1",
            " * INIT: 1:none",
            " * DRIVE: foo_write(8)",
            " */",
            "int x;",
            "void h(void){",
            "  Foo *p = foo_new();",
            "  foo_write();",
            "}",
        ]
        .join("\n");
        let e = validate_contract_block(&src).unwrap_err();
        assert!(e.contains("contract_init_none_not_allowed"), "{e}");

        // 点名了就能过
        let named = [
            "/* CONTRACT v1",
            " * INIT: 1:foo_new(7)",
            " * DRIVE: foo_write(8)",
            " */",
            "int x;",
            "void h(void){",
            "  Foo *p = foo_new();",
            "  foo_write();",
            "}",
        ]
        .join("\n");
        assert!(validate_contract_block(&named).is_ok());
    }

    /// 控制语句里的调用不能被当成"原型"跳过。
    #[test]
    fn call_inside_control_statement_is_counted() {
        let src = [
            "/* CONTRACT v1",
            " * INIT: 1:none",
            " * DRIVE: foo_write(8)",
            " */",
            "int x;",
            "void h(void){",
            "  if (x) foo_open(&x);",
            "  foo_write();",
            "}",
        ]
        .join("\n");
        let e = validate_contract_block(&src).unwrap_err();
        assert!(e.contains("contract_init_none_not_allowed"), "{e}");
    }

    /// 提示词与判据必须一致：赋值形式、DRIVE 第一处、none 回退、块 6 行。
    #[test]
    fn prompt_mentions_assignment_and_first_data_feed() {
        let head = prompt_head();
        assert!(head.contains("赋值形式"), "{head}");
        assert!(head.contains("第一处"), "{head}");
        assert!(head.contains("6 行"), "{head}");
        let rules = prompt_rules();
        assert!(rules.contains("赋值形式"), "{rules}");
        assert!(rules.contains("第一处"), "{rules}");
        assert!(rules.contains("INIT: 1:none"), "{rules}");
    }

/// 2026-11-29：内联自检脚本已从提示词移除（2.7KB × 20 轮重读）。
    ///
    /// 现在唯一权威是 `compile_and_check_harness` 的回包：它会把真实行号与
    /// CONTRACT 判定一起返回。这条测试锁住"不要又把脚本塞回提示词"。
    #[test]
    fn prompt_no_longer_embeds_a_contract_script() {
        let head = prompt_head();
        assert!(
            !head.contains("python3 - harnesses/harness_XXXX.c"),
            "提示词里不应再有内嵌校验脚本（每次 epoch 都会重读）"
        );
        assert!(
            head.contains("compile_and_check_harness"),
            "必须指向工具回包作为唯一权威：{head}"
        );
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
