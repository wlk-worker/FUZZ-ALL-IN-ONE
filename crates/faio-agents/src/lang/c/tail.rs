//! C/C++ 的 tail 分区协议：任意字节主体 + 结构化 tail（≥64B）。
//!
//! 为什么只有 C 需要：C 的 fuzz 入口吃原始字节，没有 `Unstructured` 这种结构化字段抽象，
//! 所以"哪一段给解析器、哪一段给长度/游标"必须由 harness 自己约定；这里把约定机械化成
//! 检查 + 提示词。Rust 侧没有这套（2026-11-28 起两边都用原始字节 + 逐 harness 种子验收）。


/// C 追加代码的输入分区常量：精英最多消费 12 步 × 每步 5 字节 = 60 字节，
/// 向上取整到 64。追加代码只能读 `data[64..]`，不得复用精英的 `pos`。
pub const C_TAIL_SPAN_MIN: usize = 64;

/// 去掉 C 注释和字符串/字符字面量，避免把说明文字里的 `pos` 当成代码。
fn c_code_only(src: &str) -> String {
    let b = src.as_bytes();
    let mut out = String::with_capacity(src.len());
    let mut i = 0usize;
    while i < b.len() {
        if i + 1 < b.len() && b[i] == b'/' && b[i + 1] == b'*' {
            i += 2;
            while i + 1 < b.len() && !(b[i] == b'*' && b[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(b.len());
            continue;
        }
        if i + 1 < b.len() && b[i] == b'/' && b[i + 1] == b'/' {
            while i < b.len() && b[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if b[i] == b'"' || b[i] == b'\'' {
            let quote = b[i];
            i += 1;
            while i < b.len() {
                if b[i] == b'\\' {
                    i = (i + 2).min(b.len());
                    continue;
                }
                if b[i] == quote {
                    i += 1;
                    break;
                }
                i += 1;
            }
            out.push(' ');
            continue;
        }
        out.push(b[i] as char);
        i += 1;
    }
    out
}

/// `#define NAME <plain integer>`；表达式/引用一律返回 None，防止 `size/2` 冒充常量。
fn c_define_usize(code: &str, name: &str) -> Option<usize> {
    for line in code.lines() {
        let mut it = line.split_whitespace();
        if it.next() != Some("#define") {
            continue;
        }
        if it.next() != Some(name) {
            continue;
        }
        let raw = it.next()?;
        let digits: String = raw.chars().take_while(|c| c.is_ascii_digit()).collect();
        if digits.is_empty() {
            return None;
        }
        return digits.parse().ok();
    }
    None
}

fn c_has_ident(src: &str, want: &str) -> bool {
    src.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .any(|t| t == want)
}

/// 在压平空白的 C 代码里找 `static void deepen_` 函数体，返回 (起, 止, 函数体)。
fn c_deepen_body(compact: &str) -> Option<(usize, usize, String)> {
    let start = compact.find("static void deepen_")?;
    let open = start + compact[start..].find('{')?;
    let mut depth = 0usize;
    for (off, ch) in compact[open..].char_indices() {
        match ch {
            '{' => depth += 1,
            '}' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    let end = open + off + 1;
                    return Some((start, end, compact[open..end].to_string()));
                }
            }
            _ => {}
        }
    }
    None
}

/// 读 C 源码里的 `ELITE_SPAN`（没有或不是纯整数就返回 None）。
pub fn c_tail_span(src: &str) -> Option<usize> {
    c_define_usize(&c_code_only(src), "ELITE_SPAN")
}

/// C 追加代码的输入分区契约（纯函数，gate 与单测共用）。
///
/// 返回 `Some(reason)` 表示不合格；`None` 表示追加代码只能读
/// `data[C_TAIL_SPAN_MIN..]`，且没有碰精英的 `pos`。
pub fn c_tail_partition_violation(src: &str) -> Option<&'static str> {
    let code = c_code_only(src);
    let compact = code.split_whitespace().collect::<Vec<_>>().join(" ");
    let Some(span) = c_tail_span(src) else {
        return Some("missing_elite_span");
    };
    if span < C_TAIL_SPAN_MIN {
        return Some("elite_span_too_small");
    }
    if compact.find("#define ELITE_SPAN").unwrap_or(usize::MAX)
        > compact.find("static void deepen_").unwrap_or(usize::MAX)
    {
        return Some("elite_span_after_helper");
    }
    let Some((_, end, body)) = c_deepen_body(&compact) else {
        return Some("missing_tail_helper");
    };
    let signature = compact[..]
        .split("static void deepen_")
        .nth(1)
        .and_then(|s| s.split('{').next())
        .unwrap_or("");
    if c_has_ident(signature, "pos") {
        return Some("tail_helper_takes_pos");
    }
    let args = signature
        .split('(')
        .nth(1)
        .and_then(|s| s.split(')').next())
        .unwrap_or("");
    if args.split(',').count() != 2 {
        return Some("tail_helper_bad_signature");
    }
    let body_norm: String = body.split_whitespace().collect();
    if body_norm.contains("d[") {
        return Some("tail_direct_index");
    }
    if !body_norm.contains("size_t") || !body_norm.contains("=ELITE_SPAN") {
        return Some("tail_cursor_not_span");
    }
    if c_has_ident(&body_norm, "pos") {
        return Some("tail_helper_uses_elite_pos");
    }
    let after = &compact[end..];
    let mut seen_call = false;
    let mut at = 0usize;
    while let Some(rel) = after[at..].find("deepen_") {
        let p = at + rel;
        let Some(open_rel) = after[p..].find('(') else {
            break;
        };
        let open = p + open_rel;
        let Some(close_rel) = after[open..].find(')') else {
            break;
        };
        let close = open + close_rel;
        let raw_args = &after[open + 1..close];
        if raw_args.contains("pos") {
            return Some("tail_call_passes_pos");
        }
        let normalized: String = raw_args.split_whitespace().collect();
        if normalized != "data,size" && normalized != "d,n" {
            return Some("tail_call_bad_args");
        }
        seen_call = true;
        at = close + 1;
    }
    if !seen_call {
        return Some("tail_call_missing");
    }
    None
}

/// 写进任务模板的 C 分区措辞（与 gate 共用同一常量）。
pub fn c_tail_partition_prompt() -> String {
    format!(
        "\n\n## 输入分区（C 追加代码的硬约束）\n\
         精英的 12 步只消费 `data[0..]`；追加代码必须消费**另一段** `data[ELITE_SPAN..]`，两段不许共用游标。\n\
         - 在新增 helper 的正上方写 `#define ELITE_SPAN {span}u`（{span} = 12 步 × 每步最多 5 字节 = 60 向上取整；只能改大，不能改小，也不要用输入字节或 `size` 推导）。\n\
         - helper 签名固定为 `static void deepen_N(const uint8_t *d, size_t n)`；函数内第一行写 `size_t tp = ELITE_SPAN;`。\n\
         - helper 内所有取字节都写 `take(d, n, &tp)`；**不许出现 `pos`**，不许直接写 `d[0..]`，不许读回精英段。\n\
         - 调用行固定写 `deepen_N(data, size);`；不许传 `&pos`。\n\
         - `n <= ELITE_SPAN` 时 `take` 返回 0，继续执行确定性调用；不要为了拿字节去读精英段。\n\
         代码形状：\n\
         ```c\n\
         #define ELITE_SPAN {span}u\n\
         static void deepen_N(const uint8_t *d, size_t n)\n\
         {{\n\
             size_t tp = ELITE_SPAN;\n\
             uint8_t b = take(d, n, &tp);\n\
             /* ... 确定性调用 + b 驱动的目标调用 ... */\n\
         }}\n\
         ```\n",
        span = C_TAIL_SPAN_MIN
    )
}

#[cfg(test)]
mod tests {
    use super::*;


    #[test]
    fn c_tail_partition_accepts_span_cursor_and_two_arg_call() {
        let ok = r#"
#define ELITE_SPAN 64u
static void deepen_2(const uint8_t *d, size_t n)
{
    size_t tp = ELITE_SPAN;
    uint8_t b = take(d, n, &tp);
    (void)b;
}
void harness(const uint8_t *data, size_t size)
{
    size_t pos = 0;
    take(data, size, &pos);
    deepen_2(data, size);
}
"#;
        assert_eq!(c_tail_partition_violation(ok), None);
    }

    #[test]
    fn c_tail_partition_rejects_shared_pos_and_small_span() {
        let shared_cursor = r#"
#define ELITE_SPAN 64u
static void deepen_2(const uint8_t *d, size_t n)
{
    size_t tp = ELITE_SPAN;
    take(d, n, &pos);
}
void harness(const uint8_t *data, size_t size)
{
    deepen_2(data, size);
}
"#;
        assert_eq!(
            c_tail_partition_violation(shared_cursor),
            Some("tail_helper_uses_elite_pos")
        );

        let small = shared_cursor.replace("ELITE_SPAN 64u", "ELITE_SPAN 32u");
        assert_eq!(
            c_tail_partition_violation(&small),
            Some("elite_span_too_small")
        );

        let call_pos = shared_cursor
            .replace("take(d, n, &pos);", "(void)tp;")
            .replace("deepen_2(data, size);", "deepen_2(data, size, &pos);");
        assert_eq!(
            c_tail_partition_violation(&call_pos),
            Some("tail_call_passes_pos")
        );
    }

    #[test]
    fn c_tail_partition_rejects_zero_cursor_and_direct_index() {
        let zero = r#"
#define ELITE_SPAN 64u
static void deepen_2(const uint8_t *d, size_t n)
{
    size_t tp = 0;
    uint8_t b = take(d, n, &tp);
    (void)b;
}
void harness(const uint8_t *data, size_t size)
{
    deepen_2(data, size);
}
"#;
        assert_eq!(
            c_tail_partition_violation(zero),
            Some("tail_cursor_not_span")
        );

        let direct = zero
            .replace("size_t tp = 0;", "size_t tp = ELITE_SPAN;")
            .replace("uint8_t b = take(d, n, &tp);", "uint8_t b = d[0];");
        assert_eq!(
            c_tail_partition_violation(&direct),
            Some("tail_direct_index")
        );
    }

    #[test]
    fn c_tail_partition_requires_define_before_helper() {
        let late = r#"
static void deepen_2(const uint8_t *d, size_t n)
{
    size_t tp = ELITE_SPAN;
    (void)take(d, n, &tp);
}
#define ELITE_SPAN 64u
void harness(const uint8_t *data, size_t size)
{
    deepen_2(data, size);
}
"#;
        // 宏在使用点之后才定义：C 编译会失败，这里也提前拦下。
        assert_eq!(
            c_tail_partition_violation(late),
            Some("elite_span_after_helper")
        );
    }

    #[test]
    fn c_tail_partition_prompt_matches_gate_contract() {
        let p = c_tail_partition_prompt();
        assert!(p.contains("ELITE_SPAN 64u"), "{p}");
        assert!(p.contains("size_t tp = ELITE_SPAN;"), "{p}");
        assert!(p.contains("deepen_N(data, size);"), "{p}");
        assert!(p.contains("不许出现 `pos`"), "{p}");
    }
}
