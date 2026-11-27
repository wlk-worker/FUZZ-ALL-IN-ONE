//! 源码词法：剥注释与字符串字面量，按语言方言分派。
//!
//! 为什么在 faio-core：`strip_comments_and_strings` 被 gate / detect_shape /
//! is_canonical_body / oracle 扫描四处引用，是"这段文本里到底有没有某个调用"
//! 的唯一判据。它必须是一个**带方言参数的纯函数**，而不是某个 agent 模块的私有工具。
//!
//! 本 crate 零 I/O，所以这里只做字符串变换。

/// 源码词法方言。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Dialect {
    /// `//`、`/* */`、`"..."`。
    ///
    /// **刻意不处理 `'x'`**：与 `faio-agents::gate::strip_comments_and_strings`
    /// 的现行输出逐字节一致（Rust 里 `'` 多用于生命周期 `'a`，处理它会破坏现有判据）。
    /// 这条等价性由本模块的测试锁住，将来两边合并时不会悄悄改变判定。
    Rust,
    /// `//`、`/* */`、`"..."`，**并且**处理 `'x'` 字符字面量。
    ///
    /// C/C++ 必须有：`char q = '"';` 里的 `"` 在 Rust 方言下会被当成字符串开头，
    /// 把后面整段代码吞掉，导致 `detect_shape` 误判。
    C,
}

impl Dialect {
    /// 写进报告 / gate 协议标识的名字。
    pub fn name(self) -> &'static str {
        match self {
            Dialect::Rust => "rust",
            Dialect::C => "c",
        }
    }

    /// 该方言下是否要处理 `'x'` 字符字面量。
    pub fn has_char_literals(self) -> bool {
        matches!(self, Dialect::C)
    }
}

impl Default for Dialect {
    /// 默认 Rust：现有产品的默认语言，保证未显式声明的路径行为不变。
    fn default() -> Self {
        Dialect::Rust
    }
}

/// 去注释与字符串字面量，避免 `body.contains("Unstructured")` 被注释绕过。
///
/// 方言决定是否处理字符字面量（C 里 `'"'` 会毒化 Rust 的字符串判定）。
/// 返回值保留换行（保持行号不变），
/// 其余注释/字面量内容被丢弃。
pub fn strip(dialect: Dialect, text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    let mut in_str = false;
    let mut in_block = false;
    let mut in_char = false;
    let mut in_line_comment = false;

    while let Some(c) = chars.next() {
        if in_block {
            if c == '*' && chars.peek() == Some(&'/') {
                chars.next();
                in_block = false;
            }
            continue;
        }
        if in_line_comment {
            if c == '\n' {
                in_line_comment = false;
                out.push('\n');
            }
            continue;
        }
        if in_str {
            if c == '\\' {
                chars.next();
            } else if c == '"' {
                in_str = false;
            }
            continue;
        }
        if in_char {
            if c == '\\' {
                chars.next();
            } else if c == '\'' {
                in_char = false;
            }
            continue;
        }

        if c == '/' {
            match chars.peek() {
                Some('/') => {
                    chars.next();
                    in_line_comment = true;
                    continue;
                }
                Some('*') => {
                    chars.next();
                    in_block = true;
                    continue;
                }
                _ => {}
            }
        }
        if c == '"' {
            in_str = true;
            continue;
        }
        if c == '\'' && dialect.has_char_literals() {
            in_char = true;
            continue;
        }
        out.push(c);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 锁死：Rust 方言必须与 `faio-agents::gate::strip_comments_and_strings` 等价。
    ///
    /// 这份参照实现是从 gate 抄过来的**冻结副本**——它一旦变化就说明 Rust 侧判据变了，
    /// 那时需要显式同步，而不是被本模块悄悄改掉。
    fn rust_reference(text: &str) -> String {
        let mut out = String::with_capacity(text.len());
        let mut chars = text.chars().peekable();
        let mut in_str = false;
        let mut in_block = false;
        while let Some(c) = chars.next() {
            if in_block {
                if c == '*' && chars.peek() == Some(&'/') {
                    chars.next();
                    in_block = false;
                }
                continue;
            }
            if in_str {
                if c == '\\' {
                    chars.next();
                } else if c == '"' {
                    in_str = false;
                }
                continue;
            }
            if c == '/' {
                match chars.peek() {
                    Some('/') => {
                        for x in chars.by_ref() {
                            if x == '\n' {
                                out.push('\n');
                                break;
                            }
                        }
                        continue;
                    }
                    Some('*') => {
                        chars.next();
                        in_block = true;
                        continue;
                    }
                    _ => {}
                }
            }
            if c == '"' {
                in_str = true;
                continue;
            }
            out.push(c);
        }
        out
    }

    #[test]
    fn rust_dialect_is_byte_identical_to_the_frozen_reference() {
        let cases = [
            "",
            "fn a() {}",
            "// comment\nfn a() {}",
            "/* block */ fn a() {}",
            "let s = \"Unstructured\";",
            "let s = \"a\\\"b\";",
            "// next_op(\nfn x() {}",
            "let c = '/'; next_op(1);",
            "let life: &'a str = x;",
            "fn f() { g(\"//\"); }",
            "/* unterminated",
            "// no newline",
        ];
        for case in cases {
            assert_eq!(
                strip(Dialect::Rust, case),
                rust_reference(case),
                "Rust 方言与 gate 现行输出不一致: {case:?}"
            );
        }
    }

    #[test]
    fn c_dialect_survives_a_double_quote_inside_a_char_literal() {
        // 真正的失败模式：字符字面量里含 `"`。
        // Rust 方言把 `"` 当字符串开头 → 后面整段被吞 → 调用点消失。
        // C 方言认 `'...'` 字面量 → 代码保留。
        let src = "char q = '\"'; target_parse(ctx);";

        let c_out = strip(Dialect::C, src);
        assert!(
            c_out.contains("target_parse("),
            "C 方言必须保留字符字面量之后的代码: {c_out:?}"
        );

        let rs_out = strip(Dialect::Rust, src);
        assert!(
            !rs_out.contains("target_parse("),
            "Rust 方言（冻结行为）会把 `\"` 当字符串起点吞掉后续，这是已知现状: {rs_out:?}"
        );
    }

    #[test]
    fn slash_inside_a_char_literal_is_not_a_comment_in_either_dialect() {
        // 回归锁：`'/'` 后面跟的是 `'`，不是注释标记，两个方言都必须保留代码。
        let src = "char c = '/'; target_parse(ctx);";
        for d in [Dialect::Rust, Dialect::C] {
            let out = strip(d, src);
            assert!(
                out.contains("target_parse("),
                "{:?} 误把 '/\'' 当注释: {out:?}",
                d
            );
        }
    }

    #[test]
    fn c_dialect_strips_char_literal_contents() {
        let src = "if (c == '\"') { f(); }";
        let out = strip(Dialect::C, src);
        assert!(out.contains("f()"), "{out:?}");
        assert!(!out.contains('\''), "{out:?}");
    }

    #[test]
    fn c_dialect_handles_escaped_quote_inside_char() {
        let src = "char q = '\\''; g();";
        let out = strip(Dialect::C, src);
        assert!(out.contains("g()"), "{out:?}");
    }

    #[test]
    fn c_dialect_strips_block_and_line_comments() {
        let out = strip(Dialect::C, "/* a */ int x; // b\nint y;");
        assert!(out.contains("int x;"), "{out:?}");
        assert!(out.contains("int y;"), "{out:?}");
        assert!(!out.contains('a'), "{out:?}");
    }

    #[test]
    fn dialect_names_are_stable() {
        assert_eq!(Dialect::Rust.name(), "rust");
        assert_eq!(Dialect::C.name(), "c");
        assert_eq!(Dialect::default(), Dialect::Rust);
        assert!(!Dialect::Rust.has_char_literals());
        assert!(Dialect::C.has_char_literals());
    }
}
