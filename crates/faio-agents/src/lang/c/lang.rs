//! C/C++ 语言实现（`faio campaign` 路径）。
//!
//! # 与 Rust 的结构对应
//!
//! | Rust | C/C++ |
//! |---|---|
//! | agent 写 `pub fn harness(u: &Unstructured)` | agent 写 `void harness(const uint8_t *data, size_t size)` |
//! | 工具生成 `fuzz_target!` 入口 | 工具生成 `LLVMFuzzerTestOneInput` 入口 |
//! | `fuzz/fuzz_targets/harness_<id>.rs` | `build/harness_<id>.c` |
//! | `fuzz/target/<triple>/release/harness_<id>` | `build/fuzz_<id>` |
//!
//! 三个形态的判定完全同构：只写 body = `Body`（工具包入口，可准入）；
//! 自己写了入口 = `LegacyFuzzTarget`（放行但无证据资格）；两个都没有 = `MissingEntry`。
//!
//! # 为什么 `is_canonical_body` 恒为 false
//!
//! Rust 侧原来的「规范 body」指用了工具提供的 `next_op` 3 字节记录解码器，各 harness
//! 共享同一套输入协议、可以共用语料。**2026-11-28 用户裁决删除该协议**：它是 Rust 专属
//! 形状，却被写进了共享的种子生成器；现在两边都按"原始字节 + 逐 harness 种子验收"来。
//!
//! 因此 `is_canonical_body` 恒 false 是**两语言的一致行为**，不是 C 的缺口。

use faio_core::{Dialect, HarnessShape, SourceShape};
use std::path::{Path, PathBuf};
use std::time::Duration;

/// C/C++ 的编辑/编译超时。与 Rust 侧同值——全量带 sanitizer 的 C 构建更慢，
/// 但那是**库**构建（`run_and_check_build_script`, 7200s）的事，
/// 单个 harness 的链接是秒级。
pub const COMPILE_TIMEOUT: Duration = Duration::from_secs(1200);
pub const FUZZ_TIMEOUT: Duration = Duration::from_secs(3900);

/// harness body 里必须定义的函数名。
pub const BODY_ENTRY: &str = "harness";

/// libFuzzer 的固定入口名。
pub const FUZZER_ENTRY: &str = "LLVMFuzzerTestOneInput";

/// 按 body 形态生成完整 TU 前缀。`stdint.h` 提供 `uint8_t`，`stddef.h` 提供 `size_t`。
const PROLOGUE: &str = "#include <stdint.h>\n#include <stddef.h>\n\n";

/// 去掉空白后判断 `stripped` 里是否有一个形如 `void <name>(` 的定义。
///
/// 不用正则：只允许 `void` 与名字之间有空白，避免 `void* harness(` 或 `harness(` 调用
/// 被误判成定义。
fn defines_void_fn(stripped: &str, name: &str) -> bool {
    let bytes = stripped.as_bytes();
    let mut from = 0;
    while let Some(pos) = stripped[from..].find("void") {
        let at = from + pos;
        // `void` 必须是独立词（前面不是标识符字符）
        let prev_ok = at == 0 || !is_ident_byte(bytes[at - 1]);
        let after = at + 4;
        if !prev_ok || after >= bytes.len() || is_ident_byte(bytes[after]) {
            from = after;
            continue;
        }
        // 跳过空白
        let mut i = after;
        while i < bytes.len() && (bytes[i] as char).is_whitespace() {
            i += 1;
        }
        // 指针返回类型 `void *name(` 不是我们要的
        if i < bytes.len() && bytes[i] == b'*' {
            from = after;
            continue;
        }
        if stripped[i..].starts_with(name) {
            let end = i + name.len();
            let word_ok = end >= bytes.len() || !is_ident_byte(bytes[end]);
            if word_ok {
                let mut j = end;
                while j < bytes.len() && (bytes[j] as char).is_whitespace() {
                    j += 1;
                }
                if j < bytes.len() && bytes[j] == b'(' {
                    return true;
                }
            }
        }
        from = after;
    }
    false
}

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

/// `stripped` 里是否有 `name(` 形式的调用/定义（不看返回类型）。
fn mentions_call(stripped: &str, name: &str) -> bool {
    let bytes = stripped.as_bytes();
    let mut from = 0;
    while let Some(pos) = stripped[from..].find(name) {
        let at = from + pos;
        let prev_ok = at == 0 || !is_ident_byte(bytes[at - 1]);
        let end = at + name.len();
        let word_ok = end >= bytes.len() || !is_ident_byte(bytes[end]);
        if prev_ok && word_ok {
            let mut j = end;
            while j < bytes.len() && (bytes[j] as char).is_whitespace() {
                j += 1;
            }
            if j < bytes.len() && bytes[j] == b'(' {
                return true;
            }
        }
        from = end.min(bytes.len());
        if from >= bytes.len() {
            break;
        }
    }
    false
}

/// 判定一段 C/C++ 源码的形态。
///
/// 先看是否自己写了入口（`LegacyFuzzTarget` 优先——agent 自己接管入口时必须被识别出来，
/// 否则会当成 body 再包一层，得到两个入口的非法 TU）。
pub fn detect_shape(source: &str) -> SourceShape {
    let stripped = faio_core::lex::strip(Dialect::C, source);
    if mentions_call(&stripped, FUZZER_ENTRY) {
        return SourceShape::LegacyFuzzTarget;
    }
    if defines_void_fn(&stripped, BODY_ENTRY) {
        return SourceShape::Body;
    }
    SourceShape::MissingEntry
}

/// 把 body 包成完整 TU：标准头 + body + 生成的入口层。
///
/// body 里**没有** `data`/`size` 这两个名字以外的约定——它们由入口传进来，
/// agent 只能通过形参使用，这与 Rust 侧「body 里没有 `data`」等价。
pub fn wrap_body(body: &str) -> String {
    // **入口必须是 C 链接名**：`clang++` 编 C++ TU 时，`int LLVMFuzzerTestOneInput(...)`
    // 会被 mangle 成 `_Z15ff_harness_bodyPKhm` 之类，而 libFuzzer 与 `ffz_guard.c`
    // 都按 C 链接名 `LLVMFuzzerTestOneInput` / `ff_harness_body` 查找
    // → 链接期 `undefined reference to 'ff_harness_body'`。
    // 2026-11-29 cpp-httplib R1 实测：四路 harness 全卡在这一步。
    //
    // 用 `#ifdef __cplusplus` 让同一份 TU 在 C 与 C++ 下都合法：C 下 `extern "C"`
    // 不存在，等价于原来的纯 C 入口，C 目标行为零变化。
    format!(
        "{PROLOGUE}{body}\n\n\
         #ifdef __cplusplus\n\
         extern \"C\"\n\
         #endif\n\
         int {FUZZER_ENTRY}(const uint8_t *data, size_t size) {{\n    \
         {BODY_ENTRY}(data, size);\n    return 0;\n}}\n"
    )
}

/// 工具按 body 应写出的编译副本；形态不合格返回 `None`（gate 会拒）。
pub fn expected_compiled(source: &str) -> Option<String> {
    match detect_shape(source) {
        SourceShape::Body => Some(wrap_body(source)),
        _ => None,
    }
}

/// body 契约文本（注入 harness prompt）。
pub fn body_contract() -> &'static str {
    r#"harness 必须只写一个函数（工具会生成 libFuzzer 入口），签名固定：

void harness(const uint8_t *data, size_t size) {
    /* data/size 是任意字节：可能为空、可能不是合法文本、可能不是任何已知格式。
       需要什么就自己从这里解码；越界读取之前必须先校验长度。 */
}

不要写 main、不要写 LLVMFuzzerTestOneInput（入口由工具生成）。
不要在 harness 里做会掩盖崩溃的 catch_unwind / signal handler。
每次调用结束后要释放本次分配的堆内存——否则 LeakSanitizer 会把正常输入报成崩溃。

### 硬性契约（G 规则，机械可判；违反的 harness 会被判浅、不计入有效 K）

G1 **禁止预置成型样本**：决定解析路径的常量（method、路径、Content-Type、boundary、
    长度、chunk 大小、状态码）必须由 `data[i]` 派生；不许把一段完整报文写死。
    唯一允许的字面量是 ≤16 字节的协议关键字（如 `"GET"`、`"bytes="`）。
    **信封豁免**：允许 ≤64 字节的**报文头信封**字面量（如
    `"HTTP/1.1 200 OK\r\nContent-Length: "`），用来给 fuzz 字节当容器——但信封里
    不许出现 body、不许出现具体长度值，长度/分块/编码必须由 `data` 决定。
    **边界表视为派生**：值集合固定、但**选哪个值由 `data[i]` 决定**的边界表
    （如 `Content-Length: "8"/"18446744073709551616"/"-1"` 三选一）不算预置样本。
G2 **尺寸边界**：`size==0` 必须至少完成一次目标调用；不许 `if (size < N) return;`。
G3 **禁止对无状态函数重复调用凑增量**：`parse_*`/`encode_*`/`decode_*`/`is_valid_*`/
   `remove_*`/`extract_*` 这类纯函数，一个输入内最多调用 1 次。只有有状态对象
   （同一实例分多次喂字节）才允许在循环里重复。
G4 **状态只构造一次**：`for`/`while` 体内不许再次构造解析器/上下文对象；循环里必须
   推进读取位置（`off +=`/`substr`/`consume`），不许每步重喂同一段字节。
G5 **报文流水**（服务端/客户端方向必须）：用同一个流对象连续处理 ≥2 个报文，第二个
   报文从第一个的 body 之后开始。
G6 **无副作用**：不许 sleep/thread/fork/写文件；WebSocket 方向必须关掉心跳，服务端方向
   必须把 server 标成 running（否则 `read` 立刻返回）。
G7 **数据必须真进库**：`data/size` 必须是拼接进请求/响应/流对象的**实参**，不许只用来
   选分支或算长度。
G8 **一个输入一条真实路径**：模式差异由字节选，不许用固定 `kSteps = 12/20` 无条件枚举。
G9 **oracle**：至少写一条真不变量（长度守恒 / 往返等价 / 截断拒绝），用工具注入的
    `FAIO_ORACLE_*` 宏断言，不要自己打印再 grep。**oracle 必须能在违反时真的中止**
    （宏内部会 `abort`/`_Exit`）：写成 `if (ok) { (void)x; }` 这种"永假条件 + 空分支"
    等于没写，会被判契约不合格。
G10 **单入口**：只写 `void harness(const uint8_t*, size_t)`；不许写 `main` /
   `LLVMFuzzerTestOneInput` / 信号处理。
G11 **时间盒**：前 3 个 epoch 内必须写出**可编译骨架**并调用 `compile_and_check_harness`；
    编译通过后再逐块加深。连续 8 个 epoch 没有写文件会被强制收尾（空转止损），
    20 个 epoch 里一次编译都没调用的会话按"未开工"处理。
G12 **不许重写目标已有的解析逻辑**：状态行/头部解析、帧与分块解码、长度冲突判定，
   必须**调用库自己的实现**；在 harness 里另写一份（自写 chunk 解码、自写 CL/TE 判定）
   会把最危险的那几条路径整段跳过。
   允许且推荐：
   - 库把实现放在 `.cc`、头文件里没有声明时，用**前向声明**去调它，例如
     `namespace httplib::detail { bool read_headers(Stream&, Headers&); }` —— 这是
     httplib 实现分离的必需手段，不算违规；
   - `INIT` 可以是 harness 自己的 `Stream` 适配器（`struct ByteStream : httplib::Stream`）；
   - 可调用的替身举例：`detail::read_headers`、`detail::parse_status_line`、
     `detail::ChunkedDecoder::read_payload`、`detail::read_content<T>`。
   反例（会被判不合格）：在 harness 里自己实现一遍分块解码、或自己拼 CL/TE 冲突判定。
   注意：`detail::read_response_line`、`has_conflicting_content_length`、
   `has_faulty_transfer_encoding` 在 `httplib.h` 里**没有声明**（私有/仅 .cc 内定义），
   不要试图直接调它们。

本 TU 与目标库用**同一组宏**编译（工具自动对齐，保证二进制语义一致）：
若某个宏把函数变成 #error（例如目标禁用某些不安全函数），按编译器给出的提示
改用替代函数；**不要 #undef 那个宏**——那会让 harness 与库编出两份不同代码。"#
}

/// C/C++ 语言实现。
pub struct CxxLanguage;

impl HarnessShape for CxxLanguage {
    fn has_depth_probe(&self) -> bool {
        true
    }

    fn id(&self) -> &'static str {
        "c"
    }

    fn detect_shape(&self, source: &str) -> SourceShape {
        detect_shape(source)
    }

    fn wrap_body(&self, body: &str) -> String {
        crate::lang::c::lang::wrap_body(body)
    }

    fn is_canonical_body(&self, _source: &str) -> bool {
        // 见模块文档：C 侧还没有跨 harness 的记录协议，不参与共享池。
        false
    }

    fn expected_compiled(&self, source: &str) -> Option<String> {
        crate::lang::c::lang::expected_compiled(source)
    }

    fn compiled_matches(&self, expected: &str, actual: &str) -> bool {
        // 与 Rust 同口径：逐字节相等。C 侧没有 rustfmt 式的"等价改写"，
        // 任何差异都说明 agent 覆写了工具产物。
        expected == actual
    }

    fn compiled_path(&self, src_root: &Path, id: &str) -> PathBuf {
        // 扩展名必须和编译工具实际写出的那个一致（见 `tool::tu_ext_for`）。
        let ext = crate::lang::c::tool::tu_ext_for(src_root);
        src_root.join("build").join(format!("harness_{id}.{ext}"))
    }

    fn binary_path(&self, src_root: &Path, id: &str) -> PathBuf {
        src_root.join("build").join(format!("fuzz_{id}"))
    }

    fn campaign_cwd(&self, src_root: &Path) -> PathBuf {
        // C 树没有 `fuzz/`（那是 cargo-fuzz 的工作区）。用源码根：
        // 它一定存在，且已经在 `--src` 沙箱里。继承默认值会让每次 spawn 都 ENOENT。
        src_root.to_path_buf()
    }

    fn compile_timeout(&self) -> Duration {
        COMPILE_TIMEOUT
    }

    fn fuzz_timeout(&self) -> Duration {
        FUZZ_TIMEOUT
    }

    fn source_ext(&self) -> &'static str {
        "c"
    }

    fn dialect(&self) -> Dialect {
        Dialect::C
    }

    fn body_contract(&self) -> Option<&'static str> {
        Some(crate::lang::c::lang::body_contract())
    }

    fn inject_runtime_probe(&self, source: String) -> String {
        // C 的"崩溃前落盘"镜像调用（见 `inject_mirror_record`）：必须注入到生成出来的 TU，
        // 否则栈溢出时进程来不及写任何东西（2026-11-18 实测 239 次零 artifact）。
        crate::lang::c::lang::inject_mirror_record(source)
    }
}


/// 在 `LLVMFuzzerTestOneInput` 函数体第一行插入共享内存镜像调用。
///
/// 为什么必须注入到**生成出来的 TU**：镜像要在进入目标之前落盘，
/// 否则栈溢出时进程来不及写任何东西（2026-11-18 实测 239 次零 artifact）。
/// 找不到入口就原样返回（可选机制不能让 harness 编不过）。
pub fn inject_mirror_record(src: String) -> String {
    const NEEDLES: [&str; 2] = [
        "int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)",
        "int LLVMFuzzerTestOneInput(const unsigned char *data, size_t size)",
    ];
    if src.contains("ffz_mirror_record") {
        return src; // 幂等
    }
    let (pos, head) = match NEEDLES.iter().find_map(|n| src.find(n).map(|p| (p, *n))) {
        Some(v) => v,
        None => return src,
    };
    let Some(rel) = src[pos + head.len()..].find('{') else {
        return src;
    };
    let brace = pos + head.len() + rel;
    let mut out = String::with_capacity(src.len() + 96);
    out.push_str(&src[..=brace]);
    // **先声明原型**（2026-11-23 实测）：LLM 写的 harness 里没有这个声明，
    // 注入调用后 clang 报 `implicit declaration of function 'ffz_mirror_record'`，
    // 每路 harness 都吃一条警告、还把模型的注意力带偏。
    // **原型必须是 C 链接名**（2026-11-29 实测）：C++ TU 里不带 `extern "C"` 声明的
    // 函数是 C++ 链接（mangled），而 `ffz_mirror.c` 提供的是 C 链接
    // → 链接期 `undefined reference to ffz_mirror_record(void const*, unsigned long)`
    // （demangle 后的形态）。历史失败里这一条占 8 次，agent 每次都要自己写
    // `__asm__("ffz_mirror_record")` 垫片绕过，白烧一个 epoch。
    out.push_str(
        "\n#ifdef __cplusplus\n  \
         void ffz_mirror_record(const void*, unsigned long) __asm__(\"ffz_mirror_record\");\n\
         #else\n  void ffz_mirror_record(const void*, unsigned long);\n#endif",
    );
    out.push_str("\n  ffz_mirror_record(data, size); /* 崩溃前落盘 */");
    out.push_str(&src[brace + 1..]);
    out
}

#[cfg(test)]
mod tests {
    /// 注入必须在函数体第一行，且幂等、找不到入口不 panic。
    #[test]
    fn inject_mirror_record_is_idempotent() {
        let src = "int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {\n  return 0;\n}\n";
        let once = inject_mirror_record(src.to_string());
        assert!(once.contains("ffz_mirror_record(data, size);"));
        let call = once.find("ffz_mirror_record").unwrap();
        let ret = once.find("return 0;").unwrap();
        assert!(call < ret, "镜像调用必须在函数体最前面");
        // 幂等：**调用**只出现一次（原型声明不算——它有参数表 `(const void*, ...)`）
        let twice = inject_mirror_record(once.clone());
        assert_eq!(twice.matches("ffz_mirror_record(data, size)").count(), 1);
        // 原型必须存在（否则 clang 报 implicit declaration）
        assert!(twice.contains("void ffz_mirror_record(const void*, unsigned long);"));
        // 没有入口时原样返回
        let none = "void f(void) {}".to_string();
        assert_eq!(inject_mirror_record(none.clone()), none);
    }

    use super::*;

    #[test]
    fn builder_prompt_pins_the_facts_schema() {
        let p = crate::prompt::builder_prompt_c("libarchive", "/src/libarchive");
        // 插桩开关：没有它，构建"成功"但覆盖率与 ASan 全静默失效。
        assert!(p.contains("-fsanitize=fuzzer-no-link,address"), "必须点明插桩 flag");
        // 覆盖率的源文件清单是从 build/*.o 的 basename 反推的。
        assert!(p.contains("build/<stem>.o"));
        // defines 是 Vec<(String, String)>：写成 ["HAVE_CONFIG_H"] 会反序列化失败。
        assert!(
            p.contains(r#"[["HAVE_CONFIG_H", ""]"#),
            "defines 必须写成二维数组（写成字符串数组会让 BuildFacts 反序列化失败）"
        );
        // 自验证工具名必须出现，否则 agent 不知道用哪个工具验收。
        assert!(p.contains("run_and_check_build_script"));
        // 脚本落点必须写死到源码树的 build/ 下。
        assert!(p.contains("/src/libarchive/build/build.sh"));
    }

    #[test]
    fn campaign_cwd_is_the_source_root() {
        // C 树里没有 `fuzz/`（那是 cargo-fuzz 的工作区）。用它当 cwd，spawn 直接
        // ENOENT，而报错点名的是 program —— tomlc99 r1 两个槽位就是这样全挂的。
        let l = CxxLanguage;
        assert_eq!(
            l.campaign_cwd(Path::new("/tmp/proj")),
            PathBuf::from("/tmp/proj")
        );
    }

    const GOOD_BODY: &str = "void harness(const uint8_t *data, size_t size) {\n    \
                             if (size > 0) { (void)data[0]; }\n}\n";

    #[test]
    fn body_without_entry_is_body() {
        assert_eq!(detect_shape(GOOD_BODY), SourceShape::Body);
    }

    #[test]
    fn body_with_whitespace_before_paren_is_still_body() {
        assert_eq!(
            detect_shape("void harness (const uint8_t *d, size_t n) { (void)d; (void)n; }"),
            SourceShape::Body
        );
    }

    #[test]
    fn writing_own_entry_is_legacy() {
        let src = format!("{GOOD_BODY}\nint {FUZZER_ENTRY}(const uint8_t *d, size_t n) \
                           {{ harness(d, n); return 0; }}\n");
        assert_eq!(detect_shape(&src), SourceShape::LegacyFuzzTarget);
    }

    #[test]
    fn entry_alone_is_legacy_not_body() {
        let src = format!("int {FUZZER_ENTRY}(const uint8_t *d, size_t n) {{ (void)d; \
                           (void)n; return 0; }}\n");
        assert_eq!(detect_shape(&src), SourceShape::LegacyFuzzTarget);
    }

    #[test]
    fn nothing_recognizable_is_missing() {
        assert_eq!(detect_shape("int main(void) { return 0; }"), SourceShape::MissingEntry);
        assert_eq!(detect_shape(""), SourceShape::MissingEntry);
    }

    #[test]
    fn commented_out_entry_does_not_count() {
        let src = format!("// int {FUZZER_ENTRY}(const uint8_t *d, size_t n)\n{GOOD_BODY}");
        assert_eq!(
            detect_shape(&src),
            SourceShape::Body,
            "注释里的入口不算，否则会把 body 误判成 legacy"
        );
    }

    #[test]
    fn char_literal_with_double_quote_does_not_break_detection() {
        // 这是 C 方言存在的理由：`'"'` 会毒化 Rust 的字符串判定，
        // 把后面整段吞掉，导致 body 识别失败。
        let src = "char q = '\"';\nvoid harness(const uint8_t *d, size_t n) { (void)q; \
                   (void)d; (void)n; }\n";
        assert_eq!(
            detect_shape(src),
            SourceShape::Body,
            "C 方言必须让字符字面量后的定义仍可见"
        );
        // 反过来确认：Rust 方言确实会吞掉（这就是为什么不能用它）
        let rust_view = faio_core::lex::strip(Dialect::Rust, src);
        assert!(!rust_view.contains("void harness"));
    }

    #[test]
    fn wrap_emits_includes_and_generated_entry() {
        let out = wrap_body(GOOD_BODY);
        assert!(out.contains("#include <stdint.h>"), "{out}");
        assert!(out.contains("#include <stddef.h>"), "{out}");
        assert!(
            out.contains(&format!("int {FUZZER_ENTRY}(const uint8_t *data, size_t size)")),
            "{out}"
        );
        assert!(out.contains("harness(data, size);"), "{out}");
        assert!(out.contains("return 0;"), "{out}");
    }

    #[test]
    fn wrapped_source_is_still_detectable_but_not_expected_again() {
        let wrapped = wrap_body(GOOD_BODY);
        // 包过之后就是 Legacy（自己带入口了）——防止重复包裹。
        assert_eq!(detect_shape(&wrapped), SourceShape::LegacyFuzzTarget);
        assert_eq!(expected_compiled(&wrapped), None);
    }

    #[test]
    fn expected_compiled_only_for_body() {
        assert!(expected_compiled(GOOD_BODY).is_some());
        assert!(expected_compiled("int main(void){return 0;}").is_none());
    }

    #[test]
    fn void_pointer_return_is_not_a_void_fn_definition() {
        assert_eq!(
            detect_shape("void *harness(size_t n) { (void)n; return 0; }"),
            SourceShape::MissingEntry,
            "void* 返回类型不是我们的 body 形态"
        );
    }

    #[test]
    fn call_without_definition_is_missing() {
        assert_eq!(
            detect_shape("void other(void) { harness(0, 0); }"),
            SourceShape::MissingEntry,
            "只有调用没有定义，不算 body"
        );
    }

    /// 入口必须是 **C 链接名**：C++ 下不加 `extern "C"` 会被 mangle，
    /// libFuzzer 与 ffz_guard.c 都按 C 链接名查找 → `undefined reference to ff_harness_body`。
    ///
    /// 回归 2026-11-29 cpp-httplib R1（四路 harness 全卡在链接）。
    #[test]
    fn wrapped_entry_has_c_linkage_in_cpp() {
        let tu = wrap_body("void harness(const uint8_t *data, size_t size) { (void)data; (void)size; }");
        let pos = tu.find("LLVMFuzzerTestOneInput").expect("必须生成入口");
        let head = &tu[..pos];
        assert!(
            head.contains("#ifdef __cplusplus"),
            "C++ 分支守卫缺失：
{tu}"
        );
        assert!(head.contains("extern \"C\""), "入口必须显式 C 链接：
{tu}");
        // C 分支下 `extern "C"` 不可见 → 纯 C 目标的 TU 形态不变
        let stripped: String = tu
            .lines()
            .filter(|l| {
                !l.contains("#ifdef __cplusplus")
                    && !l.contains("#endif")
                    && !l.contains("extern \"C\"")
            })
            .collect::<Vec<_>>()
            .join("\n");
        assert!(stripped.contains("int LLVMFuzzerTestOneInput"), "{stripped}");
    }

    #[test]
    fn shape_paths_and_timeouts() {
        let lang = CxxLanguage;
        let root = Path::new("/src");
        assert_eq!(
            lang.compiled_path(root, "0001"),
            PathBuf::from("/src/build/harness_0001.c")
        );
        assert_eq!(
            lang.binary_path(root, "0001"),
            PathBuf::from("/src/build/fuzz_0001")
        );
        assert_eq!(lang.source_ext(), "c");
        assert_eq!(lang.dialect(), Dialect::C);
        assert!(lang.body_contract().is_some());
        assert_eq!(lang.compile_timeout(), COMPILE_TIMEOUT);
        assert_eq!(lang.fuzz_timeout(), FUZZ_TIMEOUT);
    }

    #[test]
    fn compiled_matches_is_exact() {
        let lang = CxxLanguage;
        assert!(lang.compiled_matches("a", "a"));
        assert!(!lang.compiled_matches("a", "a "));
        assert!(!lang.compiled_matches("a", "b"));
    }

    #[test]
    fn canonical_body_is_false_so_corpus_is_not_shared() {
        // 显式锁死：C 侧不参与跨 harness 共享池。要改必须先设计记录协议。
        assert!(!CxxLanguage.is_canonical_body(GOOD_BODY));
    }

    #[test]
    fn contract_mentions_the_generated_entry_and_leaks() {
        let c = body_contract();
        assert!(c.contains(FUZZER_ENTRY), "契约必须告诉 agent 不要写入口");
        assert!(c.contains("LeakSanitizer"), "契约必须提醒释放内存");
    }
}
