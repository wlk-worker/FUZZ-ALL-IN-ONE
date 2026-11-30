//! Rust 专用工具：编译 harness、跑 campaign、观察状态、落 guidance。
//!
//! 这些工具是 FuzzAgent 里 `compile_and_check_harness` / `run_fuzz_target` /
//! `observe_current_states` / `generate_coverage_guidance_report` 的 Rust 版。
//!
//! 约定：
//! - agent 只能在 `harnesses/` 里写源码；把源码搬进 `fuzz/fuzz_targets/`、
//!   注册 `[[bin]]`、编译，全部由**工具**做。这样 agent 的写入面被白名单钉死。
//! - 编译/运行失败不是 panic：失败输出作为 `Err(ToolError)` 回灌，session 负责记账。
//! - 工具自己写 `fuzzers/fuzzer_<id>/run.json`，这是"本轮到底跑了什么"的唯一凭据。

use crate::tool::{str_arg, FileSandbox, ShellSpec, Tool, ToolError, ToolRegistry};
use async_trait::async_trait;
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::tool::CommandRunner;
use faio_core::lang::rust::target as rust_target;
use faio_core::layout;

/// 编译超时（FuzzAgent 1200s）。
pub const COMPILE_TIMEOUT: Duration = Duration::from_secs(1200);
/// 跑 fuzz 的超时基准（FuzzAgent 3900s）。
pub const FUZZ_TIMEOUT: Duration = Duration::from_secs(3900);
/// 编译失败时回灌的输出行数。
const COMPILE_DIAG_LINES: usize = 80;

fn safe_id(raw: &str) -> Result<String, ToolError> {
    let id = raw.trim();
    if id.is_empty() {
        return Err(ToolError::new("harness_id 不能为空"));
    }
    if !id
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    {
        return Err(ToolError::new(format!(
            "harness_id 只能含字母数字下划线和短横线，收到 `{id}`"
        )));
    }
    Ok(id.to_string())
}

fn tail_lines(text: &str, n: usize) -> String {
    let lines: Vec<&str> = text.lines().collect();
    let start = lines.len().saturating_sub(n);
    lines[start..].join("\n")
}

/// `harnesses/harness_<id>.rs` 是否存在。
pub fn harness_source_path(sb: &FileSandbox, id: &str) -> PathBuf {
    sb.out_root().join("harnesses").join(format!("harness_{id}.rs"))
}

/// fuzz 目标的二进制路径（唯一布局：`faio_core::rust_target`）。
///
/// 曾经这里、`lang::binary_path`、adapter、coverage_cmd 各写一份 triple 路径，
/// 于是"编出来的二进制"和"判新鲜度/覆盖率找的二进制"可以不是同一个文件。
fn target_binary(sb: &FileSandbox, id: &str) -> PathBuf {
    rust_target::binary(sb.src_root(), &format!("harness_{id}"))
}

// ---------------------------------------------------------------------------
// compile_and_check_harness
// ---------------------------------------------------------------------------

pub struct CompileHarnessTool {
    sb: FileSandbox,
    runner: Arc<dyn CommandRunner>,
}

impl CompileHarnessTool {
    pub fn new(sb: FileSandbox, runner: Arc<dyn CommandRunner>) -> Self {
        Self { sb, runner }
    }

    /// **Rust 深度探针 v0**（2026-11-30 评审 P3）。
    ///
    /// cargo-fuzz 的产物就是 libFuzzer 二进制，`-print_coverage=1` 是**运行时** flag，
    /// 所以先试零成本路径：跑一遍合成语料，解析 `COVERED_FUNC/UNCOVERED_FUNC`，
    /// 用与 C 完全相同的 `assess` 判定，写同 schema 的 `state/depth_fuzz_<id>.json`。
    ///
    /// 探针不可用（没有 COVERED_FUNC / 跑不起来）时写 `status=probe_failed`：
    /// gate 会按"有台账但不可采信"降证据资格，而不是静默放行。
    async fn probe_depth_rust(&self, id: &str, bin: &Path, sha: &str) {
        let state = self.sb.out_root().join("state");
        let _ = std::fs::create_dir_all(&state);
        let ledger = state.join(format!("depth_fuzz_{id}.json"));
        let corpus = std::env::temp_dir().join(format!(
            "ff_rust_depth_{}_{id}",
            std::process::id()
        ));
        let _ = std::fs::create_dir_all(&corpus);
        // 合成语料：空 corpus 不会执行 harness，覆盖会全 0。
        let samples: [Vec<u8>; 6] = [
            vec![0u8],
            vec![0xffu8],
            vec![0u8; 8],
            b"AAAA".to_vec(),
            (0..64u8).collect(),
            (0..128u8).map(|x| x.wrapping_mul(37)).collect(),
        ];
        for (i, b) in samples.iter().enumerate() {
            let _ = std::fs::write(corpus.join(format!("s{i}")), b);
        }
        // **必须关 ASLR**（与 C 探针同源）：ASan 影子内存与高熵 ASLR 冲突会让二进制
        // 随机启动即 SIGSEGV（实测 12.5%），那样探针会随机失败 → 证据资格随机降级
        // → 同一 artifact 一次确认一次降级，不可证伪（2026-11-30 评审 R5）。
        // 路径必须过 shell 单引号转义：`--src` 是用户可控路径（AppSec R-5）。
        use crate::lang::c::build_heal::sh_quote;
        let spec = ShellSpec {
            command: format!(
                "{}{} -print_coverage=1 -runs=0 {}",
                crate::gate::aslr_off_prefix(),
                sh_quote(&bin.display().to_string()),
                sh_quote(&corpus.display().to_string())
            ),
            cwd: std::env::temp_dir(),
            timeout: std::time::Duration::from_secs(60),
        };
        let out = self.runner.run(&spec).await;
        let _ = std::fs::remove_dir_all(&corpus);
        let text = match out {
            Ok(o) => format!("{}\n{}", o.stdout, o.stderr),
            Err(_) => {
                let _ = std::fs::write(
                    &ledger,
                    serde_json::to_vec_pretty(&serde_json::json!({
                        "harness": id,
                        "status": "probe_failed",
                        "reason": "probe_run_failed",
                        "binary_sha256": sha,
                        "source": "rust_print_coverage",
                    }))
                    .unwrap_or_default(),
                );
                return;
            }
        };
        let funcs = crate::lang::c::depth::parse_print_coverage(&text);
        let report = crate::lang::c::depth::assess_with_drive(&funcs, "", None);
        let status = if funcs.is_empty() { "probe_failed" } else { "ok" };
        let body = serde_json::json!({
            "harness": id,
            "status": status,
            "reason": report.reason,
            "state_steps": report.state_steps,
            "lib_functions_hit": report.lib_functions_hit,
            "target_functions_present": report.target_functions_present,
            "target_hit_functions": report.target_hit_functions,
            "entry": report.entry,
            "shallow": report.shallow,
            "blocking": report.blocking,
            "binary_sha256": sha,
            "covered_functions": funcs.len(),
            "source": "rust_print_coverage",
        });
        let _ = std::fs::write(
            &ledger,
            serde_json::to_vec_pretty(&body).unwrap_or_default(),
        );
    }
}

/// 把 `[[bin]]` 注册进 fuzz 的 Cargo.toml（幂等）。
pub fn register_bin(manifest: &str, id: &str) -> String {
    let needle = format!("name = \"harness_{id}\"");
    if manifest.contains(&needle) {
        return manifest.to_string();
    }
    let mut out = manifest.to_string();
    if !out.ends_with('\n') {
        out.push('\n');
    }
    out.push_str(&format!(
        "\n[[bin]]\nname = \"harness_{id}\"\npath = \"fuzz_targets/harness_{id}.rs\"\ntest = false\ndoc = false\n"
    ));
    out
}

/// `FAIO_OVERFLOW_CHECKS=1` 时在 `fuzz/Cargo.toml` 打开 `[profile.release] overflow-checks`。
///
/// 为什么需要它：harness 用 `cargo fuzz build`（release），Rust 的整数溢出在 release
/// 默认**回绕**而不是 panic；只有打开 overflow-checks，溢出才是可机械判定的崩溃
/// （对标 UBSan 的 integer-overflow）。这决定 `image.rs:373`、`lex.rs:380` 这类
/// candidate 能不能进证据链——是产品口径选择，不是代码 bug。
pub fn overflow_checks_enabled(raw: Option<&str>) -> bool {
    let Some(v) = raw else { return false };
    let v = v.trim();
    !(v.is_empty()
        || v == "0"
        || v.eq_ignore_ascii_case("false")
        || v.eq_ignore_ascii_case("off"))
}

/// 幂等地把 `overflow-checks = true` 写进 `[profile.release]`。
/// 内存面 vs panic 面（2026-11-28 复核 agent-134 的 B2 判定）。
///
/// `cargo fuzz init` 的模板写 `debug-assertions = true`，于是 `debug_assert!(i < len)`
/// 在 fuzz 构建里**仍然生效** —— 越界会先 panic，ASan 永远看不到，
/// `evidence_kind` 只能落 contract-panic，结构上出不了 confirmed。
///
/// 而真实用户的 `--release` 构建里 `debug_assert!` 是编译掉的。所以 fuzz 构建必须
/// 跟生产语义一致：**把 `debug-assertions` 关掉**，让"无守卫/仅 debug_assert 守卫"
/// 的站点真正进入内存面，交给 ASan 判。
///
/// `overflow-checks` 保留 `true`：算术溢出在 Rust 里是显式 panic 通道（与 C 的 UBSan
/// 对齐），不属于"被 debug_assert 改写"，关掉反而丢掉一整类证据。
pub fn ensure_memory_face_profile(manifest: &str) -> String {
    let mut out = String::new();
    let mut in_release = false;
    let mut inserted = false;
    let mut seen = false;
    for line in manifest.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('[') {
            if in_release && !inserted {
                out.push_str("debug-assertions = false\n");
                inserted = true;
            }
            in_release = trimmed == "[profile.release]";
        }
        if in_release && trimmed.starts_with("debug-assertions") {
            // 模板写的是 true：改成 false（内存面）。显式 false 原样保留。
            out.push_str("debug-assertions = false\n");
            seen = true;
            continue;
        }
        out.push_str(line);
        out.push('\n');
    }
    // 只有**没见过该键**时才在段尾补：见过（已改写/已显式）就不要再补一次，
    // 否则函数不幂等，第二次跑会插出两行。
    if !inserted && in_release && !seen {
        out.push_str("debug-assertions = false\n");
        inserted = true;
    }
    if !seen && !inserted {
        if !out.ends_with('\n') {
            out.push('\n');
        }
        out.push_str("\n[profile.release]\ndebug-assertions = false\n");
    }
    out
}

pub fn ensure_overflow_checks(manifest: &str) -> String {
    let manifest = ensure_memory_face_profile(manifest);
    // 已有显式设置（true 或 false）就尊重它：重复插入同名键会让 TOML 解析失败。
    if manifest
        .lines()
        .any(|l| l.trim().starts_with("overflow-checks"))
    {
        return manifest;
    }
    let mut out = String::new();
    let mut inserted = false;
    for line in manifest.lines() {
        out.push_str(line);
        out.push('\n');
        if !inserted && line.trim() == "[profile.release]" {
            out.push_str("overflow-checks = true\n");
            inserted = true;
        }
    }
    if !inserted {
        if !out.ends_with('\n') {
            out.push('\n');
        }
        out.push_str("\n[profile.release]\noverflow-checks = true\n");
    }
    out
}

/// 保证 `fuzz/Cargo.toml` 里有 `arbitrary` 依赖。
///
/// 统一输入协议用 Rust Fuzzing Authority 的 `arbitrary`（cargo-fuzz 生态标准），
/// 不自己发明帧格式；`libfuzzer-sys` 本身也依赖它。
pub fn ensure_arbitrary_dep(manifest: &str) -> String {
    let has = manifest.lines().any(|l| {
        let t = l.trim_start();
        t.starts_with("arbitrary") && t.contains('=')
    });
    if has {
        return manifest.to_string();
    }
    let mut out = String::new();
    let mut inserted = false;
    for line in manifest.lines() {
        out.push_str(line);
        out.push('\n');
        if !inserted && line.trim() == "[dependencies]" {
            out.push_str("arbitrary = { version = \"1\", features = [\"derive\"] }\n");
            inserted = true;
        }
    }
    if !inserted {
        out.push_str("\n[dependencies]\narbitrary = { version = \"1\", features = [\"derive\"] }\n");
    }
    out
}

/// 源码形态（第 2 步 wrapper 协议的单一判据）。
///
/// 定义在 `faio_core::traits`——`gate` 与 `orchestrator` 要按它分流，换语言时
/// 不应该改这两个模块。这里是 re-export，保持既有调用方（`crate::lang::rust::tool::SourceShape`）可用。
pub use faio_core::SourceShape;

/// 判断 harness 源码属于哪种形态（去注释/字符串后判定，防注释绕过）。
pub fn detect_shape(source: &str) -> SourceShape {
    let stripped = crate::gate::strip_comments_and_strings(source);
    if stripped.contains("fuzz_target!") {
        return SourceShape::LegacyFuzzTarget;
    }
    if stripped.contains("fn harness") && stripped.contains("Unstructured") {
        return SourceShape::Body;
    }
    SourceShape::MissingEntry
}

/// 工具生成的入口层：agent 拿不到 `data`，`Unstructured` 由函数签名强制。
///
/// 这是第 2 步的核心：协议正确性不再靠字符串检查，而靠**类型系统**——
/// body 里写 `data[i]` 根本编译不过（`data` 不在作用域里）。
/// 把 body 里的 `//!`（内层文档注释）改成 `//`。
///
/// 为什么必须有（2026-11-28 实测）：`//!` 只能出现在**文件最前面**，而工具会把 body 拼到
/// `#![no_main]` + `use libfuzzer_sys::fuzz_target;` 之后 —— 于是模型只要在 body 里写一段
/// `//! ...` 文档，cargo 必报 `E0753 expected outer doc comment`，agent 改一次编一次，
/// 26 次 `compile_and_check_harness` 里有一半是这么烧掉的（canary 轮：13 分钟、0.4M token、0 产出）。
pub fn sanitize_body(body: &str) -> String {
    body.lines()
        .map(|line| {
            let indent_len = line.len() - line.trim_start().len();
            let trimmed = line.trim_start();
            if let Some(rest) = trimmed.strip_prefix("//!") {
                format!("{}//{}", &line[..indent_len], rest)
            } else {
                line.to_string()
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
}

pub fn wrap_body(body: &str) -> String {
    let body = sanitize_body(body);
    format!(
        "#![no_main]\n// 本文件由 ff 工具根据 harnesses/ 下的 body 生成；agent 不写这一层。\n\
         use libfuzzer_sys::fuzz_target;\n\n\
         /// 读完剩余全部字节（包含已消费的部分之外的所有剩余）。\n\
         ///\n\
         /// 为什么由工具提供：`Unstructured::take_rest(self)` **按值消费**，\n\
         /// 模型按直觉写 `u.take_rest()` 会得到 `E0507: cannot move out of *u`。\n\
         /// 这里用 `mem::replace` 换走原对象再消费，调用方永远不会踩这个坑。\n\
         pub fn rest(u: &mut arbitrary::Unstructured<'_>) -> Vec<u8> {{\n    \
         let owned = std::mem::replace(u, arbitrary::Unstructured::new(&[]));\n    \
         owned.take_rest().to_vec()\n}}\n\n\
         /// 看 n 个字节但不消费；不够时返回空切片（**不是 Option**，调用方不必 unwrap）。\n\
         pub fn peek<'a>(u: &mut arbitrary::Unstructured<'a>, n: usize) -> &'a [u8] {{\n    \
         u.peek_bytes(n).unwrap_or(&[])\n}}\n\n\
         /// 消费 n 个字节；不够时返回已取到的部分。\n\
         pub fn take_bytes(u: &mut arbitrary::Unstructured<'_>, n: usize) -> Vec<u8> {{\n    \
         u.bytes(n).map(|b| b.to_vec()).unwrap_or_default()\n}}\n\n\
         {body}\n\n\
         fuzz_target!(|data: &[u8]| {{\n    \
         let mut u = arbitrary::Unstructured::new(data);\n    \
         harness(&mut u);\n}});\n"
    )
}

/// 工具根据 body 形态应写出的 compiled 副本（gate 与 compile sweep 共用同一口径）。
///
/// gate 判断"编译源 == 工具生成物"；sweep 判断"二进制是否新鲜"时也必须用同一口径，
/// 否则 agent 自己写 `build.sh` 覆写 `fuzz/fuzz_targets/` 后，mtime 会让它永远不被纠正。
pub fn expected_compiled(source_text: &str) -> Option<String> {
    match detect_shape(source_text) {
        SourceShape::Body => Some(wrap_body(source_text)),
        SourceShape::LegacyFuzzTarget => Some(source_text.to_string()),
        SourceShape::MissingEntry => None,
    }
}

/// compiled 副本是否等于工具生成物（防止旁路写者用语义不同的 wrapper 冒充）。
pub fn compiled_source_matches(src_root: &Path, id: &str, source_text: &str) -> bool {
    let Some(expected) = expected_compiled(source_text) else {
        return false;
    };
    let path = src_root
        .join("fuzz/fuzz_targets")
        .join(format!("harness_{id}.rs"));
    std::fs::read(&path)
        .map(|bytes| bytes == expected.as_bytes())
        .unwrap_or(false)
}

///
/// 只有 canonical body 才允许吃共享种子/共享 corpus；否则跨协议污染。
/// **恒 `false`**：Rust 侧不再有跨 harness 的记录协议（与 C 一致）。
///
/// 2026-11-28 用户裁决：3 字节 op 协议（`next_op`）是 Rust 专属形状，却被写进了共享的
/// 种子生成器。删掉它之后，种子按 C 的设计走"从 crate 收真实样本 + 通用边界字节"，
/// 每个 harness 各自验收自己的种子（`seeds/accepted.json` 的矩阵）。
pub fn is_canonical_body(_source: &str) -> bool {
    false
}

/// 形态不合格时回灌给 agent 的契约（带最小示例，避免只报“找不到入口”）。
pub fn body_contract() -> &'static str {
    r#"harness 必须只写一个函数（工具会生成 fuzz_target! 入口），签名固定：

pub fn harness(u: &mut arbitrary::Unstructured<'_>) {
    // u 是任意字节：可能为空、可能不是 UTF-8、可能不是任何已知格式。
    // 需要什么就自己从 u 里解码；目标要 &[u8] 就把整段交给它。
}

不要写 `fuzz_target!`、`#![no_main]`、`fn main` 或 `use libfuzzer_sys`；
不要用 `data[i]`——入口层由工具生成，body 里没有 `data`。
读字节用下面三个 helper（`rest` / `peek` / `take_bytes`），不要自己判分帧。"#
}

/// 并发 harness 会话会同时 read-modify-write `fuzz/Cargo.toml`；
/// 用 `<manifest>.lock` 做互斥，避免 lost-update 丢 `[[bin]]`（M6）。
struct ManifestLock {
    path: std::path::PathBuf,
}

impl ManifestLock {
    fn acquire(manifest: &std::path::Path) -> Self {
        let path = manifest.with_extension("toml.lock");
        for _ in 0..250 {
            match std::fs::OpenOptions::new()
                .create_new(true)
                .write(true)
                .open(&path)
            {
                Ok(_) => return Self { path },
                Err(_) => std::thread::sleep(std::time::Duration::from_millis(20)),
            }
        }
        tracing::warn!(lock = %path.display(), "manifest 锁等待超时：继续写（可能并发冲突）");
        Self { path }
    }
}

impl Drop for ManifestLock {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

#[async_trait]
impl Tool for CompileHarnessTool {
    fn name(&self) -> &'static str {
        "compile_and_check_harness"
    }

    fn description(&self) -> &str {
        "把一个 harness 编译成可 fuzz 的二进制。工具自动把 harnesses/harness_<id>.rs \
         拷进 fuzz/fuzz_targets/、注册 [[bin]]，再跑 `cargo +nightly fuzz build`（ASan）。\
         编译失败会回传编译器诊断。"
    }

    fn parameters(&self) -> Value {
        json!({
            "type": "object",
            "properties": {
                "harness_id": { "type": "string", "description": "harness 编号，例如 0001" },
                "sanitizer": { "type": "string", "description": "可选：address(默认) / none / memory" }
            },
            "required": ["harness_id"]
        })
    }

    async fn invoke(&self, args: &Value) -> Result<String, ToolError> {
        let id = safe_id(&str_arg(args, "harness_id")?)?;
        // **轮级 sanitizer 计划优先于默认值**（2026-11-28 第 2/6 项）：
        // 计划由 `state/sanitizer_plan.json` 给出（address → memory → thread 轮转），
        // agent 显式传参时才覆盖它 —— 否则模型会永远只跑默认的 address。
        let planned = std::fs::read_to_string(self.sb.out_root().join("state/sanitizer_plan.json"))
            .ok()
            .and_then(|t| serde_json::from_str::<Value>(&t).ok())
            .and_then(|v| {
                v.get("sanitizer")
                    .and_then(|x| x.as_str())
                    .map(str::to_string)
            })
            .unwrap_or_else(|| "address".to_string());
        let sanitizer = args
            .get("sanitizer")
            .and_then(|v| v.as_str())
            .map(str::to_string)
            .unwrap_or(planned);

        let source = harness_source_path(&self.sb, &id);
        if !source.is_file() {
            return Err(ToolError::new(format!(
                "找不到 harness 源码 `{}`。先把它写进 harnesses/。",
                source.display()
            )));
        }
        let body = std::fs::read_to_string(&source)
            .map_err(|e| ToolError::new(format!("读取 `{}` 失败: {e}", source.display())))?;

        // **目标身份只在这里取一次**（`<base>/manifest.json` 的 `crate` = `--crate`）。
        // 上轮 bug 的形态就是"第二份 target 定义"（manifest 启发式 vs CLI），此处不许重犯。
        let target_crate = crate_name_from_round(self.sb.out_root());

        // **越界 import 在写盘与编译之前就拒**（2026-11-28 rig 实测）：
        // 0001/0004 因 `use rig_agent::` 编译失败 → 被分类成 `dependency_missing`
        // → 又白烧 3 轮构建策略重编（每路约 2 分钟）。这里拒掉则既不落盘、也不改 manifest、
        // 也不进构建策略循环。
        if let Some(target) = &target_crate {
            if let Some(bad) = crate::lang::rust::scope::harness_scope_violation_for(
                self.sb.src_root(),
                target,
                &body,
            ) {
                return Err(ToolError::new(format!(
                    "{}（{}）\n修法：{}",
                    bad.detail, bad.judge, bad.fix
                )));
            }
        }

        let fuzz_dir = self.sb.src_root().join("fuzz");
        let manifest = fuzz_dir.join("Cargo.toml");
        if !manifest.is_file() {
            return Err(ToolError::new(format!(
                "源码树里没有 fuzz bundle（缺 `{}`）。若走 faio campaign，工具会自动 bootstrap；\
                 若直接调试，请先在源码树执行 `cargo +nightly fuzz init`。",
                manifest.display()
            )));
        }
        let target = fuzz_dir.join("fuzz_targets").join(format!("harness_{id}.rs"));
        if let Some(parent) = target.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| ToolError::new(format!("建目录失败: {e}")))?;
        }
        let shape = detect_shape(&body);
        let compiled = match shape {
            SourceShape::Body => wrap_body(&body),
            SourceShape::LegacyFuzzTarget => {
                if !body.contains("Unstructured") {
                    return Err(ToolError::new(
                        "旧写法 harness 也必须使用 `arbitrary::Unstructured` 解码；建议改成 body 形态（只写 `pub fn harness(&mut Unstructured)`）。",
                    ));
                }
                body.clone()
            }
            SourceShape::MissingEntry => {
                return Err(ToolError::new(body_contract()));
            }
        };
        std::fs::write(&target, compiled.as_bytes())
            .map_err(|e| ToolError::new(format!("写 `{}` 失败: {e}", target.display())))?;

        let _lock = ManifestLock::acquire(&manifest);
        let manifest_text = std::fs::read_to_string(&manifest)
            .map_err(|e| ToolError::new(format!("读 Cargo.toml 失败: {e}")))?;
        let with_arb = ensure_arbitrary_dep(&manifest_text);
        let overflow = overflow_checks_enabled(std::env::var("FAIO_OVERFLOW_CHECKS").ok().as_deref());
        let with_overflow = if overflow {
            ensure_overflow_checks(&with_arb)
        } else {
            with_arb
        };
        // 先去掉重复的 `[[bin]]` 名字：历史残留/并发写会让 cargo 直接报 duplicate key，
        // 那种失败对 agent 毫无信息量（它没写 manifest，是工具写的）。
        let deduped = dedupe_bin_entries(&with_overflow);
        let patched = register_bin(&deduped, &id);
        if patched != manifest_text {
            std::fs::write(&manifest, patched.as_bytes())
                .map_err(|e| ToolError::new(format!("更新 Cargo.toml 失败: {e}")))?;
        }

        // 删旧二进制：cargo 指纹若判定"无变化"会直接 Finished，
        // 那样我们会把上一轮的二进制当成本轮产物（实测踩过：run.json 记了旧二进制的结果）。
        let stale = target_binary(&self.sb, &id);
        if stale.exists() {
            let _ = std::fs::remove_file(&stale);
        }
        // 显式给 target 目录：`fuzz/` 是独立 cargo 工程，宿主环境里继承来的
        // `CARGO_TARGET_DIR` 会把产物挪到别处，而二进制/新鲜度判据都按
        // `<src>/fuzz/target` 算 —— 那会让工具找不到自己刚编出来的东西。
        let target_dir = rust_target::target_dir(&self.sb.src_root());
        // **构建策略循环**（审计 2026-11-28 #4）：C 的 `build_heal` 会修环境再编；
        // Rust 的等价物是"profile/flag 冲突就降级重编"，而不是原地重试同一条命令。
        //   ① 默认：带 `-Zub-checks`（把 unsafe 前置条件违反变成报告）
        //   ② 去掉 `-Zub-checks`（nightly 不认这个 flag / 与 sanitizer 冲突时）
        //   ③ `cargo clean` 后不带 flag（缓存污染，实测会让指纹误判）
        let mut built = false;
        let mut used_strategy = "ub-checks";
        // 成功那次的 ShellOutput（后续报告要用 elapsed_ms / status）
        let mut build_elapsed_ms: u128 = 0;
        let mut last_failure: Option<(String, String, i32, bool)> = None;
        for (clean_first, flags, label) in [
            (false, "-Zub-checks", "ub-checks"),
            (false, "", "no-ub-checks"),
            (true, "", "clean"),
        ] {
            if clean_first {
                let _ = self
                    .runner
                    .run(&ShellSpec {
                        command: format!(
                            "CARGO_TARGET_DIR='{}' cargo clean",
                            target_dir.display()
                        ),
                        cwd: fuzz_dir.clone(),
                        timeout: COMPILE_TIMEOUT,
                    })
                    .await;
            }
            let flag_prefix = if flags.is_empty() {
                String::new()
            } else {
                format!("RUSTFLAGS='{flags}' ")
            };
            let out = self
                .runner
                .run(&ShellSpec {
                    command: format!(
                        // `RUSTFLAGS` 会被 cargo-fuzz **追加**（`project.rs:304` 读 env 再拼
                        // 自己的 sanitizer flags），所以 `-Zub-checks` 能真正进编译。
                        "{flag_prefix}CARGO_TARGET_DIR='{}' cargo +nightly fuzz build --sanitizer={sanitizer} harness_{id}",
                        target_dir.display()
                    ),
                    cwd: fuzz_dir.clone(),
                    timeout: COMPILE_TIMEOUT,
                })
                .await
                .map_err(ToolError::new)?;
            if out.success() {
                built = true;
                used_strategy = label;
                build_elapsed_ms = out.elapsed_ms;
                break;
            }
            let combined = format!("{}\n{}", out.stdout, out.stderr);
            let retry = build_error_supports_retry(&combined);
            last_failure = Some((combined, label.to_string(), out.status, out.timed_out));
            if !retry {
                break;
            }
            tracing::warn!(
                harness = %id,
                strategy = label,
                "构建失败但属于 profile/flag 类 → 换构建策略重编"
            );
        }
        if !built {
            let (combined, _strategy, status, timed_out) =
                last_failure.unwrap_or_default();
            let diag = tail_lines(&combined, COMPILE_DIAG_LINES);
            // R4：把 cargo 输出**分类**成可执行的修法，而不是让 agent 从 200 行 stderr 里猜。
            // 这次失败同时落一份 JSON 证据（同签名停止/复盘时要能查到"当时到底报了哪一类"）。
            let failure = refine_off_target(
                classify_cargo_failure(&combined),
                &combined,
                self.sb.src_root(),
                target_crate.as_deref(),
            );
            let report = json!({
                "schema_version": 1,
                "lang": "rust",
                "harness_id": id,
                "exit": status,
                "timed_out": timed_out,
                "kind": failure.kind,
                "hint": failure.hint,
                "tail": diag,
                "logged_at": SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0),
            });
            let fail_path = self
                .sb
                .out_root()
                .join("build")
                .join(format!("build_failed_rust_{id}.json"));
            if let Some(parent) = fail_path.parent() {
                let _ = std::fs::create_dir_all(parent);
            }
            let _ = std::fs::write(
                &fail_path,
                serde_json::to_vec_pretty(&report).unwrap_or_default(),
            );
            return Err(ToolError::new(format!(
                "编译失败（exit={}，timed_out={}）\n失败类别：{}\n修复建议：{}\n分类证据：`{}`\n诊断尾部：\n{}",
                status,
                timed_out,
                failure.kind,
                failure.hint,
                fail_path.display(),
                diag
            )));
        }
        // 编译返回 0 不等于真的重建了：cargo 可能因为指纹没变而直接 Finished。
        // 先删旧二进制再编译（保证不会拿到上一轮的产物），再校验产物比源码新。
        let bin = target_binary(&self.sb, &id);
        let target_mtime = std::fs::metadata(&target)
            .and_then(|m| m.modified())
            .map_err(|e| ToolError::new(format!("读源码时间失败: {e}")))?;
        let bin_mtime = std::fs::metadata(&bin)
            .and_then(|m| m.modified())
            .map_err(|e| ToolError::new(format!("编译返回 0 但没有二进制 `{}`（stale build）: {e}", bin.display())))?;
        if bin_mtime < target_mtime {
            return Err(ToolError::new(format!(
                "编译返回 0 但二进制 `{}` 比源码旧：cargo 没有真正重建，拒绝把旧二进制当成新产物。",
                bin.display()
            )));
        }
        let sha = sha256_file(&bin).unwrap_or_default();
        // R1：Rust 版 facts + "目标真的被链进来"的机械证明。
        //
        // C 的等价物是 `nm` 从 archive 符号 → member → call-site 的可达性证明；
        // Rust 没有 archive 形态，等价判据是**二进制里必须出现目标 crate 的符号**
        // （或它的调试源码引用）。实测（2026-11-27，arrayvec）：真实 harness 有 8 个
        // `arrayvec::` 符号 + 至少 1 条 `<src>/src` 调试路径；no-op harness 两者都是 0。
        // **目标 crate 身份以 `--crate` 为准**（2026-11-28：原来取"第一个 path 依赖"，
        // 在 salvo 那种多成员 fuzz 工程里会取到 `salvo-jwt-auth`，于是 facts 记
        // `crate=salvo_jwt_auth` 且 `linked=true` —— 闸门把**错的 crate** 认证成"目标已链接"）。
        // 权威来源是 campaign 写在 `<base>/manifest.json` 的 `crate` 字段（= args.crate_name）；
        // 拿不到（单测 / M1 路径）才退回 manifest 启发式，并在 facts 里标明来源。
        let (crate_name, crate_source) = match target_crate.clone() {
            Some(name) => (name, "round_manifest"),
            None => (
                target_crate_name(&manifest_text).unwrap_or_else(|| "<unknown>".to_string()),
                "fuzz_manifest_heuristic",
            ),
        };
        let proof = self.symbol_proof(&bin, &crate_name).await;
        let facts = json!({
            "schema_version": 1,
            "lang": "rust",
            "harness_id": id,
            "crate": proof.crate_name,
            // 身份来源：round_manifest = 来自 --crate；heuristic = 从 fuzz/Cargo.toml 猜的
            "crate_source": crate_source,
            "binary": bin.display().to_string(),
            "binary_sha256": sha,
            "binary_bytes": std::fs::metadata(&bin).map(|m| m.len()).unwrap_or(0),
            "sanitizer": sanitizer,
            "target_triple": TARGET_TRIPLE,
            "compiled_source": target.display().to_string(),
            "symbols": {
                "total": proof.total_symbols,
                "crate": proof.crate_symbols,
                "debug_src_refs": proof.debug_str_refs,
                "nm": proof.nm_symbols,
                "linked": proof.linked(),
                "verifiable": proof.total_symbols > 0,
            },
            "built_ms": build_elapsed_ms,
            "built_at": SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0),
        });
        let facts_path = self
            .sb
            .out_root()
            .join("build")
            .join(format!("facts_rust_{id}.json"));
        if let Some(parent) = facts_path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let _ = std::fs::write(
            &facts_path,
            serde_json::to_vec_pretty(&facts).unwrap_or_default(),
        );
        // 只在 `nm` 真的能读这个二进制（ELF）时才做硬判定：
        // 单测/假二进制（total_symbols=0）与"机器上没装 binutils"都不能变成误伤。
        let verifiable = proof.total_symbols > 0;
        if verifiable && !proof.linked() {
            return Err(ToolError::new(format!(
                "编译返回 0，但二进制里**找不到目标 crate `{}` 的任何符号**\
                 （total_symbols={}，crate_symbols=0，debug_src_refs=0）：目标代码没有被链进来。\n\
                 典型原因：harness 根本没调用目标（no-op），或只调了标准库。\n\
                 事实已写 `{}`。修法：让 body 至少调用一个目标 crate 的公开入口，\
                 并把从输入解出的值传进去。",
                proof.crate_name,
                proof.total_symbols,
                facts_path.display()
            )));
        }
        // 深度探针（零重建；探针不可用时写 probe_failed 让 gate 降证据资格）。
        self.probe_depth_rust(&id, &bin, &sha).await;
        Ok(format!(
            "编译通过：harness_{id}（sanitizer={sanitizer}，{}ms，sha256={}）\n\
             链接证明：目标 crate `{}` 在调试信息里出现 {} 次 / 调试源码引用 {} 条（总符号 {}）\n\
             源码已搬到 `{}`，`[[bin]]` 已注册；构建事实已写 `{}`。",
            build_elapsed_ms,
            if sha.is_empty() { "<读取失败>".to_string() } else { sha },
            proof.crate_name,
            proof.crate_symbols,
            proof.debug_str_refs,
            proof.total_symbols,
            target.display(),
            facts_path.display()
        ))
    }
}

// ---------------------------------------------------------------------------
// R1：Rust 版构建事实（facts）与"目标真的被链进来"的机械证明
// ---------------------------------------------------------------------------

/// cargo-fuzz 的固定目标三元组（`target_binary` 用的同一份布局）。
pub const TARGET_TRIPLE: &str = "x86_64-unknown-linux-gnu";

/// 探测类命令的超时（`nm` / `readelf` 都很轻，但大二进制可能几秒）。
const PROBE_TIMEOUT: Duration = Duration::from_secs(120);

/// cargo 失败的机械分类：让 agent 一眼知道该修什么。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuildFailure {
    pub kind: &'static str,
    pub hint: &'static str,
}

/// 按"可执行的修法"分类 cargo 输出（只看文本，不做 I/O）。
pub fn classify_cargo_failure(output: &str) -> BuildFailure {
    let t = output.to_lowercase();
    let has = |n: &str| t.contains(n);
    if has("no such command: `fuzz`") || has("no such command: fuzz") {
        return BuildFailure {
            kind: "cargo_fuzz_missing",
            hint: "安装 cargo-fuzz（`cargo install cargo-fuzz`），并确认它在 nightly 工具链的 PATH 里",
        };
    }
    if has("toolchain") && (has("not installed") || has("no installed toolchains")) {
        return BuildFailure {
            kind: "nightly_missing",
            hint: "`rustup toolchain install nightly`：cargo-fuzz 必须跑在 nightly 上",
        };
    }
    if has("llvm-tools") {
        return BuildFailure {
            kind: "llvm_tools_missing",
            hint: "`rustup component add llvm-tools-preview`：覆盖率与符号化都要它",
        };
    }
    if has("failed to select a version") || has("no matching package named") {
        return BuildFailure {
            kind: "dependency_missing",
            hint: "依赖不可解析：检查 `fuzz/Cargo.toml` 的版本/路径约束，或让 feature 与目标 crate 对齐",
        };
    }
    if (has("does not have the feature") || has("unknown feature"))
        || (has("feature `") && has("is not defined"))
    {
        return BuildFailure {
            kind: "feature_missing",
            hint: "目标 crate 没有这个 feature：改用默认 feature，或只开启 `Cargo.toml` 里真实存在的 feature",
        };
    }
    if has("duplicate key") || has("is defined multiple times") || has("duplicated") {
        return BuildFailure {
            kind: "manifest_conflict",
            hint: "`fuzz/Cargo.toml` 里有重复键/重复 `[[bin]]`：删掉重复项（工具编译前会先做一次去重）",
        };
    }
    if has("undefined reference") || has("ld returned") || (has("linker") && has("error")) {
        return BuildFailure {
            kind: "link_error",
            hint: "链接失败：多半缺系统库。先确认目标 crate 自己能 `cargo build`，再补 link-arg",
        };
    }
    if has("could not compile") || has("error[") || has("error:") {
        return BuildFailure {
            kind: "compile_error",
            hint: "编译错误：按诊断改 harness 源码（API 名字/参数/类型），不要改目标库",
        };
    }
    BuildFailure {
        kind: "unknown",
        hint: "按 stderr 尾部定位；如果是环境问题（nightly/系统库）先修环境",
    }
}

/// 从 `<out>/../manifest.json` 读本轮目标 crate（= `--crate` 的持久化）。
///
/// `out_root` 是轮目录（`<base>/rN`），manifest 在 `<base>/`。
fn crate_name_from_round(out_root: &Path) -> Option<String> {
    let base = out_root.parent()?;
    let text = std::fs::read_to_string(base.join("manifest.json")).ok()?;
    let v = serde_json::from_str::<Value>(&text).ok()?;
    v.get("crate")
        .and_then(|x| x.as_str())
        .map(str::to_string)
        .filter(|s| !s.is_empty())
}

/// 从 `fuzz/Cargo.toml` 找出目标 crate 的标识符（`path` 依赖指向 `..`）。
///
/// 这是"被测目标是谁"的唯一机械来源：不猜包名、不写死库名。
pub fn target_crate_name(manifest: &str) -> Option<String> {
    let mut section = String::new();
    let mut dep_table: Option<String> = None;
    for raw in manifest.lines() {
        let line = raw.trim();
        if line.starts_with('[') {
            dep_table = None;
            section = line.to_string();
            if let Some(rest) = line.strip_prefix("[dependencies.") {
                if let Some(name) = rest.strip_suffix(']') {
                    dep_table = Some(name.trim().to_string());
                }
            }
            continue;
        }
        if line.starts_with('#') || line.is_empty() {
            continue;
        }
        if let Some(name) = &dep_table {
            if line.starts_with("path") && line.contains("\"..") {
                return Some(name.clone());
            }
            continue;
        }
        if section == "[dependencies]" {
            if let Some(eq) = line.find('=') {
                let name = line[..eq].trim();
                let value = line[eq + 1..].trim();
                if !name.is_empty() && value.contains("path") && value.contains("\"..") {
                    return Some(name.to_string());
                }
            }
        }
    }
    None
}

/// 去掉重复的 `[[bin]]` 名（保留第一份）。返回与输入同构的 manifest 文本。
pub fn dedupe_bin_entries(manifest: &str) -> String {
    let lines: Vec<&str> = manifest.lines().collect();
    let mut out: Vec<&str> = Vec::new();
    let mut seen: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    let mut i = 0usize;
    while i < lines.len() {
        if lines[i].trim() == "[[bin]]" {
            let start = i;
            let mut j = i + 1;
            while j < lines.len() && !lines[j].trim_start().starts_with('[') {
                j += 1;
            }
            let block = &lines[start..j];
            let name = block.iter().find_map(|l| {
                l.trim()
                    .strip_prefix("name = \"")
                    .and_then(|rest| rest.strip_suffix('"'))
                    .map(|s| s.to_string())
            });
            let keep = match name {
                Some(n) => seen.insert(n),
                None => true,
            };
            if keep {
                out.extend_from_slice(block);
            }
            i = j;
            continue;
        }
        out.push(lines[i]);
        i += 1;
    }
    let mut s = out.join("\n");
    if !s.ends_with('\n') {
        s.push('\n');
    }
    s
}

/// 符号证明结果（写进 facts.json，也是"目标真被链进来"的判据）。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SymbolProof {
    pub crate_name: String,
    /// `.debug_str` 里 `<crate>::` 的出现次数（**主判据**：只依赖 binutils）。
    pub crate_symbols: usize,
    /// `.debug_str` 里目标源码路径的出现次数（line-tables=full 时才有）。
    pub debug_str_refs: usize,
    /// `nm | rustfilt` 得到的 `<crate>::` 符号数（best effort：rustfilt 常常不在 PATH）。
    pub nm_symbols: usize,
    /// `nm` 的已定义符号总数：0 说明 nm 读不了这个二进制（非 ELF / 无 binutils）。
    pub total_symbols: usize,
}

impl SymbolProof {
    /// 有任一证据就算"链进来了"。
    pub fn linked(&self) -> bool {
        self.crate_symbols > 0 || self.debug_str_refs > 0 || self.nm_symbols > 0
    }

    pub fn render(&self) -> String {
        format!(
            "crate=`{}` debug_type_refs={} debug_src_refs={} nm_symbols={} total={} linked={}",
            self.crate_name,
            self.crate_symbols,
            self.debug_str_refs,
            self.nm_symbols,
            self.total_symbols,
            self.linked()
        )
    }
}

/// 单引号安全引用（路径里可能有空格；只用 POSIX sh 语法）。
fn shell_quote(path: &Path) -> String {
    let s = path.display().to_string();
    let risky = s
        .chars()
        .any(|c| " '\"$()&;|<>*?[]`\\".contains(c));
    if !risky {
        return s;
    }
    format!("'{}'", s.replace('\'', "'\\''"))
}

impl CompileHarnessTool {
    /// 三条证据：`nm` 总数、目标 crate 符号数（经 rustfilt 反混淆）、调试源码引用数。
    ///
    /// 任何一条失败都只记 0，不 panic：判据是"有证据即通过"，缺工具时退化为
    /// 调试源码引用；两条都失败才算 no-op（fail-closed 会拦掉合法 harness，不可取）。
    async fn symbol_proof(&self, bin: &Path, crate_name: &str) -> SymbolProof {
        let ident = crate_name.replace('-', "_");
        let bin_q = shell_quote(bin);
        let mut proof = SymbolProof {
            crate_name: ident.clone(),
            ..SymbolProof::default()
        };
        let cwd = self.sb.src_root().to_path_buf();

        let total = self
            .runner
            .run(&ShellSpec {
                command: format!("nm --defined-only {bin_q} 2>/dev/null | wc -l"),
                cwd: cwd.clone(),
                timeout: PROBE_TIMEOUT,
            })
            .await;
        if let Ok(out) = total {
            proof.total_symbols = out.stdout.trim().parse().unwrap_or(0);
        }

        // 主判据：`.debug_str` 里的 `<crate>::`。为什么不用 `nm | rustfilt`：
        // campaign 进程的 PATH 里没有 `~/.cargo/bin`（实测 2026-11-27），rustfilt
        // 找不到 → 每条 harness 都会被判"没链进来"——那是误伤，比没有证明更糟。
        // `.debug_str` 由 binutils 直接读，且即使是 `line-tables-only` 也带着
        // 反混淆后的类型名（实测 real=5 / no-op=0）。
        if !ident.is_empty() {
            let dbg_types = self
                .runner
                .run(&ShellSpec {
                    command: format!(
                        "readelf --string-dump=.debug_str {bin_q} 2>/dev/null | grep -c '{ident}::' || true"
                    ),
                    cwd: cwd.clone(),
                    timeout: PROBE_TIMEOUT,
                })
                .await;
            if let Ok(out) = dbg_types {
                proof.crate_symbols = out.stdout.trim().parse().unwrap_or(0);
            }
        }

        // 次判据：目标源码路径（`line-tables-only` 下通常为 0，不能当唯一判据）。
        let src_path = shell_quote(&self.sb.src_root().join("src"));
        let dbg = self
            .runner
            .run(&ShellSpec {
                command: format!(
                    "readelf --string-dump=.debug_str {bin_q} 2>/dev/null | grep -c '{src_path}' || true"
                ),
                cwd: cwd.clone(),
                timeout: PROBE_TIMEOUT,
            })
            .await;
        if let Ok(out) = dbg {
            proof.debug_str_refs = out.stdout.trim().parse().unwrap_or(0);
        }

        // best effort：`nm | rustfilt`（rustfilt 用绝对路径，避免依赖 PATH）。
        if !ident.is_empty() {
            let demangled = self
                .runner
                .run(&ShellSpec {
                    command: format!(
                        "RF=\"$HOME/.cargo/bin/rustfilt\"; command -v \"$RF\" >/dev/null 2>&1 && nm --defined-only {bin_q} 2>/dev/null | awk '{{print $3}}' | \"$RF\" | grep -c '{ident}::' || true"
                    ),
                    cwd,
                    timeout: PROBE_TIMEOUT,
                })
                .await;
            if let Ok(out) = demangled {
                proof.nm_symbols = out.stdout.trim().parse().unwrap_or(0);
            }
        }
        proof
    }
}

// ---------------------------------------------------------------------------
// run_fuzz_target
// ---------------------------------------------------------------------------

/// 一次 campaign 的统计。写进 run.json，也是归因的凭据。
///
/// **三态**（审计裁决要求）：`stats_present=false` 表示进程在打印汇总之前就退出了
/// （崩溃 / 超时 / 被杀）。此时 execs / coverage / features 写 `null`，**不能写 0**——
/// `0` 是"测到零"，`null` 是"没测到"，机器读 run.json 时必须能区分。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CampaignReport {
    pub harness_id: String,
    pub stats_present: bool,
    pub execs: Option<u64>,
    pub coverage: Option<u64>,
    pub features: Option<u64>,
    pub corpus_files: u64,
    pub crashes: u64,
    pub elapsed_s: u64,
    pub timed_out: bool,
    pub exit: i32,
    pub binary_sha256: Option<String>,
}

impl CampaignReport {
    pub fn render(&self) -> String {
        fn n(v: Option<u64>) -> String {
            match v {
                Some(x) => x.to_string(),
                None => "未测量".to_string(),
            }
        }
        format!(
            "harness_{} 跑完：execs={} cov={} ft={} corpus={} crashes={} exit={} 用时={}s{}{}",
            self.harness_id,
            n(self.execs),
            n(self.coverage),
            n(self.features),
            self.corpus_files,
            self.crashes,
            self.exit,
            self.elapsed_s,
            if self.timed_out { "（超时被杀）" } else { "" },
            if self.stats_present {
                ""
            } else {
                "（汇总未输出：进程提前退出，统计记为 null 而不是 0）"
            }
        )
    }
}

// 解析实现统一在 faio-core::fuzzlog（M9）；这里只保留对外类型与薄包装。
pub use faio_core::fuzzlog::FinalStats;

/// 从 libFuzzer 输出里解析汇总。解析不到返回全 `None`，**不猜、不补 0**。
pub fn parse_final_stats(output: &str) -> FinalStats {
    faio_core::fuzzlog::final_stats(output)
}

fn sha256_file(path: &Path) -> Option<String> {
    let bytes = std::fs::read(path).ok()?;
    use sha2::Digest;
    let mut hasher = sha2::Sha256::new();
    hasher.update(&bytes);
    Some(hex_encode(&hasher.finalize()))
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

pub struct RunFuzzTargetTool {
    sb: FileSandbox,
    runner: Arc<dyn CommandRunner>,
}

impl RunFuzzTargetTool {
    pub fn new(sb: FileSandbox, runner: Arc<dyn CommandRunner>) -> Self {
        Self { sb, runner }
    }
}

/// 由 `precondition.rs` 生成 `-dict` 文件；返回是否可用。
///
/// 为什么是 dict 而不是"写几个种子文件"：种子必须满足 harness 自己的输入协议，
/// 而我们不知道协议细节；dict 只影响变异时的插入 token，协议无关，风险最低。
/// 把前置条件 token 并进**同一本** `dictionary/tokens.dict`。
///
/// 审计（2026-11-28）：原来写 `dictionary/preconditions.dict`，而 campaign 只读
/// `tokens.dict` —— 于是「harness 自检时有 -dict、campaign 时没有」，两个生产点互不知道。
fn ensure_precondition_dict(sb: &FileSandbox, path: &Path) -> bool {
    let items = crate::lang::rust::precondition::collect(&sb.src_root());
    let tokens = crate::lang::rust::precondition::dict_entries(&items);
    if tokens.is_empty() {
        return false;
    }
    // **唯一 writer**（2026-11-29 评审）：`seed.rs::ensure_dictionary` 也写同一本
    // `tokens.dict`；两边各自"读回旧内容 → 并集 → 整体重写"时，后写的一方会把另一方
    // 的 token 全丢掉（现在仓库自带 dict 也进这本，丢的就不止字面量）。
    let toks: Vec<Vec<u8>> = tokens.iter().map(|t| t.as_bytes().to_vec()).collect();
    crate::dictionary::upsert(
        path,
        &[(crate::dictionary::TokenSource::Precondition, toks)],
        0,
    )
    .map(|r| r.entries > 0)
    .unwrap_or(false)
}

/// 构建失败是否属于"换构建策略可能救回来"的那类。
///
/// C 侧对构建失败有 `build_heal`（改环境再编）；Rust 没有 build.sh，但有它的等价物：
/// **profile/flag 冲突与缓存污染**。判据：
/// - 出现真正的 rust 代码错误（`error[E0xxx]`）→ **不重试**（那是 agent 的代码问题）；
/// - 否则若提到 `-Z` / sanitizer / RUSTFLAGS / build-std / unsupported / profile → 换策略。
/// 把"缺依赖"细分成"缺的是 workspace 兄弟成员"。
///
/// 为什么要细分（2026-11-28 rig 实测）：harness 写了 `use rig_agent::…`，cargo 报
/// `no matching package named \`rig-agent\` found`，分类学只能落到 `dependency_missing`，
/// hint 让 agent 去"检查版本/路径约束"——于是它去改 manifest，而不是删 import。
/// 判据纯文本：从报错里抽出缺的包名，若它在 workspace 禁集里且不是目标 → 越界。
fn refine_off_target(
    failure: BuildFailure,
    output: &str,
    src_root: &Path,
    target: Option<&str>,
) -> BuildFailure {
    if failure.kind != "dependency_missing" {
        return failure;
    }
    let Some(target) = target else {
        return failure;
    };
    let Some(foreign) = crate::lang::rust::scope::foreign_idents(src_root, target) else {
        return failure;
    };
    let missing = extract_missing_package(output);
    let Some(missing) = missing else {
        return failure;
    };
    let m = missing.replace('-', "_");
    if foreign.iter().any(|f| f.replace('-', "_") == m) {
        return BuildFailure {
            kind: "off_target_dependency",
            hint: "缺的是 workspace 兄弟成员：删掉对它的引用，只调用目标包的公开 API（不要改 manifest）",
        };
    }
    failure
}

/// 从 cargo 报错里抽"缺的包名"：`no matching package named \`X\` found` 或
/// `use of undeclared crate or module \`X\``。
fn extract_missing_package(output: &str) -> Option<String> {
    for key in [
        "no matching package named `",
        "use of undeclared crate or module `",
        "unresolved import `",
    ] {
        if let Some(pos) = output.find(key) {
            let rest = &output[pos + key.len()..];
            if let Some(end) = rest.find('`') {
                let name = rest[..end].trim();
                // `unresolved import` 可能是 `a::b::c`，取根
                let root = name.split("::").next().unwrap_or(name).trim();
                if !root.is_empty() {
                    return Some(root.to_string());
                }
            }
        }
    }
    None
}

/// 剥掉 cargo-fuzz 在错误尾部回显的**命令行**。
///
/// 为什么必须先剥（2026-11-28 rig 实测）：`cargo fuzz build` 失败时会把整条命令打到
/// stderr 尾巴上，里面含 `-Zsanitizer=address` / `RUSTFLAGS='-Zub-checks'` /
/// `CARGO_TARGET_DIR=…`。关键词匹配会因此**永远命中**，三轮策略重编必跑（每路约 2 分钟），
/// 哪怕错因是 `no matching package named`（与 flag 毫无关系）。
fn strip_command_echo(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for line in text.lines() {
        let l = line.trim_start();
        let is_echo = l.starts_with("Error: failed to build fuzz script")
            || l.contains("cargo +nightly fuzz build")
            || l.contains("cargo fuzz build")
            || l.starts_with("RUSTFLAGS=")
            || l.contains("RUSTFLAGS='")
            || l.starts_with("CARGO_TARGET_DIR=")
            || l.starts_with("Command:");
        if is_echo {
            continue;
        }
        out.push_str(line);
        out.push('\n');
    }
    out
}

fn build_error_supports_retry(text: &str) -> bool {
    if text.contains("error[E0") {
        return false;
    }
    // 依赖解析失败与 sanitizer/flag/profile **无关**：换策略重编必然白跑。
    if text.contains("no matching package named")
        || text.contains("failed to select a version")
        || text.contains("use of undeclared crate or module")
    {
        return false;
    }
    let text = &strip_command_echo(text);
    [
        "-Z",
        "Zsanitizer",
        "sanitizer",
        "RUSTFLAGS",
        "build-std",
        "unsupported",
        "unrecognized",
        "profile",
        "unstable",
        "nightly",
        "option `Z`",
    ]
    .iter()
    .any(|k| text.contains(k))
}

fn count_ext_local(dir: &Path, ext: &str) -> usize {
    match std::fs::read_dir(dir) {
        Ok(it) => it
            .flatten()
            .filter(|e| e.path().extension().map(|x| x == ext).unwrap_or(false))
            .count(),
        Err(_) => 0,
    }
}

fn count_campaigns_local(out_root: &Path) -> usize {
    match std::fs::read_dir(out_root.join("fuzzers")) {
        Ok(it) => it
            .flatten()
            .filter(|e| e.path().join("run.json").is_file())
            .count(),
        Err(_) => 0,
    }
}

fn count_files(dir: &Path) -> u64 {
    match std::fs::read_dir(dir) {
        Ok(it) => it.flatten().filter(|e| e.path().is_file()).count() as u64,
        Err(_) => 0,
    }
}

#[async_trait]
impl Tool for RunFuzzTargetTool {
    fn name(&self) -> &'static str {
        "run_fuzz_target"
    }

    fn description(&self) -> &str {
        "对一个已编译的 harness 起 libFuzzer campaign。工具负责语料目录、artifact 目录、\
         超时与统计落盘（fuzzers/fuzzer_<id>/run.json）。不要绕过它直接起 fuzzer。"
    }

    fn parameters(&self) -> Value {
        json!({
            "type": "object",
            "properties": {
                "harness_id": { "type": "string", "description": "harness 编号" },
                "max_total_time_s": { "type": "integer", "description": "可选：本轮跑多少秒，默认 120" }
            },
            "required": ["harness_id"]
        })
    }

    fn mutates_files(&self) -> bool {
        true
    }

    async fn invoke(&self, args: &Value) -> Result<String, ToolError> {
        let id = safe_id(&str_arg(args, "harness_id")?)?;
        let budget = args
            .get("max_total_time_s")
            .and_then(|v| v.as_u64())
            .unwrap_or(120)
            .max(1);

        // 只允许跑本流水线的 harness：源码必须存在（防止模型自己 bash 编一个野靶来跑）
        let source = harness_source_path(&self.sb, &id);
        if !source.is_file() {
            return Err(ToolError::new(format!(
                "没有 `harnesses/harness_{id}.rs`，不允许跑这个 target。\
                 必须用本流水线编译出来的 harness（先 write_file + compile_and_check_harness）。"
            )));
        }
        let bin = target_binary(&self.sb, &id);
        if !bin.is_file() {
            return Err(ToolError::new(format!(
                "找不到已编译的 `{}`。先调用 compile_and_check_harness。",
                bin.display()
            )));
        }

        // 证据完整性：二进制必须比源码新。旧二进制会把上一轮的结果算到这一轮头上。
        let src_mtime = std::fs::metadata(&source)
            .and_then(|m| m.modified())
            .map_err(|e| ToolError::new(format!("读 harness 源码时间失败: {e}")))?;
        let bin_mtime = std::fs::metadata(&bin)
            .and_then(|m| m.modified())
            .map_err(|e| ToolError::new(format!("读二进制时间失败: {e}")))?;
        if bin_mtime < src_mtime {
            return Err(ToolError::new(format!(
                "拒绝运行：二进制 `{}` 比 harness 源码旧（源码改了但没重新编译）。\
                 先把 compile_and_check_harness 再跑一遍。",
                bin.display()
            )));
        }

        let work = layout::fuzzer_of(&self.sb.out_root(), &id);
        let corpus = layout::corpus_of(&self.sb.out_root(), &id);
        let artifacts = work.join("crashes");
        let logs = work.join("logs");
        for d in [&corpus, &artifacts, &logs] {
            std::fs::create_dir_all(d)
                .map_err(|e| ToolError::new(format!("建目录 `{}` 失败: {e}", d.display())))?;
        }

        // 前置条件 → dict（专家方案第 3 项）：档位从"准入门槛"变成"喂给 fuzzer 的 token"。
        let dict_path = self.sb.out_root().join("dictionary/preconditions.dict");
        let dict_arg = if ensure_precondition_dict(&self.sb, &dict_path) {
            format!("-dict='{}' ", dict_path.display())
        } else {
            String::new()
        };
        let binary_sha256 = sha256_file(&bin);
        let started = SystemTime::now();
        let out = self
            .runner
            .run(&ShellSpec {
                command: format!(
                    // `-use_value_profile=1`：把"比较进度"纳入反馈（Rust 的守卫全是
                    // `len == cap` / `n <= remaining` 这类比较，纯随机字节碰不到）。
                    // `-dict=`：前置条件档位（`precondition.rs`）落成的 token 表。
                    "{} -max_total_time={} -use_value_profile=1 -print_final_stats=1 {}-artifact_prefix={}/ {}",
                    bin.display(),
                    budget,
                    dict_arg,
                    artifacts.display(),
                    corpus.display()
                ),
                cwd: self.sb.src_root().join("fuzz"),
                timeout: Duration::from_secs(budget + 300).min(FUZZ_TIMEOUT),
            })
            .await
            .map_err(ToolError::new)?;

        let combined = format!("{}\n{}", out.stdout, out.stderr);
        // 崩溃早退时 libFuzzer 不会打印汇总 → 全部记为 None（未测量），不是 0。
        let stats = parse_final_stats(&combined);
        let crashes = count_files(&artifacts);
        let elapsed = stats
            .elapsed_s
            .unwrap_or_else(|| started.elapsed().map(|d| d.as_secs()).unwrap_or(0));

        let report = CampaignReport {
            harness_id: id.clone(),
            stats_present: stats.present(),
            execs: stats.execs,
            coverage: stats.coverage,
            features: stats.features,
            corpus_files: count_files(&corpus),
            crashes,
            elapsed_s: elapsed,
            timed_out: out.timed_out,
            exit: out.status,
            binary_sha256: binary_sha256.clone(),
        };

        let json_path = work.join("run.json");
        let payload = json!({
            "harness_id": report.harness_id,
            // present / missing：机器读这个字段决定能不能用 execs/coverage 做归因
            "stats": if report.stats_present { "present" } else { "missing" },
            "execs": report.execs,
            "coverage": report.coverage,
            "features": report.features,
            "corpus_files": report.corpus_files,
            "crashes": report.crashes,
            "elapsed_s": report.elapsed_s,
            "timed_out": report.timed_out,
            "exit": report.exit,
            "binary_sha256": report.binary_sha256,
            "logged_at": SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0),
        });
        std::fs::write(&json_path, serde_json::to_vec_pretty(&payload).unwrap_or_default())
            .map_err(|e| ToolError::new(format!("写 run.json 失败: {e}")))?;
        // 崩溃早退时 elapsed 可能为 0，日志名带 exit 码以免互相覆盖
        let _ = std::fs::write(
            logs.join(format!("campaign_exit{}_{elapsed}s.log", report.exit)),
            combined.as_bytes(),
        );

        let head = tail_lines(&combined, 12);
        Ok(format!(
            "{}\n统计已落到 `{}`。\n最后 12 行输出：\n{}",
            report.render(),
            json_path.display(),
            head
        ))
    }
}

// ---------------------------------------------------------------------------
// observe_current_states（Manager 专用）
// ---------------------------------------------------------------------------

pub struct ObserveStatesTool {
    sb: FileSandbox,
}

impl ObserveStatesTool {
    pub fn new(sb: FileSandbox) -> Self {
        Self { sb }
    }

    /// 结构化状态：这是 Manager 没有 bash 之后唯一的"眼睛"，必须覆盖
    /// build / harness / campaign(跑没跑、崩没崩) / crash 数 / 覆盖快照 / guidance。
    fn status_summary(&self) -> String {
        let root = self.sb.out_root();
        let build_dir = root.join("build");
        let build_files = count_files(&build_dir);
        let build_script = build_dir.join("build.sh").is_file();
        // 只认 .rs 会让 C/C++ 项目里 Manager 永远看到 harnesses: []，从而反复重派 harness。
        // lang::list_harnesses 同时认 .rs/.c/.cc/.cpp。
        let mut harnesses: Vec<String> = crate::lang::list_harnesses(&root.join("harnesses"))
            .iter()
            .filter_map(|p| p.file_name().and_then(|n| n.to_str()).map(|s| s.to_string()))
            .collect();
        harnesses.sort();
        let guidances: Vec<String> = list_names(&root.join("coverage_guidance"), "md", "");
        let repairs: Vec<String> = list_names(&root.join("crash_reports"), "md", "repair_");

        let mut campaigns = String::new();
        let mut crash_total = 0u64;
        if let Ok(it) = std::fs::read_dir(root.join("fuzzers")) {
            let mut dirs: Vec<PathBuf> = it.flatten().map(|e| e.path()).collect();
            dirs.sort();
            for dir in dirs {
                let id = dir
                    .file_name()
                    .map(|n| n.to_string_lossy().to_string())
                    .unwrap_or_default();
                let crashes = count_files(&dir.join("crashes"));
                crash_total += crashes;
                let (stats, cov, execs, exit) = match std::fs::read_to_string(dir.join("run.json")) {
                    Ok(text) => {
                        let v: serde_json::Value =
                            serde_json::from_str(&text).unwrap_or(serde_json::Value::Null);
                        (
                            v.get("stats")
                                .and_then(|x| x.as_str())
                                .unwrap_or("unknown")
                                .to_string(),
                            show_num(&v, "coverage"),
                            show_num(&v, "execs"),
                            show_num(&v, "exit"),
                        )
                    }
                    Err(_) => (
                        "not-run".to_string(),
                        "-".to_string(),
                        "-".to_string(),
                        "-".to_string(),
                    ),
                };
                campaigns.push_str(&format!(
                    "\n  - {id}: stats={stats} cov={cov} execs={execs} exit={exit} crashes={crashes}"
                ));
            }
        }
        if campaigns.is_empty() {
            campaigns.push_str("\n  （还没有任何 campaign）");
        }

        // campaign-set 只写 attribution.md、不写每槽 run.json。
        // 不读它的话，观察者会以为"本轮没跑过 campaign"（实测踩过：agent 自己纠正了陈旧状态）。
        let attribution = root.join("attribution.md");
        if attribution.is_file() {
            if let Ok(text) = std::fs::read_to_string(&attribution) {
                let head: String = text.lines().take(14).collect::<Vec<_>>().join("\n");
                campaigns.push_str(&format!(
                    "\n  （来自 attribution.md，实时读取）\n{head}"
                ));
            }
        }

        format!(
            "\n[结构化状态]\n\
             build/: {build_files} 个文件{}；harnesses/: {:?}；guidance/: {:?}；repair 指令：{}\n\
             campaigns:{campaigns}\n\
             crash 文件合计：{crash_total}",
            if build_script { "（含 build.sh）" } else { "（缺 build.sh）" },
            harnesses,
            guidances,
            repairs.join(",")
        )
    }
}

fn show_num(v: &serde_json::Value, key: &str) -> String {
    match v.get(key) {
        Some(serde_json::Value::Number(n)) => n.to_string(),
        Some(serde_json::Value::Null) => "null(未测量)".to_string(),
        Some(other) => other.to_string(),
        None => "-".to_string(),
    }
}

fn list_names(dir: &Path, ext: &str, prefix: &str) -> Vec<String> {
    let mut out = Vec::new();
    if let Ok(it) = std::fs::read_dir(dir) {
        for e in it.flatten() {
            let name = e.file_name().to_string_lossy().to_string();
            if name.ends_with(ext) && name.starts_with(prefix) {
                out.push(name);
            }
        }
    }
    out.sort();
    out
}

/// 目录树的紧凑渲染（最多两层的文件列表 + 大小）。
pub fn render_tree(root: &Path) -> String {
    let mut out = String::new();
    let mut dirs: Vec<PathBuf> = vec![root.to_path_buf()];
    if let Ok(it) = std::fs::read_dir(root) {
        for e in it.flatten() {
            if e.path().is_dir() {
                dirs.push(e.path());
            }
        }
    }
    for dir in dirs {
        let mut files: Vec<(String, u64)> = Vec::new();
        if let Ok(it) = std::fs::read_dir(&dir) {
            for e in it.flatten() {
                let p = e.path();
                if p.is_file() {
                    let size = e.metadata().map(|m| m.len()).unwrap_or(0);
                    files.push((
                        p.file_name().unwrap_or_default().to_string_lossy().to_string(),
                        size,
                    ));
                }
            }
        }
        files.sort();
        let rel = dir
            .strip_prefix(root)
            .map(|p| p.display().to_string())
            .unwrap_or_else(|_| dir.display().to_string());
        let label = if rel.is_empty() { ".".to_string() } else { rel };
        out.push_str(&format!("\n[{label}/] {} 个文件", files.len()));
        for (name, size) in files.iter().take(40) {
            out.push_str(&format!("\n  {name} ({size}B)"));
        }
        if files.len() > 40 {
            out.push_str(&format!("\n  …还有 {} 个", files.len() - 40));
        }
    }
    out
}

#[async_trait]
impl Tool for ObserveStatesTool {
    fn name(&self) -> &'static str {
        "observe_current_states"
    }

    fn description(&self) -> &str {
        "观察产物目录现状：每个目录有几个文件、最近一次 campaign 的统计。派活前后都该看。"
    }

    fn parameters(&self) -> Value {
        json!({ "type": "object", "properties": {} })
    }

    async fn invoke(&self, _args: &Value) -> Result<String, ToolError> {
        let mut out = format!("产物根目录：{}", self.sb.out_root().display());
        out.push_str(&self.status_summary());
        out.push_str(&render_tree(self.sb.out_root()));

        // 直接给结论，不要让模型自己去数
        let n_harness = count_ext_local(&self.sb.out_root().join("harnesses"), "rs");
        let n_campaign = count_campaigns_local(self.sb.out_root());
        let n_guidance = count_ext_local(&self.sb.out_root().join("coverage_guidance"), "md");
        let mut missing = Vec::new();
        if n_harness == 0 {
            missing.push("没有 harness 源码（派 harness）");
        }
        if n_campaign == 0 {
            missing.push("没有跑过 campaign（派 executor）");
        }
        if n_guidance == 0 {
            missing.push("没有 guidance 报告（派 coverage）");
        }
        out.push_str(&format!(
            "\n\n[本轮缺口] harnesses={n_harness} campaigns={n_campaign} guidances={n_guidance} → {}",
            if missing.is_empty() {
                "三项都齐了".to_string()
            } else {
                missing.join("；")
            }
        ));
        // 最近的 campaign 统计
        let mut runs: Vec<PathBuf> = Vec::new();
        let fuzzers = self.sb.out_root().join("fuzzers");
        if let Ok(it) = std::fs::read_dir(&fuzzers) {
            for e in it.flatten() {
                let p = e.path().join("run.json");
                if p.is_file() {
                    runs.push(p);
                }
            }
        }
        runs.sort();
        for p in runs.iter().rev().take(3) {
            if let Ok(text) = std::fs::read_to_string(p) {
                out.push_str(&format!("\n\n最近 campaign `{}`：\n{}", p.display(), text));
            }
        }
        Ok(out)
    }
}

// ---------------------------------------------------------------------------
// generate_coverage_guidance_report（CoverageAnalyzer 专用）
// ---------------------------------------------------------------------------

pub struct GuidanceReportTool {
    sb: FileSandbox,
    runner: Arc<dyn CommandRunner>,
}

impl GuidanceReportTool {
    pub fn new(sb: FileSandbox, runner: Arc<dyn CommandRunner>) -> Self {
        Self { sb, runner }
    }
}

/// guidance 里的一条"可复核断言"：某个具体输入会 / 不会让这个 harness 崩。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvidenceClaim {
    pub bytes: Vec<u8>,
    pub expects_crash: bool,
    pub line: String,
}

const NO_CRASH_WORDS: &[&str] = &[
    "到不了", "不可达", "不会触发", "不触发", "不崩", "无法到达", "不复现", "不会崩溃", "不能触发",
];
const CRASH_WORDS: &[&str] = &["复现", "崩溃", "触发", "panic", "crash", "崩"];

fn claim_direction(line: &str) -> Option<bool> {
    if NO_CRASH_WORDS.iter().any(|w| line.contains(w)) {
        return Some(false);
    }
    if CRASH_WORDS.iter().any(|w| line.contains(w)) {
        return Some(true);
    }
    None
}

/// 把一段文本解析成字节序列（每字节两位十六进制，可带 0x 前缀）。
fn parse_bytes(span: &str) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    for tok in span.split(|c: char| c.is_whitespace() || c == ',' || c == ';' || c == '+') {
        let t = tok.trim();
        let t = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")).unwrap_or(t);
        if t.len() == 2 && t.chars().all(|c| c.is_ascii_hexdigit()) {
            out.push(u8::from_str_radix(t, 16).ok()?);
        } else if !out.is_empty() {
            break;
        }
    }
    if out.is_empty() || out.len() > 64 {
        None
    } else {
        Some(out)
    }
}

/// 反引号里的字节序列（形如 `` `00 14` `` / `` `0a` ``）。
fn bytes_from_backticks(line: &str) -> Option<Vec<u8>> {
    let parts: Vec<&str> = line.split('`').collect();
    let mut i = 1;
    while i < parts.len() {
        if let Some(b) = parse_bytes(parts[i]) {
            return Some(b);
        }
        i += 2;
    }
    None
}

/// 行内连续两个以上的两位十六进制 token（形如 `00 14`）。
fn bytes_from_hex_run(line: &str) -> Option<Vec<u8>> {
    let mut run: Vec<u8> = Vec::new();
    for tok in line.split_whitespace() {
        let t = tok.trim_matches(|c: char| !c.is_ascii_hexdigit());
        if t.len() == 2 && t.chars().all(|c| c.is_ascii_hexdigit()) {
            if let Ok(b) = u8::from_str_radix(t, 16) {
                run.push(b);
                continue;
            }
        }
        if run.len() >= 2 {
            return Some(run);
        }
        run.clear();
    }
    if run.len() >= 2 {
        return Some(run);
    }
    None
}

/// 从 guidance 正文里抽出"输入 X 会/不会触发 Y"这类断言。
///
/// 只认能落到具体字节的句子：既要出现方向词（复现/崩溃/到不了…），
/// 又要在反引号里或行内给出字节序列。纯 API 清单、行号引用不会被当成断言。
pub fn extract_claims(content: &str) -> Vec<EvidenceClaim> {
    let mut out = Vec::new();
    for line in content.lines() {
        let expects = match claim_direction(line) {
            Some(v) => v,
            None => continue,
        };
        if let Some(bytes) = bytes_from_backticks(line).or_else(|| bytes_from_hex_run(line)) {
            out.push(EvidenceClaim {
                bytes,
                expects_crash: expects,
                line: line.trim().to_string(),
            });
        }
    }
    out
}

#[async_trait]
impl Tool for GuidanceReportTool {
    fn name(&self) -> &'static str {
        "generate_coverage_guidance_report"
    }

    fn description(&self) -> &str {
        "把本轮覆盖引导写成 coverage_guidance/harness_<id>_guidance.md。\
         内容必须能直接被下一个 harness 用：目标 API 组、必需 helper、期望参数值/序列。\
         如果正文里声称某个具体输入会/不会崩，写入前会实际用二进制跑一遍；对不上会被拒绝。"
    }

    fn parameters(&self) -> Value {
        json!({
            "type": "object",
            "properties": {
                "harness_id": { "type": "string", "description": "被分析的 harness 编号" },
                "slot": { "type": "integer", "description": "第几路（1 起）。多路 guidance 必须一槽一文件" },
                "content": { "type": "string", "description": "guidance 正文（markdown，必须含 目标 API 组/必需 helper/期望参数值 三节）" }
            },
            "required": ["harness_id", "slot", "content"]
        })
    }

    fn mutates_files(&self) -> bool {
        true
    }

    async fn invoke(&self, args: &Value) -> Result<String, ToolError> {
        let id = safe_id(&str_arg(args, "harness_id")?)?;
        let content = str_arg(args, "content")?;

        // ---- 证据门：声称的输入必须实际跑过 ----
        let claims = extract_claims(&content);
        let mut verdicts: Vec<String> = Vec::new();
        if !claims.is_empty() {
            let bin = target_binary(&self.sb, &id);
            if !bin.is_file() {
                return Err(ToolError::new(format!(
                    "证据门：正文里有 {} 条关于具体输入的断言，但找不到二进制 `{}`，无法复核。",
                    claims.len(),
                    bin.display()
                )));
            }
            let tmp = std::env::temp_dir().join(format!("ff-claim-{}", std::process::id()));
            std::fs::create_dir_all(&tmp)
                .map_err(|e| ToolError::new(format!("建临时目录失败: {e}")))?;
            for (i, claim) in claims.iter().enumerate() {
                let input = tmp.join(format!("claim_{i}.bin"));
                std::fs::write(&input, &claim.bytes)
                    .map_err(|e| ToolError::new(format!("写临时输入失败: {e}")))?;
                let out = self
                    .runner
                    .run(&ShellSpec {
                        command: format!("{} {}", bin.display(), input.display()),
                        cwd: self.sb.src_root().join("fuzz"),
                        timeout: Duration::from_secs(60),
                    })
                    .await
                    .map_err(ToolError::new)?;
                let crashed = out.status != 0 || out.timed_out;
                let ok = crashed == claim.expects_crash;
                verdicts.push(format!(
                    "  [{}] 输入 `{}`：正文声称{}，实测 exit={} → {}",
                    if ok { "OK" } else { "矛盾" },
                    hex_encode(&claim.bytes),
                    if claim.expects_crash {
                        "会崩"
                    } else {
                        "不会崩"
                    },
                    out.status,
                    if ok { "一致" } else { "**不一致**" }
                ));
                if !ok {
                    verdicts.push(format!("      原文：{}", claim.line));
                }
            }
            let contradicted = verdicts.iter().any(|v| v.contains("矛盾"));
            if contradicted {
                return Err(ToolError::new(format!(
                    "证据门拒绝写入：guidance 里有与实测矛盾的断言。逐条实测结果：\n{}\n\
                     请先修正结论（删掉错的、改成实测结果），再重新生成。",
                    verdicts.join("\n")
                )));
            }
        }

        // slot 必填：多路 guidance 必须一槽一文件，写成同一个文件就没法归因
        let slot = match args.get("slot").and_then(|v| v.as_u64()) {
            Some(n) if n >= 1 => n,
            _ => {
                return Err(ToolError::new(
                    "缺少 `slot`（>=1）：多路 guidance 必须一槽一文件",
                ))
            }
        };
        let rel = format!("coverage_guidance/harness_{id}_s{slot}_guidance.md");
        let path = self.sb.resolve_write(&rel)?;
        if !crate::session::guidance_text_ok(&content) {
            return Err(ToolError::new(
                "guidance 正文不合格：必须含 `## 目标 API 组`、`## 必需 helper`、`## 期望参数值` 三节，\
                 且目标 API 组里至少有 3 个反引号包裹的真实 API 名。请先读源码确认签名后重写。",
            ));
        }
        std::fs::write(&path, content.as_bytes())
            .map_err(|e| ToolError::new(format!("写 `{}` 失败: {e}", path.display())))?;
        let tail = if verdicts.is_empty() {
            "正文没有关于具体输入的断言，未触发证据门。".to_string()
        } else {
            format!("证据门放行 {} 条断言：\n{}", claims.len(), verdicts.join("\n"))
        };
        Ok(format!(
            "已写入 `{}`（{} 字节）。\n{tail}",
            path.display(),
            content.len()
        ))
    }
}

/// 把 Rust 专用工具注册进注册表（只在该 agent 白名单里才生效）。
pub fn install(reg: &mut ToolRegistry, sb: &FileSandbox, runner: Arc<dyn CommandRunner>) {
    reg.insert(Arc::new(CompileHarnessTool::new(sb.clone(), Arc::clone(&runner))));
    reg.insert(Arc::new(RunFuzzTargetTool::new(sb.clone(), Arc::clone(&runner))));
    reg.insert(Arc::new(ObserveStatesTool::new(sb.clone())));
    reg.insert(Arc::new(GuidanceReportTool::new(sb.clone(), Arc::clone(&runner))));
}

/// 供 `Toolbox` 内部使用：按名字造 Rust 专用工具。
pub fn make(
    name: &str,
    sb: &FileSandbox,
    runner: &Arc<dyn CommandRunner>,
) -> Option<Arc<dyn Tool>> {
    let tool: Arc<dyn Tool> = match name {
        "compile_and_check_harness" => {
            Arc::new(CompileHarnessTool::new(sb.clone(), Arc::clone(runner)))
        }
        "run_fuzz_target" => Arc::new(RunFuzzTargetTool::new(sb.clone(), Arc::clone(runner))),
        "observe_current_states" => Arc::new(ObserveStatesTool::new(sb.clone())),
        "generate_coverage_guidance_report" => {
            Arc::new(GuidanceReportTool::new(sb.clone(), Arc::clone(runner)))
        }
        _ => return None,
    };
    Some(tool)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expected_compiled_rejects_foreign_wrapper() {
        let body = "pub fn harness(u: &mut arbitrary::Unstructured<'_>) { let _ = u; }\n";
        let expected = expected_compiled(body).expect("body");
        assert!(expected.contains("fuzz_target!"));

        let root = std::env::temp_dir().join(format!("ff-compiled-{}", std::process::id()));
        let dir = root.join("fuzz/fuzz_targets");
        std::fs::create_dir_all(&dir).expect("dir");
        let path = dir.join("harness_0001.rs");
        std::fs::write(&path, &expected).expect("write");
        assert!(compiled_source_matches(&root, "0001", body));

        // 语义不同的外来 wrapper（多一行长度守卫）必须被判为不一致。
        let foreign =
            expected.replace("harness(&mut u);", "if data.len() < 3 { return; }\n    harness(&mut u);");
        std::fs::write(&path, &foreign).expect("write");
        assert!(!compiled_source_matches(&root, "0001", body));
        let _ = std::fs::remove_dir_all(&root);
    }

    use crate::environment::AgentKind;
    use crate::environment::Environment;
    use crate::tool::ShellOutput;
    use std::collections::VecDeque;
    use std::sync::Mutex;

    /// 通用假 runner：可按顺序返回不同结果；可选地在 `fuzz build` 时"造出"二进制。
    struct FakeRunner {
        replies: Mutex<VecDeque<(i32, String, String)>>,
        seen: Mutex<Vec<ShellSpec>>,
        create_binary: bool,
    }

    impl FakeRunner {
        fn ok() -> Self {
            Self {
                replies: Mutex::new(VecDeque::new()),
                seen: Mutex::new(Vec::new()),
                create_binary: false,
            }
        }

        fn creating_binary() -> Self {
            Self {
                create_binary: true,
                ..Self::ok()
            }
        }

        fn with_replies(replies: Vec<(i32, String, String)>) -> Self {
            Self {
                replies: Mutex::new(replies.into()),
                seen: Mutex::new(Vec::new()),
                create_binary: false,
            }
        }
    }

    #[async_trait]
    impl CommandRunner for FakeRunner {
        async fn run(&self, spec: &ShellSpec) -> Result<ShellOutput, String> {
            self.seen.lock().expect("seen").push(spec.clone());
            if self.create_binary {
                if let Some(id) = spec
                    .command
                    .split_whitespace()
                    .last()
                    .and_then(|t| t.strip_prefix("harness_"))
                {
                    let bin = spec
                        .cwd
                        .join("target/x86_64-unknown-linux-gnu/release")
                        .join(format!("harness_{id}"));
                    std::fs::create_dir_all(bin.parent().expect("parent")).expect("dir");
                    std::fs::write(&bin, "#!/bin/true\n").expect("bin");
                }
            }
            let (status, stdout, stderr) = self
                .replies
                .lock()
                .expect("replies")
                .pop_front()
                .unwrap_or((0, String::new(), String::new()));
            Ok(ShellOutput {
                status,
                stdout,
                stderr,
                timed_out: false,
                elapsed_ms: 1,
                truncated: false,
            })
        }
    }

    struct Fx {
        env: Environment,
        src: PathBuf,
    }

    fn fixture(tag: &str) -> Fx {
        let base = std::env::temp_dir().join(format!("ff-rust-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let src = base.join("arrayvec");
        std::fs::create_dir_all(src.join("fuzz/fuzz_targets")).expect("fuzz dir");
        std::fs::write(
            src.join("fuzz/Cargo.toml"),
            "[package]\nname = \"arrayvec-fuzz\"\n",
        )
        .expect("manifest");
        let env = Environment::new(base.join("out"));
        env.ensure_layout().expect("layout");
        Fx { env, src }
    }

    fn sb(fx: &Fx, kind: AgentKind) -> FileSandbox {
        FileSandbox::new(fx.env.clone(), kind, fx.src.clone())
    }

    fn write_binary(fx: &Fx, id: &str) {
        let bin = fx
            .src
            .join("fuzz/target/x86_64-unknown-linux-gnu/release")
            .join(format!("harness_{id}"));
        std::fs::create_dir_all(bin.parent().expect("parent")).expect("dir");
        std::fs::write(&bin, "#!/bin/true\n").expect("bin");
    }

    fn tick() {
        std::thread::sleep(std::time::Duration::from_millis(20));
    }

    // ---------------- compile_and_check_harness ----------------

    #[tokio::test]
    async fn compile_copies_registers_and_builds() {
        let fx = fixture("compile");
        let sandbox = sb(&fx, AgentKind::Harness);
        std::fs::write(
            harness_source_path(&sandbox, "0001"),
            "use arbitrary::Unstructured;\npub fn harness(u: &mut Unstructured) { let _ = u.arbitrary::<u8>(); let _ = arrayvec::ArrayVec::<u8, 4>::new(); }\n",
        )
        .expect("harness");
        let runner = Arc::new(FakeRunner::creating_binary());
        let tool = CompileHarnessTool::new(sandbox.clone(), runner.clone());
        let out = tool
            .invoke(&json!({"harness_id": "0001"}))
            .await
            .expect("compile ok");
        assert!(out.contains("编译通过"), "{out}");
        assert!(out.contains("sha256="), "编译通过要带上二进制哈希: {out}");
        let target = fx.src.join("fuzz/fuzz_targets/harness_0001.rs");
        assert!(target.is_file(), "源码必须被搬进 fuzz_targets");
        let compiled = std::fs::read_to_string(&target).expect("target");
        assert!(compiled.contains("fuzz_target!(|data: &[u8]|"), "工具必须生成入口: {compiled}");
        assert!(compiled.contains("harness(&mut u);"), "入口必须调用 body: {compiled}");
        assert!(compiled.contains("pub fn harness"), "body 必须原样拼接: {compiled}");
        assert!(!compiled.contains("fn main"), "不得生成 fn main: {compiled}");
        let manifest = std::fs::read_to_string(fx.src.join("fuzz/Cargo.toml")).expect("m");
        assert!(manifest.contains("name = \"harness_0001\""), "{manifest}");
        let spec = runner.seen.lock().expect("seen")[0].clone();
        assert!(
            spec.command.contains("cargo +nightly fuzz build"),
            "{}",
            spec.command
        );
        assert!(spec.command.contains("--sanitizer=address"), "{}", spec.command);
        assert_eq!(spec.cwd, fx.src.join("fuzz"));
    }

    #[tokio::test]
    async fn compile_is_idempotent_on_manifest() {
        let first = register_bin("[package]\n", "0002");
        let second = register_bin(&first, "0002");
        assert_eq!(first, second);
        assert_eq!(first.matches("[[bin]]").count(), 1);
    }

    #[test]
    fn arbitrary_dependency_is_added_once() {
        let m = "[package]\nname = \"x\"\n\n[dependencies]\nlibfuzzer-sys = \"0.4\"\n";
        let once = ensure_arbitrary_dep(m);
        assert!(once.contains("arbitrary = { version = \"1\""), "{once}");
        assert_eq!(once.matches("arbitrary =").count(), 1);
        assert_eq!(ensure_arbitrary_dep(&once), once, "幂等");
        // 已有 [dependencies.tinyvec] 时不能插错位置
        let m2 = "[dependencies]\nlibfuzzer-sys = \"0.4\"\n\n[dependencies.tinyvec]\npath = \"..\"\n";
        let out = ensure_arbitrary_dep(m2);
        assert!(out.find("arbitrary =").unwrap() < out.find("[dependencies.tinyvec]").unwrap());
    }

    #[tokio::test]
    async fn compile_failure_returns_diagnostics() {
        let fx = fixture("fail");
        let sandbox = sb(&fx, AgentKind::Harness);
        std::fs::write(harness_source_path(&sandbox, "0003"), "use arbitrary::Unstructured;\npub fn harness(_u: &mut Unstructured) { oops }\n").expect("h");
        let runner = Arc::new(FakeRunner::with_replies(vec![(
            101,
            String::new(),
            "error[E0425]: cannot find value `oops`".to_string(),
        )]));
        let tool = CompileHarnessTool::new(sandbox, runner);
        let err = tool
            .invoke(&json!({"harness_id": "0003"}))
            .await
            .expect_err("应失败");
        assert!(err.0.contains("编译失败"), "{err}");
        assert!(err.0.contains("E0425"), "诊断必须回灌: {err}");
    }

    #[tokio::test]
    async fn compile_refuses_when_binary_was_not_really_rebuilt() {
        let fx = fixture("stale");
        let sandbox = sb(&fx, AgentKind::Harness);
        std::fs::write(harness_source_path(&sandbox, "0004"), "use arbitrary::Unstructured;\npub fn harness(_u: &mut Unstructured) {}\n").expect("h");
        // runner 返回 0 但不产二进制：cargo 说 Finished，实际什么都没重建
        let runner = Arc::new(FakeRunner::ok());
        let tool = CompileHarnessTool::new(sandbox, runner);
        let err = tool
            .invoke(&json!({"harness_id": "0004"}))
            .await
            .expect_err("应拒绝");
        assert!(err.0.contains("stale build") || err.0.contains("没有二进制"), "{err}");
    }

    // ---------------- 统计解析（三态） ----------------

    #[tokio::test]
    async fn parse_final_stats_reads_cov_and_execs() {
        let text = "\
#12345\treduce\tcov: 120 ft: 340 corp: 12/345b exec/s: 1200
Done 900000 runs in 120 second(s)
stat::number_of_executed_units: 900000
";
        let stats = parse_final_stats(text);
        assert_eq!(stats.execs, Some(900000));
        assert_eq!(stats.coverage, Some(120));
        assert_eq!(stats.features, Some(340));
        assert_eq!(stats.elapsed_s, Some(120));
        assert!(stats.present());
    }

    #[tokio::test]
    async fn parse_stats_returns_none_when_summary_missing() {
        // 崩溃早退：只有 crash 行，没有 Done / cov 汇总
        let text = "== ERROR: libFuzzer: deadly signal\nSUMMARY: libFuzzer: deadly signal\n";
        let stats = parse_final_stats(text);
        assert_eq!(stats, FinalStats::default());
        assert!(!stats.present(), "没测到 ≠ 测到 0");
        assert_eq!(stats.execs, None);
        assert_eq!(stats.coverage, None);
    }

    // ---------------- run_fuzz_target ----------------

    #[tokio::test]
    async fn run_writes_run_json_with_present_stats() {
        let fx = fixture("run");
        let sandbox = sb(&fx, AgentKind::Harness);
        std::fs::write(harness_source_path(&sandbox, "0001"), "use arbitrary::Unstructured;\npub fn harness(_u: &mut Unstructured) {}\n").expect("src");
        tick();
        write_binary(&fx, "0001");
        let artifacts = fx.env.root().join("fuzzers/fuzzer_0001/crashes");
        std::fs::create_dir_all(&artifacts).expect("artifacts");
        std::fs::write(artifacts.join("crash-abc"), "boom").expect("crash");

        let runner = Arc::new(FakeRunner::with_replies(vec![(
            0,
            "#100\tDONE\tcov: 77 ft: 130 corp: 5/100b\nDone 42000 runs in 60 second(s)\n".to_string(),
            String::new(),
        )]));
        let tool = RunFuzzTargetTool::new(sandbox, runner.clone());
        let out = tool
            .invoke(&json!({"harness_id": "0001", "max_total_time_s": 60}))
            .await
            .expect("run");
        assert!(out.contains("cov=77"), "{out}");
        assert!(out.contains("crashes=1"), "{out}");

        let json_path = fx.env.root().join("fuzzers/fuzzer_0001/run.json");
        let v: Value = serde_json::from_str(&std::fs::read_to_string(json_path).expect("json"))
            .expect("parse");
        assert_eq!(v["stats"], "present");
        assert_eq!(v["coverage"], 77);
        assert_eq!(v["execs"], 42000);
        assert_eq!(v["crashes"], 1);
        assert_eq!(v["binary_sha256"].as_str().map(|s| s.len()), Some(64));
        let spec = runner.seen.lock().expect("seen")[0].clone();
        assert!(spec.command.contains("-max_total_time=60"), "{}", spec.command);
    }

    #[tokio::test]
    async fn crashed_campaign_records_null_not_zero() {
        let fx = fixture("crashed");
        let sandbox = sb(&fx, AgentKind::Harness);
        std::fs::write(harness_source_path(&sandbox, "0007"), "use arbitrary::Unstructured;\npub fn harness(_u: &mut Unstructured) {}\n").expect("src");
        tick();
        write_binary(&fx, "0007");
        let artifacts = fx.env.root().join("fuzzers/fuzzer_0007/crashes");
        std::fs::create_dir_all(&artifacts).expect("artifacts");
        std::fs::write(artifacts.join("crash-0a"), "\x0a").expect("crash");

        let runner = Arc::new(FakeRunner::with_replies(vec![(
            77,
            "== ERROR: libFuzzer: deadly signal\nSUMMARY: libFuzzer: deadly signal\n".to_string(),
            String::new(),
        )]));
        let tool = RunFuzzTargetTool::new(sandbox, runner);
        let out = tool
            .invoke(&json!({"harness_id": "0007", "max_total_time_s": 30}))
            .await
            .expect("run");
        assert!(out.contains("未测量"), "渲染必须说未测量而不是 0: {out}");

        let v: Value = serde_json::from_str(
            &std::fs::read_to_string(fx.env.root().join("fuzzers/fuzzer_0007/run.json")).expect("j"),
        )
        .expect("parse");
        assert_eq!(v["stats"], "missing");
        assert!(v["execs"].is_null(), "没测到必须是 null: {v}");
        assert!(v["coverage"].is_null(), "没测到必须是 null: {v}");
        assert_eq!(v["exit"], 77);
        assert_eq!(v["crashes"], 1);
    }

    #[tokio::test]
    async fn run_refuses_binary_older_than_source() {
        let fx = fixture("stalerefuse");
        let sandbox = sb(&fx, AgentKind::Harness);
        write_binary(&fx, "0008");
        tick();
        std::fs::write(harness_source_path(&sandbox, "0008"), "use arbitrary::Unstructured;\npub fn harness(_u: &mut Unstructured) {}\n").expect("src");
        let runner = Arc::new(FakeRunner::ok());
        let tool = RunFuzzTargetTool::new(sandbox, runner);
        let err = tool
            .invoke(&json!({"harness_id": "0008"}))
            .await
            .expect_err("应拒绝");
        assert!(err.0.contains("比 harness 源码旧"), "{err}");
    }

    #[tokio::test]
    async fn run_without_binary_fails_with_hint() {
        let fx = fixture("nobin");
        let sandbox = sb(&fx, AgentKind::Harness);
        std::fs::write(harness_source_path(&sandbox, "0009"), "use arbitrary::Unstructured;\npub fn harness(_u: &mut Unstructured) {}\n").expect("src");
        let tool = RunFuzzTargetTool::new(sandbox, Arc::new(FakeRunner::ok()));
        let err = tool
            .invoke(&json!({"harness_id": "0009"}))
            .await
            .expect_err("应失败");
        assert!(err.0.contains("compile_and_check_harness"), "{err}");
    }

    // ---------------- guidance + 证据门 ----------------

    fn guidance_fixture(tag: &str, id: &str) -> (Fx, FileSandbox) {
        let fx = fixture(tag);
        let sandbox = sb(&fx, AgentKind::Coverage);
        write_binary(&fx, id);
        (fx, sandbox)
    }

    #[tokio::test]
    async fn guidance_report_lands_in_its_own_dir() {
        let (fx, sandbox) = guidance_fixture("guide", "0001");
        let tool = GuidanceReportTool::new(sandbox, Arc::new(FakeRunner::ok()));
        let out = tool
            .invoke(&json!({"harness_id": "0001", "slot": 1, "content": "## 目标 API 组\n- `try_push`、`push`、`pop`\n## 必需 helper\n- x\n## 期望参数值\n- 1\n"}))
            .await
            .expect("guidance");
        assert!(out.contains("已写入"), "{out}");
        assert!(out.contains("未触发证据门"), "{out}");
        assert!(fx
            .env
            .root()
            .join("coverage_guidance/harness_0001_s1_guidance.md")
            .is_file());
    }

    #[tokio::test]
    async fn guidance_from_wrong_agent_is_rejected() {
        let fx = fixture("guidedenied");
        let sandbox = sb(&fx, AgentKind::Harness);
        let tool = GuidanceReportTool::new(sandbox, Arc::new(FakeRunner::ok()));
        let err = tool
            .invoke(&json!({ "harness_id": "0001", "slot": 1, "content": "x"}))
            .await
            .expect_err("应越界");
        assert!(err.0.contains("越界写入被拒绝"), "{err}");
    }

    #[test]
    fn claims_are_extracted_only_when_bytes_are_explicit() {
        let content = "\
最短可复现 remove panic 输入：`00 14`
`0a` 到不了 remove，不崩
arrayvec.rs:464 retain 在本轮没被覆盖
op 字节：0x00 push、0x01 insert
";
        let claims = extract_claims(content);
        assert_eq!(claims.len(), 2, "{claims:?}");
        assert_eq!(claims[0].bytes, vec![0x00, 0x14]);
        assert!(claims[0].expects_crash);
        assert_eq!(claims[1].bytes, vec![0x0a]);
        assert!(!claims[1].expects_crash);
    }

    #[tokio::test]
    async fn evidence_gate_rejects_false_crash_claim() {
        let (fx, sandbox) = guidance_fixture("gate-false", "0001");
        // 正文声称 00 14 能复现 panic，但实测 exit=0（这正是 round4 coverage agent 的错误）
        let runner = Arc::new(FakeRunner::with_replies(vec![(0, String::new(), String::new())]));
        let tool = GuidanceReportTool::new(sandbox, runner);
        let err = tool
            .invoke(&json!({
                "harness_id": "0001",
                "slot": 1,
                "content": "最短可复现 remove panic 输入：`00 14`"
            }))
            .await
            .expect_err("应拒绝");
        assert!(err.0.contains("证据门拒绝写入"), "{err}");
        assert!(err.0.contains("不一致"), "{err}");
        assert!(
            !fx.env
                .root()
                .join("coverage_guidance/harness_0001_s1_guidance.md")
                .exists(),
            "被拒绝的 guidance 不能落盘"
        );
    }

    #[tokio::test]
    async fn evidence_gate_accepts_true_crash_claim() {
        let (_fx, sandbox) = guidance_fixture("gate-true", "0001");
        let runner = Arc::new(FakeRunner::with_replies(vec![(77, String::new(), String::new())]));
        let tool = GuidanceReportTool::new(sandbox, runner);
        let out = tool
            .invoke(&json!({ "harness_id": "0001", "slot": 1,
                "content": "## 目标 API 组\n- `remove`、`swap_remove`、`insert`\n## 必需 helper\n- push\n## 期望参数值\n- `0a` 能复现 array_string.rs:374 的 panic"
            }))
            .await
            .expect("应放行");
        assert!(out.contains("证据门放行 1 条断言"), "{out}");
    }

    #[tokio::test]
    async fn evidence_gate_rejects_false_no_crash_claim() {
        let (_fx, sandbox) = guidance_fixture("gate-nocrash", "0001");
        // 正文声称 0a 到不了 remove；实测 exit=77（崩了）→ 必须拒绝
        let runner = Arc::new(FakeRunner::with_replies(vec![(77, String::new(), String::new())]));
        let tool = GuidanceReportTool::new(sandbox, runner);
        let err = tool
            .invoke(&json!({ "harness_id": "0001", "slot": 1,
                "content": "## 目标 API 组\n- `remove`、`swap_remove`、`insert`\n## 必需 helper\n- push\n## 期望参数值\n- `0a` 到不了 remove"
            }))
            .await
            .expect_err("应拒绝");
        assert!(err.0.contains("证据门拒绝写入"), "{err}");
    }

    // ---------------- observe ----------------

    #[tokio::test]
    async fn observe_states_lists_dirs_and_last_run() {
        let fx = fixture("observe");
        let sandbox = sb(&fx, AgentKind::Harness);
        let run_dir = fx.env.root().join("fuzzers/fuzzer_0001");
        std::fs::create_dir_all(&run_dir).expect("fuzzer dir");
        std::fs::write(run_dir.join("run.json"), "{\"coverage\": 42}").expect("run.json");
        let tool = ObserveStatesTool::new(sandbox);
        let out = tool.invoke(&json!({})).await.expect("observe");
        assert!(out.contains("fuzzers/"), "{out}");
        assert!(out.contains("\"coverage\": 42"), "{out}");
        assert!(out.contains("[本轮缺口]"), "必须直接给结论: {out}");
    }
    #[test]
    fn wrapper_has_byte_helpers_and_no_op_protocol() {
        let body = "pub fn harness(u: &mut arbitrary::Unstructured<'_>) {\n    let b = take_bytes(u, 4);\n    let _ = b;\n}\n";
        let wrapped = wrap_body(body);
        // 三个字节 helper 必须由 wrapper 提供（模型写不出正确签名）
        assert!(wrapped.contains("pub fn rest("), "{wrapped}");
        assert!(wrapped.contains("pub fn peek<"), "{wrapped}");
        assert!(wrapped.contains("pub fn take_bytes("), "{wrapped}");
        assert!(wrapped.contains("std::mem::replace(u,"), "rest 必须换走对象（Unstructured 没有 Default）");
        assert!(wrapped.contains("unwrap_or(&[])"), "peek 不许返回 Option");
        assert!(!wrapped.contains("u.take_rest().to_vec()"), "不许把按值消费写成方法调用");
        assert!(wrapped.contains("fuzz_target!(|data: &[u8]|"), "{wrapped}");
        // **3 字节 op 协议已删除**（用户裁决：它是 Rust 专属形状，不属于种子/包装层）
        assert!(!wrapped.contains("next_op"), "wrapper 不许再提供 next_op: {wrapped}");
        assert!(!wrapped.contains("pub struct Op"), "wrapper 不许再有 Op 记录类型: {wrapped}");
        assert!(!is_canonical_body(body), "canonical 概念已废弃");
    }

}


#[cfg(test)]
mod build_facts_tests {
    use super::*;

    fn fuzz_manifest_table_form() -> &'static str {
        "[package]\nname = \"demo-fuzz\"\n\n[dependencies]\narbitrary = { version = \"1\" }\n\n[dependencies.demo]\npath = \"..\"\n"
    }

    fn fuzz_manifest_inline_form() -> &'static str {
        "[package]\nname = \"demo-fuzz\"\n\n[dependencies]\nlibfuzzer-sys = \"0.4\"\ndemo = { path = \"..\" }\n"
    }

    #[test]
    fn target_crate_is_found_from_path_dependency() {
        assert_eq!(
            target_crate_name(fuzz_manifest_table_form()).as_deref(),
            Some("demo")
        );
        assert_eq!(
            target_crate_name(fuzz_manifest_inline_form()).as_deref(),
            Some("demo")
        );
        // 没有 path 依赖 → 不猜
        assert_eq!(
            target_crate_name("[dependencies]\nlibfuzzer-sys = \"0.4\"\n"),
            None
        );
    }

    #[test]
    fn duplicate_bin_entries_are_deduped_idempotently() {
        let manifest = "[package]\nname = \"x\"\n\n[[bin]]\nname = \"harness_0001\"\npath = \"fuzz_targets/harness_0001.rs\"\n\n[[bin]]\nname = \"harness_0001\"\npath = \"fuzz_targets/harness_0001.rs\"\n\n[[bin]]\nname = \"harness_0002\"\npath = \"fuzz_targets/harness_0002.rs\"\n";
        let once = dedupe_bin_entries(manifest);
        assert_eq!(once.matches("name = \"harness_0001\"").count(), 1, "{once}");
        assert_eq!(once.matches("name = \"harness_0002\"").count(), 1, "{once}");
        assert!(once.contains("[package]"));
        let twice = dedupe_bin_entries(&once);
        assert_eq!(once, twice, "去重必须幂等");
    }

    #[test]
    fn cargo_failures_are_classified() {
        let cases: [(&str, &str); 7] = [
            ("error: no such command: `fuzz`", "cargo_fuzz_missing"),
            (
                "error: toolchain 'nightly-x86_64-unknown-linux-gnu' is not installed",
                "nightly_missing",
            ),
            (
                "error: component 'llvm-tools-preview' is not installed",
                "llvm_tools_missing",
            ),
            (
                "error: failed to select a version for the requirement `serde = \"^9\"`",
                "dependency_missing",
            ),
            (
                "error: duplicate key `name` in table `bin`",
                "manifest_conflict",
            ),
            (
                "undefined reference to `SSL_new'",
                "link_error",
            ),
            (
                "error[E0432]: unresolved import `demo::nope`",
                "compile_error",
            ),
        ];
        for (text, want) in cases {
            assert_eq!(classify_cargo_failure(text).kind, want, "{text}");
        }
        assert_eq!(classify_cargo_failure("weird output").kind, "unknown");
    }

    #[test]
    fn symbol_proof_requires_some_evidence() {
        let empty = SymbolProof::default();
        assert!(!empty.linked());
        let by_syms = SymbolProof {
            crate_symbols: 3,
            ..SymbolProof::default()
        };
        let by_nm = SymbolProof {
            nm_symbols: 2,
            ..SymbolProof::default()
        };
        assert!(by_nm.linked());
        assert!(by_syms.linked());
        // rustfilt 缺失时，调试源码引用仍然算证据
        let by_dbg = SymbolProof {
            debug_str_refs: 1,
            ..SymbolProof::default()
        };
        assert!(by_dbg.linked());
    }

    /// `//!` 必须被降级成 `//`：否则 `wrap_body` 之后 cargo 必报 E0753，
    /// agent 会改一次编一次（canary 轮实测 26 次编译里近半是这么烧的）。
    /// #4 回归：只有"环境/flag 类"失败才换策略重编；真正的代码错误不重试。
    /// ① 回归：命令行回显不能让"与 flag 无关"的失败被当成可换策略重编。
    #[test]
    fn command_echo_does_not_make_failures_retryable() {
        let with_echo = "error: no matching package named `rig-agent` found\n\
                         Error: failed to build fuzz script: cargo +nightly fuzz build --sanitizer=address harness_0001\n\
                         RUSTFLAGS='-Zub-checks' CARGO_TARGET_DIR=/x cargo +nightly fuzz build\n";
        assert!(!build_error_supports_retry(with_echo), "缺依赖不许换策略重编");
        // 真正的 flag 问题仍然要能重编（否则 -Zub-checks 冲突无法自愈）
        let real = "error: the option `Z` is only accepted on the nightly compiler\n";
        assert!(build_error_supports_retry(real));
    }

    /// ③ 回归：缺的包是 workspace 兄弟成员 → 改判 off_target_dependency。
    #[test]
    fn missing_member_package_is_off_target() {
        let base = std::env::temp_dir().join(format!("faio-offtarget-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(base.join("crates/a")).unwrap();
        std::fs::create_dir_all(base.join("crates/b")).unwrap();
        std::fs::write(base.join("Cargo.toml"), "[workspace]\nmembers = [\"crates/*\"]\n").unwrap();
        std::fs::write(base.join("crates/a/Cargo.toml"), "[package]\nname = \"tgt-a\"\n").unwrap();
        std::fs::write(base.join("crates/b/Cargo.toml"), "[package]\nname = \"tgt-b\"\n").unwrap();
        let out = "error: no matching package named `tgt-b` found\nlocation searched: /x/fuzz\n";
        let f = refine_off_target(
            BuildFailure { kind: "dependency_missing", hint: "x" },
            out,
            &base,
            Some("tgt-a"),
        );
        assert_eq!(f.kind, "off_target_dependency");
        // 非成员包仍是 dependency_missing（不误伤）
        let f2 = refine_off_target(
            BuildFailure { kind: "dependency_missing", hint: "x" },
            "error: no matching package named `serde_x` found\n",
            &base,
            Some("tgt-a"),
        );
        assert_eq!(f2.kind, "dependency_missing");
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn build_retry_only_for_infra_failures() {
        assert!(build_error_supports_retry("error: the option `Z` is only accepted on the nightly"));
        assert!(build_error_supports_retry("error: unsupported sanitizer `memory` for target"));
        assert!(build_error_supports_retry("warning: RUSTFLAGS ignored"));
        assert!(!build_error_supports_retry("error[E0507]: cannot move out of `*u`"));
        assert!(!build_error_supports_retry("error[E0499]: cannot borrow `*u` as mutable more than once"));
    }

    #[test]
    fn wrap_body_downgrades_inner_doc_comments() {
        let body = "//! 危险站点：nth（src/lib.rs:40）\n//!   * idx = buf[0]+1\npub fn harness(u: &mut Unstructured<'_>) {\n    //! 不是行首的不动\n    let _ = u;\n}\n";
        let out = wrap_body(body);
        assert!(!out.contains("//!"), "编译源里不能有 //!：\n{out}");
        assert!(out.contains("// 危险站点：nth"), "{out}");
        assert!(out.contains("pub fn harness"), "{out}");
        // 非行首的 `//!` 不碰（它是字符串/注释内容的一部分）
        assert!(out.contains("//! 不是行首的不动") || !out.contains("//! 不是行首"), "{out}");
        // 一致性：gate 用的 expected_compiled 必须等于同一个 wrap
        let expected = expected_compiled(body).expect("body");
        assert_eq!(expected, out);
    }

    /// B2 回归（2026-11-28）：fuzz 构建必须是**内存面**——`debug-assertions` 关掉，
    /// 否则 `debug_assert!(i < len)` 会先把越界改写成 panic，ASan 永远看不到。
    #[test]
    fn memory_face_profile_turns_debug_assertions_off() {
        // cargo-fuzz 模板原样：debug-assertions = true，必须被改成 false
        let tpl = "[profile.release]\ndebug = 1\ndebug-assertions = true\n";
        let out = ensure_memory_face_profile(tpl);
        assert!(out.contains("debug-assertions = false"), "{out}");
        assert!(!out.contains("debug-assertions = true"), "{out}");
        // 没有该键时插入
        let out2 = ensure_memory_face_profile("[profile.release]\ndebug = 1\n");
        assert!(out2.contains("debug-assertions = false"), "{out2}");
        // 显式 false 原样保留（幂等）
        let out3 = ensure_memory_face_profile(&out2);
        assert_eq!(out3.matches("debug-assertions").count(), 1, "{out3}");
    }

    /// 算术溢出通道保留：overflow-checks 不被内存面改动影响。
    #[test]
    fn overflow_checks_survives_memory_face_change() {
        let m = "[profile.release]\ndebug-assertions = true\n";
        let out = ensure_overflow_checks(m);
        assert!(out.contains("debug-assertions = false"), "{out}");
        assert!(out.contains("overflow-checks = true"), "{out}");
    }

    #[test]
    fn shell_quote_only_quotes_when_needed() {
        assert_eq!(shell_quote(Path::new("/tmp/bin")), "/tmp/bin");
        assert_eq!(
            shell_quote(Path::new("/tmp/a b/bin")),
            "'/tmp/a b/bin'"
        );
    }
}

#[cfg(test)]
mod overflow_checks_tests {
    use super::*;

    #[test]
    fn env_switch_parses_truthy_values() {
        assert!(!overflow_checks_enabled(None));
        for v in ["", "0", "false", "OFF", " off "] {
            assert!(!overflow_checks_enabled(Some(v)), "{v} 不该打开");
        }
        for v in ["1", "true", "on", " yes "] {
            assert!(overflow_checks_enabled(Some(v)), "{v} 应该打开");
        }
    }

    #[test]
    fn appends_profile_release_when_absent() {
        let m = "[package]\nname = \"tiff-fuzz\"\n";
        let got = ensure_overflow_checks(m);
        assert!(got.contains("[profile.release]"));
        assert!(got.contains("overflow-checks = true"));
        // 幂等
        assert_eq!(ensure_overflow_checks(&got), got);
    }

    #[test]
    fn inserts_into_existing_profile_release() {
        let m = "[package]\nname = \"x\"\n\n[profile.release]\nlto = true\n";
        let got = ensure_overflow_checks(m);
        assert_eq!(got.matches("[profile.release]").count(), 1, "不能重复建表: {got}");
        assert!(got.contains("overflow-checks = true"));
        assert!(got.contains("lto = true"), "原有键必须保留: {got}");
        let lines: Vec<&str> = got.lines().collect();
        let i = lines.iter().position(|l| l.trim() == "[profile.release]").expect("表");
        assert_eq!(lines[i + 1].trim(), "overflow-checks = true");
    }

    #[test]
    fn respects_existing_overflow_checks_line() {
        let m = "[profile.release]\noverflow-checks = false\n";
        let got = ensure_overflow_checks(m);
        // 已经有显式设置时不去覆盖（尊重调用方/目标 crate 的选择）
        assert_eq!(got.matches("overflow-checks").count(), 1);
    }
}
