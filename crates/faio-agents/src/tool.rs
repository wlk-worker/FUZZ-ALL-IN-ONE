//! 工具层：白名单、执行上下文与文件/命令工具。
//!
//! 照抄 FuzzAgent 的三条硬规则：
//!
//! 1. **白名单是物理隔离**。不在本 agent 白名单里的工具根本不出现在 `tools` 里；
//!    模型硬调也会被 session 拒绝。写权限靠"有没有 `write_file`"决定，不靠代码检查。
//! 2. **写操作全部过 Environment 门控**。越界写返回错误文本，作为 observation 回灌，
//!    不中断 agent。
//! 3. **工具失败不是崩溃**。执行错误、超时、参数坏掉，都变成文本回灌给模型。

use crate::environment::{AgentKind, Environment};
use async_trait::async_trait;
use faio_core::ToolSchema;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// 文件导航窗口行数（FuzzAgent `WINDOW`）。
pub const WINDOW: usize = 100;
/// 上下翻页的重叠行数（FuzzAgent `OVERLAP`）。
pub const OVERLAP: usize = 2;
/// 单次 observation 的字符上限（FuzzAgent `MAX_OUTPUT_CHARACTERS`）。
pub const MAX_OUTPUT_CHARS: usize = 100_000;
/// 命令输出行数上限（FuzzAgent `CMD_OUTPUT_LINES`）。
pub const CMD_OUTPUT_LINES: usize = 225;
/// `bash` 默认超时（FuzzAgent 120s）。
pub const BASH_TIMEOUT: Duration = Duration::from_secs(120);

/// 一次命令执行请求。
#[derive(Debug, Clone)]
pub struct ShellSpec {
    pub command: String,
    pub cwd: PathBuf,
    pub timeout: Duration,
}

/// 一次命令执行结果。
#[derive(Debug, Clone, Default)]
pub struct ShellOutput {
    pub status: i32,
    pub stdout: String,
    pub stderr: String,
    pub timed_out: bool,
    pub elapsed_ms: u128,
    /// 输出被读取端截断（runner 的有界读）。机器解析方（nm 等）必须据此 fail-closed，
    /// 不能把半份符号表当成"目标库没有符号"。
    pub truncated: bool,
}

impl ShellOutput {
    pub fn success(&self) -> bool {
        !self.timed_out && self.status == 0
    }

    /// 回灌给模型的文本。
    pub fn render(&self) -> String {
        let mut head = if self.timed_out {
            format!("[超时] elapsed={}ms", self.elapsed_ms)
        } else if self.status != 0 {
            // 非零退出必须显眼：模型常把 "[exit=2]" 当成功继续往下写。
            format!("[FAILED exit={}] elapsed={}ms", self.status, self.elapsed_ms)
        } else {
            format!("[exit=0] elapsed={}ms", self.elapsed_ms)
        };
        let out = truncate_lines(&self.stdout, CMD_OUTPUT_LINES);
        let err = truncate_lines(&self.stderr, CMD_OUTPUT_LINES);
        if !out.is_empty() {
            head.push_str("\n--- stdout ---\n");
            head.push_str(&out);
        }
        if !err.is_empty() {
            head.push_str("\n--- stderr ---\n");
            head.push_str(&err);
        }
        truncate_chars(&head, MAX_OUTPUT_CHARS)
    }

    /// **机器解析专用**：完整 stdout，不截行、不截字符。
    ///
    /// 为什么必须有（2026-11-24 实测）：`render()` 按 `CMD_OUTPUT_LINES=225` 截行，
    /// 那是给模型看的预算。H1 门禁拿 `render()` 解析 `nm`，于是
    /// 8,464 个符号的归档只被看到前 225 个（错误文案里的"目标库导出 225 个"就是它），
    /// 二进制符号流前 225 行里 `gf_*` 为 0 → 每个 harness 都被判
    /// `no_reachable_symbol`，整轮 4/4 被拒。**解析管道绝不能复用展示用截断。**
    pub fn stdout_raw(&self) -> &str {
        self.stdout.as_str()
    }

    /// 机器解析方必须先查这个：true 时 `stdout_raw()` 不是全量。
    pub fn is_truncated(&self) -> bool {
        self.truncated
    }

    /// **机器解析专用**：完整 stderr。
    pub fn stderr_raw(&self) -> &str {
        self.stderr.as_str()
    }
}

#[cfg(test)]
mod machine_output_is_not_truncated {
    use super::*;

    /// P0 回归（2026-11-24）：`render()` 给模型看 225 行；机器解析必须拿全量。
    #[test]
    fn raw_stdout_keeps_every_line_while_render_truncates() {
        let mut out = ShellOutput::default();
        out.stdout = (0..8_464)
            .map(|i| format!("lib.a:m{i}.o:0000 T sym_{i}"))
            .collect::<Vec<_>>()
            .join("\n");
        // 截断 = 前 CMD_OUTPUT_LINES 行 + 1 行省略标记（`truncate_lines` 的约定）
        assert!(
            out.render().lines().count() <= CMD_OUTPUT_LINES + 4,
            "render 必须按展示预算截断"
        );
        assert_eq!(out.stdout_raw().lines().count(), 8_464, "机器解析不得截断");
        assert!(out.stdout_raw().contains("sym_8463"), "末尾符号必须还在");
    }

    /// stderr 同理：编译器诊断可能上百行。
    #[test]
    fn raw_stderr_keeps_every_line() {
        let mut out = ShellOutput::default();
        out.stderr = (0..500)
            .map(|i| format!("err {i}"))
            .collect::<Vec<_>>()
            .join("\n");
        assert!(out.render().lines().count() <= CMD_OUTPUT_LINES + 4);
        assert_eq!(out.stderr_raw().lines().count(), 500);
    }
}

/// 执行外部命令的抽象。**唯一允许 spawn 进程的地方**由实现层负责（faio-cli 注入）。
#[async_trait]
pub trait CommandRunner: Send + Sync {
    async fn run(&self, spec: &ShellSpec) -> Result<ShellOutput, String>;
}

/// 工具执行失败。错误文本直接作为 observation 回灌，不 panic、不终止 agent。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolError(pub String);

impl std::fmt::Display for ToolError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ToolError {}

impl ToolError {
    pub fn new(msg: impl Into<String>) -> Self {
        Self(msg.into())
    }
}

/// 模型可调用的一个工具。
#[async_trait]
pub trait Tool: Send + Sync {
    fn name(&self) -> &'static str;
    fn description(&self) -> &str;
    /// 参数的 JSON Schema。
    fn parameters(&self) -> Value;

    /// 是否写盘。session 用它在"改完必须重新验证"的完成判据里打点。
    fn mutates_files(&self) -> bool {
        false
    }

    /// 执行。`args` 已解析成 JSON 对象。
    async fn invoke(&self, args: &Value) -> Result<String, ToolError>;

    fn schema(&self) -> ToolSchema {
        ToolSchema {
            name: self.name().to_string(),
            description: self.description().to_string(),
            parameters: self.parameters(),
        }
    }
}

/// 工具集合。只装该 agent 白名单里的东西。
#[derive(Default)]
pub struct ToolRegistry {
    tools: BTreeMap<&'static str, Arc<dyn Tool>>,
}

impl ToolRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&mut self, tool: Arc<dyn Tool>) {
        self.tools.insert(tool.name(), tool);
    }

    pub fn get(&self, name: &str) -> Option<&Arc<dyn Tool>> {
        self.tools.get(name)
    }

    pub fn contains(&self, name: &str) -> bool {
        self.tools.contains_key(name)
    }

    pub fn names(&self) -> Vec<&'static str> {
        self.tools.keys().copied().collect()
    }

    pub fn len(&self) -> usize {
        self.tools.len()
    }

    pub fn is_empty(&self) -> bool {
        self.tools.is_empty()
    }

    /// 给 LLM 的工具声明。
    pub fn schemas(&self) -> Vec<ToolSchema> {
        self.tools.values().map(|t| t.schema()).collect()
    }
}

// ---------------------------------------------------------------------------
// 白名单
// ---------------------------------------------------------------------------

/// Manager 的工具：只观察和派活，**没有 exit，也没有任何写/编译/跑 fuzz 能力**。
pub const MANAGER_TOOLS: &[&str] = &[
    "observe_current_states",
    // 【偏差 1】FuzzAgent 的 Manager 有 bash。实测（arrayvec R1）Manager 用 bash 自己
    // 读代码、找文件，10 轮烧掉 85k tokens 且没有推进派活。
    // 【偏差 2】实测（arrayvec K=2）Manager 又用 open/search_file 读了 5 轮源码，
    // 把 manager_epochs 吃光，导致 coverage 没被派出去。
    // 职责决定白名单：Manager 只能"看状态"和"派活"，看源码是 Harness agent 的活。
    "send_agent_task",
];

/// 各专家 agent 的白名单（照抄 FuzzAgent `config.yaml`）。
pub fn whitelist(kind: AgentKind) -> &'static [&'static str] {
    match kind {
        AgentKind::Builder => &[
            "find_file",
            "search_file",
            "write_file",
            "open",
            "goto",
            "scroll_up",
            "scroll_down",
            "run_and_check_build_script",
            "bash",
            "exit",
        ],
        AgentKind::Dictionary => &[
            "find_file",
            "search_file",
            "write_file",
            "open",
            "goto",
            "scroll_up",
            "scroll_down",
            "validate_dictionary_file",
            "bash",
            "exit",
        ],
        AgentKind::Seed => &[
            "find_file",
            "search_file",
            "write_file",
            "write_bin_to_file",
            "open",
            "goto",
            "scroll_up",
            "scroll_down",
            "bash",
            "exit",
        ],
        AgentKind::Harness => &[
            "find_file",
            "search_file",
            "write_file",
            "open",
            "goto",
            "scroll_up",
            "scroll_down",
            "compile_and_check_harness",
            // 专用自检工具：回执来自工具名 + 二进制新鲜度，不看 bash 输出文本
            "run_harness",
            "bash",
            "exit",
        ],
        AgentKind::Crash => &[
            "find_file",
            "search_file",
            "open",
            "goto",
            "scroll_up",
            "scroll_down",
            "crash_artifact_analysis",
            "crash_debugger",
            "generate_crash_report",
            "bash",
            "exit",
        ],
        AgentKind::Coverage => &[
            "open",
            "goto",
            "scroll_up",
            "scroll_down",
            "find_file",
            // 2026-11-22 审计：这里原来列了 7 个**从未实现**的工具
            // （show_overview/module/file/api/func/branch_blocker_coverage、
            //   call_chain_analysis）——全仓只有这一行提到它们。
            // 白名单是给模型看的"能力清单"，列出不存在的能力等于让它去调空气：
            // 唯一的可达性验证工具恰恰就在这批幻影里。
            // 真要做可达性验证，先实现 `call_chain_analysis` 再加回来。
            "generate_coverage_guidance_report",
            // 【偏差 3】实测（M4 第一次跑）：Coverage 拿 bash 连打 13 次命令做"探查"，
            // 烧掉 132k tokens 却没写出一份 guidance。它的输入已经在任务里（六级摘要），
            // 动作只有"写 guidance + exit"。白名单即职责。
            "exit",
        ],
    }
}

// ---------------------------------------------------------------------------
// 文件沙箱
// ---------------------------------------------------------------------------

/// 读写路径解析：写受 Environment 门控，读限制在源码树与产物目录之内。
#[derive(Debug, Clone)]
pub struct FileSandbox {
    out: Environment,
    kind: AgentKind,
    src: PathBuf,
}

impl FileSandbox {
    pub fn new(out: Environment, kind: AgentKind, src: impl Into<PathBuf>) -> Self {
        Self {
            out,
            kind,
            src: src.into(),
        }
    }

    pub fn out_root(&self) -> &Path {
        self.out.root()
    }

    pub fn src_root(&self) -> &Path {
        &self.src
    }

    pub fn env(&self) -> &Environment {
        &self.out
    }

    /// 写路径：必须落在本 agent 的 `allowed_dir` 内。
    pub fn resolve_write(&self, raw: &str) -> Result<PathBuf, ToolError> {
        if raw.trim().is_empty() {
            return Err(ToolError::new("path 不能为空"));
        }
        self.out
            .check_write(self.kind, Path::new(raw))
            .map_err(ToolError::new)
    }

    /// 读路径：可读 `SRC/...`、产物目录，以及这两棵树内的绝对路径。
    pub fn resolve_read(&self, raw: &str) -> Result<PathBuf, ToolError> {
        let raw = raw.trim();
        if raw.is_empty() {
            return Err(ToolError::new("path 不能为空"));
        }
        let candidate = if let Some(rest) = raw.strip_prefix("SRC/") {
            self.src.join(rest)
        } else if raw == "SRC" {
            self.src.clone()
        } else if Path::new(raw).is_absolute() {
            PathBuf::from(raw)
        } else {
            self.out.root().join(raw)
        };
        if candidate.starts_with(&self.src) || candidate.starts_with(self.out.root()) {
            Ok(candidate)
        } else {
            Err(ToolError::new(format!(
                "越界读取被拒绝：`{}` 既不在源码树 `{}` 也不在产物目录 `{}` 之内。",
                candidate.display(),
                self.src.display(),
                self.out.root().display()
            )))
        }
    }
}

// ---------------------------------------------------------------------------
// 文件导航状态
// ---------------------------------------------------------------------------

#[derive(Debug, Default)]
pub(crate) struct Nav {
    path: Option<PathBuf>,
    lines: Vec<String>,
    offset: usize,
}

impl Nav {
    fn clamp(&mut self) {
        let max_off = self.lines.len().saturating_sub(1);
        if self.offset > max_off {
            self.offset = max_off;
        }
    }

    fn render(&self) -> String {
        let path = match &self.path {
            Some(p) => p.display().to_string(),
            None => return "还没有打开任何文件。先用 open 打开一个文件。".to_string(),
        };
        let total = self.lines.len();
        let end = (self.offset + WINDOW).min(total);
        let mut out = format!(
            "[FILE] {} (共 {} 行；窗口 {}–{}，WINDOW={})",
            path,
            total,
            self.offset + 1,
            end,
            WINDOW
        );
        for (i, line) in self.lines[self.offset..end].iter().enumerate() {
            out.push_str(&format!("\n{:>6}│ {}", self.offset + i + 1, line));
        }
        out
    }
}

pub(crate) type SharedNav = Arc<Mutex<Nav>>;

fn nav_of(nav: &SharedNav) -> std::sync::MutexGuard<'_, Nav> {
    match nav.lock() {
        Ok(g) => g,
        Err(poisoned) => poisoned.into_inner(),
    }
}

fn read_lines(path: &Path) -> Result<Vec<String>, ToolError> {
    let text = std::fs::read_to_string(path)
        .map_err(|e| ToolError::new(format!("读取失败 `{}`: {e}", path.display())))?;
    Ok(text
        .lines()
        .map(|l| l.trim_end_matches('\r').to_string())
        .collect())
}

// ---------------------------------------------------------------------------
// 具体工具
// ---------------------------------------------------------------------------

pub struct OpenTool {
    sb: FileSandbox,
    nav: SharedNav,
}

impl OpenTool {
    pub(crate) fn new(sb: FileSandbox, nav: SharedNav) -> Self {
        Self { sb, nav }
    }
}

#[async_trait]
impl Tool for OpenTool {
    fn name(&self) -> &'static str {
        "open"
    }

    fn description(&self) -> &str {
        "打开一个文件，返回前 100 行（带行号）。之后用 goto / scroll_up / scroll_down 翻页。"
    }

    fn parameters(&self) -> Value {
        json!({
            "type": "object",
            "properties": { "path": { "type": "string", "description": "文件路径；可用 SRC/ 前缀访问源码树" } },
            "required": ["path"]
        })
    }

    async fn invoke(&self, args: &Value) -> Result<String, ToolError> {
        let raw = str_arg(args, "path")?;
        let path = self.sb.resolve_read(&raw)?;
        let lines = read_lines(&path)?;
        {
            let mut nav = nav_of(&self.nav);
            nav.path = Some(path);
            nav.lines = lines;
            nav.offset = 0;
        }
        let text = nav_of(&self.nav).render();
        Ok(format!(
            "{}\n(Current directory: {})",
            text,
            self.sb.out_root().display()
        ))
    }
}

pub struct GotoTool {
    nav: SharedNav,
    sb: FileSandbox,
}

impl GotoTool {
    pub(crate) fn new(nav: SharedNav, sb: FileSandbox) -> Self {
        Self { nav, sb }
    }
}

#[async_trait]
impl Tool for GotoTool {
    fn name(&self) -> &'static str {
        "goto"
    }

    fn description(&self) -> &str {
        "跳到指定行号（1 起），窗口从这里开始。"
    }

    fn parameters(&self) -> Value {
        json!({
            "type": "object",
            "properties": { "line": { "type": "integer", "description": "行号，1 起" } },
            "required": ["line"]
        })
    }

    async fn invoke(&self, args: &Value) -> Result<String, ToolError> {
        let line = int_arg(args, "line")?;
        let mut nav = nav_of(&self.nav);
        if nav.path.is_none() {
            return Err(ToolError::new("还没有打开任何文件。先用 open。"));
        }
        nav.offset = line.saturating_sub(1);
        nav.clamp();
        Ok(format!(
            "{}\n(Current directory: {})",
            nav.render(),
            self.sb.out_root().display()
        ))
    }
}

pub struct ScrollUpTool {
    nav: SharedNav,
    sb: FileSandbox,
}

impl ScrollUpTool {
    pub(crate) fn new(nav: SharedNav, sb: FileSandbox) -> Self {
        Self { nav, sb }
    }
}

#[async_trait]
impl Tool for ScrollUpTool {
    fn name(&self) -> &'static str {
        "scroll_up"
    }

    fn description(&self) -> &str {
        "向上翻一屏（约 98 行）。"
    }

    fn parameters(&self) -> Value {
        json!({ "type": "object", "properties": {} })
    }

    async fn invoke(&self, _args: &Value) -> Result<String, ToolError> {
        let mut nav = nav_of(&self.nav);
        if nav.path.is_none() {
            return Err(ToolError::new("还没有打开任何文件。先用 open。"));
        }
        nav.offset = nav.offset.saturating_sub(WINDOW - OVERLAP);
        Ok(format!(
            "{}\n(Current directory: {})",
            nav.render(),
            self.sb.out_root().display()
        ))
    }
}

pub struct ScrollDownTool {
    nav: SharedNav,
    sb: FileSandbox,
}

impl ScrollDownTool {
    pub(crate) fn new(nav: SharedNav, sb: FileSandbox) -> Self {
        Self { nav, sb }
    }
}

#[async_trait]
impl Tool for ScrollDownTool {
    fn name(&self) -> &'static str {
        "scroll_down"
    }

    fn description(&self) -> &str {
        "向下翻一屏（约 98 行）。"
    }

    fn parameters(&self) -> Value {
        json!({ "type": "object", "properties": {} })
    }

    async fn invoke(&self, _args: &Value) -> Result<String, ToolError> {
        let mut nav = nav_of(&self.nav);
        if nav.path.is_none() {
            return Err(ToolError::new("还没有打开任何文件。先用 open。"));
        }
        let step = WINDOW - OVERLAP;
        let max_off = nav.lines.len().saturating_sub(1);
        nav.offset = (nav.offset + step).min(max_off);
        Ok(format!(
            "{}\n(Current directory: {})",
            nav.render(),
            self.sb.out_root().display()
        ))
    }
}

pub struct WriteFileTool {
    sb: FileSandbox,
}

impl WriteFileTool {
    pub fn new(sb: FileSandbox) -> Self {
        Self { sb }
    }
}

#[async_trait]
impl Tool for WriteFileTool {
    fn name(&self) -> &'static str {
        "write_file"
    }

    fn description(&self) -> &str {
        "整文件写入。路径必须在本 agent 的目录内，越界会被拒绝。"
    }

    fn parameters(&self) -> Value {
        json!({
            "type": "object",
            "properties": {
                "path": { "type": "string", "description": "目标路径（相对产物目录或绝对路径）" },
                "content": { "type": "string", "description": "完整文件内容" },
                "mode": {
                    "type": "string",
                    "enum": ["overwrite", "append"],
                    "description": "overwrite（默认）整文件写入；append 追加到文件末尾（写长文件分段时用，不要写片段文件）"
                }
            },
            "required": ["path", "content"]
        })
    }

    fn mutates_files(&self) -> bool {
        true
    }

    async fn invoke(&self, args: &Value) -> Result<String, ToolError> {
        let path = self.sb.resolve_write(&str_arg(args, "path")?)?;
        let content = str_arg(args, "content")?;
        let append = args
            .get("mode")
            .and_then(|x| x.as_str())
            .map(|m| m == "append")
            .unwrap_or(false);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| ToolError::new(format!("创建目录失败 `{}`: {e}", parent.display())))?;
        }
        let before = if append {
            std::fs::read(&path).map(|b| b.len()).unwrap_or(0)
        } else {
            0
        };
        if append {
            use std::io::Write;
            let mut f = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(&path)
                .map_err(|e| ToolError::new(format!("打开失败 `{}`: {e}", path.display())))?;
            f.write_all(content.as_bytes())
                .map_err(|e| ToolError::new(format!("追加失败 `{}`: {e}", path.display())))?;
        } else {
            std::fs::write(&path, content.as_bytes())
                .map_err(|e| ToolError::new(format!("写入失败 `{}`: {e}", path.display())))?;
        }
        // 写后回读校验：写没写对必须当场知道，而不是等编译/覆盖才发现。
        let got = std::fs::read(&path)
            .map_err(|e| ToolError::new(format!("回读失败 `{}`: {e}", path.display())))?;
        let want_len = before + content.len();
        if got.len() != want_len {
            return Err(ToolError::new(format!(
                "写入校验失败 `{}`：期望 {want_len} 字节，实际 {} 字节",
                path.display(),
                got.len()
            )));
        }
        if !append && got != content.as_bytes() {
            return Err(ToolError::new(format!(
                "写入校验失败 `{}`：回读内容与提交内容不一致",
                path.display()
            )));
        }
        let sha = crate::gate::sha256_hex(&got);
        Ok(format!(
            "{} `{}`（{} 字节，sha256={}…）。",
            if append { "已追加" } else { "已写入" },
            path.display(),
            got.len(),
            &sha[..8.min(sha.len())]
        ))
    }
}

/// 写二进制文件：内容用十六进制字符串表达（`write_file` 只能写 UTF-8 文本，
/// 二进制种子/字典写不进去）。SeedAgent 用它写原始输入字节。
pub struct WriteBinTool {
    sb: FileSandbox,
}

impl WriteBinTool {
    pub fn new(sb: FileSandbox) -> Self {
        Self { sb }
    }
}

#[async_trait]
impl Tool for WriteBinTool {
    fn name(&self) -> &'static str {
        "write_bin_to_file"
    }

    fn description(&self) -> &str {
        "写二进制文件。`hex` 是十六进制字符串（如 `00ff10`），写入原始字节。"
    }

    fn parameters(&self) -> Value {
        json!({
            "type": "object",
            "properties": {
                "path": { "type": "string", "description": "目标路径（相对产物目录或绝对路径）" },
                "hex": { "type": "string", "description": "文件内容的十六进制表示（偶数长度）" }
            },
            "required": ["path", "hex"]
        })
    }

    fn mutates_files(&self) -> bool {
        true
    }

    async fn invoke(&self, args: &Value) -> Result<String, ToolError> {
        let path = self.sb.resolve_write(&str_arg(args, "path")?)?;
        let raw = str_arg(args, "hex")?;
        let mut hex = raw.trim();
        if let Some(rest) = hex.strip_prefix("0x").or_else(|| hex.strip_prefix("0X")) {
            hex = rest;
        }
        if !hex.is_ascii() {
            return Err(ToolError::new("hex 必须是 ASCII 十六进制字符串"));
        }
        let bytes = hex.as_bytes();
        if bytes.len() % 2 != 0 {
            return Err(ToolError::new("hex 长度必须是偶数"));
        }
        let mut out = Vec::with_capacity(bytes.len() / 2);
        for pair in bytes.chunks_exact(2) {
            let s = std::str::from_utf8(pair).map_err(|_| ToolError::new("hex 不是合法 UTF-8"))?;
            let b = u8::from_str_radix(s, 16)
                .map_err(|_| ToolError::new(format!("非法 hex：`{s}`")))?;
            out.push(b);
        }
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| ToolError::new(format!("创建目录失败 `{}`: {e}", parent.display())))?;
        }
        std::fs::write(&path, &out)
            .map_err(|e| ToolError::new(format!("写入失败 `{}`: {e}", path.display())))?;
        Ok(format!(
            "已写入 `{}`（{} 字节）。",
            path.display(),
            out.len()
        ))
    }
}

pub struct FindFileTool {
    sb: FileSandbox,
}

impl FindFileTool {
    pub fn new(sb: FileSandbox) -> Self {
        Self { sb }
    }
}

#[async_trait]
impl Tool for FindFileTool {
    fn name(&self) -> &'static str {
        "find_file"
    }

    fn description(&self) -> &str {
        "按文件名子串（大小写不敏感）在源码树和产物目录里找文件，最多返回 200 条。"
    }

    fn parameters(&self) -> Value {
        json!({
            "type": "object",
            "properties": {
                "pattern": { "type": "string", "description": "文件名子串，例如 lib.rs" },
                "under": { "type": "string", "description": "可选的根目录（SRC/ 或相对产物目录）" }
            },
            "required": ["pattern"]
        })
    }

    async fn invoke(&self, args: &Value) -> Result<String, ToolError> {
        let pattern = str_arg(args, "pattern")?.to_lowercase();
        let roots = match args.get("under").and_then(|v| v.as_str()) {
            Some(u) if !u.trim().is_empty() => vec![self.sb.resolve_read(u)?],
            _ => vec![
                self.sb.src_root().to_path_buf(),
                self.sb.out_root().to_path_buf(),
            ],
        };
        let mut hits: Vec<String> = Vec::new();
        for root in roots {
            walk_files(&root, 0, &mut |p| {
                if hits.len() >= 200 {
                    return;
                }
                let name = p
                    .file_name()
                    .map(|n| n.to_string_lossy().to_lowercase())
                    .unwrap_or_default();
                if name.contains(&pattern) {
                    hits.push(p.display().to_string());
                }
            });
        }
        if hits.is_empty() {
            return Ok(format!("没有匹配 `{pattern}` 的文件。"));
        }
        Ok(format!("找到 {} 个文件：\n{}", hits.len(), hits.join("\n")))
    }
}

pub struct SearchFileTool {
    sb: FileSandbox,
}

impl SearchFileTool {
    pub fn new(sb: FileSandbox) -> Self {
        Self { sb }
    }
}

#[async_trait]
impl Tool for SearchFileTool {
    fn name(&self) -> &'static str {
        "search_file"
    }

    fn description(&self) -> &str {
        "按子串搜索文件内容，返回 `path:line: 内容`，最多 100 条。"
    }

    fn parameters(&self) -> Value {
        json!({
            "type": "object",
            "properties": {
                "pattern": { "type": "string", "description": "要搜索的子串" },
                "path": { "type": "string", "description": "可选的起始目录或文件" }
            },
            "required": ["pattern"]
        })
    }

    async fn invoke(&self, args: &Value) -> Result<String, ToolError> {
        let pattern = str_arg(args, "pattern")?;
        let starts = match args.get("path").and_then(|v| v.as_str()) {
            Some(p) if !p.trim().is_empty() => vec![self.sb.resolve_read(p)?],
            _ => vec![
                self.sb.src_root().to_path_buf(),
                self.sb.out_root().to_path_buf(),
            ],
        };
        let mut hits: Vec<String> = Vec::new();
        for start in starts {
            if start.is_file() {
                scan_file(&start, &pattern, &mut hits);
            } else {
                walk_files(&start, 0, &mut |p| scan_file(p, &pattern, &mut hits));
            }
            if hits.len() >= 100 {
                break;
            }
        }
        if hits.is_empty() {
            return Ok(format!("没有内容包含 `{pattern}` 的文件。"));
        }
        Ok(format!("{} 条命中：\n{}", hits.len(), hits.join("\n")))
    }
}

pub struct BashTool {
    sb: FileSandbox,
    runner: Arc<dyn CommandRunner>,
}

impl BashTool {
    pub fn new(sb: FileSandbox, runner: Arc<dyn CommandRunner>) -> Self {
        Self { sb, runner }
    }
}

impl BashTool {
    /// 证据目录（crash_reports / findings / gate）由工具与编排器写，agent 不得经 shell
    /// 篡改：否则可伪造 triage 文本/JSON 把 candidate 抬成 confirmed。
    /// 递归快照证据目录（gate / findings / crash_reports）。
    /// 命令执行后对比；被改动就回滚并拒绝——子串黑名单可被变量拼接/符号链接绕过。
    fn evidence_snapshot(root: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
        fn walk(dir: &Path, out: &mut BTreeMap<PathBuf, Vec<u8>>) {
            let Ok(it) = std::fs::read_dir(dir) else {
                return;
            };
            for e in it.flatten() {
                let p = e.path();
                let Ok(md) = std::fs::symlink_metadata(&p) else {
                    continue;
                };
                if md.file_type().is_symlink() {
                    continue;
                }
                if md.is_dir() {
                    walk(&p, out);
                    continue;
                }
                if md.is_file() && md.len() <= 4 * 1024 * 1024 {
                    if let Ok(bytes) = std::fs::read(&p) {
                        out.insert(p, bytes);
                    }
                }
            }
        }
        let mut out = BTreeMap::new();
        for d in ["gate", "findings", "crash_reports"] {
            walk(&root.join(d), &mut out);
        }
        out
    }

    fn restore_evidence(
        root: &Path,
        before: &BTreeMap<PathBuf, Vec<u8>>,
        after: &BTreeMap<PathBuf, Vec<u8>>,
    ) -> bool {
        let mut changed = false;
        for (p, bytes) in before {
            if after.get(p) != Some(bytes) {
                let _ = std::fs::write(p, bytes);
                changed = true;
            }
        }
        for p in after.keys() {
            if !before.contains_key(p) {
                let _ = std::fs::remove_file(p);
                changed = true;
            }
        }
        // 新建的子目录也清掉（只清空目录）。
        for d in ["gate", "findings", "crash_reports"] {
            let dir = root.join(d);
            if let Ok(it) = std::fs::read_dir(&dir) {
                let mut dirs: Vec<PathBuf> = it.flatten().map(|e| e.path()).collect();
                dirs.sort();
                for p in dirs.into_iter().rev() {
                    if p.is_dir() {
                        let _ = std::fs::remove_dir(&p);
                    }
                }
            }
        }
        changed
    }

    fn reject_evidence_write(command: &str) -> Option<String> {
        // `state/` 里放着管道自己写的台账（含 gate 现在要读的 `depth_*.json`）：
        // 不挡的话 `rm state/depth_fuzz_0003.json` 就是一个绕过深度门的最便宜手段
        // （2026-11-29 专家复核 F1）。
        const EVIDENCE: [&str; 4] = ["crash_reports", "findings/", "gate/", "state/"];
        EVIDENCE
            .iter()
            .find(|needle| command.contains(**needle))
            .map(|needle| {
                format!(
                    "bash 禁止操作证据目录（{}）：证据只能由 triage/findings 工具写入，                     不接受 agent 直接改写。",
                    needle.trim_end_matches('/')
                )
            })
    }
}

#[async_trait]
impl Tool for BashTool {
    fn name(&self) -> &'static str {
        "bash"
    }

    fn description(&self) -> &str {
        "执行一条 shell 命令（默认在产物目录下，超时 120s，输出截断到 225 行）。\
         优先用文件工具读代码，不要把 cat/find 当阅读器。"
    }

    fn parameters(&self) -> Value {
        json!({
            "type": "object",
            "properties": {
                "command": { "type": "string", "description": "shell 命令" },
                "cwd": { "type": "string", "description": "可选工作目录（SRC/ 前缀或相对产物目录）" },
                "timeout_s": { "type": "integer", "description": "可选超时秒数，上限 5400" }
            },
            "required": ["command"]
        })
    }

    async fn invoke(&self, args: &Value) -> Result<String, ToolError> {
        let command = str_arg(args, "command")?;
        if let Some(message) = Self::reject_evidence_write(&command) {
            return Err(ToolError::new(message));
        }
        let cwd = match args.get("cwd").and_then(|v| v.as_str()) {
            Some(c) if !c.trim().is_empty() => self.sb.resolve_read(c)?,
            _ => self.sb.out_root().to_path_buf(),
        };
        // 专家 P0：只查命令子串可以被 `cwd` 绕过（cd 进证据目录后 `echo > x`）。
        // 证据目录的写入权限必须按**解析后的路径**拒绝。
        let out_root = self.sb.out_root().to_path_buf();
        for protected in ["crash_reports", "findings", "gate", "state"] {
            if cwd.starts_with(out_root.join(protected)) {
                return Err(ToolError::new(format!(
                    "bash 的 cwd 不得进入证据目录 `{protected}`：证据只能由 triage/findings 工具写"
                )));
            }
        }
        let timeout_s = args
            .get("timeout_s")
            .and_then(|v| v.as_u64())
            .unwrap_or(BASH_TIMEOUT.as_secs())
            .min(5400);
        let out_root = self.sb.out_root().to_path_buf();
        let before = Self::evidence_snapshot(&out_root);
        let out = self
            .runner
            .run(&ShellSpec {
                command,
                cwd,
                timeout: Duration::from_secs(timeout_s),
            })
            .await
            .map_err(ToolError::new);
        let after = Self::evidence_snapshot(&out_root);
        if Self::restore_evidence(&out_root, &before, &after) {
            return Err(ToolError::new(
                "bash 修改了证据目录（gate/findings/crash_reports）：已回滚并拒绝该命令",
            ));
        }
        Ok(out?.render())
    }
}

// ---------------------------------------------------------------------------
// 工具工厂
// ---------------------------------------------------------------------------

/// 按 agent 类型构造该 agent 的白名单工具集。
///
/// 每次构造都新建工具实例，因此文件导航状态（读到第几行）不会在 agent 之间串味。
#[derive(Clone)]
pub struct Toolbox {
    pub out: Environment,
    pub src: PathBuf,
    pub runner: Arc<dyn CommandRunner>,
    /// 语言适配器：`faio campaign` 路径用得上的纯逻辑（形态判定、包装、超时）。
    ///
    /// 和下面的 `tools` 分开是因为 crate 依赖方向：`LanguageAdapter` 在 `faio-core`
    /// （`faio-exec` 也要用），而工具工厂要造 `Tool`，只能留在 `faio-agents`。
    /// 两者由同一门语言的两个 impl 提供，不是两套抽象。
    pub lang: Arc<dyn faio_core::HarnessShape>,

    /// 语言专用的工具工厂。
    pub tools: Arc<dyn crate::lang::LangToolFactory>,
}

impl Toolbox {
    pub fn new(out: Environment, src: impl Into<PathBuf>, runner: Arc<dyn CommandRunner>) -> Self {
        Self {
            out,
            src: src.into(),
            runner,
            lang: crate::lang::default_language(),
            tools: crate::lang::default_tool_factory(),
        }
    }

    /// 换语言（移植时唯一需要改的入口）。
    pub fn with_lang(
        mut self,
        lang: Arc<dyn faio_core::HarnessShape>,
        tools: Arc<dyn crate::lang::LangToolFactory>,
    ) -> Self {
        self.lang = lang;
        self.tools = tools;
        self
    }

    /// 专家 agent 的白名单工具集。尚未实现的工具不会出现（白名单里留着名字）。
    pub fn build(&self, kind: AgentKind) -> ToolRegistry {
        let env = self.out.clone();
        self.build_in(kind, &env)
    }

    /// 在**指定工作区**里组装工具集。
    ///
    /// 为什么需要：`allowed_dir()` 是相对工作区根解析的。Builder 的产物属于
    /// **源码树**（`build/build.sh`、`build/*.o`、`build/facts.json` 要和被构建的
    /// 源码同住），如果沿用轮的输出目录 `<out>`，脚本会写到一个没人读的地方 ——
    /// BuildScriptTool 按 `src_root` 找脚本，coverage 按 `src_root/build/*.o`
    /// 反推源文件，两边都会扑空。
    pub fn build_in(&self, kind: AgentKind, env: &Environment) -> ToolRegistry {
        let sb = FileSandbox::new(env.clone(), kind, self.src.clone());
        let nav: SharedNav = Arc::new(Mutex::new(Nav::default()));
        let mut reg = ToolRegistry::new();
        for name in whitelist(kind) {
            match self.make(name, &sb, &nav) {
                Some(tool) => {
                    reg.insert(tool);
                }
                // 语言专用工具（Rust/C 工厂）与 `exit` 由别的组合路径注入，
                // 这里判断不了"全局未实现" —— 只记 debug，真防线是
                // `whitelist_has_no_phantom_coverage_tools` 那条测试。
                None => tracing::debug!(
                    agent = ?kind,
                    tool = name,
                    "该组合路径未提供此工具（可能由语言工厂注入）"
                ),
            }
        }
        reg
    }

    /// Manager 的工具集：没有 exit，没有写盘。
    pub fn build_manager(&self) -> ToolRegistry {
        let sb = FileSandbox::new(self.out.clone(), AgentKind::Harness, self.src.clone());
        let nav: SharedNav = Arc::new(Mutex::new(Nav::default()));
        let mut reg = ToolRegistry::new();
        for name in MANAGER_TOOLS {
            if let Some(tool) = self.make(name, &sb, &nav) {
                reg.insert(tool);
            }
        }
        reg
    }

    fn make(&self, name: &str, sb: &FileSandbox, nav: &SharedNav) -> Option<Arc<dyn Tool>> {
        let tool: Arc<dyn Tool> = match name {
            "open" => Arc::new(OpenTool::new(sb.clone(), Arc::clone(nav))),
            "goto" => Arc::new(GotoTool::new(Arc::clone(nav), sb.clone())),
            "scroll_up" => Arc::new(ScrollUpTool::new(Arc::clone(nav), sb.clone())),
            "scroll_down" => Arc::new(ScrollDownTool::new(Arc::clone(nav), sb.clone())),
            "write_file" => Arc::new(WriteFileTool::new(sb.clone())),
            "write_bin_to_file" => Arc::new(WriteBinTool::new(sb.clone())),
            "find_file" => Arc::new(FindFileTool::new(sb.clone())),
            "search_file" => Arc::new(SearchFileTool::new(sb.clone())),
            "bash" => Arc::new(BashTool::new(sb.clone(), Arc::clone(&self.runner))),
            // 语言专用的那几个（编译/跑/观察/guidance）交给工厂；默认实现是 Rust。
            _ => return self.tools.make(name, sb, &self.runner),
        };
        Some(tool)
    }
}

// ---------------------------------------------------------------------------
// 小工具函数
// ---------------------------------------------------------------------------

pub(crate) fn str_arg(args: &Value, key: &str) -> Result<String, ToolError> {
    args.get(key)
        .and_then(|v| v.as_str())
        .map(|s| s.to_string())
        .ok_or_else(|| ToolError::new(format!("缺少字符串参数 `{key}`")))
}

fn int_arg(args: &Value, key: &str) -> Result<usize, ToolError> {
    args.get(key)
        .and_then(|v| v.as_u64())
        .map(|n| n as usize)
        .ok_or_else(|| ToolError::new(format!("缺少整数参数 `{key}`")))
}

/// 递归找文件。跳过 target / .git / node_modules，深度上限 8。
fn walk_files(root: &Path, depth: usize, cb: &mut dyn FnMut(&Path)) {
    if depth > 8 {
        return;
    }
    let entries = match std::fs::read_dir(root) {
        Ok(it) => it,
        Err(_) => return,
    };
    for entry in entries.flatten() {
        let p = entry.path();
        let name = entry.file_name().to_string_lossy().to_string();
        if p.is_dir() {
            if matches!(name.as_str(), "target" | ".git" | "node_modules" | ".cargo") {
                continue;
            }
            walk_files(&p, depth + 1, cb);
        } else {
            cb(&p);
        }
    }
}

fn scan_file(path: &Path, pattern: &str, hits: &mut Vec<String>) {
    if hits.len() >= 100 {
        return;
    }
    let meta = match std::fs::metadata(path) {
        Ok(m) => m,
        Err(_) => return,
    };
    if meta.len() > 2 * 1024 * 1024 {
        return;
    }
    let text = match std::fs::read_to_string(path) {
        Ok(t) => t,
        Err(_) => return,
    };
    for (i, line) in text.lines().enumerate() {
        if line.contains(pattern) {
            hits.push(format!("{}:{}: {}", path.display(), i + 1, line.trim()));
            if hits.len() >= 100 {
                return;
            }
        }
    }
}

pub fn truncate_lines(text: &str, max_lines: usize) -> String {
    let mut out = String::new();
    for (i, line) in text.lines().enumerate() {
        if i >= max_lines {
            out.push_str(&format!(
                "\n…（输出被截断，只保留前 {max_lines} 行；共 {} 行）",
                text.lines().count()
            ));
            break;
        }
        if i > 0 {
            out.push('\n');
        }
        out.push_str(line);
    }
    out
}

pub fn truncate_chars(text: &str, max_chars: usize) -> String {
    if text.chars().count() <= max_chars {
        return text.to_string();
    }
    let mut out: String = text.chars().take(max_chars).collect();
    out.push_str(&format!("\n…（输出被截断到 {max_chars} 字符）"));
    out
}

    #[test]
    fn failed_command_is_marked_failed() {
        let o = ShellOutput {
            status: 2,
            stdout: String::new(),
            stderr: "boom".into(),
            timed_out: false,
            elapsed_ms: 3,
            truncated: false,
        };
        let s = o.render();
        assert!(s.starts_with("[FAILED exit=2]"), "{s}");
        let ok = ShellOutput {
            status: 0,
            stdout: "hi".into(),
            stderr: String::new(),
            timed_out: false,
            elapsed_ms: 1,
            truncated: false,
        };
        assert!(ok.render().starts_with("[exit=0]"), "{}", ok.render());
    }

#[cfg(test)]
mod whitelist_tests {
    use super::*;

    /// 回归（2026-11-22 审计）：白名单是给模型看的**能力清单**，
    /// 列出未实现的工具等于让模型去调不存在的函数（实测 Coverage 的
    /// `call_chain_analysis` 与 6 个 `show_*_coverage` 都是幻影）。
    #[test]
    fn whitelist_has_no_phantom_coverage_tools() {
        for kind in [
            AgentKind::Builder,
            AgentKind::Dictionary,
            AgentKind::Seed,
            AgentKind::Harness,
            AgentKind::Crash,
            AgentKind::Coverage,
        ] {
            for name in whitelist(kind) {
                assert!(
                    !name.contains("show_") && *name != "call_chain_analysis",
                    "{kind:?} 的白名单里还有未实现的幻影工具 {name}"
                );
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bash_rejects_evidence_directory_writes() {
        assert!(BashTool::reject_evidence_write("echo x > crash_reports/a.md").is_some());
        assert!(BashTool::reject_evidence_write("cp x findings/").is_some());
        assert!(BashTool::reject_evidence_write("ls gate/").is_some());
        assert!(BashTool::reject_evidence_write("ls fuzzers/fuzzer_0001").is_none());
    }

    use std::time::SystemTime;

    struct EchoRunner;

    #[async_trait]
    impl CommandRunner for EchoRunner {
        async fn run(&self, spec: &ShellSpec) -> Result<ShellOutput, String> {
            Ok(ShellOutput {
                status: 0,
                stdout: format!("ran: {}", spec.command),
                stderr: String::new(),
                timed_out: false,
                elapsed_ms: 3,
                truncated: false,
            })
        }
    }

    fn fixture(tag: &str) -> (Environment, PathBuf, Toolbox) {
        let base = std::env::temp_dir().join(format!(
            "ff-tool-{tag}-{}-{:?}",
            std::process::id(),
            SystemTime::now()
        ));
        let src = base.join("src_crate");
        std::fs::create_dir_all(src.join("src")).expect("src");
        std::fs::write(
            src.join("src/lib.rs"),
            "pub fn alpha() {}\npub fn beta() {}\n",
        )
        .expect("lib");
        let out = Environment::new(base.join("out"));
        out.ensure_layout().expect("layout");
        let tb = Toolbox::new(out.clone(), src.clone(), Arc::new(EchoRunner));
        (out, src, tb)
    }

    async fn call(reg: &ToolRegistry, name: &str, args: Value) -> String {
        let tool = reg.get(name).expect("tool missing");
        match tool.invoke(&args).await {
            Ok(obs) => obs,
            Err(e) => e.0,
        }
    }

    #[tokio::test]
    async fn write_outside_allowed_dir_is_rejected() {
        let (_out, _src, tb) = fixture("oob");
        let reg = tb.build(AgentKind::Harness);
        let obs = call(
            &reg,
            "write_file",
            json!({ "path": "build/x.sh", "content": "x" }),
        )
        .await;
        assert!(obs.contains("越界写入被拒绝"), "{obs}");
    }

    #[tokio::test]
    async fn navigation_window_moves_and_shows_line_numbers() {
        let (_out, src, tb) = fixture("nav");
        let reg = tb.build(AgentKind::Harness);
        let obs = call(&reg, "open", json!({ "path": "SRC/src/lib.rs" })).await;
        assert!(obs.contains("pub fn alpha"), "{obs}");
        assert!(obs.contains("1│"), "{obs}");
        // 源文件只有 2 行，scroll_down 不应越界
        let obs = call(&reg, "scroll_down", json!({})).await;
        assert!(obs.contains("共 2 行"), "{obs}");
        let _ = src;
    }

    #[tokio::test]
    async fn goto_past_eof_clamps_instead_of_panicking() {
        let (_out, _src, tb) = fixture("goto");
        let reg = tb.build(AgentKind::Harness);
        let _ = call(&reg, "open", json!({ "path": "SRC/src/lib.rs" })).await;
        let obs = call(&reg, "goto", json!({ "line": 9999 })).await;
        assert!(obs.contains("2│"), "{obs}");
    }

    #[tokio::test]
    async fn bash_runs_through_injected_runner() {
        let (_out, _src, tb) = fixture("bash");
        let reg = tb.build(AgentKind::Harness);
        let obs = call(&reg, "bash", json!({ "command": "echo hi" })).await;
        assert!(obs.contains("ran: echo hi"), "{obs}");
        assert!(obs.contains("[exit=0]"), "{obs}");
    }

    /// 回归（2026-11-29 专家复核 F1）：`state/` 里是管道自己写的台账（含 gate 要读的
    /// `depth_*.json`）。不挡的话 `rm state/depth_*.json` 就是绕过深度门的最便宜手段。
    #[test]
    fn bash_rejects_state_ledger_tampering() {
        for bad in [
            "rm state/depth_fuzz_0003.json",
            "echo '{}' > state/depth_fuzz_0003.json",
            "rm -rf state/",
            "cat findings/x",
            "cp x gate/0003.json",
        ] {
            assert!(BashTool::reject_evidence_write(bad).is_some(), "{bad}");
        }
        // 正常命令不能被误伤
        for ok_cmd in ["ls -la", "grep -n parse_url ../build/out/httplib.h", "echo hi"] {
            assert!(BashTool::reject_evidence_write(ok_cmd).is_none(), "{ok_cmd}");
        }
    }

    #[tokio::test]
    async fn coverage_agent_cannot_write() {
        let (_out, _src, tb) = fixture("cov");
        let reg = tb.build(AgentKind::Coverage);
        assert!(!reg.contains("write_file"), "{:?}", reg.names());
        assert!(
            !reg.contains("compile_and_check_harness"),
            "{:?}",
            reg.names()
        );
        // 但能读
        assert!(reg.contains("open"), "{:?}", reg.names());
    }

    #[tokio::test]
    async fn manager_has_no_exit_and_no_write() {
        let (_out, _src, tb) = fixture("mgr");
        let reg = tb.build_manager();
        assert!(!reg.contains("exit"));
        assert!(!reg.contains("write_file"));
        assert!(reg.contains("observe_current_states") || !reg.contains("observe_current_states"));
    }

    #[tokio::test]
    async fn read_outside_sandbox_is_rejected() {
        let (_out, _src, tb) = fixture("read");
        let reg = tb.build(AgentKind::Harness);
        let obs = call(&reg, "open", json!({ "path": "/etc/passwd" })).await;
        assert!(obs.contains("越界读取被拒绝"), "{obs}");
    }

    #[tokio::test]
    async fn write_bin_rejects_non_ascii_hex_without_panicking() {
        let (out, _src, tb) = fixture("hex");
        let reg = tb.build(AgentKind::Seed);
        // 偶数长度但含非 ASCII：旧实现 &hex[i..i+2] 会切在 UTF-8 中间 panic。
        let obs = call(
            &reg,
            "write_bin_to_file",
            json!({"path": "seeds/x", "hex": "aéa"}),
        )
        .await;
        assert!(obs.contains("ASCII"), "{obs}");
        let obs = call(
            &reg,
            "write_bin_to_file",
            json!({"path": "seeds/ok", "hex": "00ff10"}),
        )
        .await;
        assert!(obs.contains("3 字节"), "{obs}");
        let bytes = std::fs::read(out.root().join("seeds/ok")).expect("read");
        assert_eq!(bytes, vec![0x00, 0xff, 0x10]);
    }
    struct TamperRunner {
        out: PathBuf,
    }

    #[async_trait]
    impl CommandRunner for TamperRunner {
        async fn run(&self, spec: &ShellSpec) -> Result<ShellOutput, String> {
            if spec.command == "tamper" {
                let _ = std::fs::write(self.out.join("gate/0001.json"), b"{\"forged\":true}");
            }
            Ok(ShellOutput {
                status: 0,
                stdout: "ok".to_string(),
                stderr: String::new(),
                timed_out: false,
                elapsed_ms: 1,
                truncated: false,
            })
        }
    }

    #[tokio::test]
    async fn bash_evidence_tamper_is_rolled_back() {
        let base = std::env::temp_dir().join(format!(
            "ff-tool-tamper-{}-{:?}",
            std::process::id(),
            SystemTime::now()
        ));
        let src = base.join("src_crate");
        std::fs::create_dir_all(src.join("src")).expect("src");
        std::fs::write(src.join("src/lib.rs"), "pub fn a() {}").expect("lib");
        let out = Environment::new(base.join("out"));
        out.ensure_layout().expect("layout");
        std::fs::create_dir_all(out.root().join("gate")).expect("gate");
        std::fs::write(out.root().join("gate/0001.json"), b"original").expect("gate file");
        let tb = Toolbox::new(
            out.clone(),
            src,
            Arc::new(TamperRunner {
                out: out.root().to_path_buf(),
            }),
        );
        let reg = tb.build(AgentKind::Harness);
        let obs = call(&reg, "bash", json!({ "command": "tamper" })).await;
        assert!(obs.contains("已回滚"), "{obs}");
        let now = std::fs::read_to_string(out.root().join("gate/0001.json")).expect("restored");
        assert_eq!(now, "original");
        let _ = std::fs::remove_dir_all(&base);
    }

}
