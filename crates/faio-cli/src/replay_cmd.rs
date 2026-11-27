//! `faio replay`：已知 bug 的定向重放（AFuzz 风格）。
//!
//! 输入一个**修复 commit**，把修复代码的测试里出现的输入抽成种子，在**修复前**源码上
//! 重放现有 harness，验证这些输入能否命中那个 bug。流水线：
//!
//! 1. `git` CLI 读 fix commit 改动的文件与 diff；测试文件（`tests/`、含 `#[test]`）
//!    排在前面、先占 seed 配额，没有测试文件时才退回扫全部 diff；
//! 2. 从**新增**测试代码里抽字节串（`b"..."`）、字节数组（`[0x00, ...]`）、字符串字面量，
//!    按内容去重写成 `<base>/replay/seeds/seed_XXXX.bin`；
//! 3. [`scenario_fingerprint`]：从 fuzz 日志里抽**有序**的 op/call 名，归一化 id / 地址 /
//!    时间戳后做指纹，用于 scenario 去重与覆盖率计数；
//! 4. 在 `<base>/replay/prefix/`（fix commit 父提交的只读快照）上编译 harness，
//!    用 `--hours` 限时逐个 seed 重放，抓 crash 日志；
//! 5. 写 `<base>/replay/report.json`；**只有带 crash 栈的 hit** 才合并进
//!    `<base>/findings/index.json`（该文件存在才合并）。
//!
//! # 诚实性约束
//!
//! - **绝不伪造 hit**：跑不起来（缺 harness、没有 cargo-fuzz、预算为 0、构建失败）时
//!   `runs=0`，原因写进 report 的 `reasons`；
//! - 没有 crash 栈的输入**不算 hit**，也不写 findings；
//! - 本命令只产出 `candidate` 级证据（`evidence_kind:"replay"`），不标 confirmed。

use faio_agents::panic_table::PanicTable;
use faio_agents::triage::{render_repair, triage, CrashEvidence, Replay, Triage};
use faio_core::fuzzlog;
use faio_core::{CommandSpec, FuzzForgeError, ProcessKind};
use serde::Serialize;
use std::collections::{BTreeSet, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

/// 单个种子的字节上限：测试里的字面量不该这么大，超了多半是误抽。
const MAX_SEED_BYTES: usize = 4096;
/// 最多写多少个去重后的种子。
const MAX_SEEDS: usize = 128;
/// 最多读取多少个改动文件（防止一个 mega-commit 把内存/时间吃光）。
const MAX_FILES: usize = 200;
/// 单个文件 diff 的字节上限。
const MAX_DIFF_BYTES: usize = 4 * 1024 * 1024;
/// 单次重放的硬超时。
const PER_SEED_TIMEOUT: Duration = Duration::from_secs(30);
/// 单次 `cargo fuzz build` 的硬超时。
const BUILD_TIMEOUT: Duration = Duration::from_secs(1800);
/// 最多编译几个 harness。
const HARNESS_LIMIT: usize = 8;
/// 子进程输出读取上限（stderr 用于报错，stdout 用于日志）。
const CAPTURE_LIMIT: usize = 8 * 1024 * 1024;

/// `faio replay` 的参数。
#[derive(Debug, clap::Args)]
pub struct ReplayCliArgs {
    /// 目标 crate 名称（写进 report / findings）
    #[arg(long = "crate", value_name = "NAME")]
    pub crate_name: String,
    /// crate 源码树（git 仓库，读取 fix commit）
    #[arg(long, value_name = "PATH")]
    pub src: PathBuf,
    /// 产物根目录（写 replay/ 与合并 findings/index.json）
    #[arg(long, value_name = "PATH")]
    pub base: PathBuf,
    /// 修复 commit（bug 在这个提交里被修掉）
    #[arg(long = "fix-commit", value_name = "SHA")]
    pub fix_commit: String,
    /// 执行预算（小时）。0 = 只做静态流水线（seed / scenario / report），不跑 harness
    #[arg(
        long,
        value_name = "N",
        default_value_t = 1,
        value_parser = clap::value_parser!(u32).range(0..=720)
    )]
    pub hours: u32,
}

/// 命令入口。
pub async fn run(args: ReplayCliArgs) -> Result<(), FuzzForgeError> {
    if !args.src.is_dir() {
        return Err(FuzzForgeError::config(format!(
            "源码树不存在：{}",
            args.src.display()
        )));
    }
    let replay_dir = args.base.join("replay");
    let seeds_dir = replay_dir.join("seeds");
    let logs_dir = replay_dir.join("logs");
    create_dir_all(&seeds_dir)?;
    create_dir_all(&logs_dir)?;

    // 1. 解析 commit 与修复前提交。
    let fix_commit = git_rev_parse(&args.src, &args.fix_commit).await?;
    let pre_fix_commit = git_rev_parse(&args.src, &format!("{fix_commit}^")).await?;

    // 2. 读改动文件与 diff，优先测试文件。
    let changed = git_show_name_only(&args.src, &fix_commit).await?;
    let mut reasons: Vec<String> = Vec::new();
    if changed.is_empty() {
        reasons.push("git show 没有返回改动文件（commit 为空或路径过滤失败）".to_string());
    }
    let mut diffs: Vec<FileDiff> = Vec::new();
    for path in changed.iter().take(MAX_FILES) {
        let diff = match git_show_file_diff(&args.src, &fix_commit, path).await {
            Ok(diff) => diff,
            Err(error) => {
                reasons.push(format!("读取 diff 失败：{path}：{error}"));
                continue;
            }
        };
        if diff.len() > MAX_DIFF_BYTES {
            reasons.push(format!("跳过过大的 diff：{path}"));
            continue;
        }
        let is_test =
            is_test_path(path) || diff.contains("#[test]") || diff.contains("#[cfg(test)]");
        diffs.push(FileDiff { diff, is_test });
    }
    diffs.sort_by_key(|file| !file.is_test);
    let has_test_file = diffs.iter().any(|file| file.is_test);
    if !has_test_file && !diffs.is_empty() {
        reasons.push("fix commit 没有测试文件，退化为扫描全部 diff".to_string());
    }

    // 3. 抽 seed 并落盘（按内容去重）。
    let mut literals: Vec<Vec<u8>> = Vec::new();
    for file in &diffs {
        // 只抽新增行：被删掉的旧输入不是这个修复应该验证的对象。
        for line in added_lines(&file.diff) {
            literals.extend(extract_literals(line));
        }
    }
    let (seeds_generated, seed_files) = write_seed_files(&seeds_dir, literals)?;

    // 4. 有预算才执行；否则如实记录 runs=0。
    let budget = replay_budget(args.hours);
    let mut execution = if budget.is_zero() {
        ExecutionResult {
            reasons: vec!["--hours 0：只做静态流水线，不执行 harness".to_string()],
            ..ExecutionResult::default()
        }
    } else if seed_files.is_empty() {
        ExecutionResult {
            reasons: vec!["没有从 fix commit 的测试里抽到可用种子".to_string()],
            ..ExecutionResult::default()
        }
    } else {
        execute(&args.src, &args.base, &pre_fix_commit, &seed_files, budget).await
    };
    reasons.append(&mut execution.reasons);

    // 5. scenario：已有 fuzz 日志 + 本次重放日志，指纹去重。
    let mut scenarios = collect_existing_scenarios(&args.base);
    scenarios.extend(execution.scenarios.iter().cloned());

    // 6. 写 report。
    let hits = execution.hits;
    let triage_written = execution.triage_written;
    let report = ReplayReport {
        crate_name: args.crate_name.clone(),
        fix_commit: fix_commit.clone(),
        pre_fix_commit: pre_fix_commit.clone(),
        seeds_generated,
        seeds_deduped: seed_files.len(),
        scenarios: scenarios.len(),
        runs: execution.runs,
        hits,
        triage_written,
        evidence_kind: if hits > 0 { "replay" } else { "none" }.to_string(),
        reasons,
        hit_details: execution.details.clone(),
    };
    let report_path = write_report(&args.base, &report)?;

    // 7. 合并 findings（只有存在 index.json 且 hit 带 crash 栈时才写）。
    if hits > 0 {
        match merge_findings_index(
            &args.base,
            &args.crate_name,
            &fix_commit,
            &execution.details,
        )? {
            MergeStatus::Merged(count) => {
                println!("findings: 合并 {count} 条 replay 证据");
            }
            MergeStatus::MissingIndex => {
                println!(
                    "findings: {} 不存在，跳过合并（不臆造账本）",
                    args.base.join("findings/index.json").display()
                );
            }
            MergeStatus::Unsupported(why) => {
                println!("findings: index.json 结构不支持，跳过合并：{why}");
            }
        }
    }

    println!(
        "replay: seeds {seeds_generated} -> {}，scenarios {}，runs {}，hits {}，evidence_kind {}",
        report.seeds_deduped, report.scenarios, report.runs, report.hits, report.evidence_kind
    );
    println!("report: {}", report_path.display());
    Ok(())
}

fn create_dir_all(path: &Path) -> Result<(), FuzzForgeError> {
    std::fs::create_dir_all(path).map_err(|error| FuzzForgeError::io(path, error))
}

// ---------------------------------------------------------------------------
// git 读取
// ---------------------------------------------------------------------------

/// 一次子进程的捕获结果。
struct Captured {
    success: bool,
    timed_out: bool,
    stdout: String,
    stderr: String,
}

/// 通用子进程捕获：stdout/stderr 先落临时文件再读回（不用管道，避免死锁）。
async fn capture(
    program: &str,
    args: &[String],
    cwd: &Path,
    timeout: Duration,
) -> Result<Captured, String> {
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("ff-replay-{}-{seq}", std::process::id()));
    std::fs::create_dir_all(&dir).map_err(|error| format!("创建临时目录失败：{error}"))?;
    let stdout_path = dir.join("stdout.log");
    let stderr_path = dir.join("stderr.log");

    let mut spec = CommandSpec::new(program, cwd).timeout(timeout);
    for arg in args {
        spec = spec.arg(arg.clone());
    }
    let outcome = faio_exec::run_command(&spec, Some(&stdout_path), Some(&stderr_path))
        .await
        .map_err(|error| format!("执行 {program} 失败：{error}"));
    let stdout = read_capped_str(&stdout_path, CAPTURE_LIMIT).unwrap_or_default();
    let mut stderr = read_capped_str(&stderr_path, CAPTURE_LIMIT).unwrap_or_default();
    let _ = std::fs::remove_dir_all(&dir);
    let outcome = outcome?;
    if stderr.is_empty() {
        // 进程根本没起来（SpawnFailed）时 stderr 文件是空的：把 outcome 的诊断带上，
        // 否则调用方只看到一句"失败："，无从定位（2026-11-27 调试 replay 测试）。
        stderr = outcome.stderr_tail.clone();
    }
    Ok(Captured {
        success: outcome.success(),
        timed_out: outcome.timed_out(),
        stdout,
        stderr,
    })
}

fn process_status_text(kind: &ProcessKind) -> String {
    match kind {
        ProcessKind::Exited(code) => format!("exited({code})"),
        ProcessKind::Signaled(signal) => format!("signal({signal})"),
        ProcessKind::TimedOut => "timeout".to_string(),
        ProcessKind::SpawnFailed => "spawn-failed".to_string(),
    }
}

/// `git rev-parse --verify <rev>`，成功返回解析后的完整 sha。
async fn git_rev_parse(src: &Path, rev: &str) -> Result<String, FuzzForgeError> {
    let args = [
        "rev-parse".to_string(),
        "--verify".to_string(),
        rev.to_string(),
    ];
    let captured = capture("git", &args, src, Duration::from_secs(60))
        .await
        .map_err(FuzzForgeError::Process)?;
    if !captured.success {
        return Err(FuzzForgeError::config(format!(
            "git rev-parse {rev} 失败（不是 git 仓库或 commit 不存在）：{}",
            tail(&captured.stderr, 300)
        )));
    }
    let sha = captured.stdout.trim().to_string();
    if sha.is_empty() {
        return Err(FuzzForgeError::config(format!(
            "git rev-parse {rev} 没有输出 sha"
        )));
    }
    Ok(sha)
}

/// `git show --name-only --format= <sha>`：列出 commit 改动的文件。
async fn git_show_name_only(src: &Path, sha: &str) -> Result<Vec<String>, FuzzForgeError> {
    let args = [
        "show".to_string(),
        "--name-only".to_string(),
        "--format=".to_string(),
        sha.to_string(),
    ];
    let captured = capture("git", &args, src, Duration::from_secs(120))
        .await
        .map_err(FuzzForgeError::Process)?;
    if !captured.success {
        return Err(FuzzForgeError::config(format!(
            "git show --name-only {sha} 失败：{}",
            tail(&captured.stderr, 300)
        )));
    }
    let mut files: Vec<String> = captured
        .stdout
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(str::to_string)
        .collect();
    files.sort();
    files.dedup();
    Ok(files)
}

/// `git show <sha> -- <file>`：拿到单个文件的 diff。
async fn git_show_file_diff(src: &Path, sha: &str, file: &str) -> Result<String, String> {
    let args = [
        "show".to_string(),
        sha.to_string(),
        "--".to_string(),
        file.to_string(),
    ];
    let captured = capture("git", &args, src, Duration::from_secs(120)).await?;
    if !captured.success {
        return Err(tail(&captured.stderr, 300));
    }
    Ok(captured.stdout)
}

/// 判断路径是不是测试文件（启发式，宁可多扫）。
fn is_test_path(path: &str) -> bool {
    let normalized = path.replace('\\', "/");
    normalized.contains("/tests/")
        || normalized.starts_with("tests/")
        || normalized.contains("/test/")
        || normalized.ends_with("_test.rs")
        || normalized.ends_with("tests.rs")
        || normalized.ends_with("test.rs")
}

// ---------------------------------------------------------------------------
// seed 提取
// ---------------------------------------------------------------------------

struct FileDiff {
    diff: String,
    is_test: bool,
}

/// 只保留 diff 的新增行（`+` 开头且不是 `+++`），去掉行首一个 `+`。
pub fn added_lines(diff: &str) -> Vec<&str> {
    diff.lines()
        .filter(|line| line.starts_with('+') && !line.starts_with("+++"))
        .map(|line| &line[1..])
        .collect()
}

/// 从一段**新增代码**里抽字节种子。
///
/// 支持（按优先级）：`b"..."` 字节串、`br"..."` / `r"..."` 原始串、`b'a'` 字节字符、
/// `"..."` 字符串、`[0x00, 0x01, ...]` / `[0, 1, ...]` 字节数组。
/// 这是启发式：宁可多抽（下游按内容去重、限量），不可漏掉测试里的字面量。
pub fn extract_literals(code: &str) -> Vec<Vec<u8>> {
    let chars: Vec<char> = code.chars().collect();
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < chars.len() {
        let c = chars[i];
        if c == 'b' && i + 2 < chars.len() && chars[i + 1] == 'r' && chars[i + 2] == '"' {
            if let Some((bytes, next)) = parse_raw_string(&chars, i + 3) {
                out.push(bytes);
                i = next;
                continue;
            }
        } else if c == 'b' && i + 1 < chars.len() && chars[i + 1] == '"' {
            if let Some((bytes, next)) = parse_escaped(&chars, i + 2, '"') {
                out.push(bytes);
                i = next;
                continue;
            }
        } else if c == 'b' && i + 1 < chars.len() && chars[i + 1] == '\'' {
            if let Some((bytes, next)) = parse_escaped(&chars, i + 2, '\'') {
                if bytes.len() == 1 {
                    out.push(bytes);
                    i = next;
                    continue;
                }
            }
        } else if c == 'r' && i + 1 < chars.len() && chars[i + 1] == '"' {
            if let Some((bytes, next)) = parse_raw_string(&chars, i + 2) {
                out.push(bytes);
                i = next;
                continue;
            }
        } else if c == 'r' && i + 1 < chars.len() && chars[i + 1] == '#' {
            if let Some((bytes, next)) = parse_raw_string(&chars, i + 1) {
                out.push(bytes);
                i = next;
                continue;
            }
        } else if c == '"' {
            if let Some((bytes, next)) = parse_escaped(&chars, i + 1, '"') {
                out.push(bytes);
                i = next;
                continue;
            }
        } else if c == '[' {
            if let Some((bytes, next)) = parse_byte_array(&chars, i + 1) {
                out.push(bytes);
                i = next;
                continue;
            }
        }
        i += 1;
    }
    out
}

/// 解析 `r"..."""` / `r#"..."#` 形式的原始串（`hashes` 个 `#` 由调用方决定）。
fn parse_raw_string(chars: &[char], mut i: usize) -> Option<(Vec<u8>, usize)> {
    let mut hashes = 0usize;
    while i < chars.len() && chars[i] == '#' {
        hashes += 1;
        i += 1;
    }
    if i >= chars.len() || chars[i] != '"' {
        return None;
    }
    i += 1;
    let mut content = String::new();
    while i < chars.len() {
        if chars[i] == '"' {
            let mut probe = i + 1;
            let mut matched = 0usize;
            while matched < hashes && probe < chars.len() && chars[probe] == '#' {
                matched += 1;
                probe += 1;
            }
            if matched == hashes {
                return Some((content.into_bytes(), probe));
            }
        }
        content.push(chars[i]);
        i += 1;
    }
    None
}

/// 解析 `"..."` / `b"..."`，处理 Rust 转义。`start` 是开引号之后的第一个字符。
fn parse_escaped(chars: &[char], mut i: usize, quote: char) -> Option<(Vec<u8>, usize)> {
    let mut out: Vec<u8> = Vec::new();
    while i < chars.len() {
        let c = chars[i];
        if c == quote {
            return Some((out, i + 1));
        }
        if c == '\\' {
            i += 1;
            let escaped = *chars.get(i)?;
            match escaped {
                'n' => out.push(b'\n'),
                'r' => out.push(b'\r'),
                't' => out.push(b'\t'),
                '0' => out.push(0),
                '\\' => out.push(b'\\'),
                '\'' => out.push(b'\''),
                '"' => out.push(b'"'),
                'x' => {
                    let hi = *chars.get(i + 1)?;
                    let lo = *chars.get(i + 2)?;
                    let hex: String = [hi, lo].iter().collect();
                    let byte = u8::from_str_radix(&hex, 16).ok()?;
                    out.push(byte);
                    i += 2;
                }
                'u' => {
                    if chars.get(i + 1) != Some(&'{') {
                        return None;
                    }
                    let mut j = i + 2;
                    let mut hex = String::new();
                    while j < chars.len() && chars[j] != '}' {
                        hex.push(chars[j]);
                        j += 1;
                    }
                    if j >= chars.len() {
                        return None;
                    }
                    let code = u32::from_str_radix(&hex, 16).ok()?;
                    let ch = char::from_u32(code)?;
                    let mut buf = [0u8; 4];
                    out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
                    i = j;
                }
                '\n' => {}
                other => {
                    let mut buf = [0u8; 4];
                    out.extend_from_slice(other.encode_utf8(&mut buf).as_bytes());
                }
            }
            i += 1;
            continue;
        }
        let mut buf = [0u8; 4];
        out.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
        i += 1;
    }
    None
}

/// 解析 `[0x00, 0x01]` / `[0, 1, 2]` 形式的字节数组；不是纯字节数组就返回 None。
fn parse_byte_array(chars: &[char], mut i: usize) -> Option<(Vec<u8>, usize)> {
    let mut values: Vec<u8> = Vec::new();
    loop {
        while i < chars.len() && (chars[i].is_whitespace() || chars[i] == ',') {
            i += 1;
        }
        if i >= chars.len() {
            return None;
        }
        if chars[i] == ']' {
            if values.is_empty() {
                return None;
            }
            return Some((values, i + 1));
        }
        let (byte, next) = parse_byte_token(chars, i)?;
        values.push(byte);
        i = next;
        if values.len() > MAX_SEED_BYTES {
            return None;
        }
    }
}

fn parse_byte_token(chars: &[char], i: usize) -> Option<(u8, usize)> {
    let mut j = i;
    let value: u32;
    if chars[j] == '0' && chars.get(j + 1) == Some(&'x') {
        j += 2;
        let mut hex = String::new();
        while j < chars.len() && chars[j].is_ascii_hexdigit() && hex.len() < 2 {
            hex.push(chars[j]);
            j += 1;
        }
        if hex.is_empty() {
            return None;
        }
        value = u32::from_str_radix(&hex, 16).ok()?;
    } else if chars[j].is_ascii_digit() {
        let mut digits = String::new();
        while j < chars.len() && chars[j].is_ascii_digit() {
            digits.push(chars[j]);
            j += 1;
        }
        value = digits.parse::<u32>().ok()?;
        if value > 255 {
            return None;
        }
    } else {
        return None;
    }
    j = skip_type_suffix(chars, j);
    Some((value as u8, j))
}

/// 跳过 `_u8` / `u8` / `usize` 这类数字后缀；不是已知后缀就停在原处。
fn skip_type_suffix(chars: &[char], j: usize) -> usize {
    let mut k = j;
    if chars.get(k) == Some(&'_') {
        k += 1;
    }
    let start = k;
    while k < chars.len() && (chars[k].is_ascii_alphanumeric() || chars[k] == '_') {
        k += 1;
    }
    if k == start {
        return j;
    }
    let suffix: String = chars[start..k].iter().collect();
    if suffix.starts_with('u') || suffix.starts_with('i') {
        k
    } else {
        j
    }
}

/// 把抽到的字面量写成 `seed_XXXX.bin`：过滤空/超长、按内容去重、限量。
///
/// 返回 `(抽到的总数, 写出的文件)`；`seeds_generated` 是去重前的原始数量。
pub fn write_seed_files(
    seeds_dir: &Path,
    literals: Vec<Vec<u8>>,
) -> Result<(usize, Vec<PathBuf>), FuzzForgeError> {
    let generated = literals.len();
    let mut seen: HashSet<Vec<u8>> = HashSet::new();
    let mut unique: Vec<Vec<u8>> = Vec::new();
    for bytes in literals {
        if bytes.is_empty() || bytes.len() > MAX_SEED_BYTES {
            continue;
        }
        if seen.insert(bytes.clone()) {
            unique.push(bytes);
            if unique.len() >= MAX_SEEDS {
                break;
            }
        }
    }
    let mut paths = Vec::with_capacity(unique.len());
    for (index, bytes) in unique.iter().enumerate() {
        let path = seeds_dir.join(format!("seed_{:04}.bin", index + 1));
        std::fs::write(&path, bytes).map_err(|error| FuzzForgeError::io(&path, error))?;
        paths.push(path);
    }
    Ok((generated, paths))
}

// ---------------------------------------------------------------------------
// scenario 指纹
// ---------------------------------------------------------------------------

/// 从 fuzz 日志里抽有序的 op/call 名并拼成指纹；抽不到任何 op 时返回空串。
///
/// 归一化：数字串（id / 计数）→ `N`，所以同一场景不同 id 得到同一指纹；
/// 地址 / 时间戳通常出现在参数里，抽名字时天然被丢弃。
pub fn scenario_fingerprint(log: &str) -> String {
    scenario_ops(log).join(" -> ")
}

/// 有序 op/call 名列表。
pub fn scenario_ops(log: &str) -> Vec<String> {
    let mut ops = Vec::new();
    for line in log.lines() {
        if let Some(op) = op_from_line(line) {
            ops.push(op);
        }
    }
    ops
}

fn op_from_line(line: &str) -> Option<String> {
    let trimmed = line.trim();
    if trimmed.is_empty() || is_noise_line(trimmed) {
        return None;
    }
    if let Some(name) = op_from_marker(trimmed) {
        return Some(normalize_op_name(&name));
    }
    op_from_call(trimmed).map(|name| normalize_op_name(&name))
}

/// libFuzzer / panic / ASan 的输出不是"场景操作"，直接排除。
fn is_noise_line(line: &str) -> bool {
    const NOISE: [&str; 16] = [
        "stat::",
        "INFO:",
        "WARNING:",
        "ERROR:",
        "SUMMARY:",
        "Done ",
        "Running ",
        "pulse",
        "artifact_prefix",
        "seed=",
        "cov:",
        "ft:",
        "exec/s",
        "panicked at ",
        "stack backtrace",
        "note: run with ",
    ];
    NOISE.iter().any(|marker| line.contains(marker))
        || line.starts_with('#')
        || line.starts_with("== ")
        || line.starts_with("MS:")
}

/// 支持 `op=push` / `op: push` / `[op] push` 这类显式标记。
fn op_from_marker(line: &str) -> Option<String> {
    for marker in ["op=", "op: ", "[op] "] {
        if let Some(index) = line.find(marker) {
            let rest = &line[index + marker.len()..];
            if let Some(name) = take_ident_path(rest) {
                return Some(name);
            }
        }
    }
    None
}

fn take_ident_path(text: &str) -> Option<String> {
    let trimmed = text.trim_start();
    let mut name = String::new();
    for ch in trimmed.chars() {
        if ch.is_alphanumeric() || ch == '_' || ch == ':' {
            name.push(ch);
        } else {
            break;
        }
    }
    let name = name.trim_matches(':').to_string();
    let first = name.chars().next()?;
    if first.is_alphabetic() || first == '_' {
        Some(name)
    } else {
        None
    }
}

/// 通用的 `foo::bar(...)` 调用抽取：找到 `(`，向前回溯标识符路径。
fn op_from_call(line: &str) -> Option<String> {
    let chars: Vec<char> = line.chars().collect();
    for (index, ch) in chars.iter().enumerate() {
        if *ch != '(' {
            continue;
        }
        let mut start = index;
        while start > 0 {
            let prev = chars[start - 1];
            if prev.is_alphanumeric() || prev == '_' || prev == ':' {
                start -= 1;
            } else {
                break;
            }
        }
        if start == index {
            continue;
        }
        let name: String = chars[start..index].iter().collect();
        let name = name.trim_start_matches(':');
        let first = name.chars().next()?;
        if !(first.is_alphabetic() || first == '_') {
            continue;
        }
        if start > 0 && chars[start - 1] == '!' {
            continue;
        }
        let last = match name.rsplit("::").next() {
            Some(segment) => segment,
            None => name,
        };
        const INTERNAL: [&str; 5] = ["panic", "unwrap", "expect", "assert", "format"];
        if INTERNAL.contains(&last) {
            continue;
        }
        return Some(name.to_string());
    }
    None
}

/// 数字串归一化成 `N`：`push_42` 与 `push_7` 视为同一操作。
fn normalize_op_name(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    let mut in_digits = false;
    for ch in name.chars() {
        if ch.is_ascii_digit() {
            if !in_digits {
                out.push('N');
                in_digits = true;
            }
        } else {
            out.push(ch);
            in_digits = false;
        }
    }
    out.trim_matches(':').to_string()
}

// ---------------------------------------------------------------------------
// 执行（修复前源码 + bounded replay）
// ---------------------------------------------------------------------------

#[derive(Default)]
struct ExecutionResult {
    runs: u64,
    hits: u64,
    /// 已写成 `crash_reports/harness_*_triage.{md,json}` 的命中数（供 `faio findings` 收录）。
    triage_written: u64,
    details: Vec<HitDetail>,
    reasons: Vec<String>,
    scenarios: BTreeSet<String>,
}

/// 一次命中（必须带 crash 栈才算）。
#[derive(Debug, Clone, Serialize)]
struct HitDetail {
    seed: String,
    scenario: String,
    crash_stack: String,
    log: String,
    exit: String,
}

impl ExecutionResult {
    fn fail(mut self, reason: String) -> Self {
        self.reasons.push(reason);
        self
    }
}

/// 预算秒数：`FAIO_REPLAY_MAX_SECS` 可覆盖（验收/运维限时用）。
fn replay_budget(hours: u32) -> Duration {
    let secs = std::env::var("FAIO_REPLAY_MAX_SECS")
        .ok()
        .and_then(|value| value.parse::<u64>().ok())
        .unwrap_or_else(|| u64::from(hours).saturating_mul(3600));
    Duration::from_secs(secs)
}

/// 在修复前源码快照上编译 harness 并逐个 seed 重放。
async fn execute(
    src: &Path,
    base: &Path,
    pre_fix_commit: &str,
    seeds: &[PathBuf],
    budget: Duration,
) -> ExecutionResult {
    let started = Instant::now();
    let mut result = ExecutionResult::default();

    let harnesses = find_harnesses(base, src);
    if harnesses.is_empty() {
        return result.fail(format!(
            "缺 harness：{} 与 {} 下都没有 harness_*.rs",
            base.join("harnesses").display(),
            src.join("fuzz/fuzz_targets").display()
        ));
    }

    let prefix = base.join("replay/prefix");
    if let Err(error) = snapshot_pre_fix(src, pre_fix_commit, &prefix).await {
        return result.fail(format!("修复前源码快照失败：{error}"));
    }
    if !prepare_fuzz_project(src, &prefix, &harnesses, &mut result.reasons) {
        return result;
    }

    // 编译 harness（最多 HARNESS_LIMIT 个）。
    let mut binaries: Vec<(String, PathBuf)> = Vec::new();
    for harness in harnesses.iter().take(HARNESS_LIMIT) {
        let target = match harness.file_stem().and_then(|stem| stem.to_str()) {
            Some(name) => name.to_string(),
            None => continue,
        };
        let remaining = budget.saturating_sub(started.elapsed());
        if remaining.is_zero() {
            result.reasons.push("预算在构建阶段耗尽".to_string());
            break;
        }
        match build_target(&prefix, &target, remaining.min(BUILD_TIMEOUT)).await {
            Ok(Some(binary)) => binaries.push((target, binary)),
            Ok(None) => result.reasons.push(format!("构建后找不到二进制：{target}")),
            Err(error) => result.reasons.push(format!("构建失败 {target}：{error}")),
        }
    }
    if binaries.is_empty() {
        result
            .reasons
            .push("没有可用的 harness 二进制，runs=0".to_string());
        return result;
    }

    let log_dir = base.join("replay/logs");
    for (target, binary) in &binaries {
        for seed in seeds {
            if started.elapsed().saturating_add(PER_SEED_TIMEOUT) > budget {
                result.reasons.push("预算耗尽，提前结束重放".to_string());
                return result;
            }
            let remaining = budget.saturating_sub(started.elapsed());
            let timeout = remaining.min(PER_SEED_TIMEOUT).max(Duration::from_secs(1));
            let seed_name = seed
                .file_name()
                .map(|name| name.to_string_lossy().to_string())
                .unwrap_or_else(|| "seed".to_string());
            let log_path = log_dir.join(format!("{target}_{seed_name}.log"));
            let stdout_path = log_dir.join(format!("{target}_{seed_name}.stdout.log"));
            let stderr_path = log_dir.join(format!("{target}_{seed_name}.stderr.log"));

            let spec = CommandSpec::new(binary.to_string_lossy().to_string(), prefix.join("fuzz"))
                .timeout(timeout)
                .arg("-runs=1")
                .arg("-print_final_stats=1")
                .arg(seed.to_string_lossy().to_string());
            // 显式走 faio-exec（唯一允许起子进程的层）；stdout/stderr 直接落文件。
            let outcome =
                match faio_exec::run_command(&spec, Some(&stdout_path), Some(&stderr_path)).await {
                    Ok(outcome) => outcome,
                    Err(error) => {
                        result
                            .reasons
                            .push(format!("重放 {target}/{seed_name} 失败：{error}"));
                        continue;
                    }
                };
            let text = format!(
                "{}\n{}",
                read_capped_str(&stdout_path, CAPTURE_LIMIT).unwrap_or_default(),
                read_capped_str(&stderr_path, CAPTURE_LIMIT).unwrap_or_default()
            );
            let _ = std::fs::write(&log_path, text.as_bytes());
            result.runs += 1;

            let fingerprint = scenario_fingerprint(&text);
            if !fingerprint.is_empty() {
                result.scenarios.insert(fingerprint.clone());
            }
            if !looks_like_crash(&text) {
                continue;
            }
            let Some(stack) = crash_stack_from_log(&text) else {
                continue;
            };
            // 只有"日志像崩溃 + 能抽出栈"才计 hit，绝不靠退出码猜。
            result.hits += 1;
            result.details.push(HitDetail {
                seed: seed_name,
                scenario: fingerprint,
                crash_stack: stack,
                log: log_path
                    .strip_prefix(base)
                    .map(|path| path.to_string_lossy().to_string())
                    .unwrap_or_else(|_| log_path.to_string_lossy().to_string()),
                exit: process_status_text(&outcome.kind),
            });
            // 命中后立刻推进 triage 管线：同一二进制、同一输入再重放 3 次，
            // 判定后写 crash_reports/，否则 `faio findings` 永远看不到 replay 命中。
            if let Some(md) = emit_triage_artifacts(
                base,
                &prefix,
                target,
                seed,
                binary,
                &text,
                pre_fix_commit,
            )
            .await
            {
                result.triage_written += 1;
                println!("triage 证据：{}", md.display());
            }
        }
    }
    result
}

/// replay 命中 → triage 管线：同一二进制、同一输入重放 3 次，机械判定后写
/// `<base>/crash_reports/harness_<id>_triage.{md,json}`，这样 `faio findings --out <base>`
/// 能把它当成正常 crash 证据收录。证据不足（启动失败/栈缺失/非确定性）返回 None，绝不硬造判定。
async fn emit_triage_artifacts(
    base: &Path,
    prefix: &Path,
    target: &str,
    seed: &Path,
    binary: &Path,
    first_log: &str,
    pre_fix_commit: &str,
) -> Option<PathBuf> {
    let mut texts = Vec::with_capacity(3);
    let mut replays = Vec::with_capacity(3);
    for i in 0..3 {
        let stdout = base
            .join("replay/logs")
            .join(format!("{target}_triage_{i}.out.log"));
        let stderr = base
            .join("replay/logs")
            .join(format!("{target}_triage_{i}.err.log"));
        let spec = CommandSpec::new(binary.to_string_lossy().to_string(), prefix.join("fuzz"))
            .timeout(PER_SEED_TIMEOUT)
            .env("RUST_BACKTRACE", "1")
            .arg(seed.to_string_lossy().to_string());
        let outcome = faio_exec::run_command(&spec, Some(&stdout), Some(&stderr))
            .await
            .ok()?;
        let text = format!(
            "{}\n{}",
            read_capped_str(&stdout, CAPTURE_LIMIT).unwrap_or_default(),
            read_capped_str(&stderr, CAPTURE_LIMIT).unwrap_or_default()
        );
        texts.push(text.clone());
        replays.push(Replay {
            exit_code: replay_exit_code(outcome.kind),
            stack_top: crate::triage_cmd::extract_stack_top(&text),
            message: faio_agents::triage::message_from_text(&text),
            raw_stderr: Some(text.clone()),
        });
    }
    let harness_id = harness_id_from_target(target);
    let table_sha = read_table_sha(base);
    let evidence = CrashEvidence {
        harness_id: harness_id.clone(),
        artifact: seed.to_path_buf(),
        binary: binary.to_path_buf(),
        panic_at: fuzzlog::panic_location(first_log),
        replays,
        table_sha: table_sha.clone(),
        crate_src: Some(prefix.to_path_buf()),
        harness_src: Some(prefix.join("fuzz/fuzz_targets").join(format!("{target}.rs"))),
    };
    let table = PanicTable::scan(prefix);
    let verdict = triage(&evidence, &table).ok()?;
    write_triage_files(
        base,
        &harness_id,
        seed,
        binary,
        &texts,
        &table_sha,
        evidence.crate_src.as_deref(),
        &verdict,
        pre_fix_commit,
    )
}

#[allow(clippy::too_many_arguments)]
fn write_triage_files(
    base: &Path,
    harness_id: &str,
    seed: &Path,
    binary: &Path,
    texts: &[String],
    table_sha: &str,
    crate_src: Option<&Path>,
    verdict: &Triage,
    pre_fix_commit: &str,
) -> Option<PathBuf> {
    // 独立命名空间：绝不写 `crash_reports/`（campaign 的证据归 campaign）。
    let dir = base.join("replay/triage");
    std::fs::create_dir_all(&dir).ok()?;
    let seed_name = seed
        .file_stem()
        .map(|name| name.to_string_lossy().to_string())
        .unwrap_or_else(|| "seed".to_string());
    let stem = format!("harness_{harness_id}_{seed_name}");
    let md_path = dir.join(format!("{stem}_triage.md"));
    let body = format!(
        "{}\n\n## 证据\n\n- panic 表 sha256：`{table_sha}`\n- 二进制：`{}`\n- 输入：`{}`\n- 来源：`replay`\n- 修复前 commit：`{pre_fix_commit}`\n",
        render_repair(verdict, harness_id, &seed.display().to_string()),
        binary.display(),
        seed.display(),
    );
    std::fs::write(&md_path, body.as_bytes()).ok()?;
    let json_path = dir.join(format!("{stem}_triage.json"));
    let body = serde_json::json!({
        "harness_id": harness_id,
        "verdict": verdict.verdict.label(),
        "anchor": verdict.anchor,
        "repro_command": verdict.repro_command,
        "doc_mismatch": verdict.doc_mismatch,
        "table_sha": table_sha,
        "crate_frame": crate_frame_from_texts(texts, crate_src),
        "attribution_kind": verdict.attribution.kind.label(),
        "attribution_reason": &verdict.attribution.reason,
        "oracle": verdict.attribution.oracle.map(faio_agents::oracle::kind_name),
        "source": "replay",
        "pre_fix_commit": pre_fix_commit,
        "seed": seed.display().to_string(),
        "binary": binary.display().to_string(),
    });
    std::fs::write(&json_path, serde_json::to_vec_pretty(&body).ok()?).ok()?;
    Some(md_path)
}

fn replay_exit_code(kind: ProcessKind) -> i32 {
    match kind {
        ProcessKind::Exited(code) => code,
        ProcessKind::Signaled(signal) => 128 + signal,
        ProcessKind::TimedOut => -1,
        ProcessKind::SpawnFailed => -2,
    }
}

fn harness_id_from_target(target: &str) -> String {
    target.strip_prefix("harness_").unwrap_or(target).to_string()
}

fn read_table_sha(base: &Path) -> String {
    std::fs::read_to_string(base.join("panic_sites.meta.md"))
        .ok()
        .and_then(|meta| {
            meta.lines()
                .find_map(|line| line.strip_prefix("- sha256：").map(|s| s.trim().to_string()))
        })
        .unwrap_or_else(|| "<未记录>".to_string())
}

fn crate_frame_from_texts(texts: &[String], src: Option<&Path>) -> Option<String> {
    let prefix = src?.display().to_string();
    texts
        .iter()
        .flat_map(|text| text.split(" at ").skip(1))
        .filter_map(|loc| loc.split_whitespace().next())
        .map(|loc| loc.trim_end_matches(',').to_string())
        .find(|loc| {
            loc.starts_with(&prefix)
                && !loc.contains("fuzz_targets")
                && !loc.contains("/fuzz/")
                && !loc.contains("/rustc/")
                && !loc.contains("/library/core/")
                && !loc.contains("/library/std/")
        })
}

/// 找现有 harness：优先 `<base>/harnesses/`，回退到源码树 `fuzz/fuzz_targets/`。
fn find_harnesses(base: &Path, src: &Path) -> Vec<PathBuf> {
    for dir in [base.join("harnesses"), src.join("fuzz/fuzz_targets")] {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        let mut files: Vec<PathBuf> = entries
            .flatten()
            .map(|entry| entry.path())
            .filter(|path| path.is_file())
            .filter(|path| {
                path.file_name()
                    .and_then(|name| name.to_str())
                    .is_some_and(|name| {
                        // 按语言的扩展名认：C/C++ 项目的 harness 是 .c/.cc/.cpp。
                        name.starts_with("harness_")
                            && [".rs", ".c", ".cc", ".cpp"].iter().any(|e| name.ends_with(e))
                    })
            })
            .collect();
        if !files.is_empty() {
            files.sort();
            return files;
        }
    }
    Vec::new()
}

/// 把 fix commit 的父提交导出成只读快照，避免改动调用者的 git 工作树。
async fn snapshot_pre_fix(src: &Path, pre_fix_commit: &str, prefix: &Path) -> Result<(), String> {
    if prefix.is_dir() {
        return Ok(());
    }
    std::fs::create_dir_all(prefix).map_err(|error| format!("创建快照目录失败：{error}"))?;
    let tar = prefix.with_extension("tar");
    let args = [
        "archive".to_string(),
        "--format=tar".to_string(),
        "-o".to_string(),
        tar.to_string_lossy().to_string(),
        pre_fix_commit.to_string(),
    ];
    let captured = capture("git", &args, src, Duration::from_secs(300)).await?;
    if !captured.success {
        return Err(format!("git archive 失败：{}", tail(&captured.stderr, 300)));
    }
    let tar_args = [
        "-xf".to_string(),
        tar.to_string_lossy().to_string(),
        "-C".to_string(),
        prefix.to_string_lossy().to_string(),
    ];
    let extracted = capture("tar", &tar_args, prefix, Duration::from_secs(300)).await?;
    let _ = std::fs::remove_file(&tar);
    if !extracted.success {
        return Err(format!("tar 解包失败：{}", tail(&extracted.stderr, 300)));
    }
    Ok(())
}

/// 把 fuzz 工程（Cargo.toml / fuzz_targets / .cargo）拷进快照；缺工程目录就返回 false。
fn prepare_fuzz_project(
    src: &Path,
    prefix: &Path,
    harnesses: &[PathBuf],
    reasons: &mut Vec<String>,
) -> bool {
    let src_fuzz = src.join("fuzz");
    if !src_fuzz.is_dir() {
        reasons.push(format!(
            "修复前源码没有 fuzz/ 工程（{}），无法编译 harness",
            src_fuzz.display()
        ));
        return false;
    }
    let dst_fuzz = prefix.join("fuzz");
    let dst_targets = dst_fuzz.join("fuzz_targets");
    if let Err(error) = std::fs::create_dir_all(&dst_targets) {
        reasons.push(format!("创建 fuzz_targets 失败：{error}"));
        return false;
    }
    for name in [
        "Cargo.toml",
        "Cargo.lock",
        "rust-toolchain",
        "rust-toolchain.toml",
    ] {
        let from = src_fuzz.join(name);
        if from.is_file() {
            if let Err(error) = std::fs::copy(&from, dst_fuzz.join(name)) {
                reasons.push(format!("拷贝 {name} 失败：{error}"));
            }
        }
    }
    let src_cargo = src_fuzz.join(".cargo");
    if src_cargo.is_dir() {
        let _ = copy_shallow_dir(&src_cargo, &dst_fuzz.join(".cargo"));
    }
    let src_targets = src_fuzz.join("fuzz_targets");
    if src_targets.is_dir() {
        if let Ok(entries) = std::fs::read_dir(&src_targets) {
            for entry in entries.flatten() {
                let path = entry.path();
                if path.extension().is_some_and(|ext| ext == "rs") {
                    if let Some(name) = path.file_name() {
                        let _ = std::fs::copy(&path, dst_targets.join(name));
                    }
                }
            }
        }
    }
    // 来自 <base>/harnesses 的 harness 额外覆盖写入。
    for harness in harnesses {
        let from_src = harness.starts_with(&src_targets);
        if from_src {
            continue;
        }
        if let Some(name) = harness.file_name() {
            if let Err(error) = std::fs::copy(harness, dst_targets.join(name)) {
                reasons.push(format!("拷贝 harness {} 失败：{error}", harness.display()));
            }
        }
    }
    if !dst_fuzz.join("Cargo.toml").is_file() {
        reasons.push("修复前源码快照里没有 fuzz/Cargo.toml".to_string());
        return false;
    }
    true
}

fn copy_shallow_dir(from: &Path, to: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(to)?;
    for entry in std::fs::read_dir(from)? {
        let entry = entry?;
        let path = entry.path();
        if path.is_file() {
            std::fs::copy(&path, to.join(entry.file_name()))?;
        }
    }
    Ok(())
}

/// `cargo fuzz build <target>`，返回产出的二进制路径。
async fn build_target(
    prefix: &Path,
    target: &str,
    timeout: Duration,
) -> Result<Option<PathBuf>, String> {
    let fuzz_dir = prefix.join("fuzz");
    let args = ["fuzz".to_string(), "build".to_string(), target.to_string()];
    let captured = capture("cargo", &args, &fuzz_dir, timeout).await?;
    if captured.timed_out {
        return Err("cargo fuzz build 超时".to_string());
    }
    if !captured.success {
        return Err(tail(&captured.stderr, 400));
    }
    let candidates = [
        fuzz_dir
            .join("target/x86_64-unknown-linux-gnu/release")
            .join(target),
        fuzz_dir.join("target/release").join(target),
        fuzz_dir.join("target/debug").join(target),
    ];
    for candidate in candidates {
        if candidate.is_file() {
            return Ok(Some(candidate));
        }
    }
    Ok(None)
}

fn looks_like_crash(text: &str) -> bool {
    const MARKERS: [&str; 7] = [
        "panicked at ",
        "AddressSanitizer",
        "LeakSanitizer",
        "MemorySanitizer",
        "== ERROR:",
        "SUMMARY: libFuzzer",
        "ERROR: libFuzzer",
    ];
    MARKERS.iter().any(|marker| text.contains(marker))
}

/// 从日志里抽 crash 栈（panic 位置优先，其次 ASan 摘要）。
fn crash_stack_from_log(text: &str) -> Option<String> {
    fuzzlog::panic_location(text)
        .or_else(|| fuzzlog::asan_summary(text))
        .or_else(|| fuzzlog::message_from_text(text))
        .map(|stack| stack.chars().take(400).collect())
}

// ---------------------------------------------------------------------------
// scenario 覆盖（已有日志）
// ---------------------------------------------------------------------------

/// 扫描 `<base>` 下已有 fuzz 日志，按指纹去重后返回。
fn collect_existing_scenarios(base: &Path) -> BTreeSet<String> {
    let mut logs = Vec::new();
    collect_logs(base, 0, &mut logs);
    logs.sort();
    let mut scenarios = BTreeSet::new();
    for log in logs.iter().take(300) {
        if let Ok(text) = read_capped_str(log, 256 * 1024) {
            let fingerprint = scenario_fingerprint(&text);
            if !fingerprint.is_empty() {
                scenarios.insert(fingerprint);
            }
        }
    }
    scenarios
}

fn collect_logs(dir: &Path, depth: usize, out: &mut Vec<PathBuf>) {
    if depth > 5 || out.len() >= 300 {
        return;
    }
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    let mut sorted: Vec<_> = entries.flatten().collect();
    sorted.sort_by_key(|entry| entry.file_name());
    for entry in sorted {
        let path = entry.path();
        if path.is_dir() {
            let name = entry.file_name();
            let name = name.to_string_lossy();
            if matches!(name.as_ref(), "target" | ".git" | "prefix" | "seeds") {
                continue;
            }
            collect_logs(&path, depth + 1, out);
        } else if path.extension().is_some_and(|ext| ext == "log") {
            out.push(path);
        }
    }
}

// ---------------------------------------------------------------------------
// report / findings
// ---------------------------------------------------------------------------

#[derive(Debug, Serialize)]
struct ReplayReport {
    #[serde(rename = "crate")]
    crate_name: String,
    fix_commit: String,
    pre_fix_commit: String,
    seeds_generated: usize,
    seeds_deduped: usize,
    scenarios: usize,
    runs: u64,
    hits: u64,
    /// 已落盘 replay 独立 triage 证据的命中数（不写 campaign 的 crash_reports/）。
    triage_written: u64,
    evidence_kind: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    reasons: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    hit_details: Vec<HitDetail>,
}

fn write_report(base: &Path, report: &ReplayReport) -> Result<PathBuf, FuzzForgeError> {
    let path = base.join("replay/report.json");
    faio_store::atomic_write_json(&path, report)?;
    Ok(path)
}

#[derive(Debug, PartialEq, Eq)]
enum MergeStatus {
    Merged(usize),
    MissingIndex,
    Unsupported(String),
}

/// 把带 crash 栈的 hit 合并进 `<base>/findings/index.json`（不存在就不创建）。
///
/// 只写 `evidence_kind:"replay"` 与 `replay:{fix_commit, scenario}`；
/// 不写 `confirmed`，也不覆盖已有条目；按 (fix_commit, scenario, seed) 去重。
fn merge_findings_index(
    base: &Path,
    crate_name: &str,
    fix_commit: &str,
    details: &[HitDetail],
) -> Result<MergeStatus, FuzzForgeError> {
    let path = base.join("findings/index.json");
    if !path.is_file() {
        return Ok(MergeStatus::MissingIndex);
    }
    let text = std::fs::read_to_string(&path).map_err(|error| FuzzForgeError::io(&path, error))?;
    let mut root: serde_json::Value = serde_json::from_str(&text)?;
    let entries: &mut Vec<serde_json::Value> = match &mut root {
        serde_json::Value::Array(items) => items,
        serde_json::Value::Object(map) => match map.get_mut("findings") {
            Some(serde_json::Value::Array(items)) => items,
            _ => {
                return Ok(MergeStatus::Unsupported(
                    "既不是数组，也没有 findings 数组".to_string(),
                ))
            }
        },
        _ => {
            return Ok(MergeStatus::Unsupported(
                "既不是数组，也不是对象".to_string(),
            ))
        }
    };

    let mut existing: HashSet<(String, String, String)> =
        entries.iter().filter_map(entry_key).collect();
    let mut merged = 0usize;
    for detail in details {
        if detail.crash_stack.trim().is_empty() {
            // 没有 crash 栈的不是 hit，绝不合并。
            continue;
        }
        let key = (
            fix_commit.to_string(),
            detail.scenario.clone(),
            detail.seed.clone(),
        );
        if existing.contains(&key) {
            continue;
        }
        entries.push(serde_json::json!({
            "crate": crate_name,
            "evidence_kind": "replay",
            "replay": {
                "fix_commit": fix_commit,
                "scenario": detail.scenario,
            },
            "seed": detail.seed,
            "crash_stack": detail.crash_stack,
            "log": detail.log,
            "exit": detail.exit,
            "found_by": "faio replay",
        }));
        existing.insert(key);
        merged += 1;
    }
    if merged > 0 {
        faio_store::atomic_write_json(&path, &root)?;
    }
    Ok(MergeStatus::Merged(merged))
}

fn entry_key(value: &serde_json::Value) -> Option<(String, String, String)> {
    let replay = value.get("replay")?;
    let fix = replay.get("fix_commit")?.as_str()?.to_string();
    let scenario = replay.get("scenario")?.as_str()?.to_string();
    let seed = value
        .get("seed")
        .and_then(|seed| seed.as_str())
        .unwrap_or_default()
        .to_string();
    Some((fix, scenario, seed))
}

// ---------------------------------------------------------------------------
// 小工具
// ---------------------------------------------------------------------------

/// 读文件尾部至多 `cap` 字节，非法 UTF-8 用替换字符兜底。
fn read_capped_str(path: &Path, cap: usize) -> std::io::Result<String> {
    let bytes = std::fs::read(path)?;
    let start = bytes.len().saturating_sub(cap);
    Ok(String::from_utf8_lossy(&bytes[start..]).into_owned())
}

/// 取文本尾部（报错信息用），按字符边界截断。
fn tail(text: &str, max_chars: usize) -> String {
    let text = text.trim();
    let count = text.chars().count();
    if count <= max_chars {
        return text.to_string();
    }
    text.chars().skip(count - max_chars).collect()
}


    /// 钉住 C 路径：`faio replay` 必须能列出 `.c/.cc/.cpp` 的 harness。
    ///
    /// 2026-11-14 之前这里只认 `.rs`，C 项目上 `find_harnesses` 恒为空，
    /// `faio replay` 直接报"没有可重放的 harness"——C 的修复验证链路整条缺失。
    #[test]
    fn find_harnesses_lists_c_sources() {
        let base = std::env::temp_dir().join(format!("ff_replay_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(base.join("harnesses")).unwrap();
        std::fs::write(base.join("harnesses/harness_0001.c"), "void harness(void){}\n").unwrap();
        std::fs::write(base.join("harnesses/harness_0002.cpp"), "int x;\n").unwrap();
        std::fs::write(base.join("harnesses/harness_0003.rs"), "fn f(){}\n").unwrap();
        std::fs::write(base.join("harnesses/notes.txt"), "x\n").unwrap();

        let got = find_harnesses(&base, &base.join("src"));
        let names: Vec<String> = got
            .iter()
            .filter_map(|p| p.file_name().and_then(|n| n.to_str()).map(|s| s.to_string()))
            .collect();
        assert_eq!(
            names,
            vec!["harness_0001.c", "harness_0002.cpp", "harness_0003.rs"],
            "三种扩展名都要认，notes.txt 不许混进来"
        );
        let _ = std::fs::remove_dir_all(&base);
    }
#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    struct TestDir {
        path: PathBuf,
    }

    impl TestDir {
        fn new(tag: &str) -> Self {
            static SEQ: AtomicU64 = AtomicU64::new(0);
            let seq = SEQ.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir()
                .join(format!("ff-replay-test-{tag}-{}-{seq}", std::process::id()));
            fs::create_dir_all(&path).expect("创建测试目录");
            Self { path }
        }

        fn path(&self) -> &Path {
            &self.path
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    fn git(dir: &Path, args: &[&str]) {
        let output = std::process::Command::new("git")
            .arg("-C")
            .arg(dir)
            .args(args)
            .env("GIT_AUTHOR_NAME", "ff-test")
            .env("GIT_AUTHOR_EMAIL", "ff-test@example.com")
            .env("GIT_COMMITTER_NAME", "ff-test")
            .env("GIT_COMMITTER_EMAIL", "ff-test@example.com")
            .output()
            .expect("启动 git");
        assert!(
            output.status.success(),
            "git {:?} 失败：{}",
            args,
            String::from_utf8_lossy(&output.stderr)
        );
    }

    fn git_stdout(dir: &Path, args: &[&str]) -> String {
        let output = std::process::Command::new("git")
            .arg("-C")
            .arg(dir)
            .args(args)
            .output()
            .expect("启动 git");
        assert!(output.status.success(), "git {:?} 失败", args);
        String::from_utf8_lossy(&output.stdout).trim().to_string()
    }

    /// 造一个最小 git 仓库：base 提交 + 一个"修复提交"（测试里带字节字面量）。
    fn init_fix_repo(dir: &Path) -> String {
        git(dir, &["init", "-q"]);
        fs::write(dir.join("lib.rs"), "pub fn f() {}\n").expect("写 lib");
        git(dir, &["add", "."]);
        git(dir, &["commit", "-q", "-m", "base"]);

        fs::create_dir_all(dir.join("tests")).expect("tests");
        fs::write(
            dir.join("tests/regression.rs"),
            "#[test]\nfn regression() {\n    let input = b\"\\x01\\x02\\x03\";\n    let _ = input;\n}\n",
        )
        .expect("写测试");
        git(dir, &["add", "."]);
        git(dir, &["commit", "-q", "-m", "fix"]);
        git_stdout(dir, &["rev-parse", "HEAD"])
    }

    #[test]
    fn extract_literals_reads_bytes_arrays_and_strings() {
        let code = r#"
            let a = b"\x00\x01\xff";
            let b = &[0x41, 0x42u8, 0x43];
            let c = "hello";
            let d = b'Z';
            let e = br"raw-bytes";
            let f = [1, 2, 3];
        "#;
        let literals = extract_literals(code);

        assert!(literals.contains(&vec![0x00, 0x01, 0xff]));
        assert!(literals.contains(&vec![0x41, 0x42, 0x43]));
        assert!(literals.contains(&b"hello".to_vec()));
        assert!(literals.contains(&vec![b'Z']));
        assert!(literals.contains(&b"raw-bytes".to_vec()));
        assert!(literals.contains(&vec![1, 2, 3]));
    }

    #[test]
    fn extract_literals_handles_escapes() {
        let literals = extract_literals(r#" let s = b"tab\there\n"; let u = "\u{4e2d}"; "#);
        assert!(literals.contains(&b"tab\there\n".to_vec()));
        assert!(literals.contains(&"中".as_bytes().to_vec()));
    }

    #[test]
    fn added_lines_ignore_removed_and_context() {
        let diff = "--- a/tests/t.rs\n+++ b/tests/t.rs\n@@\n-    let old = b\"old\";\n+    let new = b\"new\";\n     let ctx = b\"ctx\";\n";
        let added = added_lines(diff);
        assert_eq!(added, vec!["    let new = b\"new\";"]);
        let literals = extract_literals(added[0]);
        assert_eq!(literals, vec![b"new".to_vec()]);
    }

    #[test]
    fn seed_files_dedupe_by_content_and_drop_empty() {
        let dir = TestDir::new("seeds");
        let literals = vec![
            b"same".to_vec(),
            b"same".to_vec(),
            Vec::new(),
            b"other".to_vec(),
            vec![0u8; MAX_SEED_BYTES + 1],
        ];
        let (generated, files) = write_seed_files(dir.path(), literals).expect("写种子");
        assert_eq!(generated, 5);
        assert_eq!(files.len(), 2);
        let contents: HashSet<Vec<u8>> = files
            .iter()
            .map(|path| fs::read(path).expect("读种子"))
            .collect();
        assert!(contents.contains(b"same".as_slice()));
        assert!(contents.contains(b"other".as_slice()));
    }

    #[test]
    fn scenario_fingerprint_is_stable_under_runtime_noise() {
        let first = "op=push id=1 addr=0x7f00\nop=pop id=2 addr=0x7f10\n";
        let second = "op=push id=99 addr=0xdead\nop=pop id=7 addr=0xbeef\n";
        assert_eq!(scenario_fingerprint(first), scenario_fingerprint(second));
        assert_eq!(
            scenario_fingerprint(first),
            "push -> pop",
            "指纹应只保留 op 名"
        );
    }

    #[test]
    fn scenario_fingerprint_normalizes_ids_in_names() {
        let first = "target::push_42(0x01)\ntarget::pop_7(0x02)\n";
        let second = "target::push_1(0x99)\ntarget::pop_2(0x88)\n";
        assert_eq!(scenario_fingerprint(first), scenario_fingerprint(second));
    }

    #[test]
    fn scenario_fingerprint_order_matters() {
        let push_then_pop = "op=push\nop=pop\n";
        let pop_then_push = "op=pop\nop=push\n";
        assert_ne!(
            scenario_fingerprint(push_then_pop),
            scenario_fingerprint(pop_then_push)
        );
    }

    #[test]
    fn scenario_fingerprints_dedupe() {
        let log_a = "op=push\nop=pop\n";
        let log_b = "op=push id=5\nop=pop id=6\n";
        let mut scenarios = BTreeSet::new();
        scenarios.insert(scenario_fingerprint(log_a));
        scenarios.insert(scenario_fingerprint(log_b));
        assert_eq!(scenarios.len(), 1);
    }

    #[test]
    fn scenario_fingerprint_ignores_libfuzzer_noise() {
        let log = "#1 DONE cov: 12 ft: 30\nstat::number_of_executed_units: 100\nINFO: seed=1\n";
        assert_eq!(scenario_fingerprint(log), "");
    }

    #[test]
    fn merge_findings_requires_stack_and_dedupes() {
        let dir = TestDir::new("merge");
        let findings_dir = dir.path().join("findings");
        fs::create_dir_all(&findings_dir).expect("findings");
        let index = findings_dir.join("index.json");
        fs::write(&index, r#"{"findings":[]}"#).expect("写 index");

        let detail = HitDetail {
            seed: "seed_0001.bin".to_string(),
            scenario: "push -> pop".to_string(),
            crash_stack: "/src/lib.rs:10:5".to_string(),
            log: "replay/logs/a.log".to_string(),
            exit: "exited(77)".to_string(),
        };
        let empty_stack = HitDetail {
            crash_stack: String::new(),
            ..detail.clone()
        };

        let status =
            merge_findings_index(dir.path(), "demo", "abc123", &[detail.clone(), empty_stack])
                .expect("merge");
        assert_eq!(status, MergeStatus::Merged(1));

        // 重复合并：同 (fix, scenario, seed) 不重复写。
        let status = merge_findings_index(dir.path(), "demo", "abc123", &[detail]).expect("merge");
        assert_eq!(status, MergeStatus::Merged(0));

        let text = fs::read_to_string(&index).expect("读 index");
        let value: serde_json::Value = serde_json::from_str(&text).expect("解析 index");
        let entries = value
            .get("findings")
            .and_then(|findings| findings.as_array())
            .expect("findings 数组");
        assert_eq!(entries.len(), 1);
        assert_eq!(
            entries[0].get("evidence_kind").and_then(|v| v.as_str()),
            Some("replay")
        );
        assert_eq!(
            entries[0]
                .get("replay")
                .and_then(|replay| replay.get("fix_commit"))
                .and_then(|v| v.as_str()),
            Some("abc123")
        );
        // 绝不写 confirmed。
        assert!(entries[0].get("confirmed").is_none());
    }

    #[test]
    fn merge_findings_does_not_create_missing_index() {
        let dir = TestDir::new("merge-missing");
        let detail = HitDetail {
            seed: "seed_0001.bin".to_string(),
            scenario: "push".to_string(),
            crash_stack: "/src/lib.rs:1:1".to_string(),
            log: "log".to_string(),
            exit: "exited(77)".to_string(),
        };
        let status = merge_findings_index(dir.path(), "demo", "abc", &[detail]).expect("merge");
        assert_eq!(status, MergeStatus::MissingIndex);
        assert!(!dir.path().join("findings/index.json").exists());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn replay_hit_feeds_triage_pipeline() {
        use std::os::unix::fs::PermissionsExt;

        let dir = TestDir::new("triage");
        let base = dir.path().join("out");
        let prefix = base.join("replay/prefix");
        fs::create_dir_all(prefix.join("fuzz")).expect("fuzz");
        fs::create_dir_all(base.join("replay/logs")).expect("logs");
        let binary = prefix.join("fuzz/fake_target");
        fs::write(
            &binary,
            "#!/bin/sh\necho \"thread 'main' panicked at src/lib.rs:7:5: boom\" >&2\nexit 101\n",
        )
        .expect("写假二进制");
        let mut perm = fs::metadata(&binary).expect("meta").permissions();
        perm.set_mode(0o755);
        fs::set_permissions(&binary, perm).expect("chmod");
        let seed = base.join("replay/seeds/seed_0001.bin");
        fs::create_dir_all(seed.parent().expect("parent")).expect("seeds");
        fs::write(&seed, b"\x01").expect("写 seed");
        let log = "thread 'main' panicked at src/lib.rs:7:5: boom\n";

        let md = emit_triage_artifacts(
            &base,
            &prefix,
            "harness_0001",
            &seed,
            &binary,
            log,
            "deadbeef",
        )
        .await
        .expect("应写 triage 证据");
        assert!(
            md.ends_with("harness_0001_seed_0001_triage.md"),
            "{}",
            md.display()
        );
        let body = fs::read_to_string(&md).expect("读 md");
        assert!(body.contains("判定：`candidate`"), "{body}");
        let json: serde_json::Value = serde_json::from_str(
            &fs::read_to_string(
                base.join("replay/triage/harness_0001_seed_0001_triage.json"),
            )
            .expect("读 json"),
        )
        .expect("解析 json");
        assert_eq!(
            json.get("verdict").and_then(|v| v.as_str()),
            Some("candidate")
        );
        assert_eq!(json.get("source").and_then(|v| v.as_str()), Some("replay"));
    }

    #[test]
    fn report_serializes_required_fields() {
        let dir = TestDir::new("report");
        let report = ReplayReport {
            crate_name: "smallvec".to_string(),
            fix_commit: "abc".to_string(),
            pre_fix_commit: "def".to_string(),
            seeds_generated: 5,
            seeds_deduped: 3,
            scenarios: 2,
            runs: 0,
            hits: 0,
            triage_written: 0,
            evidence_kind: "none".to_string(),
            reasons: vec!["test".to_string()],
            hit_details: Vec::new(),
        };
        let path = write_report(dir.path(), &report).expect("写 report");
        let text = fs::read_to_string(&path).expect("读 report");
        let value: serde_json::Value = serde_json::from_str(&text).expect("解析 report");
        for key in [
            "crate",
            "fix_commit",
            "seeds_generated",
            "seeds_deduped",
            "scenarios",
            "runs",
            "hits",
            "evidence_kind",
        ] {
            assert!(value.get(key).is_some(), "report 缺字段 {key}: {text}");
        }
        assert_eq!(
            value.get("crate").and_then(|v| v.as_str()),
            Some("smallvec")
        );
    }

    #[tokio::test]
    async fn git_show_returns_changed_files_and_added_literals() {
        let dir = TestDir::new("git");
        let fix = init_fix_repo(dir.path());

        let changed = git_show_name_only(dir.path(), &fix).await.expect("changed");
        assert!(changed.iter().any(|path| path == "tests/regression.rs"));

        let diff = git_show_file_diff(dir.path(), &fix, "tests/regression.rs")
            .await
            .expect("diff");
        assert!(diff.contains("#[test]"));
        let literals: Vec<Vec<u8>> = added_lines(&diff)
            .iter()
            .flat_map(|line| extract_literals(line))
            .collect();
        assert!(
            literals.contains(&vec![0x01, 0x02, 0x03]),
            "应抽到测试里的字节串: {literals:?}"
        );
    }

    /// 端到端（静态路径）：`--hours 0` 时也必须产出 report.json 与 seed 文件，
    /// 且 runs/hits 如实为 0、evidence_kind=none，绝不伪造命中。
    #[tokio::test]
    async fn run_writes_report_with_runs_zero_when_budget_is_zero() {
        let dir = TestDir::new("run-static");
        let fix = init_fix_repo(dir.path());
        let base = dir.path().join("out");

        run(ReplayCliArgs {
            crate_name: "demo".to_string(),
            src: dir.path().to_path_buf(),
            base: base.clone(),
            fix_commit: fix,
            hours: 0,
        })
        .await
        .expect("replay");

        let text = fs::read_to_string(base.join("replay/report.json")).expect("读 report");
        let value: serde_json::Value = serde_json::from_str(&text).expect("解析 report");
        assert_eq!(value.get("runs").and_then(|v| v.as_u64()), Some(0));
        assert_eq!(value.get("hits").and_then(|v| v.as_u64()), Some(0));
        assert_eq!(
            value.get("evidence_kind").and_then(|v| v.as_str()),
            Some("none")
        );
        assert!(
            value
                .get("seeds_deduped")
                .and_then(|v| v.as_u64())
                .unwrap_or(0)
                >= 1,
            "应至少抽到一个 seed: {text}"
        );
        assert!(base.join("replay/seeds").is_dir());
        // 没有 hits，不写 findings 账本。
        assert!(!base.join("findings/index.json").exists());
    }
}
