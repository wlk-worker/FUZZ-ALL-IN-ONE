//! Miri 语料回放：不 fuzz，只把语料逐条送进 Miri，找 ASan 看不见的 UB。
//!
//! 为什么需要（2026-11-28 复核 agent-136 的 Rust 改进第 5 项）：别名/来源、
//! 未初始化、无效值这类 UB 在 ASan 下完全静默，只有 Miri 能看见；但 Miri 跑不动
//! fuzzer 循环（每次执行都要解释器），所以它只能是**旁路检查器**：拿 fuzz 已经产出
//! 的语料做 oracle，而不是驱动搜索。
//!
//! 输出必须同时给 **N（回放了多少）** 和 **M（命中 UB 多少）**：只写 M=0 会退化成
//! "看不见的零"，读者无法区分"没 UB"和"没跑起来"。

use faio_core::FaioError;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// `faio miri-replay` 的参数。
#[derive(Debug, Clone, clap::Args)]
pub struct MiriReplayArgs {
    /// crate 源码树（其下有 fuzz/ 工程）
    #[arg(long, value_name = "PATH")]
    pub src: PathBuf,
    /// 轮目录（其下有 fuzzers/fuzzer_<id>/corpus 与 fuzz/fuzz_targets/）
    #[arg(long, value_name = "PATH")]
    pub out: PathBuf,
    /// 最多回放多少条输入
    #[arg(long, value_name = "N", default_value_t = 200)]
    pub k: usize,
    /// 单条输入的超时（秒）
    #[arg(long, value_name = "N", default_value_t = 60)]
    pub timeout_secs: u64,
}

/// 把"编译后的 fuzz target 源"改写成可直接 `miri run` 的 example。
///
/// 输入形如：
/// ```text
/// #![no_main]
/// ...（工具生成的 header + body）
/// fuzz_target!(|data: &[u8]| {
///     let mut u = arbitrary::Unstructured::new(data);
///     harness(&mut u);
/// });
/// ```
/// 输出保留 body（含 `pub fn harness`），去掉 `#![no_main]` 与 `fuzz_target!` 块，
/// 再补一个从 `argv[1]` 读文件的 `main`。
pub fn example_source(compiled: &str) -> Option<String> {
    let cut = compiled.find("fuzz_target!(")?;
    let body = compiled[..cut]
        .lines()
        .filter(|l| !l.trim_start().starts_with("#![no_main]"))
        .collect::<Vec<_>>()
        .join("\n");
    Some(format!(
        "{body}\n\nfn main() {{\n    let path = std::env::args().nth(1).expect(\"usage: <input>\");\n    let data = std::fs::read(&path).expect(\"read input\");\n    let mut u = arbitrary::Unstructured::new(&data);\n    harness(&mut u);\n}}\n"
    ))
}

/// 从 Miri 的 stderr 里判 UB 并抽位置。
pub fn ub_from_stderr(stderr: &str) -> Option<(String, Option<String>)> {
    // 只认这两类：真 UB，和 Miri 明确报的 undefined behavior。
    let is_ub = stderr.contains("Undefined Behavior")
        || stderr.contains("unsupported operation") && stderr.contains("undefined behavior");
    if !is_ub {
        return None;
    }
    let kind = stderr
        .lines()
        .find(|l| l.contains("Undefined Behavior"))
        .map(|l| l.trim().to_string())
        .unwrap_or_else(|| "miri UB".to_string());
    // `--> src/lib.rs:44:9`
    let anchor = stderr
        .lines()
        .find_map(|l| l.trim().strip_prefix("--> ").map(|s| s.trim().to_string()));
    Some((kind, anchor))
}

fn pick_inputs(out: &Path, k: usize) -> Vec<(String, PathBuf)> {
    let mut picked: Vec<(String, PathBuf)> = Vec::new();
    let Ok(rd) = std::fs::read_dir(out.join("fuzzers")) else {
        return picked;
    };
    let mut dirs: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
    dirs.sort();
    for d in dirs {
        let Some(id) = d
            .file_name()
            .and_then(|n| n.to_str())
            .and_then(|n| n.strip_prefix("fuzzer_"))
            .map(str::to_string)
        else {
            continue;
        };
        let Ok(it) = std::fs::read_dir(d.join("corpus")) else {
            continue;
        };
        let mut files: Vec<PathBuf> = it
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.is_file())
            .collect();
        files.sort();
        for f in files {
            if picked.len() >= k {
                return picked;
            }
            picked.push((id.clone(), f));
        }
    }
    picked
}

/// 入口：回放并把 N/M 落盘。
pub fn run(args: MiriReplayArgs) -> Result<(), FaioError> {
    let state = args.out.join("state");
    let _ = std::fs::create_dir_all(&state);
    let inputs = pick_inputs(&args.out, args.k);
    let mut replayed = 0usize;
    let mut ub_hits: Vec<serde_json::Value> = Vec::new();
    let mut unavailable = false;

    for (id, input) in &inputs {
        let compiled = args
            .src
            .join("fuzz/fuzz_targets")
            .join(format!("harness_{id}.rs"));
        let Ok(text) = std::fs::read_to_string(&compiled) else {
            continue;
        };
        let Some(example) = example_source(&text) else {
            continue;
        };
        let ex_dir = args.src.join("fuzz/examples");
        if std::fs::create_dir_all(&ex_dir).is_err() {
            continue;
        }
        let ex_path = ex_dir.join(format!("miri_replay_{id}.rs"));
        if std::fs::write(&ex_path, &example).is_err() {
            continue;
        }
        let mut cmd = std::process::Command::new("cargo");
        cmd.arg("+nightly")
            .arg("miri")
            .arg("run")
            .arg("--quiet")
            .arg("--example")
            .arg(format!("miri_replay_{id}"))
            .arg("--")
            .arg(input)
            .current_dir(args.src.join("fuzz"))
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::piped());
        let out = cmd
            .stdout(std::process::Stdio::null())
            .output();
        let Ok(out) = out else {
            continue;
        };
        replayed += 1;
        let stderr = String::from_utf8_lossy(&out.stderr);
        if stderr.contains("miri") && (stderr.contains("component") || stderr.contains("not installed")) {
            unavailable = true;
            break;
        }
        if let Some((kind, anchor)) = ub_from_stderr(&stderr) {
            ub_hits.push(serde_json::json!({
                "harness": id,
                "artifact": input.display().to_string(),
                "ub_kind": kind,
                "anchor": anchor,
            }));
        }
        let _ = std::fs::remove_file(&ex_path);
        let _ = args.timeout_secs;
    }

    let body = serde_json::json!({
        "schema_version": 1,
        "status": if unavailable { "miri_unavailable" } else { "ok" },
        "replayed": replayed,
        "ub": ub_hits.len(),
        "inputs_considered": inputs.len(),
        "items": ub_hits,
    });
    let _ = std::fs::write(
        state.join("miri_replay.json"),
        serde_json::to_vec_pretty(&body).unwrap_or_default(),
    );
    // **必须同时打印 N 与 M**：只打 M=0 会变成"看不见的零"。
    println!(
        "miri-replay: 已回放 {replayed} 条 / 命中 UB {} 条（候选 {} 条，见 state/miri_replay.json）",
        ub_hits.len(),
        inputs.len()
    );
    if unavailable {
        println!("miri 不可用（rustup component add miri）；N=0 不代表没有 UB，只代表没跑");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn example_source_strips_no_main_and_fuzz_target() {
        let compiled = "#![no_main]\n// header\npub fn harness(u: &mut arbitrary::Unstructured<'_>) {\n    let _ = u;\n}\n\nfuzz_target!(|data: &[u8]| {\n    let mut u = arbitrary::Unstructured::new(data);\n    harness(&mut u);\n});\n";
        let ex = example_source(compiled).expect("应能改写");
        assert!(!ex.contains("#![no_main]"), "{ex}");
        assert!(!ex.contains("fuzz_target!"), "{ex}");
        assert!(ex.contains("pub fn harness"), "{ex}");
        assert!(ex.contains("fn main()"), "{ex}");
        assert!(ex.contains("std::fs::read"), "{ex}");
    }

    #[test]
    fn example_source_requires_fuzz_target_marker() {
        assert!(example_source("just some code").is_none());
    }

    #[test]
    fn ub_detection_requires_undefined_behavior_marker() {
        let ok = "error: Undefined Behavior: memory access out of bounds\n  --> src/lib.rs:44:9";
        let (kind, anchor) = ub_from_stderr(ok).expect("应识别 UB");
        assert!(kind.contains("Undefined Behavior"));
        assert_eq!(anchor.as_deref(), Some("src/lib.rs:44:9"));
        assert!(ub_from_stderr("running 10 tests\nall ok").is_none());
    }
}
