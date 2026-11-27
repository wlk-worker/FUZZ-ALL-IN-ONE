//! `faio minimize`：把 crash 输入用 `cargo fuzz tmin` 最小化，并做 3 次重放一致性验收。
//!
//! 为什么必须做：finding 的 `trigger_input` 要求"最小化后的触发输入"；
//! 没最小化的 artifact 既不可读，也无法确认"到底哪一段字节在起作用"。

use faio_agents::environment::{AgentKind, Environment};
use faio_agents::triage::{normalize_top, location_from_top, message_from_text};
use faio_agents::findings::sha256_file;
use faio_agents::tool::{CommandRunner, ShellSpec};
use faio_core::FuzzForgeError;
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::runner::TokioRunner;

pub struct MinimizeArgs {
    pub out: PathBuf,
    pub src: PathBuf,
    pub harness: String,
    pub input: PathBuf,
}

pub async fn run(args: MinimizeArgs) -> Result<(), FuzzForgeError> {
    let _env = Environment::new(&args.out);
    let dir = args.out.join("crash_reports");
    std::fs::create_dir_all(&dir).map_err(|e| FuzzForgeError::io(&dir, e))?;
    let min_path = dir.join(format!("harness_{}.min", args.harness));

    let original = std::fs::read(&args.input).map_err(|e| FuzzForgeError::io(&args.input, e))?;
    std::fs::write(&min_path, &original).map_err(|e| FuzzForgeError::io(&min_path, e))?;

    // tmin 就地最小化（cargo-fuzz 会把结果写回同一个文件）
    let spec = ShellSpec {
        command: format!(
            "cargo +nightly fuzz tmin harness_{} '{}' 2>&1",
            args.harness,
            min_path.display()
        ),
        cwd: args.src.join("fuzz"),
        timeout: Duration::from_secs(600),
    };
    let out = TokioRunner.run(&spec).await.map_err(FuzzForgeError::Process)?;
    // cargo-fuzz 的 tmin 不一定就地写：它常把结果落到
    // `fuzz/artifacts/<target>/minimized-from-<sha>`。以那个文件为准。
    let artifacts = args.src.join("fuzz/artifacts").join(format!("harness_{}", args.harness));
    let newest = std::fs::read_dir(&artifacts).ok().and_then(|it| {
        it.flatten()
            .filter(|e| {
                e.file_name()
                    .to_string_lossy()
                    .starts_with("minimized-from-")
            })
            .filter_map(|e| {
                let m = e.metadata().ok()?;
                Some((m.modified().ok()?, e.path()))
            })
            .max_by_key(|(t, _)| *t)
            .map(|(_, p)| p)
    });
    if let Some(found) = newest {
        if let Ok(bytes) = std::fs::read(&found) {
            std::fs::write(&min_path, &bytes).ok();
        }
    }
    let minimized = std::fs::read(&min_path).map_err(|e| FuzzForgeError::io(&min_path, e))?;

    // 三次重放：最小化后必须仍然崩，且栈顶一致
    let binary = args
        .src
        .join("fuzz/target/x86_64-unknown-linux-gnu/release")
        .join(format!("harness_{}", args.harness));
    let binary = if binary.is_file() {
        binary
    } else {
        // 规则 3 的快照
        args.out
            .join("fuzzers")
            .join(format!("fuzzer_{}", args.harness))
            .join(format!("harness_{}", args.harness))
    };
    let mut replays = Vec::new();
    for _ in 0..3 {
        let r = TokioRunner
            .run(&ShellSpec {
                command: format!("'{}' '{}' 2>&1", binary.display(), min_path.display()),
                cwd: binary.parent().unwrap_or(Path::new(".")).to_path_buf(),
                timeout: Duration::from_secs(60),
            })
            .await
            .map_err(FuzzForgeError::Process)?;
        let text = format!("{}\n{}", r.stdout, r.stderr);
        let top = text
            .lines()
            .find(|l| l.contains("panicked at ") || l.starts_with("== ERROR:"))
            .map(|s| normalize_top(Some(s)));
        replays.push((r.status, top, message_from_text(&text)));
    }

    let deterministic = replays.iter().all(|(c, _, _)| *c != 0)
        && replays
            .iter()
            .map(|(_, t, _)| t.clone().unwrap_or_default())
            .collect::<std::collections::BTreeSet<_>>()
            .len()
            == 1;

    // 尽量把位置也解析出来（复现命令里用）
    let location = replays
        .iter()
        .find_map(|(_, t, _)| location_from_top(t.as_deref()));

    let md = format!(
        "# minimize：harness_{}\n\n| 指标 | 值 |\n|---|---|\n| 原始大小 | {} B (sha {}) |\n| 最小化后 | {} B (sha {}) |\n| 三次重放一致 | {} |\n| 位置 | {:?} |\n\n## tmin 输出（尾 20 行）\n\n```\n{}\n```\n",
        args.harness,
        original.len(),
        sha256_file(&args.input).unwrap_or_default(),
        minimized.len(),
        sha256_file(&min_path).unwrap_or_default(),
        if deterministic { "是" } else { "否" },
        location,
        out.stdout
            .lines()
            .rev()
            .take(20)
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .collect::<Vec<_>>()
            .join("\n")
    );
    let path = dir.join(format!("harness_{}_minimize.md", args.harness));
    std::fs::write(&path, md.as_bytes()).map_err(|e| FuzzForgeError::io(&path, e))?;
    println!("{md}");
    println!("最小化结果：{}", min_path.display());

    if minimized.len() >= original.len() {
        return Err(FuzzForgeError::State(format!(
            "tmin 没有缩小输入（{} -> {} B）",
            original.len(),
            minimized.len()
        )));
    }
    if !deterministic {
        return Err(FuzzForgeError::State(
            "最小化后三次重放不一致".to_string(),
        ));
    }
    Ok(())
}
