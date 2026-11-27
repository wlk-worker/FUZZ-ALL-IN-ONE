//! 零 LLM 验收：**语料压缩契约**（预算 / 超时 / 续跑 / 不替换语义）。
//!
//! 两个用例，互补：
//! 1. `deferred_and_timeout_never_touch_corpus`——用"假慢二进制"（sleep）**确定性**地
//!    覆盖 Defer 与超时→Partial 两条路径，不需要真实 harness，秒级；
//! 2. `converges_and_swaps_with_real_harness`——真实 ASan harness 上反复续跑到 Done，
//!    校验留存比例、实测 ms/份、control 清理，以及"未 Done 时语料从未被替换"。
//!
//! 都不随 `cargo test` 默认跑（`#[ignore]`），用 `scripts/accept-corpus-compact.sh`：
//!
//! ```bash
//! FAIO_TEST_MERGE_BIN=$R/r2/fuzzers/fuzzer_0001/harness_0001 \
//! FAIO_TEST_MERGE_DIR=/tmp/acc/corpus \
//!   cargo test -p faio-agents --test compact_e2e -- --ignored --nocapture
//! ```

use std::path::{Path, PathBuf};
use std::time::Duration;

use faio_agents::seed::{compact_corpus_resumable, CompactOutcome};
use faio_agents::tool::{CommandRunner, ShellOutput, ShellSpec};

struct BashRunner;

#[async_trait::async_trait]
impl CommandRunner for BashRunner {
    async fn run(&self, spec: &ShellSpec) -> Result<ShellOutput, String> {
        let started = std::time::Instant::now();
        let child = tokio::process::Command::new("bash")
            .arg("-lc")
            .arg(&spec.command)
            .current_dir(&spec.cwd)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            // 超时后由 drop 杀进程（wait_with_output 会 move child，不能再手动 kill）
            .kill_on_drop(true)
            .spawn()
            .map_err(|e| format!("spawn 失败: {e}"))?;
        match tokio::time::timeout(spec.timeout, child.wait_with_output()).await {
            Ok(Ok(out)) => Ok(ShellOutput {
                status: out.status.code().unwrap_or(-1),
                stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
                stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
                timed_out: false,
                elapsed_ms: started.elapsed().as_millis(),
                truncated: false,
            }),
            Ok(Err(e)) => Err(format!("wait 失败: {e}")),
            Err(_) => Ok(ShellOutput {
                status: -1,
                timed_out: true,
                elapsed_ms: started.elapsed().as_millis(),
                ..Default::default()
            }),
        }
    }
}

fn names(dir: &Path) -> Vec<String> {
    let mut v: Vec<String> = std::fs::read_dir(dir)
        .map(|it| {
            it.flatten()
                .filter(|e| e.path().is_file())
                .map(|e| e.file_name().to_string_lossy().to_string())
                .collect()
        })
        .unwrap_or_default();
    v.sort();
    v
}

fn control_path(dir: &Path) -> PathBuf {
    dir.with_file_name(format!(
        "{}.merge.control",
        dir.file_name().unwrap().to_string_lossy()
    ))
}

/// 取 harness 与语料目录。若给了 `FAIO_TEST_MERGE_SRC`（原始共享池），先把前
/// `FAIO_TEST_MERGE_N`（默认 1200）份拷进 `FAIO_TEST_MERGE_DIR`——保证测的是**未压缩的
/// 原始语料**，留存比例才有意义（复用上一轮已压过的目录会得到 ~99%）。
fn corpus_dir_from_env(tag: &str) -> (PathBuf, PathBuf) {
    let bin = PathBuf::from(std::env::var("FAIO_TEST_MERGE_BIN").expect("FAIO_TEST_MERGE_BIN"));
    let base = PathBuf::from(std::env::var("FAIO_TEST_MERGE_DIR").expect("FAIO_TEST_MERGE_DIR"));
    // 每个用例用自己的工作目录：两个用例并行时会互相清空同一目录（实测）。
    let dir = base.with_file_name(format!(
        "{}-{tag}",
        base.file_name().unwrap().to_string_lossy()
    ));
    assert!(bin.is_file(), "harness 不存在: {}", bin.display());
    if let Ok(src) = std::env::var("FAIO_TEST_MERGE_SRC") {
        let src = PathBuf::from(src);
        let n: usize = std::env::var("FAIO_TEST_MERGE_N")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(1200);
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("建语料目录");
        let mut files: Vec<PathBuf> = std::fs::read_dir(&src)
            .expect("读源语料")
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.is_file())
            .collect();
        files.sort();
        for p in files.iter().take(n) {
            if let Some(name) = p.file_name() {
                let _ = std::fs::copy(p, dir.join(name));
            }
        }
        println!("prepared corpus: {n} files from {}", src.display());
    }
    let n = names(&dir).len();
    assert!(n >= 100, "语料太少（{n}），验收无意义");
    (bin, dir)
}

/// 确定性用例：小预算 → Defer；预算装得下但进程比超时慢 → Partial，且语料一文件不动。
#[tokio::test]
#[ignore = "见 scripts/accept-corpus-compact.sh"]
async fn deferred_and_timeout_never_touch_corpus() {
    let (_real_bin, dir) = corpus_dir_from_env("defer");
    let before = names(&dir);
    // 假二进制：睡 300s，保证必然被超时杀掉（不依赖机器快慢）。
    let slow = std::env::temp_dir().join(format!("ff-slow-bin-{}.sh", std::process::id()));
    std::fs::write(&slow, "#!/bin/sh\nsleep 300\n").expect("write slow bin");
    let mut perms = std::fs::metadata(&slow).expect("meta").permissions();
    std::os::unix::fs::PermissionsExt::set_mode(&mut perms, 0o755);
    std::fs::set_permissions(&slow, perms).expect("chmod");

    let runner = BashRunner;
    // 1) 预算明显装不下 → Defer（连进程都不该起）。
    let tiny = compact_corpus_resumable(&runner, &slow, &dir, Duration::from_secs(2), None).await;
    println!("tiny: {:?}", tiny.outcome);
    assert!(
        matches!(tiny.outcome, CompactOutcome::Deferred { .. }),
        "2s 预算应 Deferred，实际 {:?}",
        tiny.outcome
    );
    assert_eq!(before, names(&dir), "Deferred 不得替换语料");
    assert!(!control_path(&dir).exists(), "Deferred 不该留 control");

    // 2) 低估 ms/份 → 估算装进 30s 预算 → 进程被超时杀掉 → Partial。
    let partial =
        compact_corpus_resumable(&runner, &slow, &dir, Duration::from_secs(30), Some(0.1)).await;
    println!("partial: {:?}", partial.outcome);
    assert!(
        matches!(partial.outcome, CompactOutcome::Partial { .. }),
        "超时必须是 Partial，实际 {:?}",
        partial.outcome
    );
    assert_eq!(before, names(&dir), "Partial 不得替换语料");
    let _ = std::fs::remove_file(&slow);
}

/// 真实 harness：反复续跑到 Done，校验留存比例与"未 Done 不替换"。
#[tokio::test]
#[ignore = "见 scripts/accept-corpus-compact.sh"]
async fn converges_and_swaps_with_real_harness() {
    let (bin, dir) = corpus_dir_from_env("converge");
    let before = names(&dir);
    println!("corpus: {} files", before.len());
    let runner = BashRunner;
    let mut done = None;
    for i in 0..8 {
        let r = compact_corpus_resumable(&runner, &bin, &dir, Duration::from_secs(180), None).await;
        println!("run {i}: {:?}", r.outcome);
        match r.outcome {
            CompactOutcome::Done { selected, secs } => {
                println!("done: selected={selected} secs={secs:.1}");
                done = Some((selected, r.ms_per_file));
                break;
            }
            CompactOutcome::Deferred { .. } => {
                // 预算装不下：契约允许，但真实 harness 上 180s 预算不该出现。
                panic!("180s 预算下仍 Deferred：语料或机器状态异常");
            }
            _ => {
                assert_eq!(before, names(&dir), "未 Done 时语料不得被替换");
            }
        }
    }
    let (selected, ms) = done.expect("8 次续跑仍未完成（预算/续跑契约失效）");
    let after = names(&dir);
    assert_eq!(after.len() as u64, selected, "Done 后语料份数必须等于选中数");
    let ratio = selected as f64 / before.len() as f64;
    assert!(
        (0.10..=0.60).contains(&ratio),
        "留存比例 {ratio:.2} 异常（应在 10%–60%）"
    );
    assert!(ms.unwrap_or(0.0) > 0.0, "必须产出实测 ms/份");
    assert!(!control_path(&dir).exists(), "Done 后应清理 control");
}
