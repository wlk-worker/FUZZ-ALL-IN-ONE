//! K 个 harness × 各 1 次 campaign：轮内并发的真实实现（M3）。
//!
//! 与 [`crate::executor`] 的分工必须分清：
//!
//! - `executor` 是**同一个 harness** 起 N 个实例，共享 corpus，靠 union 去重判断
//!   "实例开太多了"。实测证明这条路在覆盖率上是死的（K=1/8/16/32 完全相同），
//!   而且 32 路在 30 秒吃掉 14.8 GB。
//! - 本模块是 **K 个不同 harness**，每个 1 个进程，**各自独立 corpus**，
//!   各自判 plateau，失败互不影响。这才是并发该待的地方。
//!
//! 三条硬约束：
//!
//! 1. **campaign 之间不共享 corpus**：`snapshot_corpus` 给每路复制一份，
//!    否则归因失效（跑出啥都算不清是谁的）。
//! 2. **一路崩了不影响别的路**：每路的失败被收敛成 [`CampaignStatus::Aborted`]，
//!    槽位释放，**不参与后续归因**。
//! 3. **没测到不是 0**：`coverage`/`features` 是 `Option`；进程在汇总前退出时是 `None`。

use crate::process::run_command;
use crate::tail::read_tail;
use ff_core::exec::CommandSpec;
use ff_core::outcome::ProcessKind;
use ff_core::FuzzForgeError;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// 硬上限。依据：单 ASan worker 峰值 ~541 MB，8 路实测 ~3.5 GB，32 路 30 秒 14.8 GB。
pub const MAX_CAMPAIGNS: usize = 12;

/// 一个 harness 的一次 campaign。
#[derive(Debug, Clone)]
pub struct CampaignSpec {
    /// harness 编号（"0001"），也是归因表的键。
    pub id: String,
    pub binary: PathBuf,
    /// 工作目录（一般是 fuzz 目录）。
    pub cwd: PathBuf,
    /// **该 campaign 独占的** corpus 目录。
    pub corpus: PathBuf,
    pub artifact_root: PathBuf,
    pub log_dir: PathBuf,
    /// 每片跑多少秒。
    pub duration: Duration,
    /// 跑几片（片间共享同一 corpus，用于判 plateau）。
    pub slices: u32,
    pub dictionary: Option<PathBuf>,
    /// libFuzzer `-fork=N` 的 N；0/1 = 关闭。**只有全局共享 corpus 层允许 >1**。
    pub fork: u32,
    /// true = SP/独立 corpus（默认）：独占自己的 corpus，永不追加 `-fork`。
    pub independent_corpus: bool,
    /// 可选 execs 上限（写成 `-runs=N`）；None = 只按 `-max_total_time` 收口。
    pub max_execs: Option<u64>,
}

impl CampaignSpec {
    /// 默认 6 片 × 10s。
    pub fn new(
        id: impl Into<String>,
        binary: impl Into<PathBuf>,
        cwd: impl Into<PathBuf>,
        corpus: impl Into<PathBuf>,
        artifact_root: impl Into<PathBuf>,
    ) -> Self {
        let id = id.into();
        let binary = binary.into();
        Self {
            id,
            binary,
            cwd: cwd.into(),
            corpus: corpus.into(),
            artifact_root: artifact_root.into(),
            log_dir: PathBuf::new(),
            duration: Duration::from_secs(10),
            slices: 6,
            dictionary: None,
            fork: 0,
            independent_corpus: true,
            max_execs: None,
        }
    }

    pub fn duration(mut self, d: Duration) -> Self {
        self.duration = d;
        self
    }

    pub fn slices(mut self, n: u32) -> Self {
        self.slices = n.max(1);
        self
    }

    pub fn log_dir(mut self, p: impl Into<PathBuf>) -> Self {
        self.log_dir = p.into();
        self
    }

    /// 全局共享 corpus 层：允许 `-fork=N`（N>1 时执行层才会真的追加）。
    pub fn shared_global(mut self, fork: u32) -> Self {
        self.independent_corpus = false;
        self.fork = fork;
        self
    }

    /// 显式独立 corpus（SP 路径）：清掉 fork 请求。
    pub fn independent(mut self) -> Self {
        self.independent_corpus = true;
        self.fork = 0;
        self
    }

    /// 可选 execs 上限（SP 的短预算）。
    pub fn max_execs(mut self, n: u64) -> Self {
        self.max_execs = Some(n);
        self
    }
}

/// 一路 campaign 的结局。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CampaignStatus {
    /// 跑完并拿到了汇总统计。
    Measured,
    /// 进程在汇总前退出（崩溃 / deadly signal）。**槽位释放，不参与归因。**
    Aborted,
    /// 被硬超时砍掉。
    TimedOut,
    /// 连进程都起不来（二进制不存在、cwd 不对）。
    SpawnFailed,
}

impl CampaignStatus {
    pub fn is_measured(self) -> bool {
        matches!(self, CampaignStatus::Measured)
    }
}

/// 一路的 plateau 判定。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Plateau {
    pub slices: u32,
    /// 连续没有新增语料的片数。
    pub flat_slices: u32,
    pub reached: bool,
}

/// 一路 campaign 的结果。归因表的最小单元。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CampaignOutcome {
    pub id: String,
    pub status: CampaignStatus,
    pub slices_run: u32,
    pub execs: u64,
    pub last_exec_per_sec: u64,
    pub corpus_files: u64,
    /// 片间新增语料数（去重后）。
    pub new_units: u64,
    /// 汇总缺失时为 `None`——**不是 0**。
    pub coverage: Option<u64>,
    pub features: Option<u64>,
    pub peak_rss_kb: u64,
    pub crashes: Vec<PathBuf>,
    pub plateau: Plateau,
    pub exit_code: Option<i32>,
    /// 崩溃位置原文（`<file>:<line>:<col>`），交给 Harness Generator 当 Repair 线索。
    pub panic_at: Option<String>,
    pub log: PathBuf,
    pub elapsed_ms: u128,
}

impl CampaignOutcome {
    pub fn render_row(&self) -> String {
        fn n(v: Option<u64>) -> String {
            match v {
                Some(x) => x.to_string(),
                None => "未测量".to_string(),
            }
        }
        format!(
            "| {} | {:?} | {} | {} | {} | {} | {} | {} | {} |",
            self.id,
            self.status,
            self.slices_run,
            self.execs,
            n(self.coverage),
            n(self.features),
            self.corpus_files,
            self.crashes.len(),
            if self.plateau.reached {
                format!("plateau@{}片", self.plateau.slices)
            } else {
                "未收敛".to_string()
            }
        )
    }
}

/// 把基准 corpus 复制一份到 `dst`，返回复制的文件数。
///
/// 每路 campaign 必须有自己的 corpus：共享 corpus 会让"这个新分支是谁跑出来的"永远算不清。
pub fn snapshot_corpus(src: &Path, dst: &Path) -> Result<u64, FuzzForgeError> {
    std::fs::create_dir_all(dst).map_err(|e| FuzzForgeError::io(dst, e))?;
    let mut n = 0;
    if src.is_dir() {
        let entries = std::fs::read_dir(src).map_err(|e| FuzzForgeError::io(src, e))?;
        for entry in entries.flatten() {
            let p = entry.path();
            if !p.is_file() {
                continue;
            }
            let name = match p.file_name() {
                Some(n) => n.to_owned(),
                None => continue,
            };
            let to = dst.join(name);
            if to.exists() {
                continue;
            }
            std::fs::copy(&p, &to).map_err(|e| FuzzForgeError::io(&p, e))?;
            n += 1;
        }
    }
    Ok(n)
}

/// 并发跑 K 路 campaign。**一路失败不影响其他路。**
pub async fn run_campaign_set(
    specs: Vec<CampaignSpec>,
) -> Result<Vec<CampaignOutcome>, FuzzForgeError> {
    if specs.is_empty() {
        return Err(FuzzForgeError::config("campaign 集合不能为空"));
    }
    if specs.len() > MAX_CAMPAIGNS {
        return Err(FuzzForgeError::config(format!(
            "campaign 数 {} 超过硬上限 {MAX_CAMPAIGNS}（32 路实测 30 秒吃掉 14.8 GB）",
            specs.len()
        )));
    }

    let mut tasks = tokio::task::JoinSet::new();
    for spec in specs {
        tasks.spawn(async move { run_one(spec).await });
    }
    let mut outcomes = Vec::new();
    while let Some(joined) = tasks.join_next().await {
        let outcome = joined
            .map_err(|e| FuzzForgeError::Process(format!("campaign 任务 panic 或取消: {e}")))??;
        outcomes.push(outcome);
    }
    outcomes.sort_by(|a, b| a.id.cmp(&b.id));
    Ok(outcomes)
}

/// campaign 的 libFuzzer argv（不含 binary；corpus 永远是最后一个位置参数）。
///
/// 双层执行的 argv 契约：
/// - 默认（SP / 独立 corpus）：**绝不出现 `-fork`**，即使 `spec.fork > 1`；
/// - 只有 `independent_corpus == false` 且 `fork > 1` 的全局共享 corpus 层，
///   才会追加 `-fork=N`（N 只由 [`CampaignSpec::shared_global`] 显式给出）；
/// - `max_execs` 落成 `-runs=N`（SP 的短预算上限）。
pub fn fuzz_argv(spec: &CampaignSpec) -> Vec<String> {
    let mut args = vec![
        format!("-max_total_time={}", spec.duration.as_secs().max(1)),
        "-print_final_stats=1".to_string(),
        format!("-artifact_prefix={}/", spec.artifact_root.display()),
    ];
    if let Some(dict) = &spec.dictionary {
        args.push(format!("-dict={}", dict.display()));
    }
    if let Some(max_execs) = spec.max_execs {
        if max_execs > 0 {
            args.push(format!("-runs={max_execs}"));
        }
    }
    // fork 只在全局共享 corpus 层、且 N>1 时出现；SP/独立 corpus 一律没有。
    if !spec.independent_corpus && spec.fork > 1 {
        args.push(format!("-fork={}", spec.fork));
        // 全局层共享 corpus 一旦命中 crash 就整体退出，720s 预算直接作废
        // （tiff-1 实测 r3 只跑 26s、r4 只有 615 execs）。fork 模式下让父进程继续，
        // artifact 照常落盘；1000 次封顶只是防同一确定性 crash 无限重放。
        args.push("-ignore_crashes=1000".to_string());
        args.push("-ignore_ooms=1".to_string());
        args.push("-ignore_timeouts=1".to_string());
    }
    // 位置参数必须最后：libFuzzer 把非 `-` 开头的参数当 corpus。
    args.push(spec.corpus.to_string_lossy().into_owned());
    args
}

async fn run_one(spec: CampaignSpec) -> Result<CampaignOutcome, FuzzForgeError> {
    let started = Instant::now();
    let log_dir = if spec.log_dir.as_os_str().is_empty() {
        spec.artifact_root.join("logs")
    } else {
        spec.log_dir.clone()
    };
    for dir in [&spec.corpus, &spec.artifact_root, &log_dir] {
        std::fs::create_dir_all(dir).map_err(|e| FuzzForgeError::io(dir, e))?;
    }

    let mut execs = 0u64;
    let mut last_eps = 0u64;
    let mut coverage: Option<u64> = None;
    let mut features: Option<u64> = None;
    let mut peak_rss_kb = 0u64;
    let mut plateau = Plateau::default();
    let mut status = CampaignStatus::Measured;
    let mut exit_code: Option<i32> = None;
    let mut panic_at: Option<String> = None;
    let mut slices_run = 0u32;
    let mut prev_files = count_files(&spec.corpus);
    let mut new_units = 0u64;

    for slice in 0..spec.slices {
        let stdout_log = log_dir.join(format!("slice_{slice}.stdout.log"));
        let stderr_log = log_dir.join(format!("slice_{slice}.stderr.log"));
        let mut cmd = CommandSpec::new(spec.binary.to_string_lossy().to_string(), &spec.cwd)
            .timeout(spec.duration + Duration::from_secs(120));
        for arg in fuzz_argv(&spec) {
            cmd = cmd.arg(arg);
        }

        let out = run_command(&cmd, Some(&stdout_log), Some(&stderr_log)).await?;
        slices_run += 1;

        let stdout = read_tail(&stdout_log, 128 * 1024).unwrap_or_default();
        let stderr = read_tail(&stderr_log, 128 * 1024).unwrap_or_default();
        let combined = format!("{stdout}\n{stderr}");

        execs = execs.saturating_add(parse_execs(&combined).unwrap_or(0));
        if let Some(v) = last_metric(&combined, "exec/s") {
            last_eps = v;
        }
        if let Some(v) = last_metric(&combined, "cov:") {
            coverage = Some(v);
        }
        if let Some(v) = last_metric(&combined, "ft:") {
            features = Some(v);
        }
        if let Some(v) = last_stat(&combined, "peak_rss_mb") {
            peak_rss_kb = peak_rss_kb.max(v.saturating_mul(1024));
        }

        match out.kind {
            ProcessKind::Exited(0) => {}
            ProcessKind::Exited(code) => {
                status = CampaignStatus::Aborted;
                exit_code = Some(code);
                panic_at = parse_panic(&stderr).or_else(|| parse_panic(&stdout));
                break;
            }
            ProcessKind::Signaled(sig) => {
                status = CampaignStatus::Aborted;
                exit_code = Some(-sig);
                panic_at = parse_panic(&stderr);
                break;
            }
            ProcessKind::TimedOut => {
                status = CampaignStatus::TimedOut;
                break;
            }
            ProcessKind::SpawnFailed => {
                status = CampaignStatus::SpawnFailed;
                panic_at = Some(out.stderr_tail.lines().next().unwrap_or("spawn failed").to_string());
                break;
            }
        }

        // plateau：连续两片没有新语料就算收敛（就地停，不再白烧时间）
        let now_files = count_files(&spec.corpus);
        let grew = now_files.saturating_sub(prev_files);
        new_units = new_units.saturating_add(grew);
        prev_files = now_files;
        if grew == 0 {
            plateau.flat_slices += 1;
        } else {
            plateau.flat_slices = 0;
        }
        plateau.slices = slices_run;
        if plateau.flat_slices >= 2 {
            plateau.reached = true;
            break;
        }
    }

    // 崩溃/超时时，"有没有测到"以有没有解析到汇总为准
    if matches!(status, CampaignStatus::Aborted | CampaignStatus::TimedOut) {
        coverage = None;
        features = None;
    }

    Ok(CampaignOutcome {
        id: spec.id,
        status,
        slices_run,
        execs,
        last_exec_per_sec: last_eps,
        corpus_files: count_files(&spec.corpus),
        new_units,
        coverage,
        features,
        peak_rss_kb,
        crashes: list_artifacts(&spec.artifact_root),
        plateau,
        exit_code,
        panic_at,
        log: log_dir.clone(),
        elapsed_ms: started.elapsed().as_millis(),
    })
}

fn count_files(dir: &Path) -> u64 {
    match std::fs::read_dir(dir) {
        Ok(it) => it.flatten().filter(|e| e.path().is_file()).count() as u64,
        Err(_) => 0,
    }
}

fn list_artifacts(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    if let Ok(it) = std::fs::read_dir(dir) {
        for e in it.flatten() {
            let name = e.file_name().to_string_lossy().to_string();
            if name.starts_with("crash") || name.starts_with("leak") {
                out.push(e.path());
            }
        }
    }
    out.sort();
    out
}

// 解析实现统一在 ff-core::fuzzlog（M9）；这里只保留薄包装，避免又一份漂移的解析器。
fn parse_execs(text: &str) -> Option<u64> {
    ff_core::fuzzlog::parse_execs(text)
}

fn last_metric(text: &str, key: &str) -> Option<u64> {
    ff_core::fuzzlog::last_metric(text, key)
}

fn last_stat(text: &str, key: &str) -> Option<u64> {
    ff_core::fuzzlog::last_stat(text, key)
}

/// 从日志里抽 `panicked at <file>:<line>:<col>` 的原文。
pub fn parse_panic(text: &str) -> Option<String> {
    ff_core::fuzzlog::panic_location(text)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::os::unix::fs::PermissionsExt;

    fn script(dir: &Path, name: &str, body: &str) -> PathBuf {
        std::fs::create_dir_all(dir).expect("dir");
        let p = dir.join(name);
        let mut f = std::fs::File::create(&p).expect("create");
        f.write_all(body.as_bytes()).expect("write");
        drop(f);
        let mut perm = std::fs::metadata(&p).expect("meta").permissions();
        perm.set_mode(0o755);
        std::fs::set_permissions(&p, perm).expect("chmod");
        p
    }

    fn base(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("ff-campaign-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).expect("base");
        d
    }

    /// 一片新增一个语料，之后不再增长 → 第 3 片判定 plateau。
    const GOOD: &str = r##"#!/bin/bash
corpus="${@: -1}"
mkdir -p "$corpus"
n=$(ls "$corpus" | wc -l)
if [ "$n" -lt 1 ]; then echo x > "$corpus/seed_1"; fi
echo "#1	DONE	cov: 42 ft: 90 corp: 1/4b exec/s: 100"
echo "Done 1000 runs in 1 second(s)"
echo "stat::number_of_executed_units: 1000"
echo "stat::peak_rss_mb: 120"
exit 0
"##;

    const BAD: &str = r##"#!/bin/bash
echo "thread '<unnamed>' (7) panicked at /home/wlk/fuzz/harness_0002.rs:12:5:"
echo "cannot remove a char from the end of a string"
echo "== ERROR: libFuzzer: deadly signal"
exit 77
"##;

    fn spec(binary: PathBuf, base: &Path, id: &str, slices: u32) -> CampaignSpec {
        CampaignSpec::new(
            id,
            binary,
            base,
            base.join(format!("corpus_{id}")),
            base.join(format!("artifacts_{id}")),
        )
        .duration(Duration::from_secs(1))
        .slices(slices)
        .log_dir(base.join(format!("logs_{id}")))
    }

    #[tokio::test]
    async fn crashed_campaign_does_not_stop_the_others() {
        let dir = base("isolate");
        let good = script(&dir, "good.sh", GOOD);
        let bad = script(&dir, "bad.sh", BAD);
        let specs = vec![
            spec(good, &dir, "0001", 2),
            spec(bad, &dir, "0002", 2),
        ];
        let out = run_campaign_set(specs).await.expect("set");
        assert_eq!(out.len(), 2);

        let a = &out[0];
        assert_eq!(a.id, "0001");
        assert_eq!(a.status, CampaignStatus::Measured, "{a:?}");
        assert_eq!(a.execs, 2000, "两片各 1000: {a:?}");
        assert_eq!(a.coverage, Some(42));
        assert_eq!(a.features, Some(90));
        assert!(a.peak_rss_kb >= 120 * 1024);

        let b = &out[1];
        assert_eq!(b.id, "0002");
        assert_eq!(b.status, CampaignStatus::Aborted, "崩溃路必须标 Aborted: {b:?}");
        assert_eq!(b.exit_code, Some(77));
        assert_eq!(b.coverage, None, "崩溃早退：覆盖是未测量，不是 0");
        assert!(
            b.panic_at.as_deref().unwrap_or("").ends_with("harness_0002.rs:12:5"),
            "panic 位置要能拿到: {:?}",
            b.panic_at
        );
    }

    #[tokio::test]
    async fn corpus_stops_growing_triggers_plateau() {
        let dir = base("plateau");
        let good = script(&dir, "good.sh", GOOD);
        let mut s = spec(good, &dir, "0003", 6);
        // 脚本每片只可能新增 1 个文件，第 1 片后不再增长 → 第 3 片收敛
        s.duration = Duration::from_secs(1);
        let out = run_campaign_set(vec![s]).await.expect("set");
        let o = &out[0];
        assert!(o.plateau.reached, "{o:?}");
        assert_eq!(o.slices_run, 3);
        assert_eq!(o.new_units, 1);
    }

    const BARRIER: &str = r##"#!/bin/bash
corpus="${@: -1}"
mkdir -p "$corpus"
mkdir -p "$BARRIER"
touch "$BARRIER/$$"
seen=0
for i in $(seq 1 100); do
  n=$(ls "$BARRIER" | grep -c '^[0-9]')
  if [ "$n" -ge 3 ]; then seen=1; break; fi
  sleep 0.05
done
echo "$seen" > "$BARRIER/result_$$"
echo "#1	DONE	cov: 7 ft: 7 corp: 1/4b exec/s: 10"
echo "Done 10 runs in 1 second(s)"
exit 0
"##;

    #[tokio::test]
    async fn three_campaigns_really_run_concurrently() {
        let dir = base("barrier");
        let bin = script(&dir, "barrier.sh", BARRIER);
        let barrier = dir.join("barrier");
        // run_command 继承父进程环境，三个子脚本用 $BARRIER 互相报到
        std::env::set_var("BARRIER", &barrier);
        let mut launched = Vec::new();
        for id in ["0011", "0012", "0013"] {
            let mut s = spec(bin.clone(), &dir, id, 1);
            s.duration = Duration::from_secs(1);
            launched.push(s);
        }
        let out = run_campaign_set(launched).await.expect("set");
        assert_eq!(out.len(), 3);
        for o in &out {
            assert_eq!(o.status, CampaignStatus::Measured, "{o:?}");
        }
        let results: Vec<String> = std::fs::read_dir(&barrier)
            .expect("barrier")
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().starts_with("result_"))
            .filter_map(|e| std::fs::read_to_string(e.path()).ok())
            .map(|s| s.trim().to_string())
            .collect();
        assert_eq!(results.len(), 3, "三个进程都该留下结果: {results:?}");
        assert!(
            results.iter().all(|r| r == "1"),
            "三个 campaign 必须同时在跑（barrier 未同时到达）: {results:?}"
        );
    }

    #[tokio::test]
    async fn over_cap_is_rejected() {
        let dir = base("cap");
        let good = script(&dir, "good.sh", GOOD);
        let specs = (0..13)
            .map(|i| spec(good.clone(), &dir, &format!("{i:04}"), 1))
            .collect();
        let err = run_campaign_set(specs).await.expect_err("应拒绝");
        assert!(err.to_string().contains("硬上限"), "{err}");
    }

    #[tokio::test]
    async fn snapshot_corpus_copies_each_file() {
        let dir = base("snap");
        let src = dir.join("base");
        std::fs::create_dir_all(&src).expect("src");
        std::fs::write(src.join("a"), "1").expect("a");
        std::fs::write(src.join("b"), "2").expect("b");
        let dst = dir.join("copy");
        let n = snapshot_corpus(&src, &dst).expect("snapshot");
        assert_eq!(n, 2);
        assert!(dst.join("a").is_file() && dst.join("b").is_file());
        // 再快照一次不重复复制
        assert_eq!(snapshot_corpus(&src, &dst).expect("again"), 0);
    }

    #[test]
    fn panic_location_is_extracted() {
        let text = "thread '<unnamed>' (7) panicked at /tmp/x/harness_0001.rs:12:5:\ncannot remove\n";
        assert_eq!(parse_panic(text).as_deref(), Some("/tmp/x/harness_0001.rs:12:5"));
        assert_eq!(parse_panic("nothing here"), None);
    }

    /// 默认 campagne（SP / 独立 corpus）argv 逐项精确匹配：没有 -fork、corpus 最后。
    #[test]
    fn default_campaign_argv_has_no_fork_and_corpus_last() {
        let mut spec = CampaignSpec::new(
            "0001",
            "/bin/fuzz",
            "/work/fuzz",
            "/work/fuzzer/corpus",
            "/work/fuzzer/crashes",
        )
        .duration(Duration::from_secs(30));
        spec.dictionary = Some(PathBuf::from("/work/tokens.dict"));

        let argv = fuzz_argv(&spec);
        assert_eq!(
            argv,
            vec![
                "-max_total_time=30".to_string(),
                "-print_final_stats=1".to_string(),
                "-artifact_prefix=/work/fuzzer/crashes/".to_string(),
                "-dict=/work/tokens.dict".to_string(),
                "/work/fuzzer/corpus".to_string(),
            ],
            "默认 argv 必须与今天的执行路径逐字节一致"
        );
        assert_eq!(argv.last().map(String::as_str), Some("/work/fuzzer/corpus"));
    }

    /// 只有全局共享 corpus 层才允许 -fork；N>1 才追加。
    #[test]
    fn fork_only_for_shared_global_layer_and_only_when_n_gt_one() {
        let base = CampaignSpec::new(
            "0001",
            "/bin/fuzz",
            "/work/fuzz",
            "/work/global/corpus",
            "/work/global/crashes",
        )
        .duration(Duration::from_secs(30));

        // 默认独立 corpus：即使 fork 被误设也不追加。
        let mut misconfigured = base.clone();
        misconfigured.fork = 8;
        assert!(
            !fuzz_argv(&misconfigured).iter().any(|a| a.starts_with("-fork")),
            "独立 corpus 绝不 fork"
        );

        // 显式全局层 + N=8：追加且排在 corpus 前。
        let global = base.clone().shared_global(8);
        let argv = fuzz_argv(&global);
        assert!(argv.contains(&"-fork=8".to_string()), "{argv:?}");
        assert_eq!(argv.last().map(String::as_str), Some("/work/global/corpus"));

        // N=1 / N=0 是关闭，不是 -fork=1。
        for n in [0u32, 1] {
            let off = base.clone().shared_global(n);
            assert!(
                !fuzz_argv(&off).iter().any(|a| a.starts_with("-fork")),
                "fork={n} 必须解释为关闭: {:?}",
                fuzz_argv(&off)
            );
        }
    }

    /// SP 的 execs 上限落成 -runs=N；0 不写（避免 libFuzzer 把 0 当"跑 0 次"之外的含义）。
    #[test]
    fn max_execs_becomes_runs_flag() {
        let spec = CampaignSpec::new(
            "0002",
            "/bin/fuzz",
            "/work/fuzz",
            "/work/sp/corpus",
            "/work/sp/crashes",
        )
        .max_execs(123_456);
        let argv = fuzz_argv(&spec);
        assert!(argv.contains(&"-runs=123456".to_string()), "{argv:?}");

        let zero = CampaignSpec::new(
            "0003",
            "/bin/fuzz",
            "/work/fuzz",
            "/work/sp/corpus",
            "/work/sp/crashes",
        )
        .max_execs(0);
        assert!(!fuzz_argv(&zero).iter().any(|a| a.starts_with("-runs=")));
    }

    /// 显式独立 corpus 的 builder 必须清掉 fork，防止上游把全局模式复制给 SP。
    #[test]
    fn independent_builder_clears_fork() {
        let spec = CampaignSpec::new(
            "0004",
            "/bin/fuzz",
            "/work/fuzz",
            "/work/sp/corpus",
            "/work/sp/crashes",
        )
        .shared_global(8)
        .independent();
        assert_eq!(spec.fork, 0);
        assert!(spec.independent_corpus);
        assert!(!fuzz_argv(&spec).iter().any(|a| a.starts_with("-fork")));
    }
    /// 全局 fork 层必须忽略已知 crash 继续跑；SP 层绝不能带 ignore_*。
    #[test]
    fn global_fork_argv_ignores_crashes() {
        let global = CampaignSpec::new(
            "0001",
            "/bin/fuzz",
            "/work/fuzz",
            "/work/global/corpus",
            "/work/global/crashes",
        )
        .shared_global(8);
        let argv = fuzz_argv(&global);
        assert!(argv.contains(&"-fork=8".to_string()), "{argv:?}");
        assert!(
            argv.contains(&"-ignore_crashes=1000".to_string()),
            "{argv:?}"
        );
        assert!(argv.contains(&"-ignore_ooms=1".to_string()), "{argv:?}");
        assert!(
            argv.contains(&"-ignore_timeouts=1".to_string()),
            "{argv:?}"
        );

        let sp = CampaignSpec::new(
            "0002",
            "/bin/fuzz",
            "/work/fuzz",
            "/work/sp/corpus",
            "/work/sp/crashes",
        )
        .independent();
        let sp_argv = fuzz_argv(&sp);
        assert!(
            !sp_argv.iter().any(|a| a.starts_with("-ignore_")),
            "{sp_argv:?}"
        );
    }
}
