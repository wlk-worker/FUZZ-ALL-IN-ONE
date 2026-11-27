//! 有界日志捕获：把子进程的 stdout/stderr 管道接到 `LogMeter` 决定的写入器。
//!
//! 与 `process.rs` 的"直接落文件"不同，这里由父进程**始终排空**管道，并只把
//! 预算内的字节写到磁盘：子进程的 `write(2)` 不会被回压（排空线程只做 memcpy +
//! 计数），所以不会引入"写满管道 → 死锁/假超时"。
//!
//! 文件形状（`Verbatim` 时不出现 marker，逐字节等于原始流）：
//!
//! ```text
//! [head] --- FAIO_LOG_TRUNCATED ... --- [去重 marker 条目] --- FAIO_LOG_RESUME --- [tail]
//! ```
//!
//! 副作用（有意的）：父进程被 SIGKILL 时管道关闭，孤儿子进程下一次写 stderr 会吃
//! `SIGPIPE` 而死 —— 2026-11-27 那种"父进程失联、遗孤继续写 28 分钟"的形态在机制
//! 上就消失了。

use faio_core::logbudget::{LogCaps, LogMeter, LogStats};
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::OnceLock;
use std::time::Duration;

/// 收尾时等待排空线程的上限（孙子进程可能仍持有 fd）。
pub const JOIN_GRACE: Duration = Duration::from_secs(5);

static ROUND_USED: OnceLock<AtomicU64> = OnceLock::new();

fn round_used() -> &'static AtomicU64 {
    ROUND_USED.get_or_init(|| AtomicU64::new(0))
}

/// 新一 campaign 开始前重置轮级预算计数（同一进程内多轮）。
pub fn reset_round_budget() {
    round_used().store(0, Ordering::Relaxed);
}

pub fn round_bytes_used() -> u64 {
    round_used().load(Ordering::Relaxed)
}

pub struct LogSink {
    join: Option<std::thread::JoinHandle<LogStats>>,
    path: PathBuf,
}

impl LogSink {
    /// 生成一个**有界的** sink：后台线程持续读管道、按 `LogMeter` 落盘。
    pub fn attach<R: Read + Send + 'static>(pipe: R, path: PathBuf, caps: LogCaps) -> Self {
        let path_for_thread = path.clone();
        let join = std::thread::Builder::new()
            .name("ff-log-sink".to_string())
            .spawn(move || drain(pipe, path_for_thread, caps))
            .ok();
        Self { join, path }
    }

    /// 等排空线程收尾（有界等待；超时就用已有账本，不阻塞调用方）。
    pub fn finish(mut self, grace: Duration) -> LogStats {
        let Some(join) = self.join.take() else {
            return LogStats::default();
        };
        match wait_thread(join, grace) {
            Some(stats) => stats,
            None => {
                // 孙子进程仍持有 fd2、排空线程没在宽限内结束：文件是半成品，
                // 账本必须显式说明"这是超时收尾"，不能返回全零冒充正常。
                let mut stats = LogStats::default();
                stats.status = "drain_timeout".to_string();
                stats.metrics_degraded = true;
                stats
            }
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

/// 有界等待线程（std 没有 join_timeout：用 channel 转接）。
fn wait_thread(
    join: std::thread::JoinHandle<LogStats>,
    grace: Duration,
) -> Option<LogStats> {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(join.join().ok());
    });
    match rx.recv_timeout(grace) {
        Ok(Some(stats)) => Some(stats),
        _ => None,
    }
}

fn drain<R: Read>(mut pipe: R, path: PathBuf, mut caps: LogCaps) -> LogStats {
    // 轮级预算的**准入**：剩多少就只允许本文件用多少（tail/marker 也会计入）。
    if caps.enabled {
        let remaining = caps.round_budget.saturating_sub(round_bytes_used());
        if remaining < caps.soft_cap + caps.head + caps.tail + caps.marker {
            let share = (remaining / 4).max(64 * 1024);
            caps.head = caps.head.min(share);
            // 尾窗不得低于 128KiB：否则 read_tail(128KiB) 会把 marker 读进尾窗，
            // 污染 first_site / 同点位连续撞判据。
            caps.tail = caps.tail.min(share).max(128 * 1024);
            caps.marker = caps.marker.min(share);
            caps.soft_cap = caps.soft_cap.min(remaining).max(2 * share);
        }
    }
    let mut meter = LogMeter::new(caps.clone(), "stderr");
    let mut write_errors: u64 = 0;
    let started = std::time::Instant::now();

    // 打开前处理"复用旧文件"：旧文件超过软上限说明是上一轮/上一次尝试的残留，
    // 直接清空；否则保持追加（同一片崩溃重跑要保留前几次的上下文）。
    if let Ok(meta) = std::fs::metadata(&path) {
        if caps.enabled && meta.len() > caps.soft_cap {
            let _ = std::fs::File::create(&path);
        }
    }
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let mut file = match OpenOptions::new().create(true).append(true).open(&path) {
        Ok(f) => f,
        Err(_) => {
            let stats = LogStats::default();
            draw_meta(&path, &stats);
            return stats;
        }
    };
    let base_len = file.metadata().map(|m| m.len()).unwrap_or(0);

    let mut buf = [0u8; 64 * 1024];
    loop {
        match pipe.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                let now = started.elapsed().as_secs();
                let out = meter.feed_at(&buf[..n], now);
                if !out.write.is_empty() {
                    // 轮级预算：超过后强制只留尾窗（后续文件也降档）。
                    let used = round_used().fetch_add(out.write.len() as u64, Ordering::Relaxed)
                        + out.write.len() as u64;
                    if used > caps.round_budget {
                        meter.force_tail_only();
                    }
                    if file.write_all(&out.write).is_err() {
                        // 写盘失败（ENOSPC）：计数并继续排空（不许回压子进程）。
                        write_errors += 1;
                        let _ = file.flush();
                    }
                }
            }
            Err(ref e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }

    let (marker, tail, mut stats) = meter.finish();
    if stats.status != "verbatim" {
        // 文件 = head（已写） + marker + tail；head 之后的内容要截掉。
        let _ = file.flush();
        let head = stats.head_kept;
        let _ = file.set_len(base_len + head);
        if file.write_all(&marker).is_err() {
            write_errors += 1;
        }
        if file.write_all(&tail).is_err() {
            write_errors += 1;
        }
        // marker/tail 也在轮预算里（否则 192 文件场景可超 1.9 GiB）。
        round_used().fetch_add(marker.len() as u64 + tail.len() as u64, Ordering::Relaxed);
    }
    let _ = file.flush();
    // **账本以磁盘真值为准**（同时覆盖 Verbatim、ENOSPC 半写、restart 追加）：
    // 不再相信 meter 的内存计数。
    let on_disk = file
        .metadata()
        .map(|m| m.len())
        .unwrap_or(base_len)
        .saturating_sub(base_len);
    stats.bytes_kept = on_disk;
    stats.bytes_dropped = stats.bytes_total.saturating_sub(on_disk);
    stats.write_errors = write_errors;
    stats.metrics_degraded = stats.flood != "none" && !stats_line_in_tail(&path);
    draw_meta(&path, &stats);
    stats
}

/// 与消费者同一窗口（128 KiB）判断"尾窗里有没有 stats 行"。
///
/// 旧实现读 256 KiB，而 `campaign_set` 读 128 KiB：stats 落在 128–256 KiB 之间时
/// meta 说"未降级"、解析器却拿不到 execs → 闸在缝上失效。
fn stats_line_in_tail(path: &Path) -> bool {
    match crate::tail::read_tail(path, 128 * 1024) {
        Ok(text) => {
            text.contains("stat::number_of_executed_units")
                || text.contains(" runs in ")
                || text.contains("Done ")
                || text.contains(" cov:")
        }
        Err(_) => false,
    }
}

/// 写 `<log>.meta.json`（原子写：临时文件 + rename），失败不 panic。
fn draw_meta(path: &Path, stats: &LogStats) {
    let meta_path = path.with_extension(format!(
        "{}.meta.json",
        path.extension().and_then(|e| e.to_str()).unwrap_or("log")
    ));
    if let Ok(text) = serde_json::to_string_pretty(stats) {
        let tmp = meta_path.with_extension("meta.json.tmp");
        if std::fs::write(&tmp, text).is_ok() {
            let _ = std::fs::rename(&tmp, &meta_path);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use faio_core::logbudget::LogCaps;

    fn caps_small() -> LogCaps {
        LogCaps {
            enabled: true,
            soft_cap: 2 * 1024 * 1024,
            head: 256 * 1024,
            tail: 512 * 1024,
            marker: 256 * 1024,
            flood_bps: 4 * 1024 * 1024,
            round_budget: 64 * 1024 * 1024,
            hard_ceiling: 4 * 1024 * 1024,
        }
    }

    fn tmpdir(tag: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!(
            "ff-logsink-{tag}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn flood_is_bounded_on_disk_and_keeps_marker_and_meta() {
        let dir = tmpdir("flood");
        let path = dir.join("slice_0.stderr.log");
        // 8 MiB 复读 + 中间夹一份 ASan 报告
        let mut data: Vec<u8> = Vec::new();
        for i in 0..80_000u32 {
            data.extend_from_slice(
                format!("Warning: parse_vlan: Need at least 4 bytes header {i}\n").as_bytes(),
            );
            if i == 40_000 {
                data.extend_from_slice(b"ERROR: AddressSanitizer: SEGV on address 0x1\n");
                data.extend_from_slice(b"    #0 0x1 in foo /src/x.c:12:3\n");
            }
        }
        let total = data.len() as u64;
        let sink = LogSink::attach(std::io::Cursor::new(data), path.clone(), caps_small());
        let stats = sink.finish(std::time::Duration::from_secs(5));

        let on_disk = std::fs::metadata(&path).unwrap().len();
        assert!(on_disk < 4 * 1024 * 1024, "落盘必须被钉住: {on_disk}");
        assert_eq!(stats.bytes_total, total);
        assert_ne!(stats.status, "verbatim");
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.contains("FAIO_LOG_TRUNCATED"), "必须留下截断标记");
        assert!(text.contains("ERROR: AddressSanitizer"), "锚点必须保住");
        assert!(
            path.with_extension("stderr.log.meta.json").is_file()
                || std::fs::read_dir(&dir).unwrap().any(|e| {
                    e.map(|e| e.file_name().to_string_lossy().contains("meta.json"))
                        .unwrap_or(false)
                }),
            "meta.json 必须落盘"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn append_accounting_uses_disk_truth_per_run() {
        // 同一路径连续两次（崩溃重跑复用 log 目录）：账本按本次 base_len 计算。
        let dir = tmpdir("append");
        let path = dir.join("slice_0.stderr.log");
        let data = vec![b'x'; 1024 * 1024];
        for _ in 0..2 {
            let sink = LogSink::attach(std::io::Cursor::new(data.clone()), path.clone(), caps_small());
            let stats = sink.finish(std::time::Duration::from_secs(5));
            assert_eq!(stats.bytes_total, data.len() as u64);
            assert_eq!(stats.bytes_kept, data.len() as u64, "本次账本不能把旧内容算进来");
            assert_eq!(stats.bytes_dropped, 0);
        }
        assert_eq!(std::fs::metadata(&path).unwrap().len(), 2 * data.len() as u64);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn small_log_is_verbatim() {
        let dir = tmpdir("small");
        let path = dir.join("slice_0.stderr.log");
        let data: Vec<u8> = (0..10_000)
            .flat_map(|i| format!("#{i} cov: 12 ft: 3\n").into_bytes())
            .collect();
        let total = data.len() as u64;
        let sink = LogSink::attach(std::io::Cursor::new(data.clone()), path.clone(), caps_small());
        let stats = sink.finish(std::time::Duration::from_secs(5));
        assert_eq!(stats.status, "verbatim");
        assert_eq!(std::fs::metadata(&path).unwrap().len(), total);
        assert_eq!(std::fs::read(&path).unwrap(), data, "逐字节一致");
        assert!(!std::fs::read_to_string(&path).unwrap().contains("FAIO_LOG_TRUNCATED"));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
