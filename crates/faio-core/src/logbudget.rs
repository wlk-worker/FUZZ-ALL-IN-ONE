//! 日志预算：**纯逻辑**（零 I/O），决定"哪些字节落盘、哪些丢弃、怎么记账"。
//!
//! 2026-11-27 事故：tcpreplay 目标库每包打印 `Warning:`，两路 fuzzer 在 28 分钟里
//! 写了 86 GB stderr，填满磁盘并拖死 WSL。这里把上限做进**写端**：
//!
//! * `Verbatim`：低于软上限 → 逐字节落盘，零处理、零 marker（复盘体验不变）；
//! * `Truncated`：超限/速率触发 → 头部 + 去重 marker + 尾部环形窗；
//! * `TailOnly`：轮预算耗尽/撞硬顶 → 只留尾部（由 `LogSink` 保证文件不超上界）。
//!
//! 关键取舍（2026-11-27 专家复核，见 docs）：
//! * 尾窗 ≥ 8 MiB：纯 warning 洪泛下 libFuzzer pulse 密度约 1 条/1.2 MiB，
//!   2 MiB 只覆盖 ~1.7 条（等于掷硬币），8 MiB 约 6 条才稳。
//! * marker 按"归一化站点"去重：实测 83,737 份同站点崩溃报告可折成 1 条 + 计数。
//! * 洪泛检测只用形状（速率/行数/模板多样性），不出现任何目标库名字。

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, VecDeque};
use std::time::Instant;

pub const DEFAULT_SOFT_CAP: u64 = 128 * 1024 * 1024;
pub const DEFAULT_HEAD: u64 = 8 * 1024 * 1024;
pub const DEFAULT_TAIL: u64 = 8 * 1024 * 1024;
pub const DEFAULT_MARKER: u64 = 2 * 1024 * 1024;
pub const DEFAULT_FLOOD_BPS: u64 = 4 * 1024 * 1024;
pub const DEFAULT_ROUND: u64 = 1536 * 1024 * 1024;
pub const DEFAULT_HARD: u64 = 3 * 1024 * 1024 * 1024;

fn env_u64(name: &str, default: u64) -> u64 {
    std::env::var(name)
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(default)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogCaps {
    pub enabled: bool,
    pub soft_cap: u64,
    pub head: u64,
    pub tail: u64,
    pub marker: u64,
    pub flood_bps: u64,
    pub round_budget: u64,
    pub hard_ceiling: u64,
}

impl Default for LogCaps {
    fn default() -> Self {
        Self {
            enabled: true,
            soft_cap: DEFAULT_SOFT_CAP,
            head: DEFAULT_HEAD,
            tail: DEFAULT_TAIL,
            marker: DEFAULT_MARKER,
            flood_bps: DEFAULT_FLOOD_BPS,
            round_budget: DEFAULT_ROUND,
            hard_ceiling: DEFAULT_HARD,
        }
    }
}

impl LogCaps {
    /// `FAIO_LOG_CAP=0` 完全等价于旧行为（应急/调查跑）。
    pub fn from_env() -> Self {
        let disabled = std::env::var("FAIO_LOG_CAP")
            .ok()
            .map(|v| v == "0" || v.eq_ignore_ascii_case("off"))
            .unwrap_or(false);
        let mut caps = Self {
            enabled: !disabled,
            soft_cap: env_u64("FAIO_LOG_SOFT_CAP", DEFAULT_SOFT_CAP).max(1024 * 1024),
            head: env_u64("FAIO_LOG_HEAD", DEFAULT_HEAD).max(256 * 1024),
            tail: env_u64("FAIO_LOG_TAIL", DEFAULT_TAIL).max(1024 * 1024),
            marker: env_u64("FAIO_LOG_MARKER", DEFAULT_MARKER).max(256 * 1024),
            flood_bps: env_u64("FAIO_LOG_FLOOD_BPS", DEFAULT_FLOOD_BPS).max(256 * 1024),
            round_budget: env_u64("FAIO_LOG_ROUND_BUDGET", DEFAULT_ROUND).max(4 * 1024 * 1024),
            hard_ceiling: env_u64("FAIO_LOG_HARD_CEILING", DEFAULT_HARD).max(8 * 1024 * 1024),
        };
        caps.head = caps.head.min(caps.soft_cap / 2);
        caps.tail = caps.tail.min(caps.soft_cap / 2);
        caps
    }

    pub fn unbounded() -> Self {
        Self {
            enabled: false,
            ..Self::default()
        }
    }

    pub fn effective_cap(&self) -> u64 {
        if self.enabled {
            self.soft_cap
        } else {
            u64::MAX
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LogTier {
    Verbatim,
    Truncated,
    TailOnly,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TemplateHit {
    pub template: String,
    pub count: u64,
    pub first_secs: u64,
}

/// 一次日志捕获的账本（写进 meta.json，也回传进 `ProcessOutcome`）。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogStats {
    pub stream: String,
    pub status: String,
    pub tier: String,
    pub bytes_total: u64,
    pub bytes_kept: u64,
    pub bytes_dropped: u64,
    pub lines_total: u64,
    pub dropped_lines: u64,
    pub head_kept: u64,
    pub tail_kept: u64,
    pub marker_kept: u64,
    pub first_drop_secs: u64,
    pub first_drop_offset: u64,
    pub peak_bps: u64,
    pub flood: String,
    pub templates_distinct: u64,
    pub top_templates: Vec<TemplateHit>,
    pub distinct_sites: u64,
    pub anchors: BTreeMap<String, u64>,
    pub metrics_degraded: bool,
    pub cap_effective: u64,
    /// 写盘失败次数（ENOSPC 等）：账本必须能区分"因预算丢弃"与"因盘满丢弃"。
    #[serde(default)]
    pub write_errors: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FeedOut {
    pub write: Vec<u8>,
}

const ANCHOR_PATTERNS: &[(&str, &str)] = &[
    ("asan", "ERROR: AddressSanitizer"),
    ("lsan", "ERROR: LeakSanitizer"),
    ("ubsan", "runtime error:"),
    ("assert", "Assertion"),
    ("deadly", "deadly signal"),
    ("aborting", "ABORTING"),
    ("summary", "SUMMARY:"),
    ("sigsegv", "SEGV"),
    ("sigabrt", "ABRT"),
    ("shadow", "Shadow bytes"),
    ("test_unit", "Test unit written to"),
    ("stats", "stat::number_of_executed_units"),
    ("runs_in", " runs in "),
];

/// 去重表容量上限（防"高多样性洪水"把内存吃光；超出只计数）。
const MAX_TRACKED: usize = 4096;

fn is_anchor(line: &str) -> Option<&'static str> {
    ANCHOR_PATTERNS
        .iter()
        .find(|(_, pat)| line.contains(pat))
        .map(|(kind, _)| *kind)
}

/// 归一化"站点"键：去地址、去数字、压缩空白。同站点的大量报告折叠成一条。
fn site_key(line: &str) -> String {
    let mut out = String::with_capacity(line.len().min(160));
    let mut prev_space = false;
    let bytes = line.as_bytes();
    let mut i = 0;
    while i < bytes.len() && out.len() < 160 {
        let c = bytes[i];
        if (c == b'0') && i + 1 < bytes.len() && (bytes[i + 1] | 0x20) == b'x' {
            out.push_str("0xADDR");
            i += 2;
            while i < bytes.len() && (bytes[i] as char).is_ascii_hexdigit() {
                i += 1;
            }
            continue;
        }
        if c.is_ascii_digit() {
            // `file:line` / `line:col` 里的数字是**站点身份**，不能归一（否则
            // a.c:412 与 a.c:900 会被并成同一条，复盘时丢掉"哪一行"）。
            let prev_colon = i > 0 && bytes[i - 1] == b':';
            let start = i;
            while i < bytes.len() && bytes[i].is_ascii_digit() {
                i += 1;
            }
            if prev_colon {
                out.push_str(std::str::from_utf8(&bytes[start..i]).unwrap_or("N"));
            } else {
                out.push('N');
            }
            continue;
        }
        let ch = c as char;
        if ch.is_whitespace() {
            if !prev_space {
                out.push(' ');
                prev_space = true;
            }
        } else {
            out.push(ch);
            prev_space = false;
        }
        i += 1;
    }
    out.trim().to_string()
}

/// 日志预算状态机：喂字节、决定写什么、最后给账本。
pub struct LogMeter {
    caps: LogCaps,
    stream: String,
    tier: LogTier,
    started: Instant,
    /// 逻辑时钟（秒）：由 `feed_at` 的 `now_secs` 提供。
    ///
    /// 为什么不用 `started.elapsed()`：`first_drop_secs` 是"输入时间轴上的第几秒降档"，
    /// 属于**数据**而不是"这段代码跑得多快"。原来混用墙钟，导致测试在高负载下
    /// 抖动（同一份输入，机器忙时 loop 跑得慢 → 第 5 秒才"降档" → 断言失败）。
    clock_secs: u64,
    bytes_total: u64,
    lines_total: u64,
    head_written: u64,
    ring: VecDeque<u8>,
    /// site_key → (count, 首条原文, 首次出现秒数)
    marker: BTreeMap<String, (u64, String, u64)>,
    dropped_lines: u64,
    first_drop: Option<(u64, u64)>,
    buckets: VecDeque<(u64, u64)>,
    window_bytes: u64,
    peak_bps: u64,
    anchors: BTreeMap<String, u64>,
    /// site_key → (count, 首次出现秒数)
    templates: BTreeMap<String, (u64, u64)>,
    other_templates: u64,
    downgraded_by_rate: bool,
    /// 当前是否处在一条证据块里（锚点行之后、空行之前）。
    evidence_block: bool,
    /// 跨 chunk 的半行：64KiB 读块会在任意字节处切断，不续行会把一行
    /// ASan 报告切成 2~3 条碎片（实测 distinct_sites 3→171）。
    carry: Vec<u8>,
}

impl LogMeter {
    pub fn new(caps: LogCaps, stream: &str) -> Self {
        Self {
            caps,
            stream: stream.to_string(),
            tier: LogTier::Verbatim,
            started: Instant::now(),
            clock_secs: 0,
            bytes_total: 0,
            lines_total: 0,
            head_written: 0,
            ring: VecDeque::new(),
            marker: BTreeMap::new(),
            dropped_lines: 0,
            first_drop: None,
            buckets: VecDeque::new(),
            window_bytes: 0,
            peak_bps: 0,
            anchors: BTreeMap::new(),
            templates: BTreeMap::new(),
            other_templates: 0,
            downgraded_by_rate: false,
            evidence_block: false,
            carry: Vec::new(),
        }
    }

    pub fn tier(&self) -> LogTier {
        self.tier
    }
    pub fn bytes_total(&self) -> u64 {
        self.bytes_total
    }
    pub fn bytes_kept(&self) -> u64 {
        self.head_written + self.ring.len() as u64
    }
    pub fn tail_bytes(&self) -> u64 {
        self.ring.len() as u64
    }

    pub fn force_tail_only(&mut self) {
        if self.tier != LogTier::TailOnly {
            self.mark_drop();
            self.tier = LogTier::TailOnly;
        }
    }

    fn mark_drop(&mut self) {
        if self.first_drop.is_none() {
            // 用**输入时间轴**（`feed_at` 的 `now_secs`），不是墙钟：同一份输入
            // 在任何负载下都必须得到同一个 `first_drop_secs`。
            self.first_drop = Some((self.bytes_total, self.clock_secs));
        }
    }

    /// 处理一整行（不带换行）。跨 chunk 拼接后调用，保证一行只算一次。
    fn scan_line(&mut self, line: &[u8]) {
        let Ok(text) = std::str::from_utf8(line) else {
            return;
        };
        let text = text.trim_end_matches('\r');
        if text.is_empty() {
            // 空行不结束证据块：chunk 常以 '\n' 结尾；真正的块结束由下一条
            // 非续行内容判定（见下）。
            return;
        }
        let key = site_key(text);
        let anchor = is_anchor(text);
        // 证据块续行：ASan 的 `#0 0x…` / `READ of size` / `Shadow bytes` /
        // `freed by` / `is located` 等行不带锚点关键字，但缺了它们栈就不可复盘。
        let continuation = self.evidence_block
            && anchor.is_none()
            && (text.starts_with("    #")
                || text.contains("READ of size")
                || text.contains("WRITE of size")
                || text.contains("Shadow bytes")
                || text.contains("freed by")
                || text.contains("allocated by")
                || text.contains("previously allocated")
                || text.contains("is located")
                || text.contains("Address 0x")
                || text.contains("SUMMARY:"));
        if let Some(kind) = anchor {
            self.evidence_block = true;
            *self.anchors.entry(kind.to_string()).or_insert(0) += 1;
        } else if !continuation {
            self.evidence_block = false;
        }
        if (anchor.is_some() || continuation) && self.marker.len() < MAX_TRACKED {
            let secs = self.started.elapsed().as_secs();
            let e = self
                .marker
                .entry(key.clone())
                .or_insert((0, text.to_string(), secs));
            e.0 += 1;
        }
        if self.templates.len() < MAX_TRACKED || self.templates.contains_key(&key) {
            let secs = self.started.elapsed().as_secs();
            let e = self.templates.entry(key).or_insert((0, secs));
            e.0 += 1;
        } else {
            self.other_templates += 1;
        }
    }

    pub fn feed_at(&mut self, chunk: &[u8], now_secs: u64) -> FeedOut {
        self.clock_secs = now_secs;
        self.bytes_total += chunk.len() as u64;
        self.lines_total += chunk.iter().filter(|b| **b == b'\n').count() as u64;

        // 速率窗口：最近 3 秒（now_secs 由 sink 提供，测试可注入）。
        // **增量维护**：不每个 chunk 重扫所有桶（测试里 now_secs 不前进时那是 O(n²)）。
        // **同一秒的块合并进同一个桶**：桶数 = 窗口秒数（≤4），不会因为
        // 块数多（24MB/s × 64KiB = 384 块/秒）被计数上限钉成 0.78s 的假窗口。
        match self.buckets.back_mut() {
            Some((sec, bytes)) if *sec == now_secs => *bytes += chunk.len() as u64,
            _ => self.buckets.push_back((now_secs, chunk.len() as u64)),
        }
        self.window_bytes += chunk.len() as u64;
        while let Some((sec, bytes)) = self.buckets.front().copied() {
            if sec + 3 < now_secs {
                self.buckets.pop_front();
                self.window_bytes = self.window_bytes.saturating_sub(bytes);
            } else {
                break;
            }
        }
        let rate_bytes = self.window_bytes;
        let span = self
            .buckets
            .back()
            .map(|(s, _)| *s)
            .unwrap_or(0)
            .saturating_sub(self.buckets.front().map(|(s, _)| *s).unwrap_or(0))
            + 1;
        let bps = rate_bytes / span;
        self.peak_bps = self.peak_bps.max(bps);

        if self.caps.enabled && self.tier == LogTier::Verbatim {
            // **速率降档必须"持续"**：至少要跨过 2 秒的窗口，否则一个正常的大输出
            // （例如一次 8 MB 的批量日志）会被单桶误判成洪水（2026-11-27 实测：
            // large_output_does_not_deadlock 的 8 MiB 在 1 秒内写完 → 误降档）。
            let sustained = span >= 3;
            if sustained && bps >= self.caps.flood_bps {
                self.downgraded_by_rate = true;
                self.mark_drop();
                self.tier = LogTier::Truncated;
            } else if self.bytes_total >= self.caps.soft_cap {
                self.mark_drop();
                self.tier = LogTier::Truncated;
            }
        } else if self.tier == LogTier::Truncated && self.bytes_total >= self.caps.hard_ceiling {
            self.mark_drop();
            self.tier = LogTier::TailOnly;
        }

        // 每行：锚点 + 模板。跨 chunk 的半行留在 carry 里，等下一块拼完整再判。
        // **必须把 carry 拼到新块前面**，否则半行会被当成两条独立行（实测碎片）。
        let mut pending = std::mem::take(&mut self.carry);
        pending.extend_from_slice(chunk);
        let mut start = 0usize;
        for i in 0..pending.len() {
            if pending[i] == b'\n' {
                let line = &pending[start..i];
                self.scan_line(line);
                start = i + 1;
            }
        }
        if start < pending.len() {
            self.carry.extend_from_slice(&pending[start..]);
            // 单行异常长（>8KiB）时直接结算，避免 carry 无限增长。
            if self.carry.len() > 8 * 1024 {
                let line = std::mem::take(&mut self.carry);
                self.scan_line(&line);
            }
        }

        let write = match self.tier {
            LogTier::Verbatim => {
                self.head_written += chunk.len() as u64;
                chunk.to_vec()
            }
            LogTier::Truncated => {
                let room = self.caps.head.saturating_sub(self.head_written);
                let n = (room as usize).min(chunk.len());
                if n > 0 {
                    self.head_written += n as u64;
                    chunk[..n].to_vec()
                } else {
                    self.dropped_lines += chunk.iter().filter(|b| **b == b'\n').count() as u64;
                    Vec::new()
                }
            }
            LogTier::TailOnly => {
                // 轮预算已耗尽：只留尾窗，不再写头（T2 档最多 ~8MiB+marker）。
                self.dropped_lines += chunk.iter().filter(|b| **b == b'\n').count() as u64;
                Vec::new()
            }
        };

        for b in chunk {
            self.ring.push_back(*b);
        }
        while self.ring.len() as u64 > self.caps.tail {
            self.ring.pop_front();
        }

        FeedOut { write }
    }

    /// 收尾：返回 (marker 块, 尾窗, 账本)。尾窗按行对齐（丢首个半行）。
    pub fn finish(mut self) -> (Vec<u8>, Vec<u8>, LogStats) {
        // 结算末尾没有换行的半行（否则最后一行永远不进 marker/模板）。
        if !self.carry.is_empty() {
            let line = std::mem::take(&mut self.carry);
            self.scan_line(&line);
        }
        let tier = self.tier;
        let mut tail: Vec<u8> = if tier == LogTier::Verbatim {
            // 逐字节落盘时文件里已有全部内容，尾窗不再重复写。
            self.ring.clear();
            Vec::new()
        } else {
            self.ring.drain(..).collect()
        };
        if let Some(pos) = tail.iter().position(|b| *b == b'\n') {
            tail.drain(..=pos);
        }

        // 头文件可能被某个 chunk 冲过上限：收尾时夹到 head（sink 会按这个值 set_len）。
        let head_kept = self.head_written.min(self.caps.head);
        let mut marker = Vec::new();
        if tier != LogTier::Verbatim {
            let kept_pre = head_kept + tail.len() as u64;
            let dropped = self.bytes_total.saturating_sub(kept_pre);
            let header = format!(
                "\n--- FAIO_LOG_TRUNCATED v=1 tier={:?} total={} kept_head={} kept_tail={} marker_budget={} \
                 dropped_bytes={} dropped_lines={} first_drop_secs={} first_drop_offset={} peak_bps={} flood={} ---\n",
                tier,
                self.bytes_total,
                head_kept,
                tail.len(),
                self.caps.marker,
                dropped,
                self.dropped_lines,
                self.first_drop.map(|(_, s)| s).unwrap_or(0),
                self.first_drop.map(|(o, _)| o).unwrap_or(0),
                self.peak_bps,
                self.flood_label()
            );
            let mut budget = self.caps.marker;
            if header.len() as u64 <= budget {
                budget -= header.len() as u64;
                marker.extend_from_slice(header.as_bytes());
            }
            let mut entries: Vec<_> = self.marker.iter().collect();
            entries.sort_by(|a, b| b.1 .0.cmp(&a.1 .0));
            for (_, (count, text, _secs)) in entries {
                let line = format!("{text}  ×{count}\n");
                if line.len() as u64 > budget {
                    break;
                }
                budget -= line.len() as u64;
                marker.extend_from_slice(line.as_bytes());
            }
            marker.extend_from_slice(format!("--- FAIO_LOG_RESUME tier={tier:?} ---\n").as_bytes());
        }

        let kept = if tier == LogTier::Verbatim {
            self.bytes_total
        } else {
            head_kept + marker.len() as u64 + tail.len() as u64
        };
        // 先取走用完即弃的字段，再消耗 `self.templates`（避免部分 move 后借用）。
        let flood = self.flood_label();
        let tdistinct = self.templates_distinct();
        let mut top: Vec<TemplateHit> = self
            .templates
            .into_iter()
            .map(|(t, (c, s))| TemplateHit {
                template: t,
                count: c,
                first_secs: s,
            })
            .collect();
        top.sort_by(|a, b| b.count.cmp(&a.count));
        top.truncate(40);
        let stats = LogStats {
            stream: self.stream.clone(),
            status: match tier {
                LogTier::Verbatim => "verbatim",
                LogTier::Truncated => "truncated",
                LogTier::TailOnly => "tail_only",
            }
            .to_string(),
            tier: format!("{tier:?}"),
            bytes_total: self.bytes_total,
            bytes_kept: kept,
            bytes_dropped: self.bytes_total.saturating_sub(kept),
            lines_total: self.lines_total,
            dropped_lines: self.dropped_lines,
            head_kept,
            tail_kept: tail.len() as u64,
            marker_kept: marker.len() as u64,
            first_drop_secs: self.first_drop.map(|(_, s)| s).unwrap_or(0),
            first_drop_offset: self.first_drop.map(|(o, _)| o).unwrap_or(0),
            peak_bps: self.peak_bps,
            flood: flood.to_string(),
            templates_distinct: tdistinct,
            top_templates: top,
            distinct_sites: self.marker.len() as u64,
            anchors: self.anchors,
            metrics_degraded: false,
            cap_effective: self.caps.effective_cap(),
            write_errors: 0,
        };
        (marker, tail, stats)
    }

    fn templates_distinct(&self) -> u64 {
        self.templates.len() as u64 + self.other_templates
    }

    fn flood_label(&self) -> &'static str {
        if self.tier == LogTier::Verbatim {
            "none"
        } else if self.downgraded_by_rate {
            "repeat_storm"
        } else if self.peak_bps >= self.caps.flood_bps {
            "burst"
        } else {
            "slow_leak"
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn caps_small() -> LogCaps {
        LogCaps {
            enabled: true,
            soft_cap: 4 * 1024 * 1024,
            head: 1024 * 1024,
            tail: 1024 * 1024,
            marker: 512 * 1024,
            flood_bps: 4 * 1024 * 1024,
            round_budget: 32 * 1024 * 1024,
            hard_ceiling: 8 * 1024 * 1024,
        }
    }

    #[test]
    fn large_verbatim_log_is_ledger_honest() {
        // 28 MiB 正常日志：逐字节落盘，账本必须说"0 丢弃"（B1 回归）。
        let mut m = LogMeter::new(LogCaps::default(), "stderr");
        let chunk = vec![b'a'; 64 * 1024];
        for _ in 0..(28 * 1024 * 1024 / chunk.len()) {
            m.feed_at(&chunk, 0);
        }
        let (_marker, tail, stats) = m.finish();
        assert_eq!(stats.status, "verbatim");
        assert!(tail.is_empty());
        assert_eq!(stats.bytes_kept, stats.bytes_total);
        assert_eq!(stats.bytes_dropped, 0);
    }

    #[test]
    fn rate_path_downgrades_after_sustained_window() {
        // 5 MiB/s × 10s，soft_cap=64MiB：必须是**速率**降档，不是撞上限。
        let mut caps = LogCaps::default();
        caps.soft_cap = 64 * 1024 * 1024;
        let mut m = LogMeter::new(caps, "stderr");
        let mib = 1024 * 1024;
        let chunk = vec![b'W'; mib];
        for sec in 0..10u64 {
            for _ in 0..5 {
                let _ = m.feed_at(&chunk, sec);
            }
        }
        let (_marker, _tail, stats) = m.finish();
        assert_eq!(stats.tier, "Truncated");
        assert_eq!(stats.flood, "repeat_storm");
        assert!(stats.first_drop_secs <= 4, "first_drop_secs={}", stats.first_drop_secs);
        assert!(stats.bytes_total < 64u64 * 1024 * 1024, "必须是速率触发，不是上限");
    }

    #[test]
    fn rate_path_handles_high_chunk_rate() {
        // 生产形状：64KiB 读块 × 384 块/秒 ≈ 24MiB/s。旧实现的 300 桶上限会把
        // 窗口钉成 0.78s，span 永远 <3 → 速率降档永不触发（只能等 128MiB soft cap）。
        let mut caps = LogCaps::default();
        caps.soft_cap = 256 * 1024 * 1024;
        let mut m = LogMeter::new(caps, "stderr");
        let chunk = vec![b'W'; 64 * 1024];
        for sec in 0..10u64 {
            for _ in 0..384 {
                let _ = m.feed_at(&chunk, sec);
            }
        }
        let (_marker, _tail, stats) = m.finish();
        assert_eq!(stats.tier, "Truncated", "24MiB/s 必须触发速率降档");
        assert_eq!(stats.flood, "repeat_storm");
        assert!(stats.first_drop_secs <= 4, "first_drop={}", stats.first_drop_secs);
        assert!(
            stats.first_drop_offset < 64u64 * 1024 * 1024,
            "降档必须发生在写满 64MiB 之前（实际 first_drop_offset={}）",
            stats.first_drop_offset
        );
    }

    #[test]
    fn burst_after_silence_is_not_a_flood() {
        // 静默 59s 后一次性 12 MiB：不能因为 t>3 就误判成 repeat_storm。
        let mut caps = LogCaps::default();
        caps.soft_cap = 64 * 1024 * 1024;
        let mut m = LogMeter::new(caps, "stderr");
        let mib = 1024 * 1024;
        let chunk = vec![b'B'; mib];
        for _ in 0..12 {
            let _ = m.feed_at(&chunk, 59);
        }
        let (_marker, _tail, stats) = m.finish();
        assert_eq!(stats.status, "verbatim");
        assert_eq!(stats.bytes_dropped, 0);
    }

    #[test]
    fn line_split_across_chunks_is_stitched() {
        // 64KiB 读块会在任意字节处切断：半行必须在 carry 里拼完整，不能变成两条碎片。
        let mut caps = caps_small();
        caps.soft_cap = 256 * 1024;
        caps.head = 64 * 1024;
        caps.tail = 64 * 1024;
        let mut m = LogMeter::new(caps, "stderr");
        for i in 0..20_000u32 {
            let line = format!("Warning: parse_vlan header {i}\n");
            m.feed_at(line.as_bytes(), 0);
        }
        // 同一行分两块喂
        m.feed_at(b"ERROR: AddressSanitizer: SEG", 0);
        m.feed_at(b"V on unknown address 0x1\n", 0);
        let (marker, _tail, stats) = m.finish();
        let text = String::from_utf8_lossy(&marker);
        assert!(
            text.contains("SEGV on unknown address"),
            "跨块半行必须拼完整: {text}"
        );
        assert!(!text.contains("SEG  ×"), "不能留下半行碎片");
        assert_eq!(stats.distinct_sites, 1);
    }

    #[test]
    fn marker_keeps_whole_sanitizer_block() {
        // 锚点之后、块内的 `#0` / `SUMMARY` 行也必须进 marker。
        let mut caps = caps_small();
        caps.soft_cap = 256 * 1024;
        caps.head = 64 * 1024;
        caps.tail = 64 * 1024;
        let mut m = LogMeter::new(caps, "stderr");
        for i in 0..20_000u32 {
            let line = format!("Warning: parse_vlan header {i}\n");
            m.feed_at(line.as_bytes(), 0);
        }
        for line in [
            "==1==ERROR: AddressSanitizer: SEGV on unknown address 0x1\n",
            "    #0 0x1 in foo /src/x.c:12:3\n",
            "    #1 0x2 in main /src/main.c:5:1\n",
            "SUMMARY: AddressSanitizer: SEGV /src/x.c:12:3 in foo\n",
            "\n",
        ] {
            m.feed_at(line.as_bytes(), 0);
        }
        let (marker, _tail, _stats) = m.finish();
        let text = String::from_utf8_lossy(&marker);
        assert!(text.contains("#0 0x"), "栈帧必须进 marker: {text}");
        assert!(text.contains("SUMMARY:"), "SUMMARY 必须进 marker: {text}");
    }

    #[test]
    fn verbatim_keeps_every_byte_and_no_marker() {
        let mut m = LogMeter::new(LogCaps::default(), "stderr");
        let chunk = vec![b'a'; 100 * 1024];
        let out = m.feed_at(&chunk, 0);
        assert_eq!(out.write.len(), chunk.len());
        let (marker, tail, stats) = m.finish();
        assert!(marker.is_empty(), "未截断不许写 marker");
        assert!(tail.is_empty());
        assert_eq!(stats.status, "verbatim");
        assert_eq!(stats.bytes_total, 100 * 1024);
        assert_eq!(stats.bytes_kept, 100 * 1024);
        assert_eq!(stats.bytes_dropped, 0);
    }

    #[test]
    fn flood_downgrades_and_keeps_head_marker_tail() {
        let mut m = LogMeter::new(caps_small(), "stderr");
        // 5 MiB 复读：速率必然越过 4 MiB/s，降档
        let line = b"Warning: parse_vlan: Need at least 4 bytes\n";
        let mut total = 0usize;
        for _ in 0..150_000 {
            let out = m.feed_at(line, 0);
            total += line.len();
            assert!(out.write.len() <= line.len());
        }
        let (marker, tail, stats) = m.finish();
        assert_eq!(stats.tier, "Truncated");
        assert!(!marker.is_empty());
        assert!(stats.bytes_total == total as u64);
        assert!(stats.bytes_kept < stats.bytes_total, "必须真的丢字节");
        assert_eq!(stats.bytes_kept, stats.head_kept + stats.marker_kept + stats.tail_kept);
        assert!(stats.head_kept <= caps_small().head);
        assert!(stats.tail_kept <= caps_small().tail);
    }

    #[test]
    fn tail_window_contains_the_last_whole_lines() {
        let mut m = LogMeter::new(caps_small(), "stderr");
        for i in 0..200_000u32 {
            let line = format!("Warning: flow_decode failed for packet {i}\n");
            m.feed_at(line.as_bytes(), 0);
        }
        let (_marker, tail, _stats) = m.finish();
        let text = String::from_utf8_lossy(&tail);
        assert!(text.contains("packet 199999"), "尾窗必须是最后几行: {}", text.len());
        assert!(tail.first() != Some(&b' '), "尾窗应按行对齐");
    }

    #[test]
    fn marker_dedups_same_site_and_keeps_asan_block() {
        let mut caps = caps_small();
        caps.soft_cap = 256 * 1024;
        caps.head = 64 * 1024;
        caps.tail = 64 * 1024;
        let mut m = LogMeter::new(caps, "stderr");
        // 同一个站点报 5000 次 + 中间夹一份 ASan 报告
        let asan = b"ERROR: AddressSanitizer: SEGV on unknown address 0x1234\n";
        for i in 0..5000u32 {
            let line = format!("=={i}==ERROR: AddressSanitizer: SEGV on unknown address 0x{i:04x}\n");
            m.feed_at(line.as_bytes(), 0);
        }
        m.feed_at(asan, 0);
        let (marker, _tail, stats) = m.finish();
        let text = String::from_utf8_lossy(&marker);
        assert!(text.contains("ERROR: AddressSanitizer"), "marker 必须保住锚点原文");
        assert!(text.contains("×"), "marker 必须带折叠计数");
        assert!(stats.distinct_sites >= 1);
        assert!(*stats.anchors.get("asan").unwrap_or(&0) > 0);
    }

    #[test]
    fn hard_ceiling_switches_to_tail_only() {
        let mut caps = caps_small();
        caps.soft_cap = 1024 * 1024;
        caps.head = 256 * 1024;
        caps.tail = 256 * 1024;
        caps.hard_ceiling = 2 * 1024 * 1024;
        let mut m = LogMeter::new(caps, "stderr");
        let line = b"Warning: x\n";
        for _ in 0..200_000 {
            m.feed_at(line, 0);
        }
        let (marker, _tail, stats) = m.finish();
        assert_eq!(stats.tier, "TailOnly");
        assert!(String::from_utf8_lossy(&marker).contains("TailOnly"));
    }

    #[test]
    fn disabled_caps_never_downgrade() {
        let mut caps = caps_small();
        caps.enabled = false;
        let mut m = LogMeter::new(caps, "stderr");
        for _ in 0..5000 {
            m.feed_at(b"x".repeat(1024).as_slice(), 0);
        }
        let (marker, _tail, stats) = m.finish();
        assert!(marker.is_empty());
        assert_eq!(stats.status, "verbatim");
    }
}
