//! `report.md` 的结构化 markdown 渲染。
//!
//! 纯函数：输入本轮的结构化数据，输出人可读的 markdown。不读盘、不依赖
//! 当前时间（确定性输出，便于单测与 diff）。
//!
//! 章节固定为：概览 / Targets / 覆盖率 / Top gaps / Crash / 复现 / 实例配额建议。

use crate::lang::rust::render::oracle_name;
use faio_core::{CrashArtifact, Gap, HarnessFlavor, OracleKind, RoundId, TargetId};
use std::fmt::Write as _;
use std::path::PathBuf;

/// Top gaps 最多展示的条数。
pub const TOP_GAPS_LIMIT: usize = 10;

/// 实例重复率告警阈值（严格大于才告警）。
pub const DUPLICATION_THRESHOLD: f32 = 0.8;

/// 单个 target 的报告条目。
#[derive(Debug, Clone)]
pub struct TargetReport {
    /// target 标识。
    pub target: TargetId,
    /// harness 形态。
    pub flavor: HarnessFlavor,
    /// 启用的 oracle。
    pub oracles: Vec<OracleKind>,
    /// 是否编译成功。
    pub compiled: bool,
    /// 本轮该 target 的 exec 数（未采集则 None）。
    pub execs: Option<u64>,
}

/// 覆盖率汇总（多 target 累加）。
#[derive(Debug, Clone, Copy, Default)]
pub struct CoverageTotals {
    /// 命中的函数数。
    pub functions_hit: u32,
    /// 函数总数。
    pub functions_total: u32,
}

impl CoverageTotals {
    /// 函数覆盖比；无数据时返回 0.0（不 panic、不 NaN）。
    pub fn ratio(&self) -> f32 {
        if self.functions_total == 0 {
            0.0
        } else {
            self.functions_hit as f32 / self.functions_total as f32
        }
    }
}

/// 一条复现路径。
#[derive(Debug, Clone)]
pub struct ReproEntry {
    /// 人类可读的名字（harness 源码 / corpus / profdata / cov.json）。
    pub label: String,
    /// 落盘路径（按 canonical 布局推导）。
    pub path: PathBuf,
    /// 当前是否已经存在。
    pub exists: bool,
}

/// 一组复现路径（轮次目录，或某个 target）。
#[derive(Debug, Clone)]
pub struct ReproGroup {
    /// 分组标题。
    pub title: String,
    /// 分组内的路径。
    pub entries: Vec<ReproEntry>,
}

/// 实例重复率提示。
#[derive(Debug, Clone)]
pub struct DuplicationNote {
    /// 重复率最高的 target。
    pub target: TargetId,
    /// `FuzzRunReport::duplication()` 的结果。
    pub ratio: f32,
}

/// 渲染 `report.md` 所需的全部结构化数据。
#[derive(Debug, Clone)]
pub struct ReportData {
    /// crate 名称。
    pub crate_name: String,
    /// 当前轮次（报告里用它，而不是尚未自增的 `rounds_completed`）。
    pub round: RoundId,
    /// 本轮 target 列表。
    pub targets: Vec<TargetReport>,
    /// Recon 候选数。
    pub candidates: usize,
    /// 累计 exec 数。
    pub total_execs: u64,
    /// 本轮 crash 产物。
    pub crashes: Vec<CrashArtifact>,
    /// 本轮覆盖率汇总。
    pub coverage: CoverageTotals,
    /// 本轮所有缺口（渲染时取分数最高的前 10）。
    pub gaps: Vec<Gap>,
    /// 复现路径。
    pub reproduction: Vec<ReproGroup>,
    /// 实例重复率（没有 fuzz 报告时为 None）。
    pub duplication: Option<DuplicationNote>,
}

/// 渲染完整 markdown。纯函数，输入相同则输出相同。
pub fn render(data: &ReportData) -> String {
    let mut out = String::with_capacity(2048);

    let _ = writeln!(
        out,
        "# fuzz 报告 — {} / round {}",
        data.crate_name, data.round
    );
    out.push_str("\n> 由 faio-agents 在 Report 阶段自动生成；落盘文件为 `report.md`。\n\n");

    render_overview(&mut out, data);
    render_targets(&mut out, data);
    render_coverage(&mut out, data);
    render_gaps(&mut out, data);
    render_crashes(&mut out, data);
    render_reproduction(&mut out, data);
    render_duplication(&mut out, data);

    out
}

/// 概览：一行一个关键指标，方便 grep 与人工扫读。
fn render_overview(out: &mut String, data: &ReportData) {
    out.push_str("## 概览\n\n");
    out.push_str("| 指标 | 值 |\n| --- | --- |\n");
    let _ = writeln!(out, "| crate | {} |", data.crate_name);
    let _ = writeln!(out, "| 轮次 | {} |", data.round);
    let _ = writeln!(out, "| target 数 | {} |", data.targets.len());
    let _ = writeln!(out, "| 候选数 | {} |", data.candidates);
    let _ = writeln!(out, "| 总 execs | {} |", data.total_execs);
    let _ = writeln!(out, "| crash 数 | {} |", data.crashes.len());
    let _ = writeln!(out, "| 缺口数 | {} |", data.gaps.len());
    out.push('\n');
}

/// 每个 target 一段：flavor / oracle / 编译状态 / 本轮 execs。
fn render_targets(out: &mut String, data: &ReportData) {
    out.push_str("## Targets\n\n");
    if data.targets.is_empty() {
        out.push_str("本轮没有 target。\n\n");
        return;
    }
    for target in &data.targets {
        let _ = writeln!(out, "### `{}`\n", target.target);
        let _ = writeln!(out, "- flavor: {}", flavor_name(target.flavor));
        let _ = writeln!(out, "- oracle: {}", oracle_list(&target.oracles));
        let _ = writeln!(
            out,
            "- 编译: {}",
            if target.compiled {
                "成功"
            } else {
                "未完成 / 失败"
            }
        );
        let execs = target
            .execs
            .map(|value| value.to_string())
            .unwrap_or_else(|| "未采集".to_string());
        let _ = writeln!(out, "- 本轮 execs: {execs}\n");
    }
}

/// 覆盖率：函数覆盖比与百分比。
fn render_coverage(out: &mut String, data: &ReportData) {
    out.push_str("## 覆盖率\n\n");
    if data.coverage.functions_total == 0 {
        out.push_str("本轮没有覆盖率快照（coverage 阶段可能未运行）。\n\n");
        return;
    }
    let _ = writeln!(
        out,
        "- 函数覆盖: {}/{} = {:.1}%",
        data.coverage.functions_hit,
        data.coverage.functions_total,
        data.coverage.ratio() * 100.0
    );
    out.push('\n');
}

/// Top gaps：按分数降序取前 10。
fn render_gaps(out: &mut String, data: &ReportData) {
    out.push_str("## Top gaps\n\n");
    if data.gaps.is_empty() {
        out.push_str("本轮没有覆盖率缺口。\n\n");
        return;
    }
    let mut gaps: Vec<&Gap> = data.gaps.iter().collect();
    gaps.sort_by(|left, right| right.score.total_cmp(&left.score));
    let _ = writeln!(
        out,
        "共 {} 条缺口，按分数取前 {}：\n",
        data.gaps.len(),
        TOP_GAPS_LIMIT
    );
    for (index, gap) in gaps.iter().take(TOP_GAPS_LIMIT).enumerate() {
        let neighbours = if gap.reachable_neighbours.is_empty() {
            "无".to_string()
        } else {
            gap.reachable_neighbours.join(", ")
        };
        let _ = writeln!(
            out,
            "{}. `{}` — {}:{} — 分数 {:.3} — 可到达邻居: {}",
            index + 1,
            gap.function,
            gap.file.display(),
            gap.line,
            gap.score,
            neighbours
        );
    }
    out.push('\n');
}

/// Crash：有则列路径与实例，无则显式说明。
fn render_crashes(out: &mut String, data: &ReportData) {
    out.push_str("## Crash\n\n");
    if data.crashes.is_empty() {
        out.push_str("本轮未发现崩溃。\n\n");
        return;
    }
    for crash in &data.crashes {
        let _ = writeln!(
            out,
            "- `{}` — 实例 {}",
            crash.path.display(),
            crash.instance
        );
    }
    out.push('\n');
}

/// 复现：列出该轮目录下的关键路径与存在性。
fn render_reproduction(out: &mut String, data: &ReportData) {
    out.push_str("## 复现\n\n");
    if data.reproduction.is_empty() {
        out.push_str("暂无可复现路径（尚未跑到 build/fuzz 阶段）。\n\n");
        return;
    }
    for group in &data.reproduction {
        let _ = writeln!(out, "### {}\n", group.title);
        for entry in &group.entries {
            let marker = if entry.exists { "（存在）" } else { "（未生成）" };
            let _ = writeln!(out, "- {}: `{}`{}", entry.label, entry.path.display(), marker);
        }
        out.push('\n');
    }
}

/// 实例配额建议：重复率 > 80% 时给出明确建议。
fn render_duplication(out: &mut String, data: &ReportData) {
    out.push_str("## 实例配额建议\n\n");
    match &data.duplication {
        Some(note) if note.ratio > DUPLICATION_THRESHOLD => {
            let _ = writeln!(
                out,
                "⚠ `{}` 同 harness 实例重复率 {:.1}% > 80%，建议减少 `--instances` 或生成更多不同 harness。",
                note.target,
                note.ratio * 100.0
            );
        }
        Some(note) => {
            let _ = writeln!(
                out,
                "- `{}` 实例重复率 {:.1}%，未超过 80% 阈值。",
                note.target,
                note.ratio * 100.0
            );
        }
        None => out.push_str("- 本轮没有采集到 fuzz 实例重复率。\n"),
    }
}

/// harness 形态的稳定名字。
fn flavor_name(flavor: HarnessFlavor) -> &'static str {
    match flavor {
        HarnessFlavor::Shallow => "shallow",
        HarnessFlavor::Deep => "deep",
    }
}

/// oracle 列表；空列表明确写"无"。
fn oracle_list(oracles: &[OracleKind]) -> String {
    if oracles.is_empty() {
        "无".to_string()
    } else {
        oracles
            .iter()
            .map(|oracle| oracle_name(*oracle))
            .collect::<Vec<_>>()
            .join(", ")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use faio_core::{InstanceId, TargetId};

    fn gap(index: usize) -> Gap {
        Gap {
            function: format!("gap-{index:02}"),
            file: PathBuf::from("src/lib.rs"),
            line: 40 + index as u32,
            callers: vec!["caller".to_string()],
            reachable_neighbours: vec!["neighbour-a".to_string(), "neighbour-b".to_string()],
            score: 1.0 - index as f32 * 0.01,
        }
    }

    fn base_report() -> ReportData {
        ReportData {
            crate_name: "demo".to_string(),
            round: RoundId(3),
            targets: vec![TargetReport {
                target: TargetId::new("t3-0"),
                flavor: HarnessFlavor::Deep,
                oracles: vec![OracleKind::RoundTrip, OracleKind::Invariant],
                compiled: true,
                execs: Some(1234),
            }],
            candidates: 5,
            total_execs: 987_654,
            crashes: vec![CrashArtifact {
                path: PathBuf::from("crashes/t3-0/crash-abc"),
                instance: InstanceId::new("i-1"),
                stack_hash: None,
            }],
            coverage: CoverageTotals {
                functions_hit: 12,
                functions_total: 20,
            },
            gaps: vec![gap(0), gap(1)],
            reproduction: vec![ReproGroup {
                title: "target `t3-0`".to_string(),
                entries: vec![ReproEntry {
                    label: "harness 源码".to_string(),
                    path: PathBuf::from("harnesses/t3-0.rs"),
                    exists: true,
                }],
            }],
            duplication: Some(DuplicationNote {
                target: TargetId::new("t3-0"),
                ratio: 0.9,
            }),
        }
    }

    #[test]
    fn markdown_contains_required_sections_and_fields() {
        let markdown = render(&base_report());
        for heading in [
            "## 概览",
            "## Targets",
            "## 覆盖率",
            "## Top gaps",
            "## Crash",
            "## 复现",
            "## 实例配额建议",
        ] {
            assert!(markdown.contains(heading), "missing {heading}:\n{markdown}");
        }
        // 概览用当前轮次（回归 rounds=0 bug）。
        assert!(markdown.contains("round 0003"), "markdown=\n{markdown}");
        assert!(markdown.contains("| 轮次 | 0003 |"), "markdown=\n{markdown}");
        // 覆盖率与 ratio。
        assert!(markdown.contains("12/20 = 60.0%"), "markdown=\n{markdown}");
        // per-target 元数据。
        assert!(markdown.contains("flavor: deep"), "markdown=\n{markdown}");
        assert!(markdown.contains("RoundTrip, Invariant"), "markdown=\n{markdown}");
        assert!(markdown.contains("编译: 成功"), "markdown=\n{markdown}");
        // gap 行格式：函数 — 文件:行 — 分数 — 可到达邻居。
        assert!(markdown.contains("`gap-00`"), "markdown=\n{markdown}");
        assert!(markdown.contains("src/lib.rs:40"), "markdown=\n{markdown}");
        assert!(markdown.contains("分数 1.000"), "markdown=\n{markdown}");
        assert!(
            markdown.contains("可到达邻居: neighbour-a, neighbour-b"),
            "markdown=\n{markdown}"
        );
        // crash 路径 + 实例 id。
        assert!(
            markdown.contains("crashes/t3-0/crash-abc` — 实例 i-1"),
            "markdown=\n{markdown}"
        );
        // 复现路径与存在性。
        assert!(markdown.contains("harnesses/t3-0.rs"), "markdown=\n{markdown}");
        assert!(markdown.contains("（存在）"), "markdown=\n{markdown}");
        // 重复率告警。
        assert!(markdown.contains("重复率 90.0%"), "markdown=\n{markdown}");
    }

    #[test]
    fn top_gaps_are_sorted_and_limited_to_ten() {
        let mut data = base_report();
        data.gaps = (0..12).map(gap).collect();
        let markdown = render(&data);
        assert!(markdown.contains("`gap-00`"), "markdown=\n{markdown}");
        assert!(markdown.contains("`gap-09`"), "markdown=\n{markdown}");
        assert!(!markdown.contains("`gap-10`"), "markdown=\n{markdown}");
        assert!(!markdown.contains("`gap-11`"), "markdown=\n{markdown}");
        assert_eq!(markdown.matches("可到达邻居:").count(), TOP_GAPS_LIMIT);
    }

    #[test]
    fn no_crash_and_no_gap_are_explicit() {
        let mut data = base_report();
        data.crashes.clear();
        data.gaps.clear();
        data.coverage = CoverageTotals::default();
        let markdown = render(&data);
        assert!(markdown.contains("本轮未发现崩溃"), "markdown=\n{markdown}");
        assert!(markdown.contains("本轮没有覆盖率缺口"), "markdown=\n{markdown}");
        assert!(
            markdown.contains("本轮没有覆盖率快照"),
            "markdown=\n{markdown}"
        );
    }

    #[test]
    fn duplication_warning_only_above_threshold() {
        let mut data = base_report();
        data.duplication = Some(DuplicationNote {
            target: TargetId::new("t3-0"),
            ratio: 0.8,
        });
        assert!(!render(&data).contains('⚠'));

        data.duplication = Some(DuplicationNote {
            target: TargetId::new("t3-0"),
            ratio: 0.81,
        });
        assert!(render(&data).contains('⚠'));
    }

    #[test]
    fn empty_report_is_safe() {
        let data = ReportData {
            crate_name: "empty".to_string(),
            round: RoundId::first(),
            targets: Vec::new(),
            candidates: 0,
            total_execs: 0,
            crashes: Vec::new(),
            coverage: CoverageTotals::default(),
            gaps: Vec::new(),
            reproduction: Vec::new(),
            duplication: None,
        };
        let markdown = render(&data);
        assert!(markdown.contains("本轮没有 target"), "markdown=\n{markdown}");
        assert!(markdown.contains("暂无可复现路径"), "markdown=\n{markdown}");
        assert!(
            markdown.contains("没有采集到 fuzz 实例重复率"),
            "markdown=\n{markdown}"
        );
        assert!(!markdown.contains("NaN"));
    }
}
