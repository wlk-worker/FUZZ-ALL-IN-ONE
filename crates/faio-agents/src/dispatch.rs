//! 确定性判定表：输入"当前目录状态"的快照，输出下一个动作。
//!
//! 约束：
//! - 纯函数：零 I/O、零 LLM、零随机；
//! - 判定顺序固定（见 [`decide`]），同一输入永远同一输出；
//! - 本模块不推进轮次、不写盘 —— 那是 [`crate::manager`] 的职责。
//!
//! 判定顺序（优先级从高到低）：
//!
//! | 条件 | 动作 |
//! | --- | --- |
//! | signals 为空 | [`Action::Recon`] |
//! | harnesses 为空 | [`Action::Harness`] |
//! | harness 尚未编译 | [`Action::Build`] |
//! | 有可跑 fuzzer 未跑 | [`Action::Fuzz`] |
//! | 有新覆盖率未分析 | [`Action::Coverage`] |
//! | gaps 非空 | [`Action::Harness`] |
//! | crashes 非空 | [`Action::Triage`] |
//! | 全部完成且报告未写 | [`Action::Report`] |
//! | 全部完成且报告已写 | [`Action::Done`] |

use faio_core::Stage;

/// 编排器下一步要执行的动作。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Action {
    /// 抽取入口信号。
    Recon,
    /// 生成 harness（首轮或按覆盖率缺口重造）。
    Harness,
    /// 编译 harness / fuzzer。
    Build,
    /// 运行 fuzzer。
    Fuzz,
    /// 分析覆盖率并计算缺口。
    Coverage,
    /// 归因 crash。
    Triage,
    /// 写报告。
    Report,
    /// 本轮结束。
    Done,
}

impl Action {
    /// 判定表可能产出的全部动作，顺序与优先级一致。
    pub const ALL: [Action; 8] = [
        Action::Recon,
        Action::Harness,
        Action::Build,
        Action::Fuzz,
        Action::Coverage,
        Action::Triage,
        Action::Report,
        Action::Done,
    ];

    /// 动作对应的阶段；`Done` 不落到任何阶段。
    pub fn stage(self) -> Option<Stage> {
        match self {
            Action::Recon => Some(Stage::Recon),
            Action::Harness => Some(Stage::Harness),
            Action::Build => Some(Stage::Build),
            Action::Fuzz => Some(Stage::Fuzz),
            Action::Coverage => Some(Stage::Coverage),
            Action::Triage => Some(Stage::Triage),
            Action::Report => Some(Stage::Report),
            Action::Done => None,
        }
    }

    /// 稳定的小写名字，供日志与报告使用。
    pub fn as_str(self) -> &'static str {
        match self {
            Action::Recon => "recon",
            Action::Harness => "harness",
            Action::Build => "build",
            Action::Fuzz => "fuzz",
            Action::Coverage => "coverage",
            Action::Triage => "triage",
            Action::Report => "report",
            Action::Done => "done",
        }
    }

    /// 是否为终止动作。
    pub fn is_terminal(self) -> bool {
        matches!(self, Action::Done)
    }
}

/// 当前 run 目录的状态快照。
///
/// 字段全部来自落盘事实（signals 目录、harnesses 目录、fuzzers 目录、coverage
/// 快照、crashes 目录、report.md），构造快照的过程不属于本模块。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WorkspaceState {
    /// `signals/` 下是否已有可用入口候选。
    pub has_signals: bool,
    /// `harnesses/` 下是否已有 harness 源码。
    pub has_harnesses: bool,
    /// 是否存在"已有 harness 但尚未成功编译"的情况。
    pub needs_build: bool,
    /// 是否需要在轮次边界重新生成 harness 变体（第 2 轮起的 Harness 触发条件）。
    ///
    /// 由 manager 在轮次推进时置 true，Harness 阶段消费后置 false。它与
    /// `needs_build` 的区别：后者表示"已有 harness 待编译"，本字段表示
    /// "本轮还没有 harness 计划"。判定表里 Build 先于它，保证新 target 先编译。
    pub pending_harness: bool,
    /// 已编译、但本轮尚未跑过的 fuzzer 数量。
    pub unrun_fuzzers: usize,
    /// 已有新覆盖率、但尚未分析的条目数。
    pub unanalyzed_coverage: usize,
    /// 覆盖率分析得到的待补缺口数。
    pub gaps: usize,
    /// 尚待归因的 crash 数。
    pub crashes: usize,
    /// `report.md` 是否已写入。
    pub report_written: bool,
}

impl WorkspaceState {
    /// 空目录：除 Recon 之外什么都没有。
    pub fn blank() -> Self {
        Self::default()
    }

    /// 是否已无任何待办（与 [`decide`] 返回 `Done` 等价）。
    pub fn is_complete(&self) -> bool {
        decide(self) == Action::Done
    }
}

/// 判定表本体。纯函数、确定性、按固定优先级返回第一个命中的动作。
pub fn decide(state: &WorkspaceState) -> Action {
    if !state.has_signals {
        return Action::Recon;
    }
    if !state.has_harnesses {
        return Action::Harness;
    }
    if state.needs_build {
        return Action::Build;
    }
    if state.pending_harness {
        return Action::Harness;
    }
    if state.unrun_fuzzers > 0 {
        return Action::Fuzz;
    }
    if state.unanalyzed_coverage > 0 {
        return Action::Coverage;
    }
    if state.gaps > 0 {
        return Action::Harness;
    }
    if state.crashes > 0 {
        return Action::Triage;
    }
    if !state.report_written {
        return Action::Report;
    }
    Action::Done
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 构造测试状态；参数顺序与判定表优先级一致。
    #[allow(clippy::too_many_arguments)]
    fn state(
        signals: bool,
        harnesses: bool,
        needs_build: bool,
        unrun_fuzzers: usize,
        unanalyzed_coverage: usize,
        gaps: usize,
        crashes: usize,
        report_written: bool,
    ) -> WorkspaceState {
        WorkspaceState {
            has_signals: signals,
            has_harnesses: harnesses,
            needs_build,
            pending_harness: false,
            unrun_fuzzers,
            unanalyzed_coverage,
            gaps,
            crashes,
            report_written,
        }
    }

    /// 标记"轮次边界需要重新生成 harness"。
    fn pending(mut state: WorkspaceState) -> WorkspaceState {
        state.pending_harness = true;
        state
    }

    /// 每条判定规则 + 关键优先级组合的显式真值表。
    #[test]
    fn truth_table_covers_every_rule() {
        let cases: &[(WorkspaceState, Action, &str)] = &[
            (state(false, false, false, 0, 0, 0, 0, false), Action::Recon, "signals 空"),
            (state(true, false, false, 0, 0, 0, 0, false), Action::Harness, "harnesses 空"),
            (state(true, true, true, 0, 0, 0, 0, false), Action::Build, "未编译"),
            (
                pending(state(true, true, false, 0, 0, 0, 0, false)),
                Action::Harness,
                "轮次边界待造 harness",
            ),
            (state(true, true, false, 2, 0, 0, 0, false), Action::Fuzz, "有未跑的 fuzzer"),
            (state(true, true, false, 0, 3, 0, 0, false), Action::Coverage, "有未分析的覆盖率"),
            (state(true, true, false, 0, 0, 4, 0, false), Action::Harness, "gap 驱动重造"),
            (state(true, true, false, 0, 0, 0, 1, false), Action::Triage, "有 crash"),
            (state(true, true, false, 0, 0, 0, 0, false), Action::Report, "收尾写报告"),
            (state(true, true, false, 0, 0, 0, 0, true), Action::Done, "全部完成"),
            // 优先级：前面的条件必须压过后面的条件。
            (state(false, true, true, 9, 9, 9, 9, false), Action::Recon, "Recon 最高"),
            (state(true, false, true, 9, 9, 9, 9, false), Action::Harness, "Harness 压过 Build"),
            (state(true, true, true, 9, 9, 9, 9, false), Action::Build, "Build 压过 Fuzz"),
            (
                pending(state(true, true, true, 9, 9, 9, 9, false)),
                Action::Build,
                "pending_build 压过 pending_harness",
            ),
            (
                pending(state(true, true, false, 9, 9, 9, 9, false)),
                Action::Harness,
                "pending_harness 压过 Fuzz",
            ),
            (state(true, true, false, 9, 9, 9, 9, false), Action::Fuzz, "Fuzz 压过 Coverage"),
            (state(true, true, false, 0, 9, 9, 9, false), Action::Coverage, "Coverage 压过 gaps"),
            (state(true, true, false, 0, 0, 9, 9, false), Action::Harness, "gaps 压过 crashes"),
            (state(true, true, false, 0, 0, 0, 9, false), Action::Triage, "Triage 压过 Report"),
        ];
        for (input, expected, why) in cases {
            assert_eq!(decide(input), *expected, "case: {why}, input={input:?}");
        }
    }

    /// 穷举全部布尔组合（512 种），用"规则列表取第一个命中"的独立实现交叉验证。
    #[test]
    fn exhaustive_boolean_table_matches_rule_list() {
        for bits in 0u32..(1 << 9) {
            let mut input = state(
                bits & 0b0000_0001 != 0,
                bits & 0b0000_0010 != 0,
                bits & 0b0000_0100 != 0,
                usize::from(bits & 0b0000_1000 != 0),
                usize::from(bits & 0b0001_0000 != 0),
                usize::from(bits & 0b0010_0000 != 0),
                usize::from(bits & 0b0100_0000 != 0),
                bits & 0b1000_0000 != 0,
            );
            input.pending_harness = bits & 0b1_0000_0000 != 0;
            let rules: [(bool, Action); 9] = [
                (!input.has_signals, Action::Recon),
                (!input.has_harnesses, Action::Harness),
                (input.needs_build, Action::Build),
                (input.pending_harness, Action::Harness),
                (input.unrun_fuzzers > 0, Action::Fuzz),
                (input.unanalyzed_coverage > 0, Action::Coverage),
                (input.gaps > 0, Action::Harness),
                (input.crashes > 0, Action::Triage),
                (!input.report_written, Action::Report),
            ];
            let expected = rules
                .iter()
                .find(|(hit, _)| *hit)
                .map(|(_, action)| *action)
                .unwrap_or(Action::Done);
            assert_eq!(decide(&input), expected, "bits={bits:09b}, input={input:?}");
        }
    }

    /// 轮次边界：即使有未跑的旧 fuzzer 也先造 Harness；有待编译 target 则先 Build。
    #[test]
    fn round_boundary_harness_does_not_starve_build() {
        let mut state = pending(state(true, true, false, 5, 0, 0, 0, false));
        assert_eq!(decide(&state), Action::Harness);
        state.needs_build = true;
        assert_eq!(decide(&state), Action::Build);
    }

    /// 数量字段的语义是"是否非零"，大于 1 的值不应改变判定。
    #[test]
    fn counters_only_matter_when_non_zero() {
        let base = state(true, true, false, 1, 0, 0, 0, false);
        assert_eq!(decide(&base), Action::Fuzz);
        let mut huge = base.clone();
        huge.unrun_fuzzers = usize::MAX;
        assert_eq!(decide(&huge), Action::Fuzz);
    }

    /// 动作与阶段的映射必须与 faio-core 的七阶段一致，且 Done 无阶段。
    #[test]
    fn action_stage_mapping_is_complete() {
        let mapped: Vec<Stage> = Action::ALL.iter().filter_map(|a| a.stage()).collect();
        assert_eq!(mapped, Stage::ALL.to_vec());
        assert_eq!(Action::Done.stage(), None);
        assert!(Action::Done.is_terminal());
        assert!(!Action::Report.is_terminal());
        assert_eq!(Action::Harness.as_str(), "harness");
    }
}
