//! 轮级不变量（M2）：把"这一轮的账本自洽吗"变成每轮免费产出的布尔断言。
//!
//! 背景（2026-11-30 评审）：管线此前**没有任何轮级自检层**，所以 R2–R5 连烧 4 轮
//! 才被人发现。这里的每条不变量都只依赖**已经落盘的文件**，不引入独立测试阶段。
//!
//! 设计同 `elite_elect` / `vuln_account`：**策略在 core（纯函数）、I/O 在调用方**。

/// 一轮的可核对事实（由调用方从 `state/*.json` 投影而来）。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RoundFacts {
    pub round: u32,
    /// 上一轮目录是否存在（`r1` 为 false）。
    pub prev_round_present: bool,
    pub dir_plan_entries: usize,
    /// `dir_plan.entries[]` **没有真实靶点**的条数。
    ///
    /// 注意：fallback 方向不是空串，而是字面量 `(无 targets：fallback-N)`，
    /// 所以判据必须是"以 `(无 targets` 开头 或 label 以 `fallback-` 开头"，
    /// 只判空串会漏掉全部 fallback（2026-11-30 离线回放实测）。
    pub dir_plan_no_targets: usize,
    pub measured_variants: u32,
    /// 若为 `None`，表示"本轮没有任何被解释的收尾原因"。
    pub stop_reason: Option<String>,
    pub lane_samples: usize,
    pub denominator_sha: Option<String>,
    pub prev_denominator_sha: Option<String>,
    /// 单 lane 验收提交数的最大值（`state/slot_attempts.jsonl` 的 `submission`）。
    pub max_gate_submissions: u32,
    /// finding 缺 `repro_command` 的条数。
    pub findings_missing_repro: usize,
    /// `state/artifact_conservation_*.json` 的条数（fork 父进程报崩溃但磁盘没有样本）。
    pub artifact_conservation: usize,
    /// `state/depth_missing_*.json` 的条数（有深度探针的语言台账缺失）。
    pub depth_missing: usize,
    /// `state/depth_unverified_*.json` 的条数（该语言没有深度探针；信息性，不算违规）。
    pub depth_unverified: usize,
    /// `state/depth_probe_failed_*.json` 的条数（探针跑了但不可用；信息性，不算违规）。
    ///
    /// 这是第四态：`probe_failed` 会让 gate 降证据资格，但如果不进轮账本，
    /// "Rust 出不了 confirmed"就会被误读成"目标干净"（2026-11-30 评审 R1）。
    pub depth_probe_failed: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Violation {
    pub code: &'static str,
    pub detail: String,
    /// `true` = 这是**管线缺陷**（不是"目标没洞"）；必须与 degraded 分开记账。
    pub pipeline_defect: bool,
}

const EXPLAINED_ZERO_MEASUREMENT: [&str; 4] = [
    "all_shallow_probe",
    "all_denied",
    "all_infra_fail",
    "bootstrap",
];

/// 逐条检查，返回全部违反项（空 = 全部通过）。
pub fn check(f: &RoundFacts) -> Vec<Violation> {
    let mut out = Vec::new();

    // I7（最关键）：方向必须有靶点。正是这条 bug 杀掉了 R2–R5 四轮。
    // `r1`（bootstrap）没有上一轮覆盖，fallback 是预期行为 → 豁免。
    if f.prev_round_present && f.dir_plan_entries > 0 && f.dir_plan_no_targets > 0 {
        out.push(Violation {
            code: "I7",
            detail: format!(
                "{} / {} 条方向没有真实靶点（fallback / 空 api_group）",
                f.dir_plan_no_targets, f.dir_plan_entries
            ),
            pipeline_defect: true,
        });
    }

    // I5：零测量且没有可解释的收尾原因 = 管线缺陷（不是"目标没洞"）。
    if f.round > 1 && f.measured_variants == 0 {
        let explained = f
            .stop_reason
            .as_deref()
            .map(|s| EXPLAINED_ZERO_MEASUREMENT.contains(&s))
            .unwrap_or(false);
        if !explained {
            out.push(Violation {
                code: "I5",
                detail: format!(
                    "measured_variants=0 且 stop_reason 未解释（{:?}）",
                    f.stop_reason
                ),
                pipeline_defect: true,
            });
        }
    }

    // I2：轮跑完了却一条片样本都没有。
    if f.round > 1 && f.lane_samples == 0 {
        out.push(Violation {
            code: "I2",
            detail: "lane_samples 为空（本轮没有可核对的片样本）".to_string(),
            pipeline_defect: true,
        });
    }

    // I6：覆盖分母跨轮漂移 → 跨轮不可比。
    if let (Some(cur), Some(prev)) = (&f.denominator_sha, &f.prev_denominator_sha) {
        if !cur.is_empty() && !prev.is_empty() && cur != prev {
            out.push(Violation {
                code: "I6",
                detail: format!("分母 sha 漂移：{prev} -> {cur}"),
                pipeline_defect: true,
            });
        }
    }

    // I9：验收重派死循环（历史 canary 就死在这里：单 lane 被拒 50 次、0 产出）。
    // 阈值 5：正常状态机每个方向最多 5 次提交，第 6 次就说明在空转（2026-11-30 评审）。
    if f.max_gate_submissions > 5 {
        out.push(Violation {
            code: "I9",
            detail: format!(
                "单 lane 验收提交次数 {} > 5（重派死循环）",
                f.max_gate_submissions
            ),
            pipeline_defect: true,
        });
    }

    // I11：fork 父进程报告了崩溃，磁盘上却没有样本 —— 证据在丢（2026-11-30 实测）。
    if f.artifact_conservation > 0 {
        out.push(Violation {
            code: "I11",
            detail: format!(
                "{} 条 artifact 守恒违反（父进程报崩溃、磁盘无 crash-*）",
                f.artifact_conservation
            ),
            pipeline_defect: true,
        });
    }

    // I12：有深度探针的语言，台账却缺失 —— 深度门这一轮等于不存在。
    if f.depth_missing > 0 {
        out.push(Violation {
            code: "I12",
            detail: format!("{} 条深度台账缺失（depth_missing）", f.depth_missing),
            pipeline_defect: true,
        });
    }

    // I4：证据链不完整（finding 缺复现命令）。
    if f.findings_missing_repro > 0 {
        out.push(Violation {
            code: "I4",
            detail: format!("{} 条 finding 缺 repro_command", f.findings_missing_repro),
            pipeline_defect: false,
        });
    }

    out
}

/// 是否存在管线缺陷（决定 `pipeline_defect` 字段）。
pub fn has_pipeline_defect(vs: &[Violation]) -> bool {
    vs.iter().any(|v| v.pipeline_defect)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ok() -> RoundFacts {
        RoundFacts {
            round: 3,
            prev_round_present: true,
            dir_plan_entries: 4,
            dir_plan_no_targets: 0,
            measured_variants: 2,
            stop_reason: Some("max_slices".into()),
            lane_samples: 4,
            denominator_sha: Some("a".into()),
            prev_denominator_sha: Some("a".into()),
            max_gate_submissions: 2,
            findings_missing_repro: 0,
            artifact_conservation: 0,
            depth_missing: 0,
            depth_unverified: 0,
            depth_probe_failed: 0,
        }
    }

    #[test]
    fn healthy_round_has_no_violation() {
        assert!(check(&ok()).is_empty());
    }

    #[test]
    fn empty_api_group_is_pipeline_defect() {
        let mut f = ok();
        f.dir_plan_no_targets = 3;
        let v = check(&f);
        assert!(v.iter().any(|x| x.code == "I7"), "{v:?}");
        assert!(has_pipeline_defect(&v));
    }

    #[test]
    fn zero_measurement_needs_an_explained_reason() {
        let mut f = ok();
        f.measured_variants = 0;
        f.stop_reason = None;
        assert!(has_pipeline_defect(&check(&f)));
        f.stop_reason = Some("all_shallow_probe".into());
        assert!(!has_pipeline_defect(&check(&f)));
    }

    #[test]
    fn conservation_violation_and_missing_ledger_are_defects() {
        let mut f = ok();
        f.artifact_conservation = 1;
        let v = check(&f);
        assert!(v.iter().any(|x| x.code == "I11"), "{v:?}");
        assert!(has_pipeline_defect(&v));

        let mut g = ok();
        g.depth_missing = 2;
        let v = check(&g);
        assert!(v.iter().any(|x| x.code == "I12"), "{v:?}");
        assert!(has_pipeline_defect(&v));
    }

    #[test]
    fn gate_submission_threshold_is_exactly_five() {
        let mut f = ok();
        f.max_gate_submissions = 5;
        assert!(!check(&f).iter().any(|x| x.code == "I9"), "第 5 次仍属正常状态机");
        f.max_gate_submissions = 6;
        assert!(check(&f).iter().any(|x| x.code == "I9"), "第 6 次必须报重派死循环");
    }

    #[test]
    fn gate_retry_storm_is_a_defect() {
        let mut f = ok();
        f.max_gate_submissions = 50;
        let v = check(&f);
        assert!(v.iter().any(|x| x.code == "I9"), "{v:?}");
    }

    #[test]
    fn denominator_drift_is_a_defect() {
        let mut f = ok();
        f.prev_denominator_sha = Some("b".into());
        let v = check(&f);
        assert!(v.iter().any(|x| x.code == "I6"), "{v:?}");
    }

    #[test]
    fn missing_repro_is_not_a_pipeline_defect() {
        let mut f = ok();
        f.findings_missing_repro = 2;
        let v = check(&f);
        assert!(v.iter().any(|x| x.code == "I4"));
        assert!(!has_pipeline_defect(&v));
    }

    #[test]
    fn fallback_directions_are_not_targets() {
        // fallback 的 api_group 是字面量 `(无 targets：fallback-N)`，不是空串。
        let mut f = ok();
        f.dir_plan_no_targets = 3;
        assert!(has_pipeline_defect(&check(&f)));
        // r1 无上一轮覆盖，fallback 是预期行为 → 豁免。
        f.prev_round_present = false;
        assert!(!has_pipeline_defect(&check(&f)));
    }

    #[test]
    fn bootstrap_round_is_exempt_from_i5_and_i2() {
        let mut f = ok();
        f.round = 1;
        f.measured_variants = 0;
        f.lane_samples = 0;
        assert!(check(&f).is_empty());
    }
}
