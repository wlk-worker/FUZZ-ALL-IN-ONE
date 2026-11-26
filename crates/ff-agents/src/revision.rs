//! 三段式重试的任务文本与账本记录（2026-11-26，用户拍板的流程）。
//!
//! 流程：Edit1 → Edit2 → Rewrite → EditAfterRewrite1 → EditAfterRewrite2 → 换方向；
//! 任何一步成功即进 campaign；5 步全失败才换方向。
//!
//! 本模块只负责**生成任务文本/账本行**（纯函数），便于单测与复用；
//! 调度（spawn、gate、换方向）在 orchestrator 里接线。

use crate::direction_state::Step;

/// 一次提交被拒的机械证据（不许写空话）。
#[derive(Debug, Clone, Default)]
pub struct RejectEvidence {
    /// 判据名：`op_dropped` / `fabricated_struct` / `contract_*` / `compile` / `smoke`。
    pub judge: String,
    /// 具体事实：缺了哪个调用（带行号）/ 伪造了哪个类型 / 契约哪一行错。
    pub detail: String,
    /// 唯一改法（一行）。
    pub one_line_fix: String,
}

/// 构建一次重试任务（三阶段之一）。
///
/// 不重发完整原任务：重试要修的是局部属性，长正文会挤掉读文件与编译的预算。
pub fn build_revision_task(
    id: &str,
    step: Step,
    base_path: &str,
    direction_label: &str,
    elite_inherit: bool,
    evidence: &RejectEvidence,
    direction_line: &str,
    api_group: &str,
) -> String {
    let elite = if elite_inherit { "inherit" } else { "free" };
    let mut out = String::new();
    match step {
        Step::Edit1 | Step::Edit2 | Step::EditAfterRewrite1 | Step::EditAfterRewrite2 => {
            let attempt = if matches!(step, Step::EditAfterRewrite1 | Step::EditAfterRewrite2) {
                "本阶段是重写后的修改"
            } else {
                "本阶段是修改"
            };
            out.push_str(&format!(
                "[MODE:APPEND] [STAGE:REPAIR] [SUBMIT:{}/5] [DIR:{direction_label}] [ELITE:{elite}] [BASE:{base_path}]\n\n",
                step.index()
            ));
            out.push_str(&format!(
                "## 这是第 {n}/5 次提交（上一次被 gate 拒，未进入 campaign）\n\
                 {attempt}：起始文件 = `{base_path}`（`open` 它），只允许追加或局部替换；\n\
                 **禁止从零重写**——整份重写会再次触发 append-only。\n\n",
                n = step.index()
            ));
            out.push_str(&evidence_block(evidence));
            out.push_str(
                "\n## 不许动\n\
                 - 精英已有的每个库调用：不删、不改名、不换顺序（注释里的 `name(` 也不再计入，见 call_seq 修复）。\n\
                 - CONTRACT 块仍在文件第 1 个字符起；INIT 行号 = 本文件真实行号。\n\
                 - 本轮没有“行数必须变小”的要求：该加就加，不要为行数删任何东西。\n\n",
            );
            out.push_str(&submit_checklist(id));
        }
        Step::Rewrite => {
            out.push_str(&format!(
                "[MODE:REWRITE] [STAGE:REWRITE] [SUBMIT:{}/5] [DIR:{direction_label}] [ELITE:{elite}] [BASE:{base_path}]\n\n",
                step.index()
            ));
            out.push_str(
                "## 本方向已用满 2 次修改，仍未通过 → 现在允许整份重写，但只有一种写法：**底座 + 新逻辑**\n",
            );
            out.push_str(&format!(
                "1. 先打开 `{base_path}`，把 `harness()` 里那一串库调用**逐字**抄进新文件：\n\
                 ```c\n// ===== BASE (逐字保留，顺序不变) =====\n…\n// ===== /BASE =====\n```\n\
                 2. 新逻辑（deepen/新分段/新参数表）一律写在 `/BASE` 之后。\n\
                 3. 想删底座调用 → 不允许（`[ELITE:free]` 除外）；常量可以改。\n\n"
            ));
            if !elite_inherit {
                out.push_str("本路是 `[ELITE:free]`：可以不抄底座，但 CONTRACT 块与自检照旧。\n\n");
            }
            out.push_str(&evidence_block(evidence));
            out.push_str(
                "\n## 仍然必须满足\n\
                 - CONTRACT 块从第 1 个字符起；`INIT` 行号递增；`DRIVE` = 第一处喂 `data/size` 的调用。\n\
                 - 不许手搓库对象：只允许 `struct X *` + 库 API 构造。\n\n",
            );
            out.push_str(&submit_checklist(id));
        }
    }
    out
}

/// 换方向任务（前一个方向 5 次提交全失败）。
pub fn build_switch_task(
    id: &str,
    base_path: &str,
    new_direction_label: &str,
    new_direction_line: &str,
    api_group: &str,
    elite_inherit: bool,
    rejected_pattern: &str,
) -> String {
    let elite = if elite_inherit { "inherit" } else { "free" };
    let mut out = format!(
        "[MODE:REWRITE] [STAGE:SWITCH] [SUBMIT:1/5] [DIR:{new_direction_label}] [ELITE:{elite}] [BASE:{base_path}]\n\n\
         ## 本路换方向（前一个方向已用完 2 次修改 + 1 次重写 + 2 次修改）\n\
         新方向：{new_direction_line}\n目标 API 组：{api_group}\n\n\
         ## 跨方向保留（与方向无关，别再重新试错）\n\
         - 输入形状约定：沿用上一版 harness 的输入切分（保持不变）\n\
         - 已验证可链接的 API：{api_group}\n\
         - CONTRACT 骨架 + 三条自检 + 契约自检脚本（原样复用）\n\n\
         ## 明确放弃\n\
         - 上一个方向的 deepen/变体函数、参数表与常量表。\n\
         - 上一个方向被拒的写法：{rejected_pattern}\n\n"
    );
    if elite_inherit {
        out.push_str(
            "## 精英路（[ELITE:inherit]）换方向的唯一合法形态\n\
             不许删底座。二选一：\n\
             (a) 底座不动 + 追加新族（新入口调用全部加在底座之后）；\n\
             (b) 新方向与底座不相容时，不要自己删，`exit` 里写：\n\
                 `SWITCH-BLOCKED: 新方向需要删掉 <调用…>，与精英底座不相容`\n\
             \n",
        );
    } else {
        out.push_str("本路是 `[ELITE:free]`：可以不抄底座，按新方向从零写。\n\n");
    }
    out.push_str(&format!(
        "## 交接（exit 必须给）\n- 新方向入口族：…\n- 第一处喂字节之前的建状态链：…\n- 实测过的坑：…\n\n"
    ));
    out.push_str(&submit_checklist(id));
    out
}

fn evidence_block(e: &RejectEvidence) -> String {
    if e.judge.is_empty() {
        return String::new();
    }
    format!(
        "\n## 上一次提交被 gate 拒的证据（机器判据，不是猜测）\n\
         - 判据：`{}`\n- 具体：{}\n- 唯一改法：{}\n\n",
        e.judge, e.detail, e.one_line_fix
    )
}

fn submit_checklist(id: &str) -> String {
    format!(
        "## 提交前必须贴的 GATE-SELFCHECK（四项缺一不算提交）\n\
         ① `compile_and_check_harness(\"{id}\")` → 成功\n\
         ② 空输入 / 全字节 / ≥128B 三条 bash 自检 exit=0，贴 `execs=` 行\n\
         ③ 契约自检末行 `CONTRACT-OK`\n\
         ④ 与底座比对：底座调用一个不缺、顺序没变；`grep -nE 'struct [A-Za-z_]+[ *]+[A-Za-z_]+[;=,\\[]' harnesses/harness_{id}.c` 无输出；`cmp -s` 不能完全相同\n"
    )
}

/// 一次提交的账本行（写 `state/slot_attempts.jsonl`）。
pub fn attempt_record(
    round: u32,
    slot: u32,
    id: &str,
    direction_label: &str,
    fingerprint: &str,
    step: Step,
    verdict: &str,
    detail: &str,
    tokens: u64,
    elapsed_ms: u64,
    file_sha256: &str,
) -> serde_json::Value {
    serde_json::json!({
        "schema": "slot_attempt_v1",
        "round": round,
        "slot": slot,
        "id": id,
        "direction": direction_label,
        "fingerprint": fingerprint,
        "step": step.label(),
        "submission": step.index(),
        "verdict": verdict,
        "detail": detail,
        "tokens": tokens,
        "elapsed_ms": elapsed_ms,
        "file_sha256": file_sha256,
        "unix": std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ev() -> RejectEvidence {
        RejectEvidence {
            judge: "op_dropped".to_string(),
            detail: "精英调用 foo_new（第 41 行）缺失".to_string(),
            one_line_fix: "把 foo_new 按原顺序加回".to_string(),
        }
    }

    #[test]
    fn edit_task_is_append_only_and_cites_base() {
        let t = build_revision_task(
            "0001",
            Step::Edit2,
            "harnesses/harness_0001.c",
            "dir-a",
            true,
            &ev(),
            "打 xdiff 的边界",
            "xdl_*",
        );
        assert!(t.contains("[STAGE:REPAIR]") && t.contains("[SUBMIT:2/5]"), "{t}");
        assert!(t.contains("harnesses/harness_0001.c"), "{t}");
        assert!(t.contains("禁止从零重写"), "{t}");
        assert!(t.contains("op_dropped") && t.contains("foo_new"), "{t}");
        assert!(t.contains("GATE-SELFCHECK"), "{t}");
    }

    #[test]
    fn rewrite_task_requires_base_copy() {
        let t = build_revision_task(
            "0002",
            Step::Rewrite,
            "harnesses/harness_0002.c",
            "dir-b",
            true,
            &ev(),
            "d",
            "a",
        );
        assert!(t.contains("[STAGE:REWRITE]") && t.contains("[SUBMIT:3/5]"), "{t}");
        assert!(t.contains("BASE") && t.contains("逐字"), "{t}");
        assert!(t.contains("[ELITE:inherit]"), "{t}");
        assert!(!t.contains("本路是 `[ELITE:free]`"), "{t}");
    }

    #[test]
    fn switch_task_marks_elite_constraint() {
        let t = build_switch_task(
            "0003",
            "harnesses/harness_0003.c",
            "dir-c",
            "换到 xdiff 的另一个入口",
            "xdl_*",
            true,
            "op_dropped",
        );
        assert!(t.contains("[STAGE:SWITCH]"), "{t}");
        assert!(t.contains("SWITCH-BLOCKED"), "{t}");
        assert!(t.contains("保留"), "{t}");
    }

    #[test]
    fn free_elite_switch_allows_rewrite() {
        let t = build_switch_task("0004", "h.c", "dir-d", "line", "api", false, "x");
        assert!(t.contains("[ELITE:free]"), "{t}");
        assert!(!t.contains("SWITCH-BLOCKED"), "{t}");
    }

    #[test]
    fn attempt_record_has_required_fields() {
        let v = attempt_record(
            3, 0, "0001", "dir-a", "fp", Step::Edit1, "gate:op_dropped",
            "missing foo_new", 1234, 5678, "abc",
        );
        for k in [
            "round", "slot", "id", "direction", "fingerprint", "step", "submission",
            "verdict", "detail", "tokens", "elapsed_ms", "file_sha256",
        ] {
            assert!(v.get(k).is_some(), "缺字段 {k}: {v}");
        }
        assert_eq!(v["step"], "edit1");
        assert_eq!(v["submission"], 1);
    }
}
