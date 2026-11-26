//! 三段式重试的任务文本与账本记录（2026-11-26，用户拍板的流程）。
//!
//! 流程：Edit1 → Edit2 → Rewrite → EditAfterRewrite1 → EditAfterRewrite2 → 换方向；
//! 任何一步成功即进 campaign；5 步全失败才换方向。
//!
//! 本模块只负责**生成任务文本/账本行**（纯函数），便于单测与复用。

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
#[allow(clippy::too_many_arguments)]
pub fn build_revision_task(
    id: &str,
    step: Step,
    base_path: &str,
    direction_label: &str,
    elite_inherit: bool,
    evidence: &RejectEvidence,
    direction_line: &str,
    api_group: &str,
    total_submission: u32,
) -> String {
    let elite = if elite_inherit { "inherit" } else { "free" };
    let mut out = String::new();
    match step {
        Step::Edit1 | Step::Edit2 | Step::EditAfterRewrite1 | Step::EditAfterRewrite2 => {
            out.push_str(&format!(
                "[MODE:APPEND] [STAGE:REPAIR] [SUBMIT:{}/5 本方向] [TOTAL:{total_submission}] [DIR:{direction_label}] [ELITE:{elite}] [TARGET:{base_path}]\n\n",
                step.index()
            ));
            out.push_str(&format!(
                "## 这是本方向第 {n}/5 次提交（上一次被 gate 拒，未进入 campaign）\n\
                 起始文件 = `{base_path}`（`open` 它），只允许追加或局部替换；\n\
                 **禁止从零重写**——整份重写会再次触发 append-only。\n\
                 本方向要打到的 API 组：{api_group}；方向说明：{direction_line}\n\n",
                n = step.index()
            ));
            if elite_inherit {
                out.push_str("本路 `[ELITE:inherit]`：底座里的库调用一个都不许删/改名/换序。\n\n");
            } else {
                out.push_str("本路 `[ELITE:free]`：可以不保留底座调用，但 CONTRACT 与自检照旧。\n\n");
            }
            out.push_str(&evidence_block(evidence));
            out.push_str(
                "\n## 不许动\n\
                 - 精英已有的每个库调用：不删、不改名、不换顺序。\n\
                 - CONTRACT 块仍在文件第 1 个字符起；INIT 行号 = 本文件真实行号。\n\
                 - 不许手搓库对象：只允许 `struct X *` + 库 API 构造；`struct X v;` / `malloc(sizeof(struct X))` 一律不许。\n\
                 - 本轮没有“行数必须变小”的要求：该加就加，不要为行数删任何东西。\n\
                 - 产物只写到 `harnesses/harness_",
            );
            out.push_str(id);
            out.push_str(".c`；不要改 `harnesses/_base_");
            out.push_str(id);
            out.push_str(".c`（只读基线）。\n\n");
            out.push_str(&submit_checklist(id, base_path, elite_inherit));
        }
        Step::Rewrite => {
            out.push_str(&format!(
                "[MODE:REWRITE] [STAGE:REWRITE] [SUBMIT:{}/5 本方向] [TOTAL:{total_submission}] [DIR:{direction_label}] [ELITE:{elite}] [BASE-COPY:harnesses/_base_{id}.c]（只读，不许改）\n\n",
                step.index()
            ));
            out.push_str(
                "## 本方向已用满 2 次修改，仍未通过 → 现在允许整份重写，但只有一种写法：**底座 + 新逻辑**\n\
                 这必须是整份文件的**重新组织**（新输入切分 / 新函数布局 / 新 deepen 结构），\n\
                 不是第三次在上一版上补一行；底座调用必须存在且顺序不变。\n",
            );
            out.push_str(&format!(
                "1. 先打开只读基线 `harnesses/_base_{id}.c`，把 `harness()` 里那一串库调用**逐字**抄进新文件：\n\
                 ```c\n// ===== BASE (逐字保留，顺序不变) =====\n…\n// ===== /BASE =====\n```\n\
                 2. 新逻辑（deepen/新分段/新参数表）一律写在 `/BASE` 之后。\n\
                 3. 想删底座调用 → 不允许（`[ELITE:free]` 除外）；常量可以改。\n\
                 4. 产物写到 `harnesses/harness_{id}.c`（**不要**写回 `_base_{id}.c`）。\n\
                 本方向要打到的 API 组：{api_group}；方向说明：{direction_line}\n\n"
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
            out.push_str(&submit_checklist(id, base_path, elite_inherit));
        }
    }
    out
}

/// 换方向任务（前一个方向 5 次提交全失败）。
#[allow(clippy::too_many_arguments)]
pub fn build_switch_task(
    id: &str,
    new_direction_label: &str,
    new_direction_line: &str,
    api_group: &str,
    elite_inherit: bool,
    rejected_pattern: &str,
    total_submission: u32,
) -> String {
    let elite = if elite_inherit { "inherit" } else { "free" };
    let mut out = format!(
        "[MODE:REWRITE] [STAGE:SWITCH] [SUBMIT:1/5 本方向] [TOTAL:{total_submission}] [DIR:{new_direction_label}] [ELITE:{elite}] [BASE-COPY:harnesses/_base_{id}.c]（只读，不许改）\n\n\
         ## 本路换方向（前一个方向已用完 2 次修改 + 1 次重写 + 2 次修改）\n\
         新方向：{new_direction_line}\n目标 API 组：{api_group}\n\
         产物写到 `harnesses/harness_{id}.c`（不要写回 `_base_{id}.c`）。\n\n\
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
    out.push_str(
        "## 交接（exit 必须给）\n- 新方向入口族：…\n- 第一处喂字节之前的建状态链：…\n- 实测过的坑：…\n\n",
    );
    out.push_str(&submit_checklist(id, &format!("harnesses/_base_{id}.c"), elite_inherit));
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

/// 提交前自检；第 ④ 项与 gate 同源：
/// - append-only 用与 gate 同序的脚本（对只读基线）；
/// - 伪造 struct 的正则**不含** `*`（gate 放行指针）；
/// - 补 malloc/calloc 三种写法；
/// - 不再用 `cmp -s` 自比（Edit 阶段 BASE 就是当前文件，恒相同）。
fn submit_checklist(id: &str, base_path: &str, elite_inherit: bool) -> String {
    let append_check = if elite_inherit {
        format!(
            "\n   · append-only（与 gate 同序，必须 `APPEND-OK`）：\n\
             ```bash\n\
             python3 - {base_path} harnesses/harness_{id}.c <<'PY'\n\
             import re,sys\n\
             A=open(sys.argv[1]).read(); B=open(sys.argv[2]).read()\n\
             def seq(s):\n\
                 o=[]\n\
                 for m in re.finditer(r'([A-Za-z_]\\w*)\\s*\\(', s):\n\
                     n=m.group(1)\n\
                     if n in {{'if','for','while','switch','return','sizeof','assert','memcpy','memset','malloc','free','printf'}}: continue\n\
                     if not o or o[-1]!=n: o.append(n)\n\
                 return o\n\
             a,b=seq(A),seq(B); j=0; miss=None\n\
             for w in a:\n\
                 while j<len(b) and b[j]!=w: j+=1\n\
                 if j==len(b): miss=w; break\n\
                 j+=1\n\
             print('APPEND-OK' if miss is None else f'APPEND-BAD: 底座调用 {{miss}} 缺失或被重排')\n\
             PY\n\
             ```\n"
        )
    } else {
        String::new()
    };
    format!(
        "## 提交前必须贴的 GATE-SELFCHECK（四项缺一不算提交）\n\
         ① `compile_and_check_harness(\"{id}\")` → 成功\n\
         ② 空输入 / 全字节 / ≥128B 三条 bash 自检 exit=0，贴 `execs=` 行\n\
         ③ 契约自检末行 `CONTRACT-OK`\n\
         ④ 与 gate 同源的三项预检：\n\
         · 伪造 struct（**指针合法，不许误删**）：\n\
           `grep -nE 'struct [A-Za-z_][A-Za-z0-9_]*[ \\t]+[A-Za-z_][A-Za-z0-9_]*[ \\t]*[;=,\\[]' harnesses/harness_{id}.c` → 无输出\n\
         · 手工分配库对象：\n\
           `grep -nE '(malloc|calloc)\\([^)]*sizeof\\(struct ' harnesses/harness_{id}.c` → 无输出\n\
         · 至少新增一个调用（不是原样交回）：\n\
           `grep -c '(' harnesses/harness_{id}.c` 必须大于基线{append_check}"
    )
}

/// 一次提交的账本行（写 `state/slot_attempts.jsonl`）。
#[allow(clippy::too_many_arguments)]
pub fn attempt_record(
    round: u32,
    slot: u32,
    id: &str,
    direction_label: &str,
    fingerprint: &str,
    step: Step,
    total_submission: u32,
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
        "total_submission": total_submission,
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
            2,
        );
        assert!(t.contains("[STAGE:REPAIR]") && t.contains("[SUBMIT:2/5"), "{t}");
        assert!(t.contains("[TARGET:harnesses/harness_0001.c]"), "{t}");
        assert!(t.contains("API 组：xdl_*") && t.contains("打 xdiff 的边界"), "{t}");
        assert!(t.contains("禁止从零重写"), "{t}");
        assert!(t.contains("op_dropped") && t.contains("foo_new"), "{t}");
        assert!(t.contains("APPEND-OK"), "inherit 必须给可执行自检: {t}");
        assert!(t.contains("不许手搓库对象"), "Edit 也必须禁止伪造 struct: {t}");
        assert!(!t.contains("cmp -s"), "不许再自比: {t}");
        // 指针合法的正则不能带 `*`
        assert!(!t.contains("[ *]+"), "struct 正则不能把指针算进去: {t}");
        assert!(t.contains("malloc|calloc"), "必须抓手工分配: {t}");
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
            3,
        );
        assert!(t.contains("[STAGE:REWRITE]") && t.contains("[SUBMIT:3/5"), "{t}");
        assert!(t.contains("BASE-COPY:harnesses/_base_0002.c"), "{t}");
        assert!(t.contains("重新组织"), "重写必须是整份重新组织，不是第三次 edit: {t}");
        assert!(t.contains("逐字"), "{t}");
        assert!(t.contains("不要**写回 `_base_0002.c`") || t.contains("不要写回 `_base_0002.c`"), "{t}");
        assert!(t.contains("[ELITE:inherit]"), "{t}");
        assert!(!t.contains("本路是 `[ELITE:free]`"), "{t}");
    }

    #[test]
    fn switch_task_marks_elite_constraint() {
        let t = build_switch_task(
            "0003",
            "dir-c",
            "换到 xdiff 的另一个入口",
            "xdl_*",
            true,
            "op_dropped",
            6,
        );
        assert!(t.contains("[STAGE:SWITCH]"), "{t}");
        assert!(t.contains("[TOTAL:6]"), "{t}");
        assert!(t.contains("SWITCH-BLOCKED"), "{t}");
        assert!(t.contains("保留"), "{t}");
    }

    #[test]
    fn free_elite_switch_allows_rewrite() {
        let t = build_switch_task("0004", "dir-d", "line", "api", false, "x", 1);
        assert!(t.contains("[ELITE:free]"), "{t}");
        assert!(!t.contains("SWITCH-BLOCKED"), "{t}");
        assert!(!t.contains("APPEND-OK"), "free 路不该要求 append-only: {t}");
    }

    #[test]
    fn attempt_record_has_required_fields() {
        let v = attempt_record(
            3,
            0,
            "0001",
            "dir-a",
            "fp",
            Step::Edit1,
            1,
            "gate:op_dropped",
            "missing foo_new",
            1234,
            5678,
            "abc",
        );
        for k in [
            "round",
            "slot",
            "id",
            "direction",
            "fingerprint",
            "step",
            "submission",
            "total_submission",
            "verdict",
            "detail",
            "tokens",
            "elapsed_ms",
            "file_sha256",
        ] {
            assert!(v.get(k).is_some(), "缺字段 {k}: {v}");
        }
        assert_eq!(v["step"], "edit1");
        assert_eq!(v["submission"], 1);
        assert_eq!(v["total_submission"], 1);
    }
}
