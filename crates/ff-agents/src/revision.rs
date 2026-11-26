//! 三段式重试的任务文本与账本记录（2026-11-26，用户拍板的流程）。
//!
//! 流程：Edit1 → Edit2 → Rewrite → EditAfterRewrite1 → EditAfterRewrite2 → 换方向；
//! 任何一步成功即进 campaign；5 步全失败才换方向；换方向后重复同样 5 步。
//!
//! 本模块只负责**生成任务文本/账本读写**（纯函数 + 纯状态），
//! 不碰 fanout / LLM：便于单测，也便于集成时保持流程原样。

use crate::direction_state::Step;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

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

impl RejectEvidence {
    /// 该拒因能不能靠"改这个文件"治好。
    ///
    /// 结构性重复（槽间复制 / 同质 / 探索槽没打到目标 / 剪枝不合法）不是内容错：
    /// 再改只会更重复，属于"这个槽该让位"，不纳入重试。
    /// 其余（编译 / smoke / 契约 / op_dropped / elite_lines / fabricated）都是
    /// 机械可修的，按用户流程重试。
    pub fn retryable(&self) -> bool {
        !(self.judge.starts_with("duplicate_slot")
            || self.judge.starts_with("homogeneous")
            || self.judge.starts_with("explore_miss")
            || self.judge.starts_with("prune_"))
    }
}

/// 构建一次重试任务（三阶段之一）。
///
/// `ext` 是源码扩展名（`c` / `cc` / `cpp`）：模板里的路径必须跟目标语言一致，
/// 否则 C++ 目标会去打开 `harness_0001.c`（不存在）。
/// `baseline_path` 是**只读基线**（gate 判 append-only 时用的那一份，见调用方），
/// 自检脚本必须对基线跑，不能拿目标文件跟自己比。
#[allow(clippy::too_many_arguments)]
pub fn build_revision_task(
    id: &str,
    ext: &str,
    step: Step,
    target_path: &str,
    baseline_path: &str,
    direction_label: &str,
    elite_inherit: bool,
    evidence: &RejectEvidence,
    direction_line: &str,
    api_group: &str,
    total_submission: u32,
) -> String {
    let elite = if elite_inherit { "inherit" } else { "free" };
    let harness = format!("harnesses/harness_{id}.{ext}");
    let base_copy = format!("harnesses/_base_{id}.{ext}");
    let mut out = String::new();
    match step {
        Step::Edit1 | Step::Edit2 | Step::EditAfterRewrite1 | Step::EditAfterRewrite2 => {
            out.push_str(&format!(
                "[MODE:APPEND] [STAGE:REPAIR] [SUBMIT:{}/5 本方向] [TOTAL:{total_submission}] [DIR:{direction_label}] [ELITE:{elite}] [TARGET:{target_path}]\n\n",
                step.index()
            ));
            out.push_str(&format!(
                "## 这是本方向第 {n}/5 次提交（上一次被 gate 拒，未进入 campaign）\n\
                 起始文件 = `{target_path}`（`open` 它），只允许追加或局部替换；\n\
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
                 - 本轮没有“行数必须变小”的要求：该加就加，不要为行数删任何东西。\n",
            );
            out.push_str(&format!(
                "- 产物只写到 `{harness}`；不要改 `{base_copy}`（只读基线）。\n\n"
            ));
            out.push_str(&submit_checklist(id, ext, target_path, baseline_path, elite_inherit));
        }
        Step::Rewrite => {
            out.push_str(&format!(
                "[MODE:REWRITE] [STAGE:REWRITE] [SUBMIT:{}/5 本方向] [TOTAL:{total_submission}] [DIR:{direction_label}] [ELITE:{elite}] [BASE-COPY:{base_copy}]（只读，不许改）\n\n",
                step.index()
            ));
            out.push_str(
                "## 本方向已用满 2 次修改，仍未通过 → 现在允许整份重写，但只有一种写法：**底座 + 新逻辑**\n\
                 这必须是整份文件的**重新组织**（新输入切分 / 新函数布局 / 新 deepen 结构），\n\
                 不是第三次在上一版上补一行；底座调用必须存在且顺序不变。\n",
            );
            out.push_str(&format!(
                "1. 先打开只读基线 `{base_copy}`，把 `harness()` 里那一串库调用**逐字**抄进新文件：\n\
                 ```c\n// ===== BASE (逐字保留，顺序不变) =====\n…\n// ===== /BASE =====\n```\n\
                 2. 新逻辑（deepen/新分段/新参数表）一律写在 `/BASE` 之后。\n\
                 3. 想删底座调用 → 不允许（`[ELITE:free]` 除外）；常量可以改。\n\
                 4. 产物写到 `{harness}`（**不要**写回 `_base_{id}.{ext}`）。\n\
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
            out.push_str(&submit_checklist(id, ext, target_path, baseline_path, elite_inherit));
        }
    }
    out
}

/// 换方向任务（前一个方向 5 次提交全失败）。
#[allow(clippy::too_many_arguments)]
pub fn build_switch_task(
    id: &str,
    ext: &str,
    new_direction_label: &str,
    new_direction_line: &str,
    api_group: &str,
    elite_inherit: bool,
    rejected_pattern: &str,
    baseline_path: &str,
    total_submission: u32,
) -> String {
    let elite = if elite_inherit { "inherit" } else { "free" };
    let harness = format!("harnesses/harness_{id}.{ext}");
    let base_copy = format!("harnesses/_base_{id}.{ext}");
    let mut out = format!(
        "[MODE:REWRITE] [STAGE:SWITCH] [SUBMIT:1/5 本方向] [TOTAL:{total_submission}] [DIR:{new_direction_label}] [ELITE:{elite}] [BASE-COPY:{base_copy}]（只读，不许改）\n\n\
         ## 本路换方向（前一个方向已用完 2 次修改 + 1 次重写 + 2 次修改）\n\
         新方向：{new_direction_line}\n目标 API 组：{api_group}\n\
         产物写到 `{harness}`（不要写回 `_base_{id}.{ext}`）。\n\n\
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
    out.push_str(&submit_checklist(id, ext, &harness, baseline_path, elite_inherit));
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
/// - append-only 对**只读基线**跑（不是拿目标文件自比）；
/// - 伪造 struct 的正则**不含** `*`（gate 放行指针）；
/// - 补 malloc/calloc 三种写法；
/// - 不再用 `cmp -s`。
fn submit_checklist(
    id: &str,
    ext: &str,
    target_path: &str,
    baseline_path: &str,
    elite_inherit: bool,
) -> String {
    let harness = format!("harnesses/harness_{id}.{ext}");
    let append_check = if elite_inherit {
        format!(
            "\n   · append-only（对只读基线 `{baseline_path}`，与 gate 同序，必须 `APPEND-OK`）：\n\
             ```bash\n\
             python3 - {baseline_path} {target_path} <<'PY'\n\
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
           `grep -nE 'struct [A-Za-z_][A-Za-z0-9_]*[ \\t]+[A-Za-z_][A-Za-z0-9_]*[ \\t]*[;=,\\[]' {harness}` → 无输出\n\
         · 手工分配库对象：\n\
           `grep -nE '(malloc|calloc)\\([^)]*sizeof\\(struct ' {harness}` → 无输出\n\
         · 至少新增一个调用（不是原样交回）：\n\
           `grep -c '(' {harness}` 必须大于基线{append_check}"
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

/// 一个槽位的重试状态（`state/retry_state.json` 的一行）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SlotRetry {
    /// **下一次**要提交的步骤（`advance` 之后指向下一步）。
    pub step: Step,
    pub direction: String,
    pub fingerprint: String,
    /// 累计提交次数（跨方向，含被拒的）。
    pub total: u32,
    /// 已经停手（5 步用尽且方向池里没有新方向）：不再重派。
    pub stopped: bool,
    /// 最近一次被拒的判据（重试任务里要写清"为什么"）。
    pub last_judge: String,
    /// 上一波会话的 token / 墙钟：写进"被拒的那一次提交"的账本行。
    pub last_tokens: u64,
    pub last_elapsed_ms: u64,
}

impl Default for SlotRetry {
    fn default() -> Self {
        Self::first("", "")
    }
}

impl SlotRetry {
    pub fn first(direction: &str, fingerprint: &str) -> Self {
        Self {
            step: Step::first(),
            direction: direction.to_string(),
            fingerprint: fingerprint.to_string(),
            total: 0,
            stopped: false,
            last_judge: String::new(),
            last_tokens: 0,
            last_elapsed_ms: 0,
        }
    }
}

/// 一次被拒之后该做什么。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NextAction {
    /// 本方向还有步数：按这个步骤再交一次。
    Retry(Step),
    /// 本方向 5 步用尽：换方向（调用方负责从方向池取新方向）。
    Switch,
}

/// 重试账本（`state/retry_state.json`）。
#[derive(Debug, Default)]
pub struct RetryBook {
    pub path: PathBuf,
    pub slots: BTreeMap<String, SlotRetry>,
}

impl RetryBook {
    pub fn path(round_root: &Path) -> PathBuf {
        round_root.join("state/retry_state.json")
    }

    pub fn load(round_root: &Path) -> Self {
        let path = Self::path(round_root);
        let slots = std::fs::read_to_string(&path)
            .ok()
            .and_then(|t| serde_json::from_str::<serde_json::Value>(&t).ok())
            .and_then(|v| v.get("slots").cloned())
            .and_then(|s| s.as_object().cloned())
            .map(|m| {
                m.into_iter()
                    .map(|(id, v)| {
                        let step = v
                            .get("step")
                            .and_then(|x| x.as_str())
                            .and_then(parse_step)
                            .unwrap_or(Step::Edit1);
                        (
                            id,
                            SlotRetry {
                                step,
                                direction: v
                                    .get("direction")
                                    .and_then(|x| x.as_str())
                                    .unwrap_or("")
                                    .to_string(),
                                fingerprint: v
                                    .get("fingerprint")
                                    .and_then(|x| x.as_str())
                                    .unwrap_or("")
                                    .to_string(),
                                total: v.get("total").and_then(|x| x.as_u64()).unwrap_or(0) as u32,
                                stopped: v.get("stopped").and_then(|x| x.as_bool()).unwrap_or(false),
                                last_judge: v
                                    .get("last_judge")
                                    .and_then(|x| x.as_str())
                                    .unwrap_or("")
                                    .to_string(),
                                last_tokens: v
                                    .get("last_tokens")
                                    .and_then(|x| x.as_u64())
                                    .unwrap_or(0),
                                last_elapsed_ms: v
                                    .get("last_elapsed_ms")
                                    .and_then(|x| x.as_u64())
                                    .unwrap_or(0),
                            },
                        )
                    })
                    .collect()
            })
            .unwrap_or_default();
        Self { path, slots }
    }

    pub fn save(&self) -> std::io::Result<()> {
        if let Some(dir) = self.path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let slots: serde_json::Map<String, serde_json::Value> = self
            .slots
            .iter()
            .map(|(id, s)| {
                (
                    id.clone(),
                    serde_json::json!({
                        "step": s.step.label(),
                        "direction": s.direction,
                        "fingerprint": s.fingerprint,
                        "total": s.total,
                        "stopped": s.stopped,
                        "last_judge": s.last_judge,
                        "last_tokens": s.last_tokens,
                        "last_elapsed_ms": s.last_elapsed_ms,
                    }),
                )
            })
            .collect();
        let body = serde_json::json!({"schema": "retry_state_v1", "slots": slots});
        std::fs::write(&self.path, serde_json::to_vec_pretty(&body).unwrap_or_default())
    }

    pub fn is_stopped(&self, id: &str) -> bool {
        self.slots.get(id).map(|s| s.stopped).unwrap_or(false)
    }

    /// 取/建一个槽位的状态；首次见到时用调用方给的方向。
    pub fn entry(&mut self, id: &str, direction: &str, fingerprint: &str) -> &mut SlotRetry {
        let e = self
            .slots
            .entry(id.to_string())
            .or_insert_with(|| SlotRetry::first(direction, fingerprint));
        if e.direction.is_empty() {
            e.direction = direction.to_string();
        }
        if e.fingerprint.is_empty() {
            e.fingerprint = fingerprint.to_string();
        }
        e
    }

    /// 记一次被拒：`total += 1`，然后推进到下一步。
    ///
    /// 返回 `Switch` 时**不要**再改 `step`（换方向由调用方 `switch_to` 重置为 Edit1）。
    /// 若方向池也空了，调用方 `stop()`；此时 `step` 停在 `EditAfterRewrite2` 仅作留痕。
    pub fn note_rejected(&mut self, id: &str, judge: &str) -> NextAction {
        let e = self.slots.entry(id.to_string()).or_default();
        e.total += 1;
        e.last_judge = judge.to_string();
        match e.step.next() {
            Some(n) => {
                e.step = n;
                NextAction::Retry(n)
            }
            None => NextAction::Switch,
        }
    }

    /// 换到新方向：本方向的 5 步重新开始。
    pub fn switch_to(&mut self, id: &str, direction: &str, fingerprint: &str) {
        let e = self.slots.entry(id.to_string()).or_default();
        e.direction = direction.to_string();
        e.fingerprint = fingerprint.to_string();
        e.step = Step::first();
        e.stopped = false;
    }

    /// 停手（5 步用尽且方向池里没有可用新方向）。
    pub fn stop(&mut self, id: &str) {
        let e = self.slots.entry(id.to_string()).or_default();
        e.stopped = true;
    }

    /// 上一波会话的用量（写进"被拒的那一次提交"的账本行）。
    pub fn note_usage(&mut self, id: &str, tokens: u64, elapsed_ms: u64) {
        let e = self.slots.entry(id.to_string()).or_default();
        e.last_tokens = tokens;
        e.last_elapsed_ms = elapsed_ms;
    }
}

fn parse_step(s: &str) -> Option<Step> {
    Some(match s {
        "edit1" => Step::Edit1,
        "edit2" => Step::Edit2,
        "rewrite" => Step::Rewrite,
        "edit_after_rewrite1" => Step::EditAfterRewrite1,
        "edit_after_rewrite2" => Step::EditAfterRewrite2,
        _ => return None,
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
            "c",
            Step::Edit2,
            "harnesses/harness_0001.c",
            "harnesses/_base_0001.c",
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
        // 自检必须对**只读基线**跑，不能拿目标文件跟自己比
        assert!(
            t.contains("python3 - harnesses/_base_0001.c harnesses/harness_0001.c"),
            "append 自检的第一参数必须是基线: {t}"
        );
        assert!(t.contains("不许手搓库对象"), "Edit 也必须禁止伪造 struct: {t}");
        assert!(!t.contains("cmp -s"), "不许再自比: {t}");
        // 指针合法的正则不能带 `*`
        assert!(!t.contains("[ *]+"), "struct 正则不能把指针算进去: {t}");
        assert!(t.contains("malloc|calloc"), "必须抓手工分配: {t}");
    }

    #[test]
    fn task_paths_follow_language_extension() {
        let t = build_revision_task(
            "0007",
            "cc",
            Step::Edit1,
            "harnesses/harness_0007.cc",
            "harnesses/_base_0007.cc",
            "d",
            true,
            &ev(),
            "l",
            "a",
            1,
        );
        assert!(t.contains("harnesses/harness_0007.cc"), "{t}");
        assert!(!t.contains("harness_0007.c`"), "C++ 目标不许出现 .c 路径: {t}");
        let s = build_switch_task(
            "0008",
            "cpp",
            "d",
            "l",
            "a",
            true,
            "x",
            "harnesses/_base_0008.cpp",
            2,
        );
        assert!(s.contains("harnesses/harness_0008.cpp"), "{s}");
        assert!(s.contains("_base_0008.cpp"), "{s}");
    }

    #[test]
    fn rewrite_task_requires_base_copy() {
        let t = build_revision_task(
            "0002",
            "c",
            Step::Rewrite,
            "harnesses/harness_0002.c",
            "harnesses/_base_0002.c",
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
            "c",
            "dir-c",
            "换到 xdiff 的另一个入口",
            "xdl_*",
            true,
            "op_dropped",
            "harnesses/_base_0003.c",
            6,
        );
        assert!(t.contains("[STAGE:SWITCH]"), "{t}");
        assert!(t.contains("[TOTAL:6]"), "{t}");
        assert!(t.contains("SWITCH-BLOCKED"), "{t}");
        assert!(t.contains("保留"), "{t}");
    }

    #[test]
    fn free_elite_switch_allows_rewrite() {
        let t = build_switch_task(
            "0004",
            "c",
            "dir-d",
            "line",
            "api",
            false,
            "x",
            "harnesses/_base_0004.c",
            1,
        );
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

    #[test]
    fn structural_duplicates_are_not_retryable() {
        for j in [
            "duplicate_slot(dup_of=0001, j=0.98)",
            "homogeneous(dup_of=0002, j=0.90)",
            "explore_miss_target(graph)",
            "prune_multi_family",
        ] {
            let e = RejectEvidence {
                judge: j.to_string(),
                ..Default::default()
            };
            assert!(!e.retryable(), "{j} 不该触发重试");
        }
        for j in [
            "compile",
            "smoke_failed",
            "op_dropped",
            "elite_lines_changed",
            "fabricated_struct:VTerm",
            "contract_missing",
        ] {
            let e = RejectEvidence {
                judge: j.to_string(),
                ..Default::default()
            };
            assert!(e.retryable(), "{j} 必须可重试");
        }
    }

    #[test]
    fn five_rejections_then_switch() {
        let dir = std::env::temp_dir().join(format!("ffretry_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut b = RetryBook::load(&dir);
        b.entry("0001", "dir-a", "fp_a");
        let mut got = Vec::new();
        for _ in 0..4 {
            match b.note_rejected("0001", "op_dropped") {
                NextAction::Retry(s) => got.push(s.label()),
                NextAction::Switch => panic!("第 5 次之前不该换方向"),
            }
        }
        assert_eq!(got, vec!["edit2", "rewrite", "edit_after_rewrite1", "edit_after_rewrite2"]);
        assert_eq!(b.note_rejected("0001", "op_dropped"), NextAction::Switch);
        assert_eq!(b.slots["0001"].total, 5);
        // 换方向：步数重置，累计次数继续数
        b.switch_to("0001", "dir-b", "fp_b");
        assert_eq!(b.slots["0001"].step, Step::Edit1);
        assert_eq!(b.slots["0001"].direction, "dir-b");
        assert_eq!(b.slots["0001"].total, 5);
        b.save().unwrap();
        let back = RetryBook::load(&dir);
        assert_eq!(back.slots["0001"].step, Step::Edit1);
        assert_eq!(back.slots["0001"].direction, "dir-b");
        assert!(!back.is_stopped("0001"));
        // 停手是持久的：重跑同一轮不会再把该槽派出去
        let mut b2 = back;
        b2.stop("0001");
        b2.save().unwrap();
        assert!(RetryBook::load(&dir).is_stopped("0001"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn usage_is_attributed_to_the_rejected_submission() {
        let mut b = RetryBook::default();
        b.entry("0002", "d", "f");
        b.note_usage("0002", 1234, 5600);
        assert_eq!(b.slots["0002"].last_tokens, 1234);
        assert_eq!(b.slots["0002"].last_elapsed_ms, 5600);
    }
}
