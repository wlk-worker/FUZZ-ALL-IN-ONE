//! 三段式重试的任务文本与账本读写（2026-11-26，用户拍板的流程）。
//!
//! 流程：Edit1 → Edit2 → Rewrite → EditAfterRewrite1 → EditAfterRewrite2 → 换方向；
//! 任何一步成功即进 campaign；5 步全失败才换方向；换方向后重复同样 5 步。
//!
//! 本模块只负责**生成任务文本/账本读写**（纯函数 + 纯状态），
//! 不碰 fanout / LLM：便于单测，也便于集成时保持流程原样。
//!
//! 与系统提示的关系（2026-11-26 提示词复核）：
//! - `prompt.rs` 用**任务首行**判编辑模式 → 标记行必须是首行（契约骨架插在标记行之后）；
//! - 系统提示的「[MODE:APPEND] 禁止改写任何已有行」「严禁整份重写」在这里被
//!   **任务级收窄/覆盖**，且必须写明覆盖了哪一条（否则模型只能二选一）。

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
    /// 上一次提交是不是被 token 上限截断的（截断 ≠ 写错，改法完全不同）。
    pub truncated: bool,
}

impl RejectEvidence {
    /// 该拒因能不能靠"改这个文件"治好。
    ///
    /// 结构性重复（槽间复制 / 同质 / 探索槽没打到目标 / 剪枝不合法）不是内容错：
    /// 再改只会更重复，属于"这个槽该让位"，不纳入重试。
    /// 其余（编译 / smoke / 契约 / op_dropped / elite_lines / fabricated）都是
    /// 机械可修的，按用户流程重试。
    pub fn retryable(&self) -> bool {
        // **`gate:dropped_` 必须终态**（2026-11-28 openssl r2 实测）：`gate.admit_all`
        // 把 `sweep.dropped` 里的槽统一写成 `quarantined("dropped_repair_failures")`，
        // 而这个 judge 原来可重试 → 同一槽被重派 43 次（每 2–3 分钟一次）。
        // 结构性剔除（复制/同质/探索未命中/修复上限）不是"内容错"，
        // 输入指纹没变时重派等于把纯函数求值 N 遍。
        !(self.judge.starts_with("duplicate_slot")
            || self.judge.starts_with("homogeneous")
            || self.judge.starts_with("explore_miss")
            || self.judge.starts_with("prune_")
            || self.judge.starts_with("gate:dropped_"))
    }
}

/// 追加一行重派台账（`state/retry_ledger.jsonl`）。
///
/// 为什么必须有台账（2026-11-28 openssl r2）：同一槽被重派 43 次，事后只能靠 grep
/// 日志数出来；一旦日志滚动或 judge 改名，同类 bug 就再也查不到。台账是**唯一可统计**的证据。
pub fn append_ledger(
    root: &std::path::Path,
    id: &str,
    judge: &str,
    action: &str,
    attempt: u32,
    stopped: bool,
) {
    let path = root.join("state/retry_ledger.jsonl");
    if let Some(dir) = path.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    let row = serde_json::json!({
        "ts": std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0),
        "harness": id,
        "judge": judge,
        "action": action,
        "attempt": attempt,
        "stopped": stopped,
    });
    if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(&path) {
        use std::io::Write as _;
        let _ = writeln!(f, "{row}");
    }
}

use crate::lang::c_like;

/// 构建一次重试任务（三阶段之一）。
///
/// `ext` 是源码扩展名（`c` / `cc` / `cpp` / `rs`）：模板里的路径必须跟目标语言一致。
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
    let total_note = format!(
        "\n`[TOTAL:{total_submission}]` 是**跨方向累计**的验收提交数（只记账，不参与判据）；\
         本方向的上限仍是 5 次（`[SUBMIT:n/5]`）。\n"
    );
    let mut out = String::new();
    match step {
        Step::Edit1 | Step::Edit2 | Step::EditAfterRewrite1 | Step::EditAfterRewrite2 => {
            out.push_str(&format!(
                "[MODE:APPEND] [STAGE:REPAIR] [SUBMIT:{}/5 本方向] [TOTAL:{total_submission}] [DIR:{direction_label}] [ELITE:{elite}] [TARGET:{target_path}] [BASE-COPY:{base_copy}]（只读，不许改）\n\n",
                step.index()
            ));
            out.push_str(&format!(
                "## 这是本方向第 {n}/5 次提交（上一次被 gate 拒，未进入 campaign）\n\
                 起始文件 = `{target_path}`（`open` 它）。本阶段只允许「追加」与「局部替换」；\
                 **禁止从零重写**（整份重写会再次触发 append-only）。\n\
                 \n\
                 **任务级收窄**（覆盖系统提示里「`[MODE:APPEND]` 禁止改写任何已有行」）：\n\
                 - 允许改写的：非库调用行（注释 / 常量 / 宏 / 边界 clamp）**以及库调用行的实参**\n\
                 —— gate 只比对函数名与相对顺序，不比对实参；\n\
                 - 不许改写的：库调用行的**函数名**——不许换名、不许删、相对顺序不许动；\n\
                 新增调用只能往后加。\n",
                n = step.index()
            ));
            out.push_str(&total_note);
            out.push_str(&chunked_append_block(evidence.truncated));
            out.push_str(&format!(
                "本方向要打到的 API 组：{api_group}；方向说明：{direction_line}\n\n"
            ));
            if elite_inherit {
                out.push_str(
                    "本路 `[ELITE:inherit]`：底座里的库调用一个都不许删/改名/换序（gate 会判 `op_dropped`）。\n\n",
                );
            } else {
                out.push_str(if c_like(ext) {
                    "本路 `[ELITE:free]`：可以不保留底座调用，但 CONTRACT 与自检照旧。\n\n"
                } else {
                    "本路 `[ELITE:free]`：可以不保留底座调用，但自检照旧。\n\n"
                });
            }
            if matches!(step, Step::EditAfterRewrite1 | Step::EditAfterRewrite2) {
                out.push_str(&format!(
                    "**基线提醒**：append 判据的基线是只读基线 `{base_copy}`（本方向第一次被拒时的版本），\
                     不是上一版重写稿。不要为了自检去删掉自己刚加的调用。\n\n"
                ));
            }
            out.push_str(&evidence_block(evidence));
            let contract_line = if c_like(ext) {
                "- CONTRACT 块仍在文件第 1 个字符起；INIT 行号 = 本文件真实行号。\n"
            } else {
                ""
            };
            let handmade_line = handmade_object_rule(ext);
            out.push_str(&format!(
                "\n## 不许动\n\
                 - 精英已有的每个库调用：不删、不改名、不换顺序。\n\
                 {contract_line}\
                 {handmade_line}\
                 - 本轮没有“行数必须变小”的要求：该加就加，不要为行数删任何东西。\n",
            ));
            out.push_str(&format!(
                "- 产物只写到 `{harness}`；不要改 `{base_copy}`（只读基线）。\n\n"
            ));
            out.push_str(&submit_checklist(id, ext, target_path, baseline_path, elite_inherit));
        }
        Step::Rewrite => {
            out.push_str(&format!(
                "[MODE:REWRITE] [STAGE:REWRITE] [SUBMIT:{}/5 本方向] [TOTAL:{total_submission}] [DIR:{direction_label}] [ELITE:{elite}] [TARGET:{target_path}] [BASE-COPY:{base_copy}]（只读，不许改）\n\n",
                step.index()
            ));
            out.push_str(
                "## 本方向已用满 2 次修改，仍未通过 → 现在允许整份重写，但只有一种写法：**底座 + 新逻辑**\n\
                 **任务级覆盖**：本轮 `[MODE:REWRITE]` 覆盖系统提示里的「编辑策略·严禁整份重写」\
                 与「逐字保留」——本轮允许整份重新组织、**实参可改**；\
                 **函数名与相对顺序不可动**（不是第三次在上一版上补一行）。\n",
            );
            out.push_str(&total_note);
            out.push_str(&chunked_rebuild_block(evidence.truncated, &base_copy, elite_inherit));
            out.push_str(&format!(
                "1. 先打开只读基线 `{base_copy}`，把底座入口函数里那一串库调用**按原顺序原样**抄进新文件（函数名与顺序一致；实参可改）：\n\
                 ```c\n// ===== BASE (函数名与顺序保留；实参可改) =====\n…\n// ===== /BASE =====\n```\n\
                 2. 新逻辑（新输入切分 / 新函数布局 / 新 deepen 结构 / 新参数表）一律写在 `/BASE` 之后。\n\
                 3. 想删底座调用 → 不允许（`[ELITE:free]` 除外）；常量可以改。\n\
                 4. 产物写到 `{harness}`（**不要**写回 `_base_{id}.{ext}`）。\n\
                 本方向要打到的 API 组：{api_group}；方向说明：{direction_line}\n\n"
            ));
            if !elite_inherit {
                out.push_str(if c_like(ext) {
                    "本路是 `[ELITE:free]`：可以不抄底座，但 CONTRACT 块与自检照旧。\n\n"
                } else {
                    "本路是 `[ELITE:free]`：可以不抄底座，但自检照旧。\n\n"
                });
            }
            out.push_str(&evidence_block(evidence));
            let contract_line = if c_like(ext) {
                "- CONTRACT 块从第 1 个字符起；`INIT` 行号递增；`DRIVE` = 第一处喂 `data/size` 的调用。\n"
            } else {
                ""
            };
            let handmade_line = handmade_object_rule(ext);
            out.push_str(&format!(
                "\n## 仍然必须满足\n{contract_line}{handmade_line}\n"
            ));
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
    let contract_keep = if c_like(ext) {
        "CONTRACT 骨架 + 三条自检 + 契约自检脚本（原样复用）"
    } else {
        "三条自检脚本（原样复用）"
    };
    let mut out = format!(
        "[MODE:REWRITE] [STAGE:SWITCH] [SUBMIT:1/5 本方向] [TOTAL:{total_submission}] [DIR:{new_direction_label}] [ELITE:{elite}] [TARGET:{harness}] [BASE-COPY:{base_copy}]（只读，不许改）\n\n\
         ## 本路换方向（前一个方向已用完 2 次修改 + 1 次重写 + 2 次修改）\n\
         新方向：{new_direction_line}\n目标 API 组：{api_group}\n\
         产物写到 `{harness}`（不要写回 `_base_{id}.{ext}`）。\n\n\
         **任务级覆盖**：本轮 `[MODE:REWRITE]` 覆盖系统提示里的「编辑策略·严禁整份重写」——本轮允许整份重新组织。\n\
         `[TOTAL:{total_submission}]` 是跨方向累计的验收提交数（只记账；本方向从 `1/5` 重新开始）。\n\n\
         ## 跨方向保留（与方向无关，别再重新试错）\n\
         - 输入形状约定：沿用上一版 harness 的输入切分（保持不变）\n\
         - 已验证可链接的 API：{api_group}\n\
         - {contract_keep}\n\n\
         ## 明确放弃\n\
         - 上一个方向的 deepen/变体函数、参数表与常量表。\n\
         - 上一个方向被拒的判据与事实：{rejected_pattern}\n\n"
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
    out.push_str(&chunked_rebuild_block(false, &base_copy, elite_inherit));
    out.push_str(&submit_checklist(id, ext, &harness, baseline_path, elite_inherit));
    out
}

/// "不许手搓库对象"按语言给：C 的 `struct`/`malloc` 判据对 Rust 是噪音。
fn handmade_object_rule(ext: &str) -> &'static str {
    if c_like(ext) {
        "- 不许手搓库对象：只允许 `struct X *` + 库 API 构造；`struct X v;` / `malloc(sizeof(struct X))` 一律不许。\n"
    } else {
        "- 不许绕过公开 API 构造库对象：只用库的公开构造函数/入口。\n"
    }
}

/// 契约骨架必须插在**模式标记行之后**：`prompt.rs` 用任务首行判编辑模式。
pub(crate) fn insert_contract_after_marker(body: &str, head: &str, note: &str) -> String {
    match body.split_once("\n\n") {
        Some((marker, rest)) => format!("{marker}\n\n{head}{rest}{note}"),
        None => format!("{body}{head}{note}"),
    }
}

/// 分段落盘 · 追加版（Edit / EAR 阶段用）。
///
/// Edit 阶段文件**已经存在**且 append-only 生效，所以绝不能"重建骨架"——
/// 那会删掉底座调用，直接触发 `op_dropped`（2026-11-26 提示词复核 blocker）。
fn chunked_append_block(truncated: bool) -> String {
    let tail = if truncated {
        "- **上一版是被 token 上限截断的**：文件尾部可能是半截代码。\
         先删掉那段**你自己刚加的残片**（已有调用一行不许动），再从那里逐块追加；\
         **不要**靠整份重写来修掉截断。\n"
    } else {
        ""
    };
    format!(
        "\n## 分段落盘（硬要求；本阶段**不重建骨架**）\n{tail}\
         - 只在文件末尾**逐块追加**（每块 ≤120 行），每块追加完立刻 `compile_and_check_harness`；\n\
         - 编译错误要修的行可以**就地改**；但库调用行不许动（函数名/顺序），\
         也不许为了重写删掉任何已有调用（append-only 会判 `op_dropped`）。\n\n"
    )
}

/// 分段落盘 · 重建版（Rewrite / Switch 用）。
///
/// 整份重建必须**先写"可编译的完整骨架"**：CONTRACT + 入口 + **全部建状态调用**
/// + 第一处喂字节。把骨架缩成"一条调用"会让那条调用变成 `DRIVE`，后续 setup 只能
/// 追加到它之后 —— 与契约规则"建状态必须在第一次喂字节之前"结构性冲突。
fn chunked_rebuild_block(truncated: bool, base_copy: &str, elite_inherit: bool) -> String {
    // **骨架必须覆盖 gate 会比对的那条序列**：`call_seq` 取的是全文 `name(` 的顺序
    // （含 `#if defined(...)`、含 helper 的定义行），不是"建状态调用的集合"。
    // 所以 inherit 路必须"整段逐字复制"，抄子集会立刻 APPEND-BAD → gate 判 op_dropped。
    let skeleton = if elite_inherit {
        format!(
            "把只读基线 `{base_copy}` 的**入口函数体、它用到的 helper、以及 `#if`/`#define` 这些行逐字复制**\
             （调用与定义的顺序一个不漏，实参可改；**不要复制底座里的 `/* CONTRACT v1 */` 注释块**\
             ——那是上一版的行号）；`DRIVE` 指向底座里第一处喂 `data/size` 的调用；\
             `INIT` 按**本文件真实行号**重新写"
        )
    } else {
        "只写**最小可编译骨架**：入口 + 建状态调用 + 第一处喂字节；`INIT` 按真实行号填".to_string()
    };
    let tail = if truncated {
        "**上一版是被 token 上限截断的**：**不要接着它的断点续写**——\
         断点之后的代码根本不存在；从下面的骨架重建。\n"
    } else {
        ""
    };
    format!(
        "\n## 分段落盘（硬要求；整份重建 → 先写可编译的完整骨架）\n{tail}\
         - 第一步（骨架）：{skeleton}；然后立刻 `compile_and_check_harness`；\n\
         - 第二步起：新逻辑一律加在 `DRIVE` **之后**，每块 ≤120 行，每块后立刻重编译；\n\
         - 只有确实没有任何建状态调用时才写 `INIT: 1:none`；之后在 `DRIVE` 之前新增了\
         建状态调用，必须**同一次提交**里把 `INIT` 补上（行号递增）；\n\
         - 不许先写完整篇再编译。\n\n"
    )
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

/// 提交前自检：**每一项都必须与 gate 同源**，且必须是能在 bash 里真的跑的。
///
/// - 底座对比脚本：先剥注释/字符串（与 `evolve::call_seq` 同序），再按调用名取序列；
///   `[ELITE:inherit]` 必须 `APPEND-OK` + `ADDED:n≥1`；`[ELITE:free]` 要求文件与基线不同；
/// - C/C++ 额外两项：伪造 struct（正则不含 `*`）、手工分配库对象；
/// - 契约自检只在 C/C++ 上存在（Rust 目标没有契约骨架，不许要求它打印 `CONTRACT-OK`）。
fn submit_checklist(
    id: &str,
    ext: &str,
    target_path: &str,
    baseline_path: &str,
    elite_inherit: bool,
) -> String {
    let harness = format!("harnesses/harness_{id}.{ext}");
    let is_c = c_like(ext);
    let append_line = if elite_inherit {
        "print('APPEND-OK' if miss is None else f'APPEND-BAD: 底座调用 {miss} 缺失或被重排')"
    } else {
        "print('APPEND-SKIP: 本路是 [ELITE:free]，不要求 append-only')"
    };
    // **必须是 raw string**：Rust 的 `\n\` 续行会吞掉下一行缩进，而 Python 对缩进敏感
    //（2026-11-26 本文件实测 IndentationError）。
    let script_tpl = r#"   ```bash
python3 - @BASE@ @TARGET@ <<'PY'
import re,sys
def clean(s):
    s=re.sub(r'/\*.*?\*/|//[^\n]*|"(\\.|[^"\\])*"|\'(\\.|[^\'\\])*\'',' ',s,flags=re.S)
    return s
A=clean(open(sys.argv[1]).read()); B=clean(open(sys.argv[2]).read())
def seq(s):
    o=[]
    for m in re.finditer(r'([A-Za-z_]\w*)\s*\(', s):
        n=m.group(1)
        if n in {'if','for','while','switch','return','sizeof','assert','memcpy','memset','malloc','free','printf'}: continue
        if not o or o[-1]!=n: o.append(n)
    return o
a,b=seq(A),seq(B)
added=len([x for x in dict.fromkeys(b) if x not in a])
j=0; miss=None
for w in a:
    while j<len(b) and b[j]!=w: j+=1
    if j==len(b): miss=w; break
    j+=1
@APPEND@
print(f'ADDED:{added}')
PY
   ```
"#;
    let script = script_tpl
        .replace("@BASE@", baseline_path)
        .replace("@TARGET@", target_path)
        .replace("@APPEND@", append_line);
    let c_extra = if is_c {
        format!(
            "· 伪造 struct（**指针合法，不许误删**）：\n\
             `grep -nE 'struct [A-Za-z_][A-Za-z0-9_]*[[:space:]]+[A-Za-z_][A-Za-z0-9_]*[[:space:]]*[;=,\\[]' {harness}` → 无输出\n\
             （若命中的类型在 `SRC/` 公共头里声明过，那是合法用法，不要删）\n\
             · 手工分配库对象：\n\
             `grep -nE '(malloc|calloc)\\([^)]*sizeof\\(struct ' {harness}` → 无输出\n\
             · 底座对比（脚本先剥注释/字符串，与 gate 同序）：\n"
        )
    } else {
        String::from("· 产物必须与你交回的那一版不同（脚本先剥注释/字符串）：\n")
    };
    let require = if elite_inherit {
        "   - `APPEND-OK`（底座调用一个不少、顺序不变）**并且** `ADDED:n` 里 `n ≥ 1`（不是原样交回）\n"
    } else {
        "   - 文件必须与只读基线**不同**：`ADDED:n` 里 `n ≥ 1`（不是原样交回；`APPEND-SKIP` 是正常的）\n"
    };
    let steps_head = if is_c {
        "## 提交前必须贴的 GATE-SELFCHECK（四项缺一不算提交）\n\
         ① `compile_and_check_harness(\"{id}\")` → 成功\n\
         ② `run_harness(\"{id}\", runs=3)` → 成功（工具会拒绝旧二进制与 `runs=0`），\
         再用空输入 / 全字节 / ≥128B 三条 bash 自检补形状，贴 `execs=` 行\n\
         ③ 契约自检末行 `CONTRACT-OK`\n\
         ④ 与 gate 同源的三项预检：\n"
    } else {
        "## 提交前必须贴的 GATE-SELFCHECK（三项缺一不算提交）\n\
         ① `compile_and_check_harness(\"{id}\")` → 成功\n\
         ② `run_harness(\"{id}\", runs=3)` → 成功（可用时），再补形状自检，贴 `execs=` 行\n\
         ③ 与只读基线对比（本语言不要求契约自检）：\n"
    };
    let mut out = steps_head.replace("{id}", id);
    out.push_str(&c_extra);
    out.push_str(&script);
    out.push_str(require);
    out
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
    /// 同一判据连续出现的次数（判据变了就归 1）。
    pub same_judge_streak: u32,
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
            same_judge_streak: 0,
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
    /// **同一判据连续拒绝太多次**：放弃该槽，不再换方向。
    ///
    /// 2026-11-28 事故（`runs/faio-canary-2.log`）：`judge=gate:dropped_repair_failures`
    /// 连续 39 次被拒，每次换方向后重新计 5 步 —— 因为判据本身没变，
    /// 换方向只是把同一个失败重放一遍，87 分钟 / 约 1 亿 token / 0 产出。
    GiveUp,
}

/// 同一 (槽, 方向) 上**同一条判据**最多容忍的连续拒绝次数。
///
/// 判据不变 = 重试没有新信息。C 侧对构建失败用的是同一条思路
/// （`campaign_driver.rs` 的 `last_build_sig` 去重 + `BUILD_RETRIES` 计数）。
pub const MAX_SAME_JUDGE: u32 = 3;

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
                                same_judge_streak: v
                                    .get("same_judge_streak")
                                    .and_then(|x| x.as_u64())
                                    .unwrap_or(0) as u32,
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
                        // **必须落盘**（2026-11-28）：原来 save() 漏了这个字段，load() 缺省补 0，
                        // 于是 `MAX_SAME_JUDGE=3` 在任何路径上都是摆设（openssl 0004 同一 judge
                        // 重派 43 次就是证据：retry_state.json 里根本没有这个字段）。
                        "same_judge_streak": s.same_judge_streak,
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
        // **判据不变 = 重试没有新信息**：连续同一判据达上限就直接放弃，
        // 不再走 5 步、更不换方向（换方向只会把同一失败重放一遍）。
        if e.last_judge == judge {
            e.same_judge_streak = e.same_judge_streak.saturating_add(1);
        } else {
            e.same_judge_streak = 1;
        }
        e.last_judge = judge.to_string();
        if e.same_judge_streak >= MAX_SAME_JUDGE {
            return NextAction::GiveUp;
        }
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
        // 换了方向，判据是否仍相同由下一次 `note_rejected` 重新判定。
        e.same_judge_streak = 0;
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
            truncated: false,
        }
    }

    fn edit(step: Step, elite_inherit: bool) -> String {
        build_revision_task(
            "0001",
            "c",
            step,
            "harnesses/harness_0001.c",
            "harnesses/_base_0001.c",
            "dir-a",
            elite_inherit,
            &ev(),
            "打边界",
            "api_*",
            2,
        )
    }

    #[test]
    fn first_line_is_the_mode_marker() {
        // prompt.rs 用**任务首行**判编辑模式：契约骨架不能顶掉标记行。
        for step in [
            Step::Edit1,
            Step::Edit2,
            Step::Rewrite,
            Step::EditAfterRewrite1,
            Step::EditAfterRewrite2,
        ] {
            let t = edit(step, true);
            assert!(
                t.starts_with("[MODE:APPEND]") || t.starts_with("[MODE:REWRITE]"),
                "首行必须是模式标记: {}",
                t.lines().next().unwrap_or("")
            );
        }
        let s = build_switch_task(
            "0001",
            "c",
            "dir-b",
            "line",
            "api",
            true,
            "op_dropped（调用 foo 缺失）",
            "harnesses/_base_0001.c",
            6,
        );
        assert!(s.starts_with("[MODE:REWRITE]"), "{s}");
    }

    #[test]
    fn edit_task_narrows_append_rule_and_cites_both_paths() {
        let t = edit(Step::Edit2, true);
        assert!(t.contains("[SUBMIT:2/5"), "{t}");
        assert!(t.contains("[TARGET:harnesses/harness_0001.c]"), "{t}");
        assert!(t.contains("[BASE-COPY:harnesses/_base_0001.c]"), "{t}");
        // 任务级收窄必须写明覆盖了系统提示的哪一条
        assert!(t.contains("禁止改写任何已有行"), "{t}");
        assert!(t.contains("允许改写的：非库调用行"), "{t}");
        assert!(t.contains("不许改写的：库调用行"), "{t}");
        // 累计计数要解释，避免读成 7/5
        assert!(t.contains("跨方向累计"), "{t}");
        assert!(t.contains("APPEND-OK"), "inherit 必须给可执行自检: {t}");
        assert!(
            t.contains("python3 - harnesses/_base_0001.c harnesses/harness_0001.c"),
            "append 自检的第一参数必须是基线: {t}"
        );
        assert!(t.contains("ADDED:"), "必须有可执行的\"不是原样交回\"判据: {t}");
        // 脚本必须与 gate 同序：剥注释/字符串
        assert!(t.contains("def clean(s):"), "{t}");
        assert!(t.contains("不许手搓库对象"), "{t}");
        assert!(!t.contains("grep -c '('"), "行数不是判据，已删除: {t}");
        assert!(!t.contains("cmp -s"), "{t}");
        assert!(!t.contains("[ *]+"), "struct 正则不能把指针算进去: {t}");
        assert!(t.contains("malloc|calloc"), "必须抓手工分配: {t}");
    }

    #[test]
    fn edit_after_rewrite_names_the_real_baseline() {
        let t = edit(Step::EditAfterRewrite2, true);
        assert!(t.contains("不是上一版重写稿"), "{t}");
    }

    #[test]
    fn rewrite_overrides_the_system_rule_explicitly() {
        let t = edit(Step::Rewrite, true);
        assert!(t.contains("[STAGE:REWRITE]") && t.contains("[SUBMIT:3/5"), "{t}");
        assert!(t.contains("严禁整份重写"), "必须写明覆盖了系统提示哪一条: {t}");
        assert!(t.contains("重新组织"), "{t}");
        assert!(t.contains("实参可改"), "{t}");
        assert!(t.contains("[TARGET:harnesses/harness_0001.c]"), "{t}");
        assert!(t.contains("[BASE-COPY:harnesses/_base_0001.c]"), "{t}");
        assert!(!t.contains("本路是 `[ELITE:free]`"), "{t}");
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
    fn rust_target_is_not_asked_for_a_contract_block() {
        let t = build_revision_task(
            "0009",
            "rs",
            Step::Edit1,
            "harnesses/harness_0009.rs",
            "harnesses/_base_0009.rs",
            "d",
            false,
            &ev(),
            "l",
            "a",
            1,
        );
        assert!(t.contains("三项缺一"), "Rust 只有三项自检: {t}");
        assert!(!t.contains("CONTRACT-OK"), "Rust 目标不许要求契约自检: {t}");
        assert!(t.contains("ADDED:"), "{t}");
    }

    #[test]
    fn free_elite_checks_differ_from_baseline_not_append_only() {
        let t = edit(Step::Edit1, false);
        assert!(t.contains("[ELITE:free]"), "{t}");
        assert!(!t.contains("APPEND-OK"), "free 路不该要求 append-only: {t}");
        assert!(t.contains("APPEND-SKIP"), "free 路要明确说明为何不查 append: {t}");
        assert!(t.contains("文件必须与只读基线**不同**"), "{t}");
        let s = build_switch_task(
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
        assert!(!s.contains("SWITCH-BLOCKED"), "{s}");
        assert!(!s.contains("APPEND-OK"), "{s}");
    }

    #[test]
    fn switch_task_names_judge_as_judge_not_as_style() {
        let t = build_switch_task(
            "0003",
            "c",
            "dir-c",
            "换到另一个入口",
            "x_*",
            true,
            "op_dropped（调用 foo 缺失）",
            "harnesses/_base_0003.c",
            6,
        );
        assert!(t.contains("[STAGE:SWITCH]"), "{t}");
        assert!(t.contains("[TOTAL:6]"), "{t}");
        assert!(t.contains("被拒的判据与事实"), "判据名不是\"写法\": {t}");
        assert!(!t.contains("被拒的写法"), "{t}");
        assert!(t.contains("SWITCH-BLOCKED"), "{t}");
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
        // 判据**每次不同**：5 步状态机照常走完，第 5 次才换方向。
        let mut got = Vec::new();
        for i in 0..4 {
            match b.note_rejected("0001", &format!("judge{i}")) {
                NextAction::Retry(s) => got.push(s.label()),
                NextAction::Switch | NextAction::GiveUp => panic!("第 5 次之前不该结束"),
            }
        }
        assert_eq!(got, vec!["edit2", "rewrite", "edit_after_rewrite1", "edit_after_rewrite2"]);
        assert_eq!(b.note_rejected("0001", "judge4"), NextAction::Switch);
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

    /// 事故回归（2026-11-28）：判据不变时不许无限重试/换方向 —— 连续 3 次同一判据即放弃。
    #[test]
    fn same_judge_three_times_gives_up_instead_of_switching() {
        let dir = std::env::temp_dir().join(format!("ffretry_same_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut b = RetryBook::load(&dir);
        b.entry("0001", "dir-a", "fp_a");
        assert!(matches!(
            b.note_rejected("0001", "gate:dropped_repair_failures"),
            NextAction::Retry(_)
        ));
        assert!(matches!(
            b.note_rejected("0001", "gate:dropped_repair_failures"),
            NextAction::Retry(_)
        ));
        assert_eq!(
            b.note_rejected("0001", "gate:dropped_repair_failures"),
            NextAction::GiveUp,
            "同一判据第 3 次必须放弃，不许再走 5 步或换方向"
        );
        // 判据变了 → 重新计
        b.switch_to("0001", "dir-b", "fp_b");
        assert!(matches!(b.note_rejected("0001", "judge-x"), NextAction::Retry(_)));
        assert_eq!(b.slots["0001"].same_judge_streak, 1);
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

    /// 任务里嵌的 Python 自检必须**真能跑**，且与 gate 同向。
    /// （2026-11-26 教训：契约脚本曾因 Rust 续行吞掉缩进而 `IndentationError`。）
    #[test]
    fn embedded_selfcheck_script_runs_and_agrees_with_gate() {
        let dir = std::env::temp_dir().join(format!("ffrev_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let base = dir.join("_base_0001.c");
        let target = dir.join("harness_0001.c");
        std::fs::write(&base, "void h(void){foo(1);bar(2);}\n").unwrap();
        let task = |base: &std::path::Path, target: &std::path::Path| {
            build_revision_task(
                "0001",
                "c",
                Step::Edit2,
                target.to_str().unwrap(),
                base.to_str().unwrap(),
                "d",
                true,
                &ev(),
                "l",
                "a",
                2,
            )
        };
        let run = |t: &str| -> String {
            let script = t
                .split("```bash")
                .nth(1)
                .expect("任务里必须有 bash 自检")
                .split("```")
                .next()
                .unwrap();
            let out = std::process::Command::new("bash")
                .arg("-c")
                .arg(script)
                .output()
                .expect("bash 要能起来");
            let mut s = String::from_utf8_lossy(&out.stdout).to_string();
            if !out.status.success() {
                s.push_str(&format!("\n[stderr]{}", String::from_utf8_lossy(&out.stderr)));
            }
            s
        };
        // 底座调用一个不少 + 新增一个 → APPEND-OK / ADDED:1
        std::fs::write(&target, "/* 注释里写 foo( 不许算调用 */\nvoid h(void){foo(1);bar(2);baz(3);}\n").unwrap();
        let out = run(&task(&base, &target));
        assert!(out.contains("APPEND-OK"), "{out}");
        assert!(out.contains("ADDED:1"), "注释里的 foo( 不许被当成调用: {out}");
        // 删掉底座调用 → APPEND-BAD（与 gate 的 op_dropped 同向）
        std::fs::write(&target, "void h(void){foo(1);baz(3);}\n").unwrap();
        let out = run(&task(&base, &target));
        assert!(out.contains("APPEND-BAD"), "{out}");
        // 注释里的撇号不许把代码吃掉（旧顺序：先剥单引号 → it's/don't 配对删掉中间代码）
        std::fs::write(
            &base,
            "void h(void){foo(1);// it's ok\nbar(2);// don't touch\nbaz(3);}\n",
        )
        .unwrap();
        std::fs::write(&target, "void h(void){foo(1);baz(3);}\n").unwrap();
        let out = run(&task(&base, &target));
        assert!(out.contains("APPEND-BAD"), "注释撇号把 bar 吃掉了: {out}");
        // [ELITE:free] 不判 append，只要求与基线不同
        let free = build_revision_task(
            "0001",
            "c",
            Step::Edit1,
            target.to_str().unwrap(),
            base.to_str().unwrap(),
            "d",
            false,
            &ev(),
            "l",
            "a",
            1,
        );
        // free 路：不判 append，但必须证明"不是原样交回"
        std::fs::write(&base, "void h(void){foo(1);bar(2);}\n").unwrap();
        std::fs::write(&target, "void h(void){foo(1);bar(2);baz(3);}\n").unwrap();
        let out = run(&free);
        assert!(out.contains("APPEND-SKIP"), "{out}");
        assert!(out.contains("ADDED:1"), "{out}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn truncated_submission_gets_a_chunked_rewrite_instruction() {
        let truncated = RejectEvidence {
            truncated: true,
            ..ev()
        };
        let t = build_revision_task(
            "0001",
            "c",
            Step::Edit2,
            "harnesses/harness_0001.c",
            "harnesses/_base_0001.c",
            "d",
            true,
            &truncated,
            "l",
            "a",
            2,
        );
        // Edit 阶段：截断只能说"删残片后继续追加"，绝不能说"重建骨架"
        assert!(t.contains("被 token 上限截断"), "必须告诉模型为什么失败: {t}");
        assert!(t.contains("不重建骨架"), "{t}");
        assert!(t.contains("逐块追加"), "{t}");
        assert!(t.contains("残片"), "截断时要让模型删掉尾部残片: {t}");
        assert!(!t.contains("可编译的完整骨架"), "Edit 阶段不许要求重建: {t}");
        // 非截断也要求分段写（这是正常写作规则，不是失败诊断）
        let normal = edit(Step::Edit1, true);
        assert!(normal.contains("逐块追加"), "{normal}");
        assert!(!normal.contains("被 token 上限截断"), "{normal}");
        // 截断 + Rewrite：明说不许接断点续写，起点是只读基线
        let trunc_rw = build_revision_task(
            "0003",
            "c",
            Step::Rewrite,
            "harnesses/harness_0003.c",
            "harnesses/_base_0003.c",
            "d",
            true,
            &RejectEvidence {
                truncated: true,
                ..ev()
            },
            "l",
            "a",
            3,
        );
        assert!(trunc_rw.contains("不要接着它的断点续写"), "{trunc_rw}");
        assert!(trunc_rw.contains("只读基线"), "{trunc_rw}");
        let sw = build_switch_task(
            "0002",
            "c",
            "d",
            "l",
            "a",
            true,
            "x",
            "harnesses/_base_0002.c",
            1,
        );
        assert!(sw.contains("可编译的完整骨架"), "{sw}");
        assert!(
            sw.contains("逐字复制") && sw.contains("helper"),
            "inherit 骨架必须整段逐字（gate 比的是全文调用序列）: {sw}"
        );
        // Rewrite：骨架必须带 DRIVE 语义 + INIT 补登要求
        let rw = edit(Step::Rewrite, true);
        assert!(rw.contains("可编译的完整骨架"), "{rw}");
        assert!(rw.contains("DRIVE"), "{rw}");
        assert!(rw.contains("同一次提交"), "INIT 补登要求: {rw}");
        assert!(rw.contains("逐字复制"), "{rw}");
        assert!(
            rw.contains("不要复制底座里的 `/* CONTRACT v1 */` 注释块"),
            "CONTRACT 必须按新文件重写，不能连底座注释一起搬: {rw}"
        );
        // free 路才用"最小骨架"，不许要求抄底座
        let rw_free = build_revision_task(
            "0004",
            "c",
            Step::Rewrite,
            "harnesses/harness_0004.c",
            "harnesses/_base_0004.c",
            "d",
            false,
            &ev(),
            "l",
            "a",
            1,
        );
        assert!(rw_free.contains("最小可编译骨架"), "{rw_free}");
        assert!(!rw_free.contains("逐字复制"), "{rw_free}");
    }

    #[test]
    fn handmade_rule_follows_language() {
        assert!(handmade_object_rule("c").contains("struct X *"));
        assert!(handmade_object_rule("cpp").contains("malloc"));
        let rust = handmade_object_rule("rs");
        assert!(!rust.contains("struct"), "Rust 上没有手搓 struct 这回事: {rust}");
        assert!(rust.contains("公开构造函数"), "{rust}");
        let t = build_revision_task(
            "0009",
            "rs",
            Step::Edit1,
            "harnesses/harness_0009.rs",
            "harnesses/_base_0009.rs",
            "d",
            true,
            &ev(),
            "l",
            "a",
            1,
        );
        assert!(!t.contains("CONTRACT 块"), "Rust 目标不该被要求 CONTRACT: {t}");
    }

    #[test]
    fn contract_skeleton_goes_after_the_mode_marker() {
        let body = "[MODE:REWRITE] [STAGE:SWITCH] [SUBMIT:1/5]\n\n## 正文\n";
        let t = insert_contract_after_marker(body, "## 第 0 步：契约\n\n", "\n## 规则\n");
        assert!(t.starts_with("[MODE:REWRITE]"), "{t}");
        let contract_at = t.find("## 第 0 步").unwrap();
        let body_at = t.find("## 正文").unwrap();
        assert!(contract_at < body_at, "骨架必须在正文之前: {t}");
        assert!(t.ends_with("## 规则\n"), "{t}");
        // 没有空行也不能 panic / 丢内容
        let t2 = insert_contract_after_marker("no-marker", "H", "N");
        assert!(t2.starts_with("no-marker") && t2.contains('H') && t2.ends_with('N'), "{t2}");
    }
}

#[cfg(test)]
mod dropped_judge_tests {
    use super::*;

    /// 2026-11-28 openssl r2：`gate:dropped_` 必须终态（同一槽被重派 43 次）。
    #[test]
    fn dropped_judge_is_not_retryable() {
        let bad = RejectEvidence {
            truncated: false,
            judge: "gate:dropped_repair_failures".to_string(),
            detail: String::new(),
            one_line_fix: String::new(),
        };
        assert!(!bad.retryable(), "结构性剔除不许进重试队列");
        let ok = RejectEvidence {
            truncated: false,
            judge: "compile_error".to_string(),
            detail: String::new(),
            one_line_fix: String::new(),
        };
        assert!(ok.retryable(), "编译错仍应可修");
    }
}
