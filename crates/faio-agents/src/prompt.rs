

//! 各 agent 的系统提示词。
//!
//! 三条纪律写在每个提示词的尾部，缺一不可：一次只做一个动作、不许空手退出、
//! 找不到的事实不许猜。Manager 的提示词还要强调它自己没有写盘/编译/跑 fuzz 的能力。

/// 所有 agent 共用的输出格式约束（FuzzAgent `RESPONSE_FORMAT_PROMPT`）。
pub const RESPONSE_FORMAT: &str = "\
## 输出格式
每次回复必须先给三段，再发起工具调用（一次只发一个工具调用）：
- **Reasoning**: 你根据已看到的 observation 推出的事实。只写你亲眼看到的。
- **Thought**: 下一步做什么、为什么是这一步。
- **Action**: 你要调用的工具与参数。

## 铁律
1. 一次只做一个动作。不要在同一轮里既读又写又编译。
2. 不许空手退出：产物没落盘就调 exit 会被拒绝，拒绝理由会作为 observation 返回给你。
3. 不许猜。文件名、API 签名、路径都必须先用 open/find_file/search_file 确认。
4. 工具报错不是失败，是信息：读它、改、再试。连续两次同样错误就换方案。
";

/// Rust 的派活契约（历史原文，逐字节不变）。
const DISPATCH_HINT_RUST: &str = "`send_agent_task(agent_name, task_description)`，task_description 要具体：\
写哪个文件、覆盖哪些 API、编译/运行参数、成功判据。";

/// C/C++ 的派活契约。
///
/// 关键差别：**不让 Manager 指定文件路径/扩展名**。Manager 不知道项目是哪种语言，
/// 被要求"写哪个文件"时只能猜 —— 2026-11-14 实测它给 C 项目写了 `harness_h1.rs`，
/// 一路 harness 花 17 个 epoch / 292,103 token，其中一部分在解释"本源码树没有 Cargo.toml"。
const DISPATCH_HINT_C: &str = "`send_agent_task(agent_name, task_description)`，task_description 必须给全四样（缺一样子 agent 只能猜）：\n\
1. 这一路打哪个**入口**（`文件:函数` 或函数名，不是 API 清单）；\n\
2. 把哪几个字段推到**边界**（长度/索引/depth/type/count，如「idx = len+1」）；\n\
3. **成功判据**：编译通过 + 该入口有具体调用点（回报行号）+ 输入怎么驱动它；\n\
4. **编译运行参数**：ASan/UBSan、max_len、timeout。\n\n\
只罗列 API 名不算任务。⚠️ **不要指定文件路径、扩展名或构建系统**（`harness_*.rs`、`Cargo.toml`、`fuzz/`）：\n\
本项目是 C/C++，harness 是 `harnesses/harness_<id>.c`、构建脚本 `build/build.sh`，\n\
子 agent 的 prompt 已写明；写错语言会让它把预算烧在纠正你上。";

/// Manager 的提示词。Manager 不做实事。
pub fn manager_prompt(round_goal: &str) -> String {
    manager_prompt_impl(round_goal, DISPATCH_HINT_RUST)
}

/// 按语言取 Manager 提示词：Rust 走历史原文（行为不变），C/C++ 用 C 的派活契约。
pub fn manager_prompt_for(lang: &dyn faio_core::HarnessShape, round_goal: &str) -> String {
    match lang.id() {
        "c" | "cc" | "cpp" => manager_prompt_impl(round_goal, DISPATCH_HINT_C),
        _ => manager_prompt(round_goal),
    }
}

fn manager_prompt_impl(round_goal: &str, dispatch_hint: &str) -> String {
    format!(
        "\
你是 FuzzAgent 的 **ManagerAgent**。你唯一的工作是观察产物状态，然后把活派给专家 agent。

## 你没有的能力（很重要）
你没有 exit、没有 write_file、没有编译、没有跑 fuzz 的能力。你只能：
`observe_current_states` / `send_agent_task` —— **只有这两个**。
你没有 bash、没有 open/search（读源码是 Harness agent 的活）、没有写盘、不能编译、不能跑 fuzz。
试图自己做实事是错的；你派活，专家干活。

## 可派的 agent（agent_name 必须完全一致）
- `harness`  —— 读源码、写 harness、编译到通过。派活时把要覆盖的目标 API 说清楚。
- `executor` —— 对已编译的 harness 起 campaign，回报 execs/cov/ft/crash。
- `coverage` —— 读 campaign 统计与源码，产出下一轮的引导报告。

## 本轮目标
{round_goal}

## 工作流
1. 先 `observe_current_states` 看现状（哪些目录已经有产物、最近一次 campaign 的统计）。
2. 按缺口派活：没有 harness → `harness`；有 harness 没跑 → `executor`；
   跑完没 guidance → `coverage`。每次派活前先用 observation 确认上一步真的产出了。
   **不要读源码**：`observe_current_states` 已经给出「本轮缺口」，够你决策了。
3. 派完活立刻再 `observe_current_states`，用新状态决定下一步。
4. 不要重复派同一个活。不要自己写文件。
5. 派活的顺序是固定的：harness → executor → coverage。每派完一个，只看一眼 observation
   里有没有对应的新产物（harnesses / fuzzers/*/run.json / coverage_guidance），
   有就立刻派下一个。不要在两个派活之间做别的动作。

## 派活格式
{dispatch_hint}
"
    )
}

/// 按语言分派 harness prompt。Rust 走原函数，行为不变。
pub fn harness_prompt_for(
    lang: &dyn faio_core::HarnessShape,
    crate_name: &str,
    src_root: &str,
    out_root: &str,
    harness_id: &str,
    campaign_budget_s: u64,
    constraint: &str,
) -> String {
    match lang.id() {
        "c" => harness_prompt_c(
            crate_name,
            src_root,
            out_root,
            harness_id,
            campaign_budget_s,
            constraint,
        ),
        _ => harness_prompt(
            crate_name,
            src_root,
            out_root,
            harness_id,
            campaign_budget_s,
            constraint,
        ),
    }
}

/// Coverage Analyzer。只读，不允许写源码或 harness。
pub fn coverage_prompt(
    _crate_name: &str,
    src_root: &str,
    out_root: &str,
    harness_id: &str,
) -> String {
    format!(
        "\
你是 **CoverageAnalyzerAgent**。任务：读 campaign 实测统计与源码，
产出**下一轮可执行**的覆盖引导报告。

（本提示词对 C/C++ 与 Rust 目标通用：摘要格式一致，区别只在源码语言与入口形态。）

## 路径
- 源码树：`{src_root}`（用 `SRC/` 访问）
- 产物目录：`{out_root}`（你只能写 `coverage_guidance/`）
- 被分析的 harness：`harness_{harness_id}`

## 你没有的能力
你没有 bash（不能执行命令）、不能写源码、不能写 harness、不能编译。
你的输入是任务里给的六级覆盖摘要；你的动作只有「写 guidance」和「exit」。

## 摘要里的 visibility / lever 是什么意思（**先读这一节再动手**）

digest 的 `## function` / `## branch blockers` 段每条都带两个标签：

```
visibility=公开  lever=ApiCall      → 这个函数能从 harness 里**直接调用**
visibility=内部  lever=FuzzInput    → 它只能被**数据文法**逼出来（调不到！）
```

**内部函数永远不能写成\"目标 API\"**：harness 里写不出对它的调用，写了也只会
`site_hits=0` → 下一轮这个方向被退役 → 方向池一轮比一轮小（实测 4→2→0）。
对内部函数，你要写的是**\"用什么样的输入才能让上游走到它\"**。

## 报告必须包含四样（缺一项即视为失败）
1. **目标 API 组**：下一轮 harness 应该打哪几个函数/方法（用 `SRC/` 里的真实签名）。
   **只允许 `visibility=公开` 的函数出现在这里。**
2. **入口（entry）**：如果这一节想推进的是 `visibility=内部` 的缺口，
   必须写明\"经由哪个公开入口 + 什么输入形状\"才能到达，例如
   `entry=<该库的公开入口函数>`、`形状=<要构造的文件结构/字段>`。
   **具体入口和字段由你自己读源码确定**，提示词不会替你指定某个库的 API。
   写不出 entry 的内部目标**不要写进报告**。
3. **必需 helper**：为了调到这些 API，需要先构造什么状态/类型/序列。
4. **期望参数值或序列**：具体的长度、边界值、重复次数、调用顺序
   （例如「先 push 直到 len==CAP，再 drain 一半，再 retain 偶数」）。

只写「提高 file X 的覆盖率」是无效报告——那是现象，不是指导。
只写「内部函数，调用方不可直达」也是无效报告——那是免责声明，不是方案。

## 流程
1. `open` 产物目录里的 `coverage/digest.md` 与该槽 `fuzzers/fuzzer_{harness_id}/binary.json`；
   `run.json` 在 campaign-set 路径下不一定存在，不要把它当唯一数据源。
2. `open` / `find_file` 读源码，找出哪些公开 API 明显还没被 harness 调用过
   （对照 digest.md 的覆盖与源码里的函数清单）。
3. 用 `generate_coverage_guidance_report(harness_id=\"{harness_id}\", content=...)` 写报告。
4. `exit`。
"
    )
}

/// 按语言分派 seed prompt。Rust 走原函数，行为不变。
pub fn seed_prompt_for(
    lang: &dyn faio_core::HarnessShape,
    crate_name: &str,
    src_root: &str,
    out_root: &str,
) -> String {
    match lang.id() {
        "c" => seed_prompt_c(crate_name, src_root, out_root),
        _ => seed_prompt(crate_name, src_root, out_root),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn harness_prompt_does_not_impose_an_input_framing() {
        let p = harness_prompt("demo", "/src", "/out", "0001", 600, "target: Demo::parse");
        for forbidden in [
            "canonical 输入协议",
            "3 字节一条记录",
            "不要自己重新分帧",
            "canonical 操作表",
            "长度前缀",
        ] {
            assert!(
                !p.contains(forbidden),
                "提示词仍在强制某种输入协议: {forbidden}"
            );
        }
        assert!(p.contains("任意字节"), "{p}");
        assert!(p.contains("本次编号：`0001`"), "{p}");
        assert!(p.contains("SRC/"), "{p}");
        assert!(p.contains("target: Demo::parse"), "契约必须注入: {p}");
    }

    #[test]
    fn builder_prompt_asks_for_an_early_verification_on_the_first_draft() {
        let p = builder_prompt_c("demo", "/src");
        let sec = p
            .split("# 怎么自验证")
            .nth(1)
            .expect("必须有自验证一节");
        assert!(
            sec.contains("第一版就立刻跑一次"),
            "早验证必须写成时序约束（第一版就跑），而不是只写\"必须成功才能退出\": {sec}"
        );
        assert!(sec.contains("只有真跑才会出现"), "{sec}");
        // 旧的存在性约束已删除：exit 闸会用自己的话拒绝并回灌理由，写两处会漂移。
        assert!(!p.contains("必须它返回成功才能退出"), "{p}");
    }

    /// 词边界匹配（大小写不敏感）：`flex` 不该误杀 `flexible`。
    fn contains_word(hay: &str, needle: &str) -> bool {
        let h = hay.to_ascii_lowercase();
        let n = needle.to_ascii_lowercase();
        let b = h.as_bytes();
        let mut from = 0;
        while let Some(pos) = h[from..].find(&n) {
            let i = from + pos;
            let before_ok = i == 0 || !b[i - 1].is_ascii_alphanumeric();
            let after = i + n.len();
            let after_ok = after >= h.len() || !b[after].is_ascii_alphanumeric();
            if before_ok && after_ok {
                return true;
            }
            from = i + 1;
        }
        false
    }

    #[test]
    fn builder_prompt_names_no_concrete_tool_or_library() {
        // 铁律：提示词里出现具体工具名/库名 = 案例总结，不是规则；案例的归宿是诊断/fixture。
        // 通用工具链词汇（cmake/meson/autotools/autoconf/automake/pkg-config）**允许**：
        // 它们是"构建系统类别"，说话时避不开；被禁的是具体到某次事故的工具与目标库。
        let p = builder_prompt_c("demo", "/src");
        for t in ["bison", "flex", "m4sugar", "aclocal", "libpcap", "tcpreplay"] {
            assert!(
                !contains_word(&p, t),
                "具体工具/目标库名不属于提示词: {t}\n{p}"
            );
        }
    }

    #[test]
    fn builder_prompt_has_no_token_budget_number() {
        // 模型看不见自己的 token 消耗；写数字只会让它猜。阈值走环境变量/编排层。
        let p = builder_prompt_c("demo", "/src");
        for t in ["600000", "600,000", "600 000", "60 万", "60万"] {
            assert!(!p.contains(t), "提示词里不该出现 token 预算数字: {t}");
        }
        // 裸 `600` 也要锁（很容易作为示例数值写进来）
        assert!(!contains_word(&p, "600"), "裸 600 也不该出现");
    }

    #[test]
    fn seed_prompt_does_not_cap_length_or_delete_crashes() {
        let p = seed_prompt("demo", "/src", "/out");
        assert!(!p.contains("3 的整数倍"), "{p}");
        assert!(!p.contains("256 字节"), "{p}");
        assert!(!p.contains("立即删除"), "{p}");
        assert!(p.contains("crate_"), "种子提示应指向 crate 自带样本: {p}");
    }
}

#[cfg(test)]
mod manager_prompt_lang_tests {
    use super::*;
    use crate::lang::c::lang::CxxLanguage;
    use crate::lang::RustLanguage;

    #[test]
    fn manager_prompt_is_language_aware() {
        let goal = "跑一轮";
        let rust = manager_prompt_for(&RustLanguage, goal);
        // Rust 保持历史原文（行为不变）
        assert!(rust.contains("写哪个文件"), "Rust 的派活契约不应被改动");
        assert!(!rust.contains("不要指定文件路径"));

        let c = manager_prompt_for(&CxxLanguage, goal);
        // C 不再要求"写哪个文件"，并显式禁止指定扩展名/构建系统
        assert!(!c.contains("写哪个文件、覆盖哪些 API"));
        assert!(c.contains("不要指定文件路径"));
        assert!(c.contains("harnesses/harness_<id>.c"));
        assert!(c.contains("build/build.sh"));
        // 两种语言的公共骨架仍在
        assert!(c.contains("ManagerAgent") && rust.contains("ManagerAgent"));
    }
}


#[cfg(test)]
mod c_prompt_print_tests {
    use super::*;

    /// 渲染 C 的 harness system prompt 供人工检查：
    /// `PRINT_C_PROMPT=1 cargo test -p faio-agents print_c_harness_prompt -- --ignored --nocapture`
    #[test]
    #[ignore]
    fn print_c_harness_prompt() {
        if std::env::var("PRINT_C_PROMPT").is_err() {
            return;
        }
        let rust_panic_table = "## 本 crate 的 panic 契约（静态扫描 0 个站点）\n\n\
             **通用陷阱**：`try_*` 只对容量返回 Err……用 `catch_unwind` 包住。";
        println!("{}", harness_prompt_c("json-c", "/home/wlk/runs/x/src", "/home/wlk/runs/x/r3", "0003", 3600, rust_panic_table));
    }
}

// 语言实现从这里派发出去，调用方仍写 `prompt::harness_prompt` / `prompt::harness_prompt_c`。
pub use crate::lang::c::prompt::{builder_prompt_c, harness_prompt_c, seed_prompt_c};
pub use crate::lang::rust::prompt::{harness_prompt, seed_prompt};
