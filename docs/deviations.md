# 与 FuzzAgent（论文 / 原实现）的显式偏差

凡是偏离论文或原实现的地方都写在这里，**带上可证伪的代价**。
没有代价的"偏差"通常是偷懒的借口。

## D1. Manager 的白名单里没有 `bash`

**原实现**：`ManagerAgent` 的工具含 `bash`（`config.yaml`）。
**本实现**：`MANAGER_TOOLS` 不含 `bash`（`crates/ff-agents/src/tool.rs`）。

**依据**（实测，2026-11-07 arrayvec 三/四轮）：Manager 拿 bash 自己 `cat`/`grep` 源码，
10 轮烧掉 85k tokens，一次都没推进派活；砍掉 bash 后同一任务 4–5 轮完成。
论文把"Manager 不做实事"写进 prompt，这里把它升级成白名单约束——
与规格书里"读写分离靠白名单，不靠代码检查"是同一条原则。

**代价 / 可证伪的失败信号**：
- 若 Manager 开始**反复派同一个活**，或某轮**停滞且它无法诊断原因**，
  说明 `observe_current_states` 暴露的信息不够。
- 此时正确做法是**扩充观察工具**（`ObserveStatesTool::status_summary` 已覆盖
  build/harness/campaign/crash/guidance），**不是恢复 bash**。
- 断言：`session::tests::manager_broadcasts_no_write_execute_or_exit_tools`，
  一旦有人把 bash/写盘/编译工具塞回 Manager，这条测试会红。

## D2. `exit` 由会话注入，不在工具注册表里

`exit` 需要先过退出判据（Environment 产物门控 + "改完必须重新验证"），
所以它不是普通工具：会话拦截它、判据不过就把提醒作为 observation 回灌。
但对模型必须可见——否则模型永远不会调用它（实测 R1：三个 agent 全部撞满轮次，
烧掉 1.73M tokens 才发现工具表里没有 exit）。
断言：`session::tests::every_expert_agent_broadcasts_exit_and_only_whitelisted_tools`。

## D3. `run.json` 的统计是三态，不是数字

崩溃/超时早退时 libFuzzer 不打印汇总，此时 `stats:"missing"`、`execs/coverage/features`
写 `null`。**0 是"测到零"，null 是"没测到"**，机器读 run.json 做归因时必须能区分。
断言：`tool_rust::tests::crashed_campaign_records_null_not_zero`。

## D4. 证据门：涉及具体输入的结论必须实测复核（论文没有）

写入 guidance 前，如果正文声称"某个输入会崩 / 不会崩"，工具用该 harness 的二进制
实际跑这个输入；对不上就拒绝整份 guidance。
动因：第 4 轮 coverage agent 用看似严谨的推理得出"`0a` 到不了 remove、最短复现是 `00 14`"，
而实测 `0a` 恰好崩在 `array_string.rs:374`、`00 14` 不崩。一个 agent 自信地给出了
可被一条命令推翻的结论，流水线里没有任何东西去推翻它——这条门就是那个东西。

## D5. 二进制新鲜度

`compile_and_check_harness` 先删旧二进制再编译，编译返回 0 后仍要校验产物比源码新；
`run_fuzz_target` 拒绝二进制比源码旧的 campaign。
动因：实测出现过"cargo 说 Finished、实际没重建"，campaign 跑的是上一轮二进制，
run.json 把旧结果记到新 harness 头上。

## D6. 阶段机 + LegalActions（结构上禁止重复派活）

**原实现**：Manager 每次自己数产物目录，决定下一个派谁；`is_agent_task_completed()`
也是"数一遍文件"。
**本实现**：`Stage { HarnessPending, CampaignPending, CoveragePending, RoundComplete }`
决定 `LegalActions`；session 在 `send_agent_task` 入口直接拒绝不在 LegalActions 里的派活。

**动因**（实测，K=2 两轮）：Manager 在 guidance 已经产出后又派了一次 CoverageAnalyzer，
两次各烧 ~29 万 tokens。让模型自己数"做过几次"是不可靠的。
**代价 / 可证伪的失败信号**：如果 Manager 在 LegalActions 有多个合法动作时**不敢选**
（每轮都只做第一个），说明状态块的信息不够，应补充 Blockers 细节——而不是把状态块换成
"唯一推荐动作"（那会让 Manager 变成橡皮图章，LLM 就成了装饰）。
断言：`orchestrator::tests::stage_gate_rejects_coverage_before_any_campaign`、
`session::tests::manager_broadcasts_no_write_execute_or_exit_tools`。

## D7. panic 站点表：跨谱系学习，替代"每轮 repair"

**原实现**：agent 每轮自己读源码判断 panic 是不是契约。
**本实现**：`panic_table` 静态扫描 crate 源码，列出所有 `panic!` / `panic_oob!` /
`assert!` / `unreachable!` 站点（arrayvec 只有 8 个），并把这份表作为 **Harness Generator 的
常驻约束**（每轮都在 system prompt 里），同时用崩溃位置分类：
`ContractPanic` / `HarnessCode` / `Candidate` / `Unknown`。

**动因**：连续两轮（R4 的 `ArrayString::remove`、M3 的 `TryInsert` 索引越界）栽在同一类
契约误读上；每轮 repair 是谱系内学习，代价是 ~30 万 tokens/次。静态表是跨谱系学习。
**诚实边界**：`function` 与 `doc_promises` 是启发式（向上找最近 `fn`、只认紧贴的文档块），
分类只回答"位置是否落在已登记站点"，**不回答"这个 panic 该不该发生"**。
断言：`panic_table::tests::*`、`orchestrator::tests::failed_campaign_is_classified_against_panic_table`。
