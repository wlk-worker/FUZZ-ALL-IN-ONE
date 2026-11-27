# 与 FuzzAgent（论文 / 原实现）的显式偏差

凡是偏离论文或原实现的地方都写在这里，**带上可证伪的代价**。
没有代价的"偏差"通常是偷懒的借口。

## D1. Manager 的白名单里没有 `bash`

**原实现**：`ManagerAgent` 的工具含 `bash`（`config.yaml`）。
**本实现**：`MANAGER_TOOLS` 不含 `bash`（`crates/faio-agents/src/tool.rs`）。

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

## D8. 固定的 crate 级覆盖分母

**原实现**（M4 第一版）：每份 profile 自己算分母，于是 `17/17 = 100%`。
**本实现**：`Denominator::freeze(&profiles)` 取所有已测 harness 的并集（分支按
`file:line:col` 认身份），落盘冻结；六级 digest 的 project 级改用固定分母，
其余级明确标注"本二进制实例化结果，只在同一 harness 内可比"。

**动因**（audit 实测）：0001 报了 52 条分支、0002 只有 17 条——0002 没链接 ArrayString，
分母缩水到只剩它自己实例化过的代码，于是"100%"只是分母变小。分母不固定，
跨 harness 的任何比较（包括"该退休了"这种分配决策）都是错的。
**残余**：并集分母仍小于"理论全量"（从未被任何 harness 实例化的泛型单态化不在内）；
要彻底解决需要一次"链接全部"的参照构建，列为后续工作。
断言：`faio coverage` 输出的两份 digest 的 project 分母必须相同（实测同为 35）。

## D9. 分配器按"未覆盖分支数"排序，排除 0/0

**原实现**：把 digest 里的 API 名按字母轮转发给 K 个 slot。
**本实现**：解析 `branch c/t`，`uncovered = t - c`；只保留 `uncovered > 0`，按降序分配；
每个 slot 的任务里写明"背后未覆盖分支数"；真实 gap 少于 K 时**显式降 K**并打印原因。

**动因**（audit 实测）：`as_slice` / `as_mut_slice` / `push` / `clear` 的 branch 是 0/0，
调用它们不会到达新代码，只是让数字从 0 变成 1——这是覆盖率剧场。LLM 被用在了
"选题"这一层，而选题本该由插桩数据决定。
断言：`guidances --print-plan` 输出里不再出现 0/0 函数，且每槽带未覆盖分支数。

## D10. 崩溃判定机械锚定（不交给 LLM）

**原实现**（M2）：崩溃只写 `Aborted + panic 位置`，不判定归属。
**本实现**：`faio_agents::triage` 把判定规则写死——必须 3 次同二进制同输入重放；
一次不崩或归一化栈顶不同 → `Flaky`；否则按 panic 表：契约站点/harness 源文件 →
`HarnessError`，表外 → `Candidate`。`Candidate` 的 repair 文本禁止"加 guard 吞掉"，
且必须保留复现命令；修复后自证 = `Measured && execs >= 1e4`。

**动因**：M5 有权判定"这是 harness 的错"，判错就会把真 bug 埋掉。
**诚实边界**：`LibraryBug` 也需要"已知契约表之外 + 可复现"，它**不是**"确认是库缺陷"，
只是"值得按库缺陷深挖"。栈顶归一化用线程 id/地址做粗粒度清洗，不解析符号。

## D11. Phase 1：三把尺子说真话（2026-11-09）

**背景**：验收测试工程师判定产品层未达标——guidance 靶点是 0 分支函数、消费是文本重合、
K 因 `PER_SLOT=350k` 恒为 1、`attribution.cov`(edges) / `elite.covered_branches`(branch sites)
/ `digest`(per-harness 站点) 三套数混用。

**本实现**：
- `PER_SLOT` 常量 → `per_slot_cost()`：读 `state/cost_ledger.jsonl` 的 p50，样本 <3 时回退 350k
  并记 `assumed=true`（报告里不假装精确）。
- guidance 方向数 `take(3)` → `take(max(k,3))`；
- `load_uncovered_apis` 排除 `branches_total==0`（0/0 函数不是可观测缺口）；
- `guidance_consumed` 主口径改为 `branches=+N/M`（目标函数 branches_covered 相对上一轮的增量），
  文本重合降级为 `prose=hit/total` 辅助字段；
- `k_actual` 只数新方向（精英槽不占 K），`k_effective` 与它同口径；
- `attribution.md` 的 `cov` 列改名 `edges`（**breaking**：edges 是 libFuzzer feature 数，
  不是 branch site，不能与 `elite.covered_branches` 直接比）。

**未做（Phase 2/3）**：Branch blocker 分类、Target/Blocker/SP 对象、method-targeted scope、
双层 fuzzer、oracle 契约、已知洞回放、换靶。Phase 1 不承诺 finding。
断言：`cargo test --workspace` 0 failed；复跑后 `k_actual==k_effective`；
`attribution.md` 表头为 `edges`；guidance target 的 `branches_total>0`。

## D12. Phase 2 补齐：预算 / 双层执行 / NoProgress / blocker 驱动 guidance（2026-11-09）

**本实现**：
- `faio-core/budget.rs`：`BudgetPlan` 纯算术（零 I/O）。全局层拿本轮 60%，SP 池 40%；
  `GLOBAL_FORK=8`；SP 上限 `2000 execs/s`、硬顶 20M；`is_enabled/sp_enabled` 显式。
  不变量：两层 corpus 绝不混用、SP 预算随 k 单调不增、切片秒数之和受本轮/剩余总预算约束、
  零预算零轮次返回禁用计划。断言：`cargo test -p faio-core`（8 条 budget 测试）。
- `faio-exec`：`CampaignSpec.fork/independent_corpus/max_execs`；`fuzz_argv` 是唯一 argv 构造点
  （`-fork=N` 只给共享全局层且 N>1；SP/独立 corpus 永不 `-fork`；`max_execs` 写成 `-runs=N`）。
  `faio-cli/campaign_runner.rs` 把 `CampaignPlan` 的三个字段原样转给执行层。
- 产品接线：`faio agent-round` 在 `--fuzz-secs >= 60` 时启用 `RoundConfig::with_budget(plan_budget(..))`，
  于是 `faio campaign` 每轮的全局层真用 `-fork=8`、SP 层用短预算；`<60s` 与所有单测仍走旧单层路径
  逐字节不变（`budget=None`）。
- `CompletionRule::NoProgress { epochs }`：progress = 本 agent 产物快照 `(mtime,len)` 变化
  或验证类工具成功；连续 N 个 epoch 无进展 → `SessionOutcome::NoProgress`（正常终止，不是失败/耗尽）。
- guidance 输入从裸 `ApiId` 列表改为 `Vec<Blocker>`：编译/早崩的 variant 携带具体原因，
  dedupe 按 `(target,kind)`、上限 50、`HarnessRejected` 优先；prompt 明写"上一轮为什么没打到"；
  确定性 3 文件契约（section-1 集合相等，2/3 只增补）不变。空 blocker 显式降级为全未覆盖池。

**诚实边界**：
- SP 的"独立 binary"目前复用各槽已有的 variant harness + 各自 corpus，没有为每个 SP 重新生成
  单独 harness；预算比例 60/40 与 2000 execs/s 是可调启发式，测试只断言不变量，不做机器标定。
- `faio campaign-set`/`repair` 直接构造 `CampaignSpec` 的地方仍用默认 `fork=0`；双层只在
  `faio campaign`→`agent-round` 路径生效。
- NoProgress 的进展判据继承 `ExitGate` 的 `(mtime,len)` 限制：同一 mtime tick 内等长重写可能漏判。

## D13. Phase 3 补齐：oracle 契约 / 归因分离 / 文档化 panic / 去重 / replay（2026-11-09）

**本实现**：
- `faio-agents/oracle.rs`：单一契约 `// ORACLE:<kind>` + canonical 断言消息；`OracleFailure`、
  `parse_oracle_failures`、`is_oracle_failure`、`markers_in_source`；兼容 Rust "panicked at 上一行、
  消息在下一行" 的位置继承。`render.rs` 仍用既有断言字符串，未跨界回接。
- `triage.rs`：`Verdict` 保持纯机械（3 次同栈 / anchor）；新增
  `Attribution{HarnessViolation|LibraryContract|Unknown}`（`serde(default)`，旧 JSON 可解析），
  oracle-assert → LibraryContract + OracleKind。
- `panic_table.rs`：只吸收 rustdoc `# Panics` 明确记载的站点；未文档化 → `UndocumentedPanic`
  （不吸收，作 contract-panic 候选）。真实 arrayvec 扫描：documented 1 条、undocumented 9 条
  （含 unsafe `set_len` 的 `assert!`）。**边界**：unsafe 前置条件不属于 `# Panics`，所以部分
  "调用方违约"的 panic 会落在 undocumented；verdict 仍机械，归因只作语义提示，不直接晋升。
- `findings`：硬证据白名单 = `sanitizer | contract-panic | oracle-assert`；`evidence_kind`
  兜底从旧 `contract-panic` 改为 `panic`（普通 panic 不再一律当硬证据）。
- 去重：复用 `faio_store::ledger::crash_signature`；`faio findings --dedupe` 幂等，重复项改名
  `.json.deduped` 保留审计；`faio findings` 每次也做维护性去重。
- `faio replay --crate --src --base --fix-commit --hours`：git 取 fix commit 的新增测试行 →
  字面量种子（启发式，≤128 个，按内容去重）→ `git archive` 父提交只读快照 → `cargo fuzz build`
  → 逐 seed `-runs=1` → `scenario_fingerprint`（有序 op 名归一）去重 → `replay/report.json`。
  hit 必须"crash 日志 + 可抽栈"，`evidence_kind="replay"`，**不写 confirmed**。

**诚实边界**：
- replay 命中会**额外**写 `<base>/crash_reports/harness_<id>_triage.{md,json}`（同一二进制、
  同一输入重放 3 次后才判定），因此 `faio findings --out <base> --dedupe` 能把它当正常 crash
  证据收录；report 里 `triage_written` 记实际落盘数。`findings/index.json` 的合并仍只在文件
  存在时发生（生产没有该文件，正常路径走 triage 落盘）。
- replay 的执行段（pre-fix 构建 + seed 重放）尚未端到端实跑；跑不起来会写 `runs=0` 与 reasons，
  不伪造命中。scenario 依赖 harness 打印 op 名，纯 libFuzzer 日志得到 0 个 scenario。
- oracle 契约没有回接 `render.rs`（渲染端仍用原字符串），因此"同一份契约"目前是解析侧单点，
  渲染侧是第二份字面量；后续改 render 时应对齐 `oracle::canonical_message`。

**断言**：`cargo test --workspace` 0 failed（本次 417 passed / 4 ignored），
`cargo clippy --workspace --all-targets` 0 error。

## D14. 首次 smoke 实测与两处修复（2026-11-09）

**怎么跑的**：`faio campaign --crate arrayvec --total-secs 420 --k 2 --fuzz-secs 60
--agent-epochs 16 --manager-epochs 14 --max-round-tokens 900000`，两轮实际完成，
合计 486,735 tokens；smallvec 同参数首轮因预算门槛被正确拒绝（见下）。

**跑出来的事实（全部来自落盘产物）**：
- 双层执行真的生效：`双层执行：全局层（共享 corpus） fork=8 secs=36`，
  随后 `SP 层（独立 corpus） k=2 secs=12 max_execs=24000`；`global_layer.json` 落盘。
- 每轮 2 路 harness 生成成功（每路 6–10 个 agent epoch），campaign 测量成功；
  `attribution.md` 有 edges/ft/corpus 与失败槽位分类。
- **coverage 全槽失败**：`llvm-cov export 失败`。根因不是 llvm-cov，而是 `rustfilt`
  不在 PATH：ff 从非登录 shell（`wsl -- bash script`）启动时 `~/.cargo/bin` 不在 PATH，
  管道最后一段 `rustfilt` 退出 127，整条 export 被判失败。
- `k_actual=1` 而 `k_effective=2`：首轮没有精英，slot 0 也是新方向，却被无条件排除。

**修复**：
1. `coverage_cmd::rustfilt_path()`：`RUSTFILT` 覆盖 → `$HOME/.cargo/bin/rustfilt` → PATH；
   缺失时降级为不 demangle 并显式 WARN（不再静默把整槽 coverage 判死）。
   修复后对 smoke-arr2/r1 重跑 `faio coverage`：固定分母 30 条分支站点，两路 9/30。
2. `k_actual`：只有存在精英槽（`FAIO_ELITE_HARNESS` 生效）时才排除 slot 0；首轮计入全部
   新方向，目标与 `k_effective` 同口径。
3. `send_agent_task` 增派活日志（stage/legal/allowed/失败原因），否则"子 agent 没跑"
   只能靠猜；smallvec 首轮失败正是靠它定位到"剩余预算 < 350000/路"。

**诚实边界**：
- 修复后**尚未重跑 campaign**，guidance 链路（coverage → 3 文件 → 下一轮注入）仍未在
  真实轮次里端到端验证；本轮只验证到"coverage 能产出分母"。
- `--max-round-tokens` 必须 ≥ 每路 harness 的实测/假设成本（首轮回退 350k/路）；低于门槛时
  orchestrator 会显式拒绝派活，这是有意行为，不是静默降 K。
- smoke 报告头写"轮数: 1"但实际跑了 2 轮（`--total-secs` 按每轮 fuzz+240s 估算，边界处
  多跑一轮），属报告口径小瑕疵，不影响产物。

## D15. 第二次 smoke：确定性 guidance 从 0 组到 2 组，仍差 1 组（2026-11-09）

**实测（smoke-arr4，606k tokens，两轮）**：
- coverage 本身已正常：R1 冻结 8 条 branch 站点，harness_0001 3/8；
- `deterministic_groups=2`（修复前是 0），但仍 <3 → 退回 LLM；
- LLM 两次都撞在 coverage stage 的 token/时间上限（141k/158k）或产出
  `guidance_llm_unverified_targets`（3 个 API 不在真实 API 面）→ 整轮仍 degraded；
- R2 `slot_guidance: none`，guidance 消费链路**仍未端到端验证**。

**本轮修复（orchestrator）**：
- `uncovered_specs`：每个 owner 先按 3 个切完整组；各 owner 的尾巴不再直接丢弃，
  按稳定顺序每 3 个合成一组（允许跨 owner）；尾巴不足 3 个时并入上一组——
  保证**每份 guidance 的 targets ≥ 3**（`guidance_text_ok` 的硬要求）。
- `blocked_direction_specs`：不再按 blocker 池单独分组（池子常是 2+2 跨 owner，会被
  "每组 ≥3" 打散成 0 组）。改为对全量 uncovered 做确定性分组，再把**含 blocker target
  的组排到最前**；空 blocker 时顺序与今天完全一致。

**诚实边界（结构性，不是 bug）**：
- "3 份确定性 guidance × 每份 ≥3 个 API 名" 需要至少 9 个 branch-bearing API。
  arrayvec 这轮 profile 只有 8 条 branch 站点，结构上凑不出 3 组；小 crate 必然退回 LLM。
- LLM 兜底受 coverage stage 预算限制，在 140k tokens 内写完 3 份合格 guidance 并不稳定；
  这是"小 crate + 低预算"的组合限制。smallvec（≥2000 站点）预期不受影响，但尚未验证。
- 要真正打通小 crate，需要产品决策（降低 complete 门槛 / 允许 2 份 guidance / 提高
  coverage stage token 预算），本轮不擅自改门槛。

## D16. 专家审查后的 P0 修复（2026-11-09）

三位专家（架构 / AppSec / 验收）对 smallvec-1 的审查结论：链路跑通但**不可放行**。
本轮只修 P0，且都配了回归测试。

**已修**：
1. **编译副本不变式（架构 F1）**：`tool_rust::expected_compiled` / `compiled_source_matches`
   成为 gate 与 compile sweep 的共同口径；sweep 的"新鲜"= 二进制不旧于源 **且** compiled
   副本等于工具生成物。根因不是 gate 太严，而是 agent 的 `build.sh` 可以旁路覆写
   `fuzz/fuzz_targets/`，而 mtime 短路让纠正机会永远关闭。gate 判据保持字节严格。
2. **witness 类型别名（架构 F2）**：`evolve::calls_owner_method` 增加
   `type Alias = Owner` 与 `let v: Alias` 的接收者解析；`v.insert_mut(...)` 不再因
   接收者被解析成别名而 0/3。方法名仍精确匹配，未放宽 owner 校验。
3. **token 账真实化（AppSec）**：`LlmClient/ToolLlm` 增加 `tokens_used()`（默认 0，
   OpenAi 客户端转发），`RoundReport` 新增 `tokens_budget_used` / `budget_limit`；
   Coverage 增强失败也计入 `llm_error`。此前报告 703,759，transcript 实为 901,498。
4. **硬证据收紧（AppSec）**：`HARD_EVIDENCE_KINDS` 移除 `contract-panic`（库帧 assert
   可能只是调用方违反前置条件）；删除裸 `"overflow"→sanitizer`（`capacity overflow`
   是 CapacityError 语义）；oracle-assert 只认结构化 `meta.oracle`，不再从 md 文案反推。
5. **replay 独立命名空间（AppSec）**：triage 证据写 `replay/triage/harness_<id>_<seed>_triage.*`，
   不再覆盖 campaign 的 `crash_reports/`；json 记录 `source=replay` / `pre_fix_commit` /
   seed / binary；findings/index 合并仍只写 `evidence_kind=replay`，不写 confirmed。
6. **隔离报告落盘（架构 F3/F4/F5）**：`admit_all` 对 Quarantined 报告 `gate/<id>.json`；
   witness_rejected 也写隔离报告；`gate_summary` 不再 `clear()` 吞掉 witness 记录；
   `check_cache` 只缓存 admitted（避免隔离报告在源码修好后仍被当缓存拒绝）。

**未修（P1，需产品决策/更大改动）**：
- `complete` 仍只要求 `measured>0 && guidances>=3`，未硬要求 `measured_variants>=2`、
  `k_admitted>=2`、guidance 消费非 unknown、`target_delta>0`；
- 并集覆盖未计算，"本轮最好 33/54"不等于并集；报告头的"轮数"仍是计划值；
- 首轮 `plan_direction_specs` 的 `want=k-1` 导致方向全是 `fallback-N`，coverage/blocker
  没有进入首轮派活；
- 小 crate（<9 个 branch-bearing API）仍凑不出 3 份确定性 guidance（D15）。
- guidance 消费检测在 campaign 失败时把"无 profile"渲染成 `prose=0/N`，需要三态
  （not_injected / unmeasurable / consumed=false）。

## D17. P0 修复后的复跑验证（2026-11-09）

**修复提交**：`06f1d8e`（gate 新鲜度、witness 别名、token 账、证据白名单、replay 命名空间、隔离落盘）。

**复跑**：`/home/wlk/runs/smallvec-1` 重试 R2（R1 完整跳过；总预算 900k，K=2，60s/轮）。

**结果（盘上产物）**：
- R2 `round_status=complete`、`reason=three_valid_guidances`；
- gate 4/4 `admitted(structural_ok)`，`r2/gate/0001..0004.{json,md}` 全部落盘（修复前 R2 是 0 admitted、无 gate 目录）；
- **首次拿到非 unknown 的 guidance 消费证据**：
  `guidance_consumed: harness_0002_s1_guidance.md=branches=+1/14 prose=7/14`
  （0004 槽注入了 s1，且 profile.json 存在，检测器不再把"无数据"渲染成 0）；
- `tokens_budget_used=450140 budget_limit=900000`（归属口径 `tokens=381789`，差额是 Seed/Coverage 未被 record 的部分）；
- findings 仍为 0；0002 槽崩在 `fuzz/fuzz_targets/harness_0002.rs:124`，triage=harness-error（不是 crate 缺陷）。

**复跑暴露的新问题（P1）**：
- 失败轮重试复用 `r2/harnesses/` 里的旧文件（0001/0002），与新一轮生成的 0003/0004 并存 →
  本轮 4 个 harness、`k_admitted=4` 但 `k=2`；重试应先清理 round 目录或按 round id 隔离。
- `complete` 仍允许 `measured_variants=0`（本轮 0004 `target_delta=0`），与专家 G1 要求不符；
- 并集覆盖未计算；首轮 `want=k-1` 仍导致 `fallback-N`；consumption 三态未实现。

## D18. 专家复审（ef45b20）后的 P0/P1 修复（2026-11-09）

三位专家复审 `0752de9..ef45b20` 后指出：P0 只闭合了一半，假 confirmed 通道仍在、
token 闸门与报告不同源、guidance 消费被高估、失败轮重试污染数据。本轮逐条修复：

**证据/晋升（AppSec F1/F2/F3/F4）**
- `findings_cmd` 删除 `hard_evidence` 的 md 文本兜底：晋升只由 `evidence_kind` 白名单决定；
  `library-bug` 也必须带硬证据（它只是一个 md 字符串，不能直通 confirmed）。
- `read_triage_meta` 删除 md 回退，只读结构化 JSON；campaign 的 triage JSON 补写
  `attribution_kind` / `attribution_reason` / `oracle` / `source=orchestrator`，
  `faio triage` 写 `source=triage-cmd`。
- sanitizer 证据要求 `source` 为结构化产者；无签名 md 里的 ASan 文本降级为 `panic`。
- `parse_harness_id` 白名单 `[A-Za-z0-9_-]{1,64}`，挡住 md 标题 `../` 穿越写盘。
- `bash` 工具拒绝操作 `crash_reports` / `findings/` / `gate/`（证据目录只由工具写）。

**token / 预算（架构 B2，AppSec B）**
- `seed_pass` 的 `Ok(run)` 也 `record`（此前成功分支被丢弃，68k 消耗不进账）。
- `round_budget_exhausted` 取 `max(spent_tokens, llm.tokens_used())`，闸门不再只看归属口径。
- `ReplayLlmClient` / `RecordLlmClient` 转发 `tokens_used()`。

**round 生命周期（架构 §2，验收 §3）**
- 失败轮重试前把旧 `rN/` 整体移到 `attempts/rN-<unix>/`（一轮 = 空输出目录）；
  从根上消除“旧 harness 被当成本轮产物”（smallvec R2 的 0001≡0003、k_admitted=4）。
- `build_plans` 对同源码槽位去重：只跑第一个，其余记 `empty_mutation`。
- `decide_round` 增加 `k_target/k_admitted/measured_variants`：`k_admitted>k` →
  `degraded(k_overflow)`；`k>=2 且 measured_variants==0` → `degraded(no_measured_variant)`。
  R2 那种 `measured_variants=0` 不再能 complete。

**度量诚实（验收 §1/§3）**
- `branch_gain` 基线改为“上一轮所有 profile 的逐函数最大值”；上一轮没有任何 profile →
  `branches=unknown`（不再把缺失父级当 0 伪造 `+1`）；非函数 token（`MAX_LEN` 等）不计入分母。
- guidance 消费三态：无 profile → `unmeasured`；target 无法解析 → `targets_unresolved`；
  正常才输出 `branches=+n/m prose=x/y`。

**gate（架构 F1/F3）**
- `Gate::admit` 改用 `tool_rust::expected_compiled`（与 compile sweep 同一份实现）。
- 新增 `Gate::persist`：覆盖前若 key 不同先 archive；admit_all/witness 的隔离报告都走它。

**仍未修（下一批）**：首轮 `want=k-1` 与全有或全无的 fallback；`FAIO_GATE_SMOKE` 默认关闭；
`catch_unwind` 挡不住 libFuzzer deadly signal；`#[track_caller]` panic 归属；replay/triage
没有读端；并集覆盖未计算；`fuzz/Cargo.toml` 未纳入 gate key；report.md 仍未汇总 68k 差额；
R1 是旧二进制产物，跨轮比较需标 baseline。

**断言**：`cargo test --workspace` 424 passed / 0 failed / 4 ignored；clippy 0 error。

## D19. 专家 P1 清单收尾（2026-11-09）

**首轮方向（架构 P1-2 / 验收 §1.4）**
- `plan_direction_specs` 新增 `has_elite`：有精英时 slot 0 不占方向（want=k-1），
  首轮 want=k，slot 0 也是新方向。
- 首轮 no-elite 分支改为逐槽取方向（`dir_specs.get(slot).unwrap_or(fallback)`），
  1 个真实方向 + 1 个 fallback 不再整体丢弃；测试断言首轮 k=2 全为 CoverageGap。

**smoke 默认开启（架构 F3 / 验收 T7）**
- `SmokeConfig` 默认 `Fast`（5s、min 1000 execs），`FAIO_GATE_SMOKE=off` 才关闭；
  `smoke` 字段不再允许 null 准入。
- `run_smoke` 的“测到了”判据改为 `execs.is_some()`（空 corpus 短跑没有 cov: 行），
  fake runner 也输出 final stats。

**并集覆盖与报告（验收 E6/E7）**
- `campaign_driver::union_coverage`：汇总本轮所有 profile 的 count>0 分支，
  与分母求交，写 `coverage/union.json`（inside/denominator_total/raw/out_of_denominator）。
- report.md 每轮增加 `覆盖(并集/分母)`、`tokens(归属)`、`tokens(预算)` 三列；
  合计增加预算列；“轮数”改读 manifest.rounds_completed（不再用计划轮数）。

**track_caller 归属（验收 T5）**
- 新增 `orchestrator::prefer_crate_frame`：panic 位置落在 `fuzz_targets/` 时优先用
  backtrace 的 crate 帧做 panic_table 分类，库前置条件 assert 不再被判成 HarnessCode。

**replay 读端（AppSec C1）**
- `faio findings` 汇总 `replay/triage/*.json` 的 candidate 到
  `findings/replay_candidates.json`，与 headline 完全隔离，不再产生孤儿证据。

**仍未做（需要协议/产品决策）**
- `catch_unwind` 在 fuzz 构建里无法吞掉 libFuzzer 的 deadly signal（smallvec 0002
  实测 12 execs 后 abort）；要么改 harness 契约（禁止 catch_unwind 吸收），要么改
  libFuzzer 驱动，不能只改文档。
- `fuzz/Cargo.toml` 尚未纳入 `ArtifactKey`（agent 改写 manifest 仍可绕过 gate）。
- R1 是旧二进制产物；跨轮比较需要显式 `baseline.binary_sha` 标注（未做）。

**断言**：`cargo test --workspace` 428 passed / 0 failed / 4 ignored；clippy 0 error。

## D20. 第二次专家复审（394f01c）后的修复（2026-11-09）

专家指出 394f01c 仍有 blocker；本轮按顺序修复能闭合的部分：

**轮次生命周期**
- `archive_attempt` 从 `if marker.is_file()` 内移到所有未 complete 轮：失败轮没有 marker，
  之前根本不会归档（smallvec R2 的 4 路污染正是这条路径）。
- 归档 rename 失败**不再删除**轮目录；只告警并保留证据（原实现会 remove_dir_all）。
- 非 complete（degraded）轮写完 marker 后直接 `Err` 停止进化链，坏 lineage 不再传到下一轮。

**complete 门槛死锁**
- `no_measured_variant` 改用 `k_actual`（本轮计划出的新方向数），不再用请求 K：
  K 被预算钳到 1 的精英轮没有变体，旧条件会每轮 degraded → 重跑 → 永久活锁。
  新增 `elite_only_round_is_not_no_measured_variant` 回归测试。

**smoke（默认 Fast 的副作用）**
- smoke 期崩溃**不再隔离槽位**：崩溃是证据，交给 campaign/triage 判；
  artifact 复制到 `<round>/crash_reports/smoke/`，不再静默消失。
- `too_slow`（5s/1000 execs）不再判失败，只记录 reason；`stats_present` 仍只看 execs。

**证据与度量**
- ASan 的真实锚点优先用 crate 帧（此前用 `message[..120]`，`anchor_in_src` 永远 false，
  真 ASan 反而无法 confirmed）。
- `--injected` 也必须带硬证据，不能再靠 CLI 开关把任意 candidate 升成 confirmed-injected。
- `sum_round_tokens` 计入 `attempts/*` 的报告；预算合计缺轮时显式标注“N 轮缺预算字段”，
  不再输出“预算 < 归属”的自相矛盾数字。
- `findings` 的 replay 读端在 `--out rN` 时回退到 `<base>/replay/triage`。

**仍未修（需要更大改动/产品决策，已记录）**
- 结构化 triage JSON 仍是 agent 可写目录里的自声明 `source`；bash 子串拦截可被
  拼接/glob/harness 运行时写盘绕过。真正关闭需要把证据写进 agent 不可写目录，或
  在 findings 侧重放到 gate 校验过的二进制。
- `fuzz/Cargo.toml` 未纳入 ArtifactKey；`policy_hash` 仍硬编码 `smoke=none`。
- `catch_unwind` 仍挡不住 libFuzzer deadly signal（需 harness 契约或驱动层改动）。
- R1 旧二进制基线未标注；report 无离线重写入口。
- replay candidates 未去重、只收 candidate；union 未披露参与槽位数。

**断言**：`cargo test --workspace` 429 passed / 0 failed / 4 ignored；clippy 0 error。

## D21. 第三次专家复审（d4f4a84 + smallvec-2）后的修复（2026-11-10）

专家确认：R1 数字真实但语义被高估；R2 是**纯函数活锁**；并实测出一条仍可伪造 confirmed 的
`oracle` JSON 通道。本轮按优先级修复：

**repair 活锁（架构 B1）**
- 新增 `Stage::DegradedTerminal`（`legal_actions=[]`、`round_complete=true`）。
- `RoundInputs.repair_attempts` 来自 `campaign_attempts`（每次 campaign-set +1）：
  第一次 `no_measured_variant` → `RepairPending`；修完仍无产出 → `DegradedTerminal`。
- `round_failed()` 增加兜底：已跑 ≥2 次 campaign-set 且 `measured_variants==0` 即止损，
  不再让 Manager 派活到底。
- witness 拒绝进入 `repair_failures`、`BlockedVariant` 与 gate 理由（含 targets 摘要）；
  同一 id 第 2 次被拒即 drop。此前它只做过滤，三振机制对其永不生效。

**超时与脏目录（架构/验收）**
- campaign_driver 在 agent-round 超时/看门狗时写 `round_verdict.json(status=timeout,
  marker_eligible=false)`，不再只有 report 里一行 null。
- `archive_attempt` 返回 None 且轮目录仍存在 → 直接失败，拒绝在旧 harness 冒充新产物的
  脏目录上继续。

**证据（AppSec）**
- `oracle-assert` 必须同时有结构化 `source`；无 source 的 `"oracle"` 键不再晋升。
  这关掉专家实测的“一行 JSON 直接 confirmed”最便宜通道。真正关闭仍需证据目录隔离或
  findings 重放自证（未做，见下）。

**报告**
- `tokens(归属)` 列改用 `tokens_attributed`（此前与预算列重复，都是 `tokens`）。
- smoke 的 `too_slow` 只写 `soft_fails`，不再作为隔离理由。

**仍未做（需下一批）**
- witness 靶点可达性：guidance 第 1 节里的私有方法（如 `extend_fallback`）仍会成为靶点，
  导致合规变体在原理上无法 3/3；本轮只保证拒绝后不再活锁。
- 证据目录仍 agent 可写；`source` 仍是自声明，findings 重放自证未实现。
- `global_layer.json` 的 execs=0、R1 旧二进制基线、smoke 崩溃是否隔离的口径未统一。

**断言**：`cargo test --workspace` 430 passed / 0 failed / 4 ignored；clippy 0 error。

## D22. witness 靶点可达性（B2）（2026-11-10）

**问题**：guidance 第 1 节的 API 组里可能包含**私有方法**（smallvec 的 `extend_fallback`），
调用方在 harness 里根本打不到；witness 却按 3/3 要求，合规变体被永久拒绝，R2 永远
`measured_variants=0`。

**实现**：
- `declared_private_methods(src_root, api_words)` 扫描源码里 `fn <name>` 且不在公开 API 面
  的名字集合（只认“确实声明但私有”，guidance 里凭空写的名字仍保留，让 witness 正常失败）。
- `reachable_spec(spec, private)` 从 witness 的 targets/anti_targets 中剔除私有方法。
- witness 只用滤后的 spec；`targets` 为空 → 记 `no_public_targets` 并放行（既不判通过也不拒绝），
  其余情况仍要求“所有可达目标都被调用”，并在 summary 里带 `reachable=x/y`。
- 新增单测：`witness_targets_are_limited_to_public_api`。

**边界**：只按方法名剥离；同名公开/私有方法会一并保留，属可接受的保守偏差。

## D23. 无精英时 slot 0 的增量口径（2026-11-10）

**漏洞**：有精英时 slot 0 是字节复制，跳过 witness/target_delta 是对的；但**首轮/无精英**
时 slot 0 也是新方向，旧代码仍用 `slot > 0` 过滤 → slot 0 没有 `target_delta` 记录，
`measured_variants` 的 `cov_ok` 默认 true，等于给 slot 0“免检通过”。smallvec-2 R2 的
`measured_variants=1` 就是这么来的。

**修复**：
- `should_track_delta(slot, has_elite)`：`slot>0 || !has_elite`；delta 计算循环改用该判据。
- 无精英时基线取**上一轮所有 profile 的逐函数 covered 最大值**（`prev_round_func_cov`），
  不再因找不到精英而把 before 当 0。
- 没有 `profile.json` 的槽不写 delta（无证据 ≠ 增量 0），避免把无测量误判成“零产出”。
- 单测：`slot_zero_tracks_delta_only_without_elite`。

**影响**：首轮/无精英轮里 slot 0 若真的没有新分支覆盖，`measured_variants` 会降为 0，
该轮将按 `no_measured_variant` 收尾，而不是虚报 complete。

## D24. 专家复审后的诚实性修复（2026-11-10）

第三轮专家复审结论：D23 的 slot0 修复“写对了但拿不到数据”，并且从“误否决”翻成
“默认放行”；精英选择会用低覆盖个体顶掉高覆盖现任；报告 token 合计混用预算列；
证据链仍可被 agent 可写的 triage 文本伪造。按专家给出的最小修复顺序处理：

**1. delta 时机与三态（R1/R2）**
- `refresh_target_deltas()` 移到 coverage 之后（`run_coverage` 里 `ensure_coverage_digest`
  成功之后），并在 campaign-set 结束时先记 `unknown`。
- 落盘 `state/variant_checks.json`：`pass` / `fail` / `unknown` / `elite`。
  `measured_variants` 只数 `pass`；缺 profile、缺基线一律 `unknown`，绝不再
  `unwrap_or(true)` 默认放行。
- `decide_round` 先判 `coverage_attempted` 再判变体，避免 Manager 在
  RepairPending 里空转、永远到不了覆盖阶段。
- repair 重跑产生新 fuzzer id 时，`ensure_coverage_digest(force=true)` 用本轮冻结
  分母重算全部 profile，新槽不再永远 unknown。

**2. 站点级增量（R5）**
- `ApiId::branch_sites` 是 guidance 要打的具体分支 `src/...:line:col`；
  delta 改为“这些站点从 count=0 变成 count>0 的个数”，只有没有站点信息的 target
  才退回函数级 `branches_covered`。smallvec 的 `append`/`push`/`truncate` 等包装
  函数 `branches_total=0`，函数级口径会把“真打到了”误判成 0。

**3. 精英 ratchet（R3）**
- `select_elite`：候选总命中 `< 现任` 时一律保留现任（`coverage_regression=true`，
  lineage 记 `covered_old/covered_new/novelty/reason`）。上一版先比 novelty，
  30 命中 novelty=10 的候选顶掉了 42 命中的现任，冻结站点丢 12 个。

**4. complete 门槛（R4）**
- 纯精英轮（`k_actual==0 && k_target>1`）不再 complete → `elite_only_no_variant`。
- 有上一轮 guidance 时，complete 需要分支增益 `>0`；`0` → `zero_guidance_gain`，
  `unknown` → `guidance_gain_unmeasured`。只有显式 `FAIO_ALLOW_ZERO_GAIN=1` 才放行。

**5. 证据自证（R5/P0）**
- `findings` 不再相信 `crash_reports/*.md` 的结论：本进程读 gate 记录的
  `binary_sha256`，校验 `fuzzers/fuzzer_<id>/harness_<id>` 的 sha 一致后，
  用 crash artifact 重放 **3 次**，自己取 Rust panic / sanitizer frame 作为锚点，
  自己从输出判定 `sanitizer` / `oracle-assert` / `panic`。
- 任一环节缺失（无 gate、sha 不符、0 字节输入、重放非崩溃、栈顶不一致）→ 不晋升。
- `bash` 的 `cwd` 解析后落在 `crash_reports/`、`findings/`、`gate/` 内直接拒绝，
  封死“cd 进证据目录再 `echo > x`”的子串绕过。

**6. 报告口径（R6）**
- 合计 tokens 用 `tokens_attributed`（预算列不再冒充归属）；归档 attempts 的成本
  单列并给出“含 attempts 总成本”。
- triage 三态由产物判定：`none` / `untriaged` / `done(N)`。
- 新增“不同程序数 / 槽位数”（同二进制重复槽位合并）与“累计并集”（跨轮，和逐轮
  并集分开写）。
- `--crate-version` 缺省时从源树 `Cargo.toml` 读 `package.version`，不再让真实
  confirmed 卡在 `unknown`。
- `parse_execs` 支持 `-fork=N` 的 `#<execs>:` 进度行，`global_layer.json` 不再把
  2100 万次执行记成 0。

**未完成（明确记账）**：guidance 消费仍是函数级 `branches_covered` 差值（站点级
需要把 guidance 的 API 名重新映射到 branch_sites，留待下一轮）；证据目录没有迁出
agent 可写区，安全性依赖 findings 的自证重放。

**验证**：`cargo test --workspace` 441 passed / 0 failed；`cargo clippy --workspace
--all-targets` 0 error。新增单测覆盖：delta 三态（unknown/pass/fail）、站点匹配、
自证重放（gate sha 不符必须拒绝）、triage 三态、crate 版本回退、zero-gain 门槛。

**补充（同日实测）**：首轮没有上一轮 guidance，生成的 fallback 方向根本没有 target
（`DirectionSpec.targets` 为空），结构上算不出分支增量。因此首轮这类槽位显式记为
`bootstrap`（`reason=bootstrap_no_targets`），报告单列“首轮 bootstrap”，不伪装成
`pass`；第二轮起再出现无 target 方向记 `unknown`，不计数。另：`read_func_cov` /
`read_func_calls` 对同名泛型实例取**最大值**（旧实现 last-wins，占位实例 count=0
会把真实覆盖盖掉）。

**实测（smallvec-3，2 轮）**：R1 `complete`（2 个 bootstrap 变体，33/49，tokens
归属 871,204）；R2 唯一变体 witness `targets=0/3` 被拒 → `measured_variants=0` →
`no_measured_variant_after_repair`，链停在 R2（degraded）。报告：轮数 2（complete 1）、
有效变体列 R2=0、累计并集 33/49、归档 attempts 379,900、总成本 1,785,612、
`global_layer.json` execs=16,535,151（此前记 0）、crate 版本 2.0.0-beta.4。

## D25. 第三轮专家复审后的信任边界与准入改造（2026-11-10）

七位专家（Reality Checker / Code Reviewer / AppSec / Rust Refactoring / Architect /
Test Results / Prompt Engineer）只读复审，结论：**方向偏在目标函数**——连续三轮在修
记账诚实性，而 R2 停链是 witness 假阴性 + repair off-by-one，不是 agent 不听话。
采纳并落地：

**1. 确定性 bug**
- `repair_attempts = campaign_attempts - 1`（此前首次评估就是 1，RepairPending 永不可达）。
- `run_coverage` 的“本轮已试过”早退路径恢复 `coverage_attempted`（否则 repair 后
  latch=false → CoveragePending 活锁），并同步复位 `coverage_degraded`。
- `anchor_path_in_src` 相对锚点先 `src.join(file)` 再 canonicalize（此前相对锚点恒 false）。

**2. witness 从准入降级为标注**
- 所有编译通过 + 结构准入的变体都进 campaign；witness 只写标注，不再 quarantine/
  repair_failures。方向依从性在 coverage 之后用 profile 的 branch site 实测，
  写入 `variant_checks.adherence`（hit/total），与 delta 分开。
- 匹配器补：别名 RHS 带完整路径（`type V = crate::Type<..>`）、别名限定静态调用
  `SV4::from(..)`、UFCS `<SV4 as Trait>::from(..)`、无类型注解的 `let g = SV4::new()`
  接收者。归档 R2 变体复算从 0/3 变 3/3，证明此前是假阴性。
- prompt：target 契约置顶、可识别写法、exit 自检表、去掉“只能使用 API 子集”的冲突指令。

**3. 证据链（P0）**
- `findings` 默认用 **gdb 真实故障验证**：断点 `rust_begin_unwind` /
  `core::panicking::panic_fmt` / `__asan::ReportGenericError` / `rbreak ^__ubsan_handle_`，
  只从 gdb `bt` 的第一个 crate 源码帧取锚点。打印假 ASan 后 abort 的 harness 没有
  crate 帧，必被拒；`text` 模式只能产 candidate，不能晋升。
- gate 绑定：gate 的 `source_sha256` 必须等于当前 harness 源码 sha，`binary_sha256`
  必须等于 `fuzzers/fuzzer_<id>/harness_<id>`；账本 `commit` 若是 `src-sha256:...`，
  必须等于本次 `--src` 的内容 sha（挡住 patch 工作副本）。
- findings 每次先作废 `findings/*.json` 再从 gate+重放重建（挡住预置账本）；证据目录
  为符号链接直接拒绝；confirmed 的 trigger sha/字节数每次复算。
- bash 对 `gate/ findings/ crash_reports/` 做执行前后快照，改动即回滚并拒绝（子串黑名单
  可被变量拼接/符号链接绕过）。
- gdb 测试：真实 panic / 真实 ASan 通过，打印假 ASan + abort、假 panic + exit 均被拒。

**4. 指标与进化**
- 首轮 bootstrap 不再计入 `measured_variants`；单列 `bootstrap_variants`，complete 理由
  为 `bootstrap_round`；bootstrap 必须有实测证据（coverage>0 或 profile 非空）且无基线。
- `round_report.json` 成为机器可读事实源，driver/findings 优先读 JSON；triage 三态
  `none / untriaged / done(a/b)`；union 无 profile 写 null；累计并集找第一个有分母的轮；
  attempts 缺测时不给“伪完整合计”；总预算用 budget 口径。
- 方向池：driver 把此前所有轮未消费的 guidance 带入，orchestrator 用
  `state/guidance_used.json` 过滤并在消费后记账；单轮 0 产出不再立即终止，
  连续 ≤2 轮 degraded 后继续下一轮（marker 记 `continued=true`，续跑不重做）。
- `read_func_cov` / `read_func_calls` / `branch_gain` 对同名泛型实例取 max（不再 last-wins）。

**边界（未完成，明确记账）**
- 证据目录仍在 agent 可写文件系统内；安全锚点是 gdb 真实栈帧 + gate/源码/源树 sha，
  不是 OS 隔离。无 gdb 的机器上 confirmed 会全部停在 candidate（fail closed）。
- oracle-assert 的 harness 断言在 fuzz_targets 帧里，gdb 取不到 crate 帧 → 真实 oracle
  发现目前也停在 candidate；语义 oracle / unsafe 不变式方向（专家 P2）尚未实现。
- 尚无一条真实 confirmed 走通全链；下一里程碑是用注入靶/真实 crate 做正负对照。

**D25 实测（smallvec-4，2026-11-10）**
- R1：`bootstrap_round`，2 个 bootstrap、`measured_variants=0`、覆盖 13；不再虚报有效变体。
- R2：**首个真实 pass 变体**：`variant_checks 0002=pass(target_delta=2)`，
  `adherence=2/3`（witness 静态仍判 1/2，两者不一致正好证明 witness 只能做标注），
  `guidance_consumed branches=+6/5`，`measured_variants=1`，`round_status=complete`，
  精英 13→33（+21）。这正是专家要求的“非 bootstrap 有效变体”证据。
- R3：变体 0002 `fail(target_delta=0)`、adherence 2/3 → RepairPending；repair 的
  Harness 会话在 14 分钟内没有任何 epoch 日志（LLM 请求挂起），为避免继续烧 token
  人工终止。campaign 级 1800s 超时未到，说明**单次 LLM 请求缺独立超时**，是新的
  P1（不是本轮改动引入）。R3 无 verdict/marker，重跑会归档重做。

**本轮结论**：证据链正负对照通过（真实 ASan confirmed；假 ASan+abort、假 panic+exit、
预置 findings 全部被拒），准入不再误杀真实变体，R2 首次产出可复核的 delta>0。
仍缺：一条真实 confirmed（本轮无 crash）；oracle/unsafe 方向；LLM 单请求超时。

