# FUZZ-ALL-IN-ONE 系统 README（源码级）

> **这份文档是什么**：对 `/home/wlk/fuzz-all-in-one`（Rust workspace，8 个 crate）的源码级系统说明，目标是让新人在一次阅读后建立可操作的mental model：系统做什么、代码怎么分层、一条 `faio campaign` 从入口到漏洞报告的完整代码路径、每个参数/env 旋钮的真实默认值与影响面、以及今天实测踩到的坑。
>
> **证据约定**：所有关键结论后面都带 `文件路径:行号`（行号对应当前工作树）。凡是我没有读到直接证据的地方，一律标注 **未验证**，不做推断。
>
> **快照声明（2026-11-27）**：本文写于 2026-11-25，是当时的源码级快照。此后代码新增了日志写端上限（`faio-core::logbudget` / `faio-exec::logsink`）、构建失败回炉、Builder 早验证/预算检查点、机器解析 fail-closed 等机制；规模也从 75,588 行增长到 **93,412 行（121 个文件）**。**最新的项目总览见 `docs/PROJECT-OVERVIEW.md`**；本文未逐节重写，涉及具体实现时以当前工作树为准。
>
> **与根 `README.md` 的关系**：根目录 `README.md` 只有 121 行，偏"项目简介"；本文是重建写的系统文档，放在 `docs/README-system.md`，**没有改动根 `README.md`**。
>
> **本次实际读过的源码**（其余标为未读，见 §8）：`Cargo.toml`、8 个 `crates/*/Cargo.toml`、8 个 `crates/*/src/lib.rs`、`faio-cli/src/main.rs`、`faio-cli/src/campaign_driver.rs`（前 1440 行 + 点查）、`faio-cli/src/campaign_runner.rs`、`faio-cli/src/coverage_cmd.rs`（覆盖率主流程段）、`faio-cli/src/coverage_c.rs`（compile_commands 段 + 回放脚本段）、`faio-cli/src/triage_cmd.rs`（输出段）、`faio-cli/src/findings_cmd.rs`（点查）、`faio-cli/src/findings_report.rs`（点查）、`faio-exec/src/campaign_set.rs`（1–720、960–1700、1780–1850）、`faio-exec/src/executor.rs`（点查）、`faio-exec/src/lib.rs`、`faio-core/src/budget.rs`、`faio-core/src/state.rs`、`faio-agents/src/orchestrator.rs`（点查约 1800 行）、`faio-agents/src/dispatch.rs`、`faio-agents/src/manager.rs`（drive 段）、`faio-agents/src/gate.rs`（89–330、545–615）、`faio-agents/src/seed.rs`（点查）、`faio-agents/src/evolve.rs`（头部 + 点查）、`faio-agents/src/sp_lifecycle.rs`（全文）、`faio-agents/src/environment.rs`（头部）、`faio-agents/src/focus.rs`（头部）、`faio-agents/src/link_resolve.rs`（nm 段）、`faio-agents/src/build_heal.rs`（点查）、`faio-agents/src/c_tool.rs`（140–220）、`faio-llm/src/openai.rs`（25–95）。
>
> 规模参考：`find crates -name '*.rs' | xargs wc -l` （写本文时）合计 **75,588 行**；**当前（2026-11-27）为 93,412 行 / 121 个文件**。最大的文件是 `crates/faio-agents/src/orchestrator.rs`（写本文时 15,763 行，当前 18,898 行）、`crates/faio-cli/src/campaign_driver.rs`（4,317 → 5,382 行）、`crates/faio-agents/src/evolve.rs`（3,129 → 3,318 行）。

---

## 1. 系统目标

**一句话**：FUZZ-ALL-IN-ONE 是一个面向真实开源库（Rust crate 与 C/C++ 项目）的**并行 fuzz 编排器**——用 LLM 生成/进化 harness，用 libFuzzer 做真实执行，用覆盖率（边/branch）做反馈，把"跑出来的崩溃"经过机械确认、归因、账本化，最终产出可复现的漏洞报告。

三条腿分别落在代码里：

1. **LLM 生成 harness**：Manager 会话（LLM）派 `harness` 子任务，一次扇出 K 路独立会话，各写各的 harness 并自己编译（`crates/faio-agents/src/orchestrator.rs:1-10`，`orchestrator.rs:11280-11371`）。
2. **libFuzzer 真实执行**：K 路 campaign 各起 1 个进程、各用独立 corpus，失败互不影响；硬上限 12 路（`crates/faio-exec/src/campaign_set.rs:1-17`、`campaign_set.rs:29`、`campaign_set.rs:424-435`）。
3. **覆盖率反馈**：`faio coverage` 把 corpus 变成六级覆盖档案 + 冻结分母，缺口（`Gap`）回到下一轮的 guidance/harness（`crates/faio-cov/src/lib.rs:1-13`、`crates/faio-cli/src/coverage_cmd.rs:1-12`）。

"目标挖真实漏洞"不是口号，而是**账本纪律**：只有 15 个字段全齐的发现才允许写进 `findings/`，缺一个就进 `near_misses/`（`crates/faio-agents/src/findings.rs:1-17`、`findings.rs:471-527`）；`confirmed` 还必须有机械证据门（sanitizer / oracle-assert / 显式开启的 DoS 或算术溢出，`findings.rs:77-120`、`crates/faio-cli/src/findings_cmd.rs:390-424`）。

---

## 2. 源码框架

### 2.1 Workspace 视图

`Cargo.toml:1-12` 定义 8 个 member：`faio-core`、`faio-store`、`faio-exec`、`faio-cov`、`faio-llm`、`faio-agents`、`faio`、`faio-testkit`。所有跨 crate 依赖都是 path 依赖（`Cargo.toml:20-27`）。

```
faio-cli  ──┬─> faio-agents ──> faio-core
          ├─> faio-exec   ──> faio-core
          ├─> faio-store  ──> faio-core
          ├─> faio-cov    ──> faio-core
          └─> faio-llm    ──> faio-core
faio-testkit ──> faio-core + faio-store + faio-exec + faio-cov + faio-llm（确定性替身，供测试）
```

### 2.2 每个 crate 的职责与硬约束

| Crate | 职责（一句话） | 硬约束 / 证据 |
|---|---|---|
| `faio-core` | 领域类型、契约（trait）、状态机、预算算术 | "本 crate 零 I/O、不依赖 tokio"（`crates/faio-core/src/lib.rs:1-4`），Cargo 依赖表里没有 tokio（`crates/faio-core/Cargo.toml:7-13`）。**例外**：`budget.rs` 的 `adaptive_fork()` 读 `/proc/meminfo`（`crates/faio-core/src/budget.rs:53-72`，具体在 `:58`）——与"零 I/O"的表述不一致，属实现层例外（未见注释说明是否被接受，**未验证**其合规性）。 |
| `faio-store` | 磁盘状态层：目录布局、原子写、`COMMIT` 标记、resume | "本 crate 是唯一允许写状态目录的地方"（`crates/faio-store/src/lib.rs:3`）；原子写 `tmp → fsync → rename → fsync(dir)`（`lib.rs:8`）；一轮产物写完最后写 `COMMIT`（`lib.rs:8`）；没有 `COMMIT` 的轮次整目录丢弃（`lib.rs:9`）；本层不加锁（`lib.rs:19-23`）。`RunStore::begin_round` 已提交检查（`crates/faio-store/src/store.rs:121`）。 |
| `faio-exec` | **唯一允许启动子进程**的层：进程归一化、编译池/fuzz 池、K 路 campaign | "faio-exec — FUZZ-ALL-IN-ONE 中唯一允许启动子进程的层"（`crates/faio-exec/src/lib.rs:1`）；绝不用 PTY（`:14`）；Unix `process_group(0)` + SIGTERM 5s 后 SIGKILL + `wait()`（`:16-17`）；编译池 8 / fuzz 池 16（`:7-8`）；`kill_on_drop(true)`（`:18`）；lib 代码禁 `unwrap/expect/panic!`（`:19-20`）。 |
| `faio-cov` | 覆盖率解析、快照归一化、缺口打分（纯计算） | "只做纯计算：不启动子进程、不访问网络、不写磁盘"（`crates/faio-cov/src/lib.rs:3`）；畸形输入不 panic（`:9-12`）；缺口排序必须确定性（`:10-11`）。 |
| `faio-llm` | OpenAI 兼容 `/chat/completions` 客户端 + 回放/录制 | 三种实现都满足 `LlmClient`（`crates/faio-llm/src/lib.rs:3-10`）；API key 只在内存、`Debug` 打 `<redacted>`（`:12-13`，实现见 `crates/faio-llm/src/openai.rs:56-68`）；默认 120s 注释但常量 90s（`openai.rs:24-36`，见 §7 备注）。 |
| `faio-agents` | 轮次编排、确定性判定表、gate、triage、findings、seed/evolve、harness 模板 | 设计上"只依赖 `faio-core` 的契约类型与 trait，不 import `faio-store`/`faio-exec`/`faio-cov`/`faio-llm` 的具体类型"（`crates/faio-agents/src/lib.rs:4-5`）；判定表与渲染是纯函数（`:6`）。**事实校正**：`crates/faio-agents/Cargo.toml:13` 确实依赖了 `faio-cov`（注释解释为方向有效性判定需要 `CoverageProfile`，`Cargo.toml:12`），所以"不依赖 faio-cov"指的是不使用其 I/O/执行实现——读代码时以 Cargo 依赖为准。 |
| `faio` | 唯一集成层：参数解析、装配真实实现、子命令 | 24 个模块（`crates/faio-cli/src/main.rs:24-47`）；`Command` 枚举共 **15 个子命令**（`main.rs:76-108`：run/resume/status/agent-round/campaign-set/coverage/guidances/panic-table/findings/minimize/campaign/report/triage/repair/replay），`main()` 逐个分发（`main.rs:403-481`）；错误统一走 stderr 且退出码非零（`main.rs:482-489`）。 |
| `faio-testkit` | 四个 seam 的纯内存替身 + N 轮编排 helper | "纯内存、零 I/O、可复现"（`crates/faio-testkit/src/lib.rs:1-18`）；不读系统时间/环境变量/随机（`:11-16`）。 |

### 2.3 关键模块一句话

| 模块 | 文件 | 一句话职责（含入口行） |
|---|---|---|
| `orchestrator` | `crates/faio-agents/src/orchestrator.rs`（写本文时 15,763 行 / 当前 18,898 行） | 一轮的完整编排：阶段机 `Stage`（`:40-81`）、单点判定 `decide_round`（`:273-448`）、RoundDispatcher（`:1017`）、`run_round`（`:5106`）、K 路 campaign-set（`:10011`）、双层预算执行（`:9892-10009`）。 |
| `manager` | `crates/faio-agents/src/manager.rs` | 七阶段循环骨架：读状态→`decide`→执行阶段→落进度，直到 `Done`；`MAX_STEPS_PER_ROUND = 64`（`:35`），入口 `drive`（`:308`）。 |
| `dispatch` | `crates/faio-agents/src/dispatch.rs` | 确定性判定表 `decide`（`:135`），纯函数、零 I/O、优先级固定（`:1-20`）。 |
| `session` | `crates/faio-agents/src/session.rs`（2,431 行） | `AgentSession`：独立历史 + function calling + **exit 可被拒绝**（`:1-10`）；token 到 80% 注入紧急提醒、100% 强停（`:9`、`:459`、`:896`）。 |
| `gate` | `crates/faio-agents/src/gate.rs` | 准入单一咽喉：`gate/<id>.json`（`:89-160`）、key=源码+二进制+seeds+协议+策略（`:232-251`）、`admit`（`:252`）、`verify_plan`（`:411`）、smoke（`:545-615`、`:894`）。 |
| `campaign_set` | `crates/faio-exec/src/campaign_set.rs`（2,713 行） | K 个 harness 各跑 1 次 campaign，各自独立 corpus、各自判 plateau（`:1-17`）；切片数学（`:1225-1320`）、续跑（`:1350-1418`）、崩溃确认（`:1033-1145`）、收敛判据 v2（`:230-319`）。 |
| `triage` | `crates/faio-agents/src/triage.rs`（2,168 行） | 崩溃三分类 `HarnessError` / `LibraryBug` / `Flaky` + `Candidate`，每条判定机械锚定（`:1-18`），入口 `triage`（`:231`）/`triage_with`（`:245`）。 |
| `findings` | `crates/faio-agents/src/findings.rs` | finding 账本：15 字段缺一不可（`:1-17`），写入 `findings/` 或 `near_misses/`（`:471-527`）。 |
| `seed` | `crates/faio-agents/src/seed.rs`（1,298 行） | 确定性 Seed/Dictionary（`:1-6`）、种子验收（`:523`、`:979`）、跨轮种子池（`:615-840`）、语料压缩（`:861`）。 |
| `evolve` | `crates/faio-agents/src/evolve.rs`（3,129 行） | 精英保留 + 定向补丁 + 选择：方向规划 `plan_variants`（`:674`）、源码级 witness gate（`:1845`）、精英行保留（`:890`）。 |
| `focus` | `crates/faio-agents/src/focus.rs` | 从 `NEWS/ChangeLog/SECURITY.md` 机械提取历史脆弱区，注入轮次目标（`:1-12`、`derive` `:42`）。 |
| `sp_lifecycle` | `crates/faio-agents/src/sp_lifecycle.rs`（69 行） | SP 生命周期状态机：零 IO 的确定性转移 `next`（`:17-31`），非法事件保持原状态（`:15-16`）。 |
| `campaign` | `crates/faio-agents/src/campaign.rs` | 并发 campaign 的**缝**：faio-agents 不依赖 faio-exec，执行由集成层注入（`:1-6`）。 |
| `campaign_runner` | `crates/faio-cli/src/campaign_runner.rs` | 把 `CampaignPlan` 翻成 `faio_exec::campaign_set`：**二次准入** + 空输入探针（`:26-116`）、死槽识别（`:159-180`）。 |
| `campaign_driver` | `crates/faio-cli/src/campaign_driver.rs`（4,317 行） | `faio campaign` 多轮驱动：`rN` 目录、guidance 前递、冻结分母、断点续跑、进化选择（`:1-15`）。 |
| `environment` | `crates/faio-agents/src/environment.rs` | 目录门控：每个 agent 只能写自己的顶层目录（`:22-32`），固定布局 `LAYOUT`（`:50-58`）。 |
| `lang` | `crates/faio-agents/src/lang.rs` | 语言专用工具工厂（第二个接缝）+ harness 文件命名/列举（`:29-230`）。 |
| `coverage_cmd` / `coverage_c` | `crates/faio-cli/src/coverage_cmd.rs`（519 行）/ `coverage_c.rs`（1,376 行） | `faio coverage`：Rust 走 `cargo fuzz coverage`，C 走 `compile_commands.json` 逐 TU 重建 + llvm-profdata/cov 回放；冻结 crate 级分母。 |
| `build_heal` / `link_resolve` | `crates/faio-agents/src/build_heal.rs`（1,762 行）/ `link_resolve.rs` | 构建自愈（FORTIFY 撞名、脚本自检段、补链接库）与 `undefined reference` → 库解析。 |

---

## 3. 完整流程

### 3.1 顶层：`faio campaign` 是唯一产品入口

`faio campaign` 解析参数 → 合并 preset → 抢 `.faio.lock` → 调 `campaign_driver::run` → 结束时补一份人读报告（`crates/faio-cli/src/main.rs:494-585`）。

关键行为（全部在 `crates/faio-cli/src/campaign_driver.rs`）：

1. **轮数口径唯一**：`planned_rounds = total_secs / (fuzz_secs + 240)`，下限 1、上限 1000（`:52-61`；CLI 侧注释明确"历史 bug 是循环守卫另外按墙钟判"，`:961-969`）。
2. **工作副本**：所有 fuzz 写入落在 `<base>/src`，`--src` 全程只读；`<base>/src/.ff_src_sha` 记录源树内容 sha，不一致就重建副本（`:863-887`）。C 项目只准备 `harnesses/` 与 `build/`；Rust 项目缺 `fuzz/Cargo.toml` 时自动 `cargo +nightly fuzz init`（`:888-918`）。
3. **每轮目录 `<base>/rN`**（`:977`）。续跑判定只看 `rN/campaign_round_complete.json`：
   - 标记 `status=complete`，或 `status=degraded && continued=true`，且 `target_commit` 与当前源树 sha 一致 → 跳过该轮（`:996-1021`）；
   - 否则删除标记、把旧目录整体归档到 `<base>/attempts/r<n>-<unix>/`（`:345-368`、`:1032-1041`）。归档失败且目录仍存在 → 直接拒绝在脏目录继续（`:1036-1041`）。
4. **guidance 前递**：只把 `r(n-1)/coverage_guidance` 里的 `*.md` + `provenance.json` 拷进 `rN/inputs/prev_guidance`，并做逐字节校验（文件名集合 + 内容必须完全一致），否则报错（`:63-143`、`:1046`）。
5. **每轮 = 一个 `agent-round` 子进程**，带 `FAIO_FROZEN_DENOMINATOR` / `FAIO_ELITE_HARNESS` / `FAIO_RUSTDOC_JSON`（`:1054-1122`）；轮级硬超时 `round_timeout`（`:388-398`），子进程由心跳（默认 300s 未更新）与 stdout 静默（默认 900s 不增长）双看门狗监控（`:420-445`、`:560-567`）。
6. **构建类失败可重试、不吃轮次编号**：只对 `reason` 以 `build_failed:` 开头的失败重试，最多 `BUILD_RETRIES=2` 次（`:1081-1151`、`:3388`、`:3414`）。重试前会**无条件删掉旧 `round_verdict.json`**，避免旧原因被当成本次原因（`:1089-1093`）。
7. **只有 `marker_eligible=true` 才允许写完成标记**（`:1159-1167`）；判定优先读机器可读的 `round_verdict.json`，只有文件不存在才退回解析 `round_report.md`（`:821-834`）。
8. **每轮必跑覆盖**（幂等），第 1 轮冻结分母、之后 `--denominator` 复用（`:1169-1197`）；覆盖失败只降级为 `null`，不阻塞 findings（`:1183-1191`）。
9. **每轮必落 findings 账本**（`:1199-1230`），然后 `select_elite`（`:1233`）。
10. **跨轮总预算**用尽 → 先写本轮完成标记再退出（`:1235-1264`，注释记录"先检查后写标记"曾导致整轮重做、白烧约 200 万 token）。
11. **degraded 不停链，但要分级**：`classify_degraded` 把原因分成 `NoProgress` / `Unmeasured` / `CapabilityOutage` / `Infra` / `Contract` / `Progressing` / `Infeasible` / `Other`，各自有独立 streak 预算（`:1305-1339`、`:3422-3455`）：`NoProgress` 连续 2 轮、`Unmeasured` 3 轮、`CapabilityOutage` 3 轮、`Infra` 3 轮就停链；`Contract`/`Infeasible`/`Progressing` 不消耗 streak。未知原因 fail-closed 并显式报错（`:1408-1414`）。
12. 轮末写 `rN/campaign_round_complete.json`（原子写，含 `status` / `continued` / `reason` / 各 streak / `denominator` / `target_commit` / `completed_at`，`:1340-1370`），并重写 `<base>/manifest.json`（`:789-819`）。

### 3.2 `faio agent-round` 内部时间线（一轮的真实执行）

入口 `agent_round_command`（`crates/faio-cli/src/main.rs:808-991`）先要求真实 LLM 凭据（`:815-816`；缺凭据**不允许**回退确定性路径），再构造：

- `LlmConfig.max_tokens = 16384`、`temperature = 0.6`、`max_tokens_per_round = --max-round-tokens`（`main.rs:818-829`，注释说明"预算单一事实源"）；
- `RoundConfig { campaign_budget_s: --fuzz-secs, slices, k, agent_epochs, manager_epochs, max_round_tokens, budget }`，其中 `budget` 在 `fuzz_secs >= 60` 时由 `plan_budget(fuzz_secs, 1, k)` 生成双层计划，否则 `None`（`main.rs:831-847`）；
- 真正的执行委托 `RoundDispatcher::run_round`（`main.rs:861-875`）。

`run_round` 的顺序（`crates/faio-agents/src/orchestrator.rs:5106-5400`）：

1. **轮级心跳线程**：每 30s 写 `state/heartbeat.json`；若发现某个会话心跳停更（`FAIO_SESSION_STALL_SECS`，默认 120s）就**暂停写轮级心跳**，把卡死暴露给 driver 兜底（`:5106-5134`）。
2. **导出 executor 派活超时**：`FAIO_DISPATCH_EXECUTOR_SECS` 按本轮 fuzz 预算推导（`:5135-5148`、`executor_dispatch_secs` `:4463`）。
3. **库构建**（`ensure_library_build` `:4648`）：失败时写 `status=failed / reason="build_failed: …" / marker_eligible=false` 到 `round_verdict.json` 后返回（`:5149-5166`）。
4. **输入/输出分离**：`coverage_guidance/` 里上一轮残留的 guidance 全部搬到 `inputs/prev_guidance/`，本轮输出从空开始（`:5167-5194`）。
5. **panic 表落盘**：`panic_sites.md` + `panic_sites.meta.md`（含 sha256），本轮的 triage 只认这份（`:5195-5206`）。
6. **Manager 会话**（LLM，`allow_exit=false`，`CompletionRule::NoDispatch{epochs:3}`）：目标是"派 harness → 派 executor → 派 coverage"三件事（`:5208-5261`）；同时注入 `focus`（`:5233-5253`）。
7. **收敛判据落盘**：本轮所有 `Measured` 槽的 plateau 标签写进 `state/plateau.json`（`:5269-5288`）。
8. **单点判定**：`evaluate_round()`（`:9621`）→ `RoundVerdict`（stage/status/marker_eligible/reason）；`write_round_outcome` 写 `round_outcome.json`（`:9416-9460`）。
9. 回到 CLI：写 `round_report.md` / `round_report.json` / `round_verdict.json`（`crates/faio-cli/src/main.rs:923-988`）。

失败路径也必须落盘：`main.rs:875-919` 会写 `round_report.md` 与 `round_verdict.json`，并**保留 orchestrator 已写的 `build_failed:` 前缀**（`:895-917`、`preserved_failure_reason` `:1586`）——这是"构建失败可重试"逻辑能成立的前提。

### 3.3 阶段机（7 态）

`crates/faio-agents/src/orchestrator.rs:40-81` 定义本轮阶段，`legal_actions` 决定 Manager 能派谁：

| 阶段 | 含义（源码注释） | 允许派活 |
|---|---|---|
| `HarnessPending` | 还没有可跑的 harness | `harness` |
| `CampaignPending` | 有 harness 但还没跑过任何 campaign | `executor` |
| `RepairPending` | 跑过 campaign 但一次都没测成功（全崩/编译淘汰） | `harness` + `executor` |
| `CoveragePending` | 有 measured 但还没有本轮 guidance | `coverage` |
| `CoverageDegraded` | 有 measured、coverage 尝试过且降级：轮次可结束，状态不是 complete | 无 |
| `DegradedTerminal` | 修复后仍无有效变体：终态，防止 repair 活锁 | 无 |
| `RoundComplete` | 三件都齐了 | 无 |

`decide_round` 是**唯一**产生 stage/status/marker 的地方（`:251-256`、`:273-448`）。判定顺序里几个必须知道的硬规则：

- 没有新 harness → `HarnessPending` + `failed`（`:274-276`）；
- `measured == 0`：有 candidate 崩溃 → `RepairPending/degraded`（"崩到 candidate 也不等于完成"，`:280-290`）；跑过 campaign → `RepairPending/failed`（`:291-293`）；没跑 → `CampaignPending/failed`（`:294`）；
- `coverage_degraded && guidances_new == 0` **永远是 degraded，绝不是 complete**（`:298-305`）；
- `k_admitted > k_target` → `CampaignPending/degraded`，reason `k_overflow`（`:308-310`）；
- 没尝试 coverage → `CoveragePending/failed`（`:313-320`）；
- K 被预算钳到 1（`k_actual==0 && k_target>1`）→ `CoverageDegraded/elite_only_no_variant`（`:321-330`）；
- 精英变强可以单独 complete（`elite_improved`，`:331-340`）；
- 首轮 bootstrap 允许 complete，但不计入有效变体（`:345-352`）；
- 修一次仍无产出 → `DegradedTerminal`（`:353-361`）；
- 上一轮 guidance 零增益：`direction_hits_zero` 单独判 `direction_unreachable`（第三态，`:376-395`）；
- 有 3 份有效 guidance 才算 complete；站点级"确认零命中"还会再压成 degraded（`:406-433`）。

> ⚠️ **两个同名 `Stage` 不要混**：`faio-core::state::Stage` 是"run/resume/status"的七阶段（Recon/Harness/Build/Fuzz/Coverage/Triage/Report，`crates/faio-core/src/state.rs:7-41`），由 `faio run` 走 `manager::drive` + `faio-store` 使用（`crates/faio-cli/src/main.rs:1088-1119`、`crates/faio-agents/src/manager.rs:308-390`）；`faio-agents::orchestrator::Stage` 才是 `faio campaign` 每轮的阶段机。`dispatch::Action` 映射到前者（`crates/faio-agents/src/dispatch.rs:59-70`）。

### 3.4 harness 生成与 gate 准入

**生成**：Manager 派 `harness` → `RoundDispatcher::dispatch`（`:11280-11371`）按 `k` 路扇出，每路一个独立会话，各自"写 harness + 编译"。派活超时动态计算：`min(worst, 1200 + 180×(k-4))`（`:11287-11302`），超时也要记一次 attempt 并把已落盘产物登记到 `state/dispatch_timeout.json`（`:11314-11368`）。

**准入三层**：

1. **结构准入** `Gate::admit`（`crates/faio-agents/src/gate.rs:252`）：源码/二进制必须存在（`:253-262`）、二进制必须比源码新（`:263-272`）、编译副本必须等于"从 body 推出的 wrapper"（`:270-300`）。不合格 → `quarantined`（`gate.rs:439`）。
2. **smoke 准入** `smoke_admit`（`gate.rs:894`）：`FAIO_GATE_SMOKE=fast|full|off`，未设置默认 `fast`；fast 每槽 5s、要求 ≥1000 execs；full 300s、要求 ≥1,000,000 execs（`gate.rs:545-615`）。失败槽位从白名单移除（`orchestrator.rs:10690-10725`）。
3. **执行前二次准入** `Gate::verify_plan`（`gate.rs:411`）：`campaign_runner` 对每个 plan 重算 gate，失败则合成 `SpawnFailed` 并带 `gate-key-mismatch` 原因（`crates/faio-cli/src/campaign_runner.rs:26-41`）；随后做**空输入探针**（20s 超时、失败重试一次、只放行"崩在 crate 源码内"的），探针超时/失败按 slow-or-hang 放行（`:42-116`）。

**gate 的"口径"是哈希**：`ArtifactKey{id, source_sha256, binary_sha256, seeds_sha256, protocol_version, policy_hash}`（`gate.rs:16-45`、`:232-251`），`seeds_sha256` 读的是 `seeds/accepted.json` 的哈希（`:224-229`），`policy_hash` 见 `:467`。所以**任何一次重新编译/重新验收种子，旧准入都会失效**——这正是"候选 gate 报告"必须按轮存放（`<out>/gate/<id>.json`，`gate.rs:89-160`）的原因。

### 3.5 campaign_set 切片（双层：全局共享 corpus + SP 独立 corpus）

**为什么要两层**：K 路并行各起 1 个 libFuzzer 进程在覆盖率上是死的（K=1/8/16/32 相同），正确形态是"全局层 1 个 harness × `-fork` 共享 corpus 吃长预算 + SP 层每个 Suspicious Point 独立 binary/独立 corpus 吃短预算"（`crates/faio-core/src/budget.rs:1-25`；历史依据 `crates/faio-exec/src/campaign_set.rs:1-9`）。

**计划**：`plan_budget(total_fuzz_secs, rounds_left, k_effective)`（`budget.rs:251-315`）：

- `round_secs = total / max(1, rounds)`；
- 全局层 `global_target = min(round_secs/4, 180)`，其余给 SP（`:269-273`）；
- SP 路数 `min(k_effective, (round_secs - global_target) / 60)`（`affordable_sp_count`，`:237-245`，`SP_MIN_SECS = 60` 在 `:88`）；
- 每 SP 秒数 = SP 池 / SP 路数；execs 上限 = 秒数 × 2000，硬顶 2000 万（`:299-313`、`:80-83`）；
- 不变量：两层秒数之和 ≤ 本轮预算，且 `round_secs × rounds ≤ total`（`:211-231`）。

**执行**：`run_double_layer`（`crates/faio-agents/src/orchestrator.rs:9892-10009`）：

- 全局层：只跑**第一个准入 harness**，corpus 固定在 `<out>/fuzzers/global/corpus`，`fork = budget.global_fork`、`independent_corpus = false`（`:9905-9938`）；结果单独写 `<out>/global_layer.json`，**不并入 K 路归因**（`:9940-9964`）；
- 全局层的崩溃按文件名去重后并入同 id 的 SP 槽位结果（`:9993-10007`）；
- SP 层：沿用 `build_plans` 的每路独立 corpus，只改 `duration = sp_secs/slices`、`fork = 0`（`:9970-9982`）。

**切片数学**（`crates/faio-exec/src/campaign_set.rs:1266-1320`，这是 `--slices` 真正生效的位置）：

```
budget            = spec.duration × spec.slices          // :1279
min_slice_d       = min(FAIO_MIN_SLICE_SECS, budget/2)     // :1280，默认 min_slice=1200s（:1273-1277）
floor_slices      = min(3, spec.slices)                  // :1282
slices_effective  = max(budget / min_slice_d, floor_slices).min(spec.slices)   // :1283-1287
slice_duration    = budget / slices_effective             // :1288
```

推论（可直接用于调参，见 §5）：**当该层总预算 ≤ 2400s 时，`min_slice_d = budget/2`，于是 `budget/min_slice_d` 恒为 2，`slices_effective` 被 `floor_slices=3` 抬到 3**（前提 `--slices ≥ 3`）。想让 `--slices 8` 真的切成 8 片，该层预算必须 ≥ 8×1200 = 9600s。

**每片的执行**（`campaign_set.rs:1322-1600`）：

- argv 由 `fuzz_argv` 一次生成：`-max_total_time`、`-print_final_stats=1`、`-artifact_prefix`、`-timeout`（默认 `(片长/2).clamp(30,180)`，`:539-550`）、可选 `-max_len`/`-rss_limit_mb`、`-use_value_profile=1`（默认开）、`-ignore_timeouts=1`、`-ignore_ooms=1`、可选 `-fork=N`（只有全局层且 N>1）、最后是 corpus（`:1147-1209`）；
- 每片命令超时 = `slice_duration + 120s`（`:1331-1344`），且**必须用实际片长**而不是配置片长（注释记录过因此被腰斩 2/3 槽位）；
- 崩溃早退时在同一片内续跑把剩余时间还回去，硬上限 `FAIO_SLICE_RESTARTS=8`、同一点位连续重复 `FAIO_SAME_ANCHOR_RESTARTS=3` 就停本片（`:1350-1418`）。

### 3.6 收敛判据（plateau）

两套并存：

- 旧 `Plateau`（`campaign_set.rs:149-159`）：`rate_flat >= 2` 即 `reached`（`:1662-1667`），外加"连续 3 片零新边"的慢目标兜底（`:1680-1690`）。撞 artifact 上限的片也会记账（`account_capped_slice`，`:1004-1031`）。
- 新 v2 `judge_plateau`（`:230-319`）：三态 `Saturated{certified, mu_next, e_gap, window}` / `Improving` / `Insufficient`。"饱和"= 末尾 2 片（窗口）边际边率 `λ_tail < λ_mean × frac`（`frac` 默认 0.01，`FAIO_PLATEAU_TAIL_FRAC`，`:255-260`）且窗口 execs ≥ `max(3/(frac·λ_mean), FAIO_PLATEAU_MIN_EXECS=50000)`（`:268-277`）；`certified` 还要求"下一片预期新边 <1" 且 feature 翻新 ≤1%（`:303-318`）。**`Insufficient` 明确不是"没进展"**（`:200-203`），有效片 <2 直接 `Insufficient("切片不足2片")`（`:232-234`）。

v2 标签落到 `state/plateau.json`（`orchestrator.rs:5269-5288`），由 driver 在 `FAIO_REQUIRE_PLATEAU` 打开时读（`campaign_driver.rs:1289-1304`、`unplateaued_slots` `:3366-3382`）。**该开关默认只对 C/C++ 打开**（`:3357-3362`）。

### 3.7 崩溃确认（artifact → crash 的闸门）

2026-11-25 专家复核后重写（旧实现"按文件名排序取前 50"有三个硬缺陷：`leak-*` 被 `crash-*`
结构性饿死、预算从未生效、50 次重放只换来 1 个站点）：

1. **分区配额**：按 `artifact_kind()` 分 `crash` / `leak` / `seed` 各自配额（每类至少 1 个名额），
   `timeout-` / `oom-` 直接按资源类记账（不做 3 次重放：每重放一次要等满超时）。
2. **等距覆盖**：每类内部用 `stride_indices(n, quota)`（含首尾、单调、无重复）取探测样本，
   **不再取前缀**——前缀会把只在尾部出现的第二个站点结构性排除。
3. **站点聚类**：每个探测样本跑 **1 次**重放，从 stderr 抽站点键（复用
   `faio_core::fuzzlog::{location_from_top, first_site, normalize_top}`），按 `(kind, site)` 去重。
   日志只是超集先验、`crash_reports/*_triage.md` 是下游产物，都不能当聚类输入。
4. **按站点补足**：每个 `(kind, site)` 代表补足到 `FAIO_CRASH_CONFIRM_TRIES`（默认 3）次；
   ≥2/3 命中且栈顶唯一才 `Confirmed`。同站点其余样本记 `Unverified reason=same_site`（可见、不重复确认）。
5. **推导上限**：`cap = clamp(预算 / (tries × 实测 p95 重放秒), 3, 硬上限)`，
   硬上限 `FAIO_CRASH_CONFIRM_CAP`（默认 256）。实测 0.19s/次、300s 预算 → 526 → 夹到 256。
6. **预算逐次检查**：`FAIO_CRASH_CONFIRM_BUDGET_SECS`（默认 300s）在**每次重放前**判断，
   单个 hang 样本吃不掉整轮；探测另有 `FAIO_CRASH_CONFIRM_PROBE_SECS`（默认 120s）子预算。
7. **账本可读**：`suspected_crashes.json` 每条带 `site` 与 `reason`
   （`resource` / `budget` / `cap` / `same_site` / `not_probed` / `not_reproduced` / `flaky`），
   顶层带 `probe_coverage` 与 `sites` 汇总——洪泛时的残余风险是明示数字，不是隐形。
8. **硬证据白名单**含 `LeakSanitizer` / `MemorySanitizer` / `ThreadSanitizer`
   （旧白名单只有 ASan/UBSan/assert；LSan 若以 exit 1 报告会被判 `Clean` → 真崩溃静默消失）。


### 3.8 覆盖率（compile_commands 逐 TU + 冻结分母）

`faio coverage`（`crates/faio-cli/src/coverage_cmd.rs:198-434`）：

- 先枚举有 corpus 的 fuzzer（`list_corpora` `:135`，`:219-225`）；
- Rust：`RUSTFLAGS='-Zcoverage-options=branch' cargo +nightly fuzz coverage <target> <corpus>`（`:290-294`），再 `llvm-cov export -format=text`（`:343-356`）；
- C：`coverage_c::prepare` 用 `compile_commands.json` **逐 TU 真实命令行**重建插桩库并回放（`:243-288`）；编译器口径必须与 harness 构建一致（优先 `$CC`，否则 `facts.json`，`:248-256`）；
- **归属过滤**：Rust 只保留 `<src>/src/` 下的函数，C 保留 `<src>/` 下（`:227-234`）；
- **冻结分母**：`--denominator` 给了就复用并打印"复用冻结分母：N 条分支"，没给就 `Denominator::freeze(ids, refs)`，写 `coverage/denominator.json` + `denominator.md`（含 sha）（`:395-428`）；原因注释写得很直白："不固定分母的话，一个链接更少的 harness 会拿到更高的百分比"（`:367-368`）；
- 全部槽位失败**不 Err**：写 `coverage/attempt.json{status:degraded}` 后返回 Ok（`:369-388`），否则 driver 会把确定性失败重试 7 次（注释记录过）。

C 侧的逐 TU 细节（`crates/faio-cli/src/coverage_c.rs`）：

- `discover_compile_db` 查找顺序：`$FAIO_COV_COMPILE_COMMANDS` → `build/compile_commands.json` → `build/*/compile_commands.json` → `src/compile_commands.json`，**空 db 不算数**（`:205-240`）；
- `plan_from_compile_db` 从 `arguments` 或 `command` 取 argv；`file` 字段缺失时**从 argv 里反推源文件**（`:296-312`）；只保留"真实构建也产出过 `.o`"的 stem，被宏关掉的 TU 不进分母但要 WARN（`:269-382`）；`-c` 绝不能丢（丢了 clang 进链接模式，`:348-350`）；
- 回放脚本并行度按**内存**算而不是核数：`FAIO_COV_PARALLEL` / `FAIO_COV_RSS_MB`（默认 500MB）（`:910-930`）；每 harness 回放上限 `FAIO_COV_REPLAY_MAX`（默认 2000，`:941-946`），因为一次事故里 26,748 份语料 × 3 harness 写了 80GB（`:937-941`）。

orchestrator 侧的前置：`ensure_coverage_digest` 必须先有 `coverage/denominator.json`，否则 coverage agent 在没有六级摘要的情况下写 guidance；自调用时透传 `FAIO_FROZEN_DENOMINATOR`（`orchestrator.rs:7756-7798`），超时用 `FAIO_COVERAGE_TIMEOUT_SECS`（默认 300s，`:7801-7806`）。

### 3.9 triage → findings → report

- `faio triage`：读 panic 表 + sha → 3 次重放（必须 `setarch -R` 关 ASLR，否则 10~30% 概率把确定性崩溃判成 flaky，`crates/faio-cli/src/triage_cmd.rs:44-88`）→ `triage_with(..., Some(&c_dialect))`（必须传方言，否则 C 的判定在 CLI 路径不生效，`:105-121`）→ 写 `<out>/crash_reports/harness_<id>_triage.md` 与同名的 `.json`（`:106-136`，JSON 在 `:134`）。
- `faio findings`：把每条崩溃按证据归类，`confirmed` / `confirmed-injected` 必须过硬证据门；`--injected` 只说明"靶子被注入过缺陷"，不能替代证据（`crates/faio-cli/src/findings_cmd.rs:390-424`）。账本写入见 `findings::record`（`findings.rs:471-527`）。
- `faio report`：读各轮 `findings/*.json`，按 anchor 合并轮次，写 `<base>/findings-report.md`，同时统计资源类 artifact（`crates/faio-cli/src/findings_report.rs:494-520`）。campaign 结束时 driver 也会补跑一次（`crates/faio-cli/src/main.rs:580-583`）。

### 3.10 磁盘布局（`<base>` = `--base`）

```
<base>/                                  # campaign 根（manifest.json 在此）
├── manifest.json                        # 已完成轮次/计划轮数/provenance（campaign_driver.rs:789-819）
├── report.md                            # 跨轮汇总（write_report, :1506）
├── findings-report.md                   # 人读漏洞报告（findings_report.rs:494-505）
├── findings-report... (确定/DoS/疑似/资源类四栏)
├── elite.json                           # 本轮最优个体（:1055, :2085）
├── lineage.jsonl                        # 精英血脉（:1761-1766）
├── state/pool.json                      # 精英池（pool_path, :1833-1835）
├── state/saturation.json                # 剪枝/饱和计数（:2027-2057）
├── corpus_shared/                       # 跨轮共享语料（seed.rs:352-370）
├── seed_pool/                           # 跨轮种子池，内容寻址（seed.rs:612-627）
├── seed_extra/                          # 外部种子入口（seed.rs:630-640）
├── capability_report.json               # 构建能力报告（插桩/后端/漏编，orchestrator.rs:2407-2766）
├── src/                                 # 工作副本（--src 只读；.ff_src_sha 标记）
├── .run/faio                          # 自调用用的稳定二进制快照（:145-206）
├── .faio.lock                             # 单 base 互斥锁（main.rs:513-562）
├── attempts/r<n>-<unix>/                # 失败 attempt 归档（:345-368）
└── r<N>/                                # 每轮目录
    ├── harnesses/harness_<id>.{rs,c}     # 本轮 harness 源
    ├── fuzzers/fuzzer_<id>/              # 每槽工作目录（orchestrator.rs:7561）
    │   ├── corpus/                       # 该槽独立 corpus
    │   ├── crashes/                      # artifact + suspected_crashes.json（:1806-1868）
    │   ├── logs/slice_<n>.{stdout,stderr}.log
    │   ├── lineage.json                  # 父代/继承语料（orchestrator.rs:7707-7722）
    │   └── coverage/{profile.json,digest.md,coverage_report.md}
    ├── fuzzers/global/{corpus,crashes,logs}   # 双层全局层（orchestrator.rs:9905-9938）
    ├── coverage/{denominator.json,denominator.md,attempt.json}
    ├── crash_reports/harness_<id>_triage.{md,json}, smoke/  # triage 证据 / smoke 崩溃副本（gate.rs:630-641）
    ├── coverage_guidance/harness_<id>_s<n>_guidance.md, provenance.json
    ├── inputs/prev_guidance/             # 只读：上一轮 guidance 副本（:1044-1046）
    ├── seeds/, dictionary/tokens.dict    # 确定性种子/字典（seed.rs:13, 371）
    ├── panic_sites.md, panic_sites.meta.md
    ├── transcripts/<kind>_<id>_<pid>_<ms>.json   # 每个会话的完整轨迹（orchestrator.rs:955-965）
    ├── capability_report.json            # 本轮构建能力报告（orchestrator.rs:2766）
    ├── gate/<id>.json, gate/<id>.md, gate/history/  # 准入报告（gate.rs:89-160）
    ├── state/                            # heartbeat.json（:5113）、heartbeat_<Kind>_<id>.json（:3866-3871）、
    │                                     # progress.jsonl（trace_step，写 <root>/state/；:4084/:4104 注释与实现有出入，见 §8）、agent_progress.jsonl（:877）、
    │                                     # cost_ledger.jsonl（:1352-1382）、plateau.json（:5284-5287）、
    │                                     # direction_gain.json / duplicates.json、dispatch_timeout.json（:11348）、
    │                                     # phase_allowance.json（:10019/:10036）、stall.json（:4246-4249）
    ├── round_report.md, round_report.json
    ├── round_verdict.json                # {status, stage, reason, coverage_status, marker_eligible}
    ├── round_outcome.json                # 三轴：产物/测量/进展（orchestrator.rs:9416-9460）
    ├── attribution.md                    # 归因表（:2286）
    ├── ub_sightings.json, global_layer.json, campaign_errors.json
    └── campaign_round_complete.json      # 断点续跑标记（见下）
```

> 注 1：`fuzzers/fuzzer_<id>/crashes`、`logs/` **只有在真的跑过 campaign 时才出现**——目录由 `run_one` 创建（`campaign_set.rs:1225-1234`）。若本轮 SP 层被预算关闭（见 §5(a)），该槽只会有 `corpus/`、`coverage/`、`binary.json`、`lineage.json` 等，artifact 与分片日志全部落在 `fuzzers/global/{crashes,logs}`。
>
> 注 2：`progress.jsonl` 只出现在 `rN/state/` 下（看门狗读 `root.join("state/progress.jsonl")`，`orchestrator.rs:4166`），轮根目录没有这份文件。

**断点续跑的两个标记**：

- `rN/campaign_round_complete.json`：driver 唯一认的「越过本轮」标记。三态口径只有一个定义处——`enum RoundOutcome { Complete, Advanced, Failed }`（`campaign_driver.rs:864-895`）：**完成** = `status=complete`；**推进** = `status=degraded && continued=true`（已落终态、链继续，但至少一道闸没过）；**失败** = 其余（无标记/坏 JSON/`failed`/`degraded && continued=false`）。`target_commit` 等于当前源树 sha、且 `RoundOutcome::moved_on()` 为真（完成或推进）→ 跳过（`:1137-1163`）。`manifest.json` 的 `rounds_completed / rounds_advanced / rounds_failed` 同一来源、由 `round_tally` 从盘上 marker 现算，三者互斥且合计 = 轮目录数（`:793-805`、`:954-964`）。
- `rN/round_verdict.json`：orchestrator/agent-round 产出的机器可读判定；driver 只信它的 `marker_eligible`，文件不存在才退回 `round_report.md`（`:821-834`）。

---

## 4. 参数全表

> 说明：默认值全部按**源码**核对，不看旧 README。凡函数里 `filter(> 0)` 之类的守卫，表里写"生效条件"。

### 4.1 CLI 参数

#### `faio campaign`（产品主入口，`crates/faio-cli/src/main.rs:220-262`）

| 参数 | 默认 | 含义 / 影响 | 位置 |
|---|---|---|---|
| `--crate <NAME>` | 必填 | 目标 crate 名；写进 findings/manifest | `main.rs:222-223` |
| `--lang <LANG>` | `rust` | `rust` 或 `c`（C 走 clang + libFuzzer + ASan） | `main.rs:225-226` |
| `--src <PATH>` | 必填 | 目标源码树，**全程只读**（写入落在 `<base>/src`） | `main.rs:228-229`、`campaign_driver.rs:863-887` |
| `--base <PATH>` | 必填 | 运行根目录；`r1..rN` 建在其下，重复执行即续跑 | `main.rs:231-232` |
| `--total-secs <N>` | 无（无限进化） | 总时长；轮数 ≈ `total_secs / (fuzz_secs + 240)`，再 `max(1)`、`min(1000)`（`planned_rounds_from`）。**这是唯一的轮数口径**：显示、`report.md`、循环守卫同源 | `main.rs:233-235`、`campaign_driver.rs:45-61`、`:1112-1127` |
| `--preset <NAME>` | **必填**（2026-11-24 起） | `smoke` 或 `campaign`，覆盖 k/fuzz_secs/epochs/tokens。不写会直接报错：旧行为是隐式按 smoke 跑（60s/轮、1 片），结构性无法收敛 | `main.rs:236-240`、`campaign_driver.rs`、`resolve_preset` |
| `--k <N>` | preset（**4**，2026-11-24 起） | 本轮并行路数，硬上限 12（clap 范围 1..=12） | `main.rs:239-240` |
| `--fuzz-secs <N>` | preset（smoke 60 / campaign **28,260** = 墙钟约 2 小时） | 每路每片秒数。两处起作用：① 进轮数公式的分母 `(fuzz_secs + 240)`（`campaign_driver.rs:52-61`）；② 双层时是该层总秒数的基数，最终片长 = 该层预算 / `slices_effective`（`campaign_set.rs:1279-1288`） | `main.rs:241-242`、`campaign_driver.rs:52-61` |
| `--slices <N>` | **1** | 每层切几片；1 = 一整片（历史行为），>1 才有 plateau 空间。实际片数被钳过：`slices_effective = clamp(该层预算 / 片长下限, 3, slices)`，其中片长下限 = `min(FAIO_MIN_SLICE_SECS=1200, 该层预算/2)`、`floor_slices = min(3, slices)`（公式与推论见 §3.5、§5.1） | `main.rs:244-245`、`main.rs:570`、`campaign_set.rs:1273-1288` |
| `--agent-epochs <N>` | preset（16 / 18） | 单个专家会话最大 epoch | `main.rs:246-247` |
| `--manager-epochs <N>` | preset（14 / 16） | Manager 最大 epoch | `main.rs:248-249` |
| `--max-round-tokens <N>` | preset（**0 = 不设上限**，2026-11-24 起） | 一轮 token 硬上限 | `main.rs:250-252`、`orchestrator.rs:11386-11400` |
| `--crate-version <SEMVER>` | 无 | 写进 findings 账本（不能叫 `--version`） | `main.rs:253-255` |
| `--commit <SHA>` | 无 | 显式 provenance；缺省用 `--src` 内容 sha256 | `main.rs:256-258`、`campaign_driver.rs:866-869` |
| `--total-budget <N>` | 无 | 跨轮 token 总预算：每轮结束后用 `sum_round_tokens` 累加各轮 `round_report.json` 的 tokens，`used >= budget` 即写 marker（`continued=false`、`reason=budget_exhausted`）+ `report.md` 并返回停止。**它不参与轮数推导**（轮数只看 `--total-secs`），是运行期刹车 | `main.rs:259-261`、`campaign_driver.rs:3350`、`:1381-1410` |

`--preset` 必填的原因：`smoke` 固定 `fuzz_secs=60`，而 `--slices` 默认 1
→ 每轮只有 1 片 → `judge_plateau` 恒为 `Insufficient("切片不足2片")`。
"不写参数"跑的是一个连收敛判据都不具备的档位，看起来却像默认配置，
所以改成显式报错（改动见 `crates/faio-cli/src/main.rs` 的 `resolve_preset`）。

preset 的真实数值（`campaign_driver.rs:3620-3627`）：

```rust
// 2026-11-24 起（k=4 / token 无上限 / campaign 墙钟 2 小时）
"smoke"    => (k=4, fuzz_secs=60,     agent_epochs=16, manager_epochs=14, max_round_tokens=0)
"campaign" => (k=4, fuzz_secs=28_260, agent_epochs=18, manager_epochs=16, max_round_tokens=0)
None       => 报错（--preset 必填，见 resolve_preset）
```

`fuzz_secs=28_260` 的来历（`faio-core/src/budget.rs::plan_budget`）：
`global = min(28260/4,180) = 180`、`per_sp = (28260−180)/4 = 7020`、
墙钟 = `global + per_sp = 7200s = 2 小时`（两层串行、SP 4 路并行）。

> 两个推导公式（源码同源，细节见 §3.5 / §5.1 / §6）：**轮数** ≈ `--total-secs / (--fuzz-secs + 240)`（`campaign_driver.rs:52-61`）；**一层的片数** = `clamp(该层预算 / 片长下限, 3, --slices)`（`campaign_set.rs:1273-1288`）。

#### `faio agent-round`（单轮，`crates/faio-cli/src/main.rs:131-163`）

| 参数 | 默认 | 含义 | 位置 |
|---|---|---|---|
| `--crate` | 必填 | 目标 crate | `main.rs:133-135` |
| `--lang` | `rust` | 语言 | `main.rs:136-138` |
| `--src` | 必填 | 源码树（只读） | `main.rs:139-141` |
| `--out` | 必填 | 产物目录（agent 的 `$OUTPUT`，即 `<base>/rN`） | `main.rs:142-144` |
| `--fuzz-secs` | 20 | 每个 campaign 每片秒数 | `main.rs:145-147` |
| `--slices` | 3 | 每路几片 | `main.rs:148-150` |
| `--k` | 8 | 并行几路（硬上限 12） | `main.rs:151-153` |
| `--agent-epochs` | 40 | 单专家最大轮次 | `main.rs:154-156` |
| `--manager-epochs` | 12 | Manager 最大轮次 | `main.rs:157-159` |
| `--max-round-tokens` | 1,500,000 | 一轮 token 硬上限 | `main.rs:160-162` |

注意：`agent-round` 在 `--fuzz-secs >= 60` 时会**自动启用双层预算** `plan_budget(fuzz_secs, 1, k)`（`main.rs:842-846`），<60s 时保持单层（K 路独立 corpus、不 fork，`orchestrator.rs:7724-7739`）。

#### `faio coverage`（`crates/faio-cli/src/main.rs:345-363`）

| 参数 | 默认 | 含义 | 位置 |
|---|---|---|---|
| `--lang` | `rust` | `rust` / `c` | `main.rs:348-350` |
| `--src` | 必填 | 源码树（Rust 需要 `<src>/src/` 作归属 marker，C 用 `<src>/`） | `main.rs:351-353`、`coverage_cmd.rs:227-234` |
| `--out` | 必填 | 产物目录（内含 `fuzzers/fuzzer_<id>/corpus`） | `main.rs:354-356` |
| `--harness <ID>` | 全部 | 只分析某个 harness | `main.rs:357-359` |
| `--denominator <PATH>` | 无 | **复用冻结分母**（跨轮可比） | `main.rs:360-362`、`coverage_cmd.rs:397-411` |

#### `faio campaign-set`（不花 LLM 钱，用于并发/归因验收，`crates/faio-cli/src/main.rs:365-389`）

| 参数 | 默认 | 含义 | 位置 |
|---|---|---|---|
| `--src` | 必填 | 源码树 | `main.rs:367-370` |
| `--out` | 必填 | 产物目录（内含 `harnesses/`） | `main.rs:371-373` |
| `--slices` | 3 | 每路几片 | `main.rs:374-376` |
| `--slice-secs` | 20 | 每片秒数 | `main.rs:377-379` |
| `--dictionary` | 无 | 字典 | `main.rs:380-382` |
| `--base-corpus` | 无 | 基础语料；每路复制一份快照 | `main.rs:383-385` |
| `--lang` | `rust` | 语言 | `main.rs:386-388` |

#### `faio triage` / `faio findings` / `faio report`

| 命令 | 关键参数 | 位置 |
|---|---|---|
| `faio triage` | `--out --src --harness --artifact --binary --panic-at` | `main.rs:281-302`；写 `crash_reports/harness_<id>_triage.md`（`triage_cmd.rs:123-136`） |
| `faio findings` | `--out --src --injected --crate --crate-version --commit --dedupe` | `main.rs:192-216`；`--dedupe` 走签名折叠（`findings_cmd.rs:719-770`） |
| `faio report` | `--base` | `main.rs:100-101`、`findings_report.rs:494-505`；输出 `<base>/findings-report.md` |

其余子命令（`faio run/resume/status`、`faio repair`、`faio minimize`、`faio guidances`、`faio panic-table`、`faio replay`）见 `main.rs:76-108` 与各自参数结构（如 `main.rs:110-128`、`:165-190`、`:264-343`）。

### 4.2 环境变量（按源码逐个核对）

#### 4.2.1 fuzz 预算 / 切片 / 收敛

| 变量 | 默认 | 含义与影响 | 位置 |
|---|---|---|---|
| `FAIO_MIN_SLICE_SECS` | **1200**（生效条件 ≥60） | 单片秒数下限；不足就合并切片以减少"语料回放税"。⚠️ 同函数注释写的是 600s（`:1270`），**以代码 1200 为准** | `campaign_set.rs:1273-1277`、`:1280` |
| `FAIO_MAX_ARTIFACTS_PER_SLICE` | 16（>0） | 单片 artifact 上限；超了收尾并记账（`account_capped_slice`） | `campaign_set.rs:1253-1257`、`:1004-1031` |
| `FAIO_MAX_ARTIFACTS_PER_SLOT` | 64 | 整槽 artifact 上限；超了停该槽，把预算让给别人 | `campaign_set.rs:1533-1560` |
| `FAIO_SLICE_RESTARTS` | 8（>0） | 单片内因崩溃早退的续跑硬上限 | `campaign_set.rs:1363-1367` |
| `FAIO_SAME_ANCHOR_RESTARTS` | 3（>0） | 同一点位连续重撞就停本片 | `campaign_set.rs:1368-1372` |
| `FAIO_PLATEAU_RATE_FRAC` | 0.01（0<f<1） | 旧 plateau：边际语料率低于峰值比例即饱和 | `campaign_set.rs:1644-1650` |
| `FAIO_PLATEAU_TAIL_FRAC` | 0.01（0<f<1） | v2：尾部边率阈值 | `campaign_set.rs:255-260` |
| `FAIO_PLATEAU_MIN_EXECS` | 50000（≥1000） | v2：样本量下限（慢目标兜底） | `campaign_set.rs:268-277` |
| `FAIO_HOT_CORPUS` | 不设（`usize::MAX`，关闭）；≥16 生效 | 热语料按体积收敛到 N 份，其余移入 `<corpus>.cold/`。默认关（实测按体积收敛会毁掉深路径） | `campaign_set.rs:1299-1320` |
| `FAIO_FUZZ_INPUT_TIMEOUT_SECS` | `(片长/2).clamp(30,180)` | libFuzzer 单输入超时，必须显著小于片长 | `campaign_set.rs:539-550` |
| `FAIO_FUZZ_MAX_LEN` | 0（不传） | 硬顶 `-max_len`；0 = 交给 libFuzzer 用语料最大文件 | `campaign_set.rs:1162-1171` |
| `FAIO_FUZZ_RSS_MB` | 0（不传） | 硬顶 `-rss_limit_mb` | `campaign_set.rs:1172-1175` |
| `FAIO_VALUE_PROFILE` | 开（`!= "0"`） | `-use_value_profile=1`，比较反馈；exec 成本 +5~15% | `campaign_set.rs:1184-1192` |
| `FAIO_IGNORE_CRASHES` | 开（`!= "0"`） | 追加 `-ignore_crashes=1/-ignore_ooms=1/-ignore_timeouts=1`；`0` = 一崩就停 | `executor.rs:449-466` |
| `FAIO_GLOBAL_FORK` | 自适应 `min(核/2, 可用内存GB/0.9, 8)`，夹 [1,8] | 全局共享 corpus 层的 `-fork=N` | `budget.rs:34-72` |

#### 4.2.2 崩溃确认 / 覆盖率 / 超时

| 变量 | 默认 | 含义与影响 | 位置 |
|---|---|---|---|
| `FAIO_CRASH_CONFIRM_TIMEOUT_SECS` | 60 | 单次重放超时 | `campaign_set.rs:1040-1045` |
| `FAIO_CRASH_CONFIRM_BUDGET_SECS` | 300（>0） | 确认阶段总预算；**每次重放前**检查，超预算记 `Unverified reason=budget` | `campaign_set.rs::confirm_crash_artifacts` |
| `FAIO_CRASH_CONFIRM_TRIES` | 3 | 每条 artifact 重放次数（≥2/3 命中才算确认） | `campaign_set.rs:1815-1818`、`:968-997` |
| `FAIO_CRASH_CONFIRM_CAP` | 256 | **硬上限**；实际上限由 `预算/(tries×实测p95)` 推导 | `campaign_set.rs::derived_cap` |
| `FAIO_CRASH_CONFIRM_PROBE_SECS` | 120（>0） | 探测（1 次重放/样本、聚类站点）子预算 | `campaign_set.rs::confirm_crash_artifacts` |
| `FAIO_COVERAGE_TIMEOUT_SECS` | 300（>0） | `faio coverage` 子进程超时；同时决定 coverage 派活预算 `max(timeout+180, 480)` | `campaign_driver.rs:379-386`、`orchestrator.rs:3786-3818` |
| `FAIO_COV_COMPILE_COMMANDS` | 无 | C 覆盖率优先使用的 `compile_commands.json` | `coverage_c.rs:213-220` |
| `FAIO_COV_CFLAGS` | 空 | 覆盖率编译额外 flags（逃逸开关） | `coverage_c.rs:657-666` |
| `FAIO_COV_PARALLEL` | 按内存推导，clamp[1,min(核,16)] | 覆盖率回放并行度 | `coverage_c.rs:910-930` |
| `FAIO_COV_RSS_MB` | 500（≥100） | 单进程 RSS 估计，用于推导并行度 | `coverage_c.rs:916-921` |
| `FAIO_COV_REPLAY_MAX` | 2000（≥50） | 每 harness 回放语料条数上限（防 profraw 撑爆磁盘） | `coverage_c.rs:941-950` |
| `FAIO_FROZEN_DENOMINATOR` | 无 | driver 传给 agent-round 的冻结分母路径（跨轮可比） | `campaign_driver.rs:1076-1079`、`orchestrator.rs:7788-7798` |

#### 4.2.3 看门狗 / 阶段预算 / 派活

| 变量 | 默认 | 含义与影响 | 位置 |
|---|---|---|---|
| `FAIO_STALL_SECS` | 600（≥30） | 编排器内部看门狗：`state/progress.jsonl` 静默超过它 → 写 `state/stall.json`；超过 **2×** 才 abort | `orchestrator.rs:4168-4174`、`:4145-4158`、`:4206-4273` |
| `FAIO_STALL_ABORT` | 开（只有 `"0"` 关闭） | 只报警不退出（调试用） | `orchestrator.rs:4260-4266` |
| `FAIO_SESSION_STALL_SECS` | 120（≥60） | 单个 agent 会话心跳停更阈值；必须显著小于 driver 的轮级 300s | `orchestrator.rs:3962-3972` |
| `FAIO_SILENCE_SECS` | 900（>0） | driver：子进程 stdout 指向的文件这么久没长一个字节就 kill | `campaign_driver.rs:428-436` |
| `FAIO_HEARTBEAT_STALE_SECS` | 300（>0） | driver：`state/heartbeat.json` 停更阈值 | `campaign_driver.rs:560-567` |
| `FAIO_ROUND_TIMEOUT_SECS` | 无（按 `fuzz_secs×(k×2+2)+45min`，下限 90min） | 单轮子进程硬超时 | `campaign_driver.rs:388-398` |
| `FAIO_STAGE_HARNESS_SECS` | 900 | harness 阶段总预算（派活超时按它推导） | `orchestrator.rs:3799-3831` |
| `FAIO_STAGE_SEED_SECS` | 300 | seed 阶段预算 | 同上 |
| `FAIO_STAGE_COVERAGE_SECS` | `FAIO_COVERAGE_TIMEOUT_SECS + 180` 且 ≥480 | coverage 阶段预算；显式设置优先 | `orchestrator.rs:3808-3818`、`:3821-3829` |
| `FAIO_STAGE_AGENT_SECS` | 600 | 其它 agent 的兜底阶段预算 | `orchestrator.rs:3799-3831` |
| `FAIO_DISPATCH_TIMEOUT_SECS` | 无（≥60 才生效） | 覆盖所有派活硬超时（调试/长会话） | `session.rs:55-62` |
| `FAIO_DISPATCH_EXECUTOR_SECS` | 1800 | executor（campaign 本体）派活超时；orchestrator 每轮会**重写**成按 fuzz 预算推导的值 | `session.rs:63-70`、`orchestrator.rs:5135-5148` |
| `FAIO_DISPATCH_MARGIN_SECS` | 300 | 阶段预算之外的余量 | `session.rs:69` |
| `FAIO_DISPATCH_HARNESS_SECS` | `min(worst, 1200+180×(k-4))` | harness fanout 派活超时（要跟着 K 缩放） | `orchestrator.rs:11287-11302` |
| `FAIO_REPAIR_TIMEOUT_SECS` | 1800 | 单次 repair 墙钟超时 | `orchestrator.rs:10958-10964` |
| `FAIO_AGENT_NO_PROGRESS_EPOCHS` | 由调用方传（>0） | 连续多少个 epoch 无产物就正常停会话 | `orchestrator.rs:3758-3764` |
| `FAIO_AGENT_ABS_CEIL_SECS` | 4h（≥60） | 单会话绝对上限（最后防线） | `orchestrator.rs:3766-3777` |
| `FAIO_AGENT_MAX_TOKENS` | 16384（≥4096） | 单次 LLM 响应 token 上限；不设会被 `SessionConfig::default` 的 4096 覆盖 | `orchestrator.rs:4425-4436` |

#### 4.2.4 gate / smoke / 语言注入

| 变量 | 默认 | 含义与影响 | 位置 |
|---|---|---|---|
| `FAIO_GATE_SMOKE` | `fast` | `off` / `fast` / `full`；未设置默认 fast（不允许 `smoke:null` 准入） | `gate.rs:575-586` |
| `FAIO_SMOKE_FAST_SECS` | 5 | fast smoke 秒数 | `gate.rs:587-592` |
| `FAIO_SMOKE_FULL_SECS` | 300 | full smoke 秒数 | `gate.rs:594-599` |
| `FAIO_SMOKE_MIN_EXECS` | 1000 / 1000000（fast/full） | smoke 最低 execs（覆盖两者） | `gate.rs:601-609` |
| `FAIO_ORACLE` | 开（`!= "0"`） | 注入通用 oracle 头 `ffz_oracle.h`（长度守恒/往返/截断/任意不变量宏） | `c_tool.rs:181-200` |
| `FAIO_GUARD_INPUT` | 开（`!= "0"`） | 注入 guard page 输入包装：`LLVMFuzzerTestOneInput` 改名 + `ffz_guard.c`，把越界读变成 SIGSEGV | `c_tool.rs:165-180`、`:208-216` |
| `FAIO_UBSAN_HARD_FAIL` | 省缺 = 只让 ASan 硬崩（`-fno-sanitize-recover=address`） | `=all` 回退旧行为（UBSan 也 abort）；默认改 recover 是为了不让良性 UB 吃光片预算 | `c_tool.rs:144-149`、`:889-900` |
| `FAIO_OVERFLOW_CHECKS` | 关 | `=1` 时在 `fuzz/Cargo.toml` 打开 `[profile.release] overflow-checks` | `tool_rust.rs:93`、`:358-364` |
| `FAIO_RUSTDOC_JSON` | 无 | 用 rustdoc JSON 取真实签名（失败回退行扫描） | `api_surface.rs:14-25` |

#### 4.2.5 LLM

| 变量 | 默认 | 含义 | 位置 |
|---|---|---|---|
| `FAIO_LLM_API_KEY` / `OPENAI_API_KEY` | 必填 | API key（`from_env` 按序尝试） | `main.rs:668-697`、`openai.rs:37-39` |
| `FAIO_LLM_BASE_URL` / `OPENAI_BASE_URL` | 必填 | 端点 | 同上 |
| `FAIO_LLM_MODEL` / `OPENAI_MODEL` | 必填 | 模型 | 同上 |
| `FAIO_LLM_TIMEOUT_SECS` | 90（注释写 120s，常量 `DEFAULT_TIMEOUT=90s`） | 单请求硬超时 | `openai.rs:24-36` |
| `FAIO_LLM_RETRIES` | 6（夹 1..=10） | 请求最多尝试几次（网络抖动是常态） | `openai.rs:74-86` |
| `FAIO_LLM_REQUEST_SECS` | 120 | 会话层单次 LLM 请求预算（独立兜底） | `session.rs:32-35` |

#### 4.2.6 种子 / 语料 / 进化 / 记账

| 变量 | 默认 | 含义 | 位置 |
|---|---|---|---|
| `FAIO_SEED_ACCEPT_SECS` | 180 | 种子验收总时限（到点收手） | `seed.rs:534-541`、`:1031` |
| `FAIO_SEED_DIR` | 无（否则 `<base>/seed_extra/`） | 外部种子目录（绝对路径或相对 base） | `seed.rs:630-640` |
| `FAIO_SEED_EXTRA_MAX` | 64 | 外部种子最多吸收几个文件（≤1MB） | `seed.rs:671-674` |
| `FAIO_SEED_POOL_MAX` / `FAIO_SEED_POOL_ADD` | 2000 / 50 | 种子池上限 / 每轮新增上限 | `seed.rs:770-780` |
| `FAIO_SEED_ACCEPT` | `batch` | `batch|exit0`；batch = 每 harness 一次 `-merge=1` 验收 | `seed.rs:965-972`、`:979` |
| `FAIO_CORPUS_CAP` | 不设（无上限） | 语料条数上限（按体积升序保留） | `seed.rs:841-846` |
| `FAIO_CORPUS_COMPACT` | 开（`!= "0"`） | 轮首（共享池）/ 轮末（每路，增量门控）`-merge=1` 压缩 | `seed.rs`（`compact_corpus_resumable`） |
| `FAIO_CORPUS_COMPACT_SECS` | 不设（= 预算上限 900s） | **压缩预算的硬上限**（不再是"单次超时"）。默认预算 = round_wall × 5%，夹在 [60s, 900s] | `seed.rs::compact_budget` |
| `FAIO_MERGE_INPUT_TIMEOUT_SECS` | 不设（交给 libFuzzer 默认） | merge 的 `-timeout`（与 campaign 同口径，避免"merge 认为可用、campaign 认为 OOM"） | `seed.rs` |
| `FAIO_FUZZ_RSS_MB` | 不设 | 同值也会传给 merge 的 `-rss_limit_mb` | `seed.rs` |
| `FAIO_ELITE_HARNESS` | 无 | 上一轮精英源码路径（driver 注入；slot 0 原样保留） | `campaign_driver.rs:1054-1070`、`orchestrator.rs:5642-5646` |
| `FAIO_ELITE_MAX_LINES` | 1000（≥100） | 精英超过这么多行就放弃"继承"，改为重新生成入口 | `orchestrator.rs:5688-5697` |
| `FAIO_POOL_SIZE` | 3 | 精英池容量 `m` | `campaign_driver.rs:2012-2018` |
| `FAIO_POOL_MIN_UNIQUE_PCT` | 2（%） | 入池最低独享比例，低于它视为副本 | `campaign_driver.rs:2000-2010` |
| `FAIO_PRUNE_GAIN` | 8 | 饱和/剪枝的边际增益阈值 | `campaign_driver.rs:2030-2033` |
| `FAIO_PRUNE_FORCE` | 无（`=1` 强制） | 强制本轮回剪枝 | `orchestrator.rs:6363-6369` |
| `FAIO_RATCHET_METRIC` | `covered` | `edges` 可切回边覆盖口径（默认 covered，实测换 edges 会掉 31% 覆盖） | `campaign_driver.rs:2184-2193` |
| `FAIO_DIRECTION_COOLDOWN_ROUNDS` | 3（>0） | 失败方向冷却几轮（不做永久删除） | `orchestrator.rs:5840-5850` |
| `FAIO_FOCUS` | 无 | 手动覆盖"历史脆弱区"提示（否则从仓库文档自动提取） | `orchestrator.rs:5235-5249`、`focus.rs:42` |
| `FAIO_HARNESS_HINT` | 无 | 追加到 harness 系统提示的专项线索（来自 fix diff/advisory） | `orchestrator.rs:836-845` |
| `FAIO_REQUIRED_ENTRIES` | 无 | 本轮硬要求必须调用的入口名（逗号分隔，基准测试固定条件） | `orchestrator.rs:6543-6560` |
| `FAIO_ALLOW_ZERO_GAIN` | 关 | `=1` 允许零增量轮以 complete 收尾 | `orchestrator.rs:9548-9555`、`campaign_driver.rs:1700` |
| `FAIO_ALLOW_DOC_ONLY_ROUNDS` | 关 | 允许"只产出文档/无站点命中"的 guidance 轮 complete | `orchestrator.rs:413-426` |
| `FAIO_REQUIRE_PLATEAU` | 仅 C/C++ 开 | `1/true/on` 强制开；`0/false/off` 强制关；未设置时 `matches!(lang,"c"|"cc"|"cpp")` | `campaign_driver.rs:3352-3362` |
| `FAIO_CONFIRM_DOS` | 开 | `0/false/off` 关闭 `confirmed-dos` 一栏 | `findings_cmd.rs:552-563` |
| `FAIO_CONFIRM_ARITHMETIC` | 关 | `=1` 才把算术溢出当硬证据晋升 | `findings_cmd.rs:565-575`、`findings.rs:83` |
| `FAIO_REPLAY_VERIFIER` | `gdb`（无 gdb 则 `text`） | findings 重放验证器 | `findings_cmd.rs:1072-1082` |
| `FAIO_REPLAY_TIMEOUT_SECS` | 30（>0） | 单次重放验证超时 | `findings_cmd.rs:1218-1224` |
| `FAIO_REPLAY_MAX_SECS` | 无（按小时参数） | `faio replay` 预算秒数 | `replay_cmd.rs:802-810` |
| `FAIO_RUN_BASE` | 无（内部设置） | 自调用稳定副本位置：`<base>/.run/faio` | `campaign_driver.rs:158-206`、`:859` |
| `FAIO_AUDIT_GUIDANCE` | 关 | `=1` 启用同轮两臂审计实验 | `audit.rs:20-30` |
| `FAIO_REPAIR_CLAMP_K` | 关 | `=1` 在 `RepairPending` 收敛到单槽补丁 | `orchestrator.rs:5560-5567` |

> 剩余未展开但已确认存在的旋钮：`FAIO_LLM_*`（已列）、`FAIO_UBSAN_HARD_FAIL`（已列）、`FAIO_IGNORE_CRASHES`（已列）、`FAIO_SESSION_STALL_SECS`（已列）。`FAIO_REAL_RUSTDOC_JSON` 仅测试钩子（`api_surface.rs:550-553`），生产不读。

---


### 4.2.6.1 语料压缩契约（2026-11-25）

`-merge=1` 是唯一被实测支持的去重判据（体积型剪枝会毁深路径，见 `campaign_set.rs` 注释），
但它的代价是 `份数 × 每份回放耗时`，**不是一次固定 120s 就能干完的事**：

- **预算**：每轮压缩预算 = `round_wall × 5%`（`compact_budget`），夹在 `[60s, 900s]`；
- **估算**：`files × ms_per_file`（实测值，落在 `state/corpus_compact.json`，跨轮复用；
  首次用 50ms/份的保守默认），乘 2.5 安全系数得到单次超时；
- **可续跑**：merge 带 `-merge_control_file`。超时/被杀 → `Partial`，**保留 `.selection`
  与 control，不动 corpus**；下一次调用从断点继续。源集合指纹（份数 + 排序文件名哈希）
  变化时旧 control 作废，重头开始；
- **不重试超时**：对确定性超时重试 = 精确浪费预算；只有退出码 139（并发一次性 SIGSEGV）
  才允许重试；
- **两阶段替换**：旧文件先 `rename` 到 `corpus.old/`，成功才删；任一步失败回滚——
  不许出现"先删光再移入"的丢语料窗口；
- **次数**：轮首共享池 1 遍 + 轮末每路 1 遍（增量 ≥ `max(256, 池的 10%)` 才压）；
  **轮首不再每路各压一遍**（复制的是刚压过的池，边际收益 < 成本）；
- **可观测**：`state/corpus_compact.json`（`ms_per_file` + 最后一次的
  phase/before/est/timeout/selected/secs/outcome）与轮报告 `corpus_compact=...` 行。

## 5. 正常跑应该用什么参数

> 以下命令都以仓库根为工作目录，**可执行文件名是 `faio`**：`crates/faio-cli/Cargo.toml` 里包名是 `faio-cli`、并显式声明 `[[bin]] name = "faio"`，产物是 `target/release/faio`（`<base>/.run/faio` 是它的自调用快照）。`main.rs` 的 `#[command(name = "faio")]` 只影响 usage/help 里显示的名字。
>
> 三个场景都要求先导出 LLM 凭据（`agent-round` 缺凭据会直接报错，`main.rs:815-816`；`campaign` 走同一路径）：
>
> ```bash
> export FAIO_LLM_BASE_URL=https://api.example.com/v1
> export FAIO_LLM_MODEL=<model>
> export FAIO_LLM_API_KEY=<key>
> ```

### (a) 管线冒烟验证（最快确认"能跑通"）

```bash
./target/release/faio campaign \
  --crate smallvec --src ~/targets/smallvec --base ~/runs/smoke-smallvec \
  --preset smoke \
  --slices 2 \
  --total-secs 900
```

为什么这么给：

- `--preset smoke` = `k=8, fuzz_secs=60, agent_epochs=16, manager_epochs=14, tokens=3,000,000`（`campaign_driver.rs:3312`），是唯一"便宜但走完整链路"的档位；
- `--total-secs 900` → 计划轮数 `900/(60+240) = 3` 轮（`campaign_driver.rs:56-61`）。**不要**同时给 `--rounds`（该 CLI 没有这个参数，`main.rs:220-262`）；
- `--slices 2`：`floor_slices = min(3,2) = 2`，`slices_effective` 至少 2 片，**只是让判定"有资格"进入 2 片逻辑**；`judge_plateau` 还有第二个 `Insufficient`：`need_execs = max(3/(frac·λ_mean), FAIO_PLATEAU_MIN_EXECS=50000)`，样本不够就返回 `Insufficient("边际已很低但 execs 不足")`（`campaign_set.rs:268-277`、`:301`）。2 片 × 30s 多数到不了 5 万 execs，所以 60s 档更常见的结果仍是这个 `Insufficient`——**这正是冒烟不能判覆盖、更不能判漏洞的原因**（判定资格 ≠ 判定结论）；
- 60s 的 fuzz_secs 正好落在双层预算的**边界**（`fuzz_secs >= 60` 才启用 `plan_budget`，`main.rs:842-846`）。但要注意：`plan_budget(60,1,k)` 里 `global_target=15`、SP 池只剩 45s，`affordable_sp_count = 45/60 = 0`，于是 **SP 层被显式关闭、全局层独享 60s**（`budget.rs:284-297`）。所以 smoke 只验证「全局层」分支；想顺带验证 SP 层，把 `--fuzz-secs` 提到 ≥80s（例如 120s：global=30s、SP 1 路 90s）；
- 想看 smoke 是否真的执行了 gate：默认 `FAIO_GATE_SMOKE=fast`（每槽 5s，≥1000 execs，`gate.rs:552-566`）。

预期落盘：`~/runs/smoke-smallvec/r1..r3/`、`manifest.json`、`report.md`、`findings-report.md`。

### (b) 单目标真实挖洞（长跑）

```bash
# Rust 目标
./target/release/faio campaign \
  --crate <crate> --src ~/targets/<crate> --base ~/runs/<crate>-$(date +%Y%m%d) \
  --preset campaign \
  --k 8 --fuzz-secs 1800 --slices 3 \
  --agent-epochs 20 --manager-epochs 16 \
  --max-round-tokens 8000000 \
  --total-budget 60000000 \
  --total-secs 21600          # 6h，按 1800+240 算约 10 轮

# C/C++ 目标（C 路线会打开 plateau 硬门）
./target/release/faio campaign \
  --crate <name> --lang c --src ~/targets/<name> --base ~/runs/<name>-$(date +%Y%m%d) \
  --preset campaign --k 6 --fuzz-secs 1800 --slices 3 \
  --agent-epochs 20 --manager-epochs 16 --max-round-tokens 8000000 \
  --total-budget 60000000 \
  --total-secs 21600
```

关键取舍（都有源码依据）：

- **`--k` 不要超过 12**（clap 上限 `1..=12`，`main.rs:239-240`；执行层硬上限也是 12，`campaign_set.rs:29`、`:430-435`）；
- **`--fuzz-secs 1800` 会走双层**：`plan_budget(1800,1,8)` → `global_target=min(1800/4,180)=180`、`sp_total=1620`、`sp_count=min(1620/60,8)=8`、`per_sp=floor(1620/8)=202s`；余数 `1800-202×8=184s` **全部归全局层**（`budget.rs:299-301`），所以实际是 `global=184s`、SP 每路 202s。真实每槽只拿到 ~200s，这是设计（全局层吃串行长预算，SP 层并行吃短预算）；
- **`--slices 3` 在双层下是「每层各 3 片」**：`run_double_layer` 用 `slices` 同时切全局层与 SP 层（`orchestrator.rs:9920-9923`、`:9975-9976`）；每片 `duration = 层秒数/3`（全局 ≈61s、SP ≈67s）。因为 `floor_slices=3`，这正好能被 plateau 判据消化；
- **`--total-budget` 必须有**：10 轮 × 单轮 8M 的最坏值是 80M，`--total-budget 60000000` 才是真正的兜底；只给 `--total-secs` 时，`Progressing` 类的 degraded 不会停链（见 §5.1），钱仍按轮次烧（`:1235-1264`）；
- **C 目标默认 `FAIO_REQUIRE_PLATEAU=1`**：任何 measured 槽没到 `saturated*` 就把本轮判 `degraded / plateau_unreached`（`campaign_driver.rs:1289-1304`、`:3357-3362`）。这是 C 路线"没收敛就不算完成"的口径；Rust 目标默认关，行为与历史一致。

### (c) 多轮进化（跨轮精英 + guidance 前递）

```bash
./target/release/faio campaign \
  --crate <crate> --src ~/targets/<crate> --base ~/runs/<crate>-evolve \
  --preset campaign \
  --k 8 --fuzz-secs 1200 --slices 3 \
  --agent-epochs 20 --manager-epochs 16 \
  --max-round-tokens 6000000 \
  --total-budget 60000000 \
  --total-secs 43200          # 12h
```

- `--total-budget` 是**跨轮** token 总预算（`main.rs:259-261`），用尽时先写本轮完成标记再显式停止（`campaign_driver.rs:1235-1264`）；`--max-round-tokens` 是**单轮**上限（见 §6）；
- 进化链的真实机制：`rN/coverage_guidance` → `r(N+1)/inputs/prev_guidance`（逐字节校验，`campaign_driver.rs:63-143`）、`<base>/elite.json` → 下一轮 `FAIO_ELITE_HARNESS`（`:1054-1070`）、精英池 `state/pool.json`（`:1833-1835`）；
- 失败方向不会永久消失，只冷却 `FAIO_DIRECTION_COOLDOWN_ROUNDS=3` 轮（`orchestrator.rs:5840-5850`）；
- 想复现/回放某条已知 bug，用 `--commit <fix 前 sha>`（`main.rs:256-258`）配合 `faio replay`，或直接用 `faio replay` 子命令（`main.rs:106-107`）。

### 5.1 为什么 `--slices` 默认 1 时 plateau 收敛判据无效

这是**数学问题**，不是配置口味问题。把源码里的公式串起来：

```
budget           = spec.duration × spec.slices        (campaign_set.rs:1279)
min_slice_d      = min(FAIO_MIN_SLICE_SECS=1200, budget/2)   (:1280)
floor_slices     = min(3, spec.slices)                (:1282)     // --slices 1 → floor=1
slices_effective = max(budget/min_slice_d, floor_slices).min(spec.slices)   (:1283-1287)
                 = ... 最后一定 .min(spec.slices) → 上限就是 1
```

- `--slices 1` → `spec.slices = 1` → `floor_slices = 1`，且最后一步 `.min(spec.slices)` 把结果**钉死在 1**。所以该层永远只有 1 片。
- `judge_plateau` 的第一条就是"有效片 < 2 → `Insufficient("切片不足2片")`"（`campaign_set.rs:231-234`）。1 片永远进不了 `Saturated`。
- driver 的硬门 `unplateaued_slots` 只认 `saturated*` 前缀（`campaign_driver.rs:3366-3382`），因此 `Insufficient` 会被当成"未收敛"。
- 对 C 目标（`FAIO_REQUIRE_PLATEAU` 默认开）结果就是：**只要该轮有 measured 槽、且 `state/plateau.json` 里存的不是 `saturated*`，本轮就一定被判 `degraded / plateau_unreached`，写不出 `status=complete`**（`campaign_driver.rs:1289-1304`）。反例（不触发该门的轮次）是「一个 measured 槽都没有」：此时 `state/plateau.json` 是空对象，`unplateaued_slots` 返回 `None`（`:3366-3382`），门不生效。
- **但"degraded"既不该重跑，也不等于"完成"**：`plateau_unreached` 被归类为 `DegradedKind::Progressing`（`:3619`，注释明确"这不是失败，还在长"，`:3521`），`can_continue = true`（`:1474`），marker 写 `status=degraded, continued=true`（`:1486-1516`）。于是它落进三态里的**推进**（`RoundOutcome::Advanced`，`:873-881`）：续跑判据 `RoundOutcome::moved_on()` 为真，**下一次运行会跳过这些轮次，不会归档重跑**（`:1137-1163`）。真实后果更值得注意：`Progressing` **不消耗任何 streak**（`:1518-1524`），链不会停，会一路烧到 `--total-secs` / `--total-budget`；而报告抬头是「轮数: N（完成 X / 推进 Y / 失败 Z）」（N = 轮目录数，`:1809-1825`），这些轮只进"推进"、不进"完成"，所以会出现「完成 0 / 推进 N」——**`rounds_advanced` 不是成功数**（`round_tally` `:954-964`）。分母也可能一直没能冻结（`frozen_denominator` 只在某轮目录里存在 `coverage/denominator.json` 时被设置，`:1100`、`:1156-1161`、`:1338-1344`）。**要停就显式设 `--total-budget`（或 `--total-secs` 到期）。**

反过来，要让 plateau 有结论，必须让某层预算够切成 ≥2 片。由于 `min_slice_d` 会被 `budget/2` 夹住，**总预算 ≤2400s 时 `budget/min_slice_d` 恒为 2**，于是 `--slices ≥3` 会被 `floor_slices=3` 抬到 3 片（每片 `budget/3`）。所以：

- 现实建议：`--slices 3` + 让每层 ≥1800s（本仓库的 `campaign` preset 是 600s，所以必须显式调大 `--fuzz-secs`）；
- 想让 `--slices N`（N>3）真的生效：该层预算 ≥ `N × 1200s`，或调小 `FAIO_MIN_SLICE_SECS`（但要接受"每片重放整份 corpus"的回放税，`campaign_set.rs:1266-1272`、`:1299-1313`）；
- 单层（`fuzz_secs < 60`）时 `budget = fuzz_secs × slices`，同样受这套 clamp 支配。
- 两个读日志的注意点：① 「切片数自适应」只在 `slices_effective != spec.slices` 时打印（`campaign_set.rs:1289-1297`），**日志里没有这行 ≠ 切片没生效**（恰恰相反，相等时它就是静默的）；② `slice_duration = budget / slices_effective` 是 `Duration` 整数除法（`:1288`），除不尽会向下取整，不要按"恰好等于"读。

---

## 6. 三类预算的区别（片时长 / 片数 / 每轮 token）

| 预算 | 谁决定 | 判定点（代码） | 超了会怎样 | 影响什么 |
|---|---|---|---|---|
| **片时长** | `--fuzz-secs`（双层时还要除以 `slices`） | `slice_duration = budget / slices_effective`（`campaign_set.rs:1288`）→ 写成 `-max_total_time`（`:1155`）→ 命令超时 `slice+120s`（`:1338`、`:1343`） | 进程被 libFuzzer 按 `-max_total_time` 收口；命令层再兜 120s；崩溃早退会把剩余时间续跑回去（`:1350-1418`） | 单槽能拿到多少真实 execs；`FAIO_FUZZ_INPUT_TIMEOUT_SECS` 跟着它变（`:539-550`） |
| **片数** | `--slices`，再被 `FAIO_MIN_SLICE_SECS` 与 `floor_slices` 夹 | clamp 数学 `campaign_set.rs:1283-1287`；收敛判定 `judge_plateau`（`:230-319`）；提前停 `:1596-1690`；落盘 `state/plateau.json`（`orchestrator.rs:5269-5288`）；driver 门 `campaign_driver.rs:1289-1304` | 收敛就提前 `break`（省预算）；未收敛且 `FAIO_REQUIRE_PLATEAU=1` → 本轮 `degraded` | **决定"这轮算不算完成"**，也决定跨轮续跑行为（`campaign_round_complete.json` 的 status） |
| **每轮 token 上限** | `--max-round-tokens`（0=∞） | `RoundConfig.max_round_tokens`（`orchestrator.rs:465`）→ LLM 客户端预算 `max_tokens_per_round`（`main.rs:826-828`）→ 派活闸门 `round_budget_exhausted`（`orchestrator.rs:11386-11400`、`:11267-11273`）→ 槽位状态 `budget_exhausted`（`:6815`）→ K 可负担路数（`:5524-5531`） | 到线**显式停止派活**并记录原因，**不静默降 K**（`:11264-11284`、`:5520-5535`） | LLM 花的钱（真正的现金成本）；不足会砍 K 路与 repair 机会 |

补充两点：

1. **会话级 token 二级门**：单会话到 80% 注入"立刻总结并 exit"的紧急提醒，到 100% 强制终止（`session.rs:9`、`:459`、`:896`）。这与轮级 `max_round_tokens` 是两套闸门，不要混。
2. **跨轮 token 预算**（`--total-budget`）是第三层：`sum_round_tokens` 累加各轮 `round_report.json` 的 `tokens`（`campaign_driver.rs:3189`），用尽即停（`:1240-1264`）。

---

## 7. 常见坑（2026-11-23 实测，均可在源码里定位）

### 7.1 FORTIFY 撞名：目标里有成员叫 `printf`

编译 flag 里固定带 `-D_FORTIFY_SOURCE=3`（`crates/faio-agents/src/c_tool.rs:150-154`）。如果目标结构体有成员叫 `printf`，宏展开会把它改写成 `__printf_chk`，报 `no member named '__printf_chk'`（`orchestrator.rs:4791-4796` 的注释）。自愈：

- 判据是"`error:` 行里同时含 `__` 与 `_chk`"（`build_heal.rs:524-533` `fortify_macro_collision`）；
- 命中就 `strip_fortify` 去掉该 flag 重试一次，而不是判死（`orchestrator.rs:4831-4838`）。

### 7.2 `build.sh` 自检段：路径猜错 + 顶层 `continue` → 假失败

模板/LLM 写的 `build.sh` 常在尾部自检"有没有插桩"。两个具体故障：

- 自检里 `nm "$BUILD_DIR/libx.a"` 路径猜错 → 计数 0 → 脚本判断"没插桩" → 写 `continue`，而 `continue` 不在循环里 → **bash 直接 exit 1**（`orchestrator.rs:4794-4800`）；
- 修法有两道：运行前静态体检（`top_level_loop_control` 纯机制按 `do/done` 深度判定，`build_heal.rs:587-616`）就先把尾部自检段摘掉（`orchestrator.rs:3196-3209`）；失败后还有"摘自检重试"路径（`:4801-4822`）；
- 最后一层兜底：**产物已就绪就以产物为准**（`library_artifact_ok`，`build_heal.rs:623`；`orchestrator.rs:4840-4852`）。

### 7.3 DWARF5 vs GNU ld 2.38

clang 14 默认产 DWARF5，Ubuntu 22.04 的 GNU ld 2.38 读到某些 FORM（0x23）直接报 `DWARF error: invalid or unhandled FORM value`，链接失败；机器上没有 lld/gold/mold，只能降调试信息版本（`crates/faio-agents/src/c_tool.rs:127-134`，固定 `-gdwarf-4`）。两道额外保护：

- 能力报告读产物 DWARF 版本，>4 直接判失败并给出"加 `-gdwarf-4` 后重编"的修法（`orchestrator.rs:2016-2026`、`:2124-2126`）；
- 给 `build.sh` 补 flag 时，只有没有 `-gdwarf-4/-gdwarf-5` 才追加 `-gdwarf-4`（`orchestrator.rs:3109-3115`）。

### 7.4 `nm` 未定义行只有两列

`nm` 输出里已定义行是"地址 + 类型 + 名字"三列，未定义行是"类型 `U` + 名字"**两列**。按固定列偏移解析会把名字读成类型、或把类型读成名字。仓库里的正确做法（`crates/faio-agents/src/link_resolve.rs:78-96`）：

```rust
let toks: Vec<&str> = l.split_whitespace().collect();
if toks.len() < 2 { return None; }
let ty   = toks[toks.len() - 2];
let name = toks[toks.len() - 1];
if ty == "U" || ty == "w" || ty == "v" { return None; }   // 未定义/弱符号不算提供者
```

黄金用例就在 `link_resolve.rs:218-223`（`"0000 T deflate\n                 U deflateInit_\n"` → 只认 `deflate`）。相关约定：

- 提示词明确禁止用 `nm -g --defined-only` 查插桩（那样永远是 0，会把好构建误判成"插桩丢失"，`prompt.rs:829-830`）；
- `nm -D` 只列动态符号表，对 `.a` 会"成功但没符号"，不能据此判未插桩（`build_heal.rs:1275`）；
- 也**不能** `| nm -`：`nm` 把 `-` 当文件名而不是 stdin（`build_heal.rs:666`）。

### 7.5 gate 与"注入口径"：注入改了源码，gate 就全隔离

`Gate::admit` 会比较"compiled 副本"与"从 body 推出的 wrapper"是否逐字节相同，不同就 `source_copy_mismatch` 隔离（`gate.rs:270-300`）。而 C 流水线在编译前会 `inject_mirror_record`（崩溃前落盘镜像调用），于是 compiled 永远比 expected 多一行 → **所有 harness 被隔离**。源码里的修法是对 expected 施加**同一个幂等注入**再比对（`gate.rs:280-296`）。

推论（对使用者）：

- 任何"编译前注入"（mirror / guard / oracle）都必须同时进入 gate 的期望值，否则表现为"能编译、但 campaign 一个槽都不跑"；
- gate 的 key 还包含 `seeds/accepted.json` 的 sha（`gate.rs:224-229`、`:232-251`）和 `policy_hash`（`:467`）。所以**换种子验收策略 / 改 gate 策略都会让旧准入失效**，旧 `gate/<id>.json` 不能复用；
- `--injected`（注入靶子）**不是**一条 finding 的证据：它只把词表记成 `confirmed-injected`，硬证据门仍然要满足（`findings_cmd.rs:390-424`），报告里也单列、不与真 crate 混算（`findings.rs:547-582`、`findings_report.rs:55-75`）。

### 7.6 资源类 artifact 不计入"确认"

`is_crash_evidence` 把 `timeout-`/`oom-` 也算证据（`campaign_set.rs:622-638`），但**确认阶段明确跳过它们的 3 次重放**，直接记 `Unverified`（`:1077-1093`）——因为每个要等满 `replay_timeout`（默认 60s），47 个 artifact 里 8 个 timeout 就能静默 8×60s、触发 600s stall 看门狗（`:1077-1081` 注释）。结果：

- 它们**不会**出现在 `crashes` 里（只有 `Confirmed` 才进，`:1139-1142`），而是进 `<fuzzer>/crashes/suspected_crashes.json`（`:1806-1808`、`:1868`）；
- 资源类证据由 `findings-report.md` 单独一栏统计（`findings_report.rs:429-...`，文件读 `<base>/resource_artifacts.json`，`:494-505`）；
- `slow-unit-*` 不是崩溃，是性能信号：会被 `park_slow_inputs` 移出热语料（`campaign_set.rs:704-714`），并作为 `slow_units` 单独记（`:339-344`）。

### 7.7 看门狗容差与阶段额度

五层计时器，数值必须"内层严格小于外层"，否则会互相误杀：

| 层 | 阈值 | 默认 | 位置 |
|---|---|---|---|
| 单会话心跳 | `FAIO_SESSION_STALL_SECS` | 120s（注释要求"必须显著小于 driver 的轮级 stale"） | `orchestrator.rs:3962-3972` |
| 编排器内部看门狗 | `FAIO_STALL_SECS`，`2×` 才 abort | 600s（>30 生效） | `orchestrator.rs:4145-4158`、`:4168-4174` |
| driver 心跳 | `FAIO_HEARTBEAT_STALE_SECS` | 300s | `campaign_driver.rs:560-567` |
| driver 输出静默 | `FAIO_SILENCE_SECS` | 900s（stdout 不是文件则自动跳过） | `campaign_driver.rs:428-436` |
| 整轮硬超时 | `FAIO_ROUND_TIMEOUT_SECS` | `fuzz_secs×(k×2+2)+45min`，≥90min | `campaign_driver.rs:388-398` |

"阶段额度"是 `state/phase_allowance.json`：长阶段（campaign-set / coverage）会把自己的预算写成 `allow_secs` 抬高看门狗阈值，函数返回时 RAII 删除（`orchestrator.rs:10011-10019`、`:10036`、`:8243`）；看门狗取 `max(env_limit, allowance)`（`:4206`）。**已知坑**：额度文件被删的那一刻 `limit` 回落，若 `quiet` 早已超过新阈值就会立刻写 `stall.json`、600s 后 `exit(71)`——所以实现改成"按时刻差计时 + 额度变化重新计时"（`:4181-4205` 注释），abort 前还会按进程组杀整棵子进程树（`:4274-4299`）。

---

## 8. 未读范围与未验证事项

**未读（不代表不存在，只代表本文没据此下结论）**：

- `crates/faio-agents/src/tool.rs`（1,482 行，工具注册/沙箱只读了证据目录相关段）、`tool_rust.rs`（1,712 行）、`c_tool.rs`（1,417 行，只读 140–220）、`build_heal.rs`（1,762 行，只读函数定位）、`render.rs` / `render_profile.rs` / `prompt.rs` / `panic_table.rs` / `api_surface.rs`（点查）、`audit.rs`、`oracle.rs`、`environment.rs` 的 `ExitGate`、`session.rs` 的 600 行以后；
- `crates/faio-cli/src/findings_cmd.rs`（2,254 行，点查）、`guidance_cmd.rs`（787 行）、`replay_cmd.rs`（1,911 行）、`repair_cmd.rs`（370 行）、`coverage_c.rs` 的 385–650 与 950 以后、`campaign_driver.rs` 的 1440–4300（只点查）、`orchestrator.rs` 的 5400–15700（点查约 1800 行）；
- `crates/faio-store/src/store.rs` / `resume.rs` 细节、`crates/faio-testkit/*`、`crates/faio-cov/src/profile.rs`（1,176 行，只看了 `freeze/covered_by` 的签名）；
- 仓库根的历史文档（`PROGRESS.md`、`AUDIT-2026-11-22-code-level.md`、`docs/*.md`）未作为事实来源使用（只在源码注释里被引用）。

**未验证（源码里没读到直接证据）**：

1. ~~`crates/faio-cli/Cargo.toml` 的 `[[bin]]` 名是否为 `ff`~~ → **已结案**：bin 名是 `faio`（`crates/faio-cli/Cargo.toml:1-2`；`target/release/faio`；`~/runs/gpac-v1/manifest.json` 的 `binary` 字段）；
2. `--slices` 在真实 1800s 预算下的**实际**片数/收敛标签（结论来自公式推导 + 源码复核，未实跑）。现有实跑样本只覆盖 `slices=1` 的退化分支（`state/plateau.json` 实值为 `insufficient(切片不足2片)`），自适应分支**零样本**；可用不花 LLM 钱的 `campaign-set` 造正例：复用 `r1/harnesses`，`--slices 4 --slice-secs 15` → 期望 3 片 × ~20s + 日志「切片数自适应 configured=4 effective=3」；
3. `FAIO_REQUIRE_PLATEAU` 对 Rust 目标的实际影响（代码默认关，但历史文档可能有别的用法，未读）；
4. `anchor_from_ubsan` / `ub_kind` 等 triage 细分判据（只读了模块头部与入口，未逐条读）；
5. `faio coverage` 的 Rust 分支在"某槽 corpus 崩"时的具体跳过集合（读了日志文案，未构造用例）；
6. `phase_allowance.json` 的写入数值在 coverage / campaign-set 两处的具体公式（读了 `:8243`、`:10036` 两个写入点，未读完整函数体）。

**源码内部的小不一致（读到时记录，供后续修文档/修代码的人核对）**：

- `crates/faio-core/src/lib.rs:3` 声明"零 I/O"，但 `crates/faio-core/src/budget.rs:58` 读 `/proc/meminfo`；
- `crates/faio-agents/src/lib.rs:4-5` 声明不依赖 `faio-cov`，但 `crates/faio-agents/Cargo.toml:13` 是依赖；
- `crates/faio-llm/src/openai.rs:25` 注释"120 秒"，常量是 90s（`:26`）；
- `crates/faio-exec/src/campaign_set.rs:1270` 注释写 `FAIO_MIN_SLICE_SECS` 默认 600s，代码默认 1200（`:1277`）；
- `crates/faio-agents/src/orchestrator.rs:4084` 的 `progress_trace` 注释写 `<root>/state/progress.jsonl`，但实现是 `dir.join("progress.jsonl")`（`dir` 为入参，`:4104`）；真正写 `state/progress.jsonl` 的是 `trace_step`（`:4084-4100` 之前的 `trace_step`，看门狗在 `:4166` 读它）；
- `crates/faio-agents/src/gate.rs:711` 注释写"smoke 崩溃产物复制到 `crash_reports/smoke_<id>/`"，实现 `gate_crash_dir` 返回的是单目录 `<round>/crash_reports/smoke`（`:630-637`）。

---

## 附录 A：实跑产物补充（**非源码证据**）

> 来源：`~/runs/gpac-v1` 实跑样本，由 Technical Writer（agent-77）核对后提供；本节把"运行期观测"与"源码结论"分开标注。原则：能在源码里定位写入点的，按源码引用（见 A.1）；只有观测、没有源码证据的，明确写"未验证"。

### A.1 实跑产物 → 源码写入点（**全部已定位**）

此前标注"未验证写入点"的两项，复核后都在源码里（第一次 grep 因 `head -20` 截断而漏读，属查证方法问题，非代码问题）：

- `rN/state/coverage_degraded.md`：本轮覆盖降级的人读说明（样本内容"coverage 超时 >300s"）← `orchestrator.rs:9280` 写文件，`:9281` 拼 `coverage_degraded: {reason}（state/coverage_degraded.md）`；
- `<base>/state/repair_failures.json`：repair 计数落盘到**轮外**（`orchestrator.rs:1154-1159`，加载见 `:1388`，保存见 `:7170-7190`）。

### A.2 与源码一致的实跑观测

- `rN/state/stall.json` 字段 `{quiet_secs, limit_secs, last_step, tasks[]}` 与 `crates/faio-agents/src/orchestrator.rs:4240-4249` 构造的 JSON 完全一致；
- `rN/state/phase_allowance.json` 的 `allow_secs` 与 `orchestrator.rs:4178` 读取的键一致（`phase` 字段**未验证**）；
- `rN/crash_reports/harness_XXXX_triage.json` 是 `faio triage` 在写 `.md` 之后同目录写的机器可读版（`crates/faio-cli/src/triage_cmd.rs:134`），与 `.md` 成对存在；
- 目录形状与 §3.10 一致：`harnesses/`、`fuzzers/fuzzer_XXXX/{corpus,coverage}`、`fuzzers/global/`、`gate/`、`coverage/`、`coverage_guidance/`、`crash_reports/`、`state/`、`transcripts/`。

### A.3 一个"看起来矛盾、其实可解释"的样本

样本 r1：78 个 crash artifact，但 `confirmed=0`。可解释链：

1. triage 判定 `unclassified`（exit=77，"fuzz target exited"，见 `crash_reports/harness_0001_triage.md`）；
2. 崩溃确认阶段只把 `Confirmed` 计入 `crashes`，其余进 `suspected_crashes.json`（§3.7，`campaign_set.rs:1806-1868`、`:1139-1142`）；
3. 本轮 coverage 降级（`state/coverage_degraded.md` 写超时 >300s），而覆盖降级不阻塞轮次继续（§3.8，`coverage_cmd.rs:369-388`）。

所以"artifact 数 ≠ 漏洞数"是设计结果，不是证据丢失。

### A.4 根 `README.md` 的一处已知错误（给改根 README 的人）

根 `README.md` 第 49–55 行示例里的 `--rounds` 在 `faio campaign` 上**不存在**：`CampaignCliArgs` 没有 `rounds` 字段（`crates/faio-cli/src/main.rs:220-262`），clap 会直接报 unexpected argument（agent-77 实测）。轮数只能由 `--total-secs` 间接给出：`total_secs / (fuzz_secs + 240)`（`campaign_driver.rs:52-61`）。

### A.5 冒烟能验什么、不能验什么

`--preset smoke` 每槽 60s（`campaign_driver.rs:3312`）。这个预算下 **SP 层被关闭**（`affordable_sp_count=0`，`budget.rs:284-297`），全局层独享 60s：`--slices 2` → 2 片 × 30s，`--slices 3` → 3 片 × 20s（远低于 `FAIO_MIN_SLICE_SECS=1200`，片数被 `floor_slices` 兜住）。片数是凑够了，但 execs 很可能仍低于 `FAIO_PLATEAU_MIN_EXECS=50000`，plateau 照样返 `Insufficient("边际已很低但 execs 不足")`（`campaign_set.rs:268-277`）。结论：冒烟验证「链路能通、产物齐全、gate/续跑标记正确」，**不能**用来判覆盖、更不能判漏洞；真实挖洞请用 §5(b) 的长跑参数。
