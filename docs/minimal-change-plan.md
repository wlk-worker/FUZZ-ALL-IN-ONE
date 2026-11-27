# 最小改动实现方案：面向 Rust 的单库多线程 FuzzAgent

前提：`docs/rust-fuzzagent-spec.md` 定义**复刻什么**（Manager 状态机、7 agent、33 工具、产物布局）。
本文件定义**怎么用最少改动做到，且把并行度投到同一个库上**。

---

## 0. 立场：和 FuzzAgent 相反的地方，只有一处

| | FuzzAgent | 我们 |
|---|---|---|
| fuzzing 单位 | **一个库 = 一个 fuzzer 进程**（`FuzzerExecutorAgent` prompt：一次只能跑一个） | **一个库 = N 个 worker 进程**同时打 |
| 并行度来源 | 多库并发（论文 240 线程 = 240 个库） | 单库内的多 harness × 多实例 |
| 优化目标 | 广度：覆盖尽可能多的库 | 深度：一个库挖到底 |

其余一切照抄：Manager 状态机、7 个 agent 的白名单与 `exit` 判据、33 个工具语义、产物布局、fuzzer 状态机、三套插桩、六级覆盖率、crash 三分诊。

**唯一必须改的工具签名**：`run_fuzz_target` 从"跑一个 fuzzer"变成"跑一组 fuzzer，每组分到多路 worker"。

---

## 1. 多线程落在哪

单机上 32 线程，目标是**把 32 个 worker 全部压在这一个库上**。

### 1.1 槽位池（slot pool）

```
                ┌─────────────── Manager（串行，LLM）───────────────┐
                │  派活 → FuzzerExecutorAgent（一次任务）            │
                └───────────────────────┬──────────────────────────┘
                                        │ run_fuzz_target("all")
                     ┌──────────────────▼───────────────────┐
                     │       SlotScheduler  K = 32          │
                     │  - 免费槽位按 harness 进度动态分配     │
                     │  - 一个 (harness, seed) 占一个槽位     │
                     └──┬────────┬────────┬────────┬────────┘
                        │        │        │        │
                   w0 harness_000  w1 harness_000  w2 harness_001 ...
                        │        │        │        │
                        └────────┴────────┴────────┴──► 共享 corpus（按 harness 分目录）
                                                         共享 -artifact_prefix
```

- **槽位总数 K** = `min(32, cpu_count)`，可配置。默认填满。
- 分配策略：`NOT_EXECUTED` 的 harness 优先占槽；同一 harness 内每多一个 worker 的边际收益递减，所以 **首轮均分、之后按"最近 60s 是否产生新覆盖"加权**——停滞的 harness 让出槽位给有进展的。
- 每个 worker = 一个独立 libFuzzer 进程：`-seed=<slot_id>`、`-reload=1`、`-artifact_prefix=<crashes>/`、共享该 harness 的 corpus 目录。
- 进程组回收：SIGTERM → 5s → SIGKILL → `wait()`（`faio-exec` 已有）。

**并行度是真实的**：32 个 OS 进程，不是 async 假并发。

### 1.2 覆盖率与 plateau 怎么算

libFuzzer 每个实例只报自己的 `#N cov: X ft: Y`。N 路并行时**不能取 max**——取 max 会严重低估。

正确做法：本轮结束/阶段检查时，把该 harness 的共享 corpus 拿去做一次 **union 覆盖计算**（`-runs=0` 回放 + `-merge=1` 或 sancov 去重），得到的才是这个 harness 的真实覆盖。

- **harness 级 plateau**：该 harness 的 union 覆盖率连续两次阶段检查变化率 < `0.0001` 且 `ft` 变化率 < `0.01` → `PLATEAU`
- **campaign 级结束**：全部 harness 都 plateau，或总预算耗尽

### 1.3 与 agent 层的关系（保持串行）

Manager 依旧阻塞式派活，一次派 `FuzzerExecutorAgent`，agent 调一次 `run_fuzz_target` 就把 32 个槽位跑满。**agent 层不加并发**——它的状态机依赖"派活阻塞、返回后重新观察"。

---

## 2. 工具签名改动（唯一一处）

```
FuzzAgent:  run_fuzz_target <fuzzer_id>              # 一个 harness
我们:       run_fuzz_target <fuzzer_id> [<fuzzer_id>...]   # 一组 harness，内部多 worker
            run_fuzz_target all                        # 所有已编译未跑的 harness
```

`FuzzerExecutorAgent` 的 prompt 要改一句：原文 "You can only execute a fuzzing process simultaneously" → "You may run all ready harnesses at once; the tool distributes workers across cores automatically."

其余工具签名、超时、语义全部照抄。

---

## 3. 复用 / 新增 / 不动

### 完全不动

| crate | 复用点 |
|---|---|
| `faio-core` | `ProcessOutcome`、`TargetObservation`、`Stage`、`CoverageSnapshot`、`Gap` |
| `faio-store` | 原子写、`COMMIT`、`resume()`（替代 `PROJECT_VMS` 快照） |
| `faio-exec` | **多进程 libFuzzer、`apply_instance_flags`、进程组回收、artifact 分类、stats 解析** —— 槽位池的核心就在这里，只需把"单 target × N 实例"扩成"M target × N 实例" |
| `faio-cov` | `llvm-cov export`、过滤、`rustfilt`、`Gap` |

`faio-exec` 的改动是**扩展而非重写**：现在它的实例配置是 `(target, instance_idx)`，改成 `(target, slot_id)`，并把 target 从单值改成集合。

### 只加不删

| crate | 改动 | 估计 |
|---|---|---|
| `faio-llm` | 原生 function calling：`ToolSchema` / `ToolCall` / `LlmResponse.tool_calls` / `tool_call_id` 消息 | ~200 |
| `ff-agent` | 删掉重写（现含我发明的文本 JSON 协议）：独立历史、pre/post hook、`exit` 拒绝、token 两级、工具白名单 | ~350 |
| `faio` | 加 `--mode agent`，旧路径保留 `--mode pipeline` | ~200 |

### 全新

| crate | 内容 | 估计 |
|---|---|---|
| `ff-tools` | 33 工具里的 Rust 子集；**`SlotScheduler` 在这里** | ~1100 |
| `faio-agents`（外壳重写） | 7 agent 白名单 + `exit` 判据 + prompt 移植 + Manager 状态机 | ~700 |

**合计约 2550 行**（比上一版多 400，多出来的就是槽位池和 union 覆盖率）。

---

## 4. 阶段与验收

| 阶段 | 交付 | 验收 | 依赖 |
|---|---|---|---|
| **R0** | `faio-llm` function calling | 脚本化 client 完成 tool_call → 执行 → `tool_call_id` 配对往返 | — |
| **R1** | `ff-agent` 循环 | 三条路径单测：`exit` 被拒并注入提醒 / token 80% 提醒 / 异常不中断 | R0 |
| **R2** | `ff-tools` 14 个核心工具 + **槽位池** | 单 crate、3 个 harness、K=16：`top` 能看到 16 个并发进程；union 覆盖率随轮次上升；harness 级 plateau 判定正确 | R1 |
| **R3** | 7 agent + Manager | 真 crate 从零走完 INITIALIZATION → HARNESS → EXECUTION，产出 `report.md` | R2 |
| **R4** | 六级覆盖率 + `call_chain_analysis` + guidance 报告 | 产出 `harness_<id>_guidance.md` 并被 HarnessAgent 消费 | R3 |
| **R5** | crash 线 | 构造 crate-bug / harness-bug 各一，triage 判对，`#[test]` 复现能跑 | R2 |

R2 结束时就已经是"单库多线程的 FuzzAgent"骨架了。

---

## 5. 必须照搬的三个机制

### 5.1 fuzzer 状态机（每 harness 一份）

```rust
enum FuzzerState { NotExecuted, Crashed, HarnessBug, LibraryBug, Plateau, Fixed }
```

`Crashed` → CrashAnalyzerAgent triage → `LibraryBug` / `HarnessBug`。
`run_fuzz_target` 按状态**拒绝重跑**：`Crashed` 拒绝，`Plateau`/`LibraryBug` 提示"不用再跑，退出上报"。

阈值照搬：`COVERAGE_SATURATION_THRESHOLD = 0.0001`、`COVERAGE_FT_SATURATION_THRESHOLD = 0.01`、观察间隔 60s、单次上限 3600s。

### 5.2 沙箱

FuzzAgent：`bwrap --ro-bind / / --dev /dev --proc /proc --unshare-net --bind <output> <output> --bind <crash> <crash> --tmpfs /tmp --die-with-parent --new-session`，每个 fuzzer 一套。

Rust 侧照搬；WSL 里若 `bwrap` 不可用，退化为独立进程组 + 目录隔离，**并在报告里标注隔离等级降级**，不假装等价。

### 5.3 语料最小化

不用 `-merge=1`（FuzzAgent 明确说慢）。并行收集覆盖点后贪心挑选。
我们多线程后可以更直接：**槽位空闲时把最小化当低优先级任务跑**，不阻塞 fuzzing。

---

## 6. 不该做的事

- 不在 agent 层加并发 —— Manager 的阻塞语义是它的设计。
- 不删旧 `faio-agents` 确定性流水线 —— 保留为 `--mode pipeline`，同时是对照基线。
- 不改它没问题的流程。偏离必须在 `rust-fuzzagent-spec.md` 里标【偏差】。
- 不碰第二个语言。

---

## 7. 下一步

R0 + R1（~550 行，不依赖工具实现，全用脚本化 LLM 验证）。之后 R2 的槽位池是第一个能"看见"多线程的东西：`cargo test` 里断言 16 个并发进程 + union 覆盖率单调。
