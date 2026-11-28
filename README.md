# FUZZ-ALL-IN-ONE

以 Rust 实现的 fuzz 编排工具：把「harness 生成 → 编译准入 → campaign → 覆盖率 → 崩溃确认 → 归因 → 报告」串成可续跑的多轮流水线，产出**可复核的证据链**而不是一堆崩溃文件。

- 支持两种目标语言：C/C++（clang + libFuzzer + ASan/UBSan，harness 走 `build.sh`）与 Rust（`cargo fuzz` + ASan/MSan/TSan，harness 由 LLM 写 body）。
- 工作副本与只读源树分离：`--src` 全程只读，所有写入落在 `--base` 下。

## 1. 架构

```
crates/
├── faio-core      零 I/O 的领域类型与契约（trait、布局常量、指纹、预算）
├── faio-store     落盘：原子写、resume、事件账本
├── faio-exec      进程与 campaign 执行（campaign_set / executor / corpus）
├── faio-cov       覆盖率：profile / 分母 / lcov / llvm-cov / unsafe 覆盖
├── faio-llm       LLM 客户端（openai / replay / 计数）
├── faio-agents    编排：orchestrator / session / triage / findings / gate / prompt
│   └── lang/      c/ 与 rust/ 两棵子树（语言知识只在这里）
├── faio-cli       命令行与报告（campaign_driver / findings_cmd / coverage_cmd …）
└── faio-testkit   确定性编排测试与 fake 实现
```

依赖方向：`core ← {store, exec, cov, llm, agents} ← cli`。`core` 不 import 其余 crate 的具体实现。

语言实现的约定：C 侧在 `faio-agents/src/lang/c/*`，Rust 侧在 `faio-agents/src/lang/rust/*`；语言知识（编译命令、产物布局、崩溃文本、覆盖率工具、提示词）只在各自子树里，`src/` 顶层只放共用编排。

## 2. 一轮的流水线

`faio campaign` 逐轮执行；每轮目录 `<base>/rN`，全部产物落在其中。

| 阶段 | 做什么 | 关键产物 | 失败的判据 |
|---|---|---|---|
| bootstrap | 干净 crate 没有 fuzz 工程时自动创建（virtual workspace 走手工 bootstrap） | `src/fuzz/` | 建不起来 → 轮失败 |
| 生成 | K 路并行 agent 写 harness body（Rust）/ 写 TU（C） | `harnesses/harness_<id>.rs` | 无新 harness → `no_new_harness` |
| 编译准入 | 工具拼 wrapper、注册 `[[bin]]`、编译、符号/形态校验 | `build/facts_*.json`、`build/build_failed_*.json` | 编译失败 → 分类后重派 |
| 建库 | C：`build.sh` 产出静态库；Rust：无此步 | `build/` | 构建失败 → 修复预算 |
| 种子 | 确定性边界字节 + 从 crate 收真实样本 + SeedAgent；seed × harness 矩阵验收 | `seeds/accepted.json`、`dictionary/tokens.dict` | 无可用二进制 → 不灌种子（fail closed） |
| campaign | K 路 libFuzzer（切片 + 收敛判据 + artifact 上限） | `fuzzers/fuzzer_<id>/{corpus,crashes,run.json}` | 0 measured → `zero_measured` |
| 覆盖率 | 插桩重跑 corpus → llvm-cov / lcov → 冻结分母 + 逐行命中 | `coverage/{profile,line_hits,unsafe}.json`、`coverage/denominator.json` | 采集失败 → `coverage_degraded` |
| 确认 | 对 crash artifact 3/3 重放、分组探针、产出指纹与 suspected | `crash_fingerprints.json`、`suspected_crashes.json` | 撞上限 → `artifact_cap` / `novelty_exhausted` |
| 归因 | triage：机械 Verdict + 语义 Attribution | `crash_reports/harness_<id>_triage.{md,json}` | harness 自身缺陷 → 不入账 |
| 结算 | findings 分档、报告、轮结论 | `findings/*.json`、`round_report.{json,md}`、`round_outcome.json`、`round_verdict.json` | 见 §5 |

同一 `--base` 再次运行 = 续跑：已越过本轮（`complete`，或 `degraded && continued=true`）且源树 sha 未变的轮次跳过；其余归档到 `attempts/` 后重做。

## 3. 两种语言的对位关系

| 能力 | C/C++ | Rust |
|---|---|---|
| harness 入口 | `void harness(const uint8_t*, size_t)`，由 `build.sh` 编 | `pub fn harness(&mut Unstructured)`，由工具拼 `fuzz_target!` |
| 输入助手 | 无（原始字节） | wrapper 提供 `rest/peek/take_bytes` 三个字节 helper |
| 构建 | `build.sh` + 自愈（FORTIFY 撞名、自检段、后端禁用、未插桩库） | `cargo fuzz build`；构建失败按策略降级重编 |
| 产物布局 | `faio-core/src/lang/c/build.rs` | `faio-core/src/lang/rust/target.rs` |
| 崩溃解析 | ASan/UBSan/gdb 文本 → `Fault`（`CDialect`） | `panicked at` / ASan / MSan / TSan / ub-checks → `Fault`（`RustDialect`） |
| 覆盖率 | lcov（逐行 + block） | llvm-cov JSON（region / 行） |
| 危险面枚举 | 无（公共 header 即危险面） | `unsafe` 站点扫描（`get_unchecked`/`set_len`/`assume_init`/…，按守卫三档） |
| 检测面 | ASan + UBSan | ASan / MSan / TSan / `-Zub-checks` / Miri 回放，按轮转计划切换 |
| 准入证可达 | `nm` archive→member→call-site | 逐行命中 × harness 调用序列（`state/reachability.json`） |

两侧共用：准入咽喉、重试状态机、确认预算、覆盖率分母、findings 分档、报告口径。

## 4. 证据模型

四层，单位不同，禁止互相替代：

1. **artifact**：`crashes/` 下的崩溃输入文件。
2. **crash_inputs**：落盘崩溃证据文件的个数（精确计数）。
3. **evidence_fingerprints**：重放探测得到的唯一指纹数，是**下界**，不是缺陷数。
4. **finding**：过 triage 与分档后进账本的条目。

`round_outcome.json` 的三态必须分开读：

- `evidence_status = "replays"`：有重放口径账本，`evidence_fingerprints` 可靠；
- `"missing"`：有崩溃输入但没有可比账本 → 整体写 `null`（不拿输入数冒充证据数）；
- `"none"`：本轮没有崩溃输入。

硬证据白名单：`HARD_EVIDENCE_KINDS = ["sanitizer", "oracle-assert"]`。

- `sanitizer` 只认**带类型**报告（`heap-buffer-overflow`、`use-after-free`、`use-of-uninitialized-value` 等白名单）；`AddressSanitizer: SEGV on unknown address` 不给该种类。
- `oracle-assert` 要求 harness 源码里有 `ORACLE-SOURCE:` 出处；没有出处的自声明断言落 `oracle_no_source`。
- 非硬证据仍入账但分档单列：`panic` / `contract-panic` / `panic-arithmetic`（`FAIO_CONFIRM_ARITHMETIC=1` 才计入硬证据）/ `ub-precondition` / `tsan-race` / `leak` / `miri`。

分档（`FindingTriage`）：`confirmed` / `confirmed-injected` / `confirmed-dos` / `needs-manual-triage` / `harness-contract` / `candidate`。只有 `confirmed*` 计入 headline；其余逐条进报告，不得隐藏。

## 5. 闸门与终止

| 闸门 | 判据 | 命中后的动作 |
|---|---|---|
| 形态准入 | body 只能是一个函数；禁止自带 `fuzz_target!` / `fn main` | 重派（5 步状态机） |
| 反造假 | 不消费输入、`mem::zeroed` / `transmute` 造库状态等 | 跳过 campaign + 重派 |
| 边界档位 | Rust harness 必须含 ≥2 个边界构造（`len()-1` / `cap()` / `saturating_sub` / `% 8` …） | `no_boundary_states` 可修复违规 |
| unsafe 红灯 | 无守卫 unchecked 站点仍有未命中（**部分命中也算**） | 写 `state/unsafe_gate.json` + 下一轮 guidance |
| 可达性门 | harness 调用的 API 中 0 个出现行命中 | `state/reachability.json` + 下一轮 guidance |
| 同判据去重 | 同一判据连续拒绝达 `MAX_SAME_JUDGE = 3` | `GiveUp`：该槽停手，不换方向（进轮判定 `giveup_slots`） |
| 方向池扩容上限 | 方向数 ≥ `planned_k × 2` | 不再补方向 |
| token 预算 | `spent > max_round_tokens`（`0` = 不设上限） | `budget_exhausted`，会话停止 |
| artifact 上限 | 单 lane 撞上限 | `artifact_cap`（仍在出现新指纹）或 `novelty_exhausted`（同一崩溃反复撞） |

轮结论 `round_verdict.json` 三态：`complete` / `degraded` / `failed`。`failed` 不写完成标记（重跑即重试本轮）；`degraded` 允许继续但必须写明原因（`giveup_slots`、`coverage_degraded_zero_guidance`、`elite_only_no_variant` …）。

## 6. 检测面（Rust）

| 检测器 | 触发条件 | 轮转规则 |
|---|---|---|
| ASan（默认） | 总有 | 有崩溃证据时钉住 address |
| MSan（`-s memory`，cargo-fuzz 自动 `-Zbuild-std`） | address 轮有 unsafe 覆盖但零崩溃 | 零覆盖则留在 address（换检测器无意义） |
| TSan（`-s thread`） | memory 轮之后仍零崩溃 | 竞争证据按「库内帧 + 有输入」落 needs-triage（不要求 3/3） |
| `-Zub-checks` | 构建时默认开启（`RUSTFLAGS` 追加） | 检出 `unsafe precondition(s) violated` → UB 栏 |
| Miri 回放 | 手动 `faio miri-replay` | 逐条回放语料，必须同时输出 N（回放数）与 M（UB 数） |

轮转计划落 `state/sanitizer_plan.json`；编译工具未显式指定 sanitizer 时按计划选。

## 7. 命令

```
faio campaign    多轮驱动（产品入口）：--crate --src --base --lang --preset {smoke|campaign}
faio agent-round 单轮（campaign 内部也会调）：--crate --src --out --k --slices --fuzz-secs …
faio findings    由 crash_reports 重建 findings 账本
faio report      由账本生成 findings-report.md
faio coverage    对已有 corpus 跑插桩 + llvm-cov/lcov，冻结分母
faio triage      单个 artifact 的归因
faio minimize    崩溃输入最小化
faio replay      已知 bug 重放
faio miri-replay Miri 语料回放（旁路检查器，不 fuzz）
faio panic-table 静态扫描契约 panic 表
faio run / resume / status  M1：单目标、单轮、可无 LLM 的确定性端到端
```

预设（`--preset` 必填）：

| preset | k | fuzz_secs/轮 | agent_epochs | manager_epochs | max_round_tokens |
|---|---|---|---|---|---|
| smoke | 4 | 60 | 16 | 14 | 0（不设上限） |
| campaign | 4 | 28260 | 18 | 16 | 0（不设上限） |

轮数由 `--total-secs / (fuzz_secs + 240)` 推导。

## 8. 产物布局

```
<base>/
├── manifest.json              运行身份（crate / k / fuzz_secs / sha / 轮统计）
├── report.md                  跨轮汇总
├── findings-report.md         人读报告（确定 / UB / DoS / 疑似 / 契约违约 / 未确认 / ub-checks / Miri）
├── src/                       工作副本（源树只读；fuzz/ 与 target/ 都在这里）
├── rN/
│   ├── harnesses/             生成的 body
│   ├── build/                 facts_*.json、build_failed_*.json
│   ├── seeds/                 accepted.json、verified.json、种子文件
│   ├── dictionary/tokens.dict
│   ├── fuzzers/fuzzer_<id>/   corpus、crashes、run.json、crash_fingerprints.json、
│   │                          suspected_crashes.json、coverage/{profile,line_hits,unsafe}.json
│   ├── coverage/              denominator.json（含 unsafe_sites 集合）
│   ├── crash_reports/         triage md/json
│   ├── findings/              账本（每条一个 json）
│   ├── state/                 retry_state.json、reachability.json、unsafe_gate.json、
│   │                          sanitizer_plan.json、suspected_summary.json、miri_replay.json …
│   ├── inputs/prev_guidance/  上一轮 guidance（只读输入）
│   └── round_report.{json,md} / round_outcome.json / round_verdict.json
└── .run/faio                  campaign 自调用用的稳定副本（记录父 pid，父死自退）
```

## 9. 环境变量（按用途）

| 用途 | 变量 |
|---|---|
| 确认预算 | `FAIO_CRASH_CONFIRM_TRIES` / `_CAP` / `_BUDGET_SECS` / `_PROBE_SECS` / `_TIMEOUT_SECS` |
| 覆盖率 | `FAIO_COVERAGE_TIMEOUT_SECS`、`FAIO_COV_PARALLEL`、`FAIO_COV_JOBS`、`FAIO_FROZEN_DENOMINATOR` |
| 会话与派活 | `FAIO_DISPATCH_EXECUTOR_SECS`、`FAIO_AGENT_NO_PROGRESS_EPOCHS`、`FAIO_AGENT_MAX_TOKENS`、`FAIO_ROUND_DEADLINE_SECS` |
| fuzz 行为 | `FAIO_FUZZ_MAX_LEN`、`FAIO_FUZZ_RSS_MB`、`FAIO_FUZZ_INPUT_TIMEOUT_SECS`、`FAIO_CORPUS_CAP` |
| 证据口径 | `FAIO_CONFIRM_ARITHMETIC`、`FAIO_CONFIRM_DOS`、`FAIO_ALLOW_ZERO_GAIN` |
| 构建 / 工具链 | `LLVM_BIN`、`RUSTFILT`、`FAIO_BUILD_LOCK`、`FAIO_OVERFLOW_CHECKS` |

## 10. 测试

```
cargo test --workspace     # 单测 + 编排端到端（fake LLM / fake runner）
cargo build --release
```

判定口径的回归测试集中在：`revision.rs`（同判据 GiveUp）、`orchestrator::decide_round`（轮状态机）、`unsafe_cov`（站点命中 join）、`lang/rust/{crash,gate,precondition,sanitizer_plan}`（方言 / 准入 / 档位 / 轮转）、`findings_report`（分档与出口）。

## 11. 已知限制

- **Rust 的检测面窄于 C**：没有完整 UBSan 等价物（`-Zub-checks` 只覆盖 unsafe 前置条件与整数溢出子集）；未初始化读要靠 MSan 轮，数据竞争要靠 TSan 轮，均需独立轮次。
- **别名 / 来源类 UB 只有 Miri 能看**，而 Miri 只能逐条回放语料，不能驱动 fuzz；`faio miri-replay` 是旁路检查器，不是 fuzzer。
- **安全 Rust 的逻辑错误没有信号**：没有 oracle 就没有可机判异常，这类不在能力范围内。
- **workspace 目标**：只能对 workspace 中的**成员 crate** 生成 harness（`--src` 指 workspace 根，`--crate` 填成员 package 名）；virtual workspace 走手工 bootstrap。
- **C 侧的构建自愈**（`build_heal`）在 Rust 没有对位物（无 `build.sh` 可修），Rust 侧等价能力是"构建策略降级重编"。
