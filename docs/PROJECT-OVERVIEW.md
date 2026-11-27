# FUZZ-ALL-IN-ONE：单机无人值守的模糊测试编排系统

> 面向 **Rust 与 C/C++** 两种语言后端；项目最初为 Rust 而写，当前重心在 C/C++（Rust 后端仍在，未完成最新打磨，见 §3.4）。

> 项目说明（v1，2026-11-27）
>
> 目标读者：需要向别人完整讲清"这个项目是什么、怎么实现、为什么这么做"的人。
>
> 阅读顺序建议：第 1 节（三分钟版）→ 第 2 节（问题）→ 第 3–5 节（架构与一轮生命周期）→ 第 6 节（核心机制，按需跳读）→ 第 7 节（哲学）→ 第 8 节（真实证据）→ 第 9 节（讲法）→ 第 10 节（局限）。

---

## 1. 三分钟版：它是什么

FUZZ-ALL-IN-ONE 是一个**跑在一台机器上、可以整夜无人值守**的模糊测试编排系统。给它一个 **C/C++ 或 Rust 库**的源码目录，它会自己完成：

1. **构建带插桩的库**（ASan + UBSan + 覆盖率），不要求这个库已经适配 libFuzzer；
2. **生成 harness**（把库的公开入口接成 `LLVMFuzzerTestOneInput`），并**机械验收**它是不是真的在调用库、真的能被数据驱动；
3. **跑 campaign**：多 lane、多切片、并行 fork，按预算和边际收益动态停片；
4. **回收证据**：崩溃输入 → 三次重放 → 归因（库缺陷 / harness 缺陷 / 前置条件违约）→ 去重 → 产出 `candidate`；
5. **跨轮进化**：用覆盖率和方向账本决定下一轮往哪打，而不是把同一件事重复一夜。

它和"人写 harness + 跑 afl/libFuzzer"的区别不在单点技术，而在**把整条流水线的判断都变成可机械验证的事实**：每一个"看起来成功了"的环节，都有一个不看 LLM 脸色的闸门在检查它。

规模：8 个 Rust crate、约 **9.3 万行**代码、**121** 个源文件、**422** 个提交、**1079** 个测试、35 篇设计/验收文档。

产物：`base/report.md`、`base/findings-report.md`、每一轮的 `rN/round_report.md`、`rN/crash_reports/*_triage.{json,md}`、`rN/state/lane_samples.jsonl`、以及可复现的 `crash-*` 输入。

**语言范围**：本项目的第一个目标是 Rust（逐行复刻 Python 版 FuzzAgent 的状态机思想，见 `docs/rust-fuzzagent-spec.md`）；后来 C/C++ 成为主战场（构建系统更杂、harness 更容易造假、真实漏洞更多）。两种后端共享同一套编排核心，只在"工具工厂 + 提示词 + 构建/验收"三处不同。

---

## 2. 它要解决的真实问题

对一个 C/C++ 库做 fuzz，卡人的从来不是"启动 libFuzzer"这一行命令，而是下面四件事：

### 2.1 构建：每个库的构建系统都不一样

autotools / cmake / 手写 Makefile / 混合；依赖可能没有 root 装不上；交叉编译变量、pkg-config、`config.h` 私有宏、静态库链接顺序……一个库一个坑。手工适配的成本高到大多数人只 fuzz 那十几个"已经有人写好 OSS-Fuzz 配置"的项目。

### 2.2 Harness：最容易被 LLM "假装完成"的一步

"生成一个 harness"听起来简单，实际上 LLM 会写出大量**看似编译通过、实际没有把输入喂进库**的代码：自己造一个结构体、手工 malloc、把长度写死、调一个不需要数据的函数。这种 harness 跑一夜也只会得到"没有崩溃"的假阴性。

### 2.3 Oracle：崩溃不等于漏洞

同一个 ASan 报错，可能是库的缺陷，也可能是 harness 违反了 API 前置条件（对齐、长度、调用顺序、返回值检查）。不区分这两者，产出就是噪声；而"误伤"（把真漏洞判成假、或把假漏洞报成真）比漏报更伤害可信度。

### 2.4 无人值守：预算、磁盘、进程和状态

一整夜的运行会暴露所有工程问题：token 烧在死路上、fuzzer 写日志写满磁盘、父进程死了留下孤儿、崩溃输入被覆盖、重跑把上一轮结果冲掉、失败轮次无法续跑……

**FUZZ-ALL-IN-ONE 的定位就是把这四件事全部工程化。**

---

## 3. 总体架构

### 3.1 分层（8 个 crate）

```
faio-core      领域类型与状态机（零 I/O、不依赖 tokio）
  ├─ Stage / RoundVerdict / LaneSample / ProcessOutcome / Contract
  ├─ policy（分配、饱和、ETR、方向账本）
  └─ logbudget（日志预算纯逻辑）

faio-agents    LLM 侧：Builder / Harness / Seed / Manager 会话 + orchestrator
  ├─ prompt（每种 agent 的系统提示词）
  ├─ session（epoch 循环、exit 闸、预算检查点、nudge）
  ├─ gate（验收：结构/编译/自检/伪造 struct）
  ├─ contract / revision（CONTRACT 校验、5 步重试状态机）
  └─ direction_state（方向账本 v2）

faio-exec      唯一允许 spawn 子进程的层
  ├─ process（超时、进程组回收、管道日志）
  ├─ logsink（有界日志捕获：head‖marker‖tail）
  ├─ campaign_set（k lane × slice 的执行引擎）
  ├─ executor（独立实例路径）
  └─ tail / corpus / mirror（尾读、artifact 分类、崩溃镜像）

faio-cov       覆盖率解析（llvm-cov / 分支分母 / 并集 / 冻结）
faio-llm       OpenAI 兼容客户端（重试、超时、token 记账）
faio-store     原子写、ledger、marker、report（崩溃安全落盘）
faio-cli       campaign driver（轮循环、attempt 归档、report）与子命令
faio-testkit   测试替身（fake runner / fake llm）
```

硬约束：**只有 `faio-exec` 能启动子进程**；`faio-core` 不做 I/O；所有跨 crate 的接口定义在 `traits`。

### 3.2 一条命令的流水线

```
faio campaign --crate tcpreplay --src <源码> --base <运行目录> --lang c --preset campaign
        │
        ├─ 加锁 .faio.lock（同一个 base 只允许一个 campaign）
        ├─ 把源码拷成工作副本（源树只读），记 src-sha256
        ├─ R1: 归档旧 attempt → 起 agent-round（子进程）
        │      ├─ decide_round：现在处于哪个 Stage
        │      ├─ Builder 写 build.sh（可跳过/复用）
        │      ├─ Harness agent 生成 K 个候选 harness
        │      ├─ gate 逐个验收（编译 / 结构 / 自检 / 伪造 struct）
        │      ├─ campaign_set 跑 k×slice
        │      ├─ coverage 采集 + 冻结分母
        │      ├─ guidance 回填
        │      └─ 写 round_verdict + round_report + marker
        ├─ 读 verdict：完成 / 推进 / 失败
        ├─ 完成：进入下一轮；失败：归档 attempt、按需重试
        └─ report.md / findings-report.md
```

### 3.3 运行目录长什么样

```
<base>/
  .faio.lock                     # 单实例锁（pid）
  manifest.json                # crate / 源树 sha / 版本
  src/                         # 工作副本（可写，含 build/ 产物）
  r1/ r2/ r3/                  # 每一轮
    harnesses/                 # harness_0001.c …（每轮可继承精英）
    gate/                      # 每个候选的验收报告（admitted / reason）
    seeds/ corpus/ dictionary/ # 种子与语料
    fuzzers/fuzzer_0001/…      # 每个 lane 的二进制、corpus、crashes、logs
      logs/slice_N.stderr.log(+ .meta.json)
    state/
      lane_samples.jsonl       # 每片一行：execs / 边 / artifact / 日志账本
      heartbeat*.json          # 存活信号
      budget_decision.json
      retry_state.json         # gate 5 步状态机
      direction_state.json     # 方向账本
      ub_sightings.json        # UBSan 站点计数
    crash_reports/             # triage（candidate / harness / …）
    transcripts/               # LLM 会话（可复盘）
    round_verdict.json
    round_report.md
    campaign_round_complete.json
  corpus_shared/               # 跨 lane 共享语料
  attempts/                    # 失败/中断 attempt 的归档（可续跑）
  state/                       # campaign 级状态
  report.md  findings-report.md
```

### 3.4 两种语言后端：Rust 是初代，C/C++ 是当前重点

语言差异被收敛到两个窄接口里（`faio-core`）：

- `LanguageAdapter`：检测项目、构建命令、实例命令、覆盖率命令、日志解析；
- `HarnessShape`（dyn-safe 的窄口）：判定 harness 形态、把 body 包成完整源码、编译校验、期望的产物形态。

两者都有 **fail-closed 默认实现**：没显式实现的语言会被 gate 判 `MissingEntry`，而不是被当成"可准入"放行。

| | Rust 后端（初代） | C/C++ 后端（当前重点） |
|---|---|---|
| 构建 | `cargo +nightly fuzz build --sanitizer=address`，产物在 `fuzz/target/.../release/` | Builder 写 `build/build.sh` + `facts.json`，clang 静态库 + libFuzzer 链接 |
| harness | agent 写 body，工具注入入口；统一 `arbitrary` 输入协议 | agent 写完整 `harness_XXXX.c`；`/* CONTRACT v1 */` 行号校验 + 三条自检 |
| 语言工具 | `tool_rust`（`compile_and_check_harness` 等） | `c_tool`（同样名字，实现不同） |
| 编排核心 | 完全相同：Stage / gate / campaign_set / coverage / evidence / 预算 / 日志 | 相同 |
| 状态 | 可用，工程与测试在位；**未随最新 C 专项机制完全对齐** | 当前主线，最新机制（日志封顶、build 回炉、CONTRACT、伪造 struct 检测）都先在这里落地 |

历史与现状：`docs/rust-fuzzagent-spec.md` 是"把 Python FuzzAgent 原样搬到 Rust"的规格；C/C++ 是后来加的第二语言，因为真实需求集中在"没有现成 harness 的大型 C 库"。**这也是为什么当前文档、事故修复和真实证据几乎都是 C/C++ 的——不代表 Rust 被移除，而是 Rust 这一侧还没做最后一轮完善。**

---

## 4. 一轮的生命周期（以 tcpreplay 的真实运行为例）

### 4.1 入口：Stage 状态机

`faio-agents::orchestrator::Stage` 决定"这一轮现在该干什么"：

```
HarnessPending    还没有可跑的 harness
CampaignPending   有 harness，但没跑过 campaign
RepairPending     跑过但一次都没测成功（全崩/编译淘汰）→ 只允许 executor
CoveragePending   有 measured，但还没有本轮 guidance
CoverageDegraded  测到了，但 coverage 降级 → 可结束但不算 complete
DegradedTerminal  修完仍无有效变体 → 终态（防 repair 活锁）
RoundComplete     三件齐：measured / guidance / coverage
```

`decide_round` 是纯函数：给定当前产物集合，返回下一个 Stage 和允许的动作。**这是"无人值守"的核心**——不需要人决定下一步，状态机替人做，且每一步都有可验证的完成判据。

### 4.2 构建（Builder）

- 输入：源码树 + 构建约束（必须产出 `build/*.o`、静态库、`build/facts.json`）。
- 动作：LLM 判断构建系统（configure/cmake/Makefile），写 `build/build.sh`，用 `run_and_check_build_script` 自验证。
- 机械验收（全部由代码做，不看模型怎么说）：
  - 脚本退出码 0；
  - `build/` 下有非空静态库；
  - `nm` 里真有 `__sanitizer_cov` / `__asan` / `__ubsan` 符号；
  - `facts.json` schema 合法（libs / include_dirs / defines / c_std / link_flags / compiler）；
  - 产物比脚本新（`verify_build_artifacts`），防止"改了脚本但库没重编"。
- 失败处理：`build_failed` 前缀 → driver 重试本轮（同签名不重试，避免烧 token）→ 仍失败则回炉 Builder 一次（带真实 stderr）。
- 真实教训：tcpreplay 第一次失败是 bison 找不到数据目录（`BISON_PKGDATADIR`）；现在环境推导会从依赖树里按"目录形状"自动补上（`share/bison/m4sugar` → 变量），不出现任何库名。

### 4.3 Harness（最容易被糊弄的一步）

Harness agent 的目标不是"写出一个 C 文件"，而是通过**三道机械门**：

1. **编译门**：`clang -fsanitize=fuzzer,address,undefined` 真能编过。
2. **结构门**（gate）：文件第 1 个字符起必须是 `/* CONTRACT v1 */` 块；`INIT` 行号必须指向**本文件**里真正有强初始化调用的行；`DRIVE` 必须是"第一次把数据/长度喂给库"的调用；没有强 init 时写 `INIT: 1:none`。
3. **行为门**：用 bash 跑三条自检（空输入、全字节区间、≥128 字节随机），都必须 exit=0 并打印 execs；然后再做"伪造 struct"检测——如果 harness 自己 `malloc`/造了一个库内部结构体（而不是让库通过公开入口创建），直接拒绝并重派。

**5 步重试状态机**（`Edit1 → Edit2 → Rewrite → EditAfterRewrite1 → EditAfterRewrite2`）：每次被拒都带"哪个 judge、哪一行、最小改法"；5 步之后仍不过就切换方向（不是加次数上限，而是换方向）。状态存在 `state/retry_state.json`，进程重启可续。

### 4.4 Campaign（执行引擎）

- **k 个 lane**（默认 4）：每个 lane 一个 harness、一个二进制、一个 corpus。
- **切片**：每轮 `fuzz_secs` 被切成 `slices` 片（默认 4 片，campaign preset 下每片 1766s）。切片让"边际收益"可测量：每片结束看新增边/新增 artifact，决定要不要继续。
- **fork 调速**：按可用内存算每 lane 的 fork 数（实测 `mem_available_mb` / per-lane budget），避免整机 OOM。
- **崩溃早退**：libFuzzer 因崩溃退出时，把剩余时间还给同一片（不换片、不换 corpus），并记录 restart；同一点位连续 3 次就停该片（防止在同一个 site 上烧掉整片预算）。
- **artifact 上限**：单 lane 超 256 个、单片超 16 个 → 停 lane/停片；超上限的现场保留，不丢。
- **停止原因**（`StopReason`）：marginal / saturated / zero_edge_streak / converged / slice_ceiling / interrupted / seed_self_crash / artifact_cap。每一个都进 `lane_samples`，而不是只写一句"跑完了"。

### 4.5 Coverage 与 guidance

- 覆盖率来自 `llvm-cov`（逐 TU 的分支覆盖），分母是"参与并集的 harness 链接进二进制的分支并集"，**在第一次真正测到覆盖的轮冻结**，之后跨轮/跨 harness 才可比。
- guidance 是"下一轮该往哪些未覆盖分支/函数打"的清单；回填到 `coverage_guidance/`，供下一轮 Harness agent 使用。
- 如果覆盖率降级（0 guidance、分母坏、覆盖为 0），轮次可以结束但 verdict 是 `degraded`，不是 `complete`。

### 4.6 方向账本（避免"只在一个方向上刷"）

每个 harness 方向（由 harness 身份 sha 标识）有一个状态：

```
Pooled       可用
Leased       本轮已占用
Dry          政策判干（充分 fuzz 过、没有新东西）
BudgetSpent  预算用完
Interrupted  中断
GateRejected 验收被拒
```

轮末 `settle_direction_ledger` 用**实测**回填：`Dry = 干涸类 StopReason ∧ valid_slices ≥ 3 ∧ coverage > 0`。这样"这个方向已经打透"是数据事实，不是模型感觉。

### 4.7 轮末：verdict 与归档

`round_verdict.json` 三类：

- `complete`：三件齐（measured>0、有效 guidance ≥3、coverage 未降级）→ 写完成标记，下一轮从它的产物继续。
- `degraded`：测到了但至少一道闸没过（例如 zero guidance）→ 记录原因；`marker_eligible=true` 时算"推进"，链继续。
- `failed`：没越过本轮（无终态/中断/构建失败）→ 不写完成标记；下次运行会把 `rN` 归档到 `attempts/` 并重做。

---

## 5. 证据管线：从"崩了"到"可复现的 candidate"

这是整个项目最看重的部分。

1. **artifact 是权威**：libFuzzer 写 `crash-*` / `leak-*` / `oom-*` / `timeout-*`；这些文件不删、不改、进报告。
2. **三次重放**：对每个候选输入跑三次，要求同样的崩溃（sanitizer 类型 + top frame）。
3. **归因（triage）**：
   - `library-contract`：报告落在被测库源码内，且不是 harness 文件 → `candidate`；
   - `harness`：调用序列/前置条件违约（例如没检查返回值、对齐错、长度写死）→ 不进 findings；
   - `contract` / `infra`：harness 契约或基础设施问题 → 记录，不误报。
4. **去重**：按"sanitizer 类型 + 归因 + top frame（normalize 掉地址/PID）"聚合；同一站点 8 万份报告只留 1 条 + 计数。
5. **UBSan 站点**：`recover=1` 模式下不产生 artifact，但 `runtime error:` 行会被计入 `ub_sightings.json`（站点 → 次数），作为"未定义行为候选"，单独进报告。
6. **不许静默丢**：真正可复现的崩溃如果归因不明，也必须进 `suspected`（带 site/reason/证据），不能因为"没空看"就丢——这是项目的硬规则（"误伤 not acceptable"）。

真实例子（tcpreplay R2）：

- `harness_0001` 678 个 artifact → 8 个站点；triage 出第一个 `candidate`：
  `src/tcpedit/plugins/dlt_linuxsll2/linuxsll2.c:193`，三次重放都是 ASan SEGV；
- `ub_sightings.json`：43 个 UBSan 站点 / 606 次，top 是 `dlt_null/null.c:225/226 ×70`。

---

## 6. 核心机制细节（给想深挖的人）

### 6.1 机械闸门优先于提示词

同一个约束，凡是能机械判定的，都放到代码里而不是提示词里。例子：

- "Builder 至少成功一次才能退出"→ 完成规则 `ArtifactAndVerified`，exit 时由 session 检查；
- "构建失败可重试"→ `decide_attempt` 纯函数（`build_failed` 前缀 + 同签名停止）；
- "harness 必须真的喂数据"→ CONTRACT 的 INIT/DRIVE 行号校验 + 三条自检；
- "机器解析不能吃展示用截断"→ `ShellOutput.truncated` + `nm` 消费点 fail-closed。

提示词只保留"代码判断不了的动机"（例如"先跑一次再补全"这种时序偏好）。

### 6.2 预算是显式的

```
--preset smoke     k=4, 60s/轮,  agent_epochs=16, manager_epochs=14, tokens=0(不限)
--preset campaign  k=4, 28260s/轮, agent_epochs=18, manager_epochs=16, tokens=0(不限)
```

- 每个 agent 会话有 token 上限；Builder 是一次性成本，从本轮预算里豁免（但仍计入真实用量）。
- Builder 有"早验证 nudge"（连续 N 次 bash 未验证就提醒）和"未验证预算检查点"（花掉 ≥50% 预算还没验证 → 停下交回编排器），防止把 600k token 花在"从没跑过构建"上。
- 不做"探索次数上限"：停止的依据是"没有新信息"（同错误签名、同崩溃站点、预算耗尽），不是次数。

### 6.3 磁盘安全（2026-11-27 事故后的新机制）

事故：目标库每包打印 `Warning:`，两路 fuzzer 28 分钟写了 **86 GB** stderr，把盘写满、WSL 挂死。

修复（写端封顶，不是事后清理）：

```
每文件 soft cap 128 MiB
├─ 低于它：逐字节落盘（正常日志，复盘体验不变）
└─ 超限/速率≥4MiB/s 持续≥3s：
     head 8 MiB ‖ 单行 marker（丢了多少/为什么）‖ tail 8 MiB ‖ 去重证据块
     头部/尾部按行对齐，read_tail(128KiB) 看到的仍是原始流的真尾部
轮级预算 1.5 GiB（准入收窄 + finalize 计入）
FAIO_LOG_CAP=0 可完全关闭（对照/调查用）
```

账本用**磁盘真值**（`fstat - base_len`）覆盖，写失败计入 `write_errors`；`nm` 等机器解析在输出被截断时 fail-closed，不会把"半份符号表"当成"没有符号"。

实测：同形态目标写了 **99.4 GB**，落盘 **16.0 MB**（-99.98%），正常日志（13 MB/3.4 MB）逐字节保留。

### 6.4 可恢复性

- `.faio.lock` 防并发跑同一 base；
- 失败/中断轮次归档到 `attempts/`，带源树 sha；
- 完成标记只在真正"越过本轮"时写，所以重跑不会把失败轮当成功跳过；
- agent 状态（`retry_state.json`、`direction_state.json`、heartbeat）落盘，进程重启可续；
- 所有写入走 `atomic_write_json`（临时文件 + rename），崩溃不会留下半个 JSON。

### 6.5 关键配置（环境变量）

```
FAIO_ROUND_DEADLINE_SECS / FAIO_COVERAGE_TIMEOUT_SECS   本轮/覆盖率超时
FAIO_HEARTBEAT_STALE_SECS=300                        看门狗
FAIO_SILENCE_SECS=900                                输出静默看门狗
FAIO_BUILDER_NUDGE_BASH=6                            早验证提醒阈值
FAIO_VERIFY_CHECKPOINT_FRAC=0.5                      未验证预算检查点
FAIO_LOG_SOFT_CAP / HEAD / TAIL / MARKER / FLOOD_BPS / ROUND_BUDGET / CAP
```

---

## 7. 设计哲学（为什么是现在这个形状）

1. **证据优先于直觉**：每个"成功"都要有机械证据；每个"停止"都要有可复核的原因。
2. **误伤不可接受**：宁可多留一个 suspected，也不许把真崩溃静默丢掉；同时也不许把 harness 的错报成库的漏洞。
3. **不写库特例**：代码和提示词里不允许出现"某个库需要什么"的硬编码；通用能力（环境推导、构建自愈、日志预算）按"形状"而不是"名字"工作。
4. **不加探索上限**：不限制方向数、不限制重试次数；用"有没有新信息"作为停止依据。
5. **机械闸门优先**：能判定的进代码，判断不了的才进提示词。
6. **LLM 是组件，不是神谕**：模型的输出必须经过编译、结构、行为、归因四道门；模型失败时由确定性层兜底（自愈、重试、回炉）。
7. **默认安全**：日志封顶、令牌上限、进程组回收、原子写、fail-closed——异常时选择"看得见地失败"，而不是"安静地错"。
8. **可复盘**：每个决定都有落盘的理由（verdict、lane_samples、meta.json、transcripts、triage）；半年后的人能回答"当时为什么停/为什么报"。

---

## 8. 真实运行证据（截至 2026-11-27）

| 目标 | 结果 |
|---|---|
| tcpreplay R1（旧版） | 完整跑完，1,489 个 crash 文件，triage 齐全 |
| tcpreplay R2（新版） | 679（0001）+ 260（0003）artifact；8 个 confirmed 站点；第一个 `candidate`：`tcpedit/plugins/dlt_linuxsll2/linuxsll2.c:193`（3/3 复现 ASan SEGV）；43 个 UBSan 站点/606 次 |
| tcpreplay R3 | 进行中（19:25 起），4 lane，fork 到 8；slice 0 已现同站点连撞早停 |
| 日志上限 | 同目标切片写了 99.4 GB stderr → 落盘 16.0 MB；正常日志 13 MB/3.4 MB 逐字节保留 |
| vim（早前） | 391M execs，发现 libvterm 两处 ASan（stack-use-after-scope、stack-buffer-overflow）、一处 NULL deref、一处 UBSan |
| gpac（早前） | 多个轮次，日志刷屏的早期形态（3.3 GB/2.6 GB），促成了本次日志上限 |
| Rust 后端（早前） | 工具链与回放测试在位（`tool_rust`、`replay` 的 smallvec 用例），但**近期没有完整的 Rust campaign 结果**；这是当前未完善的部分 |

---

## 9. 怎么讲给别人听

### 9.1 三分钟讲法（对非技术听众）

> "它是一个自动找漏洞的机器人。你给它一个开源库的代码，它自己把库编好、自己写测试入口、自己验证测试入口是真的在喂数据、自己跑一整夜，第二天早上给你一份报告：哪些输入会让库崩溃、崩在库的哪一行、能不能稳定复现、是不是库自己的问题。它最特别的地方是：每一步都有机器检查，不靠 AI 自说自话。"

### 9.2 十分钟讲法（对工程师）

1. **问题**：fuzz 的瓶颈不是启动 libFuzzer，而是构建、harness、归因、无人值守。
2. **架构**：8 个 crate；`faio-core` 纯领域、`faio-exec` 唯一 spawn、`faio-agents` 管 LLM、`faio` 管轮循环。
3. **一轮**：Stage 状态机 → Builder（机械验证 build）→ Harness（CONTRACT + 三条自检 + 伪造 struct 检测）→ campaign（k lane × slice，边际停片）→ coverage/guidance → verdict。
4. **证据**：artifact → 3 次重放 → triage（library-contract / harness）→ 去重 → candidate；不许静默丢。
5. **可靠性**：预算、日志封顶、原子写、失败归档、可续跑。
6. **真实数字**：tcpreplay R2 939 个 artifact、第一个 candidate 在 `linuxsll2.c:193`；99.4 GB 日志压到 16 MB。

### 9.3 常见问题

- **"这和 OSS-Fuzz 有什么区别？"** OSS-Fuzz 是"已经有人写好 harness 的项目"的托管平台；这里解决的是"给一个没有 harness 的库，自动生成并验证 harness"的问题。两者可以互补：生成的 harness 可以反哺 OSS-Fuzz。
- **"为什么用 LLM？"** 因为每个库的构建系统和入口都不一样，模板覆盖不了；LLM 做"读源码 + 写适配层"的泛化，代码做机械验收。
- **"LLM 写错怎么办？"** 编译门、CONTRACT 门、三条自检、伪造 struct 检测、5 步重试；错了会被挡在 campaign 之前，不会污染"没崩溃"的结论。
- **"怎么避免误报？"** 三次重放 + 归因（报告位置必须在库内且不是 harness 文件）+ 同一站点去重；归因不确定的进 suspected，不静默丢。
- **"只做 C/C++ 吗？"** 不是。最初就是为 Rust 写的（`docs/rust-fuzzagent-spec.md` 是 Python FuzzAgent 的逐行复刻），后来 C/C++ 成为主战场；两条后端共享同一套编排核心，Rust 侧还在补最新机制。
- **"能无人值守吗？"** 能：单实例锁、心跳看门狗、token 预算、日志封顶、失败归档、可续跑；真实跑过整夜。

---

## 10. 局限与下一步

1. **Rust 后端未完善**：Rust 是初代目标（规格在 `docs/rust-fuzzagent-spec.md`），但最新的 C 专项机制（日志写端封顶、build 失败回炉、CONTRACT 行号校验、伪造 struct 检测）还没有在 Rust 路径上逐条验证；Rust 的 coverage/guidance 链路也还没按 C 的强度打磨。
2. **harness 质量仍依赖 LLM**：机械门能挡住"假 harness"，但挡不住"能跑但打不深"；覆盖率 guidance 是主要补偿手段。
3. **覆盖率 guidance 可能为零**：本轮 tcpreplay 连续两轮 `coverage_degraded_zero_guidance`，说明"覆盖率→guidance"的链路在大型 C 项目上还不稳定（下一轮会继续修）。
4. **归因仍是启发式**：`library-contract` 的判据是"报告位置在库内"；更深的"是不是合法 API 序列"仍要人工复核。
5. **性能影响未实测**：日志管道的 A/B exec/s 差（目标 ≤2%）还没有在真实目标上量；fork=4 的端到端也还没在新 sink 下跑过一片。
6. **磁盘预算与文档不一致**：代码轮级 1.5 GiB，`docs/disk-budget-wsl2.md` 仍写 512 MiB/轮；需要一次性对齐。
7. **24 片配置的轮预算上界**仍需要一条闭合测试（当前只有准入收窄 + finalize 记账）。

---

## 11. 关键文件索引

| 想了解 | 看这里 |
|---|---|
| 一轮怎么决策 | `crates/faio-agents/src/orchestrator.rs`（`Stage`、`decide_round`） |
| 轮循环与归档 | `crates/faio-cli/src/campaign_driver.rs` |
| 会话/预算/exit 闸 | `crates/faio-agents/src/session.rs` |
| 提示词 | `crates/faio-agents/src/prompt.rs` |
| CONTRACT 与重试 | `crates/faio-agents/src/contract.rs`、`revision.rs` |
| 验收 gate | `crates/faio-agents/src/gate.rs` |
| campaign 引擎 | `crates/faio-exec/src/campaign_set.rs` |
| 进程与日志 | `crates/faio-exec/src/process.rs`、`logsink.rs`、`logbudget.rs`（core） |
| 覆盖率 | `crates/faio-cov/` |
| 归因/报告 | `crates/faio-cli/src/findings_cmd.rs`、`crates/faio-agents/src/triage.rs` |
| 磁盘预算 | `docs/disk-budget-wsl2.md`（部分待更新） |
| Rust 规格（初代目标） | `docs/rust-fuzzagent-spec.md` |
| 语言接缝 | `crates/faio-core/src/traits.rs`、`crates/faio-agents/src/lang.rs` |
| Rust 工具 | `crates/faio-agents/src/tool_rust.rs` |
| C/C++ 工具 | `crates/faio-agents/src/c_lang.rs`、`c_tool.rs` |
| C/C++ 方案 | `docs/2026-11-13-c-cpp-plan-synthesis.md` |
| 系统总览（旧） | `docs/README-system.md` |

---

*本文档随代码演进；数字以 2026-11-27 的工作副本为准。*
