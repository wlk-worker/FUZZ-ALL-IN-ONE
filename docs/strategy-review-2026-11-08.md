# 🏛️ FUZZ-ALL-IN-ONE 战略复审 — 与 FuzzAgent 的真实差距、优先级与可签收标准

> 复审对象：`/home/wlk/fuzz-all-in-one`（HEAD `1d540df`），最近一次完整跑通 `~/runs/accept-head5`（commit `bc3227f`）。
> 复审方式：只读证据（spec、STATUS、manifest、round_report、attribution、triage、harness 源码、slice 日志、论文全文）。
> 本轮不修改任何生产代码；只产出本文件。
> 时间：2026-11-08。

---

## 0. 结论先行

| 问题 | 结论 |
|---|---|
| Q1 最该补的 3 件事 | ① harness 可信闸门（含 oracle 归属） ② campaign 时间预算 + 单一账本 ③ Rust 专属 oracle + 已知洞回放靶 |
| Q2 K 并发 | **保留 K，但把它从"执行单位"降级为"生成单位"**。32 核机器上执行阶段应 1 harness × `-fork=8`，不是 K harness × 1 进程 |
| Q3 种子策略 | 判断**对一半**：对有外部格式的库对；对当前 `Unstructured` harness 不对（格式由 harness 定义）。三层排序：执行+覆盖筛选 > 本地真实样本 > LLM 合成 |
| Q4 验收 | 专家的三条是**审计标准**，不是"能挖洞"标准。可签收 = E-gate（可审计）+ P-gate（已知洞回放 + 新洞 + triage 精度） |
| Q5 7 个位置 | 4 LLM + 3 确定性的方向对，**位置错一个**：Crash 的"归因"必须是 LLM。建议 5 LLM + 2 确定性 |
| Q6 Web Search | **不必须**。Rust crate 的本地方案（tests/examples/fixtures/rustdoc/git log）更划算；若做网络，只做白名单只读证据检索 |

一句话：**我们与论文的差距主要不是 feature，而是"实验预算"和"产物可信度"**。head5 用 670k tokens 换来约 11 秒真实 fuzzing，且 2/3 槽位死在 harness 自己的 bug 上；在这个状态下补任何 feature 都不会出洞。

---

## 1. 🎓 概念大师课：三个数字的真相与正确的比较单位

### 1.1 "330 harness / 179,619 分支 / 24h" 不是你以为的那样

| 论文数字 | 真实含义 | 对我们的含义 |
|---|---|---|
| **330 harness** | Table I 中 FuzzAgent 一列的**总和**（20 个库合计），平均 **16.5 个/库**，最少 10（libvpx）、最多 25（cJSON） | 不是"每库 330"。我们 head5 是 2 个/库，差 8 倍，不是 165 倍 |
| **179,619 分支** | 20 个库**合计**的 llvm-cov 分支覆盖总数；OpenSSL 一个库就 84,840 | 我们 15/28 是"harness 链接进二进制的分支站点并集"，口径完全不同，**不可直接比** |
| **24h/库** | **端到端**预算（准备 + harness + fuzzing + 覆盖分析 + 迭代）；**单个 campaign 默认 1 小时**（§IV-B），平台期判据是"覆盖率增速 < 0.01% 持续 1 分钟" | 我们 `--fuzz-secs 60` 是**每片** 60 秒；head5 唯一 measured 的槽位实际只跑了约 **11 秒**（84,906 execs ÷ 7,718 exec/s）。差的是 **300 倍**，不是 2 倍 |
| **102 bugs / 78 fixed** | 摘要口径；§V-C 的评测口径是 **1,098 unique crashes → 128 candidates → 108 confirmed（84.38%）** | 我们的对照物应是"candidate 精度"，不是"bug 总数" |
| **1098→128→108** | CASR 按调用栈去重 → LLM triage → 4 名博士生**每人约 2 小时**人工复现 | 人工确认是 ground truth 的来源；工具只负责把 1098 压到 128 |

### 1.2 论文的 102 个洞是什么类型（决定 Rust 版该找什么）

Table VII 与 §V-C 的原文：**integer overflow 31 个、buffer overflow 25 个**，其余是 segfault / null pointer / UAF / alignment；**Assertion Fail 只有 3 个**。目标库是 libvpx、libaom、libpng、libtiff 这类 C/C++ 编解码器，开了 ASan+UBSan，跑 AFL++。

这解释了为什么 FuzzAgent 的产出高：**它的靶子 + 引擎 + sanitizer 三者对齐**。Rust 的安全 crate 上，这套组合的期望产出接近 0——tinyvec 1.13.3 是 "100% safe"、无 RUSTSEC advisory（[tinyvec 安全页](https://crates.io/crates/tinyvec)、[ndaal 的 1.13.2→1.13.3 记录](https://nvulnlookup.ndaal.eu/api/v1/vulnerability/csaf_ndaal:ndaal-sa-2026-897)），ASan 在它上面几乎无事可做。

**Rust 的洞在别处**：契约 panic（文档说不会 panic 的路径 panic 了）、算术溢出（debug/overflow-checks）、`unsafe` 的 UB（Miri）、与 `std` 模型的语义分歧（differential oracle）。我们现在的 harness 已经在用"影子 Vec"做 differential——这是对的方向，但模型是 LLM 每轮现写的，模型自己会错（见 1.3）。

### 1.3 head5 的真实产出：不是"覆盖不够"，是"产物不可信 + 时间太短"

证据链（全部可在 `~/runs/accept-head5` 复核）：

| 事实 | 数字 | 出处 |
|---|---|---|
| 轮次 | 1 轮，K=2，每片 60s，预算 1.2M tokens | `manifest.json` |
| 实际 token | 670,448 | `report.md` |
| 槽位 | 3 个 campaign：**2 个 Aborted，1 个 Measured** | `r1/attribution.md` |
| 死因 | 0001 在 **exec=3** 崩在 `harness_0001.rs:84`；0002 在 **exec=292** 崩在 `harness_0002.rs:286` | `r1/crash_reports/*_triage.md` |
| measured 槽 | 84,906 execs，7,718 exec/s ≈ **11 秒**；`new_units_added=3245` | `r1/fuzzers/fuzzer_0001/logs/slice_0.*.log` |
| 账本 | attribution 写"新增语料=0"，磁盘上 `fuzzer_0001/corpus` 有 **1,995** 个文件，日志写 **3,245** 个新 unit | 同上 + `ls` |
| 覆盖 | 15/28 分支站点；分母 28 / 函数 172 | `r1/coverage/denominator.md` |
| findings | 全 0（real/injected/candidate/near_miss） | `r1/findings.md` |
| 版本 | 二进制 git_head `bc3227f`；当前 HEAD `1d540df`（晚 3 个提交：Unstructured 闸门 + seed 矩阵） | `manifest.json` + `git log` |

两个 harness 的死因都要看清：

- **0001**：`sized_slice` 在输入耗尽后 `pos` 越界，`data[start..end]` 切片 panic。这是**解码器 helper 的边界 bug**，triage 判 harness-error 正确。但它在 exec=3 就死，等于整轮白跑。
- **0002**：第 286 行 `assert_eq!(&w[..], sv.as_slice())`。看源码：`w` 是 `split_off` 之后 `sv.as_slice()` 的快照，`w.truncate(w.len()/2)`；而 `sv.truncate(nl/2)` 用的是 `set_len` 之前的 `nl`。当 `sv.len() != nl` 时两个截断长度不同——**这是 harness 的影子模型写错了，不是库的 bug**。deterministic triage 判 harness-error 这次判对了，但规则本身（"panic 落在 harness 文件 ⇒ harness-error"）对 Rust 是危险的：Rust 的主要 oracle 就是 assertion，而 assertion 恰好写在 harness 文件里。**"panic 位置"不能作为归因依据，必须看失败的是哪一类不变量。**

还有一个结构性事实：**当前 HEAD 的 `Unstructured` 闸门在 head5 的 commit 上并不存在**（`git show bc3227f:crates/faio-agents/src/tool_rust.rs` 无该字符串），且 head7 端到端被中断。所以"统一输入协议"这条最重要的架构决策，**还没有一次完整 campaign 验证过**。STATUS.md 写的 HEAD=`3f553aa` 也已过期（实际 `1d540df`）。

### 1.4 正确的比较单位

不要比 feature checklist，比 **bug / CPU-hour**：

- 论文：20 库 × 24h × 5 次端到端 ≈ 2,400 库·小时（还不算 240 线程的并行），得 108 个 confirmed。
- 我们：1 库 × 11 秒 × 1 次，得 0 个 candidate。
- 想验证"工具能不能挖洞"，最小可比的实验是：**1 个有已知洞的库 × 6 小时 × ≥6 个 harness × 1 小时/campaign**。在这之前谈"补哪个 feature"都是猜。

---

## 2. 🔍 红队：五个会毁掉下一轮计划的失败向量

1. **长 campaign 把 LLM 轮次拖成"干等"**：30–60 分钟的 campaign 期间 Manager 空转；若 LLM 在最后一步失败，整轮丢失。→ campaign 必须是 faio-exec 的子进程，分片落盘、片间可 resume，报告增量写，不靠内存里的 round 对象。
2. **`-fork`/`-jobs` 与我们的 corpus 写路径打架**：libFuzzer 自己写 corpus，我们再 `snapshot_corpus`/`count_files` 会读到半写状态。→ 单一写者（libFuzzer），我们只读；每槽独立目录；合并只在轮末。
3. **开 overflow-checks 制造"debug-only 假洞"**：`wrapping_*`/`saturating_*` 的语义是显式的，`usize` 回绕可能是有意的。→ triage 规则：溢出类 finding 必须给出"文档契约/ release 复现/ 非 wrapping 调用"三选一的证据，否则进 near_miss。
4. **已知洞回放被模型记忆污染**：LLM 可能"知道"修复 commit，从而写出恰好命中的 harness。→ 选修复晚于模型知识截止的版本，或加"注入靶"对照；回放时不把 fix commit 放进上下文。
5. **分母口径切换让历史数据不可比**：15/28 是"链接并集"，一旦改成 crate 全量，跨轮比较失效。→ 双分母（crate 全量 + harness 可达），各自版本化，报告里永不混用。

另外两个"治理"风险（README 已承认）：**无进程级隔离**（不可信 crate 会执行任意代码）；**LLM 的 bash 可在源码副本里执行任意命令**。这两条不解决，任何"无人值守 24h"都只适合一次性机器/容器。

---

## 3. 🗺️ 优先级蓝图

### 3.1 差距重排（按"对首个真洞的边际影响"排序，而不是按论文 feature 列表）

| # | 差距 | 对出洞的影响 | 证据 | 处置 |
|---|---|---|---|---|
| 1 | harness 产物不可信（开局即崩/模型写错） | **致命**：100% 的 fuzz 时间喂给死 harness | head5 2/3 槽位 exec≤292 死亡 | **P0** |
| 2 | 每 campaign 时间太短（11s vs 1h） | **致命**：稀有路径需要持续变异 | 84,906 execs / 7,718 eps | **P0** |
| 3 | 三本账不一致（corpus/ cov / new_units） | 高：plateau/归因/预算都建在假信号上 | 0 vs 1,995 vs 3,245 | **P0** |
| 4 | Rust oracle 与 ASan 不匹配 | 高：安全 crate 上 ASan 近零产出 | 论文 bug 类型 95% 是 C 内存安全 | **P1** |
| 5 | 靶子先验≈0（tinyvec 无 advisory） | 高：再好的流程也挖不出不存在的洞 | tinyvec 1.13.3 无 RUSTSEC | **P1** |
| 6 | 种子只做"有效性"筛选，没做"价值"筛选 | 中：有效但不增边的种子=噪声 | seed×harness 矩阵只验"不崩" | **P2** |
| 7 | 无栈去重 | 低：当前 crash 数以个位计 | 2 个 crash | P3 |
| 8 | 无 Web 检索 | 低：本地证据更准 | 见 Q6 | P3 |
| 9 | 7 个位置只有 3 个 LLM | 低：瓶颈是模型能力不是数量 | 论文 20/128 假阳性，换 Claude 修 14/20 | P3 |
| 10 | 无 CASR/GDB | 低：Rust backtrace 够用 | — | P3 |

**"无平台期停 + 语料合并"这条判断不成立**：`campaign_set.rs` 有"连续 2 片无新增即 plateau"，`campaign_cmd.rs` 有轮末 `corpus_merged`。真正的问题是**账本不可信**和**campaign 太短**，不是功能缺失。blocker 分析同理：head5 的 `coverage_guidance` 质量相当高（点出了 `shrink_to_fit` 的未文档化 assert、`splice` 四个站点、SliceVec 缺口、以及"84906 execs/corpus 0 = 解码器把字节流吃成同一状态"）。**不要重写 blocker 分析，先让它可验证。**

### 3.2 三件事（每件都有契约、验收、明确不做）

#### P0-A：Harness 可信闸门 + oracle 归属

- **契约**：harness 进入 campaign 前必须通过三道门：① 编译；② 5 分钟 smoke（空 corpus + 种子）execs ≥ 1e6 且 corpus 增长 ≥ 1、harness 文件零 panic；③ 若 smoke 崩，自动跑"归因重放"：失败点必须能区分为「解码/记账错误（harness）」还是「被调 API 的契约/语义分歧（candidate）」，证据落 `crash_reports/`。
- **结构**：把 harness 拆成 (a) 生成的解码+操作驱动，(b) **共享的、人工审过的影子模型**。0002 的 `nl` vs `sv.len()` 就是模型 bug；共享模型能一次性消灭这类。
- **门禁位置**：`Unstructured` 检查必须覆盖**所有**写入 `fuzz/fuzz_targets/` 的路径（`write_file` / bash 重定向 / 工具落盘），不能只放在 `compile_and_check_harness` 里——Harness 白名单同时有 `bash` 和 `write_file`，只查编译工具等于没查。
- **验收**：连续 3 轮 `harness_abort_rate=0`、`harness-error=0`（exec<1e5 的早崩）；用 10 个已知 harness bug 做回归集，全部在 campaign 前被拦。
- **不做**：不追求"7 个 LLM 全会写 harness"；不引入新的输入协议（1d540df 刚改完，先验证 head7）。

#### P0-B：Campaign 预算对齐 + 单一账本

- **契约**：`--preset deep`：每 harness 20–60 分钟；执行阶段 1 个 harness × `-fork=8`（32 核）；`-use_value_profile=1`、`-entropic=1`、`-merge=1` 轮末合并；所有统计（execs/cov/ft/new_units/corpus 文件数）只从**一个** JSON 读，禁止事后重算。
- **跨轮 corpus**：`corpus_merged` 只回灌**同一 harness** 的下一轮，不做跨 harness 并集（head5 的 0001/0002 互崩就是跨协议污染的教训）。
- **验收**：1 harness × 20 分钟 ≥ 5M execs；至少 2 片有 corpus 增长；`attribution.md` 的数字与 slice 日志逐项一致；同一轮重跑，账本误差 0。
- **不做**：不追 330 harness；不在 K=2 上继续加时长去"凑"预算。

#### P1-C：Rust 专属 oracle + 已知洞回放靶

- **契约**：fuzz profile 显式开 `overflow-checks` / `debug-assertions`（先确认当前是否开）；保留 differential 影子模型；`unsafe` crate 增加 Miri 抽样回放；靶子选择标准写入 `docs/target-selection.md`（有已知修复 commit / 有 `unsafe` / 非 100% safe / 输入格式可被 harness 表达）。
- **已知洞回放**：选一个**修复晚于模型知识截止**的 crate/版本，用当前流水线跑 3–6 小时，要求产出 `confirmed` finding，位置与上游修复点一致。
- **验收**：回放命中 ≥1；安全 crate（如 tinyvec）上诚实输出 `findings=0` 且 `harness_error=0`；triage 在 20 条标注 crash 上 precision ≥ 80%、recall ≥ 80%。
- **不做**：不在 tinyvec 上继续"挖"；不把 ASan 当唯一 oracle。

### 3.3 10 天执行序列（依赖顺序，不可并行跳步）

| 天 | 动作 | 门 |
|---|---|---|
| 1–2 | P0-A：闸门 + 共享模型骨架；先用 head7（被中断的 Unstructured 端到端）验证协议真的能跑通 | 3 轮 0 早崩 |
| 3–4 | P0-B：`--preset deep` + `-fork` + 单一账本；1 harness × 20 分钟 | 账本一致、≥5M execs |
| 5–7 | P1-C：oracle 开关 + 选已知洞靶 + 回放 3–6h | 命中已知洞 |
| 8–9 | triage 标注集（10 真 + 10 harness）+ precision/recall | ≥80%/80% |
| 10 | 写 P-gate 报告，决定是否进入 24h 长跑 | 未达标不许上 24h |

### 3.4 文件变更清单（**计划**，本轮未执行）

- `[NEW]` `docs/strategy-review-2026-11-08.md`：本复审。
- `[MODIFY]` `crates/faio-agents/src/tool_rust.rs`：`Unstructured` 检查上移到写路径；smoke 闸门。
- `[MODIFY]` `crates/faio-agents/src/triage.rs`：判定（机械）与归因（语义）分离；模型 bug 签名。
- `[MODIFY]` `crates/faio-exec/src/campaign_set.rs`：`-fork`、`-merge`、单一账本、per-slot JSON。
- `[MODIFY]` `crates/faio-cli/src/campaign_driver.rs`：`--preset deep`；同 harness corpus 跨轮回灌。
- `[NEW]` `crates/faio-agents/src/oracle.rs`：共享影子模型契约（计划）。
- `[NEW]` `docs/known-bug-retro.md`：已知洞回放协议（计划）。
- `[DO NOT TOUCH]` `findings.rs` 的 15 字段门、`faio-store` 的 COMMIT 语义、K 归因表格式。

---

## 4. 六个问题的直接回答

### Q1：最该补的 3 件事

**① harness 可信闸门（P0-A）→ ② campaign 时间预算 + 单一账本（P0-B）→ ③ Rust oracle + 已知洞回放（P1-C）。**

排序理由是一条依赖链：①让 harness 值得喂 CPU；②让 CPU 有足够时间；③让"崩了"能变成"洞"。没有①，②只是更快地烧 CPU（head5 已经演示过：670k tokens / 11 秒 / 0 finding）；没有②，③没有样本可判；没有③，②只会产出更多 harness-error。三者都便宜（合计约 1 周），且都不需要改架构。

### Q2：K 路并发是否保留

**保留，但换单位。** 机器是 32 核 / 15 GB，K=2 从来不是资源约束，约束是 token 和注意力。执行阶段 1 个 harness × `-fork=8` 比 2 个 harness × 各 1 进程多 4 倍 execs、少一半 LLM 成本；`-fork` 共享 corpus，还能避免"两路各跑一半状态"的归因困难。

K=2 的唯一价值是**组合多样性/抗单点死亡**——head5 正好证明：2 个死了，第 3 个还测到了一点东西。所以正确形态是：**K 用于生成候选 harness（LLM 并行），执行时选最好的 1 个跑长 campaign；只有当你有 ≥8 个不同 API 面、且核数富余时，才并行跑 2 个。**

预算公式：`T = 轮数 × (生成 ~10min + 编译 + campaign 30min)`。24h 可跑 10–15 轮；每轮 0.5–1M tokens，总量 10M 量级——token 不是瓶颈，**别为了省 token 把 campaign 压到 60 秒**。

### Q3：种子策略

你的判断**对一半**。

- **对有外部格式的库（parser/codec/协议）**：对。论文自己也是检索真实样本，不是合成；消融显示 agent seeds（网上检索+剪枝）+13.1%、OSS seeds +7.1%、dict +3.6%/+2.0%（1 小时后分支覆盖，Table IV）。**种子远比字典重要**，这是论文数据支持的。
- **对当前的 `Unstructured` harness**：不对。输入格式是 harness 自己定义的，没有外部"真实样本"可检索；`tests/` 里的样本是库级输入，不是 op 序列。此时"读解码协议生成种子"不是凭空，而且**有效性可由真实二进制逐个验证**——这是我们的架构优势，不该丢掉。

三层优先级：

1. **执行 + 覆盖筛选（必须有，确定性）**：`-merge=1` 把候选种子/旧 corpus 压成"覆盖极大集"，只留增边的。现在的 seed×harness 矩阵只验"不崩"，不验"增边"——这是把"有效"当成了"有价值"。head5 的 10 个通用种子 + 84,906 execs / 0 增边就是反例。
2. **真实样本检索（本地优先）**：crate 自带 `tests/`、`examples/`、`benches/`、`test_data/`、`fuzz/corpus/`、README 代码块；有网再退到 crates.io/GitHub raw。零基础设施，精度最高。
3. **LLM 合成（只对 Unstructured 协议）**：按 guidance 的 API 组生成**多样**的 op 序列（长度前缀、op 分布、边界值都要变），生成后交给第 1 层裁决。若 LLM 生成的 20 个种子都长得一样，libFuzzer 会把它们变异到同一个状态——这正是 plateau 的成因。

### Q4：验收标准

专家的三条要分开看：

| 要求 | 性质 | 我的处置 |
|---|---|---|
| post-commit 证据（git_head/binary sha） | **可审计性**，便宜 | 保留；但 head5 的 `bc3227f` 不是当前 HEAD，B1 其实未真正关闭 |
| ≥2h 无人值守 | **稳定性**，与挖洞正交 | 用 30 分钟 + 故障注入（SIGKILL×3、磁盘满、LLM 500）替代；2h 作为一次性门，不作为每次改动的阻塞 |
| 真实协议 400 补槽 | **合成集成测试** | 降级为单测；它对"能不能挖洞"没有信息量 |

**可签收 = E-gate + P-gate：**

- **E-gate（工程）**：provenance 四件套（git_head/binary_sha/src_sha/corpus_sha）、确定性重放（同输入同 finding 集）、单一账本、无孤儿进程、SIGKILL 后可 resume、预算不超。**E-gate 全绿也可能 0 finding**（head5 就接近这样）。
- **P-gate（产品）**：① 已知洞回放命中（位置与上游修复点一致）；② 第二个 crate 上 ≥1 个 novel confirmed（最小化输入 + 3 次重放 + crate frame + 上游 issue）；③ triage 在 20 条标注 crash 上 precision/recall ≥80%（论文 84.38% 就是这条）。

只有 P-gate 回答"工具能挖洞"。E-gate 回答"报告可信"。两者都要，但**不要用 E-gate 的绿色冒充 P-gate**。

另外，先定义 Rust 的"洞"：文档契约内的 panic、overflow-checks 下的算术溢出、`unsafe` 的 Miri UB、与 std 模型的语义分歧。没有这个定义，`findings=0` 不可证伪。

### Q5：7 个专家位置

4 LLM + 3 确定性的**方向对，位置错一个**。

- Builder 确定性：对（命令固定）。
- Dictionary 确定性：对（源码字面量机械抽取；且消融显示它只值 +2–3.6%）。
- Seed LLM：可以，但只在"读 harness 解码协议"时成立；否则退化为确定性模板 + 覆盖合并。
- **Crash 纯确定性：错。** 判定（3 次重放、栈顶、panic 表）必须机械；但**归因**（harness 模型错 vs 库契约错）是语义判断——论文的 1098→128 和 84% 精度全靠这一步，而我们的规则"panic 在 harness 文件 ⇒ harness-error"会把 Rust 最主要的 assertion oracle 全部误杀。
- 建议：**5 个 LLM（Harness / Executor / Coverage / Seed / Crash-analyst）+ 2 个确定性（Builder / Dictionary）**，Manager 另算。Crash-analyst 只在机械门之后的 candidate 上启动，输出必须带证据字段（失败不变量、被调 API、文档契约、minimal repro），不直接给 verdict。

不要凑 7 个 LLM：论文自己说 20 个假阳性的根因是模型能力（换 Claude 修正 14/20），不是 agent 数量；每多一个 LLM 会话就多 150–250k tokens/轮和一个新的失败模式。

### Q6：Web Search 是否必须

**不必须，且现在做是负 ROI。** Rust crate 的替代品更准、更便宜、已经在本地：

1. **crate 自带证据**：`tests/`、`examples/`、`benches/`、`test_data/`、`fuzz/corpus/`、README 代码块、`Cargo.toml` features。
2. **注册表/文档**：`cargo metadata`、rustdoc JSON（`FAIO_RUSTDOC_JSON` 已有）、可选 docs.rs 源码包。
3. **git 历史**：`git log -S`、`git show`——找"最近改过的契约"和"修过的 bug"，这比搜索引擎更接近 ground truth。

如果未来一定要网络：限定 crates.io / docs.rs / raw.githubusercontent.com，只读、白名单、缓存到 `<base>/evidence/`，**不给 LLM 任意 URL 的能力**（README 已承认无进程隔离，SSRF/外泄风险实打实）。Web Search 真正有价值的三处是：协议规范（parser 库）、OSS-Fuzz 字典（Rust 很少）、上游 issue/commit 文本（可用 git log + CHANGELOG 替代）。所以做"证据检索接口"，不做"搜索引擎"。

---

## 5. 🧪 验证协议

### 5.1 自动化

- `cargo test --workspace`：HEAD 已比 head5 新（1d540df 改了 7 个文件），先重跑基线，记录新的 passed 数（head5 是 283）。
- 新增单测：`Unstructured` 写路径拦截（用 bash/重定向绕过也必须被拦）；triage 归因（模型 bug / 库 bug 各 5 例）；账本一致性（给定 slice 日志 → 唯一 JSON）。
- 集成：`--preset smoke`（2 分钟）必须 0 早崩；`--preset deep`（20 分钟 × 1）必须 ≥5M execs。

### 5.2 人工验收（按顺序）

1. 在 head7 上跑一次完整 `campaign`，确认 2 个 harness 都用 `Unstructured`、都活过 1e5 execs。
2. 看 `attribution.md` 的 execs/corpus 与 slice 日志逐项相等。
3. 跑已知洞回放，拿到 1 个 confirmed。
4. 跑 20 条标注 crash 的 triage，算 precision/recall。
5. 最后才跑 2h/24h 长跑。

### 5.3 边界与失败注入

- SIGKILL 在 slice 中/轮末各 3 次：resume 后不重复计费、不丢 finding。
- 磁盘满：写报告失败必须显式失败，不能写半份 `campaign_round_complete.json`。
- LLM 500/超时：该槽标记 `llm_error`，不污染 findings；预算扣减可审计。

---

## 6. 🔄 回滚与停止规则

- **回滚**：`--preset deep` 与 `-fork` 都在开关后面；smoke 路径保持 5 分钟；任何新闸门都可 `FAIO_GATE=off` 关闭（但会记 `gate_disabled=true` 进报告）。
- **停止规则 1**：3 轮内 `harness_error_rate > 20%` 或 measured campaign 的 corpus 增长全 0 → 停，修 harness/oracle，**不加时间**。
- **停止规则 2**：已知洞回放 2 次失败 → 问题在 oracle/harness，不在 fuzzer；不许上 24h。
- **停止规则 3**：任何"为了跑通"而放宽 findings 15 字段门 → 禁止；宁可 near_miss。
- **停止规则 4**：连续 2 轮 coverage guidance 与上一轮 md5 相同 → 判定 guidance 空转，先修 guidance 输入再跑。

---

## 附录 A：证据索引

- 论文：`fuzzagent.txt` L47–50（179,619 / 102 / 78）、L777–795（1h campaign / plateau / merge）、L888–894（240 线程）、L938（AFL++）、L947（24h/库）、L1196–1213（1098→128→108 / 84.38% / 20 假阳性）、L1221–1225（消融）、L1380（31 int overflow + 25 buffer overflow）、L2353+（Table VII）。
- 我们的 run：`~/runs/accept-head5/manifest.json`、`report.md`、`r1/round_report.md`、`r1/attribution.md`、`r1/crash_reports/*`、`r1/coverage/denominator.md`、`r1/fuzzers/fuzzer_0001/logs/slice_0.*.log`、`r1/harnesses/harness_0002.rs:281–286`。
- 代码：`crates/faio-exec/src/campaign_set.rs`（plateau）、`crates/faio-cli/src/campaign_cmd.rs`（corpus_merged）、`crates/faio-agents/src/tool.rs:219`（Harness 白名单含 bash/write_file）、`crates/faio-agents/src/tool_rust.rs`（Unstructured 闸门只在编译工具里）。

## 附录 B：不做清单（anti-scope-creep）

- 不做 Web Search（先本地 evidence）。
- 不引入 CASR/GDB（Rust backtrace 够；crash 数以个位计时不需要）。
- 不凑 7 个 LLM。
- 不换 AFL++（先开 `-use_value_profile=1`；CmpLog 的收益在 Rust 结构化输入上不确定）。
- 不追 330 harness（先 2 个 × 1h）。
- 不再改输入协议（1d540df 刚改完，先验证 head7）。
- 不动 findings 的 15 字段门和 COMMIT 语义。
