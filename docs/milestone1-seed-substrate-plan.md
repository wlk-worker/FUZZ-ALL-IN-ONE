# 🏛️ FUZZ-ALL-IN-ONE 语料/种子子系统 — 里程碑 1 执行规划

- 日期：2026-11-12
- 状态：**Plan（只规划，未改代码）**
- 基线：`fix/campaign-truth` + 未提交 6 文件（`seed.rs` / `orchestrator.rs` / `campaign_cmd.rs` / `prompt.rs` / `evolve.rs` / `tool_rust.rs`）
- 本文档的测量全部为**只读**：仅在 `/tmp` 下写临时目录，未触碰仓库任何源码。
- 取证脚本：`/tmp/probe_merge.sh`、`/tmp/probe_absolute2.sh`、`/tmp/curve.sh`、`/tmp/mechanism.sh`、`/tmp/solve_u2.py`

---

## 0. 结论摘要（先看这一节）

### 0.1 三处必须先纠正的前提

我按你给的四条"已验证事实"复测，其中**两条在承重处不成立**，会直接改变里程碑该切在哪里。

| 你的前提 | 实测 | 影响 |
|---|---|---|
| ① `-merge_control_file` 逐文件输出"每输入的 feature 集合" | **不是集合，是增量**。同一输入 A 单独 merge = 113 个 feature；与两个更小输入同批 merge 时只报 41 个。`FT i` = 该输入**在已处理前缀之后**新贡献的 feature，不是它的绝对集合 | 用它做"输入→feature 矩阵"**无效**：矩阵已被贪心前缀截断，最后处理的大输入被系统性低估 |
| ② feature id 按二进制不可比 | 成立，**且更进一步**：`FT` id 最大到 12,509，而该二进制只有 1,564 个 PC → **FT id 根本不是 PC 索引**，连单二进制内都无法映射回源码。`COV` id 落在 `0..1563`（= PC 索引），但同样是增量、同样按二进制 | 想做源码级画像，`FT` 这条路彻底走不通；`COV` 只能做审计 |
| ③ 批量 merge 2000 条 1.72s | 成立；且 `-merge=1` 的输入处理顺序 = **按体积升序**（STARTED 顺序 1,18,29,55 字节），同一输入集两次 merge 选择**逐字节可复现** | "按体积加权"这个我以为能领先的点，**merge 已经隐含在做**；重写一遍不会有增益 |
| "60s 内 execs +18.8%，覆盖不变" | **无法复现**。见 §0.2 | 这是本次规划最关键的护栏：不要在未复现的数字上盖楼 |

### 0.2 把 18.8% 拆开算（决定性）

先直接量 init 成本（`-runs=0`，纯 init，已扣除 ~0.23s 启动）：

```
N=12588  wall=1.308s  INITED #12589  cov:543 ft:2245 corp:828/47Kb
N= 1310  wall=0.373s  INITED  #1311  cov:201 ft:315  corp:68/348b
N=  400  wall=0.303s  INITED   #401  cov:74  ft:75   corp:6/9b
N=   50  wall=0.237s  INITED    #51  cov:71  ft:71   corp:4/4b
```

→ 单条 corpus 的 init 成本 **u ≈ 0.085 ms**；12,588 条 = **1.07 s 净**。

在 **11 秒**等预算、同二进制、交错重复 2 次（A=全池 12,588，B=merge 选中 837）：

| 臂 | rep1 runs | rep2 runs | INITED 条数 |
|---|---|---|---|
| A 全池 | 464,277 | 492,051 | 12,589 / 13,050 |
| B 压缩 | 521,291 | 538,961 | 838 / 1,363 |
| 差 | **+12.3%** | **+9.5%** | — |

扣掉 init 差异（1.07s vs 0.07s，占 11s 的 9.1%），**稳态 exec/s 只剩 +2~5%**。

结论：**这条收益几乎全部是 init 时间，且严格 ∝ 切片时长倒数。**

- 60 s 切片：init 1.07 s = **1.8%**。你测到的 18.8% 里至少 17 个百分点没有来源。
- 从已上线的 1,310 再压到 400：省 0.077 s = 60 s 的 **0.13%**。**零头。**
- 再压到 150：省 0.10 s = **0.17%**。**仍然零头。**

所以：**在 httparse 这类快目标 + 60 s 切片上，语料选择层已经没有可赚的钱了。** 继续在这里做求解器，是在优化一个 0.13% 的项。

### 0.3 里程碑 1 应该切在哪

**切在"逐输入画像 + 由实测代价推导 cap"，而不是"重写挑选算法"。**

一句话：真正决定成败的不是"选得准不准"，而是"每路 init 要塞多少条"——而这个数现在**没人量过、也没人有依据地定过**（`compact_corpus` 没有任何容量概念，压到多少算多少）。

- 快目标（httparse）：cap 毫无价值（init 只占 1.8%）→ 里程碑对它必须是"无退化"，不是"提升"。
- 慢目标（zune：8,364 条 → init **149 s**，`exec/s: 56`，单条 **17.8 ms**）：init 是切片预算的 5 倍，槽位**零 fuzz**。cap 在这里是"从 0 到有"。
- 因此 **A/B 必须在慢目标上做**；在 httparse 上做，无论实现多正确都测不出信号——这是设计上的必然，不是调参问题。

---

## 1. 🎓 概念课：为什么"压缩语料"这件事的天花板由 init 价格决定

### 1.1 核心问题

libFuzzer 的一次切片时间构成：

```
T_slice = T_startup + N_materialized × u + T_fuzz
```

- `T_startup` ≈ 0.23 s（本机实测，httparse 快照二进制）。
- `u` = 单条 corpus 在 init 阶段的成本。**它不是稳态 exec 成本的倒数**：httparse 稳态 42k exec/s，但 init 只有 ~1,200 条/s，**init 比稳态贵 18 倍**。原因是 init 每处理一条要算 feature、更新 entropic 分布、写入 corpus。
- `T_fuzz` = `-max_total_time` 里真正用于变异的部分。**init 不在此预算内，但会吃掉墙钟**——这正是 r3 里 zune "成功但零 fuzz" 的成因（`execs == corpus_files`）。

于是语料压缩的全部收益上限是：

```
收益上限 = (N_before - N_after) × u / T_slice
```

代入实测：httparse `(12588-1310)×0.000085/60 = 1.6%`；zune `(8364-336)×0.0178/30 = 476%`（即"从零 fuzz 到有 fuzz"）。

**同一个设计，在两个目标上一个值 1.6%、一个值 476%。** 这就是为什么"全局常数 2000"必然错，也是为什么本里程碑必须绑定目标类型来验收。

### 1.2 理论底座

- **语料 = 覆盖的缓存**。libFuzzer 的 corpus 不是"样本集"，是"已发现 feature 的代表集"。集合覆盖（set cover）正是"给定其余语料时哪些是冗余的"的定义——这是唯一不假阳的冗余判据，也是 `-merge=1` 内部在做的贪心。
- **贪心集合覆盖是 ln(n) 近似**（Chvátal 1979）。libFuzzer 的 `-merge=1` 就是按体积升序的贪心；`-set_cover_merge=1` 是标准贪心。两者都在 O(ln n) 内，**互相之间的差距通常只有几个百分点**——这是"不要自己重写选择器"的数学理由。
- **加权（带代价）集合覆盖**：以 `|S_i ∩ U| / c_i` 贪心，仍是 ln 近似。它的价值只在 `c_i` 差异显著时体现。httparse 每条 ~0.085 ms（差异可忽略）→ 退化为普通贪心；zune 每条 17.8 ms 且个体差异大 → 有真实价值。
- **前人的解法**：AFL++ 的 `afl-cmin`（脚本级、`-e` 边覆盖最小化）、OSS-Fuzz 的语料最小化、honggfuzz 的 `-C`。共同点：**都用"在真实二进制上跑一遍、按覆盖选代表"**，没人用"按二进制内部的 feature hash 建矩阵再离线优化"——因为 feature id 是编译期的，跨构建不稳定（你的前提②已证实）。

### 1.3 一个更深的批评：覆盖率是代理指标

`-merge=1` 只保留"能加覆盖"的输入，会丢掉 **stepping stones**（自身不加覆盖、但离深层状态更近的输入）。所以你测到"覆盖不变"是**同义反复**——merge 的定义就是不减覆盖。真正的问句是"发现速率变没变"，这必须用**固定墙钟下的新 feature 数**衡量，而不是 init 前快照。

---

## 2. 🔍 红队批评：这一刀会在哪流血

| # | 失败向量 | 为什么危险 | 对策 |
|---|---|---|---|
| R1 | **在 httparse 上验收** | 设计性无信号（上限 1.6%，再压 0.13%）→ 无论实现多好都"测不出效果"，会诱使你继续加复杂度去追噪声 | 验收必须成对：快目标=**不退化**；慢目标=**从 0 到有**。二者缺一不可 |
| R2 | **把 `FT` 当绝对集合** | 实测 113→41；用它建矩阵会让"后处理的大输入"系统性吃亏，而 merge 恰已按体积升序 → 你会得到"和 merge 一样但更慢"的东西 | 逐输入单独测量（`S_i` 绝对集），不要解析控制文件做矩阵 |
| R3 | **逐输入测量的代价被低估** | 每条一个进程（~0.23 s 启动 + 覆盖 export）→ 1,310 条 ≈ 5–20 min/二进制。12 路 × 每轮 = 数小时，直接压垮轮次 | 只测 merge 已压出来的池（免费降价），且**只测 1–3 个代表二进制**（见 §3.3）；测量结果跨轮复用 |
| R4 | **物化出一个会崩的 corpus** | 按覆盖挑出来的集合没有经过 merge 的崩溃过滤 → 一个 panic 输入会让**整槽 SpawnFailed**（r3 已有 6 路死于此形态） | 物化后必须跑一次 `-runs=0` 冒烟；崩的输入进 `crash_reports/` 并 pin，绝不进 corpus |
| R5 | **共享池被压缩截断**（现存缺陷，被本方案放大） | `orchestrator.rs:5031-5036` 在**压缩之后**才 `merge_corpus(&plan.corpus, &shared)` → 未选中的新输入**永久进不了共享池**。压缩越狠，丢得越多 → 下一轮基线在臂间不一致，A/B 直接残废 | 共享池摄入改到压缩**之前**（或先快照）。这是 A/B 有效性的前提，不是新功能 |
| R6 | **`cap` 用常数** | 文档 §2 已证：同一常数在 httparse（可容 8k）与 zune（只容 336）方向相反地错 | `cap` 必须由 `u` 与切片预算推导，且按二进制存 |
| R7 | **选择不可复现** | 若选择依赖 HashMap 迭代序/时间戳 → 同一池两次选出不同集合 → `ArtifactKey` 漂移（`gate.rs:213`） | 全部排序键显式：`(gain desc, cost asc, sha1 asc)`；`sel.json` 落盘并带输入集哈希 |
| R8 | **只测 3 条输入的"单元测试"冒充正确性** | 集合覆盖的错误只在规模上暴露（重复内容、空 feature 集、全冗余输入） | 断言必须包含：空集跳过、重复内容仅留一、cap 截断时报告 `uncovered_left` |
| R9 | **`-set_cover_merge=1` 没试过** | 它是官方"标准贪心"，一个 flag 的事。自研挑选器若打不过它，整个求解层是负收益 | 先跑它；打不过就停 |

### 2.1 反范围膨胀过滤器（本里程碑明确**不做**的事）

见 §5，这里只给一句判据：**任何"不改变 `N_materialized`、也不改变"哪个输入被选中"的改动，都不属于本里程碑。**

---

## 3. 🗺️ 实施蓝图

### 3.1 结构

```mermaid
graph TD
    Pool["corpus_shared 12,588"] -->|"-merge=1 （已上线，免费降价）"| Red["reduced ≈ 837"]
    Red -->|"逐输入单独跑 covbin<br/>LLVM_PROFILE_FILE=sha1.profraw"| Sites["sets.jsonl<br/>(sha1, bytes, run_ms, [(file,line,col)])"]
    Red -->|"实测 u = init_ms / N"| Cap["cap_units = floor(init_frac·slice/u)"]
    Sites --> Sel["加权贪心集合覆盖<br/>(gain/cost, 确定性 tie-break)"]
    Cap --> Sel
    Sel --> Mat["sel.json → 物化 corpus"]
    Mat --> Smoke["-runs=0 冒烟（崩则隔离）"]
    Smoke --> Fuzz["切片"]
    Fuzz --> Ledger["init_units / fuzz_units<br/>（本里程碑的仪表盘）"]
```

**关键取舍：`-merge=1` 保留在原地，不替换。** 它是免费的降价器 + 崩溃过滤器；新层只做它给不了的两件事：**绝对集合**与**真实单条代价**。

### 3.2 最小数据布局

放在**轮目录之外**（跨轮复用），以二进制身份为键（`binary.json` 里已有 `sha256`）：

```
<base>/seed_profile/
  <bin_sha256>/
    bin.json          # {sha256, harness_id, crate_marker, built_at}
    sets.jsonl        # 追加写，每行：
                      #   {"sha1":..,"bytes":..,"run_ms":..,"sites":[["src/x.rs",12,4],...]}
    cap.json          # {"u_ms":0.085,"slice_s":60,"init_frac_max":0.20,"cap_units":141176}
    sel_<policy>.json # {"policy":"greedy","cap":N,"units":[sha1...],
                      #  "covered":C,"total":T,"uncovered_left":0,"src_sha":...}
```

- `sets.jsonl` 追加写 → 新输入只测增量（跨轮成本趋近 0），这是"一次测量"的落地形态。
- **不以 `(file,line,col)` 全集做去重键**，以 `sha1` 内容寻址；`(file,line,col)` 只作为**跨二进制可比的身份**。
- 不建 `<base>/seed_pool/` CAS、不建 `index.jsonl`、不建淘汰台账——那是后续阶段，本里程碑不碰。

### 3.3 测量预算（必须选，否则不可行）

| 目标 | 池大小 | 单条成本 | 全量测量 | 只测代表二进制 |
|---|---|---|---|---|
| httparse | 837 | ~0.25 s | ~3.5 min | 1 路 → 3.5 min |
| zune | ~1,000 | ~2 s | ~33 min | 1 路 → 33 min |

→ **本里程碑只测 1 路（每种解码族各 1 路，最多 3 路）**，并在文档里明说"跨族复用"是 Phase 2 的验证项、不是本里程碑的承诺。

### 3.4 文件变更清单

| # | 文件 | 类型 | 单一职责 |
|---|---|---|---|
| 1 | `crates/faio-cov/src/sites.rs` | `[NEW]` | 逐输入测量：跑 covbin（每输入一个 `LLVM_PROFILE_FILE`）→ 复用既有 `parse_export`（`profile.rs:430`）→ `InputSites{sha1,bytes,run_ms,sites}`。**不含任何目标专用逻辑** |
| 2 | `crates/faio-agents/src/seed.rs` | `[MODIFY]` | 纯函数 `select_sites(sets, cap) -> Selection`（加权贪心）+ `write/load_sel`。**不动** `compact_corpus`/`merge_corpus`/`accepted.json` |
| 3 | `crates/faio-agents/src/orchestrator.rs` | `[MODIFY]` | 在既有压缩点（`4988-5014`）后加一次 `profile_and_select`，`FAIO_SEED_SELECT=off\|merge\|greedy\|random`，**默认 `merge` = 今日行为**；共享池摄入移到压缩前（修 R5） |
| 4 | `crates/faio-cli/src/campaign_cmd.rs` | `[MODIFY]` | 同上，**调用同一个函数**（`177-192` + `167-174`），不留第二套口径 |
| 5 | `crates/faio-core/src/fuzzlog.rs` | `[MODIFY]` | `init_units()`：解析 `#N INITED` → `N-1`。3 行级改动，让 init/fuzz 可分离 |
| 6 | `crates/faio-exec/src/campaign_set.rs` | `[MODIFY]` | `CampaignOutcome`（`149-169`）加 `init_units` / `fuzz_units`；切片循环解析处（`301-312`）与构造处（`394-406`）各补一处。既有 `coverage`/`features` 是 `Option`（`159-160`），**沿用"缺失即 None、不补 0"的既有风格** |
| 7 | `crates/faio-agents/tests/selection.rs` | `[NEW]` | 选择器的规模测试（空集/重复/cap 截断/确定性） |

**不动**：`faio-cov/src/profile.rs`（本里程碑不改文件，直接复用 `parse_export`）、`gate.rs`、`accepted.json` 形状、`evolve.rs`/`prompt.rs`。

### 3.5 顺序与验收断言

> **Tier 0（<1 h，零产品代码，先做）**：把 §0.2 的曲线在**慢目标**上重跑一遍（zune 快照二进制，`-runs=0` 计时 + 11 s 等预算交错 A/B）。
> 断言 0：`u_zune ≈ 17±2 ms`、`init@8364 > 切片预算`。**若 zune 上 init 也不占预算，则本里程碑整体作废**（见 §4.4 F0）。

| 步 | 动作 | 验收断言（可执行） |
|---|---|---|
| **S1** | 建 `sites.rs`，对**同一输入测两次** | ① 两次 `sites` 集合完全相同（可复现）；② `sites` 非空；③ 只保留 `crate_marker` 下的站点（与 `profile.rs:429` 同口径）；④ 传入空文件 → `sites` 为空但**不报错**（空输入合法） |
| **S2** | `select_sites` 纯函数 | ① 给定手造小矩阵，选出**已知最优**；② 空 feature 集输入**不被选**（除非 cap 有余且需占位——本里程碑不占位）；③ 两条字节相同的输入**只留一条**；④ 同一输入跑 100 次结果 `==`（无 HashMap 序泄漏）；⑤ `cap` 触顶时 `uncovered_left > 0` 且**如实报告**，不静默丢弃 |
| **S3** | 接进两处调用点，默认 `merge` | ① `FAIO_SEED_SELECT=merge` 时物化文件集合与今日**逐文件名相同**（回归等式）；② `off` 时完全跳过、零新进程；③ `greedy` 时写出 `sel_*.json` 且 `units ⊆ 池`；④ 两处调用的是**同一个函数**（`grep -c` 断言） |
| **S4** | init/fuzz 拆分 | ① 对真实日志 `slice_0.stderr.log`：`init_units == 12588`（`#12589`−1）；② 无 INITED 行 → `None`，**不补 0**（`fuzzlog.rs` 既有风格）；③ 现有 `parse_execs` 测试全绿 |
| **S5** | 物化冒烟 | ① 选中集合 `-runs=0` exit=0 且 `cov` ≥ 全池 `-runs=0` 的 95%（**证据：实测两者均 `cov:543 ft:2245`**）；② 若 abort，崩输入进 `crash_reports/` 并 pin，**不进 corpus** |
| **S6** | A/B | 见 §4 |

---

## 4. 🧪 验证协议与 A/B

### 4.1 分析单位与配对

- 单位 = **槽位-轮**（slot-run），不是输入、不是位点。配对键 = `(round, harness_id)`。
- 臂间**交错执行**（同一轮内 A/B/A/B），不要顺序分块——本机热漂移足以吃掉 2–3%。
- 同一 crate 快照、同一二进制、同一 `-max_total_time`、同一 `-seed`。

### 4.2 指标

| 层级 | 指标 | 为什么 |
|---|---|---|
| **主** | 固定墙钟下的 **`fuzz_units`**（execs − `init_units`）与 **最终 `ft`** | `execs` 含 init，会把"init 变快"误读成"变异变快"；必须减去 |
| 机制 | `init_units`、`u = init_ms/N`、`init_share = init_units×u/T` | 判断收益来自 init 还是稳态；**本里程碑的全部解释力在这三个数上** |
| 护栏 | 最终 `cov`、`ft` **不得下降**；`SpawnFailed`/`TimedOut` 计数不得上升 | 压缩若换来崩溃或超时，是负收益 |
| 诚实项 | `uncovered_left`、`cap` 触顶次数 | cap 太小会悄悄丢覆盖 |

### 4.3 噪声地板（用今天的数说话）

同一对比、同一二进制、两轮重复：**+12.3% vs +9.5%**，差 2.8 个百分点。`11 s` 切片下这个量级就是噪声地板。因此：

- 切片 **≥60 s**（本次 60 s 上预期效应只有 **1.6%** → **必然淹没在噪声里**，这是必须提前承认的）。
- 重复 **≥5 轮**，报**槽位级配对 bootstrap**（10k 重采样）的 CI，而不是两比例 z 检验。
  > 仓库已有前车之鉴：`docs/phase0-within-slot.md` 记 `ICC=0.77, deff=5.6`，84 个位点的等效样本只有 ~15。12 路 × 5 轮 = 60 个配对点，**有效 n 仍可能只有 10 出头**。
- 预注册最小可感效应（MDE）：慢目标看"**从 0 到 >0**"，快目标看"**不退化**（CI 覆盖 0）"。不要为快目标预设一个正的期望值。

### 4.4 什么结果会**推翻**本方案

| # | 观察 | 结论 |
|---|---|---|
| **F0** | 慢目标上 `init` 也不占切片预算（`init_share < 10%`） | **整个"语料子系统"没有存在理由**——init 不是瓶颈，停 |
| **F1** | `len(greedy) ≥ 0.85 × len(merge_selection)` 且覆盖相同 | 自研选择器无空间 → 只保留 `cap`，删掉求解层 |
| **F2** | `-set_cover_merge=1` 产出的集合 ≤ greedy 且耗时相近 | 官方 flag 已解决 → 删掉自研贪心 |
| **F3** | 快目标上 `fuzz_units` 的 CI 跨 0，且 `ft` 无提升（预期如此） | 明确写下"httparse 无 headroom"，停止在快目标上追加优化 |
| **F4** | `fuzz_units` 升而 `ft` 不升，持续 ≥5 轮 | 吞吐不是瓶颈 → "压缩语料换发现率"的整个论点破产 |
| **F5** | 任何臂出现 `SpawnFailed`/`TimedOut` 上升 | 该语料策略不安全，直接否决 |
| **F6** | 测量成本（`sets.jsonl` 生成）> 它省下的 init 时间 | 净亏 → 退回"只测一次、跨轮复用"或放弃 |
| **F7** | 你原始的 +18.8% 在配对交错设计下 **复现不出来**（我这次只测到 11 s 上 +9.5~12.3%，60 s 预期 ~2%） | 原结论是测量伪影 → **先修仪表盘，再谈子系统**。这一条优先级最高 |

> F7 是我最想让你先看的一条：本次受控复现（同二进制、同预算、交错两轮）得到的是 **11 s 切片上 +9.5%/+12.3%**，且其中 ~9 个百分点由 init 解释。按 `u≈0.085 ms` 外推到 60 s，只剩 ~2%。**18.8% 与这个模型差一个数量级**，在把它解释清楚之前，不该基于它下任何架构决定。

---

## 5. 🔄 回滚与失败围堵

- **开关即回滚**：`FAIO_SEED_SELECT=off|merge|greedy|random`，默认 `merge`。任何臂出问题，一个环境变量回到今日行为，无需 revert 代码。
- **不动 `accepted.json` 形状**（`gate.rs:213` 是 `ArtifactKey` 输入）。选择结果只写 `seed_profile/` 与 `sel_*.json`；`accepted.json` 仍是"本轮实际物化的 name 列表"的投影。
- **`seed_profile/` 可整体删除**：纯派生状态，重建成本 = 一次测量。
- **物化前冒烟**（S5）是唯一的破坏性动作的护栏；冒烟失败 → 保留压缩前的 corpus 原样（与 `compact_corpus` 现有语义一致：失败不破坏）。
- **R5 修复前不要用 `greedy` 臂做 A/B**：共享池被截断会让臂间基线漂移，测出来的差不是算法的差。

---

## 6. 对你五个问题的直接回答

### Q1：切在哪？`-merge_control_file` 矩阵，还是逐输入 procraw/llvm-cov？

**都不是原样。切在"merge 降价之后、物化之前"，用逐输入 profraw 拿源码站点。**

三条依据，前两条是实测：

1. **控制文件做不了矩阵**（前提①被推翻）：`FT i` 是增量，A 单独 113 → 同批 41。而且 `FT` id 最大 12,509 而 PC 只有 1,564 → 它连 PC 索引都不是，无法映射源码（前提②更强）。`COV` 是 PC 索引（0..1563）但同样增量、同样按二进制。
   → 控制文件的正当用途只剩两个：**审计 merge 的选择**（哪些输入贡献为 0）与**崩溃定位**。**不用它建矩阵。**
2. **逐输入 profraw 是唯一能同时给出"绝对集合"和"真实单条代价"的路**，而这两样正是目标函数需要的。代价是每输入一个进程，所以必须**先用 merge 把池降到 ~1k 再测**（免费降价 + 崩溃过滤）。
3. **源码站点相对二进制局部 id 的边际成本是 0**（`parse_export` 已在 `profile.rs:430`，已能解析 `(file,line,col)`），但它买到的是**跨轮/跨族可比**——正对你长期目标。既然已经按输入付了进程钱，没理由退回到局部 id。

**最小数据布局**：见 §3.2（`seed_profile/<bin_sha256>/{sets.jsonl, cap.json, sel_*.json}`）。

### Q2：挑选算法选什么？

**加权贪心集合覆盖为主臂 + 随机子集为对照臂；两者并存，但随机臂是"证伪工具"而不是候选方案。**

- 只上贪心：你永远无法区分"选得好"与"选得少"。
- 只上随机：放弃唯一有理论保证的东西。
- **随机臂是不可省的**：若 `greedy ≈ random(same N)`，则"选择质量"整个前提为假，应只保留 `cap`。

```
select_sites(sets: [(sha1, sites, bytes, run_ms)], cap_units) -> Selection
  U   = ∪ sites                         # 全集
  cov = ∅ ; chosen = []
  cost(i) = max(run_ms(i), floor_ms)    # floor_ms 防 0 除；默认 1.0
  while cov ≠ U and |chosen| < cap_units:
      i* = argmax_i  |sites_i \ cov| / cost(i)
      tie-break: (|sites_i \ cov| desc, cost asc, sha1 asc)     # 确定性
      if |sites_i* \ cov| == 0: break                            # 无增益，停
      chosen += i* ; cov ∪= sites_i*
  return {units: chosen, covered: |cov|, uncovered_left: |U \ cov|}
```

参数（默认值 + 依据）：

| 参数 | 默认 | 依据 |
|---|---|---|
| `cost(i)` | **实测 `run_ms`**（不是体积） | 逐输入测量顺带得到，比 bytes 更真；zune 上两者差异可达 10× |
| `cap_units` | `floor(init_frac_max × slice_s / u)`，`init_frac_max=0.20`，钳位 `[128, 8192]` | 由实测 `u` 推导；**必须按二进制存**，不能全局常数 |
| `floor_ms` | 1.0 | 防 `run_ms=0` |
| 稀有度权重 | **关** | 开了就与 merge 不可比，A/B 失去对照 |
| stepping-stone 配额 | **0** | 未验证的启发式，会把 A/B 搅浑 |
| 随机臂 | `random_subset(|greedy| 的大小)` | 证伪用 |

**先跑 `-set_cover_merge=1`（官方标准贪心，一个 flag）**，greedy 必须打赢它，否则按 F2 收摊。

### Q3：先改哪几个文件、什么顺序、每步断言

见 §3.4 + §3.5 的表格（7 个文件，S1→S6）。要点：

- **S1 之前先做 Tier 0**：零产品代码，把 §0.2 的曲线在慢目标上复现一次。**Tier 0 失败（F0）就没有 S1。**
- 顺序：`sites.rs`（测量）→ `select_sites`（纯函数 + 测试）→ 两处调用点（默认 `merge`，回归等式）→ init/fuzz 拆分（仪表盘）→ 冒烟 → A/B。
- 每步都有"可执行断言"，其中 S3 的**回归等式**（`merge` 臂逐文件名一致）是最重要的一条：它保证新层对今日行为零影响。

### Q4：A/B 指标与证伪

见 §4。核心三句：

- **主指标必须是 `fuzz_units = execs − init_units` 与最终 `ft`**，不是 `execs`（含 init，会把"init 变快"误读成"变异变快"）。
- **快目标只配"不退化"的期望**：60 s 上上限 1.6%，任何正效应都在噪声内。
- **推翻条件 F0–F7**，其中 **F7 优先**：你原始的 18.8% 在受控交错设计下只复现出 11 s 的 +9.5~12.3%（约 9 个百分点是 init）。60 s 外推 ~2%。**在解释这个差之前，不要基于 18.8% 做架构决定。**

### Q5：这一刀不该做什么

1. **不解析 `-merge_control_file` 建矩阵**（增量 + 非 PC 索引，两条都致命）——只用于审计与崩溃定位。
2. **不替换 `-merge=1`**。它是免费的降价器 + 崩溃过滤器，留着。
3. **不建 `seed_pool/` CAS / `index.jsonl` / 淘汰台账 / `policy.json`**。那是"成熟策略层"，本里程碑只出 `cap.json` + `sel.json`。
4. **不做跨二进制/跨解码族复用**。只测 1–3 路；跨族复用是 Phase 2 的验证项，现在承诺它 = 画饼。
5. **不改 `accepted.json` 形状**（`gate.rs:213` 的 `ArtifactKey` 会全体漂移）。
6. **不改 `faio-cov/src/profile.rs`**（直接复用 `parse_export`）；本里程碑一个新依赖都不要。
7. **不在 httparse 上追指标**。60 s 上限 1.6%，再压 0.13%——追它等于追噪声。
8. **不设全局 `cap=2000`**（文档 §2 已证方向相反地错）。
9. **不做 stepping-stone 配额、稀有度加权、ILP/最大覆盖变体**——都需要独立 A/B，本里程碑一律关掉。
10. **不做"并发验收"**。文档 §6.3 已算过只值 1–2%，是甜点不是主菜。
11. **不为本目标写专用代码**：`sites.rs` 只认"二进制 + 输入清单 → 站点集合"，不认识 httparse/zune/任何 crate 名。

---

## 7. 一句话收口

**你现在的语料压缩已经把这台机器的 init 税基本收干了：12,588 → 837，init 从 1.07 s 降到 0.07 s，而覆盖完全一致（`cov:543 ft:2245` 两侧相同）。剩下的 0.07 s 在 60 s 切片里是 0.1%——那里没有第二个项目可做。**

**里程碑 1 的正确形态不是"更好的挑选算法"，而是"一个诚实的仪表盘 + 一个由实测代价推导的 cap"**：前者解释 18.8% 到底从哪来（我复现不出），后者把慢目标从"零 fuzz"救回来。做完这两件，你会拿到两个数：`init_share`（决定还要不要继续）和 `len(greedy) vs len(merge)`（决定要不要自研求解器）。**这两个数任意一个不利，就该停手，而不是加复杂度。**
