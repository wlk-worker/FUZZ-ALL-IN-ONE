# 评审：跨轮种子池 + 共享 corpus 的增长治理

- 日期：2026-11-12
- 状态：Review（只分析，未改代码）
- 评审对象：`<base>/seed_pool/` 单一内容寻址池 + `-merge=1` 新 feature 判定 + 淘汰（上限 2000、每轮 ≤100）+ 验收并发化
- 代码基线：`d3f8fa5` + 未提交 6 文件（`seed.rs` / `orchestrator.rs` / `campaign_cmd.rs` / `prompt.rs` / `evolve.rs` / `tool_rust.rs`）
- 证据来源：本机 `~/runs/{httparse-1,zune-jpeg-1}` 真实产物 + 对快照二进制做的只读实验（未跑 fuzz、未改仓库代码）

---

## 0. 结论摘要

| # | 问题 | 结论 |
|---|---|---|
| 1 | 容量与淘汰 | **不能用一个全局常数（2000）。** 容量必须由「每路 init 预算 ÷ 实测单输入代价」推导，且分两层：`cap_selection`（每路实际物化的 corpus）与 `cap_pool`（每轮重算 selection 的扫描集）。淘汰的判据不是启发式打分，而是 **merge 的 set-cover 选择结果**；打分只用于同分裁决。见 §3。 |
| 2 | 新 feature 判定放哪 | **放在物化（materialization/compaction）环节，每二进制一批，绝不逐候选。** 判定必须用 `dst = 该路即将运行的 corpus`；`dst` 为空时判定恒真（实测 1 个文件报 128 个新 feature），"只对精英二进制算"则重犯 `is_canonical_body` 的错（feature id 是**按二进制**的）。见 §4。 |
| 3 | 与共享 corpus 合并/分层 | **合并成一个 CAS + 派生 selection，不要两个池。** 在 libFuzzer 眼里 seed 与 corpus 没有区别（都是 init 时逐个执行的样本文件），现状已经把 seed 拷进 corpus；两个池只会得到两条增长路径。分层是 `objects / index / selection` 三层，不是两个目录。见 §5。 |
| 4 | 最小改造面 | 3 个阶段共 **1 个新函数族（~150 行）+ 5 处调用点**，`accepted.json` 的形状不能动（它是 `ArtifactKey` 输入，`gate.rs:213,231`）。见 §6。 |

**最重要的一条（方案没覆盖）**：现在的瓶颈不是"种子准入"，而是**每轮物化进每路 corpus 的语料量**。种子只有 45 个（占 zune 槽内 8,364 个文件的 0.5%）。方案里的"池 ≤2000"若**叠加**在现有共享 corpus 上，init 代价反而上升；若不叠加，它也只治理了那 0.5%。真正起作用的是 §4 的压缩（实测同一份 12,588 文件的覆盖，libFuzzer 自己只用 1,005 个文件就能复现：`cov: 549 ft: 2569`）。

---

## 1. 证据台账

### 1.1 已验证（本文档亲自测/读产物）

| 事实 | 数字 | 取证方式 |
|---|---|---|
| httparse-1 共享 corpus | 12,588 文件 / 51 MB | `ls ~/runs/httparse-1/corpus_shared` |
| httparse-1 r1 每路 corpus | 858–1,438（均值 1,059） | 逐槽 `ls .../corpus` |
| 共享池相对单槽冗余 | 12,588 / 1,059 ≈ **11.9×** | 同上 |
| 共享 corpus 对单槽的真实增益 | **+10 文件 / +33 feature / +21 edge** | `harness_0002 -merge=1 dst(r1 corpus 1,179) src(corpus_shared)` → `MERGE-OUTER: 10 new files with 33 new features`，6.6 s，处理 13,767 单元 |
| libFuzzer 自己的压缩比 | 12,588 → **1,005** 单元（覆盖不变） | `harness -runs=0` → `#12589 INITED cov: 549 ft: 2569 corp: 1005/38Kb`，1.1–1.5 s |
| zune r3 单槽 init | **8,362 文件 → 149 s，0 次 fuzz** | `r3/fuzzers/fuzzer_0001/logs/slice_0.stderr.log`：`#8363 INITED exec/s: 56` → `Done 8363 runs in 149 second(s)`，`new_units_added: 0` |
| zune r3 失败形态 | 6 路 TimedOut，死在 init 中途（5,655/6,801/6,878/7,077/7,765/7,765 单元） | `r3/attribution.md` |
| zune r3 "成功"的 5 路 | `execs` = 8,363 / 8,364 / 8,364 / 8,364 / 8,364 —— **恰好等于语料文件数**，即纯 init、零 fuzz | `r3/attribution.md` |
| zune r3 每槽只有 1 片 | 每槽 `logs/` 只有 `slice_0.*`；而 plateau 判据要求连续 2 片无增长（`campaign_set.rs:380`）→ **该配置下 plateau 结构性不可达**，12 行全报"未收敛" | `r3/fuzzers/*/logs`、`r3/attribution.md` |
| zune r4 "成功"的 7 路 | 5 路 `execs` ≈ 8,3xx（纯 init），仅 0003/0006/0009/0011/0012 真跑了（63.5万 / 4.98万 / 2.58万 / 1.93万 / 4.05万） | `r4/attribution.md` |
| 全局层（`-fork=8`，本应做主力 fuzz）随语料膨胀而死亡 | execs：24,030,263（401 文件）→ 98,522（7,565）→ 5,309（8,504）→ **79**（8,364），每轮 `secs=156` | `r{1..4}/global_layer.json` |
| `-max_total_time` 不覆盖 init | 149 s 的 init 仍正常 exit 0 并打印统计 | 同上日志 |
| merge 的固定开销与边际开销 | 启动 266 ms；`merge=1 空dst +1文件` 564 ms；`+200 单元` 626 ms；`+2,000 单元` 898 ms → 边际 ≈ **0.17 ms/单元** | 对 `harness_0001` 快照二进制计时 |
| **空 dst 的判定恒真** | `merge=1 空dst +1文件` → `1 new files with 128 new features` | 同上 |
| merge 控制文件含**逐文件** feature/edge 列表 | `STARTED i <size>` / `FT i <ids...>` / `COV i <ids...>`；13,767 条 FT，单条 22–67 个 id | `-merge_control_file=/tmp/...` 后读文件 |
| feature id 是**按二进制**的 | 同一数值在 0001 与 0012 的 FT 列表里含义不同（PC-table 索引） | 0002 与 0001 的 FT 列表不可交叉套用 |
| merge 会同时充当崩溃过滤器 | 输入 panic → 进程 abort → 整批中止，控制文件停在 `STARTED i` 可定位 | `-help=1`（`merge_control_file ... suitable for resuming`）；崩溃后 resume 未实测（见 §8） |
| 池是严格只增的 | `seed.rs` / `orchestrator.rs` / `campaign_cmd.rs` / `campaign_set.rs` 里**没有任何** `remove_file`/`remove_dir_all` 作用于 seeds/corpus | `grep -rn 'remove_'` |
| `merge_corpus` 按文件名去重，不是内容 | `seed_ops_empty` 与 `llm_00` 字节相同（都是空文件），在 corpus 里是两份 | 逐文件 sha256 比对 |
| 种子对 corpus 的增量很小 | zune r3：45 个种子中 **31 个的内容**已在槽内 corpus 里 | 同上 |
| 归因表把 corpus 总量当"新增语料" | `campaign.rs:209-211` 求和的是 `corpus_files`，不是 `new_units`；r3 报 `新增语料=41820 = 5×8364` | 读代码 |

### 1.2 推断（由已验证事实外推，未见直接证据）

- httparse 的 `seed × harness` 验收代价 ≈ 28 种子 × 12 路 × 266 ms 启动 ≈ **90 s/轮**（种子数与路数见产物；启动时间实测，单次调用未计时）。
- zune 的 init 速率（56 单元/s）与 merge 速率同量级（同一个 `ExecuteCallback` 循环），因此 zune 上做一次"对全池 merge"≈ 8,364 × 17.8 ms ≈ **149 s/路**。
- merge 选择对**处理顺序**敏感（贪心 set cover 先到先占）；本次两组实验都保留了双方，未构造出顺序相关的对照组。
- `-set_cover_merge=1` 能给出更小的选择集，但代价更高（`-help` 里只说"贪心近似"，未计时）。
- 控制文件在**崩溃后**的 resume 语义（是否跳过已处理单元、能否追加新文件）未实测。

### 1.3 未验证 / 需要实验（§8 有清单）

- zune 当前语料量下的 merge 全池扫描真实耗时。
- `-set_cover_merge=1` 相对 `-merge=1` 的体积/耗时曲线。
- 把 selection 压到 200–400 后，zune 的 `execs/轮` 是否能回到 1e7 量级。
- 状态型 harness（跨单元保留全局状态）下，逐文件 FT 的可加性。

---

## 2. 代价模型（把"多少"变成"多少秒"）

一个槽一次切片的时间构成：

```
T_slice = T_startup + N_materialized × unit_cost + T_fuzz
```

- `T_startup` ≈ 0.27 s（httparse 快照二进制实测；30 MB 的 zune 更高）。
- `unit_cost` = 该二进制的单输入执行代价。**免费可测**：日志里的 `#N INITED ... exec/s: X` 就是 init 吞吐，`unit_cost = 1/X`。zune X=56 → 17.8 ms；httparse X≈9,000 → 0.11 ms。
- `T_fuzz` = `-max_total_time` 真正给 fuzz 的部分。**init 不在此预算内**（已验证：149 s 的 init 照样 exit 0）。
- 切片硬超时是 `duration + 120 s`（`faio-exec/src/campaign_set.rs:318`），所以 init 超过 `duration+120` 的槽被记 `TimedOut`，**没超的槽被记 `Measured`**——即使它一次 fuzz 都没做（r3 的 5 路）。

代入实测：

| 目标 | N（槽内） | unit_cost | T_init | 结果 |
|---|---|---|---|---|
| httparse | 12,588 | 0.11 ms | 1.4 s | 尚可（吃掉 20–30 s 切片的 5–7%） |
| zune | 8,364 | 17.8 ms | **149 s** | 该轮每槽只跑 1 片；149 s 恰在 `duration+120` 硬超时内正常退出 ⇒ `duration ≥ 30`。**init 至少是切片预算的 5 倍** |

结论：**同一份策略在两类目标上一个无害、一个致命**。所以任何全局常数（2000）都必然是错的。

---

## 3. Q1：容量与淘汰（可机读规则）

### 3.1 原则

1. **上限推导，不拍脑袋。** 用 `unit_cost` 反解容量，两个预算两把尺：
   - `cap_selection(bin)`：物化进该路 corpus 的单元数上限，预算来自**切片**（init 不许超过切片的 `init_frac`）。
   - `cap_pool`：每轮重算 selection 时要扫描的候选池上限，预算来自**本轮允许花在 compaction 上的墙钟时间**。
2. **淘汰判据用 merge 的选择结果，不用启发式分数。** set cover 的补集恰好就是"给定其余语料时冗余"的定义，这是唯一不假阳的"无用"判据。分数只在**同分**和**预算裁剪**时使用。
3. **容量对 selection 生效，不对磁盘生效。** CAS 里留多少对象不是问题；问题永远是"每路 init 要执行多少"。对象可以留（便宜），selection 必须裁（贵）。
4. **必须防抖。** 被淘汰的单元下一轮可能被 libFuzzer 以同字节重新产出，反复进出会每轮多付一次 merge 执行。

### 3.2 机读策略（建议落 `<base>/seed_pool/policy.json`）

```json
{
  "policy": "ff-seed-pool/v1",
  "cost_model": {
    "unit_rate_source": "log:#<n> INITED ... exec/s",
    "unit_rate_fallback": "merge_elapsed_ms / units_processed",
    "startup_secs": 0.27,
    "slice_secs": "cfg.campaign_budget_s",
    "init_frac_max": 0.20,
    "compact_budget_secs": 60
  },
  "caps": {
    "selection_units": {
      "formula": "floor(init_frac_max * slice_secs * unit_rate)",
      "clamp": [128, 8192],
      "enforce": "per_binary"
    },
    "selection_bytes": { "formula": "min(cap_units * max_len, 64 << 20)" },
    "pool_units": {
      "formula": "floor(compact_budget_secs * unit_rate) - selection_units",
      "clamp": [256, 20000]
    },
    "admit_per_round": 100
  },
  "admission": {
    "verdict": "selected_by_set_cover",
    "reference_dst": "current_selection(bin)",
    "granularity": "one_merge_per_binary_per_batch",
    "must_not_be": ["empty_dst", "other_binary_dst", "elite_only"],
    "reject_if": ["verdict.crash_at == candidate", "candidate.size > max_len"]
  },
  "eviction": {
    "order": [
      "1. unselected_by_all_bins AND age_rounds >= 1",
      "2. unselected_by_bin AND last_selected_round <= round - 2",
      "3. pinned == false AND bytes_over_cap",
      "4. units_over_cap"
    ],
    "tie_break": ["score desc", "first_seen_round desc", "sha256 asc"],
    "cooldown_rounds": 2,
    "pinned": ["crash_artifact", "only_source_of_feature(bin)"]
  },
  "score": {
    "formula": "0.5*norm(added_features) + 0.3*norm(feature_rarity) + 0.2*norm(1/size)",
    "inputs": ["merge_control_file:FT", "merge_control_file:COV", "stat:size"],
    "recompute": "on_ingest_only"
  }
}
```

**淘汰算法（确定性，可重放）**

```
inputs: pool(P), per-bin vectors V, caps, round r
for each bin b in admitted_bins:
    dst  = selection[b]                       # 非空；上一轮的选择
    src  = P \ selection[b]                   # 候选（含本轮新入池）
    res  = merge(dst, src)                    # 一次进程；控制文件给出逐文件 FT/COV
    keep[b] = dst ∪ res.kept
    sel[b]  = set_cover(keep[b], cap=cap_selection[b], order=score_desc)
    for u in keep[b] \ sel[b]: u.unselected_by_b += 1 ; u.last_selected_round = r
evict(P):
    1) 先按 order[1..2] 丢（这些对象已无任何 route 需要，且冷却期已过）
    2) 若 bytes/units 仍超 cap_pool：按 (score asc, size desc) 丢
    3) 打 pinned 的永不被 1)/2) 丢，只能被"新二进制/新协议分区"整体废弃
    evict 记录 <base>/seed_pool/ledger.jsonl（每行 {sha, round, reason, routed_bins, score}）
```

### 3.3 对原案的直接修正

| 原案 | 修正 | 依据 |
|---|---|---|
| 上限 2000 | 换成 `cap_selection` + `cap_pool` 两条推导式 | 按实测 `unit_rate`：zune 20% 的 30 s 切片预算只允许 **336** 单元（2,000 超 6×）；httparse 可容到钳位 **8,192**（2,000 至少小 4×）。同一常数在两端都错，且方向相反 |
| 每轮新增 ≤100 | 保留，但语义改为"每轮最多 100 个**候选**进池"，其去留由 merge 决定；同时**selection 满额时一次入池必须换掉一个**（否则 100/轮 只是把池撑到爆） | 100/轮 × 20 轮 = 2,000，正好把上限吃掉；growth 是线性无界的 |
| 淘汰（未定义） | 用 §3.2 的 order + cooldown + pinned | 防抖、防误杀 crash artifact、防把唯一 feature 来源淘汰 |
| 验收改并发 | 保留但降级为 M1 里的顺手收益（约占一轮总成本的 1–2%） | 见 §6 成本对比：zune 一轮 init 是 ~90 分钟的 CPU，验收是 45 次启动 |

---

## 4. Q2：新 feature 判定放哪最便宜且不假阳

### 4.1 三个候选位置的实测成本（httparse 快照二进制）

| 位置 | 调用次数 | 单次成本 | 一轮总代价 | 假阳风险 |
|---|---|---|---|---|
| 入池时逐候选 `merge(空dst, 候选)` | 24 机械+24 LLM ≈ 48 | 0.56 s | ~27 s | **必然假阳**：空 dst 下 1 个文件报 128 个"新 feature"，等于全放行 |
| 入池时逐候选 `merge(全池dst, 候选)` | 48 | 启动 + \|池\|×unit_cost（httparse 13.8k 单元 → 6.6 s；zune → 149 s） | 5 min（httparse）/ 2 h（zune） | 低，但代价 = 候选数 × 一次全量 init |
| **开跑前逐 harness 批量** `merge(本轮dst, 全部候选)` | **每二进制 1 次** = 12 | 启动 + (\|dst\|+\|src\|)×unit_cost | 6.6 s（httparse）/ 149 s（zune），**且这笔钱本来就要花**（不 merge 也得 init） | 低；判定语义 = "加进这路 corpus 是否真的提高覆盖" |
| 只对精英二进制算 | 1 | 同上 /12 | 最便宜 | **结构性假阳/假阴**：feature id 按二进制；精英上新 feature ≠ 该路新 feature |

### 4.2 结论

**判定点 = 物化环节（每轮开跑前、每二进制一次批量 merge），而不是入池环节。**

三条理由，逐条对应原案的一个错误选项：

1. **便宜**：这笔 `dst + src` 的逐单元执行**是 init 无论如何都要付的**。把它提前成 merge，等于"用 init 的钱买判定"，边际成本只多一个控制文件的写入（13,767 单元 → 1.5 MB）。
2. **不假阳**：`dst` 必须是"该路本轮真正要跑的那份 corpus"。空 dst 恒真（实测）；`dst = 全池` 回答的是另一个问题（"相对整个池是否冗余"），会让池内互相冗余的单元全部被判新——而真正要紧的是"加进这路以后有没有用"。
3. **不假阴（关键）**：跨 harness 复用一个 verdict 是 `is_canonical_body` 的同一个错误。已验证：zune 12 路全部被判 canonical（都含 `next_op`），于是**只用一个二进制验收、把 43 个种子复制给 12 路**；httparse 12 路全部非 canonical。feature id 是 PC-table 索引，天然按二进制。所以"只对精英算"必须排除。

### 4.3 顺带解决的问题（不额外花钱）

- **崩溃过滤**：命中 panic 的候选会在 merge 里 abort。控制文件停在哪个 `STARTED i` 就定位哪个候选 → 隔离 → 复用控制文件 resume。**注意**：这同时意味着"崩在 crate 里的输入"会被永久踢出池，而它其实是 finding 证据 → 应记 `crash_artifact` 并 pin 到 finding 通道（`crash_reports/`），不要进 corpus（否则下一轮直接打死槽位）。
- **协议混池**：不再需要 `canonical` 布尔闸（正是未提交 diff 删掉的东西）。跨协议污染的危害是"该路的 init 被无信息字节占满 + 可能触发 harness panic"，而这两件事 merge 都直接测得到。**这是本次评审对 diff 的裁决依据**：删 gate 可以，但必须同时上 merge 判定，否则就是从 `docs/p0a-input-protocol-decision.md` 的 D3/D4/R4 直接倒退。
- **`exit==0` 验收退役**：它同时是"太贵"（每种子每路一次进程：httparse 28×12=336 次 ≈ 90 s）和"太松"（diff 已经实测"解析器全过、零信息"，才加了 `is_op_seed` 过滤）。

### 4.4 要写进文档的取舍（不是纯收益）

- 这是**覆盖率单一价值观**：只保留"能加覆盖"的输入，会丢掉 **stepping stones**（本身不加覆盖、但离深层状态更近的输入）。缓解：保留一个小的"结构新颖"配额（按长度/字母表/与既有单元的编辑距离取 top-k，k ≤ `cap_selection` 的 5%），并明确它是**经验配额，不是判据**。
- merge 的选择对顺序敏感（贪心）。必须固定顺序（`score desc, sha256 asc`）并记进 ledger，否则同一池两次 merge 得到的 selection 不同 → `ArtifactKey` 漂移。

---

## 5. Q3：种子池与共享 corpus 该不该合并

**该合并。它们不是两种东西，只是同一条流水线的两个命名。**

理由（都可验证）：

1. libFuzzer 眼里没有"seed vs corpus"：init 是把目录里每个文件都执行一遍。现状也已经把种子 `copy` 进 corpus（`orchestrator.rs:3199-3204`、`campaign_cmd.rs:156-165`），zune r3 的 45 个种子里 31 个的内容已在 corpus 中。
2. 两个池 = 两条增长路径 = **两份额外的 init 税**。方案若"池 2,000 + 共享 corpus 12,588"并存，单路 init 直接 +16%。
3. 唯一真实的区别是**元数据**：来源（op/crate/llm/fuzz）、验证状态（未验证候选 / 已验证入选 / 曾被淘汰）、按二进制的 feature 向量。这些放 `index`，不需要放目录。

建议布局（替换 `seeds/` + `corpus_shared/` 两个目录）：

```
<base>/seed_pool/
  policy.json                      # §3.2
  objects/<sha1>                   # 内容寻址；用 sha1 命名可直接与 libFuzzer 产出的文件名对齐
  index.jsonl                      # 每行：{sha1,sha256,size,first_seen_round,src:[...],bins:{bin_sha:{ft_offsets,cov_offsets}}}
  features/<bin_sha>/<sha1>.ft     # 稀疏 u32 列表（实测 22–67 个 id → 88–268 B/单元）
  selection/<bin_sha>.json         # 派生：{units:[sha1...], caps:{...}, round, ledger_ref}
  ledger.jsonl                     # 入池/淘汰/裁决，逐行可审计
  quarantine.jsonl                 # merge 里 abort 的候选 + 定位到的 panic 栈
<base>/rN/seeds/accepted.json      # 保留：形状不变（gate.rs:213 读它算 ArtifactKey），内容改为 selection 的投影
```

- `selection/<bin_sha>.json` 是**派生状态**，可随时全量重建（重建成本 = 一次 merge）。这保证"改判据不会把历史语料作废"——`docs/p0a-input-protocol-decision.md` 的 D1 担心的正是这个可逆性。
- 分区键建议保留 `protocol_id`（同文档 D4），把 `objects/` 与 `selection/` 按 `protocol_id` 再分一层，而不是把 gate 删干净。删 gate 的正确形式是"读时不设闸、写时按 protocol_id 分区"，这样跨协议分享变成**可测可关**的实验，而不是默认行为。
- 迁移：首轮 copy-on-read（旧 `corpus_shared/` 只读并入 CAS），不删旧目录；回退 = 删新目录 + 读旧目录。
- 注意 `max_len` 与 `-max_len` 未设置（日志：`-max_len is not provided ... not generate inputs larger than 793052 bytes`）→ 巨型输入（793 KB）会直接放大 `selection_bytes` 与 unit_cost。建议同时设 `-max_len`（如 8–64 KB）并在入池时按它裁；这是**比淘汰更便宜**的第一道闸。

---

## 6. Q4：最小改造面

### 6.1 分期（每期可独立合入、独立回退）

**M1｜把已有代价换成判定信息（行为近似不变，先把测量做出来）**

| 文件:行 | 现状 | 改法 |
|---|---|---|
| `crates/faio-agents/src/seed.rs:466-507` | `accept_seeds`：每 (seed,bin) 一次进程、`exit==0`、10 s 超时、串行 | 新增 `pub async fn merge_select(runner, bin, dst, src) -> MergeReport`；解析 `MERGE-OUTER` 与控制文件 `FT/COV` 行。保留 `accept_seeds` 作为 fallback（`FAIO_SEED_VERDICT=exit0`） |
| `crates/faio-agents/src/seed.rs:510-520` | `write_accepted` 写 `BTreeMap<id,Vec<name>>` | 不改形状；新增 `write_selection` 写 `selection/<bin_sha>.json` + `index.jsonl`，`accepted.json` 由 selection 投影生成 |
| `orchestrator.rs:4597` | `seed_names(&seeds)` 全量 | 改为 `pool::candidates(round)` |
| `orchestrator.rs:4603-4624` | canonical / legacy 二分 | 保留分层（canonical 只差"共享一个 dst"），但判定统一走 `merge_select` |
| `orchestrator.rs:4629-4644` | `accept_seeds(legacy_bins)`：336 次进程 | 换成每 bin 一次 `merge_select` → 12 次 |
| `orchestrator.rs:4648-4678` | canonical 只用 1 个二进制验收，再全量复制 | 改为每 bin 各判一次（24 次启动，仍远小于 149 s 的 init） |
| `campaign_cmd.rs:96-118` | 同上的副本实现 | 同 M1，**与 agent-round 共用同一个函数**（避免第二套口径） |
| `crates/faio-agents/src/campaign.rs:209-211` | "新增语料" 实际是 `corpus_files` 求和 | 顺带修：单独带出 `new_units`（`campaign_set.rs:399` 已算好，只是没往上带） |

**M2｜切断 init 税（这是真正止血的一期）**

| 文件:行 | 现状 | 改法 |
|---|---|---|
| `orchestrator.rs:3212-3226` | 每轮把**全部**共享 corpus `merge_corpus` 进槽 | 改为只物化 `selection/<bin_sha>.json` |
| `campaign_cmd.rs:166-174` | 同上（副本） | 同上 |
| `campaign_cmd.rs:283-296` | 轮末把每路 corpus **全量**并入共享池 | 改为 ingest：逐文件 sha 化 → CAS → 更新 index，**不直接进 selection** |
| `orchestrator.rs:4999-5013` | 同上 | 同上 |
| `orchestrator.rs:4772` | 全局层也用整份共享 corpus | 用该路的 selection（全局层只跑 `base.id` 一路，所以就是它的 selection） |
| `seed.rs:329-350` | `merge_corpus` 按文件名去重 | 新增 `copy_selected(objects, names, dst)`；`merge_corpus` 保留给回退路径 |
| `faio-exec/src/campaign_set.rs:311,318,370-383` | `prev_files`/plateau 用文件数；超时 `duration+120`；`slices=1` 时 plateau 恒不可达 | 增加 `init_units` 与 `fuzz_units`（从 `INITED` 行切分）；新增 `CampaignStatus::InitStarved`（`INITED_units >= corpus_files` 且 `T_fuzz < 0.2*duration`）；`slices<2` 时不要报"未收敛"，报 `plateau_undefined`——**否则下一轮仍会把"init 吃光预算"读成 `plateau/zero_guidance_gain`** |

**M3｜容量与淘汰（策略层）**

| 文件:行 | 改法 |
|---|---|
| `seed.rs` 新模块 `pool`（或 `crates/faio-agents/src/seed/pool.rs`） | `policy.json` 读取 + `cap_selection`/`cap_pool` 推导 + `evict()` + `ledger.jsonl` |
| 轮末（`orchestrator.rs:4999` 之后 / `campaign_cmd.rs:283` 之后） | 调 `pool::ingest` → `pool::reselection` → `pool::evict` |
| `gate.rs:213` | **不动**。`seeds_sha()` 继续读 `seeds/accepted.json`；只要 accepted.json 仍是"本轮实际物化的 name 列表"，语义不变 |

### 6.2 明确不要动的

- `accepted.json` 的**文件形状**（`gate.rs:213,231` 是 `ArtifactKey` 输入；改形状 = 所有 gate 缓存键漂移）。
- `build_plans` 的准入语义（`admitted` 只来自 `Gate::admit_all`，`orchestrator.rs:3075-3087`）——评审不碰。
- `harvest_crate_assets`（`seed.rs:99-149`）——它是**与 crate 无关的机械收集，性价比最高的一环**，且实测产出了 14 个真实 JPEG（`2029.jpg`…）。它该扩，不该改。
- 26/27 个 3 字节 op 种子：对非 canonical 路已由 `is_op_seed` 过滤（diff 已修），无需再动。

### 6.3 "并发验收"这项的定位

- 现状串行代价：httparse 28 种子 × 12 路 × ~0.27 s ≈ **90 s/轮**；zune 走 canonical 路径只有 45 次启动 ≈ **13 s/轮**。
- 同期 init 代价：zune r3 = 11 路 × **1 片** × 149 s ≈ **27 min（CPU）**，产出 0 次 fuzz。
- 所以并发化验收只值 1–2%。**做可以（M1 顺手），但不能作为本方案的主菜**。若把"每候选 × 每路"的 merge 判定写成并发，反而会把成本从 90 s 抬到 10 min 级。

---

## 7. 与现有决策文档的冲突（必须裁决）

| 冲突点 | 文档 | 未提交 diff | 评审结论 |
|---|---|---|---|
| 跨协议共享 | `p0a-input-protocol-decision.md` D3（共享池是放大器，假 canonical 会污染所有 harness）、D4（共享单位改 `protocol_id` 目录）、风险 R4（"共享池 grow-only、无台账"） | `orchestrator.rs:3212-3214`、`campaign_cmd.rs:166` **删除 canonical 闸，改为全量共享**；`seed_pass` 的 canonical 验收仍在 | 方向可接受，但**顺序错了**：先上 merge 判定（可测的按二进制裁决），再放开共享。只删闸 = 把 R4 从"已登记风险"变成"现状" |
| 种子池的存在形式 | 同文档 P3（`corpus_shared/<protocol_id>/` + `index.json` + 台账） | 无 | 待定的 `seed_pool/` 应实现为 **P3 的超集**（CAS + selection + ledger），不要再开第三个目录 |
| 归因表口径 | `STATUS.md` 已修 guidance 前递与归因口径 | 无 | `campaign.rs:209-211` 的"新增语料"仍未修，而它恰好是评估本方案效果的仪表盘 |

---

## 8. 待实验清单（做完再定 cap 数字）

1. zune 当前语料（8,364）下 `-merge=1` 全池一趟的真实耗时（预期 ~150 s；测出来才能定 `compact_budget_secs`）。
2. `-merge=1` vs `-set_cover_merge=1` 在 8k 单元上的 selection 大小与耗时。
3. 把 zune 单路 selection 压到 200 / 400 / 800，各跑 3 片 20 s，看 `execs` 与 `cov/ft` —— 这是"cap 该多大"的唯一可信证据。
4. 崩溃后 `-merge_control_file` 的 resume 语义（是否能跳过已处理、能否追加新文件）。
5. 状态型 harness（跨单元保留全局状态）下逐文件 FT 的可加性：用两个 harness 各跑同一批输入，比对 selection。
6. `-max_len` 取值对 `unit_cost` 与 selection 体积的影响（当前无 `-max_len`，最大输入 793 KB）。

---

## 9. 一句话总结

**方案的判据（新 feature）是对的，位置（入池时）是错的，上限（2000）是没有依据的，而它想解决的问题（跨轮种子不继承）只占 zune 单路 init 的 0.5%。** 把判定搬到物化环节、把上限换成两条推导式、把两个目录合成一个 CAS + 派生 selection，就能同时拿到"新 feature 准入"和"init 税下降一个数量级"，而且每一步都可回退。
