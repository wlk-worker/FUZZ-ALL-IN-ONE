# 2026-11-13：把"时间硬编码"换成"有没有进展"，并第一次量出有效 fuzz 占比

> 起因：用户指出两件事——「程序的时间不能硬编码，要有一个检测系统」和
> 「harness 没 fuzz 到头、一堆硬编码」。查下去发现的情况比预想严重。

## 1. 先量出来：历史 run 里有多少槽位根本没在 fuzz

判据：`execs / corpus` 是变异放大倍数。libFuzzer 初始化阶段会把该路语料逐条执行一遍
（每条算一次 exec），所以放大倍数 ≈ 1.00 意味着整个 campaign 都在初始化、一次变异都没发生。

`scripts/init_share.py` 扫了 `~/runs` 下全部归因表：

```
合计：103 run / 114 轮 / 593 个 Measured 槽，其中 487 个真的在 fuzz（82.1%）
```

但按轮次看，恶化是结构性的：

| run | 轮 | 有效槽 | execs | corpus | 放大倍数 |
|---|---|---|---|---|---|
| pltx-1 | r1 | 12/12 | 2,234,219 | 10,419 | 214× |
| pltx-1 | r2 | 11/11 | 1,328,002 | 117,933 | 11× |
| pltx-1 | r3 | 8/11 | 543,609 | 204,201 | 2.7× |
| pltx-1 | r4 | **0/11** | 337,815 | 237,605 | 1.4× |
| pltx-1 | r6 | **0/11** | 259,661 | 250,395 | 1.04× |
| pltx-1 | r7 | **0/11** | 250,538 | 250,558 | **1.00×** |
| pltx-1 | r11 | **0/10** | 227,770 | 227,780 | **1.00×** |
| zune-jpeg-1 | r3 | **0/5** | 41,819 | 41,820 | **1.00×** |
| tiff-1 | r5 | **0/12** | 177,793 | 109,007 | 1.63× |

**pltx-1 那 11 轮 83% 的覆盖，r4 之后基本没有搜索。** 语料涨到 25 万条，
每条约 1.6ms，而 SP 层每路只分到 37s（600s / 12 路）——跑 2.2 万条就到点了。

这不是"进不去深路径"，是**根本没开始变异**。之前所有基于"覆盖涨了"的进化结论
（包括 pltx 11 轮 guidance 驱动、zune 4 轮的 276→512）都要按这个重新读。

## 2. 改了什么

### C1a 空转终止（不再靠壁钟）

`SessionConfig` 新增 `no_progress_epochs: Option<u32>`，与 `completion` 正交：
- `completion` 管"退出时要不要过门控"；
- 新字段管"模型空转时什么时候由系统叫停"。

Harness 配 6 个 epoch、Coverage 5、Seed 4（`FAIO_AGENT_NO_PROGRESS_EPOCHS` 可覆盖）。
"进展"= 产物目录变化 或 编译类工具成功。

### C1b 心跳从"无条件 ticker"改成"真实进展信号"

改之前：`run_agent` 每 30s 无条件写一次 `state="running"`，所以
`stale_running_session` 永远不触发，唯一能停的是 `stage_budget` 硬超时（Harness 900s）。
`handoff` 里记的 "pltx-1 r12 fanout 挂死拖到 90 分钟" 就是这套机制失灵的实证。

改之后：
- 心跳只在 `agent_progress.jsonl` mtime 变化时才刷新（= 上一个 epoch 的工具真的跑完了）；
- `stall_after_s` 按最后动作分级：`compile_and_check_harness` → 1200s、`run_fuzz_target` → 3900s、其它 600s；
- `stale_running_session` 读心跳里的 `stall_after_s`，不再用全局固定 120s；
- 会话硬超时改成绝对上限 4h（`FAIO_AGENT_ABS_CEIL_SECS`），只作最后防线。

### C2 SP 层预算不再被均分到"连 init 都跑不完"

`budget.rs` 新增 `SP_MIN_SECS = 60` 和 `affordable_sp_count()`：
分不到 60s 就**减少路数**，而不是把每路压成 37s。

`faio campaign --slices` 贯通到双层路径（此前 `run_double_layer` 两层都写死 `slices: 1`，
所以 `--slices` 在 `fuzz_secs >= 60` 时完全无效）。切片 = 把该层总秒数切开，不增加预算。

### C3 libFuzzer 参数补全

`fuzz_argv` 此前只有 `-max_total_time / -print_final_stats / -artifact_prefix`。现在补：

| 参数 | 默认 | 说明 |
|---|---|---|
| `-timeout` | 片长的一半，夹在 [30,1200] | 此前从未传过，默认 1200s > 片长，`timeout-*` artifact 一次都没产出 |
| `-max_len` | 不传（libFuzzer 默认 4096） | `FAIO_FUZZ_MAX_LEN` 可配 |
| `-rss_limit_mb` | 不传（默认 2048） | `FAIO_FUZZ_RSS_MB` 可配 |

### C5 崩溃种子通道

`accept_seeds` 此前只收 `exit == 0`，崩溃种子既不进矩阵也不落盘——而 seed prompt
明确承诺"崩掉的种子不要删"。现在崩溃种子拷进 `<round>/crash_reports/seed_<id>_<name>`，
并在 `SeedAcceptance.crashed` 记账。

诚实说明：`-merge=1` 会静默跳过崩溃输入且不报告跳过了哪些，所以**批量验收模式看不见**
崩溃种子；要拿到这个信号必须 `FAIO_SEED_ACCEPT=single`。

### C6 归因表新增"有效变异（Z1）"一节

每个 Measured 槽显示 `execs / corpus` 放大倍数与「零变异」判定；轮级汇总有效槽位数。
`campaign.rs::CampaignResult::amplification()` / `is_zero_mutation()`。

配套脚本 `scripts/init_share.py` 可直接扫历史 run 做对比。

### C7 4×3 脚本

`/home/wlk/run_4x3.sh`：4 个独立 campaign 各 3 路，各自选精英（multi-start）。
不改代码——每个 run 用不同 `--base`，工作副本 `<base>/src` 自动隔离。

## 3. 验证

### 3.1 单元测试

`cargo test --workspace` = **505 passed / 0 failed**（faio-agents 274、faio-cli 92、
faio-core 26、faio-cov 29、faio-exec 37、faio-llm 23、faio-store 16、faio-testkit 7、doc 1）。

### 3.2 smoke（arrayvec，k=4，fuzz 60s）

管线通，归因表出现 Z1 节；单槽 `execs=54,745,214 / corpus=139 = 393,850×`。
（历史 `smoke-arr2 r2` 是 `48,000 / 369 = 130×`，但它 2 槽并发，不完全可比。）

### 3.3 P0 语料治理：决定性验证

起点刻意选 pltx-1 的共享语料 **22,778 条**——正是它 r7 零变异时的规模。
新代码跑 4 轮（`~/runs/pltx-ver3`，k=12、fuzz-secs=600、slices=1）：

| 轮 | shared 轮首 | 成功槽 | 有效槽 | 放大倍数范围 |
|---|---|---|---|---|
| r1 | 22,778 → **1,249** | 2/2 | **2/2** | 28.27× / 9472× |
| r2 | 1,249 → ? | 11/12 | **11/11** | 11.87× – 575× |
| r3 | 13,943 → **3,585** | 9/9 | **9/9** | 11.55× – 59.10× |
| r4 | 14,780 → ? | 6/6 | **6/6** | 6.89× – 39.60× |

**对照**：pltx-1 的 r4–r12 全部 `execs ≈ corpus`（1.00–1.6×），有效槽 **0/11**。

副产品：r2 抓到新崩溃 `src/parser/lex.rs:428`（Candidate），是 pltx 的第 3 个候选点。

### 3.4 途中修掉的一个回归：NoProgress 误杀 harness

C1a 最初给 Harness 配了 `no_progress_epochs = 6`。r1 实测 **12 路 harness 只产出 2 路**，
10 路 transcript 的 `outcome` 都是「无进展终止（连续 6 个 epoch 没有新产物/验证变化）」
——它们在 `open`/`goto` 读源码，还没开始写就被判空转。

已改成 Harness **不配**该字段：退出门控 `ArtifactAndVerified` 已经保证"不编译成功不许 exit"，
卡死由心跳处理，上限由 `agent_epochs` 兜底。Coverage（5）/ Seed（4）保留该判据。

> 注意：上面 3.3 的 4 轮跑的是**修复前**的二进制，所以 r1 只有 2 个槽；
> r2–r4 的 12/9/6 是自然波动。修复后的 harness 产出率要下一次跑才知道。

## 4. 还没做

- **语料治理没有根治**：压缩默认是开的（`FAIO_CORPUS_COMPACT=0` 才关），但每轮
  `copy_corpus` 仍把上一轮全集回灌，压缩完下一轮又长回去。真正的解是"只在压缩后的
  集合上生长"，需要一个跨轮语料上限 + 继承裁剪，没做。
- `planned_rounds` 里的 `+240` 秒固定开销仍是硬编码（影响轮数估算，不影响实际跑多久）。
- 4×3 脚本没跑过真实目标（需要 4 份 base 和约 4 倍磁盘）。
- `-max_len` 只给了通道没有默认值——对长格式目标是否该给默认值，需要先量输入长度分布。

## 5. 一句话

这次改动的价值不在"跑得更快"，而在**让系统第一次能说出"这一轮到底有没有在 fuzz"**，
并且顺手掐掉了三个让它空转的硬编码：固定壁钟、固定 37s/路、恒真的心跳。
