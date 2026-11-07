# 反重复工作设计（单库多线程 FuzzAgent）

配套：`docs/rust-fuzzagent-spec.md`（复刻什么）、`docs/minimal-change-plan.md`（怎么最少改动）。

## 1. 重复分五层，解法不同

| 层 | 重复的形态 | 机制 |
|---|---|---|
| 输入 | 同一输入多次进 corpus | 内容哈希去重（libFuzzer 自带 sha1） |
| 覆盖值 | 不同输入覆盖同一批边，边际价值为零 | 定期覆盖率最小化 |
| **工作单元** | **N 个 worker 变异同一个种子** | 种子分片 / 租约队列 ← 主要浪费在这 |
| 目标 | 两个 harness 打同一段代码 | 覆盖率引导选 harness（gap 流程本来在做） |
| 时间 | worker 停滞仍占核 | 槽位按"最近 60s 是否有新覆盖"回收 |

## 2. libFuzzer 现成能力对照

| 能力 | 反重复效果 | 结论 |
|---|---|---|
| `-fork=N` | 父进程持语料队列，每个 unit 只发给一个 worker；父进程持续合并 | **天然工作分区** |
| `-jobs=N -workers=W` | N 个独立 job、W 并发，各自 corpus 副本，结束 `-merge=1` | 粗粒度分区 |
| `-seed=N` | 只防同一条变异序列 | 不防同一批种子被重复消费 |
| `-reload=1` | 共享新输入 | **恰恰加剧**工作重复：新种子所有人抢 |
| `-merge=1` | 按覆盖去重 | 只解决"覆盖值"层 |

## 3. 方案

R2 先做三层便宜的：

1. **种子分片**：种子的归属 = `hash(content) % K`；worker 只变异属于自己分片的种子，但仍读取全部语料用于覆盖判断。
2. **周期性最小化**：每轮结束按覆盖去重，corpus 保持小而正交。
3. **停滞回收**：slot 连续 60s 无新覆盖 → 让出给有进展的 harness。

若实测重复率仍高，再上 **租约队列**：中心语料 + `seed → (owner, lease_expire)` 注册表，同一时刻一个种子只有一个 worker 在变异。

## 4. 度量（不接受"我觉得"）

- `dup_input_ratio` = 已存在的新输入 / 总新输入
- `per_slot_novelty` = 每槽位单位时间新边数（长期为 0 = 纯重复）
- `corpus_overlap` = 两两 worker 实际变异种子集合的重叠系数

对照实验：同一 crate、K=8，A（无分片）vs B（分片+最小化）各 10 分钟，比 `unique_edges` 与 `per_slot_novelty`。

## 5. 已修正的立场

早前建议"JoinSet 优于 `-fork`"。**在反重复目标下该建议是错的**：工作分区是 `-fork` 内建的，JoinSet 需要自写租约队列。

修正：R2 用 JoinSet + 种子分片（可测、可扩多 harness）；若 `dup_input_ratio` 超阈值，切 `-fork=N` 或补租约队列。
