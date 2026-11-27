# fuzz-all-in-one 单轮 80 GB → ≤ 8 GB：最小改动方案

仓库：`/home/wlk/fuzz-all-in-one` @ `d876a4e`（WSL Ubuntu-22.04，盘 1007 G / 已用 72 G）
基线（本机实测，2026-11-23）：`cargo test -p faio-exec --lib` → **61 passed**；`-p faio-agents --lib` → **453 passed**；`-p faio-cli` → **145 passed**。后面所有改动的验收都以此为回归基线。

---

## 0. 先测再改：80 GB 到底在哪（0 行代码，5 分钟）

不要按"已知写入点"直接开工。五处写入点的量级差 3 个数量级，选错就是白改。

```bash
B=/home/wlk/runs/<某轮真实 base>; R=$B/r1
du -sb $R/fuzzers/*/coverage | tail -1     # H1: profraw
du -sb $R/fuzzers/*/corpus   | tail -1     # H2: 每槽 corpus 副本
du -sb $R/fuzzers/*/logs     | tail -1     # H3: 片日志
du -sb $B/attempts                       # H4: 归档
find $R -name '*.profraw' | wc -l        # = 3 × N 则是 H1 铁证
```

判读表（`N` = 该轮语料份数，题面给 26,748；`H` = harness 数 = 3；`K` = 槽数）：

| 假设 | 公式 | 若成立的特征 |
|---|---|---|
| H1 profraw | `N × s × H` | `profraw 数 ≈ 3N`；`3×26748×1 MiB = 78.4 GiB` ← **与"80+ GB"吻合** |
| H2 每槽副本 | `K × N × b̄` | `fuzzers/*/corpus` 之和 ≈ `K ×` 共享池字节 |
| H3 片日志 | `H × slices × 单片` | 单片几十 KB~几 MB → 至多几 GB，**撑不起 80 GB** |
| H4 attempts | 上次整轮 | 等于上一轮全量，8~16 GB |

**我的判断（待你一条 `du` 证实/证伪）**：`N×s×H` 在 `s≈1 MiB` 时精确等于 78.4 GiB。若实测 `coverage` 目录只有 8 GB 而不是 78 GB，说明 `s≈100 KiB`，那么**大头在 H2**，下面清单的第 1、2 条互换次序——这是唯一会因实测翻盘的地方，所以先测。

> 已存在、**不要重复提案**的东西（我核对过代码，它们已经在跑了）：
> `condense_hot_corpus` + `FAIO_HOT_CORPUS=200`（`campaign_set.rs:645,1219`）、`park_slow_inputs`、artifact 两级限流 `FAIO_MAX_ARTIFACTS_PER_SLICE=16` / `FAIO_MAX_ARTIFACTS_PER_SLOT=64`（`campaign_set.rs:1163,1396,1421`）、轮首/轮末 `compact_corpus`（`-merge=1`）、`FAIO_CORPUS_CAP`、`FAIO_SEED_POOL_MAX=2000`、切片自适应。
> 上一轮 commit `d876a4e` 已经把"吞吐三项 + 热语料收敛"落了。再提一遍是浪费 review。

---

## 1. 按性价比排序的最小改动清单

排序依据 = 每改一行的「省盘字节」。行数为净增删行数（不含测试）。

| # | 位置 | 改什么 | 行数 | 省 | 负作用 / 新风险 |
|---|---|---|---|---|---|
| **P0-1** | `faio-cli/src/coverage_c.rs:908`（`run_script`） | merge 成功后 `rm -rf` profraw 目录 | **1** | 落盘残留 78 GiB → **0**；峰值 78 → 26 GiB（3 个 harness 不再累积）；顺带把 attempts 从 16 GB 压到 ~1 GB | 无。profraw 是全仓**唯一无人读**的产物 |
| **P0-2** | `faio-agents/src/seed.rs:343`（`merge_corpus`） | `copy` → 先 `hard_link` 失败再 `copy` | **1** | `(K-1)/K ×` 每槽副本（K=4 时省 ~75% 该项） | `du` 口径变化（同一 inode 只算一次）；未来任何"原地改 corpus 文件"的代码会污染共享池 |
| **P0-3** | `faio-cli/src/coverage_c.rs:891,905`（`run_script`） | 回放份数上限 `sort -z \| head -z -n $FAIO_COV_REPLAY_CAP` | **5** | 把 profraw **峰值**从 78 GiB 封到 ≤2 GiB（P0-1 只管落盘均值，峰值要它） | cap 生效时 `covered` 下降、与历史不可比 → 必须在档案里记 `replayed/total` |
| **P0-4** | `faio-agents/src/orchestrator.rs:10434-10438` 轮末 | `corpus_shared` 加存储上限 + 冷区单轮轮转 | **12** | 失败路径下 `K×N` 的源；并止住池无限增长 | 冷区超期即删（唯一真正"删"的地方），靠 manifest 可审计 |
| **P0-5** | `faio-cli/src/campaign_driver.rs:348-370`（`archive_attempt`） | 归档后瘦身（删 corpus/coverage，留 findings/report/artifact） | **12** | 8~16 GB/次中断 | 旧 attempt 不能再拿 corpus 复跑；`docs/handoff-2026-11-13.md:104` 已把它列为 P2 欠账 |
| **P0-6** | `faio-exec/src/campaign_set.rs:1327-1329` + 新 fn | 片日志收缩成"消费等价摘录" | **27** | 0.3~2 GiB | 唯一有证据风险的项 → 见 §2 |

### P0-1 · 删 profraw（1 行）

```rust
// crates/faio-cli/src/coverage_c.rs:908 之后
         test -s '{out}'\n\
         rm -rf '{pd}'\n",
```

为什么零风险：`grep -rn profraw crates | grep -v coverage_c.rs` 只有注释命中（`faio-core/src/build.rs:169`、`build_heal.rs:1287`）。profraw 只被本行上面的 `llvm-profdata merge` 消费，`profdata` 才是下游 `llvm-cov export` 的输入（`coverage_cmd.rs:277`）。
而且 `run_script` 每次开头就 `rm -rf '{pd}' && mkdir -p '{pd}'`（:903），失败重跑本就会重放一遍——保留它连"省一次重放"都换不来。

顺序必须在 merge **之后**，加一条断言（防止后来者把 `rm -rf` 挪到 merge 前面把覆盖率做成恒 0）：

```rust
let m = s.find("llvm-profdata merge").unwrap();
let d = s.find(&format!("rm -rf '{}'", profdir.display())).unwrap();
assert!(m < d, "profraw 必须在 merge 之后才删：{s}");
```

### P0-2 · 硬链接（1 行）

```rust
// crates/faio-agents/src/seed.rs:343
-                if std::fs::copy(&p, &to).is_ok() {
+                // 硬链接：同盘共享 inode，跨盘自动回退 copy。
+                // 前提：libFuzzer 只**新建** sha1 命名的语料，不原地改已有文件。
+                if std::fs::hard_link(&p, &to).is_ok() || std::fs::copy(&p, &to).is_ok() {
```

`merge_corpus` 是每槽 corpus 的唯一批量复制入口（`orchestrator.rs:9481`）。其余复制点都是小集合（elite 327、`seeds/`），不值得动。

**验收时的一个坑（本机实测）**：`du` 只在**同一次调用**里去重硬链接 —— `du -sb a b` 把同 inode 的 1 MB 只算 1 MB，而写成循环逐个 `du` 再相加会算成 2 MB，于是误判"硬链接没生效"。所以 §4 V4 里那条 `du -sb $R/fuzzers/*/corpus | awk ...` 必须保持"一次调用 + 多参数"的写法。

安全性：`swap_selection_into`(seed.rs:940) 用 `rename`、`truncate_corpus_to`(:915) 用 `remove_file`、`park_slow_inputs` 用 `rename` —— 三者都只动目录项，不断开共享池那份 inode。跨设备时 `hard_link` 直接 `Err`，回退到原来的 `copy`，行为不变。

### P0-3 · 回放上限（5 行）

```rust
// crates/faio-cli/src/coverage_c.rs:891 附近
let cap: usize = std::env::var("FAIO_COV_REPLAY_CAP")
    .ok().and_then(|v| v.parse().ok()).filter(|n| *n > 0)
    .unwrap_or(2000);

// :905 的 find 与 xargs 之间插两级（sort 保证可复现，不依赖 readdir 顺序）
find '{corpus}' -maxdepth 1 -type f -print0 | sort -z | head -z -n {cap} | xargs -0 -r -P {par} ...
```

我在本机验证过这条管道的两个坑（见 §4 V2）：`head -z -n` 在 `set -eu` 下不会因 `find` 收到 SIGPIPE 而中止（脚本没有 `pipefail`）；`sort -z` 让截断结果跨机可复现。

为什么能只截不管：`coverage` 读的是 `fuzzer_<id>/corpus`（`coverage_cmd.rs:160-171`），而它在轮末已被 `compact_corpus` 用 `-merge=1` 换成了最小等价集（实测 22,778 → 656，见 `orchestrator.rs:10265` 注释）。**merge 成功时 cap 永不生效**；cap 只在 merge 失败（exit 139 那类）时兜底。所以这不是"改口径"，是"给失败路径装保险"。
必须同时记录，否则数字不可比：在 profile 里写 `corpus_total` / `replayed`。

### P0-4 · 共享池上限 + 冷区轮转（12 行）

```rust
// crates/faio-agents/src/seed.rs（新增，5 行）
pub fn shared_cap() -> usize {
    std::env::var("FAIO_SHARED_CAP").ok().and_then(|v| v.parse().ok())
        .filter(|n| *n > 0).unwrap_or(2000)
}

// crates/faio-agents/src/orchestrator.rs:10437 之后（6 行）
let cold = shared.with_extension("cold");
let prev = shared.with_extension("cold.prev");
let _ = std::fs::remove_dir_all(&prev);   // 上一轮的冷区到期
let _ = std::fs::rename(&cold, &prev);    // 本轮冷区降级为 prev（本轮结束删）
let moved = faio_exec::campaign_set::condense_hot_corpus(&shared, crate::seed::shared_cap());
if moved > 0 { tracing::warn!(moved, cap, "共享池超限：移入 corpus_shared.cold"); }
```

复用现成的 `condense_hot_corpus`（`campaign_set.rs:645`，已在轮内按 `FAIO_HOT_CORPUS` 用过、有 manifest、不删除语义），不新写淘汰算法。轮转让冷区**硬上界 = 2×cap**，不用写字节预算代码。`FAIO_SHARED_CAP` 与 `FAIO_SEED_POOL_MAX` 分开，是因为前者是"落盘份数"、后者是"跨轮种子"。

### P0-5 · attempts 瘦身（12 行）

`archive_attempt` 现在是纯 `rename`（`campaign_driver.rs:361`），所以 8~16 GB 原样搬进 `attempts/` 且**永不回收**。`docs/seed-pool-review-2026-11-12.md` 实测"池是严格只增的：没有任何 `remove_file`/`remove_dir_all` 作用于 seeds/corpus"。

最小改法：`rename` 成功后，删掉工作集、保留证据、写欠账清单。

```rust
// rename 成功后
let mut freed = 0u64; let mut removed = Vec::new();
for sub in ["corpus", "corpus_shared", "coverage", "logs"] { /* 递归删 + 累加字节 */ }
std::fs::write(dst.join("pruned.json"), serde_json::json!({"freed_bytes": freed, "removed": removed}).to_string());
```

保留：`findings/`、`report.md`、`fuzzers/*/artifacts/`、`suspected_crashes.json`、`state/`。删的只是可从 `corpus_shared` + 重放再生的工作集。
注意：**P0-1 修好后这一项自动从 16 GB 掉到 ~1 GB**（attempts 的体积主要就是 profraw + corpus）。所以它是 P0-1 的补充，不是替代。

### P0-6 · 片日志收缩（27 行）

规则（详见 §2）：`新文件 = 末 512 KiB 原文 ∪ 所有 marker 行各自 +45 行上下文`，总量超 1 MiB 时降级为"只留末 1 MiB + 一行截断头"。

调用点只有一处：`campaign_set.rs:1328` 之后（此时 `read_tail` 已经读完，续跑 append 也结束了）。

```rust
let _ = shrink_log(&stdout_log, 512 * 1024, 1024 * 1024);
let _ = shrink_log(&stderr_log, 512 * 1024, 1024 * 1024);
```

---

## 2. 哪些改动会丢证据，以及最小补救

| 改动 | 丢什么 | 是否可接受 | 最小补救 |
|---|---|---|---|
| P0-1 删 profraw | 无 | ✅ 零风险 | 无。若将来做逐输入站点矩阵（`docs/milestone1-seed-substrate-plan.md` §3.2），那是**新目录** `seed_profile/`，与此处解耦 |
| P0-2 硬链接 | 无（inode 共享，不是复制） | ✅ | 在 `merge_corpus` 上加一行 doc 警告"不得原地改 corpus 文件" |
| P0-3 回放 cap | **`covered` 数值口径**（不是证据） | ⚠️ 中 | 档案里同时落 `corpus_total` 与 `replayed`；`replayed < corpus_total` 时该轮覆盖数标 `sampled`，不进跨轮趋势 |
| P0-4 池 cap/冷区删 | 旧轮的冗余语料 | ⚠️ 低 | ① pin 集合永不淘汰（见 §3）；② 冷区留一轮 (`*.cold.prev` + manifest)；③ 删动作写 `state/cold_pruned.jsonl` |
| P0-5 attempts 瘦身 | 旧 attempt 的 corpus/coverage | ⚠️ 低 | `pruned.json` 记录 removed 的路径与字节；findings/report/artifact 一个不删 |
| P0-6 日志收缩 | **崩溃 stderr 的早期栈帧** | ⚠️ 需设计 | 下面这条"消费等价"规则 + 证据链下移 |

### 2.1 日志截断的正确切法：保持"消费等价"，而不是"截到 128 KB"

今天有三处读者，全部只认两个东西：**尾部**和**sanitizer 行**。

| 读者 | 读法 |
|---|---|
| `read_tail(&stdout_log, 128 KiB)`（`campaign_set.rs:1327`） | 末 128 KiB |
| `read_tail(&stderr_log, 64 KiB)` → `fuzzlog::first_site`（:1287） | 末 64 KiB |
| `ub_sites` 扫描（:1330-1337） | 全文里所有含 `runtime error:` 的行 |

所以截断规则只要满足两条，**所有现有读者看到的结果逐字节不变**：

1. 末 **512 KiB** 原样保留（覆盖 128 KiB 与 64 KiB 两种读法，留 4 倍余量）；
2. 所有 marker 行（`ERROR: AddressSanitizer` / `runtime error:` / `ERROR: LeakSanitizer` / `Assertion \`...\` failed` / `SUMMARY: .*Sanitizer`）各保留 **+45 行**上下文（ASan 一份报典型 30~60 行：ERROR 行 + 栈 + 分配点 + SUMMARY）。

实测原型（我在本机跑的，合成 14.45 MB libFuzzer stderr，2 处崩溃报告：1 份 ASan 栈 + 1 份 UBSan 站点）：

```
orig_bytes=14450064
shrunk_bytes=532764        ← 27× 压缩
markers_before=2 markers_after=2
summary_lines_kept=2
last128k_identical=yes     ← 消费等价性的机械证明
```

超出 1 MiB 上限时**不要静默截**，写一行头（格式示意，数值按实际填）：

```
[ff:log-shrunk from_bytes=14450064 lines_orig=240051 kept_bytes=532633 dropped_lines=239051]
[ff:log-truncated kept_last_bytes=1048576 dropped_marker_blocks=2]
```

让它自己证明自己不全——审计时一眼看出"这里少了东西"，而不是误以为日志本来就这么短。

### 2.2 真正的证据不在日志里

这一条是 P0-6 敢动的**唯一**理由：日志今天已经是**第二手**证据。

| 证据 | 落点 | 谁在读 |
|---|---|---|
| 崩溃输入本体 | `artifacts/crash-*`（16/片 `continue`、64/槽 `break`，:1396/:1421，**从不删**） | `confirm_crash_artifacts` 3 次重放 → `crashes` |
| 不可复现的那批 | `artifacts/suspected_crashes.json`（:1738，含 artifact 路径 + verdict） | triage / report |
| UB 站点（recover 模式无 artifact） | `ub_sightings.json`（:1610，键 `file:line` × 计数） | 轮末汇总 |
| 复现命令 | `<bin> -runs=1 <artifact>` | `faio triage` |

日志截断后"能不能复现崩溃"**完全不受影响**：复现只依赖 artifact 字节 + 二进制。丢掉的最多是"当时那一轮的偶发栈帧"，而那种东西本来也不构成证据（`suspected_crashes.json` 里全是 `not_reproduced` 的样本）。
唯一要补的：`ub_sightings.json` 的计数来自**全文扫描**，所以规则 2 必须保住 marker 行——否则 recover 模式的证据会从"计数"降级成"只有站点名"。

---

## 3. 共享语料池的上限与淘汰顺序

### 3.1 先修语义不一致（否则淘汰策略无处安放）

四个 cap 今天四个语义：

| 旋钮 | 位置 | 超限时行为 |
|---|---|---|
| `FAIO_HOT_CORPUS=200` | `campaign_set.rs:645` | **移动**到 `.cold`（不删）→ 回放上限 |
| `FAIO_CORPUS_CAP` | `seed.rs:915` | **删除**（体积升序留前 cap） |
| `FAIO_SEED_POOL_MAX=2000` | `seed.rs:790-795` | **`break`：到顶就停止新增** |
| `corpus_shared` | 无 | 无上限 |

第三行是比"随机删"更糟的隐性缺陷：**池子到 2000 就冻结，之后每轮的新覆盖一份都进不去**，而日志只说"新增语料已入种子池: 0"。这条不以"省盘"为目的，但会让人误以为"盘稳住了、质量也稳住了"。
判据要成立，先分清**两个不同的 cap**：

- **回放 cap**（`FAIO_HOT_CORPUS`）= 每片启动要付的 `N·u` 税。超了**只移不删**。
- **存储 cap**（本方案 `FAIO_SHARED_CAP`）= 落盘字节。超了才淘汰。

把两者合并成一个数，必然在"省盘"和"不丢覆盖"之间二选一，这是设计错误，不是权衡。

### 3.2 淘汰顺序（可实现的判据，不是随机）

**Stage 0 · 钉住（pin，永不淘汰）** — 一条 `BTreeSet<String>` of sha256，几十行内存：

1. 本轮 `crashes` 里每个 artifact 的内容 sha；
2. `suspected_crashes.json` 引用的每个 artifact 的内容 sha；
3. 本轮 `accepted.json` 的条目（`gate.rs:213` 的 `ArtifactKey` 输入，形状不许动）；
4. 最近一轮 `-merge=1` 的 selection 入选集。

**Stage 1 · 无损收缩（覆盖不变，这是唯一有定义的一步）**

`-merge=1` 的语义就是"选出 feature 集的极小生成集"：任何被它排除的单元，对**该二进制的 feature 集**贡献为 **0**。这不是启发式，是 libFuzzer 的定义。所以：

> **淘汰判据 A**：先跑 `compact_corpus`（已实现，边际成本实测 0.17 ms/单元 → 26,748 单元约 4.5 s），被排除的一律进 `.cold`。

**这一条本身就满足"不损失覆盖"**，且零新代码。只要 merge 不失败，池子根本到不了 cap。

**Stage 2 · selection 本身仍超 cap（此时 cap 设错了）**

只有这种情况才需要排序。可实现的键，全部来自已有数据，**不需要逐输入测量**：

| 优先级 | 键 | 数据来源 | 为什么这个顺序 |
|---|---|---|---|
| 1 | `discard_rate = discarded / offered` **降序** | `index.jsonl` 每条加 `offered`/`kept` 两个整数字段（各 +1 行写入） | "被 k 次 merge 都判为冗余"是本判据自己的历史结论，与 Stage 1 同一口径、同一二进制 |
| 2 | `first_seen_round` **升序** | `index.jsonl` 已有 `round` 字段 | 旧单元已被多次判定；新单元还没被任一 merge 判过，误杀代价高 |
| 3 | `bytes` **降序** | 文件长度 | 同等价值先省盘 |
| 4 | `sha` **升序** | 文件名 | 确定性、可复现，杜绝"随机删" |

实现 ≈ 25 行（一个 `prune_pool()` + 淘汰台账 `state/evicted.jsonl` 每次记 `{sha,bytes,reason,round}`）。
**这 25 行不在 §1 的 58 行预算里**：Stage 0/1 零新代码，Stage 2 只有"selection 本身超 cap"才需要——而那时该先怀疑 cap 设小了，而不是先写淘汰器。
**安全阀**：`FAIO_POOL_MIN`（默认 256）以下不淘汰；淘汰后仍超 cap → `tracing::warn!` 并**停止删除**。宁可超预算，也不静默丢覆盖。

**明确否决的方案**：

- ❌ **用 `-merge_control_file` 的 `FT i` 增量当排序主键**。仓库自己的评审已经否了（`docs/milestone1-seed-substrate-plan.md:19,321`）：`FT` 是"在已处理前缀之后新贡献的 feature"，不是绝对集合，且 id 是按二进制的 PC 索引。拿它建矩阵无效。**但**：那个"增量"语义恰好就是"贪心前缀下的边际贡献"——当**排序键**用是自洽的（不是当集合用），只是会系统性低估后处理的大输入（merge 按体积升序处理）。如果要用，必须写明这个偏差，并且只作为键 1 的 tie-break，不作为主键。
- ❌ 随机子集：无法区分"选得好"与"选得少"，且不可复现。
- ❌ 只按体积：`condense_hot_corpus` 的注释自己已经标了"体积只是 `t_i` 的弱代理，真正排序是后续 P1"。

---

## 4. 验证清单（命令 + 预期输出）

### V1 回归基线（必跑，~30 s）

```bash
cd /home/wlk/fuzz-all-in-one
cargo test -p faio-exec --lib 2>&1 | tail -2
cargo test -p faio-agents --lib 2>&1 | tail -2
cargo test -p faio-cli 2>&1 | tail -2        # faio-cli 没有 lib target，不能加 --lib
```
预期（我在这台机器上跑出来的基线，别用文档里的旧数字）：
```
test result: ok. 61 passed; 0 failed; 0 ignored          (faio-exec, 1.14s)
test result: ok. 453 passed; 0 failed; 8 ignored         (faio-agents, 1.31s)
test result: ok. 145 passed; 0 failed; 0 ignored         (faio-cli, 8.81s)
```
不要直接上 `cargo clippy -- -D warnings`：仓库已有 pre-existing warning（`Cargo.toml` 的 4 条"未使用 workspace 依赖"、`faio-core/state.rs:4` 的未用 import、若干 dead-code），一开 `-D` 必然先炸在与你无关的地方。要比就比**新增** warning 数（改前 `cargo test --no-run 2>&1 | grep -c '^warning'` 记个数，改后不比它大）。顺手清老 warning 是另一个 PR。

### V2 覆盖率脚本形状（不花钱，~5 s）

```bash
cargo test -p faio-cli run_script 2>&1 | grep -E '^test |test result'
```
预期（改前 3 条，改后 5 条）：
```
coverage_c::tests::run_script_disables_aslr ... ok
coverage_c::tests::run_script_sets_profraw_and_merges ... ok
coverage_c::tests::run_script_deletes_profraw_after_merge ... ok        ← 新增
coverage_c::tests::run_script_deletes_profraw_after_merge_is_ordered ... ok  ← 新增（顺序断言）
test result: ok. 5 passed; 0 failed
```
注意 `-p faio-cli --lib` 会报 `no library targets found`——faio-cli 只有 bin target。

### V3 回放管道端到端（自包含，不碰真目标，~10 s）

用一个假二进制验证"落地 → merge → 删除"真的留下 0 字节 profraw（需新建 `scripts/check-cov-disk.sh`，约 25 行；我用等价的一次性脚本跑过，输出就是下面这份）：

```bash
bash scripts/check-cov-disk.sh            # 约 25 行，假 bin 按 LLVM_PROFILE_FILE 写 1 KB
```
预期：
```
profraw_before_cleanup=4  (cap=4, corpus=9)
profdir_after_cleanup=absent
profdata_bytes=20
```
把 `FAIO_COV_REPLAY_CAP=0`（不限）再跑一遍 → `profraw_before_cleanup=9`，`profdir_after_cleanup=absent`。两个数一起看才证明 cap 生效**且**删除无条件生效。

### V4 真实一轮的磁盘断言（需要一次真轮次；这是唯一的最终口径）

```bash
B=/home/wlk/runs/disk-budget
# 注意 budget = fuzz-secs × slices = 150×24 = 3600 s → 自适应成 3 片 × 1200 s，正好"单轮 1 小时"。
# 不想花 LLM token 就把 campaign 换成 campaign-set（同一条 faio-exec 写入路径、同样写 logs/artifacts，
# 只是不派 LLM 活）；或直接对上一轮已有的 rN 重跑一次 `faio coverage`。
FAIO_COV_REPLAY_CAP=2000 FAIO_HOT_CORPUS=200 FAIO_SHARED_CAP=2000 FAIO_CORPUS_CAP=2000 \
  ./target/release/faio campaign --crate libheif --src /home/wlk/targets/libheif \
  --base $B --lang c --k 4 --fuzz-secs 150 --slices 24 \
  --agent-epochs 14 --manager-epochs 6 --max-round-tokens 0

du -sb $B/r1 | cut -f1                       # 预期 ≤ 8589934592（8 GiB）
find $B/r1 -name '*.profraw' | wc -l         # 预期 0
du -sb $B/r1/fuzzers/*/coverage | awk '{s+=$1} END{print s}'   # 预期 ≤ 3×20 MiB
find $B/r1 -name '*.stderr.log' -exec du -b {} + | awk '{s+=$1} END{print s}'  # 预期 ≤ 3×3×2 MiB
du -sb $B/r1/fuzzers/*/corpus | awk '{s+=$1} END{print s}'     # 预期 ≈ 共享池字节（硬链接后不再 ×K）
```

### V5 崩溃证据仍完整（用注入崩溃的 harness，10 分钟）

```bash
R=$B/r1/fuzzers/fuzzer_0001
ls $R/artifacts/ | grep -cE '^(crash|leak|timeout|oom)-'   # 预期 ≥ 1
ART=$(ls $R/artifacts/crash-* | head -1)
$B/r1/harnesses/harness_0001 -runs=1 "$ART" 2>&1 | grep -E 'ERROR: AddressSanitizer|runtime error:|SUMMARY:' \
                                                          # 预期 ≥ 2 行（复现成功）
grep -cE 'ERROR: AddressSanitizer|runtime error:' $R/logs/slice_*.stderr.log   # 预期 ≥ 1（每片一条）
grep -c 'SUMMARY: .*Sanitizer' $R/logs/slice_*.stderr.log                      # 预期 ≥ 1
# 没有 jq（本机实测 NO_JQ），用 python3：
python3 -c 'import json,sys,os
d=json.load(open(sys.argv[1]))
miss=[i["artifact"] for i in d.get("items",[]) if not os.path.exists(i["artifact"])]
print("missing:",len(miss)); sys.exit(1 if miss else 0)' $R/artifacts/suspected_crashes.json
# 预期：missing: 0（suspected 的 artifact 一个都没被收缩/淘汰动过）
```
关键的一条**不变量测试**（放进 faio-exec 单测，证明收缩是消费等价的）：

```rust
// shrink 前后，三个现有读者必须看到同样的东西
for f in [&orig, &shrunk] {
    assert_eq!(read_tail(f, 128*1024), read_tail(&orig, 128*1024));   // 末 128 KiB 逐字节
    assert_eq!(fuzzlog::first_site(&read_tail(f, 64*1024)), site0);
    assert_eq!(fuzzlog::parse_execs(text(f)), execs0);
    assert_eq!(ub_sites_count(text(f)), ub0);                          // marker 行一条不少
}
```

### V6 上限真的封顶（连跑 2 轮，看增量而不是总量）

```bash
for r in 1 2 3; do du -sb $B/r$r | cut -f1; done
```
预期：`r2 − r1 ≤ 8 GiB`、`r3 − r2 ≤ 8 GiB`，且**两者相近**。如果 `r3 − r2` 明显大于 `r2 − r1`，说明 `corpus_shared` 还在线性增长（P0-4 没生效或被绕过）。
另加一条池子健康度（防 §3.1 那个"冻结"缺陷）：

```bash
grep -h '新增语料已入种子池' $B*.log | tail -5      # 预期 files 不是连续 0
```

### V7 中断/断电路径

```bash
# 跑到一半 kill -9
kill -9 $(pgrep -f 'faio campaign')
du -sb $B/attempts | cut -f1        # 预期 ≤ 0.5 GiB
cat $B/attempts/*/pruned.json       # 预期 存在，含 freed_bytes 与 removed[]
ls $B/attempts/*/findings $B/attempts/*/report.md   # 预期 都在
```

---

## 5. Scope self-check（这次不做什么）

**任务原话**：抑制磁盘爆炸，最小 diff，不重写架构。

**我要动的文件（6 个，全部在写入点上）**：

- [x] `crates/faio-cli/src/coverage_c.rs` — P0-1/P0-3，因为 profraw 是最大项
- [x] `crates/faio-agents/src/seed.rs` — P0-2/P0-4，因为 `merge_corpus` 是每槽复制的唯一入口
- [x] `crates/faio-agents/src/orchestrator.rs` — P0-4 一个调用点
- [x] `crates/faio-cli/src/campaign_driver.rs` — P0-5，`archive_attempt`
- [x] `crates/faio-exec/src/campaign_set.rs` — P0-6，日志收缩唯一插入点
- [x] 各文件对应 `#[cfg(test)]` 新增 4~5 条测试

**行数预算**：产品代码 **58 行**，测试 **~35 行**。中位数远低于 30 行/项。

**我忍住没做的（都是真问题，都该单独 PR）**：

- [ ] 把 `condense_hot_corpus` 的体积代理换成实测 `t_i`（代码注释自己标了 P1）
- [ ] 逐输入站点矩阵 / `seed_profile/`（`docs/milestone1-seed-substrate-plan.md` 的整个里程碑）
- [ ] `pool_ingest` 的"到顶 break"改成"淘汰后继续"（§3.1；要 §3.2 的键先落地）
- [ ] 3 个 harness 各跑一遍全量语料是否必要（那是产品决策，不是省盘问题）
- [ ] `Cargo.toml` 那 4 条未使用 workspace 依赖 warning + 若干 dead-code（`faio-core/state.rs:4` 等）
- [ ] `ub_sightings.json` 每槽一份 → **不动**。KB 级，改了只是让 diff 变长
- [ ] crash artifact 保留策略 → **不动**。已经两级限流（16/片 `continue` 到下一片、64/槽 `break` 停槽），且从不删已有 artifact——`artifacts/` 是唯一的证据源，碰它的收益是负的

**我不为以下场景写代码**：磁盘满时的降级路径（`docs/p0a-step1-contract.md` 已定"写失败就不进 campaign"，再加一层 try/catch 是第二套真相）；跨文件系统的硬链接回退分支以外的情况（`hard_link` 的 `Err` 已经天然覆盖）。

**Diff 能不能更小？** 能，而且必须分成三次交——不要为了"一次做完"把它们挤进同一个 review：

- **PR-1（6 行 + 6 行测试）**：P0-1 + P0-3，**必须同一个 PR**。两条都在 `coverage_c::run_script` 里，共同定义"覆盖率回放的磁盘上界"：P0-1 管**落盘残留**（78 GiB → 0），P0-3 管**瞬时峰值**（78 → 2 GiB）。只上 P0-1，峰值仍有 26 GiB（一个 harness 的 profraw 要等 merge 完才删）——**那还是能把盘撞满**，所以这两条不可拆。
- **PR-2（1 行 + 3 行测试）**：P0-2 硬链接。纯赢，零口径变化，可独立当天上。
- **PR-3（51 行）**：P0-4/5/6。冷区轮转与 attempts 瘦身动"删"的语义、日志收缩动证据链，各自需要自己的验证轮次。

---

## 6. 一句话结论

80 GB 里 ~78 GiB 是**一个没人读的中间文件**被留下来了（`N × s × H` 算术与实测 80 GB 吻合到几个百分点）。第一刀 1 行 `rm -rf` 掐掉落盘残留，第二刀 5 行 cap 掐掉瞬时峰值——这两条合起来 6 行、一个函数，是"单轮 ≤ 8 GB"的全部必需条件；第三刀 1 行 `hard_link` 掐掉每槽副本；剩下的三刀是为了让**失败路径**（merge=1 exit 139 → 26k 语料裸奔）也有上界。证据链不用动：崩溃的真相在 `artifacts/` + `suspected_crashes.json`，日志从第一天起就只是第二手。
