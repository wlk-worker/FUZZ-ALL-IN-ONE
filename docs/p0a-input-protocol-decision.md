# 裁决：harness 输入协议的下一步（P0-A 前置决策）

> 状态：**待签字，未实施**。本文只做决策与迁移设计，不含代码改动。
> 决策对象：`canonical v1`（3 字节定长记录 `code,a,b` + `next_op`）是否保留、是否改为
> `#[derive(arbitrary::Arbitrary)] OpStream(Vec<Op>)`、何时迁移、如何回退。
> 依据（只读证据）：`crates/faio-agents/src/tool_rust.rs:148-191`（wrap_body / is_canonical_body / body_contract）、
> `prompt.rs:78-131,196-236`、`seed.rs:22-88,126-156`、`orchestrator.rs:1348,1416,1688,1819`、
> `faio-cli/src/campaign_cmd.rs:87,143,281`、`gate.rs:46-49,294-299`、`docs/strategy-review-2026-11-08.md` §1.3。

---

## 0. 结论（6 条，按可逆性排序）

| # | 决策 | 可逆性 | 一句话 |
|---|---|---|---|
| **D1** | **保留 3 字节定长记录作为线格式（wire），不改成 `derive(Arbitrary)` 的 `Vec<Op>`** | 强可逆 | 字节格式不是瓶颈；改它会一次性作废种子池/共享 corpus，且换不来变异 locality |
| **D2** | **换掉的是"暴露面"：body 签名从 `&mut Unstructured` 改为 `&[Op]`（工具解码，`Op` 自带安全访问器），记为 `ProtocolVersion::V2`** | 强可逆 | 协议正确性从"文本启发式"变成"类型事实"；`is_canonical_body` 整类判据删除 |
| **D3** | **不把文本 lint 当稳态；若 V2 推迟，lint 只作 ≤2 轮临时闸，且必须 fail-closed** | 强可逆 | 共享池是放大器：一个假 canonical 的 corpus 会污染所有 harness 的开局输入 |
| **D4** | **共享单位从"canonical 布尔"改为 `protocol_id`（线格式+op 表哈希），目录 `corpus_shared/<protocol_id>/`** | 中（需搬迁） | 现在的全局单目录，第二个协议一出现就无声混池 |
| **D5** | **变异效率的正解是协议字典（16 条 3 字节整记录 + guard 序列），不是改格式** | 强可逆 | libFuzzer 的字典插入/替换按 token 边界，正好补上定长格式唯一的真短板（错相） |
| **D6** | **时机：现在做 V2，排在 P0-A 闸门第 1 步之前（或同一 PR）；不等"出洞稳定"** | — | `gate.rs` 已把 `ProtocolVersion` 写进 `ArtifactKey`；先上闸门等于把启发式焊进缓存键，之后要重写两遍 |

**必须写清楚的一句**：`canonical v1` 是过渡方案，但"过渡"指的是**强制面太弱**（body 仍握着 `Unstructured`），
不是"字节格式要换"。换面不换字节 —— 这是本次唯一能把迁移成本压到≈0 的原因。

---

## 1. 逐问回答

### Q1：3 字节定长是自定义格式、不主流、密度低、错位、表达力弱 —— 保留还是承认过渡？

**两者都是：保留为线格式，承认它只是 "VecOps v1"，不是通用输入协议。**

逐条纠偏（这几条会被写进 prompt/doc，因为目前 prompt 里有夸大）：

1. **"信息密度低"不成立。** 3 字节/op 是**密**的；问题不是每 op 的字节数，而是
   ① `code % 16` 让 4 bit 熵恒定失效（`prompt.rs:86` 让模型写 `match op.code % 16`），
   ② `a/b` 各自常被 `%(len+1)` 钳制，字节空间到语义空间的映射高度冗余，
   ③ **一个 `Vec` 语义的 op 表被当成通用协议**（`prompt.rs:95-114`）——对容器类目标对，对 parser/codec 目标基本无意义。
2. **"不是主流"是真的，但不是判据。** cargo-fuzz 的 harness 绝大多数手写 `&[u8]` 解析；libFuzzer 本身就是字节变异器，
   任何结构化输入都是"码流 + 解码器"。真正要审的是**解码器归谁所有**，不是格式像不像 libprotobuf-mutator。
3. **"插入/删除导致后续帧错位"是真的，但换格式救不了。** 换成 `derive(Arbitrary) for Vec<Op>` 后布局变成
   `[长度前缀][Op...]`，1 字节插入同样会把前缀之后整体错相；长度前缀只是把"错相"变成"读满 N 条后丢尾巴"，
   locality 没有改善，还多一个解码失败模式（见附录 A）。**leverage 在变异供给（D5），不在码流。**
4. **"extend 只能传 2 字节"是 op 表设计问题，不是线格式问题。** 真需要宽值时用
   `code ∈ 16..=31` 作"读下一条记录作立即数"的保留槽（3 字节对齐与前缀有效性都保持），本阶段不实现。

### Q2：是否改成 `derive(arbitrary::Arbitrary)` 的 `OpStream(Vec<Op>)`，wrapper 只暴露 OpStream？

**"wrapper 只暴露解码后的类型、agent 拿不到 `Unstructured`/`data`" —— 这个方向对，且必须做（D2）。
但载体不用 `OpStream`，也不用 `derive(Arbitrary)`。**

- **不用 `OpStream` 具体类型**：`pub fn harness(ops: &[Op])` 已经给足强制力（`Op` 是不透明类型，body 里没有 `data`、
  没有 `Unstructured`），多一层 newtype 只增加 API 面与模型的心智负担。将来做 §9.3 的 `OpTrace`/重放时再加
  `OpStream` 或 `harness_with_trace`，那是增量、可逆的。
- **不用 `derive(Arbitrary)` 做线格式**，三条硬理由（附录 A 有完整论证）：
  1. **线格式会随 arbitrary 版本漂移**：`Vec<T>` 的长度由 `arbitrary_len` + `int_in_range` 按"剩余字节数"推导，
     不是稳定契约。种子是**手写 hex** 的（`SeedAgent`，`prompt.rs:224`），确定性种子也是硬编码字节
     （`seed.rs:22-88`）——两者都要求"给定字节 → 给定 op 序列"是**可离线计算**的。
  2. **收益不成立**：不解决错相（上文 Q1.3）。
  3. **一次性作废**：全部 16 个确定性种子、`seeds/accepted.json`、`corpus_shared/`、精英 corpus 继承
     （`orchestrator.rs:1374-1390`）同时失效。这是本决策里唯一的单向门，而它换不到可测的收益。
- **`derive(Arbitrary)` 仍然有它的位置**：等到打 parser/codec 目标、需要嵌套结构时，新开 `V3 typed` 协议、
  **按 `protocol_id` 分区**（D4），而不是全局替换 V2。

### Q3：迁移成本 vs 先上文本 lint 等出洞稳定

**现在就换，成本约 3–4 人日，且是"面"的迁移、不是"格式"的迁移**（corpus 无损）。

成本清单（已核对调用点）：

| 位置 | 改动 | 量级 |
|---|---|---|
| `tool_rust.rs:148-191` | `wrap_body` 生成 V2 入口 + `Op` 及访问器；`detect_*` 按**函数签名形态**分流 V1/V2；删 `is_canonical_body` | ~120 行 |
| `prompt.rs:78-131, 196-236` | harness_prompt / seed_prompt 改成 V2；删掉"先读每个 harness 的解码逻辑"（v2 下这是错的任务描述） | ~40 行 |
| `orchestrator.rs:1688, 1819`、`campaign_cmd.rs:87` | 共享判据从文本启发式 → `protocol_of(id)` | 5 处调用点 |
| `gate.rs:46-49, 294-299` | `ProtocolVersion::{V1,V2,Legacy,Unknown}`；policy 字符串更新 | ~20 行 |
| `seed.rs` | **零改动**（线格式不变） | 0 |
| 目标 crate / harness 产物 | **零改动** | 0 |

**为什么不是"先 lint、等出洞稳定"：**

1. **顺序反了。** "出洞稳定"的前提是 harness 通过率高；head5 是 2/3 槽位死在 harness 自身
   （`docs/strategy-review-2026-11-08.md` §1.3）。V2 把"通过率靠模型自律"变成"编译期强制"，是提高通过率的
   最直接手段，而不是等通过率变好之后才能做的事。
2. **迟做的成本更高。** 闸门一旦上线，`gate.rs` 的 `ArtifactKey`/`policy`/6 条测试都以
   `SourceShape::Body ⇒ V1` 为契约（`gate.rs:294`），协议换面就必须重写第二遍；且 harness 数量目标是每库 10–25 个
   （同文 §1.1），共享判据与 prompt 的返工面积随 harness 数线性涨。
3. **v1 从未端到端验证过。** 同文 §1.3：HEAD 上的 `Unstructured` 闸门在 head5 的 commit 上**不存在**，head7 中断。
   现在换的沉没成本最低；等一个"没被验证过的协议"跑出几轮 corpus 再换，等于对着未验证的基线做归因。
4. **反方唯一有效的论点**是"模型行为惯性会导致一轮编译失败潮"。这个用 Legacy 并行 + 编译期契约回灌吸收
   （见 §3），不是靠推迟解决。

### Q4：对种子/corpus 共享、变异效率、真实出洞概率的净影响

| 维度 | 净影响 | 判据 |
|---|---|---|
| 种子共享 | **正**：V2 恒 canonical（由构造保证），`seed_pass` 的 `seed × harness` 矩阵进程数从 O(#seeds×#非canonical) → 0；同时消除假 canonical 造成的"全量种子灌进解码语义不同的 harness" | `orchestrator.rs:1681-1733` 的日志里 `legacy=0`；`accepted.json` 里 V2 条目 == 全集 |
| corpus 共享 | **正但需修**：现在是全局单目录、无 GC、无台账（`seed.rs:154-156`）；V2 不改变线格式 → 老 corpus 继续有效。但必须加 `protocol_id` 分区 + 台账 + 上限，否则跨轮 grow-only 会重现 head5 的"三本账"（§1.3 账本行） | `round_report` 的 merged 数 == 共享池新增 == 各 fuzzer corpus 交集（三处一致） |
| 变异效率 | **中性偏正**：换面本身不影响 libFuzzer（同一批字节）；真正的提升来自 D5 协议字典与 `-max_len` 上限。**预期可测但不承诺**：`new_units_added` +10% 才算通过，否则撤字典只保留 V2 | 60s×N 重复 A/B |
| 真实出洞概率 | **本阶段≈不可测，且格式不是约束项**。比较单位是 bug/CPU-hour；head5 是 11 秒真实 fuzzing vs 论文默认 1 小时/campaign（差 ~300×）。在预算与 harness 可信度之前，格式改动对出洞的边际收益约为 0 | 不设门槛；改由 6h×6 harness×1h 的 P-gate 实验回答 |

**一句总结**：V2 买的是"产物可信"与"共享可审计"，不是"更多洞"。想要更多洞，钱要花在预算、闸门、oracle（Phase 2），
以及 D5 这种便宜的正交优化上。

---

## 2. V2 最小规格（可评审，不含实现）

```rust
// 以下由 ff 工具生成进 fuzz/fuzz_targets/harness_<id>.rs；agent 不可见
#[derive(Clone, Copy, Debug)]
pub struct Op { kind: u8 /*0..=15*/, a: u8, b: u8 }

impl Op {
    pub fn value(&self) -> u8;
    pub fn len_arg(&self) -> usize;                 // a as usize
    pub fn small(&self, cap: usize) -> usize;       // a % (cap + 1)      —— reserve
    pub fn idx(&self, len: usize) -> usize;         // a % (len + 1)      —— insert / truncate
    pub fn pos(&self, len: usize) -> Option<usize>; // len==0 => None     —— get / remove / swap_remove
    pub fn range(&self, len: usize) -> (usize, usize); // s=a%(len+1), e=b%(len+1), 已排序 —— drain / splice
}

fn decode(data: &[u8]) -> Vec<Op>;                  // 每 3 字节一条；kind = rec[0] % 16；尾部 <3 忽略
pub fn harness(ops: &[Op]);                         // ← agent 唯一可写的东西
// fuzz_target!(|data: &[u8]| harness(&decode(data)));
```

要点：

- **线格式逐字节等价于 v1**（`rec[0]%16` 由解码器统一做，不再让 body 写 `%16`）→ 种子池、corpus、确定性种子、
  `accepted.json`、跨轮精英继承全部继续有效；旧 V1 body 的字节语义与新 V2 body 一致。
- **guard 代数进工具类型**：`idx/pos/range/small` 是**构造函数式的非法状态不可表示**。head5 的 0001
  （`Reader::sized_slice` 的 `pos` 越界）这类 `DecodeFault` 在 V2 里写不出来；`GuardFault`（容量/索引前置条件）
  从"模型记得判"变成"只能通过 `Option`/`idx` 取位置"。
  **诚实边界**：这不消灭 `ModelFault`（0002 的差分模型参数写错），那要 Phase 2 的 oracle。
- **解码全量到 `Vec<Op>`**：输入上限由 `-max_len` 约束（建议 768 ≈ 256 条记录），分配与解码都在微秒级；
  `exec/s` 不得低于基线 90%（判据 A6）。
- **不提供** `Op::raw()`、`ops.as_bytes()`、`Unstructured`、`data`。要读原始字节的 harness = 协议不合规。

---

## 3. 迁移顺序（每步独立可回滚）

**Legacy 并行策略（三层，同时存在 ≥2 轮）**

| 形态 | 编译 | 共享种子/corpus | P-gate 证据 | 落日 |
|---|---|---|---|---|
| `V2`：`fn harness(&[Op])` | ✔（工具 wrapper） | ✔ 构造上安全 | ✔ | — |
| `V1`：`fn harness(&mut Unstructured)` + 调 `next_op` | ✔（旧 wrapper） | ✔ 仅当文本启发式通过（过渡期） | ✔ 过渡期 | P2 后停共享，P4 后可拒绝 |
| `Legacy`：自写 `fuzz_target!` | ✔ | ✘ | ✘（`gate.rs:305-311` 已如此） | 保持 |

**P0｜收敛事实源（0.5 人日，行为不变）**
把 op 表 + 线格式 + guard 代数收进 `tool_rust.rs` 的 `const`/文档单一源；`prompt.rs`、`seed_prompt`、`body_contract`
改为引用。验收：全仓 grep 下 op 表只出现一处（其余为引用）。
回退：纯文本改动，git revert。

**P1｜双形态生成器（1–1.5 人日）**
`wrap_body` 按 body 的 **`fn harness` 签名形态**分流：`&[Op]` → V2；`&mut Unstructured` → V1；两者都不匹配 → 编译错误
（**fail-closed**：误判必须表现为编译失败，绝不允许静默落到 V1 而拿到共享池）。
`gate.rs` 增加 `ProtocolVersion::V2`，`ArtifactKey`/policy 字符串同步；`is_canonical_body` 只服务 V1。
**这是唯一允许存在文本判据的地方，且判据只决定"生成哪个 wrapper"——错判的后果是编译错误，不是协议错配。**
回退：一个开关 `FAIO_PROTOCOL=both|v1|v2`；切回 `v1` 即恢复现状，corpus 不受影响。

**P2｜prompt 切 V2 + V1 停共享（0.5 人日）**
`harness_prompt` 只教 V2；`body_contract` 给一条"V1 已停止共享，请改签名"的迁移指引；`seed_prompt` 删掉
"先读每个 harness 的解码逻辑"，改成"读 op 表 + 目标 API"（v2 下前者是错的任务，会烧 token）。
`orchestrator.rs:1688,1819` 与 `campaign_cmd.rs:87` 的共享判据改成"仅 V2"。
回退：判据加回 `is_canonical_body` 分支（一行），V1 恢复共享；prompt 回退。

**P3｜共享池分区 + 台账 + 字典（1 人日）**
`corpus_shared/<protocol_id>/`（`vecop-v1` 为当前协议 id）；旧 `corpus_shared/` 首轮 copy-on-read 迁移、不删；
共享池写 `index.json`（文件数、sha、来源 harness、轮次），并与 `round_report` 对账；`tokens.dict` 追加
16 条 3 字节整记录 + 4–6 条 guard 序列（如 9×push 打满 + insert）。
回退：目录仍是拷贝，删新目录即恢复；字典可单独撤（`tokens.dict` 归零重生成）。

**P4｜（不排期）V3 typed**
只在出现 parser/codec/签名类目标、且 V2 的 op 表让 >70% 的 op 成为 no-op 时启动评估。届时新 `protocol_id`、
新目录，老池只读。**本阶段不做任何 V3 设计。**

**总工期**：3–4 人日（不含评审等待），零目标 crate 改动，零 corpus 失效。
**建议的合入顺序**：P0+P1 一个 PR（结构正确 + 双形态），P2 紧随（prompt），P3 独立 PR（运维/台账）。
**与 P0-A 的关系**：P1 必须早于 `gate.rs` 的 smoke 闸门接线；P0-A 第 1 步（`build_plans(admitted)`）与本决策正交，可并行。

---

## 4. 风险登记

| # | 风险 | 触发条件 | 缓解 | 残余 |
|---|---|---|---|---|
| R1 | 模型惯性：仍写 `fuzz_target!` / `data[i]`，一轮编译失败潮 | V2 上线首轮 | body_contract 给最小示例（已有）；prompt 第一条只讲签名；Legacy 兜底可编译 | 中 |
| R2 | 双形态检测退回"文本判据" | P1 实现走样 | 只按签名形态分流；**误判必须编译失败**；加一条测试锁死"误判 → 编译错误" | 低 |
| R3 | 全量解码 + 分配拖慢 exec/s | 巨输入（crossover） | `-max_len=768`；A6 门槛 90% | 低 |
| R4 | 共享池 grow-only、无台账 | P3 未做 | P3 必做；未做则 V2 共享只开给 K 小的实验 | 中 |
| R5 | "VecOps 当通用协议"的语义错配 | 首个非容器目标 | 现在就把 `protocol_id` 做成数据；prompt 明写适用范围；不提前设计 V3 | 中 |
| R6 | 4 字节/位宽诱惑导致二次改格式 | 某个目标需要 u64/CMP 值 | 只用 `code 16..31` 立即数扩展槽（保持对齐与前缀有效），不改记录宽度 | 低 |
| R7 | `seed_prompt` 与"共享协议"表述矛盾（现状 `prompt.rs:206` 要求读每个 harness 解码） | 未改 prompt | P2 修掉，否则 SeedAgent 继续按私有编码写种子 | 中 |
| R8 | 闸门缓存键与协议版本不同步 | 只加 V2 枚举没进 hash | `ArtifactKey` 已含 `protocol_version`（`gate.rs:21,29-34`），变更必须过 key 相等测试 | 低 |

**回退矩阵（一句话版）**：`FAIO_PROTOCOL=v1` 回 V1 生成 → corpus/种子继续可用（线格式相同）；
共享判据加回启发式 → 恢复旧共享行为；删 `corpus_shared/<id>/` → 回到单池；V1 wrapper 代码**至少保留 2 轮**再删，
删掉就等于删掉回退路径。

---

## 5. 验收判据（可测，按门槛/观察分）

**门槛（不过则不允许进 P-gate 证据）**

- **A1 构造性**：body 里出现 `let _ = next_op(u);` + 其余用 `u.arbitrary::<u8>()` 的"假 canonical" → V2 下**编译失败**
  （`u` 不在作用域）；V1 下 `protocol=V1` 且不进共享池。
- **A2 fail-closed**：签名既非 `&[Op]` 也非 `&mut Unstructured` → 编译错误 + body_contract 回灌，不生成任何 wrapper。
- **A3 前缀性质**：任意截断的输入仍解码为合法 op 序列（`decode` 对 `len % 3 != 0` 的尾巴忽略）；单测覆盖 0/1/2/3 字节。
- **A4 回归**：head5 的 0001/0002 用 V2 重写后编译通过且 smoke 不崩（0001 的越界切片在 V2 里不可表达）。
- **A5 一轮端到端（K≥4，同 crate，同预算）**：V2 首次编译通过率 ≥ V1 基线；`seed_pass` 日志 `legacy=0`；
  `gate/<id>.json` 的 `protocol` 全为 `V2`；共享池零污染（每个进池文件都能被所有 V2 harness exit=0 跑完）。
- **A6 性能**：`exec/s` ≥ 基线 90%。
- **A7 台账**：`round_report.merged` == 共享池新增文件数 == 各 `fuzzers/fuzzer_<id>/corpus` 与共享池的交集大小（三处一致）。

**观察项（不设门槛，进周报）**

- B1 变异效率 A/B：60s×5 重复，`new_units_added`、`stat::average_exec_per_sec`、以及自建指标
  "单字节插入后 op 序列的编辑距离"。字典版无 ≥10% 提升 → 撤字典，保留 V2。
- B2 出洞：不在本阶段判据内。先满足 `6h × 6 harness × 1h campaign` 的实验前置（P-gate），
  出洞判据沿用 strategy-review §1.1 的"candidate 精度"，而不是 bug 数。

---

## 6. 明确不做

1. 不改 3 字节记录宽度，不引入长度前缀，不用 `derive(Arbitrary)` 替换 `decode`。
2. 不为"通用性"提前设计 parser/typed 协议（V3 只在真实目标出现时评估）。
3. 不把文本 lint 变成第二套判据（它只是 V1 的过渡注释）。
4. 不动 findings 15 字段门、`faio-store` COMMIT 语义、K 归因表格式。
5. 不在本轮改 `smoke`/budget 行为；V2 与闸门是正交的两件事。

---

## 附录 A：为什么 `derive(Arbitrary) for Vec<Op>` 不是答案

1. **长度前缀不是稳定契约。** `Vec<T>::arbitrary` 用 `arbitrary_len::<T>()` 求长度，后者按
   `byte_size / size_hint` 推出上限再 `int_in_range(0..=max)` —— 前缀的**位宽**取决于剩余字节数。
   于是"同一份字节 → 同一 op 序列"依赖 arbitrary 的内部算法与版本；而本项目有两个地方要求它可离线复算：
   `SeedAgent` 手写 hex（`prompt.rs:224-227`）、确定性种子硬编码字节（`seed.rs:22-88`）。
2. **对错位无改善。** 插入 1 字节 → 前缀可能变宽/变窄 → 之后整体错相；即便前缀不变，`Op` 序列也整体错位，
   只是末尾被裁掉，语义漂移依旧。**定长记录 + 无长度前缀至少保证"任意前缀都是合法程序"（A3）**，
   这对最小化（minimizer 截断永远合法）与 crossover 更友好。
3. **失败模式变多。** 前缀声明的长度大于可用字节 → `NotEnoughData` → 整个输入被丢弃（harness 一次都不跑），
   而现在的实现是"读不满就不进循环"，永远不浪费一次 exec。
4. **收益项其实与编码无关。** `derive` 带来的两个真正好处是（a）类型强制、（b）字段可加宽。
   （a）用 `&[Op]` 就拿到了；（b）用 `code 16..31` 立即数扩展就能拿到。所以换成 derive 是**用单向门买两个已有替代品**。

—— 需要签字的只有 D1/D2/D6 三条（D3/D4/D5 是实现细节，可在 PR 里评审）。
