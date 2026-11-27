# P0-A Harness 可信闸门 — 接口契约（评审稿）

> 状态：**待评审**，未实施。本文只定义契约、数据模型、接线点与验收，不含实现。
> 目标读者：你（决策者）+ 实现者。
> 依据：`~/runs/accept-head5` 的失败链路（2/3 槽位在 exec=3 与 292 死于 harness 自身），以及 `crates/faio-agents` 现有的 `compile_sweep` / `build_plans` / `triage` 结构。

---

## 0. 范围与非目标

**范围（P0-A）**

1. 一个 harness 在进入 campaign 前，必须被证明三件事：**协议对、能跑、崩了能归因**。
2. 一个**单一咽喉**：`build_plans` 只接受闸门签发的 `HarnessId`，任何绕过工具链（bash 写文件、bash 编译）产出的 harness 也要在咽喉处被同一套检查拦下。
3. 一个**可审计产物**：`gate/<id>.json`，记录 key、协议、smoke 统计、归因，供 `round_report` / `manifest` / findings 引用。

**非目标（本阶段不做）**

- 不做共享 oracle 的完整实现（Phase 2，见 §9.3）。
- 不改 findings 的 15 字段门、不改 `faio-store` 的 COMMIT 语义、不改 K 归因表格式。
- 不引入新 fuzzer 引擎、不做 Web 检索、不增加第 5 个 LLM 会话（Crash-analyst 是 P1 的事）。

---

## 1. 问题陈述（为什么需要闸门，而不是"再写个 prompt"）

head5 的证据链：

| 槽位 | 结局 | 根因 | 代价 |
|---|---|---|---|
| 0001 | Aborted @ exec=3 | `Reader::sized_slice` 的 `pos` 越界切片（解码 helper） | 该槽整轮白跑 |
| 0002 | Aborted @ exec=292 | 影子模型 `w.truncate(w.len()/2)` vs `sv.truncate(nl/2)` 参数不一致（模型写错） | 该槽整轮白跑 |
| 0001（重跑） | Measured 84,906 execs ≈ 11s | 无 | corpus 增长账本三处不一致 |

结论：**问题不是"模型不会写 harness"，而是"写坏的 harness 能直接吃掉整个 campaign 预算，且没有任何机制在开跑前发现"**。Prompt 约束不了这件事；只有产物级检查能。

---

## 2. 设计原则

1. **产物为准，路径为辅**：闸门读 `harnesses/harness_<id>.rs` + 编译出的二进制 + 实际跑出来的统计，不信任"agent 说它编译过了"。
2. **单一咽喉**：`run_campaign_set` 里 `build_plans` 只接受 `admitted: &[HarnessId]`；写路径检查只是 UX，不是安全边界。
3. **判定与归因分离**：`triage` 的 verdict（HarnessError / Candidate / Flaky）保持机械；新增的 `fault_kind` 回答"是哪一类错"，允许 LLM 参与但必须带证据。
4. **可回滚**：`FAIO_GATE=off` 恢复旧行为，但必须把 `gate_disabled=true` 写进报告；关闭闸门的轮次不得进入 P-gate 证据。
5. **人工签字锚点**：共享 oracle（Phase 2）与"把 quarantined 提升为 admitted"是两个必须人工确认的动作。

---

## 3. 数据模型

```rust
// crates/faio-agents/src/gate.rs

pub struct HarnessId(pub String);

/// 闸门的缓存键。任何一项变化都必须重跑闸门。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactKey {
    pub id: String,
    pub source_sha256: String,   // harnesses/harness_<id>.rs
    pub binary_sha256: String,   // fuzz/target/.../harness_<id>
    pub seeds_sha256: String,    // seeds/accepted.json 中该 id 的那一项 + 文件内容
    pub protocol: ProtocolVersion, // V1 = wrapper；Legacy = 旧 fuzz_target!
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProtocolVersion { V1, Legacy }

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProtocolShape { WrapperFn, InlineFuzzTarget, Missing }

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ProtocolVerdict {
    pub shape: ProtocolShape,
    pub version: ProtocolVersion,
    /// 证据：命中/缺失的具体片段，供 agent 修复与审计复核。
    pub evidence: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum SmokeMode { Empty, Seeded }

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SmokeReport {
    pub mode: SmokeMode,
    pub duration_s: u64,
    /// 全部 Option：解析不到就是"没测到"，不是 0（沿用 CampaignReport 的三态纪律）。
    pub execs: Option<u64>,
    pub exec_per_s: Option<u64>,
    pub new_units: Option<u64>,
    pub corpus_files: u64,
    pub crashes: u64,
    pub stats_present: bool,
    pub timed_out: bool,
    pub exit: i32,
    pub orphan_killed: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum FaultKind {
    DecodeFault,     // 解码/游标/切片 helper 越界
    GuardFault,      // 前置条件写错：容量/索引/契约守卫
    ModelFault,      // 影子模型与库不一致，但库是对的
    LibraryContract, // 库的契约/语义分歧（candidate）
    Inconclusive,    // 无 panic 原文（信号/ASan），禁止推断
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct EvidenceItem { pub what: String, pub where_: String, pub value: String }

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Attribution {
    pub kind: FaultKind,
    pub anchor: String,               // file:line 或 replay 摘要
    pub evidence: Vec<EvidenceItem>,  // 至少 2 条，缺则 Inconclusive
    pub repro: Option<String>,
    /// 谁给的：Mechanical / Llm / Human
    pub source: AttrSource,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct GateReport {
    pub key: ArtifactKey,
    pub stage: GateStage,
    pub protocol: ProtocolVerdict,
    pub smoke_empty: Option<SmokeReport>,
    pub smoke_seeded: Option<SmokeReport>,
    pub attribution: Option<Attribution>,
    pub tool_version: String,
    pub created_at_unix: u64,
}
```

`GateReport` 落盘：`<root>/gate/<id>.json` + `<root>/gate/<id>.md`（给人看）。`round_report` 引用 `gate/<id>.json` 的 sha，不再二次计算。

---

## 4. 状态机

```mermaid
stateDiagram-v2
    [*] --> Written
    Written --> ProtocolRejected: 协议闸
    Written --> Compiled: 编译通过
    Compiled --> SmokeFailed: fast smoke 崩/无统计
    Compiled --> SmokePassed: fast smoke 通过
    SmokePassed --> Quarantined: full smoke 崩/NoExploration
    SmokePassed --> Admitted: full smoke 通过 + 归因=harness 修复完成
    SmokeFailed --> Written: agent 修 harness（同 round 内）
    Quarantined --> Admitted: 人工 promote（audited）
    Admitted --> [*]
```

**幂等规则**

- `admit(id)` 先算 `ArtifactKey`；若 `gate/<id>.json` 的 key 完全相等，直接返回缓存，不重跑。
- 源码、二进制、种子任一变化 → key 变 → 重跑；旧报告保留在 `gate/history/<key-hash>.json`（审计不覆盖）。
- 同一轮内 fast smoke 失败 → 回到 `Written`，由现有 compile-retry 机制重派（最多 1 次，避免死循环）。

---

## 5. 接口（签名，不写实现）

```rust
#[async_trait]
pub trait HarnessGate: Send + Sync {
    /// 权威入口：编译后、进 campaign 前调用。
    async fn admit(&self, id: &HarnessId) -> Result<GateReport, GateError>;
    /// 编译工具里的快闸：30–60s，只查协议 + 空 corpus 不崩。
    async fn fast_check(&self, id: &HarnessId) -> Result<GateReport, GateError>;
    /// 只读缓存，用于 build_plans 的二次校验。
    fn cached(&self, id: &HarnessId) -> Option<GateReport>;
}

pub trait ProtocolCheck: Send + Sync {
    /// 结构化检查（不解析完整 Rust AST）：wrapper 形状 / 旧 fuzz_target! / 缺失。
    fn inspect(&self, body: &str) -> ProtocolVerdict;
}

#[async_trait]
pub trait SmokeRunner: Send + Sync {
    async fn run(&self, spec: SmokeSpec) -> Result<SmokeReport, SmokeError>;
}

#[async_trait]
pub trait Attributor: Send + Sync {
    /// 机械规则优先；规则给不出结论时才允许 LLM，且必须填 evidence。
    async fn attribute(&self, ev: &CrashEvidence, ctx: &AttrContext) -> Attribution;
}
```

`AttrContext` 携带：`harness_source`、`crate_source_root`、`panic_table`、`replays(3)`、`backtrace`、`panic_message`。没有这些字段，`Attributor` 必须返回 `Inconclusive`，不许猜。

---

## 6. 接线点（精确到函数）

| 位置 | 改动 | 目的 |
|---|---|---|
| `CompileHarnessTool::invoke`（tool_rust.rs:137） | 编译成功后调 `gate.fast_check()`；失败把 `GateReport` 渲染成 `ToolError` 回灌 | agent 在会话内就能看到"harness 跑不起来"，不用等轮末 |
| `Orchestrator::run_campaign_set`（orchestrator.rs:1551） | `compile_sweep()` 之后调 `gate.admit_all(&ready)`；`build_plans(&admitted)` | 权威闸；被拒的槽进 `quarantined`，不占 campaign 预算 |
| `Orchestrator::build_plans`（orchestrator.rs:1187） | 签名改为 `build_plans(&self, admitted: &[HarnessId])`；只遍历白名单 | **修掉现有 bug**：`ready` 现在被丢弃，`build_plans` 会遍历 `harnesses/` 全量，连 `repair_failures>=3` 的 Dropped 槽也可能被重新计划 |
| `build_plans` 的 corpus 初始化（orchestrator.rs:1233） | 不再从全局 `corpus_merged` 并集灌；只从 `fuzzers/fuzzer_<id>/corpus`（同 harness 上轮）灌 | 修 head5 的跨 harness 污染（0001/0002 互崩） |
| `triage()`（triage.rs:109） | `CrashEvidence` 增加 `attribution: Option<Attribution>`；`Triage` 增加 `fault_kind: Option<FaultKind>` | 让归因参与 verdict，而不是只看 panic 位置 |
| `triage_slot`（orchestrator.rs:1620 附近） | 调 `Attributor`，把结果塞进 `CrashEvidence` | 单一归因事实源 |
| `FileSandbox::resolve_write`（tool.rs:312） | 对 `AgentKind::Harness` 写 `harnesses/*.rs` 做**advisory** 协议检查 | 快速反馈；**不作为安全边界**（bash 可绕过） |
| `CampaignPlan`（campaign.rs:13） | 增加 `gate_key: ArtifactKey` | 让 `runner.run_set` 能校验"跑的就是闸门测过的二进制" |
| `findings`（findings.rs） | **本阶段不改**；P-gate 阶段再加 `gate_key` 必填 | 避免 scope creep |

**绕过路径的封堵论证**

- 写路径（`write_file`）可以被 bash 绕过——所以写路径只做 advisory。
- 编译工具可以被 bash 绕过——所以权威检查在 `admit`，它读**磁盘上的源码 + 二进制 + 真实 smoke 结果**，与谁生成无关。
- 唯一信任链：`build_plans` 只接受 `gate.admit` 返回的 `HarnessId`；`CampaignPlan.gate_key` 与 `gate/<id>.json` 的 key 不一致 → `run_set` 拒绝执行。

---

## 7. 协议闸：wrapper 还是文本检查（**决策 A**）

### 方案 1（推荐）：工具拥有 `fuzz_target!` 入口，agent 只写一个函数

agent 写 `harnesses/harness_<id>.rs`：

```rust
pub fn harness(u: &mut arbitrary::Unstructured<'_>) {
    // 只写解码 + 操作序列；没有 fuzz_target!、没有 fn main、没有 inner attribute
}
```

工具生成 `fuzz/fuzz_targets/harness_<id>.rs`：

```rust
#![no_main]
use libfuzzer_sys::fuzz_target;
// ---- 以下为 agent 产物，原样拼接 ----
<agent body>
// ---- 以下为工具生成，agent 不可见 ----
fuzz_target!(|data: &[u8]| {
    let mut u = arbitrary::Unstructured::new(data);
    harness(&mut u);
});
```

**为什么这是最强的**：`Unstructured` 由**类型系统**保证——agent 的函数签名必须接受 `&mut Unstructured` 才能编译；它在正文里写 `data[i]` 也拿不到 `data`。不再依赖字符串检查，不再有"注释里写 Unstructured 绕过"。

**代价**：旧 harness（head5 的两个）需要重写；prompt 要改；`compile_sweep` 的 mtime 校验要覆盖"body 变了 → wrapper 重生成"。

**兼容**：保留 `Legacy` 模式（body 里已有 `fuzz_target!` 且无 `fn harness`）——照旧编译，但 `ProtocolVersion::Legacy` 的 harness 只能进 `smoke`，**不得进入 P-gate 证据**，且 `round_report` 必须显式标注。

### 方案 2（不推荐）：文本检查

在写路径/编译工具里要求源码包含 `Unstructured::new(` 且不含 `data[`。问题：注释、字符串、宏、别名都能绕过；bash 可完全绕过；检查越严越像在写一个坏 parser。

**建议：选方案 1，Legacy 只作为过渡。** 需要你签字。

---

## 8. Smoke 协议

### 8.1 两段式

| 段 | 时长 | corpus | 目的 | 判定 |
|---|---|---|---|---|
| **fast** | 45s | 空 | 解码器不崩、能出统计 | `stats_present && crashes==0 && execs>=1e5 && orphan_killed==false` |
| **full-empty** | 300s | 空 | 解码器有探索性 | `execs>=1e6 && new_units>=1`（软） |
| **full-seeded** | 300s | 只灌 `seeds/accepted.json[id]` | 种子矩阵兼容 | `crashes==0`；崩了走归因 |

- 三段都跑，任一失败 → `Quarantined`，报告写原因；`NoExploration`（`new_units==0`）是**软失败**，允许人工 promote 并标注。
- 速率地板：`exec_per_s >= 100`；低于此值 quarantine（20 分钟 campaign 跑不到 12 万 execs，没有意义）。
- 超时：`duration + 60s` 硬杀进程组；`orphan_killed=true` 记录；仍有残留 → `ProcessLeak` 硬失败。
- 统计口径：只认 `-print_final_stats` 的 `stat::number_of_executed_units` / `stat::new_units_added` / `stat::average_exec_per_sec`；**不再用 `ls corpus | wc -l` 当新增语料**（head5 的三本账就是这么来的）。

### 8.2 与种子矩阵的关系

`seed_pass()` 现在的矩阵只验"不崩"。闸门的 `full-seeded` 是**第二道**：它不重复验证有效性，而是验证"灌进去之后还能不能长"。真正的"价值筛选"（`-merge=1`）放在 P0-B 的 campaign 入口，不放在闸门里——闸门只回答"能不能跑"，不回答"值不值得跑 20 分钟"。

---

## 9. 归因协议

### 9.1 分类规则（机械优先）

| 证据 | `FaultKind` | 对 verdict 的影响 |
|---|---|---|
| panic 在解码 helper（`Reader::byte/sized_slice/word`、切片/下标） | `DecodeFault` | `HarnessError` |
| panic 在 harness 的 `assert_eq!/assert!`，操作数是 `model` / `as_slice()` / `&w[..]` 这类**模型 vs 库**比较 | `ModelFault` | `HarnessError`，**除非**第三意见（§9.3）判定库错 |
| panic 在 harness 的前置条件守卫（容量/索引/`is_full` 断言） | `GuardFault` | `HarnessError` |
| panic 在 crate 源码，`panic_table` 表内且**类别一致**、输入在文档域内 | `GuardFault`（调用方违约） | `HarnessError` |
| panic 在 crate 源码，表内但**类别不一致**（`doc_mismatch`） | `LibraryContract` | `Candidate`（现有 `doc_mismatch` 逻辑保留） |
| panic 在 crate 源码，表外、3 次重放一致 | `LibraryContract` | `Candidate` → 最小化 → 人工确认 |
| 无 panic 原文（信号/ASan） | `Inconclusive` | `Unclassified`，禁止推断病因 |
| 3 次重放不一致 | `Flaky`（现有逻辑） | `Flaky` |

### 9.2 用 head5 的两个样本校准

- **0001**：panic 在 `sized_slice`（`&self.data[start..end]`），message `range start index 2 out of range for slice of length 1` → `DecodeFault` → `HarnessError`。**与现有判定一致**。
- **0002**：panic 在 `assert_eq!(&w[..], sv.as_slice())`，源码证据：`w` 是 `split_off` 后的快照，`w.truncate(w.len()/2)`；`sv.truncate(nl/2)` 用的是 `set_len` 之前的 `nl`；`sv.len()==at != nl` 时两个截断长度不同 → `ModelFault` → `HarnessError`。**也与现有判定一致，但理由必须是"模型参数写错"，不是"panic 在 harness 文件里"。**
- 反例（必须能判成 candidate）：若同一 assert 的操作数是 `av.as_slice()` vs `model`，而模型参数与库调用参数完全一致、且 `model` 是独立参考实现 → `LibraryContract` → `Candidate`。**这条是现有规则会误杀的场景，也是加 `fault_kind` 的全部意义。**

### 9.3 第三意见（Phase 2，需单独签字）

要真正区分"模型错"与"库错"，需要第三个独立裁判：

1. harness 在 `FAIO_TRACE=<path>` 下把 op 序列写成 JSON（`OpTrace`）。
2. `OracleModel`（共享、版本化、人工审过）在 faio-agents 里重放同一序列，得到期望状态。
3. 比较三方：`library_state` / `harness_model_state` / `oracle_state`。
   - oracle == library → `ModelFault`
   - oracle == harness → `LibraryContract`
   - oracle 与两者都不同 → `Inconclusive`（oracle 自己错了，需要修 oracle）

**Phase 2 的前提**：Phase 1 的 `Attributor` 在 10 条标注样本上 precision ≥ 80%；否则先修规则，不要上第三意见（否则只是把 LLM 的错误换成 oracle 的错误）。

---

## 10. 与 triage / findings 的关系

- `triage()` 的 **verdict 不变**（HarnessError / LibraryBug / Flaky / Candidate / Unclassified），避免动 `findings.rs` 的 15 字段门。
- 新增 `Triage.fault_kind: Option<FaultKind>`（serde default），只做解释与统计，不参与 headline 计数。
- `CrashEvidence.attribution` 是唯一归因事实源；`triage_slot` 不再自己拼理由。
- `findings` 本阶段不动；P-gate 阶段再加 `gate_key` 必填（`Confirmed` 必须来自 `Admitted` 的 harness）。

---

## 11. 验收测试矩阵

| # | 类型 | 用例 | 期望 |
|---|---|---|---|
| 1 | unit | body 用 `data[i]` 解码、无 `fn harness` | `ProtocolRejected`，错误信息给出 body 契约 |
| 2 | unit | body 在注释里写 `Unstructured` 但实际用 `data` | 编译失败（拿不到 `data`），不是"通过" |
| 3 | unit | 同一 `ArtifactKey` 重复 `admit` | 返回缓存，不重跑；key 变则重跑 |
| 4 | unit | 归因 10 条 fixture（5 decode / 3 model / 2 library） | `fault_kind` 全对 |
| 5 | unit | `model` 参数与库调用参数一致、独立参考实现一致 | `LibraryContract` → `Candidate`，不是 HarnessError |
| 6 | integration | 构造一个 exec<100 就崩的 harness | fast smoke 45s 内 quarantine，轮末 `measured` 仍来自其他槽 |
| 7 | integration | 空 corpus 300s 内 `new_units=0` | `NoExploration` 软失败，可 promote，报告标注 |
| 8 | integration | 用 bash 写文件 + bash 编译，绕过工具链 | `admit` 仍能拦下（读磁盘产物+真实 smoke） |
| 9 | regression | head5 的 0001 / 0002 源码 | 分别判 `DecodeFault` / `ModelFault` |
| 10 | audit | `FAIO_GATE=off` 跑一轮 | `manifest.gate_disabled=true`，该轮不进 P-gate |
| 11 | audit | `gate/<id>.json` 与 `round_report` 的引用 sha | 一致；不一致则报告失败 |

---

## 12. 治理与回滚

- **关闭**：`FAIO_GATE=off` 恢复旧行为；`manifest` 与 `round_report` 写 `gate_disabled=true`；该轮不得作为 P-gate 证据。
- **隔离**：被拒 harness 进 `quarantine/<id>/`（源码+报告+crash 输入），**不删除**；下一轮 Harness agent 的 prompt 带上 quarantine 报告。
- **提升**：`ff gate promote <id> --reason "..."` 必须人工执行，写 `gate/<id>.promote.json`（谁、何时、理由），并在报告里标 `promoted=true`。
- **回滚粒度**：新增 `crates/faio-agents/src/gate*` + 三处接线；不改 schema 的必填字段；`gate/` 是新增目录，删除即可回到旧行为（但会留下 campaign 未闸门的审计空缺）。

---

## 13. 文件变更清单（计划，本轮未执行）

- `[NEW]` `crates/faio-agents/src/gate.rs`：`ArtifactKey` / `GateReport` / `HarnessGate` / 状态机 / 缓存。
- `[NEW]` `crates/faio-agents/src/gate/protocol.rs`：wrapper 形状检查 + Legacy 识别。
- `[NEW]` `crates/faio-agents/src/gate/smoke.rs`：`SmokeRunner`（复用 `CommandRunner`，进程组回收沿用 faio-exec 约定）。
- `[NEW]` `crates/faio-agents/src/gate/attrib.rs`：机械规则 + `Attributor` 缝（LLM 实现放 P1）。
- `[MODIFY]` `crates/faio-agents/src/tool_rust.rs`：wrapper 生成；编译成功后 `fast_check`；错误回灌 gate 报告。
- `[MODIFY]` `crates/faio-agents/src/orchestrator.rs`：`admit_all`；`build_plans(admitted)`；per-harness corpus 回灌。
- `[MODIFY]` `crates/faio-agents/src/campaign.rs`：`CampaignPlan.gate_key`。
- `[MODIFY]` `crates/faio-agents/src/triage.rs`：`CrashEvidence.attribution`、`Triage.fault_kind`。
- `[MODIFY]` `crates/faio-agents/src/tool.rs`：写路径 advisory 协议检查。
- `[NEW]` `docs/p0a-harness-gate-contract.md`：本文。
- `[DO NOT TOUCH]` `faio-store` COMMIT 语义、`findings.rs` 15 字段门、K 归因表格式、`campaign_set` 的 plateau 逻辑。

---

## 14. 需要你签字的 3 个决策

| # | 决策 | 选项 | 我的建议 |
|---|---|---|---|
| A | 协议闸形态 | ① wrapper（工具拥有 `fuzz_target!`，agent 只写 `fn harness`） ② 文本检查 | **①**；Legacy 只作过渡，且不进 P-gate |
| B | Smoke 阈值 | ① fast 45s/1e5 + full 300s/1e6 + `new_units>=1`（软） ② 只做 full 300s | **①**；fast 在会话内给反馈，full 在轮首做权威判定 |
| C | 第三意见（Phase 2） | ① 现在做 ② 等 10 条标注样本 precision≥80% 再做 | **②**；否则只是把 LLM 的错误换成 oracle 的错误 |

---

## 15. 红队：这个设计会怎么坏

1. **wrapper 改变 agent 心智模型**：模型仍写 `fuzz_target!` → 编译错误循环。→ 工具错误信息必须给"正确 body 模板 + 一个最小示例"；prompt 同步改；Legacy 兜底。
2. **full smoke 把轮次拉长**：300s × K 槽，串行会拖 15 分钟。→ 槽位并行 smoke（每槽 1 核，32 核富余）；fast 在编译工具里先挡掉大部分。
3. **`NoExploration` 误杀**：合法但"空 corpus 不增长"的 harness 被隔离。→ 软失败 + 人工 promote；以 `full-seeded` 为准。
4. **归因仍依赖 LLM**：ModelFault vs LibraryContract 的边界可能被幻觉带偏。→ 先 10 条标注校准；证据字段缺失直接 `Inconclusive`；前 10 个 candidate 必须人工签字。
5. **key 失效过频**：种子一变就重跑 full smoke。→ 拆 key：协议+二进制一个 key，smoke 一个 key；seed 变化只重跑 seeded 段。
6. **`build_plans(admitted)` 改动波及 faio-cli**：`CampaignPlan` 新增字段会改两个构造点。→ 用 `#[serde(default)]` 不适用（非 serde）；实现时同步改 `campaign_runner.rs` 与测试构造器。

---

## 16. 最小可评审切片（建议先合这个）

如果不想一次改完，按这个顺序合，每步都能独立回滚：

1. `GateReport` + `gate/<id>.json` + `build_plans(admitted)`（只做"准入白名单"，不做 smoke）。
2. `fast_check`（协议 + 45s 空跑）接进 `compile_and_check_harness`。
3. `admit`（full smoke）接进 `run_campaign_set`。
4. `Attributor` 机械规则 + `fault_kind` 进 `triage`。
5. Phase 2 另开评审。

这样第 1 步就能修掉"`ready` 被丢弃、Dropped 槽可能被重新计划"的现存 bug，且不改变任何 harness 的写法。
