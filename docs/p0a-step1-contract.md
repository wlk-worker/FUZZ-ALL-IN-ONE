# P0-A 第 1 步：准入白名单 — 函数级契约（评审稿）

> 签字决策：**A1 / B1 / C2**。本文只覆盖**第 1 步**：准入白名单 + `gate/<id>.json` + 策略面（B1 阈值 + 软/硬语义）。
> **不改 harness 写法**（wrapper 是第 2 步）；不改 `findings` 15 字段门；不改 `triage` verdict；不改 `campaign_set` plateau。
> 仓库：`/home/wlk/fuzz-all-in-one`，HEAD `1d540df`。本文不含实现。

---

## 0. 第 1 步的完成定义

1. `build_plans` 只接受 `admitted: &[String]`，不再自己遍历 `harnesses/`。
2. `gate/<id>.json` 成为准入的唯一凭据；缺文件→重签发，坏文件→隔离后重签发，旧 key→进 history。
3. `Dropped`（`repair_failures >= max`）在 `admit_all` 处被显式排除，并覆写 gate 文件为 `quarantined`。
4. corpus 只从**上一轮同 harness** 的 `fuzzers/fuzzer_<id>/corpus` 回灌；全局 `corpus_merged` 默认不读。
5. `faio campaign-set` 与 `agent-round` 走同一个 `admit_all`，没有第二个准入实现。
6. B1 策略可配置：`fast` 永远软失败（不改 `admitted`），`full` 才做权威判定（第 3 步启用）。

**第 1 步不做**：fast/full smoke 的权威拒绝、`fault_kind` 归因、wrapper、`CampaignPlan` 之外的 schema 变更、`findings.gate_key`。

---

## 1. `GateReport` 数据模型与 schema

```rust
// crates/faio-agents/src/gate.rs
pub const GATE_SCHEMA_VERSION: u32 = 1;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactKey {
    pub id: String,
    pub source_sha256: String,    // <out>/harnesses/harness_<id>.rs
    pub binary_sha256: String,    // <src>/fuzz/target/.../release/harness_<id>
    pub seeds_sha256: String,     // seeds/accepted.json 的 sha256；缺失写 "none"
    pub protocol_version: ProtocolVersion, // Legacy | V1 | Unknown
    pub policy_hash: String,      // AdmissionPolicy 的规范化 sha256
}

impl ArtifactKey {
    /// 规范化 JSON（字段顺序固定）后的 sha256，64 hex。
    pub fn hash(&self) -> String;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProtocolVersion { Legacy, V1, Unknown }

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum GateStage {
    Written,          // 有源码，未编译
    Compiled,         // 二进制新于源码
    Admitted,         // 可进 campaign
    Quarantined,      // 不可进 campaign（缺二进制/旧二进制/Dropped/full 拒绝）
    Ungated,          // FAIO_GATE=off
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SmokeReport {
    pub mode: String,             // "empty" | "seeded"
    pub duration_s: u64,
    pub execs: Option<u64>,       // None = 没测到，不是 0
    pub exec_per_s: Option<u64>,
    pub new_units: Option<u64>,
    pub corpus_files: u64,
    pub crashes: u64,
    pub stats_present: bool,
    pub timed_out: bool,
    pub exit: i32,
    pub orphan_killed: bool,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct SmokeSet {
    pub fast: Option<SmokeReport>,
    pub full_empty: Option<SmokeReport>,   // 第 3 步
    pub full_seeded: Option<SmokeReport>,  // 第 3 步
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct GateReport {
    pub schema_version: u32,      // = 1
    pub tool_version: String,     // CARGO_PKG_VERSION + git short
    pub key: ArtifactKey,
    pub stage: GateStage,
    pub admitted: bool,
    /// 受控词表，见 §1.2；写字符串便于 grep/审计。
    pub admit_reason: String,
    /// fast 软失败的标签（排序后写，保证可 diff）：crash/timeout/no_stats/slow/no_exploration。
    pub soft_fails: Vec<String>,
    /// 能否作为 P-gate 证据：Legacy、Ungated、人工 promote 一律 false。
    pub evidence_eligible: bool,
    pub legacy: bool,
    pub protocol: ProtocolVerdict,
    pub smoke: SmokeSet,
    /// 第 4 步填；第 1 步恒为 None（字段先占位，避免 schema 迁移）。
    pub attribution: Option<Attribution>,
    pub fault_kind: Option<FaultKind>,   // 与 attribution.kind 必须一致（非 None 时）
    pub created_at_unix: u64,
    pub updated_at_unix: u64,
    pub recovered_from_corrupt: bool,
}
```

### 1.1 落盘布局

```
<out>/gate/
├── <id>.json                 # 当前凭据（唯一读取源）
├── <id>.md                   # 人读摘要（从 json 渲染，不反向解析）
├── history/<key16>.json      # 旧 key 的完整报告
├── <id>.corrupt.<unix>       # 解析失败的原文件（不删除）
└── <id>.future.<unix>        # schema_version > 当前版本
```

- `<out>` 是 `Environment::root()`：`agent-round`/`campaign` 的轮目录（`rN`），`campaign-set` 的 `--out`。
- **gate 文件按轮存放，禁止跨轮复制**；r2 复用精英 harness 时重新 `admit`（证据属于新轮）。
- `gate/` 由 `GateStore::save` 惰性 `create_dir_all`，不进 `Environment::ensure_layout`。

### 1.2 `admit_reason` 词表

| 值 | stage | admitted | 含义 |
|---|---|---|---|
| `structural_ok` | Admitted | true | 源码+二进制+sha 齐全 |
| `legacy_admitted` | Admitted | true | `fuzz_target!` 旧写法，`evidence_eligible=false` |
| `gate_disabled` | Ungated | true | `FAIO_GATE=off`，`evidence_eligible=false` |
| `fast_soft_fail` | Admitted | true | 见 `soft_fails`；**第 1 步唯一允许的"失败但放行"** |
| `missing_source` | Quarantined | false | `harnesses/harness_<id>.rs` 不存在 |
| `missing_binary` | Quarantined | false | 编译产物不存在 |
| `stale_binary` | Quarantined | false | 二进制 mtime < 源码 mtime |
| `dropped_repair_failures` | Quarantined | false | `repair_failures >= max` |
| `full_rejected` | Quarantined | false | 第 3 步 full smoke 权威拒绝 |
| `promoted` | Admitted | true | 人工提升，`evidence_eligible=false` |

`soft_fails` 与 `admit_reason` 的关系：`admit_reason=fast_soft_fail` 时 `soft_fails` 非空；`soft_fails` 为空时不得写这个 reason（单测覆盖）。

---

## 2. 读写、幂等、失效、损坏

```rust
pub struct GateStore { root: PathBuf }

pub enum LoadResult {
    Ok(GateReport),
    Missing,
    Corrupt { moved_to: PathBuf },
    FutureSchema { moved_to: PathBuf },
}

impl GateStore {
    pub fn load(&self, id: &str) -> LoadResult;
    pub fn save(&self, r: &GateReport) -> Result<(), GateError>;   // tmp + rename
    pub fn archive(&self, r: &GateReport) -> Result<(), GateError>; // history/<key16>.json
}
```

| 场景 | 行为 |
|---|---|
| 文件不存在 | `admit` 计算 key → 写新报告（`recovered_from_corrupt=false`） |
| 文件存在且 `key.hash()` 相等 | **直接返回缓存**；不重跑 probe，不改 `created_at` |
| 文件存在但 key 不等 | `archive()` 旧报告 → 写新报告 |
| JSON 解析失败/必填字段缺失 | 原文件改名 `corrupt.<unix>`；按 Missing 处理；新报告 `recovered_from_corrupt=true` |
| `schema_version > GATE_SCHEMA_VERSION` | 改名 `future.<unix>`；按 Missing 处理（降级安全） |
| `schema_version < 当前` | 视为 Missing，重写当前版本（不读旧字段） |
| 写失败（磁盘满/权限） | `admit` 返回 `GateError::Io`；**该槽不得进入 campaign**（宁缺勿假） |

**幂等键**：`ArtifactKey.hash()` = sha256(规范化 JSON)。任何一项变化都换 key：源码、二进制、`seeds/accepted.json`、协议版本、策略 hash。切换 `FAIO_GATE_PROBE` 会换 `policy_hash` → 全部重签发；CI 用 `FAIO_GATE_PROBE=off` 时 gate 文件与产品目录互不影响（目录不同）。

---

## 3. 函数级改动清单

### 3.1 新增 `crates/faio-agents/src/gate.rs`

| 项 | 签名 | 行为 |
|---|---|---|
| `ArtifactKey::hash` | `fn(&self) -> String` | 规范化 JSON 的 sha256 |
| `AdmissionPolicy::from_env` | `fn() -> AdmissionPolicy` | 读 §7 的 env；非法值回落默认并 `tracing::warn` |
| `AdmissionPolicy::hash` | `fn(&self) -> String` | 规范化 JSON 的 sha256，进 `ArtifactKey` |
| `Gate::new` | `fn(env: Environment, runner: Arc<dyn CommandRunner>, policy: AdmissionPolicy) -> Self` | 无 IO |
| `Gate::admit` | `async fn(&self, id: &str) -> Result<GateReport, GateError>` | 见 §2；`probe=off` 时只做结构检查 |
| `Gate::admit_all` | `async fn(&self, ready: &[String], dropped: &[String]) -> (Vec<String>, Vec<GateReport>)` | 返回 admitted ids + 全部报告（含 quarantine） |
| `Gate::fast_probe` | `async fn(&self, id, bin, corpus, artifacts, log_dir) -> SmokeReport` | 第 1 步实现为空输入 45s；**只写标签，不改 admitted** |
| `Gate::verify_plan` | `fn(plan: &CampaignPlan, root: &Path) -> Result<(), String>` | 校验 gate 文件存在、key 的 id 与 binary_sha 与 plan 一致；不一致返回可读原因 |
| `GateStore::load/save/archive` | 见 §2 | 原子写、corrupt/future 隔离 |

### 3.2 `crates/faio-agents/src/orchestrator.rs`

| 函数 | 现状 | 改为 |
|---|---|---|
| `compile_sweep` (:984) | `async fn(&self) -> (Vec<String>, Vec<(String,String)>)` | `async fn(&self) -> SweepOutcome`；`dropped` 从 `repair_failures >= policy.max_repair_failures` 显式列出（不再只 `tracing::warn` 后 `continue`） |
| `seed_pass` (:1485) | `async fn(&self)`；遍历 `harnesses/` 全部 | `async fn(&self, candidates: &[String])`；只对候选跑 seed×harness 矩阵 |
| `admit_all`（新） | — | `async fn(&self, sweep: &SweepOutcome) -> (Vec<String>, Vec<GateReport>)`；`dropped` 写 `quarantined` 报告 |
| `build_plans` (:1187) | `fn(&self) -> Vec<CampaignPlan>`；遍历 `list_harness_ids` | `fn(&self, admitted: &[String]) -> Vec<CampaignPlan>`；**只遍历 admitted**；保留 fresh 二次校验（防御） |
| `build_plans` corpus 块 (:1232–1236) | 读全局 `corpus_merged` | 调 `corpus_source(id)`（§4）；`gate_key` 填入 plan |
| `run_campaign_set` (:1551) | `compile_sweep` → 丢 `ready` → `seed_pass` → `build_plans()` | 见 §5 的顺序；`repair` 成功后补 `admit` |
| `RoundReport` (:120–149) | 无 gate 字段 | 加 `gate: Vec<(String,String)>`、`gate_disabled: bool`、`gate_conflicts: usize`；`render()` 加三行（§6） |
| `repair` 块 (:1627–1657) | 直接 `results.push(CampaignResult{...})` | `repairer.repair` 成功后先 `gate.admit(rep.harness_id)`；`!admitted` 则跳过并记 `gate_reason` |

### 3.3 `crates/faio-agents/src/campaign.rs`

```rust
pub struct CampaignPlan { /* 现有字段 */ pub gate_key: String }
pub struct CampaignResult { /* 现有字段 */ pub gate_reason: Option<String> }
```

- `CampaignPlan` 只有 1 个构造点（`orchestrator.rs:1272`）。
- `CampaignResult` 有 10 个字面量构造点（`orchestrator.rs:1641/2125/2142`、`campaign.rs:237/252`、`campaign_runner.rs:102`、`campaign_cmd.rs:208/232` 等），机械补 `gate_reason: None`；修复块补实际原因。

### 3.4 `crates/faio-cli/src/campaign_runner.rs`

`run_set` 现在有两件事：G1 空输入探针 + 转 `CampaignSpec`。

| 改动 | 规则 |
|---|---|
| 前置 `gate::verify_plan` | 每个 plan 先校验；失败 → 生成 `CampaignResult { state: SpawnFailed, gate_reason: Some("gate-key-mismatch"), .. }`，不进 specs |
| 保留 20s 空输入探针 | **只对"崩在 harness 源码内"硬拒**（`gate_reason="early-crash-in-harness"`）；**超时/慢不再拒**，记 `gate_reason=Some("slow-or-hang")` 后放行 |
| 与 gate 冲突 | gate 说 admitted、探针说 early-crash → 记 `gate_conflicts += 1`，仍以探针为准（执行期安全优先），报告可见 |

> 这解决了"慢 harness 被误杀"：20s 超时从 hard reject 改为 warn+放行；真正的 hang 由 libFuzzer 的 `-timeout`（默认 25s）在 campaign 里变成 crash artifact，走 triage。

### 3.5 `crates/faio-cli/src/campaign_cmd.rs`（`faio campaign-set`）

| 改动 | 规则 |
|---|---|
| 编译后准入 | `let (admitted, _) = gate::admit_all(&compiled, &[]).await;` 只对 admitted 建 spec |
| `--base-corpus` 默认 | `None` → 每 harness 自己的 `fuzzers/fuzzer_<id>/corpus`（若存在）；显式传入仍覆盖（文档标注"全局语料，慎用"） |
| 轮末合并 | 写 `corpus_merged/<id>/` 子目录；**不再写/读扁平 `corpus_merged/`** |

### 3.6 `crates/faio-cli/src/campaign_driver.rs`

- 启动 rN 时把 `prev_round: Some(<base>/r(N-1))` 传给 Orchestrator 配置（新字段 `corpus_prev_round: Option<PathBuf>`）；不改 guidance 前递逻辑。

### 3.7 `crates/faio-cli/src/main.rs`

- `agent-round` 命令构造 Orchestrator 时注入 `Gate::new(env, runner, AdmissionPolicy::from_env())`；不加 CLI 参数（env 足够）。

---

## 4. corpus 回灌规则

```rust
fn corpus_source(&self, id: &str) -> Option<PathBuf> {
    // 1) 上一轮同 harness（唯一默认来源）
    if let Some(prev) = &self.corpus_prev_round {
        let p = prev.join("fuzzers").join(format!("fuzzer_{id}")).join("corpus");
        if p.is_dir() { return Some(p); }
    }
    None
}
```

| 场景 | 行为 |
|---|---|
| r2+，`prev_round/r1/fuzzers/fuzzer_0001/corpus` 存在 | 复制进 `r2/fuzzers/fuzzer_0001/corpus`（同 harness） |
| 同 harness 上轮 corpus 不存在 | **不回灌**；只灌 `seeds/accepted.json[id]` 的种子 |
| 全局 `corpus_merged/` 存在 | **默认忽略**；`tracing::warn` 一次，报告记 `legacy_corpus_ignored=true` |
| `FAIO_LEGACY_CORPUS=1` | 允许读扁平 `corpus_merged/`（一次性迁移），报告记 `legacy_corpus=true`，`evidence_eligible` 不变但 P-gate 报告标注 |
| `campaign-set --base-corpus` 显式指定 | 按指定目录复制（覆盖默认），报告记 `base_corpus=explicit` |

**为什么禁止全局并集**：0001/0002 的种子互崩已经证明跨协议污染；corpus 并集是同一问题的放大版。归因也要求"这个新分支是谁跑出来的"可回答。

---

## 5. `run_campaign_set` 新顺序（唯一合法顺序）

```
compile_sweep()                     -> SweepOutcome { ready, failed, dropped }
seed_pass(&ready)                   -> seeds/accepted.json（必须在 admit 前，key 才稳定）
admit_all(&sweep)                   -> (admitted, reports)；dropped 写 quarantined
build_plans(&admitted)              -> Vec<CampaignPlan>（含 gate_key）
runner.run_set(plans)               -> run_set 先 verify_plan
0 measured -> triage -> repair      -> repair 成功后 admit(id) 才 push CampaignResult
```

**顺序约束（单测锁定）**：

- `seed_pass` 必须在 `admit_all` 之前：否则 `ArtifactKey.seeds_sha256` 记录的是上一轮的 accepted.json，campaign 用的却是新种子 → key 与事实不符。
- `admit_all` 必须在 `build_plans` 之前：`build_plans` 不接收未准入 id。
- `repair` 产物必须重新 `admit`：repair 改源码 → 新 key；不复用旧报告。

---

## 6. `round_report` 新增行（消费口径）

```
gate: 0001=admitted(structural_ok), 0002=quarantined(stale_binary)
gate_disabled=false
gate_conflicts=0
```

- `gate:` 每个 admitted/quarantined 槽一行内逗号分隔；`dropped` 以 `quarantined(dropped_repair_failures)` 出现。
- `gate_conflicts` 只统计 `run_set` 探针与 gate 结论相反的次数。
- 现有 `slot_status:` / `triage:` / `attribution` 行不变，`campaign_driver` 的解析不受影响（它按 key 前缀读）。

---

## 7. B1 策略面：阈值、软/硬语义、慢 harness

| env | 默认 | 作用 | 硬/软 |
|---|---|---|---|
| `FAIO_GATE` | `on` | `off` → 全部 `Ungated`，`evidence_eligible=false` | 硬开关 |
| `FAIO_GATE_PROBE` | `fast` | `off` / `fast` / `full`（full 第 3 步才生效） | — |
| `FAIO_GATE_FAST_SECS` | `45` | fast 空输入时长 | 软 |
| `FAIO_GATE_FAST_MIN_EXECS` | `100000` | 低于此值只记 `slow`/`no_stats` | **软** |
| `FAIO_GATE_SLOW_EPS` | `100` | `exec_per_s` 低于此值记 `slow` | **软** |
| `FAIO_GATE_PROBE_GRACE_S` | `60` | probe 硬超时 = fast_secs + grace | 硬（只杀 probe） |
| `FAIO_GATE_ALLOW_LEGACY` | `1` | 允许旧 `fuzz_target!`，`evidence_eligible=false` | 硬（可关） |
| `FAIO_GATE_MAX_REPAIR_FAILURES` | `3` | Dropped 阈值 | 硬 |
| `FAIO_LEGACY_CORPUS` | `0` | 允许读扁平 `corpus_merged` | 硬（可开） |
| `FAIO_GATE_FULL_MIN_EXECS` | `1000000` | 第 3 步 full 的**权威**下限 | 硬（第 3 步） |

**慢 harness 不被误杀的三条保证**

1. fast 的 `execs < floor` / `exec_per_s < slow_eps` / probe 超时，**只写 `soft_fails`，不改 `admitted`**。
2. `run_set` 的 20s 空输入探针**只在崩在 harness 源码内时硬拒**；超时/慢改为 `gate_reason=slow-or-hang` 放行。
3. 真正的"卡死"交给 campaign：libFuzzer `-timeout` 会把 hang 变成 crash artifact，进入 triage；而不是在准入处用 20s 误判。

**只有 full（第 3 步）才允许置 `admitted=false`**，且只对：`crashes>0`（崩在 harness 源码）、`stats_present=false` 且 `execs` 无、`orphan_killed=true` 仍有残留。`full` 也不按速率拒绝。

---

## 8. 与现有机制的边界（明确不动）

| 机制 | 第 1 步 | 理由 |
|---|---|---|
| `findings.rs` 15 字段门 | **不动**；不加 `gate_key` | P-gate 阶段再加；避免把准入和 finding 定义耦合 |
| `triage()` 签名/verdict | **不动**；`CrashEvidence` 不加字段 | `fault_kind` 是第 4 步；第 1 步 `GateReport.fault_kind=None` |
| `seeds/accepted.json` schema | **不动**；只读 + 哈希 | seed 矩阵语义保持不变 |
| `panic_table` / `panic_sites.md` | **不动** | — |
| `campaign_set` 的 plateau/corpus 合并 | **不动** | 第 1 步只改回灌来源，不改 plateau |
| `K 归因表` 格式 | **不动**；新增 `gate:` 行不替换 | 兼容现有报告解析 |
| `harness` 写法 / prompt | **不动**（wrapper 第 2 步） | Legacy 放行但 `evidence_eligible=false` |
| `compile_and_check_harness` | **不动**（第 1 步不加快闸） | fast probe 在 `admit`，不在编译工具 |

---

## 9. 单测清单

| # | 模块 / 测试名 | 构造 | 断言 |
|---|---|---|---|
| 1 | `gate::tests::admit_filters_ready` | ready=[0001,0002]，0002 无二进制 | admitted=[0001]；0002 报告 `missing_binary` |
| 2 | `gate::tests::dropped_never_admitted` | `repair_failures[0007]=3`，fresh 二进制 + 旧 admitted 文件 | admitted 不含 0007；gate 文件被覆写为 `quarantined(dropped_repair_failures)` |
| 3 | `gate::tests::missing_gate_file_created` | 无 `gate/` 目录 | `admit` 建目录并写 `schema_version=1` |
| 4 | `gate::tests::corrupt_gate_recovered` | 写 `{oops` | `.corrupt.<ts>` 存在；新报告 `recovered_from_corrupt=true`；仍 admitted |
| 5 | `gate::tests::future_schema_ignored` | `schema_version=99` | 改名 `.future`；按 Missing 重写 v1 |
| 6 | `gate::tests::same_key_idempotent` | 连续两次 `admit` | `created_at` 不变；只写一次（用 mtime/写计数） |
| 7 | `gate::tests::source_change_invalidates` | 改 harness 源码 | 新 key；旧报告进 `history/<key16>.json` |
| 8 | `gate::tests::legacy_not_evidence` | body 含 `fuzz_target!` | `legacy=true`、`evidence_eligible=false`、仍 admitted |
| 9 | `gate::tests::fast_soft_fail_admits` | fake probe 返回 crash | `admitted=true`、`admit_reason=fast_soft_fail`、`soft_fails=["crash"]` |
| 10 | `gate::tests::slow_harness_labeled` | probe `exec_per_s=10`、`timed_out=true` | admitted 仍 true；`soft_fails` 含 `slow`/`timeout` |
| 11 | `gate::tests::gate_off_ungated` | `FAIO_GATE=off` | 全部 `Ungated`、`evidence_eligible=false`、报告 `gate_disabled=true` |
| 12 | `orchestrator::tests::build_plans_only_admitted` | harnesses 有 0001/0002，admitted=[0001] | plans.len()==1 |
| 13 | `orchestrator::tests::build_plans_excludes_dropped` | 0007 有 fresh 二进制 + admitted 文件，`repair_failures=3` | plans 不含 0007 |
| 14 | `orchestrator::tests::corpus_prev_round_same_harness` | r1/fuzzer_0001/corpus 有 A；r1/fuzzer_0002/corpus 有 B | r2 的 0001 corpus 只含 A |
| 15 | `orchestrator::tests::corpus_merged_ignored` | 扁平 `corpus_merged/` 有 A | 0002 corpus 不含 A；报告 `legacy_corpus_ignored=true` |
| 16 | `orchestrator::tests::seed_pass_before_admit` | fake agent 记录调用序 | 顺序 = compile_sweep → seed_pass → admit_all → build_plans |
| 17 | `orchestrator::tests::repair_requires_admission` | repair 返回 measured，但 admit 拒绝 | 不 push measured；`gate_reason` 有值 |
| 18 | `orchestrator::tests::round_report_renders_gate` | 报告含 1 admitted + 1 quarantined | 渲染含 `gate:`/`gate_disabled=`/`gate_conflicts=` 三行 |
| 19 | `campaign::tests::plan_has_gate_key` | `build_plans` 产物 | `gate_key` 长度 64 hex，且与 gate 文件一致 |
| 20 | `campaign_runner::tests::gate_key_mismatch` | 改 plan.binary 的 sha | 该槽 `SpawnFailed` + `gate_reason=gate-key-mismatch`，其余照跑 |
| 21 | `campaign_runner::tests::slow_probe_not_rejected` | 20s 探针超时 | 不拒；`gate_reason=slow-or-hang` |
| 22 | `campaign_cmd::tests::campaign_set_filters_by_gate` | 2 个 harness，1 个 quarantined | 只跑 1 个；`admission.md` 有记录 |
| 23 | `gate::tests::schema_v1_roundtrip` | serde 序列化→反序列化 | 字段全等；`fault_kind=None` |

**CI 约定**：单测一律 `FAIO_GATE_PROBE=off`（避免 45s 真跑）；probe 行为用 fake `SmokeRunner` 覆盖。

---

## 10. 回滚点与验收命令

| 步 | 内容 | 回滚 | 验收 |
|---|---|---|---|
| 1a | `gate.rs`（schema/store/policy）+ `build_plans(admitted)` | 删 `gate.rs`，恢复旧 `build_plans` 签名 | `cargo test -p faio-agents gate::` + `cargo test -p faio-agents orchestrator::tests::build_plans` |
| 1b | `compile_sweep` 返回 `SweepOutcome` + `admit_all` 接线 + repair 补 admit | 恢复 `compile_sweep` 元组与 `run_campaign_set` 旧序 | `cargo test -p faio-agents orchestrator::tests::` |
| 1c | corpus 规则（`corpus_source` + 禁止全局） | 恢复 `build_plans` 的 `corpus_merged` 块 | 单测 #14/#15 |
| 1d | `campaign-set` 过滤 + `round_report` 三行 | 恢复 `campaign_cmd` 循环与 `RoundReport` 旧字段 | `cargo test -p faio-cli campaign_` + 单测 #18/#22 |
| 全局 | `FAIO_GATE=off` 运行期熔断 | 无需回滚 | `FAIO_GATE=off cargo test --workspace` 全绿 |

**总验收**：

```bash
cargo test -p faio-agents gate::
cargo test -p faio-agents orchestrator::tests::
cargo test -p faio-cli campaign_runner::
cargo test -p faio-cli campaign_cmd::
cargo test --workspace
```

**手工验收（1 轮，不花 LLM 钱）**：

```bash
# 用 campaign-set 验证：2 个 harness，1 个故意删掉二进制
target/debug/faio campaign-set --src ~/targets/tinyvec-accept --out /tmp/gate-smoke \
  --slices 1 --slice-secs 30
# 检查：/tmp/gate-smoke/gate/*.json；admission.md 只列 quarantined；corpus 不跨 harness
```

---

## 11. 风险与对策

| 风险 | 对策 |
|---|---|
| `CampaignResult` 加字段波及 10 处构造 | 机械补 `gate_reason: None`；编译器兜底；单独一个 commit |
| `CampaignPlan` 加字段破坏 faio-cli 测试 | 只有 1 个构造点；先改构造点再改消费方 |
| `run_set` 探针与 gate 结论冲突 | 记录 `gate_conflicts`；执行期以探针为准（安全），准入期以 gate 为准（策略） |
| `seed_pass` 前移导致 pre-campaign 更慢 | 它本来就在 campaign 前；只多一次 `admit` 结构检查（probe=fast 时 +45s/槽，并行） |
| gate 文件与 `run.json` 双账本 | gate 只管准入，`run.json` 只管 campaign 统计；不交叉写；报告引用 key 不复制数值 |
| `policy_hash` 变化导致全量重签发 | 可接受；CI 与产品目录分离；报告显式写 `policy_hash` |
| Legacy 放行导致 `evidence_eligible=false` 的槽仍占预算 | 报告可见；第 2 步 wrapper 后默认拒绝 Legacy（`FAIO_GATE_ALLOW_LEGACY=0`） |
| 磁盘满时 gate 写失败 | `GateError::Io` → 该槽不进 campaign；宁缺勿假 |

---

## 12. 需要你确认的 3 个小决策

| # | 决策 | 选项 | 建议 |
|---|---|---|---|
| 1 | `gate/` 位置 | ① 轮目录 `<out>/gate/` ② 基目录 `<base>/gate/` 跨轮共享 | **①**；跨轮共享会让 r2 复用 r1 的证据，破坏"证据属于本轮" |
| 2 | `CampaignResult.gate_reason` | ① 新字段（改 10 处构造） ② 复用 `panic_at` 前缀 | **①**；`panic_at` 是崩溃位置，语义不能混 |
| 3 | `campaign-set` 是否纳入准入 | ① 纳入（同一 `admit_all`） ② 保持独立（调试入口） | **①**；否则"单一咽喉"被一个受支持命令绕过 |

---

## 13. 签收标准（第 1 步）

- 单测 #1–#23 全绿；`cargo test --workspace` 不减少现有通过数。
- `FAIO_GATE=off` 下全绿（熔断可用）。
- 手工验收：`campaign-set` 中 1 个 quarantined 槽不跑，`admission.md` 与 `gate/*.json` 一致。
- 报告可审计：`round_report.md` 有 `gate:`/`gate_disabled=`/`gate_conflicts=`，且与 `gate/*.json` 的 `key.hash()` 对得上。
- **不验收**：能不能挖洞（那是 P-gate）；fast/full 的权威拒绝（第 3 步）。
