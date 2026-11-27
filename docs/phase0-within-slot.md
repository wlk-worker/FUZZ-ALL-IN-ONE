# Phase 0 第二轮：槽内配对（within-slot pairing）设计

- 日期：2026-11-12
- 状态：Proposed（未实现，未跑）
- 前置结论：`audit-2` 的 Real 22.2% vs Placebo 48.7%（p=0.011）**不可签收**：分臂代理无效 + 三个完整性缺陷（见 §1/§2）。
- 相关文件：`crates/faio-agents/src/audit.rs`、`orchestrator.rs`、`tool.rs`、`scripts/audit_phase0.py`、`scripts/audit2_robust.py`

---

## 0. 结论摘要

1. **问题 1（同槽内配对）**：技术可行，但**不能只改 `audit.rs`**。必须新增"第 1 节渲染集 ≠ 方向靶点集"的显式通道，并保证 hidden 靶点**从不进入 `DirectionSpec.targets`**。三处下游都按 `targets` 工作：`patch_instruction()` 会把它写进 harness 提示词（`evolve.rs:456-490`）、`witness_gate()` 会把它变成**必调项**（`evolve.rs:1075-1105`）、`refresh_target_deltas()` 会把它算进 adherence（`orchestrator.rs:3835-4050`）。
2. **用户原案「2 真 + 1 已覆盖占位，藏 1 真」有三个硬坑**（§3.2 有对照表）：占位进了 `targets` ⇒ 下一轮 witness 要求 harness **必须调用这个已覆盖 API**（3/3 才算过）；占位若与真靶点**不同 owner** ⇒ 下一轮 `plan_direction_specs` 的单 owner 校验（`orchestrator.rs:1399-1407`）丢掉整份 guidance；"未覆盖分支 0/2、blocker=unknown"是可读出的纹理。推荐 **substitute 策略**：藏 1 真靶点，用**同 owner、同分层单元、未被任何槽占用**的另一真靶点补位，第 1 节仍是 3 个真名字。
3. **问题 2（每 token 信息量）**：槽内配对 ≈ **2.9 配对/M token**，跨槽重跑 ≈ **1.4 配对/M token**，且槽内 σ_d 预计更低。但真正的赢家是 **0-token 的可达性代理校验**——它应在付费实验之前跑，并**作为槽内配对的分层变量**，不是替代品（§5）。
4. **先修 3 个完整性缺陷**（§2）：隐蔽靶点正通过 `directions.json`、`state/audit_guidance.json`、`blockers.json`/`blocker_note` 泄漏给 agent，且审计文件在 agent 启动**之前**落盘。不修则新设计也测不出差别。
5. **一个更便宜的先验事实**：`audit-2` 的 18 个真靶点里多数是 `pub(crate)`/私有方法（如 `Image::expand_chunk`，103 个未覆盖分支，`image.rs:1029` 是 `pub(crate) fn`）。外部 harness **不能调用**它们，只能经公开包装器间接命中。这解释了 `unc` 与翻绿率反向相关（ρ=+0.59）——"难度"其实是"可调用性 + 输入构造"。---

## 1. 用 audit-2 真实数据复核"难度代理"

`audit.rs:70-84` 的 `difficulty()` 用 `(入口是否从未被合成, 未覆盖分支数)`。两个键都来自 `load_uncovered_apis()`（`orchestrator.rs:3418-3497`），后者从 **profile.json** 取 `count == 0` 与 `branches_total - branches_covered`。**这就是循环**：S1 的结果变量也是 profile，分臂变量与结果变量同源。

审计靶点的真实可见性（`~/runs/audit-2/src/src/`）：

| 靶点 | 声明 | 外部 harness 能否调用 |
|---|---|---|
| `Image::expand_chunk` | `pub(crate) fn` `image.rs:1029` | 否（owner `pub(crate) struct Image`，`image.rs:66`） |
| `Image::check_chunk_type` / `colortype` | `pub(crate) fn` `image.rs:509/520` | 否 |
| `Image::create_reader` | `fn` `image.rs:692` | 否 |
| `ReadoutLayout::*` | `pub(crate)`/`fn`，owner `pub(crate) struct` `image.rs:105` | 否 |
| `Entry::buffered_value` / `raw_value_at` | `pub(crate) fn` `ifd.rs:740/776` | 否 |
| `Entry::vec_with_capacity` / `decode_values` | `fn` `ifd.rs:847/902` | 否 |
| `Decoder::find_nth_ifd` / `read_chained_ifd` | `fn` `mod.rs:1157/1187` | 否 |
| `Decoder::variant` / `strip_count` / `image_coding_unit_layout` / `read_coding_unit_bytes` | `pub fn` `mod.rs:1323/1545/1629/1731` | 是 |
| `deinterleave_f16/f32/f64_planes` | `fn` `mod.rs:485/444/497` | 否 |
| `logluv::decode_quantized_uv` / `dequantize_24_luma` / `log16_to_y` | `fn` `logluv.rs:479/494/512` | 否 |

结论：同一批"靶点"横跨三档可达性（公开可调 / 私有但经公开包装器可达 / 私有且只有深层路径）。混在一起算翻绿率，等于在测"这批函数被公开路径顺带打到的概率"，与"引导有没有用"关系很弱。`STATUS.md:41` 记的"41 个未覆盖站点里 2 跳可达只有 12 个"是同一事实的另一面。

---

## 2. 三个必须先修的完整性缺陷

### D1：隐蔽靶点正在泄漏给 agent

`FileSandbox::resolve_read()`（`tool.rs:310-345`）允许读 **`out.root()` 之下任意路径**（`out.root()` = 轮目录 `<base>/rN`）。而：

| 泄漏点 | 位置 | 内容 | 时序 |
|---|---|---|---|
| `coverage_guidance/directions.json` | 写于 `orchestrator.rs:3711` | `specs` 全量真靶点（含 Placebo 槽真靶点） | agent 跑之前 |
| `state/audit_guidance.json` | 写于 `audit.rs:271`，调用点 `orchestrator.rs:3696-3703` | `records[].real` / `real_sites` | **enrich agent 启动之前**（`orchestrator.rs:3733`） |
| `blockers.json` + `blocker_note` | `orchestrator.rs:3546-3551`、`evolve.rs:383-418` | `blocker.target` 逐个点名 | 直接进 prompt |

后果：Placebo 臂的真实语义是"没写进第 1 节，但在同一轮目录里被点名了"。这正好解释 `audit2_robust.md` 的 S4：被"藏起来"的靶点仍有 **7/18 = 39%** 在下一轮 harness 里出现——对纯偶然来说过高。

**修法（P0）**
1. 隐蔽靶点只写 `state/audit_sealed.json`；
2. `FileSandbox` 增加 deny-list：`resolve_read`/`resolve_write` 双路拒绝 `state/audit_sealed.json`；deny 必须落在**解析后的绝对路径**上——`resolve_read` 允许 `raw` 直接是绝对路径（`tool.rs:320-322`），只按相对字符串匹配会被 `/home/.../r3/state/audit_sealed.json` 这类写法绕过；
3. `blocker_note` 与 `blockers.json` 在**分槽计划之后**生成，并剔除 hidden key；
4. `directions.json` 改写 `shown_specs`（agent 实际拿到的方向），封存件保留全量；
5. 运行时自检 `audit::find_leaks(round_root, &hidden_keys)` → `state/audit_leak_scan.json`；发现问题 `tracing::warn!` 并记录，不阻塞本轮。

### D2：难度代理与结果同源

见 §1。修法：分臂依据从 `(entry, unc)` 改为 **分层单元 + 随机化**，把可达性作为分层键而不是排序键。

### D3：位点级口径违反独立性、跨槽并集污染

- `audit2_robust.md`：ICC=0.77、deff=5.6、84 位点等效样本 ≈15；两比例 z 检验反保守。
- 命中位点被 **≥2 个 fuzzer** 同时覆盖：Real 4/10、Placebo 10/19。跨槽并集把"别的槽顺带打到"算进本槽。
- `r1.slot4` 一个槽占 Real 全部位点 27%（12/45，`Image::expand_chunk` 的 103 分支）。

修法：**分析单位从位点改为目标**；覆盖率来源优先用**该槽自己的 fuzzer** profile，并集只作敏感性分析；每目标位点仍抽样（≤12）。---

## 3. 槽内配对设计

### 3.1 估计量

设 `D_i = 1` 表示目标 i 出现在第 1 节（被"揭示"），`Y_i` 表示该目标在**下一轮**翻绿（位点比例，或"是否被调用"的 0/1）。同一槽内随机把 1 个靶点设为 `D=0`，其余为 `D=1`。

- 主估计量 `δ = E[Y | D=1] − E[Y | D=0]`，**目标为单位**，**槽为块**，跨轮 cluster bootstrap。
- 为什么随机化而不是"藏最难的那个"：只有随机化让 `δ` 在尖锐零假设下无偏；选最难会重新混入难度差——audit-2 的死因。
- 为什么这次能识别：`D` 与靶点身份无关（随机）、与难度无关（同槽内按分层单元匹配）、预算/prompt/执行层完全相同（同槽同轮）。跨槽设计里这四条全不成立。

### 3.2 三种隐藏策略（同一接口，policy 可选）

| | `decoy`（原案） | `substitute`（推荐） | `shadow`（零产品扰动） |
|---|---|---|---|
| 第 1 节内容 | 2 真 + 1 已覆盖占位 | 2 真 + 1 替换真靶点 | 3 真（原样） |
| `targets` 变化 | 变 | 变 | **不变** |
| 占位成为必调项 | **是**（witness 3/3） | 否（替换是真靶点，必调合理） | 否 |
| 下一轮单 owner 校验 | 占位必须同 owner | 替换必须同 owner | 天然满足 |
| 纹理可读性 | 有（`0/2, unknown`、无 branch 行） | 无 | 无 |
| 预算浪费 | ~1/3 靶点位 | 0 | 0 |
| hidden↔revealed 可交换性 | 最强（同一批 lineage） | 强（同 owner 同 cell） | 中（可能从未被暴露） |
| 实现量 | 复用 `placebo_targets`，最少 | 中 | 最少 |

推荐 `substitute`，`decoy`/`shadow` 留作 `FAIO_AUDIT_HIDDEN` 的取值（共用同一 `SlotPlan` 与记录格式），便于对比策略本身。

### 3.3 分层单元（Stratum）

```
cell(t) = (owner(t), reach(t), entry_reached(t), unc_bucket(t))
  reach ∈ { pub-callable, pub-owner-private-method, crate-only, private }  // P1 由 reachability.rs 给出
  entry_reached = branches_covered > 0
  unc_bucket    = 0 | 1-2 | 3-5 | 6-15 | 16-40 | 41+
```

只有同 cell 的靶点才允许互换 `D`。这直接消灭 audit-2 里 `Δunc=93` 那类配对（`expand_chunk` 103 分支 vs 10 分支，d=−0.82）。

### 3.4 算法（纯函数、确定性）

```
plan_within_slot(spec, uncovered, covered, taken, seed, policy):
  1. if spec.targets.len() < 2:            -> note="no_contrast"; shown=targets; hidden=None
  2. cells = group(spec.targets by cell(t))
  3. big   = argmax |cell|                 # 平局取 lexicographic 最小 cell
  4. hidden = argmin_{t in big} H(seed || t.key)   # 与列表顺序无关的确定性随机
  5. twin   = argmin_{t in big, t != hidden} (|Δunc|, t.key)
  6. revealed = spec.targets - {hidden}
  7. fill:
       decoy:      placebo_targets(revealed+hidden, covered ∩ owner(hidden), cursor(seed))  # want=1
       substitute: argmin_{t in uncovered, cell(t)==cell(hidden), same owner, key ∉ taken}
       shadow:     None
  8. shown = revealed ++ [fill]            # 替换品放在 hidden 原位置，渲染顺序不变
  9. if shown.len() < 3: (仅 decoy) 再补 1 个占位；仍 <3 -> note="decoy_pool_exhausted", shown=targets
 10. note 优先级: no_contrast > no_fill > ""
```

`seed = "{round}-{slot}"`；`H` 用 FNV-1a（无依赖）。**必须对 key 求哈希而不是对下标**，否则 `spec.targets` 的排序变化会改变 hidden 身份，破坏可复现性。

### 3.5 不变量（每条都有单测）

- **I1 契约**：`apply_plan` 后 `targets` 的 key 集合 == `plan.shown`；渲染出的 guidance 通过 `guidance_text_ok` 与 `guidance_matches_spec`。
- **I2 数量**：`shown.len() >= 3`（原 spec 本身 <3 时记 note 并保持原样）。
- **I3 单 owner**：`shown` 的 owner 集合 == `spec.targets` 的 owner 集合（替换品必须同 owner）。
- **I4 隐蔽**：`hidden.key ∉ shown`，且不出现在 `patch_instruction()`、`render_guidance()`、`witness_gate().hit`、`blocker_note`、`directions.json`、`state/audit_guidance.json`。
- **I5 清洗**：`decoy` 满足 `!uncovered && branches_covered>0 && blocker.is_empty() && branch_sites.is_empty()`（复用 `sanitize`，`audit.rs:164`）。
- **I6 确定性**：同输入 ⇒ 同结果；`spec.targets` 置换不影响 `hidden.key`。
- **I7 随机性**：400 个 seed 下 3 个候选各被选中频率 ∈ [0.25, 0.42]。
- **I8 不重叠**：`hidden.key`/`fill.key` 不属于任何其它槽的 `shown`（来自 `taken`）。

### 3.6 与现有四条契约的兼容性证明

| 契约 | 代码 | substitute 版为何满足 |
|---|---|---|
| 第 1 节 ≥3 个反引号名 | `session.rs:54-92` `guidance_text_ok` | `shown.len()==3`，渲染器对每个 target 输出一行 `` `key` ``；`guidance_api_names` 去重后仍 3（I1/I4 保证 key 互异） |
| 集合相等 | `orchestrator.rs:1356-1360`；两处调用 `2258-2280`、`3746-3756` | 校验对象是 `apply_plan` 后的 spec，渲染用同一 spec；`want` = `targets` keys = `shown` keys |
| 下一轮可反解/单 owner/≥3 | `orchestrator.rs:1367-1415` | 三个名字都是真 `owner::method`；I3 保证单 owner；3 ≥ 3 |
| witness 3/3 必调 | `evolve.rs:1075-1105` + `orchestrator.rs:2506-2530` | 三个都是真未覆盖靶点，要求调用合理；hidden 不在 `targets`，不计入 3/3 |

**decoy 版**只满足前两条：第 3 条要求占位同 owner（否则丢方向），第 4 条把已覆盖 API 变成必调项。这就是不推荐它的原因。---

## 4. 接口与记录格式

### 4.1 `audit.rs` 新增（旧 API 一律不动，保证可回滚）

```rust
pub const ENV_AUDIT_MODE: &str = "FAIO_AUDIT_MODE";     // off | cross-slot | within-slot
pub const ENV_AUDIT_HIDDEN: &str = "FAIO_AUDIT_HIDDEN"; // substitute | decoy | shadow

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Mode { Off, CrossSlot, WithinSlot }

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum HiddenPolicy { Substitute, Decoy, Shadow }

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Stratum {
    pub owner: String,
    pub reach: ReachClass,        // P1 接入；P0 用 Unknown
    pub entry_reached: bool,
    pub unc_bucket: &'static str,
}

#[derive(Debug, Clone)]
pub struct SlotPlan {
    pub policy: HiddenPolicy,
    pub shown: Vec<ApiId>,        // 渲染顺序
    pub revealed: Vec<ApiId>,
    pub hidden: Option<ApiId>,
    pub fill: Option<ApiId>,      // decoy 或 substitute
    pub twin: Option<String>,
    pub stratum: Option<Stratum>,
    pub seed: String,
    pub note: &'static str,
}

/// 未知值一律 fail-closed（Off + warn）：实验模式静默切换会让整轮数据失效。
pub fn mode_from(mode: Option<&str>, on: Option<&str>) -> Mode;

pub fn plan_within_slot(
    spec: &DirectionSpec,
    uncovered: &[ApiId],
    covered: &[ApiId],
    taken: &std::collections::BTreeSet<String>,
    seed: &str,
    policy: HiddenPolicy,
) -> SlotPlan;

/// 返回真正要渲染/校验的 spec（重算 fingerprint，保留 guidance 下标）。
pub fn apply_plan(spec: &DirectionSpec, plan: &SlotPlan) -> DirectionSpec;

pub fn slot_record_within(slot: usize, harness_id: &str, file: &str, plan: &SlotPlan) -> serde_json::Value;
pub fn sealed_record(round: &str, plans: &[(usize, SlotPlan)]) -> serde_json::Value;
pub fn write_sealed(root: &Path, v: &serde_json::Value) -> std::io::Result<()>;

/// 返回 (文件, 命中行片段)；用于运行时自检与单测。
pub fn find_leaks(round_root: &Path, hidden_keys: &std::collections::BTreeSet<String>) -> Vec<(String, String)>;
```

`apply_plan` 必须走 `DirectionSpec::new(direction, shown, anti_targets)` 重建（`evolve.rs:436-445`），否则 `fingerprint` 与实际靶点不一致（`fingerprint` 参与去重，`orchestrator.rs:1394-1400`）。

### 4.2 未封存记录 `<round>/state/audit_guidance.json`（agent 可读，不含隐蔽身份）

```json
{
  "mode": "ab-within-slot",
  "policy": "substitute",
  "round": "r3",
  "harness_id": "0007",
  "slots": 6,
  "revealed": 12,
  "hidden": 6,
  "sealed": "state/audit_sealed.json",
  "records": [
    {
      "slot": 1,
      "harness_id": "0007",
      "file": "harness_0002_s1_guidance.md",
      "arm": "within-slot",
      "note": "",
      "stratum": {"owner": "tiff::decoder::Decoder", "reach": "pub-callable",
                   "entry_reached": false, "unc_bucket": "1-2"},
      "revealed": ["tiff::decoder::Decoder::variant", "tiff::decoder::Decoder::strip_count"],
      "revealed_sites": ["src/decoder/mod.rs:1323:5", "src/decoder/mod.rs:1545:5"],
      "revealed_branches": [[0, 1], [1, 2]],
      "hidden_twin": "tiff::decoder::Decoder::variant",
      "hidden_sites_digest": "sha256:9f2c…",
      "exposure_fraction": 0.6667
    }
  ]
}
```

**不再写 `real`/`real_sites`**：旧字段语义包含 hidden 位点，任何忽略 `arm` 的新脚本都会把 hidden 混进"被揭示"一侧而静默出错。缺键让这类脚本**立刻报错**，这是想要的行为。

### 4.3 封存记录 `<round>/state/audit_sealed.json`（deny-list，只有分析器读）

```json
{
  "mode": "ab-within-slot",
  "policy": "substitute",
  "round": "r3",
  "records": [
    {
      "slot": 1,
      "seed": "r3-1",
      "hidden": {"key": "tiff::decoder::Decoder::find_nth_ifd",
                 "owner": "tiff::decoder::Decoder", "file": "src/decoder/mod.rs",
                 "sites": ["src/decoder/mod.rs:1157:5"],
                 "branches_covered": 0, "branches_total": 2,
                 "blocker": "Unreached/HarnessRelated", "reach": "pub-owner-private-method"},
      "revealed": [{"key": "…", "sites": ["…"], "branches_covered": 0, "branches_total": 1}],
      "fill": {"key": "tiff::decoder::Decoder::get_chunk_type", "why": "same_owner_same_cell"},
      "twin": "tiff::decoder::Decoder::variant",
      "stratum": {"…": "…"}
    }
  ]
}
```

### 4.4 `run_coverage` 接线（对应现有行号）

| 位置 | 现状 | 改为 |
|---|---|---|
| `3546-3551` | `blocker_note` + `blockers.json` **先**写 | 移到分槽计划**之后**，用 `hidden_keys` 过滤后再渲染/落盘 |
| `3554` | `specs = blocked_direction_specs(...)` | 不变（guidance 靶点来自覆盖档案，与 guidance 文本无关，见 §5.2） |
| `3612-3620` | 先算 `anti_targets`（基于 `specs`） | 改为基于 `shown_specs`（否则 hidden 会被别的槽"禁止调用"） |
| `3650-3665` | `audit_on` + `plan_arms` | `mode_from(...)`：`CrossSlot` 走原路径逐字节不变；`WithinSlot` 逐槽 `plan_within_slot` |
| `3677-3686` | `decide` + `slot_record` | `plan_within_slot` + `apply_plan` + `slot_record_within` |
| `3688-3703` | 写 `state/audit_guidance.json` | 先写 `state/audit_sealed.json`，再写未封存件 |
| `3705-3712` | `directions.json` 写 `specs` | 写 `shown_specs` |
| `3713-3716` | `render_guidance(spec)` 用 `shown_specs` | 不变 |
| `3733-3760` | enrich agent + 集合相等校验 | 不变（这是 I1 的运行时保证） |
| 新增 | — | `find_leaks()` → `state/audit_leak_scan.json` |

关键点：**`shown_specs` 是唯一被渲染与校验的对象**，hidden 只活在 `SlotPlan` 与封存件里。`patch_instruction`/`witness_gate`/`refresh_target_deltas` 三处消费者**一行都不用改**。---

## 5. 每 token 的信息量：槽内配对 vs 跨槽重跑 + 更准代理

### 5.1 成本与产出

`audit-2` r1：`tokens=2,098,551`、K=6、6 harness/6 fuzzer（`r1/round_report.md`）⇒ ≈345K tokens/槽。

| 方案 | 每轮 tokens | 每轮目标 | 配对粒度 | 配对/轮 | **配对每 M token** | 测量开销 |
|---|---|---|---|---|---|---|
| 跨槽（现状 `ab-paired`） | 2.1M | 18（9 揭示 + 9 隐藏） | 槽级 3 对 | 3 | **1.4** | 3/6 槽 guidance 完全惰性（≈1.0M tokens 只服务测量） |
| 跨槽 + 更准代理 | 2.1M | 18 | 槽级 3 对 | 3 | **1.4** | 同上（配对质量↑、数量不变） |
| **槽内配对（substitute）** | 2.1M | 18（12 揭示 + 6 隐藏） | **槽内 6 对** | 6 | **2.9** | ≈1/6 槽靶点被藏，无占位浪费 |
| 仅离线代理 | **0** | 全历史 | — | — | **∞** | — |

方差侧（`MDE ≈ 2.8·σ_d/√n`，`audit2_robust.md` 的表同式）：

| σ_d | 6 对 MDE | 12 对 | 18 对 |
|---|---|---|---|
| 0.15 | 17 pp | 12 pp | 10 pp |
| 0.30 | 34 pp | 24 pp | 20 pp |
| 0.50（目标级二值端点） | 57 pp | 40 pp | 33 pp |

槽内配对消除的是**槽间方差**：prompt 长度、槽位、owner 组、精英基底、fuzzer 抖动全部固定；剩下只有靶点间差异，被 §3.3 的分层单元 + 随机化压住。乐观估计 σ_d≈0.15，但这是待测量，不是已知量——第 1 轮的作用之一就是把它测出来。

### 5.2 为什么"无衰减"成立（重要核对）

担心：把 hidden 从 guidance 拿掉，它下一轮还会回到靶点池吗？会，且不影响设计。因为 `run_coverage` 的 guidance 靶点来自 `blocked_direction_specs(&blockers, &uncovered)`（`orchestrator.rs:3554`），**不是**从上一轮 guidance 文本反解；`plan_direction_specs`（反解 guidance 文本）只用于 **harness 派发**路径（`orchestrator.rs:2191`）。所以：

- 隐藏 ⇒ 下一轮 guidance 不写它 ⇒ 下一轮 harness 不被告知它（这就是对照）；
- 下一轮 `uncovered` 仍含它 ⇒ 它照样进某一轮某个槽的靶点池（可能被揭示，也可能再次被随机隐藏）。

**不存在"每轮吃掉一个真靶点"的衰减**（这是核对代码后排除的担心）。副作用：同一靶点可能连续两轮被隐藏，因此分析必须**按轮分块**，不能把同目标跨轮观测当独立样本。

### 5.3 代理能做什么、不能做什么

| 问题 | 可行性 | 依据 |
|---|---|---|
| 方法是否 `pub` | **已有** | `api_surface::extract`（`api_surface.rs:15-30`）+ `declared_private_methods`（`orchestrator.rs:162-215`），已用于 `reachable_spec` |
| owner 类型是否 `pub` | **可精确**：rustdoc JSON 有 `visibility`；campaign 已注入 `FAIO_RUSTDOC_JSON`（`campaign_driver.rs:735-741`） | 仍缺：类型级可见性、`pub use` 再导出、"能否被构造"（pub `new`/`open`/`from_*`/`Default`） |
| 2 跳可达（经公开包装器） | **只能启发式**：需调用图；可用"方法名出现在某个 `pub fn` 函数体内"近似（`evolve.rs:1002-1070` 的 `calls_owner_method` 已在做同类分析） | 必须离线验证准确率，不能直接当结论 |
| 预测翻绿率 | **可离线验证，0 token** | 用 audit-2/tiff-1/pltx-1 历史靶点 + 翻绿做 join |

所以代理**不是**跨槽实验的替代品：它不能回答"引导是否改变行为"（需要干预）。但它是：
1. **0-token 先验检验**：若"可达性类别"已解释大部分翻绿方差，付费实验的期望信息量骤降，决策（要不要转静态简报）可以**先做**；
2. **槽内配对的分层键**：`reach` 进 `Stratum`，才能保证 hidden 与 revealed 不是"可调 vs 不可调"（audit-2 最大混杂）；
3. **产品预过滤**：`crate-only`/`private` 靶点不该再被当作"下一轮必须打到的 API"，应改写成"经 `X → Y` 到达"的路径说明——即 `STATUS.md:41` 指向的静态简报。

### 5.4 推荐执行顺序（按每 token 信息量排序）

1. **Gate 0（0 token，半天）**：修 D1 → 实现 `reachability.rs` v1（类型/方法可见性 + 是否被 pub fn 调用）→ 用 `audit-2` 的 18 个靶点做离线回归：`reach` 对"下一轮是否被调用/翻绿"的解释力 vs `unc`/`difficulty()`。若 `reach` 已吃掉大部分方差 ⇒ 直接进 P2（简报），跳过付费实验。
2. **Gate 1（2.1M token，1 轮）**：槽内配对首轮，主读 **E1（是否被调用，机制端点）**——audit-2 里这个端点现成就有 39% vs 78% 的分离，1 轮 18 目标足以判定"引导是否被采纳"。
3. **Gate 2（再 1–2 轮）**：只有 E1 显示被采纳、E2 仍无差异时才需更多轮估 E2；每轮前用上一轮 σ_d 重算 MDE，够用就停。---

## 6. 改动清单

### P0（不修就无法测量）

| # | 文件 | 改动 | 规模 |
|---|---|---|---|
| P0-1 | `tool.rs:272-344` | `FileSandbox` 增 `sealed: &'static [&'static str]`，`resolve_read`/`resolve_write` 双路拒绝（含绝对路径分支），新增 `is_sealed()` | ~40 行 + 3 测 |
| P0-2 | `audit.rs` | 新增 §4.1 全部类型/函数；`Arm/plan_arms/decide/placebo_targets/slot_record` 保持不动 | ~260 行 + 8 测 |
| P0-3 | `orchestrator.rs:3544-3716` | 按 §4.4 接线；`blockers`/`blocker_note` 后置并过滤；`directions.json` 写 `shown_specs`；`anti_targets` 基于 `shown_specs` | ~80 行 |
| P0-4 | `orchestrator.rs:3650-3665` | `mode_from`；`CrossSlot` 分支逐字节保持现状（回归测） | ~15 行 |
| P0-5 | `scripts/audit_within_slot.py`（新） | 读未封存 + 封存 + 下一轮 per-fuzzer profile；输出 E1/E2/E3 + 配对检验 + 弃用槽清单 | ~350 行 + `--selftest` |

### P1（分层质量）

| # | 文件 | 改动 |
|---|---|---|
| P1-1 | `crates/faio-agents/src/reachability.rs`（新） | `ReachClass` + rustdoc JSON 解析（fallback 行扫描）；`classify(src, rustdoc) -> BTreeMap<String, ReachClass>` |
| P1-2 | `orchestrator.rs` | 写 `state/reachability.json`；`Stratum.reach` 接入 |
| P1-3 | `scripts/reachability_prior.py`（新） | 0-token 离线验证（Gate 0）：ROC / 分层表 / 与 `unc` 的对比 |

### P2（只有决策指向它才做）

| # | 内容 |
|---|---|
| P2-1 | 静态可达性简报：`crate-only`/`private` 靶点改写为"经 `A → B` 两跳路径 + 前置输入形状"，进 guidance 第 2 节 |
| P2-2 | guidance 靶点预过滤：`private && 无 pub 调用者` 不进靶点池（§1 的直接推论） |

---

## 7. 验收标准

### 7.1 单测（离线、无网络）

| # | 位置 | 测试名 | 断言 |
|---|---|---|---|
| T1 | `audit.rs` | `within_slot_section_one_passes_existing_contract` | `apply_plan` → `render_guidance` → `guidance_text_ok`==true；`guidance_matches_spec`==true；`guidance_api_names().len()==3` |
| T2 | `audit.rs` | `hidden_never_leaks_into_prompts` | text / `patch_instruction()` / `witness_gate().hit` / `blocker_note` 均不含 `hidden.key()` |
| T3 | `audit.rs` | `substitute_is_real_matched_and_unassigned` | `uncovered==true`、`owner==hidden.owner`、`cell(sub)==cell(hidden)`、`key ∉ taken`、`key ∉ spec.targets` |
| T4 | `audit.rs` | `hidden_choice_is_order_invariant_and_balanced` | 置换 `spec.targets` 后 `hidden.key` 不变；400 seed 下 3 候选选中率 ∈ [0.25,0.42] |
| T5 | `audit.rs` | `hidden_prefers_cell_with_twin` | 2 个 `entry_reached` + 1 virgin ⇒ hidden 来自 2-cell，twin 是另一个，`stratum` 相等 |
| T6 | `audit.rs` | `no_fill_falls_back_without_breaking_contract` | 池子不足 ⇒ `note="no_fill"`、`hidden=None`、`shown==targets`、契约仍成立 |
| T7 | `audit.rs` | `decoy_policy_marks_witness_cost` | `Decoy` 时 `witness_gate.targets_total==3`（记录"占位变必调"这一事实）；占位已 `sanitize` |
| T8 | `audit.rs` | `sealed_holds_hidden_unsealed_does_not` | 两段 JSON 序列化后 hidden key 只在封存件 |
| T9 | `audit.rs` | `find_leaks_catches_planted_key` | 临时目录埋含 key 的文件 ⇒ 命中；干净目录 ⇒ 空 |
| T10 | `audit.rs` | `mode_and_policy_parse_fail_closed` | `""`/`off` ⇒ Off；未知值 ⇒ Off；未设 mode 且 `FAIO_AUDIT_GUIDANCE=1` ⇒ CrossSlot（向后兼容） |
| T11 | `tool.rs` | `sealed_audit_file_is_not_agent_readable` | `resolve_read("state/audit_sealed.json")` 与绝对路径形式均 Err；`resolve_read("state/target_delta.json")` Ok |
| T12 | `orchestrator.rs` | `cross_slot_mode_unchanged` | `FAIO_AUDIT_MODE` 未设时 `shown_specs==specs`、`audit_slots` 字段与现状一致 |
| T13 | `orchestrator.rs` | `within_slot_round_has_no_hidden_in_round_dir` | 用现有 `disp` 装置跑一遍：`audit_guidance.json`/`directions.json`/`blockers.json` 不含 hidden key，`audit_sealed.json` 含 |
| T14 | `scripts/audit_within_slot.py --selftest` | `selftest_fixture` | 2 轮 × 2 槽固定数据：E1/E2/E3 数值、配对符号检验 p、弃用槽清单全对；不符 exit≠0 |

### 7.2 分析器验收（跑完首轮自动检查，不过则判"数据不可用"）

1. **契约**：每轮 `round_report.md` 有 `guidance_set=ok`、`guidance_restored=0`。
2. **泄漏**：`grep -r <hidden key>` 在 `<round>/` 下**只**命中 `state/audit_sealed.json`；`state/audit_leak_scan.json` 的 `leaks=[]`。
3. **形状**：每份 guidance 第 1 节恰好 3 个反引号名且都不是"已覆盖"（`branches_covered < branches_total`）；`note != ""` 的槽 ≤ 20%（否则该 crate 不适配，换 crate 或改用 decoy）。
4. **口径**：E2 同时报 `per-fuzzer` 与 `union`；两者差 >15pp 时以 `per-fuzzer` 为准并注明污染。
5. **配对完整性**：至少 80% 的槽能给出"hidden + twin 同 cell"的有效配对，否则分层写错，停跑。

### 7.3 预注册判据（跑之前定死）

| E1 Δ（被调用率，目标级） | E2 Δ（翻绿率，目标级） | 判定 | 下一步 |
|---|---|---|---|
| ≥ +25pp，符号检验 p<0.05 | ≥ +10pp | 引导同时改变行为与覆盖 | 继续投 guidance |
| ≥ +25pp | < +5pp | **注意力不是瓶颈** | 转 P2 静态可达性简报 |
| < +10pp 且 ≤ 0 | — | 引导未被采纳 | 查注入位置、fuzz 预算、采纳率 |
| 任一 | reach 分层 R² > 0.5 | 可达性主导 | 先做 P2-2 预过滤，再重复 Gate 1 |

功效：首轮 6 对、σ_d 未知；σ_d=0.3 时 MDE≈34pp，只能判"大效应/无效应"。E1 端点在 audit-2 已有 ~39pp 分离，**首轮即可对 E1 下结论**；E2 需 3 轮（18 对，MDE≈20pp @σ_d=0.3）。停止规则：第 2 轮后若 E2 的 95% CI 已稳定排除 ±5pp 之外则继续，否则停并转 P2。

---

## 8. 风险与不做的事

| 风险 | 说明 | 缓解 |
|---|---|---|
| 替换品"新面孔"偏差 | substitute 从未被暴露，可能比 hidden（lineage 幸存者）更易翻绿 ⇒ δ 被低估（保守） | 记录 `ever_exposed`（读历史封存件）；子集分析：只比"曾被暴露过"的替换品 |
| 同一靶点跨轮反复被隐藏 | 随机化允许这种序列 | 按轮分块 + cluster bootstrap；`seed` 含轮号保证轮内独立 |
| 样本量小 | 每轮 6 对，E2 只能测大效应 | 预注册 3 轮上限；先看 E1 |
| decoy 的 witness 连带 | 占位变必调，可能拉低 `k_admitted` | 默认 substitute；decoy 只作对照 |
| `audit2_robust.py` 只支持 `ab-paired` | 新记录无 `real` 字段 | 脚本里加 `mode` 断言并 fail-fast（不要静默算 0） |
| 跨槽并集仍被旧脚本使用 | 单位不一致 | 新脚本默认 per-fuzzer；旧脚本丢弃新模式 |

**不做**：四臂同轮（成本翻倍且代理可离线验证）；把 `hidden` 写进 `anti_targets`（要允许顺带命中——那正是对照组的一部分）；本轮改 `difficulty()` 语义（保留作敏感性对照，避免同时改两个变量）。n