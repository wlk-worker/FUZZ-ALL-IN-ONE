# 验收报告：faio-agents + faio-cli（B4）

- 日期：2026-11-06
- 负责人：b4-agents-cli
- 范围：`crates/faio-agents`、`crates/faio-cli`、`docs/acceptance-faio-agents-cli.md`
- 契约：**未修改** `crates/faio-core/**` 与根 `Cargo.toml`（`git diff` 为空）

## 1. 交付物

| 文件 | 内容 |
|---|---|
| `crates/faio-agents/src/dispatch.rs` | 确定性判定表（纯函数 + 分支覆盖） |
| `crates/faio-agents/src/render.rs` | harness 模板渲染（纯字符串，不调 LLM） |
| `crates/faio-agents/src/manager.rs` | `async fn drive(...)` 编排骨架 + 可注入 trait 对象 |
| `crates/faio-agents/src/entry.rs` | CLI ↔ 编排器的入口（run/resume 显式占位） |
| `crates/faio-agents/src/lib.rs` | 模块导出与禁止事项 |
| `crates/faio-cli/src/main.rs` | `run` / `resume` / `status` 子命令 |
| `crates/faio-agents/Cargo.toml` | 仅依赖 faio-core + async-trait + tracing（tokio 仅 dev） |
| `crates/faio-cli/Cargo.toml` | 仅依赖 faio-core + faio-agents + clap/tokio/tracing/serde_json |

### 依赖裁剪说明

`faio-store` / `faio-exec` / `faio-cov` / `faio-llm` 正由其他成员并行实现。按任务约束
"只依赖 `faio-core` 的 trait，不要 import 它们的具体类型"，本层**不声明**对这
四个 crate 的依赖，避免（a）编译期被并行实现绑死，（b）产生未使用依赖告警。
集成时由 Lead 在 `faio`（或一个新的 `ff-integration`）里把实现注入
`faio_agents::manager::Deps`，并按需加回 Cargo 依赖。

### 关于 `&dyn HarnessGenerator` 的偏差（重要）

`faio-core::traits` 中 `LanguageAdapter::extract_signals`、`HarnessGenerator::propose`、
`FuzzExecutor::{build,run}` 的返回类型是 RPITIT（`-> impl Future`）。
这类 trait **在语言层面不能构成 trait object**，因此 `&dyn HarnessGenerator`
无法编译。`faio-core` 已冻结，本层不能改契约，采用了等价方案：

- `manager.rs` 定义对象安全包装 trait：`Adapter`（包装 `LanguageAdapter`）、
  `HarnessGen`（包装 `HarnessGenerator`）、`Executor`（包装 `FuzzExecutor`）；
- 对**所有** faio-core 实现提供 blanket impl，调用方无需额外样板；
- `Deps` 中全部字段仍是 `&dyn ...`，注入方式与要求一致：

```rust
let deps = Deps {
    adapter: &my_language_adapter,   // &dyn Adapter
    harnesses: &my_generator,        // &dyn HarnessGen
    coverage: &my_analyzer,          // &dyn CoverageAnalyzer（本身对象安全）
    executor: &my_executor,          // &dyn Executor
    sink: &my_sink,                  // &dyn ProgressSink
};
```

`CoverageAnalyzer` 的两个方法没有 RPITIT，直接以 `&dyn CoverageAnalyzer` 使用。

## 2. A. `faio`

### 2.1 参数（clap）

```text
faio run     --crate <name> [--rounds N] [--fuzz-secs N] [--instances N] [--workdir PATH]
faio resume  [--workdir PATH]
faio status  [--workdir PATH]
```

默认值：`--rounds 3`、`--fuzz-secs 60`、`--instances 3`、`--workdir .`。
`run` 缺 `--crate` 由 clap 报错（退出码 2）；配置非法（rounds=0、fuzz-secs=0、
instances=0）由 `RunConfig::validate` 拒绝。

### 2.2 `status` 真实可用

canonical 布局以 B1 的 `faio-store` 为准（已对齐并回信）：

```text
<workdir>/manifest.json                                  ← RunManifest
<workdir>/crates/<crate_id>/round-XXXX/progress.json     ← 每轮一份 RoundState
<workdir>/crates/<crate_id>/round-XXXX/COMMIT            ← 已提交标记
```

行为：

1. `manifest.json` 不存在（或不是文件）→ 只打印 `no run found`，退出码 0；
2. 扫描所有 `crates/*/round-*/progress.json`，按 faio-core 的 `RoundState` 解析；
   每个 crate 只展示 **RoundId 最大**的一轮；
3. 当前阶段：`Running` 优先；否则第一个非 `Done`/`Skipped` 的阶段（`Failed`
   会如实显示）；全完成显示 `done`；
4. 第五列 `committed`：该轮目录有 `COMMIT` 为 `yes`，否则 `no`
   （未提交轮次可能是 resume 会丢弃的部分，不把它当"已完成"）；
5. 兼容旧/非 canonical 落盘：`<workdir>/progress.json`（单对象、数组或包装对象）
   作为兜底，仅在 canonical 扫不到任何轮次时启用；
6. `manifest.json` 能读但还没有 progress 时，显示
   `round 0001 / recon / pending` 并给出 note，而不是误报 `no run found`；
7. 解析失败/字段缺失不 panic，写入 `note:` 行。

实测（canonical fixture，两个 round：0002 已提交且完成，0003 未提交且 Build Running）：

```text
$ cargo run -q -p faio-cli -- status --workdir /tmp/ff-demo
workdir: /tmp/ff-demo
crate: smallvec  rounds_planned: 3  started_at: 2026-11-06T21:00:00+00:00
crate                    round  stage      status     committed
smallvec                  0003  build      running    no
```

无 run：

```text
$ cargo run -q -p faio-cli -- status
no run found
```

### 2.3 `run` / `resume`

已接到 `faio_agents::entry::{run, resume}`：参数解析、日志初始化（stderr，
`RUST_LOG` 可覆盖）、配置校验、错误传播、非零退出码全部真实。

- `entry::run` 当前返回
  `FuzzForgeError::State("run not implemented yet: crate=...（编排实现由集成层注入）")`；
- `entry::resume` 先检查 `manifest.json`，缺失时报 `no run found at ...`，
  存在时返回 `resume not implemented yet`；
- CLI 对错误打印 `tracing::error!` 到 stderr 并返回退出码 `1`。

**这是刻意的失败模式**：占位成功会让调用脚本以为 run 真的执行了。集成层把
store/exec/cov/llm 注入 `manager::drive` 后，把 `entry` 换成真实接线即可，
CLI 与测试无需改动。

## 3. B. `faio-agents`

### 3.1 `dispatch.rs` — 确定性判定表

纯函数 `decide(&WorkspaceState) -> Action`，零 I/O / 零 LLM / 零随机。
优先级严格如下：

| # | 条件 | Action |
|---|---|---|
| 1 | `!has_signals` | Recon |
| 2 | `!has_harnesses` | Harness |
| 3 | `needs_build` | Build |
| 4 | `unrun_fuzzers > 0` | Fuzz |
| 5 | `unanalyzed_coverage > 0` | Coverage |
| 6 | `gaps > 0` | Harness |
| 7 | `crashes > 0` | Triage |
| 8 | `!report_written` | Report |
| 9 | 其余 | Done |

`Action::stage()` 与 faio-core 的七阶段一一对应（Done 无阶段），单测断言
`filter_map(stage) == Stage::ALL`。

### 3.2 `render.rs` — 模板渲染

`render_harness(&HarnessSpec) -> Result<String, FuzzForgeError>`，纯字符串：

- 源码首行 `#![forbid(unsafe_code)]`；
- 首字节 → `read_opcode`（数据耗尽用确定性 fallback）；
- `normalize_opcode` 把越界 opcode 落到 `OPS[0].opcode`，**不 early-return**，
  随后照常 `model.apply(...)`；
- 参数用 `Unstructured::u8()` 手动拼 8 字节小端（`read_u64`），不 panic；
- `deep`：操作数 `2 + seed % (MAX_OPS-1)`，落 `2..=8`（`max_ops` 夹在 `[2,8]`）；
- `shallow`：恰好 1 个操作，`MAX_OPS = 1`，无 deep 循环；
- oracle 按 `oracles` 插入：
  - `Invariant` → `assert!(model.invariants_hold())`（len <= cap）
  - `Idempotent` → 同 op 重复执行后快照相等
  - `RoundTrip` → `encode -> decode` 后快照相等
  - `LeakCount` → 整轮结束后 `live_count() == 0`
  - `None`/空列表 → 只留 `// 未启用 oracle` 注释，不插任何断言
- spec 不可渲染（空 ops / 重复 opcode / `max_ops == 0`）返回
  `FuzzForgeError::Config`，不 panic；
- method/args 做 Rust 字符串转义，防止元数据注入源码。

**额外验证**：用 `render_sample` 临时 example 生成 deep/shallow/none 三份源码，
并针对一个最小 `arbitrary::Unstructured` stub 用 `rustc --crate-type lib`
实际编译，三份全部通过（`COMPILED-DEEP / COMPILED-SHALLOW / COMPILED-NONE`）。
该 example 仅用于验证，验证后已删除，不进提交。

### 3.3 `manager.rs` — 编排骨架

`pub async fn drive(initial: WorkspaceState, deps: Deps<'_>, config: &RunConfig)`

真实的部分：

- 每轮 `loop { decide → 记录 → 执行阶段 → sink 记录 }`，直到 `Done`；
- 轮次推进：第 N 轮结束后保留 signals/harness，重置本轮的一次性进度
  （fuzz/coverage/crash/report），下一轮从 Fuzz 重新开始，不重做 Recon/Harness；
- 错误传播：任何阶段错误带 `FuzzForgeError`（含 `Stage`）原样返回；
  Build 非零退出、覆盖率命令失败、scaffold 缺 `#![forbid(unsafe_code)]`、
  生成器空产出（且无已有 target）都显式报错；
- 防死循环：`MAX_STEPS_PER_ROUND = 64`，超过返回 State 错误；
- 进度经 `ProgressSink`（`&dyn`）落盘，含 stage start/finish、round finish、
  target planned、crashes found、report written；`NullSink` 供占位/测试；
- 覆盖率阶段骨架假设原始数据为 llvm-cov JSON（`RawKind::LlvmCovJson`，
  项目设计指定 `llvm-cov export -format=text`），路径由适配器
  `coverage_raw_path` 决定。

薄的部分（已注明）：Triage 只把 crash 交给 sink 并清空计数；Report 只把
`RunSummary::render()` 交给 sink；真实的最小化/栈归因、报告文件格式由集成层实现。

## 4. 测试

命令：

```bash
export PATH=$HOME/.cargo/bin:$PATH
export CARGO_TARGET_DIR=/tmp/target-b4
cd ~/fuzz-all-in-one
cargo test -p faio-agents -p faio-cli
```

结果（2026-11-06）：**26 passed, 0 failed**

- `faio-agents`：16 个
  - dispatch 4：显式真值表（14 个 case，含 6 条优先级）、256 种布尔组合穷举交叉验证、
    计数器语义、Action↔Stage 映射
  - render 8：forbid/首字节/手动解析、fallback 且无 early-return、deep 2~8 与夹取、
    shallow 恰 1 个、四种 oracle 断言、None/空不插断言、非法 spec 拒绝、元数据转义
  - manager 4：完整流程到 Done（6 阶段 + sink 计数）、Harness 错误带 Stage 传播、
    两轮不重复生成 harness 且第二轮从 Fuzz 开始、非法配置在阶段前拒绝
- `faio`：10 个
  - clap 解析 4：默认值、显式参数、resume/status、缺 `--crate` 报错
  - status 6：no run found、canonical manifest+progress、最新轮次与 COMMIT 状态、
    legacy root progress 兜底、manifest-only 的 pending recon、Failed 阶段

附加检查：

- `grep -rE '\.unwrap\(\)|\.expect\(|panic!' crates/faio-agents/src crates/faio-cli/src`
  → 无匹配（测试也只使用 `?` 与 `assert!`）；
- 两个 crate 均 `#![forbid(unsafe_code)]`；
- `cargo run -p faio-cli -- status` 实跑通过（见 §2.2）。

未执行/未验证：

- 本机 nightly toolchain 未安装 `rustfmt`/`clippy` 组件，`cargo fmt --check`
  无法运行（安装组件需要网络/审批，本会话被策略拒绝）。代码按 rustfmt 风格手写，
  建议 Lead 在有组件时补跑 `cargo fmt -p faio-agents -p faio-cli` 与
  `cargo clippy -p faio-agents -p faio-cli --all-targets`。
- `run`/`resume` 的真实闭环未接通（按任务允许先占位），因此没有实际 fuzz 产物。

## 5. 集成交接（给 Lead）

1. **注入点**：实现 `faio-core` 的 `LanguageAdapter` / `HarnessGenerator` /
   `FuzzExecutor` 后，可直接以 `&dyn manager::Adapter/HarnessGen/Executor`
   （blanket impl 自动生效）传给 `manager::drive`；`CoverageAnalyzer` 直接 `&dyn`。
2. **进度落盘**：实现 `manager::ProgressSink`，内部调用 faio-store 的
   `RunStore`（写 manifest / 每轮 `progress.json` / `COMMIT`）。
3. **CLI 接线**：把 `faio_agents::entry::run/resume` 替换为真实实现，构造
   `RunConfig` 后调用 `drive`；CLI 本身不需要改。
4. **依赖**：`faio` 目前只依赖 `faio-core` + `faio-agents`；接线时需要把
   store/exec/cov/llm 加进 `faio` 或新建集成 crate 的 `Cargo.toml`。
5. **文档提交**：`docs/acceptance-faio-agents-cli.md` 不在两个 crate 路径下，
   `scripts/request-commit` 只覆盖 `crates/faio-agents`、`crates/faio-cli`；
   请 Lead 在集成提交时一并 `git add`（或另发一条 docs 提交）。

## 6. 验收对照

| 要求 | 状态 |
|---|---|
| `cargo test -p faio-agents -p faio-cli` 全绿 | ✅ 26 passed |
| `cargo run -p faio-cli -- status` 能跑 | ✅ 有/无 run 均实测 |
| clap 三个子命令与参数完整 | ✅ |
| status 读 manifest.json + progress.json 并打印 crate/轮次/阶段/状态 | ✅（canonical 每轮 progress.json） |
| run/resume 接到编排入口（可占位） | ✅ 显式 `not implemented yet` + 退出码 1 |
| dispatch 确定性判定表 + 穷举单测 | ✅ 256 组合 + 14 case 真值表 |
| render 首字节选择器 / 手动解析 / 确定性 fallback / 不 early-return | ✅ |
| deep 2~8、shallow 1、forbid、按 oracle 插断言、None 不插 | ✅ |
| manager 真实循环 / 错误传播 / 轮次推进 / 注入 trait 对象 | ✅（`&dyn` 经对象安全包装） |
| lib 代码无 `unwrap()/expect()/panic!` | ✅ grep 无匹配 |
| 中文 doc 注释 | ✅ |
| ≥8 个单测 | ✅ 26 个 |
| 不改 faio-core 与根 Cargo.toml | ✅ |
| 不 `git commit`，仅 `request-commit` | ✅ 见 `.review/crates/faio-agents.*`、`.review/crates/faio-cli.*` |
