# RustFuzz

在单台个人电脑上跑的 Rust 自动化 fuzzing 系统。

流程参考 FuzzAgent（Manager + 子 agent + 文件系统状态机 + 覆盖率驱动的 harness 演化），
工具链换成 Rust 自己的（cargo-fuzz / libFuzzer），
并针对 FuzzAgent 已暴露的缺陷（token 空转、单实例 fuzz、覆盖率饱和误判、pty 死锁等）做了修正。

## 设计原则

1. **完全非交互**：一条命令跑到底，所有判断内置，产出 `report.md`。
2. **断电可续**：状态 = 文件系统 + `COMMIT` 标记，任何阶段可中断后 `resume`。
3. **语言可换**：语言相关逻辑收进 `LanguageAdapter`，Rust 是第一个实现。
4. **不破坏性删除**：只归档，不删既有产物。

## 结构

| crate | 职责 |
|---|---|
| `ff-core` | 领域类型、状态机、错误分类（零 I/O） |
| `ff-store` | 磁盘布局、原子提交、resume 索引 |
| `ff-exec` | 唯一能起子进程的层：编译池、fuzz 池、进程组回收 |
| `ff-cov` | 覆盖率解析与缺口计算 |
| `ff-llm` | LLM 客户端（带 Replay/Record 供离线测试） |
| `ff-agents` | Manager 判定表 + 各专项 agent |
| `ff-cli` | `run` / `resume` / `status` |
| `ff-testkit` | 内存 fake，确定性跑 N 轮 |

## 构建

```bash
cargo build
cargo test
```

target 目录请指向 /tmp（见 PROGRESS.md 的坑位说明）。

## 状态

见 `PROGRESS.md`。

## 快速开始（产品入口：`ff campaign`）

前置：nightly + `cargo-fuzz` + `llvm-cov/llvm-profdata`；`source scripts/llm-env.sh` 配好模型。
目标 crate 放在 `~/targets/<crate>/`（带 `src/` 与 `Cargo.toml`）。

```bash
# 冒烟档（验管道；**挖不到洞**，只验证构建/harness/fuzz/覆盖/报告能否走完）
# 轮数 ≈ --total-secs / (--fuzz-secs + 240)；600s ≈ 2 轮
./target/release/ff-cli campaign --crate arrayvec --src ~/targets/arrayvec \
  --base ~/runs/demo --preset smoke --total-secs 600

# 真跑档（默认 k=4 / token 不设上限 / fuzz 墙钟约 2 小时）；
# 想启用收敛判据必须给 --slices ≥2（判据要"连续两片"，默认 1 片永远 insufficient）
./target/release/ff-cli campaign --crate arrayvec --src ~/targets/arrayvec \
  --base ~/runs/demo --preset campaign --slices 3 --total-secs 28800
```

`ff campaign` 每轮自动做这些事，不需要手工敲：

1. 建 `<base>/rN`，把上一轮 `coverage_guidance/` 复制到 `rN/inputs/prev_guidance/`（只读输入）；
2. 跑 `agent-round`（Manager + harness/executor/coverage，K 路并行）；
3. **必跑** `ff coverage`（六级覆盖，写 `coverage/denominator.json`）；
4. 第 1 轮冻结 crate 级分母，之后每轮复用 → 跨轮可比；
5. 每轮生成 `findings.md`（账本）；
6. **断点续跑**：已有 `round_report.md` 的轮次直接跳过，从下一个未完成轮继续。

产物：

```
<base>/rN/round_report.md     本轮 tokens / measured / llm_error / 槽位状态 / triage
<base>/rN/attribution.md      K 路归因（execs / cov / crashes / plateau）
<base>/rN/coverage/           六级覆盖 + 固定分母
<base>/rN/findings.md         账本（findings_real / confirmed_injected / candidate / near_misses / unclassified / llm_error）
<base>/report.md              跨轮汇总
```

单轮参数：`--k`（并行路数，8 路≈2.8M 预算）、`--fuzz-secs`（campaign 时长）、`--max-round-tokens`
（**预算唯一事实源**，同时给编排器与 LLM 客户端）。超预算会显式停，不静默降 K。

架构与论文的 7 个专家位置的对应关系（**别把确定性组件当成 LLM agent**）：
- **LLM 会话（3）**：Harness（生成/修 harness）、Coverage（读六级覆盖给下一轮指导）、Seed（读 harness 的字节解码协议，批量生成结构化种子；生成后用真实二进制逐个验证，崩掉的删除）。
- **确定性组件（4）**：Builder（构建与插桩）、Dictionary（字典）、Executor（直接调 campaign_set 跑 fuzz，不跑 LLM 会话）、Crash（3 次重放 + 机械三分类）。
  这四步的答案在源码/产物里（构建命令、字典 token、执行结果、栈顶），交给模型只会引入幻觉和 token 成本。
  （ExecutorAgent 的 LLM prompt/白名单已删除；`dispatch("executor")` 直接调 campaign_set。）

统一输入协议：所有 harness 用 Rust Fuzzing Authority 的 **`arbitrary::Unstructured`**
（cargo-fuzz 生态标准，`compile_and_check_harness` 自动注入依赖），不再各自发明字节解码；
种子按 harness 逐个校验后才灌入 corpus（`seeds/accepted.json`，原子写），避免 A 的合法种子把 B 崩掉。
注意 `arbitrary_len` 从**末尾**取长度字节，种子生成/文档都按这个方向写。

第 2 步 wrapper 协议：agent 只写 `pub fn harness(u: &mut arbitrary::Unstructured)`，
`compile_and_check_harness` 生成 `fuzz_target!` 入口；gate 判 `V1` 且 `evidence_eligible=true`。
旧的自写 `fuzz_target!` 仍可编译，但标 `Legacy`、无 P-gate 证据资格。

准入闸（P0-A 第 1 步）：`gate/<id>.json` 记录源码/二进制/种子 sha + 协议 + 策略的 key；
`build_plans` 只接受 `admit_all` 返回的 id；执行器用 `verify_plan` 二次校验。
结构不合格的槽位进 `quarantined`，不会从账本里静默消失。
跨轮 corpus 按精英 lineage 回灌（`elite.json` 的 `corpus_path`/`lineage`），不按会变的 slot id。

已知限制：Web Search 接口未实现（Dictionary/Seed 无外部信息来源，字典只从 crate 源码常量与 panic 站点生成）；
API 面优先读 rustdoc JSON（`FF_RUSTDOC_JSON`），schema 随 nightly 变动，失败自动回退到行扫描；
真 crate 的 confirmed finding 仍是 0（0 可解释：看 `round_report.md` 的 measured / harness-error / unclassified / llm_error）。

## 漏洞报告：`ff report`

campaign 结束会自动生成 `<base>/findings-report.md`（也可手动
`ff report --base <BASE>` 重新生成）。只有一个文件、两栏：

- **一、确定的漏洞**：账本里 triage 为 confirmed / confirmed-injected；
- **二、疑似漏洞（需人工判断）**：可复现但没有硬证据的 candidate。

同一源码位置（`file:line`）的多次命中合并成一条，列出全部轮次、输入与复现命令。
不写 json、不写裁决文件——人直接读这一份。

## 安全与隔离（读之前必须知道）

- fuzz 目标会**执行不可信 crate 的代码**；当前实现只在文件系统层做写路径限制（只能写各自目录），
  **没有进程级隔离**。不要在持有敏感数据/凭证的机器上直接跑陌生 crate。
- 建议：容器内运行、限制 CPU/内存/磁盘（cgroup 或 `ulimit -v/-t`）、使用一次性用户、
  并把 `--base` 放在可丢弃的目录。
- LLM 的 bash 工具可在源码副本里执行命令；副本隔离（`<base>/src`）保证原树不被写，
  但不阻止副本内的任意命令执行。
