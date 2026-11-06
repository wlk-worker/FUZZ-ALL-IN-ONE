# PROGRESS

> 这个文件的用途：让下一次会话（或另一个人）能在 2 分钟内接上进度。
> 每完成一步就更新。

更新时间：2026-11-06 21:40

## 当前状态

- [x] 本地 git 仓库初始化（hooks / gitignore / commit 规范）
- [x] 工具链搬到 `~/.cargo` + `~/.rustup`（rustc 1.101.0-nightly，cargo-fuzz 0.13.2）
- [x] workspace 骨架 8 crate（`cargo build --workspace` 16.8 秒）
- [x] **ff-core 契约冻结**（提交 52744a0，`CONTRACT_VERSION = 1`）
- [x] git 提交审计闸门（request-commit → approve-commit → commit-crate）
- [ ] **M0 骨架**：store / exec / cov / llm / agents / cli 六块实现
- [ ] M1 入口选择（rustdoc JSON + syn + 信号打分 + harness 生成）
- [ ] M2 闭环（llvm-cov → 缺口 → LLM 重写 → 终止条件）
- [ ] M3 报告（自动 triage + `#[test]` 复现 + report.md）

## 进行中（4 个建造者并行）

| 角色 | 负责 | CARGO_TARGET_DIR |
|---|---|---|
| b1-store | `ff-store` + `ff-testkit` | `/tmp/target-b1` |
| b2-exec | `ff-exec` | `/tmp/target-b2` |
| b3-cov-llm | `ff-cov` + `ff-llm` | `/tmp/target-b3` |
| b4-agents-cli | `ff-agents` + `ff-cli` | `/tmp/target-b4` |

## 契约要点（建造者必读）

- 唯一能 `Command::new` 的是 **ff-exec**；唯一能写状态目录的是 **ff-store**
- 被测对象的崩溃是 `TargetObservation`，**不是 error**
- 所有 subprocess 必须归一化成 `ProcessOutcome`
- 生成的 harness 必须带 `#![forbid(unsafe_code)]`
- lib 代码禁止 `unwrap()` / `expect()` / `panic!`

## 分工（写作用域不相交）

| 角色 | 负责 |
|---|---|
| Lead | `ff-core`（契约）、集成、审计、review |
| B1 | `ff-store` + `ff-testkit` |
| B2 | `ff-exec` |
| B3 | `ff-cov` + `ff-llm` |
| B4 | `ff-agents` + `ff-cli` |

## 提交铁律（Lead 强制）

1. **建造者不许直接 `git commit`**。只允许 `scripts/request-commit <crate> "<msg>"`，
   它只做 `git add` + 生成 `.review/<crate>.diff`，状态写 `PENDING`。
2. **Lead 审计**：读 diff、跑 `cargo test -p <crate>`、检查写作用域与风格。
3. 审计通过后 Lead 执行 `scripts/approve-commit <crate>` → `scripts/commit-crate <crate> "<msg>"`。
   `commit-crate` 会拒绝任何没有 `APPROVED` 标记的提交。
4. 已知局限：钩子可被 `--no-verify` 绕过，所以纪律 + 事后 `git log --stat` 复核仍必要。

## 已知坑（踩过一次就别再踩）

1. 每个建造者必须用**独立 `CARGO_TARGET_DIR`**（`/tmp/target-b1`…），否则 cargo 抢 target 目录全局锁，编译全部串行化。
2. **不要切分支**：4 个 agent 共用一棵工作树，`checkout/stash/restore/reset --hard` 会毁掉别人未提交的文件。全员待在 `main`。
3. **不要 `git add -A`**：用 `scripts/commit-crate <path> "<msg>"`，它 flock 串行 + pathspec 限定。
4. `git commit -- <pathspec>` 按路径提交可绕过共享 index，这是防止"提交到别人的文件"的关键。
5. crates.io 镜像必须写 `sparse+https://rsproxy.cn/index/`，少 `sparse+` 前缀会被当 git 仓库 fetch 而失败。
6. `pkill -f <脚本名>` 会匹配到自己的命令行 → 自杀（exit 15）。
7. **绝不用 PTY** 跑子进程：命令结束标记丢失会死锁（FuzzAgent 上卡死 57 分钟）。输出直接落文件。
8. 源码放 WSL ext4（`~/rustfuzz`），**不要放 `/mnt/c`**：9p 文件系统会让编译慢 5~10 倍。
9. 覆盖率"曲线平坦"**不等于**饱和：libFuzzer 的 feature 是 edge + 分桶计数，corpus 会继续长。判饱和要多信号 AND，且 <100 万 exec 视为表达力不足。
10. **通过 `wsl ... bash -lc "..."` 内联传命令时，绝不能带反引号或 `$VAR`**：PowerShell 会先展开它们。一律写成脚本文件再执行。

## 环境

```
工具链   WSL ~/.cargo + ~/.rustup (rustc 1.101.0-nightly)
源码     WSL ~/rustfuzz
target   /tmp/target-<builder>
```

## 里程碑标记

集成通过后打附注标签：`m0-skeleton`、`m1-integration`。
