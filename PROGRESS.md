# PROGRESS

> 这个文件的用途：让下一次会话（或另一个人）能在 2 分钟内接上进度。
> 每完成一步就更新。

更新时间：2026-11-06 22:05

## 当前状态

- [x] 本地 git 仓库 + 提交审计闸门
- [x] 工具链 `~/.cargo`（rustc 1.101.0-nightly，cargo-fuzz 0.13.2，rustfmt/clippy 已装）
- [x] workspace 8 crate
- [x] **ff-core 契约冻结**（`CONTRACT_VERSION = 1`）
- [x] **6 个 crate 全部实现完毕**：ff-store / ff-testkit / ff-exec / ff-cov / ff-llm / ff-agents / ff-cli
- [x] 全量测试 **106 passed / 0 failed**
- [x] 质量闸门：`cargo clippy --workspace --lib -- -D clippy::unwrap_used -D expect_used -D panic` **零错误**
- [ ] **集成**：把各实现注入 `ff_agents::manager::Deps`，让 `ff run` 真的能跑
- [ ] 写 `RustAdapter`（LanguageAdapter 实现）
- [ ] 用 `smallvec` 跑通第一次真实闭环
- [ ] M1 入口选择（rustdoc JSON + syn）
- [ ] M2 闭环 / M3 报告

## 已完成的并行实现（全部通过 Lead 审计）

| crate | 行数 | 测试 | 关键点 |
|---|---|---|---|
| ff-store | ~1400 | 14 | tmp→fsync→rename→fsync(dir)，COMMIT 最后写，resume 丢弃无 COMMIT 轮次 |
| ff-exec | ~1489 | 20 | 进程组 TERM→KILL→wait，无 PTY，双信号量，union 去重算 duplication |
| ff-cov | ~825 | 19 | lcov + llvm-cov JSON，gap 按同文件邻居覆盖打分 |
| ff-llm | ~1107 | 18 | 120s 超时 + 1 次退避重试，token 计数，Replay/Record 离线后端 |
| ff-testkit | ~1130 | 7 | 四个 seam 的确定性替身 + N 轮驱动 |
| ff-agents | ~1952 | 16 | 9 条判定表、模板渲染（真被 rustc 编译过）、manager 循环 |
| ff-cli | ~859 | 10 | run/resume/status；status 真读盘 |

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

## 事故记录 2026-11-06 22:00

**现象**：b1/b2/b3 的代码被卷进了一个名为 `docs(workspace): drop gate smoke test` 的提交（a1e8298）。
**原因**：我修脚本时写了不带 pathspec 的裸 `git commit`，宿主的共享 index 里还留着建造者 `git add` 的结果，被一次性扫走。
**这正是 Git 专家提前警告的 TOCTOU**，我违反了"永远带 pathspec"这条。
**后果**：代码没丢（内容都在 a1e8298），但审计闸门对这一批失效了——先入库、后审计。
**补救**：事后补跑了真正的质量闸门（clippy 严格模式 + 106 个测试），结果全绿。

**新增铁律（第 11 条）**：**任何 `git commit` 都必须带 pathspec**。
绝不允许裸 `git commit`、`git commit -a`、`git add -A`。
统一走 `scripts/commit-crate`。

## 建造者文件写入规范（第 12 条）

`write` 工具**写不了 WSL**（`\\wsl.localhost\...` 返回 ENOTSUP，9p 不支持 rename）。
所以建造者的正确做法是二选一：

1. **推荐**：用 `wsl -d Ubuntu-22.04 -- bash -lc "cat > ... <<'EOF' ... EOF"` 直接写进 ext4；
2. 必须用 `write` 时，统一暂存到 `C:\Users\Lenovo\AppData\Local\Temp\ff-staging\<builder>\`，
   **拷入 WSL 并校验后立刻删除暂存目录**（`rm -rf`），不允许留副本。

Lead 在集成时统一扫一遍 `\%TEMP\%\ff-staging` 和 `\%TEMP\%\ffb*`，发现残留即清理。
另：从 Windows 拷入的文件会带 0755 权限，`git add` 前必须 `chmod 644`。
