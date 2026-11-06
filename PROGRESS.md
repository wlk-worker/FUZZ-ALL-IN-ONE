# PROGRESS

> 这个文件的用途：让下一次会话（或另一个人）能在 2 分钟内接上进度。
> 每完成一步就更新。

更新时间：2026-11-06 22:05

## 当前状态（2026-11-06 22:00）

- [x] 仓库 + 提交审计闸门（request → approve → commit）
- [x] 工具链 `~/.cargo`（rustc 1.101.0-nightly / cargo-fuzz 0.13.2 / rustfmt+clippy / llvm-tools）
- [x] 8 个 crate + 冻结契约（`CONTRACT_VERSION = 1`）
- [x] 全量测试 106+ passed，严格 clippy（deny unwrap/expect/panic）零错误
- [x] **端到端闭环跑通（smallvec 实验）**
- [ ] `ff resume`（当前只有 `run` / `status` 真实可用）
- [ ] report.md 还是单行摘要，需要结构化（M3）
- [ ] M1 入口选择（rustdoc JSON + syn，替换现在的源码扫描）
- [ ] M1 harness 自动生成（现在是读 `fuzz/fuzz_targets/*.rs` 手写文件）

## 第一次端到端实验结果（2026-11-06 21:57）

```
ff run --crate smallvec --rounds 1 --fuzz-secs 10 --instances 2 --workdir ~/pilot-run
→ rounds=1 targets=1 candidates=5 crashes=0 gaps=5 execs=5,118,301
→ actions=[recon×1, harness×2, build×1, fuzz×1, coverage×1, report×1]
```

| 指标 | 数值 |
|---|---|
| 单实例吞吐 | **233,843 exec/s**（10 秒 4.9M 次） |
| 峰值内存 | 501 MB / 实例 |
| 新语料 | 352 个（2 实例共享 corpus） |
| 覆盖率缺口 | 5 个未覆盖函数 |
| 落盘 | `round-0001/` 有 COMMIT，`ff status` 可读 |

**验证的关键接线**：
- harness 源码经 `harness_ready` 落盘到轮次目录
- `ff-exec` 把 corpus 作为位置参数传给 libFuzzer（多实例共享生效）
- `-print_final_stats=1` → `parse_stats` 能解析出 exec/s 与内存
- 覆盖率链路：运行时语料 → `fuzz/corpus/<t>` → `cargo fuzz coverage` → profdata →
  `llvm-cov export` → `cov.json` → `CoverageEngine::ingest` → gaps

## 已知坑## 已知坑（踩过一次就别再踩）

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
