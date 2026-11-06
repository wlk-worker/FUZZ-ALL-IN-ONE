# PROGRESS

> 这个文件的用途：让下一次会话（或另一个人）能在 2 分钟内接上进度。
> 每完成一步就更新。

更新时间：2026-11-06 22:05

## 当前状态（2026-11-06 23:00）

**目标已达成。** 两个 crate 全自动跑通，零手写配置。

- [x] **148 个测试全绿**，clippy 严格模式零错误
- [x] M0 骨架 / 状态持久化 / 进程编排 / CLI
- [x] M1 入口选择（源码扫描版：类型 + 构造器 + 实例方法 + 泛型实例化启发式）
- [x] M2 覆盖率闭环（两轮变体生成）
- [x] M3 结构化报告
- [x] 全程 Lead 提交审计闸门（request → approve → commit）
- [x] smallvec 第一次真实闭环

## 跨 crate 验证（2026-11-06 23:00）

| crate | 结果 | 说明 |
|---|---|---|
| **smallvec 2.0.0-beta.4** | 0 crash，30/31 函数（96.8%） | 自动推断出 `SmallVec<u16,4>` |
| **arrayvec 0.7.8** | 0 crash，10/12 函数（83.3%） | 自动推断出 `ArrayVec<u16,4>` |

两者都是**删掉 profile.json 后从零推断**，无任何手写配置。

## 关键修复：CARGO_TARGET_DIR 泄漏

宿主环境里的 `CARGO_TARGET_DIR` 会被 `cargo fuzz build` 子进程继承，
导致 harness 二进制落到 crate 外面（实测全跑进 `/tmp/target-lead`），
探针找不到 → 实例标 Infra → 覆盖率失败。

修法：适配器的 `build_spec` / `coverage_spec` **显式**把 `CARGO_TARGET_DIR`
钉到 `<crate>/target/rustfuzz-fuzz`，探针优先查这个固定目录。

## 已知坑## 已知坑## 已知坑## 已知坑## 已知坑## 已知坑## 已知坑## 已知坑## 已知坑## 已知坑（踩过一次就别再踩）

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

13. **改完依赖后必须 `cargo build -p ff-cli` 再跑**：`cargo test` 只编测试，不重建 bin。
    已经因为旧二进制误判过两次（一次是 ff-exec 修好但 CLI 还是旧的，一次是 ff-cov 修好但 CLI 还是旧的）。
    跑 e2e 的脚本里必须显式 `cargo build -p ff-cli`，并打印二进制时间戳自证。

14. **ad-hoc 测试脚本必须显式设 `CARGO_TARGET_DIR=/tmp/target-lead`**，否则
    `cargo build` 去 `~/rustfuzz/target`、而脚本执行的是 `/tmp/target-lead` 的旧二进制。
    这是同一个"旧二进制"坑的第 4 次变体。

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
