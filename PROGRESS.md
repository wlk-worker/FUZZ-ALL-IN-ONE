# PROGRESS

> 这个文件的用途：让下一次会话（或另一个人）能在 2 分钟内接上进度。
> 每完成一步就更新。

更新时间：2026-11-06 22:05

## 当前状态（2026-11-06 23:05）

- [x] **154 个测试全绿**，clippy 严格模式零错误
- [x] M0 / M1a / M1b / M2 / M3 全部完成
- [x] **LLM 接入完成**（这是 FuzzAgent 真正的核心）

## LLM 路径（2026-11-06 23:00 实测通过）

```
ff-cli run --crate smallvec --rounds 1 --fuzz-secs 3 --instances 1
exit=0  rounds=1 targets=5 crashes=0 gaps=5 execs=15,318,357
actions=[build×5, coverage×5, done×1, fuzz×5, harness×6, recon×1, report×1]
覆盖率: 117/167 = 70.1%（5 个 target 全部编译成功）
LLM 日志: 生成了新画像 attempt=0 tokens=1178 / 1880 / 1405 / 1629 / 2103
```

**模型真的在决定"打什么"**：一次运行生成了 5 个不同的 harness，全部编译通过。

### 设计要点

1. **模型输出 `TargetProfile` JSON，不直接吐 Rust 源码**
   —— JSON 可结构化校验，再交确定性渲染器生成源码，幻觉在入口处就被挡掉
2. **方法白名单**：ops 里的方法必须来自源码扫描得到的集合，模型只能选不能发明
3. **验证器当场生效**：实测抓到过一次 `画像校验失败: 重复的方法: pop`，重试后成功
4. **失败必回退**：解析/校验/生成任一失败 → 退回模板生成器，闭环不断
5. **token 记账**：每次调用记录 prompt+completion，`max_tokens_per_round` 已在契约里

### 实测修掉的两个 LLM 特有 bug

| 现象 | 根因 | 修法 |
|---|---|---|
| 编译失败 `borrow of moved value: obj` | 模型选了 `into_vec()`/`into_boxed_slice()` 这类**按值消耗 self** 的方法 | 方法菜单排除 `receiver == "self"` |
| 校验拒绝 `重复的方法: pop` | 模型重复列了同一个方法 | 验证器拒绝并重试（已生效，无需修） |

### 启用方式

```bash
set -a; . ~/FuzzAgent/.env; set +a      # 或自己 export 三个变量
ff-cli run --crate <name> --rounds 2 --fuzz-secs 300 --instances 3 --workdir ~/run-x
```

需要的变量：`OPENAI_API_KEY`（或 `RUSTFUZZ_LLM_API_KEY`）、`OPENAI_BASE_URL`、`OPENAI_MODEL`。
缺任何一项就自动退回确定性路径，不会报错。

## 已知坑## 已知坑## 已知坑## 已知坑## 已知坑## 已知坑## 已知坑## 已知坑## 已知坑## 已知坑## 已知坑（踩过一次就别再踩）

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
