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
faio-cli run --crate smallvec --rounds 1 --fuzz-secs 3 --instances 1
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
faio-cli run --crate <name> --rounds 2 --fuzz-secs 300 --instances 3 --workdir ~/run-x
```

需要的变量：`OPENAI_API_KEY`（或 `FAIO_LLM_API_KEY`）、`OPENAI_BASE_URL`、`OPENAI_MODEL`。
缺任何一项就自动退回确定性路径，不会报错。

## 已知坑## 已知坑## 已知坑## 已知坑## 已知坑## 已知坑## 已知坑## 已知坑## 已知坑## 已知坑## 已知坑（踩过一次就别再踩）

1. 每个建造者必须用**独立 `CARGO_TARGET_DIR`**（`/tmp/target-b1`…），否则 cargo 抢 target 目录全局锁，编译全部串行化。
2. **不要切分支**：4 个 agent 共用一棵工作树，`checkout/stash/restore/reset --hard` 会毁掉别人未提交的文件。全员待在 `main`。
3. **不要 `git add -A`**：用 `scripts/commit-crate <path> "<msg>"`，它 flock 串行 + pathspec 限定。
4. `git commit -- <pathspec>` 按路径提交可绕过共享 index，这是防止"提交到别人的文件"的关键。
5. crates.io 镜像必须写 `sparse+https://rsproxy.cn/index/`，少 `sparse+` 前缀会被当 git 仓库 fetch 而失败。
6. `pkill -f <脚本名>` 会匹配到自己的命令行 → 自杀（exit 15）。
7. **绝不用 PTY** 跑子进程：命令结束标记丢失会死锁（FuzzAgent 上卡死 57 分钟）。输出直接落文件。
8. 源码放 WSL ext4（`~/fuzz-all-in-one`），**不要放 `/mnt/c`**：9p 文件系统会让编译慢 5~10 倍。
9. 覆盖率"曲线平坦"**不等于**饱和：libFuzzer 的 feature 是 edge + 分桶计数，corpus 会继续长。判饱和要多信号 AND，且 <100 万 exec 视为表达力不足。
10. **通过 `wsl ... bash -lc "..."` 内联传命令时，绝不能带反引号或 `$VAR`**：PowerShell 会先展开它们。一律写成脚本文件再执行。

## 环境

```
工具链   WSL ~/.cargo + ~/.rustup (rustc 1.101.0-nightly)
源码     WSL ~/fuzz-all-in-one
target   /tmp/target-<builder>
```

13. **改完依赖后必须 `cargo build -p faio-cli` 再跑**：`cargo test` 只编测试，不重建 bin。
    已经因为旧二进制误判过两次（一次是 faio-exec 修好但 CLI 还是旧的，一次是 faio-cov 修好但 CLI 还是旧的）。
    跑 e2e 的脚本里必须显式 `cargo build -p faio-cli`，并打印二进制时间戳自证。

14. **ad-hoc 测试脚本必须显式设 `CARGO_TARGET_DIR=/tmp/target-lead`**，否则
    `cargo build` 去 `~/fuzz-all-in-one/target`、而脚本执行的是 `/tmp/target-lead` 的旧二进制。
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

## 环境核对 2026-11-07T10:36:28+08:00

- 内核: Linux 6.6.87.2-microsoft-standard-WSL2 / Ubuntu 22.04.5 LTS
- 逻辑核: 32；内存: 15884MB；swap: 4096MB
- workspace 成员: 8 个（faio-core/store/exec/cov/llm/agents/cli/testkit）；另有 crates/ff-agent/ 孤儿目录未纳入成员
- 靶子: 2 个 (smallvec, arrayvec)
- 工具链: 1.101.0-nightly / cargo-fuzz 0.13.2
- crates 镜像: sparse+https://rsproxy.cn/index/
- LLM 凭据: **缺失**（OPENAI_API_KEY / OPENAI_BASE_URL / OPENAI_MODEL 均未设置）
- M0 状态: faio-core traits + faio-llm openai/replay 已改（未提交），测试 163 通过 / 0 失败


### LLM 凭据（2026-11-07T10:39:47+08:00）
- 方案 A：scripts/llm-env.sh 从 ~/FuzzAgent/.env 读取 OPENAI_API_KEY/BASE_URL/MODEL，不复制、不打印；GITHUB_TOKEN 不导出。
- 实测：max_tokens=1 的 ping 返回 HTTP 200，模型 qwen3.8-flash。
- 注意：completion_tokens=114（其中 reasoning 110），说明该模型按推理 token 计费，cost 下限远高于 max_tokens 的直觉值。

## M1 完成（2026-11-07T10:43:34+08:00）

- 新增 `crates/faio-agents/src/environment.rs`：目录布局、越界写拒绝（含 `..` 逃逸）、退出产物门控。
- 门控是纯词法路径规范化 + 本轮新增文件计数，不依赖外部状态。
- 测试 7 条：布局创建 / 合法写 / 越界写 / 路径逃逸 / 空手退出被拒 / 有产物放行 / 假 LLM 四步流程。
- 假 LLM 流程验证：越界写→observation 含「越界写入被拒绝」；空手 exit→含「退出被拒绝」；写对后再 exit→接受。
- 全工作区测试：(见上方实测)

## M2 完成：Manager + 3 个 agent 跑通一轮（2026-11-07T11:41:40+08:00）

### 新增代码（只加不改，未重写任何已有 crate）
- `crates/faio-agents/src/session.rs`（1051 行）：`AgentSession` = FuzzAgent `BaseAgent` 等价物。
  独立历史、`MAX_AGENT_EPOCHS`、原生 function calling、**可被拒绝的 exit**、
  token 两级处理（80% 注入收尾提醒 / 100% 强制终止）、工具白名单拒绝、错误回灌。
  完成判据两种：`Artifact`（目录有新产物）与 `ArtifactAndVerified{tool}`
  （最后一次写之后必须成功跑过该工具——改完不重建不许走）。
- `crates/faio-agents/src/tool.rs`（1087 行）：`Tool` trait + 白名单注册表 + 文件沙箱
  （写走 Environment 门控，读限源码树与产物目录）+ 文件导航（open/goto/scroll，
  WINDOW=100 OVERLAP=2）+ find_file/search_file + bash（120s 超时，225 行截断）。
- `crates/faio-agents/src/tool_rust.rs`（884 行）：`compile_and_check_harness`
  （搬源码进 fuzz/fuzz_targets、注册 [[bin]]、`cargo +nightly fuzz build --sanitizer=address`）、
  `run_fuzz_target`（语料/artifact 目录、超时、统计解析、`run.json` 落盘）、
  `observe_current_states`（含"本轮缺口"结论）、`generate_coverage_guidance_report`。
- `crates/faio-agents/src/orchestrator.rs`（707 行）：`RoundDispatcher` = Manager 的
  `send_agent_task` 执行者（同步阻塞）；Manager 无 exit/无 bash；本轮目标 = harness+compile+
  campaign+guidance，达成即 `GoalReached`。
- `crates/faio-agents/src/prompt.rs`（170 行）：Manager / Harness / Executor / Coverage 四套提示词。
- `crates/faio-cli/src/runner.rs`（73 行）+ `faio agent-round` 子命令：tokio 子进程、并发读管道、
  超时 `start_kill`、独立进程组。**缺 LLM 凭据直接报错，不回退确定性路径。**

### 测试
- `cargo test --workspace`：**200 passed / 0 failed / 3 ignored**（M1 结束时 170）。
- faio-agents 单测 73 条，包含：白名单越界、gate 拒绝退出、token 两级、
  "改完必须重新验证"、编排级"假 LLM 四角色 + 假 runner 跑完整一轮"、轮次耗尽不臆造完成。

### 真实 LLM 跑轮记录（arrayvec 0.7.8，qwen3.8-flash）

| 轮 | 预算 | 结果 | tokens | 关键观察 |
|---|---|---|---|---|
| R1 | 60s/30/16 | 轮次耗尽，guidance=0 | 1,734,480 | **exit 没进工具表**，三个 agent 全部刷到上限；Manager 用 bash 自己读代码 |
| R2 | 60s/16/10 | 轮次耗尽，guidance=0 | 395,083 | harness 编译通过；executor 正常 exit（4,169,130 execs / cov 498 / ft 2634）；Manager 10 轮没派 coverage |
| R3 | 60s/20/8 | 轮次耗尽 | 304,394 | harness 正常 exit（16 轮，13KB 状态机）；Manager 8 轮被 harness 重派吃光 |
| R4 | 60s/16/12 | **本轮目标达成** | 955,814 | harness→编译→campaign→guidance 全链路；guidance 10018 字节 |

R4 产物（真实落盘，可复核）：
`/home/wlk/runs/arrayvec-agent-round4/`
- `harnesses/harness_0001.rs`（418 行，ArrayVec/ArrayString 状态机，libfuzzer_sys）
- `fuzzers/fuzzer_0001/run.json`：`execs=0 cov=0 crashes=1 exit=77`
- `coverage_guidance/harness_0001_guidance.md`：目标 API 组（带 `arrayvec.rs:行号`）+
  必需 helper + 期望参数/调用序列 + seeds + dictionary
- `round_report.md`

### 这一轮暴露并已修掉的真问题
1. **`exit` 从没进过模型的工具表** → 三个 agent 全部撞满轮次。修：session 在
   `allow_exit` 时注入 exit schema（会话拦截，不走注册表）。R1→R2 直接可见差异。
2. **门控用 `mtime >= started` 判断"本轮新文件"在 WSL2 上失效**（ext4 mtime 比
   `SystemTime::now()` 早几毫秒，实测 `newer_than_started=false`）。修：改成
   **目录快照差异**（路径→(mtime,len)），新增"重写已存在文件也算进度"用例。
3. **Manager 用 bash 做探查**：R1 里 10 轮烧 85k tokens 没推进派活。修：Manager
   白名单去掉 bash（对 FuzzAgent 的**刻意偏差**，理由写在 `MANAGER_TOOLS` 注释里）。
4. **harness_id 由模型自己发明**：R1 出现 `arraystring_001` 野靶 + 手工编译。修：
   派活时注入 canonical id；`run_fuzz_target` 要求 `harnesses/harness_<id>.rs` 存在，
   不允许跑 bash 手搓出来的二进制。
5. **模型不知道自己已经完成**：修：产物就绪时在 observation 末尾追加
   "（门控状态：本轮产物已就绪，现在调用 exit 是合法的。）"——告知门控状态，不替模型决策。

### 已知缺口（下一里程碑要处理，不许当"已知限制"糊过去）
- R4 的 campaign 在**第 2 个 exec** 就 `exit=77`：harness 调 `ArrayString::remove(idx)`
  未 clamp，命中 arrayvec 文档承诺的 panic（`array_string.rs:374`）。所以 `cov=0`。
  这正是 **M5 的 harness-error 分类**案例：需要 triage 出"契约内 panic"并回灌 Repair 指令，
  否则覆盖率永远是 0。M2 的验收是"一轮跑通"，不是"覆盖率好看"，但这条必须接着修。
- 单个 harness agent 一轮 200k–270k tokens：探索期太长（bash 反复读源码）。
  M4 的 guidance 落地后应把"探索"变成"按 guidance 写"。
- 覆盖率解析仍是 `run.json` 里的 libFuzzer `cov:`，六级覆盖（M4）未接。

### 费用
本轮 4 次真实跑轮累计 **3,389,771 tokens**（实测，来自各轮 `round_report.md`/日志）。
单价未验证（token-plan 计费口径未知），因此**人民币金额记为未验证**；
按常见 qwen-flash 价位估算在个位数到十几元之间，接近 ¥20 阈值前会先报。

## M2 收尾（2026-11-07T12:20+08:00，审计后的三件修补）

审计裁决指出了三个必须补的洞，已全部落成代码 + 断言：

1. **run.json 三态**：崩溃/超时早退时 libFuzzer 不打印汇总，此时
   `stats:"missing"` 且 `execs/coverage/features` 写 `null`，不再写 0。
   `0` 是"测到零"，`null` 是"没测到"。断言：`crashed_campaign_records_null_not_zero`。
2. **guidance 证据门**：正文里声称"某个具体输入会崩/不会崩"时，写入前用该 harness
   的二进制实际跑这个输入；对不上就拒绝整份 guidance。
   断言：`evidence_gate_rejects_false_crash_claim` /
   `evidence_gate_rejects_false_no_crash_claim` / `evidence_gate_accepts_true_crash_claim`。
3. **工具表结构测试**：每个专家 agent 广播的 schema 必须 ⊆ 白名单且含 `exit`；
   Manager 不得广播 write/bash/exit/编译/跑 fuzz；Coverage 不得有写工具。
   断言：`every_expert_agent_broadcasts_exit_and_only_whitelisted_tools` 等三条。

顺带修掉两个证据完整性问题（审计点出的"两个小洞"之外，自查发现的）：
- **stale build**：`compile_and_check_harness` 先删旧二进制再编译，编译返回 0 后
  仍校验产物比源码新；`run_fuzz_target` 拒绝二进制比源码旧的 campaign。
  实测依据：R4 的 fuzz_targets 在 11:29:50 更新，但二进制还是 11:26:31（R3 的），
  而 R4 的 run.json 把旧二进制的结果记到了新 harness 头上。
- **疑似旧二进制**：证据门/run.json 都记录 `binary_sha256`，campaign 与产物可对账。

`docs/deviations.md` 新增：D1 Manager 无 bash（含可证伪的代价）、D2 exit 由会话注入、
D3 run.json 三态、D4 证据门、D5 二进制新鲜度。

### 已知坑（给它一个名字：**自信伪证 / Confident False Evidence, CFE**）

第 4 轮 coverage agent 用一套看似严谨的推理（`0x0a` 被 lossy() 当长度吃掉、
arm 20 需要 0x14）得出"`0a` 到不了 remove、最短复现是 `00 14`"，并写进了 guidance
和 seeds。审计用二进制实测推翻：`0a` **恰好**崩在 `array_string.rs:374`，`00 14` **不崩**
（我在 2026-11-07T12:09 又独立复跑了一遍，结论一致）。

这是本项目最危险的失败模式：**一个 agent 自信地给出可被一条命令推翻的结论，
而流水线里没有任何东西去推翻它**。论文的核心主张是"每个决策扎根于运行时证据"。
对策是 D4 的证据门；**残余风险**：只写"结构结论"、不落到具体字节的句子绕得过这道门，
所以 M4 的六级覆盖数据必须来自插桩而不是 agent 转述。

## M3 部分完成：K 路 campaign 并发 + 归因（2026-11-07T12:18:29+08:00）

### 新增
- `crates/faio-exec/src/campaign_set.rs`（K 路并发引擎，与 executor 分工明确）：
  - `executor` = 同一个 harness 起 N 实例共享 corpus（实测覆盖率死的，32 路吃 14.8 GB）；
  - `campaign_set` = **K 个不同 harness × 各 1 进程 × 各自 corpus 快照**，各自判 plateau；
  - 硬上限 `MAX_CAMPAIGNS = 12`；每路 6 片默认，连续 2 片无新增语料即判 plateau；
  - 一路崩溃收敛成 `CampaignStatus::Aborted`，**槽位释放、不参与归因**；
  - 覆盖统计是 `Option`：进程在汇总前退出 = `None`（未测量），不是 0。
- `faio campaign-set` 子命令（不花 LLM 钱）：编译全部 harness → 建独立 corpus 快照 →
  并发跑 → 轮末合并 corpus → 写 `attribution.md/json` + 每个崩溃槽位的 `crash_reports/repair_<id>.md`。
- **panic 回灌通道**：Repair 指令只给事实（panic 位置、artifact、日志、覆盖缺失），
  **不做因果裁决**；要求 Harness Generator 自己读源码判断，并用下一轮 campaign 自证修复。
- `observe_current_states` 增加 repair 指令列表——下一轮派活时 Manager 能直接看到。

### 实测（`~/runs/m3-campaign-set/`，8 个 harness 混合集）

| 指标 | 实测 |
|---|---|
| 同时在跑的 fuzzer 进程 | **8**（`ps -eo comm` 采样，36 次采样） |
| 总 RSS 峰值 | **3935 MB**（< 6 GB 目标） |
| 槽位 | 8（成功 5 / Aborted 3 / 编译淘汰 0） |
| 成功槽位 execs 合计 | 47,396,468 |
| 新增语料合计 | 2018（轮末合并 2002，去重后） |

归因表（每路独立，不是并集）：

| harness | 状态 | 片 | execs | cov | ft | corpus | crashes | plateau |
|---|---|---|---|---|---|---|---|---|
| 0001 | Measured | 3 | 3,608,663 | 498 | 2635 | 581 | 0 | 未收敛 |
| 0002 | Aborted | 1 | 2 | 未测量 | 未测量 | 0 | 1 | — |
| 0003 | Measured | 3 | 2,292,167 | 471 | 3145 | 958 | 0 | 未收敛 |
| 0004 | Measured | 3 | 6,243,751 | 296 | 1526 | 460 | 0 | 未收敛 |
| 0005 | Measured | 3 | 14,340,218 | 61 | 105 | 19 | 0 | plateau@3片 |
| 0006 | Measured | 2 | 20,911,669 | 14 | 14 | 0 | 0 | plateau@2片 |
| 0007 | Aborted | 1 | 5 | 未测量 | 未测量 | 1 | 1 | — |
| 0008 | Aborted | 1 | 1 | 未测量 | 未测量 | 0 | 1 | — |

三个 Aborted 的 panic 位置（真实捕获，写进了 Repair 指令）：
- 0002 → `arrayvec/src/array_string.rs:374:21`
- 0007 → `arrayvec/src/arrayvec.rs:311:13`
- 0008 → `fuzz_targets/harness_0008.rs:6:9`（**panic 落在 harness 自己源文件里**，artifact 是空输入）

### 诚实说明
- 我原计划"6 好 + 2 死"，实际是 **5 好 + 3 死**：两个历史轮次的 harness 也会在
  `remove` 未 clamp 上崩。混合集的意图（验证故障隔离）不受影响，但"历史 harness 可用"
  这个假设是错的。
- `harness_0006`（我手写的只读 harness）2 片就 plateau、cov 只有 14 —— 它太小，
  这不是并发引擎的问题，是 harness 太弱。
- **还没做的**：LLM 轮内 K 路生成（Manager 一轮产出 K 个 harness 并行生成 → 编译 →
  campaign-set → guidance）。当前 `agent-round` 仍是 1 个 harness；并发引擎已经能独立驱动。

## M3 接线：K 路扇出进 LLM 轮 + 预算闸门（2026-11-07T12:37:12+08:00）

### 做了什么
- **`harness` 一次派活扇出 K 路并行会话**：每路独立历史、独立 id、独立编译，
  互不共享上下文；任务里固定写明"你是第 i/K 路、harness_id=`XXXX`、exit 里声明 API 组"。
- **`executor` 派活 = K 路 campaign**（经 `CampaignRunner` 缝，faio-agents 不依赖 faio-exec）：
  - 先做**编译清扫**：缺二进制或二进制比源码旧的 harness 重新编译，失败记"编译淘汰"；
  - 再并发跑 campaign-set；归因表 + 每个失败槽的 Repair 指令落盘。
- **预算闸门**：`RoundConfig.max_round_tokens`（默认 1.5M）。到线时 Manager 收到
  "预算已用尽"的派活错误，会话以 `Stopped` 结束并在报告里写明——**不是静默降 K，也不是谎报完成**。
- Manager 白名单再收窄到 **只有 `observe_current_states` + `send_agent_task`**
  （实测 Manager 会拿 open/search_file 读源码，把 manager_epochs 吃光）。

### 两次真实 K=2 跑轮（都从空产物目录开始）

| 轮 | tokens | 结果 | 关键观察 |
|---|---|---|---|
| k2 | 335,107 | 轮次耗尽，guidance=0 | 两路 harness 真并行（epoch 交错）；0002 编译后又被改导致二进制过期，被清扫逻辑拦下 → 只有 1 路进 campaign |
| k2b | **1,064,401** | 轮次耗尽，measured=0，guidance=1 | 0001 正常 exit 并编译；campaign 在 `arrayvec.rs:311:13` 崩（Aborted）；0002 撞 token 上限未编译，被"编译淘汰"；**Manager 重复派了两次 coverage**（各 ~290k tokens） |

k2b 归因表（真实落盘）：
```
| 0001 | Aborted | 201 | 未测量 | 未测量 | 59 | 2 | 未收敛 |
## 失败槽位
- 0001: Aborted panic=/home/wlk/targets/arrayvec/src/arrayvec.rs:311:13
## 编译淘汰（1 个）
- 0002: 编译失败（exit=1，timed_out=false）
```
→ `crash_reports/repair_0001.md`、`attribution.md` 都已生成。

### 这一轮暴露的问题（按严重度）
1. **单轮 token 花超了预期**：K=2 一轮 1.06M（其中两次 coverage 各 29 万）。已加预算闸门，
   但仍需在 M4 把 coverage 的上下文组织（只开 2 个文件却烧 29 万）修掉。
2. **Manager 会重复派同一个活**（k2b 派了两次 coverage）：`observe_current_states` 已经显示
   guidance=1，但管理器仍重派。M4 要在观察里直接给"下一步唯一推荐动作"。
3. **两次跑轮都没有拿到 measured campaign**：0001 的 harness 在 `arrayvec.rs:311` 崩。
   这可能是**真的库缺陷**（M5 才做三分类），也可能是契约 panic；现在只有事实、没有结论。
4. `harness_0002` 撞 300k token 上限仍未写完可编译的 harness —— 单路预算偏紧。

### 结论
- **并发引擎与归因是可用的**（M3 的硬指标已在 `~/runs/m3-campaign-set` 验证：8 进程 / 3935 MB / 槽位隔离）。
- **LLM 侧的 K 路扇出能跑**，但"一轮跑完并产出 measured campaign"还没稳定复现：
  卡在 harness 质量与 Manager 重复派活，这两条是 M4 的输入。
- 累计 LLM 消耗：3,389,771 + 335,107 + 1,064,401 = **4,789,279 tokens**（金额仍未验证）。

## M3.5 完成 + 门通过（2026-11-07T13:09:35+08:00）

### 三件事（审计要求的最小集）
1. **panic 站点表**（`crates/faio-agents/src/panic_table.rs`）：静态扫描 crate 源码，
   列出 `panic!` / `panic_oob!` / `assert!` / `assert_eq!` / `unreachable!` 站点，
   标注所在函数与"文档是否承诺 panic"。每轮落盘 `panic_sites.md`。
2. **崩溃按表分类**：`ContractPanic`（落在已登记站点）/ `HarnessCode`（落在 harness 源文件）/
   `Candidate`（表外）/ `Unknown`。归因表与 Repair 指令都带分类。
3. **生成器常驻约束**：整张表 + "`try_*` 只对容量返回 Err、索引越界照样 panic"
   写进 Harness Generator 的 system prompt（**每轮都在**，不是每轮 repair 一次）。

### 顺路活（审计指定）
- **阶段机 + LegalActions**：`HarnessPending → CampaignPending → RepairPending →
  CoveragePending → RoundComplete`。`send_agent_task` 在入口拒绝不在 LegalActions 里的派活，
  重复派活在结构上不可能。observation 里带 `Stage / LegalActions / AlreadyDone / Blockers`。
- **编译淘汰拆标签**：`CompileFailed`（代码本身编不过，应重生成）vs
  `BudgetExhausted`（预算打断，应提高预算）——两者响应完全不同，不再混成一个。
- **预算感知扇出**：按剩余预算决定本次最多扇出几路；不够一路就显式拒绝，不静默降 K。
- **coverage 单次预算 80k**（实测：两路各 98k/92k 撞线后第三路 24k 成功交付），
  harness 单槽 450k。
- **删掉 `crates/ff-agent/` 孤儿目录**。

### 门：`--k 2` 一轮（`~/runs/m35-gate2`）
```
round: stage=RoundComplete outcome=本轮目标达成
harnesses=2 campaigns=2 measured=2 guidances=1 tokens=655,217（上限 1,200,000）
| 0001 | Measured | execs=1,744,307 | cov=659  | ft=3683 | corpus=1294 |
| 0002 | Measured | execs=2,203,703 | cov=1396 | ft=7213 | corpus=3163 |
```
**门条件满足**：至少 1 路 execs ≥ 1e4 且 cov 实测非 null（两路都满足）。

### panic 表的组成（与审计口径的对账）
- 全表 **22 条** = `panic!` 5 + `panic_oob!` 3 + `assert!` 9 + `assert_eq!` 5。
- 审计说的"8 个"= 只数 `panic!` + `panic_oob!`（5+3=8）——**与实测一致**；
  我的表是超集（多收了 assert）。
- 已知噪声：`char.rs` 的 5 条全在 `test_encode_utf8*` 测试函数里（扫描器不跳过
  `#[cfg(test)]`），不会影响分类（测试代码不进 fuzz 二进制），但会让表看着比实际大。

### 这一轮暴露的、还没修的
- coverage agent 会撞 80k 上限（98k/92k 各一次），需要按"先读结构化事实、再定点看源码"
  重排提示词与工具；第三次 24k 成功，说明方向对、上下文组织还需压。
- Manager 在 coverage 没产出时会重派 coverage（阶段机判定它仍合法）。这符合设计，
  但两次 92k 的代价提示：需要"同一阶段同一 agent 连续两次失败 → 升级为 Blockers"。

### 累计 LLM 消耗（实测 tokens）
3,389,771（M2 四轮）+ 335,107 + 1,064,401（M3 K=2）+ 1,540,373（M3.5 门第一次，预算被打穿）
+ 655,217（M3.5 门第二次）= **6,984,869 tokens**。人民币金额仍未验证。

## M4 完成：六级覆盖 + K 条具体 guidance（2026-11-07T13:28:34+08:00）

### 六级覆盖（插桩，不是转述）
- `faio-cov/src/profile.rs`：解析 `llvm-cov export`，只保留 `<src>/src/` 下的函数与分支；
  **注意**：branch 数据必须带 `RUSTFLAGS=-Zcoverage-options=branch`，否则 `branches` 为空——
  这时工具明确报"没有 branch 数据"，不把 0 当成"全未覆盖"。
- 六级：`project / module / file / api / function / branch`，全部落在 `digest.md`。
- `faio coverage --src --out`：`cargo fuzz coverage`（branch 插桩）→ `llvm-cov export` →
  **过 `rustfilt` demangle**（实测 `-Xdemangler` 对 export 不生效）→ profile.json + digest.md +
  coverage_report.md。

实测（arrayvec，m35-gate2 的两份 corpus）：
```
harness_0001: branch 31/52 (59.6%)  function 133/300
harness_0002: branch 17/17 (100%)   function 133/134
```
分文件：arrayvec.rs 27/47（未覆盖 20）、arrayvec_impl.rs 4/5、array_string.rs 0/0。

### K 条 guidance（一槽一会话、并行）
`faio guidances --src --out --harness 0001 --k 8`
- **分组由代码定**：从 digest 的 `## api` 取未覆盖 API 名，轮转分给 K 个 slot；
  API 组不相交是**构造出来的**，不是靠模型自觉。
- 每个 slot 一个独立会话、独立上下文，只写自己那一份。
- 确定性验收（`guidance_validation.md`）：三节齐全（目标 API 组 / 必需 helper / 期望参数值或序列）+
  API ⊆ 分配组 + 两两不相交 + API 名必须在摘要里（拒绝编造）。

**验收结果：8/8 通过**
| slot | API 组 |
|---|---|
| 1 | push_unchecked, try_insert |
| 2 | pop_at, truncate |
| 3 | pop |
| 4 | swap_pop |
| 5 | as_mut_slice |
| 6 | as_slice |
| 7 | clear |
| 8 | push |

**独立核对（不信任 guidance 叙述）**：把每槽 API 拿去源码定位定义行：
```
slot1 arrayvec.rs:230  arrayvec_impl.rs:54  arrayvec.rs:309
slot2 arrayvec.rs:443  array_string.rs:341  arrayvec.rs:249  arrayvec_impl.rs:76
slot3 array_string.rs:313 arrayvec.rs:349 arrayvec_impl.rs:61
slot4 arrayvec.rs:396
slot5 arrayvec.rs:730 arrayvec_impl.rs:25
slot6 arrayvec.rs:725 arrayvec_impl.rs:17
slot7 array_string.rs:391 arrayvec.rs:254 arrayvec_impl.rs:72
slot8 array_string.rs:208 arrayvec.rs:179 arrayvec_impl.rs:39
```
八组定义行两两不同 → 8 条确实指向不同代码区域。

### 本轮修掉的真问题
1. **Coverage agent 用 bash 探查**：第一次跑 13 次 bash、132k tokens、0 份 guidance。
   已把 bash 从 Coverage 白名单移除（D3 偏差记录再添一条），随后 8 个 slot 全部落盘。
2. **一槽一会话**：单会话连写 8 份会中途 token 耗尽（实测 16 轮只写出 3 份）。
3. **guidance 工具 `slot` 改必填**：有一次 slot 1 写成 `harness_0001_guidance.md`（缺 slot），
   校验直接判"slot 1 没有落盘"。现在缺 slot 会报错让模型重试。
4. **验收器抽取规则**：一开始把散文里的反引号、泛型实例名都当 API，误判编造；
   改为只认小节里的名字行/列表项，且必须命中摘要函数表。
5. **证据门真的在工作**：多个 slot 的第一版因"声称某输入会崩、实测不崩"被拒绝，
   改写成结构性结论后才放行（slot 3 被拒 2 次、slot 5/slot 1 各 1 次）。

### 诚实缺口
- `crates/ff-agent/` 已删；`runs/m35-gate2/coverage_guidance/harness_0001_guidance.md` 是
  缺 slot 时写错路径的遗留文件（内容有效但不参与验收），保留作证据、不参与 M4 结论。
- **本阶段 guidance 三轮会话的 token 合计没被记录**（guidances 子命令此前不打印合计）。
  已修：现在会打印 `本轮 guidance 会话合计 tokens`。已知单槽样本：224k（撞 220k 上限）、
  260k（撞 260k 上限）；其余未验证。

## M4.5 完成：panic 表修正 / 固定分母 / gap 分配（2026-11-07T13:34:30+08:00）

### A. panic 站点表修正
- 排除 `macro_rules!` 定义体里的 `panic!`（用花括号计数屏蔽整块）；
- 排除 `#[cfg(test)] mod` 与 `#[test]`/`test_*` 函数；
- 文档承诺判定改为"fn 自己的连续 `///` 块里出现 `Panics`"（arrayvec 写的是
  `***Panics***`，不是 `# Panics`——上一版按后者找，所以 22/22 全"未标注"）；
- 函数名补全（`pub(crate) fn` / `unsafe fn` / `async fn` 等前缀）。

实测（`ARRAYVEC_SRC=~/targets/arrayvec cargo test -p faio-agents --lib scan_real -- --ignored`）：
```
站点数：14
arrayvec.rs:311  panic_oob!  try_insert   文档承诺=是
array_string.rs:374  panic!  remove        文档承诺=是
char.rs 0 条（全是 test_*）；lib.rs 0 条（全在 macro_rules! 体内）
所有站点函数名都已解析
```
**回归**：k2b 那条已知输入 `arrayvec.rs:311:13` → `ContractPanic`（不是 Candidate）。

### B. 固定 crate 级分母
- `Denominator::freeze` 取所有已测 harness 的并集（分支按 `file:line:col` 认身份），落盘
  `coverage/denominator.json|md`；project 级改用固定分母，其余级标注"仅本二进制可比"。
- 实测：**两份 digest 的分母都是 35**；0001 覆盖 20/35 (57.1%)，0002 覆盖 9/35 (25.7%)。
  0002 之前那个 `17/17 = 100%` 消失——它只是分母缩水。
- 残余：并集分母仍小于"理论全量"（从未被实例化的泛型不在内），需要"链接全部"的参照构建。

### C. 分配器改按未覆盖分支数
- 解析 digest 的 `branch c/t`，`uncovered = t-c`，只保留 `>0`，降序分配；任务里写明该槽
  背后的未覆盖分支数；真实 gap 少于 K 时**显式降 K**。
- 实测 `--print-plan`：
```
真实 gap 4 个 → K 从 8 降为 4
slot 1 try_insert（2）  slot 2 pop（1）  slot 3 pop_at（1）  slot 4 swap_pop（1）
```
  `as_slice` / `as_mut_slice` / `push` / `clear` 已不再成为 slot（它们是 0/0 的直筒包装）。

### 顺带
- `runs/m35-gate2/round_report.md` 已注明：写错路径的 `harness_0001_guidance.md` 是遗留文件，
  **不参与结论**。

## M5 完成：崩溃三分类 + 机械锚定 + panic 回灌（2026-11-07T13:52+08:00）

### 先补审计指出的产物缺口
- `faio panic-table` 新增：重新生成并落盘 `panic_sites.md` + `panic_sites.meta.md`（含 sha256）。
  实测 m35-gate2 与 m3-campaign-set 都重写为 **14 条**，`arrayvec.rs:311` 与
  `array_string.rs:374` 文档承诺=**是**，sha `570128e2…`。旧 22 条那份被覆盖。
- `run_round` 现在**每轮开始**就写 panic 表并记 sha，`RoundReport` 里带 `panic_table_sha=…`，
  triage 只读带 sha 的这份。
- `observe_current_states` 在没有 `run.json` 时读 `attribution.md`（campaign-set 只写后者），
  不再让 agent 看到陈旧的 "stats=not-run"。
- `denominator.md` 补三行：单位定义（源码级 file:line:col ≠ llvm-cov region 计数）、
  参与并集的 harness 清单、`denominator.json` 的 sha256。
- coverage 提示词从"不要读"改成"定点读"：按 blocker 的 `file:line` `goto` ±30 行，
  单次 40–80 行，一次分析 1–3 个窗口。

### triage 的四条硬规则（写死在 `faio-agents/src/triage.rs`，不交给 LLM）
1. **机械锚定**：`HarnessError` 必须给 `文件:行`（契约站点或 harness 源码行）；
   `LibraryBug` 必须有可执行复现命令；`Flaky` 必须有三次重放的退出码/栈顶对比。
2. **重放必须 3 次**（少于 3 次直接拒绝）。
3. **`Candidate` 的 repair 不许加 guard 吞掉崩溃**（文本层面强制写入）。
4. **修复后自证**：`verify_fixed(measured, execs)` = `Measured && execs >= 1e4`。

判定顺序：重放里有一次不崩 → `Flaky`；三次都崩但**归一化后**栈顶不同 → `Flaky`；
否则按 panic 表分类：契约站点/harness 源码 → `HarnessError`；表外 → `Candidate`。
栈顶比较前会归一化线程 id `(700)` 与 `0x…` 地址——不归一化会把确定性崩溃误判成 flaky（实测踩过）。

### 实测（`faio triage`，3 次同二进制同输入重放）
```
harness_0007 → harness-error  锚点 /home/wlk/targets/arrayvec/src/arrayvec.rs:311（ContractPanic）
harness_0008 → harness-error  锚点 fuzz_targets/harness_0008.rs:6（harness 自身源文件）
```
两份 `crash_reports/harness_*_triage.md` 都带：判定 / 机械锚点 / 复现命令 / 三次重放 /
panic 表 sha / 改动摘要栏。

### 诚实缺口
- 还没有一次真实的 **repair→修复→下一轮自证** 闭环：`verify_fixed` 只有单测，
  `repair` 的"改动摘要"栏目前是模板，等下一轮 agent 真去填。
- 还没有真实的 `library-bug` 案例（表外确定性崩溃）跑过；只有单测覆盖该分支。
- `triage` 目前是**独立命令**，还没接进 `agent-round` 的自动流水线（下一轮接）。

## M5 接线：triage 进流水线 + 一次真实闭环（2026-11-07T13:53:32+08:00）

### 做了什么
- `run_campaign_set` 里，**Aborted 槽位自动做 3 次同二进制同输入重放 → 机械三分类 →
  写 `crash_reports/harness_<id>_triage.md`**（判定/锚点/复现命令/三次对比/panic 表 sha/改动摘要栏）。
- Harness 下一轮派活时自动带上"上一轮判定 + 锚点 + 先读 triage 报告"。
- **裁定以重放位置为准**：campaign 的 `panic_at` 是从日志尾部抽的，可能对应另一个 crash 文件
  （本轮实测出现"记录 311 / 重放 375"的不一致），不一致时记 warn 并以重放为准。
- `RoundReport` 输出 `triage: 0007=harness-error, 0008=harness-error` 与 `panic_table_sha`。

### 实测（`~/runs/m5-loop/`，种一个已知会崩的 harness_0007 后跑一轮 k=2）
```
stage=RepairPending  tokens=996,575  panic_table_sha=570128e2…
harnesses=2 campaigns=2 measured=0 guidances=0
triage: 0007=harness-error, 0008=harness-error
| 0007 | Aborted | 137   | 未测量 | ... | 2 crashes | 分类=ContractPanic(arrayvec.rs:311) |
| 0008 | Aborted | 13559 | 未测量 | ... | 2 crashes | 分类=HarnessCode(harness_0008.rs:284) |
```
两份 triage 报告都带三次重放对比（#1/#2/#3 exit=77、栈顶一致）与可执行复现命令。

### 诚实缺口（M5 的核心闭环没跑通）
- **"repair → 修复 → 下一轮自证"没有成功过一次**：本轮两个槽位最终都崩（0008 是 LLM 自己写的
  harness 在第 284 行崩），measured=0，`verify_fixed`（Measured && execs≥1e4）仍只有单测。
- 原因不是 triage 判错（两次判定都对），而是**harness 生成质量**：0008 的 13,559 execs 之后
  仍崩在自己代码里；Manager 在 RepairPending 里耗掉 12 轮也没拿到一个 measured 槽。
- 因此 M6（2 crate × ≥2h 无人干预）现在开跑只会产出"全 Aborted"的报告，**建议先解决
  harness 生成的成功率**（修复提示词/给更多轮次/或让 Repair 走一次专门的"只改崩溃点"的小会话）。

## M5 闭环打通：注入缺陷的 repair 门通过（2026-11-07T14:02:10+08:00）

### 审计指出的关键点，全部落进代码
1. **triage 报告以 panic message 为一等公民**：重放时抓 `panicked at` 下一行
   （`called Result::unwrap() on an Err value: CapacityError: insufficient capacity`），
   并据此生成 `hint`（容量类 → `remaining_capacity`/`try_*`；越界 → clamp；UTF-8 → char boundary）。
   位置只作兜底。
2. **两类 verdict 的验收互为镜像**（模板分开写）：
   - `harness-error`：该 crash 输入 **exit=0 不再崩** + `execs >= 1e4`；
   - `Candidate`：崩溃**必须仍可复现**，不许加 guard 吞掉。
3. **repair 是"在能跑的版本上打补丁"**：输入 triage 报告 + harness 崩溃行 ±40 行；
   `--verify-only` 可离线复验。
4. **编译兜底**：会话可能 token 到线没来得及 compile/exit，repair 自己用
   `CompileHarnessTool` 再编译一次，否则会拿旧二进制验证"没崩"（实测踩过：第一次门失败就是这个）。

### 注入缺陷门（`~/runs/m5-repair/`）
注入：m5-loop 的真实 0008 harness（284 行 `if !sb.is_full() { sb.push_str("ab"); }`，
`is_full()` 只看 len==capacity，剩余 1 字节时不算满但塞 2 字节溢出）。
崩溃输入：`crash-6d6ac118…`（`CapacityError: insufficient capacity`）。

repair 会话（275,861 tokens，17 轮，**未主动 exit**）改出的关键 diff：
```
- if !sb.is_full() {
+ // 前置条件：push_str("ab") 需要 2 字节余量
+ if sb.remaining_capacity() >= 2 {
```
验收（`crash_reports/harness_0008_repair.md`）：
```
| 编译通过（工具兜底） | 通过 | sha256=83d082d6…（926ms） |
| 崩溃行附近出现容量/边界判断 | 通过 | 窗口 244–324 |
| 该 crash 输入不再崩（exit=0） | 通过 | exit=0 |
| campaign Measured 且 execs >= 1e4 | 通过 | status=Measured execs=496,857 cov=Some(842) |
```
→ **第一次真实闭环：repair → 编译 → 崩溃消失 → Measured（execs 49.7 万，是门槛的 49 倍）**。

### 还没做的（M6 解冻条件）
- [x] 注入缺陷的 repair 门通过（上表四条）
- [x] 一次 campaign `Measured` 且 `execs >= 1e4`
- [ ] 连续 2 轮不出现"Manager 卡在 RepairPending"（要再跑轮次验证）
- [x] 单轮 tokens ≤ 1.5M（本门 275,861 + campaign 10s，远低于）
- [ ] Manager 的"同槽 repair 失败 2 次 → 改从头生成 → 再失败标 Dropped"尚未实现

## M5.5 进化实验：**未证实**（guidance 是骨架，+7 不能归因）（2026-11-07T14:25:17+08:00）

### 实验（3 轮，K=2，guidance 逐轮传递，`~/runs/m55-evolve/`）
| 轮 | tokens | measured | guidance | 固定分母覆盖 | 备注 |
|---|---|---|---|---|---|
| R1 | 769,714 | 2 | 1 | 24/34 | guidance 是**骨架** |
| R2 | 825,200 | 1 | 2 | **31/34（+7）** | triage: 0002=candidate |
| R3 | 907,714 | 0 | 2 | 无 profile | 0001 在 harness_0001.rs:44 崩 |

合计 **2,502,628 tokens**。

### 结论：进化**没有**被证实
- 覆盖确实从 24/34 涨到 31/34（+7 ≥ 3 门槛），但**归因失败**：
  R1 的 guidance（`harness_0001_s1_guidance.md`）在「目标 API 组」里写的是
  `- 待核对：ArrayVec / ArrayString 公开方法清单` —— 一个具体 API 都没有。
  静态检查：G1 提取到的 API 集合 = **空**，R2 的 harness 里"出现 G1 API" = 0/0。
- 所以 +7 只能解释为**生成质量波动**，不能解释为"guidance 驱动了进化"。
- R3 更直接：0001 崩在 harness 自己写的第 44 行，campaign 没出统计，profile 缺失。

### 根因（已修）
我自己刚加的"退出邀请"+只查"有没有新文件"的退出门控，让 coverage agent 交一份
「待核对/待补」的骨架就下班了。M5.5 等于在测"guidance 驱动进化"，而 guidance 是空的。

修法：新增 `CompletionRule::GuidanceReady`（coverage agent 使用）：
- 必须含「目标 API 组 / 必需 helper / 期望参数值」三节；
- 「目标 API 组」里至少一个反引号名字，且不允许出现 `待核对`/`待补`；
- 用**目录快照差异**判"本轮新写"（WSL mtime 比 now() 早几毫秒，用 started 比会永远判否——实测踩过）。

### 其他已落地（本轮）
- `exit` 的"邀请"半边：产物就绪时在 observation 里邀请退出，连续 3 次无视 → `CompletedForced`
  （保留产物、不算失败，专门治"活干完了不肯下班"）。
- Manager repair 失败升级：同槽失败 ≥2 次禁止再打补丁（改为从头生成 + triage 当硬约束），
  ≥3 次标 Dropped 释放预算。
- repair 报告加 provenance：修补后源码 sha256 + 会话模式（repair / verify-only）。
- harness 扇出时把上一轮 guidance 逐槽注入 prompt（进化的输入端）。
## M5.5 之后：深注入 / 最小化 / M6 K=8（2026-11-07T18:04:45+08:00）

### 深注入（`~/targets/arrayvec-deep`）
注入：`truncate` 里仅当 `len() == Self::CAPACITY && new_len + 1 == len()` 时
`copy_nonoverlapping` 的 count 少减 1（ASan 读越界）。

深度**用协议测**，不靠声明：
```
无 guidance 随机 harness（步长上限 8，永远填不满 CAP=16）：
  Done 100000 runs，0 artifacts  ->  1e5 execs 找不到
确定性触发 harness（填满 16 再 truncate(15)）：
  libFuzzer deadly signal        ->  注入确实可崩
```
完整流水线（`~/runs/deep-loop/r1`，K=2）：R1 `tokens=597,153`，`triage: 0001=candidate`，
`ROUNDS_TO_FIND=1`，账本 `accepted=1`。

**诚实结论**：它对"无 guidance 随机 harness"是深的（1e5 未命中），但对 LLM 生成器
不是深的（第 1 轮就命中）——所以它仍然不能当进化基准（`rounds_to_find` 恒为 1）。

### 最小化（`faio minimize`）
`tmin` 把结果落在 `fuzz/artifacts/<target>/minimized-from-<sha>`（不是就地写），已适配。
实测：202 B（原 2 B + 200 B 填充）→ **2 B**，三次重放 exit=77、栈顶一致。

### M6 第一轮：K=8 请求，实际扇出 6（预算钳制）
`~/runs/m6-k8-r1`，2026-11-07T17:57:19 → 18:04:45：
```
harnesses=6 campaigns=6 measured=4 tokens=1,534,196
execs 合计 8,648,158（0001 2.65M / 0002 1.72M / 0003 1.47M / 0005 2.80M）
triage: 0006=harness-error, 0007=harness-error
findings_real=0  candidate=0  unclassified=0
一个 harness 槽位 LLM HTTP 400（function.arguments 非 JSON），该槽 0 tokens
```
**0 findings 的解释（三个数）**：`campaigns_measured=4`、`contract_panics/harness-error=2`、
`unclassified=0` → 不是"有东西没定性"，是 4 条可测 campaign 没崩。

**未满足**：真正的 8 路扇出需要 `--max-round-tokens ≥ 8×450k`；本轮 3.5M 上限把它钳到 6。

### 仍未做
- oracle（逻辑类注入）：未实现，设计已定（harness 里 `// ORACLE:` 标记 + triage 判别），
  需要第二个"值错但不崩"的注入靶子来验。
- M6 的 2 小时无人干预：只跑了单轮 7.5 分钟。

## 两个"限制"其实是 bug（2026-11-07T19:1x）

### 1. 预算双源钳制（已修）
`LlmConfig.max_tokens_per_round` 默认 2,000,000 是 LLM 客户端的硬闸，
而 CLI `--max-round-tokens` 只传给了 orchestrator —— 真实预算 = min(CLI, 2M)。
这解释了"传 3M 实际 2M"、K=8 后半程静默失败、M6 R2 半路死。
修法：默认改 `u64::MAX`（不再有隐藏闸），agent-round 把 CLI 值同时写入 LLM 客户端；
回归测试 `default_round_budget_is_unlimited_single_source`。

### 2. CoveragePending 空转（已修）
阶段机会派 coverage agent，但没人先算六级覆盖 —— guidance 因此是"零源码读取版"。
修法：派 coverage 之前先自调用 `faio coverage`，必须有 `coverage/denominator.json`
才继续（测试/嵌入场景跳过，避免自调用炸测试进程）。

### 3. 结论撤回
"guidance 是负证据（+2 vs +7）"**撤回为"未验证"**：那两次测量的输入不完整
（无六级摘要），且分母与 K 是否一致未记录。待修复后重测，不能把无效测量固化成结论。

### 仍未做（产品化）
- `campaign --rounds N` 多轮驱动器（guidance 前递 + 分母复用 + 每轮提交）
- 断点续跑（faio-store 的 COMMIT/resume 已存在，agent-round 没接）
- smoke / campaign 两档 preset

## 产品入口 `faio campaign`（2026-11-07T19:43:08+08:00）

一条命令跑多轮：guidance 前递（只进 inputs/prev_guidance）、分母第 1 轮冻结后续复用、
每轮必跑 coverage、每轮落账本、**断点续跑**（有 round_report.md 即跳过）、汇总 report.md。

冒烟实测（~/runs/prod-smoke，2 轮，K=2，fuzz 10s）：
```
r1: measured=1 tokens=682,150 llm_error=0 分母=31 triage 0001=harness-error
r2: measured=1 tokens=891,838 llm_error=0 分母=31 triage 0002=harness-error
再次运行同一命令 -> R1/R2 均"已完成，跳过"（断点续跑生效）
```

## 验收返修与 HEAD 证据（2026-11-07T23:40+08:00）

专家复审（验收测试工程师）判"不可签收"：证据早于全部 D 提交、D5/D1 是净回归、
llm_error 从 render 删除导致静默归零、看门狗不杀子进程、`--injected` 直通晋升、
D9/D10 未接产品链路、empty_mutation 被覆盖、K 归因不落盘、准入喂 `/proc/self/cmdline`。

本轮修复（`fix(acceptance)` 及其后续）：

- B2/D5：`denominator.branches` 是 `[file,line,col]` 数组，按对象读会塌成 `::0:0`；
  改数组解析，命中 0 时回退文本，补单测
- B3/D1：rustdoc 用 `impl.items` 定位 owner、`sig` 渲染参数/返回；解析失败返回空回退行扫描；
  测试改成真实 JSON 形状
- B4：`render()` 恢复 `llm_error` / `k_requested` / `slot_status`（消费端在读）
- B5/D19：`spawn` + `kill_on_drop` + `start_kill` + `wait`；`FAIO_ROUND_TIMEOUT_SECS` 可压测
- B6：confirmed* 必须锚点在 crate 源内、输入非空、3 次重放一致；历史假记录重跑时撤销
- M1/M2/M3：产品链路写 triage JSON（含 crate_frame）、empty_mutation 不再被覆盖、K 原因落盘
- M4：准入用真空文件；空输入崩在 crate 源内放行、崩在 harness 拒绝
- M6：report 覆盖列取本轮最好（不再按 readdir 顺序）
- M7：同 id 已在 `findings/` 时不再重复写 `near_misses/`（单测）
- triage/repair 顺序：repair 需要 triage 报告，先 triage 再 repair
- 失败轮（`round_status=failed`）不写完成标记；manifest 续跑不重置 `rounds_completed`

HEAD 实测（`~/runs/accept-head4`，tinyvec 1.13.3，K=2，fuzz 60s，1.2M 预算）：

```
r1: measured=1 tokens=704,651 llm_error=1 分母=15 覆盖=12/15 findings=0
r2（kill -9 打断后 resume）: measured=4 tokens=353,164 llm_error=0 覆盖仍 12/15
manifest.rounds_completed=2；两轮都有 campaign_round_complete.json
transcripts/index.jsonl 有 r1/r2 全量轨迹；.ff_src_sha 与源树 sha 一致
elite.json covered_branches=12 与覆盖报告 12/15 对齐（D5 用真实数据验证）
```

D19 实测：`FAIO_ROUND_TIMEOUT_SECS=20` 时子命令被杀、无残留 faio-cli 进程、report.md 落盘、
不写完成标记（`~/runs/accept-timeout3`）。

仍未实测：>=2h 无人值守长跑；真实 K 钳制事件（本轮 `k_actual=2` 无钳制）；
真实协议 400 补槽（本轮 `llm_error=1` 但没有 transcript 可归因）。

## 纠正：guidance 前递从 r3 起就是断的（2026-11-12）

### 现象

逐字节比对 `rN/inputs/prev_guidance` 与来源轮的 `coverage_guidance`：

| 运行 | r2 的输入 | r3 的输入 | r5 / r11 的输入 |
|---|---|---|---|
| audit-2 | = r1（正确） | **= r1（应为 r2）** | r4 也 = r1 |
| pltx-1 | = r1（正确） | **11/12 来自 r1** | 11/12 仍来自 r1 |

### 根因

`campaign_driver.rs` 的 guidance 前递把 `r1..r(n-1)` 全池拷进 `rN/inputs/prev_guidance`，
同名文件只拷第一份（`if !dest.exists()`）。而 guidance 文件名是
`harness_<id>_s<n>_guidance.md`，harness id **每轮从 0001 重新编号** → 跨轮文件名相撞，
r1 永远先到先得。注释里承诺的 `state/guidance_used.json` 过滤在代码里**根本不存在**。

### 影响（必须撤回的结论）

- `pltx-1` r3–r11、`tiff-1` r3–r5、`tiff-mini` r3–r4 的 harness 看到的都是**第 1 轮**的 guidance；
- "11 轮 guidance 驱动进化"、"r10/r11 guidance 92% 相似说明同质化"都不成立——
  92% 是**生成**的相似度，消费链根本没变；
- `guidance_consumed` 的 +0 大多是"反复拿旧靶点测"，不是"引导无效"；
- `audit-2` 的 r2→r3 整行作废（r2 产出的 guidance 从未被消费）。

### 修法（已提交）

- 只前递 `r{n-1}`，不再池化；
- 前递后**逐字节校验**：文件名集合必须相同、每个文件必须与上一轮产物一致，否则整轮失败；
- 单测 `forwarded_guidance_must_match_previous_round_bytes`。

### 同时修掉的测量缺陷

1. `state/audit_guidance.json` 删掉 `real` / `real_sites`（Placebo 臂被藏起来的靶点
   原本写在 agent 可读的文件里）；真实靶点改写到 `<base>/audit_sealed/rN.json`
   （轮目录之外，`FileSandbox::resolve_read` 够不到）；`coverage_guidance/directions.json`
   只写**实际展示**的规格。
2. 分析器先按 `guidance_injected.json` 把 guidance 映射到下一轮的 fuzzer，只把**本槽**
   覆盖算作可归因；并集覆盖单独列。audit-2 重算后：Real 本槽 6/24、Placebo 本槽 0/20
   （r1→r2），r2→r3 因断链全 0；"Placebo 45%"里 9 个全是别的 fuzzer 的覆盖。
3. `extra_branches_per_round` 之前把求和标成"每轮平均"，已改为真正的每轮平均。
4. 每槽最多 12 个位点抽样，避免单个 103 分支函数决定整臂。

### 关于 overflow-checks（实测修正）

原先的记录说"这些 candidate 是 debug-only、release 会回绕"，**这个判断是错的**：
`cargo fuzz build` 的产物带 debug-assertions，溢出本来就会 panic。实测
`harness_0002 -runs=1 crash-5098bb…` 稳定复现：

```
panicked at src/decoder/image.rs:373:20: attempt to multiply with overflow
```

所以 candidate 卡住的不是构建口径，而是**证据类别**：`HARD_EVIDENCE_KINDS` 只认
sanitizer / oracle-assert，算术溢出 panic 不在其中。是否把它单列成一类 confirmed，
是产品口径决定（见待办）。

### 实测：溢出候选在 release 下无害，只有 index panic 有真实影响（2026-11-12）

方法：把 fuzz 构建的 `[profile.release] overflow-checks` 关掉（并关 debug-assertions），
用 ASan 重新编译同一个 harness，重放当初的 crash 输入。这样跑的就是 crate 发布时的语义。

| 站点 | 类别 | 关闭 overflow-checks 后重放 | 危害 |
|---|---|---|---|
| `image.rs:373`（5 条） | u32 乘法溢出，用于 chunk 数校验比较 | **exit=0，无 panic、无 ASan** | release 静默回绕；下游 `chunk_offsets[chunk]` 是安全索引，最多 panic。未证明可利用 |
| `lex.rs:380`（4 条） | usize 乘法溢出，用于十六进制字符码 | **exit=0，无 panic、无 ASan** | 解析出错误数值；后续 char 合法性检查会拒绝。未证明可利用 |
| `lex.rs:119`（2 条） | slice index out of bounds | **exit=77，3/3 重放**（与 overflow-checks 无关） | 公开 API `push_mathml` / `write_mathml`（宏展开路径）可达 → **DoS panic**；不是内存安全 |

结论：
- **不要**开 `FAIO_CONFIRM_ARITHMETIC`：那等于把 9 条"发布版无害"的记录算成 confirmed；
- 只有 `lex.rs:119` 有真实发布版影响（DoS）。要进 headline，应新增 `panic-dos` 类，
  判据 = crate 帧 + 3/3 重放 + **公开入口可达**（harness 只用 `push_mathml`/`write_mathml`/`Parser`），
  去重后 1 条（pulldown-latex）。
- 探针只改了 run 副本里的 `fuzz/Cargo.toml`，跑完已逐字节恢复（两处 `profile` 计数为 0）。

## Phase 0 审计：guidance A/B（2026-11-11 夜）

### 要回答的问题

前 11 轮（pltx-1）覆盖率到 83%，但"guidance 驱动进化"从未被**机械证明**：
每轮的 `guidance_consumed` 只说明"目标站点里有几个下轮翻绿"，无法排除
"不管给不给引导，这些站点都会被覆盖"。所以先做同轮对照，再决定要不要上静态 briefing。

### 机制（`FAIO_AUDIT_GUIDANCE=1`，默认关）

- 同轮**按难度配对**分两臂：先按「入口是否从未被合成（`EntryNotSynthesized`）+
  未覆盖分支数」排序，再两两配对；每对一份 Real 一份 Placebo（偶数对 Real→Placebo，
  奇数对反过来），保证两臂难度分布一致。**Real**（现状）/ **Placebo**（同形状、同条数，
  靶点换成**已覆盖** API：`uncovered=false`、`branches_covered>0`，清掉 blocker 与 branch site）。
- 只替换**渲染给 agent 的第 1 节**；方向规格（`directions.json`）、预算、分母、账本、
  harness 生成 prompt 的其它部分全部不动。
- 两臂都记录**真实**靶点与 branch sites 到 `<round>/state/audit_guidance.json`：
  Placebo 臂的"真靶点被藏起来了"，正是 S1 的对照项。
- 关闭时 `decide` 不被调用（8 个纯函数单测覆盖：臂交替、占位不含真靶点、
  占位同条数、池子不足回退 Real、记录形状）。
- 池子不足（已覆盖 API 少于真靶点数）时该 slot 回退 Real 并在记录里写
  `covered_pool_exhausted`，不静默少写两条。

### 分析口径（`scripts/audit_phase0.py`）

- **S1 翻绿率**：slot 的 `real_sites` 在**下一轮**（所有 fuzzer 的 profile.json
  并集，`count>0`）里被覆盖的比例；Real vs Placebo 两比例 z 检验。
- **S3 有效增益**：每轮平均额外翻绿站点数（Real − Placebo，按 slot 归一）。
- **S2 字面泄漏**：本轮 guidance 的字符 5-gram 出现在下一轮 harness 源码里的比例，
  >30% 判"引导退化成抄写"。

位点抽样：每个 slot 最多计 12 个位点（排序后等距）。audit-2 的 r1 里有一份规格带
103 个未覆盖 branch（`Image::expand_chunk`），不抽样会让整臂的率由单个函数决定。

判据（跑之前就定死，避免事后找解释）：
Real−Placebo ≥ 2 个额外翻绿站点且 S1 差值 ≥ 10pp 才算"引导内容有效"；
若 <2 站点、或两臂无差异，则判定"引导内容不是瓶颈"→ 转做静态可达性 briefing。

### 先导跑 `audit-1`（已废弃，只作教训）

第一版用「slot 奇偶」分臂，跑到 r2 就发现设计有混淆：

```
r1→r2  Real 3 槽: 6/24 = 25.0%   Placebo 3 槽: 19/39 = 48.7%   差值 -23.7pp
```

原因不是"引导有害"，而是 `blocked_direction_specs` 先按 blocker 优先级排序，
奇偶分臂让 **Real 臂系统性拿到深靶点**（`Image::check_chunk_type` 这类必须先
`read_image` 才能到的），Placebo 臂的"被藏起来的真靶点"反而是 `Decoder::find_nth_ifd`
这种浅的公开 API。两臂不可交换，差值是靶点难度的差，不是引导的差。

修正：按难度配对（见上）。`audit-1` 只保留 r1 的接线证据（3 Real / 3 Placebo、
Placebo 文件第 1 节为 `未覆盖分支 0/1, blocker=unknown`），实验重跑为 `audit-2`。

### 实测

- `~/runs/audit-1`：image-tiff 0.11.3，K=6，3 轮 × 600s，6M tokens/轮。
- r1 已验证接线：`mode=ab-parity`、6 槽 = 3 Real + 3 Placebo、Placebo 文件第 1 节
  确实是 `未覆盖分支 0/1, blocker=unknown` 且无 branch 行；Real 文件带 branch 行与
  真实 blocker；`guidance_restored=0`；6 份 guidance 已前递到 r2 的 `inputs/prev_guidance`。
- 结果见 `~/runs/audit-1/audit/phase0.md`（脚本产出，含 S1/S2/S3 与 tokens）。
