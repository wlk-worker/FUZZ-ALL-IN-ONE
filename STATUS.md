# 当前状态（2026-11-08 晚）

## 代码

- 本轮基于 `14fbefe`（P0-A 第 1 步），完成第 2 步 wrapper / lineage / M4 / M9（见 `git log` 顶部提交）。
- `cargo test --workspace` = **309 passed / 0 failed / 4 ignored**（ff-agents 149、ff-cli 45、ff-core 12、ff-exec 30、ff-cov 28、ff-store 14、ff-llm 23、ff-testkit 7、doc 1）
  ff-exec 28、ff-cov 30、ff-store 23、ff-llm 14、ff-testkit 7、doc 1）。
- `cargo clippy --workspace --all-targets` = **0 error**。
- 备份：`rustfuzz-src-backup.tgz` 在 Windows 工作目录（不含 `target/`）。

## 本轮完成

1. **第 2 步 wrapper（V1）**：`compile_and_check_harness` 只接受 body
   （`pub fn harness(&mut Unstructured)`），工具生成 `fuzz_target!` 入口；body 里拿不到 `data`，
   `data[i]` 在类型层面编译不过。gate 判 `V1` + `evidence_eligible=true`；
   旧写法的 `fuzz_target!` 仍可编译，但标 `Legacy`、`evidence_eligible=false`。
   改动：`tool_rust.rs`（`detect_shape`/`wrap_body`/`body_contract`）、`gate.rs`（协议判定 + key）、
   `prompt.rs`（只写 body）、`README.md`、`docs/rust-fuzzagent-spec.md`。
2. **B5/M8 lineage**：`elite.json` 增加 `corpus_path` / `lineage`；下一轮 `build_plans`
   按 `elite_slot`（slot 0）或源码逐字节相同判同一 lineage，把上一轮精英 corpus 复制进新槽，
   并写 `fuzzers/fuzzer_<id>/lineage.json`（lineage / parent / inherited / copied）。
   不再用会变的 slot id 找 corpus。测试：`build_plans_inherits_elite_corpus_by_lineage_not_slot_id`。
3. **M4 完整**：`seed::accept_seeds`（seed × harness 校验）+ `write_accepted`（原子写）
   成为唯一实现，`agent-round` 与 `campaign-set` 共用；`campaign-set` 也生成确定性
   seeds/dictionary 并把本 harness 接受的种子灌进 corpus。
4. **M9**：新增 `ff-core::fuzzlog` 作为 libFuzzer 日志唯一解析器（execs/cov/ft/elapsed/panic/
   location/message/normalize_top）；`campaign_set`、`tool_rust`、`triage` 全部改为薄包装。
   删除 ExecutorAgent 死代码：`executor_prompt`、`Ctx::run_agent` 的 Executor 分支、
   `AgentKind::Executor`（enum + 白名单 + 测试引用）。`dispatch("executor")` 仍直接调 campaign_set。
5. **种子提示**：`prompt.rs` 里“len 前缀 = 0/cap/cap+1”改成“末尾条数字节”；harness prompt
   同步成 body 契约（不再教 model 写 `fuzz_target!`）。
6. **P0-A 第 3 步 smoke（opt-in）**：`gate.rs` 增加 `SmokeConfig`/`SmokeReport` 与
   `smoke_admit`；`FF_GATE_SMOKE=fast|full` 开启，fast=空 corpus、full=只灌本 harness 接受的种子；
   判定 `stats_present && exit==0 && crashes==0 && execs>=min`，失败槽降为 `Quarantined` 并从白名单移除。
   默认 off（避免把“空输入即崩的真缺陷”误隔离；那需要第 4 步归因）。`campaign-set` 与 `agent-round` 都已接线。

## P-gate 合成验收（真实二进制，非单测）

靶：`/home/wlk/runs/pgate/crate`（两个 core 传播缺陷，均不在 `panic!` 表里）。

- **gate**：`out/gate/0001.json` = `protocol=V1`、`admitted=true`、`evidence_eligible=true`、
  `admit_reason=structural_ok`；说明 wrapper 生成的入口被准入。
- **已知洞回放**：`out` 的 campaign 在 19 execs 崩，artifact
  `crash-4419035453cb…`；`ff triage` = **candidate**，3 次重放均 `exit=77`、
  栈顶同为 `crate/src/lib.rs:51:19`，panic 原文 `removal index (is 0) should be < len (is 0)`。
- **第二条 novel 路径**：`out2` 只走 `Buf::get`；campaign 1 exec 崩，`ff triage` = **candidate**，
  3 次重放均 `exit=77`、锚点 `lib.rs:56`，原文 `index out of bounds: the len is 0 but the index is 0`。
- **triage 精度**：单测 `labeled_fixture_precision_at_least_80_percent` 用 10 条带标签样本
  （5 decode / 3 model / 2 library），要求 ≥80% 且当前 10/10。

> 注意：这是**流程验收**（gate/wrapper/campaign/triage 真跑通），不是对某个真实 crate 的漏洞发现。
> “novel”指第二条表外路径，不是第三方库的未知漏洞。


## 本轮 watchdog / 进程回收 / T1（2026-11-08 晚）

7. **watchdog**：LLM 单请求 90s（`FF_LLM_TIMEOUT_SECS`）、连续 3 次超时熔断；阶段硬超时
   （harness 900s / seed 300s / coverage 480s，`FF_STAGE_*` 可覆盖）；30s 心跳 +
   `state/agent_progress.jsonl` 每 epoch 进度；coverage 超时降级为 `_degraded.md` 并记
   `coverage_degraded=true`；agent-round 失败也写 `round_report.md`（timeout/failed）。
8. **进程树回收 + canonical 空输入 bug**：
   - 实测准入探针 20s 超时只杀 bash、harness 孙进程存活 10 分钟；runner 改为 `pkill -9 -P` 子树回收
     （`kill -pgid` 会误伤调用者进程组，已放弃）。
   - `arbitrary 1.x` 对空输入返回 `Ok([0,0,0])`，`next_op` 会无限返回记录（OOM/hang）；
     wrapper 增加 `if u.len() < 3 { return None; }`。
9. **T1 stable-vec 0.4.2 已知 double-free 回放（known）**：
   agent 生成 2 个 canonical harness；修复 next_op 后 campaign 19 execs 崩；
   artifact `00 00 01 00 00 00 05 00 00`；3/3 重放 ASan `attempting double-free`；
   triage=`candidate`。实验记录 `experiments/stable-vec-0.4.2/`（manifest/report/repro）。
   **仍是 candidate**：需要人工对照 advisory 签字才升级 confirmed_known；ASan 栈未符号化到源码行。

## 仍未做（明确记录）

- **2h 无人值守**：没有在本轮跑满 2 小时的 campaign；短跑与合成靶只证明链路。
- **真实协议 400 补槽**：仍是离线单测，未按需触发真实 provider 400。
- **`-fork` / deep preset / `-merge=1`**：未接入；跨轮 corpus 目前是 lineage 复制，不是 libFuzzer merge。
- **真实第三方 crate 的 Confirmed finding**：T1 已知 double-free 已到 `candidate`（3/3 ASan 重放），
  待人工签字升级 `confirmed_known`；novel 仍为 0；triage 对“panic 落在 harness”仍判 harness-error，
  断言型 oracle 需要在 harness 顶部写 `// ORACLE:`（已有通道，但没有真实样本）。
- **post-commit 真实 LLM 短跑**：
  · `accept-head12`（二进制 sha `df76bd95…`；源为 `969752e` + 当时未提交的 trait-hint prompt）：
    measured=1、tokens=744,981、llm_error=0；body 协议、gate=`V1`、258,902 execs、cov 24/34、
    guidance 1 份、round_status=complete。第一次 harness 会话烧满 16 epochs（372 行）仍编译失败，
    编译重试会话再用 10 epochs 才通过。
  · `accept-head13`（HEAD=`e41ecad` / 二进制 `beb5ba08…`，收紧 prompt 后）：首版 **126 行**，
    单会话 14 epochs 编译通过（未触发第二次重试）；gate=`V1`、measured=1、120,924 execs、
    2029 corpus 文件。coverage 阶段 LLM 调用再次长时间无进展（与 head10 同一现象），已 kill；
    因此该轮没有 guidance/marker，round_status 未完成。
- **smoke 默认未开启**：`FF_GATE_SMOKE` 未设置时 gate 只做结构/协议准入；开启 fast 会把
  “空输入即崩”的 harness 直接隔离（包括真缺陷），需要第 4 步 attributor 才能安全默认开启。
