# 当前状态（2026-11-08T00:47+08:00）

机器即将断电，这里记录断点，下次从这里继续。

## 代码

- HEAD = `3f553aa`（`feat(seed)`：确定性种子/字典）
- `cargo test --workspace` = **283 passed / 0 failed / 3 ignored**
- 未提交：无（`git status` 应为干净）
- 备份：`rustfuzz-src-backup.tgz` 已放在 Windows 工作目录（不含 `target/`）

## 验收状态

专家二次复审（HEAD=1017068）仍判「不可签收」，剩余：

1. **B1**：需要一次 **post-commit 二进制**的 campaign 产物（manifest 里有
   `git_head` / `binary_sha256` / `binary_mtime`）。上一轮 `accept-head4`
   早于提交，不算数。
2. **2h 无人值守**：`~/runs/accept-long` 在 00:47 被手动停止（跑了约 44 分钟，
   417M execs，cov 196，fuzzer_0002 崩过一次：契约 panic，triage 会判 harness-error）。
   该目录无完成标记，**重跑会从 r1 重新开始**。
3. **真实协议 400 补槽**：无法按需触发，只有离线单测。
4. 7 个专家位置里只有 3 个 LLM 会话（builder/dictionary/seed/crash 是确定性组件；
   seed/dictionary 刚补成真的，见 `crates/ff-agents/src/seed.rs`）。

## 已验证的补充证据

- B5 后代回收：`~/runs/accept-timeout4`，超时落在 fuzz 阶段，
  `超时：已 kill 后代进程 pid=2168 descendants=1`，无残留 harness 进程，report 全 null、无 marker
- K 钳制：`~/runs/accept-clamp`，`k_requested=8 k_actual=1 k_reason=预算钳制（remaining=550539, per_slot=350000）`
- logic-oracle：`findings/logic-oracle-0001.json.revoked`，`findings_injected=0`，near_misses=0
- 失败轮不写 marker：`~/runs/accept-timeout3`

## 下次继续（按顺序）

```bash
cd /home/wlk/rustfuzz
export PATH="$HOME/.cargo/bin:$PATH"
source scripts/llm-env.sh

# 1) 用 HEAD 重建（含 seed/dictionary）
cargo build -p ff-cli
git rev-parse HEAD
sha256sum target/debug/ff-cli

# 2) post-commit 短跑（B1 证据，约 10 分钟）
target/debug/ff-cli campaign --crate tinyvec \
  --src /home/wlk/targets/tinyvec-accept --base /home/wlk/runs/accept-head5 \
  --rounds 1 --k 2 --fuzz-secs 60 --agent-epochs 12 --manager-epochs 12 \
  --max-round-tokens 1200000 --crate-version 1.13.3

# 3) 2h 无人值守（可选，隔夜）
#    把上面命令改成 --base /home/wlk/runs/accept-long2 --fuzz-secs 7200

# 4) 核对：manifest.json 的 git_head/binary_sha256、r1/round_report.md、
#    report.md、transcripts/index.jsonl、campaign_round_complete.json
#    并确认 fuzzer 日志出现 -dict=... 与 seeds 已灌入 corpus
```

---

## P0-A 第 1 步已实现（2026-11-08 下午）

单一准入链：`compile_sweep -> seed_pass(ready) -> admit_all -> build_plans(admitted) -> run_set`。

- 新增 `crates/ff-agents/src/gate.rs`：`ArtifactKey`（source/binary/seeds sha + protocol + policy）、
  `GateStore`（tmp+rename、corrupt/future 隔离、history）、`admit`/`admit_all`/`verify_plan`。
- `compile_sweep` 返回 `SweepOutcome{ready,failed,dropped}`；Dropped 槽写 `quarantined`，
  不再从账本消失；`build_plans` 只接受 admitted（修 B1）。
- `campaign_runner`：每个 plan 必产 `CampaignResult`（gate 拒绝 → SpawnFailed+gate_reason），
  探针超时改为放行（slow-or-hang），不再静默丢槽（修 B3）。
- gate 结构检查含：源码存在、二进制存在且新于源码、**编译源 == harnesses 源逐字节一致**、
  去注释/去字符串后要求 `Unstructured::new(` 且无 `data[`（B4 最小口径；第 2 步 wrapper 才发 V1 证书）。
- repair：成功后重新 admit 才计入 measured；同 id **替换**不追加；失败计数只统计 Aborted，
  落盘 `<base>/state/repair_failures.json`（修 M1/M2）。
- corpus：删除全局 `corpus_merged` 读取；accepted.json 缺失/损坏时不回退全量；
  accepted.json 原子写（修 B2/M3）。
- `campaign-set` 走同一个 `admit_all`，默认不再读全局 base corpus（M4 部分）。
- `write_bin_to_file` hex 非 ASCII 不再 panic；manifest 加锁避免并发 lost-update；
  repair 窗口切片越界不再 panic（M5/M6/M7）。
- 种子方向修正：`arbitrary_len` 从**末尾**取长度，种子/prompt 已改（M10）。

**仍未做（明确记录）**：
- B5/M8：跨轮 corpus 回灌（要按 lineage key 随精英走，不能用 slot id）——第 1 步**有意不做**，避免喂错；
- M4 完整版：`campaign-set` 尚未接 `seed::ensure`/`seed_pass`；
- M9：三套 libFuzzer 日志解析未合并；ExecutorAgent prompt/白名单仍是死代码（已在 README 标注）；
- 第 2 步 wrapper（工具生成 `fuzz_target!`，agent 只写 `fn harness(&mut Unstructured)`）；
- P-gate（已知洞回放 / novel confirmed / triage precision≥80%）尚未开始。

