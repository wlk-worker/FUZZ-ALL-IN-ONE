# faio-store / faio-testkit 验收记录

> 建造者：B1（b1-store）  
> 日期：2026-11-06  
> 验证命令：`cargo test -p faio-store -p faio-testkit`（`CARGO_TARGET_DIR=/tmp/target-b1`）

## 1. 交付内容

### faio-store（磁盘状态层）

| 模块 | 内容 |
|---|---|
| `lib.rs` | crate 文档、`CRATES_DIR`、`now_rfc3339`、公开导出 |
| `atomic.rs` | `atomic_write` / `atomic_write_json` / `sync_dir`：`tmp -> fsync(file) -> rename -> fsync(dir)` |
| `events.rs` | `Event` 类型；`events.jsonl` 追加（`O_APPEND` + `sync_data`）与读取（容忍末尾半行） |
| `resume.rs` | 轮次目录扫描、`RoundScan`、`ResumeReport`、派生 `RunIndex`、`round-NNNN` 解析 |
| `store.rs` | `RunStore`（manifest / round / resume / index / latest_progress）与 `RoundDir`（原子写 / progress / events / COMMIT） |
| `tests.rs` | 14 个单测 |

关键行为：

- 目录布局严格使用 `faio_core::state::layout` 常量；`run/crates/<crate>/round-0001/`。
- 一轮的所有产物写完后，**最后**由 `RoundDir::commit()` 原子写 `COMMIT`；
  `COMMIT` 不能通过 `write_bytes/write_json` 写（路径解析直接拒绝），保证顺序不被绕过。
- `RunStore::begin_round`：已提交轮次拒绝重开；无 `COMMIT` 的残留目录整目录删除重建。
- `RunStore::resume`：丢弃未提交轮次，`next_round` 取**最小的未提交轮次**（会补中间的空洞）。
- `progress.json` 写入前校验 `RoundState` 的 crate/round 与目录一致，防止写串轮。
- 路径穿越（`..`、绝对路径、`COMMIT`）一律拒绝。
- 索引 (`RunIndex`) 不落盘，`rebuild_index()` 从磁盘内容重建。

### faio-testkit（确定性测试替身）

| 替身 | 确定性策略 |
|---|---|
| `FakeLlmClient` | 脚本回复队列优先；队列空时用 `system + prompt` 的 FNV-1a 摘要生成固定回复；记录全部请求 |
| `FakeHarnessGenerator` | 由 `HarnessContext` 纯函数生成，`min(max_targets, 2)` 个 proposal；也可注入脚本 |
| `FakeCoverageAnalyzer` | 按调用序号在预设快照序列前进，`taken_at = fake-<n>`；gaps 预设或从未覆盖函数派生 |
| `FakeFuzzExecutor` | 报告由 target id 摘要派生；可配置崩溃 target / 构建失败；记录 spec 与 context |

`run_rounds(store, crate_id, config, signals, generator, executor, analyzer)` 是 N 轮编排
helper：生成 harness -> build -> fuzz -> coverage -> gaps -> 落盘 progress/events/snapshot -> COMMIT。
`store = Some(..)` 时走真实状态协议；构建失败会留下**未提交**轮次，供 resume 丢弃。

## 2. 已验证（全部通过）

`cargo test -p faio-store`：**14 passed / 0 failed**

| 测试 | 验证点 |
|---|---|
| `manifest_roundtrip_preserves_fields_and_schema_version` | manifest 往返、`schema_version` 被强制写成 `SCHEMA_VERSION` |
| `manifest_rejects_unknown_schema_version` | 读到未知版本返回 `FuzzForgeError::State` |
| `round_layout_and_commit_follow_core_constants` | 目录名/`fuzzers/<target>`/`progress.json`/`COMMIT` 与 layout 常量一致 |
| `progress_write_rejects_mismatched_round` | 写串 crate/round 被拒绝 |
| `power_loss_resume_discards_uncommitted_round` | **断电场景**：无 `COMMIT` 的轮次被删除，已提交轮次保留，可从第 2 轮重启 |
| `begin_round_refuses_committed_and_clears_incomplete` | 已提交不可重开；残留目录被彻底清空 |
| `resume_fills_round_holes` | 1、3 已提交时 `next_round = 2` |
| `events_append_read_and_tolerate_torn_tail` | 追加/读取顺序、可选字段、末尾半行容忍 |
| `concurrent_writers_to_same_round_leave_consistent_files` | 8 线程并发写同一 round：每个独立文件完整、共享文件是完整 JSON、无 `.tmp-*` 残留 |
| `concurrent_event_appends_keep_every_line_intact` | 8 线程 × 20 条并发 append：160 行全部可解析、无交错 |
| `rebuild_index_scans_committed_rounds_of_every_crate` | 多 crate 索引重建，区分已提交/未完成 |
| `round_paths_cannot_escape_or_write_commit_marker` | 路径穿越/绝对路径/直接写 `COMMIT`/非法 crate id 全部拒绝 |
| `latest_progress_returns_highest_committed_round` | `status` 用接口只返回已提交轮次的最新 progress |
| `atomic_write_replaces_existing_file_without_tmp_leftovers` | 覆盖写后内容正确、无临时文件残留 |

`cargo test -p faio-testkit`：**7 passed / 0 failed**

| 测试 | 验证点 |
|---|---|
| `fake_llm_is_deterministic_and_records_requests` | 脚本回复、同请求兜底回复一致、请求记录 |
| `fake_generator_is_deterministic_and_respects_max_targets` | 同 context 同 proposal、`max_targets` 上限、`forbid(unsafe_code)` |
| `fake_analyzer_walks_snapshot_sequence_and_derives_gaps` | 快照序列前进、`taken_at` 确定性、gaps 派生与截断 |
| `fake_executor_reports_are_deterministic` | 构建成功、崩溃注入、同上下文报告一致、调用计数 |
| `run_rounds_persists_and_commits_every_round` | 3 轮全部落盘并 `COMMIT`、progress/events/snapshot 可读、索引正确 |
| `run_rounds_is_reproducible_without_store` | 无 store 时两次编排结果完全相等 |
| `build_failure_leaves_uncommitted_round_for_resume` | 构建失败 -> `Stage::Build` 错误、无 `COMMIT`、progress 标记 `Failed`、resume 丢弃 |

额外检查：

- 所有公开项都有中文 doc 注释：`cargo rustdoc -p faio-store -p faio-testkit -- -W missing_docs` 无 missing_docs 警告；
- 文档内链接无 `unresolved link` 警告；
- lib 代码（`tests.rs` 之外）无 `unwrap()` / `expect()` / `panic!` / `todo!` / `unimplemented!`
  （`unwrap_or` / `unwrap_or_else` / `unwrap_or_default` 属于安全兜底，未禁止）。

## 3. 未覆盖 / 已知限制（诚实清单）

1. **没有做真实断电注入**。验证方式是用"目录存在但缺 `COMMIT`"模拟崩溃，单文件原子性
   依赖 POSIX `rename` 语义与代码路径审查，没有用 dm-flakey / fsx 之类做故障注入。
2. **fsync 只在 WSL ext4 上跑过**。设计目标是 ext4；9p/NTFS/网络盘上的目录 fsync
   语义未验证（`PROGRESS.md` 已要求源码放 ext4）。
3. **并发测试是同进程多线程，不是多进程**。本层明确**不加文件锁**：并发写同一文件是
   last-writer-wins，保证"读到的都是完整版本"；`begin_round` 的"检查 COMMIT -> 删除 ->
   创建"存在跨进程竞争窗口，生产上依赖单个 orchestrator 进程。若将来多进程写同一 run，
   需要外部锁（未实现）。
4. **events 只容忍末尾半行**。中间坏行会返回 `State` 错误。恢复策略是整轮丢弃，
   所以未提交轮的损坏事件本来就不会保留；已提交轮出现中间坏行属于外部损坏，故意报错而不是静默跳过。
5. **manifest 只校验结构 + schema 版本**，不校验 `rounds_planned` 与磁盘实际轮次是否一致
   （那是 orchestrator 的语义）。
6. **没有大文件/大 corpus 测试**。`corpus/`、`artifacts/` 由上层直接写（不进原子写路径；
   单个 corpus 文件本身由 libFuzzer 负责），存储层没有对 GB 级目录做性能测试。
7. **索引不持久化**，`resume`/`latest_progress` 每次都全目录扫描；轮数很多时是 O(轮数)
   的 `readdir`，可接受但未做基准。
8. **格式与 lint 未机器检查**：本机 nightly 未安装 `rustfmt` / `clippy` 组件
   （`rustup component add` 未执行），代码按 rustfmt 风格手写；编译器警告方面，
   `faio-store` 只有上层 `Cargo.toml` 预置的 `sha2`/`hex` 未使用依赖告警（未改 Cargo.toml），
   `faio-testkit` 只有 `faio-exec`/`faio-cov`/`faio-llm` 未使用依赖告警。
9. **`run_rounds` 是测试辅助，不是生产 orchestrator**。它不调度并发、不做预算控制、
   不重试；生产编排属于 `faio-agents`。
10. **Windows 未验证**。目录 fsync 通过 `File::open(dir)` 实现，仅类 Unix 可用。

## 4. 给下游的公开 API 摘要

```rust
// faio-store
let store = RunStore::open(workdir);           // workdir = run/
store.create()?;                                // 建 run/ 与 run/crates/
store.write_manifest(&manifest)?;               // 原子写 manifest.json
let manifest = store.read_manifest()?;          // 校验 schema_version

let round = store.begin_round(&crate_id, RoundId(3))?;
round.write_json(Path::new("signals/signals.json"), &signals)?;
round.write_bytes(Path::new("harness.rs"), source.as_bytes())?;
round.write_progress(&state)?;
round.append_event(&Event::new("stage_done", "harness ok"))?;
round.commit()?;                                // 最后一步：COMMIT

let report = store.resume(&crate_id)?;          // 丢弃未提交轮次，返回 next_round
let scan = store.scan_rounds(&crate_id)?;       // committed / incomplete
let index = store.rebuild_index()?;             // 派生索引
let latest = store.latest_progress(&crate_id)?; // (RoundId, RoundState)，供 status
```

`progress.json` 是**每轮一份**：`run/crates/<crate>/round-NNNN/progress.json`，
内容即 `faio_core::state::RoundState` 的 serde 形态（`Stage`/`StageStatus` 为字符串，
`RoundId` 为 u32 数字，`CrateId` 为字符串）。
