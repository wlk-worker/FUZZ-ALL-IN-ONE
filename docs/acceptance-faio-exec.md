# faio-exec 验收报告

> 作者：b2-exec（建造者）
> 日期：2026-11-06
> 契约版本：`faio-core` `CONTRACT_VERSION = 1`（未改动 `faio-core` 与根 `Cargo.toml`）
> 状态：**实现完成，`cargo test -p faio-exec` 全绿（20 个单测）**

---

## 1. 验收命令与结果

```bash
wsl -d Ubuntu-22.04 -- bash -lc "export PATH=\$HOME/.cargo/bin:\$PATH; export CARGO_TARGET_DIR=/tmp/target-b2; cd ~/fuzz-all-in-one && cargo test -p faio-exec"
```

```
running 20 tests
...
test result: ok. 20 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 1.1~1.2s

Doc-tests faio_exec
running 1 test
test crates/faio-exec/src/lib.rs - (line 26) ... ignored
test result: ok. 0 passed; 0 failed; 1 ignored; 0 measured; 0 filtered out
```

- 连续跑 3 次，结果稳定；全部测试只用 `sh -c` 与本地临时目录，**不依赖网络**。
- 本 crate 自身无编译警告（用 `cargo test -p faio-exec` 观察；workspace 级 `unused workspace dependency` 与 `faio-core` 的 1 个 `unused import` 警告来自既有代码，不在本 crate 写作用域内）。

---

## 2. 交付物

| 文件 | 内容 |
|---|---|
| `crates/faio-exec/src/lib.rs` | crate 文档、模块导出、`#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used, clippy::panic))]` |
| `crates/faio-exec/src/process.rs` | 唯一直接 `tokio::process::Command` 的地方：重定向、`process_group(0)`、TERM→5s→KILL、`wait()` 回收、`ProcessOutcome` 归一化 |
| `crates/faio-exec/src/executor.rs` | `ProcessExecutor` 实现 `FuzzExecutor`：双信号量、多实例共享 corpus、flag 强制补齐、日志解析兜底、统计汇总 |
| `crates/faio-exec/src/corpus.rs` | 内容 hash 快照（SHA-256）、`union_new_units`、artifact 扫描 |
| `crates/faio-exec/src/tail.rs` | 文件尾部读取（stderr / 日志），硬上限 64 KiB / 8 MiB |
| `crates/faio-exec/src/test_support.rs` | 仅 `cfg(test)` 的临时目录（不引入 `tempfile` 依赖） |
| `crates/faio-exec/Cargo.toml` | 新增 `sha2` / `hex` / `libc`（均在既有 `Cargo.lock` 内，无新版本下载）；移除未使用的 `serde_json` / `thiserror` |
| `docs/acceptance-faio-exec.md` | 本文件 |

公开 API：

```rust
pub struct ProcessExecutor<A: LanguageAdapter> { /* 双信号量 + Arc<A> */ }
impl<A: LanguageAdapter> ProcessExecutor<A> {
    pub fn new(adapter: Arc<A>) -> Self;                 // Limits::default() => compile 8 / fuzz 16
    pub fn with_limits(adapter: Arc<A>, limits: Limits) -> Self;
}
impl<A: LanguageAdapter + 'static> FuzzExecutor for ProcessExecutor<A> { /* build / run */ }

pub async fn run_command(&CommandSpec, stdout: Option<&Path>, stderr: Option<&Path>)
    -> Result<ProcessOutcome, FuzzForgeError>;

pub fn instance_seed(index: u16) -> u64;
pub fn apply_instance_flags(spec: &mut CommandSpec, ctx: &InstanceContext);
pub fn enforce_min_timeout(spec: &mut CommandSpec, ctx: &FuzzRunContext);
```

> 泛型参数而不是 `Arc<dyn LanguageAdapter>`：`LanguageAdapter` 有 RPITIT 方法（`extract_signals` 返回 `impl Future`），本身不是 dyn-compatible。集成方传具体适配器即可。

---

## 3. 需求映射

| 需求 | 实现 | 证据（测试） |
|---|---|---|
| 1. `ProcessOutcome` 统一封装（`Exited/Signaled/TimedOut/SpawnFailed`，耗时 + stderr 尾部 ≤64KB） | `process::run_command`：`classify()` 区分退出码/信号；`ProcessKind::TimedOut` 覆盖 TERM/KILL 两条路径；`SpawnFailed` 不当作 `Err`；`tail::read_tail(STDERR_TAIL_LIMIT)` | `normal_exit_is_exited_zero`、`non_zero_exit_keeps_code_and_stderr_tail`、`signaled_child_is_reported_as_signal`、`timeout_kills_and_reports_timed_out`、`missing_binary_is_spawn_failed`、`stderr_tail_is_capped_at_64kb` |
| 2. `build(spec) -> ProcessOutcome` | `ProcessExecutor::build`：先拿 **compile** 许可（RAII），stderr 落临时文件（`TempLog`，Drop 即删），回读尾部 64 KiB | 由 `run`/`build` 共用 `run_command`，其行为由 process 模块测试覆盖 |
| 3a. 起 `ctx.instances` 个实例，共享 corpus，独立 artifact_dir / 日志 | `run_instance`：`<artifact_root>/instance-NN/`、`<artifact_root>/logs/instance-NN.{stdout,stderr}.log`；`ctx.corpus` 原样透传 | `run_shares_corpus_and_reports_union_new_units`（同一 corpus、3 个 artifact 目录、3 个 seed） |
| 3b. `-seed=<不同值>`、`-reload=1`、`-artifact_prefix=<自己目录>/`、`-max_total_time=<duration>` | `apply_instance_flags`：先删同名参数再追加，避免重复参数依赖解析顺序；`artifact_prefix` 强制补尾 `/`；`max_total_time` 以秒计且 ≥1 | `instance_flags_are_enforced_exactly_once`（含"其他参数原样保留"） |
| 3c. 绝不用 PTY，stdout/stderr 直接落文件 | `run_command` 只用 `Stdio::from(File)`；stdin 接 `/dev/null`；父进程不读管道 | `large_output_does_not_deadlock`（8 MiB stdout + 1 MiB stderr 不挂死）、`stderr_tail_is_capped_at_64kb` |
| 3d. `tokio::process::Command` + `process_group(0)`；超时 TERM 进程组 → 5s → KILL → `wait()` 回收；`kill_on_drop(true)` | `process::run_command` + `terminate_group` + `signal_group`（`libc::kill(-pgid, sig)`） | `timeout_reaps_grandchildren_in_process_group`（`sleep 60 &` 孙子进程确实死亡） |
| 3e. 双信号量（compile 8 / fuzz 16，来自 `Limits`），许可 RAII | `ProcessExecutor` 两个 `Arc<Semaphore>`；`OwnedSemaphorePermit` 贯穿整个执行期，panic 展开也会 drop | `fuzz_semaphore_serializes_instances_when_capacity_is_one`（并发=1 时两个 0.3s 实例串行，总耗时 ≥0.5s） |
| 3f. 统计汇总 `total_execs` / `total_exec_per_sec` / `total_new_units` | `run` 对 `InstanceReport` 逐项 `saturating_add` | `run_shares_corpus_and_reports_union_new_units`（100×3 / 50×3 / 2×3） |
| 3g. `union_new_units`：按文件内容 hash 合并去重，供 `duplication()` 使用 | 跑前 `corpus_hashes()` 快照（SHA-256 hex），跑后取差集 `new_hashes_since()` | `run_shares_corpus_and_reports_union_new_units`（3 份相同内容只算 1：sum=6、union=4、duplication=1−4/6）、`duplicate_content_counts_once`、`new_hashes_since_only_counts_delta` |
| 3h. crash 收集：扫每个 artifact_dir，`CrashArtifact { path, instance, stack_hash: None }` | `corpus::collect_artifacts`（递归 ≤4 层、排序、不跟随符号链接）；只保留本次运行新产生的文件 | `run_collects_crash_artifacts`、`artifacts_are_sorted_with_instance_and_no_stack_hash` |
| 4. 日志解析失败兜底：返回 `None`、绝不 panic、该实例标 `Infra` | `run_instance`：`read_tail` 失败按空日志；`parse_stats` → `None` 时 `Infra`（若已有 artifact 则优先 `Crashed`，见 §5 取舍） | `run_marks_unparsable_log_as_infra` |
| 质量：lib 无 `unwrap/expect/panic` | `#![cfg_attr(not(test), deny(...))]` + 全文件逐一核对：所有 `unwrap/expect/panic!` 只出现在 `#[cfg(test)]` 模块与 `test_support.rs`（后者仅测试编译） | `grep -n -E "unwrap\(|expect\(|panic!" crates/faio-exec/src/*.rs` 全部落在测试行号区 |
| 质量：中文 doc 注释 | 所有模块/公开项均有中文文档 | 代码审查 |
| 质量：≥6 个单测、不依赖网络、覆盖 5 类场景 | 20 个测试（见 §4） | `cargo test -p faio-exec` |

---

## 4. 测试清单（20 个）

`cargo test -p faio-exec` 全部通过，约 1.1~1.2 s（测试线程并行）。

| 模块 | 测试 | 验证点 |
|---|---|---|
| process | `normal_exit_is_exited_zero` | 正常退出 → `Exited(0)`、`success()` |
| process | `non_zero_exit_keeps_code_and_stderr_tail` | 非零退出 → `Exited(7)`、stderr 尾部可读 |
| process | `timeout_kills_and_reports_timed_out` | 超时 → `TimedOut`，且 TERM 即结束（不拖到 5s KILL） |
| process | `timeout_reaps_grandchildren_in_process_group` | 进程组回收：`sleep 60 &` 孙子进程也死（读 `/proc/<pid>/stat` 轮询确认） |
| process | `signaled_child_is_reported_as_signal` | 被信号杀死 → `Signaled(SIGTERM)` |
| process | `stderr_tail_is_capped_at_64kb` | 296 KiB stderr → 尾部严格 ≤ 64 KiB |
| process | `missing_binary_is_spawn_failed` | 二进制不存在 → `SpawnFailed`（不是 `Err`） |
| process | `large_output_does_not_deadlock` | 8 MiB stdout + 1 MiB stderr 全量落盘、不挂死（PTY/管道死锁回归） |
| tail | `tail_keeps_the_end_of_the_file` | 取文件尾部而不是头部 |
| tail | `tail_handles_utf8_boundary` | 从多字节字符中间截断不 panic、长度不超限 |
| corpus | `duplicate_content_counts_once` | 内容相同文件名不同 → 只算 1 个 unit |
| corpus | `new_hashes_since_only_counts_delta` | 只统计新增内容的 hash |
| corpus | `artifacts_are_sorted_with_instance_and_no_stack_hash` | artifact 排序、`instance` 正确、`stack_hash = None` |
| executor | `run_shares_corpus_and_reports_union_new_units` | 3 实例：共享 corpus、3 个 artifact 目录、3 个不同 seed；`total_*` 与 `union_new_units` 口径正确 |
| executor | `run_marks_unparsable_log_as_infra` | 日志不可解析 → `Infra`，`execs/new_units = 0`，整轮仍返回 `Ok(report)` |
| executor | `run_collects_crash_artifacts` | artifact → `Crashed` + `report.crashes`（2 条） |
| executor | `run_marks_hard_timeout` | 实例被硬超时回收 → `TimedOut`、`report.timeouts = 1` |
| executor | `fuzz_semaphore_serializes_instances_when_capacity_is_one` | fuzz 并发=1 时两实例串行（信号量真的生效） |
| executor | `instance_flags_are_enforced_exactly_once` | 四个 flag 各出现一次、值正确、其他参数保留 |
| executor | `instance_timeout_floor_is_applied` | 超时下限 = `duration + 1s` |

---

## 5. 设计要点与取舍

### 5.1 一次子进程执行的生命周期

```
spawn (stdin=/dev/null, stdout/stderr→文件, process_group(0), kill_on_drop)
  │
  ├─ 正常退出 → classify(status) → Exited(code) / Signaled(sig)
  │
  └─ timeout(spec.timeout) 到期
        ├─ kill(-pgid, SIGTERM)
        ├─ wait 最多 5s
        ├─ 还没退 → kill(-pgid, SIGKILL)
        └─ wait()（无超时，必回收）→ TimedOut
```

- `wait()` 是 tokio 文档承诺的 cancel-safe 操作，超时 future 被丢弃后可再次 `wait()`，不会丢退出状态。
- 只对**尚未被 wait 回收**的子进程发组信号，pid 复用窗口极小；这是 Unix 上的标准做法。
- 非 Unix 平台退化为 `child.kill()`（本项目 fuzz 只在 WSL 跑，Windows 侧仅做静态分析）。

### 5.2 日志为什么分 stdout / stderr 两个文件

`-artifact_prefix` 目录只放 artifact，日志放同级 `logs/`。stdout 与 stderr **分开**，因为：

- 同一文件 `O_APPEND` 双写会让行交错，适配器的 `parse_stats` 容易解析到半行；
- libFuzzer 的 `stat::` 统计走 stderr，`parse_stats` 只喂 stderr 日志即可；
- 日志文件每次 run 开始时**重建（truncate）**，重试复用同一 `artifact_root` 时不会混入上一轮内容。

### 5.3 统计口径

- `total_execs` / `total_exec_per_sec` / `total_new_units`：各实例 `parse_stats` 结果求和（`saturating_add`；`exec_per_sec` 是各实例平均值的和，不是精确的全局速率）。
- `union_new_units`：`hash(corpus 跑完后) − hash(corpus 跑之前)`，按文件**内容** SHA-256 去重。这是"真实新增"的定义，不受各实例重复计数影响。
- `duplication() = 1 − union / sum`（`faio-core` 实现），> 0.8 说明同 harness 实例开太多。
- `timeouts` = 各实例 libFuzzer 自报的 target 超时数之和 + 被本层硬超时砍掉的实例数。

### 5.4 日志解析失败的优先级

契约要求"解析失败 → `Infra`"。实现额外做了一层保护：**如果 artifact 目录里已经有文件，优先报 `Crashed`**——日志坏掉不该把可能的真 crash 吞掉。纯解析失败（无 artifact）才标 `Infra`，并在 `reason` 里带上退出方式与 stderr 尾部。该取舍已写入 `executor.rs` 模块文档。

### 5.5 为什么 `ProcessExecutor` 是泛型

`LanguageAdapter` 的 `extract_signals` 返回 `impl Future`（RPITIT），该 trait 不是 dyn-compatible。因此用 `ProcessExecutor<A: LanguageAdapter>` 持有 `Arc<A>`；`instance_spec` / `parse_stats` 是同步方法，无需 `async_trait`。

---

## 6. 已知限制与真实 libFuzzer 上最容易出问题的地方

按"上线后最可能先炸"排序：

1. **适配器忘记给 `spec.timeout`（或给得比 duration 还小）**。本层只保证 `timeout ≥ duration + 1s`；`CommandSpec::new` 的默认值是 900s，若适配器不覆盖，一个卡死的实例会拖 15 分钟。**必须在 `instance_spec` 里显式设 `timeout = duration + 60s` 左右。**
2. **`-artifact_prefix` 的目标目录必须存在**。libFuzzer 不会替你建目录；目录不存在时它可能直接报错退出（我们会归为 `Infra`，但如果适配器把 artifact 目录指到别处就会丢 crash）。本层已 `create_dir_all`。
3. **共享 corpus 的并发写**。libFuzzer 以内容哈希命名 unit，并发写同一路径通常是"已存在则跳过"，但不是所有版本都保证；corpus 在 NFS/9p（`/mnt/c`）上时更危险。源码与 corpus 都必须在 WSL ext4 上。
4. **`-reload=1` 的代价**。共享 corpus 越大，实例启动重放越慢（exec/s 会先掉一截再回升）；`total_exec_per_sec` 的求和会高估真实吞吐。做实例配额决策时看 `duplication()` 与 `union_new_units`，不要只看 exec/s。
5. **seed 固定派生**。`instance_seed(index)` 只与实例序号有关：同一 target 跨轮次复用相同 seed。corpus 变化后行为仍会不同，但如果需要"每轮换种子"，得由上层给 base seed（当前 `FuzzRunContext` 没有这个字段，契约冻结）。
6. **进程组回收的前提是被测进程不脱离进程组**。若适配器用 `setsid` / daemon 化 / 二次 fork 启动 fuzzer，TERM 打不到真正的 fuzzer，会留下孤儿进程。`instance_spec` 里不要做这种事。
7. **ASan + 多实例内存**。16 个实例 × ~500 MB ≈ 8 GB，而 WSL 上限 15 GB；plan §5.8 还要求"实例内存令牌 / 总内存上限"，**本 crate 只实现了进程数信号量，没有实现内存令牌**（`Limits::per_instance_mem_mb` / `mem_budget_mb` 目前未被使用）。连续多轮 + 编译并发 8 同时跑时存在 OOM 风险，需要在编排层补。
8. **日志体积**。libFuzzer 在发现新 artifact/seed 时会打印；长时间（≥10 分钟）运行 stderr 可达数十 MB。`parse_stats` 只喂最后 8 MiB——正常情况尾部一定有最终 `stat::` 块，但如果适配器把 verbosity 调到 0、或日志被外部截断，会解析失败 → `Infra`（安全，但丢失统计）。
9. **`-max_total_time` 为 0 表示无限**。本层把 `duration < 1s` 夹成 1s 兜底；真实调用请保证 `duration ≥ 60s`，否则实例数 × 1s 的统计没有意义。
10. **`ProcessKind::Signaled` 的 crash 判定**。libFuzzer 正常崩溃会写 `crash-*` artifact 并给非零退出码；但如果 ASan 直接 abort 且没来得及写 artifact，我们会归为 `Infra` 而不是 `Crashed`。真实跑起来后若发现可疑的 `Infra`，要看 stderr 尾部里的 ASan 头。
11. **OOM 判定是启发式的**：只有 artifact 文件名以 `oom-` 开头才标 `TargetObservation::Oom`；容器级 OOM killer 杀进程只会表现为 `Signaled(SIGKILL)`，不会识别成 OOM。
12. **`union_new_units` 的边界**。如果适配器/外部在 corpus 里放种子文件，跑前快照会包含它们，因此这些 seed 不计入"新增"（这是想要的行为）；但如果另一个进程同时往 corpus 写文件，差集会把它们算进本轮新增。
13. **一次进程只能有一个 executor**（或者共享同一个 `Arc<ProcessExecutor>`），否则双信号量各自独立，实际并发会翻倍。集成时注意。

---

## 7. 未做 / 后续

- `CrashArtifact.stack_hash` 按要求留 `None`（归因在 triage 阶段做）。
- 内存令牌（`per_instance_mem_mb`、`mem_budget_mb`）未实现，见 §6.7。
- 未实现 `build` 的产物缓存/增量编译（属于编排/store 层）。
- 未接真实 libFuzzer 做端到端校准（需要适配器与真实 target，属于 M0 集成阶段）。
