# 代码级审计报告 — fuzz-all-in-one（2026-11-22）

范围：`faio-exec/src/{campaign_set.rs,executor.rs}`、`faio-agents/src/{orchestrator.rs,evolve.rs}`、
`faio-cli/src/campaign_driver.rs`，以及为判断因果而必须读到的 `faio-exec/src/process.rs`、
`faio-core/src/fuzzlog.rs`、`faio-store`（原子写）、`faio-testkit`。

性质：**只审计，未改任何代码。** 所有 `文件:行` 均已逐条对照源码核对（引文为源码原文）。

---

## 一、结论

1. **近期的 5 起事故，根因都不是单点 bug，而是三类结构性缺陷**：
   (a) 共享可变状态没有单一所有者（`RoundDispatcher` 20 个 `Mutex` + 15 个 `Atomic`，无声明锁序）；
   (b) 同一件事有多套互不协商的实现/阈值（卡死检测 4 套、streak 状态机 2 套、plateau 判据 2 个旋钮、
       进程清理 3 套）；
   (c) **"失败即默认值"**（`Err(_) => 0`、`unwrap_or_default()`、`unwrap_or(true)`）遍布判据路径，
       使"没测到"和"测到了 0"在生产上不可区分。

2. **已修的事故中，有 3 处是"注释 + 降级"而非结构修复**，同类模式仍然活着：
   `k_plan` 自死锁 → 改成 `try_lock` 降级为 `k_actual=0`（把死锁换成静默语义损坏）；
   预算检查挪到 marker 之后 → 只修了这一条路径，其它早退路径仍是非原子写；
   超时分层 → 覆盖率一处按公式推导，其余十几处仍是裸环境变量。

3. **最高优先级不是继续打补丁，而是把"证据/判据"从 IO 与全局状态里摘出来**：
   一份崩溃证据在到达 `findings` 之前要穿过 6 个都可能静默归零的关口（见 P0-1～P0-3）。

---

## 二、问题清单（按风险排序）

### P0 — 会产生"看起来成功"的错误结论 / 不可逆状态损坏

#### P0-1 崩溃确认把「重放起不来」「重放超时」「没复现」压成同一个结果
- **位置**：`crates/faio-exec/src/campaign_set.rs:578-596`、`:612-628`、`:710-720`
- **证据**：
  ```rust
  .spawn()
  .ok()?;                                    // 586-588  spawn 失败 → None
  ...
  return Some((false, String::new()));       // 618-621  超时 → 当成"没崩"，还丢掉 stderr
  ...
  let Some((crashed, stderr_text)) = out else { continue };   // 715
  ```
- **为什么危险**：`spawn` 失败（二进制被移动、`EMFILE`、cwd 失效）返回 `None`，超时返回
  `Some((false, ""))`，两者在确认循环里都只 `continue`，`hits` 保持 0 → `NotReproduced` →
  一个真崩永远进不了 `confirmed`。**"确认阶段整体坏掉"与"277 个 artifact 全不复现"在生产上
  完全不可区分**，且没有任何日志。这与该模块自己反复强调的"误伤是头号风险"（538-547、
  591-594）正面冲突。超时分支还丢了 stderr，连 hang 的栈都没留下。
- **最小修法**：`replay_with_timeout` 返回三态枚举
  `SpawnFailed / TimedOut / Ran{crashed, stderr}`；`SpawnFailed` 向上返回 `Err`（或整批判
  `Unverified` 并落 `suspected_crashes.json`），`TimedOut` 记 `Unverified` 而非 `NotReproduced`；
  超时路径把已读到的 stderr 一并带回。

#### P0-2 一路失败连坐其余 11 路：`??` 在中途返回会 abort 全部兄弟任务并丢弃已完成结果
- **位置**：`crates/faio-exec/src/campaign_set.rs:404-413`；同型：`crates/faio-exec/src/executor.rs:132-137`
- **证据**：
  ```rust
  let outcome = joined
      .map_err(|e| FuzzForgeError::Process(format!("campaign 任务 panic 或取消: {e}")))??;
  outcomes.push(outcome);
  ```
- **为什么危险**：模块文档承诺"一路失败不影响其他路"。但第一个 `Err` 就 `return`，`JoinSet`
  被 drop → **abort 所有兄弟任务**，而 `run_command` 的子进程带 `kill_on_drop(true)`，于是其余
  11 路正在写 `corpus/`、`artifact/` 的 fuzz 进程被 SIGKILL；`outcomes` 里已完成的结果一起丢弃，
  整轮归因数据归零。失败面是共享磁盘/共享运行时，最容易成片发生。
  `executor.rs:132-137` 是同一形态：16 路里 1 路 panic，丢掉 15 份已完成 `InstanceReport`。
- **最小修法**：`JoinError`/`Err` 降级为一条 `Aborted`（或 `InstanceOutcome::infra`）继续收集，
  循环结束后再决定是否返回 `(部分结果, 错误)`；只有**全部**失败才让整轮失败。

#### P0-3 「没测到」被当成「0」：三个判据关口都会把 IO 失败读成"已收敛/无证据"
- **位置与证据**：
  ```rust
  // campaign_set.rs:504-515   读不到 artifact 目录 = 没有崩溃证据
  .unwrap_or(0)                                  // 514
  // campaign_set.rs:1181-1186 读不到 corpus 目录 = 零新增语料
  Err(_) => 0,                                   // 1184
  // executor.rs:243-250       基线扫描失败 = 空基线 → 上一轮残留全算本轮新发现
  HashSet::new()                                 // 249
  // executor.rs:321-331       结果扫描失败 = 空 artifact 集 → 真崩不进 report.crashes
  InstanceArtifacts::default()                   // 330
  ```
- **为什么危险**：模块硬约束写着"没测到不是 0"（`campaign_set.rs:17`），但语料计数、artifact
  计数、基线集合三处全是"失败即 0/空"。
  - `count_files` 归零 → `saturating_sub` 得 0 → `rate_flat` 连加两片 →`plateau.reached = true`
    并 `break` → 报告输出「已收敛」。**读目录失败被报告成"挖干净了"**，直接触发停火。
  - `executor` 基线归零 → 复用的 `artifact_root` 里上一轮的 `crash-*` 全被当成本轮新证据，
    **伪造 evidence 去驱动 repair/measured 决策**（方向相反、同样致命）。
- **最小修法**：四处一律改 `-> Result<u64, io::Error>` / `Option<...>`；失败时
  (1) `tracing::error!`，(2) plateau 状态机**跳过**该片（不计 flat、不清 streak），
  (3) artifact 基线未知时该实例判 `Infra` 且不报告 artifact。

#### P0-4 证据与台账用非原子写，且读失败当空 → 一次崩溃就永久清零
- **位置**：`crates/faio-agents/src/evolve.rs:622-625`、`:649-651`；
  `crates/faio-cli/src/campaign_driver.rs:1107-1110`、`:1202-1206`；
  `crates/faio-exec/src/campaign_set.rs:1161-1168`
- **证据**：
  ```rust
  // evolve.rs:622-625  读失败 ≡ 首次运行
  .ok().and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default();
  // evolve.rs:649-651  再把空表整体写回（截断式）
  let _ = std::fs::write(&p, serde_json::to_vec_pretty(&table).unwrap_or_default());
  // campaign_driver.rs:1202  续跑的唯一真相 —— 非原子写
  std::fs::write(&marker, serde_json::to_vec_pretty(&marker_body).unwrap_or_default())
  ```
- **为什么危险**：`evolve` 的 `target_attempts.json` 是方向冷却台账。一次 `EACCES`/半截 JSON →
  读到空表 → 整体回写 → **所有方向的 `attempts/zero_streak/cool_until` 被永久删除**，且无日志。
  两个缺陷互为放大器：写不原子 → 产生半截文件 → 读失败当空 → 清零。
  `campaign_round_complete.json` 是断点续跑的**唯一真相**，却在两处用 `std::fs::write`
  直接覆盖 —— 进程被 `exit(71)` 或 SIGKILL 打断就是半截 JSON → 下一轮判定"未完成" → 整轮重做
  （与事故 3 同一后果，只是触发条件不同）。
  **仓库里已经有 `faio_store::atomic_write_json`（`crates/faio-store/src/atomic.rs:58`），
  同一文件第 1000 行也在用它**，这两处却没用 —— 是漏用，不是缺能力。
- **最小修法**：所有 `*.json` 状态文件统一走 `atomic_write_json`（tmp + fsync + rename）；
  读侧区分 `NotFound`（合法空）与其它 IO/解析错误（保留旧文件、返回 `Err`、不得回写）；
  禁 `to_vec_pretty(..).unwrap_or_default()`（失败即写 0 字节）。

#### P0-5 死代码冒充保护：文档承诺的"退役/择优/lineage"从未在生产路径执行
- **位置**：`crates/faio-agents/src/evolve.rs:616`（`retire_dead_directions`）、
  `:2076`（`select_best`）、`:2084`（`lineage_line`）
- **证据**（全工作区 grep 结果）：
  `retire_dead_directions` 只有定义，无任何调用点；`select_best`/`lineage_line` 只有测试引用。
  且 `plan_variants` 的签名（`:658-663`）**没有任何 retired/cooldown 入参** —— 接口层面就断了，
  即使接上调用也无法生效。
- **为什么危险**：`:610-615` 的注释承诺"同一方向连续 2 轮 0 命中 → 冷却 3 轮不再选"，并记录了
  真实事故（libheif r5-r11 连续七轮同一个 `coverage-gap:_Z11get_decoder...`，打平烧钱）。
  读注释的人会以为重复靶点已被限流 —— 实际完全没有。这是"文档比代码更乐观"的最坏形态：
  review 与运维都会据此误判。
- **最小修法**：二选一。要么在轮驱动里按 `[(direction.key(), site_hits)]` 调用
  `retire_dead_directions`，并把结果作为新参数 `retired: &BTreeSet<String>` 传进
  `plan_variants` 在过滤处跳过；要么删掉函数与规则注释，不要留无效承诺。

#### P0-6 停链 streak 跨进程丢失，且存在两套语义不一致的实现
- **位置**：`crates/faio-cli/src/campaign_driver.rs:810`、`:1190-1201`、`:1211-1225`、`:3171-3212`
- **证据**：
  ```rust
  let mut infra_streak: u32 = 0;                     // 810  硬编码 0，永不恢复
  let marker_body = serde_json::json!({
      "degraded_streak": degraded_streak,            // 1195 写的是"旧值"，不是 degraded_next
      "unmeasured_streak": unmeasured_next,
      "blind_streak": blind_next,                    // 无 infra_streak 字段
  });
  // 运行时：Progressing → unmeasured_streak = 0      (1213)
  // 恢复时：DegradedKind::Progressing => {}          (3195)  ← 语义不同
  ```
- **为什么危险**：
  1. `infra_streak` 既没写进 marker，`initial_streaks`（返回 3 元组）也不返回它 →
     **每次重启基础设施止损清零**，`zero_measured/no_campaign` 这类"没跑成"可以无限重来。
  2. `degraded_streak` 写盘滞后一轮 → 恢复后阈值少算 1。
  3. 同一个状态机有**两份实现**（运行期递增 vs `initial_streaks` 回放），且对 `Progressing`
     处理不同 —— 续跑与不续跑得到不同结论。
- **最小修法**：抽一个 `StopLoss { degraded, unmeasured, blind, infra }` 结构 +
  `fn step(&mut self, kind: DegradedKind) -> Decision` 纯函数；marker 里持久化**全部四个 next 值**；
  `initial_streaks` 改为"逐个 marker 喂给同一个 `step`"，删掉第二套 match。
  返回 `StopLoss` 而非 3 元组。

---

### P1 — 会挂死 / 白烧预算 / 误杀健康轮次

#### P1-1 自死锁的修复是"注释 + 降级"，不是结构修复
- **位置**：`crates/faio-agents/src/orchestrator.rs:4850-4879`、`:8755-8770`
- **证据**：`stage()` 被提到锁外（4861），`k_plan` 锁改为作用域内（4879）；
  但 `round_inputs`（被 `stage()`→`evaluate_round()` 调用）把 `k_plan` 改成：
  ```rust
  k_actual: match self.k_plan.try_lock() {
      Ok(g) => g.1,
      Err(std::sync::TryLockError::WouldBlock) => { tracing::warn!(...); 0 }
      Err(_) => 0,
  },
  ```
- **为什么危险**：这**把硬死锁换成了静默语义损坏**。`k_actual=0` 会让 `decide_round` 认为
  "本轮没有任何 harness 被准入"，进而重复整轮扇出（正是事故 3 的烧钱形态），而现象只是一条
  `warn`。更关键的是：**这只保护了 `k_plan` 一把锁**，其余 ~20 个 `Mutex` 仍是裸 `.lock()`。
  只要任何一条新路径在持锁时调到 `stage()`（→ `attribution`/`triaged`/`k_plan`），死锁立刻复现，
  而"持锁顺序"这个约束只存在于注释里，编译器与测试都不检查。
- **最小修法**：不要靠 `try_lock` 兜底。二选一：
  (a) 把 `stage`/`round_inputs` 需要的字段在**任何加锁之前**一次性取成不可变快照
  （`fn snapshot(&self) -> RoundFacts`，只读原子量 + 一次短锁拷贝），使 `stage()` 永不取锁；
  (b) 收敛为**单个** `Mutex<RoundState>`（见第四节），从根上消除锁序问题。

#### P1-2 加锁被藏进自由函数，调用点看不出会取锁
- **位置**：`crates/faio-agents/src/orchestrator.rs:3562-3572`（`slot0_must_copy_elite`）
- **证据**：
  ```rust
  fn slot0_must_copy_elite(
      specs_by_slot: &std::sync::Mutex<BTreeMap<u32, Option<DirectionSpec>>>,
      slot: u32,
  ) -> bool {
      match specs_by_slot.lock() { ... }
  }
  ```
- **为什么危险**：签名只写 `&Mutex<...>`，调用点（如 `:6025`，在 fanout 的 join 循环里）**完全看不出
  这里会加锁**。这类"锁被藏起来"的自由函数正是自死锁的温床 —— 事故 1 的 `stage()` 也是同样形态
  （看不见的二次加锁）。`self.specs_by_slot` 的 guard 在 `:5415` 是作用域内的，一旦将来有人把
  `slot0_must_copy_elite` 挪进那段作用域，立刻死锁且无法 review。
- **最小修法**：自由函数只接受**已取出的值**（`Option<&DirectionSpec>`），取锁动作留在方法内；
  或把该查询并进 P1-1 的快照结构。

#### P1-3 毒锁被 `if let Ok(...)` 静默吞掉 → 一次 panic 后状态更新永久变 no-op
- **位置**：`crates/faio-agents/src/orchestrator.rs` 数十处，例如 `:4879`、`:6007`、`:6011`、
  `:6112`、`:6145`、`:9179-9185`、`:9454`、`:10086`、`:10289`
- **证据**：`if let Ok(mut m) = self.slot_status.lock() { m.insert(...); }` —— `Err`（poison）分支静默丢弃；
  同类 `.lock().map(|g| g.clone()).unwrap_or_default()`（`:4572`、`:8686`、`:8698`）。
- **为什么危险**：任一持锁线程 panic 后，该锁永久中毒，之后**所有**状态更新变成静默 no-op，
  而程序继续跑并产出"看起来正常"的报告（`slot_status` 恒空、`attribution` 恒空 → `measured=0`
  → 判 degraded/no_campaign）。**这说明仓库自己知道怎么处理**：`faio-testkit/src/fakes.rs:26`
  专门写了 `fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T>` 来统一 poison 处理，生产代码却没有。
- **最小修法**：加一个 crate 内 `fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T>`
  （`unwrap_or_else(PoisonError::into_inner)` + `tracing::error!` 记录一次），全量替换
  `if let Ok(...)` / `.ok()` / `unwrap_or_default()` 形态。让"中毒"显式可见，而不是静默降级。

#### P1-4 用 `std::env::set_var` 做**进程内**参数传递
- **位置**：`crates/faio-agents/src/orchestrator.rs:4451`；`crates/faio-cli/src/campaign_driver.rs:714`
- **证据**：
  ```rust
  std::env::set_var("FAIO_DISPATCH_EXECUTOR_SECS", exec_secs.to_string());  // 4451
  std::env::set_var("FAIO_RUN_BASE", &args.base);                           // 714
  ```
- **为什么危险**：
  1. **数据竞争**：两处都在 `async fn` 里改全局环境，而同进程还有 tokio 多线程 worker、
     看门狗线程（`:3669`）、harness 子会话线程；全仓 ~94 处 `env::var` 读取。Rust 文档明确
     `set_var` 与并发 `getenv` 是未定义行为（edition 2024 已把它标为 `unsafe`；
     本仓 `edition = "2021"`、toolchain `1.101.0-nightly`，所以**不报错但确有风险**）。
  2. **不可测试**：并行测试互相污染同一批全局变量。
  3. **配置无单一来源**：`exec_secs` 从 `budget/campaign_budget_s/slices` 算出，却绕道环境变量
     再被 `dispatch_budget` 读回 —— 隐式耦合，无法从调用图看出。
- **最小修法**：改成显式字段（`self.cfg.executor_dispatch_secs`，或作为参数传给
  `run_campaign_set`）；`FAIO_RUN_BASE` 改为 `run_ff_env` 显式 `cmd.env(...)`（它本来就支持）
  + 一个 `RunPaths` 结构体在进程内传递。

#### P1-5 四套互不协商的"卡死检测"，阈值互相矛盾且会误杀健康长任务
- **位置**：
  | 层 | 阈值 | 位置 |
  |---|---|---|
  | 会话心跳 stall | 120s（按最后动作分级） | `orchestrator.rs:3514-3521`、`:3387-3414` |
  | 轮级心跳 stale | 300s | `campaign_driver.rs:488-495` |
  | **输出静默** | **900s** | `campaign_driver.rs:432-438`、`:460-472` |
  | 进程内看门狗 | 600s×2 → `exit(71)` | `orchestrator.rs:3684-3763` |
- **为什么危险**：这四个检测器各自独立触发同一类后果（杀进程），但它们**看到的"进度"定义不同**：
  - `stall_allowance`（`orchestrator.rs:3387-3414`）明确允许"编译一次 harness 十几分钟"
    （`compile_timeout` 可达 1200s）；
  - 但驱动侧的**输出静默 900s** 只看 campaign 日志有没有长一个字节，**完全不查这个分级允许值**。
    → **一次 >900s 的合法编译会被 900s 静默看门狗杀掉**，与事故 2（1800 vs 480/780）完全同类。
  - 进程内看门狗到点直接 `std::process::exit(71)`（`:3763`），**绕过所有 `Drop`/`BufWriter` 刷盘**
    → 半截状态文件（正好喂给 P0-4 的清零路径）。
  - 四者阈值关系（`900 < 1200`、`600 < 900`）没有任何代码校验，只散落在注释里。
- **最小修法**：定义单一 `Timeouts` 结构，入口解析一次，并 `debug_assert!`
  层次关系（`session_stall < heartbeat_stale < silence` 且 `silence > max(compile,fuzz)_timeout`）；
  **静默看门狗必须读同一个 `stall_allowance`**，而不是固定 900s；
  看门狗只写 `stall.json` + `exit` 改成"通知主循环优雅收尾并落盘"。

#### P1-6 看门狗：进程级 `OnceLock` 只对第一个 root 生效；库函数里 `process::exit`
- **位置**：`crates/faio-agents/src/orchestrator.rs:3664-3669`、`:3763`
- **证据**：
  ```rust
  pub fn spawn_stall_watchdog(root: std::path::PathBuf) {
      static STARTED: std::sync::OnceLock<()> = std::sync::OnceLock::new();
      if STARTED.set(()).is_err() { return; }        // 只有第一次调用生效
      std::thread::spawn(move || { ... std::process::exit(71); });
  ```
- **为什么危险**：
  1. `OnceLock` 无 key，**第一次调用绑定的 root 永久生效**。测试或同进程多 campaign 时，
     后续 root 静默失去看门狗；反之测试里第一个 root 会为整个测试进程留下一个
     `exit(71)` 的定时炸弹，可能炸掉无关的 `#[test]`。
  2. `pub fn` 在**库**里终止宿主进程 —— 任何嵌入方（含测试）都无法拦截。
  3. 线程内 `read_to_string(progress.jsonl)` 每 10s 全量重读（`:3675`），文件跨轮增长 → O(n²)。
- **最小修法**：`OnceLock<Mutex<Option<JoinHandle>>>` 按 root 键控，或返回一个
  `WatchdogGuard` 由调用方持有（`Drop` 时停止）；`exit(71)` 改成设 `CancelToken` 并让
  `run_round` 在安全点返回 `Err`；进度读取改为增量（记录 offset）。

#### P1-7 超时层次"外层 < 内层"在另外 4 处仍然存在
- **位置与证据**：
  - `orchestrator.rs:10327-10340`：`worst = stage_budget(Harness) + COMPILE_TIMEOUT + 300`
    = 900+1200+300 = **2400s**，然后 `worst.min(1200)` → 外层 **1200 < 内层 2400**。
    注释自认"40 分钟超时等于白等"，但改成 1200 后**变成"内层正常但外层先死"**，只是方向反了。
  - `campaign_driver.rs:388-399`（轮级 90min）vs `orchestrator.rs:3333-3340`
    （`FAIO_AGENT_ABS_CEIL_SECS` 默认 **4h**）：轮级远超单会话上限，外层不再保护内层。
  - `campaign_set.rs:443-468`：单输入 `-timeout` 有 `clamp(30, 1200)` 下限，
    而默认片长 `duration` 是 10s（`:73-74`）→ **内层 30s > 外层 10s**，
    正好违背该处注释"必须显著小于 `-max_total_time`"。
  - `executor.rs:423`（`max_total_time = duration.as_secs().max(1)`，整秒向下取整）
    vs `:529-534`（`floor = duration + MIN_TIMEOUT_MARGIN`，亚秒精度）→ 亚秒 duration 下
    实际余量只有 0.1s；且 `enforce_min_timeout` **只有下限没有上限**，
    生产适配器给 `duration + 60s` 时没有任何东西约束总墙钟。
- **最小修法**：把所有超时收进一个 `Timeouts` 结构，用同一单位（`Duration`）推导并
  `debug_assert!(inner < outer)`；`-timeout` 追加 `.min(duration_secs.saturating_sub(1).max(1))`；
  `enforce_min_timeout` 改名 `enforce_timeout_bounds`，同时夹上下界。

#### P1-8 进程树清理：阻塞式外部 `kill` + 快照竞态 + 无 subreaper（事故 5 根因未解决）
- **位置**：`crates/faio-cli/src/campaign_driver.rs:509-523`、`:530-561`
- **证据**：
  ```rust
  for p in &kids {
      let _ = std::process::Command::new("kill")   // 在 async fn 里
          .args(["-9", &p.to_string()])
          .status();                                // 阻塞：fork+exec+wait
  }
  ...
  // descendants_of：先全量快照 /proc，再按 ppid 链 BFS
  ```
- **为什么危险**：
  1. **阻塞调用在 async 上下文**：每个后代 fork+exec 一个 `/bin/kill` 并同步 `status()`，
     期间整个 tokio worker 停摆。而 `faio-exec` 那边**已经有正确写法**
     （`crates/faio-exec/src/process.rs:202-208` 直接 `libc::kill(-pgid, sig)`）。
  2. **快照竞态**：`/proc` 快照与逐 PID `kill` 之间新 fork 的进程逃逸；被 kill 的父进程退出后
     其子进程立刻被 init 收养，**PPid 链断裂**，第二次遍历就找不到了 —— 这正是
     "留下 4 小时孤儿进程"的机制。
  3. fuzz 进程被 `process_group(0)` 放进独立进程组（`process.rs:81`），
     驱动既不知道这些 pgid，也没有 `PR_SET_CHILD_SUBREAPER`，无法可靠兜底。
- **最小修法**：
  (a) 用 `libc::kill(-pgid, SIGKILL)` 代替外部 `kill`（零 fork、零阻塞）；
  (b) 驱动启动时 `prctl(PR_SET_CHILD_SUBREAPER, 1)`，使孤儿重新挂到驱动名下 → `descendants_of`
      可靠；
  (c) "快照→kill→**再快照**"循环至空集（或固定 2 轮），关闭 fork 竞态。

---

### P2 — 可测试性与配置一致性

#### P2-1 环境变量作为事实配置的散点（全仓 ~94 处），且"纯函数"实际读 env
- **位置**：`campaign_set.rs:256`（`FAIO_PLATEAU_TAIL_FRAC`）、`:1008`（`FAIO_PLATEAU_RATE_FRAC`）、
  `:443-468`、`:688`、`:939`、`:1114`、`:1118`；`orchestrator.rs` 15 处；`campaign_driver.rs` 12 处；
  `executor.rs:435`（`FAIO_IGNORE_CRASHES`）
- **证据**（最尖锐的一处，自相矛盾）：
  ```rust
  /// 判据主体。纯函数（不碰 I/O），便于用真实日志做黄金用例。   // 226
  pub fn judge_plateau(stats: &[SliceStat]) -> PlateauVerdict {
      ...
      let frac = std::env::var("FAIO_PLATEAU_TAIL_FRAC")           // 256 ← 在读进程全局
  ```
- **为什么危险**：
  1. 文档承诺的"纯函数可做黄金用例"不成立 —— 同一组用例在不同 shell 环境下结论不同，
     `campaign_set.rs:1704-1789` 的黄金测试锁的是 `0.01` 默认值，谁 `export` 了就是红/绿随机。
  2. **两个语义重叠的旋钮**：`FAIO_PLATEAU_TAIL_FRAC`（v2 停止决策，256）与
     `FAIO_PLATEAU_RATE_FRAC`（v1 语料速率，1008）互不影响。运维按名字调参以为放宽了收敛门，
     实际说话的是另一个 —— 事故 2 的同构问题。
  3. 全是 `.parse().ok()` 静默回落默认值：**拼错数字 = 悄悄用默认值**，无告警。
- **最小修法**：入口构造一个 `CampaignConfig`（plateau/超时/artifact 上限/确认参数），
  显式传进 `judge_plateau(&stats, &cfg.plateau)`、`fuzz_argv(..., &cfg)`；parse 失败要 `warn`；
  v1/v2 阈值合并为一个字段或明确文档化作用域差异。

#### P2-2 `RoundDispatcher` 是 god object，锁序不可声明
- **位置**：`orchestrator.rs:974-1041`
- **证据**：20 个 `Mutex<...>` + 15 个 `Atomic*` + 2 个 `Option<...>`，109 处 `.lock()`。
- **为什么危险**：**没有单一所有者的共享可变状态**。锁序只能靠注释约定，"持锁时不要调 `stage()`
  这类会再取锁的方法"是隐式不变量（事故 1 的直接成因）。109 个锁点无法审计、无法测试。
- **最小修法**：见第四节。

#### P2-3 阻塞文件 IO 直接在 async 上跑
- **位置**：`executor.rs:225-245`、`:282-287`、`:306-310`、`:335-341`（`run_instance` 全程 `std::fs`）；
  `campaign_set.rs:802-804`、`:856`、`:930`、`:994`（片循环 `read_tail` 128KB × 2、`read_dir`）；
  `campaign_driver.rs:439-462`（轮询循环里 `metadata`/`read_link`）
- **为什么危险**：占住 tokio worker，**连带让正在计时的 `tokio::time::timeout` 得不到推进**
  —— 与事故 1"同步阻塞让 timeout 永不触发"同一机理，只是量级小。
  同一文件 `executor.rs:119`、`:141` **已经正确用了 `spawn_blocking`**，说明这是不一致而非未知。
- **最小修法**：把每个实例的"运行前后文件阶段"整段包进一个 `spawn_blocking` 返回数据给 async 层。

#### P2-4 共享内存 mirror 证据不回流，且 slot 跨轮不清零
- **位置**：`executor.rs:281-293`、`:305-318`、`:365-368`
- **证据**：`mirror-*` 前缀不被 `ArtifactKind::of` 识别 → 落在 `artifacts.other`；
  而 `InstanceOutcome { crashes: artifacts.crashes }` 只转发 `crashes`。
  `read_records` 全仓只有 1 个调用点，字符串 `mirror-` 无其它消费者。
- **为什么危险**：这套 shm 机制存在的理由就是"进程裸死时抢救候选输入"，但**产物无处可去**，
  只留一行 `tracing::warn`。且 slot 由 `artifact_dir + instance id` 确定性派生、跨轮复用、
  `init_slot` 不清零（`mirror.rs:44-52`）→ 复用目录时可能把**上一轮的输入当成这一轮的证据**。
- **最小修法**：mirror 候选写入独立目录并显式加字段到 `InstanceOutcome`；slot 用前 `unlink`
  或 header 加每轮 nonce 校验。

#### P2-5 两层对 `-ignore_crashes` 口径矛盾
- **位置**：`executor.rs:435-443`（推 `-ignore_crashes=1`）vs `campaign_set.rs:788`（推 `=1000`）
- **为什么危险**：两层对"崩溃是否让槽位停"的策略不同，实际生效取决于执行路径；
  且这三个 flag **不在** `executor.rs:399-408` 的去重列表里，适配器自己传的值会被追加成
  第二个冲突 flag（libFuzzer 取最后一个 → 适配器无法用 argv 退出）。
- **最小修法**：提升为 `Limits.ignore_crashes: Option<u32>` 单一来源，加入去重前缀表，轮首打一行生效值。

#### P2-6 `setarch` 探测：静默跳过 + 测试空转
- **位置**：`executor.rs:476-491`、测试 `:675-686`；重复探测 `campaign_set.rs:548-555`
- **为什么危险**：注释自认没有 `-R` 时"artifact 掉率塌陷、实测 239 次零证据"，但探测失败只
  `return` —— 无 warn、无计数、报告里看不出 ASLR 到底关没关。测试的断言被同一个 `is_file()`
  包着，**没有 setarch 的机器上测试空过**（假绿）。且两处候选路径列表不同，两层可能不一致。
- **最小修法**：构造期解析一次 `Option<PathBuf>` 注入纯函数 `setarch_prefix(spec, setarch)`；
  不可用时 `warn` 一次并进报告；测试注入假路径。

---

## 三、五类已知事故的"同类模式"排查结果

| 已知事故 | 是否已修 | 同类模式是否仍存在 | 位置 |
|---|---|---|---|
| ① `std::sync::Mutex` 自死锁 | 仅加了顺序注释 + `try_lock` 降级 | **是**：其余 ~20 把锁仍裸 `.lock()`；加锁藏在自由函数里；无锁序校验 | P1-1、P1-2、P2-2 |
| ② 超时分层打架 | 仅覆盖率一处按公式推导 | **是**：另有 4 处外层<内层；4 套卡死检测阈值无校验 | P1-5、P1-7 |
| ③ 预算检查在写 marker 之前 | 已修该条路径 | **是**：marker 仍非原子写（有 `atomic_write_json` 却没用）；其它早退路径同理 | P0-4 |
| ④ 崩溃早退 break 整个槽位 / 产物无限累积 | 已修（64 上限） | **是**：一路 `Err` 仍连坐全部兄弟并丢结果；artifact 计数用累计值而非增量 | P0-2、P0-3 |
| ⑤ 外部 pkill 打不到孙子进程 | **未系统性解决** | **是**：阻塞式外部 `kill`、快照竞态、无 subreaper、pgid 未知 | P1-8 |

---

## 四、应该重写成纯函数 / 显式状态机的部分

按"收益 ÷ 改动量"排序。**共同原则**：把"决策"从"IO + 全局状态 + 锁"里剥出来，让判据可以被
单测直接喂数据。

### 4.1 `RoundDispatcher` 的 20 把锁 → 单一所有者（收益最高）
- **现状**：`orchestrator.rs:974-1041`，109 个 `.lock()`，锁序靠注释。
- **目标**：`struct RoundState { slot_outcomes, triaged, slot_status, k_plan, ... }` 全部字段放进
  **一个** `Mutex<RoundState>`（或一个 `mpsc` actor 任务独占总状态）。
- **收益**：不可能有锁序反转（只有一把）；不可能有"持 A 锁再取 B 锁"；
  重入仍可能但可用 `try_lock` 一处兜底并**在测试里断言不重入**。
- **配套**：`fn snapshot(&self) -> RoundFacts`（`RoundFacts` 全 `Copy`/`Clone`，无锁），
  `stage()` 只吃 `&RoundFacts` → 彻底消灭"`stage()` 二次加锁"这一类 bug。
- 这同时解决 P1-1、P1-2、P1-3、P2-2。

### 4.2 `round_inputs()` → 纯 `decide(&RoundInputs)`
- **好消息**：`decide_round(i: RoundInputs) -> RoundVerdict`（`orchestrator.rs:263`）**已经是纯函数**，
  `k_clamp_reason`（`:2534`）也已纯化 —— 方向是对的。
- **问题**：喂给它的 `round_inputs()`（`:8679-8789`）混了三件事：读盘、取 3 把锁、读环境变量
  （`:8724` `FAIO_ALLOW_ZERO_GAIN`）。
- **目标**：`trait RoundFacts { fn measured(&self)->usize; ... }` + 一个纯 `gather(facts) -> RoundInputs`；
  `FAIO_ALLOW_ZERO_GAIN` 改 `cfg.allow_zero_gain`。
- **收益**：`decide_round` 的黄金用例可以覆盖全部 Stage 转移，不再需要造文件系统。

### 4.3 停链 streak → 一个 `StopLoss` 状态机（解决 P0-6）
```rust
struct StopLoss { degraded: u32, unmeasured: u32, blind: u32, infra: u32 }
enum Decision { Continue, Stop(StopReason) }
fn step(&mut self, kind: DegradedKind) -> Decision;   // 纯函数
```
- 删除 `campaign_driver.rs:1159-1189`（运行期）与 `:3171-3212`（恢复期）两份 match；
  `initial_streaks` 改为逐个 marker 调 `step`。
- marker 持久化 `StopLoss` 全量（含 `infra`）→ 续跑与不续跑**结论必然一致**。
- 附：`campaign_driver.rs:810` 的硬编码 `infra_streak = 0` 应当消失。

### 4.4 崩溃确认 → 三态 + 纯判定（解决 P0-1）
```rust
enum Replay { SpawnFailed(io::Error), TimedOut{stderr:String}, Ran{crashed:bool, stderr:String} }
fn verdict_from_hits(hits: u32, tries: u32) -> CrashVerdict;   // 已是纯函数，保留
```
`SpawnFailed` 必须走"基础设施失败"分支，禁止流入"没复现"。

### 4.5 plateau 判据 → 参数化纯函数（解决 P2-1 的一半）
- `judge_plateau(stats: &[SliceStat])` 已纯，只需把 `frac` 从 env 改成显式参数：
  `judge_plateau(stats, &PlateauConfig { tail_frac, rate_frac })`。
- `count_files`/`crash_artifacts_in` 改 `Result`，让"读不到"在类型上无法被当作 0。

### 4.6 超时配置 → 一个 `Timeouts` 结构（解决 P1-5、P1-7）
```rust
struct Timeouts { session_stall, heartbeat_stale, silence, stage_budget: fn(AgentKind)->Duration, ... }
impl Timeouts { fn validate(&self) -> Result<(), String>; }   // debug_assert 层次
```
入口解析一次 env，四处检测器全部读它，禁止在调用点直接 `env::var`。

### 4.7 进程树 → 交给一个专门的 owner（解决 P1-8 / 事故 5）
统一由 `faio-exec` 负责"建组 + 记录 pgid + 回收"，驱动侧只调用
`killpg`/subreaper 兜底，不再自己遍历 `/proc` 组外部命令。

### 4.8 删除死代码（解决 P0-5）
`retire_dead_directions`、`select_best`、`lineage_line`：接线或删除，不要留"看起来在保护"的函数。

---

## 五、覆盖范围与盲区

**已逐行/逐区读过并核对引文的**：
- `campaign_set.rs` 全文关键路径（P0/P1 引文均逐行核对）
- `executor.rs` P0/P1 引文逐行核对；`:281-318` mirror 段落核对
- `orchestrator.rs`：`RoundDispatcher` 结构、`run_round`、`dispatch`、`harness_fanout` 锁区、
  `round_inputs`、timeout/stall 配置函数、看门狗、`k_clamp_reason`
- `campaign_driver.rs`：`run_ff_env`/`kill_child_tree`/`descendants_of`/`heartbeat_stale`、
  marker 写入与 streak 段、`initial_streaks`
- `faio-store/src/atomic.rs`（确认 `atomic_write_json` 存在）、`faio-testkit` 的 `lock()` helper

**未逐行覆盖（结论不依赖，但可能有独立问题）**：
- `orchestrator.rs` 14.5k 行中约 7k 行（`:1050-3300`、`:5000-5900` 的 prompt 组装、
  `:12000+` 的大部分测试）；`evolve.rs` 后半（`:1200-2500`）；`campaign_driver.rs`
  `:2600-4001`（report/select_elite/pool 部分）
- 未编译、未运行测试（本次为纯静态审计；`cargo test`/`clippy` 未执行）
- 平台相关代码只覆盖 Linux 分支；`cfg(not(target_os = "linux"))` 的 `descendants_of` 返回空 Vec
  （`campaign_driver.rs:563-566`）意味着非 Linux 上事故 5 完全无防护

---

## 六、建议实施批次

| 批次 | 内容 | 解决 | 验收 |
|---|---|---|---|
| **B1** | 所有状态文件改 `atomic_write_json`；读失败区分 NotFound；禁 `unwrap_or_default()` 写盘 | P0-4、P0-5 | 断电/半截文件注入测试；marker 损坏不得重跑整轮 |
| **B2** | `count_files`/`crash_artifacts_in`/artifact 基线改 `Result`；"读不到"不进判据 | P0-3 | 注入 `read_dir` 失败的测试：不得判 plateau、不得伪造 evidence |
| **B3** | 崩溃确认三态化 | P0-1 | `spawn` 失败注入 → 判 Unverified 且落 suspected，而非 NotReproduced |
| **B4** | 两处 `??` 改"降级收集 + 部分结果" | P0-2 | 12 路中注入 1 路 Err：其余 11 路结果必须完整 |
| **B5** | `StopLoss` 状态机统一 + marker 持久化四 streak | P0-6 | 续跑/不续跑结论一致（黄金用例） |
| **B6** | `RoundDispatcher` 单锁/actor 化 + `RoundFacts` 快照 + 毒锁 helper | P1-1/2/3、P2-2 | 静态无嵌套锁；并发压测无挂死 |
| **B7** | `Timeouts` 结构 + 静默看门狗读分级允许值 + 看门狗 guard 化 | P1-5、P1-6、P1-7 | 断言层次；长编译不被误杀 |
| **B8** | `set_var` 全部消除 | P1-4 | grep 无 `set_var`（测试除外） |
| **B9** | 进程树：`killpg` + subreaper + 二次遍历 | P1-8 | 孙子进程注入测试：孤儿必须为 0 |
| **B10** | `CampaignConfig` 收敛 env；`judge_plateau` 参数化；mirror 回流的字段化 | P2-1/4/5/6 | 同一配置在不同 env 下 argv 逐字节一致 |

B1–B5 是止血（防止继续烧 token）；B6–B7 是消除复发（事故 1/2 的根因）；B8–B10 是可测试性。
