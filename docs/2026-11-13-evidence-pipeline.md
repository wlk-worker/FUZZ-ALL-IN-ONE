# 2026-11-13：证据口径改造——从「只能抓崩溃」到「能给值错误定性」

> 起因：用户问「怎么能够更多的覆盖种类的漏洞」。四位专家（Rust Refactoring、Penetration
> Tester、Software Architect、Research Synthesist）的意见收敛成一句话：
> **可发现面 = 触发空间 × 观察空间 × 证据口径，而当前的卡点顺序是 口径 > 观察 > 触发。**
> 先动口径，因为它零构造成本，且决定后面所有检测器投入有没有产出。

## 1. 改了什么（四项，全部在判定链上）

### (a) `ub-precondition`：把已经抓到但没认的 UB 变成证据类

Rust 专家实测发现：`cargo-fuzz 0.13.2` 强制 `-Cdebug-assertions`，而 `-Zub-checks`
默认跟随它 → **每次 fuzz 构建本来就在跑 rustc 的 UB 运行时检查**。`get_unchecked`
越界、`unreachable_unchecked`、空指针、未对齐都会 panic 出
`unsafe precondition(s) violated: ...`。

但 `grep 'unsafe precondition' crates/` 原来是 **0 命中**——这类证据被归进 `panic` /
`contract-panic`，停在 candidate。

现在它是独立证据类，且**不需要 opt-in**（和算术溢出不同：溢出在 release 下是有定义
的回绕，UB 在 release 下仍然是 UB，只是检查器不注入）。

- `crates/faio-agents/src/findings.rs`：`UB_PRECONDITION_KIND` + `is_ub_precondition_panic()`
- `is_hard_evidence_with()` 认它
- `crates/faio-cli/src/findings_cmd.rs`：`classify_evidence_kind` 与 `classify_output_kind`
  各加一个分支（必须在 `panic` 之前判，因为 UB 报告也带 `panicked at`）

### (b) oracle 从死代码变成 prompt 要求

`oracle.rs` 定义了 4 种 oracle、`render.rs` 会插入断言、`triage.rs` 能认标记，
但 **311 个 harness 里 `// ORACLE:` 出现 0 次**——因为 prompt 从来没要求过。
后果是：白名单里的 `oracle-assert` 实际是空的，系统只能抓「代码走错了」，抓不到
「结果算错了」。

`crates/faio-agents/src/prompt.rs::harness_prompt` 新增一节：
- 四类 Kind 和**逐字**的 canonical 消息前缀
- 三种可直接抄的形态（与 std 参照实现对比 / 往返 / 重复操作幂等）
- 三条防假阳性硬要求：只比较 crate 自己算出的两个值、不确定就写 `ORACLE-COMMENT`
  而不是断言、必须用 `assert!` 保证有 `file:line`

### (c) `confirmed-dos` 一栏

`triage` 的 `Candidate` = 库帧 panic 且文档没承诺 `# Panics`。这类 panic 在 release
下**仍然会 panic**（`assert!` 不是 `debug_assert!`），所以不是 debug-only 的假象。

新增 `FindingTriage::ConfirmedDos`，准入四条全机械：
- `verdict == "candidate"`（triage 判的，已经排除了契约站点）
- `reproducible`（3/3 重放 + 锚点在 crate + 有输入）
- `crate_frame_in_src`
- evidence_kind 是 `contract-panic` 或 `panic`（算术溢出走 opt-in 的 `panic-arithmetic`）

`FAIO_CONFIRM_DOS=0` 可整类关闭。

**它和 `confirmed` 分开计**，因为「是库违约还是调用方违约」没法完全机械判定
（harness 手搓非法结构体是真实风险，Penetration Tester 的 FP-1）。报告里必须标
「暴露面与查重待人工」。

### (d) 报告从两栏变三栏

`crates/faio-cli/src/findings_report.rs`：
`一、确定的漏洞` / `二、可复现的 DoS（暴露面与查重待人工）` / `三、疑似漏洞`。

## 2. 验证

`cargo test --workspace` = **507 passed / 0 failed**。

### (b) 的实际效果（这是本次最关键的验证）

跑 `arrayvec` 一轮（`~/runs/oracle-ver1`，k=6、fuzz-secs=300）：

| 指标 | 改前（311 个 harness 的历史总和） | 改后（一轮 5 个 harness） |
|---|---|---|
| 含 `// ORACLE:` 的 harness | **0** | **5/5** |
| 纯注释（`ORACLE-COMMENT`） | — | **0**（模型没偷懒） |
| 每份 harness 的 `assert` 数 | — | 16–45 |

样例（`harness_0001.rs`）：

```rust
assert_eq!(s.as_str().len(), 0, "ORACLE:Invariant: len <= capacity");
assert!(!s.is_full(), "ORACLE:Invariant: len <= capacity");
assert_eq!(s.len(), before.len() + 1, "ORACLE:Invariant: len <= capacity");
```

## 3. 还没做

- **Miri 离线重放**（覆盖 unsound safe API、同分配内越界）——四位专家都排在第 2 位。
- **panic 注入 witness**（覆盖 panic-safety 类）——唯一手段，stable-vec 上已验证可行。
- **`confirmed-dos` 在真实 candidate 上过一次**：`lex.rs:119` 需要重跑一次 triage
  才能进新栏（历史 findings json 里还是 candidate，且旧二进制已删）。
- **MSan**：纯 Rust 目标可接（Rust 专家实测零误报），有 C 依赖的目标要先建 ignorelist。
- **`--careful` / Kani / MIRAI / Rudra**：按专家意见降级或不投入。

## 4. 一句话

这次没有加任何新检测器，只是把**已经抓到的证据**认了回来：UB 检查报告、
oracle 断言、发布版可达的 panic。三者都不需要新构建、不需要新依赖。

## 4. 外部验证（2026-11-13）

两条 DoS 已提交到上游，均为 open：

- [carloskiki/pulldown-latex#79](https://github.com/carloskiki/pulldown-latex/issues/79)
  — `src/mathml.rs:1106`，`cols[*cols_index]` 索引越界。PoC 281 字节（由 55 字节 fuzz 产物
  经 32 片段映射还原）。触发窄：手写几个畸形 `alignat*`/`array` 都不崩，需要特定解析状态。
- [carloskiki/pulldown-latex#80](https://github.com/carloskiki/pulldown-latex/issues/80)
  — `src/parser/lex.rs:459`，`one_optional_space` 按 char 判空白却按 1 字节切
  （`&input[1..]`）。**PoC 只有 8 字节**：`\kern1em` + U+00A0。手工可构造，不需要 fuzzer。

### 提交前做的查重

- 两处在 HEAD `main` 上均**未修复**（`array_align` 1086–1128 逐行一致；
  `one_optional_space` 456–464 逐行一致）。
- 已有 panic issue #56(`lex.rs:296`)、#57(`lex.rs:387`)、#58(`parser.rs:500`)
  都不是这两个位置。
- 仓库**已有 libFuzzer targets**（`fuzz/fuzz_targets/{mathml,parse,quadratic}.rs`，
  由 #46 于 2026-05-21 合并），但没找到这两处——我们的 harness 构造了它们
  原始字节 target 难以凑出的解析序列。

### 这条链路的完整形态

`LLM 写 harness → K 路 campaign → crash → triage → confirmed-dos → 人工最小化 →
独立 PoC（脱离 harness）→ 查重 → 上游提交`

两个 finding 里，#80 最能说明系统价值：它 8 字节、手工可验证，但**没有人手写测试会想到
"维度单位后面紧跟一个 NBSP"**——这正是 fuzzing 该干的活。
