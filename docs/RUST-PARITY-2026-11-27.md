# Rust 后端对齐 C/C++：做了什么、证据、没做什么（2026-11-27）

> 用户要求：「思路和现在 c/c++ 一样就行，基于当前 c/c++ 方向的代码移植一份面向 rust 的代码」。
> 本文记录**实际完成的部分**、**核查后判定"本来就已对齐、不需要重写"的部分**、以及**明确不做的部分**。
> 对照基准是 C/C++ 路径的现有实现（见 `docs/2026-11-13-c-cpp-extension-architecture.md`）。

## 0. 一句话结论

两条后端共享的编排核心（Stage 状态机、gate 框架、campaign 执行、覆盖采集与分母冻结、
方向账本、证据管线、日志写端上限）本来就与语言无关。真正的差距只有四处**只有 C 有、
Rust 为空**的判据：反造假门、链接证明、构建失败分类、abort 型归因。这四处已补齐，
并用一次真实 Rust 端到端 campaign 验证（4 路 measured、覆盖/guidance/判定齐全）。

## 1. 已完成（新写）

### R2③ 反造假门 —— `crates/faio-agents/src/rust_gate.rs`

C 侧查的是"手工伪造库内部 struct / 手工 malloc"；Rust 的等价风险不同，判据也不同：

| 判据 | 拦的是什么 |
|---|---|
| `no_input_consumption` | body 根本没提到输入参数 → 跑多久都碰不到目标代码（no-op） |
| `fabricated_state:mem::zeroed` / `mem::uninitialized` / `MaybeUninit::uninit` / `assume_init` | 用零值/未初始化内存造对象，绕过库的构造入口 |
| `fabricated_state:from_raw_parts` | 从裸指针造切片，绕过解码路径 |
| `fabricated_state:transmute_library_type` | 把字节硬解释成**目标 crate 的公开类型**（类型表从目标源码扫 `pub struct/enum/type` 得来，不写死库名） |

- 判定在去注释/去字符串后的源码上做（防注释绕过），只对 body 形态生效。
- 接入点与 C 同一个反造假门位置（orchestrator 精英块之外），用同一本拒绝账本、
  同一份 `RejectEvidence`（judge/detail/one_line_fix 直接回灌给 agent）。
- **不判空指针**：`p.as_ptr().is_null()` 是合法 oracle 断言，2026-11-27 真实运行里
  误伤过一次（见 §3），规则已删并留了回归测试。

### R1 链接证明 + Rust 版 facts —— `crates/faio-agents/src/tool_rust.rs`

- 每次编译成功写 `build/facts_rust_<id>.json`：schema / crate / binary + sha256 + 大小 /
  sanitizer / target / 编译源 / 符号证据 / 耗时。
- **链接证明**（等价于 C 的 `nm` 可达性，但不照搬）：`readelf --string-dump=.debug_str <bin>`
  里必须出现 `<crate>::`。实测（arrayvec 0.7.8）：真实 harness = 1–12 次，no-op harness = 0 次。
  为什么用 `.debug_str` 而不是 `nm | rustfilt`：campaign 进程的 PATH 里没有 `~/.cargo/bin`，
  rustfilt 找不到会把**每个**合法 harness 判成 no-op（2026-11-27 实测误伤，见 §3）。
- 次判据：`.debug_str` 里的目标源码路径；best effort：`nm | rustfilt`（绝对路径）。
- `nm` 读不了（非 ELF/无 binutils）时 fail-open 并记 `verifiable=false`，不误伤。

### R4 构建失败分类 + 回炉 —— `crates/faio-agents/src/tool_rust.rs`

- `classify_cargo_failure` 把 cargo 输出分成九类，每类带一句可执行修法：
  `cargo_fuzz_missing` / `nightly_missing` / `llvm_tools_missing` / `dependency_missing` /
  `feature_missing` / `manifest_conflict` / `link_error` / `compile_error` / `unknown`。
- 失败落 `build/build_failed_rust_<id>.json`（含类别、建议、诊断尾部），错误文本里直接带类别与建议。
- 编译前对 `fuzz/Cargo.toml` 做 `[[bin]]` 去重（并发/历史残留会让 cargo 报 duplicate key，
  而 manifest 是工具写的，agent 从那条错误里拿不到信息）。
- "回炉"由已有的 5 步状态机 + Builder 修复链负责（本来就不分语言），真实运行里验证过一次
  （`E0624 private method` → 分类 `compile_error` → 重派 `edit2`/`rewrite` → 最终编译通过并 measured）。

### R6 abort 型归因 —— `crates/faio-agents/src/triage.rs`

- 没有 `panicked at` 的崩溃（Rust `-C panic=abort`、C 的 SEGV / `abort()`）：
  按**第一个用户帧**归因 —— harness 帧 → harness 违约；库帧 → `library-contract`。
- 只有"信号退出 + 完全无帧"才判证据不足（`unknown`，进 suspected），
  **不再一律判 harness 违约** —— 那是把真崩溃误伤成 harness 错。

### 去掉 gate 里的 C 直连 —— `faio-core::HarnessShape::inject_runtime_probe`

- 新增 trait 方法（默认恒等；C 实现注入 `ffz_mirror_record`），gate 不再无条件调
  `c_lang::inject_mirror_record`。将来给 Rust 加运行期探针，也不会再触发
  "编译源 ≠ 期望值 → 整批 `source_copy_mismatch`"。

## 2. 核查后判定：已对齐，不需要重写

| 项 | 结论 |
|---|---|
| gate 按语言分派 | 已按 `HarnessShape` 分派（`gate.rs` 的 source/binary/形态/期望编译源全走 trait），账本与语言无关 |
| 5 步重试状态机 | `revision.rs` 的 `RetryBook` 早就是通用的，调用点**无语言分支** |
| 三条自检 | 是 prompt/修订文本，Rust 分支一直有同样三条；C 侧也只有"空输入"是机械的 |
| coverage / guidance | `adapter.coverage_spec` + `coverage_cmd` 的 Rust 分支是真实现；`generate_coverage_guidance_report` 反而是 **Rust 独有** |
| 日志写端上限 | 进程层通用；真实运行里 Rust fuzzer 的 stderr 日志带 `.meta.json`（截断账本） |

## 3. 真实运行中发现并修掉的两个"误伤"（诚实记录）

1. **rustfilt 不在 PATH → 全部 harness 被判 no-op**。首版链接证明用 `nm | rustfilt`，
   而 campaign 进程 PATH 只有 `/usr/...`（没有 `~/.cargo/bin`），于是 `crate_symbols=0`
   对**每个** harness 都成立。改成 `.debug_str` 主判据后消失。
2. **`null(` 命中 `is_null()`**。首版反造假门把"空指针伪造"当硬规则，真实 harness 里的
   `assert!(!v.as_ptr().is_null(), "ORACLE:...")` 被整条拒掉（日志
   `gate:fake_harness judge=null_pointer:null(`）。规则已删，留回归测试
   `null_pointer_check_in_oracle_is_allowed`。

两条都是"宁可少判，不可误伤"的取舍：静态门放过一个可疑 harness 的代价，
远小于把合法 harness 拒掉（C 侧 2026-11-21 `opaque_struct_t` 是同一个教训）。

## 4. 端到端证据（真实运行，不是单测）

**命令**（`/home/wlk/runs/run-rust-smoke.sh`）：

```bash
faio campaign --crate arrayvec --src /home/wlk/targets/arrayvec \
  --base /home/wlk/runs/faio-rust-smoke --lang rust --preset smoke \
  --fuzz-secs 480 --total-secs 480
```

> 为什么 fuzz-secs 不是 smoke 默认的 60：方向分配策略要求每路 ≥ `MIN_USEFUL_WINDOW_SECS`(120s)，
> 60s 会让 `allocate` 判 `ReplayTaxExceeds` 把 4 路全拒（0 measured）。480/4 = 120s/路。

| 证据 | 值 |
|---|---|
| `r1/round_verdict.json` | `status=complete`、`stage=RoundComplete`、`coverage_status=ok`、`reason=bootstrap_round`、`marker_eligible=true` |
| 4 路 measured | 0001 13.80M execs / 105 edges；0002 10.12M / 250；0003 9.58M / 209；0004 4.28M / 416（合计 37.78M execs / 980 edges） |
| `build/facts_rust_*.json` | 4/4，`symbols.crate` = 1 / 12 / 7 / 11，`linked=true` |
| `gate/000{1..4}.json` | 4/4 admitted（`structural_ok`） |
| `coverage/denominator.json` | 生成并冻结（`branches`/`functions`/`sources`/`key_kind`） |
| 每路覆盖 | 例：`harness_0004: 固定分母 25/32；本二进制 branch 27/27` |
| `coverage_guidance/` | 4 个 `harness_0004_s{1..4}_guidance.md` + `directions.json` + `provenance.json` |
| 日志上限 | 每路 `logs/*.log.meta.json`（head/tail/marker、kept/dropped 账本）；`lane_samples` 带 `stderr_bytes_*`、`stderr_cap_effective=134217728` |
| 精英选择 | `harness_0002`（覆盖 31，execs 10.12M） |
| 崩溃 | 0（arrayvec 0.7.8 该轮未出洞；triage/归因走单测，未在真实轮次触发） |
| 构建失败回炉 | `build/build_failed_rust_0004.json`（`compile_error`，E0624 私有方法）→ 5 步状态机 `edit2`/`rewrite` → 最终编译通过并 measured |

### 4.1 最终二进制的第二次端到端（`~/runs/faio-rust-smoke2`，含真实崩溃）

第一次跑的二进制还带着"空指针误伤"和"rustfilt 依赖 PATH"两个缺陷；修完后的最终二进制
又完整跑了一轮，结果更硬：

| 证据 | 值 |
|---|---|
| `round_verdict.json` | `status=complete`、`coverage_status=ok`、`reason=bootstrap_round` |
| 4 路 measured | 0001 12.28M execs / 174 edges；0002 18.95M / 68；0003 10.49M / 214；0004 88k / 221 且 618 artifacts（撞 artifact 上限停） |
| 合计 | 41.8M execs / 677 edges；`products.crashes=619` |
| `facts_rust_*.json` | 4/4 `linked=true`（crate 引用 20/8/12/19） |
| `gate/*.json` | 4/4 admitted |
| 假 harness | **0 次误判**（第一次的 `null_pointer` 误伤已修，回归测试锁住） |
| triage | `crash_reports/harness_0004_triage.md`：`candidate` / 归因 `library-contract` / oracle `Invariant`（"len <= capacity"）/ 3 次重放全 exit=77 / 复现命令齐全 |
| coverage | 分母冻结 + 每路 branch 覆盖（174/68/214/221） |
| guidance | 4 份 `harness_0004_s{1..4}_guidance.md` |

这就是"Rust 崩溃能被归因"的实证：panic 位置 + oracle 类别 + 3/3 复现 + 可执行复现命令，
没有被丢成 harness 错误，也没有直接当"确定漏洞"（停在 candidate，进疑似账本）。

单元测试：`cargo test --workspace` = **1102 passed / 0 failed**（新增 22 条：反造假 9、facts 6、
abort 归因 3、符号证明/去重/分类 4）。

## 5. 明确不做（附理由）

| 项 | 理由 |
|---|---|
| CONTRACT v1 的 Rust 行号等价物（R2①） | body 协议下入口由工具生成、agent 拿不到 `data`，没有"行号契约"的对象；只有允许 `LegacyFuzzTarget` 形态才需要，那是例外不是常态 |
| 三条自检的机械验证（R2②） | C 侧也只有"空输入"是机械的；真要做是**两边一起升级**，不属于"对齐 C" |
| Rust 的 tail 分区 bootstrap（R7） | 纯 C 专用协议；Rust 第 2 轮精英继承会少一点覆盖增益（不会炸），单独立项比伪造一个 tail 协议便宜 |
| RustSec 对照（R6 报告层） | 报告加分项，不影响链路；`docs/2026-11-13-cve-disclosure-vs-rustsec.md` 里有方法论 |
| `ffz_*` / `ff_harness_body` 改名 | C ABI 与历史 harness 重编译路径，与 Rust 对齐无关 |

## 6. 复现与验收

```bash
cd /home/wlk/fuzz-all-in-one
cargo test --workspace                     # 1102 passed
cargo build --release -p faio-cli
# Rust 端到端（约 10 分钟；需要 LLM 凭据）
source scripts/llm-env.sh
./target/release/faio campaign --crate arrayvec --src ~/targets/arrayvec \
  --base ~/runs/faio-rust-smoke --lang rust --preset smoke \
  --fuzz-secs 480 --total-secs 480
jq . ~/runs/faio-rust-smoke/r1/round_verdict.json     # status=complete
ls ~/runs/faio-rust-smoke/r1/build/facts_rust_*.json  # 4 个，linked=true
```
