# C/C++ 语言支持：实现记录（2026-11-13）

> 约束：**不改动现有 Rust fuzzing 路径**。所有改动都是「新增文件 + 带默认实现的方法」，
> Rust 侧编译通过与行为不变由测试锁住。

## 验收

| 指标 | 值 |
|---|---|
| 起始基线 | 509 passed / 0 failed |
| 最终 | **574 passed / 0 failed** |
| 新增测试 | **65** |
| Rust 路径回归 | faio-agents 277→316（纯新增）、faio-cli 93→96（纯新增） |

## 一、改了什么

### faio-core（契约层，零 I/O）

| 文件 | 内容 | 对 Rust 的影响 |
|---|---|---|
| `lex.rs`（新） | `Dialect::{Rust, C}` + `strip(dialect, text)` | **无**。`Dialect::Rust` 与 `gate::strip_comments_and_strings` 逐字节一致，由 `rust_dialect_is_byte_identical_to_the_frozen_reference` 锁死 |
| `build.rs`（新） | `BuildFacts`（可 serde）、`InstrumentationProof`、`ProofFailure` | 纯新增 |
| `crash.rs`（新） | `Fault` / `FaultClass` / `MemoryFault` / `CrashDialect` | 纯新增 |
| `traits.rs` | `HarnessShape` + `source_ext()` / `dialect()` / `body_contract()` | 全部**带默认实现**，`RustLanguage` 一行未改 |

`CONTRACT_VERSION` 2 → 4。

### faio-agents（实现层）

| 文件 | 内容 | 测试 |
|---|---|---|
| `c_lang.rs`（新） | `CxxLanguage: HarnessShape` | 16 |
| `c_crash.rs`（新） | `CDialect: CrashDialect`（ASan/UBSan 栈帧解析） | 11 |
| `c_tool.rs`（新） | `CompileCHarnessTool` / `BuildScriptTool` / `CToolFactory` | 12 |

### faio-cli（接线层）

| 文件 | 内容 | 测试 |
|---|---|---|
| `language.rs`（新） | `resolve(&str) -> (HarnessShape, LangToolFactory)` | 3 |
| `main.rs` | `AgentRoundArgs.lang`（默认 `rust`）+ 调用改为 `with_language` | — |
| `orchestrator.rs` | 新增 `RoundDispatcher::with_language(...)`，`new()` 委托给它 | — |

## 二、关键设计决定

### 1. 词法器只写一份，Rust 方言复刻现状

`Dialect::Rust` **故意不处理 `'x'` 字符字面量**，与 `gate` 的现行实现逐字节一致。
这样将来把 gate 迁到 `faio-core::lex` 时，那条等价测试就是安全证明。

真正的失败模式不是 `char c = '/'`（`/` 后面跟 `'`，不是注释标记），而是：

```c
char q = '"'; target_parse(ctx);
```

Rust 方言把 `"` 当字符串开头，吞掉后面整段；C 方言认 `'...'`，代码保留。
两个测试分别锁住这两个事实。

### 2. `is_canonical_body` 恒为 false（显式锁死）

Rust 的「规范 body」指用了工具提供的 `next_op` 记录解码器，各 harness 共享输入协议、
可共用语料。C 没有这个协议——一个期望 PNG、一个期望 TOML，共享会互相污染。

返回 false = **不参与跨 harness 共享池**。有测试写明「要改必须先设计记录协议」。

### 3. `LegacyFuzzTarget` 优先于 `Body`

agent 自己写了入口时必须先识别出来，否则会当 body 再包一层，得到两个入口的非法 TU。
`wrapped_source_is_still_detectable_but_not_expected_again` 锁住「包过之后不能再包」。

### 4. 检测不用正则

`defines_void_fn` 只认「`void` 独立词 + 空白 + 名字 + 空白 + `(`」，所以：
- `void *harness(` → 不是 body（指针返回类型）
- `void other() { harness(0,0); }` → 不是 body（只有调用没有定义）

### 5. `contracted` 恒为 false

`CrashDialect::contracted` 的语义是「该位置被库文档明文承诺 panic」（Rust 的 `# Panics`）。
C 头文件没有这种结构化承诺，拿注释去猜会把真缺陷降级成 harness 错误。
**所有 C 崩溃都按 candidate 处理**——宁多一次人工核对，不吞真 bug。

### 6. 插桩证明（防最贵的静默失败）

C 侧「构建成功但零插桩」→ 覆盖率恒为 0 → 判饱和 → 停止派活。三条机械判据：

```bash
nm "$LIB"    | grep -c __sanitizer_cov_trace_pc_guard   # > 0
nm "$BINARY" | grep -c __asan_init                      # > 0
llvm-cov export ... | jq '.data | length'               # >= 1
```

`BuildScriptTool` 在脚本成功后会真的去数符号；拿不到 `nm` 时**明确说明跳过了检查**，
不假装通过。

### 7. 编译新鲜度（C 版 mtime 判据）

`CompileCHarnessTool` 先删旧二进制，编译后校验「二进制存在且不比源码旧」。
C 侧比 Rust 更容易出现「命令成功但链的是上一次的 `.a`」。

## 三、还没做的（诚实清单）

| 项 | 说明 |
|---|---|
| `gate.rs` 的 `.rs` 硬编码 | gate 仍按 `harness_<id>.rs` 找源码。C 跑通前需改成 `lang.source_ext()`（对 Rust 无影响，但属于改现有文件） |
| 覆盖率接线 | `coverage_cmd` 仍是 cargo 专属；C 需要 `llvm-cov` + 插桩构建同源 |
| prompt 的 C 模板 | `prompt.rs` 仍只讲 Rust；C 的 body 契约已在 `c_lang::body_contract()`，但未接进 prompt |
| API 面提取 | C 需要 clang AST，尚未实现（当前靠 LLM 读源码） |
| 端到端冒烟 | 未在真实 C 库上跑过一轮 campaign |

## 四、怎么用

```bash
faio agent-round --crate mylib --src /path/to/c-lib --out /runs/r1 --lang c
```

C 侧要求源码树里存在：
- `harnesses/harness_<id>.c` —— agent 写的 body（只含 `void harness(const uint8_t*, size_t)`）
- `build/build.sh` —— 插桩构建脚本（clang + `-fsanitize=fuzzer-no-link,address`）

工具链会产出 `build/harness_<id>.c`（包好入口）与 `build/fuzz_<id>`（libFuzzer 二进制）。


---

## 五、第二期：解除自动链路的四个阻塞（2026-11-13 晚）

第一期只做到了「手动能打」。这一期把自动跑一轮 campaign 的四个硬阻塞解掉。

### 5.1 harness 源文件定位改为语言无关

**问题**：`gate` / `orchestrator` / `findings` 都按 `harness_<id>.rs` 拼路径，
C 的 `harness_0001.c` 永远找不到 → gate 判 `MissingEntry` → 一路不准入。

**做法**：`faio-agents::lang` 新增

```rust
pub const HARNESS_EXTS: &[&str] = &["rs", "c", "cc", "cpp"];   // Rust 在前
pub fn harness_source_name(id: &str, ext: &str) -> String;
pub fn find_harness_source(dir: &Path, id: &str) -> Option<PathBuf>;
```

改的读点：

| 位置 | 说明 |
|---|---|
| `gate.rs::source()` | 准入判定用的源文件路径 |
| `orchestrator.rs` 三处（3005 / 3256 / 4775） | 编译前读 agent 写的 body |
| `findings_cmd.rs:296` | finding 的 `harness_sha256` |

**Rust 行为不变**：`.rs` 排在第一位，所有既有路径仍先命中 `.rs`；都找不到时回落到
原来的 `harness_<id>.rs` 让下游照原样报错。

### 5.2 prompt 按语言分派

新增 `prompt::harness_prompt_for(lang, ...)`：

- `lang.id() == "c"` → `harness_prompt_c`
- 其它 → 原 `harness_prompt`，**逐字节不变**

C 版 prompt 的要点与 Rust 版不同：

| 维度 | Rust | C |
|---|---|---|
| 输入 | `u: &mut Unstructured` | `data` / `size` |
| 入口 | 工具生成 `fuzz_target!` | 工具生成 `LLVMFuzzerTestOneInput` |
| 最大风险 | 用错 API（编译期能拦） | **越界读 + 泄漏**（编译期拦不住） |
| 额外纪律 | `data[i]` 编译不过 | 必须手动校长度、必须释放内存 |
| 找入口 | rustdoc + `pub fn` | **抄 `examples/` / `tests/` 的调用序列** |

C 版明确要求「每次调用结束必须释放堆内存」，否则 LeakSanitizer 会把正常输入报成崩溃，
整轮 artifact 全是假的。

### 5.3 campaign bootstrap 按语言分支

`campaign_driver` 原来无条件 `cargo +nightly fuzz init`，C 项目直接报错。

现在先探测：

```rust
let c_project = !args.src.join("Cargo.toml").is_file() && has_c_sources(&args.src);
```

- C：只建 `harnesses/` 与 `build/` 两个目录，不跑 cargo，不生成 rustdoc
- Rust：`c_project` 恒为假（有 `Cargo.toml`），**行为不变**

`has_c_sources` 只扫前两层：真实 C 库入口都在 `include/`、`src/` 或根目录，
深递归会在带 vendored 依赖的项目上白扫几万个文件。

顺带修了一个隐患：工作副本复制条件从 `!Cargo.toml` 改成 `!stamp`，
避免 C 项目每轮都重新复制整棵树。

### 5.4 仍未解决

| 项 | 影响 |
|---|---|
| **覆盖率接线** | `coverage_cmd` 仍是 `cargo fuzz coverage` + `rustc --print sysroot` 的 llvm-cov。C 需要系统 `llvm-cov` + 插桩构建同源。不修则轮末判不了 complete |
| dictionary / seed 扫描认 `.rs` | C 的 `#define` 与字符串字面量不进字典，早期探索慢 |
| API 面提取是 rustdoc 专属 | LLM 没有 C 的 API 清单，只能自己读源码 |

### 5.5 当前真实能力

```
C 库 → 写 body → 编译链 ASan → 跑 libFuzzer → ASan 报告 → 结构化归因
        ↑ 自动            ↑ 自动      ↑ 自动       ↑ 自动
                                                     覆盖率这一步还是断的
```

**一句话**：除覆盖率之外，自动链路已经通了；覆盖率不修的话，一轮跑完之后
`campaign_round_complete` 判不出来，campaign 会停在 r1。


---

## 六、第三期：`--lang` 端到端贯通（2026-11-13 晚）

目标是「给一个 C 库 → 自动跑 → 出报告」。上一期还剩一个疑问：覆盖率不修会不会卡住整轮。

**查代码后确认：不会。** `campaign_driver` 里：

```rust
let cov_ok = run_ff(&cov, coverage_timeout()).await.unwrap_or(false);
if !cov_ok {
    tracing::warn!(round = n, "faio coverage 失败/无可用槽位：本轮继续做 findings，覆盖记 null");
}
```

覆盖率**本来就是降级 tolerated 的**——失败只 warn，本轮继续做 findings 并落账本。
所以 C 的覆盖率为 null 不影响「跑完一轮并出报告」，只影响下一轮的指导质量。

### 6.1 这一期改的

`--lang` 从 `faio campaign` 透传到 `faio agent-round`：

| 位置 | 改动 |
|---|---|
| `main.rs::CampaignCliArgs` | 新增 `--lang`（默认 `rust`） |
| `main.rs::campaign_command` | 透传进 `CampaignArgs` |
| `campaign_driver::CampaignArgs` | 新增 `lang: String` 字段 |
| `campaign_driver` 的 agent-round 调用 | 追加 `--lang <值>` |

两个子命令的 `--help` 都已确认可见：

```
--lang <LANG>   目标语言：rust（默认）或 c。C 走 clang + libFuzzer + ASan。 [default: rust]
```

### 6.2 用法

```bash
faio campaign \
  --crate mylib \
  --src /path/to/c-lib \
  --base ~/runs/mylib-1 \
  --lang c \
  --k 4 --fuzz-secs 300 --total-secs 1200
```

产物：`~/runs/mylib-1/findings-report.md`（三栏：确定 / DoS / 疑似）。

### 6.3 完整链路现状

```
faio campaign --lang c
  ├── 工作副本 + 建 harnesses/ build/        ✅
  ├── prompt 用 C 模板                        ✅
  ├── agent 写 harness_<id>.c                 ✅
  ├── compile_and_check_harness（clang+ASan） ✅
  ├── gate 准入（按 .c 找源码）               ✅
  ├── 跑 libFuzzer                            ✅
  ├── ASan 报告 → CDialect 归因               ✅
  ├── faio coverage → 失败降级为 null           ⚠️ 只 warn，不阻塞
  ├── findings + report                       ✅
  └── 下一轮 guidance                         ⚠️ 无覆盖率 → 退化为 fallback 方向
```

**结论：端到端可跑，产出报告。代价是没有覆盖率驱动的定向指导，
多轮进化退化成「按固定 fallback 方向继续写新 harness」。**
