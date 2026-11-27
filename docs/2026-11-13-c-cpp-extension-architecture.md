# 把 FUZZ-ALL-IN-ONE 扩展到 C/C++ 的架构评估

日期：2026-11-13　范围：`crates/*`（8 crate，50k 行）
必读已读：`faio-core/src/traits.rs`、`faio-agents/src/lang.rs`、`faio-agents/src/tool.rs`、`faio-agents/src/gate.rs`，
并追踪了调用方（`orchestrator.rs` / `tool_rust.rs` / `campaign_set.rs` / `fuzzlog.rs` / `triage.rs` /
`api_surface.rs` / `prompt.rs` / `faio-cli/adapter.rs`）。

---

## 0. 结论

**判断一：抽象层方向对，但承载不了 C/C++——缺的不是语言分支，而是一个层级。**
`HarnessShape` 建模的是 **一份源码 → 一个二进制**（cargo-fuzz 的"命名 target"）。C/C++ 的原子操作是
**一次库构建 × N 个 harness**：插桩属于库对象，不属于 harness；harness 只是链接上去的一层胶水。
`compile_timeout()` 一个标量同时表达"编库"和"链接"，就说明这一层不存在。

**判断二：执行侧已经是语言无关的，复用率被低估。**
`faio-exec::campaign_set::fuzz_argv` 拼的是 libFuzzer argv，`faio_core::fuzzlog::final_stats` 解析的是
libFuzzer 的 `#N cov: ft:` 文本，`Environment::LAYOUT` 就是原始 C/C++ FuzzAgent 的 `$OUTPUT` 布局，
gate 的状态机/key/隔离语义全部与语言无关。C/C++ 用同一个 libFuzzer、同一批 artifact 命名
（`crash-*`/`oom-*`/`timeout-*`）——**执行、统计、语料、门控、目录契约这五块可以原样复用**。

**判断三：真正的缺口不在 trait 缺方法，而在"语言知识泄漏"和"证据语义"。**
零散硬编码（`.rs`、`fuzz/target/x86_64-unknown-linux-gnu/release`、`panicked at`、`pub fn` 行扫描、
`cargo +nightly fuzz build`）分布在 10+ 个文件；triage/panic_table/api_surface 三块的整体语义是
Rust panic 模型，不是"差几个方法"。

| 处置 | 占比（以行数/模块粗估） | 内容 |
|---|---|---|
| 原样复用 | ~55% | campaign_set、fuzzlog、seed/CAS、gate 状态机、store、environment、session/tool 循环、orchestrator 轮次逻辑、白名单 |
| 抽一层就复用 | ~30% | `run_fuzz_target`/`observe_current_states`/`generate_coverage_guidance_report`、`profile.rs` 六级覆盖、gate 的 `ArtifactKey` |
| 必须新写 | ~15% | 库构建（Make/CMake/Autotools/direct + 三档插桩）、`LLVMFuzzerTestOneInput` wrapper、ASan/UBSan 故障方言、C API 面抽取、`build.sh` 工具 |

**最重要的一条**：白名单里已经预埋了 C/C++ 的形状。`tool.rs:181-264` 的 12 个工具名
（`run_and_check_build_script`、`validate_dictionary_file`、`crash_artifact_analysis`、`crash_debugger`、
`generate_crash_report`、6 个 `show_*_code_coverage`、`call_chain_analysis`）**在整个 workspace 里只有声明、
没有任何实现**（grep 只命中 `tool.rs` 的 const 数组）。Rust 路径绕开了它们，另起了 4 个名字
（`compile_and_check_harness` / `run_fuzz_target` / `observe_current_states` / `generate_coverage_guidance_report`）。
也就是说：**C/C++ 的接缝早在设计时就留了，只是留在了错误的层（工具名而不是契约）。**

---

## 1. 现状测绘

### 1.1 两条产品路径，只有一条是产品

| 路径 | 入口 | 语言接缝 | 语言实现 | 状态 |
|---|---|---|---|---|
| `faio run`（旧） | `manager::drive` | `LanguageAdapter`（8 个方法，RPITIT，**非 dyn-safe**） | `faio-cli/adapter.rs:226` `RustAdapter` | 已非主线；`RustLanguage` 里 8 个旧方法全走默认实现（显式报错） |
| `faio campaign`（产品） | `orchestrator` | `HarnessShape`（11 个方法，dyn-safe）+ `LangToolFactory::make` | `faio-agents/lang.rs:73` `RustLanguage` + `RustToolFactory` | 主线。**但 `faio` 从不调用 `with_lang`**，`Toolbox::new` 里默认就是 Rust（`tool.rs:1009`） |

**副产品债务**：Rust 有**两套** `HarnessShape` 实现——`faio-agents/lang.rs:73` 的 `RustLanguage` 和
`faio-cli/adapter.rs:352` 的 `RustAdapter`（方法体都是转发到 `tool_rust::*`）。加 C 时如果照抄，就是四套。

### 1.2 语言知识分布（按泄漏程度）

| 位置 | 泄漏内容 | 语言无关? |
|---|---|---|
| `faio-core/traits.rs` | `SourceShape`、`HarnessShape`、`LanguageAdapter` | ✅ 契约本身干净；`LanguageAdapter` 的唯一 Rust 痕迹是文档 |
| `faio-core/fuzzlog.rs` | `#N cov: X ft: Y` / `stat::*` 解析 | ✅ libFuzzer 文本，C 完全相同 |
| `faio-core/exec.rs` | `CommandSpec` 带 `env` | ✅ 但 `CampaignSpec` 没有 env（见 G5） |
| `faio-agents/tool.rs` | 白名单、`FileSandbox`、`Toolbox{lang,tools,runner}` | ✅ 结构完全可复用 |
| `faio-agents/gate.rs` | `ArtifactKey{source,binary,seeds}`、`strip_comments_and_strings`、`BIN_REL` 常量 | ⚠️ 逻辑对，词法器与 key 结构是 Rust 假设 |
| `faio-agents/tool_rust.rs` | `wrap_body`（`fuzz_target!`）、`detect_shape`（`contains("fn harness")`）、`cargo fuzz build`、`ensure_overflow_checks` | ❌ 但其中 3 个工具（跑/观察/guidance）的逻辑是通用的 |
| `faio-agents/orchestrator.rs` | 6 处 `fuzz/target/x86_64-unknown-linux-gnu/release`、多处 `harness_{id}.rs`、`strip_suffix(".rs")` | ❌ 而 `lang.compiled_path()` 在隔壁 3008 行却用了——**同一文件两种口径** |
| `faio-agents/prompt.rs` | "Rust 版"、`Unstructured`、`next_op`、`fuzz_target!`、`E0599` 编译错误码、`SmallVec` 示例 | ❌ |
| `faio-agents/api_surface.rs` | rustdoc JSON schema + `pub fn` 行扫描 | ❌ 整个模块 |
| `faio-agents/triage.rs` + `panic_table.rs` | `panicked at`、`***Panics***` 文档、`is_harness_path(".rs")`、panic 类别表 | ❌ 整个模块（ASan 只在 276 行做了一次特例） |
| `faio-agents/seed.rs` | 收割目录 `tests/` `fixtures/` `testdata/` `assets/` `examples/` `benches/`、`include_bytes!`、`is_op_seed`（绑 `next_op`） | ⚠️ |
| `faio-cov/*` | `llvm-cov export` JSON / lcov 解析 | ✅ 两种格式 clang 都产；但 `parse_export(text, crate_marker)` 的路径过滤 + `short_name` 去 `::` 是 Rust 味 |
| `faio-cli/adapter.rs` | `COVERAGE_SCRIPT`（`cargo +nightly fuzz coverage` + `rustfilt`） | ❌ |

### 1.3 已经天然对齐 C/C++ 的五件事（不要动）

1. `fuzz_argv`（`campaign_set.rs:284`）：`-max_total_time`、`-artifact_prefix`、`-print_final_stats`、corpus 末位。
2. artifact 命名分类（`gate.rs:684-694` 只认 `crash-`/`leak-`）。
3. 目录契约（`environment.rs:50-58`）= 原 FuzzAgent `$OUTPUT`。
4. gate 三步（结构 → 源码副本一致 → smoke 活性）+ key 缓存 + 隔离落盘。
5. 白名单即职责（`tool.rs:169-264`）。

---

## 2. 缺口清单（每条给证据、后果、归属层）

| # | 缺口 | 证据 | 后果 | 修在哪 |
|---|---|---|---|---|
| **G1** | 缺"库构建"这个原子操作：`compile_timeout` 一个标量管两件事 | `traits.rs:167`；`tool_rust.rs:380` 只有 `cargo fuzz build` | C 上要么编库和链接共用一个超时（1200s 不够编 zlib），要么塞进 bash 里不受控 | **faio-core 新契约** `LibraryBuilder` + `BuildRequest` |
| **G2** | 缺"构建事实"：harness 怎么 include 头文件、用什么 `-D`/`-std`/`-l` | 无（Rust 不需要：cargo 自己解析依赖） | **C 侧第一号实际阻塞**：harness 连 `#include` 都编译不过。这不是"锦上添花"，是 P1 的前置 | **faio-core 新类型** `BuildFacts` |
| **G3** | 缺"插桩有效性"证明 | `tool_rust.rs:398-412` 已经处理了等价问题（cargo 指纹导致"编译返回 0 但没重建"），用 mtime 判 | C 上更严重：`make CFLAGS=` 被项目覆盖时**静默得到未插桩的库**，coverage 恒为 0 而没有任何错误 | **faio-core** `InstrumentationProof` + 工具执行 nm/llvm-cov |
| **G4** | `HarnessShape` 缺 4 个纯函数钩子：扩展名、方言词法器、body 契约文本、运行期 env | `source_ext`/`strip_source` 不存在；`body_contract()` 是 `tool_rust.rs:238` 的 Rust 常量 | 8 处 `.rs` 字面量；`strip_comments_and_strings`（`gate.rs:466`）**不处理 `'x'` 字符字面量**——C 里 `char c = '/';` 会把后面整段当注释，`detect_shape` 直接误判 | **faio-core**（纯函数） |
| **G5** | 运行期环境无处投放：`CampaignSpec` 无 `env` 字段 | `campaign_set.rs:33-54`；`CommandSpec` 有 env 但 `campaign_set.rs:352` 没用 | C 必须设 `ASAN_OPTIONS=abort_on_error=1:symbolize=1:detect_leaks=0`、`UBSAN_OPTIONS=halt_on_error=1`，否则：不出 crash artifact / 无符号化栈 / 泄漏误报把 campaign 淹掉 | **faio-exec** `CampaignSpec.env` + **faio-core** `HarnessShape::fuzz_env()` |
| **G6** | `ArtifactKey` 固定三 sha，装不下"链接进来的库" | `gate.rs:16-23,228-245` | 两个不同库构建可以产出同一个 key（source/binary/seeds 都碰巧相同不可能，但**反向更糟**：库重建导致 binary sha 变、key 变，缓存全失效、审计链断裂）；也无法回答"这个 bug 是在哪个库构建上复现的" | **faio-core** 多组件 key + `GATE_SCHEMA_VERSION` 2 |
| **G7** | 崩溃证据语义是 Rust panic 模型 | `triage.rs:27` `panicked at`；`panic_table.rs` 766 行解析 `***Panics***`；`triage.rs:622` `is_harness_path` | C 的崩溃是 ASan 报告（`heap-use-after-free ... #0 0x.. in foo bar.c:42:3`）、SIGSEGV、UBSan。现有 4 分类里 `Unclassified` 会吞掉绝大多数 C 崩溃 | **faio-core** `CrashDialect`/`Fault`/`FaultClass`；triage 机制留 faio-agents |
| **G8** | API 面抽取是 rustdoc + `pub fn` | `api_surface.rs:16-28` | Harness prompt 的"只能照这里写"清单在 C 上为空 → LLM 幻觉 API 的老问题（该模块注释里记录的三类幻觉）原样复发 | **新 crate** `ff-langc`（`clang -ast-dump=json` 或 header 扫描） |
| **G9** | 领域词汇带 Rust 前缀：`crate_id`/`crate_name`/`crate_version` | `signals.rs:8,51`；`target.rs:29-31` | 序列化兼容问题，纯命名债；**低优先**，用 `#[serde(alias)]` 平滑 | faio-core（可选） |
| **G10** | `run_fuzz_target` / `observe_current_states` / `generate_coverage_guidance_report` 三个通用工具写在 `tool_rust.rs` 里 | `tool_rust.rs:537-1135`，路径全是 `target_binary()`=`fuzz/target/.../harness_{id}` | C 的工具工厂要重写这 3 个（~600 行），而它们只依赖 `binary_path`/`source_ext` 两个钩子 | **faio-agents** 拆出 `tool_harness.rs`（走 `&dyn HarnessShape`） |

---

## 3. 目标分层

### 3.1 判据（一句话）

> **faio-core 只放"能不能放行"的判据数据与纯函数；任何 `open`/`read`/`spawn` 留在 faio-agents。
> 语言之间只共享"判据"，不共享"步骤"。**

### 3.2 faio-core：新增 / 扩展的零 I-O 契约

#### (a) `HarnessShape` 扩展（`CONTRACT_VERSION` 2 → 3）

现有 11 个方法**全部保留、语义不变**（`compiled_path` / `binary_path` / `expected_compiled` /
`compiled_matches` 这四个对 C 完全成立——`compiled` 就是工具生成的 `LLVMFuzzerTestOneInput` 那份 TU）。

```rust
pub trait HarnessShape: Send + Sync {
    fn id(&self) -> &'static str;

    // ── 已有，不动 ──
    fn detect_shape(&self, source: &str) -> SourceShape { SourceShape::MissingEntry }
    fn wrap_body(&self, body: &str) -> String { body.to_string() }
    fn is_canonical_body(&self, _s: &str) -> bool { false }
    fn expected_compiled(&self, _s: &str) -> Option<String> { None }
    fn compiled_matches(&self, _e: &str, _a: &str) -> bool { false }
    fn compiled_path(&self, _r: &Path, _id: &str) -> PathBuf { PathBuf::new() }
    fn binary_path(&self, _r: &Path, _id: &str) -> PathBuf { PathBuf::new() }
    fn compile_timeout(&self) -> Duration { Duration::from_secs(1200) }
    fn fuzz_timeout(&self) -> Duration { Duration::from_secs(3900) }

    // ── 新增：必填（不给默认，让编译器把漏改点全找出来）──
    /// "rs" / "cc"。消掉 orchestrator/triage/prompt 里 8 处 ".rs" 字面量。
    fn source_ext(&self) -> &'static str;
    /// 方言（Rust | C）。`strip_source` 有默认实现，走 faio_core::lex。
    /// 修 G4 的 C 字符字面量 bug：C 的 'x' 与转义、行连接符、#if 0 必须单独处理。
    fn dialect(&self) -> Dialect;
    /// 给 prompt 与"编译失败回灌"用的 body 契约（替换 tool_rust::body_contract 常量）。
    fn body_contract(&self) -> &'static str;
    /// 写进 gate 报告与审计链的协议标识："wrapper-v1" / "fuzzed-data-provider-v1"。
    fn protocol_label(&self) -> &'static str;
    /// 提示词前言（"Rust 版" / "C/C++ 版"）与 canonical 解码器名（"next_op" / "FuzzedDataProvider"）。
    fn prompt_profile(&self) -> PromptProfile;

    // ── 新增：可选（默认 = Rust 现状，向后兼容）──
    /// harness 链接计划。C 需要独立一步（clang -fsanitize=fuzzer 链 .a）；Rust 返回 None（编译即链接）。
    fn link_plan(&self, _id: &str, _facts: &BuildFacts) -> Option<CommandSpec> { None }
    /// 跑 fuzz 时注入的环境（ASAN_OPTIONS/UBSAN_OPTIONS）。Rust 返回空。
    fn fuzz_env(&self) -> Vec<(String, String)> { Vec::new() }
    /// 覆盖率的重新构建计划（C: 库要以 Coverage 档重编；Rust: cargo fuzz coverage）。见 §4.4。
    fn coverage_plan(&self, _req: &CoverageBuildRequest) -> Option<CommandSpec> { None }
}

pub struct PromptProfile {
    pub label: &'static str,          // "Rust 版" / "C/C++ 版"
    pub decoder: &'static str,        // "next_op" / "FuzzedDataProvider"
    pub body_signature: &'static str, // "pub fn harness(&mut arbitrary::Unstructured)" / "void ff_harness(FuzzedDataProvider &fdp)"
    pub forbidden: &'static [&'static str], // ["fuzz_target!", "#![no_main]"] / ["int main", "LLVMFuzzerTestOneInput"]
}

pub enum Dialect { Rust, C }
/// faio-core::lex —— 纯文本函数，两个方言，可单测。
pub fn strip(source: &str, d: Dialect) -> String;
```

> **为什么 `strip_source` 进 faio-core 而不是留在 adapter**：gate（`gate.rs:466`）、`detect_shape`、
> `is_canonical_body`、triage 的 `// ORACLE:` 扫描**四处**都用它，而且它们是"准入判据"。
> 判据进 core，adapter 只提供方言枚举。

#### (b) 新契约：库构建（修 G1/G2/G3）

```rust
#[derive(Copy, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Instrumentation { Basic, Sanitizer, Coverage }   // = 原 FuzzAgent 的 basic/sanitizer/coverage

pub enum BuildKind { Direct, Make, CMake, Autotools, Custom }   // Custom = 项目自带 build.sh

pub struct BuildRequest {
    pub workspace: PathBuf,      // $SRC（只读）
    pub out_dir: PathBuf,        // <OUT>/build/<tier>
    pub tier: Instrumentation,
    pub jobs: u16,
    pub compiler: CompilerId,    // clang 路径 + version（缓存键成分）
}

pub struct BuildPlan {
    pub kind: BuildKind,
    /// 工具生成、agent 可读可 patch、**唯一执行入口**：<OUT>/build/build_<tier>.sh
    pub script: PathBuf,
    pub script_sha256: String,
    pub env: Vec<(String, String)>,
    /// 构建成功的机械判据（静态库路径）。为空 = 计划不可执行（fail-closed）
    pub expected: Vec<PathBuf>,
    pub timeout: Duration,
}

/// 构建产物**事实**：harness 链接时的全部输入。
pub struct BuildFacts {
    pub tier: Instrumentation,
    pub libs: Vec<PathBuf>,
    pub include_dirs: Vec<PathBuf>,
    pub defines: Vec<String>,
    pub c_std: Option<String>,
    pub cxx_std: Option<String>,
    pub link_flags: Vec<String>,   // -lz -lpthread …
    pub compiler: CompilerId,
    pub manifest_sha256: String,   // 写进 ArtifactKey.inputs
}

pub trait LibraryBuilder: Send + Sync {
    fn detect(&self, workspace: &Path) -> Option<BuildKind>;
    fn plan(&self, req: &BuildRequest) -> Result<BuildPlan, FuzzForgeError>;
    /// 插桩有效性证明：喂 nm/llvm-cov 的**文本输出**，纯函数判定（修 G3）。
    fn verify_proof(&self, tier: Instrumentation, nm_output: &str) -> Result<(), String>;
    /// 从构建系统读回编译事实（CMake: compile_commands.json + CMakeCache；Make: pkg-config/-n；
    /// Autotools: config.status/libtool；都没有 → 读 agent 写的 build/flags.json）。
    fn facts(&self, req: &BuildRequest, build_out: &Path) -> Result<BuildFacts, FuzzForgeError>;
}
```

#### (c) 新契约：崩溃方言（修 G7）

```rust
pub struct Fault {
    pub file: Option<String>,
    pub line: Option<u32>,
    pub symbol: Option<String>,     // C: "png_read_row"；Rust: 已 demangle
    pub message: String,            // ASan 首行 / panic 原文
    pub thread: Option<String>,
}

pub enum FaultClass {
    Panic,                          // Rust
    MemoryError(MemoryKind),        // ASan: HeapUseAfterFree/HeapBufferOverflow/StackOverflow/GlobalBufferOverflow…
    UbSan(UbKind),                  // UBSan: SignedOverflow/Alignment/Null
    Signal(i32),                    // SIGSEGV/SIGABRT（无报告时）
    Oracle(OracleKind),             // ORACLE: 前缀（已有）
    Timeout,
    Unknown,
}

pub trait CrashDialect: Send + Sync {
    fn id(&self) -> &'static str;
    /// 从 stderr 抽最内层确定性故障点。抽不到 → None（triage 不得推断病因）。
    fn fault(&self, stderr: &str) -> Option<Fault>;
    /// 故障点是否落在 harness 自身。
    fn in_harness(&self, f: &Fault, harness_paths: &[&str]) -> bool;
    fn class(&self, f: &Fault, stderr: &str) -> FaultClass;
    /// 语言特有的"库在契约内就可以这样"（Rust: 文档 ***Panics***；C: 恒 false）。
    /// 纯函数：源码文本由调用方读好传进来。
    fn contracted(&self, _f: &Fault, _src: Option<&str>) -> bool { false }
}
```

`triage.rs` 的机制（3 次重放、确定性、锚点、`Candidate` 不许吞崩溃）**一行不改**，只把
`panic_locations` / `normalize_location` / `is_harness_path` / `hint_for` 换成 `dialect.fault()`；
`PanicTable` 收进 Rust 方言（`RustDialect { table: PanicTable }`），C 方言传 `None`。

#### (d) `ArtifactKey` 多组件化（修 G6）

```rust
pub struct ArtifactKey {
    pub id: String,
    pub harness_sha256: String,
    /// 有序、按 name 排序后参与 hash：C = [("libfoo.a", sha), ("build_facts", sha)]，Rust = []
    pub inputs: Vec<InputDigest>,
    pub binary_sha256: String,
    pub seeds_sha256: String,
    pub protocol: ProtocolVersion,
    pub policy_hash: String,
}
```

`GATE_SCHEMA_VERSION` 1 → 2（旧报告走现有 `rename_aside("future")` 已能安全隔离，不会误信）。

### 3.3 新增 crate：**只加一个** `ff-langc`

```
ff-langc  (依赖：仅 faio-core；零 I/O；#![forbid(unsafe_code)])
├── lang.rs     CxxLanguage: HarnessShape  —— wrap_body 生成 LLVMFuzzerTestOneInput，
│               detect_shape 走 Dialect::C，compiled_path = <src>/fuzz/harness_<id>.cc
├── build.rs    CxxBuilder: LibraryBuilder —— 探测 Direct/Make/CMake/Autotools，
│                生成 build_<tier>.sh 文本，facts() 从 compile_commands.json 等读回
├── crash.rs    CxxDialect: CrashDialect   —— ASan/UBSan/SIGSEGV 帧解析 + harness 帧归属
├── surface.rs  CxxApiSurface              —— clang -ast-dump=json（有 compile_commands.json 时）
│                                            / header 正则扫描（兜底）
└── dict.rs     CxxDictionary              —— C 字符串字面量 + #define 枚举（Dictionary 角色用）
```

**为什么不再拆 `ff-build` / `ff-crash`**：构建与崩溃解析**只在 C/C++ 侧有独立实现**，拆出去只会得到
两个只有一个实现者的 crate（架构宇航员）。等第二个语言（Go/Java）出现并且确实要复用同一套构建
契约时再拆——那时拆是纯粹的移动操作。

### 3.4 faio-agents：保留与新增

| 模块 | 处置 |
|---|---|
| `tool.rs`（白名单/沙箱/`Toolbox`） | 不动；`LangToolFactory::make` 增加一个参数 `lang: &Arc<dyn HarnessShape>`（避免工厂与 `Toolbox` 出现两个语言真相源） |
| `tool_harness.rs`（**新**） | 从 `tool_rust.rs` 抽出 3 个语言无关工具：`run_fuzz_target` / `observe_current_states` / `generate_coverage_guidance_report`，构造时持 `Arc<dyn HarnessShape>`（修 G10） |
| `tool_rust.rs` | 只剩 `compile_and_check_harness`（cargo）、`register_bin`、`ensure_*`、`wrap_body`、`detect_shape`（→ 委托 `lang.strip_source`） |
| `tool_c.rs`（**新**，~400 行） | `run_and_check_build_script`（白名单已备）、`compile_and_check_harness`（= 链接）、`validate_dictionary_file` |
| `gate.rs` | 逻辑不动；`strip_comments_and_strings` 删掉（→ `lang.strip_source`）；`key()` 改用 `inputs`；`BIN_REL` 常量删掉（已死代码，实际走 `lang.binary_path`） |
| `orchestrator.rs` | 6 处二进制路径 → `lang.binary_path()`；`harness_{id}.rs` → `{:?}.{ext}`；`strip_suffix(".rs")` → `lang.source_ext()`；`compile_sweep` 里 mtime+fresh 判据保留但改用 `lang` 口径 |
| `prompt.rs` | 三个 prompt 的 Rust 段落改为 `lang.prompt_profile()` 拼装；编译失败提示里的 `E0599` 示例按方言分支 |
| `triage.rs` / `panic_table.rs` | triage 保留机制、接 `CrashDialect`；`panic_table` 只被 Rust 方言引用 |
| `api_surface.rs` | 保留（Rust 实现）；C 走 `ff-langc::surface`，调用点按 `lang.id()` 分派 |
| `seed.rs` | 收割目录表加 `corpus/` `testdata/` `tests/` `samples/`；`is_op_seed` 的 `next_op` 改成 `lang.prompt_profile().decoder` |
| `environment.rs` / `session.rs` / `campaign.rs` / `evolve.rs` | 不动（`evolve` 的 `ApiId{owner,method}` 对 C 是 `{header, function}`，只是数据，不改结构） |

### 3.5 faio-exec / faio-cov / faio-cli

- `faio-exec`：`CampaignSpec` 加 `env: Vec<(String,String)>`（修 G5），`campaign_set.rs:352` 处塞进 `CommandSpec`。
  `ProcessExecutor`（旧路径）不动。
- `faio-cov`：`profile.rs::parse_export(text, crate_marker)` 的 `crate_marker` 参数语义改成"项目源码根"
  （现在其实已经是路径前缀语义）；`short_name` 的 `::` 处理对 C 无害；demangle 由 `faio` 按语言选
  `rustfilt` / `llvm-cxxfilt`（C 的 `_Z` 前缀）。
- `faio`：`--lang rust|c ` + `detect()`（`LanguageAdapter::detect` 已存在但从未被调用）；
  `adapter.rs` 的 `COVERAGE_SCRIPT` 收敛成 `HarnessShape::coverage_plan`，与 `faio coverage` 共用一份。
  **不要为 C 实现 `LanguageAdapter`**：它非 dyn-safe、语义绑死 cargo-fuzz 的命名 target，而 `faio run`
  已非产品路径。让它保持 fail-closed 的默认实现（现在是显式报错，正合适）。

### 3.6 依赖方向

```
faio-core  (契约 + 纯函数：lex / fuzzlog / ids / state)
   ▲                    ▲
   │                    │
ff-langc ──────────────┘        （只有一个语言实现者，零 I/O，仅依赖 faio-core）
   ▲
   │
faio-agents  (Tool / 沙箱 / gate I/O / orchestrator / prompt / triage)
   ▲        ▲
   │        │
faio-exec   faio-cli  ──► faio-cov / faio-store / faio-llm / faio-testkit
```

铁律不变：`ff-langc` **不得**依赖 `faio-agents`；`faio-core` **不得**依赖任何 crate。C 的工具工厂
（需要 `FileSandbox`）留在 `faio-agents/tool_c.rs`，和对 Rust 的处置完全对称（`lang.rs` vs `tool_rust.rs`）。

---

## 4. 构建系统集成（问题 3）

### 4.1 先确立一个事实：插桩在库上，不在 harness 上

| 档 | 库编译 | harness/链接 | 用途 |
|---|---|---|---|
| `Basic` | `-fsanitize=fuzzer-no-link` | `-fsanitize=fuzzer` | 只判"能不能跑起来"（= 现在的 gate smoke） |
| `Sanitizer` | `-fsanitize=fuzzer-no-link,address,undefined` | `-fsanitize=fuzzer,address,undefined` | 主 fuzz 与 crash 产出 |
| `Coverage` | `-fsanitize=fuzzer-no-link -fprofile-instr-generate -fcoverage-mapping` | 同上 + 链接 | `llvm-profdata` + `llvm-cov export` |

三档必须**库与 harness 一致**：库用 ASan、harness 不用，会漏报；反之会在 harness 侧掩盖越界。
这条一致性检查就是 `InstrumentationProof` 的一部分（`nm binary | grep __asan_report_`）。

**所以 C 的原子操作是"一次库构建（按档）+ 每次链接"**，不是 Rust 的"每次编译 target"。这决定了
`build/<tier>/` 必须是一个**带 manifest 的封存产物**，而不是命令行副作用。

### 4.2 取舍矩阵

| 策略 | 适用 | 让插桩生效的关键动作 | 现实失败模式 | 成本 | 降级 |
|---|---|---|---|---|---|
| **T0 Direct**（`clang -c src/*.c` + 链接） | 单/少文件、无外部依赖（zlib、base64、小型解析器） | 所有 TU 统一 `CFLAGS` | 需要 `-lz`/`-lssl` 等依赖时直接崩 | 极低（1 天） | → T1/T2 |
| **T1 Make** | 有 `Makefile` | `make -j CC=clang CXX=clang++ CFLAGS=... LDFLAGS=...`（命令行变量**覆盖**文件内 `=`，但挡不住 `override`） | 项目写死 `-O2 -Werror`；只产 `.so`；子 make 不传变量 | 低（2–3 天） | `CFLAGS+= -Wno-error`；`BUILD_SHARED_LIBS=0` |
| **T2 CMake** | 有 `CMakeLists.txt`（现代项目主流） | `-DCMAKE_C_COMPILER=clang -DCMAKE_C_FLAGS=… -DBUILD_SHARED_LIBS=OFF -DCMAKE_EXPORT_COMPILE_COMMANDS=ON` | 项目 `set(CMAKE_C_FLAGS …)` 覆盖；in-source build；`find_package` 拉依赖失败 | 中（3–5 天） | 同上 + `-DFUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION=1`（OSS-Fuzz 通用开关） |
| **T3 Autotools** | 有 `configure.ac`/`configure` | `CC=clang CFLAGS=… ./configure --disable-shared --enable-static` | **configure 会跑插桩后的二进制来探测特性**，ASan 下误判（丢 `HAVE_*` 宏）；`libtool` 包装；`-Werror` | 高（5–8 天 + 反复踩坑） | **两段式**：先无插桩 `configure` 生成 `config.h`，再 `make clean && make CFLAGS=…`。代价：`config.h` 与插桩构建不同源，必须记进 `manifest` |
| **T4 Custom**（项目/agent 自带 `build.sh`，认 `$CC/$CFLAGS/$LIB_FUZZING_ENGINE`） | 任意大项目；OSS-Fuzz 生态唯一通用解 | 脚本自己决定 | 脚本质量决定一切；LLM 写的脚本可能"看起来成功" | 一次性高 | 无（这是兜底） |

**决策：T4 是契约，T0–T3 是脚本生成器。**

理由（这是和"直接拼 cmake 命令"最重要的分歧）：
1. 白名单里 `Builder` 的唯一工具就是 `run_and_check_build_script`，`AgentKind::Builder` 的唯一可写目录就是
   `build/`——**架构早就这么设计了**，只是没实现；
2. 构建脚本是**可审计、可 diff、可让 LLM 修**的单一产物；散落在 Rust 里的 `CommandSpec` 拼装不可审计；
3. 失败诊断可以直接回灌给 Builder agent（当成"编译失败"，与 Rust 路径的错误回灌一致）；
4. 缓存键 = `script_sha256` + `compiler id` + `源码子树 sha`，语义清晰。

### 4.3 `BuildFacts` 是构建系统的真正产出（修 G2，这条最容易被忽略）

C 侧 harness 生成失败的**第一原因**不是"不会写 harness"，而是**不知道 `-I`/`-D`/`-std`/`-l`**。
所以构建集成的产出必须是：

```json
{ "tier":"sanitizer",
  "libs":["build/sanitizer/libpng16.a","build/sanitizer/libz.a"],
  "include_dirs":["build/sanitizer/include","src"],
  "defines":["PNG_DEBUG=1"],
  "c_std":"c11",
  "link_flags":["-lm","-lpthread"],
  "compiler":{"path":"/usr/bin/clang","version":"18.1.3"},
  "manifest_sha256":"…" }
```

来源优先级：`compile_commands.json`（CMake 一行开关就有）> `pkg-config --cflags/--libs` >
`make -n` 抓 `-I/-D` > autotools 的 `config.status --config` > **agent 在 `build/flags.json` 里手写**（最后兜底，
且必须被 `manifest` 记录为 "agent-declared"，不让它污染证据链）。

### 4.4 插桩有效性证明（修 G3，C 版"stale binary"闸门）

Rust 路径已经意识到"编译返回 0 ≠ 真的重建了"（`tool_rust.rs:398-412`，用二进制比源码新来堵）。
C 上同一个失效模式以更隐蔽的形式出现：**命令成功、库产出、但没有任何插桩**。机械判据：

| 档 | 命令 | 通过条件 |
|---|---|---|
| 任意 | `nm <lib.a> \| grep -c __sanitizer_cov_trace_pc_guard` | ≥ 1（否则库没编过 coverage/fuzzer 插桩） |
| `Sanitizer` | `nm <lib.a> \| grep -c __asan_report_` | ≥ 1 |
| `Sanitizer` | `nm <binary> \| grep -c __asan_init` | ≥ 1（**链接一致性**：库与 harness 同档） |
| `Basic/Sanitizer` | `nm <binary> \| grep -c LLVMFuzzerTestOneInput` | = 1（wrapper 真的被链进来了） |
| `Coverage` | `llvm-cov export … \| python -c "统计项目内文件数"` | ≥ 1 个文件（分母非空） |

失败 → 该 tier 记 `uninstrumented`，**不得**进入 campaign（否则会得到"cov 恒为 0、判定饱和"的假结论，
比编译失败更贵——它会污染后面所有轮次的归因）。

### 4.5 缓存与失效

`build/<tier>/manifest.json` 里封存：`script_sha256`、`compiler{path,version}`、`facts`、`built_at`、
`libs[{path,sha256}]`、`proof`。失效条件：`script_sha256` 变、编译器版本变、`$SRC` 子树 sha 变。
**不要**依赖 mtime（C 的构建系统 `-j` 下 mtime 乱序很常见，且 `make` 的时间戳精度在 9p/NFS 上不可靠）。

### 4.6 运行期环境（修 G5）

```
Basic/Sanitizer: ASAN_OPTIONS=abort_on_error=1:symbolize=1:detect_leaks=0:allocator_may_return_null=1
                 UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1
Coverage:        同上
```
`detect_leaks=0` 是刻意的：大量 C 库在单次执行里"故意"泄漏（全局初始化），LSan 会让每个输入都变成
`leak-*` artifact，把 campaign 淹掉——这与 `gate.rs:684-694` 已经区分的 `leak-` 语义直接冲突，必须在
C 侧显式关掉，而不是靠 triage 事后过滤。

---

## 5. 分阶段实施（问题 4）

依赖关系（每个箭头 = "必须完成"）：

```
P0 ──► P1 ──┬──► P2 ──┐
            │          ├──► P5
            ├──► P3 ──┤
            └──► P4 ──┘
```

| 阶段 | 内容 | 代码触点 | 依赖 | 验收（硬判据） |
|---|---|---|---|---|
| **P0** 语言真正可注入（1–2 周） | `HarnessShape` +4 必填/4 可选方法；`faio-core::lex`；删 `gate::strip_comments_and_strings`；orchestrator/gate/prompt/triage 全部改走 `lang`；`faio-cli --lang` + `detect` | `traits.rs`、`gate.rs:466`、`orchestrator.rs:2979/3243/4754/5164/5740`、`prompt.rs`、`lang.rs`、`adapter.rs` | — | ① `cargo test --workspace` 495 全绿；② `grep -rn 'fuzz/target/\|"\.rs"' crates/faio-agents/src crates/faio-cli/src` 只剩测试夹具；③ arrayvec 上 `faio campaign` 的 `run.json`/gate key **逐字节等价**（回归证明"抽层不改行为"） |
| **P1** C 单目标闭环（2–3 周） | `ff-langc::CxxLanguage`（T0 Direct）；`tool_c.rs`：`compile_and_check_harness`（链接）；`tool_harness.rs` 拆出 3 个通用工具；`CampaignSpec.env` | 新 crate + `tool_harness.rs` + `campaign_set.rs:33` | P0 | zlib 或自带单文件 C 库：`harness 编写 → 链接 → 跑 60s → 拿到 cov/ft → 注入一个已知 OOB 得到 `crash-*` 并 3/3 复现` |
| **P2** 库构建层（3–4 周） | `Instrumentation`/`BuildPlan`/`BuildFacts`/`LibraryBuilder`；`ff-langc::build`（Make/CMake/Autotools 探测 + 脚本生成）；`run_and_check_build_script` 工具；`instrumentation_proof` | `faio-core` 新模块、`tool_c.rs`、`environment.rs`（`build/<tier>/`） | P1 | ① zlib（CMake 与 Make 两条路径）三档插桩齐全；② 故意把 `CFLAGS` 打错 → 被 `uninstrumented` 拒绝（**负向验收**）；③ `build/<tier>/manifest.json` 可复现 |
| **P3** 证据语义（2–3 周） | `CrashDialect`/`Fault`/`FaultClass`；Rust 规则收进 `RustDialect`；`CxxDialect`（ASan/UBSan/信号）；`ArtifactKey.inputs` + schema 2 | `traits.rs`、`triage.rs`、`panic_table.rs`、`gate.rs:16` | P1 | 5 个标注样本（heap-overflow / UAF / assert / harness 越界 / flaky）分类准确率 ≥ 80%（对齐 `triage.rs:1072` 现有 fixture 标准）；`Candidate` 不吞崩溃的纪律保持 |
| **P4** 覆盖与 guidance（2–3 周） | `coverage_plan` 统一 `faio coverage` 与 campaign；`faio-cov` 的 project-root 语义；`llvm-cxxfilt`；6 个 `show_*_coverage` 工具的 C 版（先做 file/func 两级） | `coverage_cmd.rs`、`adapter.rs`、`profile.rs`、`tool_c.rs` | P1（可与 P2 并行） | C 项目产出 `coverage/digest.md`，下一轮 harness 消费并提升真实覆盖（≥ 5 个 API 组） |
| **P5** 巩固（持续） | 崩溃工具（`crash_debugger`/`crash_artifact_analysis`/`generate_crash_report`）；`harness_minimizer`（C 版 = `llvm-symbolizer` + 逐字节缩减）；多语言同仓 | `tool_c.rs` | P2、P3、P4 | 一个真实 CVE 复现链（已知 bug repo → seed → crash → 报告） |

**关键路径**：P0 → P1 → P2。P0 是**评估结论的可执行形式**——如果 P0 做完仍然到处需要
`if lang.id() == "c"`，那说明抽象层不够，要重新设计；P0 做干净了，P1–P4 就都只是"填 impl"。

**建议的顺序修正**：不要先做 P2（构建系统）。T0 Direct 能覆盖一批真实目标（zlib/bsd 单文件解析器），
先用它把 P0/P1 的接缝压出来，否则会在"构建系统集成"里发现接缝设计错了，返工面更大。

---

## 6. 风险与反方意见

**成本**：P0–P4 约 10–15 人周。其中 P2（Autotools）单独就可能吃掉 30%，且收益最低
（新项目用 CMake，老项目用 T4 自带脚本）——**建议 P2 的 Autotools 支持排在 T2/T4 之后，甚至只做 T4 兜底**。

**三个最容易翻车的地方**：
1. **"构建成功但没有插桩"**（G3）。它会静默产生"覆盖率为 0 → 判定饱和 → 停止派活"的假结论，
   比编译失败贵一个数量级。必须在 P2 就上 `instrumentation_proof`，不能等。
2. **ASan 报告与 triage 的四分类对不上**。C 没有 `panicked at`，也没有"文档承诺 panic"。
   如果硬把 ASan 塞进现有 `Verdict`，会得到大量 `Unclassified`，然后被 `Candidate` 规则吞掉。
   P3 的 `FaultClass` 必须先立，再谈判定表。
3. **跨语言共享 corpus**。Rust 的 corpus 是 `arbitrary` 协议字节，C 的是真实格式字节，**不能共享**
   （`is_canonical_body` 的语义在两种语言里指向完全不同的解码器）。`seed.rs` 的共享池必须按
   `lang.id()` 分区，否则会得到"init 阶段全是无效输入"的性能塌陷。

**什么时候不该做**：如果目标只是"再多支持一门语言"，收益主要来自 **oracle 与 triage 的语义**
（本项目在 Rust 侧的独特性在"合成 oracle 抓不崩溃的 UB"）。C/C++ 的 ASan/UBSan 已经把"不崩溃的 UB"
抓得很好了——C 侧的差异化价值要重新论证（是"自动写 harness 的吞吐"还是"跨实现差分 oracle"）。
这一点建议在 P1 之后、投入 P2 之前做一次明确的判断，否则可能做出一个"比 OSS-Fuzz-Gen 慢、比它贵、
但不比它准"的东西。

---

## 附录 A：trait 变更清单（可直接照着改）

| trait | 变更 | 破坏性 | 处置 |
|---|---|---|---|
| `HarnessShape::source_ext` | 新增，必填 | 2 个 impl 要补 | 无默认，编译期找齐 |
| `HarnessShape::dialect` | 新增，必填 | 同上 | `strip_source` 默认走 `lex::strip` |
| `HarnessShape::body_contract` | 新增，必填 | 同上；删 `tool_rust::body_contract` | — |
| `HarnessShape::protocol_label` | 新增，必填 | gate 报告字段语义不变（`ProtocolVersion` 仍是 Legacy/V1/Unknown） | 只进报告与审计 |
| `HarnessShape::prompt_profile` | 新增，必填 | `prompt.rs` 改为拼装 | — |
| `HarnessShape::link_plan` | 新增，默认 `None` | 非破坏 | C 实现 |
| `HarnessShape::fuzz_env` | 新增，默认 `[]` | 非破坏 | C 实现 |
| `HarnessShape::coverage_plan` | 新增，默认 `None` | 非破坏 | 先只给 C，Rust 后续收敛 |
| `LangToolFactory::make` | 增加 `lang: &Arc<dyn HarnessShape>` | 4 处生产调用（`tool.rs:1063`、`orchestrator.rs:2551/2804/3027`）+ 4 处测试 | 内部 trait，成本可接受；顺带把 `"compile_and_check_harness"` 这类**字符串跨模块契约**收成 `const` 表（C 侧同名不同实现、名字散落必漏改） |
| `LibraryBuilder` / `CrashDialect` | 新增 trait | — | 放 faio-core |
| `CampaignSpec` | 加 `env` | 构造处 1 处 + 测试 | 默认空 = 行为不变 |
| `ArtifactKey` | `source_sha256`→`harness_sha256` + `inputs` | gate schema 2 | 旧报告由 `rename_aside("future")` 隔离 |

## 附录 B：必改的硬编码点（`file:line`）

- `orchestrator.rs:2979-2984`（binary 路径写死；同函数 3008 却用 `lang.compiled_path` —— 口径不一致）
- `orchestrator.rs:3243-3244`、`4754-4755`、`5164-5165`、`5994`（同）
- `orchestrator.rs:5740`（`strip_suffix(".rs")`）、`5911`
- `gate.rs:13` `BIN_REL`（死常量）、`466` `strip_comments_and_strings`
- `tool_rust.rs:56-60` `target_binary`、`51-53` `harness_source_path`
- `tool_rust.rs:238` `body_contract`、`171-180` `detect_shape`、`186-202` `wrap_body`
- `prompt.rs:94`（`.rs`）、`97-99`（body 契约）、`112`（编译命令描述）、`117-119`（`E0599`）
- `triage.rs:593-628`（`panicked at` / `is_harness_path`）、`api_surface.rs:16-28`（rustdoc + `pub fn`）
- `seed.rs:104`（收割目录表）、`91`（`is_op_seed`）
- `campaign_set.rs:33-54`（缺 `env`）
- `adapter.rs:17-75`（`COVERAGE_SCRIPT`：`cargo fuzz coverage` + `rustfilt`）
