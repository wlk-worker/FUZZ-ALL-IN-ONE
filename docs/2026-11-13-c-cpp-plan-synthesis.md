# 扩展到 C/C++：专家结论综合与可行方案

> 五份专家意见交叉验证的结果。凡专家结论冲突处，此处标注并以本仓库实际代码为准。
> 生成时间：2026-11-13

---

## 0. 先说一处事实纠正

`Rust Refactoring Specialist` 的报告基于 `_rf/fuzz-all-in-one`（commit `8485fe6`）镜像，
并断言「`crates/faio-agents/src/lang.rs` 不存在，是待建模块」。

**这个结论是错的。** 实测：

```
-rw-r--r-- 1 wlk wlk 6033 Nov 13 14:07 crates/faio-agents/src/lang.rs   # 177 行
```

该文件已在 2026-11-13 14:07 建立（`RustLanguage` / `RustToolFactory` /
`NullToolFactory` / `default_language` / `default_tool_factory`）。
因此其报告中 D 组（RUST-015「新建 faio-core/src/lang.rs」）有约 1.5 人日已经完成，
其余条目仍然有效（它们指向的是**别处的**硬编码，不是这个文件本身）。

同理，`Software Architect` 的报告看到了 `LangToolFactory::make`，与仓库一致。

其余三位（Penetration Tester / AppSec / Reality Checker）的结论与代码无冲突。

---

## 1. 五位专家的一致处（共识，可直接作为方案前提）

| # | 共识 | 证据 |
|---|---|---|
| C1 | 抽象层**方向正确**，但缺一个**层级**：`HarnessShape` 建模的是「一份源码 → 一个二进制」；C 的原子操作是「一次库构建 × N 个 harness」 | `compile_timeout()` 一个标量同时表达编库和链接 |
| C2 | 复用率约 **55% 原样、30% 抽一层、15% 必须新写** | libFuzzer argv、artifact 命名、目录契约、gate 状态机、lcov 解析全语言无关 |
| C3 | **最大的隐藏成本是证据链，不是编译器** | `panic_table.rs` 766 行 Rust 词表；`triage.rs` 三分类锚定 `panicked at`；C 的每个崩溃今天都落 `Unclassified` |
| C4 | 构建系统**没有通用解**，必须把 `build.sh` 当**人工契约**而非平台能力 | 仓库自己的 `imfuzz_build.sh` 就是一份手工契约 |
| C5 | 入口识别不能「扫全部函数」，要**抄 example/CLI 的调用序列** + clang AST | libpng `pngtest.c` / libxml2 `xmllint` / zlib `minigzip` |
| C6 | 现实中工期远大于最初的「5–7 天」 | 见第 3 节 |

---

## 2. 分歧点与裁定

### 2.1 工期

| 来源 | 估算 | 口径 |
|---|---|---|
| 初版（我） | 5–7 天 | 「最小可行」 |
| Reality Checker | **15–20 人日** | 单项目端到端出 candidate |
| Software Architect | **~35 人日** | P0–P4 全量 |
| Rust Refactoring | **~43.5 人日** | B0–B5，含测试面 |
| Penetration Tester | **6–10 周** | 「能跑」 |
| Reality Checker（产品对齐） | **25–40 人日** | 能出 confirmed |

**裁定**：三者并不矛盾，因为口径不同。收敛为：

| 目标 | 人日 | 周（单人） |
|---|---|---|
| 技术 spike（能编、能跑、不出证据） | 5–7 | 1–1.5 |
| **最小可行**（单项目 + 单构建系统 → candidate） | **15–20** | **3–4** |
| 产品对齐（能出 confirmed） | 25–40 | 5–8 |
| 每多一个构建系统族 | +2–3 天 | |
| C++ 而非 C | +30–50% | |
| 每接一个新库 | +0.5–2 天 | |

原「5–7 天」覆盖真实工作量的 **15–25%**，且是最容易的那部分。**作废。**

### 2.2 「先做哪个」

- Software Architect：P0 → P1 → P2（先打通单目标，再上构建系统）
- Penetration Tester：**先 harvest 上游 OSS-Fuzz harness**，不写生成器
- Reality Checker：先做 3 个证伪实验再决定

**裁定**：不冲突，合并为「先证伪、再 harvest、再生成」。

---

## 3. 技术方案

### 3.1 三层结构

```
┌─ L1 契约层（faio-core，零 I/O）────────────────────────────┐
│  HarnessShape  +4 方法（source_ext / dialect / body_contract│
│                       / prompt_profile）                    │
│  BuildFacts     ← 新增：C 侧 harness 写不出来的根因         │
│  CrashDialect   ← 新增：把 panic 表换成方言                 │
└────────────────────────────────────────────────────────────┘
┌─ L2 构建层（faio-agents/tool_c.rs）─────────────────────────┐
│  LibraryBuilder: detect / plan / verify_proof / facts       │
│  script 化构建（build_fuzzer.sh / build_coverage.sh）       │
└────────────────────────────────────────────────────────────┘
┌─ L3 证据层（faio-agents/crash_c.rs）────────────────────────┐
│  ASan 报告解析 → Fault { class, frames, crate_frame }       │
│  triage 机制不变，只换方言                                   │
└────────────────────────────────────────────────────────────┘
```

### 3.2 L1：`HarnessShape` 的扩展（4 个必填）

```rust
fn source_ext(&self) -> &'static str;        // "rs" | "c" | "cc"
fn dialect(&self) -> Dialect;                // strip_source 走哪套词法
fn body_contract(&self) -> &'static str;     // 替换 tool_rust::body_contract 常量
fn prompt_profile(&self) -> PromptProfile;   // label/decoder/body_signature/forbidden
```

关键理由：`gate.rs:466 strip_comments_and_strings` **不处理 `'x'` 字符字面量**。
C 里 `char c = '/';` 会让后面整段被当成注释 → `detect_shape` 误判。
这个函数被 gate / detect_shape / is_canonical_body / oracle 扫描**四处**引用。

### 3.3 L1：`BuildFacts`（最容易被漏、但最要紧）

```rust
struct BuildFacts {
    libs: Vec<PathBuf>,          // 插桩后的 .a
    include_dirs: Vec<PathBuf>,  // -I
    defines: Vec<(String, String)>, // -D
    c_std: Option<String>,       // -std=c11
    link_flags: Vec<String>,
    compiler: PathBuf,
    manifest_sha256: String,
}
```

C 侧 harness 写不出来的**第一原因不是「不会写」，而是不知道 `-I/-D/-std/-l`**。
它同时也是 `ArtifactKey.inputs` 的来源。

### 3.4 L2：构建契约，而不是构建系统

**不要在 Rust 里拼 `cmake`/`make` 命令。** 理由：白名单里 Builder 的唯一工具就是
`run_and_check_build_script`（`tool.rs:191`、`session.rs:1877`），唯一可写目录是
`build/` —— 架构早就这么设计了，只是没实现。

| 档 | 策略 | 现实失败模式 | 成本 |
|---|---|---|---|
| T0 | 直编 `clang -fsanitize=fuzzer,address src/*.c` | 需要 `-lz` 就崩 | 1 天 |
| T1 | Make | `override` 挡变量、写死 `-O2 -Werror` | 2–3 天 |
| T2 | CMake | `set(CMAKE_C_FLAGS ...)` 覆盖；顺带产 `compile_commands.json` | 3–5 天 |
| T3 | Autotools | configure 跑插桩二进制探测特性 → 丢 `HAVE_*` | 5–8 天 |
| T4 | 项目自带 `build.sh` | 脚本质量决定一切 | 一次性 |

**T4 是契约，T0–T3 只是脚本生成器。** 先做 T0（覆盖 zlib 一类）压接缝，
Autotools 排最后或只做 T4 兜底。

### 3.5 L2：插桩证明（必做，不能等）

Rust 已用 mtime 堵「编译返回 0 但没重建」（`tool_rust.rs:398-412`）。
C 上同一个失效模式更隐蔽：**命令成功、库产出、但零插桩** → cov 恒为 0 →
判饱和 → **停止派活**。

机械判据（三条，缺一不可）：

```bash
nm "$LIB"     | grep -c __sanitizer_cov_trace_pc_guard   # > 0：库被插桩
nm "$BINARY"  | grep -c __asan_init                      # > 0：链接一致
llvm-cov export ... | jq '.data | length'                # >= 1：真有数据
```

失败即 `uninstrumented`，**不得进 campaign**。

### 3.6 L3：崩溃方言

```rust
trait CrashDialect {
    fn fault(&self, stderr: &str) -> Option<Fault>;
    fn in_harness(&self, frame: &str) -> bool;
    fn class(&self, fault: &Fault) -> FaultClass;
    fn contracted(&self, fault: &Fault) -> bool;
}
```

`triage.rs` 的机制（3 次重放、确定性、Candidate 不许吞崩溃）**一行不改**，
只把 `panicked at` / `is_harness_path` 换成方言。`PanicTable` 收进 `RustDialect`，
C 传 `None`。

映射关系：

| Rust | C |
|---|---|
| `LibraryBug`：panic 在 crate 帧 | `LibraryBug`：ASan 帧在目标库 |
| `HarnessError`：panic 在 harness 帧 | `HarnessError`：栈里无目标库帧 / 分配栈在 harness |
| `Flaky`：重放不一致 | 不变 |
| 硬证据：`sanitizer` / `oracle-assert` | **ASan 报告即硬证据**（比 Rust 更强） |

---

## 4. 动手前必须做的三个实验（1–2 天，决定是否值得投）

### 实验 1：协议实验（最关键，0.5 天）

同一个 C 库，两种 harness 写法各写 3 个，比较 execs 与有效覆盖：

- **A：裸 `LLVMFuzzerTestOneInput`** → gate 走 `LegacyFuzzTarget` →
  `evidence_eligible=false`（`gate.rs:312-315`）→ **产品核心价值消失**
- **B：body + 生成入口** → 需要设计 C 的 body 契约 + 访问器 API + prompt 重写 →
  **这是协议设计任务，不是移植任务，保守 2–3 天**

**这个选择直接把工期在 3 周和 7 周之间切换。**

### 实验 2：归因实验（0.5 天，最可能暴露致命问题）

拿一个已知 ASan 崩溃喂给 `faio triage` / `faio findings`，看
`anchor_in_src` / `crate_frame_in_src` 是否成立。

**按代码预测大概率全部落 candidate**：

- `triage.rs:277-295` 把 ASan 的 anchor 设成**错误文本**，不是 `file.c:line`
- `location_file_line`（`triage.rs:603-619`）对
  `#0 0x55.. in foo /src/x.c:12:3` 解析出的「文件名」是整行

若如此，L3 是**必做项**而非「顺手」。

### 实验 3：构建契约实验（0.5 天）

让 agent 只用现有工具（`bash` + `write_file`）从零完成
「带 ASan 的插桩构建 + 定位 `.a` + 链出 harness」，记录失败在第几步。
失败点 = 真实 S2 成本。

---

## 5. 推荐路径（三步，每步可独立验收）

### 第一步：Harvest（不写一行 LLM 代码）

读目标项目的 OSS-Fuzz `build.sh` + `tests/fuzzer/*.c`，直接复用上游 harness，
跑通 libFuzzer + ASan，验证「C 侧一晚上出多少 ASan 崩溃」。

**ROI 比写生成器高一个数量级**，且能立刻回答「值不值得」。

### 第二步：换证据链

`panic_table` → ASan 解析器（~250 行替代 766 行）。
三分类语义直接映射，`triage` 机制不动。

### 第三步：才做 C 侧的 harness 生成

且要给 LLM **两份材料**：clang AST 签名 + example 调用序列，不是一份。

---

## 6. 关键风险（按代价排序）

| # | 风险 | 代价 | 缓解 |
|---|---|---|---|
| R1 | **构建成功但没插桩** → cov 0 → 判饱和 → 停止派活 | 比编译失败贵一个数量级（静默假结论） | 3.5 节三条 nm 判据 |
| R2 | **ASan 与现有四分类对不上** → 大量 `Unclassified` → 被 Candidate 规则吞掉 | 证据链失效 | 先立 `FaultClass`（L3） |
| R3 | **跨语言共享 corpus** | Rust 的 corpus 是 `arbitrary` 协议字节，C 是真实格式字节 | `seed.rs` 共享池按 `lang.id()` 分区 |
| R4 | **LSan/OOM 噪声**：C 库常有全局缓存 → 每槽都「崩」 | 证据被淹没 | `gate.rs:684` 的 leak 计数要加 C 侧分类 |
| R5 | **Rust 基线未验证**：3 个 crate、0 confirmed | 移植会把缺陷搬到更难诊断的语言 | 先打通 Rust 的 confirmed |

**反方意见（Penetration Tester，值得记住）**：
C 的 ASan 能把「不崩溃的 UB」抓得不错，本项目在 Rust 侧的独特性（合成 oracle）
在 C 侧会打折。若差异化说不清，可能做出一个「比 OSS-Fuzz-Gen 慢、比它贵、
但不比它准」的东西。

---

## 7. 一句话结论

**值得作为第二语言接入，不值得放弃 Rust 那条已验证的 pipeline。**
真正的分水岭是「目标要 DoS 还是 RCE」：要 RCE，C 是唯一选项；
要「能跑通且可复现的证据链」，Rust 那条已经写完了。

而「5–7 天」这个数字应当当场作废，改报 **3–4 周 MVP / 6–8 周产品对齐**，
并把 `build.sh` 契约明确列为**人工接入项**而非平台能力。


---

## 8. 目标筛选与 harvest 分级（"有就用，没有就自己造"）

oss-fuzz 是**加速器，不是必要条件**。它提供三样东西，价值不同：

| 它给的 | 价值 | 没它怎么办 |
|---|---|---|
| `build.sh`（构建契约） | **最高**——解决"怎么插桩编出来" | 最贵，靠 agent 自己试 + 插桩证明 |
| 上游 harness（协议知识） | 中——告诉你"怎么正确调用" | example / tests / README / 动态可达性 |
| 语料 / dict | 低 | 自己造 |

### 8.1 四级判据（选目标前先跑）

| 级 | 条件 | 构建来源 | 协议来源 | 增量成本 | 决策 |
|---|---|---|---|---|---|
| **A** | oss-fuzz 有项目 | 复用上游 `build.sh` | 上游 harness | ≈0 | **优先** |
| **B** | 自带 `examples/` / demo / CLI | agent 写 `build.sh` + 验证 | example 调用序列 | +2–3 天 | **主力** |
| **C** | 只有下游依赖可 harvest | agent 写 `build.sh` + 验证 | 下游项目调用序列 | +3–5 天 | 有价值（旧版本/私有补丁） |
| **D** | 三者皆无 | — | — | — | **放弃** |

机械判据：

```bash
# A：oss-fuzz 有项目
test -d "$OSS_FUZZ/projects/$name"

# B：自带 example（按 ROI 排序）
git ls-files | grep -E '^(examples?|demo|samples?|test)/.*\.(c|cc|cpp)$'
test -f pngtest.c && echo "libpng 式"

# C：下游依赖
apt-cache rdepends "lib${name}-dev"
# 或 GitHub code search: "#include <${name}.h"
```

### 8.2 为什么 C 比 Rust 容易：example 惯例

Rust 侧的实测弱点（2026-11-13 smallvec 对照）：

| 条件 | 12 个 harness 中命中漏洞函数 |
|---|---|
| 无提示 | **0/12**（LLM 选"最常用 API"，选不中冷门路径） |
| 加 API 提示 | **6/8** |

C 侧天然有 `example/` —— 这是**人类验证过的调用序列**，覆盖了 LLM 想不到的 API。
照着 example 写，协议正确率显著高于凭空推断。

### 8.3 动态可达性打分（比静态调用图可靠）

```bash
# 跑一次项目自带 example，拿真实执行路径
CFLAGS="-fprofile-arcs -ftest-coverage" make && ./example
gcov *.gcda
```

```
实际被执行的函数 ∩ 头文件导出的 API = 真正的浅层入口
```

原 FuzzAgent 的 `header_analysis.py`（626 行）做的是静态调用图，
**运行期数据更可靠且成本更低**，而且 `faio-cov` 管线直接能消费这份数据。

### 8.4 构建没有捷径，但有替代

`build.sh` 契约的替代品不是"更聪明的静态分析"，而是**LLM 写脚本 + 机械验证 + 失败重试**：

```
BuilderAgent 写 build.sh
  → run_and_check_build_script（超时 7200s）
  → 失败回传编译器诊断 → 改 → 重试
  → 退出判据：至少成功一次，且最后一次 build 之后没再改脚本
```

**这套不需要 oss-fuzz** —— 原 FuzzAgent 的 `search_web` 只是"找参考"，不是必需品。

配套的插桩证明（防静默失败，必做）：

```bash
nm "$LIB"    | grep -c __sanitizer_cov_trace_pc_guard   # > 0：库被插桩
nm "$BINARY" | grep -c __asan_init                      # > 0：链接一致
llvm-cov export ... | jq '.data | length'               # >= 1：真有数据
```

### 8.5 成本影响

这条规则把"贵的那类"过滤在**选目标阶段**，而不是在实现阶段硬扛：

- 全量支持（含 Autotools、任意项目）：25–40 人日
- **只做 A + B 两级 + 机械判据：15–20 人日**
- C 级作为可选增量，D 级直接不接

### 8.6 反过来看

如果一个库既不在 oss-fuzz、又没有 example、还不在任何下游项目里，
**它大概率也没有真实攻击面** —— 这种目标本来就不该选。
