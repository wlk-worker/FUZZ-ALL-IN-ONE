# FUZZ-ALL-IN-ONE 计划书 v1

> 作者：Team Lead（协调 3 名专项成员 + Rust 重构专家）
> 日期：2026-11-06
> 状态：**待审查**，未写一行产品代码

---

## 0. 一页结论

**技术上可行，且已实测。学术上不容易，且我已经确认"两个核心点都有人做过"。**

三句话：

1. **可行性已证实**（不是估算）：`cargo fuzz build` 22 秒、libFuzzer 峰值内存 516 MB、极简 target 16.7 万 exec/s、整条链路占盘 1.07 GB。你这台机器余量很大。
2. **新颖性要重新定位**：LLM 造 Rust harness = deepSURF（S&P'26）已做；覆盖率反馈驱动 harness 重写 = C/C++ 侧已有三四家（OSS-Fuzz-Gen、ProteusFuzz、HarnessAgent）；LLM 挖属性 = PropertyGPT（NDSS'25）已做。**但"在 Rust fuzz harness 内自动合成语义 oracle，抓不崩溃的 UB"这一格仍然空着**（Kani 线和 fuzz 线没合并）。
3. **CVE 的现实预期要压下来**：Rust 项目虽然 2025-07 成了 CNA，但**只覆盖自家仓库**，第三方 crate 走 GHSA/MITRE；RustSec 对 soundness 问题只给 informational。现实产出是 **2~5 条 advisory、0~1 个 CVE**，且每条都依赖上游维护者确认。

---

## 1. 目标与非目标

### 目标
- G1 在**单台个人电脑**（32 线程 / 15GB WSL）上跑完整闭环：读 crate → 选入口 → 生成 harness → 编译运行 → 取覆盖率 → 据缺口重造 harness。
- G2 **断电可续跑**：任意阶段被打断，重启后从断点继续，不重做已完成的编译与 fuzz。
- G3 产出可被上游接受的材料：最小 PoC + 复现步骤 + 修复建议 + `#[test]` 形态的回归用例。
- G4 每个阶段的成本可度量（每秒执行数、CPU·h/bug、$/bug）。

### 非目标
- N1 不追求与 deepSURF 在"静态分析精度"上对打（它用 rustc 补丁，我们不做）。
- N2 不做多语言（本期只做 Rust，架构不排除但也不为它设计）。
- N3 不做 Web UI / 分布式 / 多人协作。
- N4 不自研 fuzz 引擎，不自研覆盖插桩。

### 反目标（达成即失败）
- A1 系统跑起来了，但产出全是 harness 自己的 panic（假崩溃），没有一个指向库的 bug。
- A2 只做"多跑几轮"，没有真正的"据缺口重写 harness"，那就是 deepSURF + 一个 for 循环，评审一句 incremental 就打死。
- A3 为了跑通而砍掉 oracle（只剩崩溃检测），等于放弃唯一空白点。

---

## 2. 硬约束（已实测/已确认）

| 约束 | 事实 | 影响 |
|---|---|---|
| 机器 | 32 线程、WSL 上限 15 GB、C 盘 83 GB | 并发编译限 8，并发 fuzz 限 16，总内存上限 8 GB |
| 断电 | 宿舍夜间断电 | 状态必须落盘、原子提交、可续跑 |
| 网络 | rust-lang.org 直连 0.087 MB/s；rsproxy ~1.9 MB/s 且会卡 | 工具链一次性成本约 20 分钟；**必须预置缓存** |
| Windows | stable 1.93 + MSVC，无 nightly、无 clang、libFuzzer 不支持 Windows | **fuzz 执行只能在 WSL**；Windows 只做读代码/静态分析 |
| 编译器 | 不改 rustc、不自编译 | 放弃 deepSURF 的静态分析引擎，精度换可行性 |

**实测基线（2026-11-06，Rust 1.101.0-nightly）**

```
cargo install cargo-fuzz      22.4 s
cargo fuzz build (ASan)       21.7 s
fuzz 60 s                     10,167,424 runs → 166,679 exec/s
峰值 RSS                      516 MB
磁盘（工具链+工程）            1.07 GB
对照：ImageMagick(C++)Builder  76 min  →  Rust 快约 200 倍
```

---

## 3. 先例与空白（诚实盘点）

### 已经有人做了
| 方向 | 谁做了 | 状态 |
|---|---|---|
| LLM 生成/增强 Rust fuzz harness | deepSURF（S&P'26） | 63 crates / 12 新 bug / 11 RustSec，需 64 GB |
| Rust 定向灰盒 fuzz + 基准 | RustGo（CCS'26） | 13 新 bug / 6 RustSec / 1 CVE，48 核 565 GB |
| 覆盖反馈驱动 harness 重写 | OSS-Fuzz-Gen、ProteusFuzz、HarnessAgent（C/C++） | 已有三家，**Rust 侧没有** |
| LLM 生成性质/规格 | PropertyGPT（NDSS'25，recall 80%）、AutoSpec、SpecGen、KaPilot（unsafe Rust，88.9%） | 成熟 |
| 测试内不变量 oracle | LISA（ISSRE'26，C/C++，明确补 PromptFuzz 缺的 oracle） | 近邻，**Rust 侧没有** |
| Rust fuzz 基准 | RustGo 的 13 程序 + deepSURF 的 26 harness | 可直接复用 |

### 确实还空着
- **空白①** Rust 侧"覆盖率/URAPI 反馈 → 重写 harness"闭环。迁移价值中等，但**单独做容易被判 incremental**。
- **空白②** **在 Rust fuzz harness 内自动合成语义 oracle**，抓"不崩溃但违背契约/未定义行为"的问题（Kani 的规格生成线 与 fuzz 的变异线 没有合并）。**这是唯一能撑住学术定位的点。**
- **空白③** 15 GB 级、断电可续、全流程可复现的流水线。**这是工程价值，不是学术价值**（顶会只认 artifact 贡献）。

### 学术门槛（必须先知道）
要进 S&P/CCS 级：≥10 个新内存安全 bug、过半上游确认、1~3 个 RustSec、最好 1 个 CVE、与 deepSURF/RustGo 头对头 + 消融、公开基准、开源 + Docker + 三星复现、报 $/bug 与硬件。
**"能在我电脑上跑"单独进不了正刊，最多 tool/demo track。**

---

## 4. 三个方案

### 方案 A：工具优先（Tool-first）
只做空白③ + ①：能跑的流水线 + 覆盖反馈闭环，不做 oracle 合成。
- 工作量：**3~4 周**
- 产出：一个自用工具 + 可能在 1~2 个 crate 上出 advisory
- 学术价值：低（incremental）
- 风险：低

### 方案 B：双重差异化（**推荐**）
A + 空白②：把"语义 oracle 自动合成"接进 fuzz harness。
分期：**B1 = A 的全部**（先让链路活着），**B2 = 在 B1 上叠 oracle 合成**。
- 工作量：**6~10 周**（B1 3~4 周，B2 3~6 周）
- 产出：B1 的工具 + B2 的一套"能抓不崩溃 UB"的机制 + 小规模对照实验
- 学术价值：中（唯一站得住的差异化）
- 风险：中高（oracle 假阳性会摧毁全部可信度）

### 方案 C：基准与对照研究（Benchmark-first）
不做新系统，拿 deepSURF/RustGo 的基准做大规模复现与对比，产出测量报告。
- 工作量：**2~3 周**
- 产出：一份"在 15 GB 机器上，哪些方法有效/无效"的实证报告
- 学术价值：低~中
- 风险：低，但**不出 bug 就没有 CVE**

### 推荐：**B，但先交付 B1**
理由：B1 本身就是你要的"能在个人电脑上跑的 Rust fuzz 项目"，且它是 B2 的前提。B2 只有在 B1 的产出证明"有些问题 oracle 能抓、崩溃抓不到"时才值得投入。**不要在没验证 B1 的情况下承诺 B2。**

---

## 5. 技术设计（以 B 为准）

### 5.1 信息采集：三层漏斗（不做全量静态分析）

| 层 | 工具 | 成本 | 拿什么 |
|---|---|---|---|
| L1 | `cargo metadata` | 毫秒 | 依赖、feature 真实组合 |
| L2 | **rustdoc JSON**（nightly，固定 FORMAT_VERSION） | 10 s~2 min / 仓库 | 公共签名、impl、泛型、文档（`# Safety` 的权威来源） |
| L3 | `syn` | 秒级 | 函数体、unsafe 块、字段可见性、`mem::*` 调用 |
| L4（仅入围 20~50 crate） | `ra_ap_hir/ide` | 数十秒、GB 内存 | 类型推断、调用图 |
| L5（仅 top-5） | `-Zunpretty=mir` / LLVM IR | 分钟、GB 文本 | drop glue、边界检查是否幸存 |

先用 `cargo geiger` 把零 unsafe 的 crate 直接排除。

### 5.2 入口选择信号（按信噪比排序）

1. **私有字段 + 公开 mutator** → 不变量由方法维护，天然构成 构造→修改→触发 三段
2. `*mut` / `NonNull` + 相邻 `len`/`cap` 字段
3. `Drop` / `ManuallyDrop` / `forget` / `into_raw ↔ from_raw`（drop 顺序 → UAF）
4. `MaybeUninit` / `set_len` / `from_raw_parts` / `get_unchecked` / `transmute` / `ptr::copy`
5. `unsafe fn` 的 `# Safety` 段落（**最便宜的契约文本**）
6. 命名配对：`with_capacity / set_len / truncate / shrink_to_fit / split_off / drain`
7. `Clone` / `Deref` / `Index` 造别名；`repr(C)` / `union` / `packed`

**优先 crate 族**：`smallvec/slab/bumpalo/arrayvec`（len-cap-ptr + 手写 drop）、`self_cell/ouroboros/yoke/owning_ref`（自引用）、`zerocopy/bytemuck`（对齐与有效性）、`bytes/hashbrown/crossbeam-epoch`（指针算术/别名/并发回收）、`memmap2/pyo3/jni`（FFI）、`blake3/simdutf8/memchr`（`target_feature` 分支）。

**性价比打分**：`可达 unsafe 密度（公共 API ≤3 跳内的 unsafe 块数） × 不变量复杂度 × 变更频率 ÷ (编译成本 × harness 难度)`；扣分：零 unsafe、已有充分 fuzz、已修 RUSTSEC。冷编译 >3 min 降级。

### 5.3 harness 形态：**不把序列写死，把操作编码进输入**

```
输入字节流：
  [0]        opcode ← libFuzzer 变异这个字节 = 切换调用
  [1..]      该 op 的参数
状态: state → {允许的 op}；非法 op 做确定性 fallback，不 early-return
一次输入 8~16 个 op，每轮重建对象；模板只作为种子
```

- **两个 target，不要一个兼顾**：`shallow`（单 op，吃分支与 exec/s）+ `deep`（状态机 ≤8 op，吃交互序列）
- harness 里加 `#![forbid(unsafe_code)]`，只调用 safe API（deepSURF 同策，避免直接调 unsafe 导致的"调用者违约"误报）
- 每个 crate 最多 5 个 target；编译失败率 >30% 的模板族直接丢弃
- 按（类型、序列类）去重

### 5.4 oracle 分层（**这是 B2 的核心**）

**入 harness（要求零误报、减速 <10%）**

| oracle | 抓什么 | 前提 |
|---|---|---|
| roundtrip（parse→serialize→parse） | 编解码不一致 | 必须先定义 canonical 比较（NaN、HashMap 序、浮点格式） |
| 幂等 | 重复操作改变状态 | 仅限有 canonical 表示的类型 |
| 逻辑泄漏（Drop 计数不降） | 资源未释放 | 计数型对象 |
| 不变量断言（长度/容量/索引关系） | 内部状态破坏 | 从字段关系推导 |

**离线（不进 fuzz 循环）**：Miri 单输入回归（慢百倍、不认 FFI）、ASan（夜间跑）、TSan（仅并发库、需专门多线程 target）、差分/参考实现（成本 2×，降频到每 64 次一次）。

**这是唯一能超过 deepSURF 的地方**：它只靠崩溃，我们靠断言抓"值算错了但不崩"。

### 5.5 覆盖率闭环（具体到命令）

```
cargo +nightly fuzz coverage <t>        → fuzz/coverage/<t>/coverage.profdata
llvm-cov export -format=text -instr-profile=... \
    -Xdemangler=rustfilt <binary>        → JSON（比 report 稳）
```

- 映射：lcov 的 `SF:` + `FN:` + `FNDA:0` 就够；未覆盖函数取 FN 行号回源
- **喂给 LLM 的不是 lcov**，而是三元组：`未覆盖函数 + 签名 + 谁调用它`，并附"邻近 FNDA>0 的边界函数"说明已知能到哪
- 指令形如："函数 X 无覆盖，路径需要先 Y 后 Z，产出 selector 序列"
- 现成工具：**Fuzz Introspector 已支持 Rust**（OSS-Fuzz 的 `SANITIZER=introspector` 构建）；本地轻量替代 `cargo-llvm-cov` + `cargo-callgraph`

### 5.6 崩溃归因（三道闸，防假阳性）

1. `cargo fuzz tmin` 最小化
2. 产出人可读的最小调用序列
3. **必须能写成普通 `#[test]` 复现** —— 写不成的不算
4. 栈位置判据：panic 落在 harness 的 `unwrap`/`index` → harness bug；落在库的 unsafe/边界 → 真 bug 概率高
5. 硬性工程：harness 全部 `unwrap` 改 `let Ok(..) else { return }`；预期 panic 用 `catch_unwind` 并校验消息

### 5.7 终止条件与 ROI（**我们上次踩过的坑**）

**绝不用"覆盖率曲线平坦"判饱和。** libFuzzer 的 feature 是 edge + **分桶命中数**，corpus 会继续增长而 coverage 不动。

多信号 **AND** 才停：
- 连续 N 个窗口（每窗 ≥10× 当前 exec/s）新边 = 0
- 未覆盖函数集合不再缩小
- 连续 2 轮新 harness 在 24 h 内没跑到任何 `FNDA:0`

**绝对下限：<100 万 exec 判饱和 ≈ 一定是"harness 表达力不足"，不是真饱和。**（上次 1.7 万次就宣布 PLATEAU，就是拿 exec 数当证据。）

**ROI**：`Δ新覆盖函数 / (22 s 编译 + 500 MB + token)`；**Δ≥3 个新函数 或 ≥1 个新崩溃才保留**，否则归档。

### 5.8 工程架构（来自 Rust 重构专家）

**8 个 crate，边界严格**：

```
faio-core         领域类型、轮次状态机、错误枚举（零 I/O、不依赖 tokio）
faio-store        磁盘布局、原子提交、索引重建
faio-exec         唯一能 Command::new 的层：编译池、fuzz 池、超时、进程组回收
ff-harness      生成 harness 文本（prompt / render / template）
faio-cov          llvm-cov 解析、覆盖点归一化、缺口计算
faio-llm          DeepSeek 兼容端点客户端、重试、响应缓存
ff-orchestrator 轮次驱动、预算、调度
faio-cli          run / resume / status
faio-testkit      内存 fake，跑确定性 N 轮
```

**4 个 trait 作为 seam**（每个 ≤3 方法）：`HarnessGenerator`、`CoverageAnalyzer`、`LlmClient`（再套 Replay/Record 供离线测试）、`FuzzExecutor`（编译与运行合在一起，因为共享超时/进程组/资源许可语义）。

**状态格式**（**放 WSL ext4，不放 /mnt/c**）：

```
run/manifest.json                    schema_version、预算
run/crates/<id>/round-0003/
  input.json  harness.rs  build.json  cov.json
  events.jsonl  corpus/  artifacts/  stderr.log
  COMMIT                             ← 最后写的标记
```

- 原子写：`tmp → fsync(file) → rename → fsync(dir)`
- **没有 COMMIT 的目录一律视为未完成，重启时删掉重建**
- 索引是派生数据，可随时删；暂不上 SQLite
- 事实用 JSON（serde + schema_version），过程用 append-only JSONL

**并发**：tokio 多线程 runtime（等子进程本质是 IO 等待），CPU 重的覆盖解析走 `spawn_blocking`。双 `Semaphore`：`compile=8`、`fuzz=16`，外加 500 MB/实例内存令牌、总上限 8 GB（15 GB 机器留余量）。

**进程管理**：`kill_on_drop` + 必 `wait()`；Unix `process_group(0)`，超时先 TERM 组、5 秒后 KILL 组。**绝不用 PTY**——stdout/stderr 直接落文件（这是我们上次 pty 死锁的根治办法）。

**错误二分**：`FuzzForgeError`（我们的 bug / 基础设施故障）vs `TargetOutcome`（被测对象的观察结果，**是数据不是错误**：Crash/Timeout/OOM/NonZeroExit）。库代码 `deny(unwrap_used, expect_used, panic)`，只在轮次边界 `catch_unwind` 一次。

**不要过度设计**：不做插件/dylib/actor/自研任务图/SQLite/ORM/metrics 栈。重试只保留两处（LLM 一次退避、spawn 一次）。

### 5.9 反踩坑清单（来自实测与历史事故）

1. `registry = "https://rsproxy.cn/index/"` 必须写成 `sparse+https://...`，否则 cargo 当 git 仓库 fetch
2. `pkill -f <脚本名>` 会匹配到自己的命令行 → 自杀（exit 15）
3. 管道不 drain 会死锁；直接落文件最省事
4. PTY 会死锁（历史事故），不要用
5. 并发编译 >10 会 OOM
6. `-max_total_time` 要显式设，否则单轮无限长

---

## 6. 里程碑

| 阶段 | 内容 | 工期 | 验收 |
|---|---|---|---|
| **M0** 骨架 | faio-core/store/exec + 手工给 1 个 crate 跑通 build→run→coverage 解析 | 1 周 | 断电重启能续跑 |
| **M1** 入口选择 | rustdoc JSON + syn 抽信号，自动挑 3~5 个入口 | 1~2 周 | 对 3 个 crate 产出可编译 harness，编译失败率 <30% |
| **M2** 闭环 | 缺口 → LLM → 新 harness；终止条件与 ROI | 1~2 周 | 同一 crate 上，第 2 轮比第 1 轮多覆盖 ≥3 个函数 |
| **M3** oracle | 入 harness 的 roundtrip/幂等/不变量断言 + 假阳性过滤 | 2~3 周 | 注入已知 panic 能被抓；正确模块 10 轮零误报 |
| **M4** 评估 | 5 个 crate × 3 轮，与单入口基线对照，写报告 | 1~2 周 | 有可复现的最小 PoC |

**总计：B1（M0~M2）约 3~4 周；B2（M3~M4）再 3~6 周。**

---

## 7. 成功标准与证伪条件

### 证伪（越早做越好）
1. **注入实验**：往目标库里塞一个已知 panic，闭环一轮抓不到 → 链路坏
2. **对照模块**：拿确定正确的模块跑 10 轮，报出任何 crash → oracle 误报
3. **序列假设 A/B**：同预算下，LLM 多步序列 vs 单入口随机，unique coverage 不足 2× → 放弃序列假设
4. **重发现实验**：取 RustSec 已修 crate 的修复前版本，24 CPU·h 内能否重发现；top-10 里少于 1 个 → 方案不成立

### 成功线
- 至少 **3 个** 确认的新 bug（能写成 `#[test]` 复现）
- 假阳性率 **<30%**
- **<50 CPU·h/bug**
- 全部可在 15 GB 机器上复现

---

## 8. 风险清单

| 风险 | 严重度 | 对策 |
|---|---|---|
| oracle 假阳性摧毁可信度 | **高** | oracle 分"入 harness（零误报）"与"离线"两级；roundtrip 先定义 canonical 比较；正确模块零误报是硬门槛 |
| 只做闭环被判 incremental | **高** | 必须上 B2（oracle 合成），否则不做 |
| ASan 抓不到 `&mut` 别名与未初始化读 | 中高 | 真阳性率可能很低；靠 Miri 离线补，但 Miri 太慢只能 triage |
| 契约型漏洞难被随机字节触发 | 中 | 靠 5.3 的状态机 + 5.2 的信号做定向 |
| LLM 幻觉造出不可编译/无意义 harness | 中 | 编译失败率 >30% 的模板族直接丢弃 |
| 上游不认（认为属调用者违约） | 中 | 只报"能用 safe API 触发"的问题；harness 加 `forbid(unsafe_code)` |
| 断电导致状态损坏 | 低 | COMMIT 标记 + 原子 rename |
| 网络再断 | 低 | 预置工具链缓存（已实测：缓存命中后重装 14 秒） |

---

## 9. 待你决定（4 个问题）

1. **目标定位**：要"能长期用的自用工具（B1）"，还是"要有学术差异化的系统（B2）"？这决定 3 周还是 10 周。
2. **首批目标 crate**：我建议从 `smallvec` / `arrayvec` / `bumpalo` / `self_cell` 里挑 3 个（有前科、代码小、unsafe 集中）。你有想打的库也可以直接指定。
3. **LLM 预算与端点**：继续用你那个 DeepSeek 兼容端点？单 crate 单轮的 token 上限想设多少？
4. **接受度**：如果最终产出是"2~5 条 RustSec advisory、0 个 CVE"，这个结果你能接受吗？如果不能，我们得在选 crate 上更激进（去碰 FFI / JIT 边界，风险也更高）。

---

## 附：本计划书的信息来源

- 实测：2026-11-06 在 WSL Ubuntu-22.04 上跑的 cago-fuzz 探针（详见 §2）
- 三份专项材料：Rust 攻击面与入口选择、harness/oracle/闭环设计、先例核查与 CVE 路径
- 工程架构：Rust Refactoring Specialist
- 先例链接：deepSURF（arXiv 2506.15648）、RustGo（arXiv 2608.05870）、FuzzAgent（arXiv 2605.14431）、PropertyGPT（NDSS'25）、LISA（arXiv 2607.18711）
