# fuzz-all-in-one 项目状态报告

**日期**：2026-11-20
**HEAD**：`109a0b9`
**当前跑批**：`/home/wlk/runs/libheif-v11`（全新 base，正在 r3）
**目标**：libheif v1.23.7（commit `12a259a5882dd99d45ec5fc77e296a3b620d1e2e`）

---

## 一、项目是什么

用 **LLM 自动为任意 C/C++ 库生成 fuzz harness**，然后跑 libFuzzer + ASan + UBSan，
产出**可机械验证的漏洞报告**（崩溃 + 复现命令 + 源码锚点 + sha256）。

核心差异化：不需要人工写 harness —— 主流工具（AFL++/libFuzzer）都需要上游自带的
fuzzer target，而这个系统能自己读源码树、判断 API 分组、生成 harness。

### Workspace 结构

```
crates/
  faio-core/    # 数据类型、预算、崩溃分类、构建事实（零 I/O）
  faio-store/   # 落盘
  faio-exec/    # 进程执行、campaign_set（fuzz/crash 确认）
  faio-cov/     # 覆盖率解析
  faio-llm/     # LLM 客户端
  faio-agents/  # 编排层：orchestrator、harness 生成、triage、findings
  faio-cli/     # 二进制入口：campaign / coverage / findings / replay
  faio-testkit/ # 测试工具
```

### 一轮的流水线

```
Builder 造库构建脚本 (build.sh)
  → ensure_library_build（脚本纠正 + 校验 + 可能重建）
  → Harness agent 扇出 K 路生成 harness
  → gate/smoke 准入
  → Executor 跑 campaign（全局 fork 层 + SP 独立 corpus 层）
  → Coverage（逐 TU 重建插桩库 → 回放 corpus → profdata → llvm-cov）
  → Triage（崩溃归因）
  → Findings（ledger）
  → select_elite（棘轮）
```

---

## 二、本次会话修掉的 8 个连环 bug

**关键背景**：从 v2 到 v10 共 9 次跑批，**没有一次完整跑通**。每个 bug 都会让
campaign 在某个环节全灭，且报错往往指向错误的方向。以下是按发现顺序的完整链条。

### ① 覆盖率脚本超 128KB argv（E2BIG）

```
WARN 覆盖率跳过：执行插桩构建命令失败 error=无法启动 bash
     Argument list too long (os error 7)
```

**根因**：逐 TU 的真实命令行拼成一个脚本 >128KB，而 runner 是
`bash -lc <整段脚本>` —— **整段脚本就是一个 argv**，超过 Linux 的
`MAX_ARG_STRLEN`（128 KiB）→ `spawn()` 直接 E2BIG。

**修法**（`coverage_c.rs`）：脚本落盘，argv 只有几十字节。

```rust
let script_path = cov_dir.join(format!("build_cov_{id}.sh"));
std::fs::write(&script_path, &build)?;
runner.run(ShellSpec { command: format!("bash {}", shq(&script_path.display().to_string())), ... })
```

**反证**：`<base>/src/build/cov/` 目录从未生成 —— 脚本第一行就是 `mkdir -p`，
说明它从未执行过。

### ② build.sh 并发互删（k 路跑同一个脚本）

```
clang: error: no such file or directory:
  '.../CMakeTmp/testCXXCompiler.cxx'
```

**根因**：build.sh 开头 `rm -rf cmake目录` + `rm -f build/*.o`，而 k 路 harness
并发跑同一个脚本（共享 `<base>/src/build`）→ 互相删对方的 CMake 临时文件。

**修法**（`orchestrator.rs::ensure_build_lock`）：给 build.sh 注入目录级 flock。

```bash
# FAIO_BUILD_LOCK
exec 9>"<build_dir>/.build.lock" || true
if command -v flock >/dev/null 2>&1; then
  flock -w 1800 9 || echo 'WARN: 等锁超时' >&2
else
  echo 'WARN: 没有 flock，未串行化' >&2
fi
```

**踩坑记录**：第一版把注入代码写在 `ensure_ubsan_flags` 尾部，而那个函数在
"四个标志已齐全"时**早退** → flock 永不注入 → 死代码。必须独立成函数、
在早退判断**之前**无条件调用。

### ③ CMake 产出 `box.cc.o` 而不是 `box.o`（stem 归一）

**根因**：`object_stems` 用 `file_stem()` 只去掉 `.o`，得到 `box.cc`，
而 `find_source(src, "box.cc")` 找的是 `box.cc.c/.cc/.cpp` → 永远失败。

同一根因导致三处连锁失败：
1. `plan_from_compile_db` 里 stem 匹配不上 → units 为空 → 误报"找不到 compile_commands.json"
2. fallback 的 `find_source` 全未命中 → **0 条编译行**
3. `ar rcs cov/*.o` → `No such file or directory` → 4 槽全 skip

**修法**（`coverage_c.rs::normalize_stem`）：剥掉源扩展名。

```rust
fn normalize_stem(stem: &str) -> &str {
    for ext in [".cc", ".cpp", ".cxx", ".c"] {
        if let Some(s) = stem.strip_suffix(ext) { return s; }
    }
    stem
}
```

### ④ `-std=c++20` 喂给 C 驱动（harness 编译全灭）

```
error: invalid argument '-std=c++20' not allowed with 'C'
```

**根因**：`facts.json` 的 `c_std` 描述的是**库**的构建标准（libheif 的 build.sh
写 `"c++20"`），而 harness 是 `.c` 文件、用 `clang`（C 驱动）编译 → 冲突。

**修法**（`c_tool.rs::clang_command`）：克隆 facts，C++ 标准对 C TU 直接置 None。

```rust
let mut facts = facts.clone();
if let Some(std) = facts.c_std.as_deref() {
    if std.starts_with("c++") || std.starts_with("gnu++") { facts.c_std = None; }
}
```

**注意**：`c11` 必须照旧透传（zlib/expat 依赖这条），回归测试双向断言。

### ⑤ harness 自己判自己重复（4 路全灭）

```
WARN 同源码重复槽位 harness=0001 duplicate_of=0001
→ executor: 没有任何可编译的 harness
```

**根因**：`list_harness_ids` 按**文件**收 id，`harness_0001.c` + `harness_0001.cpp`
各 push 一次 "0001"；而 `find_harness_source` 永远先命中 `.c` → 两轮读到
**同一份字节** → 第二个 "0001" 与第一个比 → 判成自己和自己重复 → 槽位隔离。

**修法**：`BTreeSet` 按 id 去重 + `duplicate_harness_bodies` 加自比较短路。

```rust
if first.as_str() != id.as_str() { out.insert(id.clone(), first.clone()); }
```

**同一份 bug 存在两处**：`orchestrator.rs` 和 `campaign_cmd.rs` 各有一个
`list_harness_ids`，必须都改。

### ⑥ UBSan 从未进库（4 轮盲区）

```
nm libheif.a | grep -c __ubsan  →  0
```

**根因链**：
1. `ensure_ubsan_flags` 把 flag **追加到行尾**，而 Builder 写的是
   `SAN_FLAGS="..." -fno-sanitize-recover=all` → 参数跑到**引号外**
2. shell 把引号外的参数当命令 → `set -euo pipefail` 下 **exit 127**
3. 脚本从未跑通 → campaign 复用更早的 ASan-only 库
4. 证据：`libheif.a` 19:35:25 < `build.sh` 19:35:58

**修法**：
```rust
// flags_into_quote：插到闭合引号之前
// ensure_ubsan_flags_changed：改了脚本必须重跑（否则库还是改前的）
// verify_build_artifacts：nm 查 __ubsan/__asan + 产物必须新于脚本
```

**这是本会话反复踩的坑（4 次变体）**，最终形态：
- 插入必须在引号内
- 引号外的**历史残留**必须清掉（且只在"尾巴除 flag 外无内容"时才搬，
  否则会毁掉 `CFLAGS="..." ./configure --prefix=/usr` 这种写法）
- 追加与嵌套判断要区分 `vptr,function` 合体形态

### ⑦ vptr 桩制造 675 个假 artifact

```
harness_0001.c:41:5: runtime error: ...
→ 一轮 675 个 artifact，全部指向同一个位置
```

**根因**：`-fsanitize=undefined` 对 C++ 源默认包含 `vptr` 和 `function`，
它们引用 `__ubsan_vptr_type_cache` / `__ubsan_handle_dynamic_type_cache_miss_abort` /
`__ubsan_handle_function_type_mismatch_v1_abort` —— 这些在
`libclang_rt.ubsan_standalone_cxx` 里，而 harness 只用 C 驱动链接 ASan 运行时。

**因果升级**：harness agent 发现缺符号，**自己写了 weak 桩顶上**，但桩体本身
也被 UBSan 插桩 → 每个输入都报 `runtime error`。

**修法**：库构建时加 `-fno-sanitize=vptr,function`（对 C 库无价值），
并在 `verify_build_artifacts` 里硬校验这两个符号必须为 0。

**最小复现验证**：
```
只关 vptr          → function_type_mismatch: 1（还在）
关 vptr,function   → function_type_mismatch: 0 ✅
```

### ⑧ UBSan 的 exit=1 被判"没崩"（误伤真信号）

```
crashed = !status.success() && status.code() != Some(1);
```

**根因**：`-fno-sanitize-recover=all` 下 **UBSan 的退出码就是 1**，被这条
"排除 harness 自己 exit(1)" 的判据一刀切排除。而且 UBSan 的报错形态
（`<file>:<line>: runtime error:` + `SUMMARY: UndefinedBehaviorSanitizer`）
没有 ASan 的 `==PID==ERROR:` 前缀，两条判据都覆盖不到。

**实测后果**：一个 **6/6 次稳定复现**的 UB 报告（libheif 公开 API
`heif_have_encoder_for_format` 的 invalid enum load）被判 `not_reproduced`，
证据丢进 suspected。**这正是"误伤"**。

**修法**：
```rust
// 退出状态先存，判定推迟到读完 stderr
let crashed = if exit_status.code() == Some(1) {
    sanitizer_evidence(&buf)   // runtime error: / UndefinedBehaviorSanitizer / ASan 各类
} else {
    !exit_status.success()
};
```

---

## 三、设计原则（血泪换来的）

### 1. 可以误报，不能误伤

```
误伤 = 行从账本消失、证据被剥掉、只留一个计数
降级到 needs-triage 可接受，删除不可接受
```

四条不变量：
- **L1 总量守恒**：每个 crash 恰好一行
- **L2 身份守恒**：必带 sha256 + repro_command + anchor
- **L3 单调性**：判据只能改 bucket，不能改行数
- **L4 可见性**：所有 bucket 都在报表里列出

### 2. 判据只换桶、账本永不删行

### 3. 别用"读文本"判断构建是否成功

脚本骗得过眼睛，骗不过 `nm`。

```rust
// verify_build_artifacts：
// ① 有 .a/.so
// ② 产物必须新于 build.sh（防"新脚本+旧库"静默复用）
// ③ nm 查 __ubsan > 0 / __asan > 0 / ubsan_cxx handler == 0
```

### 4. 覆盖率是观测，不该是准入

覆盖率失败时用三级回退：`profile.json` → `coverage_report.md` → `attribution` 的
`edges`。但 edges 与分支数**量纲不同**，必须标记，且不进棘轮基线：

```json
"covered_branches": if is_edges { 0 } else { covered },
"covered_unit":     if is_edges { "edges" } else { "branches" },
"edges_fallback":   if is_edges { Some(covered) } else { None }
```

### 5. 并发共享目录必须加锁

任何"脚本开头 rm -rf"的构建 + 多路并发 = 互删。

---

## 四、当前验证状态（v11，2026-11-20 22:43）

### 构建链路（首次一次通过，无自愈）

```
build.sh        存在
锁标记          1        ✅
引号外残留      0        ✅
vptr,function   1        ✅
__ubsan       608        ✅
__asan       4077        ✅
ubsan_cxx       0        ✅
库 21:52:46 > 脚本 21:52:17  ✅
构建后置校验通过
```

### 轮次

```
r1 完成  complete/bootstrap_round
r2 完成  complete/three_valid_guidances
r3 进行中
```

### 覆盖率（真实数字）

| 轮 | 槽 | 分母内 | 本二进制分支 |
|---|---|---|---|
| r1 | 0003 | **994**/7722 | 1025/7613 |
| r1 | 0004 | 896/7722 | 930/7628 |
| r2 | 0001 | 710/7722 | **1196**/7663 |
| r2 | 0002 | 621/7722 | 1086/7615 |
| r2 | 0003 | 628/7722 | 1072/7628 |
| r2 | 0004 | 669/7722 | **1213**/7667 |

**精英**：`round=1, harness=0003, covered_unit=branches, covered_branches=994,
edges=7638, edges_fallback=null`（量纲干净，无污染）

**累计**：1,820,285 execs，13,058 个语料文件

### 一个"是进步但计分下降"的现象

真实分支覆盖在涨（1025 → 1213），但"分母内"计分在降（994 → 710）。
原因：分母是 r1 三槽的**并集**，r2 的 harness 链进了新对象（分母外），
同时丢掉了 r1 的部分分支（分母内）。**系统在进步，口径把它记成了退步。**

---

## 五、已知的剩余问题（不阻塞，按需处理）

| # | 项 | 严重度 | 说明 |
|---|---|---|---|
| 1 | `zero_guidance_gain` 两连停 | 高 | 多轮演化会在这里收链，且 `retire_dead_directions`（死方向退役）**从未被调用** |
| 2 | 可选特性自动启用 | 高 | 27 个 `WITH_*=OFF`，60 个源文件未编（全部解码器插件）→ 攻击面只有容器解析 |
| 3 | 语料膨胀 | 中 | 13,058 个文件，每片开头全量回放；`FAIO_CORPUS_CAP` 全仓无设置 |
| 4 | 并行度 | 中 | 全局层与 SP 层串行；k_actual 会因"有效方向不足"降到 2 |
| 5 | coverage 硬编码 `harness_{id}.c` | 中 | harness 若写 `.cpp`，覆盖率静默变 null |
| 6 | `cov/lib_lock` 无陈旧锁回收 | 中 | SIGKILL 后每个槽白等 20 分钟 |
| 7 | `max_execs` 死字段 | 低 | 只打日志不生效，测试还断言 None |
| 8 | `sanitizer_evidence` 4 份拷贝 | 低 | 漂移风险 |
| 9 | LLM 预算按边际收益授权 | 中 | 实测 4 轮 6.4M token、0 覆盖增益 |

---

## 六、与主流工具对比（诚实评估）

1 小时 25 分钟、四路，实测：

| 指标 | 我们 | 主流参考 |
|---|---|---|
| 执行速率 | 300-400 exec/s/路（墙钟摊销）；同进程实测 1,500-19,000 exec/s | libFuzzer+ASan 5K-50K |
| 分支覆盖 | ~16%（1229/7676） | 取决于目标 |
| 漏洞发现 | **0** | OSS-Fuzz 多年，多个 CVE |
| harness 自动化 | ✅ **独有** | 需要人写 |

**最大差距**：没链接任何解码器，等于在 fuzz 一个"没有解码器的 HEIF 解析器"。

---

## 七、如何操作

### 启动

```bash
cd /home/wlk/fuzz-all-in-one
bash bench/heif_run.sh          # 脚本里 B= 指定 base 目录
```

### 关键环境变量

| 变量 | 作用 |
|---|---|
| `FAIO_GLOBAL_FORK` | 全局层 fork 数（默认按核数/内存自适应） |
| `FAIO_RATCHET_METRIC` | `covered`（默认）/ `edges` |
| `FAIO_CORPUS_CAP` | 语料上限（**当前未设**） |
| `FAIO_CRASH_CONFIRM_TRIES` | 崩溃确认重放次数（默认 3） |
| `FAIO_REPAIR_TIMEOUT_SECS` | repair 墙钟预算 |

### 判定"跑通了"的 6 条

```bash
B=/home/wlk/runs/libheif-v11
grep -c 'FAIO_BUILD_LOCK' $B/src/build/build.sh          # 期望 1
nm $B/src/build/libheif.a | grep -c __ubsan            # 期望 >0
nm $B/src/build/libheif.a | grep -cE 'function_type_mismatch|dynamic_type_cache'  # 期望 0
ls $B/r1/fuzzers/*/coverage/profile.json | wc -l       # 期望 >0
cat $B/r1/coverage/attempt.json                        # 期望 status=ok
ls $B/r1/elite_skipped.json                            # 期望不存在
```

### 产物位置

```
<base>/
  rN/
    round_verdict.json        # 轮次判定
    campaign_round_complete.json
    attribution.md            # 每槽 execs/edges/corpus
    coverage/attempt.json     # guidance 产出情况
    findings.md               # 账本 headline
    crash_reports/*_triage.md # 崩溃归因
    fuzzers/fuzzer_XXXX/
      crashes/                # libFuzzer artifact + suspected_crashes.json
      coverage/coverage_report.md
  src/build/
    build.sh                  # 库构建脚本
    facts.json                # 编译/链接参数
    compile_commands.json     # 逐 TU 真实命令行
    libheif.a                 # 插桩库
    fuzz_XXXX                 # harness 二进制
  elite.json                  # 精英（含 covered_unit）
```

---

## 八、给下一个对话的建议

### 最该做的三件事

1. **装 libde265 并启用解码器** —— 现在等于只 fuzz 容器解析，
   libheif 的 CVE 大多在解码器里。这是攻击面 ×2-3 的事，
   但需要判断是否算"通用改动"（用户明确要求不做目标特化）。
2. **接上 `retire_dead_directions`** —— 死方向永不退役导致同一个靶点
   反复投入、零增益两连停收链。
3. **控制语料膨胀** —— 13,058 个文件，每片全量回放吃掉约 21% 的分片时长。

### 千万别做的事

1. **不要对运行中的 base 跑 build.sh** —— 会删掉它的库（我犯过）
2. **不要手工改 `runs/*/src/build/*`** —— 那是 campaign 的工作区
3. **不要在 `git status` 有未提交改动时启动** —— 会把半写状态编进二进制
4. **不要只删 `.a`** —— 不会触发重建（`lib_exists=false` 跳过校验），
   会导致 K 路全部链接失败。逃生口是删 `build/build.sh`

### 验证改动的方法

**用 `/tmp` 隔离副本，不要碰运行中的目录**：

```bash
rsync -a --exclude 'build' /home/wlk/runs/libheif-v11/src/ /tmp/vtest/
# 然后在那里跑 build.sh，用 nm 检查符号
```

这样零 LLM 成本就能验证构建类改动。

---

## 九、本轮提交历史

```
500191f feat: C/C++ fuzzing 全链路加固（2026-11-18 ~ 11-20）
e6c7486 fix(coverage): 修 E2BIG、量纲污染、build.sh 并发互删
2a91917 fix(coverage): （flock 可达性）
a778fdf fix(build): flock 覆盖 Builder 成功后的早退路径
2fdf64c fix(coverage): 修 stem 归一（CMake 产出 box.cc.o 不是 box.o）
f0774d8 fix(coverage): 拆开两种 None 的 warn；LLM 结构性错误不再盲重试
51c159f fix(harness): C++ 标准不再喂给 C TU；harness id 按 id 去重
75193b3 fix(harness): 补齐同类 bug 的第二份实现 + 回归测试
7b5beaa fix(crash): UBSan 的 exit=1 不再被当成"没崩"（误伤）
a8cc713 fix(build): 关掉 vptr 检查，消掉 675 个假 artifact
7ee4c9a fix(build): vptr flag 进引号；构建校验改成硬失败
44bdb2e fix(build): 关 function 检查、容忍对象撞名、补齐系统库
478e2ea fix(build): 三位评审指出的 P1 阻塞项（早退门漏 vptr/function）
073cc63 fix(build): 校验失败先重建一次再判；三种脚本改写合并触发重跑
0523d33 fix(build): 清掉引号外的残留 flag；纠正提到校验之前
6717941 fix(build): 搬 flag 加"尾巴只剩 flag"条件，不毁命令行参数/注释
a717331 fix(build): 自愈重建后重算 ready，避免白派 Builder（省钱）
109a0b9 chore: 修正文件权限位（文档去 x、脚本加 x）
```

**测试**：649 项全绿（faio-core 49 / faio-agents 413 / faio-exec 55 / faio-cli 132）

---

## 十、一句话总结

**这个会话做的事**：把一个"每轮都会在某个环节全灭"的系统，修成能稳定跑通
多轮的系统。9 次跑批失败、8 个连环 bug、4 次同一类引号错误，最终在 v11
全新 base 上一次通过，r1/r2 都判 `complete`，覆盖率稳定产出
guidance，精英量纲干净。

**还没做的事**：真正挖到漏洞。当前攻击面只有容器解析，且多轮演化会在
零增益两连停处收链。下一步的关键不是修 bug，而是**扩大攻击面**
（解码器）和**让方向池能退役死方向**。
