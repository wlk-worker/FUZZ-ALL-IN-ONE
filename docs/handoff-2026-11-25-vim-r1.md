# 交接：vim 轮次阻断（2026-11-25 晚）与待决方案

> 读者：压缩后的续跑上下文。**只读事实，不含猜测**；每条都能用文末命令复现。
> 仓库 `/home/wlk/fuzz-all-in-one`，HEAD `335ae2d`，WSL Ubuntu-22.04，32 核 / 15 GB。
> 二进制 `target/release/faio`（16:58 构建）。**当前没有任何 campaign 在跑。**
> 本文经两个专家（Software Architect / Code Reviewer）复核，修正了初稿两处事实错误（见 §3.1 与 §4 的勘误）。

## 0. 一句话

新目标 vim 的 r1 被手动停掉。真正的阻断链不是"harness 写不出来"，而是：**Builder 产出的 `libvim.a` 里混进了 5 个测试/入口成员，与另外 4 个成员重复定义 2,490 个强符号**（`main` 在归档里是**弱符号 W**），于是 3/4 路 harness 链接失败；唯一活下来的那路绕开库、直接 `#include` libvterm 的 `.c`，**实际 fuzz 的是 vendored 的 libvterm**。本该拦住坏库的 `probe_link` **从未被调用**；`__ubsan` 符号数 = 0（库只有 ASan），而这条断言**早就存在并返回 Err**，只是 4 个调用点把它降级成了 WARN。

## 1. 今天已经落地的改动（勿重复做）

| commit | 内容 |
|---|---|
| `9dc9e89` | 注释与实现对齐（11 文件，164 行，纯注释） |
| `10f9d20` | P0-1 argv arity 状态机 / P0-2 方向口径改包含度 / P0-3 `seed_elite` 单点决定提示词 / P1-1 归属判据 / P1-2 覆盖率补齐 db 漏掉的 TU / guard 改名宏方向 / marker 指纹含编译参数 |
| `335ae2d` | `faio-agents/src/env_guard.rs`（前缀四分类 + 权限分类 + `env_guard.jsonl`）；`c_tool` 的 `-L` 兜底改"先判来源再补"，外来前缀拒绝；`build_command` 用 `env -u` 清宿主前缀变量；`EnvBlocked` → 退出码 3；`env_digest` 进轮标记，续跑要求"源码 + 环境"都一致 |

测试基线：**935 passed / 0 failed**。

## 2. vim r1 现场（17:17 启动，17:47 停止）

| 项 | 值 |
|---|---|
| 目标 | `/home/wlk/targets/vim` @ `b841f48`（`--depth 1`，121 MB，202 个 `.c`） |
| 运行目录 | `/home/wlk/runs/vim-1`（未完成轮，无 `round_verdict.json` / `campaign_round_complete.json`） |
| 构建 | `build.sh` 12 KB + `facts.json` 3.9 KB（17:28）；`build/` 150 个 `.o` + `libvim.a` 76 MB |
| harness | 4 份源码；**只有 `0004` 过 gate**（`structural_ok`） |
| 扇出 | 日志原文：`已扇出 4 路 harness：正常退出 1 / 未完成 7`（8 次尝试 = 4 slot + 4 重试） |
| 执行 | **k=1**、`fork=8`、`per_lane_budget_mb=10446`、`fork_plan=[8]` |
| fuzz | slice 0 跑 8 分钟：**1,151,039 次执行**、`cov 4383`、`ft 30466`、`exec/s 1508`、`rss 457 Mb` |
| 产物 | corpus 4,358；**崩溃 0**；无 coverage 报告（切片未完成） |
| token | Builder **609,441**（>600k `max_token_len` → **被 token 上限打断**）；四路 harness 376,464 / 348,080 / 420,677+331,519 / 160,881 ≈ 1.5 M，只有 160 k 产出可用 harness（且打偏） |

## 3. 阻断链（每条都有命令）

### 3.1 【勘误】归档里 `main` 是**弱符号**，真正的病是 2,490 个重复强符号

```
$ nm -A --defined-only build/libvim.a | grep -E ' [TW] main$'
json_test.o: W main   kword_test.o: W main   main.o: W main
memfile_test.o: W main   message_test.o: W main
强 T main 数: 0      弱 W main 出现: 5
```

按"强符号出现在 ≥2 个成员"统计（`T/D/B/R/S/C/G/V`，排除 `W`）：

```
归档成员数 144
重复强符号数 2490
  Columns / EVALARG_EVALUATE / IObuff / Insstart / KeyStuffed / KeyTyped / LineOffset …
  各出现在 5 个成员（json_test.o、kword_test.o、main.o、memfile_test.o、message_test.o）
```

成因：`build.sh` 第 88 行 `find "$VIMSRC/objects" -name '*.o'` 收全部对象，第 148–168 行逐个收成 `build/<stem>.o`，第 255 行 `ar rcs libvim.a $(ls *.o)` 全打包；vim 的 Makefile 会把 `*_test.c` 与测试辅助一起编成 `.o`。

⇒ **判据不能写"归档里有 `T main`"**（对这份归档会误判"没问题"）。有效判据是"同一**强**符号出现在 ≥2 个成员"。

### 3.2 归档在校验之后被替换过（体检结论必须绑定产物指纹）

`libvim.a` mtime **17:32:15**，晚于 `verify_build_artifacts` 的 17:28:43；`ar tv` 里 `main.o` 成员 1,460,864 B，而当前 `build/main.o` 是 1,460,432 B。两路 harness 的 transcript 里确有 `bash build/build.sh`。⇒ **任何"一次性体检"的结论都会过期，必须记 `<归档内容 hash, 判定>` 并在链接点复用**。

### 3.3 唯一活下来的 harness 绕开了库

`r1/harnesses/harness_0004.c:4-6` 原话：

> The shipped libvim.a cannot be linked (it contains json_test.o, which defines main() and duplicates json.o symbols), so the libvterm sources are brought into this translation unit directly.

它 `#include` 了 `src/libvterm/src/{vterm,parser,state,screen,pen,unicode}.c`。**这轮实际 fuzz 的是 libvterm（vendored）**。

### 3.4 `probe_link` 不是"判据失灵"，是**从未被调用**

- `grep -rn probe_link crates/`：只有定义 `c_tool.rs:939` 与唯一调用点 `c_tool.rs:900`，后者位于 `BuildScriptTool::invoke`——**只有在 Builder 主动调用 `run_and_check_build_script` 时才执行**。
- vim 的 Builder transcript：`工具调用: [('bash', 23), ('write_file', 1)]`，`outcome = token 上限打断（609441）`，**0 次该工具**。
- 编排层的确定性构建路径（`orchestrator.rs:4732 → 4808 → 5211`）**从不调用**它，只有 `tracing::warn!`。
- 反向验证：按 `c_tool.rs:953-966` 的命令形状手跑一次探测 → **9,411 条 `multiple definition` + 20 条 `undefined reference`**，非 0 退出。若真跑过，绝不可能静默通过。

### 3.5 探测失败也会被误归因、并可能写坏 facts（两个次生缺陷）

- `c_tool.rs:994` 用 `out.render()` 取 stderr，而 `tool.rs` 只保留**前 225 行**；vim 的失败输出 **9,705 行**，`undefined reference` 在第 9,670 行 → `undefined_symbols()` 返回空 → 落到 `c_tool.rs:1042` 的文案"**构建脚本漏编了某些源文件**"（错因）。
- 若未截断，`c_tool.rs:999` 的 `append_link_flags` 会在**探测失败**时把新 `-l` 写回 `facts.json`——失败产生持久副作用。

### 3.6 UBSan：断言早就有，是调用点把它降级了

- 硬断言在 `orchestrator.rs:2189-2200` 与 `2234-2238`（`count_defined_symbol` 数 `U` 行），都 `return Err`。
- 但 5 个调用点里只有入口门 `orchestrator.rs:5063-5077` 是硬失败；`5097 / 5127 / 5211 / 5225` 一律 `tracing::warn!`。vim 命中的正是 **5211**（日志 09:28:43 原文）。
- **重编是 no-op**：`17:28:42.538` 判定要重编 → `17:28:43.237` 报"重编成功"（**0.7 秒**）→ `17:28:43.258` 仍无 `__ubsan`。原因：`build.sh:44` 在 `auto/config.mk` 存在时**跳过 configure**，编译参数固在 `src/auto/config.mk:22`（只有 `-fsanitize=fuzzer-no-link,address`），而 `ensure_ubsan_flags` 只改 `build.sh` 里的 `SAN_FLAGS` 字面量。
- 实测：`nm libvim.a | grep -c __ubsan` = **0**，`__asan` = 4593。

### 3.7 `verify_build_artifacts` 校验的归档 ≠ `facts.libs` 链接的归档（现网已发生）

`orchestrator.rs:2122/2154-2186` 自己递归 `build/` + `bin/`，按 `(mtime,size)` 取最新最大；而 harness 链接用 `facts.libs`。gpac-v1 实测：

| 文件 | 大小 | mtime | `__ubsan` | `__asan` |
|---|---|---|---|---|
| `build/libgpac_static.a`（**facts.libs 指向它**） | 137 MB | 11-23 17:12 | **0** | 9,949 |
| `bin/gcc/libgpac_static.a`（**verify 会选它**） | 347 MB | 11-24 12:09 | **1,285** | 10,124 |

⇒ 门禁 PASS，但 harness 链的是**没有 UBSan** 的那份。这就是"静默错"的完整形态。

## 4. 待决方案（专家一致，按依赖排序）

**P0-1 归档自洽性体检（判定层 + 自愈层）**
- 判据（符号级、绑定无关）：① 同一**强**全局符号出现在 ≥2 个成员 → `dup_symbol`；② 自带进程入口的探针 TU 与全量成员链接失败且为多重定义 → `dup_entry`；③ 被引用符号必须有定义（保留现有完备性判据，但**与 ①② 分开归因**）。
- 挂点：`ensure_library_build_inner` 的**唯一出口**（不是 Builder 工具，否则 vim 这种不调工具的场景照旧漏）。
- 自愈：对定义"自持入口符号"的成员做 `objcopy --redefine-sym/--weaken-symbol`，保留其余导出，然后**重探**；通过才允许 fuzz。**不要整成员剔除**——`vim_main2` 同样在这 5 个成员里，剔除会删掉 harness 唯一想要的入口。
- 结论落盘：`<归档内容 hash, 判定>`，链接点复用；指纹变则重探。

**P0-2 UBSan 硬失败 + 校验对象对齐 + 重编前先判"有无可能"**
- 把 `5097/5127/5211/5225` 改成与 `5063-5077` 同策略：重编一次 → 仍失败 → `Err`（写 `build_failed:` verdict，`marker_eligible=false`）。
- `verify_build_artifacts` 的 primary 改成 `facts.libs`（当前会选到另一份归档）。
- 重编前后取 `(size, mtime, hash)`：hash 不变 ⇒ 重编无效 ⇒ 直接 Err，不消耗 driver retry；错误文案要指出"参数被 configure 产物缓存"还是"参数没进编译命令"，不提目标名、不给"删 build/*.o"这种错修法。

**P1-3 链接失败分类 + 不截断**
- 机器解析改用 `stderr_raw()`（`tool.rs` 里已有"解析不复用展示截断"的先例），把 `multiple definition` / `undefined reference` / `cannot find -l` 分开；`dup_*` 类**不得**触发 `append_link_flags`。

**P1-4 harness 链接失败给分类**
- `compile_and_check_harness` 返回 `dup_symbol / dup_entry / undefined_symbol / lib_missing`，让 agent 一次对症（0001 花了 376 k token / 43 条消息在猜）。

**单开一条（本次附带发现）**
- `c_tool.rs:880` 的 `asan_symbols_in_binary: 1` 是**写死常量**，注释写"由链接参数保证"——它让"插桩证明"里最贵的一半永远为绿。

**估算**：P0-1 约 90 min、P0-2 约 70 min、P1-3 约 40 min、P1-4 约 40 min、测试约 60 min → 合计 **≈300 agent-minutes**。

**影响面（要先说清）**
- 现有 935 个测试对这几段**零覆盖**（`grep verify_build_artifacts` 只命中 orchestrator 自身），所以"不会挂"的同时也意味着"没有保护"，必须新增测试。
- `vim-1` 会被判死——它本来就已经死（下一轮开头 `5063` 会重编→仍无 `__ubsan`→Err）；硬失败只是把死亡点提前，省下 1.5 M token。
- `gpac-v1` 在"校验对象对齐"后会暴露"链的是无 UBSan 那份"；`gpac-v2` 不受影响。

## 5. 复现与排障命令

```bash
# 归档体检（重复强符号 / 弱入口）
nm -A --defined-only /home/wlk/runs/vim-1/src/build/libvim.a | grep -E ' [TW] main$'
python3 - <<'PY'
import subprocess, collections, re
lib="/home/wlk/runs/vim-1/src/build/libvim.a"
out=subprocess.run(["nm","-A","--defined-only",lib],capture_output=True,text=True).stdout
sym=collections.defaultdict(set)
for line in out.splitlines():
    m=re.match(r"^(.*?):([^:]+):([0-9a-fA-F]+)\s+([A-Za-z])\s+(\S+)$",line)
    if not m: continue
    member,typ,name=m.group(2),m.group(4),m.group(5)
    if typ in "TDBRSCGV": sym[name].add(member)
print("重复强符号:", sum(1 for v in sym.values() if len(v)>=2))
PY
# 两份归档的 UBSan 差异
for f in /home/wlk/runs/gpac-v1/src/build/libgpac_static.a /home/wlk/runs/gpac-v1/src/bin/gcc/libgpac_static.a; do
  echo "$f ubsan=$(nm $f 2>/dev/null | grep -c __ubsan)"; done
# 全部测试（分包跑）
wsl -d Ubuntu-22.04 -- bash /mnt/c/Users/Lenovo/AppData/Local/Temp/run_tests3.sh
```

**本机操作约定（踩过的坑）**
- 仓库在 WSL；`pwsh` 里传 `bash -lc '...'` 时**不要**混用 `|` 和 `"`；复杂命令写成脚本再 `bash 脚本`。
- 不要 `rm -rf` 仓库外目录（安全网会拦）；停 campaign 用 TERM 再 KILL，并清理 `base/.faio.lock`。
- campaign 自调用用 `<base>/.run/faio` 快照；换二进制只需重启 campaign。

## 6. 代码位置索引

| 位置 | 作用 |
|---|---|
| `crates/faio-agents/src/c_tool.rs:939` | `probe_link`（whole-archive 完整性探测，唯一调用点 `:900`，本次未调用） |
| `crates/faio-agents/src/c_tool.rs:994-1047` | 探测失败分支（截断 + 误归因 + 可能写 facts） |
| `crates/faio-agents/src/c_tool.rs:31-47` | `collect_libs`：只按扩展名收 `build/` 顶层 `.a` |
| `crates/faio-agents/src/c_tool.rs:880` | `asan_symbols_in_binary: 1` 写死常量 |
| `crates/faio-agents/src/orchestrator.rs:2038-2073` | `count_defined_symbol`（数 `U` 行） |
| `crates/faio-agents/src/orchestrator.rs:2189-2238` | `__ubsan` 硬断言（已存在） |
| `crates/faio-agents/src/orchestrator.rs:2122-2186` | `verify_build_artifacts`（按 mtime/size 自选归档） |
| `crates/faio-agents/src/orchestrator.rs:5063-5077` / `5097` / `5127` / `5211` / `5225` | 同一断言的两类调用点（硬失败 vs WARN） |
| `crates/faio-agents/src/orchestrator.rs:4732` / `4808` | `ensure_library_build`（唯一出口）/ `run_build_script_healing` |
| `crates/faio-agents/src/orchestrator.rs:7091-7108` | "产物齐全按成功计入"（计数层修复，与本次无关） |
| `crates/faio-agents/src/build_heal.rs:663` | `library_artifact_ok`（只看 `bin/*/lib*.a` + 首成员 san 符号） |
| `crates/faio-agents/src/build_heal.rs:197` | `build_command`（`env -u` 清洗） |
| `crates/faio-cli/src/campaign_driver.rs` | 轮循环 / marker / `env_digest` / `EnvBlocked` 停机 |
| `crates/faio-agents/src/env_guard.rs` | 前缀四分类 / 权限分类 / `env_guard.jsonl` |

## 7. 当前状态

- **没有进程在跑**；`vim-1` 保留原样（"坏库导致 3/4 路链接失败"的样本）。
- 未提交改动：无（工作区干净，HEAD `335ae2d`）。
- 下一步：等用户批准 §4 之后才动代码；未批准前不要改 `c_tool` / `build_heal` / `orchestrator`。
