# 实验台账

> 每次改动记一行：改了什么 / 用哪个目标验证 / 覆盖与 execs / 结论。

| 日期 | 改动 | 目标 | 结果 | 结论 |
|---|---|---|---|---|
| 11-15 | callable：递归 depth≤1 + nm 交集 | libwebp | API 面 9 → **279** | ✅ harness 从 sharpyuv 转向 WebPDecode |
| 11-15 | 删掉 large_note 里 `SharpYuv*→WebPDecode*` 硬编码 | - | - | ✅ 库专属 hack 清零 |
| 11-15 | 阈值 8 → 24 + `api_surface:thin` 告警 | libwebp | - | ✅ 9 个名字不再污染 keep |
| 11-15 | seed_extra（内容寻址 / 1MB / state 元数据） | - | - | ✅ 机制可用 |
| 11-15 | 入口推荐（entry_score 词级匹配） | lcms2 | - | ✅ `cmsOpenProfileFromMem` 进候选 |
| 11-15 | 规则 7：data 必须真的进库 | lcms2 | 5.9% | ✅ 从 tone curve 转向 ICC 解析器 |
| 11-15 | 规则 8/9：tty 入口 / 先初始化 | readline | - | ✅ 减少 tty 类失败 |
| 11-16 | `plateau_unreached` 不再算失败 | libwebp | 1511 → 1515 | ✅ 链不再第 3 轮就停 |
| 11-16 | slot0 按 label 判精英 | json-c/webp | - | ✅ measured_variants 0 → 2 |
| 11-16 | 精英阈值 200 → 1000（可配） | libwebp | 1397 → **1511** | ✅ 269 行精英回到补丁路径 |
| 11-16 | 精英排序 covered 优先（+ speed + brevity） | libwebp | - | ✅ 不再被 novelty 骗；Rank 单测 |
| 11-16 | skip_attempted 空集 bug | libwebp | - | ✅ K 从 1 恢复 2 |
| 11-16 | merge 超时杀整组 + 读取兜底 | readline | - | ✅ 修掉两次"卡死"的真凶 |
| 11-16 | 种子验收 120s 总预算 | readline | - | ✅ 106 分钟 → 2 分钟 |
| 11-16 | 超时退出按统计记账 | readline | - | ✅ 168 万次执行不再被一次超时作废 |
| 11-16 | **崩溃证据优先记账** | bench D1 | 1685 个 artifact 不再被丢 | ✅ 非零退出也算 Measured |
| 11-16 | smoke 容忍慢输入 | readline | - | ✅ 不再因单个 timeout 隔离整路 |
| 11-16 | UAF 归属：释放点在 harness → 判可疑 | readline | - | ✅ 挡住 1 个假阳性 |
| 11-16 | 心跳临时文件唯一化 | readline | - | ✅ 修掉驱动误杀整轮 |
| 11-16 | Builder 前后自动重跑 build.sh 补 facts.json | readline/bench | - | ✅ 三次复现的坑 |
| 11-16 | 剪枝：饱和触发 + LLM 选族 + banked（7 项） | libwebp | 1515→1412(banked 103) | ⚠️ 删除与记账正确，吞吐没变（mux 不是瓶颈） |
| 11-16 | ASan 锚点改用首个库帧 | bench | `webp_dec.c:322` | ✅ 不再只有一行 ERROR 文本 |
| 11-16 | C 库版本号提取（configure.ac/CMake/meson/git） | bench | 1.6.0 | ✅ confirmed 不再因"版本 unknown"被降级 |
| 11-16 | 基准：注入缺陷 + 触发种子 + 入口钉死 | libwebp | **确定 1 条** | ✅ **端到端全线打通** |
| 11-16 | triage 跳过运行时帧（nptl/assert/libc） | CVE 1.3.1 | 锚点不再指 libc | ✅ 假"库漏洞"不再产生 |
| 11-16 | 插桩自检修正（nm -u / grep -c） | CVE 1.3.1 | 构建可完成 | ✅ 两个 shell 陷阱 |
| 11-16 | **① 边际贡献 unique** | lcms2 | - | ✅ 提供淘汰依据（5 单测） |
| 11-16 | **② 精英池 m=3（state/pool.json）** | lcms2/json-c | 血脉可切换、老成员复活 | ✅ **多血脉共存**（9 单测） |
| 11-16 | **③ 同质过滤（按增量判重复）** | lcms2 | R2 剔掉 1 个零增量变体 | ✅ 准入前止损（4 单测） |
| 11-16 | **④ 探索路（文件级判据）** | lcms2 | 最后一槽必须打新文件 | ✅ 族级→文件级 |
| 11-16 | **⑤ 密度反馈（边/行）** | lcms2 | 0.49 → 0.73 边/行 | ✅ 集成在写 harness 那一步 |
| 11-16 | 母体轮换平手裁决 | lcms2 R7 | 选了独享 16% 而非 40% | ✅ 改为取更独特的 |

## 里程碑 1：基准 D1 的完整证据链

```
注入 DEFECT（RIFF+0xFFFF 才触发）
 → 触发种子 examples/zz_bench_trigger.webp（收割器自动收）
 → 要求入口 WebPDecode/WebPDemux（FAIO_REQUIRED_ENTRIES 钉死）
 → fuzz 产出 72 个 crash
 → triage: library-bug，锚点 src/dec/webp_dec.c:322
 → findings/r1-0001.json: confirmed / sanitizer / 91B 输入 / 3 次确定性重放
 → findings-report.md: 确定 1 条（webp-bench 1.6.0）
```

对照组（无注入）：0 假阳性。

## 里程碑 2：同质化的定量证据（35 个 run 横截面）

两路 harness 的 API 集合 Jaccard **随轮数单调上升**：

| 目标 | r1 | r2 | r3 | r5 | r6 | r7 | r9 |
|---|---|---|---|---|---|---|---|
| json-c | 0.42 | - | 0.59 | 0.72 | 0.93 | 0.82 | - |
| libwebp | - | 0.45 | 0.03 | - | 0.90 | 0.91 | 0.79 |
| lcms2 | 0.02 | 0.64 | 0.62 | - | - | - | - |

**结论**：同质化是"轮数"的函数，不是偶发——单精英 + guidance 只指向已覆盖区，形成收窄正反馈。
这张表就是里程碑 3 那四项改动的立项依据。

## 里程碑 3：lcms2 上的 A/B（池 + 过滤 + 阈值 + 密度反馈）

```
旧代码 3 轮：  245 / 4845 =  5.1%
新代码 8 轮：  778 / 4845 = 16.1%   （+217%，3.2 倍）

逐轮并集：245 → 284 → 301 → 371 → 399 → 769 → 778
```

**两次阶跃的原因不同**：

| 阶跃 | 触发 | 数据 |
|---|---|---|
| 284 → 371（淘汰后） | 池淘汰副本（3→2→1） | R5 单轮 +70 |
| 399 → 689（密度反馈后） | 加入"边/行"反馈 | 密度 0.49 → 0.73（+49%） |

**结论**：留对的血脉 + 提高每行效率，两者都要。

附带验证：
- R2 同质过滤真实触发（剔除零增量变体，省一轮 600s fuzz）
- R7 发现母体轮换平手裁决取错（选独享 16% 而非 40%），已修

| 11-17 | **头文件解析丢换行** | harfbuzz | API 面 **110 → 580** | ✅ 返回类型与函数名粘连，影响所有多行声明的 C 库 |
| 11-17 | `find_source` 深度 2 → 6 | harfbuzz | VARC.cc 不再被跳过 | ✅ 深层目录 TU 能参与覆盖率构建 |
| 11-17 | `FAIO_COV_CFLAGS` 逃生开关 | harfbuzz | C++ 隐藏符号链接成功 | ✅ `-DHB_INTERNAL=` |
| 11-17 | `FAIO_GLOBAL_FORK` 可配 | harfbuzz | 假 crash 3911 → 0 | ✅ fork=2 |
| 11-17 | `FAIO_COVERAGE_TIMEOUT_SECS` | harfbuzz | 99MB 库插桩不再超时 | ✅ |
| 11-18 | **探索槽 10 处 blocker 修复** | harfbuzz | 决策从"空转"变"读到真实数据" | ✅ 干跑验证 slots=2/uncovered=2 |
| 11-18 | `from_triage` 不丢弃 Flaky/Unclassified | - | 记疑似 + `-flaky` 标记 | ✅ 宁可错杀不放过 |
| 11-18 | `Replay::crashed` 排除 124/126/127/137 | - | 基础设施失败不再冒充确定性崩溃 | ✅ |
| 11-18 | **UBSan**（+ `-fno-sanitize-recover=all`） | harfbuzz v2 | `__ubsan` 符号 493 | ✅ 覆盖整数溢出/移位/除零 |
| 11-18 | `ensure_ubsan_flags` 确定性校正 build.sh | harfbuzz v2 | Builder 不照抄也能生效 | ✅ |
| 11-18 | 契约断言标 `contract-assert` | - | 不再当"确定漏洞" | ✅ |
| 11-18 | timeout/oom → `resource_artifacts.json` | - | 资源类证据不再静默丢 | ✅ |
| 11-18 | guidance 阈值随 k 走 | harfbuzz v2 | 原写死 3 → k=2 时每轮 degraded | ✅ 修掉 v2 卡 R1 的根因 |

## 里程碑 4：harfbuzz 12 轮基线（旧代码，仅 ASan）

```
r1-r12，覆盖 1673/14226 = 11.8%
真漏洞 0
假 crash 3911（fork 子进程启动即死，FAIO_GLOBAL_FORK=2 后归零）
收敛：6 片仍 improving（预算不足，非收敛）
密度反馈：0.49 → 0.73 边/行（lcms2 上验证）
```

## 里程碑 5：v2 对照实验（进行中）

```
base       /home/wlk/runs/harfbuzz-v2（全新，无历史）
差异       ASan+UBSan / API 面 580 / 探索决策接通 / Flaky 入账 /
          契约断言降级 / timeout-oom 记录 / 报告改名
构建验证   __ubsan 符号 493 ✓  api_surface names=580 ✓
状态       R1 未完成（guidance 阈值 bug，已修，待重跑）
```

## 当前已知短板

1. **吞吐**：webp 精英 26 exec/s。fuzz 预算单位是"秒"——同样 600s，webp 1.5 万次执行 vs readline 870 万次（580 倍差），预算口径应变 execs。
2. **`--fuzz-secs` 语义**：它是**每片**上限（实际总时长 = fuzz-secs × slices），收敛判据靠 `rate_flat>=2` / 零新边 3 片提前停。
3. **harness 质量**：从 5.1% 提到 16.1%，但密度仍 0.73 边/行（webp 是 3.99）。深度还差 5 倍，公式是"深调用链"而不是"多 API"。
4. **`runner::tests::timeout_reaps_child_process`**：cargo 下会挂（单独跑 0.82s 通过），环境差异。
5. **CVE-2023-4863 未复现**：无提示跑 2 轮，7 个 crash 全是 mux 的 NIL_TAG 断言（低危），未到 VP8L huffman。入口选择仍是瓶颈。
6. **未做**：6-8 小时无人值守 soak。
