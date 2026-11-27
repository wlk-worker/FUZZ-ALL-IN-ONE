> ⚠️ **本文档已过期（2026-11-18，harfbuzz v2 时代）。**
> 当前交接请看 **[HANDOFF-2026-11-21.md](HANDOFF-2026-11-21.md)**（libheif v1.23.7）；
> 项目全貌看 **[PROJECT-REPORT-2026-11-20.md](PROJECT-REPORT-2026-11-20.md)**。
> 本文仅作历史存档，其中的 base 路径与计划任务均已失效。

---

# 交接：harfbuzz v2 测试（2026-11-18 止）

## 明天要做的唯一一件事

```bash
wsl -d Ubuntu-22.04
cd /home/wlk/fuzz-all-in-one
nohup setsid bash bench/hb_v2.sh > /dev/null 2>&1 < /dev/null &
```

它会跑 `/home/wlk/runs/harfbuzz-v2`（全新 base，R1-R12）。

## 关键状态

| 项 | 值 |
|---|---|
| v2 base | `/home/wlk/runs/harfbuzz-v2`（R1 未完成，会重跑） |
| 构建 | 已带 UBSan（`__ubsan` 符号 493 个）+ API 面 580 |
| 旧 base（对照） | `/home/wlk/runs/harfbuzz`：**r10 是最后一轮完成的**，覆盖 **1691/14226 = 11.9%**，0 漏洞 |
| 计划任务 | `harfbuzz-fuzz` 已禁用（指向旧 base，勿用） |

## 对照基线（旧 base 的真实数据，务必用这个比）

**覆盖趋势：r9 → r10 是 +0，已经平台期**

```
r4 1484  r5 1538  r6 1620  r7 1649  r8 1673  r9 1691  r10 1691(+0)
```

**模块空白（r10）——这正是新机制该去的地方**

```
src/graph              0/1508   (0.0%)   ← 完全没碰
src/OT/name            0/119    (0.0%)   ← 完全没碰
src/OT/Layout/Common   42/2571  (1.6%)
src/OT/Var/VARC        16/291   (5.5%)
src/OT/Layout/GSUB     83/956   (8.7%)
（最好：src/OT/glyf 139/433 = 32.1%）
```

**单文件空白最大**

```
src/hb-serialize.hh    0/3719   ← subsetter 序列化层，一条没走到
src/hb-vector.hh       257/4651
src/hb-algs.hh         119/3021
```

**r10 的成功槽位**：execs=27189，新增语料=2142
（语料在涨、覆盖不动 = 同一条路径反复变异，不是探索不足）

## v2 的构建方式（注意）

`build.sh` 是**就地改的**（在 Builder 产出后补 `,undefined` 并删 facts.json 只重跑脚本），
没有让 Builder 重跑。现在代码里有 `ensure_ubsan_flags()` 做确定性校正，
以后新目标不会再出现这个问题。

## 今天修掉的（v2 与旧 base 的差异）

**探索/进化链（10 项 blocker）**
```
B1 池路径 → 战役根              B2 覆盖报告 → fuzzers/*/coverage/
B3 探索槽不预置精英/不带 append   B4 drop_id 真正执行
H1 module 键对齐报告             H2 growth 改 Option（未知≠慢）
H3 worth 的 || → &&              H4 池身份 → (round, id)
H5 准入用真实探索槽 id           H6 准入判据 = 提示词判据
```

**判定与漏报（专家清单）**
```
· from_triage 不再丢弃 Flaky/Unclassified（记疑似，标 -flaky）
· Replay::crashed 排除 124/126/127/137（基础设施失败）
· 加 UBSan：-fsanitize=...,undefined -fno-sanitize-recover=all
· 契约断言标 contract-assert（不进"确定"）
· timeout/oom → resource_artifacts.json（不再静默丢）
· 报告改名：「已确认的内存安全缺陷（E0/E1，可达性与影响未证）」
· ensure_ubsan_flags：确定性校正 build.sh（不依赖 Builder 照抄）
· guidance 阈值随 k 走（原来写死 3，k=2 时每轮 degraded）
```

## 明天要看的三件事

```
① R1 是否能正常标记完成（之前被 guidance<3 卡住，已改成随 k）
② fixed-denominator 覆盖：与旧 base 的 r1 对比（旧 base r1 = 840/14226）
   更重要的对比点：旧 base 到 r10 就 +0 了；v2 能不能在 r2/r3 就
   出现「探索决策：换入口 → src/graph」并把它从 0 拉起来
③ 是否出现新的证据类型
   · UBSan: "runtime error: signed integer overflow / shift / divide-by-zero"
   · resource_artifacts.json 里的 timeout/oom
   · findings 报告三档（确定/DoS/疑似）是否比旧 base 有内容
```

## 临时设置：关闭 WSL 崩溃捕获（每次 WSL 重启后失效）

**为什么**：harfbuzz 深递归会 SIGSEGV（真实漏洞，栈耗尽）；每次崩溃内核都
`|/wsl-capture-crash` 拉起一个 Windows 捕获进程，260 次洪流会把整个会话压垮，
跑批进程跟着消失。libFuzzer 自己会捕获信号并写 `crashes/`，WSL 捕获是冗余的。

```bash
# 跑批前关闭（需 root）
sudo sh -c 'echo /dev/null > /proc/sys/kernel/core_pattern'

# 恢复（或直接 wsl --shutdown，重启后自动恢复默认）
sudo sh -c 'echo "|/wsl-capture-crash %t %E %p %s" > /proc/sys/kernel/core_pattern'
```

**注意**：这是内核运行时参数，**不是永久改动**；只影响当前 WSL 实例，
不影响 Windows；唯一代价是 WSL 内其他程序的崩溃不再产生 core dump。
**迁 Docker 后不需要这条**（容器里 core_pattern 是标准值，没有 Windows 捕获）。

**不要**用调大 `ulimit -s` 来"解决"栈溢出——那等于把这个漏洞藏起来。

## 日志位置

```
/home/wlk/runs/harfbuzz-v2.log      主日志
/tmp/hb_v2.log                      重启记录
/home/wlk/runs/harfbuzz-v2/rN/      各轮产物
/home/wlk/runs/harfbuzz-v2/report.md
```

## 测试状态（离开时的快照）

```
faio-agents      399 passed
campaign_driver 34 passed
release        已构建（含全部修复）
```

## 已知未做

```
· 受影响版本区间 / 影响刻画（CVE 必需字段）
· 补丁 + 回归测试作为必交物（上游要的是"我合什么"）
· fork 假 crash 的根治（现在靠 FAIO_GLOBAL_FORK=2 压制）
· runner::tests::timeout_reaps_child_process 在 cargo 下会挂（环境问题）
```
