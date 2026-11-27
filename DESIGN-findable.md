# 能跑通且能出洞的版本：设计说明（2026-11-19）

## 一、先说三个已确认的事实（都是实测，不是推断）

| 事实 | 证据 |
|---|---|
| **14,757 个"崩溃"是噪声** | `crash_reports/seed_*` 抽样重放 **exit=0 全不复现**；根因是种子验收把**任何非零退出**当崩溃（超时 kill、exit=1、LSan 泄漏都算） |
| **棘轮改 edges 是错的** | 把精英从 r3 的 1155 分支换成 r11 的 791 分支，覆盖退 31%，被"终于换人"包装成进展 |
| **55% token 花在重做** | `attempts 22.1M / 总 40M`；重跑输入全冻结（elite/guidance sha 相同），结果确定性相同 |

## 二、已就地修复（今天）

1. **种子崩溃判定**（`seed.rs`）：只有"信号致死（exit>=128）"或"ASan/UBSan 报报告 / Assertion"才算崩溃。
   - 排除：`exit==1`（使用错误/超时/oom）、纯 `ERROR: LeakSanitizer`（harness 没释放）
2. **棘轮回退**（`campaign_driver.rs`）：默认口径回 `covered ∩ 分母`；`FAIO_RATCHET_METRIC=edges` 仅供实验。

## 三、四根支柱（按"决定能不能出洞"排序）

### 支柱 1：崩溃 → 漏洞的转换管线（**当前最大的洞**）

```
现状：14,757 个 artifact → 0 triage → 0 findings
         faio findings 只读 crash_reports/harness_*_triage.md
         实际落盘的是 crash_reports/seed_*
```

**必须做的：**
1. `seed_*` 也进 triage（不是只认 `harness_*`）
2. 去重：按"崩溃栈指纹"合并（同一站点只算一次）
3. 三次重放确认（已有 `confirm_crash_artifacts`，接上即可）
4. 分类：
   - `library-bug`：帧落在被测源码 + 有 sanitizer 硬证据 → 进 findings
   - `harness-bug`：帧在 harness 或纯 LSan → **不计入 findings**，但记录下来喂给 harness 生成器（"别忘了 free"）
5. findings 输出：确认 / DoS / 疑似 三档，每条带复现命令

**验收**：拿现有 14,757 个 artifact 跑一次离线 triage，必须给出每个的分类；若是 harness-bug 占多数，就先修 harness 模板的 `*_destroy` 调用。

### 支柱 2：连续跑而不空转

**状态机（单轮无否决权）：**

```
RUNNING ──有进展/有发现──▶ RUNNING
   ├─无进展 1-2 轮 ──▶ PERTURBING（必须换一个输入轴，写 receipt）
   │                     └─额度用尽──▶ HALTED(PLATEAU)
   ├─测不到 2 轮 ──▶ REPAIRING_MEASUREMENT（禁止开新轮）
   ├─没跑成 ──▶ RECOVERING（带扰动重试，上限 3）
   └─契约没满足 ──▶ 只记录，不消耗 streak
```

**终止码**：`FOUND | PIPELINE | PLATEAU | YIELD | BUDGET | SOURCE_CHANGED`

**关键护栏（消灭 55% 浪费）：**
- `attempt` 是一等身份：`(round, attempt, harness_id)`
- `input_hash` 相同 → **拒绝开跑**，返回"必须改哪个轴"
- 扰动阶梯：`母体 → gate 模式 → 方向集 → 资源`

### 支柱 3：漏洞类型覆盖

**当前 sanitizer：** `-fsanitize=fuzzer,address,undefined,implicit-integer-truncation,implicit-signed-integer-truncation`

**要覆盖"绝大部分类型"，需要：**

| 类型 | 检测手段 | 现状 |
|---|---|---|
| 越界/溢出/UAF/double-free | ASan | ✅ |
| 未定义行为 | UBSan | ✅ |
| 整数回绕（真缺陷类） | 需结合调用方检查 | ⚠️ 已在 UBSan 里，但需降噪 |
| **未初始化读取** | MSan | ❌ 未启用 |
| **泄漏（库自身）** | LSan + harness 正确释放 | ⚠️ 被 harness 泄漏淹没 |
| **竞态** | TSan（需多线程 harness） | ❌ 未启用 |
| **栈溢出/深递归** | ASan + 栈限制 | ⚠️ 有 `classify_stack_exhaustion` |
| **断言失败（库不变量被破）** | `Assertion failed` | ⚠️ 被判 unclassified（已加 `anchor_from_assert`） |
| **逻辑缺陷/资源耗尽** | 需要 oracle / 超时检测 | ❌ 未做 |

**优先补：**
1. **MSan 构建**（未初始化读取是 C/C++ 库的大类，且 ASan 抓不到）
2. **harness 模板强制释放**（`*_destroy` / `*_free` 配对），把 LSan 从噪声变成信号
3. **超时/内存放大检测**（DoS 类）

### 支柱 4：度量完整性

```
① 分母按当前构建冻结（现在含 510 个已不存在的站点）
② best-ever 回滚守卫：精英永不跌破历史最好
③ 报告读 marker 而非 attempt 文本（现在自相矛盾）
④ 死槽熔断：单槽 execs 占比 >50% 且 0 新边 → 下轮砍掉
```

## 四、执行顺序（每项独立可验证）

| 序 | 项 | 工时 | 为什么排这里 |
|---|---|---|---|
| **1** | crash → triage → findings 打通 | 1 天 | 现有 14,757 个 artifact 里可能真有洞，不转换等于白跑 |
| **2** | harness 模板加释放 + 重新定义"崩溃" | 半天 | 让 LSan 从噪声变信号 |
| **3** | campaign policy（连续跑 + 扰动 + input_hash） | 1 天 | 消灭 55% 浪费，让长时间跑有意义 |
| **4** | 分母按当前构建冻结 + best-ever 守卫 | 半天 | 让覆盖数字可信 |
| **5** | MSan 构建 | 1 天 | 补一整类漏洞 |
| **6** | 正对照：植入已知 bug，验证能抓到 | 半天 | **没有正对照，"0 洞"不可判定** |

## 五、最重要的一条

**在支柱 1 和 6 完成之前，任何"跑了 N 轮"都没有意义。**

- 支柱 1 决定"挖到的东西能不能被看见"
- 支柱 6 决定"看不见是因为没有，还是因为系统瞎了"

**建议：先做 1 和 6，再谈跑多少轮。**
