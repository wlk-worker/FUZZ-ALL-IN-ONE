# 当前状态（2026-11-12）

## 代码

- 分支 `fix/campaign-truth`；本轮修复 guidance 前递断链、审计泄漏、归因口径、算术溢出证据类。
- `cargo test --workspace` = **506 passed / 0 failed / 3 ignored**
  （ff-agents 267、ff-cli 100、ff-core 26、ff-exec 29、ff-cov 37、ff-store 23、ff-llm 16、ff-testkit 7、doc 1）。
- `cargo clippy --workspace --all-targets` = 0 error（仅 2 条历史 unused-import 警告）。

## 真实目标实测（非合成靶）

| 运行 | crate | 轮数 | tokens | 分母 | 覆盖 | confirmed |
|---|---|---|---|---|---|---|
| `~/runs/tiff-1` | image-tiff 0.11.3 | 5（1 complete + 4 degraded） | 20.4M | 207 | 累计并集 167/207（80.7%） | 0 |
| `~/runs/pltx-1` | pulldown-latex 0.8.0 | 11 全 complete（4.4h） | 45.3M | 237 | 精英 197/237（83.1%） | 0 |
| `~/runs/tiff-mini` | image-tiff（smoke） | 4 | 18.0M | 215 | 精英 79 | 0 |
| `~/runs/audit-2` | image-tiff（Phase 0 审计） | r1/r2 complete，r3 degraded，r4 failed | 6.6M | 184 | — | 0 |

candidate 共 6 个（tiff 5、pltx 1），全部稳定复现 3/3，但被证据白名单挡在 candidate。

## 2026-11-12 修复（本轮）

1. **guidance 前递断链（严重）**：`campaign_driver` 把 `r1..r(n-1)` 全池拷入、同名只拷第一份，
   而 harness id 每轮重置 → 文件名跨轮相撞 → **r3 之后消费的全是 r1 的 guidance**
   （pltx-1 r3/r5/r11 实测 11/12 份 sha 等于 r1）。改为只前递上一轮 + **逐字节校验**，
   新增单测。所有"多轮 guidance 驱动进化"的旧结论因此作废（见 PROGRESS.md 纠正节）。
2. **审计泄漏**：`state/audit_guidance.json` 不再写 `real`/`real_sites`；真实靶点写到
   `<base>/audit_sealed/rN.json`（轮目录之外）；`coverage_guidance/directions.json`
   只写实际展示的规格。
3. **归因口径**：分析器按 `guidance_injected.json` 映射到下一轮 fuzzer，只把**本槽**覆盖
   算作可归因；修正"每轮平均"被写成求和的问题；每槽最多 12 个位点。
   audit-2 重算：Real 本槽 6/24、Placebo 本槽 **0/20**（r1→r2），r2→r3 因断链全 0。
4. **算术溢出证据类（opt-in）**：实测 fuzz 构建**本来就带 overflow-checks**
   （`attempt to multiply with overflow` 稳定复现），所以缺的是证据类别而不是构建口径。
   新增 `panic-arithmetic`；`FF_CONFIRM_ARITHMETIC=1` 时才计入硬证据，默认仍是 candidate。

## 已确认的负面结果

- **CodeQL 不做**：tiff 建库 30.9s（34/41 文件提取失败），对 tiff/bytes/arrayvec/smallvec +
  阳性对照全部 0 命中；rust-queries 0.1.40 没有 OOB / copy_from_slice 查询。
- **引导同质化**：pltx-1 r10/r11 guidance 5-gram 相似度 92%——但这是**生成**相似度，
  且消费链本身是断的，不能作为结论。

## 人工核验清单（`ff review`）

campaign 结束自动生成 `<base>/review.md` + `review.json`，按证据分三桶：

| 桶 | 判据 | 当前真实运行 |
|---|---|---|
| 确定 | 硬证据（sanitizer / oracle-assert，或显式开算术溢出口径） | 0 |
| 待人工判定 | 可复现 3/3 + 锚点在源码 + 输入在，但证据类别不硬 | tiff-1: 5 行（同一锚点跨轮，不合并）；pltx-1: 5 行（`lex.rs:119`/`lex.rs:380`） |
| 无法判定 | 缺重放/缺输入/无锚点/锚点不在源码，带原因码 | 0 |

按"危害"实测：两个溢出站点在发布版语义下（关 overflow-checks）重放 exit=0、无 ASan，
属调试断言，不该上报；`lex.rs:119` 的 index panic 在发布版仍 3/3 复现且经公开 API 可达（DoS）。

## 仍未做

- confirmed findings = 0（图片路径的 candidate 等待 `FF_CONFIRM_ARITHMETIC` 口径决定）。
- 槽内配对 A/B 未跑（先把转发与泄漏修好；设计见 `docs/phase0-within-slot.md`，
  但该文件仍未被评审入库）。
- 静态可达性 briefing 未实现（41 个未覆盖站点里 2 跳可达仅 12 个）。
- 2h+ 长跑在转发修好后需重测一次。
- `-merge=1` / deep preset / 真实 provider 400 补槽：仍未接。
