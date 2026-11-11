# 当前状态（2026-11-11 夜）

## 代码

- HEAD `8679198`（分支 `fix/campaign-truth`，共 173 个提交）。
- `cargo test --workspace` = **477 passed / 0 failed / 3 ignored**
  （ff-agents 258、ff-cli 80、ff-core 26、ff-exec 29、ff-cov 37、ff-store 23、ff-llm 16、ff-testkit 7、doc 1）。
- `cargo clippy --workspace --all-targets` = **0 error**（只剩 2 条历史 unused-import 警告）。
- 仓库历史上就不是 rustfmt-clean（`cargo fmt --check` 209 处 diff，多为旧文件），不强行全量格式化。

## 真实目标实测（非合成靶）

| 运行 | crate | 轮数 | tokens | 分母 | 覆盖 | confirmed |
|---|---|---|---|---|---|---|
| `~/runs/tiff-1` | image-tiff 0.11.3 | 5（1 complete + 4 degraded） | 20.4M | 207 | 累计并集 **167/207（80.7%）** | 0 |
| `~/runs/pltx-1` | pulldown-latex 0.8.0 | **11 轮全 complete**（17:51→22:14，4.4h 无人值守） | 45.3M | 237 | 精英 **197/237（83.1%）** | 0 |
| `~/runs/tiff-mini` | image-tiff（smoke） | 4 | 18.0M | 215 | 精英 79 | 0 |
| `~/runs/audit-1` | image-tiff（Phase 0 审计，K=6） | 3（进行中） | r1 1.85M | - | - | - |

candidate 共 6 个（tiff 5、pltx 1：`lex.rs:380` debug-only u32 乘法溢出，release 回绕），
全部被证据闸门挡在 candidate，**未升级 confirmed**（`HARD_EVIDENCE_KINDS` 只认
sanitizer / oracle-assert；debug-only panic 在 release harness 下不成立）。

## 本轮完成（2026-11-11 夜）

1. `169828a` guidance 新颖度：每轮 5-gram Jaccard 写 `state/guidance_novelty.json`（只观测）。
2. `3d637b5` 信任修复：artifact 必须落在 `fuzzers/fuzzer_<id>/crashes/` 下且文件名合法；
   canonical 种子必须用真实二进制验收一次，没有二进制就 fail closed。
3. `8679198` Phase 0 审计开关（`FF_AUDIT_GUIDANCE=1`）+ 分析器
   `scripts/audit_phase0.py`；顺带修 ticker 回归：有会话 `state=running` 且停更
   ≥`FF_SESSION_STALL_SECS`（默认 120s）时不再续写轮级心跳，交给 driver 兜底 kill。

## 已确认的负面结果（别再重复踩）

- **CodeQL 不做**：bundle 602MB、tiff 建库 30.9s 但 34/41 文件提取失败；对
  tiff/bytes/arrayvec/smallvec + 阳性对照全部 **0 命中**；rust-queries 0.1.40
  根本没有 OOB / copy_from_slice 查询。
- **debug-only 溢出不是 release 漏洞**：`image.rs:373`、`lex.rs:380` 都是
  `overflow-checks` 才 panic，harness 用 release 构建，闸门判 candidate 是对的。
- **引导同质化**：pltx-1 r10/r11 guidance 5-gram 相似度 **92%**；41 个未覆盖站点里
  2 跳可达只有 **12 个**——所以先做可达性信息，不是继续调提示词。

## 仍未做

- **confirmed findings = 0**（唯一真正的短板）。
- 跨轮 guidance 去重（防近亲繁殖）未实现。
- 静态可达性 briefing v1 未实现，等 `audit-1` 的 S1/S3 数据决定要不要做。
- 2h+ 长跑：pltx-1 已 4.4h / 11 轮全 complete，但 r12 在 `harness_fanout` 挂死
  （已加会话卡死检测，尚未用长跑复现验证）。
- `-merge=1` / deep preset / 真实 provider 400 补槽：仍未接。

## 关键文档

- `PROGRESS.md`：逐轮实验记录（含所有踩坑与撤回的结论）。
- `docs/rust-fuzzagent-spec.md`：产品规格。
- `docs/strategy-review-2026-11-08.md`：与 FuzzAgent 论文的差距复审。
- `README.md`：入口与参数。
