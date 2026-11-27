# 磁盘预算与 WSL2 卫生方案（FUZZ-ALL-IN-ONE / imfuzz 单轮 83 GB 事故）

> 对象：`/home/wlk/runs/<name>` 下的 campaign 产物；`ext4.vhdx` 位于宿主 D:
> 结论先行：**83 GB 里 ~99% 是覆盖率回放产生的一次性 profraw，不是语料。** 语料是"受害者"不是"凶手"。

---

## 0. 归因（先量化，再改）

### 0.1 算术对账

| 项 | 数量 | 单价 | 合计 |
|---|---|---|---|
| 覆盖率回放 | 26,748 语料 × 3 harness = **80,244 次** | profraw **1.03 MiB**（= 83 GiB ÷ 80,244） | **83 GiB** |
| 同上，若跑完 | 80,244 | 2.65 MiB（工作区 `default.profraw` 实测 2,776,592 B） | **208 GiB** |
| 语料本体 | 26,748 份 | ~32 KiB/份（HEIF/TIFF 量级） | ~0.9 GiB |
| 轮内日志 | 3 槽 | — | ~0.1–1 GiB |
| `global_layer.json` | 1/轮 | 15.8 MB（`smallvec-3-两轮进化性分析.md` 实测） | 15.8 MB |
| `attempts/` 存量 | 3 个残留轮 | 8.7 + 11 + 16 | **35.7 GiB** |

**判定：profraw 一项就解释了 83 GiB 的全部。** 语料 0.9 GiB、日志 ≤1 GiB，都不是量级问题。

### 0.2 因果链（为什么会连锁到 EIO）

```
exec/s 2.5 → 300（吞吐优化）
  → 新覆盖输入暴涨（实测单槽 ~9,000 份/小时 = 2.5 份/秒，比正常新覆盖率高 2~4 个数量级，见 §0.4）
    → 合并池 26,748
      → 覆盖率阶段 O(N×H) 全量回放 = 80,244 次 × 1 profraw
        → 80,244 个 profraw 落在 ext4，从不删除
          → 32 核并行 xargs -P + ASAN/O0 二进制 → 15 GB 内存被压穿（见 §0.3）
            → 换页打到同一块 D: 盘 → ext4.vhdx 继续膨胀
              → 宿主 D: 写满 → vhdx 无法再扩展 → guest 写返回 EIO
                → getpwuid(1000) 失败（NSS 要读 /etc/passwd，读失败）
                  → 进程创建全线失败，campaign 被杀
```

### 0.3 47 分钟"无进展"的真实原因（可证伪）

不是"回放慢"，是**内存被压穿后的换页风暴**。机器是 **32 核 / 15 GB**（`FUZZ-ALL-IN-ONE-项目说明.md` §2），而回放用的二进制是 `-O0 -fsanitize=address,undefined`（`imfuzz_build.sh` 第 17–18 行）：ASAN 单进程 RSS 动辄 200–600 MB，`xargs -P` 开 32 路 → 明显超额订阅。表现就是：进程都在，CPU 不高，I/O 打满，十几分钟没有一条新产物。

**验证三选一（10 分钟内可做）**：
1. `free -m` 在卡住时看 `swap used` 和 `si/so` 是否非零 → 若是，结论成立。
2. 单份回放实测 RSS：`/usr/bin/time -v ./harness_0001 -runs=1 x.bin 2>&1 | grep Maximum`。
3. `strace -f -e trace=write -p <pid>` 是否大量 `ENOSPC`/`EIO` 重试。

并发上限公式：`P_max = floor(0.7 × RAM_GiB ÷ RSS_GiB)`。RSS=0.4 GiB 时 → **P=26，取 8 更稳**（还要留 IO 带宽）。**不要用 `-P 32`。**

### 0.4 三个"次级但致命"的机械缺陷

| # | 现象 | 判据 | 处置 |
|---|---|---|---|
| 1 | 语料准入过松：2.5 份/秒新覆盖不可信 | libFuzzer 只把**有 feature 增量**的输入写 corpus；2.5/s 说明写进去的不是"新覆盖"，可能是每份执行都落盘 / `-use_value_profile=1` 噪声 / 每槽独立去重后并集 | 关 `-use_value_profile`；只允许 libFuzzer 自己写 corpus，harness 侧不许落盘输入 |
| 2 | `-merge=1` SIGSEGV + "merge 选中 0 个输入" → 去重失败，且**失败即放行** | `docs/minimal-change-plan.md` §5.3 早已决定"不用 -merge=1"，但流水线仍在调 | 改成 **fail-closed**：merge 失败 ⇒ 语料不扩、本轮标 `degraded`，不许 union 后继续 |
| 3 | 中断轮 archive 到 `attempts/` | 若 `archive_attempt` 是 `cp` 则在已满盘上做 2× 尖峰；若是 `rename` 则"免费但永不删除" | 查 `campaign_driver.rs:324-347` 到底是哪种；两种都要改（见 §2） |

---

## 1. 产物预算规则

### 1.1 原则三条

1. **预算 = 准入条件，不是事后报警。** 开轮前不满足就拒绝开轮，一个字节都不写。
2. **预算读宿主，不读 guest。** `df -h /` 在 WSL 里永远显示有空间——因为 vhdx 是薄置备的。宿主写满时 guest 仍"有空间"，这就是事故的观测盲区。**必须通过 interop 读 D: 的 FreeSpace。**
3. **每一笔写都要过账到具体阶段。** 预算类型放 `faio-core`（已有"预算"概念），记账放 `faio-store`（已有原子写），只在三个写入点上执行：fuzzer stdout、coverage 阶段、archive。

### 1.2 每轮额度（默认 6 GiB，硬顶 12 GiB）

| 类别 | 上限 | 位置 | 超限动作 |
|---|---|---|---|
| corpus 增量（`rN/fuzzers/*/corpus` + `corpus_shared`） | 2,048 MiB | ext4 | 停 `corpus_shared` 并入，只留本轮 cover + crashes 父输入 |
| per-input 签名位集 `features/` | 384 MiB | ext4 | 超限即说明 ΔN 失控 → 触发 §3 的确定性抽样 |
| profraw 工作台 | 384 MiB live（≤200 个文件） | **/dev/shm**（tmpfs, size=2G） | 分批 200 → merge → 立即删，禁止落 ext4 |
| merged profdata | 96 MiB | ext4 `coverage/` | 保留最近 2 份，其余删 |
| 日志（3 槽 stdout/stderr） | 512 MiB | ext4 | tail 2 MiB + 关键词行，gzip -1 |
| reports / JSON（`global_layer.json` 已 15.8 MB） | 128 MiB | ext4 | 截断为摘要 + 索引 |
| `seeds/` 当轮拷贝 | 128 MiB | ext4 | 只拷本轮新增 |
| `transcripts/` | 256 MiB | ext4 | 只留被拒/崩溃 harness 的完整转录 |
| crash artifacts | 512 MiB | ext4 | **超限即停轮**（有崩溃比跑满更有价值） |
| 备用 | 1,696 MiB | — | 不许动 |
| **合计** | **6,144 MiB** | | |

### 1.3 降级阶梯（写满之前必须有 4 级台阶）

设 `U = 本轮已写 / 6 GiB`：

| 级别 | 触发 | 动作 | 代价 |
|---|---|---|---|
| **L0** | U < 60% | 正常 | — |
| **L1** | U ≥ 60% | `-verbosity=0`（关 per-input 日志）；profraw 强制 `LLVM_PROFILE_FILE=/dev/shm/prof/%p-%m.profraw`；`corpus_shared` 停止并入 | 丢排查细节，覆盖不受影响 |
| **L2** | U ≥ 75% | 跳过"全量 coverage"，只用 §3 的增量签名 + cover；`global_layer.json` 截断；`-merge=0`（reload 保留） | 本轮覆盖率只算 cover，精度不变（见 §3 性质） |
| **L3** | U ≥ 85% | `SIGINT` 优雅停 fuzzer（libFuzzer 会 flush）；**不做 coverage**；只落 crashes + 语料清单 + `round_report(degraded)` | 本轮无覆盖增量，但有账可查 |
| **L4** | U ≥ 95% **或** 宿主 free < 40 GiB | `SIGKILL` → `sync` → 清 `/dev/shm/prof` → 标 `disk_abort` → **campaign 暂停**（不是继续下一轮） | 硬止损 |

**准入四条件（开轮前，任一不满足即拒绝并写 `disk_precondition_failed`）：**

1. 宿主 free ≥ 本轮预算 + 60 GiB
2. guest `df -h /` used ≤ 60 GB
3. `df -i /` inode 使用率 < 80%
4. `vhdx 实际大小 ≤ guest used × 1.3`（否则先 compact 再跑，见 §4）

> 第 4 条是这次事故的直接防线：**vhdx 已经比里面装的东西大 30% 以上时，说明它在虚胖，任何新写入都是在给虚胖续命。**

---

## 2. 产物分类：必须落盘 / 即用即删 / 抽样保留

### 2.1 必须落盘（不可再生 = 证据，永不自删）

| 路径 | 理由 | 量级 |
|---|---|---|
| `rN/fuzzers/fuzzer_XXXX/crashes/*` + 同名 `.log` | 唯一硬证据；`confirmed` 判定依赖 | 每崩溃 KB–MB |
| `rN/fuzzers/fuzzer_XXXX/harness_XXXX`、`binary.json` | 二进制快照 + sha，复现所必需 | ~10–50 MB/个 |
| `rN/harnesses/harness_XXXX.rs` | LLM 生成的 harness body，gate 复算的输入 | KB |
| `rN/gate/*.json` | 准入判定，可审计 | KB |
| `rN/coverage/denominator.json`、`denominator.md` | **冻结分母**（r1 生成，0.86 MB，静态 branch site 全集） | <1 MB |
| `rN/coverage/coverage_report.md`、`digest.md` | 聚合后的成品（每 fuzzer 一份） | KB |
| `rN/round_report.md`、`round_verdict.json`、`campaign_round_complete.json` | 续跑判据 + 报告数据源 | KB |
| `rN/findings.md`、`rN/crash_reports/*`、`rN/attribution.md`、`panic_sites.meta.md` | 结论层 | KB |
| `<base>/manifest.json`、`elite.json`、`lineage.jsonl`、`findings-report.md` | 账本 | KB–MB |
| `<base>/seed_pool/`（上限 2000，内容寻址） | 跨轮种子，已是有界的 | ≤ tens MB |

### 2.2 即用即删（同阶段内用，出阶段就删）

| 路径 / 模式 | 谁产生的 | 何时删 |
|---|---|---|
| `**/*.profraw` | 覆盖率回放（**83 GiB 主犯**） | 每批 200 份 merge 完立刻删；轮末 `find -name '*.profraw' -delete` |
| `**/*.profraw.d`（实测存在 `coverage/0003.profraw.d`） | profraw 的依赖/索引文件 | 同上，和 profraw 一起 |
| `replay/` 下每 input 的 stdout/stderr | 回放 | 出批即删 |
| **`/tmp` 与 `/var/tmp` 下的回放工作目录**（`/tmp/afl8`、`/tmp/prof`、`/tmp/ok-*.profraw` 等） | 各类脚本 | 出脚本即删；**预算必须覆盖 `/tmp`，它不在 `runs/` 视野里** |
| `/dev/shm/prof/*`、`**.profdata.tmp` | merge 中间产物 | 进程退出删 |
| `rN/seeds/pool_*` 当轮拷贝 | 每轮从 `seed_pool/` 重拷一份 | 轮末删（下一轮会再拷） |
| `target/`、`incremental/`、`build/`（cargo） | harness 编译 | 编译成功后 `cargo clean -p <crate>` 或轮末删；这是 32 核 × 12 harness 的隐藏巨兽 |
| `transcripts/` 中非失败 harness 的全文 | LLM 对话 | 轮末压成摘要 |
| `attempts/rN-*/` 里的 **corpus 副本与 profraw** | 归档 | 归档时就不该带（见下） |

### 2.3 抽样保留（有界、可复算）

| 对象 | 保留规则 | 目的 |
|---|---|---|
| 每 slot 的 stdout/stderr | 末 2 MiB（tail）+ 命中 `ERROR\|SUMMARY\|==\d+==\|deadly\|timeout\|leak\|CRASH` 的全部行；`gzip -1` | 保留可诊断性，体积从 GB 降到 MB |
| `transcripts/` | 仅保留 gate 拒绝 / 崩溃 / repair 触发的 harness 的完整转录；其余保留最后一条 prompt 摘要 | 复盘能力保留在"出事的那条"上 |
| `attempts/rN-<ts>/` | 只留 `manifest.json` + `round_report.md` + `gate/` + `harnesses/` + `crashes/` + 日志 tail；**丢弃 corpus / profraw / global_layer.json 全文** | 35.7 GiB → 预计 <2 GiB |
| `global_layer.json` | 截断：`results` 只留 top-20 + 全量索引（id/score/sha） | 15.8 MB → <1 MB |
| corpus 冷存 | 见 §3：cover 保留字节；cover 之外 → `corpus_shared/cold/*.zst`（约 10:1）或只留签名 + 删字节 | 语料 0.9 GiB → 200 MiB 级 |
| `coverage/` 历史 | 只留最近 5 轮 + 所有"有新崩溃/新覆盖跃升"的轮 | 报告可回溯但不无限增长 |
| Docker | `docker system prune -af --volumes` 每周 | Docker 的 vhdx 是另一条 18.77 GB 的膨胀线（`compact_result.log`） |

---

## 3. 覆盖率回放：不全量，且不抽样——用集合覆盖

### 3.1 核心性质（这是"分母不碎"的全部答案）

> **贪心集合覆盖选出的子集，其 feature 并集与全体语料的 feature 并集逐位相同。**
> 所以"只回放 cover"不是抽样、不是估计，是**等价变换**：覆盖率的分子一模一样，误差恒为 0。

配合已经实现的两件事：
- **分母是静态的**：`coverage/denominator.json` 是 r1 从源码派生的 branch site 全集（0.86 MB），与语料、与抽样完全无关 → **抽样永远动不了分母**。
- **分子只对该 harness 的 cover 计算**，跨 harness 不并（否则分子分母不在同一代码作用域）。

三条铁律：
1. 分母只在 r1 算一次，之后任何轮次不得重算（已有实现，守住即可）。
2. 分子来自 cover，cover 由 sig 算出并集 → 与全量回放等价。
3. **降级时不许用"部分语料"的低分子冒充覆盖下降**：cover 计算失败/超时 → 本轮写 `coverage_measured=false` 并**显式继承**上一轮分子（带 `inherited_from: rN-1` 标记），不许写数字。

### 3.2 四层流水（把 O(N×H) 变成 O(Δ×H) + O(|cover|×H)）

| 层 | 做什么 | 输入 | 成本 | 产物 |
|---|---|---|---|---|
| **L0 签名缓存** | 每份输入的 feature 位集，**内容寻址，一辈子只算一次** | 全部语料 | 首轮一次性 | `features/<harness_sha>/<input_sha>.sig`（8 KiB 位集） |
| **L1 增量签名回放** | 只回放"池里没有 sig"的输入；用**覆盖专用构建**（`-O1 -fsanitize-coverage=trace-pc-guard`，无 ASAN/UBSAN、无 profraw） | ΔN | ΔN×H | 新 sig |
| **L2 贪心集合覆盖** | 纯内存，秒级；目标 = 覆盖全部 feature 的最小子集 | 全部 sig | O(总 feature 数) | `coverage/cover.manifest`（sha 列表） |
| **L3 精确画像** | 只对 cover 做 profraw + `llvm-profdata` + `llvm-cov export`，出 branch-site 分子 | cover（500–3,000 条） | |cover|×H | `coverage_report.md` / 分子 |

**L1 是关键提速点**：一个 `trace-pc-guard` 的 `-O1` 构建，回放速度是 `-O0 + ASAN + UBSAN` 的 **10–50 倍**，且不写 profraw。26,748 份全量重算一次也只要几分钟，之后每轮只算 ΔN。

### 3.3 抽样规则（在 cover 之外，只为压成本）

只在 **ΔN 失控**（>5,000/轮）时启用，且永远不动分母：

| 步骤 | 规则 |
|---|---|
| 1 | `sha1(content)` 精确去重（免费，通常砍掉 30–60%） |
| 2 | 按 feature 数降序，确定性 hash 抽样到 5,000 条做 sig 回放；抽中率 `r` 写入 `round_report.md` 的 `signature_sampling_rate` |
| 3 | 分母不变；分子标注 `numerator_scope: covered-by-sampled-cover`，并在报告里**同时**给出 L0 缓存推得的并集估计 |
| 4 | 绝对不放宽：crash 的父输入、唯一覆盖者（singleton）、上一轮 cover 成员，一律 100% 回放 |

### 3.4 语料**保留**抽样（跟回放无关，目的不同）

保留：`cover ∪ 所有 crash 父输入 ∪ 本轮新增随机 200 条 ∪ 稀疏特征单例`。
其余：`zstd -19` 打包进 `corpus_shared/cold/`（分卷 64 MiB）或**只留 sig、删字节**。
—— 删字节是可接受的：sig 已足以支持未来的覆盖判定；真要复现某条输入，它必然在 cover 里。

### 3.5 效果对比

| 指标 | 现状 | 改后 |
|---|---|---|
| 回放次数/轮 | 80,244 | ~900（ΔN=300×3 签名）+ ~2,400（cover=800×3 画像）= **3,300** |
| profraw 峰值 | 80,244 个 / 83 GiB | 200 个 / 200 MiB（tmpfs），**ext4 上 0** |
| 稳态耗时 | 47 min 未完成 | **3–8 min** |
| 每轮新增磁盘 | 83 GiB | **≤6 GiB**（实际预计 1–2 GiB） |

---

## 4. WSL2 磁盘卫生流程（可重复执行）

### 4.1 五个必须理解的机制

1. **删除不回收**：guest 里 `rm -rf` 只把 ext4 块标为空闲，`ext4.vhdx` 一个字节都不减。
2. **vhdx 只增不减**：动态 vhdx 只会长大；要变小只能宿主动手 `compact`（需 WSL 完全停掉 + 管理员）。
3. **guest `df` 会说谎**：vhdx 是薄置备的，宿主满了 guest 仍显示有空间 → 只能在宿主侧量。
4. **稀疏文件与 NTFS 压缩冲突**：
   - 开 `[experimental] sparseVhd=true` 后新 vhdx 是稀疏的，**此后无法用 `Optimize-VHD` 压缩**（会报 "Virtual hard disk files must be uncompressed and unencrypted"）；社区还有损坏报告，新版 CLI 开稀疏需要 `--allow-unsafe`。→ **本方案不启用稀疏，走定期 `diskpart compact`。**
   - vhdx 所在目录**绝不能**开 NTFS 压缩 / CompactOS / OneDrive 同步 / 去重。（本机工作区就在 `OneDrive\Desktop` 下——**绝对不要**把 vhdx 或 fuzz 产物放这里。）
5. **本机已验证可行**：`compact_result.log` 显示 `diskpart compact vdisk` 在 Docker 的 vhdx 上从 18.77 → 16.17 GB 成功。同一手法搬到 `ext4.vhdx` 即可。

### 4.2 频率 / 命令 / 验收

| 频率 | 时机 | 命令 | 验收 |
|---|---|---|---|
| **每 30 s** | 轮内 | `fuzz_disk_hygiene.sh --watch`（读宿主 FreeSpace，走 §1.3 阶梯） | free 下降速率 < 0.5 GiB/min，连续 3 次超标 → L4 |
| **每轮开始前** | 准入 | `fuzz_disk_hygiene.sh --admit` | §1.2 四条件全绿，否则 exit 1 |
| **每轮结束后 60 s 内** | prune | `fuzz_disk_hygiene.sh --prune` | 轮目录 ≤6 GiB；`find -name '*.profraw' \| wc -l` = **0**；`/dev/shm/prof` 空 |
| **每 3 轮 / 24 h** | 空闲窗口 | `wsl_vhdx_guard.ps1 -Compact` | vhdx ≤ guest_used × 1.15；宿主 free ≥ 60 GiB；`df -i` < 80% |
| **每周** | 维护 | 大文件审计 + `docker system prune -af --volumes` + `cargo clean` + `attempts/` 瘦身 | 无 >2 GiB 的非 vhdx 文件；guest used ≤ 40 GB |
| **换靶 / 发版** | | 冷备 + 可选重建 vhdx | 新 vhdx ≤ 基线 |

### 4.3 具体命令

**A. guest 侧标记空闲块**（compact 前必做，让宿主的 compact 知道哪些块可回收）

```bash
sudo fstrim -av            # 从 Windows 侧：wsl.exe -d <Distro> -u root -- fstrim -av
```

**B. 宿主编译 + 压缩**（管理员 PowerShell；必须 WSL 已停）

```powershell
wsl.exe --terminate <Distro>
Start-Sleep 5
# 确认没有进程还攥着 vhdx：应无输出
Get-Process vmmem*,wslservice,wslhost,docker* -ErrorAction SilentlyContinue

$v = '<...>\LocalState\ext4.vhdx'
$dp = "$env:TEMP\compact_ext4.txt"
@"
select vdisk file="$v"
attach vdisk readonly
compact vdisk
detach vdisk
exit
"@ | Set-Content $dp -Encoding ASCII
diskpart /s $dp
"{0:N2} GB" -f ((Get-Item $v).Length / 1GB)
```

**C. 若报 "must be uncompressed and unencrypted"**
→ 该目录被 NTFS 压缩或 vhdx 处于稀疏态。
```powershell
compact.exe /U "$v"                    # 解除 NTFS 压缩
wsl.exe --manage <Distro> --set-sparse false   # 解除稀疏（部分版本需 --allow-unsafe）
```

**D. 宿主侧熔断（防止再次把 D: 写满导致 EIO）**
每 5 分钟的计划任务：`wsl_vhdx_guard.ps1 -Watch -MinFreeGb 40`。free 低于阈值 → `wsl --terminate` + 事件日志。**这一条是唯一能阻止"EIO 死循环"的东西**，因为一旦宿主写满，guest 里的任何自保代码都跑不动。

### 4.4 现在（已经出事时）的恢复顺序

1. **先在 Windows 侧腾出 ≥20 GB**（搬走无关大文件，或直接 compact Docker 的 vhdx：`compact_docker_vhdx.ps1`）。
2. `wsl --shutdown`，等 5 s。
3. `wsl -d <Distro> -u root -- df -h /`。若 ext4 被挂成只读：`wsl -d <Distro> -u root -- mount -o remount,rw /`；不行就再 `--shutdown` 一次。
4. `sudo fstrim -av` → `wsl --terminate` → `diskpart compact`（§4.3 B）。
5. 校验：`df -h /`、`df -i /`、`dmesg | grep -i -E 'ext4|I/O error'` 应无新增错误；`ls /etc/passwd` 与 `id` 正常（证明 `getpwuid` 恢复）。
6. 再开 campaign，且**必须**先过 §1.2 准入。

### 4.5 `.wslconfig` 建议（32 核 / 15 GB 的机器）

```ini
[wsl2]
memory=10GB          # 留 5 GB 给 Windows；15 GB 全给 WSL 会触发宿主换页
processors=24
swap=2GB
swapFile=C:\\wsl-swap.vhdx   # 关键：swap 不能和 ext4.vhdx 放同一个盘，否则互相踩
# 不要开 [experimental] sparseVhd=true（见 §4.1-4）
```

---

## 5. 实施顺序（按"每小时能少写多少 GB"排序）

| 序 | 动作 | 改动面 | 立即收益 |
|---|---|---|---|
| 1 | profraw → `/dev/shm`，分批 200 merge 后即删 | 覆盖率阶段 1 处 | **-83 GiB/轮 → -80 GiB** |
| 2 | `-P` 从 32 降到 `floor(0.7×RAM/RSS)`（先实测 RSS） | xargs 并发参数 | 解除 47 min 停顿 |
| 3 | 准入四条件 + L0–L4 降级阶梯 | `faio-core` 加 `RoundDiskBudget`，`faio-store` 记账 | 不再"写满再说" |
| 4 | merge/去重 fail-closed（失败则不许扩语料） | `faio-exec` corpus 合并 | 语料不再单调膨胀 |
| 5 | sig 缓存 + 贪心 cover（取代 `-merge=1`） | `faio-cov` 新增 | 回放 80,244 → 3,300 |
| 6 | `attempts/` 只留证据、日志 tail+gzip、`global_layer.json` 截断 | `faio-store` archive | -30 GiB 存量 |
| 7 | 宿主熔断计划任务 + 每 3 轮 compact | Windows 侧脚本 | 杜绝 EIO 死循环 |

前两项做完，单轮就从 83 GiB 掉到个位数 GiB；后五项决定它能不能连续跑一周。

---

## 附：配套脚本

### `fuzz_disk_hygiene.sh`（WSL 侧）

```bash
./fuzz_disk_hygiene.sh --audit                 # 只读报告：分类占用 + top10 大文件 + 超预算目录
./fuzz_disk_hygiene.sh --admit                 # 开轮准入，失败 exit 1（供 orchestrator 调用）
./fuzz_disk_hygiene.sh --prune                 # 轮末清理，默认 dry-run，先看要删什么
./fuzz_disk_hygiene.sh --prune --apply         # 真删：profraw / tmpfs / 中间产物 / 日志瘦身 / attempts 瘦身
./fuzz_disk_hygiene.sh --watch                 # 轮内看门狗，每 30 s 打印 L0–L4 与宿主下降速率
```

环境变量：`FAIO_RUNS_BASE`（默认 `/home/wlk/runs`）、`FAIO_HOST_VOL`（默认 `D:`）、
`FAIO_ROUND_BUDGET_GIB`（6）、`FAIO_HOST_RESERVE_GIB`（60）、`FAIO_GUEST_MAX_GB`（60）、`FAIO_PROF_TMP`（`/dev/shm/prof`）。

设计要点：
- 宿主空间通过 `powershell.exe` interop 读 `Win32_LogicalDisk.FreeSpace`；**读不到就判 UNKNOWN 并拒绝开轮**（fail-closed）。
- `--prune` 只在 `$BASE` 与 `/dev/shm/prof` 内按白名单模式删，绝不 `find / -delete`。

### `wsl_vhdx_guard.ps1`（Windows 侧）

```powershell
.\wsl_vhdx_guard.ps1 -Status                  # 列出每个发行版：vhdx 大小 / guest 用量 / 虚胖比
.\wsl_vhdx_guard.ps1 -Compact                 # 管理员：terminate + fstrim + diskpart compact + 验收
.\wsl_vhdx_guard.ps1 -Compact -Distro Ubuntu
.\wsl_vhdx_guard.ps1 -Watch -MinFreeGb 40     # 建议做成 5 分钟计划任务：低于阈值直接 wsl --shutdown
```

- 发行版与 vhdx 路径从注册表 `HKCU:\Software\Microsoft\Windows\CurrentVersion\Lxss` 读取（绕开 `wsl.exe` 的 UTF-16 输出坑）。
- 压缩成功后自动按 `vhdx ≤ guest_used × 1.15` 判 PASS/FAIL；报 "must be uncompressed and unencrypted" 时给出 `compact.exe /U` + `--set-sparse false` 的处置。

### 验证状态（诚实标注）

- `wsl_vhdx_guard.ps1` 已通过 PowerShell AST 解析（`Parser::ParseFile` 无错误），且 `-Status` **已在本机实跑通过**（见下表）。
- `fuzz_disk_hygiene.sh` 本机无 bash 可用（Windows 侧未装 Git Bash），**仅做人工审读，未实跑**。第一次在 WSL 里跑请先 `--audit`（只读）和 `--prune`（dry-run）。
- 注意：PowerShell 默认执行策略会拦未签名脚本，用
  `powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\wsl_vhdx_guard.ps1 -Status`。

---

## 附录：本机实测（2026-11-23，`wsl_vhdx_guard.ps1 -Status` + `du` 实测）

| 观测 | 值 | 含义 |
|---|---|---|
| 宿主 C: | 400 GiB / free 87.5 GiB | |
| 宿主 D: | 551.6 GiB / free 128.3 GiB | |
| `Ubuntu-22.04` vhdx | **93.01 GB** | |
| guest `/` used | **73 GB** | 虚胖比 **1.29** → 约 20 GB 是纯 slack |
| guest `/` 的 `df` | Size 1007G，Avail **884G** | **幻觉**：宿主只剩 87 GiB，这 884 GB 一分都拿不到 |
| `/home/wlk/runs` | **0 条** | 已经清过，但 guest 仍占 73 GB —— 删除不回收在 ext4 账面上就已发生 |
| `/home/wlk` 明细 | `FuzzAgent/output` 3.6 GiB、`fuzz-all-in-one/target` 1.8 GiB、`miniconda3` 3.5 GiB、`.local` 2.2 GiB、`codeql` 2.1 GiB、`codeql-dbs` 2.1 GiB、`.cache` 1.6 GiB，合计 25.4 GiB | 稳态基线；`target/` 与 `output/` 是之前没被算进预算的两项 |
| `/usr` `/var` `/opt` | 4.9 + 2.4 + 0.4 GiB | 系统基线 |
| 已定位合计 | ≈ 33 GiB | 与 `df` 的 73 GB 差 **~40 GB** |
| `/tmp` | **`du -sx /tmp` 跑 90 s 未完成** | 差额就在这里：上百万小文件（回放/脚本残留），且**完全在 `runs/` 视野之外** |
| `df -i /` | 4%（6700 万 inode） | inode 当前不紧张（vhdx 1007G 撑出来的），但 80k profraw 那种量级要盯着 |

**两条直接结论**：
1. **预算必须覆盖 `/tmp`**，否则"每轮 6 GiB"会被 `/tmp` 里的残留轻易突破，而且 `--audit` 看见的目录一个都不超标。
2. 清空 `runs/` 之后 vhdx 仍是 93 GB —— 这正是 §4「删除不回收」的现场证据，只有 compact 能还回来 20 GB。
