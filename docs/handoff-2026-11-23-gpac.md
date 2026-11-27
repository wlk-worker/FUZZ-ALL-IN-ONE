# 交接文档 · 2026-11-23 · GPAC 目标

## 一、今天做了什么

**目标切换**：libheif（图片容器）→ **GPAC**（MP4/TS/AVI 容器 + 滤波管线，551 个 C 文件 / 97 万行）。
理由：容器解析以 offset/size 算术为主，是 ASan 最容易抓的一类；且 GPAC 是历史 CVE 密集区。

**结果**：GPAC 第一次真正跑起来 —— 构建成功、4 个 harness 通过 gate、fuzz 运行、**抓到 78 个 crash artifact**。

## 二、核心数据

```
构建      libgpac_static.a 363 MB
          插桩实测：__asan 20,073 / __ubsan 1,285（U 引用）/ DWARF4 384 个 CU
harness   4 个编译成功并通过 gate；28 个种子
fuzz      槽位 0001：execs=3,706 / edges=268 / ft=1,022 / corpus=134
崩溃       78 个 artifact（60 个内容互不相同）
覆盖       全部失败（4 槽插桩构建失败）→ 本轮 degraded
token      累计 13,187,748（含 4 次失败 attempt）
```

## 三、崩溃定性（重要）

**触发方式**：24 字节输入
```
0000 0004 6674 7970 006f 0000 6973 6f6d 6973 6f32 6970 3431
（box size=4 + "ftyp"，畸形 ISO-BMFF 头）
```

**崩溃点**：
```
[BS] Attempt to overread bitstream
Fatal error bs->nbBits==8 file utils/bitstream.c line 621, exiting
栈：gf_bs_read_u16  ←  harness_0001.c:71
```

**判定：不是库的漏洞，是 harness 违反 API 前置条件。**

依据 `src/utils/bitstream.c:614`：
```c
GF_EXPORT
u32 gf_bs_read_u16(GF_BitStream *bs)
{
    u32 ret;
    gf_fatal_assert(bs->nbBits==8);   // ← 契约：必须字节对齐
    ...
}
```

而 harness 的写法是**随机顺序调用**低层比特流 API（`gf_bs_read_u8/u16/u32/read_data/align/seek` + 可选 emulation-byte removal），
所以必然会出现"读到半字节再调 `read_u16`"的情况 → 断言触发 → `exit()` → libFuzzer 记为 crash。

GPAC 自己的调用方（`odf/descriptors.c`、`filters/*.c`）都在确保对齐后才调 `read_u16`。
维护者推荐的**文件解析入口**是 `gf_isom_open` / MP4Box 层，不是这些比特流原语。

**结论**：
- 类别 = `contract-assert`（调用方违约），不是内存破坏
- 不应上报 upstream
- 属于我们 harness 生成规则的缺口：**调用带 `fatal_assert` 守卫的 API 前必须满足其前置条件**

## 四、今天修掉的 16 个通用缺陷（全部已提交，758 测试全绿）

| # | 缺陷 | 提交 |
|---|---|---|
| 1 | FORTIFY 宏与目标成员同名（`printf` → `__printf_chk`） | `ab6dd5c` |
| 2 | build.sh 自检段路径猜错 + 顶层 `continue` | `b55842c` / `4182186` |
| 3 | 静态体检放在提前 return 之后（从未执行） | `cca79d9` |
| 4 | 重试上限 3 不够（多类自愈串联） | `0e0bcb5` |
| 5 | 以退出码判构建成败（应以产物为准） | `cc9ebe2` |
| 6 | `nm -` 不支持 stdin（检查恒 0） | `b61fa1a` |
| 7 | 残留锁 pid 重用（WSL 重启） | `c83db02` |
| 8 | 产物库只找 `build/` 一层 + `libs[0]` 不确定 | `9e4af47` |
| 9 | DWARF5 vs GNU ld 2.38（FORM 0x23） | `1411e6b` |
| 10 | 运行时源文件靠 `CARGO_MANIFEST_DIR` 找 → 全落空 | `5c92c56` |
| 11 | 未定义符号 → 补系统库（OpenSSL） | `e018c38` / `b2bcb19` |
| 12 | 构建门加 `__ubsan>0` + `DWARF<=4` | `ebbae1e` |
| 13 | 插桩计数抽样误杀 / 全库 nm | `e0bae79` / `4c2ca3c` |
| 14 | `nm` 未定义行是两列（`U name`） | `ce20e25` |
| 15 | 自愈重试改 fixpoint（错误集合哈希） | `9a2763b` |
| 16 | gate 与 mirror 注入打架（全部 `source_copy_mismatch`） | `7bb37bc` |
| — | harness 派发超时随 K 缩放 | `a207244` |

**这些对任何陌生 C 项目都成立，不含任何 GPAC/libheif 特判。**

## 五、未解决（按优先级）

1. **覆盖率在超大库上失败**（4 槽全部 `插桩构建失败`）
   - 覆盖率脚本要重编 harness + 链 363 MB 静态库，失败原因需单独定位
   - 不修则每轮都 degraded，覆盖率/guidance 永远为空
2. **harness 生成规则缺口**：调用 `gf_fatal_assert` 守卫的 API 前不检查前置条件
   - 建议：在 C harness 提示词里加通用规则"调用带 fatal_assert/precondition 的 API 前必须满足其前置条件；不确定就用高层入口"
3. **harness 派发无复用**：失败重跑会从头烧 token（本轮 8 路跑到 7 个源文件后超时，全部作废）
4. **检查器缺 fixture 自测**：今天 16 个问题里 **7 个是我自己的验证/注入逻辑互相打架**（nm 三种解析错、门与注入冲突、体检位置错…）
5. **每轮强制重建**：`ensure_ubsan_flags` 总是改写 build.sh → mtime 变新 → 3 分钟全量重建

## 六、下一步建议

```
P0  修覆盖率构建（否则 GPAC 永远 degraded，等于没有 guidance 闭环）
P1  harness 规则：fatal_assert 前置条件（把 contract-assert 噪声从 78 个降到 0）
P2  检查器 fixture 自测（每个 check 配一个"应该失败"的样本）
P3  harness 复用（失败重跑不重复烧 token）
```

## 七、环境记录

```
仓库     /home/wlk/fuzz-all-in-one（分支 fix/campaign-truth，无未提交改动）
基目录   /home/wlk/runs/gpac-v1（r1 完整产物 + 78 crash + 4 次 attempts 归档）
目标源码 /home/wlk/targets/gpac（56 MB，从 GitHub 浅克隆）
运行命令 bash bench/smoke_check.sh 或：
  ./target/release/faio campaign --crate gpac --src /home/wlk/targets/gpac \
    --base /home/wlk/runs/gpac-v1 --lang c --preset smoke --k 4
```
