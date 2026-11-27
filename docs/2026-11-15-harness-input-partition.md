# Harness 输入分区协议（C / append-only）

## 1. 先纠正因果：追加代码没有“抢走”精英已消费的字节

`r2/harnesses/harness_0002.c` 的 `deepen_2(data, size, &pos)` 在 `harness()` 第 271 行，
精英的 12 步循环在第 268 行已经结束。对**同一个输入**，精英看到的字节与
`harness_0001.c` 完全相同。追加代码在精英之后运行，不可能把已经消费的字节拿回去。

`r2/state/variant_checks.json` 的 `loss=38` 也不是 38 条库分支：

- 35 条是 `build/harness_0001.c` → `build/harness_0002.c` 的**行号平移**；
- 3 条才是库分支：`arraylist.c:156:27`、`printbuf.c:150:37`、`json_util.h:1564:2`。

`62` 是 `coverage/union.json` 的 `union_in_denominator`；它排除了 48 条新 harness
自身分支。`r1` 的 95 里约有 35 条 harness 分支（r1 的分母就是由 r1 的 harness 建的），
所以这是**两个口径**：按库代码算，r1 约 59–60，r2 是 62，并没有 95→62 的塌陷。
r2 真正丢的库分支只有 3 条，新增 9 条。

同时 `r2/fuzzers/fuzzer_0002/lineage.json` 显示 `copied_files=0`：变体没有继承精英
corpus。它没有造成 38 条库分支丢失，但会让每一轮重新发现精英已经拿到的输入，
是必须修的配套问题。

结论：**先修 loss 口径和 corpus 继承；分区协议从本轮起作为硬约束落地，防止
tail 代码与精英争抢同一段输入、并让“新代码是否碰了精英字节”可机械判定。**

## 2. 输入分区协议

精英继续用原来的 `data[0..]` 和 `pos`；追加代码只用 `data[ELITE_SPAN..]` 和自己的
游标。两段在**同一输入内**不共用游标；任何追加代码都不得出现 `pos`。

```c
#define ELITE_SPAN 64u

static void deepen_N(const uint8_t *d, size_t n)
{
    size_t tp = ELITE_SPAN;          /* 独立游标，不是精英的 pos */
    uint8_t b = take(d, n, &tp);    /* n <= ELITE_SPAN 时返回 0 */
    /* ... 确定性调用 + b 驱动的目标调用 ... */
}

/* harness() 最后一行之前 */
deepen_N(data, size);
```

### split 怎么选

固定常量，**不是首字节，也不是 `size` 的比例**：

- 首字节本身属于精英流，消费它会整体平移精英映射，而且受输入控制、不稳定；
- `size` 比例会随 fuzzer 增删输入漂移，tail 的起点不固定；
- 精英的 `pos` 是“剩余字节”游标，从 `pos` 起读会让 tail 被饿死，且和精英共享状态。

`64 = 12 步 × 每步最多 5 字节 = 60，向上取整`。`harness_0001` 每步最多
`op(1) + pick idx(1) + pick cnt(1) + mkval(1) + int 值(1) = 5`。`ELITE_SPAN` 只能改大，
不能改小；精英读得更多时必须同步提高。

当前 corpus 最大长度只有 52–58，`data[64..]` 一开始拿不到字节。因此
`build_plans` 对每个 C 槽写一个 `ELITE_SPAN + 64` 字节的确定性 bootstrap seed
（`fuzzers/fuzzer_<id>/corpus/zz_elite_tail_bootstrap.bin`），不产生 LLM 调用。

## 3. 任务模板可替换措辞

```text
## 输入分区（C 追加代码的硬约束）
精英的 12 步只消费 data[0..]；追加代码必须消费另一段 data[ELITE_SPAN..]，两段不许共用游标。
- helper 放在 harness() 之前（take 已定义），调用放在 harness() 最后一行之前；在 helper 正上方写 #define ELITE_SPAN 64u（64 = 12 步 × 每步最多 5 字节 = 60 向上取整；只能改大，不能改小，也不要用输入字节或 size 推导）。
- helper 签名固定为 static void deepen_N(const uint8_t *d, size_t n)；函数内第一行写 size_t tp = ELITE_SPAN;。
- helper 内所有取字节都写 take(d, n, &tp)；不许出现 pos，不许直接写 d[0..]，不许读回精英段。
- 调用行固定写 deepen_N(data, size);；不许传 &pos。
- n <= ELITE_SPAN 时 take 返回 0，继续执行确定性调用；不要为了拿字节去读精英段。
```

这段由 `crate::evolve::c_tail_partition_prompt()` 生成，C 语言的精英轮自动注入；
其它语言为空串。

## 4. 机械校验（不靠模型自觉）

### 4.1 源码级：一行检查

两条纯函数，gate 在 `run_campaign_set` 的 append-only 检查之后调用：

1. `elite_lines_preserved(elite, candidate)`：精英的每个非空行必须按原顺序出现在
   变体里。允许插入，禁止改/删/重排。它比 `call_seq` 强：改 `STEPS`、改 `take`、
   改循环条件都不会改调用名，但会改输入映射。
2. `c_tail_partition_violation(src)`：
   - `#define ELITE_SPAN <整数>` 在 helper 之前，且 `>= 64`；
   - 恰好一个 `static void deepen_*`，签名 2 个参数、不含 `pos`；
   - helper 内有 `size_t ... = ELITE_SPAN`，且没有 `pos`、没有 `d[`；
   - 调用是 `deepen_N(data, size)`，不传 `&pos`。

两者合起来就是输入映射不变量：精英行未变 → `12 × 5 = 60` 的读上界不变；
tail 从 64 起且不出现 `pos` → 追加代码不可能读精英段。因此同一输入下精英的
字节序列与精英本体完全一致。

不合格的槽位直接剔除，`state/slot_status` 记为 `elite_lines_changed` 或
`tail_partition:<reason>`，不跑 campaign。

一行回归：

```bash
cargo test -p faio-agents --lib elite_lines_preserved
cargo test -p faio-agents --lib c_tail_partition
```

### 4.2 覆盖档案级：先统一口径

`variant_checks.loss` 现在只算**库代码**；harness 行号平移单独记在
`loss_harness`，全量记在 `loss_all`。对 r1/r2 的证据：

```text
loss_all=38, loss_harness=35, loss=3
```

一行检查（路径按 `build/harness_` 排除；同一 corpus 重放时必须为 0。对现有 r1/r2 会输出 3，这是 corpus 差异，不是映射证据）：

```bash
python3 -c 'import json,sys; L=lambda p:{(b["file"],b["line"],b["col"]) for b in json.load(open(p))["branches"] if b["count"] and "/build/harness_" not in b["file"]}; a,b=map(L,sys.argv[1:]); d=a-b; print(len(d)); sys.exit(bool(d))' r1/fuzzers/fuzzer_0001/coverage/profile.json r2/fuzzers/fuzzer_0002/coverage/profile.json
```

但这仍是**不同 corpus** 的比较，只能说明“这一路没覆盖”，不能单独证明
“输入映射被扰动”。要证明映射，必须用**同一份 corpus** 重放精英和变体：
两者对同一批输入的库分支集合必须满足 `elite ⊆ variant`。当前 `faio coverage`
按槽位自己的 corpus 跑，所以这条检查要等 coverage 增加 `--corpus` 覆盖参数，
或先把精英 corpus 复制到临时槽位再跑。

## 5. 配套修复

1. `build_plans` 对所有“有精英父代”的变体继承精英 corpus（不再只给逐字节复制体）；
2. C 槽位写 tail bootstrap seed；
3. `loss` 剔除 `build/harness_*` 行号平移，新增 `loss_all` / `loss_harness`；
4. 未改 `faio coverage` 的 corpus 选择；同 corpus 差分重放是下一步。
