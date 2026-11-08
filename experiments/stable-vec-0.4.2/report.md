# stable-vec 0.4.2 — T1 已知 double-free 回放

- advisory: RUSTSEC-2026-0267（`BitVecCore::clear` panic-safety；`Vec::clear` 期间元素 Drop panic
  会跳过 occupancy/len 更新，容器 Drop 再次 clear 同一槽 → 二次释放）。
- known = true；这不是 novel，不计入 novel 指标。
- profile: release + `panic = "unwind"` + ASan（cargo fuzz build --sanitizer=address）。
- harness 由 agent 生成（含 `FF_HARNESS_HINT` 的 fix-diff 线索，未提供 PoC 字节）。

## 校准（人写，不计入 confirmed）

`fuzz/fuzz_targets/calib.rs` 用“Drop 首次 panic、之后不 panic + Box 字段”触发：
`==ERROR: AddressSanitizer: attempting double-free`，输入 `[0x0a]`。

## T1（agent harness）

1. agent 生成 2 个 canonical harness（V1，gate admitted）。
2. 首次 replay 暴露工具 bug：`arbitrary 1.x` 对空输入返回 `Ok([0,0,0])`，`next_op` 无限返回记录，
   导致空输入 OOM/hang。已在 wrapper 加 `if u.len() < 3 { return None; }`（commit）。
3. 修复后 `campaign-set` 2 槽均崩；harness_0001 的 artifact
   `00 00 01 00 00 00 05 00 00`（push(panicking)、push(normal)、clear）。
4. 3 次重放均 `exit=1`，ASan `attempting double-free`，归一化后栈顶一致。
5. triage = `candidate`（ASan 硬证据；crate_frame 为 null，因为当前 ASan 栈未符号化到源码行）。

## 复现

```bash
cd /home/wlk/runs/t1-stable-vec/r1
./fuzzers/fuzzer_0001/harness_0001 ./fuzzers/fuzzer_0001/crashes/crash-c930f3c140e521ca77edf67da119f9368e99b60a
```

## 限制 / 下一步

- 仍是 `candidate`：需要人工对照 advisory/修复 diff 签字后才升级为 `confirmed_known`；
  CTO 的 confirmed 定义还要求 source/binary sha + 3/3 重放（manifest 已记录）。
- ASan 栈未符号化到 crate 源码行 → `crate_frame` 为空；需要在 build 里保留 debug line info 或
  用 `addr2line` 补栈，triage 才能给出 crate 源位置。
- 未跑 T2（bytes 1.11.0）与 novel（arrayvec）。
