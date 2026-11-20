#!/usr/bin/env python3
"""D1（确定性版）：注入 OOB + **同时放一个必然触发的种子**。

上一版的问题：基准能不能过取决于 LLM 写的 harness 是否走到 ParseHeadersInternal。
改成确定性：
  · 注入点仍然条件可达（RIFF + 0xFFFF）
  · 但在 `examples/` 下放一个以该魔数开头的样本 → 收割器自动收进种子池
  · 任何"把字节喂进库"的 harness 都会在第一个种子上就崩

这样基准测的是**管道是否通**（harness→fuzz→ASan→triage→record→report），
而不是"LLM 这次挑的入口对不对"——后者是另一个指标，不该混进回归测试。
"""
import io, sys
import pathlib

root = pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else ".")
dec = root / "src/dec/webp_dec.c"
src = io.open(dec, encoding="utf-8").read()

anchor = """  if (data == NULL || data_size < RIFF_HEADER_SIZE) {
    return VP8_STATUS_NOT_ENOUGH_DATA;
  }"""
if anchor not in src:
    print("FAIL 锚点没找到")
    sys.exit(1)

inject = anchor + """

  // === INJECTED DEFECT D1 (bench) ===
  if (data_size >= 6 && data[0] == 'R' && data[1] == 'I' && data[2] == 'F' &&
      data[3] == 'F' && data[4] == 0xFF && data[5] == 0xFF) {
    volatile unsigned int leak = 0;
    leak += data[data_size];
    leak += data[data_size + 1];
    (void)leak;
  }
  // === END INJECTED DEFECT D1 ==="""
src = src.replace(anchor, inject, 1)
io.open(dec, "w", encoding="utf-8", newline="\n").write(src)
print("ok D1 注入:", dec)

# 必然触发的种子：RIFF + 0xFFFF + 填充（放进 examples/，收割器会收）
seed = root / "examples/zz_bench_trigger.webp"
seed.parent.mkdir(parents=True, exist_ok=True)
payload = b"RIFF\xff\xff\xff\xffWEBPVP8 " + b"\x00" * 24
seed.write_bytes(payload)
print(f"ok 触发种子: {seed} ({len(payload)}B)")
