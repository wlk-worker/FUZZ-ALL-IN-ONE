#!/usr/bin/env python3
"""D1：注入一个"条件可达的 OOB read"到 libwebp 的 ParseHeadersInternal。

触发条件：输入以 RIFF + 0xFFFF 开头（6 字节）。
缺陷：在 data_size 处读 4 字节 → 必然越界（缓冲区恰好 data_size）。

为什么这样设计：
  · 必须**条件可达**（要靠魔数），否则每个输入都崩，测不出 harness 的能力
  · 必须是 ASan 能抓的内存错误（不是逻辑错）
  · 1 处改动，便于确认"命中的就是这个"
"""
import io, sys
import pathlib

root = pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else ".")
f = root / "src/dec/webp_dec.c"
src = io.open(f, encoding="utf-8").read()

anchor = """  if (data == NULL || data_size < RIFF_HEADER_SIZE) {
    return VP8_STATUS_NOT_ENOUGH_DATA;
  }"""
if anchor not in src:
    print("FAIL 锚点没找到（源码版本变了？）")
    sys.exit(1)

inject = anchor + """

  // === INJECTED DEFECT D1 (bench) ===
  if (data_size >= 6 && data[0] == 'R' && data[1] == 'I' && data[2] == 'F' &&
      data[3] == 'F' && data[4] == 0xFF && data[5] == 0xFF) {
    volatile unsigned int leak = 0;
    leak += data[data_size];
    leak += data[data_size + 1];
    leak += data[data_size + 2];
    leak += data[data_size + 3];
    (void)leak;
  }
  // === END INJECTED DEFECT D1 ==="""

src = src.replace(anchor, inject, 1)
io.open(f, "w", encoding="utf-8", newline="\n").write(src)
print("ok D1 已注入:", f)
