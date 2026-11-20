#!/usr/bin/env python3
"""D2：注入一个"条件可达的 OOB write"。

触发：输入以 RIFF + 0xFEFE 开头。
缺陷：malloc(4) 之后越界写 8 字节 → ASan heap-buffer-overflow (WRITE)。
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
    print("FAIL 锚点没找到")
    sys.exit(1)

inject = anchor + """

  // === INJECTED DEFECT D2 (bench) ===
  if (data_size >= 6 && data[0] == 'R' && data[1] == 'I' && data[2] == 'F' &&
      data[3] == 'F' && data[4] == 0xFE && data[5] == 0xFE) {
    unsigned char* tmp = (unsigned char*)malloc(4);
    if (tmp != NULL) {
      int k;
      for (k = 0; k < 8; ++k) tmp[k] = (unsigned char)k; /* OOB write */
      free(tmp);
    }
  }
  // === END INJECTED DEFECT D2 ==="""

src = src.replace(anchor, inject, 1)
io.open(f, "w", encoding="utf-8", newline="\n").write(src)
print("ok D2 已注入:", f)
