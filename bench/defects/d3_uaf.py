#!/usr/bin/env python3
"""D3：注入一个"条件可达的 use-after-free"。

触发：输入以 RIFF + 0xFDFD 开头。
缺陷：free 之后继续读该块 → ASan heap-use-after-free。
（与 readline 那个真实 UAF 同类，用于验证 triage 的"释放点在库内"分支。）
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

  // === INJECTED DEFECT D3 (bench) ===
  if (data_size >= 6 && data[0] == 'R' && data[1] == 'I' && data[2] == 'F' &&
      data[3] == 'F' && data[4] == 0xFD && data[5] == 0xFD) {
    unsigned char* tmp = (unsigned char*)malloc(32);
    if (tmp != NULL) {
      volatile unsigned int use = 0;
      tmp[0] = 1;
      free(tmp);
      use += tmp[0]; /* use-after-free */
      (void)use;
    }
  }
  // === END INJECTED DEFECT D3 ==="""

src = src.replace(anchor, inject, 1)
io.open(f, "w", encoding="utf-8", newline="\n").write(src)
print("ok D3 已注入:", f)
