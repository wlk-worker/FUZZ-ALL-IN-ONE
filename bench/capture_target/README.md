# 捕捉能力回归靶子

`deep_recurse.c` —— 输入首字节为 `X` 时按剩余字节数递归，每层 512 字节栈帧。
用于验证「栈溢出的 crash artifact 能不能落盘」。

## 为什么需要它

2026-11-18 实测：harfbuzz 的栈溢出崩溃 239 次，**artifact 一个都没留下**——
栈耗尽时 ASan 的信号帧也投递不到备用栈，进程裸死、日志 0 行。

专家的合成靶子实测结论：

```
非 fork + ASLR 开      → 落盘 8/10（2 次裸死）
非 fork + setarch -R   → 落盘 20/20
```

所以这个靶子就是用来回归验证 `setarch -R` 是否真的在切片执行器里生效。

## 用法

```bash
clang -fsanitize=fuzzer,address -O1 -g deep_recurse.c -o deep_recurse

# 造一个必然栈溢出的输入（首字节 X，后面 200000 字节推进 20 万层）
python3 -c "import sys; sys.stdout.buffer.write(b'X' + b'A'*200000)" > deep.bin

# 不开 setarch（预期可能裸死）
./deep_recurse deep.bin

# 开 setarch（预期稳定落盘 crash-*）
setarch -R ./deep_recurse deep.bin
```
