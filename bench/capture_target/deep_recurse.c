// 捕捉能力回归靶子：栈溢出（CWE-674）
//
// 设计依据（2026-11-18 专家实测）：非 fork + ASLR 开时栈溢出 artifact 落盘率 8/10，
// 关 ASLR（setarch -R）后 20/20。这个靶子用来验证「关了 ASLR 就能稳定拿到 artifact」。
//
// 注意：必须 noinline + 递归之后还有副作用，否则 clang 会把递归优化成循环、
// 栈不会增长（实测 -O1 下 400KB 输入也不崩）。
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static volatile int sink;

__attribute__((noinline)) static int depth(const uint8_t *data, size_t size, size_t i) {
    volatile char pad[512];
    memset((void *)pad, (int)(i & 0xff), sizeof pad);
    if (i >= size) {
        sink += pad[0];
        return 1;
    }
    int r = depth(data, size, i + 1);
    sink += pad[0];
    return r + 1;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0 || data[0] != 'X') return 0;
    (void)depth(data, size, 1);
    return 0;
}
