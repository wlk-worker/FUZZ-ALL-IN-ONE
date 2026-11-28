/* ffz_guard.c —— 输入紧贴不可读页（guard page）的 fuzz 入口包装。
 *
 * 为什么（2026-11-23 评审，通用机制）：libFuzzer 把输入放在普通堆缓冲里，
 * "读超过 size 但仍在同一 allocation 内"的过读 ASan **看不见**；而未插桩的
 * 依赖 .so / SIMD 汇编里的过读，ASan 根本不会插检查。把输入复制到紧贴
 * PROT_NONE 页的位置后，任何越过 size 的读都会直接 SIGSEGV —— 对插桩与
 * 未插桩代码一视同仁，且不需要 LLM 改写 harness。
 *
 * 用法（机械替换，不依赖 harness 写法）：
 *   编译 harness 时加 `-DLLVMFuzzerTestOneInput=ff_harness_body`
 *   链接本文件 → 真正的入口由这里提供，先搬输入再调 body。
 *
 * 关闭开关：`FAIO_GUARD_INPUT=0`（生成端不再加宏与源文件）。
 */
/* 编译命令对**整个命令行**生效：harness TU 被 `-DLLVMFuzzerTestOneInput=ff_harness_body`
 * 改名，本文件也会被同一个宏误伤 → 必须先把名字还原，再定义真入口。 */
#ifdef LLVMFuzzerTestOneInput
#undef LLVMFuzzerTestOneInput
#endif

#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

int ff_harness_body(const uint8_t* data, size_t size);

static uint8_t* g_lo = 0;
static uint8_t* g_hi = 0;
static size_t g_cap = 0;

static void ffz_guard_init(void) {
  if (g_lo) return;
  long ps = sysconf(_SC_PAGESIZE);
  if (ps <= 0) ps = 4096;
  g_cap = (size_t)1 << 20; /* 1 MiB 上限：超过直接放行走原路径 */
  size_t total = g_cap + 3 * (size_t)ps;
  uint8_t* p = (uint8_t*)mmap(NULL, total, PROT_READ | PROT_WRITE,
                              MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  if (p == MAP_FAILED) {
    g_lo = 0;
    return;
  }
  /* 前哨页抓负索引，后哨页抓尾部过读 */
  mprotect(p, (size_t)ps, PROT_NONE);
  mprotect(p + (size_t)ps + g_cap, (size_t)ps, PROT_NONE);
  g_lo = p + (size_t)ps;
  g_hi = g_lo + g_cap;
}

int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  ffz_guard_init();
  if (!g_lo || size > g_cap || size == 0) {
    /* 退化路径：照常调用，不引入新语义 */
    return ff_harness_body(data, size);
  }
  /* 紧贴后哨页：data[size] 就是不可读页 */
  uint8_t* dst = g_hi - size;
  memcpy(dst, data, size);
  return ff_harness_body(dst, size);
}
