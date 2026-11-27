// 共享内存镜像：在调用目标之前，把当前 fuzz 输入写进 /dev/shm 的环形槽位。
//
// 为什么需要（2026-11-18 实测）：harfbuzz 的深递归栈溢出 239 次，crash artifact
// 一个都没留下 —— 栈耗尽时连 ASan 的备用信号栈都投递不进去，进程裸死、libFuzzer
// 来不及写盘。调大栈会把这个漏洞藏掉，不能做。
//
// 解法：让输入在目标开始执行**之前**就存在于另一个进程可见的地方。崩溃后由编排器
// （不会死的那个进程）读出来，再用单输入重放确认。可靠性不依赖死亡方式、不依赖信号
// 处理器、不依赖 ASan。
//
// 布局：header(16B) + ring * (seq 8B + len 4B + MAXLEN 字节)
//   写入顺序：先写 bytes 与 len，最后写 seq（release 序）→ 读者按 seq 判完整。
//
// 环境变量：
//   FFZ_SLOT     槽位文件路径（不设 = 整个机制不启用，静默降级）
//   FFZ_RING     环长度（默认 8）
//   FFZ_MAX_LEN  单条最大字节数（默认 262144）

#define _GNU_SOURCE
#include <fcntl.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#define FFZ_MAGIC 0x314D5A4F465A5A46ULL /* "FZZFOZM1" */

static unsigned char *g_map = NULL;
static uint32_t g_ring = 0;
static uint32_t g_maxlen = 0;
static uint64_t g_seq = 0;

static uint32_t env_u32(const char *name, uint32_t dflt) {
    const char *v = getenv(name);
    if (!v || !*v) return dflt;
    long n = strtol(v, NULL, 10);
    if (n <= 0 || n > (1L << 24)) return dflt;
    return (uint32_t)n;
}

__attribute__((constructor)) static void ffz_mirror_init(void) {
    const char *slot = getenv("FFZ_SLOT");
    if (!slot || !*slot) return; /* 未启用 */
    g_ring = env_u32("FFZ_RING", 8);
    g_maxlen = env_u32("FFZ_MAX_LEN", 262144);
    size_t rec = 8 + 4 + (size_t)g_maxlen;
    size_t total = 16 + (size_t)g_ring * rec;
    int fd = open(slot, O_RDWR | O_CREAT, 0600);
    if (fd < 0) return;
    if (ftruncate(fd, (off_t)total) != 0) {
        close(fd);
        return;
    }
    void *m = mmap(NULL, total, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    close(fd);
    if (m == MAP_FAILED) return;
    g_map = (unsigned char *)m;
    uint64_t magic;
    memcpy(&magic, g_map, 8);
    if (magic != FFZ_MAGIC) {
        /* 首次使用：写头 */
        memcpy(g_map, &(uint64_t){FFZ_MAGIC}, 8);
        memcpy(g_map + 8, &g_ring, 4);
        memcpy(g_map + 12, &g_maxlen, 4);
    }
}

/// 记录当前输入。绝不做分配、绝不开文件、绝不 hash —— 热路径只允许一次 memcpy。
/// 写入失败一律静默（可选机制不能把 fuzz 搞挂）。
void ffz_mirror_record(const uint8_t *data, size_t size) {
    if (!g_map || !g_ring) return;
    uint32_t idx = (uint32_t)(g_seq % g_ring);
    size_t rec = 8 + 4 + (size_t)g_maxlen;
    unsigned char *base = g_map + 16 + (size_t)idx * rec;
    uint32_t copy = size > g_maxlen ? g_maxlen : (uint32_t)size;
    /* 先写内容与长度 */
    memcpy(base + 12, data, copy);
    uint32_t len = (uint32_t)size;
    memcpy(base + 8, &len, 4);
    /* 最后写 seq（release）：读者看到 seq 就说明这条完整 */
    g_seq += 1;
    __atomic_store_n((uint64_t *)base, g_seq, __ATOMIC_RELEASE);
}
