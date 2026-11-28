/* ffz_oracle.h —— 通用"格式级不变量"断言（不绑定任何具体库/格式）。
 *
 * 为什么（2026-11-23 评审）：逻辑类缺陷与"不崩的越界"没有 sanitizer 信号，
 * 但**部分**格式存在可机械验证的不变量：
 *   - 长度守恒：头部声明的长度 == 实际消费/写出的字节数
 *   - 往返等价：decode → encode → decode 得到等价结果
 *   - 截断拒绝：被截断的输入必须返回错误，而不是"成功但少读了"
 * 这些都能写成断言，违反时直接 trap → libFuzzer 记为 crash → 进 artifact 链。
 *
 * 用法（由 harness 作者自行判断是否适用；不适用就不要写）：
 *   FAIO_ORACLE_LEN("iloc.extent", declared, consumed);
 *   FAIO_ORACLE_EQ ("roundtrip", a_digest, b_digest);
 *   FAIO_ORACLE(cond, "name");            // 任意布尔不变量
 *
 * 约定：
 *   - 失败时向 stderr 打印 `ORACLE:<name>:...`，再 `__builtin_trap()`
 *     （triage 侧见到 `ORACLE:` 归为 oracle 类，而不是 sanitizer 类）。
 *   - 只写**格式自身承诺**的不变量；不要为了让断言成立而放宽/吞掉错误返回。
 */
#ifndef FFZ_ORACLE_H
#define FFZ_ORACLE_H

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

#define FAIO_ORACLE_FAIL(name)                                                   \
  do {                                                                         \
    fprintf(stderr, "ORACLE:%s:failed\n", (name));                             \
    fflush(stderr);                                                            \
    __builtin_trap();                                                          \
  } while (0)

/* 任意布尔不变量 */
#define FAIO_ORACLE(cond, name)                                                  \
  do {                                                                         \
    if (!(cond)) FAIO_ORACLE_FAIL((name));                                       \
  } while (0)

/* 长度守恒：声明的长度必须等于实际消费/写出的长度 */
#define FAIO_ORACLE_LEN(name, declared, actual)                                  \
  do {                                                                         \
    unsigned long long _d = (unsigned long long)(declared);                    \
    unsigned long long _a = (unsigned long long)(actual);                      \
    if (_d != _a) {                                                            \
      fprintf(stderr, "ORACLE:%s:declared=%llu actual=%llu\n", (name), _d, _a);\
      fflush(stderr);                                                          \
      __builtin_trap();                                                        \
    }                                                                          \
  } while (0)

/* 两个结果必须逐位一致（往返等价 / 双通道一致） */
#define FAIO_ORACLE_EQ(name, a, b)                                               \
  do {                                                                         \
    unsigned long long _x = (unsigned long long)(a);                           \
    unsigned long long _y = (unsigned long long)(b);                           \
    if (_x != _y) {                                                            \
      fprintf(stderr, "ORACLE:%s:a=%llu b=%llu\n", (name), _x, _y);            \
      fflush(stderr);                                                          \
      __builtin_trap();                                                        \
    }                                                                          \
  } while (0)

/* 截断输入必须被拒绝（返回非 0 视为"接受了被截断的输入"） */
#define FAIO_ORACLE_TRUNC_REJECT(name, rc_got)                                   \
  do {                                                                         \
    if ((rc_got) == 0) FAIO_ORACLE_FAIL((name));                                 \
  } while (0)

#endif /* FFZ_ORACLE_H */
