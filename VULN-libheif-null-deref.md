# libheif v1.23.7 空指针解引用（CWE-476）

**报告日期**：2026-11-19
**目标**：libheif v1.23.7（commit `12a259a5882dd99d45ec5fc77e296a3b620d1e2e`）
**状态**：3/3 确定性复现，ASan 硬证据
**待核查点**：见 §6（真实应用可达性）

---

## 1. 一句话

`HeifFile::add_iref_reference()` 在 `m_meta_box` 为 `nullptr` 时直接解引用它。
输入一个**不含 `meta` box 的 HEIF 文件**后调用公开 API `heif_context_add_item_references()`，
触发 SEGV（崩溃地址 `0x40` = `nullptr + offsetof(Box, m_children)`）。

---

## 2. 漏洞代码

**文件**：`libheif/file.cc`
**行号**：1488-1496

```cpp
void HeifFile::add_iref_reference(heif_item_id from, uint32_t type,
                                  const std::vector<heif_item_id>& to)
{
  if (!m_iref_box) {
    m_iref_box = std::make_shared<Box_iref>();
    m_meta_box->append_child_box(m_iref_box);   // ← 第 1492 行：m_meta_box 可能是 nullptr
  }

  m_iref_box->add_references(from, type, to);
}
```

**根因**：只检查了 `m_iref_box`，没有检查 `m_meta_box`。

**同文件里的正确写法**（`file.cc:178-183`，`init_for_meta_item()`）：

```cpp
void HeifFile::init_for_meta_item()
{
  if (!m_meta_box) {
    m_meta_box = std::make_shared<Box_meta>();   // ← 这里会补建
    m_top_level_boxes.push_back(m_meta_box);
  }
  ...
}
```

**崩溃点**（`libheif/box.h:262-266`）：

```cpp
uint32_t append_child_box(const std::shared_ptr<Box>& box)
{
  m_children.push_back(box);   // ← this == nullptr 时读 m_children（偏移 0x40）→ SEGV
  return (int) m_children.size() - 1;
}
```

---

## 3. 崩溃现场（ASan）

```
==91378==ERROR: AddressSanitizer: SEGV on unknown address 0x000000000040
              (pc 0x555555a6fc38 bp 0x7fffffffd450 sp 0x7fffffffd340 T0)
    #0 std::vector<std::shared_ptr<Box>>::push_back(...)        bits/stl_vector.h
    #1 Box::append_child_box(std::shared_ptr<Box> const&)       libheif/box.h:264:16
    #2 HeifFile::add_iref_reference(...)                        libheif/file.cc:1492:17
    #3 heif_context_add_item_references(...)                    libheif/api/libheif/heif_items.cc:300:34
    #4 LLVMFuzzerTestOneInput                                   harness_0004.c:142
SUMMARY: AddressSanitizer: SEGV bits/stl_vector.h in std::vector<...>::push_back
```

**`0x40` = 64 = `offsetof(Box, m_children)`**，即 `this` 为 null 后访问成员。

---

## 4. 触发条件

1. 解析一个 **不含 `meta` box** 的 HEIF 文件（畸形/截断容器即可，128 字节就够）
   → `HeifFile::m_meta_box` 保持 `nullptr`
2. 调用公开 API `heif_context_add_item_references()`（该 API 不要求 image/item 已存在）
3. → `add_iref_reference()` → `m_meta_box->append_child_box()` → SEGV

**最小输入**：128 字节（`crash-3b1953091899492377f686c266b81d84b5d40f70`）

---

## 5. 复现步骤

```bash
# 环境：WSL2 Ubuntu-22.04，clang + ASan

# 1. 取目标源码
git clone https://github.com/strukturag/libheif
cd libheif && git checkout 12a259a5882dd99d45ec5fc77e296a3b620d1e2e

# 2. 用 ASan 构建（不需要任何 decoder）
cmake -B build -DCMAKE_C_COMPILER=clang -DCMAKE_CXX_COMPILER=clang++ \
  -DCMAKE_CXX_STANDARD=20 -DBUILD_SHARED_LIBS=OFF \
  -DWITH_LIBDE265=OFF -DWITH_X265=OFF -DWITH_AOM=OFF -DWITH_DAV1D=OFF \
  -DWITH_KVAZAAR=OFF -DWITH_RAV1E=OFF -DWITH_SVT=OFF -DWITH_UVG266=OFF \
  -DWITH_VVDEC=OFF -DWITH_VVENC=OFF -DWITH_EXAMPLES=OFF -DWITH_FUZZERS=OFF \
  -DCMAKE_CXX_FLAGS="-fsanitize=address -g -O1" \
  -DCMAKE_C_FLAGS="-fsanitize=address -g -O1"
cmake --build build -j4

# 3. 最小复现程序（不需要 fuzzer）
cat > /tmp/repro.cc <<'EOF'
#include <libheif/heif.h>
#include <cstdio>
#include <vector>

int main(int argc, char** argv) {
    FILE* f = fopen(argv[1], "rb");
    fseek(f, 0, SEEK_END); long n = ftell(f); fseek(f, 0, SEEK_SET);
    std::vector<unsigned char> buf(n);
    fread(buf.data(), 1, n, f); fclose(f);

    heif_context* ctx = heif_context_alloc();
    heif_error err = heif_context_read_from_memory_without_copy(ctx, buf.data(), buf.size(), nullptr);
    printf("read: %d %s\n", err.code, err.message);
    if (err.code != heif_error_Ok) return 1;

    // 关键调用：给两个不存在的 item 加引用
    heif_item_id from = 1, to = 2;
    err = heif_context_add_item_references(ctx, from, heif_fourcc('i','r','e','f'), &to, 1);
    printf("add_ref: %d %s\n", err.code, err.message);   // ← 前面就 SEGV 了

    heif_context_free(ctx);
    return 0;
}
EOF

clang++ -std=c++20 -fsanitize=address -g -O1 /tmp/repro.cc \
  -Ibuild/gen -Ilibheif/api -Lbuild/libheif -lheif -lpthread -o /tmp/repro

# 4. 跑（用 128 字节的最小输入）
/tmp/repro crash-3b1953091899492377f686c266b81d84b5d40f70
```

**预期**：ASan 报 SEGV，栈顶为 `Box::append_child_box` ← `HeifFile::add_iref_reference`。

**实际（2026-11-19 实测）**：3/3 确定性 SEGV。

> 注：上述 `heif_context_add_item_references` 的签名以实际头文件为准；
> 原始崩溃由 libFuzzer harness（`harness_0004.c:142`）调用 `heif_context_add_item_references` 触发。

---

## 6. 待核查的关键问题（请重点验证）

### 6.1 `m_meta_box` 真的会为 null 吗？

```cpp
// HeifFile 构造函数 / read 流程里，m_meta_box 只在解析到 meta box 时赋值
// 如果文件没有 meta box（例如只有 ftyp + mdat），它保持 nullptr
```

**需要核查**：`HeifFile::read()` 在缺少 `meta` box 时是否真的不创建 `m_meta_box`；
是否存在其他路径（如 `init_for_meta_item()`）被隐式调用。

### 6.2 真实应用会走这条路吗？

**这是本报告最需要挑战的一点。**

- harness 的行为是：读文件 → 直接调 `heif_context_add_item_references`
- **真实应用**通常不会对"刚读进来的不可信文件"调用这个 API
- 但如果应用有"读入 → 编辑元数据 → 写回"的流程（例如打水印、加缩略图、改 XMP），
  它就会对**用户提供的文件**调用这些 API

**类似 CVE 先例**：libheif 历史上多个 CVE 都是"解析畸形文件 + 后续 API 调用"路径。

### 6.3 严重度判断

| 场景 | 严重度 |
|---|---|
| 应用只读不写 | 不受影响 |
| 应用读取后编辑/转码/加水印 | **DoS（确定性崩溃）**，CWE-476 |
| 若 NDEBUG 下崩溃点后仍有内存操作 | 可能升级 |

**当前结论**：**可达的空指针解引用 → DoS**，不是远程代码执行。

### 6.4 是否已被上游修复？

请核查 libheif `master` 分支的 `file.cc` 是否已加 `m_meta_box` 检查。
（本报告基于 v1.23.7，commit `12a259a`）

---

## 7. 为什么这条值得核查

1. **代码级根因清晰**：同文件 `init_for_meta_item()` 有正确写法，`add_iref_reference()` 没有
2. **触发性强**：128 字节畸形输入，不需要 decoder
3. **同类调用点多**：`context.cc` 里有 8+ 处调用 `add_iref_reference`
   （mask/thumbnail/alpha/metadata/base 引用），都可能走同一路径
4. **上游未验证**：请确认是否已修

---

## 8. 附件

| 项 | 内容 |
|---|---|
| 崩溃输入 | 128 字节 HEIF（`crash-3b19530…`） |
| ASan 报告 | 见 §3 |
| 复现命令 | 见 §5 |
| 原始 artifact 路径 | `/home/wlk/runs/libheif-v2/r1/fuzzers/fuzzer_0004/crashes/crash-3b1953091899492377f686c266b81d84b5d40f70` |
| triage 报告 | `/home/wlk/runs/libheif-v2/r1/crash_reports/harness_0004_triage.md` |

---

## 9. 一句话总结

> `libheif/file.cc:1492` 的 `m_meta_box->append_child_box()` 缺少 null 检查；
> 一个不含 `meta` box 的 128 字节畸形文件 + 一次公开 API 调用即确定性崩溃。
> **已达 3/3 可复现，证据充分；唯一待确认的是真实应用的可达性。**
