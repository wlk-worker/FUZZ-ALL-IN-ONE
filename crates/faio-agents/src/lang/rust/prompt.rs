//! Rust harness 提示词：危险站点清单 + 边界族 + 生成/种子提示。
//!
//! 语言分支从这里分出去；共用派发在 `crate::prompt`。


pub fn harness_prompt(
    crate_name: &str,
    src_root: &str,
    out_root: &str,
    harness_id: &str,
    campaign_budget_s: u64,
    constraint: &str,
) -> String {
    let site_block = unsafe_site_block(src_root);
    // 前置状态清单：把守卫表达式翻译成"输入该长成什么形状"。
    // 没有它，prompt 只能告诉 agent"打哪里"，不能告诉"打成什么形状"。
    let precondition_block = crate::lang::rust::precondition::render(std::path::Path::new(src_root), 16);
    format!(
        "\
你是 **HarnessGeneratorAgent**（Rust 版）。任务：为 crate `{crate_name}` 写一个能编译、
能被 libFuzzer 驱动的 harness，并把它编译到通过。

## 本轮 target 契约（最高优先级，先读这个）
{constraint}

契约里的每一个 target 都必须在 harness 里**被真实调用**，至少一次，且实参由输入派生。
只编译通过不算完成。
注意区分两个概念：「**panic 契约**」是**不许踩**的边界（踩到就是 harness 的错），
「**覆盖目标**」才是要打到的 API 分支；不要为了「覆盖 panic 边」去构造必然 panic 的调用。

{precondition_block}
**唯一目标**：输入要走到任务点名的**未覆盖分支**（`branch: 文件:行`），不是把 API 都调一遍。

## 目标定位（≤4 个读动作；先打 1 个目标，编译通过后再补其余）
1. 抄出任务里每个 `branch: <file>:<line>`；没给行号就用任务点名的函数搜定义，
   取它**第一个受输入影响的条件分支**。
2. `open('SRC/<file>')` + 定位到该行，只读三件事：函数签名、**进入该行的条件**
   （类型/非空/长度·容量阈值/flag）、**条件由哪几个字节决定**。
3. 先构造满足条件的状态，再调用目标；示例代码只抄调用配对，不抄它的参数
   （示例只走成功路径，照抄永远打不到边界）。

## 输入
`u` 是调用者给的**任意字节**：可能为空、可能不是 UTF-8、可能不是任何已知格式。
字节没有预定义含义，也没有预置解码器——**你的 harness 就是解码器**。
- 目标要 `&[u8]` / `&str` / `impl Read`：把剩余字节整段交给它
  （`u.peek_bytes(u.len())` 或 `u.take_rest()`）。解析失败是正常的 fuzz 结果，不是错误，
  不要因此提前 return。
- 目标要状态机式的操作：你自己定义「字节 → 方法调用」的映射，宽度随意（1/2/3/4 字节都行），
- **读输入只许用工具提供的三个 helper**：`rest(u) -> Vec<u8>`（剩余全部）、
  `peek(u, n) -> &[u8]`（看 n 个，不够给空切片）、`take_bytes(u, n) -> Vec<u8>`（消费 n 个）。
  **不要直接调 `u.take_rest()` / `u.peek_bytes()`**：
  前者按值消费会报 `E0507`，后者返回 `Option` 会报 `E0599`——这两个错实测让 4/4 路全废。
- **参数必须走边界族，不要用 `u64` 全域再取模**（2026-11-28 复核 agent-134：C 侧 4 条
  confirmed 全在解析路径的**边界态**，而 Rust 侧随机字节几乎不可能落到 `len==cap`）：
  长度/索引类参数从 `0`、`1`、`2`、`len-1`、`len`、`len+1`、`cap-1`、`cap`、`cap+1`、
  `usize::MAX/2` 里挑；`cap` 拿不到时用「已 push 的元素数」代替，先把容器推到接近满，
  再做插入/删除/扩容 —— **状态序列比单次调用更值钱**。
  写法示例（不是规定）：`let pick = u.arbitrary::<u8>().unwrap_or(0) % 8;` 然后按 0..7
  分别取 `0`、`1`、`len-1`、`len`、`cap-1`、`cap`、`cap+1`、`u.arbitrary::<usize>() % (len+2)`
  —— 用 if 链或 match 都行，关键是**别跳过边界那几档**。
- 目标要标量/元组/枚举：`u.arbitrary()` / `u.int_in_range(..)` 直接取。

## 路径
- 源码树：`{src_root}`（用 `SRC/` 前缀访问，例如 `SRC/src/lib.rs`）
- 产物目录：`{out_root}`（你**只能**写 `harnesses/`，越界会被拒绝）
- 本次编号：`{harness_id}` → 写 `harnesses/harness_{harness_id}.rs`

## 硬性要求
1. 源码是**工具入口层下的一个函数**（入口由 `compile_and_check_harness` 生成）；
   签名固定为 `pub fn harness(u: &mut arbitrary::Unstructured<'_>)`。
   你的文件里不要出现 `fuzz_target!` / `#![no_main]` / `fn main` / `use libfuzzer_sys`。
2. **必须真的调用 crate 的 API**，不是空跑。先 `open('SRC/src/lib.rs')` 或
   `find_file('lib.rs')` 确认真实存在的类型与函数签名，再动手。
3. **实参只能来自输入**：不许把 `b\"...\"`、`&[0x..]`、`include_bytes!(\"/绝对路径\")` 之类的
   常量直接喂给目标 API；需要合法格式时，从 `u` 的字节里现造，或让目标自己解析。
4. **输入必须被读到**：任何输入（含 0 字节）都要至少发生一次目标调用，禁止
   `if u.len() < N {{ return; }}` 这种「字节不够就什么都不做」。
5. 不要违反文档里的前置条件（长度/索引/容量），那是 panic 契约；不支持的 API 就 no-op。
   也不要用 `std::panic::set_hook` 静音 panic：panic 必须留下 `panicked at`，否则 triage 无法归因。
6. 首次提交控制在 **≤120 行 / 4 种操作**；编译通过后按 target 数扩展：
   每个 target 至少一条调用，3 个 target 时可到 ~180 行、6 种操作；不要为了短而空转。
7. 单次输入的执行时间要短（目标 {campaign_budget_s}s 的 campaign 要跑到 1e5 量级 execs）。
8. 编译命令由工具负责：`compile_and_check_harness(harness_id=\"{harness_id}\")`。
   它会生成 `fuzz_target!` 入口、写进 `fuzz/fuzz_targets/`、注册 `[[bin]]` 并用 ASan 编译。
   没有 `pub fn harness` 会直接回传契约错误。
9. **编译失败时只修编译错误**（签名/类型/方法不存在/属性），**禁止**在同一回合扩展新功能、
   换 API 面、或重写整个文件。失败信息会原样回灌给你；改完立刻重新调用
   `compile_and_check_harness`。连续 2 次编译失败必须**缩小** harness（砍掉一半操作种类）。
   如果错误是 `E0599: no method/associated function ... trait is not in scope`，按编译器建议
   在文件顶部补 `use`（`std::iter::FromIterator` / `std::convert::TryFrom` /
   `std::borrow::{{Borrow, BorrowMut}}` / `std::clone::Clone`），**不要**改 API 调用本身。
10. 「API 面清单」是**提示，不是白名单**；真实签名以源码为准。清单里没有但源码里真实存在的 API 可以用。
11. **target 调用写法**（直接影响验收器能否识别，也影响实测依从性）：
    - 静态调用写全类型 `SmallVec::from(..)` / `Type::method(..)`，不要只写类型别名限定
      `SV4::from(..)`（虽然现在也认，但显式写全最稳）；
    - 接收者显式注解：`let mut v: SmallVec<u8, 4> = SmallVec::new(); v.push_mut(1);`
    - UFCS 也认：`<SmallVec<u8, 4>>::from(..)`；不要用泛型推断的临时值去调 target。

## 不变量与 oracle（强烈建议：没有它就只能抓崩溃）

崩溃抓到的是「代码走错了」，抓不到「结果算错了」。后者靠 oracle：在 harness 里对
**可观察值**加断言，断言失败会被记为 `oracle-assert` 硬证据（这是唯一一条不依赖
`unsafe` 也能出 confirmed 的路径）。

先在源码里找 **1~3 条**这个 crate 应该永远成立的不变量，再写成断言。

四类可用。标记写在断言**上一行**，断言消息必须**逐字**用下面这个前缀：

| Kind | 含义 | 断言消息（逐字） |
|---|---|---|
| `RoundTrip` | 编解码往返一致 | `ORACLE:RoundTrip: encode/decode 后快照不一致` |
| `Idempotent` | 重复操作不改变可观察状态 | `ORACLE:Idempotent: 重复操作改变了可观察状态` |
| `LeakCount` | Drop 后存活资源计数归零 | `ORACLE:LeakCount: 存活资源计数未归零` |
| `Invariant` | 从类型关系推导的不变量 | `ORACLE:Invariant: len <= capacity` |

两种可直接抄的形态（挑一个能落地的）：

1. **往返**（适用同时有 encode 与 decode 的库）：

```rust
let encoded = value.encode();
let back = decode(&encoded);
// ORACLE:RoundTrip: encode/decode 后快照不一致
assert!(back == value, \"ORACLE:RoundTrip: encode/decode 后快照不一致\");
```

2. **重复操作幂等**（适用 set/insert/归一化这类 API）：

```rust
let once = normalize(&input);
let twice = normalize(&once);
// ORACLE:Idempotent: 重复操作改变了可观察状态
assert!(once == twice, \"ORACLE:Idempotent: 重复操作改变了可观察状态\");
```

**三条硬要求（违反会制造假阳性，比没有 oracle 更糟）**：

1. 断言只能拿 **crate 自己算出来的两个值**比较。不要用「输入里随便选一个字节」当期望值
   ——那是 harness 自证，不是不变量。**不要拿 std（`Vec`/`String`/`HashMap`）或别的库当
   参照实现**：不同 crate 的语义本来就不同。实测：`arrayvec::pop_at` 是 drain/shift，
   而 `Vec::swap_remove` 是 swap —— 用后者当期望值必然假阳性。
   确实需要外部参照时，必须在断言上一行写 `// ORACLE-SOURCE: <crate 自己文档/测试里的出处>`；
   这类断言只会进「疑似」（归因 unknown），不会算成库的契约缺陷。
2. 先确认这条不变量**在正常输入上成立**。不确定就写成
   `// ORACLE-COMMENT: <你的猜想>` 注释，**不要**写成断言。错的不变量会让整个 harness
   变成假阳性制造机，且会被当成库的语义缺陷。
3. 用 `assert!` / `assert_eq!`，不要用 `panic!`——消息必须能定位到具体 `file:line`。

如果这个 crate 实在找不出可机械验证的不变量（纯编解码、无对称操作），
就写 `// ORACLE-COMMENT: 无可验证不变量，原因...` 并继续，**不要硬编一个错的**。

{site_block}
**注释写法**：body 会被工具拼到 `#![no_main]` + `use libfuzzer_sys::fuzz_target;` 之后，
所以**不要写 `//!`**（内层文档注释只能出现在文件最前面，写了必报 `E0753`，白白浪费一轮编译）。
要写注释一律用 `//`。

## 流程（照做，别跳；你只有 12 轮左右）
0. **读源码最多 4 个动作**（find_file / open / search_file / goto），第 5 个动作必须是
   `write_file`：只写**第 1 版最小 harness（≤120 行、4 种操作）**，先编译通过再扩展。
   **bash 只用来编译或跑命令；不要用 bash 读代码、grep 源码、cat 文件**——
   实测这样会烧掉 20 万 tokens 还没写出第一行 harness。
1. `find_file` / `open` 读源码，确认真实 API。
2. `write_file` 写 `harnesses/harness_{harness_id}.rs`。
3. `compile_and_check_harness`。失败就按诊断改，再编译。**改完必须重新编译**。
4. 编译通过后做**一次 target 自检**（不是再跑 bash 乱试）：
   对照 target 契约逐个确认：这个 target 在 harness 里哪一行被调用？前置状态是什么？
   参数覆盖了哪几侧？缺失的 target 补上再编译一次（最多补 2 次）；全部齐了再 `exit`。
5. 不要用 bash 读代码或找文件：读用 open / search_file / find_file，bash 只留给编译。

## 完成后
在 exit 的 reason 里写：harness 路径、用到的 API 列表，以及**每个 target 一行自检表**：
`API | 调用位置 file:line | 前置状态 | 参数 | 覆盖的分支`。缺 target 的轮次会被验收器判低依从性。
"
    )
}

/// Harness Generator。
/// 扫 `<src_root>/src/**/*.rs`，渲染"危险站点清单"注入 prompt。
///
/// 为什么要有（2026-11-28 复核 agent-133/135）：上一版 harness 全是"随机 op 汤"，
/// 参数永远落在合法域内 —— arrayvec 65.7M execs 零崩溃，证据全在 `fuzz_targets/`，
/// 一条都没进库源码。把 unchecked 站点与边界取值**显式**写进 prompt，
/// 是把"入口"从 LLM 的运气变成清单。
fn unsafe_site_block(src_root: &str) -> String {
    fn walk(dir: &std::path::Path, root: &std::path::Path, out: &mut Vec<faio_core::unsafe_sites::UnsafeSite>) {
        let Ok(rd) = std::fs::read_dir(dir) else {
            return;
        };
        for e in rd.flatten() {
            let path = e.path();
            if path.is_dir() {
                walk(&path, root, out);
                continue;
            }
            if path.extension().and_then(|x| x.to_str()) != Some("rs") {
                continue;
            }
            let Ok(text) = std::fs::read_to_string(&path) else {
                continue;
            };
            let rel = path
                .strip_prefix(root)
                .map(|p| p.display().to_string())
                .unwrap_or_else(|_| path.display().to_string());
            out.extend(faio_core::unsafe_sites::scan_source(&rel, &text));
        }
    }
    let root = std::path::Path::new(src_root);
    let mut sites = Vec::new();
    walk(&root.join("src"), root, &mut sites);
    if sites.is_empty() {
        return String::new();
    }
    let unguarded = sites
        .iter()
        .filter(|s| s.guard.memory_safety_surface())
        .count();
    tracing::info!(
        total = sites.len(),
        unguarded,
        "危险站点扫描（unchecked 类调用点）"
    );
    faio_core::unsafe_sites::render_checklist(&sites, 24)
}

pub fn seed_prompt(crate_name: &str, src_root: &str, out_root: &str) -> String {
    format!(
        "\
你是 **SeedAgent**（Rust 版）。任务：为 `{crate_name}` 的 fuzz harness 准备**种子字节**。

## 路径
- 源码树：`{src_root}`（用 `SRC/` 访问）
- 产物目录：`{out_root}`（你只能写 `seeds/`）

## 输入
- `{out_root}/harnesses/harness_*.rs`：本轮所有 harness。**逐个读它的解码方式**：
  它怎么从字节里取参数、什么时候提前返回、认什么格式。不同 harness 可以完全不同，
  不要假设它们共用一种编码。
- `{out_root}/seeds/crate_*`：工具已经从 crate 仓库的 `tests|fixtures|testdata|assets|examples`
  和源码 `include_bytes!` 里机械搬来的真实样本。**先看这些**，它们是最有效的种子。
- `SRC/` 的源码：找出能触发边界分支的 API 与期望参数。

## 写什么
- harness 把输入整段交给 crate 解析（`&[u8]` / `&str` / `Read`）：种子就是**真实格式字节**，
  长度由格式决定，没有统一上限（单文件别超过 1 MiB）。可以从 `seeds/crate_*` 截断/拼接/改字段，
  也可以按源码里的格式说明拼；
- harness 自己定义「字节 → 操作」的映射：按它的宽度（1/2/3/4 字节）编码操作序列；
- 完全不知道格式时：写边界族（空、单字节、全 0、全 FF、交替、递增、UTF-8 边界、常见魔数前缀），
  并在报告里说明你依据的是源码哪一段解码逻辑。**宁可不写，也不要编一个假装合法的格式。**

## 产物
在 `seeds/` 写 **6–24 个**文件（文件名 `llm_<两位编号>`）。**用 `write_bin_to_file` 工具**，
`hex` 参数就是原始输入字节的十六进制（如 `00ff10`）；`write_file` 只能写文本，写不了二进制。
- 每个种子要说明它瞄准的具体分支（例如：截断在 SOS 段之前、容量刚好打满）；
- 写完用 `bash` 跑 `'{out_root}/fuzzers/fuzzer_<id>/harness_<id>' seeds/<file>` 验证；
  正常路径应 exit=0。**崩掉的种子不要删**：保留文件，并在 exit 报告里写出文件名与崩溃行，
  它可能是真的漏洞线索。
- 不要修改 harness、不要写 seeds/ 以外的目录。

## 验收
至少 4 个种子能让对应 harness 以 exit=0 跑完（有 crate 自带样本时应显著更多），且覆盖不同分支。
做不到就如实说明缺什么材料（例如 crate 里没有任何样本文件）。完成后 `exit`，报告里逐条写
「文件名 → 目标分支 → 期望命中的 API」。
"
    )
}
