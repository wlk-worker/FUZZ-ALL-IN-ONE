//! 深度探针：回答"这个 harness 到底碰了多少目标代码"。
//!
//! 背景（2026-11-29 专家复核）：`link_audit` 在 C++ 上结构性失明（修饰名 vs 裸标识符），
//! 而 gate 只报 smoke 的**边数**。边数高不代表打到危险代码——实测四路 harness 里有三路
//! 是"字符串拼装 → 调一个叶子纯函数"，边数 209/331/431，但整个传输/报文层 0 命中。
//!
//! 本模块不猜：它驱动**已编出来的二进制**跑一遍语料，读 libFuzzer 自带的
//! `-print_coverage=1` 输出（每个函数的 `hits` / `edges: 已覆盖/总数` / 未覆盖行），
//! 由此得到三件可验收的事实：
//!
//! 1. `lib_functions_hit`：该 harness 真正进入过的函数个数（**含** STL 与 harness 自己的
//!    辅助函数，是"跑了多少东西"的原始计数）；
//! 2. `state_steps`：其中**目标自己**的函数个数（用定义位置分类，见 [`LocationClass`]）——
//!    深度的一阶代理。旧实现用"裸名是否出现在 harness 源码里"来扣除，方向正好反了：
//!    harness **调用**目标函数才是深度来源，扣掉的恰好是它自己。
//! 3. `uncovered`：主入口函数里**没被执行到的行**，直接告诉下一轮该往哪挖。
//!
//! 判据阈值是"是否浅"（shallow），不是"是否通过"：深度不足不该拦 campaign，
//! 但必须在台账里显性化，不许用 cov 增量冒充深度。
//!
//! **只有两类结论可以阻断**（[`DepthReport::blocking`]）：连 harness 自己都没进去
//! （`no_function_hit`），和目标锚点函数**存在**但一次没执行（`drive_anchor_not_hit`）。
//! `no_target_function_hit` / `drive_anchor_missing` 只在"覆盖表里确实有目标函数"时
//! 才阻断——否则那是**内联**的特征（真 header-only 目标会把目标函数内联进 harness），
//! 阻断它就等于误杀一个合法 harness（2026-11-29 专家复核 notes #4）。

/// 单个函数的覆盖记录（一行 `COVERED_FUNC` / `UNCOVERED_FUNC`）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FuncCov {
    pub name: String,
    pub hits: u64,
    pub covered: u64,
    pub total: u64,
    pub location: String,
    pub uncovered: Vec<String>,
}

/// 函数定义所在文件的归属。
///
/// 这是"深度"唯一可靠的分类依据：libFuzzer 报的是**定义处**的文件
/// （实测 httplib 目标函数是 `<src>/build/out/httplib.h:3693`，STL 是
/// `/usr/bin/../lib/gcc/…/include/c++/11/bits/…`，harness 自己是 `<src>/build/harness_0003.cpp`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LocationClass {
    /// 目标自己的代码（要数进 `state_steps`）。
    Target,
    /// harness 自己的辅助函数（`harness_0001.cpp`）。
    Harness,
    /// 系统/标准库头文件（`/usr/include`、libstdc++ 的 `bits/`）。
    System,
}

impl FuncCov {
    /// 裸函数名（`httplib::detail::parse_url(...)` → `parse_url`）。
    ///
    /// **模板实例化必须剥掉实参**：覆盖表里是 `void iguana::from_pb<Mixed>(...)`，
    /// 不剥就是 `from_pb<Mixed>` ≠ CONTRACT 里的 `from_pb` → 恒 `drive_anchor_missing`
    /// → 把已经打到目标代码的 harness 误隔离（2026-11-30 yalantinglibs 实测）。
    /// `operator<` 这类名字保留原样。
    pub fn bare_name(&self) -> String {
        let head = self.name.split('(').next().unwrap_or(&self.name).trim();
        let head = match head.find('<') {
            Some(i) if !head[..i].trim_end().ends_with("operator") => head[..i].trim_end(),
            _ => head,
        };
        head.rsplit("::").next().unwrap_or(head).to_string()
    }

    /// 定义位置归属。
    pub fn location_class(&self) -> LocationClass {
        classify_location(&self.location, &self.name)
    }
}

/// 系统头 / 标准库的路径标记。
///
/// 只认"编译器与 libstdc++ 自己的目录"，不认 `/usr/local`——目标库可能就装在那儿。
const SYSTEM_MARKERS: &[&str] = &[
    "/include/c++/",
    "/lib/gcc/",
    "/lib/clang/",
    "/include/clang/",
    "/usr/include/",
    "/usr/lib/llvm",
    // **Rust 标准库/工具链路径**（2026-11-30 tquic 实测）：`-print_coverage=1` 对
    // cargo-fuzz 二进制有效，但 std/core 的源码路径是
    // `/home/<u>/.rustup/toolchains/nightly.../lib/rustlib/src/rust/library/core/...`，
    // 不含上面任何 C 标记 → 会被算成"目标代码"，`state_steps` 虚高。
    "/.rustup/",
    "/lib/rustlib/",
    "/rust/library/",
    "/rustc/",
    "/.cargo/registry/",
];

/// "编进同一个二进制、但不是目标自己的代码"（依赖/第三方子树）。
///
/// 必须排除：httplib 的插桩构建把 zlib/zstd/brotli 编进了 `build/deps/`，
/// 于是 `inflate` 这类依赖函数也会被算成 Target —— 实测 R1/0001 的
/// `target_functions_present` 因此从 72 涨到 2067，`state_steps` 里混进 170 个 zlib 函数。
/// 深度要回答的是"目标自己的代码走到多深"，依赖侧只说明解压被触发了。
/// `/vendor/`、`/external/` 只在 `build/` 之下算依赖：目标自身源码常见
/// `src/vendor/mylib/` 这种 vendored 布局，裸匹配会让整个库被判 System、深度永久失明。
const EXTERNAL_MARKERS: &[&str] = &[
    "/build/deps/",
    "/build/vendor/",
    "/build/external/",
    "/build/third_party/",
    "/build/third-party/",
];

/// 去掉 `:行号` 后缀（`/b/h.cc:3982` → `/b/h.cc`）。
fn strip_line_suffix(loc: &str) -> &str {
    if let Some((p, n)) = loc.rsplit_once(':') {
        if !p.is_empty() && !n.is_empty() && n.chars().all(|c| c.is_ascii_digit()) {
            return p;
        }
    }
    loc
}

/// 按定义位置给函数分类（落空时退回名字前缀判定）。
fn classify_location(location: &str, name: &str) -> LocationClass {
    let loc = location.trim();
    if !loc.is_empty() {
        let file = strip_line_suffix(loc);
        let stem = file.rsplit('/').next().unwrap_or(file);
        // harness 自己的 TU 是 `harness_0001.cpp`：它的辅助函数不是目标代码。
        if stem.starts_with("harness_") {
            return LocationClass::Harness;
        }
        let file_lc = file.to_ascii_lowercase();
        if file_lc.starts_with("/usr/include") || SYSTEM_MARKERS.iter().any(|m| file_lc.contains(m))
        {
            return LocationClass::System;
        }
        // 依赖/第三方子树（`build/deps/…`）：不是目标自己的代码，不算深度
        if EXTERNAL_MARKERS.iter().any(|m| file_lc.contains(m)) {
            return LocationClass::System;
        }
        return LocationClass::Target;
    }
    // 没有位置信息时只能看名字：`std::` / `__gnu_cxx::` 前缀一定是标准库。
    for pfx in ["std::", "__gnu_cxx::", "__cxx11", "__gnu_debug"] {
        if name.starts_with(pfx) || name.contains(&format!(" {pfx}")) {
            return LocationClass::System;
        }
    }
    LocationClass::Target
}

/// 深度结论。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DepthReport {
    /// 进入过的函数个数（hits > 0），含 STL 与 harness 自身。
    pub lib_functions_hit: usize,
    /// 其中目标自己的函数个数（库侧深度）。
    pub state_steps: usize,
    /// 覆盖表里**出现过**的目标函数个数（含 `UNCOVERED_FUNC`，即一次没执行的）。
    ///
    /// 为 0 说明目标函数在表里根本不存在——典型原因是目标函数被**内联**进 harness。
    /// 这时"没命中目标函数"不能当硬事实（内联不是 harness 的错），只能 advisory。
    pub target_functions_present: usize,
    /// 主入口函数里未覆盖的行（已去重）。
    pub uncovered: Vec<String>,
    /// 主入口函数名：有 DRIVE 锚点就是锚点，否则取覆盖边数最多的目标函数。
    pub entry: String,
    /// 是否判"浅"。
    pub shallow: bool,
    /// 是否**阻断**（见模块文档：只允许两类硬事实，另两类要"目标函数确实存在"作前提）。
    pub blocking: bool,
    pub reason: String,
    /// **实测命中**的目标函数名（`LocationClass::Target` 且 hits>0）。
    ///
    /// 为什么必须落盘（2026-11-30 评审 D1）：此前只存 `state_steps` 计数，
    /// 而"缺哪几条边 / 哪些目标函数进了"这份数据在 `parse_print_coverage` 里
    /// **已经算出来又被丢掉**。方向去重（是否两路打同一片）与"缺的边"诊断都靠它。
    pub target_hit_functions: Vec<String>,
    /// harness 里用到的输入驱动替身（回调/虚接口/流的自定义实现）。
    ///
    /// 现在恒为空；一旦 harness 开始用替身就必须填，否则"崩在桩路径上"的
    /// caller-contract 误报无法归因（评审 R2）。
    pub stubs: Vec<String>,
}

impl DepthReport {
    /// 是否可以**阻断**准入。
    pub fn blocking(&self) -> bool {
        self.blocking
    }
}

/// 阻断级原因前缀（与 [`DepthReport::blocking`] 同口径，供 gate 读旧台账时兜底）。
pub fn is_blocking(reason: &str) -> bool {
    reason.starts_with("no_function_hit")
        || reason.starts_with("no_target_function_hit")
        || reason.starts_with("drive_anchor_missing")
        || reason.starts_with("drive_anchor_not_hit")
}

/// 解析 `-print_coverage=1` 的输出。
///
/// 实测格式（libFuzzer 14，**名字与位置之间是一个空格**，名字里可能还有空格）：
/// ```text
/// COVERED_FUNC: hits: 337 edges: 28/40 harness(unsigned char const*, unsigned long) /b/out/harness_0003.cpp:48
///   UNCOVERED_PC: /b/out/harness_0003.cpp:67
/// UNCOVERED_FUNC: hits: 0 edges: 0/76 httplib::detail::read_headers(Stream&) /b/out/httplib.cc:3982
/// ```
///
/// 旧实现按"两个以上空格"切分 → 真实输出里一个空格都没有两个，`location` 全空，
/// 于是 (1) 无法区分目标/STL，(2) `uncovered` 永远为空（2026-11-29 专家复核 P1-2）。
pub fn parse_print_coverage(text: &str) -> Vec<FuncCov> {
    let mut out: Vec<FuncCov> = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim_start();
        if trimmed.starts_with("UNCOVERED_PC:") {
            if let Some(f) = out.last_mut() {
                if let Some(pc) = trimmed.strip_prefix("UNCOVERED_PC:") {
                    let pc = pc.trim();
                    if !pc.is_empty() && !f.uncovered.iter().any(|x| x == pc) {
                        f.uncovered.push(pc.to_string());
                    }
                }
            }
            continue;
        }
        let (rest, _is_covered) = if let Some(r) = line.strip_prefix("COVERED_FUNC:") {
            (r, true)
        } else if let Some(r) = line.strip_prefix("UNCOVERED_FUNC:") {
            (r, false)
        } else {
            continue;
        };
        let rest = rest.trim();
        let Some(hits_at) = rest.find("hits:") else {
            continue;
        };
        let after_hits = rest[hits_at + 5..].trim();
        let (hits_s, after_hits) = split_first_token(after_hits);
        let Some(edges_at) = after_hits.find("edges:") else {
            continue;
        };
        let after_edges = after_hits[edges_at + 6..].trim();
        let (edges_s, after_edges) = split_first_token(after_edges);
        let (covered_s, total_s) = edges_s.split_once('/').unwrap_or((edges_s, "0"));
        let (name, location) = split_name_location(after_edges);
        if name.is_empty() {
            continue;
        }
        out.push(FuncCov {
            name,
            hits: hits_s.parse().unwrap_or(0),
            covered: covered_s.parse().unwrap_or(0),
            total: total_s.trim().parse().unwrap_or(0),
            location,
            uncovered: Vec::new(),
        });
    }
    out
}

/// `name location` → (名字, 位置)。
///
/// 从右往左找最后一个 `" /"`：函数名里可以有空格（模板实参 `> >`、`operator ()`），
/// 而位置是绝对路径，不含空格。找不到就当成"没有位置信息"。
fn split_name_location(rest: &str) -> (String, String) {
    let rest = rest.trim();
    if let Some(i) = rest.rfind(" /") {
        return (
            rest[..i].trim().to_string(),
            rest[i + 1..].trim().to_string(),
        );
    }
    // 兼容历史夹具的"两个空格"写法（真实输出不会出现）。
    if let Some(i) = rest.find("  ") {
        return (
            rest[..i].trim().to_string(),
            rest[i..].trim().to_string(),
        );
    }
    (rest.to_string(), String::new())
}

fn split_first_token(s: &str) -> (&str, &str) {
    match s.find(char::is_whitespace) {
        Some(i) => (&s[..i], s[i..].trim_start()),
        None => (s, ""),
    }
}

/// 由覆盖记录推出深度结论（含 **DRIVE 锚点** 判定）。
///
/// `drive` = CONTRACT 里点名的那一个"第一处把 data/size 交给库"的函数名。
/// 它必须**真的被执行到**，否则说明 harness 写的调用根本没进库 —— 这是"锚点覆盖"
/// 的通用形式：不依赖任何具体库名，也不用人手维护符号表。
pub fn assess(functions: &[FuncCov], harness_text: &str) -> DepthReport {
    assess_with_drive(functions, harness_text, None)
}

/// 带 DRIVE 锚点的版本。
pub fn assess_with_drive(
    functions: &[FuncCov],
    _harness_text: &str,
    drive: Option<&str>,
) -> DepthReport {
    // CONTRACT 的 DRIVE 可能写成调用形态（`svr.process_request(...)`）。
    // 不归一化就会拿整串去比裸名 → 恒不等 → `drive_anchor_missing` → 误隔离
    // （2026-11-29 专家复核 notes F3）。
    let drive_name = drive.and_then(normalize_drive);
    let mut base = assess_baseline(functions, drive_name.as_deref());
    let Some(drive) = drive_name else {
        return base;
    };
    // 锚点判定分四段（顺序即优先级）：
    //  ① 库侧同名函数**执行到了** → 正常判定（含边覆盖 <30% 的 advisory）；
    //  ② 库侧同名函数在表里但没执行，而 **harness 自己的同名函数执行了** →
    //     "DRIVE 写成了自家辅助函数"，只报告、不阻断（实测 R1/0001：httplib 自己也有
    //     `read_response_head`（Target, hits=0），harness 调的是它自己那份 helper）；
    //  ③ 库侧同名函数存在但一次没执行（没有自家同名命中）→ 硬事实，阻断；
    //  ④ 一个都找不到 → `drive_anchor_missing`，只有"表里确实有目标函数"时才阻断。
    let same_name: Vec<&FuncCov> = functions
        .iter()
        .filter(|f| f.bare_name() == drive)
        .collect();
    let target_hit = same_name
        .iter()
        .copied()
        .find(|f| f.location_class() == LocationClass::Target && f.hits > 0);
    let helper_hit = same_name
        .iter()
        .copied()
        .find(|f| f.location_class() == LocationClass::Harness && f.hits > 0);
    let target_any = same_name
        .iter()
        .copied()
        .find(|f| f.location_class() == LocationClass::Target);

    if let Some(f) = target_hit {
        if f.total > 0 && f.covered * 2 < f.total {
            base.shallow = true;
            base.blocking = false;
            base.reason = format!(
                "drive_coverage_low: `{drive}` 只覆盖 {}/{} 条边（<50%，未覆盖 {} 条），说明映射打在入口表层",
                f.covered,
                f.total,
                f.total.saturating_sub(f.covered)
            );
        }
        return base;
    }
    if let Some(h) = helper_hit {
        base.shallow = true;
        base.blocking = false;
        base.reason = format!(
            "drive_anchor_on_harness_helper: `{drive}` 只命中 harness 自己的同名函数（{} hits），\
             库侧同名函数一次都没执行——锚点写成了自家辅助函数",
            h.hits
        );
        return base;
    }
    if let Some(f) = target_any {
        if f.hits == 0 {
            base.shallow = true;
            base.blocking = true;
            base.reason = format!("drive_anchor_not_hit: `{drive}` 一次都没执行到");
            return base;
        }
    }
    base.shallow = true;
    base.blocking = base.target_functions_present > 0;
    base.reason = format!("drive_anchor_missing: 覆盖数据里没有 `{drive}` 这个目标函数");
    base
}

/// CONTRACT 里的 DRIVE → 裸函数名。
///
/// `svr.process_request(strm, req)` → `process_request`；
/// `httplib::detail::parse` → `parse`；`&self->read(x)` → `read`。
pub fn normalize_drive(raw: &str) -> Option<String> {
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }
    let head = s.split('(').next().unwrap_or(s);
    // `from_pb<Mixed>` 与 `from_pb<Mixed>(x)` 都要归一成 `from_pb`。
    let head = match head.find('<') {
        Some(i) if !head[..i].trim_end().ends_with("operator") => head[..i].trim_end(),
        _ => head,
    };
    let head = head.rsplit("->").next().unwrap_or(head);
    let last = head.rsplit([':', '.']).next().unwrap_or(head).trim();
    let last = last
        .trim_start_matches(['&', '*', ' '])
        .trim_end_matches(['&', '*', ' ']);
    if last.is_empty()
        || !last.bytes().all(|b| b == b'_' || b.is_ascii_alphanumeric())
        || last.as_bytes()[0].is_ascii_digit()
    {
        return None;
    }
    Some(last.to_string())
}

/// 由覆盖记录推出深度结论。
///
/// 分类**只看定义位置**（[`LocationClass`]），不再看"裸名是否出现在 harness 源码里"。
/// 旧写法（`!harness_text.contains(bare)`）把 harness **调用**的目标函数全扣掉，
/// 剩下能数上的只有 STL——于是深度判定和实际深度反相关（2026-11-29 专家复核 P1-3）。
fn assess_baseline(functions: &[FuncCov], drive: Option<&str>) -> DepthReport {
    let hit: Vec<&FuncCov> = functions.iter().filter(|f| f.hits > 0).collect();
    let target: Vec<&FuncCov> = hit
        .iter()
        .copied()
        .filter(|f| f.location_class() == LocationClass::Target)
        .collect();
    let target_present = functions
        .iter()
        .filter(|f| f.location_class() == LocationClass::Target)
        .count();
    let state_steps = target.len();
    // 入口：DRIVE 锚点优先，否则取**覆盖边数最多**的目标函数。
    // 旧实现取 `hits` 最大 → 实测 337 路并列，选中 `std::pair`，`uncovered` 永远是 STL 行（P1-4）。
    let entry_func = drive
        .and_then(|d| target.iter().copied().find(|f| f.bare_name() == d))
        .or_else(|| target.iter().copied().max_by(by_depth))
        .or_else(|| hit.iter().copied().max_by(by_depth));
    let entry = entry_func.map(|f| f.bare_name()).unwrap_or_default();
    let mut uncovered: Vec<String> = Vec::new();
    if let Some(f) = entry_func {
        for line in &f.uncovered {
            if !uncovered.iter().any(|x| x == line) {
                uncovered.push(line.clone());
            }
        }
    }
    let shallow = state_steps < 2;
    let mut blocking = false;
    let reason = if hit.is_empty() {
        blocking = true;
        "no_function_hit: 连一个函数都没进入（harness 可能直接 return）".to_string()
    } else if state_steps == 0 {
        // 覆盖表里有目标函数才说明"目标代码是独立函数、本该被调用"；
        // 一个都没有时多半是被内联了，阻断就是误杀（真 header-only 目标很常见）。
        blocking = target_present > 0;
        format!(
            "no_target_function_hit: 进入 {} 个函数，但没有一个是目标自己的代码（全是 STL/自身辅助；覆盖表里目标函数 {} 个）",
            hit.len(),
            target_present
        )
    } else if shallow {
        format!("only_{state_steps}_target_function(s)_hit: 目标代码只进了 {state_steps} 个函数，属于叶子函数巡礼")
    } else {
        format!("{state_steps}_target_functions_hit")
    };
    // 目标函数名集合：`target` 已经按 `LocationClass::Target` 过滤过，
    // 这里只取**实际命中**（hits>0）的裸名，按名字排序保证跨轮可比。
    let mut target_hit_functions: Vec<String> = target
        .iter()
        .filter(|f| f.hits > 0)
        .map(|f| f.bare_name())
        .collect();
    target_hit_functions.sort();
    target_hit_functions.dedup();
    DepthReport {
        lib_functions_hit: hit.len(),
        state_steps,
        target_functions_present: target_present,
        uncovered,
        entry,
        shallow,
        blocking,
        reason,
        target_hit_functions,
        stubs: Vec::new(),
    }
}

/// 深度的排序键：覆盖边数 > 边总数 > 名字（保证确定性）。
fn by_depth(a: &&FuncCov, b: &&FuncCov) -> std::cmp::Ordering {
    a.covered
        .cmp(&b.covered)
        .then_with(|| a.total.cmp(&b.total))
        .then_with(|| b.name.cmp(&a.name))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 真实输出（`-print_coverage=1`，单空格、名字里含空格、位置是绝对路径）。
    const SAMPLE: &str = "\
COVERED_FUNC: hits: 581 edges: 74/91 httplib::detail::parse_url(char const*) /b/out/httplib.h:923
  UNCOVERED_PC: /b/out/httplib.h:0
COVERED_FUNC: hits: 12 edges: 3/37 piece(unsigned char const*, unsigned long) /tmp/h.cpp:18
  UNCOVERED_PC: /tmp/h.cpp:24
UNCOVERED_FUNC: hits: 0 edges: 0/76 httplib::detail::read_headers(Stream&) /b/out/httplib.cc:3982
";

    #[test]
    fn parses_function_blocks_and_uncovered_lines() {
        let f = parse_print_coverage(SAMPLE);
        assert_eq!(f.len(), 3);
        assert_eq!(f[0].bare_name(), "parse_url");
        assert_eq!(f[0].hits, 581);
        assert_eq!(f[0].total, 91);
        assert_eq!(f[0].location, "/b/out/httplib.h:923");
        assert_eq!(f[0].uncovered, vec!["/b/out/httplib.h:0".to_string()]);
        assert_eq!(f[1].bare_name(), "piece");
        assert_eq!(f[1].covered, 3);
        assert_eq!(f[2].hits, 0);
        assert!(f[2].name.starts_with("httplib::detail::read_headers"));
    }

    /// P1-2：真实输出是**一个**空格，名字里还有空格（模板实参、`operator ()`）。
    /// 旧实现按两个空格切 → `location` 全空。
    #[test]
    fn parses_single_space_separator_and_spaced_names() {
        let text = "\
COVERED_FUNC: hits: 3 edges: 1/2 httplib::detail::SSEParser::parse(char const*, unsigned long) /w/httplib.cc:98
COVERED_FUNC: hits: 4 edges: 2/6 std::unique_ptr<httplib::detail::SSEParser, std::default_delete<httplib::detail::SSEParser> >::~unique_ptr() /usr/bin/../lib/gcc/x86_64-linux-gnu/11/../../../../include/c++/11/bits/unique_ptr.h:356
";
        let f = parse_print_coverage(text);
        assert_eq!(f.len(), 2);
        assert_eq!(
            f[0].name,
            "httplib::detail::SSEParser::parse(char const*, unsigned long)"
        );
        assert_eq!(f[0].location, "/w/httplib.cc:98");
        // 名字里的 `> >` 有两个连续空格的变体：位置仍然必须切出来
        assert!(
            f[1].location.ends_with("unique_ptr.h:356"),
            "{}",
            f[1].location
        );
        assert!(f[1].name.contains("::~unique_ptr()"));
        assert_eq!(f[0].location_class(), LocationClass::Target);
        assert_eq!(f[1].location_class(), LocationClass::System);
    }

    /// 2026-11-30：阈值 30% → 50% 的回归。用真实量级：
    /// `nextPart` 准入时 8/28=28.6%（旧阈值触发）、跑一小时后 9/28=32.1%（旧阈值**不触发**）。
    /// 新阈值下两者都必须判 `drive_coverage_low`。
    #[test]
    fn drive_low_threshold_is_now_fifty_percent() {
        let mk = |covered: u64| {
            format!(
                "COVERED_FUNC: hits: 5 edges: {covered}/28 Poco::Net::MultipartReader::nextPart() /b/Net/src/MultipartReader.cpp:462\n\
                 COVERED_FUNC: hits: 3 edges: 1/9 Poco::Net::MessageHeader::read() /b/Net/src/MessageHeader.cpp:100\n"
            )
        };
        for covered in [8u64, 9] {
            let f = parse_print_coverage(&mk(covered));
            let r = assess_with_drive(&f, "", Some("nextPart"));
            assert!(
                r.reason.starts_with("drive_coverage_low"),
                "{covered}/28 应判浅：{}",
                r.reason
            );
            assert!(r.reason.contains("<50%"), "{}", r.reason);
            assert!(r.reason.contains("未覆盖"), "{}", r.reason);
        }
        // 覆盖到 20/28 ≈ 71% → 不再判浅
        let f = parse_print_coverage(&mk(20));
        let r = assess_with_drive(&f, "", Some("nextPart"));
        assert!(!r.reason.starts_with("drive_coverage_low"), "{}", r.reason);
    }

    /// 2026-11-30（P1/D1）：目标函数**名集合**必须落盘，不能只留计数。
    /// 只含 `LocationClass::Target` 且 `hits>0` 的裸名；harness 自身与 STL 不算。
    #[test]
    fn target_hit_functions_lists_measured_target_names_only() {
        let text = "\
COVERED_FUNC: hits: 50 edges: 8/10 httplib::detail::parse_url(char const*) /b/out/httplib.h:923
COVERED_FUNC: hits: 7 edges: 4/9 httplib::detail::read_headers(Stream&) /b/out/httplib.cc:3982
COVERED_FUNC: hits: 0 edges: 0/9 httplib::detail::never_called() /b/out/httplib.cc:4000
COVERED_FUNC: hits: 9 edges: 3/10 std::__cxx11::basic_string<...>::size() /usr/include/c++/11/bits/basic_string.h:900
COVERED_FUNC: hits: 2 edges: 1/4 piece(unsigned char const*, unsigned long) /b/out/harness_0003.cpp:18
";
        let f = parse_print_coverage(text);
        let r = assess(&f, "void harness(){}");
        assert_eq!(
            r.target_hit_functions,
            vec!["parse_url".to_string(), "read_headers".to_string()],
            "{:?}",
            r.target_hit_functions
        );
        assert!(r.stubs.is_empty(), "替身列表默认空");
    }

    /// 依赖子树（`build/deps/…`）不算目标自己的代码。
    /// 不排除的话 zlib/zstd 会被算成 Target：R1/0001 的 `target_functions_present`
    /// 因此从 72 涨到 2067，`state_steps` 里混进 170 个 zlib 函数。
    #[test]
    fn dependency_sources_are_not_target() {
        let text = "\
COVERED_FUNC: hits: 3 edges: 1/9 inflate(z_streamp) /b/build/deps/zlib/inflate.c:400
COVERED_FUNC: hits: 2 edges: 1/9 zstd_decompress(ZSTD_DStream*) /b/build/deps/zstd/decompress/zstd_decompress.c:88
COVERED_FUNC: hits: 9 edges: 4/9 httplib::detail::read_headers(Stream&) /b/build/gen/httplib.cc:3982
";
        let f = parse_print_coverage(text);
        assert_eq!(f[0].location_class(), LocationClass::System);
        assert_eq!(f[1].location_class(), LocationClass::System);
        assert_eq!(f[2].location_class(), LocationClass::Target);
        let r = assess(&f, "void harness(...){}");
        assert_eq!(r.state_steps, 1, "{r:?}");
        assert_eq!(r.target_functions_present, 1, "{r:?}");
    }

    #[test]
    fn ignores_noise_and_short_lines() {
        let f = parse_print_coverage("INFO: Seed: 1\n  UNCOVERED_PC: /x:1\nCOVERED_FUNC: garbage\n");
        assert!(f.is_empty());
    }

    /// P1-3：harness **调用**的目标函数不能被扣掉；STL 与自身辅助才不算深度。
    #[test]
    fn rust_std_and_registry_paths_are_system_not_target() {
        let std = FuncCov {
            name: "core::ptr::drop_glue".to_string(),
            hits: 49,
            covered: 11,
            total: 60,
            location: "/home/wlk/.rustup/toolchains/nightly-x86_64-unknown-linux-gnu/lib/rustlib/src/rust/library/core/src/ptr/drop_glue.rs:1".to_string(),
            uncovered: vec![],
        };
        assert_eq!(std.location_class(), LocationClass::System);
        let dep = FuncCov {
            name: "ring::aead::seal".to_string(),
            hits: 1,
            covered: 1,
            total: 2,
            location: "/home/wlk/.cargo/registry/src/index.crates.io/ring-0.17.8/src/aead.rs:10".to_string(),
            uncovered: vec![],
        };
        assert_eq!(dep.location_class(), LocationClass::System);
        let target = FuncCov {
            name: "tquic::packet::parse".to_string(),
            hits: 3,
            covered: 1,
            total: 5,
            location: "/home/wlk/targets/tquic/src/packet.rs:100".to_string(),
            uncovered: vec![],
        };
        assert_eq!(target.location_class(), LocationClass::Target);
    }

    #[test]
    fn counts_target_functions_by_location_not_by_text() {
        let text = "\
COVERED_FUNC: hits: 50 edges: 8/10 httplib::detail::parse_url(char const*) /b/out/httplib.h:923
COVERED_FUNC: hits: 7 edges: 4/9 httplib::detail::read_headers(Stream&) /b/out/httplib.cc:3982
COVERED_FUNC: hits: 9 edges: 3/10 std::__cxx11::basic_string<...>::size() /usr/include/c++/11/bits/basic_string.h:900
COVERED_FUNC: hits: 2 edges: 1/4 piece(unsigned char const*, unsigned long) /b/out/harness_0003.cpp:18
";
        let f = parse_print_coverage(text);
        // harness 源码里点名了 parse_url/read_headers（它就是在调它们）
        let harness = "void harness(...) { httplib::detail::parse_url(u); read_headers(s); }";
        let r = assess(&f, harness);
        assert_eq!(r.lib_functions_hit, 4);
        assert_eq!(r.state_steps, 2, "{r:?}");
        assert!(!r.shallow, "{r:?}");
        assert!(r.reason.contains("2_target_functions_hit"), "{}", r.reason);
    }

    /// 目标函数全被内联（覆盖表里一个目标函数都没有）→ 只能 advisory，**不能阻断**。
    /// 否则真 header-only 目标（stb/nanosvg 那种）会被误杀。
    #[test]
    fn all_inlined_target_is_advisory_not_blocking() {
        let text = "\
COVERED_FUNC: hits: 9 edges: 3/10 std::__cxx11::basic_string<...>::size() /usr/include/c++/11/bits/basic_string.h:900
COVERED_FUNC: hits: 2 edges: 40/64 harness(unsigned char const*, unsigned long) /b/out/harness_0003.cpp:48
";
        let f = parse_print_coverage(text);
        let r = assess(&f, "void harness(...){}");
        assert_eq!(r.state_steps, 0);
        assert_eq!(r.target_functions_present, 0);
        assert!(r.shallow);
        assert!(r.reason.starts_with("no_target_function_hit"), "{}", r.reason);
        assert!(!r.blocking(), "内联不能当硬事实：{r:?}");
    }

    /// 目标函数**存在**（哪怕是 UNCOVERED_FUNC）却一个都没被执行 → 这是硬事实，阻断。
    #[test]
    fn target_present_but_none_hit_is_blocking() {
        let text = "\
COVERED_FUNC: hits: 2 edges: 1/4 harness(unsigned char const*, unsigned long) /b/out/harness_0003.cpp:48
UNCOVERED_FUNC: hits: 0 edges: 0/20 httplib::detail::parse_request(Stream&) /b/out/httplib.cc:100
";
        let f = parse_print_coverage(text);
        let r = assess(&f, "void harness(...){}");
        assert_eq!(r.state_steps, 0);
        assert_eq!(r.target_functions_present, 1);
        assert!(r.blocking(), "{r:?}");
    }

    /// P1-4：入口不能再按 `hits` 取（实测 337 路并列），要取覆盖边数最多的目标函数。
    #[test]
    fn entry_prefers_covered_edges_not_hits() {
        let text = "\
COVERED_FUNC: hits: 337 edges: 16/20 httplib::detail::SSEParser::parse(char const*, unsigned long) /b/out/httplib.cc:98
COVERED_FUNC: hits: 337 edges: 40/51 httplib::detail::is_numeric(std::string const&) /b/out/httplib.h:3693
  UNCOVERED_PC: /b/out/httplib.h:3701
  UNCOVERED_PC: /b/out/httplib.h:3702
  UNCOVERED_PC: /b/out/httplib.h:3701
";
        let f = parse_print_coverage(text);
        let r = assess(&f, "void harness(...){}");
        assert_eq!(r.entry, "is_numeric", "{r:?}");
        // 非连续重复也必须去掉
        assert_eq!(
            r.uncovered,
            vec![
                "/b/out/httplib.h:3701".to_string(),
                "/b/out/httplib.h:3702".to_string()
            ]
        );
    }

    /// 有 DRIVE 锚点时入口就是锚点（它才是"该往哪挖"的问题函数）。
    #[test]
    fn entry_follows_drive_anchor() {
        let text = "\
COVERED_FUNC: hits: 337 edges: 16/20 httplib::detail::SSEParser::parse(char const*, unsigned long) /b/out/httplib.cc:98
COVERED_FUNC: hits: 9 edges: 40/51 httplib::detail::is_numeric(std::string const&) /b/out/httplib.h:3693
";
        let f = parse_print_coverage(text);
        let r = assess_with_drive(&f, "void harness(...){}", Some("parse"));
        assert_eq!(r.entry, "parse");
        assert!(!r.shallow, "{r:?}");
    }

    /// notes F3：DRIVE 写成调用形态（`svr.process_request(...)`）必须能对上裸名，
    /// 否则合法 harness 会被判 `drive_anchor_missing` 直接隔离。
    #[test]
    fn drive_anchor_normalizes_method_call_form() {
        let text = "\
COVERED_FUNC: hits: 50 edges: 8/10 httplib::ClientImpl::process_request(Stream&, Request&) /b/out/httplib.cc:13070
COVERED_FUNC: hits: 7 edges: 4/9 httplib::detail::read_headers(Stream&) /b/out/httplib.cc:3982
";
        let f = parse_print_coverage(text);
        for raw in [
            "svr.process_request",
            "svr.process_request(strm, req)",
            "httplib::ClientImpl::process_request",
            "&impl->process_request(x)",
            "process_request",
        ] {
            let r = assess_with_drive(&f, "void harness(...){}", Some(raw));
            assert_eq!(r.entry, "process_request", "raw={raw} {r:?}");
            assert!(!r.blocking(), "raw={raw} {r:?}");
        }
        assert_eq!(
            normalize_drive("svr.process_request(strm, req)"),
            Some("process_request".to_string())
        );
        assert_eq!(normalize_drive(""), None);
    }

    #[test]
    fn template_instance_bare_name_strips_arguments() {
        // 覆盖表里的真实形态（yalantinglibs / iguana）。
        let f = FuncCov {
            name: "void iguana::from_pb<Mixed>(Mixed&, std::basic_string_view<char>)"
                .to_string(),
            hits: 7,
            covered: 3,
            total: 9,
            location: "/src/include/ylt/standalone/iguana/pb_reader.hpp:244".to_string(),
            uncovered: vec![],
        };
        assert_eq!(f.bare_name(), "from_pb");
        assert_eq!(normalize_drive("from_pb<Mixed>(x)").as_deref(), Some("from_pb"));
    }

    #[test]
    fn template_instance_anchor_is_not_missing() {
        let functions = vec![FuncCov {
            name: "void iguana::from_pb<Mixed>(Mixed&, std::basic_string_view<char>)"
                .to_string(),
            hits: 5,
            covered: 3,
            total: 9,
            location: "/src/include/ylt/standalone/iguana/pb_reader.hpp:244".to_string(),
            uncovered: vec![],
        }];
        let r = assess_with_drive(&functions, "", Some("from_pb"));
        assert!(
            !r.reason.starts_with("drive_anchor_missing"),
            "锚点不该被判缺失：{}",
            r.reason
        );
        assert!(!r.blocking, "命中目标代码就不该阻断：{}", r.reason);
    }

    #[test]
    fn drive_anchor_must_be_hit() {
        let text = "\
COVERED_FUNC: hits: 9 edges: 2/10 httplib::detail::read_headers(Stream&) /b/h.cc:1
UNCOVERED_FUNC: hits: 0 edges: 0/20 httplib::detail::parse_url(char const*) /b/h.cc:2
";
        let f = parse_print_coverage(text);
        // DRIVE 指向的函数不存在，但表里**有**目标函数（parse_url 是 UNCOVERED_FUNC）
        // → 说明目标代码是独立函数，是 DRIVE 写错了 → 硬事实，阻断
        let r = assess_with_drive(&f, "void harness(...){}", Some("parse_query_text"));
        assert!(r.shallow);
        assert!(r.reason.contains("drive_anchor_missing"), "{}", r.reason);
        assert!(r.blocking(), "{r:?}");
        // 表里一个目标函数都没有（全内联）→ 无法排除内联，只能 advisory
        let only_stl = parse_print_coverage(
            "COVERED_FUNC: hits: 5 edges: 2/6 std::string::size() /usr/include/c++/11/bits/basic_string.h:900\n",
        );
        let r = assess_with_drive(&only_stl, "void harness(...){}", Some("parse_query_text"));
        assert!(r.reason.contains("drive_anchor_missing"), "{}", r.reason);
        assert!(!r.blocking(), "内联不可排除时不许阻断：{r:?}");
        // DRIVE 命中但 `hits == 0`（函数存在、一次没跑）→ 硬事实，阻断
        let r = assess_with_drive(&f, "void harness(...){}", Some("parse_url"));
        assert!(r.shallow);
        assert!(r.reason.contains("drive_anchor_not_hit"), "{}", r.reason);
        assert!(r.blocking(), "{r:?}");
        // DRIVE 命中但边覆盖 <30% → 浅，不阻断
        let r = assess_with_drive(&f, "void harness(...){}", Some("read_headers"));
        assert!(r.shallow);
        assert!(r.reason.contains("drive_coverage_low"), "{}", r.reason);
        assert!(!r.blocking());
        // 没有 DRIVE 声明时退回基线判定
        let r = assess_with_drive(&f, "void harness(...){}", None);
        assert!(r.shallow);
        assert!(r.reason.contains("only_1_target_function"), "{}", r.reason);
    }

    /// 回归（2026-11-29 第三轮复审）：DRIVE 写成了 **harness 自己的同名辅助函数**时
    /// 只能 advisory。httplib 自己也有 `read_response_head`（Target、hits=0），
    /// 若据此判 `drive_anchor_not_hit` 会把 R1 最深的一路直接隔离。
    #[test]
    fn drive_anchor_on_harness_helper_is_advisory() {
        let text = "\
UNCOVERED_FUNC: hits: 0 edges: 0/40 httplib::detail::read_response_head(Stream&, int&) /b/build/gen/httplib.cc:4081
COVERED_FUNC: hits: 27 edges: 9/15 read_response_head(Stream&, int&) /b/build/harness_0001.cpp:181
COVERED_FUNC: hits: 9 edges: 4/9 httplib::detail::read_headers(Stream&, Headers&) /b/build/gen/httplib.cc:3982
";
        let f = parse_print_coverage(text);
        let r = assess_with_drive(&f, "void harness(...){}", Some("read_response_head"));
        assert!(
            r.reason.starts_with("drive_anchor_on_harness_helper"),
            "{}",
            r.reason
        );
        assert!(!r.blocking(), "{r:?}");
    }

    /// 库侧同名函数存在但没执行、harness 也没有同名命中 → 仍是硬事实，阻断。
    #[test]
    fn drive_anchor_not_hit_still_blocks_without_helper() {
        let text = "\
UNCOVERED_FUNC: hits: 0 edges: 0/40 httplib::detail::read_headers(Stream&, Headers&) /b/build/gen/httplib.cc:3982
COVERED_FUNC: hits: 9 edges: 4/9 httplib::detail::parse_status_line(char const*, unsigned long, std::string&, unsigned long&) /b/build/gen/httplib.cc:4041
";
        let f = parse_print_coverage(text);
        let r = assess_with_drive(&f, "void harness(...){}", Some("read_headers"));
        assert!(r.reason.starts_with("drive_anchor_not_hit"), "{}", r.reason);
        assert!(r.blocking(), "{r:?}");
    }

    /// DRIVE 只匹配**目标**函数：同名的 STL 函数（`clear`/`size`）不算锚点命中。
    #[test]
    fn drive_anchor_ignores_same_named_stl_function() {
        let text = "\
COVERED_FUNC: hits: 99 edges: 9/10 std::__cxx11::basic_string<...>::clear() /usr/include/c++/11/bits/basic_string.h:900
";
        let f = parse_print_coverage(text);
        let r = assess_with_drive(&f, "void harness(...){}", Some("clear"));
        assert!(r.shallow);
        assert!(r.reason.contains("drive_anchor_missing"), "{}", r.reason);
        // 表里没有目标函数 → 不能肯定是 DRIVE 写错，advisory
        assert!(!r.blocking(), "{r:?}");
    }

    #[test]
    fn drive_anchor_passes_when_well_covered() {
        let text = "\
COVERED_FUNC: hits: 50 edges: 8/10 httplib::detail::parse_url(char const*) /b/h.cc:1
COVERED_FUNC: hits: 7 edges: 4/9 httplib::detail::read_headers(Stream&) /b/h.cc:2
";
        let f = parse_print_coverage(text);
        let r = assess_with_drive(&f, "void harness(...){}", Some("parse_url"));
        assert!(!r.shallow, "{r:?}");
        assert_eq!(r.state_steps, 2);
    }

    #[test]
    fn empty_input_means_no_depth() {
        let r = assess(&[], "void harness(...) { }");
        assert!(r.shallow);
        assert!(r.reason.starts_with("no_function_hit"));
        assert!(r.blocking());
    }

    /// "判浅但不阻断"必须真的不阻断：`only_1_target_function` 是过程指标。
    #[test]
    fn shallow_but_not_blocking_for_single_target_function() {
        let text = "\
COVERED_FUNC: hits: 12 edges: 3/7 httplib::detail::parse_url(char const*) /b/h.cc:1
";
        let f = parse_print_coverage(text);
        let r = assess(&f, "void harness(...){}");
        assert!(r.shallow);
        assert!(!r.blocking(), "{}", r.reason);
        assert!(is_blocking("drive_anchor_not_hit: x"));
        assert!(!is_blocking("drive_coverage_low: x"));
    }
}
