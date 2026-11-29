//! 深度探针：回答"这个 harness 到底碰了多少目标代码"。
//!
//! 背景（2026-11-29 专家复核）：`link_audit` 在 C++ 上结构性失明（修饰名 vs 裸标识符），
//! 而 gate 只报 smoke 的**边数**。边数高不代表打到危险代码——实测四路 harness 里有三路
//! 是"字符串拼装 → 调一个叶子纯函数"，边数 209/331/431，但整个传输/报文层 0 命中。
//!
//! 本模块不猜：它驱动**已编出来的二进制**跑一次 fixed-input，读 libFuzzer 自带的
//! `-print_coverage=1` 输出（每个函数的 `hits` / `edges: 已覆盖/总数` / 未覆盖行），
//! 由此得到三件可验收的事实：
//!
//! 1. `lib_functions_hit`：该 harness 真正进入过的目标函数个数（排除它自己定义的辅助函数）；
//! 2. `state_steps`：其中属于**库**（不是 harness 自己）的函数数 —— 深度的一阶代理；
//! 3. `uncovered`：主入口函数里**没被执行到的行**，直接告诉下一轮该往哪挖。
//!
//! 判据阈值是"是否浅"（shallow），不是"是否通过"：深度不足不该拦 campaign，
//! 但必须在台账里显性化，不许用 cov 增量冒充深度。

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

impl FuncCov {
    /// 裸函数名（`httplib::detail::parse_url(...)` → `parse_url`）。
    pub fn bare_name(&self) -> String {
        let head = self.name.split('(').next().unwrap_or(&self.name).trim();
        head.rsplit("::").next().unwrap_or(head).to_string()
    }
}

/// 深度结论。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DepthReport {
    /// 进入过的函数个数（hits > 0）。
    pub lib_functions_hit: usize,
    /// 其中不属于 harness 自身的函数个数（库侧）。
    pub state_steps: usize,
    /// 主入口函数（hits 最大者）里未覆盖的行。
    pub uncovered: Vec<String>,
    /// 主入口函数名。
    pub entry: String,
    /// 是否判"浅"。
    pub shallow: bool,
    pub reason: String,
}

/// 解析 `-print_coverage=1` 的输出。
///
/// 格式（实测 libFuzzer 14）：
/// ```text
/// COVERED_FUNC: hits: 581 edges: 74/91 httplib::detail::parse_url(...)  .../httplib.h:923
///   UNCOVERED_PC: .../httplib.h:0
/// UNCOVERED_FUNC: hits: 0 edges: 0/76 httplib::detail::read_headers(...) .../httplib.cc:3982
/// ```
pub fn parse_print_coverage(text: &str) -> Vec<FuncCov> {
    let mut out: Vec<FuncCov> = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim_start();
        if trimmed.starts_with("UNCOVERED_PC:") {
            if let Some(f) = out.last_mut() {
                if let Some(pc) = trimmed.strip_prefix("UNCOVERED_PC:") {
                    f.uncovered.push(pc.trim().to_string());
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
        let Some(hits_at) = rest.find("hits:") else { continue };
        let after_hits = rest[hits_at + 5..].trim();
        let (hits_s, after_hits) = split_first_token(after_hits);
        let Some(edges_at) = after_hits.find("edges:") else { continue };
        let after_edges = after_hits[edges_at + 6..].trim();
        let (edges_s, after_edges) = split_first_token(after_edges);
        let (covered_s, total_s) = edges_s.split_once('/').unwrap_or((edges_s, "0"));
        // `name  location`：用"两个以上空格"分隔（函数名里可能有一个空格）。
        let after_edges = after_edges.trim();
        let (name, location) = match after_edges.find("  ") {
            Some(i) => (
                after_edges[..i].trim().to_string(),
                after_edges[i..].trim().to_string(),
            ),
            None => (after_edges.to_string(), String::new()),
        };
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
    harness_text: &str,
    drive: Option<&str>,
) -> DepthReport {
    let mut base = assess_baseline(functions, harness_text);
    let Some(drive) = drive.filter(|d| !d.is_empty()) else {
        return base;
    };
    let Some(f) = functions.iter().find(|f| f.bare_name() == drive) else {
        base.shallow = true;
        base.reason = format!("drive_anchor_missing: 覆盖数据里没有 `{drive}` 这个函数");
        return base;
    };
    if f.hits == 0 {
        base.shallow = true;
        base.reason = format!("drive_anchor_not_hit: `{drive}` 一次都没执行到");
        return base;
    }
    if f.total > 0 && f.covered * 10 < f.total * 3 {
        base.shallow = true;
        base.reason = format!(
            "drive_coverage_low: `{drive}` 只覆盖 {}/{} 条边（<30%），说明映射打在入口表层",
            f.covered, f.total
        );
        return base;
    }
    base
}

/// 由覆盖记录推出深度结论。
///
/// `harness_text` 用来区分"库函数"与"harness 自己写的辅助函数"：harness 里出现过的
/// 裸名不计入 `state_steps`（否则一个 `piece()` 辅助函数就能把深度刷上去）。
fn assess_baseline(functions: &[FuncCov], harness_text: &str) -> DepthReport {
    let hit: Vec<&FuncCov> = functions.iter().filter(|f| f.hits > 0).collect();
    let lib_hit = hit
        .iter()
        .filter(|f| !harness_text.contains(&f.bare_name()))
        .count();
    let entry_func = hit.iter().max_by_key(|f| f.hits).copied();
    let entry = entry_func.map(|f| f.bare_name()).unwrap_or_default();
    let uncovered: Vec<String> = entry_func.map(|f| f.uncovered.clone()).unwrap_or_default();
    let shallow = lib_hit < 2;
    let reason = if hit.is_empty() {
        "no_function_hit: 连一个函数都没进入（harness 可能直接 return）".to_string()
    } else if shallow {
        format!(
            "only_{lib_hit}_lib_function(s)_hit: 只打到 {} 个库函数，属于叶子函数巡礼",
            lib_hit
        )
    } else {
        format!("{lib_hit}_lib_functions_hit")
    };
    DepthReport {
        lib_functions_hit: hit.len(),
        state_steps: lib_hit,
        uncovered,
        entry,
        shallow,
        reason,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = "\
COVERED_FUNC: hits: 581 edges: 74/91 httplib::detail::parse_url(char const*)  /b/out/httplib.h:923
  UNCOVERED_PC: /b/out/httplib.h:0
COVERED_FUNC: hits: 12 edges: 3/37 piece(unsigned char const*, unsigned long)  /tmp/h.cpp:18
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
        assert_eq!(f[0].uncovered, vec!["/b/out/httplib.h:0".to_string()]);
        assert_eq!(f[1].bare_name(), "piece");
        assert_eq!(f[1].covered, 3);
        assert_eq!(f[2].hits, 0);
        assert!(f[2].name.starts_with("httplib::detail::read_headers"));
    }

    #[test]
    fn ignores_noise_and_short_lines() {
        let f = parse_print_coverage("INFO: Seed: 1\n  UNCOVERED_PC: /x:1\nCOVERED_FUNC: garbage\n");
        assert!(f.is_empty());
    }

    #[test]
    fn shallow_when_only_harness_helpers_are_hit() {
        let f = parse_print_coverage(SAMPLE);
        // harness 里有 piece()，所以 piece 不算库函数；只剩 parse_url 一个库函数 → 浅
        let r = assess(&f, "void piece(...) { } void harness(...) { }");
        // 只数 hits>0 的函数：parse_url + piece（read_headers 一次没执行）
        assert_eq!(r.lib_functions_hit, 2);
        assert_eq!(r.state_steps, 1);
        assert!(r.shallow, "{r:?}");
        assert!(r.reason.contains("only_1_lib_function"));
        assert_eq!(r.entry, "parse_url");
    }

    #[test]
    fn deep_when_multiple_lib_functions_hit() {
        let text = "\
COVERED_FUNC: hits: 9 edges: 3/10 httplib::detail::read_headers(Stream&)  /b/h.cc:1
COVERED_FUNC: hits: 5 edges: 2/9 httplib::detail::BodyReader::read()  /b/h.cc:2
";
        let f = parse_print_coverage(text);
        let r = assess(&f, "void harness(...) { }");
        assert_eq!(r.state_steps, 2);
        assert!(!r.shallow, "{r:?}");
        assert_eq!(r.entry, "read_headers");
    }

    #[test]
    fn drive_anchor_must_be_hit() {
        let text = "\
COVERED_FUNC: hits: 9 edges: 2/10 httplib::detail::read_headers(Stream&)  /b/h.cc:1
";
        let f = parse_print_coverage(text);
        // DRIVE 指向的函数根本不在覆盖数据里 → 浅
        let r = assess_with_drive(&f, "void harness(...){}", Some("parse_url"));
        assert!(r.shallow);
        assert!(r.reason.contains("drive_anchor_missing"), "{}", r.reason);
        // DRIVE 命中但边覆盖 <30% → 浅
        let r = assess_with_drive(&f, "void harness(...){}", Some("read_headers"));
        assert!(r.shallow);
        assert!(r.reason.contains("drive_coverage_low"), "{}", r.reason);
        // 没有 DRIVE 声明时退回基线判定（只有 1 个库函数 → 仍判浅，但原因不同）
        let r = assess_with_drive(&f, "void harness(...){}", None);
        assert!(r.shallow);
        assert!(r.reason.contains("only_1_lib_function"), "{}", r.reason);
    }

    #[test]
    fn drive_anchor_passes_when_well_covered() {
        let text = "\
COVERED_FUNC: hits: 50 edges: 8/10 httplib::detail::parse_url(char const*)  /b/h.cc:1
COVERED_FUNC: hits: 7 edges: 4/9 httplib::detail::read_headers(Stream&)  /b/h.cc:2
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
    }
}
