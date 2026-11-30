//! llvm-cov `export -format=text` 的 JSON 解析。
//!
//! 目标结构（llvm 官方导出格式，llvm-cov 23.x）：
//!
//! ```json
//! {
//!   "data": [{
//!     "files": [{ "filename": "/src/lib.rs" }],
//!     "functions": [{
//!       "name": "demo::foo",
//!       "filenames": ["/src/lib.rs"],
//!       "regions": [[起始行, 起始列, 结束行, 结束列, 命中次数, 文件下标, ...]]
//!     }]
//!   }]
//! }
//! ```
//!
//! 命中次数取该函数**所有 region 的 count 之和**；行号取首个 region 的起始行。
//!
//! 文件归属（**易错点**）：`regions[i][5]` 是文件下标，但它索引的是**该函数
//! 自带的 `filenames` 数组**，而不是顶层 `data[].files`。两者是不同的下标空间：
//! 顶层 `files` 是整份二进制的全局文件表（包含所有依赖 crate），把 region 下标
//! 直接套到顶层 `files` 上会把目标 crate 的函数错归到依赖 crate。因此优先级是：
//!
//! 1. `func["filenames"][region[5]]`；
//! 2. 函数没有 `filenames`（缺失或空数组）时，回退到
//!    `data[].files[region[5]].filename`；
//! 3. 两边都拿不到时才回退到 `files[0]`。
//!
//! 老版本导出没有 `regions` 时，回退到函数级 `count` 字段。
//!
//! 文本为空视为"没有数据"，返回空快照；非空但不是合法 JSON / 缺少 `data`
//! 则返回 [`FaioError::Coverage`]，由调用方决定是重试还是降级。

use faio_core::coverage::{CoverageSnapshot, FunctionCoverage};
use faio_core::error::FaioError;
use serde_json::Value;
use std::path::PathBuf;

/// 解析 llvm-cov export JSON，返回覆盖率快照。
pub fn parse_llvm_cov_json(text: &str) -> Result<CoverageSnapshot, FaioError> {
    if text.trim().is_empty() {
        return Ok(CoverageSnapshot::default());
    }

    let root: Value = crate::parse_json_tolerant(text).map_err(|e| {
        let head: String = text.chars().take(200).collect();
        FaioError::Coverage(format!("llvm-cov JSON 不是合法 JSON: {e}（输出头：{head}）"))
    })?;

    let data = root
        .get("data")
        .and_then(Value::as_array)
        .ok_or_else(|| FaioError::Coverage("llvm-cov JSON 缺少 data 数组".to_string()))?;

    let mut functions: Vec<FunctionCoverage> = Vec::new();

    for entry in data {
        let files: Vec<&str> = entry
            .get("files")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(|f| f.get("filename").and_then(Value::as_str))
                    .collect()
            })
            .unwrap_or_default();

        let Some(raw_functions) = entry.get("functions").and_then(Value::as_array) else {
            continue;
        };

        for func in raw_functions {
            let Some(name) = func.get("name").and_then(Value::as_str) else {
                continue;
            };
            if name.trim().is_empty() {
                continue;
            }

            // 关键：region[5] 索引进的是函数自己的 filenames，不是顶层 files。
            let function_files: Vec<&str> = func
                .get("filenames")
                .and_then(Value::as_array)
                .map(|arr| arr.iter().filter_map(Value::as_str).collect())
                .unwrap_or_default();

            let regions: &[Value] = func
                .get("regions")
                .and_then(Value::as_array)
                .map(|r| r.as_slice())
                .unwrap_or(&[]);

            let mut hits: u64 = 0;
            let mut line: u32 = 0;
            let mut file: Option<PathBuf> = None;

            for region in regions {
                let Some(cells) = region.as_array() else {
                    continue;
                };
                let count = cells.get(4).map(count_value).unwrap_or(0);
                hits = hits.saturating_add(count);

                if line == 0 {
                    line = cells.first().map(line_value).unwrap_or(0);
                }
                if file.is_none() {
                    if let Some(index) = cells.get(5).and_then(index_value) {
                        if let Some(path) = resolve_file(index, &function_files, &files) {
                            file = Some(path);
                        }
                    }
                }
            }

            // 兼容没有 regions、只有函数级 count 的旧导出。
            if regions.is_empty() {
                hits = func.get("count").map(count_value).unwrap_or(0);
            }

            let file = file
                .or_else(|| files.first().map(|p| PathBuf::from(*p)))
                .unwrap_or_default();

            functions.push(FunctionCoverage {
                file,
                name: name.to_string(),
                line,
                hits,
            });
        }
    }

    let functions_total = u32::try_from(functions.len()).unwrap_or(u32::MAX);
    let functions_hit = u32::try_from(functions.iter().filter(|f| f.hits > 0).count())
        .unwrap_or(u32::MAX);

    Ok(CoverageSnapshot {
        functions_total,
        functions_hit,
        functions,
        taken_at: None,
    })
}

/// 把 region 的文件下标解析成路径。
///
/// **优先**查函数自带的 `filenames`——llvm-cov 23.x 里 `region[5]` 的索引空间
/// 就是它；只有函数没有 `filenames`（缺失或空数组）时才回退到顶层
/// `data[].files`，避免两个下标空间混用导致的文件归属错配。
fn resolve_file(index: usize, function_files: &[&str], entry_files: &[&str]) -> Option<PathBuf> {
    if let Some(path) = function_files.get(index) {
        return Some(PathBuf::from(*path));
    }
    if function_files.is_empty() {
        if let Some(path) = entry_files.get(index) {
            return Some(PathBuf::from(*path));
        }
    }
    None
}

/// 把 JSON 整数（或整数值的浮点）读成 `u64`；其它类型一律当成 0。
fn count_value(value: &Value) -> u64 {
    value
        .as_u64()
        .or_else(|| value.as_f64().filter(|f| f.is_finite() && *f >= 0.0).map(|f| f as u64))
        .unwrap_or(0)
}

/// 把行号归一化成 `u32`，越界时截断到 `u32::MAX`。
fn line_value(value: &Value) -> u32 {
    u32::try_from(count_value(value)).unwrap_or(u32::MAX)
}

/// 读取文件下标。
fn index_value(value: &Value) -> Option<usize> {
    value.as_u64().and_then(|n| usize::try_from(n).ok())
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = r#"{
      "type": "llvm.coverage.json.export",
      "version": "2.0.1",
      "data": [{
        "files": [
          { "filename": "/src/lib.rs" },
          { "filename": "/src/util.rs" }
        ],
        "functions": [
          { "name": "alpha", "regions": [[10, 1, 12, 2, 3, 0], [13, 1, 14, 2, 4, 0]] },
          { "name": "beta",  "regions": [[20, 1, 22, 2, 0, 0]] },
          { "name": "gamma", "regions": [[5, 1, 6, 2, 7, 1]] }
        ]
      }]
    }"#;

    fn find<'a>(snap: &'a CoverageSnapshot, name: &str) -> &'a FunctionCoverage {
        snap.functions
            .iter()
            .find(|f| f.name == name)
            .expect("测试样本里应当存在该函数")
    }

    #[test]
    fn parses_llvm_cov_json_sample() {
        let snap = parse_llvm_cov_json(SAMPLE).expect("合法样本应当解析成功");
        assert_eq!(snap.functions_total, 3);
        assert_eq!(snap.functions_hit, 2);

        let alpha = find(&snap, "alpha");
        assert_eq!(alpha.file, PathBuf::from("/src/lib.rs"));
        assert_eq!(alpha.line, 10);
        // 同函数多个 region 的 count 累加。
        assert_eq!(alpha.hits, 7);

        assert_eq!(find(&snap, "beta").hits, 0);

        let gamma = find(&snap, "gamma");
        assert_eq!(gamma.file, PathBuf::from("/src/util.rs"));
        assert_eq!(gamma.line, 5);
        assert_eq!(gamma.hits, 7);
    }

    /// 回归 fixture：顶层 `files[0]` 是依赖 crate，函数自己的 `filenames[0]`
    /// 才是目标 crate。旧的"region[5] 直接索引顶层 files"实现会错归文件。
    #[test]
    fn attributes_function_via_own_filenames_not_global_files() {
        let text = r#"{
          "data": [{
            "files": [
              { "filename": "/home/wlk/.cargo/registry/other/src/error.rs" }
            ],
            "functions": [{
              "name": "smallvec::error::foo",
              "filenames": ["/home/wlk/targets/smallvec/src/error.rs"],
              "regions": [[252, 13, 252, 113, 9, 0, 0, 0]]
            }]
          }]
        }"#;
        let snap = parse_llvm_cov_json(text).expect("应解析成功");
        let function = find(&snap, "smallvec::error::foo");

        assert_eq!(
            function.file,
            PathBuf::from("/home/wlk/targets/smallvec/src/error.rs"),
            "必须用函数自己的 filenames，不能落到顶层 files[0]"
        );
        assert_ne!(
            function.file,
            PathBuf::from("/home/wlk/.cargo/registry/other/src/error.rs")
        );
        assert_eq!(function.line, 252);
        assert_eq!(function.hits, 9);
    }

    #[test]
    fn resolves_function_filenames_by_region_index() {
        let text = r#"{
          "data": [{
            "files": [
              { "filename": "/global/zero.rs" },
              { "filename": "/global/one.rs" }
            ],
            "functions": [{
              "name": "f",
              "filenames": ["/target/zero.rs", "/target/one.rs"],
              "regions": [[7, 1, 8, 2, 1, 1, 0, 0]]
            }]
          }]
        }"#;
        let snap = parse_llvm_cov_json(text).expect("应解析成功");
        assert_eq!(find(&snap, "f").file, PathBuf::from("/target/one.rs"));
    }

    #[test]
    fn empty_function_filenames_falls_back_to_global_files() {
        let text = r#"{
          "data": [{
            "files": [{ "filename": "/global/lib.rs" }],
            "functions": [{ "name": "f", "filenames": [], "regions": [[3, 1, 4, 2, 2, 0]] }]
          }]
        }"#;
        let snap = parse_llvm_cov_json(text).expect("应解析成功");
        assert_eq!(find(&snap, "f").file, PathBuf::from("/global/lib.rs"));
    }

    #[test]
    fn invalid_json_is_reported_as_coverage_error() {
        let err = parse_llvm_cov_json("{ not json").expect_err("非法 JSON 应报错");
        assert!(matches!(err, FaioError::Coverage(_)), "实际错误: {err}");

        let err = parse_llvm_cov_json(r#"{"foo": 1}"#).expect_err("缺少 data 应报错");
        assert!(matches!(err, FaioError::Coverage(_)), "实际错误: {err}");
    }

    #[test]
    fn empty_input_yields_empty_snapshot() {
        for text in ["", "   ", "\n\t\n"] {
            let snap = parse_llvm_cov_json(text).expect("空输入不应报错");
            assert_eq!(snap.functions_total, 0);
            assert!(snap.functions.is_empty());
        }

        let snap = parse_llvm_cov_json(r#"{"data": []}"#).expect("空 data 不应报错");
        assert_eq!(snap.functions_total, 0);
    }

    #[test]
    fn skips_region_entries_of_wrong_shape() {
        let text = r#"{
          "data": [{
            "files": [{ "filename": "/src/lib.rs" }],
            "functions": [
              { "name": "ok", "regions": ["not-an-array", [1, 2, 3, 4, 6, 0]] },
              { "name": "", "regions": [[1, 1, 2, 2, 1, 0]] },
              { "regions": [[1, 1, 2, 2, 1, 0]] }
            ]
          }]
        }"#;
        let snap = parse_llvm_cov_json(text).expect("应能容错解析");
        assert_eq!(snap.functions_total, 1);
        assert_eq!(snap.functions[0].name, "ok");
        assert_eq!(snap.functions[0].hits, 6);
    }

    #[test]
    fn falls_back_to_function_count_without_regions() {
        let text = r#"{
          "data": [{
            "files": [{ "filename": "/src/lib.rs" }],
            "functions": [{ "name": "legacy", "count": 9 }]
          }]
        }"#;
        let snap = parse_llvm_cov_json(text).expect("应能解析旧格式");
        assert_eq!(snap.functions_total, 1);
        assert_eq!(snap.functions[0].hits, 9);
        assert_eq!(snap.functions[0].file, PathBuf::from("/src/lib.rs"));
    }

    #[test]
    fn multiple_data_entries_are_merged() {
        let text = r#"{
          "data": [
            { "files": [{ "filename": "/a.rs" }], "functions": [{ "name": "a", "regions": [[1,1,2,2,1,0]] }] },
            { "files": [{ "filename": "/b.rs" }], "functions": [{ "name": "b", "regions": [[3,1,4,2,0,0]] }] }
          ]
        }"#;
        let snap = parse_llvm_cov_json(text).expect("应能合并多个 data 条目");
        assert_eq!(snap.functions_total, 2);
        assert_eq!(snap.functions_hit, 1);
        assert_eq!(find(&snap, "a").file, PathBuf::from("/a.rs"));
        assert_eq!(find(&snap, "b").file, PathBuf::from("/b.rs"));
    }
}
