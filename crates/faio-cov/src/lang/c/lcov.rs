//! lcov 文本解析。
//!
//! 只关心三类行：
//! - `SF:<path>`：开始一条文件记录；
//! - `FN:<line>,<name>`：函数定义（未命中时用它回源行号）；
//! - `FNDA:<hits>,<name>`：函数命中次数；
//! - `end_of_record`：结束当前文件记录。
//!
//! 其余行（`DA:`、`BRDA:`、`FNF:`、`FNH:`、`LF:`、`LH:`、`TN:` 等）一律忽略。
//! 任何字段缺失、数字解析失败、没有 `SF:` 的函数行都不会导致 `panic`，
//! 只是被静默跳过——覆盖率是"尽力而为"的数据，宁可少报也不能中断整轮 fuzz。

use faio_core::coverage::{CoverageSnapshot, FunctionCoverage};
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;

/// 解析 lcov 文本，返回覆盖率快照。
///
/// 空输入返回空快照（`functions_total == 0`），不是错误。
pub fn parse_lcov(text: &str) -> CoverageSnapshot {
    let mut functions: Vec<FunctionCoverage> = Vec::new();
    let mut record = LcovRecord::default();

    for raw_line in text.lines() {
        let line = raw_line.trim_end();

        if line.is_empty() {
            continue;
        }

        if let Some(path) = line.strip_prefix("SF:") {
            // 未见 end_of_record 就出现新的 SF:：先把上一条记录落地，避免丢数据。
            record.finish(&mut functions);
            let path = path.trim();
            if !path.is_empty() {
                record.file = Some(PathBuf::from(path));
            }
        } else if let Some(rest) = line.strip_prefix("FN:") {
            if let Some((line_no, name)) = rest.split_once(',') {
                if let Ok(line_no) = line_no.trim().parse::<u32>() {
                    let name = name.trim();
                    if !name.is_empty() {
                        record.defs.push((line_no, name.to_string()));
                    }
                }
            }
        } else if let Some(rest) = line.strip_prefix("FNDA:") {
            if let Some((hits, name)) = rest.split_once(',') {
                if let Ok(hits) = hits.trim().parse::<u64>() {
                    let name = name.trim();
                    if !name.is_empty() {
                        // 同一函数可能出现多条 FNDA（多实例/多记录），累加更接近真实命中。
                        record
                            .hits
                            .entry(name.to_string())
                            .and_modify(|h| *h = h.saturating_add(hits))
                            .or_insert(hits);
                    }
                }
            }
        } else if line == "end_of_record" {
            record.finish(&mut functions);
        }
    }

    // 文件末尾没有 end_of_record 时也要把最后一条记录收掉。
    record.finish(&mut functions);

    let functions_total = u32::try_from(functions.len()).unwrap_or(u32::MAX);
    let functions_hit = u32::try_from(functions.iter().filter(|f| f.hits > 0).count())
        .unwrap_or(u32::MAX);

    CoverageSnapshot {
        functions_total,
        functions_hit,
        functions,
        taken_at: None,
    }
}

/// 一条 lcov 文件记录（到 `end_of_record` 为止）的中间状态。
#[derive(Default)]
struct LcovRecord {
    file: Option<PathBuf>,
    defs: Vec<(u32, String)>,
    hits: HashMap<String, u64>,
}

impl LcovRecord {
    /// 把当前记录转成函数列表并清空状态。没有 `SF:` 的记录整体丢弃。
    fn finish(&mut self, out: &mut Vec<FunctionCoverage>) {
        let Some(file) = self.file.take() else {
            self.defs.clear();
            self.hits.clear();
            return;
        };

        let mut defined: HashSet<String> = HashSet::with_capacity(self.defs.len());
        for (line, name) in self.defs.drain(..) {
            let hits = self.hits.get(&name).copied().unwrap_or(0);
            defined.insert(name.clone());
            out.push(FunctionCoverage {
                file: file.clone(),
                name,
                line,
                hits,
            });
        }

        // 只有 FNDA、没有 FN 的函数：行号未知，用 0 占位，但仍然保留（否则会漏报缺口）。
        let mut orphans: Vec<(String, u64)> = self
            .hits
            .drain()
            .filter(|(name, _)| !defined.contains(name))
            .collect();
        orphans.sort_by(|a, b| a.0.cmp(&b.0));
        for (name, hits) in orphans {
            out.push(FunctionCoverage {
                file: file.clone(),
                name,
                line: 0,
                hits,
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = "\
TN:
SF:/src/lib.rs
FN:10,alpha
FN:20,beta
FNDA:3,alpha
FNDA:0,beta
FNF:2
FNH:1
DA:10,3
end_of_record
SF:/src/util.rs
FN:5,gamma
FNDA:0,gamma
end_of_record
";

    fn find<'a>(snap: &'a CoverageSnapshot, name: &str) -> &'a FunctionCoverage {
        snap.functions
            .iter()
            .find(|f| f.name == name)
            .expect("测试样本里应当存在该函数")
    }

    #[test]
    fn parses_normal_lcov_sample() {
        let snap = parse_lcov(SAMPLE);
        assert_eq!(snap.functions_total, 3);
        assert_eq!(snap.functions_hit, 1);
        assert!(snap.taken_at.is_none());

        let alpha = find(&snap, "alpha");
        assert_eq!(alpha.file, PathBuf::from("/src/lib.rs"));
        assert_eq!(alpha.line, 10);
        assert_eq!(alpha.hits, 3);

        let beta = find(&snap, "beta");
        assert_eq!(beta.line, 20);
        assert_eq!(beta.hits, 0);

        let gamma = find(&snap, "gamma");
        assert_eq!(gamma.file, PathBuf::from("/src/util.rs"));
        assert_eq!(gamma.hits, 0);
    }

    #[test]
    fn skips_malformed_lines_without_panicking() {
        let text = "\
this is not lcov
SF:/src/a.rs
FN:not-a-number,broken
FN:12,ok
FNDA:abc,ok
FNDA:5,ok
FN:99
FNDA:1
FNDA:7,only_hits
end_of_record
FN:3,orphan_without_file
FNDA:2,orphan_hits_without_file
";
        let snap = parse_lcov(text);
        assert_eq!(snap.functions_total, 2);
        assert_eq!(snap.functions_hit, 2);

        let ok = find(&snap, "ok");
        assert_eq!(ok.line, 12);
        assert_eq!(ok.hits, 5);

        // 只有 FNDA 没有 FN：行号占位 0，仍然保留。
        let only_hits = find(&snap, "only_hits");
        assert_eq!(only_hits.line, 0);
        assert_eq!(only_hits.hits, 7);

        // 没有 SF: 的函数一律丢弃。
        assert!(snap.functions.iter().all(|f| !f.name.starts_with("orphan")));
        assert!(!snap.functions.iter().any(|f| f.name == "broken"));
    }

    #[test]
    fn function_without_fnda_counts_as_zero_hits() {
        let snap = parse_lcov("SF:/b.rs\nFN:1,a\nFN:2,b\nend_of_record\n");
        assert_eq!(snap.functions_total, 2);
        assert_eq!(snap.functions_hit, 0);
        assert!(snap.functions.iter().all(|f| f.hits == 0));
    }

    #[test]
    fn keeps_commas_inside_function_names() {
        let text = "SF:/c.rs\nFN:7,foo::<A, B>\nFNDA:4,foo::<A, B>\nend_of_record\n";
        let snap = parse_lcov(text);
        assert_eq!(snap.functions_total, 1);
        let f = find(&snap, "foo::<A, B>");
        assert_eq!(f.hits, 4);
        assert_eq!(f.line, 7);
    }

    #[test]
    fn handles_crlf_and_missing_end_of_record() {
        let text = "SF:/d.rs\r\nFN:9,last\r\nFNDA:2,last\r\n";
        let snap = parse_lcov(text);
        assert_eq!(snap.functions_total, 1);
        let f = find(&snap, "last");
        assert_eq!(f.file, PathBuf::from("/d.rs"));
        assert_eq!(f.hits, 2);
    }

    #[test]
    fn empty_input_yields_empty_snapshot() {
        for text in ["", "   \n\n", "TN:\n"] {
            let snap = parse_lcov(text);
            assert_eq!(snap.functions_total, 0);
            assert_eq!(snap.functions_hit, 0);
            assert!(snap.functions.is_empty());
            assert_eq!(snap.ratio(), 0.0);
        }
    }

    #[test]
    fn multiple_fnda_entries_accumulate() {
        let text = "SF:/e.rs\nFN:1,a\nFNDA:2,a\nFNDA:3,a\nend_of_record\n";
        let snap = parse_lcov(text);
        assert_eq!(find(&snap, "a").hits, 5);
    }
}
