//! 覆盖率缺口计算。
//!
//! 把 `hits == 0` 的函数变成 [`Gap`]，并用一个不需要调用图的启发式打分：
//!
//! ```text
//! score = 同文件内 hits > 0 的函数数 / 同文件内除自己以外的函数数
//! ```
//!
//! 直觉：一个函数周围同文件的邻居都被 fuzz 覆盖到了，说明 harness 至少
//! 能进入这个文件，缺口"够得着"；孤立在完全未被触达的文件里的缺口优先级更低。
//! `callers` 目前留空（还没有调用图），`reachable_neighbours` 填同文件里
//! `hits > 0` 的函数名，按名字排序后最多保留 [`MAX_REACHABLE_NEIGHBOURS`] 个，
//! 供 LLM 判断从哪个入口绕过去。分数仍按**全部**已覆盖邻居计算，截断只影响
//! 报告/prompt 的长度。
//!
//! 排序是确定性的：score 降序 → 文件路径 → 行号 → 函数名，保证同一快照
//! 每次得到完全相同的列表，方便回放与断言。

use faio_core::coverage::{CoverageSnapshot, FunctionCoverage, Gap};
use std::collections::{HashMap, HashSet};
use std::path::Path;

/// `reachable_neighbours` 的条数上限：报告与 LLM prompt 不该被几十个符号撑爆。
pub const MAX_REACHABLE_NEIGHBOURS: usize = 5;

/// 按启发式分数降序计算缺口，最多返回 `limit` 条。
///
/// `limit == 0` 时返回空列表；快照为空时同样返回空列表。
pub fn compute_gaps(snapshot: &CoverageSnapshot, limit: usize) -> Vec<Gap> {
    // 先按文件分组，避免每个未覆盖函数都全量扫描快照。
    let mut by_file: HashMap<&Path, Vec<&FunctionCoverage>> = HashMap::new();
    for function in &snapshot.functions {
        by_file
            .entry(function.file.as_path())
            .or_default()
            .push(function);
    }

    let mut gaps: Vec<Gap> = Vec::new();

    for function in &snapshot.functions {
        if function.hits > 0 {
            continue;
        }

        let peers = by_file
            .get(function.file.as_path())
            .map(|v| v.as_slice())
            .unwrap_or(&[]);

        let neighbour_total = peers.len().saturating_sub(1);
        let mut reachable_neighbours: Vec<String> = peers
            .iter()
            .filter(|peer| peer.hits > 0)
            .map(|peer| peer.name.clone())
            .collect();
        dedupe_preserving_order(&mut reachable_neighbours);

        // 分数用完整的已覆盖邻居数；排序/截断只影响给报告与 LLM 的列表。
        let covered_neighbours = reachable_neighbours.len();
        let score = if neighbour_total == 0 {
            0.0
        } else {
            covered_neighbours as f32 / neighbour_total as f32
        };

        reachable_neighbours.sort();
        reachable_neighbours.truncate(MAX_REACHABLE_NEIGHBOURS);

        gaps.push(Gap {
            function: function.name.clone(),
            file: function.file.clone(),
            line: function.line,
            // 没有调用图时保持为空，避免给 LLM 编造 caller。
            callers: Vec::new(),
            reachable_neighbours,
            score,
        });
    }

    gaps.sort_by(|a, b| {
        b.score
            .total_cmp(&a.score)
            .then_with(|| a.file.cmp(&b.file))
            .then_with(|| a.line.cmp(&b.line))
            .then_with(|| a.function.cmp(&b.function))
    });

    if gaps.len() > limit {
        gaps.truncate(limit);
    }

    gaps
}

/// 去重但保留首次出现顺序（邻接函数列表本身已有稳定顺序）。
fn dedupe_preserving_order(names: &mut Vec<String>) {
    let mut seen: HashSet<String> = HashSet::with_capacity(names.len());
    names.retain(|name| seen.insert(name.clone()));
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn covered(file: &str, name: &str, line: u32, hits: u64) -> FunctionCoverage {
        FunctionCoverage {
            file: PathBuf::from(file),
            name: name.to_string(),
            line,
            hits,
        }
    }

    fn snapshot(functions: Vec<FunctionCoverage>) -> CoverageSnapshot {
        let total = functions.len() as u32;
        let hit = functions.iter().filter(|f| f.hits > 0).count() as u32;
        CoverageSnapshot {
            functions_total: total,
            functions_hit: hit,
            functions,
            taken_at: None,
        }
    }

    #[test]
    fn scores_and_sorts_gaps_by_covered_neighbour_ratio() {
        let snap = snapshot(vec![
            covered("/src/lib.rs", "a", 1, 1),
            covered("/src/lib.rs", "b", 2, 0),
            covered("/src/lib.rs", "c", 3, 0),
            covered("/src/lib.rs", "e", 4, 1),
            covered("/src/util.rs", "d", 5, 0),
        ]);

        let gaps = compute_gaps(&snap, 10);
        assert_eq!(gaps.len(), 3, "只有 hits == 0 的函数进入缺口");

        // lib.rs 中 3 个邻居、2 个已覆盖 → b / c 得分 2/3，按行号 b 在前。
        assert_eq!(gaps[0].function, "b");
        assert_eq!(gaps[1].function, "c");
        assert!((gaps[0].score - 2.0 / 3.0).abs() < 1e-6);
        assert_eq!(gaps[0].reachable_neighbours, vec!["a", "e"]);
        assert!(gaps[0].callers.is_empty());
        assert_eq!(gaps[0].line, 2);

        // util.rs 只有一个未覆盖函数，没有邻居可参考 → 0 分、排最后。
        assert_eq!(gaps[2].function, "d");
        assert!((gaps[2].score - 0.0).abs() < 1e-6);
        assert!(gaps[2].reachable_neighbours.is_empty());
    }

    #[test]
    fn score_is_scoped_to_same_file_only() {
        let snap = snapshot(vec![
            covered("/a.rs", "covered_a", 1, 5),
            covered("/b.rs", "uncovered_b", 2, 0),
        ]);
        let gaps = compute_gaps(&snap, 10);
        assert_eq!(gaps.len(), 1);
        // /a.rs 的覆盖不能给 /b.rs 加分。
        assert_eq!(gaps[0].score, 0.0);
        assert!(gaps[0].reachable_neighbours.is_empty());
    }

    #[test]
    fn respects_limit_and_empty_input() {
        let snap = snapshot(vec![
            covered("/src/lib.rs", "a", 1, 1),
            covered("/src/lib.rs", "b", 2, 0),
            covered("/src/lib.rs", "c", 3, 0),
        ]);

        assert_eq!(compute_gaps(&snap, 1).len(), 1);
        assert!(compute_gaps(&snap, 0).is_empty());

        let empty = CoverageSnapshot::default();
        assert!(compute_gaps(&empty, 10).is_empty());
    }

    #[test]
    fn caps_reachable_neighbours_to_five_sorted_by_name() {
        let mut functions: Vec<FunctionCoverage> = ["zeta", "eta", "theta", "iota", "kappa", "lambda", "mu"]
            .iter()
            .enumerate()
            .map(|(index, name)| {
                covered("/src/lib.rs", name, index as u32 + 1, 1)
            })
            .collect();
        functions.push(covered("/src/lib.rs", "gap", 99, 0));

        let gaps = compute_gaps(&snapshot(functions), 10);
        assert_eq!(gaps.len(), 1);

        // 排序后取前 5：eta < iota < kappa < lambda < mu。
        assert_eq!(
            gaps[0].reachable_neighbours,
            vec!["eta", "iota", "kappa", "lambda", "mu"]
        );
        assert_eq!(
            gaps[0].reachable_neighbours.len(),
            MAX_REACHABLE_NEIGHBOURS
        );
        // 分数仍按全部 7 个已覆盖邻居 / 7 个邻居 = 1.0 计算，不被截断影响。
        assert!((gaps[0].score - 1.0).abs() < 1e-6);
    }

    #[test]
    fn dedupes_reachable_neighbour_names() {
        let snap = snapshot(vec![
            covered("/src/lib.rs", "same", 1, 1),
            covered("/src/lib.rs", "same", 2, 1),
            covered("/src/lib.rs", "gap", 3, 0),
        ]);
        let gaps = compute_gaps(&snap, 10);
        assert_eq!(gaps.len(), 1);
        assert_eq!(gaps[0].reachable_neighbours, vec!["same"]);
    }
}
