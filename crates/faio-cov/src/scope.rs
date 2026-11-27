//! method-targeted coverage：只看目标 API 的 branch site 增量。
//!
//! 不建第二本账：`CoverageDelta` 是 `Evidence{scope:Target}` 的 payload。

use faio_core::target::Target;
use serde::{Deserialize, Serialize};

use crate::profile::CoverageProfile;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoverageDelta {
    pub target: String,
    pub branches_before: u32,
    pub branches_after: u32,
    pub new_sites: Vec<String>,
}

impl CoverageDelta {
    pub fn gained(&self) -> u32 {
        self.branches_after.saturating_sub(self.branches_before)
    }
}

fn norm(file: &str) -> String {
    if let Some(i) = file.rfind("/src/") {
        return format!("src/{}", &file[i + 5..]);
    }
    file.trim_start_matches("./").to_string()
}

/// 目标函数在 before/after 两个 profile 里的 branch site 覆盖差。
pub fn delta_for_target(
    target: &Target,
    before: &CoverageProfile,
    after: &CoverageProfile,
) -> CoverageDelta {
    let key = |b: &crate::profile::BranchCov| (norm(&b.file), b.line, b.col);
    let covered = |p: &CoverageProfile| -> std::collections::BTreeSet<(String, u32, u32)> {
        p.branches
            .iter()
            .filter(|b| b.count > 0 && b.function == target.function)
            .map(key)
            .collect()
    };
    let before_set = covered(before);
    let after_set = covered(after);
    let new_sites: Vec<String> = after_set
        .difference(&before_set)
        .map(|(f, l, c)| format!("{f}:{l}:{c}"))
        .collect();
    CoverageDelta {
        target: target.id.clone(),
        branches_before: before_set.len() as u32,
        branches_after: after_set.len() as u32,
        new_sites,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profile::{BranchCov, CoverageProfile, FunctionCov};
    use faio_core::target::{Target, TargetSource};

    fn branch(file: &str, line: u32, count: u64) -> BranchCov {
        BranchCov {
            function: "crate::A::f".into(),
            file: file.into(),
            line,
            col: 1,
            count,
            true_count: count,
            false_count: count,
        }
    }

    fn target() -> Target {
        Target::new(
            "t", "c", "1", "crate::A::f", "A", "inherent", "src/a.rs", 1, 2, 0,
            vec![], TargetSource::UncoveredFn,
        )
        .expect("target")
    }

    #[test]
    fn delta_counts_only_target_function_sites() {
        let before = CoverageProfile {
            crate_marker: String::new(),
            functions: vec![FunctionCov {
                name: "crate::A::f".into(), file: "src/a.rs".into(), line: 1, count: 1,
                lines_total: 1, lines_covered: 1, branches_total: 2, branches_covered: 0,
                branches_untaken: 2,
            }],
            branches: vec![branch("/x/src/a.rs", 2, 0), branch("/x/src/a.rs", 3, 0)],
            key_kind: "json_v1".to_string(),
        };
        let mut after = before.clone();
        after.branches[0].count = 1;
        let d = delta_for_target(&target(), &before, &after);
        assert_eq!(d.gained(), 1);
        assert_eq!(d.new_sites, vec!["src/a.rs:2:1".to_string()]);
    }
}
