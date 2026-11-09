//! 可观测的覆盖靶点：没有 branch 的函数不是靶点。

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, PartialOrd, Ord)]
pub struct SiteId {
    pub file: String,
    pub line: u32,
    pub col: u32,
}

impl SiteId {
    pub fn key(&self) -> String {
        format!("{}:{}:{}", self.file, self.line, self.col)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TargetSource {
    UncoveredFn,
    GuidanceApi,
    CrashAnchor,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Target {
    pub id: String,
    pub crate_name: String,
    pub crate_version: String,
    pub function: String,
    pub owner: String,
    pub owner_kind: String,
    pub file: String,
    pub line: u32,
    pub branches_total: u32,
    pub branches_covered: u32,
    pub branch_sites: Vec<SiteId>,
    pub entry_reachable: bool,
    pub depth_hint: u8,
    pub source: TargetSource,
}

impl Target {
    /// 构造即拒绝 `branches_total == 0`：0 分支函数不可能产生覆盖增量。
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        id: impl Into<String>,
        crate_name: impl Into<String>,
        crate_version: impl Into<String>,
        function: impl Into<String>,
        owner: impl Into<String>,
        owner_kind: impl Into<String>,
        file: impl Into<String>,
        line: u32,
        branches_total: u32,
        branches_covered: u32,
        branch_sites: Vec<SiteId>,
        source: TargetSource,
    ) -> Option<Self> {
        if branches_total == 0 {
            return None;
        }
        let file = file.into();
        Some(Self {
            id: id.into(),
            crate_name: crate_name.into(),
            crate_version: crate_version.into(),
            function: function.into(),
            owner: owner.into(),
            owner_kind: owner_kind.into(),
            entry_reachable: branches_covered > 0,
            depth_hint: file.matches('/').count().min(255) as u8,
            file,
            line,
            branches_total,
            branches_covered,
            branch_sites,
            source,
        })
    }

    pub fn uncovered(&self) -> u32 {
        self.branches_total.saturating_sub(self.branches_covered)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zero_branch_target_is_rejected() {
        assert!(Target::new(
            "t", "c", "1", "f", "o", "inherent", "src/a.rs", 1, 0, 0,
            vec![], TargetSource::UncoveredFn
        )
        .is_none());
        let t = Target::new(
            "t", "c", "1", "f", "o", "inherent", "src/a.rs", 1, 3, 1,
            vec![SiteId { file: "src/a.rs".into(), line: 1, col: 2 }],
            TargetSource::UncoveredFn,
        )
        .expect("target");
        assert_eq!(t.uncovered(), 2);
        assert!(t.entry_reachable);
    }
}
