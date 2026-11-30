use std::path::PathBuf;

/// 一个可计分的漏洞条目。
///
/// 2026-11-30 评审：`HARD_EVIDENCE_KINDS` 同时承担"能不能进 headline"和"算不算产出"
/// 两件不相干的事。这里把"产出"拆成独立轴 —— headline 语义不动（仍只认
/// sanitizer/oracle-assert），而"产出"按类别给权重。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Category {
    MemorySafety,
    Oracle,
    Ub,
    Leak,
    Resource,
    Dos,
    Race,
    Hardening,
}

impl Category {
    pub fn name(self) -> &'static str {
        match self {
            Category::MemorySafety => "memory-safety",
            Category::Oracle => "oracle",
            Category::Ub => "ub",
            Category::Leak => "leak",
            Category::Resource => "resource",
            Category::Dos => "dos",
            Category::Race => "race",
            Category::Hardening => "hardening",
        }
    }
}

/// 影响等级。当前权重按类别给，impact 预留给后续细分（不参与 `weight()`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Impact {
    High,
    Medium,
    Low,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VulnItem {
    pub category: Category,
    pub impact: Impact,
    /// 去重键：同一条根因的多个 artifact 只能算一次。
    pub dedup_key: String,
    /// 归因：`true` = 库侧（可计分）；`false` = harness 违约/未知（恒 0）。
    pub attributed_to_library: bool,
}

/// 计分配置。**影子期全部默认值即"计分但不接选举"**。
#[derive(Debug, Clone, PartialEq)]
pub struct VulnCfg {
    pub w_memory_safety: f64,
    pub w_oracle: f64,
    pub w_ub: f64,
    pub w_leak: f64,
    pub w_resource: f64,
    pub w_dos: f64,
    pub w_race: f64,
    pub w_hardening: f64,
    /// 上限卡**总权重**（不是条数）：刷 N 条同类最多拿 `cap`。
    pub cap: f64,
}

impl Default for VulnCfg {
    fn default() -> Self {
        // 依据 2026-11-30 评审：
        // - 只有机械可判的两类拿满分（sanitizer / oracle）；
        // - UB 只认 kind 白名单（截断类恒 0），0.5；
        // - leak 需"分配栈全在库内"，0.1；
        // - resource 只认超线性（≥4×）或分配放大，0.2；
        // - DoS 历史假阳性率 92%（crash.rs:132-135），默认 0；
        // - race 当前不可达（无 TSan 构建）且不可 3/3，0；
        // - hardening 依赖人读文档，0（仅审计）。
        Self {
            w_memory_safety: 1.0,
            w_oracle: 1.0,
            w_ub: 0.5,
            w_leak: 0.1,
            w_resource: 0.2,
            w_dos: 0.0,
            w_race: 0.0,
            w_hardening: 0.0,
            cap: 1.0,
        }
    }
}

impl VulnCfg {
    pub fn weight(&self, c: Category) -> f64 {
        match c {
            Category::MemorySafety => self.w_memory_safety,
            Category::Oracle => self.w_oracle,
            Category::Ub => self.w_ub,
            Category::Leak => self.w_leak,
            Category::Resource => self.w_resource,
            Category::Dos => self.w_dos,
            Category::Race => self.w_race,
            Category::Hardening => self.w_hardening,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct VulnScore {
    pub total: f64,
    /// 去重后真正计入的条目数。
    pub counted: usize,
    /// 被去重丢弃的条目数（同键）。
    pub deduped: usize,
    /// 归因为 harness/未知、被强制归零的条目数。
    pub unattributed: usize,
}

/// 对去重后的条目求和，再按 `cap` 截断。
///
/// 规则（全部结构性，不靠调用方自觉）：
/// 1. `attributed_to_library == false` → 该条权重 0；
/// 2. 同 `dedup_key` 只保留**最大**权重的一条；
/// 3. 总权重不超过 `cap`（默认 1.0 = 一条 confirmed 的量级）。
pub fn score(items: &[VulnItem], cfg: &VulnCfg) -> VulnScore {
    use std::collections::BTreeMap;

    let mut unattributed = 0usize;
    let mut by_key: BTreeMap<&str, f64> = BTreeMap::new();
    for it in items {
        if !it.attributed_to_library {
            unattributed += 1;
            continue;
        }
        let w = cfg.weight(it.category);
        if w <= 0.0 {
            continue;
        }
        let e = by_key.entry(it.dedup_key.as_str()).or_insert(0.0);
        if w > *e {
            *e = w;
        }
    }
    let counted = by_key.len();
    let sum: f64 = by_key.values().sum();
    let total = sum.min(cfg.cap.max(0.0)).max(0.0);
    VulnScore {
        total,
        counted,
        deduped: items.len().saturating_sub(unattributed + counted),
        unattributed,
    }
}

/// 类别 → 影响等级初值（2026-11-30 评审 R4：`impact` 之前硬编码 High，
/// 导致“hardening=Low”无法表达）。
pub fn impact_for(c: Category) -> Impact {
    match c {
        Category::MemorySafety | Category::Oracle => Impact::High,
        Category::Ub => Impact::Medium,
        Category::Leak | Category::Resource | Category::Dos | Category::Race
        | Category::Hardening => Impact::Low,
    }
}

/// 从 finding 的机械字段映射到可计分类别。
///
/// 返回 `None` = 不计分（归因不明 / 类别不可靠 / 不在清单里）。
pub fn classify(evidence_kind: &str, triage: &str, ub_kind: &str) -> Option<Category> {
    let ev = evidence_kind.to_ascii_lowercase();
    let tr = triage.to_ascii_lowercase();
    // harness 违约永远不计分（先判，避免被别的分支兜住）。
    if tr.contains("harnesscontract") || tr.contains("harness-contract") {
        return None;
    }
    if matches!(ev.as_str(), "contract-panic" | "contract-assert") {
        return None;
    }
    // 泄漏归因在 harness 侧（harness 自己没释放）→ 不计分（2026-11-30 评审）。
    if ev == "leak-harness" {
        return None;
    }
    if tr.contains("confirmeddos") || tr.contains("confirmed-dos") {
        return Some(Category::Dos);
    }
    match ev.as_str() {
        "sanitizer" => Some(Category::MemorySafety),
        "oracle-assert" => Some(Category::Oracle),
        "leak" => Some(Category::Leak),
        "tsan-race" => Some(Category::Race),
        "ub-precondition" => ub_kind_is_countable(ub_kind).then_some(Category::Ub),
        _ if !ub_kind.is_empty() => ub_kind_is_countable(ub_kind).then_some(Category::Ub),
        _ => None,
    }
}

/// UBSan 子类别是否值得计分。
///
/// `tool.rs` 默认启用 `implicit-integer-truncation` / `implicit-signed-integer-truncation`，
/// 截断在 C 里大量良性存在（哈希/解码器故意依赖）→ **恒不计分**。
/// 其余（signed-overflow / shift / div-by-zero / null / bounds / enum-load）计分。
pub fn ub_kind_is_countable(kind: &str) -> bool {
    let k = kind.to_ascii_lowercase();
    !(k.contains("truncat")
        || k.contains("implicit conversion")
        || k.contains("implicit-conversion")
        || k.contains("sign-change"))
}

/// 资源类是否属于"超线性放大"（唯一可安全计分的 resource 形态）。
///
/// 朴素 timeout/oom 与拥塞型输入同构，不能计分；只有 `t(2n)/t(n) >= 4`
/// 才说明是算法复杂度放大。
pub fn resource_is_superlinear(t_n: f64, t_2n: f64) -> bool {
    t_n > 0.0 && t_2n > 0.0 && (t_2n / t_n) >= 4.0
}

/// 把一条 finding 的 `api_impl` + 证据种类拼成去重键。
///
/// 行号会随构建漂移，所以生产调用方应把 `api_impl` 归一成"首个库帧的
/// 文件:函数"再传进来；这里只做字符串拼接。
pub fn dedup_key_for(api_impl: &str, evidence_kind: &str) -> String {
    format!("{api_impl}|{evidence_kind}")
}

/// 供调用方构造：把公开 API 路径转成相对 workspace 的稳定键（去绝对前缀）。
pub fn normalize_key(raw: &str, strip_prefix: Option<&std::path::Path>) -> String {
    let mut s = raw.to_string();
    if let Some(p) = strip_prefix {
        if let Ok(rel) = PathBuf::from(raw).strip_prefix(p) {
            s = rel.to_string_lossy().to_string();
        }
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    fn item(cat: Category, key: &str, lib: bool) -> VulnItem {
        VulnItem {
            category: cat,
            impact: Impact::High,
            dedup_key: key.to_string(),
            attributed_to_library: lib,
        }
    }

    #[test]
    fn memory_safety_scores_one() {
        let s = score(&[item(Category::MemorySafety, "a", true)], &VulnCfg::default());
        assert_eq!(s.total, 1.0);
        assert_eq!(s.counted, 1);
    }

    #[test]
    fn dos_and_race_are_zero_by_default() {
        let cfg = VulnCfg::default();
        let s = score(
            &[
                item(Category::Dos, "d1", true),
                item(Category::Dos, "d2", true),
                item(Category::Race, "r1", true),
            ],
            &cfg,
        );
        assert_eq!(s.total, 0.0, "DoS/race 默认权重 0");
    }

    #[test]
    fn unattributed_is_always_zero() {
        let s = score(
            &[item(Category::MemorySafety, "a", false)],
            &VulnCfg::default(),
        );
        assert_eq!(s.total, 0.0);
        assert_eq!(s.unattributed, 1);
    }

    #[test]
    fn same_key_counts_once_with_max_weight() {
        let s = score(
            &[
                item(Category::Leak, "same", true),
                item(Category::MemorySafety, "same", true),
            ],
            &VulnCfg::default(),
        );
        assert_eq!(s.counted, 1);
        assert_eq!(s.deduped, 1);
        assert_eq!(s.total, 1.0, "同键取最大权重");
    }

    #[test]
    fn total_is_capped() {
        let mut cfg = VulnCfg::default();
        cfg.cap = 1.0;
        let s = score(
            &[
                item(Category::MemorySafety, "a", true),
                item(Category::Oracle, "b", true),
            ],
            &cfg,
        );
        assert_eq!(s.total, 1.0, "总权重封顶 1.0");
    }

    #[test]
    fn classify_maps_mechanical_fields() {
        assert_eq!(
            classify("sanitizer", "confirmed", ""),
            Some(Category::MemorySafety)
        );
        assert_eq!(
            classify("oracle-assert", "confirmed", ""),
            Some(Category::Oracle)
        );
        assert_eq!(
            classify("contract-panic", "confirmed-dos", ""),
            None,
            "contract-panic 归因不明，不计分"
        );
        assert_eq!(
            classify("contract-panic", "confirmed-dos", ""),
            None
        );
        assert_eq!(
            classify("", "confirmed-dos", ""),
            Some(Category::Dos)
        );
        assert_eq!(
            classify("", "harness-contract", ""),
            None,
            "harness 违约永不计分"
        );
        assert_eq!(classify("leak", "needs-manual-triage", ""), Some(Category::Leak));
        assert_eq!(classify("tsan-race", "needs-manual-triage", ""), Some(Category::Race));
    }

    #[test]
    fn ub_whitelist_excludes_truncation() {
        assert!(!ub_kind_is_countable("implicit-integer-truncation"));
        assert!(!ub_kind_is_countable("implicit-conversion"));
        assert!(ub_kind_is_countable("signed-integer-overflow"));
        assert!(ub_kind_is_countable("enum-load"));
        assert!(ub_kind_is_countable(""));
    }

    #[test]
    fn resource_needs_superlinear_growth() {
        assert!(!resource_is_superlinear(1.0, 2.1));
        assert!(resource_is_superlinear(1.0, 4.0));
        assert!(resource_is_superlinear(1.0, 6.0));
        assert!(!resource_is_superlinear(0.0, 6.0));
    }

    #[test]
    fn dedup_and_normalize_key() {
        assert_eq!(dedup_key_for("/x/knownhost.c:699", "sanitizer"), "/x/knownhost.c:699|sanitizer");
        assert_eq!(
            normalize_key("/src/src/knownhost.c:699", Some(Path::new("/src"))),
            "src/knownhost.c:699"
        );
    }
}
