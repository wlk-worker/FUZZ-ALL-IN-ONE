//! 模块归属判定：`vendored`（内嵌第三方）/ `internal`（项目私有）/ `owned`（项目自有）。
//!
//! 2026-11-25 架构复核：引擎面会把所有方向吸过去（r2 四路覆盖全落在 `src/quickjs/`、
//! 目标自身代码 0 次）。要按分区做配额与"禁止跨分区比较"，先得**通用地**认出内嵌引擎。
//!
//! 明确不用两类"看着通用其实不灵"的判据：
//! - **目录名名单**：仓内已有三份，抓不到 `src/quickjs`，还会误伤 `extra_lib` 这类自有目录；
//! - **"没有 TU 在 compile_commands 里"**：quickjs 有 2 条 TU，另有 4 个 `.o`，判据直接失效。
//!
//! 只用结构性信号，**≥2 条独立信号才判 vendored**（1 条只标 internal，0 条默认 owned）：
//! S1 符号面隔离（被项目调用、几乎不反调、主前缀不相交）——由调用方用 nm/调用点算出；
//! S2 版权 holder 与根 COPYING/LICENSE 不一致；
//! S3 目录内出现 upstream URL / 版本锚；
//! S4 公开头不可达（`include/` 下没有任何头 include 它）；
//! S5 facts.json 显式声明（只当 hint，不当主判据）；
//! S6 单次导入痕迹（git 历史里只有一次大批量导入）。

/// 一条模块的结构性信号。全部为真/假，由调用方（有 I/O 的一侧）收集。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ModuleSignals {
    /// S1：符号面隔离（该项目几乎不反调它，且主前缀与项目不相交）。
    pub isolated_symbols: bool,
    /// S2：版权 holder 与根 COPYING/LICENSE 不一致。
    pub copyright_mismatch: bool,
    /// S3：目录内出现 upstream URL / 版本锚（github.com/…、`This file is part of`）。
    pub upstream_anchor: bool,
    /// S4：没有任何公开头把它 include 进去。
    pub public_header_unreachable: bool,
    /// S5：facts.json / 构建配置里显式声明（只当 hint）。
    pub facts_hint: bool,
    /// S6：git 历史只有一次批量导入。
    pub single_import: bool,
}

/// 归属结论。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ownership {
    Vendored,
    Internal,
    Owned,
}

impl ModuleSignals {
    /// 独立信号条数。**只有三条计分**：holder 不一致、仓库 URL、单次导入。
    ///
    /// `isolated_symbols` / `public_header_unreachable` 只记录、不计分：2026-11-25
    /// 在真实 gpac 树上复算发现，这两条在"自有模块之间用公开头互相 include"的工程里
    /// 会同时命中（`in == 0` 一个事实派生两条信号），把 bifs/compositor/crypto/evg/
    /// jsmods 五个**自有**模块判成 vendored；真正的 quickjs 反而只靠它们拿 1 分。
    /// 计分的三条互不派生：holder 来自文件头、URL 来自模块自带文档、单次导入来自 git。
    /// S5（facts hint）仍然只作提示，不计分。
    pub fn score(&self) -> u32 {
        [
            self.copyright_mismatch,
            self.upstream_anchor,
            self.single_import,
        ]
        .iter()
        .filter(|v| **v)
        .count() as u32
    }

    /// ≥2 独立信号 → vendored；1 → internal；0 → owned。
    pub fn ownership(&self) -> Ownership {
        match self.score() {
            0 if !self.facts_hint => Ownership::Owned,
            0 => Ownership::Internal,
            1 => Ownership::Internal,
            _ => Ownership::Vendored,
        }
    }

    /// 命中的信号名（写进 `state/modules.json`，审计用）。
    pub fn hits(&self) -> Vec<&'static str> {
        let mut v = Vec::new();
        if self.isolated_symbols {
            v.push("isolated_symbols");
        }
        if self.copyright_mismatch {
            v.push("copyright_mismatch");
        }
        if self.upstream_anchor {
            v.push("upstream_anchor");
        }
        if self.public_header_unreachable {
            v.push("public_header_unreachable");
        }
        if self.facts_hint {
            v.push("facts_hint");
        }
        if self.single_import {
            v.push("single_import");
        }
        v
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn two_signals_make_vendored() {
        let s = ModuleSignals {
            upstream_anchor: true,
            copyright_mismatch: true,
            ..Default::default()
        };
        assert_eq!(s.score(), 2);
        assert_eq!(s.ownership(), Ownership::Vendored);
        assert_eq!(s.hits(), vec!["copyright_mismatch", "upstream_anchor"]);
    }

    #[test]
    fn one_signal_is_only_internal() {
        let s = ModuleSignals {
            upstream_anchor: true,
            ..Default::default()
        };
        assert_eq!(s.ownership(), Ownership::Internal);
    }

    #[test]
    fn no_signal_is_owned_and_hint_alone_is_not_vendored() {
        assert_eq!(ModuleSignals::default().ownership(), Ownership::Owned);
        let hinted = ModuleSignals {
            facts_hint: true,
            ..Default::default()
        };
        assert_eq!(hinted.ownership(), Ownership::Internal, "hint 不得单独判 vendored");
    }
}

/// 采集器（有 I/O 的一侧）给出的**纯数据**证据；`signals()` 把它折算成
/// [`ModuleSignals`]。这样归属判据可单测，不必造真实树。
///
/// 2026-11-25 P1-1：上一版把"信号"直接硬编码成 `false`，版权 holder 又取自
/// 根 `COPYING` 的第一行（LGPL 模板 → `Free Software Foundation`），
/// 于是**每个**自有模块都"holder 不一致"；加上 `This file is part of` 是
/// GPAC 每个文件都有的句式，15/17 个自有模块被判成 `vendored`，
/// 而真正的内嵌引擎 quickjs 只有 1 条信号 → `internal`。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ModuleEvidence {
    /// 模块内每个文件的版权 holder（holder → 文件数）。
    pub holders: Vec<(String, usize)>,
    /// 全项目**最高频** holder（采集器统计；不从 `COPYING` 取第一行）。
    pub project_holder: Option<String>,
    /// 模块内出现仓库 URL（github/gitlab/sourceforge/savannah…）。
    pub upstream_url: bool,
    /// 模块内的头文件数。
    pub own_headers: usize,
    /// 这些头里是否有被 `include/` 下的公开头引用。
    pub public_referenced: bool,
    /// 别的模块 include 本模块头的次数。
    pub inbound_from_other_modules: usize,
    pub facts_hint: bool,
    pub single_import: bool,
}

impl ModuleEvidence {
    /// 模块内出现最多的 holder（并列取字典序最小，保证可复现）。
    pub fn dominant_holder(&self) -> Option<&str> {
        self.holders
            .iter()
            .max_by(|a, b| a.1.cmp(&b.1).then_with(|| b.0.cmp(&a.0)))
            .map(|(h, _)| h.as_str())
    }

    /// 把证据折算成结构信号。
    ///
    /// - S2 只在"项目 holder 已知"时判：模块主导 holder 与项目不同，**且**模块里
    ///   没有任何文件的 holder 等于项目 holder（双许可/多版权头的模块不算不一致）。
    /// - S1/S4 在这里**不置位**（只走 [`Self::graph_isolated`]/[`Self::headers_unreferenced`]
    ///   记进账本）：2026-11-25 在真实 gpac 树上复算，这两条由一个事实派生
    ///   （`inbound == 0`），会把 5 个自有模块顶到 2 分判成 vendored。它们仍然是
    ///   有用的诊断，只是不进 `score()`。
    pub fn signals(&self) -> ModuleSignals {
        let copyright_mismatch = match (self.project_holder.as_deref(), self.dominant_holder()) {
            (Some(project), Some(dominant)) => {
                !dominant.eq_ignore_ascii_case(project)
                    && !self
                        .holders
                        .iter()
                        .any(|(h, _)| h.eq_ignore_ascii_case(project))
            }
            _ => false,
        };
        ModuleSignals {
            isolated_symbols: false,
            copyright_mismatch,
            upstream_anchor: self.upstream_url,
            public_header_unreachable: false,
            facts_hint: self.facts_hint,
            single_import: self.single_import,
        }
    }

    /// 诊断（不计分）：本模块的符号面在 include 图上是否双向孤立。
    pub fn graph_isolated(&self) -> bool {
        self.own_headers > 0 && self.inbound_from_other_modules == 0
    }

    /// 诊断（不计分）：本模块的头文件有没有被公开发头树引用。
    pub fn headers_unreferenced(&self) -> bool {
        self.own_headers > 0 && !self.public_referenced
    }
}

#[cfg(test)]
mod evidence_tests {
    use super::*;

    /// 真实 gpac 形态：每个文件都是 `Copyright ... GPAC`，项目 holder 也是 GPAC。
    /// holder 一致、URL 没有、但头文件没人 include → 只配 `internal`，**不得** vendored。
    #[test]
    fn project_owned_module_is_never_vendored_by_generic_anchors() {
        let ev = ModuleEvidence {
            holders: vec![("GPAC".to_string(), 40)],
            project_holder: Some("GPAC".to_string()),
            upstream_url: false,
            own_headers: 3,
            public_referenced: false,
            inbound_from_other_modules: 12,
            ..Default::default()
        };
        let s = ev.signals();
        assert!(!s.copyright_mismatch, "holder 与项目一致，不该判不一致");
        assert!(!s.upstream_anchor, "没有仓库 URL 就不算 upstream 锚");
        assert!(!ev.graph_isolated(), "别的模块 include 它 → 不孤立");
        assert!(
            !matches!(s.ownership(), Ownership::Vendored),
            "自有模块不得判 vendored（hits={:?}）",
            s.hits()
        );
    }

    /// 内嵌引擎形态（quickjs）：别的 holder + 仓库 URL + 单次导入。
    #[test]
    fn embedded_engine_reaches_vendored() {
        let ev = ModuleEvidence {
            holders: vec![("Fabrice Bellard".to_string(), 6)],
            project_holder: Some("GPAC".to_string()),
            upstream_url: true,
            own_headers: 2,
            public_referenced: false,
            inbound_from_other_modules: 0,
            single_import: true,
            ..Default::default()
        };
        let s = ev.signals();
        assert!(s.copyright_mismatch);
        assert!(s.upstream_anchor);
        assert!(s.single_import);
        assert_eq!(s.score(), 3);
        assert_eq!(s.ownership(), Ownership::Vendored);
    }

    /// 多版权头（项目 holder 出现在模块里）不算不一致。
    #[test]
    fn holder_present_in_module_is_not_mismatch() {
        let ev = ModuleEvidence {
            holders: vec![("GPAC".to_string(), 9), ("Fabrice Bellard".to_string(), 1)],
            project_holder: Some("GPAC".to_string()),
            ..Default::default()
        };
        assert!(!ev.signals().copyright_mismatch);
    }

    /// 项目 holder 未知（树里没有版权头）时不得凭空判不一致。
    #[test]
    fn unknown_project_holder_never_mismatches() {
        let ev = ModuleEvidence {
            holders: vec![("Someone".to_string(), 3)],
            project_holder: None,
            ..Default::default()
        };
        assert!(!ev.signals().copyright_mismatch);
    }

    /// 没头文件的模块不能靠"没人 include 我"加两分。
    #[test]
    fn headerless_module_gets_no_structural_credit() {
        let ev = ModuleEvidence {
            own_headers: 0,
            inbound_from_other_modules: 0,
            public_referenced: false,
            ..Default::default()
        };
        let s = ev.signals();
        assert!(!s.isolated_symbols);
        assert!(!s.public_header_unreachable);
        assert_eq!(s.ownership(), Ownership::Owned);
    }
}

/// 这段文本里有没有**仓库 URL**（`github.com/<org>/<repo>` 这类）。
///
/// 2026-11-25 P1-1：旧判据把 `This file is part of` 当成 upstream 锚，而那是
/// GPAC 每个文件的头部都有的句式 → 每个模块都"命中了 upstream"，配合被 `COPYING`
/// 污染的 holder 判据，15/17 个自有模块被判成 vendored。
/// 这里要求"域名 + 至少一段路径"，`github.com` 单独出现不算。
pub fn looks_like_repo_url(text: &str) -> bool {
    const DOMAINS: [&str; 8] = [
        "github.com/",
        "gitlab.com/",
        "bitbucket.org/",
        "sourceforge.net/",
        "git.savannah.",
        "code.google.com/",
        "git.kernel.org/",
        "sr.ht/",
    ];
    DOMAINS.iter().any(|d| {
        text.find(d)
            .map(|i| text[i + d.len()..].contains('/'))
            .unwrap_or(false)
    })
}

#[cfg(test)]
mod repo_url_tests {
    use super::*;

    #[test]
    fn repo_url_requires_owner_and_repo() {
        assert!(looks_like_repo_url(" see https://github.com/gpac/gpac for details"));
        assert!(looks_like_repo_url("(c) Fabrice Bellard, gitlab.com/bellard/quickjs"));
        assert!(!looks_like_repo_url("see github.com for details"), "只有域名不算");
        assert!(
            !looks_like_repo_url("This file is part of GPAC / licensed under LGPL"),
            "项目通用句式不是 upstream 锚"
        );
    }
}

/// 把 `Copyright` 行里的 holder 归一成"能比对的实体名"。
///
/// `evolve::copyright_holder` 返回的是整段（如 `(c) Telecom ParisTech 2000-2026`），
/// 逐字节比对会把**同一家**的不同年份文件判成"不一致"——2026-11-25 在真实 gpac 树上
/// 实测：`Telecom ParisTech 2000-2026` / `2000-2023` / `2017-2026` 是三个不同字符串，
/// 于是 411 个自有文件分散在十几个 holder 桶里，几乎每个模块都"不一致"。
///
/// 归一规则：删掉 19xx/20xx 年份（含范围）、去掉首尾标点、压缩空白；大小写不敏感比对
/// 由调用方负责（这里保留原大小写，便于写进账本）。
pub fn normalize_holder(raw: &str) -> String {
    let chars: Vec<char> = raw.chars().collect();
    let mut out = String::with_capacity(raw.len());
    let mut i = 0;
    while i < chars.len() {
        let four_year = i + 3 < chars.len()
            && chars[i].is_ascii_digit()
            && chars[i + 1].is_ascii_digit()
            && chars[i + 2].is_ascii_digit()
            && chars[i + 3].is_ascii_digit()
            && (chars[i] == '1' || chars[i] == '2');
        if four_year {
            i += 4;
            continue;
        }
        out.push(chars[i]);
        i += 1;
    }
    let trimmed = out.trim_matches(|c: char| {
        c.is_whitespace()
            || matches!(
                c,
                '(' | ')' | ',' | '-' | ':' | ';' | '.' | '&' | '\u{a9}' | '/'
            )
    });
    // 去掉开头的 "c" / "c)" / "(c)" / "©" / "copyright" 标记（`trim_matches` 只能削
    // 两端，"c) Telecom ..." 削完还剩一个 `c)`）。
    let mut toks: Vec<&str> = trimmed.split_whitespace().collect();
    while let Some(first) = toks.first() {
        let f = first.to_ascii_lowercase();
        if matches!(
            f.as_str(),
            "c" | "c)" | "(c)" | "(c" | "\u{a9}" | "copyright"
        ) {
            toks.remove(0);
        } else {
            break;
        }
    }
    // 再削掉纯标点的前导 token（删年份会留下 `-`，如 "(c) 2017-2018 X" → "(c) - X"）。
    while toks.len() > 1
        && toks
            .first()
            .map(|t| t.chars().all(|c| !c.is_alphanumeric()))
            .unwrap_or(false)
    {
        toks.remove(0);
    }
    toks.join(" ")
}

#[cfg(test)]
mod holder_normalize_tests {
    use super::*;

    #[test]
    fn year_ranges_collapse_to_the_same_holder() {
        for raw in [
            "(c) Telecom ParisTech 2000-2026",
            "(c) Telecom ParisTech 2000-2023",
            "Copyright (c) Telecom ParisTech 2017-2026",
        ] {
            assert_eq!(normalize_holder(raw), "Telecom ParisTech", "raw={raw}");
        }
    }

    #[test]
    fn upstream_holders_stay_distinct() {
        assert_ne!(
            normalize_holder("(c) 2017-2018 Fabrice Bellard"),
            normalize_holder("(c) Telecom ParisTech 2000-2026")
        );
        assert_eq!(
            normalize_holder("(c) 2017-2018 Fabrice Bellard"),
            "Fabrice Bellard"
        );
    }
}
