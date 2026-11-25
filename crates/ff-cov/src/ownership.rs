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
    /// 独立信号条数（S5 只算 hint，不计入）。
    pub fn score(&self) -> u32 {
        [
            self.isolated_symbols,
            self.copyright_mismatch,
            self.upstream_anchor,
            self.public_header_unreachable,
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
