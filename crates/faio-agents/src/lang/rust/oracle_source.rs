//! `ORACLE:` 断言的**出处**门：没有可机械定位的 `ORACLE-SOURCE:` 就拒。
//!
//! 为什么（2026-11-28 rig 实测）：0003 那路写了
//! `assert!(r1 == r2, "ORACLE:RoundTrip: encode/decode 后快照不一致")`，没有出处。
//! libFuzzer 每次撞它都 `deadly signal` 早退，一片内 `restarts=6`，有效 fuzz 时间被切碎；
//! 而这些 artifact 的归因只会落 `oracle_no_source`（`AttributionKind::Unknown`），
//! **零价值证据 + 高实际成本**。
//!
//! 与 `triage.rs` 的关系：**同一判据，前移一次**。`triage` 时候已经花完钱，
//! 所以入口处就判；判据函数只有这一份（[`source_is_wellformed`]），避免两份口径分叉。
//!
//! 误伤放行（fail-open）：
//! - `// ORACLE-COMMENT:` 或**不带 `ORACLE:` 前缀**的普通 `assert!` —— 完全不管；
//! - `// ORACLE-SOURCE: type:<Type>::<invariant>`（类型级承诺）—— 放行但降档；
//! - 出处写得不像 `path:line`（自由文本）—— 判违规（那正是要拦的"假装有出处"）；
//! - 文件/行号解析失败（被 feature 门控排除等）—— **放行**，只在 facts 里记 `unverified`。

use crate::lang::rust::gate::Violation;
use std::path::Path;

/// 断言消息里的 oracle 前缀（`ORACLE:RoundTrip: …`）。
pub const ORACLE_MSG: &str = "ORACLE:";
/// 出处标记。
pub const SOURCE_MARK: &str = "ORACLE-SOURCE:";
/// 注释形态（不算断言）。
pub const COMMENT_MARK: &str = "ORACLE-COMMENT:";

/// 从一行里取 `ORACLE-SOURCE:` 的 payload。
fn source_payloads(body: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in body.lines() {
        if line.contains(COMMENT_MARK) {
            continue;
        }
        if let Some(pos) = line.find(SOURCE_MARK) {
            let p = line[pos + SOURCE_MARK.len()..]
                .trim()
                .trim_end_matches(|c| c == '*' || c == '/' || c == ' ')
                .to_string();
            if !p.is_empty() {
                out.push(p);
            }
        }
    }
    out
}

/// harness 里是否**真的**写了 `ORACLE:` 断言消息（排除 `ORACLE-SOURCE:` / `ORACLE-COMMENT:`）。
fn has_oracle_assertion(body: &str) -> bool {
    for line in body.lines() {
        if line.contains(COMMENT_MARK) {
            continue;
        }
        let mut rest = line;
        while let Some(pos) = rest.find(ORACLE_MSG) {
            let after = &rest[pos..];
            if !after.starts_with(SOURCE_MARK) && !after.starts_with(COMMENT_MARK) {
                return true;
            }
            rest = &rest[pos + ORACLE_MSG.len()..];
        }
    }
    false
}

/// 出处 payload 是否**形态合法**：`<path>:<line>[ <symbol>]` 或 `type:<Type>::<inv>`。
///
/// 这是 `triage` 与入口门**共用**的唯一判据（自由文本一律不算出处）。
pub fn source_is_wellformed(payload: &str) -> bool {
    let p = payload.trim();
    if let Some(rest) = p.strip_prefix("type:") {
        return rest.contains("::") && rest.len() > 3;
    }
    // 必须含 `:数字`
    let Some((path, after)) = p.rsplit_once(':') else {
        return false;
    };
    let num: String = after.chars().take_while(|c| c.is_ascii_digit()).collect();
    if num.is_empty() {
        return false;
    }
    // 路径要有目录分隔或扩展名，且不是纯 `docs`
    path.contains('/') || path.contains('.')
}

/// 校验 payload 指向的位置是否**存在**（路径在 `src_root` 内、行号不越界）。
///
/// 返回 `None` = 无法核验（fail-open：不算违规）；`Some(ok)` = 核验结论。
fn source_exists(payload: &str, src_root: &Path) -> Option<bool> {
    let p = payload.trim();
    if p.starts_with("type:") {
        return Some(true);
    }
    let (path, after) = p.rsplit_once(':')?;
    let line: usize = after
        .chars()
        .take_while(|c| c.is_ascii_digit())
        .collect::<String>()
        .parse()
        .ok()?;
    let full = src_root.join(path.trim());
    let Ok(text) = std::fs::read_to_string(&full) else {
        // 文件不存在：**这是可判的违规**（写了假出处）
        return Some(false);
    };
    let total = text.lines().count();
    Some(line >= 1 && line <= total.max(1))
}

/// 入口门：body 里有 `ORACLE:` 断言但没有合法出处 → 违规。
pub fn oracle_source_violation(body: &str, src_root: &Path) -> Option<Violation> {
    if !has_oracle_assertion(body) {
        return None;
    }
    let payloads = source_payloads(body);
    if payloads.is_empty() {
        return Some(Violation::new(
            "oracle_unsourced",
            "harness 里有 `ORACLE:` 断言但没有 `ORACLE-SOURCE:` 出处：\
             这是模型自建的期望值，撞了也只会被降档成 suspected，却会立即打断 campaign"
                .to_string(),
            format!(
                "二选一：① 在断言上一行写 `// {SOURCE_MARK} <crate 自己的源码或测试>:<行号> <符号>`；\
                 ② 改成 `// {COMMENT_MARK} …` 或去掉 `ORACLE:` 前缀的普通 `assert!`"
            ),
        ));
    }
    // 有出处：形态必须合法；能核验的必须存在
    for p in &payloads {
        if !source_is_wellformed(p) {
            return Some(Violation::new(
                "oracle_unsourced",
                format!(
                    "`{SOURCE_MARK} {p}` 不是可定位的出处：只接受 `<path>:<line> [符号]` \
                     或 `type:<Type>::<invariant>`，自由文本不算"
                ),
                "把出处改成 crate 源码/文档/测试里的具体行号，或删掉 `ORACLE:` 前缀".to_string(),
            ));
        }
        if source_exists(p, src_root) == Some(false) {
            return Some(Violation::new(
                "oracle_unsourced",
                format!("`{SOURCE_MARK} {p}` 指向的文件或行号不存在"),
                "核对路径（相对工作副本）与行号；写不出来就说明这个不变量没有库侧出处".to_string(),
            ));
        }
    }
    None
}

/// oracle **预算配额**：每路 harness 最多 1 条 `ORACLE:` 断言。
///
/// 为什么（2026-11-28 rig 实测）：模型会把全部预算押在 oracle 上——单轮 51 个 artifact
/// 全是 `ORACLE:RoundTrip`、0 个 ASan 报告，unsafe 站点一个没碰。oracle 是"没有
/// unsafe 也能出 confirmed"的捷径，允许多条就等于奖励它绕开危险面。
pub fn oracle_budget_violation(body: &str) -> Option<Violation> {
    let mut n = 0usize;
    for line in body.lines() {
        if line.contains(COMMENT_MARK) {
            continue;
        }
        let mut rest = line;
        while let Some(pos) = rest.find(ORACLE_MSG) {
            let after = &rest[pos..];
            if !after.starts_with(SOURCE_MARK) && !after.starts_with(COMMENT_MARK) {
                n += 1;
            }
            rest = &rest[pos + ORACLE_MSG.len()..];
        }
    }
    if n > 1 {
        return Some(Violation::new(
            "oracle_budget",
            format!("harness 里有 {n} 条 `ORACLE:` 断言：oracle 是捷径，不是主目标"),
            "最多保留 1 条 oracle 断言；其余预算用来驱动 unsafe 站点（索引/长度/容量由输入决定）"
                .to_string(),
        ));
    }
    None
}

/// `triage` 侧复用：harness 文本里是否有**至少一条**形态合法的出处。
pub fn has_wellformed_source(body: &str) -> bool {
    source_payloads(body).iter().any(|p| source_is_wellformed(p))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 每个测试用**独立**临时目录：同一进程内并发跑测试时共用一个路径会互相删目录。
    fn src_root_with_doc(tag: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("faio-oracle-src-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join("src")).unwrap();
        std::fs::write(
            d.join("src/lib.rs"),
            "/// # Panics\n/// 当 len 超过 capacity 时会 panic\npub fn f() {}\n",
        )
        .unwrap();
        d
    }

    #[test]
    fn unsourced_oracle_assertion_is_rejected() {
        let root = src_root_with_doc("unsourced");
        let body = "fn harness(u: &mut arbitrary::Unstructured<'_>) {\n    let (r1, r2) = (1, 2);\n    assert!(r1 == r2, \"ORACLE:RoundTrip: encode/decode 后快照不一致\");\n    let _ = u;\n}\n";
        let v = oracle_source_violation(body, &root).expect("必须拒");
        assert_eq!(v.judge, "oracle_unsourced");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn wellformed_source_passes() {
        let root = src_root_with_doc("wellformed");
        let body = "// ORACLE-SOURCE: src/lib.rs:3 f\nfn harness(u: &mut arbitrary::Unstructured<'_>) {\n    assert!(true, \"ORACLE:Invariant: len <= capacity\");\n    let _ = u;\n}\n";
        assert!(oracle_source_violation(body, &root).is_none());
        assert!(has_wellformed_source(body));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn freeform_source_text_is_rejected() {
        let root = src_root_with_doc("freeform");
        let body = "// ORACLE-SOURCE: docs: len <= capacity\nfn harness(u: &mut arbitrary::Unstructured<'_>) {\n    assert!(true, \"ORACLE:Invariant: x\");\n    let _ = u;\n}\n";
        assert!(oracle_source_violation(body, &root).is_some(), "自由文本不算出处");
        assert!(!has_wellformed_source(body));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn plain_assert_and_comment_marker_are_untouched() {
        let root = src_root_with_doc("plain");
        let body = "// ORACLE-COMMENT: 这里只是说明\nfn harness(u: &mut arbitrary::Unstructured<'_>) {\n    assert!(true, \"普通断言\");\n    let _ = u;\n}\n";
        assert!(oracle_source_violation(body, &root).is_none(), "不带 ORACLE: 的断言不管");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn type_level_source_is_allowed() {
        let root = src_root_with_doc("typelevel");
        let body = "// ORACLE-SOURCE: type:PathFilter::len<=cap\nfn harness(u: &mut arbitrary::Unstructured<'_>) {\n    assert!(true, \"ORACLE:Invariant: len <= cap\");\n    let _ = u;\n}\n";
        assert!(oracle_source_violation(body, &root).is_none(), "类型级承诺放行");
        let _ = std::fs::remove_dir_all(&root);
    }
}
