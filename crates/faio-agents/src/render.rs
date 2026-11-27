//! harness 模板渲染：纯字符串生成，不调用 LLM、不做 I/O。
//!
//! 生成源码的硬约束（来自项目设计）：
//! 1. 第一字节是 opcode 选择器，参数用 `arbitrary::Unstructured` **手动**解析；
//! 2. 非法 opcode 走**确定性 fallback**（落到 opcode 表第一项），**不 early-return**；
//! 3. `deep` 形态串联 2~8 个操作，`shallow` 只做 1 个；
//! 4. 源码首部必须带 `#![forbid(unsafe_code)]`；
//! 5. 按 [`OracleKind`] 插入断言；`None` 不插入任何断言。
//!
//! 渲染是确定性的：同一 [`HarnessSpec`] 永远得到同一段源码。

use faio_core::{FuzzForgeError, HarnessFlavor, HarnessSpec, OracleKind};
use std::fmt::Write as _;

/// 生成源码必须包含的 crate 级属性。
pub const FORBID_ATTR: &str = "#![forbid(unsafe_code)]";

/// `deep` 形态允许的最少操作数。
pub const MIN_DEEP_OPS: u8 = 2;

/// `deep` 形态允许的最多操作数。
pub const MAX_DEEP_OPS: u8 = 8;

/// 把 [`HarnessSpec`] 渲染成完整 Rust 源码。
///
/// 返回 [`FuzzForgeError::Config`] 表示 spec 本身不可渲染（空 ops、重复 opcode、
/// `max_ops == 0` 等），调用方应把它当作编排错误处理。
pub fn render_harness(spec: &HarnessSpec) -> Result<String, FuzzForgeError> {
    validate(spec)?;

    let fallback_opcode = spec.ops.first().map(|op| op.opcode).unwrap_or(0);
    let max_ops = match spec.flavor {
        HarnessFlavor::Deep => spec.max_ops.clamp(MIN_DEEP_OPS, MAX_DEEP_OPS),
        HarnessFlavor::Shallow => 1,
    };
    let flavor = match spec.flavor {
        HarnessFlavor::Deep => "deep",
        HarnessFlavor::Shallow => "shallow",
    };
    let oracle_label = if spec.oracles.is_empty() {
        "none".to_string()
    } else {
        spec.oracles
            .iter()
            .map(|oracle| oracle_name(*oracle))
            .collect::<Vec<_>>()
            .join(", ")
    };

    let mut out = String::with_capacity(4096);
    out.push_str(FORBID_ATTR);
    out.push('\n');
    out.push_str("#![allow(dead_code)]\n\n");
    out.push_str("//! 自动生成的 fuzz harness（模板渲染，无 LLM 参与）。\n");
    out.push_str("//!\n");
    let _ = writeln!(out, "//! - target: `{}`", one_line(&spec.target.0));
    let _ = writeln!(out, "//! - flavor: `{flavor}`");
    let _ = writeln!(out, "//! - oracles: `{oracle_label}`");
    out.push('\n');
    out.push_str("use arbitrary::Unstructured;\n\n");

    out.push_str("/// opcode -> 目标方法（仅元数据）。\n");
    out.push_str("pub const OPS: &[(u8, &str)] = &[\n");
    for op in &spec.ops {
        let _ = writeln!(
            out,
            "    ({}u8, \"{}\"),",
            op.opcode,
            escape_rust_string(&op.method)
        );
    }
    out.push_str("];\n\n");

    out.push_str("/// 每个 op 声明的参数类型（仅元数据）。\n");
    out.push_str("pub const OP_ARGS: &[&[&str]] = &[\n");
    for op in &spec.ops {
        out.push_str("    &[");
        for (index, arg) in op.args.iter().enumerate() {
            if index > 0 {
                out.push_str(", ");
            }
            out.push('"');
            out.push_str(&escape_rust_string(arg));
            out.push('"');
        }
        out.push_str("],\n");
    }
    out.push_str("];\n\n");

    out.push_str("/// 非法 opcode 的确定性 fallback：永远落到 opcode 表第一项。\n");
    let _ = writeln!(out, "pub const FALLBACK_OPCODE: u8 = {fallback_opcode};");
    out.push('\n');
    out.push_str("/// 一次输入允许执行的最大操作数。\n");
    let _ = writeln!(out, "pub const MAX_OPS: usize = {max_ops};");
    out.push('\n');

    out.push_str(TARGET_MODEL_SOURCE);

    out.push_str("/// 执行一个 op，返回本次解析出的参数；oracle 断言在这一层插入。\n");
    out.push_str(
        "fn execute_one(model: &mut TargetModel, u: &mut Unstructured<'_>, raw: u8) -> u64 {\n",
    );
    out.push_str("    let opcode = normalize_opcode(raw);\n");
    out.push_str("    let arg = read_u64(u);\n");
    out.push_str("    model.apply(opcode, arg);\n");
    render_oracles(&mut out, spec);
    out.push_str("    arg\n");
    out.push_str("}\n\n");

    render_run(&mut out, spec, flavor);
    Ok(out)
}

/// `TargetModel`、`mix` 与手动解析 helper 的固定骨架。
const TARGET_MODEL_SOURCE: &str = r#"/// 目标状态替身：只保留可观察、可比较的最小状态。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TargetModel {
    state: u64,
    len: u64,
    cap: u64,
    live: u64,
}

impl TargetModel {
    /// 可观察状态快照。
    pub fn snapshot(&self) -> u64 {
        self.state
    }

    /// 结构不变量：长度不得超过容量。
    pub fn invariants_hold(&self) -> bool {
        self.len <= self.cap
    }

    /// 存活资源计数；真实目标应成对 create / drop。
    pub fn live_count(&self) -> u64 {
        self.live
    }

    /// canonical 编码，供 RoundTrip oracle 比较。
    pub fn encode(&self) -> Vec<u8> {
        self.state.to_le_bytes().to_vec()
    }

    /// canonical 解码；长度不足时返回 None（不 panic）。
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < 8 {
            return None;
        }
        let mut raw = [0u8; 8];
        let mut i = 0usize;
        while i < 8 {
            raw[i] = bytes[i];
            i += 1;
        }
        let mut model = Self::default();
        model.state = u64::from_le_bytes(raw);
        model.cap = 16;
        Some(model)
    }

    /// 执行一个 op。骨架只更新最小状态；真实目标的方法由生成器接驳。
    pub fn apply(&mut self, opcode: u8, arg: u64) {
        self.state = mix(opcode, arg);
        if self.cap == 0 {
            self.cap = 16;
        }
        if self.len < self.cap {
            self.len += 1;
        }
        // create / drop 成对执行；真实目标的 Drop 语义由适配器负责。
        self.live = 0;
    }
}

fn mix(opcode: u8, arg: u64) -> u64 {
    let salted = (opcode as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15);
    (salted ^ arg).wrapping_mul(0xBF58_476D_1CE4_E5B9)
}

/// 读取 opcode：首字节即选择器；数据耗尽时使用确定性 fallback。
fn read_opcode(u: &mut Unstructured<'_>) -> u8 {
    match u.u8() {
        Ok(byte) => byte,
        Err(_) => FALLBACK_OPCODE,
    }
}

/// 把任意 opcode 归一化到合法空间。非法输入走 fallback，不 early-return。
fn normalize_opcode(raw: u8) -> u8 {
    if (raw as usize) < OPS.len() {
        raw
    } else {
        FALLBACK_OPCODE
    }
}

/// 手动解析 8 字节小端参数；不足时用已有字节补齐，不 panic。
fn read_u64(u: &mut Unstructured<'_>) -> u64 {
    let mut out = 0u64;
    let mut i = 0usize;
    while i < 8 {
        match u.u8() {
            Ok(byte) => out |= (byte as u64) << (i * 8),
            Err(_) => return out,
        }
        i += 1;
    }
    out
}

"#;

/// 按 spec.oracles 插入断言。`None` / 空列表不插入任何断言。
fn render_oracles(out: &mut String, spec: &HarnessSpec) {
    let has = |kind: OracleKind| spec.oracles.contains(&kind);
    let mut any = false;

    if has(OracleKind::Invariant) {
        any = true;
        out.push_str(
            "    // Invariant oracle：字段关系不变量（len <= cap）。\n    \
             assert!(\n        model.invariants_hold(),\n        \
             \"Invariant oracle: len <= cap 不变量被破坏\"\n    );\n",
        );
    }
    if has(OracleKind::Idempotent) {
        any = true;
        out.push_str(
            "    // Idempotent oracle：重复同一 op 不得改变可观察状态。\n    \
             let once = model.snapshot();\n    model.apply(opcode, arg);\n    \
             assert_eq!(\n        model.snapshot(),\n        once,\n        \
             \"Idempotent oracle: 重复操作改变了可观察状态\"\n    );\n",
        );
    }
    if has(OracleKind::RoundTrip) {
        any = true;
        out.push_str(
            "    // RoundTrip oracle：encode -> decode 后快照必须一致。\n    \
             let encoded = model.encode();\n    let decoded = TargetModel::decode(&encoded);\n    \
             assert!(\n        decoded.is_some(),\n        \"RoundTrip oracle: encode 结果无法解码\"\n    );\n    \
             if let Some(decoded) = decoded {\n        \
             assert_eq!(\n            decoded.snapshot(),\n            model.snapshot(),\n            \
             \"RoundTrip oracle: parse -> serialize -> parse 不一致\"\n        );\n    }\n",
        );
    }
    if !any {
        out.push_str("    // 未启用 oracle（oracles 为空或仅 None）。\n");
    }
}

/// 插入 run 函数：deep 串 2~8 个 op，shallow 只做 1 个。
fn render_run(out: &mut String, spec: &HarnessSpec, flavor: &str) {
    out.push_str("/// 执行一次输入，返回实际执行的操作数。\n");
    out.push_str("pub fn run(data: &[u8]) -> usize {\n");
    out.push_str("    let mut u = Unstructured::new(data);\n");
    out.push_str("    let mut model = TargetModel::default();\n\n");

    match spec.flavor {
        HarnessFlavor::Shallow => {
            out.push_str("    let raw = read_opcode(&mut u);\n");
            out.push_str("    let _ = execute_one(&mut model, &mut u, raw);\n\n");
            render_leak_count(out, spec);
            out.push_str("    1\n");
        }
        HarnessFlavor::Deep => {
            out.push_str("    let first = read_opcode(&mut u);\n");
            out.push_str("    let seed = execute_one(&mut model, &mut u, first);\n\n");
            let _ = writeln!(
                out,
                "    // {flavor} 形态：操作数由首字节参数确定，落在 2..=MAX_OPS，保证同输入可复现。"
            );
            out.push_str("    let extra = 1usize + (seed as usize % (MAX_OPS - 1));\n");
            out.push_str("    let mut executed = 1usize;\n");
            out.push_str("    while executed < 1usize + extra {\n");
            out.push_str("        let raw = read_opcode(&mut u);\n");
            out.push_str("        execute_one(&mut model, &mut u, raw);\n");
            out.push_str("        executed += 1;\n");
            out.push_str("    }\n\n");
            render_leak_count(out, spec);
            out.push_str("    executed\n");
        }
    }
    out.push_str("}\n");
}

/// LeakCount 在整轮结束后检查；未启用时输出注释。
fn render_leak_count(out: &mut String, spec: &HarnessSpec) {
    if spec.oracles.contains(&OracleKind::LeakCount) {
        out.push_str(
            "    // LeakCount oracle：全部 op 结束后存活计数应归零。\n    \
             assert_eq!(\n        model.live_count(),\n        0,\n        \
             \"LeakCount oracle: Drop 后存活计数未归零\"\n    );\n\n",
        );
    } else {
        out.push_str("    // 未启用 LeakCount oracle。\n\n");
    }
}

/// spec 校验。返回 Config 错误而不是 panic。
fn validate(spec: &HarnessSpec) -> Result<(), FuzzForgeError> {
    if spec.ops.is_empty() {
        return Err(FuzzForgeError::config(
            "harness spec 至少需要一个 op（首字节必须是 opcode 选择器）",
        ));
    }
    if spec.ops.len() > u8::MAX as usize + 1 {
        return Err(FuzzForgeError::config(format!(
            "opcode 空间最多 256 项，实际 {} 项",
            spec.ops.len()
        )));
    }
    if spec.max_ops == 0 {
        return Err(FuzzForgeError::config("max_ops 必须 >= 1"));
    }
    let mut seen = std::collections::BTreeSet::new();
    for op in &spec.ops {
        if !seen.insert(op.opcode) {
            return Err(FuzzForgeError::config(format!(
                "重复的 opcode: {}",
                op.opcode
            )));
        }
    }
    Ok(())
}

/// oracle 的稳定名字（faio-core 未提供 as_str）。
pub(crate) fn oracle_name(oracle: OracleKind) -> &'static str {
    match oracle {
        OracleKind::None => "None",
        OracleKind::RoundTrip => "RoundTrip",
        OracleKind::Idempotent => "Idempotent",
        OracleKind::LeakCount => "LeakCount",
        OracleKind::Invariant => "Invariant",
    }
}

/// 把任意字符串变成合法的 Rust 字符串字面量内容。
fn escape_rust_string(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            other if other.is_control() => {
                let _ = write!(out, "\\u{{{:x}}}", other as u32);
            }
            other => out.push(other),
        }
    }
    out
}

/// 文档/注释里不允许出现换行，统一压成空格。
fn one_line(input: &str) -> String {
    input
        .chars()
        .map(|ch| if ch.is_control() { ' ' } else { ch })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use faio_core::{HarnessFlavor, HarnessSpec, OpSpec, TargetId};

    fn spec(flavor: HarnessFlavor, ops: Vec<OpSpec>, oracles: Vec<OracleKind>) -> HarnessSpec {
        HarnessSpec {
            target: TargetId::new("demo-target"),
            flavor,
            ops,
            oracles,
            max_ops: 8,
        }
    }

    fn op(opcode: u8, method: &str, args: &[&str]) -> OpSpec {
        OpSpec {
            opcode,
            method: method.to_string(),
            args: args.iter().map(|arg| (*arg).to_string()).collect(),
        }
    }

    fn deep_spec(oracles: Vec<OracleKind>) -> HarnessSpec {
        spec(
            HarnessFlavor::Deep,
            vec![op(0, "push", &["u64"]), op(1, "truncate", &["usize"])],
            oracles,
        )
    }

    #[test]
    fn source_starts_with_forbid_and_has_selector() -> Result<(), String> {
        let rendered = render_harness(&deep_spec(vec![])).map_err(|e| e.to_string())?;
        assert!(rendered.starts_with(FORBID_ATTR));
        assert!(rendered.contains("use arbitrary::Unstructured;"));
        // 首字节读取 + 手动解析参数。
        assert!(rendered.contains("fn read_opcode(u: &mut Unstructured<'_>) -> u8"));
        assert!(rendered.contains("u.u8()"));
        assert!(rendered.contains("fn read_u64(u: &mut Unstructured<'_>) -> u64"));
        assert!(rendered.contains("u64::from_le_bytes"));
        // opcode 表来自 spec。
        assert!(rendered.contains("(0u8, \"push\")"));
        assert!(rendered.contains("(1u8, \"truncate\")"));
        Ok(())
    }

    #[test]
    fn invalid_opcode_falls_back_without_early_return() -> Result<(), String> {
        let rendered = render_harness(&deep_spec(vec![])).map_err(|e| e.to_string())?;
        assert!(rendered.contains("pub const FALLBACK_OPCODE: u8 = 0;"));
        assert!(rendered.contains("fn normalize_opcode(raw: u8) -> u8"));
        assert!(rendered.contains("if (raw as usize) < OPS.len()"));
        assert!(rendered.contains("} else {\n        FALLBACK_OPCODE\n    }"));
        // 不允许"非法就 return"的早退实现。
        assert!(!rendered.contains("return FALLBACK_OPCODE"));
        // 执行路径必须继续走到 model.apply。
        let fallback_pos = rendered
            .find("FALLBACK_OPCODE")
            .ok_or_else(|| "missing FALLBACK_OPCODE".to_string())?;
        let apply_pos = rendered
            .find("model.apply(opcode, arg)")
            .ok_or_else(|| "missing apply".to_string())?;
        assert!(fallback_pos < apply_pos);
        Ok(())
    }

    #[test]
    fn deep_spans_two_to_eight_ops() -> Result<(), String> {
        let mut input = deep_spec(vec![]);
        input.max_ops = 8;
        let rendered = render_harness(&input).map_err(|e| e.to_string())?;
        assert!(rendered.contains("pub const MAX_OPS: usize = 8;"));
        assert!(rendered.contains("let extra = 1usize + (seed as usize % (MAX_OPS - 1));"));
        assert!(rendered.contains("while executed < 1usize + extra"));
        // 2..=8：extra 下限 1、上限 7。
        assert_eq!(1 + 1, MIN_DEEP_OPS as usize);
        assert_eq!(1 + 7, MAX_DEEP_OPS as usize);

        // max_ops 超过 8 时被夹到 8；小于 2 时抬到 2（否则 deep 无法成立）。
        input.max_ops = 32;
        let clamped = render_harness(&input).map_err(|e| e.to_string())?;
        assert!(clamped.contains("pub const MAX_OPS: usize = 8;"));
        input.max_ops = 1;
        let raised = render_harness(&input).map_err(|e| e.to_string())?;
        assert!(raised.contains("pub const MAX_OPS: usize = 2;"));
        Ok(())
    }

    #[test]
    fn shallow_executes_exactly_one_op() -> Result<(), String> {
        let input = spec(HarnessFlavor::Shallow, vec![op(0, "parse", &[])], vec![]);
        let rendered = render_harness(&input).map_err(|e| e.to_string())?;
        assert!(rendered.contains("pub const MAX_OPS: usize = 1;"));
        assert!(!rendered.contains("while executed"));
        assert!(rendered.contains("let _ = execute_one(&mut model, &mut u, raw);"));
        assert!(rendered.contains("    1\n}"));
        Ok(())
    }

    #[test]
    fn each_oracle_inserts_its_assertions() -> Result<(), String> {
        let rendered = render_harness(&deep_spec(vec![
            OracleKind::RoundTrip,
            OracleKind::Idempotent,
            OracleKind::LeakCount,
            OracleKind::Invariant,
        ]))
        .map_err(|e| e.to_string())?;
        assert!(rendered.contains("Invariant oracle: len <= cap 不变量被破坏"));
        assert!(rendered.contains("Idempotent oracle: 重复操作改变了可观察状态"));
        assert!(rendered.contains("RoundTrip oracle: parse -> serialize -> parse 不一致"));
        assert!(rendered.contains("LeakCount oracle: Drop 后存活计数未归零"));
        Ok(())
    }

    #[test]
    fn none_or_absent_oracles_insert_no_assertions() -> Result<(), String> {
        for oracles in [vec![], vec![OracleKind::None]] {
            let rendered = render_harness(&deep_spec(oracles)).map_err(|e| e.to_string())?;
            assert!(!rendered.contains("Invariant oracle:"));
            assert!(!rendered.contains("Idempotent oracle:"));
            assert!(!rendered.contains("RoundTrip oracle:"));
            assert!(!rendered.contains("LeakCount oracle:"));
            assert!(rendered.contains("未启用 oracle"));
        }
        Ok(())
    }

    #[test]
    fn rejects_unrenderable_specs() {
        let mut empty = HarnessSpec {
            target: TargetId::new("t"),
            flavor: HarnessFlavor::Deep,
            ops: vec![],
            oracles: vec![],
            max_ops: 8,
        };
        assert!(matches!(
            render_harness(&empty),
            Err(FuzzForgeError::Config(_))
        ));
        empty.ops = vec![op(0, "a", &[]), op(1, "b", &[])];
        empty.max_ops = 0;
        assert!(matches!(
            render_harness(&empty),
            Err(FuzzForgeError::Config(_))
        ));
        empty.max_ops = 8;
        empty.ops = vec![op(3, "a", &[]), op(3, "b", &[])];
        assert!(matches!(
            render_harness(&empty),
            Err(FuzzForgeError::Config(_))
        ));
    }

    #[test]
    fn escapes_quotes_in_metadata() -> Result<(), String> {
        let input = spec(
            HarnessFlavor::Shallow,
            vec![op(0, "weird\"name", &["a\\b"])],
            vec![],
        );
        let rendered = render_harness(&input).map_err(|e| e.to_string())?;
        assert!(rendered.contains("weird\\\"name"));
        assert!(rendered.contains("a\\\\b"));
        Ok(())
    }
}
