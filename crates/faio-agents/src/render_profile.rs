//! 渲染"真调用目标 crate"的 harness。
//!
//! 与 [`crate::render`] 的自包含模型不同：这里把 [`TargetProfile`] 的
//! `ctor` / 方法名 / 参数类型原样写进源码，构造真实对象并调用真实 API。
//!
//! 生成的源码满足：
//! - 首行 `#![forbid(unsafe_code)]`，并带 `#![no_main]`（供 cargo-fuzz 使用）；
//! - 每个输入最多 `max_ops` 次操作，操作选择值用 `op % ops.len()` 归一；
//! - 非法/越界 opcode 走 `_ =>` 的**确定性 fallback**（落到第一个 op），不 early-return；
//! - 参数按 `args` 顺序用 `u.arbitrary::<T>()` 解析，失败 `break`（不 panic）；
//! - 数值型参数（`usize`/`u64`/`i64`/`isize`）默认对 [`NUMERIC_ARG_CAP`] 取模，
//!   避免随机大数让 `reserve`/`with_capacity` 申请 GB 级内存、制造 OOM 假崩溃；
//! - 调用结果统一 `let _ =`，避免 unused 警告；
//! - oracle 只在能安全自动生成时插断言（`Invariant` + 画像含 `len`/`capacity`），
//!   其它 oracle 只写注释，不生成可能误报的断言。

use crate::render::{oracle_name, FORBID_ATTR};
use faio_core::{FuzzForgeError, OracleKind, ProfileOp, TargetProfile};
use std::fmt::Write as _;

/// opcode 空间上限（选择值取模后要能放进 `u8`）。
pub const MAX_PROFILE_OPS: usize = 256;

/// 数值型参数（`usize`/`u64`/`i64`/`isize`）的默认上界。
///
/// 直接使用随机 `usize` 可能得到接近 `usize::MAX` 的值；一旦传给
/// `reserve` / `with_capacity` / `truncate` / `set_len`，目标库会尝试申请数 GB
/// 内存，libFuzzer 直接报 `out-of-memory`。**这不是目标库的 bug，是 harness
/// 制造的假崩溃**，所以数值参数默认取模 4096：足够触发容量增长/截断路径，
/// 又不至于 OOM。
pub const NUMERIC_ARG_CAP: usize = 4096;

/// 把 [`TargetProfile`] 渲染成可直接放进 `cargo fuzz` target 的 Rust 源码。
///
/// 校验失败（空 ops、空 type_path、重复方法、参数过多、max_ops=0 等）返回
/// [`FuzzForgeError::Config`]；本函数不写盘、不调 LLM、不 panic。
pub fn render_profile_harness(profile: &TargetProfile) -> Result<String, FuzzForgeError> {
    profile.validate().map_err(FuzzForgeError::config)?;
    validate_renderable(profile)?;

    let op_count = profile.ops.len();
    let oracle_label = oracle_label(profile);
    let suffix = profile.target_suffix();

    let mut out = String::with_capacity(4096);
    out.push_str(FORBID_ATTR);
    out.push('\n');
    out.push_str("#![no_main]\n");
    out.push_str("#![allow(dead_code)]\n");
    // `op % N` 已保证选择值在 0..N，`_` 分支是显式兜底（见下），因此对该分支
    // 的 unreachable 警告做局部放行。
    out.push_str("#![allow(unreachable_patterns)]\n");
    out.push_str("#![allow(unused_mut)]\n\n");

    out.push_str("//! 自动生成的 fuzz harness：直接调用目标 crate。\n");
    out.push_str("//!\n");
    let _ = writeln!(out, "//! - crate: `{}`", one_line(&profile.crate_name));
    let _ = writeln!(out, "//! - type: `{}`", one_line(&profile.type_path));
    let _ = writeln!(out, "//! - target suffix: `{suffix}`");
    let _ = writeln!(
        out,
        "//! - ops: {op_count}（max_ops = {}）",
        profile.max_ops
    );
    let _ = writeln!(
        out,
        "//! - numeric arg cap: {NUMERIC_ARG_CAP}（usize/u64/i64/isize）"
    );
    let _ = writeln!(out, "//! - oracles: {oracle_label}");
    out.push('\n');

    out.push_str("use arbitrary::Unstructured;\n");
    out.push_str("use libfuzzer_sys::fuzz_target;\n\n");

    out.push_str("fuzz_target!(|data: &[u8]| {\n");
    out.push_str("    let mut u = Unstructured::new(data);\n");
    let _ = writeln!(out, "    let mut obj = {};", profile.ctor.trim());
    let _ = writeln!(out, "    for _ in 0..{}u8 {{", profile.max_ops);
    out.push_str("        let Ok(op) = u.arbitrary::<u8>() else { break };\n");
    let _ = writeln!(out, "        match op % {op_count}u8 {{");

    for (index, op) in profile.ops.iter().enumerate() {
        let _ = writeln!(out, "            {index} => {{");
        render_op_body(&mut out, op);
        out.push_str("            }\n");
    }

    // 兜底分支：`op % N` 下不可达，但保留确定性 fallback 语义，
    // 也覆盖未来改成按原始 opcode 分派的情况。绝不 early-return。
    out.push_str("            _ => {\n");
    out.push_str(
        "                // 非法/越界 opcode：确定性 fallback 到第一个 op，不 early-return。\n",
    );
    if let Some(first) = profile.ops.first() {
        render_op_body(&mut out, first);
    }
    out.push_str("            }\n");
    out.push_str("        }\n");

    render_oracles(&mut out, profile);
    out.push_str("    }\n");
    out.push_str("});\n");
    Ok(out)
}

/// 生成一个 op 的调用体（含按 args 顺序解析参数）。
fn render_op_body(out: &mut String, op: &ProfileOp) {
    let mut cap_comment_written = false;
    for (index, arg) in op.args.iter().enumerate() {
        let ty = arg.trim();
        let _ = writeln!(
            out,
            "                let Ok(a{index}) = u.arbitrary::<{ty}>() else {{ break }};"
        );
        if needs_numeric_cap(ty) {
            if !cap_comment_written {
                out.push_str(
                    "                // 数值参数加 4096 上界：随机大数会让 reserve/with_capacity 申请 GB 级内存，\n                // 制造 OOM 假崩溃（是 harness 的问题，不是目标库的 bug）。\n",
                );
                cap_comment_written = true;
            }
            let _ = writeln!(
                out,
                "                let a{index} = a{index} % {NUMERIC_ARG_CAP};"
            );
        }
    }
    let mut arguments = String::new();
    for index in 0..op.arity() {
        if index > 0 {
            arguments.push_str(", ");
        }
        let _ = write!(arguments, "a{index}");
    }
    let method = method_tail(&op.method);
    let _ = writeln!(out, "                let _ = obj.{method}({arguments});");
}

/// 按 oracles 插入断言或注释。
fn render_oracles(out: &mut String, profile: &TargetProfile) {
    let mut emitted = false;
    for oracle in &profile.oracles {
        match oracle {
            // None 只是"不启用"的占位，不生成任何内容。
            OracleKind::None => {}
            OracleKind::Invariant => {
                emitted = true;
                if has_method(profile, "len") && has_method(profile, "capacity") {
                    out.push_str("        // Oracle: Invariant —— 长度不得超过容量。\n");
                    out.push_str("        assert!(obj.len() <= obj.capacity());\n");
                } else {
                    out.push_str(
                        "        // Oracle: Invariant —— 画像缺少 len/capacity，模板无法自动生成断言；需要手写断言。\n",
                    );
                }
            }
            other => {
                emitted = true;
                let _ = writeln!(
                    out,
                    "        // Oracle: {} —— 需要手写断言，模板未覆盖。",
                    oracle_name(*other)
                );
            }
        }
    }
    if !emitted {
        out.push_str("        // 未启用 oracle。\n");
    }
}

/// 渲染前的补充校验（faio-core 的 validate 没覆盖的边界）。
fn validate_renderable(profile: &TargetProfile) -> Result<(), FuzzForgeError> {
    if profile.ops.len() > MAX_PROFILE_OPS {
        return Err(FuzzForgeError::config(format!(
            "op 数 {} 超过 u8 选择空间 {MAX_PROFILE_OPS}",
            profile.ops.len()
        )));
    }
    for op in &profile.ops {
        if method_tail(&op.method).is_empty() {
            return Err(FuzzForgeError::config("存在空方法名"));
        }
        for arg in &op.args {
            if arg.trim().is_empty() {
                return Err(FuzzForgeError::config(format!(
                    "方法 {} 存在空参数类型",
                    op.method
                )));
            }
        }
    }
    Ok(())
}

/// 取方法名最后一段（兼容 `SmallVec::push` 这类写法）。
fn method_tail(method: &str) -> &str {
    method.rsplit("::").next().unwrap_or("").trim()
}

/// 该参数类型是否需要加上界（只处理会直接变成分配/长度参数的宽数值类型）。
fn needs_numeric_cap(type_name: &str) -> bool {
    matches!(type_name.trim(), "usize" | "u64" | "i64" | "isize")
}

/// 画像里是否包含某个方法（按最后一段方法名比较）。
fn has_method(profile: &TargetProfile, name: &str) -> bool {
    profile
        .ops
        .iter()
        .any(|op| method_tail(&op.method) == name)
}

/// 画像声明的 oracle 列表（文档头用）。
fn oracle_label(profile: &TargetProfile) -> String {
    if profile.oracles.is_empty() {
        return "none".to_string();
    }
    profile
        .oracles
        .iter()
        .map(|oracle| oracle_name(*oracle))
        .collect::<Vec<_>>()
        .join(", ")
}

/// 文档注释里不允许换行，统一压成空格。
fn one_line(input: &str) -> String {
    input
        .chars()
        .map(|ch| if ch.is_control() { ' ' } else { ch })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use faio_core::{FuzzForgeError, OracleKind, ProfileOp, TargetProfile};

    fn profile(ops: Vec<ProfileOp>, oracles: Vec<OracleKind>) -> TargetProfile {
        TargetProfile {
            crate_name: "smallvec".to_string(),
            type_path: "smallvec::SmallVec<u16, 4>".to_string(),
            ctor: "smallvec::SmallVec::<u16, 4>::new()".to_string(),
            ops,
            oracles,
            max_ops: 8,
        }
    }

    fn op(opcode: u8, method: &str, args: &[&str]) -> ProfileOp {
        ProfileOp::new(
            opcode,
            method,
            args.iter().map(|arg| (*arg).to_string()).collect(),
        )
    }

    fn minimal() -> TargetProfile {
        profile(
            vec![
                op(0, "push", &["u16"]),
                op(1, "truncate", &["usize"]),
                op(2, "clear", &[]),
            ],
            vec![OracleKind::Invariant],
        )
    }

    #[test]
    fn renders_required_fragments() -> Result<(), String> {
        let source = render_profile_harness(&minimal()).map_err(|error| error.to_string())?;
        assert!(source.starts_with("#![forbid(unsafe_code)]"));
        for needle in [
            "fuzz_target!",
            "use libfuzzer_sys::fuzz_target;",
            "for _ in 0..8u8",
            "obj.push(",
            "_ =>",
            "let Ok(a0) = u.arbitrary::<u16>() else { break };",
            "let _ = obj.push(a0);",
            "let mut obj = smallvec::SmallVec::<u16, 4>::new();",
        ] {
            assert!(source.contains(needle), "missing {needle:?}:\n{source}");
        }
        Ok(())
    }

    #[test]
    fn fallback_arm_repeats_first_op() -> Result<(), String> {
        let source = render_profile_harness(&minimal()).map_err(|error| error.to_string())?;
        // 第一个 op 的调用出现两次：正常分派一次 + `_` 确定性 fallback 一次。
        assert_eq!(
            source.matches("let _ = obj.push(a0);").count(),
            2,
            "source=\n{source}"
        );
        assert!(source.contains("确定性 fallback"));
        // 只允许注释里出现 "early-return" 字样，不允许任何 return 语句。
        assert!(!source.contains("return;"));
        assert!(!source.contains("return "));
        Ok(())
    }

    #[test]
    fn op_count_changes_modulo_and_arms() -> Result<(), String> {
        let two = profile(
            vec![op(0, "push", &["u16"]), op(1, "clear", &[])],
            vec![],
        );
        let three = minimal();
        let two_source = render_profile_harness(&two).map_err(|error| error.to_string())?;
        let three_source = render_profile_harness(&three).map_err(|error| error.to_string())?;
        assert!(two_source.contains("match op % 2u8 {"), "{two_source}");
        assert!(three_source.contains("match op % 3u8 {"), "{three_source}");
        assert!(two_source.contains("            1 => {"), "{two_source}");
        assert!(!two_source.contains("            2 => {"), "{two_source}");
        Ok(())
    }

    #[test]
    fn max_ops_is_not_hardcoded() -> Result<(), String> {
        let mut data = minimal();
        data.max_ops = 3;
        let source = render_profile_harness(&data).map_err(|error| error.to_string())?;
        assert!(source.contains("for _ in 0..3u8"), "{source}");
        Ok(())
    }

    #[test]
    fn empty_ops_is_config_error() {
        let data = profile(vec![], vec![]);
        let result = render_profile_harness(&data);
        assert!(matches!(result, Err(FuzzForgeError::Config(_))), "{result:?}");
    }

    #[test]
    fn invalid_profile_fields_are_config_errors() {
        let mut zero_ops = minimal();
        zero_ops.max_ops = 0;
        assert!(matches!(
            render_profile_harness(&zero_ops),
            Err(FuzzForgeError::Config(_))
        ));

        let mut duplicate = minimal();
        duplicate.ops.push(op(9, "push", &["u16"]));
        assert!(matches!(
            render_profile_harness(&duplicate),
            Err(FuzzForgeError::Config(_))
        ));

        let mut empty_arg = minimal();
        empty_arg.ops[0] = op(0, "push", &[""]);
        assert!(matches!(
            render_profile_harness(&empty_arg),
            Err(FuzzForgeError::Config(_))
        ));
    }

    #[test]
    fn invariant_assert_needs_len_and_capacity() -> Result<(), String> {
        let mut data = profile(
            vec![
                op(0, "push", &["u16"]),
                op(1, "len", &[]),
                op(2, "capacity", &[]),
            ],
            vec![OracleKind::Invariant],
        );
        let source = render_profile_harness(&data).map_err(|error| error.to_string())?;
        assert!(
            source.contains("assert!(obj.len() <= obj.capacity());"),
            "{source}"
        );

        data.ops.retain(|op| method_tail(&op.method) != "capacity");
        let without_capacity = render_profile_harness(&data).map_err(|error| error.to_string())?;
        assert!(!without_capacity.contains("assert!(obj.len() <= obj.capacity())"));
        assert!(
            without_capacity.contains("缺少 len/capacity"),
            "{without_capacity}"
        );
        Ok(())
    }

    #[test]
    fn other_oracles_are_comments_only() -> Result<(), String> {
        let data = minimal_with_oracles(vec![
            OracleKind::RoundTrip,
            OracleKind::Idempotent,
            OracleKind::LeakCount,
        ]);
        let source = render_profile_harness(&data).map_err(|error| error.to_string())?;
        for label in ["RoundTrip", "Idempotent", "LeakCount"] {
            assert!(source.contains(&format!("Oracle: {label}")), "{source}");
        }
        assert!(!source.contains("assert!"), "{source}");
        Ok(())
    }

    #[test]
    fn no_oracles_emits_comment() -> Result<(), String> {
        let source = render_profile_harness(&minimal_with_oracles(vec![]))
            .map_err(|error| error.to_string())?;
        assert!(source.contains("未启用 oracle"), "{source}");
        Ok(())
    }

    #[test]
    fn numeric_args_are_capped_to_avoid_oom() -> Result<(), String> {
        for ty in ["usize", "u64", "i64", "isize"] {
            let data = profile(vec![op(0, "reserve", &[ty])], vec![]);
            let source = render_profile_harness(&data).map_err(|error| error.to_string())?;
            assert!(
                source.contains(&format!(
                    "let Ok(a0) = u.arbitrary::<{ty}>() else {{ break }};"
                )),
                "{ty} 原样解析缺失:\n{source}"
            );
            assert!(
                source.contains("let a0 = a0 % 4096;"),
                "{ty} 没有加 4096 上界:\n{source}"
            );
            assert!(
                source.contains("OOM 假崩溃"),
                "{ty} 缺少 OOM 说明注释:\n{source}"
            );
        }
        Ok(())
    }

    #[test]
    fn non_numeric_args_are_not_capped() -> Result<(), String> {
        for ty in ["u8", "u16", "bool", "MyType"] {
            let data = profile(vec![op(0, "push", &[ty])], vec![]);
            let source = render_profile_harness(&data).map_err(|error| error.to_string())?;
            assert!(
                source.contains(&format!("u.arbitrary::<{ty}>()")),
                "{ty} 原样解析缺失:\n{source}"
            );
            assert!(!source.contains("% 4096"), "{ty} 不应被加上界:\n{source}");
            assert!(
                !source.contains("OOM 假崩溃"),
                "{ty} 不应出现上界注释:\n{source}"
            );
        }

        // 混合参数：只有数值那个被 cap，且各自顺序不变。
        let mixed = profile(vec![op(0, "resize", &["u16", "usize"])], vec![]);
        let source = render_profile_harness(&mixed).map_err(|error| error.to_string())?;
        assert!(!source.contains("let a0 = a0 % 4096;"), "{source}");
        assert!(source.contains("let a1 = a1 % 4096;"), "{source}");
        Ok(())
    }

    fn minimal_with_oracles(oracles: Vec<OracleKind>) -> TargetProfile {
        profile(
            vec![op(0, "push", &["u16"]), op(1, "clear", &[])],
            oracles,
        )
    }
}
