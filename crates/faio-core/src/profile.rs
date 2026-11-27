//! 目标画像：把"要 fuzz 什么"从源码信号收敛成一份可直接渲染的声明式描述。
//!
//! 这是 M1 的核心数据结构：`recon` 产出它，`faio-agents::render` 把它渲染成
//! 真正调用目标 crate 的 harness 源码。它刻意保持声明式、可序列化，
//! 这样画像可以先落盘、人工审阅/修改，再交给渲染器。

use crate::harness::OracleKind;
use serde::{Deserialize, Serialize};

/// 一次方法调用的声明。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileOp {
    /// 输入字节流里的选择值（渲染时按 `opcode % ops.len()` 归一，这里只是语义标签）。
    pub opcode: u8,
    /// 方法名，例如 `push` / `insert` / `truncate`。
    pub method: String,
    /// 参数类型列表（最多 2 个；渲染时按顺序从 `Unstructured` 取）。
    pub args: Vec<String>,
    /// 方法是否是 `&mut self` 可链式忽略返回值的形态（大部分集合方法都是）。
    pub mutable: bool,
}

impl ProfileOp {
    pub fn new(opcode: u8, method: impl Into<String>, args: Vec<String>) -> Self {
        Self {
            opcode,
            method: method.into(),
            args,
            mutable: true,
        }
    }

    pub fn arity(&self) -> usize {
        self.args.len()
    }
}

/// 一份完整的目标画像。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TargetProfile {
    /// 目标 crate 名（用于 `use` 路径与报告）。
    pub crate_name: String,
    /// 完整类型路径，例如 `smallvec::SmallVec<u16, 4>`。
    pub type_path: String,
    /// 构造表达式，例如 `smallvec::SmallVec::<u16, 4>::new()`。
    pub ctor: String,
    /// 要按状态机依次施加的方法。
    pub ops: Vec<ProfileOp>,
    /// 插进 harness 的断言。
    pub oracles: Vec<OracleKind>,
    /// 单个输入最多施加几个操作。
    pub max_ops: u8,
}

impl TargetProfile {
    /// 渲染器/生成器共用的最小校验：没有 op 或类型为空都不可渲染。
    pub fn validate(&self) -> Result<(), String> {
        if self.type_path.trim().is_empty() {
            return Err("type_path 为空".to_string());
        }
        if self.ctor.trim().is_empty() {
            return Err("ctor 为空".to_string());
        }
        if self.ops.is_empty() {
            return Err("ops 为空".to_string());
        }
        if self.max_ops == 0 {
            return Err("max_ops 必须 >= 1".to_string());
        }
        let mut seen = std::collections::BTreeSet::new();
        for op in &self.ops {
            if !seen.insert(op.method.clone()) {
                return Err(format!("重复的方法: {}", op.method));
            }
            if op.arity() > 2 {
                return Err(format!("方法 {} 参数过多（>2）", op.method));
            }
        }
        Ok(())
    }

    /// 目标名：用 crate 名 + 指纹后缀，避免不同画像撞名。
    pub fn target_suffix(&self) -> String {
        use std::collections::hash_map::DefaultHasher;
        use std::hash::{Hash, Hasher};
        let mut hasher = DefaultHasher::new();
        self.type_path.hash(&mut hasher);
        for op in &self.ops {
            op.method.hash(&mut hasher);
            op.args.hash(&mut hasher);
        }
        format!("{:08x}", hasher.finish() as u32)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> TargetProfile {
        TargetProfile {
            crate_name: "smallvec".into(),
            type_path: "smallvec::SmallVec<u16, 4>".into(),
            ctor: "smallvec::SmallVec::<u16, 4>::new()".into(),
            ops: vec![
                ProfileOp::new(0, "push", vec!["u16".into()]),
                ProfileOp::new(1, "truncate", vec!["usize".into()]),
                ProfileOp::new(2, "clear", vec![]),
            ],
            oracles: vec![OracleKind::Invariant],
            max_ops: 8,
        }
    }

    #[test]
    fn valid_profile_passes() {
        assert!(sample().validate().is_ok());
    }

    #[test]
    fn empty_ops_rejected() {
        let mut p = sample();
        p.ops.clear();
        assert!(p.validate().is_err());
    }

    #[test]
    fn duplicate_method_rejected() {
        let mut p = sample();
        p.ops.push(ProfileOp::new(9, "push", vec!["u16".into()]));
        assert!(p.validate().is_err());
    }

    #[test]
    fn suffix_is_stable_and_distinct() {
        let a = sample().target_suffix();
        let b = sample().target_suffix();
        assert_eq!(a, b);
        let mut other = sample();
        other.type_path = "smallvec::SmallVec<u32, 8>".into();
        assert_ne!(a, other.target_suffix());
    }
}
