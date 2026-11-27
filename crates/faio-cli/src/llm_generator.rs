//! LLM 驱动的 harness 生成——接上 FuzzAgent 那条真正的主线。
//!
//! 设计取舍（重要）：
//! 1. **让模型输出 `TargetProfile` JSON，而不是直接吐 Rust 源码**。
//!    理由：JSON 可以结构化校验（方法是否存在、参数个数、是否重复），
//!    再由确定性渲染器生成源码。模型幻觉一个不存在的方法会被当场拒绝，
//!    而不是留到编译期才发现。
//! 2. **强约束**：ops 里的方法必须来自"已知方法集合"（源码扫描得到），
//!    模型只能选、不能发明。
//! 3. **失败必回退**：解析失败 / 校验失败 / 生成失败，一律退回模板生成器，
//!    保证闭环不断。
//! 4. 线上用 `OpenAiLlmClient`，测试用 `ReplayLlmClient`（离线、确定性）。

use crate::autoprofile;
use crate::generator::{ensure_fuzz_target, FileHarnessGenerator, ProfileHarnessGenerator};
use crate::variant;
use faio_core::{
    FuzzForgeError, Gap, HarnessContext, HarnessFlavor, HarnessGenerator, HarnessProposal,
    LlmClient, LlmRequest, LlmResponse, OracleKind, ProfileOp, RoundId, TargetId, TargetProfile,
};
use faio_llm::{OpenAiLlmClient, ReplayLlmClient};
use std::path::PathBuf;

/// 可切换的 LLM 客户端（`LlmClient` 用了 RPITIT，不能直接 `dyn`）。
pub enum Client {
    Real(OpenAiLlmClient),
    Replay(ReplayLlmClient),
}

impl Client {
    async fn complete(&self, req: LlmRequest) -> Result<LlmResponse, FuzzForgeError> {
        match self {
            Client::Real(c) => c.complete(req).await,
            Client::Replay(c) => c.complete(req).await,
        }
    }
}

/// 提示词构造：只喂"模型做决策真正需要的东西"。
pub fn build_prompt(
    crate_name: &str,
    base: &TargetProfile,
    methods: &[(String, Vec<String>)],
    contexts: &[crate::source_context::MethodContext],
    gaps: &[Gap],
    round: RoundId,
) -> String {
    let mut prompt = String::new();
    prompt.push_str("你在为 Rust crate 设计 fuzz harness 的目标画像。\n\n");
    prompt.push_str(&format!("crate: {}\n", crate_name));
    prompt.push_str(&format!("轮次: {}\n", round));
    prompt.push_str(&format!("已知类型: {}\n", base.type_path));
    prompt.push_str(&format!("已知构造器: {}\n\n", base.ctor));

    prompt.push_str("## 可用的实例方法（只能从这里选，不能发明新方法）\n");
    for (name, args) in methods {
        prompt.push_str(&format!("- {}({})\n", name, args.join(", ")));
    }

    if !contexts.is_empty() {
        prompt.push_str("\n## 候选方法的源码（含文档注释与函数体，用于理解前置条件）\n");
        for ctx in contexts {
            prompt.push_str(&format!(
                "\n### `{}` ({}:{})\n```rust\n{}\n```\n",
                ctx.method,
                ctx.file.display(),
                ctx.line,
                ctx.snippet.trim_end()
            ));
        }
    }

    if !gaps.is_empty() {
        prompt.push_str("\n## 上一轮未覆盖到的函数（供参考，可能属于内部实现）\n");
        for gap in gaps.iter().take(10) {
            prompt.push_str(&format!(
                "- {} ({}:{})\n",
                gap.function,
                gap.file.display(),
                gap.line
            ));
        }
    }

    prompt.push_str(
        "\n## 输出要求\n\
         只输出一个 JSON 对象，不要 markdown 代码块、不要解释。字段：\n\
         {\"ops\":[{\"method\":\"<方法名>\",\"args\":[\"<类型>\"]}],\
         \"oracles\":[\"Invariant\"],\
         \"max_ops\":<1-32>,\"reasoning\":\"<一句话>\"}\n\
         约束：\n\
         - ops 最多 8 个，每个 method 必须在上面列表里；\n\
         - args 用 Rust 类型名（如 \"u16\"、\"usize\"）；\n\
         - 优先选择能改变内部状态的方法组合，而不是只读方法；\n\
         - 不要包含带索引语义的方法（remove/insert/get 等），随机索引必然越界 panic。\n",
    );
    prompt
}

/// 从模型回复里抽出 JSON（容忍 ```json 围栏和前后噪声）。
pub fn extract_json(text: &str) -> Option<&str> {
    let start = text.find('{')?;
    let end = text.rfind('}')?;
    if end <= start {
        return None;
    }
    Some(&text[start..=end])
}

#[derive(Debug, serde::Deserialize)]
struct LlmOps {
    ops: Vec<LlmOp>,
    #[serde(default)]
    oracles: Vec<String>,
    #[serde(default)]
    max_ops: Option<u8>,
    #[serde(default)]
    reasoning: String,
}

#[derive(Debug, serde::Deserialize)]
struct LlmOp {
    method: String,
    #[serde(default)]
    args: Vec<String>,
}

fn parse_oracles(raw: &[String]) -> Vec<OracleKind> {
    let mut out = Vec::new();
    for item in raw {
        match item.as_str() {
            "Invariant" => out.push(OracleKind::Invariant),
            "RoundTrip" => out.push(OracleKind::RoundTrip),
            "Idempotent" => out.push(OracleKind::Idempotent),
            "LeakCount" => out.push(OracleKind::LeakCount),
            "None" | "" => {}
            _ => {}
        }
    }
    out
}

/// 把模型输出合并回画像；任何越界/未知方法都被拒绝。
pub fn merge_ops(
    base: &TargetProfile,
    reply: &str,
    allowed: &[(String, Vec<String>)],
) -> Result<(TargetProfile, String), String> {
    let json = extract_json(reply).ok_or_else(|| "回复里没有 JSON".to_string())?;
    let parsed: LlmOps = serde_json::from_str(json).map_err(|e| format!("JSON 解析失败: {e}"))?;
    if parsed.ops.is_empty() {
        return Err("模型没有给出任何 op".to_string());
    }

    let mut ops: Vec<ProfileOp> = Vec::new();
    for (i, op) in parsed.ops.iter().enumerate().take(8) {
        let Some((_, known_args)) = allowed.iter().find(|(name, _)| name == &op.method) else {
            return Err(format!("模型发明了不存在的方法: {}", op.method));
        };
        if op.args.len() != known_args.len() {
            return Err(format!(
                "方法 {} 参数个数不符：期望 {} 个，模型给了 {} 个",
                op.method,
                known_args.len(),
                op.args.len()
            ));
        }
        if variant::is_index_taking(&op.method) {
            return Err(format!("方法 {} 带索引语义，会造成越界假阳性", op.method));
        }
        ops.push(ProfileOp::new(i as u8, op.method.clone(), known_args.clone()));
    }
    if ops.is_empty() {
        return Err("过滤后没有可用 op".to_string());
    }

    let mut profile = base.clone();
    profile.ops = ops;
    // 渲染器目前只能真实实现 Invariant；其余 oracle 只会写成注释，
    // 等于给了模型一个"假能力"。这里显式拒绝，让模型重试或退回默认。
    for name in &parsed.oracles {
        let supported = matches!(name.as_str(), "Invariant" | "None" | "");
        if !supported {
            return Err(format!(
                "oracle {name} 暂不支持（当前只实现了 Invariant），请改用 Invariant"
            ));
        }
    }
    profile.oracles = vec![OracleKind::Invariant];
    profile.max_ops = parsed.max_ops.unwrap_or(16).clamp(1, 32);
    profile.validate().map_err(|e| format!("画像校验失败: {e}"))?;
    Ok((profile, parsed.reasoning))
}

pub struct LlmHarnessGenerator {
    pub workspace: PathBuf,
    pub client: Client,
    pub max_attempts: usize,
}

impl LlmHarnessGenerator {
    /// 已知方法集合（源码扫描）。也是模型可选项的白名单。
    fn known_methods(&self, type_name: &str, element: &str, base: &TargetProfile) -> Vec<(String, Vec<String>)> {
        let existing: Vec<String> = base.ops.iter().map(|o| o.method.clone()).collect();
        variant::method_signatures(&self.workspace, type_name, element, &existing)
    }
}

impl HarnessGenerator for LlmHarnessGenerator {
    fn propose(
        &self,
        ctx: &HarnessContext,
    ) -> impl std::future::Future<Output = Result<Vec<HarnessProposal>, FuzzForgeError>> + Send {
        let workspace = self.workspace.clone();
        let existing_targets = ctx.existing_targets.clone();
        let round = ctx.round;
        let crate_name = ctx.signals.crate_id.0.clone();
        let gaps = ctx.gaps.clone();
        let max_attempts = self.max_attempts.max(1);

        async move {
            // 基础画像：优先 profile.json，其次自动推断。
            let base = match autoprofile::load_or_infer(&workspace, &crate_name) {
                Some(p) => p,
                None => {
                    tracing::warn!("LLM 路径拿不到基础画像，回退到文件生成器");
                    return FileHarnessGenerator::new(workspace).propose(ctx).await;
                }
            };
            let (type_name, element) = variant::split_type_path(&base.type_path);
            let methods = self.known_methods(&type_name, &element, &base);
            if methods.is_empty() {
                tracing::warn!("没有扫描到可用方法，回退模板生成器");
                return ProfileHarnessGenerator::new(workspace).propose(ctx).await;
            }

            // 读源码正文：注释里的 `# Safety`、函数体里的 assert 才是契约所在。
            let contexts =
                crate::source_context::collect_context(&workspace, &methods, 12_000, 40);
            tracing::info!(
                methods = methods.len(),
                with_source = contexts.len(),
                "已收集源码上下文"
            );

            let mut last_error = String::new();
            for attempt in 0..max_attempts {
                let mut prompt =
                    build_prompt(&crate_name, &base, &methods, &contexts, &gaps, round);
                if !last_error.is_empty() {
                    prompt.push_str(&format!(
                        "\n## 上一次尝试被拒绝，原因：{}\n请修正后重新输出 JSON。\n",
                        last_error
                    ));
                }
                let request = LlmRequest {
                    system: "你是严格的 JSON 生成器，只输出一个 JSON 对象。".to_string(),
                    prompt,
                    max_tokens: 2048,
                    temperature: 0.2,
                };

                let response = match self.client.complete(request).await {
                    Ok(r) => r,
                    Err(e) => {
                        last_error = format!("LLM 调用失败: {e}");
                        tracing::warn!(attempt, error = %e, "LLM 调用失败");
                        continue;
                    }
                };

                match merge_ops(&base, &response.text, &methods) {
                    Ok((profile, reasoning)) => {
                        let target = TargetId::new(format!("llm_{}", profile.target_suffix()));
                        if existing_targets.contains(&target) {
                            last_error = "生成的画像与已有 target 重复".to_string();
                            continue;
                        }
                        let source = faio_agents::render_profile_harness(&profile)?;
                        ensure_fuzz_target(&workspace, target.as_str(), &source)?;
                        tracing::info!(
                            attempt,
                            tokens = response.prompt_tokens + response.completion_tokens,
                            "LLM 生成了新画像"
                        );
                        return Ok(vec![HarnessProposal {
                            target,
                            flavor: HarnessFlavor::Deep,
                            oracles: profile.oracles.clone(),
                            rationale: format!("llm: {reasoning}"),
                            source,
                        }]);
                    }
                    Err(reason) => {
                        tracing::warn!(attempt, %reason, "模型输出被拒绝");
                        last_error = reason;
                    }
                }
            }

            tracing::warn!(%last_error, "LLM 路径全部失败，回退模板生成器");
            ProfileHarnessGenerator::new(workspace).propose(ctx).await
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base() -> TargetProfile {
        TargetProfile {
            crate_name: "c".into(),
            type_path: "c::T<u16, 4>".into(),
            ctor: "c::T::<u16, 4>::new()".into(),
            ops: vec![ProfileOp::new(0, "push", vec!["u16".into()])],
            oracles: vec![OracleKind::Invariant],
            max_ops: 16,
        }
    }

    fn allowed() -> Vec<(String, Vec<String>)> {
        vec![
            ("push".to_string(), vec!["u16".to_string()]),
            ("truncate".to_string(), vec!["usize".to_string()]),
            ("remove".to_string(), vec!["usize".to_string()]),
        ]
    }

    #[test]
    fn extracts_json_from_fenced_reply() {
        let reply = "好的，结果如下：\n```json\n{\"ops\":[]}\n```\n";
        assert_eq!(extract_json(reply), Some("{\"ops\":[]}"));
    }

    #[test]
    fn accepts_valid_ops_and_keeps_known_args() {
        let reply = r#"{"ops":[{"method":"push","args":["u16"]},{"method":"truncate","args":["usize"]}],"oracles":["Invariant"],"max_ops":8,"reasoning":"x"}"#;
        let (profile, _) = merge_ops(&base(), reply, &allowed()).expect("should accept");
        assert_eq!(profile.ops.len(), 2);
        assert_eq!(profile.max_ops, 8);
    }

    #[test]
    fn rejects_hallucinated_method() {
        let reply = r#"{"ops":[{"method":"made_up","args":[]}],"max_ops":8}"#;
        let err = merge_ops(&base(), reply, &allowed()).expect_err("should reject");
        assert!(err.contains("发明"));
    }

    #[test]
    fn rejects_wrong_arity() {
        let reply = r#"{"ops":[{"method":"push","args":[]}],"max_ops":8}"#;
        let err = merge_ops(&base(), reply, &allowed()).expect_err("should reject");
        assert!(err.contains("参数个数"));
    }

    #[test]
    fn rejects_index_taking_method() {
        let reply = r#"{"ops":[{"method":"remove","args":["usize"]}],"max_ops":8}"#;
        let err = merge_ops(&base(), reply, &allowed()).expect_err("should reject");
        assert!(err.contains("索引"));
    }


    #[test]
    fn rejects_unsupported_oracle() {
        let reply = r#"{"ops":[{"method":"push","args":["u16"]}],"oracles":["LeakCount"],"max_ops":8}"#;
        let err = merge_ops(&base(), reply, &allowed()).expect_err("should reject");
        assert!(err.contains("oracle"));
    }

    #[test]
    fn prompt_lists_methods_and_gaps() {
        let gaps = vec![Gap {
            function: "c::inner".into(),
            file: PathBuf::from("/x/src/lib.rs"),
            line: 7,
            callers: vec![],
            reachable_neighbours: vec![],
            score: 0.5,
        }];
        let prompt = build_prompt("c", &base(), &allowed(), &[], &gaps, RoundId(2));
        assert!(prompt.contains("push(u16)"));
        assert!(prompt.contains("c::inner"));
        assert!(prompt.contains("轮次: 0002"));
    }
}
