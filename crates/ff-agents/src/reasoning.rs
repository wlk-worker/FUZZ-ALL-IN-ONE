//! LLM 推理侧写（reasoning sidecar）。
//!
//! 为什么需要（2026-11-25 专家复核）：campaign 日志里只有
//! `agent epoch agent=Some(Harness) epoch=6 tools=["bash"] tokens=...`，
//! 看不到模型"以为的任务是什么、为什么选这个入口、为什么停"。
//! 而这些信息**本来就有**——`transcripts/*.json` 里 assistant 的 `content` 就是
//! `**Reasoning**: … **Thought**: … **Action**: …`。缺的是把它变成可 `jq` 的字段，
//! 并和机械证据（门控、邀请次数、工具结果、smoke 结果）绑在一起。
//!
//! 本模块只做纯函数：解析、启发式主张分类、矛盾检测、人读摘要渲染。
//! 不读文件、不调 LLM、不做第二次"总结"（那只会引入幻觉）。

/// 一条 assistant 响应拆成三段。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Segments {
    pub reasoning: String,
    pub thought: String,
    pub action: String,
    /// 三段是否都解析出来了；否 = 模型没按契约写（保留原文，不静默丢）。
    pub segments_ok: bool,
}

/// 单段硬上限：实测 reasoning 中位 248–400 B、最大 1 KB，4 KB 安全帽足够。
pub const MAX_SEGMENT_BYTES: usize = 4096;

/// 把一个 assistant 的 `content` 拆成 Reasoning / Thought / Action 三段。
///
/// 兼容三种前缀：`**Reasoning**:`、`- **Reasoning**:`、`Reasoning:`。
pub fn parse_segments(content: &str) -> Segments {
    let mut seg = Segments::default();
    let mut current: Option<&mut String> = None;
    for raw in content.lines() {
        let line = raw.trim();
        // 只剥一层 bullet（`- ` / `* `），**不能**把 `**Reasoning**:` 的星号也剥掉。
        let lower = line
            .strip_prefix("- ")
            .or_else(|| line.strip_prefix("* "))
            .unwrap_or(line)
            .trim();
        let (kind, rest) = if let Some(r) = strip_label(lower, "Reasoning") {
            (0, r)
        } else if let Some(r) = strip_label(lower, "Thought") {
            (1, r)
        } else if let Some(r) = strip_label(lower, "Action") {
            (2, r)
        } else {
            if let Some(buf) = current.as_deref_mut() {
                if !raw.trim().is_empty() {
                    buf.push_str(raw.trim());
                    buf.push(' ');
                }
            }
            continue;
        };
        current = match kind {
            0 => Some(&mut seg.reasoning),
            1 => Some(&mut seg.thought),
            _ => Some(&mut seg.action),
        };
        if !rest.is_empty() {
            if let Some(buf) = current.as_deref_mut() {
                buf.push_str(rest);
                buf.push(' ');
            }
        }
    }
    for s in [&mut seg.reasoning, &mut seg.thought, &mut seg.action] {
        *s = s.trim().to_string();
    }
    seg.segments_ok = !seg.reasoning.is_empty() && !seg.thought.is_empty();
    seg
}

/// 去掉 `**X**:` / `X:` / `**X**：` 前缀，返回正文。
fn strip_label<'a>(line: &'a str, label: &str) -> Option<&'a str> {
    for prefix in [
        format!("**{label}**:"),
        format!("**{label}**："),
        format!("{label}:"),
        format!("{label}："),
    ] {
        if let Some(rest) = line.strip_prefix(&prefix) {
            return Some(rest.trim());
        }
    }
    None
}

/// 把一段文本截到 `max` 字节（UTF-8 安全），返回 `(文本, 是否截断)`。
pub fn cap_bytes(text: &str, max: usize) -> (String, bool) {
    if text.len() <= max {
        return (text.to_string(), false);
    }
    let mut cut = max;
    while cut > 0 && !text.is_char_boundary(cut) {
        cut -= 1;
    }
    (text[..cut].to_string(), true)
}

/// 机械主张分类（正则/子串，不依赖 LLM）。返回稳定的短标签。
pub fn classify_claims(text: &str) -> Vec<&'static str> {
    let mut out: Vec<&'static str> = Vec::new();
    let has = |needle: &str| text.contains(needle);
    if has("没有上一轮 guidance")
        || has("没有具体")
        || has("占位")
        || has("等待 observation")
        || has("任务无目标")
    {
        out.push("no_target");
    }
    if has("公开入口") || has("入口族") || has("选一族") {
        out.push("entry_chosen");
    }
    if has("全部可直达") || has("可直达") {
        out.push("reachable_claim");
    }
    if has("harness 缺陷") || has("stack-use-after-scope") || has("生命周期") {
        out.push("harness_bug_claim");
    }
    if has("未初始化") || has("前置条件") || has("全局状态") || has("依赖 vim 的全局") {
        out.push("precondition_claim");
    }
    if has("编译成功") || has("编译通过") {
        out.push("compile_ok_claim");
    }
    if has("自检") && (has("通过") || has("exit=0") || has("都 exit=0")) {
        out.push("self_test_ok_claim");
    }
    if has("PRECONDITION-ARTIFACT") {
        out.push("precondition_artifact");
    }
    if has("SKIP-TARGET") {
        out.push("skip_target");
    }
    if has("可以 exit") || has("准备 exit") || has("收尾") {
        out.push("exit_intent");
    }
    if has("卡住") || has("做不到") || has("放弃") || has("不可达") {
        out.push("give_up");
    }
    out
}

/// **只依赖会话内证据**的矛盾检测（不碰 smoke）。
///
/// 2026-11-25 复核：`build()` 当年把 `smoke_crashes/smoke_execs` 硬传 0，
/// 于是三个 smoke 检测器在生产路径上**永远为假**。这里拆开：
/// 会话内能判的（占位任务、重复邀请）在 `build` 里算；smoke 相关的留给
/// 知道 smoke 结果的调用方（`contradictions`）。
pub fn contradictions_meta(
    claims: &[&'static str],
    gate_open: bool,
    ignored_invites: u32,
) -> Vec<&'static str> {
    let mut out = Vec::new();
    let has = |c: &str| claims.iter().any(|x| *x == c);
    if has("no_target") && !gate_open {
        out.push("task_placeholder_no_target");
    }
    if ignored_invites >= 2 {
        out.push("repeated_non_exit_while_gate_open");
    }
    out
}

/// 矛盾检测：把"模型以为的"和"管线实际观测到的"对撞。返回可 `grep` 的标签。
pub fn contradictions(
    claims: &[&'static str],
    smoke_crashes: u64,
    smoke_execs: u64,
    gate_open: bool,
    ignored_invites: u32,
) -> Vec<&'static str> {
    let mut out = contradictions_meta(claims, gate_open, ignored_invites);
    let has = |c: &str| claims.iter().any(|x| *x == c);
    if has("self_test_ok_claim") && smoke_crashes > 0 {
        out.push("claim_self_test_ok_vs_smoke_crash");
    }
    if has("reachable_claim") && smoke_crashes > 0 {
        out.push("claim_reachable_vs_smoke_crash");
    }
    // 崩在第一两个执行里：更像漏 init，而不是"已经验证过"。
    if smoke_crashes > 0 && smoke_execs < 200 {
        out.push("crash_before_meaningful_execs");
    }
    out
}

/// 一个 epoch 的推理侧写（一条 JSONL）。
#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
pub struct EpochReasoning {
    pub epoch: u32,
    pub tools: Vec<String>,
    pub tokens: u64,
    pub gate_open: bool,
    pub ignored_invites: u32,
    pub reasoning: String,
    pub thought: String,
    pub action_text: String,
    pub segments_ok: bool,
    pub chars: u64,
    pub truncated: bool,
    pub claims: Vec<String>,
    pub contradictions: Vec<String>,
}

impl EpochReasoning {
    pub fn build(
        epoch: u32,
        content: &str,
        tools: Vec<String>,
        tokens: u64,
        gate_open: bool,
        ignored_invites: u32,
    ) -> Self {
        let seg = parse_segments(content);
        let claims = classify_claims(&format!(
            "{} {} {}",
            seg.reasoning, seg.thought, seg.action
        ));
        let (reasoning, t1) = cap_bytes(&seg.reasoning, MAX_SEGMENT_BYTES);
        let (thought, t2) = cap_bytes(&seg.thought, MAX_SEGMENT_BYTES);
        let (action_text, t3) = cap_bytes(&seg.action, MAX_SEGMENT_BYTES);
        let chars = (seg.reasoning.len() + seg.thought.len() + seg.action.len()) as u64;
        let contradictions = contradictions_meta(&claims, gate_open, ignored_invites);
        Self {
            epoch,
            tools,
            tokens,
            gate_open,
            ignored_invites,
            reasoning,
            thought,
            action_text,
            segments_ok: seg.segments_ok,
            chars,
            truncated: t1 || t2 || t3,
            claims: claims.into_iter().map(|s| s.to_string()).collect(),
            contradictions: contradictions.into_iter().map(|s| s.to_string()).collect(),
        }
    }
}

/// 人读摘要：首 2 + 末 2 条全文，中间每条一行（epoch / tools / gate / claims）。
///
/// 为什么要摘要：一个异常会话有 20+ epoch，人不会去翻 68 KB transcript；
/// 五问（以为任务是什么 / 选了哪个入口 / 以为证明了什么 / 为什么停 / 最终产物）
/// 必须在这份摘要里 60 秒能答完。
pub fn render_digest(rows: &[EpochReasoning], outcome: &str) -> String {
    let mut out = String::new();
    out.push_str(&format!("# 推理侧写（outcome={outcome}）\n\n"));
    if rows.is_empty() {
        out.push_str("（没有 epoch 记录）\n");
        return out;
    }
    let n = rows.len();
    for (i, r) in rows.iter().enumerate() {
        let full = i < 2 || i + 2 >= n;
        let head = if r.reasoning.is_empty() {
            r.thought.as_str()
        } else {
            r.reasoning.as_str()
        };
        if full {
            let contra = if r.contradictions.is_empty() {
                String::new()
            } else {
                format!("\n**contradictions**: {:?}\n", r.contradictions)
            };
            out.push_str(&format!(
                "## epoch {}（tools={:?} gate={} invites={} claims={:?}）\n\n{}{contra}\n\n",
                r.epoch, r.tools, r.gate_open, r.ignored_invites, r.claims, head
            ));
        } else {
            let one: String = head.chars().take(120).collect();
            out.push_str(&format!(
                "- epoch {} tools={:?} gate={} invites={} claims={:?} · {one}\n",
                r.epoch, r.tools, r.gate_open, r.ignored_invites, r.claims
            ));
        }
    }
    out
}

/// 把"模型的主张"与"机器观测到的 smoke"对撞，追加一条 `kind:"smoke_check"` 记录。
///
/// 2026-11-26 复核：`contradictions()` 的三个 smoke 检测器在生产路径上永远为假，
/// 因为 `EpochReasoning::build` 拿不到 smoke。这里在 smoke 出结果之后补一次对撞，
/// 让"模型自己写出根因"这件事真正进入机器可读的账本。
pub fn append_smoke_check(
    round_dir: &std::path::Path,
    harness_id: &str,
    execs: Option<u64>,
    crashes: u64,
) {
    let path = round_dir.join("state/reasoning.jsonl");
    let Ok(text) = std::fs::read_to_string(&path) else {
        return;
    };
    let mut last_text = String::new();
    for line in text.lines() {
        let Ok(v) = serde_json::from_str::<serde_json::Value>(line) else {
            continue;
        };
        if v.get("harness_id").and_then(|x| x.as_str()) != Some(harness_id) {
            continue;
        }
        if v.get("kind").and_then(|x| x.as_str()) != Some("epoch") {
            continue;
        }
        let mut t = String::new();
        for k in ["reasoning", "thought", "action_text"] {
            if let Some(x) = v.get(k).and_then(|x| x.as_str()) {
                t.push_str(x);
                t.push(' ');
            }
        }
        if !t.trim().is_empty() {
            last_text = t;
        }
    }
    if last_text.is_empty() {
        return;
    }
    let claims = classify_claims(&last_text);
    let contradictions = contradictions(&claims, crashes, execs.unwrap_or(0), true, 0);
    let record = serde_json::json!({
        "schema": "reasoning_v1",
        "kind": "smoke_check",
        "harness_id": harness_id,
        "smoke_execs": execs,
        "smoke_crashes": crashes,
        "claims": claims,
        "contradictions": contradictions,
    });
    if let Ok(line) = serde_json::to_string(&record) {
        use std::io::Write;
        if let Ok(mut f) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path)
        {
            let _ = f.write_all(format!("{line}\n").as_bytes());
        }
    }
    if !contradictions.is_empty() {
        tracing::warn!(
            harness = %harness_id,
            claims = ?claims,
            contradictions = ?contradictions,
            "smoke 与模型主张矛盾（已记账，供报告/下一轮提示词使用）"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_three_segments_in_both_prefix_styles() {
        let a = "**Reasoning**: 没有上一轮 guidance，所以挑公开入口。\n**Thought**: 读头文件。\n**Action**: open(SRC/x.h)";
        let s = parse_segments(a);
        assert!(s.segments_ok);
        assert!(s.reasoning.contains("挑公开入口"), "{s:?}");
        assert_eq!(s.thought, "读头文件。");
        assert!(s.action.contains("open"));

        let b = "- **Reasoning**: 全部可直达。\n- **Thought**: 直接调。\n- **Action**: write_file";
        let s2 = parse_segments(b);
        assert!(s2.reasoning.contains("全部可直达"), "{s2:?}");
        assert!(s2.segments_ok);
    }

    #[test]
    fn missing_segments_keeps_text_and_flags_not_ok() {
        let s = parse_segments("我直接写代码");
        assert!(!s.segments_ok);
        assert!(s.reasoning.is_empty() && s.thought.is_empty());
    }

    #[test]
    fn claims_and_contradictions_are_mechanical() {
        let claims = classify_claims("本轮没有上一轮 guidance，所以我挑了公开入口；编译成功，自检都 exit=0");
        assert!(claims.contains(&"no_target"));
        assert!(claims.contains(&"entry_chosen"));
        assert!(claims.contains(&"self_test_ok_claim"));
        let c = contradictions(&claims, 1, 5, true, 0);
        assert!(c.contains(&"claim_self_test_ok_vs_smoke_crash"), "{c:?}");
        assert!(c.contains(&"crash_before_meaningful_execs"), "{c:?}");
    }

    #[test]
    fn cap_is_utf8_safe() {
        // 2026-11-26 复核：旧断言 `is_char_boundary(len)` 对任何 &str 恒真（装饰性）。
        // 改成锁"截断后的字节数 ≤ cap 且正好落在边界（不能是半个多字节字符）"。
        let text = "崩溃发生在 mbyte.c:1615（宽字符）";
        let (cut, truncated) = cap_bytes(text, 10);
        assert!(truncated);
        assert!(cut.len() <= 10, "截断后不能超过 cap: {}", cut.len());
        assert!(cut.is_char_boundary(cut.len()));
        // 前缀必须是原文前缀，且不能以半个 UTF-8 续字节结尾
        assert!(text.starts_with(cut.as_str()));
        assert!(!cut.ends_with('\u{FFFD}'));
        // 再多一个字符就会超 cap（说明是"最大可行前缀"，不是随便截）
        if let Some(next) = text[cut.len()..].chars().next() {
            assert!(cut.len() + next.len_utf8() > 10, "还能再放一个字符却没放: {cut:?}");
        }
    }

    #[test]
    fn smoke_check_contradicts_claims_after_the_fact() {
        let d = std::env::temp_dir().join(format!("ffsmoke_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join("state")).unwrap();
        let line = serde_json::json!({
            "schema": "reasoning_v1",
            "kind": "epoch",
            "harness_id": "0001",
            "epoch": 3,
            "reasoning": "崩溃是 harness 缺陷，自检都 exit=0",
            "thought": "准备修 cbs 生命周期",
            "action_text": "write_file",
            "claims": [],
        });
        std::fs::write(
            d.join("state/reasoning.jsonl"),
            format!("{}\n", serde_json::to_string(&line).unwrap()),
        )
        .unwrap();
        append_smoke_check(&d, "0001", Some(10), 1);
        let text = std::fs::read_to_string(d.join("state/reasoning.jsonl")).unwrap();
        let last = text.lines().last().unwrap();
        let v: serde_json::Value = serde_json::from_str(last).unwrap();
        assert_eq!(v["kind"], "smoke_check");
        let cs = v["contradictions"].as_array().unwrap();
        assert!(cs.iter().any(|c| c == "claim_self_test_ok_vs_smoke_crash"), "{cs:?}");
        assert!(cs.iter().any(|c| c == "crash_before_meaningful_execs"), "{cs:?}");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn digest_keeps_bookends_and_compacts_middle() {
        let rows: Vec<EpochReasoning> = (1..=6)
            .map(|e| EpochReasoning {
                epoch: e,
                tools: vec!["bash".into()],
                reasoning: format!("epoch{e} 推理内容"),
                ..Default::default()
            })
            .collect();
        let md = render_digest(&rows, "CompletedForced");
        assert!(md.contains("## epoch 1"));
        assert!(md.contains("## epoch 6"));
        assert!(md.contains("- epoch 3"), "中间 epoch 必须压成一行");
    }
}
