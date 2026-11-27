//! `faio guidances`：从插桩得到的六级摘要产出 K 条互不相同的 guidance。
//!
//! 关键设计（M4 两次实测后定的）：
//! - **一槽一会话、并行**：8 份 guidance 让一个会话连写 8 次会中途耗尽（实测 16 轮只写出 3 份）；
//!   改成 K 路并行、每路一份，和"轮内 K 路"的架构一致。
//! - **分组由代码定，不由模型定**：CLI 从摘要里取"未覆盖分支最多的函数"，轮转分给 K 个 slot。
//!   API 组不相交因此是**构造出来的**，不是靠模型自觉。
//! - **验收确定性**：三节齐全 + API 集合两两不相交 + 每个 API 名必须来自摘要（拒绝编造）。

use faio_agents::environment::{AgentKind, Environment};
use faio_agents::session::{AgentSession, CompletionRule, SessionConfig, ToolLlm};
use faio_agents::tool::Toolbox;
use faio_core::FuzzForgeError;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::SystemTime;

use crate::runner::TokioRunner;

pub struct GuidanceArgs {
    pub src: PathBuf,
    pub out: PathBuf,
    pub harness: Option<String>,
    pub k: u32,
    pub agent_epochs: u32,
    pub max_tokens: u64,
    /// 只复验已有文件，不调用 LLM。
    pub validate_only: bool,
    /// 只重跑这些 slot（1 起，逗号分隔）；空表示全部。
    pub only_slots: Vec<u32>,
    /// 只打印分组计划，不调用 LLM。
    pub print_plan: bool,
}

const REQUIRED_SECTIONS: [&str; 3] = ["目标 API 组", "必需 helper", "期望参数值"];

struct Prepared {
    id: String,
    digest: String,
    gaps: Vec<(String, u32)>,
    groups: Vec<Vec<String>>,
    env: Environment,
}

fn prepare(args: &GuidanceArgs) -> Result<Prepared, FuzzForgeError> {
    if args.k == 0 {
        return Err(FuzzForgeError::config("--k 必须 >= 1"));
    }
    let id = args
        .harness
        .clone()
        .or_else(|| first_harness_with_coverage(&args.out))
        .ok_or_else(|| {
            FuzzForgeError::config(
                "没有找到带 coverage 的 harness：先跑 `faio coverage --src ... --out ...`".to_string(),
            )
        })?;
    let digest_path = args
        .out
        .join("fuzzers")
        .join(format!("fuzzer_{id}"))
        .join("coverage/digest.md");
    let digest = std::fs::read_to_string(&digest_path)
        .map_err(|e| FuzzForgeError::io(&digest_path, e))?;
    let gaps = gap_candidates(&digest);
    if gaps.is_empty() {
        return Err(FuzzForgeError::State(
            "摘要里没有未覆盖分支的 API（全是 0/0 或已覆盖），没有 gap 可分".to_string(),
        ));
    }
    let targets: Vec<String> = gaps.iter().map(|(n, _)| n.clone()).collect();
    let effective_k = args.k.min(targets.len() as u32).max(1);
    if effective_k < args.k {
        eprintln!(
            "注意：真实 gap 只有 {} 个（按未覆盖分支数、排除 0/0），本轮 K 从 {} 显式降为 {}",
            targets.len(),
            args.k,
            effective_k
        );
    }
    let groups = partition(&targets, effective_k);
    let env = Environment::new(&args.out);
    env.ensure_layout()?;
    Ok(Prepared {
        id,
        digest,
        gaps,
        groups,
        env,
    })
}

/// 只打印分组计划（不调用 LLM、不花钱）。
pub fn print_plan(args: GuidanceArgs) -> Result<(), FuzzForgeError> {
    let p = prepare(&args)?;
    let k = args.k.min(p.gaps.len() as u32).max(1);
    println!(
        "分组计划（按未覆盖分支数排序，已排除 0/0 分支的函数；真实 gap {} 个，K={k}）:",
        p.gaps.len()
    );
    for (i, g) in partition_gaps(&p.gaps, k).iter().enumerate() {
        let total: u32 = g.iter().map(|(_, n)| *n).sum();
        println!(
            "  slot {}: {:?}（背后未覆盖分支 {}）",
            i + 1,
            g.iter().map(|(n, _)| n.clone()).collect::<Vec<_>>(),
            total
        );
    }
    Ok(())
}

/// 只复验已有文件，不调用 LLM（不花钱）。
pub fn validate_only(args: GuidanceArgs) -> Result<(), FuzzForgeError> {
    let p = prepare(&args)?;
    let names: Vec<String> = p.gaps.iter().map(|(n, _)| n.clone()).collect();
    let report = validate(
        p.env.root(),
        &p.id,
        p.groups.len() as u32,
        &names,
        &p.groups,
    );
    let md_path = p.env.root().join("guidance_validation.md");
    std::fs::write(&md_path, report.render().as_bytes())
        .map_err(|e| FuzzForgeError::io(&md_path, e))?;
    println!("{}", report.render());
    println!("验收报告：{}", md_path.display());
    if report.passed() {
        Ok(())
    } else {
        Err(FuzzForgeError::State(format!(
            "guidance 验收未通过：{}",
            report.failures.join("；")
        )))
    }
}

pub async fn run(args: GuidanceArgs, llm: Arc<dyn ToolLlm>) -> Result<(), FuzzForgeError> {
    if args.validate_only {
        return validate_only(args);
    }
    if args.print_plan {
        let p = prepare(&args)?;
        println!("分组计划（按未覆盖分支数排序，已排除 0/0）：");
        for (i, g) in partition_gaps(&gap_candidates(&p.digest), args.k).iter().enumerate() {
            let total: u32 = g.iter().map(|(_, n)| *n).sum();
            println!("  slot {}: {:?}（未覆盖分支 {}）", i + 1, g.iter().map(|(n, _)| n.clone()).collect::<Vec<_>>(), total);
        }
        return Ok(());
    }
    let Prepared {
        id,
        digest,
        gaps,
        groups,
        env,
    } = prepare(&args)?;

    // 2) K 路并行，每路写一份
    let mut set = tokio::task::JoinSet::new();
    let gap_groups = partition_gaps(&gaps, groups.len() as u32);
    for (idx, group) in groups.iter().enumerate() {
        let slot = (idx + 1) as u32;
        if !args.only_slots.is_empty() && !args.only_slots.contains(&slot) {
            continue;
        }
        let env = env.clone();
        let toolbox = Toolbox::new(
            env.clone(),
            args.src.clone(),
            Arc::new(TokioRunner),
        );
        let llm = Arc::clone(&llm);
        let digest = digest.clone();
        let id = id.clone();
        let group = group.clone();
        let gap_total: u32 = gap_groups
            .get(idx)
            .map(|g| g.iter().map(|(_, n)| *n).sum())
            .unwrap_or(0);
        let cfg = SessionConfig {
            max_epochs: args.agent_epochs,
            max_token_len: args.max_tokens,
            completion: CompletionRule::Artifact,
            ..SessionConfig::default()
        };
        set.spawn(async move {
            let system = format!(
                "{}\n\n{}",
                crate::guidance_prompt::system_prompt(&id, slot),
                faio_agents::prompt::RESPONSE_FORMAT
            );
            let task = format!(
                "六级摘要（插桩实测）：\n\n{digest}\n\n\
                 你负责 slot {slot}。**目标 API 组由系统指定**（不要改、不要加别的）：{group:?}。\n\
                 该目标背后有 **{gap_total}** 条未覆盖分支（来自插桩统计）——这是你要打穿的东西。\n\
                 立刻调用 generate_coverage_guidance_report(harness_id=\"{id}\", slot={slot}, content=...) 写这一份，\
                 正文必须含 `## 目标 API 组`、`## 必需 helper`、`## 期望参数值或序列` 三节，\
                 目标 API 组里只写上面给定的函数名（用反引号）。写完就 exit。"
            );
            let registry = toolbox.build(AgentKind::Coverage);
            let mut session =
                AgentSession::new(AgentKind::Coverage, env, registry, cfg, SystemTime::now());
            let outcome = session.run(llm.as_ref(), &system, &task).await;
            let stats = session.stats();
            (
                slot,
                outcome.map(|o| format!("{o:?}")).map_err(|e| e.to_string()),
                stats.prompt_tokens + stats.completion_tokens,
                stats.epochs,
            )
        });
    }
    let mut outcomes = Vec::new();
    while let Some(joined) = set.join_next().await {
        match joined {
            Ok(v) => outcomes.push(v),
            Err(e) => outcomes.push((0, Err(format!("任务 panic: {e}")), 0, 0)),
        }
    }
    outcomes.sort_by_key(|(s, _, _, _)| *s);
    let total_tokens: u64 = outcomes.iter().map(|(_, _, t, _)| *t).sum();

    // 3) 确定性验收
    let names: Vec<String> = gaps.iter().map(|(n, _)| n.clone()).collect();
    let report = validate(env.root(), &id, groups.len() as u32, &names, &groups);
    let md_path = env.root().join("guidance_validation.md");
    std::fs::write(&md_path, report.render().as_bytes())
        .map_err(|e| FuzzForgeError::io(&md_path, e))?;
    println!("{}", report.render());
    for (slot, out, tokens, epochs) in &outcomes {
        match out {
            Ok(s) => println!("slot {slot}（{tokens} tokens / {epochs} 轮）: {s}"),
            Err(e) => println!("slot {slot}（{tokens} tokens / {epochs} 轮）: 失败 {e}"),
        }
    }
    println!("本轮 guidance 会话合计 tokens：{total_tokens}");
    println!("验收报告：{}", md_path.display());

    if !report.passed() {
        return Err(FuzzForgeError::State(format!(
            "guidance 验收未通过：{}",
            report.failures.join("；")
        )));
    }
    Ok(())
}

fn first_harness_with_coverage(out: &Path) -> Option<String> {
    let it = std::fs::read_dir(out.join("fuzzers")).ok()?;
    // **绝不能在这里用 `?`**（2026-11-21 v14 实测，代价是整条 guidance 链）：
    // `<round>/fuzzers/` 里除了 `fuzzer_0001` 还有**全局层**的 `global/`。
    // 原来写的是 `let id = name.strip_prefix("fuzzer_")?;` —— `?` 在函数里，
    // 遇到第一个不匹配的目录（readdir 顺序不保证，`global` 常常先出来）
    // 就**整个函数返回 None** → 上报"没有找到带 coverage 的 harness" →
    // 确定性分组 0 → `guidance_llm_empty` → 每轮 degraded。
    // 现场证据：v13 明明有 2 个 profile.json，deterministic_groups 却是 0。
    let mut ids: Vec<String> = Vec::new();
    for e in it.flatten() {
        let name = e.file_name().to_string_lossy().to_string();
        let Some(id) = name.strip_prefix("fuzzer_") else {
            continue;
        };
        if e.path().join("coverage/profile.json").is_file() {
            ids.push(id.to_string());
        }
    }
    ids.sort();
    ids.into_iter().next()
}

/// 按**未覆盖分支数**取候选，排除 0/0 的直筒函数。
///
/// 之前按"API 名字轮转"发牌，结果 `as_slice` / `as_mut_slice` / `push` / `clear`
/// 这些 branch 0/0 的薄包装也成了 slot——调用它们不会到达任何新代码，
/// 只是让一个数字从 0 变成 1。这是覆盖率剧场，不是找 gap。
pub fn gap_candidates(digest: &str) -> Vec<(String, u32)> {
    let mut out: Vec<(String, u32)> = Vec::new();
    let mut section = "";

    fn leading_u32(s: &str) -> u32 {
        let t = s.trim_start();
        let digits: String = t.chars().take_while(|c| c.is_ascii_digit()).collect();
        digits.parse().unwrap_or(0)
    }

    fn add(out: &mut Vec<(String, u32)>, name: String, score: u32) {
        if score == 0 || name.is_empty() {
            return;
        }
        match out.iter_mut().find(|(n, _)| *n == name) {
            Some((_, s)) => *s = (*s).max(score),
            None => out.push((name, score)),
        }
    }

    for line in digest.lines() {
        let t = line.trim();
        if t.starts_with("## ") {
            // 2026-11-22：**不再只看 `## api`**。C/C++ 目标里最值得打的往往是
            // 内部解析函数（`Box_mini::write`、`decode_image` 这种），它们永远不会
            // 出现在 pub 名单里，于是 guidance 永远只在 API 表面转圈。
            // 现在三个段都收：api（覆盖率口径最全）、function（未覆盖/未走方向）、
            // branch blockers（按函数聚合的未覆盖分支数）。
            section = if t.contains("api") {
                "api"
            } else if t.contains("function") {
                "function"
            } else if t.contains("branch blockers") {
                "blockers"
            } else {
                ""
            };
            continue;
        }
        if section.is_empty() {
            continue;
        }
        let Some(rest) = t.strip_prefix("- `") else {
            continue;
        };
        let Some(endq) = rest.find('`') else {
            continue;
        };
        let name = rest[..endq].trim().to_string();
        let tail = &rest[endq + 1..];

        match section {
            // `- \`f\`: branch 3/9，未走方向 6`
            "api" => {
                let Some(bpos) = tail.find("branch ") else {
                    continue;
                };
                let frac = &tail[bpos + 7..];
                let mut it = frac.split('/');
                let covered = it.next().map(leading_u32).unwrap_or(0);
                let total = it.next().map(leading_u32).unwrap_or(0);
                let uncovered = total.saturating_sub(covered);
                // 方向口径的 gap 往往比区域口径大（区域走到了但方向没走），取大者
                let untaken = tail
                    .split("未走方向")
                    .nth(1)
                    .map(|x| leading_u32(x.trim_start_matches(|c: char| !c.is_ascii_digit())))
                    .unwrap_or(0);
                add(&mut out, name, uncovered.max(untaken));
            }
            // `- \`f\`: 未覆盖分支 7，未走方向 5`
            "function" => {
                let uncovered = tail
                    .split("未覆盖分支")
                    .nth(1)
                    .map(|x| leading_u32(x.trim_start_matches(|c: char| !c.is_ascii_digit())))
                    .unwrap_or(0);
                let untaken = tail
                    .split("未走方向")
                    .nth(1)
                    .map(|x| leading_u32(x.trim_start_matches(|c: char| !c.is_ascii_digit())))
                    .unwrap_or(0);
                add(&mut out, name, uncovered.max(untaken));
            }
            // `- \`f\` @ file:line 未覆盖 4 个分支`
            "blockers" => {
                let n = tail
                    .split("未覆盖")
                    .nth(1)
                    .map(|x| leading_u32(x.trim_start_matches(|c: char| !c.is_ascii_digit())))
                    .unwrap_or(0);
                add(&mut out, name, n);
            }
            _ => {}
        }
    }
    out.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    out
}

#[cfg(test)]
mod gap_parse_tests {
    use super::*;

    /// 回归（2026-11-21）：api 行带"未走方向"后缀时，gap 不能被丢掉。
    #[test]
    /// 2026-11-22：内部函数（非 pub）必须能进 gap 候选。
    /// 之前只解析 `## api`，C/C++ 目标上等于只有"接口表面"能作为方向。
    #[test]
    fn gap_candidates_reads_function_and_blocker_sections() {
        let digest = "
## api（只列源码里确认是 pub 的函数）
- `heif_x`: branch 1/4，未走方向 3
## function（未覆盖分支最多；`未走方向` 是方向口径的 gap）
- `Box_mini::write`: 未覆盖分支 12，未走方向 9
- `decode_image`: 未覆盖分支 5，未走方向 2
## branch blockers（未覆盖分支按函数聚合，前 N）
- `parse_meta` @ libheif/box.cc:88 未覆盖 7 个分支
";
        let gaps = gap_candidates(digest);
        let has = |n: &str, v: u32| gaps.iter().any(|(a, b)| a == n && *b == v);
        assert!(has("Box_mini::write", 12), "{gaps:?}");
        assert!(has("decode_image", 5), "{gaps:?}");
        assert!(has("parse_meta", 7), "{gaps:?}");
        assert!(has("heif_x", 3), "{gaps:?}");
        // 排序：分数高的在前
        assert_eq!(gaps[0].0, "Box_mini::write", "{gaps:?}");
    }

    #[test]
    fn gap_candidates_tolerates_direction_suffix() {
        let digest = "
## api（只列源码里确认是 pub 的函数）
                      - `heif_x`: branch 0/24，未走方向 24
                      - `heif_y`: branch 5/10，未走方向 3
                      - `heif_z`: branch 7/7，未走方向 0
";
        let gaps = gap_candidates(digest);
        assert_eq!(
            gaps,
            vec![("heif_x".to_string(), 24), ("heif_y".to_string(), 5)],
            "{gaps:?}"
        );
    }
}

/// 轮转分组成 K 份，尽量均匀；空组也保留（slot 编号不能跳）。
pub fn partition(items: &[String], k: u32) -> Vec<Vec<String>> {
    let k = k.max(1) as usize;
    let mut groups = vec![Vec::new(); k];
    for (i, item) in items.iter().enumerate() {
        groups[i % k].push(item.clone());
    }
    groups
}

/// 带 gap 数的分组：每组是 (API 名, 未覆盖分支数)。
pub fn partition_gaps(gaps: &[(String, u32)], k: u32) -> Vec<Vec<(String, u32)>> {
    let k = k.max(1) as usize;
    let mut groups: Vec<Vec<(String, u32)>> = vec![Vec::new(); k];
    for (i, g) in gaps.iter().enumerate() {
        groups[i % k].push(g.clone());
    }
    groups
}

#[derive(Debug)]
pub struct GuidanceReport {
    pub k: u32,
    pub slots: Vec<SlotCheck>,
    pub failures: Vec<String>,
}

#[derive(Debug)]
pub struct SlotCheck {
    pub slot: u32,
    pub file: PathBuf,
    pub exists: bool,
    pub missing_sections: Vec<String>,
    pub apis: BTreeSet<String>,
}

impl GuidanceReport {
    pub fn passed(&self) -> bool {
        self.failures.is_empty()
    }

    pub fn render(&self) -> String {
        let mut s = String::from("# guidance 验收\n\n");
        s.push_str(&format!(
            "- 要求：{} 个 slot；每份含三节；API 集合两两不相交；API 名必须来自摘要\n",
            self.k
        ));
        s.push_str(&format!(
            "- 结果：{}\n\n",
            if self.passed() { "通过" } else { "未通过" }
        ));
        s.push_str("| slot | 文件 | 三节齐全 | API 数 | API 组 |\n|---|---|---|---|---|\n");
        for c in &self.slots {
            s.push_str(&format!(
                "| {} | {} | {} | {} | {} |\n",
                c.slot,
                c.file
                    .file_name()
                    .map(|n| n.to_string_lossy().to_string())
                    .unwrap_or_default(),
                if c.missing_sections.is_empty() { "是" } else { "否" },
                c.apis.len(),
                c.apis.iter().cloned().collect::<Vec<_>>().join(", ")
            ));
        }
        if !self.failures.is_empty() {
            s.push_str("\n## 失败原因\n\n");
            for f in &self.failures {
                s.push_str(&format!("- {f}\n"));
            }
        }
        s
    }
}

/// 确定性验收。`known` 是摘要里出现过的函数名——只接受这些名字，拒绝编造。
pub fn validate(
    out: &Path,
    harness_id: &str,
    k: u32,
    known: &[String],
    assigned: &[Vec<String>],
) -> GuidanceReport {
    let dir = out.join("coverage_guidance");
    let known_names: Vec<String> = known.to_vec();
    let known: BTreeSet<&String> = known.iter().collect();
    let mut slots = Vec::new();
    let mut failures = Vec::new();
    let mut seen: Vec<(u32, BTreeSet<String>)> = Vec::new();

    for slot in 1..=k {
        let file = dir.join(format!("harness_{harness_id}_s{slot}_guidance.md"));
        let mut check = SlotCheck {
            slot,
            file: file.clone(),
            exists: file.is_file(),
            missing_sections: Vec::new(),
            apis: BTreeSet::new(),
        };
        if !check.exists {
            failures.push(format!("slot {slot} 没有落盘（{}）", file.display()));
            slots.push(check);
            continue;
        }
        let text = std::fs::read_to_string(&file).unwrap_or_default();
        for sec in REQUIRED_SECTIONS {
            if !text.contains(sec) {
                check.missing_sections.push(sec.to_string());
            }
        }
        if !check.missing_sections.is_empty() {
            failures.push(format!(
                "slot {slot} 缺小节：{}",
                check.missing_sections.join(", ")
            ));
        }
        let mine = assigned
            .get((slot - 1) as usize)
            .cloned()
            .unwrap_or_default();
        for api in extract_apis(&text, &known_names) {
            let known_hit = known.is_empty()
                || known
                    .iter()
                    .any(|n| **n == api || api.ends_with(n.as_str()) || n.ends_with(&api));
            if !known_hit {
                failures.push(format!("slot {slot} 的 API `{api}` 不在摘要里（疑似编造）"));
                continue;
            }
            // 必须是本 slot 被分配的组里的（可能带作用域前缀，按后缀匹配）
            let in_group = mine
                .iter()
                .any(|g| *g == api || api.ends_with(g.as_str()) || g.ends_with(&api));
            if !in_group {
                failures.push(format!(
                    "slot {slot} 的 API `{api}` 不在它被分配的组 {mine:?} 里"
                ));
                continue;
            }
            check.apis.insert(api);
        }
        if check.apis.is_empty() {
            failures.push(format!("slot {slot} 的目标 API 组是空的"));
        }
        for (prev, prev_apis) in &seen {
            let overlap: Vec<&String> = check.apis.intersection(prev_apis).collect();
            if !overlap.is_empty() {
                failures.push(format!(
                    "slot {prev} 与 slot {slot} 的 API 组重叠：{:?}",
                    overlap
                ));
            }
        }
        seen.push((slot, check.apis.clone()));
        slots.push(check);
    }

    GuidanceReport {
        k,
        slots,
        failures,
    }
}

/// 取"目标 API 组"一节里反引号包起来的**标识符**（函数名/路径），
/// 不是代码片段、不是解释文字。
pub fn extract_apis(text: &str, known: &[String]) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    let mut in_section = false;
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("## ") {
            in_section = trimmed.contains("目标 API");
            continue;
        }
        if !in_section {
            continue;
        }
        // 认两种写法：列表项（`- \`pop\``），或整行只有反引号名字（`\`pop\``）。
        // 散文里的反引号（"不要用 `remove()`"）仍会被排除。
        let bullet = trimmed.starts_with("- ") || trimmed.starts_with("* ");
        let only_tokens = {
            // 反引号外的内容只剩标点/空白 → 视为纯名字行
            let mut outside = String::new();
            let mut inside = false;
            for c in trimmed.chars() {
                if c == '`' {
                    inside = !inside;
                    continue;
                }
                if !inside {
                    outside.push(c);
                }
            }
            let leftover: String = outside
                .chars()
                .filter(|c| !c.is_whitespace() && *c != '-' && *c != '*' && *c != ',' && *c != '、')
                .collect();
            leftover.is_empty() && trimmed.contains('`')
        };
        if !(bullet || only_tokens) {
            continue;
        }
        let mut found = false;
        let parts: Vec<&str> = line.split('`').collect();
        let mut i = 1;
        while i < parts.len() {
            let tok = parts[i].trim();
            if is_api_name(tok) {
                out.insert(tok.to_string());
                found = true;
            }
            i += 2;
        }
        if !found {
            // 模型可能写成 `- pop`（没有反引号）：只认摘要里真实存在的函数名
            for word in trimmed
                .trim_start_matches(['-', '*', ' '])
                .split(|c: char| c.is_whitespace() || c == ':' || c == '，' || c == '、')
            {
                let w = word.trim();
                if !w.is_empty() && known.iter().any(|k| k == w) {
                    out.insert(w.to_string());
                    break;
                }
            }
        }
    }
    out
}

/// 只接受"函数名"形状：字母/数字/下划线/`::`（可带泛型参数），不含空格、括号、点、斜杠。
fn is_api_name(tok: &str) -> bool {
    if tok.is_empty() || tok.len() > 80 {
        return false;
    }
    if !tok.chars().all(|c| {
        c.is_alphanumeric() || c == '_' || c == ':' || c == '<' || c == '>' || c == ','
    }) {
        return false;
    }
    // 单个冒号是 file:line，不是路径
    !tok.contains(':') || tok.contains("::")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write_guidance(dir: &Path, id: &str, slot: u32, apis: &[&str]) {
        std::fs::create_dir_all(dir).expect("dir");
        let body = format!(
            "# guidance slot {slot}\n\n## 目标 API 组\n{}\n\n## 必需 helper\n- 先 push 到满\n\n## 期望参数值或序列\n- len 0..CAP\n",
            apis.iter()
                .map(|a| format!("- `{a}`"))
                .collect::<Vec<_>>()
                .join("\n")
        );
        std::fs::write(dir.join(format!("harness_{id}_s{slot}_guidance.md")), body).expect("write");
    }

    #[test]
    fn partition_is_round_robin_and_keeps_slot_count() {
        let items: Vec<String> = ["a", "b", "c", "d", "e"].iter().map(|s| s.to_string()).collect();
        let g = partition(&items, 3);
        assert_eq!(g.len(), 3);
        assert_eq!(g[0], vec!["a", "d"]);
        assert_eq!(g[1], vec!["b", "e"]);
        assert_eq!(g[2], vec!["c"]);
    }


    #[test]
    fn distinct_guidances_pass() {
        let d = std::env::temp_dir().join(format!("ff-guide-ok-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let dir = d.join("coverage_guidance");
        write_guidance(&dir, "0001", 1, &["retain"]);
        write_guidance(&dir, "0001", 2, &["spare_capacity_mut"]);
        let known = vec!["retain".to_string(), "spare_capacity_mut".to_string()];
        let r = validate(&d, "0001", 2, &known, &partition(&known, 2));
        assert!(r.passed(), "{}", r.render());
    }

    #[test]
    fn overlapping_api_groups_fail() {
        let d = std::env::temp_dir().join(format!("ff-guide-overlap-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let dir = d.join("coverage_guidance");
        write_guidance(&dir, "0001", 1, &["retain"]);
        write_guidance(&dir, "0001", 2, &["retain", "pop"]);
        let known = vec!["retain".to_string(), "pop".to_string()];
        let r = validate(&d, "0001", 2, &known, &partition(&known, 2));
        // 分组由代码保证不相交，所以越权写别的 API 会先被 "不在它被分配的组" 拦下
        assert!(!r.passed());
        assert!(
            r.failures
                .iter()
                .any(|f| f.contains("重叠") || f.contains("不在它被分配的组")),
            "{:?}",
            r.failures
        );
    }

    #[test]
    fn invented_api_is_rejected() {
        let d = std::env::temp_dir().join(format!("ff-guide-fake-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let dir = d.join("coverage_guidance");
        write_guidance(&dir, "0001", 1, &["not_a_real_fn"]);
        let known = vec!["retain".to_string()];
        let r = validate(&d, "0001", 1, &known, &partition(&known, 1));
        assert!(!r.passed());
        assert!(r.failures.iter().any(|f| f.contains("不在摘要里")), "{:?}", r.failures);
    }

    #[test]
    fn missing_section_fails() {
        let d = std::env::temp_dir().join(format!("ff-guide-miss-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join("coverage_guidance")).expect("dir");
        std::fs::write(
            d.join("coverage_guidance/harness_0001_s1_guidance.md"),
            "## 目标 API 组\n- `pop`\n",
        )
        .expect("w");
        let r = validate(&d, "0001", 1, &["pop".to_string()], &partition(&["pop".to_string()], 1));
        assert!(!r.passed());
        assert!(r.failures.iter().any(|f| f.contains("缺小节")), "{:?}", r.failures);
    }

    #[test]
    fn code_snippets_are_not_api_names() {
        assert!(is_api_name("push"));
        assert!(is_api_name("ArrayVec::push"));
        //  形状合法，但它不在摘要函数表里，会被 validate 判为编造（见 invented_api_is_rejected）
        assert!(!is_api_name("pub fn push(&mut self)"));
        assert!(!is_api_name("src/arrayvec.rs:309"));
        assert!(!is_api_name("self.drain(index..index + 1).next()"));
    }
}

#[cfg(test)]
mod first_harness_tests {
    use super::*;

    /// 回归：`fuzzers/` 里有非 `fuzzer_*` 目录（全局层 `global`）时，
    /// 必须继续往后找，而不是整个函数返回 None。
    ///
    /// 2026-11-21 v14：就是这个 `?` 让 deterministic_groups 恒为 0，
    /// 明明 profile.json 是存在的。
    #[test]
    fn skips_non_harness_dirs_like_global() {
        let d = std::env::temp_dir().join(format!("ffguid{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let cov = d.join("fuzzers/fuzzer_0007/coverage");
        std::fs::create_dir_all(&cov).unwrap();
        std::fs::write(cov.join("profile.json"), b"{}").unwrap();
        std::fs::create_dir_all(d.join("fuzzers/global")).unwrap();
        assert_eq!(first_harness_with_coverage(&d).as_deref(), Some("0007"));
        let _ = std::fs::remove_dir_all(&d);
    }
}
