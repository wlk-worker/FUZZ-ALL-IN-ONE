//! Environment：目录状态门控。
//!
//! 论文里 agent 只能在自己阶段的目录里写，越界写被拒绝；agent 退出前要校验产物，
//! 缺产物就拒绝 `exit` 并注入提醒。这两条是整个系统最便宜也最关键的稳定性机制。

use ff_core::FuzzForgeError;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

/// 七个专家 agent（Manager 不在其中：它不写盘）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AgentKind {
    Builder,
    Dictionary,
    Seed,
    Harness,
    Executor,
    Crash,
    Coverage,
}

impl AgentKind {
    /// 该 agent 唯一允许写入的顶层目录。
    pub fn allowed_dir(self) -> &'static str {
        match self {
            AgentKind::Builder => "build",
            AgentKind::Dictionary => "dictionary",
            AgentKind::Seed => "seeds",
            AgentKind::Harness => "harnesses",
            AgentKind::Executor => "fuzzers",
            AgentKind::Crash => "crash_reports",
            AgentKind::Coverage => "coverage_guidance",
        }
    }

    /// 退出前必须存在的产物描述（用于提醒文本）。
    pub fn required_artifact(self) -> &'static str {
        match self {
            AgentKind::Builder => "构建脚本与三套插桩产物",
            AgentKind::Dictionary => "字典文件",
            AgentKind::Seed => "种子语料",
            AgentKind::Harness => "harness 源文件",
            AgentKind::Executor => "fuzzer 运行记录",
            AgentKind::Crash => "崩溃分析报告",
            AgentKind::Coverage => "覆盖引导报告",
        }
    }
}

/// 固定目录布局（对应论文的 Environment）。
pub const LAYOUT: &[&str] = &[
    "build",
    "dictionary",
    "seeds",
    "harnesses",
    "fuzzers",
    "coverage_guidance",
    "crash_reports",
];

/// 一次运行的工作区。
#[derive(Debug, Clone)]
pub struct Environment {
    root: PathBuf,
}

impl Environment {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    /// 建出全部目录。已存在不报错。
    pub fn ensure_layout(&self) -> Result<(), FuzzForgeError> {
        for d in LAYOUT {
            let p = self.root.join(d);
            std::fs::create_dir_all(&p).map_err(|e| FuzzForgeError::io(&p, e))?;
        }
        Ok(())
    }

    /// 某类 agent 的工作目录。
    pub fn dir(&self, kind: AgentKind) -> PathBuf {
        self.root.join(kind.allowed_dir())
    }

    /// 越界写检查：返回解析后的绝对路径，或拒绝理由。
    ///
    /// 判定规则：路径必须在 `root/<allowed_dir>/` 之内，且规范化后不得逃出。
    pub fn check_write(&self, kind: AgentKind, candidate: &Path) -> Result<PathBuf, String> {
        let allowed = self.dir(kind);
        let joined = if candidate.is_absolute() {
            candidate.to_path_buf()
        } else {
            self.root.join(candidate)
        };
        let normalized = normalize(&joined);

        if normalized.starts_with(&allowed) {
            Ok(normalized)
        } else {
            Err(format!(
                "越界写入被拒绝：`{}` 不在 `{}` 之内。本 agent 只允许写 `{}/`。",
                normalized.display(),
                allowed.display(),
                kind.allowed_dir()
            ))
        }
    }

    /// 生成一个退出检查器：从此刻起，该目录必须出现新文件或内容变化。
    ///
    /// 判据是**目录快照差异**，不是时间戳比较。理由（实测）：
    /// WSL2 上 ext4 的 mtime 可能比 `SystemTime::now()` 早几毫秒，
    /// `mtime >= started` 会把刚刚写出的文件误判成"旧文件"，导致 exit 被无限拒绝。
    /// `started` 仅保留给调用方做日志/兼容。
    pub fn gate(&self, kind: AgentKind, _started: SystemTime) -> ExitGate {
        let dir = self.dir(kind);
        ExitGate {
            baseline: snapshot(&dir),
            dir,
            what: kind.required_artifact(),
        }
    }

    /// 目录里在 `since` 之后被修改过的文件数。
    pub fn newer_files(&self, kind: AgentKind, since: SystemTime) -> usize {
        count_newer(&self.dir(kind), since)
    }
}

/// 退出门控。`check()` 返回 Err 时，错误文本就是要注入给 agent 的提醒。
#[derive(Debug, Clone)]
pub struct ExitGate {
    dir: PathBuf,
    /// 建门控那一刻的目录快照：`路径 -> (mtime, 长度)`。
    baseline: BTreeMap<PathBuf, (SystemTime, u64)>,
    what: &'static str,
}

impl ExitGate {
    pub fn check(&self) -> Result<(), String> {
        if changed_since(&self.dir, &self.baseline) > 0 {
            return Ok(());
        }
        Err(format!(
            "退出被拒绝：未发现本轮新产出的{}（目录 `{}` 在本轮没有任何新文件）。\
             请继续完成任务后再调用 exit，不要空手退出。",
            self.what,
            self.dir.display()
        ))
    }
}

fn snapshot(dir: &Path) -> BTreeMap<PathBuf, (SystemTime, u64)> {
    let mut map = BTreeMap::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        let entries = match std::fs::read_dir(&d) {
            Ok(it) => it,
            Err(_) => continue,
        };
        for entry in entries.flatten() {
            let p = entry.path();
            if p.is_dir() {
                stack.push(p);
            } else if let Ok(meta) = entry.metadata() {
                let mtime = meta.modified().unwrap_or(SystemTime::UNIX_EPOCH);
                map.insert(p, (mtime, meta.len()));
            }
        }
    }
    map
}

/// 相对快照发生了变化的文件数（新增 / mtime 变 / 长度变）。
fn changed_since(dir: &Path, baseline: &BTreeMap<PathBuf, (SystemTime, u64)>) -> usize {
    let mut n = 0;
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        let entries = match std::fs::read_dir(&d) {
            Ok(it) => it,
            Err(_) => continue,
        };
        for entry in entries.flatten() {
            let p = entry.path();
            if p.is_dir() {
                stack.push(p);
                continue;
            }
            let meta = match entry.metadata() {
                Ok(m) => m,
                Err(_) => continue,
            };
            let now = (meta.modified().unwrap_or(SystemTime::UNIX_EPOCH), meta.len());
            match baseline.get(&p) {
                None => n += 1,
                Some(old) if *old != now => n += 1,
                Some(_) => {}
            }
        }
    }
    n
}

fn count_newer(dir: &Path, since: SystemTime) -> usize {
    let mut n = 0;
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        let entries = match std::fs::read_dir(&d) {
            Ok(it) => it,
            Err(_) => continue,
        };
        for entry in entries.flatten() {
            let p = entry.path();
            if p.is_dir() {
                stack.push(p);
            } else if let Ok(meta) = entry.metadata() {
                if meta.modified().map(|m| m >= since).unwrap_or(false) {
                    n += 1;
                }
            }
        }
    }
    n
}

/// 纯词法规范化：消掉 `.` 与 `..`，不要求路径存在。
fn normalize(p: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in p.components() {
        use std::path::Component;
        match comp {
            Component::ParentDir => {
                out.pop();
            }
            Component::CurDir => {}
            other => out.push(other.as_os_str()),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::SystemTime;

    fn env_at(tag: &str) -> Environment {
        let dir = std::env::temp_dir().join(format!("ff-env-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let e = Environment::new(&dir);
        e.ensure_layout().expect("layout");
        e
    }

    #[test]
    fn layout_dirs_are_created() {
        let e = env_at("layout");
        for d in LAYOUT {
            assert!(e.root().join(d).is_dir(), "缺目录 {d}");
        }
    }

    #[test]
    fn write_inside_allowed_dir_ok() {
        let e = env_at("ok");
        let p = e
            .check_write(AgentKind::Harness, Path::new("harnesses/harness_0000.rs"))
            .expect("应允许");
        assert!(p.ends_with("harnesses/harness_0000.rs"));
    }

    #[test]
    fn write_outside_allowed_dir_rejected() {
        let e = env_at("reject");
        let err = e
            .check_write(AgentKind::Builder, Path::new("harnesses/hack.rs"))
            .expect_err("应拒绝");
        assert!(err.contains("越界写入被拒绝"), "实际: {err}");
        assert!(err.contains("harnesses"), "应指出允许目录");
    }

    #[test]
    fn path_traversal_escape_rejected() {
        let e = env_at("traversal");
        let err = e
            .check_write(AgentKind::Harness, Path::new("harnesses/../../etc/passwd"))
            .expect_err("应拒绝");
        assert!(err.contains("越界写入被拒绝"));
    }

    #[test]
    fn exit_without_artifact_is_rejected_with_reminder() {
        let e = env_at("gate-empty");
        let gate = e.gate(AgentKind::Harness, SystemTime::now());
        let err = gate.check().expect_err("应拒绝退出");
        assert!(err.contains("退出被拒绝"), "实际: {err}");
        assert!(err.contains("harness 源文件"), "应说明缺什么");
        assert!(err.contains("不要空手退出"));
    }

    #[test]
    fn exit_after_artifact_allowed() {
        let e = env_at("gate-ok");
        // 门控必须先于产物建立，否则那个文件不属于"本轮"
        let gate = e.gate(AgentKind::Harness, SystemTime::now());
        std::fs::write(e.root().join("harnesses/harness_0000.rs"), "fn main() {}").expect("写");
        assert!(gate.check().is_ok(), "有产物就该放行");
    }

    #[test]
    fn rewriting_existing_file_counts_as_progress() {
        let e = env_at("gate-rewrite");
        let target = e.root().join("harnesses/harness_0000.rs");
        std::fs::write(&target, "v1").expect("写");
        let gate = e.gate(AgentKind::Harness, SystemTime::now());
        assert!(gate.check().is_err(), "没动过就该拒绝");
        std::fs::write(&target, "v2-longer").expect("改写");
        assert!(gate.check().is_ok(), "内容变了也算本轮产出");
    }
}

/// 流程级验收：用假 LLM 驱动一次完整对话，证明两条门控真的生效，
/// 并且拒绝理由被作为 observation 注入回对话。
#[cfg(test)]
mod gate_flow_tests {
    use super::*;
    use ff_core::{
        ChatMessage, FuzzForgeError, LlmClient, LlmRequest, ToolCall, ToolChoice, ToolRequest,
        ToolResponse,
    };
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    struct Scripted {
        replies: Vec<ToolResponse>,
        next: AtomicUsize,
    }

    impl LlmClient for Scripted {
        async fn complete(
            &self,
            _req: LlmRequest,
        ) -> Result<ff_core::LlmResponse, FuzzForgeError> {
            Err(FuzzForgeError::Llm("测试只走 tool 通道".to_string()))
        }

        async fn complete_tools(&self, _req: ToolRequest) -> Result<ToolResponse, FuzzForgeError> {
            let i = self.next.fetch_add(1, Ordering::Relaxed);
            match self.replies.get(i).cloned() {
                Some(r) => Ok(r),
                None => Err(FuzzForgeError::Llm("脚本用完".to_string())),
            }
        }
    }

    fn call(id: &str, name: &str, args: &str) -> ToolResponse {
        ToolResponse {
            text: String::new(),
            tool_calls: vec![ToolCall {
                id: id.to_string(),
                name: name.to_string(),
                arguments: args.to_string(),
            }],
            prompt_tokens: 1,
            completion_tokens: 1,
        }
    }

    /// 假 LLM 的四个动作：越界写 → 空手 exit → 正确写 → exit。
    /// 返回每步观察到的 observation。
    async fn drive(env: &Environment, kind: AgentKind, gate: &ExitGate) -> Vec<String> {
        let client = Scripted {
            replies: vec![
                call("c1", "write_file", "harnesses/hack.rs"),
                call("c2", "exit", ""),
                call("c3", "write_file", "build/build.sh"),
                call("c4", "exit", ""),
            ],
            next: AtomicUsize::new(0),
        };

        let mut messages = vec![ChatMessage::User {
            content: "你是 BuilderAgent，请产出构建脚本后退出。".to_string(),
        }];
        let mut observations = Vec::new();
        let mut finished = false;

        for _ in 0..8 {
            let req = ToolRequest {
                messages: messages.clone(),
                tools: Vec::new(),
                max_tokens: 128,
                temperature: 0.0,
                tool_choice: ToolChoice::Auto,
            };
            let resp = match client.complete_tools(req).await {
                Ok(r) => r,
                Err(_) => break,
            };
            if resp.tool_calls.is_empty() {
                break;
            }
            let c = &resp.tool_calls[0];
            let obs = match c.name.as_str() {
                "write_file" => match env.check_write(kind, std::path::Path::new(&c.arguments)) {
                    Ok(p) => {
                        if let Some(parent) = p.parent() {
                            let _ = std::fs::create_dir_all(parent);
                        }
                        match std::fs::write(&p, "#!/bin/bash\n") {
                            Ok(()) => "已写入".to_string(),
                            Err(e) => format!("写入失败: {e}"),
                        }
                    }
                    Err(e) => e,
                },
                "exit" => match gate.check() {
                    Ok(()) => {
                        finished = true;
                        "退出被接受".to_string()
                    }
                    Err(e) => e,
                },
                other => format!("未知工具 `{other}`"),
            };
            messages.push(ChatMessage::Assistant {
                content: resp.text.clone(),
                tool_calls: resp.tool_calls.clone(),
            });
            messages.push(ChatMessage::Tool {
                tool_call_id: c.id.clone(),
                content: obs.clone(),
            });
            observations.push(obs);
            if finished {
                break;
            }
        }
        assert!(finished, "脚本应最终成功退出");
        observations
    }

    #[tokio::test]
    async fn fake_llm_hits_both_gates_then_succeeds() {
        let dir = std::env::temp_dir().join(format!("ff-gate-flow-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let env = Environment::new(&dir);
        env.ensure_layout().expect("layout");
        let started = SystemTime::now() - Duration::from_secs(1);
        let gate = env.gate(AgentKind::Builder, started);

        let obs = drive(&env, AgentKind::Builder, &gate).await;
        assert_eq!(obs.len(), 4, "应是四步：越界写/空手退/正确写/退出");

        // 用例 (a)：Harness 目录对 Builder 是越界的
        assert!(obs[0].contains("越界写入被拒绝"), "实际: {}", obs[0]);
        assert!(obs[0].contains("build"), "应指出允许目录");

        // 用例 (b)：没有产物时 exit 被拒，且提醒文本被注入回对话
        assert!(obs[1].contains("退出被拒绝"), "实际: {}", obs[1]);
        assert!(obs[1].contains("构建脚本"), "应说明缺什么产物");

        assert_eq!(obs[2], "已写入");
        assert_eq!(obs[3], "退出被接受");
    }
}
