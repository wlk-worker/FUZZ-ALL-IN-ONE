//! 把 `faio repair` 包成 faio-agents 的 `RepairRunner`：0 measured 时由派发器调用一次。

use async_trait::async_trait;
use faio_agents::campaign::{RepairRequest, RepairResult, RepairRunner};
use faio_agents::session::ToolLlm;
use std::path::PathBuf;
use std::sync::Arc;

pub struct CliRepairer {
    pub llm: Arc<dyn ToolLlm>,
    pub out: PathBuf,
    pub src: PathBuf,
    pub agent_epochs: u32,
    pub max_tokens: u64,
    pub campaign_secs: u64,
}

#[async_trait]
impl RepairRunner for CliRepairer {
    async fn repair(&self, req: RepairRequest) -> Result<RepairResult, String> {
        let args = crate::repair_cmd::RepairArgs {
            out: self.out.clone(),
            src: self.src.clone(),
            harness: req.harness_id.clone(),
            agent_epochs: self.agent_epochs,
            max_tokens: self.max_tokens,
            crash_input: req.crash_input.clone(),
            campaign_secs: self.campaign_secs,
            verify_only: false,
        };
        // 成败都以落盘的验收报告为准：失败时 run 返回 Err，但报告仍然写了
        let run_err = crate::repair_cmd::run(args, Arc::clone(&self.llm))
            .await
            .err()
            .map(|e| e.to_string());

        let report_path = self
            .out
            .join("crash_reports")
            .join(format!("harness_{}_repair.md", req.harness_id));
        let md = std::fs::read_to_string(&report_path).unwrap_or_default();
        if md.is_empty() {
            return Err(format!(
                "repair 没有产出验收报告（{}）：{}",
                report_path.display(),
                run_err.unwrap_or_else(|| "无错误信息".to_string())
            ));
        }

        let measured = md.contains("measured=true");
        let execs = md
            .split("execs=")
            .nth(1)
            .and_then(|s| s.split_whitespace().next())
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        let patch_sha = md
            .split("修补后源码 sha256：`")
            .nth(1)
            .and_then(|s| s.split('`').next())
            .unwrap_or("")
            .to_string();
        let tokens = md
            .split(" tokens")
            .next()
            .and_then(|s| {
                s.rsplit(|c: char| !c.is_ascii_digit())
                    .next()
                    .and_then(|t| t.parse::<u64>().ok())
            })
            .unwrap_or(0);

        Ok(RepairResult {
            harness_id: req.harness_id,
            compiled: md.contains("编译通过"),
            crash_resolved: md.contains("exit=0"),
            measured,
            execs,
            tokens,
            patch_sha,
            notes: run_err.unwrap_or_else(|| "ok".to_string()),
        })
    }
}
