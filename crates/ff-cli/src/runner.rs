//! `CommandRunner` 的真实实现：tokio 子进程 + 超时杀进程组 + 并发读管道。
//!
//! 为什么要并发读：cargo 编译输出能轻易超过管道缓冲区（64KB），
//! 只 `wait()` 不读管道会让子进程写阻塞、进而被误判成超时。

use async_trait::async_trait;
use ff_agents::tool::{CommandRunner, ShellOutput, ShellSpec};
use std::process::Stdio;
use std::time::Instant;
use tokio::io::AsyncReadExt;
use tokio::process::Command;

/// 真实命令执行器。
#[derive(Debug, Default, Clone)]
pub struct TokioRunner;

#[async_trait]
impl CommandRunner for TokioRunner {
    async fn run(&self, spec: &ShellSpec) -> Result<ShellOutput, String> {
        let started = Instant::now();
        let mut command = Command::new("bash");
        command
            .arg("-lc")
            .arg(&spec.command)
            .current_dir(&spec.cwd)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            // 独立进程组：超时时能连同它拉起的子进程一起杀掉
            .process_group(0)
            .kill_on_drop(true);

        let mut child = command
            .spawn()
            .map_err(|e| format!("无法启动 bash（cwd={}）：{e}", spec.cwd.display()))?;

        let mut stdout_pipe = child.stdout.take().ok_or("stdout 管道缺失")?;
        let mut stderr_pipe = child.stderr.take().ok_or("stderr 管道缺失")?;
        let out_task = tokio::spawn(async move {
            let mut buf = String::new();
            let _ = stdout_pipe.read_to_string(&mut buf).await;
            buf
        });
        let err_task = tokio::spawn(async move {
            let mut buf = String::new();
            let _ = stderr_pipe.read_to_string(&mut buf).await;
            buf
        });

        let waited = tokio::time::timeout(spec.timeout, child.wait()).await;
        let (status, timed_out) = match waited {
            Ok(Ok(status)) => (status.code().unwrap_or(-1), false),
            Ok(Err(e)) => return Err(format!("等待子进程失败：{e}")),
            Err(_) => {
                // 先杀进程组，再等它真的消失
                let _ = child.start_kill();
                let _ = child.wait().await;
                (-1, true)
            }
        };

        let stdout = out_task.await.unwrap_or_default();
        let stderr = err_task.await.unwrap_or_default();

        Ok(ShellOutput {
            status,
            stdout,
            stderr,
            timed_out,
            elapsed_ms: started.elapsed().as_millis(),
        })
    }
}
