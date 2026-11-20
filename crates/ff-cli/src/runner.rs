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
                // 先杀**整个进程组**：只 start_kill() 只杀 bash，孙进程会成为孤儿
                // （实测：准入探针超时后 harness_0001 又活了 10 分钟仍占 CPU）。
                #[cfg(unix)]
                if let Some(pid) = child.id() {
                    if pid > 1 {
                        // 子进程 spawn 时用了 process_group(0)，它自己是组长 →
                        // `kill -9 -<pid>` 只影响这个组，连带孙进程（libFuzzer merge 内部
                        // 还会再 spawn 一层 sh -c ... -merge_inner=1）一起收掉。
                        // 只杀直接子进程会留下孤儿继续持有管道 → runner 永远等不到 EOF。
                        // **必须用系统调用，不能调外部 `kill` 工具**：
                        // `kill -9 -<pid>` 交给 procps-ng 时，`-<pid>` 会被吃成 pid 0，
                        // 实际发出的是 `kill(0, SIGKILL)` = 杀**调用者自己的整个进程组**
                        // —— ff-cli、包住它的 strace、以及 bench 的 bash 会在同一毫秒一起消失，
                        // 表现为"跑批静默死亡、无 rc、无日志"（2026-11-18 用 strace 抓到：
                        // /tmp/sig.25679 里 `14:26:57.948583 kill(0, SIGKILL)`，文件半行截断）。
                        #[cfg(unix)]
                        ff_exec::process::kill_group(pid);
                        // 兜底：补一次子进程树回收（某些平台 pkill 语义不同）。
                        let _ = std::process::Command::new("pkill")
                            .args(["-9", "-P", &pid.to_string()])
                            .status();
                    }
                }
                let _ = child.start_kill();
                let _ = child.wait().await;
                (-1, true)
            }
        };

        // 读取兜底：即使有孤儿进程仍持有管道，也不能无限等（超时场景专用）。
        let grace = std::time::Duration::from_secs(5);
        let stdout = match tokio::time::timeout(grace, out_task).await {
            Ok(v) => v.unwrap_or_default(),
            Err(_) => String::new(),
        };
        let stderr = match tokio::time::timeout(grace, err_task).await {
            Ok(v) => v.unwrap_or_default(),
            Err(_) => String::new(),
        };

        Ok(ShellOutput {
            status,
            stdout,
            stderr,
            timed_out,
            elapsed_ms: started.elapsed().as_millis(),
        })
    }
}


#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[tokio::test]
    async fn timeout_reaps_child_process() {
        let dir = std::env::temp_dir().join(format!("ff-runner-pg-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("dir");
        let pidfile = dir.join("child.pid");
        let spec = ShellSpec {
            command: format!("sleep 30 & echo $! > {}; wait", pidfile.display()),
            cwd: dir.clone(),
            timeout: Duration::from_millis(300),
        };
        let out = TokioRunner.run(&spec).await.expect("run");
        assert!(out.timed_out, "必须超时: {out:?}");
        std::thread::sleep(Duration::from_millis(500));
        let pid: i32 = std::fs::read_to_string(&pidfile)
            .expect("pidfile")
            .trim()
            .parse()
            .expect("pid");
        let alive = std::process::Command::new("/bin/kill")
            .args(["-0", &pid.to_string()])
            .stderr(std::process::Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        assert!(!alive, "孙进程 {pid} 在组杀后仍存活");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
