//! `CommandRunner` 的真实实现：tokio 子进程 + 超时杀进程组 + 并发读管道。
//!
//! 为什么要并发读：cargo 编译输出能轻易超过管道缓冲区（64KB），
//! 只 `wait()` 不读管道会让子进程写阻塞、进而被误判成超时。

use async_trait::async_trait;
use faio_agents::tool::{CommandRunner, ShellOutput, ShellSpec};
use std::process::Stdio;
use std::time::{Duration, Instant};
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
            .kill_on_drop(true);

        // **独立会话**（而不是 `process_group(0)`）：既让超时能连坐整组子进程，
        // 又把控制终端摘掉 —— `sudo`/`passwd`/`read` 读 `/dev/tty` 会立即失败，
        // 不会触发 SIGTTIN 把整个进程组停住（见 `detach_from_terminal` 的注释）。
        // 注意：`setsid()` 在"已经是进程组组长"时会 EPERM，所以必须**替代**
        // `process_group(0)`，两者不能同时用。
        #[cfg(unix)]
        faio_exec::process::detach_from_terminal(command.as_std_mut());

        let mut child = command
            .spawn()
            .map_err(|e| format!("无法启动 bash（cwd={}）：{e}", spec.cwd.display()))?;

        let mut stdout_pipe = child.stdout.take().ok_or("stdout 管道缺失")?;
        let mut stderr_pipe = child.stderr.take().ok_or("stderr 管道缺失")?;
        let out_task = tokio::spawn(async move { read_capped(stdout_pipe).await });
        let err_task = tokio::spawn(async move { read_capped(stderr_pipe).await });

        // **停住即判死**（2026-11-29 实测）：被 SIGTTIN/SIGSTOP 停住的子进程不烧 CPU、
        // 也永远不会自己结束，`wait()` 会一直等到 agent 给的那个 timeout_s 上限
        // （Builder 那次传了 5400s，于是白等 8 分钟）。这里每秒看一次 /proc 状态，
        // 连续 3 次 T（stopped）就判超时并杀掉整个进程组。
        let stopped = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        #[cfg(unix)]
        let watchdog = child.id().map(|pid| {
            let flag = std::sync::Arc::clone(&stopped);
            tokio::spawn(async move {
                use std::sync::atomic::Ordering;
                let mut strikes = 0u32;
                loop {
                    tokio::time::sleep(Duration::from_secs(1)).await;
                    match faio_exec::process::proc_state(pid) {
                        Some('T') | Some('t') => {
                            strikes += 1;
                            if strikes >= 3 {
                                flag.store(true, Ordering::SeqCst);
                                faio_exec::process::kill_group(pid);
                                return;
                            }
                        }
                        // 正常跑（R/S/D）就清零，别把偶发的短停积累成误杀。
                        Some(_) => strikes = 0,
                        // 读不到 /proc = 已退出，看门狗无事可做。
                        None => return,
                    }
                }
            })
        });
        #[cfg(not(unix))]
        let stopped = stopped;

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
                        // —— faio-cli、包住它的 strace、以及 bench 的 bash 会在同一毫秒一起消失，
                        // 表现为"跑批静默死亡、无 rc、无日志"（2026-11-18 用 strace 抓到：
                        // /tmp/sig.25679 里 `14:26:57.948583 kill(0, SIGKILL)`，文件半行截断）。
                        #[cfg(unix)]
                        faio_exec::process::kill_group(pid);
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

        #[cfg(unix)]
        if let Some(w) = watchdog {
            w.abort();
        }
        let was_stopped = stopped.load(std::sync::atomic::Ordering::SeqCst);
        let timed_out = timed_out || was_stopped;

        // 读取兜底：即使有孤儿进程仍持有管道，也不能无限等（超时场景专用）。
        let grace = std::time::Duration::from_secs(5);
        let (stdout, out_trunc) = match tokio::time::timeout(grace, out_task).await {
            Ok(v) => v.unwrap_or_default(),
            Err(_) => (String::new(), false),
        };
        let (stderr, err_trunc) = match tokio::time::timeout(grace, err_task).await {
            Ok(v) => v.unwrap_or_default(),
            Err(_) => (String::new(), false),
        };

        let mut stderr = stderr;
        if was_stopped {
            stderr.push_str(
                "\n[ff-runner: 子进程被暂停（stopped，通常是命令在读 /dev/tty），已判超时并杀掉整个进程组]\n",
            );
        }

        Ok(ShellOutput {
            status,
            stdout,
            stderr,
            timed_out,
            elapsed_ms: started.elapsed().as_millis(),
            truncated: out_trunc || err_trunc,
        })
    }
}


#[cfg(test)]
mod tests {
    #[tokio::test]
    async fn read_capped_keeps_head_and_tail_aligned() {
        use tokio::io::AsyncWriteExt;
        // 10 MiB 行式输出：头 4 MiB + 尾 4 MiB，接缝必须在行边界。
        let (mut tx, rx) = tokio::io::duplex(64 * 1024);
        let writer = tokio::spawn(async move {
            for i in 0..200_000u32 {
                let _ = tx
                    .write_all(format!("line {i} 0123456789abcdef\n").as_bytes())
                    .await;
            }
            let _ = tx.shutdown().await;
        });
        let (text, truncated) = read_capped(rx).await;
        writer.await.unwrap();
        assert!(truncated, "10MiB 必须触发截断");
        assert!(text.contains("output truncated"), "{text}");
        assert!(text.starts_with("line 0"), "头部必须保留: {}", &text[..40.min(text.len())]);
        assert!(text.contains("line 199999"), "尾部必须保留");
        // 标记行前后的接缝不能是半行
        assert!(!text.contains("\nline 199999 0123456789abcdef[ff-runner"), "{text}");
    }

    #[tokio::test]
    async fn read_capped_small_output_is_verbatim() {
        use tokio::io::AsyncWriteExt;
        let (mut tx, rx) = tokio::io::duplex(8 * 1024);
        let writer = tokio::spawn(async move {
            let _ = tx.write_all(b"hello\nworld\n").await;
            let _ = tx.shutdown().await;
        });
        let (text, truncated) = read_capped(rx).await;
        writer.await.unwrap();
        assert!(!truncated);
        assert_eq!(text, "hello\nworld\n");
    }

    use super::*;
    use std::time::Duration;

    /// 子进程必须**没有控制终端**：否则 `sudo`/`passwd` 读 `/dev/tty` 会被 SIGTTIN 停住。
    #[tokio::test]
    async fn child_runs_in_its_own_session_without_a_terminal() {
        let dir = std::env::temp_dir().join(format!("ff-runner-sess-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("dir");
        let spec = ShellSpec {
            command: "echo tty=$(ps -o tty= -p $$ | tr -d ' '); echo sid=$(ps -o sid= -p $$ | tr -d ' '); echo pid=$$"
                .to_string(),
            cwd: dir.clone(),
            timeout: Duration::from_secs(20),
        };
        let out = TokioRunner.run(&spec).await.expect("run");
        assert!(out.success(), "{out:?}");
        assert!(
            out.stdout.contains("tty=?"),
            "子进程不应有控制终端（否则 sudo 会被 SIGTTIN 停住）: {}",
            out.stdout
        );
        // 会话首进程 = 自己，这样 kill_group(pid) 的 -pid 才覆盖整棵子树。
        let sid = out
            .stdout
            .lines()
            .find_map(|l| l.strip_prefix("sid="))
            .expect("sid");
        let pid = out
            .stdout
            .lines()
            .find_map(|l| l.strip_prefix("pid="))
            .expect("pid");
        assert_eq!(sid, pid, "子进程必须是新会话的首进程");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// **不误杀**：短暂停住（< 看门狗阈值）后自己继续的命令必须正常完成。
    ///
    /// 看门狗要求**连续 3 个整秒**都读到 `T` 才动手，所以 `kill -STOP` + `kill -CONT`
    /// 这种一闪而过的暂停不会被判死。这条同时锁住"阈值不能退化成 1 次采样"。
    #[tokio::test]
    async fn briefly_stopped_child_is_not_killed() {
        let dir = std::env::temp_dir().join(format!("ff-runner-cont-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("dir");
        let spec = ShellSpec {
            // 必须由**外部**发 CONT：shell 自己停住之后，后面那行它自己执行不到。
            // 这正是 SIGTTIN 的真实形态 —— 停住只有外部能解，不判死就是真死锁。
            command: "( sleep 1; kill -CONT $$ ) & kill -STOP $$; sleep 2; echo alive".to_string(),
            cwd: dir.clone(),
            timeout: Duration::from_secs(30),
        };
        let out = TokioRunner.run(&spec).await.expect("run");
        assert!(!out.timed_out, "短暂停住不该被判超时: {out:?}");
        assert!(out.success(), "应当正常退出: {out:?}");
        assert!(out.stdout.contains("alive"), "命令必须跑完: {}", out.stdout);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 被停住（stopped）的子进程必须秒级判死，而不是等到 `timeout_s` 上限。
    ///
    /// 回归 2026-11-29 cpp-httplib R1：Builder 执行 `sudo apt-get` 后整个进程组进入
    /// T 态，`wait()` 永不返回，agent 挂到 5400s 上限，白等 8 分钟。
    #[tokio::test]
    async fn stopped_child_is_killed_instead_of_waiting_for_the_full_timeout() {
        let dir = std::env::temp_dir().join(format!("ff-runner-stop-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("dir");
        let spec = ShellSpec {
            // 自己停自己，模拟 SIGTTIN 那条路径。
            command: "kill -STOP $$; sleep 60".to_string(),
            cwd: dir.clone(),
            timeout: Duration::from_secs(120), // 远大于看门狗阈值
        };
        let started = std::time::Instant::now();
        let out = TokioRunner.run(&spec).await.expect("run");
        let took = started.elapsed();
        assert!(out.timed_out, "停住的子进程必须判超时: {out:?}");
        assert!(
            took < Duration::from_secs(30),
            "看门狗应在秒级生效，实际 {took:?}"
        );
        assert!(
            out.stderr.contains("stopped"),
            "stderr 必须留下可审计的原因: {}",
            out.stderr
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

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

/// 有界读取：保留前 `READ_CAP` 字节，其余**继续排空但丢弃**。
///
/// 2026-11-27 事故：目标库每包打印 `Warning:`，无界 `read_to_string` 会把 43 GB
/// 读进内存。命令输出的诊断价值集中在**开头**（编译错误、首个失败），所以保头。
const READ_CAP: usize = 8 * 1024 * 1024;

async fn read_capped<R: AsyncReadExt + Unpin>(mut pipe: R) -> (String, bool) {
    // **头 + 尾双端保留**：编译错误在开头，libFuzzer 的 `stat::` 汇总在末尾。
    // 只保头会把"日志洪泛"误判成"harness 没有最终统计"（gate 的 stats_present=false）。
    let half = READ_CAP / 2;
    let mut head: Vec<u8> = Vec::new();
    let mut tail: Vec<u8> = Vec::new();
    let mut dropped: u64 = 0;
    let mut chunk = vec![0u8; 64 * 1024];
    loop {
        match pipe.read(&mut chunk).await {
            Ok(0) => break,
            Ok(n) => {
                let room = half.saturating_sub(head.len());
                let take = room.min(n);
                head.extend_from_slice(&chunk[..take]);
                let rest = &chunk[take..n];
                if !rest.is_empty() {
                    dropped += rest.len() as u64;
                    tail.extend_from_slice(rest);
                    if tail.len() > half {
                        let cut = tail.len() - half;
                        tail.drain(..cut);
                    }
                }
            }
            Err(_) => break,
        }
    }
    if dropped == 0 {
        return (String::from_utf8_lossy(&head).into_owned(), false);
    }
    // **接缝行对齐**：头部回退到最后一个完整行、尾部前进到下一个完整行。
    // 半行帧（例如被腰斩的 `#0 0x… in foo /src/harness_000`）会污染
    // `asan_user_frames` 的归属判断。
    if let Some(pos) = head.iter().rposition(|b| *b == b'\n') {
        head.truncate(pos + 1);
    }
    if let Some(pos) = tail.iter().position(|b| *b == b'\n') {
        tail.drain(..=pos);
    }
    let mut text = String::from_utf8_lossy(&head).into_owned();
    text.push_str(&format!(
        "\n[ff-runner: output truncated, kept first {half} + last {half} bytes, dropped {dropped} bytes]\n"
    ));
    text.push_str(&String::from_utf8_lossy(&tail));
    (text, true)
}
