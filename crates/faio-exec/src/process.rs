//! 子进程的启动、超时与进程组回收。
//!
//! 这里是 faio-exec 里**唯一**直接调用 `tokio::process::Command` 的地方。
//!
//! # 为什么输出要落文件而不是管道
//!
//! 历史上用 PTY + 同步读，命令结束标记丢失会死锁。现在的策略是：
//! stdin 接 `/dev/null`，stdout/stderr 由调用方给出文件路径（直接重定向），
//! 父进程完全不读管道，因此不存在"管道写满 → 子进程阻塞 → 父进程等子进程"的死锁。
//!
//! # 超时语义
//!
//! 超时后：
//! 1. 对**整个进程组**发 `SIGTERM`（负 pid）；
//! 2. 最多等 [`TERM_GRACE`]（5 秒）；
//! 3. 仍未退出就对进程组发 `SIGKILL`；
//! 4. 最后 `wait()` 回收，保证不留僵尸。
//!
//! 结果类型固定为 [`faio_core::ProcessKind::TimedOut`]，即使进程随后是被信号杀死的。

use faio_core::logbudget::{LogCaps, LogStats};
use crate::logsink::LogSink;
use crate::tail::read_tail;
use faio_core::{CommandSpec, FaioError, ProcessKind, ProcessOutcome};
use std::path::Path;
use std::process::Stdio;
use std::time::{Duration, Instant};
use tokio::process::Command;

/// stderr 尾部最多保留的字节数：64 KiB。
pub const STDERR_TAIL_LIMIT: usize = 64 * 1024;

/// 超时后 TERM 到 KILL 的宽限期。
pub const TERM_GRACE: Duration = Duration::from_secs(5);

/// 执行一条命令并归一化成 [`ProcessOutcome`]。
///
/// * `stdout` / `stderr` 为 `Some(path)` 时直接追加重定向到文件；`None` 表示丢弃（`/dev/null`）。
/// * `spawn` 失败（二进制不存在、cwd 不存在、参数非法等）**不是** `Err`，而是
///   [`ProcessKind::SpawnFailed`] —— 它是对"我们自己的输入"的观察，调用方可以据此标
///   `TargetObservation::Infra`。
/// * 只有"连进程都托管不了"的情况（例如等待子进程时操作系统返回错误）才返回 `Err`。
pub async fn run_command(
    spec: &CommandSpec,
    stdout: Option<&Path>,
    stderr: Option<&Path>,
) -> Result<ProcessOutcome, FaioError> {
    let started = Instant::now();

    let mut command = Command::new(&spec.program);
    command
        .args(&spec.args)
        .current_dir(&spec.cwd)
        // 绝不让子进程继承父进程的 stdin：libFuzzer 不需要输入，继承反而可能被挂住。
        .stdin(Stdio::null())
        // 父进程 panic 时兜底杀掉子进程。
        .kill_on_drop(true);

    for (key, value) in &spec.env {
        command.env(key, value);
    }

    // **有界日志捕获**（2026-11-27 事故）：`FAIO_LOG_CAP=0` 时退回旧的直接落文件；
    // 默认走管道 + 排空线程，把落盘量钉在 LogCaps 内。见 `logsink` 模块文档。
    let caps = LogCaps::from_env();
    let mut sinks: Vec<LogSink> = Vec::new();
    match stdout {
        Some(path) => {
            if caps.enabled {
                command.stdout(Stdio::piped());
            } else {
                command.stdout(open_sink(path)?);
            }
        }
        None => {
            command.stdout(Stdio::null());
        }
    }
    match stderr {
        Some(path) => {
            if caps.enabled {
                command.stderr(Stdio::piped());
            } else {
                command.stderr(open_sink(path)?);
            }
        }
        None => {
            command.stderr(Stdio::null());
        }
    }

    #[cfg(unix)]
    {
        // pgid = 子进程 pid。这样超时可以一次性回收 cargo / sh / asan 拉起的整棵进程树。
        command.process_group(0);
    }

    let mut child = match command.spawn() {
        Ok(child) => child,
        Err(error) => {
            // cwd 不存在时 errno 同样是 ENOENT，但 `io::Error` 的文案只会点名 program。
            // 照原样抛出去就是一次误诊（tomlc99：setarch 在，报"找不到"）。把 cwd 的
            // 存在性一并写进 stderr_tail —— 这只是一句提示，不改变任何判定。
            let cwd_hint = if spec.cwd.is_dir() {
                String::new()
            } else {
                format!("（工作目录不存在：{}）", spec.cwd.display())
            };
            return Ok(ProcessOutcome {
                kind: ProcessKind::SpawnFailed,
                duration: started.elapsed(),
                stderr_tail: format!("spawn `{}` 失败: {error}{cwd_hint}", spec.program),
                log_stats: None,
            });
        }
    };

    // **spawn 之后立刻接管管道**：排空线程必须在 wait 之前开始，否则子进程写满
    // 64KiB 管道就会阻塞（表现为假超时）。
    if caps.enabled {
        if let (Some(path), Some(pipe)) = (stdout, child.stdout.take()) {
            match pipe_to_file(pipe) {
                Some(file) => sinks.push(LogSink::attach(file, path.to_path_buf(), caps.clone())),
                // dup 失败（EMFILE 等）：不能静默退化成"无日志运行"——子进程会因
                // SIGPIPE 死在首写，看起来像目标崩溃。返回 Infra 错误更诚实。
                None => {
                    return Err(FaioError::Process(
                        "日志管道 dup 失败（EMFILE？）：无法建立有界日志捕获".to_string(),
                    ))
                }
            }
        }
        if let (Some(path), Some(pipe)) = (stderr, child.stderr.take()) {
            match pipe_to_file(pipe) {
                Some(file) => sinks.push(LogSink::attach(file, path.to_path_buf(), caps.clone())),
                None => {
                    return Err(FaioError::Process(
                        "日志管道 dup 失败（EMFILE？）：无法建立有界日志捕获".to_string(),
                    ))
                }
            }
        }
    }

    // 先拿到 pid：spawn 之后、wait 之前有效，超时回收进程组要用它。
    let pid = child.id();

    let kind = match tokio::time::timeout(spec.timeout, child.wait()).await {
        Ok(Ok(status)) => classify(&status),
        Ok(Err(error)) => {
            return Err(FaioError::Process(format!(
                "wait `{}` 失败: {error}",
                spec.program
            )));
        }
        Err(_) => {
            match pid {
                Some(pid) => terminate_group(pid, &mut child).await,
                // Unix 上 spawn 成功必有 pid；这里只是防御性地避免依赖该不变量。
                None => {
                    let _ = child.kill().await;
                }
            }
            ProcessKind::TimedOut
        }
    };

    // **先记真实耗时**：finish 最多等 2×TERM_GRACE（10s），把它算进 fuzz 时长
    // 会让 exec/s 被系统性低估（ETR/方向判定跟着偏"没产出"）。
    let elapsed = started.elapsed();
    // 再收尾排空线程（有界等待）；必须等 head/tail 都落盘再读尾窗。
    let mut log_stats: Option<LogStats> = None;
    for sink in sinks {
        let stats = sink.finish(TERM_GRACE);
        // stderr 是最后一个 sink（push 顺序固定），它的账本最有用。
        log_stats = Some(stats);
    }

    let stderr_tail = match stderr {
        Some(path) => match read_tail(path, STDERR_TAIL_LIMIT) {
            Ok(text) => text,
            Err(error) => format!("<读取 stderr 失败: {error}>"),
        },
        None => String::new(),
    };

    Ok(ProcessOutcome {
        kind,
        duration: elapsed,
        stderr_tail,
        log_stats,
    })
}

/// 把 tokio 的 child pipe 转成可阻塞读的 `File`（排空线程用阻塞 read）。
///
/// tokio 的 `ChildStdout` 只实现 `AsyncRead`；这里取走裸 fd 再包成 `std::fs::File`，
/// 让排空线程保持"阻塞但不回压"的简单模型（不需要 tokio runtime）。
#[cfg(unix)]
fn pipe_to_file<P: std::os::unix::io::AsRawFd>(pipe: P) -> Option<std::fs::File> {
    use std::os::unix::io::FromRawFd;
    // tokio 的 ChildStd* 只实现 `AsRawFd`（不是 `IntoRawFd`）：dup 一份再让原对象
    // drop 掉自己的 fd，排空线程持有 dup 出来的独立副本。
    let fd = unsafe { libc::dup(pipe.as_raw_fd()) };
    drop(pipe);
    if fd < 0 {
        return None;
    }
    // **必须清掉 O_NONBLOCK**：tokio 把子进程的 stdout/stderr 设成非阻塞，阻塞线程
    // 用 `File::read` 读会立刻得到 EAGAIN —— 排空线程会误以为 EOF 直接退出，
    // 读端一关子进程下一次写就吃 SIGPIPE（实测：`sh -c 'echo x'` → Signaled(13)）。
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags >= 0 {
        unsafe {
            libc::fcntl(fd, libc::F_SETFL, flags & !libc::O_NONBLOCK);
        }
    }
    // SAFETY: fd 是刚 dup 出来的独立副本，`File` 独占它的生命周期。
    Some(unsafe { std::fs::File::from_raw_fd(fd) })
}

/// 打开（或创建）一个追加写文件并包装成子进程的 stdio。
///
/// 用追加模式是为了让"同一实例的 stdout/stderr 分文件、跨轮次复用"都不丢数据；
/// 每次 `write(2)` 走 `O_APPEND`，内核保证不覆盖。
fn open_sink(path: &Path) -> Result<Stdio, FaioError> {
    let file = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .map_err(|error| FaioError::io(path, error))?;
    Ok(Stdio::from(file))
}

/// 把退出状态分类成 `Exited` / `Signaled`。
fn classify(status: &std::process::ExitStatus) -> ProcessKind {
    if let Some(code) = status.code() {
        return ProcessKind::Exited(code);
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        if let Some(signal) = status.signal() {
            return ProcessKind::Signaled(signal);
        }
    }
    // 理论上不可达：既没有退出码也没有信号。
    ProcessKind::Exited(-1)
}

/// 超时回收：TERM 进程组 → 等 5 秒 → KILL 进程组 → wait 回收。
async fn terminate_group(pid: u32, child: &mut tokio::process::Child) {
    signal_group(pid, libc::SIGTERM);
    match tokio::time::timeout(TERM_GRACE, child.wait()).await {
        // 老老实实退出了，不需要 KILL。
        Ok(Ok(_)) => {}
        Ok(Err(_)) => {
            // wait 本身出错（极罕见）；补一刀 KILL，再尽力回收一次。
            signal_group(pid, libc::SIGKILL);
            let _ = child.wait().await;
        }
        Err(_) => {
            // 5 秒还没退，说明进程忽略了 TERM（或卡在不可中断睡眠）。
            signal_group(pid, libc::SIGKILL);
            let _ = child.wait().await;
        }
    }
}

/// 向进程组发信号。`pid` 必须是刚刚 spawn、尚未被 `wait` 回收的子进程 pid。
#[cfg(unix)]
/// 向**进程组**发 SIGKILL（安全封装，供 faio-cli 复用）。
///
/// 为什么必须走系统调用而不是外部 `kill` 工具：`kill -9 -<pid>` 交给 procps-ng 时，
/// `-<pid>` 会被解析成 pid 0，实际发出 `kill(0, SIGKILL)` = 杀调用者自己的整个进程组
/// —— faio-cli、包住它的 strace、bench 的 bash 会在同一毫秒一起消失
/// （2026-11-18 用 strace 抓到：`kill(0, SIGKILL)`，文件半行截断）。
#[cfg(unix)]
/// 读取 `/proc/<pid>/stat` 的进程状态字符（`R`/`S`/`D`/`T`/`Z`…）。
///
/// 只用于判定"子进程是不是被停住了"。第 3 个字段前面是 `(comm)`，而 comm 里
/// 可能含空格和括号（实测 `bash -lc "..."` 的 comm 就是可执行名或被裁剪的命令），
/// 所以必须从**最后一个 `)`** 之后开始切，不能按空格数位置。
pub fn proc_state(pid: u32) -> Option<char> {
    let text = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let idx = text.rfind(')')?;
    text[idx + 1..]
        .split_whitespace()
        .next()?
        .chars()
        .next()
}

/// 把子进程放进**新会话**（`setsid`）：它不再有控制终端。
///
/// 为什么必须这么做（2026-11-29 cpp-httplib R1 实测）：Builder agent 在无 TTY 的
/// 环境里执行 `sudo apt-get install ...`，sudo 去打开 `/dev/tty` 读密码时触发
/// SIGTTIN，整个进程组进入 **T（stopped）** 态；`kill_on_drop` 与超时只在
/// `wait()` 返回后才生效，而停住的进程永远不会返回 —— 于是 agent 的 bash 工具
/// 一直挂到它自己给的那个 `timeout_s` 上限（这次被传成 5400s），白卡 8 分钟，
/// 日志一行不动，看起来像"卡死"。
///
/// setsid 之后 sudo 打开 `/dev/tty` 会**立即失败**（`no tty present`），命令快速
/// 返回非零，agent 拿得到 observation 自己改方案。同时子进程成为新会话与新进程组
/// 的首进程，超时路径里的 [`kill_group`] 仍覆盖它的全部后代。
#[cfg(unix)]
pub fn detach_from_terminal(cmd: &mut std::process::Command) {
    use std::os::unix::process::CommandExt;
    // SAFETY: `pre_exec` 里只调用 async-signal-safe 的 setsid(2)，不做内存分配、
    // 不获取锁、不访问 Rust 运行时。
    unsafe {
        cmd.pre_exec(|| {
            if libc::setsid() == -1 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
}

pub fn kill_group(pid: u32) {
    signal_group(pid, libc::SIGKILL);
}

fn signal_group(pid: u32, signal: libc::c_int) {
    // SAFETY: `libc::kill` 只是系统调用，不涉及 Rust 侧内存安全。
    // 负 pid 表示"向该进程组发信号"；调用方保证 pid 来自本进程刚 spawn 的子进程，
    // 且此时尚未被 wait 回收（窗口期内 pid 不会被复用）。
    unsafe {
        libc::kill(-(pid as libc::pid_t), signal);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::TestDir;
    use std::path::PathBuf;
    use std::time::Instant;

    /// `proc_state` 必须能读到自己（`/proc/self/stat` 的 comm 里可能带空格）。
    #[test]
    fn proc_state_reads_own_state() {
        let st = super::proc_state(std::process::id()).expect("读自己状态");
        assert!(matches!(st, 'R' | 'S' | 'D'), "状态字符异常: {st}");
    }

    fn sh_spec(dir: &Path, script: &str, timeout_ms: u64) -> CommandSpec {
        CommandSpec::new("sh", dir)
            .arg("-c")
            .arg(script)
            .timeout(Duration::from_millis(timeout_ms))
    }

    #[tokio::test]
    async fn normal_exit_is_exited_zero() {
        let dir = TestDir::new("exit-zero");
        let log = dir.join("stderr.log");
        let spec = sh_spec(dir.path(), "echo ok >&2; exit 0", 10_000);

        let outcome = run_command(&spec, None, Some(&log)).await.unwrap();

        assert_eq!(outcome.kind, ProcessKind::Exited(0));
        assert!(outcome.success());
        assert!(!outcome.timed_out());
        assert!(outcome.stderr_tail.contains("ok"));
    }

    #[tokio::test]
    async fn non_zero_exit_keeps_code_and_stderr_tail() {
        let dir = TestDir::new("exit-seven");
        let log = dir.join("stderr.log");
        let spec = sh_spec(dir.path(), "echo boom >&2; exit 7", 10_000);

        let outcome = run_command(&spec, None, Some(&log)).await.unwrap();

        assert_eq!(outcome.kind, ProcessKind::Exited(7));
        assert!(!outcome.success());
        assert!(outcome.stderr_tail.contains("boom"));
    }

    #[tokio::test]
    async fn timeout_kills_and_reports_timed_out() {
        let dir = TestDir::new("timeout");
        let log = dir.join("stderr.log");
        let spec = sh_spec(dir.path(), "sleep 30", 300);

        let started = Instant::now();
        let outcome = run_command(&spec, None, Some(&log)).await.unwrap();

        assert!(outcome.timed_out());
        assert_eq!(outcome.kind, ProcessKind::TimedOut);
        // TERM 就该结束，不应拖到 5 秒后的 KILL。
        assert!(
            started.elapsed() < Duration::from_secs(8),
            "超时回收耗时异常: {:?}",
            started.elapsed()
        );
    }

    #[tokio::test]
    async fn timeout_reaps_grandchildren_in_process_group() {
        let dir = TestDir::new("pgroup");
        let log = dir.join("stderr.log");
        let pid_file: PathBuf = dir.join("child.pid");
        // `sleep 60 &` 是孙子进程；只有对进程组发信号才会一起死。
        let script = format!("sleep 60 & echo $! > '{}'; wait", pid_file.display());
        let spec = sh_spec(dir.path(), &script, 300);

        let outcome = run_command(&spec, None, Some(&log)).await.unwrap();
        assert!(outcome.timed_out());

        let pid = wait_for_pid_file(&pid_file).await;
        assert!(
            wait_until_dead(pid).await,
            "孙子进程 {pid} 仍存活：进程组没有被回收"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn signaled_child_is_reported_as_signal() {
        let dir = TestDir::new("signaled");
        let log = dir.join("stderr.log");
        // dash 的自杀式 kill：进程死于 SIGTERM，没有退出码。
        let spec = sh_spec(dir.path(), "kill -TERM $$", 10_000);

        let outcome = run_command(&spec, None, Some(&log)).await.unwrap();

        assert_eq!(outcome.kind, ProcessKind::Signaled(libc::SIGTERM));
        assert!(!outcome.success());
    }

    #[tokio::test]
    async fn stderr_tail_is_capped_at_64kb() {
        let dir = TestDir::new("tail-cap");
        let log = dir.join("stderr.log");
        // 3000 行 × 101 字节 ≈ 296 KiB，远超上限。
        let script = "i=0; while [ $i -lt 3000 ]; do \
                      printf '0123456789012345678901234567890123456789012345678901234567890123456789012345678901234567890123456789\\n' >&2; \
                      i=$((i+1)); done";
        let spec = sh_spec(dir.path(), script, 30_000);

        let outcome = run_command(&spec, None, Some(&log)).await.unwrap();

        assert!(outcome.stderr_tail.len() <= STDERR_TAIL_LIMIT);
        assert!(outcome.stderr_tail.len() > STDERR_TAIL_LIMIT - 200);
        assert!(outcome.stderr_tail.contains("0123456789"));
    }

    /// 历史事故的回归测试：输出必须直接落文件。
    ///
    /// 如果哪天有人改回用管道 + 不读，这个测试（8 MiB stdout + 1 MiB stderr）会挂死，
    /// 而不是悄悄通过。
    #[tokio::test]
    async fn large_output_does_not_deadlock() {
        let dir = TestDir::new("large-output");
        let stdout = dir.join("stdout.log");
        let stderr = dir.join("stderr.log");
        let spec = sh_spec(
            dir.path(),
            "head -c 8388608 /dev/zero; head -c 1048576 /dev/zero >&2; echo done >&2",
            30_000,
        );

        let outcome = run_command(&spec, Some(&stdout), Some(&stderr))
            .await
            .unwrap();

        assert_eq!(outcome.kind, ProcessKind::Exited(0));
        assert_eq!(
            std::fs::metadata(&stdout).unwrap().len(),
            8 * 1024 * 1024,
            "stdout 必须完整落盘"
        );
        assert!(outcome.stderr_tail.contains("done"));
    }

    #[tokio::test]
    async fn missing_binary_is_spawn_failed() {
        let dir = TestDir::new("spawn-fail");
        let log = dir.join("stderr.log");
        let spec = CommandSpec::new("/definitely/not/a/binary", dir.path())
            .timeout(Duration::from_millis(100));

        let outcome = run_command(&spec, None, Some(&log)).await.unwrap();

        assert_eq!(outcome.kind, ProcessKind::SpawnFailed);
        assert!(outcome.stderr_tail.contains("spawn"));
    }

    #[tokio::test]
    async fn missing_cwd_is_spawn_failed_and_names_the_directory() {
        // program 存在、cwd 不存在：errno 同样是 ENOENT。旧文案只说 program 找不到，
        // 2026-11-14 因此把一轮 tomlc99 误诊成"setarch 不存在"。
        let dir = TestDir::new("spawn-bad-cwd");
        let log = dir.join("stderr.log");
        let spec = CommandSpec::new("/bin/true", dir.path().join("no-such-dir"))
            .timeout(Duration::from_millis(100));

        let outcome = run_command(&spec, None, Some(&log)).await.unwrap();

        assert_eq!(outcome.kind, ProcessKind::SpawnFailed);
        assert!(
            outcome.stderr_tail.contains("工作目录不存在"),
            "stderr_tail 必须点名 cwd，否则误诊会重演：{}",
            outcome.stderr_tail
        );
    }

    #[tokio::test]
    async fn missing_binary_keeps_a_plain_spawn_failure() {
        // 反向锁：cwd 正常时不许加提示，免得把"二进制真的丢了"也归到目录上。
        let dir = TestDir::new("spawn-fail-plain");
        let log = dir.join("stderr.log");
        let spec = CommandSpec::new("/definitely/not/a/binary", dir.path())
            .timeout(Duration::from_millis(100));

        let outcome = run_command(&spec, None, Some(&log)).await.unwrap();

        assert_eq!(outcome.kind, ProcessKind::SpawnFailed);
        assert!(!outcome.stderr_tail.contains("工作目录不存在"));
    }

    async fn wait_for_pid_file(path: &Path) -> u32 {
        for _ in 0..100 {
            if let Ok(text) = std::fs::read_to_string(path) {
                if let Ok(pid) = text.trim().parse::<u32>() {
                    return pid;
                }
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        panic!("pid 文件一直没出现: {}", path.display());
    }

    async fn wait_until_dead(pid: u32) -> bool {
        for _ in 0..150 {
            match process_state(pid) {
                // 进程已消失，或已经是僵尸（等 init 回收）。都算"死了"。
                None | Some('Z') | Some('X') => return true,
                Some(_) => tokio::time::sleep(Duration::from_millis(20)).await,
            }
        }
        false
    }

    /// 读 `/proc/<pid>/stat` 的状态字段（R/S/D/Z/T 等）。
    fn process_state(pid: u32) -> Option<char> {
        let text = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
        // 格式: pid (comm) state ...，comm 里可能带空格和括号，所以从最后一个 ')' 之后取。
        let close = text.rfind(')')?;
        text[close + 1..].trim_start().chars().next()
    }
}

#[cfg(test)]
mod log_pipe_tests {
    use super::*;
    use faio_core::CommandSpec;

    fn tmpdir(tag: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("ff-pipe-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[tokio::test]
    async fn small_child_output_is_captured_through_pipes() {
        let dir = tmpdir("small");
        let out = dir.join("o.log");
        let err = dir.join("e.log");
        let spec = CommandSpec::new("sh", &dir)
            .arg("-c")
            .arg("echo hello-out; echo hello-err >&2; exit 0");
        let outcome = run_command(&spec, Some(&out), Some(&err)).await.unwrap();
        assert!(outcome.success(), "{:?}", outcome.kind);
        assert!(
            std::fs::read_to_string(&err).unwrap().contains("hello-err"),
            "stderr 必须被捕获: {:?}",
            std::fs::read_to_string(&err)
        );
        assert!(std::fs::read_to_string(&out).unwrap().contains("hello-out"));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
