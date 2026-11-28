//! `ff` — FUZZ-ALL-IN-ONE 命令行入口。
//!
//! 子命令：
//!
//! ```text
//! faio run     --crate <name> [--rounds N] [--fuzz-secs N] [--instances N] [--workdir PATH]
//! faio resume  [--workdir PATH]
//! faio status  [--workdir PATH]
//! faio agent-round --crate <name> --src <PATH> --out <PATH>   # LLM agent 跑一轮
//! ```
//!
//! `status` 真实读取落盘状态：`<workdir>/manifest.json` 与
//! `<workdir>/crates/<crate_id>/round-XXXX/progress.json`（faio-store 的 canonical
//! 布局，每轮一份 `RoundState`）；没有 run 时打印 `no run found`。
//!
//! `run` / `resume` 已接到 `faio_agents::entry` 的编排入口：参数解析、日志初始化、
//! 配置校验与非零退出码都是完整的；编排本体由集成层注入。
#![forbid(unsafe_code)]
#![cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)
)]

mod autoprofile;
mod campaign_cmd;
mod lang;
mod language;
mod campaign_driver;
mod campaign_runner;
mod coverage_cmd;
mod findings_cmd;
mod findings_report;
mod miri_cmd;
mod minimize_cmd;
mod guidance_cmd;
mod panic_cmd;
mod repair_cmd;
mod repair_runner;
mod replay_cmd;
mod triage_cmd;
mod guidance_prompt;
mod runner;
mod sink;
mod source_context;
mod variant;

use clap::{Args, Parser, Subcommand};
use faio_core::{
    layout, CrateId, FaioError, Limits, LlmConfig, RoundState, RunConfig, RunManifest,
    Stage, StageStatus,
};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use tracing_subscriber::EnvFilter;

/// run 目录下按 crate 分组子目录的目录名（faio-store canonical 布局）。
const CRATES_DIR: &str = "crates";

/// run 目录里记录目标 crate 路径的指针文件（供 `faio resume` 使用）。
const WORKSPACE_POINTER: &str = "workspace.txt";

#[derive(Debug, Parser)]
#[command(
    name = "faio",
    version,
    about = "FUZZ-ALL-IN-ONE：crate 入口选择 → harness 生成 → fuzz → 覆盖率闭环",
    propagate_version = true
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// 单目标、单轮、可无 LLM 的确定性端到端 run
    ///
    /// **职责边界**（2026-11-28 架构复核裁定）：`run` 负责"给定一个目标，零 LLM
    /// 也能把 harness→编译→fuzz→收证据跑一遍且产物可复现"；跨轮、guidance、
    /// 精英/方向账本、反造假门、confirmed 判定与证据链一律走 `faio campaign`。
    /// 两者共用 `LanguageAdapter` 这层注入点，不共用编排。
    Run(RunArgs),
    /// 从 workdir 的落盘状态续跑（幂等，已完成阶段不重做）
    Resume(WorkdirArgs),
    /// 打印 workdir 里的当前进度
    Status(WorkdirArgs),
    /// 用 Manager + 三个专家 agent（LLM 驱动）在真实 crate 上跑一轮
    AgentRound(AgentRoundArgs),
    /// K 路 campaign 并发（不花 LLM 钱，用于并发隔离与归因验收）
    CampaignSet(CampaignSetCliArgs),
    /// 六级覆盖档案：对已有 corpus 跑插桩 → llvm-cov export → profile/digest
    Coverage(CoverageCliArgs),
    /// 从六级摘要产出 K 条互不相同的 guidance，并做确定性验收
    Guidances(GuidancesCliArgs),
    /// 重新生成 panic 站点表并落盘（M5 triage 只读带 sha 的那份）
    PanicTable(PanicTableCliArgs),
    /// 把 crash_reports 变成 finding 账本（缺字段的进 near_misses）
    Findings(FindingsCliArgs),
    /// 用 cargo fuzz tmin 最小化 crash 输入，并要求最小化后三次重放一致
    Minimize(MinimizeCliArgs),
    /// 多轮驱动器：guidance 前递 + 分母冻结 + 每轮覆盖 + 断点续跑 + report.md
    Campaign(CampaignCliArgs),
    /// 生成给人看的漏洞报告（确定 / 疑似 两栏），写 <base>/findings-report.md
    Report(findings_report::ReportArgs),
    /// 对一个 crash artifact 做 3 次确定性重放并机械三分类
    Triage(TriageCliArgs),
    /// 在能跑的上一版 harness 上按 triage 报告打补丁，并做确定性验收
    Repair(RepairCliArgs),
    /// 已知 bug 重放：从 fix commit 的测试提取 seed，在修复前源码上重放 harness
    Replay(replay_cmd::ReplayCliArgs),
    /// Miri 语料回放（旁路检查器：找 ASan 看不见的 UB；不 fuzz）
    MiriReplay(miri_cmd::MiriReplayArgs),
}

/// `faio run` 的参数。
///
/// 作用域：**单目标、单轮、无 LLM 可跑**（拿不到凭据时用确定性模板/自动推断生成器）。
/// 需要多轮演化、guidance、方向账本或 confirmed 证据链时用 `faio campaign`。
#[derive(Debug, Args)]
struct RunArgs {
    /// 目标 crate 名称
    #[arg(long = "crate", value_name = "NAME")]
    crate_name: String,
    /// 演化轮次（>= 1）
    #[arg(long, value_name = "N", default_value_t = 3)]
    rounds: u32,
    /// 每轮每个 target 的 fuzz 秒数（> 0）
    #[arg(long = "fuzz-secs", value_name = "N", default_value_t = 60)]
    fuzz_secs: u64,
    /// 每个 target 起几个 fuzz 实例（>= 1）
    #[arg(long, value_name = "N", default_value_t = 3)]
    instances: u16,
    /// run 目录（manifest.json 所在目录）
    #[arg(long, value_name = "PATH", default_value = ".")]
    workdir: PathBuf,
}

/// `faio agent-round` 的参数。
#[derive(Debug, Args)]
struct AgentRoundArgs {
    /// 目标 crate 名称
    #[arg(long = "crate", value_name = "NAME")]
    crate_name: String,
    /// 目标语言：rust（默认）或 c。C 走 clang + libFuzzer + ASan。
    #[arg(long, value_name = "LANG", default_value = "rust")]
    lang: String,
    /// crate 源码树（只读）
    #[arg(long, value_name = "PATH")]
    src: PathBuf,
    /// 产物目录（agent 的 $OUTPUT）
    #[arg(long, value_name = "PATH")]
    out: PathBuf,
    /// 每个 campaign 每片的秒数
    #[arg(long = "fuzz-secs", value_name = "N", default_value_t = 20)]
    fuzz_secs: u64,
    /// 每路跑几片（片间共享该路自己的 corpus）
    #[arg(long, value_name = "N", default_value_t = 3)]
    slices: u32,
    /// 本轮并行几路（硬上限 12）
    #[arg(long = "k", value_name = "N", default_value_t = 8)]
    k: u32,
    /// 单个专家 agent 的最大轮次
    #[arg(long = "agent-epochs", value_name = "N", default_value_t = 40)]
    agent_epochs: u32,
    /// Manager 的最大轮次
    #[arg(long = "manager-epochs", value_name = "N", default_value_t = 12)]
    manager_epochs: u32,
    /// 一轮的 token 硬上限（到线显式停止，不静默降 K）
    #[arg(long = "max-round-tokens", value_name = "N", default_value_t = 1_500_000)]
    max_round_tokens: u64,
    /// 父进程 PID：父进程消失时本进程自杀。
    ///
    /// `faio campaign` 会把自己复制到 `<base>/.run/faio` 再起 `agent-round`，
    /// 于是**外部 kill 掉 campaign 的 PID 杀不到这个孩子**（实测 2026-11-28：
    /// 只杀了 wrapper，agent-round 又跑了 76 分钟、783 个 epoch）。
    /// 子进程自己盯父 PID，父没了就退出，不依赖调用方按进程组清理。
    #[arg(long = "parent-pid", value_name = "PID")]
    parent_pid: Option<u32>,
}

/// `faio repair` 的参数。
#[derive(Debug, Args)]
struct RepairCliArgs {
    /// 产物目录（读 crash_reports/、harnesses/，写验收报告）
    #[arg(long, value_name = "PATH")]
    out: PathBuf,
    /// crate 源码树
    #[arg(long, value_name = "PATH")]
    src: PathBuf,
    /// harness 编号
    #[arg(long, value_name = "ID")]
    harness: String,
    /// 崩溃输入（验证修好后不再崩）
    #[arg(long = "crash-input", value_name = "PATH")]
    crash_input: Option<PathBuf>,
    /// 修完后跑一次 campaign 的秒数；0 表示不跑
    #[arg(long = "campaign-secs", value_name = "N", default_value_t = 10)]
    campaign_secs: u64,
    #[arg(long = "agent-epochs", value_name = "N", default_value_t = 18)]
    agent_epochs: u32,
    #[arg(long = "max-tokens", value_name = "N", default_value_t = 260_000)]
    max_tokens: u64,
    /// 只复验现有产物，不再调 LLM
    #[arg(long = "verify-only", default_value_t = false)]
    verify_only: bool,
}

/// `faio findings` 的参数。
#[derive(Debug, Args)]
struct FindingsCliArgs {
    /// 产物目录（读 crash_reports/、harnesses/、fuzzers/*/binary.json）
    #[arg(long, value_name = "PATH")]
    out: PathBuf,
    /// crate 源码树（把锚点 file:line 反查成函数名）
    #[arg(long, value_name = "PATH")]
    src: Option<PathBuf>,
    /// 注入靶子：账本记为 confirmed-injected（与真 crate 分开计数）
    #[arg(long, default_value_t = false)]
    injected: bool,
    /// crate 名
    #[arg(long = "crate", value_name = "NAME")]
    crate_name: Option<String>,
    /// crate 版本（不能叫 --version：clap 会吃掉它打印程序版本）
    #[arg(long = "crate-version", value_name = "SEMVER")]
    crate_version: Option<String>,
    /// 源码 commit（缺省尝试从 out 往上读 .git）
    #[arg(long, value_name = "SHA")]
    commit: Option<String>,
    /// 只做账本去重：按归一化 crash signature 折叠重复 confirmed（幂等）
    #[arg(long, default_value_t = false)]
    dedupe: bool,
}

/// `faio campaign` 的参数（产品主入口）。
#[derive(Debug, Args)]
struct CampaignCliArgs {
    /// 目标 crate 名称
    #[arg(long = "crate", value_name = "NAME")]
    crate_name: String,
    /// 目标语言：rust（默认）或 c。C 走 clang + libFuzzer + ASan。
    #[arg(long, value_name = "LANG", default_value = "rust")]
    lang: String,
    /// crate 源码树（只读）
    #[arg(long, value_name = "PATH")]
    src: PathBuf,
    /// 运行根目录（每轮 r1..rN 建在下面；重复运行即断点续跑）
    #[arg(long, value_name = "PATH")]
    base: PathBuf,
    /// 总时长（秒）：不设则无限进化，直到手动停止；设了则按 --fuzz-secs 自动算轮数
    #[arg(long = "total-secs", value_name = "N", value_parser = clap::value_parser!(u64).range(1..))]
    total_secs: Option<u64>,
    /// 预设：smoke（验管道：60s/轮、1 片，挖不到洞）或 campaign（真跑）
    ///
    /// **必须显式指定**（2026-11-24 起不再隐式按 smoke 跑）。
    /// 两档的默认值均为 k=4、token 不设上限；campaign 的 fuzz 预算按"墙钟约 2 小时"反推。
    #[arg(long, value_name = "NAME")]
    preset: Option<String>,
    #[arg(long, value_name = "N", value_parser = clap::value_parser!(u32).range(1..=12))]
    k: Option<u32>,
    #[arg(long = "fuzz-secs", value_name = "N", value_parser = clap::value_parser!(u64).range(1..))]
    fuzz_secs: Option<u64>,
    /// 每层切成几片（片间判 plateau，可提前停）。
    ///
    /// 默认 **4**：≥2 片才有判定资格、2 片结构上判不出饱和、3 片等于跑满，
    /// 4 片才能在第 3 片结束时提前停。
    #[arg(long = "slices", value_name = "N", value_parser = clap::value_parser!(u32).range(1..=64))]
    slices: Option<u32>,
    #[arg(long = "agent-epochs", value_name = "N")]
    agent_epochs: Option<u32>,
    #[arg(long = "manager-epochs", value_name = "N")]
    manager_epochs: Option<u32>,
    /// 一轮的 token 上限；**0 = 不设上限**
    #[arg(long = "max-round-tokens", value_name = "N", value_parser = clap::value_parser!(u64).range(0..))]
    max_round_tokens: Option<u64>,
    /// crate 版本（写进 findings 账本）
    #[arg(long = "crate-version", value_name = "SEMVER")]
    crate_version: Option<String>,
    /// 显式 provenance（缺省用目标源码树的 sha256；git HEAD 只作补充）
    #[arg(long, value_name = "SHA")]
    commit: Option<String>,
    /// 跨轮总预算（tokens）；用尽后显式停止并写 report
    #[arg(long = "total-budget", value_name = "N", value_parser = clap::value_parser!(u64).range(1..))]
    total_budget: Option<u64>,
}

/// `faio minimize` 的参数。
#[derive(Debug, Args)]
struct MinimizeCliArgs {
    /// 产物目录（写 crash_reports/harness_<id>.min）
    #[arg(long, value_name = "PATH")]
    out: PathBuf,
    /// crate 源码树（cargo fuzz tmin 在这里跑）
    #[arg(long, value_name = "PATH")]
    src: PathBuf,
    /// harness 编号
    #[arg(long, value_name = "ID")]
    harness: String,
    /// 原始 crash 输入
    #[arg(long, value_name = "PATH")]
    input: PathBuf,
}

/// `faio triage` 的参数。
#[derive(Debug, Args)]
struct TriageCliArgs {
    /// 产物目录（读 panic_sites.meta.md，写 crash_reports/）
    #[arg(long, value_name = "PATH")]
    out: PathBuf,
    /// crate 源码树（重建 panic 表）
    #[arg(long, value_name = "PATH")]
    src: PathBuf,
    /// harness 编号
    #[arg(long, value_name = "ID")]
    harness: String,
    /// crash artifact 路径
    #[arg(long, value_name = "PATH")]
    artifact: PathBuf,
    /// 产生该 artifact 的二进制
    #[arg(long, value_name = "PATH")]
    binary: PathBuf,
    /// panic 位置（file:line:col），从 attribution/日志抄
    #[arg(long = "panic-at", value_name = "F:L:C")]
    panic_at: Option<String>,
}

/// `faio panic-table` 的参数。
#[derive(Debug, Args)]
struct PanicTableCliArgs {
    /// crate 源码树
    #[arg(long, value_name = "PATH")]
    src: PathBuf,
    /// 产物目录（写 panic_sites.md）
    #[arg(long, value_name = "PATH")]
    out: PathBuf,
}

/// `faio guidances` 的参数。
#[derive(Debug, Args)]
struct GuidancesCliArgs {
    /// crate 源码树
    #[arg(long, value_name = "PATH")]
    src: PathBuf,
    /// 产物目录（内含 fuzzers/fuzzer_<id>/coverage/digest.md）
    #[arg(long, value_name = "PATH")]
    out: PathBuf,
    /// 基于哪个 harness 的覆盖摘要；省略则取第一个有 coverage 的
    #[arg(long, value_name = "ID")]
    harness: Option<String>,
    /// 产出几份 guidance
    #[arg(long, value_name = "N", default_value_t = 8)]
    k: u32,
    #[arg(long = "agent-epochs", value_name = "N", default_value_t = 20)]
    agent_epochs: u32,
    #[arg(long = "max-tokens", value_name = "N", default_value_t = 220_000)]
    max_tokens: u64,
    /// 只复验已有 guidance 文件，不调用 LLM
    #[arg(long = "validate-only", default_value_t = false)]
    validate_only: bool,
    /// 只重跑这些 slot（逗号分隔，1 起）
    #[arg(long = "only-slots", value_name = "1,2")]
    only_slots: Option<String>,
    /// 只打印分组计划（不调用 LLM）
    #[arg(long = "print-plan", default_value_t = false)]
    print_plan: bool,
}

/// `faio coverage` 的参数。
#[derive(Debug, Args)]
struct CoverageCliArgs {
    /// 目标语言：rust（默认）或 c。
    #[arg(long, value_name = "LANG", default_value = "rust")]
    lang: String,
    /// crate 源码树
    #[arg(long, value_name = "PATH")]
    src: PathBuf,
    /// 产物目录（内含 fuzzers/fuzzer_<id>/corpus）
    #[arg(long, value_name = "PATH")]
    out: PathBuf,
    /// 只分析某个 harness 编号；省略表示全部
    #[arg(long, value_name = "ID")]
    harness: Option<String>,
    /// 复用已冻结的 crate 级分母（跨轮不变）
    #[arg(long, value_name = "PATH")]
    denominator: Option<PathBuf>,
}

/// `faio campaign-set` 的参数。
#[derive(Debug, Args)]
struct CampaignSetCliArgs {
    /// crate 源码树（只读）
    #[arg(long, value_name = "PATH")]
    src: PathBuf,
    /// 产物目录（内含 harnesses/）
    #[arg(long, value_name = "PATH")]
    out: PathBuf,
    /// 每路跑几片
    #[arg(long, value_name = "N", default_value_t = 3)]
    slices: u32,
    /// 每片多少秒
    #[arg(long = "slice-secs", value_name = "N", default_value_t = 20)]
    slice_secs: u64,
    /// 可选字典
    #[arg(long, value_name = "PATH")]
    dictionary: Option<PathBuf>,
    /// 可选基础语料（每路复制一份快照）
    #[arg(long = "base-corpus", value_name = "PATH")]
    base_corpus: Option<PathBuf>,
    /// 目标语言：rust（默认）/ c
    #[arg(long, value_name = "LANG", default_value = "rust")]
    lang: String,
}

/// `faio resume` / `faio status` 共用的参数。
#[derive(Debug, Args)]
struct WorkdirArgs {
    /// run 目录（manifest.json 所在目录）
    #[arg(long, value_name = "PATH", default_value = ".")]
    workdir: PathBuf,
}

#[tokio::main]
async fn main() -> ExitCode {
    init_tracing();
    let cli = Cli::parse();
    let result = match cli.command {
        Command::Run(args) => run_command(args).await,
        Command::Resume(args) => {
            tracing::info!(workdir = %args.workdir.display(), "resume");
            resume_command(args).await
        }
        Command::Status(args) => {
            println!("{}", collect_status(&args.workdir).render());
            Ok(())
        }
        Command::AgentRound(args) => agent_round_command(args).await,
        Command::Guidances(args) => guidances_command(args).await,
        Command::PanicTable(args) => panic_cmd::run(&args.src, &args.out),
        Command::Campaign(args) => campaign_command(args).await,
        Command::Report(args) => findings_report::run(args),
        Command::Minimize(args) => minimize_cmd::run(minimize_cmd::MinimizeArgs {
            out: args.out,
            src: args.src,
            harness: args.harness,
            input: args.input,
        })
        .await,
        Command::Findings(args) => {
            if args.dedupe {
                findings_cmd::run_dedupe(&args.out)
            } else {
                findings_cmd::run(findings_cmd::FindingsArgs {
                    out: args.out,
                    src: args.src,
                    injected: args.injected,
                    crate_name: args.crate_name,
                    crate_version: args.crate_version,
                    commit: args.commit,
                })
            }
        }
        Command::MiriReplay(args) => miri_cmd::run(args),
        Command::Repair(args) => repair_command(args).await,
        Command::Replay(args) => replay_cmd::run(args).await,
        Command::Triage(args) => {
            triage_cmd::run(
                triage_cmd::TriageArgs {
                    out: args.out,
                    src: args.src,
                    harness: args.harness,
                    artifact: args.artifact,
                    binary: args.binary,
                    panic_at: args.panic_at,
                },
                &runner::TokioRunner,
            )
            .await
        }
        Command::Coverage(args) => {
            let runner = runner::TokioRunner;
            coverage_cmd::run(
                coverage_cmd::CoverageArgs {
                lang: args.lang.clone(),
                    src: args.src,
                    out: args.out,
                    harness: args.harness,
                    denominator: args.denominator,
                },
                &runner,
            )
            .await
        }
        Command::CampaignSet(args) => {
            campaign_cmd::run(campaign_cmd::CampaignSetArgs {
                src: args.src,
                out: args.out,
                slices: args.slices,
                slice_secs: args.slice_secs,
                lang: args.lang,
                dictionary: args.dictionary,
                base_corpus: args.base_corpus,
            })
            .await
        }
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            // 错误走 stderr（日志），退出码非零；stdout 留给 status 等正常输出。
            tracing::error!(%error, "faio: command failed");
            // **3 = 需要人**（环境被宿主权限挡住），与"代码/目标失败"的 1 分开：
            // 脚本据此决定"去修机器"还是"去改代码"。见 `FaioError::EnvBlocked`。
            match &error {
                FaioError::EnvBlocked { .. } => ExitCode::from(3),
                _ => ExitCode::from(1),
            }
        }
    }
}


/// 解析 `--preset`。**必须显式指定**，不再静默按 smoke 跑。
///
/// 为什么去掉兜底（2026-11-24）：`smoke` 是 `k=8, fuzz_secs=60` 且 `--slices` 默认 1
/// → 每轮只有 1 片 → plateau 判据恒为 `Insufficient("切片不足2片")`。
/// 也就是说"不写 --preset"跑的是一个**结构性无法收敛**的档位，却看起来像默认配置。
/// 默认值在 2026-11-07 引入时还没有 slices 概念（11-20 才加），当时无害；现在会误导。
fn resolve_preset(name: Option<&str>) -> Result<(u32, u64, u32, u32, u64), FaioError> {
    match name {
        Some(n) => campaign_driver::preset(n)
            .ok_or_else(|| FaioError::config(format!("未知 preset: {n}（可选 smoke / campaign）"))),
        None => Err(FaioError::config(
            "必须显式指定 --preset：smoke（验管道：60s/轮、1 片，挖不到洞）\
             或 campaign（真跑：默认 k=4、fuzz 墙钟约 2 小时、token 不设上限；\
             已默认 4 片，可提前收敛）。不再隐式按 smoke 跑，因为它结构性无法收敛。",
        )),
    }
}

/// 锁文件里记录的 pid 是否还活着，**且**活着的是本工具（防 pid 重用）。
///
/// 只判 pid 活性不够（2026-11-23 实测）：WSL 重启后 pid 会被重用，锁里残留的
/// `pid=20` 可能正好是内核线程 → /proc/20 存在 → 永远判"有进程在跑"，于是崩溃过的
/// base 再也起不来。除活性外还要核对那个 pid 到底是不是本工具 —— 名字族见
/// `faio_core::process_name`（只认当前名字，不认改名前的旧名）。
fn lock_owner_alive(lock: &std::path::Path) -> bool {
    let Some(pid) = std::fs::read_to_string(lock).ok().and_then(|s| {
        s.trim()
            .strip_prefix("pid=")
            .and_then(|p| p.parse::<u32>().ok())
    }) else {
        return false;
    };
    let proc_dir = format!("/proc/{pid}");
    if !std::path::Path::new(&proc_dir).exists() {
        return false;
    }
    let comm = std::fs::read_to_string(format!("{proc_dir}/comm")).unwrap_or_default();
    let cmd = std::fs::read_to_string(format!("{proc_dir}/cmdline")).unwrap_or_default();
    if faio_core::process_name::exe_name_is_ours(&comm)
        || faio_core::process_name::cmdline_is_ours(&cmd)
    {
        return true;
    }
    // **inode 身份兜底**：二进制被改名/做软链后 `comm` 不再是 `faio`，只靠名字会把
    // 自己活着的锁判成陈旧锁（第二个进程进同一 base → 并发写）。`/proc/<pid>/exe`
    // 会被内核解析到真实文件，与 `current_exe()` 的 (dev, ino) 比一次即可。
    // 为什么放兜底而不是替代名字：重新 `cargo build` 后 inode 会变，但 `comm` 仍是
    // `faio`——两个判据互补。
    same_executable_as_me(pid).unwrap_or(false)
}

/// `/proc/<pid>/exe` 与当前进程的可执行文件是否同一个文件（dev+ino）。
fn same_executable_as_me(pid: u32) -> Option<bool> {
    use std::os::unix::fs::MetadataExt;
    let theirs = std::fs::metadata(format!("/proc/{pid}/exe")).ok()?;
    let mine = std::fs::metadata(std::env::current_exe().ok()?).ok()?;
    Some(theirs.dev() == mine.dev() && theirs.ino() == mine.ino())
}

/// `faio campaign`：多轮驱动器（产品主入口）。
async fn campaign_command(args: CampaignCliArgs) -> Result<(), FaioError> {
    let preset = resolve_preset(args.preset.as_deref())?;
    if !args.src.is_dir() {
        return Err(FaioError::config(format!(
            "源码树不存在：{}",
            args.src.display()
        )));
    }
    let (pk, pfs, pae, pme, pbudget) = preset;
    let base = args.base.clone();
    // **同一个 --out 禁止并发**：两个 CLI 同时跑一个 run root 会互相覆盖
    // gate/*.json、seeds/accepted.json、corpus_shared/ —— 这些共享文件没有版本号，
    // 后启动的进程会让先启动进程的 gate_key 快照静默失效，
    // 表现为 verify_plan 全拒 + SpawnFailed + measured=0（2026-11-18 某 C/C++ 媒体库 实测）。
    {
        let lock = base.join(".faio.lock");
        let mut acquired = false;
        if let Ok(mut f) = std::fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&lock)
        {
            use std::io::Write as _;
            let _ = writeln!(f, "pid={}", std::process::id());
            acquired = true;
        }
        if !acquired {
            if lock_owner_alive(&lock) {
                return Err(FaioError::config(format!(
                    "同一个 --out 已有进程在跑（{}）。并发跑同一 run root 会互相覆盖 \
                     gate/seeds/corpus，导致轮次静默失败。先停掉那个进程，或换个 --base。",
                    lock.display()
                )));
            }
            let _ = std::fs::write(&lock, format!("pid={}", std::process::id()));
            tracing::warn!("清理残留的 .faio.lock（上一个进程已不在）");
        }
    }
    let res = campaign_driver::run(campaign_driver::CampaignArgs {
        crate_name: args.crate_name,
        lang: args.lang,
        src: args.src,
        base: args.base,
        k: args.k.unwrap_or(pk),
        fuzz_secs: args.fuzz_secs.unwrap_or(pfs),
        // **默认 4 片**（2026-11-24）：`--slices 1` 时 `judge_plateau` 第一步就
        // `Insufficient("切片不足2片")`；`2` 片更糟（尾窗=全部片，λ_tail≡λ_mean，
        // 结构上永远判不出饱和）；`3` 片要到最后一片结束才能判 = 没有提前停。
        // 4 片是"能提前收敛"的最小值（第 3 片结束即可判停）。
        slices: args.slices.unwrap_or(4),
        agent_epochs: args.agent_epochs.unwrap_or(pae),
        manager_epochs: args.manager_epochs.unwrap_or(pme),
        max_round_tokens: args.max_round_tokens.unwrap_or(pbudget),
        crate_version: args.crate_version,
        commit: args.commit,
        total_budget: args.total_budget,
        total_secs: args.total_secs,
    })
    .await;
    // 收尾产物：给人看的漏洞报告（确定/疑似两栏）。失败只 warn，不改 campaign 结果。
    if let Err(e) = findings_report::run(findings_report::ReportArgs { base: base.clone() }) {
        tracing::warn!(error = %e, "findings-report 生成失败（campaign 结果不受影响）");
    }
    res
}

/// 日志初始化：默认 info，可用 `RUST_LOG` 覆盖；输出到 stderr 以免污染 status。

/// 无依赖的**非阻塞 stderr writer**。
///
/// `tracing_subscriber::fmt().with_writer(std::io::stderr)` 是同步写：stderr 被堵
/// （无人 drain 的管道 / 慢终端 / 满盘）时，调用线程卡在 `write(2)`，而它此时**持着
/// stderr 的 ReentrantLock**，其它线程全部 park 在同一个 futex 上。
/// 现场就是「0% CPU + futex_wait + 心跳还在 + 日志彻底停」。
///
/// 这里改成：调用线程只把字节丢进有界队列（队列满就丢日志，绝不阻塞），
/// 由一条后台线程负责真正写 stderr。
struct NonBlockingStderr {
    tx: std::sync::mpsc::SyncSender<Vec<u8>>,
}

impl NonBlockingStderr {
    fn new() -> Self {
        let (tx, rx) = std::sync::mpsc::sync_channel::<Vec<u8>>(8192);
        std::thread::Builder::new()
            .name("log-writer".into())
            .spawn(move || {
                use std::io::Write;
                let mut err = std::io::stderr();
                while let Ok(bytes) = rx.recv() {
                    // 写失败（EPIPE 等）就丢弃：日志不能再把进程拖死。
                    let _ = err.write_all(&bytes);
                }
            })
            .ok();
        Self { tx }
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for NonBlockingStderr {
    type Writer = NonBlockingStderrGuard;

    fn make_writer(&'a self) -> Self::Writer {
        NonBlockingStderrGuard {
            tx: self.tx.clone(),
            buf: Vec::new(),
        }
    }
}

struct NonBlockingStderrGuard {
    tx: std::sync::mpsc::SyncSender<Vec<u8>>,
    buf: Vec<u8>,
}

impl std::io::Write for NonBlockingStderrGuard {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.buf.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        if !self.buf.is_empty() {
            // try_send：队列满就丢这一行，绝不阻塞调用线程。
            let _ = self.tx.try_send(std::mem::take(&mut self.buf));
        }
        Ok(())
    }
}

impl Drop for NonBlockingStderrGuard {
    fn drop(&mut self) {
        use std::io::Write;
        let _ = std::io::Write::flush(self);
    }
}

fn init_tracing() {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(NonBlockingStderr::new())
        .with_target(false)
        .try_init();
}


/// 从环境变量装配 LLM 客户端；缺任何一项就返回 None（回退确定性路径）。
///
/// 需要的变量：
/// - API key: `FAIO_LLM_API_KEY` → `OPENAI_API_KEY`
/// - 端点:   `FAIO_LLM_BASE_URL` → `OPENAI_BASE_URL`
/// - 模型:   `FAIO_LLM_MODEL` → `OPENAI_MODEL`
fn llm_client_from_env() -> Option<crate::lang::rust::llm_generator::Client> {
    fn pick(names: &[&str]) -> Option<String> {
        names.iter().find_map(|name| {
            std::env::var(name)
                .ok()
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty())
        })
    }
    let base_url = pick(&faio_llm::BASE_URL_ENV_VARS)?;
    let model = pick(&faio_llm::MODEL_ENV_VARS)?;
    let mut config = LlmConfig {
        base_url,
        model,
        ..LlmConfig::default()
    };
    config.max_tokens = 2048;
    match faio_llm::OpenAiLlmClient::from_env(config) {
        Ok(client) => Some(crate::lang::rust::llm_generator::Client::Real(client)),
        Err(error) => {
            tracing::warn!(%error, "LLM 客户端初始化失败，回退确定性路径");
            None
        }
    }
}

/// 从环境变量取配置；缺了就**报错**，绝不静默回退到确定性路径。
///
/// 按顺序尝试多个名字（名单见 `faio_llm::BASE_URL_ENV_VARS` / `MODEL_ENV_VARS`）。
fn require_env(names: &[&str]) -> Result<String, FaioError> {
    names
        .iter()
        .find_map(|name| {
            std::env::var(name)
                .ok()
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty())
        })
        .ok_or_else(|| {
            FaioError::Llm(format!(
                "缺少 {}：agent 模式必须接真实模型，不允许回退到确定性路径",
                names.join(" / ")
            ))
        })
}

/// `faio repair`：需要真实 LLM。
async fn repair_command(args: RepairCliArgs) -> Result<(), FaioError> {
    if args.verify_only {
        // 纯复验：不需要凭据，也不会调模型
        let llm: std::sync::Arc<dyn faio_agents::session::ToolLlm> =
            std::sync::Arc::new(faio_llm::OpenAiLlmClient::new(
                faio_core::LlmConfig {
                    base_url: "http://127.0.0.1:9".to_string(),
                    model: "unused".to_string(),
                    ..faio_core::LlmConfig::default()
                },
                "unused",
            )?);
        return repair_cmd::run(
            repair_cmd::RepairArgs {
                out: args.out,
                src: args.src,
                harness: args.harness,
                agent_epochs: args.agent_epochs,
                max_tokens: args.max_tokens,
                crash_input: args.crash_input,
                campaign_secs: args.campaign_secs,
                verify_only: true,
            },
            llm,
        )
        .await;
    }
    let base_url = require_env(&faio_llm::BASE_URL_ENV_VARS)?;
    let model = require_env(&faio_llm::MODEL_ENV_VARS)?;
    let mut config = LlmConfig {
        base_url,
        model,
        ..LlmConfig::default()
    };
    // 16384：写 4–6KB 的 harness 时，4096 会把 tool_calls 的 arguments 截断成非法 JSON
    config.max_tokens = 16384;
    config.temperature = 0.4;
    let client = faio_llm::OpenAiLlmClient::from_env(config)?;
    let llm: std::sync::Arc<dyn faio_agents::session::ToolLlm> = std::sync::Arc::new(client);
    repair_cmd::run(
        repair_cmd::RepairArgs {
            out: args.out,
            src: args.src,
            harness: args.harness,
            agent_epochs: args.agent_epochs,
            max_tokens: args.max_tokens,
            crash_input: args.crash_input,
            campaign_secs: args.campaign_secs,
            verify_only: args.verify_only,
        },
        llm,
    )
    .await
}

/// `faio guidances`：需要真实 LLM，缺凭据直接报错。
async fn guidances_command(args: GuidancesCliArgs) -> Result<(), FaioError> {
    let guidance_args = guidance_cmd::GuidanceArgs {
        src: args.src,
        out: args.out,
        harness: args.harness,
        k: args.k,
        agent_epochs: args.agent_epochs,
        max_tokens: args.max_tokens,
        validate_only: args.validate_only,
        print_plan: args.print_plan,
        only_slots: args
            .only_slots
            .as_deref()
            .map(|s| s.split(',').filter_map(|x| x.trim().parse().ok()).collect())
            .unwrap_or_default(),
    };
    if args.print_plan {
        return guidance_cmd::print_plan(guidance_args);
    }
    if args.validate_only {
        return guidance_cmd::validate_only(guidance_args);
    }
    let base_url = require_env(&faio_llm::BASE_URL_ENV_VARS)?;
    let model = require_env(&faio_llm::MODEL_ENV_VARS)?;
    let mut config = LlmConfig {
        base_url,
        model,
        ..LlmConfig::default()
    };
    // 16384：写 4–6KB 的 harness 时，4096 会把 tool_calls 的 arguments 截断成非法 JSON
    config.max_tokens = 16384;
    config.temperature = 0.5;
    let client = faio_llm::OpenAiLlmClient::from_env(config)?;
    let llm: std::sync::Arc<dyn faio_agents::session::ToolLlm> = std::sync::Arc::new(client);
    guidance_cmd::run(guidance_args, llm).await
}

/// `faio agent-round`：Manager + Harness/Executor/Coverage 三个 agent 跑一轮。
/// 父进程还活着吗（Linux：看 `/proc/<pid>`）。
///
/// 不看 PID 是否被复用：campaign 的父进程是短命 wrapper，被 kill 后进程表里
/// 几乎不会在同一时刻分配给同号新进程，误判窗口可以忽略。
#[cfg(target_os = "linux")]
fn parent_alive(pid: u32) -> bool {
    std::path::Path::new(&format!("/proc/{pid}")).exists()
}

#[cfg(not(target_os = "linux"))]
fn parent_alive(_pid: u32) -> bool {
    true
}

/// 父进程消失就退出（`--parent-pid` 给了才启用）。
///
/// 为什么不用 `kill_on_drop` / 进程组：`kill_on_drop` 只在**父进程正常返回**时生效，
/// 被 `SIGKILL` 时 Drop 不会跑；进程组是父进程主动 `kill(-pgid)` 才有用。父进程被外部
/// 杀掉时，只有子进程自己盯才有救。
fn watch_parent(pid: Option<u32>) {
    let Some(pid) = pid else { return };
    if pid == 0 || pid == std::process::id() {
        return;
    }
    std::thread::spawn(move || loop {
        std::thread::sleep(std::time::Duration::from_secs(5));
        if !parent_alive(pid) {
            eprintln!(
                "[agent-round] 父进程 {pid} 已不存在，子进程自杀（避免父进程被 kill 后继续烧 token）"
            );
            std::process::exit(130);
        }
    });
}

async fn agent_round_command(args: AgentRoundArgs) -> Result<(), FaioError> {
    watch_parent(args.parent_pid);
    if !args.src.is_dir() {
        return Err(FaioError::config(format!(
            "源码树不存在：{}",
            args.src.display()
        )));
    }
    let base_url = require_env(&faio_llm::BASE_URL_ENV_VARS)?;
    let model = require_env(&faio_llm::MODEL_ENV_VARS)?;

    let mut config = LlmConfig {
        base_url,
        model: model.clone(),
        ..LlmConfig::default()
    };
    // 16384：写 4–6KB 的 harness 时，4096 会把 tool_calls 的 arguments 截断成非法 JSON
    config.max_tokens = 16384;
    config.temperature = 0.6;
    // 预算单一事实源：CLI 的 --max-round-tokens 同时给 LLM 客户端与编排器，
    // 避免"编排器以为有 3M、客户端在 2M 静默拒绝"的双源钳制。
    config.max_tokens_per_round = args.max_round_tokens;
    let client = faio_llm::OpenAiLlmClient::from_env(config)?;

    let round_cfg = faio_agents::orchestrator::RoundConfig {
        crate_name: args.crate_name.clone(),
        src: args.src.clone(),
        out: args.out.clone(),
        campaign_budget_s: args.fuzz_secs,
        slices: args.slices,
        k: args.k,
        agent_epochs: args.agent_epochs,
        manager_epochs: args.manager_epochs,
        max_round_tokens: args.max_round_tokens,
        focus_override: None,
        budget: if args.fuzz_secs >= 60 {
            Some(faio_core::budget::plan_budget(args.fuzz_secs, 1, args.k))
        } else {
            None
        },
    };
    let llm: std::sync::Arc<dyn faio_agents::session::ToolLlm> = std::sync::Arc::new(client);
    let command_runner: std::sync::Arc<dyn faio_agents::tool::CommandRunner> =
        std::sync::Arc::new(runner::TokioRunner);
    let campaign_runner: std::sync::Arc<dyn faio_agents::campaign::CampaignRunner> =
        std::sync::Arc::new(campaign_runner::CliCampaignRunner);
    let repairer = std::sync::Arc::new(repair_runner::CliRepairer {
        llm: std::sync::Arc::clone(&llm),
        out: args.out.clone(),
        src: args.src.clone(),
        agent_epochs: args.agent_epochs,
        max_tokens: 260_000,
        campaign_secs: 10,
    });
    let dispatcher = std::sync::Arc::new(
        {
            let (lang, tools) = language::resolve(&args.lang)?;
            faio_agents::orchestrator::RoundDispatcher::with_language(
                round_cfg,
                llm,
                command_runner,
                Some(campaign_runner),
                lang,
                tools,
            )?
        }
        .with_repairer(repairer),
    );
    let report = match dispatcher.run_round().await {
        Ok(r) => r,
        Err(e) => {
            // 超时/失败也必须落 round_report（round_status 显式），不能只留一个空 out 目录。
            let hb = std::fs::read_to_string(args.out.join("state/heartbeat.json"))
                .unwrap_or_else(|_| "<no heartbeat>".to_string());
            let text = e.to_string();
            let label = if text.contains("llm_timeout") || text.contains("超时") {
                "timeout"
            } else {
                "failed"
            };
            let md = format!(
                "# faio agent-round (failed)\n\n- crate: `{}`\n- round_status={label}\n- error: `{e}`\n- last_heartbeat:\n```json\n{hb}\n```\n",
                args.crate_name
            );
            let path = args.out.join("round_report.md");
            let _ = std::fs::write(&path, md.as_bytes());
            // 失败也必须给机器可读判定：driver 只认 marker_eligible，不靠 markdown 子串。
            //
            // **但绝不能覆盖 orchestrator 已经写好的 `build_failed:`**（2026-11-21 评审 P0）：
            // driver 靠 `reason.starts_with("build_failed")` 决定要不要重试本轮，而
            // `FaioError::State` 的 Display 是 `state error: {0}` —— 用它覆盖，
            // 前缀永远丢失 → 构建失败仍然整轮作废（重试逻辑变成死代码）。
            let vpath = args.out.join("round_verdict.json");
            let existing = std::fs::read_to_string(&vpath)
                .ok()
                .and_then(|t| serde_json::from_str::<serde_json::Value>(&t).ok())
                .and_then(|v| {
                    v.get("reason")
                        .and_then(|r| r.as_str())
                        .map(|s| s.to_string())
                });
            let preserved = preserved_failure_reason(existing.as_deref(), text);
            let _ = std::fs::write(
                &vpath,
                serde_json::to_vec_pretty(&serde_json::json!({
                    "status": label,
                    "marker_eligible": false,
                    "reason": preserved,
                }))
                .unwrap_or_default(),
            );
            return Err(e);
        }
    };
    println!("{}", report.render());

    let markdown = format!(
        "# faio agent-round\n\n- crate: `{}`\n- model: `{}`\n- started: {:?}\n- finished: {:?}\n\n## 汇总\n\n```\n{}\n```\n",
        report.crate_name,
        model,
        report.started_at,
        report.finished_at,
        report.render()
    );
    let path = args.out.join("round_report.md");
    std::fs::write(&path, markdown.as_bytes())
        .map_err(|e| FaioError::io(&path, e))?;
    // 机器可读汇总：消费端不再用前缀切 markdown（tokens= 会撞 tokens_attributed=）。
    let report_json = args.out.join("round_report.json");
    let duplicates: serde_json::Value =
        std::fs::read_to_string(args.out.join("state/duplicates.json"))
            .ok()
            .and_then(|t| serde_json::from_str(&t).ok())
            .unwrap_or_else(|| serde_json::json!({}));
    let body = serde_json::json!({
        "round_status": report.round_status,
        "round_reason": report.round_reason,
        "measured": report.measured,
        "measured_variants": report.measured_variants,
        "bootstrap_variants": report.bootstrap_variants,
        "tokens": report.tokens,
        "tokens_attributed": report.tokens_attributed,
        "tokens_unattributed": report.tokens_unattributed,
        "tokens_budget_used": report.tokens_budget_used,
        "llm_error": report.llm_error,
        "coverage_status": report.coverage_status,
        "marker_eligible": report.marker_eligible,
        "k_requested": report.k_plan.0,
        "k_actual": report.k_plan.1,
        "k_launched": report.k_launched,
        "k_variants": report.k_variants,
        "k_admitted": report.k_admitted,
        "k_measured": report.k_measured,
        "k_exited_ok": report.k_exited_ok,
        "slot_status": report.slot_status,
        "empty_mutations": report.empty_mutations,
        "duplicates": duplicates,
        "variant_checks": report.variant_checks,
        "guidance_consumed": report.guidance_consumed,
        "witness": report.witness,
    });
    std::fs::write(
        &report_json,
        serde_json::to_vec_pretty(&body).unwrap_or_default(),
    )
    .map_err(|e| FaioError::io(&report_json, e))?;
    // 机器可读判定：stage/status/marker_eligible 同源写入，driver 不再解析 markdown。
    // F3：coverage_status 进 verdict，并断言"coverage ok 却判 not_attempted"这种自相矛盾不会再出现。
    debug_assert!(
        !(report.coverage_status == "ok" && report.round_reason == "coverage_not_attempted"),
        "verdict 不一致：coverage_status=ok 但 reason=coverage_not_attempted"
    );
    let verdict = serde_json::json!({
        "status": report.round_status,
        "stage": format!("{:?}", report.stage),
        "reason": report.round_reason,
        "coverage_status": report.coverage_status,
        "marker_eligible": report.marker_eligible,
    });
    let vpath = args.out.join("round_verdict.json");
    std::fs::write(&vpath, serde_json::to_vec_pretty(&verdict).unwrap_or_default())
        .map_err(|e| FaioError::io(&vpath, e))?;
    println!("report: {}", path.display());
    Ok(())
}

/// `faio run`：折配置 → 写 manifest 与 workspace 指针 → 交给 `execute`。
async fn run_command(args: RunArgs) -> Result<(), FaioError> {
    let workspace = std::env::current_dir().map_err(|error| FaioError::io(".", error))?;
    let config = RunConfig {
        start_round: faio_core::RoundId::first(),
        rounds: args.rounds,
        crate_name: args.crate_name,
        workspace,
        workdir: args.workdir,
        fuzz_duration_secs: args.fuzz_secs,
        instances_per_target: args.instances,
        max_targets: 5,
        limits: Limits::default(),
        llm: LlmConfig::default(),
    };
    config.validate()?;

    let crate_id = CrateId::new(config.crate_name.clone());
    let store = faio_store::RunStore::open(&config.workdir);
    store.create()?;
    let manifest = RunManifest {
        schema_version: faio_store::SCHEMA_VERSION,
        crate_id,
        rounds_planned: config.rounds,
        started_at: faio_store::now_rfc3339(),
        fuzz_duration_secs: config.fuzz_duration_secs,
        instances_per_target: config.instances_per_target,
        contract_version: faio_core::CONTRACT_VERSION,
    };
    store.write_manifest(&manifest)?;
    // manifest 里没有 workspace 字段（契约冻结），单独存一个指针文件供 resume 用。
    std::fs::write(
        config.workdir.join(WORKSPACE_POINTER),
        config.workspace.to_string_lossy().as_bytes(),
    )
    .map_err(|error| FaioError::io(config.workdir.join(WORKSPACE_POINTER), error))?;

    execute(config).await
}

/// `faio resume`：丢弃未提交轮次，从下一个未提交轮继续。
async fn resume_command(args: WorkdirArgs) -> Result<(), FaioError> {
    let store = faio_store::RunStore::open(&args.workdir);
    let manifest = store.read_manifest()?;

    let pointer = args.workdir.join(WORKSPACE_POINTER);
    let workspace = std::fs::read_to_string(&pointer)
        .map_err(|error| FaioError::io(&pointer, error))?
        .trim()
        .to_string();
    if workspace.is_empty() {
        return Err(FaioError::state(format!(
            "{} 为空，无法确定目标 crate 路径",
            pointer.display()
        )));
    }

    // 断电残留：没有 COMMIT 的轮次整目录删除，next_round 会补最小的洞。
    let report = store.resume(&manifest.crate_id)?;
    for round in &report.discarded {
        tracing::warn!(%round, "丢弃未提交的轮次目录");
    }
    let next = report.next_round.0;
    let completed = next.saturating_sub(1);
    let remaining = manifest.rounds_planned.saturating_sub(completed);
    if remaining == 0 {
        println!(
            "already complete: {}/{} rounds committed, nothing to resume",
            completed, manifest.rounds_planned
        );
        return Ok(());
    }

    tracing::info!(
        next_round = next,
        remaining,
        discarded = report.discarded.len(),
        "resuming"
    );
    let config = RunConfig {
        start_round: faio_core::RoundId(next),
        crate_name: manifest.crate_id.0.clone(),
        workspace: PathBuf::from(workspace),
        workdir: args.workdir,
        rounds: remaining,
        fuzz_duration_secs: manifest.fuzz_duration_secs,
        instances_per_target: manifest.instances_per_target,
        max_targets: 5,
        limits: Limits::default(),
        llm: LlmConfig::default(),
    };
    config.validate()?;
    execute(config).await
}

/// 编排本体：装配全部依赖，交给 `faio_agents::manager::drive`。
async fn execute(config: RunConfig) -> Result<(), FaioError> {
    let crate_id = CrateId::new(config.crate_name.clone());
    let store = faio_store::RunStore::open(&config.workdir);

    let adapter = faio_agents::lang::rust::adapter::RustAdapter::new(&config.workspace);
    let generator = match llm_client_from_env() {
        Some(client) => {
            tracing::info!("LLM 已启用：harness 由模型生成，失败回退模板");
            crate::lang::rust::generator::AnyGenerator::with_llm(&config.workspace, client)
        }
        None => {
            tracing::info!("未检测到 LLM 凭据：使用确定性的模板/自动推断路径");
            crate::lang::rust::generator::AnyGenerator::for_workspace(&config.workspace)
        }
    };
    let coverage = faio_cov::CoverageEngine::new();
    let executor =
        faio_exec::ProcessExecutor::new(std::sync::Arc::new(faio_agents::lang::rust::adapter::RustAdapter::new(&config.workspace)));
    let sink = sink::StoreSink::new(store, crate_id);

    let deps = faio_agents::manager::Deps {
        adapter: &adapter,
        harnesses: &generator,
        coverage: &coverage,
        executor: &executor,
        sink: &sink,
    };
    let summary = faio_agents::manager::drive(
        faio_agents::dispatch::WorkspaceState::blank(),
        deps,
        &config,
    )
    .await?;
    println!("{}", summary.render());
    Ok(())
}

/// manifest 的展示视图（canonical 解析失败时用字段兜底）。
#[derive(Debug, Clone)]
struct ManifestView {
    crate_name: String,
    rounds_planned: u32,
    started_at: String,
}

/// 进度表的一行。status 保留落盘原文的小写形式。
#[derive(Debug, Clone, PartialEq, Eq)]
struct ProgressRow {
    crate_name: String,
    round: u32,
    stage: String,
    status: String,
    /// 该轮目录是否有 COMMIT（未提交的轮次不算完成）。
    committed: bool,
}

/// `faio status` 的完整结果（与打印解耦，便于单测）。
#[derive(Debug, Default)]
struct StatusReport {
    workdir: PathBuf,
    run_found: bool,
    manifest: Option<ManifestView>,
    rows: Vec<ProgressRow>,
    notes: Vec<String>,
}

impl StatusReport {
    /// 渲染成人可读文本；没有 run 时严格输出 `no run found`。
    fn render(&self) -> String {
        if !self.run_found {
            return "no run found".to_string();
        }
        let mut lines = vec![format!("workdir: {}", self.workdir.display())];
        if let Some(manifest) = &self.manifest {
            lines.push(format!(
                "crate: {}  rounds_planned: {}  started_at: {}",
                manifest.crate_name, manifest.rounds_planned, manifest.started_at
            ));
        }
        if self.rows.is_empty() {
            lines.push("(progress.json 里没有可识别条目)".to_string());
        } else {
            // 每个 crate 只展示最新一轮（RoundId 最大）。
            let mut current: std::collections::BTreeMap<&str, &ProgressRow> =
                std::collections::BTreeMap::new();
            for row in &self.rows {
                let replace = match current.get(row.crate_name.as_str()) {
                    Some(existing) => existing.round < row.round,
                    None => true,
                };
                if replace {
                    current.insert(row.crate_name.as_str(), row);
                }
            }
            lines.push(format!(
                "{:<24} {:>5}  {:<10} {:<10} {}",
                "crate", "round", "stage", "status", "committed"
            ));
            for row in current.values() {
                lines.push(format!(
                    "{:<24} {:>5}  {:<10} {:<10} {}",
                    row.crate_name,
                    format!("{:04}", row.round),
                    row.stage,
                    row.status,
                    if row.committed { "yes" } else { "no" }
                ));
            }
        }
        for note in &self.notes {
            lines.push(format!("note: {note}"));
        }
        lines.join("\n")
    }
}

/// 读取 workdir 的落盘状态。纯读，不写盘、不 panic。
fn collect_status(workdir: &Path) -> StatusReport {
    let mut report = StatusReport {
        workdir: workdir.to_path_buf(),
        ..StatusReport::default()
    };
    let manifest_path = workdir.join(layout::MANIFEST);
    if !manifest_path.is_file() {
        return report;
    }
    report.run_found = true;

    let manifest_text = std::fs::read_to_string(&manifest_path);
    match manifest_text {
        Ok(text) => match serde_json::from_str::<RunManifest>(&text) {
            Ok(manifest) => {
                report.manifest = Some(ManifestView {
                    crate_name: manifest.crate_id.0,
                    rounds_planned: manifest.rounds_planned,
                    started_at: manifest.started_at,
                });
            }
            Err(error) => {
                report
                    .notes
                    .push(format!("manifest.json 不是 canonical 格式: {error}"));
                report.manifest = manifest_from_text(&text);
            }
        },
        Err(error) => report
            .notes
            .push(format!("manifest.json 读取失败: {error}")),
    }

    let fallback_crate = report
        .manifest
        .as_ref()
        .map(|manifest| manifest.crate_name.clone())
        .unwrap_or_else(|| "?".to_string());
    let mut rows = scan_canonical_rounds(workdir, &fallback_crate, &mut report.notes);

    // 兼容旧布局/其它落盘方式的 <workdir>/progress.json（canonical 没有时）。
    if rows.is_empty() {
        let root_progress = workdir.join(layout::PROGRESS);
        if root_progress.is_file() {
            match std::fs::read_to_string(&root_progress) {
                Ok(text) => {
                    rows = rows_from_loose_progress(&text, &fallback_crate);
                    if !rows.is_empty() {
                        report
                            .notes
                            .push(format!("使用 legacy 路径 {}", root_progress.display()));
                    }
                }
                Err(error) => report
                    .notes
                    .push(format!("progress.json 读取失败: {error}")),
            }
        }
    }

    if rows.is_empty() {
        if let Some(manifest) = &report.manifest {
            rows.push(ProgressRow {
                crate_name: manifest.crate_name.clone(),
                round: 1,
                stage: "recon".to_string(),
                status: "pending".to_string(),
                committed: false,
            });
            report
                .notes
                .push("progress.json 尚未生成（run 可能刚开始）".to_string());
        }
    }

    rows.sort_by(|left, right| {
        left.crate_name
            .cmp(&right.crate_name)
            .then(left.round.cmp(&right.round))
    });
    rows.dedup();
    report.rows = rows;
    report
}

/// 扫描 `<workdir>/crates/<id>/round-XXXX/progress.json`。
fn scan_canonical_rounds(
    workdir: &Path,
    fallback_crate: &str,
    notes: &mut Vec<String>,
) -> Vec<ProgressRow> {
    let mut rows = Vec::new();
    let crate_root = workdir.join(CRATES_DIR);
    let Ok(crate_entries) = std::fs::read_dir(&crate_root) else {
        return rows;
    };
    for crate_entry in crate_entries.flatten() {
        let crate_path = crate_entry.path();
        if !crate_path.is_dir() {
            continue;
        }
        let Ok(round_entries) = std::fs::read_dir(&crate_path) else {
            continue;
        };
        for round_entry in round_entries.flatten() {
            let round_path = round_entry.path();
            if !round_path.is_dir() {
                continue;
            }
            let Some(dir_name) = round_path.file_name().and_then(|name| name.to_str()) else {
                continue;
            };
            let Some(dir_round) = round_from_dir_name(dir_name) else {
                continue;
            };
            let progress_path = round_path.join(layout::PROGRESS);
            if !progress_path.is_file() {
                continue;
            }
            let committed = round_path.join(layout::COMMIT_MARKER).is_file();
            match std::fs::read_to_string(&progress_path) {
                Ok(text) => {
                    let row = round_row(&text, fallback_crate, dir_round, committed);
                    match row {
                        Some(row) => rows.push(row),
                        None => notes.push(format!(
                            "{} 无法解析为进度记录",
                            progress_path.display()
                        )),
                    }
                }
                Err(error) => notes.push(format!(
                    "{} 读取失败: {error}",
                    progress_path.display()
                )),
            }
        }
    }
    rows
}

/// 解析单个 round 的 progress.json：优先 canonical `RoundState`，否则按字段兜底。
fn round_row(
    text: &str,
    fallback_crate: &str,
    fallback_round: u32,
    committed: bool,
) -> Option<ProgressRow> {
    if let Ok(state) = serde_json::from_str::<RoundState>(text) {
        return Some(row_from_round_state(&state, committed));
    }
    let value: serde_json::Value = serde_json::from_str(text).ok()?;
    let mut row = row_from_value(&value, fallback_crate, fallback_round)?;
    row.committed = committed;
    Some(row)
}

/// 从 faio-core 的 `RoundState` 推导"当前阶段/状态"。
fn row_from_round_state(state: &RoundState, committed: bool) -> ProgressRow {
    let running = Stage::ALL
        .iter()
        .copied()
        .find(|stage| state.status(*stage) == StageStatus::Running);
    let (stage, status) = if let Some(stage) = running {
        (stage.as_str().to_string(), "running".to_string())
    } else if let Some(stage) = Stage::ALL
        .iter()
        .copied()
        .find(|stage| !matches!(state.status(*stage), StageStatus::Done | StageStatus::Skipped))
    {
        (
            stage.as_str().to_string(),
            status_text(state.status(stage)).to_string(),
        )
    } else {
        ("done".to_string(), "done".to_string())
    };
    ProgressRow {
        crate_name: state.crate_id.0.clone(),
        round: state.round.0,
        stage,
        status,
        committed,
    }
}

/// 兼容非 canonical 的单个 round 对象。
fn row_from_value(
    value: &serde_json::Value,
    fallback_crate: &str,
    fallback_round: u32,
) -> Option<ProgressRow> {
    let object = value.as_object()?;
    let crate_name = object
        .get("crate_id")
        .or_else(|| object.get("crate"))
        .or_else(|| object.get("crate_name"))
        .and_then(value_text)
        .filter(|name| !name.is_empty())
        .unwrap_or_else(|| fallback_crate.to_string());
    let round = object
        .get("round")
        .or_else(|| object.get("round_id"))
        .and_then(value_u32)
        .unwrap_or(fallback_round);

    if let Some(stages) = object.get("stages").and_then(|value| value.as_object()) {
        let (stage, status) = stage_from_map(stages);
        return Some(ProgressRow {
            crate_name,
            round,
            stage,
            status,
            committed: false,
        });
    }
    let stage = object.get("stage").and_then(value_text)?;
    let status = object
        .get("status")
        .and_then(value_text)
        .unwrap_or_else(|| "unknown".to_string());
    Some(ProgressRow {
        crate_name,
        round,
        stage: stage.to_ascii_lowercase(),
        status: status.to_ascii_lowercase(),
        committed: false,
    })
}

/// 从 stages 映射里挑当前阶段：Running 优先，其次是第一个非 Done/Skipped。
fn stage_from_map(stages: &serde_json::Map<String, serde_json::Value>) -> (String, String) {
    let lookup = |stage: Stage| {
        stages
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(stage.as_str()))
            .map(|(_, value)| value)
    };
    for stage in Stage::ALL {
        if let Some(value) = lookup(stage) {
            if value_text(value)
                .unwrap_or_default()
                .eq_ignore_ascii_case("running")
            {
                return (stage.as_str().to_string(), "running".to_string());
            }
        }
    }
    for stage in Stage::ALL {
        if let Some(value) = lookup(stage) {
            let text = value_text(value)
                .unwrap_or_else(|| "pending".to_string())
                .to_ascii_lowercase();
            if !matches!(text.as_str(), "done" | "skipped") {
                return (stage.as_str().to_string(), text);
            }
        }
    }
    ("done".to_string(), "done".to_string())
}

/// 兼容旧的 `<workdir>/progress.json`：单对象、数组或包装对象。
fn rows_from_loose_progress(text: &str, fallback_crate: &str) -> Vec<ProgressRow> {
    if let Ok(state) = serde_json::from_str::<RoundState>(text) {
        return vec![row_from_round_state(&state, true)];
    }
    let Ok(value) = serde_json::from_str::<serde_json::Value>(text) else {
        return Vec::new();
    };
    let mut rows = Vec::new();
    collect_loose_rows(&value, fallback_crate, 1, &mut rows, 0);
    rows
}

/// 递归收集 loose JSON 里的行；深度有上限，避免异常数据导致栈问题。
fn collect_loose_rows(
    value: &serde_json::Value,
    fallback_crate: &str,
    fallback_round: u32,
    rows: &mut Vec<ProgressRow>,
    depth: usize,
) {
    if depth > 4 {
        return;
    }
    match value {
        serde_json::Value::Array(items) => {
            for item in items {
                collect_loose_rows(item, fallback_crate, fallback_round, rows, depth + 1);
            }
        }
        serde_json::Value::Object(map) => {
            let looks_like_row = map.contains_key("stages")
                || map.contains_key("stage")
                || map.contains_key("crate_id")
                || map.contains_key("crate");
            if looks_like_row {
                if let Some(mut row) = row_from_value(value, fallback_crate, fallback_round) {
                    row.committed = true;
                    rows.push(row);
                    return;
                }
            }
            for child in map.values() {
                collect_loose_rows(child, fallback_crate, fallback_round, rows, depth + 1);
            }
        }
        _ => {}
    }
}

/// canonical manifest 解析失败时的字段兜底。
fn manifest_from_text(text: &str) -> Option<ManifestView> {
    let value: serde_json::Value = serde_json::from_str(text).ok()?;
    let object = value.as_object()?;
    let crate_name = object
        .get("crate_id")
        .or_else(|| object.get("crate"))
        .and_then(value_text)
        .filter(|name| !name.is_empty())?;
    let rounds_planned = object
        .get("rounds_planned")
        .and_then(value_u32)
        .unwrap_or(1);
    let started_at = object
        .get("started_at")
        .and_then(value_text)
        .unwrap_or_else(|| "unknown".to_string());
    Some(ManifestView {
        crate_name,
        rounds_planned,
        started_at,
    })
}

/// 从目录名 `round-0007` 解析轮次。
fn round_from_dir_name(name: &str) -> Option<u32> {
    name.strip_prefix("round-").and_then(|digits| digits.parse().ok())
}

/// JSON 值转文本：字符串、数字；透明 newtype 也可能是 `{"0": ...}`。
fn value_text(value: &serde_json::Value) -> Option<String> {
    match value {
        serde_json::Value::String(text) => Some(text.clone()),
        serde_json::Value::Number(number) => Some(number.to_string()),
        serde_json::Value::Object(map) => map
            .get("0")
            .or_else(|| map.get("crate_id"))
            .and_then(value_text),
        serde_json::Value::Bool(flag) => Some(flag.to_string()),
        _ => None,
    }
}

/// JSON 值转轮次数字。
fn value_u32(value: &serde_json::Value) -> Option<u32> {
    match value {
        serde_json::Value::Number(number) => number.as_u64().and_then(|value| u32::try_from(value).ok()),
        serde_json::Value::String(text) => text.parse().ok(),
        _ => None,
    }
}

/// StageStatus 的小写文本。
fn status_text(status: StageStatus) -> &'static str {
    match status {
        StageStatus::Pending => "pending",
        StageStatus::Running => "running",
        StageStatus::Done => "done",
        StageStatus::Failed => "failed",
        StageStatus::Skipped => "skipped",
    }
}

/// 失败判定写进 `round_verdict.json` 之前，要保留 orchestrator 已经写好的
/// `build_failed:` 前缀。
///
/// 为什么（2026-11-21 评审 P0）：driver 靠 `reason.starts_with("build_failed")`
/// 决定要不要重试本轮，而 `FaioError::State` 的 Display 是 `state error: …`。
/// 原来这里无条件用错误文本覆盖，前缀必然丢失 → 新增的重试逻辑变成死代码。
fn preserved_failure_reason(existing: Option<&str>, fallback: String) -> String {
    match existing {
        Some(r) if r.starts_with("build_failed") => r.to_string(),
        _ => fallback,
    }
}

#[cfg(test)]
mod tests {

    /// 机械护栏：`[[bin]] name` 改了但 `process_name::BINARY_NAMES` 忘了改 →
    /// 锁的活性判定会把**自己活着的锁**判成陈旧锁（第二个进程进同一 base 并发写）。
    #[test]
    fn binary_name_is_registered_in_process_name() {
        assert!(
            faio_core::process_name::exe_name_is_ours(env!("CARGO_BIN_NAME")),
            "process_name::BINARY_NAMES 必须包含实际 bin 名 `{}`（改名时同批改）",
            env!("CARGO_BIN_NAME")
        );
    }

    /// 回归（2026-11-24）：`--preset` 必须显式给；不写不再静默按 smoke 跑。
    /// 旧行为（None => smoke 60s/1 片）结构性无法收敛，却看起来像默认配置。
    #[test]
    fn campaign_requires_explicit_preset() {
        // 不写 → 明确报错，且错误里必须告诉用户两个可选值
        let err = super::resolve_preset(None).expect_err("不写 --preset 必须报错");
        let msg = format!("{err}");
        assert!(msg.contains("--preset"), "{msg}");
        assert!(msg.contains("smoke") && msg.contains("campaign"), "{msg}");
        // 写错 → 未知 preset
        let err = super::resolve_preset(Some("nope")).expect_err("未知 preset 必须报错");
        assert!(format!("{err}").contains("未知 preset"), "{err}");
        // 两个合法值都要能解析出预设
        // 2026-11-24 新默认：k=4、token 无上限(0)、campaign 的 fuzz 预算按"墙钟 2 小时"反推
        let (k, fuzz, _, _, tokens) = super::resolve_preset(Some("smoke")).expect("smoke");
        assert_eq!((k, fuzz, tokens), (4, 60, 0), "smoke: 四路、60s、不限 token");
        let (k, fuzz, _, _, tokens) = super::resolve_preset(Some("campaign")).expect("campaign");
        assert_eq!((k, fuzz, tokens), (4, 28_260, 0), "campaign: 四路、2 小时墙钟、不限 token");
    }

    /// 回归（评审 P0）：agent-round 的错误文本不能覆盖 orchestrator 写的 build_failed。
    #[test]
    fn build_failure_reason_survives_error_text() {
        assert_eq!(
            preserved_failure_reason(Some("build_failed: build.sh 失败"), "state error: x".into()),
            "build_failed: build.sh 失败"
        );
        // 普通错误照旧用错误文本
        assert_eq!(
            preserved_failure_reason(Some("no_new_harness"), "state error: x".into()),
            "state error: x"
        );
        assert_eq!(preserved_failure_reason(None, "boom".into()), "boom");
    }

    use super::*;
    use faio_core::{CrateId, RoundId, TargetId};

    /// 父进程探活：自己活着、一个不存在的 pid 死了。
    #[test]
    #[cfg(target_os = "linux")]
    fn parent_alive_detects_missing_pid() {
        assert!(parent_alive(std::process::id()), "自己的 pid 必须被认为活着");
        assert!(!parent_alive(4_000_000), "不存在的 pid 必须被判死");
    }

    fn temp_dir(tag: &str) -> Result<PathBuf, String> {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|duration| duration.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "faio-cli-{tag}-{}-{nanos}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).map_err(|error| format!("create temp dir: {error}"))?;
        Ok(dir)
    }

    fn write_manifest(workdir: &Path, crate_name: &str) -> Result<(), String> {
        let manifest = RunManifest {
            schema_version: 1,
            crate_id: CrateId::new(crate_name),
            rounds_planned: 3,
            started_at: "2026-11-06T21:00:00+00:00".to_string(),
            fuzz_duration_secs: 60,
            instances_per_target: 3,
            contract_version: 1,
        };
        let text = serde_json::to_string(&manifest).map_err(|error| error.to_string())?;
        std::fs::write(workdir.join(layout::MANIFEST), text)
            .map_err(|error| format!("write manifest: {error}"))
    }

    fn write_round(
        workdir: &Path,
        crate_name: &str,
        round: u32,
        build_status: StageStatus,
        committed: bool,
    ) -> Result<(), String> {
        let round_dir = workdir
            .join(CRATES_DIR)
            .join(crate_name)
            .join(RoundId(round).dir_name());
        std::fs::create_dir_all(&round_dir)
            .map_err(|error| format!("create round dir: {error}"))?;
        let mut state = RoundState::new(CrateId::new(crate_name), RoundId(round));
        state.set(Stage::Recon, StageStatus::Done);
        state.set(Stage::Harness, StageStatus::Done);
        state.set(Stage::Build, build_status);
        state.targets = vec![TargetId::new(format!("t{round}-0"))];
        let text = serde_json::to_string(&state).map_err(|error| error.to_string())?;
        std::fs::write(round_dir.join(layout::PROGRESS), text)
            .map_err(|error| format!("write progress: {error}"))?;
        if committed {
            std::fs::write(round_dir.join(layout::COMMIT_MARKER), "{\"schema_version\":1}")
                .map_err(|error| format!("write commit marker: {error}"))?;
        }
        Ok(())
    }

    #[test]
    fn parses_run_with_defaults() -> Result<(), String> {
        let cli = Cli::try_parse_from(["faio", "run", "--crate", "smallvec"])
            .map_err(|error| error.to_string())?;
        let Command::Run(args) = cli.command else {
            return Err("expected run subcommand".to_string());
        };
        assert_eq!(args.crate_name, "smallvec");
        assert_eq!(args.rounds, 3);
        assert_eq!(args.fuzz_secs, 60);
        assert_eq!(args.instances, 3);
        assert_eq!(args.workdir, PathBuf::from("."));
        Ok(())
    }

    #[test]
    fn parses_run_with_explicit_flags() -> Result<(), String> {
        let cli = Cli::try_parse_from([
            "faio",
            "run",
            "--crate",
            "arrayvec",
            "--rounds",
            "5",
            "--fuzz-secs",
            "120",
            "--instances",
            "2",
            "--workdir",
            "/tmp/run-x",
        ])
        .map_err(|error| error.to_string())?;
        let Command::Run(args) = cli.command else {
            return Err("expected run subcommand".to_string());
        };
        assert_eq!(args.crate_name, "arrayvec");
        assert_eq!(args.rounds, 5);
        assert_eq!(args.fuzz_secs, 120);
        assert_eq!(args.instances, 2);
        assert_eq!(args.workdir, PathBuf::from("/tmp/run-x"));
        Ok(())
    }

    #[test]
    fn parses_resume_and_status() -> Result<(), String> {
        let resume = Cli::try_parse_from(["faio", "resume", "--workdir", "/tmp/r"])
            .map_err(|error| error.to_string())?;
        match resume.command {
            Command::Resume(args) => assert_eq!(args.workdir, PathBuf::from("/tmp/r")),
            other => return Err(format!("expected resume, got {other:?}")),
        }
        let status = Cli::try_parse_from(["faio", "status"]).map_err(|error| error.to_string())?;
        match status.command {
            Command::Status(args) => assert_eq!(args.workdir, PathBuf::from(".")),
            other => return Err(format!("expected status, got {other:?}")),
        }
        Ok(())
    }

    #[test]
    fn run_requires_crate() {
        assert!(Cli::try_parse_from(["faio", "run"]).is_err());
    }

    #[test]
    fn status_reports_no_run_found() -> Result<(), String> {
        let dir = temp_dir("no-run")?;
        let report = collect_status(&dir);
        assert!(!report.run_found);
        assert_eq!(report.render(), "no run found");
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn status_reads_canonical_manifest_and_progress() -> Result<(), String> {
        let dir = temp_dir("canonical")?;
        write_manifest(&dir, "demo")?;
        write_round(&dir, "demo", 2, StageStatus::Running, true)?;

        let render = collect_status(&dir).render();
        assert!(render.contains("crate: demo"), "render={render}");
        assert!(render.contains("rounds_planned: 3"), "render={render}");
        assert!(render.contains("0002"), "render={render}");
        assert!(render.contains("build"), "render={render}");
        assert!(render.contains("running"), "render={render}");
        assert!(render.contains("yes"), "render={render}");

        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn status_picks_latest_round_and_marks_commit_state() -> Result<(), String> {
        let dir = temp_dir("latest")?;
        write_manifest(&dir, "demo")?;
        write_round(&dir, "demo", 1, StageStatus::Done, true)?;
        write_round(&dir, "demo", 3, StageStatus::Running, false)?;

        let report = collect_status(&dir);
        let rendered = report.render();
        assert!(rendered.contains("0003"), "render={rendered}");
        assert!(!rendered.contains("0001   "), "render={rendered}");
        let current = report
            .rows
            .iter()
            .find(|row| row.round == 3)
            .ok_or_else(|| "missing round 3 row".to_string())?;
        assert!(!current.committed);
        assert!(rendered.contains("no"));

        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn status_falls_back_to_legacy_root_progress() -> Result<(), String> {
        let dir = temp_dir("legacy")?;
        write_manifest(&dir, "demo")?;
        let legacy = serde_json::json!({
            "crates": [{
                "crate_id": "demo",
                "round": 4,
                "stages": {
                    "Recon": "Done",
                    "Harness": "Done",
                    "Build": "Done",
                    "Fuzz": "Running",
                    "Coverage": "Pending",
                    "Triage": "Pending",
                    "Report": "Pending"
                }
            }]
        });
        let text = serde_json::to_string(&legacy).map_err(|error| error.to_string())?;
        std::fs::write(dir.join(layout::PROGRESS), text)
            .map_err(|error| format!("write legacy progress: {error}"))?;

        let rendered = collect_status(&dir).render();
        assert!(rendered.contains("0004"), "render={rendered}");
        assert!(rendered.contains("fuzz"), "render={rendered}");
        assert!(rendered.contains("running"), "render={rendered}");

        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn status_with_manifest_only_shows_pending_recon() -> Result<(), String> {
        let dir = temp_dir("manifest-only")?;
        write_manifest(&dir, "demo")?;
        let rendered = collect_status(&dir).render();
        assert!(rendered.contains("demo"), "render={rendered}");
        assert!(rendered.contains("recon"), "render={rendered}");
        assert!(rendered.contains("pending"), "render={rendered}");
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn status_marks_failed_stage() -> Result<(), String> {
        let dir = temp_dir("failed")?;
        write_manifest(&dir, "demo")?;
        write_round(&dir, "demo", 1, StageStatus::Failed, true)?;
        let rendered = collect_status(&dir).render();
        assert!(rendered.contains("failed"), "render={rendered}");
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }
    #[test]
    fn parses_campaign_total_secs_without_rounds() -> Result<(), String> {
        let cli = Cli::try_parse_from([
            "ff", "campaign", "--crate", "bumpalo", "--src", "/tmp/src",
            "--base", "/tmp/base", "--fuzz-secs", "1200", "--total-secs", "7200",
        ])
        .map_err(|error| error.to_string())?;
        let Command::Campaign(args) = cli.command else {
            return Err("expected campaign subcommand".to_string());
        };
        assert_eq!(args.total_secs, Some(7200));
        assert_eq!(args.fuzz_secs, Some(1200));
        Ok(())
    }

}
