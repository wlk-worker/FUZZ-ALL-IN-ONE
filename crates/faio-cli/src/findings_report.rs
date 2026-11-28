//! 生成给人看的漏洞报告：`<base>/findings-report.md`。
//!
//! 只有两栏：
//! - **确定的漏洞**：账本里 triage 为 confirmed / confirmed-injected；
//! - **疑似漏洞（需人工判断）**：可复现但没有硬证据的 candidate。
//!
//! 同一源码位置（`file:line`）的多次命中合并成一个条目，列出全部轮次与输入。
//! 不写 json、不写裁决文件、不做分桶之外的判断。

use clap::Args;
use faio_core::FaioError;
use serde_json::Value;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// `faio report` 的参数。
#[derive(Debug, Clone, Args)]
pub struct ReportArgs {
    /// campaign 根目录（其下有 r1..rN）
    #[arg(long, value_name = "PATH")]
    pub base: PathBuf,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Bucket {
    Confirmed,
    /// 发布版可达的确定性 panic（DoS）：机械上成立，但暴露面与查重待人工。
    Dos,
    /// **确定性 UB，但不是内存安全缺陷**（2026-11-21 实测）：
    /// 例如 `decoder_aom.cc:260` 的"读越界枚举值"——真实 UB，但既没有越界访问
    /// 也没有释放后使用，库随后还会校验并返回 Invalid_input。
    /// 它不能和 ASan 内存错误混在同一栏里，否则报告会谎报内存破坏。
    Ub,
    /// **harness 契约违约**（2026-11-26）：崩溃真实存在、可复现，但触发前提是
    /// harness 没按库的使用契约（缺 init/callbacks、手搓全局、对象生命周期错位）。
    /// 它不是库漏洞，也不能静默丢掉——evidence / repro 原样保留，只是不进 headline。
    HarnessContract,
    Suspected,
}

struct Hit {
    round: u32,
    anchor: String,
    crate_name: String,
    crate_version: String,
    input: String,
    repro: String,
    expected: String,
    replays: usize,
    evidence: String,
    api: String,
    triage: String,
    ub_kind: String,
}

struct Group {
    bucket: Bucket,
    /// 注入靶子：地面真值已知，必须和真 crate 漏洞分开显示。
    injected: bool,
    anchor: String,
    api: String,
    hits: Vec<Hit>,
}

/// `ub_kind` 里哪些属于**内存安全类**（越界/空指针/未对齐/别名/UAF/未初始化）。
///
/// 判定用子串：UBSan 的类别名稳定（`out of bounds`、`null pointer`、`misaligned`、
/// `aliasing`、`use-after-free`、`uninitialized`），其余（如 `enum-load`、
/// `invalid value`、`signed overflow`）仍归 UB 档。
fn ub_kind_is_memory_safety(kind: &str) -> bool {
    let k = kind.to_ascii_lowercase();
    [
        "out of bounds",
        "out-of-bounds",
        "null pointer",
        "misaligned",
        "aliasing",
        "use-after-free",
        "uninitialized",
        "precondition",
        "index",
    ]
    .iter()
    .any(|m| k.contains(m))
}

fn group_key(h: &Hit) -> (Bucket, bool, String) {
    let bucket = match h.triage.as_str() {
        // **UBSan 类确定性缺陷单独分档**：但"内存安全类 UB"要留在内存安全档
        // （2026-11-28 审计：`get_unchecked` 越界同时是 ub-precondition 与 ub_kind，
        // 一刀切归 UB 档会让 Rust 唯一能稳定产 confirmed 的通路被分到隔壁，
        // "0 条内存安全 confirmed" 有相当一部分是这个口径造成的）。
        "confirmed" | "confirmed-injected"
            if !h.ub_kind.is_empty() && !ub_kind_is_memory_safety(&h.ub_kind) =>
        {
            Bucket::Ub
        }
        "confirmed" | "confirmed-injected" => Bucket::Confirmed,
        "confirmed-dos" => Bucket::Dos,
        "harness-contract" => Bucket::HarnessContract,
        _ => Bucket::Suspected,
    };
    let injected = h.triage == "confirmed-injected";
    let anchor = if h.anchor.is_empty() {
        format!("api:{}", h.api)
    } else {
        h.anchor.clone()
    };
    (bucket, injected, anchor)
}

/// 从重放栈顶取 `path:line` 锚点。
///
/// **不只认 Rust**：`vim`/`gpac`/`tcpreplay` 这些 C/C++ 目标的栈顶是
/// `media_tools/mpeg2_ps.c:1826`（相对路径，没有 `.rs:`、也不一定以 `src/` 开头）。
/// 旧实现只认 `.rs:`/`src/`，于是 C 侧 5 条 confirmed 的锚点全部落空，
/// 报告里全写成「（锚点未解析）」——证据在、读数没了。
fn anchor_of(stack_top: &str) -> String {
    let t = stack_top.trim();
    if t.is_empty() {
        return String::new();
    }
    let tail = t.rsplit(" at ").next().unwrap_or(t).trim().trim_end_matches(':');
    let looks_like_source = [
        ".rs:", ".c:", ".cc:", ".cpp:", ".cxx:", ".h:", ".hh:", ".hpp:", ".m:", ".mm:",
    ]
    .iter()
    .any(|ext| tail.contains(ext))
        || tail.starts_with("src/");
    if !looks_like_source {
        return String::new();
    }
    let parts: Vec<&str> = tail.rsplitn(3, ':').collect();
    if parts.len() >= 2 && parts[parts.len() - 1].contains(".rs") {
        // parts 反序：col, line, path
        if parts.len() == 3 && parts[1].parse::<u32>().is_ok() {
            return format!("{}:{}", parts[2], parts[1]);
        }
        if parts.len() == 2 && parts[0].parse::<u32>().is_ok() {
            return format!("{}:{}", parts[1], parts[0]);
        }
    }
    tail.to_string()
}

fn load(base: &Path) -> Result<Vec<(u32, Value)>, FaioError> {
    if !base.is_dir() {
        return Err(FaioError::config(format!(
            "report 需要 campaign 根目录，`{}` 不存在",
            base.display()
        )));
    }
    let mut rounds: Vec<(u32, PathBuf)> = Vec::new();
    for e in std::fs::read_dir(base)
        .map_err(|e| FaioError::io(base, e))?
        .flatten()
    {
        let p = e.path();
        if !p.is_dir() {
            continue;
        }
        let name = p
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_default();
        let Some(rest) = name.strip_prefix('r') else {
            continue;
        };
        let Ok(n) = rest.parse::<u32>() else {
            continue;
        };
        rounds.push((n, p));
    }
    rounds.sort_by_key(|(n, _)| *n);
    // 归档的 attempt 也要读：修好一个问题后重跑，`rN` 会被移到 `attempts/rN-<ts>/`，
    // 而 `findings-report` 只扫 `rN/findings` 的话，那一轮已经确认的漏洞会**从最终
    // 报告里消失**（专家评审指出：这是「降级把真漏洞挡在报告之外」的具体路径）。
    let mut archived: Vec<(u32, PathBuf)> = Vec::new();
    if let Ok(it) = std::fs::read_dir(base.join("attempts")) {
        for e in it.flatten() {
            let p = e.path();
            if !p.is_dir() {
                continue;
            }
            let name = p
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_default();
            let Some(rest) = name.strip_prefix('r') else {
                continue;
            };
            let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
            if let Ok(n) = digits.parse::<u32>() {
                archived.push((n, p));
            }
        }
    }
    archived.sort_by(|a, b| a.1.cmp(&b.1));

    let read_dir = |dir: &Path| -> Vec<(u32, Value)> {
        let mut got = Vec::new();
        let Ok(it) = std::fs::read_dir(dir.join("findings")) else {
            return got;
        };
        let mut files: Vec<PathBuf> = it
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.extension().map(|x| x == "json").unwrap_or(false))
            .filter(|p| {
                p.file_name()
                    .map(|x| x.to_string_lossy() != "replay_candidates.json")
                    .unwrap_or(false)
            })
            .collect();
        files.sort();
        for p in files {
            let Ok(text) = std::fs::read_to_string(&p) else {
                continue;
            };
            let Ok(v) = serde_json::from_str::<Value>(&text) else {
                continue;
            };
            got.push((0u32, v));
        }
        got
    };

    let mut out: Vec<(u32, Value)> = Vec::new();
    for (n, dir) in rounds.iter() {
        for (_, v) in read_dir(dir) {
            out.push((*n, v));
        }
    }
    // 归档只补**当前目录里没有**的内容：同一个洞在不同轮都复现是合法的，
    // 不能按内容把不同轮的记录合并掉（那会让「复现次数」失真）。
    let live: std::collections::BTreeSet<String> =
        out.iter().map(|(_, v)| v.to_string()).collect();
    for (n, dir) in archived.iter() {
        for (_, v) in read_dir(dir) {
            if live.contains(&v.to_string()) {
                continue;
            }
            out.push((*n, v));
        }
    }
    out.sort_by_key(|(n, _)| *n);
    Ok(out)
}

fn hit_of(round: u32, f: &Value) -> Hit {
    let input = f
        .get("trigger_input")
        .and_then(|t| t.get("path"))
        .and_then(|p| p.as_str())
        .unwrap_or("")
        .to_string();
    // 任一重放帧能解析出锚点就够：别只看第一帧（首帧可能只有 "panicked at"，没有位置）。
    let top = f
        .get("replays")
        .and_then(|r| r.as_array())
        .map(|a| {
            a.iter()
                .find_map(|r| r.get("stack_top").and_then(|s| s.as_str()))
                .unwrap_or("")
        })
        .unwrap_or("");
    Hit {
        round,
        crate_name: f
            .get("crate_name")
            .and_then(|s| s.as_str())
            .unwrap_or("")
            .to_string(),
        crate_version: f
            .get("crate_version")
            .and_then(|s| s.as_str())
            .unwrap_or("")
            .to_string(),
        input,
        repro: f
            .get("repro_command")
            .and_then(|s| s.as_str())
            .unwrap_or("")
            .to_string(),
        expected: f
            .get("expected_vs_actual")
            .and_then(|s| s.as_str())
            .unwrap_or("")
            .to_string(),
        replays: f
            .get("replays")
            .and_then(|r| r.as_array())
            .map(|a| a.len())
            .unwrap_or(0),
        evidence: f
            .get("evidence_kind")
            .and_then(|s| s.as_str())
            .unwrap_or("unknown")
            .to_string(),
        api: f
            .get("api_impl")
            .and_then(|s| s.as_str())
            .unwrap_or("?")
            .to_string(),
        triage: f
            .get("triage")
            .and_then(|s| s.as_str())
            .unwrap_or("candidate")
            .to_string(),
        ub_kind: f
            .get("ub_kind")
            .and_then(|s| s.as_str())
            .unwrap_or("")
            .to_string(),
        anchor: anchor_of(top),
    }
}

fn group(hits: Vec<Hit>) -> Vec<Group> {
    let mut map: BTreeMap<(Bucket, bool, String), Group> = BTreeMap::new();
    for h in hits {
        let key = group_key(&h);
        let bucket = key.0;
        let injected = key.1;
        let anchor = h.anchor.clone();
        map.entry(key)
            .or_insert_with(|| Group {
                bucket,
                injected,
                anchor,
                api: h.api.clone(),
                hits: Vec::new(),
            })
            .hits
            .push(h);
    }
    let mut out: Vec<Group> = map.into_values().collect();
    for g in &mut out {
        g.hits.sort_by_key(|h| h.round);
    }
    out.sort_by(|a, b| {
        (a.bucket as u8)
            .cmp(&(b.bucket as u8))
            .then(a.anchor.cmp(&b.anchor))
            .then(a.api.cmp(&b.api))
    });
    out
}

/// 渲染报告文本。
pub fn render(base: &Path, groups: &[Group]) -> String {
    let confirmed: Vec<&Group> = groups.iter().filter(|g| g.bucket == Bucket::Confirmed).collect();
    let ub: Vec<&Group> = groups.iter().filter(|g| g.bucket == Bucket::Ub).collect();
    let dos: Vec<&Group> = groups.iter().filter(|g| g.bucket == Bucket::Dos).collect();
    let suspected: Vec<&Group> = groups.iter().filter(|g| g.bucket == Bucket::Suspected).collect();
    let harness_contract: Vec<&Group> = groups
        .iter()
        .filter(|g| g.bucket == Bucket::HarnessContract)
        .collect();
    let crate_name = groups
        .iter()
        .flat_map(|g| g.hits.iter())
        .map(|h| h.crate_name.clone())
        .find(|s| !s.is_empty())
        .unwrap_or_else(|| "?".to_string());
    let crate_version = groups
        .iter()
        .flat_map(|g| g.hits.iter())
        .map(|h| h.crate_version.clone())
        .find(|s| !s.is_empty())
        .unwrap_or_default();
    let hits_of = |rows: &[&Group]| rows.iter().map(|g| g.hits.len()).sum::<usize>();
    let injected_n = confirmed.iter().filter(|g| g.injected).count();
    let src_root = base.join("src");
    let mut out = String::new();
    out.push_str(&format!(
        "# 漏洞报告：{} {}\n\n",
        crate_name,
        if crate_version.is_empty() { "" } else { &crate_version }
    ));
    out.push_str(&format!("- 来源：`{}`\n", base.display()));
    out.push_str(&format!(
        "- 已确认的内存安全缺陷（E0/E1：可复现 + **带类型**的 sanitizer 硬证据）：**{}** 条（{} 次命中{}）\n\
         - 确定性 UB（非内存安全：UBSan 检查报告；**不影响内存安全，需人工定级**）：**{}** 条（{} 次命中）\n\
         - DoS（发布版可达的确定性崩溃，需人工核对责任归属）：**{}** 条（{} 次命中）\n\
         - 疑似（证据不足或非确定性，需人工判断）：**{}** 条（{} 次命中，按源码位置合并）\n",
        confirmed.len(),
        hits_of(&confirmed),
        if injected_n > 0 {
            format!("，其中注入靶子 {injected_n}")
        } else {
            String::new()
        },
        ub.len(),
        hits_of(&ub),
        dos.len(),
        hits_of(&dos),
        suspected.len(),
        hits_of(&suspected)
    ));
    out.push_str(
        "\n> 确定 = 账本里有硬证据（sanitizer / oracle / UB 检查报告）；\n\
         > DoS = 发布版可达的确定性 panic，**但「是库违约还是调用方违约」仍需人工核对**；\n\
         > 疑似 = 可复现但证据不够硬，需人工判断。\n",
    );
    out.push_str("\n> 疑似条目多半是 panic 类。判断危害时，先按发布版语义重放（关掉\n> overflow-checks / debug-assertions）：只在调试断言下成立的应排除。\n");

    out.push_str(
        "\n> UB 栏 = UBSan 报出的确定性未定义行为，但**不是**越界或释放后使用；\n\
         > 提交上游时按「加固 / UB」报，不要写成内存破坏。\n",
    );
    let mut section = |title: &str, rows: &[&Group], empty: &str| {
        out.push_str(&format!("\n## {title}\n\n"));
        if rows.is_empty() {
            out.push_str(empty);
            out.push('\n');
            return;
        }
        for (i, g) in rows.iter().enumerate() {
            let h0 = &g.hits[0];
            let anchor_where = if g.anchor.is_empty() {
                "（锚点未解析）".to_string()
            } else if g.anchor.starts_with("src/")
                || Path::new(&g.anchor).starts_with(&src_root)
            {
                String::new()
            } else {
                "（**不在 crate 源码里**，可能是 core/std/harness）".to_string()
            };
            out.push_str(&format!(
                "\n### {}. `{}`（{}）{}{}\n\n",
                i + 1,
                g.api,
                if g.anchor.is_empty() { "-" } else { &g.anchor },
                anchor_where,
                if g.injected { " \u{3010}注入靶子\u{3011}" } else { "" }
            ));
            out.push_str(&format!(
                "- 证据类别：`{}`；重放：{}/3\n",
                h0.evidence, h0.replays
            ));
            out.push_str(&format!(
                "- 命中轮次：{}\n",
                g.hits
                    .iter()
                    .map(|h| format!("r{}", h.round))
                    .collect::<Vec<_>>()
                    .join("、")
            ));
            out.push_str(&format!("- 期望/实际：{}\n", h0.expected));
            out.push_str(&format!("- 输入：`{}`\n", h0.input));
            out.push_str(&format!("- 复现：`{}`\n", h0.repro));
            if g.hits.len() > 1 {
                out.push_str("- 同一点的其他输入：\n");
                for h in &g.hits[1..] {
                    out.push_str(&format!("  - `{}`\n", h.input));
                }
            }
        }
    };
    section("一、确定的内存安全漏洞", &confirmed, "（无）");
    section("二、确定性 UB（非内存安全，需人工定级）", &ub, "（无）");
    section("三、可复现的 DoS（暴露面与查重待人工）", &dos, "（无）");
    section("四、疑似漏洞（需人工判断）", &suspected, "（无）");
    // **契约违约单独一档**（2026-11-26）：降档不删除——artifact/anchor/repro 全部保留，
    // 人工复核可以逐条推翻；但默认不计入 headline，避免把"harness 用错库"写成库漏洞。
    section(
        "五、harness 契约违约（非库漏洞，不参与查重；证据与复现保留）",
        &harness_contract,
        "（无）",
    );
    // **资源类证据必须有消费者**（2026-11-23 审计 P7）：`resource_artifacts.json`
    // 之前只有写者没有读者 → 盘上的 timeout-*/oom-* 永远不会出现在报告里，
    // "DoS 栏恒 0"不是没抓到，是没人读。
    if let Some(sec) = render_resource_artifacts(base) {
        out.push_str(&sec);
    }
    // **确认阶段留下的 suspected 必须有读者**（2026-11-28）：orchestrator 写
    // `state/suspected_summary.json`，此前只写不读 —— 等于把"可复现但没确认"的证据
    // 静默销毁。这一节就是它的出口：逐条列 artifact / 判据 / site / reason。
    if let Some(sec) = render_suspected_summary(base) {
        out.push_str(&sec);
    }
    // **UB 运行期检查与 Miri 回放必须有读者**（2026-11-28 审计 #5）：
    // 这两类证据结构上进不了 `HARD_EVIDENCE_KINDS` 白名单（白名单只认
    // sanitizer / oracle-assert），如果不单列一节，投入等于白跑。
    if let Some(sec) = render_ub_checks(base) {
        out.push_str(&sec);
    }
    if let Some(sec) = render_miri_replay(base) {
        out.push_str(&sec);
    }
    // **降档必须写清楚**（2026-11-28）：oracle 断言失败而失败帧落在 `fuzz_targets/` 时
    // 归因是 `unknown`（`code=harness_model_expected`），不是 library-contract。
    // 报告要明说，否则读者会以为"疑似"里都是库缺陷。
    out.push_str(
        "\n> **口径说明**\n\
         > - `crash_inputs` 是落盘崩溃证据（crash/leak/timeout/oom/seed）的**输入数**。\n\
         > - `evidence_fingerprints` 只统计**被重放探测到的**崩溃（`probe_coverage=X/Y`）\n\
         >   解析出的唯一指纹，是证据的**下界**，**不是独立缺陷数**，不能与 `crash_inputs`\n\
         >   相加或互换；`evidence_fingerprints=null` 表示至少一路有崩溃输入但无可比账本，\n\
         >   整轮证据数不可加总。\n\
         > - oracle 断言失败但失败帧落在 `fuzz_targets/` 的条目按 `unknown` 归因\n\
         >   （期望值可能来自 harness 自建模型），只进第四节疑似，不计入库契约缺陷。\n",
    );
    out
}

/// 扫各轮 `findings/*.json`，把 `evidence_kind == "ub-precondition"` 的单列一节。
///
/// 为什么单列：这类是 `-Zub-checks` 报的"unsafe 前置条件被违反"，不是 sanitizer 报告，
/// 结构上进不了 confirmed 白名单；但它是真 UB，必须逐条可见。
fn render_ub_checks(base: &Path) -> Option<String> {
    let Ok(rd) = std::fs::read_dir(base) else {
        return None;
    };
    let mut rounds: Vec<PathBuf> = rd
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .and_then(|n| n.strip_prefix('r'))
                .and_then(|n| n.parse::<u64>().ok())
                .is_some()
        })
        .collect();
    rounds.sort();
    let mut rows: Vec<(String, String, String)> = Vec::new();
    for r in &rounds {
        let Ok(it) = std::fs::read_dir(r.join("findings")) else {
            continue;
        };
        for e in it.flatten() {
            let p = e.path();
            if p.extension().and_then(|x| x.to_str()) != Some("json") {
                continue;
            }
            let Ok(text) = std::fs::read_to_string(&p) else {
                continue;
            };
            let Ok(v) = serde_json::from_str::<Value>(&text) else {
                continue;
            };
            if v.get("evidence_kind").and_then(|x| x.as_str()) != Some("ub-precondition") {
                continue;
            }
            let round = r.file_name().unwrap_or_default().to_string_lossy().to_string();
            let api = v
                .get("api_impl")
                .and_then(|x| x.as_str())
                .unwrap_or("(unknown)")
                .to_string();
            let input = v
                .get("trigger_input")
                .and_then(|x| x.get("file"))
                .and_then(|x| x.as_str())
                .unwrap_or("(no input)")
                .to_string();
            rows.push((round, api, input));
        }
    }
    if rows.is_empty() {
        return None;
    }
    let mut out = String::new();
    out.push_str(
        "\n## 七、UB 运行期检查（`-Zub-checks`，不计入 headline）\n\n         这些是 **unsafe 前置条件被违反**（ASan 可能静默的那一类）。白名单只认          sanitizer/oracle-assert，所以它们不会进 confirmed——但它们是真 UB，必须逐条可见。\n\n",
    );
    for (round, api, input) in rows.iter().take(50) {
        out.push_str(&format!("- `{round}` `{api}`：输入 `{input}`\n"));
    }
    Some(out)
}

/// 读各轮 `state/miri_replay.json`，渲染 Miri 回放结果（N/M 必须同时出现）。
fn render_miri_replay(base: &Path) -> Option<String> {
    let Ok(rd) = std::fs::read_dir(base) else {
        return None;
    };
    let mut rounds: Vec<PathBuf> = rd
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .and_then(|n| n.strip_prefix('r'))
                .and_then(|n| n.parse::<u64>().ok())
                .is_some()
        })
        .collect();
    rounds.sort();
    let mut total_n = 0u64;
    let mut total_m = 0u64;
    let mut rows: Vec<(String, String)> = Vec::new();
    let mut status = String::new();
    for r in &rounds {
        let p = r.join("state/miri_replay.json");
        let Ok(text) = std::fs::read_to_string(&p) else {
            continue;
        };
        let Ok(v) = serde_json::from_str::<Value>(&text) else {
            continue;
        };
        total_n += v.get("replayed").and_then(|x| x.as_u64()).unwrap_or(0);
        total_m += v.get("ub").and_then(|x| x.as_u64()).unwrap_or(0);
        if status.is_empty() {
            status = v
                .get("status")
                .and_then(|x| x.as_str())
                .unwrap_or("ok")
                .to_string();
        }
        if let Some(items) = v.get("items").and_then(|x| x.as_array()) {
            for it in items {
                let anchor = it
                    .get("anchor")
                    .and_then(|x| x.as_str())
                    .unwrap_or("(无锚点)")
                    .to_string();
                let kind = it
                    .get("ub_kind")
                    .and_then(|x| x.as_str())
                    .unwrap_or("miri UB")
                    .to_string();
                rows.push((kind, anchor));
            }
        }
    }
    if total_n == 0 && rows.is_empty() {
        return None;
    }
    let mut out = String::new();
    out.push_str(&format!(
        "\n## 八、Miri 回放（旁路检查器，不计入 headline）\n\n         已回放 **{total_n}** 条语料，命中 UB **{total_m}** 条（status={status}）。\n         这两个数必须同时读：`{total_n}=0` 表示没跑，不表示没有 UB。\n\n",
    ));
    for (kind, anchor) in rows.iter().take(50) {
        out.push_str(&format!("- `{anchor}`：{kind}\n"));
    }
    Some(out)
}

/// 读一份 `suspected_summary.json` 的文本，抽出 (lane, artifact, verdict, site, reason)。
///
/// 纯函数（不读盘），便于单测覆盖 JSON 形状。
fn parse_suspected_summary(text: &str) -> Vec<(String, String, String, Option<String>, String)> {
    let Ok(v) = serde_json::from_str::<Value>(text) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let Some(lanes) = v.get("lanes").and_then(|x| x.as_array()) else {
        return out;
    };
    for lane in lanes {
        let id = lane
            .get("lane")
            .map(|x| x.to_string().trim_matches('"').to_string())
            .unwrap_or_else(|| "?".to_string());
        let Some(items) = lane.get("items").and_then(|x| x.as_array()) else {
            continue;
        };
        for it in items {
            let artifact = it
                .get("artifact")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_string();
            let verdict = it
                .get("verdict")
                .and_then(|x| x.as_str())
                .unwrap_or("unverified")
                .to_string();
            let site = it.get("site").and_then(|x| x.as_str()).map(str::to_string);
            let reason = it
                .get("reason")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_string();
            out.push((id.clone(), artifact, verdict, site, reason));
        }
    }
    out
}

/// 把各轮 `state/suspected_summary.json` 渲染成一节（无文件/无条目返回 None）。
fn render_suspected_summary(base: &Path) -> Option<String> {
    let Ok(rd) = std::fs::read_dir(base) else {
        return None;
    };
    let mut rounds: Vec<PathBuf> = rd
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .and_then(|n| n.strip_prefix('r'))
                .and_then(|n| n.parse::<u64>().ok())
                .is_some()
        })
        .collect();
    rounds.sort();
    let mut rows: Vec<(String, String, String, Option<String>, String)> = Vec::new();
    for r in &rounds {
        let p = r.join("state/suspected_summary.json");
        let Ok(text) = std::fs::read_to_string(&p) else {
            continue;
        };
        for row in parse_suspected_summary(&text) {
            rows.push(row);
        }
    }
    if rows.is_empty() {
        return None;
    }
    let mut out = String::new();
    out.push_str(&format!(
        "\n## 六、未确认样本（confirm 阶段留下，需人工判断）\n\n共 {} 条。判据：         `not_reproduced` = 重放 0 次崩；`flaky` = 1/3；`unverified` = 凑不满重放。\n         这些**不是**库漏洞，也**不是**没有发现 —— 证据与 site 都在，只是机械判据不敢认。\n\n",
        rows.len()
    ));
    for (lane, artifact, verdict, site, reason) in rows.iter().take(50) {
        let site = site.as_deref().unwrap_or("（无锚点）");
        out.push_str(&format!(
            "- lane `{lane}` `{verdict}` `{site}`\n  - artifact：`{artifact}`\n  - 原因：{reason}\n"
        ));
    }
    if rows.len() > 50 {
        out.push_str(&format!("\n（其余 {} 条见各轮 `state/suspected_summary.json`）\n", rows.len() - 50));
    }
    Some(out)
}

/// 把 `<base>/resource_artifacts.json` 渲染成一节（没有该文件或为空则返回 None）。
///
/// 只陈述**盘上有什么**（种类、数量、体积、代表路径），不判责任归属：
/// 资源类证据的责任（库违约 vs 调用方违约）仍需人工核对，与第三节口径一致。
fn render_resource_artifacts(base: &Path) -> Option<String> {
    // **写者在轮目录，读者在 base**（2026-11-23 审计阻断 2）：orchestrator 写的是
    // `<base>/r<N>/resource_artifacts.json`，旧实现只读 `<base>/` 根 →
    // 生产环境永远返回 None（单测之所以绿，是因为测试把文件造在了 base）。
    // 顺序：base 根 → 最新的 r*/ → attempts/*/。
    fn find_resource_file(dir: &Path, depth: u8) -> Option<std::path::PathBuf> {
        let p = dir.join("resource_artifacts.json");
        if p.is_file() {
            return Some(p);
        }
        if depth == 0 {
            return None;
        }
        let mut rounds: Vec<std::path::PathBuf> = std::fs::read_dir(dir)
            .ok()?
            .flatten()
            .map(|e| e.path())
            .filter(|p| {
                p.is_dir()
                    && p.file_name()
                        .map(|n| {
                            let n = n.to_string_lossy();
                            n.starts_with('r') || n == "attempts"
                        })
                        .unwrap_or(false)
            })
            .collect();
        rounds.sort();
        for r in rounds.iter().rev() {
            if let Some(p) = find_resource_file(r, depth - 1) {
                return Some(p);
            }
        }
        None
    }
    let path = find_resource_file(base, 2)?;
    let text = std::fs::read_to_string(&path).ok()?;
    let v: serde_json::Value = serde_json::from_str(&text).ok()?;
    let items = v.get("items")?.as_array()?;
    if items.is_empty() {
        return None;
    }
    let mut out = String::new();
    out.push_str("\n## 五、资源类证据（timeout / OOM，需人工核对责任归属）\n\n");
    out.push_str(&format!(
        "- 本文件由轮末扫描产出：timeout **{}** 个 / OOM **{}** 个（最多列 20 条）\n",
        v.get("timeout").and_then(|x| x.as_u64()).unwrap_or(0),
        v.get("oom").and_then(|x| x.as_u64()).unwrap_or(0),
    ));
    out.push_str("\n| 槽位 | 种类 | 字节 | 输入 |\n|---|---|---|---|\n");
    for it in items.iter().take(20) {
        let slot = it.get("slot").and_then(|x| x.as_str()).unwrap_or("?");
        let kind = it.get("kind").and_then(|x| x.as_str()).unwrap_or("?");
        let bytes = it.get("bytes").and_then(|x| x.as_u64()).unwrap_or(0);
        let path = it.get("path").and_then(|x| x.as_str()).unwrap_or("?");
        out.push_str(&format!("| {slot} | {kind} | {bytes} | `{path}` |\n"));
    }
    out.push_str(
        "\n> 资源类条目**没有**经过 3 次内存安全确认（按设计跳过，否则单条 60s 会拖死整轮）；\n\
         > 它们说明「某个输入让目标超时/OOM」，是否算缺陷取决于部署条件，需人工判断。\n",
    );
    Some(out)
}

/// 生成并写入 `<base>/findings-report.md`。
pub fn run(args: ReportArgs) -> Result<(), FaioError> {
    let raw = load(&args.base)?;
    let groups = group(raw.into_iter().map(|(n, v)| hit_of(n, &v)).collect());
    let md = render(&args.base, &groups);
    let path = args.base.join("findings-report.md");
    faio_store::atomic::atomic_write(&path, md.as_bytes())?;
    let res_n = std::fs::read_to_string(args.base.join("resource_artifacts.json"))
        .ok()
        .and_then(|t| serde_json::from_str::<serde_json::Value>(&t).ok())
        .and_then(|v| v.get("items").and_then(|x| x.as_array()).map(|a| a.len()))
        .unwrap_or(0);
    println!(
        "report: 确定 {} / DoS {} / 疑似 {} / 资源类 {} → {}",
        groups.iter().filter(|g| g.bucket == Bucket::Confirmed).count(),
        groups.iter().filter(|g| g.bucket == Bucket::Dos).count(),
        groups.iter().filter(|g| g.bucket == Bucket::Suspected).count(),
        res_n,
        path.display()
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 第4项回归：suspected 账本必须能被解析成报告行（原来只写不读）。
    #[test]
    fn suspected_summary_parses_into_rows() {
        let text = r#"{"lanes":[{"lane":"0004","items":[
            {"artifact":"/r/fuzzers/fuzzer_0004/crash-x","verdict":"flaky","site":"src/lib.rs:60","reason":"1/3 崩"},
            {"artifact":"/r/fuzzers/fuzzer_0004/crash-y","verdict":"not_reproduced","site":null,"reason":"0 次崩"}
        ]}]}"#;
        let rows = parse_suspected_summary(text);
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].0, "0004");
        assert_eq!(rows[0].1, "/r/fuzzers/fuzzer_0004/crash-x");
        assert_eq!(rows[0].2, "flaky");
        assert_eq!(rows[0].3.as_deref(), Some("src/lib.rs:60"));
        assert_eq!(rows[1].3, None);
    }

    /// #5 回归：Miri 回放必须渲染出 N 与 M 两个数（只报 M=0 等于"看不见的零"）。
    #[test]
    fn miri_replay_section_reports_replayed_and_ub_counts() {
        let base = std::env::temp_dir().join(format!("faio-miri-sec-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(base.join("r1/state")).unwrap();
        std::fs::write(
            base.join("r1/state/miri_replay.json"),
            serde_json::json!({
                "schema_version": 1,
                "status": "ok",
                "replayed": 7,
                "ub": 1,
                "inputs_considered": 9,
                "items": [{"harness": "0001", "artifact": "/x/crash-a", "ub_kind": "Undefined Behavior: out of bounds", "anchor": "src/lib.rs:44:9"}]
            })
            .to_string(),
        )
        .unwrap();
        let sec = render_miri_replay(&base).expect("应渲染");
        assert!(sec.contains("已回放 **7**"), "{sec}");
        assert!(sec.contains("命中 UB **1**"), "{sec}");
        assert!(sec.contains("src/lib.rs:44:9"), "{sec}");
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn miri_section_absent_without_file() {
        let base = std::env::temp_dir().join(format!("faio-miri-none-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        assert!(render_miri_replay(&base).is_none());
    }

    #[test]
    fn malformed_suspected_summary_is_empty_not_panic() {
        assert!(parse_suspected_summary("not json").is_empty());
        assert!(parse_suspected_summary("{}").is_empty());
    }

    use super::*;
    use serde_json::json;

    fn base(tag: &str) -> PathBuf {
        let b = std::env::temp_dir().join(format!("ff-report-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&b);
        std::fs::create_dir_all(&b).expect("base");
        b
    }

    fn finding(b: &Path, triage: &str, top: &str) -> Value {
        let input = b.join("in.bin");
        std::fs::write(&input, b"x").expect("input");
        json!({
            "api_impl": "Image::from_reader",
            "trigger_input": {"path": input.display().to_string(), "sha256": "a", "bytes": 1},
            "expected_vs_actual": "expected exit=0",
            "repro_command": "harness in.bin",
            "replays": [
                {"exit_code": -1, "stack_top": top},
                {"exit_code": -1, "stack_top": top},
                {"exit_code": -1, "stack_top": top}
            ],
            "triage": triage,
            "evidence_kind": "unknown"
        })
    }

    fn write(b: &Path, round: &str, name: &str, v: &Value) {
        let d = b.join(round).join("findings");
        std::fs::create_dir_all(&d).expect("dir");
        std::fs::write(d.join(name), serde_json::to_vec(v).expect("json")).expect("write");
    }

    /// 回归（2026-11-23 审计阻断 2）：资源文件写在**轮目录**，读者必须能找到。
    /// 旧实现只读 `<base>/resource_artifacts.json` → 生产环境永远是 None。
    #[test]
    fn resource_artifacts_found_in_round_dir() {
        let b = base("res-round");
        let rd = b.join("r2");
        std::fs::create_dir_all(&rd).unwrap();
        std::fs::write(
            rd.join("resource_artifacts.json"),
            serde_json::to_vec(&json!({
                "round": 2, "timeout": 1, "oom": 0,
                "items": [{"slot":"0001","kind":"timeout","path":"/x/timeout-z","bytes":8}]
            }))
            .unwrap(),
        )
        .unwrap();
        let md = render(&b, &[]);
        assert!(md.contains("timeout-z"), "必须从轮目录读到：{md}");
        let _ = std::fs::remove_dir_all(&b);
    }

    /// 回归（2026-11-23 审计 P7）：资源类证据必须有消费者。
    #[test]
    fn resource_artifacts_are_rendered() {
        let b = base("res");
        std::fs::write(
            b.join("resource_artifacts.json"),
            serde_json::to_vec(&json!({
                "round": 2, "timeout": 2, "oom": 1,
                "items": [
                    {"slot":"0001","kind":"timeout","path":"/x/timeout-a","bytes":24},
                    {"slot":"0002","kind":"oom","path":"/x/oom-b","bytes":32}
                ]
            }))
            .unwrap(),
        )
        .unwrap();
        let md = render(&b, &[]);
        assert!(md.contains("资源类证据"), "必须有资源类一节：{md}");
        assert!(md.contains("timeout-a"), "必须列出代表输入：{md}");
        assert!(md.contains("没有"), "必须声明未经 3 次确认：{md}");
        std::fs::write(b.join("resource_artifacts.json"), b"{}").unwrap();
        assert!(!render(&b, &[]).contains("资源类证据"));
        let _ = std::fs::remove_dir_all(&b);
    }

    #[test]
    fn anchor_prefers_any_parsable_frame() {
        let top = "panicked at src/a.rs:10:4";
        assert_eq!(anchor_of(top), "src/a.rs:10");
        assert_eq!(anchor_of("panicked at src/a.rs:10"), "src/a.rs:10");
        assert_eq!(anchor_of("panicked without position"), "");
        assert_eq!(anchor_of(""), "");
    }

    #[test]
    fn archived_attempts_are_still_reported() {
        // 修好一个问题后重跑，旧轮会被移到 attempts/rN-<ts>/。报告必须还能读到它，
        // 否则那一轮已经确认的漏洞会从最终报告里消失（专家评审指出的具体路径）。
        let b = base("archived");
        let top = "panicked at /x/src/decoder/image.rs:373:20";
        let f = finding(&b, "confirmed-dos", top);

        let ad = b.join("attempts/r1-999/findings");
        std::fs::create_dir_all(&ad).expect("attempts");
        std::fs::write(ad.join("r1-0001.json"), serde_json::to_vec(&f).expect("json"))
            .expect("write");

        // 当前轮也有同一条 → 归档那份不许重复计入。
        write(&b, "r2", "r2-0001.json", &f);
        assert_eq!(load(&b).expect("load").len(), 1, "同内容不许重复计入");

        // 只存在于归档里的独立 finding 必须保留。
        let other = finding(&b, "confirmed-dos", "panicked at /x/src/decoder/other.rs:9:1");
        std::fs::write(ad.join("r1-0002.json"), serde_json::to_vec(&other).expect("json"))
            .expect("write");
        let raw = load(&b).expect("load");
        assert_eq!(raw.len(), 2, "归档里的独立 finding 必须保留");
        assert!(
            raw.iter().any(|(n, _)| *n == 1),
            "归档要归到它原本的轮号上: {:?}",
            raw.iter().map(|(n, _)| *n).collect::<Vec<_>>()
        );
        let _ = std::fs::remove_dir_all(&b);
    }

    #[test]
    fn injected_is_tagged_and_counted_separately() {
        let b = base("injected");
        let top = "panicked at /x/src/decoder/image.rs:373:20";
        write(&b, "r1", "r1-0001.json", &finding(&b, "confirmed-injected", top));
        let raw = load(&b).expect("load");
        let groups = group(raw.into_iter().map(|(n, v)| hit_of(n, &v)).collect());
        assert!(groups[0].injected);
        let md = render(&b, &groups);
        assert!(md.contains("注入靶子"), "{md}");
        assert!(md.contains("其中注入靶子 1"), "{md}");
    }

    #[test]
    fn no_anchor_does_not_merge_different_apis() {
        let b = base("noanchor");
        let mut a = finding(&b, "candidate", "panicked without position");
        let mut c = finding(&b, "candidate", "panicked without position");
        a["api_impl"] = json!("foo::a");
        c["api_impl"] = json!("foo::b");
        write(&b, "r1", "r1-0001.json", &a);
        write(&b, "r1", "r1-0002.json", &c);
        let raw = load(&b).expect("load");
        let groups = group(raw.into_iter().map(|(n, v)| hit_of(n, &v)).collect());
        assert_eq!(
            groups.len(),
            2,
            "无锚点时不能把不同 API 并成一条: {:?}",
            groups.iter().map(|g| &g.api).collect::<Vec<_>>()
        );
    }

    /// 回归（2026-11-21）：UBSan 类确定性缺陷必须进"UB 栏"，不能混进内存安全栏。
    #[test]
    fn ub_kind_separates_from_memory_safety() {
        let mk = |ub: &str, anchor: &str| {
            serde_json::json!({
                "triage": "confirmed",
                "evidence_kind": "sanitizer",
                "ub_kind": ub,
                "api_impl": anchor,
                "trigger_input": {"path": "/x/a"},
                "expected_vs_actual": "boom",
                "repro_command": "/bin/h /x/a",
                "replays": [{"stack_top": anchor}],
            })
        };
        let groups = group(vec![
            hit_of(1, &mk("enum-load", "src/a.cc:260")),
            hit_of(1, &mk("", "src/b.cc:10")),
        ]);
        let md = render(std::path::Path::new("/base"), &groups);
        assert!(md.contains("## 二、确定性 UB"), "{md}");
        assert!(md.contains("src/a.cc:260"), "UB 条目必须在 UB 栏：{md}");
        assert!(md.contains("## 一、确定的内存安全漏洞"), "{md}");
        assert!(md.contains("src/b.cc:10"), "{md}");
    }

    #[test]
    fn two_sections_and_merge_by_anchor() {
        let b = base("two");
        let top = "thread '<unnamed>' panicked at /x/src/decoder/image.rs:373:20";
        write(&b, "r1", "r1-0001.json", &finding(&b, "confirmed", top));
        write(&b, "r2", "r2-0001.json", &finding(&b, "candidate", top));
        let raw = load(&b).expect("load");
        let groups = group(raw.into_iter().map(|(n, v)| hit_of(n, &v)).collect());
        assert_eq!(groups.len(), 2, "确定/疑似各一组，不跨桶合并");
        let md = render(&b, &groups);
        assert!(md.contains("## 一、确定的内存安全漏洞"));
        assert!(md.contains("## 四、疑似漏洞"));
        assert!(md.contains("Image::from_reader"));
        assert!(md.contains("/x/src/decoder/image.rs:373"));
    }

    #[test]
    fn same_bucket_merges_rounds_and_lists_inputs() {
        let b = base("merge");
        let top = "thread panicked at /x/src/a.rs:10:4";
        write(&b, "r1", "r1-0001.json", &finding(&b, "candidate", top));
        write(&b, "r3", "r3-0001.json", &finding(&b, "candidate", top));
        let raw = load(&b).expect("load");
        let groups = group(raw.into_iter().map(|(n, v)| hit_of(n, &v)).collect());
        assert_eq!(groups.len(), 1);
        assert_eq!(groups[0].hits.len(), 2);
        let md = render(&b, &groups);
        assert!(md.contains("r1、r3"), "{md}");
        assert!(md.contains("其他输入"), "{md}");
    }

    #[test]
    fn empty_run_says_none() {
        let b = base("empty");
        let raw = load(&b).expect("load");
        assert!(raw.is_empty());
        let md = render(&b, &[]);
        assert!(md.contains("（无）"));
    }

    #[test]
    fn writes_findings_report_file() {
        let b = base("write");
        let top = "thread panicked at src/a.rs:1:1";
        write(&b, "r1", "r1-0001.json", &finding(&b, "candidate", top));
        run(ReportArgs { base: b.clone() }).expect("run");
        assert!(b.join("findings-report.md").is_file());
        let md = std::fs::read_to_string(b.join("findings-report.md")).expect("md");
        assert!(md.contains("疑似（证据不足或非确定性，需人工判断）：**1** 条"), "{md}");
    }
}

/// 2026-11-26：契约违约必须单独成栏（降档不删除）。
    /// C/C++ 目标的锚点必须能解析：相对路径 + `.c:line` 是常态。
    #[test]
    fn anchor_of_accepts_c_paths() {
        assert_eq!(
            anchor_of("media_tools/mpeg2_ps.c:1826"),
            "media_tools/mpeg2_ps.c:1826"
        );
        assert_eq!(
            anchor_of("/home/wlk/runs/tcpreplay-1/src/src/tcpedit/plugins/dlt_plugins.c:257"),
            "/home/wlk/runs/tcpreplay-1/src/src/tcpedit/plugins/dlt_plugins.c:257"
        );
        // Rust 侧不回归
        // Rust 侧：去掉列号（`file:line:col` → `file:line`），不回归
        assert_eq!(
            anchor_of("thread 'x' panicked at fuzz_targets/harness_0004.rs:150:17:"),
            "fuzz_targets/harness_0004.rs:150"
        );
        // 非源码锚点仍返回空
        assert_eq!(anchor_of("libc abort"), "");
    }

#[cfg(test)]
mod harness_contract_bucket_tests {
    use super::*;

    fn mk(triage: &str, anchor: &str) -> serde_json::Value {
        serde_json::json!({
            "triage": triage,
            "evidence_kind": "sanitizer",
            "ub_kind": "",
            "api_impl": anchor,
            "trigger_input": {"path": "/x/a"},
            "expected_vs_actual": "boom",
            "repro_command": "/bin/h /x/a",
            "replays": [{"stack_top": anchor}],
        })
    }

    #[test]
    fn harness_contract_has_its_own_section_and_stays_out_of_headline() {
        let groups = group(vec![
            hit_of(1, &mk("harness-contract", "src/glue.c:1615")),
            hit_of(1, &mk("confirmed", "src/lib.c:10")),
        ]);
        let md = render(std::path::Path::new("/base"), &groups);
        assert!(md.contains("## 五、harness 契约违约"), "{md}");
        assert!(md.contains("src/glue.c:1615"), "证据必须保留：{md}");
        // headline 的确认条数不能把契约项算进去
        assert!(md.contains("已确认的内存安全缺陷（E0/E1：可复现 + **带类型**的 sanitizer 硬证据）"));
        let confirmed_line = md
            .lines()
            .find(|l| l.contains("已确认的内存安全缺陷"))
            .unwrap_or("");
        assert!(confirmed_line.contains("**1** 条"), "confirm 只数真漏洞：{confirmed_line}");
    }
}
