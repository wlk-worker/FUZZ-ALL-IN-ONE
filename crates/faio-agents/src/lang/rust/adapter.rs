//! Rust 语言适配器：唯一知道"Rust 怎么编译、怎么跑、覆盖率在哪"的地方。
//!
//! 它把全部语言知识翻译成 `faio_core::CommandSpec`，执行层（faio-exec）不认识 Rust。

use faio_core::*;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// 覆盖率采集脚本模板。`__T__` 换成 target 名，`__CORPUS__` 换成本轮语料目录，
/// `__FUZZ__` 换成 `<crate>/fuzz`，`__TRIPLE__` 换成宿主机 triple。
///
/// 刻意不含 `{}`（Rust format 占位符）以便安全地做字符串替换。
///
/// 语料目录直接作为位置参数交给 `cargo fuzz coverage`：不再复制到 `fuzz/corpus/<T>`
/// —— 那是第三套语料命名，而且 `cp -fn … || true` 会把"复制 0 个文件"变成成功。
const COVERAGE_SCRIPT: &str = r#"set -eu
TRIPLE="__TRIPLE__"
T="__T__"
SRC="__CORPUS__"
ROOT="__ROOT__"
FUZZ="__FUZZ__"
if [ ! -d "$SRC" ]; then echo "coverage: 语料目录不存在 $SRC" >&2; exit 1; fi
cd "$FUZZ"
cargo +nightly fuzz coverage "$T" "$SRC"
PD="coverage/$T/coverage.profdata"
CV="$(rustc --print sysroot)/lib/rustlib/$TRIPLE/bin/llvm-cov"
RAW="coverage/$T/cov.raw.json"
OUT="coverage/$T/cov.json"
# cargo fuzz coverage 自己给 cargo 传 --target-dir（<cwd>/target/<triple>/coverage），
# 插桩产物位置与 CARGO_TARGET_DIR 无关（cargo-fuzz 0.13 project.rs::target_dir）。
BIN="target/$TRIPLE/coverage/$TRIPLE/release/$T"
# **不许回退到非插桩的 release 二进制**：llvm-cov 对它导出会得到空/残缺 profile，
# 而命令仍然成功 —— 那是静默零覆盖。找不到插桩产物就明确失败。
if [ ! -f "$BIN" ]; then echo "coverage: 没有插桩二进制（$T）" >&2; exit 1; fi
"$CV" export -format=text -instr-profile "$PD" "$BIN" > "$RAW"
ROOT=$ROOT RAW=$RAW OUT=$OUT python3 - <<'PYEOF'
import json, os, subprocess
root = os.path.abspath(os.environ['ROOT'])
raw_path = os.environ['RAW']
out_path = os.environ['OUT']
with open(raw_path, encoding='utf-8') as fh:
    raw = json.load(fh)
entry = (raw.get('data') or [{}])[0]
prefix = root + os.sep + 'src'
files = entry.get('files') or []
def keep(func):
    paths = func.get('filenames') or []
    if paths:
        return any(isinstance(p, str) and os.path.abspath(p).startswith(prefix) for p in paths)
    for region in func.get('regions') or []:
        if len(region) > 5 and isinstance(region[5], int):
            idx = region[5]
            if 0 <= idx < len(files):
                fn = files[idx].get('filename', '')
                if os.path.abspath(fn).startswith(prefix):
                    return True
    return False
funcs = [f for f in (entry.get('functions') or []) if keep(f)]
mangled = [f.get('name') for f in funcs if (f.get('name') or '').startswith('_R')]
uniq = list(dict.fromkeys(mangled))
mapping = {}
if uniq:
    try:
        proc = subprocess.run(['rustfilt'], input='\n'.join(uniq), capture_output=True, text=True, timeout=60)
        out = proc.stdout.splitlines()
        if len(out) == len(uniq):
            mapping = dict(zip(uniq, out))
    except Exception:
        mapping = {}
for f in funcs:
    n = f.get('name') or ''
    if n in mapping:
        f['name'] = mapping[n]
entry['functions'] = funcs
with open(out_path, 'w', encoding='utf-8') as fh:
    json.dump(raw, fh, ensure_ascii=False)
print('coverage: kept %d functions, demangled %d' % (len(funcs), len(mapping)))
PYEOF
"#;

/// cargo-fuzz 工程相对目标 crate 根目录的位置。
const FUZZ_DIR: &str = "fuzz";

#[derive(Debug, Clone)]
pub struct RustAdapter {
    /// 目标 crate 根目录（含 `fuzz/` 子目录）。
    pub workspace: PathBuf,
    pub toolchain: String,
}

impl RustAdapter {
    pub fn new(workspace: impl Into<PathBuf>) -> Self {
        Self {
            workspace: workspace.into(),
            toolchain: "+nightly".to_string(),
        }
    }

    /// 固定的 fuzz 构建目录（唯一布局，见 `faio_core::rust_target`）。
    ///
    /// **必须显式设置**：宿主环境里常见的 `CARGO_TARGET_DIR` 会被子进程继承，
    /// 导致 harness 二进制落到外面去（实测踩过：全都跑进 /tmp/target-lead）。
    pub fn fuzz_target_dir(&self) -> PathBuf {
        faio_core::lang::rust::target::target_dir(&self.workspace)
    }

    /// 二进制真实路径：不存在就是 `Err`。
    ///
    /// 旧实现探测一串候选、全落空时返回 `candidates[0]`，错误被推迟到 exec
    /// （表现为"spawn 失败"，而不是"这个 target 没编出来"）。
    pub fn binary_path(&self, target: &str) -> Result<PathBuf> {
        let bin = faio_core::lang::rust::target::binary(&self.workspace, target);
        if bin.is_file() {
            Ok(bin)
        } else {
            Err(FaioError::state(format!(
                "找不到 fuzz 二进制 `{}`（先 `cargo +nightly fuzz build {target}`）",
                bin.display()
            )))
        }
    }
}

/// 递归收集 `.rs` 文件（不跟随符号链接，深度由文件树自然限制）。
fn collect_rs(dir: &Path, out: &mut Vec<PathBuf>) -> std::io::Result<()> {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Ok(());
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            collect_rs(&path, out)?;
        } else if path.extension().and_then(|e| e.to_str()) == Some("rs") {
            out.push(path);
        }
    }
    Ok(())
}

/// 第一版入口抽取：纯源码扫描（M1 会换成 rustdoc JSON + syn）。
fn scan_signals(req: &ReconRequest) -> Result<Signals> {
    let src_root = req.workspace.join("src");
    let mut files = Vec::new();
    collect_rs(&src_root, &mut files).map_err(|e| FaioError::io(&src_root, e))?;

    let mut candidates = Vec::new();
    let mut unsafe_blocks: u32 = 0;
    let mut pub_fns: u32 = 0;

    for file in files {
        let text = std::fs::read_to_string(&file).map_err(|e| FaioError::io(&file, e))?;
        let file_has_unsafe = text.contains("unsafe");
        for (idx, line) in text.lines().enumerate() {
            let trimmed = line.trim_start();
            if trimmed.starts_with("unsafe") {
                unsafe_blocks = unsafe_blocks.saturating_add(1);
            }
            let Some(rest) = trimmed.strip_prefix("pub fn ") else {
                continue;
            };
            let name: String = rest
                .chars()
                .take_while(|c| c.is_alphanumeric() || *c == '_')
                .collect();
            if name.is_empty() {
                continue;
            }
            pub_fns = pub_fns.saturating_add(1);

            let mut score = 1.0_f32;
            let mut kinds = vec![SignalKind::PlainParser];
            if file_has_unsafe {
                score += 2.0;
                kinds.push(SignalKind::SafetyDoc);
            }
            // 与 len/cap/insert/remove 相关的命名，历史上最容易踩不变量
            if ["insert", "remove", "set_len", "truncate", "shrink", "reserve", "drain"]
                .iter()
                .any(|k| name.contains(k))
            {
                score += 1.5;
                kinds.push(SignalKind::NamingPair);
            }

            candidates.push(Candidate {
                id: format!("{}::{}", file.display(), name),
                public_path: format!("{}::{}", req.crate_id, name),
                score,
                signals: kinds,
                safety_doc: None,
                unsafe_blocks: u32::from(file_has_unsafe),
                file: Some(file.clone()),
                line: Some(u32::try_from(idx).unwrap_or(0).saturating_add(1)),
            });
        }
    }

    candidates.sort_by(|a, b| {
        b.score
            .partial_cmp(&a.score)
            .unwrap_or(std::cmp::Ordering::Equal)
    });
    candidates.truncate(req.max_candidates.max(1));

    Ok(Signals {
        crate_id: req.crate_id.clone(),
        unsafe_density: if pub_fns == 0 {
            0.0
        } else {
            unsafe_blocks as f32 / pub_fns as f32
        },
        candidates,
        crate_age_days: None,
        has_existing_fuzz_dir: req.workspace.join(FUZZ_DIR).is_dir(),
    })
}

impl LanguageAdapter for RustAdapter {
    fn id(&self) -> &'static str {
        "rust"
    }

    fn detect(&self, workspace: &Path) -> bool {
        workspace.join("Cargo.toml").is_file()
    }

    fn extract_signals(
        &self,
        req: &ReconRequest,
    ) -> impl std::future::Future<Output = Result<Signals>> + Send {
        let req = req.clone();
        async move { scan_signals(&req) }
    }

    fn scaffold(&self, proposal: &HarnessProposal) -> Result<String> {
        let mut source = proposal.source.clone();
        if !source.contains("#![forbid(unsafe_code)]") {
            source = format!("#![forbid(unsafe_code)]\n{source}");
        }
        Ok(source)
    }

    fn build_spec(&self, ctx: &BuildContext) -> Result<CommandSpec> {
        Ok(CommandSpec::new("cargo", &self.workspace)
            .arg(self.toolchain.clone())
            .arg("fuzz")
            .arg("build")
            .arg(ctx.target.as_str())
            .env(
                "CARGO_TARGET_DIR",
                self.fuzz_target_dir().to_string_lossy().to_string(),
            )
            .timeout(Duration::from_secs(900)))
    }

    fn instance_spec(&self, ctx: &InstanceContext) -> Result<CommandSpec> {
        // 两段式：
        // - 计划阶段：编排层只给占位路径 `<workdir>/fuzzers/<target>/fuzz_target`，
        //   目标名藏在父目录名里，这里换成本 crate 的真实二进制路径；
        // - 实例阶段：faio-exec 传进来的已经是真实路径，直接沿用。
        let binary = if ctx.binary.is_file() {
            ctx.binary.clone()
        } else {
            let target = ctx
                .binary
                .parent()
                .and_then(|parent| parent.file_name())
                .and_then(|name| name.to_str())
                .unwrap_or_default();
            self.binary_path(target)?
        };
        let cwd = binary
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from("."));
        Ok(CommandSpec::new(binary.to_string_lossy().to_string(), cwd)
            .timeout(ctx.duration + Duration::from_secs(60)))
    }

    fn parse_stats(&self, log: &str) -> Option<FuzzStats> {
        let mut stats = FuzzStats::default();
        let mut seen = false;
        let mut take = |line: &str, key: &str| -> Option<u64> {
            line.strip_prefix(key)
                .and_then(|v| v.trim().parse::<u64>().ok())
        };
        for line in log.lines() {
            let line = line.trim();
            if let Some(v) = take(line, "stat::number_of_executed_units:") {
                stats.execs = v;
                seen = true;
            } else if let Some(v) = take(line, "stat::average_exec_per_sec:") {
                stats.exec_per_sec = v;
            } else if let Some(v) = take(line, "stat::peak_rss_mb:") {
                stats.peak_rss_kb = v.saturating_mul(1024);
            } else if let Some(v) = take(line, "stat::new_units_added:") {
                stats.new_units = v;
            }
        }
        if seen {
            Some(stats)
        } else {
            None
        }
    }

    fn coverage_spec(&self, ctx: &CoverageContext) -> Result<CommandSpec> {
        // 三步合一（契约里 coverage_spec 只支持一条命令）：
        // 1. 把本轮运行产生的语料送进 cargo-fuzz 自己的 corpus 目录；
        // 2. cargo fuzz coverage 重新以覆盖率插桩构建并合并 profdata；
        // 3. 用 llvm-cov 导出 JSON。
        // 注意：不吞 stderr——失败时要把真实原因带回 stderr_tail，否则只会看到空的 Exited(1)。
        let target = ctx.target.as_str().to_string();
        let corpus = ctx.fuzz_dir.join(layout::CORPUS).to_string_lossy().to_string();
        let script = COVERAGE_SCRIPT
            .replace("__T__", &target)
            .replace("__CORPUS__", &corpus)
            .replace("__TRIPLE__", faio_core::lang::rust::target::TRIPLE)
            .replace(
                "__FUZZ__",
                &self.workspace.join(FUZZ_DIR).to_string_lossy(),
            )
            .replace("__ROOT__", &self.workspace.to_string_lossy());

        Ok(CommandSpec::new("bash", &self.workspace)
            .arg("-lc")
            .arg(script)
            .env(
                "CARGO_TARGET_DIR",
                self.fuzz_target_dir().to_string_lossy().to_string(),
            )
            .timeout(Duration::from_secs(900)))
    }

    fn coverage_raw_path(&self, ctx: &CoverageContext) -> PathBuf {
        faio_core::lang::rust::target::coverage_dir(&self.workspace, ctx.target.as_str()).join("cov.json")
    }

}

/// `faio campaign` 路径需要的部分：一行一个委托给 `tool_rust`，行为不变。
///
/// 和 `LanguageAdapter` 分开是因为后者不是 dyn-safe（见 `faio_core::HarnessShape`
/// 的文档）。同一个 Rust 语言适配器实现两个 trait，不是两套实现。
impl faio_core::HarnessShape for RustAdapter {
    fn id(&self) -> &'static str {
        "rust"
    }

    fn detect_shape(&self, source: &str) -> faio_core::SourceShape {
        crate::lang::rust::tool::detect_shape(source)
    }

    fn wrap_body(&self, body: &str) -> String {
        crate::lang::rust::tool::wrap_body(body)
    }

    fn is_canonical_body(&self, source: &str) -> bool {
        crate::lang::rust::tool::is_canonical_body(source)
    }

    fn expected_compiled(&self, source: &str) -> Option<String> {
        crate::lang::rust::tool::expected_compiled(source)
    }

    fn compiled_matches(&self, expected: &str, actual: &str) -> bool {
        expected == actual
    }

    /// 形态不合格时回灌给 agent 的契约。
    ///
    /// 审计 2026-11-28：trait 默认是 `None`（`faio-core/traits.rs:229`），C 侧实现了
    /// （`lang/c/lang.rs:229`），**Rust 侧漏了** —— 于是 Rust harness 被判形态不合格时
    /// 拿不到"应该长什么样"的契约，只能靠模型猜。
    fn body_contract(&self) -> Option<&'static str> {
        Some(crate::lang::rust::tool::body_contract())
    }

    fn compile_timeout(&self) -> Duration {
        crate::lang::rust::tool::COMPILE_TIMEOUT
    }

    fn fuzz_timeout(&self) -> Duration {
        crate::lang::rust::tool::FUZZ_TIMEOUT
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_libfuzzer_stats() {
        let log = "stat::number_of_executed_units: 12345\nstat::average_exec_per_sec: 678\nstat::peak_rss_mb: 42\nstat::new_units_added: 7\n";
        let stats = RustAdapter::new(".").parse_stats(log).expect("should parse");
        assert_eq!(stats.execs, 12345);
        assert_eq!(stats.exec_per_sec, 678);
        assert_eq!(stats.peak_rss_kb, 42 * 1024);
        assert_eq!(stats.new_units, 7);
    }

    #[test]
    fn missing_stats_returns_none() {
        assert!(RustAdapter::new(".").parse_stats("noise only").is_none());
    }
}
