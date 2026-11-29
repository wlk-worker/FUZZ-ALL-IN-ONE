//! 确定性 Seed / Dictionary 组件。
//!
//! 这两个位置**不需要 LLM**：种子和词典的答案就在 crate 源码里（字面量、公开 API 名），
//! 机械生成即可。生成是幂等的：已存在的种子/词典不重写。
//!
//! 为什么需要它们：空 corpus 起步时 libFuzzer 只能从零字节开始长输入；
//! 对"字节流当状态机指令"的 harness，先给几组边界种子能更早进入有效状态空间。

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

/// 生成 seeds/ 与 dictionary/；返回（新写种子数，词典路径）。
pub fn ensure(src: &Path, root: &Path) -> (usize, Option<PathBuf>) {
    let seeds = ensure_seeds(src, root);
    let dict = ensure_dictionary(src, root);
    if seeds > 0 || dict.is_some() {
        tracing::info!(seeds, dictionary = ?dict, "确定性种子/词典已生成");
    }
    (seeds, dict)
}

fn ensure_seeds(src: &Path, root: &Path) -> usize {
    let dir = root.join("seeds");
    let _ = std::fs::create_dir_all(&dir);
    // **按 C/C++ 的设计思路**（2026-11-28 用户裁决）：种子里不放跨 harness 的
    // 记录协议，只放两类**语言无关**的东西：
    //   ① 通用边界字节（空 / 1 / 小 / 中 / 大 / 全 0x00 / 全 0xFF / 0x00..0xFF）
    //   ② 从 crate 自己收的真实样本（`harvest_crate_assets`，见函数末尾）
    // 具体某个 harness 吃不吃，交给 seed × harness 验收矩阵，不在这里猜。
    let mut seeds: Vec<(String, Vec<u8>)> = Vec::new();
    seeds.push(("seed_len_0000".to_string(), Vec::new()));
    seeds.push(("seed_len_0001".to_string(), vec![0u8]));
    seeds.push(("seed_len_0008".to_string(), (0u8..8).collect()));
    seeds.push(("seed_len_0064".to_string(), (0u8..64).collect()));
    seeds.push(("seed_len_1024".to_string(), (0u8..=255u8).cycle().take(1024).collect()));
    seeds.push(("seed_all_zero_64".to_string(), vec![0u8; 64]));
    seeds.push(("seed_all_ff_64".to_string(), vec![0xFFu8; 64]));
    seeds.push(("seed_ramp_256".to_string(), (0u8..=255u8).collect()));
    let mut n = 0;
    for (name, bytes) in seeds {
        let p = dir.join(name);
        if !p.is_file() && std::fs::write(&p, &bytes).is_ok() {
            n += 1;
        }
    }
    n + harvest_crate_assets(src, &dir) + harvest_fuzzing_corpora(src, &dir)
}

/// 收集仓库里 **上游 fuzz 语料**（`*/fuzzing/{seed,corpus}`、`test/fuzzing/corpus`）。
///
/// 为什么单独一遍（2026-11-29 POCO 复盘）：`harvest_crate_assets` 的目录清单里
/// 没有 `fuzzing/`，而且它按"文本 = 不是语料"过滤；POCO 的 91 个自带语料大多是
/// 文本/JSON（Net 28 / JSON 17 / Foundation 16 / JWT 16），于是一个都没进来。
///
/// 与普通资产的差别：
/// - 来自 fuzzing 语料目录的文件**豁免**文本过滤与扩展名黑名单（它们就是语料）；
/// - 但保留 basename 拒绝表（`fuzzing/` 里混着 README、build.sh、CMakeLists.txt）；
/// - 单独配额（96 个），不吃普通资产的 64 个限额。
fn harvest_fuzzing_corpora(src: &Path, dir: &Path) -> usize {
    // 96 太小：POCO 单是 Net/fuzzing/seed 下就有 HTTP/Mail 两个子目录、28 个文件，
    // 全树 7 个语料目录合计 100+；给到 256 仍然有界（总量另有 8 MiB 闸）。
    const MAX_FILES: usize = 256;
    const MAX_EACH_TEXT: u64 = 64 * 1024;
    const MAX_EACH_BIN: u64 = 1 << 20;
    const MAX_TOTAL: u64 = 8 << 20;
    let mut dirs: Vec<PathBuf> = Vec::new();
    find_fuzzing_corpus_dirs(src, &mut dirs, 0);
    dirs.sort();
    dirs.dedup();
    let mut n = 0usize;
    let mut total = 0u64;
    for d in dirs {
        if !d.is_dir() {
            continue;
        }
        // **必须递归**：上游常见 `fuzzing/seed/<Format>/*`（POCO 就是 seed/HTTP、seed/Mail）。
        // 只看一层会得到 0 个文件 —— 2026-11-29 实测第一版就是这样。
        let mut files: Vec<PathBuf> = Vec::new();
        walk_assets(&d, &mut files, 0);
        files.retain(|p| p.is_file());
        files.sort();
        if std::env::var_os("FAIO_SEED_DEBUG").is_some() {
            eprintln!("[seed-debug] dir={} files={}", d.display(), files.len());
        }
        for p in files {
            if n >= MAX_FILES || total >= MAX_TOTAL {
                return n;
            }
            let Some(name) = p.file_name().and_then(|x| x.to_str()) else {
                continue;
            };
            if is_corpus_denied(name) {
                continue;
            }
            let Ok(meta) = std::fs::metadata(&p) else {
                continue;
            };
            if meta.len() == 0 {
                continue;
            }
            let text = looks_like_text(&p);
            let cap = if text { MAX_EACH_TEXT } else { MAX_EACH_BIN };
            if meta.len() > cap || total + meta.len() > MAX_TOTAL {
                continue;
            }
            // 名字带来源目录，避免不同 lib 的同名语料互相覆盖
            let rel = p.strip_prefix(src).unwrap_or(&p);
            let dst = dir.join(format!("fuzz_{}", sanitize_rel(rel)));
            if dst.is_file() {
                continue;
            }
            match std::fs::copy(&p, &dst) {
                Ok(_) => {
                    n += 1;
                    total += meta.len();
                }
                Err(e) => {
                    if std::env::var_os("FAIO_SEED_DEBUG").is_some() {
                        eprintln!("[seed-debug] copy failed {} -> {}: {e}", p.display(), dst.display());
                    }
                }
            }
        }
    }
    n
}

/// `fuzzing/` 目录里必须拒掉的文件：文档、脚本、构建文件。
fn is_corpus_denied(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    if lower.starts_with("readme")
        || lower.starts_with("license")
        || lower.starts_with("copying")
        || lower.starts_with("changelog")
        || lower == "makefile"
        || lower == "dockerfile"
        || lower == ".gitignore"
        || lower == "cmakelists.txt"
    {
        return true;
    }
    matches!(
        name.rsplit('.').next().unwrap_or(""),
        "md" | "sh" | "py" | "yml" | "yaml" | "cmake" | "txt~" | "orig" | "rej"
    ) || matches!(
        name.rsplit('.').next().unwrap_or(""),
        // 源码/构建文件不是语料
        "c" | "cc" | "cpp" | "cxx" | "h" | "hh" | "hpp" | "hxx" | "rs" | "am" | "in" | "ac"
    )
}

/// 找 `*/fuzzing/{seed,corpus}` 与 `*/fuzzing/*/corpus` 这类上游语料目录。
fn find_fuzzing_corpus_dirs(dir: &Path, out: &mut Vec<PathBuf>, depth: usize) {
    if depth > 8 {
        return;
    }
    let Ok(rd) = std::fs::read_dir(dir) else {
        return;
    };
    for e in rd.flatten() {
        let p = e.path();
        if !p.is_dir() {
            continue;
        }
        let name = p
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_default();
        if matches!(name.as_str(), "target" | ".git" | "node_modules" | "cmake-build") {
            continue;
        }
        let under_fuzzing = p
            .components()
            .any(|c| c.as_os_str().to_string_lossy() == "fuzzing");
        if under_fuzzing && matches!(name.as_str(), "seed" | "corpus" | "testdata" | "fixtures") {
            out.push(p.clone());
        }
        find_fuzzing_corpus_dirs(&p, out, depth + 1);
    }
}

/// 历史上生成的 3 字节 ops 种子（**已不再生成**）。
///
/// 保留它只为过滤旧 run 目录里残留的 `seed_op_*` 文件：那些文件对现在任何 harness
/// 都没有语义，不该被灌进 corpus。
pub fn is_op_seed(name: &str) -> bool {
    name.starts_with("seed_op_") || name.starts_with("seed_ops_")
}

/// 从 crate 自身收种子：`tests/` 等目录里的二进制资产 + 源码 `include_bytes!` 引用。
///
/// 这是**与具体 crate 无关的机械收集**：字节类目标的合法输入几乎都躺在仓库里，
/// 让工具搬过来，比让 LLM 按源码猜格式可靠得多。已存在的同名文件不重写（幂等）。
fn harvest_crate_assets(src: &Path, dir: &Path) -> usize {
    const MAX_FILES: usize = 64;
    const MAX_EACH: u64 = 1 << 20; // 1 MiB
    const MAX_TOTAL: u64 = 8 << 20; // 8 MiB
    let mut found: Vec<PathBuf> = Vec::new();
    // Rust 的样本常放在 `tests/`、`test/`、`fuzz/corpus/`、`corpus/`；
    // C 的在 `tests|fixtures|testdata|assets|examples`。两类都收，收割器本身语言无关。
    for sub in [
        "tests",
        "test",
        "fixtures",
        "testdata",
        "assets",
        "examples",
        "benches",
        "fuzz/corpus",
        "corpus",
    ] {
        walk_assets(&src.join(sub), &mut found, 0);
    }
    found.extend(include_bytes_refs(src));
    // `include_bytes!` 的路径可能带 `..`（如 `../tests/x`），必须先规整再按内容去重，
    // 否则同一个文件会被 both 遍历与引用各收一份。
    let mut found: Vec<PathBuf> = found
        .into_iter()
        .map(|p| p.canonicalize().unwrap_or(p))
        .collect();
    found.sort();
    found.dedup();
    let mut n = 0usize;
    let mut total = 0u64;
    for p in found {
        if n >= MAX_FILES || total >= MAX_TOTAL {
            break;
        }
        let Ok(meta) = std::fs::metadata(&p) else { continue };
        if !meta.is_file() || meta.len() == 0 || meta.len() > MAX_EACH {
            continue;
        }
        let ext = p.extension().and_then(|e| e.to_str()).unwrap_or("");
        if matches!(
            ext,
            "rs" | "toml" | "lock" | "md" | "json" | "yaml" | "yml" | "txt"
        ) {
            continue;
        }
        // 无扩展名的文本文件（COPYRIGHT / LICENSE / README）不是 fuzz 样本。
        if looks_like_text(&p) {
            continue;
        }
        let rel = p.strip_prefix(src).unwrap_or(&p);
        let name = format!("crate_{}", sanitize_rel(rel));
        let dst = dir.join(&name);
        if dst.is_file() {
            continue;
        }
        if std::fs::copy(&p, &dst).is_ok() {
            n += 1;
            total += meta.len();
        }
    }
    n
}

/// 只按字节判断是不是文本：前 512 字节全为合法 UTF-8 且可打印字符占比 ≥95%。
///
/// 二进制样本（TIFF/JPEG/PNG…）在前缀里就带控制字节，不会被误判；
/// 这条规则与具体格式无关，只是为了避免把 COPYRIGHT/LICENSE 之类当成语料。
fn looks_like_text(path: &Path) -> bool {
    use std::io::Read;
    let Ok(mut f) = std::fs::File::open(path) else {
        return false;
    };
    let mut buf = [0u8; 512];
    let Ok(n) = f.read(&mut buf) else {
        return false;
    };
    let head = &buf[..n];
    if head.is_empty() {
        return true;
    }
    let Ok(s) = std::str::from_utf8(head) else {
        return false;
    };
    let total = s.chars().count();
    let printable = s
        .chars()
        .filter(|c| !c.is_control() || *c == '\n' || *c == '\r' || *c == '\t')
        .count();
    printable * 100 >= total * 95
}

fn walk_assets(dir: &Path, out: &mut Vec<PathBuf>, depth: usize) {
    if depth > 6 {
        return;
    }
    let Ok(it) = std::fs::read_dir(dir) else {
        return;
    };
    for e in it.flatten() {
        let p = e.path();
        if p.is_dir() {
            let name = p
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_default();
            if matches!(name.as_str(), "target" | ".git" | "node_modules") {
                continue;
            }
            walk_assets(&p, out, depth + 1);
        } else if p.is_file() {
            out.push(p);
        }
    }
}

/// 源码里 `include_bytes!("...")` 引用的文件（相对所在 .rs 文件解析）。
fn include_bytes_refs(src: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut stack = vec![src.to_path_buf()];
    let mut budget = 4096usize;
    while let Some(dir) = stack.pop() {
        if budget == 0 {
            break;
        }
        let Ok(it) = std::fs::read_dir(&dir) else { continue };
        for e in it.flatten() {
            if budget == 0 {
                break;
            }
            budget -= 1;
            let p = e.path();
            if p.is_dir() {
                let name = p
                    .file_name()
                    .map(|n| n.to_string_lossy().to_string())
                    .unwrap_or_default();
                if !matches!(name.as_str(), "target" | ".git") {
                    stack.push(p);
                }
                continue;
            }
            if p.extension().map(|x| x == "rs").unwrap_or(false) {
                if let Ok(text) = std::fs::read_to_string(&p) {
                    for lit in include_bytes_literals(&text) {
                        let base = p.parent().unwrap_or(src);
                        let cand = base.join(&lit);
                        if cand.is_file() {
                            out.push(cand);
                        }
                    }
                }
            }
        }
    }
    out
}

fn include_bytes_literals(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = text;
    while let Some(i) = rest.find("include_bytes!(") {
        rest = &rest[i + "include_bytes!(".len()..];
        let Some(start) = rest.find('"') else { break };
        let after = &rest[start + 1..];
        let Some(end) = after.find('"') else { break };
        out.push(after[..end].to_string());
        rest = &after[end + 1..];
    }
    out
}

fn sanitize_rel(rel: &Path) -> String {
    let mut s = String::new();
    for part in rel.components() {
        let piece = part.as_os_str().to_string_lossy();
        if s.is_empty() {
            s.push_str(&piece);
        } else {
            s.push('_');
            s.push_str(&piece);
        }
    }
    let mut out: String = s
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '.' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    if out.len() > 96 {
        out.truncate(96);
    }
    if out.is_empty() {
        out.push_str("asset");
    }
    out
}

/// `seeds/` 下所有普通种子文件名（不含 accepted.json / 临时文件），按名字排序。
pub fn seed_names(dir: &Path) -> Vec<String> {
    let mut out = Vec::new();
    if let Ok(it) = std::fs::read_dir(dir) {
        for e in it.flatten() {
            let name = e.file_name().to_string_lossy().to_string();
            if name == "accepted.json" || name.ends_with(".tmp") || !e.path().is_file() {
                continue;
            }
            out.push(name);
        }
    }
    out.sort();
    out
}

/// 把指定的种子文件复制进 `dst`（同名已存在则跳过）。返回新复制数量。
pub fn copy_seed_files(dir: &Path, names: &[String], dst: &Path) -> u64 {
    let _ = std::fs::create_dir_all(dst);
    let mut n = 0;
    for name in names {
        let src = dir.join(name);
        if !src.is_file() {
            continue;
        }
        let to = dst.join(name);
        if to.exists() {
            continue;
        }
        if std::fs::copy(&src, &to).is_ok() {
            n += 1;
        }
    }
    n
}

/// 把 `src` 目录里的语料并入 `dst`（按文件名去重）。返回新增数量。
///
/// canonical 协议下所有 harness 的输入语义一致，语料可以跨 harness 合并；
/// 这取代了旧的全局 `corpus_merged`（那时协议不一致，并集是污染源）。
pub fn merge_corpus(src: &Path, dst: &Path) -> u64 {
    let _ = std::fs::create_dir_all(dst);
    let mut n = 0;
    if let Ok(it) = std::fs::read_dir(src) {
        for e in it.flatten() {
            let p = e.path();
            if !p.is_file() {
                continue;
            }
            if let Some(name) = p.file_name() {
                let to = dst.join(name);
                if to.exists() {
                    continue;
                }
                if std::fs::copy(&p, &to).is_ok() {
                    n += 1;
                }
            }
        }
    }
    n
}

/// 共享语料目录（跨 harness / 跨轮）。
pub fn shared_corpus_dir(root: &Path) -> PathBuf {
    // campaign 的轮目录是 <base>/rN：共享池必须放在 <base>/corpus_shared，
    // 否则 build_plans（轮首）读的目录和 run_campaign_set（轮末）写的目录不是同一个，
    // 跨轮共享就是死代码。
    let is_round = root
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .map(|n| {
            n.strip_prefix('r')
                .map(|r| !r.is_empty() && r.chars().all(|c| c.is_ascii_digit()))
                .unwrap_or(false)
        })
        .unwrap_or(false);
    if is_round {
        root.parent().unwrap_or(root).join("corpus_shared")
    } else {
        root.join("corpus_shared")
    }
}

/// 仓库自带词典的收割结果（生产与测试共用这一份逻辑，避免两边各写一遍）。
pub struct RepoDictHarvest {
    pub tokens: Vec<Vec<u8>>,
    pub dropped_lines: usize,
    pub files: Vec<serde_json::Value>,
}

/// 读仓库里的 `*.dict` 并按文件**轮转交错**。
///
/// 为什么轮转（2026-11-29 实测）：按文件顺序拼接时，前几个文件就能吃满 256 的配额，
/// `Net/fuzzing/http.dict` 这种最相关的反而被整份挤掉；轮转保证每份词典都有代表。
pub fn collect_repo_dict_tokens(src: &Path) -> RepoDictHarvest {
    let mut per_file: Vec<Vec<Vec<u8>>> = Vec::new();
    let mut dropped_lines = 0usize;
    let mut files: Vec<serde_json::Value> = Vec::new();
    for p in crate::dictionary::discover_repo_dicts(src) {
        let Ok(text) = std::fs::read_to_string(&p) else {
            continue;
        };
        let (toks, drop) = crate::dictionary::parse_dict_bytes(&text);
        dropped_lines += drop;
        files.push(serde_json::json!({
            "path": p.display().to_string(),
            "tokens": toks.len(),
            "dropped_lines": drop,
        }));
        per_file.push(toks);
    }
    let mut tokens: Vec<Vec<u8>> = Vec::new();
    let mut idx = 0usize;
    loop {
        let mut advanced = false;
        for toks in &per_file {
            if let Some(t) = toks.get(idx) {
                tokens.push(t.clone());
                advanced = true;
            }
        }
        if !advanced {
            break;
        }
        idx += 1;
    }
    RepoDictHarvest {
        tokens,
        dropped_lines,
        files,
    }
}

fn ensure_dictionary(src: &Path, root: &Path) -> Option<PathBuf> {
    let dir = root.join("dictionary");
    let path = dir.join("tokens.dict");

    // ① 仓库自带词典（人工精选，配额最高）
    let harvest = collect_repo_dict_tokens(src);
    let repo_tokens = harvest.tokens;
    let dropped = harvest.dropped_lines;
    let dict_sources = harvest.files;

    // ② 源码字符串字面量（语言无关：扩展名来自 `lang::dict_source_exts()`）
    let base = if src.join("src").is_dir() {
        src.join("src")
    } else {
        src.to_path_buf()
    };
    let mut lits: BTreeSet<String> = BTreeSet::new();
    collect(&base, &mut lits);
    let lit_tokens: Vec<Vec<u8>> = lits.iter().map(|s| s.as_bytes().to_vec()).collect();

    if repo_tokens.is_empty() && lit_tokens.is_empty() {
        // 仍要留账本：回答"为什么这轮没有词典"
        write_harvest(root, &dict_sources, dropped, 0, 0, None);
        return None;
    }
    let report = crate::dictionary::upsert(
        &path,
        &[
            (crate::dictionary::TokenSource::RepoDict, repo_tokens.clone()),
            (crate::dictionary::TokenSource::SourceLiteral, lit_tokens.clone()),
        ],
        dropped,
    )
    .ok()?;
    write_harvest(
        root,
        &dict_sources,
        dropped,
        repo_tokens.len(),
        lit_tokens.len(),
        Some(&report),
    );
    Some(path)
}

/// `state/seed_harvest.json`：这次词典/语料到底收了什么、为什么没收进来。
///
/// 没有它，"为什么这轮 dictionary 是 0 / 为什么只用了 3 个语料"只能靠猜
/// （2026-11-29 POCO 复盘就是这么发现"91 个自带语料一个没用上"的）。
fn write_harvest(
    root: &Path,
    dict_sources: &[serde_json::Value],
    dropped_lines: usize,
    repo_tokens: usize,
    literal_tokens: usize,
    report: Option<&crate::dictionary::DictReport>,
) {
    let state = root.join("state");
    let _ = std::fs::create_dir_all(&state);
    let body = serde_json::json!({
        "dict_files": dict_sources.len(),
        "dict_file_details": dict_sources,
        "dropped_lines": dropped_lines,
        "repo_dict_tokens": repo_tokens,
        "source_literal_tokens": literal_tokens,
        "tokens_dict": report,
    });
    let _ = std::fs::write(
        state.join("seed_harvest.json"),
        serde_json::to_vec_pretty(&body).unwrap_or_default(),
    );
}

fn collect(dir: &Path, out: &mut BTreeSet<String>) {
    let Ok(it) = std::fs::read_dir(dir) else {
        return;
    };
    for e in it.flatten() {
        let p = e.path();
        if p.is_dir() {
            let name = p
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_default();
            if matches!(name.as_str(), "target" | ".git" | "tests" | "benches") {
                continue;
            }
            collect(&p, out);
        } else {
            let ext = p.extension().and_then(|x| x.to_str()).unwrap_or("");
            // **语言无关**：扩展名表由 `lang::dict_source_exts()` 回答。
            // 原来硬编码 `.rs` → 纯 C/C++ 目标永远 `dictionary=None`（POCO 实测）。
            if crate::lang::dict_source_exts().contains(&ext) {
                if let Ok(text) = std::fs::read_to_string(&p) {
                    scan(&text, out);
                }
            }
        }
    }
}

fn scan(text: &str, out: &mut BTreeSet<String>) {
    for line in text.lines() {
        let t = line.trim();
        // `pub fn` 名只对 Rust 有意义；C/C++ 抽函数名进 dict 没有价值（还会污染配额）
        if let Some(rest) = t.strip_prefix("pub fn ") {
            if let Some(name) = rest.split(['(', '<']).next() {
                if (3..=24).contains(&name.len())
                    && name
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || c == '_')
                {
                    out.insert(name.to_string());
                }
            }
        }
        // 简单字面量扫描（不处理跨行）；只收可打印 ASCII，保证 dict 文件合法。
        let parts: Vec<&str> = line.split('"').collect();
        for lit in parts.iter().skip(1).step_by(2) {
            let s = lit.trim();
            if (3..=32).contains(&s.len()) && s.chars().all(|c| c.is_ascii_graphic() || c == ' ') {
                out.insert(s.to_string());
            }
        }
    }
}

/// 仅供测试/诊断：对真实源码树跑一遍 fuzz 语料收割，返回收了多少个文件。
pub fn harvest_fuzzing_corpora_for_test(src: &Path, dir: &Path) -> usize {
    harvest_fuzzing_corpora(src, dir)
}

/// 仅供测试/诊断：列出会被当作 fuzz 语料的目录。
pub fn fuzzing_corpus_dirs_for_test(src: &Path) -> Vec<PathBuf> {
    let mut d: Vec<PathBuf> = Vec::new();
    find_fuzzing_corpus_dirs(src, &mut d, 0);
    d.sort();
    d.dedup();
    d
}

/// 逐 harness 验证种子的结果。`matrix[id]` 只含该 harness 实际 exit=0 的种子。
#[derive(Debug, Clone, Default)]
pub struct SeedAcceptance {
    pub matrix: std::collections::BTreeMap<String, Vec<String>>,
    pub total: usize,
    pub usable: usize,
    /// 能让某个 harness 崩掉的种子（`harness_id/seed_name`）。
    ///
    /// 这些**不进** matrix（会崩的种子不该灌进 corpus），但必须落盘：
    /// seed prompt 承诺「崩掉的种子不要删，它可能是真的漏洞线索」，
    /// 崩溃输入本身就是最有价值的信号。落点见 [`SEED_CRASH_DIR`]。
    pub crashed: Vec<String>,
}

/// 崩溃种子的落点（相对轮目录）。
/// 这次退出算不算"真崩溃"。
///
/// 判据（任一成立）：
/// - **信号致死**：`exit >= 128`（128+11=SIGSEGV、128+6=SIGABRT…）；
/// - **sanitizer 明确报告**：ASan/UBSan 报告或 `Assertion ... failed`。
///
/// **不算**：`exit == 1`（libFuzzer 的 usage/超时/oom 都走 1）、
/// 纯 `ERROR: LeakSanitizer`（harness 没释放，是 harness 的错）、
/// 以及任何无 sanitizer 报告的普通非零。
/// 全部 `runtime error:` 行是否都属于**良性截断**类（UBSan 的
/// `implicit-integer-truncation` / `implicit-signed-integer-truncation`）。
///
/// 返回 `true` 仅当：至少有一条 runtime error，且**每一条**都是截断类。
/// 任何一条非截断（signed-overflow / shift / div-by-zero / null / enum-load /
/// bounds…）都返回 `false` —— 那些是有价值的 UB 证据。
fn ub_reports_are_benign_truncation(stderr: &str) -> bool {
    let mut any = false;
    for line in stderr.lines() {
        if !line.contains("runtime error:") {
            continue;
        }
        any = true;
        // **精确组合**（2026-11-30 评审 R-2）：单看 `implicit conversion` 或
        // `changed the value` 会把 sign-change 等非良性 UB 一起吞掉。
        let benign = (line.contains("implicit conversion from type")
            && line.contains("changed the value"))
            || line.contains("implicit truncation")
            || line.contains("implicit-integer-truncation");
        if !benign {
            return false;
        }
    }
    any
}

fn is_real_crash_exit(status: i32, stderr: &str) -> bool {
    if status >= 128 {
        return true;
    }
    // **UBSan 的报错形态和 ASan 不一样**（2026-11-20 实测）：
    // 不开 recover 时它只打
    //   `<file>:<line>:<col>: runtime error: ...`
    //   `SUMMARY: UndefinedBehaviorSanitizer: undefined-behavior ...`
    // 既没有 `ERROR: UndefinedBehaviorSanitizer` 前缀，退出码还是 1。
    // 原来两条判据都覆盖不到 → 一个 6/6 次稳定复现的 UB 报告被判成"没崩"
    // （某 C/C++ 媒体库 v8 实测：codec_enc.cc:53 的 invalid enum load 被丢弃）。
    // **口径与 findings 层统一**（2026-11-30 评审）：`findings.rs::base_evidence_kind`
    // 把 `Assertion`/`Fatal error` 归 `contract-assert`，不在 `HARD_EVIDENCE_KINDS` →
    // 永远进不了 confirmed。但这里曾把裸 `Assertion` 算真崩溃 → 同一个 artifact
    // 执行层当真（驱动 measured/repair/选举）、报告层不认，等于让进化朝 harness
    // 合约缺陷跑。现在只有 sanitizer / UB 报告 / FF-ORACLE-ASSERT 才算真崩溃。
    // **良性 UB 不算崩溃**（2026-11-30 评审）：`tool.rs` 默认启用
    // `implicit-integer-truncation,implicit-signed-integer-truncation`，它们的报告
    // 形态是 `runtime error: implicit conversion from type ... changed the value`。
    // 这类截断在 C 里大量良性存在（哈希/解码器故意依赖），若算真崩溃，
    // 种子验收会把它写成 `crash_reports/seed_*`，等于用噪声驱动 repair/选举。
    // **必须收进同一个门**（2026-11-30 评审 R-1）：真实 UBSan 输出的第二行永远是
    // `SUMMARY: UndefinedBehaviorSanitizer: undefined-behavior ...`，所以原来那个
    // 独立的 `|| stderr.contains("UndefinedBehaviorSanitizer")` 在真实形态下**恒真**，
    // 良性截断门形同不存在。
    ((stderr.contains("runtime error:") || stderr.contains("UndefinedBehaviorSanitizer"))
        && !ub_reports_are_benign_truncation(stderr))
        || stderr.contains("ERROR: AddressSanitizer")
        || stderr.contains("AddressSanitizer: SEGV")
        || stderr.contains("AddressSanitizer: heap-")
        || stderr.contains("AddressSanitizer: stack-")
        // harness 自己的 oracle 失败（唯一标记，见 contract v2 的 ORACLE 指令）
        || stderr.contains("FF-ORACLE-ASSERT")
}

pub const SEED_CRASH_DIR: &str = "crash_reports";

/// 把崩溃种子拷进 `<round>/crash_reports/`，并返回落盘路径。
///
/// 命名带 `seed_` 前缀：`crash-*` 是 libFuzzer 自己的 artifact 前缀，
/// 两者混在一起会让 `crash_reports` 的消费方（findings/triage）误判来源。
fn record_seed_crash(seeds_dir: &Path, harness_id: &str, name: &str, src: &Path) -> Option<PathBuf> {
    let round = seeds_dir.parent()?;
    let dir = round.join(SEED_CRASH_DIR);
    let _ = std::fs::create_dir_all(&dir);
    let base = Path::new(name)
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| "seed".to_string());
    let dst = dir.join(format!("seed_{harness_id}_{base}"));
    match std::fs::copy(src, &dst) {
        Ok(_) => Some(dst),
        Err(_) => None,
    }
}

/// 逐 harness 验证 `seeds/` 下的普通文件，得到 seed × harness 矩阵。
///
/// 这个函数**不含 LLM**：SeedAgent 生成的种子与确定性种子走同一套验证，
/// `faio campaign-set` 与 `agent-round` 也因此不会再出现两套口径（M4）。
pub async fn accept_seeds(
    runner: &dyn crate::tool::CommandRunner,
    seeds_dir: &Path,
    bins: &[(String, PathBuf)],
) -> SeedAcceptance {
    let mut out = SeedAcceptance::default();
    if bins.is_empty() {
        return out;
    }
    let Ok(it) = std::fs::read_dir(seeds_dir) else {
        return out;
    };
    // 总时限：每个种子最坏要等 10s 超时，几百个种子会把一轮拖到几十分钟，
    // 而验收只是"挑哪些种子喂进 corpus"，不是测量本身 → 到点收手。
    let budget = std::time::Duration::from_secs(
        std::env::var("FAIO_SEED_ACCEPT_SECS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(180),
    );
    let started = std::time::Instant::now();
    let mut seen = 0usize;
    for e in it.flatten() {
        let path = e.path();
        if !path.is_file() {
            continue;
        }
        let name = e.file_name().to_string_lossy().to_string();
        if name == "accepted.json" || name.ends_with(".tmp") {
            continue;
        }
        if started.elapsed() > budget {
            tracing::warn!(
                step = "seed:accept:budget",
                done = seen,
                total = out.total,
                "种子验收超时收手（已接受的结果保留）"
            );
            break;
        }
        seen += 1;
        if seen % 25 == 0 {
            tracing::info!(
                step = "seed:accept:progress",
                done = seen,
                usable = out.usable,
                "种子验收进行中"
            );
        }
        out.total += 1;
        let mut any = false;
        for (id, bin) in bins {
            let spec = crate::tool::ShellSpec {
                // **accept_seeds 也要关 ASLR**（2026-11-20 评审 P0-1）：
                // 实测同一 seed 重放 40 次：ASLR ON 有 10/40 假崩（25%），
                // `setarch -R` 后 0/40。这里没加 guard → 518 个"seed 崩溃"里
                // 绝大多数是 ASan 在高熵 ASLR 下启动即 SIGSEGV 的噪声。
                command: format!(
                    "{}'{}' '{}' 2>&1",
                    crate::gate::aslr_off_prefix(),
                    bin.display(),
                    path.display()
                ),
                cwd: bin.parent().unwrap_or(Path::new(".")).to_path_buf(),
                timeout: std::time::Duration::from_secs(10),
            };
            if let Ok(o) = runner.run(&spec).await {
                if o.status == 0 {
                    out.matrix.entry(id.clone()).or_default().push(name.clone());
                    any = true;
                } else if is_real_crash_exit(o.status, &o.stderr) {
                    // **只有真崩溃才记**（2026-11-19 实测）：
                    // 原来任何非零退出都落盘，于是 某 C/C++ 媒体库 11 轮堆了 **14,757** 个
                    // `crash_reports/seed_*`，抽样重放 exit=0 全都不复现 ——
                    // 绝大多数是超时（kill → 非零）、exit=1、或纯 LSan 泄漏。
                    // 这些噪声埋掉了真信号，也让 findings 永远为 0。
                    if record_seed_crash(seeds_dir, id, &name, &path).is_some() {
                        out.crashed.push(format!("{id}/{name}"));
                    }
                }
            }
        }
        if any {
            out.usable += 1;
        }
    }
    out
}

/// 跨轮种子池目录：`<base>/seed_pool/`（与 `corpus_shared` 同级）。
///
/// 池子按内容寻址存放（文件名 = 内容 sha256），与轮目录解耦；每轮只拷一份进 `rN/seeds/`。
pub fn seed_pool_dir(root: &Path) -> PathBuf {
    let name = root
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_default();
    let is_round = name.len() > 1
        && name.starts_with('r')
        && name[1..].chars().all(|c| c.is_ascii_digit());
    if is_round {
        root.parent().unwrap_or(root).join("seed_pool")
    } else {
        root.join("seed_pool")
    }
}

/// 外部种子目录：`FAIO_SEED_DIR` 优先（绝对路径，或相对 base），否则 `<base>/seed_extra/`。
pub fn seed_extra_dir(base: &Path) -> PathBuf {
    if let Ok(v) = std::env::var("FAIO_SEED_DIR") {
        let v = v.trim();
        if !v.is_empty() {
            let p = PathBuf::from(v);
            return if p.is_absolute() { p } else { base.join(p) };
        }
    }
    base.join("seed_extra")
}

fn sha256_hex(bytes: &[u8]) -> String {
    // 复用现有实现（seed.rs 里已有内容寻址用的哈希）。
    crate::gate::sha256_hex(bytes)
}

/// 外部种子合并结果（写进 `state/seed_extra.json` 供审计）。
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct SeedExtraReport {
    pub copied: usize,
    pub skipped_dup: usize,
    pub skipped_empty: usize,
    pub skipped_big: usize,
    pub capped: usize,
    pub dir: String,
}

/// 把外部种子目录并进本轮 `seeds/`。
///
/// 内容寻址命名 `extra_<sha256>`：同一个文件重复放、改名放，都只进一份；
/// 与 `seeds/` 里已有文件按 sha 比对（不按名字），避免 pool_/crate_ 前缀冲突。
pub fn merge_seed_extra(base: &Path, seeds_dir: &Path) -> SeedExtraReport {
    let dir = seed_extra_dir(base);
    let mut rep = SeedExtraReport {
        dir: dir.display().to_string(),
        ..Default::default()
    };
    let Ok(it) = std::fs::read_dir(&dir) else {
        return rep;
    };
    let max_files: usize = std::env::var("FAIO_SEED_EXTRA_MAX")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(64);
    const MAX_BYTES: u64 = 1024 * 1024;
    if std::fs::create_dir_all(seeds_dir).is_err() {
        return rep;
    }
    // 已有种子的内容指纹：按 sha 去重，不按文件名。
    let mut known: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    if let Ok(rd) = std::fs::read_dir(seeds_dir) {
        for e in rd.flatten() {
            let p = e.path();
            if p.is_file() {
                if let Ok(b) = std::fs::read(&p) {
                    known.insert(sha256_hex(&b));
                }
            }
        }
    }
    let mut entries: Vec<_> = it.flatten().collect();
    entries.sort_by_key(|e| e.file_name());
    for e in entries {
        let p = e.path();
        // 不跟随符号链接、不递归子目录：避免把无关文件或环带进来。
        let Ok(meta) = std::fs::symlink_metadata(&p) else { continue };
        if !meta.file_type().is_file() {
            continue;
        }
        if rep.copied + rep.skipped_dup >= max_files {
            rep.capped += 1;
            continue;
        }
        if meta.len() == 0 {
            rep.skipped_empty += 1;
            continue;
        }
        if meta.len() > MAX_BYTES {
            rep.skipped_big += 1;
            continue;
        }
        let Ok(bytes) = std::fs::read(&p) else { continue };
        let sha = sha256_hex(&bytes);
        if !known.insert(sha.clone()) {
            rep.skipped_dup += 1;
            continue;
        }
        let dst = seeds_dir.join(format!("extra_{sha}"));
        if std::fs::write(&dst, &bytes).is_ok() {
            rep.copied += 1;
        }
    }
    rep
}

/// 把池子里的种子拷进本轮 `seeds/`（命名 `pool_<sha>`；已存在则跳过）。
pub fn pool_materialize(pool: &Path, seeds_dir: &Path) -> u64 {
    let Ok(it) = std::fs::read_dir(pool) else {
        return 0;
    };
    let _ = std::fs::create_dir_all(seeds_dir);
    let mut n = 0u64;
    for e in it.flatten() {
        let p = e.path();
        if !p.is_file() {
            continue;
        }
        let name = e.file_name().to_string_lossy().to_string();
        if name.starts_with("index") || name.ends_with(".tmp") {
            continue;
        }
        let dst = seeds_dir.join(format!("pool_{name}"));
        if dst.is_file() {
            continue;
        }
        if std::fs::copy(&p, &dst).is_ok() {
            n += 1;
        }
    }
    n
}

/// 语料目录的内容指纹集合（用于轮末 diff 出“本轮新增”）。
pub fn corpus_key_set(corpus: &Path) -> std::collections::BTreeSet<String> {
    let mut out = std::collections::BTreeSet::new();
    if let Ok(it) = std::fs::read_dir(corpus) {
        for e in it.flatten() {
            let p = e.path();
            if !p.is_file() {
                continue;
            }
            if let Ok(bytes) = std::fs::read(&p) {
                out.insert(crate::findings::sha256(&bytes));
            }
        }
    }
    out
}

/// 池子上限（`FAIO_SEED_POOL_MAX`，默认 2000）；每轮新增上限（`FAIO_SEED_POOL_ADD`，默认 50）。
pub fn pool_limits() -> (usize, usize) {
    let get = |k: &str, d: usize| {
        std::env::var(k)
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(d)
    };
    (get("FAIO_SEED_POOL_MAX", 2000), get("FAIO_SEED_POOL_ADD", 50))
}

/// 轮末把「本轮新增且不在池里」的语料并进池子。
///
/// 判定很便宜：libFuzzer 只在输入带来新 feature 时才写进 corpus，
/// 所以「本轮新增」本身就是该二进制的覆盖增量证据；这里只做内容去重 + 上限。
pub fn pool_ingest(
    pool: &Path,
    round: u32,
    snapshot: &std::collections::BTreeSet<String>,
    corpus: &Path,
    add_cap: usize,
    max_bytes: u64,
) -> u64 {
    let _ = std::fs::create_dir_all(pool);
    let (max_total, _) = pool_limits();
    let mut existing = std::fs::read_dir(pool)
        .map(|it| it.flatten().filter(|e| e.path().is_file()).count())
        .unwrap_or(0);
    let mut files: Vec<PathBuf> = std::fs::read_dir(corpus)
        .map(|it| it.flatten().filter(|e| e.path().is_file()).map(|e| e.path()).collect())
        .unwrap_or_default();
    files.sort();
    let mut added = 0u64;
    let mut index = String::new();
    for p in files {
        if added as usize >= add_cap || existing >= max_total {
            break;
        }
        let Ok(bytes) = std::fs::read(&p) else { continue };
        if bytes.is_empty() || bytes.len() as u64 > max_bytes {
            continue;
        }
        let sha = crate::findings::sha256(&bytes);
        if snapshot.contains(&sha) || pool.join(&sha).is_file() {
            continue;
        }
        if std::fs::write(pool.join(&sha), &bytes).is_ok() {
            index.push_str(&format!(
                "{{\"sha\":\"{sha}\",\"size\":{},\"round\":{round}}}\n",
                bytes.len()
            ));
            added += 1;
            existing += 1;
        }
    }
    if !index.is_empty() {
        use std::io::Write;
        if let Ok(mut f) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(pool.join("index.jsonl"))
        {
            let _ = f.write_all(index.as_bytes());
        }
    }
    added
}

/// 语料上限（`FAIO_CORPUS_CAP`）：超过就按 (体积, 文件名) 升序保留前 cap 条。
///
/// 上限必须由目标实测代价推导，不能全局常数——同一常数在快目标上浪费、在慢目标上仍超支。
pub fn corpus_cap() -> Option<usize> {
    std::env::var("FAIO_CORPUS_CAP")
        .ok()
        .and_then(|v| v.parse().ok())
        .filter(|n| *n > 0)
}

/// 语料最小化开关（`FAIO_CORPUS_COMPACT=0` 关闭；默认开）。
pub fn compact_enabled() -> bool {
    !matches!(
        std::env::var("FAIO_CORPUS_COMPACT").as_deref(),
        Ok("0") | Ok("false") | Ok("off")
    )
}

/// 每轮语料压缩的预算比例：round_wall 的 5%（专家测算：稳态 5 遍 ≈ 230s/轮）。
pub const COMPACT_BUDGET_FRACTION: f64 = 0.05;
/// 预算下限/上限（秒）。
pub const COMPACT_MIN_BUDGET_SECS: u64 = 60;
pub const COMPACT_MAX_BUDGET_SECS: u64 = 900;
/// 首次见面时的保守估计（ms/份）。实测 gpac 20.8ms、回放 11.8ms；慢目标 400ms。
/// 取 50ms 是"宁可多给、不可少给"：一次成功后由实测值替换。
pub const DEFAULT_MS_PER_FILE: f64 = 50.0;
/// 估算的安全系数（覆盖输入体积分布差异）。
pub const COMPACT_SAFETY: f64 = 2.5;
pub const COMPACT_MIN_TIMEOUT_SECS: u64 = 30;

/// 压缩预算是"每轮预算的一部分"，不是固定超时。
pub fn compact_budget(round_wall_secs: u64) -> std::time::Duration {
    let secs = (round_wall_secs as f64 * COMPACT_BUDGET_FRACTION) as u64;
    std::time::Duration::from_secs(secs.clamp(COMPACT_MIN_BUDGET_SECS, COMPACT_MAX_BUDGET_SECS))
}

/// 一次压缩该怎么跑：能装进预算就 Run（带超时），装不进就 Defer（本轮不压、下轮再试）。
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum CompactAction {
    Run { timeout: std::time::Duration },
    Defer { est: std::time::Duration, budget: std::time::Duration },
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct CompactPlan {
    pub action: CompactAction,
    pub est: std::time::Duration,
}

/// 纯函数：files × 实测 ms/份 → 估算 → 超时（夹到预算与硬上限内）。
pub fn compact_plan(files: usize, budget: std::time::Duration, ms_per_file: Option<f64>) -> CompactPlan {
    let u = ms_per_file.filter(|v| *v > 0.0).unwrap_or(DEFAULT_MS_PER_FILE);
    // +1s 进程启动（实测 0.17–0.6s）
    let est = std::time::Duration::from_secs_f64(files as f64 * u / 1000.0)
        + std::time::Duration::from_secs(1);
    if est > budget {
        return CompactPlan {
            action: CompactAction::Defer { est, budget },
            est,
        };
    }
    let upper = std::time::Duration::from_secs(COMPACT_MAX_BUDGET_SECS).min(budget);
    let timeout = est
        .mul_f64(COMPACT_SAFETY)
        .clamp(std::time::Duration::from_secs(COMPACT_MIN_TIMEOUT_SECS), upper);
    CompactPlan {
        action: CompactAction::Run { timeout },
        est,
    }
}

/// 一次压缩的结局。**Partial 必须可续跑**：超时/被杀都不能等于"这一轮白干"。
#[derive(Debug, Clone, PartialEq)]
pub enum CompactOutcome {
    Done {
        selected: u64,
        secs: f64,
    },
    Partial {
        processed: u64,
        remaining: u64,
        secs: f64,
    },
    Failed {
        reason: String,
        transient: bool,
    },
    Deferred {
        est_secs: f64,
        budget_secs: f64,
    },
}

#[derive(Debug, Clone)]
pub struct CompactRun {
    pub outcome: CompactOutcome,
    pub ms_per_file: Option<f64>,
}

fn count_files_in(dir: &Path) -> u64 {
    std::fs::read_dir(dir)
        .map(|it| it.flatten().filter(|e| e.path().is_file()).count() as u64)
        .unwrap_or(0)
}

/// 源集合指纹：份数 + 排序后文件名的哈希。续跑前若指纹变了，旧 control 作废。
fn source_fingerprint(dir: &Path) -> u64 {
    use std::collections::hash_map::DefaultHasher;
    use std::hash::{Hash, Hasher};
    let mut names: Vec<String> = std::fs::read_dir(dir)
        .map(|it| {
            it.flatten()
                .map(|e| e.file_name().to_string_lossy().to_string())
                .collect()
        })
        .unwrap_or_default();
    names.sort();
    let mut h = DefaultHasher::new();
    names.hash(&mut h);
    h.finish() ^ (names.len() as u64).rotate_left(32)
}

/// 合并一次（可续跑、可按预算推迟）。
///
/// - `budget`：本轮允许花在压缩上的墙钟（见 [`compact_budget`]）；
/// - `ms_per_file`：上一遍实测的每份耗时，`None` 用保守默认；
/// - 超时/被杀 → `Partial`，**保留 `.selection` 与 `.merge.control`，不动 corpus**；
/// - 成功 → 两阶段替换 + 清理 control；
/// - 源集合指纹变化 → 丢弃旧 control 重头来。
pub async fn compact_corpus_resumable(
    runner: &dyn crate::tool::CommandRunner,
    bin: &Path,
    corpus: &Path,
    budget: std::time::Duration,
    ms_per_file: Option<f64>,
) -> CompactRun {
    let name = corpus
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| "corpus".to_string());
    let out = corpus.with_file_name(format!("{name}.selection"));
    let control = corpus.with_file_name(format!("{name}.merge.control"));
    let meta = corpus.with_file_name(format!("{name}.selection.meta"));

    let files = count_files_in(corpus);
    if files == 0 {
        return CompactRun {
            outcome: CompactOutcome::Failed {
                reason: "语料为空，跳过压缩".to_string(),
                transient: false,
            },
            ms_per_file: None,
        };
    }
    let plan = compact_plan(files as usize, budget, ms_per_file);
    let timeout = match plan.action {
        CompactAction::Defer { est, budget } => {
            return CompactRun {
                outcome: CompactOutcome::Deferred {
                    est_secs: est.as_secs_f64(),
                    budget_secs: budget.as_secs_f64(),
                },
                ms_per_file: None,
            }
        }
        CompactAction::Run { timeout } => timeout,
    };

    // 续跑判定 + 一次"续跑文件损坏"的从零重试（最多 2 次尝试）。
    //
    // 实测量级（2026-11-25 验收）：被杀后的 control 有时不可用，续跑 4.7s 就 exit=1；
    // 旧调用方一次失败就只能等下一轮。这里在同一调用内清空重来一次，
    // 只对"这次是续跑且什么都没选出来"触发 —— 不重试超时（那才是浪费预算）。
    let mut attempt = 0u32;
    loop {
        attempt += 1;
        let fp = source_fingerprint(corpus);
        let prev_fp = std::fs::read_to_string(&meta)
            .ok()
            .and_then(|t| t.trim().parse::<u64>().ok());
        let resumable = attempt == 1 && control.is_file() && out.is_dir() && prev_fp == Some(fp);
        if !resumable {
            let _ = std::fs::remove_dir_all(&out);
            let _ = std::fs::remove_file(&control);
            let _ = std::fs::remove_file(&meta);
            if let Err(e) = std::fs::create_dir_all(&out) {
                return CompactRun {
                    outcome: CompactOutcome::Failed {
                        reason: format!("建 selection 目录失败: {e}"),
                        transient: false,
                    },
                    ms_per_file: None,
                };
            }
            let _ = std::fs::write(&meta, format!("{fp}\n"));
        }

        // 与 fuzz 一致地关 ASLR（ASan 在高熵 ASLR 下有约 15% 启动即 SIGSEGV）。
        // 输入超时与内存上限与 campaign 同口径：否则"merge 认为可用"与"campaign 认为可用"
        // 不一致，OOM 输入会被当成有效覆盖保留。
        let mut extra = String::new();
        if let Ok(v) = std::env::var("FAIO_MERGE_INPUT_TIMEOUT_SECS") {
            if let Ok(n) = v.parse::<u64>() {
                extra.push_str(&format!("-timeout={n} "));
            }
        }
        if let Ok(v) = std::env::var("FAIO_FUZZ_RSS_MB") {
            if let Ok(n) = v.parse::<u64>() {
                if n > 0 {
                    extra.push_str(&format!("-rss_limit_mb={n} "));
                }
            }
        }
        let spec = crate::tool::ShellSpec {
            command: format!(
                "{}'{}' -merge=1 -merge_control_file='{}' {}'{}' '{}' 2>&1",
                crate::gate::aslr_off_prefix(),
                bin.display(),
                control.display(),
                extra,
                out.display(),
                corpus.display()
            ),
            cwd: corpus.to_path_buf(),
            timeout,
        };
        let started = std::time::Instant::now();
        let run = runner.run(&spec).await;
        let secs = started.elapsed().as_secs_f64();
        let selected = count_files_in(&out);
        let ms = (selected > 0).then(|| secs * 1000.0 / selected as f64);

        match run {
            Ok(o) if o.timed_out => {
                return CompactRun {
                    outcome: CompactOutcome::Partial {
                        processed: selected,
                        remaining: files.saturating_sub(selected),
                        secs,
                    },
                    ms_per_file: ms,
                }
            }
            Ok(o) if o.status == 0 && selected > 0 => {
                let n = swap_selection_into(corpus, &out);
                let _ = std::fs::remove_dir_all(&out);
                let _ = std::fs::remove_file(&control);
                let _ = std::fs::remove_file(&meta);
                if let Some(cap) = corpus_cap() {
                    truncate_corpus_to(corpus, cap);
                }
                return CompactRun {
                    outcome: CompactOutcome::Done { selected: n, secs },
                    ms_per_file: ms,
                };
            }
            Ok(o) => {
                // 进程异常退出：control 还在且已有部分选中 → 当作 Partial（可续）。
                if control.is_file() && selected > 0 {
                    return CompactRun {
                        outcome: CompactOutcome::Partial {
                            processed: selected,
                            remaining: files.saturating_sub(selected),
                            secs,
                        },
                        ms_per_file: ms,
                    };
                }
                let _ = std::fs::remove_dir_all(&out);
                let _ = std::fs::remove_file(&control);
                let _ = std::fs::remove_file(&meta);
                // 续跑文件损坏 → 从零重来一次（同一调用内），别让一轮白等。
                if resumable {
                    continue;
                }
                return CompactRun {
                    outcome: CompactOutcome::Failed {
                        reason: format!("merge 退出码 {}（选中 {}，{:.1}s）", o.status, selected, secs),
                        transient: o.status == 139,
                    },
                    ms_per_file: None,
                };
            }
            Err(e) => {
                let _ = std::fs::remove_dir_all(&out);
                let _ = std::fs::remove_file(&control);
                let _ = std::fs::remove_file(&meta);
                return CompactRun {
                    outcome: CompactOutcome::Failed {
                        reason: format!("merge 执行失败: {e}"),
                        transient: false,
                    },
                    ms_per_file: None,
                };
            }
        }
    }
}

/// 旧签名包装（`campaign_cmd` 等既有调用方零改动）。
pub async fn compact_corpus(
    runner: &dyn crate::tool::CommandRunner,
    bin: &Path,
    corpus: &Path,
) -> Result<u64, String> {
    let budget = std::env::var("FAIO_CORPUS_COMPACT_SECS")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .map(std::time::Duration::from_secs)
        .unwrap_or_else(|| std::time::Duration::from_secs(COMPACT_MAX_BUDGET_SECS));
    let r = compact_corpus_resumable(runner, bin, corpus, budget, None).await;
    match r.outcome {
        CompactOutcome::Done { selected, .. } => Ok(selected),
        CompactOutcome::Partial { processed, .. } => {
            Err(format!("merge 未完成（已处理 {processed} 份，可续跑）"))
        }
        CompactOutcome::Deferred { est_secs, budget_secs } => Err(format!(
            "merge 被推迟（估算 {est_secs:.0}s > 预算 {budget_secs:.0}s）"
        )),
        CompactOutcome::Failed { reason, .. } => Err(reason),
    }
}


/// 把语料截到至多 `cap` 条：按 (体积, 文件名) 升序保留，删除其余。
///
/// 体积优先与 libFuzzer `-merge=1` 的偏好一致（小输入先占），名字兜底保证可复现。
pub(crate) fn truncate_corpus_to(corpus: &Path, cap: usize) -> u64 {
    let mut files: Vec<PathBuf> = std::fs::read_dir(corpus)
        .map(|it| it.flatten().filter(|e| e.path().is_file()).map(|e| e.path()).collect())
        .unwrap_or_default();
    if files.len() <= cap {
        return 0;
    }
    files.sort_by_key(|p| {
        (
            std::fs::metadata(p).map(|m| m.len()).unwrap_or(u64::MAX),
            p.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default(),
        )
    });
    let mut removed = 0u64;
    for p in files.iter().skip(cap) {
        if std::fs::remove_file(p).is_ok() {
            removed += 1;
        }
    }
    removed
}

/// 用 `out` 里的文件替换 `corpus` 里的文件（只动文件，保留目录本身）。
///
/// **两阶段**（2026-11-25 专家复核 P1-1）：先把旧文件 `rename` 进 `corpus.old/`，
/// 再把 selection 移入；任一步失败就回滚。旧实现"先删光再移入"在 SIGKILL/OOM
/// 恰好落在中间时会丢本轮新增语料，违反"不许丢语料"。
///
/// 单独拆出来是为了不依赖真实二进制就能测「替换是否丢数据/留垃圾」。
pub(crate) fn swap_selection_into(corpus: &Path, out: &Path) -> u64 {
    match swap_selection_checked(corpus, out) {
        Ok(n) => n,
        Err(e) => {
            tracing::warn!(error = %e, dir = %corpus.display(), "语料替换失败，已回滚（原语料保留）");
            0
        }
    }
}

fn swap_selection_checked(corpus: &Path, out: &Path) -> Result<u64, String> {
    let name = corpus
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| "corpus".to_string());
    let old_dir = corpus.with_file_name(format!("{name}.old"));
    let _ = std::fs::remove_dir_all(&old_dir);
    std::fs::create_dir_all(&old_dir).map_err(|e| format!("建回滚目录失败: {e}"))?;

    // 阶段 1：旧文件移入 .old（失败即回滚已移走的）。
    let mut moved: Vec<(PathBuf, PathBuf)> = Vec::new();
    for e in std::fs::read_dir(corpus).map_err(|e| format!("读语料目录失败: {e}"))?.flatten() {
        let src = e.path();
        if !src.is_file() {
            continue;
        }
        let Some(file_name) = src.file_name().map(|n| n.to_os_string()) else {
            continue;
        };
        let dst = old_dir.join(&file_name);
        if let Err(err) = std::fs::rename(&src, &dst) {
            // 回滚
            for (a, b) in moved.iter().rev() {
                let _ = std::fs::rename(b, a);
            }
            let _ = std::fs::remove_dir_all(&old_dir);
            return Err(format!("移出旧语料失败: {err}"));
        }
        moved.push((src, dst));
    }

    // 阶段 2：selection 移入（失败即把 .old 全部移回）。
    let mut n = 0u64;
    for e in std::fs::read_dir(out).map_err(|e| format!("读 selection 失败: {e}"))?.flatten() {
        let src = e.path();
        if !src.is_file() {
            continue;
        }
        let Some(file_name) = src.file_name().map(|n| n.to_os_string()) else {
            continue;
        };
        let dst = corpus.join(&file_name);
        if let Err(err) = std::fs::rename(&src, &dst) {
            let _ = std::fs::remove_file(&dst);
            for (a, b) in moved.iter().rev() {
                let _ = std::fs::rename(b, a);
            }
            let _ = std::fs::remove_dir_all(&old_dir);
            return Err(format!("移入 selection 失败: {err}"));
        }
        n += 1;
    }
    let _ = std::fs::remove_dir_all(&old_dir);
    Ok(n)
}

/// 批量验收开关（`FAIO_SEED_ACCEPT=batch|exit0`，默认 batch）。
pub fn batch_accept_enabled() -> bool {
    !matches!(
        std::env::var("FAIO_SEED_ACCEPT").as_deref(),
        Ok("exit0") | Ok("0") | Ok("off")
    )
}

/// 每 harness 一次批量 merge 的种子验收。
///
/// 逐种子 × 逐 harness 起进程是 O(S×H) 次 bash（实测每次 ≈0.23s），
/// 改成「每个 harness 跑一次 `-merge=1`」后是 O(H) 次，代价降到秒级；
/// 判定语义从“不崩”变成“对该二进制有 feature 增量”。
/// merge 失败（例如某个种子让目标崩）时，**对这一路退回逐种子验收**，不让语义静默降级。
pub async fn accept_seeds_batch(
    runner: &dyn crate::tool::CommandRunner,
    seeds_dir: &Path,
    bins: &[(String, PathBuf)],
    work_root: &Path,
) -> SeedAcceptance {
    let mut out = SeedAcceptance::default();
    if bins.is_empty() {
        return out;
    }
    let names = seed_names(seeds_dir);
    out.total = names.len();
    // 内容 → 种子名（merge 输出按内容 sha1 命名，必须回映）
    let mut by_content: std::collections::BTreeMap<(usize, Vec<u8>), Vec<String>> =
        std::collections::BTreeMap::new();
    for n in &names {
        if let Ok(bytes) = std::fs::read(seeds_dir.join(n)) {
            if bytes.is_empty() {
                continue;
            }
            by_content
                .entry((bytes.len(), bytes))
                .or_default()
                .push(n.clone());
        }
    }
    let _ = std::fs::create_dir_all(work_root);
    for (id, bin) in bins {
        let staging = work_root.join(format!("seed_staging_{id}"));
        let sel = work_root.join(format!("seed_selection_{id}"));
        let _ = std::fs::remove_dir_all(&staging);
        let _ = std::fs::remove_dir_all(&sel);
        let _ = std::fs::create_dir_all(&staging);
        let _ = std::fs::create_dir_all(&sel);
        for n in &names {
            let src = seeds_dir.join(n);
            if std::fs::metadata(&src).map(|m| m.len() > 0).unwrap_or(false) {
                let _ = std::fs::copy(&src, staging.join(n));
            }
        }
        let spec = crate::tool::ShellSpec {
            command: format!(
                // **batch merge 也要关 ASLR**（评审 P0-1）：同 compact_corpus，
                // 漏了会让 -merge=1 有 ~12.5% 概率 exit=139 被误判成崩溃。
                "{}'{}' -merge=1 '{}' '{}' 2>&1",
                crate::gate::aslr_off_prefix(),
                bin.display(),
                sel.display(),
                staging.display()
            ),
            cwd: bin.parent().unwrap_or(Path::new(".")).to_path_buf(),
            timeout: std::time::Duration::from_secs(
                std::env::var("FAIO_SEED_ACCEPT_SECS")
                    .ok()
                    .and_then(|v| v.parse().ok())
                    .unwrap_or(180),
            ),
        };
        let run = runner.run(&spec).await;
        let ok = matches!(&run, Ok(o) if o.status == 0);
        // 诚实性说明：`-merge=1` 会静默跳过让目标崩溃的输入，且不告诉我们
        // 跳过了哪些。所以批量模式**看不见**崩溃种子；要拿到这个信号必须走
        // `FAIO_SEED_ACCEPT=single`（逐种子验证）。这里不假装"没有崩溃"。
        let picked = if ok {
            let mut picked: Vec<String> = Vec::new();
            if let Ok(it) = std::fs::read_dir(&sel) {
                for e in it.flatten() {
                    if let Ok(b) = std::fs::read(e.path()) {
                        if let Some(ns) = by_content.get(&(b.len(), b)) {
                            picked.extend(ns.iter().cloned());
                        }
                    }
                }
            }
            picked.sort();
            picked.dedup();
            picked
        } else {
            // 退路：这一路逐种子验一次，保证“不崩”这条底线不丢。
            let one = accept_seeds(
                runner,
                seeds_dir,
                std::slice::from_ref(&(id.clone(), bin.clone())),
            )
            .await;
            one.matrix.get(id).cloned().unwrap_or_default()
        };
        out.usable += picked.len();
        out.matrix.insert(id.clone(), picked);
        let _ = std::fs::remove_dir_all(&staging);
        let _ = std::fs::remove_dir_all(&sel);
    }
    out
}

/// 原子写 `seeds/accepted.json`（tmp + rename），避免截断 JSON 被下一轮当成"无种子"。
pub fn write_accepted(
    seeds_dir: &Path,
    matrix: &std::collections::BTreeMap<String, Vec<String>>,
) -> Result<(), String> {
    let _ = std::fs::create_dir_all(seeds_dir);
    let path = seeds_dir.join("accepted.json");
    let tmp = seeds_dir.join("accepted.json.tmp");
    let body = serde_json::to_vec_pretty(matrix).map_err(|e| e.to_string())?;
    std::fs::write(&tmp, body).map_err(|e| e.to_string())?;
    std::fs::rename(&tmp, &path).map_err(|e| e.to_string())
}

    #[test]
    fn seed_extra_dedupes_by_content() {
        let base = std::env::temp_dir().join(format!("ff_extra_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let extra = base.join("seed_extra");
        let seeds = base.join("seeds");
        std::fs::create_dir_all(&extra).unwrap();
        std::fs::create_dir_all(&seeds).unwrap();
        // 三份内容：两份相同（不同文件名）、一份空、一份正常
        std::fs::write(extra.join("a.webp"), b"RIFFxxxxWEBPVP8L").unwrap();
        std::fs::write(extra.join("b.webp"), b"RIFFxxxxWEBPVP8L").unwrap();
        std::fs::write(extra.join("empty.bin"), b"").unwrap();
        std::fs::write(extra.join("c.bin"), b"hello").unwrap();
        let rep = merge_seed_extra(&base, &seeds);
        assert_eq!(rep.copied, 2, "去重后应只拷 2 份：{rep:?}");
        assert_eq!(rep.skipped_dup, 1, "{rep:?}");
        assert_eq!(rep.skipped_empty, 1, "{rep:?}");
        let files: Vec<String> = std::fs::read_dir(&seeds)
            .unwrap()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().to_string())
            .collect();
        assert!(files.iter().all(|f| f.starts_with("extra_")), "{files:?}");
        // 再跑一次：全部按内容判重
        let rep2 = merge_seed_extra(&base, &seeds);
        assert_eq!(rep2.copied, 0, "第二次应全部判重：{rep2:?}");
        let _ = std::fs::remove_dir_all(&base);
    }

#[cfg(test)]
mod tests {
    /// 2026-11-30：UBSan 的**截断类**报告是良性的（tool.rs 默认开
    /// `implicit-integer-truncation`），不能算真崩溃；其它 UB 仍算。
    #[test]
    fn benign_ub_truncation_is_not_a_crash() {
        // 真实 UBSan 形态：报告行 + SUMMARY 行（缺 SUMMARY 的夹具测不出死分支）
        let trunc = "x.c:3:10: runtime error: implicit conversion from type \'int\' of value 300 to type \'unsigned char\' changed the value to 44\nSUMMARY: UndefinedBehaviorSanitizer: undefined-behavior x.c:3:10";
        assert!(!is_real_crash_exit(1, trunc), "良性截断不算崩溃（含 SUMMARY 行）");
        assert!(is_real_crash_exit(1, "x.c:3:10: runtime error: signed integer overflow: 2147483647 + 1 cannot be represented"));
        // 混合：只要有一条非截断 UB，就仍算崩溃
        let mixed = format!("{trunc}\nx.c:9:1: runtime error: shift exponent 40 is too large");
        assert!(is_real_crash_exit(1, &mixed));
        // ASan 不受影响
        assert!(is_real_crash_exit(1, "==1==ERROR: AddressSanitizer: heap-buffer-overflow"));
    }


    /// 回归（2026-11-29 POCO 复盘）：`*/fuzzing/seed` 里的**文本**语料必须被收，
    /// 而同一目录下的 README / 源码 / 构建文件必须被挡掉。
    #[test]
    fn harvests_fuzzing_corpora_but_not_docs_or_sources() {
        let root = std::env::temp_dir().join(format!("ff-fuzzcorp-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let seed_dir = root.join("Net/fuzzing/seed");
        std::fs::create_dir_all(&seed_dir).unwrap();
        std::fs::write(seed_dir.join("0001"), b"GET / HTTP/1.1\r\n\r\n").unwrap();
        std::fs::write(seed_dir.join("0002.json"), b"{\"a\":1}").unwrap();
        std::fs::write(seed_dir.join("README.md"), b"# docs").unwrap();
        std::fs::write(seed_dir.join("CMakeLists.txt"), b"project(x)").unwrap();
        std::fs::write(seed_dir.join("main.cpp"), b"int main(){}").unwrap();
        let out = root.join("seeds");
        std::fs::create_dir_all(&out).unwrap();
        let n = super::harvest_fuzzing_corpora(&root, &out);
        assert_eq!(n, 2, "只该收 2 个真实语料（文本+json），实收 {n}");
        let names: Vec<String> = std::fs::read_dir(&out)
            .unwrap()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().to_string())
            .collect();
        assert!(names.iter().any(|n| n.contains("0001")), "{names:?}");
        assert!(!names.iter().any(|n| n.contains("README")), "{names:?}");
        assert!(!names.iter().any(|n| n.contains("main.cpp")), "{names:?}");
        let _ = std::fs::remove_dir_all(&root);
    }

    /// 词典来源去语言化：C/C++ 源码里的字面量也要能进 dict（不再只看 `.rs`）。
    #[test]
    fn dictionary_collects_literals_from_c_sources() {
        let root = std::env::temp_dir().join(format!("ff-cdict-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("src")).unwrap();
        std::fs::write(
            root.join("src/parse.c"),
            "static const char *k = \"Content-Type\";\nstatic const char *b = \"--boundary\";\n",
        )
        .unwrap();
        let mut toks = std::collections::BTreeSet::new();
        super::collect(&root.join("src"), &mut toks);
        assert!(toks.contains("Content-Type"), "{toks:?}");
        assert!(toks.contains("--boundary"), "{toks:?}");
        let _ = std::fs::remove_dir_all(&root);
    }

    use super::*;

// ---- 语料压缩契约（2026-11-25 专家复核 P0/P1）----

    struct ScriptRunner {
        calls: std::sync::Mutex<Vec<String>>,
        on_run: Box<dyn Fn(&str) -> crate::tool::ShellOutput + Send + Sync>,
    }

    impl ScriptRunner {
        fn new(on_run: impl Fn(&str) -> crate::tool::ShellOutput + Send + Sync + 'static) -> Self {
            Self {
                calls: std::sync::Mutex::new(Vec::new()),
                on_run: Box::new(on_run),
            }
        }
        fn call_count(&self) -> usize {
            self.calls.lock().unwrap().len()
        }
        fn calls(&self) -> Vec<String> {
            self.calls.lock().unwrap().clone()
        }
    }

    #[async_trait::async_trait]
    impl crate::tool::CommandRunner for ScriptRunner {
        async fn run(&self, spec: &crate::tool::ShellSpec) -> Result<crate::tool::ShellOutput, String> {
            self.calls.lock().unwrap().push(spec.command.clone());
            Ok((self.on_run)(&spec.command))
        }
    }

    fn tmpdir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("ff-compact-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).expect("dir");
        d
    }

    fn make_corpus(dir: &Path, n: usize) {
        std::fs::create_dir_all(dir).expect("corpus dir");
        for i in 0..n {
            std::fs::write(dir.join(format!("in-{i:05}")), b"x").expect("write");
        }
    }

    fn ok_out() -> crate::tool::ShellOutput {
        crate::tool::ShellOutput {
            status: 0,
            timed_out: false,
            ..
Default::default()
        }
    }

    #[test]
    fn compact_plan_scales_with_files_and_calibration() {
        let budget = compact_budget(7065);
        assert!(budget.as_secs() >= 300, "5% of 7065s ≈ 353s，实际 {}", budget.as_secs());
        let p = compact_plan(7500, budget, Some(21.0));
        let timeout = match p.action {
            CompactAction::Run { timeout } => timeout,
            other => panic!("应 Run，实际 {other:?}"),
        };
        assert!(timeout.as_secs() >= 150 && timeout.as_secs() <= budget.as_secs());
        let small = compact_plan(500, budget, Some(21.0));
        assert!(matches!(small.action, CompactAction::Run { .. }));
        // 单调不减
        let a = compact_plan(1000, budget, Some(20.0)).est;
        let b = compact_plan(2000, budget, Some(20.0)).est;
        assert!(b >= a);
        // 无实测时用保守默认
        assert!(compact_plan(1000, budget, None).est > a);
    }

    #[test]
    fn compact_plan_defers_when_estimate_exceeds_budget() {
        let budget = std::time::Duration::from_secs(60);
        let p = compact_plan(50_000, budget, Some(50.0));
        match p.action {
            CompactAction::Defer { est, budget: b } => {
                assert!(est > b);
            }
            other => panic!("应 Defer，实际 {other:?}"),
        }
    }

    #[tokio::test]
    async fn compact_timeout_is_partial_and_does_not_replace_corpus() {
        let d = tmpdir("partial");
        let corpus = d.join("corpus");
        make_corpus(&corpus, 20);
        let before: Vec<String> = std::fs::read_dir(&corpus)
            .unwrap()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().to_string())
            .collect();
        let runner = ScriptRunner::new(|_| crate::tool::ShellOutput {
            status: -1,
            timed_out: true,
            ..Default::default()
        });
        let r = compact_corpus_resumable(
            &runner,
            Path::new("/bin/true"),
            &corpus,
            std::time::Duration::from_secs(30),
            Some(1.0),
        )
        .await;
        assert!(matches!(r.outcome, CompactOutcome::Partial { .. }), "{:?}", r.outcome);
        assert_eq!(runner.call_count(), 1, "超时不得自动重试");
        let after: Vec<String> = std::fs::read_dir(&corpus)
            .unwrap()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().to_string())
            .collect();
        assert_eq!(before, after, "Partial 不得替换语料");
    }

    #[tokio::test]
    async fn compact_resume_reuses_control_file() {
        let d = tmpdir("resume");
        let corpus = d.join("corpus");
        make_corpus(&corpus, 10);
        let out_dir = d.join("corpus.selection");
        let on_run = move |_cmd: &str| {
            std::fs::create_dir_all(&out_dir).ok();
            std::fs::write(out_dir.join("picked"), b"y").ok();
            crate::tool::ShellOutput {
                status: -1,
                timed_out: true,
                ..Default::default()
            }
        };
        let runner = ScriptRunner::new(on_run);
        for _ in 0..2 {
            let r = compact_corpus_resumable(
                &runner,
                Path::new("/bin/true"),
                &corpus,
                std::time::Duration::from_secs(30),
                Some(1.0),
            )
            .await;
            assert!(matches!(r.outcome, CompactOutcome::Partial { .. }));
        }
        let calls = runner.calls();
        assert_eq!(calls.len(), 2);
        assert!(calls[0].contains("-merge_control_file="), "{}", calls[0]);
        let ctrl_1 = calls[0].split("-merge_control_file='").nth(1).unwrap().split('\'').next().unwrap().to_string();
        let ctrl_2 = calls[1].split("-merge_control_file='").nth(1).unwrap().split('\'').next().unwrap().to_string();
        assert_eq!(ctrl_1, ctrl_2, "续跑必须复用同一个 control 文件");
    }

    #[tokio::test]
    async fn compact_resets_control_when_source_set_changed() {
        let d = tmpdir("reset");
        let corpus = d.join("corpus");
        make_corpus(&corpus, 5);
        let out_dir = d.join("corpus.selection");
        let on_run = move |_cmd: &str| {
            std::fs::create_dir_all(&out_dir).ok();
            std::fs::write(out_dir.join("picked"), b"y").ok();
            crate::tool::ShellOutput {
                status: -1,
                timed_out: true,
                ..Default::default()
            }
        };
        let runner = ScriptRunner::new(on_run);
        let budget = std::time::Duration::from_secs(30);
        compact_corpus_resumable(&runner, Path::new("/bin/true"), &corpus, budget, Some(1.0)).await;
        // 源集合变化 → control 必须作废（不能拿旧特征续）
        std::fs::write(corpus.join("in-extra"), b"z").unwrap();
        compact_corpus_resumable(&runner, Path::new("/bin/true"), &corpus, budget, Some(1.0)).await;
        let calls = runner.calls();
        let control_path = d.join("corpus.merge.control");
        assert_eq!(calls.len(), 2);
        // 第二次调用前 control 应已被删除（脚本不会重建它）
        assert!(!control_path.exists(), "源集合变了却没重置 control");
    }

    #[test]
    fn swap_selection_is_two_phase() {
        let d = tmpdir("swap");
        let corpus = d.join("corpus");
        let out = d.join("corpus.selection");
        make_corpus(&corpus, 5);
        std::fs::create_dir_all(&out).unwrap();
        std::fs::write(out.join("only"), b"y").unwrap();
        let n = swap_selection_into(&corpus, &out);
        assert_eq!(n, 1);
        let files: Vec<String> = std::fs::read_dir(&corpus)
            .unwrap()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().to_string())
            .collect();
        assert_eq!(files, vec!["only".to_string()]);
        assert!(!d.join("corpus.old").exists(), "交换成功后不应留回滚目录");
    }

    #[test]
    fn seeds_are_written_once_and_dictionary_comes_from_source() {
        let d = std::env::temp_dir().join(format!("ff-seed-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join("src")).expect("dir");
        std::fs::write(
            d.join("src/lib.rs"),
            "/// Panics if full.\npub fn try_push(x: u8) {}\nconst MSG: &str = \"capacity overflow\";\n",
        )
        .expect("write src");

        let (n, dict) = ensure(&d, &d);
        assert!(n >= 5, "应写入通用种子，实际 {n}");
        let dict = dict.expect("字典应生成");
        let body = std::fs::read_to_string(&dict).expect("read dict");
        assert!(body.contains("\"try_push\""), "{body}");
        assert!(body.contains("\"capacity overflow\""), "{body}");

        // 幂等：第二次不应重复写入
        let (n2, _) = ensure(&d, &d);
        assert_eq!(n2, 0);
        let _ = std::fs::remove_dir_all(&d);
    }
    /// 2026-11-28 裁决后：种子是**语言无关的边界字节**，不再有 3 字节记录协议。
    #[test]
    fn seeds_are_generic_boundary_bytes_and_merge_is_idempotent() {
        let d = std::env::temp_dir().join(format!("ff-seed-canon-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).expect("dir");
        ensure(&d, &d);
        let seeds_dir = d.join("seeds");
        let names = seed_names(&seeds_dir);
        assert!(names.len() >= 8, "边界种子不足: {names:?}");
        for want in ["seed_len_0000", "seed_len_0001", "seed_len_0064", "seed_ramp_256"] {
            assert!(names.iter().any(|n| n == want), "缺 {want}: {names:?}");
        }
        // 不再生成 3 字节 op 种子（旧的只用于过滤历史目录）
        assert!(
            !names.iter().any(|n| n.starts_with("seed_op")),
            "不许再生成 3 字节 op 种子: {names:?}"
        );
        let empty = std::fs::read(seeds_dir.join("seed_len_0000")).expect("read empty seed");
        assert!(empty.is_empty(), "空种子必须是 0 字节");
        let src = &seeds_dir;
        let dst = d.join("corpus_shared");
        assert_eq!(merge_corpus(&src, &dst), names.len() as u64);
        assert_eq!(merge_corpus(&src, &dst), 0, "重复合并必须幂等");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn op_seeds_are_recognized_by_name() {
        assert!(is_op_seed("seed_op_00"));
        assert!(is_op_seed("seed_ops_mixed"));
        assert!(!is_op_seed("llm_01"));
        assert!(!is_op_seed("crate_tests_images_sample.jpg"));
    }

    #[test]
    fn crate_assets_are_harvested_as_seeds() {
        let d = std::env::temp_dir().join(format!("ff-seed-harvest-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let src = d.join("crate");
        let root = d.join("run");
        std::fs::create_dir_all(src.join("tests/images")).expect("dir");
        std::fs::create_dir_all(src.join("src")).expect("dir");
        std::fs::create_dir_all(&root).expect("dir");
        std::fs::write(
            src.join("tests/images/sample.bin"),
            b"\xFF\xD8\xFF\xE0raw-bytes",
        )
        .expect("fixture");
        std::fs::write(src.join("tests/images/inc.dat"), b"\x00\x01included").expect("inc");
        std::fs::write(
            src.join("src/lib.rs"),
            "pub static D: &[u8] = include_bytes!(\"../tests/images/inc.dat\");\n",
        )
        .expect("srclib");

        let (n, _) = ensure(&src, &root);
        assert!(n >= 2, "crate 资产应被收成种子，实际 {n}");
        let dir = root.join("seeds");
        let names = seed_names(&dir);
        let harvested: Vec<&String> = names.iter().filter(|n| n.starts_with("crate_")).collect();
        assert_eq!(harvested.len(), 2, "应收到 2 个 crate 资产: {names:?}");
        // 原样搬字节：不做任何格式解释
        assert!(harvested.iter().any(|n| {
            std::fs::read(dir.join(n.as_str())).expect("read") == b"\xFF\xD8\xFF\xE0raw-bytes"
        }));
        // 幂等
        let (n2, _) = ensure(&src, &root);
        assert_eq!(n2, 0);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn pool_materializes_and_ingests_only_new_content() {
        let d = std::env::temp_dir().join(format!("ff-pool-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let pool = d.join("seed_pool");
        let seeds = d.join("r1/seeds");
        let corpus = d.join("r1/corpus");
        std::fs::create_dir_all(&pool).expect("pool");
        std::fs::create_dir_all(&corpus).expect("corpus");
        // 池里已有一条，本轮 seeds 应拿到 pool_ 前缀副本
        std::fs::write(pool.join("aaaa"), b"old").expect("w");
        let n = pool_materialize(&pool, &seeds);
        assert_eq!(n, 1);
        assert!(seeds.join("pool_aaaa").is_file());

        // 语料里：一条是基线（快照里有），一条是新增
        std::fs::write(corpus.join("base"), b"base").expect("w");
        std::fs::write(corpus.join("new"), b"brand-new").expect("w");
        let mut snap = std::collections::BTreeSet::new();
        snap.insert(crate::findings::sha256(b"base"));
        let added = pool_ingest(&pool, 1, &snap, &corpus, 10, 1 << 20);
        assert_eq!(added, 1, "只有真正新增的那条入池");
        assert!(pool
            .join(crate::findings::sha256(b"brand-new"))
            .is_file());
        // 再跑一次不重复
        assert_eq!(pool_ingest(&pool, 1, &snap, &corpus, 10, 1 << 20), 0);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn truncate_keeps_smallest_and_is_deterministic() {
        let d = std::env::temp_dir().join(format!("ff-cap-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let corpus = d.join("corpus");
        std::fs::create_dir_all(&corpus).expect("corpus");
        for (name, bytes) in [("a", vec![0u8; 10]), ("b", vec![0u8; 3]), ("c", vec![0u8; 7])] {
            std::fs::write(corpus.join(name), bytes).expect("w");
        }
        let removed = truncate_corpus_to(&corpus, 2);
        assert_eq!(removed, 1);
        let mut names: Vec<String> = std::fs::read_dir(&corpus)
            .expect("read")
            .flatten()
            .map(|e| e.file_name().to_string_lossy().to_string())
            .collect();
        names.sort();
        assert_eq!(names, vec!["b".to_string(), "c".to_string()]);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn swap_selection_replaces_corpus_files() {
        let d = std::env::temp_dir().join(format!("ff-swap-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let corpus = d.join("corpus");
        let sel = d.join("selection");
        std::fs::create_dir_all(&corpus).expect("corpus");
        std::fs::create_dir_all(&sel).expect("sel");
        std::fs::write(corpus.join("old-a"), b"a").expect("w");
        std::fs::write(corpus.join("old-b"), b"b").expect("w");
        std::fs::write(sel.join("sel-1"), b"c").expect("w");

        let n = swap_selection_into(&corpus, &sel);
        assert_eq!(n, 1);
        let names: Vec<String> = std::fs::read_dir(&corpus)
            .expect("read")
            .flatten()
            .map(|e| e.file_name().to_string_lossy().to_string())
            .collect();
        assert_eq!(names, vec!["sel-1".to_string()]);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn shared_corpus_lives_at_base_for_round_dirs() {
        let base = std::path::Path::new("/tmp/ff-base");
        assert_eq!(
            shared_corpus_dir(&base.join("r2")),
            base.join("corpus_shared")
        );
        assert_eq!(
            shared_corpus_dir(&base.join("out")),
            base.join("out").join("corpus_shared")
        );
    }

}
