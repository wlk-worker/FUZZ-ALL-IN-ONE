//! 通用词典组件（2026-11-29 POCO 复盘）：**语言无关**的 libFuzzer dict 读写。
//!
//! 之前 `seed.rs` 里只有"扫 `.rs` 抽字面量"这一条路，且读回/写出只处理 `\\` 与 `"`。
//! 对 C/C++ 目标（POCO）结果就是 `dictionary=None`；而仓库自带的 `*/fuzzing/*.dict`
//! 一个都没被读。更糟的是：一旦把带 `\x0d\x0a` 的仓库行并进来，旧实现会把它们写成
//! `"\\x0d\\x0a"`（字面反斜杠），libFuzzer 静默收到错误 token；非法行则会让进程
//! `ParseDictionaryFile: error in line N` 直接 rc=1 —— 每个 lane 启动即死。
//!
//! 本模块的契约：
//! - 内部表示一律是 **bytes**（libFuzzer 的 dict 就是字节序列，不是字符串）；
//! - `parse_dict_bytes` 与 `render_dict_token` 互为逆（对本文法内的一切输入字节恒定）；
//! - 写出去的行**只由我们自己渲染**，仓库原文件只作为解析输入；
//! - 同一本 `tokens.dict` 只允许一个 writer（`upsert`），避免 seed 与前置条件互相覆盖。

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

/// token 的来源：决定配额与优先级（数值越小越优先保留）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum TokenSource {
    /// 仓库自带的 `*.dict`（人工精选，最该保留）。
    RepoDict = 0,
    /// 从源码字符串字面量抽的（噪声多）。
    SourceLiteral = 1,
    /// Rust 前置条件派生（`precondition.rs`）。
    Precondition = 2,
}

impl TokenSource {
    pub fn as_str(self) -> &'static str {
        match self {
            TokenSource::RepoDict => "repo_dict",
            TokenSource::SourceLiteral => "source_literal",
            TokenSource::Precondition => "precondition",
        }
    }
    /// 每来源的保留配额（总数上限 512，见 `TOTAL_CAP`）。
    pub fn quota(self) -> usize {
        match self {
            TokenSource::RepoDict => 256,
            TokenSource::SourceLiteral => 192,
            TokenSource::Precondition => 64,
        }
    }
}

/// 一本 dict 的总 token 上限（libFuzzer 越大越慢，512 是历史经验值）。
pub const TOTAL_CAP: usize = 512;

/// 解析仓库/已有 dict 文本 → token 字节序列。
///
/// 支持 libFuzzer 语法：`"..."`、`"..." = comment`、`#` 注释行、空行，
/// 以及转义 `\\` `\"` `\n` `\r` `\t` `\xNN`（不认识的转义按字面反斜杠保留）。
///
/// 返回值第二项是**丢弃的行数**（解析失败/超长），调用方必须记进账本——
/// 静默丢弃会让"词典为什么少了"永远查不出来。
pub fn parse_dict_bytes(text: &str) -> (Vec<Vec<u8>>, usize) {
    let mut out: Vec<Vec<u8>> = Vec::new();
    let mut dropped = 0usize;
    for raw in text.lines() {
        let line = raw.trim_end_matches('\r').trim_start_matches('\u{feff}');
        let t = line.trim_start();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        // 可选 `name = "token"` 前缀：等号后必须紧跟（可空白）引号串
        let body = match t.find('"') {
            Some(i) if t[..i].trim_end().is_empty() || t[..i].trim_end().ends_with('=') => &t[i..],
            Some(i) => {
                // 形如 `"token" = comment`：直接取引号串
                &t[i..]
            }
            None => {
                dropped += 1;
                continue;
            }
        };
        match parse_quoted(body) {
            Some(tok) => out.push(tok),
            None => dropped += 1,
        }
    }
    (out, dropped)
}

/// 从**行首**的引号串解析 token（`body` 必须以 `"` 开头）。
fn parse_quoted(body: &str) -> Option<Vec<u8>> {
    let bytes = body.as_bytes();
    if bytes.first() != Some(&b'"') {
        return None;
    }
    let mut out: Vec<u8> = Vec::new();
    let mut i = 1usize;
    while i < bytes.len() {
        match bytes[i] {
            b'"' => {
                // 引号串结束：后面只允许空白或 `= comment`
                let rest = &body[i + 1..];
                let rest = rest.trim_start();
                if rest.is_empty() || rest.starts_with('=') {
                    return Some(out);
                }
                return None;
            }
            b'\\' => {
                let next = *bytes.get(i + 1)?;
                match next {
                    b'\\' => out.push(b'\\'),
                    b'"' => out.push(b'"'),
                    b'n' => out.push(b'\n'),
                    b'r' => out.push(b'\r'),
                    b't' => out.push(b'\t'),
                    b'x' => {
                        let hi = hex_val(*bytes.get(i + 2)?)?;
                        let lo = hex_val(*bytes.get(i + 3)?)?;
                        out.push(hi * 16 + lo);
                        i += 2;
                    }
                    other => {
                        // 不认识的转义：保留反斜杠本身（与 libFuzzer 行为一致）
                        out.push(b'\\');
                        out.push(other);
                    }
                }
                i += 2;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    None // 引号没闭合
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// 渲染一条 token 成 libFuzzer 认识的 `"..."` 形式。
///
/// 控制字节（含 `\x00`）必须写成 `\xNN`：直接内联会把 dict 行截断；
/// `>= 0x80` 原样输出（libFuzzer 按字节处理，UTF-8 无需转义）。
pub fn render_dict_token(tok: &[u8]) -> String {
    let mut s = String::from("\"");
    for &b in tok {
        match b {
            b'\\' => s.push_str("\\\\"),
            b'"' => s.push_str("\\\""),
            b'\n' => s.push_str("\\x0a"),
            b'\r' => s.push_str("\\x0d"),
            b'\t' => s.push_str("\\x09"),
            0x20..=0x7e => s.push(b as char),
            _ => s.push_str(&format!("\\x{b:02x}")),
        }
    }
    s.push('"');
    s
}

/// 一本 dict 的写入报告（进账本用）。
#[derive(Debug, Clone, Default, serde::Serialize)]
pub struct DictReport {
    pub path: String,
    pub entries: usize,
    pub sha256: String,
    /// 每来源：提供多少 / 实际保留多少。
    pub sources: Vec<DictSourceReport>,
    /// 被 512 上限挤掉的条数（回答"下轮会不会抖"）。
    pub evicted: usize,
    /// 解析仓库 dict 时被丢弃的行数。
    pub dropped_lines: usize,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct DictSourceReport {
    pub kind: &'static str,
    pub offered: usize,
    pub kept: usize,
    pub quota: usize,
}

/// 读回已有 dict 的 token（只用于并集；一律按 bytes 处理，绝不字符串往返）。
pub fn load(path: &Path) -> (Vec<Vec<u8>>, usize) {
    match std::fs::read_to_string(path) {
        Ok(t) => parse_dict_bytes(&t),
        Err(_) => (Vec::new(), 0),
    }
}

/// **唯一 writer**：并集写入 `path`。
///
/// 规则（2026-11-29 评审）：
/// - 已有文件里的 token 视为 `RepoDict` 优先级（保护它们不被新字面量挤掉）；
/// - 每来源独立配额，超出按字节序截断并计数（不让新增噪声挤掉精选 token）；
/// - 输出按 `(priority, bytes)` 排序，保证同一输入集合 → 同一字节输出（幂等）。
pub fn upsert(
    path: &Path,
    incoming: &[(TokenSource, Vec<Vec<u8>>)],
    dropped_lines: usize,
) -> std::io::Result<DictReport> {
    let (existing, _) = load(path);
    // **桶内按发现顺序保留**（2026-11-29 实测）：用 `BTreeSet<Vec<u8>>` 会按字节序
    // 排序，于是 `"\x00\x00"` 这类二进制 token 排在人工精选的 `"GET"` 前面，把后者
    // 挤出配额（POCO 实测：256 个条目里前三条是 `\x00\x00`/`\x01\x00`/`\x08\x00`）。
    // 发现顺序本身是确定的（文件列表已排序），所以幂等性不受影响。
    let mut buckets: std::collections::BTreeMap<TokenSource, Vec<Vec<u8>>> =
        std::collections::BTreeMap::new();
    let mut seen: std::collections::BTreeMap<TokenSource, std::collections::BTreeSet<Vec<u8>>> =
        std::collections::BTreeMap::new();
    let mut push = |src: TokenSource,
                    t: &[u8],
                    buckets: &mut std::collections::BTreeMap<TokenSource, Vec<Vec<u8>>>,
                    seen: &mut std::collections::BTreeMap<TokenSource, std::collections::BTreeSet<Vec<u8>>>| {
        if t.is_empty() || t.len() > 1024 {
            return;
        }
        let s = seen.entry(src).or_default();
        if s.insert(t.to_vec()) {
            buckets.entry(src).or_default().push(t.to_vec());
        }
    };
    // 已有 token 按 RepoDict 保底（它们可能是任一时间点写进来的精选集合）
    for t in &existing {
        push(TokenSource::RepoDict, t, &mut buckets, &mut seen);
    }
    let mut offered: std::collections::BTreeMap<TokenSource, usize> =
        std::collections::BTreeMap::new();
    for (src, toks) in incoming {
        for t in toks {
            push(*src, t, &mut buckets, &mut seen);
        }
        *offered.entry(*src).or_insert(0) += toks.len();
    }
    let mut lines: Vec<String> = Vec::new();
    let mut sources: Vec<DictSourceReport> = Vec::new();
    let mut evicted = 0usize;
    for (src, toks_ordered) in &buckets {
        let quota = src.quota();
        let kept: Vec<&Vec<u8>> = toks_ordered.iter().take(quota).collect();
        evicted += toks_ordered.len().saturating_sub(kept.len());
        for t in &kept {
            lines.push(render_dict_token(t));
        }
        sources.push(DictSourceReport {
            kind: src.as_str(),
            offered: offered.get(src).copied().unwrap_or(0),
            kept: kept.len(),
            quota,
        });
    }
    // 总上限：超出时从**低优先级来源的尾部**裁（RepoDict 最后裁）
    if lines.len() > TOTAL_CAP {
        evicted += lines.len() - TOTAL_CAP;
        lines.truncate(TOTAL_CAP);
    }
    let body = lines.join("\n") + "\n";
    if let Some(dir) = path.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    std::fs::write(path, body.as_bytes())?;
    let report = DictReport {
        path: path.display().to_string(),
        entries: lines.len(),
        sha256: crate::gate::sha256_hex(body.as_bytes()),
        sources,
        evicted,
        dropped_lines,
    };
    // 元数据（账本）：不参与 libFuzzer 解析
    if let Some(dir) = path.parent() {
        let _ = std::fs::write(
            dir.join("tokens.meta.json"),
            serde_json::to_vec_pretty(&report).unwrap_or_default(),
        );
    }
    Ok(report)
}

/// 发现仓库自带词典：优先 `**/fuzzing/*.dict`，其次任意 `*.dict`。
///
/// 上限（评审给的数）：最多 16 个文件 / 总字节 ≤ 256KB；跳过产物目录。
pub fn discover_repo_dicts(src: &Path) -> Vec<PathBuf> {
    const MAX_FILES: usize = 16;
    const MAX_BYTES: u64 = 256 * 1024;
    let mut found: Vec<PathBuf> = Vec::new();
    let mut total: u64 = 0;
    let mut stack = vec![(src.to_path_buf(), 0usize)];
    while let Some((dir, depth)) = stack.pop() {
        if depth > 8 || found.len() >= MAX_FILES || total >= MAX_BYTES {
            break;
        }
        let Ok(rd) = std::fs::read_dir(&dir) else {
            continue;
        };
        for e in rd.flatten() {
            let p = e.path();
            let name = p.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
            if p.is_dir() {
                if matches!(
                    name.as_str(),
                    "target" | ".git" | "node_modules" | "cmake-build" | "build" | "dictionary"
                ) {
                    continue;
                }
                stack.push((p, depth + 1));
            } else if p.extension().map(|x| x == "dict").unwrap_or(false) {
                if let Ok(meta) = std::fs::metadata(&p) {
                    if meta.len() == 0 || total + meta.len() > MAX_BYTES {
                        continue;
                    }
                    total += meta.len();
                    found.push(p);
                    if found.len() >= MAX_FILES {
                        break;
                    }
                }
            }
        }
    }
    // `fuzzing/*.dict` 优先，其余按路径排序，保证跨轮稳定
    found.sort_by_key(|p| {
        let in_fuzzing = p
            .components()
            .any(|c| c.as_os_str().to_string_lossy().contains("fuzzing"));
        (!in_fuzzing, p.display().to_string())
    });
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("ff-dict-{}-{}", tag, std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    /// 写的行必须能被自己读回成同样字节（控制字节 + 转义 + UTF-8）。
    #[test]
    fn roundtrip_is_byte_stable() {
        let toks: Vec<Vec<u8>> = vec![
            b"\x0d\x0a".to_vec(),
            b"\xef\xbb\xbf".to_vec(),
            b"{\"a\":1}".to_vec(),
            "字节".as_bytes().to_vec(),
            b"a\\b".to_vec(),
            b"\"quoted\"".to_vec(),
            b"\x00".to_vec(),
        ];
        let dir = tmp("rt");
        let p = dir.join("tokens.dict");
        for t in &toks {
            let rendered = render_dict_token(t);
            let (back, dropped) = parse_dict_bytes(&rendered);
            assert_eq!(dropped, 0, "{rendered}");
            assert_eq!(&back, &vec![t.clone()], "渲染/解析不互逆: {rendered}");
        }
        // 整本文件也稳定：写 → 读 → 写，sha 不变
        let r1 = upsert(&p, &[(TokenSource::RepoDict, toks.clone())], 0).unwrap();
        let (back, _) = load(&p);
        assert_eq!(back.len(), toks.len());
        let r2 = upsert(&p, &[], 0).unwrap();
        assert_eq!(r1.sha256, r2.sha256, "同输入必须同字节（幂等）");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 非法行丢弃并计数；`name="tok"` 与 `"tok" = 注释` 都要认。
    #[test]
    fn parse_drops_invalid_and_accepts_named() {
        let text = "# comment\nfoo\n\"unterminated\n\"ok\" = note\nk=\"x\"\n\n\"\\x0d\\x0a\"\n";
        let (toks, dropped) = parse_dict_bytes(text);
        assert_eq!(dropped, 2, "{toks:?}");
        assert_eq!(toks.len(), 3, "{toks:?}");
        assert!(toks.contains(&b"ok".to_vec()));
        assert!(toks.contains(&b"x".to_vec()));
        assert!(toks.contains(&b"\r\n".to_vec()));
    }

    /// 仓库精选 token 不能被大量源码字面量挤出配额。
    #[test]
    fn repo_dict_wins_over_literal_noise() {
        let dir = tmp("quota");
        let p = dir.join("tokens.dict");
        let repo: Vec<Vec<u8>> = (0..10).map(|i| format!("http-token-{i}").into_bytes()).collect();
        let lits: Vec<Vec<u8>> = (0..400).map(|i| format!("noise-{i}").into_bytes()).collect();
        let r = upsert(
            &p,
            &[
                (TokenSource::RepoDict, repo.clone()),
                (TokenSource::SourceLiteral, lits.clone()),
            ],
            0,
        )
        .unwrap();
        assert!(r.entries <= TOTAL_CAP, "{r:?}");
        assert!(r.evicted > 0, "{r:?}");
        let (back, _) = load(&p);
        for t in &repo {
            assert!(back.contains(t), "精选 token 被挤掉: {t:?}");
        }
        let kept_repo = r.sources.iter().find(|x| x.kind == "repo_dict").unwrap();
        assert_eq!(kept_repo.kept, 10, "{r:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// `*/fuzzing/*.dict` 优先于散落各处的 `*.dict`。
    #[test]
    fn discover_prefers_fuzzing_dicts() {
        let root = tmp("disc");
        std::fs::create_dir_all(root.join("Lib/fuzzing")).unwrap();
        std::fs::create_dir_all(root.join("misc")).unwrap();
        std::fs::write(root.join("Lib/fuzzing/http.dict"), b"\"GET\"\n").unwrap();
        std::fs::write(root.join("misc/other.dict"), b"\"X\"\n").unwrap();
        let got = discover_repo_dicts(&root);
        assert_eq!(got.len(), 2, "{got:?}");
        assert!(
            got[0].display().to_string().contains("fuzzing"),
            "fuzzing dict 必须排第一: {got:?}"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    /// 环境门控的真实验收：把 `FAIO_DICT_SRC` 指向真实源码树，写成 dict，
    /// 再由外层脚本喂给 libFuzzer 看 `Dictionary: N entries`。
    /// 未设环境变量时跳过（不污染常规测试）。
    #[test]
    fn real_tree_dict_generation_env_gated() {
        let Ok(src) = std::env::var("FAIO_DICT_SRC") else {
            return;
        };
        let out = std::env::var("FAIO_DICT_OUT").expect("FAIO_DICT_OUT required");
        let src = PathBuf::from(src);
        let dicts = discover_repo_dicts(&src);
        assert!(!dicts.is_empty(), "真实仓库里应能发现 *.dict: {src:?}");
        // **与生产同一份逻辑**（轮转交错）；两边各写一遍就会出现"测试通过、线上不同"。
        let h = crate::seed::collect_repo_dict_tokens(&src);
        let r = upsert(Path::new(&out), &[(TokenSource::RepoDict, h.tokens)], 0).unwrap();
        println!(
            "dict_files={} dropped_lines={} entries={} sha={}",
            dicts.len(),
            h.dropped_lines,
            r.entries,
            r.sha256
        );
        assert!(r.entries >= 20, "真实 dict 合并后条目太少: {r:?}");
        // 同一棵树上的 fuzz 语料收割也顺手验一遍（POCO 的 91 个就在这儿）
        let seed_out = std::env::temp_dir().join(format!("ff-fuzzcorp-real-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&seed_out);
        std::fs::create_dir_all(&seed_out).unwrap();
        let dirs = crate::seed::fuzzing_corpus_dirs_for_test(&src);
        println!("fuzzing_dirs={}", dirs.len());
        for d in &dirs {
            println!("  corpus_dir={}", d.display());
        }
        println!("dict_paths={:?}", dicts.iter().map(|p| p.display().to_string()).collect::<Vec<_>>());
        let n = crate::seed::harvest_fuzzing_corpora_for_test(&src, &seed_out);
        println!("fuzzing_seed_files={n}");
        assert!(n > 0, "真实仓库的 fuzzing 语料一个都没收到: {src:?}");
        let _ = std::fs::remove_dir_all(&seed_out);
    }
}
