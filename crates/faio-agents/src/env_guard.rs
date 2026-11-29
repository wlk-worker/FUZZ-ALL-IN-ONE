//! 构建环境守卫：判断"构建用到的前缀"是不是系统/项目自己的，以及"这次失败是不是权限类"。
//!
//! 2026-11-25 实测的动机：目标机的 `configure` 在系统缺开发包时**就近借用**了
//! `/home/wlk/miniconda3`（`config.mak:60-61` 写下 `ssl_cflags=-I.../miniconda3/include`）。
//! 链接阶段 `missing_lib_dirs` 为了让 `-lssl` 链上，又"从 include 前缀推 lib"补了
//! `-L.../miniconda3/lib`，而 `faio-core/src/build.rs::rpath_args` 会把每个 `-L` 变成
//! RUNPATH —— 于是 harness 运行时换掉了 libssl/libz/libstdc++，轮报告里一个字都看不见。
//!
//! 这里只做两件通用的事，不含任何库名/包名/目标名：
//! 1. 前缀分类：项目树 / 系统目录 / **显式声明**的第三方前缀 / 外来前缀；
//! 2. 权限类失败识别：只有"需要宿主权限"的失败才允许上报给人。
//!
//! 判据是"路径归属"，不是"库叫什么"。换一个目标、换一个包管理器，判据不变。

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

/// 一个前缀（`-I` / `-L` 指向的目录）的归属。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathClass {
    /// 项目自己的树（源码、构建目录、`build/deps`）。
    InTree,
    /// 系统目录（`/usr`、`/lib`、`/lib64` 这类 POSIX 标准位置）。
    System,
    /// 目标**显式声明**过的第三方前缀（`build/facts.json` 的 `declared_prefixes`）。
    Declared,
    /// 既不在项目里、也不是系统、也没声明 —— 就是"外来前缀"。
    Foreign,
}

/// 系统目录：POSIX 标准位置。
///
/// 这里**不是**"某些库在哪"的表（那种表已经有了三份，不该再写第四份），
/// 而是"凡是不在这里、也没被声明的前缀，就是可疑来源"的基线。
/// 发行版把库装到 `/opt`、家目录、虚拟环境里时，必须走 `declared_prefixes`。
const SYSTEM_ROOTS: &[&str] = &["/usr", "/lib", "/lib64", "/bin", "/sbin"];

/// 构建环境的判定策略。
#[derive(Debug, Clone, Default)]
pub struct EnvPolicy {
    allowed_roots: Vec<PathBuf>,
}

impl EnvPolicy {
    /// `src_root` 是目标源码树，`build_dir` 是 `<src>/build`，
    /// `declared` 来自 `build/facts.json` 的 `declared_prefixes`。
    pub fn new(src_root: &Path, build_dir: &Path, declared: &[PathBuf]) -> Self {
        let mut roots: Vec<PathBuf> = Vec::new();
        roots.push(normalize(src_root));
        roots.push(normalize(build_dir));
        for d in declared {
            roots.push(normalize(d));
        }
        roots.retain(|p| !p.as_os_str().is_empty());
        roots.sort();
        roots.dedup();
        Self {
            allowed_roots: roots,
        }
    }

    pub fn allowed_roots(&self) -> &[PathBuf] {
        &self.allowed_roots
    }

    /// 分类一个前缀目录。**先规范化再比较**，否则 `.../miniconda3` 与
    /// `.../miniconda3/lib` 这种"前缀是别人的前缀的子目录"形态会漏判。
    pub fn classify(&self, dir: &Path) -> PathClass {
        let p = normalize(dir);
        if self.allowed_roots.iter().any(|r| p.starts_with(r)) {
            return PathClass::InTree;
        }
        if SYSTEM_ROOTS.iter().any(|r| p.starts_with(Path::new(r))) {
            return PathClass::System;
        }
        PathClass::Foreign
    }

    /// 环境指纹：用于"环境变了就必须重建/不能复用旧轮"的判定。
    ///
    /// 组成 = 允许根集合 + 编译器身份。刻意**不含**时间戳：同一套环境每轮算出来
    /// 必须一致，否则每轮都会判"环境变了"。
    pub fn env_digest(&self, compiler: &Path) -> String {
        use std::collections::hash_map::DefaultHasher;
        use std::hash::{Hash, Hasher};
        let mut h = DefaultHasher::new();
        for r in &self.allowed_roots {
            r.hash(&mut h);
        }
        normalize(compiler).hash(&mut h);
        if let Ok(out) = std::process::Command::new(compiler)
            .arg("--version")
            .output()
        {
            String::from_utf8_lossy(&out.stdout)
                .lines()
                .next()
                .unwrap_or("")
                .hash(&mut h);
        }
        format!("{:016x}", h.finish())
    }
}

/// 规范化：能 canonicalize 就 canonicalize，否则至少转绝对路径。
pub fn normalize(p: &Path) -> PathBuf {
    std::fs::canonicalize(p).unwrap_or_else(|_| {
        if p.is_absolute() {
            p.to_path_buf()
        } else {
            std::env::current_dir()
                .map(|c| c.join(p))
                .unwrap_or_else(|_| p.to_path_buf())
        }
    })
}

/// 读 `build/facts.json` 的 `declared_prefixes`（缺省为空）。
///
/// 用 `serde_json::Value` 而不是给 `BuildFacts` 加字段：那个结构体没有
/// `#[serde(default)]`，加必填字段会让所有现存 `facts.json` 反序列化失败。
pub fn declared_prefixes(build_dir: &Path) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = Vec::new();
    if let Ok(text) = std::fs::read_to_string(build_dir.join("facts.json")) {
        if let Ok(v) = serde_json::from_str::<serde_json::Value>(&text) {
            if let Some(a) = v.get("declared_prefixes").and_then(|x| x.as_array()) {
                out.extend(a.iter().filter_map(|x| x.as_str()).map(PathBuf::from));
            }
        }
    }
    // **构建系统自己选中的前缀也算"已声明"**（2026-11-29 POCO 实测）：
    // CMake 用 conda 的 OpenSSL 编了那 12 个 `.a`（`CMakeCache.txt` 的
    // `OPENSSL_SSL_LIBRARY` 是硬证据），但 `missing_lib_dirs` 推出来的
    // `-L/home/wlk/miniconda3/lib` 会被 `foreign_prefixes` 判 `Foreign` 直接拒绝 ——
    // 模型看到的是"外来前缀被拒绝"，而不是"缺 -lssl"，于是永远修不对。
    // 这不是放宽策略，是把工具链自己的选择视为已声明。
    for p in cmake_cache_prefixes(build_dir) {
        if !out.contains(&p) {
            out.push(p);
        }
    }
    out
}

/// `CMakeCache.txt` 里构建系统选中的前缀：库目录 + include 目录。
fn cmake_cache_prefixes(build_dir: &Path) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = crate::lang::c::tool::cmake_cache_lib_dirs(build_dir)
        .into_iter()
        .map(PathBuf::from)
        .collect();
    if let Some(cache) = crate::lang::c::tool::find_cmake_cache(build_dir) {
        if let Ok(text) = std::fs::read_to_string(&cache) {
            for line in text.lines() {
                let Some((k, v)) = line.split_once('=') else {
                    continue;
                };
                if !k.contains("_INCLUDE_DIR:PATH") {
                    continue;
                }
                let t = v.trim();
                if t.starts_with('/') && !t.contains("NOTFOUND") {
                    let p = PathBuf::from(t);
                    if !out.contains(&p) {
                        out.push(p);
                    }
                }
            }
        }
    }
    out
}

/// 把 `-L<dir>` / `-I<dir>` 参数里**不该用**的前缀挑出来（去重、保持原顺序）。
pub fn foreign_prefixes<'a>(
    policy: &EnvPolicy,
    dirs: impl IntoIterator<Item = &'a str>,
) -> Vec<String> {
    let mut seen: BTreeSet<String> = BTreeSet::new();
    let mut out = Vec::new();
    for d in dirs {
        let t = d.trim_matches('"').trim_matches('\'');
        if t.is_empty() || !seen.insert(t.to_string()) {
            continue;
        }
        if policy.classify(Path::new(t)) == PathClass::Foreign {
            out.push(t.to_string());
        }
    }
    out
}

/// 这次失败是不是"需要宿主权限、agent 做不到"的那一类。
///
/// 只认**内核/权限**信号。刻意不认 "No such file or directory" / "not found" ——
/// 缺头文件属于"可以从源码编进 deps"的可自修情况，不许拿它升级给人。
pub fn is_permission_blocked(stderr: &str) -> bool {
    const PATTERNS: &[&str] = &[
        "permission denied",
        "operation not permitted",
        "eacces",
        "eperm",
        "sudo: a password is required",
        "are you root",
        "must be run as root",
        "read-only file system",
        "cannot open lock file",
        "could not open lock file",
        "failed to set personality",
        "operation not supported",
    ];
    let low = stderr.to_ascii_lowercase();
    PATTERNS.iter().any(|p| low.contains(p))
}

/// 给 LLM 的拒绝文案：说明**为什么挡**以及**三个通用出口**（不含库名）。
pub fn deny_message(paths: &[String]) -> String {
    let list = paths
        .iter()
        .map(|p| format!("  - {p}"))
        .collect::<Vec<_>>()
        .join("\n");
    format!(
        "构建引用到了项目树和系统目录之外的第三方前缀，已拒绝链接：\n{list}\n\
         拒绝原因：这些前缀会被 `-L` 派生为 RUNPATH，运行时把被测对象的库换成该前缀下的版本，\
         崩溃归因就不再属于被测代码。\n\
         三个通用出口（选一个，并在 build/ 下留痕）：\n\
         1. 确实需要它 → 在 `build/facts.json` 里写 `\"declared_prefixes\": [\"<该前缀>\"]`；\n\
         2. 不需要它 → 在 `build/build.sh` 里把构建钉回系统路径（显式指定 root 目录 / 关掉探测器 / unset 相关变量）；\n\
         3. 系统确实没有该依赖 → 从源码编进 `build/deps`（在项目树内，自动放行）。"
    )
}

#[cfg(test)]
mod tests {

    /// 回归（2026-11-29 POCO，P2-5）：CMake 自己选中的前缀必须算"已声明"，
    /// 否则 `missing_lib_dirs` 推出来的 `-L<conda>/lib` 会被 Foreign 判死。
    #[test]
    fn declared_prefixes_include_cmake_cache_dirs() {
        let dir = std::env::temp_dir().join(format!("ff-decl-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("cmake-build")).unwrap();
        // 必须指向真实存在的文件/目录（新校验要求）
        let prefix = dir.join("prefix");
        std::fs::create_dir_all(prefix.join("lib")).unwrap();
        std::fs::create_dir_all(prefix.join("include")).unwrap();
        std::fs::write(prefix.join("lib/libssl.so"), b"").unwrap();
        let plib = prefix.join("lib").display().to_string();
        let pinc = prefix.join("include").display().to_string();
        std::fs::write(
            dir.join("cmake-build/CMakeCache.txt"),
            format!("OPENSSL_SSL_LIBRARY:FILEPATH={plib}/libssl.so\nOPENSSL_INCLUDE_DIR:PATH={pinc}\n"),
        )
        .unwrap();
        let got = super::declared_prefixes(&dir);
        assert!(got.contains(&prefix.join("lib")), "{got:?}");
        assert!(got.contains(&prefix.join("include")), "{got:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    use super::*;

    fn tmp(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("ffen_{tag}_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn classifies_in_tree_system_and_foreign() {
        let root = tmp("cls");
        let build = root.join("build");
        std::fs::create_dir_all(&build).unwrap();
        let p = EnvPolicy::new(&root, &build, &[]);
        assert_eq!(p.classify(&root.join("src/media_tools")), PathClass::InTree);
        assert_eq!(p.classify(&build.join("deps")), PathClass::InTree);
        assert_eq!(p.classify(Path::new("/usr/include")), PathClass::System);
        assert_eq!(p.classify(Path::new("/lib/x86_64-linux-gnu")), PathClass::System);
        assert_eq!(
            p.classify(Path::new("/home/someone/prefix/include")),
            PathClass::Foreign
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn declared_prefix_is_allowed() {
        let root = tmp("decl");
        let build = root.join("build");
        // 前缀必须在**项目树之外**才有"外来"可言（树内的 `build/deps` 本来就放行）。
        let third = std::env::temp_dir().join(format!("ffen_third_{}", std::process::id()));
        std::fs::create_dir_all(&build).unwrap();
        std::fs::create_dir_all(&third).unwrap();
        // 没声明 → 外来
        let before = EnvPolicy::new(&root, &build, &[]);
        assert_eq!(before.classify(&third), PathClass::Foreign);
        // 声明后 → 放行
        let after = EnvPolicy::new(&root, &build, &[third.clone()]);
        assert_eq!(after.classify(&third), PathClass::InTree);
        let _ = std::fs::remove_dir_all(&root);
        let _ = std::fs::remove_dir_all(&third);
    }

    #[test]
    fn foreign_prefixes_keeps_order_and_dedupes() {
        let root = tmp("foreign");
        let build = root.join("build");
        std::fs::create_dir_all(&build).unwrap();
        let p = EnvPolicy::new(&root, &build, &[]);
        let got = foreign_prefixes(
            &p,
            [
                "/usr/include",
                "/opt/x/lib",
                "/opt/x/lib",
                "/home/u/venv/lib",
            ],
        );
        assert_eq!(got, vec!["/opt/x/lib", "/home/u/venv/lib"]);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn permission_classifier_separates_root_needs_from_missing_deps() {
        assert!(is_permission_blocked(
            "E: Could not open lock file /var/lib/dpkg/lock-frontend - open (13: Permission denied)"
        ));
        assert!(is_permission_blocked("sudo: a password is required"));
        assert!(is_permission_blocked("setarch: failed to set personality to (null)"));
        // 缺头文件属于可自修，不许升级
        assert!(!is_permission_blocked(
            "fatal error: 'openssl/ssl.h' file not found"
        ));
        assert!(!is_permission_blocked("cc: command not found"));
    }

    #[test]
    fn env_digest_is_stable_and_sensitive_to_declared_prefixes() {
        let root = tmp("dig");
        let build = root.join("build");
        std::fs::create_dir_all(&build).unwrap();
        let a = EnvPolicy::new(&root, &build, &[]);
        let b = EnvPolicy::new(&root, &build, &[]);
        assert_eq!(a.env_digest(Path::new("/bin/true")), b.env_digest(Path::new("/bin/true")));
        let c = EnvPolicy::new(&root, &build, &[root.join("third")]);
        assert_ne!(a.env_digest(Path::new("/bin/true")), c.env_digest(Path::new("/bin/true")));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn deny_message_names_three_generic_exits() {
        let m = deny_message(&["/opt/x/lib".to_string()]);
        assert!(m.contains("declared_prefixes"));
        assert!(m.contains("build.sh"));
        assert!(m.contains("build/deps"));
        // 不许出现具体库名
        assert!(!m.contains("openssl"));
    }
}
/// 把一次"前缀判定"写进 `build/env_guard.jsonl`（追加、一行一条）。
///
/// 为什么单独一个文件而不是塞进 `build_heals.json`：那个台账被
/// `capability_report` 按固定键解析（`disabled_backends` 等），塞新键不会自动出现在
/// 报告里；这里的记录由 `campaign_driver` 直接读成轮报告的一行，链路短、不会被吞。
pub fn record(build_dir: &Path, kind: &str, detail: &str) {
    let line = format!(
        "{{\"kind\":\"{}\",\"detail\":{}}}\n",
        kind,
        serde_json::to_string(detail).unwrap_or_else(|_| "\"\"".to_string())
    );
    let path = build_dir.join("env_guard.jsonl");
    if let Ok(mut f) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)
    {
        use std::io::Write;
        let _ = f.write_all(line.as_bytes());
    }
}

/// 读回 `env_guard.jsonl` 里的拒/放行记录（轮报告用；坏行跳过）。
pub fn recorded(build_dir: &Path) -> Vec<(String, String)> {
    let Ok(text) = std::fs::read_to_string(build_dir.join("env_guard.jsonl")) else {
        return Vec::new();
    };
    text.lines()
        .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
        .filter_map(|v| {
            let k = v.get("kind")?.as_str()?.to_string();
            let d = v.get("detail")?.as_str().unwrap_or("").to_string();
            Some((k, d))
        })
        .collect()
}

#[cfg(test)]
mod record_tests {
    use super::*;

    #[test]
    fn records_and_reads_back() {
        let d = std::env::temp_dir().join(format!("ffen_rec_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        record(&d, "denied", "/opt/x/lib");
        record(&d, "patched", "-L/opt/y/lib");
        let got = recorded(&d);
        assert_eq!(got.len(), 2);
        assert_eq!(got[0], ("denied".to_string(), "/opt/x/lib".to_string()));
        assert_eq!(got[1], ("patched".to_string(), "-L/opt/y/lib".to_string()));
        let _ = std::fs::remove_dir_all(&d);
    }
}
