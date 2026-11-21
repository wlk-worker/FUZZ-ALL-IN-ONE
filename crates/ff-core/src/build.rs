//! 构建事实：C/C++ 侧 harness 写不出来的第一原因。
//!
//! Rust 有 `cargo fuzz build` 一条命令把所有编译参数（`-I`/`-D`/`-l`/`--edition`）
//! 都包掉了；C 没有等价物。LLM 能写出正确的调用序列，但写不出正确的
//! `clang -I include/ -DFOO=1 -lz harness.c libfoo.a`。
//!
//! `BuildFacts` 就是把「这次库是怎么编出来的」显式化，供 harness 编译与
//! 证据绑定（`ArtifactKey.inputs`）共同消费。

use serde::{Deserialize, Serialize};
use std::path::PathBuf;

/// 一次库构建产生的事实。全部来自构建脚本/工具链的**实际输出**，不是推断。
///
/// 可序列化：`build.sh` 可以把无法从产物反推的字段（`-I`/`-D`/`-std`）
/// 写进 `build/facts.json`，工具读取后与产物里能探测到的部分合并。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BuildFacts {
    /// 插桩后的静态库（顺序即链接顺序）
    pub libs: Vec<PathBuf>,
    /// `-I` 搜索路径
    pub include_dirs: Vec<PathBuf>,
    /// `-D` 宏定义（名, 值）；值为空表示裸 `-DNAME`
    pub defines: Vec<(String, String)>,
    /// `-std=`，例如 `c11`
    pub c_std: Option<String>,
    /// 额外的链接参数（`-lz`、`-lm`、`-pthread` …）
    pub link_flags: Vec<String>,
    /// 实际使用的编译器（`clang` 的绝对路径最好，防 PATH 漂移）
    pub compiler: Option<PathBuf>,
    /// 构建输入的指纹：源码树 + 构建脚本。用来判「这份事实是否还新鲜」。
    pub manifest_sha256: String,
}

impl BuildFacts {
    /// 是否有可链接的产物。没有就说明构建失败或产物定位错了。
    pub fn has_libs(&self) -> bool {
        !self.libs.is_empty()
    }

    /// 是否足以编译一个 harness。缺编译器或缺库都编不出来。
    pub fn can_compile_harness(&self) -> bool {
        self.compiler.is_some() && self.has_libs()
    }

    /// 渲染成 `-DNAME=VALUE` / `-DNAME` 形式（供命令行拼装与报告）。
    pub fn render_defines(&self) -> Vec<String> {
        self.defines
            .iter()
            .map(|(k, v)| {
                if v.is_empty() {
                    format!("-D{k}")
                } else {
                    format!("-D{k}={v}")
                }
            })
            .collect()
    }

    /// 渲染 `-I` 形式。
    pub fn render_includes(&self) -> Vec<String> {
        self.include_dirs
            .iter()
            .map(|p| format!("-I{}", p.display()))
            .collect()
    }

    /// 编译一个 harness 需要的参数（不含源文件与输出）。
    ///
    /// 顺序：include → define → std。链接库与 flags 另取 [`Self::link_args`]。
    pub fn compile_args(&self) -> Vec<String> {
        let mut v = Vec::new();
        v.extend(self.render_includes());
        v.extend(self.render_defines());
        if let Some(std) = &self.c_std {
            v.push(format!("-std={std}"));
        }
        v
    }

    /// 链接参数：额外的 `-l`/`-m`/`-pthread` 在前，静态库在后（链接顺序敏感）。
    /// 从 `-L<dir>` 派生 `-Wl,-rpath,<dir>`。
    ///
    /// **这是 v12 白跑的直接原因**（2026-11-21 实测）：
    /// Builder 用 `apt-get download` + `dpkg-deb -x` 把依赖装到本地前缀
    /// `<build>/deps/usr`（无 root 的正确做法），`facts.json` 里也确实有
    ///   `-L<build>/deps/usr/lib/x86_64-linux-gnu`
    /// → **链接期找得到**（`-L` 生效）→ 链接成功。
    /// 但运行时动态链接器**不看 `-L`**，只看 rpath / LD_LIBRARY_PATH：
    ///   `libde265.so.0 => not found` → 每个 harness `exit=127`
    /// → 4 个槽位 smoke 全灭 → `round_verdict = no_campaign`
    /// → 5 次 R1 重试、5.53M token、0 产出。
    ///
    /// 加上 rpath 后实测：`not found` 数 0，试跑 exit=0。
    ///
    /// 与目标无关：任何把依赖装到本地前缀的项目都有这个问题。
    fn rpath_from_link_flags(link_flags: &[String]) -> Vec<String> {
        rpath_args(link_flags)
    }

    #[allow(dead_code)]
    fn _unused_rpath_from_link_flags(link_flags: &[String]) -> Vec<String> {
        let mut out = Vec::new();
        for f in link_flags {
            if let Some(dir) = f.strip_prefix("-L") {
                if dir.is_empty() || dir.starts_with('/') == false {
                    continue;
                }
                // $ORIGIN 无关，这里统一用绝对路径（deps 目录在同一 base 下）
                out.push(format!("-Wl,-rpath,{dir}"));
            }
        }
        out
    }

    pub fn link_args(&self) -> Vec<String> {
        let mut v = self.link_flags.clone();
        // 运行期库搜索路径：从 -L 派生（见 rpath_from_link_flags 的说明）
        for rp in Self::rpath_from_link_flags(&self.link_flags) {
            if !v.iter().any(|x| x == &rp) {
                v.push(rp);
            }
        }
        // **补齐常见系统库**（2026-11-20 实测）：
        // `facts.json` 由 build.sh（LLM 写的）产出，`link_flags` 常常只列
        // `-ldl -lpthread -lm -lstdc++`，而库里的 TU 可能引用 zlib：
        //   `libheif.a(compression_zlib.cc.o)` → undefined reference to
        //   `deflate` / `deflateInit2_` / `inflate` / `inflateEnd` …
        // → **每个 harness 链接都失败**，而这是 LLM 无法预知的。
        //
        // 这些库对绝大多数 C/C++ 目标是常见依赖，且**没用到时链接器会忽略**
        // （-lz 存在与否不影响不含 zlib 符号的目标），所以统一补齐是安全的。
        // **链接前修悬空 dev 软链**（2026-11-21 v14 实测）：Builder 把 `-dev` deb
        // 解到私有前缀、运行时包没解进去 → `libdav1d.so -> libdav1d.so.5` 悬空 →
        // `ld: cannot find -ldav1d` → 每条 harness 都链不上，而 .a 早已"成功"产出。
        for w in repair_link_dirs(&self.link_flags) {
            eprintln!("[ff] 依赖目录软链: {w}");
        }
        // 这些库对绝大多数 C/C++ 目标是常见依赖，没用到时链接器会忽略。
        for l in ["-lz", "-ldl", "-lpthread", "-lm", "-lstdc++"] {
            if !v.iter().any(|x| x == l) {
                v.push(l.to_string());
            }
        }
        v.extend(self.libs.iter().map(|p| p.display().to_string()));
        v
    }

}

/// 从 `-L<dir>` 派生 `-Wl,-rpath,<dir>`（**两处链接行共用**）。
///
/// **必须是自由函数，不能各自实现一遍**（2026-11-21 实测）：
/// 先把 rpath 加进 `BuildFacts::link_args()`（harness 链接走这条），
/// 但**覆盖率的链接行在 `coverage_c.rs` 里自己拼 `link_flags`**，
/// 不经过 `link_args()` → 覆盖率的 `fuzz_cov_XXXX` 仍然：
///   `error while loading shared libraries: libde265.so.0` → exit=127
/// → profraw 0 个 → "跑 corpus 或合并 profdata 失败" → 覆盖率永远 null。
///
/// 这是本项目反复出现的"散点接线"错误。所以提成一对 pub 函数，
/// 任何新增的链接行都必须调 `rpath_args()`。
pub fn rpath_args(link_flags: &[String]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for f in link_flags {
        if let Some(dir) = f.strip_prefix("-L") {
            // 只对绝对路径派生（相对路径在不同 cwd 下不可靠）
            if dir.is_empty() || !dir.starts_with('/') {
                continue;
            }
            let rp = format!("-Wl,-rpath,{dir}");
            if !out.iter().any(|x| x == &rp) {
                out.push(rp);
            }
        }
    }
    out
}

/// 系统运行库目录（按优先级）。
const SYSTEM_LIB_DIRS: [&str; 4] = [
    "/usr/lib/x86_64-linux-gnu",
    "/lib/x86_64-linux-gnu",
    "/usr/lib",
    "/lib",
];

/// 修 `-L` 目录里**悬空的 `-dev` 软链**，返回做过的事（供调用方告警）。
///
/// 为什么必须（2026-11-21 libheif v14 实测）：Builder 用
/// `apt-get download <x>-dev` + `dpkg-deb -x` 解到私有前缀，但**运行时包**
/// （`libdav1d5` / `libx265-199` 之类）没有一起解 —— 于是 `-dev` 包里那条
/// `libdav1d.so -> libdav1d.so.5` 是悬空软链：
///
/// ```text
/// /usr/bin/ld: cannot find -ldav1d
/// ```
///
/// 而 `build/libheif.a` **已经成功编出来了**（静态库不链接），所以整条链路
/// 看起来"构建成功"，直到每条 harness 都链不上才发现。系统里其实装着
/// 同名运行库（`/lib/x86_64-linux-gnu/libdav1d.so.5`），把软链指过去即可。
///
/// 只动**悬空的 `lib*.so` 软链**，不碰普通文件、不碰能解析的软链。
pub fn repair_link_dirs(link_flags: &[String]) -> Vec<String> {
    let dirs: Vec<std::path::PathBuf> = SYSTEM_LIB_DIRS.iter().map(std::path::PathBuf::from).collect();
    repair_link_dirs_in(link_flags, &dirs)
}

/// `repair_link_dirs` 的可注入版本（测试用：不能依赖系统里恰好有某个库）。
pub fn repair_link_dirs_in(
    link_flags: &[String],
    system_dirs: &[std::path::PathBuf],
) -> Vec<String> {
    let mut out = Vec::new();
    for f in link_flags {
        let Some(dir) = f.strip_prefix("-L") else {
            continue;
        };
        if dir.is_empty() || !dir.starts_with('/') {
            continue;
        }
        out.extend(repair_dangling_dev_symlinks(std::path::Path::new(dir), system_dirs));
    }
    out
}

fn repair_dangling_dev_symlinks(
    dir: &std::path::Path,
    system_dirs: &[std::path::PathBuf],
) -> Vec<String> {
    let mut out = Vec::new();
    let Ok(rd) = std::fs::read_dir(dir) else {
        return out;
    };
    for e in rd.flatten() {
        let p = e.path();
        let Ok(md) = std::fs::symlink_metadata(&p) else {
            continue;
        };
        if !md.file_type().is_symlink() || p.exists() {
            continue;
        }
        let Some(name) = p.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        if !name.ends_with(".so") {
            continue;
        }
        let target = std::fs::read_link(&p)
            .ok()
            .and_then(|t| t.file_name().map(|s| s.to_string_lossy().into_owned()))
            .unwrap_or_default();
        let mut found: Option<std::path::PathBuf> = None;
        if !target.is_empty() {
            for d in system_dirs {
                let c = d.join(&target);
                if c.exists() {
                    found = Some(c);
                    break;
                }
            }
        }
        if found.is_none() {
            // 软链指向的版本名系统里没有（例如 `libwebpdemux.so -> libwebpdemux.so.2.0.9`
            // 而系统只有 `.so.2`）→ 按 `libX.so*` 前缀再找一次。
            let stem = name.trim_end_matches(".so");
            // **必须匹配 `<stem>.so.` 而不仅是 `<stem>`**（2026-11-21 评审 S6）：
            // `libfoo.so` 悬空时，`libfoobar.so.1` 以前也满足 `starts_with("libfoo")`，
            // 于是把 `-lfoo` 指到了 `libfoobar` —— 链接能过、运行期符号错位，
            // 比 `cannot find -lfoo` 难查一百倍。
            let want = format!("{stem}.so.");
            let mut best: Option<(Vec<u64>, std::path::PathBuf)> = None;
            for d in system_dirs {
                let Ok(rd2) = std::fs::read_dir(d) else {
                    continue;
                };
                for x in rd2.flatten().map(|e| e.path()) {
                    // 候选自身必须**能解析**：否则会把软链指向另一个悬空目标，
                    // 日志却报"已修复"（假成功），且每次调用都重写一遍（不幂等）。
                    if !x.exists() {
                        continue;
                    }
                    let Some(n) = x.file_name().and_then(|s| s.to_str()) else {
                        continue;
                    };
                    let Some(rest) = n.strip_prefix(&want) else {
                        continue;
                    };
                    // 版本按**数值**比较：`.so.10` 必须大于 `.so.2`（字符串序会反过来）。
                    let ver: Vec<u64> = rest
                        .split('.')
                        .filter_map(|p| p.parse::<u64>().ok())
                        .collect();
                    if ver.is_empty() {
                        continue;
                    }
                    match &best {
                        Some((bv, _)) if bv >= &ver => {}
                        _ => best = Some((ver, x)),
                    }
                }
            }
            if let Some((_, c)) = best {
                found = Some(c);
            }
        }
        match found {
            Some(t) => {
                #[cfg(unix)]
                {
                    let _ = std::fs::remove_file(&p);
                    if std::os::unix::fs::symlink(&t, &p).is_ok() {
                        out.push(format!("{name} → {}（原本悬空）", t.display()));
                    } else {
                        out.push(format!("{name} 悬空且重建软链失败（目标 {}）", t.display()));
                    }
                }
                #[cfg(not(unix))]
                {
                    out.push(format!("{name} 悬空（非 unix 平台不修复）"));
                }
            }
            None => out.push(format!(
                "{name} 悬空且系统里找不到 {}：链接会用不了这个依赖",
                if target.is_empty() { name } else { &target }
            )),
        }
    }
    out
}

/// 插桩证明：构建"成功"但没插桩是这套系统最贵的静默失败。
///
/// Rust 侧用 mtime 堵「编译返回 0 但没重建」；C 侧同一个失效模式更隐蔽——
/// 命令成功、库产出、但零插桩 → 覆盖率恒为 0 → 判饱和 → 停止派活。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstrumentationProof {
    /// `nm <lib> | grep __sanitizer_cov_trace_pc_guard` 的计数，必须 > 0
    pub cov_symbols_in_lib: u64,
    /// `nm <binary> | grep __asan_init` 的计数，必须 > 0
    pub asan_symbols_in_binary: u64,
    /// `llvm-cov export` 里 `data` 的条目数，必须 >= 1
    pub coverage_units: u64,
}

/// 插桩证明不成立的原因。每一条都对应一个确定的排查方向。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProofFailure {
    /// 库没被插桩：`-fsanitize=fuzzer-no-link` 没进所有 TU
    LibNotInstrumented,
    /// 二进制没链 ASan：链接时漏了 `-fsanitize=address`
    BinaryNotSanitized,
    /// 覆盖数据为空：插桩构建与 fuzz 构建不同源，或 profdata 没合并上
    NoCoverageData,
}

impl ProofFailure {
    pub fn message(self) -> &'static str {
        match self {
            ProofFailure::LibNotInstrumented => {
                "库没有插桩符号（__sanitizer_cov_trace_pc_guard）；\
                 -fsanitize=fuzzer-no-link 必须进所有翻译单元，不能只插 harness"
            }
            ProofFailure::BinaryNotSanitized => {
                "二进制没有 ASan 符号（__asan_init）；链接时漏了 -fsanitize=address"
            }
            ProofFailure::NoCoverageData => {
                "覆盖率数据为空；插桩构建与 fuzz 构建必须同源，且 profdata 要合并"
            }
        }
    }
}

impl InstrumentationProof {
    /// 三条判据全过才算「真的插桩了」。
    pub fn verify(&self) -> Result<(), ProofFailure> {
        if self.cov_symbols_in_lib == 0 {
            return Err(ProofFailure::LibNotInstrumented);
        }
        if self.asan_symbols_in_binary == 0 {
            return Err(ProofFailure::BinaryNotSanitized);
        }
        if self.coverage_units == 0 {
            return Err(ProofFailure::NoCoverageData);
        }
        Ok(())
    }

    pub fn is_proven(&self) -> bool {
        self.verify().is_ok()
    }
}

#[cfg(test)]
mod tests {
    /// 结构回归：**任何链接行都必须用 `rpath_args`**。
    ///
    /// 2026-11-21 实测踩了两次同一个坑：
    /// ① 先给 `BuildFacts::link_args()` 加 rpath → harness 好了
    /// ② 但覆盖率的链接行在 `coverage_c.rs` 里自己拼 `link_flags`
    ///    → `fuzz_cov_XXXX` 仍 `exit=127` → profraw 0 个 → 覆盖率永远 null
    ///
    /// 这条测试读源码，断言所有 `link_flags` 的消费点都经过 `rpath_args`，
    /// 而不是各自 `join(" ")`。加新链接行时它会立刻红。
    /// 回归：`-L` 目录里悬空的 `lib*.so` 软链必须被指到系统运行库。
    ///
    /// 2026-11-21 v14：`-dev` deb 解进私有前缀、运行时包没解，
    /// `libdav1d.so -> libdav1d.so.5` 悬空 → 每条 harness 都 `cannot find -ldav1d`。
    #[test]
    fn repair_link_dirs_fixes_dangling_dev_symlinks() {
        let base = std::env::temp_dir().join(format!("fflnk{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let prefix = base.join("prefix");
        let sysdir = base.join("sys");
        std::fs::create_dir_all(&prefix).unwrap();
        std::fs::create_dir_all(&sysdir).unwrap();
        std::fs::write(sysdir.join("libfoo.so.1"), b"x").unwrap();
        std::fs::write(sysdir.join("libbar.so.2.0.9"), b"x").unwrap();
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink("libfoo.so.1", prefix.join("libfoo.so")).unwrap();
            // 版本名对不上、只能按前缀找的情况
            std::os::unix::fs::symlink("libbar.so.9.9.9", prefix.join("libbar.so")).unwrap();
            let flags = vec![format!("-L{}", prefix.display())];
            let dirs = vec![sysdir.clone()];
            let acts = repair_link_dirs_in(&flags, &dirs);
            assert_eq!(acts.len(), 2, "{acts:?}");
            assert!(prefix.join("libfoo.so").exists(), "libfoo.so 必须能解析");
            assert!(prefix.join("libbar.so").exists(), "libbar.so 必须能解析");
            assert!(repair_link_dirs_in(&flags, &dirs).is_empty(), "必须幂等");
        }
        let _ = std::fs::remove_dir_all(&base);
    }

    /// 回归（2026-11-21 评审 S6）：`libfoo.so` 悬空时**不得**指到 `libfoobar.so.1`，
    /// 且版本必须按数值取最大（`.so.10` > `.so.2`）。
    #[test]
    fn link_dir_repair_does_not_cross_match_library_names() {
        let base = std::env::temp_dir().join(format!("fflnk2-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let prefix = base.join("prefix");
        let sysdir = base.join("sys");
        std::fs::create_dir_all(&prefix).unwrap();
        std::fs::create_dir_all(&sysdir).unwrap();
        // 系统里只有 libfoobar，没有 libfoo
        std::fs::write(sysdir.join("libfoobar.so.1"), b"x").unwrap();
        std::fs::write(sysdir.join("libbaz.so.2"), b"x").unwrap();
        std::fs::write(sysdir.join("libbaz.so.10"), b"x").unwrap();
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink("libfoo.so.1", prefix.join("libfoo.so")).unwrap();
            std::os::unix::fs::symlink("libbaz.so.1", prefix.join("libbaz.so")).unwrap();
            let flags = vec![format!("-L{}", prefix.display())];
            let dirs = vec![sysdir.clone()];
            let acts = repair_link_dirs_in(&flags, &dirs);
            // libfoo 必须报"找不到"，绝不能被 libfoobar 顶替
            assert!(
                !prefix.join("libfoo.so").exists()
                    || std::fs::read_link(prefix.join("libfoo.so"))
                        .map(|t| !t.to_string_lossy().contains("foobar"))
                        .unwrap_or(true),
                "libfoo.so 被错误地指到了 libfoobar：{acts:?}"
            );
            assert!(acts.iter().any(|a| a.contains("libfoo")), "必须报告 libfoo 无法修复：{acts:?}");
            // libbaz 必须指到版本号最大的 .so.10
            let t = std::fs::read_link(prefix.join("libbaz.so")).unwrap();
            assert!(
                t.to_string_lossy().ends_with("libbaz.so.10"),
                "必须按数值取最大版本，实际 {}",
                t.display()
            );
        }
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn every_link_line_must_use_rpath_args() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        let cov = root
            .parent()
            .unwrap()
            .join("ff-cli/src/coverage_c.rs");
        let src = std::fs::read_to_string(&cov).expect("读 coverage_c.rs");
        // 不允许出现裸的 link_flags.join(" ") —— 那会丢掉 rpath
        assert!(
            !src.contains("let links = link_flags.join(\" \");"),
            "coverage_c.rs 里有裸的 `link_flags.join(\" \")`：\
             必须改成先过 rpath_args（否则 fuzz_cov 会 exit=127，覆盖率永远 null）"
        );
        // 必须真的调用 rpath_args
        assert!(
            src.contains("rpath_args"),
            "coverage_c.rs 的链接行没有用 rpath_args"
        );
    }

    /// 回归：**必须从 `-L<dir>` 派生 `-Wl,-rpath,<dir>`**。
    ///
    /// 2026-11-21 v12 白跑的直接原因：
    /// Builder 用 `apt-get download` + `dpkg-deb -x` 把依赖装到本地前缀，
    /// `facts.json` 里有 `-L<build>/deps/usr/lib/x86_64-linux-gnu`
    /// → **链接期找得到**（链接成功）
    /// → 但运行时动态链接器**不看 `-L`**，只看 rpath / LD_LIBRARY_PATH
    /// → `libde265.so.0 => not found` → 每个 harness `exit=127`
    /// → 4 个槽 smoke 全灭 → no_campaign → 5 次 R1 重试、5.53M token、0 产出。
    #[test]
    fn rpath_derived_from_link_dir() {
        let mut f = BuildFacts::default();
        f.link_flags = vec![
            "-L/home/x/build/deps/usr/lib/x86_64-linux-gnu".to_string(),
            "-lde265".to_string(),
            "-lm".to_string(),
            "-Lrelative/ignored".to_string(), // 相对路径不派生（不可靠）
        ];
        let args = f.link_args();
        let rpath = "-Wl,-rpath,/home/x/build/deps/usr/lib/x86_64-linux-gnu";
        assert!(
            args.iter().any(|a| a == rpath),
            "必须派生 rpath（否则 harness exit=127）：{args:?}"
        );
        // 相对 -L 仍保留在 link_flags 里（那是原样的），只是**不派生 rpath**
        assert!(
            !args.iter().any(|a| a.contains("rpath") && a.contains("relative")),
            "相对 -L 不派生 rpath：{args:?}"
        );
        // 没 -L 时不应凭空造 rpath
        let mut f2 = BuildFacts::default();
        f2.link_flags = vec!["-lm".to_string()];
        assert!(
            !f2.link_args().iter().any(|a| a.contains("rpath")),
            "无 -L 时不该有 rpath"
        );
    }

    use super::*;

    fn facts() -> BuildFacts {
        BuildFacts {
            libs: vec![PathBuf::from("/b/libfoo.a")],
            include_dirs: vec![PathBuf::from("/b/include")],
            defines: vec![
                ("FOO".into(), "1".into()),
                ("BAR".into(), String::new()),
            ],
            c_std: Some("c11".into()),
            link_flags: vec!["-lz".into(), "-lm".into()],
            compiler: Some(PathBuf::from("/usr/bin/clang")),
            manifest_sha256: "abc".into(),
        }
    }

    #[test]
    fn renders_define_forms() {
        let d = facts().render_defines();
        assert_eq!(d, vec!["-DFOO=1", "-DBAR"]);
    }

    #[test]
    fn compile_args_order_is_include_then_define_then_std() {
        let args = facts().compile_args();
        assert_eq!(
            args,
            vec!["-I/b/include", "-DFOO=1", "-DBAR", "-std=c11"]
        );
    }

    #[test]
    fn link_args_put_libs_last() {
        let args = facts().link_args();
        // 不变量：**归档必须最后**（链接器按顺序解析，库放在前面会漏符号）
        assert_eq!(
            args.last().map(|s| s.as_str()),
            Some("/b/libfoo.a"),
            "归档必须是最后一个参数：{args:?}"
        );
        // facts 自带的 flag 必须在
        assert!(args.contains(&"-lz".to_string()), "{args:?}");
        assert!(args.contains(&"-lm".to_string()), "{args:?}");
        // **必须补齐常见系统库**（2026-11-20 实测）：facts.json 的 link_flags
        // 常常只有 -ldl/-lpthread/-lm/-lstdc++，而库里的 compression_zlib.cc
        // 引用 deflate/inflate → 不补 -lz 每个 harness 链接都失败。
        for must in ["-lz", "-ldl", "-lpthread", "-lm", "-lstdc++"] {
            assert!(
                args.contains(&must.to_string()),
                "缺 {must}（harness 链接会失败）：{args:?}"
            );
        }
        // 不重复
        let mut sorted = args.clone();
        sorted.sort();
        sorted.dedup();
        assert_eq!(sorted.len(), args.len(), "不应有重复 flag：{args:?}");
    }

    #[test]
    fn empty_facts_cannot_compile() {
        let f = BuildFacts::default();
        assert!(!f.has_libs());
        assert!(!f.can_compile_harness());
    }

    #[test]
    fn facts_with_lib_but_no_compiler_cannot_compile() {
        let mut f = facts();
        f.compiler = None;
        assert!(!f.can_compile_harness(), "缺编译器编不出来");
    }

    #[test]
    fn proof_requires_all_three_signals() {
        let ok = InstrumentationProof {
            cov_symbols_in_lib: 1,
            asan_symbols_in_binary: 1,
            coverage_units: 1,
        };
        assert!(ok.is_proven());

        let no_cov = InstrumentationProof {
            cov_symbols_in_lib: 0,
            ..ok.clone()
        };
        assert_eq!(no_cov.verify(), Err(ProofFailure::LibNotInstrumented));

        let no_asan = InstrumentationProof {
            asan_symbols_in_binary: 0,
            ..ok.clone()
        };
        assert_eq!(no_asan.verify(), Err(ProofFailure::BinaryNotSanitized));

        let no_data = InstrumentationProof {
            coverage_units: 0,
            ..ok
        };
        assert_eq!(no_data.verify(), Err(ProofFailure::NoCoverageData));
    }

    #[test]
    fn failure_messages_name_the_actual_culprit() {
        assert!(ProofFailure::LibNotInstrumented
            .message()
            .contains("fuzzer-no-link"));
        assert!(ProofFailure::BinaryNotSanitized
            .message()
            .contains("-fsanitize=address"));
    }
}
