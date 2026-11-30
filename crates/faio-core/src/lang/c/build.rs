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
    /// `-std=`，例如 `c11` / `c++17`
    pub c_std: Option<String>,
    /// 目标是不是 **C++**：决定 harness 翻译单元的扩展名（`.cpp` vs `.c`）、
    /// 驱动（`clang++` vs `clang`）与 `-std=` 的取值。
    ///
    /// `None` = build.sh 没声明，由调用方按 `c_std` 与源树推断
    /// （见 `faio_agents::lang::c::tool::target_is_cxx`）。
    /// **2026-11-29 cpp-httplib R1**：四种 harness 全被当 C 编译
    /// （`static_assert` 语法错、`csignal` 缺失），`k_admitted=0`，440 万 token 零产出。
    #[serde(default)]
    pub cxx: Option<bool>,
    /// 额外的链接参数（`-lz`、`-lm`、`-pthread` …）
    pub link_flags: Vec<String>,
    /// 实际使用的编译器（`clang` 的绝对路径最好，防 PATH 漂移）
    pub compiler: Option<PathBuf>,
    /// 构建输入的指纹：源码树 + 构建脚本。用来判「这份事实是否还新鲜」。
    pub manifest_sha256: String,
    /// **纯头文件库**（CMake INTERFACE target / 没有可编译的库源码）。
    ///
    /// `Some(true)` 时：H1 符号门**不适用**（头文件模板会内联进 harness TU，
    /// 归档里不会留下被 harness 引用的符号），改由深度探针判定是否触及目标代码。
    /// 2026-11-30 yalantinglibs 实测：archive 只有 19 个 async_simple 符号，
    /// 4 路 harness 全部被判 `no_reachable_symbol`，8 个子 agent 各烧 20 epoch。
    #[serde(default)]
    pub header_only: Option<bool>,
    /// `-L` 前缀的**来源**（2026-11-29 第二轮复审：可信来源必须可审计）。
    ///
    /// 由 `derive_facts_from_build_system` 从 `CMakeCache.txt` 填入：
    /// 哪个变量（`OPENSSL_SSL_LIBRARY`）、哪个文件（含 sha256）导出了这个目录。
    /// 投毒（Builder 改 cache 指向自己的目录）事后必须可见，否则证据链在这一环是断的。
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub link_prefix_sources: Vec<LinkPrefixSource>,
}

/// `-L` 目录的来源记录（见 `BuildFacts::link_prefix_sources`）。
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct LinkPrefixSource {
    /// 被加到 `-L` 的目录。
    pub dir: String,
    /// 触发它的 CMakeCache 变量名（如 `OPENSSL_SSL_LIBRARY`）。
    pub key: String,
    /// 该变量指向的文件（通常是 `libfoo.so`）。
    pub file: String,
    /// 该文件的 sha256（空串 = 读不到）。
    #[serde(default)]
    pub file_sha256: String,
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
        // **静态库必须排在 `-lXXX` 之前**（2026-11-21 评审 P3）：链接器按出现顺序
        // 解析未定义符号，`-lz 某 C/C++ 媒体库.a` 里 某 C/C++ 媒体库.a 引用 zlib 的符号永远解不开
        // （harness 恰好没拉到那些对象时不暴露，属潜在故障）。
        let mut v: Vec<String> = self.libs.iter().map(|p| p.display().to_string()).collect();
        // **唯一渲染路径**：rpath 与系统库补齐都在 `complete_link_flags` 里，
        // harness 与覆盖率共用（覆盖率自己拼 link_flags 时只加了 rpath、没补系统库）。
        v.extend(complete_link_flags(&self.link_flags));
        // **补齐常见系统库**（2026-11-20 实测）：
        // `facts.json` 由 build.sh（LLM 写的）产出，`link_flags` 常常只列
        // `-ldl -lpthread -lm -lstdc++`，而库里的 TU 可能引用 zlib：
        //   `某 C/C++ 媒体库.a(compression_zlib.cc.o)` → undefined reference to
        //   `deflate` / `deflateInit2_` / `inflate` / `inflateEnd` …
        // → **每个 harness 链接都失败**，而这是 LLM 无法预知的。
        //
        // 这些库对绝大多数 C/C++ 目标是常见依赖，且**没用到时链接器会忽略**
        // （-lz 存在与否不影响不含 zlib 符号的目标），所以统一补齐是安全的。
        // 悬空 `.so` 软链的修复**不在**这里做（2026-11-21 评审：`link_args()` 是
        // 纯渲染 getter，塞文件系统副作用会让测试/报告/dry-run 都去改磁盘）。
        // 由调用方在链接前显式调用 `faio_agents::lang::c::build_heal::repair_link_dirs`。
        v
    }

}

/// 把 rpath（从 `-L` 派生）与常见系统库补齐到链接参数。
///
/// **harness 链接与覆盖率链接都必须走这里**：两边各自拼过 `link_flags`，
/// 结果覆盖率的 `fuzz_cov_*` 缺 `-lz` 之类，症状是 `undefined reference to deflate`
/// —— 只有恰好没碰到外部库的 harness 能链上（2026-11-14 实测踩过）。
pub fn complete_link_flags(link_flags: &[String]) -> Vec<String> {
    let mut v = link_flags.to_vec();
    for rp in rpath_args(link_flags) {
        if !v.iter().any(|x| x == &rp) {
            v.push(rp);
        }
    }
    // 这些库对绝大多数 C/C++ 目标是常见依赖，**没用到时链接器会忽略**。
    for l in ["-lz", "-ldl", "-lpthread", "-lm", "-lstdc++"] {
        if !v.iter().any(|x| x == l) {
            v.push(l.to_string());
        }
    }
    v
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
    #[test]
    fn header_only_defaults_to_none_and_parses() {
        let with: BuildFacts = serde_json::from_str(
            r#"{"libs":[],"include_dirs":[],"defines":[],"c_std":null,"cxx":null,"link_flags":[],"compiler":null,"manifest_sha256":"x","header_only":true}"#,
        )
        .expect("parse");
        assert_eq!(with.header_only, Some(true));
        let without: BuildFacts = serde_json::from_str(
            r#"{"libs":[],"include_dirs":[],"defines":[],"c_std":null,"cxx":null,"link_flags":[],"compiler":null,"manifest_sha256":"x"}"#,
        )
        .expect("parse");
        assert_eq!(without.header_only, None);
    }

    /// 回归：链接参数渲染只有一条路径（rpath + 系统库补齐）。
    #[test]
    fn complete_link_flags_adds_rpath_and_system_libs() {
        let flags = vec!["-L/tmp/prefix".to_string(), "-lfoo".to_string()];
        let got = complete_link_flags(&flags);
        assert!(got.contains(&"-Wl,-rpath,/tmp/prefix".to_string()), "{got:?}");
        for l in ["-lz", "-ldl", "-lpthread", "-lm", "-lstdc++"] {
            assert!(got.contains(&l.to_string()), "缺 {l}: {got:?}");
        }
        // 幂等：再跑一遍不重复加
        let twice = complete_link_flags(&got);
        assert_eq!(got.len(), twice.len(), "{twice:?}");
    }

    #[test]
    fn every_link_line_must_use_rpath_args() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        let cov = root
            .parent()
            .unwrap()
            .join("faio-cli/src/lang/c/coverage.rs");
        let src = std::fs::read_to_string(&cov).expect("读 coverage_c.rs");
        // 不允许出现裸的 link_flags.join(" ") —— 那会丢掉 rpath
        assert!(
            !src.contains("let links = link_flags.join(\" \");"),
            "coverage_c.rs 里有裸的 `link_flags.join(\" \")`：\
             必须改成先过 rpath_args（否则 fuzz_cov 会 exit=127，覆盖率永远 null）"
        );
        // 必须真的走共享渲染（`complete_link_flags` 内部含 rpath + 系统库补齐）。
        // 2026-11-21 评审之后覆盖率改走 `complete_link_flags`，比单用 rpath_args 更严：
        // 它连 "-lz 之类系统库" 也补上（覆盖率链接行以前缺这些 → undefined reference to deflate）。
        assert!(
            src.contains("complete_link_flags("),
            "coverage_c.rs 的链接行没有走 complete_link_flags（rpath/系统库都会丢）"
        );
        assert!(
            !src.contains("rpath_args("),
            "coverage_c.rs 不该再自己拼 rpath —— 统一走 complete_link_flags"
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
            cxx: None,
            link_flags: vec!["-lz".into(), "-lm".into()],
            compiler: Some(PathBuf::from("/usr/bin/clang")),
            manifest_sha256: "abc".into(),
            ..Default::default()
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
    fn link_args_put_libs_before_library_flags() {
        let args = facts().link_args();
        // 不变量：**归档必须在 `-lXXX` 之前**（2026-11-21 评审 P3）。
        // 链接器按出现顺序解析未定义符号：`-lz 某 C/C++ 媒体库.a` 里 某 C/C++ 媒体库.a 引用 zlib 的
        // 符号永远解不开。原来断言"归档最后"是错的，只是因为 harness 恰好没拉到
        // 那些对象才没暴露。
        let lib_pos = args.iter().position(|a| a == "/b/libfoo.a").expect("归档必须在");
        let l_pos = args
            .iter()
            .position(|a| a.starts_with("-l"))
            .expect("必须有 -lXXX");
        assert!(lib_pos < l_pos, "归档必须在 -lXXX 之前：{args:?}");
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

/// 从 compile database 文本里抽出全部 TU 用到的 `-D` 宏（并集，按名去重）。
///
/// 为什么必须有（2026-11-24 验收复核，安全线实测）：库的 394 个 TU 全部带
/// `-DNDEBUG` 等宏，而 `facts.json` 的 `defines` 只有 Builder 抄进去的一个。
/// 目标自己的 `setup.h` 里 `gf_assert` 在有/无 `NDEBUG` 时展开成**两份不同代码**
/// （空 vs `assert()`→SIGABRT）——harness TU 和库 TU 因此不是同一个程序，
/// 崩溃判定与 triage 分类都会被污染。
///
/// 通用规则：并集来自目标自己的构建记录，不含任何库名；条目可以是
/// `arguments` 数组或 `command` 字符串（两种 compile database 形态都合法）。
/// 同名不同值时取**第一次出现**的值（确定性；病态输入不猜多数）。
pub fn defines_from_compile_db(text: &str) -> Vec<(String, String)> {
    let Ok(entries) = serde_json::from_str::<Vec<serde_json::Value>>(text) else {
        return Vec::new();
    };
    let mut out: Vec<(String, String)> = Vec::new();
    let mut seen: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    let mut take = |tok: &str, out: &mut Vec<(String, String)>, seen: &mut std::collections::BTreeSet<String>| {
        let Some(d) = tok.strip_prefix("-D") else { return };
        if d.is_empty() {
            return;
        }
        let (name, value) = match d.split_once('=') {
            Some((n, v)) => (n.to_string(), v.to_string()),
            None => (d.to_string(), String::new()),
        };
        if name.is_empty() {
            return; // 裸 `-D` / `-D=1`：没有宏名，不进并集
        }
        if seen.insert(name.clone()) {
            out.push((name, value));
        }
    };
    for e in &entries {
        if let Some(args) = e.get("arguments").and_then(|a| a.as_array()) {
            for a in args {
                if let Some(s) = a.as_str() {
                    take(s, &mut out, &mut seen);
                }
            }
        } else if let Some(cmd) = e.get("command").and_then(|c| c.as_str()) {
            for tok in cmd.split_whitespace() {
                take(tok, &mut out, &mut seen);
            }
        }
    }
    out.sort();
    out
}

#[cfg(test)]
mod defines_from_compile_db_tests {
    use super::*;

    /// 2026-11-24 回归：库 TU 的 -D 并集必须全部可抽出（arguments 与 command 两种形态）。
    #[test]
    fn unions_defines_from_both_entry_shapes() {
        let db = r#"[
            {"arguments": ["clang", "-DPIC", "-DNDEBUG", "-DFOO=1", "-c", "a.c"]},
            {"command": "clang -DNDEBUG -DBAR -c b.c"}
        ]"#;
        let d = defines_from_compile_db(db);
        assert!(d.contains(&("PIC".to_string(), String::new())), "{d:?}");
        assert!(d.contains(&("NDEBUG".to_string(), String::new())), "{d:?}");
        assert!(d.contains(&("FOO".to_string(), "1".to_string())), "{d:?}");
        assert!(d.contains(&("BAR".to_string(), String::new())), "{d:?}");
        // NDEBUG 出现两次，只留一份
        assert_eq!(d.iter().filter(|(n, _)| n == "NDEBUG").count(), 1);
    }

    #[test]
    fn malformed_or_empty_db_yields_nothing() {
        assert!(defines_from_compile_db("not json").is_empty());
        assert!(defines_from_compile_db("[]").is_empty());
        // 裸 "-D" 与空名不进结果
        assert!(defines_from_compile_db(r#"[{"arguments":["clang","-D","-D=1","x.c"]}]"#).is_empty());
    }

    #[test]
    fn same_name_keeps_first_value_deterministically() {
        let db = r#"[
            {"arguments": ["clang", "-DX=1", "a.c"]},
            {"arguments": ["clang", "-DX=2", "b.c"]}
        ]"#;
        let d = defines_from_compile_db(db);
        assert_eq!(d, vec![("X".to_string(), "1".to_string())]);
    }
}
