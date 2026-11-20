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
    pub fn link_args(&self) -> Vec<String> {
        let mut v = self.link_flags.clone();
        // **补齐常见系统库**（2026-11-20 实测）：
        // `facts.json` 由 build.sh（LLM 写的）产出，`link_flags` 常常只列
        // `-ldl -lpthread -lm -lstdc++`，而库里的 TU 可能引用 zlib：
        //   `libheif.a(compression_zlib.cc.o)` → undefined reference to
        //   `deflate` / `deflateInit2_` / `inflate` / `inflateEnd` …
        // → **每个 harness 链接都失败**，而这是 LLM 无法预知的。
        //
        // 这些库对绝大多数 C/C++ 目标是常见依赖，且**没用到时链接器会忽略**
        // （-lz 存在与否不影响不含 zlib 符号的目标），所以统一补齐是安全的。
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
