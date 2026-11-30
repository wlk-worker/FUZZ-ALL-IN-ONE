//! 六级覆盖模型：project / module / file / api / function / branch。
//!
//! 数据源是 `llvm-cov export -format=text` 的 JSON（**必须**带
//! `RUSTFLAGS=-Zcoverage-options=branch` 才有 branch 记录；否则 branch 计数为 0，
//! 这时本模块会明确报"没有 branch 数据"，而不是把 0 当成"全未覆盖"）。
//!
//! 归属过滤：只统计 `crate_marker`（例如 `/targets/arrayvec/src/`）下的函数，
//! 避免把依赖 crate 与 harness 自身算进去。
//!
//! 分级定义：
//! - **project**：整个 crate 的 branch/function 总量；
//! - **module**：按 `src/` 下的相对目录聚合；
//! - **file**：按文件聚合；
//! - **function**：按函数聚合；
//! - **api**：只保留调用方给出的"公开 API 名集合"命中的函数（集合来自源码扫描）；
//! - **branch**：单个未覆盖分支（file:line:col）+ 它所属的函数。

use faio_core::error::FaioError;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;

/// 一个函数的覆盖情况。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FunctionCov {
    pub name: String,
    pub file: String,
    pub line: u32,
    pub count: u64,
    pub lines_total: u32,
    pub lines_covered: u32,
    pub branches_total: u32,
    pub branches_covered: u32,
    /// 还有"至少一个方向没走到"的分支数（方向口径的 gap）。
    /// 与 `branches_total - branches_covered`（区域口径）不是一回事：
    /// 只走了 false 的区域算"区域已覆盖"，但**方向仍是 gap**。
    #[serde(default)]
    pub branches_untaken: u32,
}

/// 一个分支区域的覆盖情况。
///
/// **口径**（2026-11-21 评审 P1，必须写清否则报告会误导）：
/// - `count` = 两个方向里较大的执行次数 = 这个**区域**有没有被执行到（region 触达）。
/// - `true_count` / `false_count` = 两个方向各自的执行次数，**方向信息不能丢**：
///   `true=0,false=5` 的区域是"走到了但 true 分支从未执行"，那正是最可能藏 bug 的方向。
/// - 因此"gap"的判定用 `has_untaken_direction()`（任一方向为 0 = 有洞），
///   比只看 `count == 0` 更保守 —— 本项目硬约束是宁可多报 gap，也不能漏。
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct BranchCov {
    pub function: String,
    pub file: String,
    pub line: u32,
    pub col: u32,
    /// 区域执行次数（两个方向取最大）
    pub count: u64,
    /// true 方向的执行次数（旧 profile.json 没有这个字段，serde 默认 0）
    #[serde(default)]
    pub true_count: u64,
    /// false 方向的执行次数
    #[serde(default)]
    pub false_count: u64,
}

impl BranchCov {
    /// 任一方向没走到，就算"有未覆盖的方向"（gap 判定用它，比 count==0 保守）。
    pub fn has_untaken_direction(&self) -> bool {
        self.true_count == 0 || self.false_count == 0
    }
}

/// 一个聚合层级的一行。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LevelEntry {
    pub key: String,
    pub branches_total: u32,
    pub branches_covered: u32,
    pub functions: u32,
    /// 区域口径的未覆盖数（`total - covered`）
    pub uncovered: u32,
    /// 方向口径：还有方向没走到的分支数（>= uncovered）
    #[serde(default)]
    pub untaken: u32,
}

impl LevelEntry {
    pub fn percent(&self) -> f32 {
        if self.branches_total == 0 {
            0.0
        } else {
            self.branches_covered as f32 * 100.0 / self.branches_total as f32
        }
    }
}

/// 未覆盖分支的聚合块（同一个函数里的一块）。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BranchBlocker {
    pub function: String,
    pub file: String,
    pub first_line: u32,
    pub uncovered: u32,
}

/// 整个 crate 的覆盖档案。
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct CoverageProfile {
    pub crate_marker: String,
    pub functions: Vec<FunctionCov>,
    pub branches: Vec<BranchCov>,
    /// 分支身份的量纲：`json_v1` = (file, line, col)，`lcov_v1` = (file, line, block)。
    ///
    /// 2026-11-25：vim 上 JSON 导出峰值 15.2 GB 被 OOM，改用 lcov（140 MB / 0.6 s）。
    /// 两种键**形状相同、语义不同**，必须带戳，禁止静默求交集。
    #[serde(default)]
    pub key_kind: String,
}

impl CoverageProfile {
    pub fn branch_totals(&self) -> (u32, u32) {
        let total = self.branches.len() as u32;
        let covered = self.branches.iter().filter(|b| b.count > 0).count() as u32;
        (total, covered)
    }

    pub fn function_totals(&self) -> (u32, u32) {
        let total = self.functions.len() as u32;
        let covered = self.functions.iter().filter(|f| f.count > 0).count() as u32;
        (total, covered)
    }

    /// module 级：按文件相对 `src/` 的目录。
    pub fn by_module(&self) -> Vec<LevelEntry> {
        let mut map: BTreeMap<String, LevelEntry> = BTreeMap::new();
        for f in &self.functions {
            let key = module_of(&f.file);
            let e = map.entry(key.clone()).or_insert(LevelEntry {
                key,
                branches_total: 0,
                branches_covered: 0,
                functions: 0,
                uncovered: 0,
                untaken: 0,
            });
            e.functions += 1;
            e.branches_total += f.branches_total;
            e.branches_covered += f.branches_covered;
            e.uncovered += f.branches_total - f.branches_covered;
            e.untaken += f.branches_untaken;
        }
        sorted(map)
    }

    /// file 级。
    pub fn by_file(&self) -> Vec<LevelEntry> {
        let mut map: BTreeMap<String, LevelEntry> = BTreeMap::new();
        for f in &self.functions {
            let key = file_label(&f.file);
            let e = map.entry(key.clone()).or_insert(LevelEntry {
                key,
                branches_total: 0,
                branches_covered: 0,
                functions: 0,
                uncovered: 0,
                untaken: 0,
            });
            e.functions += 1;
            e.branches_total += f.branches_total;
            e.branches_covered += f.branches_covered;
            e.uncovered += f.branches_total - f.branches_covered;
            e.untaken += f.branches_untaken;
        }
        sorted(map)
    }

    /// function 级。
    pub fn by_function(&self) -> Vec<LevelEntry> {
        self.functions
            .iter()
            .map(|f| LevelEntry {
                key: f.name.clone(),
                branches_total: f.branches_total,
                branches_covered: f.branches_covered,
                functions: 1,
                uncovered: f.branches_total - f.branches_covered,
                untaken: f.branches_untaken,
            })
            .collect::<Vec<_>>()
            .tap_sort()
    }

    /// api 级：只保留 `pub_apis` 命中的函数（按末段名匹配）。
    pub fn by_api(&self, pub_apis: &[String]) -> Vec<LevelEntry> {
        let mut out = Vec::new();
        for f in &self.functions {
            let short = short_name(&f.name);
            if pub_apis.iter().any(|p| p == &short) {
                out.push(LevelEntry {
                    key: f.name.clone(),
                    branches_total: f.branches_total,
                    branches_covered: f.branches_covered,
                    functions: 1,
                    uncovered: f.branches_total - f.branches_covered,
                    untaken: f.branches_untaken,
                });
            }
        }
        out.tap_sort()
    }

    /// branch 级：按"函数内未覆盖分支"聚合，未覆盖多的在前。
    pub fn blockers(&self, limit: usize) -> Vec<BranchBlocker> {
        let mut map: BTreeMap<(String, String), BranchBlocker> = BTreeMap::new();
        // gap = 任一方向没走到（比 `count == 0` 保守：只走 false 的区域也算有洞）
        for b in self.branches.iter().filter(|b| b.has_untaken_direction()) {
            let key = (b.function.clone(), b.file.clone());
            let e = map.entry(key).or_insert(BranchBlocker {
                function: b.function.clone(),
                file: b.file.clone(),
                first_line: b.line,
                uncovered: 0,
            });
            e.uncovered += 1;
            if b.line < e.first_line {
                e.first_line = b.line;
            }
        }
        let mut v: Vec<BranchBlocker> = map.into_values().collect();
        v.sort_by(|a, b| b.uncovered.cmp(&a.uncovered).then(a.function.cmp(&b.function)));
        v.truncate(limit);
        v
    }

    /// 给 LLM 的六级摘要（紧凑，避免把源码/JSON 塞进上下文）。
    pub fn digest_md(&self, pub_apis: &[String], max_rows: usize) -> String {
        let (bt, bc) = self.branch_totals();
        let (ft, fc) = self.function_totals();
        let mut s = String::from("# 六级覆盖摘要\n\n");
        s.push_str(&format!(
            "## project\n- branch {bc}/{bt} ({:.1}%)\n- function {fc}/{ft}\n\n",
            pct(bc, bt)
        ));

        s.push_str("## module\n");
        for e in self.by_module().iter().take(max_rows) {
            s.push_str(&format!(
                "- `{}`: branch {}/{} ({:.1}%), 未覆盖 {}\n",
                e.key,
                e.branches_covered,
                e.branches_total,
                e.percent(),
                e.uncovered
            ));
        }

        s.push_str("\n## file\n");
        for e in self.by_file().iter().take(max_rows) {
            s.push_str(&format!(
                "- `{}`: branch {}/{}，未覆盖 {}\n",
                e.key, e.branches_covered, e.branches_total, e.uncovered
            ));
        }

        s.push_str("\n## api（只列源码里确认是 pub 的函数）\n");
        let apis = self.by_api(pub_apis);
        if apis.is_empty() {
            s.push_str("- （没有命中：pub 名单与覆盖函数名对不上，检查扫描规则）\n");
        }
        for e in apis.iter().take(max_rows) {
            s.push_str(&format!(
                "- `{}`: branch {}/{}，未走方向 {}\n",
                short_name(&e.key),
                e.branches_covered,
                e.branches_total,
                e.untaken
            ));
        }

        s.push_str("\n## function（未覆盖分支最多；`未走方向` 是方向口径的 gap；附可见性/杠杆）\n");
        for e in self.by_function().iter().take(max_rows) {
            if e.uncovered == 0 && e.untaken == 0 {
                continue;
            }
            // **必须两个数都给**（2026-11-21 评审 P2）：只给区域口径会把"区域走到了
            // 但某个方向从未执行"藏起来，而那正是最可能藏 bug 的方向。
            //
            // 2026-11-22 架构审计：再加两个标签，让"该用什么动作打"直接可读 ——
            //   visibility=公开 → 可以从 harness 里直接调用（杠杆 ApiCall）
            //   visibility=内部 → 只能靠数据文法把它逼出来（杠杆 FuzzInput）
            // 之前这两个信息完全没有，Coverage agent 把内部函数当 API 派给 Harness，
            // 每一路都必然 site_hits=0。
            let short = short_name(&e.key);
            let public = pub_apis.iter().any(|p| p == &short || p == &e.key);
            let (vis, lever) = if public {
                ("公开", "ApiCall")
            } else {
                ("内部", "FuzzInput")
            };
            s.push_str(&format!(
                "- `{}`: 未覆盖分支 {}，未走方向 {}，visibility={}，lever={}\n",
                short, e.uncovered, e.untaken, vis, lever
            ));
        }

        s.push_str("\n## branch blockers（未覆盖分支按函数聚合，前 N；附可见性/杠杆）\n");
        for b in self.blockers(max_rows) {
            let short = short_name(&b.function);
            let public = pub_apis.iter().any(|p| p == &short || p == &b.function);
            let (vis, lever) = if public {
                ("公开", "ApiCall")
            } else {
                ("内部", "FuzzInput")
            };
            s.push_str(&format!(
                "- `{}` @ {}:{} 未覆盖 {} 个分支，visibility={}，lever={}\n",
                short,
                file_label(&b.file),
                b.first_line,
                b.uncovered,
                vis,
                lever
            ));
        }
        s
    }
}

/// 固定的 crate 级分母。
///
/// 为什么必须固定：branch/function 分母是 **per-binary** 的——一个没链接
/// `ArrayString` 的 harness，分母只剩它自己实例化过的代码，于是 `17/17 = 100%`
/// 看起来"覆盖满了"，其实只是分母缩水。分母不固定，任何跨 harness 比较都是错的。
///
/// 做法：取**所有已测 harness 的并集**作为分母（谁实例化过就算数），落盘冻结。
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Denominator {
    /// (文件, 行, 列/区号) 三元组是分支的稳定身份。
    ///
    /// 量纲由 `key_kind` 决定：`json_v1` 是列号，`lcov_v1` 是 lcov 的 block 号。
    pub branches: Vec<(String, u32, u32)>,
    /// 与 `CoverageProfile.key_kind` 同义；不同量纲的分母与 profile 禁止求交集。
    #[serde(default)]
    pub key_kind: String,
    pub functions: Vec<String>,
    /// 参与并集的 harness 编号（可审计：分母从哪来）。
    pub sources: Vec<String>,
    /// **无守卫 unsafe 站点集合**（`file:line:callee`），与分支分母同一次冻结。
    ///
    /// 为什么放进分母（2026-11-28 审计 #6）：unsafe 覆盖原来另算一套，于是同一轮里
    /// agent 会同时收到"覆盖涨了"和"站点没打到"两条不同尺度的信号。把站点集合也
    /// 冻结进 denominator，命中率才跨轮可比，漂移也能被显式报出来。
    #[serde(default)]
    pub unsafe_sites: Vec<String>,
}

impl CoverageProfile {
    pub fn branch_keys(&self) -> std::collections::BTreeSet<(String, u32, u32)> {
        self.branches
            .iter()
            .map(|b| (b.file.clone(), b.line, b.col))
            .collect()
    }

    pub fn function_names(&self) -> std::collections::BTreeSet<String> {
        self.functions.iter().map(|f| f.name.clone()).collect()
    }
}

impl Denominator {
    pub fn freeze(sources: &[String], profiles: &[&CoverageProfile]) -> Self {
        let mut branches = std::collections::BTreeSet::new();
        let mut functions = std::collections::BTreeSet::new();
        for p in profiles {
            branches.extend(p.branch_keys());
            functions.extend(p.function_names());
        }
        Self {
            branches: branches.into_iter().collect(),
            key_kind: "json_v1".to_string(),
            functions: functions.into_iter().collect(),
            sources: sources.to_vec(),
            unsafe_sites: Vec::new(),
        }
    }

    pub fn branch_total(&self) -> u32 {
        self.branches.len() as u32
    }

    /// 这个 harness 在**固定分母**下覆盖了多少分支。
    pub fn covered_by(&self, profile: &CoverageProfile) -> u32 {
        let hit = profile.branch_keys();
        let covered: std::collections::BTreeSet<(String, u32, u32)> = profile
            .branches
            .iter()
            .filter(|b| b.count > 0)
            .map(|b| (b.file.clone(), b.line, b.col))
            .collect();
        // 只算固定分母里的、且被本 harness 覆盖到的
        self.branches
            .iter()
            .filter(|k| hit.contains(*k) && covered.contains(*k))
            .count() as u32
    }

    pub fn render_md(&self, sha: &str) -> String {
    // D4：分母口径必须写在报告里，避免被读成"crate 全量分支"

        let mut s = String::from("# 固定的 crate 级分母

> 口径说明：本分母是**参与并集的 harness 实际链接进二进制的分支站点并集**，
> 不是 crate 全量分支（未被任何 harness 链接的代码不计入）。跨轮复用同一份 sha 才可比。\n\n");
        s.push_str("## 单位\n");
        s.push_str(
            "- **分支站点** = `(file, line, X)` 三元组：`key_kind=json_v1` 时 X 是列号，`key_kind=lcov_v1` 时 X 是 lcov 的 block（同一行内的分支区号）。两种口径**不可混用**。\n             - 它**不等于** llvm-cov 的 region 计数：region 会把泛型实例与布尔子式拆开，\
             所以同一个 harness 可能出现 `31/52`（region）与 `20/35`（分支站点）两套归一化。\n",
        );
        s.push_str("\n## 数值\n");
        s.push_str(&format!("- 分支站点：{}\n", self.branches.len()));
        s.push_str(&format!("- 函数：{}（并集；单个 harness 只能覆盖它自己链接进来的子集）\n", self.functions.len()));
        s.push_str(&format!(
            "\n## 参与并集的 harness（{} 个）\n- {}\n",
            self.sources.len(),
            self.sources.join(", ")
        ));
        s.push_str(&format!("\n## 冻结\n- denominator.json sha256：`{sha}`\n"));
        s
    }
}

fn pct(covered: u32, total: u32) -> f32 {
    if total == 0 {
        0.0
    } else {
        covered as f32 * 100.0 / total as f32
    }
}

fn sorted(map: BTreeMap<String, LevelEntry>) -> Vec<LevelEntry> {
    let mut v: Vec<LevelEntry> = map.into_values().collect();
    v.sort_by(|a, b| b.uncovered.cmp(&a.uncovered).then(a.key.cmp(&b.key)));
    v
}

trait TapSort {
    fn tap_sort(self) -> Vec<LevelEntry>;
}
impl TapSort for Vec<LevelEntry> {
    fn tap_sort(mut self) -> Vec<LevelEntry> {
        self.sort_by(|a, b| b.uncovered.cmp(&a.uncovered).then(a.key.cmp(&b.key)));
        self
    }
}

/// 词法规整：折叠 `.` 与 `..`，不碰文件系统。
///
/// 为什么（2026-11-28 openssl 实测）：build.sh 用相对对象路径编译，lcov 的 `SF:` 是
/// `build/obj/../../crypto/x509/x509_vfy.c`；`module_of` 原样返回这段做模块键，
/// 于是 `module_path_hit` 拿 `..` 去匹配绝对路径**逻辑上不可能命中** →
/// 探索槽先花完编译+覆盖率钱，再被判"未打到目标模块"剔除。
fn normalize_rel(path: &str) -> String {
    let mut out: Vec<&str> = Vec::new();
    for seg in path.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                out.pop();
            }
            s => out.push(s),
        }
    }
    out.join("/")
}

/// `.../src/arrayvec/foo.rs` → `arrayvec`；`.../src/lib.rs` → `(root)`。
///
/// 键的形态**只有一种**：`src/` 之后的相对目录（无 `src/` 时用相对仓根）。
/// 之前 `orchestrator::explore_slots_and_uncovered` 用 `src/<rel>`、这里返回 `<rel>`，
/// 两套约定导致哪怕没有 `..` 也永远对不上（`resolved=26` 却 0 命中）。
fn module_of(file: &str) -> String {
    let normalized = normalize_rel(file);
    let after_src = match normalized.find("src/") {
        Some(i) => &normalized[i + 4..],
        None => normalized.as_str(),
    };
    match after_src.rfind('/') {
        Some(i) => after_src[..i].to_string(),
        None => "(root)".to_string(),
    }
}

/// 路径只保留 `src/` 之后的部分，便于人读。
fn file_label(file: &str) -> String {
    match file.find("/src/") {
        Some(i) => file[i + 5..].to_string(),
        None => file.rsplit('/').next().unwrap_or(file).to_string(),
    }
}

/// 归属过滤是否"几乎全丢"（塌缩判定）。
///
/// 判据：存活文件 < 总数的 10% 且总数 >= 10。
/// 2026-11-21 v14：223 个文件保住 191 个 → 不得报警。
/// 2026-11-21 v13：212 个文件只剩 1 个 → 必须报警。
pub fn dropped_almost_everything(total_files: usize, kept_files: usize) -> bool {
    total_files >= 10 && kept_files * 10 < total_files
}

/// 旧 `profile.json` 的方向字段回填。
///
/// `true_count`/`false_count` 是 2026-11-21 才加的（`#[serde(default)]` 默认 0）。
/// 直接从磁盘读旧文件时两个方向都是 0 → 每条分支都会被算成"两个方向都没走"，
/// blockers 直接爆表。回填规则：`count > 0` 且两个方向都为 0 时，视为两个方向
/// 都走过 `count` 次（这是旧数据唯一能支持的解释）。
pub fn normalize_legacy_profile(p: &mut CoverageProfile) {
    for b in &mut p.branches {
        if b.true_count == 0 && b.false_count == 0 && b.count > 0 {
            b.true_count = b.count;
            b.false_count = b.count;
        }
    }
    for f in &mut p.functions {
        if f.branches_untaken == 0 && f.branches_total > 0 {
            let n = p
                .branches
                .iter()
                .filter(|b| b.function == f.name && b.file == f.file)
                .filter(|b| b.has_untaken_direction())
                .count() as u32;
            f.branches_untaken = n.min(f.branches_total);
        }
    }
}

/// 取"最外层"的末段名：只在**尖括号外**的 `::` 上切，并去掉泛型参数。
///
/// `arrayvec::ArrayVec<u8, 10>::drain::<core::iter::Cloned<..>>` → `drain`
pub fn short_name(name: &str) -> String {
    let mut depth = 0i32;
    let mut cut = 0usize;
    let bytes: Vec<char> = name.chars().collect();
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            '<' => depth += 1,
            '>' => depth = (depth - 1).max(0),
            ':' if depth == 0 && i + 1 < bytes.len() && bytes[i + 1] == ':' => {
                // turbofish（）不是路径分隔符
                let turbofish = i + 2 < bytes.len() && bytes[i + 2] == '<';
                if !turbofish {
                    cut = i + 2;
                }
                i += 1;
            }
            _ => {}
        }
        i += 1;
    }
    let tail: String = bytes[cut..].iter().collect();
    let base = tail.split('<').next().unwrap_or(&tail).trim();
    let base = base.trim_end_matches(':');
    let base = base.trim_start_matches("_R").trim_start_matches("_ZN");
    if base.is_empty() {
        tail.trim().to_string()
    } else {
        base.to_string()
    }
}

/// 解析 llvm-cov export JSON，只保留 `crate_marker` 下的函数与分支。
/// 判断某个文件路径是否"属于被测源码树"。
///
/// **不能只做绝对前缀匹配**（2026-11-21 实测）：`crate_marker` 是
/// `/home/wlk/runs/某 C/C++ 媒体库-v13/src/`，而 debug info 里的路径可能因为
/// 构建目录迁移/符号链接/复制而不同（实测：cp -a 之后所有库文件都指向
/// v12，211 个库文件全被过滤，分母从 212 缩到 1 —— 只剩 harness，
/// 而**没有任何告警**）。
///
/// 三级回退：
///   ① 绝对前缀（正常情况）
///   ② 相对路径后缀：取 marker 里的 `src/` 之后的部分，看文件路径是否以它结尾
///   ③ 同名前缀：marker 最后两级目录 + 文件名
fn belongs_to_marker(path: &str, crate_marker: &str) -> bool {
    if path.contains(crate_marker) {
        return true;
    }
    // ② 相对后缀：`.../某 C/C++ 媒体库/box.cc` vs marker `.../src/`
    let tail = crate_marker
        .rsplit_once("/src/")
        .map(|(_, rest)| rest)
        .unwrap_or("");
    if !tail.is_empty() && path.contains(&format!("/src/{tail}")) {
        return true;
    }
    // ③ 退化：marker 的倒数第二级目录名 + 路径后缀
    if let Some(parent) = std::path::Path::new(crate_marker.trim_end_matches('/')).parent() {
        if let Some(name) = parent.file_name().and_then(|s| s.to_str()) {
            if !name.is_empty() && path.contains(&format!("/{name}/src/")) {
                return true;
            }
        }
    }
    false
}


/// 解析 `llvm-cov export -format=lcov`。
///
/// 为什么需要（2026-11-25 实测，vim 147 TU / 84 MB 二进制）：同一份产物，
/// `-format=text`（JSON）峰值 **15.2 GB** 被内核 OOM（exit 137，stdout 空）；
/// `-format=lcov` 只要 **140 MB / 0.6 s**，且数据不丢——单 TU `regexp.o` 的
/// BRDA 15,434 条 == JSON `totals.branches.count` 15,434，`FN` 168 == `functions` 168。
///
/// 唯一损失是**列号**：`col` 改用 lcov 的 block（同一行内的分支区号）。两个方向仍
/// 保留在 `true_count`/`false_count` 里，所以 `has_untaken_direction()` 的 gap 判定
/// 不受影响；跨轮/跨 harness 的身份改为 `(file, line, block)`，必须配合
/// `Denominator.key_kind` 一起用，禁止和旧 `(file,line,col)` 分母静默求交集。
pub fn parse_lcov_profile(
    text: &str,
    crate_marker: &str,
) -> Result<CoverageProfile, FaioError> {
    if text.trim().is_empty() {
        return Err(FaioError::Coverage(
            "llvm-cov export -format=lcov 输出为空（多为 OOM：先看 dmesg | grep -i oom）"
                .to_string(),
        ));
    }
    let mut functions: Vec<FunctionCov> = Vec::new();
    let mut branches: Vec<BranchCov> = Vec::new();
    let mut file = String::new();
    let mut defs: Vec<(u32, String)> = Vec::new();
    let mut hits: std::collections::BTreeMap<String, u64> = std::collections::BTreeMap::new();
    let mut regs: std::collections::BTreeMap<(u32, u32), BranchCov> =
        std::collections::BTreeMap::new();

    for raw in text.lines() {
        let line = raw.trim_end();
        if line.is_empty() {
            continue;
        }
        if let Some(p) = line.strip_prefix("SF:") {
            flush_lcov_record(
                &mut functions,
                &mut branches,
                &mut file,
                &mut defs,
                &mut hits,
                &mut regs,
                crate_marker,
            );
            file = p.trim().to_string();
        } else if let Some(rest) = line.strip_prefix("FN:") {
            // 两种写法：`FN:<start>,<name>` 与 `FN:<start>,<end>,<name>`
            let parts: Vec<&str> = rest.splitn(3, ',').collect();
            let (start, name) = match parts.len() {
                3 => (parts[0], parts[2]),
                2 => (parts[0], parts[1]),
                _ => continue,
            };
            if let Ok(l) = start.trim().parse::<u32>() {
                let name = name.trim();
                if !name.is_empty() {
                    defs.push((l, name.to_string()));
                }
            }
        } else if let Some(rest) = line.strip_prefix("FNDA:") {
            if let Some((h, name)) = rest.split_once(',') {
                if let Ok(n) = h.trim().parse::<u64>() {
                    let name = name.trim().to_string();
                    if !name.is_empty() {
                        *hits.entry(name).or_insert(0) += n;
                    }
                }
            }
        } else if let Some(rest) = line.strip_prefix("BRDA:") {
            // BRDA:<line>,<block>,<branch>,<taken>；taken == "-" 表示该方向没走到。
            let p: Vec<&str> = rest.split(',').collect();
            if p.len() < 4 {
                continue;
            }
            let (Ok(ln), Ok(block), Ok(br)) = (
                p[0].trim().parse::<u32>(),
                p[1].trim().parse::<u32>(),
                p[2].trim().parse::<u32>(),
            ) else {
                continue;
            };
            let taken = p[3].trim();
            let count = if taken == "-" {
                0
            } else {
                taken.parse::<u64>().unwrap_or(0)
            };
            let e = regs.entry((ln, block)).or_insert_with(|| BranchCov {
                function: String::new(),
                file: file.clone(),
                line: ln,
                col: block,
                count: 0,
                true_count: 0,
                false_count: 0,
            });
            // **方向由 2k/2k+1 决定，不是 br==0**（2026-11-25 复核 B1）：
            // 一行里第 2 个 region 的分支号是 2/3，旧实现把所有 2/3 都算进 false，
            // 于是 true_count 恒 0（vim 上 23.4% 站点受影响）。
            if br % 2 == 0 {
                e.true_count += count;
            } else {
                e.false_count += count;
            }
            e.count = e.count.max(e.true_count).max(e.false_count);
        } else if line.trim() == "end_of_record" {
            flush_lcov_record(
                &mut functions,
                &mut branches,
                &mut file,
                &mut defs,
                &mut hits,
                &mut regs,
                crate_marker,
            );
        }
    }
    flush_lcov_record(
        &mut functions,
        &mut branches,
        &mut file,
        &mut defs,
        &mut hits,
        &mut regs,
        crate_marker,
    );

    Ok(CoverageProfile {
        crate_marker: crate_marker.to_string(),
        functions,
        branches,
        key_kind: "lcov_v1".to_string(),
    })
}

/// 把一条 lcov 记录（到 `end_of_record`）收成函数 + 分支。
///
/// 区域→函数的归属用"行号落在哪个 FN 之后"的最近前置定义（lcov 的 FN 顺序即文件顺序）。
fn flush_lcov_record(
    functions: &mut Vec<FunctionCov>,
    branches: &mut Vec<BranchCov>,
    file: &mut String,
    defs: &mut Vec<(u32, String)>,
    hits: &mut std::collections::BTreeMap<String, u64>,
    regs: &mut std::collections::BTreeMap<(u32, u32), BranchCov>,
    crate_marker: &str,
) {
    if file.is_empty() && defs.is_empty() && regs.is_empty() {
        return;
    }
    // **归属过滤**（2026-11-25 复核）：`parse_export` 会按 crate_marker 过滤，
    // lcov 路径旧实现没过滤 → `/tmp/faio-runtime/ffz_guard.c` 与
    // `/usr/include/python3.10/object.h` 混进分母（vim 实测 24 条分支 / 36 个函数）。
    if !crate_marker.is_empty() && !file.starts_with(crate_marker) {
        file.clear();
        defs.clear();
        hits.clear();
        regs.clear();
        return;
    }
    let taken_regs = std::mem::take(regs);
    let mut per_fn: std::collections::BTreeMap<String, (u32, u32, u32)> =
        std::collections::BTreeMap::new(); // name -> (total, covered, untaken)
    // **FN 顺序不是升序**（实测 vim 135/183 个记录乱序），必须按行号排序后取
    // "行号最近的前置函数"，不能拿最后发射的那条。
    defs.sort_by_key(|(l, _)| *l);
    for (_, mut r) in taken_regs {
        let name = defs
            .iter()
            .rev()
            .find(|(l, _)| *l <= r.line)
            .map(|(_, n)| n.clone())
            .unwrap_or_default();
        r.function = name.clone();
        if !name.is_empty() {
            let e = per_fn.entry(name).or_insert((0, 0, 0));
            e.0 += 1;
            if r.count > 0 {
                e.1 += 1;
            }
            if r.true_count == 0 || r.false_count == 0 {
                e.2 += 1;
            }
        }
        branches.push(r);
    }
    for (l, name) in defs.iter() {
        let (total, covered, untaken) = per_fn.get(name).copied().unwrap_or((0, 0, 0));
        functions.push(FunctionCov {
            name: name.clone(),
            file: file.clone(),
            line: *l,
            count: *hits.get(name).unwrap_or(&0),
            lines_total: 0,
            lines_covered: 0,
            branches_total: total,
            branches_covered: covered,
            branches_untaken: untaken,
        });
    }
    file.clear();
    defs.clear();
    hits.clear();
}

pub fn parse_export(text: &str, crate_marker: &str) -> Result<CoverageProfile, FaioError> {
    if text.trim().is_empty() {
        // **空输出最常见的真因是 OOM，不是"没有覆盖"**（2026-11-25 实测）：
        // `llvm-cov export` 在 398 TU / 16.7 万分支的二进制上峰值 RSS **9.9 GB**，
        // 被 OOM killer 杀掉后 stdout 就是空的，旧消息只写"为空"，
        // 让人去查覆盖率逻辑而不是查内存。
        return Err(FaioError::Coverage(
            "llvm-cov export 输出为空（多为 OOM：该步实测峰值 ~10 GB/400 TU；先看 dmesg | grep -i oom）"
                .to_string(),
        ));
    }
    let root: Value = crate::parse_json_tolerant(text).map_err(|e| {
        let head: String = text.chars().take(200).collect();
        FaioError::Coverage(format!("llvm-cov export 不是合法 JSON: {e}（输出头：{head}）"))
    })?;
    let data = root
        .get("data")
        .and_then(Value::as_array)
        .ok_or_else(|| FaioError::Coverage("export 缺少 data 数组".to_string()))?;

    let mut functions = Vec::new();
    let mut branches = Vec::new();
    // 供"过滤丢太多"的告警用：**只数文件**，不能拿函数数来凑。
    // 2026-11-21 v14 实测：原来取 max(files, functions)，某 C/C++ 媒体库 有 223 个文件、
    // 4225 个函数 → total_files 变成 4225，而 kept 是文件数 191 →
    // 误报"丢弃 96%，分母会塌缩"。假告警比没告警更贵：它会让人去查一个不存在的问题。
    let total_files: usize = {
        let mut set: std::collections::BTreeSet<&str> = std::collections::BTreeSet::new();
        for e in data {
            if let Some(arr) = e.get("files").and_then(Value::as_array) {
                for f in arr {
                    if let Some(n) = f.get("filename").and_then(Value::as_str) {
                        set.insert(n);
                    }
                }
            }
        }
        if !set.is_empty() {
            set.len()
        } else {
            // 极端情况：export 只给了 functions 没给 files（老版 llvm-cov）
            data.iter()
                .map(|e| {
                    e.get("functions")
                        .and_then(Value::as_array)
                        .map(|a| a.len())
                        .unwrap_or(0)
                })
                .sum()
        }
    };

    for entry in data {
        let Some(fns) = entry.get("functions").and_then(Value::as_array) else {
            continue;
        };
        let top_files: Vec<&str> = entry
            .get("files")
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(|f| f.get("filename").and_then(Value::as_str))
                    .collect()
            })
            .unwrap_or_default();

        for f in fns {
            let Some(name) = f.get("name").and_then(Value::as_str) else {
                continue;
            };
            let fn_files: Vec<&str> = f
                .get("filenames")
                .and_then(Value::as_array)
                .map(|a| a.iter().filter_map(Value::as_str).collect())
                .unwrap_or_default();

            let count = f
                .get("count")
                .and_then(Value::as_u64)
                .unwrap_or_else(|| sum_region_counts(f));

            // 分支：每条带自己的 file 下标（索引进 fn_files / top_files）
            // 函数自己的 crate 文件（分支解析失败时兜底用）
            let fn_file: Option<String> = {
                let pool: Vec<&&str> = if fn_files.is_empty() {
                    top_files.iter().collect()
                } else {
                    fn_files.iter().collect()
                };
                pool.into_iter()
                    .find(|p| belongs_to_marker(p, crate_marker))
                    .map(|p| (*p).to_string())
            };

            let mut fn_branches = Vec::new();
            if let Some(bs) = f.get("branches").and_then(Value::as_array) {
                for b in bs {
                    // **`branches` 元组的字段顺序（llvm-cov export v2）**：
                    //   [line_start, col_start, line_end, col_end,
                    //    execution_count, false_execution_count,
                    //    file_id, expanded_file_id, region_kind]
                    // 2026-11-21 实测：`arr[5]` 是**假分支计数**，不是 file_id。
                    // 拿它当下标在 9381 条分支里有 **1350 条**（14%）越界/指错文件，
                    // 于是同一份覆盖率两次导出会得到不同的 (file,line,col) 键 →
                    // 冻结分母对不上 → 跨轮把 41% 的覆盖算成"回退"。
                    // 必须用 `arr[6]`：实测 9381 条**全部**在 filenames 范围内。
                    let arr = match b.as_array() {
                        Some(a) if a.len() >= 7 => a,
                        _ => continue,
                    };
                    let line = arr[0].as_u64().unwrap_or(0) as u32;
                    let col = arr[1].as_u64().unwrap_or(0) as u32;
                    // 覆盖判定按 llvm-cov 的口径：**任一方向走过就算这个分支区域被覆盖**
                    // （2026-11-21 评审 P0）。原来只认 `execution_count`，于是"只走了
                    // false 方向"的 538 条区域被记成未覆盖 —— 这类区域其实**已经被执行到**
                    // 了，把它当 gap 会让 guidance 去追不存在的洞，白烧 token。
                    // 取 max 而不是加：`count` 的语义是"该区域被执行过多少次"，
                    // 不是两个方向之和。
                    let true_count = arr[4].as_u64().unwrap_or(0);
                    let false_count = arr[5].as_u64().unwrap_or(0);
                    let bcount = true_count.max(false_count);
                    let file_idx = arr[6].as_u64().unwrap_or(0) as usize;
                    // 关键：分支的文件下标索引的是函数自己的 filenames，
                    // 只有函数没带 filenames 时才回退到顶层 files（两套下标空间）。
                    let resolved = if fn_files.is_empty() {
                        top_files.get(file_idx).copied()
                    } else {
                        fn_files
                            .get(file_idx)
                            .or_else(|| top_files.get(file_idx))
                            .copied()
                    };
                    // 下标解析不出来时兜底到函数自己的 crate 文件：
                    // 分支归属的正确性靠"函数"保证，文件名只用于展示与过滤。
                    let file = resolved
                        .filter(|f| belongs_to_marker(f, crate_marker))
                        .map(|f| f.to_string())
                        .or_else(|| fn_file.clone())
                        .unwrap_or_default();
                    if !file.contains(crate_marker) {
                        continue;
                    }
                    fn_branches.push(BranchCov {
                        function: name.to_string(),
                        file: file.to_string(),
                        line,
                        col,
                        count: bcount,
                        true_count,
                        false_count,
                    });
                }
            }

            // 函数归属：取它的第一个属于 crate 的文件；不属于就跳过
            // 函数归属只认它自己的 filenames；否则依赖/顶层文件表会把
            // 别的编译单元的函数错归到 crate 上（实测踩过）。
            let file = match &fn_file {
                Some(f) => f.clone(),
                None => continue,
            };
            let line = first_region_line(f).unwrap_or(0);
            let (lines_total, lines_covered) = line_stats(f);
            let btot = fn_branches.len() as u32;
            let bcov = fn_branches.iter().filter(|b| b.count > 0).count() as u32;
            // 方向口径：任一方向没走的区域数（>= btot - bcov）
            let buntaken = fn_branches
                .iter()
                .filter(|b| b.has_untaken_direction())
                .count() as u32;

            functions.push(FunctionCov {
                name: name.to_string(),
                file,
                line,
                count,
                lines_total,
                lines_covered,
                branches_total: btot,
                branches_covered: bcov,
                branches_untaken: buntaken,
            });
            branches.extend(fn_branches);
        }
    }

    functions.sort_by(|a, b| a.name.cmp(&b.name).then(a.file.cmp(&b.file)));
    branches.sort_by(|a, b| {
        a.file
            .cmp(&b.file)
            .then(a.line.cmp(&b.line))
            .then(a.col.cmp(&b.col))
    });
    // **过滤掉绝大多数文件时必须喊出来**（2026-11-21 实测）：
    // 实测 v13 的 llvm-cov export 有 212 个文件（211 个库 + 1 个 harness），
    // 但 `crate_marker` 是 `/…/某 C/C++ 媒体库-v13/src/` 而 debug info 指向
    // `/…/某 C/C++ 媒体库-v12/src/`（构建目录迁移/复制导致）→ 211 个库文件全被过滤，
    // **分母从 212 塌缩到 1，只剩 harness，而且零告警**。
    // 这种状态下游会以为是"库只覆盖了 47%"，实际是"库根本没被统计"。
    //
    // 判据：过滤后涉及的文件数 < 总数的 10% 且总数 >= 10。
    if total_files >= 10 {
        // 存活文件数：函数的 file 与分支的 file 都要算（0 分支文件也要算进去，
        // 否则"只保住了没有分支的头文件"会被误判成塌缩）
        let mut kept: std::collections::BTreeSet<&str> = std::collections::BTreeSet::new();
        for f in &functions {
            if !f.file.is_empty() {
                kept.insert(f.file.as_str());
            }
        }
        for b in &branches {
            if !b.file.is_empty() {
                kept.insert(b.file.as_str());
            }
        }
        let kept_files = kept;
        if dropped_almost_everything(total_files, kept_files.len()) {
            tracing::error!(
                filter_dropped_almost_everything = true,
                total_files,
                kept_files = kept_files.len(),
                crate_marker = %crate_marker,
                "覆盖率归属过滤丢弃了 {}% 的文件（{}/{}）：\
                 大概率是 debug info 的路径与 crate_marker 不一致\
                 （构建目录迁移/符号链接/复制）。分母会塌缩，覆盖数字不可信",
                100 - kept_files.len() * 100 / total_files,
                kept_files.len(),
                total_files
            );
        }
    }

    Ok(CoverageProfile {
        crate_marker: crate_marker.to_string(),
        functions,
        branches,
        key_kind: "json_v1".to_string(),
    })
}

fn sum_region_counts(f: &Value) -> u64 {
    f.get("regions")
        .and_then(Value::as_array)
        .map(|rs| {
            rs.iter()
                .filter_map(|r| r.as_array().and_then(|a| a.get(4)).and_then(Value::as_u64))
                .sum()
        })
        .unwrap_or(0)
}

fn first_region_line(f: &Value) -> Option<u32> {
    f.get("regions")
        .and_then(Value::as_array)
        .and_then(|rs| rs.first())
        .and_then(|r| r.as_array())
        .and_then(|a| a.first())
        .and_then(Value::as_u64)
        .map(|v| v as u32)
}

fn line_stats(f: &Value) -> (u32, u32) {
    let mut total = 0u32;
    let mut covered = 0u32;
    if let Some(rs) = f.get("regions").and_then(Value::as_array) {
        for r in rs {
            let a = match r.as_array() {
                Some(a) if a.len() >= 5 => a,
                _ => continue,
            };
            total += 1;
            if a[4].as_u64().unwrap_or(0) > 0 {
                covered += 1;
            }
        }
    }
    (total, covered)
}


/// 从 guidance 文本里抽出分支引用：`- branch: `src/x.c:275:6`` → ("src/x.c", 275, 6)。
///
/// guidance 用的是**相对路径**（`src/exif-content.c`），而 profile 里是绝对路径，
/// 所以匹配时按"路径后缀"比较，不要求完全相等。
pub fn parse_branch_refs(text: &str) -> Vec<(String, u32, u32)> {
    let mut out = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    for line in text.lines() {
        // Rust 版渲染成 `- branch: \`src/x.rs:1:2\``；C 版渲染成 `- 分支点：\`src/x.c:1:2\``。
        // 只认前者会让 C 项目上"目标分支数"恒为 0（2026-11-15 两轮验收实测）。
        let (pos, kw_len) = if let Some(p) = line.find("branch:") {
            (p, "branch:".len())
        } else if let Some(p) = line.find("分支点") {
            let after = &line[p + "分支点".len()..];
            let skip = after
                .chars()
                .take_while(|c| *c == '：' || *c == ':' || *c == ' ' || *c == '"')
                .map(|c| c.len_utf8())
                .sum::<usize>();
            (p, "分支点".len() + skip)
        } else {
            continue;
        };
        let rest = &line[pos + kw_len..];
        // 取第一个反引号里的内容
        let Some(a) = rest.find('`') else { continue };
        let Some(b) = rest[a + 1..].find('`') else { continue };
        let tok = rest[a + 1..a + 1 + b].trim();
        // `path:line:col`（路径里可能有冒号？按最后两段数字解析更稳）
        let parts: Vec<&str> = tok.rsplitn(3, ':').collect();
        if parts.len() != 3 {
            continue;
        }
        let (col, line, file) = (parts[0], parts[1], parts[2]);
        let (Ok(col), Ok(line)) = (col.trim().parse::<u32>(), line.trim().parse::<u32>()) else {
            continue;
        };
        if file.is_empty() {
            continue;
        }
        if seen.insert((file.to_string(), line, col)) {
            out.push((file.to_string(), line, col));
        }
    }
    out
}

/// 一条方向目标分支是否**真的**被覆盖（`file` 用后缀匹配，兼容相对/绝对路径）。
///
/// 判据是"两个方向都执行过"（2026-11-21 评审 P2）：只走了 false 的区域虽然
/// `count > 0`，但那正是 `has_untaken_direction()` 认定的 gap；把它判成"命中"
/// 会让 guidance 验证把没打到目标方向的补丁算成功。
pub fn direction_hit(file_suffix: &str, line: u32, col: u32, branches: &[BranchCov]) -> bool {
    let want = file_suffix.trim_start_matches("./");
    branches.iter().any(|b| {
        b.line == line
            && b.col == col
            && !b.has_untaken_direction()
            && (b.file == want || b.file.ends_with(&format!("/{want}")) || b.file.ends_with(want))
    })
}

/// 统计一份 guidance 的目标分支里有多少被这份 profile 真正覆盖。
///
/// 返回 (目标数, 命中数)。判定"这一路补丁到底有没有打出新覆盖"，
/// 不能只看编译通过 —— 2026-11-15 json-c 实测：3 个"有效变体"，覆盖反而降。
pub fn count_direction_hits(text: &str, branches: &[BranchCov]) -> (usize, usize) {
    let refs = parse_branch_refs(text);
    let hit = refs
        .iter()
        .filter(|(f, l, c)| direction_hit(f, *l, *c, branches))
        .count();
    (refs.len(), hit)
}


    #[test]
    fn branch_refs_and_hits_are_matched_by_path_suffix() {
        let guidance = "\
## 目标 API 组
- `arraylist.c:array_list_put_idx`（module，文件 `/abs/src/arraylist.c`）
  - branch: `src/arraylist.c:152:6`
- `json_object.c:json_object_put`（module）
  - branch: `src/json_object.c:1147:7`
";
        let refs = parse_branch_refs(guidance);
        assert_eq!(refs.len(), 2, "{refs:?}");
        assert_eq!(refs[0], ("src/arraylist.c".to_string(), 152, 6));

        // profile 里是绝对路径 + 计数
        let branches = vec![
            BranchCov {
                function: "array_list_put_idx".into(),
                file: "/home/u/runs/x/src/arraylist.c".into(),
                line: 152,
                col: 6,
                count: 3,
                true_count: 3,
                false_count: 3,
            },
            BranchCov {
                function: "json_object_put".into(),
                file: "/home/u/runs/x/src/json_object.c".into(),
                line: 1147,
                col: 7,
                count: 0, // 未覆盖
                true_count: 0,
                false_count: 0,
            },
        ];
        let (total, hit) = count_direction_hits(guidance, &branches);
        assert_eq!(total, 2, "两条目标分支");
        assert_eq!(hit, 1, "只有 count>0 的那条算命中");
    }
    #[test]
    fn branch_refs_parse_c_chinese_label() {
        // C 版 guidance 的实际格式
        let md = "## 目标 API 组\n- `arraylist.c:array_list_add`（module）\n  - 分支点：`src/arraylist.c:189:6`\n  - 进入条件：`if (idx > SIZE_T_MAX - 1)`\n";
        let refs = parse_branch_refs(md);
        assert_eq!(refs.len(), 1, "{refs:?}");
        assert_eq!(refs[0], ("src/arraylist.c".to_string(), 189, 6));
    }

#[cfg(test)]
mod tests {
    use super::*;

    const CRATE: &str = "/w/targets/demo/src/";

    fn export() -> String {
        r#"{
          "data": [{
            "files": [{"filename": "/w/targets/demo/src/lib.rs"}],
            "functions": [
              {
                "name": "demo::Vec::push",
                "filenames": ["/w/targets/demo/src/lib.rs"],
                "count": 10,
                "regions": [[5,1,5,20,10,0,0,0],[6,1,6,10,0,0,0,0]],
                "branches": [[5,5,5,20,10,10,0,0,4],[6,3,6,10,0,0,0,0,4]]
              },
              {
                "name": "demo::Vec::pop",
                "filenames": ["/w/targets/demo/src/lib.rs"],
                "count": 0,
                "regions": [[10,1,10,20,0,0,0,0]],
                "branches": [[10,3,10,20,0,0,0,0,4]]
              },
              {
                "name": "harness::fuzz_target",
                "filenames": ["/w/targets/demo/fuzz/fuzz_targets/harness_0001.rs"],
                "count": 5,
                "regions": [[1,1,1,10,5,0,0,0]],
                "branches": [[1,1,1,9,5,0,0,0,1]]
              }
            ]
          }]
        }"#
        .to_string()
    }

    #[test]
    fn keeps_only_crate_functions_and_branches() {
        let p = parse_export(&export(), CRATE).expect("parse");
        assert_eq!(p.functions.len(), 2, "{:?}", p.functions);
        assert_eq!(p.branches.len(), 3);
        assert!(p.functions.iter().all(|f| f.file.contains(CRATE)));
        assert_eq!(p.branch_totals(), (3, 1));
        assert_eq!(p.function_totals(), (2, 1));
    }

    #[test]
    fn six_levels_aggregate_correctly() {
        let p = parse_export(&export(), CRATE).expect("parse");
        let module = p.by_module();
        assert_eq!(module.len(), 1);
        assert_eq!(module[0].key, "(root)");
        assert_eq!((module[0].branches_total, module[0].branches_covered), (3, 1));

        let files = p.by_file();
        assert_eq!(files[0].key, "lib.rs");

        let apis = p.by_api(&["push".to_string(), "pop".to_string()]);
        assert_eq!(apis.len(), 2);
        assert_eq!(apis[0].uncovered, 1);

        let blockers = p.blockers(10);
        assert_eq!(blockers.len(), 2);
        // cancel: push 1 uncovered, pop 1 uncovered，顺序按函数名
        assert_eq!(blockers.iter().map(|b| b.uncovered).sum::<u32>(), 2);
    }

    /// 回归（评审 P1）：**只走了 false 方向的区域仍然是一个 gap**。
    ///
    /// 这类区域已经"被执行到"（count>0），但 true 分支从未执行 —— 那正是最可能
    /// 藏 bug 的方向；把它算成"已覆盖"等于主动漏掉它。
    #[test]
    fn false_only_region_is_still_a_gap() {
        let json = r#"{"data":[{
            "files":[{"filename":"/x/src/a.cc"}],
            "functions":[{"name":"f","count":1,
                "filenames":["/x/src/a.cc"],
                "branches":[[10,2,10,3,0,5,0,0,2],[11,2,11,3,5,0,0,0,2],[12,2,12,3,5,5,0,0,2]]}]
        }]}"#;
        let p = parse_export(json, "/x/src/").expect("parse");
        assert_eq!(p.branches.len(), 3);
        // 区域触达：三条都被执行到（count>0）
        assert_eq!(p.branch_totals(), (3, 3));
        // 方向口径：只有第三条两个方向都走过 → 前两条是 gap
        let gaps: Vec<&BranchCov> = p
            .branches
            .iter()
            .filter(|b| b.has_untaken_direction())
            .collect();
        assert_eq!(gaps.len(), 2, "{gaps:?}");
        // blockers 必须把这两条都算成未覆盖方向
        assert_eq!(p.blockers(10).iter().map(|b| b.uncovered).sum::<u32>(), 2);
    }

    /// 回归（评审 P2）：`by_function` 也必须暴露方向 gap，不能只藏在 blockers 里。
    ///
    /// digest 的 `## function` 段喂给 LLM，只给区域口径会让"区域走到了但某个方向
    /// 从未执行"完全不可见。
    #[test]
    fn by_function_reports_direction_gaps() {
        let json = r#"{"data":[{
            "files":[{"filename":"/x/src/a.cc"}],
            "functions":[{"name":"f","count":2,
                "filenames":["/x/src/a.cc"],
                "branches":[[10,2,10,3,5,5,0,0,2],[11,2,11,3,0,5,0,0,2]]}]
        }]}"#;
        let p = parse_export(json, "/x/src/").expect("parse");
        let f = &p.by_function()[0];
        assert_eq!(f.branches_total, 2);
        assert_eq!(f.branches_covered, 2, "两条区域都被执行到");
        assert_eq!(f.uncovered, 0, "区域口径没有未覆盖");
        assert_eq!(f.untaken, 1, "方向口径：第 2 条只走了 false");
        assert_eq!(p.by_module()[0].untaken, 1, "module 级也要带上方向 gap");
    }

    /// 回归（评审 P3）：旧 profile.json 没有方向字段，回填后不能把所有分支都算成 gap。
    #[test]
    fn normalize_legacy_profile_backfills_direction_counts() {
        let json = r#"{"data":[{
            "files":[{"filename":"/x/src/a.cc"}],
            "functions":[{"name":"f","count":1,
                "filenames":["/x/src/a.cc"],
                "branches":[[10,2,10,3,5,5,0,0,2]]}]
        }]}"#;
        let mut p = parse_export(json, "/x/src/").expect("parse");
        // 模拟旧文件：方向字段缺失（serde 默认 0）
        for b in &mut p.branches {
            b.true_count = 0;
            b.false_count = 0;
        }
        assert!(p.branches[0].has_untaken_direction(), "未回填时会被误判成两个方向都没走");
        normalize_legacy_profile(&mut p);
        assert!(!p.branches[0].has_untaken_direction(), "回填后应视为两个方向都走过");
    }

    #[test]
    fn empty_branch_data_is_reported_not_silently_zero() {
        let mut p = parse_export(&export(), CRATE).expect("parse");
        p.branches.clear();
        assert_eq!(p.branch_totals(), (0, 0));
        let digest = p.digest_md(&[], 5);
        assert!(digest.contains("branch 0/0"), "{digest}");
    }

    #[test]
    fn digest_contains_all_six_levels() {
        let p = parse_export(&export(), CRATE).expect("parse");
        let d = p.digest_md(&["push".to_string()], 5);
        // 2026-11-22：function/blockers 段必须带"可见性/杠杆"，否则 Coverage
        // 会把内部函数当 API 派给 Harness（实测每轮 site_hits=0、方向被退役）。
        assert!(
            d.contains("lever=FuzzInput") || d.contains("lever=ApiCall"),
            "digest 缺少可见性/杠杆标记：\n{d}"
        );

        for level in ["## project", "## module", "## file", "## api", "## function", "## branch blockers"] {
            assert!(d.contains(level), "缺 {level}:\n{d}");
        }
        assert!(d.contains("push"), "{d}");
    }

    /// 回归（2026-11-21 评审，P0）：`branches` 元组的第 6 个字段是 `file_id`，
    /// 第 5 个是 `false_execution_count`。原来把第 5 个当下标用：
    /// 9381 条分支里 1350 条（14%）指错文件 → 同一份覆盖率两次导出得到不同的
    /// (file,line,col) 键 → 冻结分母对不上 → 跨轮把 41% 的覆盖算成回退。
    #[test]
    fn branch_file_id_comes_from_sixth_field() {
        // filenames[0]=a.cc, filenames[1]=b.cc；arr[5]=0（false 计数），arr[6]=1（真实的 file_id）
        let json = r#"{"data":[{
            "files":[{"filename":"/x/src/a.cc"},{"filename":"/x/src/b.cc"}],
            "functions":[{"name":"f","count":3,
                "filenames":["/x/src/a.cc","/x/src/b.cc"],
                "branches":[[10,2,10,3,3,0,1,1,2]]}]
        }]}"#;
        let p = parse_export(json, "/x/src/").expect("parse");
        assert_eq!(p.branches.len(), 1);
        assert!(
            p.branches[0].file.ends_with("b.cc"),
            "必须按 arr[6]=1 归到 b.cc，而不是按 arr[5]=0 归到 a.cc：{:?}",
            p.branches[0]
        );
        assert_eq!(p.branches[0].count, 3);
    }

    /// 按 llvm-cov 口径：只走了 false 方向的区域**算被覆盖**（评审 P0）。
    ///
    /// 这类区域已经被执行到了；记成未覆盖会让 guidance 去追不存在的洞。
    #[test]
    fn false_only_branch_counts_as_covered() {
        let json = r#"{"data":[{
            "files":[{"filename":"/x/src/a.cc"}],
            "functions":[{"name":"f","count":1,
                "filenames":["/x/src/a.cc"],
                "branches":[[10,2,10,3,0,5,0,0,2]]}]
        }]}"#;
        let p = parse_export(json, "/x/src/").expect("parse");
        assert_eq!(p.branches.len(), 1);
        assert_eq!(p.branches[0].count, 5, "false 方向的执行次数必须被计入");
        assert_eq!(p.branch_totals(), (1, 1), "必须算已覆盖");
    }

    /// 回归：v14 的真实比例（223 个文件保住 191 个）不得报警；
    /// v13 的塌缩（212 个文件只剩 1 个）必须报警。
    #[test]
    fn dropped_almost_everything_matches_v14() {
        assert!(!dropped_almost_everything(223, 191), "v14 是正常状态，不能误报");
        assert!(dropped_almost_everything(212, 1), "v13 塌缩必须报警");
        assert!(!dropped_almost_everything(9, 0), "样本太小不判");
        assert!(dropped_almost_everything(100, 9));
        assert!(!dropped_almost_everything(100, 10));
    }

    #[test]
    fn short_name_strips_rust_mangling_prefix() {
        assert_eq!(short_name("arrayvec::arrayvec::ArrayVec::push"), "push");
        assert_eq!(
            short_name("arrayvec::ArrayVec<u8, 10>::drain::<core::iter::Cloned<core::slice::Iter<u8>>>"),
            "drain"
        );
    }
}

/// lcov 解析的回归（2026-11-25：JSON 导出 15.2 GB OOM，改 lcov 140 MB）。
#[cfg(test)]
mod lcov_profile_tests {
    use super::*;

    const FIXTURE: &str = "TN:\n\
SF:/x/src/a.c\n\
FN:10,foo\n\
FN:20,bar\n\
FNDA:3,foo\n\
FNDA:0,bar\n\
BRDA:10,0,0,5\n\
BRDA:10,0,1,0\n\
BRDA:20,0,0,-\n\
BRDA:20,0,1,0\n\
BRDA:25,1,0,2\n\
BRDA:25,1,1,7\n\
end_of_record\n";

    /// 真实 lcov 布局：同一行里第 k 个 region 的分支号是 2k / 2k+1。
    /// 旧实现用 `br==0` 判方向，会把块 1 的两臂都算进 false（vim 实测 23.4% 站点）。
    #[test]
    fn block_branches_use_2k_2k1_direction() {
        let text = "SF:/x/src/a.c\nFN:3,foo\n\
BRDA:3,0,0,10\nBRDA:3,0,1,0\n\
BRDA:3,1,2,0\nBRDA:3,1,3,7\n\
end_of_record\n";
        let p = parse_lcov_profile(text, "/x/src/").expect("ok");
        let b0 = p.branches.iter().find(|b| b.col == 0).expect("block0");
        assert_eq!((b0.true_count, b0.false_count), (10, 0));
        let b1 = p.branches.iter().find(|b| b.col == 1).expect("block1");
        assert_eq!(
            (b1.true_count, b1.false_count),
            (0, 7),
            "块 1 的分支号是 2/3：2=true、3=false，不是 br==0"
        );
        assert_eq!(b1.count, 7);
    }

    /// FN 顺序不保证升序（vim 实测 135/183 个记录乱序），归属必须按行号取最近前置。
    #[test]
    fn function_attribution_uses_sorted_defs() {
        let text = "SF:/x/src/a.c\nFN:30,late\nFN:10,early\n\
BRDA:12,0,0,1\nBRDA:35,0,0,1\nend_of_record\n";
        let p = parse_lcov_profile(text, "/x/src/").expect("ok");
        assert_eq!(p.branches.iter().find(|b| b.line == 12).unwrap().function, "early");
        assert_eq!(p.branches.iter().find(|b| b.line == 35).unwrap().function, "late");
    }

    /// crate_marker 过滤：marker 外的文件（如 /usr/include、/tmp 运行时）不进分母。
    #[test]
    fn files_outside_crate_marker_are_dropped() {
        let text = "SF:/x/src/a.c\nFN:1,f\nBRDA:1,0,0,1\nend_of_record\n\
SF:/usr/include/x.h\nFN:1,g\nBRDA:1,0,0,1\nend_of_record\n";
        let p = parse_lcov_profile(text, "/x/src/").expect("ok");
        assert_eq!(p.branches.len(), 1);
        assert!(p.branches[0].file.starts_with("/x/src/"));
        assert_eq!(p.functions.len(), 1);
    }

    #[test]
    fn parses_directions_and_grouping() {
        let p = parse_lcov_profile(FIXTURE, "/x/src/").expect("应解析成功");
        assert_eq!(p.key_kind, "lcov_v1");
        assert_eq!(p.branches.len(), 3, "{:?}", p.branches);
        let b10 = p.branches.iter().find(|b| b.line == 10).expect("line 10");
        assert_eq!((b10.true_count, b10.false_count), (5, 0), "方向必须保留");
        assert!(b10.has_untaken_direction(), "false 方向没走到 = gap");
        assert_eq!(b10.function, "foo");
        let b25 = p.branches.iter().find(|b| b.line == 25).expect("line 25");
        assert_eq!((b25.true_count, b25.false_count), (2, 7));
        assert!(!b25.has_untaken_direction());
        assert_eq!(b25.function, "bar", "区域按最近的 FN 归属");
        let foo = p.functions.iter().find(|f| f.name == "foo").expect("foo");
        assert_eq!(
            (foo.branches_total, foo.branches_covered, foo.branches_untaken),
            (1, 1, 1)
        );
        assert_eq!(foo.count, 3, "FNDA 命中数进 count");
    }

    #[test]
    fn empty_output_is_reported_as_possible_oom() {
        let err = parse_lcov_profile("  \n", "/x/").expect_err("空输出必须报错");
        let msg = format!("{err}");
        assert!(msg.contains("OOM") || msg.contains("为空"), "{msg}");
    }

    #[test]
    fn empty_taken_means_zero_not_missing() {
        let text = "SF:/x/a.c\nFN:1,f\nBRDA:1,0,0,-\nBRDA:1,0,1,-\nend_of_record\n";
        let p = parse_lcov_profile(text, "/x/").expect("ok");
        let b = &p.branches[0];
        assert_eq!((b.true_count, b.false_count), (0, 0));
        assert_eq!(b.count, 0);
        assert!(b.has_untaken_direction());
    }
}

#[cfg(test)]
mod module_key_tests {
    use super::*;

    /// 2026-11-28 openssl 实测：相对对象路径会让 `.`/`..` 进模块键，
    /// 使 `module_path_hit` 逻辑上不可能命中。
    #[test]
    fn module_of_normalizes_dotdot_paths() {
        assert_eq!(
            module_of("build/obj/../../crypto/x509/x509_vfy.c"),
            "crypto/x509"
        );
        assert_eq!(module_of("/w/openssl/src/crypto/asn1/a_int.c"), "crypto/asn1");
        assert_eq!(module_of("/w/x/src/lib.rs"), "(root)");
    }
}
