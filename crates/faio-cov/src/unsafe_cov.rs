//! unsafe 站点的逐行命中：回答"这一轮到底有没有执行进危险面"。
//!
//! 为什么要单独一模块（2026-11-28 复核 agent-136）：Rust 侧 65.7M execs 零崩溃，
//! 从报告上看不出是"目标干净"还是"压根没进 `unsafe` 行"。分支覆盖率回答不了这个：
//! `get_unchecked` 那种行通常没有分支。这里把 llvm-cov 的**区域命中**与
//! [`faio_core::unsafe_sites`] 的站点清单 join，得到"无守卫站点被执行的个数"。
//!
//! 判定口径：`unguarded_hit == 0 && unguarded_total > 0` → 这一路**没进危险面**，
//! 该 harness 的产出不能当"没发现"的证据；红灯应触发**按边界重写**，而不是判死。

use faio_core::unsafe_sites::{Guard, UnsafeSite};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// 一个被 join 出来的站点命中。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SiteHit {
    pub file: String,
    pub line: u32,
    pub callee: String,
    pub guard: Guard,
    pub hits: u64,
}

/// 一轮的 unsafe 覆盖结论。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UnsafeCovReport {
    pub total: usize,
    pub unguarded_total: usize,
    pub hit: usize,
    pub unguarded_hit: usize,
    /// 按站点排序（未命中在前，便于直接当重写指令用）。
    pub sites: Vec<SiteHit>,
}

impl UnsafeCovReport {
    /// 是否进过危险面。没有无守卫站点时返回 `None`（无从判断，不能当"没进"）。
    pub fn danger_zone_entered(&self) -> Option<bool> {
        if self.unguarded_total == 0 {
            None
        } else {
            Some(self.unguarded_hit > 0)
        }
    }

    /// 还没被任何一次执行碰到的无守卫站点个数。
    ///
    /// 与 [`Self::danger_zone_entered`] 的区别：那个只回答"有没有进过危险面"（0/1），
    /// 这个回答"还有多少没碰到" —— **部分命中也要出红灯**：39 个站点命中 1 个，
    /// 剩下 38 个仍然是"没进过的危险面"，不能因为 >=1 就不提示。
    pub fn unhit_unguarded(&self) -> usize {
        self.sites
            .iter()
            .filter(|s| s.guard.memory_safety_surface() && s.hits == 0)
            .count()
    }

    /// 给下一轮 harness 生成用的**重写指令**（红灯，不是判决书）。
    pub fn render_gate_instruction(&self) -> String {
        let mut out = String::new();
        out.push_str("## 覆盖门：执行没有进入危险面（必须重写 body）\n\n");
        out.push_str(&format!(
            "上一轮取证：无守卫 unchecked 站点被执行 **{}/{}** 个（总站点 {} 个）。\n\
             在这些站点被执行之前，本路的\"没有崩溃\"不构成任何证据。\n\n",
            self.unguarded_hit, self.unguarded_total, self.total
        ));
        out.push_str("必须做到的顺序是**先构造临界状态，再调用站点**：\n\n");
        for s in self
            .sites
            .iter()
            .filter(|s| s.guard.memory_safety_surface() && s.hits == 0)
            .take(12)
        {
            out.push_str(&format!(
                "- `{}:{}` `{}`：hits=0 —— 用边界参数（0 / len-1 / len / len+1 / cap-1 / cap / cap+1）\\
                 打到它，并保证前置状态（先 push 到接近满、再插/删/扩容）\n",
                s.file, s.line, s.callee
            ));
        }
        out.push_str(
            "\n如果某个站点确实无法从公开 API 达到：在 reason 里写明\"哪一条 + 卡在哪一步\"，\
             不要改用无关 API 凑覆盖率。\n",
        );
        out
    }
}

/// 扫 `<root>/src/**/*.rs` 得到站点清单（相对路径以 `root` 为基准）。
pub fn scan_tree(root: &Path) -> Vec<UnsafeSite> {
    fn walk(dir: &Path, root: &Path, out: &mut Vec<UnsafeSite>) {
        let Ok(rd) = std::fs::read_dir(dir) else {
            return;
        };
        for e in rd.flatten() {
            let path = e.path();
            if path.is_dir() {
                walk(&path, root, out);
                continue;
            }
            if path.extension().and_then(|x| x.to_str()) != Some("rs") {
                continue;
            }
            let Ok(text) = std::fs::read_to_string(&path) else {
                continue;
            };
            let rel = path
                .strip_prefix(root)
                .map(|p| p.display().to_string())
                .unwrap_or_else(|_| path.display().to_string());
            out.extend(faio_core::unsafe_sites::scan_source(&rel, &text));
        }
    }
    let mut out = Vec::new();
    walk(&root.join("src"), root, &mut out);
    out
}

/// 从 `llvm-cov export -format=text` 的 JSON 里抽 `(file, line) → 最大执行次数`。
///
/// 区域格式：`[line_start, col, line_end, col, count, file_idx, expanded_idx, kind]`。
/// 只保留 `marker` 前缀下的文件（crate 源码树），否则会把 std/依赖也算进来。
pub fn line_hits_from_export(text: &str, marker: &str) -> BTreeMap<(String, u32), u64> {
    let mut out: BTreeMap<(String, u32), u64> = BTreeMap::new();
    let Ok(v) = serde_json::from_str::<serde_json::Value>(text) else {
        return out;
    };
    let Some(entry) = v
        .get("data")
        .and_then(|d| d.as_array())
        .and_then(|a| a.first())
    else {
        return out;
    };
    let files: Vec<String> = entry
        .get("files")
        .and_then(|f| f.as_array())
        .map(|arr| {
            arr.iter()
                .map(|f| {
                    f.get("filename")
                        .and_then(|x| x.as_str())
                        .unwrap_or_default()
                        .to_string()
                })
                .collect()
        })
        .unwrap_or_default();
    let Some(funcs) = entry.get("functions").and_then(|f| f.as_array()) else {
        return out;
    };
    for func in funcs {
        let Some(regions) = func.get("regions").and_then(|r| r.as_array()) else {
            continue;
        };
        // **区域的 file_id 索引的是 function 自己的 `filenames`，不是全局 `files`**。
        // 实测（2026-11-28）：`ArrayVec::len` 的 regions 里 file_id=0，而全局 files[0]
        // 是 `arbitrary` 的 error.rs；用全局表会把命中全部过滤掉（hits 恒为 0）。
        let func_files: Vec<String> = func
            .get("filenames")
            .and_then(|f| f.as_array())
            .map(|a| {
                a.iter()
                    .map(|x| x.as_str().unwrap_or_default().to_string())
                    .collect()
            })
            .unwrap_or_default();
        for region in regions {
            let Some(arr) = region.as_array() else {
                continue;
            };
            if arr.len() < 6 {
                continue;
            }
            let (Some(start), Some(end)) = (arr[0].as_u64(), arr[2].as_u64()) else {
                continue;
            };
            let count = arr[4].as_u64().unwrap_or(0);
            if count == 0 {
                continue;
            }
            let Some(idx) = arr[5].as_u64().map(|i| i as usize) else {
                continue;
            };
            // 优先 function 自己的 filenames；没有才退回全局 files。
            let file = func_files
                .get(idx)
                .cloned()
                .or_else(|| files.get(idx).cloned());
            let Some(file) = file else {
                continue;
            };
            let file = &file;
            if !marker.is_empty() && !file.contains(marker) {
                continue;
            }
            // 区域可能跨很多行；只在"该行确实属于本区域"时记 max。
            for line in start..=end {
                let key = (file.clone(), u32::try_from(line).unwrap_or(u32::MAX));
                let slot = out.entry(key).or_insert(0);
                if count > *slot {
                    *slot = count;
                }
            }
        }
    }
    out
}

/// 站点清单 × 行命中 → 报告。文件用**后缀**匹配（站点是相对路径，命中的是绝对路径）。
pub fn join(sites: &[UnsafeSite], hits: &BTreeMap<(String, u32), u64>) -> UnsafeCovReport {
    let mut rep = UnsafeCovReport {
        total: sites.len(),
        ..Default::default()
    };
    let mut rows: Vec<SiteHit> = Vec::with_capacity(sites.len());
    for s in sites {
        let mut n = 0u64;
        for ((file, line), c) in hits {
            if *line == s.line && (file.ends_with(&s.file) || s.file.ends_with(file.as_str())) {
                n = n.max(*c);
            }
        }
        if s.guard.memory_safety_surface() {
            rep.unguarded_total += 1;
            if n > 0 {
                rep.unguarded_hit += 1;
            }
        }
        if n > 0 {
            rep.hit += 1;
        }
        rows.push(SiteHit {
            file: s.file.clone(),
            line: s.line,
            callee: s.callee.clone(),
            guard: s.guard,
            hits: n,
        });
    }
    rows.sort_by(|a, b| (a.hits > 0, &a.file, a.line).cmp(&(b.hits > 0, &b.file, b.line)));
    rep.sites = rows;
    rep
}

/// 便捷入口：给定 crate 根与导出文本，直接产出报告。
pub fn report_for(src_root: &Path, export_json: &str) -> UnsafeCovReport {
    let sites = scan_tree(src_root);
    if sites.is_empty() {
        return UnsafeCovReport::default();
    }
    let marker = src_root.display().to_string();
    let hits = line_hits_from_export(export_json, &marker);
    join(&sites, &hits)
}

/// 站点清单的 JSON 形态（落盘用；不含绝对路径）。
pub fn to_json(rep: &UnsafeCovReport, harness: &str, path: &Path) -> serde_json::Value {
    serde_json::json!({
        "schema_version": 1,
        "harness": harness,
        "source": "llvm-cov regions × unsafe_sites",
        "total": rep.total,
        "unguarded_total": rep.unguarded_total,
        "hit": rep.hit,
        "unguarded_hit": rep.unguarded_hit,
        "danger_zone_entered": rep.danger_zone_entered(),
        "profile": path.display().to_string(),
        "sites": rep.sites.iter().map(|s| serde_json::json!({
            "file": s.file,
            "line": s.line,
            "callee": s.callee,
            "guard": s.guard.label(),
            "hits": s.hits,
        })).collect::<Vec<_>>(),
    })
}

/// 汇总一轮的报告（多路并集）。
pub fn merge(reports: &[UnsafeCovReport]) -> UnsafeCovReport {
    let mut out = UnsafeCovReport::default();
    let mut seen: BTreeMap<(String, u32), SiteHit> = BTreeMap::new();
    for r in reports {
        out.total += r.total;
        out.unguarded_total += r.unguarded_total;
        out.hit += r.hit;
        out.unguarded_hit += r.unguarded_hit;
        for s in &r.sites {
            let e = seen
                .entry((s.file.clone(), s.line))
                .or_insert_with(|| s.clone());
            if s.hits > e.hits {
                e.hits = s.hits;
            }
        }
    }
    out.sites = seen.into_values().collect();
    out
}

/// 找出"没进危险面"的 harness（用于生成重写指令）。
pub fn gate_failures(per_lane: &[(String, UnsafeCovReport)]) -> Vec<(String, UnsafeCovReport)> {
    per_lane
        .iter()
        .filter(|(_, r)| r.danger_zone_entered() == Some(false))
        .cloned()
        .collect()
}

/// 需要出红灯的 harness：**只要还有未命中的无守卫站点就算**（部分命中也算）。
///
/// 为什么不用 [`gate_failures`]：那只在"一个都没命中"时亮灯。实测 arrayvec
/// 39 个无守卫站点命中 1 个 —— 按旧口径不亮灯，剩下 38 个危险面从此无人追。
pub fn guidance_lanes(per_lane: &[(String, UnsafeCovReport)]) -> Vec<(String, UnsafeCovReport)> {
    per_lane
        .iter()
        .filter(|(_, r)| r.unhit_unguarded() > 0)
        .cloned()
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn export_json() -> String {
        serde_json::json!({
            "type": "llvm.coverage.json.export",
            "version": "2.0.1",
            "data": [{
                "files": [
                    {"filename": "/w/crate/src/lib.rs"},
                    {"filename": "/rustc/std/src/lib.rs"}
                ],
                "functions": [{
                    "name": "parse",
                    "filenames": ["/w/crate/src/lib.rs"],
                    "regions": [
                        [10, 1, 12, 2, 7, 0, 0, 0],
                        [40, 1, 41, 2, 0, 0, 0, 0],
                        [50, 1, 50, 9, 3, 1, 1, 0]
                    ]
                }]
            }]
        })
        .to_string()
    }

    #[test]
    fn parses_regions_into_line_hits_and_skips_outside_marker() {
        let hits = line_hits_from_export(&export_json(), "/w/crate");
        assert_eq!(hits.get(&("/w/crate/src/lib.rs".to_string(), 10)), Some(&7));
        assert_eq!(hits.get(&("/w/crate/src/lib.rs".to_string(), 12)), Some(&7));
        assert_eq!(hits.get(&("/w/crate/src/lib.rs".to_string(), 40)), None, "count=0 不记");
        assert!(hits.keys().all(|(f, _)| f.contains("/w/crate")), "std 被过滤");
    }

    #[test]
    fn joins_sites_by_path_suffix_and_counts_unguarded_hits() {
        let sites = vec![
            UnsafeSite {
                file: "src/lib.rs".into(),
                line: 10,
                callee: "get_unchecked".into(),
                guard: Guard::None,
                guard_expr: None,
            },
            UnsafeSite {
                file: "src/lib.rs".into(),
                line: 40,
                callee: "set_len".into(),
                guard: Guard::None,
                guard_expr: None,
            },
            UnsafeSite {
                file: "src/lib.rs".into(),
                line: 11,
                callee: "get_unchecked".into(),
                guard: Guard::DebugAssert,
                guard_expr: None,
            },
        ];
        let hits = line_hits_from_export(&export_json(), "/w/crate");
        let rep = join(&sites, &hits);
        assert_eq!(rep.total, 3);
        assert_eq!(rep.unguarded_total, 2);
        assert_eq!(rep.unguarded_hit, 1, "只有 :10 被执行");
        assert_eq!(rep.hit, 2, ":10 与 :11 都命中（:11 从 10..12 区域拿到）");
        assert_eq!(rep.danger_zone_entered(), Some(true));
        // 未命中的排在前面，便于直接当重写指令
        assert_eq!(rep.sites[0].line, 40);
    }

    #[test]
    fn zero_unguarded_hits_is_a_red_light_with_rewrite_text() {
        let sites = vec![UnsafeSite {
            file: "src/lib.rs".into(),
            line: 40,
            callee: "set_len".into(),
            guard: Guard::None,
            guard_expr: None,
        }];
        let rep = join(&sites, &BTreeMap::new());
        assert_eq!(rep.danger_zone_entered(), Some(false));
        let text = rep.render_gate_instruction();
        assert!(text.contains("覆盖门"), "{text}");
        assert!(text.contains("`src/lib.rs:40`"), "{text}");
        assert!(text.contains("cap+1"), "{text}");
        assert!(text.contains("先构造临界状态"), "{text}");
    }

    #[test]
    fn no_unguarded_sites_means_unmeasurable_not_zero() {
        let rep = UnsafeCovReport {
            total: 1,
            unguarded_total: 0,
            ..Default::default()
        };
        assert_eq!(rep.danger_zone_entered(), None);
        assert!(gate_failures(&[("0001".into(), rep)]).is_empty());
    }

    #[test]
    fn merge_takes_union_by_site() {
        let a = UnsafeCovReport {
            total: 1,
            unguarded_total: 1,
            unguarded_hit: 0,
            sites: vec![SiteHit {
                file: "src/lib.rs".into(),
                line: 40,
                callee: "set_len".into(),
                guard: Guard::None,
                hits: 0,
            }],
            ..Default::default()
        };
        let mut b = a.clone();
        b.unguarded_hit = 1;
        b.sites[0].hits = 5;
        let m = merge(&[a, b]);
        assert_eq!(m.sites.len(), 1, "同站点合并");
        assert_eq!(m.sites[0].hits, 5, "取并集的最大命中");
        assert_eq!(m.unguarded_hit, 1);
    }
}
