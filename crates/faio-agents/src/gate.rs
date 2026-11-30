//! P0-A 第 1 步：准入白名单（GateReport / gate/<id>.json / verify_plan）。
//!
//! 设计要点：
//! - 准入是**单一咽喉**：`build_plans` 只接受 `admit_all` 返回的 id；
//! - 凭据按轮存放（`<out>/gate/`），key = 源码 sha + 二进制 sha + seeds sha + 协议 + 策略；
//! - 结构不合格 → `quarantined`；body（wrapper V1）发证据资格，Legacy 放行但 `evidence_eligible=false`；
//! - 本模块**不做 smoke**（第 3 步），只在报告里留 `soft_fails` 空集。

use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

pub const GATE_SCHEMA_VERSION: u32 = 1;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactKey {
    pub id: String,
    pub source_sha256: String,
    pub binary_sha256: String,
    pub seeds_sha256: String,
    pub protocol_version: ProtocolVersion,
    pub policy_hash: String,
}

impl ArtifactKey {
    /// 规范化 JSON（结构体字段顺序固定）的 sha256，64 hex。
    pub fn hash(&self) -> String {
        let s = format!(
            "{{\"id\":{},\"source\":{},\"binary\":{},\"seeds\":{},\"protocol\":{:?},\"policy\":{}}}",
            json_str(&self.id),
            json_str(&self.source_sha256),
            json_str(&self.binary_sha256),
            json_str(&self.seeds_sha256),
            self.protocol_version,
            json_str(&self.policy_hash)
        );
        sha256_hex(s.as_bytes())
    }
}

fn json_str(s: &str) -> String {
    serde_json::to_string(s).unwrap_or_else(|_| "\"\"".to_string())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProtocolVersion {
    Legacy,
    V1,
    Unknown,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum GateStage {
    Written,
    Compiled,
    Admitted,
    Quarantined,
    Ungated,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct GateReport {
    pub schema_version: u32,
    pub tool_version: String,
    pub key: ArtifactKey,
    pub stage: GateStage,
    pub admitted: bool,
    pub admit_reason: String,
    pub soft_fails: Vec<String>,
    pub evidence_eligible: bool,
    pub legacy: bool,
    pub protocol: ProtocolVersion,
    /// P0-A 第 3 步：fast/full smoke 结果（None = 未跑）。
    #[serde(default)]
    pub smoke: Option<SmokeReport>,
    pub created_at_unix: u64,
    pub updated_at_unix: u64,
    pub recovered_from_corrupt: bool,
}

pub enum LoadResult {
    Ok(GateReport),
    Missing,
    Corrupt { moved_to: PathBuf },
    FutureSchema { moved_to: PathBuf },
}

#[derive(Clone, Debug)]
pub struct GateStore {
    dir: PathBuf,
}

impl GateStore {
    pub fn new(out: &Path) -> Self {
        Self {
            dir: out.join("gate"),
        }
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    fn path(&self, id: &str) -> PathBuf {
        self.dir.join(format!("{id}.json"))
    }

    pub fn load(&self, id: &str) -> LoadResult {
        let p = self.path(id);
        let Ok(text) = std::fs::read_to_string(&p) else {
            return LoadResult::Missing;
        };
        let parsed: Result<GateReport, _> = serde_json::from_str(&text);
        match parsed {
            Ok(r) if r.schema_version > GATE_SCHEMA_VERSION => {
                let moved = self.rename_aside(&p, "future");
                LoadResult::FutureSchema { moved_to: moved }
            }
            Ok(r) if r.schema_version == GATE_SCHEMA_VERSION => LoadResult::Ok(r),
            _ => {
                let moved = self.rename_aside(&p, "corrupt");
                LoadResult::Corrupt { moved_to: moved }
            }
        }
    }

    fn rename_aside(&self, p: &Path, tag: &str) -> PathBuf {
        let stamp = now_unix();
        let dst = self.dir.join(format!(
            "{}.{}.{}",
            p.file_stem().map(|s| s.to_string_lossy()).unwrap_or_default(),
            tag,
            stamp
        ));
        let _ = std::fs::create_dir_all(&self.dir);
        let _ = std::fs::rename(p, &dst);
        dst
    }

    pub fn save(&self, r: &GateReport) -> Result<(), String> {
        std::fs::create_dir_all(&self.dir).map_err(|e| format!("建 gate 目录失败: {e}"))?;
        let p = self.path(&r.key.id);
        let tmp = p.with_extension("json.tmp");
        let body = serde_json::to_vec_pretty(r).map_err(|e| format!("序列化 gate 失败: {e}"))?;
        std::fs::write(&tmp, &body).map_err(|e| format!("写 gate 临时文件失败: {e}"))?;
        std::fs::rename(&tmp, &p).map_err(|e| format!("提交 gate 文件失败: {e}"))?;
        let md = format!(
            "# gate {} — {:?}\n\n- admitted: {}\n- reason: `{}`\n- key: `{}`\n- process: `{}`\n",
            r.key.id,
            r.stage,
            r.admitted,
            r.admit_reason,
            r.key.hash(),
            r.protocol_version_dbg()
        );
        let _ = std::fs::write(p.with_extension("md"), md);
        Ok(())
    }

    pub fn archive(&self, r: &GateReport) -> Result<(), String> {
        let hist = self.dir.join("history");
        std::fs::create_dir_all(&hist).map_err(|e| format!("建 gate/history 失败: {e}"))?;
        let key = r.key.hash();
        let p = hist.join(format!("{}.json", &key[..16]));
        let body = serde_json::to_vec_pretty(r).map_err(|e| format!("序列化 gate 失败: {e}"))?;
        std::fs::write(&p, body).map_err(|e| format!("写 history 失败: {e}"))
    }
}

impl GateReport {
    fn protocol_version_dbg(&self) -> &'static str {
        match self.protocol {
            ProtocolVersion::Legacy => "Legacy",
            ProtocolVersion::V1 => "V1",
            ProtocolVersion::Unknown => "Unknown",
        }
    }
}

/// 准入器：结构检查 + 源码副本一致性 + 协议文本检查（B4 的最小口径）。
pub struct Gate {
    out: PathBuf,
    src: PathBuf,
    /// 语言形状：二进制路径、compiled 副本路径、源码形态判定。
    ///
    /// 默认 Rust（`crate::lang::RustLanguage`）。换语言时由调用方 `with_lang` 注入——
    /// gate 本身不认识任何语言。
    lang: std::sync::Arc<dyn faio_core::HarnessShape>,
}

impl Gate {
    pub fn new(out: &Path, src: &Path) -> Self {
        Self {
            out: out.to_path_buf(),
            src: src.to_path_buf(),
            lang: std::sync::Arc::new(crate::lang::RustLanguage),
        }
    }

    /// 换语言。
    pub fn with_lang(mut self, lang: std::sync::Arc<dyn faio_core::HarnessShape>) -> Self {
        self.lang = lang;
        self
    }

    pub fn store(&self) -> GateStore {
        GateStore::new(&self.out)
    }

    fn binary(&self, id: &str) -> PathBuf {
        self.lang.binary_path(&self.src, id)
    }

    fn source(&self, id: &str) -> PathBuf {
        // 按扩展名解析：Rust 仍优先命中 `.rs`（行为不变），C 命中 `.c`。
        // 都找不到时回落到 `.rs`，让下游照原样报「找不到 harness」。
        let dir = self.out.join("harnesses");
        crate::lang::find_harness_source(&dir, id)
            .unwrap_or_else(|| dir.join(crate::lang::harness_source_name(id, "rs")))
    }

    fn compiled_source(&self, id: &str) -> PathBuf {
        self.lang.compiled_path(&self.src, id)
    }

    /// 深度台账的判定。
    ///
    /// 台账由编译工具写（`<out>/state/depth_fuzz_<id>.json`）。gate 只按 harness id 读文件，
    /// 所以必须校验它属于**当前这一个二进制**：否则上一版 body 的结论会套到新二进制上。
    ///
    /// 语义：
    /// - `Block`：台账与二进制一致 + `blocking:true` → 隔离；
    /// - `Note`：台账在但不可采信（探针失败 / sha 不符 / 旧版无 sha / 损坏）→ 只记 soft_fail；
    /// - `None`：没有台账（该语言没有深度探针）。
    fn depth_verdict(&self, id: &str, binary_sha256: &str) -> DepthVerdict {
        let p = self
            .out
            .join("state")
            .join(format!("depth_fuzz_{id}.json"));
        let Ok(text) = std::fs::read_to_string(&p) else {
            return if self.lang.has_depth_probe() {
                DepthVerdict::Missing {
                    reason: format!("depth_missing: 有深度探针但台账缺失（{}）", p.display()),
                }
            } else {
                DepthVerdict::NotApplicable
            };
        };
        let Ok(v) = serde_json::from_str::<serde_json::Value>(&text) else {
            return DepthVerdict::Note {
                note: "台账损坏，无法核对深度".to_string(),
                penalize: false,
            };
        };
        if v.get("status").and_then(|s| s.as_str()) == Some("probe_failed") {
            // **第四态必须可见**（2026-11-30 评审 R1）：探针跑了但不可用 ≠ 台账缺失，
            // 也不是"该语言没有探针"。单独落一份文件，轮级 facts 会统计它；
            // 否则 Rust 探针坏掉时证据被静默降级，而三个计数器全是 0。
            let dir = self.out.join("state");
            let _ = std::fs::create_dir_all(&dir);
            let why = v
                .get("reason")
                .and_then(|x| x.as_str())
                .unwrap_or("probe_failed")
                .replace('"', "'");
            let _ = std::fs::write(
                dir.join(format!("depth_probe_failed_{id}.json")),
                format!(
                    "{{\"harness\":\"{}\",\"probe_failed\":true,\"reason\":\"{}\"}}\n",
                    id, why
                ),
            );
            tracing::warn!(
                harness = %id,
                reason = %why,
                "深度探针不可用（probe_failed）：该路证据资格降级；已记 state/depth_probe_failed_{id}.json"
            );
            return DepthVerdict::Note {
                note: "探针 3 次无输出（probe_failed），本轮不判深度".to_string(),
                // 探针失败 = 这一路的深度完全没被验证，证据资格要降（fail-closed）。
                penalize: true,
            };
        }
        let ledger_sha = v
            .get("binary_sha256")
            .and_then(|s| s.as_str())
            .unwrap_or("");
        if ledger_sha.is_empty() {
            return DepthVerdict::Note {
                note: "台账没有绑定二进制哈希（旧版），不采信".to_string(),
                penalize: false,
            };
        }
        if ledger_sha != binary_sha256 {
            return DepthVerdict::Note {
                note: "台账属于另一个二进制（sha 不符），不采信".to_string(),
                penalize: false,
            };
        }
        let reason = v.get("reason").and_then(|r| r.as_str()).unwrap_or("");
        let blocking = v
            .get("blocking")
            .and_then(|b| b.as_bool())
            .unwrap_or_else(|| crate::lang::c::depth::is_blocking(reason));
        // CONTRACT 无效 → 这一轮没有锚点判定，`drive_anchor_not_hit` 根本不可能触发。
        // 不阻断（R1/0001 只是行号写错一行），但证据资格降级：修一行的成本远低于丢证据。
        let anchor = v.get("anchor").and_then(|a| a.as_str()).unwrap_or("");
        if anchor.starts_with("contract_invalid_no_drive") {
            // 连锚点名都抠不出来：这一路没有任何可验证的深度入口。
            // 不阻断（避免误杀），但证据资格降级——否则"CONTRACT 里什么都不写"就等价于免检。
            return DepthVerdict::Note {
                note: format!("{anchor}"),
                penalize: true,
            };
        }
        if anchor.starts_with("contract_invalid") {
            // **不降证据资格**：`evidence_eligible=false` 在 `findings_cmd` 里是"删除"——
            // 该 finding 连重放自证都进不去。而 R1/0001（唯一打到传输/解压层的一路、
            // 71 个目标函数）只是 CONTRACT 行号偏一行；用一行格式错误换掉全轮最深的证据，
            // 代价不对等。绕过面已经用另一条堵住：`probe_depth` 在校验失败时仍从原文
            // 抠出 DRIVE 名继续做锚点判定，所以 `drive_anchor_not_hit` 照样会触发。
            return DepthVerdict::Note {
                note: format!("{anchor}（CONTRACT 需修正；锚点判定已按原文 DRIVE 名尽力执行）"),
                penalize: false,
            };
        }
        if !blocking {
            return DepthVerdict::NotBlocking;
        }
        let target = v.get("state_steps").and_then(|x| x.as_u64()).unwrap_or(0);
        let entered = v
            .get("lib_functions_hit")
            .and_then(|x| x.as_u64())
            .unwrap_or(0);
        DepthVerdict::Block(format!(
            "{reason}（进入函数 {entered} 个，其中目标代码 {target} 个）"
        ))
    }

    fn seeds_sha(&self) -> String {
        std::fs::read(self.out.join("seeds/accepted.json"))
            .map(|b| sha256_hex(&b))
            .unwrap_or_else(|_| "none".to_string())
    }

    fn key(&self, id: &str, protocol: ProtocolVersion) -> Result<ArtifactKey, String> {
        let src = self.source(id);
        let bin = self.binary(id);
        let source_sha256 = std::fs::read(&src)
            .map(|b| sha256_hex(&b))
            .map_err(|e| format!("读 harness 源码失败: {e}"))?;
        let binary_sha256 = std::fs::read(&bin)
            .map(|b| sha256_hex(&b))
            .map_err(|e| format!("读二进制失败: {e}"))?;
        Ok(ArtifactKey {
            id: id.to_string(),
            source_sha256,
            binary_sha256,
            seeds_sha256: self.seeds_sha(),
            protocol_version: protocol,
            policy_hash: policy_hash(),
        })
    }

    /// 结构准入。`cached` 用于 key 未变时直接返回旧报告。
    pub fn admit(&self, id: &str) -> Result<GateReport, String> {
        let src = self.source(id);
        if !src.is_file() {
            return Ok(quarantined(self, id, "missing_source", ProtocolVersion::Unknown));
        }
        let bin = self.binary(id);
        if !bin.is_file() {
            return Ok(quarantined(self, id, "missing_binary", ProtocolVersion::Unknown));
        }
        let fresh = match (
            std::fs::metadata(&bin).and_then(|m| m.modified()),
            std::fs::metadata(&src).and_then(|m| m.modified()),
        ) {
            (Ok(b), Ok(s)) => b >= s,
            _ => false,
        };
        if !fresh {
            return Ok(quarantined(self, id, "stale_binary", ProtocolVersion::Unknown));
        }
        // B4 / 第 2 步：编译源必须等于"工具应从 body 生成的那份"。
        // body 形态 -> 生成的 wrapper；旧写法 -> 原样。注意不是"和 harnesses 源相同"：
        // wrapper 协议下两者本来就不同，相同反而说明工具没生成入口。
        let source_text = std::fs::read_to_string(&src).unwrap_or_default();
        let shape = self.lang.detect_shape(&source_text);
        // 与 compile sweep 共用同一口径（`HarnessShape::expected_compiled`），避免两份实现漂移。
        let Some(mut expected) = self.lang.expected_compiled(&source_text) else {
            return Ok(quarantined(
                self,
                id,
                "missing_harness_entry",
                ProtocolVersion::Unknown,
            ));
        };
        // **编译源还会被运行期预注入改一次**（2026-11-23 某 C 多媒体库实测）：
        // pipeline 在编译前会 `inject_mirror_record`（崩溃前落盘的镜像调用），
        // 于是"编译源"永远比"从 body 推出的 wrapper"多一行 →
        // gate 判 `source_copy_mismatch` 把**所有** harness 隔离。
        // 修法：对期望值施加同一个（幂等的）注入，再比对。
        if shape == faio_core::SourceShape::Body {
            // 走语言钩子：C 注入 `ffz_mirror_record`，Rust 恒等。
            expected = self.lang.inject_runtime_probe(expected);
        }
        let compiled = self.compiled_source(id);
        if !compiled.is_file() {
            return Ok(quarantined(
                self,
                id,
                "missing_compiled_source",
                ProtocolVersion::Unknown,
            ));
        }
        let same = std::fs::read(&compiled)
            .map(|b| b == expected.as_bytes())
            .unwrap_or(false);
        if !same {
            return Ok(quarantined(
                self,
                id,
                "source_copy_mismatch",
                ProtocolVersion::Unknown,
            ));
        }
        let protocol = if shape == faio_core::SourceShape::Body {
            ProtocolVersion::V1
        } else {
            ProtocolVersion::Legacy
        };
        let key = self.key(id, protocol)?;
        // **深度否决**（2026-11-29 专家复核 P0-4）：编译通过 + smoke 有边数 ≠ 打到目标代码。
        // 实测 `state/depth_fuzz_0003.json` 写着 `shallow:true, no_function_hit`，
        // 而 `gate/0003.json` 仍然 `admitted:true` —— gate 从来没读过这份台账。
        // 只对**阻断级**结论下手；台账必须绑定当前二进制（sha 一致），否则不采信。
        // 放在缓存之前：老缓存里没有深度结论。
        let mut depth_note: Option<String> = None;
        // 台账说"这路的深度结论不可采信/契约无效"时，**证据资格**要跟着降：
        // 否则 `drive_anchor_not_hit` 这条阻断规则可以被"把 CONTRACT 写坏"一跳跳过
        // （R1/0001、0004 就是这样），而台账看起来一切正常。
        // 只降证据资格、不阻断准入：0001 是唯一真正打到传输层的一路，扔掉它更贵。
        let mut evidence_penalized: Option<String> = None;
        match self.depth_verdict(id, &key.binary_sha256) {
            DepthVerdict::Block(detail) => {
                // **三次整改机会，之后放行**（2026-11-30 用户裁决）：深度否决一直
                // 卡同一路只是烧墙钟；第 4 次仍浅就放行，只记 soft_fail。
                let attempts = bump_depth_attempts(&self.out, id);
                if attempts <= 3 {
                    return Ok(quarantined_detail(
                        self,
                        id,
                        "depth_not_driving_target",
                        &detail,
                        protocol,
                    ));
                }
                depth_note = Some(format!(
                    "depth_gate_waived_after_3: 连续 {attempts} 次判浅，已放行（{detail}）"
                ));
            }
            DepthVerdict::Note { note, penalize } => {
                if penalize {
                    evidence_penalized = Some(note.clone());
                }
                depth_note = Some(note);
            }
            DepthVerdict::NotBlocking => {}
            // 该语言没有深度探针：账本必须**可见地**记一笔，不能默认等同"深"。
            DepthVerdict::NotApplicable => {
                // 只落**可见账本**，不进 soft_fails：soft_fail 会被下游当成"证据降级"，
                // 而"该语言没有探针"不是这一路的错。可见性由轮级 facts 的
                // `depth_unverified` 计数提供（见 round_invariants.json）。
                let dir = self.out.join("state");
                let _ = std::fs::create_dir_all(&dir);
                let _ = std::fs::write(
                    dir.join(format!("depth_unverified_{id}.json")),
                    format!(
                        "{{\"harness\":\"{}\",\"depth_unverified\":true,\"reason\":\"language_has_no_depth_probe\"}}\n",
                        id
                    ),
                );
            }
            // 有探针但台账缺失：管线缺陷，证据资格降级（fail-closed）。
            DepthVerdict::Missing { reason } => {
                evidence_penalized = Some(reason.clone());
                depth_note = Some(reason.clone());
                let dir = self.out.join("state");
                let _ = std::fs::create_dir_all(&dir);
                let _ = std::fs::write(
                    dir.join(format!("depth_missing_{id}.json")),
                    format!(
                        "{{\"harness\":\"{}\",\"depth_missing\":true,\"reason\":\"{}\"}}\n",
                        id,
                        reason.replace('\"', "'")
                    ),
                );
            }
        }
        let cached = self.check_cache(&key);
        if let Some(r) = cached {
            return Ok(r);
        }
        let now = now_unix();
        let (legacy, evidence, reason, stage) = match protocol {
            ProtocolVersion::V1 => (false, true, "structural_ok", GateStage::Admitted),
            _ => (true, false, "legacy_admitted", GateStage::Admitted),
        };
        let mut soft_fails = if legacy {
            vec!["legacy_protocol: 不参与 P-gate 证据（agent 仍自己写 fuzz_target!）".to_string()]
        } else {
            Vec::new()
        };
        // 深度台账"存在但不可采信"必须可见（探针失败 / sha 不符 / 旧版台账），
        // 否则门看起来在，实际是透明的。
        if let Some(note) = depth_note {
            soft_fails.push(format!("depth: {note}"));
        }
        let evidence = if let Some(note) = &evidence_penalized {
            soft_fails.push(format!(
                "evidence: {note}；本 harness 的 finding 不计入证据（修好 CONTRACT/探针后重新编译即恢复）"
            ));
            false
        } else {
            evidence
        };
        let report = GateReport {
            schema_version: GATE_SCHEMA_VERSION,
            tool_version: format!("{}", env!("CARGO_PKG_VERSION")),
            key,
            stage,
            admitted: true,
            admit_reason: reason.to_string(),
            soft_fails,
            evidence_eligible: evidence,
            legacy,
            protocol,
            smoke: None,
            created_at_unix: now,
            updated_at_unix: now,
            recovered_from_corrupt: false,
        };
        self.persist(&report)?;
        Ok(report)
    }

    /// 落盘准入/隔离报告：覆盖前若旧 key 不同则归档，避免审计链丢证据。
    pub fn persist(&self, report: &GateReport) -> Result<(), String> {
        let store = self.store();
        if let LoadResult::Ok(old) = store.load(&report.key.id) {
            if old.key.hash() != report.key.hash() {
                let _ = store.archive(&old);
            }
        }
        store.save(report)
    }

    fn check_cache(&self, key: &ArtifactKey) -> Option<GateReport> {
        let store = self.store();
        match store.load(&key.id) {
            // 只缓存 admitted 报告：Quarantined 若被当缓存返回，源码修好后仍会被拒。
            LoadResult::Ok(r) if r.key.hash() == key.hash() && r.admitted => Some(r),
            _ => None,
        }
    }

    pub fn quarantine_dropped(&self, id: &str, reason: &str) -> GateReport {
        quarantined(self, id, reason, ProtocolVersion::Unknown)
    }

    /// 批量准入：ready 逐个 admit；dropped 写 quarantined 报告。
    /// 返回（admitted 的 (id, key_hash)，全部报告）。
    pub fn admit_all(
        &self,
        ready: &[String],
        dropped: &[String],
    ) -> (Vec<(String, String)>, Vec<GateReport>) {
        let mut admitted = Vec::new();
        let mut reports = Vec::new();
        for id in ready {
            match self.admit(id) {
                Ok(r) => {
                    if r.admitted {
                        admitted.push((id.clone(), r.key.hash()));
                    } else {
                        // 隔离决定必须落盘：没有 gate/<id>.json 就无法事后审计，
                        // 报告里的一句 quarantined 也不算证据。
                        let _ = self.persist(&r);
                    }
                    reports.push(r);
                }
                Err(e) => tracing::warn!(harness = %id, error = %e, "准入失败（不进入 campaign）"),
            }
        }
        for id in dropped {
            let r = self.quarantine_dropped(id, "dropped_repair_failures");
            let _ = self.store().save(&r);
            reports.push(r);
        }
        (admitted, reports)
    }

    /// 执行器侧二次校验：报告必须存在、admitted、plan 的 gate_key 与报告 key 一致、
    /// 且二进制 sha 与报告一致（防止"源码/种子变了但 key 没变"）。
    pub fn verify_plan(&self, plan: &crate::campaign::CampaignPlan) -> Result<(), String> {
        let store = self.store();
        let report = match store.load(&plan.id) {
            LoadResult::Ok(r) => r,
            _ => return Err(format!("找不到 gate 报告: {}", plan.id)),
        };
        if !report.admitted {
            return Err(format!(
                "gate 拒绝: {} ({})",
                plan.id, report.admit_reason
            ));
        }
        if report.key.hash() != plan.gate_key {
            return Err(format!(
                "gate key 不一致（报告已失效）: {}",
                plan.id
            ));
        }
        let bin_sha = std::fs::read(&plan.binary)
            .map(|b| sha256_hex(&b))
            .map_err(|e| format!("读二进制失败: {e}"))?;
        if bin_sha != report.key.binary_sha256 {
            return Err(format!("二进制与 gate 报告不一致: {}", plan.id));
        }
        Ok(())
    }
}

fn quarantined(gate: &Gate, id: &str, reason: &str, protocol: ProtocolVersion) -> GateReport {
    let key = gate.key(id, protocol).unwrap_or_else(|_| ArtifactKey {
        id: id.to_string(),
        source_sha256: "none".into(),
        binary_sha256: "none".into(),
        seeds_sha256: gate.seeds_sha(),
        protocol_version: protocol,
        policy_hash: policy_hash(),
    });
    let now = now_unix();
    GateReport {
        schema_version: GATE_SCHEMA_VERSION,
        tool_version: env!("CARGO_PKG_VERSION").to_string(),
        key,
        stage: GateStage::Quarantined,
        admitted: false,
        admit_reason: reason.to_string(),
        soft_fails: Vec::new(),
        evidence_eligible: false,
        legacy: false,
        protocol,
        smoke: None,
        created_at_unix: now,
        updated_at_unix: now,
        recovered_from_corrupt: false,
    }
}

/// 深度台账的判定结果（见 [`Gate::depth_verdict`]）。
enum DepthVerdict {
    /// 台账与当前二进制一致，且是阻断级结论。
    Block(String),
    /// 台账在但不可采信：记 soft_fail，不阻断；`penalize=true` 时连证据资格一起降。
    Note { note: String, penalize: bool },
    /// 有台账、结论不阻断（深度够 / 只是 advisory）。
    NotBlocking,
    /// 该语言**没有**深度探针（Rust 现状）：账本记 `depth_unverified`，不惩罚。
    NotApplicable,
    /// 该语言**有**探针但台账缺失/写失败：这是管线缺陷，降证据资格。
    Missing { reason: String },
}

/// 深度否决次数计数器（`state/depth_attempts_<id>.json`）。
///
/// 用户裁决（2026-11-30）：同一路因深度连续被否决最多 3 次，之后放行——
/// 否则会一直烧墙钟换同一个结论。
fn bump_depth_attempts(out: &std::path::Path, id: &str) -> u32 {
    let dir = out.join("state");
    let p = dir.join(format!("depth_attempts_{id}.json"));
    let mut n = std::fs::read_to_string(&p)
        .ok()
        .and_then(|t| serde_json::from_str::<serde_json::Value>(&t).ok())
        .and_then(|v| v.get("attempts").and_then(|x| x.as_u64()))
        .unwrap_or(0) as u32;
    n = n.saturating_add(1);
    let _ = std::fs::create_dir_all(&dir);
    let _ = std::fs::write(
        &p,
        format!("{{\"harness\":\"{}\",\"attempts\":{}}}\n", id, n),
    );
    n
}

/// 带细节的隔离：`admit_reason` 给机器看，`soft_fails` 给人看。
fn quarantined_detail(
    gate: &Gate,
    id: &str,
    reason: &str,
    detail: &str,
    protocol: ProtocolVersion,
) -> GateReport {
    let mut r = quarantined(gate, id, reason, protocol);
    r.soft_fails.push(format!("depth: {detail}"));
    r
}

fn policy_hash() -> String {
    // v3：加深度否决 → 旧缓存（没有深度结论的 admitted 报告）必须失配重算。
    sha256_hex(
        b"policy-v3:structural=1;smoke=none;protocol=wrapper-v1;legacy=admit-no-evidence;depth=blocking",
    )
}

fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// 去注释与字符串字面量，避免 `body.contains("Unstructured")` 被注释绕过。
pub fn strip_comments_and_strings(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    let mut in_str = false;
    let mut in_block = false;
    while let Some(c) = chars.next() {
        if in_block {
            if c == '*' && chars.peek() == Some(&'/') {
                chars.next();
                in_block = false;
            }
            continue;
        }
        if in_str {
            if c == '\\' {
                chars.next();
            } else if c == '"' {
                in_str = false;
            }
            continue;
        }
        if c == '/' {
            match chars.peek() {
                Some('/') => {
                    for x in chars.by_ref() {
                        if x == '\n' {
                            out.push('\n');
                            break;
                        }
                    }
                    continue;
                }
                Some('*') => {
                    chars.next();
                    in_block = true;
                    continue;
                }
                _ => {}
            }
        }
        if c == '"' {
            in_str = true;
            continue;
        }
        out.push(c);
    }
    out
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::Digest;
    let mut h = sha2::Sha256::new();
    h.update(bytes);
    let mut s = String::with_capacity(64);
    for b in h.finalize() {
        s.push_str(&format!("{b:02x}"));
    }
    s
}


// ---------------------------------------------------------------------------
// P0-A 第 3 步：smoke 闸门（fast = 空 corpus；full = seeded）
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SmokeMode {
    Off,
    Fast,
    Full,
}

#[derive(Debug, Clone)]
pub struct SmokeConfig {
    pub mode: SmokeMode,
    pub fast_secs: u64,
    pub full_secs: u64,
    pub min_execs_fast: u64,
    pub min_execs_full: u64,
}

impl Default for SmokeConfig {
    fn default() -> Self {
        Self {
            // 默认 fast：每个 admitted 槽位跑一次空 corpus 冒烟，禁止 `smoke: null` 也能准入。
            // 5s × 槽位是可控成本；要关闭显式设 FAIO_GATE_SMOKE=off。
            mode: SmokeMode::Fast,
            fast_secs: 5,
            full_secs: 300,
            min_execs_fast: 1_000,
            min_execs_full: 1_000_000,
        }
    }
}

impl SmokeConfig {
    /// `FAIO_GATE_SMOKE=off|fast|full`；未设置默认 fast（不再允许 `smoke: null` 准入）。
    pub fn from_env() -> Self {
        let mut c = Self::default();
        c.mode = match std::env::var("FAIO_GATE_SMOKE")
            .unwrap_or_default()
            .to_ascii_lowercase()
            .as_str()
        {
            "off" | "0" | "none" => SmokeMode::Off,
            "full" => SmokeMode::Full,
            _ => SmokeMode::Fast,
        };
        if let Ok(v) = std::env::var("FAIO_SMOKE_FAST_SECS") {
            if let Ok(n) = v.parse::<u64>() {
                if n > 0 {
                    c.fast_secs = n;
                }
            }
        }
        if let Ok(v) = std::env::var("FAIO_SMOKE_FULL_SECS") {
            if let Ok(n) = v.parse::<u64>() {
                if n > 0 {
                    c.full_secs = n;
                }
            }
        }
        if let Ok(v) = std::env::var("FAIO_SMOKE_MIN_EXECS") {
            if let Ok(n) = v.parse::<u64>() {
                if n > 0 {
                    c.min_execs_fast = n;
                    c.min_execs_full = n;
                }
            }
        }
        c
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct SmokeReport {
    pub harness_id: String,
    pub mode: String,
    pub duration_s: u64,
    pub execs: Option<u64>,
    pub coverage: Option<u64>,
    pub features: Option<u64>,
    pub crashes: u64,
    pub stats_present: bool,
    pub timed_out: bool,
    pub exit: i32,
    pub passed: bool,
    pub reason: String,
}

/// smoke 崩溃产物的可审计副本目录（相对 round 根）。
fn gate_crash_dir(work: &Path) -> PathBuf {
    work.parent()
        .and_then(|p| p.parent())
        .and_then(|p| p.parent())
        .map(|round| round.join("crash_reports/smoke"))
        .unwrap_or_else(|| work.join("crash_reports"))
}


/// smoke 的"前置条件嫌疑"判定（纯函数，便于单测）。
///
/// 只做**标注**，不改变 `passed`（2026-11-25 复核 B-2）：`execs` 分不开
/// "漏 init 的 harness"与"真在空输入上崩的库"。归属交给 campaign/triage。
pub fn precondition_suspect_reason(
    execs: Option<u64>,
    crashes: u64,
    stats_present: bool,
    timed_out: bool,
    limit: u64,
) -> Option<String> {
    if crashes == 0 || !stats_present || timed_out {
        return None;
    }
    let n = execs.unwrap_or(0);
    if n >= limit {
        return None;
    }
    Some(format!(
        "precondition_suspect: 崩在库内但 execs={n}（<{limit}）——先怀疑前置条件\
         （init/callbacks/宿主全局态），仍交 campaign/triage 判"
    ))
}

async fn run_smoke(
    runner: &dyn crate::tool::CommandRunner,
    binary: &Path,
    work: &Path,
    mode: SmokeMode,
    secs: u64,
    min_execs: u64,
    seeds: &[PathBuf],
) -> SmokeReport {
    let dir = work.join(match mode {
        SmokeMode::Full => "full",
        _ => "fast",
    });
    let corpus = dir.join("corpus");
    let artifacts = dir.join("artifacts");
    let _ = std::fs::create_dir_all(&corpus);
    let _ = std::fs::create_dir_all(&artifacts);
    if !seeds.is_empty() {
        for s in seeds {
            if let Some(name) = s.file_name() {
                let _ = std::fs::copy(s, corpus.join(name));
            }
        }
    }
    let mut report = SmokeReport {
        mode: if matches!(mode, SmokeMode::Full) {
            "seeded".to_string()
        } else {
            "empty".to_string()
        },
        duration_s: secs,
        ..SmokeReport::default()
    };
    let _ = std::fs::create_dir_all(work);
    if !binary.is_file() {
        report.reason = "missing_binary".to_string();
        return report;
    }
    let spec = crate::tool::ShellSpec {
        command: format!(
            // -ignore_timeouts/-ignore_ooms：单输入病态不该让 smoke 直接被杀
            //（readline 实测：一次超时就 no_final_stats → 整路隔离）。
            "{}'{}' -max_total_time={} -ignore_timeouts=1 -ignore_ooms=1 -print_final_stats=1 -artifact_prefix={}/ '{}'",
            aslr_off_prefix(),
            binary.display(),
            secs.max(1),
            artifacts.display(),
            corpus.display()
        ),
        cwd: binary.parent().unwrap_or(Path::new(".")).to_path_buf(),
        timeout: std::time::Duration::from_secs(secs.saturating_mul(2).saturating_add(60)),
    };
    match runner.run(&spec).await {
        Ok(o) => {
            let text = format!("{}\n{}", o.stdout, o.stderr);
            let stats = faio_core::fuzzlog::final_stats(&text);
            report.execs = stats.execs;
            report.coverage = stats.coverage;
            report.features = stats.features;
            // 只有 crash-*/leak-* 算崩溃；把 oom-/timeout-/slow-unit- 计成
            // smoke crash 会把真实 harness 误隔离（tiff-1 的 fuzzer_0003 就是 oom）。
            report.crashes = std::fs::read_dir(&artifacts)
                .map(|it| {
                    it.flatten()
                        .filter(|e| {
                            let name = e.file_name().to_string_lossy().into_owned();
                            e.path().is_file()
                                && (name.starts_with("crash-") || name.starts_with("leak-"))
                        })
                        .count() as u64
                })
                .unwrap_or(0);
            if report.crashes > 0 {
                // 证据不得静默消失：smoke 崩溃产物复制到 crash_reports/smoke_<id>/。
                let dest = gate_crash_dir(work);
                let _ = std::fs::create_dir_all(&dest);
                if let Ok(entries) = std::fs::read_dir(&artifacts) {
                    for entry in entries.flatten() {
                        if let Some(name) = entry.file_name().to_str() {
                            let _ = std::fs::copy(entry.path(), dest.join(name));
                        }
                    }
                }
            }
            // smoke 只要求“跑了 + 退出干净”；coverage 行在空 corpus 短跑里可能没有。
            report.stats_present = stats.execs.is_some();
            report.timed_out = o.timed_out;
            report.exit = o.status;
            // smoke 是"活性检查"，不是"无崩溃证明"。策略（2026-11-15 明确，与代码一致）：
            //  · 崩溃**来自库**（触发帧不在 harness）→ 放行，交给 campaign/triage 判；
            //  · 崩溃**来自 harness 自身** → 隔离：那不是库的证据，放行只会烧 fuzz 预算；
            //  · execs 低只是慢，不是违约，不因此隔离。
            // 归属判定与 triage.rs 共用同一个 crash_is_harness_defect，避免两套口径打架。
            let crashes_are_evidence = report.crashes > 0;
            // 崩溃先判归属：触发帧在 harness 自身 → 那是 harness 缺陷，不是库的证据。
            let harness_defect = if crashes_are_evidence {
                crate::triage::crash_is_harness_defect(&text)
            } else {
                None
            };
            // 单输入超时（libFuzzer 自己 abort）→ 没有 stat:: 汇总，但也没崩溃。
            // 这既不是 harness 缺陷，也不是库的证据 → 放行并标注，别隔离整路。
            let slow_input_only = !report.stats_present
                && !report.timed_out
                && report.crashes == 0
                && harness_defect.is_none()
                && artifacts
                    .read_dir()
                    .map(|it| {
                        it.flatten().any(|e| {
                            let n = e.file_name().to_string_lossy().into_owned();
                            n.starts_with("timeout-") || n.starts_with("slow-unit-")
                        })
                    })
                    .unwrap_or(false);
            report.passed = (report.stats_present
                && !report.timed_out
                && (report.exit == 0 || crashes_are_evidence)
                && harness_defect.is_none())
                || slow_input_only;
            report.reason = if let Some(frame) = &harness_defect {
                format!("harness_defect: 触发帧在 harness 自身（{frame}）")
            } else if report.passed {
                if slow_input_only {
                    "slow_input_only（个别输入超时，无统计但无崩溃）".to_string()
                } else {
                    "ok".to_string()
                }
            } else if report.crashes > 0 {
                format!("crashed ({} artifact(s)，证据留给 campaign triage)", report.crashes)
            } else if !report.stats_present {
                "no_final_stats".to_string()
            } else if report.timed_out {
                "timed_out".to_string()
            } else if report.exit != 0 {
                // `exit=-1` 是被信号杀死，看不出是 SIGSEGV / SIGKILL(OOM) / 退出期崩溃。
                // 带上 stderr 首行与 oom 产物数，省掉一轮"到底是什么"的排查。
                let oom = std::fs::read_dir(&artifacts)
                    .map(|it| {
                        it.flatten()
                            .filter(|e| e.file_name().to_string_lossy().starts_with("oom-"))
                            .count()
                    })
                    .unwrap_or(0);
                let hint: String = o
                    .stderr
                    .lines()
                    .find(|l| !l.trim().is_empty())
                    .unwrap_or("")
                    .chars()
                    .take(160)
                    .collect();
                format!(
                    "exit={} (oom_artifacts={oom}; stderr={})",
                    report.exit,
                    if hint.is_empty() { "<空>" } else { hint.as_str() }
                )
            } else {
                format!(
                    "too_slow: execs={} < min={min_execs}",
                    report.execs.unwrap_or(0)
                )
            };
        // **前置条件嫌疑只做标注，不判死**（2026-11-25 复核 B-2）：`execs` 分不开
        // "漏 init 的 harness"和"真在空输入上崩的库"，后者恰恰是本仓最想要的那类证据
        // （128 字节以内的畸形容器 PoC 就是这样）。归属交给 campaign/triage；
        // 这里只把信号留给下一轮提示词与精英选择（`select_elite` 对
        // `execs<200 && crashes>0` 的槽不作为精英候选）。
        // 阈值可用 `FAIO_SMOKE_PRECONDITION_EXECS` 覆盖（默认 200）。
        if harness_defect.is_none() {
            let limit: u64 = std::env::var("FAIO_SMOKE_PRECONDITION_EXECS")
                .ok()
                .and_then(|v| v.parse().ok())
                .filter(|n| *n > 0)
                .unwrap_or(200);
            if let Some(flag) = precondition_suspect_reason(
                report.execs,
                report.crashes,
                report.stats_present,
                report.timed_out,
                limit,
            ) {
                report.reason = if report.reason.is_empty() || report.reason == "ok" {
                    flag
                } else {
                    format!("{flag}；{}", report.reason)
                };
            }
        }
        }
        Err(e) => {
            report.timed_out = true;
            report.reason = format!("runner_error: {e}");
        }
    }
    report
}

impl Gate {
    fn smoke_work(&self, id: &str) -> PathBuf {
        self.out
            .join("fuzzers")
            .join(format!("fuzzer_{id}"))
            .join("smoke")
    }

    /// 把 smoke 结论写回 gate 报告；失败则把报告降为 Quarantined。
    pub fn record_smoke(&self, id: &str, report: &SmokeReport) -> Result<(), String> {
        let store = self.store();
        let mut r = match store.load(id) {
            LoadResult::Ok(r) => r,
            _ => return Err(format!("找不到 gate 报告: {id}")),
        };
        if !report.passed {
            r.stage = GateStage::Quarantined;
            r.admitted = false;
            r.evidence_eligible = false;
            r.admit_reason = format!("smoke_failed: {}", report.reason);
        } else if report.reason.contains("too_slow") {
            // 活性下限只作告警，不作为隔离理由（慢目标不是违约）。
            r.soft_fails.push(format!("smoke: {}", report.reason));
        }
        r.smoke = Some(report.clone());
        r.updated_at_unix = now_unix();
        // **smoke × 模型主张对撞**（2026-11-26）：模型在 reasoning 里写的
        // "这是 harness 缺陷/前置条件缺失"过去没有任何读者；这里在拿到 smoke
        // 结果后补一次机械对撞，写进 `state/reasoning.jsonl` 的 `smoke_check` 记录。
        crate::reasoning::append_smoke_check(&self.out, id, report.execs, report.crashes);
        store.save(&r)
    }
}

/// 对已准入槽位跑 fast/full smoke；失败的槽位从白名单移除并把报告降为 Quarantined。
/// 返回（通过的 `(id, key)`，失败的报告）。
/// ASan 的影子内存与高熵 ASLR 冲突，会让 fuzz 二进制**随机**启动即 SIGSEGV
/// （零输出、`no_final_stats`）。WSL 实测约 12.5%，关掉 ASLR 后 0/8。
///
/// `setarch -R` 走 `personality(ADDR_NO_RANDOMIZE)`，**不需要 root**，所以这个
/// 修法可以进代码、跟着仓库走；而 `sysctl vm.mmap_rnd_bits` 那种环境级改动
/// 别人复现不了。
/// `setarch -R ` 前缀（关 ASLR），没有就返回空串。必须是绝对路径：子进程不保证继承 PATH。
///
/// 所有"起 fuzz 二进制"的地方都必须用它。ASan 在高熵 ASLR 下会随机启动即 SIGSEGV
/// （本机实测 15%：20 次里 3 次 139）。漏一处就把健康 harness 误判成崩溃——
/// 2026-11-14 空输入探针正是漏了这一处，global 层整层被拒。
/// 这条 stderr 是不是"缺共享库"导致的启动失败。
///
/// 为什么必须单独识别（2026-11-21 v12 实测）：Builder 把依赖装到本地前缀
/// （`apt-get download` + `dpkg-deb -x`，无 root 的正确做法），`-L` 让**链接**
/// 成功，但运行时动态链接器不看 `-L`：
///   `error while loading shared libraries: libde265.so.0: cannot open ...`
/// → `exit=127`。而 gate 把它当成"ASLR 噪声"重试 2 次后隔离，
/// 4 个槽全灭 → `no_campaign` → 5 次 R1 重试、5.53M token、0 产出。
///
/// 这类失败**重试一万次也一样**，必须硬失败并把缺失的库名打出来。
pub fn is_missing_shared_library(stderr: &str) -> bool {
    stderr.contains("error while loading shared libraries")
}

/// 从 stderr 里取出缺失的 .so 名字（用于报错文案）。
pub fn missing_shared_libraries(stderr: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for line in stderr.lines() {
        if !line.contains("error while loading shared libraries") {
            continue;
        }
        // `... shared libraries: libde265.so.0: cannot open shared object file`
        if let Some(rest) = line.split("shared libraries:").nth(1) {
            let name = rest.trim().split(':').next().unwrap_or("").trim();
            if !name.is_empty() && !out.iter().any(|x| x == name) {
                out.push(name.to_string());
            }
        }
    }
    out
}

pub fn aslr_off_prefix() -> &'static str {
    for p in ["/usr/bin/setarch", "/bin/setarch"] {
        if std::path::Path::new(p).is_file() {
            return "setarch -R ";
        }
    }
    ""
}

pub async fn smoke_admit(
    gate: &Gate,
    runner: &dyn crate::tool::CommandRunner,
    admitted: Vec<(String, String)>,
    cfg: &SmokeConfig,
) -> (Vec<(String, String)>, Vec<SmokeReport>) {
    if cfg.mode == SmokeMode::Off {
        return (admitted, Vec::new());
    }
    let (secs, min_execs) = match cfg.mode {
        SmokeMode::Full => (cfg.full_secs, cfg.min_execs_full),
        _ => (cfg.fast_secs, cfg.min_execs_fast),
    };
    let accepted: std::collections::BTreeMap<String, Vec<String>> =
        std::fs::read_to_string(gate.out.join("seeds/accepted.json"))
            .ok()
            .and_then(|t| serde_json::from_str(&t).ok())
            .unwrap_or_default();
    let mut kept = Vec::new();
    let mut failed = Vec::new();
    for (id, key) in admitted {
        let seeds: Vec<PathBuf> = if matches!(cfg.mode, SmokeMode::Full) {
            accepted
                .get(&id)
                .map(|names| names.iter().map(|n| gate.out.join("seeds").join(n)).collect())
                .unwrap_or_default()
        } else {
            Vec::new()
        };
        let mut report = run_smoke(
            runner,
            &gate.binary(&id),
            &gate.smoke_work(&id),
            cfg.mode,
            secs,
            min_execs,
            &seeds,
        )
        .await;
        // ASLR 会让同一二进制约 12-15% 的启动直接 SIGSEGV 且零输出（本文件旧注释自己写过）。
        // "非零退出 + 没有 crash/oom 产物 + 没有任何 sanitizer 输出" = 环境噪声，重试最多 2 次。
        // **缺共享库不是噪声，重试一万次也一样**（2026-11-21 v12 实测）：
        // Builder 把依赖装到本地前缀（`apt-get download` + `dpkg-deb -x`），
        // `-L` 让链接成功，但运行时动态链接器不看 `-L`：
        //   `error while loading shared libraries: libde265.so.0: cannot open ...`
        // → exit=127。旧逻辑把它当"ASLR 噪声"重试 2 次后隔离，
        // 4 个槽全灭 → no_campaign → 5 次 R1 重试、5.53M token、0 产出。
        // exit=127 + "error while loading shared libraries" = 缺 .so，
        // 不是 ASLR 噪声。把原因写进 report.reason 并**跳过重试**
        // （下面的 while 条件会因 `missing_so` 为 true 而直接不进入）。
        let missing_so = !report.passed
            && report.exit == 127
            && is_missing_shared_library(&report.reason);
        if missing_so {
            let libs = missing_shared_libraries(&report.reason);
            let reason = format!(
                "missing_shared_library: {}（链接期 -L 生效但运行期无 rpath；\
                 需要在链接行加 -Wl,-rpath 或设置 LD_LIBRARY_PATH）",
                if libs.is_empty() {
                    "未知 .so".to_string()
                } else {
                    libs.join(", ")
                }
            );
            tracing::error!(
                harness = %id,
                missing = ?libs,
                "smoke 因缺共享库失败（exit=127）：这不是 ASLR 噪声，不重试"
            );
            report.reason = reason;
            report.passed = false;
        }
        let mut attempt = 0;
        while attempt < 2
            && !report.passed
            && !report.timed_out
            && report.exit != 0
            && report.crashes == 0
            && !missing_so
        {
            attempt += 1;
            tracing::warn!(
                harness = %id,
                exit = report.exit,
                attempt,
                "smoke 非零退出且无产物（疑似 ASLR 噪声），重试"
            );
            report = run_smoke(
                runner,
                &gate.binary(&id),
                &gate.smoke_work(&id),
                cfg.mode,
                secs,
                min_execs,
                &seeds,
            )
            .await;
        }
        report.harness_id = id.clone();
        if let Err(e) = gate.record_smoke(&id, &report) {
            tracing::warn!(harness = %id, error = %e, "写 smoke 结论失败（不阻塞）");
        }
        if report.passed {
            kept.push((id, key));
        } else {
            tracing::warn!(
                harness = %id,
                reason = %report.reason,
                execs = ?report.execs,
                "smoke 未通过：隔离该槽位"
            );
            failed.push(report);
        }
    }
    (kept, failed)
}

#[cfg(test)]
mod depth_attempts_tests {
    use super::*;

    #[test]
    fn depth_attempts_increment_and_persist() {
        let d = std::env::temp_dir().join(format!("ff_depth_att_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        assert_eq!(bump_depth_attempts(&d, "0001"), 1);
        assert_eq!(bump_depth_attempts(&d, "0001"), 2);
        assert_eq!(bump_depth_attempts(&d, "0001"), 3);
        assert_eq!(bump_depth_attempts(&d, "0002"), 1, "按 harness 独立计数");
        let _ = std::fs::remove_dir_all(&d);
    }
}

mod tests {
    use super::*;

    #[test]
    fn strip_ignores_comments_and_strings() {
        let src = "// Unstructured::new(\nfn main() { let s = \"Unstructured::new(\"; }\n";
        let s = strip_comments_and_strings(src);
        assert!(!s.contains("Unstructured::new("), "{s}");
        let ok = "fn main() { let mut u = arbitrary::Unstructured::new(data); }";
        assert!(strip_comments_and_strings(ok).contains("Unstructured::new("));
    }

    #[test]
    fn key_changes_with_each_component() {
        let mut k = ArtifactKey {
            id: "0001".into(),
            source_sha256: "a".into(),
            binary_sha256: "b".into(),
            seeds_sha256: "c".into(),
            protocol_version: ProtocolVersion::V1,
            policy_hash: policy_hash(),
        };
        let h = k.hash();
        k.binary_sha256 = "d".into();
        assert_ne!(h, k.hash());
        k.binary_sha256 = "b".into();
        k.protocol_version = ProtocolVersion::Legacy;
        assert_ne!(h, k.hash());
    }

    #[test]
    fn admit_all_persists_quarantine_reports() {
        let base = std::env::temp_dir().join(format!("ff-gate-q-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let out = base.join("out");
        let src = base.join("src");
        std::fs::create_dir_all(&out).unwrap();
        std::fs::create_dir_all(&src).unwrap();
        let gate = Gate::new(&out, &src);
        let (admitted, reports) = gate.admit_all(&["0001".to_string()], &[]);
        assert!(admitted.is_empty());
        assert_eq!(reports.len(), 1);
        assert!(!reports[0].admitted);
        if let LoadResult::Ok(saved) = gate.store().load("0001") {
            assert_eq!(saved.stage, GateStage::Quarantined);
            assert!(!saved.admitted);
            assert!(
                matches!(saved.admit_reason.as_str(), "missing_binary" | "missing_source"),
                "{}",
                saved.admit_reason
            );
        } else {
            panic!("隔离报告必须落盘到 gate/<id>.json");
        }
        let _ = std::fs::remove_dir_all(&base);
    }

    /// 回归（2026-11-29 专家复核 P0-4）：gate 必须消费深度台账。
    /// 实测 `depth_fuzz_0003.json` 写着 `no_function_hit`，而 `gate/0003.json` 仍 admitted。
    #[test]
    fn depth_ledger_blocks_admission() {
        let base = std::env::temp_dir().join(format!("ff-gate-depth-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let out = base.join("out");
        let src = base.join("src");
        std::fs::create_dir_all(out.join("harnesses")).unwrap();
        std::fs::create_dir_all(out.join("state")).unwrap();
        std::fs::create_dir_all(src.join("fuzz/fuzz_targets")).unwrap();
        std::fs::create_dir_all(src.join("fuzz/target/x86_64-unknown-linux-gnu/release")).unwrap();
        let bin = src.join("fuzz/target/x86_64-unknown-linux-gnu/release/harness_0001");

        let body = "use arbitrary::Unstructured;\npub fn harness(u: &mut Unstructured) { let _ = u.arbitrary::<u8>(); }\n";
        std::fs::write(out.join("harnesses/harness_0001.rs"), body).unwrap();
        std::fs::write(
            src.join("fuzz/fuzz_targets/harness_0001.rs"),
            crate::lang::rust::tool::wrap_body(body),
        )
        .unwrap();
        std::thread::sleep(std::time::Duration::from_millis(10));
        std::fs::write(&bin, b"#!/bin/true\n").unwrap();

        let gate = Gate::new(&out, &src);
        // 台账必须绑定二进制 sha：gate 只按 id 读文件，sha 用来防止"旧结论套新二进制"
        let bin_sha = sha256_hex(&std::fs::read(&bin).unwrap());
        // 同一 (源码, 二进制) 会命中 gate 缓存，测试里每次先删掉上一份报告，
        // 保证判定真的重算（否则 ②~⑥ 全都拿到 ① 的缓存）。
        let admit = |id: &str| {
            let _ = std::fs::remove_file(out.join("gate/0001.json"));
            gate.admit(id).unwrap()
        };
        let depth = |reason: &str, blocking: bool, sha: &str| {
            std::fs::write(
                out.join("state/depth_fuzz_0001.json"),
                serde_json::json!({
                    "harness": "fuzz_0001",
                    "status": "ok",
                    "binary_sha256": sha,
                    "reason": reason,
                    "blocking": blocking,
                    "state_steps": 0,
                    "lib_functions_hit": 3,
                })
                .to_string(),
            )
            .unwrap();
        };

        // ① 阻断级（连函数都没进）且 sha 一致 → 隔离，理由带出来
        depth("no_function_hit: 连一个函数都没进入", true, &bin_sha);
        let r = admit("0001");
        assert!(!r.admitted, "{r:?}");
        assert_eq!(r.stage, GateStage::Quarantined);
        assert_eq!(r.admit_reason, "depth_not_driving_target");
        assert!(
            r.soft_fails.iter().any(|s| s.contains("no_function_hit")),
            "{r:?}"
        );
        assert!(!r.evidence_eligible);

        // ② 没有 sha 的旧台账 → 不采信（只记 soft_fail），不能拿别的二进制的结论隔离
        std::fs::write(
            out.join("state/depth_fuzz_0001.json"),
            serde_json::json!({"reason": "no_function_hit: 全是 STL", "blocking": true}).to_string(),
        )
        .unwrap();
        let r = admit("0001");
        assert!(r.admitted, "{r:?}");
        assert!(
            r.soft_fails.iter().any(|s| s.contains("没有绑定二进制哈希")),
            "{r:?}"
        );

        // ③ sha 不符（上一版二进制）→ 同样不采信
        depth("no_function_hit: x", true, "deadbeef");
        let r = admit("0001");
        assert!(r.admitted, "{r:?}");
        assert!(r.soft_fails.iter().any(|s| s.contains("sha 不符")), "{r:?}");

        // ④ 探针失败 → 不判深度，但必须可见
        std::fs::write(
            out.join("state/depth_fuzz_0001.json"),
            serde_json::json!({
                "status": "probe_failed",
                "binary_sha256": bin_sha,
                "blocking": false,
                "reason": "probe_failed: 无输出",
            })
            .to_string(),
        )
        .unwrap();
        let r = admit("0001");
        assert!(r.admitted, "{r:?}");
        assert!(r.soft_fails.iter().any(|s| s.contains("probe_failed")), "{r:?}");

        // ④b CONTRACT 行号类错误 → 准入但证据不合格（可自愈，修一行重编即恢复）
        std::fs::write(
            out.join("state/depth_fuzz_0001.json"),
            serde_json::json!({
                "harness": "fuzz_0001",
                "status": "ok",
                "binary_sha256": bin_sha,
                "anchor": "contract_invalid: contract_line_mismatch: 第 118 行没有调用 `read_response_head`；第 126 行看起来才是对的",
                "blocking": false,
                "reason": "2_target_functions_hit",
                "state_steps": 2,
                "lib_functions_hit": 9,
            })
            .to_string(),
        )
        .unwrap();
        let r = admit("0001");
        assert!(r.admitted, "{r:?}");
        // **不降证据资格**：`evidence_eligible=false` 会把这个 harness 的 finding 直接丢掉，
        // 而 CONTRACT 行号写错可以用"第 N 行看起来才是对的"提示自愈；绕过面由
        // `probe_depth` 的 `salvage_drive` 堵（锚点照旧判定）。
        assert!(
            r.evidence_eligible,
            "CONTRACT 行号类错误不能扣证据资格：{r:?}"
        );
        assert!(r.soft_fails.iter().any(|s| s.contains("contract_invalid")), "{r:?}");

        // ④c 近似扫描类（括号计数）不能降证据资格：误报会让好 harness 无从自证
        std::fs::write(
            out.join("state/depth_fuzz_0001.json"),
            serde_json::json!({
                "harness": "fuzz_0001",
                "status": "ok",
                "binary_sha256": bin_sha,
                "anchor": "contract_invalid: contract_init_incomplete: INIT 之后没有无条件调用",
                "blocking": false,
                "reason": "2_target_functions_hit",
                "state_steps": 2,
                "lib_functions_hit": 9,
            })
            .to_string(),
        )
        .unwrap();
        let r = admit("0001");
        assert!(r.admitted, "{r:?}");
        assert!(r.evidence_eligible, "近似扫描类不得降证据资格：{r:?}");

        // ⑤ 只是"浅"（单目标函数/锚点覆盖低）不阻断
        depth("only_1_target_function(s)_hit: 叶子巡礼", false, &bin_sha);
        assert!(admit("0001").admitted);

        // ⑥ 没有台账 → 不判深度（Rust 路径没有深度探针）
        std::fs::remove_file(out.join("state/depth_fuzz_0001.json")).unwrap();
        assert!(admit("0001").admitted);

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn store_roundtrip_and_corrupt_quarantine() {
        let d = std::env::temp_dir().join(format!("ff-gate-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let store = GateStore::new(&d);
        let r = GateReport {
            schema_version: GATE_SCHEMA_VERSION,
            tool_version: "t".into(),
            key: ArtifactKey {
                id: "0001".into(),
                source_sha256: "a".into(),
                binary_sha256: "b".into(),
                seeds_sha256: "none".into(),
                protocol_version: ProtocolVersion::V1,
                policy_hash: policy_hash(),
            },
            stage: GateStage::Admitted,
            admitted: true,
            admit_reason: "structural_ok".into(),
            soft_fails: vec![],
            evidence_eligible: true,
            legacy: false,
            protocol: ProtocolVersion::V1,
            smoke: None,
            created_at_unix: 1,
            updated_at_unix: 1,
            recovered_from_corrupt: false,
        };
        store.save(&r).unwrap();
        assert!(matches!(store.load("0001"), LoadResult::Ok(_)));
        // 损坏文件：改名隔离，再按 Missing 处理
        std::fs::write(store.dir().join("0001.json"), "{not json").unwrap();
        assert!(matches!(store.load("0001"), LoadResult::Corrupt { .. }));
        assert!(matches!(store.load("0001"), LoadResult::Missing));
        let _ = std::fs::remove_dir_all(&d);
    }
    #[test]
    fn v1_body_and_legacy_are_classified_and_keyed_apart() {
        let base = std::env::temp_dir().join(format!("ff-gate-v1-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let out = base.join("out");
        let src = base.join("src");
        std::fs::create_dir_all(out.join("harnesses")).unwrap();
        std::fs::create_dir_all(src.join("fuzz/fuzz_targets")).unwrap();
        std::fs::create_dir_all(src.join("fuzz/target/x86_64-unknown-linux-gnu/release")).unwrap();
        let bin = src.join("fuzz/target/x86_64-unknown-linux-gnu/release/harness_0001");

        let body = "use arbitrary::Unstructured;\npub fn harness(u: &mut Unstructured) { let _ = u.arbitrary::<u8>(); }\n";
        std::fs::write(out.join("harnesses/harness_0001.rs"), body).unwrap();
        std::fs::write(
            src.join("fuzz/fuzz_targets/harness_0001.rs"),
            crate::lang::rust::tool::wrap_body(body),
        )
        .unwrap();
        std::thread::sleep(std::time::Duration::from_millis(10));
        std::fs::write(&bin, b"#!/bin/true\n").unwrap();

        let gate = Gate::new(&out, &src);
        let r = gate.admit("0001").unwrap();
        assert!(r.admitted);
        assert_eq!(r.protocol, ProtocolVersion::V1);
        assert!(r.evidence_eligible, "body 形态必须发证据资格");
        assert!(!r.legacy);
        assert!(r.soft_fails.is_empty());

        // 旧写法：自己写 fuzz_target!，编译源 = 源码；应放行但无证据资格，且 key 不同
        let legacy = "#![no_main]\nuse libfuzzer_sys::fuzz_target;\nuse arbitrary::Unstructured;\nfuzz_target!(|data: &[u8]| { let mut u = Unstructured::new(data); let _ = u.arbitrary::<u8>(); });\n";
        std::fs::write(out.join("harnesses/harness_0001.rs"), legacy).unwrap();
        std::fs::write(src.join("fuzz/fuzz_targets/harness_0001.rs"), legacy).unwrap();
        std::fs::write(&bin, b"#!/bin/true-2\n").unwrap();
        let r2 = gate.admit("0001").unwrap();
        assert!(r2.admitted);
        assert_eq!(r2.protocol, ProtocolVersion::Legacy);
        assert!(!r2.evidence_eligible);
        assert!(r2.legacy);
        assert_ne!(r.key.hash(), r2.key.hash(), "协议变化必须换 key");
        assert!(!r2.soft_fails.is_empty());
        let _ = std::fs::remove_dir_all(&base);
    }

    #[tokio::test]
    async fn smoke_off_is_noop() {
        let gate = Gate::new(Path::new("/nonexistent"), Path::new("/nonexistent"));
        let admitted = vec![("0001".to_string(), "k".to_string())];
        let (kept, failed) = smoke_admit(
            &gate,
            &NoopRunner,
            admitted.clone(),
            &SmokeConfig {
                mode: SmokeMode::Off,
                ..SmokeConfig::default()
            },
        )
        .await;
        assert_eq!(kept, admitted);
        assert!(failed.is_empty());
    }

    #[tokio::test]
    async fn smoke_quarantines_failing_harness_and_keeps_good_one() {
        use crate::tool::{CommandRunner, ShellOutput, ShellSpec};
        use async_trait::async_trait;

        let base = std::env::temp_dir().join(format!("ff-smoke-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let out = base.join("out");
        let src = base.join("src");
        std::fs::create_dir_all(out.join("harnesses")).unwrap();
        std::fs::create_dir_all(src.join("fuzz/fuzz_targets")).unwrap();
        std::fs::create_dir_all(src.join("fuzz/target/x86_64-unknown-linux-gnu/release")).unwrap();
        let body = "use arbitrary::Unstructured;\npub fn harness(u: &mut Unstructured) { let _ = u.arbitrary::<u8>(); }\n";
        for id in ["0001", "0002"] {
            std::fs::write(out.join(format!("harnesses/harness_{id}.rs")), body).unwrap();
            std::fs::write(
                src.join(format!("fuzz/fuzz_targets/harness_{id}.rs")),
                crate::lang::rust::tool::wrap_body(body),
            )
            .unwrap();
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
        for id in ["0001", "0002"] {
            std::fs::write(
                src.join(format!("fuzz/target/x86_64-unknown-linux-gnu/release/harness_{id}")),
                b"#!/bin/true\n",
            )
            .unwrap();
        }
        let gate = Gate::new(&out, &src);
        let admitted = gate.admit_all(&["0001".to_string(), "0002".to_string()], &[]);
        assert_eq!(admitted.0.len(), 2);

        // 0001 健康、0002 崩：一次 smoke 同时验证放行与隔离
        let cfg = SmokeConfig {
            mode: SmokeMode::Fast,
            fast_secs: 1,
            min_execs_fast: 1,
            ..SmokeConfig::default()
        };
        // 用一个按二进制路径区分行为的 runner
        struct Split;
        #[async_trait]
        impl CommandRunner for Split {
            async fn run(&self, spec: &ShellSpec) -> Result<ShellOutput, String> {
                let bad = spec.command.contains("harness_0002");
                Ok(ShellOutput {
                    status: if bad { 77 } else { 0 },
                    stdout: "Done 200000 runs in 5 second(s)\n#1\tDONE\tcov: 10 ft: 20\n"
                        .to_string(),
                    stderr: String::new(),
                    timed_out: false,
                    elapsed_ms: 5,
                    truncated: false,
                })
            }
        }
        let (kept, failed) = smoke_admit(&gate, &Split, admitted.0, &cfg).await;
        assert_eq!(kept.len(), 1);
        assert_eq!(kept[0].0, "0001");
        assert_eq!(failed.len(), 1);
        assert_eq!(failed[0].harness_id, "0002");
        let r2 = match gate.store().load("0002") {
            LoadResult::Ok(r) => r,
            _ => panic!("0002 报告必须仍在"),
        };
        assert!(!r2.admitted);
        assert!(r2.admit_reason.contains("smoke_failed"), "{}", r2.admit_reason);
        let r1 = match gate.store().load("0001") {
            LoadResult::Ok(r) => r,
            _ => panic!("0001 报告必须仍在"),
        };
        assert!(r1.admitted);
        assert!(r1.smoke.as_ref().map(|s| s.passed).unwrap_or(false));
        let _ = std::fs::remove_dir_all(&base);
    }

    struct NoopRunner;

    #[async_trait::async_trait]
    impl crate::tool::CommandRunner for NoopRunner {
        async fn run(
            &self,
            _spec: &crate::tool::ShellSpec,
        ) -> Result<crate::tool::ShellOutput, String> {
            Err("noop".to_string())
        }
    }

}
