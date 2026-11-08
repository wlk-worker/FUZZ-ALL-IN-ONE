//! P0-A 第 1 步：准入白名单（GateReport / gate/<id>.json / verify_plan）。
//!
//! 设计要点（见 `docs/p0a-step1-contract.md`）：
//! - 准入是**单一咽喉**：`build_plans` 只接受 `admit_all` 返回的 id；
//! - 凭据按轮存放（`<out>/gate/`），key = 源码 sha + 二进制 sha + seeds sha + 协议 + 策略；
//! - 结构不合格 → `quarantined`；body（wrapper V1）发证据资格，Legacy 放行但 `evidence_eligible=false`；
//! - 本模块**不做 smoke**（第 3 步），只在报告里留 `soft_fails` 空集。

use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

pub const GATE_SCHEMA_VERSION: u32 = 1;
const BIN_REL: &str = "fuzz/target/x86_64-unknown-linux-gnu/release";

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
}

impl Gate {
    pub fn new(out: &Path, src: &Path) -> Self {
        Self {
            out: out.to_path_buf(),
            src: src.to_path_buf(),
        }
    }

    pub fn store(&self) -> GateStore {
        GateStore::new(&self.out)
    }

    fn binary(&self, id: &str) -> PathBuf {
        self.src.join(BIN_REL).join(format!("harness_{id}"))
    }

    fn source(&self, id: &str) -> PathBuf {
        self.out.join("harnesses").join(format!("harness_{id}.rs"))
    }

    fn compiled_source(&self, id: &str) -> PathBuf {
        self.src
            .join("fuzz/fuzz_targets")
            .join(format!("harness_{id}.rs"))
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
        let shape = crate::tool_rust::detect_shape(&source_text);
        if shape == crate::tool_rust::SourceShape::MissingEntry {
            return Ok(quarantined(
                self,
                id,
                "missing_harness_entry",
                ProtocolVersion::Unknown,
            ));
        }
        let expected = match shape {
            crate::tool_rust::SourceShape::Body => crate::tool_rust::wrap_body(&source_text),
            _ => source_text.clone(),
        };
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
        let protocol = if shape == crate::tool_rust::SourceShape::Body {
            ProtocolVersion::V1
        } else {
            ProtocolVersion::Legacy
        };
        let key = self.key(id, protocol)?;
        let cached = self.check_cache(&key);
        if let Some(r) = cached {
            return Ok(r);
        }
        let now = now_unix();
        let (legacy, evidence, reason, stage) = match protocol {
            ProtocolVersion::V1 => (false, true, "structural_ok", GateStage::Admitted),
            _ => (true, false, "legacy_admitted", GateStage::Admitted),
        };
        let soft_fails = if legacy {
            vec!["legacy_protocol: 不参与 P-gate 证据（agent 仍自己写 fuzz_target!）".to_string()]
        } else {
            Vec::new()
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
            created_at_unix: now,
            updated_at_unix: now,
            recovered_from_corrupt: false,
        };
        let store = self.store();
        if let LoadResult::Ok(old) = store.load(id) {
            let _ = store.archive(&old);
        }
        store.save(&report)?;
        Ok(report)
    }

    fn check_cache(&self, key: &ArtifactKey) -> Option<GateReport> {
        let store = self.store();
        match store.load(&key.id) {
            LoadResult::Ok(r) if r.key.hash() == key.hash() => Some(r),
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
        created_at_unix: now,
        updated_at_unix: now,
        recovered_from_corrupt: false,
    }
}

fn policy_hash() -> String {
    sha256_hex(b"policy-v2:structural=1;smoke=none;protocol=wrapper-v1;legacy=admit-no-evidence")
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

#[cfg(test)]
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
            crate::tool_rust::wrap_body(body),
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

}
