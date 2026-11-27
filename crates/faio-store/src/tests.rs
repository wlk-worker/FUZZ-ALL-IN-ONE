//! faio-store 的行为测试。

use crate::atomic;
use crate::events::Event;
use crate::resume::RoundScan;
use crate::{RoundDir, RunStore, SCHEMA_VERSION};
use faio_core::error::FuzzForgeError;
use faio_core::ids::{CrateId, RoundId, TargetId};
use faio_core::state::{layout, RoundState, RunManifest, Stage, StageStatus};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

type TestResult = Result<(), Box<dyn std::error::Error>>;

static COUNTER: AtomicU64 = AtomicU64::new(0);

/// 测试用临时根目录，退出时递归删除。
struct TempRoot {
    path: PathBuf,
}

impl TempRoot {
    fn new(tag: &str) -> std::io::Result<Self> {
        let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let path = std::env::temp_dir().join(format!(
            "faio-store-test-{tag}-{}-{seq}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&path)?;
        Ok(Self { path })
    }

    fn path(&self) -> &Path {
        &self.path
    }

    fn store(&self) -> RunStore {
        RunStore::open(self.path.join("run"))
    }
}

impl Drop for TempRoot {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn sample_manifest() -> RunManifest {
    RunManifest {
        schema_version: 0,
        crate_id: CrateId::new("smallvec"),
        rounds_planned: 3,
        started_at: "2026-11-06T12:00:00Z".to_string(),
        fuzz_duration_secs: 60,
        instances_per_target: 3,
        contract_version: faio_core::CONTRACT_VERSION,
    }
}

fn sample_state(crate_id: &CrateId, round: RoundId) -> RoundState {
    let mut state = RoundState::new(crate_id.clone(), round);
    state.set(Stage::Recon, StageStatus::Done);
    state.set(Stage::Harness, StageStatus::Running);
    state.targets = vec![TargetId::new("t-1")];
    state.started_at = Some("2026-11-06T12:00:00Z".to_string());
    state
}

fn find_tmp_files(dir: &Path) -> std::io::Result<Vec<PathBuf>> {
    let mut found = Vec::new();
    if !dir.exists() {
        return Ok(found);
    }
    let mut stack = vec![dir.to_path_buf()];
    while let Some(current) = stack.pop() {
        for entry in fs::read_dir(&current)? {
            let entry = entry?;
            let name = entry.file_name();
            let name = name.to_string_lossy();
            if name.starts_with(".tmp-") {
                found.push(entry.path());
                continue;
            }
            if entry.file_type()?.is_dir() {
                stack.push(entry.path());
            }
        }
    }
    Ok(found)
}

#[test]
fn manifest_roundtrip_preserves_fields_and_schema_version() -> TestResult {
    let temp = TempRoot::new("manifest")?;
    let store = temp.store();
    store.create()?;

    let manifest = sample_manifest();
    store.write_manifest(&manifest)?;

    let on_disk = fs::read_to_string(store.manifest_path())?;
    assert!(on_disk.contains("\"schema_version\": 1"));
    let back = store.read_manifest()?;
    assert_eq!(back.schema_version, SCHEMA_VERSION);
    assert_eq!(back.crate_id, manifest.crate_id);
    assert_eq!(back.rounds_planned, manifest.rounds_planned);
    assert_eq!(back.started_at, manifest.started_at);
    assert_eq!(back.fuzz_duration_secs, manifest.fuzz_duration_secs);
    assert_eq!(back.instances_per_target, manifest.instances_per_target);
    assert_eq!(back.contract_version, manifest.contract_version);
    Ok(())
}

#[test]
fn manifest_rejects_unknown_schema_version() -> TestResult {
    let temp = TempRoot::new("manifest-version")?;
    let store = temp.store();
    store.create()?;
    store.write_manifest(&sample_manifest())?;

    let mut value: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(store.manifest_path())?)?;
    value["schema_version"] = serde_json::json!(999);
    fs::write(store.manifest_path(), serde_json::to_vec_pretty(&value)?)?;

    let error = store.read_manifest().err();
    assert!(error.is_some(), "未知版本必须被拒绝");
    match &error {
        Some(FuzzForgeError::State(msg)) => {
            assert!(msg.contains("schema_version"), "错误信息应提到版本: {msg}");
        }
        other => return Err(format!("期望 State 错误，实际: {other:?}").into()),
    }
    Ok(())
}

#[test]
fn round_layout_and_commit_follow_core_constants() -> TestResult {
    let temp = TempRoot::new("layout")?;
    let store = temp.store();
    let crate_id = CrateId::new("smallvec");
    let dir = store.begin_round(&crate_id, RoundId(7))?;

    assert_eq!(
        dir.path().file_name().and_then(|name| name.to_str()),
        Some("round-0007")
    );
    assert!(dir.path().ends_with(Path::new("crates/smallvec/round-0007")));
    assert_eq!(
        dir.commit_path(),
        dir.path().join(layout::COMMIT_MARKER)
    );
    assert_eq!(dir.progress_path(), dir.path().join(layout::PROGRESS));
    assert_eq!(dir.events_path(), dir.path().join(layout::EVENTS));
    assert_eq!(
        dir.fuzzer_dir("parser"),
        dir.path().join(layout::FUZZERS).join("parser")
    );
    assert_eq!(
        dir.fuzzer_dir("parser"),
        layout::fuzzer_dir(dir.path(), "parser")
    );

    let state = sample_state(&crate_id, RoundId(7));
    dir.write_json(Path::new(layout::SIGNALS).join("signals.json"), &state)?;
    dir.write_progress(&state)?;
    assert!(!dir.is_committed());
    assert!(dir.read_json::<RoundState>(Path::new(layout::PROGRESS)).is_ok());

    dir.commit()?;
    assert!(dir.is_committed());
    let info = dir.commit_info()?.ok_or("commit info missing")?;
    assert_eq!(info.schema_version, SCHEMA_VERSION);
    assert_eq!(info.round, RoundId(7));
    assert_eq!(info.crate_id, crate_id);
    Ok(())
}

#[test]
fn progress_write_rejects_mismatched_round() -> TestResult {
    let temp = TempRoot::new("progress-mismatch")?;
    let store = temp.store();
    let crate_id = CrateId::new("byteorder");
    let dir = store.begin_round(&crate_id, RoundId(1))?;

    let wrong_crate = sample_state(&CrateId::new("other"), RoundId(1));
    assert!(matches!(
        dir.write_progress(&wrong_crate),
        Err(FuzzForgeError::State(_))
    ));

    let wrong_round = sample_state(&crate_id, RoundId(2));
    assert!(matches!(
        dir.write_progress(&wrong_round),
        Err(FuzzForgeError::State(_))
    ));

    let right = sample_state(&crate_id, RoundId(1));
    dir.write_progress(&right)?;
    let back = dir.read_progress()?.ok_or("progress missing")?;
    assert_eq!(back.crate_id, crate_id);
    assert_eq!(back.round, RoundId(1));
    assert_eq!(back.status(Stage::Harness), StageStatus::Running);
    Ok(())
}

#[test]
fn power_loss_resume_discards_uncommitted_round() -> TestResult {
    let temp = TempRoot::new("resume")?;
    let store = temp.store();
    let crate_id = CrateId::new("smallvec");

    // 第 1 轮完整提交。
    let round1 = store.begin_round(&crate_id, RoundId(1))?;
    round1.write_progress(&sample_state(&crate_id, RoundId(1)))?;
    round1.append_event(&Event::at("t1", "round_done", "round 1"))?;
    round1.commit()?;

    // 第 2 轮写到一半断电：没有 COMMIT。
    let round2 = store.begin_round(&crate_id, RoundId(2))?;
    round2.write_progress(&sample_state(&crate_id, RoundId(2)))?;
    round2.append_event(&Event::at("t2", "round_started", "round 2"))?;
    assert!(!round2.is_committed());

    let scan = store.scan_rounds(&crate_id)?;
    assert_eq!(
        scan,
        RoundScan {
            committed: vec![RoundId(1)],
            incomplete: vec![RoundId(2)],
        }
    );

    let report = store.resume(&crate_id)?;
    assert_eq!(report.committed, vec![RoundId(1)]);
    assert_eq!(report.discarded, vec![RoundId(2)]);
    assert_eq!(report.next_round, RoundId(2));
    assert!(!round2.path().exists(), "未提交目录必须被删除");

    // 已提交轮次原样保留。
    let kept = round1.read_progress()?.ok_or("round 1 progress lost")?;
    assert_eq!(kept.round, RoundId(1));
    assert!(round1.is_committed());

    // 重建后可以从第 2 轮重新开始。
    let restarted = store.begin_round(&crate_id, RoundId(2))?;
    assert!(restarted.path().exists());
    assert!(!restarted.is_committed());
    Ok(())
}

#[test]
fn begin_round_refuses_committed_and_clears_incomplete() -> TestResult {
    let temp = TempRoot::new("begin-round")?;
    let store = temp.store();
    let crate_id = CrateId::new("smallvec");

    let round1 = store.begin_round(&crate_id, RoundId(1))?;
    round1.commit()?;
    assert!(matches!(
        store.begin_round(&crate_id, RoundId(1)),
        Err(FuzzForgeError::State(_))
    ));

    // 手工造一个没有 COMMIT 的残留目录，begin_round 应该把它清空。
    let stale = store.round(&crate_id, RoundId(2));
    fs::create_dir_all(stale.path())?;
    fs::write(stale.path().join("junk.json"), b"{broken")?;
    let fresh = store.begin_round(&crate_id, RoundId(2))?;
    assert!(!fresh.path().join("junk.json").exists());
    Ok(())
}

#[test]
fn resume_fills_round_holes() -> TestResult {
    let temp = TempRoot::new("resume-hole")?;
    let store = temp.store();
    let crate_id = CrateId::new("smallvec");

    let round1 = store.begin_round(&crate_id, RoundId(1))?;
    round1.commit()?;
    let round3 = store.begin_round(&crate_id, RoundId(3))?;
    round3.commit()?;

    let report = store.resume(&crate_id)?;
    assert_eq!(report.committed, vec![RoundId(1), RoundId(3)]);
    assert_eq!(report.next_round, RoundId(2), "应该补第 2 轮的空洞");
    assert!(!report.is_complete(3));
    assert_eq!(report.remaining(3), 1);
    Ok(())
}

#[test]
fn events_append_read_and_tolerate_torn_tail() -> TestResult {
    let temp = TempRoot::new("events")?;
    let store = temp.store();
    let crate_id = CrateId::new("smallvec");
    let dir: RoundDir = store.begin_round(&crate_id, RoundId(1))?;

    assert!(dir.read_events()?.is_empty(), "文件不存在时应返回空表");
    dir.append_event(&Event::at("t0", "round_started", "开始"))?;
    dir.append_event(
        &Event::at("t1", "stage_done", "Harness 完成")
            .with_stage(Stage::Harness)
            .with_data(serde_json::json!({"proposals": 2})),
    )?;

    let events = dir.read_events()?;
    assert_eq!(events.len(), 2);
    assert_eq!(events[0].kind, "round_started");
    assert_eq!(events[1].stage, Some(Stage::Harness));
    assert_eq!(events[1].data["proposals"], 2);

    // 模拟断电：末尾追加半行。
    let mut file = fs::OpenOptions::new().append(true).open(dir.events_path())?;
    file.write_all(b"{\"ts\":\"t2\",\"kind\":\"torn\"")?;
    file.sync_all()?;
    drop(file);

    let events = dir.read_events()?;
    assert_eq!(events.len(), 2, "末尾半行应被跳过");
    Ok(())
}

#[test]
fn concurrent_writers_to_same_round_leave_consistent_files() -> TestResult {
    let temp = TempRoot::new("concurrent")?;
    let store = temp.store();
    let crate_id = CrateId::new("smallvec");
    let dir = store.begin_round(&crate_id, RoundId(1))?;

    std::thread::scope(|scope| -> TestResult {
        let mut handles = Vec::new();
        for worker in 0..8u32 {
            let dir = dir.clone();
            handles.push(scope.spawn(move || -> Result<(), FuzzForgeError> {
                let mut state = sample_state(&CrateId::new("smallvec"), RoundId(1));
                state.set(Stage::Fuzz, StageStatus::Running);
                state.targets = vec![TargetId::new(format!("t-{worker}"))];
                dir.write_json(
                    PathBuf::from(format!("concurrent/{worker}.json")),
                    &state,
                )?;
                dir.write_progress(&state)?;
                Ok(())
            }));
        }
        for handle in handles {
            let joined = handle
                .join()
                .map_err(|_| std::io::Error::other("并发写线程异常退出"))?;
            joined?;
        }
        Ok(())
    })?;

    // 每个写者的独立文件都在。
    for worker in 0..8u32 {
        let path = dir.path().join(format!("concurrent/{worker}.json"));
        assert!(path.is_file(), "缺少 {}", path.display());
    }
    // 共享文件是完整 JSON，且是某个写者写入的完整状态（last-writer-wins）。
    let final_state: RoundState = dir
        .read_json(Path::new(layout::PROGRESS))
        .map_err(|e| format!("progress.json 被写坏: {e}"))?;
    assert_eq!(final_state.round, RoundId(1));
    assert_eq!(final_state.targets.len(), 1);
    // 没有临时文件残留。
    assert!(
        find_tmp_files(dir.path())?.is_empty(),
        "存在未清理的临时文件"
    );

    dir.commit()?;
    assert!(dir.is_committed());
    Ok(())
}

#[test]
fn concurrent_event_appends_keep_every_line_intact() -> TestResult {
    let temp = TempRoot::new("concurrent-events")?;
    let store = temp.store();
    let crate_id = CrateId::new("smallvec");
    let dir = store.begin_round(&crate_id, RoundId(1))?;

    std::thread::scope(|scope| -> TestResult {
        let mut handles = Vec::new();
        for worker in 0..8u32 {
            let dir = dir.clone();
            handles.push(scope.spawn(move || -> Result<(), FuzzForgeError> {
                for seq in 0..20u32 {
                    dir.append_event(&Event::at(
                        format!("t-{worker}-{seq}"),
                        "worker",
                        format!("{worker}:{seq}"),
                    ))?;
                }
                Ok(())
            }));
        }
        for handle in handles {
            let joined = handle
                .join()
                .map_err(|_| std::io::Error::other("并发追加线程异常退出"))?;
            joined?;
        }
        Ok(())
    })?;

    let events = dir.read_events()?;
    assert_eq!(events.len(), 160, "并发 append 后每一行都必须是完整事件");
    let mut messages: Vec<&str> = events.iter().map(|event| event.message.as_str()).collect();
    messages.sort_unstable();
    messages.dedup();
    assert_eq!(messages.len(), 160);
    Ok(())
}

#[test]
fn rebuild_index_scans_committed_rounds_of_every_crate() -> TestResult {
    let temp = TempRoot::new("index")?;
    let store = temp.store();
    store.create()?;

    let crate_a = CrateId::new("smallvec");
    let crate_b = CrateId::new("byteorder");
    let a1 = store.begin_round(&crate_a, RoundId(1))?;
    a1.commit()?;
    let a2 = store.begin_round(&crate_a, RoundId(2))?;
    // 故意不提交 a2。
    a2.write_progress(&sample_state(&crate_a, RoundId(2)))?;
    let b1 = store.begin_round(&crate_b, RoundId(1))?;
    b1.commit()?;

    let index = store.rebuild_index()?;
    assert_eq!(index.crate_ids().count(), 2);
    assert_eq!(index.committed_rounds(&crate_a), vec![RoundId(1)]);
    assert_eq!(index.committed_rounds(&crate_b), vec![RoundId(1)]);
    let scan = index.scan_of(&crate_a).ok_or("crate_a 不在索引里")?;
    assert_eq!(scan.incomplete, vec![RoundId(2)]);
    Ok(())
}

#[test]
fn round_paths_cannot_escape_or_write_commit_marker() -> TestResult {
    let temp = TempRoot::new("guard")?;
    let store = temp.store();
    let crate_id = CrateId::new("smallvec");
    let dir = store.begin_round(&crate_id, RoundId(1))?;
    let payload = serde_json::json!({"ok": true});

    assert!(matches!(
        dir.write_json(Path::new("../escape.json"), &payload),
        Err(FuzzForgeError::State(_))
    ));
    assert!(matches!(
        dir.write_json(Path::new(layout::COMMIT_MARKER), &payload),
        Err(FuzzForgeError::State(_))
    ));
    assert!(matches!(
        dir.write_json(Path::new("/tmp/absolute.json"), &payload),
        Err(FuzzForgeError::State(_))
    ));
    assert!(matches!(
        store.begin_round(&CrateId::new("../evil"), RoundId(1)),
        Err(FuzzForgeError::State(_))
    ));
    Ok(())
}

#[test]
fn latest_progress_returns_highest_committed_round() -> TestResult {
    let temp = TempRoot::new("latest")?;
    let store = temp.store();
    let crate_id = CrateId::new("smallvec");
    for round in [RoundId(1), RoundId(2), RoundId(3)] {
        let dir = store.begin_round(&crate_id, round)?;
        dir.write_progress(&sample_state(&crate_id, round))?;
        if round != RoundId(3) {
            dir.commit()?;
        }
    }

    let (round, state) = store
        .latest_progress(&crate_id)?
        .ok_or("已提交轮次应可读")?;
    assert_eq!(round, RoundId(2));
    assert_eq!(state.round, RoundId(2));

    let missing = store.latest_progress(&CrateId::new("unknown"))?;
    assert!(missing.is_none());
    Ok(())
}

#[test]
fn atomic_write_replaces_existing_file_without_tmp_leftovers() -> TestResult {
    let temp = TempRoot::new("atomic")?;
    let path = temp.path().join("nested").join("value.json");

    atomic::atomic_write(&path, b"{\"v\":1}")?;
    atomic::atomic_write(&path, b"{\"v\":2}")?;
    let text = fs::read_to_string(&path)?;
    assert_eq!(text, "{\"v\":2}");
    assert!(
        find_tmp_files(temp.path())?.is_empty(),
        "原子写不应留下临时文件"
    );
    Ok(())
}
