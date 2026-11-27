//! 把编排进度落到 faio-store 的目录里。
//!
//! 断电语义：一轮的 `COMMIT` 只在 `round_finished` 时写；之前的所有产物都属于
//! "未提交轮次"，resume 时会被 faio-store 整目录丢弃重建。

use async_trait::async_trait;
use faio_agents::manager::ProgressSink;
use faio_core::*;
use faio_store::RunStore;
use std::collections::BTreeSet;
use std::sync::Mutex;

pub struct StoreSink {
    store: RunStore,
    crate_id: CrateId,
    started: Mutex<BTreeSet<RoundId>>,
    states: Mutex<std::collections::BTreeMap<RoundId, RoundState>>,
}

impl StoreSink {
    pub fn new(store: RunStore, crate_id: CrateId) -> Self {
        Self {
            store,
            crate_id,
            started: Mutex::new(BTreeSet::new()),
            states: Mutex::new(std::collections::BTreeMap::new()),
        }
    }

    fn ensure(&self, round: RoundId) -> Result<()> {
        let mut started = self
            .started
            .lock()
            .map_err(|e| FuzzForgeError::state(format!("sink lock poisoned: {e}")))?;
        if started.contains(&round) {
            return Ok(());
        }
        self.store.begin_round(&self.crate_id, round)?;
        started.insert(round);
        let mut states = self
            .states
            .lock()
            .map_err(|e| FuzzForgeError::state(format!("sink lock poisoned: {e}")))?;
        states
            .entry(round)
            .or_insert_with(|| RoundState::new(self.crate_id.clone(), round));
        Ok(())
    }

    fn update(
        &self,
        round: RoundId,
        stage: Stage,
        status: StageStatus,
    ) -> Result<()> {
        self.ensure(round)?;
        let mut states = self
            .states
            .lock()
            .map_err(|e| FuzzForgeError::state(format!("sink lock poisoned: {e}")))?;
        let state = states
            .entry(round)
            .or_insert_with(|| RoundState::new(self.crate_id.clone(), round));
        state.set(stage, status);
        let snapshot = state.clone();
        drop(states);
        let dir = self.store.round(&self.crate_id, round);
        dir.write_progress(&snapshot)
    }
}

#[async_trait]
impl ProgressSink for StoreSink {
    async fn stage_started(&self, round: RoundId, stage: Stage) -> Result<()> {
        self.update(round, stage, StageStatus::Running)
    }

    async fn stage_finished(&self, round: RoundId, stage: Stage) -> Result<()> {
        self.update(round, stage, StageStatus::Done)
    }

    async fn round_finished(&self, round: RoundId) -> Result<()> {
        self.ensure(round)?;
        let dir = self.store.round(&self.crate_id, round);
        dir.commit()
    }

    async fn target_planned(
        &self,
        round: RoundId,
        target: &TargetId,
    ) -> Result<()> {
        self.ensure(round)?;
        let dir = self.store.round(&self.crate_id, round);
        dir.write_bytes(
            std::path::Path::new("targets").join(format!("{target}.planned")),
            b"planned",
        )
    }

    async fn harness_ready(
        &self,
        round: RoundId,
        target: &TargetId,
        source: &str,
    ) -> Result<()> {
        self.ensure(round)?;
        let dir = self.store.round(&self.crate_id, round);
        dir.write_bytes(
            std::path::Path::new("harnesses").join(format!("{target}.rs")),
            source.as_bytes(),
        )
    }

    async fn crashes_found(
        &self,
        round: RoundId,
        crashes: &[CrashArtifact],
    ) -> Result<()> {
        self.ensure(round)?;
        let dir = self.store.round(&self.crate_id, round);
        let text = serde_json::to_string_pretty(crashes)
            .map_err(|e| FuzzForgeError::Serde(e.to_string()))?;
        dir.write_bytes(std::path::Path::new("crashes").join("index.json"), text.as_bytes())
    }

    async fn report_written(&self, round: RoundId, summary: &str) -> Result<()> {
        self.ensure(round)?;
        let dir = self.store.round(&self.crate_id, round);
        dir.write_bytes("report.md", summary.as_bytes())
    }
}
