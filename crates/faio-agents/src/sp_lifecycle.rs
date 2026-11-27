//! SP 生命周期状态机：零 IO，只做确定性转移。

use faio_core::sp::SpLifecycle;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpEvent {
    BudgetAssigned,
    CampaignFinished { crashed: bool, branch_delta: u64 },
    ReplayOk,
    TriageInCrate,
    TriageInHarness,
    OracleHit,
    NoProgress,
}

/// 返回下一状态；非法事件保持原状态（不 panic，便于坏输入降级）。
pub fn next(state: SpLifecycle, event: SpEvent) -> SpLifecycle {
    match (state, event) {
        (SpLifecycle::Proposed, SpEvent::BudgetAssigned) => SpLifecycle::Fuzzed,
        (SpLifecycle::Fuzzed, SpEvent::CampaignFinished { crashed: true, .. }) => {
            SpLifecycle::Reproduced
        }
        (SpLifecycle::Fuzzed, SpEvent::CampaignFinished { crashed: false, branch_delta: 0 }) => {
            SpLifecycle::Refuted
        }
        (SpLifecycle::Fuzzed, SpEvent::CampaignFinished { crashed: false, .. }) => {
            SpLifecycle::Fuzzed
        }
        (SpLifecycle::Reproduced, SpEvent::ReplayOk) => SpLifecycle::Reproduced,
        (SpLifecycle::Reproduced, SpEvent::TriageInCrate) => SpLifecycle::Triaged,
        (SpLifecycle::Reproduced, SpEvent::TriageInHarness) => SpLifecycle::Refuted,
        (SpLifecycle::Triaged, SpEvent::OracleHit) => SpLifecycle::Confirmed,
        (_, SpEvent::NoProgress) => SpLifecycle::Dormant,
        (s, _) => s,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crash_then_triage_then_oracle_confirms() {
        let s = next(SpLifecycle::Proposed, SpEvent::BudgetAssigned);
        assert_eq!(s, SpLifecycle::Fuzzed);
        let s = next(s, SpEvent::CampaignFinished { crashed: true, branch_delta: 1 });
        assert_eq!(s, SpLifecycle::Reproduced);
        let s = next(s, SpEvent::TriageInCrate);
        assert_eq!(s, SpLifecycle::Triaged);
        assert_eq!(next(s, SpEvent::OracleHit), SpLifecycle::Confirmed);
    }

    #[test]
    fn zero_delta_refutes_and_harness_anchor_refutes() {
        assert_eq!(
            next(SpLifecycle::Fuzzed, SpEvent::CampaignFinished { crashed: false, branch_delta: 0 }),
            SpLifecycle::Refuted
        );
        assert_eq!(
            next(SpLifecycle::Reproduced, SpEvent::TriageInHarness),
            SpLifecycle::Refuted
        );
    }

    #[test]
    fn no_progress_goes_dormant() {
        assert_eq!(next(SpLifecycle::Fuzzed, SpEvent::NoProgress), SpLifecycle::Dormant);
    }
}
