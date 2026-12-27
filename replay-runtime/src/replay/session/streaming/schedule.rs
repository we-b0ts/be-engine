//! One validated schedule supplies both native proof collectors and ordered
//! admission. Large schedules are reopened for the rolling reader.
use super::{DriverPrelude, ReplaySessionStep, Tape};
use anyhow::{Context, Result, ensure};
use std::{
    collections::{BTreeMap, BTreeSet},
    iter::Peekable,
    path::Path,
    sync::Arc,
};
use traffic_protocol::evidence::{
    EvidenceRegistry, SessionScopeFacts, SessionSetup, TransactionReproofAnchors,
};
use traffic_recording_store::{
    session_records,
    session_schedule::{self, SessionDecision},
};

pub(super) struct Schedule {
    decisions: Peekable<Tape<SessionDecision>>,
    supplemental_preludes: BTreeMap<u64, DriverPrelude>,
    reproved_transactions: BTreeMap<u64, SessionDecision>,
}

impl Schedule {
    pub(super) fn open(root: &Path) -> Result<Self> {
        Ok(Self::from_tape(Box::new(
            session_schedule::read_for_replay(root)?,
        )))
    }

    fn from_tape(decisions: Tape<SessionDecision>) -> Self {
        Self {
            decisions: decisions.peekable(),
            supplemental_preludes: BTreeMap::new(),
            reproved_transactions: BTreeMap::new(),
        }
    }

    pub(super) fn prepare(
        &mut self,
        root: &Path,
        evidence: &EvidenceRegistry,
        retained_requests: BTreeSet<u64>,
        cache_bytes: u64,
    ) -> Result<()> {
        let (_, manifest) = crate::dependency_index::recording::manifest(root)?;
        let mut anchors = TransactionReproofAnchors {
            prefix_end: manifest
                .coverage
                .replay_stop_before
                .filter(|_| !manifest.capture_complete)
                .map(|n| n.get()),
            ..Default::default()
        };
        let mut continuations = BTreeMap::new();
        let setups = evidence.session_setups();
        let retained_requests = Arc::new(retained_requests);
        // Bound the serialized input retained for reuse by the normal batch budget.
        let mut cache = manifest
            .files
            .iter()
            .any(|file| file.path == session_schedule::FILE && file.length <= cache_bytes)
            .then(Vec::new);
        for decision in self.decisions.by_ref() {
            let decision = decision?;
            let seq = decision.sequence;
            anchors.sealed.insert(seq);
            if let Some(proof) = decision.driver_prelude {
                if setups.values().any(|setup| setup.proof == proof) {
                    anchors.pool_setup.insert(seq);
                }
                if let Some(facts) =
                    evidence.session_prelude_continuation(proof, seq, &retained_requests)
                {
                    continuations.insert(seq, facts);
                }
            }
            match decision.step {
                Some(ReplaySessionStep::InTransaction) => {
                    anchors.in_transaction.insert(seq);
                }
                Some(ReplaySessionStep::Unverified) => {
                    anchors.unverified.insert(seq);
                }
                Some(ReplaySessionStep::Start | ReplaySessionStep::ImplicitStart) => {
                    anchors.transaction_starts.insert(seq);
                }
                _ => {}
            }
            if let Some(cache) = &mut cache {
                cache.push(decision);
            }
        }
        let tape: Tape<_> = match cache {
            Some(cache) => Box::new(cache.into_iter().map(Ok)),
            None => Box::new(session_schedule::read_for_replay(root)?),
        };
        self.decisions = tape.peekable();
        self.supplemental_preludes = extend_preludes(
            root,
            evidence,
            setups,
            continuations,
            &retained_requests,
            &anchors.sealed,
        )?;
        self.reproved_transactions = reprove_transactions(root, evidence, anchors)?;
        Ok(())
    }

    pub(super) fn decision(&mut self, sequence: u64) -> Result<Option<SessionDecision>> {
        let recorded = match self.decisions.peek() {
            Some(Ok(decision)) if decision.sequence > sequence => Ok(None),
            Some(Ok(decision)) if decision.sequence < sequence => {
                anyhow::bail!(
                    "Source scope decision {} has no matching admission",
                    decision.sequence
                )
            }
            Some(_) => self.decisions.next().transpose(),
            None => Ok(None),
        }?;
        let supplemental = self.supplemental_preludes.remove(&sequence);
        Ok(self
            .reproved_transactions
            .remove(&sequence)
            .or(recorded)
            .or_else(|| {
                supplemental.map(|proof| SessionDecision {
                    sequence,
                    step: None,
                    driver_prelude: Some(proof),
                })
            }))
    }

    pub(super) fn finish(&mut self) -> Result<()> {
        ensure!(
            self.decisions.next().transpose()?.is_none()
                && self.supplemental_preludes.is_empty()
                && self.reproved_transactions.is_empty(),
            "Source scope decision has no matching admission"
        );
        Ok(())
    }
}

fn extend_preludes(
    root: &Path,
    evidence: &EvidenceRegistry,
    setups: BTreeMap<&str, SessionSetup>,
    mut continuations: BTreeMap<u64, Box<dyn SessionScopeFacts>>,
    retained_requests: &BTreeSet<u64>,
    sealed: &BTreeSet<u64>,
) -> Result<BTreeMap<u64, DriverPrelude>> {
    session_records::visit_connection_tails_for_replay(
        root,
        continuations.keys().copied().collect(),
        |anchor, record| {
            continuations
                .get_mut(&anchor)
                .expect("registered Source anchor")
                .observe(record)
        },
    )?;
    let mut extended = BTreeMap::new();
    // Setup commands may be stored off the mandatory timeline. A supplemental
    // proof cannot replace an explicit disposition or consume a timer anchor.
    for (name, mut setup) in setups {
        session_records::visit_connection_prefixes_for_replay(
            root,
            name,
            setup.prefix_records,
            |record| {
                if evidence.owner(record) == Some(name) {
                    setup.facts.observe(record)?;
                }
                Ok(())
            },
        )?;
        for decision in setup.facts.finish()? {
            if decision.driver_prelude == Some(setup.proof)
                && !retained_requests.contains(&decision.sequence)
                && !sealed.contains(&decision.sequence)
            {
                extended.insert(decision.sequence, setup.proof);
            }
        }
    }

    for facts in continuations.into_values() {
        for decision in facts.finish()? {
            let proof = decision
                .driver_prelude
                .context("supplemental decision has no driver proof")?;
            ensure!(
                decision.step.is_none(),
                "supplemental driver proof changes a transaction step"
            );
            ensure!(
                extended.insert(decision.sequence, proof).is_none(),
                "duplicate supplemental driver proof"
            );
        }
    }
    Ok(extended)
}

fn reprove_transactions(
    root: &Path,
    evidence: &EvidenceRegistry,
    anchors: TransactionReproofAnchors,
) -> Result<BTreeMap<u64, SessionDecision>> {
    // Include complete native wires even when capture ended mid-transaction.
    let mut admissions = anchors
        .pool_setup
        .union(&anchors.in_transaction)
        .copied()
        .collect::<BTreeSet<_>>();
    admissions.extend(
        anchors
            .unverified
            .union(&anchors.transaction_starts)
            .copied(),
    );
    if admissions.is_empty() {
        return Ok(BTreeMap::new());
    }
    let mut facts = evidence.session_transaction_reproof(&Arc::new(anchors));
    if facts.is_empty() {
        return Ok(BTreeMap::new());
    }
    session_records::visit_connections_for_replay(root, &admissions, |record| {
        if let Some(facts) = evidence
            .owner(record)
            .and_then(|owner| facts.get_mut(owner))
        {
            facts.observe(record)?;
        }
        Ok(())
    })?;
    let mut proved = BTreeMap::new();
    for facts in facts.into_values() {
        for decision in facts.finish()? {
            if decision.step == Some(ReplaySessionStep::Unverified) {
                continue;
            }
            ensure!(
                proved.insert(decision.sequence, decision).is_none(),
                "duplicate recovered Session decision"
            );
        }
    }
    Ok(proved)
}

#[cfg(test)]
mod tests {
    use super::*;
    use traffic_model::recording::{
        MANIFEST_FILE, RecordingManifest, SESSION_RECORDING_SCHEMA, SourceArtifactIdentity,
    };
    use uuid::Uuid;

    fn step(sequence: u64, step: ReplaySessionStep) -> SessionDecision {
        SessionDecision {
            sequence,
            step: Some(step),
            driver_prelude: None,
        }
    }

    #[tokio::test]
    async fn both_schedule_sizes_preserve_order_and_require_matching_admissions() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let root = dir.path();
        let files = session_schedule::seal(
            root,
            vec![
                step(9, ReplaySessionStep::Optional),
                step(3, ReplaySessionStep::AutocommitWrite),
            ],
        )
        .await?;
        let epoch = Uuid::new_v4();
        let manifest = RecordingManifest {
            schema: SESSION_RECORDING_SCHEMA.into(),
            run_id: "schedule".into(),
            run_epoch: epoch,
            process_epochs: vec![epoch],
            capture_policy_identity: "test".into(),
            source_python_hash_seed: None,
            source_artifact: SourceArtifactIdentity::Unavailable {
                reason: "test".into(),
            },
            sealed: true,
            capture_complete: true,
            coverage: Default::default(),
            records: 0,
            unattributed_records: 0,
            semantic_inventory: Default::default(),
            inputs: Vec::new(),
            files: files.into(),
        };
        std::fs::write(root.join(traffic_recording_store::session::FILE), b"")?;
        std::fs::write(root.join(MANIFEST_FILE), serde_json::to_vec(&manifest)?)?;
        let providers = EvidenceRegistry::default();
        for limit in [0, u64::MAX] {
            let open = || -> Result<Schedule> {
                let mut schedule = Schedule::open(root)?;
                schedule.prepare(root, &providers, BTreeSet::new(), limit)?;
                Ok(schedule)
            };
            let mut schedule = open()?;
            assert!(schedule.decision(1)?.is_none());
            assert_eq!(
                schedule.decision(3)?.unwrap().step,
                Some(ReplaySessionStep::AutocommitWrite)
            );
            assert!(schedule.decision(7)?.is_none());
            assert_eq!(
                schedule.decision(9)?.unwrap().step,
                Some(ReplaySessionStep::Optional)
            );
            schedule.finish()?;
            assert!(open()?.decision(4).is_err());
            assert!(open()?.finish().is_err());
        }
        Ok(())
    }

    #[test]
    fn transaction_proof_precedes_recorded_step_then_supplemental_setup() -> Result<()> {
        let mut schedule = Schedule::from_tape(Box::new(
            [
                step(2, ReplaySessionStep::Unverified),
                step(5, ReplaySessionStep::Optional),
            ]
            .into_iter()
            .map(Ok),
        ));
        schedule
            .reproved_transactions
            .insert(2, step(2, ReplaySessionStep::InTransaction));
        for seq in [2, 5, 8] {
            schedule
                .supplemental_preludes
                .insert(seq, DriverPrelude::MysqlTransactionBegin);
        }
        assert_eq!(
            schedule.decision(2)?.unwrap().step,
            Some(ReplaySessionStep::InTransaction)
        );
        assert_eq!(
            schedule.decision(5)?.unwrap().step,
            Some(ReplaySessionStep::Optional)
        );
        assert_eq!(
            schedule.decision(8)?.unwrap().driver_prelude,
            Some(DriverPrelude::MysqlTransactionBegin)
        );
        schedule.finish()
    }

    #[test]
    fn native_provider_owns_the_initial_setup_window() {
        let providers = crate::protocols::default_providers();
        let setups = providers.evidence().session_setups();
        assert_eq!(setups["mysql"].proof, DriverPrelude::MysqlSqlalchemyPymysql);
        assert_eq!(setups["mysql"].prefix_records, 13);
        assert!(!setups.contains_key("redis"));
    }
}
