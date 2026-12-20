//! Recompute transaction decisions from sealed Source connection records.
use super::*;
use traffic_engine_replay::protocols::DependencyProviders;
use traffic_protocol::evidence::TransactionReproofAnchors;
use traffic_recording_store::session_records;

pub(super) fn collect(
    root: &Path,
    providers: &DependencyProviders,
) -> Result<BTreeMap<u64, SessionDecision>> {
    let (_, manifest) = crate::dependency_index::recording::manifest(root)?;
    let mut anchors = TransactionReproofAnchors {
        prefix_end: manifest
            .coverage
            .replay_stop_before
            .filter(|_| !manifest.capture_complete)
            .map(|n| n.get()),
        ..Default::default()
    };
    let mut admissions = BTreeSet::new();
    for decision in session_schedule::read_for_replay(root)? {
        let decision = decision?;
        anchors.sealed.insert(decision.sequence);
        if decision.driver_prelude == Some(DriverPrelude::MysqlSqlalchemyPymysql) {
            anchors.pool_setup.insert(decision.sequence);
            admissions.insert(decision.sequence);
        }
        match decision.step {
            // Load the full wire even when the recording ended before a
            // transaction terminal. This does not authorize a write reproof.
            Some(ReplaySessionStep::InTransaction) => {
                anchors.in_transaction.insert(decision.sequence);
                admissions.insert(decision.sequence);
            }
            Some(ReplaySessionStep::Unverified) => {
                anchors.unverified.insert(decision.sequence);
            }
            Some(ReplaySessionStep::Start | ReplaySessionStep::ImplicitStart) => {
                anchors.transaction_starts.insert(decision.sequence);
            }
            _ => {}
        }
    }
    admissions.extend(
        anchors
            .unverified
            .union(&anchors.transaction_starts)
            .copied(),
    );
    if admissions.is_empty() {
        return Ok(BTreeMap::new());
    }
    let evidence = providers.evidence();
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
