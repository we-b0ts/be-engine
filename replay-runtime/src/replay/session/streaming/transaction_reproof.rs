//! Recompute transaction decisions from sealed Source connection records.
use super::*;
use traffic_engine_replay::protocols::DependencyProviders;
use traffic_recording_store::session_records;

pub(super) fn collect(
    root: &Path,
    providers: &DependencyProviders,
) -> Result<BTreeMap<u64, SessionDecision>> {
    let mut unverified = BTreeSet::new();
    for decision in session_schedule::read_for_replay(root)? {
        let decision = decision?;
        if decision.step == Some(ReplaySessionStep::Unverified) {
            unverified.insert(decision.sequence);
        }
    }
    if unverified.is_empty() {
        return Ok(BTreeMap::new());
    }
    let unverified = Arc::new(unverified);
    let evidence = providers.evidence();
    let mut facts = evidence.session_transaction_reproof(&unverified);
    if facts.is_empty() {
        return Ok(BTreeMap::new());
    }
    session_records::visit_connections_for_replay(root, &unverified, |record| {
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
