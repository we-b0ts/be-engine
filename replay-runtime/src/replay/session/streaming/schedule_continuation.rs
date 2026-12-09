//! Extend native setup proofs using sealed Source wire continuity.
use super::*;
use traffic_engine_replay::protocols::DependencyProviders;
use traffic_recording_store::session_records;

pub(super) fn collect(
    root: &Path,
    providers: &DependencyProviders,
    retained_requests: BTreeSet<u64>,
) -> Result<BTreeMap<u64, DriverPrelude>> {
    let mut continuations = BTreeMap::new();
    let retained_requests = Arc::new(retained_requests);
    let evidence = providers.evidence();
    for decision in session_schedule::read_for_replay(root)? {
        let decision = decision?;
        if let Some(facts) = decision.driver_prelude.and_then(|proof| {
            evidence.session_prelude_continuation(proof, decision.sequence, &retained_requests)
        }) {
            continuations.insert(decision.sequence, facts);
        }
    }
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
