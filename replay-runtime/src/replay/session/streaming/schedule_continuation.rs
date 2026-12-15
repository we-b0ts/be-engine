//! Extend native setup proofs using sealed Source wire continuity.
use super::*;
use traffic_engine_replay::protocols::DependencyProviders;
use traffic_recording_store::session_records;

pub(super) fn collect(
    root: &Path,
    providers: &DependencyProviders,
    retained_requests: BTreeSet<u64>,
) -> Result<BTreeMap<u64, DriverPrelude>> {
    let mut sealed = BTreeSet::new();
    let mut continuations = BTreeMap::new();
    let retained_requests = Arc::new(retained_requests);
    let evidence = providers.evidence();
    for decision in session_schedule::read_for_replay(root)? {
        let decision = decision?;
        if decision.driver_prelude == Some(DriverPrelude::MysqlSqlalchemyPymysql) {
            sealed.insert(decision.sequence);
        }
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
    // Older schedules can lack an initialization proof for a different
    // driver handshake. Never replace a sealed step or a timer anchor.
    let mut prefixes = evidence.session_scope_facts();
    session_records::visit_connection_prefixes_for_replay(root, "mysql", 13, |record| {
        if let Some(facts) = evidence
            .owner(record)
            .and_then(|owner| prefixes.get_mut(owner))
        {
            facts.observe(record)?;
        }
        Ok(())
    })?;
    for facts in prefixes.into_values() {
        for decision in facts.finish()? {
            if let Some(proof @ DriverPrelude::MysqlSqlalchemyPymysql) = decision.driver_prelude
                && !retained_requests.contains(&decision.sequence)
                && !sealed.contains(&decision.sequence)
            {
                extended.insert(decision.sequence, proof);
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
