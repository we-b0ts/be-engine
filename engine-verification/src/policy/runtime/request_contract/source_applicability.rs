//! Policy eligibility uses the same decoded Source events as native replay.
use super::*;
use crate::replay::dependencies::{SourceEvidence, SourceRecord};
use case_plan::SourceFact;

fn plan_fact(event: &Value) -> Option<SourceFact> {
    if !crate::dependency::observation::is_case_event(event) {
        return None;
    }
    SourceFact::from_event(event)
}

impl RequestContracts {
    pub(crate) fn observe_prepared_source<R: SourceRecord>(
        &self,
        case: &str,
        records: &[(usize, R)],
        evidence: SourceEvidence<'_>,
    ) -> Result<()> {
        if !self.enabled() {
            return Ok(());
        }
        self.register_source_records(case, records, evidence)?;
        let facts = records
            .iter()
            .filter_map(|(_, record)| record.native_event())
            .filter_map(plan_fact)
            .collect();
        self.merge_source_facts(case, facts);
        Ok(())
    }

    /// Standalone policy analysis has no runtime inventory to borrow.
    pub(crate) fn observe_source_file(&self, case: &ReplayCase) -> Result<()> {
        let mut input = crate::dependency_index::RecordStream::open(&case.dependencies_path)?;
        let mut facts = BTreeSet::new();
        while let Some((_, _, event)) = input.next_value()? {
            if let Some(fact) = event.as_ref().and_then(plan_fact) {
                facts.insert(fact);
            }
        }
        self.merge_source_facts(&case.id, facts);
        Ok(())
    }

    fn merge_source_facts(&self, case: &str, facts: BTreeSet<SourceFact>) {
        if facts.is_empty() {
            return;
        }
        let mut state = self.state.lock().expect("request contracts");
        match state.source_plan_facts.entry(case.into()) {
            std::collections::btree_map::Entry::Occupied(mut stored) => {
                stored.get_mut().extend(facts)
            }
            std::collections::btree_map::Entry::Vacant(stored) => {
                stored.insert(facts);
            }
        }
    }
}

#[cfg(test)]
mod tests;
