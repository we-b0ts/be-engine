//! A process task can compute a cutoff once and reuse it across a long scan.
//! Only committed matches authorize reusing the original comparison clocks.
use anyhow::Result;
use std::{any::Any, collections::BTreeMap};
use traffic_contract::compare::{AnchorClocks, Comparison};
use traffic_policy::{ObservationState, PolicyAction, PolicyDescriptor};
use uuid::Uuid;

const POLICY: PolicyDescriptor = PolicyDescriptor {
    id: "mysql.process_datetime",
    version: 1,
    description: "Validated process task SQL datetime pairs",
    actions: &[PolicyAction::Compare],
};
type Pair = (Uuid, String, String);
pub(super) type Cache = BTreeMap<Pair, AnchorClocks>;

#[derive(Clone)]
struct Proofs(Cache);

impl ObservationState for Proofs {
    fn clone_state(&self) -> Box<dyn ObservationState> {
        Box::new(self.clone())
    }
    fn as_any(&self) -> &dyn Any {
        self
    }
    fn merge(&mut self, other: &dyn ObservationState) -> Result<()> {
        let other = other
            .as_any()
            .downcast_ref::<Self>()
            .ok_or_else(|| anyhow::anyhow!("invalid SQL time proof"))?;
        self.0.extend(other.0.clone());
        Ok(())
    }
}

impl super::RequestContracts {
    pub(super) fn compare_task_time(
        &self,
        pair: Pair,
        clocks: AnchorClocks,
        compare: impl FnOnce(AnchorClocks) -> Result<Comparison>,
    ) -> Result<Comparison> {
        let known = self
            .state
            .lock()
            .expect("request contracts")
            .sql_times
            .get(&pair)
            .copied();
        let mut result = compare(known.unwrap_or(clocks))?;
        if known.is_none()
            && result.passed()
            && result.time_validations.contains_key("builtin.time")
        {
            result
                .observations
                .observe(&POLICY, Box::new(Proofs(Cache::from([(pair, clocks)]))))?;
        }
        Ok(result)
    }
    pub(super) fn sql_time_proofs(result: &Comparison) -> Option<Cache> {
        result
            .observations
            .get::<Proofs>(&POLICY)
            .map(|p| p.0.clone())
    }
    pub(super) fn remember_sql_times(&self, proofs: Cache) {
        const LIMIT: usize = 4096;
        let mut state = self.state.lock().expect("request contracts");
        if state.sql_times.len() + proofs.len() > LIMIT {
            state.sql_times.clear();
        }
        state.sql_times.extend(proofs.into_iter().take(LIMIT));
    }
}
