//! A process task can compute a cutoff once and reuse it across a long scan.
//! Only committed matches authorize reusing the original comparison clocks.
use anyhow::Result;
use chrono::NaiveDateTime;
use traffic_protocol_mysql::sql;

const DATETIME: &str = "%Y-%m-%d %H:%M:%S%.6f";

fn timestamp(text: &str) -> Option<NaiveDateTime> {
    (text.len() == 26)
        .then(|| NaiveDateTime::parse_from_str(text, DATETIME).ok())
        .flatten()
}

// A later SELECT can add a second endpoint derived from the same scan clock.
// Reuse a committed anchor only if both bounds occur in the Source statement
// and the Target preserves their exact microsecond interval.
pub(super) fn bounds(statement: &str) -> Option<[NaiveDateTime; 2]> {
    if !statement.contains(':') {
        return None;
    }
    let tokens = sql::tokens_shared(statement)?;
    if !tokens.first()?.is("select") {
        return None;
    }
    let mut times = tokens.iter().filter_map(|token| match token {
        sql::Token::Bytes(value) => timestamp(std::str::from_utf8(value).ok()?),
        _ => None,
    });
    let pair = [times.next()?, times.next()?];
    (times.next().is_none() && pair[0] != pair[1]).then_some(pair)
}

fn related(pair: &Pair, bounds: [NaiveDateTime; 2]) -> Option<Pair> {
    let source = timestamp(&pair.1)?;
    let target = timestamp(&pair.2)?;
    let other = if source == bounds[0] {
        bounds[1]
    } else if source == bounds[1] {
        bounds[0]
    } else {
        return None;
    };
    let derived = target.checked_add_signed(other - source)?;
    Some((
        pair.0,
        other.format(DATETIME).to_string(),
        derived.format(DATETIME).to_string(),
    ))
}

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
        bounds: Option<[NaiveDateTime; 2]>,
        clocks: AnchorClocks,
        compare: impl FnOnce(AnchorClocks) -> Result<Comparison>,
    ) -> Result<Comparison> {
        let lookup = |key: &Pair| {
            self.state
                .lock()
                .expect("request contracts")
                .sql_times
                .get(key)
                .copied()
        };
        let known = lookup(&pair).or_else(|| lookup(&related(&pair, bounds?)?));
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
