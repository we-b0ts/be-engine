use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use super::{
    Registration,
    learned::{Action, Index, Learned},
};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use tokio::io::AsyncReadExt;
use traffic_replay::{EventKind, SequencePlan};

const MAX_PLAN_BYTES: usize = 64 * 1024 * 1024;

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Plan {
    #[serde(default)]
    cases: BTreeMap<String, Vec<Checkpoint>>,
    pub(super) reviewed_policy: Option<super::reviewed::ReviewedPolicy>,
    #[serde(default)]
    pub(super) learned: Learned,
    #[serde(default, deserialize_with = "Learned::inferred")]
    inferred: Learned,
    #[serde(skip)]
    case_indices: BTreeMap<String, Index<usize>>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(try_from = "CheckpointFields")]
pub(super) struct Checkpoint {
    pub(super) site: String,
    pub(super) stream: String,
    pub(super) occurrence: u64,
    pub(super) consumed_through: u64,
    pub(super) anchor: Anchor,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CheckpointFields {
    site: String,
    stream: String,
    occurrence: u64,
    consumed_through: u64,
    before_request: Option<u64>,
    before_event: Option<u64>,
    cancel_before_event: Option<u64>,
}

#[derive(Clone, Copy, Debug, Serialize)]
#[serde(rename_all = "snake_case")]
pub(in crate::replay) enum Anchor {
    BeforeRequest(u64),
    BeforeEvent(u64),
    CancelBeforeEvent(u64),
    LearnedAt(u64),
}

impl TryFrom<CheckpointFields> for Checkpoint {
    type Error = &'static str;

    fn try_from(fields: CheckpointFields) -> Result<Self, Self::Error> {
        let anchor = match (
            fields.before_request,
            fields.before_event,
            fields.cancel_before_event,
        ) {
            (Some(sequence), None, None) => Anchor::BeforeRequest(sequence),
            (None, Some(sequence), None) => Anchor::BeforeEvent(sequence),
            (None, None, Some(sequence)) => Anchor::CancelBeforeEvent(sequence),
            _ => {
                return Err(
                    "a Replay timer needs exactly one before_request, before_event or cancel_before_event anchor",
                );
            }
        };
        Ok(Self {
            site: fields.site,
            stream: fields.stream,
            occurrence: fields.occurrence,
            consumed_through: fields.consumed_through,
            anchor,
        })
    }
}

impl Anchor {
    pub(super) fn sequence(self) -> u64 {
        match self {
            Self::BeforeRequest(sequence)
            | Self::BeforeEvent(sequence)
            | Self::CancelBeforeEvent(sequence)
            | Self::LearnedAt(sequence) => sequence,
        }
    }

    pub(in crate::replay) fn accepts(self, kind: EventKind) -> bool {
        match self {
            Self::LearnedAt(_) => true,
            Self::BeforeRequest(_) => kind == EventKind::Request,
            Self::BeforeEvent(_) => kind == EventKind::SessionSourceExit,
            Self::CancelBeforeEvent(_) => {
                matches!(
                    kind,
                    EventKind::PrimaryResponseEnd | EventKind::SessionSourceExit
                )
            }
        }
    }

    pub(in crate::replay) fn gates_event(self) -> bool {
        matches!(self, Self::BeforeRequest(_) | Self::BeforeEvent(_))
    }
}

impl Plan {
    pub(super) async fn load(path: &Path) -> Result<Self> {
        let file = tokio::fs::File::open(path)
            .await
            .with_context(|| format!("open Replay timer plan {}", path.display()))?;
        let mut bytes = Vec::new();
        file.take(MAX_PLAN_BYTES as u64 + 1)
            .read_to_end(&mut bytes)
            .await?;
        ensure!(
            bytes.len() <= MAX_PLAN_BYTES,
            "Replay timer plan is too large"
        );
        let mut plan: Self = serde_json::from_slice(&bytes).context("decode Replay timer plan")?;
        if let Some(reviewed) = &plan.reviewed_policy {
            reviewed.validate()?;
        }
        for (case, checkpoints) in &plan.cases {
            ensure!(
                valid_name(case) && !checkpoints.is_empty(),
                "invalid Case entry in Replay timer plan"
            );
            let mut wake_anchors = BTreeSet::new();
            let index = plan.case_indices.entry(case.clone()).or_default();
            for (i, checkpoint) in checkpoints.iter().enumerate() {
                ensure!(
                    valid_name(&checkpoint.site)
                        && valid_name(&checkpoint.stream)
                        && checkpoint.occurrence != 0
                        && checkpoint.anchor.sequence() != 0,
                    "invalid Replay timer checkpoint for Case {case}"
                );
                ensure!(
                    (!checkpoint.anchor.gates_event()
                        || wake_anchors.insert(checkpoint.anchor.sequence()))
                        && index
                            .insert(
                                &checkpoint.site,
                                &checkpoint.stream,
                                checkpoint.occurrence,
                                i
                            )
                            .is_none(),
                    "duplicate Replay timer identity or anchor for Case {case}"
                );
                if case == super::super::session::TIMER_SCOPE {
                    plan.learned.remove(
                        &checkpoint.site,
                        &checkpoint.stream,
                        checkpoint.occurrence,
                    );
                    plan.inferred.remove(
                        &checkpoint.site,
                        &checkpoint.stream,
                        checkpoint.occurrence,
                    );
                }
            }
        }
        Ok(plan)
    }

    pub(super) fn checkpoints(&self, case: &str) -> &[Checkpoint] {
        self.cases.get(case).map_or(&[], Vec::as_slice)
    }

    pub(super) fn checkpoint(&self, registration: &Registration) -> Option<(usize, &Checkpoint)> {
        let index = *self
            .case_indices
            .get(&registration.case_id)?
            .get(registration)?;
        Some((index, &self.cases[&registration.case_id][index]))
    }

    pub(super) fn session_action(&self, registration: &Registration) -> Result<Option<Action>> {
        match self.learned.lookup(registration)? {
            Some(action) => Ok(Some(action)),
            None => self.inferred.lookup(registration),
        }
    }

    pub(super) fn validate_case(&self, case: &str, sequence: Option<&SequencePlan>) -> Result<()> {
        ensure!(
            self.learned.is_empty() && self.inferred.is_empty(),
            "learned timer decisions require Session Replay"
        );
        for checkpoint in self.checkpoints(case) {
            ensure!(
                matches!(checkpoint.anchor, Anchor::BeforeRequest(_)),
                "event-based Replay timer anchors require session Replay"
            );
            ensure!(
                sequence.is_some_and(|plan| plan.is_request_sequence(checkpoint.anchor.sequence())),
                "Replay timer anchor {} is not a request in the Source sequence for Case {case}",
                checkpoint.anchor.sequence()
            );
        }
        Ok(())
    }

    pub(super) fn validate_session(&self, scope: &str, sequence: &SequencePlan) -> Result<()> {
        ensure!(
            self.cases.keys().all(|case| case == scope),
            "session Replay timer plan must use the {scope:?} scope"
        );
        let stop = sequence
            .events()
            .find(|event| event.kind == EventKind::SessionStop);
        for at in self
            .learned
            .wake_sequences()
            .chain(self.inferred.wake_sequences())
        {
            ensure!(
                stop.is_some_and(|event| event.sequence < at) || sequence.event(at).is_some(),
                "learned timer has no Source event at {at}"
            );
        }
        for checkpoint in self.checkpoints(scope) {
            let anchor = checkpoint.anchor;
            if stop.is_some_and(|event| anchor.sequence() > event.sequence) {
                continue;
            }
            ensure!(
                sequence
                    .event(anchor.sequence())
                    .is_some_and(|event| anchor.accepts(event.kind)),
                "Replay timer {anchor:?} does not identify a compatible Source session event"
            );
        }
        Ok(())
    }

    pub(super) fn stream_session_anchors(&self, scope: &str) -> Result<BTreeMap<u64, Vec<Anchor>>> {
        ensure!(
            self.cases.keys().all(|case| case == scope),
            "session Replay timer plan must use the {scope:?} scope"
        );
        let mut anchors = BTreeMap::<_, Vec<_>>::new();
        for at in self
            .learned
            .wake_sequences()
            .chain(self.inferred.wake_sequences())
        {
            anchors
                .entry(at)
                .or_insert_with(|| vec![Anchor::LearnedAt(at)]);
        }
        for step in self.checkpoints(scope) {
            anchors
                .entry(step.anchor.sequence())
                .or_default()
                .push(step.anchor);
        }
        Ok(anchors)
    }
}

pub(super) fn valid_name(name: &str) -> bool {
    !name.is_empty() && name.len() <= 256 && !name.chars().any(char::is_control)
}
