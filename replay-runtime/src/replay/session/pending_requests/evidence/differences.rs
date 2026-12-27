//! A failed matcher can short-circuit at the first different argument.
//! Inspect the already projected values independently for other leads.
//! No policy evaluation, pair inference or matching is performed here.
use serde::Serialize;
use std::cmp::Ordering;
use traffic_engine_replay::replay::native::diagnosis::CandidateDifference;
use traffic_protocol::{
    message::ProjectedMessage,
    report::diagnostics::{DiagnosticSchema, RequestPosition},
};

const MAX_POSITIONS: usize = 8;
const MAX_SLOTS: usize = 128;
const MAX_BYTES: usize = 128 * 1024;

#[derive(Clone, Debug, Serialize)]
pub(super) struct Comparison {
    differences: usize,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    positions: Vec<RequestPosition>,
    policy_findings: usize,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    limited: bool,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    analysis_unavailable: bool,
}

impl Comparison {
    pub(super) fn new(
        candidate: &CandidateDifference,
        schema: Option<&dyn DiagnosticSchema>,
    ) -> Self {
        let mut positions = Vec::new();
        let mut limited = candidate.analysis_limited || candidate.differences_omitted > 0;
        for difference in &candidate.differences {
            if let Some(position) = schema.and_then(|s| s.request_position(&difference.pointer))
                && !positions.contains(&position)
            {
                if positions.len() == MAX_POSITIONS {
                    limited = true;
                    break;
                }
                positions.push(position);
            }
        }
        Self {
            differences: candidate.differences.len() + candidate.differences_omitted,
            positions,
            policy_findings: candidate.policy_findings.len(),
            limited,
            analysis_unavailable: candidate.analysis_unavailable,
        }
    }
}

/// Bytes that differ may have valid mappings or normalization rules. This
/// separate observation must never contribute to the failed assertion count.
#[derive(Clone, Debug, Default, Serialize)]
pub(super) struct ByteChanges {
    positions: Vec<RequestPosition>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    limited: bool,
}

impl ByteChanges {
    pub(super) fn between(
        schema: &dyn DiagnosticSchema,
        source: &ProjectedMessage,
        target: &ProjectedMessage,
    ) -> Option<Self> {
        let mut changes = Self::default();
        let mut left = source.values.iter().peekable();
        let mut right = target.values.iter().peekable();
        let mut remaining = MAX_BYTES;
        for _ in 0..MAX_SLOTS {
            // Merge the ordered slots, including added and removed slots.
            // Charge names as well as equal-length payloads before comparing.
            let cost =
                left.peek().map_or(0, |(k, _)| k.len()) + right.peek().map_or(0, |(k, _)| k.len());
            let Some(rest) = remaining.checked_sub(cost) else {
                changes.limited = true;
                break;
            };
            remaining = rest;
            let order = match (left.peek(), right.peek()) {
                (Some((a, _)), Some((b, _))) => a.cmp(b),
                (Some(_), None) => Ordering::Less,
                (None, Some(_)) => Ordering::Greater,
                (None, None) => break,
            };
            let path = match order {
                Ordering::Less => left.next().unwrap().0,
                Ordering::Greater => right.next().unwrap().0,
                Ordering::Equal => {
                    let (path, a) = left.next().unwrap();
                    let (_, b) = right.next().unwrap();
                    if a.bytes.len() == b.bytes.len() {
                        let Some(rest) = remaining.checked_sub(a.bytes.len()) else {
                            changes.limited = true;
                            break;
                        };
                        remaining = rest;
                        if a.bytes == b.bytes {
                            continue;
                        }
                    }
                    path
                }
            };
            if let Some(position) = schema.request_position(path)
                && !changes.positions.contains(&position)
            {
                if changes.positions.len() == MAX_POSITIONS {
                    changes.limited = true;
                    break;
                }
                changes.positions.push(position);
            }
        }
        changes.limited |= left.peek().is_some() || right.peek().is_some();
        (changes.limited || !changes.positions.is_empty()).then_some(changes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use traffic_protocol::message::ProjectedValue;

    struct Slots;
    impl DiagnosticSchema for Slots {
        fn request_position(&self, pointer: &str) -> Option<RequestPosition> {
            RequestPosition::indexed("slot", pointer, "/v/")
        }
    }

    fn message(slots: impl IntoIterator<Item = (usize, Vec<u8>)>) -> ProjectedMessage {
        ProjectedMessage {
            structure: serde_json::Value::Null,
            values: slots
                .into_iter()
                .map(|(n, data)| (format!("/v/{n}/private"), ProjectedValue::bytes(data)))
                .collect(),
        }
    }

    #[test]
    fn projection_sampling_budgets_footprint_and_reports_each_public_slot_once() {
        let left = message([(0, vec![1]), (1, vec![2]), (2, vec![3])]);
        let right = message([(0, vec![1]), (2, vec![4]), (3, vec![3])]);
        assert!(ByteChanges::between(&Slots, &left, &left).is_none());
        let changes = ByteChanges::between(&Slots, &left, &right).unwrap();
        assert_eq!(
            changes
                .positions
                .iter()
                .map(|p| p.index.unwrap())
                .collect::<Vec<_>>(),
            [1, 2, 3]
        );
        assert!(!changes.limited);
        assert!(!serde_json::to_string(&changes).unwrap().contains("private"));

        let huge = message([(0, vec![0; MAX_BYTES + 1])]);
        let many = message((0..=MAX_SLOTS).map(|n| (n, vec![])));
        for msg in [&huge, &many] {
            let result = ByteChanges::between(&Slots, msg, msg).unwrap();
            assert!(result.limited);
            assert!(result.positions.is_empty());
        }
        let result = ByteChanges::between(&Slots, &many, &message([])).unwrap();
        assert_eq!(result.positions.len(), MAX_POSITIONS);
        assert!(result.limited);
    }
}
