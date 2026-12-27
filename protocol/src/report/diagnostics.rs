//! Native report locations and safe diagnostic projections supplied to the host.
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Provider-owned interpretation of native evidence. The host retains the
/// original facts, command construction, issue state and publication.
#[derive(Debug, Default)]
pub struct Diagnosis {
    pub details: serde_json::Map<String, Value>,
    pub limitations: Vec<String>,
    pub next_steps: Vec<String>,
}

#[derive(Debug, Clone, Copy)]
pub enum Direction {
    Provisional,
    UnusedRecorded,
    /// A request that may be selected by observation ID for attribution.
    /// Unsupported and unsafe events still use TargetOnly.
    UnmatchedTarget,
    TargetOnly,
    Paired,
}

#[derive(Debug, Clone, Copy)]
pub struct Field {
    pub name: &'static str,
    pub reason: &'static str,
    pub direction: Direction,
    pub label: Option<&'static str>,
}

impl Field {
    pub const fn unmatched(name: &'static str) -> Self {
        Self {
            name,
            reason: "unmatched_target",
            direction: Direction::UnmatchedTarget,
            label: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Difference {
    pub kind: String,
    pub expected: Observation,
    pub actual: Observation,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Observation {
    pub presence: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signature: Option<Value>,
}

const FIELDS: &[Field] = &[
    Field::unmatched("unmatched"),
    Field {
        name: "unsupported",
        reason: "unsupported_target",
        direction: Direction::TargetOnly,
        label: None,
    },
    Field {
        name: "unsafe_events",
        reason: "unsafe_target",
        direction: Direction::TargetOnly,
        label: None,
    },
    Field {
        name: "unused_case",
        reason: "unused_recorded",
        direction: Direction::UnusedRecorded,
        label: None,
    },
];

/// A provider-owned, value-free position for compact Session diagnosis.
/// The slot is a constant such as "argument". Indexes are zero-based.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct RequestPosition {
    pub slot: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub index: Option<usize>,
}

impl RequestPosition {
    pub fn named(slot: &'static str) -> Self {
        Self { slot, index: None }
    }

    /// Extract only a numeric native index. Nested document paths and names
    /// can contain application data and stay in the private observation.
    pub fn indexed(slot: &'static str, pointer: &str, prefix: &str) -> Option<Self> {
        let index = pointer.strip_prefix(prefix)?.split('/').next()?;
        if index.is_empty() || index.len() > 10 || !index.bytes().all(|byte| byte.is_ascii_digit())
        {
            return None;
        }
        Some(Self {
            slot,
            index: Some(index.parse().ok()?),
        })
    }
}

pub trait DiagnosticSchema: Send + Sync {
    /// Opt in only for positions safe to report without a private payload.
    fn request_position(&self, _pointer: &str) -> Option<RequestPosition> {
        None
    }

    fn diagnose(&self, _facts: &Value) -> Diagnosis {
        Diagnosis::default()
    }
    fn has_value_difference(&self, _facts: &Value) -> bool {
        false
    }
    fn section<'a>(&self, report: &'a Value, protocol: &str) -> &'a Value {
        &report["dependency_protocols"][protocol]
    }
    fn fields(&self) -> &'static [Field] {
        FIELDS
    }
    fn matched_rows<'a>(&self, report: &'a Value, protocol: &str) -> &'a Value {
        &self.section(report, protocol)["matched"]
    }
    fn additional_dirty(&self, _report: &Value) -> bool {
        false
    }
    fn operation(&self, event: &Value) -> String {
        let parts = ["command", "method", "operation", "topic"]
            .into_iter()
            .filter_map(|field| event[field].as_str())
            .collect::<Vec<_>>();
        if parts.is_empty() {
            event["command_mismatch"]["received"]
                .as_str()
                .unwrap_or("unknown")
                .into()
        } else {
            parts.join(" ")
        }
    }
    fn signature(&self, event: &Value) -> Value {
        let fields = [
            "command",
            "method",
            "operation",
            "topic",
            "database",
            "index",
            "connection_id",
            "query_sequence",
            "row_count",
            "status",
            "reason",
            "diagnostic",
            "command_mismatch",
            "target_event_index",
            "target_observation_id",
            "failure_kind",
            "client_outcome",
            "duration_ms",
            "candidate_comparisons",
            "candidate_comparisons_omitted",
        ];
        Value::Object(
            fields
                .into_iter()
                .filter_map(|field| event.get(field).map(|value| (field.into(), value.clone())))
                .collect(),
        )
    }
    fn paired_difference(&self, _event: &Value) -> Option<Difference> {
        None
    }
    fn fingerprint(&self, _event: &Value) -> Option<String> {
        None
    }
}

pub struct Standard;
pub static STANDARD: Standard = Standard;
impl DiagnosticSchema for Standard {}

#[test]
fn public_positions_discard_payload_paths_and_require_a_native_index() {
    let index = |pointer| RequestPosition::indexed("parameter", pointer, "/params/");
    let slot = index("/params/7/private_field/3").unwrap();
    assert_eq!(
        serde_json::json!(slot),
        serde_json::json!({"slot":"parameter","index":7})
    );
    for invalid in [
        "/params",
        "/params/",
        "/params//",
        "/params/secret",
        "/params/+1",
        "/params/-9",
        "/params/12345678901",
        "/body/0",
    ] {
        assert_eq!(index(invalid), None, "{invalid}");
    }
    assert_eq!(STANDARD.request_position("/params/7"), None);
}
