//! Inspect shapes and origins only. No evidence lookup, selector evaluation,
//! candidate values or string constraints belong in this projection.
use std::{collections::BTreeSet, path::Path};

use anyhow::{Result, ensure};
use serde::Serialize;
use traffic_model::{
    observation::{
        RequestScope,
        generated::{Format, Recorded, Reference, validate_site},
    },
    recording::identity::IdentityKind,
};
use traffic_recording_store::{
    observations::generated::{self, Observed},
    session::ownership::{EvidenceSource, GeneratedEvidence, OwnershipOverrides},
};
use uuid::Uuid;

#[derive(Default, Serialize)]
pub struct InputSelection {
    pub case_requests: BTreeSet<u64>,
    pub source_task_id: Option<Uuid>,
    pub site: Option<String>,
    pub observation: Option<u64>,
    pub evidence_seq: Option<u64>,
}

#[derive(Serialize)]
#[serde(rename_all = "snake_case")]
enum Kind {
    Inline,
    Request,
    Response,
    Literal,
    ResponsePart,
}

#[derive(Serialize)]
struct InputRow {
    scope: RequestScope,
    #[serde(skip_serializing_if = "Option::is_none")]
    case_request_seq: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    source_task_id: Option<Uuid>,
    site: String,
    format: Format,
    kind: Kind,
    #[serde(flatten)]
    origin: Origin,
}

#[derive(Serialize)]
#[serde(untagged)]
enum Origin {
    Observed {
        observation: u64,
        observed_task_id: Uuid,
        #[serde(skip_serializing_if = "Option::is_none")]
        observed_scope: Option<RequestScope>,
        #[serde(skip_serializing_if = "Option::is_none")]
        received_offset_micros: Option<u64>,
        #[serde(skip_serializing_if = "Option::is_none")]
        source_site: Option<String>,
    },
    Restored {
        evidence_seq: u64,
        #[serde(skip_serializing_if = "Option::is_none")]
        before_observation: Option<u64>,
        #[serde(skip_serializing_if = "Option::is_none")]
        after_last_observation: Option<u64>,
        repeat: u8,
    },
}

impl InputRow {
    fn recorded(row: Observed) -> Self {
        let case_request_seq = match row.scope {
            RequestScope::Process => None,
            RequestScope::Case { case_id } => IdentityKind::Case.sequence(row.epoch, case_id),
        };
        let (site, format, kind) = match row.sample {
            Recorded::Inline(sample) => (sample.site, sample.input.format(), Kind::Inline),
            Recorded::Reference { site, reference } => (
                site,
                Format::Text,
                match reference {
                    Reference::Request(_) => Kind::Request,
                    Reference::Response(_) => Kind::Response,
                },
            ),
        };
        Self {
            case_request_seq,
            scope: row.scope,
            source_task_id: row.source_task_id,
            site,
            format,
            kind,
            origin: Origin::Observed {
                observation: row.sequence,
                observed_task_id: row.observed_task_id,
                observed_scope: (row.observed_scope != row.scope).then_some(row.observed_scope),
                received_offset_micros: row.received_offset_micros,
                source_site: row.source_site,
            },
        }
    }

    fn restored(plan: &OwnershipOverrides, row: &GeneratedEvidence) -> Result<Self> {
        let (scope, source_task_id) = row.owner(plan)?;
        validate_site(&row.site)?;
        let (format, kind) = match &row.source {
            EvidenceSource::Literal { input, .. } => (input.format(), Kind::Literal),
            EvidenceSource::Request(_) => (Format::Text, Kind::Request),
            EvidenceSource::ResponsePart { .. } => (Format::Text, Kind::ResponsePart),
        };
        Ok(Self {
            case_request_seq: row.case_request_seq,
            scope,
            source_task_id,
            site: row.site.clone(),
            format,
            kind,
            origin: Origin::Restored {
                evidence_seq: row.evidence_seq,
                before_observation: row.before_observation,
                after_last_observation: row.after_last_observation,
                repeat: row.repeat.map_or(1, Into::into),
            },
        })
    }
}

impl InputSelection {
    fn matches(&self, row: &InputRow) -> bool {
        if !self.case_requests.is_empty()
            && !row
                .case_request_seq
                .is_some_and(|n| self.case_requests.contains(&n))
            || self.site.as_ref().is_some_and(|site| site != &row.site)
        {
            return false;
        }
        let task = self
            .source_task_id
            .filter(|id| row.source_task_id != Some(*id));
        match row.origin {
            Origin::Observed {
                observation,
                observed_task_id,
                ..
            } => {
                self.evidence_seq.is_none()
                    && self.observation.is_none_or(|n| observation == n)
                    && task.is_none_or(|id| id == observed_task_id)
            }
            Origin::Restored { evidence_seq, .. } => {
                self.observation.is_none()
                    && self.evidence_seq.is_none_or(|n| n == evidence_seq)
                    && task.is_none()
            }
        }
    }
}

#[derive(Serialize)]
pub struct InputPage {
    frozen_plan: bool,
    matched_rows: usize,
    matched_draws: usize,
    rows: Vec<InputRow>,
    #[serde(skip)]
    pub next_cursor: Option<String>,
}

impl InputPage {
    /// Sidecar observations and frozen supplements use different clocks. Keep
    /// each in its own file order and expose anchors rather than sorting their
    /// sequence numbers together. Verify the entire sidecar before publishing.
    pub fn read(
        root: &Path,
        plan: Option<&OwnershipOverrides>,
        attempt: Option<Uuid>,
        selection: &InputSelection,
        cursor: Option<&str>,
        limit: u16,
    ) -> Result<Self> {
        ensure!(
            (1..=200).contains(&limit),
            "input page limit must be 1..200"
        );
        if let Some(site) = &selection.site {
            validate_site(site)?;
        }
        let (position, offset) = match cursor {
            Some(cursor) => {
                let (key, offset) = cursor
                    .rsplit_once(':')
                    .ok_or_else(|| anyhow::anyhow!("invalid inputs cursor"))?;
                (Some(key), offset.parse::<usize>()?)
            }
            None => (None, 0),
        };
        let mut rows = Vec::with_capacity(usize::from(limit));
        let mut matched_rows = 0;
        let mut matched_draws = 0;
        let mut accept = |row: InputRow| {
            if !selection.matches(&row) {
                return;
            }
            matched_draws += match row.origin {
                Origin::Observed { .. } => 1,
                Origin::Restored { repeat, .. } => usize::from(repeat),
            };
            if matched_rows >= offset && rows.len() < usize::from(limit) {
                rows.push(row);
            }
            matched_rows += 1;
        };
        let epoch = generated::visit(root, plan, |observation| {
            accept(InputRow::recorded(observation));
            Ok(())
        })?;
        if let Some(plan) = plan {
            for row in &plan.generated_inputs {
                accept(InputRow::restored(plan, row)?);
            }
        }
        let key = traffic_recording_store::source::digest(&serde_json::to_vec(&(
            epoch,
            attempt,
            plan.is_some(),
            selection,
        ))?);
        ensure!(
            position.is_none_or(|p| p == key) && offset <= matched_rows,
            "inputs cursor does not match this recording, Replay attempt and selection"
        );
        let after = offset + rows.len();
        Ok(Self {
            frozen_plan: plan.is_some(),
            matched_rows,
            matched_draws,
            rows,
            next_cursor: (after < matched_rows).then(|| format!("{key}:{after}")),
        })
    }
}
