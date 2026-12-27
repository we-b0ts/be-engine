//! Independent Target output; expected Source responses never enter the driver.
use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde::Serialize;
use std::borrow::Cow;

use super::{ApiIdentity, CaseClock, PrimaryMetadata};
use crate::protocols::recording::events::HeaderMapSnapshot;

pub enum PrimaryObservation {
    Http(Box<crate::recorded_request::RecordedHttpResponse>),
}

/// Facts needed to advance replay after the observation is published.
/// No event payload or private data needs to be copied into the scheduler.
#[derive(Debug, Clone, Copy)]
pub struct PrimaryCompletion {
    pub status: u16,
    pub closes_replay_tail: bool,
    pub dependency_failed: bool,
}

pub struct PrimaryOutput {
    pub api: ApiIdentity,
    pub clocks: CaseClock,
    pub response_completed_at: Option<chrono::DateTime<chrono::Utc>>,
    pub observation: PrimaryObservation,
}

#[derive(Serialize)]
struct ActualResponse<'a> {
    primary: PrimaryMetadata,
    #[serde(skip_serializing_if = "Option::is_none")]
    interaction_started_at: Option<chrono::DateTime<chrono::Utc>>,
    version: u8,
    request_sent_at: chrono::DateTime<chrono::Utc>,
    #[serde(skip_serializing_if = "Option::is_none")]
    response_completed_at: Option<chrono::DateTime<chrono::Utc>>,
    #[serde(skip_serializing_if = "<[_]>::is_empty")]
    request_rules: &'a [crate::input_rules::RequestRuleObservation],
    #[serde(skip_serializing_if = "Option::is_none")]
    request_headers: Option<&'a HeaderMapSnapshot>,
    status: u16,
    #[serde(skip_serializing_if = "Option::is_none")]
    headers: Option<&'a HeaderMapSnapshot>,
    body: CapturedBody<'a>,
    #[serde(skip_serializing_if = "Option::is_none")]
    sse_observation: Option<&'a crate::http::sse::SseObservation>,
    #[serde(skip_serializing_if = "Option::is_none")]
    interaction: Option<&'a crate::interaction::model::OutputObservation>,
}

#[derive(Serialize)]
struct CapturedBody<'a> {
    encoding: &'static str,
    data: Cow<'a, str>,
    truncated: bool,
}

impl<'a> CapturedBody<'a> {
    fn from_bytes(bytes: &'a [u8]) -> Self {
        let (encoding, data) = match std::str::from_utf8(bytes) {
            Ok(text) => ("utf8", Cow::Borrowed(text)),
            Err(_) => ("base64", Cow::Owned(STANDARD.encode(bytes))),
        };
        Self {
            encoding,
            data,
            truncated: false,
        }
    }
}

impl PrimaryOutput {
    pub fn completion(&self) -> PrimaryCompletion {
        use crate::interaction::model::EndReason;
        let PrimaryObservation::Http(response) = &self.observation;
        let interaction = response.interaction.as_ref();
        PrimaryCompletion {
            status: response.status.as_u16(),
            closes_replay_tail: interaction
                .is_some_and(|observed| observed.end.observes_replay_close_tail(observed.protocol)),
            dependency_failed: interaction
                .is_some_and(|observed| observed.end.reason == EndReason::DependencyFailure),
        }
    }

    pub fn artifact(&self) -> impl Serialize + '_ {
        let metadata = || PrimaryMetadata {
            api: self.api.clone(),
            clocks: crate::policy_evidence::WitnessClocks {
                case: self.clocks.anchors(),
                ..Default::default()
            },
        };
        match &self.observation {
            PrimaryObservation::Http(response) => ActualResponse {
                primary: metadata(),
                interaction_started_at: response.interaction_started_at,
                version: 1,
                request_sent_at: self.clocks.target_request_started_at,
                response_completed_at: self.response_completed_at,
                request_rules: &response.request_rules,
                request_headers: Some(&response.request_headers),
                status: response.status.as_u16(),
                headers: Some(&response.headers),
                // Logical events already contain the observed stream.
                body: CapturedBody::from_bytes(if response.interaction.is_some() {
                    &[]
                } else {
                    &response.body
                }),
                sse_observation: response.sse_observation.as_ref(),
                interaction: response.interaction.as_ref(),
            },
        }
    }
}

#[cfg(test)]
mod tests;
