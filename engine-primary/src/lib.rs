//! Execute a recorded primary input without consulting expected response bodies.
//! Request policy is supplied by the caller. Only this layer drives Target I/O.
mod context;
mod output;
pub mod recorded_request;
#[cfg(test)]
mod tests;

use anyhow::{Result, ensure};
pub use context::{CaseClock, CaseExecutionContext, ExecutionSettings};
pub use output::{PrimaryObservation, PrimaryOutput};
use traffic_engine_evidence::primary_input::{
    ApiIdentity, HttpPrimary, PrimaryMetadata, PrimaryProtocol, contract,
};
use traffic_engine_evidence::{dependency, policy_evidence, request_headers};
use traffic_engine_replay::{input_rules, protocols, replay};
use traffic_protocol_http as http;
mod interaction {
    pub use traffic_engine_evidence::interaction::{artifact, private};
    pub use traffic_protocol_http::interaction::{input as replay, model, policy, socketio};
}

pub async fn execute(
    input: &PrimaryProtocol<'_>,
    context: &CaseExecutionContext<'_>,
) -> Result<PrimaryOutput> {
    contract(input.api().protocol()).validate_version(input.native_version())?;
    ensure!(
        !context.remaining().is_zero(),
        "primary request budget expired before execution"
    );
    match input {
        PrimaryProtocol::Http(http) => execute_http(http, input.api(), context).await,
    }
}

async fn execute_http(
    input: &HttpPrimary<'_>,
    api: &ApiIdentity,
    context: &CaseExecutionContext<'_>,
) -> Result<PrimaryOutput> {
    let mut client = recorded_request::RecordedHttpClient::new(
        context.settings.http_origin.to_owned(),
        context.remaining(),
        context.settings.max_response_bytes,
    )
    .with_execution_failure(context.dependency_failure.clone())
    .with_socketio_timing(context.settings.socketio_timing)
    .with_input_registration(context.session_path, context.case_id);
    if let Some(rules) = &context.request_rules {
        client = client.with_request_rule_runtime(rules.clone());
    }
    let response = client
        .send_recorded_bytes(input.bytes(), context.request_path)
        .await?;
    Ok(PrimaryOutput {
        api: api.clone(),
        response_completed_at: Some(response.response_completed_at),
        clocks: CaseClock {
            source_request_started_at: input.source_started_at(),
            target_request_started_at: response.request_sent_at,
        },
        observation: PrimaryObservation::Http(Box::new(response)),
    })
}
