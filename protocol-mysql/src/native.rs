//! Finite MySQL exchanges projected to the shared capture and Replay ports.
use std::{sync::Arc, time::Duration};

use anyhow::{Context, Result, ensure};
use serde::Deserialize;
use serde_json::Value;
use traffic_model::{DependencyExchangeOutcome, recording::ProtocolRef};
use traffic_protocol::connection::{
    CaptureSession, ConnectionInfo, Endpoint, NativeProtocol, RecordedExchange, ServerSession,
    SessionResponseDecoder,
};
use traffic_protocol::message::MessageEncoder;

use crate::{
    message::RequestMessage,
    recorded::{RecordedMysqlExchange, RecordedMysqlResponse},
};

mod evidence;
mod field_rules;
mod prepared;
pub mod readback;
mod recording;
mod response;
pub use field_rules::{request_identity_bindings, response_field_bindings};
pub use response::{RowBatch, RowEdits, unchanged_output};
mod interrupted;
mod server;
pub(crate) mod source_scope;
#[cfg(test)]
mod tests;

pub struct Native;

impl NativeProtocol for Native {
    fn has_replay_scope(&self) -> bool {
        true
    }

    fn proves_legacy_autocommit_pair(&self, write: &Value, commit: &Value) -> bool {
        source_scope::proves_legacy_autocommit_pair(write, commit)
    }

    fn prepare_replay_scope(
        &self,
        scope: traffic_model::attribution::DependencyScope,
        records: &[(usize, &Value)],
    ) -> Result<std::collections::BTreeMap<usize, traffic_protocol::connection::ReplaySessionStep>>
    {
        source_scope::prepare(scope, records, false)
    }

    fn prepare_event_session(
        &self,
        records: &[(usize, &Value)],
    ) -> Result<traffic_protocol::connection::EventSessionPreparation> {
        source_scope::prepare_event_session(records)
    }

    fn decode_evidence(
        &self,
        event: &Value,
        payload: &[u8],
        side: traffic_protocol::evidence::MessageSide,
    ) -> Result<traffic_protocol::evidence::MessageEvidence> {
        evidence::decode(event, payload, side)
    }

    fn report_semantics(&self) -> &'static str {
        "mysql-native/v1"
    }

    fn report_summary(&self, exchange: &RecordedExchange) -> Result<Value> {
        Ok(exchange
            .request()
            .expect("native request")
            .project()?
            .structure)
    }

    fn recorded_exchange(&self, event: &Value) -> Result<Option<RecordedExchange>> {
        if event["event_type"] != "mysql_exchange" {
            return Ok(None);
        }
        let record: RecordedMysqlExchange = RecordedMysqlExchange::deserialize(event)?;
        verify_recorded_rows(&record.response, &event["response"])?;
        ensure!(
            record.outcome == DependencyExchangeOutcome::Response,
            "MySQL finite serving requires a complete response"
        );
        ensure!(
            record.parse_warnings.is_empty(),
            "MySQL capture has parse warnings"
        );
        if crate::capture::is_debug_only_mysql_exchange_value(event)
            || crate::is_no_response_command(&record.command)
        {
            return Ok(None);
        }
        Ok(Some(recorded_request(record, |response, before| {
            Ok(Arc::new(response::ResponseMessage::new(response, before)?))
        })?))
    }

    fn defers_recorded_response(&self) -> bool {
        true
    }

    fn session_response_decoder(&self) -> Option<SessionResponseDecoder> {
        Some(|event| {
            ensure!(
                event["event_type"] == "mysql_exchange",
                "stored MySQL response requires exchange evidence"
            );
            let body = &event["response"];
            let response = RecordedMysqlResponse::deserialize(body)?;
            verify_recorded_rows(&response, body)?;
            let before = Option::<u16>::deserialize(&event["server_status_before"])?;
            if response.status == "client_terminated" {
                return Ok(Arc::new(response::ResponseMessage {
                    response: Arc::new(response),
                    source_status_before: before,
                }));
            }
            Ok(Arc::new(response::ResponseMessage::new(response, before)?))
        })
    }

    fn recorded_request_with_stored_response(
        &self,
        request: &Value,
        response: Arc<dyn traffic_protocol::message::MessageEncoder>,
    ) -> Result<RecordedExchange> {
        ensure!(
            request["event_type"] == "mysql_exchange"
                && request["capture"]["semantic_required"] == true,
            "stored MySQL request requires mandatory exchange evidence"
        );
        let mut event = request.clone();
        event["response"] = serde_json::json!({"status": "stored"});
        let record: RecordedMysqlExchange = serde_json::from_value(event)?;
        ensure!(
            (record.outcome == DependencyExchangeOutcome::Response
                && record.parse_warnings.is_empty())
                || interrupted::request(&record),
            "stored MySQL request has unsafe or incomplete capture evidence"
        );
        recorded_request(record, |_, _| Ok(response))
    }

    fn indexed_endpoint(
        &self,
        selector: &Value,
    ) -> Option<traffic_protocol::evidence::index::IndexEndpoint> {
        crate::index::endpoint(selector)
    }
    fn recorded_endpoint(&self, event: &Value) -> Result<Option<Endpoint>> {
        match event["event_type"].as_str() {
            Some("mysql_exchange") => {
                let record: RecordedMysqlExchange = serde_json::from_value(event.clone())?;
                Ok(crate::session_identity::target_from_exchange(&record))
            }
            Some("mysql_connection") => {
                let record = serde_json::from_value(event.clone())?;
                Ok(crate::session_identity::target_from_connection(&record))
            }
            _ => Ok(None),
        }
    }

    fn server_session(&self, info: ConnectionInfo) -> Result<Box<dyn ServerSession>> {
        Ok(Box::new(server::Server(info)))
    }

    fn capture_session(&self, info: ConnectionInfo) -> Result<Box<dyn CaptureSession>> {
        Ok(Box::new(recording::Capture(info)))
    }
}

fn verify_recorded_rows(response: &RecordedMysqlResponse, body: &Value) -> Result<()> {
    ensure!(
        response.status != "resultset" || body["rows"].is_array(),
        "MySQL resultset has no recorded row evidence"
    );
    Ok(())
}

fn recorded_request(
    record: RecordedMysqlExchange,
    response: impl FnOnce(RecordedMysqlResponse, Option<u16>) -> Result<Arc<dyn MessageEncoder>>,
) -> Result<RecordedExchange> {
    ensure!(
        matches!(record.command.as_str(), "COM_QUERY" | "COM_INIT_DB"),
        "unsupported recorded MySQL command {}",
        record.command
    );
    let endpoint = crate::session_identity::target_from_exchange(&record)
        .context("MySQL exchange has no endpoint")?;
    let connection = record
        .connection_id
        .context("MySQL exchange has no connection identity")?;
    let sequence = record
        .query_sequence
        .context("MySQL exchange has no sequence")?;
    let response = response(record.response, record.server_status_before)?;
    Ok(RecordedExchange {
        reference: ProtocolRef::connection("mysql", connection, sequence),
        endpoint,
        lane: Some(connection.to_string()),
        response_delay: Duration::from_millis(record.duration_ms),
        input: traffic_protocol::connection::RecordedInput::Request(Arc::new(RequestMessage {
            observation: record.observation.filter(|_| {
                record
                    .sql
                    .as_deref()
                    .is_some_and(crate::observation::is_application_sql)
            }),
            command: record.command,
            sql: record.sql,
            params: record.params,
            database: record.database,
            username: record.username,
        })),
        response,
    })
}
