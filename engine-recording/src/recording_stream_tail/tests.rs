use super::*;
use traffic_model::session::SessionEvent;
use traffic_protocol_http::observation::REQUEST_META_HEADER;
use uuid::Uuid;

#[tokio::test]
async fn missing_http_case_metadata_closes_recording_admission() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let mut config = crate::AppConfig::default();
    config.recording.session_events = true;
    config.recording.output_dir = dir.path().join("recording");
    config.tls.ca_cert_path = dir.path().join("ca.pem");
    config.tls.ca_key_path = dir.path().join("ca-key.pem");
    let state = AppState::new(config).await?;
    state.session_event(SessionEvent::SourceStart)?;

    let mut process_headers = HeaderMap::new();
    let task_id = Uuid::new_v4();
    let operation_id = Uuid::new_v4();
    process_headers.insert(
        REQUEST_META_HEADER,
        format!("- {task_id} {operation_id}").parse()?,
    );
    let uri = "/messages?private=value".parse()?;
    let process = state.admit_http_dependency(
        &Method::POST,
        &uri,
        Some("dependency.test"),
        &mut process_headers,
    )?;
    assert!(!process_headers.contains_key(REQUEST_META_HEADER));
    assert_eq!(
        process.http_observation.unwrap().scope,
        RequestScope::Process
    );
    let previous_seq = process.capture.as_ref().unwrap().dependency_id();

    let error = state
        .admit_http_dependency(
            &Method::POST,
            &uri,
            Some("dependency.test"),
            &mut HeaderMap::new(),
        )
        .unwrap_err();
    assert_eq!(
        error.to_string(),
        format!(
            "Source seq {}: HTTP dependency POST /messages: request is missing Case ID metadata",
            previous_seq + 1
        )
    );
    assert!(state.inner.active_cases.is_quiescing());
    assert!(!state.inner.session_ingress.accepting());
    Ok(())
}
