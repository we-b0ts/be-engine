//! Active-case control extensions retain application-owned parameter semantics.
use super::*;

// Standalone Case extensions still consume the application parameter map.
pub(super) fn restore_parameters(request: &mut ReplayControlRequest) {
    use traffic_value::Value;
    if let Some(pairs) = request.identity_pairs.take() {
        let values = pairs
            .into_iter()
            .map(|pair| {
                let mut fields = BTreeMap::from([
                    ("source".into(), Value::String(pair.source)),
                    ("target".into(), Value::String(pair.target)),
                ]);
                if let Some(position) = pair.position {
                    fields.insert("position".into(), Value::String(position));
                }
                Value::Object(fields)
            })
            .collect();
        request
            .parameters
            .insert("identity_pairs".into(), Value::Array(values));
    }
}

pub(super) async fn accept<P: ReplayProtocolSet>(
    request: &ReplayControlRequest,
    state: &Arc<Mutex<RuntimeState<P>>>,
) -> Value {
    let state = state.lock().await;
    let case = request
        .case_id
        .as_deref()
        .filter(|case| state.active_case_id.as_deref() == Some(*case));
    let outcome = match &state.replay_policy {
        Some(policy) => policy
            .contracts()
            .control(case, &request.command, &request.parameters),
        None => state
            .native
            .contracts
            .control(case, &request.command, &request.parameters),
    };
    match outcome {
        Ok(Some(response)) => response,
        Ok(None) => serde_json::json!({"ok":false,
            "error":format!("unknown replay control command {}",request.command)}),
        Err(error) => serde_json::json!({"ok":false,"error":error.to_string()}),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn extension_parameters_reject_duplicate_fields_at_every_depth() {
        for input in [
            r#"{"command":"extension","value":1,"value":2}"#,
            r#"{"command":"extension","value":{"nested":1,"nested":2}}"#,
            r#"{"command":"response_identities","identity_pairs":[{"source":"1","source":"2","target":"3"}]}"#,
        ] {
            assert!(serde_json::from_str::<ReplayControlRequest>(input).is_err());
        }
        let input = r#"{"command":"extension","value":{"nested":1}}"#;
        let request: ReplayControlRequest = serde_json::from_str(input).unwrap();
        assert!(request.parameters.contains_key("value"));
    }
}

#[cfg(test)]
mod identities {
    use super::*;

    #[test]
    fn session_pairs_are_typed_and_case_extensions_keep_their_parameters() {
        let frame = r#"{"identity_pairs":[{"source":"a","target":"b","position":"c"},{"source":"d","target":"e"}],"sequence":2,"command":"session_commit"}"#;
        let mut request: ReplayControlRequest = serde_json::from_str(frame).unwrap();
        assert!(!request.parameters.contains_key("identity_pairs"));
        let pairs = request.identity_pairs.as_ref().unwrap();
        assert_eq!(pairs.len(), 2);
        assert_eq!(pairs[0].position.as_deref(), Some("c"));
        assert_eq!(pairs[1].source, "d");
        restore_parameters(&mut request);
        let original: Value = serde_json::from_str(frame).unwrap();
        assert_eq!(
            serde_json::to_value(&request.parameters["identity_pairs"]).unwrap(),
            original["identity_pairs"]
        );
    }

    #[test]
    fn present_empty_pairs_are_distinct_from_missing_and_reject_malformed_data() {
        let parse = serde_json::from_str::<ReplayControlRequest>;
        let omitted = parse(r#"{"command":"session_commit"}"#).unwrap();
        let empty = parse(r#"{"command":"session_commit","identity_pairs":[]}"#).unwrap();
        assert!(omitted.identity_pairs.is_none());
        assert!(empty.identity_pairs.unwrap().is_empty());
        for invalid in [
            r#"{"command":"session_commit","identity_pairs":null}"#,
            r#"{"command":"session_commit","identity_pairs":[],"identity_pairs":[]}"#,
            r#"{"command":"session_commit","identity_pairs":[{"source":"a","target":"b","other":1}]}"#,
            r#"{"command":"session_commit","identity_pairs":[{"source":"a","target":"b","target":"b"}]}"#,
        ] {
            assert!(parse(invalid).is_err());
        }
    }
}
