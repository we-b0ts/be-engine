use super::decode_output;
use crate::primary_protocol::assertion::artifact::{ActualResponse, ExpectedResponse};
use anyhow::Result;
use serde_json::{Value, json};
use std::path::Path;

#[test]
fn source_and_target_require_authenticated_private_envelopes_even_with_escaped_names() {
    let raw = br#"{"status":200,"version":1,"body":{"encoding":"utf8","data":"","truncated":false},"private_interaction_\u006futput":null}"#;
    let path = Path::new("response.json");
    for error in [
        decode_output::<ExpectedResponse>(raw, path).unwrap_err(),
        decode_output::<ActualResponse>(raw, path).unwrap_err(),
    ] {
        assert!(
            error
                .to_string()
                .contains("unsupported private interaction output version")
        );
    }
    let ordinary = br#"{"status":200,"version":1,"body":{"encoding":"utf8","data":"","truncated":false},"other":1}"#;
    assert!(decode_output::<ExpectedResponse>(ordinary, path).is_ok());
    assert!(decode_output::<ActualResponse>(ordinary, path).is_err());
}

#[test]
fn protected_responses_restore_both_channel_headers_and_events_before_typed_comparison()
-> Result<()> {
    let root = tempfile::tempdir()?;
    let local = root.path().join(".traffic-e2e/local");
    let key = local.join(crate::repository::LOCAL_ENCRYPTION_KEY_FROM_LOCAL);
    std::fs::create_dir_all(key.parent().unwrap())?;
    std::fs::write(key, crate::request_headers::generate_encryption_key()?)?;
    let path = local.join("recordings/case/response.json");
    for target in [false, true] {
        let observation = json!({
            "version":1,"protocol":"web_socket",
            "events":[{"sequence":1,"offset_ms":1,"heartbeat":false,"message":{"kind":"text","data":"private business payload"}}],
            "end":{"reason":"client_close","offset_ms":2,"clean":true,"pending":[]}
        });
        let mut value = json!({"status":200,"headers":{"set-cookie":["private cookie"]},"interaction":observation});
        if target {
            value["version"] = json!(1);
        }
        crate::interaction::private::protect_output(&mut value, &path)?;
        let raw = serde_json::to_vec(&value)?;
        assert!(!value.to_string().contains("private cookie"));
        assert!(!value.to_string().contains("private business payload"));
        let (headers, interaction) = if target {
            let actual: ActualResponse = decode_output(&raw, &path)?;
            (actual.headers, actual.interaction)
        } else {
            let expected: ExpectedResponse = decode_output(&raw, &path)?;
            (expected.headers, expected.interaction)
        };
        assert_eq!(headers.unwrap()["set-cookie"], ["private cookie"]);
        assert_eq!(
            serde_json::to_value(interaction)?["events"],
            observation["events"]
        );
        value["private_interaction_output_headers"] = Value::String("broken".into());
        let changed = serde_json::to_vec(&value)?;
        if target {
            assert!(decode_output::<ActualResponse>(&changed, &path).is_err());
        } else {
            assert!(decode_output::<ExpectedResponse>(&changed, &path).is_err());
        }
    }
    Ok(())
}
