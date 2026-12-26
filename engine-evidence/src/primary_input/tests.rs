use super::*;
use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde_json::json;

#[test]
fn native_version_and_primary_role_cannot_be_guessed_from_a_payload() {
    let raw = include_bytes!("../../../tests/fixtures/motan/motan1-request.bin");
    let bytes = serde_json::to_vec(&json!({"method":"MOTAN","uri":"/rpc/echo","protocol_version":"motan2","frame":{"encoding":"base64","data":STANDARD.encode(raw),"truncated":false}})).unwrap();
    assert!(PrimaryProtocol::from_recorded(&bytes).is_err());
    assert!(
        contract(ProtocolKind::Mysql)
            .validate_version(NativeProtocolVersion::MysqlClassic)
            .is_err()
    );
}

#[test]
fn an_http_method_named_motan_does_not_declare_a_native_rpc_input() {
    let bytes = serde_json::to_vec(&json!({"method":"MOTAN","uri":"/api/echo"})).unwrap();
    let input = PrimaryProtocol::from_recorded(&bytes).unwrap();
    assert_eq!(input.kind(), ProtocolKind::Http);
    assert_eq!(
        input.api(),
        &ApiIdentity::Http {
            method: "MOTAN".into(),
            route: "/api/echo".into()
        }
    );
}

#[test]
fn partial_native_declarations_and_invalid_native_frames_are_rejected() {
    let raw = include_bytes!("../../../tests/fixtures/motan/motan1-request.bin");
    let complete = json!({"method":"MOTAN","uri":"/rpc/echo","protocol_version":"motan1","frame":{"encoding":"base64","data":STANDARD.encode(raw),"truncated":false}});
    let bytes = serde_json::to_vec(&complete).unwrap();
    assert!(PrimaryProtocol::from_recorded(&bytes).is_err());
    for missing in ["protocol_version", "frame"] {
        let mut partial = complete.clone();
        partial.as_object_mut().unwrap().remove(missing);
        assert!(PrimaryProtocol::from_recorded(&serde_json::to_vec(&partial).unwrap()).is_err());
    }
    let mut invalid = complete;
    invalid["frame"]["data"] = STANDARD.encode(b"MOTAN is also a valid HTTP method").into();
    assert!(PrimaryProtocol::from_recorded(&serde_json::to_vec(&invalid).unwrap()).is_err());
}
