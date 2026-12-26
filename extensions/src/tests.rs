use super::*;

#[test]
fn catalog_features_control_the_complete_installation_set() {
    let codecs = build_codecs().unwrap();
    let policies = build_policies().unwrap();
    for (id, installed) in [
        ("json", cfg!(feature = "codec-json")),
        ("scalar", cfg!(feature = "codec-json")),
        ("protobuf", cfg!(feature = "codec-protobuf")),
        ("string", cfg!(feature = "codec-string")),
        ("bytes", cfg!(feature = "codec-bytes")),
    ] {
        assert_eq!(
            codecs.descriptors().any(|descriptor| descriptor.id == id),
            installed
        );
    }
    for (id, installed) in [
        ("duration", cfg!(feature = "policy-time")),
        ("time", cfg!(feature = "policy-time")),
        ("identity", cfg!(feature = "policy-identity")),
        ("documents", cfg!(feature = "policy-response-rewrite")),
    ] {
        assert_eq!(
            policies.descriptors().any(|descriptor| descriptor.id == id),
            installed
        );
    }
    assert!(
        codecs
            .prepare("missing-codec", &traffic_value::Value::Null)
            .is_err()
    );
    assert!(
        policies
            .prepare("missing-policy", &traffic_value::Value::Null)
            .is_err()
    );
}
