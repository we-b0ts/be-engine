use super::*;

#[test]
fn protocol_features_control_the_complete_installation_set() {
    let protocols = protocols();
    for (name, installed) in [
        ("http", cfg!(feature = "protocol-http")),
        ("mysql", cfg!(feature = "protocol-mysql")),
        ("redis", cfg!(feature = "protocol-redis")),
        ("fixture-rpc", cfg!(feature = "protocol-fixture")),
    ] {
        assert_eq!(
            protocols
                .provider(traffic_protocol::ProtocolId::new(name))
                .is_ok(),
            installed
        );
    }
}
