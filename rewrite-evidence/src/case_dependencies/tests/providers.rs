//! Diagnostic registration only. No network session is needed for Case queries.
use super::*;
use serde_json::json;
use std::sync::Arc;
use traffic_protocol::{
    DependencyProvider, Probe, Recognition, Session,
    evidence::EvidenceAdapter,
    observation::{CasePosition, TrafficInteraction},
};
use uuid::Uuid;

struct Cache;

impl DependencyProvider for Cache {
    fn name(&self) -> &'static str {
        "memcached"
    }
    fn recognize(&self, _: Probe<'_>) -> Recognition {
        Recognition::Reject
    }
    fn create_session(&self) -> Result<Session> {
        anyhow::bail!("read-only queries must not create sessions")
    }
    fn evidence(&self) -> Option<Arc<dyn EvidenceAdapter>> {
        Some(Arc::new(Cache))
    }
}

impl EvidenceAdapter for Cache {
    fn supports_replay(&self, _: &Value) -> bool {
        false
    }
    fn schema(&self) -> &'static str {
        "test-cache/v1"
    }
    fn event_types(&self) -> &'static [&'static str] {
        &["memcached_exchange", "vendor_record"]
    }
    fn case_target(&self, event: &Value) -> Result<Option<CaseTarget>> {
        Ok(Some(CaseTarget {
            protocol: self.name().into(),
            endpoint: traffic_protocol::connection::endpoint_from_addr(
                event["peer"].as_str().unwrap(),
            )
            .unwrap(),
            operation: Some(event["verb"].as_str().unwrap().into()),
            position: Some(CasePosition {
                connection_id: event["channel"].as_str().unwrap().parse()?,
                sequence: event["ordinal"].as_u64().unwrap(),
            }),
        }))
    }
}

#[test]
fn installed_provider_controls_target_identity_and_exact_lookup_instead_of_the_historical_shape() {
    let temp = tempfile::tempdir().unwrap();
    let case = temp
        .path()
        .join(".traffic-e2e/local/artifacts/run/api/00000000-0000-0000-0000-000000000003");
    std::fs::create_dir_all(&case).unwrap();
    let channel = Uuid::new_v4();
    let first = json!({"event_type":"memcached_exchange","channel":channel,"ordinal":4,"peer":"[::1]:11211",
        "verb":"lookup","target_host":"historical.host","target_port":11212,"key":"private-key","command":"get"});
    let second = json!({"event_type":"vendor_record","channel":channel,"ordinal":8,
        "peer":"[::1]:11211","verb":"delete","value":"private-value"});
    let unrelated =
        json!({"event_type":"redis_unregistered","target_host":"other.host","target_port":6379});
    publish(&case, &format!("{first}\n{second}\n{unrelated}"));
    let mut options = RewriteCaseDependenciesOptions {
        target_root: temp.path().into(),
        case_dir: case,
        target_id: None,
    };
    let mut providers = (*crate::protocols::default_providers()).clone();
    providers.register(Arc::new(Cache)).unwrap();
    let summary =
        serde_json::to_value(query_with_providers(options.clone(), None, &providers).unwrap())
            .unwrap();
    assert_eq!(summary["targets_total"], 1);
    assert_eq!(summary["ungrouped_events"], 1);
    let row = &summary["targets"][0];
    assert_eq!(row["protocol"], "memcached");
    assert_eq!(row["target"], "[::1]:11211");
    assert_eq!(row["commands"], json!({"lookup":1,"delete":1}));
    options.target_id = Some(row["target_id"].as_str().unwrap().into());
    let detail =
        serde_json::to_value(query_with_providers(options.clone(), None, &providers).unwrap())
            .unwrap();
    assert_eq!(detail["detail_kind"], "generic");
    assert_eq!(detail["event_count"], 2);
    assert!(detail["exchange_query"]["argv"].is_array());
    for value in ["historical.host", "private-key", "private-value"] {
        assert!(!summary.to_string().contains(value));
        assert!(!detail.to_string().contains(value));
    }
    let query_position = |sequence| {
        query_with_providers(
            options.clone(),
            Some(CasePosition {
                connection_id: channel,
                sequence,
            }),
            &providers,
        )
    };
    let exact = serde_json::to_value(query_position(8).unwrap()).unwrap();
    assert_eq!(exact["event_count"], 1);
    assert_eq!(exact["event_types"], json!({"vendor_record":1}));
    assert_eq!(exact["commands"], json!({"delete":1}));
    assert!(query_position(5).is_err());
    assert!(
        query(options).is_err(),
        "an instance-local registration leaked into the default registry"
    );
}

#[test]
fn standard_interactions_can_supply_the_projection_without_new_host_code() {
    struct Queue;
    impl EvidenceAdapter for Queue {
        fn supports_replay(&self, _: &Value) -> bool {
            false
        }
        fn schema(&self) -> &'static str {
            "queue/v1"
        }
        fn event_types(&self) -> &'static [&'static str] {
            &["q_call"]
        }
        fn interaction(&self, _: &Value) -> Option<TrafficInteraction> {
            Some(TrafficInteraction {
                protocol: "queue".into(),
                endpoint: Some("jobs.test:9912".into()),
                operation: "push".into(),
            })
        }
    }
    let mut providers = ProviderRegistry::default();
    providers
        .register_evidence("queue", Arc::new(Queue))
        .unwrap();
    let target = providers
        .evidence()
        .case_target(&json!({"event_type":"q_call"}))
        .unwrap()
        .unwrap();
    assert_eq!(target.endpoint.host, "jobs.test");
    assert_eq!(target.endpoint.port, 9912);
    assert_eq!(target.operation.as_deref(), Some("push"));
    assert!(target.position.is_none());

    let mut wrong = ProviderRegistry::default();
    wrong.register_evidence("other", Arc::new(Queue)).unwrap();
    assert!(
        wrong
            .evidence()
            .case_target(&json!({"event_type":"q_call"}))
            .is_err()
    );
}
