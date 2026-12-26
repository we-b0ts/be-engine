use super::*;
use crate::protocols::{DependencyProtocol, DependencyProviders};
use serde_json::json;
use std::sync::Arc;
use traffic_protocol::evidence::EvidenceAdapter;
use traffic_protocol::{DependencyProvider, Probe, Recognition, Session};

struct RestoredProvider;
impl DependencyProvider for RestoredProvider {
    fn name(&self) -> &'static str {
        "memcached"
    }
    fn recognize(&self, _probe: Probe<'_>) -> Recognition {
        Recognition::Reject
    }
    fn create_session(&self) -> Result<Session> {
        traffic_protocol_fixture::Provider.create_session()
    }
    fn evidence(&self) -> Option<Arc<dyn EvidenceAdapter>> {
        Some(Arc::new(RestoredEvidence))
    }
}

struct RestoredEvidence;
impl EvidenceAdapter for RestoredEvidence {
    fn schema(&self) -> &'static str {
        "test-restored-provider/v1"
    }
    fn event_types(&self) -> &'static [&'static str] {
        &["memcached_connection", "memcached_exchange"]
    }
    fn supports_replay(&self, _event: &Value) -> bool {
        true
    }
}

#[test]
fn retired_native_evidence_requires_its_actual_provider() {
    let providers = crate::protocols::default_providers();
    for kind in [
        "memcached_connection",
        "memcached_exchange",
        "motan_connection",
        "motan_exchange",
        "kafka_connection",
        "kafka_produce",
        "kafka_fetch",
        "kafka_delivery",
    ] {
        let event = json!({"event_type":kind});
        let parsed: DependencyRecord = serde_json::from_value(event.clone()).unwrap();
        assert!(matches!(parsed, DependencyRecord::Native(_)));
        let error = validate_installed_provider(&event, &providers).unwrap_err();
        assert!(error.to_string().contains(kind), "{error}");
        assert!(error.to_string().contains("installed"), "{error}");
    }
}

#[test]
fn installing_a_provider_reuses_the_open_native_record_path() {
    let mut providers = (*crate::protocols::default_providers()).clone();
    providers
        .register(
            DependencyProtocol::new("memcached"),
            Arc::new(RestoredProvider),
        )
        .unwrap();
    for kind in ["memcached_connection", "memcached_exchange"] {
        let event = json!({"event_type":kind});
        validate_installed_provider(&event, &providers).unwrap();
        assert!(providers.event_provider(&event).is_some());
    }
    assert!(
        validate_installed_provider(
            &json!({"event_type":"memcached_exchange"}),
            &DependencyProviders::default(),
        )
        .is_err()
    );
}

#[test]
fn capture_errors_cannot_leave_an_empty_replay_inventory() {
    for protocol in ["memcached", "motan", "kafka"] {
        let event = RecordedProxyError {
            protocol: protocol.into(),
            error: "capture interrupted".into(),
        };
        let mut native = native::Inventory::new(crate::protocols::default_providers());
        let error = register_dependency_records(
            std::path::Path::new("unused-source"),
            vec![(1, DependencyRecord::ProxyError(Box::new(event)))],
            &BTreeSet::new(),
            ReplaySource::Startup,
            None,
            &mut BTreeMap::new(),
            &[],
            &BTreeSet::new(),
            &mut native,
        )
        .unwrap_err();
        assert!(error.to_string().contains(protocol), "{error}");
    }
}

struct RestoredWithReport;
struct RestoredCodec;
impl traffic_protocol::report::ReportCodec for RestoredCodec {}

impl DependencyProvider for RestoredWithReport {
    fn name(&self) -> &'static str {
        "memcached"
    }
    fn aliases(&self) -> &'static [&'static str] {
        &["memcache-text"]
    }
    fn recognize(&self, probe: Probe<'_>) -> Recognition {
        RestoredProvider.recognize(probe)
    }
    fn create_session(&self) -> Result<Session> {
        RestoredProvider.create_session()
    }
    fn evidence(&self) -> Option<Arc<dyn EvidenceAdapter>> {
        RestoredProvider.evidence()
    }
    fn report_codec(&self) -> Option<Arc<dyn traffic_protocol::report::ReportCodec>> {
        Some(Arc::new(RestoredCodec))
    }
}

#[test]
fn installed_memcached_owns_reports_and_aliases_only_in_its_instance() -> Result<()> {
    use crate::replay::ReplayProtocol;
    let before = crate::protocols::default_providers();
    let mut installed = before.as_ref().clone();
    let protocol = DependencyProtocol::new("memcached");
    assert!(ReplayProtocol::resolve("memcached", &before).is_err());
    assert!(
        !before
            .report_codec("memcached")
            .unwrap()
            .supports_source_occurrences()
    );
    installed.register(protocol, Arc::new(RestoredWithReport))?;
    let codec = installed.report_codec("memcached").unwrap();
    assert!(codec.supports_source_occurrences());
    let alias = installed.report_codec("memcache-text").unwrap();
    assert!(Arc::ptr_eq(&alias, &codec));
    assert_eq!(
        installed
            .report_codecs()
            .iter()
            .filter(|(id, _)| id.as_str().starts_with("memcache"))
            .count(),
        1
    );
    for name in ["memcached", "memcache-text"] {
        let id = ReplayProtocol::resolve(name, &installed)?.id();
        assert_eq!(installed.connection_provider(id)?.kind, protocol);
    }
    let exchange = json!({"event_type":"memcached_exchange"});
    assert!(installed.evidence().supports_replay(&exchange));
    assert!(!before.evidence().supports_replay(&exchange));
    assert!(before.by_name("memcache-text").is_none());
    assert!(
        !before
            .report_codec("memcached")
            .unwrap()
            .supports_source_occurrences()
    );
    installed.replace(protocol, Arc::new(RestoredProvider))?;
    assert!(installed.report_codec("memcached").is_none());
    assert!(installed.report_codec("memcache-text").is_none());
    assert!(ReplayProtocol::resolve("memcache-text", &installed).is_err());
    Ok(())
}

#[test]
fn replay_resolution_requires_the_selected_installation_even_for_builtin_names() {
    use crate::replay::ReplayProtocol;
    let empty = DependencyProviders::default();
    assert_eq!(
        ReplayProtocol::resolve("auto", &empty).unwrap(),
        ReplayProtocol::Auto
    );
    let defaults = crate::protocols::default_providers();
    for (name, expected) in [
        ("http", ReplayProtocol::Http),
        ("https", ReplayProtocol::Https),
        ("mysql", ReplayProtocol::Mysql),
        ("redis", ReplayProtocol::Redis),
    ] {
        assert!(ReplayProtocol::resolve(name, &empty).is_err(), "{name}");
        assert_eq!(ReplayProtocol::resolve(name, &defaults).unwrap(), expected);
    }
}
