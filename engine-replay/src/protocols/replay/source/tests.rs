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
    fn startup_indexes(&self) -> &'static [&'static str] {
        &["restore-prelude", "restore-alias"]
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
    providers.register(Arc::new(RestoredProvider)).unwrap();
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
    assert_eq!(installed.register(Arc::new(RestoredWithReport))?, protocol);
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
    installed.replace(Arc::new(RestoredProvider))?;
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

fn indexed_event(
    providers: &DependencyProviders,
    event: Value,
) -> Result<(tempfile::NamedTempFile, crate::dependency_index::FileIndex)> {
    use crate::dependency_index::{Builder, FileStamp};
    let file = tempfile::NamedTempFile::new()?;
    let raw = serde_json::to_vec(&event)?;
    std::fs::write(file.path(), &raw)?;
    let mut builder = Builder::with_evidence(
        FileStamp::read_native(file.path())?,
        providers.evidence().clone(),
        |_| true,
    );
    builder.observe(1, &raw, Some(&event))?;
    Ok((file, builder.finish()?))
}

#[test]
fn provider_startup_groups_read_each_row_once_and_reject_conflicting_offsets() -> Result<()> {
    use crate::dependency_index::{IndexedRecord, RecordReader};
    let mut providers = DependencyProviders::default();
    providers.register(Arc::new(RestoredProvider))?;
    let event = json!({"event_type":"memcached_connection","version":"test"});
    let (file, mut index) = indexed_event(&providers, event.clone())?;
    let location = index.proof_records.as_ref().unwrap()[0].location.clone();
    for name in RestoredEvidence.startup_indexes() {
        index.indexes.insert(
            (*name).into(),
            vec![IndexedRecord {
                location: location.clone(),
                key: "route".into(),
                connection_id: None,
                summary: Value::Null,
            }],
        );
    }
    let mut reader = RecordReader::new(0);
    let empty = DependencyProviders::default();
    assert!(startup_records(file.path(), &index, &mut reader, empty.evidence())?.is_empty());
    assert_eq!(reader.source_bytes, 0);
    let records = startup_records(file.path(), &index, &mut reader, providers.evidence())?;
    assert!(
        matches!(records.as_slice(), [(1, DependencyRecord::Native(found))] if **found == event)
    );
    assert_eq!(reader.source_bytes, location.length);
    index.indexes.get_mut("restore-alias").unwrap()[0]
        .location
        .offset += 1;
    let err = startup_records(file.path(), &index, &mut reader, providers.evidence()).unwrap_err();
    assert!(err.to_string().contains("conflicting startup locations"));
    assert_eq!(reader.source_bytes, location.length);
    Ok(())
}

#[test]
fn indexed_endpoints_use_proof_only_for_exact_listener_matches() -> Result<()> {
    use crate::dependency_index::RecordReader;
    let providers = crate::protocols::default_providers();
    for event in [
        json!({"event_type":"mysql_exchange","command":"COM_QUERY","target_host":"DB.","target_port":3306}),
        json!({"event_type":"redis_exchange","connection_id":"c","command":"PING","args":[],"database":0,"target_host":"Cache.","target_port":6379}),
        json!({"event_type":"http_exchange","scheme":"fake_ip_https","authority":"Edge.Example.:9443","uri":"/p","method":"GET"}),
    ] {
        let (file, mut index) = indexed_event(&providers, event)?;
        let mut reader = RecordReader::new(0);
        assert_eq!(index.endpoints.len(), 1);
        native::extend_index(&providers, file.path(), &mut index, &mut reader)?;
        assert_eq!(reader.source_bytes, 0);
        assert_eq!(index.endpoints.len(), 1);
        // Exercise the full-record fallback with a valid Redis endpoint.
        if index.endpoints[0].protocol != "redis" {
            continue;
        }
        for mismatch in 0..3 {
            let mut different = index.clone();
            let endpoint = &mut different.endpoints[0];
            match mismatch {
                0 => endpoint.protocol = "other".into(),
                1 => endpoint.host = "other".into(),
                _ => endpoint.port += 1,
            }
            let previous = reader.source_bytes;
            native::extend_index(&providers, file.path(), &mut different, &mut reader)?;
            assert_eq!(different.endpoints.len(), 2);
            assert!(different.endpoints.contains(&index.endpoints[0]));
            assert!(reader.source_bytes > previous);
        }
    }
    Ok(())
}
