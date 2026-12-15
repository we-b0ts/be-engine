use super::*;
use bytes::Bytes;
use std::path::Path;
use traffic_model::{capture::capture_body, recording::CapturePhase};

#[test]
fn managed_session_reads_keep_recorded_bytes_before_and_after_write_eviction() -> Result<()> {
    let mut inventory = Inventory::new(crate::protocols::default_providers());
    inventory.prepare_event_session();
    inventory.core.enable_streaming()?;
    inventory.configure_storage_preparation(None);
    inventory.configure_session_identities(2)?;

    let record = |sequence: u64,
                  timestamp: &str,
                  command,
                  args: &[&str],
                  response_kind,
                  response: &[u8]| {
        serde_json::json!({
            "event_type": "redis_exchange",
            "timestamp": timestamp,
            "request_started_at": timestamp,
            "connection_id": Uuid::nil(),
            "sequence": sequence,
            "target_host": "redis.test",
            "target_port": 6379,
            "resp_version": 2,
            "database": 0,
            "command": command,
            "args": args.iter().map(|arg| capture_body(arg.as_bytes(), usize::MAX)).collect::<Vec<_>>(),
            "response_kind": response_kind,
            "response": capture_body(response, usize::MAX),
            "replay_safe": true,
            "capture": CaptureMetadata {
                transformations: Vec::new(),
                exchange_id: Uuid::from_u128(u128::from(sequence)),
                sequence,
                process_epoch: Uuid::nil(),
                phase: CapturePhase::Startup,
                observed_case: None,
                admitted_case: None,
                started_at: timestamp.parse::<DateTime<Utc>>().unwrap(),
                protocol_ref: ProtocolRef::connection("redis", Uuid::nil(), sequence),
                attribution: traffic_model::attribution::DependencyOwner::Startup {
                    process_epoch: Uuid::nil(),
                    initialization_unit: "fixture".into(),
                },
                matched_rule_id: None,
                matched_rule_ids: Vec::new(),
                effect_index: 0,
                semantic_required: true,
            },
        })
    };
    let source_args = ["key", "source", "PX", "1000", "NX"];
    let read_args = ["key"];
    let source = [
        record(
            1,
            "2026-01-01T00:00:00Z",
            "SET",
            &source_args,
            "simple_string",
            b"+OK\r\n",
        ),
        record(
            2,
            "2026-01-01T00:00:00.1Z",
            "GET",
            &read_args,
            "bulk_string",
            b"$6\r\nsource\r\n",
        ),
        record(
            3,
            "2026-01-01T00:00:00.2Z",
            "GET",
            &read_args,
            "bulk_string",
            b"$6\r\nsource\r\n",
        ),
        record(
            4,
            "2026-01-01T00:00:00.3Z",
            "GET",
            &read_args,
            "bulk_string",
            b"$5\r\nother\r\n",
        ),
        record(
            5,
            "2026-01-01T00:00:01Z",
            "GET",
            &read_args,
            "bulk_string",
            b"$6\r\nsource\r\n",
        ),
    ];
    let mut targets = BTreeMap::new();
    let secrets = crate::request_headers::SourceSecrets::new(Path::new("unused"));
    for (index, record) in source.iter().enumerate() {
        inventory.register(
            record,
            ReplaySource::Startup,
            None,
            index,
            &mut targets,
            &secrets,
        )?;
    }
    inventory.core.seal();

    let actual = RequestMessage {
        observation: None,
        command: "SET".into(),
        args: ["key", "target", "PX", "1000", "NX"]
            .into_iter()
            .map(|arg| Bytes::from_static(arg.as_bytes()))
            .collect(),
        resp_version: 2,
        database: 0,
        username: None,
    };
    let write = inventory.prepare_storage_delivery(1, &actual);
    let claim = inventory.core.claim(1)?;
    claim.try_publish_wire()?;
    assert!(matches!(
        inventory.core.finish(1, &claim, || Ok(())),
        admission::Finish::Committed(())
    ));
    inventory.publish_storage_delivery(1, write, Default::default(), tokio::time::Instant::now());

    let check = |inventory: &Inventory, index, expected: &[u8]| -> Result<()> {
        let actual = inventory.core.exchanges[index].native.request().unwrap();
        let read = inventory.prepare_storage_delivery(index, actual);
        assert!(inventory.wait_for_storage_delivery(&read)?.is_none());
        let mut response = inventory.render_response(index, Utc::now(), None, &read)?;
        assert_eq!(response.output.next()?.unwrap().bytes, expected);
        Ok(())
    };
    check(&inventory, 2, b"$6\r\nsource\r\n")?;
    let sequence = traffic_replay::SequenceRuntime::streaming_session(None, []);
    inventory.core.discard_completed(&sequence)?;
    assert!(inventory.core.exchanges.get(1).is_none());
    check(&inventory, 3, b"$6\r\nsource\r\n")?;
    check(&inventory, 4, b"$5\r\nother\r\n")?;
    check(&inventory, 5, b"$6\r\nsource\r\n")?;
    Ok(())
}
