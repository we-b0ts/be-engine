use super::*;
use bytes::Bytes;
use std::path::Path;
use traffic_model::capture::capture_body;

#[test]
fn managed_session_read_renders_the_value_from_its_admitted_set() -> Result<()> {
    let mut inventory = Inventory::new(crate::protocols::default_providers());
    inventory.prepare_event_session();
    inventory.configure_storage_preparation(None);
    inventory.configure_session_identities(2)?;

    let record = |sequence: u64, command, args: &[&str], response_kind, response: &[u8]| {
        let timestamp = format!("2026-01-01T00:00:00.{sequence:03}Z");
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
        })
    };
    let source_args = ["key", "source", "PX", "1000", "NX"];
    let read_args = ["key"];
    let source = [
        record(1, "SET", &source_args, "simple_string", b"+OK\r\n"),
        record(2, "GET", &read_args, "bulk_string", b"$6\r\nsource\r\n"),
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
        command: "SET".into(),
        args: ["key", "target", "PX", "1000", "NX"]
            .into_iter()
            .map(|arg| Bytes::from_static(arg.as_bytes()))
            .collect(),
        resp_version: 2,
        database: 0,
        username: None,
    };
    let write = inventory.prepare_storage_delivery(0, &actual);
    let claim = inventory.core.claim(0)?;
    claim.try_publish_wire()?;
    assert!(matches!(
        inventory.core.finish(0, &claim, || Ok(())),
        admission::Finish::Committed(())
    ));
    inventory.publish_storage_delivery(0, &write, tokio::time::Instant::now());

    let actual = inventory.core.exchanges[1].native.request().unwrap();
    let read = inventory.prepare_storage_delivery(1, actual);
    assert!(inventory.wait_for_storage_delivery(&read)?.is_none());
    let mut response = inventory.render_response(1, Utc::now(), None, &read)?;
    assert_eq!(
        response.output.next()?.unwrap().bytes,
        b"$6\r\ntarget\r\n".as_slice()
    );
    Ok(())
}
