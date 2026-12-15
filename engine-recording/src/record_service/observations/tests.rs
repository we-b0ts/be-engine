use super::Event;
use serde_json::json;
use uuid::Uuid;

#[test]
fn local_cache_observations_validate_outcomes_without_values() -> anyhow::Result<()> {
    let mut document = json!({
        "context": {
            "scope": {"kind": "case", "case_id": Uuid::new_v4()},
            "task_id": Uuid::new_v4(),
            "operation_id": Uuid::new_v4(),
        },
        "kind": "local_cache",
        "phase": "complete",
        "monotonic_ns": 10,
        "local_cache": {
            "name": "test.page_cache",
            "instance_id": Uuid::new_v4(),
            "key_sha256": "a".repeat(64),
            "operation": {"kind": "hit"},
        },
    });
    for operation in [
        json!({"kind": "hit"}),
        json!({"kind": "miss", "joined_inflight": true}),
        json!({"kind": "write", "ttl_ms": 30_000}),
        json!({"kind": "invalidate"}),
    ] {
        document["local_cache"]["operation"] = operation;
        let event: Event = serde_json::from_value(document.clone())?;
        event.validate_local_cache()?;
        assert_eq!(serde_json::to_value(event)?, document);
    }

    document["local_cache"]["operation"] = json!({"kind": "hit", "value": "private"});
    assert!(serde_json::from_value::<Event>(document.clone()).is_err());
    document.as_object_mut().unwrap().remove("local_cache");
    let event: Event = serde_json::from_value(document)?;
    assert!(event.validate_local_cache().is_err());
    Ok(())
}

#[test]
fn generation_requires_typed_completed_input() -> anyhow::Result<()> {
    let mut row = json!({"kind":"generated_value","phase":"complete","monotonic_ns":1,
        "context":{"scope":{"kind":"process"},"task_id":Uuid::new_v4(),"operation_id":Uuid::new_v4()},
        "generated_value":{"site":"jobs.scan","input":{"format":"unix_micros","value":12345}}});
    serde_json::from_value::<Event>(row.clone())?.validate_generated()?;
    row["phase"] = json!("start");
    assert!(
        serde_json::from_value::<Event>(row.clone())?
            .validate_generated()
            .is_err()
    );
    row["phase"] = json!("complete");
    row["generated_value"]["input"] = json!({"format":"uuid_v4","value":Uuid::nil()});
    assert!(
        serde_json::from_value::<Event>(row)?
            .validate_generated()
            .is_err()
    );
    Ok(())
}
