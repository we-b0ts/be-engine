use super::{Event, validate_generated};
use crate::protocols::default_providers;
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
        event.validate_frame()?;
        assert_eq!(serde_json::to_value(event)?, document);
    }

    document["local_cache"]["operation"] = json!({"kind": "hit", "value": "private"});
    assert!(serde_json::from_value::<Event>(document.clone()).is_err());
    document.as_object_mut().unwrap().remove("local_cache");
    let event: Event = serde_json::from_value(document)?;
    assert!(event.validate_frame().is_err());
    Ok(())
}

#[test]
fn generation_requires_typed_completed_input() -> anyhow::Result<()> {
    let mut row = json!({"kind":"generated_value","phase":"complete","monotonic_ns":1,
        "context":{"scope":{"kind":"process"},"task_id":Uuid::new_v4(),"operation_id":Uuid::new_v4()},
        "generated_value":{"site":"jobs.scan","input":{"format":"unix_micros","value":12345}}});
    let validate =
        |row| validate_generated(&serde_json::from_value::<Event>(row)?, &default_providers());
    validate(row.clone())?;
    row["phase"] = json!("start");
    assert!(validate(row.clone()).is_err());
    row["phase"] = json!("complete");
    row["generated_value"]["input"] = json!({"format":"uuid_v4","value":Uuid::nil()});
    assert!(validate(row).is_err());
    Ok(())
}

#[test]
fn protected_generation_is_validated_before_writing_the_sidecar() -> anyhow::Result<()> {
    let providers = default_providers();
    let mut row = json!({"kind":"generated_value","phase":"complete","monotonic_ns":1,
        "context":{"scope":{"kind":"case","case_id":Uuid::new_v4()},"task_id":Uuid::new_v4(),"operation_id":Uuid::new_v4()},
        "generated_value":{"site":"jobs/claim","reference":{"kind":"request",
            "protocol":"redis","selector":{"kind":"argument","index":0,"pointer":"/token"},
            "sha256":"a".repeat(64),"pattern":"[a-z]+"}}});
    let validate = |row| validate_generated(&serde_json::from_value::<Event>(row)?, &providers);
    for (protocol, selector) in [
        (
            "redis",
            json!({"kind":"argument","index":1,"pointer":"/token"}),
        ),
        ("mysql", json!({"kind":"quoted_literal"})),
        (
            "http",
            json!({"kind":"body","pointer":"/token","extract":"key=(.+)","encoding":"text"}),
        ),
        (
            "https",
            json!({"kind":"body","pointer":"/token","extract":"key=(.+)","encoding":"base64"}),
        ),
    ] {
        let r = &mut row["generated_value"]["reference"];
        r["protocol"] = json!(protocol);
        r["selector"] = selector;
        validate(row.clone())?;
        let mut invalid = row.clone();
        invalid["generated_value"]["reference"]["selector"]["unexpected"] = json!("private-text");
        let err = validate(invalid).unwrap_err();
        assert!(!format!("{err:#}").contains("private-text"));
    }
    let mut invalid = row.clone();
    invalid["generated_value"]["input"] = json!({"format":"integer","value":1});
    assert!(validate(invalid).is_err());
    let mut invalid = row.clone();
    invalid["parent_task_id"] = json!(Uuid::new_v4());
    assert!(validate(invalid).is_err());
    let mut invalid = row.clone();
    invalid["context"]["scope"] = json!({"kind":"process"});
    assert!(validate(invalid).is_err());
    for (key, value) in [
        ("protocol", json!("not-installed")),
        ("sha256", json!("not-a-digest")),
        ("pattern", json!("(private-text")),
        (
            "selector",
            json!({"kind":"body","pointer":"private-text","extract":"(.)","encoding":"text"}),
        ),
        (
            "selector",
            json!({"kind":"body","pointer":"","extract":"(a)(b)","encoding":"text"}),
        ),
    ] {
        let mut invalid = row.clone();
        invalid["generated_value"]["reference"][key] = value;
        let err = validate(invalid).unwrap_err();
        assert!(!format!("{err:#}").contains("private-text"));
    }
    Ok(())
}
