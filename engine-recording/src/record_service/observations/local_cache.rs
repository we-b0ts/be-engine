use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct LocalCacheEvent {
    name: String,
    instance_id: Uuid,
    key_sha256: String,
    operation: Operation,
}

#[derive(Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum Operation {
    Hit {},
    Miss { joined_inflight: bool },
    Write { ttl_ms: u64 },
    Invalidate {},
}

impl LocalCacheEvent {
    pub(super) fn validate(&self) -> Result<()> {
        ensure!(
            (1..=64).contains(&self.name.len())
                && self
                    .name
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte)),
            "invalid LocalCache name"
        );
        ensure!(!self.instance_id.is_nil(), "empty LocalCache instance ID");
        ensure!(
            self.key_sha256.len() == 64
                && self
                    .key_sha256
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)),
            "invalid LocalCache key digest"
        );
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::super::Event;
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
}
