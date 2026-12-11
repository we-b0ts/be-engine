//! Apply explicit recording-local Case ownership before candidate indexing.

use std::{collections::BTreeMap, fs, path::Path};

use anyhow::{Context, Result, ensure};
use serde_json::Value;
use traffic_model::{
    attribution::DependencyOwner,
    observation::{RequestObservation, RequestScope},
    recording::{CaptureMetadata, CapturePhase},
};
use traffic_recording_store::{
    session::ownership::{CaseOwner, FROZEN_FILE, OwnershipOverrides},
    source::recording,
};
use uuid::Uuid;

pub(super) fn load(root: &Path, report: &Path) -> Result<Option<OwnershipOverrides>> {
    let path = report.with_file_name(FROZEN_FILE);
    let bytes = match fs::read(&path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error).with_context(|| format!("read {}", path.display())),
    };
    let overrides: OwnershipOverrides =
        serde_json::from_slice(&bytes).with_context(|| format!("decode {}", path.display()))?;
    let (_, manifest) = recording::manifest(root)?;
    ensure!(
        overrides.recording_id == manifest.run_id
            && overrides.recording_epoch == manifest.run_epoch,
        "ownership corrections belong to a different Source recording"
    );
    Ok(Some(overrides))
}

pub(super) fn take(
    pending: &mut BTreeMap<u64, CaseOwner>,
    sequence: u64,
) -> Result<Option<CaseOwner>> {
    let Some((&next, _)) = pending.first_key_value() else {
        return Ok(None);
    };
    ensure!(
        next >= sequence,
        "ownership correction {next} has no mandatory Source request"
    );
    Ok((next == sequence).then(|| pending.pop_first().expect("next correction").1))
}

pub(super) fn resolve(
    value: &Value,
    tasks: &BTreeMap<Uuid, CaseOwner>,
    dependency: Option<CaseOwner>,
    sequence: u64,
) -> Result<Option<CaseOwner>> {
    if tasks.is_empty() || value["observation"]["scope"]["kind"] != "process" {
        return Ok(dependency);
    }
    let task = value
        .pointer("/observation/task_id")
        .and_then(Value::as_str)
        .and_then(|id| Uuid::parse_str(id).ok())
        .and_then(|id| tasks.get(&id).copied());
    ensure!(
        task.is_none() || dependency.is_none(),
        "Source dependency {sequence} has both task and sequence ownership corrections"
    );
    Ok(dependency.or(task))
}

pub(super) fn apply(value: &mut Value, owner: CaseOwner, sequence: u64) -> Result<()> {
    let capture: CaptureMetadata = serde_json::from_value(value["capture"].clone())
        .with_context(|| format!("ownership correction {sequence} has invalid capture metadata"))?;
    let observation: RequestObservation = serde_json::from_value(value["observation"].clone())
        .with_context(|| {
            format!("ownership correction {sequence} has no valid request observation")
        })?;
    // Compact Sessions use this default envelope for runtime dependencies too.
    // The phase and request observation distinguish runtime work from startup.
    let run_owned = match &capture.attribution {
        DependencyOwner::Startup {
            process_epoch,
            initialization_unit,
        } => *process_epoch == capture.process_epoch && initialization_unit == "session",
        DependencyOwner::Process { .. } => true,
        _ => false,
    };
    ensure!(
        !owner.case_id.is_nil()
            && (1..sequence).contains(&owner.case_request_seq)
            && capture.phase == CapturePhase::Runtime
            && run_owned
            && capture.observed_case.is_none()
            && capture.admitted_case.is_none()
            && observation.scope == RequestScope::Process,
        "ownership correction {sequence} requires a process-owned runtime dependency without a Case"
    );
    value["capture"]["attribution"] = serde_json::to_value(DependencyOwner::Case {
        origin_case_id: owner.case_id,
        task_instance: None,
    })?;
    value["capture"]["admitted_case"] = serde_json::to_value(owner.case_id)?;
    value["observation"]["scope"] = serde_json::to_value(RequestScope::Case {
        case_id: owner.case_id,
    })?;
    if let Some(task_id) = owner.task_id {
        ensure!(
            !task_id.is_nil(),
            "ownership correction {sequence} has a zero task ID"
        );
        value["observation"]["task_id"] = serde_json::to_value(task_id)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use uuid::Uuid;

    fn fixture() -> (Value, CaseOwner) {
        let process = Uuid::from_u128(1);
        let exchange = Uuid::from_u128(2);
        let owner = CaseOwner {
            case_request_seq: 10,
            case_id: Uuid::from_u128(3),
            task_id: None,
        };
        let value = json!({
            "capture": {
                "exchange_id": exchange, "sequence": 20, "process_epoch": process,
                "phase": "runtime", "observed_case": null, "admitted_case": null,
                "protocol_ref": {"protocol": "http", "exchange_id": exchange},
                "started_at": "2026-12-11T00:00:00Z", "effect_index": 0,
                "semantic_required": true,
                "attribution": {"kind": "startup", "process_epoch": process, "initialization_unit": "session"},
            },
            "observation": RequestObservation {
                scope: RequestScope::Process,
                task_id: Uuid::from_u128(4), operation_id: Uuid::from_u128(5),
            },
            "method": "PUT", "uri": "http://localhost/parts/1"
        });
        (value, owner)
    }

    #[test]
    fn corrects_only_case_ownership_for_the_designated_request() -> Result<()> {
        let (mut value, owner) = fixture();
        let mut expected = value.clone();
        expected["capture"]["attribution"] =
            json!({"kind": "case", "origin_case_id": owner.case_id});
        expected["capture"]["admitted_case"] = json!(owner.case_id);
        expected["observation"]["scope"] = json!({"kind": "case", "case_id": owner.case_id});
        assert!(take(&mut [(20, owner)].into(), 19)?.is_none());
        let mut pending = [(20, owner)].into();
        apply(&mut value, take(&mut pending, 20)?.unwrap(), 20)?;
        assert_eq!(value, expected);
        assert!(pending.is_empty());
        assert!(apply(&mut value, owner, 20).is_err());
        assert!(take(&mut [(20, owner)].into(), 21).is_err());
        Ok(())
    }

    #[test]
    fn whole_task_correction_preserves_task_and_applies_to_multiple_dependencies() -> Result<()> {
        let (mut value, owner) = fixture();
        let source_task = Uuid::from_u128(4);
        let tasks = [(source_task, owner)].into();
        let mut another = value.clone();
        another["capture"]["sequence"] = json!(21);
        for (sequence, value) in [(20, &mut value), (21, &mut another)] {
            assert!(resolve(value, &tasks, Some(owner), sequence).is_err());
            let correction = resolve(value, &tasks, None, sequence)?.unwrap();
            apply(value, correction, sequence)?;
            assert_eq!(value["observation"]["task_id"], json!(source_task));
            assert_eq!(
                value["observation"]["scope"]["case_id"],
                json!(owner.case_id)
            );
        }
        another["observation"]["task_id"] = json!(Uuid::new_v4());
        assert!(resolve(&another, &tasks, None, 21)?.is_none());
        Ok(())
    }

    #[test]
    fn refuses_an_already_attributed_or_unobserved_request() {
        let (mut value, owner) = fixture();
        value["capture"]["observed_case"] = json!(owner.case_id);
        assert!(apply(&mut value, owner, 20).is_err());
        let (mut value, owner) = fixture();
        value["observation"] = Value::Null;
        assert!(apply(&mut value, owner, 20).is_err());
        let (mut value, owner) = fixture();
        value["capture"]["phase"] = json!("startup");
        assert!(apply(&mut value, owner, 20).is_err());
    }
}
