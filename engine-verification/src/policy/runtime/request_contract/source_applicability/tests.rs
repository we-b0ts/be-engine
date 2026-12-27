use super::*;
use crate::{
    policy::Protocol,
    policy_evidence::{SourceIdentity, SourceRecord as WitnessRecord, WitnessStore},
    replay::dependencies::{parse_dependency_records, read_dependency_file},
};
use serde_json::json;
use traffic_engine_replay::protocols::replay::source::DependencyRecord;

fn owner(directory: &Path) -> Result<(RequestContracts, WitnessStore)> {
    let mut owner = RequestContracts::default();
    owner.state.lock().unwrap().cases.insert(
        "case".into(),
        CaseAnchor::from_request(directory, &json!({"method":"GET","uri":"/input"}), &[]),
    );
    let store = WitnessStore::new_bound(&directory.join("evidence"), "test", "policy")?;
    owner.configure_witnesses(store.clone())?;
    Ok((owner, store))
}

#[tokio::test]
async fn streamed_and_deferred_witnesses_retain_the_same_physical_rows() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("dependencies.jsonl");
    let http = |id: &str| {
        json!({"event_type":"http_exchange","id":id,"method":"GET",
        "scheme":"http","authority":"api.test","uri":"/dependency"})
    };
    let first = http("first");
    let last = http("last");
    let raw = format!("{first}\r\n\n{last}");
    std::fs::write(&path, &raw)?;
    let stream = read_dependency_file::<DependencyRecord>(&path, true).await?;
    let positions = stream.locations.as_ref().unwrap();
    let third = &positions.rows[1];
    assert_eq!(third.line, 3);
    assert_eq!(third.offset, format!("{first}\r\n\n").len() as u64);
    let index = crate::dependency_index::load_file_for_replay(
        &path,
        crate::protocols::default_providers().evidence(),
    )?;
    let records = parse_dependency_records::<DependencyRecord>(&path, &raw)?;
    let (owner, store) = owner(dir.path())?;
    owner.observe_prepared_source("case", &stream.records, SourceEvidence::Streamed(positions))?;
    let indexed = || SourceEvidence::Indexed {
        index: &index,
        bytes: raw.as_bytes(),
    };
    owner.observe_prepared_source("case", &records, indexed())?;
    assert_eq!(
        owner.state.lock().unwrap().source_plan_facts["case"].len(),
        1
    );
    let id = SourceIdentity {
        case_id: "case".into(),
        exchange_id: Some("last".into()),
        connection_id: None,
        sequence: None,
    };
    let exact =
        WitnessRecord::from_source(&positions.source, positions.stamp.clone(), third.clone());
    assert_eq!(exact.read()?.as_slice(), last.to_string().as_bytes());
    let mut wrong = exact.clone();
    wrong.location.line = 2;
    assert!(
        store
            .register_source_record(&id, Protocol::Http, wrong)
            .is_err()
    );
    store.register_source_record(&id, Protocol::Http, exact)?;
    std::fs::write(&path, b"{}\n")?;
    assert!(
        owner
            .observe_prepared_source("case", &stream.records, SourceEvidence::Streamed(positions))
            .is_err()
    );
    assert!(
        owner
            .observe_prepared_source("case", &records, indexed())
            .is_err()
    );
    Ok(())
}

#[tokio::test]
async fn replay_without_policy_omits_per_record_locations_and_checks_provenance_on_demand()
-> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("dependencies.jsonl");
    let event = json!({"event_type":"mysql_exchange","target_host":"db.test","target_port":3306,"command":"COM_QUERY"});
    std::fs::write(&path, format!("{event}\n"))?;
    let plain = read_dependency_file::<DependencyRecord>(&path, false).await?;
    assert!(plain.locations.is_none());
    let mut retained = read_dependency_file::<DependencyRecord>(&path, true).await?;
    assert_eq!(plain.scope.sha256, retained.scope.sha256);
    let positions = retained.locations.as_mut().unwrap();
    let (owner, _) = owner(dir.path())?;
    positions.rows[0].line += 1;
    let error = owner
        .observe_prepared_source(
            "case",
            &retained.records,
            SourceEvidence::Streamed(positions),
        )
        .unwrap_err();
    assert!(error.to_string().contains("dependency line changed"));
    assert!(owner.state.lock().unwrap().source_plan_facts.is_empty());
    Ok(())
}

#[tokio::test]
async fn sparse_selection_keeps_central_ledger_offsets_even_without_proof_selectors() -> Result<()>
{
    use crate::dependency::observation::{
        SCOPE_SCHEMA, ScopeIndex, ScopeKind, ScopeRecordLocation,
    };
    use uuid::Uuid;
    let dir = tempfile::tempdir()?;
    let case_id = Uuid::new_v4();
    let case_dir = dir.path().join(case_id.to_string());
    std::fs::create_dir(&case_dir)?;
    std::fs::write(dir.path().join("recording-run.json"), "{}")?;
    let rows = ["first", "other", "last"].map(|id| {
        format!(
            "{}\n",
            json!({
                "event_type":"http_exchange","id":id,"method":"GET","scheme":"http",
                "authority":"example.test","uri":"/api"
            })
        )
    });
    std::fs::write(dir.path().join("dependencies.jsonl"), rows.concat())?;
    let scope = ScopeIndex {
        schema: SCOPE_SCHEMA.into(),
        run_relpath: "..".into(),
        scope: ScopeKind::Case { case_id },
        locations: [0usize, 2]
            .into_iter()
            .map(|i| ScopeRecordLocation {
                line: i + 1,
                offset: rows[..i].iter().map(|r| r.len() as u64).sum(),
                length: rows[i].len() as u64,
                sha256: crate::policy_evidence::digest(rows[i].as_bytes())
                    .trim_start_matches("sha256:")
                    .into(),
                exchange_id: Uuid::new_v4(),
                effect_index: 0,
            })
            .collect(),
    };
    let path = case_dir.join("dependency-scope.json");
    std::fs::write(&path, serde_json::to_vec(&scope)?)?;
    let (owner, store) = owner(&case_dir)?;
    owner
        .state
        .lock()
        .unwrap()
        .cases
        .get_mut("case")
        .unwrap()
        .dependencies_path = path.clone();
    let stream = read_dependency_file::<DependencyRecord>(&path, true).await?;
    let locations = stream.locations.as_ref().unwrap();
    assert_eq!(locations.rows[1].line, 3);
    let mut index = crate::dependency_index::load_file_for_replay(
        &path,
        crate::protocols::default_providers().evidence(),
    )?;
    index.proof_records = None;
    let selected = format!("{}{}", rows[0], rows[2]);
    owner.observe_prepared_source(
        "case",
        &stream.records,
        SourceEvidence::Indexed {
            index: &index,
            bytes: selected.as_bytes(),
        },
    )?;
    owner.observe_prepared_source("case", &stream.records, SourceEvidence::Streamed(locations))?;
    let id = SourceIdentity {
        case_id: "case".into(),
        exchange_id: Some("last".into()),
        connection_id: None,
        sequence: None,
    };
    let exact = WitnessRecord::from_source(
        &locations.source,
        locations.stamp.clone(),
        locations.rows[1].clone(),
    );
    assert_eq!(exact.read()?.as_slice(), rows[2].as_bytes());
    store.register_source_record(&id, Protocol::Http, exact)?;
    Ok(())
}
