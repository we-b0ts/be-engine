//! Dependency windows skip borrowed metadata before opening private payloads.
use super::*;
mod sources;

pub(super) fn observe(
    drafts: &mut Drafts,
    replay: &Path,
    report: &Value,
    manifest: Option<&WitnessManifest>,
    state: &RewriteState,
    schemas: Option<&CompiledPolicy>,
    cursor: &mut Cursor,
) -> Result<bool> {
    observe_report_findings(drafts, report)?;
    if let Some(manifest) = manifest
        && manifest.complete
        && manifest.sealed
    {
        let private = crate::policy_evidence::verify(replay, manifest)?;
        let cases = crate::policy_evidence::ReportCases::from_report(report)?;
        let providers = crate::protocols::default_providers();
        // One extra entry distinguishes an exact last page from a resumable cursor.
        let budget = OBSERVATION_LIMIT.saturating_sub(drafts.observations);
        let window = manifest
            .witness_entries()?
            .enumerate()
            .skip(cursor.dependency)
            .take(budget + 1)
            .collect::<Vec<_>>();
        let mut sources = sources::PageSources::new(
            window
                .iter()
                .take(budget)
                .filter_map(|(_, entry)| entry.as_ref().ok())
                .filter(|entry| entry.metadata().resource.is_some())
                .map(|entry| entry.metadata().source.clone())
                .collect(),
        );
        for (index, entry) in window {
            if drafts.observations >= OBSERVATION_LIMIT {
                drafts.limited = true;
                return Ok(false);
            }
            cursor.dependency = index.checked_add(1).context("discovery cursor overflow")?;
            let witness = entry?.expand()?;
            let witness = witness.as_ref();
            drafts.observations += 1;
            let id = &witness.metadata.source.case_id;
            let Some(directory) = cases.directory(id) else {
                continue;
            };
            cases.verify_clock(witness)?;
            let (source, target) = crate::policy_evidence::read(&private, witness, directory)?;
            let Some(event) = sources.find(drafts, &cases, directory, witness)? else {
                continue;
            };
            super::super::preflight::dependency::validate_metadata(witness, event)?;
            let owner = providers
                .event_provider(event)
                .context("native evidence owner is unavailable")?;
            let Some(native) = owner.provider.native_protocol() else {
                drafts.limit("native_evidence_unavailable");
                continue;
            };
            let side = witness.metadata.surface.dependency_side()?;
            let source = native.decode_evidence(event, &source, side)?;
            let source = projection(source, side)?;
            let independent =
                witness.metadata.target_role == TargetRole::IndependentTargetObservation;
            let target = target.as_deref().filter(|_| independent).and_then(|bytes| {
                native
                    .decode_evidence(event, bytes, side)
                    .and_then(|value| projection(value, side))
                    .ok()
            });
            let base = json!({"surface":witness.metadata.surface,"match":{
                "api":state.api,"resource":witness.metadata.resource,
                "operation":witness.metadata.operation},"slot":witness.metadata.slot});
            drafts.native_entry(
                &base,
                &witness.id,
                providers.evidence().discovery_annotations(event, side)?,
            )?;
            for (location, value) in source.values {
                if drafts.observations >= OBSERVATION_LIMIT {
                    drafts.limit("native_values");
                    break;
                }
                drafts.observations += 1;
                let mut base = base.clone();
                base["native_location"] = json!(location);
                drafts.observe(
                    &value.bytes,
                    target
                        .as_ref()
                        .and_then(|target| target.values.get(&location))
                        .map(|value| value.bytes.as_ref()),
                    base,
                    &witness.id,
                    witness.metadata.clocks.comparison(),
                    schemas,
                    None,
                )?;
            }
        }
    }
    Ok(true)
}

fn observe_report_findings(drafts: &mut Drafts, report: &Value) -> Result<()> {
    let cases = report["cases"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|case| case["case_id"].as_str())
        .collect::<BTreeSet<_>>();
    for (protocol, section) in report["dependency_protocols"]
        .as_object()
        .into_iter()
        .flatten()
    {
        for event in section["unmatched"].as_array().into_iter().flatten() {
            if !event["case_id"]
                .as_str()
                .is_some_and(|case| cases.contains(case))
            {
                continue;
            }
            for mut finding in
                traffic_protocol::report::findings::candidate_findings(event, protocol)
            {
                let location = json!({"surface":"dependency.request",
                    "native_location":finding["native_location"],"origin":finding["origin"]});
                finding["location"] = location.clone();
                if finding["source_path"] == "" {
                    finding["requires_value_binding"] = json!(true);
                }
                let identity = serde_json::to_string(&finding)?;
                if drafts.finding_ids.insert(identity) {
                    if drafts.findings.len() >= LIMIT {
                        drafts.limit("native_findings");
                        return Ok(());
                    }
                    drafts.findings.push(finding);
                }
                let entry = json!({"location":location,"source_intent_required":true,
                    "instruction":"Trace the recorded Source location before declaring a value format. This candidate retains an independent Target observation and the compared Source reference. Complete plan/apply and its fresh verification obligations."});
                drafts.add_entry(serde_json::to_string(&entry)?, entry);
            }
        }
    }
    Ok(())
}

fn projection(
    evidence: traffic_protocol::evidence::MessageEvidence,
    side: traffic_protocol::evidence::MessageSide,
) -> Result<traffic_protocol::message::ProjectedMessage> {
    match side {
        traffic_protocol::evidence::MessageSide::Request => evidence
            .request
            .context("native request evidence is unavailable")?
            .project(),
        traffic_protocol::evidence::MessageSide::Response => evidence
            .response
            .context("native response evidence is unavailable")?
            .project(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn native_report_findings_retain_observation_and_source_identity_without_a_witness_claim() {
        let event = |case: &str, policy: &str| {
            json!({"case_id":case,"target_observation_id":"target-request",
            "candidate_comparisons":[{"source":"case","source_case_id":case,
                "source_reference":{"protocol":"vendor-rpc","native_id":"source-request"},
                "policy_findings":[{"policy":policy,"native_location":"opaque-location","source_path":"/field",
                    "summary":"Field differs","hint":"Trace Source construction","proposal":null,"requirements":["source_semantics"]}]}]})
        };
        let report = json!({"cases":[{"case_id":"selected"}],"dependency_protocols":{
            "vendor-rpc":{"unmatched":[event("selected","fixture-extension"),event("foreign","other-extension")]}
        }});
        let before = report.clone();
        let mut drafts = Drafts::default();
        observe_report_findings(&mut drafts, &report).unwrap();
        assert_eq!(drafts.findings.len(), 1);
        let finding = &drafts.findings[0];
        assert_eq!(finding["policy"], "fixture-extension");
        assert_eq!(
            finding["origin"]["source_reference"]["native_id"],
            "source-request"
        );
        assert_eq!(finding["origin"]["target_observation_id"], "target-request");
        assert!(finding.get("witness_id").is_none());
        assert_eq!(
            drafts.entries[0]["location"]["native_location"],
            "opaque-location"
        );
        assert_eq!(report, before);
    }
}
