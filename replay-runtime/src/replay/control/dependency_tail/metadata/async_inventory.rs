//! Prove a finite async tail from the effective immutable Source scope.
use super::*;
use serde_json::Value;

#[cfg(test)]
mod tests;

pub(super) async fn from_complete_source(
    case_dir: &Path,
    rules: &crate::recorder::async_api::CompletionPolicy,
    request_timeout: Duration,
    evidence: &EvidenceRegistry,
) -> Result<Option<Metadata>> {
    from_scope(
        case_dir,
        &case_dir.join("dependencies.jsonl"),
        rules,
        request_timeout,
        evidence,
    )
    .await
}

pub(super) async fn from_scope(
    case_dir: &Path,
    dependency_path: &Path,
    rules: &crate::recorder::async_api::CompletionPolicy,
    request_timeout: Duration,
    evidence: &EvidenceRegistry,
) -> Result<Option<Metadata>> {
    if rules.is_empty() {
        return Ok(None);
    }
    let raw = read(&case_dir.join("request.json"))
        .await?
        .context("async API replay requires an original Source request")?;
    let request: Value = serde_json::from_slice(&raw).context("invalid async Source request")?;
    let raw_response = read(&case_dir.join("expected-response.json"))
        .await?
        .context("async API fallback requires a complete published Source response")?;
    let response: Value =
        serde_json::from_slice(&raw_response).context("invalid async Source response")?;
    let Some(scope) = rules.select(&request, &response)? else {
        return Ok(None);
    };
    let path = dependency_path.to_owned();
    let evidence = evidence.clone();
    let (references, source_stop_required) =
        tokio::task::spawn_blocking(move || complete_inventory(&scope, &path, &evidence))
            .await
            .context("async Source inventory preparation task failed")??;
    let request_timeout_ms = request_timeout
        .as_millis()
        .try_into()
        .context("async API request budget exceeds its bound")?;
    Ok(Some(Metadata {
        recorded_idle_completion: false,
        normal_completion: true,
        request_timeout_ms,
        interaction_post_input_ms: None,
        strict_references: references.clone(),
        references: references.into_iter().collect(),

        source_stop_required,
        source_stop_after_ms: None,
        cleanup_refs: BTreeSet::new(),
        failure_completion: source_stop_required,
        timeout_completion: false,
    }))
}

fn complete_inventory(
    scope: &crate::recorder::async_api::AsyncScope,
    path: &Path,
    evidence: &EvidenceRegistry,
) -> Result<(BTreeSet<RecordedReference>, bool)> {
    let mut references = BTreeSet::new();
    let mut completed = false;
    let mut source_stop_required = false;
    let mut records = crate::dependency_index::RecordStream::open_for_replay(path)?;
    while let Some((_, event)) = records
        .next_event()
        .context("invalid async Source dependency")?
    {
        if let Some(signal) = scope.observe_recorded(&event)? {
            completed = true;
            source_stop_required |=
                signal.end_reason != crate::recorder::async_api::AsyncEndReason::Resource;
        }
        if let Some(reference) = reference(&event, evidence)? {
            ensure!(
                references.insert(reference),
                "async Source inventory repeats an exchange"
            );
            ensure!(
                references.len() <= MAX_SELECTED_REFS,
                "async Source inventory exceeds its bound"
            );
        }
    }
    ensure!(
        completed,
        "async API Source inventory has no proven completion resource; record a complete async case"
    );
    Ok((references, source_stop_required))
}
