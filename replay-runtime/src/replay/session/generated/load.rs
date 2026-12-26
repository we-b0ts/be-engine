//! Bind observations and corrections to Source owners before loading evidence.
//! Neither a selector nor a site correction may grant access to another Case.
use super::{references::References, *};
use crate::protocols::DependencyProviders;
use traffic_model::observation::generated::Recorded;
use traffic_recording_store::session::ownership::{GeneratedEvidence, OwnershipOverrides};

impl Inputs {
    pub(in crate::replay::session) fn load(
        root: &Path,
        ownership: Option<&OwnershipOverrides>,
        providers: &DependencyProviders,
    ) -> Result<Self> {
        let mut owners = HashMap::new();
        if let Some(plan) = ownership {
            for task in &plan.task_paths {
                owners.insert((task.scope, task.task_id), task.task_id);
            }
            for task in &plan.inherited_tasks {
                owners.insert((task.scope, task.task_id), task.owner);
            }
        }
        let mut inputs = Self::default();
        let mut references = References::default();
        let mut protected = Vec::new();
        let mut sites = HashMap::new();
        for site in ownership.into_iter().flat_map(|o| &o.generated_sites) {
            validate_site(&site.target_site)?;
            ensure!(
                site.observation > 0 && sites.insert(site.observation, site).is_none(),
                "invalid or duplicate generated observation {}",
                site.observation
            );
        }
        let epoch = traffic_recording_store::observations::visit(root, |row| {
            let event = row.event;
            let Some(sample) = event.generated_value else {
                return Ok(());
            };
            let task = event.context.task_id;
            let scope = ownership
                .and_then(|plan| plan.task_ownership.get(&task))
                .map_or(event.context.scope, |c| RequestScope::Case {
                    case_id: c.case_id,
                });
            let owner = (scope, owners.get(&(scope, task)).copied());
            let sequence = row.sequence;
            ensure!(
                owner.1.is_some() || scope != RequestScope::Process,
                "generated input at observation {sequence} requires a named Source process task ({task})"
            );
            inputs.source_owners.insert((scope, task), owner);
            let correction = sites.remove(&sequence);
            if let Some(site) = correction {
                validate_site(sample.site())?;
                ensure!(
                    sample.site() == site.source_site,
                    "wrong generated source site at observation {sequence}"
                );
            }
            let offset = row.received_offset_micros;
            match sample {
                Recorded::Inline(mut sample) => {
                    if let Some(site) = correction {
                        sample.site.clone_from(&site.target_site);
                    }
                    inputs
                        .push(owner, sequence, sample, offset)
                        .with_context(|| format!("generated input at observation {sequence}"))?;
                }
                Recorded::Reference {
                    mut site,
                    reference,
                } => {
                    validate_site(&site)?;
                    let RequestScope::Case { case_id } = event.context.scope else {
                        anyhow::bail!(
                            "generated reference at observation {sequence} requires Case scope"
                        )
                    };
                    ensure!(
                        event.context.scope == scope,
                        "cannot reassign a generated reference at observation {sequence}"
                    );
                    if let Some(correction) = correction {
                        site.clone_from(&correction.target_site);
                    }
                    let draw = references
                        .record(case_id, reference, providers)
                        .with_context(|| {
                            format!("generated reference at observation {sequence}")
                        })?;
                    protected.push((owner, sequence, offset, site, draw));
                }
            }
            Ok(())
        })?;
        inputs.epoch = Some(epoch);
        ensure!(
            sites.is_empty(),
            "missing generated observation for site correction"
        );

        let mut corrections = Vec::new();
        if let Some(plan) = ownership {
            for reference in &plan.generated_inputs {
                let owner = correction_owner(plan, reference)?;
                let draw = references
                    .correction(reference, owner.0, providers)
                    .with_context(|| {
                        format!(
                            "generated correction from evidence {}",
                            reference.evidence_seq
                        )
                    })?;
                corrections.push((owner, reference, draw));
            }
        }
        let mut resolved = references.load(root, providers)?;
        for (owner, sequence, offset, site, draw) in protected {
            ensure!(
                !inputs
                    .streams
                    .get(&owner)
                    .is_some_and(|sites| sites.contains_key(&site)),
                "duplicate or conflicting generated reference at observation {sequence}"
            );
            let sample = resolved
                .sample(site, draw)
                .with_context(|| format!("generated reference at observation {sequence}"))?;
            inputs
                .push(owner, sequence, sample, offset)
                .with_context(|| format!("generated reference at observation {sequence}"))?;
        }
        let mut supplements = Vec::new();
        for (owner, reference, draw) in corrections {
            let sample = resolved
                .sample(reference.site.clone(), draw)
                .with_context(|| {
                    format!(
                        "generated input {} from evidence {}",
                        reference.site, reference.evidence_seq
                    )
                })?;
            if let Some(anchor) = reference
                .before_observation
                .or(reference.after_last_observation)
            {
                ensure!(
                    reference.before_observation.is_none()
                        || reference.after_last_observation.is_none(),
                    "choose only one observation anchor"
                );
                ensure!(
                    reference.repeat.is_none(),
                    "anchored evidence requires one draw"
                );
                inputs.insert_anchored(
                    owner,
                    anchor,
                    reference.evidence_seq,
                    sample,
                    reference.after_last_observation.is_some(),
                )?;
                continue;
            }
            ensure!(
                !inputs.streams.iter().any(|((s, task), sites)| *s == owner.0
                    && (owner.1.is_none() || *task == owner.1)
                    && sites.contains_key(&sample.site)),
                "cannot override recorded input {}",
                sample.site
            );
            supplements.push((owner, reference.evidence_seq, sample, reference.repeat));
        }
        for (owner, seq, sample, repeat) in supplements {
            inputs.supplement(owner, seq, sample, repeat)?;
        }
        Ok(inputs)
    }
}

fn correction_owner(plan: &OwnershipOverrides, reference: &GeneratedEvidence) -> Result<Owner> {
    Ok(
        match (reference.case_request_seq, reference.source_task_id) {
            (Some(seq), task) => (
                RequestScope::Case {
                    case_id: *plan
                        .generated_cases
                        .get(&seq)
                        .context("missing frozen Case identity")?,
                },
                task,
            ),
            (None, Some(task)) => (RequestScope::Process, Some(task)),
            _ => anyhow::bail!("invalid frozen input owner"),
        },
    )
}
