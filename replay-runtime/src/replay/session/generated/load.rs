//! Bind observations and corrections to Source owners before loading evidence.
//! Neither a selector nor a site correction may grant access to another Case.
use super::{references::References, *};
use crate::protocols::DependencyProviders;
use traffic_model::observation::generated::Recorded;
use traffic_recording_store::{observations::generated, session::ownership::OwnershipOverrides};

impl Inputs {
    pub(in crate::replay::session) fn load(
        root: &Path,
        ownership: Option<&OwnershipOverrides>,
        providers: &DependencyProviders,
    ) -> Result<Self> {
        let mut inputs = Self::default();
        let mut references = References::default();
        let mut protected = Vec::new();
        let epoch = generated::visit(root, ownership, |row| {
            let owner = (row.scope, row.source_task_id);
            let sequence = row.sequence;
            let task = row.observed_task_id;
            ensure!(
                owner.1.is_some() || row.scope != RequestScope::Process,
                "generated input at observation {sequence} requires a named Source process task ({task})"
            );
            inputs.source_owners.insert((row.scope, task), owner);
            let offset = row.received_offset_micros;
            match row.sample {
                Recorded::Inline(sample) => {
                    inputs
                        .push(owner, sequence, sample, offset)
                        .with_context(|| format!("generated input at observation {sequence}"))?;
                }
                Recorded::Reference { site, reference } => {
                    let RequestScope::Case { case_id } = row.scope else {
                        anyhow::bail!(
                            "generated reference at observation {sequence} requires Case scope"
                        );
                    };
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

        let mut corrections = Vec::new();
        if let Some(plan) = ownership {
            for reference in &plan.generated_inputs {
                let owner = reference.owner(plan)?;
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
