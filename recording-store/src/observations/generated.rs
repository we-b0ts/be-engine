//! Apply frozen ownership and site corrections while visiting the sealed stream.
//! Loading Replay values and inspecting their metadata must agree on the owner.
use std::{collections::HashMap, path::Path};

use anyhow::{Result, ensure};
use traffic_model::observation::{
    RequestScope,
    generated::{Recorded, validate_site},
    source::Stream,
};
use uuid::Uuid;

use crate::session::ownership::OwnershipOverrides;

pub struct Observed {
    pub epoch: Uuid,
    pub sequence: u64,
    pub received_offset_micros: Option<u64>,
    pub observed_task_id: Uuid,
    pub observed_scope: RequestScope,
    pub scope: RequestScope,
    pub source_task_id: Option<Uuid>,
    /// Original site, only when a correction changed it.
    pub source_site: Option<String>,
    pub sample: Recorded,
}

pub fn visit(
    root: &Path,
    ownership: Option<&OwnershipOverrides>,
    mut visit: impl FnMut(Observed) -> Result<()>,
) -> Result<Uuid> {
    let mut owners = HashMap::new();
    let mut sites = HashMap::new();
    if let Some(plan) = ownership {
        for task in &plan.task_paths {
            owners.insert((task.scope, task.task_id), task.task_id);
        }
        for task in &plan.inherited_tasks {
            owners.insert((task.scope, task.task_id), task.owner);
        }
        for site in &plan.generated_sites {
            validate_site(&site.target_site)?;
            ensure!(
                site.observation > 0 && sites.insert(site.observation, site).is_none(),
                "invalid or duplicate generated observation {}",
                site.observation
            );
        }
    }
    let epoch = super::visit_with(root, ownership, &[Stream::Generated], |epoch, row| {
        let Some(mut sample) = row.event.generated_value else {
            return Ok(());
        };
        let task = row.event.context.task_id;
        let observed_scope = row.event.context.scope;
        let scope = ownership
            .and_then(|plan| plan.task_ownership.get(&task))
            .map_or(observed_scope, |c| RequestScope::Case {
                case_id: c.case_id,
            });
        let sequence = row.sequence;
        let site = match &mut sample {
            Recorded::Inline(sample) => &mut sample.site,
            Recorded::Reference { site, .. } => {
                ensure!(
                    matches!(observed_scope, RequestScope::Case { .. }),
                    "generated reference at observation {sequence} requires Case scope"
                );
                ensure!(
                    observed_scope == scope,
                    "cannot reassign a generated reference at observation {sequence}"
                );
                site
            }
        };
        validate_site(site)?;
        let source_site = if let Some(correction) = sites.remove(&sequence) {
            ensure!(
                *site == correction.source_site,
                "wrong generated source site at observation {sequence}"
            );
            Some(std::mem::replace(site, correction.target_site.clone()))
        } else {
            None
        };
        visit(Observed {
            epoch,
            sequence,
            received_offset_micros: row.received_offset_micros,
            observed_task_id: task,
            observed_scope,
            scope,
            source_task_id: owners.get(&(scope, task)).copied(),
            source_site,
            sample,
        })
    })?;
    ensure!(
        sites.is_empty(),
        "missing generated observation for site correction"
    );
    Ok(epoch)
}
