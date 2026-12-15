//! Inline dependency ownership. Lifecycle events retain Source-local identities.
use anyhow::{Context, Result, ensure};
use std::{collections::HashMap, path::Path};
use traffic_model::{
    observation::{
        RequestObservation, RequestScope,
        scheduler::{Action, SchedulerEvent},
        task::NamedTask,
    },
    recording::{LedgerFileIdentity, RecordingManifest, identity::IdentityKind},
};
use uuid::Uuid;

type Key = (RequestScope, Uuid);
const FILE: &str = "session-task-bindings.json";

#[derive(Default)]
pub(crate) struct Owners {
    names: HashMap<Key, String>,
    parents: HashMap<Key, Uuid>,
    bindings: Bindings,
}

#[derive(Default, Debug)]
pub(crate) struct Bindings(HashMap<String, (RequestScope, Uuid)>);

fn case(epoch: Uuid, id: Uuid) -> String {
    IdentityKind::Case
        .sequence(epoch, id)
        .map_or_else(|| id.to_string(), |seq| seq.to_string())
}

impl Owners {
    pub(crate) fn start(
        &mut self,
        epoch: Uuid,
        ctx: RequestObservation,
        path: Option<String>,
        parent: Option<Uuid>,
    ) -> Result<()> {
        let key = (ctx.scope, ctx.task_id);
        if let Some(path) = path {
            let task = NamedTask {
                scope: ctx.scope,
                task_id: ctx.task_id,
                path,
            };
            task.validate()?;
            // Scheduler Start may reach the ledger before the observation socket.
            if self
                .names
                .get(&key)
                .is_some_and(|name| name.starts_with("schedule="))
            {
                return Ok(());
            }
            // The scheduler SDK registers scheduler/<token>. Keep the suffix
            // of a separately bound branch under its recorded delivery.
            let delivery = task
                .path
                .strip_prefix("scheduler/")
                .and_then(|s| s.split_once('/'))
                .and_then(|(token, suffix)| {
                    let root = (ctx.scope, Uuid::parse_str(token).ok()?);
                    self.names
                        .get(&root)
                        .filter(|v| v.starts_with("schedule="))
                        .map(|name| format!("{name}/{suffix}"))
                });
            let name = delivery.unwrap_or_else(|| match ctx.scope {
                RequestScope::Process => format!("task={}", task.path),
                RequestScope::Case { case_id } => {
                    format!("case={}/{}", case(epoch, case_id), task.path)
                }
            });
            ensure!(
                self.names.insert(key, name).is_none(),
                "duplicate Source task start"
            );
        } else if let Some(parent) = parent {
            ensure!(
                parent != ctx.task_id && self.parents.insert(key, parent).is_none(),
                "invalid Source task parent"
            );
        }
        Ok(())
    }

    pub(crate) fn scheduler(&mut self, seq: u64, job: &SchedulerEvent) -> Result<()> {
        if matches!(job.action, Action::Start { .. }) {
            ensure!(job.valid() && seq > 0, "invalid scheduler delivery");
            let key = (job.context.scope, job.context.task_id);
            let name = format!("schedule={}/{seq}", job.name);
            let previous = self.names.insert(key, name);
            ensure!(
                !previous.is_some_and(|v| v.starts_with("schedule=")),
                "reused scheduler delivery task"
            );
        }
        Ok(())
    }

    pub(crate) fn token(&mut self, epoch: Uuid, ctx: RequestObservation) -> Result<Option<String>> {
        let mut id = ctx.task_id;
        let mut remaining = self.parents.len();
        loop {
            let key = (ctx.scope, id);
            if let Some(name) = self.names.get(&key) {
                if let Some(bound) = self.bindings.0.get(name) {
                    ensure!(*bound == key, "conflicting Source task path {name}");
                } else {
                    self.bindings.0.insert(name.clone(), key);
                }
                return Ok(Some(name.clone()));
            }
            let Some(parent) = self.parents.get(&key) else {
                break;
            };
            ensure!(remaining > 0, "cycle in Source task ancestry");
            remaining -= 1;
            id = *parent;
        }
        Ok(match ctx.scope {
            RequestScope::Case { case_id } => Some(format!("case={}", case(epoch, case_id))),
            RequestScope::Process => None,
        })
    }

    pub(crate) async fn seal(&self, root: &Path) -> Result<Option<LedgerFileIdentity>> {
        if self.bindings.0.is_empty() {
            return Ok(None);
        }
        let bytes = serde_json::to_vec(&self.bindings.0)?;
        crate::storage::write(&root.join(FILE), &bytes).await?;
        let mut digest = crate::writer::FileDigest::default();
        digest.observe(&bytes);
        Ok(Some(digest.identity(FILE)))
    }
}

impl Bindings {
    pub(crate) fn open(root: &Path, manifest: &RecordingManifest) -> Result<Self> {
        let Some(identity) = manifest.files.iter().find(|file| file.path == FILE) else {
            return Ok(Self::default());
        };
        let bytes = std::fs::read(root.join(FILE))?;
        ensure!(
            identity.length == bytes.len() as u64
                && identity.sha256 == crate::source::digest(&bytes),
            "sealed task bindings changed"
        );
        Ok(Self(serde_json::from_slice(&bytes)?))
    }

    pub(crate) fn resolve(&self, epoch: Uuid, kind: &str, data: &str) -> Result<Key> {
        if kind == "case" && !data.contains('/') {
            let case_id = if data.len() == 36 {
                Uuid::parse_str(data)?
            } else {
                IdentityKind::Case.bridge(epoch, data.parse::<std::num::NonZeroU64>()?.get())
            };
            ensure!(!case_id.is_nil(), "empty Case owner");
            return Ok((RequestScope::Case { case_id }, case_id));
        }
        self.0
            .get(&format!("{kind}={data}"))
            .copied()
            .context("undeclared inline dependency owner")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn context(id: u128) -> RequestObservation {
        RequestObservation {
            scope: RequestScope::Process,
            task_id: Uuid::from_u128(id),
            operation_id: Uuid::new_v4(),
        }
    }

    #[test]
    fn anonymous_children_inherit_only_inside_their_scope() -> Result<()> {
        let epoch = Uuid::new_v4();
        let mut owners = Owners::default();
        let [parent, child, other] = [1, 2, 3].map(context);
        owners.start(epoch, child, None, Some(parent.task_id))?;
        assert!(owners.token(epoch, child)?.is_none());
        let path = "stream/channel:123";
        owners.start(epoch, parent, Some(path.into()), None)?;
        assert_eq!(
            owners.token(epoch, child)?.as_deref(),
            Some("task=stream/channel:123")
        );
        assert_eq!(
            owners.bindings.resolve(epoch, "task", path)?,
            (parent.scope, parent.task_id)
        );
        let scope = RequestScope::Case {
            case_id: IdentityKind::Case.bridge(epoch, 5),
        };
        assert_eq!(
            owners
                .token(epoch, RequestObservation { scope, ..child })?
                .as_deref(),
            Some("case=5")
        );
        owners.start(epoch, other, Some(path.into()), None)?;
        assert!(owners.token(epoch, other).is_err());
        assert!(owners.bindings.resolve(epoch, "task", "other").is_err());
        Ok(())
    }

    #[test]
    fn successive_deliveries_have_distinct_owners_in_either_registration_order() -> Result<()> {
        let epoch = Uuid::new_v4();
        let mut owners = Owners::default();
        for seq in [25, 40] {
            let mut ctx = context(seq.into());
            ctx.scope = RequestScope::Case {
                case_id: IdentityKind::Case.bridge(epoch, 3),
            };
            let job = SchedulerEvent {
                context: ctx,
                name: "celery.scan".into(),
                action: Action::Start {
                    id: "same".into(),
                    attempt: 0,
                    backlog: false,
                    payload: serde_json::Value::Null,
                },
            };
            let path = Some(format!("scheduler/{}", ctx.task_id));
            if seq == 25 {
                owners.start(epoch, ctx, path.clone(), None)?;
            }
            owners.scheduler(seq, &job)?;
            if seq == 40 {
                owners.start(epoch, ctx, path, None)?;
            }
            let child = RequestObservation {
                scope: ctx.scope,
                ..context(u128::from(seq) + 1)
            };
            owners.start(epoch, child, None, Some(ctx.task_id))?;
            let branch = RequestObservation {
                scope: ctx.scope,
                ..context(u128::from(seq) + 2)
            };
            owners.start(
                epoch,
                branch,
                Some(format!("scheduler/{}/worker", ctx.task_id)),
                Some(ctx.task_id),
            )?;
            assert_eq!(
                owners.token(epoch, branch)?,
                Some(format!("schedule=celery.scan/{seq}/worker"))
            );
            let name = format!("celery.scan/{seq}");
            assert_eq!(
                owners.token(epoch, child)?,
                Some(format!("schedule={name}"))
            );
            assert_eq!(
                owners.bindings.resolve(epoch, "schedule", &name)?,
                (ctx.scope, ctx.task_id)
            );
        }
        Ok(())
    }
}
