//! Snapshots are taken before abort. Related sites explain surrounding work.
//! Only at Source exit is every remaining draw an independent failure.
use super::*;
use std::cmp::Reverse;
use traffic_model::{
    observation::{RequestObservation, generated::diagnosis::Failure},
    recording::identity::IdentityKind,
};

const RECENT: usize = 4;
const PENDING: usize = 8;

// A named process has no primary request to dispatch. Give it the exit
// position, then select the earliest outstanding stream from each Case.
type PendingKey<'a> = (bool, Origin, Option<Uuid>, Option<Uuid>, &'a str);
type Pending<'a> = (PendingKey<'a>, (Owner, &'a Stream));

#[derive(Debug)]
pub(in crate::replay::session) struct Rejected {
    message: String,
    pub(in crate::replay::session) context: Box<Failure>,
}

impl std::fmt::Display for Rejected {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for Rejected {}

impl Origin {
    fn observation(self) -> Option<u64> {
        if let Self::Observation(n) = self {
            Some(n)
        } else {
            None
        }
    }
    fn evidence(self) -> Option<u64> {
        if let Self::Evidence(n) = self {
            Some(n)
        } else {
            None
        }
    }
}

impl Inputs {
    fn snapshot(&self, owner: Owner, site: &str, stream: Option<&Stream>) -> SiteEvidence {
        let (scope, source_task_id) = owner;
        let last = stream.and_then(|q| q.last);
        let next = stream.and_then(|q| q.queue.front());
        // Only project a traffic number for a known Source owner. A failed
        // candidate cannot supply an arbitrary request Seq to the coordinator.
        let case_request_seq = match (self.epoch, scope) {
            (Some(epoch), RequestScope::Case { case_id }) if self.streams.contains_key(&owner) => {
                IdentityKind::Case.sequence(epoch, case_id)
            }
            _ => None,
        };
        SiteEvidence {
            scope,
            case_request_seq,
            source_task_id,
            site: site.to_owned(),
            consumed: stream.map_or(0, |q| q.consumed),
            remaining: stream.map_or(0, |q| q.queue.len()),
            last_observation: last.and_then(Origin::observation),
            next_observation: next.and_then(|row| row.0.observation()),
            last_evidence_seq: last.and_then(Origin::evidence),
            next_evidence_seq: next.and_then(|row| row.0.evidence()),
            next_format: next.map(|row| row.1.input.format()),
        }
    }

    fn recent(&self, owner: Owner, exclude: Option<&str>) -> (Vec<SiteEvidence>, usize) {
        let Some(sites) = self.streams.get(&owner) else {
            return (Vec::new(), 0);
        };
        let mut rows = Vec::with_capacity(RECENT);
        let mut count = 0;
        for (site, stream) in sites {
            if exclude == Some(site) {
                continue;
            }
            count += 1;
            let key = (
                Reverse(stream.last_use),
                stream.queue.front().map(|row| row.0),
                site,
            );
            retain_first(&mut rows, RECENT, key, stream);
        }
        let omitted = count - rows.len();
        let sites = rows
            .into_iter()
            .map(|((_, _, site), stream)| self.snapshot(owner, site, Some(stream)))
            .collect();
        (sites, omitted)
    }

    pub(in crate::replay::session) fn evidence(
        &self,
        context: RequestObservation,
    ) -> Vec<SiteEvidence> {
        let key = (context.scope, context.task_id);
        let owner = self
            .source_owners
            .get(&key)
            .copied()
            .unwrap_or((context.scope, Some(context.task_id)));
        self.recent(owner, None).0
    }

    pub(super) fn rejected(
        &self,
        request: &Request,
        kind: Problem,
        message: String,
    ) -> anyhow::Error {
        let source = self
            .bindings
            .get(&(request.scope, request.task_id))
            .copied();
        let owner = (request.scope, source);
        let site = &request.generated_value;
        let stream = self.streams.get(&owner).and_then(|sites| sites.get(site));
        let (other_sites, omitted_sites) = self.recent(owner, Some(site));
        Rejected {
            message,
            context: Box::new(Failure {
                kind,
                focus: self.snapshot(owner, site, stream),
                target_task_id: Some(request.task_id),
                target_format: Some(request.format),
                total_pending: self.pending,
                other_sites,
                omitted_sites,
            }),
        }
        .into()
    }

    pub(super) fn unconsumed(&self) -> anyhow::Error {
        let mut first: Vec<Pending<'_>> = Vec::with_capacity(PENDING);
        let mut earliest = Vec::with_capacity(PENDING);
        let mut total = 0;
        for (&owner, sites) in &self.streams {
            let case = match owner.0 {
                RequestScope::Case { case_id } => Some(case_id),
                RequestScope::Process => None,
            };
            for (site, stream) in sites {
                let Some((origin, _, _)) = stream.queue.front() else {
                    continue;
                };
                total += 1;
                let key = (case.is_some(), *origin, case, owner.1, site.as_str());
                retain_first(&mut earliest, PENDING, key, (owner, stream));
                if let Some(index) = first
                    .iter()
                    .position(|(_, (existing, _))| existing.0 == owner.0)
                {
                    if first[index].0 <= key {
                        continue;
                    }
                    first.remove(index);
                }
                retain_first(&mut first, PENDING, key, (owner, stream));
            }
        }
        for row in earliest {
            if first.len() == PENDING {
                break;
            }
            if !first.iter().any(|(key, _)| *key == row.0) {
                first.push(row);
            }
        }
        let omitted_sites = total - first.len();
        let mut sites = first
            .into_iter()
            .map(|((_, origin, _, _, site), (owner, stream))| {
                (origin, self.snapshot(owner, site, Some(stream)))
            });
        let Some((origin, focus)) = sites.next() else {
            return anyhow::anyhow!("missing generated input queue");
        };
        let message = format!(
            "{} unconsumed generated inputs across {total} sites, including {} at {origin}",
            self.pending, focus.site
        );
        Rejected {
            message,
            context: Box::new(Failure {
                kind: Problem::Unconsumed,
                focus,
                target_task_id: None,
                target_format: None,
                total_pending: self.pending,
                other_sites: sites.map(|(_, site)| site).collect(),
                omitted_sites,
            }),
        }
        .into()
    }
}

/// Keep borrowed rows until the small final set is known.
fn retain_first<K: Ord, V>(rows: &mut Vec<(K, V)>, limit: usize, key: K, value: V) {
    let index = rows.partition_point(|(other, _)| other < &key);
    if index < limit {
        if rows.len() == limit {
            rows.pop();
        }
        rows.insert(index, (key, value));
    }
}
