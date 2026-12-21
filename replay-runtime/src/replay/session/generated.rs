//! Consume non-deterministic inputs once in recording order within each owner/site.
mod evidence;
mod protected;
mod sql;
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::{
    collections::{HashMap, VecDeque},
    path::Path,
};
use traffic_model::observation::{
    RequestScope,
    generated::{Format, Input, Sample, validate_site},
};
use traffic_recording_store::session::ownership::OwnershipOverrides;
use uuid::Uuid;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::replay) struct Request {
    pub version: u16,
    pub generated_value: String,
    pub scope: RequestScope,
    pub task_id: Uuid,
    pub format: Format,
    pub candidate: Option<String>,
}

type Owner = (RequestScope, Option<Uuid>);
type Key = (Owner, String);

#[derive(Clone, Debug, Serialize)]
pub(super) struct SiteEvidence {
    site: String,
    consumed: usize,
    last_observation: Option<u64>,
    next_observation: Option<u64>,
    remaining: usize,
}

#[derive(Default)]
struct Stream {
    queue: VecDeque<(u64, Sample, Option<u64>)>,
    last: Option<u64>,
    consumed: usize,
}

#[derive(Default)]
pub(in crate::replay) struct Inputs {
    streams: HashMap<Key, Stream>,
    source_owners: HashMap<(RequestScope, Uuid), Owner>,
    bindings: HashMap<(RequestScope, Uuid), Uuid>,
    pending: usize,
}

impl std::fmt::Debug for Inputs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GeneratedInputs")
            .field("pending", &self.pending)
            .finish()
    }
}

impl Inputs {
    pub(super) fn load(root: &Path, ownership: Option<&OwnershipOverrides>) -> Result<Self> {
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
        enum Reference {
            Response(Input),
            Sql(sql::Reference),
            RequestField(usize),
        }
        let mut references = Vec::new();
        let mut response_cases = std::collections::HashSet::new();
        let mut requests = protected::Requests::default();
        let mut literals = sql::Literals::default();
        let mut sites = HashMap::new();
        for site in ownership.into_iter().flat_map(|o| &o.generated_sites) {
            validate_site(&site.target_site)?;
            ensure!(
                site.observation > 0 && sites.insert(site.observation, site).is_none(),
                "invalid or duplicate generated observation {}",
                site.observation
            );
        }
        traffic_recording_store::observations::visit(root, |row| {
            let event = row.event;
            ensure!(
                (event.kind == Some("generated_value")) == event.generated_value.is_some(),
                "invalid generated input observation {}",
                row.sequence
            );
            if let Some(mut sample) = event.generated_value {
                ensure!(
                    event.phase == Some("complete"),
                    "incomplete generated input observation {}",
                    row.sequence
                );
                let task = event.context.task_id;
                let scope = ownership
                    .and_then(|plan| plan.task_ownership.get(&task))
                    .map_or(event.context.scope, |c| RequestScope::Case {
                        case_id: c.case_id,
                    });
                let owner = owners.get(&(scope, task)).copied();
                ensure!(
                    owner.is_some() || scope != RequestScope::Process,
                    "generated input {} at observation {} requires a named Source process task ({task})",
                    sample.site,
                    row.sequence
                );
                inputs.source_owners.insert((scope, task), (scope, owner));
                if let Some((
                    kind @ ("response_ref" | "sql_ref" | "http_ref" | "redis_ref"),
                    site,
                )) = sample.site.split_once('/')
                {
                    let RequestScope::Case { case_id } = scope else {
                        anyhow::bail!("generated reference requires Case scope")
                    };
                    validate_site(site)?;
                    let reference = if kind == "http_ref" || kind == "redis_ref" {
                        Reference::RequestField(requests.register(
                            case_id,
                            sample.input,
                            kind == "redis_ref",
                        )?)
                    } else if kind == "sql_ref" {
                        Reference::Sql(literals.register(case_id, sample.input).with_context(
                            || format!("SQL reference at observation {}", row.sequence),
                        )?)
                    } else {
                        response_cases.insert(case_id);
                        Reference::Response(sample.input)
                    };
                    references.push((
                        case_id,
                        owner,
                        row.sequence,
                        row.received_offset_micros,
                        site.to_owned(),
                        reference,
                    ));
                    return Ok(());
                }
                if let Some(site) = sites.remove(&row.sequence) {
                    ensure!(
                        sample.site == site.source_site,
                        "wrong generated source site at observation {}",
                        row.sequence
                    );
                    sample.site.clone_from(&site.target_site);
                }
                inputs.push(
                    (scope, owner),
                    row.sequence,
                    sample,
                    row.received_offset_micros,
                )?;
            }
            Ok(())
        })?;
        ensure!(
            sites.is_empty(),
            "missing generated observation for site correction"
        );
        let bodies = traffic_recording_store::session::referenced_responses(root, &response_cases)?;
        literals.load(root)?;
        requests.load(root)?;
        for (case_id, owner, sequence, offset, site, reference) in references {
            let scope = RequestScope::Case { case_id };
            let sample = match reference {
                Reference::Response(input) => {
                    let body = bodies
                        .get(&case_id)
                        .context("missing referenced response")?;
                    evidence::resolve_response(site, input, body)
                        .with_context(|| format!("response reference at observation {sequence}"))?
                }
                Reference::RequestField(index) => requests.resolve(index, site)?,
                Reference::Sql(reference) => literals
                    .resolve(case_id, site, reference)
                    .with_context(|| format!("SQL reference at observation {sequence}"))?,
            };
            ensure!(
                !inputs
                    .streams
                    .contains_key(&((scope, owner), sample.site.clone())),
                "duplicate or conflicting generated reference at observation {sequence}"
            );
            inputs.push((scope, owner), sequence, sample, offset)?;
        }
        let mut supplements = Vec::new();
        for (plan, reference) in ownership
            .into_iter()
            .flat_map(|p| p.generated_inputs.iter().map(move |r| (p, r)))
        {
            let owner = match (reference.case_request_seq, reference.source_task_id) {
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
            };
            let sample = evidence::recover(root, reference, owner.0).with_context(|| {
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
                !inputs.streams.keys().any(|((s, task), site)| *s == owner.0
                    && (owner.1.is_none() || *task == owner.1)
                    && site == &sample.site),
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

    fn insert_anchored(
        &mut self,
        owner: Owner,
        anchor: u64,
        seq: u64,
        sample: Sample,
        append: bool,
    ) -> Result<()> {
        sample.validate()?;
        let stream = self
            .streams
            .get_mut(&(owner, sample.site.clone()))
            .context("missing recorded stream for anchored input")?;
        let index = stream
            .queue
            .iter()
            .position(|(id, _, offset)| *id == anchor && offset.is_some())
            .context("anchor must be a recorded observation on the same owner and site")?;
        ensure!(
            stream.queue[index].1.input.format() == sample.input.format(),
            "generated input format differs from anchor"
        );
        if append {
            ensure!(
                stream
                    .queue
                    .iter()
                    .skip(index + 1)
                    .all(|(_, _, offset)| offset.is_none()),
                "tail anchor must be the last recorded observation"
            );
            stream.queue.push_back((seq, sample, None));
        } else {
            stream.queue.insert(index, (seq, sample, None));
        }
        self.pending += 1;
        Ok(())
    }

    fn supplement(
        &mut self,
        owner: Owner,
        seq: u64,
        sample: Sample,
        repeat: Option<std::num::NonZeroU8>,
    ) -> Result<()> {
        let count = repeat.map_or(1, std::num::NonZeroU8::get);
        ensure!(
            count == 1
                || matches!(
                    sample.input,
                    Input::UnixSeconds(_)
                        | Input::UnixMillis(_)
                        | Input::UnixMicros(_)
                        | Input::UnixSecondsF64(_)
                        | Input::Rfc3339(_)
                ),
            "only clock evidence can be repeated"
        );
        for _ in 1..count {
            self.push(owner, seq, sample.clone(), None)?;
        }
        self.push(owner, seq, sample, None)
    }

    pub(in crate::replay) fn push(
        &mut self,
        owner: Owner,
        sequence: u64,
        sample: Sample,
        received_offset_micros: Option<u64>,
    ) -> Result<()> {
        sample.validate()?;
        self.streams
            .entry((owner, sample.site.clone()))
            .or_default()
            .queue
            .push_back((sequence, sample, received_offset_micros));
        self.pending += 1;
        Ok(())
    }

    pub(super) fn bind(&mut self, scope: RequestScope, target: Uuid, source: Uuid) {
        self.bindings.insert((scope, target), source);
    }

    pub(in crate::replay) fn take(&mut self, request: Request) -> Result<Input> {
        let Request {
            version,
            generated_value: site,
            scope,
            task_id,
            format,
            candidate,
        } = request;
        ensure!(
            version == 1 && !task_id.is_nil(),
            "generated input requires version 1 and Target task ID"
        );
        validate_site(&site)?;
        let owner = self.bindings.get(&(scope, task_id)).copied();
        ensure!(
            scope != RequestScope::Process || owner.is_some(),
            "generated input {site}: unbound Target process task {task_id}; check named task path and BrzCtx"
        );
        let key = ((scope, owner), site);
        let stream = self.streams.get_mut(&key).with_context(|| {
            format!(
                "generated input {} ({format:?}) has no Source event for {scope:?}, task {owner:?}; check site, BrzCtx and Source instrumentation",
                key.1
            )
        })?;
        let queue = &mut stream.queue;
        let (seq, next, _) = queue.front().with_context(|| {
            format!(
                "extra generated input {} for {scope:?}, task {owner:?}",
                key.1
            )
        })?;
        ensure!(
            next.input.format() == format,
            "generated input {} for {scope:?}, task {owner:?} at observation {seq}: expected {:?}, got {format:?}",
            key.1,
            next.input.format()
        );
        next.validate_candidate(candidate.as_deref()).map_err(|error| {
            anyhow::anyhow!("generated input {} for {scope:?}, task {owner:?} at observation {seq}: invalid Target candidate for {format:?}: {error}", key.1)
        })?;
        stream.last = Some(*seq);
        stream.consumed += 1;
        self.pending -= 1;
        Ok(queue.pop_front().expect("checked input").1.input)
    }

    // Snapshot only the failing owner's recent sites. Values never enter failure reports.
    pub(super) fn evidence(
        &self,
        context: traffic_model::observation::RequestObservation,
    ) -> Vec<SiteEvidence> {
        let scope = context.scope;
        let owner = self
            .source_owners
            .get(&(scope, context.task_id))
            .copied()
            .unwrap_or((scope, Some(context.task_id)));
        let mut sites: Vec<_> = self
            .streams
            .iter()
            .filter(|((key, _), _)| *key == owner)
            .map(|((_, site), stream)| SiteEvidence {
                site: site.clone(),
                consumed: stream.consumed,
                last_observation: stream.last,
                next_observation: stream.queue.front().map(|item| item.0),
                remaining: stream.queue.len(),
            })
            .collect();
        sites.sort_by_key(|s| (std::cmp::Reverse(s.last_observation), s.next_observation));
        sites.truncate(4);
        sites
    }

    // Older collectors started their own clock after capture began, so their
    // offsets are lower bounds. Only a strictly later receipt proves cleanup.
    pub(super) fn stop(&mut self, offset_micros: u64) {
        for stream in self.streams.values_mut() {
            let before = stream.queue.len();
            stream
                .queue
                .retain(|(_, _, received)| received.is_none_or(|at| at <= offset_micros));
            self.pending -= before - stream.queue.len();
        }
    }

    pub(super) fn verify(&self) -> Result<()> {
        if self.pending > 0 {
            let ((owner, site), seq, format) = self
                .streams
                .iter()
                .filter_map(|(key, q)| q.queue.front().map(|(s, v, _)| (key, s, v.input.format())))
                .min_by_key(|(_, seq, _)| *seq)
                .context("missing generated input queue")?;
            anyhow::bail!(
                "{} unconsumed generated inputs; first observation {seq}, {owner:?}, site {site}, format {format:?}; check Target branch and SDK call",
                self.pending
            );
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn request(scope: RequestScope, task_id: Uuid, format: Format) -> Request {
        Request {
            version: 1,
            generated_value: "jobs.sample".to_owned(),
            scope,
            task_id,
            format,
            candidate: (format == Format::Text).then(|| "candidate-value".into()),
        }
    }
    #[test]
    fn supplement_stays_with_its_scheduler_delivery() -> Result<()> {
        let mut inputs = Inputs::default();
        let scope = RequestScope::Process;
        let source = Uuid::new_v4();
        let target = Uuid::new_v4();
        let other = Uuid::new_v4();
        inputs.bind(scope, target, source);
        inputs.bind(scope, other, Uuid::new_v4());
        inputs.supplement(
            (scope, Some(source)),
            7,
            Sample {
                site: "jobs.sample".into(),
                input: Input::UnixMicros(42),
                constraint: None,
            },
            None,
        )?;
        assert!(
            inputs
                .take(request(scope, other, Format::UnixMicros))
                .is_err()
        );
        assert!(matches!(
            inputs.take(request(scope, target, Format::UnixMicros))?,
            Input::UnixMicros(42)
        ));
        inputs.verify()
    }
    #[test]
    fn anchored_draws_preserve_the_original_sample() -> Result<()> {
        let mut inputs = Inputs::default();
        let owner = (
            RequestScope::Case {
                case_id: Uuid::new_v4(),
            },
            None,
        );
        let sample = |input| Sample {
            site: "jobs.sample".into(),
            input,
            constraint: None,
        };
        inputs.push(owner, 20, sample(Input::UnixSeconds(3)), Some(45))?;
        assert!(
            inputs
                .insert_anchored(owner, 20, 10, sample(Input::Integer(1)), false)
                .is_err()
        );
        for i in 1..=2 {
            inputs.insert_anchored(owner, 20, i, sample(Input::UnixSeconds(i as i64)), false)?;
        }
        assert!(
            inputs
                .insert_anchored(owner, 1, 2, sample(Input::UnixSeconds(1)), false)
                .is_err()
        );
        inputs.push(owner, 30, sample(Input::UnixSeconds(4)), Some(60))?;
        assert!(
            inputs
                .insert_anchored(owner, 20, 31, sample(Input::UnixSeconds(5)), true)
                .is_err()
        );
        for i in 5..=6 {
            inputs.insert_anchored(
                owner,
                30,
                30 + i as u64,
                sample(Input::UnixSeconds(i)),
                true,
            )?;
        }
        let task = Uuid::new_v4();
        for i in 1..=6 {
            assert!(
                matches!(inputs.take(request(owner.0, task, Format::UnixSeconds))?, Input::UnixSeconds(n) if n == i)
            );
        }
        inputs.verify()
    }

    #[test]
    fn repeated_clock_evidence_has_an_exact_budget() -> Result<()> {
        let mut inputs = Inputs::default();
        let scope = RequestScope::Case {
            case_id: Uuid::new_v4(),
        };
        let task = Uuid::new_v4();
        let sample = |input| Sample {
            site: "jobs.sample".into(),
            input,
            constraint: None,
        };
        let twice = std::num::NonZeroU8::new(2);
        assert!(
            inputs
                .supplement((scope, None), 1, sample(Input::Integer(1)), twice)
                .is_err()
        );
        inputs.supplement((scope, None), 1, sample(Input::UnixSeconds(123)), twice)?;
        let read = || request(scope, task, Format::UnixSeconds);
        assert!(matches!(inputs.take(read())?, Input::UnixSeconds(123)));
        assert!(inputs.verify().is_err());
        assert!(matches!(inputs.take(read())?, Input::UnixSeconds(123)));
        inputs.verify()?;
        assert!(inputs.take(read()).is_err());
        Ok(())
    }

    #[test]
    fn stop_only_excludes_pending_inputs_strictly_after_cutoff() -> Result<()> {
        let mut inputs = Inputs::default();
        let scope = RequestScope::Process;
        let task = Uuid::new_v4();
        inputs.bind(scope, task, task);
        for (i, at) in [Some(8), Some(9), Some(10), Some(11), None]
            .into_iter()
            .enumerate()
        {
            inputs.push(
                (scope, Some(task)),
                i as u64 + 1,
                Sample {
                    site: "jobs.sample".into(),
                    input: Input::UnixMicros(100 + i as i64),
                    constraint: None,
                },
                at,
            )?;
        }
        let read = || request(scope, task, Format::UnixMicros);
        inputs.take(read())?;
        inputs.stop(10);
        assert_eq!(inputs.pending, 3);
        for value in [101, 102, 104] {
            assert!(inputs.verify().is_err());
            assert!(matches!(inputs.take(read())?, Input::UnixMicros(v) if v == value));
        }
        inputs.verify()?;
        assert!(inputs.take(read()).is_err());
        Ok(())
    }

    #[test]
    fn case_child_correction_is_private_to_its_delivery() -> Result<()> {
        let mut inputs = Inputs::default();
        let scope = RequestScope::Case {
            case_id: Uuid::new_v4(),
        };
        let source = Uuid::new_v4();
        let target = Uuid::new_v4();
        inputs.bindings.insert((scope, target), source);
        inputs.supplement(
            (scope, Some(source)),
            7,
            Sample {
                site: "jobs.sample".into(),
                input: Input::UnixMicros(123),
                constraint: None,
            },
            None,
        )?;
        assert!(
            inputs
                .take(request(scope, Uuid::new_v4(), Format::UnixMicros))
                .is_err()
        );
        assert!(matches!(
            inputs.take(request(scope, target, Format::UnixMicros))?,
            Input::UnixMicros(123)
        ));
        Ok(())
    }

    #[test]
    fn exact_scope_task_format_order_and_exhaustion() -> Result<()> {
        let mut inputs = Inputs::default();
        let proc = RequestScope::Process;
        let case = RequestScope::Case {
            case_id: Uuid::new_v4(),
        };
        let [source, target, other] = std::array::from_fn(|_| Uuid::new_v4());
        for (index, (owner, input)) in [
            ((proc, Some(source)), Input::UnixMicros(1234567890123456)),
            ((case, None), Input::Text("sensitive-test-value".into())),
            ((proc, Some(source)), Input::UnixMicros(987)),
        ]
        .into_iter()
        .enumerate()
        {
            inputs.push(
                owner,
                index as u64 + 1,
                Sample {
                    site: "jobs.sample".into(),
                    constraint: matches!(input, Input::Text(_)).then(|| {
                        traffic_model::observation::generated::Constraint::Regex {
                            pattern: "[a-z-]+".into(),
                        }
                    }),
                    input,
                },
                None,
            )?;
        }
        assert!(
            inputs
                .take(request(proc, target, Format::UnixMicros))
                .is_err()
        );
        inputs.bind(proc, target, source);
        inputs.bind(proc, other, other);
        assert!(
            inputs
                .take(request(proc, other, Format::UnixMicros))
                .is_err()
        );
        assert!(inputs.take(request(proc, target, Format::Integer)).is_err());
        assert!(inputs.verify().is_err());
        let context = traffic_model::observation::RequestObservation {
            scope: proc,
            task_id: source,
            operation_id: Uuid::new_v4(),
        };
        let sites = inputs.evidence(context);
        assert_eq!(sites[0].next_observation, Some(1));
        assert!(matches!(
            inputs.take(request(proc, target, Format::UnixMicros))?,
            Input::UnixMicros(1234567890123456)
        ));
        assert!(
            !inputs
                .verify()
                .unwrap_err()
                .to_string()
                .contains("sensitive-test-value")
        );
        assert!(
            inputs
                .take(request(
                    RequestScope::Case {
                        case_id: Uuid::new_v4()
                    },
                    target,
                    Format::Text
                ))
                .is_err()
        );
        let mut bad = request(case, target, Format::Text);
        bad.candidate = Some("not-permitted-1".into());
        let error = inputs.take(bad).err().unwrap().to_string();
        assert!(error.contains("observation 2") && error.contains("Source regex"));
        assert!(!error.contains("not-permitted-1") && !error.contains("sensitive-test-value"));
        assert!(matches!(
            inputs.take(request(case, target, Format::Text))?,
            Input::Text(_)
        ));
        assert!(matches!(
            inputs.take(request(proc, target, Format::UnixMicros))?,
            Input::UnixMicros(987)
        ));
        assert!(
            inputs
                .take(request(proc, target, Format::UnixMicros))
                .is_err()
        );
        let sites = inputs.evidence(context);
        assert_eq!(sites[0].consumed, 2);
        assert_eq!(sites[0].last_observation, Some(3));
        assert!(sites[0].next_observation.is_none());
        assert!(!serde_json::to_string(&sites)?.contains("1234567890123456"));
        inputs.verify()
    }
}
