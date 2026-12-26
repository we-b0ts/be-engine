//! Consume non-deterministic inputs once in recording order within each owner/site.
mod delivery;
mod diagnosis;
pub(super) use diagnosis::Rejected;
mod load;
mod references;
use anyhow::{Context, Result, ensure};
use serde::Deserialize;
use std::{
    collections::{HashMap, VecDeque},
    path::Path,
    sync::Arc,
};
use traffic_model::observation::generated::diagnosis::Problem;
pub(super) use traffic_model::observation::generated::diagnosis::Site as SiteEvidence;
use traffic_model::observation::{
    RequestScope,
    generated::{Format, Input, Sample, validate_site},
};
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
/// Sidecar observation numbers and frozen traffic evidence numbers never
/// share a namespace, even for recordings without receipt timestamps.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Origin {
    Observation(u64),
    Evidence(u64),
}

impl std::fmt::Display for Origin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Observation(n) => write!(f, "observation {n}"),
            Self::Evidence(n) => write!(f, "evidence seq {n}"),
        }
    }
}

#[derive(Default)]
struct Stream {
    queue: VecDeque<(Origin, Sample, Option<u64>)>,
    last: Option<Origin>,
    consumed: usize,
    last_use: usize,
}

#[derive(Default)]
pub(in crate::replay) struct Inputs {
    streams: HashMap<Owner, HashMap<String, Stream>>,
    epoch: Option<Uuid>,
    draws: usize,
    deliveries: Arc<delivery::Receipts>,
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
            .get_mut(&owner)
            .and_then(|sites| sites.get_mut(&sample.site))
            .context("missing recorded stream for anchored input")?;
        let index = stream
            .queue
            .iter()
            .position(|(id, _, _)| *id == Origin::Observation(anchor))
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
                    .all(|(origin, _, _)| matches!(origin, Origin::Evidence(_))),
                "tail anchor must be the last recorded observation"
            );
            stream
                .queue
                .push_back((Origin::Evidence(seq), sample, None));
        } else {
            stream
                .queue
                .insert(index, (Origin::Evidence(seq), sample, None));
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
        sample.validate()?;
        let queue = &mut self
            .streams
            .entry(owner)
            .or_default()
            .entry(sample.site.clone())
            .or_default()
            .queue;
        for _ in 1..count {
            queue.push_back((Origin::Evidence(seq), sample.clone(), None));
        }
        queue.push_back((Origin::Evidence(seq), sample, None));
        self.pending += usize::from(count);
        Ok(())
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
            .entry(owner)
            .or_default()
            .entry(sample.site.clone())
            .or_default()
            .queue
            .push_back((
                Origin::Observation(sequence),
                sample,
                received_offset_micros,
            ));
        self.pending += 1;
        Ok(())
    }

    pub(super) fn bind(&mut self, scope: RequestScope, target: Uuid, source: Uuid) {
        self.bindings.insert((scope, target), source);
    }

    #[cfg(test)]
    fn take(&mut self, request: Request) -> Result<Input> {
        self.claim(&request)
    }

    fn claim(&mut self, request: &Request) -> Result<Input> {
        let Request {
            version,
            generated_value: site,
            scope,
            task_id,
            format,
            candidate,
        } = request;
        ensure!(
            *version == 1 && !task_id.is_nil(),
            "generated input requires version 1 and Target task ID"
        );
        validate_site(site)?;
        let task = self.bindings.get(&(*scope, *task_id)).copied();
        let owner = (*scope, task);
        if *scope == RequestScope::Process && task.is_none() {
            return Err(self.rejected(
                request,
                Problem::UnboundTask,
                format!("generated input {site}: unbound Target process task {task_id}"),
            ));
        }
        let Some(stream) = self
            .streams
            .get_mut(&owner)
            .and_then(|sites| sites.get_mut(site))
        else {
            return Err(self.rejected(request, Problem::MissingSite,
                format!("generated input {site} ({format:?}) has no Source event for {scope:?}, task {task:?}")));
        };
        let Some((origin, next, _)) = stream.queue.front() else {
            return Err(self.rejected(
                request,
                Problem::ExtraDraw,
                format!("extra generated input {site} for {scope:?}, task {task:?}"),
            ));
        };
        if next.input.format() != *format {
            let reason = format!(
                "generated input {site} at {origin}: expected {:?}, got {format:?}",
                next.input.format()
            );
            return Err(self.rejected(request, Problem::WrongFormat, reason));
        }
        if let Err(error) = next.validate_candidate(candidate.as_deref()) {
            let reason = format!(
                "generated input {site} at {origin}: invalid Target candidate for {format:?}: {error}"
            );
            return Err(self.rejected(request, Problem::InvalidCandidate, reason));
        }
        self.draws += 1;
        stream.last_use = self.draws;
        stream.last = Some(*origin);
        stream.consumed += 1;
        self.pending -= 1;
        Ok(stream.queue.pop_front().expect("checked input").1.input)
    }

    // Older collectors started their own clock after capture began, so their
    // offsets are lower bounds. Only a strictly later receipt proves cleanup.
    pub(super) fn stop(&mut self, offset_micros: u64) {
        for stream in self
            .streams
            .values_mut()
            .flat_map(|sites| sites.values_mut())
        {
            let before = stream.queue.len();
            stream
                .queue
                .retain(|(_, _, received)| received.is_none_or(|at| at <= offset_micros));
            self.pending -= before - stream.queue.len();
        }
    }

    pub(super) fn verify(&self) -> Result<()> {
        self.deliveries.verify()?;
        if self.pending > 0 {
            return Err(self.unconsumed());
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
