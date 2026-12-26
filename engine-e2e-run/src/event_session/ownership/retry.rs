//! Authorize a recording-local retry from one current plan and at most one
//! frozen plan. Timelines and generated observation numbers stay independent.
use super::*;
use traffic_engine_evidence::session::{GeneratedProblem, generated_failure};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecordingCorrection {
    HttpExchange,
    MysqlLiteral,
    TaskParent,
    GeneratedInput,
}

type Owner = (Option<u64>, Option<Uuid>);

enum DrawFilter {
    Missing { site: String, owner: Owner },
    Dependency { sequence: u64, case: Option<u64> },
}

impl DrawFilter {
    fn includes(&self, r: &GeneratedEvidence) -> bool {
        match self {
            Self::Missing { site, .. } => r.site == *site,
            // An earlier inserted draw shifts later uses of this stream.
            Self::Dependency { sequence, case } => {
                r.evidence_seq == *sequence
                    || (r.before_observation.is_some()
                        && case.is_some_and(|c| {
                            r.case_request_seq == Some(c)
                                && c < r.evidence_seq
                                && r.evidence_seq < *sequence
                        }))
            }
        }
    }

    fn owner_matches(&self, owner: Owner) -> bool {
        match self {
            Self::Missing {
                owner: expected, ..
            } => owner == *expected,
            Self::Dependency { .. } => true,
        }
    }

    fn samples(&self, rows: Vec<GeneratedEvidence>) -> Result<Vec<Sample>> {
        let mut samples = rows
            .into_iter()
            .filter(|r| self.includes(r))
            .map(|mut r| {
                let owner = (r.case_request_seq.take(), r.source_task_id.take());
                let count = r.repeat.take().map_or(1, |n| n.get());
                Ok(Sample {
                    key: serde_json::to_vec(&r)?,
                    count,
                    owner,
                })
            })
            .collect::<Result<Vec<_>>>()?;
        samples.sort_unstable();
        Ok(samples)
    }

    fn permits(&self, saved: Vec<Sample>, next: Vec<Sample>) -> bool {
        if !next
            .iter()
            .any(|s| self.owner_matches(s.owner) && saved.binary_search(s).is_err())
        {
            return false;
        }
        // Rebinding to the failing owner is allowed. Replacing a sample or
        // reducing the original occurrence count is never a new draw.
        let mut remaining = next.iter();
        saved
            .iter()
            .all(|s| remaining.any(|n| n.key == s.key && n.count >= s.count))
    }
}

#[derive(PartialEq, Eq, PartialOrd, Ord)]
struct Sample {
    key: Vec<u8>,
    count: u8,
    owner: Owner,
}

pub fn recording_correction(
    target: &Path,
    report: &Path,
    recording: &str,
    seq: u64,
    case_request: Option<u64>,
    failure: Option<&serde_json::Value>,
) -> Result<Option<RecordingCorrection>> {
    use RecordingCorrection::*;
    let filter = if failure.is_some_and(|doc| doc.get("generated_context").is_some()) {
        let Some(context) = generated_failure(failure) else {
            return Ok(None);
        };
        if !matches!(
            context.kind,
            GeneratedProblem::MissingSite | GeneratedProblem::ExtraDraw
        ) {
            return Ok(None);
        }
        let site = context.focus;
        let owner = match site.scope {
            RequestScope::Case { .. } => {
                let Some(case) = site.case_request_seq.or(case_request) else {
                    return Ok(None);
                };
                (Some(case), site.source_task_id)
            }
            RequestScope::Process if site.source_task_id.is_some() => (None, site.source_task_id),
            RequestScope::Process => return Ok(None),
        };
        DrawFilter::Missing {
            site: site.site,
            owner,
        }
    } else {
        DrawFilter::Dependency {
            sequence: seq,
            case: case_request,
        }
    };

    let current = prepare(target, recording)?;
    let direct = matches!(filter, DrawFilter::Dependency { .. });
    let http = current
        .missing_http_exchanges
        .iter()
        .find(|r| direct && r.before_request_seq == seq);
    let mysql = direct
        && current
            .mysql_binary_literals
            .iter()
            .any(|r| r.request_seq == seq);
    let parent = current
        .task_parents
        .iter()
        .find(|r| direct && r.evidence_seq == seq);
    let next = filter.samples(current.generated_inputs)?;
    if http.is_none() && !mysql && parent.is_none() && next.is_empty() {
        return Ok(None);
    }
    let frozen = match File::open(report.with_file_name(FROZEN_FILE)) {
        Ok(file) => {
            let plan: OwnershipOverrides = serde_json::from_reader(std::io::BufReader::new(file))?;
            ensure!(plan.recording_id == recording, "recording changed");
            Some(plan)
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => None,
        Err(err) => return Err(err.into()),
    };
    if let Some(gap) = http {
        gap.check()?;
        if frozen.as_ref().is_none_or(|p| {
            !p.missing_http_exchanges
                .iter()
                .any(|r| r.before_request_seq == seq)
        }) {
            return Ok(Some(HttpExchange));
        }
    }
    if mysql
        && frozen
            .as_ref()
            .is_none_or(|p| !p.restored_mysql.contains_key(&seq))
    {
        return Ok(Some(MysqlLiteral));
    }
    if let Some(row) = parent
        && frozen.as_ref().is_none_or(|p| {
            !p.inherited_tasks
                .iter()
                .any(|r| r.task_id == row.source_task_id)
        })
    {
        return Ok(Some(TaskParent));
    }
    let saved = filter.samples(frozen.map(|p| p.generated_inputs).unwrap_or_default())?;
    Ok(filter.permits(saved, next).then_some(GeneratedInput))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::fs;
    const PLAN: &str = r#"version: 1
recordings:
  "42":
    generated_inputs:
      - case_request_seq: 1
        evidence_seq: 2
        site: test.day
        source: {kind: literal, input: {format: unix_seconds, value: 3}}
"#;

    fn problem(case: u64) -> serde_json::Value {
        json!({"reason":"The text can change.","generated_context":{
            "kind":"extra_draw","total_pending":1,"target_task_id":Uuid::new_v4(),"target_format":"unix_seconds",
            "focus":{"site":"test.day","case_request_seq":case,"scope":{"kind":"case","case_id":Uuid::new_v4()},
                "consumed":1,"remaining":0,"last_observation":301}
        }})
    }

    #[test]
    fn only_an_addition_for_the_missing_owner_site_and_recording_allows_retry() -> Result<()> {
        let root = tempfile::tempdir()?;
        let path = root.path().join(PATH);
        fs::create_dir_all(path.parent().unwrap())?;
        let report = root.path().join("report.json");
        fs::write(&path, PLAN)?;
        let check =
            |id: &str, case: Option<u64>, seq, doc: Option<&serde_json::Value>| -> Result<bool> {
                Ok(
                    recording_correction(root.path(), &report, id, seq, case, doc)?
                        == Some(RecordingCorrection::GeneratedInput),
                )
            };
        assert!(check("42", None, 2, None)?);
        assert!(!check("42", None, 3, None)?);
        let extra = problem(1);
        let granted = |doc: &serde_json::Value| check("42", None, 9, Some(doc));
        assert!(granted(&extra)?);
        assert!(!granted(&problem(5))?);
        assert!(!check("43", None, 9, Some(&extra))?);
        let mut missing = extra.clone();
        missing["generated_context"]["kind"] = json!("missing_site");
        assert!(granted(&missing)?);
        for kind in [
            "unbound_task",
            "unconsumed",
            "invalid_candidate",
            "wrong_format",
            "delivery_failed",
            "invalid",
        ] {
            let mut other = extra.clone();
            other["generated_context"]["kind"] = json!(kind);
            assert!(!check("42", Some(1), 2, Some(&other))?);
        }
        let mut other = extra.clone();
        other["generated_context"]["focus"]["site"] = json!("other");
        assert!(!granted(&other)?);
        assert!(!granted(
            &json!({"reason":"extra generated input test.day for Process, task None"})
        )?);
        let rows = prepare(root.path(), "42")?.generated_inputs;
        fs::write(
            report.with_file_name(FROZEN_FILE),
            serde_json::to_vec(&json!({
                "recording_id":"42","recording_epoch":Uuid::nil(),"dependencies":{},"generated_inputs":rows
            }))?,
        )?;
        assert!(!granted(&extra)?);
        let anchored = PLAN.replace(
            "site: test.day",
            "site: test.day\n        before_observation: 100",
        );
        fs::write(&path, anchored)?;
        assert!(check("42", Some(1), 3, None)?);
        assert!(!check("42", Some(9), 3, None)?);
        assert!(!check("42", None, 3, None)?);
        assert!(!check("42", Some(1), 1, None)?);
        let repeated = PLAN.replace("site: test.day", "site: test.day\n        repeat: 2");
        fs::write(&path, repeated.replace("unix_seconds", "integer"))?;
        assert!(!granted(&extra)?);
        fs::write(&path, &repeated)?;
        assert!(granted(&extra)?);
        assert!(!granted(&problem(2))?);
        let task = Uuid::new_v4();
        let rebound = PLAN.replace("case_request_seq: 1", &format!("source_task_id: {task}"));
        fs::write(&path, &rebound)?;
        assert!(!granted(&extra)?);
        let mut worker = extra.clone();
        worker["generated_context"]["focus"] = json!({"site":"test.day","source_task_id":task,
            "scope":{"kind":"process"},"consumed":1,"remaining":0});
        assert!(granted(&worker)?);
        let mut wrong = worker.clone();
        wrong["generated_context"]["focus"]["source_task_id"] = json!(Uuid::new_v4());
        assert!(!granted(&wrong)?);
        for modified in [
            rebound.replace("value: 3", "value: 4"),
            rebound.replace("evidence_seq: 2", "evidence_seq: 3"),
        ] {
            fs::write(&path, modified)?;
            assert!(!granted(&worker)?);
        }
        Ok(())
    }
}
