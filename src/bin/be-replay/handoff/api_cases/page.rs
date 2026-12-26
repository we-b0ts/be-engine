//! Project only the Case rows the current implementer is about to read.
use super::{ApiCase, Workflow};
use anyhow::{Context, Result, ensure};
use serde::Serialize;
use serde_json::{Value, json};
use traffic_e2e::{policy_evidence, session::CaseAssignment};

#[cfg(test)]
mod tests;

const CASES: usize = 32;
const FINDINGS: usize = 256;
const STALE: &str = "Case cursor does not match this assignment; refresh the task";

#[derive(Serialize)]
pub(crate) struct CaseQuery<'a> {
    pub recording: &'a str,
    pub run_key: &'a str,
    pub attempt: Option<&'a str>,
    pub assignment: &'a str,
}

enum Case<'a> {
    Assigned(&'a CaseAssignment),
    Representative(&'a ApiCase),
}

impl Case<'_> {
    fn request_seq(&self) -> u64 {
        match self {
            Self::Assigned(case) => case.request_seq,
            Self::Representative(case) => case.request_seq,
        }
    }
}

#[derive(Serialize)]
#[serde(untagged)]
enum CaseRow<'a> {
    Assigned {
        api: &'a str,
        request_seq: u64,
        scope: &'a str,
        findings: Vec<u64>,
        #[serde(skip_serializing_if = "Option::is_none")]
        finding_offset: Option<usize>,
        #[serde(skip_serializing_if = "Option::is_none")]
        finding_count: Option<usize>,
    },
    Representative {
        api: &'a str,
        request_seq: u64,
        scope: String,
        sequence_count: usize,
    },
}

#[derive(Default)]
struct Offset {
    case: usize,
    finding: usize,
}

impl Offset {
    fn parse(cursor: &str, identity: &str) -> Result<Self> {
        let (scope, position) = cursor.split_once('.').context(STALE)?;
        ensure!(scope == identity, "{STALE}");
        let (case, finding) = position.split_once('.').context(STALE)?;
        let offset = Self {
            case: case.parse().context(STALE)?,
            finding: finding.parse().context(STALE)?,
        };
        ensure!(offset.case != 0 || offset.finding != 0, "{STALE}");
        Ok(offset)
    }
}

impl Workflow {
    pub(in crate::handoff) fn attach_api_cases(
        &self,
        task: &mut Value,
        group: &str,
        query: &CaseQuery<'_>,
        cursor: Option<&str>,
    ) -> Result<()> {
        let (cases, inventory): (Vec<_>, _) = if let Some(cases) = self
            .window
            .as_ref()
            .and_then(|w| w.case_assignments.as_ref())
        {
            let pending = self.pending_confirmation();
            let rows = cases
                .iter()
                .filter(|case| {
                    case.group == group
                        && pending
                            .as_ref()
                            .is_some_and(|p| p.contains(&case.request_seq))
                })
                .map(Case::Assigned)
                .collect();
            (rows, self.case_index_fingerprint())
        } else if let Some(batch) = &self.api_cases {
            let rows = batch
                .cases
                .iter()
                .filter(|case| case.group == group)
                .map(Case::Representative)
                .collect();
            (rows, Some(batch.inventory.as_str()))
        } else {
            (Vec::new(), None)
        };
        attach(task, query, cursor, inventory, &cases)
    }
}

fn attach(
    task: &mut Value,
    query: &CaseQuery<'_>,
    cursor: Option<&str>,
    inventory: Option<&str>,
    cases: &[Case<'_>],
) -> Result<()> {
    // The immutable Case index already binds all its findings. Only pending
    // membership can change independently while the same task stays active.
    let identity = || -> Result<_> {
        let requests = cases.iter().map(Case::request_seq).collect::<Vec<_>>();
        Ok(policy_evidence::digest(&serde_json::to_vec(&(
            "task-cases/v1",
            query,
            inventory,
            requests,
        ))?))
    };
    let mut scope = None;
    let mut offset = if let Some(cursor) = cursor {
        let key = identity()?;
        let offset = Offset::parse(cursor, &key)?;
        ensure!(offset.case < cases.len(), "{STALE}");
        scope = Some(key);
        offset
    } else {
        Offset::default()
    };
    let mut rows = Vec::new();
    let mut remaining = FINDINGS;
    while rows.len() < CASES && remaining > 0 {
        let Some(case) = cases.get(offset.case) else {
            break;
        };
        match case {
            Case::Assigned(case) => {
                let total = case.findings.len();
                ensure!(offset.finding == 0 || offset.finding < total, "{STALE}");
                let findings = case
                    .findings
                    .iter()
                    .skip(offset.finding)
                    .take(remaining)
                    .copied()
                    .collect::<Vec<_>>();
                let count = findings.len();
                let partial = count < total;
                rows.push(CaseRow::Assigned {
                    api: &case.api,
                    request_seq: case.request_seq,
                    scope: &case.scope,
                    findings,
                    finding_offset: partial.then_some(offset.finding),
                    finding_count: partial.then_some(total),
                });
                remaining -= count;
                offset.finding += count;
                if offset.finding < total {
                    break;
                }
            }
            Case::Representative(case) => {
                ensure!(offset.finding == 0, "{STALE}");
                rows.push(CaseRow::Representative {
                    api: &case.api,
                    request_seq: case.request_seq,
                    scope: format!("api:{}", case.case_pattern),
                    sequence_count: case.sequences.len(),
                });
            }
        }
        offset.case += 1;
        offset.finding = 0;
    }
    if offset.case < cases.len() {
        let scope = match scope {
            Some(key) => key,
            None => identity()?,
        };
        task["next_cases"] = json!([
            "task",
            query.assignment,
            "--recording-run-id",
            query.recording,
            "--case-cursor",
            format!("{scope}.{}.{}", offset.case, offset.finding)
        ]);
    }
    if !rows.is_empty() {
        task["api_case_count"] = json!(cases.len());
        task["api_cases"] = serde_json::to_value(&rows)?;
    }
    Ok(())
}
