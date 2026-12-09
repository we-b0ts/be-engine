//! Bind one complete Source Case per recorded API to the round's coverage.
use std::{collections::BTreeSet, path::Path};

use anyhow::Result;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use traffic_e2e::{
    policy_evidence,
    session::{self, ApiCase, DispatchWindow, RecordedApi},
};

use super::{WorkItem, Workflow};

#[derive(Debug, Deserialize, Serialize)]
pub(super) struct ApiCases {
    inventory: String,
    cases: Vec<ApiCase>,
}

impl ApiCases {
    pub(super) fn sequences(&self) -> impl Iterator<Item = u64> + '_ {
        self.cases
            .iter()
            .flat_map(|case| case.sequences.iter().copied())
    }
}

impl Workflow {
    pub fn has_api_cases(&self) -> bool {
        self.api_cases.is_some()
    }

    pub fn refresh_api_cases(
        &mut self,
        recording: &Path,
        inventory: &[RecordedApi],
        base: &str,
    ) -> Result<bool> {
        let labels: Vec<_> = inventory
            .iter()
            .map(|api| (&api.api, &api.group, api.first_seq))
            .collect();
        let stamp = policy_evidence::digest(&serde_json::to_vec(&labels)?);
        if self
            .api_cases
            .as_ref()
            .is_some_and(|saved| saved.inventory == stamp)
        {
            return Ok(false);
        }
        let cases = session::representative_api_cases(recording, inventory)?;
        let old = self.api_cases.replace(ApiCases {
            inventory: stamp,
            cases,
        });
        if let Some(window) = &mut self.window {
            window.reset_replayed_coverage();
        }
        if let Some(old) = old
            && let Some(window) = self.window.as_mut()
        {
            let active: BTreeSet<_> = self
                .api_cases
                .iter()
                .flat_map(ApiCases::sequences)
                .collect();
            let obsolete: BTreeSet<_> = old
                .sequences()
                .filter(|seq| {
                    !active.contains(seq) && !(window.from_seq..=window.through_seq).contains(seq)
                })
                .collect();
            if let Some(coverage) = &mut window.coverage {
                coverage.retire(&obsolete);
            }
            self.groups.retain_lookahead(|seq| !obsolete.contains(&seq));
        }
        self.enqueue_api_cases(base);
        Ok(true)
    }

    pub(super) fn prefer_window_api_cases(
        &mut self,
        recording: &Path,
        dispatch: &DispatchWindow,
    ) -> Result<()> {
        let Some(api_cases) = self.api_cases.as_mut() else {
            return Ok(());
        };
        let mut coverage = self
            .window
            .as_mut()
            .and_then(|window| window.coverage.as_mut());
        if let Some(coverage) = &mut coverage {
            coverage.index_confirmations();
        }
        let needed = api_cases
            .cases
            .iter()
            .filter(|case| {
                !case
                    .sequences
                    .iter()
                    .all(|seq| dispatch.matches.contains_key(seq))
                    && !coverage.as_deref().is_some_and(|coverage| {
                        case.sequences.iter().all(|&seq| coverage.acknowledged(seq))
                    })
            })
            .map(|case| case.api.as_str())
            .collect();
        let mut complete = session::complete_window_api_cases(recording, dispatch, &needed)?;
        for case in &mut api_cases.cases {
            if let Some((request, sequences)) = complete.remove(&case.api) {
                case.request_seq = request;
                case.sequences = sequences;
            }
        }
        Ok(())
    }

    pub(super) fn enqueue_api_cases(&mut self, base: &str) {
        let Some(cases) = &self.api_cases else { return };
        let Some(window) = &mut self.window else {
            return;
        };
        let bounds = window.from_seq..=window.through_seq;
        let Some(coverage) = &mut window.coverage else {
            return;
        };
        coverage.index_confirmations();
        for case in &cases.cases {
            coverage.require(&case.sequences);
            let sequences = case
                .sequences
                .iter()
                .copied()
                .filter(|&seq| {
                    // Existing window work keeps its ownership, including explicit corrections.
                    !bounds.contains(&seq)
                })
                .filter(|&seq| {
                    !coverage.acknowledged(seq)
                        && !self.groups.pending(&case.group, seq)
                        && !self
                            .groups
                            .ready_fixes()
                            .any(|fix| fix.group == case.group && fix.sequences.contains(&seq))
                        && !self.rule_plans.pending().any(|plan| {
                            plan.group() == case.group && plan.sequences().contains(&seq)
                        })
                })
                .collect::<BTreeSet<_>>();
            if !sequences.is_empty() {
                self.groups.reopen(
                    &case.group,
                    WorkItem {
                        scope: format!("api:{}", case.case_pattern),
                        sequences,
                        apis: Vec::new(),
                    },
                    base,
                );
            }
        }
    }

    pub(super) fn summarize_api_cases(&self, pending: &BTreeSet<u64>) -> Option<Value> {
        let cases = &self.api_cases.as_ref()?.cases;
        Some(json!({
            "total": cases.len(),
            "pending": cases.iter().filter(|case| !case.sequences.is_disjoint(pending)).count()
        }))
    }

    pub(super) fn api_case_details(&self, group: &Value) -> Option<Value> {
        let cases: Vec<_> = self
            .api_cases
            .as_ref()?
            .cases
            .iter()
            .filter(|case| group == &case.group)
            .map(|case| {
                json!({
                    "api": case.api,
                    "request_seq": case.request_seq,
                    "scope": format!("api:{}", case.case_pattern),
                    "sequence_count": case.sequences.len()
                })
            })
            .collect();
        (!cases.is_empty()).then(|| json!(cases))
    }
}
