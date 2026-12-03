//! Review observed inference strategies and publish reusable approvals.

use std::{
    collections::BTreeSet,
    fs::{self, OpenOptions},
    io::{self, Read},
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
};

mod ledger;
use ledger::Ledger;

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use traffic_e2e::{
    E2eEventSessionResult,
    config::edit,
    policy_evidence,
    replay::report::writer::{policy_inference_path, policy_inference_preview_path},
};

use crate::handoff::{PolicyDisposition, PolicyFinding, PolicyOwner};

pub(crate) use traffic_e2e::execution_identity::REVIEWED_POLICY_PATH;

const MAX_EVIDENCE_BYTES: u64 = 16 * 1024 * 1024;
const MAX_LEDGER_BYTES: u64 = 64 * 1024 * 1024;
const MAX_EVIDENCE_ENTRIES: usize = 2048;
const MAX_LEDGER_ENTRIES: usize = 16_384;
const MAX_LABEL_BYTES: usize = 512;

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Strategy {
    rule: String,
    pointer: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    format: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    codec: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    location: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    review_position: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    member: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    patterns: Option<IdentityPatterns>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    example: Option<StrategyExample>,
}

type StrategyKey<'a> = (&'a str, &'a str, [Option<&'a str>; 5]);

impl Strategy {
    fn key(&self) -> StrategyKey<'_> {
        (
            &self.rule,
            &self.pointer,
            [
                self.format.as_deref(),
                self.codec.as_deref(),
                self.location.as_deref(),
                self.review_position.as_deref(),
                self.member.as_deref(),
            ],
        )
    }

    fn is_document_field(&self) -> bool {
        self.codec.as_ref().is_some_and(|codec| !codec.is_empty()) && !self.pointer.is_empty()
    }

    fn review_key(&self) -> StrategyKey<'_> {
        let (rule, pointer, [format, codec, mut location, position, member]) = self.key();
        if self.is_document_field() || position.is_some() {
            location = None;
        }
        (rule, pointer, [format, codec, location, position, member])
    }

    fn review_id(&self) -> Result<String> {
        Ok(policy_evidence::digest(&serde_json::to_vec(&(
            "traffic-policy-review-strategy/v1",
            self.review_key(),
        ))?))
    }

    fn is_identity(&self) -> bool {
        matches!(self.rule.as_str(), "builtin.identity" | "builtin.cache_key")
    }

    fn requires_review(&self) -> bool {
        match self.rule.as_str() {
            // Older attempts published the fixed signing date as an inference.
            "builtin.http.x-amz-date" => false,
            "builtin.time" => !matches!(
                self.format.as_deref(),
                Some(
                    "unix_seconds"
                        | "UnixSeconds"
                        | "unix_milliseconds"
                        | "UnixMilliseconds"
                        | "unix_microseconds"
                        | "UnixMicroseconds"
                        | "unix_nanoseconds"
                        | "UnixNanoseconds"
                        | "rfc3339"
                        | "Rfc3339"
                        | "amz_date"
                        | "AmzDate"
                        | "iso8601_naive"
                        | "Iso8601Naive"
                        | "sql_datetime"
                        | "SqlDatetime"
                        | "calendar_date"
                        | "CalendarDate"
                )
            ),
            _ => true,
        }
    }

    fn valid(&self) -> bool {
        self.rule.starts_with("builtin.")
            && self
                .patterns
                .as_ref()
                .is_none_or(|patterns| self.is_identity() && patterns.is_bounded())
            && self
                .example
                .as_ref()
                .is_none_or(StrategyExample::is_bounded)
            && self.review_position.as_deref().is_none_or(|position| {
                self.pointer.is_empty() && ledger::redis_position(position).is_some()
            })
            && [
                Some(self.rule.as_str()),
                Some(self.pointer.as_str()),
                self.format.as_deref(),
                self.codec.as_deref(),
                self.location.as_deref(),
                self.member.as_deref(),
            ]
            .into_iter()
            .flatten()
            .all(valid_label)
    }
}

fn valid_label(label: &str) -> bool {
    label.len() <= MAX_LABEL_BYTES && !label.chars().any(char::is_control)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StrategyExample {
    source: String,
    target: String,
}

impl StrategyExample {
    fn is_bounded(&self) -> bool {
        valid_label(&self.source) && valid_label(&self.target)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
enum IdentityPatterns {
    One(String),
    Many(Vec<String>),
}

impl IdentityPatterns {
    fn is_bounded(&self) -> bool {
        let patterns = match self {
            Self::One(pattern) => std::slice::from_ref(pattern),
            Self::Many(patterns) => patterns,
        };
        (1..=16).contains(&patterns.len())
            && patterns
                .iter()
                .all(|pattern| (1..=2048).contains(&pattern.len()))
    }

    fn validate(&self) -> Result<()> {
        serde_json::from_value::<traffic_e2e::policy::GlobalField>(serde_json::json!({
            "kind": "identity",
            "patterns": self,
        }))
        .context("invalid reviewed ID patterns")?;
        Ok(())
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Observation {
    rule: String,
    pointer: String,
    format: Option<String>,
    codec: Option<String>,
    location: Option<String>,
    review_position: Option<String>,
    member: Option<String>,
    sequence: Option<u64>,
}

impl Observation {
    fn with_index(self, index: usize) -> PendingObservation {
        PendingObservation {
            index,
            sequence: self.sequence,
            strategy: Strategy {
                rule: self.rule,
                pointer: self.pointer,
                format: self.format,
                codec: self.codec,
                location: self.location,
                review_position: self.review_position,
                member: self.member,
                patterns: None,
                example: None,
            },
        }
    }
}

#[derive(Serialize)]
struct PendingObservation {
    /// Zero-based index in the inference evidence's entries.
    index: usize,
    // The representative sequence binds review evidence. The ledger only
    // retains the strategy because it can recur at other sequences.
    sequence: Option<u64>,
    strategy: Strategy,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Trace {
    entries: Vec<Observation>,
    truncated: bool,
}

pub(crate) struct PendingReview {
    evidence: String,
    inference_file: PathBuf,
    pending: Vec<PendingObservation>,
    truncated: bool,
    ledger: Ledger,
    original: Option<Vec<u8>>,
}

impl PendingReview {
    pub(crate) fn load(
        root: &Path,
        attempt: &E2eEventSessionResult,
        live: bool,
        decided: impl Fn(&str) -> bool,
    ) -> Result<Option<Self>> {
        let Some((inference_file, trace)) = load_trace(root, attempt, live, true)? else {
            return Ok(None);
        };
        let (ledger, original) = Ledger::load(root)?;
        let mut known: BTreeSet<_> = ledger.strategies.iter().map(Strategy::review_key).collect();
        let mut pending = Vec::new();
        for entry in &trace.entries {
            if entry.strategy.requires_review()
                && known.insert(entry.strategy.review_key())
                && !decided(&entry.strategy.review_id()?)
            {
                pending.push(entry);
            }
        }
        if pending.is_empty() {
            return Ok(None);
        }
        let evidence = policy_evidence::digest(&serde_json::to_vec(&(
            "traffic-policy-review/v2",
            &attempt.attempt_id,
            &pending,
            trace.truncated,
        ))?);
        let indices: BTreeSet<_> = pending.into_iter().map(|entry| entry.index).collect();
        Ok(Some(Self {
            evidence,
            inference_file,
            pending: trace
                .entries
                .into_iter()
                .filter(|entry| indices.contains(&entry.index))
                .collect(),
            truncated: trace.truncated,
            ledger,
            original,
        }))
    }

    #[cfg(test)]
    fn load_unreviewed(
        root: &Path,
        attempt: &E2eEventSessionResult,
        live: bool,
    ) -> Result<Option<Self>> {
        Self::load(root, attempt, live, |_| false)
    }
}

pub(crate) struct ReviewTrace {
    entries: Vec<PendingObservation>,
    pub(crate) truncated: bool,
}

impl ReviewTrace {
    pub(crate) fn finalized(root: &Path, attempt: &E2eEventSessionResult) -> Result<Option<Self>> {
        Ok(load_trace(root, attempt, false, false)?.map(|(_, trace)| trace))
    }

    pub(crate) fn observations(&self) -> Result<std::collections::BTreeMap<String, Option<u64>>> {
        let mut observations = std::collections::BTreeMap::new();
        for entry in &self.entries {
            if entry.strategy.requires_review() {
                observations
                    .entry(entry.strategy.review_id()?)
                    .or_insert(entry.sequence);
            }
        }
        Ok(observations)
    }
}

fn load_trace(
    root: &Path,
    attempt: &E2eEventSessionResult,
    live: bool,
    allow_preview: bool,
) -> Result<Option<(PathBuf, ReviewTrace)>> {
    let preview = policy_inference_preview_path(&attempt.report);
    let selected = if live {
        read_inference(root, attempt, &preview)?.map(|raw| (preview, raw))
    } else {
        let finalized = policy_inference_path(&attempt.report);
        match read_inference(root, attempt, &finalized)? {
            Some(raw) => Some((finalized, raw)),
            // Failed Replay can publish a preview even if report
            // finalization fails during cleanup.
            None if allow_preview && !attempt.passed => {
                read_inference(root, attempt, &preview)?.map(|raw| (preview, raw))
            }
            None => None,
        }
    };
    let Some((inference_file, raw)) = selected else {
        return Ok(None);
    };
    let trace: Trace = serde_json::from_slice(&raw).with_context(|| {
        format!(
            "parse policy inference evidence {}",
            inference_file.display()
        )
    })?;
    ensure!(
        trace.entries.len() <= MAX_EVIDENCE_ENTRIES,
        "too many policy inference strategies in {}",
        inference_file.display()
    );
    let entries: Vec<_> = trace
        .entries
        .into_iter()
        .enumerate()
        .map(|(index, observation)| observation.with_index(index))
        .collect();
    let mut unique = BTreeSet::new();
    ensure!(
        entries
            .iter()
            .all(|entry| entry.strategy.valid() && unique.insert(entry.strategy.key())),
        "invalid policy inference strategies in {}",
        inference_file.display()
    );
    Ok(Some((
        inference_file,
        ReviewTrace {
            entries,
            truncated: trace.truncated,
        },
    )))
}

impl PendingReview {
    pub(crate) fn evidence(&self) -> &str {
        &self.evidence
    }

    pub(crate) fn inference_file(&self) -> &Path {
        &self.inference_file
    }

    pub(crate) fn count(&self) -> usize {
        self.pending.len()
    }

    pub(crate) fn indices(&self) -> Vec<usize> {
        self.pending.iter().map(|entry| entry.index).collect()
    }

    pub(crate) fn truncated(&self) -> bool {
        self.truncated
    }

    pub(crate) fn prepare(mut self, submission: &ReviewSubmission) -> Result<PreparedReview> {
        ensure!(
            submission.evidence == self.evidence,
            "policy review evidence changed; inspect the current task"
        );
        let pending = self
            .pending
            .iter()
            .map(|entry| entry.index)
            .collect::<BTreeSet<_>>();
        let mut decided = BTreeSet::new();
        let mut findings = Vec::new();
        for decision in &submission.findings {
            ensure!(
                !matches!(decision.disposition, PolicyDisposition::Approved { .. }),
                "submit approved strategies in approved"
            );
            ensure!(
                decided.insert(decision.index),
                "each pending strategy needs exactly one review decision"
            );
            let entry = self
                .pending
                .binary_search_by_key(&decision.index, |entry| entry.index)
                .ok()
                .map(|offset| &self.pending[offset])
                .context("finding must refer to a pending strategy index")?;
            let sequence = entry
                .sequence
                .context("finding requires a Source sample sequence")?;
            ensure!(
                (1..=2048).contains(&decision.evidence.trim().len())
                    && !decision.evidence.chars().any(char::is_control),
                "finding requires short, single-line evidence explaining the cause"
            );
            findings.push(PolicyFinding::new(
                entry.strategy.review_id()?,
                sequence,
                serde_json::to_value(&entry.strategy)?,
                decision.evidence.clone(),
                decision.disposition.clone(),
            )?);
        }
        for entry in &submission.approved {
            ensure!(
                decided.insert(entry.index),
                "each pending strategy needs exactly one review decision"
            );
        }
        ensure!(
            decided == pending,
            "submit one review decision for each pending strategy"
        );

        for approval in &submission.approved {
            let index = self
                .pending
                .binary_search_by_key(&approval.index, |entry| entry.index)
                .expect("review decision was matched to a pending index");
            let entry = &mut self.pending[index];
            let strategy = &mut entry.strategy;
            findings.push(PolicyFinding::new(
                strategy.review_id()?,
                entry
                    .sequence
                    .context("approval requires a Source sample sequence")?,
                serde_json::to_value(&*strategy)?,
                format!(
                    "Check the analyst's approval against the Source and Target evidence in {}.",
                    self.evidence
                ),
                PolicyDisposition::Approved {
                    owner: approval.owner.clone(),
                },
            )?);
            if let Some(patterns) = &approval.patterns {
                ensure!(
                    strategy.is_identity(),
                    "only an ID strategy can have reviewed patterns"
                );
                patterns.validate()?;
            }
            ensure!(
                approval
                    .example
                    .as_ref()
                    .is_none_or(StrategyExample::is_bounded),
                "review examples must be short, single-line values"
            );
            strategy.patterns = approval.patterns.clone();
            strategy.example = approval.example.clone();
        }
        let approved: BTreeSet<_> = submission
            .approved
            .iter()
            .map(|entry| entry.index)
            .collect();
        let changed = !approved.is_empty();
        self.ledger.strategies.extend(
            self.pending
                .into_iter()
                .filter(|entry| approved.contains(&entry.index))
                .map(|entry| entry.strategy),
        );
        ensure!(
            self.ledger.strategies.len() <= MAX_LEDGER_ENTRIES,
            "reviewed policy ledger exceeds its strategy limit"
        );
        let yaml = changed.then(|| self.ledger.into_yaml()).transpose()?;
        ensure!(
            yaml.as_ref()
                .is_none_or(|yaml| yaml.len() as u64 <= MAX_LEDGER_BYTES),
            "reviewed policy ledger exceeds its byte limit"
        );
        Ok(PreparedReview {
            original: self.original,
            yaml,
            findings,
        })
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ReviewSubmission {
    pub(crate) evidence: String,
    #[serde(default)]
    pub(crate) findings: Vec<FindingDecision>,
    pub(crate) approved: Vec<Approval>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct FindingDecision {
    index: usize,
    evidence: String,
    disposition: PolicyDisposition,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Approval {
    pub(crate) index: usize,
    #[serde(default)]
    owner: Option<PolicyOwner>,
    #[serde(default)]
    patterns: Option<IdentityPatterns>,
    #[serde(default)]
    example: Option<StrategyExample>,
}

impl Approval {
    #[cfg(test)]
    pub(super) fn without_patterns(index: usize) -> Self {
        Self {
            index,
            owner: None,
            patterns: None,
            example: None,
        }
    }
}

pub(crate) struct PreparedReview {
    original: Option<Vec<u8>>,
    yaml: Option<String>,
    pub(crate) findings: Vec<PolicyFinding>,
}

impl PreparedReview {
    pub(super) fn publication(&self) -> Option<super::timer_review::delivery::Document> {
        self.yaml.as_ref().map(|yaml| {
            super::timer_review::delivery::Document::new(self.original.as_deref(), yaml.clone())
        })
    }

    pub(crate) fn publish(self, root: &Path) -> Result<bool> {
        let path = ledger_path(root)?;
        ensure!(
            read_optional(&path, MAX_LEDGER_BYTES)? == self.original,
            "{} changed while reviewing policy strategies",
            path.display()
        );
        let Some(yaml) = self.yaml else {
            return Ok(false);
        };
        if self.original.is_some() {
            edit::write_atomic(&path, yaml.as_bytes())?;
        } else {
            edit::create_atomic(&path, yaml.as_bytes())?;
        }
        Ok(true)
    }
}

pub(super) fn prepare_request_matching(
    root: &Path,
    rules: traffic_e2e::config::reviewed_requests::RequestPolicies,
) -> Result<PreparedReview> {
    let (mut ledger, original) = Ledger::load(root)?;
    let mut changed = false;
    for (id, rule) in rules {
        use std::collections::btree_map::Entry;
        match ledger.request_matching.entry(id) {
            Entry::Vacant(entry) => {
                entry.insert(rule);
                changed = true;
            }
            Entry::Occupied(entry) => ensure!(
                entry.get() == &rule,
                "reviewed request policy {} already has a different definition",
                entry.key()
            ),
        }
    }
    traffic_e2e::config::reviewed_requests::validate(&ledger.request_matching)?;
    let yaml = changed.then(|| ledger.into_yaml()).transpose()?;
    ensure!(
        yaml.as_ref()
            .is_none_or(|text| text.len() as u64 <= MAX_LEDGER_BYTES),
        "reviewed policy ledger exceeds its byte limit"
    );
    Ok(PreparedReview {
        original,
        yaml,
        findings: Vec::new(),
    })
}

fn ledger_path(root: &Path) -> Result<PathBuf> {
    let path = root.join(REVIEWED_POLICY_PATH);
    let directory = path.parent().context("missing reviewed policy directory")?;
    match fs::symlink_metadata(directory) {
        Ok(metadata) => ensure!(metadata.is_dir(), "invalid reviewed policy directory"),
        Err(error) if error.kind() == io::ErrorKind::NotFound => (),
        Err(error) => return Err(error).context("inspect reviewed policy directory"),
    }
    Ok(path)
}

fn read_inference(
    root: &Path,
    attempt: &E2eEventSessionResult,
    path: &Path,
) -> Result<Option<Vec<u8>>> {
    let Some(resolved) = super::evidence::registered_reports(root, attempt)? else {
        return Ok(None);
    };
    read_optional(
        &resolved.join(
            path.file_name()
                .context("missing Replay inference file name")?,
        ),
        MAX_EVIDENCE_BYTES,
    )
}

pub(super) fn read_optional(path: &Path, limit: u64) -> Result<Option<Vec<u8>>> {
    let file = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
    {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error).with_context(|| format!("read {}", path.display())),
    };
    let metadata = file
        .metadata()
        .with_context(|| format!("inspect {}", path.display()))?;
    ensure!(
        metadata.is_file(),
        "{} is not a regular file",
        path.display()
    );
    ensure!(
        metadata.len() <= limit,
        "{} exceeds its evidence byte limit",
        path.display()
    );
    let mut raw = Vec::new();
    file.take(limit + 1)
        .read_to_end(&mut raw)
        .with_context(|| format!("read {}", path.display()))?;
    ensure!(
        raw.len() as u64 <= limit,
        "{} exceeds its evidence byte limit",
        path.display()
    );
    Ok(Some(raw))
}

#[cfg(test)]
mod tests;
