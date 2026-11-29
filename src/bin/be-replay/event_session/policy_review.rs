//! Review observed inference strategies and publish reusable approvals.

use std::{
    cmp::Ordering,
    collections::BTreeSet,
    fs::{self, OpenOptions},
    io::{self, Read},
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use traffic_e2e::{
    E2eEventSessionResult,
    config::edit,
    policy_evidence,
    replay::report::writer::{policy_inference_path, policy_inference_preview_path},
};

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
    patterns: Option<IdentityPatterns>,
}

impl Strategy {
    fn key(&self) -> (&str, &str, Option<&str>, Option<&str>, Option<&str>) {
        (
            &self.rule,
            &self.pointer,
            self.format.as_deref(),
            self.codec.as_deref(),
            self.location.as_deref(),
        )
    }

    fn is_identity(&self) -> bool {
        matches!(self.rule.as_str(), "builtin.identity" | "builtin.cache_key")
    }

    fn valid(&self) -> bool {
        self.rule.starts_with("builtin.")
            && self
                .patterns
                .as_ref()
                .is_none_or(|patterns| self.is_identity() && patterns.is_bounded())
            && [
                Some(self.rule.as_str()),
                Some(self.pointer.as_str()),
                self.format.as_deref(),
                self.codec.as_deref(),
                self.location.as_deref(),
            ]
            .into_iter()
            .flatten()
            .all(|label| label.len() <= MAX_LABEL_BYTES && !label.chars().any(char::is_control))
    }
}

// Pattern annotations do not affect which strategies have already been reviewed.
impl PartialEq for Strategy {
    fn eq(&self, other: &Self) -> bool {
        self.key() == other.key()
    }
}

impl Eq for Strategy {}

impl PartialOrd for Strategy {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Strategy {
    fn cmp(&self, other: &Self) -> Ordering {
        self.key().cmp(&other.key())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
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
                patterns: None,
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

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Ledger {
    version: u32,
    strategies: BTreeSet<Strategy>,
}

impl Ledger {
    fn load(root: &Path) -> Result<(Self, Option<Vec<u8>>)> {
        let path = ledger_path(root)?;
        let original = read_optional(&path, MAX_LEDGER_BYTES)?;
        let ledger = match original.as_deref() {
            Some(bytes) => serde_yaml::from_slice::<Self>(bytes)
                .with_context(|| format!("parse {}", path.display()))?,
            None => Self {
                version: 1,
                strategies: BTreeSet::new(),
            },
        };
        ensure!(
            ledger.version == 1
                && ledger.strategies.len() <= MAX_LEDGER_ENTRIES
                && ledger.strategies.iter().all(Strategy::valid),
            "invalid reviewed policy ledger {}",
            path.display()
        );
        Ok((ledger, original))
    }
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
    ) -> Result<Option<Self>> {
        let preview = policy_inference_preview_path(&attempt.report);
        let selected = if live {
            read_inference(root, attempt, &preview)?.map(|raw| (preview, raw))
        } else {
            let finalized = policy_inference_path(&attempt.report);
            match read_inference(root, attempt, &finalized)? {
                Some(raw) => Some((finalized, raw)),
                // Failed Replay can publish a preview even if report
                // finalization fails during cleanup.
                None if !attempt.passed => {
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
                .all(|entry| entry.strategy.valid() && unique.insert(&entry.strategy)),
            "invalid policy inference strategies in {}",
            inference_file.display()
        );
        let (ledger, original) = Ledger::load(root)?;
        let pending: Vec<_> = entries
            .into_iter()
            .filter(|entry| !ledger.strategies.contains(&entry.strategy))
            .collect();
        if pending.is_empty() {
            return Ok(None);
        }
        let evidence = policy_evidence::digest(&serde_json::to_vec(&(
            "traffic-policy-review/v1",
            &attempt.attempt_id,
            &pending,
            trace.truncated,
        ))?);
        Ok(Some(Self {
            evidence,
            inference_file,
            pending,
            truncated: trace.truncated,
            ledger,
            original,
        }))
    }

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
        let mut decided = submission.rejected.clone();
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
            let strategy = &mut self.pending[index].strategy;
            if let Some(patterns) = &approval.patterns {
                ensure!(
                    strategy.is_identity(),
                    "only an ID strategy can have reviewed patterns"
                );
                patterns.validate()?;
            }
            strategy.patterns = approval.patterns.clone();
        }
        let rejected = submission.rejected.len();
        let changed = !submission.approved.is_empty();
        self.ledger.strategies.extend(
            self.pending
                .into_iter()
                .filter(|entry| !submission.rejected.contains(&entry.index))
                .map(|entry| entry.strategy),
        );
        ensure!(
            self.ledger.strategies.len() <= MAX_LEDGER_ENTRIES,
            "reviewed policy ledger exceeds its strategy limit"
        );
        let yaml = changed
            .then(|| serde_yaml::to_string(&self.ledger))
            .transpose()?;
        ensure!(
            yaml.as_ref()
                .is_none_or(|yaml| yaml.len() as u64 <= MAX_LEDGER_BYTES),
            "reviewed policy ledger exceeds its byte limit"
        );
        Ok(PreparedReview {
            original: self.original,
            yaml,
            rejected,
        })
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ReviewSubmission {
    pub(crate) evidence: String,
    pub(crate) rejected: BTreeSet<usize>,
    pub(crate) approved: Vec<Approval>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Approval {
    pub(crate) index: usize,
    #[serde(default)]
    patterns: Option<IdentityPatterns>,
}

impl Approval {
    #[cfg(test)]
    pub(super) fn without_patterns(index: usize) -> Self {
        Self {
            index,
            patterns: None,
        }
    }
}

pub(crate) struct PreparedReview {
    original: Option<Vec<u8>>,
    yaml: Option<String>,
    rejected: usize,
}

impl PreparedReview {
    pub(crate) fn rejected_count(&self) -> usize {
        self.rejected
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
    let parent = path
        .parent()
        .context("missing Replay inference directory")?;
    let resolved = match parent.canonicalize() {
        Ok(resolved) => resolved,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error).context("resolve Replay inference directory"),
    };
    let attempt_directory = attempt
        .progress
        .parent()
        .context("missing registered Replay attempt directory")?;
    let expected = traffic_e2e::internal_runtime::root(root);
    let relative = attempt_directory
        .strip_prefix(&expected)
        .context("policy inference evidence is outside its registered Replay attempt")?;
    ensure!(
        attempt_directory.file_name().and_then(|name| name.to_str()) == Some(&attempt.attempt_id)
            && resolved.starts_with(expected.canonicalize()?.join(relative)),
        "policy inference evidence is outside its registered Replay attempt"
    );
    read_optional(
        &resolved.join(
            path.file_name()
                .context("missing Replay inference file name")?,
        ),
        MAX_EVIDENCE_BYTES,
    )
}

fn read_optional(path: &Path, limit: u64) -> Result<Option<Vec<u8>>> {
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
