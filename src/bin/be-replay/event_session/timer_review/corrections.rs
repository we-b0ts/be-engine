//! Prepare recording-local timer overrides from observed attempt decisions.
use std::{
    collections::{BTreeMap, BTreeSet, HashSet},
    fs::{self, OpenOptions},
    io::{self, BufRead, BufReader, Read},
    os::unix::fs::OpenOptionsExt,
    path::Path,
};

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::{FrozenPlan, Occurrence};
use crate::event_session::policy_review::read_optional;

const MAX_PLAN_BYTES: u64 = 64 * 1024 * 1024;
const MAX_ROW_BYTES: u64 = 16 * 1024;

type Key = (String, String, u64);

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Correction {
    observed: Value,
    wake_at: Option<u64>,
    cancelled: Option<Cancelled>,
}

impl Correction {
    pub(super) fn occurrence(&self) -> Result<Occurrence> {
        Ok(Occurrence::deserialize(&self.observed)?)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Cancelled {
    after_seq: Option<u64>,
    before_seq: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Decision {
    site: String,
    stream: String,
    occurrence: u64,
    consumed_through: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    wake_at: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    cancelled: Option<Cancelled>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WakeWindow {
    earliest_offset_micros: u64,
    latest_offset_micros: u64,
}

impl Decision {
    fn from_observed(raw: &Value) -> Result<Self> {
        let mut row = raw.clone();
        let window = row
            .as_object_mut()
            .and_then(|fields| fields.remove("wake_window"));
        let decision: Self =
            serde_json::from_value(row).context("invalid observed timer decision")?;
        decision.validate()?;
        if let Some(window) = window {
            let window: WakeWindow =
                serde_json::from_value(window).context("invalid observed timer wake window")?;
            ensure!(
                decision.wake_at.is_some()
                    && window.earliest_offset_micros <= window.latest_offset_micros,
                "invalid observed timer wake window"
            );
        }
        Ok(decision)
    }

    fn key(&self) -> Key {
        (self.site.clone(), self.stream.clone(), self.occurrence)
    }

    fn validate(&self) -> Result<()> {
        ensure!(
            [&self.site, &self.stream].iter().all(|name| {
                !name.is_empty() && name.len() <= 256 && !name.chars().any(char::is_control)
            }) && self.occurrence > 0,
            "invalid recorded timer identity"
        );
        match (self.wake_at, &self.cancelled) {
            (Some(seq), None) if seq > 0 => Ok(()),
            (None, Some(bounds))
                if bounds.after_seq != Some(0)
                    && bounds.before_seq != Some(0)
                    && bounds
                        .after_seq
                        .zip(bounds.before_seq)
                        .is_none_or(|(after, before)| after < before) =>
            {
                Ok(())
            }
            _ => anyhow::bail!(
                "a timer needs one positive wake_at or one ordered cancellation interval"
            ),
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Overrides {
    version: u8,
    learned: Vec<Decision>,
}

#[derive(Debug)]
pub(super) struct Prepared {
    pub(super) original: Option<Vec<u8>>,
    pub(super) yaml: Option<String>,
    #[cfg(test)]
    pub(super) rows: Vec<Value>,
}

/// Verify the existing directory components below the Target checkout, even if
/// the recording directory and the first reviewed file do not exist yet.
pub(super) fn check_directory(path: &Path) -> Result<()> {
    for ancestor in path
        .parent()
        .context("missing timer plan directory")?
        .ancestors()
    {
        match fs::symlink_metadata(ancestor) {
            Ok(metadata) => ensure!(
                metadata.is_dir(),
                "invalid timer plan directory {}",
                ancestor.display()
            ),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error).context("inspect timer plan directory"),
        }
        if ancestor
            .file_name()
            .is_some_and(|name| name == ".traffic-e2e")
        {
            break;
        }
    }
    Ok(())
}

fn require_observed<'a>(
    frozen: &Path,
    journal: &Path,
    mut missing: HashSet<&'a Value>,
) -> Result<HashSet<&'a Value>> {
    let raw = read_optional(frozen, MAX_PLAN_BYTES)?.context("missing frozen timer plan")?;
    let plan: FrozenPlan = serde_json::from_slice(&raw)?;
    for row in plan.learned {
        missing.remove(&row);
    }
    let mut inferred = HashSet::new();
    for row in plan.inferred {
        inferred.extend(missing.take(&row));
    }
    if missing.is_empty() {
        return Ok(inferred);
    }
    // Source attempts can contain many completed timers. Stream only until the
    // requested observations are found, with bounded memory per journal row.
    match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW)
        .open(journal)
    {
        Ok(file) => {
            ensure!(file.metadata()?.is_file(), "invalid timer decision journal");
            let mut reader = BufReader::new(file);
            let mut bytes = Vec::new();
            while !missing.is_empty() {
                bytes.clear();
                if reader
                    .by_ref()
                    .take(MAX_ROW_BYTES + 1)
                    .read_until(b'\n', &mut bytes)?
                    == 0
                {
                    break;
                }
                ensure!(
                    bytes.len() as u64 <= MAX_ROW_BYTES,
                    "oversized timer decision row"
                );
                let row: Value =
                    serde_json::from_slice(&bytes).context("read recorded timer decision")?;
                inferred.extend(missing.take(&row));
            }
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error).context("open timer decision journal"),
    }
    ensure!(
        missing.is_empty(),
        "timer correction must quote an exact decision from this attempt's frozen plan or journal"
    );
    Ok(inferred)
}

pub(super) fn prepare(
    path: &Path,
    frozen: &Path,
    journal: &Path,
    corrections: &[Correction],
    verify: impl FnOnce(&BTreeSet<u64>) -> Result<()>,
) -> Result<Prepared> {
    check_directory(path)?;
    let original = read_optional(path, MAX_PLAN_BYTES)?;
    let mut overrides = BTreeMap::new();
    if let Some(bytes) = &original {
        let current: Overrides =
            serde_yaml::from_slice(bytes).context("read reviewed timer plan")?;
        ensure!(
            current.version == 1,
            "unsupported reviewed timer plan version"
        );
        for row in current.learned {
            row.validate()?;
            ensure!(
                overrides.insert(row.key(), row).is_none(),
                "duplicate reviewed timer occurrence"
            );
        }
    }

    let inferred = if corrections.is_empty() {
        HashSet::new()
    } else {
        require_observed(
            frozen,
            journal,
            corrections.iter().map(|row| &row.observed).collect(),
        )?
    };
    let mut proposed = BTreeSet::new();
    let mut anchors = BTreeSet::new();
    #[cfg(test)]
    let mut rows = Vec::with_capacity(corrections.len());
    let mut changed = false;
    for correction in corrections {
        let observed = Decision::from_observed(&correction.observed)?;
        let corrected = Decision {
            wake_at: correction.wake_at,
            cancelled: correction.cancelled.clone(),
            ..observed.clone()
        };
        corrected.validate()?;
        if let Some(bounds) = &corrected.cancelled {
            ensure!(
                bounds.after_seq.is_some() || bounds.before_seq.is_some(),
                "a cancellation correction needs a Source boundary"
            );
            anchors.extend(bounds.after_seq);
            anchors.extend(bounds.before_seq);
        }
        anchors.extend(corrected.wake_at);
        let key = corrected.key();
        ensure!(
            proposed.insert(key.clone()),
            "submit each timer occurrence once"
        );
        let prior = overrides.get(&key);
        ensure!(
            prior.is_none_or(|row| row == &corrected || row == &observed),
            "the reviewed timer occurrence changed since this attempt"
        );
        #[cfg(test)]
        rows.push(serde_json::to_value(&corrected)?);
        let pins_inferred = prior.is_none()
            && observed.wake_at.is_some()
            && inferred.contains(&correction.observed);
        if prior.unwrap_or(&observed) != &corrected || pins_inferred {
            overrides.insert(key, corrected);
            changed = true;
        }
    }

    if !corrections.is_empty() {
        verify(&anchors)?;
    }
    let yaml = if changed {
        let yaml = serde_yaml::to_string(&Overrides {
            version: 1,
            learned: overrides.into_values().collect(),
        })?;
        ensure!(
            yaml.len() as u64 <= MAX_PLAN_BYTES,
            "reviewed timer plan is too large"
        );
        Some(yaml)
    } else {
        None
    };
    Ok(Prepared {
        original,
        yaml,
        #[cfg(test)]
        rows,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::{os::unix::fs::symlink, path::PathBuf};

    struct Files {
        dir: tempfile::TempDir,
        plan: PathBuf,
        frozen: PathBuf,
        journal: PathBuf,
    }

    impl Files {
        fn new(frozen: &[Value], journal: &[Value]) -> Result<Self> {
            let dir = tempfile::tempdir()?;
            let plan = dir
                .path()
                .join(".traffic-e2e/local/timer-plans/one/reviewed.yaml");
            let frozen_path = dir.path().join("frozen.json");
            let journal_path = dir.path().join("journal.jsonl");
            fs::write(&frozen_path, json!({"learned":frozen}).to_string())?;
            let lines: Vec<_> = journal.iter().map(Value::to_string).collect();
            fs::write(&journal_path, lines.join("\n"))?;
            Ok(Self {
                dir,
                plan,
                frozen: frozen_path,
                journal: journal_path,
            })
        }

        fn prepare(&self, input: Value, anchors: &[u64]) -> Result<Prepared> {
            let rows: Vec<Correction> = serde_json::from_value(input)?;
            prepare(&self.plan, &self.frozen, &self.journal, &rows, |seqs| {
                ensure!(
                    *seqs == anchors.iter().copied().collect(),
                    "unknown Source boundary"
                );
                Ok(())
            })
        }
    }

    fn decision(site: &str, seq: u64) -> Value {
        json!({"site":site,"stream":"events","occurrence":1,"consumed_through":4,"wake_at":seq})
    }

    #[test]
    fn quote_two_evidence_sources_then_retry_without_rewriting() -> Result<()> {
        let one = decision("z", 100);
        let two = decision("a", 102);
        let files = Files::new(std::slice::from_ref(&one), std::slice::from_ref(&two))?;
        let input = json!([
            {"observed":one, "wake_at":105},
            {"observed":two, "cancelled":{"after_seq":103,"before_seq":107}}
        ]);
        let first = files.prepare(input.clone(), &[103, 105, 107])?;
        assert_eq!(first.rows.len(), 2);
        assert!(first.original.is_none());
        let yaml = first.yaml.unwrap();
        let parsed: Overrides = serde_yaml::from_str(&yaml)?;
        assert_eq!(parsed.learned[0].site, "a");
        assert_eq!(parsed.learned[0].consumed_through, 4);
        assert_eq!(parsed.learned[1].wake_at, Some(105));
        fs::create_dir_all(files.plan.parent().unwrap())?;
        fs::write(&files.plan, format!("# Reviewed\n{yaml}"))?;
        let again = files.prepare(input, &[103, 105, 107])?;
        assert!(again.yaml.is_none());
        assert_eq!(
            again.original.as_deref(),
            Some(fs::read(files.plan)?.as_slice())
        );
        Ok(())
    }

    #[test]
    fn approval_and_unchanged_wake_leave_an_absent_file_absent() -> Result<()> {
        let old = decision("a", 8);
        let files = Files::new(std::slice::from_ref(&old), &[])?;
        assert!(files.prepare(json!([]), &[])?.yaml.is_none());
        assert!(
            files
                .prepare(json!([{"observed":old,"wake_at":8}]), &[8])?
                .yaml
                .is_none()
        );
        assert!(!files.plan.exists());
        Ok(())
    }

    #[test]
    fn an_inferred_wake_can_be_pinned_at_its_observed_sequence() -> Result<()> {
        let legacy = decision("a", 8);
        let mut observed = decision("b", 9);
        observed["wake_window"] = json!({"earliest_offset_micros":10,"latest_offset_micros":20});
        let files = Files::new(&[], &[])?;
        fs::write(
            &files.frozen,
            json!({"inferred":[legacy, observed]}).to_string(),
        )?;
        let patch = files.prepare(
            json!([{"observed":legacy,"wake_at":8},{"observed":observed,"wake_at":9}]),
            &[8, 9],
        )?;
        let exact = json!([legacy, decision("b", 9)]);
        assert_eq!(json!(patch.rows), exact);
        assert_eq!(
            serde_yaml::from_str::<Value>(&patch.yaml.unwrap())?,
            json!({"version":1,"learned":exact})
        );
        assert!(
            files
                .prepare(json!([{"observed":decision("b",9),"wake_at":9}]), &[9])
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn reject_stale_or_unobserved_occurrences_and_unknown_sequence() -> Result<()> {
        let actual = decision("a", 8);
        let files = Files::new(&[], std::slice::from_ref(&actual))?;
        let mut wrong = actual.clone();
        wrong["consumed_through"] = json!(5);
        assert!(
            files
                .prepare(json!([{"observed":wrong,"wake_at":9}]), &[9])
                .is_err()
        );
        assert!(
            files
                .prepare(json!([{"observed":actual,"wake_at":9}]), &[10])
                .is_err()
        );
        let proposed = json!({"observed":actual, "wake_at":9});
        assert!(files.prepare(json!([proposed, proposed]), &[9]).is_err());
        fs::create_dir_all(files.plan.parent().unwrap())?;
        fs::write(
            &files.plan,
            json!({"version":1,"learned":[decision("a", 12)]}).to_string(),
        )?;
        assert!(files.prepare(json!([proposed]), &[9]).is_err());
        Ok(())
    }

    #[test]
    fn reject_conflicting_and_empty_boundaries_without_applying_partial_changes() -> Result<()> {
        let old = decision("a", 8);
        let files = Files::new(&[], std::slice::from_ref(&old))?;
        for invalid in [
            json!({"observed":old}),
            json!({"observed":old,"wake_at":0}),
            json!({"observed":old,"wake_at":8,"cancelled":{"after_seq":3}}),
            json!({"observed":old,"cancelled":{}}),
            json!({"observed":old,"cancelled":{"after_seq":9,"before_seq":9}}),
        ] {
            assert!(files.prepare(json!([invalid]), &[]).is_err());
        }
        assert!(!files.plan.exists());
        Ok(())
    }

    #[test]
    fn reject_symlinks_for_both_local_overrides_and_observed_evidence() -> Result<()> {
        let old = decision("a", 8);
        let files = Files::new(&[], std::slice::from_ref(&old))?;
        fs::create_dir_all(files.plan.parent().unwrap())?;
        symlink(files.dir.path().join("other.yaml"), &files.plan)?;
        let input = json!([{"observed":old,"wake_at":9}]);
        assert!(files.prepare(input.clone(), &[9]).is_err());
        fs::remove_file(&files.plan)?;
        let owner = files.plan.parent().unwrap();
        fs::remove_dir(owner)?;
        symlink(files.dir.path(), owner)?;
        assert!(files.prepare(input.clone(), &[9]).is_err());
        fs::remove_file(owner)?;
        let real = files.dir.path().join("actual.jsonl");
        fs::rename(&files.journal, &real)?;
        symlink(real, &files.journal)?;
        assert!(files.prepare(input, &[9]).is_err());
        Ok(())
    }
}
