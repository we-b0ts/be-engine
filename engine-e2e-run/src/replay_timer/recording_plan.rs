//! Freeze, update and override the decisions learned from one sealed recording.
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::{BufRead, BufReader},
    os::unix::fs::DirBuilderExt,
    path::{Path, PathBuf},
};
use uuid::Uuid;

use super::{fingerprint, read_bounded};
const PLAN_ROOT: &str = ".traffic-e2e/local/timer-plans";
pub(super) const MAX_BYTES: usize = 64 * 1024 * 1024;
const DECISIONS: &str = "replay-report-inferred-timers.jsonl";
type Key = (String, String, u64);
type Entries = BTreeMap<Key, Value>;

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Cache {
    version: u8,
    recording_epoch: Uuid,
    policy: Option<String>,
    learned: Vec<Value>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Corrections {
    version: u8,
    learned: Vec<Value>,
}

pub(crate) struct RecordingPlan {
    path: PathBuf,
    epoch: Uuid,
    policy: Option<String>,
    entries: Entries,
}

fn key(value: &Value) -> Result<Key> {
    let site = value["site"]
        .as_str()
        .context("timer decision has no site")?;
    let stream = value["stream"]
        .as_str()
        .context("timer decision has no stream")?;
    let occurrence = value["occurrence"]
        .as_u64()
        .filter(|n| *n > 0)
        .context("invalid timer occurrence")?;
    Ok((site.into(), stream.into(), occurrence))
}

fn index(rows: Vec<Value>) -> Result<Entries> {
    let mut entries = Entries::new();
    for row in rows {
        ensure!(
            entries.insert(key(&row)?, row).is_none(),
            "duplicate timer plan decision"
        );
    }
    Ok(entries)
}

pub(super) fn check_id(id: &str) -> Result<()> {
    ensure!(
        Path::new(id).file_name().and_then(|name| name.to_str()) == Some(id),
        "invalid timer plan recording ID"
    );
    Ok(())
}

pub(super) fn correction_path(root: &Path, id: &str) -> Result<PathBuf> {
    check_id(id)?;
    Ok(root.join(PLAN_ROOT).join(id).join("reviewed.yaml"))
}

pub(super) fn with_corrections(
    root: &Path,
    id: &str,
    input: Option<Vec<u8>>,
) -> Result<Option<Vec<u8>>> {
    let path = correction_path(root, id)?;
    if !path.try_exists()? {
        return Ok(input);
    }
    let corrections: Corrections = serde_yaml::from_slice(&read_bounded(&path, MAX_BYTES)?)
        .with_context(|| format!("decode timer corrections {}", path.display()))?;
    ensure!(
        corrections.version == 1,
        "unsupported recording timer corrections version"
    );
    let overrides = index(corrections.learned)?;
    let mut plan = object(input.as_deref())?;
    if let Some(steps) = plan
        .pointer_mut("/cases/session")
        .and_then(Value::as_array_mut)
    {
        // A reviewed recording correction also supersedes the legacy local plan.
        steps.retain(|step| !key(step).is_ok_and(|k| overrides.contains_key(&k)));
        if steps.is_empty() {
            plan["cases"].as_object_mut().unwrap().remove("session");
        }
    }
    let mut decisions = take_rows(&mut plan, "learned")?;
    decisions.extend(overrides);
    plan["learned"] = json!(decisions.into_values().collect::<Vec<_>>());
    Ok(Some(serde_json::to_vec(&plan)?))
}

fn object(bytes: Option<&[u8]>) -> Result<Value> {
    let plan = bytes
        .map(serde_json::from_slice)
        .transpose()?
        .unwrap_or_else(|| json!({}));
    ensure!(plan.is_object(), "timer plan must be an object");
    Ok(plan)
}

fn take_rows(plan: &mut Value, field: &str) -> Result<Entries> {
    let rows = plan.as_object_mut().unwrap().remove(field);
    index(
        rows.map(serde_json::from_value)
            .transpose()?
            .unwrap_or_default(),
    )
}

fn adds_wake_window(previous: &Value, next: &Value) -> bool {
    previous["wake_at"].is_u64()
        && previous["wake_window"].is_null()
        && next["wake_at"].is_u64()
        && next["wake_window"].is_object()
        && previous["consumed_through"] == next["consumed_through"]
}

impl RecordingPlan {
    pub(crate) fn load(
        root: &Path,
        id: &str,
        epoch: Uuid,
        input: Option<&[u8]>,
    ) -> Result<(Self, Vec<u8>)> {
        check_id(id)?;
        let path = root.join(PLAN_ROOT).join(id).join("inferred.json");
        let mut plan = object(input)?;
        let policy = plan
            .get("reviewed_policy")
            .map(|p| serde_json::to_vec(p).map(|bytes| fingerprint(&bytes)))
            .transpose()?;
        let entries = if path.try_exists()? {
            let cached: Cache = serde_json::from_slice(&read_bounded(&path, MAX_BYTES)?)
                .with_context(|| format!("read inferred timer plan {}", path.display()))?;
            ensure!(cached.version == 1, "unknown inferred timer plan version");
            if cached.recording_epoch == epoch && cached.policy == policy {
                index(cached.learned)?
            } else {
                Entries::new()
            }
        } else {
            Entries::new()
        };
        let explicit = take_rows(&mut plan, "learned")?;
        let mut inferred = entries.clone();
        inferred.extend(take_rows(&mut plan, "inferred")?);
        let checkpoints: BTreeSet<_> = plan
            .pointer("/cases/session")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(|step| key(step).ok())
            .collect();
        inferred.retain(|identity, _| {
            !explicit.contains_key(identity) && !checkpoints.contains(identity)
        });
        if !inferred.is_empty() {
            plan["inferred"] = json!(inferred.into_values().collect::<Vec<_>>());
        }
        if !explicit.is_empty() {
            plan["learned"] = json!(explicit.into_values().collect::<Vec<_>>());
        }
        let frozen = serde_json::to_vec(&plan)?;
        ensure!(
            frozen.len() <= MAX_BYTES,
            "effective recording timer plan is too large"
        );
        Ok((
            Self {
                path,
                epoch,
                policy,
                entries,
            },
            frozen,
        ))
    }

    pub(crate) fn update(
        mut self,
        reports: &Path,
        verified: Option<u64>,
        complete: bool,
    ) -> Result<()> {
        let Some(through) = verified else {
            return Ok(());
        };
        let evidence = reports.join(DECISIONS);
        if !evidence.try_exists()? {
            return Ok(());
        }
        let mut new = Entries::new();
        let mut conflicts = BTreeSet::new();
        for line in BufReader::new(fs::File::open(&evidence)?).lines() {
            let row: Value =
                serde_json::from_str(&line?).context("decode inferred timer evidence")?;
            let settled = if let Some(wake) = row["wake_at"].as_u64() {
                wake <= through
            } else {
                let cancelled = row["cancelled"]
                    .as_object()
                    .context("unknown inferred timer decision")?;
                complete
                    || cancelled
                        .get("before_seq")
                        .and_then(Value::as_u64)
                        .is_some_and(|seq| seq <= through)
            };
            if !settled {
                continue;
            }
            let k = key(&row)?;
            if self
                .entries
                .get(&k)
                .is_some_and(|previous| !adds_wake_window(previous, &row))
                || conflicts.contains(&k)
            {
                continue;
            }
            if let Some(prev) = new.get(&k) {
                if prev != &row {
                    new.remove(&k);
                    conflicts.insert(k);
                }
            } else {
                new.insert(k, row);
            }
        }
        if !conflicts.is_empty() {
            tracing::warn!(
                count = conflicts.len(),
                "conflicting timer occurrences require review"
            );
        }
        if new.is_empty() {
            return Ok(());
        }
        self.entries.extend(new);
        let cache = Cache {
            version: 1,
            recording_epoch: self.epoch,
            policy: self.policy,
            learned: self.entries.into_values().collect(),
        };
        let bytes = serde_json::to_vec(&cache)?;
        ensure!(
            bytes.len() <= MAX_BYTES,
            "inferred recording timer plan is too large"
        );
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(self.path.parent().unwrap())?;
        crate::store::atomic_write(&self.path, &bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn wake(n: u64, seq: u64) -> Value {
        json!({"site":"poll","stream":"a","occurrence":n,"consumed_through":0,"wake_at":seq})
    }

    fn wake_window(n: u64, seq: u64) -> Value {
        let mut row = wake(n, seq);
        row["wake_window"] = json!({"earliest_offset_micros":10,"latest_offset_micros":20});
        row
    }

    #[test]
    fn a_newly_instrumented_timer_extends_an_already_verified_prefix() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let root = dir.path();
        let epoch = Uuid::new_v4();
        let (plan, _) = RecordingPlan::load(root, "recording", epoch, None)?;
        let old = wake(1, 25);
        fs::write(root.join(DECISIONS), old.to_string())?;
        plan.update(root, Some(100), false)?;

        let (plan, _) = RecordingPlan::load(root, "recording", epoch, None)?;
        let new = json!({"site":"cache.cleanup","stream":"worker","occurrence":1,
            "consumed_through":0,"cancelled":{"after_seq":14,"before_seq":19}});
        fs::write(root.join(DECISIONS), new.to_string())?;
        plan.update(root, Some(70), false)?;

        let (_, next) = RecordingPlan::load(root, "recording", epoch, None)?;
        assert_eq!(
            serde_json::from_slice::<Value>(&next)?["inferred"],
            json!([new, old])
        );
        Ok(())
    }

    #[test]
    fn reuses_verified_prefix_respects_overrides_and_isolates_recordings() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path();
        let epoch = Uuid::new_v4();
        let (cache, _) = RecordingPlan::load(root, "one", epoch, None)?;
        let line = |value: Value| value.to_string() + "\n";
        fs::write(
            root.join(DECISIONS),
            line(wake(1, 11)) + &line(wake(2, 19)) + &line(wake(2, 20)) + &line(wake(3, 50)),
        )?;
        cache.update(root, Some(30), false)?;
        let (_, plan) = RecordingPlan::load(root, "one", epoch, None)?;
        let restored: Value = serde_json::from_slice(&plan)?;
        assert_eq!(restored["inferred"], json!([wake(1, 11)]));
        assert!(restored.get("learned").is_none());
        for (id, other) in [("two", epoch), ("one", Uuid::new_v4())] {
            let (_, bytes) = RecordingPlan::load(root, id, other, None)?;
            assert_eq!(serde_json::from_slice::<Value>(&bytes)?, json!({}));
        }
        let path = correction_path(root, "one")?;
        fs::create_dir_all(path.parent().unwrap())?;
        fs::write(
            path,
            serde_yaml::to_string(&json!({"version":1,"learned":[wake(1,15)]}))?,
        )?;
        let old = json!({"cases":{"session":[{"site":"poll","stream":"a","occurrence":1,"consumed_through":0,"before_request":12}]}});
        let old_bytes = serde_json::to_vec(&old)?;
        let (_, legacy) = RecordingPlan::load(root, "one", epoch, Some(&old_bytes))?;
        assert_eq!(serde_json::from_slice::<Value>(&legacy)?, old);
        let inputs = with_corrections(root, "one", Some(old_bytes))?;
        let (_, frozen) = RecordingPlan::load(root, "one", epoch, inputs.as_deref())?;
        let corrected: Value = serde_json::from_slice(&frozen)?;
        assert_eq!(corrected["learned"], json!([wake(1, 15)]));
        assert!(corrected.pointer("/cases/session").is_none());
        assert!(corrected.get("inferred").is_none());
        Ok(())
    }

    #[test]
    fn verified_windows_upgrade_legacy_wakes_and_stay_stable() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let root = dir.path();
        let epoch = Uuid::new_v4();
        let journal = root.join(DECISIONS);
        let record = |rows: &[Value]| -> Result<()> {
            let lines: Vec<_> = rows.iter().map(Value::to_string).collect();
            fs::write(&journal, lines.join("\n"))?;
            Ok(())
        };
        let load = || RecordingPlan::load(root, "one", epoch, None);
        let (cache, _) = load()?;
        record(&[wake(1, 11), wake(2, 12), wake(3, 13), wake(4, 14)])?;
        cache.update(root, Some(30), false)?;

        let (cache, _) = load()?;
        let mut shifted = wake_window(4, 16);
        shifted["consumed_through"] = json!(1);
        record(&[
            wake_window(1, 15),
            wake_window(2, 31),
            wake_window(3, 16),
            wake_window(3, 17),
            shifted,
        ])?;
        cache.update(root, Some(30), false)?;

        let (cache, frozen) = load()?;
        let inferred = json!([wake_window(1, 15), wake(2, 12), wake(3, 13), wake(4, 14)]);
        assert_eq!(
            serde_json::from_slice::<Value>(&frozen)?["inferred"],
            inferred
        );

        record(&[wake_window(1, 19)])?;
        cache.update(root, Some(30), false)?;
        let (_, frozen) = load()?;
        assert_eq!(
            serde_json::from_slice::<Value>(&frozen)?["inferred"],
            inferred
        );
        Ok(())
    }
}
