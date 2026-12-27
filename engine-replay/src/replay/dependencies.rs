//! Authenticated source traversal and shared transport outcome validation.
use super::*;
use crate::dependency_index::{FileIndex, FileStamp, RecordLocation, scoped};

/// Implementations must check the same common transport fields in validate
/// and TryFrom. The latter owns the already decoded native envelope.
pub trait SourceRecord: TryFrom<Value, Error = anyhow::Error> + Send + 'static {
    fn validate(value: &Value) -> Result<()>;
    fn native_event(&self) -> Option<&Value>;
    fn connection_failure(&self) -> Option<&connect_failure::RecordedFailure>;
}

pub(crate) fn validate_exchange_outcome(value: &Value) -> Result<()> {
    if let Some(outcome) = value.get("outcome") {
        let outcome = crate::DependencyExchangeOutcome::deserialize(outcome)?;
        outcome.validate()?;
        if outcome.termination().is_some() {
            anyhow::ensure!(
                value
                    .get("duration_ms")
                    .and_then(Value::as_u64)
                    .is_some_and(|duration| duration <= 86_400_000),
                "transport termination requires an explicit bounded request-relative duration_ms"
            );
        }
    }
    Ok(())
}

#[derive(Debug, Clone, Deserialize)]
pub struct RecordedProxyError {
    pub protocol: String,
    pub error: String,
}

/// Witnesses point to physical Source coordinates. Only the eager path with
/// policy needs an extra location per decoded row; deferred Cases have an index.
pub struct SourceLocations {
    pub source: scoped::Source,
    pub stamp: FileStamp,
    pub rows: Vec<RecordLocation>,
}

pub enum SourceEvidence<'a> {
    Streamed(&'a SourceLocations),
    Indexed {
        index: &'a FileIndex,
        bytes: &'a [u8],
    },
}

pub struct SourceRecords<R> {
    pub records: Vec<(usize, R)>,
    pub scope: execution_plan::SourceScopeIdentity,
    pub facts: Vec<report::unused_source::CaptureFact>,
    pub locations: Option<SourceLocations>,
}

pub async fn read_dependency_file<R: SourceRecord>(
    path: &Path,
    retain_locations: bool,
) -> Result<SourceRecords<R>> {
    let original = path.to_owned();
    tokio::task::spawn_blocking(move || -> Result<_> {
        use sha2::Digest;
        let mut hash = sha2::Sha256::new();
        let mut source_bytes = 0_u64;
        let mut input = crate::dependency_index::RecordStream::open_for_replay(&original)?;
        let mut locations = retain_locations.then(|| SourceLocations {
            source: input.source().clone(),
            stamp: input.stamp.clone(),
            rows: Vec::new(),
        });
        let mut records = Vec::new();
        let mut facts = Vec::new();
        while let Some((location, raw, value)) = if retain_locations {
            input.next_value()?
        } else {
            input.next_replay_value()?
        } {
            hash.update(raw);
            source_bytes += raw.len() as u64;
            let Some(value) = value else {
                continue;
            };
            if let Some(fact) = report::unused_source::CaptureFact::from_record(&value) {
                facts.push(fact);
            }
            let record = R::try_from(value).with_context(|| {
                format!(
                    "invalid dependency record {} line {}",
                    original.display(),
                    location.line
                )
            })?;
            records.push((location.line, record));
            if let Some(locations) = &mut locations {
                locations.rows.push(location);
            }
        }
        Ok(SourceRecords {
            records,
            scope: execution_plan::SourceScopeIdentity {
                sha256: format!("{:x}", hash.finalize()),
                source_bytes,
            },
            facts,
            locations,
        })
    })
    .await
    .context("dependency scope read task failed")?
}

pub fn parse_dependency_records<R: SourceRecord>(
    path: &Path,
    raw: &str,
) -> Result<Vec<(usize, R)>> {
    let mut records = Vec::new();
    for (line_index, line) in raw.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let value: Value = serde_json::from_str(line).with_context(|| {
            format!(
                "invalid dependency JSON at line {} in {}",
                line_index + 1,
                path.display()
            )
        })?;
        let record = R::try_from(value).with_context(|| {
            format!(
                "failed to parse dependency replay line {} in {}",
                line_index + 1,
                path.display()
            )
        })?;
        records.push((line_index + 1, record));
    }

    Ok(records)
}

pub use traffic_protocol::connection::endpoint_from_addr as target_from_addr;

pub struct SourceBatch<'a, R> {
    pub path: &'a Path,
    pub records: Vec<(usize, R)>,
    pub skip: &'a BTreeSet<usize>,
    pub source: ReplaySource,
    pub case: Option<&'a str>,
    pub process_rules: &'a [crate::BackgroundDependencyRuleConfig],
    pub cleanup: &'a BTreeSet<crate::replay::RecordedReference>,
}
