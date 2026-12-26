//! Read only the Replay fields that bind protected observations to a report.
//! Case identity must be unambiguous before a directory or clock can be used.
use super::*;
use std::collections::HashMap;

#[derive(Deserialize)]
pub(super) struct ReplayBinding {
    // An explicitly null session cannot turn a production report into an
    // unbound one. Only absence is meaningful for standalone inventories.
    #[serde(default, deserialize_with = "session_id")]
    pub session_id: Option<String>,
    replay_policy: Option<Policy>,
    target_observation_policy_fingerprint: Option<String>,
    target_observation_key_context: Option<PathBuf>,
    #[serde(default)]
    pub cases: ReportCases,
}

fn session_id<'de, D: serde::Deserializer<'de>>(de: D) -> Result<Option<String>, D::Error> {
    String::deserialize(de).map(Some)
}

#[derive(Deserialize)]
struct Policy {
    fingerprint: Option<String>,
}

impl ReplayBinding {
    pub fn read(path: &Path) -> Result<Option<Self>> {
        match std::fs::read(path) {
            Ok(bytes) => Ok(Some(serde_json::from_slice(&bytes)?)),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error.into()),
        }
    }

    pub fn fingerprint(&self) -> Option<&str> {
        self.replay_policy
            .as_ref()
            .and_then(|policy| policy.fingerprint.as_deref())
            .or(self.target_observation_policy_fingerprint.as_deref())
    }

    pub fn key_context(self) -> Option<PathBuf> {
        self.target_observation_key_context.or(self.cases.first_dir)
    }
}

#[derive(Deserialize)]
struct CaseRow {
    case_id: String,
    case_dir: Option<PathBuf>,
    dependencies_path: Option<PathBuf>,
    target_request_started_at: Option<DateTime<Utc>>,
}

#[derive(Default, Deserialize)]
#[serde(try_from = "Vec<CaseRow>")]
pub struct ReportCases {
    rows: HashMap<String, CaseRow>,
    first_dir: Option<PathBuf>,
}

impl TryFrom<Vec<CaseRow>> for ReportCases {
    type Error = anyhow::Error;

    fn try_from(cases: Vec<CaseRow>) -> Result<Self> {
        let mut rows = HashMap::with_capacity(cases.len());
        // Key resolution follows recording order, independent of hash order.
        let first_dir = cases.iter().find_map(|case| case.case_dir.clone());
        for mut case in cases {
            let id = std::mem::take(&mut case.case_id);
            ensure!(!id.is_empty(), "missing Replay Case ID");
            ensure!(rows.insert(id, case).is_none(), "duplicate Replay Case ID");
        }
        Ok(Self { rows, first_dir })
    }
}

impl ReportCases {
    pub fn from_report(report: &serde_json::Value) -> Result<Self> {
        match report.get("cases") {
            Some(cases) => Ok(Self::deserialize(cases)?),
            None => Ok(Self::default()),
        }
    }

    pub fn directory(&self, id: &str) -> Option<&Path> {
        self.rows.get(id)?.case_dir.as_deref()
    }

    pub fn dependencies_path(&self, id: &str) -> Option<&Path> {
        self.rows.get(id)?.dependencies_path.as_deref()
    }

    pub(super) fn clock(&self, id: &str) -> Result<Option<DateTime<Utc>>> {
        self.rows
            .get(id)
            .map(|row| row.target_request_started_at)
            .context("Target observation Case is absent from the Replay report")
    }

    pub fn verify_clock(&self, witness: &WitnessRef) -> Result<()> {
        if witness.target_sha256.is_some() {
            let clock = self.clock(&witness.metadata.source.case_id)?;
            ensure!(
                target_case_clock_matches(
                    witness.metadata.surface,
                    &witness.metadata.clocks,
                    clock
                ),
                "protected Target Case clock differs from the current Replay report"
            );
        }
        Ok(())
    }
}
