//! Immutable runner-selected artifacts and exact prepared recording membership.
use crate::rewrite::unified_rule::attribution::IdentityMethods;
use std::{
    collections::BTreeMap,
    fs,
    io::Read,
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, ensure};
use serde_json::Value;
use sha2::{Digest, Sha256};

use super::super::{fingerprint, model::RewriteState};

pub mod batch;
#[cfg(any(test, feature = "test-support"))]
pub mod capture_stats;
pub mod eligibility;
pub mod primary;
#[cfg(any(test, feature = "test-support"))]
pub use capture_stats::{
    capture_stats as artifact_capture_stats, reset_capture_stats as reset_artifact_capture_stats,
};
pub use primary::PrimaryResponse;

pub use traffic_rewrite_model::rewrite::unified_rule::manifest::Artifact;

pub trait ArtifactMethods: Sized {
    fn capture(path: &Path) -> Result<Self>;
    fn verify(&self) -> Result<()>;
}

fn require_published(path: &Path) -> Result<()> {
    ensure!(
        !path.components().any(|c| c.as_os_str() == ".active"),
        "rule evidence must be finalized and published"
    );
    Ok(())
}

impl ArtifactMethods for Artifact {
    fn capture(path: &Path) -> Result<Self> {
        use crate::dependency_index::{FileStamp, scoped};

        #[cfg(any(test, feature = "test-support"))]
        capture_stats::note_capture(path);
        require_published(path)?;
        let validation = std::time::SystemTime::now();
        let source = scoped::resolve(path)?;
        let stamp = FileStamp::read_native(&source.path)?;
        let mut inputs = BTreeMap::from([(source.path.clone(), stamp.clone())]);
        let (sha256, length) = if let Some((view, view_stamp)) = source.view {
            inputs.insert(view, view_stamp);
            let bytes = scoped::read_bytes(path)?;
            (crate::policy_evidence::digest(&bytes), bytes.len() as u64)
        } else {
            let mut file = fs::File::open(path)?;
            let mut hash = Sha256::new();
            let mut buffer = [0; 64 * 1024];
            let mut length = 0;
            loop {
                let count = file.read(&mut buffer)?;
                if count == 0 {
                    break;
                }
                hash.update(&buffer[..count]);
                length += u64::try_from(count)?;
            }
            ensure!(length == stamp.size, "rule evidence changed during hashing");
            (format!("sha256:{:x}", hash.finalize()), length)
        };
        #[cfg(any(test, feature = "test-support"))]
        capture_stats::note_captured_bytes(path, length);
        let mut artifact = Self {
            path: path.into(),
            sha256,
            length,
            inputs,
        };
        artifact.verify()?;
        if !artifact
            .inputs
            .values()
            .all(|stamp| stamp.stable_before(validation))
        {
            // Fresh files can share a ctime tick with a same-length edit.
            // Retain their digest and rehash them at apply.
            artifact.inputs.clear();
        }
        Ok(artifact)
    }

    fn verify(&self) -> Result<()> {
        use crate::dependency_index::{FileStamp, scoped};

        // Older plans have hashes without filesystem identities.
        if self.inputs.is_empty() {
            let captured = Self::capture(&self.path)?;
            ensure!(
                captured.sha256 == self.sha256 && captured.length == self.length,
                "rule evidence changed after planning; recover and run fresh Replay"
            );
            return Ok(());
        }
        let same_view =
            scoped::view_path(&self.path).is_none_or(|view| self.inputs.contains_key(&view));
        ensure!(
            same_view
                && self.inputs.iter().all(|(path, expected)| {
                    FileStamp::read_native(path).is_ok_and(|actual| actual == *expected)
                }),
            "rule evidence changed after planning; recover and run fresh Replay"
        );
        Ok(())
    }
}

pub use traffic_rewrite_model::rewrite::unified_rule::manifest::ApiExecutionIdentity;

pub use traffic_rewrite_model::rewrite::unified_rule::manifest::BatchExecutionIdentity;

pub use traffic_rewrite_model::rewrite::unified_rule::manifest::ExecutionIdentity;

pub trait ExecutionIdentityMethods: Sized {
    fn method_api(&self) -> Option<&str>;
    fn is_batch(&self) -> bool;
    fn revalidate(&self, root: &Path, state: &RewriteState) -> Result<Self>;
    fn batch_current(root: &Path, state: &RewriteState) -> Result<Self>;
    fn current(root: &Path, state: &RewriteState, allows_target_drift: bool) -> Result<Self>;
    fn api_current(
        root: &Path,
        state: &RewriteState,
        allows_target_drift: bool,
        engine: String,
    ) -> Result<Self>;
}

impl ExecutionIdentityMethods for ExecutionIdentity {
    fn method_api(&self) -> Option<&str> {
        match self {
            Self::ApiIssue(identity) => Some(&identity.api),
            Self::Batch(_) | Self::Attribution(_) => None,
        }
    }
    fn is_batch(&self) -> bool {
        matches!(self, Self::Batch(_))
    }
    fn revalidate(&self, root: &Path, state: &RewriteState) -> Result<Self> {
        match self {
            Self::Attribution(_) => Ok(Self::Attribution(super::attribution::Identity::current(
                state,
            )?)),
            Self::Batch(_) => Self::batch_current(root, state),
            Self::ApiIssue(identity) => {
                // A compatible planner upgrade can recheck the same frozen
                // attempt. Its original Replay engine is still bound below.
                let engine = if identity.allows_target_drift {
                    identity.engine.clone()
                } else {
                    fingerprint::traffic_e2e_revision()?
                };
                Self::api_current(root, state, identity.allows_target_drift, engine)
            }
        }
    }
    fn batch_current(root: &Path, state: &RewriteState) -> Result<Self> {
        Ok(Self::Batch(BatchExecutionIdentity {
            workflow: state.workflow_id.clone(),
            proof_revision: state.dependency_review.revision,
            evidence: super::batch::evidence(root, state)?,
        }))
    }
    fn current(root: &Path, state: &RewriteState, allows_target_drift: bool) -> Result<Self> {
        Self::api_current(
            root,
            state,
            allows_target_drift,
            fingerprint::traffic_e2e_revision()?,
        )
    }

    fn api_current(
        root: &Path,
        state: &RewriteState,
        allows_target_drift: bool,
        engine: String,
    ) -> Result<Self> {
        let context = crate::E2eRunContext {
            target_root: root.into(),
            case_source: state
                .case_source
                .clone()
                .context("unified rule requires immutable recordings")?,
            run_key: None,
        };
        let group = state
            .group_id
            .clone()
            .context("unified rule requires a prepared API group")?;
        let summary = crate::e2e_run::finalized_focused_attempt_summary(context, &group)?;
        ensure!(
            state
                .attempts
                .last()
                .is_some_and(|a| a.attempt == summary.attempt),
            "rule evidence belongs to a different coordinator attempt"
        );
        ensure!(
            state.case_inventory_id.as_deref() == Some(summary.case_inventory_id.as_str()),
            "rule evidence belongs to a different prepared inventory"
        );
        Ok(Self::ApiIssue(ApiExecutionIdentity {
            workflow: state.workflow_id.clone(),
            recording_run: state.recording_run_id.clone(),
            api: state.api.clone(),
            group,
            source_revision: state
                .source_revision
                .clone()
                .context("rule requires Source revision")?,
            case_inventory: summary.case_inventory_id,
            case_source: summary.case_source,
            attempt: summary.attempt,
            target_inputs: if allows_target_drift {
                fingerprint::startup_inputs_fingerprint(root)?
            } else {
                fingerprint::review_fingerprint(root)?
            },
            allows_target_drift,
            engine,
            recorded_replay: state.replay_identity.clone(),
            recorded_engine: state
                .attempts
                .last()
                .and_then(|a| a.engine_fingerprint.clone()),
        }))
    }
}

pub struct Bundle {
    pub inventory_path: Option<PathBuf>,
    pub replay_path: PathBuf,
    pub replay: Value,
    pub assertions: Value,
    pub cases: BTreeMap<String, PathBuf>,
    pub artifacts: BTreeMap<PathBuf, Artifact>,
}

impl Bundle {
    pub fn load(
        root: &Path,
        state: &RewriteState,
        policy_identity: &str,
        before: &crate::policy::CompiledPolicy,
        after: &crate::policy::CompiledPolicy,
    ) -> Result<Self> {
        let source = state
            .case_source
            .clone()
            .context("rule requires finalized recordings")?;
        let summary = crate::e2e_run::finalized_focused_attempt_summary(
            crate::E2eRunContext {
                target_root: root.into(),
                case_source: source.clone(),
                run_key: None,
            },
            state
                .group_id
                .as_deref()
                .context("rule requires prepared API group")?,
        )?;
        let evidence = crate::resolve_e2e_response_rule_evidence(
            crate::E2eRunContext {
                target_root: root.into(),
                case_source: source.clone(),
                run_key: None,
            },
            state
                .group_id
                .as_deref()
                .context("rule requires prepared API group")?,
        )?;
        let mut output = Self {
            inventory_path: None,
            replay_path: evidence.replay.clone(),
            replay: Value::Null,
            assertions: Value::Null,
            cases: BTreeMap::new(),
            artifacts: BTreeMap::new(),
        };
        output.replay = output.json(&evidence.replay)?;
        output.assertions = output.json(&evidence.assertions)?;
        let runner_state = evidence
            .replay
            .parent()
            .and_then(Path::parent)
            .context("Replay report has no published state directory")?
            .join("state.yaml");
        output.freeze(&runner_state)?;
        let aggregate = output.json(&evidence.aggregate)?;
        ensure!(
            output.replay["finalized"] == true
                && (aggregate["complete"] == true || eligibility::allows_partial(before, after)),
            "unified rule requires a complete finalized Replay attempt"
        );
        ensure!(
            output.replay["replay_policy"]["fingerprint"] == policy_identity
                && output.assertions["policy_fingerprint"] == policy_identity,
            "unified rule evidence uses a different policy; run fresh Replay before planning"
        );
        ensure!(
            output.assertions["expected_response"] == "assertions_only"
                && output.assertions["assertion_mode"] == "runner_owned",
            "rule evidence must retain the runner-owned primary-response oracle boundary"
        );
        let case_source = fs::canonicalize(&source)?;
        for document in [&output.assertions, &aggregate] {
            let path = document["case_source"]
                .as_str()
                .context("evidence has no recording scope")?;
            ensure!(
                fs::canonicalize(path)? == case_source,
                "rule reports disagree on recording scope"
            );
        }
        let index = evidence
            .assertions
            .ancestors()
            .map(|p| p.join("case-groups.json"))
            .find(|p| p.is_file())
            .context("runner evidence has no prepared inventory")?;
        // The shared index grows as unrelated APIs are prepared. Exact selected
        // membership is revalidated by ExecutionIdentity::current; do not bind
        // this plan to unrelated index bytes.
        let inventory = crate::case_group::load_case_group_inventory(&index, &case_source)?;
        output.inventory_path = Some(index);
        ensure!(
            Some(inventory.source_revision.as_str()) == state.source_revision.as_deref(),
            "Source revision changed after Replay"
        );
        let group = inventory
            .groups
            .into_iter()
            .find(|g| Some(g.group_id.as_str()) == state.group_id.as_deref())
            .context("rule API is absent from prepared inventory")?;
        ensure!(
            Some(group.case_inventory_id.as_str()) == state.case_inventory_id.as_deref(),
            "prepared API inventory changed"
        );
        for case in group.cases {
            if summary.selected_case_ids.contains(&case.case_id) {
                ensure!(
                    aggregate["selected_case_ids"]
                        .as_array()
                        .is_some_and(|ids| ids.iter().any(|v| v == &case.case_id)),
                    "aggregate omits a selected Source case"
                );
                ensure!(
                    output.replay["cases"]
                        .as_array()
                        .is_some_and(|items| items.iter().any(|c| c["case_id"] == case.case_id)),
                    "Replay report omits a selected Source case"
                );
            }
            output.freeze(&case.case_dir.join("request.json"))?;
            output.freeze(&output.dependency_path(&case.case_dir)?)?;
            output.primary_response(&case.case_id, &case.case_dir)?;
            output.cases.insert(case.case_id, case.case_dir);
        }
        let (recording, _) = crate::dependency_index::recording_files(&case_source)?;
        output.freeze(&recording.join("recording-run.json"))?;
        output.freeze(&recording.join(crate::dependency::observation::MANIFEST_FILE))?;
        Ok(output)
    }

    /// Plan against the actual verified bytes. Re-opening a file to create a
    /// second fingerprint could bind a replacement written after verification.
    pub(super) fn verify_witnesses(
        &mut self,
        manifest: &crate::policy_evidence::WitnessManifest,
    ) -> Result<PathBuf> {
        let verified = crate::policy_evidence::verify_inventory(&self.replay_path, manifest)?;
        for file in verified.artifacts {
            require_published(&file.path)?;
            if let Some(existing) = self.artifacts.get(&file.path) {
                ensure!(
                    existing.length == file.length && existing.sha256 == file.sha256,
                    "protected witness changed during rule planning"
                );
                continue;
            }
            // The verifier checked native stamps before and after hashing.
            // Fresh files carry only the digest and get rehashed at apply.
            let inputs = file
                .stable_stamp
                .into_iter()
                .map(|stamp| (file.path.clone(), stamp))
                .collect();
            self.artifacts.insert(
                file.path.clone(),
                Artifact {
                    path: file.path,
                    sha256: file.sha256,
                    length: file.length,
                    inputs,
                },
            );
        }
        Ok(verified.payload)
    }

    pub fn freeze(&mut self, path: &Path) -> Result<()> {
        if !self.artifacts.contains_key(path) {
            self.artifacts.insert(path.into(), Artifact::capture(path)?);
        }
        Ok(())
    }

    pub fn dependency_path(&self, directory: &Path) -> Result<PathBuf> {
        if let Some(path) = self.replay["cases"]
            .as_array()
            .into_iter()
            .flatten()
            .find(|case| {
                case["case_dir"]
                    .as_str()
                    .is_some_and(|path| Path::new(path) == directory)
            })
            .and_then(|case| case["dependencies_path"].as_str())
        {
            let path = PathBuf::from(path);
            ensure!(
                crate::dependency_index::scoped::view_path(&path).is_some(),
                "Replay Source dependency view is not a new-format scope"
            );
            return Ok(path);
        }
        Ok(crate::dependency_index::scoped::case_path(directory))
    }

    pub fn json(&mut self, path: &Path) -> Result<Value> {
        self.freeze(path)?;
        ensure!(
            self.artifacts[path].length <= 64 * 1024 * 1024,
            "JSON evidence exceeds supported bound"
        );
        let bytes = fs::read(path)?;
        ensure!(
            crate::policy_evidence::digest(&bytes) == self.artifacts[path].sha256,
            "evidence changed while reading"
        );
        serde_json::from_slice(&bytes).context("invalid rule evidence JSON")
    }
}
