//! A single immutable payload ledger and seekable, disposable ownership views.
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use crate::{RecordingClock, clock::recorded, writer::RecordStamps};
use anyhow::{Context, Result};
use serde::Serialize;
use sha2::{Digest, Sha256};
use traffic_model::observation::source::Stream as ObservationStream;
use traffic_model::trace::{RecordedDependency, RecordedEvent, UNDELIVERED_NOTIFICATION};
use uuid::Uuid;

use crate::CaptureContext;
use crate::GlobalDependencyAttribution;
use traffic_model::attribution::DependencyOwner;
use traffic_model::recording::*;
#[cfg(feature = "test-support")]
use traffic_protocol::capture::CaptureEvidence;
use traffic_protocol::capture::{CaptureSnapshot, SemanticRequirement};
use traffic_recording_store::writer::{LedgerFiles, RecordKind, RowStamp};

use super::LifecycleRecord;

pub struct LedgerWriter {
    root: PathBuf,
    storage: LedgerFiles,
    observations: Option<[LedgerFileIdentity; 2]>,
    process_epoch: Uuid,
    run_epoch: Uuid,
    #[cfg(feature = "test-support")]
    clock: RecordingClock,
    unattributed: u64,
    synthetic: u64,
    synthetic_failures: u64,
    pending_lifecycle: BTreeSet<u64>,
    pending_notifications: BTreeMap<u64, NotificationInventory>,
    lifecycle_admitted: u64,
    lifecycle_terminal: u64,
    cases: BTreeMap<Uuid, Vec<ScopeRecordLocation>>,
    inputs: BTreeMap<Uuid, RecordedCase>,
    session: Option<crate::session::SessionCapture>,
    session_scope_facts: BTreeMap<String, Box<dyn traffic_protocol::evidence::SessionScopeFacts>>,
    capture_policy_identity: String,
    source_artifact: SourceArtifactIdentity,
    source_python_hash_seed: Option<u32>,
    sealed: bool,
    process_dependency_tasks: BTreeMap<String, String>,
    semantic_inventory: SemanticInventory,
    evidence: std::sync::Arc<traffic_protocol::evidence::EvidenceRegistry>,
}

struct NotificationInventory {
    owner: DependencyOwner,
    protocol: String,
    unsupported: Option<String>,
}

impl LedgerWriter {
    pub async fn new(
        root: &Path,
        process_epoch: Uuid,
        capture_policy_identity: String,
        clock: RecordingClock,
        evidence: std::sync::Arc<traffic_protocol::evidence::EvidenceRegistry>,
        session_events: bool,
    ) -> Result<Self> {
        let run_epoch = clock.recording_id();
        let session_scope_facts = if session_events {
            evidence.session_scope_facts()
        } else {
            BTreeMap::new()
        };
        Ok(Self {
            evidence,
            root: root.into(),
            observations: None,
            storage: LedgerFiles::initialize_for_mode(
                root,
                run_epoch,
                process_epoch,
                session_events,
            )
            .await?,
            process_epoch,
            run_epoch,
            #[cfg(feature = "test-support")]
            clock,
            unattributed: 0,
            synthetic: 0,
            synthetic_failures: 0,
            pending_lifecycle: BTreeSet::new(),
            pending_notifications: BTreeMap::new(),
            lifecycle_admitted: 0,
            lifecycle_terminal: 0,
            cases: BTreeMap::new(),
            inputs: BTreeMap::new(),
            session: session_events.then(crate::session::SessionCapture::default),
            session_scope_facts,
            capture_policy_identity,
            source_artifact: SourceArtifactIdentity::Unavailable {
                reason: "external_source_binary_identity_not_supplied".into(),
            },
            source_python_hash_seed: None,
            sealed: false,
            process_dependency_tasks: BTreeMap::new(),
            semantic_inventory: SemanticInventory::default(),
        })
    }

    pub(crate) async fn session_event(
        &mut self,
        files: &mut crate::jsonl::JsonlWriterPool,
        record: &RecordedEvent<traffic_model::session::SessionEvent>,
    ) -> Result<()> {
        anyhow::ensure!(
            !self.sealed,
            "recording dependency ledger is already sealed"
        );
        self.session
            .as_mut()
            .context("session capture is disabled")?
            .observe(&record.event)?;
        self.storage.append_session_event(files, record).await
    }

    pub fn set_capture_policy_identity(
        &mut self,
        identity: String,
        process_dependency_tasks: BTreeMap<String, String>,
    ) {
        self.capture_policy_identity = identity;
        self.process_dependency_tasks = process_dependency_tasks;
    }

    pub(crate) fn set_source_launch(
        &mut self,
        identity: SourceArtifactIdentity,
        python_hash_seed: Option<u32>,
    ) {
        self.source_artifact = identity;
        self.source_python_hash_seed = python_hash_seed;
    }

    pub(crate) fn observations(
        &mut self,
        files: traffic_recording_store::observations::ObservationFiles,
    ) -> Result<()> {
        anyhow::ensure!(
            !self.sealed && self.observations.is_none(),
            "observations already sealed"
        );
        self.observations = Some(files.into_identities(&self.root)?);
        Ok(())
    }

    pub(crate) fn task_start(
        &mut self,
        ctx: traffic_model::observation::RequestObservation,
        path: Option<String>,
        parent: Option<uuid::Uuid>,
    ) -> anyhow::Result<()> {
        self.storage.task_start(ctx, path, parent)
    }

    pub(crate) fn note_successful_connection(&mut self) {
        self.storage.note_successful_connection();
    }

    pub(crate) async fn publish_session_summary(&self) -> Result<()> {
        if !self.sealed {
            self.storage.publish_session_summary().await?;
        }
        Ok(())
    }

    pub async fn lifecycle(
        &mut self,
        files: &mut crate::jsonl::JsonlWriterPool,
        record: &RecordedEvent<LifecycleRecord>,
    ) -> Result<()> {
        self.observe_lifecycle(record)?;
        self.storage.append_event(files, record).await
    }

    fn observe_lifecycle(&mut self, record: &RecordedEvent<LifecycleRecord>) -> Result<()> {
        anyhow::ensure!(
            !self.sealed,
            "recording dependency ledger is already sealed"
        );
        match &record.event {
            LifecycleRecord::Started {
                dependency_sequence,
                ..
            }
            | LifecycleRecord::MessageStarted {
                dependency_sequence,
            } => {
                anyhow::ensure!(
                    *dependency_sequence == record.sequence
                        && self.pending_lifecycle.insert(*dependency_sequence),
                    "duplicate physical dependency admission"
                );
                self.lifecycle_admitted += 1;
            }
            LifecycleRecord::Terminal {
                dependency_sequence,
                outcome,
                capture_complete,
            } => {
                anyhow::ensure!(
                    self.pending_lifecycle.remove(dependency_sequence),
                    "terminal dependency has no active admission"
                );
                self.lifecycle_terminal += 1;
                let notification = self.pending_notifications.remove(dependency_sequence);
                if *capture_complete && outcome == UNDELIVERED_NOTIFICATION {
                    anyhow::ensure!(
                        notification.is_some(),
                        "cancelled notification has no staged record"
                    );
                    self.storage
                        .note_unscheduled_admission(*dependency_sequence);
                } else if let Some(notification) = notification {
                    self.semantic_inventory.observe_mandatory_outcome(
                        &notification.owner,
                        notification.unsupported.as_deref(),
                    );
                    self.storage.note_mandatory_protocol(&notification.protocol);
                }
            }
            LifecycleRecord::OutputStarted {
                dependency_sequence,
                ..
            }
            | LifecycleRecord::Output {
                dependency_sequence,
                ..
            }
            | LifecycleRecord::OutputCancelled {
                dependency_sequence,
                ..
            } => anyhow::ensure!(
                self.pending_lifecycle.contains(dependency_sequence),
                "dependency pairing changed after termination or without admission"
            ),
            LifecycleRecord::Bound { .. }
            | LifecycleRecord::Sealed
            | LifecycleRecord::Input { .. }
            | LifecycleRecord::PrimaryBoundary { .. } => {}
        }
        Ok(())
    }

    #[cfg(feature = "test-support")]
    pub async fn append(
        &mut self,
        files: &mut crate::jsonl::JsonlWriterPool,
        event: &impl CaptureEvidence,
        targets: Option<&CaptureContext<'_>>,
        explicit: Option<DependencyOwner>,
        global: Option<&GlobalDependencyAttribution>,
    ) -> Result<()> {
        let event = CaptureSnapshot::capture(event)?;
        let captured_message = targets
            .and_then(|scope| scope.capture)
            .map(|capture| capture.is_message());
        let stamps = self
            .clock
            .publish(|batch| RecordStamps::allocate(batch, &event, captured_message))?;
        self.append_stamped(files, &event, targets, explicit, global, stamps)
            .await
    }

    pub(crate) async fn append_stamped(
        &mut self,
        files: &mut crate::jsonl::JsonlWriterPool,
        event: &CaptureSnapshot,
        targets: Option<&CaptureContext<'_>>,
        explicit: Option<DependencyOwner>,
        global: Option<&GlobalDependencyAttribution>,
        stamps: RecordStamps,
    ) -> Result<()> {
        anyhow::ensure!(
            !self.sealed,
            "recording dependency ledger is already sealed"
        );
        let (mut value, facts) = CaptureSnapshot::capture(event)?.into_parts();
        let outcome = facts.outcome;
        let owner = explicit.unwrap_or_else(|| self.owner(targets, global));
        let matched_rule_id = global
            .filter(|a| a.reason == "background_rule")
            .map(|a| a.matched_by.clone())
            .or_else(|| targets.and_then(|targets| targets.process_owned_rule.map(str::to_owned)));
        let matched_rule_ids = targets
            .filter(|targets| !targets.process_rule_ids.is_empty())
            .map(|targets| targets.process_rule_ids.to_vec())
            .unwrap_or_else(|| matched_rule_id.iter().cloned().collect());
        if facts.debug {
            let mut metadata = if let Some(capture) = targets.and_then(|t| t.capture) {
                capture.metadata(owner, false)
            } else {
                let (stamp, started_at) = stamps
                    .start
                    .context("debug observation has no sequence stamp")?;
                let admitted_case = match &owner {
                    DependencyOwner::Case { origin_case_id, .. } => Some(*origin_case_id),
                    _ => None,
                };
                CaptureMetadata {
                    transformations: Vec::new(),
                    exchange_id: Uuid::new_v4(),
                    sequence: stamp.sequence,
                    process_epoch: self.process_epoch,
                    phase: capture_phase(targets, global, &owner),
                    observed_case: targets
                        .and_then(|targets| targets.observed_case)
                        .or(admitted_case),
                    admitted_case,
                    started_at,
                    protocol_ref: facts.reference.clone(),
                    attribution: owner,
                    matched_rule_id: None,
                    matched_rule_ids: Vec::new(),
                    effect_index: 0,
                    semantic_required: false,
                }
            };
            metadata.matched_rule_id = matched_rule_id;
            metadata.matched_rule_ids = matched_rule_ids;
            value
                .as_object_mut()
                .context("dependency debug event is not an object")?
                .insert("capture".into(), serde_json::to_value(metadata)?);
            return files
                .append(
                    &self.root.join("dependencies-debug.jsonl"),
                    &json_line(&value)?,
                )
                .await;
        }
        let semantic_required = facts.semantic_required(
            self.session.is_none()
                && global.is_some_and(|attribution| attribution.reason == "preflight_probe"),
        );
        let terminal = facts.terminal;
        let complete = facts.complete;
        let capture = targets.and_then(|t| t.capture);
        let diagnostic_only = self.session.is_some()
            && capture.is_none()
            && complete
            && matches!(facts.semantic, SemanticRequirement::Observation);
        let mut metadata = if let Some(capture) = capture {
            capture.bind_protocol(facts.reference.clone());
            capture.note_terminal(terminal.clone(), complete);
            capture.metadata(owner, semantic_required)
        } else {
            self.synthetic += 1;
            if !complete {
                self.synthetic_failures += 1;
            }
            let admitted_case = match &owner {
                DependencyOwner::Case { origin_case_id, .. } => Some(*origin_case_id),
                _ => None,
            };
            let phase = capture_phase(targets, global, &owner);
            let observed_case = targets
                .and_then(|targets| targets.observed_case)
                .or(admitted_case);
            let (stamp, started_at) = stamps
                .start
                .context("dependency observation has no start stamp")?;
            let sequence = stamp.sequence;
            let started = recorded(
                &stamp,
                LifecycleRecord::Started {
                    dependency_sequence: sequence,
                    phase,
                    observed_case,
                    admitted_case,
                },
            );
            if diagnostic_only {
                self.observe_lifecycle(&started)?;
            } else {
                self.lifecycle(files, &started).await?;
            }
            let exchange_id = traffic_model::recording::identity::IdentityKind::Dependency
                .bridge(self.run_epoch, sequence);
            CaptureMetadata {
                transformations: Vec::new(),
                exchange_id,
                sequence,
                process_epoch: self.process_epoch,
                phase,
                observed_case,
                admitted_case,
                started_at,
                protocol_ref: facts.reference.clone(),
                attribution: owner,
                matched_rule_id: None,
                matched_rule_ids: Vec::new(),
                effect_index: 0,
                semantic_required,
            }
        };
        metadata.matched_rule_id = matched_rule_id;
        metadata.matched_rule_ids = matched_rule_ids;
        value
            .as_object_mut()
            .context("dependency event is not an object")?
            .remove("outcome");
        let value = serde_json::to_value(RecordedDependency {
            recording_id: self.run_epoch,
            capture: metadata.clone(),
            outcome,
            capture_complete: complete,
            payload: value,
        })?;
        if let Some(facts) = self
            .evidence
            .owner(&value)
            .and_then(|owner| self.session_scope_facts.get_mut(owner))
        {
            facts.observe(&value)?;
        }
        if self.session.is_some()
            && complete
            && let Some(protocol) = self.evidence.owner(&value)
            && let Some(endpoint) =
                session_endpoint(&self.evidence, &value, facts.recording_target.as_deref())
        {
            self.storage.note_session_target(protocol, endpoint);
        }
        let kind = match facts.semantic {
            SemanticRequirement::Observation => RecordKind::Observation,
            _ if capture.is_some_and(|capture| capture.is_message()) => RecordKind::Message,
            _ => RecordKind::Exchange,
        };
        let staged_notification = self.session.is_some() && matches!(kind, RecordKind::Message);
        if metadata.semantic_required {
            let supported = traffic_protocol::evidence::supports_recorded_dependency(
                &value,
                &metadata.attribution,
                &self.evidence,
            );
            if staged_notification {
                let previous = self.pending_notifications.insert(
                    metadata.sequence,
                    NotificationInventory {
                        owner: metadata.attribution.clone(),
                        protocol: facts.reference.protocol().into(),
                        unsupported: (!supported)
                            .then(|| value["event_type"].as_str().unwrap_or("unknown").into()),
                    },
                );
                anyhow::ensure!(previous.is_none(), "duplicate staged notification record");
            } else {
                self.semantic_inventory
                    .observe_mandatory(&value, &metadata.attribution, supported);
            }
        }
        let position = self
            .storage
            .append_dependency(
                files,
                value,
                &metadata.attribution,
                kind,
                &traffic_recording_store::writer::RowLayout {
                    declaration: facts.recording_layout,
                    target: facts.recording_target,
                    upstream: facts.recording_upstream,
                    response_literal: facts.recording_response_literal,
                },
                stamps.request,
                stamps.response.context("dependency has no payload stamp")?,
            )
            .await?;
        if semantic_required && !staged_notification {
            self.storage
                .note_mandatory_protocol(facts.reference.protocol());
        } else if !semantic_required && capture.is_some() && complete {
            self.storage.note_unscheduled_admission(metadata.sequence);
        }
        if let Some(stamp) = stamps.terminal.as_ref() {
            let ended = recorded(
                stamp,
                LifecycleRecord::Terminal {
                    dependency_sequence: metadata.sequence,
                    outcome: terminal,
                    capture_complete: complete,
                },
            );
            if diagnostic_only {
                self.observe_lifecycle(&ended)?;
            } else {
                self.lifecycle(files, &ended).await?;
            }
        }
        if self.session.is_some() {
            return Ok(());
        }
        let location = ScopeRecordLocation {
            line: position.line,
            offset: position.offset,
            length: position.length,
            sha256: position.sha256,
            exchange_id: metadata.exchange_id,
            effect_index: metadata.effect_index,
        };
        // Every raw observation is retained centrally. Maintenance and snapshot
        // reuse remain observations without creating business consumption slots.
        let global_scope = match metadata.attribution {
            DependencyOwner::Case { origin_case_id, .. } => {
                self.cases.entry(origin_case_id).or_default().push(location);
                return Ok(());
            }
            DependencyOwner::Startup { .. } => ScopeKind::Startup,
            DependencyOwner::Process { .. } => ScopeKind::Process,
            DependencyOwner::Shutdown { .. } => ScopeKind::Shutdown,
            DependencyOwner::Unattributed { .. } => {
                self.unattributed += 1;
                ScopeKind::Unattributed
            }
        };
        self.storage
            .append_original_scope(files, global_scope, &location)
            .await
    }

    fn owner(
        &self,
        targets: Option<&CaptureContext<'_>>,
        global: Option<&GlobalDependencyAttribution>,
    ) -> DependencyOwner {
        if self.session.is_some() {
            return DependencyOwner::Startup {
                process_epoch: self.process_epoch,
                initialization_unit: "session".into(),
            };
        }
        if let Some(probe) = global.filter(|a| a.reason == "preflight_probe") {
            return DependencyOwner::Startup {
                process_epoch: self.process_epoch,
                initialization_unit: format!("preflight_probe/{}", probe.matched_by),
            };
        }
        if let Some(reason) = targets.and_then(|targets| targets.unattributed_reason) {
            return DependencyOwner::Unattributed {
                reason: reason.into(),
            };
        }
        if let Some(rule) = global
            .filter(|a| a.reason == "background_rule")
            .map(|a| a.matched_by.as_str())
            .or_else(|| targets.and_then(|t| t.process_owned_rule))
        {
            return self
                .process_dependency_tasks
                .get(rule)
                .map(|task| DependencyOwner::Process {
                    process_epoch: self.process_epoch,
                    source_task: task.clone(),
                    invocation: None,
                })
                .unwrap_or_else(|| DependencyOwner::Unattributed {
                    reason: "process_rule_without_task_identity".into(),
                });
        }
        if global.is_some_and(|a| a.reason != "bootstrap_window") {
            return DependencyOwner::Unattributed {
                reason: global.expect("present attribution").reason.into(),
            };
        }
        if let Some(case) = targets.and_then(|t| t.cases.first()) {
            return DependencyOwner::Case {
                origin_case_id: case.0.id,
                task_instance: None,
            };
        }
        if let Some(targets) = targets.filter(|t| t.phase == CapturePhase::Shutdown) {
            return targets.shutdown_case_id.map_or_else(
                || DependencyOwner::Unattributed {
                    reason: "shutdown_without_running_case".into(),
                },
                |origin_case_id| DependencyOwner::Shutdown {
                    process_epoch: self.process_epoch,
                    origin_case_id,
                },
            );
        }
        if targets.is_some_and(|t| t.bootstrap_open && t.phase == CapturePhase::Startup)
            || global.is_some_and(|a| {
                a.reason == "bootstrap_window"
                    && targets
                        .map(|targets| targets.phase == CapturePhase::Startup)
                        .unwrap_or(a.phase == "bootstrap")
            })
        {
            return DependencyOwner::Startup {
                process_epoch: self.process_epoch,
                initialization_unit: "source_initialization".into(),
            };
        }
        DependencyOwner::Unattributed {
            reason: if targets.is_some_and(|t| t.ambiguous_active_cases > 0) {
                "ambiguous_case"
            } else {
                "outside_admission"
            }
            .into(),
        }
    }

    pub async fn case_scope(&mut self, dir: &Path) -> Result<()> {
        if self.sealed {
            return Ok(());
        }
        let case_label = dir
            .file_name()
            .and_then(|s| s.to_str())
            .context("case directory has no physical identity")?;
        let case_id = traffic_model::recording::identity::IdentityKind::Case
            .parse(self.run_epoch, case_label)
            .context("invalid Case directory identity")?;
        let depth = dir.strip_prefix(&self.root)?.components().count();
        let index = ScopeIndex {
            schema: SCOPE_SCHEMA.into(),
            run_relpath: "../".repeat(depth),
            scope: ScopeKind::Case {
                case_id: case_label,
            },
            locations: self.cases.get(&case_id).cloned().unwrap_or_default(),
        };
        tokio::fs::create_dir_all(dir).await?;
        write_json(&dir.join("dependency-scope.json"), &index).await
    }

    pub fn register_input(&mut self, case_id: Uuid, path: String, complete: bool) {
        self.inputs.insert(
            case_id,
            RecordedCase {
                case_id,
                path,
                complete,
            },
        );
    }

    #[cfg(feature = "test-support")]
    pub async fn seal(
        &mut self,
        files: &mut crate::jsonl::JsonlWriterPool,
        coverage: CaptureCoverage,
        writer_complete: bool,
    ) -> Result<()> {
        let stamp = self.clock.publish(|batch| batch.next())?;
        self.seal_stamped(files, coverage, writer_complete, stamp)
            .await
    }

    pub(crate) async fn seal_stamped(
        &mut self,
        files: &mut crate::jsonl::JsonlWriterPool,
        mut coverage: CaptureCoverage,
        writer_complete: bool,
        stamp: RowStamp,
    ) -> Result<()> {
        if self.sealed {
            return Ok(());
        }
        coverage.admitted += self.synthetic;
        coverage.terminal += self.synthetic;
        coverage.capture_failures += self.synthetic_failures;
        coverage.inventory_gaps |= self.lifecycle_admitted != coverage.admitted
            || self.lifecycle_terminal != coverage.terminal;
        self.lifecycle(files, &recorded(&stamp, LifecycleRecord::Sealed))
            .await?;
        let mut decisions = Vec::new();
        for facts in std::mem::take(&mut self.session_scope_facts).into_values() {
            decisions.extend(facts.finish()?);
        }
        let mut identities = self.storage.seal_with_schedule(files, decisions).await?;
        let inputs = self
            .inputs
            .values()
            .map(|input| self.root.join(&input.path))
            .collect::<Vec<_>>();
        for directory in inputs {
            self.case_scope(&directory).await?;
        }
        if let Some(files) = self.observations.take() {
            identities.extend(files);
        } else {
            for stream in ObservationStream::ALL {
                anyhow::ensure!(
                    !self.root.join(stream.name()).try_exists()?,
                    "Source observation writer did not finish"
                );
            }
        }
        for name in ["recording-network.json", "dependencies-debug.jsonl"] {
            let path = self.root.join(name);
            if path.is_file() {
                identities.push(file_identity(&self.root, &path).await?);
            }
        }
        for input in self.inputs.values() {
            let dir = self.root.join(&input.path);
            let mut entries = tokio::fs::read_dir(&dir).await?;
            while let Some(entry) = entries.next_entry().await? {
                let name = entry.file_name();
                let name = name.to_string_lossy();
                if entry.file_type().await?.is_file()
                    && !name.starts_with('.')
                    && !name.ends_with("-summary.json")
                {
                    identities.push(file_identity(&self.root, &entry.path()).await?);
                }
            }
        }
        let manifest = RecordingManifest {
            schema: if self.session.is_some() {
                SESSION_RECORDING_SCHEMA
            } else {
                COMPACT_RECORDING_SCHEMA
            }
            .into(),
            run_id: self
                .root
                .file_name()
                .unwrap_or_default()
                .to_string_lossy()
                .into(),
            process_epochs: vec![self.process_epoch],
            run_epoch: self.run_epoch,
            capture_policy_identity: self.capture_policy_identity.clone(),
            source_artifact: self.source_artifact.clone(),
            source_python_hash_seed: self.source_python_hash_seed,
            sealed: true,
            capture_complete: writer_complete
                && !coverage.inventory_gaps
                && coverage.capture_failures == 0
                && coverage.pending.is_empty()
                && coverage.admitted == coverage.terminal
                && self
                    .session
                    .as_ref()
                    .is_none_or(crate::session::SessionCapture::complete)
                && self.inputs.values().all(|input| input.complete),
            coverage,
            records: self.storage.records() as u64,
            unattributed_records: self.unattributed,
            semantic_inventory: self.semantic_inventory.clone(),
            inputs: self.inputs.values().cloned().collect(),
            files: identities,
        };
        write_json(&self.root.join(MANIFEST_FILE), &manifest.archive()).await?;
        self.sealed = true;
        Ok(())
    }
}

fn capture_phase(
    targets: Option<&CaptureContext<'_>>,
    global: Option<&GlobalDependencyAttribution>,
    owner: &DependencyOwner,
) -> CapturePhase {
    targets.map(|targets| targets.phase).unwrap_or_else(|| {
        if global.is_some_and(|attribution| attribution.phase == "runtime") {
            CapturePhase::Runtime
        } else if matches!(owner, DependencyOwner::Startup { .. }) {
            CapturePhase::Startup
        } else {
            CapturePhase::Runtime
        }
    })
}

fn session_endpoint(
    evidence: &traffic_protocol::evidence::EvidenceRegistry,
    event: &serde_json::Value,
    captured_target: Option<&str>,
) -> Option<traffic_protocol::connection::Endpoint> {
    use traffic_protocol::connection::Endpoint;
    use traffic_protocol::observation::{normalize_host, optional_endpoint};

    let address = optional_endpoint(
        event["target_host"].as_str(),
        event["target_port"]
            .as_u64()
            .and_then(|port| u16::try_from(port).ok()),
        captured_target.or_else(|| event["target_addr"].as_str()),
    );
    if let Some(address) = address
        && let Ok(authority) = address.parse::<http::uri::Authority>()
        && let Some(port) = authority.port_u16()
    {
        return Some(Endpoint {
            host: normalize_host(authority.host()),
            port,
        });
    }
    evidence.connection_endpoint(event).ok().flatten()
}

async fn file_identity(root: &Path, path: &Path) -> Result<LedgerFileIdentity> {
    use tokio::io::AsyncReadExt;
    let mut file = tokio::fs::File::open(path).await?;
    let mut hash = Sha256::new();
    let mut length = 0;
    let mut bytes = vec![0; 64 * 1024];
    loop {
        let n = file.read(&mut bytes).await?;
        if n == 0 {
            break;
        }
        hash.update(&bytes[..n]);
        length += n as u64;
    }
    Ok(LedgerFileIdentity {
        path: path.strip_prefix(root)?.to_string_lossy().into(),
        length,
        sha256: format!("{:x}", hash.finalize()),
        chunk_root: None,
    })
}

fn json_line(value: &impl Serialize) -> Result<Vec<u8>> {
    let mut line = serde_json::to_vec(value)?;
    line.push(b'\n');
    Ok(line)
}

async fn write_json(path: &Path, value: &impl Serialize) -> Result<()> {
    crate::storage::write(path, &json_line(value)?).await
}
