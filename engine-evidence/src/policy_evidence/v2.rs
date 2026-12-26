//! Independently identified observations, shared traffic payloads and signed
//! candidate associations. Content equality shares storage, never request identity.
use super::*;
use hmac::{Hmac, Mac};
use std::collections::BTreeSet;

mod pair;
pub(super) use pair::{Link, PairProof};
mod reader;
pub use reader::read_target;
pub(super) use reader::{read, verify};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TargetMetadata {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub case_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub run_owner: Option<RunWitnessOwner>,
    pub surface: Surface,
    pub role: TargetRole,
    pub resource: Option<Resource>,
    pub operation: String,
    pub clocks: WitnessClocks,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RunWitnessOwner {
    pub session_id: String,
}
impl TargetMetadata {
    pub fn from_pair(metadata: &WitnessMetadata) -> Self {
        let mut clocks = metadata.clocks.clone();
        for pair in [
            &mut clocks.case,
            &mut clocks.dependency,
            &mut clocks.delivery,
        ] {
            pair.source = None;
        }
        Self {
            case_id: metadata.source.case_id.clone(),
            run_owner: None,
            surface: metadata.surface,
            role: metadata.target_role,
            resource: metadata.resource.clone(),
            operation: metadata.operation.clone(),
            clocks,
        }
    }
    pub(super) fn validate(&self) -> Result<()> {
        match &self.run_owner {
            Some(owner) => ensure!(
                self.case_id.is_empty()
                    && owner.session_id.parse::<uuid::Uuid>().is_ok()
                    && self.surface == Surface::DependencyRequest
                    && self.clocks.case.source.is_none()
                    && self.clocks.case.target.is_none(),
                "run Target observation requires a real session and no primary Case clock"
            ),
            None => ensure!(
                !self.case_id.is_empty(),
                "Target observation requires an actual Case or Run owner"
            ),
        }
        let valid = if self.surface == Surface::DependencyResponse {
            matches!(
                self.role,
                TargetRole::DerivedDelivery | TargetRole::DeliveredInput
            )
        } else {
            self.role == TargetRole::IndependentTargetObservation
        };
        ensure!(
            valid,
            "derived delivery cannot become independent Target proof"
        );
        ensure!(
            [
                &self.clocks.case,
                &self.clocks.dependency,
                &self.clocks.delivery
            ]
            .into_iter()
            .all(|pair| pair.source.is_none()),
            "Target observation borrowed Source clocks"
        );
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BlobRef {
    pub id: String,
    pub offset: u64,
    pub length: u64,
    pub sha256: String,
    pub plaintext_bytes: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) source: Option<super::source::SourcePayload>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(super) chunks: Vec<super::storage::Chunk>,
}
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SourceObservation {
    pub id: String,
    pub metadata: WitnessMetadata,
    pub blob: usize,
    pub authentication: String,
}
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TargetObservation {
    pub id: String,
    pub metadata: TargetMetadata,
    pub blob: usize,
    pub authentication: String,
}
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CandidateAssociation {
    pub source: usize,
    pub target: usize,
    pub authentication: String,
}
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CandidateGroup {
    pub target: usize,
    pub sources: Vec<usize>,
    pub authentication: String,
}
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ObservationGraph {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replay: Option<ReplayBinding>,
    pub session_id: String,
    pub key_envelope: String,
    pub blobs: Vec<BlobRef>,
    pub sources: Vec<SourceObservation>,
    pub targets: Vec<TargetObservation>,
    pub associations: Vec<CandidateAssociation>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub groups: Vec<CandidateGroup>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(super) segments: Vec<super::storage::Segment>,
    pub payload_bytes: usize,
    pub association_attempts: usize,
    pub authentication: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ReplayBinding {
    pub session_id: String,
    pub policy_fingerprint: String,
}

#[derive(Serialize, Deserialize)]
pub(super) struct BlobEnvelope {
    pub id: String,
    #[serde(flatten)]
    pub payload: StoredPayload,
}

pub(super) fn sign<T: Serialize>(key: &[u8], domain: &str, value: &T) -> Result<String> {
    #[cfg(test)]
    tests::signed(domain);
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(key)
        .map_err(|_| anyhow::anyhow!("invalid observation signing key"))?;
    mac.update(domain.as_bytes());
    mac.update(&[0]);
    mac.update(&serde_json::to_vec(value)?);
    Ok(STANDARD.encode(mac.finalize().into_bytes()))
}
pub(super) fn authenticate<T: Serialize>(
    key: &[u8],
    domain: &str,
    value: &T,
    signature: &str,
) -> Result<()> {
    #[cfg(test)]
    tests::authenticated(domain);
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(key)
        .map_err(|_| anyhow::anyhow!("invalid observation signing key"))?;
    mac.update(domain.as_bytes());
    mac.update(&[0]);
    mac.update(&serde_json::to_vec(value)?);
    mac.verify_slice(&STANDARD.decode(signature)?)
        .map_err(|_| anyhow::anyhow!("policy observation authentication failed"))
}
pub(super) fn key_label(session_id: &str) -> String {
    format!("traffic-policy-observation-key/v2:{session_id}")
}
pub(super) fn blob_label(session_id: &str, id: &str) -> String {
    format!("traffic-policy-blob/v2:{session_id}:{id}")
}
pub(super) fn source_metadata(metadata: &WitnessMetadata) -> WitnessMetadata {
    let mut metadata = metadata.clone();
    metadata.target_role = TargetRole::Unavailable;
    for pair in [
        &mut metadata.clocks.case,
        &mut metadata.clocks.dependency,
        &mut metadata.clocks.delivery,
    ] {
        pair.target = None;
    }
    if metadata.surface == Surface::DependencyRequest {
        metadata.clocks.delivery.source = None;
    }
    if let Some(resource) = &mut metadata.resource {
        resource.endpoint.host.make_ascii_lowercase();
    }
    metadata
}

#[allow(dead_code)]
/// Compare against metadata already normalized by `source_metadata`.
pub(super) fn same_source(stored: &WitnessMetadata, actual: &WitnessMetadata) -> bool {
    stored.source == actual.source
        && stored.surface == actual.surface
        && stored.source_role == actual.source_role
        && stored.operation == actual.operation
        && stored.slot == actual.slot
        && same_resource(stored.resource.as_ref(), actual.resource.as_ref())
        && stored.clocks.case.source == actual.clocks.case.source
        && stored.clocks.dependency.source == actual.clocks.dependency.source
        && (actual.surface == Surface::DependencyRequest
            || stored.clocks.delivery.source == actual.clocks.delivery.source)
}
pub(super) fn source_key(metadata: &WitnessMetadata) -> Result<Option<String>> {
    let identified = metadata.surface == Surface::ApiResponse
        || metadata
            .source
            .exchange_id
            .as_ref()
            .is_some_and(|id| !id.is_empty())
        || metadata.source.connection_id.is_some() && metadata.source.sequence.is_some();
    Ok(identified
        .then(|| serde_json::to_vec(&source_metadata(metadata)).map(|bytes| digest(&bytes)))
        .transpose()?)
}

pub(super) fn compatible(source: &WitnessMetadata, target: &TargetMetadata) -> bool {
    if target.run_owner.is_some()
        || source.source.case_id != target.case_id
        || source.surface != target.surface
    {
        return false;
    }
    same_resource(source.resource.as_ref(), target.resource.as_ref())
        && (source.operation.eq_ignore_ascii_case(&target.operation)
            || source
                .resource
                .as_ref()
                .is_some_and(|resource| resource.protocol == crate::policy::Protocol::Mysql)
                && [source.operation.as_str(), target.operation.as_str()]
                    .into_iter()
                    .all(|operation| {
                        operation.eq_ignore_ascii_case("COM_QUERY")
                            || operation.eq_ignore_ascii_case("COM_STMT_EXECUTE")
                    }))
}

fn same_resource(
    left: Option<&crate::policy::Resource>,
    right: Option<&crate::policy::Resource>,
) -> bool {
    match (left, right) {
        (None, None) => true,
        (Some(left), Some(right)) => {
            left.protocol == right.protocol
                && left
                    .endpoint
                    .host
                    .eq_ignore_ascii_case(&right.endpoint.host)
                && left.endpoint.port == right.endpoint.port
                && left.database == right.database
                && left.username == right.username
        }
        _ => false,
    }
}

impl ObservationGraph {
    pub(super) fn group_sources(&self, group: &CandidateGroup) -> Result<Vec<&str>> {
        group
            .sources
            .iter()
            .map(|index| {
                Ok(self
                    .sources
                    .get(*index)
                    .context("candidate Source missing")?
                    .id
                    .as_str())
            })
            .collect()
    }
    pub(super) fn key(&self, context: &Path) -> Result<Vec<u8>> {
        let key = crate::request_headers::decrypt_evidence(
            context,
            &key_label(&self.session_id),
            &self.key_envelope,
        )?;
        ensure!(key.len() == 32, "invalid observation session signing key");
        Ok(key)
    }
    pub(super) fn validate(&self, key: &[u8]) -> Result<()> {
        if !self.segments.is_empty() {
            super::storage::validate_index(self)?;
        }
        let total = self
            .blobs
            .iter()
            .try_fold(0usize, |sum, blob| sum.checked_add(blob.plaintext_bytes));
        ensure!(
            total == Some(self.payload_bytes),
            "policy payload accounting differs"
        );
        let mut used = vec![false; self.blobs.len()];
        let mut ids = BTreeSet::new();
        for source in &self.sources {
            ensure!(
                ids.insert(&source.id) && source.metadata == source_metadata(&source.metadata),
                "invalid Source observation identity or clocks"
            );
            source.metadata.validate_roles(false)?;
            let blob = self
                .blobs
                .get(source.blob)
                .context("Source observation payload is missing")?;
            used[source.blob] = true;
            authenticate(
                key,
                "source",
                &(&self.session_id, &source.id, &source.metadata, blob),
                &source.authentication,
            )?;
        }
        ids.clear();
        for target in &self.targets {
            ensure!(
                ids.insert(&target.id),
                "duplicate Target observation identity"
            );
            target.metadata.validate()?;
            let blob = self
                .blobs
                .get(target.blob)
                .context("Target observation payload is missing")?;
            used[target.blob] = true;
            ensure!(
                blob.source.is_none(),
                "Target observation cannot borrow a Source payload reference"
            );
            authenticate(
                key,
                "target",
                &(&self.session_id, &target.id, &target.metadata, blob),
                &target.authentication,
            )?;
        }
        ensure!(
            used.into_iter().all(|used| used),
            "policy inventory contains unowned payloads"
        );
        let mut associations = BTreeSet::new();
        for association in &self.associations {
            ensure!(
                associations.insert((association.source, association.target)),
                "duplicate candidate association"
            );
            let source = self
                .sources
                .get(association.source)
                .context("candidate Source observation is missing")?;
            let target = self
                .targets
                .get(association.target)
                .context("candidate Target observation is missing")?;
            ensure!(
                compatible(&source.metadata, &target.metadata),
                "candidate association crosses Case, surface, resource or operation"
            );
            authenticate(
                key,
                "association",
                &(&self.session_id, &source.id, &target.id),
                &association.authentication,
            )?;
        }
        for group in &self.groups {
            let target = self
                .targets
                .get(group.target)
                .context("candidate Target missing")?;
            ensure!(!group.sources.is_empty(), "empty candidate coverage group");
            for index in &group.sources {
                let source = self
                    .sources
                    .get(*index)
                    .context("candidate Source missing")?;
                ensure!(
                    associations.insert((*index, group.target))
                        && compatible(&source.metadata, &target.metadata),
                    "duplicate or incompatible candidate coverage"
                );
            }
            authenticate(
                key,
                "candidate-group",
                &(&self.session_id, &target.id, self.group_sources(group)?),
                &group.authentication,
            )?;
        }
        Ok(())
    }
}

pub(super) fn manifest_signature(manifest: &WitnessManifest, key: &[u8]) -> Result<String> {
    let mut manifest = manifest.clone();
    if manifest.version == 4 {
        manifest.authentication.clear();
    } else {
        manifest
            .observations
            .as_mut()
            .context("missing observation graph")?
            .authentication
            .clear();
    }
    sign(key, "manifest", &manifest)
}

#[cfg(test)]
pub(super) mod tests {
    use std::cell::Cell;

    thread_local! {
        static GROUPS:Cell<usize>=const {Cell::new(0)};
        static VERIFIED: Cell<(usize, usize)> = const { Cell::new((0, 0)) };
    }

    pub fn signed(domain: &str) {
        if domain == "candidate-group" {
            GROUPS.set(GROUPS.get() + 1);
        }
    }

    pub fn authenticated(domain: &str) {
        let (manifest, entries) = VERIFIED.get();
        VERIFIED.set(if domain == "manifest" {
            (manifest + 1, entries)
        } else {
            (manifest, entries + 1)
        });
    }

    pub fn verifications() -> (usize, usize) {
        VERIFIED.get()
    }

    pub fn reset() {
        VERIFIED.set((0, 0));
        GROUPS.set(0);
    }
    pub fn groups_signed() -> usize {
        GROUPS.get()
    }
}
