//! A live or inline witness carries detached signed evidence. A selection
//! from a verified external catalog keeps only its immutable link, including
//! the exact group and member position. No expansion of sibling candidates.
use super::*;
use std::sync::Arc;

#[derive(Debug, Clone, Copy, PartialEq)]
pub(in crate::policy_evidence) enum Link {
    Association(usize),
    Member { group: usize, member: usize },
    Source(usize),
}

impl Link {
    pub(in crate::policy_evidence) fn indices(
        self,
        graph: &ObservationGraph,
    ) -> Result<(usize, Option<usize>)> {
        Ok(match self {
            Self::Association(index) => {
                let link = graph
                    .associations
                    .get(index)
                    .context("candidate association missing")?;
                (link.source, Some(link.target))
            }
            Self::Member { group, member } => {
                let group = graph.groups.get(group).context("candidate group missing")?;
                let source = group
                    .sources
                    .get(member)
                    .context("candidate Source missing")?;
                (*source, Some(group.target))
            }
            Self::Source(index) => (index, None),
        })
    }

    pub(in crate::policy_evidence) fn expand(
        self,
        manifest: &WitnessManifest,
    ) -> Result<WitnessRef> {
        if let Some(catalog) = manifest.catalog().filter(|catalog| catalog.verified()) {
            return PairProof(Proof::Verified {
                catalog: Arc::clone(catalog),
                link: self,
            })
            .expand();
        }
        let graph = manifest.graph().context("missing observation graph")?;
        let (source, _) = self.indices(graph)?;
        match self {
            Self::Association(index) => graph.pair(source, Some(&graph.associations[index])),
            Self::Member { group, .. } => graph.pair_group(source, &graph.groups[group]),
            Self::Source(_) => graph.pair(source, None),
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub(in crate::policy_evidence) struct PairProof(Proof);

#[derive(Debug, Clone, PartialEq)]
enum Proof {
    Verified {
        catalog: Arc<catalog::Catalog>,
        link: Link,
    },
    Detached(Box<DetachedProof>),
}

#[derive(Debug, Clone, PartialEq)]
struct DetachedProof {
    session_id: String,
    key_envelope: String,
    source: SourceObservation,
    source_blob: BlobRef,
    target: Option<(TargetObservation, BlobRef)>,
    association: Option<AssociationProof>,
}
#[derive(Debug, Clone, PartialEq)]
enum AssociationProof {
    Pair(String),
    Group {
        target: String,
        sources: Vec<String>,
        authentication: String,
    },
}

pub(super) struct Pair<'a> {
    pub session_id: &'a str,
    pub source: &'a SourceObservation,
    pub source_blob: &'a BlobRef,
    pub target: Option<(&'a TargetObservation, &'a BlobRef)>,
}

impl ObservationGraph {
    fn selection(&self, source: usize, target: Option<usize>) -> Result<Pair<'_>> {
        let source = self
            .sources
            .get(source)
            .context("Source observation reference is missing")?;
        let source_blob = self
            .blobs
            .get(source.blob)
            .context("Source payload reference is missing")?;
        let target = target
            .map(|index| -> Result<_> {
                let target = self
                    .targets
                    .get(index)
                    .context("Target observation reference is missing")?;
                let blob = self
                    .blobs
                    .get(target.blob)
                    .context("Target payload reference is missing")?;
                Ok((target, blob))
            })
            .transpose()?;
        Ok(Pair {
            session_id: &self.session_id,
            source,
            source_blob,
            target,
        })
    }

    fn detached(
        &self,
        source: usize,
        target: Option<usize>,
        association: Option<AssociationProof>,
    ) -> Result<WitnessRef> {
        let pair = self.selection(source, target)?;
        PairProof(Proof::Detached(Box::new(DetachedProof {
            session_id: self.session_id.clone(),
            key_envelope: self.key_envelope.clone(),
            source: pair.source.clone(),
            source_blob: pair.source_blob.clone(),
            target: pair
                .target
                .map(|(observation, blob)| (observation.clone(), blob.clone())),
            association,
        })))
        .expand()
    }

    pub(in crate::policy_evidence) fn pair(
        &self,
        source: usize,
        association: Option<&CandidateAssociation>,
    ) -> Result<WitnessRef> {
        ensure!(
            association.is_none_or(|link| link.source == source),
            "Source is outside candidate coverage"
        );
        self.detached(
            source,
            association.map(|link| link.target),
            association.map(|link| AssociationProof::Pair(link.authentication.clone())),
        )
    }

    pub(in crate::policy_evidence) fn pair_group(
        &self,
        source: usize,
        group: &CandidateGroup,
    ) -> Result<WitnessRef> {
        ensure!(
            group.sources.contains(&source),
            "Source is outside candidate coverage"
        );
        self.detached(
            source,
            Some(group.target),
            Some(AssociationProof::Group {
                target: self
                    .targets
                    .get(group.target)
                    .context("candidate Target missing")?
                    .id
                    .clone(),
                sources: self
                    .group_sources(group)?
                    .into_iter()
                    .map(str::to_owned)
                    .collect(),
                authentication: group.authentication.clone(),
            }),
        )
    }
}

impl PairProof {
    fn pair(&self) -> Result<Pair<'_>> {
        match &self.0 {
            Proof::Verified { catalog, link } => {
                let (source, target) = link.indices(&catalog.graph)?;
                catalog.graph.selection(source, target)
            }
            Proof::Detached(proof) => Ok(Pair {
                session_id: &proof.session_id,
                source: &proof.source,
                source_blob: &proof.source_blob,
                target: proof.target.as_ref().map(|(target, blob)| (target, blob)),
            }),
        }
    }

    fn expand(self) -> Result<WitnessRef> {
        let pair = self.pair()?;
        Ok(WitnessRef {
            id: pair.id(),
            metadata: pair.metadata()?,
            offset: pair.source_blob.offset,
            length: pair.source_blob.length,
            sha256: pair.source_blob.sha256.clone(),
            source_sha256: pair.source_blob.id.clone(),
            target_sha256: pair.target.map(|(_, blob)| blob.id.clone()),
            target_observation_id: pair.target.map(|(target, _)| target.id.clone()),
            proof: Some(self),
        })
    }

    pub(super) fn authenticate(&self, context: &Path) -> Result<Pair<'_>> {
        match &self.0 {
            Proof::Verified { catalog, .. } => {
                let key = catalog.graph.key(context)?;
                ensure!(
                    catalog.verified_for(&key)?,
                    "missing catalog authentication"
                );
            }
            Proof::Detached(proof) => proof.authenticate(context)?,
        }
        self.pair()
    }
}

impl Pair<'_> {
    fn metadata(&self) -> Result<WitnessMetadata> {
        let mut metadata = self.source.metadata.clone();
        if let Some((target, _)) = self.target {
            ensure!(
                compatible(&metadata, &target.metadata),
                "candidate association crosses Case, surface, resource or operation"
            );
            metadata.target_role = target.metadata.role;
            metadata.clocks.case.target = target.metadata.clocks.case.target;
            metadata.clocks.dependency.target = target.metadata.clocks.dependency.target;
            metadata.clocks.delivery.target = target.metadata.clocks.delivery.target;
        }
        Ok(metadata)
    }

    fn id(&self) -> String {
        self.target.map_or_else(
            || self.source.id.clone(),
            |(target, _)| format!("{}:{}", self.source.id, target.id),
        )
    }

    pub(super) fn check(&self, witness: &WitnessRef) -> Result<()> {
        ensure!(
            witness.id == self.id()
                && witness.metadata == self.metadata()?
                && witness.source_sha256 == self.source_blob.id
                && witness.target_sha256.as_deref()
                    == self.target.map(|(_, blob)| blob.id.as_str())
                && witness.target_observation_id.as_deref()
                    == self.target.map(|(target, _)| target.id.as_str())
                && witness.offset == self.source_blob.offset
                && witness.length == self.source_blob.length
                && witness.sha256 == self.source_blob.sha256,
            "policy witness metadata or payload reference differs from its authenticated observations"
        );
        witness.metadata.validate_roles(self.target.is_some())
    }
}

impl DetachedProof {
    fn authenticate(&self, key_context: &Path) -> Result<()> {
        let key = crate::request_headers::decrypt_evidence(
            key_context,
            &key_label(&self.session_id),
            &self.key_envelope,
        )?;
        ensure!(key.len() == 32, "invalid observation signing key");
        authenticate(
            &key,
            "source",
            &(
                &self.session_id,
                &self.source.id,
                &self.source.metadata,
                &self.source_blob,
            ),
            &self.source.authentication,
        )?;
        if let Some((target, blob)) = &self.target {
            target.metadata.validate()?;
            authenticate(
                &key,
                "target",
                &(&self.session_id, &target.id, &target.metadata, blob),
                &target.authentication,
            )?;
            match self
                .association
                .as_ref()
                .context("candidate association authentication is missing")?
            {
                AssociationProof::Pair(authentication) => authenticate(
                    &key,
                    "association",
                    &(&self.session_id, &self.source.id, &target.id),
                    authentication,
                )?,
                AssociationProof::Group {
                    target: id,
                    sources,
                    authentication,
                } => {
                    ensure!(
                        id == &target.id && sources.contains(&self.source.id),
                        "observation is outside candidate coverage"
                    );
                    authenticate(
                        &key,
                        "candidate-group",
                        &(&self.session_id, id, sources),
                        authentication,
                    )?;
                }
            }
        } else {
            ensure!(
                self.association.is_none(),
                "Source-only inventory has a candidate association"
            );
        }
        Ok(())
    }
}
