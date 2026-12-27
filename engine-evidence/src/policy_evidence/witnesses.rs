//! Borrow compact inventory metadata; expand proofs only after selection.
use super::v2::{Link, SourceObservation};
use super::*;
use std::borrow::Cow;

pub struct WitnessEntries<'a> {
    manifest: &'a WitnessManifest,
    legacy: std::slice::Iter<'a, WitnessRef>,
    graph: Option<&'a ObservationGraph>,
    association: usize,
    source: usize,
    group: usize,
    member: usize,
}

#[derive(Clone, Copy)]
pub struct WitnessEntry<'a>(Entry<'a>);

#[derive(Clone, Copy)]
enum Entry<'a> {
    Legacy(&'a WitnessRef),
    Observation {
        manifest: &'a WitnessManifest,
        link: Link,
        source: &'a SourceObservation,
        target: Option<usize>,
    },
}

pub struct WitnessIndex<'a> {
    entries: std::collections::BTreeMap<(Surface, SourceIdentity), Vec<WitnessEntry<'a>>>,
}
impl<'a> WitnessIndex<'a> {
    pub(super) fn new(manifest: &'a WitnessManifest) -> Result<Self> {
        let mut entries = std::collections::BTreeMap::<_, Vec<_>>::new();
        for entry in manifest.witness_entries()? {
            let entry = entry?;
            if entry.has_target() {
                let metadata = entry.metadata();
                entries
                    .entry((metadata.surface, metadata.source.clone()))
                    .or_default()
                    .push(entry);
            }
        }
        Ok(Self { entries })
    }
    pub fn for_source(
        &self,
        surface: Surface,
        source: &SourceIdentity,
    ) -> impl Iterator<Item = WitnessEntry<'a>> + '_ {
        self.entries
            .get(&(surface, source.clone()))
            .into_iter()
            .flatten()
            .copied()
    }
}

impl<'a> WitnessEntries<'a> {
    pub(super) fn new(manifest: &'a WitnessManifest) -> Result<Self> {
        let graph = if matches!(manifest.version, 2..=4) {
            Some(manifest.graph().context("missing observation graph")?)
        } else {
            None
        };
        Ok(Self {
            manifest,
            legacy: if graph.is_some() {
                [].iter()
            } else {
                manifest.witnesses.iter()
            },
            graph,
            association: 0,
            source: 0,
            group: 0,
            member: 0,
        })
    }
}

impl<'a> Iterator for WitnessEntries<'a> {
    type Item = Result<WitnessEntry<'a>>;

    // A discovery cursor addresses entries, not groups. Skip complete groups
    // by their signed lengths without looking up the skipped Source rows.
    fn nth(&mut self, mut skip: usize) -> Option<Self::Item> {
        fn advance(position: &mut usize, length: usize, skip: &mut usize) {
            let count = (*skip).min(length - *position);
            *position += count;
            *skip -= count;
        }

        let Some(graph) = self.graph else {
            return self
                .legacy
                .nth(skip)
                .map(|witness| Ok(WitnessEntry(Entry::Legacy(witness))));
        };
        advance(&mut self.association, graph.associations.len(), &mut skip);
        while skip > 0
            && let Some(group) = graph.groups.get(self.group)
        {
            advance(&mut self.member, group.sources.len(), &mut skip);
            if self.member == group.sources.len() {
                self.group += 1;
                self.member = 0;
            }
        }
        advance(&mut self.source, graph.sources.len(), &mut skip);
        self.next()
    }

    fn next(&mut self) -> Option<Self::Item> {
        let Some(graph) = self.graph else {
            return self
                .legacy
                .next()
                .map(|witness| Ok(WitnessEntry(Entry::Legacy(witness))));
        };
        // Keep the original ordering: candidates first, then Source-only inventory.
        let link = if self.association < graph.associations.len() {
            let index = self.association;
            self.association += 1;
            Link::Association(index)
        } else {
            while let Some(group) = graph.groups.get(self.group) {
                if self.member < group.sources.len() {
                    break;
                }
                self.group += 1;
                self.member = 0;
            }
            if self.group < graph.groups.len() {
                let member = self.member;
                self.member += 1;
                Link::Member {
                    group: self.group,
                    member,
                }
            } else {
                graph.sources.get(self.source)?;
                let index = self.source;
                self.source += 1;
                Link::Source(index)
            }
        };
        Some(link.indices(graph).and_then(|(index, target)| {
            let source = graph
                .sources
                .get(index)
                .context("Source observation reference is missing")?;
            Ok(WitnessEntry(Entry::Observation {
                manifest: self.manifest,
                link,
                source,
                target,
            }))
        }))
    }
}

impl<'a> WitnessEntry<'a> {
    /// Canonical Source metadata deliberately carries no Target role. Read the
    /// paired observation without expanding its complete protected payload.
    pub fn target_role(&self) -> TargetRole {
        match self.0 {
            Entry::Legacy(witness) => witness.metadata.target_role,
            Entry::Observation {
                manifest, target, ..
            } => target
                .and_then(|index| manifest.graph()?.targets.get(index))
                .map_or(TargetRole::Unavailable, |target| target.metadata.role),
        }
    }

    pub fn target_observation_id(&self) -> Option<&'a str> {
        match self.0 {
            Entry::Legacy(witness) => witness.target_observation_id.as_deref(),
            Entry::Observation {
                manifest, target, ..
            } => manifest
                .graph()?
                .targets
                .get(target?)
                .map(|target| target.id.as_str()),
        }
    }

    pub fn metadata(&self) -> &WitnessMetadata {
        match self.0 {
            Entry::Legacy(witness) => &witness.metadata,
            Entry::Observation { source, .. } => &source.metadata,
        }
    }

    pub fn source_sha256(&self) -> Result<&str> {
        match self.0 {
            Entry::Legacy(witness) => Ok(&witness.source_sha256),
            Entry::Observation {
                manifest, source, ..
            } => Ok(&manifest
                .graph()
                .context("missing observation graph")?
                .blobs
                .get(source.blob)
                .context("Source payload reference is missing")?
                .id),
        }
    }

    pub fn has_target(&self) -> bool {
        match self.0 {
            Entry::Legacy(witness) => witness.target_sha256.is_some(),
            Entry::Observation { target, .. } => target.is_some(),
        }
    }

    pub fn expand(self) -> Result<Cow<'a, WitnessRef>> {
        match self.0 {
            Entry::Legacy(witness) => Ok(Cow::Borrowed(witness)),
            Entry::Observation { manifest, link, .. } => link.expand(manifest).map(Cow::Owned),
        }
    }
}
