//! Bounded identity correspondences shared by physical resource positions.
//! Parsing and hashing are prepared before acquiring a runtime store mutex.
use std::collections::BTreeMap;

use anyhow::{Context, Result, ensure};
use ring::digest::{self, Context as Sha256Context, SHA256};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::position::fingerprint;

mod references;
pub use references::SessionReferences;

pub const MAX_CASE_ENTITIES: usize = 4096;
const MAX_RUN_ENTITIES: usize = 32768;
const MAX_SESSION_ENTITIES: usize = 262_144;
pub const MAX_CASE_POSITIONS: usize = 65_536;
const MAX_RUN_POSITIONS: usize = 1_048_576;
const SESSION_ENTITIES_PER_DEPENDENCY: usize = 8;
const MAX_PROPOSAL_PAIRS: usize = MAX_CASE_ENTITIES + MAX_CASE_POSITIONS;
const MAX_PROPOSAL_BYTES: usize = 16 * 1024 * 1024;
const MAX_CASE_BYTES: usize = 16 * 1024 * 1024;
const MAX_RUN_BYTES: usize = 64 * 1024 * 1024;
type Fingerprint = [u8; 32];
const FINGERPRINT_HEX_LEN: usize = 2 * std::mem::size_of::<Fingerprint>();

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum IdentityScope {
    Case(String),
    Session,
}

impl IdentityScope {
    fn validate(&self) -> Result<()> {
        if let Self::Case(case) = self {
            ensure!(
                !case.is_empty() && case.len() <= 512,
                "invalid identity case scope"
            );
        }
        Ok(())
    }
}

/// Private control/runtime data. Never include tokens in diagnostic reports.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct IdentityPair {
    // Canonical JSON scalars preserve string/number types and full prefixes.
    // These private keys are never authored or included in public reports.
    pub source: String,
    pub target: String,
    /// Comparison-only pairs contain typed fingerprints and a logical position.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub position: Option<String>,
}

impl std::fmt::Debug for IdentityPair {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("IdentityPair")
            .finish_non_exhaustive()
    }
}

#[derive(Clone)]
struct PreparedPair {
    pair: IdentityPair,
    source: Fingerprint,
    target: Fingerprint,
}

fn valid_fingerprint(value: &str) -> bool {
    value.len() == FINGERPRINT_HEX_LEN
        && value
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

impl PreparedPair {
    fn prepare(pair: IdentityPair) -> Result<Self> {
        let exact = pair.source == pair.target;
        if let Some(position) = &pair.position {
            let at_position = |scalar: &str| -> Result<Fingerprint> {
                ensure!(
                    valid_fingerprint(position) && valid_fingerprint(scalar),
                    "invalid positional identity fingerprint"
                );
                let mut digest = Sha256Context::new(&SHA256);
                digest.update(b"traffic.replay.positional-scalar.v1");
                digest.update(position.as_bytes());
                digest.update(scalar.as_bytes());
                Ok(fingerprint(digest.finish()))
            };
            let source = at_position(&pair.source)?;
            let target = if exact {
                source
            } else {
                at_position(&pair.target)?
            };
            return Ok(Self {
                source,
                target,
                pair,
            });
        }
        let mut representation = None;
        for encoded in std::iter::once(&pair.source).chain((!exact).then_some(&pair.target)) {
            ensure!(
                encoded.len() <= super::MAX_STRING_BYTES * 6 + 2,
                "identity scalar exceeds its bounded representation"
            );
            let value: Value = serde_json::from_str(encoded)
                .context("identity scalar requires its complete typed representation")?;
            if !exact {
                ensure!(
                    value.is_i64()
                        || value.is_u64()
                        || value.as_str().is_some_and(|text| !text.is_empty()),
                    "non-generated scalar identities only permit exact anchors"
                );
            }
            let scalar_type = std::mem::discriminant(&value);
            ensure!(
                representation.is_none_or(|previous| previous == scalar_type),
                "identity scalar representation changed"
            );
            representation = Some(scalar_type);
            ensure!(
                super::key(&value, "").is_ok_and(|canonical| canonical == *encoded),
                "identity scalar requires its complete typed representation"
            );
        }
        let source = fingerprint(digest::digest(&SHA256, pair.source.as_bytes()));
        let target = if exact {
            source
        } else {
            fingerprint(digest::digest(&SHA256, pair.target.as_bytes()))
        };
        Ok(Self {
            source,
            target,
            pair,
        })
    }

    fn injective(&self) -> bool {
        self.pair.position.is_none()
    }
}

#[derive(Clone)]
pub struct IdentityDecision {
    scope: IdentityScope,
    pairs: Vec<PreparedPair>,
}

impl std::fmt::Debug for IdentityDecision {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("IdentityDecision")
            .field("pairs", &self.pairs.len())
            .finish_non_exhaustive()
    }
}

impl IdentityDecision {
    pub fn is_empty(&self) -> bool {
        self.pairs.is_empty()
    }

    pub fn retained_bytes(&self) -> usize {
        self.pairs.capacity() * std::mem::size_of::<PreparedPair>()
            + self
                .pairs
                .iter()
                .map(|pair| pair.pair.source.capacity() + pair.pair.target.capacity())
                .sum::<usize>()
    }

    /// Check a single response in isolation, before it is sent to the session.
    /// Equal positional pairs can never contradict one another in an empty
    /// store. Keep every pair for the independent check against session state.
    pub fn response_is_consistent(case: &str, pairs: &[IdentityPair]) -> Result<bool> {
        if pairs.len() <= MAX_CASE_POSITIONS
            && pairs.len() <= MAX_PROPOSAL_BYTES / (2 * FINGERPRINT_HEX_LEN)
            && pairs.iter().all(|pair| {
                pair.position.as_deref().is_some_and(valid_fingerprint)
                    && pair.source == pair.target
                    && valid_fingerprint(&pair.source)
            })
        {
            IdentityScope::Case(case.into()).validate()?;
            return Ok(true);
        }
        let proposal = Self::prepare(case, pairs.to_vec())?;
        Ok(IdentityStore::default().validate(&proposal).is_ok())
    }

    pub fn prepare(case: &str, pairs: Vec<IdentityPair>) -> Result<Self> {
        Self::prepare_in_scope(IdentityScope::Case(case.into()), pairs)
    }

    pub fn prepare_in_scope(scope: IdentityScope, pairs: Vec<IdentityPair>) -> Result<Self> {
        scope.validate()?;
        ensure!(
            pairs.len() <= MAX_PROPOSAL_PAIRS,
            "identity proposal bound exceeded"
        );
        ensure!(
            pairs
                .iter()
                .map(|pair| pair.source.len() + pair.target.len())
                .sum::<usize>()
                <= MAX_PROPOSAL_BYTES,
            "identity proposal byte bound exceeded"
        );
        Ok(Self {
            scope,
            pairs: pairs
                .into_iter()
                .map(PreparedPair::prepare)
                .collect::<Result<_>>()?,
        })
    }

    pub fn merge(&mut self, other: Self) -> Result<()> {
        ensure!(
            self.scope == other.scope,
            "identity proposals have different scopes"
        );
        ensure!(
            self.pairs.len() + other.pairs.len() <= MAX_PROPOSAL_PAIRS,
            "identity proposal bound exceeded"
        );
        ensure!(
            self.pairs
                .iter()
                .chain(&other.pairs)
                .map(|pair| pair.pair.source.len() + pair.pair.target.len())
                .sum::<usize>()
                <= MAX_PROPOSAL_BYTES,
            "identity proposal byte bound exceeded"
        );
        self.pairs.extend(other.pairs);
        Ok(())
    }
}

#[derive(Default)]
struct Bindings {
    reference_keys: references::KeyFilter,
    forward: BTreeMap<Fingerprint, (Fingerprint, Box<str>)>,
    reverse: BTreeMap<Fingerprint, Fingerprint>,
    positions: BTreeMap<Fingerprint, Fingerprint>,
    entities: usize,
    bytes: usize,
}

impl Bindings {
    fn committed_target(&self, pair: &PreparedPair) -> Option<Fingerprint> {
        if pair.injective() {
            self.forward.get(&pair.source).map(|(target, _)| *target)
        } else {
            self.positions.get(&pair.source).copied()
        }
    }
}

#[derive(Default)]
pub struct IdentityStore {
    scopes: BTreeMap<IdentityScope, Bindings>,
    session_limit: Option<usize>,
    entities: usize,
    positions: usize,
    bytes: usize,
    revision: u64,
}

pub struct IdentityPreview {
    decision: IdentityDecision,
    forward: BTreeMap<Fingerprint, usize>,
}

impl IdentityPreview {
    fn target(&self, source: &Fingerprint) -> Option<(Fingerprint, &str)> {
        let pair = &self.decision.pairs[*self.forward.get(source)?];
        Some((pair.target, &pair.pair.target))
    }
}

impl std::fmt::Debug for IdentityStore {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("IdentityStore")
            .field("scopes", &self.scopes.len())
            .field("entities", &self.entities)
            .finish()
    }
}

impl IdentityStore {
    /// Identifies the current committed correspondences available for delivery.
    pub fn revision(&self) -> u64 {
        self.revision
    }

    fn advance_revision(&mut self) {
        self.revision = self
            .revision
            .checked_add(1)
            .expect("identity revision overflow");
    }

    /// Only an authenticated finite Session plan may configure this scope.
    pub fn configure_session(&mut self, dependency_count: usize) -> Result<()> {
        ensure!(
            self.session_limit.is_none(),
            "identity Session scope is already configured"
        );
        self.session_limit = Some(
            dependency_count
                .saturating_mul(SESSION_ENTITIES_PER_DEPENDENCY)
                .clamp(MAX_RUN_ENTITIES, MAX_SESSION_ENTITIES),
        );
        Ok(())
    }

    pub fn begin_case(&mut self, case: &str) {
        if let Some(case) = self.scopes.remove(&IdentityScope::Case(case.into())) {
            self.entities -= case.entities;
            self.positions -= case.positions.len();
            self.bytes -= case.bytes;
            self.advance_revision();
        }
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn has_case(&self, case: &str) -> bool {
        self.scopes
            .get(&IdentityScope::Case(case.into()))
            .is_some_and(|case| case.entities > 0 || !case.positions.is_empty())
    }

    /// Validate committed correspondences plus a small proposal-local overlay.
    /// No state changes are visible until `commit` validates every pair again.
    pub fn validate(&self, decision: &IdentityDecision) -> Result<()> {
        self.validate_with_preview(decision, None)
    }

    /// A speculative request match may not assign an already exact value
    /// to a new Source scalar at the same position.
    pub fn validate_inferred_request(
        &self,
        decision: &IdentityDecision,
        preview: Option<&IdentityPreview>,
    ) -> Result<()> {
        self.inferred_request_mapping_cost(decision, preview)
            .map(|_| ())
    }

    /// Count only newly proposed, unequal correspondences. Exact anchors and
    /// mappings proven by a previous exchange are free when ranking requests.
    pub fn inferred_request_mapping_cost(
        &self,
        decision: &IdentityDecision,
        preview: Option<&IdentityPreview>,
    ) -> Result<usize> {
        self.validate_proposal(decision, preview, true)
    }

    pub fn validate_with_preview(
        &self,
        decision: &IdentityDecision,
        preview: Option<&IdentityPreview>,
    ) -> Result<()> {
        self.validate_proposal(decision, preview, false).map(|_| ())
    }

    fn validate_proposal(
        &self,
        decision: &IdentityDecision,
        preview: Option<&IdentityPreview>,
        inferred_request: bool,
    ) -> Result<usize> {
        ensure!(
            preview.is_none_or(|preview| preview.decision.scope == decision.scope),
            "identity proposals have different scopes"
        );
        let staged = preview
            .into_iter()
            .flat_map(|preview| &preview.decision.pairs);
        ensure!(
            preview.map_or(0, |preview| preview.decision.pairs.len()) + decision.pairs.len()
                <= MAX_PROPOSAL_PAIRS
                && staged
                    .clone()
                    .chain(&decision.pairs)
                    .map(|pair| pair.pair.source.len() + pair.pair.target.len())
                    .sum::<usize>()
                    <= MAX_PROPOSAL_BYTES,
            "identity proposal bound exceeded"
        );
        let bindings = self.scopes.get(&decision.scope);
        let mut forward = BTreeMap::new();
        let mut reverse = BTreeMap::new();
        let mut added = 0;
        let mut added_positions = 0;
        let mut added_bytes = 0;
        let mut new_mappings = 0;
        let staged_count = preview.map_or(0, |p| p.decision.pairs.len());
        for (index, pair) in staged.chain(&decision.pairs).enumerate() {
            let source = pair.source;
            let target = pair.target;
            let committed = bindings.and_then(|scope| scope.committed_target(pair));
            ensure!(
                committed.is_none_or(|previous| previous == target)
                    && forward
                        .get(&source)
                        .is_none_or(|target| target == &pair.target)
                    && (!pair.injective()
                        || (bindings
                            .and_then(|scope| scope.reverse.get(&target))
                            .is_none_or(|previous| previous == &source)
                            && reverse
                                .get(&target)
                                .is_none_or(|previous| previous == &source))),
                "identity equality relationship changed"
            );
            let inferred = inferred_request && index >= staged_count && source != target;
            if inferred && committed.is_none() && !pair.injective() {
                ensure!(
                    bindings.and_then(|b| b.positions.get(&target)) != Some(&target),
                    "inferred request value belongs to an exact Source anchor"
                );
            }
            if committed.is_none() && !forward.contains_key(&source) {
                new_mappings += usize::from(inferred);
                if pair.injective() {
                    added += 1;
                    added_bytes += pair.pair.target.len();
                } else {
                    added_positions += 1;
                }
            }
            forward.insert(source, pair.target);
            if pair.injective() {
                reverse.insert(target, source);
            }
        }
        let scope_entities = bindings.map_or(0, |scope| scope.entities) + added;
        match &decision.scope {
            IdentityScope::Session => {
                let limit = self
                    .session_limit
                    .context("identity Session scope is not configured")?;
                ensure!(
                    scope_entities <= limit,
                    "identity relationship exceeds {limit} entities per session"
                );
            }
            IdentityScope::Case(_) => {
                ensure!(
                    bindings.map_or(0, |scope| scope.positions.len()) + added_positions
                        <= MAX_CASE_POSITIONS,
                    "positional identity count exceeds its case bound"
                );
                ensure!(
                    scope_entities <= MAX_CASE_ENTITIES,
                    "identity relationship exceeds 4096 entities per case"
                );
                let session_entities = self
                    .scopes
                    .get(&IdentityScope::Session)
                    .map_or(0, |scope| scope.entities);
                ensure!(
                    self.entities - session_entities + added <= MAX_RUN_ENTITIES,
                    "identity relationship exceeds 32768 entities per replay"
                );
                ensure!(
                    bindings.map_or(0, |scope| scope.bytes) + added_bytes <= MAX_CASE_BYTES,
                    "identity relationship exceeds its per-case byte bound"
                );
            }
        }
        ensure!(
            self.bytes + added_bytes <= MAX_RUN_BYTES,
            "identity relationship exceeds its replay byte bound"
        );
        ensure!(
            self.positions + added_positions <= MAX_RUN_POSITIONS,
            "positional identity count exceeds its replay bound"
        );
        Ok(new_mappings)
    }

    /// Index only the candidate's staged relationships. Committed tokens are
    /// read from this store, and a later commit revalidates both directions.
    pub fn preview(
        &self,
        mut decision: IdentityDecision,
        previous: Option<&IdentityPreview>,
    ) -> Result<IdentityPreview> {
        if let Some(previous) = previous {
            let mut combined = previous.decision.clone();
            combined.merge(decision)?;
            decision = combined;
        }
        self.validate(&decision)?;
        let forward = decision
            .pairs
            .iter()
            .enumerate()
            .map(|(index, pair)| (pair.source, index))
            .collect();
        Ok(IdentityPreview { decision, forward })
    }

    pub fn contains_pair(&self, case: &str, pair: IdentityPair) -> Result<bool> {
        self.contains_pair_in_scope(&IdentityScope::Case(case.into()), pair, None)
    }

    pub fn contains_pair_in_scope(
        &self,
        scope: &IdentityScope,
        pair: IdentityPair,
        preview: Option<&IdentityPreview>,
    ) -> Result<bool> {
        let pair = PreparedPair::prepare(pair)?;
        if !pair.injective() {
            return Ok(self
                .scopes
                .get(scope)
                .and_then(|bindings| bindings.committed_target(&pair))
                .or_else(|| {
                    let preview = preview.filter(|preview| &preview.decision.scope == scope)?;
                    preview.target(&pair.source).map(|(target, _)| target)
                })
                == Some(pair.target));
        }
        Ok(self
            .target(scope, &pair.source, preview)
            .is_some_and(|(target, _)| target == pair.target))
    }

    /// Read the complete Target representation of an already observed value.
    pub fn observed_target<'a>(
        &'a self,
        scope: &IdentityScope,
        source: &PreparedIdentityLookup,
        preview: Option<&'a IdentityPreview>,
    ) -> Option<&'a str> {
        self.target(scope, &source.0, preview)
            .map(|(_, encoded)| encoded)
    }

    /// Recheck a previously validated delivery proposal against committed Session
    /// state. The producer has already validated the pairs as one proposal.
    pub fn prefetched_session_identity_is_current(&self, decision: &IdentityDecision) -> bool {
        let Some(limit) = self.session_limit else {
            return false;
        };
        if decision.scope != IdentityScope::Session {
            return false;
        }
        let bindings = self.scopes.get(&IdentityScope::Session);
        let mut new_entities = 0usize;
        let mut new_positions = 0usize;
        let mut new_bytes = 0usize;
        for pair in &decision.pairs {
            if let Some(target) = bindings.and_then(|scope| scope.committed_target(pair)) {
                if target != pair.target {
                    return false;
                }
                continue;
            }
            if !pair.injective() {
                new_positions += 1;
                continue;
            }
            if bindings.is_some_and(|scope| scope.reverse.contains_key(&pair.target)) {
                return false;
            }
            // Duplicates conservatively count against capacity on this path.
            new_entities += 1;
            new_bytes = new_bytes.saturating_add(pair.pair.target.len());
        }
        bindings.map_or(0, |scope| scope.entities) + new_entities <= limit
            && self.bytes.saturating_add(new_bytes) <= MAX_RUN_BYTES
            && self.positions + new_positions <= MAX_RUN_POSITIONS
    }

    /// Check that a prefetched decision only repeats permanent Session pairs.
    /// A compatible but absent pair still requires ordered live publication.
    pub fn prefetched_session_identity_is_committed(&self, decision: &IdentityDecision) -> bool {
        if self.session_limit.is_none() || decision.scope != IdentityScope::Session {
            return false;
        }
        let bindings = self.scopes.get(&IdentityScope::Session);
        decision.pairs.iter().all(|pair| {
            bindings.and_then(|scope| scope.committed_target(pair)) == Some(pair.target)
        })
    }

    pub fn commit(&mut self, decision: IdentityDecision) -> Result<()> {
        self.validate(&decision)?;
        if decision.pairs.is_empty() {
            return Ok(());
        }
        let previous_entities = self.entities;
        let bindings = self.scopes.entry(decision.scope).or_default();
        for pair in decision.pairs {
            if !pair.injective() {
                if bindings
                    .positions
                    .insert(pair.source, pair.target)
                    .is_none()
                {
                    self.positions += 1;
                }
                continue;
            }
            if bindings.forward.contains_key(&pair.source) {
                continue;
            }
            bindings.reference_keys.include(&pair.pair.source);
            bindings.reference_keys.include(&pair.pair.target);
            bindings.bytes += pair.pair.target.len();
            self.bytes += pair.pair.target.len();
            bindings.reverse.insert(pair.target, pair.source);
            bindings
                .forward
                .insert(pair.source, (pair.target, pair.pair.target.into()));
            bindings.entities += 1;
            self.entities += 1;
        }
        if self.entities != previous_entities {
            self.advance_revision();
        }
        Ok(())
    }

    /// A recorded read is an input. Known entities deliver their Target token;
    /// an unknown historical entity is fixed to its delivered Source value.
    pub fn deliveries(
        &self,
        case: &str,
        selected: &[PreparedIdentityDelivery],
    ) -> Result<(Vec<Value>, IdentityDecision)> {
        self.deliveries_in_scope(IdentityScope::Case(case.into()), selected, None)
    }

    pub fn deliveries_in_scope(
        &self,
        scope: IdentityScope,
        selected: &[PreparedIdentityDelivery],
        preview: Option<&IdentityPreview>,
    ) -> Result<(Vec<Value>, IdentityDecision)> {
        scope.validate()?;
        ensure!(
            selected.len() <= MAX_PROPOSAL_PAIRS,
            "identity delivery proposal bound exceeded"
        );
        let mut values = Vec::with_capacity(selected.len());
        let mut pairs = Vec::with_capacity(selected.len());
        for selected in selected {
            let (target_hash, token) = self
                .target(&scope, &selected.source_hash, preview)
                .unwrap_or((selected.source_hash, selected.source.as_str()));
            let (value, pair) = selected.resolve(target_hash, token)?;
            values.push(value);
            pairs.push(pair);
        }
        let decision = IdentityDecision { scope, pairs };
        self.validate_with_preview(&decision, preview)?;
        Ok((values, decision))
    }

    /// Read only committed Session bindings, where a positive lookup is fixed
    /// for the duration of Replay. A missing binding must be resolved later.
    pub fn committed_session_delivery(
        &self,
        selected: Vec<PreparedIdentityDelivery>,
    ) -> Option<CommittedSessionDelivery> {
        let bindings = self.scopes.get(&IdentityScope::Session)?;
        let targets = selected
            .iter()
            .map(|identity| bindings.forward.get(&identity.source_hash).cloned())
            .collect::<Option<Vec<_>>>()?;
        Some(CommittedSessionDelivery { selected, targets })
    }

    fn target<'a>(
        &'a self,
        scope: &IdentityScope,
        source: &Fingerprint,
        preview: Option<&'a IdentityPreview>,
    ) -> Option<(Fingerprint, &'a str)> {
        self.scopes
            .get(scope)
            .and_then(|bindings| bindings.forward.get(source))
            .map(|(target, token)| (*target, token.as_ref()))
            .or_else(|| {
                preview
                    .filter(|preview| &preview.decision.scope == scope)?
                    .target(source)
            })
    }
}

/// An owned read of committed Session bindings. Typed validation and construction
/// of the proposal can run after the store guard has been released.
pub struct CommittedSessionDelivery {
    selected: Vec<PreparedIdentityDelivery>,
    targets: Vec<(Fingerprint, Box<str>)>,
}

impl CommittedSessionDelivery {
    pub fn resolve(self) -> Result<(Vec<Value>, IdentityDecision)> {
        ensure!(
            self.selected.len() <= MAX_PROPOSAL_PAIRS
                && self
                    .selected
                    .iter()
                    .zip(&self.targets)
                    .try_fold(0usize, |bytes, (source, (_, target))| {
                        bytes
                            .checked_add(source.source.len())?
                            .checked_add(target.len())
                    },)
                    .is_some_and(|bytes| bytes <= MAX_PROPOSAL_BYTES),
            "identity proposal bound exceeded"
        );
        let mut values = Vec::with_capacity(self.selected.len());
        let mut pairs = Vec::with_capacity(self.selected.len());
        for (source, (target_hash, token)) in self.selected.into_iter().zip(self.targets) {
            let (value, pair) = source.resolve(target_hash, &token)?;
            values.push(value);
            pairs.push(pair);
        }
        Ok((
            values,
            IdentityDecision {
                scope: IdentityScope::Session,
                pairs,
            },
        ))
    }
}

/// A complete string key prepared without imposing a legacy identity format.
#[derive(Clone, Copy)]
pub struct PreparedIdentityLookup(Fingerprint);

impl PreparedIdentityLookup {
    pub fn string(source: &str) -> Result<Self> {
        ensure!(
            source.len() <= super::MAX_STRING_BYTES,
            "identity scalar exceeds its bounded representation"
        );
        Ok(Self(fingerprint(digest::digest(
            &SHA256,
            serde_json::to_string(source)?.as_bytes(),
        ))))
    }
}

/// A complete Source value and an opaque validation policy supplied by its owner.
pub struct PreparedIdentityDelivery {
    source: String,
    source_hash: Fingerprint,
    policy: traffic_policy::PreparedPolicy,
}
impl PreparedIdentityDelivery {
    pub fn prepare(value: &Value, policy: traffic_policy::PreparedPolicy) -> Result<Self> {
        let source =
            super::key(value, "").map_err(|difference| anyhow::anyhow!(difference.reason))?;
        let prepared = Self {
            source_hash: fingerprint(digest::digest(&SHA256, source.as_bytes())),
            source,
            policy,
        };
        prepared.validate(value)?;
        Ok(prepared)
    }
    fn validate(&self, value: &Value) -> Result<()> {
        let value = serde_json::from_value(value.clone())?;
        ensure!(
            self.policy.applies(&value, &traffic_value::Value::Null)?,
            "identity representation is invalid"
        );
        Ok(())
    }

    fn resolve(&self, target_hash: Fingerprint, token: &str) -> Result<(Value, PreparedPair)> {
        let value = serde_json::from_str(token).context("invalid typed identity delivery")?;
        self.validate(&value)?;
        Ok((
            value,
            PreparedPair {
                pair: IdentityPair {
                    position: None,
                    source: self.source.clone(),
                    target: token.to_owned(),
                },
                source: self.source_hash,
                target: target_hash,
            },
        ))
    }
}

#[cfg(test)]
mod tests;
