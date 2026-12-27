//! Immutable input verification retains signing-key witnesses for rule preflight.
mod input;
mod signed_input;
#[cfg(test)]
mod tests;
use super::*;
use crate::policy::{CompiledPolicy, NativeEffect};
use crate::request_rules::{SourceScope, keys};
use anyhow::ensure;
use serde_json::Value;
use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
};

pub struct SourceInputCase<'a> {
    pub id: &'a str,
    pub dir: &'a Path,
    pub request: &'a Value,
}
#[derive(Default)]
pub struct SourceInputValidation {
    pub rules: BTreeMap<String, usize>,
    pub key_witnesses: BTreeSet<(PathBuf, String)>,
}

/// Rule IDs are unique within a compiled policy. Keep the startup snapshot
/// private to this preflight and recheck every key that supplies evidence.
struct SigningInputs<'a> {
    root: &'a Path,
    keys: BTreeMap<String, keys::ResolvedSigningKey>,
}

impl SigningInputs<'_> {
    fn resolve(&mut self, id: &str, source: &keys::SigningKeySource) -> Result<&[u8]> {
        use std::collections::btree_map::Entry;
        let key = match self.keys.entry(id.to_owned()) {
            Entry::Occupied(entry) => entry.into_mut(),
            Entry::Vacant(entry) => entry.insert(keys::resolve(self.root, source)?),
        };
        Ok(key.bytes())
    }

    fn finish(self, checked: &mut SourceInputValidation) -> Result<()> {
        for (rule, key) in self.keys {
            if checked.rules.contains_key(&rule) {
                key.ensure_current()?;
                checked.key_witnesses.extend(key.witnesses().cloned());
            }
        }
        Ok(())
    }
}

pub fn validate_source_inputs(
    compiled: &CompiledPolicy,
    selected: &BTreeSet<String>,
    target_root: &Path,
    cases: &[SourceInputCase<'_>],
) -> Result<SourceInputValidation> {
    let mut checked = SourceInputValidation::default();
    let mut identities = BTreeSet::new();
    let mut signing = SigningInputs {
        root: target_root,
        keys: BTreeMap::new(),
    };
    let inputs: Vec<_> = compiled
        .native
        .iter()
        .filter(|native| {
            matches!(
                native.rule.effect,
                NativeEffect::InputJwt(_) | NativeEffect::InputSignedTimestamp(_)
            )
        })
        .collect();
    let mut jwt = input::JwtInputs::prepare(&inputs)?;
    for case in cases {
        ensure!(
            identities.insert(case.id),
            "duplicate Source input Case identity"
        );
        if inputs.is_empty() {
            continue;
        }
        let path = super::super::pattern::uri_path(
            case.request["uri"]
                .as_str()
                .context("Source input URI is absent")?,
        );
        let scope = SourceScope::with_path(case.request, path);
        let matching: Vec<_> = inputs
            .iter()
            .copied()
            .filter(|native| scope.matches(&native.rule.selector, native.rule.when.as_ref()))
            .collect();
        if matching.is_empty() {
            continue;
        }
        // A caller may retain protected evidence or its decrypted Source view.
        // Authenticate exactly the same file bytes for every matching rule.
        let path = case.dir.join("request.json");
        let original = crate::json_value::parse_document(&std::fs::read(&path)?)?;
        let view = crate::request_headers::ReplayRequest::from_protected(&original, &path)?;
        let source = view.as_value();
        ensure!(
            *case.request == original || case.request == source,
            "Source input request differs from its immutable recording"
        );
        jwt.validate(&matching, source, &mut signing, &mut checked)?;
        signed_input::validate(&matching, source, &mut signing, &mut checked)?;
    }
    signing.finish(&mut checked)?;
    for native in compiled
        .native
        .iter()
        .filter(|native| selected.contains(&native.rule.id))
    {
        if matches!(
            native.rule.effect,
            NativeEffect::InputJwt(_) | NativeEffect::InputSignedTimestamp(_)
        ) {
            ensure!(
                checked
                    .rules
                    .get(&native.rule.id)
                    .is_some_and(|count| *count > 0),
                "input rule {:?} has no complete positive Source evidence",
                native.rule.id
            );
        }
    }
    Ok(checked)
}
