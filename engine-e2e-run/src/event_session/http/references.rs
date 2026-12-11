//! Carry verified primary response identifiers into later primary requests.
use std::collections::{BTreeMap, BTreeSet, btree_map::Entry};

use anyhow::Result;
use hyper::Uri;
use serde_json::Value;
use traffic_contract::identity::{IdentityPair, PositionalIdentities};

const MAX_RESPONSE_BYTES: usize = 1024 * 1024;
const MAX_REFERENCES: usize = 16_384;

#[derive(Default)]
pub(super) struct ResponseReferences {
    targets: BTreeMap<String, Option<String>>,
}

impl ResponseReferences {
    pub(super) fn observe(&mut self, source: &[u8], target: &[u8], proofs: &[IdentityPair]) {
        if source.len().max(target.len()) > MAX_RESPONSE_BYTES
            || !proofs.iter().any(|pair| pair.position.is_some())
            || self.targets.is_empty() && !proofs.iter().any(|pair| pair.source != pair.target)
        {
            return;
        }
        let (Ok(source), Ok(target)) = (
            serde_json::from_slice::<Value>(source),
            serde_json::from_slice::<Value>(target),
        ) else {
            return;
        };
        let proofs: BTreeSet<_> = proofs
            .iter()
            .filter(|pair| pair.position.is_some())
            .map(|pair| (pair.source.as_str(), pair.target.as_str()))
            .collect();
        self.observe_json(&source, &target, &proofs);
    }

    fn observe_json(&mut self, source: &Value, target: &Value, proofs: &BTreeSet<(&str, &str)>) {
        match (source, target) {
            (Value::Object(source), Value::Object(target)) => {
                for (key, source) in source {
                    if let Some(target) = target.get(key) {
                        self.observe_json(source, target, proofs);
                    }
                }
            }
            (Value::Array(source), Value::Array(target)) => {
                for (source, target) in source.iter().zip(target) {
                    self.observe_json(source, target, proofs);
                }
            }
            (Value::String(source), Value::String(target))
                if is_reference(source) && is_reference(target) =>
            {
                let fingerprint = PositionalIdentities::string_fingerprint;
                let source_key = fingerprint(source);
                let target_key = fingerprint(target);
                if proofs.contains(&(source_key.as_str(), target_key.as_str())) {
                    self.remember(source_key, target);
                }
            }
            _ => {}
        }
    }

    fn remember(&mut self, source: String, target: &str) {
        let room = self.targets.len() < MAX_REFERENCES;
        match self.targets.entry(source) {
            Entry::Vacant(entry) if room => {
                entry.insert(Some(target.to_owned()));
            }
            Entry::Occupied(mut entry) if entry.get().as_deref() != Some(target) => {
                entry.insert(None);
            }
            _ => {}
        }
    }

    fn replacement(&self, value: &str) -> Option<&str> {
        if !is_reference(value) {
            return None;
        }
        self.targets
            .get(&PositionalIdentities::string_fingerprint(value))?
            .as_deref()
            .filter(|target| *target != value)
    }

    pub(super) fn rewrite(&self, uri: &mut Uri) -> Result<()> {
        if self.targets.is_empty() {
            return Ok(());
        }
        let mut rewritten = String::new();
        let mut changed = false;
        for (index, part) in uri.path().split('/').enumerate() {
            if index != 0 {
                rewritten.push('/');
            }
            if let Some(replacement) = self.replacement(part) {
                rewritten.push_str(replacement);
                changed = true;
            } else {
                rewritten.push_str(part);
            }
        }
        if let Some(query) = uri.query() {
            rewritten.push('?');
            for (index, part) in query.split('&').enumerate() {
                if index != 0 {
                    rewritten.push('&');
                }
                if let Some((key, replacement)) = part
                    .split_once('=')
                    .and_then(|(key, value)| self.replacement(value).map(|value| (key, value)))
                {
                    rewritten.push_str(key);
                    rewritten.push('=');
                    rewritten.push_str(replacement);
                    changed = true;
                } else {
                    rewritten.push_str(part);
                }
            }
        }
        if changed {
            let mut parts = uri.clone().into_parts();
            parts.path_and_query = Some(rewritten.parse()?);
            *uri = Uri::from_parts(parts)?;
        }
        Ok(())
    }
}

fn is_reference(value: &str) -> bool {
    (32..=256).contains(&value.len())
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        && value.bytes().any(|byte| byte.is_ascii_alphabetic())
        && value.bytes().any(|byte| byte.is_ascii_digit())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn proof(source: &str, target: &str) -> IdentityPair {
        IdentityPair {
            source: PositionalIdentities::string_fingerprint(source),
            target: PositionalIdentities::string_fingerprint(target),
            position: Some("verified-position".into()),
        }
    }

    #[test]
    fn verified_response_id_and_token_rewrite_only_whole_request_values() -> Result<()> {
        let source_id = "8708e77e-3527-464f-bf73-2fdd120f1e18";
        let target_id = "56261b55-3677-4acf-a4af-4465ebc48645";
        let source_token = "source_1CZ0kX7K44FpN36rpO5s4mN79h";
        let target_token = "target_vkeO2069Nsf7yLGJ6nYk0a7Vva";
        let source = json!({"id":source_id,"token":source_token,"other":source_id}).to_string();
        let target = json!({"id":target_id,"token":target_token,"other":"unverified"}).to_string();
        let mut references = ResponseReferences::default();
        references.observe(
            source.as_bytes(),
            target.as_bytes(),
            &[
                proof(source_id, target_id),
                proof(source_token, target_token),
            ],
        );
        let mut uri = format!(
            "/sessions/{source_id}/poll?token={source_token}&filter=a%2Bb&x=pre{source_token}"
        )
        .parse()?;
        references.rewrite(&mut uri)?;
        assert_eq!(
            uri.to_string(),
            format!(
                "/sessions/{target_id}/poll?token={target_token}&filter=a%2Bb&x=pre{source_token}"
            )
        );
        Ok(())
    }

    #[test]
    fn conflicting_verified_bindings_do_not_rewrite_an_input() -> Result<()> {
        let source = "8708e77e-3527-464f-bf73-2fdd120f1e18";
        let mut references = ResponseReferences::default();
        for target in [
            "56261b55-3677-4acf-a4af-4465ebc48645",
            "c8fed533-6a51-4c95-86be-fc31a7223469",
        ] {
            references.observe(
                json!(source).to_string().as_bytes(),
                json!(target).to_string().as_bytes(),
                &[proof(source, target)],
            );
        }
        let mut uri = format!("/sessions/{source}").parse()?;
        references.rewrite(&mut uri)?;
        assert_eq!(uri.path(), format!("/sessions/{source}"));
        Ok(())
    }
}
