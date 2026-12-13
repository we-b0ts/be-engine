//! Carry verified primary response identifiers into later primary requests.
mod body;
pub(super) use body::ALIASES;
use std::collections::{BTreeMap, BTreeSet, btree_map::Entry};

use anyhow::Result;
use hyper::Uri;
use serde_json::Value;
use traffic_contract::identity::{IdentityPair, PositionalIdentities};
use url::Url;

use crate::request_rules::jwt::url_query;

const MAX_RESPONSE_BYTES: usize = 1024 * 1024;
const MAX_REFERENCES: usize = 16_384;
const MAX_SIGNED_REFERENCE_BYTES: usize = 4096;

#[derive(PartialEq, Eq)]
struct Reference {
    target: String,
    query_name: Option<String>,
}

#[derive(Default)]
pub(super) struct ResponseReferences {
    targets: BTreeMap<String, Option<Reference>>,
}

impl ResponseReferences {
    pub(super) fn observe(&mut self, source: &[u8], target: &[u8], proofs: &[IdentityPair]) {
        if source.len().max(target.len()) > MAX_RESPONSE_BYTES
            || !proofs
                .iter()
                .any(|pair| pair.position.is_some() || declared_token(&pair.source).is_some())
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
        // Declared identities use canonical JSON tokens. A positional match
        // alone must never turn an arbitrary count into a URI reference.
        let declared: BTreeSet<_> = proofs
            .iter()
            .filter(|pair| pair.position.is_none())
            .filter_map(|pair| Some((declared_token(&pair.source)?, declared_token(&pair.target)?)))
            .collect();
        let proofs: BTreeSet<_> = proofs
            .iter()
            .filter(|pair| pair.position.is_some())
            .map(|pair| (pair.source.as_str(), pair.target.as_str()))
            .collect();
        if !proofs.is_empty() || !declared.is_empty() {
            self.observe_json(&source, &target, &proofs, &declared);
        }
    }

    fn observe_json(
        &mut self,
        source: &Value,
        target: &Value,
        proofs: &BTreeSet<(&str, &str)>,
        declared: &BTreeSet<(&str, &str)>,
    ) {
        match (source, target) {
            (Value::Object(source), Value::Object(target)) => {
                for (key, source) in source {
                    if let Some(target) = target.get(key) {
                        self.observe_json(source, target, proofs, declared);
                    }
                }
            }
            (Value::Array(source), Value::Array(target)) => {
                for (source, target) in source.iter().zip(target) {
                    self.observe_json(source, target, proofs, declared);
                }
            }
            (Value::String(source), Value::String(target)) => {
                if !declared.is_empty() && declared.contains(&(source.as_str(), target.as_str())) {
                    let key = PositionalIdentities::string_fingerprint(source);
                    if source != target || self.targets.contains_key(&key) {
                        self.remember(key, target, None);
                    }
                } else if is_reference(source) && is_reference(target) {
                    self.observe_pair(source, target, None, proofs);
                } else if source.contains('?') && target.contains('?') {
                    self.observe_url(source, target, proofs);
                }
            }
            _ => {}
        }
    }

    fn observe_url(&mut self, source: &str, target: &str, proofs: &BTreeSet<(&str, &str)>) {
        let (Ok(source), Ok(target)) = (Url::parse(source), Url::parse(target)) else {
            return;
        };
        if !matches!(source.scheme(), "http" | "https")
            || source.origin() != target.origin()
            || source.path() != target.path()
            || !source.username().is_empty()
            || !target.username().is_empty()
            || source.password().is_some()
            || target.password().is_some()
        {
            return;
        }
        for ((source_name, source), (target_name, target)) in
            source.query_pairs().zip(target.query_pairs())
        {
            if source_name == target_name
                && is_signed_reference(&source)
                && is_signed_reference(&target)
                && url_query::validate_parameter(&source_name).is_ok()
            {
                self.observe_pair(&source, &target, Some(&source_name), proofs);
            }
        }
    }

    fn observe_pair(
        &mut self,
        source: &str,
        target: &str,
        query_name: Option<&str>,
        proofs: &BTreeSet<(&str, &str)>,
    ) {
        let fingerprint = PositionalIdentities::string_fingerprint;
        let source = fingerprint(source);
        let target_key = fingerprint(target);
        if !proofs.contains(&(source.as_str(), target_key.as_str())) {
            return;
        }
        self.remember(source, target, query_name);
    }

    fn remember(&mut self, source: String, target: &str, query_name: Option<&str>) {
        let room = self.targets.len() < MAX_REFERENCES;
        let reference = || Reference {
            target: target.to_owned(),
            query_name: query_name.map(str::to_owned),
        };
        match self.targets.entry(source) {
            Entry::Vacant(entry) if room => {
                entry.insert(Some(reference()));
            }
            Entry::Occupied(mut entry)
                if entry.get().as_ref().is_some_and(|known| {
                    known.target != target || known.query_name.as_deref() != query_name
                }) =>
            {
                entry.insert(None);
            }
            _ => {}
        }
    }

    fn replacement(&self, value: &str) -> Option<&str> {
        if !is_opaque_token(value) && !positive_decimal(value) {
            return None;
        }
        let reference = self.lookup(value)?;
        (reference.query_name.is_none() && reference.target != value)
            .then_some(reference.target.as_str())
    }

    fn lookup(&self, value: &str) -> Option<&Reference> {
        self.targets
            .get(&PositionalIdentities::string_fingerprint(value))?
            .as_ref()
    }

    fn uri_replacement<'a>(
        &'a self,
        value: &str,
        mapped: &'a BTreeMap<&str, Option<String>>,
    ) -> Option<&'a str> {
        match mapped.get(value) {
            Some(Some(target)) => (target != value).then_some(target.as_str()),
            _ => self.replacement(value),
        }
    }

    fn signed_query_replacement(
        &self,
        name: &str,
        current: &str,
        original_uri: &str,
        outbound_uri: &str,
    ) -> Option<&str> {
        // Request rules may have re-signed the Source token. Match its
        // original value before replacing it with the verified Target token.
        let (_, source) = url_query::query_token_range(original_uri, name).ok()??;
        if !is_signed_reference(&source) {
            return None;
        }
        let reference = self.lookup(&source)?;
        if reference.query_name.as_deref() != Some(name) {
            return None;
        }
        // A repeated parameter has ambiguous input semantics.
        url_query::query_token_range(outbound_uri, name).ok()??;
        (reference.target != current).then_some(reference.target.as_str())
    }

    pub(super) fn rewrite(
        &self,
        uri: &mut Uri,
        original_uri: Option<&str>,
        mapped: &BTreeMap<&str, Option<String>>,
    ) -> Result<()> {
        if self.targets.is_empty() && !mapped.values().any(Option::is_some) {
            return Ok(());
        }
        let mut rewritten = String::new();
        let mut changed = false;
        for (index, part) in uri.path().split('/').enumerate() {
            if index != 0 {
                rewritten.push('/');
            }
            if let Some(replacement) = self.uri_replacement(part, mapped) {
                rewritten.push_str(replacement);
                changed = true;
            } else {
                rewritten.push_str(part);
            }
        }
        if let Some(query) = uri.query() {
            rewritten.push('?');
            let outbound_uri = uri.path_and_query().map(|path| path.as_str());
            for (index, part) in query.split('&').enumerate() {
                if index != 0 {
                    rewritten.push('&');
                }
                let replacement = part.split_once('=').and_then(|(key, value)| {
                    let replacement = if is_signed_reference(value) {
                        self.signed_query_replacement(key, value, original_uri?, outbound_uri?)
                    } else {
                        self.uri_replacement(value, mapped)
                    };
                    replacement.map(|value| (key, value))
                });
                if let Some((key, replacement)) = replacement {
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

fn is_signed_reference(value: &str) -> bool {
    if !(32..=MAX_SIGNED_REFERENCE_BYTES).contains(&value.len()) {
        return false;
    }
    let mut parts = value.splitn(3, '.');
    let base64url = |part: &str| {
        !part.is_empty()
            && part
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
    };
    parts.next().is_some_and(base64url)
        && parts.next().is_some_and(base64url)
        && parts.next().is_some_and(base64url)
}

fn positive_decimal(value: &str) -> bool {
    (1..=20).contains(&value.len())
        && !value.starts_with('0')
        && value.bytes().all(|b| b.is_ascii_digit())
}
fn declared_token(value: &str) -> Option<&str> {
    let text = value.strip_prefix('"')?.strip_suffix('"')?;
    (positive_decimal(text) || is_opaque_token(text)).then_some(text)
}

fn is_opaque_token(value: &str) -> bool {
    (32..=256).contains(&value.len())
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}

fn is_reference(value: &str) -> bool {
    is_opaque_token(value)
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
    fn declared_opaque_string_rewrites_a_later_query_without_positional_inference() -> Result<()> {
        let source = "a".repeat(43);
        let target = "b".repeat(43);
        let mut refs = ResponseReferences::default();
        refs.observe(
            json!({"ticket":source}).to_string().as_bytes(),
            json!({"ticket":target}).to_string().as_bytes(),
            &[IdentityPair {
                source: json!(source).to_string(),
                target: json!(target).to_string(),
                position: None,
            }],
        );
        let mut uri = format!("/check?ref={source}&other=x{source}").parse()?;
        refs.rewrite(&mut uri, None, &BTreeMap::new())?;
        assert_eq!(
            uri.to_string(),
            format!("/check?ref={target}&other=x{source}")
        );
        Ok(())
    }

    #[test]
    fn only_declared_decimal_strings_rewrite_complete_segments() -> Result<()> {
        let mut refs = ResponseReferences::default();
        let a = "1234567890123456789";
        let b = "98765432101234567";
        let source = json!({"nested":[a],"count":"10"}).to_string();
        let target = json!({"nested":[b],"count":"11"}).to_string();
        let mut uri = format!("/orders/{a}/10?ref={a}&suffix=x{a}").parse()?;
        refs.observe(
            source.as_bytes(),
            target.as_bytes(),
            &[
                IdentityPair {
                    source: json!(a).to_string(),
                    target: json!(b).to_string(),
                    position: None,
                },
                proof("10", "11"),
            ],
        );
        refs.rewrite(&mut uri, None, &BTreeMap::new())?;
        assert_eq!(
            uri.to_string(),
            format!("/orders/{b}/10?ref={b}&suffix=x{a}")
        );
        Ok(())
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
        references.rewrite(&mut uri, None, &BTreeMap::new())?;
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
        references.rewrite(&mut uri, None, &BTreeMap::new())?;
        assert_eq!(uri.path(), format!("/sessions/{source}"));
        Ok(())
    }

    #[test]
    fn verified_url_token_reuses_target_value_after_request_rules() -> Result<()> {
        let source = "eyJhbGciOiJIUzI1NiJ9.eyJpZCI6InNvdXJjZSJ9.source_sig";
        let target = "eyJhbGciOiJIUzI1NiJ9.eyJpZCI6InRhcmdldCJ9.target_sig";
        let reissued = "eyJhbGciOiJIUzI1NiJ9.eyJpZCI6InNvdXJjZSJ9.reissued_sig";
        let body = |token| {
            json!({"authorization_url":format!("https://example.test/open?state={token}")})
                .to_string()
        };
        let original = format!("/callback?state={source}&code=a%2Bb");
        let outbound = format!("/callback?state={reissued}&code=a%2Bb");
        let expected = format!("/callback?state={target}&code=a%2Bb");
        let mut references = ResponseReferences::default();
        let mut uri: Uri = outbound.parse()?;
        references.observe(
            body(source).as_bytes(),
            body(target).as_bytes(),
            &[proof("another-source", target)],
        );
        references.rewrite(&mut uri, Some(&original), &BTreeMap::new())?;
        assert_eq!(uri.to_string(), outbound);

        references.observe(
            body(source).as_bytes(),
            body(target).as_bytes(),
            &[proof(source, target)],
        );
        references.rewrite(&mut uri, Some(&original), &BTreeMap::new())?;
        assert_eq!(uri.to_string(), expected);

        for (original, outbound) in [
            (
                format!("/callback?other={source}"),
                format!("/callback?other={reissued}"),
            ),
            (
                format!("/callback?state={source}&state=another"),
                format!("/callback?state={reissued}&state=another"),
            ),
            (original, format!("{outbound}&state=another")),
        ] {
            let mut uri: Uri = outbound.parse()?;
            references.rewrite(&mut uri, Some(&original), &BTreeMap::new())?;
            assert_eq!(uri.to_string(), outbound);
        }
        Ok(())
    }
}
