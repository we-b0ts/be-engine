//! Format-driven comparison of authenticated text across decoded carriers.
use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
};

use sha2::{Digest, Sha256};
use traffic_contract::compare::{AnchorClocks, LeafObservations, RuleMetadata};
use traffic_jwt::{
    contract,
    nonce::DynamicClaim,
    verification::{PreparedKey, Token},
};

mod paths;
mod url;
pub use url::decode_uri_component;

pub const RULE_ID: &str = "builtin.auth";

pub struct Metadata<'a> {
    base: &'a dyn RuleMetadata,
    matcher: Option<Matcher>,
    positional_identities: bool,
    opaque_response_values: bool,
    preserve_empty_string_presence: bool,
}

impl<'a> Metadata<'a> {
    pub fn new(base: &'a dyn RuleMetadata, matcher: Option<Matcher>) -> Self {
        Self {
            base,
            matcher,
            positional_identities: false,
            opaque_response_values: false,
            preserve_empty_string_presence: false,
        }
    }

    pub fn for_plan(base: &'a dyn RuleMetadata, plan: &dyn crate::formats::FormatHost) -> Self {
        Self {
            base,
            matcher: plan.auth_matcher(),
            positional_identities: plan.infers_positional_identities(),
            opaque_response_values: plan.uses_opaque_response_values(),
            preserve_empty_string_presence: false,
        }
    }

    pub fn with_positional_identities(mut self, enabled: bool) -> Self {
        self.positional_identities = enabled;
        self
    }

    pub fn with_empty_string_presence(mut self, enabled: bool) -> Self {
        self.preserve_empty_string_presence = enabled;
        self
    }

    pub fn rules(&self) -> &dyn RuleMetadata {
        if self.matcher.is_some()
            || self.positional_identities
            || self.preserve_empty_string_presence
        {
            self
        } else {
            self.base
        }
    }
}

impl RuleMetadata for Metadata<'_> {
    fn policies(&self) -> &traffic_policy::PolicyRegistry {
        self.base.policies()
    }
    fn permits_scalar_composition(&self, rule: &str) -> bool {
        self.base.permits_scalar_composition(rule)
    }
    fn accepts_exact_time(&self, rule: &str) -> bool {
        self.base.accepts_exact_time(rule)
    }
    fn infers_positional_identities(&self) -> bool {
        self.positional_identities
    }
    fn preserves_empty_string_presence(&self) -> bool {
        self.opaque_response_values
            || self.preserve_empty_string_presence
            || self.base.preserves_empty_string_presence()
    }
    fn requires_unselected_text_authentication(&self, value: &str) -> bool {
        if self.opaque_response_values {
            return false;
        }
        authentication_candidate(value, self.matcher.as_ref())
    }

    fn compare_unselected_text(
        &self,
        source: &str,
        target: &str,
        clocks: AnchorClocks,
    ) -> Option<(&'static str, LeafObservations)> {
        self.matcher
            .as_ref()?
            .compare(source, target, Carrier::Value, clocks)
            .map(|observed| (RULE_ID, observed))
    }
}

#[derive(Clone, Copy)]
pub enum Carrier {
    Value,
    Authorization,
    QueryParameter,
}

#[derive(Clone, Default)]
pub struct Matcher {
    jwt: Option<Arc<Keyring>>,
}

impl std::fmt::Debug for Matcher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Matcher")
            .field(
                "jwt_profiles",
                &self.jwt.as_ref().map_or(0, |ring| ring.keys.len()),
            )
            .finish()
    }
}

struct Keyring {
    keys: Vec<PreparedKey>,
    verified: Mutex<HashMap<[u8; 32], Option<Arc<VerifiedToken>>>>,
}

struct VerifiedToken {
    profile: usize,
    header: serde_json::Value,
    stable_claims: serde_json::Value,
    time_claims: serde_json::Value,
    token_id: Option<serde_json::Value>,
}

impl Matcher {
    pub fn new(keys: Vec<PreparedKey>) -> Self {
        Self {
            jwt: (!keys.is_empty()).then(|| {
                Arc::new(Keyring {
                    keys,
                    verified: Mutex::default(),
                })
            }),
        }
    }

    pub fn recognizes_authorization(&self, source: &str) -> bool {
        self.jwt
            .as_ref()
            .is_some_and(|ring| ring.verify(authorization(source).1).is_some())
    }

    pub fn may_recognize_value(&self, source: &str) -> bool {
        self.jwt.is_some() && jwt_candidate(authorization(source).1)
            || url::signed_query_candidate(source, self.jwt.is_some())
    }

    pub fn requires_authentication(&self, value: &str) -> bool {
        authentication_candidate(value, Some(self))
    }

    pub fn compare(
        &self,
        source: &str,
        target: &str,
        carrier: Carrier,
        clocks: AnchorClocks,
    ) -> Option<LeafObservations> {
        match carrier {
            Carrier::Authorization => {
                let (a, source) = authorization(source);
                let (b, target) = authorization(target);
                (a.eq_ignore_ascii_case(b)).then_some(())?;
                self.jwt(source, target, clocks)
            }
            Carrier::QueryParameter => {
                const ENCODED_LIMIT: usize = 3 * 64 * 1024;
                if source.len() > ENCODED_LIMIT || target.len() > ENCODED_LIMIT {
                    return None;
                }
                let source = url::decoded_parameter(source)?;
                let target = url::decoded_parameter(target)?;
                self.compare(&source, &target, Carrier::Value, clocks)
            }
            Carrier::Value => {
                if self.jwt.is_some() {
                    let (scheme, token) = authorization(source);
                    if jwt_candidate(token) {
                        let (target_scheme, target) = authorization(target);
                        (scheme.eq_ignore_ascii_case(target_scheme)).then_some(())?;
                        return self.jwt(token, target, clocks);
                    }
                }
                if !url::signed_query_candidate(source, self.jwt.is_some()) {
                    return None;
                }
                url::compare(self, source, target, clocks)
            }
        }
    }

    fn jwt(&self, source: &str, target: &str, clocks: AnchorClocks) -> Option<LeafObservations> {
        let ring = self.jwt.as_ref()?;
        let a = ring.verify(source)?;
        let b = ring.verify(target)?;
        if a.profile != b.profile || a.header != b.header || a.stable_claims != b.stable_claims {
            return None;
        }
        let mut source_dates = a.time_claims.clone();
        let mut target_dates = b.time_claims.clone();
        let observation = clocks.observation();
        let anchors = observation.source.zip(observation.target).map(|(a, b)| {
            [
                traffic_contract::time::date_nanos(a),
                traffic_contract::time::date_nanos(b),
            ]
        });
        let dates = contract::compare_numeric_dates(
            &mut source_dates,
            &mut target_dates,
            anchors,
            traffic_contract::time::DEFAULT_TOLERANCE.as_nanos() as i128,
            contract::NumericDateMode::Format,
        )
        .ok()?;
        let mut observations = LeafObservations {
            time_validations: dates.time_validations,
            identities: vec![traffic_contract::identity::IdentityPair {
                position: None,
                source: serde_json::to_string(source).expect("string serialization"),
                target: serde_json::to_string(target).expect("string serialization"),
            }],
            ..Default::default()
        };
        match (&a.token_id, &b.token_id) {
            (Some(source), Some(target)) => {
                observations
                    .identities
                    .push(traffic_contract::identity::IdentityPair {
                        position: None,
                        source: source.to_string(),
                        target: target.to_string(),
                    });
            }
            (None, None) => {}
            _ => return None,
        }
        Some(observations)
    }
}

fn authentication_candidate(value: &str, matcher: Option<&Matcher>) -> bool {
    let (scheme, token) = authorization(value);
    !scheme.is_empty()
        || value.starts_with("AWS4-HMAC-SHA256 ")
        || token.starts_with("eyJ") && token.splitn(3, '.').count() == 3
        || matcher.map_or_else(
            || url::signed_query_candidate(value, false),
            |matcher| matcher.may_recognize_value(value),
        )
}

impl Keyring {
    fn verify(&self, raw: &str) -> Option<Arc<VerifiedToken>> {
        jwt_candidate(raw).then_some(())?;
        let cache_key = (raw.len() <= 8192).then(|| Sha256::digest(raw.as_bytes()).into());
        if let Some(key) = cache_key
            && let Some(cached) = self.verified.lock().ok()?.get(&key)
        {
            return cached.clone();
        }
        let result = self.verify_uncached(raw);
        if let Some(key) = cache_key
            && let Ok(mut verified) = self.verified.lock()
        {
            if verified.len() >= 256 {
                verified.clear();
            }
            verified.insert(key, result.clone());
        }
        result
    }

    fn verify_uncached(&self, raw: &str) -> Option<Arc<VerifiedToken>> {
        let mut token = Token::parse(raw)?;
        let mut matching = self
            .keys
            .iter()
            .enumerate()
            .filter(|(_, key)| key.verify(&token));
        let (profile, _) = matching.next()?;
        if matching.next().is_some() {
            return None;
        }
        let claims = token.claims.as_object_mut()?;
        let time_claims = ["iat", "nbf", "exp"]
            .into_iter()
            .filter_map(|name| claims.remove(name).map(|value| (name.to_owned(), value)))
            .collect();
        // JWT ID has protocol-defined identity semantics. Keep application
        // claims and unrecognized ID formats in the strict claim comparison.
        let token_id = if claims
            .get("jti")
            .and_then(serde_json::Value::as_str)
            .is_some_and(|id| DynamicClaim::Legacy("/jti".into()).accepts(id))
        {
            claims.remove("jti")
        } else {
            None
        };
        Some(Arc::new(VerifiedToken {
            profile,
            header: token.header,
            stable_claims: token.claims,
            time_claims: serde_json::Value::Object(time_claims),
            token_id,
        }))
    }
}

fn jwt_candidate(raw: &str) -> bool {
    if !(12..=64 * 1024).contains(&raw.len()) {
        return false;
    }
    let mut segments = raw.splitn(4, '.');
    matches!((segments.next(), segments.next(), segments.next(), segments.next()),
        (Some(a), Some(b), Some(c), None)
        if [a, b, c].into_iter().all(|part| !part.is_empty() && part.bytes().all(|byte|
            byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))))
}

fn authorization(raw: &str) -> (&str, &str) {
    if raw
        .as_bytes()
        .get(..7)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case(b"Bearer "))
    {
        (&raw[..6], &raw[7..])
    } else {
        ("", raw)
    }
}

#[cfg(test)]
mod tests;
