//! Verify the immutable input token with the same startup key and JWS owner.
use super::*;
use crate::request_rules::{JwtProfile, JwtTokenLocation, jwt};

struct Input {
    location: JwtTokenLocation,
    profile: JwtProfile,
    // One successful, bounded compact token per rule and preflight. Startup
    // material is frozen until SigningInputs::finish. Never log these bytes.
    last_verified: Option<String>,
}

pub(super) struct JwtInputs(BTreeMap<String, Input>);

impl JwtInputs {
    pub(super) fn prepare(inputs: &[&CompiledNativeRule]) -> Result<Self> {
        let config = project_native(
            inputs
                .iter()
                .copied()
                .filter(|native| matches!(native.rule.effect, NativeEffect::InputJwt(_))),
        )?
        .document
        .request_rules
        .jwt;
        let mut rules = BTreeMap::new();
        for rule in config.rules {
            let location = rule.location()?;
            let profile = config
                .profiles
                .get(&rule.profile)
                .context("native input profile missing")?;
            rules.insert(
                rule.id,
                Input {
                    location,
                    profile: profile.clone(),
                    last_verified: None,
                },
            );
        }
        Ok(Self(rules))
    }

    pub(super) fn validate(
        &mut self,
        matching: &[&CompiledNativeRule],
        source: &Value,
        signing: &mut SigningInputs<'_>,
        checked: &mut SourceInputValidation,
    ) -> Result<()> {
        let mut rules = matching
            .iter()
            .filter(|native| matches!(native.rule.effect, NativeEffect::InputJwt(_)))
            .peekable();
        if rules.peek().is_none() {
            return Ok(());
        }
        jwt::request_timestamp(source)?;
        for compiled in rules {
            let Input {
                location,
                profile,
                last_verified,
            } = self
                .0
                .get_mut(&compiled.rule.id)
                .context("native input rule was not projected")?;
            let Some(raw) = jwt::request_token(source, location)? else {
                continue;
            };
            if last_verified.as_ref() == Some(&raw) {
                *checked.rules.entry(compiled.rule.id.clone()).or_default() += 1;
                continue;
            }
            let Some(token) = jwt::Token::parse(&raw)? else {
                continue;
            };
            if token.algorithm != profile.algorithm || !token.has_time_claims() {
                continue;
            }
            let key = signing.resolve(
                &compiled.rule.id,
                profile
                    .signing_key_source
                    .as_ref()
                    .context("native input key source missing")?,
            )?;
            if !token.verify(key) {
                continue;
            }
            let claims = token.claims.clone();
            let header = token.header_value()?;
            let shifted = token.shift(0, key)?;
            // The original compact token was authenticated above. A different
            // serialization must prove the claim set, header and signature anew.
            if shifted != raw {
                let shifted = jwt::Token::parse(&shifted)?
                    .context("Source input self translation is invalid")?;
                ensure!(
                    shifted.claims == claims
                        && shifted.header_value()? == header
                        && shifted.verify(key),
                    "Source input self translation changed an unselected claim or header"
                );
            }
            *last_verified = Some(raw);
            *checked.rules.entry(compiled.rule.id.clone()).or_default() += 1;
        }
        Ok(())
    }
}
