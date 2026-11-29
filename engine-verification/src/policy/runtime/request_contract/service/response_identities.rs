//! Validate response constraints against the compiled format declarations.
use super::*;
use crate::policy::GlobalFieldRuntime;
use traffic_policy_value::{fields::GlobalField, formats::identity_pattern::Document};

impl RequestContracts {
    pub(super) fn validate_response_identity_formats(&self, pairs: &[IdentityPair]) -> Result<()> {
        let compiled = self.compiled_rules();
        let formats = compiled
            .into_iter()
            .flat_map(|policy| &policy.rules)
            .flat_map(|rule| rule.rule.contract.values())
            .filter_map(|contract| match contract.unconditional() {
                crate::policy::FieldContract::Identity { prefix, format } => {
                    Some((prefix.as_str(), *format))
                }
                _ => None,
            })
            .collect::<Vec<_>>();
        let global_fields = compiled
            .into_iter()
            .flat_map(|policy| policy.field_formats())
            .filter(|field| field.is_identity())
            .collect::<Vec<_>>();
        let template_tokens = compiled
            .into_iter()
            .flat_map(|policy| &policy.native)
            .flat_map(|rule| match &rule.rule.effect {
                crate::policy::NativeEffect::ResponseGenerated(effect) => effect
                    .fields
                    .values()
                    .filter_map(|field| match &field.contract {
                        crate::policy::native::GeneratedResponse::Template { fields, .. } => Some(
                            fields
                                .values()
                                .map(|field| &field.contract)
                                .collect::<Vec<_>>(),
                        ),
                        _ => None,
                    })
                    .flatten()
                    .collect::<Vec<_>>(),
                _ => vec![],
            })
            .collect::<Vec<_>>();
        let mut patterned_pairs = None;
        for pair in pairs {
            if pair.position.is_some() {
                ensure!(
                    self.global_json().is_some_and(
                        crate::policy::CompiledJsonPolicy::infers_positional_identities
                    ),
                    "positional identity observations require live Replay"
                );
                continue;
            }
            let source: Value = serde_json::from_str(&pair.source)?;
            let target: Value = serde_json::from_str(&pair.target)?;
            let standard = (!global_fields.is_empty()
                && source == target
                && crate::value_contract::json::identity_key(&source, "").is_ok())
                || formats.iter().any(|(prefix, format)| {
                    [&source, &target].into_iter().all(|value| {
                        crate::value_contract::json::identity_token(value, prefix, *format, "")
                            .is_ok()
                    })
                })
                || global_fields
                    .iter()
                    .any(|field| match field.select_contract(&source) {
                        Ok(crate::policy::FieldContract::Identity { prefix, format }) => {
                            crate::value_contract::json::identity_token(
                                &target, &prefix, format, "",
                            )
                            .is_ok()
                        }
                        _ => false,
                    })
                || template_tokens.iter().any(|token| {
                    source
                        .as_str()
                        .zip(target.as_str())
                        .is_some_and(|(source, target)| {
                            (token.length.is_some() || source.len() == target.len())
                                && crate::value_contract::generated::template::valid_token(
                                    source, token,
                                )
                                && crate::value_contract::generated::template::valid_token(
                                    target, token,
                                )
                        })
                });
            if !standard {
                let observed = match &patterned_pairs {
                    Some(observed) => observed,
                    None => patterned_pairs.insert(pattern_observations(&global_fields, pairs)?),
                };
                ensure!(
                    observed
                        .get(&pair.source)
                        .is_some_and(|targets| targets.contains(&pair.target)),
                    "response identity representation has no declared format"
                );
            }
        }
        Ok(())
    }
}

// Case responses send the whole pair and its capture pairs together. Require
// a matching whole pair before accepting captures that have no other format.
fn pattern_observations(
    fields: &[&GlobalField],
    pairs: &[IdentityPair],
) -> Result<BTreeMap<String, BTreeSet<String>>> {
    let patterns = fields
        .iter()
        .map(|field| field.identity_patterns())
        .filter(|patterns| !patterns.is_empty())
        .collect::<Vec<_>>();
    let mut observed = BTreeMap::<String, BTreeSet<String>>::new();
    if patterns.is_empty() {
        return Ok(observed);
    }
    for pair in pairs.iter().filter(|pair| pair.position.is_none()) {
        let source: Value = serde_json::from_str(&pair.source)?;
        let target: Value = serde_json::from_str(&pair.target)?;
        let Some(target) = target.as_str() else {
            continue;
        };
        for patterns in &patterns {
            if let Ok(Some(document)) = Document::select(&source, patterns)
                && let Ok(derived) = document.identity_pairs(target)
            {
                for pair in derived {
                    observed.entry(pair.source).or_default().insert(pair.target);
                }
            }
        }
    }
    Ok(observed)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pair(source: &str, target: &str) -> IdentityPair {
        IdentityPair {
            position: None,
            source: serde_json::to_string(source).unwrap(),
            target: serde_json::to_string(target).unwrap(),
        }
    }

    #[test]
    fn case_response_captures_require_a_verified_whole_identity_pair() {
        let compiled = crate::policy::parse_and_compile_policy(
            r#"
format: traffic-policy/v3
json:
  fields:
    /url:
      kind: identity
      patterns: 'https://example[.]test/(?P<download>[a-z]+)'
"#,
        )
        .unwrap();
        let mut owner = RequestContracts::default();
        owner.configure_compiled(Some(Arc::new(compiled))).unwrap();
        let whole = pair("https://example.test/source", "https://example.test/target");
        let capture = pair("source", "target");
        assert!(
            owner
                .validate_response_identity_formats(std::slice::from_ref(&capture))
                .is_err()
        );
        assert!(
            owner
                .validate_response_identity_formats(&[capture, whole.clone()])
                .is_ok()
        );
        assert!(
            owner
                .validate_response_identity_formats(&[pair("source", "wrong"), whole])
                .is_err()
        );
    }
}
