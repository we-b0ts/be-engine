//! Opaque response identities own selected values without inspecting their text.
use anyhow::{Result, ensure};
use serde_json::{Value, json};

use crate::policy::native::ResponseIdentityEffect;
use crate::primary_protocol::assertion::{
    ResponseAssertionCaseReport, ResponseDifference, ResponseDifferenceKind,
};
use crate::protocols::recording::events::HeaderMapSnapshot;
use crate::value_contract::json::{
    self as compare, AnchorClocks, LeafContext, LeafObservations, VerifiedField,
};

pub(in super::super) const LOCATION: &str = "location";

#[derive(Default)]
pub(super) struct ResponseIdentities {
    body: Vec<IdentityField>,
    headers: Vec<IdentityField>,
}

struct IdentityField {
    id: String,
    location: String,
}

impl ResponseIdentities {
    pub(super) fn insert(&mut self, rule_id: &str, identity: &ResponseIdentityEffect) {
        let (fields, location) = match identity {
            ResponseIdentityEffect::Json { pointer } => (&mut self.body, pointer),
            ResponseIdentityEffect::Header { header } => (&mut self.headers, header),
        };
        fields.push(IdentityField {
            id: rule_id.into(),
            location: location.clone(),
        });
    }

    pub(super) fn body_paths(&self) -> impl Iterator<Item = &str> {
        self.body.iter().map(|field| field.location.as_str())
    }

    pub(super) fn body_rule_ids(&self) -> impl Iterator<Item = &str> {
        self.body.iter().map(|field| field.id.as_str())
    }

    pub(super) fn body_fields(&self) -> impl Iterator<Item = VerifiedField<'_>> {
        self.body.iter().map(|field| VerifiedField {
            rule_id: &field.id,
            pointer: &field.location,
            verifier: &verify,
        })
    }

    pub(super) fn compare_headers(
        &self,
        source: Option<&HeaderMapSnapshot>,
        target: Option<&HeaderMapSnapshot>,
        default_location: Option<(&crate::policy::CompiledJsonPolicy, AnchorClocks)>,
        report: &mut ResponseAssertionCaseReport,
    ) -> Result<()> {
        let (Some(source), Some(target)) = (source, target) else {
            return Ok(());
        };
        let fields = self
            .headers
            .iter()
            .map(|field| (field.id.as_str(), field.location.as_str()))
            .chain(
                default_location
                    .is_some()
                    .then_some(("builtin.identity", LOCATION)),
            );
        for (id, name) in fields {
            let source = header_values(source, name)?;
            let target = header_values(target, name)?;
            let pointer = format!("$headers/{name}");
            report
                .differences
                .retain(|difference| difference.pointer != pointer);
            report
                .header_jwt_candidates
                .retain(|candidate| candidate.header != name);
            let difference = match (source, target) {
                (None, None) => continue,
                (None, Some(_)) => ResponseDifferenceKind::HeaderUnexpectedActual,
                (Some(_), None) => ResponseDifferenceKind::HeaderMissingActual,
                (Some(source), Some(target)) => {
                    let field_pointer = format!("/{}/*", name.replace('~', "~0"));
                    let verified = [VerifiedField {
                        rule_id: id,
                        pointer: &field_pointer,
                        verifier: &verify,
                    }];
                    let mut comparison = if let Some((policy, clocks)) =
                        default_location.filter(|_| name == LOCATION)
                    {
                        compare_location(source, target, policy, clocks)
                    } else {
                        compare::compare_with_verified_metadata(
                            &json!({(name): source}),
                            &json!({(name): target}),
                            &[],
                            &[],
                            &verified,
                            Default::default(),
                            &compare::PolicyMetadata,
                        )
                    };
                    if comparison.passed() {
                        comparison.scope_identity_positions(&["primary-response", "http-header"]);
                        comparison
                            .inferences
                            .scope(Some("http"), Some("response-header"), None);
                        report.identity_pairs.extend(comparison.identity_pairs());
                        report.inferences.merge(comparison.inferences);
                        report.applied_header_rule_ids.extend(comparison.evaluated);
                        continue;
                    }
                    ResponseDifferenceKind::HeaderValueMismatch
                }
            };
            if default_location.is_none() || name != LOCATION {
                report.unused_applicable_header_rule_ids.push(id.to_owned());
            }
            report
                .differences
                .push(ResponseDifference::header(name, difference));
        }
        Ok(())
    }
}

fn compare_location(
    source: &[String],
    target: &[String],
    policy: &crate::policy::CompiledJsonPolicy,
    clocks: AnchorClocks,
) -> compare::Comparison {
    // Keep protected header placeholders exact without selecting an opaque ID
    // rule for the rest of the header values.
    let pointers: Vec<_> = source
        .iter()
        .zip(target)
        .enumerate()
        .filter(|(_, (source, target))| protected(source) || protected(target))
        .map(|(index, _)| format!("/{LOCATION}/{index}"))
        .collect();
    let fields: Vec<_> = pointers
        .iter()
        .map(|pointer| compare::Field {
            rule_id: "http.location",
            pointer,
            contract: &traffic_contract::rule::FieldContract::Exact,
        })
        .collect();
    let metadata = traffic_policy_value::auth::Metadata::for_plan(&compare::PolicyMetadata, policy)
        .with_empty_string_presence(true);
    compare::compare_with_verified_metadata(
        &json!({(LOCATION): source}),
        &json!({(LOCATION): target}),
        &fields,
        &[],
        &[],
        clocks,
        metadata.rules(),
    )
}

fn header_values<'a>(headers: &'a HeaderMapSnapshot, name: &str) -> Result<Option<&'a [String]>> {
    let mut matching = headers
        .iter()
        .filter(|(key, _)| key.eq_ignore_ascii_case(name));
    let values = matching.next().map(|(_, values)| values.as_slice());
    ensure!(
        matching.next().is_none(),
        "ambiguous case-variant response identity header"
    );
    Ok(values)
}

fn verify(context: LeafContext<'_>) -> Result<LeafObservations, String> {
    let exact_only = |value: &Value| value.is_null() || value.as_str().is_some_and(protected);
    if exact_only(context.source) || exact_only(context.target) {
        return if context.source == context.target {
            Ok(LeafObservations::default())
        } else {
            Err("opaque identity null, empty or protected value changed".into())
        };
    }
    Ok(LeafObservations {
        positional_identity: true,
        ..Default::default()
    })
}

fn protected(value: &str) -> bool {
    matches!(value, "" | "<redacted>" | "<encrypted>" | "<unavailable>")
        || value.starts_with("traffic-e2e:enc:")
}
