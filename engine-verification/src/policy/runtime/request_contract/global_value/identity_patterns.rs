//! Render a complete identity or replace the named parts already bound in Replay.
use super::*;
use traffic_policy_value::formats::identity_pattern::Document;
pub(super) use traffic_policy_value::formats::identity_pattern::{selected, selected_at_matches};

pub(super) fn resolve(
    owner: &RequestContracts,
    scope: &str,
    document: &Document<'_>,
) -> Result<(Value, IdentityDecision)> {
    let source = document
        .logical
        .as_object()
        .context("identity pattern captures must form an object")?;
    let keys = std::iter::once(document.whole()).chain(
        source
            .values()
            .map(|value| value.as_str().expect("identity capture")),
    );
    let mut values = owner.values.observed_strings(scope, keys)?.into_iter();
    let target = match values.next().expect("whole identity lookup") {
        Some(target) => target,
        None => {
            let captures = Value::Object(
                source
                    .iter()
                    .zip(values)
                    .map(|((name, source), target)| {
                        (
                            name.clone(),
                            target.map_or_else(|| source.clone(), Value::String),
                        )
                    })
                    .collect(),
            );
            document.rebuild(&captures)?
        }
    };
    let observation = owner.preview_identity_pairs(scope, &document.identity_pairs(&target)?)?;
    Ok((Value::String(target), observation))
}
