//! Give optional-style differences a separate verdict, preserving raw artifacts.
use std::collections::BTreeSet;

use anyhow::Result;

use super::super::{AssertionBody, OptionalDifference, json_optional};

pub(super) fn normalize<'a>(
    source: &AssertionBody,
    target: &mut AssertionBody,
    authored: impl Iterator<Item = &'a str>,
    decoded: &mut Option<super::super::unified::JsonBodies>,
) -> Result<Vec<OptionalDifference>> {
    if source.body() == target.body()
        || ![source.body(), target.body()].into_iter().any(|body| {
            body.windows(4).any(|span| span == b"null")
                || body.windows(2).any(|span| span == b"\"\"")
        })
    {
        return Ok(Vec::new());
    }
    let (source_json, mut target_json);
    let (source, payload) = if let Some(bodies) = decoded.as_mut() {
        // Equal bytes returned above. A changed body always owns its view.
        let Some(actual) = bodies.target.as_mut() else {
            return Ok(Vec::new());
        };
        (&bodies.source.logical, &mut actual.logical)
    } else {
        let (Some(expected), Some(actual)) = (
            crate::json_value::parse(source.body()),
            crate::json_value::parse(target.body()),
        ) else {
            return Ok(Vec::new());
        };
        source_json = expected;
        target_json = actual;
        (&source_json, &mut target_json)
    };
    let mut owned = BTreeSet::new();
    for pattern in authored {
        if pattern.contains('*') {
            owned.extend(traffic_contract::delivery::select(pattern, source)?);
            owned.extend(traffic_contract::delivery::select(pattern, payload)?);
        } else {
            owned.insert(pattern.to_owned());
        }
    }
    let differences = json_optional::normalize(source, payload, |pointer| owned.contains(pointer));
    if !differences.is_empty() {
        *target = AssertionBody::Bytes(serde_json::to_vec(payload)?);
        // A normalized view no longer describes the original logical value.
        *decoded = None;
    }
    Ok(differences)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::primary_protocol::assertion::unified::JsonBodies;

    #[test]
    fn normalization_discards_a_modified_view_but_reuses_an_authored_one() {
        let source = AssertionBody::Bytes(br#"{"note":null}"#.to_vec());
        for authored in [true, false] {
            let mut target = AssertionBody::Bytes(br#"{"note":""}"#.to_vec());
            let mut decoded = JsonBodies::decode(source.body(), target.body());
            let differences = normalize(
                &source,
                &mut target,
                authored.then_some("/note").into_iter(),
                &mut decoded,
            )
            .unwrap();
            assert_eq!(differences.is_empty(), authored);
            assert_eq!(decoded.is_some(), authored);
            assert_eq!(source.body() == target.body(), !authored);
        }
    }
}
