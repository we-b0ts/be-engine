//! Give optional-style differences a separate verdict, preserving raw artifacts.
use std::collections::BTreeSet;

use anyhow::Result;

use super::super::{AssertionBody, OptionalDifference, json_optional};

pub(super) fn normalize<'a>(
    source: &AssertionBody,
    target: &mut AssertionBody,
    authored: impl Iterator<Item = &'a str>,
) -> Result<Vec<OptionalDifference>> {
    if source.body() == target.body()
        || ![source.body(), target.body()].into_iter().any(|body| {
            body.windows(4).any(|span| span == b"null")
                || body.windows(2).any(|span| span == b"\"\"")
        })
    {
        return Ok(Vec::new());
    }
    let (Some(source), Some(mut payload)) = (
        crate::json_value::parse(source.body()),
        crate::json_value::parse(target.body()),
    ) else {
        return Ok(Vec::new());
    };
    let mut owned = BTreeSet::new();
    for pattern in authored {
        if pattern.contains('*') {
            owned.extend(traffic_contract::delivery::select(pattern, &source)?);
            owned.extend(traffic_contract::delivery::select(pattern, &payload)?);
        } else {
            owned.insert(pattern.to_owned());
        }
    }
    let differences =
        json_optional::normalize(&source, &mut payload, |pointer| owned.contains(pointer));
    if !differences.is_empty() {
        *target = AssertionBody::Bytes(serde_json::to_vec(&payload)?);
    }
    Ok(differences)
}
