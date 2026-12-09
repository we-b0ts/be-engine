//! Verify a published expiry against the sibling URL's SigV4 lifetime.
use std::collections::BTreeSet;

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use traffic_contract::{
    compare::{LeafContext, LeafObservations},
    delivery::CompiledSelector,
    time::{TimestampFormat, parse_timestamp},
};

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Declaration {
    pub path: String,
    pub url_member: String,
}

impl Declaration {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.path.starts_with('/') && self.path.len() <= 512,
            "invalid SigV4 expiry path"
        );
        ensure!(
            !self.url_member.is_empty()
                && self.url_member.len() <= 128
                && !self.url_member.chars().any(char::is_control),
            "invalid SigV4 sibling URL member"
        );
        CompiledSelector::new(&self.path)?;
        Ok(())
    }

    pub fn source_paths(&self, source: &Value) -> Result<Vec<String>> {
        let mut paths = Vec::new();
        CompiledSelector::new(&self.path)?.visit(source, &mut |path: &str, value: &Value| {
            validate_value(source, path, value, &self.url_member)
                .with_context(|| format!("invalid Source SigV4 expiry at {path}"))?;
            paths.push(path.to_owned());
            Ok(())
        })?;
        Ok(paths)
    }

    pub(super) fn signed_url_pointer(&self, source: &Value, expiry: &str) -> Option<String> {
        if source.pointer(expiry)?.as_str()?.is_empty() {
            return None;
        }
        let (parent, _) = expiry.rsplit_once('/')?;
        let member = self.url_member.replace('~', "~0").replace('/', "~1");
        Some(format!("{parent}/{member}"))
    }
}

pub(super) fn compare(context: LeafContext<'_>, member: &str) -> Result<LeafObservations, String> {
    let compare = || -> Result<LeafObservations> {
        let source = validate_value(
            context.source_root,
            context.source_pointer,
            context.source,
            member,
        )?;
        let target = validate_value(
            context.target_root,
            context.target_pointer,
            context.target,
            member,
        )?;
        ensure!(
            source == target,
            "the signed lifetime or expiry presence changed"
        );
        Ok(LeafObservations {
            time_validations: usize::from(source.is_some()),
            ..Default::default()
        })
    };
    compare().map_err(|error| format!("SigV4 expiry contract failed: {error:#}"))
}

fn validate_value(
    root: &Value,
    pointer: &str,
    expiry: &Value,
    member: &str,
) -> Result<Option<u32>> {
    if expiry.as_str() == Some("") {
        return Ok(None);
    }
    let (parent, _) = pointer.rsplit_once('/').context("expiry has no sibling")?;
    let url = root
        .pointer(parent)
        .and_then(|object| object.get(member))
        .context("sibling URL is absent")?;
    let signed = crate::url_query::select(
        url,
        &BTreeSet::from(["X-Amz-Algorithm", "X-Amz-Date", "X-Amz-Expires"]),
    )?;
    ensure!(
        signed.values["X-Amz-Algorithm"] == "AWS4-HMAC-SHA256",
        "URL has an unexpected signing algorithm"
    );
    let ttl = signed.values["X-Amz-Expires"]
        .as_str()
        .and_then(|value| value.parse::<u32>().ok())
        .filter(|ttl| (1..=604_800).contains(ttl))
        .context("signed lifetime is invalid")?;
    let issued = parse_timestamp(&signed.values["X-Amz-Date"], TimestampFormat::AmzDate, None)?;
    let expiry = parse_timestamp(expiry, TimestampFormat::Rfc3339, None)?;
    const SECOND: i128 = 1_000_000_000;
    let fractional = expiry - issued - i128::from(ttl) * SECOND;
    ensure!(
        (0..SECOND).contains(&fractional),
        "expiry differs from signing time plus the signed lifetime"
    );
    Ok(Some(ttl))
}
