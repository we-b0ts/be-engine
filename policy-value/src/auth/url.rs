//! Match credentials at their existing URL query locations.
use std::{borrow::Cow, collections::BTreeSet};

use serde_json::Value;
use traffic_contract::compare::{AnchorClocks, LeafContext, LeafObservations};

use super::{Matcher, RULE_ID, SIGV4_RULE_ID, authorization, jwt_candidate};
use crate::formats::url::{MAX_QUERY_MEMBERS, MAX_URL_BYTES, has_http_prefix};

fn query_members(raw: &str) -> Option<std::str::Split<'_, char>> {
    if raw.len() > MAX_URL_BYTES || !has_url_prefix(raw) {
        return None;
    }
    let head = raw.split_once('#').map_or(raw, |(head, _)| head);
    Some(head.split_once('?')?.1.split('&'))
}

fn presigned_marker(name: &str) -> bool {
    let matches = |name: &str| matches!(name, "X-Amz-Algorithm" | "X-Amz-Signature");
    matches(name)
        || name.contains('%') && decoded_parameter(name).is_some_and(|name| matches(&name))
}

pub fn presigned_url_candidate(raw: &str) -> bool {
    query_members(raw).is_some_and(|mut members| {
        members
            .any(|member| presigned_marker(member.split_once('=').map_or(member, |(name, _)| name)))
    })
}

pub(super) fn signed_query_candidate(raw: &str, has_keys: bool) -> bool {
    let Some(mut members) = query_members(raw) else {
        return false;
    };
    members.any(|member| {
        let (name, value) = member.split_once('=').map_or((member, ""), |pair| pair);
        if presigned_marker(name) {
            return true;
        }
        if value.is_empty() {
            return false;
        }
        let token_candidate = |value: &str| {
            let (scheme, token) = authorization(value);
            !scheme.is_empty()
                || token.starts_with("eyJ") && token.splitn(3, '.').count() == 3
                || has_keys && jwt_candidate(token)
        };
        token_candidate(value)
            || value.contains('%')
                && decoded_parameter(value).is_some_and(|value| token_candidate(&value))
    })
}

fn has_url_prefix(raw: &str) -> bool {
    raw.starts_with('/')
        || has_http_prefix(raw)
        || raw.starts_with("ws://")
        || raw.starts_with("wss://")
}

pub(super) fn compare(
    matcher: &Matcher,
    source: &str,
    target: &str,
    clocks: AnchorClocks,
) -> Option<(&'static str, LeafObservations)> {
    let a = Query::parse(source)?;
    let b = Query::parse(target)?;
    if a.prefix != b.prefix || a.fragment != b.fragment {
        return None;
    }
    if a.members
        .clone()
        .any(|part| part == "X-Amz-Algorithm=AWS4-HMAC-SHA256")
    {
        return compare_presigned(source, target, &a, &b, clocks)
            .map(|result| (SIGV4_RULE_ID, result));
    }
    matcher.jwt.as_ref()?;
    let mut pairs = a.members.zip(b.members);
    let mut seen = BTreeSet::new();
    let mut observed = LeafObservations::default();
    let mut changed = false;
    for (source, target) in pairs.by_ref() {
        let (name, source_value) = parse_member(source)?;
        if !seen.insert(decoded_parameter(name)?) {
            return None;
        }
        if source == target {
            continue;
        }
        let (target_name, target_value) = parse_member(target)?;
        if name != target_name {
            return None;
        }
        let source_value = decoded_parameter(source_value?)?;
        let target_value = decoded_parameter(target_value?)?;
        let pair = matcher.jwt(&source_value, &target_value, clocks)?;
        observed.identities.extend(pair.identities);
        observed.time_validations += pair.time_validations;
        changed = true;
    }
    (changed && seen.len() == a.count && a.count == b.count).then_some((RULE_ID, observed))
}

fn parse_member(raw: &str) -> Option<(&str, Option<&str>)> {
    let (name, value) = raw
        .split_once('=')
        .map_or((raw, None), |(n, v)| (n, Some(v)));
    (!name.is_empty()).then_some((name, value))
}

struct Query<'a> {
    prefix: &'a str,
    fragment: Option<&'a str>,
    members: std::str::Split<'a, char>,
    count: usize,
}

impl<'a> Query<'a> {
    fn parse(raw: &'a str) -> Option<Self> {
        if raw.len() > MAX_URL_BYTES
            || !has_url_prefix(raw)
            || raw.bytes().any(|byte| byte.is_ascii_control())
        {
            return None;
        }
        let (head, fragment) = raw
            .split_once('#')
            .map_or((raw, None), |(a, b)| (a, Some(b)));
        let (prefix, query) = head.split_once('?')?;
        if !prefix.starts_with('/') || prefix.starts_with("//") {
            let url = ::url::Url::parse(raw).ok()?;
            if !matches!(url.scheme(), "http" | "https" | "ws" | "wss")
                || url.host().is_none()
                || !url.username().is_empty()
                || url.password().is_some()
            {
                return None;
            }
        }
        let members = query.split('&');
        let count = members.clone().take(MAX_QUERY_MEMBERS + 1).count();
        (count <= MAX_QUERY_MEMBERS).then_some(Self {
            prefix,
            fragment,
            members,
            count,
        })
    }
}

fn compare_presigned(
    source: &str,
    target: &str,
    a: &Query<'_>,
    b: &Query<'_>,
    clocks: AnchorClocks,
) -> Option<LeafObservations> {
    let complete = |query: &Query<'_>| {
        let mut expires = false;
        let mut headers = false;
        let mut algorithm = false;
        let mut credential = false;
        for member in query.members.clone() {
            if let Some((name, value)) = member.split_once('=') {
                match name {
                    "X-Amz-Expires" => {
                        expires = value
                            .parse::<u32>()
                            .is_ok_and(|n| (1..=604800).contains(&n))
                    }
                    "X-Amz-SignedHeaders" => {
                        headers = decoded_parameter(value).is_some_and(|value| {
                            let names = value.split(';').collect::<Vec<_>>();
                            names.contains(&"host")
                                && names.windows(2).all(|pair| pair[0] < pair[1])
                                && names.iter().all(|name| {
                                    !name.is_empty()
                                        && name.bytes().all(|byte| {
                                            byte.is_ascii_lowercase()
                                                || byte.is_ascii_digit()
                                                || byte == b'-'
                                        })
                                })
                        })
                    }
                    "X-Amz-Algorithm" => algorithm = value == "AWS4-HMAC-SHA256",
                    "X-Amz-Credential" => {
                        credential = decoded_parameter(value).is_some_and(|value| {
                            let mut parts = value.split('/');
                            parts.next().is_some_and(|id| {
                                !id.is_empty() && id.bytes().all(|byte| byte.is_ascii_graphic())
                            }) && parts.next().is_some_and(|date| date.len() == 8)
                                && parts
                                    .by_ref()
                                    .take(2)
                                    .filter(|part| {
                                        !part.is_empty()
                                            && part.bytes().all(|byte| {
                                                byte.is_ascii_lowercase()
                                                    || byte.is_ascii_digit()
                                                    || byte == b'-'
                                            })
                                    })
                                    .count()
                                    == 2
                                && parts.next() == Some("aws4_request")
                                && parts.next().is_none()
                        })
                    }
                    _ => {}
                }
            }
        }
        expires && headers && algorithm && credential
    };
    if !complete(a) || !complete(b) {
        return None;
    }
    let stored = |raw: &str| {
        Value::String(if raw.starts_with('/') {
            format!("https://replay.invalid{raw}")
        } else {
            raw.to_owned()
        })
    };
    let source = stored(source);
    let target = stored(target);
    crate::formats::aws_sigv4(LeafContext {
        source: &source,
        target: &target,
        source_pointer: "",
        target_pointer: "",
        source_root: &source,
        target_root: &target,
        clocks,
    })
    .ok()
}

pub(super) fn decoded_parameter(raw: &str) -> Option<Cow<'_, str>> {
    decode_uri_component(raw, true)
}

pub fn decode_uri_component(raw: &str, query_parameter: bool) -> Option<Cow<'_, str>> {
    if !raw
        .as_bytes()
        .iter()
        .any(|&byte| byte == b'%' || query_parameter && byte == b'+')
    {
        return Some(Cow::Borrowed(raw));
    }
    let mut output = Vec::with_capacity(raw.len());
    let mut remaining = raw.as_bytes();
    while let Some((&byte, rest)) = remaining.split_first() {
        remaining = rest;
        match byte {
            b'+' if query_parameter => output.push(b' '),
            b'%' => {
                let (encoded, rest) = rest.split_at_checked(2)?;
                output.push(u8::from_str_radix(std::str::from_utf8(encoded).ok()?, 16).ok()?);
                remaining = rest;
            }
            byte => output.push(byte),
        }
    }
    String::from_utf8(output).ok().map(Cow::Owned)
}
