//! Bounded URL query extraction that retains every unselected raw byte.
use anyhow::{Context, Result, ensure};

const MAX_URL_BYTES: usize = 128 * 1024;

pub fn validate_parameter(parameter: &str) -> Result<()> {
    ensure!(
        !parameter.is_empty()
            && parameter.len() <= 128
            && parameter
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"-._~".contains(&byte)),
        "JWT URL query selector requires an unreserved ASCII name"
    );
    Ok(())
}

pub struct QueryToken<'a> {
    pub token: String,
    pub prefix: &'a str,
    pub suffix: &'a str,
}

fn validate(raw: &str) -> Result<()> {
    ensure!(
        raw.len() <= MAX_URL_BYTES
            && !raw
                .bytes()
                .any(|b| b.is_ascii_whitespace() || b.is_ascii_control()),
        "invalid JWT URL"
    );
    let parsed = if raw.starts_with('/') && !raw.starts_with("//") {
        url::Url::parse("https://jwt-response.invalid")?.join(raw)?
    } else {
        url::Url::parse(raw)?
    };
    ensure!(
        matches!(parsed.scheme(), "http" | "https"),
        "JWT URL requires HTTP(S)"
    );
    let bytes = raw.as_bytes();
    for (index, byte) in bytes.iter().enumerate() {
        if *byte == b'%' {
            ensure!(
                bytes.get(index + 1).is_some_and(u8::is_ascii_hexdigit)
                    && bytes.get(index + 2).is_some_and(u8::is_ascii_hexdigit),
                "invalid JWT URL percent encoding"
            );
        }
    }
    Ok(())
}

pub fn select<'a>(raw: &'a str, parameter: &str) -> Result<QueryToken<'a>> {
    validate(raw)?;
    let (range, token) =
        query_token_range(raw, parameter)?.context("JWT URL query parameter is absent")?;
    ensure!(!token.is_empty(), "JWT URL query parameter is empty");
    Ok(QueryToken {
        token,
        prefix: &raw[..range.start],
        suffix: &raw[range.end..],
    })
}

/// Format-only discovery. No signature, generation, or rule eligibility is proven.
pub fn has_candidate_matching(raw: &str, candidate: impl Fn(&str) -> bool) -> bool {
    if validate(raw).is_err() {
        return false;
    }
    raw.split('#')
        .next()
        .and_then(|head| head.split_once('?'))
        .is_some_and(|(_, query)| {
            url::form_urlencoded::parse(query.as_bytes())
                .take(64)
                .any(|(_, value)| candidate(&value))
        })
}

pub fn query_token_range(
    uri: &str,
    wanted: &str,
) -> Result<Option<(std::ops::Range<usize>, String)>> {
    // A question mark in the fragment never begins a query, including
    // when request rewriting calls this lower-level selector directly.
    let head = uri.split_once('#').map_or(uri, |(head, _)| head);
    let Some((_, query)) = head.split_once('?') else {
        return Ok(None);
    };
    let mut selected = None;
    let mut offset = head.len() - query.len();
    for component in query.split('&') {
        if let Some((name, value)) = url::form_urlencoded::parse(component.as_bytes()).next()
            && name == wanted
        {
            ensure!(selected.is_none(), "ambiguous JWT query parameter values");
            let start = component
                .find('=')
                .map_or(component.len(), |index| index + 1);
            selected = Some((offset + start..offset + component.len(), value.into_owned()));
        }
        offset += component.len() + 1;
    }
    Ok(selected)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_real_query_fields_can_supply_values_for_observation_and_rewrite() -> Result<()> {
        assert!(query_token_range("/path#fragment?token=private", "token")?.is_none());
        let uri = "/a?other=+&%74oken=%2B+a%3D&n=3#frag?token=ignored";
        let (range, decoded) = query_token_range(uri, "token")?.unwrap();
        assert_eq!(decoded, "+ a=");
        assert_eq!(&uri[range], "%2B+a%3D");
        let selected = select(uri, "token")?;
        assert_eq!(selected.prefix, "/a?other=+&%74oken=");
        assert_eq!(selected.suffix, "&n=3#frag?token=ignored");
        assert!(query_token_range("/a?token=1&toke%6e=2", "token").is_err());
        Ok(())
    }
}
