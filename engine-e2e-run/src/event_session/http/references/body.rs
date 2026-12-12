//! Reuse declared decimal string references without reserializing unrelated JSON.
use std::collections::BTreeMap;

use anyhow::{Result, ensure};
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::{
    Request,
    header::{self, HeaderValue},
};

use super::{ResponseReferences, positive_decimal};

pub(in crate::event_session::http) const ALIASES: &str = "x-traffic-e2e-id-aliases";

impl ResponseReferences {
    pub(in crate::event_session::http) async fn rewrite_body(
        &self,
        request: &mut Request<Full<Bytes>>,
    ) -> Result<Option<HeaderValue>> {
        let headers = request.headers_mut();
        headers.remove(ALIASES);
        if self.targets.is_empty()
            || headers.contains_key(header::CONTENT_ENCODING)
            || !headers
                .get(header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .and_then(|v| v.split(';').next())
                .is_some_and(|v| v.trim().eq_ignore_ascii_case("application/json"))
        {
            return Ok(None);
        }
        let body = std::mem::take(request.body_mut())
            .collect()
            .await?
            .to_bytes();
        let mut aliases = BTreeMap::new();
        let mut rewritten = Vec::new();
        let mut copied = 0;
        // Validate before scanning. Only touch complete, unescaped decimal string
        // values, never object keys, numeric counts, or substrings of user text.
        if serde_json::from_slice::<serde::de::IgnoredAny>(&body).is_ok() {
            let mut at = 0;
            while at < body.len() {
                if body[at] != b'"' {
                    at += 1;
                    continue;
                }
                let start = at + 1;
                at = start;
                while body[at] != b'"' {
                    at += if body[at] == b'\\' { 2 } else { 1 };
                }
                let end = at;
                at += 1;
                if end - start > 20 || !body[start..end].iter().all(u8::is_ascii_digit) {
                    continue;
                }
                let source = std::str::from_utf8(&body[start..end])?;
                if positive_decimal(source)
                    && let Some(target) = self.replacement(source)
                    && positive_decimal(target)
                    && body[at..].iter().find(|b| !b.is_ascii_whitespace()) != Some(&b':')
                {
                    ensure!(
                        aliases
                            .insert(target, source)
                            .is_none_or(|old| old == source),
                        "ambiguous reverse primary ID reference"
                    );
                    ensure!(
                        aliases.len() <= 96,
                        "primary ID reference header limit exceeded"
                    );
                    rewritten.extend_from_slice(&body[copied..start]);
                    rewritten.extend_from_slice(target.as_bytes());
                    copied = end;
                }
            }
        }
        if aliases.is_empty() {
            *request.body_mut() = Full::new(body);
            return Ok(None);
        }
        rewritten.extend_from_slice(&body[copied..]);
        *request.body_mut() = Full::new(Bytes::from(rewritten));
        request.headers_mut().remove(header::CONTENT_LENGTH);
        let mut value = HeaderValue::from_bytes(&serde_json::to_vec(&aliases)?)?;
        value.set_sensitive(true);
        Ok(Some(value))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn json_values_reuse_ids_without_changing_keys_or_numbers() -> Result<()> {
        let mut refs = ResponseReferences::default();
        refs.remember(
            traffic_contract::identity::PositionalIdentities::string_fingerprint("123"),
            "4599",
            None,
        );
        for (raw, expected) in [
            (
                r#"{"123": ["123", 123,"x\"123", "123"]}"#,
                r#"{"123": ["4599", 123,"x\"123", "4599"]}"#,
            ),
            ("[\"123\",", "[\"123\","),
        ] {
            let mut req = Request::builder()
                .header(header::CONTENT_TYPE, "application/json;charset=utf-8")
                .header(ALIASES, "forged")
                .body(Full::new(Bytes::from_static(raw.as_bytes())))?;
            let aliases = refs.rewrite_body(&mut req).await?;
            assert!(!req.headers().contains_key(ALIASES));
            assert_eq!(
                aliases.as_ref().map(|v| v.to_str().unwrap()),
                (raw != expected).then_some(r#"{"4599":"123"}"#)
            );
            assert_eq!(req.into_body().collect().await?.to_bytes(), expected);
        }
        Ok(())
    }
}
