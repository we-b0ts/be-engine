//! Resolve Session UUIDs once for the URI and the JSON body before primary dispatch.
use std::collections::BTreeMap;

use anyhow::{Result, ensure};
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::{
    Request,
    header::{self, HeaderValue},
};

use super::{ResponseReferences, positive_decimal};
use crate::event_session::control::SessionControl;

pub(in crate::event_session::http) const ALIASES: &str = "x-traffic-e2e-id-aliases";

fn is_uuid(value: &str) -> bool {
    value.len() == 36 && uuid::Uuid::parse_str(value).is_ok()
}

impl ResponseReferences {
    pub(in crate::event_session::http) async fn rewrite_request(
        &self,
        request: &mut Request<Full<Bytes>>,
        control: &SessionControl,
        original_uri: Option<&str>,
    ) -> Result<Option<HeaderValue>> {
        let headers = request.headers_mut();
        headers.remove(ALIASES);
        let json = !headers.contains_key(header::CONTENT_ENCODING)
            && headers
                .get(header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .and_then(|v| v.split(';').next())
                .is_some_and(|v| v.trim().eq_ignore_ascii_case("application/json"));
        let uri = request.uri().clone();
        let query = uri
            .query()
            .into_iter()
            .flat_map(|q| q.split('&'))
            .filter_map(|pair| pair.split_once('=').map(|(_, value)| value));
        let mut uuids = uri
            .path()
            .split('/')
            .chain(query)
            .filter(|part| is_uuid(part))
            .map(|s| (s, None))
            .collect::<BTreeMap<_, _>>();
        let body = if json {
            std::mem::take(request.body_mut())
                .collect()
                .await?
                .to_bytes()
        } else {
            Bytes::new()
        };
        let mut edits = Vec::new();
        // A dependency write may be the only evidence for a UUID. Resolve distinct
        // candidates in batches without forwarding the body or unrelated fields.
        if !body.is_empty()
            && (!self.targets.is_empty() || body.contains(&b'-'))
            && serde_json::from_slice::<serde::de::IgnoredAny>(&body).is_ok()
        {
            let mut at = 0;
            while let Some(index) = body[at..].iter().position(|b| *b == b'"') {
                let start = at + index + 1;
                at = start;
                while body[at] != b'"' {
                    at += if body[at] == b'\\' { 2 } else { 1 };
                }
                let end = at;
                at += 1;
                let len = end - start;
                if (len > 20 && len != 36)
                    || body[at..].iter().find(|b| !b.is_ascii_whitespace()) == Some(&b':')
                {
                    continue;
                }
                let source = std::str::from_utf8(&body[start..end])?;
                if is_uuid(source) {
                    uuids.entry(source).or_insert(None);
                    edits.push((start, source));
                } else if positive_decimal(source)
                    && self.replacement(source).is_some_and(positive_decimal)
                {
                    edits.push((start, source));
                }
            }
        }
        let keys = uuids.keys().copied().collect::<Vec<_>>();
        for batch in keys.chunks(96) {
            for (&source, target) in batch.iter().zip(control.uuid_references(batch).await?) {
                uuids.insert(source, target);
            }
        }
        self.rewrite(request.uri_mut(), original_uri, &uuids)?;
        if !json {
            return Ok(None);
        }
        let mut aliases = BTreeMap::new();
        let mut rewritten = Vec::new();
        let mut copied = 0;
        for (start, source) in edits {
            let replacement = if let Some(mapped) = uuids.get(source) {
                mapped.as_deref()
            } else {
                self.replacement(source)
            };
            if let Some(target) = replacement.filter(|&value| value != source) {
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
                copied = start + source.len();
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
            let aliases = refs
                .rewrite_request(&mut req, &SessionControl::new("unused".into()), None)
                .await?;
            assert!(!req.headers().contains_key(ALIASES));
            assert_eq!(
                aliases.as_ref().map(|v| v.to_str().unwrap()),
                (raw != expected).then_some(r#"{"4599":"123"}"#)
            );
            assert_eq!(req.into_body().collect().await?.to_bytes(), expected);
        }
        Ok(())
    }

    #[tokio::test]
    async fn committed_dependency_uuids_only_replace_complete_string_values() -> Result<()> {
        use serde_json::json;
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        let root = tempfile::tempdir()?;
        let socket = root.path().join("references.sock");
        let listener = tokio::net::UnixListener::bind(&socket)?;
        let control = SessionControl::new(socket);
        let source = "0b7b82a1-f402-45c1-9530-889ea5fa523e";
        let target = "0b7b82a1-f402-45c1-9530-889ea5fa523f";
        let unknown = "0b7b82a1-f402-45c1-9530-889ea5fa5240";
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await?;
            let mut reader = BufReader::new(stream);
            let mut line = String::new();
            reader.read_line(&mut line).await?;
            assert_eq!(
                serde_json::from_str::<serde_json::Value>(&line)?,
                json!({"command":"session_uuid_references","keys":[source,unknown]})
            );
            let line = format!("{}\n", json!({"ok":true,"targets":[target,null]}));
            reader.get_mut().write_all(line.as_bytes()).await?;
            Ok::<_, anyhow::Error>(())
        });
        let document = |id: &str| {
            format!(
                r#"{{"{source}" : ["{id}", "{unknown}", "note:{source}", {{"nested":"{id}"}}]}}"#
            )
        };
        let uri = |id: &str| {
            format!("/notes/{id}?ref={id}&{source}={unknown}&text=pre{source}&filter=a%2Bb")
        };
        let mut request = Request::builder()
            .uri(uri(source))
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::CONTENT_LENGTH, document(source).len())
            .body(Full::new(Bytes::from(document(source))))?;
        let aliases = ResponseReferences::default()
            .rewrite_request(&mut request, &control, None)
            .await?;
        server.await??;
        assert_eq!(request.uri().to_string(), uri(target));
        assert!(!request.headers().contains_key(header::CONTENT_LENGTH));
        assert_eq!(
            request.into_body().collect().await?.to_bytes(),
            document(target)
        );
        assert!(aliases.unwrap().is_sensitive());
        Ok(())
    }
}
