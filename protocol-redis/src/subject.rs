//! Validate and translate native Pub/Sub subjects without changing payload bytes.
use crate::{RedisSubscriptionKind, pubsub::frame};
use anyhow::{Context, Result, ensure};
use bytes::Bytes;
use std::io::Write;
use traffic_protocol::io::frame_arena;

pub fn translate(
    bytes: &[u8],
    kind: RedisSubscriptionKind,
    source: &[u8],
    target: &[u8],
) -> Result<Vec<u8>> {
    let tag = translated_tag(kind)?;
    let frame = frame::decode(&Bytes::copy_from_slice(bytes))?
        .context("notification frame is unavailable")?;
    ensure!(
        frame.kind == kind && frame.subject.as_ref() == source,
        "notification subject differs from its Source subscription"
    );
    Ok(crate::encode_array(&[tag, target, &frame.payload]))
}

pub(crate) fn translate_frame(frame: &frame::Push, target: &[u8]) -> Result<Bytes> {
    let tag = translated_tag(frame.kind)?;
    let parts = [tag, target, &frame.payload];
    let prefix = b"*3\r\n";
    let capacity = parts
        .iter()
        .try_fold(prefix.len(), |size, part| {
            let digits = part.len().max(1).ilog10() as usize + 1;
            size.checked_add(part.len())?.checked_add(digits + 5)
        })
        .context("Redis notification frame length overflow")?;
    let mut output = frame_arena::allocate(capacity);
    if output.is_heap_allocated() {
        tracing::debug!(
            payload_bytes = capacity,
            "Redis push arena used heap fallback"
        );
    }
    output.extend_from_slice(prefix);
    for part in parts {
        write!(output, "${}\r\n", part.len())?;
        output.extend_from_slice(part);
        output.extend_from_slice(b"\r\n");
    }
    Ok(Bytes::from_owner(output.freeze()))
}

fn translated_tag(kind: RedisSubscriptionKind) -> Result<&'static [u8]> {
    // Generated key contracts currently select SUBSCRIBE, not patterns. A
    // changed pattern does not prove the concrete publication channel changed.
    match kind {
        RedisSubscriptionKind::Channel => Ok(b"message"),
        RedisSubscriptionKind::ShardChannel => Ok(b"smessage"),
        RedisSubscriptionKind::Pattern => {
            anyhow::bail!("generated pattern subscriptions require a concrete channel contract")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn translation_preserves_binary_payload_and_requires_the_exact_native_subject() {
        let payload = b"\0source\r\n\xff";
        for (kind, tag) in [
            (RedisSubscriptionKind::Channel, b"message".as_slice()),
            (RedisSubscriptionKind::ShardChannel, b"smessage".as_slice()),
        ] {
            let raw = crate::encode_array(&[tag, b"source", payload]);
            let expected = crate::encode_array(&[tag, b"longer-target", payload]);
            let push = frame::decode(&Bytes::copy_from_slice(&raw))
                .unwrap()
                .unwrap();
            assert_eq!(
                translate_frame(&push, b"longer-target").unwrap().as_ref(),
                expected,
            );
            assert_eq!(
                translate(&raw, kind, b"source", b"longer-target").unwrap(),
                expected
            );
            assert!(translate(&raw, kind, b"other-source", b"target").is_err());
            assert!(translate(&raw, RedisSubscriptionKind::Pattern, b"source", b"target").is_err());
        }
    }
}
