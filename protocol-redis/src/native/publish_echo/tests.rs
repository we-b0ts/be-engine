use super::*;
use serde_json::json;
use traffic_model::recording::ProtocolRef;
use uuid::Uuid;

fn clock(micros: i64) -> DateTime<Utc> {
    DateTime::from_timestamp_micros(micros).unwrap()
}

fn endpoint(port: u16) -> Endpoint {
    Endpoint {
        host: "redis.test".into(),
        port,
    }
}

fn capture(sequence: u64, time: i64) -> CaptureMetadata {
    let epoch = Uuid::nil();
    serde_json::from_value(json!({
        "exchange_id": epoch, "sequence": sequence, "process_epoch": epoch, "phase":"runtime",
        "started_at": clock(time), "protocol_ref": ProtocolRef::connection("redis", epoch, 1),
        "attribution": {"kind":"startup", "process_epoch":epoch,"initialization_unit":"test"},
        "effect_index":0, "semantic_required":true,
    }))
    .unwrap()
}

fn message(kind: &[u8], channel: &[u8], payload: &[u8]) -> NotificationMessage {
    let args: Vec<&[u8]> = if kind == b"pmessage" {
        vec![kind, b"e*", channel, payload]
    } else {
        vec![kind, channel, payload]
    };
    NotificationMessage::decode(crate::encode_array(&args).into()).unwrap()
}

fn publication(sequence: u64, target: &'static [u8]) -> Publication {
    Publication {
        endpoint: endpoint(6379),
        started: clock(100),
        sequence,
        channel: Bytes::from_static(b"events"),
        source: Bytes::from_static(b"source"),
        target: Bytes::from_static(target),
        changed: target != b"source",
    }
}

#[test]
fn matches_only_exact_messages_in_the_admitted_source_interval() {
    let mut echoes = PublicationEchoes::default();
    echoes.insert(clock(102), publication(10, b"target"));
    let time = capture(11, 101);
    for kind in [b"message".as_slice(), b"pmessage"] {
        let frame = message(kind, b"events", b"source");
        assert_eq!(
            echoes
                .delivery(&endpoint(6379), &time, &frame, None)
                .unwrap(),
            b"target".as_slice()
        );
        assert!(
            echoes
                .delivery(&endpoint(6380), &time, &frame, None)
                .is_none()
        );
        for (sequence, offset) in [(9, 101), (11, 99), (11, 103)] {
            assert!(
                echoes
                    .delivery(&endpoint(6379), &capture(sequence, offset), &frame, None)
                    .is_none()
            );
        }
    }
    for frame in [
        message(b"message", b"other", b"source"),
        message(b"message", b"events", b"external"),
        message(b"smessage", b"events", b"source"),
    ] {
        assert!(
            echoes
                .delivery(&endpoint(6379), &time, &frame, None)
                .is_none()
        );
    }
    let frame = message(b"message", b"events", b"source");
    assert_eq!(
        echoes
            .delivery(&endpoint(6379), &capture(13, 103), &frame, Some(10))
            .unwrap(),
        b"target".as_slice(),
    );
    assert!(
        echoes
            .delivery(&endpoint(6379), &capture(13, 103), &frame, Some(12))
            .is_none()
    );
    echoes.advance(clock(103));
    assert!(echoes.by_end.is_empty());
    assert_eq!(echoes.bytes, 0);
}

#[test]
fn conflicting_publishers_and_evicted_windows_cannot_redirect_a_notification() {
    let mut echoes = PublicationEchoes::default();
    let frame = message(b"message", b"events", b"source");
    echoes.insert(clock(104), publication(10, b"first"));
    echoes.insert(clock(104), publication(11, b"second"));
    assert!(
        echoes
            .delivery(&endpoint(6379), &capture(12, 100), &frame, None)
            .is_none()
    );
    for n in 12..(12 + MAX_OVERLAPPING_PUBLICATIONS as u64) {
        echoes.insert(clock(104), publication(n, b"second"));
    }
    assert!(
        echoes
            .delivery(&endpoint(6379), &capture(999, 100), &frame, None)
            .is_none()
    );
    let mut next = publication(1000, b"next");
    next.started = clock(107);
    echoes.insert(clock(110), next);
    assert_eq!(
        echoes
            .delivery(&endpoint(6379), &capture(1001, 108), &frame, None)
            .unwrap(),
        b"next".as_slice()
    );
}
