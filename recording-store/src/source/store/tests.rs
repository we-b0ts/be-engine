use super::*;
use crate::source::index::{Builder, FileIndex, IndexedRecord};
use serde_json::json;
use std::{hint::black_box, time::Instant};

fn index_document(rows: usize) -> Result<Vec<u8>> {
    let dir = tempfile::tempdir()?;
    let file = dir.path().join("dependencies.jsonl");
    let event = json!({"event_type":"sample_exchange","capture":{"owner":"case","connection":"bounded","protocol":"sample"}});
    let line = format!("{event}\n");
    fs::write(&file, line.repeat(rows))?;
    let mut builder =
        Builder::with_evidence(FileStamp::read_native(&file)?, Default::default(), |_| true);
    for i in 1..=rows {
        builder.observe(i, line.as_bytes(), Some(&event))?;
    }
    let mut index = builder.finish()?;
    let records = index.indexes.entry("sample".into()).or_default();
    for proof in index.proof_records.as_ref().unwrap() {
        records.push(IndexedRecord {
            location: proof.location.clone(),
            key: proof.location.sha256.clone(),
            connection_id: Some("bounded".into()),
            summary: json!({"command":"read","endpoint":"test.example","positions":[1,10,125]}),
        });
    }
    let path = dir.path().join("index");
    write_json(&path, &index)?;
    Ok(fs::read(path)?)
}

#[test]
#[ignore = "local release benchmark of checksummed evidence indexes"]
fn measure_index_decoding() -> Result<()> {
    for rows in [16, 256, 1024] {
        let bytes = index_document(rows)?;
        let rounds = 16384 / rows;
        let started = Instant::now();
        for _ in 0..rounds {
            let (index, _) = decode_json::<FileIndex>(black_box(&bytes))?;
            assert_eq!(index.events, rows);
            black_box(index);
        }
        let decode = started.elapsed();
        let started = Instant::now();
        for _ in 0..16384 {
            black_box(digest(black_box(&bytes[..rows])));
        }
        println!(
            "rows={rows} rounds={rounds} bytes={} decode_ms={:.4} digest_ms={:.4}",
            bytes.len(),
            decode.as_secs_f64() * 1000.0,
            started.elapsed().as_secs_f64() * 1000.0
        );
    }
    Ok(())
}

#[test]
fn index_writer_emits_exactly_checksummed_framing() -> Result<()> {
    use sha2::{Digest, Sha256};
    let bytes = index_document(3)?;
    let (hex, payload) = canonical_parts(&bytes).unwrap();
    let expected = format!("{:x}", Sha256::digest(payload));
    assert_eq!(hex, expected.as_bytes());
    let (index, actual) = decode_json::<FileIndex>(&bytes)?;
    assert_eq!(index.events, 3);
    assert_eq!(actual, expected);
    for i in 0..=255 {
        let bytes = [i, 0, i];
        assert_eq!(digest(&bytes), format!("{:x}", Sha256::digest(bytes)));
    }
    Ok(())
}

#[test]
fn malformed_or_ambiguous_index_payloads_are_rejected() {
    for payload in [r#"1,"payload":2"#, "1,2", "1}", "{", "1 true", ""] {
        let checksum = digest(payload.as_bytes());
        let document = format!("{PREFIX}{checksum}{PAYLOAD}{payload}}}");
        assert!(
            decode_json::<Value>(document.as_bytes()).is_err(),
            "{payload}"
        );
    }
    let checksum = digest(b"1");
    let document = format!("{PREFIX}{checksum}{PAYLOAD}2}}");
    let err = decode_json::<Value>(document.as_bytes()).unwrap_err();
    assert!(err.to_string().contains("checksum mismatch"));
    for end in 0..document.len() {
        assert!(decode_json::<Value>(&document.as_bytes()[..end]).is_err());
    }
}

#[test]
fn general_index_reader_handles_whitespace_and_escaped_strings() -> Result<()> {
    let value = json!({"text":"escaped }\n\"payload\": {","numbers":[3,2,1]});
    let payload = serde_json::to_string(&value)?;
    let checksum = digest(payload.as_bytes());
    for document in [
        format!("{PREFIX}{checksum}{PAYLOAD}{payload}}}"),
        format!("{PREFIX}{checksum}{PAYLOAD} {payload}\n}}"),
        format!(r#"{{"payload":{payload},"sha256":"{checksum}","format":"dependency-index/v2"}}"#),
        format!(r#"{{"payload":{payload},"sha256":"{checksum}"}}"#),
    ] {
        let (decoded, actual) = decode_json::<Value>(document.as_bytes())?;
        assert_eq!(decoded, value);
        assert_eq!(actual, checksum);
    }
    Ok(())
}
