//! Restore a damaged legacy COM_QUERY before matching, without editing its tape.
use anyhow::{Context, Result, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{collections::BTreeMap, path::Path};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Evidence {
    pub(super) request_seq: u64,
    base64: String,
}

pub(super) fn restore(root: &Path, rows: Vec<Evidence>) -> Result<BTreeMap<u64, String>> {
    let mut restored = BTreeMap::new();
    for row in rows {
        let seq = row.request_seq;
        let event = traffic_recording_store::session_records::query_dependency(root, seq)?;
        ensure!(
            event["event_type"] == "mysql_exchange"
                && event["command"] == "COM_QUERY"
                && event["capture"]["sequence"] == seq,
            "expected MySQL COM_QUERY at {seq}"
        );
        let sql = event["sql"].as_str().context("missing SQL")?;
        let bytes = STANDARD.decode(row.base64)?;
        let recovered = recover(sql, &bytes)
            .with_context(|| format!("binary evidence does not match SQL at {seq}"))?;
        ensure!(
            restored.insert(seq, recovered).is_none(),
            "duplicate binary repair at {seq}"
        );
    }
    Ok(restored)
}

fn recover(sql: &str, bytes: &[u8]) -> Option<String> {
    let digest = format!("{:x}", Sha256::digest(bytes));
    traffic_protocol_mysql::sql::restore_literal(sql, bytes, &digest)
}

#[test]
fn requires_unique_lossy_literal_and_original_digest() {
    let digest = format!("{:x}", Sha256::digest([255]));
    let sql = format!("UPDATE t SET b='�', d='{digest}' WHERE id=1");
    assert_eq!(recover(&sql, &[255]), Some(sql.replace("'�'", "X'ff'")));
    assert!(recover(&sql, &[254]).is_none());
    assert!(recover(&sql, &[1, 255]).is_none());
    assert!(recover(&sql.replace("id=1", "id='�'"), &[255]).is_none());
    assert!(recover("SELECT '�'", &[255]).is_none());
}
