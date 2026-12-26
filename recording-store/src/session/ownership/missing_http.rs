//! Recording-local HTTP gaps. Never synthesize an event in the sealed timeline.
use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    io::{BufRead, BufReader},
    net::SocketAddrV4,
    path::Path,
};

use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use traffic_model::trace::CaptureEvent;
use uuid::Uuid;

use crate::{event_format, session_integrity, session_records, source::recording};

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Exchange {
    pub case_request_seq: u64,
    pub after_response_seq: u64,
    pub before_request_seq: u64,
    pub provenance: Provenance,
    pub request: Request,
    pub response: Response,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Provenance {
    Derived,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub authority: SocketAddrV4,
    pub method: String,
    pub path: String,
    pub headers: BTreeMap<String, String>,
    pub body: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Response {
    pub status: u16,
    pub body: String,
}

impl Exchange {
    pub fn check(&self) -> Result<()> {
        let req = &self.request;
        let addr = req.authority;
        ensure!(
            self.case_request_seq > 0
                && self.case_request_seq < self.after_response_seq
                && self.after_response_seq < self.before_request_seq,
            "invalid missing HTTP Case or anchors"
        );
        ensure!(
            addr.port() != 0
                && !addr.ip().is_loopback()
                && !addr.ip().is_unspecified()
                && !addr.ip().is_multicast()
                && !addr.ip().is_broadcast(),
            "invalid missing HTTP destination"
        );
        ensure!(
            !req.method.is_empty()
                && req.method.bytes().all(|c| c.is_ascii_uppercase())
                && req.path.starts_with('/')
                && !req.path.contains('#')
                && req.path.bytes().all(|c| c.is_ascii_graphic()),
            "invalid missing HTTP method or path"
        );
        ensure!(
            req.headers.keys().all(|k| !k.is_empty()
                && k != "host"
                && k.bytes()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')),
            "expected lower-case request header names"
        );
        ensure!(
            (200..=599).contains(&self.response.status)
                && serde_json::from_str::<serde_json::Value>(&self.response.body).is_ok(),
            "expected a derived HTTP status and JSON body"
        );
        Ok(())
    }
}

/// Read only event metadata. Both anchors must bound a real gap between
/// consecutive HTTP exchanges belonging to the same admitted Case.
pub fn validate(root: &Path, entries: &[Exchange], ids: &BTreeMap<u64, Uuid>) -> Result<()> {
    if entries.is_empty() {
        return Ok(());
    }
    let mut wanted = BTreeSet::new();
    let mut slots = BTreeSet::new();
    for r in entries {
        r.check()?;
        let case = ids[&r.case_request_seq];
        ensure!(
            slots.insert((case, r.before_request_seq)),
            "duplicate missing HTTP gap before {}",
            r.before_request_seq
        );
        wanted.insert(case);
    }
    let (root, manifest) = recording::manifest(root)?;
    let input = session_integrity::events_with(&root, &manifest, recording::ReadPurpose::Replay)?;
    let mut reader = BufReader::new(input);
    let mut rows = HashMap::<Uuid, BTreeMap<u64, u64>>::new();
    let mut requests = HashMap::new();
    let mut line = Vec::new();
    while reader.read_until(b'\n', &mut line)? != 0 {
        let row = event_format::Row::parse(&line)?;
        let seq = row.sequence;
        match row.kind {
            b"capture_started" => {
                if let Some(event) = row.stream_event(manifest.run_epoch)?
                    && let CaptureEvent::Started {
                        admitted_case: Some(id),
                        ..
                    } = event.event
                    && wanted.contains(&id)
                {
                    requests.insert(seq, id);
                }
            }
            b"dependency" if !requests.is_empty() => {
                let cells = row.payload();
                let admission = session_records::compact_admission(cells)?;
                if let Some(id) = requests.remove(&admission)
                    && cells.split(|&c| c == b'\t').nth(1) == Some(b"http")
                {
                    rows.entry(id).or_default().insert(admission, seq);
                }
            }
            _ => {}
        }
        line.clear();
    }
    for r in entries {
        ensure!(
            rows.get(&ids[&r.case_request_seq])
                .is_some_and(|row| adjacent(row, r)),
            "missing HTTP anchors {} and {} do not bound consecutive HTTP dependencies of Case {}",
            r.after_response_seq,
            r.before_request_seq,
            r.case_request_seq
        );
    }
    Ok(())
}

fn adjacent(row: &BTreeMap<u64, u64>, r: &Exchange) -> bool {
    row.contains_key(&r.before_request_seq)
        && row
            .range(..r.before_request_seq)
            .next_back()
            .is_some_and(|(_, seq)| *seq == r.after_response_seq)
}

#[test]
fn missing_http_requires_adjacent_http_anchors() {
    let mut r: Exchange = serde_json::from_value(serde_json::json!({
        "case_request_seq":1,"after_response_seq":5,"before_request_seq":8,
        "provenance":"derived","request":{"authority":"192.0.2.7:8080",
        "method":"POST","path":"/probe","headers":{},"body":"{}"},
        "response":{"status":200,"body":"{}"}
    }))
    .unwrap();
    assert!(r.check().is_ok());
    assert!(adjacent(&[(3, 5), (8, 9)].into(), &r));
    assert!(!adjacent(&[(3, 5), (6, 7), (8, 9)].into(), &r));
    assert!(!adjacent(&[(3, 5)].into(), &r));
    r.before_request_seq = 4;
    assert!(r.check().is_err());
}
