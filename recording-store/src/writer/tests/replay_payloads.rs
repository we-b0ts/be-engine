use super::*;
use crate::{
    format::PayloadRef,
    session::{self, ReplayEvent},
    source::{FileStamp, RecordLocation, recording},
};
use std::fs;

async fn sealed_session(root: &Path) -> Result<RecordLocation> {
    let epoch = Uuid::new_v4();
    let mut ledger = LedgerFiles::initialize_for_mode(root, epoch, epoch, true).await?;
    let mut files = JsonlWriterPool::new(JsonlBufferSettings {
        capacity: 4096,
        flush_interval: Duration::from_secs(30),
    });
    for (sequence, event) in [
        (1, SessionEvent::SourceStart),
        (
            2,
            SessionEvent::PrimaryRequest {
                exchange: Uuid::new_v4(),
                request: json!({"method":"GET", "uri":"/primary"}),
            },
        ),
    ] {
        ledger
            .append_session_event(
                &mut files,
                &RecordedEvent {
                    sequence,
                    offset_micros: sequence,
                    event,
                },
            )
            .await?;
    }
    let location = ledger
        .append_dependency(
            &mut files,
            json!({
                "recording_id": epoch,
                "capture": {"sequence": 3, "process_epoch": epoch},
                "outcome": {"kind": "response"},
                "capture_complete": true,
                "request": traffic_model::capture::capture_body(b"req-data", usize::MAX),
                "response": traffic_model::capture::capture_body(b"res-data", usize::MAX),
            }),
            &DependencyOwner::Startup {
                process_epoch: epoch,
                initialization_unit: "session".into(),
            },
            RecordKind::Exchange,
            &RowLayout::default(),
            Some(RowStamp {
                sequence: 3,
                offset_micros: 3,
            }),
            RowStamp {
                sequence: 4,
                offset_micros: 4,
            },
        )
        .await?;
    write_session_manifest(root, epoch, epoch, ledger.seal(&mut files).await?)?;
    Ok(location)
}

#[tokio::test]
async fn optional_read_witness_budgets_the_row_and_all_external_payloads() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let location = sealed_session(directory.path()).await?;
    let path = directory.path().join(session::FILE);
    let source = RecordSource::new(
        &path,
        FileStamp::read(&path)?,
        Arc::new(Mutex::new(RecordReader::for_replay(0))),
    );
    let row_bytes = usize::try_from(location.length)?;
    let record = source.reference(location);
    assert!(record.load_bounded_session_value(row_bytes - 1)?.is_none());
    // The compact row fits, but its request and reply point to separate ranges.
    assert!(record.load_bounded_session_value(row_bytes)?.is_none());
    assert_eq!(
        record
            .load_bounded_session_value(row_bytes + 4096)?
            .unwrap(),
        record.load_value()?
    );
    Ok(())
}

#[tokio::test]
async fn replay_reads_changed_same_size_payloads_while_evidence_detects_the_change() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let root = directory.path();
    let location = sealed_session(root).await?;
    let segment = root.join(PayloadRef::path(0));
    let mut bytes = fs::read(&segment)?;
    for marker in [b"primary".as_slice(), b"req-data", b"res-data"] {
        let position = bytes
            .windows(marker.len())
            .position(|part| part == marker)
            .context("expected a stored payload")?;
        bytes[position].make_ascii_uppercase();
    }
    fs::write(segment, bytes)?;
    let (_, manifest) = recording::manifest(root)?;
    recording::check_payload_sizes(root, &manifest)?;
    recording::authenticate_files(root, recording::ReadPurpose::Replay)?;

    // SAFETY: the fixture stays immutable from here until all slices are dropped.
    let mut primary = unsafe { session::read_for_replay(root)? };
    let event = primary.nth(1).context("missing primary request")??.event;
    assert!(
        matches!(event, ReplayEvent::Event(SessionEvent::PrimaryRequest { request, .. }) if request["uri"] == "/Primary")
    );

    let journal = root.join(session::FILE);
    // SAFETY: both readers use the same immutable fixture.
    for reader in [RecordReader::for_replay(0), unsafe {
        RecordReader::for_session_replay(0)
    }] {
        let source = RecordSource::new(
            &journal,
            FileStamp::read(&journal)?,
            Arc::new(Mutex::new(reader)),
        );
        let record = source.reference(location.clone());
        assert_eq!(
            record.load_request()?["request"],
            json!(traffic_model::capture::capture_body(
                b"Req-data",
                usize::MAX
            ))
        );
        let metadata = record.load_metadata()?;
        let projected = record.load_session_dependency(|event_type| {
            assert_eq!(metadata["event_type"].as_str(), event_type);
            true
        })?;
        assert_eq!(projected, record.load_value()?);
        assert_eq!(
            &record
                .load_response_bytes()?
                .context("missing raw response")?[..],
            b"Res-data"
        );
    }
    let error = session::read(root).unwrap_err();
    assert!(format!("{error:#}").contains("sealed payload changed"));
    assert!(
        recording::authenticate(root)
            .unwrap_err()
            .to_string()
            .contains("payload/00000000.bin")
    );
    Ok(())
}

#[tokio::test]
async fn admission_checks_even_unreferenced_payloads_before_replay() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let root = directory.path();
    sealed_session(root).await?;
    let (_, mut manifest) = recording::manifest(root)?;
    let path = PayloadRef::path(7);
    manifest.files.push(LedgerFileIdentity {
        path: path.clone(),
        length: 4,
        sha256: crate::source::digest(b"data"),
        chunk_root: None,
    });
    let segment = root.join(&path);
    assert!(
        recording::check_payload_sizes(root, &manifest)
            .unwrap_err()
            .to_string()
            .contains(&path)
    );
    fs::write(&segment, b"bad")?;
    assert!(
        recording::check_payload_sizes(root, &manifest)
            .unwrap_err()
            .to_string()
            .contains("expected 4, found 3")
    );
    fs::write(&segment, b"data")?;
    recording::check_payload_sizes(root, &manifest)?;
    fs::remove_file(&segment)?;
    std::os::unix::fs::symlink(root.join(PayloadRef::path(0)), &segment)?;
    assert!(recording::check_payload_sizes(root, &manifest).is_err());
    Ok(())
}

#[tokio::test]
async fn legacy_timeline_checks_its_length_without_authenticating_payload_contents() -> Result<()> {
    use traffic_model::recording::{COMPACT_RECORDING_SCHEMA, MANIFEST_FILE};

    let directory = tempfile::tempdir()?;
    let root = directory.path();
    sealed_session(root).await?;
    let (_, mut manifest) = recording::manifest(root)?;
    // Historical Session timelines have a partition directory and no chunk checksums.
    manifest.schema = COMPACT_RECORDING_SCHEMA.into();
    manifest
        .files
        .retain(|entry| entry.path != crate::session_integrity::INDEX);
    for entry in &mut manifest.files {
        entry.chunk_root = None;
    }
    let header = manifest.run_epoch.as_bytes();
    fs::write(root.join(partitions::DIRECTORY), header)?;
    manifest.files.push(LedgerFileIdentity {
        path: partitions::DIRECTORY.into(),
        length: header.len() as u64,
        sha256: crate::source::digest(header),
        chunk_root: None,
    });
    let payload = manifest
        .files
        .iter_mut()
        .find(|entry| entry.path == PayloadRef::path(0))
        .unwrap();
    payload.sha256 = crate::source::digest(b"old contents");
    fs::write(root.join(MANIFEST_FILE), serde_json::to_vec(&manifest)?)?;

    assert_eq!(
        crate::session_timeline::read_for_replay(root)?
            .collect::<Result<Vec<_>>>()?
            .len(),
        2
    );
    assert!(crate::session_timeline::read(root).is_err());
    fs::write(root.join(session::FILE), b"truncated")?;
    assert!(crate::session_timeline::read_for_replay(root).is_err());
    Ok(())
}

#[tokio::test]
async fn incomplete_session_requires_an_explicit_boundary_and_never_returns_success() -> Result<()>
{
    use crate::session_timeline::{self, PartialReplayStop};
    use traffic_model::recording::MANIFEST_FILE;

    let directory = tempfile::tempdir()?;
    let root = directory.path();
    sealed_session(root).await?;
    let (_, mut manifest) = recording::manifest(root)?;
    manifest.capture_complete = false;
    let save = |value: &traffic_model::recording::RecordingManifest| {
        fs::write(root.join(MANIFEST_FILE), serde_json::to_vec(value).unwrap())
    };
    save(&manifest)?;
    assert!(session_timeline::read_for_replay(root).is_err());
    manifest.coverage.replay_stop_before = std::num::NonZeroU64::new(2);
    save(&manifest)?;
    let mut events = session_timeline::read_for_replay(root)?;
    assert!(events.next().unwrap().is_ok());
    let err = events.next().unwrap().err().unwrap();
    assert_eq!(err.downcast_ref::<PartialReplayStop>().unwrap().0, 2);
    assert!(events.next().is_none());
    assert_eq!(
        session_timeline::read(root)?
            .collect::<Result<Vec<_>>>()?
            .len(),
        2
    );
    manifest.coverage.replay_stop_before = std::num::NonZeroU64::new(3);
    save(&manifest)?;
    assert!(
        session_timeline::read_for_replay(root)?
            .collect::<Result<Vec<_>>>()
            .is_err()
    );
    Ok(())
}
