use super::*;
use crate::writer::tests::write_session_manifest;
use serde_json::json;
use std::{fs, time::Instant};
use traffic_model::observation::{RequestObservation, RequestScope, source::Event};
use uuid::Uuid;

fn event(draw: bool, task: Uuid) -> Result<Event> {
    let context = RequestObservation {
        scope: RequestScope::Process,
        task_id: task,
        operation_id: Uuid::new_v4(),
    };
    Ok(serde_json::from_value(if draw {
        json!({"context":context,"kind":"generated_value","phase":"complete","monotonic_ns":1,
            "generated_value":{"site":"events.clock","input":{"format":"unix_seconds","value":1000000000}}})
    } else {
        json!({"context":context,"kind":"sleep","phase":"complete","monotonic_ns":1})
    })?)
}

#[tokio::test]
async fn empty_streams_are_sealed_and_recorder_identity_is_not_transferable() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let root = dir.path();
    let writer = ObservationWriter::create(root)?;
    let sealed = writer.finish().await?;
    let files = sealed.into_identities(root)?;
    assert!(
        files
            .iter()
            .all(|file| file.length == 0 && file.sha256 == crate::source::digest(&[]))
    );
    fs::write(root.join(crate::session::FILE), [])?;
    write_session_manifest(root, Uuid::new_v4(), Uuid::new_v4(), files.into())?;
    generated::visit(root, None, |_| unreachable!())?;
    visit_activity(root, false, |_| unreachable!())?;
    let other = tempfile::tempdir()?;
    assert!(
        ObservationWriter::create(other.path())?
            .finish()
            .await?
            .into_identities(root)
            .is_err()
    );
    fs::remove_file(root.join(Stream::Generated.name()))?;
    assert!(generated::visit(root, None, |_| unreachable!()).is_err());
    Ok(())
}

#[tokio::test]
async fn stream_mismatch_does_not_turn_generated_work_into_an_ignored_frame() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let root = dir.path();
    fs::write(root.join(crate::session::FILE), [])?;
    let mut writer = ObservationWriter::create(root)?;
    writer.append(event(true, Uuid::new_v4())?, 123).await?;
    let mut files = writer.finish().await?.into_identities(root)?;
    let path = root.join(Stream::Activity.name());
    let empty = root.join("empty");
    fs::rename(&path, &empty)?;
    fs::rename(root.join(Stream::Generated.name()), &path)?;
    fs::rename(empty, root.join(Stream::Generated.name()))?;
    let (first, second) = files.split_at_mut(1);
    std::mem::swap(&mut first[0].path, &mut second[0].path);
    write_session_manifest(root, Uuid::new_v4(), Uuid::new_v4(), files.into())?;
    let err = visit_activity(root, false, |_| unreachable!()).unwrap_err();
    assert!(err.to_string().contains("wrong log"));
    Ok(())
}

#[tokio::test]
#[ignore = "release-mode measurement of the separate managed and runtime observation reads"]
async fn measure_observation_visits() -> Result<()> {
    for (count, every) in [(131072, 0), (131072, 100), (131072, 2), (131072, 1)] {
        let dir = tempfile::tempdir()?;
        let root = dir.path();
        fs::write(root.join(crate::session::FILE), [])?;
        let mut writer = ObservationWriter::create(root)?;
        let task = Uuid::new_v4();
        let mut draws = 0;
        for n in 1..=count {
            let draw = every != 0 && n % every == 0;
            draws += usize::from(draw);
            writer.append(event(draw, task)?, n as u64).await?;
        }
        let files = writer.finish().await?.into_identities(root)?;
        write_session_manifest(root, Uuid::new_v4(), Uuid::new_v4(), files.into())?;
        let mut active = 0;
        let start = Instant::now();
        visit_activity(root, false, |_| {
            active += 1;
            Ok(())
        })?;
        let activity_ms = start.elapsed().as_secs_f64() * 1000.;
        let mut observed = 0;
        let next = Instant::now();
        generated::visit(root, None, |_| {
            observed += 1;
            Ok(())
        })?;
        let generated_ms = next.elapsed().as_secs_f64() * 1000.;
        let total_ms = start.elapsed().as_secs_f64() * 1000.;
        assert_eq!((active, observed), (count - draws, draws));
        println!(
            "observations={count} generated={draws} activity_ms={activity_ms:.3} generated_ms={generated_ms:.3} total_ms={total_ms:.3}"
        );
    }
    Ok(())
}
