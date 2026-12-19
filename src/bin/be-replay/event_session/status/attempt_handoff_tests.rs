use std::fs;

use traffic_recording_store::source::digest;

use crate::event_session::admission::CurrentAttempt;

use super::{policy_review_tests::fixture, *};

#[test]
fn a_playback_failure_takes_precedence_over_an_earlier_attempts_gap() -> Result<()> {
    let target = tempfile::tempdir()?;
    let (repo, mut round, mut previous) = fixture(target.path(), false);
    let root = repo.root.join("recording");
    fs::create_dir(&root)?;
    let recording = Recording {
        id: round.recording_id.clone(),
        root: root.canonicalize()?,
        identity: round.recording_identity.clone(),
    };
    let attempts = traffic_e2e::internal_runtime::root(&repo.root)
        .join(&round.run_key)
        .join("event-sessions")
        .join(digest(recording.root.as_os_str().as_encoded_bytes()));

    previous.recording_root = recording.root.clone();
    previous.engine_revision = Some("old-gap-engine".into());
    previous.events.last_sequence = Some(19);
    previous.events.failure = Some(json!({
        "reason":"next recorded dependency request timed out",
        "expected":{"sequence":20,"kind":"request","dependency_sequence":20}
    }));
    round.workflow = serde_json::from_value(json!({
        "failure":{"attempt_id":previous.attempt_id,"seq":20},
        "window":{"from_seq":20,"through_seq":30,"coverage":{
            "required":[20],"unconfirmed":[20]
        }},
        "owners":{"20":{"group":"startup","scope":"startup","seq":20}},
        "groups":{"gaps":[{"gap":{
            "group":"startup","assignment_id":Uuid::nil().simple(),"sequences":[20],
            "evidence":"The Source dependency could not be replayed.",
            "engine_revision":previous.engine_revision,"attempt":{"id":previous.attempt_id}
        }}]}
    }))?;

    let mut latest = previous.clone();
    latest.attempt_id = Uuid::new_v4().simple().to_string();
    let previous_dir = attempts.join(&previous.attempt_id);
    let latest_dir = attempts.join(&latest.attempt_id);
    for directory in [&previous_dir, &latest_dir] {
        fs::create_dir_all(directory)?;
        fs::File::create(directory.join("attempt.lock"))?;
    }
    fs::write(
        previous_dir.join("event-result.json"),
        serde_json::to_vec(&previous)?,
    )?;
    fs::write(
        attempts.join("current-attempt.json"),
        serde_json::to_vec(&json!({
            "id":latest.attempt_id,"previous_attempt":previous.identity(),
            "previous_replay_attempt":previous.identity()
        }))?,
    )?;
    let load = |latest: &E2eEventSessionResult| -> Result<CurrentAttempt> {
        fs::write(
            latest_dir.join("event-result.json"),
            serde_json::to_vec(latest)?,
        )?;
        CurrentAttempt::load(&repo, &round, &recording)
    };

    latest.events.last_sequence = Some(9);
    latest.events.matched = 5;
    latest.events.expected = None;
    latest.events.failure = Some(json!({
        "reason":"prepare Source Session event: invalid Source row",
        "reported_sequence":13
    }));
    let active = load(&latest)?;
    assert_eq!(
        active.handoff().attempt.as_ref().unwrap().attempt_id,
        latest.attempt_id
    );
    let action = active.action(&repo, &round)?.output;
    assert_eq!(action["details"]["reason"], "replay_execution_error");

    latest.events.failure = Some(json!({
        "reason":"prepare Source Session event: Replay timer anchors [LearnedAt(10)] do not match Source event Message at sequence 13",
        "reported_sequence":13
    }));
    latest.engine_revision = Some(build_info::ENGINE_FINGERPRINT.into());
    let current = load(&latest)?;
    assert!(
        current
            .require_requested_engine_retry(&repo.head)
            .unwrap_err()
            .to_string()
            .contains("already ran")
    );
    let blocked = current.action(&repo, &round)?.output;
    assert_eq!(blocked["kind"], "engine_update_required");
    assert_eq!(blocked["details"]["reason"], "replay_engine_failure");
    assert_eq!(blocked["details"]["seq"], 13);
    assert_eq!(json!(failure_view(&latest))["origin"], "engine");

    let mut corrected = latest.clone();
    corrected.target_commit = Some(repo.head.clone());
    corrected.timer_plan_fingerprint = Some("previous-anchor".into());
    let retry = load(&corrected)?.action(&repo, &round)?.output;
    assert_eq!(retry["command"], json!(["run"]));

    latest.engine_revision = Some("engine-with-skipped-anchor".into());
    let current = load(&latest)?;
    assert!(
        current
            .require_requested_engine_retry("different-head")
            .is_err()
    );
    current.require_requested_engine_retry(&repo.head)?;
    let retry = current.action(&repo, &round)?.output;
    assert_eq!(retry["kind"], "advance_required");
    assert_eq!(retry["details"]["reason"], "engine_changed");
    assert_eq!(retry["details"]["seq"], 13);

    latest.phase = E2eEventSessionPhase::Building;
    latest.events = Default::default();
    let build = load(&latest)?;
    assert_eq!(
        build.handoff().attempt.as_ref().unwrap().attempt_id,
        previous.attempt_id
    );
    Ok(())
}
