//! Exercise the real session_commit path while the last SDK write is pending.
use super::{
    super::{
        EventKind, ReplayControlRequest, SequencePlan, SequenceRuntime, Session, SourceEvent,
        control, generated::Request,
    },
    empty_runtime,
};
use anyhow::Result;
use serde_json::json;
use std::time::Duration;
use traffic_model::observation::{
    RequestScope,
    generated::{Format, Input, Sample},
};
use uuid::Uuid;

fn session(count: u64) -> Result<(Session, Request)> {
    let timeline = SequenceRuntime::new(SequencePlan::compile([SourceEvent {
        sequence: 91,
        dependency_sequence: 0,
        offset_micros: 0,
        kind: EventKind::SessionSourceExit,
    }])?);
    let mut session = Session::new(timeline, Duration::from_secs(1));
    let scope = RequestScope::Case {
        case_id: Uuid::new_v4(),
    };
    for index in 1..=count {
        session.generated.push(
            (scope, None),
            index,
            Sample {
                site: format!("clock.{index}"),
                input: Input::UnixMillis(1922334411255),
                constraint: None,
            },
            Some(index),
        )?;
    }
    let request = Request {
        version: 1,
        generated_value: "clock.1".into(),
        scope,
        task_id: Uuid::new_v4(),
        format: Format::UnixMillis,
        candidate: None,
    };
    Ok((session, request))
}

fn commit() -> ReplayControlRequest {
    serde_json::from_value(json!({"command":"session_commit","sequence":91})).unwrap()
}

#[tokio::test]
async fn generated_input_must_reach_the_sdk_before_source_exit() -> Result<()> {
    for sent in [true, false] {
        let directory = tempfile::tempdir()?;
        let runtime = empty_runtime(directory.path()).await?;
        let (mut session, request) = session(1)?;
        let delivery = session.issue_generated(&request)?;
        runtime.state.lock().await.session_events = Some(session);
        let command = commit();
        let response = control(&command, runtime.state.clone());
        tokio::pin!(response);
        assert!(futures_util::poll!(&mut response).is_pending());
        assert!(
            runtime.state.try_lock().is_ok(),
            "session lock held across SDK I/O"
        );
        if sent {
            delivery.sent();
        } else {
            drop(delivery);
        }
        let response = tokio::time::timeout(Duration::from_secs(1), response).await?;
        assert_eq!(response["ok"], sent, "{response}");
        assert_eq!(response["session_events"]["complete"], sent);
        if !sent {
            assert!(response["error"].as_str().unwrap().contains("cancelled"));
        }
    }
    Ok(())
}

#[tokio::test]
async fn generated_exit_report_bounds_all_missing_sites_and_preserves_the_real_cursor() -> Result<()>
{
    let directory = tempfile::tempdir()?;
    let runtime = empty_runtime(directory.path()).await?;
    let (session, request) = session(13)?;
    runtime.state.lock().await.session_events = Some(session);
    let result = control(&commit(), runtime.state.clone()).await;
    let events = &result["session_events"];
    assert_eq!(result["ok"], false);
    assert_eq!(events["matched"], 0);
    let failed = &events["failure"];
    assert_eq!(failed["expected"]["sequence"], 91);
    assert_eq!(failed["reported_sequence"], 91);
    let generated = &failed["generated_context"];
    assert_eq!(generated["kind"], "unconsumed");
    assert_eq!(generated["focus"]["site"], "clock.1");
    assert_eq!(generated["focus"]["next_observation"], 1);
    assert_eq!(generated["focus"]["next_format"], "unix_millis");
    assert_eq!(generated["total_pending"], 13);
    assert_eq!(generated["other_sites"].as_array().unwrap().len(), 7);
    assert_eq!(generated["other_sites"][6]["next_observation"], 8);
    assert_eq!(generated["omitted_sites"], 5);
    assert!(!generated.to_string().contains("1922334411255"));
    let mut state = runtime.state.lock().await;
    let session = state.session_events.as_mut().unwrap();
    assert!(session.issue_generated(&request).is_err());
    assert_eq!(serde_json::to_value(session.report())?["failure"], *failed);
    Ok(())
}

#[tokio::test]
async fn generated_exit_covers_independent_cases_and_named_work_before_repeated_sites() -> Result<()>
{
    let directory = tempfile::tempdir()?;
    let runtime = empty_runtime(directory.path()).await?;
    let (mut session, _) = session(13)?;
    let another = Uuid::new_v4();
    let worker = Uuid::new_v4();
    for (owner, n) in [
        ((RequestScope::Case { case_id: another }, None), 14),
        ((RequestScope::Process, Some(worker)), 15),
    ] {
        session.generated.push(
            owner,
            n,
            Sample {
                site: format!("independent.{n}"),
                input: Input::Integer(10),
                constraint: None,
            },
            Some(n),
        )?;
    }
    runtime.state.lock().await.session_events = Some(session);
    let output = control(&commit(), runtime.state.clone()).await;
    let context = &output["session_events"]["failure"]["generated_context"];
    assert_eq!(
        context["focus"]["source_task_id"],
        worker.to_string(),
        "{context}"
    );
    let other = context["other_sites"].as_array().unwrap();
    assert_eq!(other.len(), 7);
    assert_eq!(other[0]["next_observation"], 1);
    assert!(
        other
            .iter()
            .any(|site| site["scope"]["case_id"] == another.to_string())
    );
    assert_eq!(context["total_pending"], 15);
    assert_eq!(context["omitted_sites"], 7);
    assert_eq!(output["session_events"]["failure"]["reported_sequence"], 91);
    Ok(())
}
