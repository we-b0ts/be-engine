use super::*;
use serde_json::json;
use traffic_model::observation::RequestObservation;

fn event(action: Action) -> SchedulerEvent {
    SchedulerEvent {
        name: "sample".into(),
        context: RequestObservation {
            scope: RequestScope::Process,
            task_id: Uuid::new_v4(),
            operation_id: Uuid::new_v4(),
        },
        action,
    }
}
async fn request(path: &Path, value: Value) -> Result<UnixStream> {
    let mut s = UnixStream::connect(path).await?;
    s.write_all(format!("{value}\n").as_bytes()).await?;
    Ok(s)
}

#[tokio::test]
async fn claim_requires_matching_submission_except_for_explicit_backlog() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("jobs");
    let mut s = Scheduler::bind(&path)?;
    let mut job = event(Action::Start {
        id: "source".into(),
        attempt: 0,
        backlog: false,
        payload: json!({"v":1}),
    });
    assert!(
        s.step(&job)
            .await
            .unwrap_err()
            .to_string()
            .contains("without a submission")
    );
    if let Action::Start { backlog, .. } = &mut job.action {
        *backlog = true;
    }
    let peer = request(&path, json!({"kind":"claim","kinds":["sample"]})).await?;
    s.step(&job).await?;
    let mut reply = String::new();
    BufReader::new(peer).read_line(&mut reply).await?;
    assert_eq!(
        serde_json::from_str::<Value>(&reply)?["payload"],
        json!({"v":1})
    );
    job.action = Action::Finish {
        id: "source".into(),
        attempt: 0,
        status: Outcome::Success,
        result: json!(true),
    };
    let _reply = request(
        &path,
        json!({"kind":"finish","token":job.context.task_id,"status":"success","result":false}),
    )
    .await?;
    assert!(s.step(&job).await.is_err());
    Ok(())
}
#[tokio::test]
async fn business_submission_binds_target_id_and_checks_case_and_payload() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("jobs");
    let mut s = Scheduler::bind(&path)?;
    let case = Uuid::new_v4();
    let mut job = event(Action::Submit {
        id: "a".into(),
        periodic: false,
        delay_ms: 0,
        attempt: 0,
        payload: json!(3),
    });
    job.context.scope = RequestScope::Case { case_id: case };
    let _unrelated=request(&path,json!({"kind":"submit","name":"sample","case_id":Uuid::new_v4(),"id":"x","payload":3,"delay_ms":0})).await?;
    let _valid = request(
        &path,
        json!({"kind":"submit","name":"sample","case_id":case,"id":"b","payload":3,"delay_ms":0}),
    )
    .await?;
    s.step(&job).await?;
    assert_eq!(s.submitted[&("a".into(), 0)].target, "b");
    let _invalid = request(
        &path,
        json!({"kind":"submit","name":"sample","case_id":case,"id":"c","payload":4,"delay_ms":0}),
    )
    .await?;
    assert!(
        s.step(&job)
            .await
            .unwrap_err()
            .to_string()
            .contains("payload")
    );
    assert!(s.stop().await.is_err());
    Ok(())
}

#[tokio::test]
async fn process_submit_is_acknowledged_before_ready_and_verified_at_its_boundary() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("jobs");
    let mut s = Scheduler::bind(&path)?;
    let peer = request(
        &path,
        json!({"kind":"submit","name":"sample","id":"b","payload":3,"delay_ms":0}),
    )
    .await?;
    let mut line = String::new();
    timeout(
        Duration::from_secs(1),
        BufReader::new(peer).read_line(&mut line),
    )
    .await??;
    assert_eq!(serde_json::from_str::<Value>(&line)?["kind"], "ok");
    let mut job = event(Action::Submit {
        id: "a".into(),
        periodic: false,
        delay_ms: 0,
        attempt: 0,
        payload: json!(3),
    });
    s.step(&job).await?;
    job.context.task_id = Uuid::new_v4();
    job.action = Action::Start {
        id: "a".into(),
        attempt: 0,
        backlog: false,
        payload: json!(3),
    };
    let peer = request(&path, json!({"kind":"claim","kinds":["sample"]})).await?;
    s.step(&job).await?;
    line.clear();
    BufReader::new(peer).read_line(&mut line).await?;
    assert_eq!(serde_json::from_str::<Value>(&line)?["id"], "b");
    job.action = Action::Finish {
        id: "a".into(),
        attempt: 0,
        status: Outcome::Success,
        result: json!(5),
    };
    let _peer = request(
        &path,
        json!({"kind":"finish","token":job.context.task_id,"status":"success","result":5}),
    )
    .await?;
    s.step(&job).await?;
    assert!(s.running.is_empty());
    s.stop().await?;
    Ok(())
}
