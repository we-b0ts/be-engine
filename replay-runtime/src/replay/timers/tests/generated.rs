use super::*;
use serde_json::{Value, json};
use traffic_model::observation::{
    RequestScope,
    generated::{Constraint, Input, Sample},
};
use uuid::Uuid;

#[tokio::test]
async fn generated_values_are_single_use_and_preserve_the_recorded_spelling() -> Result<()> {
    let mut fixture = Fixture::for_session(
        vec![],
        &[
            (10, 0, EventKind::SessionSourceStart),
            (20, 20, EventKind::Request),
            (30, 20, EventKind::ResponseEnd),
            (40, 0, EventKind::SessionSourceExit),
        ],
    )
    .await;
    fixture.sequence.commit_driver(10)?;
    let case = RequestScope::Case {
        case_id: Uuid::new_v4(),
    };
    let task = Uuid::new_v4();
    let id = Uuid::new_v4().simple().to_string();
    {
        let mut state = fixture.runtime.state.lock().await;
        let session = state.session_events.as_mut().unwrap();
        session.generated.push(
            (case, None),
            3,
            Sample {
                site: "auth.nonce".into(),
                input: Input::UuidV4(id.clone()),
                constraint: Some(Constraint::Hex { length: 32 }),
            },
            None,
        )?;
    }
    let request = json!({"version":1,"generated_value":"auth.nonce","format":"uuid_v4","candidate":Uuid::new_v4().simple().to_string(),"scope":case,"task_id":task});
    write_frame(fixture.client.get_mut(), &request).await?;
    let received: Value =
        timeout(Duration::from_secs(2), read_frame(&mut fixture.client)).await??;
    assert_eq!(received, json!({"format":"uuid_v4","value":id}));
    assert_eq!(fixture.sequence.expected().unwrap().sequence, 20);
    drop(fixture.replace_client().await);
    write_frame(fixture.client.get_mut(), &request).await?;
    let Outcome::Error { message } = fixture.outcome().await else {
        panic!("duplicate read accepted")
    };
    assert!(message.contains("extra generated input") && !message.contains(&id));
    let state = fixture.runtime.state.lock().await;
    let report = state.session_events.as_ref().unwrap().report();
    assert!(report.failed());
    let failure = &serde_json::to_value(report)?["failure"];
    let context = &failure["generated_context"];
    assert_eq!(context["kind"], "extra_draw");
    assert_eq!(context["focus"]["scope"], json!(case));
    assert_eq!(context["focus"]["site"], "auth.nonce");
    assert_eq!(context["focus"]["consumed"], 1);
    assert_eq!(context["focus"]["last_observation"], 3);
    assert_eq!(context["target_task_id"], json!(task));
    assert_eq!(context["target_format"], "uuid_v4");
    assert_eq!(failure["expected"]["sequence"], 20);
    assert!(failure["reported_sequence"].is_null());
    let evidence = failure.to_string();
    assert!(!evidence.contains(&id) && !evidence.contains(request["candidate"].as_str().unwrap()));
    Ok(())
}
