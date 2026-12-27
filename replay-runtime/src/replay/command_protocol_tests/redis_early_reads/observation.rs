use super::*;
use traffic_model::observation::{RequestObservation, RequestScope};
use traffic_protocol_redis::{encode_array, observation::encode_prefix};

#[tokio::test]
async fn redis_observation_matches_identical_gets_to_their_own_http_cases() -> Result<()> {
    let fixture = Fixture::new().await?;
    let (first, second) = (Uuid::new_v4(), Uuid::new_v4());
    fixture
        .install(vec![
            tagged(Uuid::new_v4(), 1, first, FIRST)?,
            tagged(Uuid::new_v4(), 1, second, SECOND)?,
        ])
        .await?;

    let (mut later, later_task) = fixture.connect().await?;
    later.write_all(&get(second)).await?;
    assert!(
        tokio::time::timeout(Duration::from_millis(30), later.read(&mut [0]))
            .await
            .is_err()
    );
    let (mut earlier, earlier_task) = fixture.connect().await?;
    let request = get(first);
    earlier.write_all(&request[..8]).await?;
    earlier.write_all(&request[8..]).await?;
    receive(&mut earlier, FIRST).await?;
    receive(&mut later, SECOND).await?;
    drop((earlier, later));
    earlier_task.await??;
    later_task.await??;
    assert!(fixture.timeline.complete());
    Ok(())
}

#[tokio::test]
async fn pipelined_redis_observations_leave_one_reply_slot_per_command() -> Result<()> {
    let fixture = Fixture::new().await?;
    let (first, second, lane) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
    fixture
        .install(vec![
            tagged(lane, 1, first, FIRST)?,
            tagged(lane, 2, second, SECOND)?,
        ])
        .await?;
    let (mut client, serving) = fixture.connect().await?;
    client
        .write_all(&[get(first), get(second)].concat())
        .await?;
    receive(&mut client, FIRST).await?;
    receive(&mut client, SECOND).await?;
    drop(client);
    serving.await??;
    assert!(fixture.timeline.complete());
    Ok(())
}

fn tagged(
    lane: Uuid,
    sequence: u64,
    case_id: Uuid,
    reply: &[u8],
) -> Result<(Value, ProtocolRef, EventKind)> {
    let (mut record, _, kind) = exchange(lane, "GET", &["key"], reply, "bulk_string");
    record["sequence"] = json!(sequence);
    record["observation"] = serde_json::to_value(observation(case_id))?;
    Ok((
        record,
        ProtocolRef::connection("redis", lane, sequence),
        kind,
    ))
}

fn observation(case_id: Uuid) -> RequestObservation {
    RequestObservation {
        scope: RequestScope::Case { case_id },
        task_id: Uuid::new_v4(),
        operation_id: Uuid::new_v4(),
    }
}

fn get(case_id: Uuid) -> Vec<u8> {
    let mut wire = encode_prefix(&observation(case_id));
    wire.extend(encode_array(&[b"GET", b"key"]));
    wire
}

#[tokio::test]
async fn a_foreign_waiter_timing_out_reports_the_request_pending_on_the_expected_endpoint()
-> Result<()> {
    use traffic_protocol::{ProtocolId, connection::Endpoint};

    let fixture = Fixture::new().await?;
    fixture
        .install(vec![exchange(
            Uuid::new_v4(),
            "GET",
            &["a"],
            FIRST,
            "bulk_string",
        )])
        .await?;
    let (mut resource, resource_task) = fixture.connect().await?;
    let (mut foreign, foreign_task) = fixture.connect_host("other.internal").await?;
    let early = traffic_protocol_redis::encode_array(&[b"SET", b"b", b"v"]);
    resource.write_all(&early).await?;

    let endpoint = Endpoint {
        host: "redis.internal".into(),
        port: 6379,
    };
    let pending = tokio::time::timeout(Duration::from_secs(1), async {
        loop {
            {
                let mut state = fixture.runtime.state.lock().await;
                let session = state.session_events.as_mut().unwrap();
                if let Some(id) = session
                    .pending_requests
                    .first_for(ProtocolId::new("redis"), &endpoint)
                {
                    // The original waiter already captured its two-second deadline.
                    session.no_progress_timeout = Duration::from_millis(1);
                    break id;
                }
            }
            tokio::task::yield_now().await;
        }
    })
    .await?;
    foreign.write_all(&early).await?;
    tokio::time::timeout(Duration::from_secs(1), foreign.read(&mut [0; 1])).await??;
    let state = fixture.runtime.state.lock().await;
    let failure = &json!(state.session_events.as_ref().unwrap().report())["failure"];
    assert_eq!(failure["expected"]["sequence"], 1);
    assert_eq!(
        failure["reason"],
        "next recorded dependency request timed out"
    );
    assert_eq!(failure["target_observation_id"], pending.to_string());
    assert_eq!(failure["observation_role"], "pending_request");
    assert!(failure.get("later_source_seq").is_none());
    let context = &failure["request_context"];
    assert_eq!(context["total"], 2);
    assert_eq!(context["same_endpoint"], 1);
    assert_eq!(context["source"]["operation"], "GET");
    assert_eq!(context["arrivals"][0]["operation"], "SET");
    assert_eq!(
        context["arrivals"][0]["target_observation_id"],
        pending.to_string()
    );
    assert_eq!(context["arrivals"][1]["same_endpoint"], false);
    for arrival in context["arrivals"].as_array().unwrap() {
        assert!(arrival.get("comparison").is_none());
        assert!(arrival.get("byte_changes").is_none());
    }
    drop(state);
    drop((resource, foreign));
    let _ = resource_task.await?;
    let _ = foreign_task.await?;
    Ok(())
}

#[tokio::test]
async fn missing_metadata_reports_unattributed_command_and_expected_case() -> Result<()> {
    let fixture = Fixture::new().await?;
    let case = Uuid::new_v4();
    fixture
        .install(vec![tagged(Uuid::new_v4(), 1, case, FIRST)?])
        .await?;
    let (mut client, serving) = fixture.connect().await?;
    client
        .write_all(&encode_array(&[b"GET", b"private-key"]))
        .await?;
    let _ = tokio::time::timeout(Duration::from_secs(3), client.read(&mut [0; 1])).await?;
    let state = fixture.runtime.state.lock().await;
    let failure = &json!(state.session_events.as_ref().unwrap().report())["failure"];
    let context = &failure["request_context"];
    assert_eq!(
        context["source"]["metadata"]["scope"]["case_id"],
        case.to_string()
    );
    assert_eq!(context["total"], 1);
    assert_eq!(context["arrivals"][0]["owner"], "missing_metadata");
    assert_eq!(context["arrivals"][0]["operation"], "GET");
    assert!(!context.to_string().contains("private-key"));
    drop(state);
    drop(client);
    let _ = serving.await?;
    Ok(())
}

#[tokio::test]
async fn sparse_session_binding_checks_metadata_on_the_mapped_exchange() -> Result<()> {
    let fixture = Fixture::new().await?;
    fixture
        .install(vec![tagged(Uuid::new_v4(), 1, Uuid::new_v4(), FIRST)?])
        .await?;
    let sequence = 7007;
    let plan = traffic_replay::SequencePlan::compile(
        [EventKind::Request, EventKind::ResponseEnd]
            .into_iter()
            .enumerate()
            .map(|(offset, kind)| SourceEvent {
                sequence: sequence + offset as u64,
                dependency_sequence: sequence,
                kind,
                offset_micros: 0,
            }),
    )?;
    let timeline = SequenceRuntime::with_session_timing(plan, Some(Duration::ZERO), []);
    {
        let mut state = fixture.runtime.state.lock().await;
        let binding = &mut state.native.core.lifecycle.sequence;
        binding.attach_run(SequenceBinding::new(
            timeline.clone(),
            [(1, sequence)].into_iter(),
        ));
        assert_eq!(
            state.native.core.session_exchange(sequence).unwrap().index,
            1
        );
        state.session_events = Some(Session::new(timeline, Duration::from_millis(100)));
    }
    let (mut client, serving) = fixture.connect().await?;
    client.write_all(&encode_array(&[b"GET", b"key"])).await?;
    let _ = tokio::time::timeout(Duration::from_secs(2), client.read(&mut [0; 1])).await?;
    let state = fixture.runtime.state.lock().await;
    let failure = &json!(state.session_events.as_ref().unwrap().report())["failure"];
    assert_eq!(failure["expected"]["sequence"], sequence);
    assert!(
        failure["reason"]
            .as_str()
            .is_some_and(|reason| reason.contains("missing Replay ownership metadata")),
        "{failure}"
    );
    assert_eq!(
        failure["request_context"]["arrivals"][0]["owner"],
        "missing_metadata"
    );
    drop(state);
    drop(client);
    let _ = serving.await?;
    Ok(())
}
const MGET_REPLY: &[u8] = b"*2\r\n$-1\r\n$-1\r\n";

#[tokio::test]
async fn wrong_redis_operands_are_bound_to_the_rejected_observation_without_disclosing_keys()
-> Result<()> {
    let fixture = Fixture::new().await?;
    fixture
        .install(vec![exchange(
            Uuid::new_v4(),
            "MGET",
            &["private-key-a", "private-key-b"],
            MGET_REPLY,
            "array",
        )])
        .await?;
    fixture
        .runtime
        .state
        .lock()
        .await
        .session_events
        .as_mut()
        .unwrap()
        .no_progress_timeout = Duration::from_millis(25);
    let (mut client, serving) = fixture.connect().await?;
    client
        .write_all(&encode_array(&[
            b"MGET",
            b"private-key-c",
            b"private-key-d",
        ]))
        .await?;
    tokio::time::timeout(Duration::from_secs(3), client.read(&mut [0; 1])).await??;
    let state = fixture.runtime.state.lock().await;
    let failure = &json!(state.session_events.as_ref().unwrap().report())["failure"];
    let context = &failure["request_context"];
    assert_eq!(context["arrivals"][0]["stage"], "rejected");
    let arrival = &context["arrivals"][0];
    assert_eq!(
        arrival["target_observation_id"],
        failure["target_observation_id"]
    );
    assert_eq!(arrival["comparison"]["differences"], 1, "{context}");
    assert_eq!(
        arrival["comparison"]["positions"],
        json!([{"slot":"argument","index":0}])
    );
    assert_eq!(
        arrival["byte_changes"]["positions"],
        json!([
            {"slot":"argument","index":0},{"slot":"argument","index":1}
        ]),
        "{context}"
    );
    assert!(!context.to_string().contains("private-key"));
    drop(state);
    drop(client);
    let _ = serving.await?;
    Ok(())
}

#[tokio::test]
async fn driver_timeout_freezes_each_waiters_own_comparison_without_consuming_the_head()
-> Result<()> {
    let fixture = Fixture::new().await?;
    fixture
        .install(vec![exchange(
            Uuid::new_v4(),
            "MGET",
            &["hidden-a", "hidden-b"],
            MGET_REPLY,
            "array",
        )])
        .await?;
    let (mut first, earlier) = fixture.connect().await?;
    let (mut second, later) = fixture.connect().await?;
    for (index, client) in [&mut first, &mut second].into_iter().enumerate() {
        let mut args: [&[u8]; 3] = [b"MGET", b"hidden-a", b"hidden-b"];
        args[1 + index] = b"hidden-target";
        client.write_all(&encode_array(&args)).await?;
        wait_for_comparison(&fixture, 1, index).await?;
    }
    let mut state = fixture.runtime.state.lock().await;
    let crate::replay::RuntimeState {
        session_events,
        native,
        ..
    } = &mut *state;
    let session = session_events.as_mut().unwrap();
    session.fail_request(
        native,
        None,
        Some(3),
        None,
        "driver progress deadline",
        None,
    );
    let original = json!(session.report())["failure"].clone();
    assert_eq!(original["expected"]["sequence"], 1);
    assert!(original["target_observation_id"].is_null());
    let context = &original["request_context"];
    assert_eq!(context["total"], 2);
    let rows = context["arrivals"].as_array().unwrap();
    assert_ne!(
        rows[0]["target_observation_id"],
        rows[1]["target_observation_id"]
    );
    for (index, row) in rows.iter().enumerate() {
        assert_eq!(row["stage"], "waiting");
        assert_eq!(row["byte_changes"]["positions"][0]["index"], index);
        assert_eq!(
            row["comparison"]["positions"][0]["index"], index,
            "{context}"
        );
    }
    assert!(!context.to_string().contains("hidden"));
    drop(state);
    drop((first, second));
    let _ = earlier.await?;
    let _ = later.await?;
    let state = fixture.runtime.state.lock().await;
    let frozen = json!(state.session_events.as_ref().unwrap().report());
    assert_eq!(frozen["failure"], original);
    Ok(())
}

async fn wait_for_comparison(fixture: &Fixture, sequence: u64, row: usize) -> Result<Value> {
    Ok(tokio::time::timeout(Duration::from_secs(1), async {
        loop {
            let state = fixture.runtime.state.lock().await;
            let session = state.session_events.as_ref().unwrap();
            if let Some(head) = session
                .runtime
                .expected()
                .filter(|e| e.sequence == sequence)
            {
                let context = json!(session.pending_requests.evidence(
                    &state.native,
                    head,
                    None,
                    None
                ));
                let arrival = &context["arrivals"][row];
                if arrival["stage"] == "waiting" && !arrival["comparison"].is_null() {
                    break arrival.clone();
                }
            }
            drop(state);
            tokio::task::yield_now().await;
        }
    })
    .await?)
}

#[tokio::test]
async fn a_waiter_retry_replaces_its_comparison_at_the_new_source_head() -> Result<()> {
    let fixture = Fixture::new().await?;
    fixture
        .install(vec![
            exchange(
                Uuid::new_v4(),
                "MGET",
                &["alpha", "bravo"],
                MGET_REPLY,
                "array",
            ),
            exchange(
                Uuid::new_v4(),
                "MGET",
                &["charlie", "delta"],
                MGET_REPLY,
                "array",
            ),
        ])
        .await?;
    let (mut waiter, waiting) = fixture.connect().await?;
    let (mut source, serving) = fixture.connect().await?;
    waiter
        .write_all(&encode_array(&[b"MGET", b"charlie", b"bravo"]))
        .await?;
    let first = wait_for_comparison(&fixture, 1, 0).await?;
    assert_eq!(first["comparison"]["positions"][0]["index"], 0);
    source
        .write_all(&encode_array(&[b"MGET", b"alpha", b"bravo"]))
        .await?;
    receive(&mut source, MGET_REPLY).await?;
    let next = wait_for_comparison(&fixture, 4, 0).await?;
    assert_eq!(
        first["target_observation_id"],
        next["target_observation_id"]
    );
    assert_eq!(next["comparison"]["positions"][0]["index"], 1);
    assert_eq!(next["byte_changes"]["positions"][0]["index"], 1);
    assert_eq!(fixture.timeline.expected().unwrap().sequence, 4);
    fixture.timeline.abort();
    drop((waiter, source));
    let _ = waiting.await?;
    let _ = serving.await?;
    Ok(())
}
