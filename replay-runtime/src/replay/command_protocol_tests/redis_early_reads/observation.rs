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
