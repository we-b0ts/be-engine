use super::*;
use crate::replay::native::request::{Arrivals, execute};
use std::sync::Arc;
use tokio::time::{Instant, advance};
use traffic_engine_replay::replay::native::request::{Request, RequestAdmission};
use traffic_model::observation::{RequestObservation, RequestScope};
use traffic_protocol::{connection::RequestSession, message::ProtocolMessage};
use traffic_protocol_mysql::message::RequestMessage;

const EXPECTED: &str = concat!(
    "SELECT kinds.id FROM kinds WHERE kinds.kind = 'ConnectorConnection' AND kinds.namespace = 'system' ",
    "AND kinds.name = 'design-collab' AND kinds.user_id = 2230 AND kinds.is_active = 1 LIMIT 1"
);
const LATER: &str = concat!(
    "SELECT kinds.id FROM kinds WHERE kinds.kind = 'ConnectorConnection' AND kinds.namespace = 'system' ",
    "AND kinds.name = 'design-collab' AND kinds.user_id = 296 AND kinds.is_active = 1 LIMIT 1"
);

fn request(sql: &str) -> Result<Request> {
    let message = Arc::new(RequestMessage {
        observation: None,
        command: "COM_QUERY".into(),
        sql: Some(sql.into()),
        params: None,
        database: Some("app".into()),
        username: Some("reader".into()),
    });
    let projection = Arc::new(message.project()?);
    Ok(Request {
        protocol: ProtocolId::new("mysql"),
        endpoint: Endpoint {
            host: "mysql.test".into(),
            port: 3306,
        },
        message,
        pending_bytes: projection.retained_bytes(),
        projection: Some(projection),
        evidence: None,
        session: None,
        lane: None,
        request_session: Some(RequestSession {
            can_start: true,
            ..Default::default()
        }),
        session_owner: None,
        admission: RequestAdmission::Required,
        observed: chrono::Utc::now(),
        diagnostics: Default::default(),
        fifo: None,
    })
}

#[tokio::test(start_paused = true)]
async fn identical_mysql_requests_cannot_consume_another_cases_exchange() -> Result<()> {
    let fixture = StreamingFixture::load(true).await?;
    let observations = [(); 2].map(|_| RequestObservation {
        scope: RequestScope::Case {
            case_id: Uuid::new_v4(),
        },
        task_id: Uuid::new_v4(),
        operation_id: Uuid::new_v4(),
    });
    let records = observations
        .iter()
        .map(|observation| {
            let mut exchange = read(Uuid::new_v4(), 1, EXPECTED, "id");
            exchange.0["observation"] = serde_json::to_value(observation).unwrap();
            exchange
        })
        .collect();
    fixture
        .install_session_schedule(records, None, |stream| stream)
        .await?;
    let make_request = |mut observation: RequestObservation| -> Result<Request> {
        observation.operation_id = Uuid::new_v4();
        let mut target = request(EXPECTED)?;
        let mut message = target
            .message
            .as_any()
            .unwrap()
            .downcast_ref::<RequestMessage>()
            .unwrap()
            .clone();
        message.observation = Some(observation);
        target.message = Arc::new(message);
        Ok(target)
    };
    let state = &fixture.runtime.state;
    let arrivals = Arrivals::streaming(&*state.lock().await).unwrap();
    let deadline = Instant::now() + Duration::from_secs(2);
    let mut second = make_request(observations[1])?;
    let mut second = Box::pin(execute(state, &mut second, Some(&arrivals), deadline));
    if let std::task::Poll::Ready(admitted) = futures_util::poll!(&mut second) {
        assert_eq!(admitted?.index, 4);
    }
    let mut first = make_request(observations[0])?;
    assert_eq!(
        execute(state, &mut first, Some(&arrivals), deadline)
            .await?
            .index,
        1
    );
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn exact_mysql_arrival_during_grace_wins_even_if_queued_behind_inferred_match() -> Result<()>
{
    for (exact_arrival_micros, cancel) in [(73_507, false), (73_507, true), (101_000, false)] {
        let fixture = StreamingFixture::load(true).await?;
        fixture
            .install_session_schedule(
                vec![
                    read(Uuid::new_v4(), 1, EXPECTED, "id"),
                    read(Uuid::new_v4(), 1, LATER, "id"),
                ],
                None,
                |mut stream| {
                    // Source sent the second query 1.775 ms after the first.
                    for event in &mut stream[5..] {
                        event.source.offset_micros += 1_775;
                    }
                    stream
                },
            )
            .await?;
        let state = &fixture.runtime.state;
        let arrivals = Arrivals::streaming(&*state.lock().await).unwrap();
        let deadline = Instant::now() + Duration::from_secs(2);
        let mut later = request(LATER)?;
        let mut exact = request(EXPECTED)?;
        let mut inferred = Box::pin(execute(state, &mut later, Some(&arrivals), deadline));
        assert!(futures_util::poll!(&mut inferred).is_pending());

        advance(Duration::from_millis(70)).await;
        let guard = state.lock().await;
        fixture.timeline.wake_requests();
        assert!(futures_util::poll!(&mut inferred).is_pending());
        advance(Duration::from_micros(exact_arrival_micros - 70_000)).await;
        let mut exact = Box::pin(execute(state, &mut exact, Some(&arrivals), deadline));
        assert!(futures_util::poll!(&mut exact).is_pending());

        advance(Duration::from_millis(30)).await;
        drop(guard);
        let selected = futures_util::poll!(&mut inferred);
        if exact_arrival_micros < 100_000 {
            assert!(
                selected.is_pending(),
                "queued exact query must get the Source head"
            );
            if cancel {
                drop(exact);
                let same_time = Instant::now();
                assert_eq!(inferred.await?.index, 1);
                assert_eq!(Instant::now(), same_time);
            } else {
                assert_eq!(exact.await?.index, 1);
            }
        } else {
            let std::task::Poll::Ready(matched) = selected else {
                panic!("an arrival after grace must not defer the fallback");
            };
            assert_eq!(matched?.index, 1);
        }
    }
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn exact_mysql_arrival_can_win_without_a_later_source_candidate() -> Result<()> {
    let fixture = StreamingFixture::load(true).await?;
    fixture
        .install_session_schedule(
            vec![read(Uuid::new_v4(), 1, EXPECTED, "id")],
            None,
            |stream| stream,
        )
        .await?;
    let state = &fixture.runtime.state;
    let arrivals = Arrivals::streaming(&*state.lock().await).unwrap();
    let deadline = Instant::now() + Duration::from_secs(2);
    let mut ambiguous = request(LATER)?;
    let mut exact = request(EXPECTED)?;
    let mut inferred = Box::pin(execute(state, &mut ambiguous, Some(&arrivals), deadline));
    assert!(
        futures_util::poll!(&mut inferred).is_pending(),
        "creating a mapping must leave time for the exact request to arrive"
    );

    advance(Duration::from_millis(4)).await;
    assert_eq!(
        execute(state, &mut exact, Some(&arrivals), deadline)
            .await?
            .index,
        1
    );
    Ok(())
}
