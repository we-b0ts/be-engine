use super::*;
use traffic_model::observation::{CASE_ID_HEADER, RequestObservation, RequestScope};
use traffic_protocol::connection::{ConnectionInfo, Endpoint};
use uuid::Uuid;

#[tokio::test]
async fn session_preserves_redis_owner_in_sealed_capture() -> anyhow::Result<()> {
    tokio::time::timeout(
        Duration::from_secs(10),
        exercise_redis_observation(None, false),
    )
    .await?
}

#[tokio::test]
async fn session_stops_admitting_before_exiting_on_bad_redis_observation() -> anyhow::Result<()> {
    for failure in [Failure::Missing, Failure::UnknownCase] {
        tokio::time::timeout(
            Duration::from_secs(10),
            exercise_redis_observation(Some(failure), false),
        )
        .await??;
    }
    Ok(())
}

enum Failure {
    Missing,
    UnknownCase,
}

#[tokio::test]
async fn sealed_case_worker_retains_its_binding() -> anyhow::Result<()> {
    tokio::time::timeout(
        Duration::from_secs(10),
        exercise_redis_observation(None, true),
    )
    .await?
}

async fn exercise_redis_observation(failure: Option<Failure>, named: bool) -> anyhow::Result<()> {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let temp = tempfile::tempdir()?;
    let source = TcpListener::bind("127.0.0.1:0").await?;
    let gateway = TcpListener::bind("127.0.0.1:0").await?;
    let relay_listener = TcpListener::bind("127.0.0.1:0").await?;
    let ingress = relay_listener.local_addr()?;
    let mut config = crate::AppConfig::default();
    config.http_gateway.matched_upstream = format!("http://{}", source.local_addr()?);
    config.http_gateway.ready.enabled = false;
    config.http_gateway.rules.clear();
    config.http_gateway.exclude_rules.clear();
    config.recording.session_events = true;
    config.recording.output_dir = temp.path().join("recordings");
    config.recording.encrypt_request_headers.clear();
    config.dns_mock.registry_path = temp.path().join("dns.json");
    config.tls.ca_cert_path = temp.path().join("ca.pem");
    config.tls.ca_key_path = temp.path().join("ca-key.pem");
    let state = crate::AppState::new(config).await?;
    state.session_event(SessionEvent::SourceStart)?;
    state.session_event(SessionEvent::Ready)?;
    let relay: proxy::Relay<RedisService> = proxy::Relay::new(
        None,
        format!("http://{}", gateway.local_addr()?).parse()?,
        None,
        Duration::from_secs(2),
        4096,
    )
    .with_session_events(state.clone(), std::num::NonZeroU32::new(2).unwrap());
    relay.open();
    let (stop, stopping) = watch::channel(false);
    let adapter = tokio::spawn(proxy::serve(relay_listener, relay.clone(), stopping));
    let gateway = tokio::spawn(crate::gateway::http::run_with_listener(
        state.clone(),
        gateway,
    ));

    let request = tokio::spawn(async move {
        let client: Client<_, Full<Bytes>> = Client::builder(TokioExecutor::new()).build_http();
        client
            .request(
                Request::builder()
                    .uri(format!("http://{ingress}/observed"))
                    .header(CASE_ID_HEADER, "caller-supplied")
                    .body(Full::default())?,
            )
            .await
            .map_err(anyhow::Error::from)
    });
    let (mut source_http, _) = source.accept().await?;
    let headers = read_request(&mut source_http).await;
    let values = headers
        .lines()
        .filter_map(|line| {
            let (name, value) = line.split_once(':')?;
            name.eq_ignore_ascii_case(CASE_ID_HEADER)
                .then_some(value.trim())
        })
        .collect::<Vec<_>>();
    assert_eq!(values.len(), 1);
    let case_id = Uuid::parse_str(values[0])?;
    let observation = RequestObservation {
        scope: RequestScope::Case { case_id },
        task_id: Uuid::new_v4(),
        operation_id: Uuid::new_v4(),
    };

    if named {
        state
            .recorder()
            .capture
            .task_start(observation, Some("upload:1".into()), None)?;
    }
    let (mut source_redis, capture_client) = pair().await?;
    let (capture_upstream, mut redis) = pair().await?;
    let capture = tokio::spawn(crate::recorder::native::handle_connected(
        crate::protocols::DependencyProtocol::Redis,
        capture_client,
        capture_upstream,
        state.clone(),
        ConnectionInfo {
            endpoint: Endpoint {
                host: "cache.test".into(),
                port: 6379,
            },
            client_addr: None,
            upstream_addr: None,
            max_frame_bytes: 4096,
        },
    ));
    let command = b"*2\r\n$3\r\nGET\r\n$3\r\nkey\r\n";
    let mut wire = prefix(case_id, observation);
    wire.extend_from_slice(command);
    source_redis.write_all(&wire[..9]).await?;
    source_redis.write_all(&wire[9..]).await?;
    let mut forwarded = vec![0; command.len()];
    redis.read_exact(&mut forwarded).await?;
    assert_eq!(forwarded, command);
    let reply = b"$1\r\na\r\n";
    redis.write_all(reply).await?;
    let mut received = [0; 7];
    source_redis.read_exact(&mut received).await?;
    assert_eq!(&received, reply);

    let failed = failure.is_some();
    if let Some(failure) = failure {
        let expected = match failure {
            // The previous correlation has been consumed on this connection.
            Failure::Missing => "missing REPLAY.META",
            Failure::UnknownCase => {
                source_redis
                    .write_all(&prefix(Uuid::new_v4(), observation))
                    .await?;
                "unknown Source case"
            }
        };
        source_redis.write_all(command).await?;
        let error = capture.await?.unwrap_err().to_string();
        assert!(error.contains(expected), "{error}");
        assert_eq!(redis.read(&mut [0]).await?, 0);
        assert!(!state.inner.session_ingress.accepting());
        assert!(state.inner.active_cases.is_quiescing());
        assert_eq!(
            send(ingress, "/rejected").await.status(),
            StatusCode::SERVICE_UNAVAILABLE
        );
    } else {
        source_redis.shutdown().await?;
        capture.await??;
    }

    relay.close();
    let drain = tokio::spawn({
        let state = state.clone();
        async move {
            super::super::super::shutdown::drain_session(&state, &relay, Duration::from_secs(2))
                .await
        }
    });
    // Requests admitted before the failure can still finish.
    source_http
        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
        .await?;
    let response = request.await??;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.into_body().collect().await?.to_bytes(), "ok");
    let drain = drain.await?;
    assert_eq!(drain.is_err(), failed);
    stop.send_replace(true);
    adapter.await??;
    state.session_event(SessionEvent::Stop)?;
    state.session_event(SessionEvent::SourceExit {
        status: Some(0),
        forced_by_recorder: false,
    })?;
    state.recorder().finish_run_after_runtime(!failed).await?;
    let dir = &state.recorder().run_dir;
    let report: serde_json::Value =
        serde_json::from_slice(&std::fs::read(dir.join("recording-run.json"))?)?;
    gateway.abort();
    if failed {
        assert_eq!(report["status"], "failed");
        assert_eq!(report["capture_complete"], false);
        assert!(traffic_recording_store::session::read(dir).is_err());
        return Ok(());
    }
    assert_eq!(report["status"], "completed");
    assert_eq!(report["capture_complete"], true);
    let primary = traffic_recording_store::session::read(dir)?;
    assert!(primary.iter().any(|row| matches!(&row.event,
        SessionEvent::PrimaryRequest { exchange, request }
        if *exchange == case_id && request["headers"][CASE_ID_HEADER].is_null()
    )));
    let mut records = RecordStream::open(&recording::dependency_path(dir))?;
    let (_, payload) = records.next()?.expect("recorded Redis exchange");
    let record: serde_json::Value = serde_json::from_slice(payload)?;
    assert_eq!(record["sequence"], 1);
    let (_, manifest) = traffic_recording_store::source::recording::manifest(dir)?;
    let stored: RequestObservation = serde_json::from_value(record["observation"].clone())?;
    assert_eq!(stored.scope, observation.scope);
    assert_eq!(
        stored.task_id,
        if named { observation.task_id } else { case_id }
    );
    assert_eq!(
        stored.operation_id,
        traffic_model::recording::identity::IdentityKind::Dependency.bridge(
            manifest.run_epoch,
            record["capture"]["sequence"].as_u64().unwrap()
        )
    );
    let terms = std::fs::read_to_string(dir.join("dependency-terms.tsv"))?;
    assert!(
        terms
            .lines()
            .skip(1)
            .all(|line| line.starts_with("layout\t") || line.starts_with("literal\t"))
    );
    let events = std::fs::read_to_string(dir.join("events.tsv"))?;
    let case_seq = traffic_model::recording::identity::IdentityKind::Case
        .sequence(manifest.run_epoch, case_id)
        .unwrap();
    assert!(
        events.split_ascii_whitespace().any(
            |token| token == format!("case={case_seq}{}", if named { "/upload:1" } else { "" })
        )
    );
    assert!(!events.contains(&observation.operation_id.to_string()));
    assert!(records.next()?.is_none());
    Ok(())
}

fn prefix(case_id: Uuid, observation: RequestObservation) -> Vec<u8> {
    crate::redis::encode_array(&[
        b"REPLAY.META",
        case_id.to_string().as_bytes(),
        observation.task_id.to_string().as_bytes(),
        observation.operation_id.to_string().as_bytes(),
    ])
}

async fn pair() -> anyhow::Result<(tokio::net::TcpStream, tokio::net::TcpStream)> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let client = tokio::net::TcpStream::connect(listener.local_addr()?).await?;
    let (server, _) = listener.accept().await?;
    Ok((client, server))
}
