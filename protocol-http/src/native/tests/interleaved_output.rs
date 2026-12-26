use super::*;
use std::time::Duration;
use tokio::{
    io::{AsyncBufReadExt, BufReader},
    net::{TcpListener, TcpStream},
    time::{Instant, timeout},
};
use traffic_replay::SequencePlan;

#[tokio::test]
async fn actual_http_flush_releases_headers_and_chunks_around_another_dependency_request() {
    use EventKind::*;
    let plan = SequencePlan::compile(
        [
            (2, 2, Request),
            (3, 2, ResponseHeaders),
            (4, 2, ResponsePart),
            (5, 5, Request),
            (6, 2, ResponsePart),
            (7, 2, ResponseEnd),
            (8, 5, ResponseEnd),
        ]
        .into_iter()
        .map(|(sequence, dependency_sequence, kind)| SourceEvent {
            sequence,
            dependency_sequence,
            kind,
            offset_micros: sequence,
        }),
    )
    .unwrap();
    let runtime = SequenceRuntime::with_session_timing(plan, Some(Duration::ZERO), []);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let host = Arc::new(RecordedHost::with_session(
        &session_sse_event(),
        Some(runtime.clone()),
    ));
    let server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await?;
        Native
            .server_session(info())?
            .run(Box::new(stream), host)
            .await
    });
    let mut client = BufReader::new(TcpStream::connect(address).await.unwrap());
    let deadline = Duration::from_secs(5);
    timeout(deadline, async {
        client.write_all(SESSION_HTTP_REQUEST).await.unwrap();
        let mut line = String::new();
        loop {
            line.clear();
            assert_ne!(client.read_line(&mut line).await.unwrap(), 0);
            if line == "\r\n" {
                break;
            }
        }
        let mut first = [0; 12];
        client.read_exact(&mut first).await.unwrap();
        assert_eq!(&first, b"7\r\ndata: a\r\n");
    })
    .await
    .unwrap();
    assert!(
        timeout(Duration::from_millis(50), client.read(&mut [0; 1]))
            .await
            .is_err()
    );
    assert_eq!(runtime.expected().unwrap().dependency_sequence, 5);
    let second = runtime.admit(5).unwrap();
    let suffix = b"b\r\n\n\ndata: b\n\n\r\n0\r\n\r\n";
    let mut rest = vec![0; suffix.len()];
    timeout(deadline, client.read_exact(&mut rest))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(rest, suffix);
    second
        .wait_delivery(Instant::now() + deadline)
        .await
        .unwrap();
    second.publish().unwrap();
    assert!(runtime.complete());
    drop(client);
    timeout(deadline, server).await.unwrap().unwrap().unwrap();
}
