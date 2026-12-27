use super::*;
use http_body_util::Empty;
use hyper_util::rt::TokioIo;
use std::collections::VecDeque;
use std::sync::Mutex;
use tokio::net::{TcpListener, TcpStream};

struct Chunks(VecDeque<Bytes>);
impl Body for Chunks {
    type Data = Bytes;
    type Error = std::io::Error;
    fn poll_frame(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
        Poll::Ready(self.0.pop_front().map(|bytes| Ok(Frame::data(bytes))))
    }
    fn is_end_stream(&self) -> bool {
        self.0.is_empty()
    }
}

#[derive(Default)]
struct Capture(Arc<Mutex<Vec<OutputKind>>>);

impl CaptureWire for Capture {
    fn wire_terminal(&self) -> bool {
        false
    }
    fn reserve(&self, kind: OutputKind) -> FlushReceipt {
        let receipts = self.0.clone();
        FlushReceipt::new(
            move || receipts.lock().unwrap().push(kind),
            || panic!("flush failed"),
        )
    }
    fn failed(&self, _: Option<traffic_model::DependencyTermination>) {
        panic!("delivery unexpectedly failed");
    }
}

#[tokio::test]
async fn recording_publishes_headers_chunks_and_end_on_the_actual_http_flush() {
    let capture = Arc::new(Capture::default());
    let receipts = capture.0.clone();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let termination = ClientTermination::with_control(&stream).unwrap();
        // The body and transport share the same framework flush observer.
        let response = record(
            Response::new(
                Chunks([Bytes::from_static(b"one"), Bytes::from_static(b"two")].into()).boxed(),
            ),
            Some(capture),
            termination.clone(),
        );
        let response = std::sync::Mutex::new(Some(response));
        let service = hyper::service::service_fn(move |_| {
            let response = response.lock().unwrap().take().unwrap();
            async { Ok::<_, std::convert::Infallible>(response) }
        });
        hyper::server::conn::http1::Builder::new()
            .serve_connection(
                TokioIo::new(super::super::termination::ObservedClientIo::new(
                    stream,
                    termination,
                )),
                service,
            )
            .await
            .unwrap();
    });
    let stream = TcpStream::connect(address).await.unwrap();
    let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .unwrap();
    let client = tokio::spawn(connection);
    let request = hyper::Request::builder()
        .uri("/")
        .header("host", "test")
        .body(Empty::<Bytes>::new())
        .unwrap();
    let response = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        sender.send_request(request),
    )
    .await
    .unwrap()
    .unwrap();

    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(&bytes[..], b"onetwo");
    assert_eq!(
        *receipts.lock().unwrap(),
        [OutputKind::Headers, OutputKind::Part, OutputKind::End]
    );
    client.abort();
    server.abort();
}
