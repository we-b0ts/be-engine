use super::*;
use traffic_protocol::{
    connection::{OutputIo, RecordedExchange, ResponseDelivery},
    message::{MessageEncoder, ProtocolMessage},
    output::OutputBoundary,
};
use traffic_replay::rules::{ExactRules, RuleRuntime};

struct ProvisionalStartHost;

impl RequestHost for ProvisionalStartHost {
    fn event_session(&self) -> bool {
        true
    }

    fn can_defer_transaction_start<'a>(
        &'a self,
        request: &'a dyn ProtocolMessage,
    ) -> NativeFuture<'a, bool> {
        Box::pin(async move {
            let request = request
                .as_any()
                .unwrap()
                .downcast_ref::<RequestMessage>()
                .unwrap();
            assert_eq!(request.sql.as_deref(), Some("BEGIN"));
            Ok(true)
        })
    }

    fn execute_in_session(
        &self,
        request: Arc<dyn ProtocolMessage>,
        session: RequestSession,
    ) -> NativeFuture<'_, Box<dyn traffic_protocol::connection::ResponseDelivery>> {
        Box::pin(async move {
            assert!(session.implicit_start_pending && session.can_start && session.after.is_none());
            let request = request
                .as_any()
                .unwrap()
                .downcast_ref::<RequestMessage>()
                .unwrap();
            assert_eq!(request.sql.as_deref(), Some("SELECT DATABASE()"));
            bail!("unmatched transaction start")
        })
    }

    fn execute(
        &self,
        _: Arc<dyn ProtocolMessage>,
    ) -> NativeFuture<'_, Box<dyn traffic_protocol::connection::ResponseDelivery>> {
        unreachable!("MySQL requests use the native session port")
    }
}

async fn connect(
    host: Arc<dyn RequestHost>,
) -> Result<(tokio::io::DuplexStream, tokio::task::JoinHandle<Result<()>>)> {
    let info = ConnectionInfo {
        endpoint: traffic_protocol::connection::Endpoint {
            host: "mysql.test".into(),
            port: 3306,
        },
        client_addr: None,
        upstream_addr: None,
        max_frame_bytes: 4096,
    };
    let (mut client, server) = tokio::io::duplex(4096);
    let task = tokio::spawn(Box::new(Server(info)).run(Box::new(server), host));
    crate::read_packet(&mut client).await?.unwrap();
    let mut login = vec![0; 32];
    login[..4].copy_from_slice(&crate::types::CLIENT_PROTOCOL_41.to_le_bytes());
    login.extend_from_slice(b"user\0\0");
    crate::write_packet(
        &mut client,
        &MysqlPacket {
            sequence_id: 1,
            payload: login,
        },
    )
    .await?;
    crate::read_packet(&mut client).await?.unwrap();
    query(&mut client, "BEGIN").await?;
    let begin = crate::read_packet(&mut client).await?.unwrap();
    assert_eq!(
        begin.payload,
        crate::response::ok_payload_with_status(0, 0, SERVER_STATUS_AUTOCOMMIT | IN_TRANSACTION)
    );
    Ok((client, task))
}

async fn query(client: &mut tokio::io::DuplexStream, sql: &str) -> std::io::Result<()> {
    let mut payload = vec![3];
    payload.extend_from_slice(sql.as_bytes());
    crate::write_packet(
        client,
        &MysqlPacket {
            sequence_id: 0,
            payload,
        },
    )
    .await
}

#[tokio::test]
async fn provisional_begin_forces_the_next_sql_through_matching_on_its_connection() -> Result<()> {
    let (mut client, task) = connect(Arc::new(ProvisionalStartHost)).await?;
    query(&mut client, "SELECT DATABASE()").await?;
    assert_eq!(
        task.await?.unwrap_err().to_string(),
        "unmatched transaction start"
    );
    assert!(crate::read_packet(&mut client).await?.is_none());
    Ok(())
}

struct LockedReadHost {
    exchanges: [RecordedExchange; 2],
    steps: std::collections::BTreeMap<usize, ReplaySessionStep>,
}

impl RequestHost for LockedReadHost {
    fn event_session(&self) -> bool {
        true
    }

    fn can_defer_transaction_start<'a>(
        &'a self,
        request: &'a dyn ProtocolMessage,
    ) -> NativeFuture<'a, bool> {
        ProvisionalStartHost.can_defer_transaction_start(request)
    }

    fn execute_in_session(
        &self,
        request: Arc<dyn ProtocolMessage>,
        session: RequestSession,
    ) -> NativeFuture<'_, Box<dyn ResponseDelivery>> {
        Box::pin(async move {
            let index = if session.implicit_start_pending {
                ensure!(
                    session.can_start && session.after.is_none(),
                    "lock requires a fresh provisional start"
                );
                0
            } else {
                ensure!(
                    session.after.as_ref() == Some(&self.exchanges[0].reference),
                    "rollback requires the delivered lock receipt"
                );
                1
            };
            let exchange = &self.exchanges[index];
            let expected = ExactRules::prepare(exchange.request().unwrap(), &())?;
            ensure!(
                ExactRules::compare(&expected, request.as_ref(), (), &())?,
                "unmatched recorded lock or rollback"
            );
            Ok(Box::new(LockedReadDelivery(
                exchange.response.clone(),
                exchange.reference.clone(),
                self.steps[&index].clone(),
            )) as Box<dyn ResponseDelivery>)
        })
    }

    fn execute(&self, _: Arc<dyn ProtocolMessage>) -> NativeFuture<'_, Box<dyn ResponseDelivery>> {
        unreachable!("MySQL requests use the native session port")
    }
}

struct LockedReadDelivery(Arc<dyn MessageEncoder>, ProtocolRef, ReplaySessionStep);

impl ResponseDelivery for LockedReadDelivery {
    fn reference(&self) -> Option<ProtocolRef> {
        Some(self.1.clone())
    }
    fn session_step(&self) -> Option<&ReplaySessionStep> {
        Some(&self.2)
    }
    fn write<'a>(
        self: Box<Self>,
        io: &'a mut dyn OutputIo,
        framer: &'a mut dyn ResponseFramer,
    ) -> NativeFuture<'a, ()> {
        Box::pin(async move {
            let values = self
                .0
                .project()?
                .values
                .into_iter()
                .map(|(path, value)| (path, value.bytes))
                .collect();
            let mut output = framer.prepare_output(self.0.output(&values)?)?;
            deliver_unsequenced(io, output.as_mut()).await
        })
    }
}

#[tokio::test]
async fn provisional_begin_delivers_the_locked_read_and_requires_the_recorded_rollback()
-> Result<()> {
    use super::super::{Native, tests::locked_rollback_source};
    use traffic_protocol::connection::NativeProtocol;
    let mut source = locked_rollback_source();
    for event in &mut source {
        event["database"] = serde_json::Value::Null;
    }
    let steps = Native
        .prepare_event_session(&source.iter().enumerate().collect::<Vec<_>>())?
        .steps;
    let sql = source[0]["sql"].as_str().unwrap();
    for ending in ["ROLLBACK", "COMMIT"] {
        let exchanges = source
            .each_ref()
            .map(|event| Native.recorded_exchange(event).unwrap().unwrap());
        let (mut client, task) = connect(Arc::new(LockedReadHost {
            exchanges,
            steps: steps.clone(),
        }))
        .await?;
        query(&mut client, sql).await?;
        for _ in 0..3 {
            crate::read_packet(&mut client).await?.unwrap();
        }
        assert_eq!(
            crate::read_packet(&mut client).await?.unwrap().payload,
            [1, b'7']
        );
        let tail = crate::read_packet(&mut client).await?.unwrap();
        assert_eq!(
            tail.payload,
            crate::response::eof_payload_with_status(SERVER_STATUS_AUTOCOMMIT | IN_TRANSACTION)
        );
        query(&mut client, ending).await?;
        if ending == "ROLLBACK" {
            let end = crate::read_packet(&mut client).await?.unwrap();
            assert_eq!(
                end.payload,
                crate::response::ok_payload_with_status(0, 0, SERVER_STATUS_AUTOCOMMIT)
            );
            tokio::io::AsyncWriteExt::shutdown(&mut client).await?;
            task.await??;
        } else {
            assert_eq!(
                task.await?.unwrap_err().to_string(),
                "unmatched recorded lock or rollback"
            );
            assert!(crate::read_packet(&mut client).await?.is_none());
        }
    }
    Ok(())
}

#[test]
fn database_observation_is_only_the_exact_connection_metadata_query() {
    assert!(is_database_observation("SELECT DATABASE();"));
    assert!(!is_database_observation("SELECT DATABASE() AS schema_name"));
    assert!(!is_database_observation(
        "SELECT DATABASE() FROM application_table"
    ));
    assert!(!is_database_observation("SELECT DATABASE(); COMMIT"));
    assert!(!is_database_observation("COMMIT"));
}

#[test]
fn session_output_preserves_headers_rows_and_end_for_shared_delivery() {
    let response = ResponseMessage::new(
        serde_json::from_value(serde_json::json!({
            "status":"resultset",
            "columns":[{"name":"fixture","family":"integer","sql_type":"INT"}],
            "rows":[[{"kind":"integer","value":7}]]
        }))
        .unwrap(),
        None,
    )
    .unwrap();
    let values = response
        .project()
        .unwrap()
        .values
        .into_iter()
        .map(|(path, value)| (path, value.bytes))
        .collect();
    let mut framer = Framer {
        reader: None,
        projection: None,
        streamed: false,
        status: SERVER_STATUS_AUTOCOMMIT,
        sql: "SELECT 7 AS fixture".into(),
        successful: false,
        transaction: None,
        requires_active: false,
        prepared_columns: None,
        schema_response: None,
    };
    let mut output = framer
        .prepare_output(response.output(&values).unwrap())
        .unwrap();
    assert!(framer.successful);
    assert_eq!(output.part_count(), 1);
    let mut boundaries = Vec::new();
    while let Some(chunk) = output.next().unwrap() {
        if chunk.complete {
            boundaries.push(chunk.boundary);
        }
    }
    assert_eq!(
        boundaries,
        [
            OutputBoundary::Headers,
            OutputBoundary::Part,
            OutputBoundary::FramingEnd
        ]
    );
}
