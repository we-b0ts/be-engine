//! Replay sealed MySQL transaction plans through the streaming runtime and wire driver.

use super::*;
use crate::{ReplayTimerConfig, replay::timers::Timers};
use anyhow::{Context, Result};
use traffic_model::{
    attribution::DependencyOwner,
    recording::{
        CaptureCoverage, CaptureMetadata, CapturePhase, MANIFEST_FILE, ProtocolRef,
        RecordingManifest, SESSION_RECORDING_SCHEMA, SemanticInventory, SourceArtifactIdentity,
    },
    session::SessionEvent,
    trace::{CaptureEvent, OutputKind, RecordedEvent},
};
use traffic_protocol::{
    DependencyProvider,
    connection::{DriverPrelude, Endpoint, ReplaySessionStep, SessionDecision},
};
use traffic_protocol_mysql::MysqlProvider;
use traffic_recording_store::writer::{
    JsonlBufferSettings, JsonlWriterPool, LedgerFiles, RecordKind, RowLayout, RowStamp,
};

struct SessionFixture {
    _directory: tempfile::TempDir,
    runtime: ReplayRuntime,
    stop: u64,
}

#[tokio::test]
async fn primary_dispatch_can_wait_at_a_dependency_without_consuming_it() -> Result<()> {
    let fixture = SessionFixture::new(&[("SELECT 1", 2, 2)]).await?;
    let request = serde_json::from_value::<ReplayControlRequest>(json!({
        "command":"session_wait","sequence":3,"before_dependency_request":true
    }))?;
    let (response, _) = crate::replay::handle_control_request(
        request,
        fixture.runtime.state.clone(),
        fixture.runtime.report_path.clone(),
        None,
    )
    .await;
    assert_eq!(response["ok"], true);
    assert_eq!(response["session_events"]["last_sequence"], 2);
    assert_eq!(response["session_events"]["expected"]["sequence"], 3);
    Ok(())
}

impl SessionFixture {
    async fn new(statements: &[(&str, u16, u16)]) -> Result<Self> {
        Self::with_schedule(statements, false).await
    }

    async fn with_schedule(statements: &[(&str, u16, u16)], legacy: bool) -> Result<Self> {
        Self::with_sealed_schedule(statements, None, |decisions| {
            if legacy {
                for decision in decisions {
                    decision.step = match decision.step.take() {
                        Some(ReplaySessionStep::AutocommitWrite) => Some(ReplaySessionStep::Start),
                        Some(ReplaySessionStep::AutocommitCommit { after }) => {
                            Some(ReplaySessionStep::Continue { after, end: true })
                        }
                        step => step,
                    };
                }
            }
        })
        .await
    }

    async fn with_sealed_schedule(
        statements: &[(&str, u16, u16)],
        timer_plan: Option<Value>,
        edit_decisions: impl FnOnce(&mut Vec<SessionDecision>),
    ) -> Result<Self> {
        let directory = tempfile::tempdir()?;
        let stop = seal(directory.path(), statements, edit_decisions).await?;
        let timers = if let Some(plan) = timer_plan {
            let plan_path = directory.path().join("timer-plan.json");
            std::fs::write(&plan_path, serde_json::to_vec(&plan)?)?;
            Timers::load(&ReplayTimerConfig {
                plan_path: Some(plan_path),
                socket_path: directory.path().join("timers.sock"),
            })
            .await?
        } else {
            Timers::default()
        };
        let address = "127.0.0.1:0".parse().unwrap();
        let config = MysqlReplayConfig {
            case_dir: directory.path().into(),
            selected_case_ids: Vec::new(),
            dns_listen: address,
            tcp_listen: address,
            fake_cidr: "198.18.0.0/15".into(),
            report_path: Some(directory.path().join("report.json")),
            session_path: None,
            control_socket_path: None,
            ca_cert_path: Some(directory.path().join("ca.pem")),
            ca_key_path: Some(directory.path().join("ca-key.pem")),
            policy_path: None,
            http_ignore_query_params: Vec::new(),
            process_owned_dependencies: Vec::new(),
            allowed_unused_http: None,
        };
        let runtime = ReplayRuntime::load_session_for_test(config, timers).await?;
        let fixture = Self {
            _directory: directory,
            runtime,
            stop,
        };
        fixture.control("session_commit", 1).await;
        fixture.control("session_wait", 2).await;
        fixture.control("session_commit", 2).await;
        Ok(fixture)
    }

    async fn control(&self, command: &str, sequence: u64) -> Value {
        let request = serde_json::from_value::<ReplayControlRequest>(json!({
            "command": command, "sequence": sequence,
        }))
        .unwrap();
        let (response, _) = crate::replay::handle_control_request(
            request,
            self.runtime.state.clone(),
            self.runtime.report_path.clone(),
            None,
        )
        .await;
        if command != "session_status" {
            assert_eq!(response["ok"], true, "{command}: {response}");
        }
        response
    }

    async fn finish(&self) {
        for sequence in [self.stop, self.stop + 1] {
            self.control("session_wait", sequence).await;
            self.control("session_commit", sequence).await;
        }
        let response = self.control("session_status", 0).await;
        assert_eq!(response["session_events"]["complete"], true, "{response}");
        assert!(response["session_events"]["failure"].is_null());
    }
}

async fn seal(
    root: &Path,
    statements: &[(&str, u16, u16)],
    edit_decisions: impl FnOnce(&mut Vec<SessionDecision>),
) -> Result<u64> {
    let epoch = Uuid::new_v4();
    let connection = Uuid::new_v4();
    let owner = DependencyOwner::Startup {
        process_epoch: epoch,
        initialization_unit: "session".into(),
    };
    let mut ledger = LedgerFiles::initialize_for_mode(root, epoch, epoch, true).await?;
    let mut files = JsonlWriterPool::new(JsonlBufferSettings {
        capacity: 4096,
        flush_interval: Duration::from_secs(30),
    });
    ledger.note_session_target(
        "mysql",
        Endpoint {
            host: "mysql.test".into(),
            port: 3306,
        },
    );
    for (sequence, event) in [(1, SessionEvent::SourceStart), (2, SessionEvent::Ready)] {
        ledger
            .append_session_event(&mut files, &recorded(sequence, event))
            .await?;
    }

    let mut facts = MysqlProvider
        .evidence()
        .unwrap()
        .session_scope_facts()
        .unwrap();
    let mut sequence = 3;
    for (index, &statement) in statements.iter().enumerate() {
        let dependency_sequence = sequence;
        let query_sequence = (index + 1) as u64;
        let value = exchange(
            epoch,
            connection,
            &owner,
            dependency_sequence,
            query_sequence,
            statement,
        );
        facts.observe(&value)?;
        ledger
            .append_event(
                &mut files,
                &recorded(
                    sequence,
                    CaptureEvent::Started {
                        dependency_sequence,
                        phase: CapturePhase::Runtime,
                        observed_case: None,
                        admitted_case: None,
                    },
                ),
            )
            .await?;
        ledger.note_mandatory_protocol("mysql");
        ledger
            .append_dependency(
                &mut files,
                value,
                &owner,
                RecordKind::Exchange,
                &RowLayout::default(),
                None,
                RowStamp {
                    sequence: sequence + 1,
                    offset_micros: sequence + 1,
                },
            )
            .await?;
        for (output_sequence, event) in [
            (
                sequence + 2,
                CaptureEvent::OutputStarted {
                    dependency_sequence,
                    output: OutputKind::End,
                },
            ),
            (
                sequence + 3,
                CaptureEvent::Output {
                    dependency_sequence,
                    output: OutputKind::End,
                },
            ),
        ] {
            ledger
                .append_event(&mut files, &recorded(output_sequence, event))
                .await?;
        }
        sequence += 4;
    }
    let stop = sequence;
    for (sequence, event) in [
        (stop, SessionEvent::Stop),
        (
            stop + 1,
            SessionEvent::SourceExit {
                status: Some(0),
                forced_by_recorder: false,
            },
        ),
    ] {
        ledger
            .append_session_event(&mut files, &recorded(sequence, event))
            .await?;
    }
    ledger
        .append_event(&mut files, &recorded(stop + 2, CaptureEvent::Sealed))
        .await?;
    let mut decisions = facts.finish()?;
    edit_decisions(&mut decisions);
    let files = ledger.seal_with_schedule(&mut files, decisions).await?;
    let count = statements.len() as u64;
    let manifest = RecordingManifest {
        schema: SESSION_RECORDING_SCHEMA.into(),
        run_id: "mysql-transaction-session".into(),
        run_epoch: epoch,
        process_epochs: vec![epoch],
        capture_policy_identity: String::new(),
        source_python_hash_seed: None,
        source_artifact: SourceArtifactIdentity::Unavailable {
            reason: "fixture".into(),
        },
        sealed: true,
        capture_complete: true,
        coverage: CaptureCoverage {
            admitted: count,
            terminal: count,
            ..Default::default()
        },
        records: count,
        unattributed_records: 0,
        semantic_inventory: SemanticInventory {
            total_mandatory: count,
            by_owner_kind: [("startup".into(), count)].into(),
            ..Default::default()
        },
        inputs: Vec::new(),
        files,
    };
    std::fs::write(
        root.join(MANIFEST_FILE),
        serde_json::to_vec(&manifest.archive())?,
    )?;
    let network = crate::recording_network::RecordingNetworkManifest::from_observations(
        ["mysql.test".to_owned()].into(),
        [crate::recording_network::RecordedEndpoint::new(
            "mysql.test",
            3306,
        )?]
        .into(),
    );
    std::fs::write(
        root.join(crate::recording_network::RECORDING_NETWORK_FILENAME),
        serde_json::to_vec(&network)?,
    )?;
    Ok(stop)
}

fn recorded<T>(sequence: u64, event: T) -> RecordedEvent<T> {
    RecordedEvent {
        sequence,
        offset_micros: sequence,
        event,
    }
}

fn exchange(
    epoch: Uuid,
    connection: Uuid,
    owner: &DependencyOwner,
    sequence: u64,
    query_sequence: u64,
    (sql, before, after): (&str, u16, u16),
) -> Value {
    let observed = chrono::Utc::now();
    let capture = CaptureMetadata {
        transformations: Vec::new(),
        exchange_id: Uuid::new_v4(),
        sequence,
        process_epoch: epoch,
        phase: CapturePhase::Runtime,
        observed_case: None,
        admitted_case: None,
        started_at: observed,
        protocol_ref: ProtocolRef::connection("mysql", connection, query_sequence),
        attribution: owner.clone(),
        matched_rule_id: None,
        matched_rule_ids: Vec::new(),
        effect_index: 0,
        semantic_required: true,
    };
    let response = if sql == SHOW_SCHEMA {
        json!({
            "status":"resultset", "server_status":after, "row_count":1,
            "columns":[
                {"name":"Table","family":"string","sql_type":"VARCHAR","column_type_code":253},
                {"name":"Create Table","family":"string","sql_type":"VARCHAR","column_type_code":253}
            ],
            "rows":[[{"kind":"string","value":"notes"},{"kind":"string","value":"CREATE TABLE notes (id INT)"}]]
        })
    } else if sql.starts_with("SELECT ") {
        json!({
            "status":"resultset", "server_status":after,
            "columns":[{"name":"id","family":"integer","sql_type":"INT","column_type_code":3}],
            "rows":[], "row_count":0,
        })
    } else {
        json!({"status":"ok", "server_status":after,
            "affected_rows":u64::from(sql == WRITE), "last_insert_id":0})
    };
    json!({
        "event_type":"mysql_exchange", "recording_id":epoch, "capture":capture,
        "capture_complete":true, "outcome":"response", "connection_id":connection,
        "query_sequence":query_sequence, "target_host":"mysql.test", "target_port":3306,
        "database":"app", "username":"reader", "command":"COM_QUERY", "sql":sql,
        "timestamp":observed, "request_started_at":observed, "server_status_before":before,
        "observation":matches!(sql, SHOW_SCHEMA | CHECK_SCHEMA | CACHE_WRITE).then(|| json!({
            "scope":{"kind":"process"}, "task_id":connection, "operation_id":Uuid::new_v4()
        })),
        "response":response,
    })
}

async fn update_status(client: &mut TcpStream) -> u16 {
    let response = query(client, WRITE).await.unwrap().payload;
    assert_eq!(&response[..3], &[0, 1, 0]);
    u16::from_le_bytes(response[3..5].try_into().unwrap())
}

#[tokio::test]
async fn session_reproves_a_large_transaction_and_skips_its_idle_rollback() -> Result<()> {
    let update = format!(
        "UPDATE notes SET payload='{}' WHERE id=7",
        "x".repeat(8 * 1024 * 1024),
    );
    let fixture = SessionFixture::with_sealed_schedule(
        &[
            (READ, 0, 1),
            (&update, 1, 1),
            ("COMMIT", 1, 0),
            ("ROLLBACK", 0, 0),
            (READ_AFTER_WRITE, 0, 0),
        ],
        Some(json!({
            "learned":[{
                "site":"worker", "stream":"fixture", "occurrence":1,
                "consumed_through":0, "wake_at":15
            }],
            "inferred":[{
                "site":"worker", "stream":"fixture", "occurrence":2,
                "consumed_through":0, "wake_at":18,
                "wake_window":{"earliest_offset_micros":18,"latest_offset_micros":18}
            }]
        })),
        |decisions| {
            assert_eq!(decisions.len(), 3);
            decisions.retain(|decision| {
                decision.driver_prelude != Some(DriverPrelude::MysqlPostTransactionIdleRollback)
            });
            assert_eq!(decisions.len(), 2);
            for decision in decisions {
                assert!(matches!(
                    decision.step,
                    Some(
                        ReplaySessionStep::AutocommitWrite
                            | ReplaySessionStep::AutocommitCommit { .. }
                    )
                ));
                decision.step = Some(ReplaySessionStep::Unverified);
            }
        },
    )
    .await?;
    let (mut client, task) = connect_mysql(&fixture.runtime).await;
    assert_eq!(select_status(&mut client, READ).await & 3, 2);
    assert_eq!(ok_status(&mut client, "BEGIN").await & 3, 3);
    send_query(&mut client, &update).await;
    let response = tokio::time::timeout(Duration::from_secs(30), read_packet(&mut client))
        .await??
        .context("Replay disconnected before returning the large UPDATE result")?
        .payload;
    assert_eq!(&response[..5], &[0, 0, 0, 3, 0]);
    assert_eq!(ok_status(&mut client, "COMMIT").await & 3, 2);
    let refreshed_status = tokio::time::timeout(
        Duration::from_secs(5),
        select_status(&mut client, READ_AFTER_WRITE),
    )
    .await
    .context("Replay did not advance past the idle rollback to the next SELECT")?;
    assert_eq!(refreshed_status & 3, 2);
    fixture.finish().await;
    assert!(
        traffic_recording_store::session_schedule::read(fixture._directory.path())?
            .collect::<Result<Vec<_>>>()?
            .into_iter()
            .all(|decision| decision.step == Some(ReplaySessionStep::Unverified))
    );
    drop(client);
    task.await??;
    Ok(())
}

#[tokio::test]
async fn semantic_session_holds_prepare_until_its_source_metadata_is_buffered() -> Result<()> {
    const FILLER: &str = "DELETE FROM notes WHERE id = 10";
    const COUNT: usize = 400;
    let mut statements = vec![(FILLER, 2, 2); COUNT];
    statements.push((READ, 2, 2));
    let fixture = SessionFixture::new(&statements).await?;
    let (mut writer, writer_task) = connect_mysql(&fixture.runtime).await;
    let (mut reader, reader_task) = connect_mysql(&fixture.runtime).await;
    let select_seq = fixture.stop - 4;
    assert!(
        fixture
            .runtime
            .state
            .lock()
            .await
            .native
            .core
            .exchanges
            .get(select_seq as usize)
            .is_none()
    );
    write_packet(
        &mut reader,
        &MysqlPacket {
            sequence_id: 0,
            payload: b"\x16SELECT id FROM notes WHERE id = ?".to_vec(),
        },
    )
    .await?;
    assert!(
        tokio::time::timeout(Duration::from_millis(30), reader.peek(&mut [0]))
            .await
            .is_err(),
        "PREPARE must wait beyond the first streaming window"
    );
    let status = fixture.control("session_status", 0).await;
    assert_eq!(status["session_events"]["expected"]["sequence"], 3);
    for _ in 0..COUNT {
        assert_eq!(ok_status(&mut writer, FILLER).await & 3, 2);
    }

    let prepared = packet(&mut reader).await.unwrap().payload;
    assert_eq!(prepared[0], 0);
    assert_eq!(
        &prepared[5..9],
        &[1, 0, 1, 0],
        "one column and one parameter"
    );
    for _ in 0..2 {
        let _definition = packet(&mut reader).await.unwrap();
        assert_eq!(packet(&mut reader).await.unwrap().payload[0], 0xfe);
    }
    let status = fixture.control("session_status", 0).await;
    assert_eq!(status["session_events"]["expected"]["sequence"], select_seq);
    let mut execute = vec![0x17];
    execute.extend_from_slice(&prepared[1..5]);
    execute.extend_from_slice(&[0, 1, 0, 0, 0, 0, 1, 8, 0]);
    execute.extend_from_slice(&7_i64.to_le_bytes());
    write_packet(
        &mut reader,
        &MysqlPacket {
            sequence_id: 0,
            payload: execute,
        },
    )
    .await?;
    assert_eq!(packet(&mut reader).await.unwrap().payload, [1]);
    let _column = packet(&mut reader).await.unwrap();
    assert_eq!(packet(&mut reader).await.unwrap().payload[0], 0xfe);
    assert_eq!(packet(&mut reader).await.unwrap().payload[0], 0xfe);
    fixture.finish().await;
    drop((reader, writer));
    reader_task.await??;
    writer_task.await??;
    Ok(())
}

#[tokio::test]
async fn semantic_session_matches_implicit_reads_over_two_autocommit_connections() -> Result<()> {
    let fixture =
        SessionFixture::new(&[(READ, 0, 1), (READ_AFTER_WRITE, 1, 1), ("ROLLBACK", 1, 0)]).await?;
    let (mut first, first_task) = connect_mysql(&fixture.runtime).await;
    let (mut second, second_task) = connect_mysql(&fixture.runtime).await;
    assert_eq!(select_status(&mut first, READ).await & 3, 2);
    assert_eq!(select_status(&mut second, READ_AFTER_WRITE).await & 3, 2);
    fixture.finish().await;
    drop((first, second));
    first_task.await??;
    second_task.await??;
    Ok(())
}

#[tokio::test]
async fn semantic_session_allows_local_rollback_before_the_recorded_lock() -> Result<()> {
    const LOCKED_READ: &str = "SELECT seen FROM notes WHERE id = 7 FOR UPDATE";
    let fixture = SessionFixture::with_sealed_schedule(
        &[
            (READ, 0, 1),
            (READ_AFTER_WRITE, 1, 1),
            (LOCKED_READ, 1, 1),
            (WRITE, 1, 1),
            ("COMMIT", 1, 0),
        ],
        None,
        |decisions| {
            let Some(ReplaySessionStep::Continue { after, .. }) = &decisions[1].step else {
                panic!("new schedule must start the write tail at the lock");
            };
            let connection =
                serde_json::from_value(after.fields()["connection_id"].clone()).unwrap();
            // Simulate an existing recording that pins the entire transaction.
            decisions[0].step = Some(ReplaySessionStep::Continue {
                after: ProtocolRef::connection("mysql", connection, 2),
                end: false,
            });
            decisions.insert(
                0,
                SessionDecision {
                    sequence: 7,
                    step: Some(ReplaySessionStep::Continue {
                        after: ProtocolRef::connection("mysql", connection, 1),
                        end: false,
                    }),
                    driver_prelude: None,
                },
            );
            decisions.insert(
                0,
                SessionDecision {
                    sequence: 3,
                    step: Some(ReplaySessionStep::Start),
                    driver_prelude: None,
                },
            );
        },
    )
    .await?;
    let (mut first, first_task) = connect_mysql(&fixture.runtime).await;
    let (mut second, second_task) = connect_mysql(&fixture.runtime).await;
    assert_eq!(ok_status(&mut first, "BEGIN").await & 3, 3);
    assert_eq!(select_status(&mut first, READ).await & 3, 3);
    assert_eq!(ok_status(&mut first, "ROLLBACK").await & 3, 2);
    assert_eq!(
        fixture.control("session_status", 0).await["session_events"]["expected"]["sequence"],
        7
    );

    assert_eq!(select_status(&mut second, READ_AFTER_WRITE).await & 3, 2);
    assert_eq!(ok_status(&mut second, "BEGIN").await & 3, 3);
    assert_eq!(select_status(&mut second, LOCKED_READ).await & 3, 3);
    assert_eq!(update_status(&mut second).await & 3, 3);
    assert_eq!(ok_status(&mut second, "COMMIT").await & 3, 2);
    fixture.finish().await;
    drop((first, second));
    first_task.await??;
    second_task.await??;
    Ok(())
}

#[tokio::test]
async fn semantic_session_local_rollback_does_not_wait_for_a_later_recorded_rollback() -> Result<()>
{
    const LOCKED_READ: &str = "SELECT id FROM notes WHERE id = 7 FOR UPDATE";
    let fixture = SessionFixture::new(&[
        (READ, 2, 2),
        ("BEGIN", 2, 3),
        (LOCKED_READ, 3, 3),
        ("ROLLBACK", 3, 2),
        ("ROLLBACK", 2, 2),
    ])
    .await?;
    let (mut client, task) = connect_mysql(&fixture.runtime).await;
    assert_eq!(ok_status(&mut client, "BEGIN").await & 3, 3);
    assert_eq!(select_status(&mut client, READ).await & 3, 3);
    assert_eq!(ok_status(&mut client, "ROLLBACK").await & 3, 2);
    assert_eq!(
        fixture.control("session_status", 0).await["session_events"]["expected"]["sequence"],
        7
    );

    assert_eq!(ok_status(&mut client, "BEGIN").await & 3, 3);
    assert_eq!(select_status(&mut client, LOCKED_READ).await & 3, 3);
    assert_eq!(ok_status(&mut client, "ROLLBACK").await & 3, 2);
    assert_eq!(ok_status(&mut client, "ROLLBACK").await & 3, 2);
    fixture.finish().await;
    drop(client);
    task.await??;
    Ok(())
}

#[tokio::test]
async fn semantic_session_keeps_a_local_begin_ahead_of_a_later_strict_begin() -> Result<()> {
    const LOCKED_READ: &str = "SELECT id FROM notes WHERE id = 7 FOR UPDATE";
    let fixture = SessionFixture::new(&[
        (READ, 0, 1),
        ("ROLLBACK", 1, 0),
        ("BEGIN", 0, 1),
        (LOCKED_READ, 1, 1),
        ("ROLLBACK", 1, 0),
    ])
    .await?;
    let (mut client, task) = connect_mysql(&fixture.runtime).await;
    assert_eq!(ok_status(&mut client, "BEGIN").await & 3, 3);
    assert_eq!(select_status(&mut client, READ).await & 3, 3);
    assert_eq!(ok_status(&mut client, "ROLLBACK").await & 3, 2);
    assert_eq!(ok_status(&mut client, "BEGIN").await & 3, 3);
    assert_eq!(select_status(&mut client, LOCKED_READ).await & 3, 3);
    assert_eq!(ok_status(&mut client, "ROLLBACK").await & 3, 2);
    fixture.finish().await;
    drop(client);
    task.await??;
    Ok(())
}

#[tokio::test]
async fn semantic_session_matches_read_before_begin_and_keeps_write_tail() -> Result<()> {
    let fixture = SessionFixture::new(&[
        ("BEGIN", 2, 3),
        (READ, 3, 3),
        (WRITE, 3, 3),
        (READ_AFTER_WRITE, 3, 3),
        ("ROLLBACK", 3, 2),
    ])
    .await?;
    let (mut client, task) = connect_mysql(&fixture.runtime).await;
    assert_eq!(select_status(&mut client, READ).await & 3, 2);
    assert_eq!(ok_status(&mut client, "BEGIN").await & 3, 3);
    assert_eq!(update_status(&mut client).await & 3, 3);
    assert_eq!(select_status(&mut client, READ_AFTER_WRITE).await & 3, 3);
    assert_eq!(ok_status(&mut client, "ROLLBACK").await & 3, 2);
    fixture.finish().await;
    drop(client);
    task.await??;
    Ok(())
}

#[tokio::test]
async fn semantic_session_matches_one_committed_update_in_either_target_mode() -> Result<()> {
    for explicit in [false, true] {
        let fixture = SessionFixture::new(&[
            ("BEGIN", 2, 3),
            (WRITE, 3, 3),
            ("COMMIT", 3, 2),
            (READ, 2, 2),
        ])
        .await?;
        let (mut client, task) = connect_mysql(&fixture.runtime).await;
        if explicit {
            assert_eq!(ok_status(&mut client, "BEGIN").await & 3, 3);
        }
        assert_eq!(
            update_status(&mut client).await & 3,
            if explicit { 3 } else { 2 }
        );
        if explicit {
            assert_eq!(ok_status(&mut client, "COMMIT").await & 3, 2);
        }
        assert_eq!(select_status(&mut client, READ).await & 3, 2);
        fixture.finish().await;
        drop(client);
        task.await??;
    }
    Ok(())
}

#[tokio::test]
async fn semantic_session_autocommits_a_proven_update_tail_after_a_detached_read() -> Result<()> {
    for legacy in [false, true] {
        let fixture = SessionFixture::with_schedule(
            &[
                (READ, 0, 1),
                (READ, 1, 1),
                (WRITE, 1, 1),
                ("COMMIT", 1, 0),
                (READ, 0, 0),
            ],
            legacy,
        )
        .await?;
        let (mut read_client, read_task) = connect_mysql(&fixture.runtime).await;
        let (mut write_client, write_task) = connect_mysql(&fixture.runtime).await;
        assert_eq!(select_status(&mut read_client, READ).await & 3, 2);
        assert_eq!(select_status(&mut read_client, READ).await & 3, 2);
        assert_eq!(update_status(&mut write_client).await & 3, 2);
        assert_eq!(select_status(&mut read_client, READ).await & 3, 2);
        fixture.finish().await;
        drop((read_client, write_client));
        read_task.await??;
        write_task.await??;
    }
    Ok(())
}

#[tokio::test]
async fn semantic_session_keeps_a_read_after_update_inside_the_transaction() -> Result<()> {
    let fixture = SessionFixture::new(&[
        (READ, 0, 1),
        (READ, 1, 1),
        (WRITE, 1, 1),
        (READ_AFTER_WRITE, 1, 1),
        ("COMMIT", 1, 0),
    ])
    .await?;
    let (mut replica, replica_task) = connect_mysql(&fixture.runtime).await;
    let (mut primary, primary_task) = connect_mysql(&fixture.runtime).await;
    for _ in 0..2 {
        assert_eq!(select_status(&mut replica, READ).await & 3, 2);
    }
    assert_eq!(ok_status(&mut primary, "BEGIN").await & 3, 3);
    assert_eq!(update_status(&mut primary).await & 3, 3);
    assert_eq!(select_status(&mut primary, READ_AFTER_WRITE).await & 3, 3);
    assert_eq!(ok_status(&mut primary, "COMMIT").await & 3, 2);
    fixture.finish().await;
    drop((primary, replica));
    primary_task.await??;
    replica_task.await??;
    Ok(())
}

#[tokio::test]
async fn semantic_session_requires_commit_after_explicit_single_update() -> Result<()> {
    let fixture = SessionFixture::new(&[("BEGIN", 2, 3), (WRITE, 3, 3), ("COMMIT", 3, 2)]).await?;
    let (mut client, task) = connect_mysql(&fixture.runtime).await;
    assert_eq!(ok_status(&mut client, "BEGIN").await & 3, 3);
    assert_eq!(update_status(&mut client).await & 3, 3);
    assert!(
        query(&mut client, "ROLLBACK")
            .await
            .is_none_or(|reply| reply.payload[0] == 0xff)
    );
    assert!(task.await?.is_err());
    let response = fixture.control("session_status", 0).await;
    assert_eq!(response["session_events"]["expected"]["sequence"], 11);
    assert!(!response["session_events"]["failure"].is_null());
    Ok(())
}

#[tokio::test]
async fn rejected_mysql_command_is_visible_at_the_blocked_request() -> Result<()> {
    let fixture = SessionFixture::new(&[("SELECT 1", 2, 2)]).await?;
    let (mut client, task) = connect_mysql(&fixture.runtime).await;
    let mut payload = vec![0x16];
    payload.extend_from_slice(b"SELECT secret FROM private_notes WHERE id = ?");
    write_packet(
        &mut client,
        &MysqlPacket {
            sequence_id: 0,
            payload,
        },
    )
    .await?;
    let response = packet(&mut client).await.unwrap();
    assert_eq!(response.payload[0], 0xff);
    assert!(task.await?.is_err());
    let status = fixture.control("session_status", 0).await;
    let failure = &status["session_events"]["failure"];
    let context = &failure["request_context"];
    assert_eq!(failure["expected"]["sequence"], 3);
    assert_eq!(context["total"], 1, "{failure}");
    assert_eq!(context["source"]["operation"], "COM_QUERY");
    let arrival = &context["arrivals"][0];
    assert_eq!(arrival["rejection"], "command");
    assert_eq!(arrival["operation"], "COM_STMT_PREPARE");
    assert_eq!(arrival["owner"], "unknown");
    assert_eq!(arrival["same_endpoint"], true);
    assert_eq!(
        arrival["target_observation_id"],
        failure["target_observation_id"]
    );
    assert!(arrival.get("comparison").is_none());
    assert!(!failure.to_string().contains("private_notes"));
    Ok(())
}

#[tokio::test]
async fn semantic_session_rejects_autocommitting_an_update_that_source_rolled_back() -> Result<()> {
    let fixture =
        SessionFixture::new(&[("BEGIN", 2, 3), (WRITE, 3, 3), ("ROLLBACK", 3, 2)]).await?;
    let (mut client, task) = connect_mysql(&fixture.runtime).await;
    assert!(
        query(&mut client, WRITE)
            .await
            .is_none_or(|reply| reply.payload[0] == 0xff)
    );
    assert!(task.await?.is_err());
    let response = fixture.control("session_status", 0).await;
    let context = &response["session_events"]["failure"]["request_context"];
    assert_eq!(
        context["arrivals"][0]["rejection"], "session_step",
        "{context}"
    );
    assert_eq!(response["session_events"]["expected"]["sequence"], 7);
    assert!(
        response["session_events"]["failure"]["reason"]
            .as_str()
            .is_some_and(
                |reason| reason.contains("Target sent the matching statement in autocommit")
            ),
        "{response}"
    );
    Ok(())
}

const CACHE_WRITE: &str = "INSERT INTO notes (id) VALUES (18)";
const SHOW_SCHEMA: &str = "SHOW CREATE TABLE notes";
const CHECK_SCHEMA: &str = "SELECT id FROM notes WHERE id = 8";

#[tokio::test]
async fn extra_show_create_reuses_a_prior_result_without_consuming_a_later_show() -> Result<()> {
    exercise_schema_cache(true, false, false).await
}

#[tokio::test]
async fn extra_show_create_after_ordinary_reads_before_first_write() -> Result<()> {
    exercise_schema_cache(false, false, false).await
}

#[tokio::test]
async fn cached_schema_before_the_first_statement_preserves_the_write_anchor() -> Result<()> {
    exercise_schema_cache(false, true, false).await
}

#[tokio::test]
async fn cached_schema_before_bare_commit_uses_delivered_owner() -> Result<()> {
    tokio::time::timeout(
        std::time::Duration::from_secs(10),
        exercise_schema_cache(false, false, true),
    )
    .await?
}

async fn exercise_schema_cache(write_first: bool, probe_first: bool, terminal: bool) -> Result<()> {
    let mut statements = Vec::new();
    for recorded_show in [true, false, true] {
        if !probe_first {
            statements.push((if write_first { WRITE } else { CHECK_SCHEMA }, 0, 1));
        }
        if recorded_show {
            statements.push((SHOW_SCHEMA, u16::from(!probe_first), 1));
        }
        if !probe_first && !terminal {
            statements.push((CHECK_SCHEMA, 1, 1));
        }
        if !write_first && !terminal {
            statements.push((
                if probe_first { CACHE_WRITE } else { WRITE },
                u16::from(!probe_first || recorded_show),
                1,
            ));
        }
        statements.push(("COMMIT", 1, 0));
    }
    let fixture = SessionFixture::new(&statements).await?;
    let worker = Uuid::new_v4();
    let observed = |sql: &str| format!("/*REPLAY.META - {worker} {}*/ {sql}", Uuid::new_v4());
    for _ in 0..3 {
        let (mut client, task) = connect_mysql(&fixture.runtime).await;
        assert_eq!(ok_status(&mut client, "BEGIN").await & 3, 3);
        if write_first {
            assert_eq!(update_status(&mut client).await & 3, 3);
        } else if !probe_first {
            assert_eq!(
                select_status(&mut client, &observed(CHECK_SCHEMA)).await & 3,
                3
            );
        }
        assert_eq!(
            query(&mut client, &observed(SHOW_SCHEMA))
                .await
                .unwrap()
                .payload,
            [2]
        );
        for _ in 0..3 {
            packet(&mut client).await.unwrap();
        }
        let row = packet(&mut client).await.unwrap().payload;
        assert!(row.ends_with(b"CREATE TABLE notes (id INT)"));
        let end = packet(&mut client).await.unwrap().payload;
        assert_eq!(end[0], 0xfe);
        assert_eq!(end[3] & 3, 3);
        if !probe_first && !terminal {
            assert_eq!(
                select_status(&mut client, &observed(CHECK_SCHEMA)).await & 3,
                3
            );
        }
        if probe_first {
            assert_eq!(ok_status(&mut client, &observed(CACHE_WRITE)).await & 3, 3);
        } else if !write_first && !terminal {
            assert_eq!(update_status(&mut client).await & 3, 3);
        }
        assert_eq!(ok_status(&mut client, "COMMIT").await & 3, 2);
        drop(client);
        task.await??;
    }
    fixture.finish().await;
    Ok(())
}
