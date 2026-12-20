use super::*;
use traffic_model::recording::ProtocolRef;
use traffic_protocol::connection::DriverPrelude;
use uuid::Uuid;

fn startup() -> Vec<Value> {
    [
        "SET NAMES utf8mb4",
        "SET time_zone = '+00:00'",
        "SET AUTOCOMMIT = 0",
        "SET NAMES utf8mb4",
        "SET SESSION TRANSACTION ISOLATION LEVEL READ COMMITTED",
        "COMMIT",
        "SELECT VERSION()",
        "SELECT DATABASE()",
        "SELECT @@transaction_isolation",
        "SELECT @@sql_mode",
        "SELECT @@lower_case_table_names",
        "ROLLBACK",
        "DESCRIBE migration_table",
        "ROLLBACK",
    ]
    .into_iter()
    .enumerate()
    .map(|(position, sql)| {
        let sequence = position as u64 + 1;
        let mut row = event();
        row["query_sequence"] = json!(sequence);
        row["sql"] = json!(sql);
        row["server_status_before"] = match position {
            0 => Value::Null,
            1 | 2 => json!(2),
            _ => json!(0),
        };
        let after = if position < 2 { 2 } else { 0 };
        if (6..=10).contains(&position) || position == 12 {
            row["response"]["server_status"] = json!(after);
        } else {
            row["response"] = json!({"status":"ok","server_status":after,"affected_rows":0,"last_insert_id":0});
        }
        row["capture"] = json!({
            "sequence":sequence*4,"exchange_id":Uuid::nil(),"process_epoch":Uuid::nil(),
            "phase":"startup","started_at":"2026-01-01T00:00:00Z",
            "attribution":{"kind":"startup","process_epoch":Uuid::nil(),"initialization_unit":"session"},
            "protocol_ref":ProtocolRef::connection("mysql", Uuid::nil(), sequence),
            "semantic_required":!matches!(position, 0 | 1 | 3),"effect_index":0,
        });
        row
    })
    .collect()
}

fn proven(rows: &[Value]) -> std::collections::BTreeMap<usize, DriverPrelude> {
    Native
        .prepare_event_session(&rows.iter().enumerate().collect::<Vec<_>>())
        .unwrap()
        .driver_prelude
}

#[test]
fn driver_proof_covers_only_the_complete_prefix_before_application_sql() {
    let rows = startup();
    let expected = [2, 4, 5, 6, 7, 8, 9, 10, 11]
        .map(|index| (index, DriverPrelude::MysqlSqlalchemyPymysql))
        .into();
    assert_eq!(proven(&rows), expected);
    assert!(proven(&rows[..12]).is_empty());
    let mut incomplete = rows.clone();
    incomplete.remove(7);
    assert!(proven(&incomplete).is_empty());

    let mut business_commit = rows.clone();
    business_commit[5]["server_status_before"] = json!(1);
    assert!(proven(&business_commit).is_empty());

    let mut business_read = rows;
    business_read[6]["sql"] = json!("SELECT name FROM application_table");
    assert!(proven(&business_read).is_empty());
}

fn pooled_connection() -> Vec<Value> {
    let mut rows = startup();
    rows.truncate(7);
    for (row, sequence) in rows
        .iter_mut()
        .zip([4920, 4935, 4956, 4966, 4982, 4998, 5014])
    {
        row["capture_complete"] = json!(true);
        row["capture"]["sequence"] = json!(sequence);
    }
    rows[6]["sql"] = json!("SELECT id FROM users WHERE id=7");
    rows[6]["response"]["server_status"] = json!(1);
    rows
}

#[test]
fn recording_seals_pooled_connection_prelude_before_the_first_business_read() {
    use crate::native::source_scope::ScopeFacts;
    use traffic_protocol::evidence::SessionScopeFacts;

    let rows = pooled_connection();
    let mut other_autocommit = rows[2].clone();
    let other_connection = Uuid::from_u128(1);
    other_autocommit["connection_id"] = json!(other_connection);
    other_autocommit["capture"]["sequence"] = json!(4958);
    other_autocommit["capture"]["protocol_ref"] =
        json!(ProtocolRef::connection("mysql", other_connection, 3));

    let mut facts = Box::<ScopeFacts>::default();
    for row in rows[..3]
        .iter()
        .chain([&other_autocommit])
        .chain(&rows[3..])
    {
        facts.observe(row).unwrap();
    }
    let exclusions = facts
        .finish()
        .unwrap()
        .into_iter()
        .filter_map(|decision| {
            decision
                .driver_prelude
                .map(|proof| (decision.sequence, proof))
        })
        .collect::<Vec<_>>();
    assert_eq!(
        exclusions,
        [4956, 4982, 4998].map(|sequence| (sequence, DriverPrelude::MysqlSqlalchemyPymysql))
    );
}

#[test]
fn pooled_connection_requires_complete_idle_setup_and_an_ordinary_read() {
    let rows = pooled_connection();
    assert!(proven(&rows[..6]).is_empty());

    for (position, field, value) in [
        (2, "capture_complete", json!(false)),
        (
            4,
            "sql",
            json!("SET SESSION TRANSACTION ISOLATION LEVEL REPEATABLE READ"),
        ),
        (5, "server_status_before", json!(1)),
        (6, "sql", json!("SELECT @@transaction_isolation")),
        (6, "server_status_before", json!(1)),
    ] {
        let mut changed = rows.clone();
        changed[position][field] = value;
        assert!(
            proven(&changed).is_empty(),
            "unexpected proof with changed {field}"
        );
    }
}

#[test]
fn pooled_connection_proves_repeated_idle_checkout_pairs() {
    use traffic_protocol::connection::ReplaySessionStep;

    let mut rows = pooled_connection();
    let mode = rows[4].clone();
    let commit = rows[5].clone();
    rows.splice(6..6, [mode.clone(), commit.clone()]);
    let mut rollback = commit.clone();
    rollback["sql"] = json!("ROLLBACK");
    rollback["server_status_before"] = json!(1);
    rows.extend([rollback, mode.clone(), commit.clone(), mode, commit]);
    for (index, row) in rows.iter_mut().enumerate() {
        let sequence = index as u64 + 1;
        row["query_sequence"] = json!(sequence);
        row["capture"]["sequence"] = json!(sequence * 10);
        row["capture"]["protocol_ref"] =
            json!(ProtocolRef::connection("mysql", Uuid::nil(), sequence));
    }
    let plan = Native
        .prepare_event_session(&rows.iter().enumerate().collect::<Vec<_>>())
        .unwrap();
    for index in [2, 4, 5, 6, 7, 10, 11, 12, 13] {
        assert_eq!(
            plan.driver_prelude[&index],
            DriverPrelude::MysqlSqlalchemyPymysql
        );
    }
    assert!(!plan.driver_prelude.contains_key(&8));
    assert_eq!(
        plan.driver_prelude[&9],
        DriverPrelude::MysqlReadOnlyTransactionEnd
    );
    assert_ne!(plan.steps.get(&8), Some(&ReplaySessionStep::Unverified));

    rows[10]["sql"] = json!("SET SESSION TRANSACTION ISOLATION LEVEL REPEATABLE READ");
    let retained = proven(&rows);
    for index in 10..14 {
        assert!(!retained.contains_key(&index));
    }
}

#[test]
fn failed_read_and_rollback_restore_checkout_proof_without_hiding_the_error() {
    let mut rows = pooled_connection();
    let mut failed = rows[6].clone();
    failed["server_status_before"] = json!(1);
    failed["response"] = json!({"status":"error","error_code":3024,"error_message":"timeout"});
    let mut cleanup = rows[5].clone();
    cleanup["sql"] = json!("ROLLBACK");
    cleanup["server_status_before"] = Value::Null;
    rows.extend([failed, cleanup, rows[4].clone(), rows[5].clone()]);
    for (index, row) in rows.iter_mut().enumerate() {
        let sequence = index as u64 + 1;
        row["query_sequence"] = json!(sequence);
        row["capture"]["sequence"] = json!(sequence * 10);
        row["capture"]["protocol_ref"] =
            json!(ProtocolRef::connection("mysql", Uuid::nil(), sequence));
    }
    let proof = proven(&rows);
    assert!(!proof.contains_key(&7));
    assert_ne!(proof.get(&8), Some(&DriverPrelude::MysqlSqlalchemyPymysql));
    assert!(proof.contains_key(&9) && proof.contains_key(&10));
    use traffic_protocol::evidence::{SessionScopeFacts, TransactionReproofAnchors};
    let recovered = |setup| {
        let mut facts = Box::new(
            crate::native::source_scope::ScopeFacts::reprove_transactions(std::sync::Arc::new(
                TransactionReproofAnchors {
                    pool_setup: setup,
                    sealed: [50, 60, 90].into(),
                    ..Default::default()
                },
            )),
        );
        for row in &rows[4..] {
            facts.observe(row).unwrap();
        }
        facts
            .finish()
            .unwrap()
            .into_iter()
            .filter(|d| d.driver_prelude == Some(DriverPrelude::MysqlSqlalchemyPymysql))
            .map(|d| d.sequence)
            .collect::<Vec<_>>()
    };
    assert_eq!(recovered([50, 60].into()), [100, 110]);
    assert!(recovered([50].into()).is_empty());
    let mut busy = rows.clone();
    busy[7]["sql"] = json!("SELECT id FROM projects LIMIT 1 FOR SHARE NOWAIT");
    busy[7]["response"]["error_code"] = json!(3572);
    let proof = proven(&busy);
    assert!(!proof.contains_key(&7) && !proof.contains_key(&8));
    assert!(proof.contains_key(&9) && proof.contains_key(&10));
    let mut timeout = rows.clone();
    timeout[7]["sql"] = json!("UPDATE items SET seen=1 WHERE id=7");
    timeout[7]["response"]["error_code"] = json!(1205);
    let proof = proven(&timeout);
    assert!(!proof.contains_key(&7) && !proof.contains_key(&8));
    assert!(proof.contains_key(&9) && proof.contains_key(&10));
    timeout[8]["sql"] = json!("COMMIT");
    assert!(!proven(&timeout).contains_key(&9));
    busy[8]["sql"] = json!("COMMIT");
    assert!(!proven(&busy).contains_key(&9));
    for (index, sql) in [(7, "UPDATE users SET id=9"), (8, "COMMIT")] {
        let mut invalid = rows.clone();
        invalid[index]["sql"] = json!(sql);
        assert!(!proven(&invalid).contains_key(&9));
    }
}

#[test]
fn metadata_error_and_verified_rollback_allow_later_checkout_proof() -> Result<()> {
    use traffic_protocol::evidence::EvidenceAdapter;
    let mut rows = startup();
    rows[12]["sql"] = json!("DESCRIBE `schema`.`migration_table`");
    rows[12]["response"] =
        json!({"status":"error","error_code":1146,"error_message":"table is absent"});
    rows[13]["server_status_before"] = Value::Null;
    let mode = rows[4].clone();
    let commit = rows[5].clone();
    rows.extend([mode.clone(), commit.clone(), mode, commit]);
    for (index, row) in rows.iter_mut().enumerate() {
        let query = index as u64 + 1;
        row["query_sequence"] = json!(query);
        row["capture_complete"] = json!(true);
        row["capture"]["sequence"] = json!(query * 4);
        row["capture"]["protocol_ref"] =
            json!(ProtocolRef::connection("mysql", Uuid::nil(), query));
    }
    let exclusions = proven(&rows);
    assert_eq!(exclusions[&13], DriverPrelude::MysqlIdleMetadataRollback);
    assert!(!exclusions.contains_key(&12));
    for position in [14, 15] {
        assert_eq!(exclusions[&position], DriverPrelude::MysqlSqlalchemyPymysql);
    }

    // Older schedules carry the rollback proof but not these later exclusions.
    for (required, expected) in [
        (vec![], vec![60, 64, 68, 72]),
        (vec![61, 80], vec![60, 64, 68, 72]),
        (vec![60], vec![68, 72]),
        (vec![64], vec![68, 72]),
        (vec![60, 72], vec![]),
    ] {
        let retained = std::sync::Arc::new(required.iter().copied().collect());
        let mut facts = crate::evidence::NativeEvidence
            .session_prelude_continuation(DriverPrelude::MysqlIdleMetadataRollback, 56, &retained)
            .unwrap();
        for row in &rows[13..] {
            facts.observe(row)?;
        }
        let continued = facts
            .finish()?
            .into_iter()
            .map(|decision| {
                assert!(decision.step.is_none());
                assert_eq!(
                    decision.driver_prelude,
                    Some(DriverPrelude::MysqlSqlalchemyPymysql)
                );
                decision.sequence
            })
            .collect::<Vec<_>>();
        assert_eq!(continued, expected, "required requests {required:?}");
    }
    Ok(())
}

#[test]
fn only_the_equivalent_next_transaction_isolation_can_use_a_driver_prelude() {
    use traffic_protocol::message::ProtocolMessage;
    let connection = Uuid::from_u128(1);
    let next = ProtocolRef::connection("mysql", connection, 78);
    for (sql, eligible) in [
        ("SET TRANSACTION ISOLATION LEVEL READ COMMITTED", true),
        (
            "SET SESSION TRANSACTION ISOLATION LEVEL READ COMMITTED",
            false,
        ),
        ("SET TRANSACTION ISOLATION LEVEL READ UNCOMMITTED", false),
        ("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ", false),
        ("SET TRANSACTION ISOLATION LEVEL SERIALIZABLE", false),
    ] {
        let request = crate::message::RequestMessage {
            observation: None,
            command: "COM_QUERY".into(),
            sql: Some(sql.into()),
            params: None,
            database: None,
            username: None,
        };
        let expected = eligible.then(|| {
            (
                ProtocolRef::connection("mysql", connection, 77),
                DriverPrelude::MysqlSqlalchemyPymysql,
            )
        });
        assert_eq!(request.local_control_prelude(&next), expected);
    }
}

#[test]
fn event_session_keeps_a_missing_table_error_as_a_matchable_application_event() {
    use traffic_protocol::connection::ReplaySessionStep;
    let mut rows = startup();
    rows[12]["sql"] = json!("DESCRIBE `schema`.`migration_table`");
    rows[12]["response"] =
        json!({"status":"error","error_code":1146,"error_message":"table is absent"});
    rows[13]["server_status_before"] = Value::Null;
    let prepare = |rows: &[Value]| {
        Native
            .prepare_event_session(&rows.iter().enumerate().collect::<Vec<_>>())
            .unwrap()
    };
    let ready = prepare(&rows);
    assert_eq!(ready.driver_prelude.len(), 10);
    assert!(!ready.driver_prelude.contains_key(&12));
    assert!(!ready.steps.contains_key(&12));
    assert_eq!(
        ready.driver_prelude[&13],
        DriverPrelude::MysqlIdleMetadataRollback
    );

    let mut cleanup_reports_active = rows.clone();
    cleanup_reports_active[13]["response"]["server_status"] = json!(1);
    assert!(!proven(&cleanup_reports_active).contains_key(&13));

    let mut wrong_lane_or_sequence = rows.clone();
    wrong_lane_or_sequence[13]["query_sequence"] = json!(15);
    assert!(!proven(&wrong_lane_or_sequence).contains_key(&13));

    rows[12]["server_status_before"] = json!(1);
    let active = prepare(&rows);
    assert_eq!(active.steps[&12], ReplaySessionStep::Unverified);
    assert!(!active.driver_prelude.contains_key(&13));
}

fn transaction_then_idle_rollback(terminal: &str, member_sql: &str) -> [Value; 3] {
    let [mut member, mut end] = locked_rollback_source();
    member["sql"] = json!(member_sql);
    if member_sql.starts_with("UPDATE") {
        member["response"] =
            json!({"status":"ok", "server_status":1,"affected_rows":1,"last_insert_id":0});
    }
    end["sql"] = json!(terminal);
    let mut cleanup = end.clone();
    cleanup["query_sequence"] = json!(30);
    cleanup["sql"] = json!("ROLLBACK");
    cleanup["server_status_before"] = json!(0);
    let mut rows = [member, end, cleanup];
    for (offset, row) in rows.iter_mut().enumerate() {
        let sequence = row["query_sequence"].as_u64().unwrap();
        row["capture_complete"] = json!(true);
        row["capture"] = json!({
            "sequence":sequence*4,"exchange_id":Uuid::from_u128(offset as u128 + 1),"process_epoch":Uuid::nil(),
            "phase":"startup","started_at":"2026-01-01T00:00:00Z",
            "attribution":{"kind":"startup","process_epoch":Uuid::nil(),"initialization_unit":"session"},
            "protocol_ref":ProtocolRef::connection("mysql", Uuid::nil(), sequence),
            "semantic_required":true,"effect_index":0,
        });
    }
    rows
}

#[test]
fn event_session_attests_clean_adjacent_idle_cleanup_but_keeps_the_real_terminal() {
    use traffic_protocol::connection::ReplaySessionStep;
    for (terminal, member) in [
        ("COMMIT", "UPDATE system_configs SET version=2 WHERE id=7"),
        (
            "ROLLBACK",
            "SELECT id FROM system_configs WHERE id=7 FOR UPDATE",
        ),
        ("ROLLBACK", "SELECT id FROM system_configs WHERE id=7"),
    ] {
        let rows = transaction_then_idle_rollback(terminal, member);
        let plan = Native
            .prepare_event_session(&rows.iter().enumerate().collect::<Vec<_>>())
            .unwrap();
        let mut expected = std::collections::BTreeMap::from([(
            2,
            DriverPrelude::MysqlPostTransactionIdleRollback,
        )]);
        if member.starts_with("UPDATE") {
            assert!(matches!(
                plan.steps[&1],
                ReplaySessionStep::AutocommitCommit { .. }
            ));
        } else if member.ends_with("FOR UPDATE") {
            assert!(matches!(
                plan.steps[&1],
                ReplaySessionStep::Continue { end: true, .. }
            ));
        } else {
            expected.insert(1, DriverPrelude::MysqlReadOnlyTransactionEnd);
            assert!(!plan.steps.contains_key(&1));
        }
        assert_eq!(plan.driver_prelude, expected);
        assert!(!plan.steps.contains_key(&2));
        assert!(proven(&rows[1..]).is_empty(), "missing transaction start");
    }
}

#[test]
fn slow_locked_read_keeps_commit_and_only_absorbs_the_idle_pool_rollback() {
    use traffic_protocol::connection::ReplaySessionStep;
    let mut rows = transaction_then_idle_rollback(
        "COMMIT",
        "SELECT id FROM system_configs WHERE id=7 FOR UPDATE",
    );
    rows[0]["response"]["server_status"] = json!(0x801);
    rows[1]["server_status_before"] = json!(0x801);
    let plan = Native
        .prepare_event_session(&rows.iter().enumerate().collect::<Vec<_>>())
        .unwrap();
    assert!(matches!(
        plan.steps[&1],
        ReplaySessionStep::Continue { end: true, .. }
    ));
    assert_eq!(
        plan.driver_prelude,
        [(2, DriverPrelude::MysqlPostTransactionIdleRollback)].into()
    );
}

#[test]
fn idle_rollback_proof_ignores_only_query_diagnostics_before_the_real_terminal() {
    let rows = transaction_then_idle_rollback(
        "ROLLBACK",
        "SELECT id FROM system_configs ORDER BY version",
    );
    for previous in [0x11, 0x21, 0x31, 0x801, 0x831] {
        let mut captured = rows.clone();
        captured[0]["response"]["server_status"] = json!(previous);
        captured[1]["server_status_before"] = json!(previous);
        let plan = Native
            .prepare_event_session(&captured.iter().enumerate().collect::<Vec<_>>())
            .unwrap();
        assert_eq!(
            plan.driver_prelude,
            [
                (1, DriverPrelude::MysqlReadOnlyTransactionEnd),
                (2, DriverPrelude::MysqlPostTransactionIdleRollback),
            ]
            .into()
        );
        assert!(!plan.steps.contains_key(&1));
    }
    for invalid in [
        0x20, 0x23, 0x29, 0x61, 0x2021, 0x800, 0x803, 0x809, 0x841, 0x2801,
    ] {
        let mut captured = rows.clone();
        captured[0]["response"]["server_status"] = json!(invalid);
        captured[1]["server_status_before"] = json!(invalid);
        assert!(
            proven(&captured).is_empty(),
            "unexpected proof for {invalid:#x}"
        );
    }
}

#[test]
fn idle_rollback_exclusion_requires_an_unchanged_complete_adjacent_wire_control() {
    let rows =
        transaction_then_idle_rollback("COMMIT", "UPDATE system_configs SET version=2 WHERE id=7");
    for (field, value) in [
        ("connection_id", json!(Uuid::from_u128(7))),
        ("database", json!("other")),
        ("query_sequence", json!(31)),
        ("capture_complete", json!(false)),
        ("params", json!([])),
        ("parse_warnings", json!(["malformed packet"])),
        ("server_status_before", json!(1)),
        ("sql", json!("ROLLBACK AND CHAIN")),
        ("command", json!("COM_STMT_EXECUTE")),
    ] {
        let mut changed = rows.clone();
        changed[2][field] = value;
        assert!(
            proven(&changed).is_empty(),
            "unexpected proof with changed {field}"
        );
    }
    for (field, value) in [
        ("server_status", json!(0x40)),
        ("affected_rows", json!(1)),
        ("last_insert_id", json!(1)),
    ] {
        let mut changed = rows.clone();
        changed[2]["response"][field] = value;
        assert!(
            proven(&changed).is_empty(),
            "unexpected proof with changed {field}"
        );
    }
    let mut duplicate = rows.to_vec();
    duplicate.push(rows[2].clone());
    assert!(proven(&duplicate).is_empty());
    let mut interposed = rows[2].clone();
    interposed["sql"] = json!("SET @x=1");
    interposed["query_sequence"] = json!(30);
    let mut delayed = rows[2].clone();
    delayed["query_sequence"] = json!(31);
    delayed["capture"]["protocol_ref"] = json!(ProtocolRef::connection("mysql", Uuid::nil(), 31));
    delayed["capture"]["sequence"] = json!(124);
    assert!(proven(&[rows[0].clone(), rows[1].clone(), interposed, delayed]).is_empty());
}

#[test]
fn timezone_init_commit_requires_a_complete_idle_driver_prefix() {
    let mut rows = startup();
    for row in &mut rows {
        row["capture_complete"] = json!(true);
    }
    rows[0]["sql"] = json!("SET time_zone = '+08:00'");
    rows[1]["sql"] = json!("COMMIT");
    rows[1]["capture"]["semantic_required"] = json!(true);
    let expected = [1, 2, 4, 5, 6, 7, 8, 9, 10, 11]
        .map(|i| (i, DriverPrelude::MysqlSqlalchemyPymysql))
        .into();
    assert_eq!(proven(&rows), expected);
    assert!(proven(&rows[..6]).is_empty());
    for (pos, field, value) in [
        (0, "sql", json!("SET NAMES utf8mb4")),
        (1, "server_status_before", json!(3)),
        (1, "sql", json!("COMMIT AND CHAIN")),
        (2, "sql", json!("SELECT 1")),
    ] {
        let mut invalid = rows.clone();
        invalid[pos][field] = value;
        assert!(!proven(&invalid).contains_key(&1));
    }
    rows[1]["response"]["server_status"] = json!(0);
    assert!(!proven(&rows).contains_key(&1));
}

fn read_scan() -> Vec<Value> {
    let mut rows = pooled_connection();
    rows[6]["observation"] =
        json!({"scope":{"kind":"process"},"task_id":Uuid::new_v4(),"operation_id":Uuid::new_v4()});
    for wire in [8, 9] {
        let mut next = rows[6].clone();
        next["query_sequence"] = json!(wire);
        next["observation"]["operation_id"] = json!(Uuid::new_v4());
        next["capture"]["sequence"] = json!(5000 + wire * 2);
        next["capture"]["protocol_ref"] =
            json!(ProtocolRef::connection("mysql", Uuid::nil(), wire));
        next["server_status_before"] = json!(1);
        rows.push(next);
    }
    rows
}

#[test]
fn interrupted_read_committed_scan_needs_a_complete_ordinary_wire() {
    use crate::native::source_scope::ScopeFacts;
    use traffic_protocol::evidence::SessionScopeFacts;
    let rows = read_scan();
    let cleared = |rows: &[Value]| {
        let mut proof = Box::new(ScopeFacts::reprove_transactions(Default::default()));
        for row in rows {
            proof.observe(row).unwrap();
        }
        proof
            .finish()
            .unwrap()
            .into_iter()
            .filter(|d| d.step.is_none() && d.driver_prelude.is_none())
            .map(|d| d.sequence)
            .collect::<Vec<_>>()
    };
    assert_eq!(cleared(&rows), [5016, 5018]);
    assert!(
        Native
            .prepare_event_session(&rows.iter().enumerate().collect::<Vec<_>>())
            .unwrap()
            .steps
            .is_empty()
    );
    for (index, field, invalid) in [
        (8, "/sql", json!("SELECT id FROM users FOR UPDATE")),
        (7, "/sql", json!("UPDATE users SET active=1")),
        (
            4,
            "/sql",
            json!("SET SESSION TRANSACTION ISOLATION LEVEL REPEATABLE READ"),
        ),
        (7, "/observation/task_id", json!(Uuid::new_v4())),
        (8, "/query_sequence", json!(10)),
        (8, "/capture_complete", json!(false)),
        (6, "/server_status_before", json!(1)),
        (8, "/response/server_status", json!(0)),
    ] {
        let mut changed = rows.clone();
        *changed[index].pointer_mut(field).unwrap() = invalid;
        assert!(cleared(&changed).is_empty(), "{field}");
    }
}

#[test]
fn pooled_checkout_before_locked_read_retains_the_transaction() {
    use traffic_protocol::evidence::{SessionScopeFacts, TransactionReproofAnchors};
    let mut rows = pooled_connection();
    rows[6]["sql"] = json!("SELECT id FROM users LIMIT 1 FOR UPDATE SKIP LOCKED");
    assert_eq!(proven(&rows).keys().copied().collect::<Vec<_>>(), [2, 4, 5]);
    let recover = |rows: &[Value]| {
        let mut facts = Box::new(
            crate::native::source_scope::ScopeFacts::reprove_transactions(std::sync::Arc::new(
                TransactionReproofAnchors {
                    transaction_starts: [5014].into(),
                    sealed: [5014].into(),
                    ..Default::default()
                },
            )),
        );
        for v in rows {
            facts.observe(v).unwrap();
        }
        facts
            .finish()
            .unwrap()
            .into_iter()
            .filter(|d| d.driver_prelude == Some(DriverPrelude::MysqlSqlalchemyPymysql))
            .map(|d| d.sequence)
            .collect::<Vec<_>>()
    };
    assert_eq!(recover(&rows), [4956, 4982, 4998]);
    rows.remove(3);
    assert!(recover(&rows).is_empty());
}

fn interrupted_scan() -> Vec<Value> {
    let mut rows = read_scan();
    rows[7]["response"]["rows_truncated"] = json!(false);
    let last = rows.last_mut().unwrap();
    last["server_status_before"] = Value::Null;
    last["outcome"] = json!({"terminated":{"side":"client","scope":"write_half","kind":"eof"}});
    last["response"] = json!({
        "status":"client_terminated", "rows_truncated":false,
        "wire_prefix":[{"offset_ms":1,"packet":{"encoding":"base64","data":"AA==","truncated":false}}]
    });
    last["parse_warnings"] = json!([
        "bidirectional half-close sequence requires multiple termination observations",
        "MySQL response write failed after an unknown delivery prefix"
    ]);
    rows
}

fn recover_pool_reads(rows: &[Value], in_transaction: bool) -> Vec<u64> {
    use crate::native::source_scope::ScopeFacts;
    use traffic_protocol::evidence::{SessionScopeFacts, TransactionReproofAnchors};
    let mut anchors = TransactionReproofAnchors {
        sealed: [4982, 4998, 5016].into(),
        pool_setup: [4982, 4998].into(),
        ..Default::default()
    };
    if in_transaction {
        anchors.in_transaction.insert(5016);
    }
    let mut proof = Box::new(ScopeFacts::reprove_transactions(std::sync::Arc::new(
        anchors,
    )));
    // Sealed semantic records omit the nonsemantic SET NAMES commands.
    for row in &rows[4..] {
        proof.observe(row).unwrap();
    }
    proof
        .finish()
        .unwrap()
        .into_iter()
        .filter(|decision| decision.step.is_none() && decision.driver_prelude.is_none())
        .map(|decision| decision.sequence)
        .collect()
}

#[test]
fn client_disconnect_at_scan_end_only_releases_completed_reads() {
    let rows = interrupted_scan();
    let plan = Native
        .prepare_event_session(&rows.iter().enumerate().collect::<Vec<_>>())
        .unwrap();
    assert!(!plan.steps.contains_key(&7));
    assert!(!plan.driver_prelude.contains_key(&7));
    assert!(!plan.driver_prelude.contains_key(&8));
    assert_eq!(recover_pool_reads(&rows, true), [5016]);
    assert!(recover_pool_reads(&rows, false).is_empty());
    let intact = read_scan();
    assert_eq!(recover_pool_reads(&intact, true), [5016, 5018]);
}

#[test]
fn interrupted_scan_preserves_protected_boundaries_and_corruption() {
    let rows = interrupted_scan();
    for (index, field, invalid) in [
        (
            4,
            "/sql",
            json!("SET SESSION TRANSACTION ISOLATION LEVEL REPEATABLE READ"),
        ),
        (6, "/server_status_before", json!(1)),
        (7, "/sql", json!("SELECT id FROM users FOR UPDATE")),
        (7, "/response/rows_truncated", json!(true)),
        (8, "/sql", json!("DELETE FROM users")),
        (8, "/sql", json!("SELECT id FROM users LOCK IN SHARE MODE")),
        (8, "/capture_complete", json!(false)),
        (8, "/response/rows_truncated", json!(true)),
        (8, "/response/wire_prefix/0/packet/truncated", json!(true)),
        (8, "/parse_warnings", json!(["corrupt packet"])),
        (8, "/observation/task_id", json!(Uuid::new_v4())),
        (8, "/capture/process_epoch", json!(Uuid::new_v4())),
        (8, "/outcome/terminated/side", json!("server")),
        (8, "/query_sequence", json!(10)),
    ] {
        let mut changed = rows.clone();
        *changed[index]
            .pointer_mut(field)
            .unwrap_or_else(|| panic!("{field}")) = invalid;
        assert!(recover_pool_reads(&changed, true).is_empty(), "{field}");
    }
}

#[test]
fn interrupted_scan_after_a_prior_pool_user_requires_continuous_read_committed_evidence() {
    let mut rows = interrupted_scan();
    let mut previous = rows[6].clone();
    previous["observation"]["task_id"] = json!(Uuid::new_v4());
    let mut end = rows[5].clone();
    end["sql"] = json!("ROLLBACK");
    end["server_status_before"] = json!(1);
    rows.splice(6..6, [previous, end]);
    for (i, row) in rows.iter_mut().enumerate().skip(6) {
        let seq = (i + 1) as u64;
        row["query_sequence"] = json!(seq);
        row["capture"]["sequence"] = json!(4998 + i * 2);
        row["capture"]["protocol_ref"] = json!(ProtocolRef::connection("mysql", Uuid::nil(), seq));
    }
    assert!(recover_pool_reads(&rows, true).contains(&5016));
    for (index, sql) in [
        (6, "SELECT id FROM users FOR UPDATE"),
        (7, "SET TRANSACTION ISOLATION LEVEL SERIALIZABLE"),
    ] {
        let mut invalid = rows.clone();
        invalid[index]["sql"] = json!(sql);
        assert!(!recover_pool_reads(&invalid, true).contains(&5016));
    }
    rows.remove(6);
    assert!(!recover_pool_reads(&rows, true).contains(&5016));
}

#[test]
fn diagnostic_prefix_ends_before_the_unverified_terminal() {
    use crate::native::source_scope::ScopeFacts;
    use traffic_protocol::evidence::{SessionScopeFacts, TransactionReproofAnchors};
    let cleared = |rows: &[Value], prefix_end| {
        let anchors = TransactionReproofAnchors {
            prefix_end,
            sealed: [4982, 4998, 5016, 5018].into(),
            pool_setup: [4982, 4998].into(),
            in_transaction: [5016].into(),
            unverified: [5018].into(),
            ..Default::default()
        };
        let mut facts = Box::new(ScopeFacts::reprove_transactions(std::sync::Arc::new(
            anchors,
        )));
        for row in &rows[4..] {
            facts.observe(row).unwrap();
        }
        facts
            .finish()
            .unwrap()
            .into_iter()
            .any(|d| d.sequence == 5016 && d.step.is_none() && d.driver_prelude.is_none())
    };
    let mut rows = read_scan();
    rows[8]["sql"] = json!("ROLLBACK");
    rows[8]["response"]["server_status"] = Value::Null;
    assert!(cleared(&rows, Some(5018)));
    assert!(!cleared(&rows, None));
    rows[7]["sql"] = json!("SELECT id FROM users FOR UPDATE");
    assert!(!cleared(&rows, Some(5018)));
}
