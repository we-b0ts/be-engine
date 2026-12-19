use super::*;
use traffic_model::recording::ProtocolRef;
use traffic_protocol::connection::{DriverPrelude, EventSessionPreparation, ReplaySessionStep};
use traffic_protocol::evidence::{SessionScopeFacts, TransactionReproofAnchors};
use uuid::Uuid;

const READ: &str = "SELECT id FROM items WHERE id=7";
const WRITE: &str = "UPDATE items SET seen=1 WHERE id=7";

fn record(sequence: u64, wire: u64, sql: &str, before: u16, after: u16) -> Value {
    let mut value = event();
    let start = chrono::DateTime::from_timestamp(1_767_225_600 + sequence as i64, 0).unwrap();
    value["request_started_at"] = json!(start);
    value["timestamp"] = json!(start + chrono::TimeDelta::milliseconds(1));
    value["capture_complete"] = json!(true);
    value["capture"] = json!({
        "sequence":sequence,"exchange_id":Uuid::from_u128(sequence.into()),
        "process_epoch":Uuid::nil(),"phase":"runtime","started_at":start,
        "attribution":{"kind":"startup","process_epoch":Uuid::nil(),"initialization_unit":"session"},
        "protocol_ref":ProtocolRef::connection("mysql", Uuid::nil(), wire),
        "semantic_required":true,"effect_index":0,
    });
    value["query_sequence"] = json!(wire);
    value["sql"] = json!(sql);
    value["server_status_before"] = json!(before);
    if sql.starts_with("SELECT ") {
        value["response"]["server_status"] = json!(after);
    } else {
        value["response"] = json!({
            "status":"ok","server_status":after,"affected_rows":u64::from(sql == WRITE),
            "last_insert_id":0,
        });
    }
    value
}

fn plan(rows: &[Value]) -> EventSessionPreparation {
    Native
        .prepare_event_session(&rows.iter().enumerate().collect::<Vec<_>>())
        .unwrap()
}

#[test]
fn an_implicit_read_span_keeps_queries_and_omits_its_rollback() {
    let mut rows = [
        record(4198, 40, READ, 0, 1),
        record(4260, 41, "SELECT id FROM kinds WHERE id=6", 1, 1),
        record(19806, 42, "ROLLBACK", 1, 0),
    ];
    let prepared = plan(&rows);
    assert!(prepared.steps.is_empty());
    assert_eq!(
        prepared.driver_prelude,
        [(2, DriverPrelude::MysqlReadOnlyTransactionEnd)].into()
    );

    rows[1]["capture_complete"] = json!(false);
    let incomplete = plan(&rows);
    assert_eq!(incomplete.steps[&0], ReplaySessionStep::ImplicitStart);
    assert!(incomplete.driver_prelude.is_empty());
}

#[test]
fn reproof_clears_only_a_complete_hinted_ordinary_read_span() {
    use std::sync::Arc;

    let reprove = |query: &str, response_complete: bool| {
        let mut rows = [
            record(4198, 40, READ, 0, 1),
            record(4260, 41, query, 1, 1),
            record(19806, 42, "ROLLBACK", 1, 0),
        ];
        rows[1]["capture_complete"] = json!(response_complete);
        let mut facts = Box::new(
            crate::native::source_scope::ScopeFacts::reprove_transactions(Arc::new(
                TransactionReproofAnchors {
                    transaction_starts: [4198].into(),
                    ..Default::default()
                },
            )),
        );
        for row in &rows {
            facts.observe(row).unwrap();
        }
        facts
            .finish()
            .unwrap()
            .into_iter()
            .filter(|item| item.step != Some(ReplaySessionStep::Unverified))
            .collect::<Vec<_>>()
    };

    let plain = "SELECT /*+ JOIN_INDEX(items ix_items_id) */ id FROM items WHERE id=7";
    let proved = reprove(plain, true);
    assert_eq!(proved.len(), 3);
    assert!(proved.iter().all(|decision| decision.step.is_none()));
    assert!(proved.iter().any(|decision| decision.sequence == 19806
        && decision.driver_prelude == Some(DriverPrelude::MysqlReadOnlyTransactionEnd)));
    assert!(reprove(plain, false).is_empty());
    assert!(reprove(&format!("{plain} FOR UPDATE"), true).is_empty());
    let timed = "SELECT /*+ MAX_EXECUTION_TIME(10000) */ count(*) FROM (SELECT id FROM items UNION ALL SELECT id FROM other_items LIMIT 10001) AS ids";
    assert_eq!(reprove(timed, true).len(), 3);
    assert!(reprove(timed, false).is_empty());
    assert!(reprove(&format!("{timed} FOR UPDATE"), true).is_empty());
    assert!(reprove(&timed.replace("10000", "1) SET_VAR(a=1"), true).is_empty());
    assert!(reprove(READ, true).is_empty());
}

#[test]
fn ordinary_prefix_reads_can_move_before_begin_but_the_write_tail_stays_bound() {
    let rows = [
        record(10, 1, "BEGIN", 2, 3),
        record(20, 2, READ, 3, 3),
        record(30, 3, WRITE, 3, 3),
        record(40, 4, "SELECT seen FROM items WHERE id=7", 3, 3),
        record(50, 5, "ROLLBACK", 3, 2),
    ];
    let prepared = plan(&rows);
    assert_eq!(
        prepared.driver_prelude,
        [(0, DriverPrelude::MysqlTransactionBegin)].into()
    );
    assert!(!prepared.steps.contains_key(&1));
    assert_eq!(prepared.steps[&2], ReplaySessionStep::Start);
    assert_eq!(
        prepared.steps[&3],
        ReplaySessionStep::Continue {
            after: ProtocolRef::connection("mysql", Uuid::nil(), 3),
            end: false,
        }
    );
    assert_eq!(
        prepared.steps[&4],
        ReplaySessionStep::Continue {
            after: ProtocolRef::connection("mysql", Uuid::nil(), 4),
            end: true,
        }
    );
}

#[test]
fn only_a_single_committed_update_can_use_autocommit() {
    let rows = [
        record(10, 1, "BEGIN", 2, 3),
        record(20, 2, WRITE, 3, 3),
        record(40, 3, "COMMIT", 3, 2),
    ];
    let prepared = plan(&rows);
    assert_eq!(
        prepared.driver_prelude,
        [(0, DriverPrelude::MysqlTransactionBegin)].into()
    );
    assert_eq!(prepared.steps[&1], ReplaySessionStep::AutocommitWrite);
    assert_eq!(
        prepared.steps[&2],
        ReplaySessionStep::AutocommitCommit {
            after: ProtocolRef::connection("mysql", Uuid::nil(), 2),
        }
    );

    let mut rollback = rows.clone();
    rollback[2]["sql"] = json!("ROLLBACK");
    assert_eq!(plan(&rollback).steps[&1], ReplaySessionStep::Start);

    let connection = Uuid::from_u128(2);
    let mut competing = record(30, 1, READ, 2, 2);
    competing["connection_id"] = json!(connection);
    competing["capture"]["protocol_ref"] = json!(ProtocolRef::connection("mysql", connection, 1));
    let mut interleaved = rows.to_vec();
    interleaved.push(competing);
    let strict = plan(&interleaved);
    assert_eq!(strict.steps[&1], ReplaySessionStep::Start);
    assert!(matches!(
        strict.steps[&2],
        ReplaySessionStep::Continue { end: true, .. }
    ));

    let mut competing = record(15, 1, READ, 2, 2);
    competing["connection_id"] = json!(connection);
    competing["capture"]["protocol_ref"] = json!(ProtocolRef::connection("mysql", connection, 1));
    let mut overlapping = rows.to_vec();
    overlapping.push(competing.clone());
    assert_eq!(
        plan(&overlapping).steps[&1],
        ReplaySessionStep::AutocommitWrite
    );

    overlapping[3]["timestamp"] = rows[2]["timestamp"].clone();
    assert_eq!(plan(&overlapping).steps[&1], ReplaySessionStep::Start);
    overlapping[3]["timestamp"] = Value::Null;
    assert_eq!(plan(&overlapping).steps[&1], ReplaySessionStep::Start);

    overlapping[3]["target_host"] = json!("different.test");
    assert_eq!(
        plan(&overlapping).steps[&1],
        ReplaySessionStep::AutocommitWrite
    );
}

#[test]
fn the_semantic_projection_keeps_locking_reads_and_explicit_snapshot_constraints() {
    let locked = [
        record(10, 1, "BEGIN", 2, 3),
        record(20, 2, "SELECT id FROM items WHERE id=7 FOR UPDATE", 3, 3),
        record(30, 3, "ROLLBACK", 3, 2),
    ];
    let prepared = plan(&locked);
    assert!(prepared.driver_prelude.is_empty());
    assert_eq!(prepared.steps[&0], ReplaySessionStep::Start);
    assert!(matches!(
        prepared.steps[&1],
        ReplaySessionStep::Continue { end: false, .. }
    ));

    let snapshot = [
        record(
            10,
            1,
            "SET TRANSACTION ISOLATION LEVEL REPEATABLE READ",
            2,
            2,
        ),
        record(20, 2, "BEGIN", 2, 3),
        record(30, 3, READ, 3, 3),
        record(40, 4, "ROLLBACK", 3, 2),
    ];
    let prepared = plan(&snapshot);
    assert!(prepared.driver_prelude.is_empty());
    assert_eq!(prepared.steps[&1], ReplaySessionStep::Start);
}

#[test]
fn guarded_noop_keeps_locks_and_end_together_after_an_ordinary_read() {
    for end in ["COMMIT", "ROLLBACK"] {
        let mut rows = [
            record(10, 1, READ, 0, 1),
            record(20, 2, "SELECT id FROM items WHERE id=7 FOR UPDATE", 1, 1),
            record(30, 3, "SELECT id FROM items WHERE id=8 FOR UPDATE", 1, 1),
            record(40, 4, end, 1, 0),
        ];
        let proved = plan(&rows);
        assert!(!proved.steps.contains_key(&0));
        assert_eq!(proved.steps[&1], ReplaySessionStep::Start);
        for index in [2, 3] {
            assert_eq!(
                proved.steps[&index],
                ReplaySessionStep::Continue {
                    after: ProtocolRef::connection("mysql", Uuid::nil(), index as u64),
                    end: index == 3,
                }
            );
        }
        let mut facts = Box::new(
            crate::native::source_scope::ScopeFacts::reprove_transactions(std::sync::Arc::new(
                TransactionReproofAnchors {
                    transaction_starts: [10].into(),
                    ..Default::default()
                },
            )),
        );
        for row in &rows {
            facts.observe(row).unwrap();
        }
        let recovered = facts.finish().unwrap();
        for (index, sequence) in [10, 20, 30, 40].into_iter().enumerate() {
            let decision = recovered.iter().find(|d| d.sequence == sequence).unwrap();
            assert_eq!(decision.step.as_ref(), proved.steps.get(&index));
        }
        rows[0]["capture_complete"] = json!(false);
        assert_eq!(plan(&rows).steps[&0], ReplaySessionStep::Start);
    }
}

#[test]
fn only_a_proven_ordinary_prefix_can_move_before_a_locking_write_tail() {
    let rows = [
        record(10, 1, READ, 0, 1),
        record(20, 2, "SELECT id FROM items WHERE id=7 FOR UPDATE", 1, 1),
        record(30, 3, WRITE, 1, 1),
        record(40, 4, "COMMIT", 1, 0),
    ];
    let proved = plan(&rows);
    assert!(!proved.steps.contains_key(&0));
    assert_eq!(proved.steps[&1], ReplaySessionStep::Start);
    for (index, end) in [(2, false), (3, true)] {
        assert_eq!(
            proved.steps[&index],
            ReplaySessionStep::Continue {
                after: ProtocolRef::connection("mysql", Uuid::nil(), index as u64),
                end,
            }
        );
    }

    let mut incomplete = rows.clone();
    incomplete[0]["capture_complete"] = json!(false);
    assert_eq!(plan(&incomplete).steps[&0], ReplaySessionStep::Start);

    let mut snapshot = rows.to_vec();
    for (index, row) in snapshot.iter_mut().enumerate() {
        let wire = (index + 2) as u64;
        row["query_sequence"] = json!(wire);
        row["capture"]["protocol_ref"] = json!(ProtocolRef::connection("mysql", Uuid::nil(), wire));
    }
    snapshot.insert(
        0,
        record(
            5,
            1,
            "SET SESSION TRANSACTION ISOLATION LEVEL REPEATABLE READ",
            0,
            0,
        ),
    );
    assert_eq!(plan(&snapshot).steps[&1], ReplaySessionStep::Start);
}

#[test]
fn out_of_sort_memory_preserves_the_failed_read_and_requires_immediate_rollback() {
    let mut rows = [
        record(1, 40, READ, 0, 1),
        record(2, 41, "SELECT id FROM items ORDER BY id DESC", 1, 1),
        record(3, 42, "ROLLBACK", 1, 0),
        record(4, 43, "ROLLBACK", 0, 0),
    ];
    rows[1]["response"] =
        json!({"status":"error","error_code":1038,"error_message":"Out of sort memory"});
    rows[2]["server_status_before"] = Value::Null;
    let prepared = plan(&rows);
    assert!(prepared.steps.is_empty());
    assert_eq!(
        prepared.driver_prelude[&2],
        DriverPrelude::MysqlReadOnlyTransactionEnd
    );
    assert_eq!(
        prepared.driver_prelude[&3],
        DriverPrelude::MysqlPostTransactionIdleRollback
    );
    rows[2]["sql"] = json!("COMMIT");
    assert!(!plan(&rows).steps.is_empty());
}

#[test]
fn missing_table_in_read_only_cte_preserves_error_and_closes_the_pool_span() {
    let mut rows = [
        record(1, 40, READ, 0, 1),
        record(
            2,
            41,
            "WITH c AS (SELECT id FROM items) SELECT id FROM c",
            1,
            1,
        ),
        record(3, 42, "ROLLBACK", 1, 0),
        record(4, 43, "ROLLBACK", 0, 0),
    ];
    rows[1]["response"] =
        json!({"status":"error","error_code":1146,"error_message":"missing table"});
    rows[2]["server_status_before"] = Value::Null;
    let prepared = plan(&rows);
    assert!(prepared.steps.is_empty(), "{:?}", prepared.steps);
    assert_eq!(
        prepared.driver_prelude,
        [
            (2, DriverPrelude::MysqlReadOnlyTransactionEnd),
            (3, DriverPrelude::MysqlPostTransactionIdleRollback),
        ]
        .into()
    );
    for (index, field, value) in [
        (
            1,
            "sql",
            json!("WITH c AS (SELECT id FROM items) SELECT id FROM c FOR UPDATE"),
        ),
        (
            1,
            "sql",
            json!("WITH c AS (SELECT id FROM items) DELETE FROM items"),
        ),
        (2, "query_sequence", json!(45)),
        (2, "sql", json!("COMMIT")),
        (0, "sql", json!(WRITE)),
    ] {
        let mut invalid = rows.clone();
        invalid[index][field] = value;
        assert!(plan(&invalid).driver_prelude.is_empty(), "{field}");
    }
}

#[test]
fn timed_out_read_requires_a_contiguous_ordinary_span_and_rollback() {
    let mut rows = [
        record(1, 40, READ, 0, 1),
        record(2, 41, READ, 1, 1),
        record(3, 42, READ, 1, 1),
        record(4, 43, "ROLLBACK", 1, 0),
        record(5, 44, "ROLLBACK", 0, 0),
    ];
    rows[2]["response"] = json!({"status":"error","error_code":3024,"error_message":"timeout"});
    rows[3]["server_status_before"] = Value::Null;
    let prepared = plan(&rows);
    assert!(prepared.steps.is_empty(), "{:?}", prepared.steps);
    assert_eq!(
        prepared.driver_prelude,
        [
            (3, DriverPrelude::MysqlReadOnlyTransactionEnd),
            (4, DriverPrelude::MysqlPostTransactionIdleRollback)
        ]
        .into()
    );
    let mut facts = Box::new(
        crate::native::source_scope::ScopeFacts::reprove_transactions(std::sync::Arc::new(
            TransactionReproofAnchors {
                unverified: [3, 4].into(),
                ..Default::default()
            },
        )),
    );
    for row in &rows {
        facts.observe(row).unwrap();
    }
    let decisions = facts.finish().unwrap();
    assert_eq!(decisions.len(), 5);
    assert!(decisions.iter().any(|d| d.sequence == 5
        && d.driver_prelude == Some(DriverPrelude::MysqlPostTransactionIdleRollback)));
    assert!(decisions.iter().all(|d| d.step.is_none()));
    for (i, key, value) in [
        (2, "sql", json!("SELECT id FROM items FOR UPDATE")),
        (1, "sql", json!(WRITE)),
        (3, "sql", json!("COMMIT")),
        (3, "query_sequence", json!(44)),
        (1, "capture_complete", json!(false)),
    ] {
        let mut invalid = rows.clone();
        invalid[i][key] = value;
        assert!(plan(&invalid).driver_prelude.is_empty(), "{key}");
    }
}

#[test]
fn reproof_keeps_an_already_sealed_transaction_and_excludes_its_idle_cleanup() {
    let rows = [
        record(1, 40, "SELECT id FROM items WHERE id=7 FOR UPDATE", 0, 1),
        record(2, 41, READ, 1, 0x801),
        record(3, 42, "COMMIT", 0x801, 0),
        record(4, 43, "ROLLBACK", 0, 0),
    ];
    let decisions = |records: &[Value], start| {
        let mut facts = Box::new(
            crate::native::source_scope::ScopeFacts::reprove_transactions(std::sync::Arc::new(
                TransactionReproofAnchors {
                    transaction_starts: [start].into(),
                    ..Default::default()
                },
            )),
        );
        for row in records {
            facts.observe(row).unwrap();
        }
        facts.finish().unwrap()
    };
    let proved = decisions(&rows, 1);
    assert_eq!(proved.len(), 1);
    assert_eq!(proved[0].sequence, 4);
    assert_eq!(
        proved[0].driver_prelude,
        Some(DriverPrelude::MysqlPostTransactionIdleRollback)
    );
    let mut slow = rows.clone();
    slow[2]["response"]["server_status"] = json!(0x800);
    slow[3]["server_status_before"] = json!(0x800);
    let recovered = decisions(&slow, 1);
    assert_eq!(recovered.len(), 1);
    assert_eq!(recovered[0].driver_prelude, proved[0].driver_prelude);
    assert_eq!(
        plan(&slow).driver_prelude[&3],
        DriverPrelude::MysqlPostTransactionIdleRollback
    );
    slow[3]["server_status_before"] = json!(0);
    assert!(decisions(&slow, 1).is_empty());
    slow[3]["server_status_before"] = json!(0x801);
    assert!(decisions(&slow, 1).is_empty());
    assert!(decisions(&rows, 2).is_empty());
    let mut incomplete = rows.clone();
    incomplete[1]["capture_complete"] = json!(false);
    assert!(decisions(&incomplete, 1).is_empty());
    let mut gap = rows;
    gap[3]["query_sequence"] = json!(44);
    assert!(decisions(&gap, 1).is_empty());
}

#[test]
fn two_prefix_reads_are_independent_but_a_read_after_two_writes_is_not() {
    for end in ["COMMIT", "ROLLBACK"] {
        let rows = [
            record(10, 1, "BEGIN", 2, 3),
            record(20, 2, READ, 3, 3),
            record(30, 3, "SELECT id FROM items WHERE id=8", 3, 3),
            record(40, 4, WRITE, 3, 3),
            record(50, 5, "UPDATE items SET seen=1 WHERE id=8", 3, 3),
            record(60, 6, "SELECT seen FROM items WHERE id=7", 3, 3),
            record(70, 7, end, 3, 2),
        ];
        let prepared = plan(&rows);
        assert_eq!(
            prepared.driver_prelude,
            [(0, DriverPrelude::MysqlTransactionBegin)].into()
        );
        assert_eq!(prepared.steps.len(), 4);
        assert_eq!(prepared.steps[&3], ReplaySessionStep::Start);
        for index in 4..=6 {
            assert_eq!(
                prepared.steps[&index],
                ReplaySessionStep::Continue {
                    after: ProtocolRef::connection("mysql", Uuid::nil(), index as u64),
                    end: index == 6,
                }
            );
        }
    }
}

#[test]
fn implicit_reads_before_savepoint_keep_the_complete_write_tail() {
    let mut rows = [
        record(10, 1, READ, 0, 1),
        record(11, 2, READ, 1, 1),
        record(12, 3, "SAVEPOINT s", 1, 1),
        record(13, 4, WRITE, 1, 1),
        record(14, 5, "RELEASE SAVEPOINT s", 1, 1),
        record(15, 6, "SELECT id FROM t FOR UPDATE", 1, 1),
        record(16, 7, "COMMIT", 1, 0),
    ];
    let p = plan(&rows);
    assert!(!p.steps.contains_key(&0) && !p.steps.contains_key(&1));
    assert_eq!(p.steps[&2], ReplaySessionStep::Start);
    for i in 3..=6 {
        assert!(matches!(p.steps[&i], ReplaySessionStep::Continue{end,..} if end == (i==6)));
    }
    rows[1]["sql"] = json!("SELECT id FROM t FOR UPDATE");
    let locked = plan(&rows);
    assert!(!locked.steps.contains_key(&0));
    assert_eq!(locked.steps[&1], ReplaySessionStep::Start);
    rows[1] = record(11, 2, WRITE, 1, 1);
    let p = plan(&rows);
    assert!(!p.steps.contains_key(&0));
    assert_eq!(p.steps[&1], ReplaySessionStep::Start);
    for i in 2..=6 {
        assert!(matches!(p.steps[&i], ReplaySessionStep::Continue{end,..} if end == (i==6)));
    }
}

#[test]
fn schema_inspection_does_not_pin_preceding_reads_to_the_write_connection() {
    let mut rows = [
        record(10, 1, READ, 0, 1),
        record(20, 2, READ, 1, 1),
        record(30, 3, WRITE, 1, 1),
        record(40, 4, READ, 1, 1),
        record(50, 5, "COMMIT", 1, 0),
    ];
    rows[1]["sql"] = json!("SHOW CREATE TABLE `items`");
    let prepared = plan(&rows);
    assert!(!prepared.steps.contains_key(&0));
    assert!(!prepared.steps.contains_key(&1));
    assert_eq!(prepared.steps[&2], ReplaySessionStep::Start);
    assert!(matches!(
        prepared.steps[&3],
        ReplaySessionStep::Continue { end: false, .. }
    ));
    assert!(matches!(
        prepared.steps[&4],
        ReplaySessionStep::Continue { end: true, .. }
    ));
    let mut facts = Box::new(
        crate::native::source_scope::ScopeFacts::reprove_transactions(std::sync::Arc::new(
            TransactionReproofAnchors {
                transaction_starts: [10].into(),
                ..Default::default()
            },
        )),
    );
    for row in &rows {
        facts.observe(row).unwrap();
    }
    let recovered = facts.finish().unwrap();
    for seq in [10, 20] {
        assert!(
            recovered
                .iter()
                .any(|d| d.sequence == seq && d.step.is_none() && d.driver_prelude.is_none())
        );
    }
    assert!(
        recovered
            .iter()
            .any(|d| d.sequence == 30 && d.step == Some(ReplaySessionStep::Start))
    );
    rows[1]["sql"] = json!("SHOW CREATE VIEW items");
    assert!(plan(&rows).steps.contains_key(&0));
}

#[test]
fn lock_before_write_and_savepoint_binds_the_entire_tail() {
    let rows = [
        record(10, 1, READ, 0, 1),
        record(11, 2, "SELECT id FROM t LIMIT 1 FOR UPDATE", 1, 1),
        record(12, 3, READ, 1, 1),
        record(13, 4, WRITE, 1, 1),
        record(14, 5, "SAVEPOINT s", 1, 1),
        record(15, 6, WRITE, 1, 1),
        record(16, 7, "RELEASE SAVEPOINT s", 1, 1),
        record(17, 8, "COMMIT", 1, 0),
    ];
    let p = plan(&rows);
    assert!(!p.steps.contains_key(&0));
    assert_eq!(p.steps[&1], ReplaySessionStep::Start);
    for i in 2..=7 {
        assert!(matches!(p.steps[&i],ReplaySessionStep::Continue{end,..} if end==(i==7)));
    }
}

#[test]
fn mixed_row_locks_keep_the_entire_write_tail_on_fresh_and_sealed_sessions() {
    let mut rows = [
        record(10, 1, READ, 0, 1),
        record(20, 2, "SELECT id FROM items WHERE id=7 FOR UPDATE", 1, 1),
        record(
            30,
            3,
            "SELECT id FROM owners WHERE id=8 LIMIT 1 LOCK IN SHARE MODE",
            1,
            1,
        ),
        record(40, 4, WRITE, 1, 1),
        record(50, 5, "COMMIT", 1, 0),
    ];
    let prepared = plan(&rows);
    assert!(!prepared.steps.contains_key(&0));
    assert_eq!(prepared.steps[&1], ReplaySessionStep::Start);
    for index in 2..=4 {
        assert_eq!(
            prepared.steps[&index],
            ReplaySessionStep::Continue {
                after: ProtocolRef::connection("mysql", Uuid::nil(), index as u64),
                end: index == 4,
            }
        );
    }
    let recover = |rows: &[Value]| {
        let mut facts = Box::new(
            crate::native::source_scope::ScopeFacts::reprove_transactions(std::sync::Arc::new(
                TransactionReproofAnchors {
                    sealed: [10, 20, 30, 40, 50].into(),
                    transaction_starts: [10].into(),
                    ..Default::default()
                },
            )),
        );
        for row in rows {
            facts.observe(row).unwrap();
        }
        facts.finish().unwrap()
    };
    let recovered = recover(&rows);
    for (index, sequence) in [10, 20, 30, 40, 50].into_iter().enumerate() {
        let decision = recovered.iter().find(|d| d.sequence == sequence).unwrap();
        assert_eq!(decision.step.as_ref(), prepared.steps.get(&index));
        assert!(decision.driver_prelude.is_none());
    }
    // A write followed by a lock has the same connection boundary.
    rows[1] = record(20, 2, WRITE, 1, 1);
    assert_eq!(plan(&rows).steps, prepared.steps);
    assert_eq!(
        recover(&rows).iter().map(|d| &d.step).collect::<Vec<_>>(),
        recovered.iter().map(|d| &d.step).collect::<Vec<_>>()
    );
    rows[2]["capture_complete"] = json!(false);
    assert_eq!(plan(&rows).steps[&0], ReplaySessionStep::Start);
    assert!(recover(&rows).is_empty());
}

#[test]
fn nowait_conflict_preserves_the_first_lock_and_real_rollback() {
    let mut rows = [
        record(1, 40, READ, 0, 1),
        record(2, 41, "SELECT id FROM items WHERE id=7 FOR UPDATE", 1, 1),
        record(
            3,
            42,
            "SELECT id FROM projects LIMIT 1 FOR SHARE NOWAIT",
            1,
            1,
        ),
        record(4, 43, "ROLLBACK", 1, 0),
        record(5, 44, "ROLLBACK", 0, 0),
    ];
    rows[2]["response"] = json!({"status":"error","error_code":3572,"error_message":"busy"});
    rows[3]["server_status_before"] = Value::Null;
    let prepared = plan(&rows);
    assert!(!prepared.steps.contains_key(&0));
    assert_eq!(prepared.steps[&1], ReplaySessionStep::Start);
    for i in [2, 3] {
        assert_eq!(
            prepared.steps[&i],
            ReplaySessionStep::Continue {
                after: ProtocolRef::connection("mysql", Uuid::nil(), 39 + i as u64),
                end: i == 3,
            }
        );
    }
    assert_eq!(
        prepared.driver_prelude[&4],
        DriverPrelude::MysqlPostTransactionIdleRollback
    );
    let mut facts = Box::new(
        crate::native::source_scope::ScopeFacts::reprove_transactions(std::sync::Arc::new(
            TransactionReproofAnchors {
                unverified: [2, 3, 4].into(),
                ..Default::default()
            },
        )),
    );
    for row in &rows {
        facts.observe(row).unwrap();
    }
    let decisions = facts.finish().unwrap();
    assert!(
        decisions
            .iter()
            .any(|d| d.sequence == 2 && d.step == Some(ReplaySessionStep::Start))
    );
    for (i, key, value) in [
        (2, "sql", json!(READ)),
        (3, "sql", json!("COMMIT")),
        (3, "query_sequence", json!(47)),
    ] {
        let mut invalid = rows.clone();
        invalid[i][key] = value;
        assert_eq!(plan(&invalid).steps[&1], ReplaySessionStep::Unverified);
    }
}

#[test]
fn failed_write_keeps_the_write_tail_and_rollback_after_ordinary_reads() {
    let mut rows = [
        record(10, 1, READ, 0, 1),
        record(20, 2, WRITE, 1, 1),
        record(30, 3, READ, 1, 1),
        record(40, 4, WRITE, 1, 1),
        record(50, 5, "ROLLBACK", 1, 0),
    ];
    rows[3]["response"] = json!({"status":"error","error_code":1205,"error_message":"timeout"});
    rows[4]["server_status_before"] = Value::Null;
    let prepared = plan(&rows);
    assert!(!prepared.steps.contains_key(&0));
    assert_eq!(prepared.steps[&1], ReplaySessionStep::Start);
    for i in 2..5 {
        assert_eq!(
            prepared.steps[&i],
            ReplaySessionStep::Continue {
                after: ProtocolRef::connection("mysql", Uuid::nil(), i as u64),
                end: i == 4
            }
        );
    }
    let mut facts = Box::new(
        crate::native::source_scope::ScopeFacts::reprove_transactions(std::sync::Arc::new(
            TransactionReproofAnchors {
                sealed: [10, 20, 30, 40, 50].into(),
                transaction_starts: [10].into(),
                ..Default::default()
            },
        )),
    );
    for row in &rows {
        facts.observe(row).unwrap();
    }
    let decisions = facts.finish().unwrap();
    assert_eq!(
        decisions.iter().find(|d| d.sequence == 10).unwrap().step,
        None
    );
    assert_eq!(
        decisions.iter().find(|d| d.sequence == 20).unwrap().step,
        Some(ReplaySessionStep::Start)
    );
    rows[0]["sql"] = json!("SELECT id FROM items FOR UPDATE");
    assert_eq!(plan(&rows).steps[&0], ReplaySessionStep::Start);
}

#[test]
fn sealed_write_after_independent_reads_preserves_only_the_idle_cleanup_exclusion() {
    let rows = [
        record(1, 40, READ, 0, 1),
        record(2, 41, READ, 1, 1),
        record(3, 42, WRITE, 1, 1),
        record(4, 43, "COMMIT", 1, 0x800),
        record(5, 44, "ROLLBACK", 0x800, 0),
    ];
    let mut facts = Box::new(
        crate::native::source_scope::ScopeFacts::reprove_transactions(std::sync::Arc::new(
            TransactionReproofAnchors {
                sealed: [3, 4].into(),
                transaction_starts: [3].into(),
                ..Default::default()
            },
        )),
    );
    for row in &rows {
        facts.observe(row).unwrap();
    }
    let recovered = facts.finish().unwrap();
    assert_eq!(recovered.len(), 1);
    assert_eq!(recovered[0].sequence, 5);
    assert_eq!(
        recovered[0].driver_prelude,
        Some(DriverPrelude::MysqlPostTransactionIdleRollback)
    );
}
