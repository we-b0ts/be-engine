use super::*;
use crate::message::RequestMessage;
use serde_json::json;

fn request(sql: &str) -> RequestMessage {
    RequestMessage {
        observation: None,
        command: "COM_QUERY".into(),
        sql: Some(sql.into()),
        database: Some("shop".into()),
        params: None,
        username: None,
    }
}

fn ok(status: u16, rows: u64) -> Receipt {
    Receipt {
        ok: true,
        status: Some(status),
        affected: Some(rows),
    }
}

const SELECT: &str = "SELECT description, number, tenant FROM shop.items FOR UPDATE";

fn result(rows: &[(&str, i64, &str)]) -> ResponseMessage {
    let columns = [
        ("description", "string", "VARCHAR"),
        ("number", "integer", "BIGINT"),
        ("tenant", "string", "VARCHAR"),
    ]
    .map(|(name, family, sql_type)| {
        json!({
            "name": format!("alias_{name}"), "database": "shop", "table": "items",
            "column": name, "family": family, "sql_type": sql_type,
        })
    });
    let rows: Vec<_> = rows
        .iter()
        .map(|(description, number, tenant)| {
            json!([
                {"kind": "string", "value": description},
                {"kind": "integer", "value": number},
                {"kind": "string", "value": tenant},
            ])
        })
        .collect();
    let recorded = serde_json::from_value(json!({
        "status": "resultset", "columns": columns, "rows": rows
    }))
    .unwrap();
    ResponseMessage::new(recorded, None).unwrap()
}

fn write(source_value: &str, target_value: &str, key: i64, writer: usize) -> Statement {
    let sql = |value| {
        request(&format!(
            "UPDATE items SET description='{value}' WHERE items.number={key}"
        ))
    };
    prepare(&sql(source_value), &sql(target_value), writer, |_| None)
}

#[test]
fn direct_write_is_visible_on_its_transaction_then_after_commit_to_other_connections() {
    let mut cache = Storage::default();
    let response = result(&[
        ("2025-01-01 01:20:00", 7, "a"),
        ("2025-01-01 01:20:00", 8, "a"),
        ("db-generated", 9, "a"),
    ]);
    cache.finish(
        "writer",
        write("2025-01-01 01:20:00", "2026-02-04 17:30:00", 7, 101),
        ok(1, 1),
    );
    assert!(cache.read("other", SELECT, &response).is_empty());
    let assert_first_row = |values: Vec<ReadValue>| {
        assert_eq!(values.len(), 1);
        assert_eq!(
            (
                &*values[0].location,
                values[0].writer,
                values[0].bytes.as_ref()
            ),
            ("/rows/0/0", 101, b"2026-02-04 17:30:00".as_slice())
        );
    };
    assert_first_row(cache.read("writer", SELECT, &response));
    cache.finish("writer", Statement::Commit, ok(2, 0));
    assert_first_row(cache.read("other", SELECT, &response));
    assert!(
        cache
            .read("other", SELECT, &result(&[("trigger-value", 7, "a")]))
            .is_empty()
    );
    assert!(
        cache
            .read(
                "other",
                SELECT,
                &result(&[
                    ("2025-01-01 01:20:00", 7, "a"),
                    ("2025-01-01 01:20:00", 7, "b")
                ])
            )
            .is_empty()
    );
}

#[test]
fn overwrite_rollback_zero_rows_and_concurrent_commits_keep_the_correct_cell() {
    let mut cache = Storage::default();
    let values = result(&[("s", 1, "a"), ("s", 2, "b")]);
    cache.finish("a", write("s", "A", 1, 1), ok(2, 1));
    cache.finish("a", write("s", "B", 1, 2), ok(1, 1));
    cache.finish("b", write("s", "C", 2, 3), ok(1, 1));
    cache.finish("b", Statement::Commit, ok(2, 0));
    cache.finish("a", Statement::Rollback, ok(2, 0));
    let read = cache.read("c", SELECT, &values);
    assert_eq!(
        read.iter()
            .map(|v| (v.location.as_str(), v.writer))
            .collect::<Vec<_>>(),
        [("/rows/0/0", 1), ("/rows/1/0", 3)]
    );
    cache.finish("a", write("s", "zero", 1, 4), ok(2, 0));
    cache.finish(
        "a",
        write("s", "error", 1, 5),
        Receipt {
            ok: false,
            ..ok(2, 1)
        },
    );
    assert_eq!(cache.read("a", SELECT, &values)[0].writer, 1);
    cache.finish("a", write("s", "s", 1, 6), ok(1, 1));
    assert_eq!(cache.read("a", SELECT, &values).len(), 1);
    assert_eq!(cache.read("b", SELECT, &values).len(), 2);
    cache.finish("a", Statement::Commit, ok(2, 0));
    assert_eq!(cache.read("b", SELECT, &values).len(), 1);
}

#[test]
fn insert_supports_a_declared_composite_key_and_bound_target_values() {
    let mut cache = Storage::default();
    let insert = request("INSERT INTO items(tenant,number,description) VALUES('a',8,'before')");
    let mut actual = request("INSERT INTO items(tenant,number,description) VALUES(?,?,?)");
    actual.params = Some(
        serde_json::from_value(json!([
            {"kind": "string", "value": "a"},
            {"kind": "integer", "value": 8},
            {"kind": "string", "value": "after"},
        ]))
        .unwrap(),
    );
    cache.finish(
        "a",
        prepare(&insert, &actual, 1, |_| {
            Some(vec!["tenant".into(), "number".into()])
        }),
        ok(2, 1),
    );
    let rows = result(&[("before", 8, "a"), ("before", 8, "b")]);
    let read = cache.read("b", SELECT, &rows);
    assert_eq!(read.len(), 1);
    assert_eq!(read[0].bytes, "after");
    let delete = request("DELETE FROM items WHERE tenant = 'a'");
    cache.finish("a", prepare(&delete, &delete, 2, |_| None), ok(1, 3));
    assert!(cache.read("a", SELECT, &rows).is_empty());
    cache.finish("a", Statement::Rollback, ok(2, 0));
    assert_eq!(cache.read("a", SELECT, &rows).len(), 1);
}

#[test]
fn self_join_and_compound_writes_cannot_reuse_an_unrelated_row() {
    let mut cache = Storage::default();
    let rows = result(&[("s", 1, "a")]);
    cache.finish("a", write("s", "changed", 1, 1), ok(2, 1));
    let join =
        "SELECT b.description, a.number, a.tenant FROM items a JOIN items b ON a.tenant=b.tenant";
    assert!(cache.read("a", join, &rows).is_empty());
    let write = request("SELECT 1; DELETE FROM items");
    cache.finish("a", prepare(&write, &write, 2, |_| None), ok(2, 1));
    assert!(cache.read("a", SELECT, &rows).is_empty());
}

#[test]
fn commented_rollback_discards_the_writes_before_a_later_commit() {
    let mut cache = Storage::default();
    let rows = result(&[("s", 1, "a")]);
    cache.finish("a", write("s", "rolled back", 1, 1), ok(1, 1));
    let rollback = request("/* driver */ ROLLBACK");
    cache.finish("a", prepare(&rollback, &rollback, 2, |_| None), ok(0, 0));
    cache.finish("a", Statement::Commit, ok(0, 0));
    assert!(cache.read("b", SELECT, &rows).is_empty());
}
