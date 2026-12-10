use super::*;

#[test]
fn concurrent_reads_require_an_ordinary_select_on_named_tables() {
    let ordinary = [
        "SELECT m.id AS mid FROM memberships m WHERE m.type IN ('a', 'b') AND m.id = 18",
        "SELECT * FROM a JOIN b ON a.id=b.id WHERE a.x BETWEEN 1 AND 4 ORDER BY b.id",
        "SELECT id FROM loop_items WHERE CAST(CASE JSON_EXTRACT(metadata, '$.item') WHEN 'null' THEN NULL ELSE JSON_UNQUOTE(JSON_EXTRACT(metadata, '$.item')) END AS SIGNED INTEGER) = 18",
    ];
    let stateful = [
        "SELECT id FROM t FOR UPDATE",
        "SELECT id FROM t LOCK IN SHARE MODE",
        "SELECT SQL_CALC_FOUND_ROWS id FROM t",
        "SELECT @@session.time_zone FROM t",
        "SELECT id INTO @result FROM t",
        "SELECT @a := id FROM t",
        "SELECT change_state(id) FROM t",
        "SELECT id FROM t WHERE app.unknown(id)",
        "SELECT app.JSON_EXTRACT(metadata, '$.item') FROM t",
        "SELECT JSON_UNQUOTE(change_state(id)) FROM t",
        "SELECT id FROM t ORDER BY GET_LOCK('test', 1)",
        "SELECT id FROM t; UPDATE t SET id = 3",
        "UPDATE t SET id = 3",
        "SELECT FOUND_ROWS()",
    ];
    for (sql, eligible) in ordinary
        .into_iter()
        .map(|sql| (sql, true))
        .chain(stateful.into_iter().map(|sql| (sql, false)))
    {
        let mut request = RequestMessage {
            observation: None,
            command: "COM_QUERY".into(),
            sql: Some(sql.into()),
            params: None,
            database: None,
            username: None,
        };
        assert_eq!(request.replay_is_concurrent_read(), eligible, "{sql}");
        request.command = "COM_STMT_PREPARE".into();
        assert!(!request.replay_is_concurrent_read());
    }
}

#[test]
fn equivalent_read_results_require_all_rows_metadata_and_one_unchanged_session_mode() {
    let mut left = event();
    left["server_status_before"] = json!(1);
    left["response"]["server_status"] = json!(1);
    let fetch = |event: &Value| Native.recorded_exchange(event).unwrap().unwrap().response;
    let original = fetch(&left);
    assert!(original.replay_equivalent_read_result(fetch(&left).as_ref()));

    for (pointer, different) in [
        ("/response/rows/0/0/value", json!(8)),
        ("/response/columns/0/name", json!("different_column")),
        ("/server_status_before", json!(33)),
        ("/response/server_status", json!(33)),
    ] {
        let mut other = left.clone();
        *other.pointer_mut(pointer).unwrap() = different;
        assert!(
            !original.replay_equivalent_read_result(fetch(&other).as_ref()),
            "{pointer}"
        );
    }
    for (before, after) in [(1, 0), (0, 1), (1, 9), (1, 65), (1, 0x4001), (3, 1)] {
        let mut other = left.clone();
        other["server_status_before"] = json!(before);
        other["response"]["server_status"] = json!(after);
        let result = fetch(&other);
        assert!(
            !result.replay_equivalent_read_result(result.as_ref()),
            "{before:#x} -> {after:#x}"
        );
    }
    let mut incomplete = left;
    incomplete["response"]["rows_truncated"] = json!(true);
    assert!(Native.recorded_exchange(&incomplete).is_err());
}
