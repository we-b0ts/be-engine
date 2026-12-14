//! A SQL position can prove equality, but only a declared ID can be delivered
//! at a different position in a later result set.
use super::{RequestContracts, ValueRuleHost};
use anyhow::Result;
use serde_json::json;
use std::sync::Arc;
use traffic_contract::compare::{AnchorClocks, Comparison};
use traffic_policy_value::PreparedMessage;
use traffic_protocol::connection::NativeProtocol;
use traffic_protocol_mysql::{message::RequestMessage, native::Native};

fn owner() -> Result<RequestContracts> {
    let policy = crate::policy::parse_and_compile_policy(
        r#"
format: traffic-policy/v3
mysql:
  tables:
    notes:
      pattern: notes
      fields:
        id: {kind: identity, formats: [decimal]}
"#,
    )?;
    let mut owner = RequestContracts::default();
    owner.configure_compiled(Some(Arc::new(policy)))?;
    owner.configure_session_identities("session", 128)?;
    Ok(owner)
}

fn query(sql: &str) -> RequestMessage {
    RequestMessage {
        observation: None,
        command: "COM_QUERY".into(),
        sql: Some(sql.into()),
        params: None,
        database: Some("app".into()),
        username: None,
    }
}

fn compare(
    owner: &RequestContracts,
    source: &RequestMessage,
    target: &RequestMessage,
) -> Result<Comparison> {
    let clocks = AnchorClocks::default();
    let prepared = crate::value_extensions::prepare_message_with_policy(
        source,
        &owner.additional_request_bindings(source)?,
        owner.native_request_document_policy("mysql", Some(source), clocks),
    )?;
    prepared.compare(target, clocks, owner.metadata())
}

fn commit(owner: &RequestContracts, result: Comparison) -> Result<()> {
    let decision =
        owner.preview_inferred_request_identities("session", &result.identity_pairs())?;
    owner.commit_comparison(result, decision)
}

#[test]
fn physical_ids_round_trip_across_insert_aliased_rows_and_update() -> Result<()> {
    let owner = owner()?;
    let insert = |a: &str, b: &str| {
        query(&format!(
            "INSERT INTO notes (body, id) VALUES ('a', '{a}'), ('b', '{b}')"
        ))
    };
    commit(
        &owner,
        compare(&owner, &insert("123", "124"), &insert("456", "457"))?,
    )?;
    let exchange = Native.recorded_exchange(&json!({
        "event_type":"mysql_exchange","connection_id":uuid::Uuid::nil(),"query_sequence":1,
        "target_host":"db.test","target_port":3306,"database":"app","username":"user",
        "command":"COM_QUERY","sql":"SELECT id AS ref_id, body AS id FROM notes",
        "response":{"status":"resultset","columns":[
            {"name":"ref_id","database":"app","table":"notes","column":"id","family":"string","sql_type":"VARCHAR"},
            {"name":"id","database":"app","table":"notes","column":"body","family":"string","sql_type":"VARCHAR"}
        ],"rows":[
            [{"kind":"string","value":"124"},{"kind":"string","value":"123"}],
            [{"kind":"string","value":"123"},{"kind":"string","value":"124"}],
            [{"kind":"string","value":"125"},{"kind":"string","value":"untouched"}],
            [{"kind":"null"},{"kind":"string","value":"123"}]
        ]}
    }))?.unwrap();
    let response = exchange.response.as_ref();
    let bindings = owner.response_field_bindings(response, None)?;
    assert_eq!(bindings.len(), 3);
    let prepared =
        PreparedMessage::compile_delivery(response, &bindings, None, traffic_extensions::codecs())?;
    let rendered = prepared.render_delivery_with_storage(
        Default::default(),
        owner.metadata(),
        &Default::default(),
        &Default::default(),
        |ids| Ok(owner.identity_deliveries("session", ids)?.0),
        |_, _| Ok(()),
    )?;
    assert_eq!(rendered.values["/rows/0/0"], "457");
    assert_eq!(rendered.values["/rows/1/0"], "456");
    assert_eq!(rendered.values["/rows/0/1"], "123");
    assert_eq!(rendered.values["/rows/2/0"], "125");

    let update = |id: &str| {
        query(&format!(
            "UPDATE notes SET body='x' WHERE notes.id = '{id}'"
        ))
    };
    commit(&owner, compare(&owner, &update("123"), &update("456"))?)?;
    for invalid in ["123", "457", "999"] {
        let result = compare(&owner, &update("123"), &update(invalid))?;
        assert!(commit(&owner, result).is_err());
    }
    assert!(
        !compare(
            &owner,
            &update("123"),
            &query("DELETE FROM notes WHERE notes.id='456'")
        )?
        .passed()
    );
    Ok(())
}

#[test]
fn parameters_and_literals_share_ids_only_for_resolved_columns() -> Result<()> {
    let owner = owner()?;
    let statement = |id: &str| -> Result<RequestMessage> {
        let mut request = query("INSERT INTO notes (body, id) VALUES (?, ?)");
        request.command = "COM_STMT_EXECUTE".into();
        request.params = Some(serde_json::from_value(json!([
            {"kind":"string","value":"123"},{"kind":"string","value":id}
        ]))?);
        Ok(request)
    };
    commit(
        &owner,
        compare(&owner, &statement("123")?, &statement("456")?)?,
    )?;
    let lookup = |id: &str| query(&format!("SELECT body FROM notes WHERE id = '{id}'"));
    commit(&owner, compare(&owner, &lookup("123"), &lookup("456"))?)?;
    assert!(commit(&owner, compare(&owner, &lookup("123"), &lookup("789"))?).is_err());
    for sql in [
        "SELECT * FROM notes JOIN tags ON notes.id=tags.id WHERE id='123'",
        "SELECT * FROM notes WHERE body='123'",
        "SELECT * FROM notes WHERE id=concat('1','23')",
        "SELECT * FROM tags WHERE id='123'",
    ] {
        assert!(
            owner.additional_request_bindings(&query(sql))?.is_empty(),
            "{sql}"
        );
    }
    Ok(())
}

#[tokio::test]
async fn parallel_mysql_rows_match_serial_bytes_and_session_id_evidence() -> Result<()> {
    use traffic_engine_replay::{
        protocols::default_providers,
        replay::{ReplaySource, native::Inventory},
        request_headers::SourceSecrets,
    };
    let mut inventory = Inventory::new(default_providers());
    inventory.prepare_event_session();
    let owner = Arc::new(owner()?);
    let insert = |id| query(&format!("INSERT INTO notes (body,id) VALUES ('a','{id}')"));
    commit(&owner, compare(&owner, &insert("123"), &insert("456"))?)?;
    inventory.configure_streaming_contracts(owner)?;
    let rows = (0..71)
        .map(|i| json!([{"kind":"string","value":"123"},{"kind":"integer","value":i}]))
        .collect::<Vec<_>>();
    let record = json!({
        "event_type":"mysql_exchange","connection_id":uuid::Uuid::nil(),"query_sequence":1,
        "target_host":"db.test","target_port":3306,"database":"app","username":"user",
        "command":"COM_QUERY","sql":"SELECT id, number FROM notes",
        "response":{"status":"resultset","columns":[
            {"name":"id","database":"app","table":"notes","column":"id","family":"string","sql_type":"VARCHAR"},
            {"name":"number","database":"app","table":"notes","column":"number","family":"integer","sql_type":"INT"}
        ],"rows":rows}
    });
    inventory.register(
        &record,
        ReplaySource::Startup,
        None,
        0,
        &mut Default::default(),
        &SourceSecrets::new(std::path::Path::new(".")),
    )?;
    let exchange = &inventory.core.exchanges[0].native;
    let storage = inventory.prepare_storage_delivery(0, exchange.request().unwrap());
    let loaded = Some(exchange.response.as_ref());
    let now = chrono::Utc::now();
    let mut serial = inventory.render_response(0, now, loaded, &storage)?;
    let (mut parallel, packet) = inventory
        .render_ready_response(0, now, None, loaded, &storage)
        .await?;
    assert!(!packet);
    let actual = parallel.output.next()?.unwrap().bytes;
    assert_eq!(serial.output.next()?.unwrap().bytes, actual);
    let response: serde_json::Value = serde_json::from_slice(&actual)?;
    assert_eq!(response["response"]["rows"][70][0]["value"], "456");
    assert_eq!(response["response"]["rows"][70][1]["value"], 70);
    assert_eq!(serial.comparison.evaluated, parallel.comparison.evaluated);
    assert_eq!(parallel.comparison.evaluated.len(), 71);
    assert_eq!(
        serial.comparison.identity_pairs(),
        parallel.comparison.identity_pairs()
    );
    Ok(())
}

#[test]
fn declared_integral_ids_survive_trailing_zeros() -> Result<()> {
    let owner = owner()?;
    let read = |id: &str| query(&format!("SELECT notes.id FROM notes WHERE notes.id = {id}"));
    for (a, b) in [
        ("1234567890123456790", "2234567890123456789"),
        ("3234567890123456700", "423456789012345678"),
        ("5234567890123456789", "6234567890123456780"),
    ] {
        commit(&owner, compare(&owner, &read(a), &read(b))?)?;
        assert!(
            commit(
                &owner,
                compare(&owner, &read(a), &read("999999999999999999"))?
            )
            .is_err()
        );
    }
    Ok(())
}

#[test]
fn committed_json_id_authorizes_mysql_and_http_references() -> Result<()> {
    let mut policy = crate::policy::parse_and_compile_policy(
        r#"
format: traffic-policy/v3
json:
  fields:
    /ref: {kind: identity, formats: [uuid]}
"#,
    )?;
    policy
        .global_json
        .as_mut()
        .unwrap()
        .enable_positional_identities();
    let mut owner = RequestContracts::default();
    owner.configure_compiled(Some(Arc::new(policy)))?;
    owner.configure_session_identities("session", 128)?;
    let a = "0b7b82a1-f402-45c1-9530-889ea5fa523e";
    let b = "0b7b82a1-f402-45c1-9530-889ea5fa523f";
    let create = |id: &str| {
        query(&format!(
            "INSERT INTO notes (body) VALUES ('{{\"ref\":\"{id}\"}}')"
        ))
    };
    let update = |prefix: &str, id: &str| {
        query(&format!(
            r#"UPDATE notes SET url='https://example.test/{prefix}/{id}',body='{{"link":"/posts/{id}","entries":{{"event:{id}":true,"stable":true}}}}'"#
        ))
    };
    let before = update("posts", a);
    let after = update("posts", b);
    assert!(!compare(&owner, &before, &after)?.passed());
    let references = |keys: Vec<&str>| {
        let parameters = std::collections::BTreeMap::from([(
            "keys".into(),
            traffic_value::Value::Array(
                keys.into_iter()
                    .map(|s| traffic_value::Value::String(s.into()))
                    .collect(),
            ),
        )]);
        let reply = owner.control(None, "session_uuid_references", &parameters)?;
        assert_eq!(
            super::RequestRuleRuntime::control(
                &owner,
                None,
                "session_uuid_references",
                &parameters
            )?,
            reply
        );
        Ok::<_, anyhow::Error>(reply)
    };
    assert!(owner.control_is_read_only("session_uuid_references"));
    assert!(references(vec!["not-a-uuid"]).is_err());
    assert!(references(vec![a; 97]).is_err());
    assert_eq!(references(vec![a])?.unwrap()["targets"], json!([null]));
    let result = compare(&owner, &create(a), &create(b))?;
    assert!(result.passed(), "{:?}", result.differences);
    assert_eq!(references(vec![a])?.unwrap()["targets"], json!([null]));
    commit(&owner, result)?;
    assert_eq!(
        references(vec![a, b, a])?.unwrap()["targets"],
        json!([b, null, b])
    );
    let result = compare(&owner, &before, &after)?;
    assert!(result.passed(), "{:?}", result.differences);
    assert!(!compare(&owner, &before, &update("other", b))?.passed());
    assert!(!compare(&owner, &before, &before)?.passed());

    let post = |prefix: &str, id: &str| traffic_protocol_http::message::RequestMessage {
        method: "POST".into(),
        uri: "/notify".into(),
        headers: Default::default(),
        observation: None,
        body: format!(
            r#"{{"data":{{"links":{{"secondaryUrl":"https://example.test/{prefix}/{id}"}}}}}}"#
        )
        .into(),
    };
    let clocks = AnchorClocks::default();
    let message = crate::value_extensions::prepare_message_with_policy(
        &post("posts", a),
        &[],
        owner.managed_http_request_document_policy(clocks),
    )?;
    let result = message.compare(&post("posts", b), clocks, owner.metadata())?;
    assert!(result.passed(), "{:?}", result.differences);
    assert!(
        !message
            .compare(&post("other", b), clocks, owner.metadata())?
            .passed()
    );
    assert!(
        !message
            .compare(&post("posts", a), clocks, owner.metadata())?
            .passed()
    );
    Ok(())
}

#[test]
fn repeated_process_cutoff_requires_committed_matching_pair_and_task() -> Result<()> {
    use traffic_contract::time::ClockPair;
    use traffic_model::observation::{RequestObservation, RequestScope};
    let owner = owner()?;
    let task = uuid::Uuid::new_v4();
    let compare = |task_id, seconds, stamp: &str| {
        let mut source =
            query("SELECT id FROM notes WHERE created_at >= '2026-11-25 16:00:00.123456'");
        source.observation = Some(RequestObservation {
            scope: RequestScope::Process,
            task_id,
            operation_id: uuid::Uuid::new_v4(),
        });
        let target = query(&format!(
            "SELECT id FROM notes WHERE created_at >= '{stamp}'"
        ));
        let clocks = AnchorClocks::for_request(
            Default::default(),
            ClockPair {
                source: Some(format!("2026-11-26T08:00:{seconds:02}Z").parse().unwrap()),
                target: Some("2026-11-29T08:00:00Z".parse().unwrap()),
            },
            Default::default(),
        );
        let prepared = crate::value_extensions::prepare_message_with_policy(
            &source,
            &[],
            owner.native_request_document_policy("mysql", Some(&source), clocks),
        )?;
        prepared.compare(&target, clocks, owner.metadata())
    };
    let window = |task_id, lower: &str| {
        let mut source = query(
            "SELECT id FROM notes WHERE created_at > '2026-11-22 16:00:00.123456' AND created_at <= '2026-11-25 16:00:00.123456'",
        );
        source.observation = Some(RequestObservation {
            scope: RequestScope::Process,
            task_id,
            operation_id: uuid::Uuid::new_v4(),
        });
        let target = query(&format!(
            "SELECT id FROM notes WHERE created_at > '{lower}' AND created_at <= '2026-11-28 16:00:00.123456'"
        ));
        let clocks = AnchorClocks::for_request(
            Default::default(),
            ClockPair {
                source: Some("2026-11-26T08:00:20Z".parse().unwrap()),
                target: Some("2026-11-29T08:00:00Z".parse().unwrap()),
            },
            Default::default(),
        );
        let prepared = crate::value_extensions::prepare_message_with_policy(
            &source,
            &[],
            owner.native_request_document_policy("mysql", Some(&source), clocks),
        )?;
        prepared.compare(&target, clocks, owner.metadata())
    };
    let lower = "2026-11-25 16:00:00.123456";
    assert!(!window(task, lower)?.passed());
    let stamp = "2026-11-28 16:00:00.123456";
    let first = compare(task, 1, stamp)?;
    assert!(first.passed(), "{:?}", first.differences);
    assert!(!compare(task, 20, stamp)?.passed());
    commit(&owner, first)?;
    let range = window(task, lower)?;
    assert!(range.passed(), "{:?}", range.differences);
    assert!(!window(task, "2026-11-25 16:00:00.123457")?.passed());
    assert!(!window(uuid::Uuid::new_v4(), lower)?.passed());
    assert!(compare(task, 20, stamp)?.passed());
    assert!(!compare(uuid::Uuid::new_v4(), 20, stamp)?.passed());
    assert!(!compare(task, 20, "2026-11-28 16:00:00.123457")?.passed());
    Ok(())
}
