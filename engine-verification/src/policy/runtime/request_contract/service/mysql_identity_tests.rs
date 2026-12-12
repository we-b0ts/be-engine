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
