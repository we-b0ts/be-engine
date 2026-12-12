use std::collections::{BTreeMap, BTreeSet};

use bytes::Bytes;
use serde_json::json;
use traffic_contract::{compare::AnchorClocks, time::ClockPair};
use traffic_policy_value::{PreparedMessage, StoredValue};
use traffic_protocol::connection::NativeProtocol;
use traffic_protocol_mysql::native::{Native, response_field_bindings};

#[test]
fn declared_mysql_deadline_keeps_its_remaining_time_on_the_target_clock() -> anyhow::Result<()> {
    let policy = crate::policy::parse_and_compile_policy(
        "format: traffic-policy/v3\nmysql:\n  tables:\n    leases:\n      pattern: leases\n      fields:\n        expires_at: {kind: time, formats: [sql_datetime]}\n",
    )?;
    let mysql = policy.mysql.unwrap();
    let exchange = Native
        .recorded_exchange(&json!({
            "event_type":"mysql_exchange", "connection_id":uuid::Uuid::nil(), "query_sequence":1,
            "target_host":"db.test", "target_port":3306, "database":"app", "username":"user",
            "command":"COM_QUERY", "sql":"SELECT expires_at, created_at FROM leases WHERE id=1",
            "response":{
                "status":"resultset",
                "columns":[
                    {"name":"expiry_alias","database":"app","table":"leases","column":"expires_at","family":"datetime","sql_type":"DATETIME"},
                    {"name":"created_at","database":"app","table":"leases","column":"created_at","family":"datetime","sql_type":"DATETIME"}
                ],
                "rows":[[{"kind":"string","value":"2026-12-03 07:38:16.224438"},
                    {"kind":"string","value":"2026-12-03 07:33:16.224438"}]]
            }
        }))?
        .unwrap();
    let clocks = AnchorClocks {
        dependency: ClockPair {
            source: Some("2026-12-03T07:34:16.526779Z".parse()?),
            target: Some("2026-12-03T19:37:46.526779Z".parse()?),
        },
        ..Default::default()
    };
    let metadata = &crate::value_contract::json::PolicyMetadata;
    let response = exchange.response.as_ref();
    let bindings =
        response_field_bindings(response, clocks.dependency.source, metadata, |origin| {
            mysql.field(&origin.table, &origin.column)
        })?;
    assert_eq!(bindings.len(), 1);
    let rebases = bindings
        .iter()
        .map(|binding| binding.rule.id.clone())
        .collect();
    let prepared = PreparedMessage::compile(response, &bindings, traffic_extensions::codecs())?
        .with_response_time_rebases(rebases);
    let render = |readback| {
        prepared.render_delivery_with_storage(
            clocks,
            metadata,
            &BTreeSet::new(),
            readback,
            |_| Ok(Vec::new()),
            |_, _| Ok(()),
        )
    };
    let empty = BTreeMap::new();
    let declared = render(&empty)?;
    assert_eq!(declared.values["/rows/0/0"], "2026-12-03 19:41:46.224438");
    assert_eq!(declared.values["/rows/0/1"], "2026-12-03 07:33:16.224438");
    let encoded: serde_json::Value = serde_json::from_slice(&response.encode(&declared.values)?)?;
    assert_eq!(
        encoded["response"]["rows"][0][0]["value"],
        "2026-12-03 19:41:46.224438"
    );
    let written = Bytes::from_static(b"2026-12-03 19:40:00.000001");
    let readback = BTreeMap::from([(
        "/rows/0/0".to_owned(),
        StoredValue::from_write(0, written.clone()),
    )]);
    assert_eq!(render(&readback)?.values["/rows/0/0"], written);
    Ok(())
}
