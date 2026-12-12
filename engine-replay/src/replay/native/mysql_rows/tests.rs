use super::*;
use serde_json::json;
use traffic_protocol::connection::NativeProtocol;
use traffic_protocol_mysql::native::Native;

#[test]
fn worker_limit_uses_half_the_available_cpus_with_a_serial_fallback() {
    for (cpus, expected) in [(1, 1), (2, 2), (3, 2), (4, 2), (7, 3), (32, 16)] {
        assert_eq!(worker_count(cpus), expected);
    }
}

fn batches() -> Result<Vec<RowBatch>> {
    let exchange = Native.recorded_exchange(&json!({
        "event_type":"mysql_exchange","connection_id":Uuid::nil(),"query_sequence":1,
        "target_host":"db.test","target_port":3306,"database":"app","username":"user",
        "command":"COM_QUERY","sql":"SELECT id FROM notes",
        "response":{"status":"resultset","columns":[
            {"name":"id","database":"app","table":"notes","column":"id","family":"string","sql_type":"VARCHAR"}
        ],"rows":[[{"kind":"string","value":"1"}],[{"kind":"string","value":"2"}]]}
    }))?.unwrap();
    Ok(RowBatch::split(exchange.response.as_ref(), 2).unwrap())
}

#[test]
fn conflicting_ids_in_different_batches_fail_before_output() -> Result<()> {
    let mut results = Vec::new();
    for (i, batch) in batches()?.into_iter().enumerate() {
        let projection = batch.project_delivery()?;
        let values = projection
            .values
            .iter()
            .map(|(k, v)| (k.clone(), v.bytes.clone()))
            .collect();
        let mut delivery = Comparison::default();
        delivery
            .identities
            .observe(&json!("first"), &json!(format!("target-{i}")))
            .unwrap();
        results.push(Ok((
            batch.rows(),
            Ok(BatchResult {
                edits: batch.edits(&projection, &values)?,
                source: Comparison::default(),
                delivery,
            }),
        )));
    }
    let error = merge_batches(results)
        .err()
        .expect("must reject a split ID mapping");
    assert!(error.to_string().contains("conflict at rows 1..2"));
    Ok(())
}

#[test]
fn first_recorded_error_wins() {
    let results = vec![
        Ok((0..1, Err(anyhow!("first failure")))),
        Ok((1..2, Err(anyhow!("second failure")))),
    ];
    let error = merge_batches(results).err().unwrap();
    assert_eq!(error.root_cause().to_string(), "first failure");
    assert!(error.to_string().contains("0..1"));
}
