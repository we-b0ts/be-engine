use super::*;
use chrono::Utc;
use traffic_engine_recording::{
    DependencyExchangeOutcome, MysqlExchangeEvent, MysqlExchangeResponse, RedisExchangeEvent,
    capture_body,
};

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub(super) enum Workload {
    MysqlStrict,
    MysqlJson,
    RedisStrict,
    RedisJson,
}

#[derive(Serialize)]
struct Payload {
    created_at: i64,
    ordinal: usize,
    request_id: Uuid,
}

impl Fixture {
    pub(super) fn event(&self, case: usize, item: usize) -> Result<RecorderEvent> {
        use Workload::*;
        let at = Utc::now();
        let connection_id = Uuid::from_u128(0x50000 + case as u128);
        let sequence = item as u64 + 1;
        let ordinal = case * self.queries + item;
        let payload = || {
            serde_json::to_string(&Payload {
                created_at: at.timestamp(),
                ordinal,
                request_id: Uuid::new_v4(),
            })
        };
        Ok(match self.workload {
            MysqlStrict | MysqlJson => {
                let sql = if matches!(self.workload, MysqlStrict) {
                    format!(
                        "UPDATE benchmark_entries SET value=1 WHERE case_ordinal={case} AND item={item}"
                    )
                } else {
                    format!(
                        "UPDATE benchmark_entries SET payload='{}' WHERE item={ordinal}",
                        payload()?
                    )
                };
                RecorderEvent::MysqlExchange(MysqlExchangeEvent {
                    observation: None,
                    id: Uuid::new_v4(),
                    connection_id,
                    query_sequence: sequence,
                    timestamp: at,
                    request_started_at: at,
                    client_addr: None,
                    route_name: None,
                    target_host: Some(self.host.clone()),
                    target_port: Some(self.port),
                    target_addr: None,
                    upstream_addr: None,
                    username: Some("root".into()),
                    database: Some("benchmark".into()),
                    command: "COM_QUERY".into(),
                    sql: Some(sql),
                    statement_id: None,
                    params: None,
                    server_status_before: Some(2),
                    response: MysqlExchangeResponse {
                        wire_prefix: vec![],
                        server_status: Some(2),
                        status: "ok".into(),
                        error_code: None,
                        error_message: None,
                        affected_rows: Some(1),
                        last_insert_id: Some(0),
                        columns: vec![],
                        rows: vec![],
                        row_count: 0,
                        rows_truncated: false,
                    },
                    outcome: DependencyExchangeOutcome::Response,
                    duration_ms: 0,
                    parse_warnings: vec![],
                })
            }
            RedisStrict | RedisJson => {
                let capture = |data: &str| capture_body(data.as_bytes(), usize::MAX);
                let mut args = vec![capture(&format!("case-benchmark:{case}:item:{item}"))];
                let (command, kind, reply) = if matches!(self.workload, RedisStrict) {
                    let value = format!("value-{case}-{item}");
                    (
                        "GET",
                        "bulk_string",
                        format!("${}\r\n{value}\r\n", value.len()),
                    )
                } else {
                    args.push(capture(&payload()?));
                    ("SET", "simple_string", "+OK\r\n".into())
                };
                let addr = format!("{}:{}", self.host, self.port);
                RecorderEvent::RedisExchange(RedisExchangeEvent {
                    observation: None,
                    id: Uuid::new_v4(),
                    connection_id,
                    sequence,
                    timestamp: at,
                    request_started_at: at,
                    client_addr: None,
                    target_host: self.host.clone(),
                    target_port: self.port,
                    target_addr: addr.clone(),
                    upstream_addr: addr,
                    resp_version: 2,
                    database: 0,
                    username: None,
                    command: command.into(),
                    args,
                    response_kind: kind.into(),
                    response: capture(&reply),
                    rpc_callback_capture: None,
                    cache_snapshot_rule: None,
                    cache_snapshot_hit: false,
                    session_setup: false,
                    outcome: DependencyExchangeOutcome::Response,
                    duration_ms: 0,
                    replay_safe: true,
                    parse_warnings: vec![],
                })
            }
        })
    }
}
