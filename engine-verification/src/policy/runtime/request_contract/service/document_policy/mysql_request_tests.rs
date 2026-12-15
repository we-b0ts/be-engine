use traffic_contract::time::ClockPair;
use traffic_policy_value::host::ValueRuleHost;
use traffic_protocol_mysql::message::RequestMessage;

use super::*;

#[test]
fn mysql_text_query_rejects_undeclared_shifts_in_json_datetime_and_date() -> Result<()> {
    let policy = crate::policy::parse_and_compile_policy("format: traffic-policy/v3\n")?;
    let mut owner = RequestContracts::default();
    owner.configure_compiled(Some(Arc::new(policy)))?;
    let parse = |text: &str| Some(text.parse::<chrono::DateTime<chrono::Utc>>().unwrap());
    let case = ClockPair {
        source: parse("2026-11-26T08:00:00Z"),
        target: parse("2026-11-29T08:00:00Z"),
    };
    let event = ClockPair {
        source: parse("2026-11-26T08:01:00Z"),
        target: parse("2026-11-29T08:01:00Z"),
    };
    let clocks = AnchorClocks::for_request(case, event, Default::default());
    let request = |day: &str, date: &str, time: &str| RequestMessage {
        command: "COM_QUERY".into(),
        sql: Some(format!(
            r#"UPDATE jobs SET payload='{{"archived":"{day}T16:{time}+08:00"}}', stamp='{day} 16:{time}', run_date='{date}' WHERE id=7"#
        )),
        params: None,
        database: Some("app".into()),
        username: Some("writer".into()),
        observation: None,
    };
    let source = request("2026-11-26", "2026-11-26", "01:00.123456");
    let prepared = crate::value_extensions::prepare_message_with_policy(
        &source,
        &[],
        owner.native_request_document_policy("mysql", Some(&source), clocks),
    )?;
    let compare =
        |date, time| prepared.compare(&request("2026-11-29", date, time), clocks, owner.metadata());
    let matched = compare("2026-11-30", "01:02.123456")?;
    assert!(!matched.passed());
    assert!(matched.time_validations.is_empty());
    assert!(
        prepared
            .compare(&source, clocks, owner.metadata())?
            .passed()
    );
    assert!(!compare("2026-11-30", "01:02.123457")?.passed());
    assert!(!compare("2026-12-01", "01:00.123456")?.passed());
    Ok(())
}
