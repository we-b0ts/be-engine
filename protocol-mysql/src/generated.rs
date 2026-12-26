//! Only plain single-quoted literals can supply a generated value.
use anyhow::{Context, Result};
use serde::Deserialize;
use serde_json::Value;
use traffic_protocol::generated::RequestFields;

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum Selector {
    QuotedLiteral {},
}

#[derive(Deserialize)]
struct Request<'a> {
    event_type: &'a str,
    capture_complete: bool,
    #[serde(borrow)]
    sql: Option<&'a str>,
}

#[derive(Default)]
pub(super) struct Fields;

impl RequestFields for Fields {
    fn register(&mut self, selector: &Value) -> Result<usize> {
        Selector::deserialize(selector)
            .ok()
            .context("expected MySQL quoted_literal selector")?;
        // All literal digests share one traversal of each statement.
        Ok(0)
    }
    fn visit(&self, request: &Value, emit: &mut dyn FnMut(usize, &str)) -> Result<()> {
        let request = Request::deserialize(request)
            .ok()
            .context("invalid MySQL generated input request")?;
        if request.capture_complete
            && request.event_type == "mysql_exchange"
            && let Some(sql) = request.sql
        {
            for literal in traffic_protocol_mysql_sql::sql::plain_single_quoted_literals(sql) {
                emit(0, literal);
            }
        }
        Ok(())
    }
}

#[test]
fn literal_fields_exclude_incomplete_queries_and_sql_comments() -> Result<()> {
    use serde_json::json;
    let mut fields = Fields;
    let slot = fields.register(&json!({"kind":"quoted_literal"}))?;
    assert!(
        fields
            .register(&json!({"kind":"quoted_literal","value":"raw"}))
            .is_err()
    );
    let mut values = Vec::new();
    for complete in [false, true] {
        fields.visit(
            &json!({"event_type":"mysql_exchange","capture_complete":complete,
            "sql":"SELECT 'good', ? /* 'ignore' */"}),
            &mut |key, text| values.push((key, text.to_owned())),
        )?;
    }
    assert_eq!(values, [(slot, "good".into())]);
    Ok(())
}
