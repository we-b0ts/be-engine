//! Select JSON strings from complete Redis command arguments.
use anyhow::{Context, Result};
use serde::Deserialize;
use serde_json::Value;
use std::collections::BTreeMap;
use traffic_model::observation::generated::validate_pointer;
use traffic_protocol::generated::{CapturedBytes, RequestFields};

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum Selector {
    Argument { index: usize, pointer: String },
}

#[derive(Deserialize)]
struct Request<'a> {
    event_type: &'a str,
    capture_complete: bool,
    #[serde(borrow)]
    args: Vec<CapturedBytes<'a>>,
}

#[derive(Default)]
pub(super) struct Fields {
    arguments: BTreeMap<usize, Vec<(usize, String)>>,
    next: usize,
}

impl RequestFields for Fields {
    fn register(&mut self, selector: &Value) -> Result<usize> {
        let Selector::Argument { index, pointer } = Selector::deserialize(selector)
            .ok()
            .context("expected Redis argument index and JSON pointer")?;
        validate_pointer(&pointer)?;
        let slot = self.next;
        self.next += 1;
        self.arguments
            .entry(index)
            .or_default()
            .push((slot, pointer));
        Ok(slot)
    }
    fn visit(&self, request: &Value, emit: &mut dyn FnMut(usize, &str)) -> Result<()> {
        let request = Request::deserialize(request)
            .ok()
            .context("invalid Redis generated input request")?;
        if request.event_type != "redis_exchange" || !request.capture_complete {
            return Ok(());
        }
        for (&index, fields) in &self.arguments {
            let Some(json) = request
                .args
                .get(index)
                .and_then(CapturedBytes::complete)
                .and_then(|bytes| traffic_codec_json::parse(&bytes))
            else {
                continue;
            };
            for (slot, pointer) in fields {
                if let Some(text) = json.pointer(pointer).and_then(Value::as_str) {
                    emit(*slot, text);
                }
            }
        }
        Ok(())
    }
}

#[test]
fn only_complete_selected_redis_arguments_emit_strings() -> Result<()> {
    use serde_json::json;
    use traffic_model::capture::capture_body;
    let mut fields = Fields::default();
    for (index, pointer) in [(1, "/a"), (1, "/b"), (3, "/a")] {
        fields.register(&json!({"kind":"argument","index":index,"pointer":pointer}))?;
    }
    let body = br#"{"a":"first","b":"second"}"#;
    let mut values = Vec::new();
    for (complete, limit) in [(false, 100), (true, 5), (true, 100)] {
        fields.visit(&json!({"event_type":"redis_exchange","capture_complete":complete,"args":[capture_body(body,100),capture_body(body,limit)]}),
            &mut |slot,text|values.push((slot,text.to_owned())))?;
    }
    assert_eq!(values, [(0, "first".into()), (1, "second".into())]);
    Ok(())
}
