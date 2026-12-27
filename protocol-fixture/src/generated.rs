//! An out-of-tree provider can declare a field without any host changes.
use anyhow::{Context, Result};
use serde::Deserialize;
use serde_json::Value;
use traffic_protocol::generated::RequestFields;

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum Selector {
    Token {},
}

#[derive(Deserialize)]
struct Request {
    event_type: String,
    wire_complete: bool,
    input: Vec<u8>,
}

#[derive(Default)]
pub(super) struct Fields;
impl RequestFields for Fields {
    fn register(&mut self, selector: &Value) -> Result<usize> {
        Selector::deserialize(selector)
            .ok()
            .context("expected fixture token selector")?;
        Ok(0)
    }

    fn visit(&self, request: &Value, emit: &mut dyn FnMut(usize, &str)) -> Result<()> {
        let request = Request::deserialize(request)
            .ok()
            .context("invalid fixture request")?;
        if request.event_type == crate::EVENT
            && request.wire_complete
            && let Ok(doc) = serde_json::from_slice::<Value>(&request.input)
            && let Some(value) = doc.get("token").and_then(Value::as_str)
        {
            emit(0, value);
        }
        Ok(())
    }
}
