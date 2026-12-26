//! Extract one capture group from a selected JSON request field.
use anyhow::{Context, Result};
use base64::{Engine, engine::general_purpose::STANDARD};
use regex_automata::meta::Regex;
use serde::Deserialize;
use serde_json::Value;
use traffic_model::observation::generated::{extraction, validate_pointer};
use traffic_protocol::generated::{CapturedBytes, RequestFields};

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum Selector {
    Body {
        pointer: String,
        encoding: Encoding,
        extract: String,
    },
}

#[derive(Deserialize, Clone, Copy)]
#[serde(rename_all = "snake_case")]
enum Encoding {
    Text,
    Base64,
}

struct Field {
    pointer: String,
    encoding: Encoding,
    regex: Regex,
}

#[derive(Deserialize)]
struct Request<'a> {
    event_type: &'a str,
    capture_complete: bool,
    #[serde(borrow)]
    request_body: Option<CapturedBytes<'a>>,
}

#[derive(Default)]
pub(super) struct Fields(Vec<Field>);

impl RequestFields for Fields {
    fn register(&mut self, selector: &Value) -> Result<usize> {
        let Selector::Body {
            pointer,
            encoding,
            extract,
        } = Selector::deserialize(selector)
            .ok()
            .context("expected HTTP body, pointer, encoding and extract selector")?;
        validate_pointer(&pointer)?;
        let index = self.0.len();
        self.0.push(Field {
            pointer,
            encoding,
            regex: extraction(&extract)?,
        });
        Ok(index)
    }

    fn visit(&self, request: &Value, emit: &mut dyn FnMut(usize, &str)) -> Result<()> {
        let request = Request::deserialize(request)
            .ok()
            .context("invalid HTTP generated input request")?;
        if request.event_type != "http_exchange" || !request.capture_complete {
            return Ok(());
        }
        let Some(json) = request
            .request_body
            .and_then(|b| b.complete())
            .and_then(|bytes| traffic_codec_json::parse(&bytes))
        else {
            return Ok(());
        };
        for (slot, field) in self.0.iter().enumerate() {
            let Some(value) = json.pointer(&field.pointer).and_then(Value::as_str) else {
                continue;
            };
            let decoded;
            let text = match field.encoding {
                Encoding::Text => value,
                Encoding::Base64 => {
                    let Some(data) = STANDARD
                        .decode(value)
                        .ok()
                        .and_then(|v| String::from_utf8(v).ok())
                    else {
                        continue;
                    };
                    decoded = data;
                    &decoded
                }
            };
            for capture in field.regex.captures_iter(text) {
                if let Some(span) = capture.get_group(1) {
                    emit(slot, &text[span.start..span.end]);
                }
            }
        }
        Ok(())
    }
}

#[test]
fn generated_http_body_requires_one_capture_and_complete_unique_json() -> Result<()> {
    use serde_json::json;
    let mut fields = Fields::default();
    let selector =
        |extract: &str| json!({"kind":"body","pointer":"/a","encoding":"base64","extract":extract});
    assert!(fields.register(&selector("(x)(y)")).is_err());
    fields.register(&selector("id=([a-z]+)"))?;
    let mut values = Vec::new();
    let field = STANDARD.encode("id=one id=two");
    for (complete, truncated, body) in [
        (true, true, json!({"a":field}).to_string()),
        (false, false, json!({"a":field}).to_string()),
        (true, false, format!(r#"{{"a":"{field}","a":"{field}"}}"#)),
        (true, false, json!({"a":"!"}).to_string()),
        (true, false, json!({"a":field}).to_string()),
    ] {
        fields.visit(&json!({"event_type":"http_exchange","capture_complete":complete,
            "request_body":{"encoding":"base64","truncated":truncated,"data":STANDARD.encode(body)}}),
            &mut |slot,text|values.push((slot,text.to_owned())))?;
    }
    assert_eq!(values, [(0, "one".into()), (0, "two".into())]);
    Ok(())
}
