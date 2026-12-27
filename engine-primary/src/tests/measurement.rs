//! Run with --release --ignored --nocapture. Inputs are prepared in memory.
//! No socket, filesystem, key lookup, or Target startup is in the measurement.
use crate::{
    CaseClock, PrimaryObservation, PrimaryOutput,
    input_rules::{AppliedRules, RequestTransform},
    recorded_request::{RecordedHttpResponse, prepare_session_request},
};
use anyhow::Result;
use base64::{Engine as _, engine::general_purpose::STANDARD};
use bytes::Bytes;
use chrono::{DateTime, Utc};
use hyper::body::Body;
use serde_json::{Value, json};
use std::{hint::black_box, path::Path, time::Instant};
use traffic_engine_evidence::primary_input::ApiIdentity;

struct Rules(bool);
impl RequestTransform for Rules {
    fn is_empty(&self) -> bool {
        !self.0
    }
    fn transform(&self, input: &Value, _: DateTime<Utc>, _: bool) -> Result<AppliedRules> {
        let mut input = input.clone();
        input["headers"]["x-transform"] = json!(["applied"]);
        Ok(AppliedRules {
            transformed: Some(input),
            observations: vec![],
            register_derived_input: false,
        })
    }
}

#[test]
#[ignore = "manual release-mode primary HTTP preparation measurement"]
fn measure_primary_preparation() -> Result<()> {
    let now = Utc::now();
    for (size, count, encoding) in [
        (192, 4096, "utf8"),
        (65_536, 128, "utf8"),
        (65_536, 128, "base64"),
    ] {
        let payload = if encoding == "utf8" {
            vec![b'x'; size]
        } else {
            vec![0xff; size]
        };
        let data = if encoding == "utf8" {
            String::from_utf8(payload.clone())?
        } else {
            STANDARD.encode(&payload)
        };
        let source = json!({
            "method":"POST", "uri":"/bench?x=1", "headers":{"content-type":["application/octet-stream"],"x-trace":["123"]},
            "body":{"encoding":encoding,"truncated":false,"data":data}
        });
        let measure = |rules: Rules| -> Result<f64> {
            let start = Instant::now();
            for _ in 0..count {
                let built = prepare_session_request(
                    "http://127.0.0.1:7035",
                    &crate::request_headers::ReplayRequest::from_protected(
                        black_box(&source),
                        Path::new("request.json"),
                    )?,
                    &rules,
                    now,
                )?;
                assert_eq!(built.body().size_hint().exact(), Some(size as u64));
                assert_eq!(built.headers().contains_key("x-transform"), rules.0);
                black_box(built);
            }
            Ok(start.elapsed().as_secs_f64() * 1000.)
        };
        let plain = measure(Rules(false))?;
        let transformed = measure(Rules(true))?;
        assert!(source["headers"].get("x-transform").is_none());
        let output = PrimaryOutput {
            api: ApiIdentity::Http {
                method: "POST".into(),
                route: "/bench".into(),
            },
            clocks: CaseClock {
                source_request_started_at: Some(now),
                target_request_started_at: now,
            },
            response_completed_at: Some(now),
            observation: PrimaryObservation::Http(Box::new(RecordedHttpResponse {
                interaction_started_at: None,
                request_sent_at: now,
                response_completed_at: now,
                request_rules: Vec::new(),
                request_headers: Default::default(),
                status: hyper::StatusCode::OK,
                headers: Default::default(),
                body: Bytes::from(payload),
                sse_observation: None,
                interaction: None,
            })),
        };
        let start = Instant::now();
        for _ in 0..count {
            black_box(serde_json::to_vec_pretty(&black_box(&output).artifact())?);
        }
        let publish = start.elapsed().as_secs_f64() * 1000.;
        println!(
            "requests={count} bytes={size} encoding={encoding} plain_ms={plain:.3} transformed_ms={transformed:.3} publish_ms={publish:.3}"
        );
    }
    Ok(())
}
