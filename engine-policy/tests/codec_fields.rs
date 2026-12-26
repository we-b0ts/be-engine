//! Compile a realistic contract at the maximum supported field count.
//! Run with cargo test --release -p traffic-engine-policy --test codec_fields -- --ignored --nocapture
use std::{hint::black_box, time::Instant};

use anyhow::Result;
use serde_json::{Map, json};
use traffic_policy_compiler::{Rule, compiler, native_compile::ownership};

fn protobuf_rule(count: usize) -> Result<Rule> {
    let mut fields = Map::new();
    let mut contract = Map::new();
    for n in 1..=count {
        let path = format!("/value_{n}");
        fields.insert(
            path.clone(),
            json!({"field_path":[n],"field_type":"uint64"}),
        );
        contract.insert(path, json!({"kind":"exact"}));
    }
    Ok(serde_json::from_value(json!({
        "id":"fields", "surface":"api.response", "match":{"api":"GET /value"},
        "slot":"body", "codec":{"kind":"protobuf","fields":fields},
        "contract": contract,
        "proof":{"source":"source.rs:1","fact":"The payload uses named slot identifiers"}
    }))?)
}

#[test]
#[ignore = "manual rule compilation benchmark"]
fn measure_typed_fields() -> Result<()> {
    let context = traffic_engine_policy::policy::compilation_context();
    for count in [8, 32, 64, 128] {
        let rule = protobuf_rule(count)?;
        let run = || -> Result<()> {
            let compiled = compiler::compile_rule(black_box(&rule), &context)?;
            assert_eq!(compiled.rule.contract.len(), count);
            ownership::validate_field_claims(&[compiled], &[], &context)?;
            Ok(())
        };
        run()?;
        let start = Instant::now();
        run()?;
        println!("fields={count} ns={}", start.elapsed().as_nanos());
    }
    Ok(())
}
