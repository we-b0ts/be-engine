//! Manual paired Release measurement of the primary policy and response paths.
//! Only startup opens policy files. Test bodies never leave this process.
use super::*;
use crate::request_rules::RequestRuleRuntime;
use serde_json::json;
use std::{hint::black_box, time::Instant};

#[test]
#[ignore = "manual release-mode primary verification measurement"]
fn measure_primary_verification() -> Result<()> {
    let root = tempfile::tempdir()?;
    let path = root.path().join("policy.yaml");
    fs::write(&path, "format: traffic-policy/v3\n")?;
    let assertions = ResponseAssertionRuntime::load(&path)?;
    for (size, count) in [(192, 2048), (65_536, 96)] {
        let body = json!({"encoding":"utf8", "data":"x".repeat(size), "truncated":false});
        let request = serde_json::to_vec(
            &json!({"method":"POST", "uri":"/tasks", "headers":{}, "body":body}),
        )?;
        let source = serde_json::to_vec(&json!({"headers":{}, "status":200, "body":body}))?;
        let target =
            serde_json::to_vec(&json!({"version":1, "headers":{}, "status":200, "body":body}))?;
        let start = Instant::now();
        for _ in 0..count {
            let options = ResponseAssertionOptions {
                case_id: "benchmark".into(),
                request: root.path().join("request.json"),
                expected_response: root.path().join("source.json"),
                actual_response: root.path().join("target.json"),
                policy: path.clone(),
            };
            let report = assertions.assert_recorded_response(
                options,
                black_box(&request),
                black_box(&source),
                black_box(&target),
                &Default::default(),
            )?;
            assert!(black_box(report).passed);
        }
        println!(
            "requests={count} bytes={size} assert_ms={:.3}",
            start.elapsed().as_secs_f64() * 1000.
        );
    }

    for width in [1, 32] {
        let rules:Vec<_>=(0..width).map(|index| json!({
            "id":format!("bearer-{index}"), "match":{"api":format!("POST /tasks/{index}")},
            "effect":{"kind":"input_jwt","location":{"kind":"bearer_header","name":"authorization"},
                "algorithm":"HS256","time":"preserve_relative","signing_key":{"kind":"target_env","name":"SECRET_KEY"}},
            "proof":{"source":"auth.py:verify","fact":"Source verifies this signed input and uses relative JWT claim times"}
        })).collect();
        fs::write(
            &path,
            serde_yaml::to_string(&json!({"format":"traffic-policy/v3","rules":rules}))?,
        )?;
        let load = || -> Result<_> {
            let rules = RequestRuleRuntime::load(root.path(), &path)?;
            let assertions = ResponseAssertionRuntime::load_for_session(&path)?;
            Ok((rules, assertions))
        };
        let (rules, _) = load()?;
        let start = Instant::now();
        for _ in 0..32 {
            black_box(load()?);
        }
        let load_ms = start.elapsed().as_secs_f64() * 1000.;
        let mut request = json!({"method":"POST","uri":"/unrelated","headers":{},
            "body":{"encoding":"utf8","truncated":false,"data":json!({"text":"a".repeat(32768)}).to_string()}});
        let now = chrono::Utc::now();
        let start = Instant::now();
        for _ in 0..512 {
            assert!(rules.apply(black_box(&mut request), now)?.is_empty());
        }
        let apply_ms = start.elapsed().as_secs_f64() * 1000.;
        let start = Instant::now();
        for _ in 0..64 {
            assert!(
                rules
                    .derived_identity_pairs(black_box(&request), &request)?
                    .is_empty()
            );
        }
        let derive_ms = start.elapsed().as_secs_f64() * 1000.;
        println!(
            "requests=512 rule_count={width} startups=32 derivations=64 load_ms={load_ms:.3} apply_ms={apply_ms:.3} derive_ms={derive_ms:.3}"
        );
    }
    Ok(())
}
