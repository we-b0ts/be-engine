use super::*;
use crate::policy::{self, TrafficPolicy};

const DECLARED: &str = r#"format: traffic-policy/v3
source_revision: source-v1
recording:
  case_paths: [/api/z/*, /api/a/*]
"#;

fn revision(digit: char) -> String {
    format!("sha256:{}", digit.to_string().repeat(64))
}

fn declared() -> String {
    DECLARED.replace("source-v1", &revision('1'))
}

fn legacy(name: &str) -> String {
    format!(
        "format: traffic-policy/v3\nsource_revision: {}\nrules:\n- id: {name}\n  match: {{}}\n  effect: {{kind: capture_http, case_paths: [/api/z/*, /api/a/*]}}\n",
        revision('1')
    )
}

#[test]
fn recording_scope_preserves_source_revision_path_order_name_and_all_fingerprints() {
    let before = policy::parse_and_compile_policy(&legacy(DEFAULT_NAME)).unwrap();
    let document = policy::parse_policy(&declared()).unwrap();
    let after = policy::compile_policy(&document).unwrap();
    assert_eq!(before.fingerprints, after.fingerprints);
    assert_eq!(after.native[0].rule.id, DEFAULT_NAME);
    let NativeEffect::CaptureHttp(effect) = &after.native[0].rule.effect else {
        panic!("recording acquisition owner");
    };
    assert_eq!(effect.source_revision, revision('1'));
    assert_eq!(effect.case_paths, ["/api/z/*", "/api/a/*"]);
    let rendered = policy::render_policy(&document).unwrap();
    let value: Value = serde_yaml::from_str(&rendered).unwrap();
    assert!(value.get("rules").is_none());
    assert!(value["recording"].get("name").is_none());
    assert_eq!(
        value.as_mapping().unwrap().keys().last().unwrap(),
        "recording"
    );
    assert_eq!(
        rendered,
        policy::render_policy(&policy::parse_policy(&rendered).unwrap()).unwrap()
    );
    let renamed = declared().replace(
        "  case_paths:",
        "  name: custom-recording-scope\n  case_paths:",
    );
    let named = policy::parse_policy(&renamed).unwrap();
    assert_eq!(named.rules[0].id(), "custom-recording-scope");
    assert_eq!(
        policy::compile_policy(&named).unwrap().fingerprints,
        policy::parse_and_compile_policy(&legacy("custom-recording-scope"))
            .unwrap()
            .fingerprints
    );
    assert!(
        policy::render_policy(&named)
            .unwrap()
            .contains("name: custom-recording-scope")
    );
}

#[test]
fn recording_proof_is_source_bound_but_stays_out_of_runtime_and_rule_identity() {
    let explained = declared().replace(
        "recording:\n",
        "recording:\n  proof: {source: 'routes.py:10', fact: Source exposes these HTTP routes}\n",
    );
    let bare = policy::parse_policy(&declared()).unwrap();
    let proposed = policy::parse_policy(&explained).unwrap();
    policy::require_source_proofs(&proposed).unwrap();
    assert_eq!(
        proposed.rules[0].proof().unwrap().source,
        format!("routes.py:10 @ {}", revision('1'))
    );
    assert!(policy::require_source_proofs(&bare).is_err());
    assert_eq!(
        policy::compile_policy(&bare).unwrap().fingerprints,
        policy::compile_policy(&proposed).unwrap().fingerprints
    );
    assert_eq!(
        policy::render_policy(&bare).unwrap(),
        policy::render_policy(&proposed).unwrap()
    );
    let different_revision = DECLARED.replace("source-v1", &revision('2'));
    let before = policy::compile_policy(&bare).unwrap();
    let changed = policy::parse_and_compile_policy(&different_revision).unwrap();
    assert_ne!(before.fingerprints.capture, changed.fingerprints.capture);
    assert_ne!(before.fingerprints.full, changed.fingerprints.full);
    assert_eq!(before.fingerprints.runtime, changed.fingerprints.runtime);
}

#[test]
fn recording_is_rendered_last_after_codecs_http_apis_and_retained_native_rules() {
    let input = format!(
        "{}{}",
        declared(),
        r#"http:
  headers:
    x-observed-at: {kind: time, formats: [rfc3339]}
docx:
  fields:
    - {kind: timestamp, part: docProps/core.xml, element: 'dcterms:created', format: rfc3339}
api:
  GET /api/export:
    response:
      body: {codec: docx}
rules:
  - id: legacy-calendar-header
    match: {api: GET /api/download}
    effect: {kind: response_header_date, header: content-disposition, parameter: filename, format: '%Y-%m-%d'}
"#
    );
    let document = policy::parse_policy(&input).unwrap();
    let output = policy::render_policy(&document).unwrap();
    let recording = output.find("\nrecording:").unwrap();
    for field in ["http", "docx", "api", "rules"] {
        assert!(
            output.find(&format!("\n{field}:")).unwrap() < recording,
            "{output}"
        );
    }
    let value: Value = serde_yaml::from_str(&output).unwrap();
    assert_eq!(value["rules"].as_sequence().unwrap().len(), 1);
    assert_eq!(
        value.as_mapping().unwrap().keys().last().unwrap(),
        "recording"
    );
    assert_eq!(
        policy::compile_policy(&document).unwrap().fingerprints,
        policy::parse_and_compile_policy(&output)
            .unwrap()
            .fingerprints
    );
    assert_eq!(
        output,
        policy::render_policy(&policy::parse_policy(&output).unwrap()).unwrap()
    );
}

#[test]
fn unbound_legacy_scopes_and_multiple_native_owners_keep_lossless_stable_rendering() {
    let unbound = legacy("legacy-scope")
        .replace(&format!("source_revision: {}\n", revision('1')), "")
        .replace(
            "kind: capture_http,",
            &format!("kind: capture_http, source_revision: {},", revision('1')),
        );
    let document = policy::parse_policy(&unbound).unwrap();
    let output = policy::render_policy(&document).unwrap();
    let raw: Value = serde_yaml::from_str(&output).unwrap();
    assert!(raw.get("recording").is_none());
    assert_eq!(raw["rules"].as_sequence().unwrap().len(), 1);
    let mut document = policy::parse_policy(&declared()).unwrap();
    let mut second = document.rules[0].as_native().unwrap().clone();
    second.id = "another-legacy-scope".into();
    let NativeEffect::CaptureHttp(effect) = &mut second.effect else {
        panic!("recording acquisition owner");
    };
    effect.case_paths = vec!["/other/*".into()];
    document.rules.insert(0, second.into());
    let before = policy::compile_policy(&document).unwrap();
    let output = policy::render_policy(&document).unwrap();
    let raw: Value = serde_yaml::from_str(&output).unwrap();
    assert!(raw["recording"].get("name").is_none());
    assert_eq!(raw["rules"][0]["id"], "another-legacy-scope");
    assert_eq!(
        before.fingerprints,
        policy::parse_and_compile_policy(&output)
            .unwrap()
            .fingerprints
    );
    assert_eq!(
        output,
        policy::render_policy(&policy::parse_policy(&output).unwrap()).unwrap()
    );
    let mut constrained = document.rules[0].as_native().unwrap().clone();
    constrained.selector.api = Some("GET /other".into());
    assert!(
        !compact(
            &constrained.into(),
            Some(&revision('1')),
            &mut Mapping::new()
        )
        .unwrap()
    );
}

#[test]
fn recording_rejects_missing_revision_unknown_fields_invalid_paths_and_conflicting_proof() {
    let valid = declared();
    for input in [
        valid.replace(&revision('1'), "snapshot-v1"),
        valid.replace(&revision('1'), &revision('A')),
        valid.replace(&format!("source_revision: {}\n", revision('1')), ""),
        valid.replace("[/api/z/*, /api/a/*]", "[]"),
        valid.replace("/api/z/*", "/api/z-prefix*"),
        valid.replace("  case_paths:", &format!("  source_revision: {}\n  case_paths:", revision('1'))),
        valid.replace("  case_paths:", "  unknown: true\n  case_paths:"),
        valid.replace("  case_paths:", "  name: ''\n  case_paths:"),
        valid.replace("recording:\n", &format!("recording:\n  proof: {{source: 'routes.py @ {}', fact: Source defines these routes}}\n", revision('2'))),
        valid.replace("  case_paths:", "  case_paths: [/duplicate]\n  case_paths:"),
    ] {
        assert!(policy::parse_policy(&input).is_err(), "accepted {input}");
    }
    let declaration = Declaration {
        async_api: None,
        case_paths: Some(vec!["/api/*".into(); 4097]),
        name: default_name(),
        proof: None,
    };
    assert!(expand(Some(declaration), Some(&revision('1'))).is_err());
    assert!(
        !policy::render_policy(&TrafficPolicy::default())
            .unwrap()
            .contains("rules:")
    );
}
