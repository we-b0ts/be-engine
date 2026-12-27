use crate::policy::{self, NativeEffect, Proof};
use serde_yaml::Value;

const PROJECT: &str = r#"project:
  policy: .traffic-e2e/policy.yaml
recorder:
  http_gateway:
    enabled: true
    rules:
    - name: api
      path_prefixes: [/api]
  recording:
    access_policy: unrestricted
"#;

fn new_project() -> (tempfile::TempDir, std::path::PathBuf, std::path::PathBuf) {
    let root = tempfile::tempdir().unwrap();
    let directory = root.path().join(".traffic-e2e");
    std::fs::create_dir(&directory).unwrap();
    let project = directory.join("project.yaml");
    std::fs::write(&project, PROJECT).unwrap();
    (root, project, directory.join("policy.yaml"))
}

fn revision(digit: char) -> String {
    format!("sha256:{}", digit.to_string().repeat(64))
}

#[test]
fn recorder_case_path_bootstrap_reads_and_updates_recording_without_changing_comparison_policy() {
    use crate::config::{
        CasePathPatternAuthority, CasePathPatternFeedback, plan_case_path_pattern_feedback,
    };
    let (_root, project, path) = new_project();
    let revision = revision('a');
    let original = format!(
        "format: traffic-policy/v3\nsource_revision: {revision}\nrecording:\n  case_paths: [/api/z/*, /api/a/*]\n{}",
        "signatures:\n  default: {kind: jwt, algorithm: HS256, key: {kind: target_env, name: JWT_KEY}}\napi:\n  POST /api/action:\n    request:\n      headers:\n        authorization: {signature: default, scheme: bearer}\n"
    );
    std::fs::write(&path, &original).unwrap();
    let before = policy::parse_and_compile_policy(&original).unwrap();
    let mut feedback = CasePathPatternFeedback {
        project_config_path: project.clone(),
        rules_path: path.clone(),
        source_revision: revision.clone(),
        case_source: "/recordings/source".into(),
        authority: CasePathPatternAuthority::Focused,
        patterns: vec!["/api/new/*".into()],
        incorrect_patterns: vec![],
        correction_evidence: None,
    };
    let plan = plan_case_path_pattern_feedback(feedback.clone()).unwrap();
    assert_eq!(plan.report().added, ["/api/new/*"]);
    plan.apply(false).unwrap();
    let expanded = std::fs::read_to_string(&path).unwrap();
    let raw: Value = serde_yaml::from_str(&expanded).unwrap();
    assert!(raw.get("rules").is_none());
    assert_eq!(
        raw["recording"]["case_paths"],
        serde_yaml::from_str::<Value>("[/api/z/*, /api/a/*, /api/new/*]").unwrap()
    );
    let after_addition = policy::parse_and_compile_policy(&expanded).unwrap();
    assert_ne!(
        before.fingerprints.capture,
        after_addition.fingerprints.capture
    );
    assert_eq!(
        before.fingerprints.runtime,
        after_addition.fingerprints.runtime
    );
    for unchanged in before
        .native
        .iter()
        .filter(|rule| !matches!(rule.rule.effect, NativeEffect::CaptureHttp(_)))
    {
        assert_eq!(
            after_addition
                .native
                .iter()
                .find(|rule| rule.rule.id == unchanged.rule.id),
            Some(unchanged)
        );
    }
    assert!(
        !plan_case_path_pattern_feedback(feedback.clone())
            .unwrap()
            .report()
            .changed
    );
    assert_eq!(std::fs::read_to_string(&path).unwrap(), expanded);
    feedback.patterns.clear();
    feedback.incorrect_patterns = vec!["/api/z/*".into()];
    feedback.correction_evidence =
        Some("Source inventory contains only the remaining routes".into());
    let plan = plan_case_path_pattern_feedback(feedback.clone()).unwrap();
    assert_eq!(plan.report().removed, ["/api/z/*"]);
    plan.apply(true).unwrap();
    let updated = std::fs::read_to_string(&path).unwrap();
    let raw: Value = serde_yaml::from_str(&updated).unwrap();
    assert!(raw.get("rules").is_none());
    assert_eq!(
        raw["recording"]["case_paths"],
        serde_yaml::from_str::<Value>("[/api/a/*, /api/new/*]").unwrap()
    );
    assert_eq!(
        raw.as_mapping().unwrap().keys().last().unwrap(),
        "recording"
    );
    let after = policy::parse_and_compile_policy(&updated).unwrap();
    assert_eq!(before.fingerprints.runtime, after.fingerprints.runtime);
    assert_eq!(
        before.fingerprints.classification,
        after.fingerprints.classification
    );
    assert_ne!(
        after_addition.fingerprints.capture,
        after.fingerprints.capture
    );
    assert_eq!(std::fs::read_to_string(&project).unwrap(), PROJECT);
    let mut no_op = feedback;
    no_op.incorrect_patterns.clear();
    no_op.correction_evidence = None;
    no_op.patterns = vec!["/api/a/*".into()];
    assert!(
        !plan_case_path_pattern_feedback(no_op)
            .unwrap()
            .report()
            .changed
    );
    assert_eq!(std::fs::read_to_string(&path).unwrap(), updated);
}

#[test]
fn empty_policy_bootstrap_binds_explicit_revision_and_converges_on_one_recording_owner() {
    use crate::config::{
        CasePathPatternAuthority, CasePathPatternFeedback, plan_case_path_pattern_feedback,
    };
    let (_root, project, path) = new_project();
    let mut original: Value =
        serde_yaml::from_str(&crate::config::native_policy::empty_policy().unwrap()).unwrap();
    let declarations: Value = serde_yaml::from_str(
        "json:\n  fields:\n    /created_at: {kind: time, formats: [unix_seconds]}\nsignatures:\n  default: {kind: jwt, algorithm: HS256, key: {kind: target_env, name: JWT_KEY}}\napi:\n  POST /api/action:\n    request:\n      headers:\n        authorization: {signature: default, scheme: bearer}\n"
    ).unwrap();
    original
        .as_mapping_mut()
        .unwrap()
        .extend(declarations.as_mapping().unwrap().clone());
    let original = serde_yaml::to_string(&original).unwrap();
    let before = policy::parse_and_compile_policy(&original).unwrap();
    let initial_json = before.global_json.clone();
    std::fs::write(&path, original).unwrap();
    let revision = revision('b');
    let mut feedback = CasePathPatternFeedback {
        project_config_path: project.clone(),
        rules_path: path.clone(),
        source_revision: revision.clone(),
        case_source: "/recordings/initial-source".into(),
        authority: CasePathPatternAuthority::Focused,
        patterns: vec!["/api/z/*".into()],
        incorrect_patterns: vec![],
        correction_evidence: None,
    };
    plan_case_path_pattern_feedback(feedback.clone())
        .unwrap()
        .apply(false)
        .unwrap();
    let first = std::fs::read_to_string(&path).unwrap();
    let raw: Value = serde_yaml::from_str(&first).unwrap();
    assert_eq!(raw["source_revision"], revision);
    assert!(raw.get("rules").is_none());
    assert_eq!(
        raw.as_mapping().unwrap().keys().last().unwrap(),
        "recording"
    );
    assert_eq!(
        raw["recording"]["case_paths"],
        serde_yaml::from_str::<Value>("[/api/z/*]").unwrap()
    );
    let first_compiled = policy::parse_and_compile_policy(&first).unwrap();
    assert_eq!(first_compiled.global_json, initial_json);
    assert_eq!(
        before.fingerprints.runtime,
        first_compiled.fingerprints.runtime
    );
    for unchanged in &before.native {
        assert_eq!(
            first_compiled
                .native
                .iter()
                .find(|rule| rule.rule.id == unchanged.rule.id),
            Some(unchanged)
        );
    }
    assert!(
        first_compiled
            .native
            .iter()
            .any(|rule| rule.rule.id == "source-capture-http")
    );
    assert!(
        !plan_case_path_pattern_feedback(feedback.clone())
            .unwrap()
            .report()
            .changed
    );
    assert_eq!(std::fs::read_to_string(&path).unwrap(), first);
    feedback.patterns = vec!["/api/a/*".into()];
    plan_case_path_pattern_feedback(feedback.clone())
        .unwrap()
        .apply(false)
        .unwrap();
    let second = std::fs::read_to_string(&path).unwrap();
    let raw: Value = serde_yaml::from_str(&second).unwrap();
    assert_eq!(raw["source_revision"], revision);
    assert!(raw.get("rules").is_none());
    assert_eq!(
        raw["recording"]["case_paths"],
        serde_yaml::from_str::<Value>("[/api/z/*, /api/a/*]").unwrap()
    );
    let second_compiled = policy::parse_and_compile_policy(&second).unwrap();
    assert_eq!(second_compiled.global_json, initial_json);
    assert_eq!(
        before.fingerprints.runtime,
        second_compiled.fingerprints.runtime
    );
    assert_ne!(
        first_compiled.fingerprints.capture,
        second_compiled.fingerprints.capture
    );
    assert_eq!(
        second_compiled
            .native
            .iter()
            .filter(|rule| matches!(rule.rule.effect, NativeEffect::CaptureHttp(_)))
            .count(),
        1
    );
    for unchanged in &before.native {
        assert_eq!(
            second_compiled
                .native
                .iter()
                .find(|rule| rule.rule.id == unchanged.rule.id),
            Some(unchanged)
        );
    }
    assert!(
        !plan_case_path_pattern_feedback(feedback)
            .unwrap()
            .report()
            .changed
    );
    assert_eq!(std::fs::read_to_string(&path).unwrap(), second);
    assert_eq!(std::fs::read_to_string(project).unwrap(), PROJECT);
}

#[test]
fn initial_recording_never_overwrites_existing_revision_or_discards_conflicting_source_facts() {
    use crate::config::native_policy::{parse_source_policy, render_updated};
    let proof = Proof {
        source: "routes.py:10".into(),
        fact: "Source defines this recording scope".into(),
    };
    let old = revision('0');
    let new = revision('1');
    let bound = format!("format: traffic-policy/v3\nsource_revision: {old}\n");
    let mut proposal = parse_source_policy(&bound).unwrap();
    proposal.http.source_revision = new.clone();
    proposal.http.case_path_patterns = vec!["/api/*".into()];
    assert!(render_updated(&bound, &proposal, &proof).is_err());
    proposal.http.source_revision = old.clone();
    let result = render_updated(&bound, &proposal, &proof).unwrap();
    let raw: Value = serde_yaml::from_str(&result).unwrap();
    assert_eq!(raw["source_revision"], old);
    assert!(raw.get("rules").is_none());
    assert!(raw.get("recording").is_some());
    let old_effect = r#"format: traffic-policy/v3
rules:
  - id: existing-source-task
    match: {}
    effect:
      kind: process_owned
      source_revision: source-v0
      selector: {protocol: http, authorities: [background.test], methods: [GET], path_prefixes: [/health]}
"#.replace("source-v0", &old);
    let old_proof = r#"format: traffic-policy/v3
signatures:
  default: {kind: jwt, algorithm: HS256, key: {kind: target_env, name: JWT_KEY}}
api:
  POST /api/action:
    request:
      headers:
        authorization:
          signature: default
          scheme: bearer
          proof: {source: 'auth.py:20 @ source-v0', fact: Source verifies this request token}
"#
    .replace("source-v0", &old);
    for original in [&old_effect, &old_proof] {
        let mut proposal = parse_source_policy(original).unwrap();
        proposal.http.source_revision = new.clone();
        proposal.http.case_path_patterns = vec!["/api/*".into()];
        assert!(render_updated(original, &proposal, &proof).is_err());
    }
    let compatible = old_effect.replace(&old, &new);
    let before = policy::parse_and_compile_policy(&compatible).unwrap();
    let mut proposal = parse_source_policy(&compatible).unwrap();
    proposal.http.source_revision = new;
    proposal.http.case_path_patterns = vec!["/api/*".into()];
    let output = render_updated(&compatible, &proposal, &proof).unwrap();
    let after = policy::parse_and_compile_policy(&output).unwrap();
    assert_eq!(
        before.fingerprints.classification,
        after.fingerprints.classification
    );
    assert_eq!(
        after
            .native
            .iter()
            .find(|rule| rule.rule.id == "existing-source-task"),
        Some(&before.native[0])
    );
}
