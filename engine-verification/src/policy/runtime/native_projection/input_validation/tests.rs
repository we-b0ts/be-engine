use super::*;
use serde_json::json;

fn proof() -> Value {
    json!({"source":"source.rs:trace","fact":"The complete Source trace validates every selected relationship"})
}
fn compile(rules: Vec<Value>) -> CompiledPolicy {
    crate::policy::compile_policy(
        &serde_json::from_value(json!({"format":"traffic-policy/v3","rules":rules})).unwrap(),
    )
    .unwrap()
}
fn request() -> Value {
    json!({"method":"POST","uri":"/tasks","timestamp":"1970-01-01T00:16:40Z","headers":{},"body":{"encoding":"utf8","data":"","truncated":false}})
}
#[test]
fn source_input_session_binds_actual_startup_key_files_and_rejects_unverified_tokens() {
    let policy = compile(vec![
        json!({"id":"input-token","match":{"api":"POST /tasks"},"effect":{"kind":"input_jwt","location":{"kind":"bearer_header","name":"authorization"},"algorithm":"HS256","time":"preserve_relative","signing_key":{"kind":"target_env","name":"TOKEN_KEY"}},"proof":proof()}),
    ]);
    let temp = tempfile::tempdir().unwrap();
    let environment = temp.path().join(crate::repository::LOCAL_TARGET_ENV_PATH);
    std::fs::create_dir_all(environment.parent().unwrap()).unwrap();
    std::fs::write(&environment, "TOKEN_KEY=source-key\n").unwrap();
    let token = |key: &[u8]| {
        jsonwebtoken::encode(
            &jsonwebtoken::Header::default(),
            &json!({"exp":1300,"iat":1000,"sub":"kept","roles":["reader"]}),
            &jsonwebtoken::EncodingKey::from_secret(key),
        )
        .unwrap()
    };
    let mut source = request();
    source["headers"] = json!({"authorization":[format!("Bearer {}",token(b"source-key"))]});
    std::fs::write(temp.path().join("request.json"), source.to_string()).unwrap();
    let validate = |source: &Value| {
        validate_source_inputs(
            &policy,
            &BTreeSet::from(["input-token".into()]),
            temp.path(),
            &[SourceInputCase {
                id: "case",
                dir: temp.path(),
                request: source,
            }],
        )
    };
    let checked = validate(&source).unwrap();
    assert_eq!(checked.rules["input-token"], 1);
    assert!(
        checked
            .key_witnesses
            .iter()
            .any(|(path, _)| *path == environment)
    );
    source["headers"]["authorization"][0] = json!(format!("Bearer {}", token(b"other-key")));
    std::fs::write(temp.path().join("request.json"), source.to_string()).unwrap();
    assert!(validate(&source).is_err());
}

mod measurement;

#[test]
fn a_key_change_before_preflight_finishes_invalidates_every_cached_proof() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let environment = temp.path().join(crate::repository::LOCAL_TARGET_ENV_PATH);
    std::fs::create_dir_all(environment.parent().unwrap())?;
    std::fs::write(&environment, "TOKEN_KEY=source-key\n")?;
    let mut signing = SigningInputs {
        root: temp.path(),
        keys: BTreeMap::new(),
    };
    let key = keys::SigningKeySource::TargetEnv {
        name: "TOKEN_KEY".into(),
    };
    assert_eq!(signing.resolve("jwt", &key)?, b"source-key");
    std::fs::write(&environment, "TOKEN_KEY=changed-key\n")?;
    assert_eq!(signing.resolve("jwt", &key)?, b"source-key");
    let mut result = SourceInputValidation::default();
    result.rules.insert("jwt".to_owned(), 2);
    assert!(signing.finish(&mut result).is_err());
    Ok(())
}

fn jwt_rule() -> Value {
    json!({"id":"input-token","match":{"api":"POST /tasks"},"effect":{"kind":"input_jwt",
        "location":{"kind":"bearer_header","name":"authorization"},"algorithm":"HS256",
        "time":"preserve_relative","signing_key":{"kind":"target_env","name":"TOKEN_KEY"}},"proof":proof()})
}

#[test]
fn validating_the_complete_projection_rejects_duplicate_input_declarations() {
    let compiled = compile(vec![jwt_rule()]);
    let rule = &compiled.native[0];
    let error = project_native([rule, rule]).unwrap_err();
    assert!(error.to_string().contains("duplicate JWT request rule id"));
}

#[test]
fn jointly_selected_inputs_count_every_case_and_reject_edited_or_wrongly_signed_input() -> Result<()>
{
    use md5::{Digest as _, Md5};
    let policy = compile(vec![
        jwt_rule(),
        json!({"id":"signed-login","match":{"api":"POST /tasks"},
        "effect":{"kind":"input_signed_timestamp","algorithm":"md5_sorted_fields",
        "fields":{"timestamp":"/timestamp","user":"/user"},
        "timestamp_pointer":"/timestamp","signature_pointer":"/sign","secret_parameter":"secret",
        "signing_key":{"kind":"target_env","name":"LOGIN_SECRET"},"time":"preserve_relative"},
        "proof":proof()}),
    ]);
    let temp = tempfile::tempdir()?;
    let environment = temp.path().join(crate::repository::LOCAL_TARGET_ENV_PATH);
    std::fs::create_dir_all(environment.parent().unwrap())?;
    std::fs::write(
        &environment,
        "TOKEN_KEY=source-key\nLOGIN_SECRET=test-key\n",
    )?;
    let selected = BTreeSet::from(["input-token".into(), "signed-login".into()]);
    let mut source = request();
    let valid = crate::request_rules::tests::token(json!({"iat":1000,"exp":1300}), "source-key");
    source["headers"]["authorization"] = json!([format!("Bearer {valid}")]);
    source["body"]["data"] = json!(
        json!({"timestamp":"995","user":"user",
        "sign":format!("{:x}",Md5::digest(b"timestamp=995&user=user&secret=test-key"))})
        .to_string()
    );
    let mut other = source.clone();
    let invalid =
        crate::request_rules::tests::token(json!({"iat":1000,"exp":1300}), "different-key");
    other["headers"]["authorization"] = json!([format!("Bearer {invalid}")]);
    let first = temp.path().join("a");
    let second = temp.path().join("b");
    for (dir, input) in [(&first, &source), (&second, &other)] {
        std::fs::create_dir_all(dir)?;
        std::fs::write(dir.join("request.json"), serde_json::to_vec(input)?)?;
    }
    let check = |second_input: &Value| {
        validate_source_inputs(
            &policy,
            &selected,
            temp.path(),
            &[
                SourceInputCase {
                    id: "first",
                    dir: &first,
                    request: &source,
                },
                SourceInputCase {
                    id: "second",
                    dir: &second,
                    request: second_input,
                },
                SourceInputCase {
                    id: "repeated",
                    dir: &first,
                    request: &source,
                },
            ],
        )
    };
    let result = check(&other)?;
    assert_eq!(result.rules["input-token"], 2);
    assert_eq!(result.rules["signed-login"], 3);
    assert!(check(&source).is_err());
    std::fs::write(second.join("request.json"), serde_json::to_vec(&source)?)?;
    let result = check(&source)?;
    assert_eq!(result.rules["input-token"], 3);
    assert_eq!(result.rules["signed-login"], 3);
    Ok(())
}
