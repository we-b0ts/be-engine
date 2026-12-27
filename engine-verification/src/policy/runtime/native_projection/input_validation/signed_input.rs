//! The custom signature has the same immutable request and private-key witnesses
//! as JWT input rules. Source self-validation still requires fresh Target Replay.
use super::*;
use crate::request_rules::signed_timestamp;

pub(super) fn validate(
    matching: &[&CompiledNativeRule],
    source: &Value,
    signing: &mut SigningInputs<'_>,
    checked: &mut SourceInputValidation,
) -> Result<()> {
    let mut rules = matching
        .iter()
        .filter_map(|native| {
            let NativeEffect::InputSignedTimestamp(effect) = &native.rule.effect else {
                return None;
            };
            Some((&native.rule.id, effect))
        })
        .peekable();
    if rules.peek().is_none() {
        return Ok(());
    }
    let Some(body) = signed_timestamp::body(source)? else {
        return Ok(());
    };
    let mut translated = source.clone();
    for (id, effect) in rules {
        let key = signing.resolve(id, &signed_timestamp::key_source(effect))?;
        let Some(observation) =
            signed_timestamp::apply_body(&mut translated, body.clone(), effect, key, None)?
        else {
            continue;
        };
        if observation.offset_seconds.is_none() {
            continue;
        }
        ensure!(
            observation.offset_seconds == Some(0) && translated == *source,
            "Source signed input self translation changed the request"
        );
        *checked.rules.entry(id.clone()).or_default() += 1;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use md5::{Digest, Md5};
    use serde_json::json;

    #[test]
    fn source_signed_input_requires_original_request_signature_and_freezes_key_witnesses() {
        let rule = json!({"id":"signed-login","match":{"api":"POST /login"},"effect":{
            "kind":"input_signed_timestamp","algorithm":"md5_sorted_fields",
            "fields":{"timestamp":"/timestamp","user":"/user"},
            "timestamp_pointer":"/timestamp","signature_pointer":"/sign","secret_parameter":"secret",
            "signing_key":{"kind":"target_env","name":"LOGIN_SECRET"},"time":"preserve_relative"},
            "proof":{"source":"login.py:verify","fact":"The application verifies sorted MD5 fields and timestamp age"}});
        let compiled = crate::policy::compile_policy(
            &serde_json::from_value(json!({"format":"traffic-policy/v3","rules":[rule]})).unwrap(),
        )
        .unwrap();
        let temp = tempfile::tempdir().unwrap();
        let env = temp.path().join(crate::repository::LOCAL_TARGET_ENV_PATH);
        std::fs::create_dir_all(env.parent().unwrap()).unwrap();
        std::fs::write(&env, "LOGIN_SECRET=test-key\n").unwrap();
        let mut source = json!({"method":"POST","uri":"/login","timestamp":"1970-01-01T00:16:40Z","headers":{},
            "body":{"encoding":"utf8","truncated":false,"data":json!({"timestamp":"995","user":"user",
                "sign":format!("{:x}",Md5::digest(b"timestamp=995&user=user&secret=test-key"))}).to_string()}});
        let path = temp.path().join("request.json");
        let original = source.to_string();
        std::fs::write(&path, &original).unwrap();
        let check = |source: &Value| {
            validate_source_inputs(
                &compiled,
                &BTreeSet::from(["signed-login".into()]),
                temp.path(),
                &[SourceInputCase {
                    id: "case",
                    dir: temp.path(),
                    request: source,
                }],
            )
        };
        let checked = check(&source).unwrap();
        assert_eq!(checked.rules["signed-login"], 1);
        assert!(checked.key_witnesses.iter().any(|(path, _)| *path == env));
        assert_eq!(std::fs::read_to_string(&path).unwrap(), original);
        source["uri"] = "/login?edited=true".into();
        assert!(check(&source).is_err());
        std::fs::write(&env, "LOGIN_SECRET=changed-key\n").unwrap();
        assert!(check(&serde_json::from_str(&original).unwrap()).is_err());
    }
}
