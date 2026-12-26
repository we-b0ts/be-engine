//! Paired preflight measurement. Fixture setup and key generation are excluded.
use super::*;
use std::{hint::black_box, time::Instant};

#[test]
#[ignore = "manual release-mode preflight signing measurement"]
fn measure_source_input_preflight() -> Result<()> {
    let policy = compile(vec![json!({
        "id":"input-token", "match":{"api":"POST /tasks"},
        "effect":{"kind":"input_jwt","location":{"kind":"bearer_header","name":"authorization"},
            "algorithm":"HS256","time":"preserve_relative","signing_key":{"kind":"target_env","name":"TOKEN_KEY"}},
        "proof":proof()
    })]);
    let temp = tempfile::tempdir()?;
    let environment = temp.path().join(crate::repository::LOCAL_TARGET_ENV_PATH);
    std::fs::create_dir_all(environment.parent().unwrap())?;
    std::fs::write(&environment, "TOKEN_KEY=source-key\n")?;
    let selected = BTreeSet::from(["input-token".to_owned()]);
    for distinct in [1, 128] {
        let mut documents = vec![];
        for index in 0..128 {
            let id = format!("case-{index}");
            let dir = temp.path().join(&id);
            std::fs::create_dir_all(&dir)?;
            let token = jsonwebtoken::encode(
                &jsonwebtoken::Header::default(),
                &json!({"exp":1300,"iat":1000,"sub":index % distinct}),
                &jsonwebtoken::EncodingKey::from_secret(b"source-key"),
            )?;
            let mut input = request();
            input["headers"]["authorization"] = json!([format!("Bearer {token}")]);
            std::fs::write(dir.join("request.json"), serde_json::to_vec(&input)?)?;
            documents.push((id, dir, input));
        }
        let cases: Vec<_> = documents
            .iter()
            .map(|(id, dir, request)| SourceInputCase { id, dir, request })
            .collect();
        let start = Instant::now();
        for _ in 0..4 {
            let checked =
                validate_source_inputs(&policy, &selected, temp.path(), black_box(&cases))?;
            assert_eq!(checked.rules["input-token"], 128);
            assert!(
                checked
                    .key_witnesses
                    .iter()
                    .any(|(path, _)| path == &environment)
            );
        }
        println!(
            "cases=128 distinct={distinct} rounds=4 preflight_ms={:.3}",
            start.elapsed().as_secs_f64() * 1000.
        );
    }
    Ok(())
}
