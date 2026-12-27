//! A codec installed only in this authoring context must also own evaluation.
use std::borrow::Cow;
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};

use super::*;
use traffic_policy_document::{AuthoringContext, authoring};
use traffic_value::{
    Value as Logical,
    codec::{
        CodecDescriptor, CodecProvider, CodecRegistry, Recognition, ValueCodec, ValueDocument,
    },
};

#[derive(Clone, Default)]
struct Pair {
    prepares: Arc<AtomicUsize>,
    decodes: Arc<AtomicUsize>,
}

impl CodecProvider for Pair {
    fn descriptor(&self) -> CodecDescriptor {
        CodecDescriptor {
            id: "test.pair",
            version: 1,
        }
    }
    fn recognize(&self, _: &[u8], _: &Logical) -> Result<Recognition> {
        Ok(Recognition::Unrecognized)
    }
    fn merge(&self, configurations: &[&Logical]) -> Result<Logical> {
        anyhow::ensure!(configurations.len() == 2, "expected two distinct halves");
        Ok(serde_json::from_value(json!({"width":2}))?)
    }
    fn prepare(&self, configuration: &Logical) -> Result<Arc<dyn ValueCodec>> {
        anyhow::ensure!(
            configuration.pointer("/width") == Some(&serde_json::from_value(json!(2))?),
            "pair requires two bytes"
        );
        self.prepares.fetch_add(1, Ordering::Relaxed);
        Ok(Arc::new(self.clone()))
    }
}

struct Document([u8; 2], Logical);

impl ValueCodec for Pair {
    fn decode(&self, bytes: &[u8]) -> Result<Arc<dyn ValueDocument>> {
        self.decodes.fetch_add(1, Ordering::Relaxed);
        let raw: [u8; 2] = bytes.try_into()?;
        let value = serde_json::from_value(json!({"value":raw[0],"flags":raw[1]}))?;
        Ok(Arc::new(Document(raw, value)))
    }
}

impl ValueDocument for Document {
    fn value(&self) -> &Logical {
        &self.1
    }
    fn original_bytes(&self) -> &[u8] {
        &self.0
    }
    fn comparison_view<'a>(&'a self, _: &[String]) -> Cow<'a, Logical> {
        Cow::Borrowed(&self.1)
    }
    fn encode(&self, _: &Logical, _: &[String]) -> Result<Vec<u8>> {
        anyhow::bail!("primary response codecs do not require delivery")
    }
}

#[test]
fn private_response_codec_owns_authoring_projection_and_strict_comparison() -> Result<()> {
    let codec = Arc::new(Pair::default());
    let mut codecs = CodecRegistry::default();
    codecs.register(codec.clone())?;
    let ctx = AuthoringContext {
        compilation: traffic_policy_compiler::CompilationContext {
            policies: &Default::default(),
            codecs: &codecs,
        },
        admit_native: &|_| Ok(()),
    };
    let text = "format: traffic-policy/v3\napi:\n  GET /pairs:\n    response:\n      body: {codec: {kind: test.pair, width: 2}}\n";
    let read =
        |s: &str| authoring::document::deserialize(serde_yaml::Deserializer::from_str(s), &ctx);
    let document = read(text)?;
    let rendered = authoring::render_policy(&document, &ctx)?;
    let restored = read(&rendered)?;
    let rule = ctx.compile_native(restored.rules[0].as_native().unwrap())?;
    // Provider options are opaque data even if named like policy evidence.
    let with_options = text.replace(
        "width: 2",
        "width: 2, schema: {contract: binary, proof: {fact: alpha}}",
    );
    let a = read(&with_options)?;
    let b = read(&with_options.replace("alpha", "beta"))?;
    assert_ne!(
        a.rules[0].as_native().unwrap().id,
        b.rules[0].as_native().unwrap().id
    );
    let before = codec.prepares.load(Ordering::Relaxed);
    let context = NativeResponseContext::from_rules(&[&rule], Path::new("."), Path::new("."))?;
    let source = [42, 7];
    let comparison = context.compare_encoded_source_coverage(&source, &[], None, clocks())?;
    assert!(comparison.passed() && comparison.evaluated.contains(&rule.rule.id));
    assert_eq!(codec.decodes.load(Ordering::Relaxed), 1);
    let mismatch = context.compare_encoded(&source, &[42, 8], &[], clocks())?;
    assert!(!mismatch.passed());
    assert_eq!(codec.decodes.load(Ordering::Relaxed), 3);
    assert_eq!(codec.prepares.load(Ordering::Relaxed), before);
    assert!(
        context
            .compare_encoded(&source, &[42], &[], clocks())
            .is_err()
    );
    assert!(read(&text.replace("width: 2", "width: 3")).is_err());

    use crate::primary_protocol::assertion::{ResponseAssertionCaseReport, load_replay_policy};
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("policy.yaml");
    std::fs::write(&path, "format: traffic-policy/v3\n")?;
    let mut loaded = load_replay_policy(&path)?;
    Arc::make_mut(loaded.compiled.as_mut().unwrap())
        .native
        .push(rule);
    let report = compare_payload(&loaded, &source, &source, 200)?;
    assert!(report.passed);
    assert_eq!(codec.decodes.load(Ordering::Relaxed), 6);
    assert_eq!(codec.prepares.load(Ordering::Relaxed), before);
    let json = serde_json::to_value(&report)?;
    assert_eq!(json["body_codec"], "test.pair");
    let restored: ResponseAssertionCaseReport = serde_json::from_value(json)?;
    assert_eq!(report.body_codec, restored.body_codec);
    let changed = compare_payload(&loaded, &source, &[43, 7], 200)?;
    assert!(!changed.passed);
    assert_eq!(changed.applied_body_rule_ids, report.applied_body_rule_ids);
    assert_eq!(codec.prepares.load(Ordering::Relaxed), before);
    Ok(())
}

fn compare_payload(
    policy: &crate::primary_protocol::assertion::LoadedReplayPolicy,
    source: &[u8],
    target: &[u8],
    target_status: u16,
) -> Result<crate::primary_protocol::assertion::ResponseAssertionCaseReport> {
    use crate::primary_protocol::assertion::*;
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    let root = policy.path.parent().unwrap();
    let capture =
        |bytes: &[u8]| json!({"encoding":"base64","data":STANDARD.encode(bytes),"truncated":false});
    let expected = json!({"status":200, "timestamp":"2024-01-02T03:04:05Z","body":capture(source)});
    let actual = json!({"status":target_status,"version":1,"request_sent_at":"2024-01-02T04:04:05Z",
        "response_completed_at":"2024-01-02T04:04:05Z","body":capture(target)});
    assert_recorded_response_with_policy(
        ResponseAssertionOptions {
            case_id: "pairs".into(),
            request: root.join("request.json"),
            expected_response: root.join("source.json"),
            actual_response: root.join("target.json"),
            policy: policy.path.clone(),
        },
        br#"{"method":"GET","uri":"/pairs","timestamp":"2024-01-02T03:04:05Z"}"#,
        &serde_json::to_vec(&expected)?,
        &serde_json::to_vec(&actual)?,
        policy,
    )
}

#[test]
fn configured_protobuf_reports_owner_and_protects_unknown_fields_and_framing() -> Result<()> {
    use crate::primary_protocol::assertion::*;
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("policy.yaml");
    std::fs::write(
        &path,
        r#"format: traffic-policy/v3
api:
  GET /pairs:
    response:
      body:
        codec:
          kind: protobuf
          fields:
            /value: {field_path: [1], field_type: uint64}
"#,
    )?;
    let policy = load_replay_policy(&path)?;
    let source = [8, 42, 16, 9];
    let wrapped = [3, 0, 0, 0, 4, 8, 42, 16, 9];
    let owner = policy.compiled.as_ref().unwrap().native[0].rule.id.clone();
    for body in [&source[..], &wrapped] {
        let report = compare_payload(&policy, body, body, 200)?;
        assert!(report.passed, "{:?}", report.differences);
        assert_eq!(report.body_codec, ResponseBodyCodec::Protobuf);
        assert!(report.applied_body_rule_ids.contains(&owner), "{report:?}");
    }
    let changed = compare_payload(&policy, &source, &[8, 42, 16, 8], 200)?;
    assert!(!changed.passed);
    assert!(changed.applied_body_rule_ids.contains(&owner));
    assert!(
        changed
            .body_diagnosis
            .as_ref()
            .is_some_and(|d| d.configured && !d.used_for_verdict)
    );
    use ResponseDifferenceKind as K;
    for (malformed, cause) in [
        (&wrapped[..], K::BodyEnvelopeMismatch),
        (&[8, 0x80], K::BodyDecodeFailed),
    ] {
        let report = compare_payload(&policy, &source, malformed, 500)?;
        assert!(
            !report.passed && report.differences.len() >= 2,
            "{report:?}"
        );
        assert!(
            report
                .differences
                .iter()
                .any(|diff| diff.kind == K::StatusMismatch)
        );
        assert!(report.differences.iter().any(|diff| diff.kind == cause));
        assert!(!report.applied_body_rule_ids.contains(&owner));
        assert!(report.unused_applicable_body_rule_ids.contains(&owner));
    }
    assert!(compare_payload(&policy, &[8, 0x80], &source, 200).is_err());
    Ok(())
}

#[test]
fn overlapping_private_response_layouts_share_one_preparation_per_installation() -> Result<()> {
    let rule = |pair: &Arc<Pair>, part| -> Result<_> {
        let mut codecs = CodecRegistry::default();
        codecs.register(pair.clone())?;
        let ctx = AuthoringContext {
            compilation: traffic_policy_compiler::CompilationContext {
                policies: &Default::default(),
                codecs: &codecs,
            },
            admit_native: &|_| Ok(()),
        };
        let input = format!(
            r#"format: traffic-policy/v3
api:
  GET /pairs:
    response:
      body: {{codec: {{kind: test.pair, width: 2, part: {part}}}}}
"#
        );
        let doc =
            authoring::document::deserialize(serde_yaml::Deserializer::from_str(&input), &ctx)?;
        ctx.compile_native(doc.rules[0].as_native().unwrap())
    };
    let owner = Arc::new(Pair::default());
    let left = rule(&owner, "left")?;
    let right = rule(&owner, "right")?;
    let foreign = rule(&Arc::new(Pair::default()), "right")?;
    let start = owner.prepares.load(Ordering::Relaxed);
    let select = |rules: &[&CompiledNativeRule]| {
        NativeResponseContext::from_rules(rules, Path::new("."), Path::new("."))
    };
    let first = select(&[&left, &right])?;
    let second = select(&[&right, &left])?;
    assert_eq!(owner.prepares.load(Ordering::Relaxed) - start, 1);
    assert!(Arc::ptr_eq(
        first.codec.as_ref().unwrap(),
        second.codec.as_ref().unwrap()
    ));
    assert!(select(&[&left, &foreign]).is_err());
    assert!(select(&[&right, &foreign]).is_err());
    assert!(
        first
            .compare_encoded(&[7, 9], &[7, 9], &[], clocks())?
            .passed()
    );
    assert!(
        !second
            .compare_encoded(&[7, 9], &[7, 8], &[], clocks())?
            .passed()
    );
    assert_eq!(owner.decodes.load(Ordering::Relaxed), 3);
    Ok(())
}
