//! A separately registered format with two spellings for one physical slot.
//! The compiler cannot infer this relationship from logical JSON pointers.
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};

use anyhow::Result;
use traffic_policy::PolicyRegistry;
use traffic_policy_compiler::{CompilationContext, Rule, compiler, native_compile::ownership};
use traffic_value::{
    Value,
    codec::{
        CodecDescriptor, CodecProvider, CodecRegistry, FieldBinding, FieldSchema, Recognition,
        ValueCodec, ValueDocument,
    },
};

#[derive(Default)]
struct Slots {
    prepares: AtomicUsize,
    schema_calls: Arc<AtomicUsize>,
}

impl CodecProvider for Slots {
    fn descriptor(&self) -> CodecDescriptor {
        CodecDescriptor {
            id: "test.slots",
            version: 1,
        }
    }

    fn recognize(&self, _: &[u8], _: &Value) -> Result<Recognition> {
        Ok(Recognition::Unrecognized)
    }

    fn prepare(&self, _: &Value) -> Result<Arc<dyn ValueCodec>> {
        self.prepares.fetch_add(1, Ordering::Relaxed);
        Ok(Arc::new(PreparedSlots(self.schema_calls.clone())))
    }
}

struct PreparedSlots(Arc<AtomicUsize>);

impl ValueCodec for PreparedSlots {
    fn decode(&self, bytes: &[u8]) -> Result<Arc<dyn ValueDocument>> {
        traffic_codec_string::StringCodec.decode(bytes)
    }

    fn bind_field(&self, path: &str) -> Result<FieldBinding> {
        self.0.fetch_add(1, Ordering::Relaxed);
        let position = if path == "/serial" { "/id" } else { path };
        Ok(FieldBinding {
            schema: FieldSchema::Dynamic,
            position: position.into(),
        })
    }
}

fn rule(id: &str, paths: &[&str]) -> Rule {
    let contract = paths
        .iter()
        .map(|p| (p.to_string(), serde_json::json!({"kind":"exact"})))
        .collect::<serde_json::Map<_, _>>();
    serde_json::from_value(serde_json::json!({
        "id":id, "surface":"api.response", "match":{"api":"GET /value"},
        "slot":"body", "codec":"test.slots", "contract": contract,
        "proof":{"source":"source.rs:1","fact":"The payload uses named slot identifiers"}
    }))
    .unwrap()
}

#[test]
fn compile_once_and_resolve_each_logical_field_once() -> Result<()> {
    let mut codecs = CodecRegistry::default();
    let provider = Arc::new(Slots::default());
    codecs.register(provider.clone())?;
    let context = CompilationContext {
        codecs: &codecs,
        policies: &PolicyRegistry::default(),
    };
    compiler::compile_rule(&rule("one", &["/id", "/other"]), &context)?;
    assert_eq!(provider.prepares.load(Ordering::Relaxed), 1);
    assert_eq!(provider.schema_calls.load(Ordering::Relaxed), 2);
    Ok(())
}

#[test]
fn aliases_in_one_rule_cannot_own_the_same_wire_field() -> Result<()> {
    let mut codecs = CodecRegistry::default();
    codecs.register(Arc::new(Slots::default()))?;
    let context = CompilationContext {
        codecs: &codecs,
        policies: &PolicyRegistry::default(),
    };
    let result = compiler::compile_rule(&rule("one", &["/id", "/serial"]), &context);
    let error = result.expect_err("one physical field cannot have two owners");
    let message = format!("{error:#}");
    assert!(
        message.contains("/id") && message.contains("/serial"),
        "{message}"
    );
    Ok(())
}

#[test]
fn native_claims_and_rule_validation_agree_on_wire_aliases() -> Result<()> {
    let mut codecs = CodecRegistry::default();
    codecs.register(Arc::new(Slots::default()))?;
    let context = CompilationContext {
        codecs: &codecs,
        policies: &PolicyRegistry::default(),
    };
    for (path, valid) in [("/serial", false), ("/other", true)] {
        let rules = [
            compiler::compile_rule(&rule("one", &["/id"]), &context)?,
            compiler::compile_rule(&rule("two", &[path]), &context)?,
        ];
        assert_eq!(
            compiler::validate_rule_overlaps(&rules, &context).is_ok(),
            valid
        );
        assert_eq!(
            ownership::validate_field_claims(&rules, &[], &context).is_ok(),
            valid
        );
    }
    Ok(())
}

#[test]
fn conditional_peers_bind_once_without_claiming_their_storage() -> Result<()> {
    let mut codecs = CodecRegistry::default();
    let provider = Arc::new(Slots::default());
    codecs.register(provider.clone())?;
    let context = CompilationContext {
        codecs: &codecs,
        policies: &PolicyRegistry::default(),
    };
    let mut conditional = rule("one", &["/a", "/b"]);
    for contract in conditional.contract.values_mut() {
        *contract = serde_json::from_value(serde_json::json!({
            "kind":"conditional","when":{"relative_pointer":"../kind","equals":"label"},
            "contract":{"kind":"exact"}
        }))?;
    }
    let first = compiler::compile_rule(&conditional, &context)?;
    assert_eq!(provider.schema_calls.load(Ordering::Relaxed), 3);
    let second = compiler::compile_rule(&rule("two", &["/kind"]), &context)?;
    let rules = [first, second];
    compiler::validate_rule_overlaps(&rules, &context)?;
    ownership::validate_field_claims(&rules, &[], &context)?;
    assert_eq!(provider.schema_calls.load(Ordering::Relaxed), 4);
    assert_eq!(provider.prepares.load(Ordering::Relaxed), 2);
    Ok(())
}

#[test]
fn distinct_wire_fields_still_require_unambiguous_logical_paths() -> Result<()> {
    let mut codecs = CodecRegistry::default();
    codecs.register(Arc::new(Slots::default()))?;
    let context = CompilationContext {
        codecs: &codecs,
        policies: &PolicyRegistry::default(),
    };
    // /serial maps to /id, its logical descendant is a separate wire field.
    assert!(compiler::compile_rule(&rule("one", &["/serial", "/serial/part"]), &context).is_err());
    let rules = [
        compiler::compile_rule(&rule("one", &["/serial"]), &context)?,
        compiler::compile_rule(&rule("two", &["/serial/part"]), &context)?,
    ];
    assert!(ownership::validate_field_claims(&rules, &[], &context).is_err());
    Ok(())
}

#[test]
fn selected_claims_belong_to_one_installation() -> Result<()> {
    let mut first = CodecRegistry::default();
    first.register(Arc::new(Slots::default()))?;
    let mut other = CodecRegistry::default();
    other.register(Arc::new(Slots::default()))?;
    let context = CompilationContext {
        codecs: &first,
        policies: &PolicyRegistry::default(),
    };
    let local = compiler::compile_rule(&rule("one", &["/id"]), &context)?;
    let shared = first.clone();
    ownership::validate_field_claims(
        std::slice::from_ref(&local),
        &[],
        &CompilationContext {
            codecs: &shared,
            ..context
        },
    )?;
    let other_context = CompilationContext {
        codecs: &other,
        ..context
    };
    let foreign = compiler::compile_rule(&rule("two", &["/other"]), &other_context)?;
    assert!(ownership::validate_field_claims(&[local, foreign], &[], &context).is_err());
    Ok(())
}
