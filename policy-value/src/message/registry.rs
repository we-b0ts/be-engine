//! Application-owned bindings reuse one semantic rule across native locations.
use crate::MessageRules;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use traffic_value::codec::FieldBinding as CodecField;

use anyhow::{Result, ensure};

use super::*;

pub use traffic_protocol::evidence::MessageSide;

/// A session can reuse validated explicit layouts. Automatic recognition
/// always runs against the same installation and the actual Source bytes.
pub trait MessageCodecs {
    fn registry(&self) -> &CodecRegistry;
    fn plan(&self, codec: &Codec) -> Result<CodecPlan> {
        CodecPlan::compile(codec, self.registry())
    }
}

impl MessageCodecs for CodecRegistry {
    fn registry(&self) -> &CodecRegistry {
        self
    }
}

#[derive(Clone, Default)]
pub struct BindingRegistry {
    codecs: CodecRegistry,
    rules: BTreeMap<String, Arc<ValueRule>>,
    bindings: BTreeMap<String, MessageRules>,
    layouts: HashMap<Codec, Layout>,
}

#[derive(Clone)]
struct Layout {
    plan: CodecPlan,
    fields: BTreeMap<String, CodecField>,
}

impl MessageCodecs for BindingRegistry {
    fn registry(&self) -> &CodecRegistry {
        &self.codecs
    }
    fn plan(&self, codec: &Codec) -> Result<CodecPlan> {
        match self.layouts.get(codec) {
            Some(layout) => Ok(layout.plan.clone()),
            None => CodecPlan::compile(codec, &self.codecs),
        }
    }
}

impl std::fmt::Debug for BindingRegistry {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("BindingRegistry")
            .field("protocols", &self.bindings.keys().collect::<Vec<_>>())
            .field("rules", &self.rules.keys().collect::<Vec<_>>())
            .finish()
    }
}

impl BindingRegistry {
    pub fn new(codecs: CodecRegistry) -> Self {
        Self {
            codecs,
            ..Self::default()
        }
    }

    pub fn is_empty(&self) -> bool {
        self.bindings.is_empty()
    }
    pub fn codecs(&self) -> &CodecRegistry {
        &self.codecs
    }

    pub fn signature(&self) -> Result<Vec<u8>> {
        let rules = self
            .rules
            .iter()
            .map(|(name, rule)| Ok((name.as_str(), contract_signature(&rule.contract)?)))
            .collect::<Result<_>>()?;
        let bindings = self
            .bindings
            .iter()
            .map(|(protocol, rules)| {
                (
                    protocol.as_str(),
                    ProtocolSignature {
                        request: rules.request.iter().map(BindingSignature::from).collect(),
                        response: rules.response.iter().map(BindingSignature::from).collect(),
                        rebase_time: &rules.rebase_time,
                    },
                )
            })
            .collect();
        Ok(serde_json::to_vec(&RegistrySignature {
            codecs: self.codecs.descriptors().collect(),
            rules,
            bindings,
        })?)
    }

    pub fn register(
        &mut self,
        protocol: &str,
        side: MessageSide,
        binding: RuleBinding,
        rebase_time: bool,
    ) -> Result<()> {
        ensure!(
            !protocol.is_empty() && !binding.rule.id.is_empty(),
            "native binding identity is empty"
        );
        if let Some(existing) = self.rules.get(&binding.rule.id) {
            ensure!(
                existing.contract == binding.rule.contract,
                "one value rule has conflicting semantics"
            );
        }
        if rebase_time {
            ensure!(
                side == MessageSide::Response
                    && binding
                        .rule
                        .contract
                        .unconditional()
                        .time()
                        .is_some_and(|time| time.relation
                            == traffic_contract::rule::TimeRelation::PreserveOffset),
                "time rebasing requires a preserve_offset response field"
            );
        }
        traffic_contract::path::validate_pointer(&binding.pointer, true)?;
        self.register_field(protocol, side, &binding)?;
        self.rules
            .insert(binding.rule.id.clone(), binding.rule.clone());
        let bindings = self.bindings.entry(protocol.into()).or_default();
        if rebase_time {
            bindings.rebase_time.insert(binding.rule.id.clone());
        }
        match side {
            MessageSide::Request => bindings.request.push(binding),
            MessageSide::Response => bindings.response.push(binding),
        }
        Ok(())
    }

    fn register_field(
        &mut self,
        protocol: &str,
        side: MessageSide,
        binding: &RuleBinding,
    ) -> Result<()> {
        let rules = self.for_protocol(protocol);
        let peers = match side {
            MessageSide::Request => &rules.request,
            MessageSide::Response => &rules.response,
        };
        let plan = self.plan(&binding.codec)?;
        let codec = plan.prepared();
        let layout = self.layouts.get(&binding.codec);
        let field = match layout.and_then(|layout| layout.fields.get(&binding.pointer)) {
            Some(field) => field.clone(),
            None => codec.bind_field(&binding.pointer)?,
        };
        for peer in peers.iter().filter(|p| p.selector == binding.selector) {
            ensure!(
                peer.codec == binding.codec,
                "one native selector has conflicting content codecs"
            );
            let claimed = layout
                .and_then(|layout| layout.fields.get(&peer.pointer))
                .context("native binding has no prepared field")?;
            ensure!(
                !codec.fields_overlap(&peer.pointer, claimed, &binding.pointer, &field)?,
                "native rules {:?} and {:?} claim overlapping fields {:?} and {:?}",
                peer.rule.id,
                binding.rule.id,
                peer.pointer,
                binding.pointer,
            );
        }
        self.layouts
            .entry(binding.codec.clone())
            .or_insert_with(|| Layout {
                plan,
                fields: BTreeMap::new(),
            })
            .fields
            .insert(binding.pointer.clone(), field);
        Ok(())
    }

    pub fn for_protocol(&self, protocol: &str) -> &MessageRules {
        static EMPTY: MessageRules = MessageRules {
            request: Vec::new(),
            response: Vec::new(),
            rebase_time: BTreeSet::new(),
        };
        self.bindings.get(protocol).unwrap_or(&EMPTY)
    }
}

#[derive(serde::Serialize)]
struct RegistrySignature<'a> {
    codecs: Vec<traffic_value::codec::CodecDescriptor>,
    rules: BTreeMap<&'a str, Value>,
    bindings: BTreeMap<&'a str, ProtocolSignature<'a>>,
}

#[derive(serde::Serialize)]
struct ProtocolSignature<'a> {
    request: Vec<BindingSignature<'a>>,
    response: Vec<BindingSignature<'a>>,
    rebase_time: &'a BTreeSet<String>,
}

#[derive(serde::Serialize)]
struct BindingSignature<'a> {
    rule: &'a str,
    selector: &'a Value,
    codec: &'a Codec,
    pointer: &'a str,
}

impl<'a> From<&'a RuleBinding> for BindingSignature<'a> {
    fn from(binding: &'a RuleBinding) -> Self {
        Self {
            rule: &binding.rule.id,
            selector: &binding.selector,
            codec: &binding.codec,
            pointer: &binding.pointer,
        }
    }
}

fn contract_signature(contract: &FieldContract) -> Result<Value> {
    match contract {
        FieldContract::IdentityAnchor => Ok(serde_json::json!({"kind":"identity_anchor"})),
        FieldContract::Conditional { when, contract } => Ok(serde_json::json!({
            "kind":"conditional","when":when,"contract":contract_signature(contract)?
        })),
        FieldContract::Time { anchor, .. } | FieldContract::Duration { anchor, .. } => {
            let mut signature = serde_json::to_value(contract)?;
            signature
                .as_object_mut()
                .context("field contract has no object representation")?
                .insert("runtime_anchor".into(), serde_json::to_value(anchor)?);
            Ok(signature)
        }
        other => Ok(serde_json::to_value(other)?),
    }
}
