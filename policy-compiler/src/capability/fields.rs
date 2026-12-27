//! Resolve each logical selector once against the installed codec. Conditional
//! siblings participate in type checks without claiming ownership of the peer.
use std::collections::BTreeMap;

use anyhow::{Result, ensure};
use traffic_value::codec::{FieldBinding, PreparedCodec};

use crate::{CompilationContext, FieldContract};

pub(crate) type Claims = BTreeMap<String, FieldBinding>;

pub(crate) struct FieldBindings<'a> {
    codec: &'a PreparedCodec,
    fields: Claims,
}

impl<'a> FieldBindings<'a> {
    pub fn new(codec: &'a PreparedCodec) -> Self {
        Self {
            codec,
            fields: BTreeMap::new(),
        }
    }

    fn resolve(&mut self, pointer: &str) -> Result<&FieldBinding> {
        if !self.fields.contains_key(pointer) {
            self.fields
                .insert(pointer.to_owned(), self.codec.bind_field(pointer)?);
        }
        Ok(&self.fields[pointer])
    }

    pub fn validate(
        &mut self,
        path: &str,
        contract: &FieldContract,
        context: &CompilationContext<'_>,
    ) -> Result<()> {
        let contract = if let FieldContract::Conditional { when, contract } = contract {
            let pointer = when
                .peer_pointer(path)
                .ok_or_else(|| anyhow::anyhow!("conditional field has no parent"))?;
            let sibling = self.resolve(&pointer)?;
            for expected in when.values() {
                let expected = serde_json::from_value(serde_json::to_value(expected)?)?;
                ensure!(
                    sibling.schema.accepts_literal(&expected),
                    "Source condition and declared sibling types disagree"
                );
            }
            contract.as_ref()
        } else {
            contract
        };
        let binding = self.resolve(path)?;
        if let Some(definition) = contract.registered_definition(false) {
            context
                .policies
                .prepare_definition(&definition)?
                .validate_schema(&binding.schema)?;
        }
        Ok(())
    }

    pub fn into_claims(mut self, fields: &BTreeMap<String, FieldContract>) -> Claims {
        if self.fields.len() != fields.len() {
            self.fields
                .retain(|pointer, _| fields.contains_key(pointer));
        }
        self.fields
    }
}
