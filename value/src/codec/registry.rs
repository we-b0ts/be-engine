use std::{collections::BTreeMap, sync::Arc};

use anyhow::{Context, Result, ensure};

use super::{CodecDescriptor, CodecProvider, FieldBinding, Recognition, ValueCodec, ValueDocument};
use crate::Value;

#[derive(Clone, Default)]
pub struct CodecRegistry {
    providers: BTreeMap<String, InstalledCodec>,
    uses_native_recognition_metadata: bool,
}

#[derive(Clone)]
struct InstalledCodec {
    provider: Arc<dyn CodecProvider>,
    fallback_limit: Option<u16>,
}

/// Retain the installed implementation while prepared groups refer to its identity.
#[derive(Clone)]
pub struct CodecIdentity(Arc<dyn CodecProvider>);

impl PartialEq for CodecIdentity {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}

impl Eq for CodecIdentity {}

#[derive(Debug, Clone)]
pub struct CodecProbe {
    pub descriptor: CodecDescriptor,
    pub recognition: Recognition,
}

pub struct RecognizedSource {
    pub codec: PreparedCodec,
    pub document: Option<Arc<dyn ValueDocument>>,
}

impl CodecRegistry {
    /// Registries cloned from one installation share its prepared plans. Equal
    /// descriptor names and versions alone cannot establish that relationship.
    pub fn owns(&self, prepared: &PreparedCodec) -> bool {
        self.providers
            .get(prepared.descriptor.id)
            .is_some_and(|installed| Arc::ptr_eq(&installed.provider, &prepared.provider.0))
    }

    pub fn installation_identity(&self, id: &str) -> Option<CodecIdentity> {
        self.providers
            .get(id)
            .map(|codec| CodecIdentity(codec.provider.clone()))
    }

    pub fn register(&mut self, provider: Arc<dyn CodecProvider>) -> Result<()> {
        let descriptor = provider.descriptor();
        ensure!(!descriptor.id.is_empty(), "codec identity is empty");
        ensure!(descriptor.version > 0, "codec version is zero");
        ensure!(
            !self.providers.contains_key(descriptor.id),
            "duplicate codec registration {:?}",
            descriptor.id
        );
        self.uses_native_recognition_metadata |= provider.uses_native_recognition_metadata();
        self.providers.insert(
            descriptor.id.into(),
            InstalledCodec {
                fallback_limit: provider.fallback_recognition_limit(),
                provider,
            },
        );
        Ok(())
    }

    pub fn uses_native_recognition_metadata(&self) -> bool {
        self.uses_native_recognition_metadata
    }

    pub fn descriptors(&self) -> impl Iterator<Item = CodecDescriptor> + '_ {
        self.providers
            .values()
            .map(|codec| codec.provider.descriptor())
    }

    pub fn prepare(&self, id: &str, configuration: &Value) -> Result<PreparedCodec> {
        self.prepare_owned(id, configuration.clone())
    }

    pub fn prepare_owned(&self, id: &str, configuration: Value) -> Result<PreparedCodec> {
        let provider = &self
            .providers
            .get(id)
            .with_context(|| format!("codec {id:?} is not installed"))?
            .provider;
        PreparedCodec::new(provider, configuration)
    }
    pub fn merge(&self, id: &str, configurations: &[&Value]) -> Result<Value> {
        self.providers
            .get(id)
            .with_context(|| format!("codec {id:?} is not installed"))?
            .provider
            .merge(configurations)
    }

    pub fn fields_overlap(
        &self,
        id: &str,
        left_configuration: &Value,
        left_path: &str,
        right_configuration: &Value,
        right_path: &str,
    ) -> Result<bool> {
        let codec = self.prepare(id, left_configuration)?;
        let left = codec.bind_field(left_path)?;
        let right = if right_configuration == left_configuration {
            codec.bind_field(right_path)?
        } else {
            self.prepare(id, right_configuration)?
                .bind_field(right_path)?
        };
        codec.fields_overlap(left_path, &left, right_path, &right)
    }

    pub fn recognize(&self, source: &[u8], metadata: &Value) -> Result<PreparedCodec> {
        self.try_recognize(source, metadata)?
            .context("no installed codec recognizes the Source value")
    }

    pub fn try_recognize(&self, source: &[u8], metadata: &Value) -> Result<Option<PreparedCodec>> {
        Ok(self
            .select_source(source, metadata, false)?
            .map(|selected| selected.codec))
    }

    pub fn try_recognize_source(
        &self,
        source: &[u8],
        metadata: &Value,
    ) -> Result<Option<RecognizedSource>> {
        self.select_source(source, metadata, true)
    }

    fn select_source(
        &self,
        source: &[u8],
        metadata: &Value,
        retain_document: bool,
    ) -> Result<Option<RecognizedSource>> {
        ensure!(
            source.len() <= crate::MAX_VALUE_BYTES,
            "payload exceeds the 64 MiB codec limit"
        );
        let mut best: Option<(u16, _, _, _)> = None;
        let mut ambiguous = false;
        for codec in self.providers.values() {
            if let Some(limit) = codec.fallback_limit
                && best.as_ref().is_some_and(|(highest, ..)| *highest > limit)
            {
                continue;
            }
            let provider = &codec.provider;
            let (recognition, document) = if retain_document {
                provider.recognize_source(source, metadata)?
            } else {
                (provider.recognize(source, metadata)?, None)
            };
            if let Recognition::Recognized {
                confidence,
                configuration,
            } = recognition
            {
                match best.as_ref().map(|(highest, ..)| confidence.cmp(highest)) {
                    None | Some(std::cmp::Ordering::Greater) => {
                        best = Some((confidence, provider, configuration, document));
                        ambiguous = false;
                    }
                    Some(std::cmp::Ordering::Equal) => ambiguous = true,
                    Some(std::cmp::Ordering::Less) => {}
                }
            }
        }
        let Some((_, provider, configuration, document)) = best else {
            return Ok(None);
        };
        ensure!(!ambiguous, "Source value has ambiguous codec recognition");
        Ok(Some(RecognizedSource {
            codec: PreparedCodec::new(provider, configuration)?,
            document,
        }))
    }

    pub fn inspect(&self, source: &[u8], metadata: &Value) -> Result<Vec<CodecProbe>> {
        ensure!(
            source.len() <= crate::MAX_VALUE_BYTES,
            "payload exceeds the 64 MiB codec limit"
        );
        self.providers
            .values()
            .map(|codec| {
                Ok(CodecProbe {
                    descriptor: codec.provider.descriptor(),
                    recognition: codec.provider.recognize(source, metadata)?,
                })
            })
            .collect()
    }
}

#[derive(Clone)]
pub struct PreparedCodec {
    provider: CodecIdentity,
    descriptor: CodecDescriptor,
    configuration: Option<Arc<Value>>,
    codec: Arc<dyn ValueCodec>,
}

impl std::fmt::Debug for PreparedCodec {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("PreparedCodec")
            .field("id", &self.descriptor.id)
            .field("version", &self.descriptor.version)
            .finish()
    }
}

impl PreparedCodec {
    fn new(provider: &Arc<dyn CodecProvider>, configuration: Value) -> Result<Self> {
        let codec = provider.prepare(&configuration)?;
        let configuration = match configuration {
            Value::Null => None,
            configuration => Some(Arc::new(configuration)),
        };
        Ok(Self {
            provider: CodecIdentity(provider.clone()),
            descriptor: provider.descriptor(),
            configuration,
            codec,
        })
    }

    pub fn descriptor(&self) -> &CodecDescriptor {
        &self.descriptor
    }

    pub fn configuration(&self) -> &Value {
        self.configuration.as_deref().unwrap_or(&Value::Null)
    }

    /// Equal names alone cannot authorize sharing between two installations.
    pub fn same_layout(&self, other: &Self) -> bool {
        self.provider == other.provider && self.configuration == other.configuration
    }

    /// Combine selected payload declarations through their original owner.
    /// A private installation need not be visible in any global catalog.
    pub fn merged<'a>(&'a self, others: impl IntoIterator<Item = &'a Self>) -> Result<Self> {
        let mut inputs = vec![self.configuration()];
        for other in others {
            ensure!(
                self.provider == other.provider,
                "selected plans use different codec installations"
            );
            let next = other.configuration();
            if !inputs.contains(&next) {
                inputs.push(next);
            }
        }
        if inputs.len() == 1 {
            return Ok(self.clone());
        }
        let configuration = self.provider.0.merge(&inputs)?;
        Self::new(&self.provider.0, configuration)
    }

    pub fn accepts_response_envelope(&self, name: &str) -> bool {
        self.codec.accepts_response_envelope(name)
    }

    pub fn bind_field(&self, path: &str) -> Result<FieldBinding> {
        self.codec.bind_field(path)
    }

    /// A projected field has to be unambiguous in both the logical tree and
    /// the physical payload. A format may expose either kind of alias.
    pub fn fields_overlap(
        &self,
        left_path: &str,
        left: &FieldBinding,
        right_path: &str,
        right: &FieldBinding,
    ) -> Result<bool> {
        if self.codec.fields_overlap(&left.position, &right.position)? {
            return Ok(true);
        }
        Ok((left.position != left_path || right.position != right_path)
            && crate::path::overlaps(left_path, right_path))
    }

    pub fn decode(&self, bytes: &[u8]) -> Result<Arc<dyn ValueDocument>> {
        check_size(bytes)?;
        self.codec.decode(bytes)
    }

    pub fn decode_value(&self, bytes: &[u8]) -> Result<Value> {
        check_size(bytes)?;
        self.codec.decode_value(bytes)
    }
}

fn check_size(bytes: &[u8]) -> Result<()> {
    ensure!(
        bytes.len() <= crate::MAX_VALUE_BYTES,
        "payload exceeds the 64 MiB codec limit"
    );
    Ok(())
}
