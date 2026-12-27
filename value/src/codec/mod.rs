//! Open content recognition, preparation and lossless document access.
use std::{borrow::Cow, sync::Arc};

use anyhow::Result;

use crate::Value;

mod registry;
pub use crate::schema::{FieldSchema, ValueType};
pub use registry::{CodecIdentity, CodecProbe, CodecRegistry, PreparedCodec, RecognizedSource};

#[derive(Debug, Clone, serde::Serialize)]
pub struct CodecDescriptor {
    pub id: &'static str,
    pub version: u32,
}

/// Recognition is based on Source bytes and available format metadata. A
/// candidate can request metadata without claiming a definite decoding plan.
#[derive(Debug, Clone)]
pub enum Recognition {
    Unrecognized,
    Candidate {
        reason: String,
    },
    Recognized {
        confidence: u16,
        configuration: Value,
    },
}

pub trait CodecProvider: Send + Sync {
    fn descriptor(&self) -> CodecDescriptor;
    fn recognize(&self, source: &[u8], metadata: &Value) -> Result<Recognition>;

    /// Maximum confidence for a fallback whose recognition is infallible.
    /// Selection can skip this probe when an installed codec scores higher.
    fn fallback_recognition_limit(&self) -> Option<u16> {
        None
    }

    /// Whether Source recognition can read the dependency message's native
    /// structure or value location.
    fn uses_native_recognition_metadata(&self) -> bool {
        true
    }

    /// A provider that decodes while recognizing may return that document
    /// alongside a definite recognition. The registry retains it only if
    /// this provider wins selection.
    fn recognize_source(
        &self,
        source: &[u8],
        metadata: &Value,
    ) -> Result<(Recognition, Option<Arc<dyn ValueDocument>>)> {
        Ok((self.recognize(source, metadata)?, None))
    }

    fn prepare(&self, configuration: &Value) -> Result<Arc<dyn ValueCodec>>;
    fn merge(&self, configurations: &[&Value]) -> Result<Value> {
        let first = configurations
            .first()
            .ok_or_else(|| anyhow::anyhow!("codec merge has no configurations"))?;
        anyhow::ensure!(
            configurations
                .iter()
                .all(|configuration| configuration == first),
            "selected rules disagree on codec configuration"
        );
        Ok((*first).clone())
    }
}

/// A provider resolves both type and storage location from one prepared layout.
/// Positions must be stable across compatible configurations of this codec.
/// The default comparison treats them as pointer paths with wildcard segments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FieldBinding {
    pub schema: FieldSchema,
    pub position: String,
}

pub trait ValueCodec: Send + Sync {
    /// Explicitly accept a named response envelope recognized by the carrier.
    /// Raw payloads are always sent directly to the selected decoder.
    fn accepts_response_envelope(&self, _name: &str) -> bool {
        false
    }

    fn bind_field(&self, path: &str) -> Result<FieldBinding> {
        Ok(FieldBinding {
            schema: FieldSchema::Dynamic,
            position: path.into(),
        })
    }

    /// Receives two previously bound positions, including across rule boundaries.
    fn fields_overlap(&self, left: &str, right: &str) -> Result<bool> {
        Ok(crate::path::overlaps(left, right))
    }

    fn decode(&self, bytes: &[u8]) -> Result<Arc<dyn ValueDocument>>;

    /// Decode for read-only consumers that never encode or compare the wire.
    /// The logical view and validation must be identical to `decode`.
    fn decode_value(&self, bytes: &[u8]) -> Result<Value> {
        Ok(self.decode(bytes)?.value().clone())
    }
}

/// Result of comparing a wire value without decoding a second document.
/// An inconclusive result requires the normal codec path.
#[derive(Debug, PartialEq, Eq)]
pub enum WireComparison {
    Equal,
    Different {
        pointer: String,
        reason: &'static str,
    },
    Inconclusive,
}

/// Codecs keep native wire details behind this interface. An execution caller
/// observes logical fields and delegates derived encoding to the same owner.
pub trait ValueDocument: Send + Sync {
    /// A positive proof permits reuse of this document's logical view. The
    /// caller still owns wire integrity, protocol checks and observations.
    fn compare_wire(&self, _target: &[u8], _max_nodes: usize) -> WireComparison {
        WireComparison::Inconclusive
    }

    fn value(&self) -> &Value;
    fn original_bytes(&self) -> &[u8];
    fn comparison_view<'a>(&'a self, selected: &[String]) -> Cow<'a, Value>;
    /// Project decoded scalar positions while retaining unknown wire data.
    fn positional_comparison_view<'a>(&'a self, selected: &[String]) -> Cow<'a, Value> {
        self.comparison_view(selected)
    }
    fn position_path(&self, _pointer: &str) -> Option<&str> {
        None
    }
    /// True when accepted logical paths must also be selected in the wire view.
    fn retains_unselected_encoding(&self) -> bool {
        false
    }
    fn encode(&self, logical: &Value, allowed: &[String]) -> Result<Vec<u8>>;

    fn transform(&self, logical: &Value, selected: &[String]) -> Result<Vec<u8>> {
        let changed = crate::transformation_paths(self.value(), logical, selected)?;
        self.encode(logical, &changed)
    }
}
