//! Plaintext traffic bytes with encryption only at configured HTTP header values.
use std::borrow::Cow;

use super::*;
use crate::request_headers::evidence::HeaderValueRange;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged, deny_unknown_fields)]
pub enum StoredPayload {
    Plaintext(Plaintext),
    Headers {
        parts: Vec<Part>,
    },
    Encrypted {
        #[serde(alias = "encrypted_target")]
        encrypted: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Plaintext {
    encoding: Encoding,
    data: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
enum Encoding {
    Utf8,
    Base64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Part {
    Plaintext { value: Plaintext },
    Header { name: String, encrypted: String },
}

impl Plaintext {
    fn capture(bytes: &[u8]) -> Self {
        let (encoding, data) = encode_plaintext(bytes);
        Self {
            encoding,
            data: data.into_owned(),
        }
    }

    fn read(&self) -> Result<Vec<u8>> {
        match self.encoding {
            Encoding::Utf8 => Ok(self.data.as_bytes().to_vec()),
            Encoding::Base64 => Ok(STANDARD.decode(&self.data)?),
        }
    }
}

fn encode_plaintext(bytes: &[u8]) -> (Encoding, Cow<'_, str>) {
    // Keep escaped text within the same chunk budget as Base64.
    if let Ok(text) = std::str::from_utf8(bytes) {
        let growth: usize = bytes
            .iter()
            .map(|&byte| match byte {
                b'"' | b'\\' | b'\x08' | b'\x0c' | b'\n' | b'\r' | b'\t' => 1,
                0..=31 => 5,
                _ => 0,
            })
            .sum();
        if bytes.len() + growth <= bytes.len().div_ceil(3) * 4 {
            return (Encoding::Utf8, Cow::Borrowed(text));
        }
    }
    (Encoding::Base64, Cow::Owned(STANDARD.encode(bytes)))
}

#[derive(Serialize)]
struct PlaintextEnvelope<'a> {
    id: &'a str,
    encoding: Encoding,
    data: &'a str,
}

pub(super) fn encode_blob(
    frame: &mut Vec<u8>,
    id: &str,
    bytes: &[u8],
    offset: usize,
    headers: &[HeaderValueRange],
    context: &Path,
) -> Result<()> {
    frame.clear();
    if headers
        .iter()
        .any(|header| header.range.start.max(offset) < header.range.end.min(offset + bytes.len()))
    {
        serde_json::to_writer(
            &mut *frame,
            &super::v2::BlobEnvelope {
                id: id.into(),
                payload: StoredPayload::capture(bytes, offset, headers, context)?,
            },
        )?;
    } else {
        let (encoding, data) = encode_plaintext(bytes);
        serde_json::to_writer(
            &mut *frame,
            &PlaintextEnvelope {
                id,
                encoding,
                data: &data,
            },
        )?;
    }
    frame.push(b'\n');
    Ok(())
}

impl StoredPayload {
    pub fn capture(
        bytes: &[u8],
        offset: usize,
        ranges: &[HeaderValueRange],
        context: &Path,
    ) -> Result<Self> {
        let end = offset + bytes.len();
        let mut cursor = 0;
        let mut parts = Vec::new();
        for header in ranges {
            let start = header.range.start.max(offset);
            let stop = header.range.end.min(end);
            if start >= stop {
                continue;
            }
            let start = start - offset;
            let stop = stop - offset;
            if cursor < start {
                parts.push(Part::Plaintext {
                    value: Plaintext::capture(&bytes[cursor..start]),
                });
            }
            parts.push(Part::Header {
                name: header.name.clone(),
                encrypted: crate::request_headers::encrypt_evidence(
                    context,
                    &header_label(&header.name),
                    &bytes[start..stop],
                )?,
            });
            cursor = stop;
        }
        if parts.is_empty() {
            return Ok(Self::Plaintext(Plaintext::capture(bytes)));
        }
        if cursor < bytes.len() {
            parts.push(Part::Plaintext {
                value: Plaintext::capture(&bytes[cursor..]),
            });
        }
        Ok(Self::Headers { parts })
    }

    pub fn read(&self, context: &Path, legacy_label: &str) -> Result<Vec<u8>> {
        match self {
            Self::Plaintext(value) => value.read(),
            Self::Encrypted { encrypted } => {
                crate::request_headers::decrypt_evidence(context, legacy_label, encrypted)
            }
            Self::Headers { parts } => {
                let mut bytes = Vec::new();
                for part in parts {
                    bytes.extend(match part {
                        Part::Plaintext { value } => value.read()?,
                        Part::Header { name, encrypted } => {
                            crate::request_headers::decrypt_evidence(
                                context,
                                &header_label(name),
                                encrypted,
                            )?
                        }
                    });
                }
                Ok(bytes)
            }
        }
    }
}

fn header_label(name: &str) -> String {
    format!("evidence-request-header/v1/{name}")
}

#[cfg(test)]
mod tests;
