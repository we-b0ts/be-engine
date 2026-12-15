//! Escaped scalar cells and uncommon, named metadata.
use std::io::Write;

use anyhow::{Context, Result, ensure};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::Deserialize;
use serde_json::{Map, Value};
use traffic_model::observation::{RequestObservation, RequestScope};
use traffic_model::recording::identity::IdentityKind;
use traffic_protocol::capture::RecordingScalar;
use uuid::Uuid;

use crate::dependency_columns::{ReadTerms, WriteTerms};

pub(super) fn text(out: &mut Vec<u8>, value: &str) {
    const HEX: &[u8] = b"0123456789ABCDEF";
    if value.is_empty() {
        out.push(b'%');
        return;
    }
    for &byte in value.as_bytes() {
        if byte.is_ascii_whitespace()
            || byte.is_ascii_control()
            || matches!(byte, b'%' | b'[' | b']' | b'=')
            || (value.len() == 1 && matches!(byte, b'-' | b'~' | b'!'))
        {
            out.extend_from_slice(&[b'%', HEX[(byte >> 4) as usize], HEX[(byte & 15) as usize]]);
        } else {
            out.push(byte);
        }
    }
}

pub(super) fn untext(value: &str) -> Result<String> {
    if value == "%" {
        return Ok(String::new());
    }
    if !value.contains('%') {
        return Ok(value.to_owned());
    }
    let mut bytes = Vec::with_capacity(value.len());
    let mut input = value.as_bytes().iter().copied();
    let hex = |byte: Option<u8>| {
        byte.and_then(|byte| (byte as char).to_digit(16))
            .map(|digit| digit as u8)
            .context("invalid dependency escape")
    };
    while let Some(byte) = input.next() {
        bytes.push(if byte == b'%' {
            (hex(input.next())? << 4) | hex(input.next())?
        } else {
            byte
        });
    }
    Ok(String::from_utf8(bytes)?)
}

pub(super) fn scalar(
    out: &mut Vec<u8>,
    value: Option<&Value>,
    kind: RecordingScalar,
) -> Result<()> {
    match value {
        None => out.push(b'-'),
        Some(Value::Null) => out.push(b'~'),
        Some(Value::String(value)) if kind == RecordingScalar::Text => text(out, value),
        Some(Value::Number(value))
            if kind == RecordingScalar::Integer && (value.is_u64() || value.is_i64()) =>
        {
            write!(out, "{value}")?;
        }
        Some(Value::Bool(value)) if kind == RecordingScalar::Boolean => {
            out.push(if *value { b'1' } else { b'0' });
        }
        Some(_) => anyhow::bail!("dependency value does not match its declared scalar type"),
    }
    Ok(())
}

pub(super) fn read_scalar(value: &str, kind: RecordingScalar) -> Result<Option<Value>> {
    Ok(match (value, kind) {
        ("-", _) => None,
        ("~", _) => Some(Value::Null),
        (_, RecordingScalar::Text) => Some(Value::String(untext(value)?)),
        (_, RecordingScalar::Integer) => {
            let number: serde_json::Number = value.parse()?;
            ensure!(
                number.is_u64() || number.is_i64(),
                "invalid dependency integer"
            );
            Some(Value::Number(number))
        }
        ("1", RecordingScalar::Boolean) => Some(Value::Bool(true)),
        ("0", RecordingScalar::Boolean) => Some(Value::Bool(false)),
        _ => anyhow::bail!("invalid dependency boolean"),
    })
}

pub(super) fn named(
    out: &mut Vec<u8>,
    prefix: &str,
    map: &Map<String, Value>,
    terms: &WriteTerms,
) -> Result<()> {
    for (key, value) in map {
        out.push(b' ');
        out.extend_from_slice(prefix.as_bytes());
        text(out, key);
        out.push(b'=');
        if let Some(delta) = terms.relative(key, value) {
            write!(out, "t{delta}")?;
            continue;
        }
        match value {
            Value::Null => out.push(b'~'),
            Value::Bool(value) => out.push(if *value { b'+' } else { b'-' }),
            Value::String(value) if matches!(key.as_str(), "observed_case" | "admitted_case") => {
                out.push(b's');
                let value = value.parse().map_or_else(
                    |_| value.clone(),
                    |id| IdentityKind::Case.display(terms.recording_id(), id),
                );
                text(out, &value);
            }
            Value::String(value) => {
                out.push(b's');
                text(out, value);
            }
            Value::Number(value) => write!(out, "n{value}")?,
            _ => {
                if prefix == "n."
                    && key == "observation"
                    && let Ok(observation) = RequestObservation::deserialize(value)
                {
                    write_observation(out, observation, terms.recording_id())?;
                } else {
                    out.push(b'j');
                    text(out, &serde_json::to_string(value)?);
                }
            }
        }
    }
    Ok(())
}

pub(super) fn read_named(value: &str, terms: &ReadTerms, epoch: Uuid) -> Result<Value> {
    Ok(match value {
        "~" => Value::Null,
        "+" => Value::Bool(true),
        "-" => Value::Bool(false),
        _ => {
            let (tag, data) = value.split_at_checked(1).context("missing metadata type")?;
            match tag {
                "s" => Value::String(untext(data)?),
                "n" => Value::Number(data.parse()?),
                "t" => terms.clock(data.parse()?)?,
                "o" => read_observation(data, epoch)?,
                "@" => terms.term(data.parse()?)?,
                "j" => serde_json::from_str(&untext(data)?)?,
                _ => anyhow::bail!("invalid dependency metadata type"),
            }
        }
    })
}

// Task and operation UUIDs, followed by an optional Case request sequence.
// Only externally assigned Case IDs require a full UUID.
// Unpadded Base64 keeps the binary IDs in one whitespace-safe TSV token.
fn write_observation(
    out: &mut Vec<u8>,
    observation: RequestObservation,
    epoch: Uuid,
) -> Result<()> {
    let mut ids = [0; 48];
    ids[..16].copy_from_slice(observation.task_id.as_bytes());
    ids[16..32].copy_from_slice(observation.operation_id.as_bytes());
    let len = match observation.scope {
        RequestScope::Process => 32,
        RequestScope::Case { case_id } => {
            if let Some(seq) = IdentityKind::Case.sequence(epoch, case_id) {
                ids[32..40].copy_from_slice(&seq.to_le_bytes());
                40
            } else {
                ids[32..].copy_from_slice(case_id.as_bytes());
                48
            }
        }
    };
    let mut encoded = [0; 64];
    let n = URL_SAFE_NO_PAD.encode_slice(&ids[..len], &mut encoded)?;
    out.push(b'o');
    out.extend_from_slice(&encoded[..n]);
    Ok(())
}

fn read_observation(data: &str, epoch: Uuid) -> Result<Value> {
    let mut ids = [0; 48];
    let scope = match URL_SAFE_NO_PAD.decode_slice(data, &mut ids)? {
        32 => RequestScope::Process,
        40 => {
            let seq = u64::from_le_bytes(ids[32..40].try_into()?);
            ensure!(seq != 0, "invalid Case request sequence");
            RequestScope::Case {
                case_id: IdentityKind::Case.bridge(epoch, seq),
            }
        }
        48 => RequestScope::Case {
            case_id: Uuid::from_slice(&ids[32..])?,
        },
        _ => anyhow::bail!("invalid dependency observation length"),
    };
    Ok(serde_json::to_value(RequestObservation {
        scope,
        task_id: Uuid::from_slice(&ids[..16])?,
        operation_id: Uuid::from_slice(&ids[16..32])?,
    })?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;
    use traffic_protocol::capture::RecordingLayout;

    #[test]
    fn unique_operations_leave_room_for_late_layouts() -> Result<()> {
        let epoch = Uuid::from_u128(123);
        let mut terms = WriteTerms::new(Utc::now(), epoch, Uuid::nil());
        let header = terms.take_pending();
        let read = ReadTerms::decode(&header)?;
        let mut out = Vec::new();
        for n in 1..=4096 {
            let scope = if n == 1 {
                RequestScope::Case {
                    case_id: IdentityKind::Case.bridge(epoch, 745),
                }
            } else if n % 2 == 0 {
                RequestScope::Process
            } else {
                RequestScope::Case {
                    case_id: Uuid::from_u128(73),
                }
            };
            let observation = serde_json::to_value(RequestObservation {
                task_id: Uuid::from_u128(19),
                operation_id: Uuid::from_u128(n),
                scope,
            })?;
            let map = Map::from_iter([("observation".into(), observation)]);
            out.clear();
            named(&mut out, "n.", &map, &terms)?;
            let token = std::str::from_utf8(&out)?
                .strip_prefix(" n.observation=")
                .unwrap();
            assert_eq!(
                token.len(),
                if n == 1 {
                    55
                } else if n % 2 == 0 {
                    44
                } else {
                    65
                }
            );
            assert_eq!(read_named(token, &read, epoch)?, map["observation"]);
        }
        let map = Map::from_iter([("extra".into(), serde_json::json!({"x":["a b", "%"]}))]);
        out.clear();
        named(&mut out, "n.", &map, &terms)?;
        let token = std::str::from_utf8(&out)?
            .strip_prefix(" n.extra=")
            .unwrap();
        assert_eq!(read_named(token, &read, epoch)?, map["extra"]);
        assert!(read_named("oAQ", &read, epoch).is_err());
        assert!(read_named("o!", &read, epoch).is_err());
        assert!(terms.take_pending().is_empty());
        terms.declare(RecordingLayout {
            protocol: "http",
            variant: "",
            event_type: "http_exchange",
            use_dependency_id: true,
            fields: &[],
            request_fields: &[],
            response_fields: &[],
        })?;
        let read = ReadTerms::decode(&[header, terms.take_pending()].concat())?;
        read.layout("http", "")?;
        Ok(())
    }
}
