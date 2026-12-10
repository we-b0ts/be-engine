//! Serialize MySQL request evidence using the already projected SQL and values.
use super::RequestMessage;
use serde::{Serialize, Serializer};
use serde_json::Value;
use std::collections::BTreeMap;
use traffic_protocol::message::{ProjectedMessage, ProjectedValue, RequestValueEvidence};

pub(super) fn encode(
    request: &RequestMessage,
    projected: &ProjectedMessage,
) -> anyhow::Result<Vec<u8>> {
    Ok(serde_json::to_vec(&RequestEvidence {
        command: &request.command,
        database: request.database.as_deref(),
        sql_shape: sql_shape(projected),
        values: Values(&projected.values),
    })?)
}

pub(super) fn sql_shape(projected: &ProjectedMessage) -> Option<&[Value]> {
    projected.structure["sql"]
        .as_array()
        .filter(|shape| shape.len() <= 512)
        .map(Vec::as_slice)
}

#[derive(Serialize)]
struct RequestEvidence<'a> {
    command: &'a str,
    database: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    sql_shape: Option<&'a [Value]>,
    values: Values<'a>,
}

struct Values<'a>(&'a BTreeMap<String, ProjectedValue>);

impl Serialize for Values<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_seq(
            self.0.iter().map(|(location, value)| {
                RequestValueEvidence::new(location.as_str(), &value.bytes)
            }),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use traffic_protocol::message::ProtocolMessage;

    #[test]
    fn encoded_evidence_matches_the_legacy_payload() -> anyhow::Result<()> {
        let statements = [
            "SELECT id FROM users WHERE name = 'Linda' AND id IN (4, 1)".to_owned(),
            format!("SELECT {}1", "1, ".repeat(280)),
        ];
        for sql in statements {
            let request = RequestMessage {
                observation: None,
                command: "COM_QUERY".into(),
                sql: Some(sql),
                params: None,
                database: Some("test".into()),
                username: None,
            };
            let legacy = request.evidence(&serde_json::json!({"kind":"request"}))?;
            assert_eq!(
                request.encode_request_evidence(&request.project()?)?,
                serde_json::to_vec(&legacy)?
            );
        }
        Ok(())
    }
}
