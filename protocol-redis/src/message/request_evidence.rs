//! Serialize Redis request evidence directly from RESP arguments in wire order.
use super::{RequestMessage, location};
use bytes::Bytes;
use serde::{Serialize, Serializer};
use traffic_protocol::message::RequestValueEvidence;

pub(super) fn encode(request: &RequestMessage) -> anyhow::Result<Vec<u8>> {
    Ok(serde_json::to_vec(&RequestEvidence {
        arguments: Arguments(&request.args),
        command: &request.command,
        database: request.database,
    })?)
}

#[derive(Serialize)]
struct RequestEvidence<'a> {
    arguments: Arguments<'a>,
    command: &'a str,
    database: i64,
}

struct Arguments<'a>(&'a [Bytes]);

impl Serialize for Arguments<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_seq(
            self.0
                .iter()
                .enumerate()
                .map(|(index, bytes)| RequestValueEvidence::new(location(index), bytes)),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use traffic_protocol::message::ProtocolMessage;

    #[test]
    fn encoded_evidence_preserves_argument_order_and_binary_bytes() -> anyhow::Result<()> {
        let request = RequestMessage {
            observation: None,
            command: "MGET".into(),
            args: (0..12)
                .map(|index| Bytes::from(vec![index, 0xff]))
                .collect(),
            resp_version: 2,
            database: 8,
            username: None,
        };
        let legacy = request.evidence(&serde_json::json!({"kind":"request"}))?;
        assert_eq!(
            request.encode_request_evidence(&request.project()?)?,
            serde_json::to_vec(&legacy)?
        );
        Ok(())
    }
}
