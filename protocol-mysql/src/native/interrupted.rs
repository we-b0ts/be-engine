//! The confirmed wire prefix of a text SELECT ending at client EOF.
use crate::recorded::{RecordedMysqlExchange, RecordedMysqlResponse};
use anyhow::{Context, Result, ensure};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use bytes::Bytes;
use traffic_protocol::output::{BufferedOutput, OutputBoundary, OutputChunk, OutputStream};

pub(super) fn request(record: &RecordedMysqlExchange) -> bool {
    record.command == "COM_QUERY"
        && record.params.as_ref().is_none_or(Vec::is_empty)
        && record.sql.as_deref().is_some_and(|sql| {
            crate::session_control::read::classify(sql)
                == crate::session_control::read::Effect::ReadOnly
        })
        && record.outcome.validate().is_ok()
        && record.outcome.termination().is_some_and(|t| {
            t.side == traffic_model::TerminationSide::Client
                && t.scope != traffic_model::TerminationScope::Stream
        })
        && record.parse_warnings.iter().all(|warning| {
            matches!(
                warning.as_str(),
                "bidirectional half-close sequence requires multiple termination observations"
                    | "MySQL response write failed after an unknown delivery prefix"
            )
        })
}

pub(super) fn output(response: &RecordedMysqlResponse) -> Result<Box<dyn OutputStream>> {
    ensure!(
        response.status == "client_terminated"
            && !response.rows_truncated
            && response.columns.is_empty()
            && response.rows.is_empty()
            && response.error_code.is_none()
            && response.server_status.is_none(),
        "invalid interrupted MySQL read"
    );
    let mut chunks = Vec::new();
    let mut header_len = 0;
    for (index, part) in response.wire_prefix.iter().enumerate() {
        let packet = &part.packet;
        ensure!(
            !packet.truncated && packet.encoding == "base64",
            "incomplete MySQL packet"
        );
        let bytes = STANDARD.decode(&packet.data)?;
        ensure!(
            bytes.len() > 4
                && u32::from_le_bytes([bytes[0], bytes[1], bytes[2], 0]) as usize
                    == bytes.len() - 4
                && bytes[3] == (index + 1) as u8,
            "bad MySQL packet header"
        );
        if index == 0 {
            let (columns, end) =
                crate::read_lenenc_int(&bytes, 4).context("missing MySQL column count")?;
            ensure!(
                end == bytes.len() && (1..=65535).contains(&columns),
                "invalid MySQL column count"
            );
            header_len = columns as usize + 2;
        }
        if index + 1 == header_len {
            ensure!(bytes[4] == 0xfe && bytes.len() < 13, "missing metadata EOF");
        }
        if index >= header_len {
            ensure!(
                bytes[4] != 0xff && !(bytes[4] == 0xfe && bytes.len() < 13),
                "unexpected MySQL terminal"
            );
        }
        chunks.push(OutputChunk {
            bytes: Bytes::from(bytes),
            boundary: if index < header_len {
                OutputBoundary::Headers
            } else {
                OutputBoundary::Part
            },
            complete: index + 1 >= header_len,
        });
    }
    ensure!(chunks.len() >= header_len, "partial MySQL column metadata");
    let parts = chunks.len() - header_len;
    chunks.push(OutputChunk {
        bytes: Bytes::new(),
        boundary: OutputBoundary::ClientTermination,
        complete: true,
    });
    Ok(Box::new(BufferedOutput::new(parts, chunks)))
}

pub(super) fn wait_close<'a>(
    reader: &'a mut Option<&mut (dyn tokio::io::AsyncRead + Send + Unpin)>,
) -> traffic_protocol::connection::NativeFuture<'a, ()> {
    use anyhow::bail;
    Box::pin(async move {
        use tokio::io::AsyncReadExt;
        let reader = reader.as_mut().context("missing MySQL reader")?;
        match reader.read(&mut [0u8; 1]).await {
            Ok(0) => Ok(()),
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::ConnectionReset
                        | std::io::ErrorKind::UnexpectedEof
                        | std::io::ErrorKind::ConnectionAborted
                ) =>
            {
                Ok(())
            }
            Err(e) => Err(e.into()),
            Ok(_) => bail!("expected client close after interrupted MySQL read"),
        }
    })
}
#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn interrupted_select_preserves_headers_and_rows_without_an_end_packet() {
        let packets = [
            [1, 0, 0, 1, 1],
            [1, 0, 0, 2, 3],
            [1, 0, 0, 3, 254],
            [1, 0, 0, 4, 0],
        ];
        let prefix=packets.map(|p| json!({"offset_ms":0,"packet":{"encoding":"base64","data":STANDARD.encode(p),"truncated":false}}));
        let mut response:RecordedMysqlResponse=serde_json::from_value(json!({"status":"client_terminated","wire_prefix":prefix,"rows_truncated":false,"columns":[],"rows":[]})).unwrap();
        use traffic_protocol::connection::NativeProtocol;
        let decode = crate::native::Native.session_response_decoder().unwrap();
        let stored = decode(&json!({"event_type":"mysql_exchange","response":response})).unwrap();
        assert!(crate::native::unchanged_output(stored.as_ref()).is_some());
        let mut out = output(&response).unwrap();
        assert_eq!(out.part_count(), 1);
        for (i, p) in packets.iter().enumerate() {
            let chunk = out.next().unwrap().unwrap();
            assert_eq!(chunk.bytes.as_ref(), p);
            assert_eq!(chunk.complete, i >= 2);
        }
        assert_eq!(
            out.next().unwrap().unwrap().boundary,
            OutputBoundary::ClientTermination
        );
        assert!(out.next().unwrap().is_none());
        response.wire_prefix[1].packet.truncated = true;
        assert!(output(&response).is_err());
        response.wire_prefix.remove(1);
        assert!(output(&response).is_err());
    }
}
