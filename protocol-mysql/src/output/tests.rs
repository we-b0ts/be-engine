use super::*;
use serde_json::json;

fn recorded(status: &str) -> RecordedMysqlResponse {
    serde_json::from_value(json!({
        "status":status, "server_status":3, "affected_rows":2, "last_insert_id":9,
        "error_code":1205,"error_message":"fixture failure",
        "columns":[{"name":"id","family":"integer","sql_type":"INT"}],
        "rows":[[{"kind":"integer","value":1}],[{"kind":"integer","value":2}]]
    }))
    .unwrap()
}

#[tokio::test]
async fn native_resultsets_expose_finite_headers_rows_and_the_real_protocol_end() {
    for encoding in [ResultRowEncoding::Text, ResultRowEncoding::Binary] {
        let response = recorded("resultset");
        let mut output = response_output(&response, encoding);
        assert_eq!(output.part_count(), 2);
        let mut boundaries = Vec::new();
        let mut complete = Vec::new();
        let mut wire = Vec::new();
        while let Some(chunk) = output.next().unwrap() {
            boundaries.push(chunk.boundary);
            complete.push(chunk.complete);
            wire.extend_from_slice(&chunk.bytes);
        }
        assert_eq!(
            boundaries,
            [
                OutputBoundary::Headers,
                OutputBoundary::Headers,
                OutputBoundary::Headers,
                OutputBoundary::Part,
                OutputBoundary::Part,
                OutputBoundary::FramingEnd
            ]
        );
        assert_eq!(complete, [false, false, true, true, true, true]);
        let mut bytes = wire.as_slice();
        let mut packets = Vec::new();
        while let Some(packet) = crate::read_packet(&mut bytes).await.unwrap() {
            packets.push(packet);
        }
        assert_eq!(
            packets
                .iter()
                .map(|packet| packet.sequence_id)
                .collect::<Vec<_>>(),
            [1, 2, 3, 4, 5, 6]
        );
        assert_eq!(packets[2].payload, eof_payload_with_status(3));
        assert_eq!(packets[5].payload, eof_payload_with_status(3));
        for (packet, row) in packets[3..5].iter().zip(&response.rows) {
            let expected = match encoding {
                ResultRowEncoding::Text => text_row_payload(row).unwrap(),
                ResultRowEncoding::Binary => binary_row_payload(&response.columns, row).unwrap(),
            };
            assert_eq!(packet.payload, expected);
        }
    }
}

fn response_output(
    response: &RecordedMysqlResponse,
    encoding: ResultRowEncoding,
) -> ResponseOutput<'_> {
    super::response(response, encoding, 3)
}

#[test]
fn only_the_final_resultset_marks_its_eof_as_framing() {
    let mut response = recorded("resultset");
    response.rows.clear();
    for (flags, end) in [
        (0, OutputBoundary::FramingEnd),
        (
            crate::types::SERVER_MORE_RESULTS_EXISTS,
            OutputBoundary::End,
        ),
        (
            crate::types::SERVER_STATUS_CURSOR_EXISTS,
            OutputBoundary::End,
        ),
    ] {
        response.server_status = Some(flags);
        let mut output = response_output(&response, ResultRowEncoding::Text);
        assert_eq!(output.part_count(), 0);
        let mut boundaries = Vec::new();
        while let Some(chunk) = output.next().unwrap() {
            if chunk.complete {
                boundaries.push(chunk.boundary);
            }
        }
        assert_eq!(boundaries, [OutputBoundary::Headers, end]);
    }
}

#[tokio::test]
async fn ordinary_native_statuses_retain_one_complete_output_and_original_error_encoding() {
    for (status, leading) in [
        ("ok", 0),
        ("error", 255),
        ("unknown", 255),
        ("resultset", 255),
    ] {
        let mut response = recorded(status);
        response.columns.clear();
        let mut output = response_output(&response, ResultRowEncoding::Text);
        assert_eq!(output.part_count(), 0);
        let chunk = output.next().unwrap().unwrap();
        assert_eq!(chunk.boundary, OutputBoundary::End);
        assert!(chunk.complete);
        let packet = crate::read_packet(&mut chunk.bytes.as_ref())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(packet.sequence_id, 1);
        assert_eq!(packet.payload[0], leading);
        if status == "error" {
            assert_eq!(packet.payload, err_payload(1205, "fixture failure"));
        }
        assert!(output.next().unwrap().is_none());
    }
}

#[tokio::test]
async fn metadata_then_error_roundtrips_without_a_row_or_success_terminator() {
    let mut response = recorded("error");
    response.rows.clear();
    let mut output = response_output(&response, ResultRowEncoding::Text);
    let mut packets = Vec::new();
    let mut boundaries = Vec::new();
    while let Some(chunk) = output.next().unwrap() {
        if chunk.complete {
            boundaries.push(chunk.boundary);
        }
        packets.push(
            crate::read_packet(&mut chunk.bytes.as_ref())
                .await
                .unwrap()
                .unwrap(),
        );
    }
    assert_eq!(boundaries, [OutputBoundary::Headers, OutputBoundary::End]);
    assert_eq!(packets.len(), 4);
    assert_eq!(packets[3].sequence_id, 4);
    assert_eq!(packets[3].payload, err_payload(1205, "fixture failure"));
    let mut request = crate::semantic::SemanticRequest {
        command: "COM_QUERY".into(),
        sql: Some("SELECT id FROM t".into()),
        statement_id: None,
        params: None,
        packets,
        parse_warnings: vec![],
    };
    let parsed = crate::semantic::SemanticSession::new(4096).parse_response(
        &mut request,
        "error",
        Some(1205),
        Some("fixture failure".into()),
    );
    assert!(request.parse_warnings.is_empty());
    assert_eq!(parsed.columns[0].name, "id");
    assert_eq!(parsed.error_code, Some(1205));
    assert!(parsed.server_status.is_none());
}
