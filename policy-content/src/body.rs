//! Bounded structured body evidence and pure configured content comparison.
use crate::{docx, model::ResponseBodyAssertionReport, protobuf, time::RequestTimes};
use anyhow::{Context, Result, ensure};
use traffic_policy_schema::response::{ResponseBodyCodec, ResponseBodyRuleMatch};
type BodyRecognizer = fn(&[u8]) -> bool;

pub use crate::binary_body::BodyEnvelope;

/// Only unwrap an envelope when the selected implementation accepts it. The
/// actual field decoder retains responsibility for validating the payload.
pub fn response_payload<'a>(
    codec: &traffic_value::codec::PreparedCodec,
    bytes: &'a [u8],
) -> (BodyEnvelope, &'a [u8]) {
    if codec.accepts_response_envelope(BodyEnvelope::SimpleByteArray.as_str())
        && let Some(payload) = crate::binary_body::simple_payload(bytes)
    {
        return (BodyEnvelope::SimpleByteArray, payload);
    }
    (BodyEnvelope::Raw, bytes)
}

pub fn diagnose(
    policies: &traffic_policy::PolicyRegistry,
    expected: &[u8],
    actual: &[u8],
    codec: ResponseBodyCodec,
) -> Result<ResponseBodyAssertionReport> {
    match codec {
        ResponseBodyCodec::Protobuf => {
            compare_protobuf(expected, actual, false).map(|(_, report)| report)
        }
        ResponseBodyCodec::Hessian2 => anyhow::bail!("Hessian2 response comparison is disabled"),
        ResponseBodyCodec::Docx => docx::diagnose_docx(policies, expected, actual),
        codec => anyhow::bail!("unsupported structured response body codec {codec:?}"),
    }
}

pub fn evaluate(
    policies: &traffic_policy::PolicyRegistry,
    rule: &ResponseBodyRuleMatch,
    expected: &[u8],
    actual: &[u8],
    times: RequestTimes,
) -> Result<(bool, ResponseBodyAssertionReport)> {
    ensure!(
        rule.unordered_paths.is_empty() && rule.unordered_joined_string_paths.is_empty(),
        "unordered body policies were retired; preserve Source order in Target with brz-collections"
    );
    match &rule.codec {
        ResponseBodyCodec::Protobuf => compare_protobuf(expected, actual, true),
        ResponseBodyCodec::Hessian2 => anyhow::bail!("Hessian2 response comparison is disabled"),
        ResponseBodyCodec::Docx => {
            docx::evaluate_docx(policies, expected, actual, &rule.docx_timestamps, times)
                .context("failed to apply configured DOCX response-body rule")
        }
        codec => anyhow::bail!("unsupported configured response-body codec {codec:?}"),
    }
}

fn compare_protobuf(
    expected: &[u8],
    actual: &[u8],
    configured: bool,
) -> Result<(bool, ResponseBodyAssertionReport)> {
    let (envelope, equal, differences) = protobuf::compare(expected, actual)?;
    let codec = ResponseBodyCodec::Protobuf;
    let report = ResponseBodyAssertionReport {
        codec: codec.clone(),
        envelope: envelope.as_str().into(),
        configured,
        used_for_verdict: configured,
        codec_candidates: vec![codec],
        unordered_path_candidates: Vec::new(),
        unordered_joined_string_candidates: Vec::new(),
        differences: differences.into_iter().map(Into::into).collect(),
        candidates_explain_all_differences: false,
        order_only: false,
    };
    Ok((equal, report))
}

/// The native carrier declares its content representation before value comparison.
pub fn compare_declared(
    policies: &traffic_policy::PolicyRegistry,
    codec: ResponseBodyCodec,
    expected: &[u8],
    actual: &[u8],
) -> Result<(bool, ResponseBodyAssertionReport)> {
    let rule = ResponseBodyRuleMatch {
        id: String::new(),
        api: String::new(),
        codec,
        unordered_paths: vec![],
        unordered_joined_string_paths: vec![],
        docx_timestamps: vec![],
    };
    let (matched, mut diagnosis) =
        evaluate(policies, &rule, expected, actual, RequestTimes::default())?;
    diagnosis.configured = false;
    Ok((matched, diagnosis))
}

/// Ambiguous recognition remains visible in the diagnostic candidate list.
pub fn discover(
    policies: &traffic_policy::PolicyRegistry,
    expected: &[u8],
    actual: &[u8],
) -> Result<Option<ResponseBodyAssertionReport>> {
    let recognizers: &[(ResponseBodyCodec, BodyRecognizer)] = &[
        (ResponseBodyCodec::Protobuf, protobuf::is_protobuf_body),
        (ResponseBodyCodec::Docx, docx::is_docx_body),
    ];
    let candidates = recognizers
        .iter()
        .filter(|(_, recognizes)| recognizes(expected) && recognizes(actual))
        .map(|(codec, _)| codec.clone())
        .collect::<Vec<_>>();
    let Some(codec) = candidates.first() else {
        return Ok(None);
    };
    let mut diagnosis = diagnose(policies, expected, actual, codec.clone())?;
    diagnosis.codec_candidates = candidates;
    Ok(Some(diagnosis))
}
