//! Primary-response adapter for the same value contracts used by dependencies.
use super::*;
use crate::value_codec::{CodecPlan, DecodedValue};
use crate::value_contract::json::AnchorClocks;
#[cfg(test)]
mod global_tests;
#[cfg(test)]
mod tests;

/// Only a complete JSON document selected by the codec registry can share
/// its views across optional-field checks and the global comparison.
pub(super) struct JsonBodies {
    pub(super) source: DecodedValue,
    pub(super) target: Option<DecodedValue>,
}

impl JsonBodies {
    pub(super) fn decode(source: &[u8], target: &[u8]) -> Option<Self> {
        // Keep streams, scalar payloads and other encoded formats on the
        // carrier-specific path. Full JSON validation still belongs to the codec.
        if !matches!(
            source.iter().find(|b| !b.is_ascii_whitespace()),
            Some(b'{' | b'[')
        ) {
            return None;
        }
        let (codec, Some(document)) = CodecPlan::try_recognize_source(
            source,
            &traffic_value::Value::Null,
            traffic_extensions::codecs(),
        )
        .ok()??
        else {
            return None;
        };
        if document.codec_id() != "json" {
            return None;
        }
        let actual = if target == source {
            None
        } else {
            Some(codec.decode(target).ok()?)
        };
        Some(Self {
            source: document,
            target: actual,
        })
    }
}

pub(super) fn compare(
    global: Option<&crate::policy::CompiledJsonPolicy>,
    source: &AssertionBody,
    target: &AssertionBody,
    decoded: Option<JsonBodies>,
    clocks: AnchorClocks,
    report: &mut ResponseAssertionCaseReport,
) -> Result<()> {
    let global = global.context("global JSON field strategy missing")?;
    let mut comparison = if let Some(decoded) = decoded {
        report.body_codec = ResponseBodyCodec::Json;
        let mut comparison = crate::value_contract::global::compare_decoded(
            &decoded.source,
            decoded.target.as_ref().unwrap_or(&decoded.source),
            global,
            &[],
            clocks,
        )?;
        comparison
            .inferences
            .scope(Some(decoded.source.codec_id()), None, None);
        comparison
    } else {
        let (source_payload, target_payload) = (source.body(), target.body());
        let codec = crate::value_codec::try_recognize(source_payload, &traffic_value::Value::Null)?;
        report.body_codec = if codec
            .as_ref()
            .is_some_and(|codec| codec.declaration().is_ok_and(|codec| codec.id() == "json"))
        {
            ResponseBodyCodec::Json
        } else {
            ResponseBodyCodec::ExactBytes
        };
        let mut comparison = match crate::value_contract::global::compare(
            source_payload,
            target_payload,
            global,
            &[],
            clocks,
        ) {
            Ok(comparison) => comparison,
            Err(_)
                if codec
                    .as_ref()
                    .is_some_and(|codec| codec.decode(target_payload).is_err()) =>
            {
                // A complete primary response can carry a body outside the Source
                // codec. Preserve the response and its independent status evidence.
                report
                    .differences
                    .push(ResponseDifference::body_value_mismatch());
                return Ok(());
            }
            Err(error) => return Err(error),
        };
        if let Some(codec) = codec.and_then(|codec| codec.declaration().ok()) {
            comparison.inferences.scope(Some(codec.id()), None, None);
        }
        comparison
    };
    comparison.scope_identity_positions(&["primary-response"]);
    report.identity_pairs.extend(comparison.identity_pairs());
    report.inferences.merge(comparison.inferences);
    report.applied_body_rule_ids.extend(comparison.evaluated);
    for diff in comparison.differences {
        report.differences.push(contract_difference(diff));
    }
    if let Some(difference) = source.type_difference(target) {
        report.differences.push(difference);
    }
    if !source.gateway_metadata_matches(target) {
        report
            .differences
            .push(ResponseDifference::gateway_metadata_mismatch());
    }
    Ok(())
}

/// Preserve domain diagnostics without exposing payloads or private key errors.
pub(super) fn contract_difference(
    diff: crate::value_contract::json::Difference,
) -> ResponseDifference {
    use ResponseDifferenceKind as K;
    let mut difference = ResponseDifference::body_value_mismatch();
    difference.pointer = diff.pointer;
    let jwt = [
        K::JwtAlgorithmMismatch,
        K::JwtSignatureInvalid,
        K::JwtClaimsMismatch,
        K::JwtTimeMismatch,
        K::JwtNonceMismatch,
        K::JwtUrlMismatch,
        K::JwtExpiryMismatch,
        K::JwtInvalid,
        K::TimeReferenceMissing,
    ];
    difference.kind = jwt
        .into_iter()
        .find(|kind| diff.reason.contains(&format!("{kind:?}")))
        .unwrap_or_else(|| match diff.reason.as_str() {
            "authenticated nonce bijection changed" => K::JwtNonceMismatch,
            "field presence changed" => K::MissingActual,
            "unexpected field" => K::UnexpectedActual,
            "array cardinality changed" => K::ArrayLengthMismatch,
            "generated contract rejected value: InvalidType" => K::GeneratedFieldNotScalar,
            "unordered requires two arrays" => K::UnorderedFieldNotArray,
            "unordered multiset changed" => K::UnorderedArrayContentMismatch,
            "joined collection requires two strings" => K::UnorderedJoinedStringFieldNotString,
            "joined multiset changed" => K::UnorderedJoinedStringContentMismatch,
            reason
                if reason.contains("ReferenceMissing")
                    || reason == "time relation requires independent source and target anchors" =>
            {
                K::TimeReferenceMissing
            }
            reason
                if reason.contains("OutsideWindow")
                    || reason == "timestamp is outside the fixed five-second anchor window" =>
            {
                K::TimestampOutsideRequestWindow
            }
            reason
                if reason.contains("DeltaMismatch")
                    || reason.contains("RelationshipMismatch")
                    || reason.contains("CalendarDayMismatch")
                    || reason == "time difference does not preserve the anchor difference"
                    || reason == "time parameter relationship changed"
                    || reason == "calendar date does not preserve its local day relation to the observation clock" =>
            {
                K::DurationDeltaMismatch
            }
            reason
                if reason.contains("NumericCategoryChanged")
                    || reason.contains("InvalidValue")
                    || reason == "timestamp numeric category changed"
                    || reason == "invalid time value"
                    || reason == "timestamp representation changed from Source format" =>
            {
                K::TimeFieldInvalid
            }
            _ => K::ValueMismatch,
        });
    difference
}
