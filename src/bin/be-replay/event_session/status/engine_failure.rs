//! Recognize engine failures in current and legacy Replay results.

use traffic_e2e::E2eEventSessionResult;

pub(super) fn is_engine_failure(attempt: &E2eEventSessionResult) -> bool {
    attempt.events.failure.as_ref().is_some_and(|failure| {
        if failure["origin"] == "engine" {
            return true;
        }
        let Some(reason) = failure["reason"].as_str() else {
            return false;
        };

        matches!(
            reason,
            "recorded output sequence wait timed out"
                | "policy inference exceeds its bounded Source inventory"
                | "inferred value-field inventory exceeds its bound"
                | "response identity constraint bound exceeded"
        ) || (reason == "next recorded dependency request timed out"
            && failure["expected"]["kind"]
                .as_str()
                .is_some_and(|kind| kind != "request"))
            || (reason.starts_with("derived response violates its time contracts:")
                && reason.contains("contract comparison limit exceeded"))
            || skipped_timer_anchor(reason, failure["reported_sequence"].as_u64())
    })
}

fn skipped_timer_anchor(reason: &str, reported_sequence: Option<u64>) -> bool {
    // Legacy streaming Replay could drop a learned boundary with its excluded dependency.
    reason
        .strip_prefix("prepare Source Session event: Replay timer anchors [LearnedAt(")
        .and_then(|suffix| suffix.split_once(")] do not match Source event "))
        .and_then(|(anchor, _)| anchor.parse::<u64>().ok())
        .zip(reported_sequence)
        .is_some_and(|(anchor, reported)| anchor < reported)
}

pub(super) fn timer_anchor_mismatch(attempt: &E2eEventSessionResult) -> bool {
    attempt.events.failure.as_ref().is_some_and(|failure| {
        failure["reason"].as_str().is_some_and(|reason| {
            skipped_timer_anchor(reason, failure["reported_sequence"].as_u64())
        })
    })
}
