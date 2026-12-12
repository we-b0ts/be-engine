//! Source determines temporal representation independently of clock tolerance.
use super::{TimeError, TimestampFormat};
use serde_json::Value;

pub fn validate(source: &Value, target: &Value, format: TimestampFormat) -> Result<(), TimeError> {
    if matches!(
        format,
        TimestampFormat::UnixSeconds
            | TimestampFormat::UnixMilliseconds
            | TimestampFormat::UnixMicroseconds
            | TimestampFormat::UnixNanoseconds
    ) {
        return super::validate_numeric_category(source, target);
    }
    let (Some(source), Some(target)) = (source.as_str(), target.as_str()) else {
        return Err(TimeError::InvalidValue);
    };
    let (source, target) = if format == TimestampFormat::Rfc3339 {
        let (Some((source, source_zone)), Some((target, target_zone))) =
            (rfc3339_parts(source), rfc3339_parts(target))
        else {
            return Err(TimeError::RepresentationChanged);
        };
        if source_zone != target_zone {
            return Err(TimeError::RepresentationChanged);
        }
        (source, target)
    } else {
        (source, target)
    };
    let same = source.len() == target.len()
        && source
            .bytes()
            .zip(target.bytes())
            .all(|(a, b)| (a.is_ascii_digit() && b.is_ascii_digit()) || a == b);
    if !same {
        return Err(TimeError::RepresentationChanged);
    }
    Ok(())
}

fn rfc3339_parts(value: &str) -> Option<(&str, &str)> {
    let (whole_seconds, suffix) = value.split_at_checked(19)?;
    let zone = match suffix.strip_prefix('.') {
        Some(fraction) => {
            let zone = fraction.trim_start_matches(|c: char| c.is_ascii_digit());
            if zone.len() == fraction.len() {
                return None;
            }
            zone
        }
        None => suffix,
    };
    Some((whole_seconds, zone))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::declaration::{parse_time_pair, recognize_timestamp_text};
    use serde_json::json;

    #[test]
    fn rfc3339_parses_different_fraction_widths_at_full_precision() {
        for (source, target, difference_nanos) in [
            (
                "2026-01-01T01:02:03.723+08:00",
                "2026-01-01T01:02:03.723000+08:00",
                0,
            ),
            ("2026-01-01T01:02:03Z", "2026-01-01T01:02:03.000Z", 0),
            (
                "2026-01-01T01:02:03.723Z",
                "2026-01-01T01:02:03.123456Z",
                599_544_000,
            ),
        ] {
            let config = recognize_timestamp_text(source, "+00:00").unwrap();
            let (source_nanos, target_nanos) =
                parse_time_pair(&json!(source), &json!(target), &config).unwrap();
            assert_eq!(source_nanos - target_nanos, difference_nanos);
        }

        let source = "2026-01-01T01:02:03.723Z";
        let config = recognize_timestamp_text(source, "+00:00").unwrap();
        for invalid in ["2026-01-01T01:02:03.Z", "2026-01-01T01:02:03.72xZ"] {
            assert!(parse_time_pair(&json!(source), &json!(invalid), &config).is_err());
        }
    }

    #[test]
    fn other_text_timestamps_preserve_fraction_width_and_rfc3339_preserves_zone() {
        for (source, target, format) in [
            (
                "2026-01-01T01:02:03Z",
                "2027-01-01T01:02:03+00:00",
                TimestampFormat::Rfc3339,
            ),
            (
                "2026-01-01T01:02:03+08:00",
                "2027-01-01T01:02:03+09:00",
                TimestampFormat::Rfc3339,
            ),
            (
                "2026-01-01T01:02:03.123",
                "2027-01-01T01:02:03",
                TimestampFormat::Iso8601Naive,
            ),
            (
                "2026-01-01 01:02:03",
                "2027-01-01 01:02:03.0",
                TimestampFormat::SqlDatetime,
            ),
        ] {
            assert_eq!(
                validate(&json!(source), &json!(target), format),
                Err(TimeError::RepresentationChanged)
            );
        }
        assert!(
            validate(
                &json!("2026-01-01T01:02:03.123+08:00"),
                &json!("2027-02-03T04:05:06.456+08:00"),
                TimestampFormat::Rfc3339
            )
            .is_ok()
        );
    }
}
