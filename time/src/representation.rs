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
    let (source, target) = if matches!(
        format,
        TimestampFormat::Rfc3339 | TimestampFormat::Iso8601Naive
    ) {
        let (Some((source, source_zone)), Some((target, target_zone))) =
            (datetime_parts(source), datetime_parts(target))
        else {
            return Err(TimeError::RepresentationChanged);
        };
        if source_zone != target_zone
            || (format == TimestampFormat::Iso8601Naive && !source_zone.is_empty())
        {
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

fn datetime_parts(value: &str) -> Option<(&str, &str)> {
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
    fn iso_datetimes_compare_different_fraction_widths_at_full_precision() {
        for (source, target, difference_nanos) in [
            (
                "2026-01-01T01:02:03.723+08:00",
                "2026-01-01T01:02:03.723000+08:00",
                0,
            ),
            ("2026-01-01T01:02:03Z", "2026-01-01T01:02:03.000Z", 0),
            ("2026-01-01T01:02:03.000", "2026-01-01T01:02:03", 0),
            ("2026-01-01T01:02:03", "2026-01-01T01:02:03.000000001", -1),
            (
                "2026-01-01T01:02:03.123456",
                "2026-01-01T01:02:03.123456789",
                -789,
            ),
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
    fn datetime_separators_zones_and_sql_fraction_width_stay_strict() {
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
                "2027-01-01T01:02:03Z",
                TimestampFormat::Iso8601Naive,
            ),
            (
                "2026-01-01T01:02:03",
                "2027-01-01 01:02:03.123",
                TimestampFormat::Iso8601Naive,
            ),
            (
                "2026-01-01T01:02:03",
                "2027-01-01T01:02:03.",
                TimestampFormat::Iso8601Naive,
            ),
            (
                "20260101T010203Z",
                "20270101T010203.000Z",
                TimestampFormat::AmzDate,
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
