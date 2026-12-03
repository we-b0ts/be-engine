//! Recognize standard timestamp representations from the Source.
use super::*;

pub const DEFAULT_EPOCH_WINDOW_DAYS: u32 = 90;

pub fn recognize_timestamp(source: &Value, default_utc_offset: &str) -> Option<TimeContract> {
    recognize_timestamp_text(source.as_str()?, default_utc_offset)
}

pub fn recognize_timestamp_text(text: &str, default_utc_offset: &str) -> Option<TimeContract> {
    let format = timestamp_format(text)?;
    let utc_offset = matches!(
        format,
        TimestampFormat::Iso8601Naive
            | TimestampFormat::SqlDatetime
            | TimestampFormat::CalendarDate
    )
    .then(|| default_utc_offset.to_owned());
    let contract = observation_time(format, utc_offset);
    parse_time_value(&Value::String(text.to_owned()), &contract).ok()?;
    Some(contract)
}

/// Choose the only unit that places the integer near the recorded event.
pub fn recognize_epoch(value: i128, observed: i128, window_days: u32) -> Option<TimeContract> {
    let window = epoch_window(window_days);
    let mut units = [
        (TimestampFormat::UnixSeconds, 1_000_000_000),
        (TimestampFormat::UnixMilliseconds, 1_000_000),
        (TimestampFormat::UnixMicroseconds, 1_000),
        (TimestampFormat::UnixNanoseconds, 1),
    ]
    .into_iter()
    .filter(|&(_, unit)| {
        value
            .checked_mul(unit)
            .is_some_and(|nanos| nanos.abs_diff(observed) <= window)
    });
    let (format, _) = units.next()?;
    units
        .next()
        .is_none()
        .then(|| observation_time(format, None))
}

pub fn recognize_fractional_epoch_seconds(
    value: f64,
    observed: i128,
    window_days: u32,
) -> Option<TimeContract> {
    // Most decimal values are not epochs. Avoid normalizing those decimals
    // to exact nanoseconds unless they are near the observation.
    if (value - observed as f64 / 1_000_000_000.0).abs() > f64::from(window_days) * 86_400.0 + 1.0 {
        return None;
    }
    let value = Value::Number(serde_json::Number::from_f64(value)?);
    let nanos = crate::parse_timestamp(&value, crate::TimestampFormat::UnixSeconds, None).ok()?;
    (nanos.abs_diff(observed) <= epoch_window(window_days))
        .then(|| observation_time(TimestampFormat::UnixSeconds, None))
}

fn epoch_window(window_days: u32) -> u128 {
    u128::from(window_days) * 86_400 * 1_000_000_000
}

fn observation_time(format: TimestampFormat, utc_offset: Option<String>) -> TimeContract {
    TimeContract {
        format,
        relation: TimeRelation::PreserveOffset,
        anchor: TimeAnchor::Observation,
        utc_offset,
        clock_group: None,
        clock_scope: ClockScope::default(),
    }
}

pub fn timestamp_format(text: &str) -> Option<TimestampFormat> {
    let bytes = text.as_bytes();
    if bytes.len() == 16
        && bytes[8] == b'T'
        && bytes[15] == b'Z'
        && bytes[..8]
            .iter()
            .chain(&bytes[9..15])
            .all(u8::is_ascii_digit)
    {
        return Some(TimestampFormat::AmzDate);
    }
    if !(10..=35).contains(&bytes.len())
        || !bytes[..10]
            .iter()
            .enumerate()
            .all(|(index, byte)| match index {
                4 | 7 => *byte == b'-',
                _ => byte.is_ascii_digit(),
            })
    {
        return None;
    }
    if bytes.len() == 10 {
        return Some(TimestampFormat::CalendarDate);
    }
    if bytes.len() < 19
        || !matches!(bytes[10], b'T' | b't' | b' ')
        || !bytes[11..19]
            .iter()
            .enumerate()
            .all(|(index, byte)| match index {
                2 | 5 => *byte == b':',
                _ => byte.is_ascii_digit(),
            })
    {
        return None;
    }
    let zoned = bytes.last().is_some_and(|byte| matches!(byte, b'Z' | b'z'))
        || bytes.len() >= 25
            && matches!(bytes[bytes.len() - 6], b'+' | b'-')
            && bytes[bytes.len() - 3] == b':';
    if zoned {
        if !matches!(bytes[10], b'T' | b't') {
            return None;
        }
        let end = bytes.len()
            - if matches!(bytes[bytes.len() - 1], b'Z' | b'z') {
                1
            } else {
                6
            };
        fraction(&bytes[19..end]).then_some(TimestampFormat::Rfc3339)
    } else if fraction(&bytes[19..]) {
        match bytes[10] {
            b'T' => Some(TimestampFormat::Iso8601Naive),
            b' ' => Some(TimestampFormat::SqlDatetime),
            _ => None,
        }
    } else {
        None
    }
}

fn fraction(bytes: &[u8]) -> bool {
    bytes.is_empty()
        || (2..=10).contains(&bytes.len())
            && bytes[0] == b'.'
            && bytes[1..].iter().all(u8::is_ascii_digit)
}
