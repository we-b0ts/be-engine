//! Reject numeric tokens that serde_json would silently round. Decimal spelling
//! may differ (1.10 == 11e-1), but distinct exact decimal values never collapse.
pub(super) fn preserves_decimal_tokens(mut bytes: &[u8]) -> bool {
    while let Some((&byte, rest)) = bytes.split_first() {
        match byte {
            b'"' => {
                // The JSON decoder reports unterminated strings and invalid escapes.
                let Some(after) = after_string(rest) else {
                    return true;
                };
                bytes = after;
            }
            b'-' | b'0'..=b'9' => {
                let end = rest
                    .iter()
                    .position(|byte| {
                        !matches!(byte, b'0'..=b'9' | b'-' | b'+' | b'.' | b'e' | b'E')
                    })
                    .map_or(bytes.len(), |position| position + 1);
                let (token, after) = bytes.split_at(end);
                if !preserves_number(token) {
                    return false;
                }
                bytes = after;
            }
            _ => bytes = rest,
        }
    }
    true
}

fn after_string(mut bytes: &[u8]) -> Option<&[u8]> {
    loop {
        let end = memchr::memchr2(b'"', b'\\', bytes)?;
        let after = &bytes[end + 1..];
        if bytes[end] == b'"' {
            return Some(after);
        }
        bytes = after.get(1..)?;
    }
}

fn preserves_number(bytes: &[u8]) -> bool {
    let digits = bytes.strip_prefix(b"-").unwrap_or(bytes);
    // Up to 18 decimal digits fit either integer representation.
    if (1..=18).contains(&digits.len())
        && (digits.len() == 1 || digits[0] != b'0')
        && digits.iter().all(u8::is_ascii_digit)
    {
        return true;
    }
    let token = std::str::from_utf8(bytes).expect("numeric token contains only ASCII");
    if exact_integer(token) {
        return true;
    }
    let Ok(number) = token.parse::<serde_json::Number>() else {
        return false;
    };
    let Some(expected) = decimal(token) else {
        return false;
    };
    Some(expected) == decimal(&number.to_string())
}

fn exact_integer(token: &str) -> bool {
    let digits = token.strip_prefix('-').unwrap_or(token);
    if digits.len() > 1 && digits.starts_with('0') {
        return false;
    }
    if token.starts_with('-') {
        token.parse::<i64>().is_ok()
    } else {
        token.parse::<u64>().is_ok()
    }
}

fn decimal(value: &str) -> Option<(bool, String, i64)> {
    let (mantissa, exponent) = value.split_once(['e', 'E']).unwrap_or((value, "0"));
    let mut power = exponent.parse::<i64>().ok()?;
    let negative = mantissa.starts_with('-');
    let unsigned = mantissa.strip_prefix('-').unwrap_or(mantissa);
    let (whole, fraction) = unsigned.split_once('.').unwrap_or((unsigned, ""));
    if whole.is_empty()
        || !whole
            .bytes()
            .chain(fraction.bytes())
            .all(|b| b.is_ascii_digit())
    {
        return None;
    }
    power = power.checked_sub(i64::try_from(fraction.len()).ok()?)?;
    let mut digits = format!("{whole}{fraction}")
        .trim_start_matches('0')
        .to_string();
    if digits.is_empty() {
        return Some((false, "0".into(), 0));
    }
    while digits.ends_with('0') {
        digits.pop();
        power = power.checked_add(1)?;
    }
    Some((negative, digits, power))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn floating_point_epoch_seconds_round_trip_without_rounding_to_a_neighbor() {
        let payload = br#"{"timestamp":1800000000.0000021}"#;
        let parsed = crate::parse(payload).expect("valid shortest float representation");
        assert_eq!(parsed["timestamp"].to_string(), "1800000000.0000021");
    }

    #[test]
    fn exact_integer_and_decimal_identity_survive_or_are_rejected() {
        for value in [
            "18446744073709551615",
            "9007199254740993",
            "1.10",
            "11e-1",
            "1e3",
            "-0.0",
            "1.2345678901234567",
        ] {
            assert!(preserves_decimal_tokens(value.as_bytes()), "{value}");
        }
        for value in [
            "18446744073709551616",
            "1.10000000000000001",
            "9007199254740993.0",
            "1e-400",
            "1e400",
        ] {
            assert!(!preserves_decimal_tokens(value.as_bytes()), "{value}");
            assert!(crate::parse(format!("{{\"id\":{value}}}").as_bytes()).is_none());
        }
        assert!(preserves_decimal_tokens(br#"{"text":"number 1.10000000000000001 and escaped \"18446744073709551616\"","n":1.1}"#));
    }

    #[test]
    fn integer_fast_path_retains_signed_bounds_and_negative_zero() {
        assert!(exact_integer("-9223372036854775808"));
        assert!(exact_integer("18446744073709551615"));
        assert!(!exact_integer("-9223372036854775809"));
        assert!(!exact_integer("18446744073709551616"));
        assert!(!exact_integer("-01"));
        assert!(!exact_integer("01"));
        assert!(!exact_integer("1e0"));
        assert!(!exact_integer("1.0"));
        assert_eq!(
            crate::parse(b"-9223372036854775808").unwrap().as_i64(),
            Some(i64::MIN)
        );
        assert_eq!(
            crate::parse(b"18446744073709551615").unwrap().as_u64(),
            Some(u64::MAX)
        );
        assert!(
            crate::parse(b"-0")
                .unwrap()
                .as_f64()
                .unwrap()
                .is_sign_negative()
        );
        assert!(crate::parse(b"-9223372036854775809").is_none());
        assert!(crate::parse(b"01").is_none());
    }

    #[test]
    fn optimized_string_skip_resumes_numeric_checks_after_escaped_quotes() {
        let text = br#"["\u0061\\ \"1.10000000000000001\"","tail\\",1.10]"#;
        assert!(crate::parse(text).is_some());
        let rounded = br#"["\u0061\\ \"1.10000000000000001\"","tail\\",1.10000000000000001]"#;
        assert!(crate::parse(rounded).is_none());
    }
}
