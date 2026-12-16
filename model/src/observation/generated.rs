//! Non-secret, external inputs sampled at an application-defined generation site.
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Sample {
    pub site: String,
    pub input: Input,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub constraint: Option<Constraint>,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(
    tag = "format",
    content = "value",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum Input {
    UnixSeconds(i64),
    UnixMillis(i64),
    UnixMicros(i64),
    UnixSecondsF64(String),
    Rfc3339(String),
    Integer(i64),
    Text(String),
    UuidV4(String),
    UuidV7(String),
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Format {
    UnixSeconds,
    UnixMillis,
    UnixMicros,
    UnixSecondsF64,
    Rfc3339,
    Integer,
    Text,
    UuidV4,
    UuidV7,
}

impl Input {
    pub fn format(&self) -> Format {
        match self {
            Self::UnixSeconds(_) => Format::UnixSeconds,
            Self::UnixMillis(_) => Format::UnixMillis,
            Self::UnixMicros(_) => Format::UnixMicros,
            Self::UnixSecondsF64(_) => Format::UnixSecondsF64,
            Self::Rfc3339(_) => Format::Rfc3339,
            Self::Integer(_) => Format::Integer,
            Self::Text(_) => Format::Text,
            Self::UuidV4(_) => Format::UuidV4,
            Self::UuidV7(_) => Format::UuidV7,
        }
    }
}

pub fn validate_site(site: &str) -> Result<()> {
    ensure!(
        (1..=128).contains(&site.len())
            && site
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"._-/".contains(&c)),
        "invalid generated input site"
    );
    Ok(())
}

/// Source owns the contract. Target can submit a candidate, never a weaker rule.
#[derive(Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Constraint {
    Hex { length: usize },
    Alphanumeric { length: usize },
    Decimal { length: Option<usize> },
    Regex { pattern: String },
}

impl Constraint {
    fn validate_text(&self, text: &str) -> Result<()> {
        ensure!(
            (1..=1024).contains(&text.len()) && !text.chars().any(char::is_control),
            "expected 1..1024 bytes of printable text"
        );
        match self {
            Self::Hex { length } => ensure!(
                text.len() == *length
                    && text
                        .bytes()
                        .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()),
                "expected {length} lowercase hex digits"
            ),
            Self::Alphanumeric { length } => ensure!(
                text.len() == *length && text.bytes().all(|c| c.is_ascii_alphanumeric()),
                "expected {length} ASCII letters or digits"
            ),
            Self::Decimal { length } => ensure!(
                length.is_none_or(|n| n == text.len()) && text.bytes().all(|c| c.is_ascii_digit()),
                "expected decimal digits with the declared length"
            ),
            Self::Regex { pattern } => {
                use regex_automata::meta::Regex;
                ensure!(
                    (1..=512).contains(&pattern.len())
                        && regex_automata::util::syntax::parse(pattern).is_ok(),
                    "invalid generated input regex (1..512 bytes)"
                );
                let regex = Regex::builder()
                    .configure(
                        Regex::config()
                            .nfa_size_limit(Some(512 * 1024))
                            .dfa_size_limit(Some(64 * 1024))
                            .hybrid_cache_capacity(64 * 1024),
                    )
                    .build(&format!(r"\A(?:{pattern})\z"))
                    .map_err(|_| anyhow::anyhow!("invalid or oversized generated input regex"))?;
                ensure!(regex.is_match(text), "expected full match of Source regex");
            }
        }
        Ok(())
    }
}

impl Sample {
    pub fn validate(&self) -> Result<()> {
        validate_site(&self.site)?;
        match &self.input {
            Input::Text(s) | Input::UuidV4(s) | Input::UuidV7(s) => return self.validate_string(s),
            Input::Integer(_) => (),
            Input::UnixSeconds(v) => ensure!(
                chrono::DateTime::from_timestamp(*v, 0).is_some(),
                "invalid Unix seconds"
            ),
            Input::UnixMillis(v) => ensure!(
                chrono::DateTime::from_timestamp_millis(*v).is_some(),
                "invalid Unix milliseconds"
            ),
            Input::UnixMicros(v) => ensure!(
                chrono::DateTime::from_timestamp_micros(*v).is_some(),
                "invalid Unix microseconds"
            ),
            Input::UnixSecondsF64(s) => ensure!(
                s.len() <= 32
                    && s.parse::<f64>().is_ok_and(|v| v.is_finite()
                        && chrono::DateTime::from_timestamp(v.floor() as i64, 0).is_some()),
                "invalid fractional Unix seconds"
            ),
            Input::Rfc3339(s) => ensure!(
                s.len() <= 64 && chrono::DateTime::parse_from_rfc3339(s).is_ok(),
                "invalid RFC 3339 timestamp"
            ),
        }
        ensure!(
            self.constraint.is_none(),
            "unexpected constraint for {:?}",
            self.input.format()
        );
        Ok(())
    }

    pub fn validate_candidate(&self, candidate: Option<&str>) -> Result<()> {
        match self.input {
            Input::Text(_) | Input::UuidV4(_) | Input::UuidV7(_) => {
                self.validate_string(candidate.context("missing generated candidate")?)?
            }
            Input::Integer(_) => ensure!(
                candidate.is_some_and(|s| s.parse::<i64>().is_ok()),
                "expected signed 64-bit integer candidate"
            ),
            _ => ensure!(
                candidate.is_none(),
                "clock input does not accept a candidate"
            ),
        }
        Ok(())
    }

    fn validate_string(&self, value: &str) -> Result<()> {
        let version = match self.input {
            Input::Text(_) => {
                return self
                    .constraint
                    .as_ref()
                    .context("generated text requires a Source constraint")?
                    .validate_text(value);
            }
            Input::UuidV4(_) => 4,
            Input::UuidV7(_) => 7,
            _ => unreachable!("non-string input"),
        };
        let compact = match self.constraint {
            None => false,
            Some(Constraint::Hex { length: 32 }) => true,
            _ => anyhow::bail!("UUID requires hyphenated or compact hex encoding"),
        };
        let encoding = if compact { "compact hex" } else { "hyphenated" };
        ensure!(
            value.len() == if compact { 32 } else { 36 }
                && !value.bytes().any(|b| b.is_ascii_uppercase())
                && Uuid::parse_str(value).is_ok_and(|id| id.get_version_num() == version
                    && id.get_variant() == uuid::Variant::RFC4122),
            "expected lowercase {encoding} UUID v{version}"
        );
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn sample(input: Input, constraint: Option<Constraint>) -> Sample {
        Sample {
            site: "jobs.input".into(),
            input,
            constraint,
        }
    }

    #[test]
    fn clocks_are_typed_and_never_compare_against_a_live_clock() {
        for (input, name) in [
            (Input::UnixSeconds(1), "unix_seconds"),
            (Input::UnixMillis(-1), "unix_millis"),
            (Input::UnixMicros(0), "unix_micros"),
            (
                Input::UnixSecondsF64("1700000000.1234567".into()),
                "unix_seconds_f64",
            ),
            (
                Input::Rfc3339("2026-12-15T06:00:00.123+08:00".into()),
                "rfc3339",
            ),
        ] {
            let value = sample(input, None);
            value.validate().unwrap();
            assert_eq!(
                serde_json::to_value(&value).unwrap()["input"]["format"],
                name
            );
            value.validate_candidate(None).unwrap();
            assert!(value.validate_candidate(Some("0")).is_err());
        }
        for invalid in [
            Input::UnixMillis(i64::MAX),
            Input::UnixSeconds(i64::MIN),
            Input::UnixSecondsF64("NaN".into()),
            Input::Rfc3339("2026-12-15T00:00:00".into()),
        ] {
            assert!(sample(invalid, None).validate().is_err());
        }
    }
    #[test]
    fn uuid_version_variant_and_representation_are_independent() {
        let id = Uuid::new_v4();
        let value = sample(
            Input::UuidV4(id.simple().to_string()),
            Some(Constraint::Hex { length: 32 }),
        );
        value.validate().unwrap();
        value
            .validate_candidate(Some(&Uuid::new_v4().simple().to_string()))
            .unwrap();
        for invalid in [
            id.to_string(),
            "00000000000070008000000000000000".into(),
            "00000000000040007000000000000000".into(),
            "0000000000004000A000000000000000".into(),
        ] {
            assert!(value.validate_candidate(Some(&invalid)).is_err());
        }
        let v7 = sample(
            Input::UuidV7("00000000-0000-7000-8000-000000000000".into()),
            None,
        );
        v7.validate().unwrap();
        assert!(v7.validate_candidate(Some(&id.to_string())).is_err());
    }
    #[test]
    fn text_requires_a_bounded_source_contract_on_both_sides() {
        assert!(
            sample(Input::Text("anything".into()), None)
                .validate()
                .is_err()
        );
        for (constraint, good, bad) in [
            (Constraint::Hex { length: 4 }, "1aff", "1AFF"),
            (Constraint::Decimal { length: Some(3) }, "009", "9"),
            (Constraint::Decimal { length: None }, "11", "-1"),
            (Constraint::Alphanumeric { length: 2 }, "9z", "9_"),
            (
                Constraint::Regex {
                    pattern: "AB|CD".into(),
                },
                "AB",
                "xCD",
            ),
        ] {
            let value = sample(Input::Text(good.into()), Some(constraint));
            value.validate().unwrap();
            value.validate_candidate(Some(good)).unwrap();
            assert!(value.validate_candidate(None).is_err());
            assert!(value.validate_candidate(Some(bad)).is_err());
        }
        for pattern in ["(".into(), "x".repeat(513), "A)|(?:.*".into()] {
            assert!(
                sample(Input::Text("A".into()), Some(Constraint::Regex { pattern }))
                    .validate()
                    .is_err()
            );
        }
        let integer = sample(Input::Integer(0), None);
        integer.validate_candidate(Some("-1")).unwrap();
        assert!(integer.validate_candidate(Some("1.0")).is_err());
    }
}
