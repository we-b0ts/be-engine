//! Explicit timestamp comparison with an optional authored difference limit.
use super::*;
use anyhow::Context;
use traffic_value::schema::FieldSchema;

#[cfg(test)]
mod tests;

pub struct DynamicTimestampPolicy;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Options {
    format: TimestampFormat,
    utc_offset: Option<String>,
    max_difference_ms: Option<u64>,
    #[serde(default)]
    session_clock_text: bool,
}

struct Format {
    config: TimeContract,
    max_difference: Option<std::time::Duration>,
    session_clock_text: bool,
}

impl PolicyProvider for DynamicTimestampPolicy {
    fn descriptor(&self) -> PolicyDescriptor {
        PolicyDescriptor {
            id: "dynamic_timestamp",
            version: 1,
            description: "Compare timestamp formats with an optional observation-relative difference limit",
            actions: &[PolicyAction::Compare],
        }
    }

    fn prepare(&self, options: &Value) -> Result<Arc<dyn ComparisonPolicy>> {
        let options: Options = serde_json::from_value(serde_json::to_value(options)?)?;
        let config = TimeContract {
            format: options.format,
            relation: TimeRelation::PreserveOffset,
            anchor: Default::default(),
            utc_offset: options.utc_offset,
            clock_group: None,
            clock_scope: Default::default(),
        };
        validate_format(&config)?;
        ensure!(
            options.max_difference_ms.is_none() || config.format != TimestampFormat::CalendarDate,
            "max_difference_ms requires a timestamp with an instant, not a calendar date"
        );
        ensure!(
            !options.session_clock_text
                || (config.format == TimestampFormat::UnixMilliseconds
                    && options.max_difference_ms.is_some()),
            "session clock text requires a bounded Unix milliseconds comparison"
        );
        Ok(Arc::new(Format {
            session_clock_text: options.session_clock_text,
            config,
            max_difference: options
                .max_difference_ms
                .map(std::time::Duration::from_millis),
        }))
    }
}

impl ComparisonPolicy for Format {
    fn validate_schema(&self, schema: &FieldSchema) -> Result<()> {
        if self.session_clock_text {
            ensure!(
                matches!(
                    schema,
                    FieldSchema::Dynamic
                        | FieldSchema::Scalar
                        | FieldSchema::Typed(traffic_value::schema::ValueType::String)
                ),
                "expected timestamp text"
            );
            return Ok(());
        }
        validate_schema(schema, self.config.format, false)
    }

    fn applies(&self, source: &Value, _: &Value) -> Result<bool> {
        if self.session_clock_text {
            return Ok(session_millis(&serde_json::to_value(source)?).is_some());
        }
        Ok(parse_time_value(&serde_json::to_value(source)?, &self.config).is_ok())
    }

    fn evaluate(&self, pair: &ValuePair<'_>, host: &mut dyn EvaluationHost) -> Result<Evaluation> {
        let source = serde_json::to_value(pair.source)?;
        let target = serde_json::to_value(pair.target)?;
        if self.session_clock_text {
            let limit = self.max_difference.context("session clock limit missing")?;
            return Ok(match (session_millis(&source), session_millis(&target)) {
                (Some(a), Some(b)) if u128::from(a.abs_diff(b)) <= limit.as_millis() => {
                    Evaluation::matched()
                }
                _ => Evaluation::mismatch(
                    pair,
                    "session_timestamp",
                    "expected bounded session epoch milliseconds",
                ),
            });
        }
        let values = match parse_time_pair(&source, &target, &self.config) {
            Ok(values) => values,
            Err(error) => {
                return Ok(Evaluation::mismatch(
                    pair,
                    "timestamp_format",
                    &error.to_string(),
                ));
            }
        };
        let Some(limit) = self.max_difference.filter(|_| pair.source != pair.target) else {
            return Ok(Evaluation::matched());
        };
        let facts = host.facts()?;
        Ok(
            match ObservationOffsets::new((&source, &target), values, &self.config, &facts) {
                Ok(offsets) if offsets.difference() <= limit.as_nanos() => Evaluation::matched(),
                Ok(offsets) => Evaluation::mismatch(
                    pair,
                    "timestamp_difference",
                    &format!(
                        "{}. Allowed difference is {}ms",
                        offsets.summary(),
                        limit.as_millis()
                    ),
                ),
                Err(error) => {
                    Evaluation::mismatch(pair, "timestamp_difference", &error.to_string())
                }
            },
        )
    }
}

fn session_millis(value: &serde_json::Value) -> Option<u64> {
    let text = value.as_str()?;
    if text.len() != 13 || !text.bytes().all(|b| b.is_ascii_digit()) || text.starts_with('0') {
        return None;
    }
    text.parse().ok()
}
