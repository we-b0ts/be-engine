//! Timestamp validation and relationships over independently observed clock facts.
use std::sync::Arc;

use anyhow::{Result, ensure};
use serde::Deserialize;
use traffic_policy::{
    AnalysisInput, ComparisonPolicy, Evaluation, EvaluationHost, EvidenceAccess, Finding,
    PolicyAction, PolicyDescriptor, PolicyProvider, ScopeKey, ValuePair,
};
use traffic_time::{
    ClockPair, TimeError, TimeMode, date_nanos,
    declaration::{
        TimeContract, TimeRelation, TimestampFormat, core_format, parse_time_pair, parse_time_value,
    },
};
use traffic_value::Value;

mod analysis;
mod dynamic;
mod observations;
pub use dynamic::DynamicTimestampPolicy;
use observations::TimestampObservations;

pub struct TimestampPolicy;

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct Configuration {
    config: TimeContract,
    #[serde(default = "super::observation_clock")]
    clock: String,
    #[serde(default)]
    accept_exact: bool,
    #[serde(default)]
    decimal_text: bool,
    #[serde(default)]
    tolerance: Tolerance,
}

#[derive(Clone, Copy, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum Tolerance {
    #[default]
    Observed,
    Fixed,
}

impl PolicyProvider for TimestampPolicy {
    fn descriptor(&self) -> PolicyDescriptor {
        PolicyDescriptor {
            id: "time",
            version: 1,
            description: "Validate timestamp representations, observation deltas and clock relationships",
            actions: &[
                PolicyAction::Compare,
                PolicyAction::Analyze,
                PolicyAction::Infer,
            ],
        }
    }

    fn infer(
        &self,
        source: &Value,
        facts: &Value,
    ) -> Result<Option<traffic_policy::PolicyInference>> {
        let Some(config) = infer_source(source, facts) else {
            return Ok(None);
        };
        let mut declaration = serde_json::to_value(&config)?;
        declaration["kind"] = "time".into();
        Ok(Some(traffic_policy::PolicyInference {
            rule_id: "builtin.time",
            definition: traffic_policy::PolicyDefinition {
                options: serde_json::json!({"config":config,"clock":"observation","accept_exact":true}),
                ..traffic_policy::PolicyDefinition::new("time")
            },
            declaration: Some(serde_json::from_value(declaration)?),
        }))
    }

    fn prepare(&self, configuration: &Value) -> Result<Arc<dyn ComparisonPolicy>> {
        let configuration: Configuration =
            serde_json::from_value(serde_json::to_value(configuration)?)?;
        ensure!(
            !configuration.clock.is_empty()
                && configuration.clock.len() <= 128
                && configuration
                    .clock
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"_.-".contains(&byte)),
            "timestamp requires a bounded observation clock identity"
        );
        let config = &configuration.config;
        ensure!(
            !configuration.decimal_text
                || config.format == TimestampFormat::UnixSeconds && !configuration.accept_exact,
            "decimal timestamp text requires strict Unix seconds"
        );
        validate_format(config)?;
        ensure!(
            config
                .clock_group
                .as_ref()
                .is_none_or(|group| !group.is_empty() && group.len() <= 128),
            "timestamp clock_group requires 1..128 bytes"
        );
        Ok(Arc::new(configuration))
    }

    fn analyze(&self, input: &AnalysisInput<'_>, _: &dyn EvidenceAccess) -> Result<Vec<Finding>> {
        analysis::analyze(input)
    }
}

fn infer_source(source: &Value, facts: &Value) -> Option<TimeContract> {
    match source {
        Value::String(text) => {
            let offset = facts
                .pointer("/settings/time/default_utc_offset")
                .and_then(Value::as_str)
                .unwrap_or("+08:00");
            traffic_time::declaration::recognize_timestamp_text(text, offset)
        }
        Value::Number(value) => infer_epoch(value, facts),
        _ => None,
    }
}

fn infer_epoch(value: &traffic_value::Number, facts: &Value) -> Option<TimeContract> {
    use traffic_time::declaration::DEFAULT_EPOCH_WINDOW_DAYS;
    use traffic_value::Number;
    let observed = facts.pointer("/clocks/observation")?.as_object()?;
    let nanos = match observed.get("source_epoch_nanos") {
        Some(Value::Number(Number::Signed(nanos))) => i128::from(*nanos),
        Some(Value::Number(Number::Unsigned(nanos))) => i128::from(*nanos),
        _ => traffic_time::date_nanos(observed.get("source")?.as_str()?.parse().ok()?),
    };
    let window_days = match facts.pointer("/settings/time/epoch_window_days") {
        Some(Value::Number(Number::Unsigned(days))) => u32::try_from(*days).ok()?,
        Some(Value::Number(Number::Signed(days))) => u32::try_from(*days).ok()?,
        _ => DEFAULT_EPOCH_WINDOW_DAYS,
    };
    match value {
        Number::Signed(value) => {
            traffic_time::declaration::recognize_epoch(i128::from(*value), nanos, window_days)
        }
        Number::Unsigned(value) => {
            traffic_time::declaration::recognize_epoch(i128::from(*value), nanos, window_days)
        }
        Number::Float(value) => traffic_time::declaration::recognize_fractional_epoch_seconds(
            *value,
            nanos,
            window_days,
        ),
    }
}

impl ComparisonPolicy for Configuration {
    fn validate_schema(&self, schema: &traffic_value::schema::FieldSchema) -> Result<()> {
        validate_schema(schema, self.config.format, self.decimal_text)
    }

    fn source_match(&self, source: &Value, facts: &Value) -> Result<traffic_policy::SourceMatch> {
        let Ok(instant) = self.time_value(&serde_json::to_value(source)?) else {
            return Ok(traffic_policy::SourceMatch::Inapplicable);
        };
        if !matches!(source, Value::Number(_)) {
            return Ok(traffic_policy::SourceMatch::Applicable);
        }
        let clock = facts
            .pointer("/clocks")
            .and_then(Value::as_object)
            .and_then(|clocks| clocks.get(&self.clock))
            .and_then(|clock| clock.pointer("/source"))
            .and_then(Value::as_str)
            .and_then(|clock| clock.parse::<chrono::DateTime<chrono::Utc>>().ok());
        let rank = clock.map(|clock| u128::MAX - instant.abs_diff(traffic_time::date_nanos(clock)));
        Ok(traffic_policy::SourceMatch::Ranked(rank))
    }
    fn compatible(&self, other: &Value) -> Result<bool> {
        let other: Configuration = serde_json::from_value(serde_json::to_value(other)?)?;
        let mut left = self.config.clone();
        let mut right = other.config;
        left.clock_group = None;
        right.clock_group = None;
        Ok(self.clock == other.clock
            && self.tolerance == other.tolerance
            && self.decimal_text == other.decimal_text
            && left == right)
    }

    fn applies(&self, source: &Value, _: &Value) -> Result<bool> {
        Ok(self.time_value(&serde_json::to_value(source)?).is_ok())
    }

    fn evaluate(&self, pair: &ValuePair<'_>, host: &mut dyn EvaluationHost) -> Result<Evaluation> {
        if self.accept_exact && pair.source == pair.target {
            return Ok(Evaluation::matched());
        }
        let source = serde_json::to_value(pair.source)?;
        let target = serde_json::to_value(pair.target)?;
        let requirement = serde_json::from_value(serde_json::to_value(&self.config)?)?;
        let copied = !self.decimal_text
            && self.config.relation == TimeRelation::PreserveOffset
            && host.permits_copy(&requirement)?;
        let facts = host.facts()?;
        let compared = if copied {
            parse_time_pair(&source, &target, &self.config)
        } else {
            self.compare(&source, &target, &facts)
        };
        let values = match compared {
            Ok(values) => values,
            Err(error) => {
                return Ok(Evaluation::mismatch(
                    pair,
                    "timestamp_relation",
                    &error.to_string(),
                ));
            }
        };
        if self.config.format != TimestampFormat::CalendarDate {
            let pattern = facts
                .pointer("/binding/pattern")
                .and_then(Value::as_str)
                .unwrap_or(pair.source_path);
            self.config.clock_scope.validate(pattern)?;
            let scope = if self.config.clock_scope.is_shared()
                && observations::is_implicit(self.config.clock_group.as_deref())
                && pattern.split('/').any(|part| part == "*")
            {
                ScopeKey::ArrayElement(pair.source_path.into())
            } else {
                host.scope(&self.config.clock_scope)?
            };
            host.observe(Box::new(TimestampObservations::one(
                self.clock.clone(),
                self.config.clock_group.clone(),
                scope,
                values,
            )))?;
        }
        Ok(Evaluation::matched().with_count("time_validations", 1))
    }
}

fn validate_format(config: &TimeContract) -> Result<()> {
    ensure!(
        config.format != TimestampFormat::CalendarDate || config.utc_offset.is_some(),
        "calendar_date requires an explicit format utc_offset"
    );
    ensure!(
        config.utc_offset.is_none()
            || matches!(
                config.format,
                TimestampFormat::CalendarDate
                    | TimestampFormat::Iso8601Naive
                    | TimestampFormat::SqlDatetime
            ),
        "only calendar and naive time formats accept utc_offset"
    );
    config.offset()?;
    Ok(())
}

fn validate_schema(
    schema: &traffic_value::schema::FieldSchema,
    format: TimestampFormat,
    decimal_text: bool,
) -> Result<()> {
    use traffic_value::schema::{FieldSchema, ValueType};
    if matches!(schema, FieldSchema::Dynamic | FieldSchema::Scalar) {
        return Ok(());
    }
    let required = if format.is_epoch() && !decimal_text {
        ValueType::Number
    } else {
        ValueType::String
    };
    ensure!(
        schema == &FieldSchema::Typed(required),
        "timestamp format requires a compatible scalar field type"
    );
    Ok(())
}

struct ObservationOffsets {
    source: i128,
    target: i128,
}

impl ObservationOffsets {
    fn new(
        (source, target): (&serde_json::Value, &serde_json::Value),
        (source_value, target_value): (i128, i128),
        config: &TimeContract,
        facts: &Value,
    ) -> Result<Self, TimeError> {
        let clocks = traffic_time::timestamp_clocks(
            source,
            target,
            core_format(config.format)?,
            clock(facts, "observation")?,
        );
        let (source_clock, target_clock) = clocks.require()?;
        Ok(Self {
            source: source_value
                .checked_sub(date_nanos(source_clock))
                .ok_or(TimeError::InvalidValue)?,
            target: target_value
                .checked_sub(date_nanos(target_clock))
                .ok_or(TimeError::InvalidValue)?,
        })
    }

    fn difference(&self) -> u128 {
        self.source.abs_diff(self.target)
    }

    fn summary(&self) -> String {
        format!(
            "Timestamp offsets from their observation clocks are {:.3}s (Source) and {:.3}s (Target), a difference of {:.3}s",
            self.source as f64 / 1e9,
            self.target as f64 / 1e9,
            self.difference() as f64 / 1e9,
        )
    }
}

impl Configuration {
    fn time_value(&self, value: &serde_json::Value) -> Result<i128, TimeError> {
        if self.decimal_text {
            return decimal_seconds(value).map(|(instant, _)| instant);
        }
        parse_time_value(value, &self.config)
    }

    fn time_pair(
        &self,
        source: &serde_json::Value,
        target: &serde_json::Value,
    ) -> Result<(i128, i128), TimeError> {
        if !self.decimal_text {
            return parse_time_pair(source, target, &self.config);
        }
        let (source, source_fractional) = decimal_seconds(source)?;
        let (target, target_fractional) = decimal_seconds(target)?;
        if source_fractional != target_fractional {
            return Err(TimeError::NumericCategoryChanged);
        }
        Ok((source, target))
    }

    fn compare(
        &self,
        source: &serde_json::Value,
        target: &serde_json::Value,
        facts: &Value,
    ) -> Result<(i128, i128), TimeError> {
        let pair = self.time_pair(source, target)?;
        let clocks = clock(facts, &self.clock)?;
        let mode = match self.config.relation {
            TimeRelation::RequestWindow => TimeMode::RequestWindow,
            TimeRelation::PreserveOffset => TimeMode::PreserveRelative,
        };
        let precision = self.tolerance == Tolerance::Observed
            && mode == TimeMode::PreserveRelative
            && facts.pointer("/time_precision_tolerance") == Some(&Value::Bool(true));
        if self.config.format == TimestampFormat::CalendarDate {
            return traffic_time::calendar::compare_with_day_tolerance(
                source,
                target,
                self.config
                    .offset()
                    .map_err(|_| TimeError::InvalidValue)?
                    .ok_or(TimeError::InvalidValue)?,
                mode,
                clocks,
                u64::from(precision),
            );
        }
        let tolerance = match self.tolerance {
            Tolerance::Observed if precision => traffic_time::TIMESTAMP_CLOCK_ERROR_NANOS,
            Tolerance::Observed => {
                traffic_time::timestamp_tolerance_nanos(clock(facts, "case")?, clocks)
            }
            Tolerance::Fixed => traffic_time::TOLERANCE_NANOS,
        };
        let tolerance = if self.config.format == TimestampFormat::AmzDate
            && mode == TimeMode::PreserveRelative
        {
            // Each signing date denotes a whole-second interval. Their
            // difference can vary by strictly less than one second.
            tolerance + (traffic_time::NANOS_PER_SECOND as u128 - 1)
        } else {
            tolerance
        };
        let clocks = traffic_time::timestamp_clocks(
            source,
            target,
            core_format(self.config.format)?,
            clocks,
        );
        traffic_time::compare_timestamp_nanos_with_tolerance(
            pair.0, pair.1, mode, clocks, tolerance,
        )?;
        Ok(pair)
    }
}

fn decimal_seconds(value: &serde_json::Value) -> Result<(i128, bool), TimeError> {
    let text = value
        .as_str()
        .filter(|text| text.len() <= 64)
        .ok_or(TimeError::InvalidValue)?;
    // Check decimal syntax without using the rounded JSON Number for arithmetic.
    text.parse::<serde_json::Number>()
        .map_err(|_| TimeError::InvalidValue)?;
    let instant =
        traffic_time::parse_timestamp(value, traffic_time::TimestampFormat::UnixSeconds, None)?;
    Ok((instant, text.contains(['.', 'e', 'E'])))
}

fn clock(facts: &Value, name: &str) -> Result<ClockPair, TimeError> {
    facts
        .pointer(&format!("/clocks/{}", traffic_value::path::escape(name)))
        .map(|value| serde_json::to_value(value).and_then(serde_json::from_value))
        .transpose()
        .map_err(|_| TimeError::InvalidValue)
        .map(Option::unwrap_or_default)
}
