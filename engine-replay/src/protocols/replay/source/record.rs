//! Preserve unknown native records for their registered evidence owner.
use super::*;

#[derive(Debug)]
pub enum DependencyRecord {
    ConnectFailure,

    ProxyError(Box<RecordedProxyError>),
    Native(Box<Value>),
}

impl<'de> Deserialize<'de> for DependencyRecord {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        Self::try_from(Value::deserialize(deserializer)?).map_err(serde::de::Error::custom)
    }
}

impl TryFrom<Value> for DependencyRecord {
    type Error = anyhow::Error;

    fn try_from(value: Value) -> Result<Self> {
        let kind = value
            .get("event_type")
            .and_then(Value::as_str)
            .ok_or_else(|| anyhow::anyhow!("dependency record has no event_type"))?;
        match kind {
            "dependency_connect_failure" => {
                serde_json::from_value::<replay::connect_failure::RecordedFailure>(value)?
                    .validate()?;
                Ok(Self::ConnectFailure)
            }
            "proxy_error" => Ok(Self::ProxyError(serde_json::from_value(value)?)),
            _ => Ok(Self::Native(Box::new(value))),
        }
    }
}
