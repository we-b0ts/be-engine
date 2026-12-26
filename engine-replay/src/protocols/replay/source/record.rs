//! Preserve unknown native records for their registered evidence owner.
use super::*;

#[derive(Debug)]
pub enum DependencyRecord {
    ConnectFailure(Box<replay::connect_failure::RecordedFailure>),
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
        Ok(match Self::transport(&value)? {
            Some(record) => record,
            None => Self::Native(Box::new(value)),
        })
    }
}

impl DependencyRecord {
    /// A native event stays with its owner. Index validation only needs the
    /// common transport fields, without copying protocol bodies or row sets.
    fn transport(value: &Value) -> Result<Option<Self>> {
        replay::dependencies::validate_exchange_outcome(value)?;
        let kind = value["event_type"]
            .as_str()
            .ok_or_else(|| anyhow::anyhow!("dependency record has no event_type"))?;
        match kind {
            "dependency_connect_failure" => {
                let failure = replay::connect_failure::RecordedFailure::deserialize(value)?;
                failure.validate()?;
                Ok(Some(Self::ConnectFailure(Box::new(failure))))
            }
            "proxy_error" => Ok(Some(Self::ProxyError(Box::new(
                RecordedProxyError::deserialize(value)?,
            )))),
            _ => Ok(None),
        }
    }
}

impl replay::dependencies::SourceRecord for DependencyRecord {
    fn validate(value: &Value) -> Result<()> {
        Self::transport(value).map(|_| ())
    }

    fn native_event(&self) -> Option<&Value> {
        match self {
            Self::Native(event) => Some(event),
            _ => None,
        }
    }

    fn connection_failure(&self) -> Option<&replay::connect_failure::RecordedFailure> {
        match self {
            Self::ConnectFailure(record) => Some(record),
            _ => None,
        }
    }
}
