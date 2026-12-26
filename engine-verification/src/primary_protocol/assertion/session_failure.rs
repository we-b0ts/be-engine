//! A blocking HTTP assertion can prove more than one difference. Retain only
//! its categories and bounded locations. Never send values or candidate rules
//! to the Session control socket.
use super::{
    ResponseAssertionCaseReport, ResponseBodyCodec, ResponseDifference, ResponseDifferenceKind,
};
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use std::fmt;

const MAX_LOCATIONS: usize = 8;
const MAX_PATH_BYTES: usize = 256;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResponseBlocker {
    pub count: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub body_codec: Option<ResponseBodyCodec>,
    pub differences: Vec<BlockedLocation>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BlockedLocation {
    pub kind: ResponseDifferenceKind,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pointer: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expected_status: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub actual_status: Option<u16>,
}

fn displayable(path: &str) -> bool {
    path.len() <= MAX_PATH_BYTES && !path.chars().any(char::is_control)
}

impl ResponseBlocker {
    pub fn status(expected: u16, actual: u16) -> Self {
        Self::from_differences(&[ResponseDifference::status(expected, actual)])
            .expect("one HTTP status difference")
    }

    pub fn from_report(report: &ResponseAssertionCaseReport) -> Option<Self> {
        let mut summary = Self::from_differences(&report.differences)?;
        if report.body_codec != ResponseBodyCodec::Unknown {
            summary.body_codec = Some(report.body_codec.clone());
        }
        Some(summary)
    }

    pub fn from_differences(differences: &[ResponseDifference]) -> Option<Self> {
        if differences.is_empty() {
            return None;
        }
        Some(Self {
            count: differences.len(),
            body_codec: None,
            differences: differences
                .iter()
                .take(MAX_LOCATIONS)
                .map(|diff| BlockedLocation {
                    kind: diff.kind,
                    pointer: displayable(&diff.pointer).then(|| diff.pointer.clone()),
                    expected_status: diff.expected_status,
                    actual_status: diff.actual_status,
                })
                .collect(),
        })
    }

    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.count > 0 && self.differences.len() == self.count.min(MAX_LOCATIONS),
            "invalid blocking HTTP difference count"
        );
        if let Some(ResponseBodyCodec::Registered(id)) = &self.body_codec {
            ensure!(
                !id.is_empty() && id.len() <= 128 && displayable(id),
                "invalid blocking HTTP codec identity"
            );
        }
        for diff in &self.differences {
            ensure!(
                diff.pointer.as_deref().is_none_or(displayable),
                "invalid blocking HTTP path"
            );
            let status = diff.kind == ResponseDifferenceKind::StatusMismatch;
            ensure!(
                status == diff.expected_status.is_some() && status == diff.actual_status.is_some(),
                "invalid blocking HTTP status evidence"
            );
        }
        Ok(())
    }
}

impl fmt::Display for ResponseBlocker {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Some(first) = self.differences.first() else {
            return formatter.write_str("Target primary HTTP response differs");
        };
        if let (Some(expected), Some(actual)) = (first.expected_status, first.actual_status) {
            return write!(
                formatter,
                "primary HTTP status differs (expected {expected}, observed {actual})"
            );
        }
        write!(
            formatter,
            "Target primary HTTP response differs ({} differences). First difference {:?}",
            self.count, first.kind
        )?;
        if let Some(pointer) = &first.pointer {
            write!(formatter, " at {pointer:?}")?;
        }
        Ok(())
    }
}

impl std::error::Error for ResponseBlocker {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocking_evidence_is_bounded_without_projecting_values_or_truncated_paths() -> Result<()> {
        let mut differences = vec![ResponseDifference::body_value_mismatch(); 12];
        differences[0].pointer = "/one".into();
        differences[0].expected_type = Some("hidden".into());
        differences[1].pointer = "/large".repeat(MAX_PATH_BYTES);
        differences[2].pointer = "/bad\npath".into();
        let blocker = ResponseBlocker::from_differences(&differences).unwrap();
        blocker.validate()?;
        let text = serde_json::to_string(&blocker)?;
        assert!(!text.contains("hidden"));
        let mut blocker: ResponseBlocker = serde_json::from_str(&text)?;
        assert_eq!(blocker.count, 12);
        assert_eq!(blocker.differences.len(), MAX_LOCATIONS);
        assert!(blocker.to_string().contains("/one"));
        assert!(blocker.differences[1].pointer.is_none());
        assert!(blocker.differences[2].pointer.is_none());
        blocker.differences.push(blocker.differences[0].clone());
        assert!(blocker.validate().is_err());
        ResponseBlocker::status(200, 403).validate()?;
        Ok(())
    }
}
