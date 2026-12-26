//! Script command, endpoint and ordered KEYS declarations.
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ScriptOperation {
    #[serde(rename = "EVAL")]
    Eval,
    #[serde(rename = "EVAL_RO")]
    EvalRo,
}

impl ScriptOperation {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Eval => "EVAL",
            Self::EvalRo => "EVAL_RO",
        }
    }
}

pub fn supports_script(operation: &str) -> bool {
    [ScriptOperation::Eval, ScriptOperation::EvalRo]
        .iter()
        .any(|allowed| operation.eq_ignore_ascii_case(allowed.as_str()))
}

pub trait ScriptResource {
    fn matches_endpoint(&self, host: &str, port: u16, db: i64) -> bool;
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScriptSelector<R> {
    pub operation: ScriptOperation,
    pub resource: R,
    pub script: ScriptDigest,
    pub keys: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScriptDigest {
    pub sha256: String,
}

impl<R> ScriptSelector<R> {
    pub fn validate(&self) -> Result<()> {
        let sha256 = &self.script.sha256;
        ensure!(
            sha256.len() == 64
                && sha256
                    .bytes()
                    .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase()),
            "process Redis {} script.sha256 requires a full lowercase SHA-256 digest",
            self.operation.as_str()
        );
        ensure!(
            (1..=32).contains(&self.keys.len())
                && self.keys.iter().all(|key| !key.trim().is_empty()
                    && key.len() <= 1024
                    && !key.contains(['\r', '\n', '\0'])),
            "process Redis {} requires 1..32 ordered exact keys of at most 1024 bytes",
            self.operation.as_str()
        );
        Ok(())
    }
}
