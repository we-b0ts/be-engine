//! A Source observation contains either a validated input or a locator for
//! a protected value. Site names carry no transport or selector semantics.
use super::{Sample, validate_site};
use crate::observation::RequestScope;
use anyhow::{Result, ensure};
use regex_automata::meta::Regex;
use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize)]
#[serde(untagged, deny_unknown_fields)]
pub enum Recorded {
    Inline(Sample),
    Reference { site: String, reference: Reference },
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Reference {
    Response(ResponseReference),
    Request(RequestReference),
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResponseReference {
    pub pointer: String,
    pub extract: String,
    pub pattern: String,
}

/// Only the named provider knows the schema of its selector. The host
/// enforces the scope, digest, input constraint and consumption order.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RequestReference {
    pub protocol: String,
    pub selector: serde_json::Value,
    pub sha256: String,
    pub pattern: String,
}

impl Recorded {
    pub fn site(&self) -> &str {
        match self {
            Self::Inline(sample) => &sample.site,
            Self::Reference { site, .. } => site,
        }
    }

    pub fn validate(&self, scope: RequestScope) -> Result<()> {
        match self {
            Self::Inline(sample) => sample.validate(),
            Self::Reference { site, reference } => {
                validate_site(site)?;
                ensure!(
                    matches!(scope, RequestScope::Case { .. }),
                    "generated reference requires Case scope"
                );
                match reference {
                    Reference::Response(r) => {
                        validate_pointer(&r.pointer)?;
                        extraction(&r.extract)?;
                        constraint_regex(&r.pattern)?;
                    }
                    Reference::Request(r) => r.validate()?,
                }
                Ok(())
            }
        }
    }
}

impl RequestReference {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            !self.protocol.is_empty() && self.selector.is_object(),
            "generated request requires a provider and selector"
        );
        ensure!(
            self.sha256.len() == 64
                && self
                    .sha256
                    .bytes()
                    .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()),
            "expected a lowercase SHA-256 digest for generated request"
        );
        constraint_regex(&self.pattern)?;
        Ok(())
    }
}

pub fn validate_pointer(pointer: &str) -> Result<()> {
    ensure!(
        (pointer.is_empty() || pointer.starts_with('/'))
            && pointer.len() <= 1024
            && !pointer.chars().any(char::is_control),
        "expected a JSON Pointer of at most 1024 bytes"
    );
    let mut bytes = pointer.bytes();
    while let Some(byte) = bytes.next() {
        if byte == b'~' {
            ensure!(
                matches!(bytes.next(), Some(b'0' | b'1')),
                "invalid JSON Pointer escape"
            );
        }
    }
    Ok(())
}

fn compile(pattern: &str, anchored: bool) -> Result<Regex> {
    ensure!(
        (1..=512).contains(&pattern.len()) && regex_automata::util::syntax::parse(pattern).is_ok(),
        "invalid generated input regex (1..512 bytes)"
    );
    let bounded;
    let expression = if anchored {
        bounded = format!(r"\A(?:{pattern})\z");
        &bounded
    } else {
        pattern
    };
    Regex::builder()
        .configure(
            Regex::config()
                .nfa_size_limit(Some(512 * 1024))
                .dfa_size_limit(Some(64 * 1024))
                .hybrid_cache_capacity(64 * 1024),
        )
        .build(expression)
        .map_err(|_| anyhow::anyhow!("invalid or oversized generated input regex"))
}

pub(super) fn constraint_regex(pattern: &str) -> Result<Regex> {
    compile(pattern, true)
}

pub fn extraction(expression: &str) -> Result<Regex> {
    let regex = compile(expression, false)?;
    ensure!(
        regex.captures_len() == 2,
        "selector requires exactly one capture group"
    );
    Ok(regex)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use uuid::Uuid;

    #[test]
    fn protected_references_are_exclusive_typed_and_case_scoped() -> Result<()> {
        let case = RequestScope::Case {
            case_id: Uuid::new_v4(),
        };
        let mut row = json!({"site":"jobs/claim","reference":{
            "kind":"request","protocol":"other","selector":{"key":2},"sha256":"a".repeat(64),"pattern":"[a-z]+"}});
        let input: Recorded = serde_json::from_value(row.clone())?;
        input.validate(case)?;
        assert!(input.validate(RequestScope::Process).is_err());
        assert_eq!(input.site(), "jobs/claim");
        assert_eq!(serde_json::to_value(input)?, row);
        for (field, value) in [
            ("sha256", json!("A".repeat(64))),
            ("selector", json!("secret")),
            ("pattern", json!("[private")),
        ] {
            let mut invalid = row.clone();
            invalid["reference"][field] = value;
            let input: Recorded = serde_json::from_value(invalid)?;
            let error = input.validate(case).unwrap_err().to_string();
            assert!(!error.contains("private") && !error.contains("secret"));
        }
        row["input"] = json!({"format":"integer","value":1});
        assert!(serde_json::from_value::<Recorded>(row).is_err());
        for pointer in ["", "/", "/nested/0/a~1b~0"] {
            validate_pointer(pointer)?;
        }
        for pointer in ["no-root", "/a~", "/~2", "/tab\t"] {
            assert!(validate_pointer(pointer).is_err());
        }
        for selector in ["invalid", "(a)(b)", "(a{100000000})", "(private"] {
            assert!(extraction(selector).is_err());
        }
        let response = json!({"site":"ticket","reference":{"kind":"response","pointer":"/uri","extract":"key=(.*)","pattern":".+"}});
        serde_json::from_value::<Recorded>(response)?.validate(case)?;
        Ok(())
    }
}
