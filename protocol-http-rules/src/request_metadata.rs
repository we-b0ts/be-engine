use std::collections::BTreeSet;

use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RequestMetadataRule {
    pub host: String,
    pub method: String,
    pub path: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub json_ipv4: Vec<String>,
}

pub fn validate_rules(rules: &[RequestMetadataRule]) -> Result<()> {
    ensure!(rules.len() <= 256, "too many HTTP request metadata rules");
    let mut routes = BTreeSet::new();
    for rule in rules {
        let host: http::uri::Authority = rule.host.parse()?;
        ensure!(
            host.as_str() == host.host() && rule.host == rule.host.to_ascii_lowercase(),
            "HTTP request metadata requires a literal lowercase HTTPS host"
        );
        let method: http::Method = rule.method.parse()?;
        ensure!(
            method.as_str() == rule.method.to_ascii_uppercase(),
            "HTTP request metadata requires an uppercase method"
        );
        crate::path_pattern::validate_literal_path(&rule.path)?;
        ensure!(
            !rule.path.contains('*') && routes.insert((&rule.host, &rule.method, &rule.path)),
            "HTTP request metadata requires a unique exact route"
        );
        ensure!(
            !rule.json_ipv4.is_empty(),
            "HTTP request metadata requires a selected location"
        );
        ensure!(
            rule.json_ipv4.len() <= 16,
            "too many HTTP JSON address fields"
        );
        let mut fields = BTreeSet::new();
        for pointer in &rule.json_ipv4 {
            traffic_value::path::validate(pointer, true)?;
            ensure!(
                !pointer.is_empty() && !pointer.contains('*') && fields.insert(pointer),
                "HTTP request metadata requires a unique exact JSON address pointer"
            );
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    const PATH: &str = "/connection/open";

    fn rule() -> RequestMetadataRule {
        RequestMetadataRule {
            host: "gateway.example".into(),
            method: "POST".into(),
            path: PATH.into(),
            json_ipv4: vec!["/address".into()],
        }
    }

    #[test]
    fn validates_one_exact_scope_and_an_exact_pointer() {
        validate_rules(&[rule()]).unwrap();
        assert!(validate_rules(&[rule(), rule()]).is_err());
        let mut invalid = rule();
        invalid.path = "/*".into();
        assert!(validate_rules(&[invalid]).is_err());
        let mut invalid = rule();
        invalid.json_ipv4 = vec!["/addresses/*".into()];
        assert!(validate_rules(&[invalid]).is_err());
        let mut invalid = rule();
        invalid.json_ipv4.clear();
        assert!(validate_rules(&[invalid]).is_err());
    }
}
