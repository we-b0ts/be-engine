use std::collections::BTreeSet;

use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use traffic_protocol::observation::format_endpoint;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum SigV4Authorization {
    AwsSigv4 {},
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SigV4RequestRule {
    pub host: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub method: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub query: Option<String>,
    pub authorization: SigV4Authorization,
}

pub fn validate_rules(rules: &[SigV4RequestRule]) -> Result<()> {
    ensure!(rules.len() <= 256, "too many SigV4 HTTP request rules");
    let mut routes = BTreeSet::new();
    for rule in rules {
        let authority: http::uri::Authority = rule.host.parse()?;
        ensure!(
            !rule.host.contains(['@', '/', '?', '#', '*'])
                && rule.host.len() <= 512
                && authority.port_u16().is_some_and(|port| {
                    port != 0 && format_endpoint(authority.host(), port) == rule.host
                }),
            "SigV4 HTTP request requires an exact lowercase host and port"
        );
        if let (Some(method), Some(path)) = (&rule.method, &rule.path) {
            let parsed: http::Method = method.parse()?;
            ensure!(
                parsed.as_str() == method.to_ascii_uppercase(),
                "SigV4 HTTP request requires an uppercase method"
            );
            crate::path_pattern::validate_literal_path(path)?;
            ensure!(
                path.len() <= 4096 && !path.contains('*'),
                "SigV4 HTTP request requires an exact path"
            );
            if let Some(query) = &rule.query {
                ensure!(
                    query.len() <= 4096 && !query.contains('#'),
                    "SigV4 HTTP request query must be bounded and exclude fragments"
                );
                let uri: http::uri::PathAndQuery = format!("{path}?{query}").parse()?;
                ensure!(
                    uri.query() == Some(query.as_str()),
                    "SigV4 HTTP request must preserve its exact query"
                );
            }
        } else {
            ensure!(
                rule.method.is_none() && rule.path.is_none() && rule.query.is_none(),
                "SigV4 HTTP request must omit method, path, and query together or declare both method and path"
            );
        }
        ensure!(
            routes.insert((&rule.host, &rule.method, &rule.path, &rule.query)),
            "duplicate SigV4 HTTP request route"
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    const HOST: &str = "s3.test:9100";
    const PATH: &str = "/wegent-archives";

    fn rule(query: Option<&str>) -> SigV4RequestRule {
        SigV4RequestRule {
            host: HOST.into(),
            method: Some("GET".into()),
            path: Some(PATH.into()),
            query: query.map(str::to_owned),
            authorization: SigV4Authorization::AwsSigv4 {},
        }
    }

    #[test]
    fn endpoint_scope_and_complete_routes_can_coexist() {
        let host_only = SigV4RequestRule {
            method: None,
            path: None,
            ..rule(None)
        };
        validate_rules(&[host_only.clone(), rule(None)]).unwrap();
        assert!(validate_rules(&[host_only.clone(), host_only.clone()]).is_err());

        for (method, path, query) in [
            (Some("GET"), None, None),
            (None, Some(PATH), None),
            (None, None, Some("location=")),
            (Some("GET"), None, Some("location=")),
            (None, Some(PATH), Some("location=")),
        ] {
            let partial = SigV4RequestRule {
                method: method.map(str::to_owned),
                path: path.map(str::to_owned),
                query: query.map(str::to_owned),
                ..host_only.clone()
            };
            assert!(validate_rules(&[partial]).is_err());
        }
    }

    #[test]
    fn authorization_policy_has_a_closed_discriminator() {
        let expected = json!({"kind":"aws_sigv4"});
        assert_eq!(
            serde_json::to_value(SigV4Authorization::AwsSigv4 {}).unwrap(),
            expected
        );
        assert!(
            serde_json::from_value::<SigV4Authorization>(json!({
                "kind": "aws_sigv4", "verify": false
            }))
            .is_err()
        );
    }
}
