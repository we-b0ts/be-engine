//! Select against a single immutable Source view before any token is replaced.
use super::*;
use std::cell::OnceCell;

pub(crate) struct SourceScope<'a> {
    request: &'a Value,
    path: String,
    body: OnceCell<Option<Value>>,
}

impl<'a> SourceScope<'a> {
    pub(super) fn new(request: &'a Value) -> Self {
        let path = request["uri"]
            .as_str()
            .and_then(|uri| uri.parse::<hyper::Uri>().ok())
            .map(|uri| uri.path().to_string())
            .unwrap_or_default();
        Self::with_path(request, path)
    }

    pub(crate) fn with_path(request: &'a Value, path: String) -> Self {
        Self {
            request,
            path,
            body: OnceCell::new(),
        }
    }

    pub(crate) fn matches(
        &self,
        scope: &crate::policy::NativeMatch,
        when: Option<&crate::policy::SourceCondition>,
    ) -> bool {
        let method = self.request["method"].as_str().unwrap_or_default();
        scope.matches_route(method, &self.path)
            && when.is_none_or(|condition| {
                self.body
                    .get_or_init(|| {
                        crate::policy::runtime::case_condition::request_body(self.request)
                    })
                    .as_ref()
                    .is_some_and(|body| condition.matches_body(body))
            })
    }
}

impl RuntimeJwtRule {
    pub(super) fn selects(&self, scope: &SourceScope<'_>) -> bool {
        self.scope
            .as_ref()
            .is_none_or(|(selector, when)| scope.matches(selector, when.as_ref()))
    }
}

pub(super) struct SelectedRules<'a> {
    pub(super) rules: Vec<&'a RuntimeJwtRule>,
    pub(super) signed_timestamps: Vec<&'a (crate::policy::NativeRule, PathBuf)>,
}

impl RequestRuleRuntime {
    pub(super) fn select(&self, request: &Value) -> SelectedRules<'_> {
        let scope = SourceScope::new(request);
        SelectedRules {
            rules: self
                .rules
                .iter()
                .filter(|rule| rule.selects(&scope))
                .collect(),
            signed_timestamps: self
                .signed_timestamps
                .iter()
                .filter(|(rule, _)| {
                    rule.selector.api.is_some() && scope.matches(&rule.selector, rule.when.as_ref())
                })
                .collect(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use traffic_engine_replay::input_rules::RequestTransform;

    #[test]
    fn route_checks_precede_body_decoding_and_share_the_first_result() {
        let request = json!({
            "method":"POST","uri":"http://host/tasks?dry=1",
            "body":{"encoding":"utf8","truncated":false,"data":r#"{"active":true}"#}
        });
        let scope = SourceScope::new(&request);
        let mut selector = crate::policy::NativeMatch {
            api: Some("POST /unrelated".into()),
            ..Default::default()
        };
        let condition = serde_json::from_value(json!({
            "request_body_json":{"/active":{"equals":true}}
        }))
        .unwrap();
        assert!(!scope.matches(&selector, Some(&condition)));
        assert!(scope.body.get().is_none());
        selector.api = Some("POST /tasks".into());
        assert!(scope.matches(&selector, None));
        assert!(scope.body.get().is_none());
        assert!(scope.matches(&selector, Some(&condition)));
        let decoded = scope.body.get().unwrap().as_ref().unwrap();
        assert!(scope.matches(&selector, Some(&condition)));
        assert!(std::ptr::eq(
            scope.body.get().unwrap().as_ref().unwrap(),
            decoded
        ));
    }

    #[test]
    fn dispatch_uses_the_loaded_policy_snapshot_and_does_not_copy_an_unselected_input() -> Result<()>
    {
        let root = tempfile::tempdir()?;
        let policy = root.path().join("policy.yaml");
        let rule = json!({
            "id":"conditional-jwt","match":{"api":"POST /tasks"},
            "when":{"request_body_json":{"/active":{"equals":true}}},
            "effect":{"kind":"input_jwt","location":{"kind":"bearer_header","name":"authorization"},
                "algorithm":"HS256","time":"preserve_relative","signing_key":{"kind":"target_env","name":"UNAVAILABLE_KEY"}},
            "proof":{"source":"auth.py:verify","fact":"Only active tasks use this Source credential for authentication"}
        });
        std::fs::write(
            &policy,
            serde_yaml::to_string(&json!({"format":"traffic-policy/v3","rules":[rule]}))?,
        )?;
        let assertions =
            crate::primary_protocol::assertion::ResponseAssertionRuntime::load_for_session(
                &policy,
            )?;
        std::fs::write(&policy, "invalid policy")?;
        let mut runtime = assertions.request_rules(root.path())?;
        assert_eq!(runtime.rules.len(), 1);
        assert!(RequestRuleRuntime::load(root.path(), &policy).is_err());
        let mut source = crate::request_rules::tests::request(json!({"iat":3}), "any", 2);
        source["method"] = json!("POST");
        source["uri"] = json!("/tasks");
        source["body"]["data"] = json!(r#"{"active":false}"#);
        runtime.freeze_for_request(&source)?;
        let result = runtime.transform(&source, Utc::now(), true)?;
        assert!(result.transformed.is_none());
        assert!(result.observations.is_empty());
        assert!(!result.register_derived_input);
        source["body"]["data"] = json!(r#"{"active":true}"#);
        assert!(runtime.transform(&source, Utc::now(), true).is_err());
        Ok(())
    }
}
