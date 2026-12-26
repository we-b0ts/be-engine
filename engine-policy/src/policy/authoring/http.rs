//! Integrated authoring regressions use application-composed registries and admission.
use crate::policy::native::*;
use crate::policy::*;
use anyhow::Result;
use serde_yaml::{Mapping, Value};
use std::collections::BTreeMap;
pub use traffic_policy_document::authoring::http::*;
fn expand(
    value: Option<HttpDocument>,
    resources: &BTreeMap<String, ResourceDeclaration>,
) -> Result<(Option<HttpPolicy>, Vec<Value>)> {
    traffic_policy_document::authoring::http::expand(value, resources, &super::context())
}
fn compact(
    rule: &PolicyRule,
    resources: &BTreeMap<String, ResourceDeclaration>,
    output: &mut Mapping,
) -> Result<bool> {
    traffic_policy_document::authoring::http::compact(rule, resources, output, &super::context())
}

mod tests;
