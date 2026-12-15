//! Evaluate one primary response using native envelopes and content contracts.
use super::*;
mod auth;
mod optional;

pub(super) fn evaluate_response(
    inputs: AssertionInputs,
    loaded: &LoadedReplayPolicy,
) -> Result<ResponseAssertionCaseReport> {
    let AssertionInputs {
        body_available,
        times,
        request_times,
        case_id,
        request,
        request_path,
        expected_request_headers,
        actual_request_headers,
        expected_status,
        expected_headers,
        expected_sse_observation,
        expected_body,
        expected_path,
        expected_fingerprint,
        actual_status,
        actual_headers,
        actual_sse_observation,
        mut actual_body,
        actual_path,
        actual_fingerprint,
    } = inputs;
    let clocks = crate::value_contract::json::AnchorClocks::for_response(request_times, times);
    let global_json = loaded
        .compiled
        .as_ref()
        .and_then(|policy| policy.global_json.as_ref());
    let auth_matcher = global_json.and_then(crate::policy::CompiledJsonPolicy::auth_matcher);
    let opaque_response_values =
        global_json.is_some_and(crate::policy::CompiledJsonPolicy::opaque_response_values);
    ensure!(
        loaded.document.version >= 3,
        "runner-owned response assertions require replay policy version 3"
    );
    let path = uri_path(&request.uri);
    let source_request_body = request
        .body
        .as_ref()
        .map(|body| decode_body(body, "immutable Source request"))
        .transpose()?
        .filter(|_| {
            loaded
                .compiled
                .as_ref()
                .is_some_and(|policy| policy.native.iter().any(|rule| rule.rule.when.is_some()))
        })
        .and_then(|body| crate::json_value::parse(&body));
    let native_selected = loaded
        .compiled
        .as_ref()
        .map(|compiled| {
            native::selected(
                compiled,
                &request.method,
                &path,
                source_request_body.as_ref(),
            )
            .into_iter()
            .filter(|rule| body_available || !rule.rule.effect.is_response_body())
            .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    let native_root = if native::needs_startup(&native_selected) {
        crate::config::resolve_unified_policy_root(&loaded.path)?
    } else {
        PathBuf::from(".")
    };
    let native_context = loaded
        .compiled
        .as_ref()
        .map(|_| {
            native::NativeResponseContext::from_rules(
                &native_selected,
                &native_root,
                request_path.parent().unwrap_or(Path::new(".")),
            )
        })
        .transpose();
    let (native_context, native_key_unavailable) = match native_context {
        Ok(context) => (context, false),
        Err(_)
            if native_selected.iter().any(|rule| {
                matches!(
                    rule.rule.effect,
                    crate::policy::NativeEffect::ResponseJwt(_)
                )
            }) =>
        {
            (None, true)
        }
        Err(error) => return Err(error),
    };
    let native_body_ids = native_selected.iter().filter(|rule|
        matches!(&rule.rule.effect, crate::policy::NativeEffect::ResponseBody(effect) if effect.codec != crate::policy::native::BodyCodec::Json))
        .map(|rule| rule.rule.id.clone()).collect::<Vec<_>>();
    let native_headers = loaded
        .compiled
        .as_ref()
        .map(|_| {
            let rules = native_selected.iter().copied().cloned().collect::<Vec<_>>();
            crate::policy::runtime::native_projection::project_native(&rules)
        })
        .transpose()?;
    let response_rules = native_headers
        .as_ref()
        .map_or(&loaded.document.response_rules, |projection| {
            &projection.document.response_rules
        });
    let response_fields = response_rules.matching_replay_fields(&request.method, &path);
    let body_rules = response_rules.matching_response_body_rules(&request.method, &path);
    let body_rules = if loaded.compiled.is_some() {
        native::body::merge_opaque(body_rules)?
    } else {
        body_rules
    };
    ensure!(
        body_rules.len() <= 1,
        "multiple response-body rules match {} {}",
        request.method,
        path
    );
    let gateway_protocol = request.gateway_protocol()?;
    let mut report = ResponseAssertionCaseReport::new(
        case_id,
        request.method.clone(),
        path,
        gateway_protocol,
        request_path.display().to_string(),
        loaded.path.display().to_string(),
        loaded.fingerprint.clone(),
        expected_path.display().to_string(),
        expected_fingerprint,
        actual_path.display().to_string(),
        actual_fingerprint,
    );
    if native_key_unavailable {
        let mut difference = ResponseDifference::body_value_mismatch();
        difference.kind = ResponseDifferenceKind::JwtSigningKeyUnavailable;
        report.differences.push(difference);
    }
    if expected_status != actual_status {
        report
            .differences
            .push(ResponseDifference::status(expected_status, actual_status));
    }
    let has_header_identity = |name: &str| {
        native_selected.iter().any(|rule| {
            matches!(
                &rule.rule.effect,
                crate::policy::NativeEffect::ResponseIdentity(
                    crate::policy::native::ResponseIdentityEffect::Header { header }
                ) if header.eq_ignore_ascii_case(name)
            )
        })
    };
    let global_http = loaded
        .compiled
        .as_ref()
        .and_then(|compiled| compiled.http.as_ref());
    let has_other_header_rule = |name: &str, path: &str| {
        global_http.is_some_and(|http| http.headers.contains_key(name))
            || response_rules.headers.iter().any(|(api, rules)| {
                crate::policy::runtime::response_headers::matches(api, path)
                    && rules
                        .iter()
                        .any(|rule| rule.header.eq_ignore_ascii_case(name))
            })
            || native_selected.iter().any(|rule| {
                matches!(
                    &rule.rule.effect,
                    crate::policy::NativeEffect::ResponseJwt(effect)
                    if effect.location.as_ref().is_some_and(|location| {
                        location.header.eq_ignore_ascii_case(name)
                    })
                )
            })
    };
    let location = native::response_identity::LOCATION;
    let default_location = global_json.filter(|_| {
        opaque_response_values
            && !has_header_identity(location)
            && !has_other_header_rule(location, &report.path)
    });
    let is_opaque_header =
        |name: &str| has_header_identity(name) || default_location.is_some() && name == location;
    if gateway_protocol == ResponseGatewayProtocol::Http {
        let unowned_headers = global_http
            .filter(|http| http.headers.keys().any(|name| has_header_identity(name)))
            .map(|http| {
                let mut http = http.clone();
                http.headers.retain(|name, _| !has_header_identity(name));
                http
            });
        sse::compare(
            expected_sse_observation,
            actual_sse_observation,
            &mut report,
        );
        headers::compare_with_rules(
            expected_headers.as_ref(),
            actual_headers.as_ref(),
            expected_request_headers.as_ref(),
            actual_request_headers.as_ref(),
            native_headers
                .as_ref()
                .map_or(&loaded.document.response_rules.headers, |projection| {
                    &projection.document.response_rules.headers
                }),
            unowned_headers.as_ref().or(global_http),
            clocks,
            |name| opaque_response_values || is_opaque_header(name),
            &mut report,
        )?;
    }
    if let Some(projection) = &native_headers {
        for id in report
            .applied_header_rule_ids
            .iter_mut()
            .chain(&mut report.unused_applicable_header_rule_ids)
        {
            if let Some(native_id) = projection.response_aliases.get(id) {
                *id = native_id.clone();
            }
        }
    }
    if let Some(context) = &native_context {
        if gateway_protocol == ResponseGatewayProtocol::Http {
            context.compare_identity_headers(
                expected_headers.as_ref(),
                actual_headers.as_ref(),
                default_location.map(|policy| (policy, clocks)),
                &mut report,
            )?;
        }
        for (id, header, result) in context.header_results(
            expected_headers.as_ref(),
            actual_headers.as_ref(),
            request_times,
        ) {
            let pointer = format!("$headers/{header}");
            if let Err(kind) = &result {
                report.unused_applicable_header_rule_ids.push(id);
                report
                    .differences
                    .push(ResponseDifference::header(&header, *kind));
            } else {
                report
                    .differences
                    .retain(|difference| difference.pointer != pointer);
                report.applied_header_rule_ids.push(id);
                report
                    .identity_pairs
                    .extend(result.expect("validated header JWT identities"));
            }
        }
    }
    if gateway_protocol == ResponseGatewayProtocol::Http
        && let Some(matcher) = &auth_matcher
    {
        let auth_clocks =
            crate::value_contract::json::AnchorClocks::for_response(request_times, request_times);
        auth::compare_headers(
            expected_headers.as_ref(),
            actual_headers.as_ref(),
            &mut report,
            |name, path| is_opaque_header(name) || has_other_header_rule(name, path),
            |source| matcher.recognizes_authorization(source),
            |source, target, carrier| {
                matcher.compare_with_rule(source, target, carrier, auth_clocks)
            },
        );
    }
    if opaque_response_values && gateway_protocol == ResponseGatewayProtocol::Http {
        headers::defer_ordinary(
            expected_headers.as_ref(),
            actual_headers.as_ref(),
            |name, path| has_header_identity(name) || has_other_header_rule(name, path),
            &mut report,
        );
    }
    if !body_available {
        report.finish(&[], &[]);
        return Ok(report);
    }
    let plain_http_body = opaque_response_values
        && gateway_protocol == ResponseGatewayProtocol::Http
        && body_rules.is_empty()
        && response_fields.is_empty()
        && !native_selected
            .iter()
            .any(|rule| rule.rule.effect.is_response_body());
    if plain_http_body
        && let Some((passes, diagnosis, inferences)) = traffic_policy_content::docx::infer_docx(
            expected_body.body(),
            actual_body.body(),
            clocks,
        )?
    {
        report.body_codec = diagnosis.codec;
        report.body_diagnosis = Some(diagnosis);
        report.inferences.merge(inferences);
        if !passes {
            report
                .differences
                .push(ResponseDifference::body_value_mismatch());
        }
        if let Some(difference) = expected_body.type_difference(&actual_body) {
            report.differences.push(difference);
        }
        if !expected_body.gateway_metadata_matches(&actual_body) {
            report
                .differences
                .push(ResponseDifference::gateway_metadata_mismatch());
        }
        report.finish(&[], &[]);
        return Ok(report);
    }
    let use_json = gateway_protocol == ResponseGatewayProtocol::Http
        && body_rules.is_empty()
        && native_context
            .as_ref()
            .is_none_or(|context| context.is_empty())
        && global_json.is_some_and(|plan| {
            opaque_response_values || !plan.fields.is_empty() || plan.infers_positional_identities()
        });
    if use_json
        && plain_http_body
        && expected_body.type_difference(&actual_body).is_none()
        && expected_body.gateway_metadata_matches(&actual_body)
        && let Some(comparison) = global_json.and_then(|plan| {
            crate::value_contract::global::plain_session_json(
                expected_body.body(),
                actual_body.body(),
                plan,
                true,
            )
        })
    {
        report.body_codec = ResponseBodyCodec::Json;
        if let Some(diff) = comparison.differences.into_iter().next() {
            report.differences.push(unified::contract_difference(diff));
        }
        report.finish(&[], &[]);
        return Ok(report);
    }
    let mut decoded = if use_json {
        unified::JsonBodies::decode(expected_body.body(), actual_body.body())
    } else {
        None
    };
    if opaque_response_values
        && gateway_protocol == ResponseGatewayProtocol::Http
        && body_rules.is_empty()
        && native_context
            .as_ref()
            .filter(|context| !context.is_empty())
            .map(|context| context.payload_codec(&[]))
            .transpose()?
            .is_none_or(|codec| codec == crate::policy::Codec::Json)
    {
        let authored = global_json
            .into_iter()
            .flat_map(|plan| plan.fields.keys().map(String::as_str))
            .chain(
                native_context
                    .iter()
                    .flat_map(native::NativeResponseContext::body_patterns),
            )
            .chain(response_fields.iter().map(|field| field.pointer.as_str()));
        report.deferred_optional_differences =
            optional::normalize(&expected_body, &mut actual_body, authored, &mut decoded)?;
    }
    let global_body_selected = global_json
        .map(|plan| {
            if decoded.is_some() || !plan.fields.is_empty() {
                return Ok(true);
            }
            crate::json_value::parse(expected_body.body())
                .map(|source| -> Result<bool> {
                    if plan.infers_positional_identities() {
                        return Ok(true);
                    }
                    if !plan
                        .selected_fields_with_clocks(&source, clocks)?
                        .is_empty()
                    {
                        return Ok(true);
                    }
                    Ok(gateway_protocol == ResponseGatewayProtocol::Http
                        && body_rules.is_empty()
                        && auth_matcher.as_ref().is_some_and(|matcher| {
                            auth::body_matches(matcher, source, actual_body.body(), clocks)
                        }))
                })
                .unwrap_or(Ok(false))
        })
        .transpose()?
        .unwrap_or(false);
    if global_body_selected && body_rules.is_empty()
        || native_context
            .as_ref()
            .is_some_and(|context| !context.is_empty())
    {
        let mut applicable_ids = Vec::new();
        if let Some(context) = native_context
            .as_ref()
            .filter(|context| !context.is_empty())
        {
            let codec = context.payload_codec(&[])?;
            ensure!(
                body_rules.is_empty()
                    || crate::value_codec::protobuf_schema(&codec).is_some()
                        && body_rules
                            .iter()
                            .all(|rule| rule.codec == ResponseBodyCodec::Protobuf),
                "native value contracts cannot consume another opaque body codec"
            );
            let mut comparison = context.compare_encoded_global(
                expected_body.body(),
                actual_body.body(),
                &[],
                global_json,
                clocks,
            )?;
            applicable_ids.extend(context.rule_ids());
            report.body_codec = if crate::value_codec::protobuf_schema(&codec).is_some() {
                ResponseBodyCodec::Protobuf
            } else {
                ResponseBodyCodec::Json
            };
            if report.body_codec == ResponseBodyCodec::Protobuf
                && !comparison.passed()
                && let Ok(mut diagnosis) = diagnose_response_body(
                    expected_body.body(),
                    actual_body.body(),
                    ResponseBodyCodec::Protobuf,
                )
            {
                diagnosis.configured = true;
                diagnosis.used_for_verdict = false;
                report.body_diagnosis = Some(diagnosis);
            }
            comparison.scope_identity_positions(&["primary-response"]);
            report.identity_pairs.extend(comparison.identity_pairs());
            comparison.inferences.scope(Some(codec.id()), None, None);
            report.inferences.merge(comparison.inferences);
            report.applied_body_rule_ids.extend(comparison.evaluated);
            for diff in comparison.differences {
                report.differences.push(unified::contract_difference(diff));
            }
            if let Some(difference) = expected_body.type_difference(&actual_body) {
                report.differences.push(difference);
            }
            if !expected_body.gateway_metadata_matches(&actual_body) {
                report
                    .differences
                    .push(ResponseDifference::gateway_metadata_mismatch());
            }
        } else {
            ensure!(
                body_rules.is_empty(),
                "generic and native opaque body contracts require one compiled codec owner"
            );
            unified::compare(
                global_json,
                &expected_body,
                &actual_body,
                decoded,
                clocks,
                &mut report,
            )?;
        }
        applicable_ids.retain(|id| report.applied_body_rule_ids.contains(id));
        report.finish(&[], &applicable_ids);
        return Ok(report);
    }
    if let Some(rule) = body_rules.first() {
        ensure!(
            response_fields.is_empty(),
            "typed response-body rules cannot be combined with JSON response rules"
        );
        let (body_matches, body_diagnosis) = traffic_policy_content::body::evaluate(
            traffic_extensions::policies(),
            rule,
            expected_body.body(),
            actual_body.body(),
            times,
        )?;
        report.body_codec = body_diagnosis.codec;

        if loaded.compiled.is_some() {
            report.applied_body_rule_ids.extend(native_body_ids.clone());
        } else {
            report.applied_body_rule_ids.push(rule.id.clone());
        }
        report.body_diagnosis = Some(body_diagnosis);
        let body_type_difference = expected_body.type_difference(&actual_body);
        if !body_matches
            || body_type_difference.is_some()
            || !expected_body.gateway_metadata_matches(&actual_body)
        {
            if !body_matches {
                report
                    .differences
                    .push(ResponseDifference::body_value_mismatch());
            }
            if let Some(difference) = body_type_difference {
                report.differences.push(difference);
            }
            if !expected_body.gateway_metadata_matches(&actual_body) {
                report
                    .differences
                    .push(ResponseDifference::gateway_metadata_mismatch());
            }
        }
        report.finish(
            &[],
            if loaded.compiled.is_some() {
                &native_body_ids
            } else {
                std::slice::from_ref(&rule.id)
            },
        );
        return Ok(report);
    }

    if let Some(codec) = expected_body
        .protocol_body_codec()
        .filter(|codec| actual_body.protocol_body_codec() == Some(*codec))
    {
        ensure!(
            response_fields.is_empty(),
            "JSON response rules cannot apply to an opaque native value response"
        );
        let (body_matches, diagnosis) = traffic_policy_content::body::compare_declared(
            traffic_extensions::policies(),
            codec,
            expected_body.body(),
            actual_body.body(),
        )?;
        report.body_codec = diagnosis.codec;
        report.body_diagnosis = Some(diagnosis);
        if !body_matches {
            report
                .differences
                .push(ResponseDifference::body_value_mismatch());
        }
        if let Some(difference) = expected_body.type_difference(&actual_body) {
            report.differences.push(difference);
        }
        if !expected_body.gateway_metadata_matches(&actual_body) {
            report
                .differences
                .push(ResponseDifference::gateway_metadata_mismatch());
        }
        report.finish(&[], &[]);
        return Ok(report);
    }

    // A rejected Session document must not regain JSON equivalence through
    // serde_json's last-key-wins fallback (or a rounded decimal).
    let parse_body = |bytes: &[u8]| {
        if opaque_response_values {
            crate::json_value::parse(bytes)
        } else {
            serde_json::from_slice(bytes).ok()
        }
    };
    match (
        parse_body(expected_body.body()),
        parse_body(actual_body.body()),
    ) {
        (Some(expected), Some(actual)) => {
            report.body_codec = ResponseBodyCodec::Json;
            let applicable_fields =
                compare_json(&expected, &actual, &response_fields, &mut report, clocks);
            if let Some(difference) = expected_body.type_difference(&actual_body) {
                report.differences.push(difference);
            }
            if !expected_body.gateway_metadata_matches(&actual_body) {
                report
                    .differences
                    .push(ResponseDifference::gateway_metadata_mismatch());
            }
            report.finish(&applicable_fields, &[]);
        }
        _ => {
            report.body_codec = ResponseBodyCodec::ExactBytes;
            let bodies_match = expected_body.body() == actual_body.body();
            let body_type_difference = expected_body.type_difference(&actual_body);
            // Configured response rules are JSON-pointer-based and cannot apply
            // to a non-JSON body. When the bodies are byte-equal there is no
            // difference for any rule to evaluate, so the case passes
            // regardless of configured rules. Only a differing non-JSON body
            // with configured rules is unevaluable, because the rules cannot
            // judge whether the difference would be tolerated.
            ensure!(
                (bodies_match && body_type_difference.is_none()) || response_fields.is_empty(),
                "response rules require JSON response bodies"
            );
            if !bodies_match {
                report
                    .differences
                    .push(ResponseDifference::exact_body_mismatch());
                let expected_body_value = expected_body.body();
                let actual_body_value = actual_body.body();
                if let Some(diagnosis) = traffic_policy_content::body::discover(
                    traffic_extensions::policies(),
                    expected_body_value,
                    actual_body_value,
                )? {
                    report.body_codec = diagnosis.codec;
                    report.body_diagnosis = Some(diagnosis);
                }
            }
            if let Some(difference) = body_type_difference {
                report.differences.push(difference);
            }
            if !expected_body.gateway_metadata_matches(&actual_body) {
                report
                    .differences
                    .push(ResponseDifference::gateway_metadata_mismatch());
            }
            report.finish(&[], &[]);
        }
    }
    Ok(report)
}
