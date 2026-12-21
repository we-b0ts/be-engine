//! Restore a missing Case sample only from the frozen evidence reference.
use super::*;
use base64::{Engine, engine::general_purpose::STANDARD};
use traffic_model::{observation::generated::Constraint, session::SessionEvent};
use traffic_recording_store::{
    session::{
        ownership::{EvidenceSource, GeneratedEvidence},
        query_events_from,
    },
    session_records::query_dependency,
};

fn event(root: &Path, seq: u64) -> Result<SessionEvent> {
    let row = query_events_from(root, seq)?
        .next()
        .context("missing evidence event")??;
    ensure!(row.sequence == seq, "missing evidence event {seq}");
    Ok(row.event)
}

pub(super) fn recover(root: &Path, r: &GeneratedEvidence, scope: RequestScope) -> Result<Sample> {
    let (input, constraint) = match &r.source {
        EvidenceSource::Literal { input, constraint } => (input.clone(), constraint.clone()),
        EvidenceSource::ResponsePart {
            pointer,
            pattern,
            extract,
        } => {
            let SessionEvent::PrimaryResponsePart {
                exchange: owner,
                data_base64,
                ..
            } = event(root, r.evidence_seq)?
            else {
                anyhow::bail!("expected response part")
            };
            ensure!(
                scope == RequestScope::Case { case_id: owner },
                "response belongs to another Case"
            );
            protected(&data_base64, pointer, pattern, extract.as_deref())?
        }
        EvidenceSource::RedisArgument {
            index,
            pointer,
            pattern,
        } => {
            let record = query_dependency(root, r.evidence_seq)?;
            let arg = &record["args"][*index];
            ensure!(
                arg["truncated"] == false && arg["encoding"] == "base64",
                "expected complete Redis argument"
            );
            protected(
                arg["data"].as_str().context("missing argument")?,
                pointer,
                pattern,
                None,
            )?
        }
        EvidenceSource::HttpRequest(reference) => {
            return super::protected::recover(root, r.evidence_seq, r.site.clone(), reference);
        }
        EvidenceSource::MysqlLiteral { sha256, pattern } => {
            let record: MysqlLiteralEvidence =
                serde_json::from_value(query_dependency(root, r.evidence_seq)?)
                    .ok()
                    .context("expected MySQL request evidence")?;
            ensure!(
                record.capture_complete && record.event_type == "mysql_exchange",
                "expected complete MySQL request evidence"
            );
            return super::sql::resolve_literal(r.site.clone(), &record.sql, sha256, pattern);
        }
    };
    Ok(Sample {
        site: r.site.clone(),
        input,
        constraint,
    })
}

#[derive(Deserialize)]
struct MysqlLiteralEvidence {
    event_type: String,
    capture_complete: bool,
    sql: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ResponseReference {
    pointer: String,
    extract: String,
    pattern: String,
}

pub(super) fn resolve_response(site: String, input: Input, body: &[u8]) -> Result<Sample> {
    validate_site(&site)?;
    let Input::Text(reference) = input else {
        anyhow::bail!("expected response reference")
    };
    let r: ResponseReference = serde_json::from_str(&reference)
        .ok()
        .context("invalid response reference")?;
    let (input, constraint) = protected_json(body, &r.pointer, &r.pattern, Some(&r.extract))?;
    let sample = Sample {
        site,
        input,
        constraint,
    };
    sample.validate()?;
    Ok(sample)
}

fn protected(
    data: &str,
    pointer: &str,
    pattern: &str,
    extract: Option<&str>,
) -> Result<(Input, Option<Constraint>)> {
    protected_json(
        &STANDARD
            .decode(data)
            .ok()
            .context("invalid evidence encoding")?,
        pointer,
        pattern,
        extract,
    )
}
fn protected_json(
    data: &[u8],
    pointer: &str,
    pattern: &str,
    extract: Option<&str>,
) -> Result<(Input, Option<Constraint>)> {
    let json: serde_json::Value = serde_json::from_slice(data)
        .ok()
        .context("invalid evidence JSON")?;
    let value = json
        .pointer(pointer)
        .and_then(|v| v.as_str())
        .context("missing evidence string")?;
    let value = if let Some(expr) = extract {
        let re = regex_automata::meta::Regex::new(expr).context("invalid evidence selector")?;
        ensure!(
            re.captures_len() == 2,
            "selector requires exactly one capture group"
        );
        let mut captures = re.create_captures();
        re.captures(value, &mut captures);
        let span = captures.get_group(1).context("missing evidence capture")?;
        &value[span.start..span.end]
    } else {
        value
    };
    Ok((
        Input::Text(value.into()),
        Some(Constraint::Regex {
            pattern: pattern.into(),
        }),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn response_reference_requires_the_declared_field_and_format() -> Result<()> {
        let reference = Input::Text(
            r#"{"pointer":"/url","extract":"[?&]key=([a-z]+)","pattern":"[a-z]{3}"}"#.into(),
        );
        let resolve = |data: &[u8]| resolve_response("example.key".into(), reference.clone(), data);
        let sample = resolve(br#"{"url":"https://example.org/?key=abc"}"#)?;
        assert!(matches!(sample.input,Input::Text(s) if s=="abc"));
        assert!(resolve(br#"{"other":"?key=abc"}"#).is_err());
        assert!(resolve(br#"{"url":"?key=ab"}"#).is_err());
        Ok(())
    }

    #[test]
    fn protected_field_is_required_and_constrained() -> Result<()> {
        let data = STANDARD.encode(br#"{"a":["abc"]}"#);
        let (input, constraint) = protected(&data, "/a/0", "^abc$", None)?;
        Sample {
            site: "example".into(),
            input,
            constraint,
        }
        .validate()?;
        assert!(protected(&data, "/a/1", "^abc$", None).is_err());
        let (part, _) = protected(&data, "/a/0", "^bc$", Some("^a(.*)$"))?;
        assert!(matches!(part, Input::Text(s) if s == "bc"));
        for bad in ["abc", "(a)(b)", "x(.*)"] {
            assert!(protected(&data, "/a/0", ".*", Some(bad)).is_err());
        }
        Ok(())
    }
}
