//! Collect all selectors before opening the timeline. Selected dependency
//! requests are projected by their installed provider. Only matched text
//! survives the visit, scoped to a single recorded draw or frozen correction.
use super::*;
use crate::protocols::DependencyProviders;
use regex_automata::meta::Regex;
use traffic_model::observation::generated::{
    Constraint, Reference, RequestReference, extraction, validate_pointer,
};
use traffic_protocol::generated::RequestFields;
use traffic_recording_store::{
    session::{
        generated::{Request as Source, Response, Selection},
        ownership::{EvidenceSource, GeneratedEvidence},
    },
    source::digest,
};

#[cfg(test)]
mod tests;

pub(super) enum Draw {
    Inline(Input, Option<Constraint>),
    Request(usize),
    Response(usize),
}

struct Slot {
    pattern: String,
    value: Option<String>,
}

impl Slot {
    fn sample(&mut self, site: String) -> Result<Sample> {
        Ok(Sample {
            site,
            input: Input::Text(
                self.value
                    .take()
                    .context("missing protected generated input")?,
            ),
            constraint: Some(Constraint::Regex {
                pattern: std::mem::take(&mut self.pattern),
            }),
        })
    }
}

#[derive(Default)]
pub(super) struct Resolved {
    requests: Vec<Slot>,
    responses: Vec<Slot>,
}

impl Resolved {
    pub(super) fn sample(&mut self, site: String, draw: Draw) -> Result<Sample> {
        match draw {
            Draw::Inline(input, constraint) => Ok(Sample {
                site,
                input,
                constraint,
            }),
            Draw::Request(index) => self.requests[index].sample(site),
            Draw::Response(index) => self.responses[index].sample(site),
        }
    }
}

struct Group {
    fields: Box<dyn RequestFields>,
    // Several sites may read a field with the same selector. In particular,
    // all SQL literals share one provider slot and one digest per candidate.
    digests: HashMap<usize, HashMap<String, Vec<usize>>>,
}

impl Group {
    fn visit(&mut self, doc: &serde_json::Value, slots: &mut [Slot]) -> Result<()> {
        if self.digests.is_empty() {
            return Ok(());
        }
        self.fields.visit(doc, &mut |field, text| {
            if let Some(wanted) = self.digests.get_mut(&field)
                && (1..=1024).contains(&text.len())
                && let Some(indices) = wanted.remove(&digest(text.as_bytes()))
            {
                for index in indices {
                    slots[index].value = Some(text.to_owned());
                }
                if wanted.is_empty() {
                    self.digests.remove(&field);
                }
            }
        })
    }
}

struct ResponseField {
    case: Uuid,
    pointer: String,
    extract: Option<Regex>,
    slot: usize,
}

impl ResponseField {
    fn read(&self, case: Uuid, doc: &traffic_value::Value) -> Result<String> {
        ensure!(self.case == case, "response belongs to another Case");
        let text = doc
            .pointer(&self.pointer)
            .and_then(|v| v.as_str())
            .context("missing evidence string")?;
        let value = if let Some(regex) = &self.extract {
            let mut captures = regex.captures_iter(text);
            let span = captures
                .next()
                .and_then(|c| c.get_group(1))
                .context("missing evidence capture")?;
            ensure!(
                captures.next().is_none(),
                "ambiguous response evidence capture"
            );
            &text[span.start..span.end]
        } else {
            text
        };
        ensure!(
            (1..=1024).contains(&value.len()),
            "invalid generated response input length"
        );
        Ok(value.to_owned())
    }
}

#[derive(Default)]
pub(super) struct References {
    selection: Selection,
    groups: HashMap<(Source, &'static str), Group>,
    fields: HashMap<Response, Vec<ResponseField>>,
    slots: Resolved,
}

impl References {
    pub(super) fn record(
        &mut self,
        case: Uuid,
        reference: Reference,
        providers: &DependencyProviders,
    ) -> Result<Draw> {
        match reference {
            Reference::Request(r) => self.request(Source::Admitted(case), r, providers),
            Reference::Response(r) => {
                self.selection.responses.insert(case);
                self.response(
                    Response::Complete(case),
                    case,
                    r.pointer,
                    Some(&r.extract),
                    r.pattern,
                )
            }
        }
    }

    pub(super) fn correction(
        &mut self,
        r: &GeneratedEvidence,
        scope: RequestScope,
        providers: &DependencyProviders,
    ) -> Result<Draw> {
        match &r.source {
            EvidenceSource::Request(reference) => self.request(
                Source::Evidence(r.evidence_seq),
                reference.clone(),
                providers,
            ),
            EvidenceSource::ResponsePart {
                pointer,
                pattern,
                extract,
            } => {
                let RequestScope::Case { case_id } = scope else {
                    anyhow::bail!("response evidence requires Case scope")
                };
                self.selection.parts.insert(r.evidence_seq);
                self.response(
                    Response::Part(r.evidence_seq),
                    case_id,
                    pointer.clone(),
                    extract.as_deref(),
                    pattern.clone(),
                )
            }
            EvidenceSource::Literal { input, constraint } => {
                Ok(Draw::Inline(input.clone(), constraint.clone()))
            }
        }
    }

    fn response(
        &mut self,
        source: Response,
        case: Uuid,
        pointer: String,
        extract: Option<&str>,
        pattern: String,
    ) -> Result<Draw> {
        validate_pointer(&pointer)?;
        let slot = self.slots.responses.len();
        self.fields.entry(source).or_default().push(ResponseField {
            case,
            pointer,
            extract: extract.map(extraction).transpose()?,
            slot,
        });
        self.slots.responses.push(Slot {
            pattern,
            value: None,
        });
        Ok(Draw::Response(slot))
    }

    fn request(
        &mut self,
        source: Source,
        r: RequestReference,
        providers: &DependencyProviders,
    ) -> Result<Draw> {
        use std::collections::hash_map::Entry;
        r.validate()?;
        let provider = &providers
            .by_name(&r.protocol)
            .context("generated reference requires an installed provider")?
            .provider;
        let key = (source, provider.name());
        let group = match self.groups.entry(key) {
            Entry::Occupied(group) => group.into_mut(),
            Entry::Vacant(entry) => {
                let fields = providers.generated_fields(provider.name())?;
                match source {
                    Source::Admitted(case) => {
                        let names = self.selection.admitted.entry(case).or_default();
                        names.insert(provider.name());
                        names.extend(provider.aliases());
                    }
                    Source::Evidence(seq) => {
                        ensure!(
                            self.selection.evidence.insert(seq),
                            "generated request evidence {seq} already bound to another protocol"
                        );
                    }
                }
                entry.insert(Group {
                    fields,
                    digests: HashMap::new(),
                })
            }
        };
        let field = group.fields.register(&r.selector)?;
        let index = self.slots.requests.len();
        group
            .digests
            .entry(field)
            .or_default()
            .entry(r.sha256)
            .or_default()
            .push(index);
        self.slots.requests.push(Slot {
            pattern: r.pattern,
            value: None,
        });
        Ok(Draw::Request(index))
    }

    pub(super) fn load(mut self, root: &Path, providers: &DependencyProviders) -> Result<Resolved> {
        // Response selectors currently declare JSON Pointer semantics. Resolve
        // their decoder once, only if this plan selects a response.
        let response_codec = (!self.fields.is_empty())
            .then(|| {
                providers
                    .bindings()
                    .codecs()
                    .prepare("json", &traffic_value::Value::Null)
            })
            .transpose()?;
        self.selection.visit(
            root,
            traffic_value::MAX_VALUE_BYTES,
            |source, protocol, doc| {
                let provider = providers
                    .by_name(protocol)
                    .context("unregistered generated request provider")?;
                self.groups
                    .get_mut(&(source, provider.provider.name()))
                    .with_context(|| {
                        format!(
                            "generated request evidence at {source:?} belongs to another protocol"
                        )
                    })?
                    .visit(doc, &mut self.slots.requests)
                    .with_context(|| format!("invalid generated request at {source:?}"))
            },
            |source, case, body| {
                let doc = response_codec
                    .as_ref()
                    .context("generated response has no planned decoder")?
                    .decode_value(body)
                    .map_err(|_| {
                        anyhow::anyhow!("invalid generated response JSON at {source:?}")
                    })?;
                for field in &self.fields[&source] {
                    self.slots.responses[field.slot].value = Some(
                        field
                            .read(case, &doc)
                            .with_context(|| format!("generated response at {source:?}"))?,
                    );
                }
                Ok(())
            },
        )?;
        Ok(self.slots)
    }
}
