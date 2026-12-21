//! Resolve high-entropy inputs by digest inside an admitted dependency request only.
use super::*;
use base64::{Engine, engine::general_purpose::STANDARD};
use regex_automata::meta::Regex;
use traffic_model::observation::generated::Constraint;
use traffic_recording_store::{
    session::ownership::{FieldEncoding, HttpReference},
    session_records::{query_dependency, visit_case_requests_for_replay},
    source::digest,
};

#[derive(Deserialize)]
struct HttpExchange {
    event_type: String,
    capture_complete: bool,
    request_body: Option<Body>,
}

#[derive(Deserialize)]
struct Body {
    encoding: String,
    data: String,
    truncated: bool,
}

impl HttpExchange {
    fn json(self) -> Option<serde_json::Value> {
        let body = self.request_body?;
        if !self.capture_complete
            || self.event_type != "http_exchange"
            || body.truncated
            || body.encoding != "base64"
        {
            return None;
        }
        serde_json::from_slice(&STANDARD.decode(body.data).ok()?).ok()
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RedisReference {
    sha256: String,
    index: usize,
    pointer: String,
    pattern: String,
}

#[derive(Deserialize)]
struct RedisExchange {
    event_type: String,
    capture_complete: bool,
    args: Vec<Body>,
}

struct Selector {
    reference: HttpReference,
    regex: Regex,
    value: Option<String>,
}

impl Selector {
    fn new(reference: HttpReference) -> Result<Self> {
        ensure!(
            reference.sha256.len() == 64
                && reference
                    .sha256
                    .bytes()
                    .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()),
            "invalid request reference digest"
        );
        let regex = Regex::new(&reference.extract)
            .ok()
            .context("invalid HTTP reference selector")?;
        ensure!(
            regex.captures_len() == 2,
            "HTTP selector requires one capture group"
        );
        Ok(Self {
            reference,
            regex,
            value: None,
        })
    }

    fn observe(&mut self, json: &serde_json::Value) {
        if self.value.is_some() {
            return;
        }
        let Some(field) = json
            .pointer(&self.reference.pointer)
            .and_then(|v| v.as_str())
        else {
            return;
        };
        let decoded;
        let text = match self.reference.encoding {
            FieldEncoding::Text => field,
            FieldEncoding::Base64 => {
                let Some(s) = STANDARD
                    .decode(field)
                    .ok()
                    .and_then(|b| String::from_utf8(b).ok())
                else {
                    return;
                };
                decoded = s;
                &decoded
            }
        };
        for capture in self.regex.captures_iter(text) {
            if let Some(span) = capture.get_group(1) {
                let candidate = &text[span.start..span.end];
                if (1..=1024).contains(&candidate.len())
                    && digest(candidate.as_bytes()) == self.reference.sha256
                {
                    self.value = Some(candidate.to_owned());
                    break;
                }
            }
        }
    }

    fn sample(&mut self, site: String) -> Result<Sample> {
        let sample = Sample {
            site,
            input: Input::Text(
                self.value
                    .take()
                    .context("missing protected request input")?,
            ),
            constraint: Some(Constraint::Regex {
                pattern: self.reference.pattern.clone(),
            }),
        };
        sample.validate()?;
        Ok(sample)
    }
}

#[derive(Default)]
pub(super) struct Requests {
    by_case: HashMap<Uuid, Vec<usize>>,
    redis: HashMap<Uuid, HashMap<usize, Vec<usize>>>,
    selectors: Vec<Selector>,
}

impl Requests {
    pub(super) fn register(&mut self, case: Uuid, input: Input, redis: bool) -> Result<usize> {
        let Input::Text(text) = input else {
            anyhow::bail!("expected protected request reference")
        };
        let index = self.selectors.len();
        let reference = if redis {
            let r: RedisReference = serde_json::from_str(&text)
                .ok()
                .context("invalid Redis reference")?;
            self.redis
                .entry(case)
                .or_default()
                .entry(r.index)
                .or_default()
                .push(index);
            HttpReference {
                sha256: r.sha256,
                pointer: r.pointer,
                pattern: r.pattern,
                encoding: FieldEncoding::Text,
                extract: r"(?s)\A(.+)\z".into(),
            }
        } else {
            self.by_case.entry(case).or_default().push(index);
            serde_json::from_str(&text)
                .ok()
                .context("invalid HTTP reference")?
        };
        self.selectors.push(Selector::new(reference)?);
        Ok(index)
    }

    pub(super) fn load(&mut self, root: &Path) -> Result<()> {
        visit_case_requests_for_replay(
            root,
            &self.redis.keys().copied().collect(),
            "redis",
            |case, request: RedisExchange| {
                if request.event_type == "redis_exchange" && request.capture_complete {
                    for (&index, selectors) in &self.redis[&case] {
                        let Some(arg) = request.args.get(index) else {
                            continue;
                        };
                        if arg.truncated || arg.encoding != "base64" {
                            continue;
                        }
                        let Some(json) = STANDARD
                            .decode(&arg.data)
                            .ok()
                            .and_then(|bytes| serde_json::from_slice(&bytes).ok())
                        else {
                            continue;
                        };
                        for &selector in selectors {
                            self.selectors[selector].observe(&json);
                        }
                    }
                }
                Ok(())
            },
        )?;
        visit_case_requests_for_replay(
            root,
            &self.by_case.keys().copied().collect(),
            "http",
            |case, request: HttpExchange| {
                if let Some(json) = request.json() {
                    for &index in &self.by_case[&case] {
                        self.selectors[index].observe(&json);
                    }
                }
                Ok(())
            },
        )
    }
    pub(super) fn resolve(&mut self, index: usize, site: String) -> Result<Sample> {
        self.selectors[index].sample(site)
    }
}

pub(super) fn recover(
    root: &Path,
    seq: u64,
    site: String,
    reference: &HttpReference,
) -> Result<Sample> {
    let record: HttpExchange = serde_json::from_value(query_dependency(root, seq)?)
        .ok()
        .context("invalid HTTP evidence")?;
    let json = record
        .json()
        .context("expected complete HTTP request JSON")?;
    let mut selector = Selector::new(reference.clone())?;
    selector.observe(&json);
    selector.sample(site)
}

#[cfg(test)]
mod tests;
