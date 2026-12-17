//! Resolve protected text by digest, scoped to the admitting Source Case.
use super::*;
use traffic_model::observation::generated::Constraint;
use traffic_recording_store::{session_records::visit_case_requests_for_replay, source::digest};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Reference {
    sha256: String,
    pattern: String,
}

#[derive(Deserialize)]
struct MysqlRequest {
    sql: Option<String>,
}

impl Reference {
    fn validate_digest(&self) -> Result<()> {
        ensure!(
            self.sha256.len() == 64
                && self
                    .sha256
                    .bytes()
                    .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()),
            "invalid SQL reference digest"
        );
        Ok(())
    }

    fn into_sample(self, site: String, literal: String) -> Result<Sample> {
        let sample = Sample {
            site,
            input: Input::Text(literal),
            constraint: Some(Constraint::Regex {
                pattern: self.pattern,
            }),
        };
        sample.validate()?;
        Ok(sample)
    }
}

fn eligible_literals(statement: &str) -> impl Iterator<Item = &str> {
    traffic_engine_config::mysql::sql::plain_single_quoted_literals(statement)
        .into_iter()
        .filter(|literal| (1..=1024).contains(&literal.len()))
}

/// Extract a protected sample from one already-authorized dependency exchange.
pub(super) fn resolve_literal(
    site: String,
    statement: &str,
    sha256: &str,
    pattern: &str,
) -> Result<Sample> {
    let reference = Reference {
        sha256: sha256.into(),
        pattern: pattern.into(),
    };
    reference.validate_digest()?;
    let literal = eligible_literals(statement)
        .find(|literal| digest(literal.as_bytes()) == sha256)
        .context("missing referenced SQL literal")?;
    reference.into_sample(site, literal.into())
}

#[derive(Default)]
pub(super) struct Literals(HashMap<Uuid, HashMap<String, Option<String>>>);

impl Literals {
    pub(super) fn register(&mut self, case: Uuid, input: Input) -> Result<Reference> {
        let Input::Text(text) = input else {
            anyhow::bail!("expected SQL reference")
        };
        let reference: Reference = serde_json::from_str(&text)
            .ok()
            .context("invalid SQL reference")?;
        reference.validate_digest()?;
        self.0
            .entry(case)
            .or_default()
            .entry(reference.sha256.clone())
            .or_default();
        Ok(reference)
    }

    pub(super) fn load(&mut self, root: &Path) -> Result<()> {
        visit_case_requests_for_replay(
            root,
            &self.0.keys().copied().collect(),
            "mysql",
            |case, request: MysqlRequest| {
                if let Some(sql) = request.sql {
                    self.observe(case, &sql);
                }
                Ok(())
            },
        )
    }

    fn observe(&mut self, case: Uuid, sql: &str) {
        let Some(wanted) = self.0.get_mut(&case) else {
            return;
        };
        for literal in eligible_literals(sql) {
            if let Some(value) = wanted.get_mut(&digest(literal.as_bytes())) {
                value.get_or_insert_with(|| literal.to_owned());
            }
        }
    }

    pub(super) fn resolve(&self, case: Uuid, site: String, reference: Reference) -> Result<Sample> {
        let literal = self
            .0
            .get(&case)
            .and_then(|values| values.get(&reference.sha256))
            .and_then(Option::as_ref)
            .context("missing referenced SQL literal")?;
        reference.into_sample(site, literal.clone())
    }
}

#[cfg(test)]
mod tests;
