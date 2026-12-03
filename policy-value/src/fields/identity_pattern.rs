//! Compile Target-authored string patterns once with bounded search resources.

use std::{fmt, sync::Arc};

use anyhow::{Context, Result, ensure};
use regex_automata::{PatternID, Span, meta::Regex};
use serde::{Deserialize, Deserializer, Serialize, Serializer, de::Error as _};
use traffic_contract::identity::MAX_STRING_BYTES;

const MAX_PATTERN_BYTES: usize = 2048;
const MAX_PATTERNS: usize = 16;
const MAX_CAPTURES: usize = 16;

type IdentityPatternMatch<'a> = (&'a IdentityPattern, Vec<(&'a str, Span)>);

#[derive(Clone)]
pub struct IdentityPattern {
    source: String,
    compiled: Arc<Regex>,
}

impl IdentityPattern {
    pub fn new(source: String) -> Result<Self> {
        ensure!(
            !source.is_empty() && source.len() <= MAX_PATTERN_BYTES,
            "identity regex requires 1..{MAX_PATTERN_BYTES} bytes"
        );
        regex_automata::util::syntax::parse(&source).context("invalid identity regex")?;
        let compiled = Regex::builder()
            .configure(
                Regex::config()
                    .nfa_size_limit(Some(512 * 1024))
                    .dfa_size_limit(Some(64 * 1024))
                    .hybrid_cache_capacity(64 * 1024),
            )
            .build(&format!(r"\A(?:{source})\z"))
            .context("invalid identity regex")?;
        ensure!(
            compiled
                .group_info()
                .pattern_names(PatternID::ZERO)
                .flatten()
                .count()
                <= MAX_CAPTURES,
            "identity regex accepts at most {MAX_CAPTURES} named captures"
        );
        Ok(Self {
            source,
            compiled: Arc::new(compiled),
        })
    }

    pub(crate) fn captures(&self, value: &str) -> Result<Option<Vec<(&str, Span)>>> {
        ensure!(
            value.len() <= MAX_STRING_BYTES,
            "identity regex requires a value with at most {MAX_STRING_BYTES} bytes"
        );
        let names = self.compiled.group_info().pattern_names(PatternID::ZERO);
        if names.clone().flatten().next().is_none() {
            return Ok(self.compiled.is_match(value).then(Vec::new));
        }
        let mut captures = self.compiled.create_captures();
        self.compiled.captures(value, &mut captures);
        if !captures.is_match() {
            return Ok(None);
        }
        let mut captured: Vec<_> = names
            .enumerate()
            .filter_map(|(index, name)| Some((name?, captures.get_group(index)?)))
            .collect();
        captured.sort_unstable_by_key(|(_, span)| (span.start, span.end));
        ensure!(
            captured.iter().all(|(_, span)| !span.is_empty())
                && captured
                    .windows(2)
                    .all(|pair| pair[0].1.end <= pair[1].1.start),
            "identity regex requires disjoint, nonempty named captures"
        );
        Ok(Some(captured))
    }

    pub(crate) fn select<'a>(
        patterns: &'a [Self],
        value: &str,
    ) -> Result<Option<IdentityPatternMatch<'a>>> {
        let mut selected = None;
        for pattern in patterns {
            if let Some(captures) = pattern.captures(value)? {
                ensure!(
                    selected.is_none(),
                    "Source string matches multiple identity expressions"
                );
                selected = Some((pattern, captures));
            }
        }
        Ok(selected)
    }

    pub(crate) fn applies(patterns: &[Self], text: Option<&str>) -> Result<bool> {
        match text {
            Some(text) => Ok(Self::select(patterns, text)?.is_some()),
            None => Ok(false),
        }
    }
}

impl fmt::Debug for IdentityPattern {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.source.fmt(formatter)
    }
}

impl PartialEq for IdentityPattern {
    fn eq(&self, other: &Self) -> bool {
        self.source == other.source
    }
}

impl Eq for IdentityPattern {}

impl Serialize for IdentityPattern {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.source)
    }
}

pub(super) fn deserialize_patterns<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Vec<IdentityPattern>, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Patterns {
        One(String),
        Many(Vec<String>),
    }
    let patterns = match Patterns::deserialize(deserializer)? {
        Patterns::One(pattern) => vec![pattern],
        Patterns::Many(patterns) => patterns,
    };
    if !(1..=MAX_PATTERNS).contains(&patterns.len()) {
        return Err(D::Error::custom(format!(
            "identity patterns require 1..{MAX_PATTERNS} expressions"
        )));
    }
    patterns
        .into_iter()
        .map(|source| IdentityPattern::new(source).map_err(D::Error::custom))
        .collect()
}
