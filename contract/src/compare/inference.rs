//! Bounded, value-free diagnostics for automatic comparison.
use std::{cmp::Ordering, collections::BTreeSet};

use serde::{Deserialize, Serialize};

const MAX_ENTRIES: usize = 2048;
const MAX_LABEL_BYTES: usize = 512;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InferenceTrace {
    entries: BTreeSet<Inference>,
    truncated: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Inference {
    rule: String,
    pointer: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    format: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    codec: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    location: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    review_position: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    member: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    sequence: Option<u64>,
}

impl Inference {
    fn key(&self) -> (&str, &str, [Option<&str>; 5]) {
        (
            &self.rule,
            &self.pointer,
            [
                self.format.as_deref(),
                self.codec.as_deref(),
                self.location.as_deref(),
                self.review_position.as_deref(),
                self.member.as_deref(),
            ],
        )
    }
}

impl PartialEq for Inference {
    fn eq(&self, other: &Self) -> bool {
        self.key() == other.key()
    }
}
impl Eq for Inference {}
impl PartialOrd for Inference {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}
impl Ord for Inference {
    fn cmp(&self, other: &Self) -> Ordering {
        self.key().cmp(&other.key())
    }
}

impl InferenceTrace {
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty() && !self.truncated
    }

    pub fn used_ordinary_value_inference(&self) -> bool {
        self.truncated
            || self
                .entries
                .iter()
                .any(|entry| matches!(entry.rule.as_str(), "builtin.identity" | "builtin.time"))
    }

    pub fn inferred_identity_count(&self) -> usize {
        self.entries
            .iter()
            .filter(|entry| {
                matches!(
                    entry.rule.as_str(),
                    "builtin.identity" | "builtin.cache_key"
                )
            })
            .count()
    }

    pub fn record(&mut self, rule: &str, pointer: &str) {
        self.record_with_format(rule, pointer, None);
    }

    pub fn record_with_format(&mut self, rule: &str, pointer: &str, format: Option<String>) {
        if !rule.starts_with("builtin.") {
            return;
        }
        if !label_valid(rule)
            || !label_valid(pointer)
            || format.as_deref().is_some_and(|value| !label_valid(value))
        {
            self.truncated = true;
            return;
        }
        self.insert(Inference {
            rule: rule.into(),
            pointer: pointer.into(),
            format,
            codec: None,
            location: None,
            review_position: None,
            member: None,
            sequence: None,
        });
    }

    pub fn scope_root_review_position(&mut self, position: &str) {
        if self.entries.is_empty() || !label_valid(position) {
            return;
        }
        for mut entry in std::mem::take(&mut self.entries) {
            if entry.pointer.is_empty() {
                entry.review_position = Some(position.to_owned());
            }
            self.entries.insert(entry);
        }
    }

    pub(super) fn scope_member(&mut self, outer: &str, format: &str) {
        for mut entry in std::mem::take(&mut self.entries) {
            let member = format!("{format}:{}", entry.pointer);
            if !label_valid(outer) || !label_valid(&member) {
                self.truncated = true;
                continue;
            }
            entry.pointer = outer.to_owned();
            entry.member = Some(member);
            self.insert(entry);
        }
    }

    pub fn scope(&mut self, codec: Option<&str>, location: Option<&str>, sequence: Option<u64>) {
        for mut entry in std::mem::take(&mut self.entries) {
            if let Some(codec) = codec.filter(|codec| label_valid(codec)) {
                entry.codec.get_or_insert_with(|| codec.into());
            }
            if let Some(location) = location.filter(|location| label_valid(location)) {
                entry.location.get_or_insert_with(|| location.into());
            }
            if entry.sequence.is_none() {
                entry.sequence = sequence;
            }
            self.entries.insert(entry);
        }
    }

    pub(super) fn codec_positions(&mut self, document: &crate::codec::DecodedDocument) {
        for mut entry in std::mem::take(&mut self.entries) {
            if (entry.rule == "builtin.identity" || entry.member.is_some())
                && let Some(path) = document.position_path(&entry.pointer)
                && label_valid(path)
            {
                entry.pointer = path.to_owned();
            }
            entry
                .codec
                .get_or_insert_with(|| document.codec_id().to_owned());
            self.insert(entry);
        }
    }

    pub fn merge(&mut self, other: Self) {
        self.truncated |= other.truncated;
        for entry in other.entries {
            self.insert(entry);
        }
    }

    pub fn is_bounded(&self) -> bool {
        self.entries.len() <= MAX_ENTRIES
            && self.entries.iter().all(|entry| {
                entry.rule.starts_with("builtin.")
                    && label_valid(&entry.rule)
                    && label_valid(&entry.pointer)
                    && entry.format.as_deref().is_none_or(label_valid)
                    && entry.codec.as_deref().is_none_or(label_valid)
                    && entry.location.as_deref().is_none_or(label_valid)
                    && entry.review_position.as_deref().is_none_or(label_valid)
                    && entry.member.as_deref().is_none_or(label_valid)
            })
    }

    pub(super) fn retained_bytes(&self) -> usize {
        if self.entries.is_empty() {
            return 0;
        }
        let nodes = super::btree_retained_bytes::<Inference, ()>(self.entries.len());
        self.entries.iter().fold(nodes, |bytes, entry| {
            bytes
                + entry.rule.capacity()
                + entry.pointer.capacity()
                + entry.format.as_ref().map_or(0, String::capacity)
                + entry.codec.as_ref().map_or(0, String::capacity)
                + entry.location.as_ref().map_or(0, String::capacity)
                + entry.review_position.as_ref().map_or(0, String::capacity)
                + entry.member.as_ref().map_or(0, String::capacity)
        })
    }

    fn insert(&mut self, entry: Inference) {
        if self.entries.len() < MAX_ENTRIES {
            self.entries.insert(entry);
        } else if !self.entries.contains(&entry) {
            self.truncated = true;
        }
    }
}

fn label_valid(value: &str) -> bool {
    value.len() <= MAX_LABEL_BYTES && !value.chars().any(char::is_control)
}
