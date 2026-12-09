//! Deferred native request header differences carry names without values.
use serde_json::Value;
use std::collections::BTreeSet;
use traffic_protocol::message::ProjectedMessage;

#[derive(Default)]
pub struct RequestIntegrity {
    pub exact_values: &'static [&'static str],
    pub exact_structure: &'static [&'static str],
    pub all_headers: bool,
    pub headers: BTreeSet<String>,
}

pub(super) struct DeferredHeaders {
    pub(super) shape: Value,
    omit_headers: fn(&Value) -> Option<Value>,
    header_name: fn(&str) -> Option<String>,
    ignore_header: Option<fn(&str) -> bool>,
    selected_headers: BTreeSet<String>,
    pub(super) align: Option<fn(&ProjectedMessage, &mut ProjectedMessage)>,
    pub(super) integrity: Option<fn(&ProjectedMessage) -> RequestIntegrity>,
    pub(super) source_integrity: RequestIntegrity,
}

impl DeferredHeaders {
    pub(super) fn new(
        structure: &Value,
        omit_headers: fn(&Value) -> Option<Value>,
        header_name: fn(&str) -> Option<String>,
    ) -> Option<Self> {
        Some(Self {
            shape: omit_headers(structure)?,
            omit_headers,
            header_name,
            ignore_header: None,
            selected_headers: BTreeSet::new(),
            align: None,
            integrity: None,
            source_integrity: RequestIntegrity::default(),
        })
    }

    pub(super) fn matches(&self, structure: &Value) -> bool {
        (self.omit_headers)(structure).is_some_and(|value| value == self.shape)
    }

    pub(super) fn inherit_ignored_headers<'a>(
        &mut self,
        ignore_header: fn(&str) -> bool,
        selected_locations: impl Iterator<Item = &'a str>,
    ) {
        self.ignore_header = Some(ignore_header);
        self.selected_headers = selected_locations.filter_map(self.header_name).collect();
    }

    pub(super) fn target_integrity(&self, target: &ProjectedMessage) -> RequestIntegrity {
        self.integrity
            .map_or_else(RequestIntegrity::default, |read| read(target))
    }

    pub(super) fn changed_protected_location(
        &self,
        source: &ProjectedMessage,
        target: &ProjectedMessage,
        integrity: &RequestIntegrity,
    ) -> Option<&'static str> {
        self.source_integrity
            .exact_structure
            .iter()
            .chain(integrity.exact_structure)
            .copied()
            .find(|location| {
                source.structure.pointer(location) != target.structure.pointer(location)
            })
            .or_else(|| {
                self.source_integrity
                    .exact_values
                    .iter()
                    .chain(integrity.exact_values)
                    .copied()
                    .find(|location| {
                        source
                            .values
                            .get(*location)
                            .map(|value| (&value.bytes, value.scalar_encoding))
                            != target
                                .values
                                .get(*location)
                                .map(|value| (&value.bytes, value.scalar_encoding))
                    })
            })
    }

    pub(super) fn protects_value(&self, location: &str, target: &RequestIntegrity) -> bool {
        self.source_integrity.exact_values.contains(&location)
            || target.exact_values.contains(&location)
    }

    pub(super) fn omit(&self, location: &str, target: &RequestIntegrity) -> Option<String> {
        if self.source_integrity.all_headers || target.all_headers {
            return None;
        }
        (self.header_name)(location).filter(|name| {
            !self.source_integrity.headers.contains(name) && !target.headers.contains(name)
        })
    }

    pub(super) fn record(
        &self,
        names: &mut BTreeSet<String>,
        location: &str,
        target: &RequestIntegrity,
    ) -> bool {
        if let Some(name) = self.omit(location, target) {
            if !self.ignore_header.is_some_and(|ignore| ignore(&name))
                || self.selected_headers.contains(&name)
            {
                names.insert(name);
            }
            true
        } else {
            false
        }
    }

    pub(super) fn presence(
        &self,
        source: &ProjectedMessage,
        target: &ProjectedMessage,
        names: &mut BTreeSet<String>,
        integrity: &RequestIntegrity,
    ) -> bool {
        [&source.values, &target.values]
            .into_iter()
            .zip([&target.values, &source.values])
            .all(|(first, second)| {
                first
                    .keys()
                    .filter(|location| !second.contains_key(*location))
                    .all(|location| self.record(names, location, integrity))
            })
    }

    pub(super) fn same_values_except_headers(
        &self,
        source: &ProjectedMessage,
        target: &ProjectedMessage,
    ) -> bool {
        if !self.matches(&target.structure) {
            return false;
        }
        let integrity = self.target_integrity(target);
        let aligned;
        let target = match self.align {
            Some(align) => {
                let mut comparison = ProjectedMessage {
                    structure: target.structure.clone(),
                    values: target.values.clone(),
                };
                align(source, &mut comparison);
                aligned = comparison;
                &aligned
            }
            None => target,
        };
        [&source.values, &target.values]
            .into_iter()
            .zip([&target.values, &source.values])
            .all(|(first, second)| {
                first.iter().all(|(location, value)| {
                    self.omit(location, &integrity).is_some()
                        || second.get(location).is_some_and(|target| {
                            target.scalar_encoding == value.scalar_encoding
                                && target.bytes == value.bytes
                        })
                })
            })
    }
}
