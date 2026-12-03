use std::collections::BTreeMap;
use std::io::{Cursor, Read as _};

use anyhow::{Context, Result, ensure};
use serde_json::Value;

use super::model::{DocxBodyDifference, DocxBodyDifferenceKind, ResponseBodyAssertionReport};
use super::time::RequestTimes;
use traffic_contract::{
    compare::{AnchorClocks, InferenceTrace},
    time::{self, TimeError, TimeMode, TimestampFormat},
};
use traffic_policy_schema::response::{
    DocxTimestampRule, ResponseBodyCodec, ResponseTimestampFormat,
};

const MAX_ENTRIES: usize = 4096;
const MAX_ENTRY_BYTES: u64 = 64 * 1024 * 1024;
const MAX_TOTAL_BYTES: u64 = 256 * 1024 * 1024;
const CONTENT_TYPES_PART: &str = "[Content_Types].xml";
const REQUIRED_PARTS: [&str; 3] = [CONTENT_TYPES_PART, "_rels/.rels", "word/document.xml"];
const CORE_PROPERTIES_PART: &str = "docProps/core.xml";
const CREATED_ELEMENT: &str = "dcterms:created";
const CREATION_TIME_PATH: &str = "docProps/core.xml#dcterms:created";
const TIMESTAMP_MARKER: &[u8] = b"__traffic_e2e_docx_timestamp__";
const DOCUMENT_CONTENT_TYPE: &[u8] =
    b"application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml";

pub fn is_docx_body(body: &[u8]) -> bool {
    package(body).is_ok()
}

pub fn diagnose_docx(
    policies: &traffic_policy::PolicyRegistry,
    expected: &[u8],
    actual: &[u8],
) -> Result<ResponseBodyAssertionReport> {
    let candidate = DocxTimestampRule {
        part: CORE_PROPERTIES_PART.into(),
        element: CREATED_ELEMENT.into(),
        format: ResponseTimestampFormat::Rfc3339,
        source_evidence: "diagnostic candidate only".into(),
        source_example: "source".into(),
        target_example: "target".into(),
    };
    let discovery = compare_packages(
        policies,
        expected,
        actual,
        std::slice::from_ref(&candidate),
        None,
    )?;
    Ok(discovery.report(false, false))
}

pub fn evaluate_docx(
    policies: &traffic_policy::PolicyRegistry,
    expected: &[u8],
    actual: &[u8],
    rules: &[DocxTimestampRule],
    times: RequestTimes,
) -> Result<(bool, ResponseBodyAssertionReport)> {
    let comparison = compare_packages(policies, expected, actual, rules, Some(times))?;
    Ok((comparison.matches, comparison.report(true, true)))
}

struct PackageComparison {
    matches: bool,
    differences: Vec<DocxBodyDifference>,
}

impl PackageComparison {
    fn report(self, configured: bool, used_for_verdict: bool) -> ResponseBodyAssertionReport {
        ResponseBodyAssertionReport {
            codec: ResponseBodyCodec::Docx,
            envelope: "opc_zip".into(),
            configured,
            used_for_verdict,
            codec_candidates: vec![ResponseBodyCodec::Docx],
            unordered_path_candidates: Vec::new(),
            unordered_joined_string_candidates: Vec::new(),
            differences: self.differences.into_iter().map(Into::into).collect(),
            candidates_explain_all_differences: self.matches,
            order_only: false,
        }
    }
}

fn compare_packages(
    policies: &traffic_policy::PolicyRegistry,
    expected: &[u8],
    actual: &[u8],
    rules: &[DocxTimestampRule],
    times: Option<RequestTimes>,
) -> Result<PackageComparison> {
    let expected = package(expected).context("expected response is not a valid DOCX package")?;
    let actual = package(actual).context("actual response is not a valid DOCX package")?;
    compare_entries(
        &expected,
        &actual,
        |part, expected_bytes, actual_bytes, report| {
            let selected = rules
                .iter()
                .filter(|rule| rule.part == part)
                .collect::<Vec<_>>();
            if expected_bytes == actual_bytes && selected.is_empty() {
                return Ok(());
            }
            let part_differs = expected_bytes != actual_bytes;
            let mut expected_normalized = expected_bytes.to_vec();
            let mut actual_normalized = actual_bytes.to_vec();
            let mut timestamp_matched = false;
            for rule in selected {
                let expected_value = normalize_xml_timestamp(
                    &mut expected_normalized,
                    &rule.element,
                    TIMESTAMP_MARKER,
                )?;
                let actual_value = normalize_xml_timestamp(
                    &mut actual_normalized,
                    &rule.element,
                    TIMESTAMP_MARKER,
                )?;
                if expected_value != actual_value {
                    timestamp_matched = true;
                    report.differences.push(difference(
                        part,
                        Some(&rule.element),
                        DocxBodyDifferenceKind::TimestampMismatch,
                    ));
                }
                if let Some(times) = times {
                    let result = super::time::compare_preserved_timestamp(
                        policies,
                        rule.format,
                        &Value::String(expected_value),
                        &Value::String(actual_value),
                        times,
                    );
                    if let Err(kind) = result {
                        report.matches = false;
                        report.differences.push(difference(
                        part,
                        Some(&rule.element),
                        match kind {
                            super::model::ResponseDifferenceKind::TimeReferenceMissing => {
                                DocxBodyDifferenceKind::TimeReferenceMissing
                            }
                            super::model::ResponseDifferenceKind::TimestampOutsideRequestWindow => {
                                DocxBodyDifferenceKind::TimestampOutsideRequestWindow
                            }
                            super::model::ResponseDifferenceKind::DurationDeltaMismatch => {
                                DocxBodyDifferenceKind::TimestampDeltaMismatch
                            }
                            _ => DocxBodyDifferenceKind::TimestampInvalid,
                        },
                    ));
                    }
                }
            }
            if expected_normalized != actual_normalized {
                report.matches = false;
                report.differences.push(difference(
                    part,
                    None,
                    DocxBodyDifferenceKind::EntryValueMismatch,
                ));
            } else if part_differs && !timestamp_matched {
                // Equal decompressed content would have returned above, so reaching
                // here without a differing selected value is never explanatory.
                report.matches = false;
            }
            Ok(())
        },
    )
}

type Entries = BTreeMap<String, Vec<u8>>;

fn compare_entries(
    expected: &Entries,
    actual: &Entries,
    mut compare_part: impl FnMut(&str, &[u8], &[u8], &mut PackageComparison) -> Result<()>,
) -> Result<PackageComparison> {
    if !expected.keys().eq(actual.keys()) {
        return Ok(entry_set_mismatch());
    }
    let mut report = PackageComparison {
        matches: true,
        differences: Vec::new(),
    };
    for (part, expected) in expected {
        compare_part(part, expected, &actual[part], &mut report)?;
    }
    Ok(report)
}

fn entry_set_mismatch() -> PackageComparison {
    PackageComparison {
        matches: false,
        differences: vec![difference(
            "$package",
            None,
            DocxBodyDifferenceKind::EntrySetMismatch,
        )],
    }
}

/// A recognized Source Word package owns the managed response-body verdict.
/// Only its standard core creation time is eligible for automatic comparison.
pub fn infer_docx(
    expected: &[u8],
    actual: &[u8],
    clocks: AnchorClocks,
) -> Result<Option<(bool, ResponseBodyAssertionReport, InferenceTrace)>> {
    let Some(expected) = ProbedPackage::recognize(expected) else {
        return Ok(None);
    };
    let Some(actual) = ProbedPackage::recognize(actual) else {
        return Ok(Some((
            false,
            entry_set_mismatch().report(false, true),
            InferenceTrace::default(),
        )));
    };
    let expected = expected.unpack().context("invalid Source DOCX package")?;
    let actual = actual.unpack().context("invalid Target DOCX package")?;
    let mut inferred_creation_time = false;
    let comparison = compare_entries(&expected, &actual, |part, expected, actual, report| {
        if expected == actual {
            return Ok(());
        }
        if part == CORE_PROPERTIES_PART
            && let Some(result) = compare_inferred_created(expected, actual, clocks)
        {
            let kind = match result {
                Ok(()) => {
                    inferred_creation_time = true;
                    DocxBodyDifferenceKind::TimestampMismatch
                }
                Err(kind) => {
                    report.matches = false;
                    kind
                }
            };
            report
                .differences
                .push(difference(part, Some(CREATED_ELEMENT), kind));
        } else {
            report.matches = false;
            report.differences.push(difference(
                part,
                None,
                DocxBodyDifferenceKind::EntryValueMismatch,
            ));
        }
        Ok(())
    })?;
    let mut evidence = InferenceTrace::default();
    if comparison.matches && inferred_creation_time {
        evidence.record_with_format("builtin.time", CREATION_TIME_PATH, Some("Rfc3339".into()));
        evidence.scope(Some("docx"), Some("primary_response"), None);
    }
    Ok(Some((
        comparison.matches,
        comparison.report(false, true),
        evidence,
    )))
}

fn compare_inferred_created(
    before: &[u8],
    after: &[u8],
    clocks: AnchorClocks,
) -> Option<Result<(), DocxBodyDifferenceKind>> {
    // Comments, CDATA and non-declaration processing instructions can contain
    // tag-like text. Keep those parts exact in automatic mode.
    fn literal_xml(bytes: &[u8]) -> bool {
        let rest = if bytes.starts_with(b"<?xml ") {
            let Some(end) = bytes.windows(2).position(|window| window == b"?>") else {
                return false;
            };
            &bytes[end + 2..]
        } else {
            bytes
        };
        !rest
            .windows(2)
            .any(|window| matches!(window, b"<!" | b"<?"))
    }
    if !literal_xml(before) || !literal_xml(after) {
        return None;
    }
    let mut before = before.to_vec();
    let mut after = after.to_vec();
    let source = Value::String(
        normalize_xml_timestamp(&mut before, CREATED_ELEMENT, TIMESTAMP_MARKER).ok()?,
    );
    let format = TimestampFormat::Rfc3339;
    let source_nanos = time::parse_timestamp(&source, format, None).ok()?;
    let target =
        Value::String(normalize_xml_timestamp(&mut after, CREATED_ELEMENT, TIMESTAMP_MARKER).ok()?);
    if before != after || source == target {
        return None;
    }
    let compare = || {
        let target_nanos = time::parse_timestamp(&target, format, None)?;
        time::validate_representation(&source, &target, format)?;
        let observed = clocks.observation();
        time::compare_timestamp_nanos_with_tolerance(
            source_nanos,
            target_nanos,
            TimeMode::PreserveRelative,
            time::timestamp_clocks(&source, &target, format, observed),
            time::timestamp_tolerance_nanos(clocks.case, observed),
        )
    };
    Some(compare().map_err(|error| match error {
        TimeError::ReferenceMissing => DocxBodyDifferenceKind::TimeReferenceMissing,
        TimeError::OutsideWindow => DocxBodyDifferenceKind::TimestampOutsideRequestWindow,
        TimeError::DeltaMismatch => DocxBodyDifferenceKind::TimestampDeltaMismatch,
        _ => DocxBodyDifferenceKind::TimestampInvalid,
    }))
}

fn difference(
    part: &str,
    element: Option<&str>,
    kind: DocxBodyDifferenceKind,
) -> DocxBodyDifference {
    DocxBodyDifference {
        part: part.into(),
        element: element.map(str::to_string),
        kind,
    }
}

fn package(body: &[u8]) -> Result<Entries> {
    ProbedPackage::open(body)?.unpack()
}

struct ProbedPackage<'a> {
    archive: zip::ZipArchive<Cursor<&'a [u8]>>,
    manifest_index: usize,
    manifest: Vec<u8>,
}

impl<'a> ProbedPackage<'a> {
    fn recognize(body: &'a [u8]) -> Option<Self> {
        body.starts_with(b"PK\x03\x04")
            .then(|| Self::open(body).ok())
            .flatten()
    }

    fn open(body: &'a [u8]) -> Result<Self> {
        let mut archive =
            zip::ZipArchive::new(Cursor::new(body)).context("invalid ZIP container")?;
        ensure!(
            archive.len() <= MAX_ENTRIES,
            "DOCX ZIP has too many entries"
        );
        // Reject other ZIPs from their directory before expanding any part.
        for required in REQUIRED_PARTS {
            ensure!(
                archive.index_for_name(required).is_some()
                    || archive
                        .file_names()
                        .any(|name| { name.contains('\\') && name.replace('\\', "/") == required }),
                "DOCX package is missing required part {required}"
            );
        }
        let manifest_index = archive
            .index_for_name(CONTENT_TYPES_PART)
            .expect("required content types part");
        let manifest = read_entry(archive.by_index(manifest_index)?)?;
        ensure!(
            manifest
                .windows(DOCUMENT_CONTENT_TYPE.len())
                .any(|window| window == DOCUMENT_CONTENT_TYPE),
            "OPC package does not declare the DOCX main document content type"
        );
        Ok(Self {
            archive,
            manifest_index,
            manifest,
        })
    }

    fn unpack(mut self) -> Result<Entries> {
        let mut entries = BTreeMap::new();
        let mut total = 0_u64;
        for index in 0..self.archive.len() {
            let (name, bytes) = if index == self.manifest_index {
                (
                    CONTENT_TYPES_PART.into(),
                    std::mem::take(&mut self.manifest),
                )
            } else {
                let file = self
                    .archive
                    .by_index(index)
                    .context("invalid DOCX ZIP entry")?;
                if file.is_dir() {
                    continue;
                }
                (file.name().replace('\\', "/"), read_entry(file)?)
            };
            total = total
                .checked_add(bytes.len() as u64)
                .context("DOCX ZIP size overflow")?;
            ensure!(
                total <= MAX_TOTAL_BYTES,
                "DOCX ZIP expands beyond supported size"
            );
            ensure!(
                entries.insert(name, bytes).is_none(),
                "DOCX ZIP repeats an entry name"
            );
        }
        for required in REQUIRED_PARTS {
            ensure!(
                entries.contains_key(required),
                "DOCX package is missing required part {required}"
            );
        }
        Ok(entries)
    }
}

fn read_entry(file: zip::read::ZipFile<'_>) -> Result<Vec<u8>> {
    ensure!(
        !file.is_dir() && file.enclosed_name().is_some(),
        "DOCX ZIP contains an unsafe entry name"
    );
    ensure!(
        file.size() <= MAX_ENTRY_BYTES,
        "DOCX ZIP entry exceeds supported size"
    );
    let mut bytes = Vec::with_capacity(usize::try_from(file.size()).unwrap_or(0));
    file.take(MAX_ENTRY_BYTES + 1)
        .read_to_end(&mut bytes)
        .context("failed to decompress DOCX ZIP entry")?;
    ensure!(
        bytes.len() as u64 <= MAX_ENTRY_BYTES,
        "DOCX ZIP entry exceeds supported size"
    );
    Ok(bytes)
}

fn normalize_xml_timestamp(bytes: &mut Vec<u8>, element: &str, marker: &[u8]) -> Result<String> {
    let text = std::str::from_utf8(bytes).context("DOCX timestamp part is not UTF-8 XML")?;
    let open_prefix = format!("<{element}");
    let close = format!("</{element}>");
    let mut matches = text.match_indices(&open_prefix).filter(|(start, _)| {
        text.as_bytes()
            .get(start + open_prefix.len())
            .is_some_and(|byte| byte.is_ascii_whitespace() || *byte == b'>')
    });
    let (start, _) = matches
        .next()
        .with_context(|| format!("DOCX part does not contain XML element {element}"))?;
    ensure!(
        matches.next().is_none(),
        "DOCX part contains multiple XML elements named {element}"
    );
    let open_end = text[start..]
        .find('>')
        .map(|offset| start + offset + 1)
        .with_context(|| format!("DOCX XML element {element} has no closing angle bracket"))?;
    let close_start = text[open_end..]
        .find(&close)
        .map(|offset| open_end + offset)
        .with_context(|| format!("DOCX XML element {element} is not closed"))?;
    let value = &text[open_end..close_start];
    ensure!(
        !value.contains('<') && !value.contains('>'),
        "DOCX XML timestamp element {element} must contain text only"
    );
    let start = open_end + value.len() - value.trim_start().len();
    let value = value.trim().to_string();
    let range = start..start + value.len();
    bytes.splice(range, marker.iter().copied());
    Ok(value)
}

#[cfg(test)]
mod tests;
