//! Read reviewed policies and group document fields for publication.

use std::{collections::BTreeMap, path::Path};

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};

use super::{
    IdentityPatterns, MAX_LEDGER_BYTES, MAX_LEDGER_ENTRIES, Strategy, ledger_path, read_optional,
    valid_label,
};

pub(super) struct Ledger {
    pub(super) strategies: Vec<Strategy>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum LedgerFile {
    Flat(FlatLedger),
    Grouped(GroupedLedger),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FlatLedger {
    version: u32,
    strategies: Vec<Strategy>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct GroupedLedger {
    version: u32,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    codecs: BTreeMap<String, BTreeMap<String, Vec<FieldStrategy>>>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    native: Vec<NativeStrategy>,
}

#[derive(Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct FieldStrategy {
    kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    format: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    patterns: Option<IdentityPatterns>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct NativeStrategy {
    kind: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pointer: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    format: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    codec: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    location: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    patterns: Option<IdentityPatterns>,
}

impl Ledger {
    pub(super) fn load(root: &Path) -> Result<(Self, Option<Vec<u8>>)> {
        let path = ledger_path(root)?;
        let original = read_optional(&path, MAX_LEDGER_BYTES)?;
        let strategies = match original.as_deref() {
            Some(bytes) => {
                Self::decode(bytes).with_context(|| format!("parse {}", path.display()))?
            }
            None => Vec::new(),
        };
        ensure!(
            strategies.len() <= MAX_LEDGER_ENTRIES && strategies.iter().all(Strategy::valid),
            "invalid reviewed policy ledger {}",
            path.display()
        );
        Ok((Self { strategies }, original))
    }

    fn decode(bytes: &[u8]) -> Result<Vec<Strategy>> {
        match serde_yaml::from_slice::<LedgerFile>(bytes)? {
            LedgerFile::Flat(file) => {
                ensure!(
                    file.version == 1,
                    "flat reviewed policies require version 1"
                );
                Ok(file.strategies)
            }
            LedgerFile::Grouped(file) => file.into_strategies(),
        }
    }

    pub(super) fn into_yaml(mut self) -> Result<String> {
        self.strategies
            .sort_by(|left, right| left.key().cmp(&right.key()));
        let mut file = GroupedLedger {
            version: 2,
            codecs: BTreeMap::new(),
            native: Vec::new(),
        };
        for strategy in self.strategies {
            file.add(strategy);
        }
        Ok(serde_yaml::to_string(&file)?)
    }
}

impl GroupedLedger {
    fn into_strategies(self) -> Result<Vec<Strategy>> {
        ensure!(
            self.version == 2,
            "grouped reviewed policies require version 2"
        );
        ensure!(
            self.native.len() <= MAX_LEDGER_ENTRIES,
            "too many reviewed strategies"
        );
        let field_budget = MAX_LEDGER_ENTRIES - self.native.len();
        let mut strategies = Vec::new();
        for (codec, pointers) in self.codecs {
            ensure!(
                !codec.is_empty() && valid_label(&codec),
                "invalid reviewed document codec"
            );
            for (pointer, entries) in pointers {
                ensure!(
                    !pointer.is_empty() && valid_label(&pointer),
                    "invalid reviewed document field pointer"
                );
                ensure!(
                    entries.len() <= field_budget - strategies.len(),
                    "too many reviewed strategies"
                );
                strategies.extend(entries.into_iter().map(|entry| Strategy {
                    rule: format!("builtin.{}", entry.kind),
                    pointer: pointer.clone(),
                    format: entry.format,
                    codec: Some(codec.clone()),
                    location: None,
                    patterns: entry.patterns,
                }));
            }
        }
        for entry in self.native {
            let strategy = Strategy {
                rule: format!("builtin.{}", entry.kind),
                pointer: entry.pointer,
                format: entry.format,
                codec: entry.codec,
                location: entry.location,
                patterns: entry.patterns,
            };
            ensure!(
                !strategy.is_document_field(),
                "reviewed document fields belong under codecs"
            );
            strategies.push(strategy);
        }
        Ok(strategies)
    }

    fn add(&mut self, strategy: Strategy) {
        let kind = strategy
            .rule
            .strip_prefix("builtin.")
            .expect("validated builtin strategy")
            .to_owned();
        if strategy.is_document_field() {
            let field = FieldStrategy {
                kind,
                format: strategy.format,
                patterns: strategy.patterns,
            };
            let entries = self
                .codecs
                .entry(strategy.codec.expect("document field codec"))
                .or_default()
                .entry(strategy.pointer)
                .or_default();
            if !entries.contains(&field) {
                entries.push(field);
            }
        } else {
            self.native.push(NativeStrategy {
                kind,
                pointer: strategy.pointer,
                format: strategy.format,
                codec: strategy.codec,
                location: strategy.location,
                patterns: strategy.patterns,
            });
        }
    }
}
