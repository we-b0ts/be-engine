//! Read reviewed policies and publish them by document field or protocol position.

use std::{collections::BTreeMap, path::Path};

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use traffic_e2e::config::reviewed_requests::{self, RequestPolicies};

use super::{
    IdentityPatterns, MAX_LEDGER_BYTES, MAX_LEDGER_ENTRIES, Strategy, StrategyExample, ledger_path,
    read_optional, valid_label,
};

pub(super) struct Ledger {
    pub(super) strategies: Vec<Strategy>,
    pub(super) request_matching: RequestPolicies,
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
    #[serde(default, skip_serializing_if = "RedisLedger::is_empty")]
    redis: RedisLedger,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    request_matching: RequestPolicies,
}

#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RedisLedger {
    scripts: BTreeMap<String, RedisScript>,
}

impl RedisLedger {
    fn is_empty(&self) -> bool {
        self.scripts.is_empty()
    }
}

#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RedisScript {
    argv: BTreeMap<u32, Vec<NativeStrategy>>,
}

#[derive(Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct FieldStrategy {
    kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    format: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    member: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    patterns: Option<IdentityPatterns>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    example: Option<StrategyExample>,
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
    member: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    patterns: Option<IdentityPatterns>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    example: Option<StrategyExample>,
}

impl Ledger {
    pub(super) fn load(root: &Path) -> Result<(Self, Option<Vec<u8>>)> {
        let path = ledger_path(root)?;
        let original = read_optional(&path, MAX_LEDGER_BYTES)?;
        let ledger = match original.as_deref() {
            Some(bytes) => {
                Self::decode(bytes).with_context(|| format!("parse {}", path.display()))?
            }
            None => Self {
                strategies: Vec::new(),
                request_matching: RequestPolicies::new(),
            },
        };
        ensure!(
            ledger.strategies.len() <= MAX_LEDGER_ENTRIES
                && ledger.strategies.iter().all(Strategy::valid),
            "invalid reviewed policy ledger {}",
            path.display()
        );
        reviewed_requests::validate(&ledger.request_matching)?;
        Ok((ledger, original))
    }

    fn decode(bytes: &[u8]) -> Result<Self> {
        match serde_yaml::from_slice::<LedgerFile>(bytes)? {
            LedgerFile::Flat(file) => {
                ensure!(
                    file.version == 1,
                    "flat reviewed policies require version 1"
                );
                Ok(Self {
                    strategies: file.strategies,
                    request_matching: RequestPolicies::new(),
                })
            }
            LedgerFile::Grouped(mut file) => {
                let request_matching = std::mem::take(&mut file.request_matching);
                Ok(Self {
                    strategies: file.into_strategies()?,
                    request_matching,
                })
            }
        }
    }

    pub(super) fn into_yaml(mut self) -> Result<String> {
        self.strategies
            .sort_by(|left, right| left.key().cmp(&right.key()));
        let mut file = GroupedLedger {
            version: 2,
            codecs: BTreeMap::new(),
            native: Vec::new(),
            redis: RedisLedger::default(),
            request_matching: self.request_matching,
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
        let native_count = self.native.len()
            + self
                .redis
                .scripts
                .values()
                .flat_map(|script| script.argv.values())
                .map(Vec::len)
                .sum::<usize>();
        ensure!(
            native_count <= MAX_LEDGER_ENTRIES,
            "too many reviewed strategies"
        );
        let field_budget = MAX_LEDGER_ENTRIES - native_count;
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
                    review_position: None,
                    member: entry.member,
                    patterns: entry.patterns,
                    example: entry.example,
                }));
            }
        }
        for entry in self.native {
            let strategy = entry.into_strategy(None);
            ensure!(
                !strategy.is_document_field(),
                "reviewed document fields belong under codecs"
            );
            strategies.push(strategy);
        }
        for (digest, script) in self.redis.scripts {
            ensure!(valid_digest(&digest), "invalid reviewed Redis script SHA-1");
            for (argv, entries) in script.argv {
                ensure!(argv > 0, "reviewed Redis ARGV starts at 1");
                for entry in entries {
                    ensure!(
                        entry.pointer.is_empty() && entry.location.is_none(),
                        "reviewed Redis ARGV already has a protocol position"
                    );
                    strategies
                        .push(entry.into_strategy(Some(format!("redis/{digest}/argv/{argv}"))));
                }
            }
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
                member: strategy.member,
                patterns: strategy.patterns,
                example: strategy.example,
            };
            let entries = self
                .codecs
                .entry(strategy.codec.expect("document field codec"))
                .or_default()
                .entry(strategy.pointer)
                .or_default();
            if !entries.iter().any(|entry| {
                entry.kind == field.kind
                    && entry.format == field.format
                    && entry.member == field.member
                    && entry.patterns == field.patterns
            }) {
                entries.push(field);
            }
        } else {
            let mut entry = NativeStrategy {
                kind,
                pointer: strategy.pointer,
                format: strategy.format,
                codec: strategy.codec,
                location: strategy.location,
                member: strategy.member,
                patterns: strategy.patterns,
                example: strategy.example,
            };
            if let Some((digest, arg)) =
                strategy.review_position.as_deref().and_then(redis_position)
            {
                entry.location = None;
                self.redis
                    .scripts
                    .entry(digest.to_owned())
                    .or_default()
                    .argv
                    .entry(arg)
                    .or_default()
                    .push(entry);
            } else {
                self.native.push(entry);
            }
        }
    }
}

impl NativeStrategy {
    fn into_strategy(self, review_position: Option<String>) -> Strategy {
        Strategy {
            rule: format!("builtin.{}", self.kind),
            pointer: self.pointer,
            format: self.format,
            codec: self.codec,
            location: self.location,
            review_position,
            member: self.member,
            patterns: self.patterns,
            example: self.example,
        }
    }
}

pub(super) fn redis_position(position: &str) -> Option<(&str, u32)> {
    let (digest, argument) = position.strip_prefix("redis/")?.split_once("/argv/")?;
    let argv = argument.parse::<u32>().ok()?;
    (valid_digest(digest)
        && argv > 0
        && !argument.starts_with('0')
        && argument.bytes().all(|byte| byte.is_ascii_digit()))
    .then_some((digest, argv))
}

fn valid_digest(digest: &str) -> bool {
    digest.len() == 40
        && digest
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}
