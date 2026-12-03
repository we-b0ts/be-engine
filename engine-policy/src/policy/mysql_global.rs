//! Global physical MySQL scalar declarations. Payload codecs are inferred separately.
use crate::policy::GlobalFieldRuntime;
use std::collections::BTreeMap;

use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};

use super::GlobalField;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MysqlPolicy {
    #[serde(default, deserialize_with = "super::strict_map::unique_map")]
    pub tables: BTreeMap<String, GlobalMysqlTable>,
}

pub use traffic_policy_document::GlobalMysqlTable;

impl MysqlPolicy {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.tables.len() <= 4096,
            "mysql.tables exceeds 4096 entries"
        );
        for (name, table) in &self.tables {
            ensure!(
                !name.is_empty() && name.len() <= 128,
                "invalid MySQL logical table name"
            );
            ensure!(
                valid_pattern(&table.pattern),
                "MySQL table pattern requires an ASCII table identifier with an optional * wildcard"
            );
            ensure!(
                (!table.fields.is_empty() || !table.row_key.is_empty())
                    && table.fields.len() <= 4096,
                "MySQL table requires scalar fields or a row_key, with at most 4096 fields"
            );
            let mut key = std::collections::BTreeSet::new();
            ensure!(
                table.row_key.len() <= 16 && table.row_key.iter().all(|column|
                    identifier(column) && key.insert(column.to_ascii_lowercase())),
                "MySQL row_key accepts up to 16 distinct column identifiers"
            );
            for (column, field) in &table.fields {
                ensure!(
                    identifier(column),
                    "MySQL field must be an ASCII column identifier"
                );
                field.validate()?;
                ensure!(
                    field.identity_patterns().is_empty(),
                    "identity patterns require a decoded document field"
                );
                ensure!(
                    matches!(
                        field,
                        GlobalField::Policy(_)
                            | GlobalField::Time { .. }
                            | GlobalField::Identity { .. }
                            | GlobalField::Duration { .. }
                    ),
                    "MySQL scalar columns accept registered policies and time, identity or duration formats"
                );
            }
        }
        let tables = self.tables.values().collect::<Vec<_>>();
        for (index, left) in tables.iter().enumerate() {
            for right in &tables[index + 1..] {
                if !patterns_overlap(&left.pattern, &right.pattern) {
                    continue;
                }
                ensure!(
                    left.row_key.is_empty()
                        || right.row_key.is_empty()
                        || left.row_key == right.row_key,
                    "overlapping MySQL table patterns assign different row keys"
                );
                for (column, field) in &left.fields {
                    for (other, contract) in &right.fields {
                        ensure!(
                            !column.eq_ignore_ascii_case(other) || field == contract,
                            "overlapping MySQL table patterns assign different formats to the same column"
                        );
                    }
                }
            }
        }
        Ok(())
    }

    pub fn row_key(&self, table: &str) -> Option<&[String]> {
        self.tables
            .values()
            .find(|decl| !decl.row_key.is_empty() && wildcard(&decl.pattern, table))
            .map(|decl| decl.row_key.as_slice())
    }

    #[allow(dead_code)]
    pub fn field(&self, table: &str, column: &str) -> Result<Option<&GlobalField>> {
        let mut result = None;
        for declaration in self.tables.values() {
            let selected = wildcard(&declaration.pattern, table);
            if !selected {
                continue;
            }
            for (name, field) in &declaration.fields {
                if name.eq_ignore_ascii_case(column) {
                    ensure!(
                        result.is_none_or(|prior| prior == field),
                        "overlapping MySQL field declarations disagree"
                    );
                    result = Some(field);
                }
            }
        }
        Ok(result)
    }
}

fn identifier(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && !value.as_bytes()[0].is_ascii_digit()
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'$'))
}

fn valid_pattern(pattern: &str) -> bool {
    let parts = [pattern];
    parts.iter().all(|part| {
        !part.is_empty()
            && part.len() <= 65
            && part.bytes().filter(|byte| *byte == b'*').count() <= 1
            && part
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'$' | b'*'))
            && !part.as_bytes()[0].is_ascii_digit()
    })
}

#[allow(dead_code)]
fn wildcard(pattern: &str, value: &str) -> bool {
    if let Some((prefix, suffix)) = pattern.split_once('*') {
        value.len() >= prefix.len() + suffix.len()
            && value.starts_with(prefix)
            && value.ends_with(suffix)
    } else {
        pattern == value
    }
}

fn patterns_overlap(left: &str, right: &str) -> bool {
    overlaps(left, right)
}

fn overlaps(left: &str, right: &str) -> bool {
    let fixed = |pattern: &str, len: usize, index: usize| {
        if let Some((prefix, suffix)) = pattern.split_once('*') {
            if len < prefix.len() + suffix.len() {
                return None;
            }
            Some(if index < prefix.len() {
                Some(prefix.as_bytes()[index])
            } else if index >= len - suffix.len() {
                Some(suffix.as_bytes()[index - (len - suffix.len())])
            } else {
                None
            })
        } else if len == pattern.len() {
            Some(Some(pattern.as_bytes()[index]))
        } else {
            None
        }
    };
    (1..=64).any(|len| {
        (0..len).all(
            |index| match (fixed(left, len, index), fixed(right, len, index)) {
                (Some(Some(left)), Some(Some(right))) => left == right,
                (Some(_), Some(_)) => true,
                _ => false,
            },
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn row_key_roundtrips_without_field_rules_and_conflicting_keys_are_rejected() {
        let policy = super::super::parse_and_compile_policy(
            "format: traffic-policy/v3\nmysql:\n  tables:\n    parts: {pattern: part_*, row_key: [tenant, number]}\n"
        ).unwrap();
        let mysql = policy.mysql.unwrap();
        assert_eq!(mysql.row_key("part_17").unwrap(), ["tenant", "number"]);
        assert_eq!(mysql.row_key("other"), None);
        let yaml = serde_yaml::to_string(&mysql).unwrap();
        assert_eq!(mysql, serde_yaml::from_str(&yaml).unwrap());
        for invalid in [
            "tables: {a: {pattern: part_*, row_key: [k, K]}}",
            "tables: {a: {pattern: part_*, row_key: [k]}, b: {pattern: part_1, row_key: [j]}}",
        ] {
            assert!(
                serde_yaml::from_str::<MysqlPolicy>(invalid)
                    .unwrap()
                    .validate()
                    .is_err()
            );
        }
    }

    #[test]
    fn physical_table_patterns_apply_without_an_authored_database() {
        let policy: MysqlPolicy = serde_yaml::from_str(
            "tables:\n  tasks:\n    pattern: tasks_*\n    fields:\n      id: {kind: identity, formats: [uuid]}\n",
        ).unwrap();
        policy.validate().unwrap();
        assert!(policy.field("tasks_001", "id").unwrap().is_some());
        assert!(policy.field("other", "id").unwrap().is_none());
        assert!(policy.field("tasks_001", "count").unwrap().is_none());
    }

    #[test]
    fn declarations_reject_duplicate_columns_and_unsupported_syntax() {
        assert!(serde_yaml::from_str::<MysqlPolicy>("database: task\ntables: {}\n").is_err());
        assert!(serde_yaml::from_str::<MysqlPolicy>("tables: {t: {pattern: tasks, fields: {id: {kind: identity, formats: [uuid]}, id: {kind: identity, formats: [uuid]}}}}").is_err());
        for pattern in ["a.b.c", "a/**", "", "task**", "1task"] {
            assert!(!valid_pattern(pattern));
        }
        assert!(!valid_pattern("app.tasks_*"));
        assert!(patterns_overlap("tasks_*", "tasks_001"));
        assert!(!patterns_overlap("tasks_a*", "tasks_b*"));
    }
}
