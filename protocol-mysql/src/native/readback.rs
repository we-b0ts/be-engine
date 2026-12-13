//! Read an accepted Target write back through a recorded physical result row.
use super::response::ResponseMessage;
use crate::{recorded::RecordedMysqlResponse, sql::Token};
use bytes::Bytes;
use std::collections::{BTreeMap, HashMap};
use traffic_protocol::message::MessageEncoder;

mod rows;
mod statement;
pub use statement::{Statement, prepare};

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Table(String, String);

#[derive(Debug)]
struct Cell {
    source: Token,
    target: Token,
    writer: usize,
}

type Fields = BTreeMap<String, Option<Cell>>;

#[derive(Debug)]
pub struct RowChange {
    table: Table,
    key: Vec<String>,
    key_values: Vec<Token>,
    values: Fields,
}

pub enum Change {
    Row(RowChange),
    ForgetTables(Vec<Table>),
    ForgetAll,
}

// An overlay records tombstones for overwritten fields. Merging overlays
// publishes individual fields, including concurrent commits to other rows.
#[derive(Debug, Default)]
struct TableRows {
    cleared: bool,
    key: Vec<String>,
    rows: BTreeMap<Vec<Token>, Fields>,
}

#[derive(Debug, Default)]
struct Changes {
    cleared: bool,
    tables: BTreeMap<Table, TableRows>,
}

impl Changes {
    fn forget_table(&mut self, table: Table) {
        self.tables.insert(
            table,
            TableRows {
                cleared: true,
                ..Default::default()
            },
        );
    }
    fn apply(&mut self, change: Change) {
        match change {
            Change::ForgetAll => {
                self.tables.clear();
                self.cleared = true;
            }
            Change::ForgetTables(tables) => {
                for table in tables {
                    self.forget_table(table);
                }
            }
            Change::Row(row) => {
                let table = self.tables.entry(row.table).or_default();
                if !table.key.is_empty() && table.key != row.key {
                    table.rows.clear();
                    table.cleared = true;
                }
                table.key = row.key;
                table
                    .rows
                    .entry(row.key_values)
                    .or_default()
                    .extend(row.values);
            }
        }
    }
    fn merge(&mut self, other: Self) {
        if other.cleared {
            self.apply(Change::ForgetAll);
        }
        for (table, incoming) in other.tables {
            let current = self.tables.entry(table).or_default();
            if incoming.cleared || (!current.key.is_empty() && current.key != incoming.key) {
                *current = incoming;
            } else {
                current.key = incoming.key;
                for (key, fields) in incoming.rows {
                    current.rows.entry(key).or_default().extend(fields);
                }
            }
        }
    }
}

impl Change {
    fn charge(&self) -> usize {
        let table_size = |table: &Table| table.0.len() + table.1.len() + 192;
        match self {
            Self::ForgetAll => 64,
            Self::ForgetTables(tables) => tables.iter().map(table_size).sum(),
            Self::Row(row) => {
                table_size(&row.table)
                    + row.key.iter().map(|k| k.len() + 48).sum::<usize>()
                    + row
                        .key_values
                        .iter()
                        .map(|k| statement::scalar_size(k).unwrap_or(0) + 48)
                        .sum::<usize>()
                    + row
                        .values
                        .iter()
                        .map(|(k, v)| {
                            k.len()
                                + 128
                                + v.as_ref().map_or(0, |v| {
                                    statement::scalar_size(&v.source).unwrap_or(0)
                                        + statement::scalar_size(&v.target).unwrap_or(0)
                                })
                        })
                        .sum::<usize>()
            }
        }
    }
}

#[derive(Default, Debug)]
pub struct Storage {
    committed: Changes,
    pending: HashMap<String, Changes>,
    allocated: usize,
}

/// Status from the immutable response actually selected for delivery.
#[derive(Clone, Copy)]
pub struct Receipt {
    ok: bool,
    status: Option<u16>,
    affected: Option<u64>,
}

fn decoded(encoder: &dyn MessageEncoder) -> Option<&RecordedMysqlResponse> {
    Some(
        &encoder
            .as_any()?
            .downcast_ref::<ResponseMessage>()?
            .response,
    )
}

pub fn receipt(encoder: &dyn MessageEncoder) -> Option<Receipt> {
    let response = decoded(encoder)?;
    Some(Receipt {
        ok: response.status != "error",
        status: response.server_status,
        affected: response.affected_rows,
    })
}

pub struct ReadValue {
    pub row: usize,
    pub location: String,
    pub writer: usize,
    pub bytes: Bytes,
}

impl Storage {
    pub fn read(&self, lane: &str, sql: &str, encoder: &dyn MessageEncoder) -> Vec<ReadValue> {
        let pending = self.pending.get(lane);
        if self.committed.tables.is_empty() && pending.is_none() {
            return Vec::new();
        }
        decoded(encoder).map_or_else(Vec::new, |response| {
            rows::read(&self.committed, pending, sql, response)
        })
    }

    pub fn finish(&mut self, lane: &str, statement: Statement, receipt: Receipt) {
        if !receipt.ok {
            // An error can implicitly abort a transaction (e.g. deadlock).
            // Retire its unproven writes even if a later COMMIT succeeds.
            if let Some(pending) = self.pending.get_mut(lane) {
                pending.apply(Change::ForgetAll);
            }
            return;
        }
        match statement {
            Statement::Read => {}
            Statement::Commit => {
                if let Some(pending) = self.pending.remove(lane) {
                    self.committed.merge(pending);
                }
            }
            Statement::Rollback => {
                self.pending.remove(lane);
            }
            Statement::RollbackTo => {
                if let Some(pending) = self.pending.get_mut(lane) {
                    pending.apply(Change::ForgetAll);
                }
            }
            Statement::Change(mut change) => {
                if let Change::Row(row) = &change {
                    if receipt.affected == Some(0) {
                        return;
                    }
                    if receipt.affected != Some(1) {
                        change = Change::ForgetTables(vec![row.table.clone()]);
                    } else if row.values.values().all(Option::is_none)
                        && self.committed.tables.is_empty()
                        && self.pending.is_empty()
                    {
                        return;
                    }
                } else if self.committed.tables.is_empty() && self.pending.is_empty() {
                    return;
                }
                let Some(status) = receipt.status else {
                    *self = Self::default();
                    return;
                };
                // A cold cache always falls back to the sealed response. Bound
                // retained history even for repeated writes or abandoned transactions.
                const MAX_BYTES: usize = 16 * 1024 * 1024;
                let charge = change.charge() + lane.len() + 128;
                if self.allocated.saturating_add(charge) > MAX_BYTES {
                    *self = Self::default();
                }
                if charge > MAX_BYTES {
                    return;
                }
                self.allocated += charge;
                if status & 1 != 0 {
                    self.pending
                        .entry(lane.to_owned())
                        .or_default()
                        .apply(change);
                } else {
                    if let Some(pending) = self.pending.remove(lane) {
                        self.committed.merge(pending);
                    }
                    self.committed.apply(change);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests;
