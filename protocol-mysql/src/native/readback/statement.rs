//! Derive a physical row and direct assignments from an already matched SQL pair.
use super::{Cell, Change, RowChange, Table};
use crate::{
    message::RequestMessage,
    sql::{
        self, Token,
        field_bindings::{FieldAnalysis, PointWrite},
    },
};
use std::{collections::BTreeMap, sync::Arc};
use traffic_protocol::message::ProtocolMessage;

pub enum Statement {
    Read,
    Commit,
    Rollback,
    RollbackTo,
    Change(Change),
}

struct Inputs {
    analysis: Arc<FieldAnalysis>,
    tokens: Arc<Vec<Token>>,
}

impl Inputs {
    fn new(request: &RequestMessage) -> Option<Self> {
        let mut tokens = sql::bounds::statement_shared(request.sql.as_deref()?)?;
        let analysis = sql::field_bindings::analyze(&tokens, request.database.as_deref())?;
        analysis.point_write.as_ref()?;
        if let Some(parameters) = &request.params {
            tokens = Arc::new(crate::sql_match::materialize_tokens(
                (*tokens).clone(),
                parameters,
            )?);
        }
        Some(Self { analysis, tokens })
    }

    fn write(&self) -> &PointWrite {
        self.analysis
            .point_write
            .as_ref()
            .expect("point write selected")
    }

    fn value(&self, slots: &BTreeMap<String, usize>, name: &str) -> Option<&Token> {
        self.tokens.get(*slots.get(name)?)
    }
}

const MAX_VALUE_BYTES: usize = 64 * 1024;

pub(super) fn scalar_size(token: &Token) -> Option<usize> {
    let bytes = match token {
        Token::Bytes(bytes) => bytes.len(),
        Token::Number(number) => number.len(),
        _ => return None,
    };
    (bytes <= MAX_VALUE_BYTES).then_some(bytes)
}

fn point_change(
    source: &RequestMessage,
    target: &RequestMessage,
    index: usize,
    row_key: impl Fn(&str) -> Option<Vec<String>>,
) -> Option<Change> {
    let source = Inputs::new(source)?;
    let target = Inputs::new(target)?;
    let (a, b) = (source.write(), target.write());
    if a.table != b.table
        || a.database != b.database
        || a.predicates.keys().ne(b.predicates.keys())
        || a.values.keys().ne(b.values.keys())
    {
        return None;
    }
    let key = row_key(&a.table).unwrap_or_else(|| a.predicates.keys().cloned().collect());
    if key.is_empty() {
        return None;
    }
    let key_source = if a.predicates.is_empty() {
        &a.values
    } else {
        &a.predicates
    };
    let mut key_values = Vec::with_capacity(key.len());
    for column in &key {
        let value = source.value(key_source, column)?;
        scalar_size(value)?;
        key_values.push(value.clone());
    }
    let mut values = BTreeMap::new();
    for (column, slot) in &a.values {
        let left = source.tokens.get(*slot)?;
        let right = target.value(&b.values, column)?;
        let changed = left != right
            && std::mem::discriminant(left) == std::mem::discriminant(right)
            && scalar_size(left).is_some()
            && scalar_size(right).is_some();
        values.insert(
            column.clone(),
            changed.then(|| Cell {
                source: left.clone(),
                target: right.clone(),
                writer: index,
            }),
        );
    }
    Some(Change::Row(RowChange {
        table: Table(a.database.clone(), a.table.clone()),
        key,
        key_values,
        values,
    }))
}

pub fn prepare(
    source: &RequestMessage,
    target: &dyn ProtocolMessage,
    index: usize,
    row_key: impl Fn(&str) -> Option<Vec<String>>,
) -> Statement {
    let Some(sql) = source
        .sql
        .as_deref()
        .filter(|_| source.command != "COM_INIT_DB")
    else {
        return Statement::Read;
    };
    // The common SELECT needs its relation only if result metadata hits a
    // stored table. Leave compound statements to the bounded SQL tokenizer.
    let trimmed = sql.trim_end().trim_end_matches(';').trim_start();
    if trimmed
        .get(..6)
        .is_some_and(|w| w.eq_ignore_ascii_case("select"))
        && trimmed
            .as_bytes()
            .get(6)
            .is_some_and(u8::is_ascii_whitespace)
        && !trimmed.as_bytes().contains(&b';')
    {
        return Statement::Read;
    }
    let Some(tokens) = sql::bounds::statement_shared(sql) else {
        return Statement::Change(Change::ForgetAll);
    };
    if let Some(Token::Word(keyword)) = tokens.first() {
        match keyword.as_str() {
            "select" | "show" | "describe" | "desc" | "explain" | "savepoint" | "release" => {
                return Statement::Read;
            }
            "commit" | "begin" => return Statement::Commit,
            "start" if tokens.get(1).is_some_and(|t| t.is("transaction")) => {
                return Statement::Commit;
            }
            "set" if crate::autocommit::assignment(sql) == Some(true) => return Statement::Commit,
            "rollback" if crate::savepoint::parse(sql).is_some() => return Statement::RollbackTo,
            "rollback" => return Statement::Rollback,
            "update" | "insert" => {
                let target = target.as_any().and_then(|message| {
                    message.downcast_ref::<RequestMessage>().or_else(|| {
                        message
                            .downcast_ref::<crate::native::prepared::PreparedExecution>()
                            .map(|execution| &execution.request)
                    })
                });
                if let Some(change) = target.and_then(|r| point_change(source, r, index, row_key)) {
                    return Statement::Change(change);
                }
            }
            _ => {}
        }
    }
    let access = crate::access::analyze_sql(sql);
    if access.statements_complete && !access.writes.is_empty() {
        let tables = access
            .writes
            .iter()
            .filter(|write| write.complete)
            .flat_map(|write| &write.tables)
            .map(|table| {
                Some(Table(
                    table
                        .database
                        .as_ref()
                        .or(source.database.as_ref())?
                        .clone(),
                    table.table.clone(),
                ))
            })
            .collect::<Option<Vec<_>>>();
        if access.writes.iter().all(|write| write.complete)
            && let Some(tables) = tables
            && !tables.is_empty()
        {
            return Statement::Change(Change::ForgetTables(tables));
        }
    }
    match access.class {
        traffic_protocol::connection::Operation::Read
        | traffic_protocol::connection::Operation::Session => Statement::Read,
        _ => Statement::Change(Change::ForgetAll),
    }
}
