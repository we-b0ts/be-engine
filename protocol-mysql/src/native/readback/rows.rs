//! Project stored cells by physical result metadata and each row's Source key.
use super::*;
use crate::model::MysqlValue;
use traffic_protocol_mysql_sql::binding::bound_value;

fn scalar(value: &MysqlValue) -> Option<Token> {
    if value
        .raw
        .as_ref()
        .is_some_and(|raw| raw.truncated || raw.data.len() > 88 * 1024)
        || value
            .value
            .as_ref()
            .and_then(serde_json::Value::as_str)
            .is_some_and(|s| s.len() > 64 * 1024)
    {
        return None;
    }
    let token = bound_value(value)?;
    statement::scalar_size(&token)?;
    Some(token)
}

fn encoded(cell: &Cell, value: &MysqlValue) -> Option<Bytes> {
    if scalar(value)? != cell.source {
        return None;
    }
    let bytes = match &cell.target {
        Token::Bytes(v) => v.as_slice(),
        Token::Number(v) => v.as_bytes(),
        _ => return None,
    };
    if value.raw.is_some() {
        return Some(Bytes::copy_from_slice(bytes));
    }
    let logical = value.value.as_ref()?;
    if logical.is_string() {
        let text = std::str::from_utf8(bytes).ok()?;
        if matches!(value.kind.as_str(), "string" | "json") {
            return Some(Bytes::copy_from_slice(bytes));
        }
        return serde_json::to_vec(text).ok().map(Bytes::from);
    }
    if logical.is_number() && serde_json::from_slice::<serde_json::Number>(bytes).is_ok() {
        return Some(Bytes::copy_from_slice(bytes));
    }
    if value.kind == "json"
        && let Ok(target) = serde_json::from_slice::<serde_json::Value>(bytes)
        && std::mem::discriminant(logical) == std::mem::discriminant(&target)
    {
        return Some(Bytes::copy_from_slice(bytes));
    }
    None
}

pub(super) fn read(
    committed: &Changes,
    pending: Option<&Changes>,
    sql: &str,
    response: &RecordedMysqlResponse,
) -> Vec<ReadValue> {
    let mut results = Vec::new();
    if response.rows.is_empty() {
        return results;
    }
    let mut origins = BTreeMap::<Table, BTreeMap<String, Option<usize>>>::new();
    for (index, column) in response.columns.iter().enumerate() {
        let (Some(db), Some(table), Some(field)) =
            (&column.database, &column.table, &column.column)
        else {
            continue;
        };
        let table = Table(db.clone(), table.clone());
        if !committed.tables.contains_key(&table)
            && !pending.is_some_and(|p| p.tables.contains_key(&table))
        {
            continue;
        }
        origins
            .entry(table)
            .or_default()
            .entry(field.to_ascii_lowercase())
            .and_modify(|slot| *slot = None)
            .or_insert(Some(index));
    }
    if origins.is_empty() {
        return results;
    }
    // The MySQL wire's original-table metadata discards table aliases. In a
    // self-join it cannot prove that the key and the value came from the same row.
    let Some(tokens) = crate::sql::bounds::statement_shared(sql) else {
        return results;
    };
    let Some(relation) = traffic_protocol_mysql_sql::sql_family::select_table(&tokens) else {
        return results;
    };
    for (table, fields) in origins {
        // A repeated physical column can come from distinct aliases in a self-join.
        if !table.1.eq_ignore_ascii_case(relation) || fields.values().any(Option::is_none) {
            continue;
        }
        let local = pending.and_then(|p| p.tables.get(&table));
        let global = committed.tables.get(&table).filter(|g| {
            !pending.is_some_and(|p| p.cleared)
                && local.is_none_or(|l| !l.cleared && l.key == g.key)
        });
        let Some(view) = local.or(global).filter(|t| !t.key.is_empty()) else {
            continue;
        };
        let Some(key_columns) = view
            .key
            .iter()
            .map(|name| fields.get(name).copied().flatten())
            .collect::<Option<Vec<_>>>()
        else {
            continue;
        };
        // Only retain rows with an actual receipt. An ambiguous result tuple
        // gives no permission to translate either occurrence.
        let mut candidates = BTreeMap::new();
        for (index, row) in response.rows.iter().enumerate() {
            let Some(key) = key_columns
                .iter()
                .map(|slot| scalar(row.get(*slot)?))
                .collect::<Option<Vec<_>>>()
            else {
                continue;
            };
            if !local.is_some_and(|l| l.rows.contains_key(&key))
                && !global.is_some_and(|g| g.rows.contains_key(&key))
            {
                continue;
            }
            candidates
                .entry(key)
                .and_modify(|slot| *slot = None)
                .or_insert(Some(index));
        }
        for (key, index) in candidates {
            let Some(index) = index else { continue };
            let local_row = local.and_then(|t| t.rows.get(&key));
            let global_row = global.and_then(|t| t.rows.get(&key));
            for (name, slot) in &fields {
                let slot = slot.expect("unambiguous physical column");
                let cell = local_row
                    .and_then(|row| row.get(name))
                    .or_else(|| global_row.and_then(|row| row.get(name)));
                if let Some(Some(cell)) = cell
                    && let Some(bytes) = encoded(cell, &response.rows[index][slot])
                {
                    results.push(ReadValue {
                        row: index,
                        location: super::super::response::location(index, slot),
                        writer: cell.writer,
                        bytes,
                    });
                }
            }
        }
    }
    results
}
