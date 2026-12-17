//! SQL effect classification for session cleanup and concurrent reads.
//! Cleanup accepts general read expressions. Cross-connection delivery also
//! requires direct tables and side-effect-free scalar expressions.
use crate::sql::{self, Token};
use sqlparser::{
    ast::{Expr, ObjectName, Query, SetExpr, Statement, TableFactor, visit_expressions},
    dialect::MySqlDialect,
    parser::Parser,
};
use std::ops::ControlFlow;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Effect {
    ReadOnly,
    StateChange,
    Unknown,
}

pub fn classify(sql: &str) -> Effect {
    match sql::without_join_index_hint(sql) {
        Some(statement) => classify_with(&statement, usize::MAX, |_| true),
        None => classify_with(sql, usize::MAX, |_| true),
    }
}

/// Restrict speculative Replay to direct table reads with ordinary scalar
/// expressions. Unknown functions can mutate storage or session state.
pub fn is_concurrent_table_read(sql: &str) -> bool {
    const MAX_BYTES: usize = 16 * 1024;
    const MAX_READ_TOKENS: usize = 1024;
    sql.len() <= MAX_BYTES
        && classify_with(sql, MAX_READ_TOKENS, plain_table_read) == Effect::ReadOnly
}

fn plain_table_read(query: &Query) -> bool {
    let SetExpr::Select(select) = query.body.as_ref() else {
        return false;
    };
    query.with.is_none()
        && select.into.is_none()
        && select.select_modifiers.is_none()
        && !select.from.is_empty()
        && select.from.iter().all(|table| {
            std::iter::once(&table.relation)
                .chain(table.joins.iter().map(|join| &join.relation))
                .all(|relation| matches!(relation, TableFactor::Table { args: None, .. }))
        })
        && visit_expressions(query, |expr| match expr {
            Expr::Identifier(_)
            | Expr::CompoundIdentifier(_)
            | Expr::Value(_)
            | Expr::Nested(_)
            | Expr::BinaryOp { .. }
            | Expr::UnaryOp { .. }
            | Expr::Cast { .. }
            | Expr::Case { .. }
            | Expr::Tuple(_)
            | Expr::IsNull(_)
            | Expr::IsNotNull(_)
            | Expr::IsTrue(_)
            | Expr::IsNotTrue(_)
            | Expr::IsFalse(_)
            | Expr::IsNotFalse(_)
            | Expr::InList { .. }
            | Expr::Between { .. }
            | Expr::Like { .. } => ControlFlow::Continue(()),
            Expr::Function(function) if pure_json_function(&function.name) => {
                ControlFlow::Continue(())
            }
            _ => ControlFlow::Break(()),
        })
        .is_continue()
}

fn pure_json_function(name: &ObjectName) -> bool {
    let [part] = name.0.as_slice() else {
        return false;
    };
    part.as_ident().is_some_and(|name| {
        name.quote_style.is_none()
            && ["JSON_EXTRACT", "JSON_UNQUOTE"]
                .iter()
                .any(|builtin| name.value.eq_ignore_ascii_case(builtin))
    })
}

fn classify_with(sql: &str, max_tokens: usize, accepts: impl FnOnce(&Query) -> bool) -> Effect {
    // The scanner keeps strings and quoted keywords separate from executable
    // SQL tokens and rejects executable comments and hints.
    let Some((tokens, spans)) =
        sql::tokens_with_spans(sql).filter(|(tokens, _)| tokens.len() <= max_tokens)
    else {
        return Effect::Unknown;
    };
    let tokens = tokens
        .into_iter()
        .zip(spans)
        .map(|(token, span)| match token {
            Token::Word(word) if sql.as_bytes()[span.start] == b'`' => Token::Identifier(word),
            Token::Word(word) => Token::Word(word.to_ascii_lowercase()),
            other => other,
        })
        .collect::<Vec<_>>();
    let Ok(mut parser) = Parser::new(&MySqlDialect {})
        .with_recursion_limit(64)
        .try_with_sql(sql)
    else {
        return Effect::Unknown;
    };
    let Ok(statements) = parser.parse_statements() else {
        return Effect::Unknown;
    };
    if matches!(
        statements.as_slice(),
        [Statement::Insert(_) | Statement::Update(_) | Statement::Delete(_) | Statement::Call(_)]
    ) {
        return Effect::StateChange;
    }
    let [Statement::Query(query)] = statements.as_slice() else {
        return Effect::Unknown;
    };
    if !query.locks.is_empty() || has_lock_or_write(&tokens) {
        return Effect::StateChange;
    }
    if query.for_clause.is_some()
        || query.settings.is_some()
        || query.format_clause.is_some()
        || !query.pipe_operators.is_empty()
        || has_session_effect(&tokens)
        || !accepts(query)
    {
        return Effect::Unknown;
    }
    Effect::ReadOnly
}

fn has_lock_or_write(tokens: &[Token]) -> bool {
    // Scan the whole parsed statement, including CTEs, derived tables, scalar
    // subqueries and window expressions. No enumeration of SELECT shapes.
    [
        ["for", "update"].as_slice(),
        &["for", "share"],
        &["lock", "in", "share", "mode"],
    ]
    .iter()
    .any(|phrase| {
        tokens.windows(phrase.len()).any(|window| {
            window
                .iter()
                .zip(*phrase)
                .all(|(token, word)| token.is(word))
        })
    }) || tokens.iter().enumerate().any(|(index, token)| {
        // INTO includes OUTFILE, DUMPFILE and variable assignments. DML
        // inside a parser-supported CTE must not inherit query status.
        token.is("into")
            || (["insert", "update", "delete", "replace", "call"]
                .iter()
                .any(|word| token.is(word))
                && !tokens.get(index + 1).is_some_and(|next| next.is("(")))
    })
}

pub fn has_session_effect(tokens: &[Token]) -> bool {
    tokens.iter().enumerate().any(|(index, token)| {
        if ["@", "@@", ":=", "sql_calc_found_rows", "procedure"]
            .iter()
            .any(|word| token.is(word))
        {
            return true;
        }
        let (Token::Word(name) | Token::Identifier(name)) = token else {
            return false;
        };
        if !tokens.get(index + 1).is_some_and(|next| next.is("(")) {
            return false;
        }
        // This is a bounded exclusion list, not a proof about arbitrary stored
        // functions/UDFs. Ordinary function names do not need registration.
        [
            "get_lock",
            "release_lock",
            "release_all_locks",
            "service_get_read_locks",
            "service_get_write_locks",
            "service_release_locks",
            "sleep",
            "benchmark",
            "load_file",
            "sys_exec",
            "sys_eval",
        ]
        .iter()
        .any(|function| name.eq_ignore_ascii_case(function))
            || (name.eq_ignore_ascii_case("last_insert_id")
                && !tokens.get(index + 2).is_some_and(|next| next.is(")")))
    })
}

/// Exact schema inspection grammar shared by transaction planning and the schema cache.
pub fn show_table(sql: &str) -> bool {
    if ["/*", "--", "#"].iter().any(|s| sql.contains(s)) {
        return false;
    }
    let Some(t) = crate::sql::tokens(sql) else {
        return false;
    };
    let ident = |t: &Token| matches!(t, Token::Identifier(_) | Token::Word(_));
    let [show, create, table, rest @ ..] = t.as_slice() else {
        return false;
    };
    let keyword =
        |t: &Token, expected: &str| matches!(t,Token::Word(w) if w.eq_ignore_ascii_case(expected));
    if !show.is("show") || !keyword(create, "create") || !keyword(table, "table") {
        return false;
    }
    match rest {
        [name] => ident(name),
        [db, dot, name] => ident(db) && dot.is(".") && ident(name),
        _ => false,
    }
}
