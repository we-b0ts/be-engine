//! Recognize row-lock SELECTs without session-persistent side effects.
use sqlparser::{
    ast::{Expr, SetExpr, Statement, visit_expressions},
    dialect::MySqlDialect,
    parser::Parser,
};
use std::ops::ControlFlow;

pub fn transaction_local(sql: &str) -> bool {
    let Some((tokens, spans)) = crate::sql::tokens_with_spans(sql) else {
        return false;
    };
    if crate::read_effect::has_session_effect(&tokens) {
        return false;
    }
    // sqlparser accepts FOR SHARE but not MySQL's older spelling. Only
    // adapt an unquoted terminal clause for this AST proof. Matching and
    // delivery continue to use the recorded SQL, including the actual lock.
    let normalized;
    let sql = if let Some(suffix) = spans.last_chunk::<4>()
        && suffix
            .iter()
            .zip(["lock", "in", "share", "mode"])
            .all(|(span, word)| sql[span.clone()].eq_ignore_ascii_case(word))
    {
        normalized = format!("{}FOR SHARE", &sql[..suffix[0].start]);
        &normalized
    } else {
        sql
    };
    let Ok(statements) = Parser::new(&MySqlDialect {})
        .with_recursion_limit(64)
        .try_with_sql(sql)
        .and_then(|mut parser| parser.parse_statements())
    else {
        return false;
    };
    let [Statement::Query(query)] = statements.as_slice() else {
        return false;
    };
    let SetExpr::Select(select) = query.body.as_ref() else {
        return false;
    };
    if query.locks.is_empty()
        || query.with.is_some()
        || query.for_clause.is_some()
        || query.settings.is_some()
        || query.format_clause.is_some()
        || !query.pipe_operators.is_empty()
        || select.into.is_some()
    {
        return false;
    }
    // A scalar projection can read correlated rows without changing the outer
    // lock lifetime. Require independent read evidence for every nested query.
    visit_expressions(query, |expr| match expr {
        Expr::Subquery(inner)
            if !select.from.is_empty()
                && crate::read_effect::classify(&inner.to_string())
                    == crate::read_effect::Effect::ReadOnly =>
        {
            ControlFlow::Continue(())
        }
        Expr::Subquery(_) | Expr::Exists { .. } | Expr::InSubquery { .. } => ControlFlow::Break(()),
        _ => ControlFlow::Continue(()),
    })
    .is_continue()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn row_locks_are_transaction_local_but_persistent_or_unknown_effects_are_not() {
        for sql in [
            "SELECT (SELECT id FROM users) FROM users FOR UPDATE",
            "SELECT (SELECT MIN(t.id) FROM t WHERE t.id = CAST(u.id AS SIGNED INTEGER)) FROM u FOR UPDATE",
            "SELECT users.id, users.name FROM users WHERE users.id=7 FOR UPDATE",
            "SELECT id FROM users WHERE id=? LIMIT 1 FOR SHARE",
            "SELECT id FROM users WHERE id=7 LOCK IN SHARE MODE",
            "SELECT id FROM users LIMIT 1 lock /* row */ IN Share\nMode;",
        ] {
            assert!(transaction_local(sql), "{sql}");
        }
        for sql in [
            "SELECT 'LOCK IN SHARE MODE' FROM users",
            "SELECT id FROM users /* LOCK IN SHARE MODE */",
            "SELECT id FROM users LOCK IN SHARE `mode`",
            "SELECT @session_value FROM users LOCK IN SHARE MODE",
            "SELECT (SELECT id FROM users) LOCK IN SHARE MODE",
            "SELECT id FROM users LOCK IN SHARE MODE; COMMIT",
            "SELECT id FROM users WHERE id=7",
            "SELECT @session_value FROM users FOR UPDATE",
            "SELECT (SELECT id FROM users FOR UPDATE) FROM users FOR UPDATE",
            "SELECT (SELECT GET_LOCK('name',0)) FROM users FOR UPDATE",
            "SELECT GET_LOCK('name',0) FROM users FOR UPDATE",
            "SELECT RELEASE_LOCK('name') FROM users FOR UPDATE",
            "SELECT id INTO @session_value FROM users FOR UPDATE",
            "SELECT id INTO OUTFILE '/tmp/output' FROM users FOR UPDATE",
            "WITH selected AS (SELECT id FROM users) SELECT id FROM selected FOR UPDATE",
            "SET @session_value=7",
            "UPDATE users SET active=1 WHERE id=7",
            "SELECT id FROM users FOR UPDATE; COMMIT",
        ] {
            assert!(!transaction_local(sql), "{sql}");
        }
    }
}
