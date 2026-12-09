//! Shared token views for matching a single SQL statement.
use super::Token;

pub const MAX_STATEMENT_BYTES: usize = usize::MAX;
pub const MAX_TOKENS: usize = usize::MAX;

pub fn statement(sql: &str) -> Option<Vec<Token>> {
    statement_shared(sql).map(|tokens| (*tokens).clone())
}

pub fn statement_shared(sql: &str) -> Option<std::sync::Arc<Vec<Token>>> {
    super::tokens_shared(sql).filter(|tokens| valid(tokens))
}

pub fn tokens(sql: &str) -> Option<Vec<Token>> {
    super::tokens(sql)
}

pub fn statement_with_spans(sql: &str) -> Option<super::lexical_cache::Lexed> {
    super::tokens_with_spans_shared(sql).filter(|(tokens, _)| valid(tokens))
}

fn valid(tokens: &[Token]) -> bool {
    !tokens.iter().any(|token| token.is(";"))
}
