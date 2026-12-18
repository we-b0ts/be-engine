//! Recognize SELECT hints for MySQL transaction proofs.

// Keep deadlines in request matching. Only effect classification and sealed
// transaction reproof may look through MAX_EXECUTION_TIME.
pub fn without_read_hint(sql: &str) -> Option<String> {
    let (select, hint) = sql.split_once("/*+")?;
    let (hint, rest) = hint.split_once("*/")?;
    let (name, arguments) = hint.trim_ascii().strip_suffix(')')?.split_once('(')?;
    if !name.trim_ascii().eq_ignore_ascii_case("max_execution_time") {
        return without_join_index_hint(sql);
    }
    let ms = arguments.trim_ascii();
    (select.trim_ascii().eq_ignore_ascii_case("select")
        && ms.bytes().all(|b| b.is_ascii_digit())
        && ms.parse::<u32>().is_ok())
    .then(|| format!("{select} {rest}"))
}

// JOIN_INDEX chooses an access path but does not turn an ordinary SELECT into
// a locking read. Admit only the captured form, without changing SQL matching.
pub fn without_join_index_hint(sql: &str) -> Option<String> {
    let (select, hint) = sql.split_once("/*+")?;
    if !select.trim_ascii().eq_ignore_ascii_case("select") {
        return None;
    }
    let (hint, rest) = hint.split_once("*/")?;
    let (name, arguments) = hint.trim_ascii().strip_suffix(')')?.split_once('(')?;
    if !name.trim_ascii().eq_ignore_ascii_case("join_index") {
        return None;
    }
    let mut arguments = arguments.split_ascii_whitespace();
    let identifier = |name: &str| {
        let mut bytes = name.bytes();
        bytes
            .next()
            .is_some_and(|byte| byte.is_ascii_alphabetic() || byte == b'_')
            && bytes.all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
    };
    if !arguments.next().is_some_and(identifier)
        || !arguments.next().is_some_and(identifier)
        || arguments.next().is_some()
    {
        return None;
    }
    Some(format!("{select} {rest}"))
}
