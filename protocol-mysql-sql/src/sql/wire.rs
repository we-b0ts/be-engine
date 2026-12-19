//! Preserve arbitrary bytes in quoted COM_QUERY literals. The wire sent
//! upstream is untouched. The recorded SQL uses MySQL's hex literal syntax.
use super::{quoted, scan};

pub fn query_text(bytes: &[u8]) -> String {
    match std::str::from_utf8(bytes) {
        Ok(text) => text.to_owned(),
        Err(_) => {
            binary_literals(bytes).unwrap_or_else(|| String::from_utf8_lossy(bytes).into_owned())
        }
    }
}

fn binary_literals(bytes: &[u8]) -> Option<String> {
    // Invalid UTF-8 consists of non-ASCII bytes. Replacing those with one
    // byte each preserves all SQL delimiters, escapes and token offsets.
    let mut skeleton = String::with_capacity(bytes.len());
    for chunk in bytes.utf8_chunks() {
        skeleton.push_str(chunk.valid());
        skeleton.extend(std::iter::repeat_n('_', chunk.invalid().len()));
    }
    let mut spans = Vec::new();
    scan(&skeleton, |span| {
        if bytes[span.start] == b'\'' && std::str::from_utf8(&bytes[span.clone()]).is_err() {
            spans.push(span);
        }
    })?;
    let mut out = String::with_capacity(bytes.len());
    let mut offset = 0;
    const HEX: &[u8] = b"0123456789abcdef";
    for span in spans {
        out.push_str(std::str::from_utf8(&bytes[offset..span.start]).ok()?);
        let (literal, end) = quoted(bytes, span.start, b'\'')?;
        if end != span.end {
            return None;
        }
        out.push_str("X'");
        for b in literal {
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 15) as usize] as char);
        }
        out.push('\'');
        offset = end;
    }
    out.push_str(std::str::from_utf8(&bytes[offset..]).ok()?);
    Some(out)
}

/// Recover one lossy literal only when the same statement independently
/// contains its verified digest. Preserve every other byte of the statement.
pub fn restore_literal(sql: &str, bytes: &[u8], digest: &str) -> Option<String> {
    use std::fmt::Write;
    let lost = String::from_utf8_lossy(bytes);
    if !lost.contains(char::REPLACEMENT_CHARACTER) || std::str::from_utf8(bytes).is_ok() {
        return None;
    }
    let mut found = Vec::new();
    let mut verified = false;
    scan(sql, |span| {
        if sql.as_bytes()[span.start] != b'\'' {
            return;
        }
        if let Some((value, end)) = quoted(sql.as_bytes(), span.start, b'\'')
            && end == span.end
        {
            if value == lost.as_bytes() {
                found.push(span);
            }
            verified |= value == digest.as_bytes();
        }
    })?;
    let [span] = found.as_slice() else {
        return None;
    };
    if !verified {
        return None;
    }
    let mut out = sql[..span.start].to_owned();
    out.push_str("X'");
    for b in bytes {
        write!(out, "{b:02x}").ok()?;
    }
    out.push('\'');
    out.push_str(&sql[span.end..]);
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sql::tokens;
    #[test]
    fn preserves_bytes_and_mysql_escapes_in_each_blob() {
        let text =
            query_text(b"UPDATE t SET a='\xff\\0\\Z\\\\\\\'b',c='it''s\xfe',d='plain' WHERE id=1");
        assert_eq!(
            text,
            "UPDATE t SET a=X'ff001a5c2762',c=X'69742773fe',d='plain' WHERE id=1"
        );
        assert_ne!(
            tokens(&query_text(b"SELECT '\xff'")),
            tokens(&query_text(b"SELECT '\xfe'"))
        );
        assert_eq!(
            query_text("SELECT '中文', '�'".as_bytes()),
            "SELECT '中文', '�'"
        );
        assert!(binary_literals(b"SELECT 'x' /* '\xff' */").is_none());
        assert!(binary_literals(b"SELECT '\xff").is_none());
    }
}
