//! Bounded logical field selectors.
use anyhow::{Result, ensure};
use serde_json::Value;

/// Look up an exact JSON Pointer, borrowing unescaped segments from the path.
pub fn json_pointer<'a>(root: &'a Value, pointer: &str) -> Option<&'a Value> {
    if pointer.is_empty() {
        return Some(root);
    }
    pointer
        .strip_prefix('/')?
        .split('/')
        .try_fold(root, pointer_child)
}

pub(crate) fn pointer_child<'a>(root: &'a Value, segment: &str) -> Option<&'a Value> {
    match root {
        Value::Object(fields) if segment.contains('~') => {
            fields.get(&segment.replace("~1", "/").replace("~0", "~"))
        }
        Value::Object(fields) => fields.get(segment),
        Value::Array(values) if !segment.starts_with('+') => {
            if segment.len() > 1 && segment.starts_with('0') {
                return None;
            }
            values.get(segment.parse::<usize>().ok()?)
        }
        _ => None,
    }
}

pub fn validate_pointer(pointer: &str, wildcard: bool) -> Result<()> {
    ensure!(
        pointer.len() <= 1024 && (pointer.is_empty() || pointer.starts_with('/')),
        "field selector requires a bounded JSON Pointer"
    );
    ensure!(
        !pointer.contains(['\r', '\n', '\0']),
        "field selector contains control characters"
    );
    for segment in pointer.split('/').skip(1) {
        ensure!(
            wildcard || segment != "*",
            "Source predicates require exact JSON Pointers"
        );
        let mut chars = segment.chars();
        while let Some(character) = chars.next() {
            if character == '~' {
                ensure!(
                    matches!(chars.next(), Some('0' | '1')),
                    "invalid JSON Pointer escape"
                );
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn borrowed_json_pointer_agrees_with_serde_json() {
        let value = json!({"": true, "users": [{"汉/~0": 7}], "~2": false});
        for path in [
            "",
            "/",
            "/users/0",
            "/users/0/汉~1~00",
            "/users/00",
            "/users/+0",
            "/users/-0",
            "/users/1",
            "/users/-",
            "/users/",
            "/~2",
            "users",
        ] {
            assert_eq!(json_pointer(&value, path), value.pointer(path), "{path:?}");
        }
    }
}
