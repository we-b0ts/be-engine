//! Exact identity of an EVAL script and its ordered KEYS envelope.
use sha2::{Digest, Sha256};

/// EVAL and EVALSHA use the same Redis script identifier and Lua ARGV numbering.
pub(crate) fn review_scope(command: &str, args: &[impl AsRef<[u8]>]) -> Option<(String, usize)> {
    if !command.eq_ignore_ascii_case("EVAL") && !command.eq_ignore_ascii_case("EVALSHA") {
        return None;
    }
    let keys = super::key_slots::script_key_slots(args.get(1)?.as_ref(), args.len()).ok()?;
    if keys.end == args.len() {
        return None;
    }
    let script = args.first()?.as_ref();
    let digest = if command.eq_ignore_ascii_case("EVAL") {
        format!("{:x}", sha1::Sha1::digest(script))
    } else {
        let text = std::str::from_utf8(script).ok()?;
        if text.len() != 40 || !text.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return None;
        }
        text.to_ascii_lowercase()
    };
    Some((digest, keys.end))
}

/// Read only the arguments required to identify the script invocation. Callers
/// can supply raw arguments or decode selected arguments from recorded evidence.
pub fn matches_eval<B: AsRef<[u8]>>(
    argument_count: usize,
    argument: impl Fn(usize) -> Option<B>,
    sha256: &str,
    keys: &[impl AsRef<str>],
) -> bool {
    let Some(count) = argument(1) else {
        return false;
    };
    let Ok(slots) = super::key_slots::script_key_slots(count.as_ref(), argument_count) else {
        return false;
    };
    slots.len() == keys.len()
        && slots.zip(keys).all(|(slot, expected)| {
            argument(slot).is_some_and(|key| key.as_ref() == expected.as_ref().as_bytes())
        })
        && argument(0).is_some_and(|script| format!("{:x}", Sha256::digest(script)) == sha256)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::message::RequestMessage;
    use traffic_protocol::message::ProtocolMessage;

    #[test]
    fn eval_and_evalsha_use_the_same_lua_argv_positions() {
        let request = |command: &str, args: &[&[u8]]| RequestMessage {
            observation: None,
            command: command.into(),
            args: args
                .iter()
                .map(|bytes| bytes::Bytes::copy_from_slice(bytes))
                .collect(),
            resp_version: 2,
            database: 0,
            username: None,
        };
        let script = b"return ARGV[1]\n";
        let sha = format!("{:x}", sha1::Sha1::digest(script));
        let eval = request("EVAL", &[script, b"1", b"key", b"arg", b"other"]);
        let evalsha = request(
            "evalsha",
            &[sha.to_uppercase().as_bytes(), b"0", b"arg", b"other"],
        );
        let first = eval.review_positions();
        let second = evalsha.review_positions();
        assert_eq!(first.len(), 2);
        assert_eq!(first["/args/3"], format!("redis/{sha}/argv/1"));
        assert_eq!(first["/args/3"], second["/args/2"]);
        assert_eq!(first["/args/4"], second["/args/3"]);
        assert!(
            request("EVALSHA", &[b"bad-sha", b"0", b"arg"])
                .review_positions()
                .is_empty()
        );
        assert!(
            request("EVAL", &[script, b"1", b"key"])
                .review_positions()
                .is_empty()
        );
    }
}
