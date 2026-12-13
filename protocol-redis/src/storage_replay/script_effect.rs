//! Bound the Redis storage locations that a script can invalidate.
use sha1::{Digest, Sha1};

use super::{Mutation, RequestMessage};
mod declared_keys;

// redis-py Lock release, extend, and reacquire only access KEYS[1].
// https://github.com/redis/redis-py/blob/v5.2.1/redis/lock.py
const SINGLE_KEY_LOCK_SCRIPTS: [&[u8]; 3] = [
    b"c3f8721cbb97f72bc19e972846bd7aaf91901658",
    b"a4e8783852e6b949f9ef3a97212805108459a890",
    b"1cac51482acf5858da00f6d685d68f886cd6b6b2",
];

pub(super) fn mutation(
    request: &RequestMessage,
    declared_key_count: Option<usize>,
) -> Mutation<'_> {
    let [body, count, ..] = request.args.as_slice() else {
        return Mutation::Endpoint;
    };
    if request.command == "EVAL"
        && let Ok(slots) = crate::key_slots::script_key_slots(count, request.args.len())
        && let Some(keys) = declared_keys::accessed_keys(body)
        && keys.last().is_none_or(|&index| index < slots.len())
    {
        return if keys.is_empty() {
            Mutation::None
        } else {
            let declared = &request.args[slots];
            Mutation::Keys(keys.iter().map(|&index| &declared[index]).collect())
        };
    }
    if request.command == "EVALSHA"
        && let Some(declared_key_count) = declared_key_count
        && let Ok(slots) = crate::key_slots::script_key_slots(count, request.args.len())
        && slots.len() == declared_key_count
    {
        return Mutation::Keys(request.args[slots].iter().collect());
    }
    if is_single_key_lock(request) {
        Mutation::Keys(vec![&request.args[2]])
    } else {
        Mutation::Endpoint
    }
}

pub(super) fn is_single_key_lock(request: &RequestMessage) -> bool {
    let [script, count, _, ..] = request.args.as_slice() else {
        return false;
    };
    if crate::key_slots::script_key_slots(count, request.args.len()).ok() != Some(2..3) {
        return false;
    }
    let digest;
    let identity = match request.command.as_str() {
        "EVALSHA" => script.as_ref(),
        "EVAL" if script.len() <= 1024 => {
            digest = format!("{:x}", Sha1::digest(script));
            digest.as_bytes()
        }
        _ => return false,
    };
    SINGLE_KEY_LOCK_SCRIPTS
        .iter()
        .any(|known| identity.eq_ignore_ascii_case(known))
}
