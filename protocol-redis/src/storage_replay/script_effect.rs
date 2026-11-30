//! Storage footprints for known Redis client scripts.
use sha1::{Digest, Sha1};

use super::{Mutation, RequestMessage};

// redis-py Lock release, extend, and reacquire only access KEYS[1].
// https://github.com/redis/redis-py/blob/v5.2.1/redis/lock.py
const SINGLE_KEY_LOCK_SCRIPTS: [&[u8]; 3] = [
    b"c3f8721cbb97f72bc19e972846bd7aaf91901658",
    b"a4e8783852e6b949f9ef3a97212805108459a890",
    b"1cac51482acf5858da00f6d685d68f886cd6b6b2",
];

pub(super) fn mutation(request: &RequestMessage) -> Mutation<'_> {
    let [script, count, key, ..] = request.args.as_slice() else {
        return Mutation::Endpoint;
    };
    if crate::key_slots::script_key_slots(count, request.args.len()).ok() != Some(2..3) {
        return Mutation::Endpoint;
    }

    let digest;
    let identity = match request.command.as_str() {
        "EVALSHA" => script.as_ref(),
        "EVAL" if script.len() <= 1024 => {
            digest = format!("{:x}", Sha1::digest(script));
            digest.as_bytes()
        }
        _ => return Mutation::Endpoint,
    };
    if SINGLE_KEY_LOCK_SCRIPTS
        .iter()
        .any(|known| identity.eq_ignore_ascii_case(known))
    {
        Mutation::Keys(vec![key])
    } else {
        Mutation::Endpoint
    }
}
