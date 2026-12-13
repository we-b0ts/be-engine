use traffic_protocol::message::ProtocolMessage;

use super::*;
use crate::message::ResponseMessage;

fn request(command: &str, args: &[&str]) -> RequestMessage {
    RequestMessage {
        observation: None,
        command: command.into(),
        args: args
            .iter()
            .map(|arg| Bytes::copy_from_slice(arg.as_bytes()))
            .collect(),
        resp_version: 2,
        database: 0,
        username: None,
    }
}

fn response(value: &'static [u8]) -> ProjectedMessage {
    ResponseMessage::decode(Bytes::from_static(value))
        .unwrap()
        .project()
        .unwrap()
}

#[test]
fn direct_writes_bind_only_the_last_successful_value_per_position() {
    let hset = request(
        "HSET",
        &["key", "first", "old", "second", "kept", "first", "new"],
    );
    let Mutation::Write(slots) = hset.storage_mutation(&response(b":0\r\n")) else {
        panic!("overwriting existing fields should be tracked");
    };
    assert_eq!(slots.len(), 2);
    assert_eq!(slots[0].argument, 4);
    assert_eq!(slots[1].argument, 6);
    assert_eq!(slots[1].position.key.as_ref(), b"key");
    assert_eq!(slots[1].position.field.unwrap().as_ref(), b"first");
    assert_eq!(
        hset.storage_mutation(&response(b"-WRONGTYPE no\r\n")),
        Mutation::None
    );

    let mset = request("MSET", &["key", "old", "key", "new"]);
    let Mutation::Write(slots) = mset.storage_mutation(&response(b"+OK\r\n")) else {
        panic!("successful MSET should be tracked");
    };
    assert_eq!(slots.len(), 1);
    assert_eq!(slots[0].argument, 3);
    assert_eq!(slots[0].position.field, None);
}

#[test]
fn hash_reads_use_the_actual_field_and_distinguish_nil_from_empty_bytes() {
    let hmget = request("HMGET", &["key", "absent", "empty"]);
    let reply = response(b"*2\r\n$-1\r\n$0\r\n\r\n");
    let slots = hmget.storage_read_slots(&reply);
    assert_eq!(slots.len(), 2);
    assert_eq!(slots[0].position.field.unwrap().as_ref(), b"absent");
    assert_eq!(slots[0].value, None);
    assert_eq!(slots[1].value.unwrap().as_ref(), b"");
    assert_eq!(slots[1].path, "/1");

    let hgetall = request("HGETALL", &["key"]);
    let reply = response(b"*2\r\n$5\r\nfield\r\n$5\r\nvalue\r\n");
    let slots = hgetall.storage_read_slots(&reply);
    assert_eq!(slots.len(), 1);
    assert_eq!(slots[0].position.field.unwrap().as_ref(), b"field");
    assert_eq!(slots[0].path, "/1");
    assert_eq!(slots[0].value.unwrap().as_ref(), b"value");
    assert!(hgetall.storage_read_slots(&response(b"*0\r\n")).is_empty());
    assert!(
        hgetall
            .storage_read_slots(&response(b"-WRONGTYPE no\r\n"))
            .is_empty()
    );
}

#[test]
fn other_mutations_invalidate_only_proven_positions() {
    let hdel = request("HDEL", &["key", "gone"]);
    let Mutation::Slots(fields) = hdel.storage_mutation(&response(b":1\r\n")) else {
        panic!("HDEL must fence the affected fields");
    };
    assert_eq!(fields[0].field.unwrap().as_ref(), b"gone");

    let set = request("SET", &["key", "value", "KEEPTTL"]);
    assert_eq!(
        set.storage_mutation(&response(b"+OK\r\n")),
        Mutation::Keys(vec![&set.args[0]])
    );
    assert_eq!(
        request("FLUSHALL", &[]).storage_mutation(&response(b"+OK\r\n")),
        Mutation::Endpoint
    );
}

#[test]
fn known_lock_programs_fence_their_one_key_and_unknown_programs_fence_the_endpoint() {
    let released = response(b":1\r\n");
    let body = "\n        local token = redis.call('get', KEYS[1])\n        if not token or token ~= ARGV[1] then\n            return 0\n        end\n        redis.call('del', KEYS[1])\n        return 1\n    ";
    for (command, program) in [
        ("EVAL", body),
        ("EVALSHA", "C3F8721CBB97F72BC19E972846BD7AAF91901658"),
        ("EVALSHA", "a4e8783852e6b949f9ef3a97212805108459a890"),
        ("EVALSHA", "1cac51482acf5858da00f6d685d68f886cd6b6b2"),
    ] {
        let script = request(command, &[program, "1", "key", "token"]);
        assert_eq!(
            script.storage_mutation(&released),
            Mutation::Keys(vec![&script.args[2]])
        );
        let malformed = request(command, &[program, "0", "key", "token"]);
        assert_eq!(malformed.storage_mutation(&released), Mutation::Endpoint);
    }
    let unknown = request(
        "EVAL",
        &["return redis.call('del', ARGV[1])", "1", "key", "other"],
    );
    assert_eq!(unknown.storage_mutation(&released), Mutation::Endpoint);
}

#[test]
fn declared_script_keys_cover_data_commands_and_reject_uncertain_effects() {
    let ok = response(b":1\r\n");
    let script = "local old = redis.call('GET', KEYS[1]); redis.pcall('HSET', KEYS[2], ARGV[1], old); return old";
    let keyed = request("EVAL", &[script, "2", "from", "to", "field"]);
    assert_eq!(
        keyed.storage_mutation(&ok),
        Mutation::Keys(vec![&keyed.args[2], &keyed.args[3]])
    );
    for body in [
        "return redis.call('GET', KEYS[3])",
        "return redis.call('RENAME', KEYS[1], ARGV[1])",
        "return redis.call('SET', KEYS[1] .. ARGV[1], 'x')",
        "return redis.call('FLUSHDB')",
        "return redis.call('COPY', KEYS[1], KEYS[2], 'DB', 1)",
        "return redis.call(ARGV[1], KEYS[1])",
        "local KEYS = redis.call('LRANGE', KEYS[1], 0, 9); return redis.call('DEL', KEYS[1])",
        "local call = redis.call; return call('DEL', ARGV[1])",
        "return loadstring(ARGV[1])()",
    ] {
        assert_eq!(
            request("EVAL", &[body, "2", "a", "b", "arg"]).storage_mutation(&ok),
            Mutation::Endpoint,
            "{body}"
        );
    }
}

#[test]
fn a_successful_conditional_set_can_supply_a_read_within_its_recorded_lifetime() {
    use serde_json::json;
    use traffic_model::recording::ProtocolRef;
    use traffic_protocol::connection::Endpoint;
    use uuid::Uuid;

    let source = request("SET", &["key", "source", "NX", "PX", "1000"]);
    let target = request("SET", &["key", "target", "NX", "PX", "1000"]);
    let reply = response(b"+OK\r\n");
    let endpoint = Endpoint {
        host: "redis.test".into(),
        port: 6379,
    };
    let stamp = |index, start, end| {
        Stamp::from_record(
            index,
            &ProtocolRef::connection("redis", Uuid::nil(), index as u64),
            &json!({"request_started_at":start, "timestamp":end}),
        )
    };
    let mut history = ScopeHistory::default();
    for effect in source_facts(&source, &reply, None).effects {
        history.record(
            &endpoint,
            effect.location,
            stamp(1, "2026-01-01T00:00:00Z", "2026-01-01T00:00:00.1Z"),
            effect.argument,
        );
    }
    let writes = delivered_writes(&source, &target, &reply, true, None);
    assert!(writes.iter().any(|effect| {
        effect.argument == Some(1)
            && effect
                .value
                .as_ref()
                .is_some_and(|value| value.target == b"target".as_slice())
    }));
    assert!(
        delivered_writes(&source, &target, &response(b"$-1\r\n"), true, None)
            .iter()
            .all(|effect| effect.value.is_none())
    );
    let unrelated_script = request(
        "EVALSHA",
        &["0123456789abcdef0123456789abcdef01234567", "1", "other-key"],
    );
    for effect in source_facts(&unrelated_script, &response(b":1\r\n"), Some(1)).effects {
        history.record(
            &endpoint,
            effect.location,
            stamp(2, "2026-01-01T00:00:00.15Z", "2026-01-01T00:00:00.16Z"),
            effect.argument,
        );
    }

    let get = request("GET", &["key"]);
    let reply = response(b"$6\r\nsource\r\n");
    let read = |read_stamp| {
        history.read_links(
            None,
            ReadQuery {
                endpoint: &endpoint,
                stamp: read_stamp,
                source: &get,
                target: &get,
                response: &reply,
            },
            |index, argument, _| {
                (index == 1)
                    .then(|| SourceArgument::from_request(&source, argument))
                    .flatten()
            },
        )
    };
    assert_eq!(
        read(stamp(3, "2026-01-01T00:00:00.2Z", "2026-01-01T00:00:00.3Z")).len(),
        1
    );
    assert!(read(stamp(4, "2026-01-01T00:00:01Z", "2026-01-01T00:00:01.1Z")).is_empty());
}

#[test]
fn an_audited_script_only_invalidates_its_declared_keys() {
    let sha = "0123456789abcdef0123456789abcdef01234567";
    let script = request("EVALSHA", &[sha, "2", "first", "second", "value"]);
    let ok = response(b":1\r\n");
    let Mutation::Keys(keys) = script.storage_mutation_with_script(&ok, Some(2)) else {
        panic!("audited script did not use declared key scope");
    };
    assert_eq!(
        keys,
        [
            &Bytes::from_static(b"first"),
            &Bytes::from_static(b"second")
        ]
    );
    assert_eq!(
        script.storage_mutation_with_script(&ok, Some(1)),
        Mutation::Endpoint
    );
    assert_eq!(script.storage_mutation(&ok), Mutation::Endpoint);
}
