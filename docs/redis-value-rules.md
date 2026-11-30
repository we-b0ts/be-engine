# Redis content comparison

Redis JSON uses the same automatic timestamp, signature, and positional
identity comparison as HTTP bodies, SSE messages, and MySQL JSON cells.
Use the global `json.fields` map for explicit exceptions.

The engine recognizes complete JSON with unique object members. Object member
order and whitespace do not affect comparison. Arrays compare whole elements
in order. Preserve Source iteration order using `brz-collections`. Both
missing fields and both null values pass; one-sided presence changes fail.

Protocol adapters identify complete stored values and retain command, endpoint,
database, authentication, lanes and finite consumption. The first physical key
can match by exact bytes or a shared delimited prefix or suffix. Replay maintains
that key correspondence for the endpoint and database. A value
format grants no permission to change another command argument or invocation
count. Relative TTLs remain exact; protocol-declared absolute deadlines preserve
their request-relative remaining lifetime.

Use an explicit `key_format` to require exact bytes for a key pattern.

```yaml
redis:
  keys:
    'session:*': {key_format: {kind: exact}}
```

Whole generated values share the internal case correspondence. Established
Target values are reused on reads; unknown historical inputs retain their Source
values. Use `redis` for explicit scalar stored-value and key overrides.
[Redis scalar formats](redis-scalar-formats.md)

In a managed Source session, a Redis read reuses the value from a successfully
delivered Target write when the recording proves the same key or field and the
same original value. For `SET` with relative expiry, the recorded read must also
complete within the write's lifetime. A rejected write supplies no value.

Unrecognized bytes retain exact comparison. Read-only Protobuf diagnostics may
suggest candidate repeated fields and wire-compatible types, but they do not
establish a schema, enable a decoder or authorize reordering. Known logical
protocol projections use the common content kernel; unsupported formats stay
exact until explicitly supported by the engine.

Use the Source admission sequence and corresponding authenticated Target
observation to trace Redis differences. Review the original command, complete
value and Source field semantics before changing a global `json.fields`
declaration. Verify the integrated change against the same sealed recording.
[Source session evidence](session-regression.md)
