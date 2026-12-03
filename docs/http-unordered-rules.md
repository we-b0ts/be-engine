# JSON collection order in HTTP traffic

Replay compares JSON arrays in Source order, including duplicate elements and
nested arrays. JSON object members compare by key. For an order mismatch,
trace how Source iterates the collection and preserves order during
serialization. Use `brz-collections` in Target code to reproduce that
iteration order. [Target collection rules](../plugins/ai-engine/skills/be-replay/references/target-code-rules.md)
