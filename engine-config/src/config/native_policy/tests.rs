use crate::config::{AppConfig, SourceTrafficPolicyConfig};
use crate::policy;
use std::path::Path;

#[test]
fn recorder_applies_compiled_terminals_for_original_and_canonical_recording_policies() {
    let databases = r#"format: traffic-policy/v3
async_api:
  'POST /api/v1/responses':
    when: {'/background': true}
    end:
      - redis: {operation: del, key: 'chat:cancel:*', occurrence: 2, database: 3}
      - mysql: {sql: 'UPDATE tasks SET status = ? WHERE id = ?', database: task_manager}
"#;
    let message = r#"format: traffic-policy/v3
async_api:
  POST /jobs:
    when_response: {'/status': queued}
    end:
      - redis:
          operation: publish
          channel: socketio
          database: 0
          endpoint: redis.test:6379
          when_message: {'/method': emit, '/event': 'chat:start', '/namespace': /chat}
"#;
    let nested = r#"format: traffic-policy/v3
recording:
  async_api:
    POST /jobs:
      - when_response: {'/status': in_progress}
        end:
          - redis: {operation: DEL, key: 'job:done:*', occurrence: 2}
"#;
    let empty = "format: traffic-policy/v3\nrecording: {async_api: {}}\n";
    let mut config = AppConfig::default();
    for raw in [databases, message, nested, empty] {
        let document = policy::parse_policy(raw).unwrap();
        let compiled = policy::compile_policy(&document).unwrap();
        let rendered = policy::render_policy(&document).unwrap();
        for input in [raw, &rendered] {
            let source = SourceTrafficPolicyConfig::parse(input, Path::new("policy.yaml")).unwrap();
            assert_eq!(source.async_api, compiled.async_api);
            source.apply_to(&mut config).unwrap();
            assert_eq!(config.async_api, compiled.async_api);
        }
    }
    assert!(config.async_api.is_empty());
}

#[test]
fn redis_task_projection_preserves_process_ownership_and_distinct_task_names() {
    let raw = r#"format: traffic-policy/v3
process_dependencies:
  tasks:
    socketio_pubsub_receive_loop:
      requests:
      - redis:
          resource: {protocol: redis, endpoint: cache.test:6379, database: 0, username: default}
          operation: SUBSCRIBE
          arguments: [socketio]
    webserver_lifespan_shutdown:
      requests:
      - redis:
          ports: [6379]
          operation: SET
          keys: [{kind: exact, value: 'wegent:shutdown_state'}]
"#;
    let policy = crate::policy::parse_policy(raw).unwrap();
    let compiled = crate::policy::compile_policy(&policy).unwrap();
    let projected = crate::config::native_policy::project_source_policy(&compiled.native).unwrap();
    crate::config::process_owned_dependencies::validate(&projected.process_owned_dependencies)
        .unwrap();
    assert_eq!(projected.process_owned_dependencies.len(), 2);
    let mut tasks: Vec<_> = projected
        .process_dependency_tasks
        .values()
        .map(String::as_str)
        .collect();
    tasks.sort_unstable();
    assert_eq!(
        tasks,
        [
            "socketio_pubsub_receive_loop",
            "webserver_lifespan_shutdown"
        ]
    );
}
