//! Keep application installations outside the extracted framework libraries.
use std::collections::{BTreeMap, BTreeSet};
use std::process::Command;

const MYSQL_SQL_CONTRACT: &str = "traffic-protocol-mysql-sql";

#[test]
fn framework_production_dependencies_remain_implementation_independent() {
    let output = Command::new(env!("CARGO"))
        .args(["metadata", "--format-version=1", "--no-deps", "--locked"])
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let metadata: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let packages: BTreeMap<_, _> = metadata["packages"]
        .as_array()
        .unwrap()
        .iter()
        .map(|package| (package["name"].as_str().unwrap(), package))
        .collect();
    let contracts = BTreeSet::from([
        "traffic-replay",
        "traffic-rewrite-core",
        "traffic-recorder",
        "traffic-recording-store",
        "traffic-model",
        "traffic-protocol",
        "traffic-value",
        "traffic-policy",
        "traffic-time",
    ]);
    let mysql_sql_contracts =
        BTreeSet::from([MYSQL_SQL_CONTRACT, "traffic-protocol", "traffic-model"]);
    for (framework, contracts) in [
        ("traffic-replay", &contracts),
        ("traffic-rewrite-core", &contracts),
        ("traffic-recorder", &contracts),
        ("traffic-recording-store", &contracts),
        (MYSQL_SQL_CONTRACT, &mysql_sql_contracts),
    ] {
        let mut pending = vec![(framework, vec![framework])];
        let mut visited = BTreeSet::new();
        while let Some((name, chain)) = pending.pop() {
            if !visited.insert(name) {
                continue;
            }
            assert!(
                contracts.contains(name),
                "framework implementation dependency {}",
                chain.join(" -> ")
            );
            for dependency in packages[name]["dependencies"].as_array().unwrap() {
                if dependency["kind"] == "dev" || dependency["path"].is_null() {
                    continue;
                }
                let dependency_name = dependency["name"].as_str().unwrap();
                let mut dependency_chain = chain.clone();
                dependency_chain.push(dependency_name);
                pending.push((dependency_name, dependency_chain));
            }
        }
    }
}

#[test]
fn service_libraries_keep_application_composition_above_them() {
    let output = Command::new(env!("CARGO"))
        .args(["metadata", "--format-version=1", "--no-deps", "--locked"])
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .output()
        .unwrap();
    assert!(output.status.success());
    let metadata: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    for package in metadata["packages"].as_array().unwrap() {
        let name = package["name"].as_str().unwrap();
        if name.starts_with("traffic-protocol-") {
            for dependency in package["dependencies"].as_array().unwrap() {
                if dependency["kind"] == "dev" {
                    continue;
                }
                let dependency = dependency["name"].as_str().unwrap();
                assert!(
                    !dependency.starts_with("traffic-engine")
                        && !dependency.starts_with("traffic-rewrite")
                        && ![
                            "traffic-e2e",
                            "traffic-e2e-app",
                            "traffic-recorder",
                            "traffic-recording-store",
                            "traffic-replay",
                            "traffic-replay-runtime"
                        ]
                        .contains(&dependency),
                    "native provider {name} depends on host-owned service {dependency}"
                );
                if name == MYSQL_SQL_CONTRACT {
                    // The shared protocol contracts supply the SQL operation type and use Tokio.
                    assert!(dependency != "tokio", "{name} must not use Tokio directly");
                }
            }
        }
        if ![
            "traffic-engine",
            "traffic-rewrite",
            "traffic-replay-runtime",
        ]
        .contains(&name)
        {
            continue;
        }
        for dependency in package["dependencies"].as_array().unwrap() {
            if dependency["kind"] == "dev" {
                continue;
            }
            let dependency = dependency["name"].as_str().unwrap();
            assert!(
                !["traffic-e2e", "traffic-e2e-app"].contains(&dependency),
                "{name} depends on application composition {dependency}"
            );
            if ["traffic-rewrite", "traffic-replay-runtime"].contains(&name) {
                assert!(
                    !dependency.starts_with("traffic-protocol-")
                        && !dependency.starts_with("traffic-codec-")
                        && !dependency.starts_with("traffic-policy-")
                        && dependency != "traffic-extensions",
                    "{name} directly installs a concrete implementation {dependency}"
                );
            }
            if name == "traffic-engine" {
                assert!(
                    ![
                        "traffic-rewrite",
                        "traffic-rewrite-core",
                        "traffic-replay-runtime"
                    ]
                    .contains(&dependency),
                    "engine services depend on an upper workflow/runtime owner {dependency}"
                );
            }
        }
    }
}

#[test]
fn standalone_services_skip_unrelated_runtime_dependencies() {
    for (package, excluded) in [
        (
            "traffic-engine-recording",
            &[
                "traffic-engine-verification",
                "traffic-engine-replay",
                "traffic-replay",
            ][..],
        ),
        (
            "traffic-engine-transport",
            &[
                "traffic-engine-config",
                "traffic-engine-evidence",
                "traffic-policy-compiler",
                "traffic-extensions",
                "traffic-engine-recording",
                "traffic-engine-replay",
                "traffic-recorder",
            ],
        ),
        (
            "traffic-engine-completion",
            &[
                "traffic-engine-recording",
                "traffic-engine-replay",
                "traffic-engine-evidence",
                "traffic-recorder",
            ],
        ),
        (
            "traffic-engine-replay",
            &["traffic-engine-recording", "traffic-recorder"],
        ),
        (
            "traffic-recording-model",
            &["traffic-recorder", "traffic-recording-store"],
        ),
        ("traffic-engine-config", &["traffic-recorder"]),
        ("traffic-engine-evidence", &["traffic-recorder"]),
        (
            "traffic-engine-e2e-run",
            &["traffic-engine-recording", "traffic-recorder"],
        ),
        (
            "traffic-engine",
            &["traffic-engine-recording", "traffic-recorder"],
        ),
        (
            "traffic-rewrite",
            &[
                "traffic-engine-recording",
                "traffic-replay-runtime",
                "traffic-recorder",
            ],
        ),
        (
            "traffic-replay-runtime",
            &[
                "traffic-engine",
                "traffic-engine-e2e-run",
                "traffic-engine-recording",
            ],
        ),
        (
            "traffic-rewrite-model",
            &[
                "traffic-engine",
                "traffic-engine-e2e-run",
                "traffic-engine-recording",
            ],
        ),
        (
            "traffic-rewrite-runtime",
            &[
                "traffic-engine",
                "traffic-engine-e2e-run",
                "traffic-engine-recording",
            ],
        ),
        ("traffic-rewrite-rules", &["traffic-engine"]),
        (
            MYSQL_SQL_CONTRACT,
            &[
                "hyper",
                "rustls",
                "sqlx",
                "tokio-rustls",
                "tokio-tungstenite",
            ],
        ),
    ] {
        assert_dependency_tree_excludes(package, "normal,build", excluded);
    }
}

#[test]
fn policy_tools_and_their_tests_build_without_network_drivers() {
    let without_transports: &[&str] = &[
        "traffic-engine-config",
        "traffic-engine-evidence",
        "traffic-protocol-catalog",
        "traffic-protocol-redis",
        "redis-protocol",
        "traffic-protocol-mysql",
        "traffic-protocol-http",
        "hyper",
        "hyper-rustls",
        "rustls",
        "tokio-rustls",
        "tokio-tungstenite",
    ];
    for package in [
        "traffic-engine-policy",
        "traffic-extensions",
        "traffic-contract",
        "traffic-protocol-http-rules",
        "traffic-protocol-redis-rules",
        "traffic-policy-schema",
        "traffic-policy-compiler",
        "traffic-policy-document",
        "traffic-policy-content",
        "traffic-policy-value",
        "traffic-policy-execution",
        "traffic-policy-generated",
    ] {
        assert_dependency_tree_excludes(package, "normal,build,dev", without_transports);
    }
}

fn assert_dependency_tree_excludes(package: &str, edges: &str, excluded: &[&str]) {
    let output = Command::new(env!("CARGO"))
        .args([
            "tree",
            "--locked",
            "--package",
            package,
            "--edges",
            edges,
            "--prefix",
            "none",
            "--format",
            "{p}",
        ])
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    for dependency in String::from_utf8_lossy(&output.stdout)
        .lines()
        .filter_map(|line| line.split_whitespace().next())
    {
        assert!(
            !excluded.contains(&dependency),
            "{package} pulls {dependency} into its {edges} dependency tree"
        );
    }
}

#[test]
fn replay_and_source_readers_build_without_recording_http_clients() {
    for package in [
        "traffic-protocol-http",
        "traffic-engine-config",
        "traffic-engine-evidence",
        "traffic-engine-replay",
        "traffic-engine-verification",
        "traffic-engine-e2e-run",
        "traffic-engine-primary",
        "traffic-replay-runtime",
    ] {
        assert_dependency_tree_excludes(
            package,
            "normal,build",
            &["traffic-protocol-http-recording", "hyper-rustls"],
        );
    }
}

#[test]
fn scheduling_and_recording_build_without_the_target_input_driver() {
    assert_dependency_tree_excludes(
        "traffic-engine-primary",
        "normal,build",
        &[
            "traffic-engine-verification",
            "traffic-engine-e2e-run",
            "traffic-engine-recording",
        ],
    );
    assert_dependency_tree_excludes(
        "traffic-protocol-http",
        "normal,build",
        &["traffic-protocol-http-client", "tower-service"],
    );
    for package in [
        "traffic-engine-config",
        "traffic-engine-evidence",
        "traffic-engine-recording",
        "traffic-engine-replay",
        "traffic-engine-verification",
        "traffic-rewrite-model",
        "traffic-replay-runtime",
        "traffic-protocol-http-recording",
    ] {
        assert_dependency_tree_excludes(package, "normal,build", &["traffic-protocol-http-client"]);
    }
}

#[test]
fn configuration_tests_build_without_replay_or_evidence() {
    assert_dependency_tree_excludes(
        "traffic-engine-config",
        "normal,build,dev",
        &[
            "traffic-engine-evidence",
            "traffic-engine-replay",
            "traffic-engine-verification",
            "traffic-protocol-http-client",
            "traffic-replay",
        ],
    );
}

#[test]
fn protobuf_policy_declarations_do_not_install_wire_decoders() {
    for package in [
        "traffic-policy-schema",
        "traffic-policy-compiler",
        "traffic-policy-content",
        "traffic-policy-document",
        "traffic-codec-protobuf-schema",
    ] {
        assert_dependency_tree_excludes(package, "normal,build", &["traffic-codec-protobuf"]);
    }
}

#[test]
fn isolated_library_tests_avoid_unrelated_integration_stacks() {
    for (package, excluded) in [
        ("traffic-engine", &["sqlx", "sqlx-mysql"][..]),
        (
            "traffic-engine-e2e-run",
            &[
                "traffic-engine-recording",
                "traffic-protocol-http-recording",
            ],
        ),
        ("traffic-rewrite", &["traffic-replay-runtime"]),
        ("traffic-engine-evidence", &["traffic-engine-verification"]),
    ] {
        assert_dependency_tree_excludes(package, "normal,build,dev", excluded);
    }
}

#[test]
fn source_review_and_agent_assignment_do_not_drive_target_execution() {
    for package in ["traffic-rewrite-review", "traffic-rewrite-agents"] {
        assert_dependency_tree_excludes(
            package,
            "normal,build,dev",
            &[
                "traffic-engine",
                "traffic-engine-e2e-run",
                "traffic-engine-primary",
                "traffic-protocol-http-client",
            ],
        );
    }
}
