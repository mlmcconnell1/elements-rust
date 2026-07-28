use std::{path::PathBuf, process::Command};

fn binary() -> &'static str {
    env!("CARGO_BIN_EXE_elements-rust")
}

fn fixture() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../testdata/ccsm/minimal.jsonl")
}

fn run(arguments: &[&str]) -> std::process::Output {
    Command::new(binary())
        .args(arguments)
        .output()
        .expect("run shipped binary")
}

#[test]
fn every_implemented_robot_command_is_byte_stable_and_keeps_stderr_clean() {
    let data = fixture();
    let path = data.to_str().unwrap();
    let cases: Vec<Vec<&str>> = vec![
        vec!["--robot-help"],
        vec!["--robot-summary", path, "--compact"],
        vec!["--robot-node", "file:pkg/loader/ccsm.go", path, "--compact"],
        vec!["--robot-search", "loader", path, "--compact"],
        vec!["--robot-graph", path],
        vec!["--robot-cycles", path],
        vec!["--robot-hotspots", path],
        vec!["--robot-layers", path, "--compact"],
        vec!["--robot-rollup", path, "--compact"],
        vec!["--robot-topo-sort", path],
        vec!["--robot-violations", path],
        vec!["--robot-progress", path],
        vec![
            "--robot-shortest-path",
            "file:pkg/loader/ccsm.go",
            "file:pkg/schema/ccsm.go",
            path,
        ],
    ];
    for arguments in cases {
        let first = run(&arguments);
        let second = run(&arguments);
        assert!(
            first.status.success(),
            "{arguments:?}: {}",
            String::from_utf8_lossy(&first.stderr)
        );
        assert_eq!(
            first.stdout, second.stdout,
            "unstable stdout for {arguments:?}"
        );
        assert!(first.stderr.is_empty(), "stderr for {arguments:?}");
        serde_json::from_slice::<serde_json::Value>(&first.stdout).expect("valid JSON stdout");
    }
}

#[test]
fn failures_never_pollute_stdout() {
    let malformed =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../testdata/compat/malformed.jsonl");
    for arguments in [
        vec!["--robot-summary", "/definitely/missing.jsonl"],
        vec![
            "--robot-node",
            "file:missing.go",
            fixture().to_str().unwrap(),
        ],
        vec!["--robot-summary", malformed.to_str().unwrap()],
    ] {
        let output = run(&arguments);
        assert!(!output.status.success());
        assert!(output.stdout.is_empty());
        assert!(!output.stderr.is_empty());
    }
}

#[test]
fn toon_uses_tru_and_falls_back_to_json_when_it_is_unavailable() {
    let data = fixture();
    let toon = run(&[
        "--robot-summary",
        data.to_str().unwrap(),
        "--format=toon",
        "--compact",
    ]);
    assert!(toon.status.success());
    if Command::new("tru").arg("--version").output().is_ok() {
        assert!(toon.stderr.is_empty());
        assert!(serde_json::from_slice::<serde_json::Value>(&toon.stdout).is_err());
    } else {
        serde_json::from_slice::<serde_json::Value>(&toon.stdout).expect("JSON fallback");
        assert!(String::from_utf8_lossy(&toon.stderr).contains("falling back to JSON"));
    }

    let empty = tempfile::tempdir().unwrap();
    let fallback = Command::new(binary())
        .args(["--robot-help", "--format=toon"])
        .env("PATH", empty.path())
        .output()
        .unwrap();
    assert!(fallback.status.success());
    serde_json::from_slice::<serde_json::Value>(&fallback.stdout).expect("JSON fallback");
    assert!(String::from_utf8_lossy(&fallback.stderr).contains("falling back to JSON"));
}

#[test]
fn robot_help_describes_only_callable_r0_commands() {
    let output = run(&["--robot-help"]);
    let value: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(value["manifest_version"], "1");
    let commands = value["commands"].as_array().unwrap();
    assert_eq!(commands.len(), 19);
    assert!(commands.iter().any(|command| {
        command["name"] == "elements-rust --robot-context" && command["schema"] == "robot.context"
    }));
    assert!(commands.iter().any(|command| {
        command["name"] == "elements-rust --robot-v6-workflow"
            && command["schema"] == "elements.workflow/1.0"
    }));
    assert_eq!(
        value["native_v6_capabilities"]["workflow_adapter"]["contract_version"],
        "elements.workflow/1.0"
    );
    assert_eq!(value["native_v6_capabilities"]["reference_version"], "4.0");
    assert_eq!(value["filter_semantics"], "conjunctive");
    assert_eq!(
        value["robot_context_capabilities"]["selected_anchor_cardinality"]["maximum"],
        3
    );
    assert_eq!(
        value["robot_context_capabilities"]["multi_anchor"]["supported"],
        true
    );
    assert_eq!(value["robot_context_capabilities"]["cursor"]["version"], 3);
    let schema = &value["schemas"]["robot.context"];
    assert_eq!(schema["properties"]["schema"]["const"], "robot.context");
    assert_eq!(schema["properties"]["schema_version"]["const"], "1.2");
    assert_eq!(
        schema["properties"]["resolution"]["$ref"],
        "#/$defs/resolution"
    );
    assert!(
        schema["$defs"]["context_node"]["required"]
            .as_array()
            .unwrap()
            .iter()
            .any(|field| field == "annotation_provenance")
    );
    assert_eq!(
        schema["$defs"]["context_node"]["properties"]["strongest_dependencies"]["maxItems"],
        3
    );
    assert_eq!(
        schema["$defs"]["resolution_candidate"]["properties"]["summary"]["maxLength"],
        240
    );
    assert!(
        commands
            .iter()
            .all(|command| command["formats"] == serde_json::json!(["json", "toon"]))
    );
}

#[test]
fn path_topology_and_policy_commands_return_typed_results() {
    let path = fixture();
    let data = path.to_str().unwrap();
    let shortest = run(&[
        "--robot-shortest-path",
        "pkg/loader/ccsm.go",
        "pkg/schema/ccsm.go",
        data,
    ]);
    let value: serde_json::Value = serde_json::from_slice(&shortest.stdout).unwrap();
    assert_eq!(value["reachable"], true);
    assert_eq!(value["length"], 1);

    let topo = run(&["--robot-topo-sort", data]);
    let value: serde_json::Value = serde_json::from_slice(&topo.stdout).unwrap();
    assert_eq!(value["has_cycle"], false);
    assert!(!value["order"].as_array().unwrap().is_empty());

    let violations = run(&["--robot-violations", data]);
    let value: serde_json::Value = serde_json::from_slice(&violations.stdout).unwrap();
    assert_eq!(value["status"], "no_intent_loaded");
    assert_eq!(value["summary"]["errors"], 0);
}
