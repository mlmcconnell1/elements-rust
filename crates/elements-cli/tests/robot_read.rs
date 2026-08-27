use std::{path::PathBuf, process::Command};

fn fixture() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../testdata/ccsm/minimal.jsonl")
}

fn run(arguments: &[&str]) -> serde_json::Value {
    let output = Command::new(env!("CARGO_BIN_EXE_elr"))
        .args(arguments)
        .output()
        .expect("run elr");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(output.stderr.is_empty());
    serde_json::from_slice(&output.stdout).unwrap()
}

#[test]
fn canonical_summary_search_and_node_are_exact_and_enveloped() {
    let dataset = fixture();
    let summary = run(&["summary", "--dataset", dataset.to_str().unwrap()]);
    assert_eq!(summary["operation_id"], "structural.summary");

    let search = run(&[
        "search",
        "ccsm",
        "--dataset",
        dataset.to_str().unwrap(),
        "--limit",
        "8",
    ]);
    assert_eq!(search["operation_id"], "structural.search");
    assert!(!search["result"]["results"].as_array().unwrap().is_empty());

    let node = run(&[
        "node",
        "file:pkg/loader/ccsm.go",
        "--dataset",
        dataset.to_str().unwrap(),
    ]);
    assert_eq!(node["operation_id"], "structural.node");
    assert_eq!(node["result"]["id"], "file:pkg/loader/ccsm.go");
}

#[test]
fn canonical_node_accepts_an_exact_codebase_anchor() {
    let dataset = fixture();
    let node = run(&["node", "repo", "--dataset", dataset.to_str().unwrap()]);

    assert_eq!(node["operation_id"], "structural.node");
    assert_eq!(node["result"]["id"], "repo");
    assert_eq!(node["result"]["kind"], "codebase");
}

#[test]
fn search_is_literal_and_does_not_expose_task_context_resolution() {
    let dataset = fixture();
    let output = Command::new(env!("CARGO_BIN_EXE_elr"))
        .args([
            "search",
            "implement the loader",
            "--dataset",
            dataset.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(output.status.success());
    let response: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(response["operation_id"], "structural.search");
    assert!(response["result"].get("resolution").is_none());
    assert!(response["result"].get("context_nodes").is_none());
}
