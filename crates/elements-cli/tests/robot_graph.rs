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
fn canonical_graph_requires_an_exact_anchor_and_uses_the_common_envelope() {
    let dataset = fixture();
    let response = run(&[
        "graph",
        "file:pkg/loader/ccsm.go",
        "--dataset",
        dataset.to_str().unwrap(),
        "--compact",
    ]);
    assert_eq!(response["operation_id"], "structural.graph");
    assert_eq!(
        response["schema_version"],
        "elements.structural-response/2.0"
    );
    assert!(!response["result"]["nodes"].as_array().unwrap().is_empty());
}

#[test]
fn canonical_graph_preserves_an_exact_codebase_anchor() {
    let dataset = fixture();
    let response = run(&["graph", "repo", "--dataset", dataset.to_str().unwrap()]);

    assert_eq!(response["operation_id"], "structural.graph");
    assert_eq!(response["result"]["nodes"][0]["id"], "repo");
    assert_eq!(response["result"]["nodes"][0]["kind"], "codebase");
    assert_eq!(
        response["result"]["containments"].as_array().unwrap().len(),
        2
    );
}

#[test]
fn canonical_summary_names_weak_dependency_components() {
    let dataset = fixture();
    let response = run(&["summary", "--dataset", dataset.to_str().unwrap()]);
    assert_eq!(
        response["result"]["weakly_connected_components"],
        response["result"]["components"]
    );
    assert!(response["result"]["weakly_connected_components"].is_number());
    assert_eq!(
        response["result"]["packaging_entrypoints_status"],
        "unsupported"
    );
    assert_eq!(
        response["result"]["packaging_entrypoints"],
        serde_json::json!([])
    );
}

#[test]
fn canonical_cycles_and_layers_share_projection_controls() {
    let dataset = fixture();
    for operation in ["cycles", "layers"] {
        let response = run(&[
            operation,
            "--dataset",
            dataset.to_str().unwrap(),
            "--limit",
            "8",
            "--evidence",
        ]);
        assert_eq!(response["operation_id"], format!("structural.{operation}"));
        assert_eq!(response["detail"], "evidence");
        assert_eq!(response["bounds"]["truncated"], false);
    }
}

#[test]
fn canonical_layers_discloses_unlabeled_example_caps() {
    let dataset = fixture();
    let response = run(&[
        "layers",
        "--dataset",
        dataset.to_str().unwrap(),
        "--limit",
        "1",
    ]);
    let result = &response["result"];
    assert_eq!(result["total_layers"], 0);
    assert_eq!(result["layers_returned"], 0);
    assert_eq!(result["layers_truncated"], false);
    assert_eq!(result["unlabeled_total"], 4);
    assert_eq!(result["unlabeled_returned"], 1);
    assert_eq!(result["unlabeled_truncated"], true);
    assert_eq!(
        result["truncated_sections"],
        serde_json::json!(["unlabeled_examples"])
    );
    assert_eq!(result["truncated"], true);
    assert_eq!(response["bounds"]["truncated"], false);
    assert!(response["continuation_token"].is_null());
}
