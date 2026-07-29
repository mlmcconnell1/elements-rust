use std::{path::PathBuf, process::Command};

fn fixture() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../testdata/ccsm/minimal.jsonl")
}

fn run(arguments: &[&str]) -> serde_json::Value {
    let output = Command::new(env!("CARGO_BIN_EXE_elements-rust"))
        .args(arguments)
        .output()
        .expect("run elements-rust");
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
        "elements.structural-response/1.0"
    );
    assert!(!response["result"]["nodes"].as_array().unwrap().is_empty());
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
