use std::{path::PathBuf, process::Command};

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}
fn run(args: &[&str]) -> serde_json::Value {
    let output = Command::new(env!("CARGO_BIN_EXE_arch-rust"))
        .args(args)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).unwrap()
}

#[test]
fn minimal_summary_matches_contract_totals_and_induced_filter() {
    let fixture = root().join("testdata/ccsm/minimal.jsonl");
    let all = run(&[fixture.to_str().unwrap(), "--robot-summary"]);
    assert_eq!(all["total_nodes"], 4);
    assert_eq!(all["total_edges"], 1);
    assert_eq!(all["components"], 3);
    assert_eq!(all["languages"]["go"], 4);
    let packages = run(&[
        fixture.to_str().unwrap(),
        "--robot-summary",
        "--kinds=package",
    ]);
    assert_eq!(packages["total_nodes"], 2);
    assert_eq!(packages["total_edges"], 0);
}

#[test]
fn minimal_node_resolves_path_and_preserves_empty_arrays() {
    let fixture = root().join("testdata/ccsm/minimal.jsonl");
    let value = run(&[
        fixture.to_str().unwrap(),
        "--robot-node",
        "pkg/loader/ccsm.go",
    ]);
    assert_eq!(value["id"], "file:pkg/loader/ccsm.go");
    assert_eq!(value["dependencies"].as_array().unwrap().len(), 1);
    assert_eq!(value["reverse_dependencies"], serde_json::json!([]));
    assert_eq!(value["parents"][0]["related_id"], "pkg:pkg/loader");
}

#[test]
fn search_orders_files_before_packages_and_limit_keeps_total() {
    let fixture = root().join("testdata/ccsm/minimal.jsonl");
    let value = run(&[
        fixture.to_str().unwrap(),
        "--robot-search",
        "loader",
        "--limit=1",
    ]);
    assert_eq!(value["total_matches"], 2);
    assert_eq!(value["results"].as_array().unwrap().len(), 1);
    assert_eq!(value["results"][0]["kind"], "file");
}
