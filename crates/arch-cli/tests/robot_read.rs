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

#[test]
fn pinned_selfhost_production_matches_go_scope_and_package_loc_semantics() {
    let fixture = root().join("testdata/ccsm/selfhost-slice.jsonl");
    let value = run(&[
        fixture.to_str().unwrap(),
        "--robot-summary",
        "--scope=production",
    ]);
    assert_eq!(value["total_nodes"], 2);
    assert_eq!(value["node_kinds"]["package"], 2);
    assert_eq!(value["languages"]["go"], 2);
    let packages = value["packages"].as_array().unwrap();
    assert_eq!(
        packages
            .iter()
            .map(|package| package["loc"].as_u64().unwrap())
            .collect::<Vec<_>>(),
        [13_660, 1_874]
    );
    assert!(
        packages
            .iter()
            .all(|package| !package["path"].as_str().unwrap().contains("testdata"))
    );
}

#[test]
fn exact_file_path_wins_over_declarations_and_summary_computes_cycles_and_main() {
    let temporary = tempfile::tempdir().unwrap();
    let fixture = temporary.path().join("model.jsonl");
    std::fs::write(&fixture, concat!(
        "{\"record_type\":\"element\",\"id\":\"file:a.go\",\"kind\":\"file\",\"name\":\"a.go\",\"language\":\"go\",\"semantic_locator\":{\"kind\":\"file\",\"language\":\"go\",\"repo_relative_path\":\"a.go\"},\"functions\":[{\"name\":\"main\",\"arity\":0,\"is_public\":false}]}\n",
        "{\"record_type\":\"element\",\"id\":\"fn:main\",\"kind\":\"function\",\"name\":\"main\",\"language\":\"go\",\"semantic_locator\":{\"kind\":\"function\",\"language\":\"go\",\"repo_relative_path\":\"a.go\",\"qualified_name\":\"main\"}}\n",
        "{\"record_type\":\"element\",\"id\":\"file:b.go\",\"kind\":\"file\",\"name\":\"b.go\",\"language\":\"go\",\"semantic_locator\":{\"kind\":\"file\",\"language\":\"go\",\"repo_relative_path\":\"b.go\"}}\n",
        "{\"record_type\":\"dependency\",\"id\":\"a-b\",\"source\":\"file:a.go\",\"target\":\"file:b.go\",\"kind\":\"call\"}\n",
        "{\"record_type\":\"dependency\",\"id\":\"b-a\",\"source\":\"file:b.go\",\"target\":\"file:a.go\",\"kind\":\"call\"}\n"
    )).unwrap();
    let node = run(&[fixture.to_str().unwrap(), "--robot-node", "a.go"]);
    assert_eq!(node["id"], "file:a.go");
    let summary = run(&[fixture.to_str().unwrap(), "--robot-summary"]);
    assert_eq!(summary["cycle_count"], 1);
    assert_eq!(summary["entrypoints"][0]["id"], "file:a.go");
}
