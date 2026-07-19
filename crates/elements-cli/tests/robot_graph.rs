use std::{fs, path::PathBuf, process::Command};

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn run(dataset: &std::path::Path, arguments: &[&str]) -> serde_json::Value {
    let output = Command::new(env!("CARGO_BIN_EXE_elements-rust"))
        .arg(dataset)
        .args(arguments)
        .output()
        .expect("run Rust robot command");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).expect("robot output is JSON")
}

fn baseline(name: &str) -> serde_json::Value {
    let path = root()
        .join("testdata/compat/go-baseline")
        .join(format!("{name}.stdout"));
    serde_json::from_slice(&fs::read(path).expect("read pinned Go baseline"))
        .expect("baseline is JSON")
}

fn without_rust_cycle_additions(mut value: serde_json::Value) -> serde_json::Value {
    if let Some(object) = value.as_object_mut() {
        object.remove("truncated");
    }
    if let Some(entries) = value
        .get_mut("cycle_entries")
        .and_then(|v| v.as_array_mut())
    {
        for entry in entries {
            if let Some(object) = entry.as_object_mut() {
                object.remove("relation_kinds");
                object.remove("granularity");
                object.remove("interpretation");
            }
        }
    }
    value
}

#[test]
fn minimal_graph_cycles_and_hotspots_match_pinned_go_outputs() {
    let dataset = root().join("testdata/ccsm/minimal.jsonl");
    assert_eq!(run(&dataset, &["--robot-graph"]), baseline("minimal-graph"));
    assert_eq!(
        without_rust_cycle_additions(run(&dataset, &["--robot-cycles"])),
        baseline("minimal-cycles")
    );
    assert_eq!(
        run(&dataset, &["--robot-hotspots", "--limit=3", "--compact"]),
        baseline("minimal-hotspots")
    );
}

#[test]
fn selfhost_production_graph_cycles_and_hotspots_match_pinned_go_outputs() {
    // The compatibility source is owned by the adjacent Go viewer repository.
    let dataset = root().join("../elements-viewer/testdata/selfhost/elements.scaffold.jsonl");
    if !dataset.is_file() {
        eprintln!("skipping cross-repository fixture: {}", dataset.display());
        return;
    }
    assert_eq!(
        run(
            &dataset,
            &["--robot-graph", "--scope=production", "--kinds=package"]
        ),
        baseline("selfhost-graph")
    );
    let cycles = run(&dataset, &["--robot-cycles"]);
    assert_eq!(
        without_rust_cycle_additions(cycles.clone()),
        baseline("selfhost-cycles")
    );
    let entries = cycles["cycle_entries"].as_array().unwrap();
    assert_eq!(entries[0]["granularity"], "file");
    assert_eq!(
        entries[0]["relation_kinds"],
        serde_json::json!(["direct_import"])
    );
    assert_eq!(entries[1]["granularity"], "package");
    assert_eq!(
        entries[1]["relation_kinds"],
        serde_json::json!(["package_reference"])
    );
    assert_eq!(
        run(
            &dataset,
            &[
                "--robot-hotspots",
                "--scope=production",
                "--kinds=file,package",
                "--limit=5",
                "--compact"
            ]
        ),
        baseline("selfhost-hotspots")
    );
}

#[test]
fn graph_byte_budget_is_hard_and_continuation_does_not_repeat_nodes() {
    let dataset = root().join("testdata/ccsm/minimal.jsonl");
    let first_output = Command::new(env!("CARGO_BIN_EXE_elements-rust"))
        .arg(&dataset)
        .args(["--robot-graph", "--byte-budget=800"])
        .output()
        .expect("run first budgeted graph page");
    assert!(first_output.status.success());
    assert!(first_output.stdout.len() <= 800);
    let first: serde_json::Value = serde_json::from_slice(&first_output.stdout).unwrap();
    assert_eq!(first["truncated"], true);
    assert_eq!(first["budget"]["total_nodes"], 4);
    let token = first["continuation_token"].as_str().unwrap();
    let token_argument = format!("--continuation-token={token}");
    let second = run(
        &dataset,
        &["--robot-graph", "--byte-budget=800", &token_argument],
    );
    let first_ids = first["nodes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|node| node["id"].as_str().unwrap())
        .collect::<std::collections::BTreeSet<_>>();
    assert!(
        second["nodes"]
            .as_array()
            .unwrap()
            .iter()
            .all(|node| { !first_ids.contains(node["id"].as_str().unwrap()) })
    );
}

#[test]
fn rollup_orientation_budget_is_hard_and_reports_section_totals() {
    let dataset = root().join("testdata/ccsm/minimal.jsonl");
    let output = Command::new(env!("CARGO_BIN_EXE_elements-rust"))
        .arg(&dataset)
        .args(["--robot-rollup", "--byte-budget=1100"])
        .output()
        .expect("run budgeted rollup");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(output.stdout.len() <= 1100);
    let value: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(value["truncated"], true);
    assert!(
        value["continuation_token"]
            .as_str()
            .unwrap()
            .starts_with("rollup-budget-v1:")
    );
    assert!(value["budget"]["total_entries"].as_u64().unwrap() > 0);
    assert!(
        !value["budget"]["omitted_sections"]
            .as_array()
            .unwrap()
            .is_empty()
    );
}

#[test]
fn semantic_filters_produce_induced_graphs_without_losing_edge_provenance() {
    let dataset = root().join("testdata/ccsm/minimal.jsonl");
    let full = run(
        &dataset,
        &["--robot-graph", "--language=go", "--path-prefix=pkg/"],
    );
    assert_eq!(full["nodes"].as_array().unwrap().len(), 4);
    assert_eq!(full["edges"].as_array().unwrap().len(), 1);
    assert_eq!(full["edges"][0]["source"], "deterministic");

    let induced = run(
        &dataset,
        &["--robot-graph", "--language=go", "--path-prefix=pkg/loader"],
    );
    assert_eq!(induced["nodes"].as_array().unwrap().len(), 2);
    assert_eq!(induced["edges"], serde_json::json!([]));
    assert!(
        induced["containments"]
            .as_array()
            .unwrap()
            .iter()
            .all(|edge| { edge["source"] == "deterministic" && edge["confidence"] == 1 })
    );
}
