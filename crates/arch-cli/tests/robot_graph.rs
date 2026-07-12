use std::{fs, path::PathBuf, process::Command};

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn run(dataset: &std::path::Path, arguments: &[&str]) -> serde_json::Value {
    let output = Command::new(env!("CARGO_BIN_EXE_arch-rust"))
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

fn without_rust_cycle_qualifiers(mut value: serde_json::Value) -> serde_json::Value {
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
        run(&dataset, &["--robot-cycles"]),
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
    let dataset = root().join("../arch-viewer/testdata/selfhost/arch.scaffold.jsonl");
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
        without_rust_cycle_qualifiers(cycles.clone()),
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
