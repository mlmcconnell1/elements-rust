use std::{fs, path::Path, process::Command};

fn git(root: &Path, args: &[&str]) {
    let output = Command::new("git")
        .arg("-C")
        .arg(root)
        .args(args)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

fn repository() -> tempfile::TempDir {
    let root = tempfile::tempdir().unwrap();
    fs::create_dir(root.path().join(".elements")).unwrap();
    fs::create_dir_all(root.path().join("pkg/loader")).unwrap();
    fs::create_dir_all(root.path().join("cmd/elements-rust")).unwrap();
    fs::write(root.path().join("pkg/loader/ccsm.go"), "package loader\n").unwrap();
    fs::write(
        root.path().join("cmd/elements-rust/main.go"),
        "package main\n",
    )
    .unwrap();
    fs::write(
        root.path().join(".elements/elements.scaffold.jsonl"),
        include_str!("../../../testdata/ccsm/minimal.jsonl"),
    )
    .unwrap();
    git(root.path(), &["init", "-b", "main"]);
    git(
        root.path(),
        &["config", "user.email", "impact@example.invalid"],
    );
    git(root.path(), &["config", "user.name", "Impact Test"]);
    git(root.path(), &["add", "."]);
    git(root.path(), &["commit", "-m", "initial"]);
    root
}

fn run(root: &Path, args: &[&str]) -> serde_json::Value {
    let output = Command::new(env!("CARGO_BIN_EXE_elements-rust"))
        .current_dir(root)
        .args(args)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(output.stderr.is_empty());
    serde_json::from_slice(&output.stdout).unwrap()
}

fn run_output(root: &Path, args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_elements-rust"))
        .current_dir(root)
        .args(args)
        .output()
        .unwrap()
}

fn fixture_repository() -> tempfile::TempDir {
    let root = tempfile::tempdir().unwrap();
    fs::create_dir(root.path().join(".elements")).unwrap();
    fs::create_dir_all(root.path().join("src")).unwrap();
    fs::create_dir_all(root.path().join("testdata")).unwrap();
    fs::write(
        root.path().join("Cargo.toml"),
        "[package]\nname='fixture-impact'\nversion='0.1.0'\n",
    )
    .unwrap();
    fs::write(root.path().join("src/lib.rs"), "pub fn load() {}\n").unwrap();
    fs::write(
        root.path().join("testdata/modify.json"),
        "{\"state\":\"original\"}\n",
    )
    .unwrap();
    fs::write(
        root.path().join("testdata/delete.json"),
        "{\"state\":\"delete\"}\n",
    )
    .unwrap();
    fs::write(
        root.path().join("testdata/rename.golden"),
        "stable fixture content\nwith enough text for rename detection\n",
    )
    .unwrap();
    let scaffold = root.path().join(".elements/elements.scaffold.jsonl");
    let output = Command::new(env!("CARGO_BIN_EXE_elements-rust"))
        .args([
            "scaffold",
            "--repo",
            root.path().to_str().unwrap(),
            "--out",
            scaffold.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    fs::write(
        root.path().join(".elements/elements.intent.jsonl"),
        concat!(
            "{\"schema_version\":\"elements.intent/2.0\",\"record_type\":\"planned_element\",\"id\":\"plan:fixture\",\"provenance\":\"declared\",\"project_id\":\"project:fixture-impact\",\"name\":\"Fixture\",\"specificity\":\"file\",\"lifecycle\":\"accepted\",\"realization\":\"expected\",\"mappings\":[{\"id\":\"fixture-file\",\"semantic_locators\":[{\"kind\":\"file\",\"language\":\"fixture\",\"repo_relative_path\":\"testdata/modify.json\"}],\"cardinality\":\"one\"}]}\n",
            "{\"schema_version\":\"1.0\",\"record_type\":\"ownership\",\"id\":\"owner:production\",\"provenance\":\"declared\",\"subject\":{\"path_globs\":[\"src/**\"]},\"owners\":[\"team:production\"]}\n",
        ),
    )
    .unwrap();
    git(root.path(), &["init", "-b", "main"]);
    git(
        root.path(),
        &["config", "user.email", "impact@example.invalid"],
    );
    git(root.path(), &["config", "user.name", "Impact Test"]);
    git(root.path(), &["add", "."]);
    git(root.path(), &["commit", "-m", "initial"]);
    root
}

#[test]
fn worktree_and_staged_modes_report_deterministic_blast_radius() {
    let root = repository();
    fs::write(
        root.path().join("pkg/loader/ccsm.go"),
        "package loader\n// changed\n",
    )
    .unwrap();
    let worktree = run(root.path(), &["--robot-impact"]);
    assert_eq!(worktree["range"]["mode"], "worktree");
    assert_eq!(worktree["max_depth"], 3);
    assert_eq!(
        worktree["changed_files"][0]["node_id"],
        "file:pkg/loader/ccsm.go"
    );
    assert_eq!(
        worktree["impacted_nodes"][0]["source_ids"][0],
        "file:pkg/loader/ccsm.go"
    );
    assert_eq!(worktree["summary"]["nodes_changed"], 1);
    git(root.path(), &["add", "pkg/loader/ccsm.go"]);
    let staged = run(
        root.path(),
        &["--robot-impact", "--staged", "--max-depth=0"],
    );
    assert_eq!(staged["range"]["mode"], "staged");
    assert_eq!(staged["max_depth"], 0);
    assert_eq!(staged["summary"]["blast_radius"], 1);
}

#[test]
fn ref_pair_preserves_rename_old_path() {
    let root = repository();
    git(
        root.path(),
        &["mv", "pkg/loader/ccsm.go", "pkg/loader/renamed.go"],
    );
    git(root.path(), &["commit", "-m", "rename"]);
    let value = run(
        root.path(),
        &["--robot-impact", "--base-ref=HEAD~1", "--head-ref=HEAD"],
    );
    assert_eq!(value["range"]["mode"], "ref-pair");
    assert_eq!(value["range"]["base_ref"], "HEAD~1");
    assert_eq!(value["changed_files"][0]["status"], "renamed");
    assert_eq!(value["changed_files"][0]["old_path"], "pkg/loader/ccsm.go");
    assert_eq!(value["changed_files"][0]["path"], "pkg/loader/renamed.go");
    assert_eq!(
        value["changed_files"][0]["node_id"],
        "file:pkg/loader/ccsm.go"
    );
    assert_eq!(value["changed_files"][0]["resolved"], true);
}

#[test]
#[allow(clippy::too_many_lines)]
fn fixture_reconciliation_and_impact_are_end_to_end_conformant() {
    let root = fixture_repository();
    let scaffold_path = root.path().join(".elements/elements.scaffold.jsonl");
    let scaffold: Vec<serde_json::Value> = fs::read(&scaffold_path)
        .unwrap()
        .split(|byte| *byte == b'\n')
        .filter(|line| !line.is_empty())
        .map(|line| serde_json::from_slice(line).unwrap())
        .collect();
    let fixture_id = |path: &str| {
        scaffold
            .iter()
            .find(|record| {
                record["record_type"] == "element"
                    && record["semantic_locator"]["repo_relative_path"] == path
            })
            .and_then(|record| record["id"].as_str())
            .unwrap()
            .to_owned()
    };
    let modified_id = fixture_id("testdata/modify.json");
    let deleted_id = fixture_id("testdata/delete.json");
    let renamed_id = fixture_id("testdata/rename.golden");

    let reconciliation = run(root.path(), &["--robot-reconcile"]);
    let planned = reconciliation["result"]["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|finding| finding["intent_id"] == "plan:fixture")
        .unwrap();
    assert_eq!(reconciliation["status"], "evaluated");
    assert_eq!(planned["category"], "planned_element");
    assert_eq!(planned["state"], "satisfied");
    assert_eq!(planned["observed_ids"][0], modified_id);
    let ownership = reconciliation["result"]["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|finding| finding["category"] == "ownership")
        .unwrap();
    assert_eq!(ownership["category"], "ownership");
    assert_eq!(ownership["state"], "satisfied");
    assert!(
        ownership["evidence"]
            .as_array()
            .unwrap()
            .iter()
            .all(|evidence| evidence["id"] != modified_id),
        "fixture containment must not leak into production ownership"
    );

    let production = run(root.path(), &["--robot-summary", "--scope", "production"]);
    assert!(
        production["languages"].get("fixture").is_none(),
        "test artifacts must not contaminate the production view"
    );
    assert_eq!(production["production_files"], 1);

    let artifacts = tempfile::tempdir().unwrap();
    let portable_scaffold = artifacts.path().join("portable.jsonl");
    fs::copy(&scaffold_path, &portable_scaffold).unwrap();

    fs::write(
        root.path().join("testdata/modify.json"),
        "{\"state\":\"modified\"}\n",
    )
    .unwrap();
    fs::write(
        root.path().join("testdata/added.json"),
        "{\"state\":\"added\"}\n",
    )
    .unwrap();
    fs::rename(
        root.path().join("testdata/rename.golden"),
        root.path().join("testdata/renamed.golden"),
    )
    .unwrap();
    fs::remove_file(root.path().join("testdata/delete.json")).unwrap();
    git(root.path(), &["add", "-A"]);

    let first = run(
        root.path(),
        &[
            "--robot-impact",
            "--staged",
            portable_scaffold.to_str().unwrap(),
        ],
    );
    let second = run(
        artifacts.path(),
        &[
            "--robot-impact",
            "--staged",
            "--repo",
            root.path().to_str().unwrap(),
            portable_scaffold.to_str().unwrap(),
        ],
    );
    assert_eq!(
        first, second,
        "external artifact repository discovery must be deterministic"
    );
    assert_eq!(first["summary"]["files_changed"], 4);
    assert_eq!(first["summary"]["files_unresolved"], 1);
    assert_eq!(first["summary"]["nodes_changed"], 3);

    let changed = first["changed_files"].as_array().unwrap();
    let change = |path: &str| {
        changed
            .iter()
            .find(|change| change["path"] == path)
            .unwrap()
    };
    assert_eq!(change("testdata/added.json")["status"], "added");
    assert_eq!(change("testdata/added.json")["resolved"], false);
    assert_eq!(change("testdata/modify.json")["node_id"], modified_id);
    assert_eq!(change("testdata/modify.json")["resolved"], true);
    assert_eq!(change("testdata/delete.json")["node_id"], deleted_id);
    assert_eq!(change("testdata/delete.json")["resolved"], true);
    assert_eq!(
        change("testdata/renamed.golden")["old_path"],
        "testdata/rename.golden"
    );
    assert_eq!(change("testdata/renamed.golden")["node_id"], renamed_id);
    assert_eq!(change("testdata/renamed.golden")["resolved"], true);

    let impacted_ids = first["impacted_nodes"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|node| node["id"].as_str())
        .collect::<std::collections::BTreeSet<_>>();
    assert_eq!(
        impacted_ids,
        std::collections::BTreeSet::from([
            modified_id.as_str(),
            deleted_id.as_str(),
            renamed_id.as_str(),
        ])
    );
    assert_eq!(first["impacted_packages"].as_array().unwrap().len(), 1);
    assert_eq!(first["impacted_packages"][0]["path"], "testdata");
    assert_eq!(first["affected_tests"].as_array().unwrap().len(), 3);
    assert!(
        first["affected_tests"]
            .as_array()
            .unwrap()
            .iter()
            .all(|node| node["source_ids"]
                .as_array()
                .is_some_and(|ids| ids.len() == 1))
    );
}

#[test]
fn external_artifact_uses_cwd_repository_or_explicit_repo() {
    let root = repository();
    fs::write(
        root.path().join("pkg/loader/ccsm.go"),
        "package loader\n// changed\n",
    )
    .unwrap();
    let artifacts = tempfile::tempdir().unwrap();
    let dataset = artifacts.path().join("portable.jsonl");
    fs::copy(
        root.path().join(".elements/elements.scaffold.jsonl"),
        &dataset,
    )
    .unwrap();

    let from_cwd = run(root.path(), &["--robot-impact", dataset.to_str().unwrap()]);
    assert_eq!(from_cwd["summary"]["nodes_changed"], 1);

    let from_explicit = run(
        artifacts.path(),
        &[
            "--robot-impact",
            "--repo",
            root.path().to_str().unwrap(),
            dataset.to_str().unwrap(),
        ],
    );
    assert_eq!(from_explicit["summary"]["nodes_changed"], 1);
}

#[test]
fn impact_without_repository_returns_typed_error() {
    let artifacts = tempfile::tempdir().unwrap();
    let dataset = artifacts.path().join("portable.jsonl");
    fs::write(
        &dataset,
        include_str!("../../../testdata/ccsm/minimal.jsonl"),
    )
    .unwrap();
    let output = run_output(
        artifacts.path(),
        &["--robot-impact", dataset.to_str().unwrap()],
    );
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    let error = String::from_utf8(output.stderr).unwrap();
    assert!(error.contains("requires a Git repository"));
}
