use std::{fs, path::Path, process::Command};

fn git(root: &Path, arguments: &[&str]) {
    let output = Command::new("git")
        .arg("-C")
        .arg(root)
        .args(arguments)
        .output()
        .expect("run git");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn canonical_impact_reports_a_typed_error_without_a_repository() {
    let dataset = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../testdata/ccsm/minimal.jsonl");
    let working_directory = tempfile::tempdir().unwrap();
    fs::copy(&dataset, working_directory.path().join("dataset.jsonl")).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_elements-rust"))
        .current_dir(working_directory.path())
        .args(["impact", "--dataset", "dataset.jsonl"])
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    let error: serde_json::Value = serde_json::from_slice(&output.stderr).unwrap();
    assert_eq!(error["error"]["kind"], "invalid_input");
    assert!(
        error["error"]["message"]
            .as_str()
            .unwrap()
            .contains("Git repository")
    );
}

#[test]
fn canonical_current_exposes_a_deterministic_read_only_overlay() {
    let root = tempfile::tempdir().unwrap();
    fs::create_dir(root.path().join(".elements")).unwrap();
    fs::write(root.path().join("tracked.rs"), "pub fn before() {}\n").unwrap();
    git(root.path(), &["init", "-q", "-b", "main"]);
    git(root.path(), &["config", "user.email", "test@example.com"]);
    git(root.path(), &["config", "user.name", "Test"]);
    git(root.path(), &["add", "tracked.rs"]);
    git(root.path(), &["commit", "-qm", "initial"]);
    fs::write(
        root.path().join(".elements/elements.scaffold.jsonl"),
        "{\"record_type\":\"element\",\"id\":\"file:tracked\",\"kind\":\"file\",\"semantic_locator\":{\"kind\":\"file\",\"repo_relative_path\":\"tracked.rs\"}}\n",
    )
    .unwrap();
    fs::write(root.path().join("new.rs"), "pub fn new() {}\n").unwrap();

    let run = || {
        let output = Command::new(env!("CARGO_BIN_EXE_elements-rust"))
            .current_dir(root.path())
            .args(["current", "--repo", "."])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        serde_json::from_slice::<serde_json::Value>(&output.stdout).unwrap()
    };
    let first = run();
    let second = run();
    assert_eq!(first, second);
    assert_eq!(first["operation_id"], "structural.current");
    assert_eq!(first["schema_version"], "elements.structural-response/2.0");
    assert_eq!(first["result"]["completeness"], "indeterminate");
    assert!(
        first["result"]["elements"]
            .as_array()
            .unwrap()
            .iter()
            .any(|element| element["id"].is_null())
    );
    assert!(
        first["result"]["invalidations"]
            .as_array()
            .unwrap()
            .iter()
            .any(|item| item["kind"] == "unregistered_observation")
    );
}

#[test]
fn canonical_impact_uses_the_primary_structural_envelope() {
    let root = tempfile::tempdir().unwrap();
    fs::create_dir(root.path().join(".elements")).unwrap();
    fs::write(root.path().join("tracked.rs"), "pub fn before() {}\n").unwrap();
    git(root.path(), &["init", "-q"]);
    git(root.path(), &["config", "user.email", "test@example.com"]);
    git(root.path(), &["config", "user.name", "Test"]);
    git(root.path(), &["add", "tracked.rs"]);
    git(root.path(), &["commit", "-qm", "initial"]);
    fs::write(
        root.path().join(".elements/elements.scaffold.jsonl"),
        "{\"record_type\":\"element\",\"id\":\"file:tracked\",\"kind\":\"file\",\"semantic_locator\":{\"kind\":\"file\",\"repo_relative_path\":\"tracked.rs\"}}\n",
    )
    .unwrap();
    fs::write(root.path().join("tracked.rs"), "pub fn after() {}\n").unwrap();

    let output = Command::new(env!("CARGO_BIN_EXE_elements-rust"))
        .current_dir(root.path())
        .args(["impact", "--repo", "."])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let response: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(response["operation_id"], "structural.impact");
    assert_eq!(
        response["schema_version"],
        "elements.structural-response/2.0"
    );
    assert_eq!(
        response["result"]["changed_code"]["change_detection"]["freshness"],
        "current"
    );
    assert_eq!(
        response["result"]["changed_code"]["propagation"]["freshness"],
        "unknown"
    );
    assert_eq!(
        response["result"]["changed_code"]["completeness"],
        "unavailable"
    );

    let required = Command::new(env!("CARGO_BIN_EXE_elements-rust"))
        .current_dir(root.path())
        .args(["impact", "--repo", ".", "--require-current"])
        .output()
        .unwrap();
    assert!(!required.status.success());
    let error: serde_json::Value = serde_json::from_slice(&required.stderr).unwrap();
    assert_eq!(error["error"]["kind"], "stale_state");
    assert_eq!(error["error"]["details"]["code"], "IMPACT_REQUIRES_CURRENT");

    git(root.path(), &["add", "tracked.rs"]);
    let staged = Command::new(env!("CARGO_BIN_EXE_elements-rust"))
        .current_dir(root.path())
        .args(["impact", "--repo", ".", "--staged"])
        .output()
        .unwrap();
    assert!(staged.status.success());
    let staged: serde_json::Value = serde_json::from_slice(&staged.stdout).unwrap();
    assert_eq!(staged["result"]["range"]["mode"], "staged");
    assert_eq!(
        staged["result"]["changed_code"]["file_coverage"]["files_changed"],
        1
    );

    git(root.path(), &["commit", "-qm", "second"]);
    let ref_pair = Command::new(env!("CARGO_BIN_EXE_elements-rust"))
        .current_dir(root.path())
        .args([
            "impact",
            "--repo",
            ".",
            "--base-ref",
            "HEAD^",
            "--head-ref",
            "HEAD",
        ])
        .output()
        .unwrap();
    assert!(ref_pair.status.success());
    let ref_pair: serde_json::Value = serde_json::from_slice(&ref_pair.stdout).unwrap();
    assert_eq!(ref_pair["result"]["range"]["mode"], "ref-pair");
    assert_eq!(ref_pair["result"]["range"]["base_ref"], "HEAD^");
}
