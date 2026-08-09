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
}
