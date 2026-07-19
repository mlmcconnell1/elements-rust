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
