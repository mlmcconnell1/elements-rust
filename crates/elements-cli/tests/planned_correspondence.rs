use std::{fs, path::Path, process::Command};

use elements_schema::{CoverageState, V6Record, compute_v6_content_witness, decode_v6_record};

fn run(root: &Path, arguments: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_elements-rust"))
        .current_dir(root)
        .args(arguments)
        .output()
        .expect("run elements-rust")
}

fn request(root: &Path, path: &str, advisory: &str) {
    let value = serde_json::json!({
        "schema_version": "elements.planned-correspondence/1.0",
        "record_type": "planned_correspondence",
        "planned_correspondence_id": "planned-correspondence:service",
        "planned_assertion_id": "plan:service",
        "applicability": {"project_id": "project:demo"},
        "match": {"element_kind": "file", "repo_relative_path": path, "language": "python"},
        "advisory": advisory
    });
    fs::write(
        root.join("planned.json"),
        serde_json::to_vec_pretty(&value).unwrap(),
    )
    .unwrap();
}

fn make_source_coverage_complete(root: &Path) {
    let observations_path = root.join(".elements/elements.observations.jsonl");
    let input = fs::read_to_string(&observations_path).unwrap();
    let mut found_source_coverage = false;
    let output = input
        .lines()
        .map(|line| {
            let mut record = decode_v6_record(line).unwrap();
            let is_source_coverage = matches!(&record, V6Record::ObservationCoverage(coverage)
                if coverage
                    .relationship_type_id
                    .as_ref()
                    .is_some_and(|id| id.as_str() == "elements.core/source_contains"));
            if is_source_coverage {
                if let V6Record::ObservationCoverage(coverage) = &mut record {
                    coverage.state = CoverageState::Complete;
                    coverage.limitations = None;
                }
                let content_witness = compute_v6_content_witness(&record).unwrap();
                if let V6Record::ObservationCoverage(coverage) = &mut record {
                    coverage.content_witness = content_witness;
                }
                found_source_coverage = true;
            }
            serde_json::to_string(&record).unwrap()
        })
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        found_source_coverage,
        "scaffold should emit source coverage"
    );
    fs::write(observations_path, format!("{output}\n")).unwrap();
}

#[test]
fn fresh_agent_can_resolve_exact_path_without_writes_or_correspondence_review() {
    let root = tempfile::tempdir().unwrap();
    fs::create_dir_all(root.path().join("src/domain/accounts")).unwrap();
    fs::write(
        root.path().join("src/domain/accounts/service.py"),
        "class AccountService:\n    pass\n",
    )
    .unwrap();
    assert!(
        run(root.path(), &["init", "--project-id", "project:demo"])
            .status
            .success()
    );
    assert!(run(root.path(), &["scaffold"]).status.success());

    request(
        root.path(),
        "src/domain/accounts/service.py",
        "Planned move of src/accounts.py.",
    );
    let before = fs::read(root.path().join(".elements/elements.observations.jsonl")).unwrap();
    let resolved = run(
        root.path(),
        &[
            "correspondence",
            "resolve-planned",
            "--input",
            "planned.json",
        ],
    );
    assert!(
        resolved.status.success(),
        "{}",
        String::from_utf8_lossy(&resolved.stderr)
    );
    let resolved: serde_json::Value = serde_json::from_slice(&resolved.stdout).unwrap();
    assert_eq!(resolved["record_type"], "resolved_correspondence");
    assert_eq!(resolved["state"], "satisfied");
    assert_eq!(resolved["reason"], "exact_match");
    assert_eq!(resolved["candidates"].as_array().unwrap().len(), 1);
    assert_eq!(resolved["advisory"], "Planned move of src/accounts.py.");
    assert_eq!(
        fs::read(root.path().join(".elements/elements.observations.jsonl")).unwrap(),
        before
    );

    request(
        root.path(),
        "src/domain/accounts/service.py",
        "Different guidance which cannot affect conformance.",
    );
    let changed = run(
        root.path(),
        &[
            "correspondence",
            "resolve-planned",
            "--input",
            "planned.json",
        ],
    );
    let changed: serde_json::Value = serde_json::from_slice(&changed.stdout).unwrap();
    assert_eq!(changed["state"], resolved["state"]);
    assert_eq!(changed["reason"], resolved["reason"]);
    assert_eq!(changed["candidates"], resolved["candidates"]);

    request(
        root.path(),
        "src/domain/accounts/missing.py",
        "Create after reviewing the split.",
    );
    let missing = run(
        root.path(),
        &[
            "correspondence",
            "resolve-planned",
            "--input",
            "planned.json",
        ],
    );
    let missing: serde_json::Value = serde_json::from_slice(&missing.stdout).unwrap();
    assert_eq!(missing["state"], "indeterminate");
    assert_eq!(missing["reason"], "insufficient_current_coverage");
}

#[test]
fn valid_complete_source_coverage_proves_missing_target() {
    let root = tempfile::tempdir().unwrap();
    fs::write(root.path().join("src.py"), "print('source')\n").unwrap();
    assert!(
        run(root.path(), &["init", "--project-id", "project:demo"])
            .status
            .success()
    );
    assert!(run(root.path(), &["scaffold"]).status.success());
    make_source_coverage_complete(root.path());

    request(root.path(), "missing.py", "Create the planned source file.");
    let resolved = run(
        root.path(),
        &[
            "correspondence",
            "resolve-planned",
            "--input",
            "planned.json",
        ],
    );
    assert!(
        resolved.status.success(),
        "{}",
        String::from_utf8_lossy(&resolved.stderr)
    );
    let resolved: serde_json::Value = serde_json::from_slice(&resolved.stdout).unwrap();
    assert_eq!(resolved["state"], "missing");
    assert_eq!(resolved["reason"], "complete_coverage_no_match");
}

#[test]
fn invalid_expected_paths_fail_before_resolution() {
    let root = tempfile::tempdir().unwrap();
    request(root.path(), "src/../service.py", "Invalid path test.");
    let output = run(
        root.path(),
        &[
            "correspondence",
            "resolve-planned",
            "--input",
            "planned.json",
        ],
    );
    assert!(!output.status.success());
    let error: serde_json::Value = serde_json::from_slice(&output.stderr).unwrap();
    assert_eq!(error["error"]["kind"], "invalid_input");
}
