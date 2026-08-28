use std::{collections::BTreeMap, fs, process::Command};

use elements_schema::{
    AssertionLifecycle, AssertionLifecycleDecisionKind, V6Record, compute_v6_content_witness,
};

fn run(root: &std::path::Path, arguments: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_elr"))
        .current_dir(root)
        .args(arguments)
        .output()
        .expect("run elr")
}

fn initialized_root() -> tempfile::TempDir {
    let root = tempfile::tempdir().unwrap();
    let output = run(root.path(), &["init", "--project-id", "project:test"]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    root
}

fn authority_snapshot(root: &std::path::Path) -> BTreeMap<String, Vec<u8>> {
    fs::read_dir(root.join(".elements"))
        .unwrap()
        .filter_map(|entry| {
            let entry = entry.unwrap();
            entry.file_type().unwrap().is_file().then(|| {
                (
                    entry.file_name().to_string_lossy().into_owned(),
                    fs::read(entry.path()).unwrap(),
                )
            })
        })
        .collect()
}

fn assert_repair_capability(capabilities: &serde_json::Value) {
    let fixer = &capabilities["operations"][0]["fixers"][0];
    assert_eq!(
        fixer["fixer_id"],
        "planned_assertion.rollback_invalid_transaction/1.0"
    );
    assert_eq!(
        fixer["addressed_finding_codes"][0],
        "planned_assertion.terminal_reopened"
    );
    assert_eq!(
        fixer["request_schema"],
        "elements.doctor.repair.request/1.0"
    );
    assert_eq!(fixer["response_schema"], "elements.doctor.repair/1.0");
    assert_eq!(fixer["mutating"], true);
    assert_eq!(fixer["dry_run_default"], true);
}

fn assert_deep_doctor_is_healthy(root: &std::path::Path) {
    let before = authority_snapshot(root);
    let output = run(root, &["doctor", "--deep"]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["ok"], true);
    assert!(
        report["scanned_counts"]["consistency_structural_elements"]
            .as_u64()
            .unwrap()
            > 0
    );
    assert_eq!(authority_snapshot(root), before);
}

#[test]
fn doctor_reports_healthy_complete_authority_and_advertises_it() {
    let root = initialized_root();
    fs::write(
        root.path().join("Cargo.toml"),
        "[package]\nname='doctor'\nversion='0.1.0'\n",
    )
    .unwrap();
    fs::create_dir(root.path().join("src")).unwrap();
    fs::write(root.path().join("src/lib.rs"), "pub fn doctor() {}\n").unwrap();
    let scaffold = run(root.path(), &["scaffold"]);
    assert!(
        scaffold.status.success(),
        "{}",
        String::from_utf8_lossy(&scaffold.stderr)
    );

    let report = run(root.path(), &["doctor"]);
    assert!(
        report.status.success(),
        "{}",
        String::from_utf8_lossy(&report.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&report.stdout).unwrap();
    assert_eq!(report["schema_version"], "elements.doctor/1.0");
    assert_eq!(report["ok"], true);
    assert_eq!(report["total_findings"], 0);
    assert!(report["scanned_counts"]["registry"].as_u64().unwrap() > 0);
    assert!(report["scanned_counts"]["consistency_structural_elements"].is_null());

    assert_deep_doctor_is_healthy(root.path());

    let capabilities = run(
        root.path(),
        &["capabilities", "--operation", "architecture.doctor"],
    );
    assert!(
        capabilities.status.success(),
        "{}",
        String::from_utf8_lossy(&capabilities.stderr)
    );
    let capabilities: serde_json::Value = serde_json::from_slice(&capabilities.stdout).unwrap();
    assert_eq!(
        capabilities["operations"][0]["operation_id"],
        "architecture.doctor"
    );
    assert_eq!(capabilities["operations"][0]["mutability"], "read_only");
    assert_eq!(
        capabilities["operations"][0]["input_schema"],
        "elements.doctor.request/1.0"
    );
    assert_eq!(
        capabilities["operations"][0]["output_schema"],
        "elements.doctor/1.0"
    );
    assert_eq!(
        capabilities["operations"][0]["bounds"]["default_items"],
        256
    );
    assert_eq!(
        capabilities["operations"][0]["bounds"]["maximum_items"],
        2_048
    );
    assert_eq!(
        capabilities["operations"][0]["bounds"]["supports_continuation"],
        true
    );
    assert_eq!(
        capabilities["operations"][0]["projection_modes"],
        serde_json::json!([
            "ordinary",
            "deep_cross_operation_max_4096_elements_8_examples_per_set"
        ])
    );
    let detectors = capabilities["operations"][0]["detectors"]
        .as_array()
        .unwrap();
    assert!(
        detectors
            .iter()
            .any(|code| { code == "planned_assertion.malformed_lifecycle_decision" })
    );
    assert!(
        detectors
            .iter()
            .any(|code| code == "planned_assertion.malformed_replacement_link")
    );
    assert_repair_capability(&capabilities);

    let capabilities = run(root.path(), &["capabilities"]);
    let capabilities: serde_json::Value = serde_json::from_slice(&capabilities.stdout).unwrap();
    assert_eq!(capabilities["lifecycle_policy"]["state_count"], 6);
    assert_eq!(capabilities["lifecycle_policy"]["command_count"], 8);
    assert_eq!(
        capabilities["lifecycle_policy"]["entries"]
            .as_array()
            .unwrap()
            .len(),
        48
    );
}

#[test]
fn doctor_continues_after_malformed_records_and_bounds_findings() {
    let root = initialized_root();
    let authority = root.path().join(".elements/elements.v6.jsonl");
    fs::write(
        &authority,
        b"not-json\n{\"schema_version\":\"elements.intent/4.0\"}\n",
    )
    .unwrap();
    let before = authority_snapshot(root.path());

    let first_full = run(root.path(), &["doctor"]);
    let second_full = run(root.path(), &["doctor"]);
    assert_eq!(first_full.status.code(), Some(2));
    assert_eq!(second_full.status.code(), Some(2));
    assert_eq!(first_full.stdout, second_full.stdout);
    let full: serde_json::Value = serde_json::from_slice(&first_full.stdout).unwrap();
    assert_eq!(full["scanned_counts"]["authority"], 2);
    let authority_lines = full["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|finding| finding["source_path"] == ".elements/elements.v6.jsonl")
        .filter_map(|finding| finding["line"].as_u64())
        .collect::<Vec<_>>();
    assert!(authority_lines.contains(&1));
    assert!(authority_lines.contains(&2));

    let report = run(root.path(), &["doctor", "--max-findings", "1"]);
    assert_eq!(report.status.code(), Some(2));
    let report: serde_json::Value = serde_json::from_slice(&report.stdout).unwrap();
    assert_eq!(report["truncated"], true);
    assert_eq!(report["findings"].as_array().unwrap().len(), 1);
    assert_eq!(report["total_findings"], full["total_findings"]);
    assert_eq!(report["findings"][0], full["findings"][0]);
    assert!(report["continuation"]["offset"].as_u64().unwrap() > 0);
    assert_eq!(authority_snapshot(root.path()), before);

    let failure = run(root.path(), &["doctor", "--max-findings", "0"]);
    assert_eq!(failure.status.code(), Some(1));
    assert!(failure.stdout.is_empty());
    assert!(!failure.stderr.is_empty());
}

#[test]
fn doctor_identifies_terminal_reopening_with_revision_witnesses() {
    let root = initialized_root();
    let source = include_str!("../../../testdata/specification-v6/wire-contracts.jsonl");
    let first = source.lines().next().unwrap();
    let first: V6Record = serde_json::from_str(first).unwrap();
    let V6Record::PlannedAssertion(mut proposed) = first else {
        panic!("fixture assertion")
    };
    proposed.lifecycle = AssertionLifecycle::Accepted;
    proposed.lifecycle_decision.as_mut().unwrap().kind = AssertionLifecycleDecisionKind::Acceptance;
    proposed.id = serde_json::from_str("\"assertion-revision:hhp:1\"").unwrap();
    proposed.assertion_id = serde_json::from_str("\"plan:hhp\"").unwrap();
    proposed.revision = 1;
    proposed.content_witness =
        compute_v6_content_witness(&V6Record::PlannedAssertion(proposed.clone())).unwrap();

    let mut superseded = proposed.clone();
    superseded.id = serde_json::from_str("\"assertion-revision:hhp:2\"").unwrap();
    superseded.revision = 2;
    superseded.lifecycle = AssertionLifecycle::Superseded;
    let decision = superseded.lifecycle_decision.as_mut().unwrap();
    decision.kind = AssertionLifecycleDecisionKind::Supersession;
    decision.replacement_assertion_id = Some(serde_json::from_str("\"plan:replacement\"").unwrap());
    superseded.content_witness =
        compute_v6_content_witness(&V6Record::PlannedAssertion(superseded.clone())).unwrap();

    let mut reopened = superseded.clone();
    reopened.id = serde_json::from_str("\"assertion-revision:hhp:3\"").unwrap();
    reopened.revision = 3;
    reopened.lifecycle = AssertionLifecycle::Accepted;
    reopened.lifecycle_decision.as_mut().unwrap().kind = AssertionLifecycleDecisionKind::Acceptance;
    reopened
        .lifecycle_decision
        .as_mut()
        .unwrap()
        .replacement_assertion_id = None;
    reopened.content_witness =
        compute_v6_content_witness(&V6Record::PlannedAssertion(reopened.clone())).unwrap();

    let authority = root.path().join(".elements/elements.v6.jsonl");
    let bytes = [proposed, superseded, reopened]
        .into_iter()
        .map(|record| serde_json::to_string(&V6Record::PlannedAssertion(record)).unwrap())
        .collect::<Vec<_>>()
        .join("\n");
    fs::write(authority, format!("{bytes}\n")).unwrap();

    let report = run(root.path(), &["doctor"]);
    assert_eq!(report.status.code(), Some(2));
    let report: serde_json::Value = serde_json::from_slice(&report.stdout).unwrap();
    let finding = report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|finding| finding["code"] == "planned_assertion.terminal_reopened")
        .expect("terminal reopening finding");
    assert!(
        finding["finding_id"]
            .as_str()
            .unwrap()
            .starts_with("doctor-finding:sha256:")
    );
    assert_eq!(finding["evidence"]["stable_assertion_id"], "plan:hhp");
    assert_eq!(finding["evidence"]["prior_revision"], 2);
    assert_eq!(finding["evidence"]["current_revision"], 3);
    assert_eq!(
        finding["evidence"]["prior_revision_id"],
        "assertion-revision:hhp:2"
    );
    assert_eq!(
        finding["evidence"]["current_revision_id"],
        "assertion-revision:hhp:3"
    );
    assert_eq!(
        finding["evidence"]["related_replacement_id"],
        "plan:replacement"
    );
    assert_eq!(finding["evidence"]["prior_lifecycle"], "superseded");
    assert_eq!(finding["evidence"]["current_lifecycle"], "accepted");
    assert_eq!(finding["source_path"], ".elements/elements.v6.jsonl");
    assert_eq!(finding["line"], 3);

    let retained = report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|finding| finding["code"] == "planned_assertion.retained_validation")
        .expect("aggregate retained-history finding");
    assert_eq!(retained["source_path"], ".elements/elements.v6.jsonl");
    assert!(retained["line"].as_u64().is_some());
}

#[test]
fn doctor_repair_is_explicit_and_defaults_to_a_read_only_noop_plan() {
    let root = initialized_root();
    fs::write(
        root.path().join("Cargo.toml"),
        "[package]\nname='doctor-repair'\nversion='0.1.0'\n",
    )
    .unwrap();
    fs::create_dir(root.path().join("src")).unwrap();
    fs::write(root.path().join("src/lib.rs"), "pub fn repair() {}\n").unwrap();
    assert!(run(root.path(), &["scaffold"]).status.success());
    fs::write(
        root.path()
            .join(".elements/elements.intent-set-transactions.jsonl"),
        b"",
    )
    .unwrap();
    let before = authority_snapshot(root.path());

    let dry_run = run(
        root.path(),
        &["doctor", "repair", "--assertion-id", "plan:not-retained"],
    );

    assert!(
        dry_run.status.success(),
        "{}",
        String::from_utf8_lossy(&dry_run.stderr)
    );
    let response: serde_json::Value = serde_json::from_slice(&dry_run.stdout).unwrap();
    assert_eq!(response["schema_version"], "elements.doctor.repair/1.0");
    assert_eq!(response["status"], "not_needed");
    assert_eq!(authority_snapshot(root.path()), before);

    let incomplete_apply = run(
        root.path(),
        &[
            "doctor",
            "repair",
            "--assertion-id",
            "plan:not-retained",
            "--apply",
        ],
    );
    assert_eq!(incomplete_apply.status.code(), Some(1));
    assert_eq!(authority_snapshot(root.path()), before);
}
