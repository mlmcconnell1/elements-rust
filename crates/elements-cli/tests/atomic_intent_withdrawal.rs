use std::{fs, path::Path, process::Command};

use serde_json::{Value, json};

fn run(root: &Path, arguments: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_elements-rust"))
        .current_dir(root)
        .args(arguments)
        .output()
        .unwrap()
}

#[test]
fn selected_intent_and_correspondence_are_withdrawn_atomically_through_the_cli() {
    let root = tempfile::tempdir().unwrap();
    let elements = root.path().join(".elements");
    fs::create_dir_all(&elements).unwrap();
    fs::write(
        elements.join("elements.v6.jsonl"),
        include_bytes!("../../../testdata/specification-v6/wire-contracts.jsonl"),
    )
    .unwrap();
    let request = json!({
        "schema_version": "elements.atomic-intent-withdrawal/1.0",
        "withdrawals": [{
            "assertion_id": "plan:system",
            "expected_revision_id": "assertion-revision:system:1",
            "expected_content_witness": "sha256:acae41cc4d20efe1fddcee6ce4c980eba327c5d73da9920e8dc16c2de98b3f22",
            "revision_id": "assertion-revision:system:2",
            "recorded_at": "2026-08-05T07:00:00Z",
            "provenance": {"kind": "declared", "actor": "user:reviewer"},
            "actor": "user:reviewer",
            "authority_witness": "sha256:9999999999999999999999999999999999999999999999999999999999999999",
            "rationale": "withdrawal:reviewed"
        }],
        "expansion": []
    });
    let request_path = root.path().join("withdrawal-request.json");
    fs::write(&request_path, serde_json::to_vec(&request).unwrap()).unwrap();

    let planned = run(
        root.path(),
        &[
            "intent-withdrawal-plan",
            "--input",
            request_path.to_str().unwrap(),
            "--repo",
            root.path().to_str().unwrap(),
        ],
    );
    assert!(
        planned.status.success(),
        "{}",
        String::from_utf8_lossy(&planned.stderr)
    );
    let plan: Value = serde_json::from_slice(&planned.stdout).unwrap();
    assert_eq!(plan["withdrawn_assertion_ids"], json!(["plan:system"]));
    assert_eq!(plan["released_observed_element_ids"], json!(["el:api"]));
    assert_eq!(
        plan["derived_correspondences"][0]["selected_primary_element_id"],
        Value::Null
    );
    let plan_path = root.path().join("withdrawal-plan.json");
    fs::write(&plan_path, serde_json::to_vec(&plan).unwrap()).unwrap();

    let applied = run(
        root.path(),
        &[
            "intent-withdrawal-apply",
            "--input",
            plan_path.to_str().unwrap(),
            "--repo",
            root.path().to_str().unwrap(),
        ],
    );
    assert!(
        applied.status.success(),
        "{}",
        String::from_utf8_lossy(&applied.stderr)
    );
    let applied: Value = serde_json::from_slice(&applied.stdout).unwrap();
    assert_eq!(applied["status"], "applied");
    assert_eq!(applied["receipt"]["outcome"], "applied");

    let retried = run(
        root.path(),
        &[
            "intent-withdrawal-apply",
            "--input",
            plan_path.to_str().unwrap(),
            "--repo",
            root.path().to_str().unwrap(),
        ],
    );
    assert!(retried.status.success());
    assert_eq!(
        serde_json::from_slice::<Value>(&retried.stdout).unwrap()["status"],
        "already_applied"
    );
    assert_eq!(
        fs::read_to_string(elements.join("elements.atomic-intent-withdrawal-receipts.jsonl"))
            .unwrap()
            .lines()
            .count(),
        1
    );
}
