use std::{fs, path::Path, process::Command};

use serde_json::{Value, json};

fn write_json(path: &Path, value: &Value) {
    fs::write(path, serde_json::to_vec(value).unwrap()).unwrap();
}

fn run(root: &Path, arguments: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_elements-rust"))
        .current_dir(root)
        .args(arguments)
        .output()
        .unwrap()
}

#[test]
#[allow(clippy::too_many_lines)]
fn correspondence_can_be_planned_and_applied_through_the_cli() {
    let root = tempfile::tempdir().unwrap();
    let elements = root.path().join(".elements");
    fs::create_dir_all(&elements).unwrap();
    fs::write(
        elements.join("elements.v6.jsonl"),
        include_bytes!("../../../testdata/specification-v6/wire-contracts.jsonl"),
    )
    .unwrap();

    let request_path = root.path().join("addition-request.json");
    let request = json!({
        "schema_version": "elements.atomic_intent_addition/1.0",
        "proposals": [{
            "assertion_id": "plan:new-system",
            "revision_id": "assertion-revision:new-system:1",
            "recorded_at": "2026-08-05T06:00:00Z",
            "project_id": "project:test",
            "applicability": {
                "project_id": "project:test",
                "semantic_plane": "semantic",
                "scope_element_ids": ["el:api"]
            },
            "provenance": {"kind": "declared", "actor": "user:architect"},
            "rationale": "Require the new system package to be realized",
            "target": {
                "kind": "node",
                "name": "New system",
                "element_kind": "semantic/package",
                "direct_realization": "required"
            },
            "realization_work_refs": []
        }],
        "correspondences": []
    });
    write_json(&request_path, &request);

    let first_plan = run(
        root.path(),
        &[
            "intent-addition-plan",
            "--input",
            request_path.to_str().unwrap(),
            "--repo",
            root.path().to_str().unwrap(),
        ],
    );
    assert!(
        first_plan.status.success(),
        "{}",
        String::from_utf8_lossy(&first_plan.stderr)
    );
    let first_plan: Value = serde_json::from_slice(&first_plan.stdout).unwrap();
    assert_eq!(
        first_plan["unmatched_required_assertion_ids"],
        json!(["plan:new-system"])
    );
    let assertion = &first_plan["requested_assertions"][0];

    let mut with_correspondence = request;
    with_correspondence["correspondences"] = json!([{
        "record": {
            "schema_version": "elements.correspondence/2.0",
            "record_type": "correspondence_revision",
            "correspondence_id": "correspondence:new-system",
            "revision_id": "correspondence-revision:new-system:1",
            "revision": 1,
            "content_witness": "sha256:0000000000000000000000000000000000000000000000000000000000000000",
            "planned_assertion_id": "plan:new-system",
            "planned_assertion_revision_id": assertion["id"].clone(),
            "planned_assertion_witness": assertion["content_witness"].clone(),
            "semantic_plane": "semantic",
            "mechanism": "declared",
            "mechanism_evidence": "review:new-system-correspondence",
            "candidates": [{
                "observed_element_id": "el:api",
                "observed_state_witness": "sha256:4115ba73f4be54d5bab9c2fbdd137988982b738af19c03be530e96f38a8f67a9",
                "disposition": "compatible",
                "confidence": 1.0,
                "rationale": "Reviewed correspondence"
            }],
            "selected_primary_element_id": "el:api",
            "ambiguous": false,
            "confidence": 1.0,
            "analyzer_versions": ["analyzer:rust/1.0"],
            "input_witnesses": [
                assertion["content_witness"].clone(),
                "sha256:4115ba73f4be54d5bab9c2fbdd137988982b738af19c03be530e96f38a8f67a9"
            ],
            "snapshot": {
                "snapshot_id": "snapshot:test",
                "content_witness": "sha256:1111111111111111111111111111111111111111111111111111111111111111",
                "observed_at": "2026-07-27T12:05:00Z",
                "provider_id": "elements",
                "input_witnesses": ["sha256:2222222222222222222222222222222222222222222222222222222222222222"]
            },
            "applicability": {
                "project_id": "project:test",
                "semantic_plane": "semantic",
                "scope_element_ids": ["el:api"]
            },
            "provenance": {"kind": "declared", "actor": "user:architect"},
            "recorded_at": "2026-08-05T06:00:00Z"
        }
    }]);

    let mut stale_evidence = with_correspondence.clone();
    stale_evidence["correspondences"][0]["record"]["candidates"][0]["observed_state_witness"] =
        json!("sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
    write_json(&request_path, &stale_evidence);
    let rejected_stale = run(
        root.path(),
        &[
            "intent-addition-plan",
            "--input",
            request_path.to_str().unwrap(),
            "--repo",
            root.path().to_str().unwrap(),
        ],
    );
    assert!(!rejected_stale.status.success());
    assert_eq!(
        fs::read(elements.join("elements.v6.jsonl")).unwrap(),
        include_bytes!("../../../testdata/specification-v6/wire-contracts.jsonl")
    );

    let mut forbidden_unasserted = with_correspondence.clone();
    forbidden_unasserted["proposals"][0]["target"]["direct_realization"] = json!("unasserted");
    write_json(&request_path, &forbidden_unasserted);
    let rejected_policy = run(
        root.path(),
        &[
            "intent-addition-plan",
            "--input",
            request_path.to_str().unwrap(),
            "--repo",
            root.path().to_str().unwrap(),
        ],
    );
    assert!(!rejected_policy.status.success());

    write_json(&request_path, &with_correspondence);

    let plan = run(
        root.path(),
        &[
            "intent-addition-plan",
            "--input",
            request_path.to_str().unwrap(),
            "--repo",
            root.path().to_str().unwrap(),
        ],
    );
    assert!(
        plan.status.success(),
        "{}",
        String::from_utf8_lossy(&plan.stderr)
    );
    let plan_value: Value = serde_json::from_slice(&plan.stdout).unwrap();
    assert_eq!(
        plan_value["derived_correspondences"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert_eq!(plan_value["unmatched_required_assertion_ids"], json!([]));

    let plan_path = root.path().join("addition-plan.json");
    write_json(&plan_path, &plan_value);
    let applied = run(
        root.path(),
        &[
            "intent-addition-apply",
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

    let retry = run(
        root.path(),
        &[
            "intent-addition-apply",
            "--input",
            plan_path.to_str().unwrap(),
            "--repo",
            root.path().to_str().unwrap(),
        ],
    );
    assert!(
        retry.status.success(),
        "{}",
        String::from_utf8_lossy(&retry.stderr)
    );
    let retry: Value = serde_json::from_slice(&retry.stdout).unwrap();
    assert_eq!(retry["status"], "already_applied");
    assert_eq!(
        fs::read_to_string(elements.join("elements.atomic-intent-addition-receipts.jsonl"))
            .unwrap()
            .lines()
            .count(),
        1
    );
}
