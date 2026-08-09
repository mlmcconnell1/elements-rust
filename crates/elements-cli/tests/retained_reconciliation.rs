use std::{
    collections::BTreeMap,
    ffi::OsStr,
    fs,
    path::{Path, PathBuf},
    process::{Command, Output},
};

fn fixture() -> tempfile::TempDir {
    let root = tempfile::tempdir().unwrap();
    fs::create_dir_all(root.path().join(".elements")).unwrap();
    fs::create_dir(root.path().join("nested")).unwrap();
    fs::write(
        root.path().join(".elements/elements.v6.jsonl"),
        include_bytes!("../../../testdata/specification-v6/wire-contracts.jsonl"),
    )
    .unwrap();
    fs::write(
        root.path().join(".elements/elements.changes.jsonl"),
        include_bytes!("../../../testdata/specification-v6/change-anchors.jsonl"),
    )
    .unwrap();
    fs::write(
        root.path().join(".elements/elements.project.json"),
        br#"{"schema_version":"elements.project/1.0","provider":"elements","project_id":"project:test"}"#,
    )
    .unwrap();
    root
}

fn run<I, S>(working_directory: &Path, arguments: I) -> Output
where
    I: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    Command::new(env!("CARGO_BIN_EXE_elements-rust"))
        .current_dir(working_directory)
        .args(arguments)
        .output()
        .unwrap()
}

fn json(output: &Output) -> serde_json::Value {
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).unwrap()
}

fn checkpoint_path(root: &Path) -> PathBuf {
    root.join(".elements/elements.reconciliation-checkpoints.jsonl")
}

fn snapshot_elements(root: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    fs::read_dir(root.join(".elements"))
        .unwrap()
        .map(|entry| {
            let path = entry.unwrap().path();
            (
                path.strip_prefix(root).unwrap().to_path_buf(),
                fs::read(path).unwrap(),
            )
        })
        .collect()
}

#[test]
#[allow(clippy::too_many_lines)] // One conventional current-authority retention lifecycle.
fn conventional_nested_retain_is_explicit_complete_and_idempotent() {
    let root = fixture();
    let nested = root.path().join("nested");
    let before = snapshot_elements(root.path());

    json(&run(&nested, ["reconcile"]));
    assert_eq!(snapshot_elements(root.path()), before);
    assert!(!checkpoint_path(root.path()).exists());

    let temporary = tempfile::tempdir().unwrap();
    let ephemeral = temporary.path().join("evidence.json");
    let bundled = json(&run(
        &nested,
        ["reconcile", "--bundle", ephemeral.to_str().unwrap()],
    ));
    assert_eq!(bundled["bundle"]["retention"], "ephemeral");
    assert!(ephemeral.is_file());
    assert_eq!(snapshot_elements(root.path()), before);
    assert!(!checkpoint_path(root.path()).exists());

    let bundle_value: serde_json::Value =
        serde_json::from_slice(&fs::read(&ephemeral).unwrap()).unwrap();
    let fixed_request = temporary.path().join("fixed-reconcile-request.json");
    fs::write(
        &fixed_request,
        serde_json::to_vec(&serde_json::json!({
            "schema_version": "elements.workflow/2.0",
            "role": "implementer",
            "detail": "expert",
            "page": {
                "limit": 32,
                "max_bytes": 262_144,
                "max_tokens": 65_536
            },
            "operation": "reconcile",
            "applicability": bundle_value["request"]["applicability"],
            "snapshot": bundle_value["request"]["snapshot"],
            "producer_version": bundle_value["request"]["producer_version"],
            "evaluated_at": bundle_value["request"]["evaluated_at"]
        }))
        .unwrap(),
    )
    .unwrap();
    let retained = json(&run(
        &nested,
        [
            "reconcile",
            "--retain",
            "--input",
            fixed_request.to_str().unwrap(),
        ],
    ));
    assert_eq!(
        retained["schema_version"],
        "elements.retained_reconciliation_checkpoint_receipt/1.0"
    );
    assert_eq!(retained["operation"], "reconcile_retain");
    assert_eq!(retained["authority"], "retained_checkpoint_revision");
    assert_eq!(retained["status"], "retained");
    assert_eq!(retained["project_id"], "project:test");
    assert_eq!(retained["checkpoint_revision"], 1);
    for field in [
        "history_id",
        "checkpoint_revision_id",
        "checkpoint_content_witness",
        "run_id",
        "run_content_witness",
        "batch_id",
        "source_content_witness_before",
        "source_content_witness_after",
        "canonical_storage_witness",
        "canonical_path",
    ] {
        assert!(retained[field].is_string(), "missing {field}: {retained}");
    }
    let mappings = retained["reconciliation_mappings"].as_array().unwrap();
    assert!(!mappings.is_empty());
    for mapping in mappings {
        for field in [
            "ephemeral_reconciliation_id",
            "ephemeral_revision_id",
            "ephemeral_content_witness",
            "retained_reconciliation_id",
            "retained_revision_id",
            "retained_content_witness",
        ] {
            assert!(mapping[field].is_string(), "missing {field}: {mapping}");
        }
    }
    let canonical = fs::read(checkpoint_path(root.path())).unwrap();
    let retry = json(&run(
        &nested,
        [
            "reconcile",
            "--retain",
            "--input",
            fixed_request.to_str().unwrap(),
        ],
    ));
    assert_eq!(retry["status"], "already_retained");
    assert_eq!(
        retry["checkpoint_revision_id"],
        retained["checkpoint_revision_id"]
    );
    assert_eq!(fs::read(checkpoint_path(root.path())).unwrap(), canonical);

    let explicit = fixture();
    let explicit_output = json(&run(
        explicit.path(),
        [
            "reconcile",
            "--retain",
            "--repo",
            ".",
            "--v6-records",
            ".elements/elements.v6.jsonl",
            "--change-ledger",
            ".elements/elements.changes.jsonl",
        ],
    ));
    assert_eq!(explicit_output["status"], "retained");

    let help = run(root.path(), ["reconcile", "--help"]);
    assert!(help.status.success());
    let help = String::from_utf8_lossy(&help.stdout);
    assert!(help.contains("--retain"));
    assert!(help.contains("canonical retained reconciliation checkpoint"));
}

#[test]
#[allow(clippy::too_many_lines)] // One exact bundle promotion and recovery lifecycle.
fn explicit_bundle_promotion_recovery_and_typed_failures_are_unambiguous() {
    let source = fixture();
    let temporary = tempfile::tempdir().unwrap();
    let bundle_path = temporary.path().join("offline.bundle.json");
    json(&run(
        source.path(),
        ["reconcile", "--bundle", bundle_path.to_str().unwrap()],
    ));

    let target = fixture();
    let retained = json(&run(
        target.path(),
        [
            "reconcile",
            "--retain",
            "--from",
            bundle_path.to_str().unwrap(),
            "--repo",
            ".",
        ],
    ));
    assert_eq!(retained["status"], "retained");
    let canonical_path = checkpoint_path(target.path());
    let canonical = fs::read(&canonical_path).unwrap();
    let pending_path = target
        .path()
        .join(".elements/elements.reconciliation-checkpoints.pending.jsonl");
    fs::rename(&canonical_path, &pending_path).unwrap();
    let recovered = json(&run(
        target.path(),
        [
            "reconcile",
            "--retain",
            "--from",
            bundle_path.to_str().unwrap(),
            "--repo",
            ".",
        ],
    ));
    assert_eq!(recovered["status"], "recovered");
    assert_eq!(
        recovered["checkpoint_revision_id"],
        retained["checkpoint_revision_id"]
    );
    assert_eq!(fs::read(&canonical_path).unwrap(), canonical);

    let mut collision = canonical.clone();
    collision.extend_from_slice(&canonical);
    fs::write(&canonical_path, &collision).unwrap();
    let collision_output = run(
        target.path(),
        [
            "reconcile",
            "--retain",
            "--from",
            bundle_path.to_str().unwrap(),
            "--repo",
            ".",
        ],
    );
    assert!(!collision_output.status.success());
    let collision_error: serde_json::Value =
        serde_json::from_slice(&collision_output.stderr).unwrap();
    assert!(matches!(
        collision_error["error"]["kind"].as_str(),
        Some("invalid_input" | "conflict")
    ));
    assert_eq!(fs::read(&canonical_path).unwrap(), collision);

    let stale_target = fixture();
    let stale = run(
        stale_target.path(),
        [
            "reconcile",
            "--retain",
            "--from",
            bundle_path.to_str().unwrap(),
            "--expected-checkpoint-source-witness",
            "sha256:ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
        ],
    );
    assert!(!stale.status.success());
    let stale_error: serde_json::Value = serde_json::from_slice(&stale.stderr).unwrap();
    assert_eq!(stale_error["error"]["kind"], "stale_state");
    assert!(!checkpoint_path(stale_target.path()).exists());

    for conflicting in [
        vec!["reconcile", "--retain", "--explainable"],
        vec!["reconcile", "--retain", "--bundle", "new.bundle.json"],
        vec![
            "reconcile",
            "--retain",
            "--from",
            bundle_path.to_str().unwrap(),
            "--v6-records",
            ".elements/elements.v6.jsonl",
        ],
    ] {
        let output = run(source.path(), conflicting);
        assert!(!output.status.success());
        assert!(
            String::from_utf8_lossy(&output.stderr).contains("cannot be used with"),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    let altered = temporary.path().join("altered.bundle.json");
    let mut bytes = fs::read(&bundle_path).unwrap();
    let index = bytes.iter().position(|byte| *byte == b'{').unwrap();
    bytes[index] = b'[';
    fs::write(&altered, bytes).unwrap();
    let altered_output = run(
        source.path(),
        ["reconcile", "--retain", "--from", altered.to_str().unwrap()],
    );
    assert!(!altered_output.status.success());
    let altered_error: serde_json::Value = serde_json::from_slice(&altered_output.stderr).unwrap();
    assert_eq!(altered_error["error"]["kind"], "invalid_input");
}

#[test]
#[allow(clippy::too_many_lines)] // One list-to-explain cross-authority product lifecycle.
fn checkpoint_discovery_and_explain_keep_retained_and_bundle_authorities_isolated() {
    let root = fixture();
    let empty = json(&run(root.path(), ["checkpoint", "list", "--limit", "8"]));
    assert_eq!(empty["page"]["total"], 0);
    assert_eq!(empty["items"], serde_json::json!([]));

    let temporary = tempfile::tempdir().unwrap();
    let bundle_path = temporary.path().join("before-retention.bundle.json");
    json(&run(
        root.path(),
        ["reconcile", "--bundle", bundle_path.to_str().unwrap()],
    ));
    let bundle_value: serde_json::Value =
        serde_json::from_slice(&fs::read(&bundle_path).unwrap()).unwrap();
    let initially_explained_ephemeral_revision_id =
        bundle_value["reconciliations"][0]["revision_id"]
            .as_str()
            .unwrap()
            .to_owned();
    let before_promotion = json(&run(
        root.path(),
        [
            "explain",
            initially_explained_ephemeral_revision_id.as_str(),
            "--from",
            bundle_path.to_str().unwrap(),
            "--detail",
            "expert",
        ],
    ));
    assert_eq!(before_promotion["bundle"]["retention"], "ephemeral");
    json(&run(
        root.path(),
        [
            "reconcile",
            "--retain",
            "--from",
            bundle_path.to_str().unwrap(),
        ],
    ));

    let summaries = json(&run(root.path(), ["checkpoint", "list", "--limit", "8"]));
    assert_eq!(summaries["authority"], "retained_checkpoint_revision");
    assert_eq!(summaries["freshness"], "recorded_exact");
    assert_eq!(summaries["view"], "checkpoint_summaries");
    assert_eq!(summaries["page"]["total"], 1);
    assert_eq!(
        summaries["items"][0]["value"]["counts_scope"],
        "complete_run"
    );
    assert!(summaries["items"][0]["value"]["batch_id"].is_string());

    let first_records = json(&run(
        root.path(),
        [
            "checkpoint",
            "list",
            "--records",
            "--limit",
            "1",
            "--byte-budget",
            "262144",
            "--token-budget",
            "65536",
        ],
    ));
    assert_eq!(first_records["view"], "reconciliation_records");
    assert_eq!(first_records["page"]["returned"], 1);
    let row = &first_records["items"][0]["value"];
    let retained_revision_id = row["retained_revision_id"].as_str().unwrap().to_owned();
    let ephemeral_revision_id = row["ephemeral_revision_id"].as_str().unwrap().to_owned();
    assert_ne!(retained_revision_id, ephemeral_revision_id);
    assert_eq!(
        row["ephemeral_content_witness"],
        row["evidence_record"]["content_witness"]
    );
    let stale_continuation = first_records["page"]["continuation"]
        .as_str()
        .unwrap()
        .to_owned();

    let second_request = temporary.path().join("second-reconcile-request.json");
    fs::write(
        &second_request,
        serde_json::to_vec(&serde_json::json!({
            "schema_version": "elements.workflow/2.0",
            "role": "implementer",
            "detail": "expert",
            "page": {
                "limit": 32,
                "max_bytes": 262_144,
                "max_tokens": 65_536
            },
            "operation": "reconcile",
            "applicability": bundle_value["request"]["applicability"],
            "snapshot": bundle_value["request"]["snapshot"],
            "producer_version": bundle_value["request"]["producer_version"],
            "evaluated_at": "9999-12-31T23:59:59Z"
        }))
        .unwrap(),
    )
    .unwrap();
    let second_receipt = json(&run(
        root.path(),
        [
            "reconcile",
            "--retain",
            "--input",
            second_request.to_str().unwrap(),
        ],
    ));
    assert_eq!(second_receipt["checkpoint_revision"], 2);
    assert_eq!(
        second_receipt["history_id"],
        summaries["items"][0]["value"]["history_id"]
    );

    let stale = run(
        root.path(),
        [
            "checkpoint",
            "list",
            "--records",
            "--limit",
            "1",
            "--continuation",
            stale_continuation.as_str(),
        ],
    );
    assert!(!stale.status.success());
    let error: serde_json::Value = serde_json::from_slice(&stale.stderr).unwrap();
    assert_eq!(error["error"]["kind"], "stale_state");

    let repeated = json(&run(root.path(), ["checkpoint", "list", "--limit", "8"]));
    assert_eq!(repeated["page"]["total"], 2);
    assert_eq!(
        repeated["items"][0]["value"]["history_id"],
        repeated["items"][1]["value"]["history_id"]
    );
    assert_ne!(
        repeated["items"][0]["value"]["run_id"],
        repeated["items"][1]["value"]["run_id"]
    );
    assert_eq!(repeated["items"][0]["value"]["checkpoint_revision"], 1);
    assert_eq!(repeated["items"][1]["value"]["checkpoint_revision"], 2);

    let fresh_records = json(&run(
        root.path(),
        ["checkpoint", "list", "--records", "--limit", "1"],
    ));
    let continuation = fresh_records["page"]["continuation"].as_str().unwrap();
    let second_page = json(&run(
        root.path(),
        [
            "checkpoint",
            "list",
            "--records",
            "--limit",
            "1",
            "--continuation",
            continuation,
        ],
    ));
    assert_eq!(second_page["page"]["offset"], 1);
    assert_ne!(
        second_page["items"][0]["value"]["retained_revision_id"],
        retained_revision_id
    );

    let first_summary = &repeated["items"][0]["value"];
    let first_row = &fresh_records["items"][0]["value"];
    let applicability = serde_json::to_string(&first_summary["applicability"]).unwrap();
    let aspect = first_row["evidence_record"]["aspect"]
        .as_str()
        .unwrap()
        .replace('_', "-");
    let selected_state = first_row["evidence_record"]["state"]
        .as_str()
        .unwrap()
        .replace('_', "-");
    let filtered = json(&run(
        root.path(),
        [
            "checkpoint",
            "list",
            "--records",
            "--checkpoint-revision-id",
            first_row["checkpoint_revision_id"].as_str().unwrap(),
            "--history-id",
            first_row["history_id"].as_str().unwrap(),
            "--run-id",
            first_row["run_id"].as_str().unwrap(),
            "--reconciliation-revision-id",
            first_row["retained_revision_id"].as_str().unwrap(),
            "--ephemeral-reconciliation-revision-id",
            first_row["ephemeral_revision_id"].as_str().unwrap(),
            "--planned-assertion-revision-id",
            first_row["evidence_record"]["planned_assertion_revision_id"]
                .as_str()
                .unwrap(),
            "--aspects",
            aspect.as_str(),
            "--states",
            selected_state.as_str(),
            "--applicability",
            applicability.as_str(),
            "--project-id",
            first_row["project_id"].as_str().unwrap(),
            "--evaluated-from",
            first_row["evaluated_at"].as_str().unwrap(),
            "--evaluated-through",
            first_row["evaluated_at"].as_str().unwrap(),
        ],
    ));
    assert_eq!(filtered["page"]["total"], 1);
    assert_eq!(
        filtered["items"][0]["value"]["retained_revision_id"],
        retained_revision_id
    );

    let retained_explanation = json(&run(
        root.path(),
        [
            "explain",
            retained_revision_id.as_str(),
            "--detail",
            "expert",
        ],
    ));
    assert_eq!(
        retained_explanation["authority"],
        "retained_checkpoint_revision"
    );
    assert_eq!(
        retained_explanation["selected"]["retained_revision_id"],
        retained_revision_id
    );
    assert_eq!(
        retained_explanation["selected"]["ephemeral_revision_id"],
        ephemeral_revision_id
    );
    assert!(retained_explanation["checkpoint_source_witness"].is_string());

    let ephemeral_default = run(root.path(), ["explain", ephemeral_revision_id.as_str()]);
    assert!(!ephemeral_default.status.success());
    let ephemeral_default_error: serde_json::Value =
        serde_json::from_slice(&ephemeral_default.stderr).unwrap();
    assert_eq!(ephemeral_default_error["error"]["kind"], "not_found");

    let bundle_explanation = json(&run(
        root.path(),
        [
            "explain",
            ephemeral_revision_id.as_str(),
            "--from",
            bundle_path.to_str().unwrap(),
            "--detail",
            "expert",
        ],
    ));
    assert_eq!(bundle_explanation["bundle"]["retention"], "ephemeral");
    assert!(bundle_explanation.get("selected").is_none());
    let retained_from_bundle = run(
        root.path(),
        [
            "explain",
            retained_revision_id.as_str(),
            "--from",
            bundle_path.to_str().unwrap(),
        ],
    );
    assert!(!retained_from_bundle.status.success());

    fs::write(
        root.path().join(".elements/elements.v6.jsonl"),
        b"{\"current\":\"authored-architecture-changed\"}\n",
    )
    .unwrap();
    fs::write(
        root.path().join(".elements/elements.observations.jsonl"),
        b"{\"current\":\"observation-projection-changed\"}\n",
    )
    .unwrap();
    fs::write(
        root.path().join(".elements/elements.changes.jsonl"),
        b"{\"current\":\"change-authority-changed\"}\n",
    )
    .unwrap();
    fs::write(
        root.path().join(".elements/elements.scaffold.jsonl"),
        b"{\"current\":\"structural-snapshot-changed\"}\n",
    )
    .unwrap();
    fs::write(
        root.path().join(".elements/elements.project.json"),
        b"{\"current\":\"project-metadata-changed\"}\n",
    )
    .unwrap();
    fs::write(root.path().join("working-tree-changed"), b"changed").unwrap();
    let after_current_changes = json(&run(
        root.path(),
        [
            "explain",
            retained_revision_id.as_str(),
            "--detail",
            "expert",
        ],
    ));
    assert_eq!(after_current_changes, retained_explanation);

    let conflicting_current_authority = run(
        root.path(),
        [
            "explain",
            retained_revision_id.as_str(),
            "--v6-records",
            ".elements/elements.v6.jsonl",
        ],
    );
    assert!(!conflicting_current_authority.status.success());
    let conflict: serde_json::Value =
        serde_json::from_slice(&conflicting_current_authority.stderr).unwrap();
    assert_eq!(conflict["error"]["kind"], "invalid_input");
}
