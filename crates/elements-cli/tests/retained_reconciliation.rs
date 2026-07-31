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

    let retained = json(&run(&nested, ["reconcile", "--retain"]));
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
    let retry = json(&run(&nested, ["reconcile", "--retain"]));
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
