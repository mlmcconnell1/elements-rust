use std::{fs, process::Command};

use serde_json::json;
use tempfile::tempdir;

fn run(root: &std::path::Path, args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_elr"))
        .current_dir(root)
        .args(args)
        .output()
        .expect("run elr")
}

fn source() -> Vec<u8> {
    (0..3)
        .map(|index| {
            serde_json::to_vec(&json!({
                "schema_version": "elements.intent-element/8.0",
                "record_type": "intent_element",
                "intent_element_id": format!("intent:bulk:{index}"),
                "revision_id": format!("revision:bulk:{index}"),
                "lifecycle": "working",
                "kind": "kind:file",
                "name": format!("bulk-{index}"),
                "content": {"desired": true}
            }))
            .expect("encode source")
        })
        .flat_map(|line| line.into_iter().chain(std::iter::once(b'\n')))
        .collect()
}

#[test]
fn bulk_upload_then_bulk_migration_plan_and_apply() {
    let root = tempdir().expect("temporary repository");
    fs::create_dir_all(root.path().join(".elements")).expect("elements directory");
    fs::write(root.path().join("source.jsonl"), source()).expect("source");
    let upload = run(
        root.path(),
        &[
            "snapshot",
            "bulk-upload",
            "--source",
            "source.jsonl",
            "--store",
            ".elements/snapshots",
            "--upload-id",
            "upload:cli-test",
            "--artifact-id",
            "artifact:cli-test",
            "--scope-id",
            "scope:cli-test",
            "--manifest-id",
            "manifest:cli-test",
            "--max-artifact-bytes",
            "1048576",
            "--max-chunk-bytes",
            "1024",
            "--max-line-bytes",
            "4096",
            "--max-chunks",
            "32",
        ],
    );
    assert!(
        upload.status.success(),
        "upload stderr: {:?}",
        upload.stderr
    );
    let handle_path = root.path().join("handle.json");
    fs::write(&handle_path, &upload.stdout).expect("handle");
    let handle: serde_json::Value = serde_json::from_slice(&upload.stdout).expect("handle JSON");
    assert_eq!(handle["record_type"], "bulk_artifact_handle");
    assert_eq!(handle["line_count"], 3);

    let plan = run(
        root.path(),
        &[
            "snapshot",
            "migrate",
            "--bulk-handle",
            "handle.json",
            "--format",
            "v8-intent",
            "--project-id",
            "project:cli-test",
            "--store",
            ".elements/snapshots",
        ],
    );
    assert!(plan.status.success(), "plan stderr: {:?}", plan.stderr);
    let plan_value: serde_json::Value = serde_json::from_slice(&plan.stdout).expect("plan JSON");
    assert_eq!(plan_value["migrated_item_count"], 3);

    let applied = run(
        root.path(),
        &[
            "snapshot",
            "migrate",
            "--bulk-handle",
            "handle.json",
            "--format",
            "v8-intent",
            "--project-id",
            "project:cli-test",
            "--store",
            ".elements/snapshots",
            "--apply",
        ],
    );
    assert!(
        applied.status.success(),
        "apply stderr: {:?}",
        applied.stderr
    );
    let exported = run(
        root.path(),
        &[
            "snapshot",
            "export",
            "--format",
            "v8-intent",
            "--store",
            ".elements/snapshots",
        ],
    );
    assert!(
        exported.status.success(),
        "export stderr: {:?}",
        exported.stderr
    );
    assert_eq!(String::from_utf8_lossy(&exported.stdout).lines().count(), 3);
}

#[test]
fn bulk_upload_rejects_malformed_and_oversized_lines_before_finalizing() {
    let root = tempdir().expect("temporary repository");
    fs::create_dir_all(root.path().join(".elements")).expect("elements directory");
    let malformed = root.path().join("malformed.jsonl");
    fs::write(&malformed, b"not-json\n").expect("malformed source");
    let output = run(
        root.path(),
        &[
            "snapshot",
            "bulk-upload",
            "--source",
            "malformed.jsonl",
            "--upload-id",
            "upload:malformed",
            "--artifact-id",
            "artifact:malformed",
            "--scope-id",
            "scope:malformed",
            "--manifest-id",
            "manifest:malformed",
        ],
    );
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());

    fs::write(root.path().join("oversized.jsonl"), source()).expect("oversized source");
    let output = run(
        root.path(),
        &[
            "snapshot",
            "bulk-upload",
            "--source",
            "oversized.jsonl",
            "--upload-id",
            "upload:oversized",
            "--artifact-id",
            "artifact:oversized",
            "--scope-id",
            "scope:oversized",
            "--manifest-id",
            "manifest:oversized",
            "--max-line-bytes",
            "16",
        ],
    );
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    assert!(String::from_utf8_lossy(&output.stderr).contains("line quota exceeded"));
}

#[test]
fn bulk_upload_exact_finalized_retry_is_idempotent_but_divergent_retry_conflicts() {
    let root = tempdir().expect("temporary repository");
    fs::create_dir_all(root.path().join(".elements")).expect("elements directory");
    fs::write(root.path().join("source.jsonl"), source()).expect("source");
    let args = [
        "snapshot",
        "bulk-upload",
        "--source",
        "source.jsonl",
        "--store",
        ".elements/snapshots",
        "--upload-id",
        "upload:cli-retry",
        "--artifact-id",
        "artifact:cli-retry",
        "--scope-id",
        "scope:cli-retry",
        "--manifest-id",
        "manifest:cli-retry",
    ];
    let first = run(root.path(), &args);
    assert!(first.status.success(), "first stderr: {:?}", first.stderr);
    let second = run(root.path(), &args);
    assert!(second.status.success(), "retry stderr: {:?}", second.stderr);
    assert_eq!(second.stdout, first.stdout);

    let mut divergent = source();
    let position = divergent
        .windows(b"bulk-1".len())
        .position(|window| window == b"bulk-1")
        .expect("source identity");
    divergent[position + b"bulk-".len()] = b'9';
    fs::write(root.path().join("source.jsonl"), divergent).expect("divergent source");
    let third = run(root.path(), &args);
    assert!(!third.status.success());
    assert!(String::from_utf8_lossy(&third.stderr).contains("replay"));
}
