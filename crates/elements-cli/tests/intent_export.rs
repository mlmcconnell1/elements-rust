use std::{
    collections::BTreeMap,
    fs,
    io::Write,
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

use serde_json::{Value, json};

fn run(root: &Path, arguments: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_elr"))
        .current_dir(root)
        .args(arguments)
        .output()
        .expect("run elr")
}

fn run_with_stdin(root: &Path, arguments: &[&str], input: &[u8]) -> std::process::Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_elr"))
        .current_dir(root)
        .args(arguments)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn elr");
    child.stdin.take().unwrap().write_all(input).unwrap();
    child.wait_with_output().unwrap()
}

fn write_json(path: &Path, value: &Value) {
    fs::write(path, serde_json::to_vec(value).unwrap()).unwrap();
}

fn intent(id: &str, revision: &str, name: &str) -> Value {
    json!({
        "schema_version": "elements.intent-element/8.0",
        "record_type": "intent_element",
        "intent_element_id": id,
        "revision_id": revision,
        "lifecycle": "working",
        "kind": "semantic/service",
        "name": name,
        "content": {"purpose": name},
        "recorded_at": "2026-09-01T00:00:00Z"
    })
}

fn tree_snapshot(root: &Path, relative: &Path, snapshot: &mut BTreeMap<PathBuf, Vec<u8>>) {
    let directory = root.join(relative);
    if !directory.exists() {
        return;
    }
    for entry in fs::read_dir(&directory).unwrap() {
        let entry = entry.unwrap();
        let path = relative.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            tree_snapshot(root, &path, snapshot);
        } else {
            snapshot.insert(path, fs::read(entry.path()).unwrap());
        }
    }
}

fn working_intent(root: &Path, records: &[Value]) {
    fs::create_dir_all(root.join(".elements")).unwrap();
    let bytes = records
        .iter()
        .map(|record| serde_json::to_string(record).unwrap())
        .collect::<Vec<_>>()
        .join("\n");
    fs::write(root.join(".elements/elements.working-intent.jsonl"), bytes).unwrap();
}

fn bundle(output: &std::process::Output) -> Value {
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).expect("intent export JSON")
}

fn authority_snapshot(root: &Path) -> BTreeMap<String, Vec<u8>> {
    [
        ".elements/elements.working-intent.jsonl",
        ".elements/elements.intent-pins.jsonl",
        ".elements/elements.intent-decisions.jsonl",
        ".elements/elements.changes.jsonl",
    ]
    .into_iter()
    .filter_map(|relative| {
        let path = root.join(relative);
        path.exists()
            .then(|| (relative.to_owned(), fs::read(path).unwrap()))
    })
    .collect()
}

fn snapshot_authority(root: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    let mut snapshot = BTreeMap::new();
    tree_snapshot(root, Path::new(".elements/snapshots"), &mut snapshot);
    snapshot
}

#[test]
fn complete_overlay_export_collects_every_page_and_preserves_authorities() {
    let root = tempfile::tempdir().unwrap();
    let records = (0..259)
        .map(|index| {
            intent(
                &format!("intent:item:{index:03}"),
                &format!("revision:item:{index:03}:1"),
                &format!("item {index}"),
            )
        })
        .collect::<Vec<_>>();
    working_intent(root.path(), &records);
    let before = authority_snapshot(root.path());

    let stdout_output = run(root.path(), &["intent", "export", "--repo", "."]);
    let stdout = bundle(&stdout_output);
    assert_eq!(stdout["schema_version"], "elements.intent-export/1.0");
    assert_eq!(stdout["complete"], true);
    assert_eq!(stdout["counts"]["total_elements"], 259);
    assert_eq!(stdout["counts"]["targets"], 259);
    let exported = stdout["elements"].as_array().unwrap();
    assert_eq!(exported.len(), 259);
    for (actual, expected) in exported.iter().zip(records.iter()) {
        assert_eq!(actual["intent_element_id"], expected["intent_element_id"]);
        assert_eq!(actual["revision_id"], expected["revision_id"]);
        assert_eq!(actual["content"], expected["content"]);
    }

    let destination = root.path().join("review.json");
    let written = run(
        root.path(),
        &["intent", "export", "--out", destination.to_str().unwrap()],
    );
    assert!(
        written.status.success(),
        "{}",
        String::from_utf8_lossy(&written.stderr)
    );
    assert_eq!(fs::read(&destination).unwrap(), stdout_output.stdout);
    let existing = run(
        root.path(),
        &["intent", "export", "--out", destination.to_str().unwrap()],
    );
    assert!(
        !existing.status.success(),
        "existing output must be refused"
    );
    assert_eq!(authority_snapshot(root.path()), before);
}

#[test]
fn selected_export_marks_explicit_parent_and_references_as_context() {
    let root = tempfile::tempdir().unwrap();
    let mut target = intent("intent:target", "revision:target:1", "target");
    target["parent_id"] = json!("intent:parent");
    target["content"]["intent_references"] = json!(["intent:reference", "intent:missing"]);
    let mut parent = intent("intent:parent", "revision:parent:1", "parent");
    parent["parent_id"] = json!("intent:target");
    let reference = intent("intent:reference", "revision:reference:1", "reference");
    let unrelated = intent("intent:unrelated", "revision:unrelated:1", "unrelated");
    working_intent(root.path(), &[target, parent, reference, unrelated]);

    let output = run(
        root.path(),
        &[
            "intent",
            "export",
            "--id",
            "intent:target",
            "--id",
            "intent:target",
        ],
    );
    let exported = bundle(&output);
    assert_eq!(exported["target_ids"], json!(["intent:target"]));
    assert_eq!(
        exported["context_ids"],
        json!(["intent:parent", "intent:reference"])
    );
    assert_eq!(exported["counts"]["targets"], 1);
    assert_eq!(exported["counts"]["context"], 2);
    assert_eq!(exported["complete"], false);
    assert_eq!(exported["elements"].as_array().unwrap().len(), 3);
    assert_eq!(
        exported["unresolved_references"].as_array().unwrap().len(),
        1
    );
    assert_eq!(
        exported["unresolved_references"][0]["reference_id"],
        "intent:missing"
    );
    let reversed = run(
        root.path(),
        &[
            "intent",
            "export",
            "--id",
            "intent:reference",
            "--id",
            "intent:target",
        ],
    );
    let ordered = run(
        root.path(),
        &[
            "intent",
            "export",
            "--id",
            "intent:target",
            "--id",
            "intent:reference",
        ],
    );
    assert_eq!(bundle(&ordered)["counts"]["targets"], 2);
    assert!(reversed.status.success());
    assert_eq!(ordered.stdout, reversed.stdout);

    let unknown = run(root.path(), &["intent", "export", "--id", "intent:absent"]);
    assert!(!unknown.status.success());
    assert!(String::from_utf8_lossy(&unknown.stderr).contains("intent:absent"));
}

#[test]
fn scoped_export_does_not_expand_references_outside_the_selected_view() {
    let root = tempfile::tempdir().unwrap();
    let mut target = intent("intent:scoped-target", "revision:scoped-target:1", "target");
    target["content"]["intent_references"] = json!(["intent:scoped-reference"]);
    let reference = intent(
        "intent:scoped-reference",
        "revision:scoped-reference:1",
        "reference",
    );
    working_intent(root.path(), &[target, reference]);
    let selector = root.path().join("scoped-selector.json");
    write_json(
        &selector,
        &json!({"scope": {"element_ids": ["intent:scoped-target"]}}),
    );

    let exported = bundle(&run(
        root.path(),
        &[
            "intent",
            "export",
            "--input",
            selector.to_str().unwrap(),
            "--id",
            "intent:scoped-target",
        ],
    ));
    assert_eq!(exported["target_ids"], json!(["intent:scoped-target"]));
    assert_eq!(exported["context_ids"], json!([]));
    assert_eq!(exported["elements"].as_array().unwrap().len(), 1);
    assert_eq!(exported["complete"], false);
    assert_eq!(
        exported["unresolved_references"][0]["reference_id"],
        "intent:scoped-reference"
    );
}

#[test]
fn selector_input_is_accepted_and_external_pages_are_rejected() {
    let root = tempfile::tempdir().unwrap();
    working_intent(
        root.path(),
        &[intent("intent:one", "revision:one:1", "one")],
    );
    let selector_path = root.path().join("selector.json");
    write_json(&selector_path, &json!({}));
    let from_file = bundle(&run(
        root.path(),
        &[
            "intent",
            "export",
            "--input",
            selector_path.to_str().unwrap(),
        ],
    ));
    assert_eq!(from_file["target_ids"], json!(["intent:one"]));

    write_json(&selector_path, &json!({"page": {"projection": "roots"}}));
    let paged = run(
        root.path(),
        &[
            "intent",
            "export",
            "--input",
            selector_path.to_str().unwrap(),
        ],
    );
    assert!(
        !paged.status.success(),
        "export owns pagination across the selected view"
    );
}

#[test]
fn selected_snapshot_and_stdin_selector_export_without_mutating_selection() {
    let root = tempfile::tempdir().unwrap();
    let mut retained = intent("intent:snapshot", "revision:snapshot:1", "snapshot");
    retained["x-review-evidence"] = json!({"source": "fixture"});
    let tombstoned = json!({
        "schema_version": "elements.intent-element/8.0",
        "record_type": "intent_element",
        "intent_element_id": "intent:gone",
        "revision_id": "revision:gone:2",
        "lifecycle": "retired",
        "kind": "semantic/service",
        "name": "gone",
        "content": null,
        "tombstone": true,
        "recorded_at": "2026-09-02T00:00:00Z",
        "x-retirement-evidence": {"reason": "fixture"}
    });
    let source = root.path().join("intent-source.jsonl");
    fs::write(
        &source,
        [retained, tombstoned]
            .iter()
            .map(serde_json::to_string)
            .collect::<Result<Vec<_>, _>>()
            .unwrap()
            .join("\n"),
    )
    .unwrap();
    let migration_output = run(
        root.path(),
        &[
            "snapshot",
            "migrate",
            "--format",
            "v8-intent",
            "--project-id",
            "project:test",
            "--source",
            source.to_str().unwrap(),
            "--apply",
        ],
    );
    assert!(
        migration_output.status.success(),
        "{}",
        String::from_utf8_lossy(&migration_output.stderr)
    );
    let migration: Value = serde_json::from_slice(&migration_output.stdout).unwrap();
    assert!(migration["evidence"]["target_snapshot_id"].is_string());
    assert!(migration["evidence"]["target_root_witness"].is_string());
    let before = snapshot_authority(root.path());
    let selector = json!({
        "snapshot": {
            "snapshot_id": migration["evidence"]["target_snapshot_id"],
            "root_witness": migration["evidence"]["target_root_witness"]
        }
    });
    let output = run_with_stdin(
        root.path(),
        &["intent", "export", "--stdin"],
        &serde_json::to_vec(&selector).unwrap(),
    );
    let exported = bundle(&output);
    assert_eq!(exported["project_id"], "project:test");
    assert_eq!(
        exported["selector"]["snapshot"]["snapshot_id"],
        migration["evidence"]["target_snapshot_id"]
    );
    assert_eq!(exported["target_ids"], json!(["intent:snapshot"]));
    assert_eq!(exported["selector"]["page"], Value::Null);
    assert_eq!(
        exported["elements"][0]["revision_id"],
        "revision:snapshot:1"
    );
    assert_eq!(
        exported["elements"][0]["x-review-evidence"],
        json!({"source": "fixture"})
    );
    assert_eq!(snapshot_authority(root.path()), before);
}
