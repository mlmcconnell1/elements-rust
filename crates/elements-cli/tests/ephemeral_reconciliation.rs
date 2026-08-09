use std::{
    collections::BTreeMap,
    ffi::OsStr,
    fs,
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
};

fn fixture() -> tempfile::TempDir {
    let root = tempfile::tempdir().expect("temporary repository");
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

fn command(working_directory: &Path, temporary_directory: &Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_elements-rust"));
    command
        .current_dir(working_directory)
        .env("TMPDIR", temporary_directory);
    command
}

fn run<I, S>(working_directory: &Path, temporary_directory: &Path, arguments: I) -> Output
where
    I: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    command(working_directory, temporary_directory)
        .args(arguments)
        .output()
        .expect("run elements-rust")
}

fn tree_snapshot(root: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    fn visit(root: &Path, current: &Path, snapshot: &mut BTreeMap<PathBuf, Vec<u8>>) {
        let mut entries = fs::read_dir(current)
            .unwrap()
            .map(|entry| entry.unwrap())
            .collect::<Vec<_>>();
        entries.sort_by_key(fs::DirEntry::file_name);
        for entry in entries {
            let path = entry.path();
            let relative = path.strip_prefix(root).unwrap().to_path_buf();
            let metadata = fs::symlink_metadata(&path).unwrap();
            if metadata.is_dir() {
                snapshot.insert(relative.clone(), b"<directory>".to_vec());
                visit(root, &path, snapshot);
            } else {
                snapshot.insert(relative, fs::read(&path).unwrap());
            }
        }
    }

    let mut snapshot = BTreeMap::new();
    visit(root, root, &mut snapshot);
    snapshot
}

fn reconciliation(value: &serde_json::Value) -> (&str, &serde_json::Value) {
    let item = value["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| {
            matches!(
                item["kind"].as_str(),
                Some(
                    "reconciliation"
                        | "reconciliation_projection"
                        | "concise_reconciliation_projection"
                )
            )
        })
        .expect("reconciliation projection");
    let record = if item["kind"] == "reconciliation_projection" {
        &item["value"]["record"]
    } else {
        &item["value"]
    };
    let revision_id = if item["kind"] == "concise_reconciliation_projection" {
        record["reconciliation_revision_id"].as_str().unwrap()
    } else {
        record["revision_id"].as_str().unwrap()
    };
    (revision_id, record)
}

fn reconciliation_revision(record: &serde_json::Value) -> &serde_json::Value {
    if record
        .get("revision_id")
        .is_some_and(|value| !value.is_null())
    {
        &record["revision_id"]
    } else {
        &record["reconciliation_revision_id"]
    }
}

fn assert_reconciliation_match(actual: &serde_json::Value, expected: &serde_json::Value) {
    assert_eq!(&actual["revision_id"], reconciliation_revision(expected));
    if expected["content_witness"].is_string() {
        assert_eq!(actual["content_witness"], expected["content_witness"]);
    }
}

#[test]
#[allow(clippy::too_many_lines)] // End-to-end lifecycle and concurrency conformance.
fn real_cli_round_trip_is_write_explicit_concurrent_and_offline() {
    let root = fixture();
    let nested = root.path().join("nested");
    let platform_temp = tempfile::tempdir().expect("isolated platform temporary directory");
    let repository_before = tree_snapshot(root.path());
    let temporary_before = tree_snapshot(platform_temp.path());

    let bare = run(&nested, platform_temp.path(), ["reconcile"]);
    assert!(
        bare.status.success(),
        "{}",
        String::from_utf8_lossy(&bare.stderr)
    );
    assert_eq!(
        tree_snapshot(root.path()),
        repository_before,
        "bare reconcile changed repository files"
    );
    assert_eq!(
        tree_snapshot(platform_temp.path()),
        temporary_before,
        "bare reconcile changed temporary or cache files"
    );

    let first = run(
        &nested,
        platform_temp.path(),
        ["reconcile", "--explainable"],
    );
    assert!(
        first.status.success(),
        "{}",
        String::from_utf8_lossy(&first.stderr)
    );
    let first: serde_json::Value = serde_json::from_slice(&first.stdout).unwrap();
    let first_path = PathBuf::from(first["bundle"]["path"].as_str().unwrap());
    assert!(first_path.starts_with(platform_temp.path()));
    assert!(first_path.is_file());
    assert_eq!(first["bundle"]["retention"], "ephemeral");

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;

        assert_eq!(
            fs::metadata(&first_path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }

    let mut left = command(&nested, platform_temp.path());
    left.args(["reconcile", "--explainable"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut right = command(&nested, platform_temp.path());
    right
        .args(["reconcile", "--explainable"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let left = left.spawn().unwrap().wait_with_output().unwrap();
    let right = right.spawn().unwrap().wait_with_output().unwrap();
    assert!(
        left.status.success(),
        "{}",
        String::from_utf8_lossy(&left.stderr)
    );
    assert!(
        right.status.success(),
        "{}",
        String::from_utf8_lossy(&right.stderr)
    );
    let left: serde_json::Value = serde_json::from_slice(&left.stdout).unwrap();
    let right: serde_json::Value = serde_json::from_slice(&right.stdout).unwrap();
    assert_ne!(left["bundle"]["path"], right["bundle"]["path"]);
    assert_eq!(reconciliation(&left).0, reconciliation(&right).0);

    let (revision_id, original_record) = reconciliation(&first);
    let mixed = run(
        &nested,
        platform_temp.path(),
        [
            "explain",
            revision_id,
            "--from",
            first_path.to_str().unwrap(),
            "--repo",
            ".",
        ],
    );
    assert!(!mixed.status.success());
    assert!(
        String::from_utf8_lossy(&mixed.stderr).contains("cannot be used with"),
        "{}",
        String::from_utf8_lossy(&mixed.stderr)
    );
    fs::rename(
        root.path().join(".elements"),
        root.path().join("retained-authority-unavailable"),
    )
    .unwrap();
    let explained = run(
        &nested,
        platform_temp.path(),
        [
            "explain",
            revision_id,
            "--from",
            first_path.to_str().unwrap(),
        ],
    );
    assert!(
        explained.status.success(),
        "{}",
        String::from_utf8_lossy(&explained.stderr)
    );
    let explained: serde_json::Value = serde_json::from_slice(&explained.stdout).unwrap();
    assert_eq!(explained["bundle"]["run_id"], first["bundle"]["run_id"]);
    assert_eq!(
        explained["bundle"]["content_witness"],
        first["bundle"]["content_witness"]
    );
    let explained_record = explained["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["kind"] == "reconciliation")
        .map(|item| &item["value"])
        .expect("exact explained record");
    assert_eq!(
        &explained_record["revision_id"],
        reconciliation_revision(original_record)
    );
    if original_record["content_witness"].is_string() {
        assert_eq!(
            explained_record["content_witness"],
            original_record["content_witness"]
        );
    }
    assert!(
        explained["items"]
            .as_array()
            .unwrap()
            .iter()
            .any(|item| item["kind"] == "planned_assertion")
    );
    assert!(!explained["retrieval_trace"].as_array().unwrap().is_empty());

    let concise = run(
        &nested,
        platform_temp.path(),
        [
            "explain",
            revision_id,
            "--from",
            first_path.to_str().unwrap(),
            "--detail",
            "concise",
        ],
    );
    assert!(
        concise.status.success(),
        "{}",
        String::from_utf8_lossy(&concise.stderr)
    );
    let concise: serde_json::Value = serde_json::from_slice(&concise.stdout).unwrap();
    assert!(concise["retrieval_trace"].as_array().unwrap().is_empty());
    assert_eq!(
        concise["bundle"]["content_witness"],
        first["bundle"]["content_witness"]
    );

    let first_page = run(
        &nested,
        platform_temp.path(),
        [
            "explain",
            revision_id,
            "--from",
            first_path.to_str().unwrap(),
            "--limit",
            "1",
            "--byte-budget",
            "8192",
            "--token-budget",
            "2048",
        ],
    );
    assert!(
        first_page.status.success(),
        "{}",
        String::from_utf8_lossy(&first_page.stderr)
    );
    let first_page_json: serde_json::Value = serde_json::from_slice(&first_page.stdout).unwrap();
    assert!(first_page_json["page"]["has_more"].as_bool().unwrap());
    assert_eq!(first_page_json["page"]["returned"], 1);
    assert_eq!(
        usize::try_from(first_page_json["page"]["returned_bytes"].as_u64().unwrap()).unwrap(),
        first_page.stdout.len() - 1
    );
    assert!(first_page.stdout.len() - 1 <= 8192);
    assert!(
        first_page_json["page"]["approximate_tokens"]
            .as_u64()
            .unwrap()
            <= 2048
    );
    let continuation = first_page_json["page"]["continuation"]
        .as_str()
        .unwrap()
        .to_owned();
    let second_page = run(
        &nested,
        platform_temp.path(),
        [
            "explain",
            revision_id,
            "--from",
            first_path.to_str().unwrap(),
            "--limit",
            "1",
            "--byte-budget",
            "8192",
            "--token-budget",
            "2048",
            "--continuation",
            &continuation,
        ],
    );
    assert!(
        second_page.status.success(),
        "{}",
        String::from_utf8_lossy(&second_page.stderr)
    );
    let second_page_json: serde_json::Value = serde_json::from_slice(&second_page.stdout).unwrap();
    assert_eq!(second_page_json["page"]["offset"], 1);
    assert_eq!(
        usize::try_from(second_page_json["page"]["returned_bytes"].as_u64().unwrap(),).unwrap(),
        second_page.stdout.len() - 1
    );

    let original_bundle: elements_schema::EphemeralReconciliationBundle =
        serde_json::from_slice(&fs::read(&first_path).unwrap()).unwrap();
    let tampered_path = platform_temp.path().join("tampered.bundle.json");
    let mut tampered = serde_json::to_value(&original_bundle).unwrap();
    tampered["producer"]["created_at"] = serde_json::Value::String("2026-07-30T23:59:59Z".into());
    fs::write(&tampered_path, serde_json::to_vec(&tampered).unwrap()).unwrap();
    let tampered_output = run(
        &nested,
        platform_temp.path(),
        [
            "explain",
            revision_id,
            "--from",
            tampered_path.to_str().unwrap(),
        ],
    );
    assert!(!tampered_output.status.success());
    let tampered_error: serde_json::Value =
        serde_json::from_slice(&tampered_output.stderr).unwrap();
    assert_eq!(tampered_error["error"]["kind"], "invalid_input");
    assert_eq!(
        tampered_error["error"]["details"]["validation_code"],
        "invalid_content_witness"
    );
    assert!(tampered_error["error"]["details"]["issues"].is_string());

    let incomplete_path = platform_temp.path().join("incomplete.bundle.json");
    let mut incomplete = original_bundle.clone();
    incomplete.supporting_records.clear();
    incomplete.content_witness =
        elements_schema::compute_reconciliation_bundle_content_witness(&incomplete).unwrap();
    fs::write(&incomplete_path, serde_json::to_vec(&incomplete).unwrap()).unwrap();
    let incomplete_output = run(
        &nested,
        platform_temp.path(),
        [
            "explain",
            revision_id,
            "--from",
            incomplete_path.to_str().unwrap(),
        ],
    );
    assert!(!incomplete_output.status.success());
    let incomplete_error: serde_json::Value =
        serde_json::from_slice(&incomplete_output.stderr).unwrap();
    assert_eq!(incomplete_error["error"]["kind"], "invalid_input");
    assert!(
        incomplete_error["error"]["details"]["issues"]
            .as_str()
            .unwrap()
            .contains("broken_reference")
    );

    let unsupported_path = platform_temp.path().join("unsupported.bundle.json");
    let mut unsupported = original_bundle.clone();
    unsupported.schema_version = "elements.reconciliation_bundle/9.0".into();
    unsupported.content_witness =
        elements_schema::compute_reconciliation_bundle_content_witness(&unsupported).unwrap();
    fs::write(&unsupported_path, serde_json::to_vec(&unsupported).unwrap()).unwrap();
    let unsupported_output = run(
        &nested,
        platform_temp.path(),
        [
            "explain",
            revision_id,
            "--from",
            unsupported_path.to_str().unwrap(),
        ],
    );
    assert!(!unsupported_output.status.success());
    let unsupported_error: serde_json::Value =
        serde_json::from_slice(&unsupported_output.stderr).unwrap();
    assert_eq!(
        unsupported_error["error"]["details"]["validation_code"],
        "unsupported_schema_version"
    );
    assert_eq!(
        unsupported_error["error"]["details"]["expected_schema_version"],
        elements_schema::RECONCILIATION_BUNDLE_SCHEMA_VERSION
    );

    let foreign_project_path = platform_temp.path().join("foreign-project.bundle.json");
    let mut foreign_project = original_bundle.clone();
    foreign_project.project_id = elements_schema::ProjectId::new("project:foreign").unwrap();
    foreign_project.content_witness =
        elements_schema::compute_reconciliation_bundle_content_witness(&foreign_project).unwrap();
    fs::write(
        &foreign_project_path,
        serde_json::to_vec(&foreign_project).unwrap(),
    )
    .unwrap();
    let foreign_project_output = run(
        &nested,
        platform_temp.path(),
        [
            "explain",
            revision_id,
            "--from",
            foreign_project_path.to_str().unwrap(),
        ],
    );
    assert!(!foreign_project_output.status.success());
    let foreign_project_error: serde_json::Value =
        serde_json::from_slice(&foreign_project_output.stderr).unwrap();
    assert!(
        foreign_project_error["error"]["details"]["issues"]
            .as_str()
            .unwrap()
            .contains("project_mismatch")
    );

    let truncated_path = platform_temp.path().join("truncated.bundle.json");
    let encoded = serde_json::to_vec(&original_bundle).unwrap();
    fs::write(&truncated_path, &encoded[..encoded.len() / 2]).unwrap();
    let truncated_output = run(
        &nested,
        platform_temp.path(),
        [
            "explain",
            revision_id,
            "--from",
            truncated_path.to_str().unwrap(),
        ],
    );
    assert!(!truncated_output.status.success());
    let truncated_error: serde_json::Value =
        serde_json::from_slice(&truncated_output.stderr).unwrap();
    assert_eq!(truncated_error["error"]["kind"], "invalid_input");

    let oversized_path = platform_temp.path().join("oversized.bundle.json");
    let oversized = fs::File::create(&oversized_path).unwrap();
    oversized
        .set_len(elements_schema::RECONCILIATION_BUNDLE_MAX_BYTES as u64 + 1)
        .unwrap();
    let oversized_output = run(
        &nested,
        platform_temp.path(),
        [
            "explain",
            revision_id,
            "--from",
            oversized_path.to_str().unwrap(),
        ],
    );
    assert!(!oversized_output.status.success());
    let oversized_error: serde_json::Value =
        serde_json::from_slice(&oversized_output.stderr).unwrap();
    assert_eq!(oversized_error["error"]["kind"], "invalid_input");
    assert_eq!(
        oversized_error["error"]["details"]["maximum_bytes"],
        elements_schema::RECONCILIATION_BUNDLE_MAX_BYTES.to_string()
    );
}

#[test]
#[allow(clippy::too_many_lines)] // Two complete offline authorities make the collision proof explicit.
fn colliding_revision_ids_resolve_only_inside_the_selected_bundle() {
    let root = fixture();
    let nested = root.path().join("nested");
    let platform_temp = tempfile::tempdir().unwrap();
    let request = |evaluated_at: &str| {
        serde_json::json!({
            "schema_version": "elements.workflow/2.0",
            "role": "reviewer",
            "detail": "expert",
            "page": {
                "limit": 32,
                "max_bytes": 65_536,
                "max_tokens": 16_384
            },
            "operation": "reconcile",
            "applicability": {
                "project_id": "project:test",
                "semantic_plane": "semantic",
                "scope_element_ids": ["el:api"]
            },
            "snapshot": {
                "snapshot_id": "snapshot:test",
                "content_witness": "sha256:1111111111111111111111111111111111111111111111111111111111111111",
                "observed_at": "2026-07-27T12:05:00Z",
                "provider_id": "elements",
                "input_witnesses": [
                    "sha256:2222222222222222222222222222222222222222222222222222222222222222"
                ]
            },
            "producer_version": "elements.reconciliation/2.0",
            "evaluated_at": evaluated_at
        })
    };
    fs::write(
        nested.join("request-a.json"),
        serde_json::to_vec(&request("2026-07-30T23:10:00Z")).unwrap(),
    )
    .unwrap();
    fs::write(
        nested.join("request-b.json"),
        serde_json::to_vec(&request("2026-07-30T23:11:00Z")).unwrap(),
    )
    .unwrap();

    let create = |request: &str, bundle: &str| {
        run(
            &nested,
            platform_temp.path(),
            [
                "reconcile",
                "--input",
                request,
                "--v6-records",
                "../.elements/elements.v6.jsonl",
                "--change-ledger",
                "../.elements/elements.changes.jsonl",
                "--bundle",
                bundle,
            ],
        )
    };
    let bare = run(
        &nested,
        platform_temp.path(),
        [
            "reconcile",
            "--input",
            "request-a.json",
            "--v6-records",
            "../.elements/elements.v6.jsonl",
            "--change-ledger",
            "../.elements/elements.changes.jsonl",
        ],
    );
    assert!(
        bare.status.success(),
        "{}",
        String::from_utf8_lossy(&bare.stderr)
    );
    let bare: serde_json::Value = serde_json::from_slice(&bare.stdout).unwrap();
    let first = create("request-a.json", "bundle-a.json");
    let second = create("request-b.json", "bundle-b.json");
    assert!(
        first.status.success(),
        "{}",
        String::from_utf8_lossy(&first.stderr)
    );
    assert!(
        second.status.success(),
        "{}",
        String::from_utf8_lossy(&second.stderr)
    );
    let first: serde_json::Value = serde_json::from_slice(&first.stdout).unwrap();
    let second: serde_json::Value = serde_json::from_slice(&second.stdout).unwrap();
    let mut first_without_descriptor = first.clone();
    first_without_descriptor
        .as_object_mut()
        .unwrap()
        .remove("bundle");
    first_without_descriptor["page"]["returned_bytes"] = bare["page"]["returned_bytes"].clone();
    first_without_descriptor["page"]["approximate_tokens"] =
        bare["page"]["approximate_tokens"].clone();
    assert_eq!(first_without_descriptor, bare);
    let (revision_id, first_record) = reconciliation(&first);
    let (second_revision_id, second_record) = reconciliation(&second);
    assert_eq!(revision_id, second_revision_id);
    if first_record["content_witness"].is_string() && second_record["content_witness"].is_string() {
        assert_ne!(
            first_record["content_witness"],
            second_record["content_witness"]
        );
    }
    assert_ne!(first["bundle"]["run_id"], second["bundle"]["run_id"]);
    let first_bundle_bytes = fs::read(nested.join("bundle-a.json")).unwrap();
    let collision = create("request-a.json", "bundle-a.json");
    assert!(!collision.status.success());
    let collision_error: serde_json::Value = serde_json::from_slice(&collision.stderr).unwrap();
    assert_eq!(collision_error["error"]["kind"], "conflict");
    assert_eq!(
        fs::read(nested.join("bundle-a.json")).unwrap(),
        first_bundle_bytes
    );

    fs::rename(
        root.path().join(".elements"),
        root.path().join("retained-authority-unavailable"),
    )
    .unwrap();
    for (bundle, expected) in [
        ("bundle-a.json", first_record),
        ("bundle-b.json", second_record),
    ] {
        let output = run(
            &nested,
            platform_temp.path(),
            ["explain", revision_id, "--from", bundle],
        );
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let output: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        let actual = output["items"]
            .as_array()
            .unwrap()
            .iter()
            .find(|item| item["kind"] == "reconciliation")
            .map(|item| &item["value"])
            .unwrap();
        assert_reconciliation_match(actual, expected);
    }
}
