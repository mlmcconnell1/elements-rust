use std::{
    fs,
    io::Write,
    path::Path,
    process::{Command, Output, Stdio},
};

use elements_app::operation_registry::{
    MAX_INTENT_SET_PLAN_INPUT_BYTES, MAX_OPERATION_INPUT_BYTES,
};

fn run_file(root: &Path, arguments: &[&str], bytes: &[u8]) -> Output {
    let path = root.join("request.json");
    fs::write(&path, bytes).expect("write request");
    Command::new(env!("CARGO_BIN_EXE_elr"))
        .current_dir(root)
        .args(arguments)
        .output()
        .expect("run elr")
}

fn run_stdin(root: &Path, arguments: &[&str], bytes: &[u8]) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_elr"))
        .current_dir(root)
        .args(arguments)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn elr");
    child
        .stdin
        .take()
        .expect("stdin pipe")
        .write_all(bytes)
        .expect("write request stdin");
    child.wait_with_output().expect("wait for elr")
}

fn error(output: &Output) -> serde_json::Value {
    assert!(!output.status.success(), "request unexpectedly succeeded");
    assert!(output.stdout.is_empty(), "failed request wrote stdout");
    serde_json::from_slice(&output.stderr).expect("machine-readable error")
}

fn assert_oversized(output: &Output, maximum: usize) {
    let value = error(output);
    assert_eq!(value["error"]["kind"], "invalid_input");
    assert_eq!(value["error"]["details"]["error_code"], "input_too_large");
    assert_eq!(
        value["error"]["details"]["maximum_bytes"],
        maximum.to_string()
    );
}

fn assert_decoded_at_limit(output: &Output) {
    let value = error(output);
    assert_eq!(value["error"]["kind"], "invalid_input");
    assert_ne!(
        value["error"]["details"].get("error_code"),
        Some(&serde_json::Value::String("input_too_large".into()))
    );
}

fn assert_legacy_oversized(output: &Output) {
    assert!(!output.status.success(), "request unexpectedly succeeded");
    assert!(output.stdout.is_empty(), "failed request wrote stdout");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("input_too_large"), "stderr: {stderr}");
    assert!(stderr.contains("maximum_bytes=4194304"), "stderr: {stderr}");
    assert!(
        stderr.contains("observed_bytes=4194305"),
        "stderr: {stderr}"
    );
}

#[test]
fn primary_gate_and_workflow_inputs_are_bounded_for_files_and_stdin() {
    let root = tempfile::tempdir().expect("temporary repository");
    let exact = vec![b' '; MAX_OPERATION_INPUT_BYTES];
    assert_decoded_at_limit(&run_file(
        root.path(),
        &["plan", "--input", "request.json"],
        &exact,
    ));
    assert_decoded_at_limit(&run_stdin(root.path(), &["plan", "--stdin"], &exact));

    let oversized = vec![b' '; MAX_OPERATION_INPUT_BYTES + 1];
    assert_oversized(
        &run_file(
            root.path(),
            &["plan", "--input", "request.json"],
            &oversized,
        ),
        MAX_OPERATION_INPUT_BYTES,
    );
    assert_oversized(
        &run_stdin(root.path(), &["reconcile", "--stdin"], &oversized),
        MAX_OPERATION_INPUT_BYTES,
    );
}

#[test]
fn intent_set_transaction_inputs_use_the_eight_mib_exception() {
    let root = tempfile::tempdir().expect("temporary repository");
    let exact_exception = vec![b' '; MAX_INTENT_SET_PLAN_INPUT_BYTES];
    assert_decoded_at_limit(&run_file(
        root.path(),
        &["intent-set-transaction-plan", "--input", "request.json"],
        &exact_exception,
    ));
}

#[test]
#[allow(clippy::too_many_lines)] // Keep the file/stdin mutation matrix together.
fn legacy_mutation_inputs_reject_oversized_files_and_stdin_before_writes() {
    let root = tempfile::tempdir().expect("temporary repository");
    fs::create_dir_all(root.path().join(".elements")).expect("create elements directory");
    let scaffold = root.path().join("scaffold.jsonl");
    fs::write(
        &scaffold,
        b"{\"record_type\":\"element\",\"id\":\"file:tracked\",\"kind\":\"file\",\"semantic_locator\":{\"kind\":\"file\",\"repo_relative_path\":\"tracked.rs\"}}\n",
    )
    .expect("write scaffold");

    let oversized = vec![b' '; MAX_OPERATION_INPUT_BYTES + 1];
    let cases = [
        (
            vec![
                "change",
                "append",
                "--file",
                "change-ledger.jsonl",
                "--input",
                "request.json",
            ],
            "change-ledger.jsonl",
        ),
        (
            vec![
                "intent",
                "import",
                "--file",
                "intent.jsonl",
                "--input",
                "request.json",
            ],
            "intent.jsonl",
        ),
        (
            vec![
                "enrich",
                "import",
                "--scaffold",
                "scaffold.jsonl",
                "--file",
                "annotations.jsonl",
                "--input",
                "request.json",
            ],
            "annotations.jsonl",
        ),
        (
            vec![
                "enrich",
                "upsert",
                "--scaffold",
                "scaffold.jsonl",
                "--file",
                "annotations-upsert.jsonl",
                "--input",
                "request.json",
            ],
            "annotations-upsert.jsonl",
        ),
        (
            vec![
                "intent",
                "migration-audit-v5",
                "--source",
                "request.json",
                "--scaffold",
                "scaffold.jsonl",
            ],
            "migration-target.json",
        ),
        (
            vec![
                "intent",
                "migration-v6-audit",
                "--intent-source",
                "request.json",
                "--target",
                "migration-v6-target.json",
                "--migration-ledger",
                "migration-v6-ledger.jsonl",
            ],
            "migration-v6-target.json",
        ),
    ];

    for (arguments, authority) in cases {
        let authority_path = root.path().join(authority);
        fs::write(&authority_path, b"authority sentinel\n").expect("write authority sentinel");
        assert_legacy_oversized(&run_file(root.path(), &arguments, &oversized));
        assert_eq!(fs::read(&authority_path).unwrap(), b"authority sentinel\n");
    }

    for (arguments, authority) in [
        (
            vec![
                "change",
                "append",
                "--file",
                "change-stdin.jsonl",
                "--stdin",
            ],
            "change-stdin.jsonl",
        ),
        (
            vec![
                "intent",
                "import",
                "--file",
                "intent-stdin.jsonl",
                "--stdin",
            ],
            "intent-stdin.jsonl",
        ),
        (
            vec![
                "enrich",
                "import",
                "--scaffold",
                "scaffold.jsonl",
                "--file",
                "annotations-stdin.jsonl",
                "--stdin",
            ],
            "annotations-stdin.jsonl",
        ),
        (
            vec![
                "enrich",
                "upsert",
                "--scaffold",
                "scaffold.jsonl",
                "--file",
                "annotations-upsert-stdin.jsonl",
                "--stdin",
            ],
            "annotations-upsert-stdin.jsonl",
        ),
    ] {
        let authority_path = root.path().join(authority);
        fs::write(&authority_path, b"authority sentinel\n").expect("write authority sentinel");
        assert_legacy_oversized(&run_stdin(root.path(), &arguments, &oversized));
        assert_eq!(fs::read(&authority_path).unwrap(), b"authority sentinel\n");
    }
}
