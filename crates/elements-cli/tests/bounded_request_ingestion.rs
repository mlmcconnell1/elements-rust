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
