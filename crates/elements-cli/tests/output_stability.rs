use std::{path::PathBuf, process::Command};

fn run(arguments: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_elements-rust"))
        .args(arguments)
        .output()
        .expect("run elements-rust")
}

fn fixture() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../testdata/ccsm/minimal.jsonl")
}

#[test]
fn canonical_reads_are_byte_stable_and_keep_stderr_clean() {
    let dataset = fixture();
    for arguments in [
        vec![
            "summary",
            "--dataset",
            dataset.to_str().unwrap(),
            "--compact",
        ],
        vec![
            "search",
            "loader",
            "--dataset",
            dataset.to_str().unwrap(),
            "--compact",
        ],
        vec![
            "node",
            "file:pkg/loader/ccsm.go",
            "--dataset",
            dataset.to_str().unwrap(),
            "--compact",
        ],
        vec![
            "graph",
            "file:pkg/loader/ccsm.go",
            "--dataset",
            dataset.to_str().unwrap(),
            "--compact",
        ],
        vec![
            "cycles",
            "--dataset",
            dataset.to_str().unwrap(),
            "--compact",
        ],
        vec![
            "layers",
            "--dataset",
            dataset.to_str().unwrap(),
            "--compact",
        ],
    ] {
        let first = run(&arguments);
        let second = run(&arguments);
        assert!(
            first.status.success(),
            "{}",
            String::from_utf8_lossy(&first.stderr)
        );
        assert_eq!(first.stdout, second.stdout);
        assert!(first.stderr.is_empty());
        let value: serde_json::Value = serde_json::from_slice(&first.stdout).unwrap();
        assert!(
            value["operation_id"]
                .as_str()
                .unwrap()
                .starts_with("structural.")
        );
    }
}

#[test]
fn retired_transports_are_rejected_without_stdout_pollution() {
    for arguments in [
        vec!["--robot-summary"],
        vec!["--robot-context", "loader"],
        vec!["--robot-v6-workflow", "request.json"],
        vec!["automation", "capabilities"],
        vec!["enrich", "policy"],
    ] {
        let output = run(&arguments);
        assert!(!output.status.success());
        assert!(output.stdout.is_empty());
        assert!(!output.stderr.is_empty());
    }
}

#[test]
fn failures_never_pollute_stdout() {
    let output = run(&["summary", "--dataset", "/definitely/missing.jsonl"]);
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    let value: serde_json::Value = serde_json::from_slice(&output.stderr).unwrap();
    assert_eq!(value["error"]["kind"], "not_found");
}
