use std::{
    io::Write,
    process::{Command, Output, Stdio},
};

use serde_json::{Value, json};

const CONTRACT_VERSION: &str = "elements.automation_machine/1.0";
const RESPONSE_VERSION: &str = "elements.automation_response/1.0";

fn binary() -> &'static str {
    env!("CARGO_BIN_EXE_elements-rust")
}

fn run(arguments: &[&str]) -> Output {
    Command::new(binary())
        .args(arguments)
        .output()
        .expect("run shipped binary")
}

fn run_with_stdin(arguments: &[&str], input: &[u8]) -> Output {
    let mut child = Command::new(binary())
        .args(arguments)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn shipped binary");
    child
        .stdin
        .take()
        .expect("piped stdin")
        .write_all(input)
        .expect("write request");
    child.wait_with_output().expect("wait for shipped binary")
}

fn policy_list_request(request_id: &str) -> Value {
    json!({
        "contract_version": CONTRACT_VERSION,
        "request_id": request_id,
        "operation_id": "automation.policy.list",
        "project_id": "project:test",
        "page": {
            "offset": 0,
            "limit": 10
        }
    })
}

fn parse_stdout(output: &Output) -> Value {
    assert!(
        output.status.success(),
        "status={:?}, stderr={}",
        output.status.code(),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        output.stderr.is_empty(),
        "unexpected stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).expect("valid JSON stdout")
}

#[test]
fn automation_capabilities_discover_every_governed_operation() {
    let capabilities = parse_stdout(&run(&["automation", "capabilities"]));

    assert_eq!(capabilities["schema_version"], CONTRACT_VERSION);
    assert_eq!(capabilities["provider"], "elements");
    assert_eq!(
        capabilities["authority_boundary"],
        "external_authority_is_validated_and_recorded_not_issued_by_elements"
    );

    let operations = capabilities["operations"]
        .as_array()
        .expect("operation descriptors");
    let operation_ids = operations
        .iter()
        .map(|operation| operation["operation_id"].as_str().expect("operation ID"))
        .collect::<Vec<_>>();
    assert_eq!(
        operation_ids,
        vec![
            "automation.decision.query",
            "automation.exception.review",
            "automation.policy.audit",
            "automation.policy.import",
            "automation.policy.list",
            "automation.policy.show",
            "automation.policy.supersede",
            "automation.profile.set",
            "automation.profile.show",
            "automation.receipt.query",
            "automation.reversal.apply",
            "automation.reversal.preview",
            "automation.run",
            "automation.run.resume",
        ]
    );
    for operation in operations {
        assert_eq!(operation["contract_version"], CONTRACT_VERSION);
        for field in [
            "mutates",
            "risk_class",
            "required_authority",
            "required_witnesses",
            "dry_run",
            "retry_safe",
            "supports_continuation",
            "maximum_items",
        ] {
            assert!(
                operation.get(field).is_some(),
                "{} omitted {field}",
                operation["operation_id"]
            );
        }
    }

    let policy_list = operations
        .iter()
        .find(|operation| operation["operation_id"] == "automation.policy.list")
        .expect("policy list capability");
    assert_eq!(policy_list["mutates"], false);
    assert_eq!(policy_list["supports_continuation"], true);
    assert_eq!(policy_list["maximum_items"], 16);

    let policy_import = operations
        .iter()
        .find(|operation| operation["operation_id"] == "automation.policy.import")
        .expect("policy import capability");
    assert_eq!(policy_import["mutates"], true);
    assert_eq!(policy_import["dry_run"], true);
    assert!(
        policy_import["required_authority"]
            .as_array()
            .is_some_and(|values| !values.is_empty())
    );
    assert!(
        policy_import["required_witnesses"]
            .as_array()
            .is_some_and(|values| !values.is_empty())
    );
}

#[test]
fn policy_list_stdin_returns_one_versioned_success_envelope() {
    let repository = tempfile::tempdir().expect("temporary repository");
    let request = serde_json::to_vec(&policy_list_request("request:policy-list-stdin"))
        .expect("serialize request");
    let output = run_with_stdin(
        &[
            "automation",
            "execute",
            "--stdin",
            "--repo",
            repository.path().to_str().expect("UTF-8 path"),
        ],
        &request,
    );
    let response = parse_stdout(&output);

    assert_eq!(response["response_version"], RESPONSE_VERSION);
    assert_eq!(response["contract_version"], CONTRACT_VERSION);
    assert_eq!(response["request_id"], "request:policy-list-stdin");
    assert_eq!(response["operation_id"], "automation.policy.list");
    assert_eq!(response["mutates"], false);
    assert_eq!(response["dry_run"], false);
    assert!(response["data"]["page"]["items"].is_array());
    assert!(
        response["data"]["page"]["total"]
            .as_u64()
            .is_some_and(|total| total >= 4)
    );
    assert_eq!(response["data"]["page"]["has_more"], false);
}

#[test]
fn malformed_request_keeps_stdout_empty_and_emits_versioned_stderr() {
    let repository = tempfile::tempdir().expect("temporary repository");
    let output = run_with_stdin(
        &[
            "automation",
            "execute",
            "--stdin",
            "--repo",
            repository.path().to_str().expect("UTF-8 path"),
        ],
        br#"{"contract_version":"elements.automation_machine/1.0","operation_id":"automation.policy.list""#,
    );

    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    let error: Value = serde_json::from_slice(&output.stderr).expect("versioned JSON stderr");
    assert_eq!(error["response_version"], RESPONSE_VERSION);
    assert_eq!(error["contract_version"], CONTRACT_VERSION);
    assert_eq!(error["error"]["kind"], "invalid_input");
    assert_eq!(error["error"]["code"], 10_001);
    assert_eq!(error["error"]["recoverable"], false);
    assert_eq!(
        error["error"]["details"]["input_category"],
        "automation_request"
    );
}

#[test]
fn unsupported_contracts_and_operations_fail_before_execution() {
    let repository = tempfile::tempdir().expect("temporary repository");
    for (request, expected_code) in [
        (
            json!({
                "contract_version": "elements.automation_machine/99.0",
                "request_id": "request:future-contract",
                "operation_id": "automation.policy.list",
                "project_id": "project:test"
            }),
            "unsupported_contract_version",
        ),
        (
            json!({
                "contract_version": CONTRACT_VERSION,
                "request_id": "request:future-operation",
                "operation_id": "automation.future",
                "project_id": "project:test"
            }),
            "unsupported_operation",
        ),
    ] {
        let bytes = serde_json::to_vec(&request).expect("serialize request");
        let output = run_with_stdin(
            &[
                "automation",
                "execute",
                "--stdin",
                "--repo",
                repository.path().to_str().expect("UTF-8 path"),
            ],
            &bytes,
        );
        assert!(!output.status.success());
        assert!(output.stdout.is_empty());
        let error: Value = serde_json::from_slice(&output.stderr).expect("versioned JSON stderr");
        assert_eq!(error["error"]["kind"], "unsupported");
        assert_eq!(error["error"]["details"]["automation_code"], expected_code);
    }
}

#[test]
fn oversized_request_is_rejected_before_json_decoding() {
    let repository = tempfile::tempdir().expect("temporary repository");
    let output = run_with_stdin(
        &[
            "automation",
            "execute",
            "--stdin",
            "--repo",
            repository.path().to_str().expect("UTF-8 path"),
        ],
        &vec![b' '; 4 * 1024 * 1024 + 1],
    );

    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    let error: Value = serde_json::from_slice(&output.stderr).expect("versioned JSON stderr");
    assert_eq!(error["error"]["kind"], "invalid_input");
    assert_eq!(
        error["error"]["details"]["automation_code"],
        "request_too_large"
    );
    assert_eq!(error["error"]["details"]["maximum_bytes"], "4194304");
}

#[test]
fn automation_execute_accepts_file_input_without_a_tty() {
    let repository = tempfile::tempdir().expect("temporary repository");
    let request_directory = tempfile::tempdir().expect("temporary request directory");
    let request_path = request_directory.path().join("policy-list.json");
    std::fs::write(
        &request_path,
        serde_json::to_vec_pretty(&policy_list_request("request:policy-list-file"))
            .expect("serialize request"),
    )
    .expect("write request file");

    let output = Command::new(binary())
        .args([
            "automation",
            "execute",
            "--input",
            request_path.to_str().expect("UTF-8 request path"),
            "--repo",
            repository.path().to_str().expect("UTF-8 repository path"),
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .expect("run shipped binary without a TTY");
    let response = parse_stdout(&output);

    assert_eq!(response["request_id"], "request:policy-list-file");
    assert_eq!(response["operation_id"], "automation.policy.list");
    assert_eq!(response["response_version"], RESPONSE_VERSION);
}

#[test]
fn robot_help_adds_governed_descriptors_without_changing_legacy_commands() {
    let manifest = parse_stdout(&run(&["--robot-help"]));
    let commands = manifest["commands"].as_array().expect("legacy commands");
    assert_eq!(commands.len(), 19);
    assert_eq!(
        commands
            .iter()
            .map(|command| command["name"].as_str().expect("command name"))
            .collect::<Vec<_>>(),
        vec![
            "elements-rust --robot-help",
            "elements-rust --robot-summary",
            "elements-rust --robot-node",
            "elements-rust --robot-search",
            "elements-rust --robot-graph",
            "elements-rust --robot-cycles",
            "elements-rust --robot-hotspots",
            "elements-rust --robot-layers",
            "elements-rust --robot-rollup",
            "elements-rust --robot-context",
            "elements-rust --robot-impact",
            "elements-rust --robot-shortest-path",
            "elements-rust --robot-topo-sort",
            "elements-rust --robot-violations",
            "elements-rust --robot-progress",
            "elements-rust --robot-plan",
            "elements-rust --robot-plan-node",
            "elements-rust --robot-reconcile",
            "elements-rust --robot-v6-workflow",
        ]
    );

    let governed = &manifest["governed_automation"];
    assert_eq!(governed["schema_version"], CONTRACT_VERSION);
    assert_eq!(
        governed["operations"],
        parse_stdout(&run(&["automation", "capabilities"]))["operations"]
    );
    assert!(commands.iter().all(|command| {
        !command["name"]
            .as_str()
            .is_some_and(|name| name.contains("automation"))
    }));
}
