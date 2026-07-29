use std::{
    io::{BufReader, Write},
    path::Path,
    process::{Command, Stdio},
};

use elements_session_protocol::{self as protocol, Message, PeerInfo, RequestId, method};
use elements_session_server::{read_frame, write_frame};
use serde_json::json;

fn request(id: i64, method_name: &str, params: serde_json::Value) -> Message {
    Message {
        jsonrpc: "2.0".into(),
        id: Some(RequestId::Number(id)),
        method: Some(method_name.into()),
        params: Some(params),
        result: None,
        error: None,
    }
}

fn run_session(fixture: &Path, messages: &[Message]) -> Vec<Message> {
    let mut input = Vec::new();
    for message in messages {
        write_frame(&mut input, message).unwrap();
    }
    let mut child = Command::new(env!("CARGO_BIN_EXE_elements-session"))
        .current_dir(fixture)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(&input).unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(output.stderr.is_empty());

    let mut reader = BufReader::new(output.stdout.as_slice());
    let mut replies = Vec::new();
    while let Some(reply) = read_frame(&mut reader).unwrap() {
        replies.push(reply);
    }
    replies
}

#[test]
fn malformed_transport_never_writes_diagnostics_to_stdout() {
    let mut child = Command::new(env!("CARGO_BIN_EXE_elements-session"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(b"Broken\r\n\r\n")
        .unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(!output.status.success());
    assert!(
        output.stdout.is_empty(),
        "stdout was corrupted: {:?}",
        output.stdout
    );
    assert!(String::from_utf8_lossy(&output.stderr).contains("session:"));
}

#[test]
fn v5_paired_tree_session_conformance_is_exact_bounded_and_typed() {
    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata/planned-intent");
    let fixture = tempfile::tempdir().unwrap();
    std::fs::copy(
        source.join("elements.intent.jsonl"),
        fixture.path().join("elements.intent.jsonl"),
    )
    .unwrap();
    assert!(
        Command::new("git")
            .args(["init", "--quiet"])
            .arg(fixture.path())
            .status()
            .unwrap()
            .success()
    );
    std::fs::copy(
        source.join("elements.scaffold.jsonl"),
        fixture.path().join("elements.scaffold.jsonl"),
    )
    .unwrap();
    let messages = [
        request(
            1,
            method::INITIALIZE,
            json!({"protocol_name":protocol::PROTOCOL_NAME,"supported_versions":protocol::SUPPORTED_VERSIONS,"client":PeerInfo{name:"conformance".into(),version:"1".into()},"capabilities":{}}),
        ),
        request(2, method::OPEN, json!({"input":"elements.scaffold.jsonl"})),
        request(
            3,
            method::PLAN_HIERARCHY,
            json!({"session_id":"session-1","revision":1,"parent_id":null,"page_size":20}),
        ),
        request(
            4,
            method::PLAN_NODE,
            json!({"session_id":"session-1","revision":1,"id":"plan:api","page_size":20}),
        ),
        request(5, method::SHUTDOWN, json!({})),
        Message {
            jsonrpc: "2.0".into(),
            id: None,
            method: Some(method::EXIT.into()),
            params: None,
            result: None,
            error: None,
        },
    ];
    let replies = run_session(fixture.path(), &messages);
    let result = |id| {
        replies
            .iter()
            .find(|message| message.id == Some(RequestId::Number(id)))
            .unwrap()
            .result
            .as_ref()
            .unwrap()
    };
    assert_eq!(result(1)["capabilities"]["planned_architecture_v5"], true);
    let hierarchy = result(3);
    assert_eq!(hierarchy["truncated"], false);
    let application = hierarchy["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["id"] == "plan:application")
        .unwrap();
    assert_eq!(application["plan_kind"], "composed");
    assert_eq!(
        application["current_revision_id"],
        "plan-revision:application:1"
    );

    let api = &result(4)["data"];
    assert_eq!(api["schema_version"], "elements.intent/3.0");
    assert_eq!(api["id"], "plan:api");
    assert_eq!(api["current_revision"]["id"], "plan-revision:api:2");
    assert_eq!(api["primary_realization"]["status"], "indeterminate");
    assert!(api["primary_realization"]["observed_id"].is_null());
    assert_eq!(
        api["authoritative_inputs"]["realization_binding_revision_id"],
        "binding:api:2"
    );
}
