use std::{
    fs,
    io::{BufReader, Write},
    path::Path,
    process::{Command, Stdio},
};

use elements_session_protocol::{
    self as protocol, Message, PeerInfo, RequestId, canonical_method, method,
};
use elements_session_server::{read_frame, write_frame};

#[test]
fn session_subcommand_runs_framed_lifecycle_with_clean_stdout() {
    let init = Message {
        jsonrpc: "2.0".into(),
        id: Some(RequestId::Number(1)),
        method: Some(method::INITIALIZE.into()),
        params: Some(
            serde_json::json!({"protocol_name":protocol::PROTOCOL_NAME,"supported_versions":protocol::SUPPORTED_VERSIONS,"client":PeerInfo{name:"test".into(),version:"1".into()},"capabilities":{}}),
        ),
        result: None,
        error: None,
    };
    let shutdown = Message {
        jsonrpc: "2.0".into(),
        id: Some(RequestId::Number(2)),
        method: Some(method::SHUTDOWN.into()),
        params: Some(serde_json::json!({})),
        result: None,
        error: None,
    };
    let exit = Message {
        jsonrpc: "2.0".into(),
        id: None,
        method: Some(method::EXIT.into()),
        params: None,
        result: None,
        error: None,
    };
    let mut input = Vec::new();
    for message in [&init, &shutdown, &exit] {
        write_frame(&mut input, message).unwrap();
    }
    let mut child = Command::new(env!("CARGO_BIN_EXE_elements-rust"))
        .arg("session")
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
    let first = read_frame(&mut reader).unwrap().unwrap();
    let second = read_frame(&mut reader).unwrap().unwrap();
    assert_eq!(first.id, Some(RequestId::Number(1)));
    assert_eq!(second.id, Some(RequestId::Number(2)));
    assert!(read_frame(&mut reader).unwrap().is_none());
}

#[test]
fn malformed_session_transport_keeps_stdout_empty() {
    let mut child = Command::new(env!("CARGO_BIN_EXE_elements-rust"))
        .arg("session")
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
    assert!(output.stdout.is_empty());
    assert!(String::from_utf8_lossy(&output.stderr).contains("elements-rust session:"));
}

fn request(id: i64, method: &str, params: serde_json::Value) -> Message {
    Message {
        jsonrpc: "2.0".into(),
        id: Some(RequestId::Number(id)),
        method: Some(method.into()),
        params: Some(params),
        result: None,
        error: None,
    }
}

fn retained_fixture() -> tempfile::TempDir {
    let root = tempfile::tempdir().unwrap();
    fs::create_dir_all(root.path().join(".elements")).unwrap();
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
    let initialized = Command::new("git")
        .current_dir(root.path())
        .args(["init", "-b", "main"])
        .output()
        .unwrap();
    assert!(initialized.status.success());
    let retained = Command::new(env!("CARGO_BIN_EXE_elements-rust"))
        .current_dir(root.path())
        .args(["reconcile", "--retain"])
        .output()
        .unwrap();
    assert!(
        retained.status.success(),
        "{}",
        String::from_utf8_lossy(&retained.stderr)
    );
    root
}

fn cli_records(root: &Path) -> serde_json::Value {
    let output = Command::new(env!("CARGO_BIN_EXE_elements-rust"))
        .current_dir(root)
        .args(["checkpoint", "list", "--records", "--limit", "1"])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).unwrap()
}

#[test]
#[allow(clippy::too_many_lines)] // One framed list/explain/isolation session lifecycle.
fn canonical_session_checkpoint_list_and_explain_use_only_retained_authority() {
    let root = retained_fixture();
    let cli = cli_records(root.path());
    let retained_revision_id = cli["items"][0]["value"]["retained_revision_id"]
        .as_str()
        .unwrap();
    let continuation = cli["page"]["continuation"].as_str().unwrap();
    let init = request(
        1,
        method::INITIALIZE,
        serde_json::json!({
            "protocol_name": protocol::PROTOCOL_NAME,
            "supported_versions": protocol::SUPPORTED_VERSIONS,
            "client": PeerInfo { name: "retained-test".into(), version: "1".into() },
            "capabilities": {}
        }),
    );
    let open = request(
        2,
        method::OPEN,
        serde_json::json!({"input": "", "annotations": []}),
    );
    let list = request(
        3,
        canonical_method::ARCHITECTURE_RECONCILIATION_CHECKPOINT_LIST,
        serde_json::json!({
            "session_id": "session-1",
            "revision": 1,
            "query": {
                "view": "reconciliation_records",
                "page": {"limit": 1, "max_bytes": 262_144, "max_tokens": 65_536}
            }
        }),
    );
    let explain = request(
        5,
        canonical_method::ARCHITECTURE_EXPLAIN,
        serde_json::json!({
            "session_id": "session-1",
            "revision": 1,
            "request": {
                "schema_version": "elements.workflow/1.0",
                "role": "implementer",
                "detail": "expert",
                "page": {"limit": 32, "max_bytes": 262_144, "max_tokens": 65_536},
                "operation": "explain_violation",
                "reconciliation_revision_id": retained_revision_id
            }
        }),
    );
    let conflict = request(
        6,
        canonical_method::ARCHITECTURE_EXPLAIN,
        serde_json::json!({
            "session_id": "session-1",
            "revision": 1,
            "request": {
                "schema_version": "elements.workflow/1.0",
                "page": {"limit": 1, "max_bytes": 262_144, "max_tokens": 65_536},
                "operation": "explain_violation",
                "reconciliation_revision_id": retained_revision_id
            },
            "v6_records": [],
            "change_records": []
        }),
    );
    let second_page = request(
        4,
        canonical_method::ARCHITECTURE_RECONCILIATION_CHECKPOINT_LIST,
        serde_json::json!({
            "session_id": "session-1",
            "revision": 1,
            "query": {
                "view": "reconciliation_records",
                "page": {
                    "limit": 1,
                    "max_bytes": 262_144,
                    "max_tokens": 65_536,
                    "continuation": continuation
                }
            }
        }),
    );
    let missing = request(
        7,
        canonical_method::ARCHITECTURE_EXPLAIN,
        serde_json::json!({
            "session_id": "session-1",
            "revision": 1,
            "request": {
                "schema_version": "elements.workflow/1.0",
                "page": {"limit": 1, "max_bytes": 262_144, "max_tokens": 65_536},
                "operation": "explain_violation",
                "reconciliation_revision_id": "retained-reconciliation-revision:missing"
            }
        }),
    );
    let shutdown = request(8, method::SHUTDOWN, serde_json::json!({}));
    let exit = Message {
        jsonrpc: "2.0".into(),
        id: None,
        method: Some(method::EXIT.into()),
        params: None,
        result: None,
        error: None,
    };
    let mut input = Vec::new();
    for message in [
        &init,
        &open,
        &list,
        &second_page,
        &explain,
        &conflict,
        &missing,
        &shutdown,
        &exit,
    ] {
        write_frame(&mut input, message).unwrap();
    }
    let mut child = Command::new(env!("CARGO_BIN_EXE_elements-rust"))
        .arg("session")
        .current_dir(root.path())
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
    let mut reader = BufReader::new(output.stdout.as_slice());
    let mut responses = Vec::new();
    while let Some(message) = read_frame(&mut reader).unwrap() {
        if message.id.is_some() {
            responses.push(message);
        }
    }
    let by_id = |id| {
        responses
            .iter()
            .find(|message| message.id == Some(RequestId::Number(id)))
            .unwrap()
    };
    let listed_response = by_id(3);
    assert!(
        listed_response.result.is_some(),
        "{:?}",
        listed_response.error
    );
    let listed = listed_response.result.as_ref().unwrap();
    assert_eq!(
        listed["data"]["items"][0]["value"]["retained_revision_id"],
        retained_revision_id
    );
    assert_eq!(
        usize::try_from(listed["data"]["page"]["returned_bytes"].as_u64().unwrap()).unwrap(),
        serde_json::to_vec(listed).unwrap().len()
    );
    let second_page_response = by_id(4);
    assert!(
        second_page_response.result.is_some(),
        "{:?}",
        second_page_response.error
    );
    assert_eq!(
        second_page_response.result.as_ref().unwrap()["data"]["page"]["offset"],
        1
    );
    let explained_response = by_id(5);
    assert!(
        explained_response.result.is_some(),
        "{:?}",
        explained_response.error
    );
    let explained = explained_response.result.as_ref().unwrap();
    assert_eq!(
        explained["data"]["authority"],
        "retained_checkpoint_revision"
    );
    assert_eq!(
        explained["data"]["selected"]["retained_revision_id"],
        retained_revision_id
    );
    assert_eq!(
        usize::try_from(
            explained["data"]["explanation"]["page"]["returned_bytes"]
                .as_u64()
                .unwrap(),
        )
        .unwrap(),
        serde_json::to_vec(explained).unwrap().len()
    );
    let conflict = by_id(6).error.as_ref().unwrap();
    assert!(conflict.message.contains("retained checkpoint authority"));
    assert!(by_id(7).error.is_some());
}
