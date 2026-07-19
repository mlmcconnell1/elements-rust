use std::{
    io::{BufReader, Write},
    process::{Command, Stdio},
};

use elements_session_protocol::{self as protocol, Message, PeerInfo, RequestId, method};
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
