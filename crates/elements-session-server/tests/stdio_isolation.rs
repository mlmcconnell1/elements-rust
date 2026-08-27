use std::{
    fmt::Write as _,
    fs,
    io::{BufReader, Write},
    path::Path,
    process::{Command, Stdio},
};

use elements_app::scaffold::{ScaffoldOptions, generate_with_registry, write_artifact};
use elements_schema::{ElementKind, Record};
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
fn opt_in_session_profile_is_jsonl_on_stderr_and_stdout_remains_framed() {
    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata/ccsm/minimal.jsonl");
    let fixture = tempfile::tempdir().unwrap();
    fs::copy(source, fixture.path().join("elements.scaffold.jsonl")).unwrap();
    let messages = [
        request(
            1,
            method::INITIALIZE,
            json!({"protocol_name":protocol::PROTOCOL_NAME,"supported_versions":protocol::SUPPORTED_VERSIONS,"client":PeerInfo{name:"profile-test".into(),version:"1".into()},"capabilities":{"progressive_hierarchy":true}}),
        ),
        request(2, method::OPEN, json!({"input":"elements.scaffold.jsonl"})),
        request(
            3,
            method::HIERARCHY,
            json!({"session_id":"session-1","revision":1,"parent_id":"repo","page_size":20}),
        ),
        request(
            4,
            method::NODE,
            json!({"session_id":"session-1","revision":1,"id":"file:pkg/loader/ccsm.go","page_size":20}),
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
    let mut input = Vec::new();
    for message in &messages {
        write_frame(&mut input, message).unwrap();
    }
    let mut child = Command::new(env!("CARGO_BIN_EXE_elements-session"))
        .current_dir(fixture.path())
        .env("ELEMENTS_SESSION_PROFILE", "1")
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
    let mut framed = BufReader::new(output.stdout.as_slice());
    let mut frame_count = 0;
    while read_frame(&mut framed).unwrap().is_some() {
        frame_count += 1;
    }
    assert!(frame_count >= 5);
    let records = String::from_utf8(output.stderr)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
        .collect::<Vec<_>>();
    assert_eq!(records.len(), 2);
    for record in &records {
        assert_eq!(record["schema_version"], "elements.session-performance/1.0");
        assert!(record["total_us"].as_u64().is_some());
        for stage in ["parse_validate", "context", "projection", "response_write"] {
            assert!(record["stages_us"][stage].as_u64().is_some());
        }
        assert!(record["counts"]["model_nodes"].as_u64().is_some());
        assert!(
            record["counts"]["returned_items"].as_u64().is_some()
                || record["method"] == "structural.node"
        );
    }
    assert!(
        records
            .iter()
            .any(|record| record["method"] == method::HIERARCHY)
    );
    assert!(
        records
            .iter()
            .any(|record| record["method"] == "structural.node")
    );
}

#[test]
fn lifecycle_and_structural_session_conformance_is_exact_bounded_and_typed() {
    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata/ccsm/minimal.jsonl");
    let fixture = tempfile::tempdir().unwrap();
    assert!(
        Command::new("git")
            .args(["init", "--quiet"])
            .arg(fixture.path())
            .status()
            .unwrap()
            .success()
    );
    std::fs::copy(source, fixture.path().join("elements.scaffold.jsonl")).unwrap();
    let messages = [
        request(
            1,
            method::INITIALIZE,
            json!({"protocol_name":protocol::PROTOCOL_NAME,"supported_versions":protocol::SUPPORTED_VERSIONS,"client":PeerInfo{name:"conformance".into(),version:"1".into()},"capabilities":{}}),
        ),
        request(2, method::OPEN, json!({"input":"elements.scaffold.jsonl"})),
        request(
            3,
            method::HIERARCHY,
            json!({"session_id":"session-1","revision":1,"parent_id":"repo","page_size":20}),
        ),
        request(
            4,
            method::NODE,
            json!({"session_id":"session-1","revision":1,"id":"file:pkg/loader/ccsm.go","page_size":20}),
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
    assert_eq!(
        result(1)["negotiated_version"],
        json!({"major": 1, "minor": 2})
    );
    assert!(result(1)["capabilities"].get("workflows_v6").is_none());
    assert!(
        result(1)["capabilities"]["structural_operations"]
            .as_array()
            .unwrap()
            .iter()
            .any(|operation| operation["operation_id"] == "structural.node")
    );
    assert_eq!(result(2)["session_id"], "session-1");
    assert_eq!(result(2)["revision"], 1);

    let hierarchy = result(3);
    assert_eq!(hierarchy["truncated"], false);
    assert_eq!(hierarchy["revision"], 1);
    let packages = hierarchy["items"].as_array().unwrap();
    assert_eq!(packages.len(), 2);
    assert!(packages.iter().any(|item| item["id"] == "pkg:pkg/loader"));

    let node = &result(4)["data"];
    assert_eq!(node["id"], "file:pkg/loader/ccsm.go");
    assert_eq!(node["kind"], "file");
    assert_eq!(node["path"], "pkg/loader/ccsm.go");
    assert_eq!(node["language"], "go");
    assert_eq!(node["facts"]["loc"], 220);
}

#[test]
#[allow(clippy::too_many_lines)] // One framed lifecycle proves every directory projection from a generated scaffold.
fn directory_scaffold_round_trips_hierarchy_node_search_and_graph() {
    let fixture = tempfile::tempdir().unwrap();
    assert!(
        Command::new("git")
            .args(["init", "--quiet", "-b", "main"])
            .arg(fixture.path())
            .status()
            .unwrap()
            .success()
    );
    fs::write(
        fixture.path().join("Cargo.toml"),
        "[workspace]\nmembers=['org/app']\nresolver='3'\n",
    )
    .unwrap();
    fs::create_dir_all(fixture.path().join("org/app/src")).unwrap();
    fs::create_dir_all(fixture.path().join("docs")).unwrap();
    fs::write(
        fixture.path().join("org/app/Cargo.toml"),
        "[package]\nname='app'\nversion='0.1.0'\nedition='2024'\n",
    )
    .unwrap();
    fs::write(
        fixture.path().join("org/app/src/lib.rs"),
        "pub fn run() {}\n",
    )
    .unwrap();
    fs::write(fixture.path().join("docs/helper.go"), "package docs\n").unwrap();
    let elements = fixture.path().join(".elements");
    let output = generate_with_registry(
        fixture.path(),
        &ScaffoldOptions::default(),
        &elements.join("elements.registry.jsonl"),
    )
    .unwrap();
    write_artifact(&output, &elements.join("elements.scaffold.jsonl")).unwrap();

    let id = |kind, path: &str| {
        output
            .records
            .iter()
            .find_map(|record| match record {
                Record::Element(element)
                    if element.kind == kind
                        && element.semantic_locator.as_ref().is_some_and(|locator| {
                            locator.repo_relative_path == path
                                || (locator.repo_relative_path.is_empty()
                                    && locator.package_path == path)
                        }) =>
                {
                    Some(element.common.id.clone())
                }
                _ => None,
            })
            .unwrap_or_else(|| panic!("missing {kind:?} at {path}"))
    };
    let codebase = id(ElementKind::Codebase, "");
    let docs = id(ElementKind::Directory, "docs");
    let org = id(ElementKind::Directory, "org");
    let app_directory = id(ElementKind::Directory, "org/app");
    let package = id(ElementKind::Package, "org/app");
    let source = id(ElementKind::Directory, "org/app/src");
    let file = id(ElementKind::File, "org/app/src/lib.rs");
    let codebase_page_token =
        codebase
            .as_bytes()
            .iter()
            .fold(String::from("hierarchy-v2:1:"), |mut token, byte| {
                write!(token, "{byte:02x}").unwrap();
                token
            })
            + ":1";

    let messages = [
        request(
            1,
            method::INITIALIZE,
            json!({"protocol_name":protocol::PROTOCOL_NAME,"supported_versions":protocol::SUPPORTED_VERSIONS,"client":PeerInfo{name:"directory-conformance".into(),version:"1".into()},"capabilities":{"progressive_hierarchy":true}}),
        ),
        request(
            2,
            method::OPEN,
            json!({"input":".elements/elements.scaffold.jsonl"}),
        ),
        request(
            3,
            protocol::canonical_method::STRUCTURAL_SUMMARY,
            json!({"session_id":"session-1","revision":1,"page_size":1}),
        ),
        request(
            4,
            method::HIERARCHY,
            json!({"session_id":"session-1","revision":1,"parent_id":org,"page_size":20}),
        ),
        request(
            5,
            method::HIERARCHY,
            json!({"session_id":"session-1","revision":1,"parent_id":app_directory,"page_size":20}),
        ),
        request(
            6,
            method::HIERARCHY,
            json!({"session_id":"session-1","revision":1,"parent_id":package,"page_size":20}),
        ),
        request(
            7,
            method::NODE,
            json!({"session_id":"session-1","revision":1,"id":source,"page_size":20}),
        ),
        request(
            8,
            method::SEARCH,
            json!({"session_id":"session-1","revision":1,"query":"org/app/src","page_size":20}),
        ),
        request(
            9,
            method::GRAPH,
            json!({"session_id":"session-1","revision":1,"root_id":org,"depth":4,"kinds":["directory","package","file"],"page_size":20}),
        ),
        request(
            10,
            protocol::canonical_method::STRUCTURAL_SUMMARY,
            json!({"session_id":"session-1","revision":1,"parent_id":codebase,"page_size":1}),
        ),
        request(
            11,
            protocol::canonical_method::STRUCTURAL_SUMMARY,
            json!({
                "session_id":"session-1",
                "revision":1,
                "parent_id":codebase,
                "page_size":1,
                "page_token":codebase_page_token
            }),
        ),
        request(12, method::SHUTDOWN, json!({})),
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

    assert_eq!(result(3)["items"][0]["id"], codebase);
    assert_eq!(result(3)["items"][0]["kind"], "codebase");
    assert_eq!(result(3)["items"][0]["total_children"], 2);
    assert!(
        result(3)["items"][0]["children"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    assert_eq!(result(3)["truncated"], false);
    assert_eq!(result(4)["items"][0]["id"], app_directory);
    assert_eq!(result(5)["items"][0]["id"], package);
    assert_eq!(result(6)["items"][0]["id"], source);
    assert_eq!(result(10)["items"][0]["id"], docs);
    assert_eq!(result(10)["truncated"], true);
    assert!(result(10)["next_page_token"].is_string());
    assert_eq!(result(11)["items"][0]["id"], org);
    assert_eq!(result(11)["truncated"], false);
    assert!(result(11)["next_page_token"].is_null());
    let projected_ids = [
        result(3)["items"][0]["id"].as_str().unwrap(),
        result(10)["items"][0]["id"].as_str().unwrap(),
        result(11)["items"][0]["id"].as_str().unwrap(),
    ];
    assert_eq!(
        projected_ids.len(),
        projected_ids
            .into_iter()
            .collect::<std::collections::BTreeSet<_>>()
            .len()
    );
    assert!([10, 11].into_iter().all(|id| {
        result(id)["items"]
            .as_array()
            .unwrap()
            .iter()
            .all(|item| item["children"].as_array().unwrap().is_empty())
    }));
    let node = &result(7)["data"];
    assert_eq!(node["kind"], "directory");
    assert_eq!(node["path"], "org/app/src");
    assert_eq!(node["language"], "");
    assert_eq!(node["primary_parent_id"], package);
    assert_eq!(node["total_children"], 1);

    let search = result(8)["data"]["results"].as_array().unwrap();
    let directory = search.iter().find(|item| item["id"] == source).unwrap();
    assert_eq!(directory["kind"], "directory");
    assert_eq!(directory["primary_parent_id"], package);

    let graph = &result(9)["data"];
    assert_eq!(graph["nodes"].as_array().unwrap().len(), 5);
    assert!(
        graph["nodes"]
            .as_array()
            .unwrap()
            .iter()
            .any(|node| node["id"] == source && node["kind"] == "directory")
    );
    let containments = graph["containments"].as_array().unwrap();
    for (parent, child) in [
        (&org, &app_directory),
        (&app_directory, &package),
        (&package, &source),
        (&source, &file),
    ] {
        assert!(containments.iter().any(|edge| {
            edge["parent_id"] == *parent && edge["child_id"] == *child && edge["is_primary"] == true
        }));
    }
}
