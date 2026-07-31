use std::{fs, process::Command};

fn run(root: &std::path::Path, arguments: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_elements-rust"))
        .current_dir(root)
        .args(arguments)
        .output()
        .expect("run elements-rust")
}

#[test]
fn explicit_init_is_minimal_idempotent_and_enables_discovery_and_scaffold() {
    let root = tempfile::tempdir().unwrap();
    fs::write(
        root.path().join("Cargo.toml"),
        "[package]\nname='demo'\nversion='0.1.0'\n",
    )
    .unwrap();
    fs::create_dir(root.path().join("src")).unwrap();
    fs::write(root.path().join("src/lib.rs"), "pub fn demo() {}\n").unwrap();

    let first = run(root.path(), &["init", "--project-id", "project:demo"]);
    assert!(
        first.status.success(),
        "{}",
        String::from_utf8_lossy(&first.stderr)
    );
    assert!(first.stderr.is_empty());
    let response: serde_json::Value = serde_json::from_slice(&first.stdout).unwrap();
    assert_eq!(response["schema_version"], "elements.init/1.0");
    assert_eq!(response["status"], "initialized");
    assert_eq!(response["project_id"], "project:demo");
    assert_eq!(response["generated_project_id"], false);
    assert_eq!(response["artifacts"].as_array().unwrap().len(), 3);
    assert_eq!(
        fs::read_dir(root.path().join(".elements")).unwrap().count(),
        3
    );

    let second = run(root.path(), &["init", "--project-id", "project:demo"]);
    assert!(second.status.success());
    assert!(second.stderr.is_empty());
    let response: serde_json::Value = serde_json::from_slice(&second.stdout).unwrap();
    assert_eq!(response["status"], "already_initialized");

    let capabilities = run(root.path(), &["capabilities", "--contract-version", "6.0"]);
    assert!(
        capabilities.status.success(),
        "{}",
        String::from_utf8_lossy(&capabilities.stderr)
    );
    let capabilities: serde_json::Value = serde_json::from_slice(&capabilities.stdout).unwrap();
    assert_eq!(capabilities["project_id"], "project:demo");

    let scaffold = run(root.path(), &["scaffold"]);
    assert!(
        scaffold.status.success(),
        "{}",
        String::from_utf8_lossy(&scaffold.stderr)
    );
    assert!(
        root.path()
            .join(".elements/elements.scaffold.jsonl")
            .is_file()
    );
    assert!(
        root.path()
            .join(".elements/elements.registry.jsonl")
            .is_file()
    );
}

#[test]
fn init_refuses_implicit_identity_partial_state_and_conflicts_without_mutation() {
    let root = tempfile::tempdir().unwrap();
    let missing_identity = run(root.path(), &["init"]);
    assert!(!missing_identity.status.success());
    assert!(!root.path().join(".elements").exists());

    fs::create_dir(root.path().join(".elements")).unwrap();
    fs::write(
        root.path().join(".elements/elements.project.json"),
        "{\"schema_version\":\"elements.project/1.0\",\"provider\":\"elements\",\"project_id\":\"project:demo\"}\n",
    )
    .unwrap();
    let partial = run(root.path(), &["init", "--project-id", "project:demo"]);
    assert!(!partial.status.success());
    assert!(partial.stdout.is_empty());
    let error: serde_json::Value = serde_json::from_slice(&partial.stderr).unwrap();
    assert_eq!(error["error"]["kind"], "conflict");
    assert_eq!(
        fs::read_dir(root.path().join(".elements")).unwrap().count(),
        1
    );
}

#[test]
fn generated_identity_requires_opt_in_and_is_reported() {
    let root = tempfile::tempdir().unwrap();
    let output = run(root.path(), &["init", "--generate-project-id"]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let response: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(response["generated_project_id"], true);
    assert!(
        response["project_id"]
            .as_str()
            .unwrap()
            .starts_with("project:")
    );
}
