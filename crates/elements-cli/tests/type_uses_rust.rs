use std::{fs, path::Path, process::Command};

fn run(root: &Path, arguments: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_elr"))
        .current_dir(root)
        .args(arguments)
        .output()
        .expect("run elr")
}

fn write(root: &Path, path: &str, contents: &str) {
    let path = root.join(path);
    fs::create_dir_all(path.parent().expect("file parent")).expect("create directory");
    fs::write(path, contents).expect("write fixture");
}

fn type_id(root: &Path, path: &str) -> String {
    let content =
        fs::read_to_string(root.join(".elements/elements.scaffold.jsonl")).expect("read scaffold");
    content
        .lines()
        .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
        .find(|record| {
            record["kind"] == "type"
                && record["semantic_locator"]["repo_relative_path"] == path
                && record["semantic_locator"]["qualified_name"] == "Receipt"
        })
        .and_then(|record| record["id"].as_str().map(str::to_owned))
        .unwrap_or_else(|| panic!("no Receipt type identity for {path}"))
}

fn query(root: &Path, id: &str) -> serde_json::Value {
    let output = run(root, &["type-uses", id]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).expect("parse type-uses response")
}

fn machine_error(root: &Path, arguments: &[&str]) -> serde_json::Value {
    let output = run(root, arguments);
    assert!(!output.status.success(), "command unexpectedly succeeded");
    assert!(output.stdout.is_empty());
    serde_json::from_slice(&output.stderr).expect("parse machine error")
}

fn element_id(root: &Path, kind: &str, path: &str) -> String {
    fs::read_to_string(root.join(".elements/elements.scaffold.jsonl"))
        .expect("read scaffold")
        .lines()
        .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
        .find(|record| {
            record["kind"] == kind && record["semantic_locator"]["repo_relative_path"] == path
        })
        .and_then(|record| record["id"].as_str().map(str::to_owned))
        .unwrap_or_else(|| panic!("no {kind} identity for {path}"))
}

fn registered_fixture() -> tempfile::TempDir {
    let root = tempfile::tempdir().expect("temporary repository");
    write(
        root.path(),
        "Cargo.toml",
        "[workspace]\nmembers = [\"receipt-one\", \"receipt-two\", \"consumer\"]\nresolver = \"2\"\n",
    );
    for (directory, package) in [
        ("receipt-one", "receipt-one"),
        ("receipt-two", "receipt-two"),
    ] {
        write(
            root.path(),
            &format!("{directory}/Cargo.toml"),
            &format!("[package]\nname = \"{package}\"\nversion = \"0.1.0\"\nedition = \"2024\"\n"),
        );
        write(
            root.path(),
            &format!("{directory}/src/lib.rs"),
            "pub struct Receipt { pub value: u32 }\n",
        );
    }
    write(
        root.path(),
        "consumer/Cargo.toml",
        "[package]\nname = \"consumer\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n[dependencies]\nreceipt-one = { path = \"../receipt-one\" }\nreceipt-two = { path = \"../receipt-two\" }\n",
    );
    write(
        root.path(),
        "consumer/src/lib.rs",
        "use receipt_one::Receipt as One;\nuse receipt_two::Receipt as Two;\n\npub struct Stored { pub value: Vec<One> }\npub fn forward(value: Option<One>) -> Option<One> { value }\npub fn build() -> One { One { value: 1 } }\npub fn other() -> Two { Two { value: 2 } }\npub fn uncertain(value: Receipt) -> Receipt { value }\n",
    );

    let initialized = run(root.path(), &["init", "--project-id", "project:type-uses"]);
    assert!(initialized.status.success());
    let scaffolded = run(root.path(), &["scaffold"]);
    assert!(
        scaffolded.status.success(),
        "{}",
        String::from_utf8_lossy(&scaffolded.stderr)
    );

    root
}

fn assert_sites(root: &Path, one_id: &str, two_id: &str) {
    let one = query(root, one_id);
    let two = query(root, two_id);
    assert_eq!(one["target_id"], one_id);
    assert_eq!(two["target_id"], two_id);
    assert_eq!(one, query(root, one_id));

    let one_sites = one["groups"]
        .as_array()
        .expect("groups")
        .iter()
        .flat_map(|group| group["sites"].as_array().expect("sites"))
        .collect::<Vec<_>>();
    assert!(one_sites.iter().any(|site| {
        site["role"] == "accepts"
            && site["owner"]
                .as_str()
                .is_some_and(|owner| owner.ends_with("::forward"))
    }));
    assert!(one_sites.iter().any(|site| {
        site["role"] == "returns"
            && site["owner"]
                .as_str()
                .is_some_and(|owner| owner.ends_with("::forward"))
    }));
    assert!(one_sites.iter().any(|site| {
        site["role"] == "stores"
            && site["owner"]
                .as_str()
                .is_some_and(|owner| owner.ends_with("::Stored"))
    }));
    assert!(one_sites.iter().any(|site| {
        site["role"] == "constructs"
            && site["syntax"] == "struct_literal"
            && site["owner"]
                .as_str()
                .is_some_and(|owner| owner.ends_with("::build"))
    }));
    assert!(one_sites.iter().any(|site| {
        site["path"] == "consumer/src/lib.rs"
            && site["role"] == "returns"
            && site["owner"]
                .as_str()
                .is_some_and(|owner| owner.ends_with("::build"))
            && site["line"] == 6
            && site["column"] == 19
    }));
    assert!(one_sites.iter().any(|site| {
        site["path"] == "consumer/src/lib.rs"
            && site["role"] == "constructs"
            && site["owner"]
                .as_str()
                .is_some_and(|owner| owner.ends_with("::build"))
            && site["line"] == 6
            && site["column"] == 25
    }));
    assert!(
        one_sites
            .iter()
            .all(|site| site["path"] != "receipt-two/src/lib.rs")
    );
    assert!(two["groups"].as_array().is_some_and(|groups| {
        groups
            .iter()
            .flat_map(|group| group["sites"].as_array().unwrap())
            .any(|site| {
                site["role"] == "constructs"
                    && site["owner"]
                        .as_str()
                        .is_some_and(|owner| owner.ends_with("::other"))
            })
    }));
    assert!(one["unresolved"].as_array().is_some_and(|sites| {
        sites
            .iter()
            .any(|site| site["written"] == "Receipt" && site["confirmed"] == false)
    }));
}

#[test]
fn rust_type_uses_keep_package_identity_roles_and_read_only_determinism() {
    let root = registered_fixture();
    let one_id = type_id(root.path(), "receipt-one/src/lib.rs");
    let two_id = type_id(root.path(), "receipt-two/src/lib.rs");
    let source_file_id = element_id(root.path(), "file", "consumer/src/lib.rs");
    assert_ne!(one_id, two_id);
    let durable_before = [
        ".elements/elements.project.json",
        ".elements/elements.registry.jsonl",
        ".elements/elements.scaffold.jsonl",
        ".elements/elements.observations.jsonl",
    ]
    .map(|path| fs::read(root.path().join(path)).expect("read durable project state"));
    assert_sites(root.path(), &one_id, &two_id);
    let bounded = run(root.path(), &["type-uses", &one_id, "--limit", "1"]);
    assert!(
        bounded.status.success(),
        "{}",
        String::from_utf8_lossy(&bounded.stderr)
    );
    let bounded: serde_json::Value = serde_json::from_slice(&bounded.stdout).unwrap();
    assert_eq!(bounded["truncated"], true);
    let returned_count = bounded["groups"]
        .as_array()
        .unwrap()
        .iter()
        .map(|group| group["sites"].as_array().unwrap().len())
        .sum::<usize>()
        + bounded["unresolved"].as_array().unwrap().len();
    assert_eq!(returned_count, 1);

    let maximum = run(root.path(), &["type-uses", &one_id, "--limit", "1000"]);
    assert!(
        maximum.status.success(),
        "{}",
        String::from_utf8_lossy(&maximum.stderr)
    );
    let maximum: serde_json::Value = serde_json::from_slice(&maximum.stdout).unwrap();
    assert_eq!(maximum["truncated"], false);

    for limit in ["0", "1001"] {
        let rejected = run(root.path(), &["type-uses", &one_id, "--limit", limit]);
        assert!(!rejected.status.success(), "limit {limit} was accepted");
        assert!(rejected.stdout.is_empty());
    }

    let unknown = machine_error(root.path(), &["type-uses", "type:missing"]);
    assert_eq!(unknown["error"]["kind"], "not_found");
    let non_type = machine_error(root.path(), &["type-uses", &source_file_id]);
    assert_eq!(non_type["error"]["kind"], "unsupported");

    let durable_after = [
        ".elements/elements.project.json",
        ".elements/elements.registry.jsonl",
        ".elements/elements.scaffold.jsonl",
        ".elements/elements.observations.jsonl",
    ]
    .map(|path| fs::read(root.path().join(path)).expect("read durable project state"));
    assert_eq!(durable_before, durable_after);

    let mut changed_source = fs::read_to_string(root.path().join("consumer/src/lib.rs"))
        .expect("read source before staleness check");
    changed_source.push('\n');
    fs::write(root.path().join("consumer/src/lib.rs"), changed_source)
        .expect("change source after scaffold");
    let stale = machine_error(root.path(), &["type-uses", &one_id]);
    assert_eq!(stale["error"]["kind"], "stale_state");
}
