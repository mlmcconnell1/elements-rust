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
    let output = run(root, &["type-uses", id, "--repo", "."]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).expect("parse type-uses response")
}

#[test]
fn go_type_uses_resolve_package_aliases_and_preserve_uncertainty() {
    let root = tempfile::tempdir().expect("temporary repository");
    write(root.path(), "go.mod", "module example.com/app\n\ngo 1.23\n");
    write(
        root.path(),
        "one/receipt.go",
        "package one\ntype Receipt struct { Value string }\n",
    );
    write(
        root.path(),
        "two/receipt.go",
        "package two\ntype Receipt struct { Value int }\n",
    );
    write(
        root.path(),
        "consumer/use.go",
        "package consumer\nimport (\n onealias \"example.com/app/one\"\n twoalias \"example.com/app/two\"\n)\ntype Store struct {\n Item *onealias.Receipt\n Items []*onealias.Receipt\n}\nfunc Forward(value *onealias.Receipt) (*onealias.Receipt, error) {\n return Build(value), nil\n}\nfunc Build(value *onealias.Receipt) *onealias.Receipt {\n return &onealias.Receipt{}\n}\nfunc Other() twoalias.Receipt { return twoalias.Receipt{} }\nfunc Unclear() { _ = missing.Receipt{} }\n",
    );

    let initialized = run(
        root.path(),
        &["init", "--project-id", "project:type-uses-go"],
    );
    assert!(initialized.status.success());
    let scaffolded = run(root.path(), &["scaffold"]);
    assert!(
        scaffolded.status.success(),
        "{}",
        String::from_utf8_lossy(&scaffolded.stderr)
    );

    let one_id = type_id(root.path(), "one/receipt.go");
    let two_id = type_id(root.path(), "two/receipt.go");
    assert_ne!(one_id, two_id);
    let durable_before = [
        ".elements/elements.project.json",
        ".elements/elements.registry.jsonl",
        ".elements/elements.scaffold.jsonl",
        ".elements/elements.observations.jsonl",
    ]
    .map(|path| fs::read(root.path().join(path)).expect("read durable project state"));

    let one = query(root.path(), &one_id);
    let two = query(root.path(), &two_id);
    assert_eq!(one["target_id"], one_id);
    assert_eq!(two["target_id"], two_id);
    assert_eq!(one, query(root.path(), &one_id));

    let one_sites = one["groups"]
        .as_array()
        .expect("groups")
        .iter()
        .flat_map(|group| group["sites"].as_array().expect("sites"))
        .collect::<Vec<_>>();
    assert!(one_sites.iter().any(|site| {
        site["role"] == "accepts"
            && site["written"] == "onealias.Receipt"
            && site["owner"] == "Forward"
            && site["confirmed"] == true
            && site["path"] == "consumer/use.go"
            && site["line"] == 10
            && site["column"] == 21
    }));
    assert!(one_sites.iter().any(|site| {
        site["role"] == "returns" && site["owner"] == "Forward" && site["confirmed"] == true
    }));
    assert!(one_sites.iter().any(|site| {
        site["role"] == "stores" && site["owner"] == "Store" && site["confirmed"] == true
    }));
    assert!(one_sites.iter().any(|site| {
        site["role"] == "constructs" && site["owner"] == "Build" && site["confirmed"] == true
    }));
    assert!(
        one_sites
            .iter()
            .all(|site| site["written"] != "twoalias.Receipt")
    );
    assert!(one["unresolved"].as_array().is_some_and(|sites| {
        sites
            .iter()
            .any(|site| site["written"] == "missing.Receipt" && site["confirmed"] == false)
    }));
    assert!(two["groups"].as_array().is_some_and(|groups| {
        groups
            .iter()
            .flat_map(|group| group["sites"].as_array().unwrap())
            .any(|site| site["role"] == "constructs" && site["owner"] == "Other")
    }));

    let durable_after = [
        ".elements/elements.project.json",
        ".elements/elements.registry.jsonl",
        ".elements/elements.scaffold.jsonl",
        ".elements/elements.observations.jsonl",
    ]
    .map(|path| fs::read(root.path().join(path)).expect("read durable project state"));
    assert_eq!(durable_before, durable_after);
}
