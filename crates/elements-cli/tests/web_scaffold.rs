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
    fs::create_dir_all(path.parent().expect("file parent")).expect("create parent");
    fs::write(path, contents).expect("write source");
}

fn git(root: &Path, arguments: &[&str]) {
    let output = Command::new("git")
        .arg("-C")
        .arg(root)
        .args(arguments)
        .output()
        .expect("run git");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

fn records(root: &Path) -> Vec<serde_json::Value> {
    fs::read_to_string(root.join(".elements/elements.scaffold.jsonl"))
        .expect("read scaffold")
        .lines()
        .map(|line| serde_json::from_str(line).expect("parse scaffold record"))
        .collect()
}

fn artifact_bytes(root: &Path) -> Vec<(String, Vec<u8>)> {
    [
        ".elements/elements.scaffold.jsonl",
        ".elements/elements.observations.jsonl",
        ".elements/elements.registry.jsonl",
    ]
    .into_iter()
    .map(|path| {
        (
            path.to_owned(),
            fs::read(root.join(path)).expect("read artifact"),
        )
    })
    .collect()
}

fn file_id(records: &[serde_json::Value], path: &str) -> String {
    records
        .iter()
        .find(|record| {
            record["kind"] == "file" && record["semantic_locator"]["repo_relative_path"] == path
        })
        .and_then(|record| record["id"].as_str())
        .expect("file Element")
        .to_owned()
}

#[test]
fn static_stylesheet_reads_are_exact_visible_and_repeatable() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    git(root, &["init", "-q"]);
    write(
        root,
        "concepts/review.mjs",
        r"
        import { readFileSync } from 'node:fs';
        const shared = readFileSync(new URL('./review.css', import.meta.url), 'utf8');
        readFileSync(new URL('./review.css', import.meta.url));
        readFileSync(new URL('./missing.css', import.meta.url));
    ",
    );
    write(root, "concepts/review.css", "body { color: black; }");
    write(
        root,
        "concepts/missing.css.js",
        "export const decoy = true;",
    );
    let invoke = |args: &[&str]| {
        let output = run(root, args);
        assert!(
            output.status.success(),
            "{args:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        serde_json::from_slice::<serde_json::Value>(&output.stdout).unwrap()
    };
    invoke(&["init", "--project-id", "project:style-read"]);
    invoke(&["scaffold", "--language", "javascript"]);
    assert!(
        !records(root)
            .iter()
            .any(|record| record["record_type"] == "dependency")
    );
    invoke(&["scaffold"]);
    let first = artifact_bytes(root);
    let rows = records(root);
    let edges: Vec<_> = rows
        .iter()
        .filter(|record| record["record_type"] == "dependency")
        .collect();
    assert_eq!(edges.len(), 1);
    assert_eq!(edges[0]["source"], file_id(&rows, "concepts/review.mjs"));
    assert_eq!(edges[0]["target"], file_id(&rows, "concepts/review.css"));
    assert_eq!(
        edges[0]["web_import_kind"]["bindings"],
        serde_json::json!(["style:read"])
    );
    assert_eq!(edges[0]["relationship_reference"]["tag"], "resource_read");
    let graph = invoke(&["graph", "concepts/review.css"]);
    assert!(
        graph["result"]["nodes"]
            .as_array()
            .unwrap()
            .iter()
            .any(|node| node["path"] == "concepts/review.mjs")
    );
    invoke(&["scaffold"]);
    assert_eq!(artifact_bytes(root), first);
    invoke(&["scaffold", "--check"]);
}

fn initialized_site() -> tempfile::TempDir {
    let root = tempfile::tempdir().expect("temporary repository");
    write(
        root.path(),
        "src/pages/home.astro",
        "---\nimport { load } from '../lib/load';\n---\n<main />\n",
    );
    write(
        root.path(),
        "src/lib/load.ts",
        "import { read } from './read.mjs';\nexport interface Payload { value: number }\nexport function load() { return read(); }\n",
    );
    write(
        root.path(),
        "src/lib/read.mjs",
        "export function read() { return 1; }\n",
    );
    write(
        root.path(),
        "src/other/read.ts",
        "export function ignored() {}\n",
    );
    write(root.path(), "src/lib/style.css", ".home { color: red; }\n");
    git(root.path(), &["init", "-q", "-b", "main"]);
    git(root.path(), &["config", "user.email", "test@example.com"]);
    git(root.path(), &["config", "user.name", "Test"]);
    git(root.path(), &["add", "."]);
    git(root.path(), &["commit", "-qm", "initial"]);

    let init = run(root.path(), &["init", "--project-id", "project:web-test"]);
    assert!(
        init.status.success(),
        "{}",
        String::from_utf8_lossy(&init.stderr)
    );
    let scaffold = run(
        root.path(),
        &[
            "scaffold",
            "--language",
            "astro",
            "--language",
            "typescript",
            "--language",
            "javascript",
        ],
    );
    assert!(
        scaffold.status.success(),
        "{}",
        String::from_utf8_lossy(&scaffold.stderr)
    );
    let initial = records(root.path());
    assert!(
        initial.iter().any(
            |record| record["semantic_locator"]["repo_relative_path"] == "src/pages/home.astro"
        )
    );
    assert!(
        initial
            .iter()
            .any(|record| record["semantic_locator"]["repo_relative_path"] == "src/lib/load.ts")
    );
    assert!(
        initial
            .iter()
            .any(|record| record["semantic_locator"]["repo_relative_path"] == "src/lib/read.mjs")
    );
    assert!(
        !initial
            .iter()
            .any(|record| record["semantic_locator"]["repo_relative_path"] == "src/lib/style.css")
    );

    let fresh = run(
        root.path(),
        &[
            "scaffold",
            "--language",
            "astro",
            "--language",
            "typescript",
            "--language",
            "javascript",
            "--check",
        ],
    );
    assert!(
        fresh.status.success(),
        "{}",
        String::from_utf8_lossy(&fresh.stderr)
    );

    root
}

#[test]
fn web_languages_scaffold_filter_and_reach_indexed_reads() {
    let root = initialized_site();
    let initial = records(root.path());
    let astro_id = file_id(&initial, "src/pages/home.astro");
    let ts_id = file_id(&initial, "src/lib/load.ts");
    let mjs_id = file_id(&initial, "src/lib/read.mjs");
    let duplicate_basename_id = file_id(&initial, "src/other/read.ts");
    assert_ne!(mjs_id, duplicate_basename_id);
    let artifacts_before_edit = artifact_bytes(root.path());
    write(
        root.path(),
        "src/lib/read.mjs",
        "export function read() { return 2; }\n",
    );
    let stale = run(
        root.path(),
        &[
            "scaffold",
            "--language",
            "astro",
            "--language",
            "typescript",
            "--language",
            "javascript",
            "--check",
        ],
    );
    assert!(!stale.status.success(), "edited source must stale --check");
    let current = run(root.path(), &["current", "--repo", "."]);
    assert!(
        current.status.success(),
        "{}",
        String::from_utf8_lossy(&current.stderr)
    );
    assert_eq!(artifact_bytes(root.path()), artifacts_before_edit);

    let impact = run(root.path(), &["impact", "--repo", "."]);
    assert!(
        impact.status.success(),
        "{}",
        String::from_utf8_lossy(&impact.stderr)
    );
    let impact: serde_json::Value = serde_json::from_slice(&impact.stdout).expect("impact JSON");
    assert!(impact.to_string().contains(&ts_id));

    assert_graph_and_type_support(root.path(), &initial);
    let refreshed = run(
        root.path(),
        &[
            "scaffold",
            "--language",
            "astro",
            "--language",
            "typescript",
            "--language",
            "javascript",
        ],
    );
    assert!(
        refreshed.status.success(),
        "{}",
        String::from_utf8_lossy(&refreshed.stderr)
    );
    let after = records(root.path());
    assert_eq!(file_id(&after, "src/pages/home.astro"), astro_id);
    assert_eq!(file_id(&after, "src/lib/load.ts"), ts_id);
    assert_eq!(file_id(&after, "src/lib/read.mjs"), mjs_id);
    assert_eq!(file_id(&after, "src/other/read.ts"), duplicate_basename_id);
}

fn assert_graph_and_type_support(root: &Path, initial: &[serde_json::Value]) {
    let graph = run(root, &["graph", "src/lib/load.ts", "--repo", "."]);
    assert!(
        graph.status.success(),
        "{}",
        String::from_utf8_lossy(&graph.stderr)
    );
    let graph: serde_json::Value = serde_json::from_slice(&graph.stdout).expect("graph JSON");
    assert!(
        graph["result"]["nodes"]
            .as_array()
            .is_some_and(|nodes| nodes.iter().any(|node| node["path"] == "src/lib/load.ts"))
    );
    assert!(
        graph["result"]["nodes"]
            .as_array()
            .is_some_and(|nodes| { nodes.iter().any(|node| node["path"] == "src/lib/read.mjs") })
    );

    let type_id = initial
        .iter()
        .find(|record| {
            record["kind"] == "interface"
                && record["semantic_locator"]["repo_relative_path"] == "src/lib/load.ts"
                && record["semantic_locator"]["qualified_name"] == "Payload"
        })
        .and_then(|record| record["id"].as_str())
        .expect("Payload interface Element");
    let type_uses = run(root, &["type-uses", type_id]);
    assert!(!type_uses.status.success());
    let error: serde_json::Value =
        serde_json::from_slice(&type_uses.stderr).expect("type-use error");
    assert_eq!(error["error"]["kind"], "unsupported");

    let capabilities = run(root, &["capabilities", "--repo", "."]);
    assert!(
        capabilities.status.success(),
        "{}",
        String::from_utf8_lossy(&capabilities.stderr)
    );
    let capabilities: serde_json::Value =
        serde_json::from_slice(&capabilities.stdout).expect("capabilities JSON");
    assert!(capabilities.to_string().contains("structural.type_uses"));
}
