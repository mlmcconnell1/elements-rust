use std::{
    fs,
    path::Path,
    process::Command,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use elements_app::{
    LazyDatasetContext,
    structural_cache::SourceInput,
    structural_cache::{SnapshotInput, StructuralCache},
};
use elements_schema::Record;
use tempfile::TempDir;

fn witness(value: char) -> String {
    format!("sha256:{}", value.to_string().repeat(64))
}

fn element() -> Record {
    serde_json::from_value(serde_json::json!({
        "record_type": "element",
        "id": "element:focus",
        "kind": "file",
        "name": "focus",
        "language": "rust",
        "semantic_locator": {
            "kind": "file",
            "language": "rust",
            "repo_relative_path": "src/focus.rs"
        }
    }))
    .expect("synthetic element")
}

fn signature(path: &Path) -> String {
    let metadata = fs::metadata(path).expect("scaffold metadata");
    let modified = metadata
        .modified()
        .expect("scaffold mtime")
        .duration_since(UNIX_EPOCH)
        .expect("scaffold mtime epoch");
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;

        format!(
            "metadata-v2:size:{};mtime:{}:{};ctime:{}:{};dev:{};ino:{}",
            metadata.len(),
            modified.as_secs(),
            modified.subsec_nanos(),
            metadata.ctime(),
            metadata.ctime_nsec(),
            metadata.dev(),
            metadata.ino(),
        )
    }
    #[cfg(not(unix))]
    format!(
        "metadata-v2-weak:size:{};mtime:{}:{}",
        metadata.len(),
        modified.as_secs(),
        modified.subsec_nanos()
    )
}

fn fixture(padding: usize, extra_nodes: usize, valid_scaffold: bool) -> TempDir {
    let root = tempfile::tempdir().expect("temporary cache root");
    Command::new("git")
        .args(["init", "-q"])
        .current_dir(root.path())
        .status()
        .expect("initialize fixture Git repository");
    fs::create_dir_all(root.path().join("src")).unwrap();
    fs::write(
        root.path().join("src/input.rs"),
        std::iter::repeat_n(b' ', padding).collect::<Vec<_>>(),
    )
    .unwrap();
    let elements = root.path().join(".elements");
    fs::create_dir_all(&elements).expect("elements directory");
    let scaffold = elements.join("elements.scaffold.jsonl");
    let mut records = vec![element()];
    records.extend((0..extra_nodes).map(|index| {
        serde_json::from_value(serde_json::json!({
            "record_type": "element",
            "id": format!("element:unrelated-{index:05}"),
            "kind": "file",
            "name": format!("unrelated-{index:05}"),
            "language": "rust",
            "semantic_locator": {
                "kind": "file",
                "language": "rust",
                "repo_relative_path": format!("src/unrelated-{index:05}.rs")
            }
        }))
        .expect("synthetic unrelated element")
    }));
    let mut bytes = records
        .iter()
        .map(|record| serde_json::to_string(record).expect("record JSON"))
        .collect::<Vec<_>>()
        .join("\n")
        .into_bytes();
    bytes.push(b'\n');
    bytes.extend(std::iter::repeat_n(
        if valid_scaffold { b' ' } else { b'x' },
        padding,
    ));
    fs::write(&scaffold, bytes).expect("scaffold payload");

    let mut cache = StructuralCache::open(elements.join("elements.structural.sqlite3"))
        .expect("open structural cache");
    let input = SnapshotInput {
        project_id: "project:lazy-cli".into(),
        source_content_witness: witness('1'),
        registry_content_witness: witness('2'),
        scaffold_content_witness: witness('3'),
        scaffold_file_signature: signature(&scaffold),
        observation_content_witness: witness('4'),
        extractor_registry_witness: witness('5'),
        extractor_config_witness: witness('6'),
        scaffold_schema_version: "elements.scaffold/8.0".into(),
        observation_schema_version: "elements.graph/1.0".into(),
        source_inputs: vec![SourceInput {
            relative_path: "src/input.rs".into(),
            identity_id: None,
            language: "rust".into(),
            content_witness: witness('7'),
            context_witness: witness('8'),
            extractor_version: "scaling-test/1".into(),
            config_witness: witness('9'),
            package_boundary_witness: witness('a'),
            facts_json: b"{}".to_vec(),
        }],
        scaffold_records: records,
    };
    cache.refresh(&input).expect("publish selected cache");
    root
}

fn high_degree_fixture(dependency_count: usize) -> TempDir {
    let root = tempfile::tempdir().expect("temporary high-degree root");
    let elements = root.path().join(".elements");
    fs::create_dir_all(&elements).unwrap();
    let scaffold = elements.join("elements.scaffold.jsonl");
    let mut records = vec![element()];
    for index in 0..dependency_count {
        records.push(
            serde_json::from_value(serde_json::json!({
                "record_type": "element",
                "id": format!("element:target-{index:04}"),
                "kind": "file",
                "name": format!("target-{index:04}"),
                "language": "rust",
                "semantic_locator": {
                    "kind": "file",
                    "language": "rust",
                    "repo_relative_path": format!("src/target-{index:04}.rs")
                }
            }))
            .unwrap(),
        );
        records.push(
            serde_json::from_value(serde_json::json!({
                "record_type": "dependency",
                "id": format!("dependency:focus-{index:04}"),
                "source": "element:focus",
                "target": format!("element:target-{index:04}"),
                "kind": "import"
            }))
            .unwrap(),
        );
    }
    let jsonl = records
        .iter()
        .map(|record| serde_json::to_string(record).unwrap())
        .collect::<Vec<_>>()
        .join("\n")
        + "\n";
    fs::write(&scaffold, jsonl).unwrap();
    let mut cache = StructuralCache::open(elements.join("elements.structural.sqlite3")).unwrap();
    cache
        .refresh(&SnapshotInput {
            project_id: "project:high-degree".into(),
            source_content_witness: witness('1'),
            registry_content_witness: witness('2'),
            scaffold_content_witness: witness('3'),
            scaffold_file_signature: signature(&scaffold),
            observation_content_witness: witness('4'),
            extractor_registry_witness: witness('5'),
            extractor_config_witness: witness('6'),
            scaffold_schema_version: "elements.scaffold/8.0".into(),
            observation_schema_version: "elements.graph/1.0".into(),
            source_inputs: Vec::new(),
            scaffold_records: records,
        })
        .unwrap();
    root
}

fn run_timed(root: &Path, args: &[&str]) -> (serde_json::Value, u64, u64) {
    let output = Command::new("strace")
        .args([
            "-qq",
            "-e",
            "trace=read",
            "-c",
            "/usr/bin/time",
            "-f",
            "%M",
            env!("CARGO_BIN_EXE_elr"),
        ])
        .args(args)
        .args(["--dataset"])
        .arg(root.join(".elements/elements.scaffold.jsonl"))
        .current_dir(root)
        .output()
        .expect("run timed elr");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    let rss = stderr
        .lines()
        .find_map(|line| line.trim().parse::<u64>().ok())
        .expect("time RSS output");
    let reads = stderr
        .lines()
        .find_map(|line| {
            let fields = line.split_whitespace().collect::<Vec<_>>();
            (fields.last() == Some(&"read")).then(|| fields.get(3)?.parse().ok())?
        })
        .expect("strace read count");
    (
        serde_json::from_slice(&output.stdout).expect("JSON response"),
        rss,
        reads,
    )
}

#[test]
fn indexed_cli_startup_does_not_parse_or_scale_with_scaffold_bytes() {
    let small = fixture(128 * 1024, 0, false);
    let large = fixture(8 * 1024 * 1024, 5_000, false);

    let started = SystemTime::now();
    let (small_node, small_rss, small_reads) = run_timed(small.path(), &["node", "element:focus"]);
    let small_elapsed = started.elapsed().unwrap_or(Duration::ZERO);
    let started = SystemTime::now();
    let (large_node, large_rss, large_reads) = run_timed(large.path(), &["node", "element:focus"]);
    let large_elapsed = started.elapsed().unwrap_or(Duration::ZERO);

    assert_eq!(small_node["result"]["id"], "element:focus");
    assert_eq!(large_node["result"]["id"], "element:focus");
    assert!(
        large_elapsed < small_elapsed.saturating_mul(8) + Duration::from_secs(2),
        "large scaffold startup scaled unexpectedly: small={small_elapsed:?}, large={large_elapsed:?}"
    );
    assert!(
        large_rss <= small_rss.saturating_add(32 * 1024),
        "large scaffold RSS scaled unexpectedly: small={small_rss} KiB, large={large_rss} KiB"
    );
    assert!(
        large_reads <= small_reads.saturating_add(64),
        "large scaffold read work scaled unexpectedly: small={small_reads}, large={large_reads}"
    );

    let (search, _, _) = run_timed(large.path(), &["search", "focus", "--limit", "1"]);
    assert_eq!(search["result"]["total_matches"], 1);
    let (graph, _, _) = run_timed(large.path(), &["graph", "element:focus"]);
    assert_eq!(graph["result"]["nodes"][0]["id"], "element:focus");
}

#[test]
#[cfg(unix)]
fn same_size_same_mtime_scaffold_replacement_rejects_the_cache() {
    let root = fixture(0, 0, true);
    let scaffold = root.path().join(".elements/elements.scaffold.jsonl");
    let original_metadata = fs::metadata(&scaffold).unwrap();
    let original = fs::read(&scaffold).unwrap();
    let replacement = String::from_utf8(original.clone())
        .unwrap()
        .replace("focus", "other")
        .into_bytes();
    assert_eq!(replacement.len(), original.len());
    fs::write(&scaffold, replacement).unwrap();
    let file = fs::OpenOptions::new().write(true).open(&scaffold).unwrap();
    file.set_times(std::fs::FileTimes::new().set_modified(original_metadata.modified().unwrap()))
        .unwrap();

    let lazy = LazyDatasetContext::load_with_repository(Some(&scaffold), root.path(), None)
        .expect("lazy context");
    assert!(lazy.selected_cache().is_none());
    let (search, _, _) = run_timed(root.path(), &["search", "focus", "--limit", "1"]);
    assert_eq!(search["result"]["total_matches"], 0);
}

#[test]
fn indexed_and_canonical_bounded_results_match() {
    let root = fixture(0, 8, true);
    let operations: &[&[&str]] = &[
        &["node", "element:focus"],
        &["search", "focus", "--limit", "4"],
        &["graph", "element:focus", "--limit", "8"],
    ];
    let indexed = operations
        .iter()
        .map(|args| run_timed(root.path(), args).0["result"].clone())
        .collect::<Vec<_>>();
    fs::rename(
        root.path().join(".elements/elements.structural.sqlite3"),
        root.path()
            .join(".elements/elements.structural.sqlite3.disabled"),
    )
    .unwrap();
    let canonical = operations
        .iter()
        .map(|args| run_timed(root.path(), args).0["result"].clone())
        .collect::<Vec<_>>();
    assert_eq!(indexed, canonical);
}

#[test]
fn indexed_node_pages_complete_high_degree_adjacency() {
    let root = high_degree_fixture(300);
    let args = [
        "node",
        "element:focus",
        "--limit",
        "128",
        "--byte-budget",
        "1048576",
    ];
    let (node, _, _) = run_timed(root.path(), &args);
    assert_eq!(node["result"]["total_dependencies"], 300);
    assert_eq!(node["result"]["fan_out"], 300);
    assert_eq!(
        node["result"]["dependencies"].as_array().unwrap().len(),
        128
    );
    assert_eq!(node["result"]["truncated"], true);
    fs::rename(
        root.path().join(".elements/elements.structural.sqlite3"),
        root.path()
            .join(".elements/elements.structural.sqlite3.disabled"),
    )
    .unwrap();
    let (canonical, _, _) = run_timed(root.path(), &args);
    assert_eq!(node["result"], canonical["result"]);
}
