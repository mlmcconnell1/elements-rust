use std::{
    fs,
    path::Path,
    process::Command,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use elements_app::{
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
    format!(
        "size:{};mtime:{}:{}",
        metadata.len(),
        modified.as_secs(),
        modified.subsec_nanos()
    )
}

fn fixture(padding: usize) -> TempDir {
    let root = tempfile::tempdir().expect("temporary cache root");
    let elements = root.path().join(".elements");
    fs::create_dir_all(&elements).expect("elements directory");
    let scaffold = elements.join("elements.scaffold.jsonl");
    let record = serde_json::to_string(&element()).expect("record JSON");
    let mut bytes = format!("{record}\n").into_bytes();
    bytes.extend(std::iter::repeat_n(b'x', padding));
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
        source_inputs: Vec::<SourceInput>::new(),
        scaffold_records: vec![element()],
    };
    cache.refresh(&input).expect("publish selected cache");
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
    let small = fixture(128 * 1024);
    let large = fixture(8 * 1024 * 1024);

    let started = SystemTime::now();
    let (small_summary, small_rss, small_reads) = run_timed(small.path(), &["summary"]);
    let small_elapsed = started.elapsed().unwrap_or(Duration::ZERO);
    let started = SystemTime::now();
    let (large_summary, large_rss, large_reads) = run_timed(large.path(), &["summary"]);
    let large_elapsed = started.elapsed().unwrap_or(Duration::ZERO);

    assert_eq!(small_summary["result"]["total_nodes"], 1);
    assert_eq!(large_summary["result"]["total_nodes"], 1);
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

    let (node, _, _) = run_timed(large.path(), &["node", "element:focus"]);
    assert_eq!(node["result"]["id"], "element:focus");

    let (search, _, _) = run_timed(large.path(), &["search", "focus", "--limit", "1"]);
    assert_eq!(search["result"]["total_matches"], 1);
    let (graph, _, _) = run_timed(large.path(), &["graph", "element:focus"]);
    assert_eq!(graph["result"]["nodes"][0]["id"], "element:focus");
    let (layers, _, _) = run_timed(large.path(), &["layers", "--limit", "1"]);
    assert_eq!(layers["result"]["total_nodes"], 1);
}
