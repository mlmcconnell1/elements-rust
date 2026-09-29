use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
};

use elements_app::robot_graph::{
    GraphFilter, indexed_cycles_response, indexed_graph_response,
    indexed_graph_response_cancellable,
};
use elements_app::robot_layers::{LayersOptions, layers};
use elements_app::structural_cache::{
    AdjacencyDirection, CacheErrorKind, SnapshotInput, SourceInput, StructuralCache,
};
use elements_app::{DatasetContext, freshness};
use elements_core::{ArchitectureModel, OrphanMode, Overlay};
use elements_schema::{ElementKind, Record, V6_SEMANTIC_GRAPH_SCHEMA_VERSION};
use rusqlite::Connection;
use tempfile::tempdir;

#[cfg(unix)]
fn scaffold_signature(path: &std::path::Path) -> String {
    use std::os::unix::fs::MetadataExt as _;

    let metadata = fs::metadata(path).unwrap();
    let modified = metadata
        .modified()
        .unwrap()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap();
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

fn witness(fill: char) -> String {
    format!("sha256:{}", fill.to_string().repeat(64))
}

fn source(path: &str) -> SourceInput {
    SourceInput {
        relative_path: path.into(),
        identity_id: Some(format!("element:{path}")),
        language: "rust".into(),
        content_witness: witness('a'),
        context_witness: witness('b'),
        extractor_version: "extractor/1".into(),
        config_witness: witness('c'),
        package_boundary_witness: witness('d'),
        facts_json: br#"{"facts":[]}"#.to_vec(),
    }
}

fn record(value: serde_json::Value) -> Record {
    serde_json::from_value(value).expect("valid structural record")
}

fn input() -> SnapshotInput {
    let package = record(serde_json::json!({
        "record_type": "element",
        "id": "element:package",
        "kind": "package",
        "name": "package"
    }));
    let file = record(serde_json::json!({
        "record_type": "element",
        "id": "element:one",
        "kind": "file",
        "name": "one",
        "summary": "Alpha needle",
        "tags": ["indexed"],
        "language": "rust",
        "semantic_locator": {
            "kind": "file",
            "language": "rust",
            "repo_relative_path": "src/one.rs"
        }
    }));
    let function = record(serde_json::json!({
        "record_type": "element",
        "id": "element:two",
        "kind": "function",
        "name": "two",
        "language": "rust",
        "semantic_locator": {
            "kind": "function",
            "language": "rust",
            "repo_relative_path": "src/two.rs"
        }
    }));
    let containment = record(serde_json::json!({
        "record_type": "containment",
        "id": "containment:package-one",
        "parent": "element:package",
        "child": "element:one",
        "is_primary": true,
        "containment_type": "file"
    }));
    let dependency = record(serde_json::json!({
        "record_type": "dependency",
        "id": "dependency:package-one",
        "source": "element:package",
        "target": "element:one",
        "kind": "call"
    }));
    SnapshotInput {
        project_id: "project:test".into(),
        source_content_witness: witness('1'),
        registry_content_witness: witness('2'),
        scaffold_content_witness: witness('3'),
        scaffold_file_signature: String::new(),
        observation_content_witness: witness('4'),
        extractor_registry_witness: witness('5'),
        extractor_config_witness: witness('6'),
        scaffold_schema_version: "elements.scaffold/8.0".into(),
        observation_schema_version: V6_SEMANTIC_GRAPH_SCHEMA_VERSION.into(),
        source_inputs: vec![source("src/one.rs")],
        scaffold_records: vec![package, file, function, containment, dependency],
    }
}

#[test]
fn indexed_queries_preserve_exact_records_and_page_from_storage() {
    let root = tempdir().unwrap();
    let mut cache = StructuralCache::open(root.path().join("cache.sqlite3")).unwrap();
    cache.refresh(&input()).unwrap();

    let by_path = cache.elements_by_path("src/one.rs").unwrap();
    assert_eq!(by_path.len(), 1);
    assert!(matches!(by_path[0], Record::Element(_)));
    let by_id = cache.element_by_id("element:one").unwrap().unwrap();
    assert_eq!(by_id, by_path[0]);
    let locator = match &by_id {
        Record::Element(element) => {
            serde_json::to_string(element.semantic_locator.as_ref().unwrap()).unwrap()
        }
        _ => unreachable!("element lookup returned a non-element"),
    };
    assert_eq!(cache.elements_by_locator(&locator).unwrap().len(), 1);
    assert_eq!(
        cache.primary_parent_id("element:one").unwrap().as_deref(),
        Some("element:package")
    );

    let page = cache.search_elements("needle", None, &[], 0, 1).unwrap();
    assert_eq!(page.total_matches, 1);
    assert_eq!(page.items.len(), 1);
    assert!(page.next_offset.is_none());
    let paged = cache.search_elements("src", None, &[], 0, 1).unwrap();
    assert_eq!(paged.total_matches, 2);
    assert_eq!(paged.items.len(), 1);
    assert_eq!(paged.next_offset, Some(1));

    let children = cache.children("element:package", 0, 1).unwrap();
    assert_eq!(children.total_matches, 1);
    assert!(matches!(children.items[0], Record::Containment(_)));
    let parents = cache.parents("element:one", 0, 1).unwrap();
    assert_eq!(parents.total_matches, 1);
    assert!(matches!(parents.items[0], Record::Containment(_)));
}

#[test]
fn indexed_search_page_preserves_visible_lineage_and_order() {
    let root = tempdir().unwrap();
    let mut cache = StructuralCache::open(root.path().join("cache.sqlite3")).unwrap();
    let mut base = input();
    base.source_inputs.push(source("src/two.rs"));
    cache.refresh(&base).unwrap();

    let initial = cache.search_elements("", None, &[], 0, 10).unwrap();
    let initial_ids = initial
        .items
        .iter()
        .map(|record| match record {
            Record::Element(element) => element.common.id.clone(),
            _ => panic!("search returned a non-element record"),
        })
        .collect::<Vec<_>>();
    assert_eq!(initial.total_matches, 3);
    assert_eq!(
        initial_ids,
        vec!["element:one", "element:package", "element:two"]
    );

    let mut layered = base.clone();
    layered.source_inputs[0].facts_json = br#"{"layered":true}"#.to_vec();
    layered.source_content_witness = witness('7');
    layered.scaffold_content_witness = witness('8');
    let layered_refresh = cache.refresh(&layered).unwrap();
    assert_eq!(
        cache
            .snapshot_lineage_depth(&layered_refresh.snapshot.snapshot_id)
            .unwrap(),
        1
    );
    let layered_page = cache.search_elements("", None, &[], 0, 10).unwrap();
    assert_eq!(layered_page.total_matches, initial.total_matches);
    assert_eq!(layered_page.items, initial.items);

    let mut changed = layered;
    changed
        .source_inputs
        .retain(|source| source.relative_path != "src/two.rs");
    changed.scaffold_records.retain(
        |record| !matches!(record, Record::Element(element) if element.common.id == "element:two"),
    );
    if let Some(Record::Element(element)) = changed.scaffold_records.iter_mut().find(
        |record| matches!(record, Record::Element(element) if element.common.id == "element:one"),
    ) {
        element.name = "one-replaced".into();
        element.summary = "Changed searchable value".into();
    }
    changed.source_inputs[0].content_witness = witness('d');
    changed.source_content_witness = witness('8');
    changed.scaffold_content_witness = witness('9');
    let refreshed = cache.refresh(&changed).unwrap();
    assert_eq!(
        cache
            .snapshot_lineage_depth(&refreshed.snapshot.snapshot_id)
            .unwrap(),
        2
    );

    let page = cache.search_elements("", None, &[], 0, 10).unwrap();
    let ids = page
        .items
        .iter()
        .map(|record| match record {
            Record::Element(element) => element.common.id.clone(),
            _ => panic!("search returned a non-element record"),
        })
        .collect::<Vec<_>>();
    assert_eq!(page.total_matches, 2);
    assert_eq!(ids, vec!["element:one", "element:package"]);
    assert_eq!(cache.element_by_id("element:two").unwrap(), None);
    let replaced = cache.element_by_id("element:one").unwrap().unwrap();
    assert_ne!(replaced, initial.items[0]);
    assert_eq!(
        cache
            .search_elements("changed searchable", None, &[], 0, 10)
            .unwrap()
            .items,
        vec![replaced]
    );
    assert!(
        cache
            .search_elements("Alpha needle", None, &[], 0, 10)
            .unwrap()
            .items
            .is_empty(),
        "a nonmatching child winner must hide a matching parent record"
    );
}

#[test]
#[allow(clippy::unicode_not_nfc)] // Kelvin sign proves Unicode folding can match ASCII queries.
fn indexed_search_preserves_unicode_case_folding_and_case_sensitive_prefixes() {
    let root = tempdir().unwrap();
    let mut input = input();
    input.scaffold_records.push(record(serde_json::json!({
        "record_type": "element",
        "id": "element:unicode",
        "kind": "file",
        "name": "Éclair",
        "summary": "Kelvin",
        "semantic_locator": {
            "kind": "file",
            "repo_relative_path": "Src/unicode.rs"
        }
    })));
    let mut cache = StructuralCache::open(root.path().join("cache.sqlite3")).unwrap();
    cache.refresh(&input).unwrap();

    assert_eq!(
        cache
            .search_elements("éCLAIR", None, &[], 0, 10)
            .unwrap()
            .total_matches,
        1
    );
    assert_eq!(
        cache
            .search_elements("kelvin", None, &[], 0, 10)
            .unwrap()
            .total_matches,
        1
    );
    assert_eq!(
        cache
            .search_elements("unicode", Some("src/"), &[], 0, 10)
            .unwrap()
            .total_matches,
        0
    );
    assert_eq!(
        cache
            .search_elements("unicode", Some("Src/"), &[], 0, 10)
            .unwrap()
            .total_matches,
        1
    );
    assert_eq!(
        cache
            .search_elements("", None, &[], 0, 10)
            .unwrap()
            .total_matches,
        4
    );
}

#[test]
fn indexed_summary_counts_are_grouped_deterministically() {
    let root = tempdir().unwrap();
    let mut cache = StructuralCache::open(root.path().join("cache.sqlite3")).unwrap();
    cache.refresh(&input()).unwrap();

    let counts = cache.summary_counts().unwrap().unwrap();
    assert_eq!(counts.total_nodes, 3);
    assert_eq!(counts.total_relationships, 2);
    assert_eq!(
        counts.node_kinds,
        BTreeMap::from([
            ("file".into(), 1),
            ("function".into(), 1),
            ("package".into(), 1)
        ])
    );
    assert_eq!(counts.languages, BTreeMap::from([("rust".into(), 2)]));
}

#[test]
fn refresh_persists_witness_bound_global_projections() {
    let root = tempdir().unwrap();
    let mut cache = StructuralCache::open(root.path().join("cache.sqlite3")).unwrap();
    cache.refresh(&input()).unwrap();

    for kind in ["summary", "cycles", "layers", "impact"] {
        let projection = cache
            .global_projection(kind)
            .unwrap()
            .unwrap_or_else(|| panic!("missing {kind} projection"));
        assert_eq!(projection.kind, kind);
        assert!(projection.content_witness.starts_with("sha256:"));
        assert!(serde_json::from_slice::<serde_json::Value>(&projection.json).is_ok());
    }
    let cycles = indexed_cycles_response(&cache, &GraphFilter::default())
        .unwrap()
        .unwrap();
    assert_eq!(cycles.cycle_count, 0);
    let cli_cycles = indexed_cycles_response(
        &cache,
        &GraphFilter {
            kinds: [ElementKind::File, ElementKind::Package]
                .into_iter()
                .collect(),
            ..GraphFilter::default()
        },
    )
    .unwrap()
    .unwrap();
    assert_eq!(cli_cycles.cycle_count, 0);
    assert!(
        indexed_cycles_response(
            &cache,
            &GraphFilter {
                limit: Some(1),
                ..GraphFilter::default()
            },
        )
        .unwrap()
        .is_none()
    );
}

#[test]
fn persisted_cli_projections_match_canonical_file_package_semantics() {
    let root = tempdir().unwrap();
    let mut cache = StructuralCache::open(root.path().join("cache.sqlite3")).unwrap();
    let snapshot_input = input();
    cache.refresh(&snapshot_input).unwrap();

    let model = ArchitectureModel::from_records(snapshot_input.scaffold_records.clone()).unwrap();
    let overlay = Overlay::build(&model, Vec::new(), OrphanMode::Warn).unwrap();
    let context = DatasetContext {
        artifact_root: std::path::PathBuf::from("/.elements-cache-projection"),
        repository_root: None,
        dataset_path: std::path::PathBuf::new(),
        annotation_path: std::path::PathBuf::new(),
        structural_freshness: freshness::structural_freshness(None, Some(&model)),
        model,
        overlay,
        identity_registry: None,
    };
    let canonical_layers = layers(
        &context,
        &LayersOptions {
            kinds: [ElementKind::File, ElementKind::Package]
                .into_iter()
                .collect(),
            scope: "all".into(),
            ..LayersOptions::default()
        },
    );
    let indexed_layers: serde_json::Value =
        serde_json::from_slice(&cache.global_projection("layers_cli").unwrap().unwrap().json)
            .unwrap();
    assert_eq!(
        indexed_layers,
        serde_json::to_value(canonical_layers).unwrap()
    );

    let canonical_cycles = elements_app::robot_graph::cycles_response(
        &context.model,
        &GraphFilter {
            kinds: [ElementKind::File, ElementKind::Package]
                .into_iter()
                .collect(),
            ..GraphFilter::default()
        },
    );
    let indexed_cycles: serde_json::Value =
        serde_json::from_slice(&cache.global_projection("cycles_cli").unwrap().unwrap().json)
            .unwrap();
    assert_eq!(
        indexed_cycles,
        serde_json::to_value(canonical_cycles).unwrap()
    );
}

#[test]
fn logical_witnesses_reject_valid_sqlite_projection_tampering() {
    fn tampered_cache(sql: &str) -> (tempfile::TempDir, StructuralCache) {
        let root = tempdir().unwrap();
        let path = root.path().join("cache.sqlite3");
        let mut cache = StructuralCache::open(&path).unwrap();
        cache.refresh(&input()).unwrap();
        drop(cache);
        let connection = Connection::open(&path).unwrap();
        connection.execute_batch(sql).unwrap();
        drop(connection);
        let cache = StructuralCache::open(&path).unwrap();
        (root, cache)
    }

    let (_root, cache) =
        tampered_cache("UPDATE elements SET name = 'tampered' WHERE element_id = 'element:one'");
    assert_eq!(
        cache.element_by_id("element:one").unwrap_err().kind(),
        CacheErrorKind::Corrupt
    );

    let (_root, cache) = tampered_cache(
        "UPDATE relationships SET target_id = 'element:two' WHERE relationship_id = 'dependency:package-one'",
    );
    assert_eq!(
        cache
            .relationship_by_id("dependency:package-one")
            .unwrap_err()
            .kind(),
        CacheErrorKind::Corrupt
    );

    let (_root, cache) = tampered_cache(
        "UPDATE adjacency SET target_id = 'element:two' WHERE relationship_id = 'dependency:package-one' AND direction = 'forward'",
    );
    assert_eq!(
        cache
            .adjacency_page("element:package", AdjacencyDirection::Forward, 0, 10)
            .unwrap_err()
            .kind(),
        CacheErrorKind::Corrupt
    );

    let (_root, cache) =
        tampered_cache("UPDATE paths SET element_id = 'element:two' WHERE path = 'src/one.rs'");
    assert_eq!(
        cache.elements_by_path("src/one.rs").unwrap_err().kind(),
        CacheErrorKind::Corrupt
    );

    let (_root, cache) = tampered_cache("UPDATE snapshots SET element_count = element_count + 1");
    assert_eq!(
        cache.summary_counts().unwrap_err().kind(),
        CacheErrorKind::Corrupt
    );
}

#[test]
fn indexed_adjacency_preserves_parallel_edges_and_reverse_cycles() {
    let root = tempdir().unwrap();
    let mut input = input();
    input.scaffold_records.extend([
        record(serde_json::json!({
            "record_type": "dependency",
            "id": "dependency:package-one-parallel",
            "source": "element:package",
            "target": "element:one",
            "kind": "import"
        })),
        record(serde_json::json!({
            "record_type": "dependency",
            "id": "dependency:one-package",
            "source": "element:one",
            "target": "element:package",
            "kind": "call"
        })),
    ]);
    let mut cache = StructuralCache::open(root.path().join("cache.sqlite3")).unwrap();
    cache.refresh(&input).unwrap();

    let forward = cache
        .adjacency_page("element:package", AdjacencyDirection::Forward, 0, 256)
        .unwrap();
    assert_eq!(forward.total_matches, 3);
    assert_eq!(
        forward
            .items
            .iter()
            .map(|row| row.relationship_id.as_str())
            .collect::<Vec<_>>(),
        vec![
            "containment:package-one",
            "dependency:package-one",
            "dependency:package-one-parallel"
        ]
    );
    let reverse = cache
        .adjacency_page("element:package", AdjacencyDirection::Reverse, 0, 256)
        .unwrap();
    assert_eq!(reverse.total_matches, 1);
    assert_eq!(reverse.items[0].relationship_id, "dependency:one-package");

    let filter = GraphFilter {
        kinds: BTreeSet::new(),
        allowed_ids: Some(BTreeSet::from([
            "element:one".into(),
            "element:package".into(),
        ])),
        anchor_id: Some("element:package".into()),
        ..GraphFilter::default()
    };
    assert!(indexed_cycles_response(&cache, &filter).unwrap().is_none());

    let graph = indexed_graph_response(&cache, &filter).unwrap().unwrap();
    assert_eq!(graph.nodes.len(), 2);
    assert_eq!(graph.edges.len(), 3);
    assert_eq!(graph.containments.len(), 1);
    assert_eq!(graph.nodes[0].id, "element:package");
}

#[test]
fn indexed_graph_checks_cancellation_before_materializing_a_frontier() {
    let root = tempdir().unwrap();
    let mut cache = StructuralCache::open(root.path().join("cache.sqlite3")).unwrap();
    cache.refresh(&input()).unwrap();
    let filter = GraphFilter {
        allowed_ids: Some(["element:package".into()].into_iter().collect()),
        anchor_id: Some("element:package".into()),
        ..GraphFilter::default()
    };
    let error = indexed_graph_response_cancellable(&cache, &filter, || true).unwrap_err();
    assert_eq!(error, "indexed graph query cancelled");
}

#[test]
#[cfg(unix)]
fn unchanged_refresh_repairs_identical_replacement_signature() {
    let root = tempdir().unwrap();
    let scaffold = root.path().join("elements.scaffold.jsonl");
    fs::write(&scaffold, b"identical authority bytes\n").unwrap();
    let mut input = input();
    input.scaffold_file_signature = scaffold_signature(&scaffold);
    let mut cache = StructuralCache::open(root.path().join("cache.sqlite3")).unwrap();
    cache.refresh(&input).unwrap();

    let replacement = root.path().join("replacement.scaffold.jsonl");
    fs::write(&replacement, b"identical authority bytes\n").unwrap();
    fs::rename(&replacement, &scaffold).unwrap();
    input.scaffold_file_signature = scaffold_signature(&scaffold);
    let refreshed = cache.refresh(&input).unwrap();

    assert_eq!(
        refreshed.work,
        elements_app::structural_cache::RefreshWork::default()
    );
    assert_eq!(
        refreshed.snapshot.scaffold_file_signature,
        input.scaffold_file_signature
    );
    assert!(cache.selected_snapshot_matches_scaffold(&scaffold).unwrap());

    let original = input.clone();
    fs::write(&scaffold, b"different authority bytes\n").unwrap();
    let mut changed = input.clone();
    changed.scaffold_content_witness = witness('f');
    changed.scaffold_file_signature = scaffold_signature(&scaffold);
    cache.refresh(&changed).unwrap();
    let replacement = root.path().join("restored.scaffold.jsonl");
    fs::write(&replacement, b"identical authority bytes\n").unwrap();
    fs::rename(&replacement, &scaffold).unwrap();
    let mut restored = original;
    restored.scaffold_file_signature = scaffold_signature(&scaffold);
    cache.refresh(&restored).unwrap();
    assert!(cache.selected_snapshot_matches_scaffold(&scaffold).unwrap());
}

#[test]
fn indexed_neighborhood_walks_deep_frontiers_with_a_bounded_id_queue() {
    let root = tempdir().unwrap();
    let mut input = input();
    input.scaffold_records.push(record(serde_json::json!({
        "record_type": "dependency",
        "id": "dependency:one-two",
        "source": "element:one",
        "target": "element:two",
        "kind": "call"
    })));
    let mut cache = StructuralCache::open(root.path().join("cache.sqlite3")).unwrap();
    cache.refresh(&input).unwrap();

    let neighborhood = cache
        .bounded_neighborhood("element:package", 2, 3, || false)
        .unwrap();
    assert_eq!(
        neighborhood,
        BTreeSet::from([
            "element:package".into(),
            "element:one".into(),
            "element:two".into(),
        ])
    );
    let error = cache
        .bounded_neighborhood("element:package", 2, 3, || true)
        .unwrap_err();
    assert_eq!(
        error.to_string(),
        "cache unavailable: indexed neighborhood query cancelled"
    );
}
