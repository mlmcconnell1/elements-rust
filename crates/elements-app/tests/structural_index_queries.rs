use std::collections::BTreeMap;

use elements_app::structural_cache::{SnapshotInput, SourceInput, StructuralCache};
use elements_schema::{Record, V6_SEMANTIC_GRAPH_SCHEMA_VERSION};
use tempfile::tempdir;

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
