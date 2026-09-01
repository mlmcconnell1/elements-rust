use std::{
    collections::BTreeSet,
    fs,
    path::Path,
    time::{Duration, Instant},
};

use elements_app::structural_cache::{
    AdjacencyDirection, ExtractionInvalidation, InvalidationReason, InvalidationScope, RefreshWork,
    SnapshotInput, SourceInput, StructuralCache,
};
use elements_core::ArchitectureModel;
use elements_schema::{Record, V6_SEMANTIC_GRAPH_SCHEMA_VERSION};
use rusqlite::Connection;
use tempfile::tempdir;

const LARGE_NODE_COUNT: usize = 2_000;
const LARGE_EDGE_COUNT: usize = 6_000;
const PAGE_SIZE: u64 = 256;
const PAGE_SIZE_USIZE: usize = 256;
const MAX_REGRESSION_CACHE_BYTES: u64 = 128 * 1024 * 1024;
const MAX_REGRESSION_PEAK_RSS_BYTES: u64 = 1024 * 1024 * 1024;

fn witness(seed: usize) -> String {
    format!("sha256:{seed:064x}")
}

fn record(value: serde_json::Value) -> Record {
    serde_json::from_value(value).expect("synthetic structural record must decode")
}

fn synthetic_input(node_count: usize, edge_count: usize) -> SnapshotInput {
    let mut source_inputs = Vec::with_capacity(node_count);
    let mut records = Vec::with_capacity(1 + node_count * 2 + edge_count);
    records.push(record(serde_json::json!({
        "record_type": "element",
        "id": "element:root",
        "kind": "package",
        "name": "synthetic"
    })));

    for index in 0..node_count {
        let id = format!("element:node-{index:05}");
        let path = format!("src/node-{index:05}.rs");
        let package = if index < node_count / 2 {
            "package-a"
        } else {
            "package-b"
        };
        records.push(record(serde_json::json!({
            "record_type": "element",
            "id": id,
            "kind": "file",
            "name": format!("node-{index:05}"),
            "language": "rust",
            "summary": format!("synthetic searchable node {index:05}"),
            "semantic_locator": {
                "kind": "file",
                "language": "rust",
                "package_path": package,
                "repo_relative_path": path
            }
        })));
        records.push(record(serde_json::json!({
            "record_type": "containment",
            "id": format!("containment:root-{index:05}"),
            "parent": "element:root",
            "child": format!("element:node-{index:05}"),
            "is_primary": true,
            "containment_type": "file"
        })));
        source_inputs.push(SourceInput {
            relative_path: path.clone(),
            identity_id: Some(format!("element:node-{index:05}")),
            language: "rust".into(),
            content_witness: witness(100_000 + index),
            context_witness: witness(200_000 + index / 2),
            extractor_version: "synthetic-extractor/1".into(),
            config_witness: witness(300_000),
            package_boundary_witness: witness(if package == "package-a" {
                400_000
            } else {
                400_001
            }),
            facts_json: serde_json::to_vec(&serde_json::json!({
                "path": path,
                "package": package,
                "declarations": [format!("node_{index:05}")]
            }))
            .expect("synthetic facts must serialize"),
        });
    }

    for index in 0..edge_count {
        let source = index % node_count;
        let target = (source + 1 + (index * 17) % (node_count - 1)) % node_count;
        records.push(record(serde_json::json!({
            "record_type": "dependency",
            "id": format!("dependency:{index:05}"),
            "source": format!("element:node-{source:05}"),
            "target": format!("element:node-{target:05}"),
            "kind": if index % 2 == 0 { "import" } else { "call" }
        })));
    }

    SnapshotInput {
        project_id: "project:synthetic-cache-regression".into(),
        source_content_witness: witness(1),
        registry_content_witness: witness(2),
        scaffold_content_witness: witness(3),
        scaffold_file_signature: String::new(),
        observation_content_witness: witness(4),
        extractor_registry_witness: witness(5),
        extractor_config_witness: witness(6),
        scaffold_schema_version: "elements.scaffold/8.0".into(),
        observation_schema_version: V6_SEMANTIC_GRAPH_SCHEMA_VERSION.into(),
        source_inputs,
        scaffold_records: records,
    }
}

fn collect_elements(cache: &StructuralCache) -> Vec<Record> {
    let mut all = Vec::new();
    let mut offset = 0;
    loop {
        let page = cache
            .elements_page(offset, PAGE_SIZE)
            .expect("indexed element page");
        assert!(page.items.len() <= PAGE_SIZE_USIZE);
        all.extend(page.items);
        let Some(next) = page.next_offset else {
            assert_eq!(all.len() as u64, page.total_matches);
            break;
        };
        assert_eq!(next, all.len() as u64);
        offset = next;
    }
    all
}

fn collect_relationships(cache: &StructuralCache) -> Vec<Record> {
    let mut all = Vec::new();
    let mut offset = 0;
    loop {
        let page = cache
            .relationships_page(offset, PAGE_SIZE)
            .expect("indexed relationship page");
        assert!(page.items.len() <= PAGE_SIZE_USIZE);
        all.extend(page.items);
        let Some(next) = page.next_offset else {
            assert_eq!(all.len() as u64, page.total_matches);
            break;
        };
        assert_eq!(next, all.len() as u64);
        offset = next;
    }
    all
}

fn relationship_ids(records: impl IntoIterator<Item = Record>) -> Vec<String> {
    records
        .into_iter()
        .filter_map(|record| match record {
            Record::Containment(value) => Some(value.common.id),
            Record::Dependency(value) => Some(value.common.id),
            _ => None,
        })
        .collect()
}

fn adjacency_projection(cache: &StructuralCache, element_id: &str) -> Vec<(String, u64)> {
    cache
        .adjacency_page(element_id, AdjacencyDirection::Forward, 0, u64::MAX)
        .unwrap()
        .items
        .into_iter()
        .map(|row| (row.relationship_id, row.ordinal))
        .collect()
}

fn canonical_record_set(records: impl IntoIterator<Item = Record>) -> BTreeSet<String> {
    records
        .into_iter()
        .map(|record| serde_json::to_string(&record).expect("record must serialize"))
        .collect()
}

fn cache_bytes(path: &Path) -> u64 {
    ["", "-wal", "-shm"]
        .into_iter()
        .map(|suffix| {
            fs::metadata(format!("{}{}", path.display(), suffix))
                .map_or(0, |metadata| metadata.len())
        })
        .sum()
}

fn peak_rss_bytes() -> Option<u64> {
    let status = fs::read_to_string("/proc/self/status").ok()?;
    status.lines().find_map(|line| {
        let value = line.strip_prefix("VmHWM:")?.split_whitespace().next()?;
        value.parse::<u64>().ok().map(|kib| kib * 1024)
    })
}

fn source_key_set(
    cache: &StructuralCache,
    input: &SnapshotInput,
) -> Vec<elements_app::structural_cache::ExtractionKey> {
    input
        .source_inputs
        .iter()
        .map(|source| cache.extraction_key(input, source).expect("source key"))
        .collect()
}

#[test]
#[allow(clippy::too_many_lines)] // One matrix keeps all cold/warm/delta evidence together.
fn large_cache_refresh_reopen_delta_and_query_regression_is_bounded() {
    let root = tempdir().unwrap();
    let path = root.path().join(".elements/elements.structural.sqlite3");
    let input = synthetic_input(LARGE_NODE_COUNT, LARGE_EDGE_COUNT);
    let canonical = ArchitectureModel::from_records(input.scaffold_records.clone())
        .expect("synthetic canonical model");

    let started = Instant::now();
    let cold = StructuralCache::rebuild(&path, &input).expect("cold cache rebuild");
    let cold_rebuild = started.elapsed();
    let cache = StructuralCache::open(&path).expect("open cold cache");
    let base_snapshot = cache
        .selected_snapshot()
        .expect("selected snapshot")
        .expect("cold rebuild selected a snapshot");
    assert_eq!(base_snapshot.element_count, LARGE_NODE_COUNT as u64 + 1);
    assert_eq!(
        base_snapshot.relationship_count,
        LARGE_EDGE_COUNT as u64 + LARGE_NODE_COUNT as u64
    );
    assert_eq!(cold.snapshot, base_snapshot);

    let started = Instant::now();
    drop(cache);
    let mut cache = StructuralCache::open(&path).expect("warm cache open");
    let warm_open = started.elapsed();
    assert!(
        warm_open < cold_rebuild / 10,
        "warm cache open must remain independent of full snapshot validation"
    );
    assert_eq!(
        cache.selected_snapshot().unwrap(),
        Some(base_snapshot.clone())
    );

    let started = Instant::now();
    let unchanged = cache.refresh(&input).expect("unchanged refresh");
    let unchanged_refresh = started.elapsed();
    assert_eq!(unchanged.snapshot, base_snapshot);
    assert!(unchanged.checkpointed);
    assert_eq!(unchanged.work, RefreshWork::default());
    assert!(
        unchanged_refresh < cold_rebuild / 10,
        "unchanged refresh must short-circuit before model and row staging"
    );

    let source_keys = source_key_set(&cache, &input);
    assert_eq!(source_keys.len(), LARGE_NODE_COUNT);
    assert!(
        source_keys
            .iter()
            .all(|key| cache.lookup_extraction(key).unwrap().is_some())
    );

    let started = Instant::now();
    let search = cache
        .search_elements("searchable", None, &[], 0, PAGE_SIZE)
        .expect("bounded indexed search");
    let search_query = started.elapsed();
    assert_eq!(search.total_matches, LARGE_NODE_COUNT as u64);
    assert_eq!(search.items.len(), PAGE_SIZE_USIZE);
    assert_eq!(search.next_offset, Some(PAGE_SIZE));

    let started = Instant::now();
    let exact = cache
        .element_by_id("element:node-01000")
        .expect("exact indexed lookup")
        .expect("synthetic node exists");
    let exact_query = started.elapsed();
    assert!(matches!(exact, Record::Element(_)));

    let indexed_elements = collect_elements(&cache);
    let indexed_relationships = collect_relationships(&cache);
    let indexed_records = indexed_elements.into_iter().chain(indexed_relationships);
    assert_eq!(
        canonical_record_set(indexed_records),
        canonical_record_set(canonical.records().cloned()),
        "paged cache records must preserve legacy model semantics"
    );
    assert_eq!(canonical.element_ids().count(), LARGE_NODE_COUNT + 1);
    let bytes_before_delta = cache_bytes(&path);

    let mut delta = input.clone();
    delta.source_inputs[0].content_witness = witness(900_000);
    delta.source_inputs[0].facts_json = br#"{"changed":true}"#.to_vec();
    if let Some(Record::Element(element)) = delta.scaffold_records.iter_mut().find(|record| {
        matches!(record, Record::Element(element) if element.common.id == "element:node-00000")
    }) {
        element.name = "node-00000-changed".into();
    }
    delta.source_content_witness = witness(7);
    delta.scaffold_content_witness = witness(8);

    let old_changed_key = source_keys[0].clone();
    let new_changed_key = cache
        .extraction_key(&delta, &delta.source_inputs[0])
        .expect("changed source key");
    assert!(cache.lookup_extraction(&new_changed_key).unwrap().is_none());
    assert!(cache.lookup_extraction(&source_keys[1]).unwrap().is_some());

    let started = Instant::now();
    let changed = cache.refresh(&delta).expect("small delta refresh");
    let delta_refresh = started.elapsed();
    assert_ne!(changed.snapshot.snapshot_id, base_snapshot.snapshot_id);
    assert_eq!(changed.work.extracted_files, 1);
    assert_eq!(changed.work.staged_source_rows, 1);
    assert_eq!(changed.work.staged_element_rows, 1);
    assert_eq!(changed.work.staged_relationship_rows, 0);
    assert_eq!(changed.work.staged_locator_rows, 0);
    assert_eq!(changed.work.staged_path_rows, 0);
    assert_eq!(changed.work.staged_adjacency_rows, 0);
    assert_eq!(changed.work.deleted_snapshot_rows, 0);
    assert_eq!(
        changed.work.invalidation_scope,
        elements_app::structural_cache::InvalidationScope::File
    );
    assert!(!changed.work.global_relationship_resolution);
    assert!(
        delta_refresh < cold_rebuild,
        "one-file delta must stay below cold rebuild time"
    );
    assert!(cache.lookup_extraction(&old_changed_key).unwrap().is_some());
    assert!(cache.lookup_extraction(&new_changed_key).unwrap().is_some());
    assert_eq!(
        cache
            .element_by_id("element:node-00000")
            .unwrap()
            .and_then(|record| match record {
                Record::Element(element) => Some(element.name),
                _ => None,
            })
            .as_deref(),
        Some("node-00000-changed")
    );
    let changed_canonical = ArchitectureModel::from_records(delta.scaffold_records.clone())
        .expect("changed synthetic canonical model");
    assert_eq!(
        canonical_record_set(
            collect_elements(&cache)
                .into_iter()
                .chain(collect_relationships(&cache))
        ),
        canonical_record_set(changed_canonical.records().cloned()),
        "one-file delta must preserve the exact canonical snapshot projection"
    );

    let bytes_after_delta = cache_bytes(&path);
    assert!(
        bytes_before_delta > 0,
        "cache must have measurable on-disk storage"
    );
    assert!(bytes_after_delta <= MAX_REGRESSION_CACHE_BYTES);
    assert!(
        bytes_after_delta <= bytes_before_delta.saturating_mul(4),
        "one-file refresh must stay within the documented retained-snapshot storage ceiling"
    );
    if let Some(peak_rss) = peak_rss_bytes() {
        assert!(peak_rss <= MAX_REGRESSION_PEAK_RSS_BYTES);
    }
    eprintln!(
        "elements.structural-cache-regression/1.0 {}",
        serde_json::json!({
            "nodes": LARGE_NODE_COUNT + 1,
            "relationships": LARGE_EDGE_COUNT + LARGE_NODE_COUNT,
            "cold_rebuild_ms": cold_rebuild.as_secs_f64() * 1000.0,
            "warm_open_ms": warm_open.as_secs_f64() * 1000.0,
            "unchanged_refresh_ms": unchanged_refresh.as_secs_f64() * 1000.0,
            "delta_refresh_ms": delta_refresh.as_secs_f64() * 1000.0,
            "search_query_ms": search_query.as_secs_f64() * 1000.0,
            "exact_query_ms": exact_query.as_secs_f64() * 1000.0,
            "cache_bytes_before_delta": bytes_before_delta,
            "cache_bytes_after_delta": bytes_after_delta,
            "peak_rss_bytes": peak_rss_bytes(),
            "page_size": PAGE_SIZE,
            "host_name": std::env::var("HOSTNAME").unwrap_or_else(|_| "unknown".into()),
            "host_platform": format!("{}-{}", std::env::consts::OS, std::env::consts::ARCH),
            "build_profile": if cfg!(debug_assertions) { "debug" } else { "release" }
        })
    );
    if !cfg!(debug_assertions) {
        assert!(
            unchanged_refresh < cold_rebuild / 10,
            "release unchanged refresh budget exceeded on recorded host"
        );
        assert!(
            delta_refresh < cold_rebuild / 2,
            "release one-file delta budget exceeded on recorded host"
        );
    }
}

#[test]
fn package_boundary_changes_invalidate_the_complete_package_only() {
    let root = tempdir().unwrap();
    let path = root.path().join("cache.sqlite3");
    let input = synthetic_input(12, 8);
    let mut cache = StructuralCache::open(&path).unwrap();
    cache.refresh(&input).unwrap();
    let old_keys = source_key_set(&cache, &input);

    let mut changed = input.clone();
    for (index, source) in changed.source_inputs.iter_mut().enumerate() {
        if index < 6 {
            source.package_boundary_witness = witness(500_000);
        }
    }
    changed.source_content_witness = witness(9);
    let new_keys = source_key_set(&cache, &changed);
    for index in 0..changed.source_inputs.len() {
        let invalidation = new_keys[index].invalidation_against(&old_keys[index]);
        if index < 6 {
            assert_eq!(
                invalidation,
                ExtractionInvalidation {
                    scope: InvalidationScope::Package,
                    reason: InvalidationReason::DependencyContextChanged,
                }
            );
            assert!(cache.lookup_extraction(&new_keys[index]).unwrap().is_none());
        } else {
            assert_eq!(
                invalidation,
                ExtractionInvalidation {
                    scope: InvalidationScope::None,
                    reason: InvalidationReason::Unchanged,
                }
            );
            assert!(cache.lookup_extraction(&new_keys[index]).unwrap().is_some());
        }
    }
    let refreshed = cache.refresh(&changed).unwrap();
    assert_eq!(refreshed.work.extracted_files, 6);
    assert_eq!(refreshed.work.staged_source_rows, 6);
    assert_eq!(refreshed.work.staged_element_rows, 0);
    assert_eq!(refreshed.work.staged_relationship_rows, 0);
    assert_eq!(refreshed.work.staged_locator_rows, 0);
    assert_eq!(refreshed.work.staged_path_rows, 0);
    assert_eq!(refreshed.work.staged_adjacency_rows, 0);
    assert_eq!(refreshed.work.deleted_snapshot_rows, 0);
    assert_eq!(
        refreshed.work.invalidation_scope,
        elements_app::structural_cache::InvalidationScope::Package
    );
    assert!(!refreshed.work.global_relationship_resolution);
    assert_eq!(
        cache
            .selected_snapshot()
            .unwrap()
            .unwrap()
            .source_input_count,
        12
    );
}

#[test]
fn relationship_membership_changes_rebuild_global_ordinals() {
    let root = tempdir().unwrap();
    let path = root.path().join("cache.sqlite3");
    let input = synthetic_input(32, 300);
    let mut cache = StructuralCache::open(&path).unwrap();
    cache.refresh(&input).unwrap();

    let mut added = input.clone();
    added.scaffold_records.push(record(serde_json::json!({
        "record_type": "dependency",
        "id": "dependency:00000-early",
        "source": "element:node-00000",
        "target": "element:node-00001",
        "kind": "call"
    })));
    added.source_inputs[0].content_witness = witness(800_000);
    added.source_content_witness = witness(800_001);
    added.scaffold_content_witness = witness(800_002);
    let refreshed = cache.refresh(&added).unwrap();
    assert!(refreshed.work.global_relationship_resolution);
    assert_eq!(
        refreshed.work.invalidation_scope,
        InvalidationScope::Snapshot
    );
    let clean_path = root.path().join("clean-added.sqlite3");
    StructuralCache::rebuild(&clean_path, &added).unwrap();
    let clean = StructuralCache::open(&clean_path).unwrap();
    assert_eq!(
        relationship_ids(collect_relationships(&cache)),
        relationship_ids(collect_relationships(&clean))
    );
    assert_eq!(
        adjacency_projection(&cache, "element:node-00000"),
        adjacency_projection(&clean, "element:node-00000")
    );

    let mut removed = added.clone();
    removed.scaffold_records.retain(|record| {
        !matches!(record, Record::Dependency(value) if value.common.id == "dependency:00000")
    });
    removed.source_inputs[0].content_witness = witness(800_003);
    removed.source_content_witness = witness(800_004);
    removed.scaffold_content_witness = witness(800_005);
    let refreshed = cache.refresh(&removed).unwrap();
    assert!(refreshed.work.global_relationship_resolution);
    let clean_path = root.path().join("clean-removed.sqlite3");
    StructuralCache::rebuild(&clean_path, &removed).unwrap();
    let clean = StructuralCache::open(&clean_path).unwrap();
    assert_eq!(
        relationship_ids(collect_relationships(&cache)),
        relationship_ids(collect_relationships(&clean))
    );
    assert_eq!(
        adjacency_projection(&cache, "element:node-00000"),
        adjacency_projection(&clean, "element:node-00000")
    );
}

#[test]
fn long_delta_history_is_flattened_at_the_lineage_bound() {
    let root = tempdir().unwrap();
    let path = root.path().join("cache.sqlite3");
    let input = synthetic_input(8, 4);
    let mut cache = StructuralCache::open(&path).unwrap();
    cache.refresh(&input).unwrap();

    let mut changed = input.clone();
    for revision in 1..=elements_app::structural_cache::MAX_SNAPSHOT_LINEAGE_DEPTH + 1 {
        let revision = usize::try_from(revision).unwrap();
        if revision == 1 {
            changed.scaffold_records.push(record(serde_json::json!({
                "record_type": "dependency",
                "id": "dependency:00000-early",
                "source": "element:node-00000",
                "target": "element:node-00001",
                "kind": "call"
            })));
        }
        changed.source_inputs[0].content_witness = witness(700_000 + revision);
        changed.source_inputs[0].facts_json = serde_json::to_vec(&serde_json::json!({
            "revision": revision
        }))
        .unwrap();
        changed.source_content_witness = witness(710_000 + revision);
        changed.scaffold_content_witness = witness(720_000 + revision);
        let refreshed = cache.refresh(&changed).unwrap();
        assert_eq!(
            refreshed.work.compacted_lineage,
            revision
                == usize::try_from(elements_app::structural_cache::MAX_SNAPSHOT_LINEAGE_DEPTH + 1,)
                    .unwrap(),
            "only the bound-crossing refresh should compact"
        );
    }

    let selected = cache.selected_snapshot().unwrap().unwrap();
    assert_eq!(
        cache.snapshot_lineage_depth(&selected.snapshot_id).unwrap(),
        0
    );
    assert_eq!(selected.element_count, 9);
    assert_eq!(selected.relationship_count, 13);
    let clean_path = root.path().join("clean-compacted.sqlite3");
    StructuralCache::rebuild(&clean_path, &changed).unwrap();
    let clean = StructuralCache::open(&clean_path).unwrap();
    assert_eq!(
        relationship_ids(collect_relationships(&cache)),
        relationship_ids(collect_relationships(&clean))
    );
}

#[test]
fn global_invalidators_rerun_relationship_resolution_and_stage_global_rows() {
    let root = tempdir().unwrap();
    let path = root.path().join("cache.sqlite3");
    let input = synthetic_input(12, 8);
    let mut cache = StructuralCache::open(&path).unwrap();
    cache.refresh(&input).unwrap();

    let mut changed = input.clone();
    changed.registry_content_witness = witness(700_000);
    let refreshed = cache.refresh(&changed).unwrap();
    assert_eq!(refreshed.work.extracted_files, 12);
    assert_eq!(refreshed.work.staged_source_rows, 12);
    assert_eq!(refreshed.work.staged_element_rows, 0);
    assert_eq!(refreshed.work.staged_relationship_rows, 8 + 12);
    assert_eq!(refreshed.work.staged_adjacency_rows, 2 * (8 + 12));
    assert_eq!(refreshed.work.deleted_snapshot_rows, 0);
    assert_eq!(
        refreshed.work.invalidation_scope,
        elements_app::structural_cache::InvalidationScope::Snapshot
    );
    assert!(refreshed.work.global_relationship_resolution);
    assert_eq!(cache.selected_snapshot().unwrap(), Some(refreshed.snapshot));
}

#[test]
fn reordered_jsonl_inputs_rebuild_to_the_same_snapshot() {
    let root = tempdir().unwrap();
    let first_path = root.path().join("first.sqlite3");
    let second_path = root.path().join("second.sqlite3");
    let first = synthetic_input(24, 32);
    let mut reordered = first.clone();
    reordered.source_inputs.reverse();
    reordered.scaffold_records.reverse();

    let first_snapshot = StructuralCache::rebuild(&first_path, &first)
        .unwrap()
        .snapshot;
    let second_snapshot = StructuralCache::rebuild(&second_path, &reordered)
        .unwrap()
        .snapshot;
    assert_eq!(first_snapshot, second_snapshot);
    assert_eq!(
        canonical_record_set(
            collect_elements(&StructuralCache::open(&first_path).unwrap()).into_iter()
        ),
        canonical_record_set(
            collect_elements(&StructuralCache::open(&second_path).unwrap()).into_iter()
        )
    );
}

#[test]
fn corrupt_cache_is_quarantined_before_a_deterministic_rebuild() {
    let root = tempdir().unwrap();
    let path = root.path().join("cache.sqlite3");
    let input = synthetic_input(8, 4);
    let mut cache = StructuralCache::open(&path).unwrap();
    let expected = cache.refresh(&input).unwrap().snapshot;
    drop(cache);

    let corrupt_bytes = b"not a SQLite database".to_vec();
    fs::write(&path, &corrupt_bytes).unwrap();
    let error = StructuralCache::open(&path).expect_err("corruption must be typed");
    assert_eq!(
        error.kind(),
        elements_app::structural_cache::CacheErrorKind::Corrupt
    );

    let rebuilt = StructuralCache::rebuild(&path, &input).expect("corrupt cache rebuild");
    assert_eq!(rebuilt.snapshot, expected);
    let quarantined = fs::read_dir(root.path())
        .unwrap()
        .filter_map(Result::ok)
        .find(|entry| entry.file_name().to_string_lossy().contains("quarantine"))
        .expect("corrupt cache must be retained for diagnostics");
    assert_eq!(fs::read(quarantined.path()).unwrap(), corrupt_bytes);
    assert_eq!(
        StructuralCache::open(&path)
            .unwrap()
            .selected_snapshot()
            .unwrap(),
        Some(expected)
    );
}

#[test]
fn pre_projection_schema_v4_cache_is_migrated_and_repaired_on_refresh() {
    let root = tempdir().unwrap();
    let path = root.path().join("cache.sqlite3");
    let input = synthetic_input(8, 4);
    let mut cache = StructuralCache::open(&path).unwrap();
    cache.refresh(&input).unwrap();
    drop(cache);

    let connection = Connection::open(&path).unwrap();
    connection
        .pragma_update(None, "user_version", 4_i64)
        .unwrap();
    connection
        .execute(
            "UPDATE cache_meta SET value = 'elements.structural_cache/4.0' WHERE key = 'schema_version'",
            [],
        )
        .unwrap();
    connection
        .execute("DROP TABLE global_projections", [])
        .unwrap();
    drop(connection);

    let mut migrated = StructuralCache::open(&path).unwrap();
    assert!(migrated.global_projection("summary").unwrap().is_none());
    migrated.refresh(&input).unwrap();
    assert!(migrated.global_projection("summary").unwrap().is_some());
    assert!(
        StructuralCache::open(&path)
            .unwrap()
            .global_projection("summary")
            .unwrap()
            .is_some()
    );

    drop(migrated);
    let connection = Connection::open(&path).unwrap();
    connection
        .execute(
            "UPDATE global_projections SET projection_kind = 'unknown'
             WHERE projection_kind = 'summary'",
            [],
        )
        .unwrap();
    drop(connection);

    let mut repaired = StructuralCache::open(&path).unwrap();
    repaired.refresh(&input).unwrap();
    assert!(repaired.global_projection("summary").unwrap().is_some());
    assert!(repaired.global_projection("unknown").unwrap().is_none());
}

#[test]
fn failed_candidate_publication_keeps_the_previous_snapshot_visible() {
    let root = tempdir().unwrap();
    let path = root.path().join("cache.sqlite3");
    let input = synthetic_input(16, 12);
    let mut cache = StructuralCache::open(&path).unwrap();
    let expected = cache.refresh(&input).unwrap().snapshot;
    let mut invalid = input.clone();
    if let Some(Record::Element(element)) = invalid.scaffold_records.iter_mut().find(|record| {
        matches!(record, Record::Element(element) if element.common.id == "element:node-00001")
    }) {
        element
            .semantic_locator
            .as_mut()
            .expect("synthetic node has a locator")
            .repo_relative_path = "src/node-00000.rs".into();
    }
    invalid.scaffold_content_witness = witness(999_999);
    assert!(cache.refresh(&invalid).is_err());
    assert_eq!(cache.selected_snapshot().unwrap(), Some(expected));
}

#[test]
fn regression_measurements_have_explicitly_nonzero_and_bounded_shapes() {
    let root = tempdir().unwrap();
    let path = root.path().join("cache.sqlite3");
    let input = synthetic_input(128, 256);
    let started = Instant::now();
    let mut cache = StructuralCache::open(&path).unwrap();
    cache.refresh(&input).unwrap();
    let elapsed = started.elapsed();
    let page = cache.elements_page(0, u64::MAX).unwrap();
    assert_eq!(page.items.len(), 129);
    assert!(page.next_offset.is_none());
    assert!(
        elapsed < Duration::from_secs(30),
        "regression setup exceeded a diagnostic ceiling"
    );
}
