use std::{
    collections::BTreeMap,
    fs,
    io::{Cursor, Read},
    path::Path,
    sync::{Arc, Barrier},
    thread,
    time::Instant,
};

use elements_app::{
    bulk_artifact::{BulkArtifactStore, BulkUploadRequest},
    chunked_intent_store::{ChunkedIntentStore, IntentPageRequest, IntentSnapshotDraft},
    chunked_intent_transaction::{
        ChunkedIntentDeltaRequest, ChunkedIntentElementDelta, ChunkedIntentMutationOperation,
        apply_delta, plan_delta,
    },
    chunked_snapshot_migration::{
        MigrationRequest, apply as apply_migration, export_selected, plan as plan_migration,
    },
    chunked_snapshot_store::ChunkedSnapshotStore,
    structural_cache::{SnapshotSummary, publish_structural_snapshot},
    working_intent_workflow::{
        WorkingIntentSnapshotSelector, WorkingIntentViewPageRequest, WorkingIntentViewProjection,
        WorkingIntentViewRequest, view,
    },
};
use elements_schema::{
    CANONICAL_CHUNK_ENCODING, ContentWitness, IntentScope, IntentVersionSelection,
    IntentViewSource, IntentViewSourceKind, ProjectId, SnapshotCompatibility, SnapshotDatasetKind,
    SnapshotQuotas, V6Identity, V8_INTENT_ELEMENT_SCHEMA_VERSION, V8IntentElement,
    WorkingIntentLifecycle,
};
use sha2::{Digest, Sha256};
use tempfile::{Builder, TempDir};

const INTENT_COUNT: usize = 4_097;
const CHUNK_ITEMS: u64 = 64;
const CHUNK_ITEMS_USIZE: usize = 64;
const PAGE_ITEMS: u64 = 1_024;
const PAGE_ITEMS_USIZE: usize = 1_024;
const BULK_LINES: usize = 12_000;
const MAX_SCALE_STORE_BYTES: u64 = 96 * 1024 * 1024;
const MAX_SCALE_PEAK_RSS_BYTES: u64 = 1024 * 1024 * 1024;
// The monorepo case is deliberately ignored by default. These limits are
// acceptance budgets for a release-mode run on a developer workstation, not
// timing thresholds: the test must retain no more than 256 MiB of artifacts
// and no more than 2 GiB of process peak RSS while exercising 100k+ items.
const MONOREPO_INTENT_COUNT: usize = 100_001;
const MONOREPO_CHUNK_ITEMS: u64 = 256;
const MONOREPO_CHUNK_ITEMS_USIZE: usize = 256;
const MONOREPO_PAGE_ITEMS: u64 = 4_096;
const MONOREPO_PAGE_ITEMS_USIZE: usize = 4_096;
const MONOREPO_READER_COUNT: usize = 8;
const MONOREPO_READ_ROUNDS: usize = 2;
const MAX_MONOREPO_STORE_BYTES: u64 = 256 * 1024 * 1024;
const MAX_MONOREPO_PEAK_RSS_BYTES: u64 = 2 * 1024 * 1024 * 1024;

fn scratch() -> TempDir {
    let parent = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/chunked-snapshot-scale");
    fs::create_dir_all(&parent).expect("repo-local scale scratch directory");
    Builder::new()
        .prefix("case-")
        .tempdir_in(parent)
        .expect("repo-local scale scratch")
}

fn id(value: impl AsRef<str>) -> V6Identity {
    V6Identity::new(value.as_ref()).expect("synthetic identity is valid")
}

fn witness(value: impl AsRef<[u8]>) -> elements_schema::ContentWitness {
    ContentWitness::new(format!("sha256:{:x}", Sha256::digest(value.as_ref())))
        .expect("synthetic witness is valid")
}

fn element(index: usize, parent: Option<V6Identity>) -> V8IntentElement {
    let stable = format!("intent:{index:05}");
    let revision = format!("revision:{index:05}");
    V8IntentElement {
        schema_version: V8_INTENT_ELEMENT_SCHEMA_VERSION.into(),
        record_type: "intent_element".into(),
        intent_element_id: id(&stable),
        revision_id: id(&revision),
        content_witness: Some(witness(revision.as_bytes())),
        lifecycle: WorkingIntentLifecycle::Working,
        project_id: Some(ProjectId::new("project:scale").expect("project identity")),
        parent_id: parent,
        explicit_root: index == 0,
        kind: id("kind:service"),
        observed_kind: None,
        name: Some(stable),
        repo_relative_path: Some(id(format!("src/node-{index:05}.rs"))),
        language: Some(id("language:rust")),
        selector: None,
        scope: IntentScope::default(),
        tombstone: false,
        content: serde_json::json!({"ordinal": index}),
        recorded_at: format!("2026-09-01T00:00:{:02}Z", index % 60),
        extensions: BTreeMap::new(),
    }
}

fn quotas() -> SnapshotQuotas {
    SnapshotQuotas {
        max_chunk_items: CHUNK_ITEMS,
        max_chunk_bytes: 256 * 1024,
        max_page_items: PAGE_ITEMS,
        ..SnapshotQuotas::default()
    }
}

fn monorepo_quotas() -> SnapshotQuotas {
    SnapshotQuotas {
        max_chunk_items: MONOREPO_CHUNK_ITEMS,
        max_chunk_bytes: 256 * 1024,
        max_page_items: MONOREPO_PAGE_ITEMS,
        max_page_bytes: 8 * 1024 * 1024,
        ..SnapshotQuotas::default()
    }
}

fn draft_with_quotas(
    manifest: &str,
    snapshot: &str,
    elements: Vec<V8IntentElement>,
    snapshot_quotas: SnapshotQuotas,
) -> IntentSnapshotDraft {
    IntentSnapshotDraft {
        manifest_id: id(manifest),
        snapshot_id: id(snapshot),
        project_id: ProjectId::new("project:scale").expect("project identity"),
        source: IntentViewSource {
            source_id: id("source:scale"),
            kind: IntentViewSourceKind::Working,
            precedence: 0,
            version: Some(IntentVersionSelection::Current),
            lifecycle: Some(WorkingIntentLifecycle::Working),
            elements,
            scope: IntentScope::default(),
        },
        parent_snapshot: None,
        producer_id: id("producer:scale"),
        producer_version: id("version:scale"),
        created_at: id("2026-09-01T00:00:00Z"),
        input_witnesses: BTreeMap::new(),
        compatibility: SnapshotCompatibility {
            reader_schema_version: elements_schema::SNAPSHOT_MANIFEST_SCHEMA_VERSION.into(),
            export_formats: vec!["elements.intent-element/8.0-jsonl".into()],
            features: vec!["scale-conformance".into()],
        },
        quotas: snapshot_quotas,
    }
}

fn draft(manifest: &str, snapshot: &str, elements: Vec<V8IntentElement>) -> IntentSnapshotDraft {
    draft_with_quotas(manifest, snapshot, elements, quotas())
}

fn scale_elements(count: usize) -> Vec<V8IntentElement> {
    (0..count)
        .map(|index| {
            element(
                index,
                (index > 0).then(|| id(format!("intent:{:05}", index - 1))),
            )
        })
        .collect()
}

fn directory_bytes(path: &Path) -> u64 {
    fs::read_dir(path)
        .expect("scale directory is readable")
        .map(|entry| {
            let entry = entry.expect("scale directory entry");
            let metadata = entry.metadata().expect("scale metadata");
            if metadata.is_dir() {
                directory_bytes(&entry.path())
            } else {
                metadata.len()
            }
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

fn migration_element(index: usize) -> serde_json::Value {
    serde_json::json!({
        "schema_version": V8_INTENT_ELEMENT_SCHEMA_VERSION,
        "record_type": "intent_element",
        "intent_element_id": format!("intent:migration:{index:05}"),
        "revision_id": format!("revision:migration:{index:05}"),
        "content_witness": witness(format!("migration:{index}")),
        "lifecycle": "working",
        "kind": "kind:service",
        "name": format!("migration-{index:05}"),
        "content": {"ordinal": index},
        "recorded_at": "2026-09-01T00:00:00Z"
    })
}

fn decode_intent_jsonl(bytes: &[u8]) -> Vec<V8IntentElement> {
    bytes
        .split(|byte| *byte == b'\n')
        .filter(|line| !line.is_empty())
        .map(|line| serde_json::from_slice(line).expect("intent JSONL element"))
        .collect()
}

#[test]
#[allow(clippy::too_many_lines)]
fn large_intent_pages_delta_and_workflow_are_conservative() {
    let root = scratch();
    let store_root = root.path().join(".elements/snapshots");
    let store = ChunkedIntentStore::open(&store_root).expect("open scale intent store");
    let started = Instant::now();
    let initial = store
        .publish_source(
            &draft(
                "manifest:scale:initial",
                "snapshot:scale:initial",
                scale_elements(INTENT_COUNT),
            ),
            None,
        )
        .expect("publish scale intent snapshot");
    let publish_time = started.elapsed();
    let manifest = store
        .selected_manifest()
        .expect("selected manifest")
        .expect("manifest");
    assert_eq!(manifest.counts.item_count, INTENT_COUNT as u64);
    assert_eq!(
        manifest.chunks.len(),
        INTENT_COUNT.div_ceil(CHUNK_ITEMS_USIZE)
    );
    assert!(manifest.chunks.len() > 1);
    let source = store.source(&initial.manifest_id).expect("indexed source");
    let validation = store
        .validate_snapshot(&source.manifest)
        .expect("validate snapshot");
    assert_eq!(validation.scanned_items, INTENT_COUNT as u64);
    assert!(validation.is_valid());

    let error = store
        .compose(
            std::slice::from_ref(&source),
            &elements_core::intent_view::IntentViewRequest::default(),
        )
        .expect_err("unpaged v8 composition must retain its explicit ceiling");
    assert!(error.message.contains("4096"));

    let mut offset = 0_u64;
    let mut page_total = 0_u64;
    let mut previous = None;
    loop {
        let page = store
            .compose_page(
                std::slice::from_ref(&source),
                &elements_core::intent_view::IntentViewRequest::default(),
                IntentPageRequest {
                    offset,
                    limit: PAGE_ITEMS,
                },
            )
            .expect("compose bounded page");
        assert!(page.elements.len() <= PAGE_ITEMS_USIZE);
        assert_eq!(page.assembly.len(), page.elements.len());
        for current in &page.elements {
            if let Some(previous) = &previous {
                assert!(previous < &current.intent_element_id);
            }
            previous = Some(current.intent_element_id.clone());
        }
        page_total += page.elements.len() as u64;
        if let Some(next) = page.next_offset {
            assert_eq!(next, page_total);
            offset = next;
        } else {
            assert_eq!(page_total, INTENT_COUNT as u64);
            assert_eq!(page.total_elements, INTENT_COUNT as u64);
            break;
        }
    }

    let selector = WorkingIntentSnapshotSelector {
        snapshot_id: manifest.snapshot_id.clone(),
        root_witness: manifest.root_witness.clone(),
    };
    let mut continuation = None;
    let mut workflow_total = 0_u64;
    loop {
        let response = view(
            root.path(),
            &WorkingIntentViewRequest {
                snapshot: Some(selector.clone()),
                page: Some(WorkingIntentViewPageRequest {
                    projection: WorkingIntentViewProjection::Elements,
                    continuation: continuation.clone(),
                    limit: elements_app::operation_registry::MAX_PAGE_ITEMS as u64,
                    parent_id: None,
                    intent_element_id: None,
                }),
                ..WorkingIntentViewRequest::default()
            },
        )
        .expect("workflow page");
        let page = response.page.expect("chunked workflow page");
        workflow_total += page.elements.len() as u64;
        continuation = page.continuation;
        if continuation.is_none() {
            break;
        }
    }
    assert_eq!(workflow_total, INTENT_COUNT as u64);

    let original_last_chunk = manifest
        .chunks
        .last()
        .expect("last original chunk")
        .content_witness
        .clone();
    let mut added = element(INTENT_COUNT, None);
    added.explicit_root = false;
    let delta = ChunkedIntentDeltaRequest {
        schema_version:
            elements_app::chunked_intent_transaction::CHUNKED_INTENT_DELTA_SCHEMA_VERSION.into(),
        operation: ChunkedIntentMutationOperation::Add,
        manifest_id: id("manifest:scale:delta"),
        snapshot_id: id("snapshot:scale:delta"),
        metadata: None,
        deltas: vec![ChunkedIntentElementDelta {
            element: added,
            expected_revision_id: None,
            expected_content_witness: None,
        }],
        correspondences: Vec::new(),
    };
    let plan = plan_delta(&store, &delta).expect("plan bounded delta");
    assert_eq!(plan.deltas.len(), 1);
    assert!(plan.affected_chunks.len() <= 1);
    assert!(
        plan.affected_chunks
            .iter()
            .all(|chunk| chunk.proposed_content_witnesses.len() <= 2)
    );
    apply_delta(&store, &plan, id("actor:scale"), id("2026-09-01T00:01:00Z"))
        .expect("apply bounded delta");
    let after = store
        .selected_manifest()
        .expect("post-delta manifest")
        .expect("post-delta");
    assert_eq!(after.counts.item_count, (INTENT_COUNT + 1) as u64);
    assert_eq!(after.chunks.len(), manifest.chunks.len());
    let after_entries = store.indexed_entries(&after).expect("post-delta index");
    assert!(
        after_entries
            .iter()
            .any(|entry| entry.stable_id == id(format!("intent:{INTENT_COUNT:05}")))
    );
    assert_ne!(
        original_last_chunk,
        after
            .chunks
            .last()
            .expect("last post-delta chunk")
            .content_witness
    );

    let bytes = directory_bytes(root.path());
    assert!(
        bytes <= MAX_SCALE_STORE_BYTES,
        "scale store grew to {bytes} bytes"
    );
    if let Some(rss) = peak_rss_bytes() {
        assert!(
            rss <= MAX_SCALE_PEAK_RSS_BYTES,
            "scale test peak RSS was {rss} bytes"
        );
    }
    eprintln!(
        "elements.chunked-snapshot-scale/1.0 {}",
        serde_json::json!({
            "intent_items": INTENT_COUNT + 1,
            "initial_chunks": manifest.chunks.len(),
            "page_items": PAGE_ITEMS,
            "delta_items": plan.deltas.len(),
            "affected_chunks": plan.affected_chunks.len(),
            "store_bytes": bytes,
            "peak_rss_bytes": peak_rss_bytes(),
            "publish_ms": publish_time.as_secs_f64() * 1000.0,
            "initial_root_witness": initial.root_witness,
            "final_root_witness": after.root_witness
        })
    );
}

#[test]
fn concurrent_readers_and_stale_writers_only_observe_complete_snapshots() {
    let root = scratch();
    let store_root = root.path().join(".elements/snapshots");
    let store = ChunkedIntentStore::open(&store_root).expect("open concurrent store");
    let first_elements = scale_elements(256);
    let first = store
        .publish_source(
            &draft(
                "manifest:concurrent:first",
                "snapshot:concurrent:first",
                first_elements.clone(),
            ),
            None,
        )
        .expect("publish first concurrent snapshot");
    let mut second_elements = first_elements.clone();
    second_elements.push(element(256, None));
    let second_draft = draft(
        "manifest:concurrent:second",
        "snapshot:concurrent:second",
        second_elements.clone(),
    );
    let mut third_elements = second_elements;
    third_elements.push(element(257, None));
    let third_draft = draft(
        "manifest:concurrent:third",
        "snapshot:concurrent:third",
        third_elements,
    );

    let barrier = Arc::new(Barrier::new(5));
    let reader_store = Arc::new(store.clone());
    let mut readers = Vec::new();
    for _ in 0..4 {
        let barrier = Arc::clone(&barrier);
        let store = Arc::clone(&reader_store);
        readers.push(thread::spawn(move || {
            barrier.wait();
            for _ in 0..48 {
                let selected = store
                    .selected_manifest()
                    .expect("reader selection")
                    .expect("reader snapshot");
                assert!(!selected.chunks.is_empty());
                let chunk = store
                    .read_manifest_chunk(&selected, &selected.chunks[0])
                    .expect("reader complete chunk");
                assert_eq!(chunk.item_count, chunk.items.len() as u64);
                assert_eq!(chunk.content_witness, selected.chunks[0].content_witness);
            }
        }));
    }
    barrier.wait();
    store
        .publish_source(&second_draft, Some(&first.root_witness))
        .expect("publish second concurrent snapshot");
    let stale = store
        .publish_source(&third_draft, Some(&first.root_witness))
        .expect_err("stale writer must lose manifest CAS");
    assert_eq!(stale.kind, elements_app::ErrorKind::StaleState);
    for reader in readers {
        reader
            .join()
            .expect("reader must not observe a torn snapshot");
    }
    assert_eq!(
        store
            .selected_manifest()
            .expect("final selection")
            .expect("final snapshot")
            .snapshot_id,
        id("snapshot:concurrent:second")
    );
}

#[test]
fn migration_structure_and_bulk_artifacts_cross_their_single_object_boundaries() {
    let root = scratch();
    let mut source = Vec::new();
    for index in 0..257 {
        serde_json::to_writer(&mut source, &migration_element(index)).expect("migration JSON");
        source.push(b'\n');
    }
    let migration_request = MigrationRequest {
        source_format: elements_schema::SnapshotMigrationSourceFormat::V8IntentJsonl,
        source_name: "large-intent.jsonl".into(),
        source_bytes: source.clone(),
        project_id: ProjectId::new("project:migration-scale").expect("migration project"),
    };
    let migration_plan = plan_migration(&migration_request).expect("plan large migration");
    assert_eq!(migration_plan.migrated_item_count, 257);
    let migration = apply_migration(root.path().join("migration"), migration_plan, &source)
        .expect("apply large migration");
    assert!(
        migration
            .published
            .manifest_id
            .as_str()
            .starts_with("manifest:intent:")
    );
    let exported = export_selected(
        root.path().join("migration"),
        SnapshotDatasetKind::Intent,
        elements_schema::SnapshotMigrationSourceFormat::V8IntentJsonl,
    )
    .expect("export large migration");
    assert_eq!(decode_intent_jsonl(&exported), decode_intent_jsonl(&source));
    let evidence = fs::read_to_string(root.path().join("migration/migration/evidence.jsonl"))
        .expect("migration evidence");
    assert_eq!(evidence.lines().count(), 1);

    let bulk_root = root.path().join("bulk");
    let bulk = BulkArtifactStore::open(&bulk_root).expect("open bulk artifact store");
    let limits = elements_schema::BulkArtifactLimits {
        max_artifact_bytes: 2 * 1024 * 1024,
        max_chunk_bytes: 32 * 1024,
        max_line_bytes: 1024,
        max_chunks: 128,
    };
    let payload = "x".repeat(48);
    let mut ndjson = Vec::new();
    for index in 0..BULK_LINES {
        serde_json::to_writer(
            &mut ndjson,
            &serde_json::json!({"id": index, "payload": payload}),
        )
        .expect("bulk JSON");
        ndjson.push(b'\n');
    }
    let mut upload = bulk
        .begin_upload(BulkUploadRequest {
            upload_id: id("upload:scale"),
            artifact_id: id("artifact:scale"),
            scope_id: id("scope:scale"),
            expected_content_witness: None,
            limits,
        })
        .expect("begin bounded bulk upload");
    upload
        .ingest(Cursor::new(&ndjson))
        .expect("stream bulk NDJSON");
    assert!(upload.chunks().len() > 1);
    assert!(
        upload
            .chunks()
            .iter()
            .all(|chunk| chunk.byte_count <= limits.max_chunk_bytes)
    );
    let manifest = upload
        .manifest(id("manifest:artifact:scale"))
        .expect("bulk manifest");
    let handle = upload.finalize(&manifest).expect("finalize bulk artifact");
    let mut artifact = bulk
        .open_artifact(&handle)
        .expect("open finalized artifact");
    let mut round_trip = Vec::new();
    artifact
        .read_to_end(&mut round_trip)
        .expect("read finalized artifact");
    assert_eq!(round_trip, ndjson);
    assert!(directory_bytes(&bulk_root) <= MAX_SCALE_STORE_BYTES);
}

#[test]
fn structural_snapshot_uses_multiple_chunks_and_retains_graph_authority() {
    let root = scratch();
    let store_root = root.path().join(".elements/snapshots");
    let store = ChunkedSnapshotStore::open(&store_root).expect("open structure store");
    let records = (0..5_000)
        .map(|index| {
            serde_json::from_value::<elements_schema::Record>(serde_json::json!({
                "record_type": "element",
                "id": format!("element:scale:{index:05}"),
                "kind": "file",
                "name": format!("scale-{index:05}"),
                "language": "rust"
            }))
            .expect("structural element")
        })
        .collect::<Vec<_>>();
    let summary = SnapshotSummary {
        snapshot_id: "snapshot:structure:scale".into(),
        project_id: "project:structure-scale".into(),
        source_content_witness: format!("sha256:{:064x}", 1),
        registry_content_witness: format!("sha256:{:064x}", 2),
        scaffold_content_witness: format!("sha256:{:064x}", 3),
        scaffold_file_signature: String::new(),
        observation_content_witness: format!("sha256:{:064x}", 4),
        extractor_config_witness: format!("sha256:{:064x}", 5),
        content_witness: format!("sha256:{:064x}", 6),
        element_count: records.len() as u64,
        relationship_count: 0,
        source_input_count: 0,
    };
    let published = publish_structural_snapshot(&store, &summary, &records, &[])
        .expect("publish structural snapshot");
    let manifest = store
        .selected_manifest(SnapshotDatasetKind::Structure)
        .expect("selected structure")
        .expect("structure manifest");
    assert_eq!(manifest.manifest_id, published.manifest_id);
    assert_eq!(manifest.counts.item_count, records.len() as u64);
    assert!(manifest.chunks.len() > 1);
    for reference in &manifest.chunks {
        let chunk = store
            .read_snapshot_chunk(&manifest, reference)
            .expect("structure chunk");
        assert_eq!(chunk.encoding, CANONICAL_CHUNK_ENCODING);
        assert_eq!(chunk.item_count, chunk.items.len() as u64);
    }
}

/// Monorepo-magnitude witness. Run explicitly with:
///
/// ```text
/// cargo test --release -p elements-app --test chunked_snapshot_scale \
///     monorepo_magnitude_snapshot_pages_survive_sustained_concurrent_reads \
///     -- --ignored --exact --test-threads=1 --nocapture
/// ```
///
/// The test is ignored by default because it intentionally creates 100,001
/// intent elements and performs hundreds of complete paged reads. It keeps
/// the artifact store below 256 MiB and peak process RSS below 2 GiB; those
/// resource ceilings are asserted, while elapsed time is only reported.
#[test]
#[ignore = "monorepo magnitude: opt-in release-mode resource/concurrency witness"]
#[allow(clippy::too_many_lines)]
fn monorepo_magnitude_snapshot_pages_survive_sustained_concurrent_reads() {
    let root = scratch();
    let store_root = root.path().join(".elements/snapshots");
    let store = ChunkedIntentStore::open(&store_root).expect("open monorepo intent store");
    let draft = draft_with_quotas(
        "manifest:monorepo:magnitude",
        "snapshot:monorepo:magnitude",
        scale_elements(MONOREPO_INTENT_COUNT),
        monorepo_quotas(),
    );
    let publish_started = Instant::now();
    let published = store
        .publish_source(&draft, None)
        .expect("publish monorepo intent snapshot");
    let publish_elapsed = publish_started.elapsed();
    // The immutable store and index are the subject under test; release the
    // authoring vector before starting concurrent readers so the measured
    // steady-state footprint reflects the chunked representation.
    drop(draft);

    let manifest = store
        .selected_manifest()
        .expect("selected monorepo manifest")
        .expect("monorepo manifest");
    assert_eq!(manifest.manifest_id, published.manifest_id);
    assert_eq!(manifest.counts.item_count, MONOREPO_INTENT_COUNT as u64);
    assert_eq!(
        manifest.counts.chunk_count,
        u64::try_from(manifest.chunks.len()).expect("chunk count fits u64")
    );
    assert_eq!(
        manifest.chunks.len(),
        MONOREPO_INTENT_COUNT.div_ceil(MONOREPO_CHUNK_ITEMS_USIZE)
    );
    assert!(manifest.chunks.len() > 1);
    assert!(
        manifest
            .chunks
            .iter()
            .all(|chunk| chunk.item_count <= MONOREPO_CHUNK_ITEMS)
    );
    let source = store
        .source(&manifest.manifest_id)
        .expect("indexed monorepo source");
    let validation = store
        .validate_snapshot(&manifest)
        .expect("validate monorepo snapshot");
    assert_eq!(validation.scanned_items, MONOREPO_INTENT_COUNT as u64);
    assert!(validation.is_valid());

    let barrier = Arc::new(Barrier::new(MONOREPO_READER_COUNT));
    let reader_store = Arc::new(store.clone());
    let reader_source = Arc::new(source);
    let mut readers = Vec::with_capacity(MONOREPO_READER_COUNT);
    for reader_index in 0..MONOREPO_READER_COUNT {
        let barrier = Arc::clone(&barrier);
        let store = Arc::clone(&reader_store);
        let source = Arc::clone(&reader_source);
        readers.push(thread::spawn(move || {
            barrier.wait();
            for round in 0..MONOREPO_READ_ROUNDS {
                let mut offset = 0_u64;
                let mut page_total = 0_u64;
                let mut previous = None;
                loop {
                    let page = store
                        .compose_page(
                            std::slice::from_ref(source.as_ref()),
                            &elements_core::intent_view::IntentViewRequest::default(),
                            IntentPageRequest {
                                offset,
                                limit: MONOREPO_PAGE_ITEMS,
                            },
                        )
                        .unwrap_or_else(|error| {
                            panic!(
                                "reader {reader_index} round {round} page at {offset}: {error:?}"
                            )
                        });
                    assert_eq!(page.snapshot_ids, vec![source.manifest.snapshot_id.clone()]);
                    assert_eq!(page.total_elements, MONOREPO_INTENT_COUNT as u64);
                    assert_eq!(page.elements.len(), page.assembly.len());
                    assert!(page.elements.len() <= MONOREPO_PAGE_ITEMS_USIZE);
                    for current in &page.elements {
                        if let Some(previous) = &previous {
                            assert!(previous < &current.intent_element_id);
                        }
                        previous = Some(current.intent_element_id.clone());
                    }
                    page_total += page.elements.len() as u64;
                    if let Some(next) = page.next_offset {
                        assert_eq!(next, page_total);
                        offset = next;
                    } else {
                        assert_eq!(page_total, MONOREPO_INTENT_COUNT as u64);
                        break;
                    }
                }
            }
        }));
    }
    for reader in readers {
        reader
            .join()
            .expect("monorepo reader must observe complete pages");
    }

    let bytes = directory_bytes(root.path());
    assert!(
        bytes <= MAX_MONOREPO_STORE_BYTES,
        "monorepo store grew to {bytes} bytes (budget {MAX_MONOREPO_STORE_BYTES})"
    );
    let rss = peak_rss_bytes();
    if let Some(rss) = rss {
        assert!(
            rss <= MAX_MONOREPO_PEAK_RSS_BYTES,
            "monorepo test peak RSS was {rss} bytes (budget {MAX_MONOREPO_PEAK_RSS_BYTES})"
        );
    }
    eprintln!(
        "elements.chunked-snapshot-scale/monorepo-1.0 {}",
        serde_json::json!({
            "intent_items": MONOREPO_INTENT_COUNT,
            "chunk_items": MONOREPO_CHUNK_ITEMS,
            "chunks": manifest.chunks.len(),
            "page_items": MONOREPO_PAGE_ITEMS,
            "reader_count": MONOREPO_READER_COUNT,
            "read_rounds": MONOREPO_READ_ROUNDS,
            "store_bytes": bytes,
            "peak_rss_bytes": rss,
            "publish_ms": publish_elapsed.as_secs_f64() * 1000.0,
            "root_witness": manifest.root_witness
        })
    );
}
