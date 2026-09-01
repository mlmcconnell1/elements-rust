//! Deterministic migration between retained JSONL authorities and snapshots.
//!
//! Migration is deliberately a two-step operation. [`plan`] parses and
//! validates the complete source without touching the repository. [`apply`]
//! verifies that the exact source bytes used by the plan are still present,
//! publishes through the existing snapshot CAS, and appends one immutable
//! evidence record. A failed or interrupted publication therefore leaves the
//! previously selected snapshot usable.
#![allow(clippy::missing_errors_doc)]

use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, OpenOptions},
    io::{self, BufRead, BufReader, Cursor, Read, Write},
    path::Path,
};

use elements_schema::{
    ContentWitness, IntentRecord, IntentScope, IntentViewSource, IntentViewSourceKind, ProjectId,
    Record, SnapshotCompatibility, SnapshotDatasetKind, SnapshotManifest,
    SnapshotMigrationEvidence, SnapshotMigrationSourceFormat, SnapshotQuotas,
    V6_SEMANTIC_GRAPH_SCHEMA_VERSION, V6Identity, V8_INTENT_ELEMENT_SCHEMA_VERSION,
    V8IntentElement, V8Selector, WorkingIntentLifecycle, validate_v8_intent_element,
};
use serde::Serialize;
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::{
    ErrorKind, MachineError,
    bulk_artifact::BulkArtifactStore,
    chunked_intent_store::{ChunkedIntentStore, IntentSnapshotDraft},
    chunked_snapshot_store::{ChunkedSnapshotStore, PublishedSnapshot},
    structural_cache::{SnapshotSummary, publish_structural_snapshot},
};
use elements_schema::BulkArtifactHandle;

pub const DEFAULT_MIGRATION_EVIDENCE: &str = "migration/evidence.jsonl";
pub const MIGRATION_SOURCE_WITNESS_DOMAIN: &[u8] = b"elements.snapshot-migration/source/1\0";
pub const MIGRATION_EXPORT_WITNESS_DOMAIN: &[u8] = b"elements.snapshot-migration/export/1\0";

/// A write-free migration request. The caller owns the source bytes and may
/// obtain them from a bounded file or bulk artifact reader.
#[derive(Clone, Debug)]
pub struct MigrationRequest {
    pub source_format: SnapshotMigrationSourceFormat,
    pub source_name: String,
    pub source_bytes: Vec<u8>,
    pub project_id: ProjectId,
}

/// A migration request backed by a repository-authorized, content-addressed
/// bulk artifact. The handle is deliberately path-free; the caller supplies
/// the already authorized artifact store separately.
#[derive(Clone, Debug)]
pub struct BulkMigrationRequest<'a> {
    pub source_format: SnapshotMigrationSourceFormat,
    pub source_name: String,
    pub artifact_store: &'a BulkArtifactStore,
    pub artifact_handle: &'a BulkArtifactHandle,
    pub project_id: ProjectId,
}

/// The fully validated, digest-bound result of a migration preview.
#[derive(Clone, Debug, Serialize)]
pub struct MigrationPlan {
    pub schema_version: String,
    pub migration_id: V6Identity,
    pub source_format: SnapshotMigrationSourceFormat,
    pub source_name: String,
    pub source_schema_versions: Vec<String>,
    pub source_content_witness: ContentWitness,
    pub source_byte_count: u64,
    pub project_id: ProjectId,
    pub dataset: SnapshotDatasetKind,
    pub target_manifest_id: V6Identity,
    pub target_snapshot_id: V6Identity,
    pub migrated_item_count: u64,
    #[serde(skip_serializing)]
    intent_elements: Vec<V8IntentElement>,
    #[serde(skip_serializing)]
    scaffold_records: Vec<Record>,
    #[serde(skip_serializing)]
    observation_records: Vec<elements_schema::V6Record>,
}

/// The result returned by an applied migration.
#[derive(Clone, Debug, Serialize)]
pub struct MigrationResult {
    pub plan: MigrationPlan,
    pub published: PublishedSnapshot,
    pub evidence: SnapshotMigrationEvidence,
}

/// Version and route information for clients that need to negotiate before
/// reading or writing an authority.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct MigrationCapabilities {
    pub schema_version: &'static str,
    pub source_formats: Vec<SnapshotMigrationSourceFormat>,
    pub source_schema_versions: BTreeMap<SnapshotMigrationSourceFormat, Vec<&'static str>>,
    pub export_formats: Vec<&'static str>,
    pub datasets: Vec<SnapshotDatasetKind>,
    pub dry_run: bool,
    pub apply: bool,
}

#[must_use]
pub fn capabilities() -> MigrationCapabilities {
    let formats = vec![
        SnapshotMigrationSourceFormat::IntentJsonl,
        SnapshotMigrationSourceFormat::V8IntentJsonl,
        SnapshotMigrationSourceFormat::ScaffoldJsonl,
        SnapshotMigrationSourceFormat::ObservationJsonl,
    ];
    MigrationCapabilities {
        schema_version: elements_schema::SNAPSHOT_MIGRATION_SCHEMA_VERSION,
        source_schema_versions: formats
            .iter()
            .copied()
            .map(|format| (format, format.schema_versions().to_vec()))
            .collect(),
        export_formats: vec![
            "elements.intent-element/8.0-jsonl",
            "elements.scaffold/8.0-jsonl",
            "elements.graph/2.0-jsonl",
        ],
        datasets: vec![SnapshotDatasetKind::Intent, SnapshotDatasetKind::Structure],
        source_formats: formats,
        dry_run: true,
        apply: true,
    }
}

/// Create a deterministic migration plan without writing any repository
/// state.
pub fn plan(request: &MigrationRequest) -> Result<MigrationPlan, MachineError> {
    if request.source_bytes.is_empty() {
        return Err(invalid("migration source is empty"));
    }
    let source_content_witness = source_witness(&request.source_bytes);
    let parsed = parse_source(request.source_format, &request.source_bytes)?;
    build_plan(
        request.source_format,
        &request.source_name,
        request.project_id.clone(),
        source_content_witness,
        request.source_bytes.len() as u64,
        parsed,
    )
}

/// Create a migration plan by reading a finalized bulk artifact a bounded
/// stream at a time. The complete source is never copied into one request
/// buffer or session frame.
pub fn plan_bulk(request: &BulkMigrationRequest<'_>) -> Result<MigrationPlan, MachineError> {
    if request.source_format.dataset() == SnapshotDatasetKind::Intent
        && request.artifact_handle.line_count == 0
    {
        return Err(invalid("bulk migration artifact contains no records"));
    }
    let manifest = request
        .artifact_store
        .read_manifest(request.artifact_handle)?;
    if manifest.encoding != elements_schema::BULK_ARTIFACT_NDJSON_ENCODING {
        return Err(unsupported(
            "bulk migration artifact encoding",
            &manifest.encoding,
        ));
    }
    let mut source = request
        .artifact_store
        .open_artifact(request.artifact_handle)?;
    let mut hashing = MigrationHashingReader::new(&mut source);
    let parsed = parse_source_reader(request.source_format, &mut hashing)?;
    if hashing.byte_count != manifest.byte_count {
        return Err(conflict(
            "bulk artifact byte count changed during migration",
        ));
    }
    let source_byte_count = hashing.byte_count;
    let source_content_witness = hashing.finish();
    build_plan(
        request.source_format,
        &request.source_name,
        request.project_id.clone(),
        source_content_witness,
        source_byte_count,
        parsed,
    )
}

fn build_plan(
    source_format: SnapshotMigrationSourceFormat,
    source_name: &str,
    project_id: ProjectId,
    source_content_witness: ContentWitness,
    source_byte_count: u64,
    parsed: ParsedSource,
) -> Result<MigrationPlan, MachineError> {
    let source_schema_versions = parsed.schema_versions;
    let digest = migration_digest(&source_content_witness, &project_id, source_format);
    let dataset = source_format.dataset();
    let target_snapshot_id = identity(format!("snapshot:{}:{digest}", dataset_name(dataset)))?;
    let target_manifest_id = identity(format!("manifest:{}:{digest}", dataset_name(dataset)))?;
    let migration_id = identity(format!("migration:{}:{digest}", dataset_name(dataset)))?;
    Ok(MigrationPlan {
        schema_version: elements_schema::SNAPSHOT_MIGRATION_SCHEMA_VERSION.into(),
        migration_id,
        source_format,
        source_name: source_name.into(),
        source_schema_versions,
        source_content_witness,
        source_byte_count,
        project_id,
        dataset,
        target_manifest_id,
        target_snapshot_id,
        migrated_item_count: parsed.item_count,
        intent_elements: parsed.intent_elements,
        scaffold_records: parsed.scaffold_records,
        observation_records: parsed.observation_records,
    })
}

/// Apply a plan against the exact source bytes used to create it.
pub fn apply(
    store_root: impl AsRef<Path>,
    plan: MigrationPlan,
    current_source_bytes: &[u8],
) -> Result<MigrationResult, MachineError> {
    if plan.schema_version != elements_schema::SNAPSHOT_MIGRATION_SCHEMA_VERSION {
        return Err(unsupported(
            "migration plan schema version",
            &plan.schema_version,
        ));
    }
    if source_witness(current_source_bytes) != plan.source_content_witness
        || current_source_bytes.len() as u64 != plan.source_byte_count
    {
        return Err(stale("migration source changed after planning")
            .with_detail(
                "expected_source_witness",
                plan.source_content_witness.to_string(),
            )
            .with_detail(
                "actual_source_witness",
                source_witness(current_source_bytes).to_string(),
            ));
    }
    apply_verified(store_root, plan)
}

/// Apply a migration plan after revalidating the exact immutable bulk
/// artifact selected by its handle. Revalidation hashes the artifact through
/// a fixed-size reader and retains no source-sized byte buffer.
pub fn apply_bulk(
    store_root: impl AsRef<Path>,
    plan: MigrationPlan,
    artifact_store: &BulkArtifactStore,
    artifact_handle: &BulkArtifactHandle,
) -> Result<MigrationResult, MachineError> {
    let manifest = artifact_store.read_manifest(artifact_handle)?;
    if manifest.encoding != elements_schema::BULK_ARTIFACT_NDJSON_ENCODING {
        return Err(unsupported(
            "bulk migration artifact encoding",
            &manifest.encoding,
        ));
    }
    let mut source = artifact_store.open_artifact(artifact_handle)?;
    let mut hashing = MigrationHashingReader::new(&mut source);
    io::copy(&mut hashing, &mut io::sink()).map_err(|error| {
        io_error(
            "read bulk migration source",
            Path::new("<bulk-artifact>"),
            &error,
        )
    })?;
    if hashing.byte_count != manifest.byte_count {
        return Err(conflict(
            "bulk artifact byte count changed during migration",
        ));
    }
    let actual_witness = hashing.finish();
    if actual_witness != plan.source_content_witness
        || manifest.byte_count != plan.source_byte_count
    {
        return Err(stale("bulk migration artifact changed after planning")
            .with_detail(
                "expected_source_witness",
                plan.source_content_witness.to_string(),
            )
            .with_detail("actual_source_witness", actual_witness.to_string()));
    }
    apply_verified(store_root, plan)
}

fn apply_verified(
    store_root: impl AsRef<Path>,
    plan: MigrationPlan,
) -> Result<MigrationResult, MachineError> {
    if plan.schema_version != elements_schema::SNAPSHOT_MIGRATION_SCHEMA_VERSION {
        return Err(unsupported(
            "migration plan schema version",
            &plan.schema_version,
        ));
    }
    let root = store_root.as_ref();
    fs::create_dir_all(root).map_err(|error| io_error("create migration store", root, &error))?;
    let published = match plan.dataset {
        SnapshotDatasetKind::Intent => apply_intent(root, &plan)?,
        SnapshotDatasetKind::Structure => apply_structure(root, &plan)?,
    };
    // Publication returns the exact immutable manifest that won the CAS. Do
    // not export through the mutable selection record here: another writer
    // may select a different snapshot before evidence is appended.
    let store = ChunkedSnapshotStore::open(root)?;
    let manifest = store.read_manifest(plan.dataset, &published.manifest_id)?;
    let export = export_manifest(&store, &manifest, plan.source_format)?;
    let evidence = SnapshotMigrationEvidence {
        schema_version: elements_schema::SNAPSHOT_MIGRATION_SCHEMA_VERSION.into(),
        record_type: elements_schema::SNAPSHOT_MIGRATION_RECORD_TYPE.into(),
        migration_id: plan.migration_id.clone(),
        source_format: plan.source_format,
        dataset: plan.dataset,
        source_schema_versions: plan.source_schema_versions.clone(),
        source_content_witness: plan.source_content_witness.clone(),
        source_byte_count: plan.source_byte_count,
        target_manifest_id: published.manifest_id.clone(),
        target_snapshot_id: plan.target_snapshot_id.clone(),
        target_root_witness: published.root_witness.clone(),
        target_export_format: plan.source_format.export_format().into(),
        target_export_witness: export_witness(&export),
        target_export_byte_count: export.len() as u64,
        migrated_item_count: plan.migrated_item_count,
    };
    append_evidence(root, &evidence)?;
    Ok(MigrationResult {
        plan,
        published,
        evidence,
    })
}

fn apply_intent(root: &Path, plan: &MigrationPlan) -> Result<PublishedSnapshot, MachineError> {
    if plan.intent_elements.is_empty() {
        return Err(invalid(
            "intent migration contains no representable elements",
        ));
    }
    let store = ChunkedIntentStore::open(root)?;
    if let Some(existing) = store
        .selected_source()?
        .filter(|source| source.manifest.manifest_id == plan.target_manifest_id)
    {
        return Ok(PublishedSnapshot {
            dataset: SnapshotDatasetKind::Intent,
            manifest_id: existing.manifest.manifest_id,
            root_witness: existing.manifest.root_witness,
        });
    }
    let source = IntentViewSource {
        source_id: identity(format!(
            "source:migration:{}",
            short_digest(&plan.source_content_witness)
        ))?,
        kind: IntentViewSourceKind::Imported,
        precedence: 0,
        version: None,
        lifecycle: None,
        elements: plan.intent_elements.clone(),
        scope: IntentScope::default(),
    };
    let draft = IntentSnapshotDraft {
        manifest_id: plan.target_manifest_id.clone(),
        snapshot_id: plan.target_snapshot_id.clone(),
        project_id: plan.project_id.clone(),
        source,
        parent_snapshot: selected_parent(root, SnapshotDatasetKind::Intent)?,
        producer_id: identity("elements.snapshot-migration")?,
        producer_version: identity(format!("elements-app/{}", env!("CARGO_PKG_VERSION")))?,
        created_at: identity("migration")?,
        input_witnesses: BTreeMap::from([("source".into(), plan.source_content_witness.clone())]),
        compatibility: SnapshotCompatibility {
            reader_schema_version: elements_schema::SNAPSHOT_MANIFEST_SCHEMA_VERSION.into(),
            export_formats: vec!["elements.intent-element/8.0-jsonl".into()],
            features: vec!["legacy-source-witness-extension".into()],
        },
        quotas: SnapshotQuotas::default(),
    };
    store.publish_source(
        &draft,
        parent_root(root, SnapshotDatasetKind::Intent)?.as_ref(),
    )
}

fn apply_structure(root: &Path, plan: &MigrationPlan) -> Result<PublishedSnapshot, MachineError> {
    let store = ChunkedSnapshotStore::open(root)?;
    let summary = structural_summary(plan);
    publish_structural_snapshot(
        &store,
        &summary,
        &plan.scaffold_records,
        &plan.observation_records,
    )
}

/// Export the selected snapshot in the canonical format corresponding to the
/// supplied migration source format.
pub fn export_selected(
    store_root: impl AsRef<Path>,
    dataset: SnapshotDatasetKind,
    source_format: SnapshotMigrationSourceFormat,
) -> Result<Vec<u8>, MachineError> {
    if source_format.dataset() != dataset {
        return Err(invalid("migration export format does not match dataset"));
    }
    let store = ChunkedSnapshotStore::open(store_root)?;
    let manifest = store
        .selected_manifest(dataset)?
        .ok_or_else(|| not_found("selected snapshot for export"))?;
    export_manifest(&store, &manifest, source_format)
}

/// Export one exact immutable manifest in the canonical format corresponding
/// to the supplied migration source format. The caller must retain the
/// manifest identity it intends to export; this deliberately does not consult
/// the mutable per-dataset selection record.
fn export_manifest(
    store: &ChunkedSnapshotStore,
    manifest: &SnapshotManifest,
    source_format: SnapshotMigrationSourceFormat,
) -> Result<Vec<u8>, MachineError> {
    if manifest.dataset != source_format.dataset() {
        return Err(invalid(
            "migration export format does not match manifest dataset",
        ));
    }
    let mut rows = Vec::<(u64, String, Value)>::new();
    for reference in &manifest.chunks {
        let chunk = store.read_snapshot_chunk(manifest, reference)?;
        for item in chunk.items {
            match manifest.dataset {
                SnapshotDatasetKind::Intent => rows.push((0, item.order_key, item.value)),
                SnapshotDatasetKind::Structure => {
                    let stream = item.value.get("stream").and_then(Value::as_str);
                    let wanted = match source_format {
                        SnapshotMigrationSourceFormat::ScaffoldJsonl => stream == Some("scaffold"),
                        SnapshotMigrationSourceFormat::ObservationJsonl => {
                            stream == Some("semantic")
                        }
                        _ => false,
                    };
                    if wanted {
                        rows.push((
                            item.value
                                .get("export_ordinal")
                                .and_then(Value::as_u64)
                                .unwrap_or(0),
                            item.order_key,
                            item.value
                                .get("record")
                                .cloned()
                                .ok_or_else(|| invalid("structural chunk item has no record"))?,
                        ));
                    }
                }
            }
        }
    }
    rows.sort_by(|left, right| left.0.cmp(&right.0).then_with(|| left.1.cmp(&right.1)));
    let mut bytes = Vec::new();
    for (_, _, value) in rows {
        serde_json::to_writer(&mut bytes, &value)
            .map_err(|error| internal(format!("encode migration export: {error}")))?;
        bytes.push(b'\n');
    }
    Ok(bytes)
}

fn parse_source(
    format: SnapshotMigrationSourceFormat,
    bytes: &[u8],
) -> Result<ParsedSource, MachineError> {
    parse_source_reader(format, Cursor::new(bytes))
}

fn parse_source_reader(
    format: SnapshotMigrationSourceFormat,
    reader: impl Read,
) -> Result<ParsedSource, MachineError> {
    match format {
        SnapshotMigrationSourceFormat::IntentJsonl
        | SnapshotMigrationSourceFormat::V8IntentJsonl => parse_intent(format, reader),
        SnapshotMigrationSourceFormat::ScaffoldJsonl => parse_scaffold(reader),
        SnapshotMigrationSourceFormat::ObservationJsonl => parse_observations(reader),
    }
}

struct ParsedSource {
    schema_versions: Vec<String>,
    item_count: u64,
    intent_elements: Vec<V8IntentElement>,
    scaffold_records: Vec<Record>,
    observation_records: Vec<elements_schema::V6Record>,
}

fn parse_intent(
    format: SnapshotMigrationSourceFormat,
    reader: impl Read,
) -> Result<ParsedSource, MachineError> {
    let mut elements = Vec::new();
    let mut versions = BTreeSet::new();
    for (line_number, line) in BufReader::new(reader).split(b'\n').enumerate() {
        let line = line.map_err(|error| {
            io_error(
                "read intent migration source",
                Path::new("<source>"),
                &error,
            )
        })?;
        if line.iter().all(u8::is_ascii_whitespace) {
            continue;
        }
        let value: Value = serde_json::from_slice(&line).map_err(|error| {
            invalid(format!(
                "intent migration line {} is invalid JSON: {error}",
                line_number + 1
            ))
        })?;
        let schema = value
            .get("schema_version")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                invalid(format!(
                    "intent migration line {} has no schema_version",
                    line_number + 1
                ))
            })?;
        if !format.schema_versions().contains(&schema) {
            return Err(unsupported("intent source schema version", schema)
                .with_detail("line", (line_number + 1).to_string()));
        }
        versions.insert(schema.to_owned());
        let element = if schema == V8_INTENT_ELEMENT_SCHEMA_VERSION {
            serde_json::from_value::<V8IntentElement>(value).map_err(|error| {
                invalid(format!(
                    "decode v8 intent line {}: {error}",
                    line_number + 1
                ))
            })?
        } else {
            if value.get("record_type").and_then(Value::as_str) != Some("planned_element") {
                return Err(unsupported(
                    "legacy intent record type",
                    value
                        .get("record_type")
                        .and_then(Value::as_str)
                        .unwrap_or("<missing>"),
                )
                .with_detail("representable_as", "intent_element"));
            }
            let record = serde_json::from_value::<IntentRecord>(value).map_err(|error| {
                invalid(format!(
                    "decode legacy intent line {}: {error}",
                    line_number + 1
                ))
            })?;
            if record.validate().has_errors() {
                return Err(invalid(format!(
                    "legacy intent line {} fails validation",
                    line_number + 1
                )));
            }
            legacy_element(record, line_number + 1)?
        };
        let validation = validate_v8_intent_element(&element);
        if let Some(issue) = validation.issues.first() {
            return Err(invalid(format!("intent line {}: {issue}", line_number + 1)));
        }
        elements.push(element);
    }
    if elements.is_empty() {
        return Err(invalid("intent migration contains no records"));
    }
    Ok(ParsedSource {
        schema_versions: versions.into_iter().collect(),
        item_count: elements.len() as u64,
        intent_elements: elements,
        scaffold_records: Vec::new(),
        observation_records: Vec::new(),
    })
}

fn legacy_element(record: IntentRecord, sequence: usize) -> Result<V8IntentElement, MachineError> {
    let IntentRecord::PlannedElement(value) = record else {
        return Err(unsupported(
            "legacy intent record type",
            &format!("{:?}", record.record_type()),
        )
        .with_detail("representable_as", "intent_element"));
    };
    let stable_id = identity(value.stable_id().to_owned())?;
    let revision_id = identity(value.common.id.clone())?;
    let lifecycle = match value.lifecycle {
        elements_schema::IntentLifecycle::Proposed => WorkingIntentLifecycle::Proposed,
        elements_schema::IntentLifecycle::Accepted => WorkingIntentLifecycle::Accepted,
        elements_schema::IntentLifecycle::Superseded => WorkingIntentLifecycle::Superseded,
        elements_schema::IntentLifecycle::Deferred
        | elements_schema::IntentLifecycle::Withdrawn
        | elements_schema::IntentLifecycle::NotApplicable => WorkingIntentLifecycle::Retired,
    };
    let selector = legacy_selector(&value)?;
    let mut extensions = value.extensions.clone();
    let legacy_record = IntentRecord::PlannedElement(value.clone());
    extensions.insert(
        "x-elements/legacy-intent".into(),
        serde_json::to_value(&legacy_record)
            .map_err(|error| internal(format!("retain legacy intent record: {error}")))?,
    );
    extensions.insert(
        "x-elements/legacy-source-sequence".into(),
        Value::from(sequence as u64),
    );
    Ok(V8IntentElement {
        schema_version: V8_INTENT_ELEMENT_SCHEMA_VERSION.into(),
        record_type: "intent_element".into(),
        intent_element_id: stable_id,
        revision_id,
        content_witness: (!value.content_witness.is_empty())
            .then(|| ContentWitness::new(value.content_witness.clone()).ok())
            .flatten(),
        lifecycle,
        project_id: value.common.project_id.clone(),
        parent_id: value.parent_id.clone().map(identity).transpose()?,
        explicit_root: value.parent_id.is_none(),
        kind: identity(format!("legacy.intent/{:?}", value.specificity).to_ascii_lowercase())?,
        name: Some(value.name.clone()),
        repo_relative_path: None,
        language: None,
        selector,
        scope: IntentScope::default(),
        tombstone: false,
        content: serde_json::json!({
            "description": value.description.clone(),
            "realization": value.realization,
            "plan_kind": value.plan_kind,
            "mappings": value.mappings.clone(),
        }),
        recorded_at: value.recorded_at.clone(),
        extensions,
    })
}

fn legacy_selector(
    value: &elements_schema::PlannedElement,
) -> Result<Option<V8Selector>, MachineError> {
    let Some(realization) = value.primary_realization.as_ref() else {
        return Ok(None);
    };
    match realization {
        elements_schema::PrimaryRealizationDeclaration::Selector { selector } => {
            Ok(Some(V8Selector {
                element_ids: selector
                    .element_ids
                    .iter()
                    .cloned()
                    .map(identity)
                    .collect::<Result<_, _>>()?,
                element_kinds: selector
                    .kinds
                    .iter()
                    .cloned()
                    .map(identity)
                    .collect::<Result<_, _>>()?,
                path_patterns: selector
                    .path_globs
                    .iter()
                    .cloned()
                    .map(identity)
                    .collect::<Result<_, _>>()?,
                languages: selector
                    .languages
                    .iter()
                    .cloned()
                    .map(identity)
                    .collect::<Result<_, _>>()?,
                tags: selector
                    .tags
                    .iter()
                    .cloned()
                    .map(identity)
                    .collect::<Result<_, _>>()?,
            }))
        }
        elements_schema::PrimaryRealizationDeclaration::ElementId { element_id } => {
            Ok(Some(V8Selector {
                element_ids: vec![identity(element_id.clone())?],
                element_kinds: Vec::new(),
                path_patterns: Vec::new(),
                languages: Vec::new(),
                tags: Vec::new(),
            }))
        }
        elements_schema::PrimaryRealizationDeclaration::SemanticLocator { .. } => Ok(None),
    }
}

fn parse_scaffold(reader: impl Read) -> Result<ParsedSource, MachineError> {
    let report = elements_core::jsonl::read(reader).map_err(|error| {
        io_error(
            "read scaffold migration source",
            Path::new("<source>"),
            &error,
        )
    })?;
    if let Some(diagnostic) = report.diagnostics.first() {
        return Err(invalid(format!("scaffold migration source: {diagnostic}")));
    }
    if report.records.is_empty() {
        return Err(invalid("scaffold migration contains no records"));
    }
    Ok(ParsedSource {
        schema_versions: vec!["elements.scaffold/8.0".into()],
        item_count: report.records.len() as u64,
        intent_elements: Vec::new(),
        scaffold_records: report.records,
        observation_records: Vec::new(),
    })
}

fn parse_observations(reader: impl Read) -> Result<ParsedSource, MachineError> {
    let mut records = Vec::new();
    for (line_number, line) in BufReader::new(reader).split(b'\n').enumerate() {
        let line = line.map_err(|error| {
            io_error(
                "read observation migration source",
                Path::new("<source>"),
                &error,
            )
        })?;
        if line.iter().all(u8::is_ascii_whitespace) {
            continue;
        }
        let text = std::str::from_utf8(&line).map_err(|error| {
            invalid(format!(
                "observation line {} is not UTF-8: {error}",
                line_number + 1
            ))
        })?;
        let record = elements_schema::decode_v6_record(text).map_err(|error| {
            let schema = serde_json::from_str::<Value>(text).ok().and_then(|value| {
                value
                    .get("schema_version")
                    .and_then(Value::as_str)
                    .map(str::to_owned)
            });
            if let Some(schema) = schema
                && schema != V6_SEMANTIC_GRAPH_SCHEMA_VERSION
            {
                return unsupported("observation source schema version", &schema)
                    .with_detail("line", (line_number + 1).to_string());
            }
            invalid(format!(
                "decode observation line {}: {error}",
                line_number + 1
            ))
        })?;
        records.push(record);
    }
    if records.is_empty() {
        return Err(invalid("observation migration contains no records"));
    }
    Ok(ParsedSource {
        schema_versions: vec![V6_SEMANTIC_GRAPH_SCHEMA_VERSION.into()],
        item_count: records.len() as u64,
        intent_elements: Vec::new(),
        scaffold_records: Vec::new(),
        observation_records: records,
    })
}

fn structural_summary(plan: &MigrationPlan) -> SnapshotSummary {
    let empty = source_witness(&[]);
    let scaffold = if plan.source_format == SnapshotMigrationSourceFormat::ScaffoldJsonl {
        plan.source_content_witness.clone()
    } else {
        empty.clone()
    };
    let observations = if plan.source_format == SnapshotMigrationSourceFormat::ObservationJsonl {
        plan.source_content_witness.clone()
    } else {
        empty.clone()
    };
    SnapshotSummary {
        snapshot_id: plan.target_snapshot_id.to_string(),
        project_id: plan.project_id.to_string(),
        source_content_witness: plan.source_content_witness.to_string(),
        registry_content_witness: empty.to_string(),
        scaffold_content_witness: scaffold.to_string(),
        scaffold_file_signature: String::new(),
        observation_content_witness: observations.to_string(),
        extractor_config_witness: empty.to_string(),
        content_witness: plan.source_content_witness.to_string(),
        element_count: plan.scaffold_records.len() as u64,
        relationship_count: 0,
        source_input_count: 0,
    }
}

fn append_evidence(root: &Path, evidence: &SnapshotMigrationEvidence) -> Result<(), MachineError> {
    let path = root.join(DEFAULT_MIGRATION_EVIDENCE);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|error| io_error("create migration evidence directory", parent, &error))?;
    }
    let existing = fs::read_to_string(&path).unwrap_or_default();
    for line in existing.lines().filter(|line| !line.trim().is_empty()) {
        let prior = serde_json::from_str::<SnapshotMigrationEvidence>(line)
            .map_err(|error| invalid(format!("invalid migration evidence: {error}")))?;
        if prior.migration_id == evidence.migration_id {
            if prior == *evidence {
                return Ok(());
            }
            return Err(conflict("migration ID already has different evidence"));
        }
    }
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)
        .map_err(|error| io_error("open migration evidence", &path, &error))?;
    serde_json::to_writer(&mut file, evidence)
        .map_err(|error| internal(format!("encode migration evidence: {error}")))?;
    file.write_all(b"\n")
        .map_err(|error| io_error("write migration evidence", &path, &error))?;
    file.sync_all()
        .map_err(|error| io_error("sync migration evidence", &path, &error))
}

fn selected_parent(
    root: &Path,
    dataset: SnapshotDatasetKind,
) -> Result<Option<elements_schema::SnapshotParent>, MachineError> {
    let store = ChunkedSnapshotStore::open(root)?;
    store.selected_manifest(dataset).map(|value| {
        value.map(|manifest| elements_schema::SnapshotParent {
            snapshot_id: manifest.snapshot_id,
            root_witness: manifest.root_witness,
        })
    })
}

fn parent_root(
    root: &Path,
    dataset: SnapshotDatasetKind,
) -> Result<Option<ContentWitness>, MachineError> {
    let store = ChunkedSnapshotStore::open(root)?;
    Ok(store
        .selected_manifest(dataset)?
        .map(|manifest| manifest.root_witness))
}

fn source_witness(bytes: &[u8]) -> ContentWitness {
    witness(MIGRATION_SOURCE_WITNESS_DOMAIN, bytes)
}

/// Adds the migration witness domain and byte accounting while forwarding a
/// bounded stream to the parser. The parser's `BufReader` controls the read
/// size; this wrapper never allocates based on total source size.
struct MigrationHashingReader<R> {
    reader: R,
    digest: Sha256,
    byte_count: u64,
}

impl<R> MigrationHashingReader<R> {
    fn new(reader: R) -> Self {
        let mut digest = Sha256::new();
        digest.update(MIGRATION_SOURCE_WITNESS_DOMAIN);
        Self {
            reader,
            digest,
            byte_count: 0,
        }
    }

    fn finish(self) -> ContentWitness {
        ContentWitness::new(format!("sha256:{:x}", self.digest.finalize()))
            .expect("SHA-256 witness has the required shape")
    }
}

impl<R: Read> Read for MigrationHashingReader<R> {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        let count = self.reader.read(buffer)?;
        self.byte_count = self.byte_count.saturating_add(count as u64);
        self.digest.update(&buffer[..count]);
        Ok(count)
    }
}

fn export_witness(bytes: &[u8]) -> ContentWitness {
    witness(MIGRATION_EXPORT_WITNESS_DOMAIN, bytes)
}

fn witness(domain: &[u8], bytes: &[u8]) -> ContentWitness {
    let mut digest = Sha256::new();
    digest.update(domain);
    digest.update(bytes);
    ContentWitness::new(format!("sha256:{:x}", digest.finalize()))
        .expect("SHA-256 witness has the required shape")
}

fn short_digest(witness: &ContentWitness) -> String {
    witness.as_str().trim_start_matches("sha256:")[..24].into()
}

fn migration_digest(
    source_witness: &ContentWitness,
    project_id: &ProjectId,
    source_format: SnapshotMigrationSourceFormat,
) -> String {
    let mut digest = Sha256::new();
    digest.update(b"elements.snapshot-migration/identity/1\0");
    digest.update(source_witness.as_str().as_bytes());
    digest.update(b"\0");
    digest.update(project_id.to_string().as_bytes());
    digest.update(b"\0");
    digest.update(format!("{source_format:?}").as_bytes());
    format!("{:x}", digest.finalize())[..24].into()
}

fn identity(value: impl Into<String>) -> Result<V6Identity, MachineError> {
    V6Identity::new(value).map_err(|error| invalid(format!("invalid migration identity: {error}")))
}

fn dataset_name(dataset: SnapshotDatasetKind) -> &'static str {
    match dataset {
        SnapshotDatasetKind::Intent => "intent",
        SnapshotDatasetKind::Structure => "structure",
    }
}

fn invalid(message: impl Into<String>) -> MachineError {
    MachineError::new(ErrorKind::InvalidInput, message, false)
}

fn stale(message: impl Into<String>) -> MachineError {
    MachineError::new(ErrorKind::StaleState, message, true)
}

fn conflict(message: impl Into<String>) -> MachineError {
    MachineError::new(ErrorKind::Conflict, message, true)
}

fn unsupported(field: &str, value: &str) -> MachineError {
    MachineError::new(
        ErrorKind::Unsupported,
        format!("unsupported {field}: {value}"),
        false,
    )
    .with_detail("field", field)
    .with_detail("value", value)
}

fn not_found(message: impl Into<String>) -> MachineError {
    MachineError::new(ErrorKind::NotFound, message, false)
}

fn internal(message: impl Into<String>) -> MachineError {
    MachineError::new(ErrorKind::Internal, message, true)
}

fn io_error(action: &str, path: &Path, error: &std::io::Error) -> MachineError {
    MachineError::new(
        ErrorKind::Internal,
        format!("{action} {}: {error}", path.display()),
        true,
    )
    .with_detail("path", path.display().to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    fn project() -> ProjectId {
        ProjectId::new("project:migration-test").unwrap()
    }

    fn v8(id: &str) -> Value {
        serde_json::json!({
            "schema_version": V8_INTENT_ELEMENT_SCHEMA_VERSION,
            "record_type": "intent_element",
            "intent_element_id": id,
            "revision_id": format!("revision:{id}"),
            "lifecycle": "working",
            "kind": "file",
            "name": id,
            "content": {"desired": true}
        })
    }

    #[test]
    fn plan_is_write_free_and_deterministic() {
        let bytes = format!("{}\n", v8("intent:a")).into_bytes();
        let request = MigrationRequest {
            source_format: SnapshotMigrationSourceFormat::V8IntentJsonl,
            source_name: "intent.jsonl".into(),
            source_bytes: bytes,
            project_id: project(),
        };
        let first = plan(&request).unwrap();
        let second = plan(&request).unwrap();
        assert_eq!(first.migration_id, second.migration_id);
        assert_eq!(first.target_manifest_id, second.target_manifest_id);
        assert!(first.intent_elements.len() == 1);
    }

    #[test]
    fn apply_round_trips_and_exact_retry_is_idempotent() {
        let root = tempdir().unwrap();
        let bytes = format!("{}\n", v8("intent:a")).into_bytes();
        let request = MigrationRequest {
            source_format: SnapshotMigrationSourceFormat::V8IntentJsonl,
            source_name: "intent.jsonl".into(),
            source_bytes: bytes.clone(),
            project_id: project(),
        };
        let first = apply(root.path(), plan(&request).unwrap(), &bytes).unwrap();
        let second = apply(root.path(), plan(&request).unwrap(), &bytes).unwrap();
        assert_eq!(first.evidence, second.evidence);
        assert_eq!(first.published, second.published);
        let exported = export_selected(
            root.path(),
            SnapshotDatasetKind::Intent,
            SnapshotMigrationSourceFormat::V8IntentJsonl,
        )
        .unwrap();
        assert_eq!(
            serde_json::from_slice::<Value>(exported.trim_ascii_end()).unwrap()["intent_element_id"],
            "intent:a"
        );
        assert_eq!(
            fs::read_to_string(root.path().join(DEFAULT_MIGRATION_EVIDENCE))
                .unwrap()
                .lines()
                .count(),
            1
        );
    }

    #[test]
    fn evidence_export_uses_published_manifest_after_selection_changes() {
        let root = tempdir().unwrap();
        let first_bytes = format!("{}\n", v8("intent:first")).into_bytes();
        let first_request = MigrationRequest {
            source_format: SnapshotMigrationSourceFormat::V8IntentJsonl,
            source_name: "first.jsonl".into(),
            source_bytes: first_bytes.clone(),
            project_id: project(),
        };
        let first = apply(root.path(), plan(&first_request).unwrap(), &first_bytes).unwrap();

        // A later writer may replace the mutable selection immediately after
        // the migration CAS succeeds. The migration's evidence must still be
        // computed from its own immutable manifest.
        let second_bytes = format!("{}\n", v8("intent:second")).into_bytes();
        let second_request = MigrationRequest {
            source_format: SnapshotMigrationSourceFormat::V8IntentJsonl,
            source_name: "second.jsonl".into(),
            source_bytes: second_bytes.clone(),
            project_id: project(),
        };
        apply(root.path(), plan(&second_request).unwrap(), &second_bytes).unwrap();

        let store = ChunkedSnapshotStore::open(root.path()).unwrap();
        let first_manifest = store
            .read_manifest(SnapshotDatasetKind::Intent, &first.published.manifest_id)
            .unwrap();
        let exact = export_manifest(
            &store,
            &first_manifest,
            SnapshotMigrationSourceFormat::V8IntentJsonl,
        )
        .unwrap();
        let selected = export_selected(
            root.path(),
            SnapshotDatasetKind::Intent,
            SnapshotMigrationSourceFormat::V8IntentJsonl,
        )
        .unwrap();

        assert_eq!(
            serde_json::from_slice::<Value>(exact.trim_ascii_end()).unwrap()["intent_element_id"],
            "intent:first"
        );
        assert_eq!(
            serde_json::from_slice::<Value>(selected.trim_ascii_end()).unwrap()["intent_element_id"],
            "intent:second"
        );
        assert_eq!(first.evidence.target_export_witness, export_witness(&exact));
    }

    #[test]
    fn stale_source_and_unsupported_legacy_records_are_rejected_without_writes() {
        let root = tempdir().unwrap();
        let bytes = format!("{}\n", v8("intent:a")).into_bytes();
        let request = MigrationRequest {
            source_format: SnapshotMigrationSourceFormat::V8IntentJsonl,
            source_name: "intent.jsonl".into(),
            source_bytes: bytes.clone(),
            project_id: project(),
        };
        let migration_plan = plan(&request).unwrap();
        let error = apply(root.path(), migration_plan, b"changed\n").unwrap_err();
        assert_eq!(error.kind, ErrorKind::StaleState);
        assert!(!root.path().join("intent/selected.json").exists());
        let unsupported = serde_json::json!({
            "schema_version": "elements.intent/3.0",
            "record_type": "planned_relationship",
            "id": "relationship:one",
            "provenance": "declared",
            "source_id": "intent:a",
            "target_id": "intent:b",
            "kind": "depends_on",
            "lifecycle": "accepted",
            "realization": "unspecified"
        });
        let request = MigrationRequest {
            source_format: SnapshotMigrationSourceFormat::IntentJsonl,
            source_name: "legacy.jsonl".into(),
            source_bytes: format!("{unsupported}\n").into_bytes(),
            project_id: project(),
        };
        assert_eq!(plan(&request).unwrap_err().kind, ErrorKind::Unsupported);
    }

    #[test]
    fn bulk_artifact_migration_streams_source_and_round_trips() {
        let root = tempdir().unwrap();
        let bulk_store = BulkArtifactStore::open(root.path().join("bulk-artifacts")).unwrap();
        let mut source = Vec::new();
        for index in 0..512 {
            serde_json::to_writer(&mut source, &v8(&format!("intent:{index}"))).unwrap();
            source.push(b'\n');
        }
        let limits = elements_schema::BulkArtifactLimits {
            max_artifact_bytes: source.len() as u64 + 1,
            max_chunk_bytes: 4096,
            max_line_bytes: 1024,
            max_chunks: 256,
        };
        let mut upload = bulk_store
            .begin_upload(crate::bulk_artifact::BulkUploadRequest {
                upload_id: identity("upload:migration-stream").unwrap(),
                artifact_id: identity("artifact:migration-stream").unwrap(),
                scope_id: identity("scope:migration-stream").unwrap(),
                expected_content_witness: None,
                limits,
            })
            .unwrap();
        upload.ingest(Cursor::new(&source)).unwrap();
        assert!(upload.chunks().len() > 1);
        let artifact_manifest = upload
            .manifest(identity("manifest:bulk:migration-stream").unwrap())
            .unwrap();
        let handle = upload.finalize(&artifact_manifest).unwrap();
        let request = BulkMigrationRequest {
            source_format: SnapshotMigrationSourceFormat::V8IntentJsonl,
            source_name: "bulk:intent.jsonl".into(),
            artifact_store: &bulk_store,
            artifact_handle: &handle,
            project_id: project(),
        };
        let plan = plan_bulk(&request).unwrap();
        assert_eq!(plan.source_byte_count, source.len() as u64);
        assert_eq!(plan.migrated_item_count, 512);
        let applied = apply_bulk(root.path(), plan, &bulk_store, &handle).unwrap();
        let exported = export_selected(
            root.path(),
            SnapshotDatasetKind::Intent,
            SnapshotMigrationSourceFormat::V8IntentJsonl,
        )
        .unwrap();
        assert_eq!(exported.lines().count(), 512);
        assert_eq!(applied.evidence.source_byte_count, source.len() as u64);
    }

    #[test]
    fn bulk_artifact_plan_accepts_source_over_inline_bound() {
        let root = tempdir().unwrap();
        let bulk_store = BulkArtifactStore::open(root.path().join("bulk-artifacts")).unwrap();
        let mut source = Vec::new();
        for index in 0..600 {
            let mut value = v8(&format!("intent:large:{index}"));
            value["content"] = Value::String("x".repeat(15 * 1024));
            serde_json::to_writer(&mut source, &value).unwrap();
            source.push(b'\n');
        }
        assert!(source.len() > 8 * 1024 * 1024);
        let limits = elements_schema::BulkArtifactLimits {
            max_artifact_bytes: source.len() as u64 + 1,
            max_chunk_bytes: 256 * 1024,
            max_line_bytes: 32 * 1024,
            max_chunks: 256,
        };
        let mut upload = bulk_store
            .begin_upload(crate::bulk_artifact::BulkUploadRequest {
                upload_id: identity("upload:large-migration-stream").unwrap(),
                artifact_id: identity("artifact:large-migration-stream").unwrap(),
                scope_id: identity("scope:large-migration-stream").unwrap(),
                expected_content_witness: None,
                limits,
            })
            .unwrap();
        upload.ingest(Cursor::new(&source)).unwrap();
        let manifest = upload
            .manifest(identity("manifest:bulk:large-migration-stream").unwrap())
            .unwrap();
        let handle = upload.finalize(&manifest).unwrap();
        let plan = plan_bulk(&BulkMigrationRequest {
            source_format: SnapshotMigrationSourceFormat::V8IntentJsonl,
            source_name: "bulk:large-intent.jsonl".into(),
            artifact_store: &bulk_store,
            artifact_handle: &handle,
            project_id: project(),
        })
        .unwrap();
        assert_eq!(plan.source_byte_count, source.len() as u64);
        assert_eq!(plan.migrated_item_count, 600);
    }
}
