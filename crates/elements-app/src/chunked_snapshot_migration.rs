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
    sync::atomic::{AtomicU64, Ordering},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use elements_schema::{
    ContentWitness, IntentRecord, IntentScope, IntentViewSource, IntentViewSourceKind, ProjectId,
    Record, SnapshotCompatibility, SnapshotDatasetKind, SnapshotManifest,
    SnapshotMigrationEvidence, SnapshotMigrationSourceFormat, SnapshotQuotas,
    V6_SEMANTIC_GRAPH_SCHEMA_VERSION, V6Identity, V8_INTENT_ELEMENT_SCHEMA_VERSION,
    V8IntentElement, V8Selector, WorkingIntentLifecycle, validate_v8_intent_element,
};
use rusqlite::{Connection, params};
use serde::Serialize;
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::{
    ErrorKind, MachineError,
    bulk_artifact::BulkArtifactStore,
    chunked_intent_store::{ChunkedIntentStore, IntentSnapshotDraft},
    chunked_snapshot_store::{ChunkedSnapshotStore, PublishedSnapshot},
    structural_cache::{
        SnapshotSummary, StructuralSnapshotItem, publish_structural_snapshot,
        publish_structural_snapshot_stream,
    },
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

/// Metadata produced by a streaming source validation pass.
#[derive(Clone, Debug, Default)]
struct SourceSummary {
    schema_versions: Vec<String>,
    item_count: u64,
}

#[allow(clippy::large_enum_variant)]
enum ScannedRecord {
    Intent {
        element: V8IntentElement,
    },
    Scaffold {
        ordinal: u64,
        record: Record,
    },
    Observation {
        ordinal: u64,
        record: elements_schema::V6Record,
    },
}

/// Disk-backed normalized rows used only while applying one bulk migration.
/// The source handle remains the immutable authority; this table is a
/// rebuildable ordering/validation workspace and contains no selection state.
struct BulkMigrationStage {
    connection: Connection,
    stage_id: String,
}

struct ExportSummary {
    witness: ContentWitness,
    byte_count: u64,
}

struct ExportHasher {
    digest: Sha256,
    byte_count: u64,
}

impl ExportHasher {
    fn new() -> Self {
        let mut digest = Sha256::new();
        digest.update(MIGRATION_EXPORT_WITNESS_DOMAIN);
        Self {
            digest,
            byte_count: 0,
        }
    }

    fn finish(self) -> ExportSummary {
        ExportSummary {
            witness: ContentWitness::new(format!("sha256:{:x}", self.digest.finalize()))
                .expect("SHA-256 witness has the required shape"),
            byte_count: self.byte_count,
        }
    }
}

impl Write for ExportHasher {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.digest.update(bytes);
        self.byte_count = self.byte_count.saturating_add(bytes.len() as u64);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

const BULK_STAGE_SCHEMA: &str = "elements.bulk-migration-stage/1.0";
const BULK_STAGE_BUSY_TIMEOUT: Duration = Duration::from_secs(5);
static NEXT_BULK_STAGE_ID: AtomicU64 = AtomicU64::new(0);

impl BulkMigrationStage {
    fn open(root: &Path, migration_id: &V6Identity) -> Result<Self, MachineError> {
        fs::create_dir_all(root)
            .map_err(|error| io_error("create bulk migration stage", root, &error))?;
        let path = root.join(".bulk-migration.sqlite3");
        let connection = Connection::open(&path).map_err(|error| {
            io_error("open bulk migration stage", &path, &io::Error::other(error))
        })?;
        connection
            .busy_timeout(BULK_STAGE_BUSY_TIMEOUT)
            .map_err(sql_error)?;
        connection
            .execute_batch(
                "CREATE TABLE IF NOT EXISTS bulk_migration_rows(
                    stage_id TEXT NOT NULL,
                    stream TEXT NOT NULL,
                    source_ordinal INTEGER NOT NULL,
                    order_key TEXT NOT NULL,
                    value TEXT NOT NULL,
                    PRIMARY KEY(stage_id, order_key)
                );
                CREATE INDEX IF NOT EXISTS bulk_migration_order
                    ON bulk_migration_rows(stage_id, order_key);",
            )
            .map_err(|error| internal(format!("initialize {BULK_STAGE_SCHEMA}: {error}")))?;
        Ok(Self {
            connection,
            stage_id: ephemeral_stage_id(migration_id),
        })
    }

    fn populate(
        &mut self,
        format: SnapshotMigrationSourceFormat,
        reader: impl Read,
    ) -> Result<SourceSummary, MachineError> {
        let transaction = self.connection.transaction().map_err(sql_error)?;
        transaction
            .execute(
                "DELETE FROM bulk_migration_rows WHERE stage_id = ?1",
                params![self.stage_id],
            )
            .map_err(sql_error)?;
        let mut insert = transaction
            .prepare(
                "INSERT INTO bulk_migration_rows(stage_id, stream, source_ordinal, order_key, value)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
            )
            .map_err(sql_error)?;
        let summary = scan_source(format, reader, |record| {
            let (stream, ordinal, order_key, value) = match record {
                ScannedRecord::Intent { element } => {
                    let value = serde_json::to_value(&element).map_err(|error| {
                        internal(format!("encode staged intent element: {error}"))
                    })?;
                    let order_key =
                        crate::chunked_intent_store::intent_order_key(&element, &value)?;
                    ("intent", 0, order_key, value)
                }
                ScannedRecord::Scaffold { ordinal, record } => {
                    let value = serde_json::to_value(&record).map_err(|error| {
                        internal(format!("encode staged scaffold record: {error}"))
                    })?;
                    let record_id = value.get("id").and_then(Value::as_str).unwrap_or("unknown");
                    ("scaffold", ordinal, format!("scaffold:{record_id}"), value)
                }
                ScannedRecord::Observation { ordinal, record } => {
                    let value = serde_json::to_value(&record).map_err(|error| {
                        internal(format!("encode staged observation record: {error}"))
                    })?;
                    let revision = record.revision_id().unwrap_or("");
                    (
                        "semantic",
                        ordinal,
                        format!("semantic:{}:{revision}", record.record_id()),
                        value,
                    )
                }
            };
            let value = serde_json::to_string(&value)
                .map_err(|error| internal(format!("encode staged migration row: {error}")))?;
            insert
                .execute(params![
                    self.stage_id,
                    stream,
                    i64::try_from(ordinal)
                        .map_err(|_| invalid("bulk source ordinal exceeds SQLite range"))?,
                    order_key,
                    value
                ])
                .map_err(|error| {
                    if let rusqlite::Error::SqliteFailure(_, _) = error {
                        conflict("bulk migration source contains a duplicate order key")
                    } else {
                        sql_error(error)
                    }
                })?;
            Ok(())
        })?;
        drop(insert);
        transaction.commit().map_err(sql_error)?;
        Ok(summary)
    }

    fn clear(&self) -> Result<(), MachineError> {
        self.connection
            .execute(
                "DELETE FROM bulk_migration_rows WHERE stage_id = ?1",
                params![self.stage_id],
            )
            .map_err(sql_error)?;
        Ok(())
    }

    fn export_summary(
        &self,
        format: SnapshotMigrationSourceFormat,
    ) -> Result<ExportSummary, MachineError> {
        let (stream, order) = match format {
            SnapshotMigrationSourceFormat::IntentJsonl
            | SnapshotMigrationSourceFormat::V8IntentJsonl => ("intent", "order_key"),
            SnapshotMigrationSourceFormat::ScaffoldJsonl => ("scaffold", "source_ordinal"),
            SnapshotMigrationSourceFormat::ObservationJsonl => ("semantic", "source_ordinal"),
        };
        let query = format!(
            "SELECT value FROM bulk_migration_rows WHERE stage_id = ?1 AND stream = ?2 ORDER BY {order}, order_key"
        );
        let mut statement = self.connection.prepare(&query).map_err(sql_error)?;
        let mut rows = statement
            .query(params![self.stage_id, stream])
            .map_err(sql_error)?;
        let mut output = ExportHasher::new();
        while let Some(row) = rows.next().map_err(sql_error)? {
            let value: String = row.get(0).map_err(sql_error)?;
            let value: Value = serde_json::from_str(&value)
                .map_err(|error| invalid(format!("decode staged export row: {error}")))?;
            serde_json::to_writer(&mut output, &value)
                .map_err(|error| internal(format!("encode staged migration export: {error}")))?;
            output.write_all(b"\n").map_err(|error| {
                io_error(
                    "write staged migration export",
                    Path::new("<stage>"),
                    &error,
                )
            })?;
        }
        Ok(output.finish())
    }

    fn publish_intent(
        &self,
        root: &Path,
        plan: &MigrationPlan,
    ) -> Result<(PublishedSnapshot, ExportSummary), MachineError> {
        let store = ChunkedIntentStore::open(root)?;
        let source = IntentViewSource {
            source_id: identity(format!(
                "source:migration:{}",
                short_digest(&plan.source_content_witness)
            ))?,
            kind: IntentViewSourceKind::Imported,
            precedence: 0,
            version: None,
            lifecycle: None,
            elements: Vec::new(),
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
            input_witnesses: BTreeMap::from([(
                "source".into(),
                plan.source_content_witness.clone(),
            )]),
            compatibility: SnapshotCompatibility {
                reader_schema_version: elements_schema::SNAPSHOT_MANIFEST_SCHEMA_VERSION.into(),
                export_formats: vec!["elements.intent-element/8.0-jsonl".into()],
                features: vec!["legacy-source-witness-extension".into()],
            },
            quotas: SnapshotQuotas::default(),
        };
        let mut statement = self
            .connection
            .prepare(
                "SELECT value FROM bulk_migration_rows WHERE stage_id = ?1 AND stream = 'intent' ORDER BY order_key",
            )
            .map_err(sql_error)?;
        let mut rows = statement.query(params![self.stage_id]).map_err(sql_error)?;
        let export = self.export_summary(plan.source_format)?;
        let published = match store.publish_source_stream(
            &draft,
            || {
                let Some(row) = rows.next().map_err(sql_error)? else {
                    return Ok(None);
                };
                let value: String = row.get(0).map_err(sql_error)?;
                let value = serde_json::from_str(&value)
                    .map_err(|error| invalid(format!("decode staged intent element: {error}")))?;
                Ok(Some(value))
            },
            parent_root(root, SnapshotDatasetKind::Intent)?.as_ref(),
        ) {
            Ok(published) => published,
            Err(error) if error.kind == ErrorKind::StaleState => {
                let Some(manifest) = store
                    .selected_manifest()?
                    .filter(|manifest| manifest.manifest_id == plan.target_manifest_id)
                else {
                    return Err(error);
                };
                PublishedSnapshot {
                    dataset: SnapshotDatasetKind::Intent,
                    manifest_id: manifest.manifest_id,
                    root_witness: manifest.root_witness,
                }
            }
            Err(error) => return Err(error),
        };
        drop(rows);
        drop(statement);
        self.clear()?;
        Ok((published, export))
    }

    fn publish_structure(
        &self,
        root: &Path,
        plan: &MigrationPlan,
    ) -> Result<(PublishedSnapshot, ExportSummary), MachineError> {
        let store = ChunkedSnapshotStore::open(root)?;
        let summary = structural_summary(plan);
        let export = self.export_summary(plan.source_format)?;
        let mut statement = self
            .connection
            .prepare(
                "SELECT source_ordinal, order_key, stream, value,
                    CASE WHEN stream = 'scaffold'
                        AND json_extract(value, '$.record_type') = 'element'
                        AND NOT EXISTS (
                            SELECT 1 FROM bulk_migration_rows AS parent
                            WHERE parent.stage_id = ?1
                              AND parent.stream = 'scaffold'
                              AND json_extract(parent.value, '$.record_type') = 'containment'
                              AND json_extract(parent.value, '$.is_primary') = 1
                              AND json_extract(parent.value, '$.child') = json_extract(value, '$.id')
                        ) THEN 1 ELSE 0 END AS is_root
                 FROM bulk_migration_rows
                 WHERE stage_id = ?1
                 ORDER BY order_key",
            )
            .map_err(sql_error)?;
        let mut rows = statement.query(params![self.stage_id]).map_err(sql_error)?;
        let published = match publish_structural_snapshot_stream(&store, &summary, || {
            let Some(row) = rows.next().map_err(sql_error)? else {
                return Ok(None);
            };
            let ordinal: i64 = row.get(0).map_err(sql_error)?;
            let order_key: String = row.get(1).map_err(sql_error)?;
            let stream: String = row.get(2).map_err(sql_error)?;
            let value: String = row.get(3).map_err(sql_error)?;
            let is_root: bool = row.get::<_, i64>(4).map_err(sql_error)? != 0;
            let raw: Value = serde_json::from_str(&value)
                .map_err(|error| invalid(format!("decode staged structural row: {error}")))?;
            let (record, relationship_count, root_count, revision_count) = if stream == "scaffold" {
                let record: Record = serde_json::from_value(raw.clone())
                    .map_err(|error| invalid(format!("decode staged scaffold row: {error}")))?;
                (
                    serde_json::json!({"export_ordinal": ordinal, "record": raw, "stream": "scaffold"}),
                    u64::from(matches!(
                        record,
                        Record::Containment(_) | Record::Dependency(_)
                    )),
                    u64::from(is_root),
                    0,
                )
            } else {
                let record: elements_schema::V6Record = serde_json::from_value(raw.clone())
                    .map_err(|error| invalid(format!("decode staged observation row: {error}")))?;
                (
                    serde_json::json!({"export_ordinal": ordinal, "record": raw, "stream": "semantic"}),
                    u64::from(matches!(
                        record,
                        elements_schema::V6Record::ObservedRelationship(_)
                    )),
                    0,
                    1,
                )
            };
            Ok(Some(StructuralSnapshotItem {
                item: elements_schema::ChunkItem {
                    order_key,
                    value: record,
                },
                relationship_count,
                root_count,
                revision_count,
            }))
        }) {
            Ok(published) => published,
            Err(error) if error.kind == ErrorKind::StaleState => {
                let Some(manifest) = store
                    .selected_manifest(SnapshotDatasetKind::Structure)?
                    .filter(|manifest| manifest.manifest_id == plan.target_manifest_id)
                else {
                    return Err(error);
                };
                PublishedSnapshot {
                    dataset: SnapshotDatasetKind::Structure,
                    manifest_id: manifest.manifest_id,
                    root_witness: manifest.root_witness,
                }
            }
            Err(error) => return Err(error),
        };
        self.clear()?;
        Ok((published, export))
    }
}

impl Drop for BulkMigrationStage {
    fn drop(&mut self) {
        let _ = self.connection.execute(
            "DELETE FROM bulk_migration_rows WHERE stage_id = ?1",
            params![self.stage_id],
        );
    }
}

fn ephemeral_stage_id(migration_id: &V6Identity) -> String {
    let timestamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let sequence = NEXT_BULK_STAGE_ID.fetch_add(1, Ordering::Relaxed);
    format!(
        "{migration_id}:stage:{}:{timestamp}:{sequence}",
        std::process::id()
    )
}

#[allow(clippy::needless_pass_by_value)]
fn sql_error(error: rusqlite::Error) -> MachineError {
    internal(format!("bulk migration stage SQLite error: {error}"))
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
    let summary = scan_source(request.source_format, &mut hashing, |_| Ok(()))?;
    if hashing.byte_count != manifest.byte_count {
        return Err(conflict(
            "bulk artifact byte count changed during migration",
        ));
    }
    let source_byte_count = hashing.byte_count;
    let source_content_witness = hashing.finish();
    build_plan_from_summary(
        request.source_format,
        &request.source_name,
        request.project_id.clone(),
        source_content_witness,
        source_byte_count,
        summary,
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
    let summary = SourceSummary {
        schema_versions: parsed.schema_versions,
        item_count: parsed.item_count,
    };
    let mut plan = build_plan_from_summary(
        source_format,
        source_name,
        project_id,
        source_content_witness,
        source_byte_count,
        summary,
    )?;
    plan.intent_elements = parsed.intent_elements;
    plan.scaffold_records = parsed.scaffold_records;
    plan.observation_records = parsed.observation_records;
    Ok(plan)
}

fn build_plan_from_summary(
    source_format: SnapshotMigrationSourceFormat,
    source_name: &str,
    project_id: ProjectId,
    source_content_witness: ContentWitness,
    source_byte_count: u64,
    summary: SourceSummary,
) -> Result<MigrationPlan, MachineError> {
    let source_schema_versions = summary.schema_versions;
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
        migrated_item_count: summary.item_count,
        intent_elements: Vec::new(),
        scaffold_records: Vec::new(),
        observation_records: Vec::new(),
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
    if plan.schema_version != elements_schema::SNAPSHOT_MIGRATION_SCHEMA_VERSION {
        return Err(unsupported(
            "migration plan schema version",
            &plan.schema_version,
        ));
    }
    let manifest = artifact_store.read_manifest(artifact_handle)?;
    if manifest.encoding != elements_schema::BULK_ARTIFACT_NDJSON_ENCODING {
        return Err(unsupported(
            "bulk migration artifact encoding",
            &manifest.encoding,
        ));
    }
    let root = store_root.as_ref();
    fs::create_dir_all(root).map_err(|error| io_error("create migration store", root, &error))?;
    let mut stage = BulkMigrationStage::open(root, &plan.migration_id)?;
    let mut source = artifact_store.open_artifact(artifact_handle)?;
    let mut hashing = MigrationHashingReader::new(&mut source);
    let summary = stage.populate(plan.source_format, &mut hashing)?;
    if hashing.byte_count != manifest.byte_count {
        return Err(conflict(
            "bulk artifact byte count changed during migration",
        ));
    }
    let actual_witness = hashing.finish();
    if actual_witness != plan.source_content_witness
        || manifest.byte_count != plan.source_byte_count
        || summary.item_count != plan.migrated_item_count
        || summary.schema_versions != plan.source_schema_versions
    {
        return Err(stale("bulk migration artifact changed after planning")
            .with_detail(
                "expected_source_witness",
                plan.source_content_witness.to_string(),
            )
            .with_detail("actual_source_witness", actual_witness.to_string()));
    }
    let (published, export) = match plan.dataset {
        SnapshotDatasetKind::Intent => stage.publish_intent(root, &plan)?,
        SnapshotDatasetKind::Structure => stage.publish_structure(root, &plan)?,
    };
    finish_verified(root, plan, published, export)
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
    let store = ChunkedSnapshotStore::open(root)?;
    let manifest = store.read_manifest(plan.dataset, &published.manifest_id)?;
    let export_bytes = export_manifest(&store, &manifest, plan.source_format)?;
    let export = ExportSummary {
        witness: export_witness(&export_bytes),
        byte_count: export_bytes.len() as u64,
    };
    finish_verified(root, plan, published, export)
}

fn finish_verified(
    root: &Path,
    plan: MigrationPlan,
    published: PublishedSnapshot,
    export: ExportSummary,
) -> Result<MigrationResult, MachineError> {
    // Publication returns the exact immutable manifest that won the CAS. Do
    // not export through the mutable selection record here: another writer
    // may select a different snapshot before evidence is appended.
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
        target_export_witness: export.witness,
        target_export_byte_count: export.byte_count,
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
    let mut parsed = ParsedSource {
        schema_versions: Vec::new(),
        item_count: 0,
        intent_elements: Vec::new(),
        scaffold_records: Vec::new(),
        observation_records: Vec::new(),
    };
    let summary = scan_source(format, reader, |record| {
        match record {
            ScannedRecord::Intent { element } => parsed.intent_elements.push(element),
            ScannedRecord::Scaffold { record, .. } => parsed.scaffold_records.push(record),
            ScannedRecord::Observation { record, .. } => parsed.observation_records.push(record),
        }
        Ok(())
    })?;
    parsed.schema_versions = summary.schema_versions;
    parsed.item_count = summary.item_count;
    Ok(parsed)
}

#[allow(clippy::too_many_lines)]
fn scan_source(
    format: SnapshotMigrationSourceFormat,
    reader: impl Read,
    mut visit: impl FnMut(ScannedRecord) -> Result<(), MachineError>,
) -> Result<SourceSummary, MachineError> {
    let mut versions = BTreeSet::new();
    let mut item_count = 0_u64;
    let mut source_ordinal = 0_u64;
    for (line_number, line) in BufReader::new(reader).split(b'\n').enumerate() {
        let line =
            line.map_err(|error| io_error("read migration source", Path::new("<source>"), &error))?;
        if line.iter().all(u8::is_ascii_whitespace) {
            continue;
        }
        if format == SnapshotMigrationSourceFormat::ScaffoldJsonl {
            let text = std::str::from_utf8(&line).map_err(|error| {
                invalid(format!(
                    "scaffold line {} is not UTF-8: {error}",
                    line_number + 1
                ))
            })?;
            let trimmed = text.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with("//") {
                continue;
            }
            let record = serde_json::from_str::<Record>(text).map_err(|error| {
                invalid(format!(
                    "decode scaffold migration line {}: {error}",
                    line_number + 1
                ))
            })?;
            if let Some(issue) = record
                .validate()
                .issues
                .into_iter()
                .find(|issue| issue.severity == elements_schema::Severity::Error)
            {
                return Err(invalid(format!(
                    "scaffold line {}: {issue}",
                    line_number + 1
                )));
            }
            visit(ScannedRecord::Scaffold {
                ordinal: source_ordinal,
                record,
            })?;
        } else if format == SnapshotMigrationSourceFormat::ObservationJsonl {
            let text = std::str::from_utf8(&line).map_err(|error| {
                invalid(format!(
                    "observation line {} is not UTF-8: {error}",
                    line_number + 1
                ))
            })?;
            let record = elements_schema::decode_v6_record(text).map_err(|error| {
                invalid(format!(
                    "decode observation migration line {}: {error}",
                    line_number + 1
                ))
            })?;
            visit(ScannedRecord::Observation {
                ordinal: source_ordinal,
                record,
            })?;
        } else {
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
                })?
                .to_owned();
            if !format.schema_versions().contains(&schema.as_str()) {
                return Err(unsupported("intent source schema version", &schema)
                    .with_detail("line", (line_number + 1).to_string()));
            }
            let element = decode_intent_value(format, value, line_number + 1)?;
            visit(ScannedRecord::Intent { element })?;
            versions.insert(schema);
        }
        item_count = item_count.saturating_add(1);
        source_ordinal = source_ordinal.saturating_add(1);
    }
    if item_count == 0 {
        return Err(invalid(match format {
            SnapshotMigrationSourceFormat::IntentJsonl
            | SnapshotMigrationSourceFormat::V8IntentJsonl => {
                "intent migration contains no records"
            }
            SnapshotMigrationSourceFormat::ScaffoldJsonl => {
                "scaffold migration contains no records"
            }
            SnapshotMigrationSourceFormat::ObservationJsonl => {
                "observation migration contains no records"
            }
        }));
    }
    if format == SnapshotMigrationSourceFormat::ScaffoldJsonl {
        versions.insert("elements.scaffold/8.0".into());
    } else if format == SnapshotMigrationSourceFormat::ObservationJsonl {
        versions.insert(V6_SEMANTIC_GRAPH_SCHEMA_VERSION.into());
    }
    Ok(SourceSummary {
        schema_versions: versions.into_iter().collect(),
        item_count,
    })
}

fn decode_intent_value(
    format: SnapshotMigrationSourceFormat,
    value: Value,
    sequence: usize,
) -> Result<V8IntentElement, MachineError> {
    let schema = value
        .get("schema_version")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let element = if schema == V8_INTENT_ELEMENT_SCHEMA_VERSION {
        serde_json::from_value::<V8IntentElement>(value)
            .map_err(|error| invalid(format!("decode v8 intent line {sequence}: {error}")))?
    } else {
        if format == SnapshotMigrationSourceFormat::V8IntentJsonl {
            return Err(unsupported("intent source schema version", schema));
        }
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
        let record = serde_json::from_value::<IntentRecord>(value)
            .map_err(|error| invalid(format!("decode legacy intent line {sequence}: {error}")))?;
        if record.validate().has_errors() {
            return Err(invalid(format!(
                "legacy intent line {sequence} fails validation"
            )));
        }
        legacy_element(record, sequence)?
    };
    if let Some(issue) = validate_v8_intent_element(&element).issues.first() {
        return Err(invalid(format!("intent line {sequence}: {issue}")));
    }
    Ok(element)
}

struct ParsedSource {
    schema_versions: Vec<String>,
    item_count: u64,
    intent_elements: Vec<V8IntentElement>,
    scaffold_records: Vec<Record>,
    observation_records: Vec<elements_schema::V6Record>,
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
        observed_kind: None,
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
        element_count: if plan.source_format == SnapshotMigrationSourceFormat::ScaffoldJsonl {
            plan.migrated_item_count
        } else {
            0
        },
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
    use std::sync::{Arc, Barrier};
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

    fn scaffold_element(id: &str) -> Value {
        serde_json::json!({
            "record_type": "element",
            "id": id,
            "kind": "file",
            "name": id,
            "semantic_locator": {
                "kind": "file",
                "language": "rust",
                "repo_relative_path": format!("src/{id}.rs")
            }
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
        assert!(plan.intent_elements.is_empty());
        let applied = apply_bulk(root.path(), plan, &bulk_store, &handle).unwrap();
        let store = ChunkedSnapshotStore::open(root.path()).unwrap();
        let manifest = store
            .read_manifest(SnapshotDatasetKind::Intent, &applied.published.manifest_id)
            .unwrap();
        assert!(manifest.chunks.len() > 1);
        assert_eq!(manifest.counts.item_count, 600);
        let staged_rows: i64 = Connection::open(root.path().join(".bulk-migration.sqlite3"))
            .unwrap()
            .query_row("SELECT COUNT(*) FROM bulk_migration_rows", [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(staged_rows, 0);
    }

    #[test]
    fn bulk_scaffold_migration_round_trips_structural_counts_and_witness() {
        let root = tempdir().unwrap();
        let bulk_store = BulkArtifactStore::open(root.path().join("bulk-artifacts")).unwrap();
        let mut source = Vec::new();
        let mut records = Vec::new();
        for index in 0..600 {
            let mut record = scaffold_element(&format!("element:bulk:{index:04}"));
            record["summary"] = Value::String("x".repeat(15 * 1024));
            serde_json::to_writer(&mut source, &record).unwrap();
            source.push(b'\n');
            records.push(record);
        }
        let limits = elements_schema::BulkArtifactLimits {
            max_artifact_bytes: source.len() as u64 + 1,
            max_chunk_bytes: 256 * 1024,
            max_line_bytes: 32 * 1024,
            max_chunks: 256,
        };
        let mut upload = bulk_store
            .begin_upload(crate::bulk_artifact::BulkUploadRequest {
                upload_id: identity("upload:bulk-scaffold-migration").unwrap(),
                artifact_id: identity("artifact:bulk-scaffold-migration").unwrap(),
                scope_id: identity("scope:bulk-scaffold-migration").unwrap(),
                expected_content_witness: None,
                limits,
            })
            .unwrap();
        upload.ingest(Cursor::new(&source)).unwrap();
        assert!(upload.chunks().len() > 1);
        let manifest = upload
            .manifest(identity("manifest:bulk:scaffold-migration").unwrap())
            .unwrap();
        let handle = upload.finalize(&manifest).unwrap();
        let plan = plan_bulk(&BulkMigrationRequest {
            source_format: SnapshotMigrationSourceFormat::ScaffoldJsonl,
            source_name: "bulk:scaffold.jsonl".into(),
            artifact_store: &bulk_store,
            artifact_handle: &handle,
            project_id: project(),
        })
        .unwrap();
        assert_eq!(plan.dataset, SnapshotDatasetKind::Structure);
        assert_eq!(plan.migrated_item_count, 600);
        assert!(plan.scaffold_records.is_empty());

        let applied = apply_bulk(root.path(), plan, &bulk_store, &handle).unwrap();
        let store = ChunkedSnapshotStore::open(root.path()).unwrap();
        let selected = store
            .read_manifest(
                SnapshotDatasetKind::Structure,
                &applied.published.manifest_id,
            )
            .unwrap();
        assert_eq!(selected.counts.item_count, 600);
        assert!(selected.chunks.len() > 1);
        assert_eq!(selected.counts.relationship_count, 0);
        assert_eq!(selected.counts.root_count, 600);

        let exported = export_selected(
            root.path(),
            SnapshotDatasetKind::Structure,
            SnapshotMigrationSourceFormat::ScaffoldJsonl,
        )
        .unwrap();
        assert_eq!(exported.lines().count(), 600);
        let exported_records = exported
            .lines()
            .map(|line| serde_json::from_str::<Value>(&line.unwrap()).unwrap())
            .collect::<Vec<_>>();
        assert_eq!(exported_records, records);
        assert_eq!(
            applied.evidence.source_content_witness,
            source_witness(&source)
        );
        assert_eq!(
            applied.evidence.target_export_witness,
            export_witness(&exported)
        );
        assert_eq!(
            applied.evidence.target_export_byte_count,
            exported.len() as u64
        );
    }

    #[test]
    fn concurrent_bulk_applies_are_isolated_and_idempotent() {
        let root = tempdir().unwrap();
        let bulk_store = BulkArtifactStore::open(root.path().join("bulk-artifacts")).unwrap();
        let mut source = Vec::new();
        for index in 0..512 {
            serde_json::to_writer(&mut source, &v8(&format!("intent:concurrent:{index:04}")))
                .unwrap();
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
                upload_id: identity("upload:concurrent-migration").unwrap(),
                artifact_id: identity("artifact:concurrent-migration").unwrap(),
                scope_id: identity("scope:concurrent-migration").unwrap(),
                expected_content_witness: None,
                limits,
            })
            .unwrap();
        upload.ingest(Cursor::new(&source)).unwrap();
        let artifact_manifest = upload
            .manifest(identity("manifest:bulk:concurrent-migration").unwrap())
            .unwrap();
        let handle = upload.finalize(&artifact_manifest).unwrap();
        let plan = plan_bulk(&BulkMigrationRequest {
            source_format: SnapshotMigrationSourceFormat::V8IntentJsonl,
            source_name: "bulk:concurrent-intent.jsonl".into(),
            artifact_store: &bulk_store,
            artifact_handle: &handle,
            project_id: project(),
        })
        .unwrap();
        let barrier = Arc::new(Barrier::new(2));
        let root_a = root.path().to_path_buf();
        let root_b = root.path().to_path_buf();
        let plan_a = plan.clone();
        let plan_b = plan.clone();
        let store_a = bulk_store.clone();
        let store_b = bulk_store.clone();
        let handle_a = handle.clone();
        let handle_b = handle.clone();
        let barrier_a = Arc::clone(&barrier);
        let barrier_b = Arc::clone(&barrier);
        let thread_a = std::thread::spawn(move || {
            barrier_a.wait();
            apply_bulk(root_a, plan_a, &store_a, &handle_a)
        });
        let thread_b = std::thread::spawn(move || {
            barrier_b.wait();
            apply_bulk(root_b, plan_b, &store_b, &handle_b)
        });
        let result_a = thread_a.join().unwrap().unwrap();
        let result_b = thread_b.join().unwrap().unwrap();
        assert_eq!(result_a.published, result_b.published);
        assert_eq!(result_a.evidence, result_b.evidence);

        let store = ChunkedSnapshotStore::open(root.path()).unwrap();
        let manifest = store
            .read_manifest(SnapshotDatasetKind::Intent, &result_a.published.manifest_id)
            .unwrap();
        assert_eq!(manifest.counts.item_count, 512);
        let staged_rows: i64 = Connection::open(root.path().join(".bulk-migration.sqlite3"))
            .unwrap()
            .query_row("SELECT COUNT(*) FROM bulk_migration_rows", [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(staged_rows, 0);
        assert_eq!(
            fs::read_to_string(root.path().join(DEFAULT_MIGRATION_EVIDENCE))
                .unwrap()
                .lines()
                .count(),
            1
        );
    }
}
