//! Indexed intent snapshots layered over the generic chunk store.
//!
//! One intent source is represented by one immutable intent manifest.  The
//! manifest owns the content witness and chunk ordering; this module adds the
//! source metadata and a rebuildable `SQLite` index over the element metadata.
//! Index rows are deliberately small, so composing a page does not deserialize
//! every historical element or retain every chunk in memory.
#![allow(clippy::missing_errors_doc)]

use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::{Path, PathBuf},
};

use elements_core::intent_view::{
    EffectiveIntentView, IntentViewError, IntentViewRequest, ViewAssemblyEntry, compose_intent_view,
};
use elements_schema::{
    ChunkItem, ChunkReference, ContentChunk, IntentScope, IntentVersionSelection,
    IntentViewConflict, IntentViewConflictKind, IntentViewSource, IntentViewSourceKind, ProjectId,
    RootOrigin, SnapshotAuthority, SnapshotCompatibility, SnapshotCounts, SnapshotDatasetKind,
    SnapshotManifest, SnapshotParent, SnapshotProvenance, SnapshotQuotas, V6Identity,
    V8IntentElement, V8PlannedCorrespondence, WorkingIntentLifecycle,
    compute_content_chunk_witness, compute_snapshot_root_witness, validate_v8_intent_element,
};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::{ErrorKind, MachineError, chunked_snapshot_store::ChunkedSnapshotStore};

/// Conventional location of the rebuildable intent index within a chunk store.
pub const DEFAULT_INTENT_INDEX_PATH: &str = "intent/index.sqlite3";
pub const INTENT_INDEX_SCHEMA_VERSION: i64 = 3;
const SOURCE_EXTENSION: &str = "x-elements/intent-source";

/// Version of the bounded cross-chunk intent validation report.
pub const CHUNKED_INTENT_VALIDATION_SCHEMA_VERSION: &str = "elements.chunked-intent-validation/1.0";
/// Maximum number of concrete examples retained for one invariant.
pub const CHUNKED_INTENT_VALIDATION_EXAMPLE_LIMIT: usize = 8;

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum IntentValidationSeverity {
    Error,
    Warning,
}

/// One bounded example of a cross-chunk invariant violation.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct IntentValidationExample {
    pub identity: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub revision_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parent_id: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub chunk_ordinals: Vec<u64>,
}

/// A stable, grouped finding from indexed intent validation.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct IntentValidationFinding {
    pub code: String,
    pub severity: IntentValidationSeverity,
    pub message: String,
    pub count: u64,
    pub examples: Vec<IntentValidationExample>,
    pub affected_snapshot_id: String,
    pub affected_chunks: Vec<u64>,
    pub affected_chunks_total: u64,
    pub remediation: String,
}

/// Bounded validation output for one immutable intent snapshot.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct IntentValidationReport {
    pub schema_version: String,
    pub snapshot_id: String,
    pub root_witness: String,
    pub scanned_chunks: u64,
    pub scanned_items: u64,
    pub total_findings: u64,
    pub findings: Vec<IntentValidationFinding>,
    pub findings_truncated: bool,
}

impl IntentValidationReport {
    #[must_use]
    pub fn is_valid(&self) -> bool {
        self.total_findings == 0
            || self
                .findings
                .iter()
                .all(|finding| finding.severity == IntentValidationSeverity::Warning)
    }

    #[must_use]
    pub fn has_errors(&self) -> bool {
        !self.is_valid()
    }
}

#[derive(Clone, Debug)]
struct ValidationAccumulator {
    snapshot_id: String,
    findings: BTreeMap<String, IntentValidationFinding>,
    affected_chunk_ids: BTreeMap<String, BTreeSet<u64>>,
}

impl ValidationAccumulator {
    fn new(snapshot_id: &V6Identity) -> Self {
        Self {
            snapshot_id: snapshot_id.to_string(),
            findings: BTreeMap::new(),
            affected_chunk_ids: BTreeMap::new(),
        }
    }

    fn add(
        &mut self,
        code: &str,
        severity: IntentValidationSeverity,
        message: &str,
        remediation: &str,
        example: IntentValidationExample,
    ) {
        let (new_chunk_ordinals, affected_chunks_total) = {
            let affected_chunk_ids = self.affected_chunk_ids.entry(code.into()).or_default();
            let new_chunk_ordinals = example
                .chunk_ordinals
                .iter()
                .filter_map(|ordinal| affected_chunk_ids.insert(*ordinal).then_some(*ordinal))
                .collect::<Vec<_>>();
            (new_chunk_ordinals, affected_chunk_ids.len() as u64)
        };
        let finding = self
            .findings
            .entry(code.into())
            .or_insert_with(|| IntentValidationFinding {
                code: code.into(),
                severity,
                message: message.into(),
                count: 0,
                examples: Vec::new(),
                affected_snapshot_id: self.snapshot_id.clone(),
                affected_chunks: Vec::new(),
                affected_chunks_total: 0,
                remediation: remediation.into(),
            });
        finding.count = finding.count.saturating_add(1);
        if finding.affected_chunks.len() < CHUNKED_INTENT_VALIDATION_EXAMPLE_LIMIT {
            finding.affected_chunks.extend(
                new_chunk_ordinals
                    .into_iter()
                    .take(CHUNKED_INTENT_VALIDATION_EXAMPLE_LIMIT - finding.affected_chunks.len()),
            );
            finding.affected_chunks.sort_unstable();
            finding.affected_chunks.dedup();
        }
        finding.affected_chunks_total = affected_chunks_total;
        if finding.examples.len() < CHUNKED_INTENT_VALIDATION_EXAMPLE_LIMIT
            && !finding.examples.contains(&example)
        {
            finding.examples.push(example);
            finding.examples.sort_by(|left, right| {
                (&left.identity, &left.revision_id, &left.parent_id).cmp(&(
                    &right.identity,
                    &right.revision_id,
                    &right.parent_id,
                ))
            });
        }
    }

    /// Adds a finding whose aggregate count and affected-chunk cardinality
    /// were computed by the persistent index.  Keeping only the bounded
    /// examples here is important: an indexed audit must not rebuild a
    /// second in-memory representation of the snapshot merely to report
    /// exact counts.
    #[allow(clippy::too_many_arguments)]
    fn add_indexed(
        &mut self,
        code: &str,
        severity: IntentValidationSeverity,
        message: &str,
        remediation: &str,
        count: u64,
        affected_chunks_total: u64,
        examples: Vec<IntentValidationExample>,
    ) {
        if count == 0 {
            return;
        }
        let finding = self
            .findings
            .entry(code.into())
            .or_insert_with(|| IntentValidationFinding {
                code: code.into(),
                severity,
                message: message.into(),
                count: 0,
                examples: Vec::new(),
                affected_snapshot_id: self.snapshot_id.clone(),
                affected_chunks: Vec::new(),
                affected_chunks_total: 0,
                remediation: remediation.into(),
            });
        finding.count = finding.count.saturating_add(count);
        finding.affected_chunks_total = affected_chunks_total;
        for example in examples {
            if finding.examples.len() >= CHUNKED_INTENT_VALIDATION_EXAMPLE_LIMIT
                || finding.examples.contains(&example)
            {
                continue;
            }
            finding.examples.push(example);
        }
        finding.examples.sort_by(|left, right| {
            (&left.identity, &left.revision_id, &left.parent_id).cmp(&(
                &right.identity,
                &right.revision_id,
                &right.parent_id,
            ))
        });
        finding.affected_chunks = finding
            .examples
            .iter()
            .flat_map(|example| example.chunk_ordinals.iter().copied())
            .take(CHUNKED_INTENT_VALIDATION_EXAMPLE_LIMIT)
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
    }

    fn finish(
        self,
        root_witness: &elements_schema::ContentWitness,
        scanned_chunks: u64,
        scanned_items: u64,
    ) -> IntentValidationReport {
        let affected_chunk_ids = self.affected_chunk_ids;
        let mut findings = self.findings.into_values().collect::<Vec<_>>();
        for finding in &mut findings {
            finding.affected_chunks_total = affected_chunk_ids
                .get(&finding.code)
                .map_or(finding.affected_chunks_total, |chunks| chunks.len() as u64);
        }
        findings.sort_by(|left, right| left.code.cmp(&right.code));
        let total_findings = findings.iter().map(|finding| finding.count).sum::<u64>();
        IntentValidationReport {
            schema_version: CHUNKED_INTENT_VALIDATION_SCHEMA_VERSION.into(),
            snapshot_id: self.snapshot_id,
            root_witness: root_witness.to_string(),
            scanned_chunks,
            scanned_items,
            total_findings,
            findings,
            findings_truncated: false,
        }
    }
}

/// Input for publishing one immutable source manifest.
#[derive(Clone, Debug)]
pub struct IntentSnapshotDraft {
    pub manifest_id: V6Identity,
    pub snapshot_id: V6Identity,
    pub project_id: ProjectId,
    pub source: IntentViewSource,
    pub parent_snapshot: Option<SnapshotParent>,
    pub producer_id: V6Identity,
    pub producer_version: V6Identity,
    pub created_at: V6Identity,
    pub input_witnesses: BTreeMap<String, elements_schema::ContentWitness>,
    pub compatibility: SnapshotCompatibility,
    pub quotas: SnapshotQuotas,
}

/// A source handle contains metadata from the manifest, but no element values.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct IndexedIntentSource {
    pub manifest: SnapshotManifest,
    pub source: IntentViewSource,
}

/// A persistent index row. `chunk_ordinal` and `item_offset` locate the value
/// without making the index itself an authority copy of the element.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct IntentIndexEntry {
    pub snapshot_id: V6Identity,
    pub manifest_id: V6Identity,
    pub source_id: V6Identity,
    pub stable_id: V6Identity,
    pub revision_id: V6Identity,
    pub order_key: String,
    pub chunk_ordinal: u64,
    pub item_offset: u64,
    pub lifecycle: WorkingIntentLifecycle,
    pub parent_id: Option<V6Identity>,
    pub explicit_root: bool,
    pub tombstone: bool,
    pub project_id: Option<ProjectId>,
    pub scope_project_id: Option<ProjectId>,
    pub repository: Option<V6Identity>,
    pub path: Option<V6Identity>,
    pub scope_element_ids: Vec<V6Identity>,
    pub scope_paths: Vec<V6Identity>,
    pub recorded_at: String,
    pub content_witness: Option<elements_schema::ContentWitness>,
}

/// A bounded effective page selected from one or more indexed sources.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct IntentCompositionPage {
    pub projection: crate::working_intent_workflow::WorkingIntentViewProjection,
    pub selection: crate::working_intent_workflow::WorkingIntentViewPageSelection,
    pub total_items: u64,
    pub snapshot_ids: Vec<V6Identity>,
    pub elements: Vec<V8IntentElement>,
    pub children: Vec<V8IntentElement>,
    pub history_items: Vec<V8IntentElement>,
    pub history_truncated: bool,
    pub assembly: Vec<ViewAssemblyEntry>,
    pub conflicts: Vec<IntentViewConflict>,
    pub roots: Vec<elements_core::intent_view::IntentViewRoot>,
    pub scope: Option<IntentScope>,
    pub total_elements: u64,
    pub total_roots: u64,
    pub total_history: u64,
    pub roots_truncated: bool,
    pub next_offset: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub continuation: Option<String>,
    pub view_witness: String,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize)]
pub struct IntentPageEntries {
    pub entries: Vec<IntentIndexEntry>,
    pub total: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct IntentPageRequest {
    pub offset: u64,
    pub limit: u64,
}

impl Default for IntentPageRequest {
    fn default() -> Self {
        Self {
            offset: 0,
            limit: 256,
        }
    }
}

#[derive(Clone, Debug)]
pub struct ChunkedIntentStore {
    chunks: ChunkedSnapshotStore,
    index_path: PathBuf,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct StoredSourceMetadata {
    source_id: V6Identity,
    kind: IntentViewSourceKind,
    precedence: u32,
    version: Option<IntentVersionSelection>,
    lifecycle: Option<WorkingIntentLifecycle>,
    scope: IntentScope,
}

#[derive(Clone, Debug)]
struct SelectedEntry {
    entry: IntentIndexEntry,
    source: IndexedIntentSource,
    pinned: bool,
}

#[allow(clippy::large_enum_variant)]
enum ProjectionEntry {
    Root(elements_core::intent_view::IntentViewRoot),
    Element(SelectedEntry),
}

impl ChunkedIntentStore {
    /// Opens the generic chunk store and its rebuildable `SQLite` index.
    pub fn open(root: impl AsRef<Path>) -> Result<Self, MachineError> {
        let chunks = ChunkedSnapshotStore::open(root)?;
        let index_path = chunks.root().join(DEFAULT_INTENT_INDEX_PATH);
        if let Some(parent) = index_path.parent() {
            fs::create_dir_all(parent)
                .map_err(|error| io_error("create intent index directory", parent, &error))?;
        }
        let store = Self { chunks, index_path };
        let mut connection = store.open_index()?;
        connection
            .execute_batch(INDEX_SCHEMA_SQL)
            .map_err(sql_error)?;
        let version = connection
            .query_row(
                "SELECT value FROM intent_index_meta WHERE key = 'schema_version'",
                [],
                |row| row.get::<_, i64>(0),
            )
            .optional()
            .map_err(sql_error)?;
        if version == Some(2) {
            // Version 3 adds authored project scope to each rebuildable row.
            // The immutable chunks remain authoritative, so discard only the
            // derived rows and let ensure_index rebuild them on demand.
            // Serialize migration writers and recheck after acquiring the
            // write lock. Another opener may have migrated the index after
            // the initial fast-path version read above.
            let transaction = connection
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(sql_error)?;
            let version = transaction
                .query_row(
                    "SELECT value FROM intent_index_meta WHERE key = 'schema_version'",
                    [],
                    |row| row.get::<_, i64>(0),
                )
                .optional()
                .map_err(sql_error)?;
            if version == Some(2) {
                transaction
                    .execute_batch(
                        "ALTER TABLE intent_entries ADD COLUMN scope_project_id TEXT;
                         DELETE FROM indexed_intent_manifests;
                         DELETE FROM intent_entries;
                         DROP INDEX IF EXISTS intent_entries_scope;
                         CREATE INDEX intent_entries_scope_project
                           ON intent_entries(root_witness, project_id, scope_project_id,
                                             repository, path);
                         UPDATE intent_index_meta SET value = 3 WHERE key = 'schema_version';",
                    )
                    .map_err(sql_error)?;
            } else if version.is_some_and(|value| value != INTENT_INDEX_SCHEMA_VERSION) {
                return Err(invalid("intent index schema version is unsupported"));
            }
            transaction.commit().map_err(sql_error)?;
        } else if version.is_some_and(|value| value != INTENT_INDEX_SCHEMA_VERSION) {
            return Err(invalid("intent index schema version is unsupported"));
        }
        connection
            .execute_batch(
                "CREATE INDEX IF NOT EXISTS intent_entries_scope_project
                   ON intent_entries(root_witness, project_id, scope_project_id,
                                     repository, path);",
            )
            .map_err(sql_error)?;
        connection
            .execute(
                "INSERT OR IGNORE INTO intent_index_meta(key, value) VALUES ('schema_version', ?1)",
                params![INTENT_INDEX_SCHEMA_VERSION],
            )
            .map_err(sql_error)?;
        Ok(store)
    }

    #[must_use]
    pub fn root(&self) -> &Path {
        self.chunks.root()
    }

    /// Reads the currently selected intent manifest without materializing its
    /// indexed values.
    pub fn selected_manifest(&self) -> Result<Option<SnapshotManifest>, MachineError> {
        self.chunks.selected_manifest(SnapshotDatasetKind::Intent)
    }

    /// Reads one chunk addressed by an exact intent manifest reference.
    pub fn read_manifest_chunk(
        &self,
        manifest: &SnapshotManifest,
        reference: &ChunkReference,
    ) -> Result<ContentChunk, MachineError> {
        self.chunks.read_snapshot_chunk(manifest, reference)
    }

    /// Publishes a prepared intent manifest and only the changed/new chunks.
    /// Unchanged references are checked by the generic store and reused by
    /// content address. The selected root is changed with one manifest CAS.
    pub fn publish_manifest_with_chunks(
        &self,
        manifest: &SnapshotManifest,
        chunks: &[ContentChunk],
        expected_root: Option<&elements_schema::ContentWitness>,
    ) -> Result<crate::chunked_snapshot_store::PublishedSnapshot, MachineError> {
        self.chunks
            .publish_snapshot_with_chunks(manifest, chunks, expected_root)
    }

    /// Returns the persistent metadata index for an exact immutable intent
    /// manifest. Values are not loaded; this is the bounded validation/query
    /// surface used by delta planners.
    pub fn indexed_entries(
        &self,
        manifest: &SnapshotManifest,
    ) -> Result<Vec<IntentIndexEntry>, MachineError> {
        self.all_entries(manifest)
    }

    /// Reports whether any indexed element carries authored scope predicates.
    /// Scoped hierarchy queries use the shared metadata selector when this is
    /// true so they retain canonical scope and witness semantics.
    pub fn has_authored_scope(&self, manifest: &SnapshotManifest) -> Result<bool, MachineError> {
        self.ensure_index(manifest)?;
        let connection = self.open_index()?;
        let indexed = connection
            .query_row(
                "SELECT EXISTS(
                   SELECT 1 FROM intent_entries
                   WHERE root_witness = ?1
                     AND (scope_element_ids <> '[]'
                          OR scope_paths <> '[]'
                          OR scope_project_id IS NOT NULL
                          OR repository IS NOT NULL)
                 )",
                params![manifest.root_witness.as_str()],
                |row| row.get::<_, i64>(0),
            )
            .map(|value| value != 0)
            .map_err(sql_error)?;
        if indexed {
            return Ok(true);
        }
        Ok(false)
    }

    /// Publishes a source, splitting its values at the configured chunk item
    /// or byte bound. Every immutable write precedes manifest selection.
    pub fn publish_source(
        &self,
        draft: &IntentSnapshotDraft,
        expected_root: Option<&elements_schema::ContentWitness>,
    ) -> Result<crate::chunked_snapshot_store::PublishedSnapshot, MachineError> {
        validate_source(&draft.source)?;
        if draft.source.elements.is_empty() {
            return Err(invalid("an indexed intent source must contain an element"));
        }
        let items = draft
            .source
            .elements
            .iter()
            .map(|element| {
                let value = serde_json::to_value(element)
                    .map_err(|error| internal(format!("encode intent element: {error}")))?;
                Ok((
                    intent_order_key(element, &value)?,
                    ChunkItem {
                        order_key: String::new(),
                        value,
                    },
                ))
            })
            .collect::<Result<Vec<_>, MachineError>>()?;
        let mut items = items;
        items.sort_by(|left, right| left.0.cmp(&right.0));
        for (key, item) in &mut items {
            item.order_key.clone_from(key);
        }
        let chunks = make_chunks(&draft.manifest_id, &items, &draft.quotas)?;
        let validation = validate_candidate_elements(
            &draft.snapshot_id,
            &witness_placeholder(),
            &draft.source.elements,
            &chunks,
        );
        if validation.has_errors() {
            return Err(validation_error_for_publish(&validation));
        }
        let references = chunks
            .iter()
            .enumerate()
            .map(|(ordinal, chunk)| chunk_reference(ordinal as u64, chunk))
            .collect::<Vec<_>>();
        let counts = SnapshotCounts {
            item_count: references.iter().map(|value| value.item_count).sum(),
            relationship_count: references
                .iter()
                .map(|value| value.relationship_count)
                .sum(),
            root_count: references.iter().map(|value| value.root_count).sum(),
            revision_count: references.iter().map(|value| value.revision_count).sum(),
            byte_count: references.iter().map(|value| value.byte_count).sum(),
            chunk_count: references.len() as u64,
        };
        let mut extensions = BTreeMap::new();
        extensions.insert(
            SOURCE_EXTENSION.into(),
            serde_json::to_value(StoredSourceMetadata {
                source_id: draft.source.source_id.clone(),
                kind: draft.source.kind,
                precedence: draft.source.precedence,
                version: draft.source.version.clone(),
                lifecycle: draft.source.lifecycle,
                scope: draft.source.scope.clone(),
            })
            .map_err(|error| internal(format!("encode intent source metadata: {error}")))?,
        );
        let mut manifest = SnapshotManifest {
            schema_version: elements_schema::SNAPSHOT_MANIFEST_SCHEMA_VERSION.into(),
            record_type: elements_schema::SNAPSHOT_MANIFEST_RECORD_TYPE.into(),
            manifest_id: draft.manifest_id.clone(),
            snapshot_id: draft.snapshot_id.clone(),
            project_id: draft.project_id.clone(),
            dataset: SnapshotDatasetKind::Intent,
            authority: SnapshotAuthority::DeclaredIntent,
            parent_snapshot: draft.parent_snapshot.clone(),
            root_witness: witness_placeholder(),
            counts,
            chunks: references,
            provenance: SnapshotProvenance {
                producer_id: draft.producer_id.clone(),
                producer_version: draft.producer_version.clone(),
                created_at: draft.created_at.clone(),
                input_witnesses: draft.input_witnesses.clone(),
            },
            compatibility: draft.compatibility.clone(),
            quotas: draft.quotas,
            extensions,
        };
        manifest.root_witness = compute_snapshot_root_witness(&manifest)
            .map_err(|error| internal(format!("compute intent snapshot witness: {error}")))?;
        let published =
            self.chunks
                .publish_snapshot_with_chunks(&manifest, &chunks, expected_root)?;
        self.ensure_index(&manifest)?;
        Ok(published)
    }

    /// Publishes an intent source supplied by a bounded callback.
    ///
    /// The callback must yield elements in `intent_order_key` order. Only the
    /// current content chunk is retained while immutable chunks are installed;
    /// the manifest keeps the small reference list required to describe the
    /// logical snapshot. The index and deep cross-chunk checks run before the
    /// selected-manifest CAS, so rejected candidates never become visible.
    #[allow(clippy::too_many_lines)]
    pub fn publish_source_stream(
        &self,
        draft: &IntentSnapshotDraft,
        mut next: impl FnMut() -> Result<Option<V8IntentElement>, MachineError>,
        expected_root: Option<&elements_schema::ContentWitness>,
    ) -> Result<crate::chunked_snapshot_store::PublishedSnapshot, MachineError> {
        if draft.source.source_id.as_str().trim().is_empty() {
            return Err(invalid("intent source identity must not be empty"));
        }
        if let Some(existing) = self
            .selected_source()?
            .filter(|source| source.manifest.manifest_id == draft.manifest_id)
        {
            return Ok(crate::chunked_snapshot_store::PublishedSnapshot {
                dataset: SnapshotDatasetKind::Intent,
                manifest_id: existing.manifest.manifest_id,
                root_witness: existing.manifest.root_witness,
            });
        }
        let mut current = Vec::<(String, ChunkItem)>::new();
        let mut references = Vec::new();
        let mut counts = SnapshotCounts::default();
        let mut previous_key = None::<String>;
        let mut current_byte_count = 2_usize;
        while let Some(element) = next()? {
            let validation = validate_v8_intent_element(&element);
            if let Some(issue) = validation.issues.first() {
                return Err(invalid(issue.to_string()));
            }
            let value = serde_json::to_value(&element)
                .map_err(|error| internal(format!("encode intent element: {error}")))?;
            let key = intent_order_key(&element, &value)?;
            if previous_key
                .as_ref()
                .is_some_and(|previous| previous >= &key)
            {
                return Err(invalid(
                    "streamed intent elements must be strictly ordered by intent_order_key",
                ));
            }
            previous_key = Some(key.clone());
            let item = ChunkItem {
                order_key: key.clone(),
                value,
            };
            let item_bytes = elements_schema::canonical_chunk_bytes(std::slice::from_ref(&item))
                .map_err(|error| internal(format!("encode intent chunk: {error}")))?;
            let candidate_byte_count = current_byte_count
                .saturating_add(usize::from(!current.is_empty()))
                .saturating_add(item_bytes.len().saturating_sub(2));
            let exceeds = current.len() as u64 + 1 > draft.quotas.max_chunk_items
                || candidate_byte_count as u64 > draft.quotas.max_chunk_bytes;
            if exceeds && !current.is_empty() {
                let items = current.drain(..).map(|(_, item)| item).collect();
                let chunk = build_chunk(&draft.manifest_id, references.len() as u64, items)?;
                references.push(chunk_reference(references.len() as u64, &chunk));
                self.chunks.put_chunk(&chunk)?;
                add_chunk_totals(&mut counts, &chunk);
                current_byte_count = 2;
            }
            if 1 > draft.quotas.max_chunk_items
                || item_bytes.len() as u64 > draft.quotas.max_chunk_bytes
            {
                return Err(invalid(
                    "one intent element exceeds the configured chunk quota",
                ));
            }
            current_byte_count = current_byte_count
                .saturating_add(usize::from(!current.is_empty()))
                .saturating_add(item_bytes.len().saturating_sub(2));
            current.push((key, item));
        }
        if !current.is_empty() {
            let items = current.drain(..).map(|(_, item)| item).collect();
            let chunk = build_chunk(&draft.manifest_id, references.len() as u64, items)?;
            references.push(chunk_reference(references.len() as u64, &chunk));
            self.chunks.put_chunk(&chunk)?;
            add_chunk_totals(&mut counts, &chunk);
        }
        if counts.item_count == 0 {
            return Err(invalid("an indexed intent source must contain an element"));
        }
        counts.chunk_count = references.len() as u64;
        let mut extensions = BTreeMap::new();
        extensions.insert(
            SOURCE_EXTENSION.into(),
            serde_json::to_value(StoredSourceMetadata {
                source_id: draft.source.source_id.clone(),
                kind: draft.source.kind,
                precedence: draft.source.precedence,
                version: draft.source.version.clone(),
                lifecycle: draft.source.lifecycle,
                scope: draft.source.scope.clone(),
            })
            .map_err(|error| internal(format!("encode intent source metadata: {error}")))?,
        );
        let mut manifest = SnapshotManifest {
            schema_version: elements_schema::SNAPSHOT_MANIFEST_SCHEMA_VERSION.into(),
            record_type: elements_schema::SNAPSHOT_MANIFEST_RECORD_TYPE.into(),
            manifest_id: draft.manifest_id.clone(),
            snapshot_id: draft.snapshot_id.clone(),
            project_id: draft.project_id.clone(),
            dataset: SnapshotDatasetKind::Intent,
            authority: SnapshotAuthority::DeclaredIntent,
            parent_snapshot: draft.parent_snapshot.clone(),
            root_witness: witness_placeholder(),
            counts,
            chunks: references,
            provenance: SnapshotProvenance {
                producer_id: draft.producer_id.clone(),
                producer_version: draft.producer_version.clone(),
                created_at: draft.created_at.clone(),
                input_witnesses: draft.input_witnesses.clone(),
            },
            compatibility: draft.compatibility.clone(),
            quotas: draft.quotas,
            extensions,
        };
        manifest.root_witness = compute_snapshot_root_witness(&manifest)
            .map_err(|error| internal(format!("compute intent snapshot witness: {error}")))?;
        self.ensure_index(&manifest)?;
        let validation = self.validate_snapshot(&manifest)?;
        if validation.has_errors() {
            return Err(validation_error_for_publish(&validation));
        }
        self.chunks.publish_snapshot(&manifest, expected_root)
    }

    /// Audits the selected intent snapshot without materializing its values.
    /// Chunks are verified and decoded one at a time; cross-chunk identity and
    /// containment checks use the persistent `SQLite` index.
    pub fn audit_selected(&self) -> Result<Option<IntentValidationReport>, MachineError> {
        let Some(manifest) = self.chunks.selected_manifest(SnapshotDatasetKind::Intent)? else {
            return Ok(None);
        };
        Ok(Some(self.validate_snapshot(&manifest)?))
    }

    /// Audits one immutable intent snapshot using bounded chunk reads.
    pub fn validate_snapshot(
        &self,
        manifest: &SnapshotManifest,
    ) -> Result<IntentValidationReport, MachineError> {
        if manifest.dataset != SnapshotDatasetKind::Intent {
            return Err(invalid("intent validation requires an intent manifest"));
        }
        self.ensure_index(manifest)?;
        let mut scanned_items = 0_u64;
        for reference in &manifest.chunks {
            let chunk = self.chunks.read_snapshot_chunk(manifest, reference)?;
            for item in &chunk.items {
                decode_element(&item.value)?;
                scanned_items = scanned_items.saturating_add(1);
            }
        }
        self.indexed_validation(manifest, manifest.chunks.len() as u64, scanned_items)
    }

    /// Validates planned v8 correspondence references against one exact
    /// intent snapshot. Pinned references must match both revision and witness;
    /// current references must resolve to a retained stable identity.
    pub fn validate_snapshot_with_correspondences(
        &self,
        manifest: &SnapshotManifest,
        correspondences: &[V8PlannedCorrespondence],
    ) -> Result<IntentValidationReport, MachineError> {
        let mut report = self.validate_snapshot(manifest)?;
        let mut accumulator = ValidationAccumulator::new(&manifest.snapshot_id);
        for finding in report.findings.drain(..) {
            accumulator.findings.insert(finding.code.clone(), finding);
        }
        let entries = self.all_entries(manifest)?;
        let by_identity = entries.iter().fold(
            BTreeMap::<String, Vec<&IntentIndexEntry>>::new(),
            |mut map, entry| {
                map.entry(entry.stable_id.to_string())
                    .or_default()
                    .push(entry);
                map
            },
        );
        for correspondence in correspondences {
            let schema = elements_schema::validate_v8_planned_correspondence(correspondence);
            if let Some(issue) = schema.issues.first() {
                accumulator.add(
                    "correspondence.schema_error",
                    IntentValidationSeverity::Error,
                    &issue.to_string(),
                    "repair the correspondence record before retaining or applying it",
                    IntentValidationExample {
                        identity: correspondence.planned_correspondence_id.to_string(),
                        revision_id: None,
                        parent_id: None,
                        chunk_ordinals: Vec::new(),
                    },
                );
                continue;
            }
            let Some(candidates) = by_identity.get(correspondence.intent_element_id.as_str())
            else {
                accumulator.add(
                    "correspondence.dangling_intent",
                    IntentValidationSeverity::Error,
                    "correspondence references an intent identity absent from the snapshot",
                    "publish the referenced intent identity in the same snapshot or update the correspondence",
                    IntentValidationExample {
                        identity: correspondence.intent_element_id.to_string(),
                        revision_id: None,
                        parent_id: None,
                        chunk_ordinals: Vec::new(),
                    },
                );
                continue;
            };
            if let IntentVersionSelection::Pinned {
                revision_id,
                witness,
                ..
            } = &correspondence.intent_version
                && !candidates.iter().any(|entry| {
                    entry.revision_id == *revision_id
                        && entry.content_witness.as_ref() == Some(witness)
                })
            {
                accumulator.add(
                    "correspondence.pinned_revision_mismatch",
                    IntentValidationSeverity::Error,
                    "pinned correspondence revision or content witness is absent from the snapshot",
                    "refresh the correspondence against the exact retained intent revision",
                    IntentValidationExample {
                        identity: correspondence.intent_element_id.to_string(),
                        revision_id: Some(revision_id.to_string()),
                        parent_id: None,
                        chunk_ordinals: candidates
                            .iter()
                            .map(|entry| entry.chunk_ordinal)
                            .collect(),
                    },
                );
            }
        }
        report = accumulator.finish(
            &manifest.root_witness,
            report.scanned_chunks,
            report.scanned_items,
        );
        Ok(report)
    }

    /// Reads one source manifest and its persisted source metadata.
    pub fn source(&self, manifest_id: &V6Identity) -> Result<IndexedIntentSource, MachineError> {
        let manifest = self
            .chunks
            .read_manifest(SnapshotDatasetKind::Intent, manifest_id)?;
        let metadata = manifest
            .extensions
            .get(SOURCE_EXTENSION)
            .ok_or_else(|| invalid("intent manifest has no source metadata"))
            .and_then(|value| {
                serde_json::from_value::<StoredSourceMetadata>(value.clone())
                    .map_err(|error| invalid(format!("decode intent source metadata: {error}")))
            })?;
        Ok(IndexedIntentSource {
            manifest,
            source: IntentViewSource {
                source_id: metadata.source_id,
                kind: metadata.kind,
                precedence: metadata.precedence,
                version: metadata.version,
                lifecycle: metadata.lifecycle,
                elements: Vec::new(),
                scope: metadata.scope,
            },
        })
    }

    /// Returns the currently selected intent source, if one has been published.
    pub fn selected_source(&self) -> Result<Option<IndexedIntentSource>, MachineError> {
        let Some(manifest) = self.chunks.selected_manifest(SnapshotDatasetKind::Intent)? else {
            return Ok(None);
        };
        Ok(Some(self.source(&manifest.manifest_id)?))
    }

    /// Finds one retained intent snapshot by both of its exact immutable
    /// identities. A snapshot ID alone is not sufficient because a producer
    /// may reuse an ID across an invalid or competing publication attempt.
    pub fn source_for_snapshot(
        &self,
        snapshot_id: &V6Identity,
        root_witness: &elements_schema::ContentWitness,
    ) -> Result<IndexedIntentSource, MachineError> {
        let manifest_root = self.root().join("intent").join("manifests");
        let mut matches = Vec::new();
        let entries = fs::read_dir(&manifest_root)
            .map_err(|error| io_error("list intent manifests", &manifest_root, &error))?;
        for entry in entries {
            let entry = entry
                .map_err(|error| io_error("read intent manifest entry", &manifest_root, &error))?;
            if !entry
                .file_type()
                .map_err(|error| io_error("inspect intent manifest entry", &entry.path(), &error))?
                .is_file()
            {
                continue;
            }
            let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            let Some(manifest_id) = decode_manifest_filename(&name) else {
                continue;
            };
            let Ok(manifest_id) = V6Identity::new(manifest_id) else {
                continue;
            };
            let manifest = self
                .chunks
                .read_manifest(SnapshotDatasetKind::Intent, &manifest_id)?;
            if &manifest.snapshot_id == snapshot_id && &manifest.root_witness == root_witness {
                matches.push(self.source(&manifest.manifest_id)?);
            }
        }
        match matches.len() {
            1 => Ok(matches.remove(0)),
            0 => Err(MachineError::new(
                ErrorKind::NotFound,
                format!("intent snapshot {snapshot_id} with root {root_witness} was not found"),
                false,
            )),
            _ => Err(MachineError::new(
                ErrorKind::Conflict,
                format!("intent snapshot {snapshot_id} has multiple exact manifests"),
                false,
            )),
        }
    }

    /// Ensures the metadata index exists for an immutable manifest. Rebuilding
    /// reads one bounded chunk at a time and never changes authoritative files.
    #[allow(clippy::too_many_lines)]
    pub fn ensure_index(&self, source: &SnapshotManifest) -> Result<u64, MachineError> {
        if source.dataset != SnapshotDatasetKind::Intent {
            return Err(invalid("intent index requires an intent manifest"));
        }
        let metadata = source
            .extensions
            .get(SOURCE_EXTENSION)
            .ok_or_else(|| invalid("intent manifest has no source metadata"))
            .and_then(|value| {
                serde_json::from_value::<StoredSourceMetadata>(value.clone())
                    .map_err(|error| invalid(format!("decode intent source metadata: {error}")))
            })?;
        let connection = self.open_index()?;
        connection
            .execute_batch(INDEX_SCHEMA_SQL)
            .map_err(sql_error)?;
        let indexed = connection
            .query_row(
                "SELECT 1 FROM indexed_intent_manifests WHERE root_witness = ?1",
                params![source.root_witness.as_str()],
                |_| Ok(()),
            )
            .optional()
            .map_err(sql_error)?;
        if indexed.is_some() {
            return Ok(source.counts.item_count);
        }
        let transaction = connection.unchecked_transaction().map_err(sql_error)?;
        let mut count = 0_u64;
        for reference in &source.chunks {
            let chunk = self.chunks.read_snapshot_chunk(source, reference)?;
            for (item_offset, item) in chunk.items.iter().enumerate() {
                let element = decode_element(&item.value)?;
                let lifecycle = serde_json::to_string(&element.lifecycle)
                    .map_err(|error| internal(format!("encode intent lifecycle: {error}")))?;
                let scope_element_ids = serde_json::to_string(
                    &element
                        .scope
                        .element_ids
                        .iter()
                        .map(V6Identity::as_str)
                        .collect::<Vec<_>>(),
                )
                .map_err(|error| internal(format!("encode intent scope: {error}")))?;
                let scope_paths = serde_json::to_string(
                    &element
                        .scope
                        .path_patterns
                        .iter()
                        .map(V6Identity::as_str)
                        .collect::<Vec<_>>(),
                )
                .map_err(|error| internal(format!("encode intent scope: {error}")))?;
                let insert = transaction.execute(
                    "INSERT INTO intent_entries(
                         root_witness, snapshot_id, manifest_id, source_id, stable_id,
                         revision_id, order_key, chunk_ordinal, item_offset, lifecycle,
                         parent_id, explicit_root, tombstone, project_id, scope_project_id,
                         repository, path, scope_element_ids, scope_paths, recorded_at,
                         content_witness
                         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10,
                                   ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20,
                                   ?21)",
                    params![
                        source.root_witness.as_str(),
                        source.snapshot_id.as_str(),
                        source.manifest_id.as_str(),
                        metadata.source_id.as_str(),
                        element.intent_element_id.as_str(),
                        element.revision_id.as_str(),
                        item.order_key,
                        i64::try_from(reference.ordinal)
                            .map_err(|_| invalid("intent chunk ordinal exceeds SQLite range"))?,
                        i64::try_from(item_offset)
                            .map_err(|_| invalid("intent item offset exceeds SQLite range"))?,
                        lifecycle,
                        element.parent_id.as_ref().map(V6Identity::as_str),
                        element.explicit_root,
                        element.tombstone,
                        element.project_id.as_ref().map(ProjectId::as_str),
                        element.scope.project_id.as_ref().map(ProjectId::as_str),
                        element.scope.repository.as_ref().map(V6Identity::as_str),
                        element.repo_relative_path.as_ref().map(V6Identity::as_str),
                        scope_element_ids,
                        scope_paths,
                        element.recorded_at,
                        element
                            .content_witness
                            .as_ref()
                            .map(elements_schema::ContentWitness::as_str),
                    ],
                );
                if let Err(error) = insert {
                    if is_unique_constraint(&error) {
                        drop(transaction);
                        let indexed = connection
                            .query_row(
                                "SELECT 1 FROM indexed_intent_manifests WHERE root_witness = ?1",
                                params![source.root_witness.as_str()],
                                |_| Ok(()),
                            )
                            .optional()
                            .map_err(sql_error)?;
                        if indexed.is_some() {
                            return Ok(source.counts.item_count);
                        }
                    }
                    return Err(sql_error(error));
                }
                count += 1;
            }
        }
        transaction
            .execute(
                "INSERT INTO indexed_intent_manifests(root_witness, manifest_id, item_count)
                 VALUES (?1, ?2, ?3)",
                params![
                    source.root_witness.as_str(),
                    source.manifest_id.as_str(),
                    i64::try_from(count)
                        .map_err(|_| invalid("intent item count exceeds SQLite range"))?
                ],
            )
            .map_err(sql_error)?;
        transaction.commit().map_err(sql_error)?;
        Ok(count)
    }

    pub fn lookup_identity(
        &self,
        source: &SnapshotManifest,
        stable_id: &V6Identity,
    ) -> Result<Vec<IntentIndexEntry>, MachineError> {
        self.query_entries(source, "stable_id = ?2", Some(stable_id.to_string()))
    }

    /// Returns all indexed revisions for the requested stable identities.
    /// Values remain unloaded so bounded view callers can select the page
    /// identities first and materialize only their retained history.
    pub fn lookup_identities(
        &self,
        source: &SnapshotManifest,
        stable_ids: &[V6Identity],
    ) -> Result<Vec<IntentIndexEntry>, MachineError> {
        if stable_ids.is_empty() {
            return Ok(Vec::new());
        }
        self.ensure_index(source)?;
        let connection = self.open_index()?;
        let placeholders = (0..stable_ids.len())
            .map(|index| format!("?{}", index + 2))
            .collect::<Vec<_>>()
            .join(", ");
        let sql = format!(
            "SELECT {INDEX_ENTRY_COLUMNS} FROM intent_entries
             WHERE root_witness = ?1 AND stable_id IN ({placeholders})
             ORDER BY order_key"
        );
        let mut values = Vec::with_capacity(stable_ids.len() + 1);
        values.push(source.root_witness.to_string());
        values.extend(stable_ids.iter().map(ToString::to_string));
        let mut statement = connection.prepare(&sql).map_err(sql_error)?;
        let mut rows = statement
            .query(rusqlite::params_from_iter(values))
            .map_err(sql_error)?;
        let mut entries = Vec::new();
        while let Some(row) = rows.next().map_err(sql_error)? {
            entries.push(entry_from_row(row)?);
        }
        Ok(entries)
    }

    pub fn lookup_parent(
        &self,
        source: &SnapshotManifest,
        parent_id: &V6Identity,
    ) -> Result<Vec<IntentIndexEntry>, MachineError> {
        self.query_entries(source, "parent_id = ?2", Some(parent_id.to_string()))
    }

    /// Returns one bounded page of retained revisions for one stable identity.
    /// The count is obtained from `SQLite` so callers can expose incomplete
    /// history without loading the identity's complete revision chain.
    pub fn lookup_identity_page(
        &self,
        source: &SnapshotManifest,
        stable_id: &V6Identity,
        offset: u64,
        limit: u64,
    ) -> Result<IntentPageEntries, MachineError> {
        self.ensure_index(source)?;
        let connection = self.open_index()?;
        let total = connection
            .query_row(
                "SELECT COUNT(*) FROM intent_entries WHERE root_witness = ?1 AND stable_id = ?2",
                params![source.root_witness.as_str(), stable_id.as_str()],
                |row| row.get::<_, i64>(0),
            )
            .map_err(sql_error)?;
        let total =
            u64::try_from(total).map_err(|_| invalid("intent history count is negative"))?;
        let mut statement = connection
            .prepare(&format!(
                "SELECT {INDEX_ENTRY_COLUMNS} FROM intent_entries
                 WHERE root_witness = ?1 AND stable_id = ?2
                 ORDER BY recorded_at, revision_id, order_key LIMIT ?3 OFFSET ?4"
            ))
            .map_err(sql_error)?;
        let mut rows = statement
            .query(params![
                source.root_witness.as_str(),
                stable_id.as_str(),
                i64::try_from(limit)
                    .map_err(|_| invalid("intent history limit exceeds SQLite range"))?,
                i64::try_from(offset)
                    .map_err(|_| invalid("intent history offset exceeds SQLite range"))?,
            ])
            .map_err(sql_error)?;
        let mut entries = Vec::new();
        while let Some(row) = rows.next().map_err(sql_error)? {
            entries.push(entry_from_row(row)?);
        }
        Ok(IntentPageEntries { entries, total })
    }

    /// Returns only history revisions that participate in the selected view.
    /// Filtering precedes the limit so out-of-scope or differently pinned
    /// revisions cannot consume a page's global history budget.
    pub fn lookup_identity_page_for_view(
        &self,
        source: &IndexedIntentSource,
        stable_id: &V6Identity,
        request: &IntentViewRequest,
        limit: u64,
    ) -> Result<IntentPageEntries, MachineError> {
        let mut entries = self.lookup_identity(&source.manifest, stable_id)?;
        entries.retain(|entry| {
            entry_matches_version(entry, request.version.as_ref())
                && entry_matches_version(entry, source.source.version.as_ref())
                && scope_matches(entry, &source.source.scope, request.scope.as_ref())
        });
        entries.sort_by(|left, right| {
            left.stable_id
                .cmp(&right.stable_id)
                .then(left.recorded_at.cmp(&right.recorded_at))
                .then(left.revision_id.cmp(&right.revision_id))
                .then(left.order_key.cmp(&right.order_key))
        });
        let total = entries.len() as u64;
        entries.truncate(usize::try_from(limit).unwrap_or(usize::MAX));
        Ok(IntentPageEntries { entries, total })
    }

    /// Returns one bounded page of effective children for a parent identity.
    pub fn lookup_children_page(
        &self,
        source: &SnapshotManifest,
        parent_id: &V6Identity,
        offset: u64,
        limit: u64,
        include_history: bool,
    ) -> Result<IntentPageEntries, MachineError> {
        self.ensure_index(source)?;
        let connection = self.open_index()?;
        let lifecycle_filter = if include_history {
            ""
        } else {
            " AND lifecycle IN ('\"working\"', '\"proposed\"', '\"accepted\"', '\"unknown\"')"
        };
        let ranked = format!(
            "WITH ranked AS (SELECT {INDEX_ENTRY_COLUMNS}, ROW_NUMBER() OVER
             (PARTITION BY stable_id ORDER BY recorded_at DESC, revision_id DESC, order_key DESC)
             AS row_number FROM intent_entries WHERE root_witness = ?1{lifecycle_filter})"
        );
        let total = connection
            .query_row(
                &format!("{ranked} SELECT COUNT(*) FROM ranked WHERE row_number = 1 AND tombstone = 0 AND parent_id = ?2"),
                params![source.root_witness.as_str(), parent_id.as_str()],
                |row| row.get::<_, i64>(0),
            )
            .map_err(sql_error)?;
        let total = u64::try_from(total).map_err(|_| invalid("intent child count is negative"))?;
        let mut statement = connection
            .prepare(&format!(
                "{ranked} SELECT {INDEX_ENTRY_COLUMNS} FROM ranked
                 WHERE row_number = 1 AND tombstone = 0 AND parent_id = ?2
                 ORDER BY stable_id LIMIT ?3 OFFSET ?4"
            ))
            .map_err(sql_error)?;
        let mut rows = statement
            .query(params![
                source.root_witness.as_str(),
                parent_id.as_str(),
                i64::try_from(limit)
                    .map_err(|_| invalid("intent child limit exceeds SQLite range"))?,
                i64::try_from(offset)
                    .map_err(|_| invalid("intent child offset exceeds SQLite range"))?,
            ])
            .map_err(sql_error)?;
        let mut entries = Vec::new();
        while let Some(row) = rows.next().map_err(sql_error)? {
            entries.push(entry_from_row(row)?);
        }
        Ok(IntentPageEntries { entries, total })
    }

    /// Returns one bounded page of effective explicit roots.
    pub fn lookup_roots_page(
        &self,
        source: &SnapshotManifest,
        offset: u64,
        limit: u64,
        include_history: bool,
    ) -> Result<IntentPageEntries, MachineError> {
        self.ensure_index(source)?;
        let connection = self.open_index()?;
        let lifecycle_filter = if include_history {
            ""
        } else {
            " AND lifecycle IN ('\"working\"', '\"proposed\"', '\"accepted\"', '\"unknown\"')"
        };
        let ranked = format!(
            "WITH ranked AS (SELECT {INDEX_ENTRY_COLUMNS}, ROW_NUMBER() OVER
             (PARTITION BY stable_id ORDER BY recorded_at DESC, revision_id DESC, order_key DESC)
             AS row_number FROM intent_entries WHERE root_witness = ?1{lifecycle_filter})"
        );
        let total = connection
            .query_row(
                &format!("{ranked} SELECT COUNT(*) FROM ranked WHERE row_number = 1 AND tombstone = 0 AND explicit_root = 1"),
                params![source.root_witness.as_str()],
                |row| row.get::<_, i64>(0),
            )
            .map_err(sql_error)?;
        let total = u64::try_from(total).map_err(|_| invalid("intent root count is negative"))?;
        let mut statement = connection
            .prepare(&format!(
                "{ranked} SELECT {INDEX_ENTRY_COLUMNS} FROM ranked
                 WHERE row_number = 1 AND tombstone = 0 AND explicit_root = 1
                 ORDER BY stable_id LIMIT ?2 OFFSET ?3"
            ))
            .map_err(sql_error)?;
        let mut rows = statement
            .query(params![
                source.root_witness.as_str(),
                i64::try_from(limit)
                    .map_err(|_| invalid("intent root limit exceeds SQLite range"))?,
                i64::try_from(offset)
                    .map_err(|_| invalid("intent root offset exceeds SQLite range"))?,
            ])
            .map_err(sql_error)?;
        let mut entries = Vec::new();
        while let Some(row) = rows.next().map_err(sql_error)? {
            entries.push(entry_from_row(row)?);
        }
        Ok(IntentPageEntries { entries, total })
    }

    pub fn lookup_lifecycle(
        &self,
        source: &SnapshotManifest,
        lifecycle: WorkingIntentLifecycle,
    ) -> Result<Vec<IntentIndexEntry>, MachineError> {
        let value = serde_json::to_string(&lifecycle)
            .map_err(|error| internal(format!("encode lifecycle query: {error}")))?;
        self.query_entries(source, "lifecycle = ?2", Some(value))
    }

    /// Returns rows whose indexed scope fields satisfy the requested scope.
    pub fn lookup_scope(
        &self,
        source: &SnapshotManifest,
        scope: &IntentScope,
    ) -> Result<Vec<IntentIndexEntry>, MachineError> {
        let entries = self.query_entries(source, "1 = 1", None)?;
        Ok(entries
            .into_iter()
            .filter(|entry| scope_matches(entry, &IntentScope::default(), Some(scope)))
            .collect())
    }

    /// Composes a small source set through the canonical v8 compositor. This
    /// is the parity path used by existing v8 consumers.
    pub fn compose(
        &self,
        sources: &[IndexedIntentSource],
        request: &IntentViewRequest,
    ) -> Result<EffectiveIntentView, MachineError> {
        let mut loaded = Vec::with_capacity(sources.len());
        for source in sources {
            self.ensure_index(&source.manifest)?;
            let entries = self.all_entries(&source.manifest)?;
            if entries.len() > elements_schema::MAX_V8_ELEMENTS {
                return Err(invalid(
                    "effective v8 composition exceeds 4096; request an indexed page",
                ));
            }
            let mut value_source = source.source.clone();
            value_source.elements = self.load_entries(&source.manifest, &entries)?;
            loaded.push(value_source);
        }
        compose_intent_view(&loaded, request).map_err(map_view_error)
    }

    /// Composes an arbitrarily large source set using indexed metadata and
    /// materializes only the requested effective page.
    #[allow(clippy::too_many_lines)]
    pub fn compose_page(
        &self,
        sources: &[IndexedIntentSource],
        request: &IntentViewRequest,
        page: IntentPageRequest,
    ) -> Result<IntentCompositionPage, MachineError> {
        if page.limit == 0 {
            return Err(invalid("intent page limit must be positive"));
        }
        for source in sources {
            if self.source_has_duplicate_revisions(&source.manifest)? {
                return Err(invalid(
                    "indexed intent source contains duplicate revision identities",
                ));
            }
        }
        let can_use_single_source_page = sources.len() == 1
            && request.scope.is_none()
            && request
                .version
                .as_ref()
                .is_none_or(|version| matches!(version, IntentVersionSelection::Current))
            && sources[0].source.scope.element_ids.is_empty()
            && sources[0].source.scope.path_patterns.is_empty()
            && sources[0].source.scope.repository.is_none()
            && sources[0].source.scope.project_id.is_none()
            && sources[0]
                .source
                .version
                .as_ref()
                .is_none_or(|version| matches!(version, IntentVersionSelection::Current))
            && (matches!(
                sources[0].source.kind,
                IntentViewSourceKind::Accepted | IntentViewSourceKind::Historical
            ) || !self.source_has_duplicate_identities(&sources[0].manifest)?);
        if can_use_single_source_page {
            self.ensure_index(&sources[0].manifest)?;
            let connection = self.open_index()?;
            let authored_scope = connection
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM intent_entries WHERE root_witness = ?1 AND (scope_element_ids <> '[]' OR scope_paths <> '[]' OR scope_project_id IS NOT NULL OR repository IS NOT NULL))",
                    params![sources[0].manifest.root_witness.as_str()],
                    |row| row.get::<_, bool>(0),
                )
                .map_err(sql_error)?;
            if !authored_scope {
                return self.compose_single_source_page(&sources[0], request, page);
            }
        }
        let (_, selected) = self.indexed_selection(sources, request)?;
        let mut effective = selected
            .values
            .values()
            .filter(|value| !value.entry_is_tombstone())
            .cloned()
            .collect::<Vec<_>>();
        effective.sort_by(|left, right| left.entry.stable_id.cmp(&right.entry.stable_id));
        let total_elements = effective.len() as u64;
        let requested_limit = page.limit.min(
            sources
                .iter()
                .map(|source| source.manifest.quotas.max_page_items)
                .min()
                .unwrap_or(page.limit),
        );
        let start = usize::try_from(page.offset).unwrap_or(usize::MAX);
        let end = start
            .saturating_add(usize::try_from(requested_limit).unwrap_or(usize::MAX))
            .min(effective.len());
        let selected_page = if start < effective.len() {
            &effective[start..end]
        } else {
            &[]
        };
        let loaded_entries = self.load_selected_entries(selected_page.iter())?;
        let mut loaded_entries = loaded_entries.into_iter();
        let mut elements = Vec::with_capacity(selected_page.len());
        let mut assembly = Vec::with_capacity(selected_page.len());
        for value in selected_page {
            elements.push(
                loaded_entries
                    .next()
                    .ok_or_else(|| internal("selected intent page entry was not materialized"))?,
            );
            let mut replaced = selected
                .replaced
                .get(value.entry.stable_id.as_str())
                .cloned()
                .unwrap_or_default();
            replaced.sort();
            replaced.dedup();
            assembly.push(value.assembly(replaced));
        }
        let mut roots = effective
            .iter()
            .filter(|value| value.entry.explicit_root)
            .map(|value| elements_core::intent_view::IntentViewRoot {
                root_id: value.entry.stable_id.to_string(),
                origin: RootOrigin::Explicit,
                element_id: Some(value.entry.stable_id.to_string()),
            })
            .collect::<Vec<_>>();
        if roots.is_empty() {
            roots.push(canonical_virtual_root(sources, request));
        }
        roots.sort_by(|left, right| left.root_id.cmp(&right.root_id));
        let total_roots = roots.len() as u64;
        let root_limit = usize::try_from(requested_limit).unwrap_or(usize::MAX);
        let roots_truncated = roots.len() > root_limit;
        roots.truncate(root_limit);
        let next_offset = (end < effective.len()).then_some(end as u64);
        let snapshot_ids = sources
            .iter()
            .map(|source| source.manifest.snapshot_id.clone())
            .collect::<Vec<_>>();
        let snapshot_roots = sources
            .iter()
            .map(|source| {
                (
                    source.manifest.snapshot_id.clone(),
                    source.manifest.root_witness.clone(),
                )
            })
            .collect::<Vec<_>>();
        let view_witness = composition_witness(&snapshot_roots, request, &selected, total_elements);
        Ok(IntentCompositionPage {
            projection: crate::working_intent_workflow::WorkingIntentViewProjection::Elements,
            selection: crate::working_intent_workflow::WorkingIntentViewPageSelection::default(),
            total_items: total_elements,
            snapshot_ids,
            elements,
            children: Vec::new(),
            history_items: Vec::new(),
            history_truncated: false,
            assembly,
            conflicts: selected.conflicts(),
            roots,
            scope: request.scope.clone(),
            total_elements,
            total_roots,
            total_history: selected.history_count,
            roots_truncated,
            next_offset,
            continuation: None,
            view_witness,
        })
    }

    /// Selects one bounded hierarchy/history projection from the same full
    /// metadata selection used by [`compose_page`]. Values are materialized
    /// only after scope, version, lifecycle, and precedence selection, so a
    /// projection has the same witness as an elements page even for sources
    /// larger than the v8 value bound.
    #[allow(clippy::too_many_lines)]
    pub fn compose_projection_page(
        &self,
        sources: &[IndexedIntentSource],
        request: &IntentViewRequest,
        projection: crate::working_intent_workflow::WorkingIntentViewProjection,
        parent_id: Option<&V6Identity>,
        intent_element_id: Option<&V6Identity>,
        page: IntentPageRequest,
    ) -> Result<IntentCompositionPage, MachineError> {
        if page.limit == 0 {
            return Err(invalid("intent page limit must be positive"));
        }
        let (indexed, selected) = self.indexed_selection(sources, request)?;
        let mut effective = selected
            .values
            .values()
            .filter(|value| !value.entry_is_tombstone())
            .cloned()
            .collect::<Vec<_>>();
        effective.sort_by(|left, right| left.entry.stable_id.cmp(&right.entry.stable_id));

        let requested_limit = page.limit.min(
            sources
                .iter()
                .map(|source| source.manifest.quotas.max_page_items)
                .min()
                .unwrap_or(page.limit),
        );
        let snapshot_ids = sources
            .iter()
            .map(|source| source.manifest.snapshot_id.clone())
            .collect::<Vec<_>>();
        let snapshot_roots = sources
            .iter()
            .map(|source| {
                (
                    source.manifest.snapshot_id.clone(),
                    source.manifest.root_witness.clone(),
                )
            })
            .collect::<Vec<_>>();
        let view_witness =
            composition_witness(&snapshot_roots, request, &selected, effective.len() as u64);

        let mut roots = effective
            .iter()
            .filter(|value| value.entry.explicit_root)
            .map(|value| elements_core::intent_view::IntentViewRoot {
                root_id: value.entry.stable_id.to_string(),
                origin: RootOrigin::Explicit,
                element_id: Some(value.entry.stable_id.to_string()),
            })
            .collect::<Vec<_>>();
        if roots.is_empty() {
            roots.push(canonical_virtual_root(sources, request));
        }
        roots.sort_by(|left, right| left.root_id.cmp(&right.root_id));
        let total_roots = roots.len() as u64;

        let (total_items, values) = match projection {
            crate::working_intent_workflow::WorkingIntentViewProjection::Roots => {
                let total = roots.len() as u64;
                let start = usize::try_from(page.offset).unwrap_or(usize::MAX);
                let end = start
                    .saturating_add(usize::try_from(requested_limit).unwrap_or(usize::MAX))
                    .min(roots.len());
                let values = if start < roots.len() {
                    roots[start..end]
                        .iter()
                        .cloned()
                        .map(ProjectionEntry::Root)
                        .collect()
                } else {
                    Vec::new()
                };
                (total, values)
            }
            crate::working_intent_workflow::WorkingIntentViewProjection::Children => {
                let parent_id =
                    parent_id.ok_or_else(|| invalid("children projection requires parent_id"))?;
                let children = effective
                    .iter()
                    .filter(|value| value.entry.parent_id.as_ref() == Some(parent_id))
                    .cloned()
                    .collect::<Vec<_>>();
                let total = children.len() as u64;
                let start = usize::try_from(page.offset).unwrap_or(usize::MAX);
                let end = start
                    .saturating_add(usize::try_from(requested_limit).unwrap_or(usize::MAX))
                    .min(children.len());
                let values = if start < children.len() {
                    children[start..end]
                        .iter()
                        .map(|value| ProjectionEntry::Element(value.clone()))
                        .collect()
                } else {
                    Vec::new()
                };
                (total, values)
            }
            crate::working_intent_workflow::WorkingIntentViewProjection::History => {
                let identity = intent_element_id
                    .ok_or_else(|| invalid("history projection requires intent_element_id"))?;
                let mut history = indexed
                    .iter()
                    .flat_map(|(source, entries)| {
                        entries
                            .iter()
                            .filter(|entry| {
                                entry.stable_id == *identity
                                    && entry_matches_version(entry, request.version.as_ref())
                                    && entry_matches_version(entry, source.source.version.as_ref())
                                    && scope_matches(
                                        entry,
                                        &source.source.scope,
                                        request.scope.as_ref(),
                                    )
                            })
                            .map(|entry| SelectedEntry {
                                entry: entry.clone(),
                                source: source.clone(),
                                pinned: false,
                            })
                    })
                    .collect::<Vec<_>>();
                history.sort_by(|left, right| {
                    left.entry
                        .stable_id
                        .cmp(&right.entry.stable_id)
                        .then(left.entry.recorded_at.cmp(&right.entry.recorded_at))
                        .then(left.entry.revision_id.cmp(&right.entry.revision_id))
                        .then(left.entry.order_key.cmp(&right.entry.order_key))
                });
                let total = history.len() as u64;
                let start = usize::try_from(page.offset).unwrap_or(usize::MAX);
                let end = start
                    .saturating_add(usize::try_from(requested_limit).unwrap_or(usize::MAX))
                    .min(history.len());
                let values = if start < history.len() {
                    history[start..end]
                        .iter()
                        .map(|value| ProjectionEntry::Element(value.clone()))
                        .collect()
                } else {
                    Vec::new()
                };
                (total, values)
            }
            crate::working_intent_workflow::WorkingIntentViewProjection::Elements => {
                return Err(invalid("element projection uses compose_page"));
            }
        };

        let mut page_roots = Vec::new();
        let mut children = Vec::new();
        let mut history_items = Vec::new();
        let selected_entries = values
            .iter()
            .filter_map(|value| match value {
                ProjectionEntry::Root(_) => None,
                ProjectionEntry::Element(selected) => Some(selected),
            })
            .collect::<Vec<_>>();
        let loaded_entries = self.load_selected_entries(selected_entries.iter().copied())?;
        let mut loaded_entries = loaded_entries.into_iter();
        for value in values {
            match value {
                ProjectionEntry::Root(root) => page_roots.push(root),
                ProjectionEntry::Element(_selected) => {
                    let element = loaded_entries.next().ok_or_else(|| {
                        internal("selected intent projection entry was not materialized")
                    })?;
                    if projection
                        == crate::working_intent_workflow::WorkingIntentViewProjection::History
                    {
                        history_items.push(element);
                    } else {
                        children.push(element);
                    }
                }
            }
        }
        let returned = (page_roots.len() + children.len() + history_items.len()) as u64;
        let next_offset = (page.offset.saturating_add(returned) < total_items)
            .then_some(page.offset.saturating_add(returned));
        Ok(IntentCompositionPage {
            projection,
            selection: crate::working_intent_workflow::WorkingIntentViewPageSelection {
                parent_id: parent_id.cloned(),
                intent_element_id: intent_element_id.cloned(),
            },
            total_items,
            snapshot_ids,
            elements: Vec::new(),
            children,
            history_items,
            history_truncated: projection
                == crate::working_intent_workflow::WorkingIntentViewProjection::History
                && next_offset.is_some(),
            assembly: Vec::new(),
            conflicts: selected.conflicts(),
            roots: page_roots,
            scope: request.scope.clone(),
            total_elements: effective.len() as u64,
            total_roots,
            total_history: selected.history_count,
            roots_truncated: projection
                == crate::working_intent_workflow::WorkingIntentViewProjection::Roots
                && next_offset.is_some(),
            next_offset,
            continuation: None,
            view_witness,
        })
    }

    #[allow(clippy::type_complexity)]
    fn indexed_selection(
        &self,
        sources: &[IndexedIntentSource],
        request: &IntentViewRequest,
    ) -> Result<
        (
            Vec<(IndexedIntentSource, Vec<IntentIndexEntry>)>,
            SelectedEntries,
        ),
        MachineError,
    > {
        let mut indexed = Vec::with_capacity(sources.len());
        for source in sources {
            if self.source_has_duplicate_revisions(&source.manifest)? {
                return Err(invalid(
                    "indexed intent source contains duplicate revision identities",
                ));
            }
            self.ensure_index(&source.manifest)?;
            let mut entries = self.all_entries(&source.manifest)?;
            entries.sort_by(|left, right| {
                left.stable_id
                    .cmp(&right.stable_id)
                    .then(left.recorded_at.cmp(&right.recorded_at))
                    .then(left.revision_id.cmp(&right.revision_id))
                    .then(left.order_key.cmp(&right.order_key))
            });
            indexed.push((source.clone(), entries));
        }
        let selected = select_entries(&indexed, request)?;
        Ok((indexed, selected))
    }

    fn compose_single_source_page(
        &self,
        source: &IndexedIntentSource,
        request: &IntentViewRequest,
        page: IntentPageRequest,
    ) -> Result<IntentCompositionPage, MachineError> {
        self.ensure_index(&source.manifest)?;
        let requested_limit = page.limit.min(source.manifest.quotas.max_page_items);
        let offset = i64::try_from(page.offset)
            .map_err(|_| invalid("intent page offset exceeds SQLite range"))?;
        let limit = i64::try_from(requested_limit)
            .map_err(|_| invalid("intent page limit exceeds SQLite range"))?;
        let connection = self.open_index()?;
        let current_entries = current_entry_query(
            &connection,
            &source.manifest,
            limit,
            offset,
            request.include_history,
        )?;
        let total_elements =
            current_entry_count(&connection, &source.manifest, request.include_history)?;
        let total_history = connection
            .query_row(
                "SELECT COUNT(*) FROM intent_entries WHERE root_witness = ?1",
                params![source.manifest.root_witness.as_str()],
                |row| row.get::<_, i64>(0),
            )
            .map_err(sql_error)?;
        let total_history = u64::try_from(total_history)
            .map_err(|_| invalid("intent history count is negative"))?;
        let total_roots =
            current_root_count(&connection, &source.manifest, request.include_history)?;
        let roots = current_roots(
            &connection,
            &source.manifest,
            limit,
            request.include_history,
        )?;
        let elements = self.load_entries(&source.manifest, &current_entries)?;
        let assembly = current_entries
            .iter()
            .map(|entry| {
                SelectedEntry {
                    entry: entry.clone(),
                    source: source.clone(),
                    pinned: false,
                }
                .assembly(Vec::new())
            })
            .collect::<Vec<_>>();
        let roots = if total_roots == 0 {
            vec![canonical_virtual_root(
                std::slice::from_ref(source),
                request,
            )]
        } else {
            roots
                .into_iter()
                .map(|root_id| elements_core::intent_view::IntentViewRoot {
                    root_id: root_id.clone(),
                    origin: RootOrigin::Explicit,
                    element_id: Some(root_id),
                })
                .collect()
        };
        let total_roots = if total_roots == 0 { 1 } else { total_roots };
        let root_limit = usize::try_from(requested_limit).unwrap_or(usize::MAX);
        let roots_truncated = total_roots > roots.len() as u64;
        let mut roots = roots;
        roots.truncate(root_limit);
        let returned = elements.len() as u64;
        let next_offset = (page.offset.saturating_add(returned) < total_elements)
            .then_some(page.offset.saturating_add(returned));
        let snapshot_ids = vec![source.manifest.snapshot_id.clone()];
        let snapshot_roots = vec![(
            source.manifest.snapshot_id.clone(),
            source.manifest.root_witness.clone(),
        )];
        Ok(IntentCompositionPage {
            projection: crate::working_intent_workflow::WorkingIntentViewProjection::Elements,
            selection: crate::working_intent_workflow::WorkingIntentViewPageSelection::default(),
            total_items: total_elements,
            snapshot_ids,
            elements,
            children: Vec::new(),
            history_items: Vec::new(),
            history_truncated: false,
            assembly,
            conflicts: Vec::new(),
            roots,
            scope: request.scope.clone(),
            total_elements,
            total_roots,
            total_history,
            roots_truncated,
            next_offset,
            continuation: None,
            view_witness: bounded_composition_witness(&snapshot_roots, request, total_elements),
        })
    }

    pub(crate) fn source_has_duplicate_identities(
        &self,
        manifest: &SnapshotManifest,
    ) -> Result<bool, MachineError> {
        self.ensure_index(manifest)?;
        let connection = self.open_index()?;
        connection
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM intent_entries WHERE root_witness = ?1 GROUP BY stable_id HAVING COUNT(*) > 1)",
                params![manifest.root_witness.as_str()],
                |row| row.get::<_, bool>(0),
            )
            .map_err(sql_error)
    }

    /// Revision identities are authoritative and are rejected during
    /// publication. Keep the page path defensive as well: a manually
    /// corrupted index must not let `SQLite`'s order-key tie-breaker select a
    /// payload differently from the canonical JSON tie-breaker.
    fn source_has_duplicate_revisions(
        &self,
        manifest: &SnapshotManifest,
    ) -> Result<bool, MachineError> {
        self.ensure_index(manifest)?;
        let connection = self.open_index()?;
        connection
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM intent_entries WHERE root_witness = ?1 GROUP BY revision_id HAVING COUNT(*) > 1)",
                params![manifest.root_witness.as_str()],
                |row| row.get::<_, bool>(0),
            )
            .map_err(sql_error)
    }

    /// Reads and validates the value addressed by one persistent index row.
    pub fn read_entry(
        &self,
        manifest: &SnapshotManifest,
        entry: &IntentIndexEntry,
    ) -> Result<V8IntentElement, MachineError> {
        let reference = manifest
            .chunks
            .iter()
            .find(|value| value.ordinal == entry.chunk_ordinal)
            .ok_or_else(|| invalid("intent index references a missing chunk"))?;
        let chunk = self.chunks.read_snapshot_chunk(manifest, reference)?;
        let item = chunk
            .items
            .get(usize::try_from(entry.item_offset).unwrap_or(usize::MAX))
            .ok_or_else(|| invalid("intent index references a missing chunk item"))?;
        decode_element(&item.value)
    }

    pub(crate) fn load_entries(
        &self,
        manifest: &SnapshotManifest,
        entries: &[IntentIndexEntry],
    ) -> Result<Vec<V8IntentElement>, MachineError> {
        self.load_entry_refs(manifest, entries.iter())
    }

    #[allow(clippy::map_entry)]
    fn load_entry_refs<'entry>(
        &self,
        manifest: &SnapshotManifest,
        entries: impl Iterator<Item = &'entry IntentIndexEntry> + Clone,
    ) -> Result<Vec<V8IntentElement>, MachineError> {
        let mut by_chunk = BTreeMap::<u64, ContentChunk>::new();
        for entry in entries.clone() {
            if !by_chunk.contains_key(&entry.chunk_ordinal) {
                let reference = manifest
                    .chunks
                    .iter()
                    .find(|value| value.ordinal == entry.chunk_ordinal)
                    .ok_or_else(|| invalid("intent index references a missing chunk"))?;
                by_chunk.insert(
                    entry.chunk_ordinal,
                    self.chunks.read_snapshot_chunk(manifest, reference)?,
                );
            }
        }
        entries
            .map(|entry| {
                by_chunk
                    .get(&entry.chunk_ordinal)
                    .and_then(|chunk| {
                        chunk
                            .items
                            .get(usize::try_from(entry.item_offset).unwrap_or(usize::MAX))
                    })
                    .ok_or_else(|| invalid("intent index references a missing chunk item"))
                    .and_then(|item| decode_element(&item.value))
            })
            .collect()
    }

    fn load_selected_entries<'entry>(
        &self,
        selected: impl IntoIterator<Item = &'entry SelectedEntry>,
    ) -> Result<Vec<V8IntentElement>, MachineError> {
        let selected = selected.into_iter().collect::<Vec<_>>();
        let mut groups = Vec::<(&IndexedIntentSource, Vec<(usize, &IntentIndexEntry)>)>::new();
        for (position, value) in selected.iter().enumerate() {
            let group_index = groups
                .iter()
                .position(|(source, _)| *source == &value.source)
                .unwrap_or_else(|| {
                    groups.push((&value.source, Vec::new()));
                    groups.len() - 1
                });
            groups[group_index].1.push((position, &value.entry));
        }

        let mut loaded = std::iter::repeat_with(|| None)
            .take(selected.len())
            .collect::<Vec<Option<V8IntentElement>>>();
        for (source, entries) in groups {
            let index_entries = entries.iter().map(|(_, entry)| *entry).collect::<Vec<_>>();
            let values = self.load_entry_refs(&source.manifest, index_entries.iter().copied())?;
            for ((position, _), value) in entries.into_iter().zip(values) {
                loaded[position] = Some(value);
            }
        }
        loaded
            .into_iter()
            .map(|value| {
                value.ok_or_else(|| internal("selected intent entry was not materialized"))
            })
            .collect()
    }

    fn all_entries(
        &self,
        manifest: &SnapshotManifest,
    ) -> Result<Vec<IntentIndexEntry>, MachineError> {
        self.query_entries(manifest, "1 = 1", None)
    }

    fn query_entries(
        &self,
        manifest: &SnapshotManifest,
        predicate: &str,
        second: Option<String>,
    ) -> Result<Vec<IntentIndexEntry>, MachineError> {
        self.ensure_index(manifest)?;
        let connection = self.open_index()?;
        let sql = format!(
            "SELECT snapshot_id, manifest_id, source_id, stable_id, revision_id, order_key,
                    chunk_ordinal, item_offset, lifecycle, parent_id, explicit_root,
                    tombstone, project_id, scope_project_id, repository, path,
                    scope_element_ids, scope_paths, recorded_at, content_witness
             FROM intent_entries WHERE root_witness = ?1 AND {predicate}
             ORDER BY order_key"
        );
        let mut statement = connection.prepare(&sql).map_err(sql_error)?;
        let mut values = vec![manifest.root_witness.to_string()];
        if let Some(second) = second {
            values.push(second);
        }
        let mut rows = statement
            .query(rusqlite::params_from_iter(values))
            .map_err(sql_error)?;
        let mut entries = Vec::new();
        while let Some(row) = rows.next().map_err(sql_error)? {
            entries.push(entry_from_row(row)?);
        }
        Ok(entries)
    }

    fn open_index(&self) -> Result<Connection, MachineError> {
        let connection = Connection::open(&self.index_path).map_err(sql_error)?;
        connection
            .busy_timeout(std::time::Duration::from_secs(5))
            .map_err(sql_error)?;
        Ok(connection)
    }

    fn indexed_validation(
        &self,
        manifest: &SnapshotManifest,
        scanned_chunks: u64,
        scanned_items: u64,
    ) -> Result<IntentValidationReport, MachineError> {
        let connection = self.open_index()?;
        validate_index_entries(
            &connection,
            &manifest.snapshot_id,
            &manifest.root_witness,
            scanned_chunks,
            scanned_items,
        )
    }
}

const INDEX_ENTRY_COLUMNS: &str = "snapshot_id, manifest_id, source_id, stable_id, revision_id, order_key, chunk_ordinal, item_offset, lifecycle, parent_id, explicit_root, tombstone, project_id, scope_project_id, repository, path, scope_element_ids, scope_paths, recorded_at, content_witness";

fn current_entry_query(
    connection: &Connection,
    manifest: &SnapshotManifest,
    limit: i64,
    offset: i64,
    include_history: bool,
) -> Result<Vec<IntentIndexEntry>, MachineError> {
    let lifecycle_filter = if include_history {
        ""
    } else {
        " AND lifecycle IN ('\"working\"', '\"proposed\"', '\"accepted\"', '\"unknown\"')"
    };
    let sql = format!(
        "WITH ranked AS (SELECT {INDEX_ENTRY_COLUMNS}, ROW_NUMBER() OVER (PARTITION BY stable_id ORDER BY recorded_at DESC, revision_id DESC, order_key DESC) AS row_number FROM intent_entries WHERE root_witness = ?1{lifecycle_filter}) SELECT {INDEX_ENTRY_COLUMNS} FROM ranked WHERE row_number = 1 AND tombstone = 0 ORDER BY stable_id LIMIT ?2 OFFSET ?3"
    );
    let mut statement = connection.prepare(&sql).map_err(sql_error)?;
    let mut rows = statement
        .query(params![manifest.root_witness.as_str(), limit, offset])
        .map_err(sql_error)?;
    let mut entries = Vec::new();
    while let Some(row) = rows.next().map_err(sql_error)? {
        entries.push(entry_from_row(row)?);
    }
    Ok(entries)
}

fn current_entry_count(
    connection: &Connection,
    manifest: &SnapshotManifest,
    include_history: bool,
) -> Result<u64, MachineError> {
    let lifecycle_filter = if include_history {
        ""
    } else {
        " AND lifecycle IN ('\"working\"', '\"proposed\"', '\"accepted\"', '\"unknown\"')"
    };
    let sql = format!(
        "WITH ranked AS (SELECT tombstone, ROW_NUMBER() OVER (PARTITION BY stable_id ORDER BY recorded_at DESC, revision_id DESC, order_key DESC) AS row_number FROM intent_entries WHERE root_witness = ?1{lifecycle_filter}) SELECT COUNT(*) FROM ranked WHERE row_number = 1 AND tombstone = 0"
    );
    let count = connection
        .query_row(&sql, params![manifest.root_witness.as_str()], |row| {
            row.get::<_, i64>(0)
        })
        .map_err(sql_error)?;
    u64::try_from(count).map_err(|_| invalid("intent element count is negative"))
}

fn current_root_count(
    connection: &Connection,
    manifest: &SnapshotManifest,
    include_history: bool,
) -> Result<u64, MachineError> {
    let lifecycle_filter = if include_history {
        ""
    } else {
        " AND lifecycle IN ('\"working\"', '\"proposed\"', '\"accepted\"', '\"unknown\"')"
    };
    let sql = format!(
        "WITH ranked AS (SELECT explicit_root, tombstone, ROW_NUMBER() OVER (PARTITION BY stable_id ORDER BY recorded_at DESC, revision_id DESC, order_key DESC) AS row_number FROM intent_entries WHERE root_witness = ?1{lifecycle_filter}) SELECT COUNT(*) FROM ranked WHERE row_number = 1 AND tombstone = 0 AND explicit_root = 1"
    );
    let count = connection
        .query_row(&sql, params![manifest.root_witness.as_str()], |row| {
            row.get::<_, i64>(0)
        })
        .map_err(sql_error)?;
    u64::try_from(count).map_err(|_| invalid("intent root count is negative"))
}

fn current_roots(
    connection: &Connection,
    manifest: &SnapshotManifest,
    limit: i64,
    include_history: bool,
) -> Result<Vec<String>, MachineError> {
    let lifecycle_filter = if include_history {
        ""
    } else {
        " AND lifecycle IN ('\"working\"', '\"proposed\"', '\"accepted\"', '\"unknown\"')"
    };
    let sql = format!(
        "WITH ranked AS (SELECT stable_id, explicit_root, tombstone, ROW_NUMBER() OVER (PARTITION BY stable_id ORDER BY recorded_at DESC, revision_id DESC, order_key DESC) AS row_number FROM intent_entries WHERE root_witness = ?1{lifecycle_filter}) SELECT stable_id FROM ranked WHERE row_number = 1 AND tombstone = 0 AND explicit_root = 1 ORDER BY stable_id LIMIT ?2"
    );
    connection
        .prepare(&sql)
        .map_err(sql_error)?
        .query_map(params![manifest.root_witness.as_str(), limit], |row| {
            row.get::<_, String>(0)
        })
        .map_err(sql_error)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(sql_error)
}

const INDEX_SCHEMA_SQL: &str = "\
CREATE TABLE IF NOT EXISTS intent_index_meta (key TEXT PRIMARY KEY, value INTEGER NOT NULL);\
CREATE TABLE IF NOT EXISTS indexed_intent_manifests (\
    root_witness TEXT PRIMARY KEY, manifest_id TEXT NOT NULL, item_count INTEGER NOT NULL\
);\
CREATE TABLE IF NOT EXISTS intent_entries (\
    root_witness TEXT NOT NULL, snapshot_id TEXT NOT NULL, manifest_id TEXT NOT NULL,\
    source_id TEXT NOT NULL, stable_id TEXT NOT NULL, revision_id TEXT NOT NULL,\
    order_key TEXT NOT NULL, chunk_ordinal INTEGER NOT NULL, item_offset INTEGER NOT NULL,\
    lifecycle TEXT NOT NULL, parent_id TEXT, explicit_root INTEGER NOT NULL,\
    tombstone INTEGER NOT NULL, project_id TEXT, scope_project_id TEXT, repository TEXT, path TEXT, scope_element_ids TEXT NOT NULL,\
    scope_paths TEXT NOT NULL, recorded_at TEXT NOT NULL, content_witness TEXT,\
    UNIQUE(root_witness, order_key)\
);\
CREATE INDEX IF NOT EXISTS intent_entries_identity ON intent_entries(root_witness, stable_id, order_key);\
CREATE UNIQUE INDEX IF NOT EXISTS intent_entries_revision ON intent_entries(root_witness, revision_id);\
CREATE INDEX IF NOT EXISTS intent_entries_parent ON intent_entries(root_witness, parent_id, stable_id);\
CREATE INDEX IF NOT EXISTS intent_entries_lifecycle ON intent_entries(root_witness, lifecycle, stable_id);\
CREATE INDEX IF NOT EXISTS intent_entries_scope ON intent_entries(root_witness, project_id, repository, path);\
";

fn is_unique_constraint(error: &rusqlite::Error) -> bool {
    error.sqlite_error_code() == Some(rusqlite::ErrorCode::ConstraintViolation)
}

fn validate_source(source: &IntentViewSource) -> Result<(), MachineError> {
    if source.source_id.as_str().trim().is_empty() {
        return Err(invalid("intent source identity must not be empty"));
    }
    for element in &source.elements {
        let report = validate_v8_intent_element(element);
        if let Some(issue) = report.issues.first() {
            return Err(invalid(issue.to_string()));
        }
    }
    Ok(())
}

fn validate_candidate_elements(
    snapshot_id: &V6Identity,
    root_witness: &elements_schema::ContentWitness,
    elements: &[V8IntentElement],
    chunks: &[ContentChunk],
) -> IntentValidationReport {
    let mut records = Vec::with_capacity(elements.len());
    for (ordinal, chunk) in chunks.iter().enumerate() {
        for item in &chunk.items {
            if let Ok(element) = serde_json::from_value::<V8IntentElement>(item.value.clone()) {
                records.push((element, ordinal as u64));
            }
        }
    }
    validate_records(
        snapshot_id,
        root_witness,
        &records,
        chunks.len() as u64,
        elements.len() as u64,
    )
}

#[allow(clippy::too_many_lines)] // Keep the invariant pass auditable in one deterministic scan.
fn validate_records(
    snapshot_id: &V6Identity,
    root_witness: &elements_schema::ContentWitness,
    records: &[(V8IntentElement, u64)],
    scanned_chunks: u64,
    scanned_items: u64,
) -> IntentValidationReport {
    let mut accumulator = ValidationAccumulator::new(snapshot_id);
    let mut stable_ids = BTreeSet::new();
    let mut revisions = BTreeMap::<String, (String, u64)>::new();
    let mut latest = BTreeMap::<String, (&V8IntentElement, u64)>::new();

    for (element, chunk_ordinal) in records {
        let identity = element.intent_element_id.to_string();
        let revision = element.revision_id.to_string();
        stable_ids.insert(identity.clone());
        if revisions
            .insert(revision.clone(), (identity.clone(), *chunk_ordinal))
            .is_some()
        {
            accumulator.add(
                "identity.duplicate_revision",
                IntentValidationSeverity::Error,
                "a revision identity occurs more than once in the snapshot",
                "retain one record for the revision identity and publish a new revision identity for changed content",
                example_for(element, *chunk_ordinal),
            );
        }
        if element.explicit_root && element.parent_id.is_some() {
            accumulator.add(
                "root.parent_conflict",
                IntentValidationSeverity::Error,
                "an explicit root must not declare a parent",
                "remove parent_id from the root or clear explicit_root",
                example_for(element, *chunk_ordinal),
            );
        }
        let replace = latest.get(identity.as_str()).is_none_or(|(current, _)| {
            (element.recorded_at.as_str(), element.revision_id.as_str())
                > (current.recorded_at.as_str(), current.revision_id.as_str())
        });
        if replace {
            latest.insert(identity, (element, *chunk_ordinal));
        }
    }

    let explicit_root_count = latest
        .values()
        .filter(|(element, _)| element.explicit_root)
        .count();
    if explicit_root_count > 1 {
        accumulator.add(
            "root.multiple_explicit",
            IntentValidationSeverity::Warning,
            "the current snapshot contains multiple explicit roots",
            "review root binding or retain the roots intentionally; this is valid but may make inferred containment ambiguous",
            IntentValidationExample {
                identity: "<multiple>".into(),
                revision_id: None,
                parent_id: None,
                chunk_ordinals: latest
                    .values()
                    .filter(|(element, _)| element.explicit_root)
                    .map(|(_, ordinal)| *ordinal)
                    .collect(),
            },
        );
    }

    for (element, chunk_ordinal) in records {
        if let Some(parent_id) = &element.parent_id
            && !stable_ids.contains(parent_id.as_str())
        {
            accumulator.add(
                "parent.dangling",
                IntentValidationSeverity::Error,
                "an intent element references a parent identity absent from the snapshot",
                "publish the parent identity in the snapshot or remove the parent reference",
                example_for(element, *chunk_ordinal),
            );
        }
    }

    let mut visited = BTreeSet::new();
    for identity in latest.keys() {
        if visited.contains(identity) {
            continue;
        }
        let mut path = Vec::<String>::new();
        let mut positions = BTreeMap::<String, usize>::new();
        let mut current = identity.as_str();
        loop {
            if let Some(position) = positions.get(current) {
                let cycle = path[*position..].to_vec();
                let mut chunks = cycle
                    .iter()
                    .filter_map(|id| latest.get(id).map(|(_, ordinal)| *ordinal))
                    .collect::<Vec<_>>();
                chunks.sort_unstable();
                chunks.dedup();
                accumulator.add(
                    "containment.cycle",
                    IntentValidationSeverity::Error,
                    "the current parent graph contains a containment cycle",
                    "break the parent cycle and publish a snapshot with an acyclic current containment graph",
                    IntentValidationExample {
                        identity: cycle.join(" -> "),
                        revision_id: None,
                        parent_id: None,
                        chunk_ordinals: chunks,
                    },
                );
                break;
            }
            if !visited.insert(current.to_owned()) {
                break;
            }
            positions.insert(current.to_owned(), path.len());
            path.push(current.to_owned());
            let Some((element, _)) = latest.get(current) else {
                break;
            };
            let Some(parent) = element.parent_id.as_ref() else {
                break;
            };
            current = parent.as_str();
        }
        visited.extend(path);
    }

    accumulator.finish(root_witness, scanned_chunks, scanned_items)
}

#[allow(clippy::too_many_lines)]
fn validate_index_entries(
    connection: &Connection,
    snapshot_id: &V6Identity,
    root_witness: &elements_schema::ContentWitness,
    scanned_chunks: u64,
    scanned_items: u64,
) -> Result<IntentValidationReport, MachineError> {
    let mut accumulator = ValidationAccumulator::new(snapshot_id);
    let root = root_witness.as_str();

    // The index has a unique revision constraint in healthy stores, but keep
    // this audit query so it still diagnoses manually-corrupted or migrated
    // indexes instead of silently trusting that constraint.
    let duplicate_cte = format!(
        "WITH ranked AS (SELECT {INDEX_ENTRY_COLUMNS}, ROW_NUMBER() OVER (PARTITION BY revision_id ORDER BY order_key) AS duplicate_number FROM intent_entries WHERE root_witness = ?1)"
    );
    add_index_query_finding(
        &mut accumulator,
        connection,
        root,
        &format!("{duplicate_cte} SELECT COUNT(*) FROM ranked WHERE duplicate_number > 1"),
        &format!(
            "{duplicate_cte} SELECT COUNT(DISTINCT chunk_ordinal) FROM ranked WHERE duplicate_number > 1"
        ),
        &format!(
            "{duplicate_cte} SELECT {INDEX_ENTRY_COLUMNS} FROM ranked WHERE duplicate_number > 1 ORDER BY order_key LIMIT {CHUNKED_INTENT_VALIDATION_EXAMPLE_LIMIT}"
        ),
        "identity.duplicate_revision",
        IntentValidationSeverity::Error,
        "a revision identity occurs more than once in the snapshot index",
        "rebuild the snapshot with one record for each revision identity",
        |entry| example_for_entry(&entry, entry.chunk_ordinal),
    )?;

    add_index_query_finding(
        &mut accumulator,
        connection,
        root,
        "SELECT COUNT(*) FROM intent_entries WHERE root_witness = ?1 AND explicit_root = 1 AND parent_id IS NOT NULL",
        "SELECT COUNT(DISTINCT chunk_ordinal) FROM intent_entries WHERE root_witness = ?1 AND explicit_root = 1 AND parent_id IS NOT NULL",
        &format!(
            "SELECT {INDEX_ENTRY_COLUMNS} FROM intent_entries WHERE root_witness = ?1 AND explicit_root = 1 AND parent_id IS NOT NULL ORDER BY order_key LIMIT {CHUNKED_INTENT_VALIDATION_EXAMPLE_LIMIT}"
        ),
        "root.parent_conflict",
        IntentValidationSeverity::Error,
        "an explicit root must not declare a parent",
        "remove parent_id from the root or clear explicit_root",
        |entry| example_for_entry(&entry, entry.chunk_ordinal),
    )?;

    add_index_query_finding(
        &mut accumulator,
        connection,
        root,
        "SELECT COUNT(*) FROM intent_entries AS e WHERE e.root_witness = ?1 AND e.parent_id IS NOT NULL AND NOT EXISTS (SELECT 1 FROM intent_entries AS p WHERE p.root_witness = e.root_witness AND p.stable_id = e.parent_id)",
        "SELECT COUNT(DISTINCT e.chunk_ordinal) FROM intent_entries AS e WHERE e.root_witness = ?1 AND e.parent_id IS NOT NULL AND NOT EXISTS (SELECT 1 FROM intent_entries AS p WHERE p.root_witness = e.root_witness AND p.stable_id = e.parent_id)",
        &format!(
            "SELECT {INDEX_ENTRY_COLUMNS} FROM intent_entries AS e WHERE e.root_witness = ?1 AND e.parent_id IS NOT NULL AND NOT EXISTS (SELECT 1 FROM intent_entries AS p WHERE p.root_witness = e.root_witness AND p.stable_id = e.parent_id) ORDER BY e.order_key LIMIT {CHUNKED_INTENT_VALIDATION_EXAMPLE_LIMIT}"
        ),
        "parent.dangling",
        IntentValidationSeverity::Error,
        "an intent element references a parent identity absent from the snapshot index",
        "publish the parent identity in the snapshot or remove the parent reference",
        |entry| example_for_entry(&entry, entry.chunk_ordinal),
    )?;

    let latest_cte = format!(
        "WITH ranked AS (SELECT {INDEX_ENTRY_COLUMNS}, ROW_NUMBER() OVER (PARTITION BY stable_id ORDER BY recorded_at DESC, revision_id DESC, order_key ASC) AS row_number FROM intent_entries WHERE root_witness = ?1), latest AS (SELECT {INDEX_ENTRY_COLUMNS} FROM ranked WHERE row_number = 1)"
    );
    let root_count = scalar_u64(
        connection,
        &format!("{latest_cte} SELECT COUNT(*) FROM latest WHERE explicit_root = 1"),
        root,
    )?;
    if root_count > 1 {
        let affected_chunks = scalar_u64(
            connection,
            &format!(
                "{latest_cte} SELECT COUNT(DISTINCT chunk_ordinal) FROM latest WHERE explicit_root = 1"
            ),
            root,
        )?;
        let entries = query_validation_entries(
            connection,
            &format!(
                "{latest_cte} SELECT {INDEX_ENTRY_COLUMNS} FROM latest WHERE explicit_root = 1 ORDER BY stable_id LIMIT {CHUNKED_INTENT_VALIDATION_EXAMPLE_LIMIT}"
            ),
            root,
        )?;
        accumulator.add_indexed(
            "root.multiple_explicit",
            IntentValidationSeverity::Warning,
            "the current snapshot contains multiple explicit roots",
            "review root binding or retain the roots intentionally; this is valid but may make inferred containment ambiguous",
            1,
            affected_chunks,
            vec![IntentValidationExample {
                identity: "<multiple>".into(),
                revision_id: None,
                parent_id: None,
                chunk_ordinals: entries.iter().map(|entry| entry.chunk_ordinal).collect(),
            }],
        );
    }

    let cycle_cte = format!(
        "WITH RECURSIVE ranked AS (SELECT {INDEX_ENTRY_COLUMNS}, ROW_NUMBER() OVER (PARTITION BY stable_id ORDER BY recorded_at DESC, revision_id DESC, order_key ASC) AS row_number FROM intent_entries WHERE root_witness = ?1), latest AS (SELECT {INDEX_ENTRY_COLUMNS} FROM ranked WHERE row_number = 1), walk(start_id, current_id, walk_path) AS (SELECT stable_id, stable_id, char(31) || stable_id || char(31) FROM latest UNION ALL SELECT walk.start_id, latest.parent_id, walk.walk_path || latest.parent_id || char(31) FROM walk JOIN latest ON latest.stable_id = walk.current_id WHERE latest.parent_id IS NOT NULL AND latest.parent_id >= walk.start_id AND instr(walk.walk_path, char(31) || latest.parent_id || char(31)) = 0), cycles AS (SELECT walk.start_id, walk.walk_path AS cycle_path FROM walk JOIN latest ON latest.stable_id = walk.current_id WHERE latest.parent_id = walk.start_id)"
    );
    let cycle_count = scalar_u64(
        connection,
        &format!("{cycle_cte} SELECT COUNT(*) FROM cycles"),
        root,
    )?;
    if cycle_count > 0 {
        let affected_chunks = scalar_u64(
            connection,
            &format!(
                "{cycle_cte} SELECT COUNT(DISTINCT entry.chunk_ordinal) FROM cycles JOIN latest AS entry ON instr(cycles.cycle_path, char(31) || entry.stable_id || char(31)) > 0"
            ),
            root,
        )?;
        let mut statement = connection
            .prepare(&format!("{cycle_cte} SELECT start_id, cycle_path FROM cycles ORDER BY start_id LIMIT {CHUNKED_INTENT_VALIDATION_EXAMPLE_LIMIT}"))
            .map_err(sql_error)?;
        let mut rows = statement.query(params![root]).map_err(sql_error)?;
        let mut examples = Vec::new();
        while let Some(row) = rows.next().map_err(sql_error)? {
            let start_id: String = row.get(0).map_err(sql_error)?;
            let path: String = row.get(1).map_err(sql_error)?;
            let chunk_ordinals = cycle_chunk_ordinals(connection, root, &path)?;
            let identity = path
                .trim_matches('\u{001f}')
                .split('\u{001f}')
                .filter(|value| !value.is_empty())
                .collect::<Vec<_>>()
                .join(" -> ");
            examples.push(IntentValidationExample {
                identity: if identity.is_empty() {
                    start_id
                } else {
                    identity
                },
                revision_id: None,
                parent_id: None,
                chunk_ordinals,
            });
        }
        accumulator.add_indexed(
            "containment.cycle",
            IntentValidationSeverity::Error,
            "the current parent graph contains a containment cycle",
            "break the parent cycle and publish a snapshot with an acyclic current containment graph",
            cycle_count,
            affected_chunks,
            examples,
        );
    }

    Ok(accumulator.finish(root_witness, scanned_chunks, scanned_items))
}

fn scalar_u64(connection: &Connection, sql: &str, root: &str) -> Result<u64, MachineError> {
    let value = connection
        .query_row(sql, params![root], |row| row.get::<_, i64>(0))
        .map_err(sql_error)?;
    u64::try_from(value).map_err(|_| invalid("indexed validation count is negative"))
}

fn query_validation_entries(
    connection: &Connection,
    sql: &str,
    root: &str,
) -> Result<Vec<IntentIndexEntry>, MachineError> {
    let mut statement = connection.prepare(sql).map_err(sql_error)?;
    let mut rows = statement.query(params![root]).map_err(sql_error)?;
    let mut entries = Vec::new();
    while let Some(row) = rows.next().map_err(sql_error)? {
        entries.push(entry_from_row(row)?);
    }
    Ok(entries)
}

#[allow(clippy::too_many_arguments)]
fn add_index_query_finding<F>(
    accumulator: &mut ValidationAccumulator,
    connection: &Connection,
    root: &str,
    count_sql: &str,
    chunks_sql: &str,
    examples_sql: &str,
    code: &str,
    severity: IntentValidationSeverity,
    message: &str,
    remediation: &str,
    example: F,
) -> Result<(), MachineError>
where
    F: Fn(IntentIndexEntry) -> IntentValidationExample,
{
    let count = scalar_u64(connection, count_sql, root)?;
    if count == 0 {
        return Ok(());
    }
    let affected_chunks = scalar_u64(connection, chunks_sql, root)?;
    let examples = query_validation_entries(connection, examples_sql, root)?
        .into_iter()
        .map(example)
        .collect();
    accumulator.add_indexed(
        code,
        severity,
        message,
        remediation,
        count,
        affected_chunks,
        examples,
    );
    Ok(())
}

fn cycle_chunk_ordinals(
    connection: &Connection,
    root: &str,
    path: &str,
) -> Result<Vec<u64>, MachineError> {
    let mut statement = connection
        .prepare(&format!(
            "WITH ranked AS (SELECT {INDEX_ENTRY_COLUMNS}, ROW_NUMBER() OVER (PARTITION BY stable_id ORDER BY recorded_at DESC, revision_id DESC, order_key ASC) AS row_number FROM intent_entries WHERE root_witness = ?1), latest AS (SELECT {INDEX_ENTRY_COLUMNS} FROM ranked WHERE row_number = 1) SELECT chunk_ordinal FROM latest WHERE instr(?2, char(31) || stable_id || char(31)) > 0 ORDER BY chunk_ordinal LIMIT {CHUNKED_INTENT_VALIDATION_EXAMPLE_LIMIT}"
        ))
        .map_err(sql_error)?;
    statement
        .query_map(params![root, path], |row| row.get::<_, i64>(0))
        .map_err(sql_error)?
        .map(|value| {
            value.map_err(sql_error).and_then(|ordinal| {
                u64::try_from(ordinal).map_err(|_| invalid("cycle chunk ordinal is negative"))
            })
        })
        .collect()
}

fn example_for(element: &V8IntentElement, chunk_ordinal: u64) -> IntentValidationExample {
    IntentValidationExample {
        identity: element.intent_element_id.to_string(),
        revision_id: Some(element.revision_id.to_string()),
        parent_id: element.parent_id.as_ref().map(ToString::to_string),
        chunk_ordinals: vec![chunk_ordinal],
    }
}

fn example_for_entry(entry: &IntentIndexEntry, chunk_ordinal: u64) -> IntentValidationExample {
    IntentValidationExample {
        identity: entry.stable_id.to_string(),
        revision_id: Some(entry.revision_id.to_string()),
        parent_id: entry.parent_id.as_ref().map(ToString::to_string),
        chunk_ordinals: vec![chunk_ordinal],
    }
}

fn validation_error_for_publish(report: &IntentValidationReport) -> MachineError {
    let first = report
        .findings
        .iter()
        .find(|finding| finding.severity == IntentValidationSeverity::Error);
    let mut error = invalid("intent snapshot cross-chunk validation failed")
        .with_detail("validation_schema", report.schema_version.clone())
        .with_detail("finding_count", report.total_findings.to_string());
    if let Some(finding) = first {
        error = error
            .with_detail("validation_code", &finding.code)
            .with_detail("validation_message", &finding.message)
            .with_detail("remediation", &finding.remediation);
    }
    error
}

pub(crate) fn make_chunks(
    manifest_id: &V6Identity,
    items: &[(String, ChunkItem)],
    quotas: &SnapshotQuotas,
) -> Result<Vec<ContentChunk>, MachineError> {
    let mut chunks = Vec::new();
    let mut current = Vec::<ChunkItem>::new();
    for (_, item) in items {
        let mut candidate = current.clone();
        candidate.push(item.clone());
        let bytes = elements_schema::canonical_chunk_bytes(&candidate)
            .map_err(|error| internal(format!("encode intent chunk: {error}")))?;
        let too_large = candidate.len() as u64 > quotas.max_chunk_items
            || bytes.len() as u64 > quotas.max_chunk_bytes;
        if too_large && !current.is_empty() {
            chunks.push(build_chunk(manifest_id, chunks.len() as u64, current)?);
            candidate = vec![item.clone()];
        }
        if candidate.len() as u64 > quotas.max_chunk_items
            || elements_schema::canonical_chunk_bytes(&candidate)
                .map_err(|error| internal(format!("encode intent chunk: {error}")))?
                .len() as u64
                > quotas.max_chunk_bytes
        {
            return Err(invalid(
                "one intent element exceeds the configured chunk quota",
            ));
        }
        current = candidate;
    }
    if !current.is_empty() {
        chunks.push(build_chunk(manifest_id, chunks.len() as u64, current)?);
    }
    Ok(chunks)
}

pub(crate) fn build_chunk(
    _manifest_id: &V6Identity,
    _ordinal: u64,
    items: Vec<ChunkItem>,
) -> Result<ContentChunk, MachineError> {
    let bytes = elements_schema::canonical_chunk_bytes(&items)
        .map_err(|error| internal(format!("encode intent chunk: {error}")))?;
    let root_count = items
        .iter()
        .filter_map(|item| item.value.get("explicit_root"))
        .filter(|value| value.as_bool() == Some(true))
        .count() as u64;
    let witness = compute_content_chunk_witness(&items)
        .map_err(|error| internal(format!("compute intent chunk witness: {error}")))?;
    let chunk_id = V6Identity::new(format!(
        "chunk:intent:{}",
        witness.as_str().trim_start_matches("sha256:")
    ))
    .map_err(|error| invalid(format!("intent chunk identity: {error}")))?;
    Ok(ContentChunk {
        schema_version: elements_schema::CONTENT_CHUNK_SCHEMA_VERSION.into(),
        record_type: elements_schema::CONTENT_CHUNK_RECORD_TYPE.into(),
        chunk_id,
        dataset: SnapshotDatasetKind::Intent,
        encoding: elements_schema::CANONICAL_CHUNK_ENCODING.into(),
        item_count: items.len() as u64,
        relationship_count: 0,
        root_count,
        revision_count: items.len() as u64,
        byte_count: bytes.len() as u64,
        first_order_key: items
            .first()
            .map_or_else(String::new, |item| item.order_key.clone()),
        last_order_key: items
            .last()
            .map_or_else(String::new, |item| item.order_key.clone()),
        content_witness: witness,
        items,
    })
}

fn chunk_reference(ordinal: u64, chunk: &ContentChunk) -> ChunkReference {
    ChunkReference {
        ordinal,
        chunk_id: chunk.chunk_id.clone(),
        content_witness: chunk.content_witness.clone(),
        first_order_key: chunk.first_order_key.clone(),
        last_order_key: chunk.last_order_key.clone(),
        item_count: chunk.item_count,
        relationship_count: chunk.relationship_count,
        root_count: chunk.root_count,
        revision_count: chunk.revision_count,
        byte_count: chunk.byte_count,
    }
}

fn add_chunk_totals(counts: &mut SnapshotCounts, chunk: &ContentChunk) {
    counts.item_count = counts.item_count.saturating_add(chunk.item_count);
    counts.relationship_count = counts
        .relationship_count
        .saturating_add(chunk.relationship_count);
    counts.root_count = counts.root_count.saturating_add(chunk.root_count);
    counts.revision_count = counts.revision_count.saturating_add(chunk.revision_count);
    counts.byte_count = counts.byte_count.saturating_add(chunk.byte_count);
}

pub(crate) fn intent_order_key(
    element: &V8IntentElement,
    value: &Value,
) -> Result<String, MachineError> {
    let bytes = serde_json::to_vec(value)
        .map_err(|error| internal(format!("encode intent order key: {error}")))?;
    let mut digest = Sha256::new();
    digest.update(bytes);
    Ok(format!(
        "{}\u{001f}{}\u{001f}{}\u{001f}{:x}",
        element.intent_element_id,
        element.revision_id,
        element.recorded_at,
        digest.finalize()
    ))
}

fn decode_element(value: &Value) -> Result<V8IntentElement, MachineError> {
    let element = serde_json::from_value::<V8IntentElement>(value.clone())
        .map_err(|error| invalid(format!("decode indexed intent element: {error}")))?;
    let report = validate_v8_intent_element(&element);
    if let Some(issue) = report.issues.first() {
        return Err(invalid(issue.to_string()));
    }
    Ok(element)
}

fn entry_from_row(row: &rusqlite::Row<'_>) -> Result<IntentIndexEntry, MachineError> {
    let lifecycle_json: String = row.get(8).map_err(sql_error)?;
    let lifecycle = serde_json::from_str(&lifecycle_json)
        .map_err(|error| invalid(format!("decode indexed lifecycle: {error}")))?;
    Ok(IntentIndexEntry {
        snapshot_id: identity(row.get::<_, String>(0).map_err(sql_error)?)?,
        manifest_id: identity(row.get::<_, String>(1).map_err(sql_error)?)?,
        source_id: identity(row.get::<_, String>(2).map_err(sql_error)?)?,
        stable_id: identity(row.get::<_, String>(3).map_err(sql_error)?)?,
        revision_id: identity(row.get::<_, String>(4).map_err(sql_error)?)?,
        order_key: row.get(5).map_err(sql_error)?,
        chunk_ordinal: row
            .get::<_, i64>(6)
            .map_err(sql_error)?
            .try_into()
            .map_err(|_| invalid("negative indexed chunk ordinal"))?,
        item_offset: row
            .get::<_, i64>(7)
            .map_err(sql_error)?
            .try_into()
            .map_err(|_| invalid("negative indexed item offset"))?,
        lifecycle,
        parent_id: optional_identity(row.get(9).map_err(sql_error)?)?,
        explicit_root: row.get::<_, bool>(10).map_err(sql_error)?,
        tombstone: row.get::<_, bool>(11).map_err(sql_error)?,
        project_id: row
            .get::<_, Option<String>>(12)
            .map_err(sql_error)?
            .map(|value| ProjectId::new(value).map_err(|error| invalid(error.to_string())))
            .transpose()?,
        scope_project_id: row
            .get::<_, Option<String>>(13)
            .map_err(sql_error)?
            .map(|value| ProjectId::new(value).map_err(|error| invalid(error.to_string())))
            .transpose()?,
        repository: optional_identity(row.get(14).map_err(sql_error)?)?,
        path: optional_identity(row.get(15).map_err(sql_error)?)?,
        scope_element_ids: decode_identity_list(&row.get::<_, String>(16).map_err(sql_error)?)?,
        scope_paths: decode_identity_list(&row.get::<_, String>(17).map_err(sql_error)?)?,
        recorded_at: row.get(18).map_err(sql_error)?,
        content_witness: row
            .get::<_, Option<String>>(19)
            .map_err(sql_error)?
            .map(|value| {
                elements_schema::ContentWitness::new(value)
                    .map_err(|error| invalid(error.to_string()))
            })
            .transpose()?,
    })
}

fn identity(value: String) -> Result<V6Identity, MachineError> {
    V6Identity::new(value).map_err(|error| invalid(error.to_string()))
}

fn optional_identity(value: Option<String>) -> Result<Option<V6Identity>, MachineError> {
    value.map(identity).transpose()
}

fn decode_identity_list(value: &str) -> Result<Vec<V6Identity>, MachineError> {
    serde_json::from_str::<Vec<String>>(value)
        .map_err(|error| invalid(format!("decode indexed intent scope: {error}")))?
        .into_iter()
        .map(identity)
        .collect()
}

fn decode_manifest_filename(name: &str) -> Option<String> {
    let encoded = name.strip_suffix(".json")?;
    if encoded.is_empty() || !encoded.len().is_multiple_of(2) {
        return None;
    }
    let bytes = (0..encoded.len())
        .step_by(2)
        .map(|offset| u8::from_str_radix(&encoded[offset..offset + 2], 16).ok())
        .collect::<Option<Vec<_>>>()?;
    String::from_utf8(bytes).ok()
}

fn source_sorted(sources: &[(IndexedIntentSource, Vec<IntentIndexEntry>)]) -> Vec<usize> {
    let mut order = (0..sources.len()).collect::<Vec<_>>();
    order.sort_by(|left, right| {
        sources[*left]
            .0
            .source
            .precedence
            .cmp(&sources[*right].0.source.precedence)
            .then(
                sources[*left]
                    .0
                    .source
                    .source_id
                    .cmp(&sources[*right].0.source.source_id),
            )
    });
    order
}

struct SelectedEntries {
    values: BTreeMap<String, SelectedEntry>,
    conflicts: Vec<IntentViewConflict>,
    replaced: BTreeMap<String, Vec<V6Identity>>,
    history_count: u64,
}

impl SelectedEntries {
    fn conflicts(&self) -> Vec<IntentViewConflict> {
        self.conflicts.clone()
    }
}

impl SelectedEntry {
    fn entry_is_tombstone(&self) -> bool {
        self.entry.tombstone
    }

    fn assembly(&self, replaced_source_ids: Vec<V6Identity>) -> ViewAssemblyEntry {
        ViewAssemblyEntry {
            intent_element_id: self.entry.stable_id.to_string(),
            selected_revision_id: self.entry.revision_id.to_string(),
            selected_content_witness: self.entry.content_witness.as_ref().map(ToString::to_string),
            selected_source_id: self.source.source.source_id.to_string(),
            selected_source_kind: self.source.source.kind,
            selected_source_precedence: self.source.source.precedence,
            selected_lifecycle: self.entry.lifecycle,
            selected_pinned: self.pinned,
            replaced_source_ids: replaced_source_ids
                .into_iter()
                .map(|value| value.to_string())
                .collect(),
            tombstoned: self.entry.tombstone,
        }
    }
}

fn select_entries(
    sources: &[(IndexedIntentSource, Vec<IntentIndexEntry>)],
    request: &IntentViewRequest,
) -> Result<SelectedEntries, MachineError> {
    let mut selected = BTreeMap::<String, SelectedEntry>::new();
    let mut conflicts = Vec::new();
    let mut replaced = BTreeMap::<String, Vec<V6Identity>>::new();
    let mut history_count = 0_u64;
    let order = source_sorted(sources);
    for index in order {
        let (source, entries) = &sources[index];
        let explicitly_pinned =
            matches!(request.version, Some(IntentVersionSelection::Pinned { .. }))
                || matches!(
                    source.source.version,
                    Some(IntentVersionSelection::Pinned { .. })
                );
        for entry in entries {
            if !entry_matches_version(entry, request.version.as_ref())
                || !entry_matches_version(entry, source.source.version.as_ref())
                || !scope_matches(entry, &source.source.scope, request.scope.as_ref())
            {
                continue;
            }
            history_count += 1;
            if !explicitly_pinned
                && !request.include_history
                && !matches!(
                    entry.lifecycle,
                    WorkingIntentLifecycle::Working
                        | WorkingIntentLifecycle::Proposed
                        | WorkingIntentLifecycle::Accepted
                        | WorkingIntentLifecycle::Unknown
                )
            {
                continue;
            }
            let candidate = SelectedEntry {
                entry: entry.clone(),
                source: source.clone(),
                pinned: explicitly_pinned,
            };
            let id = entry.stable_id.to_string();
            if let Some(current) = selected.get(&id) {
                if current.source.source.precedence == source.source.precedence {
                    if current.source.source.source_id == source.source.source_id
                        && matches!(
                            source.source.kind,
                            IntentViewSourceKind::Accepted | IntentViewSourceKind::Historical
                        )
                    {
                        selected.insert(id, candidate);
                    } else if conflicts.len() < elements_schema::MAX_V8_CONFLICTS {
                        conflicts.push(IntentViewConflict {
                            kind: IntentViewConflictKind::DuplicateIdentity,
                            identity: entry.stable_id.clone(),
                            source_ids: vec![
                                current.source.source.source_id.clone(),
                                source.source.source_id.clone(),
                            ],
                            message: "active identity has conflicting equal-precedence values"
                                .into(),
                        });
                    }
                } else {
                    replaced
                        .entry(id.clone())
                        .or_default()
                        .push(current.source.source.source_id.clone());
                    selected.insert(id, candidate);
                }
            } else {
                selected.insert(id, candidate);
            }
        }
    }
    validate_pinned_availability(sources, request)?;
    Ok(SelectedEntries {
        values: selected,
        conflicts,
        replaced,
        history_count,
    })
}

fn validate_pinned_availability(
    sources: &[(IndexedIntentSource, Vec<IntentIndexEntry>)],
    request: &IntentViewRequest,
) -> Result<(), MachineError> {
    for selection in request.version.iter().chain(
        sources
            .iter()
            .filter_map(|source| source.0.source.version.as_ref()),
    ) {
        if let IntentVersionSelection::Pinned {
            revision_id,
            witness,
            ..
        } = selection
            && !sources.iter().any(|(_, entries)| {
                entries.iter().any(|entry| {
                    entry.revision_id == *revision_id
                        && entry.content_witness.as_ref() == Some(witness)
                })
            })
        {
            return Err(invalid(format!(
                "pinned intent version {revision_id} with witness {witness} is unavailable"
            )));
        }
    }
    Ok(())
}

pub(crate) fn entry_matches_version(
    entry: &IntentIndexEntry,
    selection: Option<&IntentVersionSelection>,
) -> bool {
    match selection {
        None | Some(IntentVersionSelection::Current) => true,
        Some(IntentVersionSelection::Pinned {
            revision_id,
            witness,
            ..
        }) => entry.revision_id == *revision_id && entry.content_witness.as_ref() == Some(witness),
    }
}

pub(crate) fn scope_matches(
    entry: &IntentIndexEntry,
    source: &IntentScope,
    request: Option<&IntentScope>,
) -> bool {
    fn membership(entry: &IntentIndexEntry, scope: &IntentScope) -> bool {
        (scope.element_ids.is_empty() || scope.element_ids.contains(&entry.stable_id))
            && (scope.path_patterns.is_empty()
                || entry.path.as_ref().is_some_and(|path| {
                    scope
                        .path_patterns
                        .iter()
                        .any(|pattern| path_matches(pattern.as_str(), path.as_str()))
                }))
    }
    let authored_scope = IntentScope {
        element_ids: entry.scope_element_ids.clone(),
        path_patterns: entry.scope_paths.clone(),
        repository: None,
        project_id: entry.scope_project_id.clone(),
    };
    if !membership(entry, &authored_scope)
        || !membership(entry, source)
        || request.is_some_and(|scope| !membership(entry, scope))
    {
        return false;
    }
    let request_repository = request.and_then(|scope| scope.repository.as_ref());
    if entry.repository.as_ref().is_some_and(|value| {
        source
            .repository
            .as_ref()
            .is_some_and(|expected| value != expected)
    }) || request_repository.is_some_and(|expected| {
        entry.repository.as_ref().or(source.repository.as_ref()) != Some(expected)
    }) {
        return false;
    }
    let entry_project = entry
        .project_id
        .as_ref()
        .or(entry.scope_project_id.as_ref());
    let source_project = source.project_id.as_ref();
    if entry_project.is_some() && source_project.is_some() && entry_project != source_project {
        return false;
    }
    request
        .and_then(|scope| scope.project_id.as_ref())
        .is_none_or(|expected| entry_project.or(source_project) == Some(expected))
}

fn path_matches(pattern: &str, path: &str) -> bool {
    let (pattern, path) = (pattern.as_bytes(), path.as_bytes());
    let (mut pi, mut si, mut star, mut checkpoint) = (0, 0, None, 0);
    while si < path.len() {
        if pi < pattern.len() && (pattern[pi] == b'?' || pattern[pi] == path[si]) {
            pi += 1;
            si += 1;
        } else if pi < pattern.len() && pattern[pi] == b'*' {
            while pi < pattern.len() && pattern[pi] == b'*' {
                pi += 1;
            }
            star = Some(pi);
            checkpoint = si;
        } else if let Some(after_star) = star {
            checkpoint += 1;
            si = checkpoint;
            pi = after_star;
        } else {
            return false;
        }
    }
    pattern[pi..].iter().all(|byte| *byte == b'*')
}

fn composition_witness(
    snapshots: &[(V6Identity, elements_schema::ContentWitness)],
    request: &IntentViewRequest,
    selected: &SelectedEntries,
    total: u64,
) -> String {
    let bytes = serde_json::to_vec(&(
        snapshots,
        &request.version,
        &request.scope,
        request.include_history,
        selected.values.keys().collect::<Vec<_>>(),
        total,
    ))
    .unwrap_or_default();
    let mut digest = Sha256::new();
    digest.update(b"elements.chunked-intent-view/1\0");
    digest.update(bytes);
    format!("sha256:{:x}", digest.finalize())
}

fn bounded_composition_witness(
    snapshots: &[(V6Identity, elements_schema::ContentWitness)],
    request: &IntentViewRequest,
    total: u64,
) -> String {
    let bytes = serde_json::to_vec(&(
        snapshots,
        &request.version,
        &request.scope,
        request.include_history,
        total,
    ))
    .unwrap_or_default();
    let mut digest = Sha256::new();
    digest.update(b"elements.chunked-intent-view/1\0");
    digest.update(bytes);
    format!("sha256:{:x}", digest.finalize())
}

fn canonical_virtual_root(
    sources: &[IndexedIntentSource],
    request: &IntentViewRequest,
) -> elements_core::intent_view::IntentViewRoot {
    let mut ordered = sources.iter().collect::<Vec<_>>();
    ordered.sort_by(|left, right| {
        left.source
            .precedence
            .cmp(&right.source.precedence)
            .then(left.source.source_id.cmp(&right.source.source_id))
            .then_with(|| {
                serde_json::to_vec(&left.source)
                    .unwrap_or_default()
                    .cmp(&serde_json::to_vec(&right.source).unwrap_or_default())
            })
    });
    let seed = (
        request.scope.as_ref(),
        ordered
            .iter()
            .map(|source| (&source.source.source_id, &source.source.scope))
            .collect::<Vec<_>>(),
    );
    let bytes = serde_json::to_vec(&seed).unwrap_or_default();
    let mut digest = Sha256::new();
    digest.update(b"elements.intent-view/8\0");
    digest.update(bytes);
    elements_core::intent_view::IntentViewRoot {
        root_id: format!("virtual-root:{:x}", digest.finalize()),
        origin: RootOrigin::Virtual,
        element_id: None,
    }
}

fn witness_placeholder() -> elements_schema::ContentWitness {
    elements_schema::ContentWitness::new(format!("sha256:{}", "0".repeat(64)))
        .expect("placeholder witness is valid")
}

#[allow(clippy::needless_pass_by_value)]
fn map_view_error(error: IntentViewError) -> MachineError {
    MachineError::new(ErrorKind::InvalidInput, error.to_string(), false)
}

fn invalid(message: impl Into<String>) -> MachineError {
    MachineError::new(ErrorKind::InvalidInput, message, false)
}

fn internal(message: impl Into<String>) -> MachineError {
    MachineError::new(ErrorKind::Internal, message, true)
}

fn io_error(operation: &str, path: &Path, error: &std::io::Error) -> MachineError {
    MachineError::new(
        ErrorKind::Internal,
        format!("{operation} {}: {error}", path.display()),
        true,
    )
    .with_detail("path", path.display().to_string())
}

#[allow(clippy::needless_pass_by_value)]
fn sql_error(error: rusqlite::Error) -> MachineError {
    MachineError::new(
        ErrorKind::Internal,
        format!("intent index sqlite error: {error}"),
        true,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use elements_schema::V8_INTENT_ELEMENT_SCHEMA_VERSION;
    use std::{
        sync::{Arc, Barrier},
        thread,
    };
    use tempfile::tempdir;

    fn id(value: &str) -> V6Identity {
        V6Identity::new(value).unwrap()
    }

    fn witness(byte: char) -> elements_schema::ContentWitness {
        elements_schema::ContentWitness::new(format!("sha256:{}", byte.to_string().repeat(64)))
            .unwrap()
    }

    fn create_v2_index(root: &std::path::Path) {
        let index_root = root.join("intent");
        std::fs::create_dir_all(&index_root).unwrap();
        let connection = Connection::open(index_root.join("index.sqlite3")).unwrap();
        connection
            .execute_batch(
                "CREATE TABLE intent_index_meta (key TEXT PRIMARY KEY, value INTEGER NOT NULL);
                 CREATE TABLE indexed_intent_manifests (
                   root_witness TEXT PRIMARY KEY, manifest_id TEXT NOT NULL,
                   item_count INTEGER NOT NULL
                 );
                 CREATE TABLE intent_entries (
                   root_witness TEXT NOT NULL, snapshot_id TEXT NOT NULL,
                   manifest_id TEXT NOT NULL, source_id TEXT NOT NULL,
                   stable_id TEXT NOT NULL, revision_id TEXT NOT NULL,
                   order_key TEXT NOT NULL, chunk_ordinal INTEGER NOT NULL,
                   item_offset INTEGER NOT NULL, lifecycle TEXT NOT NULL,
                   parent_id TEXT, explicit_root INTEGER NOT NULL,
                   tombstone INTEGER NOT NULL, project_id TEXT,
                   repository TEXT, path TEXT, scope_element_ids TEXT NOT NULL,
                   scope_paths TEXT NOT NULL, recorded_at TEXT NOT NULL,
                   content_witness TEXT,
                   UNIQUE(root_witness, order_key)
                 );
                 INSERT INTO intent_index_meta(key, value)
                   VALUES ('schema_version', 2);",
            )
            .unwrap();
    }

    #[test]
    fn reopens_v2_index_and_rebuilds_authored_project_scope_column() {
        let root = tempdir().unwrap();
        create_v2_index(root.path());

        let store = ChunkedIntentStore::open(root.path()).unwrap();
        let migrated = store.open_index().unwrap();
        let has_scope_project = migrated
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM pragma_table_info('intent_entries')
                               WHERE name = 'scope_project_id')",
                [],
                |row| row.get::<_, bool>(0),
            )
            .unwrap();
        assert!(has_scope_project);
        assert_eq!(
            migrated
                .query_row(
                    "SELECT value FROM intent_index_meta WHERE key = 'schema_version'",
                    [],
                    |row| row.get::<_, i64>(0),
                )
                .unwrap(),
            INTENT_INDEX_SCHEMA_VERSION
        );
        let index_exists = migrated
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM sqlite_master
                               WHERE type = 'index' AND name = 'intent_entries_scope_project')",
                [],
                |row| row.get::<_, bool>(0),
            )
            .unwrap();
        assert!(index_exists);
    }

    #[test]
    fn concurrent_v2_index_openers_serialize_migration() {
        let root = tempdir().unwrap();
        create_v2_index(root.path());
        let root_path = root.path().to_path_buf();
        let barrier = Arc::new(Barrier::new(4));

        thread::scope(|scope| {
            let mut handles = Vec::new();
            for _ in 0..4 {
                let barrier = Arc::clone(&barrier);
                let root_path = root_path.clone();
                handles.push(scope.spawn(move || {
                    barrier.wait();
                    ChunkedIntentStore::open(root_path)
                }));
            }
            for handle in handles {
                assert!(handle.join().unwrap().is_ok());
            }
        });

        let connection = Connection::open(root.path().join("intent/index.sqlite3")).unwrap();
        assert_eq!(
            connection
                .query_row(
                    "SELECT value FROM intent_index_meta WHERE key = 'schema_version'",
                    [],
                    |row| row.get::<_, i64>(0),
                )
                .unwrap(),
            INTENT_INDEX_SCHEMA_VERSION
        );
        assert!(
            connection
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM pragma_table_info('intent_entries')
                               WHERE name = 'scope_project_id')",
                    [],
                    |row| row.get::<_, bool>(0),
                )
                .unwrap()
        );
        assert!(
            connection
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM sqlite_master
                               WHERE type = 'index' AND name = 'intent_entries_scope_project')",
                    [],
                    |row| row.get::<_, bool>(0),
                )
                .unwrap()
        );
    }

    fn element(
        identity: &str,
        revision: &str,
        lifecycle: WorkingIntentLifecycle,
    ) -> V8IntentElement {
        V8IntentElement {
            schema_version: V8_INTENT_ELEMENT_SCHEMA_VERSION.into(),
            record_type: "intent_element".into(),
            intent_element_id: id(identity),
            revision_id: id(revision),
            content_witness: Some(witness(revision.as_bytes()[revision.len() - 1] as char)),
            lifecycle,
            project_id: None,
            parent_id: None,
            explicit_root: false,
            kind: id("kind:service"),
            observed_kind: None,
            name: Some(identity.into()),
            repo_relative_path: None,
            language: None,
            selector: None,
            scope: IntentScope::default(),
            tombstone: false,
            content: serde_json::json!({"identity": identity}),
            recorded_at: revision.into(),
            extensions: BTreeMap::new(),
        }
    }

    fn draft(elements: Vec<V8IntentElement>, quotas: SnapshotQuotas) -> IntentSnapshotDraft {
        IntentSnapshotDraft {
            manifest_id: id("manifest:intent"),
            snapshot_id: id("snapshot:intent"),
            project_id: ProjectId::new("project:test").unwrap(),
            source: IntentViewSource {
                source_id: id("source:working"),
                kind: IntentViewSourceKind::Working,
                precedence: 1,
                version: Some(IntentVersionSelection::Current),
                lifecycle: Some(WorkingIntentLifecycle::Working),
                elements,
                scope: IntentScope::default(),
            },
            parent_snapshot: None,
            producer_id: id("producer:test"),
            producer_version: id("version:1"),
            created_at: id("time:1"),
            input_witnesses: BTreeMap::new(),
            compatibility: SnapshotCompatibility {
                reader_schema_version: elements_schema::SNAPSHOT_MANIFEST_SCHEMA_VERSION.into(),
                export_formats: Vec::new(),
                features: Vec::new(),
            },
            quotas,
        }
    }

    #[test]
    fn publishes_and_indexes_elements_across_chunk_boundaries() {
        let root = tempdir().unwrap();
        let store = ChunkedIntentStore::open(root.path()).unwrap();
        let quotas = SnapshotQuotas {
            max_chunk_items: 2,
            ..SnapshotQuotas::default()
        };
        let source = store
            .publish_source(
                &draft(
                    vec![
                        element("intent:a", "revision:a", WorkingIntentLifecycle::Working),
                        element("intent:b", "revision:b", WorkingIntentLifecycle::Proposed),
                        element("intent:c", "revision:c", WorkingIntentLifecycle::Accepted),
                    ],
                    quotas,
                ),
                None,
            )
            .unwrap();
        let indexed = store.source(&source.manifest_id).unwrap();
        assert_eq!(indexed.manifest.chunks.len(), 2);
        assert_eq!(store.ensure_index(&indexed.manifest).unwrap(), 3);
        assert_eq!(
            store
                .lookup_identity(&indexed.manifest, &id("intent:b"))
                .unwrap()
                .len(),
            1
        );
        assert_eq!(
            store
                .lookup_parent(&indexed.manifest, &id("intent:missing"))
                .unwrap()
                .len(),
            0
        );
        let reopened = ChunkedIntentStore::open(root.path()).unwrap();
        let reopened_source = reopened.source(&source.manifest_id).unwrap();
        assert_eq!(
            reopened
                .lookup_identity(&reopened_source.manifest, &id("intent:c"))
                .unwrap()
                .len(),
            1
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn streamed_publication_enforces_exact_canonical_chunk_byte_quota() {
        let first = element(
            "intent:boundary-a",
            "revision:bounda",
            WorkingIntentLifecycle::Working,
        );
        let second = element(
            "intent:boundary-b",
            "revision:boundb",
            WorkingIntentLifecycle::Working,
        );
        let items = [&first, &second]
            .into_iter()
            .map(|element| {
                let value = serde_json::to_value(element).unwrap();
                Ok(ChunkItem {
                    order_key: intent_order_key(element, &value)?,
                    value,
                })
            })
            .collect::<Result<Vec<_>, MachineError>>()
            .unwrap();
        let single_byte_counts = items
            .iter()
            .map(|item| {
                elements_schema::canonical_chunk_bytes(std::slice::from_ref(item))
                    .unwrap()
                    .len() as u64
            })
            .collect::<Vec<_>>();
        let exact_bytes = elements_schema::canonical_chunk_bytes(&items)
            .unwrap()
            .len() as u64;

        let too_small_root = tempdir().unwrap();
        let too_small_store = ChunkedIntentStore::open(too_small_root.path()).unwrap();
        let too_small = draft(
            Vec::new(),
            SnapshotQuotas {
                max_chunk_bytes: single_byte_counts[0] - 1,
                ..SnapshotQuotas::default()
            },
        );
        let mut next = Some(first.clone());
        let error = too_small_store
            .publish_source_stream(&too_small, || Ok(next.take()), None)
            .unwrap_err();
        assert_eq!(error.kind, ErrorKind::InvalidInput);

        let exact_root = tempdir().unwrap();
        let exact_store = ChunkedIntentStore::open(exact_root.path()).unwrap();
        let exact = draft(
            Vec::new(),
            SnapshotQuotas {
                max_chunk_items: 2,
                max_chunk_bytes: exact_bytes,
                ..SnapshotQuotas::default()
            },
        );
        let mut next = [first.clone(), second.clone()].into_iter();
        let published = exact_store
            .publish_source_stream(&exact, || Ok(next.next()), None)
            .unwrap();
        assert_eq!(published.dataset, SnapshotDatasetKind::Intent);
        let exact_manifest = exact_store.source(&published.manifest_id).unwrap().manifest;
        assert_eq!(exact_manifest.chunks.len(), 1);
        assert_eq!(exact_manifest.counts.byte_count, exact_bytes);
        let exact_chunk = exact_store
            .read_manifest_chunk(&exact_manifest, &exact_manifest.chunks[0])
            .unwrap();
        assert_eq!(exact_chunk.byte_count, exact_bytes);
        assert_eq!(
            exact_chunk.byte_count,
            elements_schema::canonical_chunk_bytes(&exact_chunk.items)
                .unwrap()
                .len() as u64
        );

        let flushed_root = tempdir().unwrap();
        let flushed_store = ChunkedIntentStore::open(flushed_root.path()).unwrap();
        let flushed = draft(
            Vec::new(),
            SnapshotQuotas {
                max_chunk_items: 2,
                max_chunk_bytes: single_byte_counts.iter().copied().max().unwrap(),
                ..SnapshotQuotas::default()
            },
        );
        let mut next = [first, second].into_iter();
        let published = flushed_store
            .publish_source_stream(&flushed, || Ok(next.next()), None)
            .unwrap();
        let flushed_manifest = flushed_store
            .source(&published.manifest_id)
            .unwrap()
            .manifest;
        assert_eq!(flushed_manifest.chunks.len(), 2);
        let mut summed_bytes = 0_u64;
        for reference in &flushed_manifest.chunks {
            let chunk = flushed_store
                .read_manifest_chunk(&flushed_manifest, reference)
                .unwrap();
            assert_eq!(
                chunk.byte_count,
                elements_schema::canonical_chunk_bytes(&chunk.items)
                    .unwrap()
                    .len() as u64
            );
            assert_eq!(reference.byte_count, chunk.byte_count);
            summed_bytes += chunk.byte_count;
        }
        assert_eq!(flushed_manifest.counts.byte_count, summed_bytes);
    }

    #[test]
    fn small_indexed_composition_matches_v8_compositor() {
        let root = tempdir().unwrap();
        let store = ChunkedIntentStore::open(root.path()).unwrap();
        let first = element("intent:a", "revision:a", WorkingIntentLifecycle::Accepted);
        let mut replacement = element("intent:a", "revision:b", WorkingIntentLifecycle::Working);
        replacement.content = serde_json::json!({"replacement": true});
        let mut first_draft = draft(vec![first.clone()], SnapshotQuotas::default());
        first_draft.source.source_id = id("source:accepted");
        first_draft.source.kind = IntentViewSourceKind::Accepted;
        first_draft.source.precedence = 0;
        first_draft.manifest_id = id("manifest:accepted");
        first_draft.snapshot_id = id("snapshot:accepted");
        let accepted = store.publish_source(&first_draft, None).unwrap();
        let mut second_draft = draft(vec![replacement], SnapshotQuotas::default());
        second_draft.manifest_id = id("manifest:working");
        second_draft.snapshot_id = id("snapshot:working");
        let working = store
            .publish_source(&second_draft, Some(&accepted.root_witness))
            .unwrap();
        let accepted = store.source(&accepted.manifest_id).unwrap();
        let working = store.source(&working.manifest_id).unwrap();
        let indexed = store
            .compose(&[accepted, working], &IntentViewRequest::default())
            .unwrap();
        assert_eq!(indexed.elements.len(), 1);
        assert_eq!(indexed.elements[0].revision_id, id("revision:b"));
        assert_eq!(indexed.assembly[0].selected_source_id, "source:working");
    }

    #[test]
    fn page_composition_materializes_only_requested_rows() {
        let root = tempdir().unwrap();
        let store = ChunkedIntentStore::open(root.path()).unwrap();
        let source = store
            .publish_source(
                &draft(
                    (0..7)
                        .map(|index| {
                            element(
                                &format!("intent:{index}"),
                                &format!("revision:{index}"),
                                WorkingIntentLifecycle::Working,
                            )
                        })
                        .collect(),
                    SnapshotQuotas::default(),
                ),
                None,
            )
            .unwrap();
        let source = store.source(&source.manifest_id).unwrap();
        let page = store
            .compose_page(
                &[source],
                &IntentViewRequest::default(),
                IntentPageRequest {
                    offset: 2,
                    limit: 2,
                },
            )
            .unwrap();
        assert_eq!(page.total_elements, 7);
        assert_eq!(page.elements.len(), 2);
        assert_eq!(page.elements[0].intent_element_id, id("intent:2"));
        assert_eq!(page.next_offset, Some(4));
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn projection_pages_keep_order_across_sources_and_chunk_boundaries() {
        let root = tempdir().unwrap();
        let store = ChunkedIntentStore::open(root.path()).unwrap();
        let parent_id = id("intent:parent");
        let mut first_child = element(
            "intent:child-a",
            "revision:a",
            WorkingIntentLifecycle::Accepted,
        );
        first_child.parent_id = Some(parent_id.clone());
        let mut old_shared = element(
            "intent:shared",
            "revision:old",
            WorkingIntentLifecycle::Superseded,
        );
        old_shared.recorded_at = "1".into();
        let mut first_draft = draft(
            vec![
                element(
                    "intent:parent",
                    "revision:parent-a",
                    WorkingIntentLifecycle::Accepted,
                ),
                first_child,
                old_shared,
            ],
            SnapshotQuotas {
                max_chunk_items: 1,
                ..SnapshotQuotas::default()
            },
        );
        first_draft.source.source_id = id("source:accepted");
        first_draft.source.kind = IntentViewSourceKind::Accepted;
        first_draft.source.precedence = 0;
        first_draft.source.lifecycle = Some(WorkingIntentLifecycle::Accepted);
        first_draft.manifest_id = id("manifest:accepted");
        first_draft.snapshot_id = id("snapshot:accepted");
        let first = store.publish_source(&first_draft, None).unwrap();

        let mut second_child = element(
            "intent:child-b",
            "revision:b",
            WorkingIntentLifecycle::Working,
        );
        second_child.parent_id = Some(parent_id.clone());
        let mut current_shared = element(
            "intent:shared",
            "revision:c",
            WorkingIntentLifecycle::Working,
        );
        current_shared.recorded_at = "2".into();
        let mut second_draft = draft(
            vec![
                element(
                    "intent:parent",
                    "revision:parent-b",
                    WorkingIntentLifecycle::Working,
                ),
                second_child,
                current_shared,
            ],
            SnapshotQuotas {
                max_chunk_items: 1,
                ..SnapshotQuotas::default()
            },
        );
        second_draft.manifest_id = id("manifest:working");
        second_draft.snapshot_id = id("snapshot:working");
        let second = store
            .publish_source(&second_draft, Some(&first.root_witness))
            .unwrap();
        let sources = [
            store.source(&first.manifest_id).unwrap(),
            store.source(&second.manifest_id).unwrap(),
        ];

        let children = store
            .compose_projection_page(
                &sources,
                &IntentViewRequest::default(),
                crate::working_intent_workflow::WorkingIntentViewProjection::Children,
                Some(&parent_id),
                None,
                IntentPageRequest {
                    offset: 0,
                    limit: 1,
                },
            )
            .unwrap();
        assert_eq!(children.children[0].intent_element_id, id("intent:child-a"));
        assert_eq!(children.next_offset, Some(1));
        let next_children = store
            .compose_projection_page(
                &sources,
                &IntentViewRequest::default(),
                crate::working_intent_workflow::WorkingIntentViewProjection::Children,
                Some(&parent_id),
                None,
                IntentPageRequest {
                    offset: 1,
                    limit: 1,
                },
            )
            .unwrap();
        assert_eq!(
            next_children.children[0].intent_element_id,
            id("intent:child-b")
        );

        let history = store
            .compose_projection_page(
                &sources,
                &IntentViewRequest {
                    include_history: true,
                    ..IntentViewRequest::default()
                },
                crate::working_intent_workflow::WorkingIntentViewProjection::History,
                None,
                Some(&id("intent:shared")),
                IntentPageRequest {
                    offset: 0,
                    limit: 10,
                },
            )
            .unwrap();
        assert_eq!(history.history_items.len(), 2);
        assert_eq!(history.history_items[0].revision_id, id("revision:old"));
        assert_eq!(history.history_items[1].revision_id, id("revision:c"));

        let child_entry = store
            .lookup_identity(&sources[1].manifest, &id("intent:child-b"))
            .unwrap()
            .into_iter()
            .next()
            .unwrap();
        let child_chunk = sources[1]
            .manifest
            .chunks
            .iter()
            .find(|chunk| chunk.ordinal == child_entry.chunk_ordinal)
            .unwrap();
        let corrupt_path = root.path().join("intent/chunks").join(format!(
            "{}.json",
            child_chunk
                .content_witness
                .as_str()
                .trim_start_matches("sha256:")
        ));
        std::fs::write(corrupt_path, b"{}").unwrap();
        assert!(
            store
                .compose_projection_page(
                    &sources,
                    &IntentViewRequest::default(),
                    crate::working_intent_workflow::WorkingIntentViewProjection::Children,
                    Some(&parent_id),
                    None,
                    IntentPageRequest {
                        offset: 1,
                        limit: 1,
                    },
                )
                .is_err()
        );
    }

    #[test]
    fn history_page_matches_effective_selection_and_assembly() {
        let root = tempdir().unwrap();
        let store = ChunkedIntentStore::open(root.path()).unwrap();
        let mut retired = element(
            "intent:retired",
            "revision:a",
            WorkingIntentLifecycle::Retired,
        );
        retired.recorded_at = "1".into();
        let mut old = element(
            "intent:service",
            "revision:b",
            WorkingIntentLifecycle::Superseded,
        );
        old.recorded_at = "1".into();
        let mut current = element(
            "intent:service",
            "revision:c",
            WorkingIntentLifecycle::Accepted,
        );
        // Equal timestamps are valid when revision IDs differ; the indexed
        // fast path must choose the same revision as canonical composition.
        current.recorded_at = "1".into();
        current.explicit_root = true;
        let mut source_draft = draft(vec![retired, old, current], SnapshotQuotas::default());
        source_draft.source.kind = IntentViewSourceKind::Accepted;
        source_draft.source.lifecycle = Some(WorkingIntentLifecycle::Accepted);
        let published = store.publish_source(&source_draft, None).unwrap();
        let source = store.source(&published.manifest_id).unwrap();
        let request = IntentViewRequest {
            include_history: true,
            ..IntentViewRequest::default()
        };
        let expected = store
            .compose(std::slice::from_ref(&source), &request)
            .unwrap();
        let page = store
            .compose_page(
                std::slice::from_ref(&source),
                &request,
                IntentPageRequest {
                    offset: 0,
                    limit: 128,
                },
            )
            .unwrap();

        assert_eq!(page.total_elements, expected.elements.len() as u64);
        assert_eq!(page.total_history, 3);
        assert_eq!(page.elements, expected.elements);
        let service = page
            .elements
            .iter()
            .find(|element| element.intent_element_id == id("intent:service"))
            .unwrap();
        assert_eq!(service.revision_id, id("revision:c"));
        assert_eq!(page.assembly, expected.assembly);
        assert_eq!(page.conflicts, expected.conflicts);
        assert_eq!(page.roots, expected.roots);
        assert_eq!(page.total_roots, expected.roots.len() as u64);
        assert!(page.next_offset.is_none());
    }

    #[test]
    fn stale_cas_does_not_replace_selected_intent_snapshot() {
        let root = tempdir().unwrap();
        let store = ChunkedIntentStore::open(root.path()).unwrap();
        let first = store
            .publish_source(
                &draft(
                    vec![element(
                        "intent:a",
                        "revision:a",
                        WorkingIntentLifecycle::Working,
                    )],
                    SnapshotQuotas::default(),
                ),
                None,
            )
            .unwrap();
        let mut next = draft(
            vec![element(
                "intent:b",
                "revision:b",
                WorkingIntentLifecycle::Working,
            )],
            SnapshotQuotas::default(),
        );
        next.manifest_id = id("manifest:next");
        next.snapshot_id = id("snapshot:next");
        let error = store.publish_source(&next, None).unwrap_err();
        assert_eq!(error.kind, ErrorKind::StaleState);
        assert_eq!(
            store
                .selected_source()
                .unwrap()
                .unwrap()
                .manifest
                .manifest_id,
            first.manifest_id
        );
    }

    #[test]
    fn rejects_cross_chunk_dangling_parent_before_publication() {
        let root = tempdir().unwrap();
        let store = ChunkedIntentStore::open(root.path()).unwrap();
        let mut child = element(
            "intent:child",
            "revision:child",
            WorkingIntentLifecycle::Working,
        );
        child.parent_id = Some(id("intent:missing"));
        let error = store
            .publish_source(&draft(vec![child], SnapshotQuotas::default()), None)
            .unwrap_err();
        assert_eq!(error.kind, ErrorKind::InvalidInput);
        assert_eq!(
            error.details.get("validation_code").map(String::as_str),
            Some("parent.dangling")
        );
        assert!(store.selected_source().unwrap().is_none());
    }

    #[test]
    fn rejects_duplicate_revision_identity_before_publication() {
        let root = tempdir().unwrap();
        let store = ChunkedIntentStore::open(root.path()).unwrap();
        let error = store
            .publish_source(
                &draft(
                    vec![
                        element(
                            "intent:first",
                            "revision:shared",
                            WorkingIntentLifecycle::Working,
                        ),
                        element(
                            "intent:second",
                            "revision:shared",
                            WorkingIntentLifecycle::Working,
                        ),
                    ],
                    SnapshotQuotas {
                        max_chunk_items: 1,
                        ..SnapshotQuotas::default()
                    },
                ),
                None,
            )
            .unwrap_err();
        assert_eq!(
            error.details.get("validation_code").map(String::as_str),
            Some("identity.duplicate_revision")
        );
        assert!(store.selected_source().unwrap().is_none());
    }

    #[test]
    fn rejects_explicit_root_with_parent_before_publication() {
        let root = tempdir().unwrap();
        let store = ChunkedIntentStore::open(root.path()).unwrap();
        let mut root_element =
            element("intent:root", "revision:a", WorkingIntentLifecycle::Working);
        root_element.explicit_root = true;
        root_element.parent_id = Some(id("intent:parent"));
        let error = store
            .publish_source(
                &draft(
                    vec![
                        root_element,
                        element(
                            "intent:parent",
                            "revision:b",
                            WorkingIntentLifecycle::Working,
                        ),
                    ],
                    SnapshotQuotas {
                        max_chunk_items: 1,
                        ..SnapshotQuotas::default()
                    },
                ),
                None,
            )
            .unwrap_err();
        assert_eq!(
            error.details.get("validation_code").map(String::as_str),
            Some("root.parent_conflict")
        );
        assert!(store.selected_source().unwrap().is_none());
    }

    #[test]
    fn rejects_current_containment_cycle_across_chunks() {
        let root = tempdir().unwrap();
        let store = ChunkedIntentStore::open(root.path()).unwrap();
        let mut left = element("intent:left", "revision:a", WorkingIntentLifecycle::Working);
        left.parent_id = Some(id("intent:right"));
        let mut right = element(
            "intent:right",
            "revision:b",
            WorkingIntentLifecycle::Working,
        );
        right.parent_id = Some(id("intent:left"));
        let error = store
            .publish_source(
                &draft(
                    vec![left, right],
                    SnapshotQuotas {
                        max_chunk_items: 1,
                        ..SnapshotQuotas::default()
                    },
                ),
                None,
            )
            .unwrap_err();
        assert_eq!(
            error.details.get("validation_code").map(String::as_str),
            Some("containment.cycle")
        );
        assert!(store.selected_source().unwrap().is_none());
    }

    #[test]
    fn reports_multiple_explicit_roots_as_bounded_warning() {
        let root = tempdir().unwrap();
        let store = ChunkedIntentStore::open(root.path()).unwrap();
        let mut first = element(
            "intent:first",
            "revision:a",
            WorkingIntentLifecycle::Accepted,
        );
        first.explicit_root = true;
        let mut second = element(
            "intent:second",
            "revision:b",
            WorkingIntentLifecycle::Accepted,
        );
        second.explicit_root = true;
        let published = store
            .publish_source(
                &draft(
                    vec![first, second],
                    SnapshotQuotas {
                        max_chunk_items: 1,
                        ..SnapshotQuotas::default()
                    },
                ),
                None,
            )
            .unwrap();
        let report = store
            .validate_snapshot(&store.source(&published.manifest_id).unwrap().manifest)
            .unwrap();
        assert!(report.is_valid());
        assert_eq!(report.total_findings, 1);
        assert_eq!(report.findings[0].code, "root.multiple_explicit");
        assert_eq!(report.findings[0].affected_chunks_total, 2);
        assert!(report.findings[0].examples.len() <= CHUNKED_INTENT_VALIDATION_EXAMPLE_LIMIT);
    }

    #[test]
    fn indexed_audit_detects_a_cycle_without_loading_the_index_into_rust() {
        let root = tempdir().unwrap();
        let store = ChunkedIntentStore::open(root.path()).unwrap();
        let published = store
            .publish_source(
                &draft(
                    vec![
                        element("a", "revision:a", WorkingIntentLifecycle::Working),
                        element("a|b", "revision:b", WorkingIntentLifecycle::Working),
                        element("b|c", "revision:c", WorkingIntentLifecycle::Working),
                    ],
                    SnapshotQuotas {
                        max_chunk_items: 1,
                        ..SnapshotQuotas::default()
                    },
                ),
                None,
            )
            .unwrap();
        let manifest = store.source(&published.manifest_id).unwrap().manifest;
        let connection = Connection::open(&store.index_path).unwrap();
        connection
            .execute(
                "UPDATE intent_entries SET parent_id = CASE stable_id WHEN 'a' THEN 'b|c' WHEN 'b|c' THEN 'a' END WHERE root_witness = ?1",
                params![manifest.root_witness.as_str()],
            )
            .unwrap();

        let report = store.validate_snapshot(&manifest).unwrap();
        let finding = report
            .findings
            .iter()
            .find(|finding| finding.code == "containment.cycle")
            .expect("cycle finding");
        assert_eq!(finding.count, 1);
        assert_eq!(finding.affected_chunks_total, 2);
        assert_eq!(finding.examples[0].identity, "a -> b|c");
        assert_eq!(finding.examples[0].chunk_ordinals, vec![0, 2]);
    }

    #[test]
    fn validates_correspondence_identity_and_pinned_revision_across_chunks() {
        let root = tempdir().unwrap();
        let store = ChunkedIntentStore::open(root.path()).unwrap();
        let first = element(
            "intent:first",
            "revision:a",
            WorkingIntentLifecycle::Accepted,
        );
        let second = element(
            "intent:second",
            "revision:b",
            WorkingIntentLifecycle::Accepted,
        );
        let published = store
            .publish_source(
                &draft(
                    vec![first, second],
                    SnapshotQuotas {
                        max_chunk_items: 1,
                        ..SnapshotQuotas::default()
                    },
                ),
                None,
            )
            .unwrap();
        let manifest = store.source(&published.manifest_id).unwrap().manifest;
        let correspondence = serde_json::from_value::<V8PlannedCorrespondence>(serde_json::json!({
            "schema_version": elements_schema::V8_PLANNED_CORRESPONDENCE_SCHEMA_VERSION,
            "record_type": "planned_correspondence",
            "planned_correspondence_id": "planned:missing",
            "intent_element_id": "intent:missing",
            "intent_version": {"mode": "current"},
            "applicability": {"project_id": "project:test"},
            "match": {"element_kind": "kind:service", "cardinality": "one"}
        }))
        .unwrap();
        let pinned_mismatch =
            serde_json::from_value::<V8PlannedCorrespondence>(serde_json::json!({
                "schema_version": elements_schema::V8_PLANNED_CORRESPONDENCE_SCHEMA_VERSION,
                "record_type": "planned_correspondence",
                "planned_correspondence_id": "planned:pinned-mismatch",
                "intent_element_id": "intent:first",
                "intent_version": {
                    "mode": "pinned",
                    "revision_id": "revision:missing",
                    "witness": format!("sha256:{}", "f".repeat(64))
                },
                "applicability": {"project_id": "project:test"},
                "match": {"element_kind": "kind:service", "cardinality": "one"}
            }))
            .unwrap();
        let report = store
            .validate_snapshot_with_correspondences(&manifest, &[correspondence, pinned_mismatch])
            .unwrap();
        assert!(report.has_errors());
        assert!(
            report
                .findings
                .iter()
                .any(|finding| finding.code == "correspondence.dangling_intent")
        );
        assert!(
            report
                .findings
                .iter()
                .any(|finding| finding.code == "correspondence.pinned_revision_mismatch")
        );
    }

    #[test]
    fn tombstone_is_indexed_and_removes_effective_value() {
        let root = tempdir().unwrap();
        let store = ChunkedIntentStore::open(root.path()).unwrap();
        let mut tombstone = element("intent:a", "revision:b", WorkingIntentLifecycle::Working);
        tombstone.tombstone = true;
        tombstone.content = Value::Null;
        let source = store
            .publish_source(&draft(vec![tombstone], SnapshotQuotas::default()), None)
            .unwrap();
        let source = store.source(&source.manifest_id).unwrap();
        let entries = store
            .lookup_identity(&source.manifest, &id("intent:a"))
            .unwrap();
        assert!(entries[0].tombstone);
        let page = store
            .compose_page(
                &[source],
                &IntentViewRequest::default(),
                IntentPageRequest::default(),
            )
            .unwrap();
        assert!(page.elements.is_empty());
        assert_eq!(page.total_history, 1);
    }

    #[test]
    fn pages_conserve_order_and_expose_a_virtual_root() {
        let root = tempdir().unwrap();
        let store = ChunkedIntentStore::open(root.path()).unwrap();
        let source = store
            .publish_source(
                &draft(
                    (0..9)
                        .map(|index| {
                            element(
                                &format!("intent:{index}"),
                                &format!("revision:{index}"),
                                WorkingIntentLifecycle::Working,
                            )
                        })
                        .collect(),
                    SnapshotQuotas {
                        max_chunk_items: 2,
                        ..SnapshotQuotas::default()
                    },
                ),
                None,
            )
            .unwrap();
        let source = store.source(&source.manifest_id).unwrap();
        let mut offset = 0;
        let mut ids = Vec::new();
        loop {
            let page = store
                .compose_page(
                    std::slice::from_ref(&source),
                    &IntentViewRequest::default(),
                    IntentPageRequest { offset, limit: 3 },
                )
                .unwrap();
            ids.extend(
                page.elements
                    .iter()
                    .map(|element| element.intent_element_id.clone()),
            );
            assert_eq!(page.total_elements, 9);
            assert_eq!(page.total_roots, 1);
            assert!(!page.roots_truncated);
            assert_eq!(page.roots[0].origin, RootOrigin::Virtual);
            let Some(next) = page.next_offset else {
                break;
            };
            offset = next;
        }
        assert_eq!(ids.len(), 9);
        assert_eq!(
            ids,
            (0..9)
                .map(|index| id(&format!("intent:{index}")))
                .collect::<Vec<_>>()
        );
    }

    #[test]
    fn exact_snapshot_lookup_binds_snapshot_id_and_root_witness() {
        let root = tempdir().unwrap();
        let store = ChunkedIntentStore::open(root.path()).unwrap();
        let first = store
            .publish_source(
                &draft(
                    vec![element(
                        "intent:a",
                        "revision:a",
                        WorkingIntentLifecycle::Working,
                    )],
                    SnapshotQuotas::default(),
                ),
                None,
            )
            .unwrap();
        let mut next_draft = draft(
            vec![element(
                "intent:b",
                "revision:b",
                WorkingIntentLifecycle::Working,
            )],
            SnapshotQuotas::default(),
        );
        next_draft.manifest_id = id("manifest:next");
        next_draft.snapshot_id = id("snapshot:next");
        store
            .publish_source(&next_draft, Some(&first.root_witness))
            .unwrap();

        let source = store
            .source_for_snapshot(&id("snapshot:intent"), &first.root_witness)
            .unwrap();
        assert_eq!(source.manifest.manifest_id, id("manifest:intent"));
        let error = store
            .source_for_snapshot(&id("snapshot:intent"), &witness('f'))
            .unwrap_err();
        assert_eq!(error.kind, ErrorKind::NotFound);
    }

    #[test]
    fn authored_scope_is_applied_before_page_materialization() {
        let root = tempdir().unwrap();
        let store = ChunkedIntentStore::open(root.path()).unwrap();
        let mut value = element("intent:a", "revision:a", WorkingIntentLifecycle::Working);
        value.repo_relative_path = Some(id("src/a.rs"));
        value.scope.path_patterns = vec![id("src/*")];
        let source = store
            .publish_source(&draft(vec![value.clone()], SnapshotQuotas::default()), None)
            .unwrap();
        let source = store.source(&source.manifest_id).unwrap();
        assert_eq!(
            store
                .compose_page(
                    std::slice::from_ref(&source),
                    &IntentViewRequest::default(),
                    IntentPageRequest::default(),
                )
                .unwrap()
                .total_elements,
            1
        );
        value.scope.path_patterns = vec![id("other/*")];
        let first_root = source.manifest.root_witness.clone();
        let mut replacement = draft(vec![value], SnapshotQuotas::default());
        replacement.manifest_id = id("manifest:scoped");
        replacement.snapshot_id = id("snapshot:scoped");
        let scoped = store
            .publish_source(&replacement, Some(&first_root))
            .unwrap()
            .manifest_id;
        let scoped = store.source(&scoped).unwrap();
        assert_eq!(
            store
                .compose_page(
                    std::slice::from_ref(&scoped),
                    &IntentViewRequest::default(),
                    IntentPageRequest::default(),
                )
                .unwrap()
                .total_elements,
            0
        );
    }
}
