//! Indexed intent snapshots layered over the generic chunk store.
//!
//! One intent source is represented by one immutable intent manifest.  The
//! manifest owns the content witness and chunk ordering; this module adds the
//! source metadata and a rebuildable `SQLite` index over the element metadata.
//! Index rows are deliberately small, so composing a page does not deserialize
//! every historical element or retain every chunk in memory.
#![allow(clippy::missing_errors_doc)]

use std::{
    collections::BTreeMap,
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
    V8IntentElement, WorkingIntentLifecycle, compute_content_chunk_witness,
    compute_snapshot_root_witness, validate_v8_intent_element,
};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::{ErrorKind, MachineError, chunked_snapshot_store::ChunkedSnapshotStore};

/// Conventional location of the rebuildable intent index within a chunk store.
pub const DEFAULT_INTENT_INDEX_PATH: &str = "intent/index.sqlite3";
pub const INTENT_INDEX_SCHEMA_VERSION: i64 = 2;
const SOURCE_EXTENSION: &str = "x-elements/intent-source";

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
    pub snapshot_ids: Vec<V6Identity>,
    pub elements: Vec<V8IntentElement>,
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
        let connection = store.open_index()?;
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
        if version.is_some_and(|value| value != INTENT_INDEX_SCHEMA_VERSION) {
            return Err(invalid("intent index schema version is unsupported"));
        }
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
        let references = chunks.iter().map(chunk_reference).collect::<Vec<_>>();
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
                transaction
                    .execute(
                        "INSERT OR IGNORE INTO intent_entries(
                         root_witness, snapshot_id, manifest_id, source_id, stable_id,
                         revision_id, order_key, chunk_ordinal, item_offset, lifecycle,
                         parent_id, explicit_root, tombstone, project_id, repository, path,
                         scope_element_ids, scope_paths, recorded_at, content_witness
                         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10,
                                   ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20)",
                        params![
                            source.root_witness.as_str(),
                            source.snapshot_id.as_str(),
                            source.manifest_id.as_str(),
                            metadata.source_id.as_str(),
                            element.intent_element_id.as_str(),
                            element.revision_id.as_str(),
                            item.order_key,
                            i64::try_from(reference.ordinal).map_err(|_| invalid(
                                "intent chunk ordinal exceeds SQLite range"
                            ))?,
                            i64::try_from(item_offset)
                                .map_err(|_| invalid("intent item offset exceeds SQLite range"))?,
                            lifecycle,
                            element.parent_id.as_ref().map(V6Identity::as_str),
                            element.explicit_root,
                            element.tombstone,
                            element.project_id.as_ref().map(ProjectId::as_str),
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
                    )
                    .map_err(sql_error)?;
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

    pub fn lookup_parent(
        &self,
        source: &SnapshotManifest,
        parent_id: &V6Identity,
    ) -> Result<Vec<IntentIndexEntry>, MachineError> {
        self.query_entries(source, "parent_id = ?2", Some(parent_id.to_string()))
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
        let mut indexed = Vec::with_capacity(sources.len());
        for source in sources {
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
        let mut elements = Vec::with_capacity(selected_page.len());
        let mut assembly = Vec::with_capacity(selected_page.len());
        for value in selected_page {
            elements.push(self.read_entry(&value.source.manifest, &value.entry)?);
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
            let mut digest = Sha256::new();
            digest.update(b"elements.chunked-intent-virtual-root/1\0");
            digest.update(view_witness_seed(sources, request));
            roots.push(elements_core::intent_view::IntentViewRoot {
                root_id: format!("virtual-root:{:x}", digest.finalize()),
                origin: RootOrigin::Virtual,
                element_id: None,
            });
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
            snapshot_ids,
            elements,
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

    #[allow(clippy::map_entry)]
    fn load_entries(
        &self,
        manifest: &SnapshotManifest,
        entries: &[IntentIndexEntry],
    ) -> Result<Vec<V8IntentElement>, MachineError> {
        let mut by_chunk = BTreeMap::<u64, ContentChunk>::new();
        for entry in entries {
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
            .iter()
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
                    tombstone, project_id, repository, path, scope_element_ids, scope_paths,
                    recorded_at, content_witness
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
    tombstone INTEGER NOT NULL, project_id TEXT, repository TEXT, path TEXT, scope_element_ids TEXT NOT NULL,\
    scope_paths TEXT NOT NULL, recorded_at TEXT NOT NULL, content_witness TEXT,\
    UNIQUE(root_witness, order_key)\
);\
CREATE INDEX IF NOT EXISTS intent_entries_identity ON intent_entries(root_witness, stable_id, order_key);\
CREATE INDEX IF NOT EXISTS intent_entries_parent ON intent_entries(root_witness, parent_id, stable_id);\
CREATE INDEX IF NOT EXISTS intent_entries_lifecycle ON intent_entries(root_witness, lifecycle, stable_id);\
CREATE INDEX IF NOT EXISTS intent_entries_scope ON intent_entries(root_witness, project_id, repository, path);\
";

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

fn make_chunks(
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

fn build_chunk(
    manifest_id: &V6Identity,
    ordinal: u64,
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
    Ok(ContentChunk {
        schema_version: elements_schema::CONTENT_CHUNK_SCHEMA_VERSION.into(),
        record_type: elements_schema::CONTENT_CHUNK_RECORD_TYPE.into(),
        chunk_id: V6Identity::new(format!("{}:chunk:{ordinal}", manifest_id.as_str()))
            .map_err(|error| invalid(format!("intent chunk identity: {error}")))?,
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

fn chunk_reference(chunk: &ContentChunk) -> ChunkReference {
    ChunkReference {
        ordinal: chunk
            .chunk_id
            .as_str()
            .rsplit_once(':')
            .map_or(0, |(_, value)| value.parse().unwrap_or(0)),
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

fn intent_order_key(element: &V8IntentElement, value: &Value) -> Result<String, MachineError> {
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
        repository: optional_identity(row.get(13).map_err(sql_error)?)?,
        path: optional_identity(row.get(14).map_err(sql_error)?)?,
        scope_element_ids: decode_identity_list(&row.get::<_, String>(15).map_err(sql_error)?)?,
        scope_paths: decode_identity_list(&row.get::<_, String>(16).map_err(sql_error)?)?,
        recorded_at: row.get(17).map_err(sql_error)?,
        content_witness: row
            .get::<_, Option<String>>(18)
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

fn entry_matches_version(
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

fn scope_matches(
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
        project_id: None,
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
    }) || request_repository.is_some_and(|expected| entry.repository.as_ref() != Some(expected))
    {
        return false;
    }
    let entry_project = entry.project_id.as_ref();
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

fn view_witness_seed(sources: &[IndexedIntentSource], request: &IntentViewRequest) -> Vec<u8> {
    serde_json::to_vec(&(
        sources
            .iter()
            .map(|source| {
                (
                    &source.manifest.snapshot_id,
                    &source.manifest.root_witness,
                    &source.source.source_id,
                )
            })
            .collect::<Vec<_>>(),
        &request.version,
        &request.scope,
        request.include_history,
    ))
    .unwrap_or_default()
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
    use tempfile::tempdir;

    fn id(value: &str) -> V6Identity {
        V6Identity::new(value).unwrap()
    }

    fn witness(byte: char) -> elements_schema::ContentWitness {
        elements_schema::ContentWitness::new(format!("sha256:{}", byte.to_string().repeat(64)))
            .unwrap()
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
