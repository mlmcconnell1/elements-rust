//! Disposable, persistent storage for the derived structural index.
//!
//! This module deliberately stops at storage. It validates canonical inputs,
//! stages a complete candidate snapshot, and publishes that candidate through
//! one `SQLite` transaction. It does not make the cache an authority and it does
//! not route any production query through the database.

use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    fmt, fs,
    io::{self, BufRead, BufReader, Read},
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
    time::Duration,
};

use elements_core::{ArchitectureModel, OrphanMode, Overlay, jsonl, registry::Registry};
use elements_schema::{
    ChunkItem, ChunkReference, ContentChunk, ContentWitness, ProjectId, ProjectMetadata, Record,
    RecordType, SnapshotAuthority, SnapshotCompatibility, SnapshotCounts, SnapshotDatasetKind,
    SnapshotManifest, SnapshotParent, SnapshotProvenance, SnapshotQuotas,
    V6_SEMANTIC_GRAPH_SCHEMA_VERSION, V6Identity, V6Record, canonical_chunk_bytes,
    compute_content_chunk_witness, compute_snapshot_root_witness, decode_v6_record,
    validate_v6_records,
};
use rusqlite::{
    Connection, OptionalExtension, Transaction, TransactionBehavior, functions::FunctionFlags,
    params,
};
use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::{
    ErrorKind, MachineError,
    chunked_snapshot_store::{ChunkedSnapshotStore, PublishedSnapshot},
};

/// The cache artifact location relative to a project root.
pub const DEFAULT_CACHE_PATH: &str = ".elements/elements.structural.sqlite3";
/// Version of the disposable `SQLite` schema.
pub const CACHE_SCHEMA_VERSION: i64 = 5;
/// Application ID written into every cache database (`ELRS`).
pub const CACHE_APPLICATION_ID: i64 = 0x454C_5253;
/// Minimum `SQLite` release required by the cache contract.
pub const MINIMUM_SQLITE_VERSION: (u32, u32, u32) = (3, 51, 3);
/// Maximum rows returned by one indexed page.
pub const MAX_QUERY_PAGE_ROWS: u64 = 256;
const CACHE_SCHEMA_NAME: &str = "elements.structural_cache/5.0";
const SCAFFOLD_CONTENT_WITNESS_DOMAIN: &[u8] = b"elements.structural-cache/scaffold/1\0";
const BUSY_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_EXTRACTION_FACTS_BYTES: usize = 8 * 1024 * 1024;
/// Maximum number of delta snapshots retained in one visible lineage.
pub const MAX_SNAPSHOT_LINEAGE_DEPTH: u64 = 32;
static STAGING_SEQUENCE: AtomicU64 = AtomicU64::new(0);
const GLOBAL_PROJECTION_KINDS: [&str; 6] = [
    "summary",
    "cycles",
    "cycles_cli",
    "layers",
    "layers_cli",
    "impact",
];

/// Stable error categories for cache callers.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CacheErrorKind {
    InvalidInput,
    Incompatible,
    Corrupt,
    Unavailable,
    Sqlite,
    Io,
}

/// Typed failures from cache open, validation, staging, and publication.
#[derive(Debug)]
pub enum CacheError {
    InvalidInput(String),
    Incompatible(String),
    Corrupt(String),
    Unavailable(String),
    Sqlite(rusqlite::Error),
    Io(io::Error),
}

impl CacheError {
    /// Returns the stable category without requiring callers to parse prose.
    #[must_use]
    pub const fn kind(&self) -> CacheErrorKind {
        match self {
            Self::InvalidInput(_) => CacheErrorKind::InvalidInput,
            Self::Incompatible(_) => CacheErrorKind::Incompatible,
            Self::Corrupt(_) => CacheErrorKind::Corrupt,
            Self::Unavailable(_) => CacheErrorKind::Unavailable,
            Self::Sqlite(_) => CacheErrorKind::Sqlite,
            Self::Io(_) => CacheErrorKind::Io,
        }
    }
}

impl fmt::Display for CacheError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidInput(message) => write!(formatter, "cache invalid input: {message}"),
            Self::Incompatible(message) => write!(formatter, "cache incompatible: {message}"),
            Self::Corrupt(message) => write!(formatter, "cache corrupt: {message}"),
            Self::Unavailable(message) => write!(formatter, "cache unavailable: {message}"),
            Self::Sqlite(error) => write!(formatter, "cache sqlite error: {error}"),
            Self::Io(error) => write!(formatter, "cache I/O error: {error}"),
        }
    }
}

impl std::error::Error for CacheError {}

impl From<rusqlite::Error> for CacheError {
    fn from(error: rusqlite::Error) -> Self {
        Self::Sqlite(error)
    }
}

impl From<io::Error> for CacheError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

/// One source file and the complete key needed for conservative extraction reuse.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SourceInput {
    pub relative_path: String,
    pub identity_id: Option<String>,
    pub language: String,
    pub content_witness: String,
    pub context_witness: String,
    pub extractor_version: String,
    pub config_witness: String,
    pub package_boundary_witness: String,
    /// Canonical JSON facts, retained as opaque typed extraction output.
    pub facts_json: Vec<u8>,
}

/// The complete identity of one reusable extraction result.
///
/// The key deliberately includes both per-file inputs and the global inputs
/// that can change extractor semantics. The aggregate source witness is not
/// included: changing a different file must not evict an otherwise reusable
/// file result.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ExtractionKey {
    pub project_id: String,
    pub registry_content_witness: String,
    pub extractor_registry_witness: String,
    pub extractor_config_witness: String,
    pub scaffold_schema_version: String,
    pub observation_schema_version: String,
    pub relative_path: String,
    pub identity_id: Option<String>,
    pub language: String,
    pub content_witness: String,
    /// Build/test and other dependency context used by the extractor.
    pub context_witness: String,
    pub extractor_version: String,
    pub config_witness: String,
    /// Manifest/package boundary and dependency-localization witness.
    pub package_boundary_witness: String,
}

impl ExtractionKey {
    /// Construct an extraction key from a complete snapshot input.
    ///
    /// This validates and normalizes only key material; extraction facts are
    /// intentionally not required so callers can construct a lookup before
    /// running an extractor.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` when key material is empty, malformed, or uses a
    /// non-relative path.
    pub fn from_snapshot_input(
        input: &SnapshotInput,
        source: &SourceInput,
    ) -> Result<Self, CacheError> {
        let relative_path = normalize_relative_path(&source.relative_path)?;
        validate_key_witnesses(input, source)?;
        if input.project_id.trim().is_empty() {
            return Err(invalid("project_id must not be empty"));
        }
        if input.scaffold_schema_version.trim().is_empty()
            || input.observation_schema_version.trim().is_empty()
        {
            return Err(invalid("authority schema versions must not be empty"));
        }
        if source.language.trim().is_empty() {
            return Err(invalid("source language must not be empty"));
        }
        if source.extractor_version.trim().is_empty() {
            return Err(invalid("source extractor_version must not be empty"));
        }
        if source.identity_id.as_deref().is_some_and(str::is_empty) {
            return Err(invalid("source identity_id must not be empty when present"));
        }
        Ok(Self {
            project_id: input.project_id.clone(),
            registry_content_witness: input.registry_content_witness.clone(),
            extractor_registry_witness: input.extractor_registry_witness.clone(),
            extractor_config_witness: input.extractor_config_witness.clone(),
            scaffold_schema_version: input.scaffold_schema_version.clone(),
            observation_schema_version: input.observation_schema_version.clone(),
            relative_path,
            identity_id: source.identity_id.clone(),
            language: source.language.clone(),
            content_witness: source.content_witness.clone(),
            context_witness: source.context_witness.clone(),
            extractor_version: source.extractor_version.clone(),
            config_witness: source.config_witness.clone(),
            package_boundary_witness: source.package_boundary_witness.clone(),
        })
    }

    /// Return the domain-separated stable digest used by `extraction_cache`.
    #[must_use]
    pub fn digest(&self) -> String {
        let identity = self.identity_id.as_deref().unwrap_or("<none>");
        digest(
            b"elements.structural-cache/extraction-key/2\0",
            &[
                self.project_id.as_bytes(),
                self.registry_content_witness.as_bytes(),
                self.extractor_registry_witness.as_bytes(),
                self.extractor_config_witness.as_bytes(),
                self.scaffold_schema_version.as_bytes(),
                self.observation_schema_version.as_bytes(),
                self.relative_path.as_bytes(),
                identity.as_bytes(),
                self.language.as_bytes(),
                self.content_witness.as_bytes(),
                self.context_witness.as_bytes(),
                self.extractor_version.as_bytes(),
                self.config_witness.as_bytes(),
                self.package_boundary_witness.as_bytes(),
            ],
        )
    }

    /// Classify a changed key for conservative invalidation planning.
    #[must_use]
    pub fn invalidation_against(&self, previous: &Self) -> ExtractionInvalidation {
        if self.project_id != previous.project_id
            || self.registry_content_witness != previous.registry_content_witness
            || self.extractor_registry_witness != previous.extractor_registry_witness
            || self.extractor_config_witness != previous.extractor_config_witness
            || self.scaffold_schema_version != previous.scaffold_schema_version
            || self.observation_schema_version != previous.observation_schema_version
        {
            return ExtractionInvalidation {
                scope: InvalidationScope::Snapshot,
                reason: InvalidationReason::GlobalInputChanged,
            };
        }
        if self.context_witness != previous.context_witness
            || self.package_boundary_witness != previous.package_boundary_witness
        {
            return ExtractionInvalidation {
                scope: InvalidationScope::Package,
                reason: InvalidationReason::DependencyContextChanged,
            };
        }
        if self.relative_path != previous.relative_path {
            return ExtractionInvalidation {
                scope: InvalidationScope::File,
                reason: InvalidationReason::PathChanged,
            };
        }
        if self.identity_id != previous.identity_id {
            return ExtractionInvalidation {
                scope: InvalidationScope::File,
                reason: InvalidationReason::IdentityChanged,
            };
        }
        if self.language != previous.language {
            return ExtractionInvalidation {
                scope: InvalidationScope::File,
                reason: InvalidationReason::LanguageChanged,
            };
        }
        if self.content_witness != previous.content_witness {
            return ExtractionInvalidation {
                scope: InvalidationScope::File,
                reason: InvalidationReason::ContentChanged,
            };
        }
        if self.extractor_version != previous.extractor_version {
            return ExtractionInvalidation {
                scope: InvalidationScope::File,
                reason: InvalidationReason::ExtractorVersionChanged,
            };
        }
        if self.config_witness != previous.config_witness {
            return ExtractionInvalidation {
                scope: InvalidationScope::File,
                reason: InvalidationReason::FileConfigurationChanged,
            };
        }
        ExtractionInvalidation {
            scope: InvalidationScope::None,
            reason: InvalidationReason::Unchanged,
        }
    }
}

/// Scope to invalidate when an extraction key changes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InvalidationScope {
    None,
    File,
    Package,
    Snapshot,
}

/// Stable reason for an extraction invalidation decision.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InvalidationReason {
    Unchanged,
    GlobalInputChanged,
    DependencyContextChanged,
    PathChanged,
    IdentityChanged,
    LanguageChanged,
    ContentChanged,
    ExtractorVersionChanged,
    FileConfigurationChanged,
}

/// The result of comparing a candidate extraction key to a prior key.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ExtractionInvalidation {
    pub scope: InvalidationScope,
    pub reason: InvalidationReason,
}

/// A validated, reusable extraction result returned by the cache.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CachedExtraction {
    pub extraction_key: String,
    pub key: ExtractionKey,
    pub facts_json: Vec<u8>,
    pub facts_content_witness: String,
}

/// A complete snapshot-scoped projection produced during refresh.
///
/// Keeping global answers as witness-bound JSON lets cache-first readers avoid
/// reconstructing an `ArchitectureModel` from all indexed rows.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct IndexedGlobalProjection {
    pub kind: String,
    pub content_witness: String,
    pub json: Vec<u8>,
}

/// Validated canonical inputs used to build one deterministic snapshot.
#[derive(Clone, Debug, PartialEq)]
pub struct SnapshotInput {
    pub project_id: String,
    pub source_content_witness: String,
    pub registry_content_witness: String,
    pub scaffold_content_witness: String,
    /// Cheap authority fingerprint used for read-time cache selection. The
    /// content witness remains the canonical snapshot identity; this marker
    /// prevents every query from rereading the complete scaffold.
    pub scaffold_file_signature: String,
    pub observation_content_witness: String,
    pub extractor_registry_witness: String,
    pub extractor_config_witness: String,
    pub scaffold_schema_version: String,
    pub observation_schema_version: String,
    pub source_inputs: Vec<SourceInput>,
    pub scaffold_records: Vec<Record>,
}

/// Canonical authority paths used by [`SnapshotInput::from_canonical_paths`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CanonicalPaths {
    pub project: PathBuf,
    pub registry: PathBuf,
    pub scaffold: PathBuf,
    pub observations: PathBuf,
}

impl SnapshotInput {
    /// Load and validate the canonical project, registry, scaffold, and observation streams.
    ///
    /// Source walking and extraction remain caller-owned. The supplied source
    /// rows therefore carry the already computed source witnesses.
    ///
    /// # Errors
    ///
    /// Returns [`CacheError::Io`] for unreadable authority files and
    /// [`CacheError::InvalidInput`] for malformed canonical records.
    pub fn from_canonical_paths(
        paths: &CanonicalPaths,
        source_content_witness: impl Into<String>,
        source_inputs: Vec<SourceInput>,
        extractor_registry_witness: impl Into<String>,
        extractor_config_witness: impl Into<String>,
    ) -> Result<Self, CacheError> {
        let project_bytes = fs::read(&paths.project)?;
        let project: ProjectMetadata = serde_json::from_slice(&project_bytes)
            .map_err(|error| invalid(format!("project metadata: {error}")))?;

        let registry_bytes = fs::read(&paths.registry)?;
        Registry::load(registry_bytes.as_slice())
            .map_err(|error| invalid(format!("identity registry: {error}")))?;

        let scaffold_bytes = fs::read(&paths.scaffold)?;
        let scaffold_report = jsonl::read_file(&paths.scaffold)?;
        if let Some(diagnostic) = scaffold_report.diagnostics.first() {
            return Err(invalid(format!("scaffold: {diagnostic}")));
        }

        let observation_bytes = fs::read(&paths.observations)?;
        validate_observation_jsonl(&observation_bytes)?;

        Ok(Self {
            project_id: project.project_id().as_str().into(),
            source_content_witness: source_content_witness.into(),
            registry_content_witness: digest(
                b"elements.structural-cache/registry/1\0",
                &[&registry_bytes],
            ),
            scaffold_content_witness: digest(SCAFFOLD_CONTENT_WITNESS_DOMAIN, &[&scaffold_bytes]),
            scaffold_file_signature: file_signature(&paths.scaffold)?,
            observation_content_witness: digest(
                b"elements.structural-cache/observations/1\0",
                &[&observation_bytes],
            ),
            extractor_registry_witness: extractor_registry_witness.into(),
            extractor_config_witness: extractor_config_witness.into(),
            scaffold_schema_version: "elements.scaffold/8.0".into(),
            observation_schema_version: V6_SEMANTIC_GRAPH_SCHEMA_VERSION.into(),
            source_inputs,
            scaffold_records: scaffold_report.records,
        })
    }
}

/// The selected immutable snapshot manifest.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SnapshotSummary {
    pub snapshot_id: String,
    pub project_id: String,
    pub source_content_witness: String,
    pub registry_content_witness: String,
    pub scaffold_content_witness: String,
    pub scaffold_file_signature: String,
    pub observation_content_witness: String,
    pub extractor_config_witness: String,
    pub content_witness: String,
    pub element_count: u64,
    pub relationship_count: u64,
    pub source_input_count: u64,
}

/// One normalized structural row supplied to bounded snapshot publication.
/// The callback-based publisher retains only the current chunk of these rows.
#[derive(Clone, Debug)]
pub struct StructuralSnapshotItem {
    pub item: ChunkItem,
    pub relationship_count: u64,
    pub root_count: u64,
    pub revision_count: u64,
}

/// Result of a successful candidate publication.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RefreshResult {
    pub snapshot: SnapshotSummary,
    pub checkpointed: bool,
    /// Deterministic work accounting for refresh scalability assertions.
    pub work: RefreshWork,
}

/// Rows and source files materially processed by one refresh.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RefreshWork {
    pub extracted_files: u64,
    pub staged_source_rows: u64,
    pub staged_element_rows: u64,
    pub staged_relationship_rows: u64,
    pub staged_locator_rows: u64,
    pub staged_path_rows: u64,
    pub staged_adjacency_rows: u64,
    /// Logical rows removed from the selected projection by this delta's
    /// tombstones. Older immutable snapshot rows remain retained for rollback.
    pub deleted_snapshot_rows: u64,
    pub invalidation_scope: InvalidationScope,
    pub global_relationship_resolution: bool,
    /// True when this refresh flattened the selected lineage at its bound.
    pub compacted_lineage: bool,
}

impl Default for RefreshWork {
    fn default() -> Self {
        Self {
            extracted_files: 0,
            staged_source_rows: 0,
            staged_element_rows: 0,
            staged_relationship_rows: 0,
            staged_locator_rows: 0,
            staged_path_rows: 0,
            staged_adjacency_rows: 0,
            deleted_snapshot_rows: 0,
            invalidation_scope: InvalidationScope::None,
            global_relationship_resolution: false,
            compacted_lineage: false,
        }
    }
}

/// Publish the canonical scaffold and semantic observations as one selected
/// structural snapshot.
///
/// The `SQLite` cache and chunk store intentionally have separate storage
/// roles. `SQLite` serves indexed queries, while this publication retains the
/// exact two canonical streams in immutable, content-addressed chunks. The
/// stream marker and export ordinal make it possible for a later exporter to
/// reconstruct either JSONL stream without conflating the authorities.
///
/// # Errors
/// Returns a machine error when records cannot be serialized or the chunk
/// store rejects the candidate or its compare-and-swap predecessor.
///
/// # Panics
/// Panics only if a built-in producer identity or package version is invalid;
/// both are compile-time-controlled values.
pub fn publish_structural_snapshot(
    store: &ChunkedSnapshotStore,
    snapshot: &SnapshotSummary,
    scaffold_records: &[Record],
    semantic_records: &[V6Record],
) -> Result<PublishedSnapshot, MachineError> {
    let entries = structural_chunk_entries(scaffold_records, semantic_records)?;
    let chunks = structural_chunks(entries)?;
    let current = store.selected_manifest(SnapshotDatasetKind::Structure)?;
    let expected_root = current.as_ref().map(|manifest| &manifest.root_witness);
    if let Some(current) = current.as_ref()
        && current.snapshot_id.as_str() == snapshot.snapshot_id
    {
        let complete = current
            .chunks
            .iter()
            .all(|reference| store.read_snapshot_chunk(current, reference).is_ok());
        if complete {
            return Ok(PublishedSnapshot {
                dataset: SnapshotDatasetKind::Structure,
                manifest_id: current.manifest_id.clone(),
                root_witness: current.root_witness.clone(),
            });
        }
        return store.publish_snapshot_with_chunks(current, &chunks, expected_root);
    }
    let snapshot_id = V6Identity::new(snapshot.snapshot_id.clone())
        .map_err(|error| snapshot_invalid(format!("snapshot identity: {error}")))?;
    let project_id = ProjectId::new(snapshot.project_id.clone())
        .map_err(|error| snapshot_invalid(format!("project identity: {error}")))?;
    let parent_snapshot = current.as_ref().map(|manifest| SnapshotParent {
        snapshot_id: manifest.snapshot_id.clone(),
        root_witness: manifest.root_witness.clone(),
    });
    let mut manifest = SnapshotManifest {
        schema_version: elements_schema::SNAPSHOT_MANIFEST_SCHEMA_VERSION.into(),
        record_type: elements_schema::SNAPSHOT_MANIFEST_RECORD_TYPE.into(),
        manifest_id: V6Identity::new(format!("manifest:structure:{}", snapshot.snapshot_id))
            .map_err(|error| snapshot_invalid(format!("manifest identity: {error}")))?,
        snapshot_id,
        project_id,
        dataset: SnapshotDatasetKind::Structure,
        authority: SnapshotAuthority::ObservedStructure,
        parent_snapshot,
        root_witness: snapshot_witness('0'),
        counts: structural_counts(&chunks),
        chunks: chunks
            .iter()
            .enumerate()
            .map(|(ordinal, chunk)| chunk_reference(ordinal as u64, chunk))
            .collect(),
        provenance: SnapshotProvenance {
            producer_id: V6Identity::new("elements.structural-index")
                .expect("built-in producer identity is valid"),
            producer_version: V6Identity::new(format!(
                "elements-app/{}",
                env!("CARGO_PKG_VERSION")
            ))
            .expect("package version is a valid identity"),
            created_at: V6Identity::new("content-addressed")
                .expect("built-in timestamp identity is valid"),
            input_witnesses: [
                ("observation", snapshot.observation_content_witness.clone()),
                ("registry", snapshot.registry_content_witness.clone()),
                ("scaffold", snapshot.scaffold_content_witness.clone()),
                ("source", snapshot.source_content_witness.clone()),
            ]
            .into_iter()
            .map(|(name, value)| {
                ContentWitness::new(value)
                    .map(|witness| (name.to_owned(), witness))
                    .map_err(|error| snapshot_invalid(format!("{name} witness: {error}")))
            })
            .collect::<Result<_, _>>()?,
        },
        compatibility: SnapshotCompatibility {
            reader_schema_version: elements_schema::SNAPSHOT_MANIFEST_SCHEMA_VERSION.into(),
            export_formats: vec![
                "elements.graph-jsonl/2".into(),
                "elements.scaffold-jsonl/1".into(),
            ],
            features: vec![
                "cross-chunk-relationships".into(),
                "structural-index".into(),
            ],
        },
        quotas: SnapshotQuotas::default(),
        extensions: BTreeMap::new(),
    };
    manifest.root_witness = compute_snapshot_root_witness(&manifest)
        .map_err(|error| snapshot_internal(format!("compute structural snapshot root: {error}")))?;
    store.publish_snapshot_with_chunks(&manifest, &chunks, expected_root)
}

/// Publish normalized structural rows without retaining the complete row or
/// content-chunk vectors. Rows must be strictly ordered by `item.order_key`.
///
/// # Errors
///
/// Returns a typed error when a row is invalid, exceeds the structural chunk
/// quota, or cannot be persisted atomically.
///
/// # Panics
///
/// Panics only if a built-in producer identity is invalid, which indicates a
/// programming error in this crate.
#[allow(clippy::too_many_lines)]
pub fn publish_structural_snapshot_stream(
    store: &ChunkedSnapshotStore,
    snapshot: &SnapshotSummary,
    mut next: impl FnMut() -> Result<Option<StructuralSnapshotItem>, MachineError>,
) -> Result<PublishedSnapshot, MachineError> {
    let current = store.selected_manifest(SnapshotDatasetKind::Structure)?;
    let expected_root = current.as_ref().map(|manifest| &manifest.root_witness);
    if let Some(current) = current.as_ref()
        && current.snapshot_id.as_str() == snapshot.snapshot_id
        && current
            .chunks
            .iter()
            .all(|reference| store.read_snapshot_chunk(current, reference).is_ok())
    {
        return Ok(PublishedSnapshot {
            dataset: SnapshotDatasetKind::Structure,
            manifest_id: current.manifest_id.clone(),
            root_witness: current.root_witness.clone(),
        });
    }
    let mut entries = Vec::new();
    let mut references = Vec::new();
    let mut counts = SnapshotCounts::default();
    let mut previous_order_key = None::<String>;
    let quotas = SnapshotQuotas::default();
    let mut current_byte_count = 2_usize;
    while let Some(row) = next()? {
        if previous_order_key
            .as_ref()
            .is_some_and(|previous| previous >= &row.item.order_key)
        {
            return Err(snapshot_invalid(
                "streamed structural rows must be strictly ordered by order_key",
            ));
        }
        previous_order_key = Some(row.item.order_key.clone());
        let item_bytes = canonical_chunk_bytes(std::slice::from_ref(&row.item))
            .map_err(|error| snapshot_internal(format!("encode structural item: {error}")))?;
        let candidate_byte_count = current_byte_count
            .saturating_add(usize::from(!entries.is_empty()))
            .saturating_add(item_bytes.len().saturating_sub(2));
        let exceeds = entries.len() as u64 + 1 > quotas.max_chunk_items
            || candidate_byte_count as u64 > quotas.max_chunk_bytes;
        if exceeds && !entries.is_empty() {
            let chunk = structural_chunk(&entries)?;
            store.put_chunk(&chunk)?;
            let ordinal = references.len() as u64;
            references.push(chunk_reference(ordinal, &chunk));
            counts.item_count += chunk.item_count;
            counts.relationship_count += chunk.relationship_count;
            counts.root_count += chunk.root_count;
            counts.revision_count += chunk.revision_count;
            counts.byte_count += chunk.byte_count;
            entries.clear();
            current_byte_count = 2;
        }
        if item_bytes.len() as u64 > quotas.max_chunk_bytes {
            return Err(snapshot_invalid(
                "one structural record exceeds the chunk byte quota",
            ));
        }
        entries.push(StructuralChunkEntry {
            item: row.item,
            relationship_count: row.relationship_count,
            root_count: row.root_count,
            revision_count: row.revision_count,
        });
        current_byte_count = current_byte_count
            .saturating_add(usize::from(entries.len() > 1))
            .saturating_add(item_bytes.len().saturating_sub(2));
    }
    if !entries.is_empty() {
        let chunk = structural_chunk(&entries)?;
        store.put_chunk(&chunk)?;
        let ordinal = references.len() as u64;
        references.push(chunk_reference(ordinal, &chunk));
        counts.item_count += chunk.item_count;
        counts.relationship_count += chunk.relationship_count;
        counts.root_count += chunk.root_count;
        counts.revision_count += chunk.revision_count;
        counts.byte_count += chunk.byte_count;
    }
    if references.is_empty() {
        return Err(snapshot_invalid("structural snapshot contains no records"));
    }
    counts.chunk_count = references.len() as u64;
    let snapshot_id = V6Identity::new(snapshot.snapshot_id.clone())
        .map_err(|error| snapshot_invalid(format!("snapshot identity: {error}")))?;
    let project_id = ProjectId::new(snapshot.project_id.clone())
        .map_err(|error| snapshot_invalid(format!("project identity: {error}")))?;
    let parent_snapshot = current.as_ref().map(|manifest| SnapshotParent {
        snapshot_id: manifest.snapshot_id.clone(),
        root_witness: manifest.root_witness.clone(),
    });
    let empty = snapshot_witness('0');
    let mut manifest = SnapshotManifest {
        schema_version: elements_schema::SNAPSHOT_MANIFEST_SCHEMA_VERSION.into(),
        record_type: elements_schema::SNAPSHOT_MANIFEST_RECORD_TYPE.into(),
        manifest_id: V6Identity::new(format!("manifest:structure:{}", snapshot.snapshot_id))
            .map_err(|error| snapshot_invalid(format!("manifest identity: {error}")))?,
        snapshot_id,
        project_id,
        dataset: SnapshotDatasetKind::Structure,
        authority: SnapshotAuthority::ObservedStructure,
        parent_snapshot,
        root_witness: empty,
        counts,
        chunks: references,
        provenance: SnapshotProvenance {
            producer_id: V6Identity::new("elements.structural-index")
                .expect("built-in producer identity is valid"),
            producer_version: V6Identity::new(format!(
                "elements-app/{}",
                env!("CARGO_PKG_VERSION")
            ))
            .expect("package version is a valid identity"),
            created_at: V6Identity::new("content-addressed")
                .expect("built-in timestamp identity is valid"),
            input_witnesses: [
                ("observation", snapshot.observation_content_witness.clone()),
                ("registry", snapshot.registry_content_witness.clone()),
                ("scaffold", snapshot.scaffold_content_witness.clone()),
                ("source", snapshot.source_content_witness.clone()),
            ]
            .into_iter()
            .map(|(name, value)| {
                ContentWitness::new(value)
                    .map(|witness| (name.to_owned(), witness))
                    .map_err(|error| snapshot_invalid(format!("{name} witness: {error}")))
            })
            .collect::<Result<_, _>>()?,
        },
        compatibility: SnapshotCompatibility {
            reader_schema_version: elements_schema::SNAPSHOT_MANIFEST_SCHEMA_VERSION.into(),
            export_formats: vec![
                "elements.graph-jsonl/2".into(),
                "elements.scaffold-jsonl/1".into(),
            ],
            features: vec![
                "cross-chunk-relationships".into(),
                "structural-index".into(),
            ],
        },
        quotas,
        extensions: BTreeMap::new(),
    };
    manifest.root_witness = compute_snapshot_root_witness(&manifest)
        .map_err(|error| snapshot_internal(format!("compute structural snapshot root: {error}")))?;
    store.publish_snapshot(&manifest, expected_root)
}

#[derive(Clone, Debug)]
struct StructuralChunkEntry {
    item: ChunkItem,
    relationship_count: u64,
    root_count: u64,
    revision_count: u64,
}

fn structural_chunk_entries(
    scaffold_records: &[Record],
    semantic_records: &[V6Record],
) -> Result<Vec<StructuralChunkEntry>, MachineError> {
    let primary_children = scaffold_records
        .iter()
        .filter_map(|record| match record {
            Record::Containment(value) if value.is_primary => Some(value.child.clone()),
            _ => None,
        })
        .collect::<BTreeSet<_>>();
    let mut entries = Vec::with_capacity(scaffold_records.len() + semantic_records.len());
    let mut keys = BTreeSet::new();
    for (ordinal, record) in scaffold_records.iter().enumerate() {
        let value = serde_json::to_value(record)
            .map_err(|error| snapshot_internal(format!("serialize scaffold record: {error}")))?;
        let record_id = value
            .get("id")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("unknown");
        let order_key = format!("scaffold:{record_id}");
        if !keys.insert(order_key.clone()) {
            return Err(snapshot_invalid(format!(
                "duplicate scaffold order key {order_key:?}"
            )));
        }
        let is_root = matches!(record, Record::Element(value) if !primary_children.contains(&value.common.id));
        entries.push(StructuralChunkEntry {
            item: ChunkItem {
                order_key,
                value: serde_json::json!({
                    "export_ordinal": ordinal,
                    "record": value,
                    "stream": "scaffold"
                }),
            },
            relationship_count: u64::from(matches!(
                record,
                Record::Containment(_) | Record::Dependency(_)
            )),
            root_count: u64::from(is_root),
            revision_count: 0,
        });
    }
    for (ordinal, record) in semantic_records.iter().enumerate() {
        let revision = record.revision_id().unwrap_or("");
        let order_key = format!("semantic:{}:{revision}", record.record_id());
        if !keys.insert(order_key.clone()) {
            return Err(snapshot_invalid(format!(
                "duplicate semantic order key {order_key:?}"
            )));
        }
        let value = serde_json::to_value(record)
            .map_err(|error| snapshot_internal(format!("serialize semantic record: {error}")))?;
        entries.push(StructuralChunkEntry {
            item: ChunkItem {
                order_key,
                value: serde_json::json!({
                    "export_ordinal": ordinal,
                    "record": value,
                    "stream": "semantic"
                }),
            },
            relationship_count: u64::from(matches!(record, V6Record::ObservedRelationship(_))),
            root_count: 0,
            revision_count: 1,
        });
    }
    entries.sort_by(|left, right| left.item.order_key.cmp(&right.item.order_key));
    Ok(entries)
}

fn structural_chunks(
    entries: Vec<StructuralChunkEntry>,
) -> Result<Vec<ContentChunk>, MachineError> {
    let quotas = SnapshotQuotas::default();
    let mut chunks = Vec::new();
    let mut current = Vec::new();
    let mut current_byte_count = 2_usize;
    for entry in entries {
        let item_bytes = canonical_chunk_bytes(std::slice::from_ref(&entry.item))
            .map_err(|error| snapshot_internal(format!("encode structural item: {error}")))?;
        let candidate_byte_count = current_byte_count
            .saturating_add(usize::from(!current.is_empty()))
            .saturating_add(item_bytes.len().saturating_sub(2));
        let exceeds = current.len() as u64 + 1 > quotas.max_chunk_items
            || candidate_byte_count as u64 > quotas.max_chunk_bytes;
        if exceeds && !current.is_empty() {
            chunks.push(structural_chunk(&current)?);
            current.clear();
            current_byte_count = 2;
            if item_bytes.len() as u64 > quotas.max_chunk_bytes {
                return Err(snapshot_invalid(
                    "one structural record exceeds the chunk byte quota",
                ));
            }
        } else if exceeds {
            return Err(snapshot_invalid(
                "one structural record exceeds the chunk quota",
            ));
        }
        current_byte_count = current_byte_count
            .saturating_add(usize::from(!current.is_empty()))
            .saturating_add(item_bytes.len().saturating_sub(2));
        current.push(entry);
    }
    if !current.is_empty() {
        chunks.push(structural_chunk(&current)?);
    }
    Ok(chunks)
}

fn structural_chunk(entries: &[StructuralChunkEntry]) -> Result<ContentChunk, MachineError> {
    let items = entries
        .iter()
        .map(|entry| entry.item.clone())
        .collect::<Vec<_>>();
    let bytes = canonical_chunk_bytes(&items)
        .map_err(|error| snapshot_internal(format!("encode structural chunk: {error}")))?;
    let content_witness = compute_content_chunk_witness(&items)
        .map_err(|error| snapshot_internal(format!("compute structural chunk witness: {error}")))?;
    let chunk_id = V6Identity::new(format!(
        "chunk:structure:{}",
        content_witness.as_str().trim_start_matches("sha256:")
    ))
    .map_err(|error| snapshot_internal(format!("chunk identity: {error}")))?;
    Ok(ContentChunk {
        schema_version: elements_schema::CONTENT_CHUNK_SCHEMA_VERSION.into(),
        record_type: elements_schema::CONTENT_CHUNK_RECORD_TYPE.into(),
        chunk_id,
        dataset: SnapshotDatasetKind::Structure,
        encoding: elements_schema::CANONICAL_CHUNK_ENCODING.into(),
        item_count: items.len() as u64,
        relationship_count: entries.iter().map(|entry| entry.relationship_count).sum(),
        root_count: entries.iter().map(|entry| entry.root_count).sum(),
        revision_count: entries.iter().map(|entry| entry.revision_count).sum(),
        byte_count: bytes.len() as u64,
        first_order_key: items
            .first()
            .expect("structural chunks are non-empty")
            .order_key
            .clone(),
        last_order_key: items
            .last()
            .expect("structural chunks are non-empty")
            .order_key
            .clone(),
        content_witness,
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

fn structural_counts(chunks: &[ContentChunk]) -> SnapshotCounts {
    let mut counts = SnapshotCounts {
        chunk_count: chunks.len() as u64,
        ..SnapshotCounts::default()
    };
    for chunk in chunks {
        counts.item_count += chunk.item_count;
        counts.relationship_count += chunk.relationship_count;
        counts.root_count += chunk.root_count;
        counts.revision_count += chunk.revision_count;
        counts.byte_count += chunk.byte_count;
    }
    counts
}

fn snapshot_witness(fill: char) -> ContentWitness {
    ContentWitness::new(format!("sha256:{}", fill.to_string().repeat(64)))
        .expect("placeholder witness is valid")
}

fn snapshot_invalid(message: impl Into<String>) -> MachineError {
    MachineError::new(ErrorKind::InvalidInput, message, false)
}

fn snapshot_internal(message: impl Into<String>) -> MachineError {
    MachineError::new(ErrorKind::Internal, message, true)
}

/// A bounded result page returned by a structural-index query.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct IndexPage<T> {
    pub items: Vec<T>,
    pub total_matches: u64,
    pub next_offset: Option<u64>,
}

/// Direction of an indexed relationship frontier.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AdjacencyDirection {
    Forward,
    Reverse,
}

impl AdjacencyDirection {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Forward => "forward",
            Self::Reverse => "reverse",
        }
    }
}

/// One resolved relationship in the persistent adjacency index.
///
/// The row contains only endpoint identity and relationship metadata. Callers
/// can fetch the original typed record separately when presentation requires
/// confidence, provenance, or extension fields.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct IndexedAdjacency {
    pub source_id: String,
    pub target_id: String,
    pub relationship_id: String,
    pub relationship_type: String,
    pub ordinal: u64,
}

/// Counts that can be answered directly from the selected structural snapshot.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct IndexSummaryCounts {
    pub total_nodes: u64,
    pub total_relationships: u64,
    pub node_kinds: BTreeMap<String, u64>,
    pub languages: BTreeMap<String, u64>,
}

/// An opened, configured cache connection.
pub struct StructuralCache {
    path: PathBuf,
    connection: Connection,
}

impl fmt::Debug for StructuralCache {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("StructuralCache")
            .field("path", &self.path)
            .finish_non_exhaustive()
    }
}

impl StructuralCache {
    /// Open or create a cache and verify its schema, metadata, and `SQLite` settings.
    ///
    /// # Errors
    ///
    /// Returns a typed incompatibility or corruption error when an existing
    /// cache cannot be trusted, and an unavailable error when `SQLite` cannot
    /// provide the required local storage settings.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, CacheError> {
        let path = path.as_ref().to_path_buf();
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let was_existing = path.metadata().is_ok_and(|metadata| metadata.len() > 0);
        if was_existing {
            let mut file = fs::File::open(&path)?;
            let mut header = [0_u8; 16];
            file.read_exact(&mut header).map_err(|error| {
                CacheError::Corrupt(format!("read SQLite database header: {error}"))
            })?;
            if header != *b"SQLite format 3\0" {
                return Err(CacheError::Corrupt(
                    "SQLite database header is invalid".into(),
                ));
            }
        }
        let mut connection = Connection::open(&path).map_err(|error| {
            if was_existing {
                CacheError::Corrupt(format!("open SQLite database: {error}"))
            } else {
                CacheError::Sqlite(error)
            }
        })?;
        connection.create_scalar_function(
            "unicode_lower",
            1,
            FunctionFlags::SQLITE_UTF8 | FunctionFlags::SQLITE_DETERMINISTIC,
            |context| Ok(context.get::<String>(0)?.to_lowercase()),
        )?;
        connection.pragma_update(None, "foreign_keys", true)?;
        let foreign_keys: i64 =
            connection.query_row("PRAGMA foreign_keys", [], |row| row.get(0))?;
        if foreign_keys != 1 {
            return Err(unavailable("SQLite foreign_keys pragma is disabled"));
        }
        connection
            .busy_timeout(BUSY_TIMEOUT)
            .map_err(|error| unavailable(format!("set busy timeout: {error}")))?;
        let sqlite_version: String = connection
            .query_row("SELECT sqlite_version()", [], |row| row.get(0))
            .map_err(|error| unavailable(format!("read SQLite version: {error}")))?;
        if !version_at_least(&sqlite_version, MINIMUM_SQLITE_VERSION) {
            return Err(CacheError::Incompatible(format!(
                "SQLite {sqlite_version} is older than {}.{}.{}",
                MINIMUM_SQLITE_VERSION.0, MINIMUM_SQLITE_VERSION.1, MINIMUM_SQLITE_VERSION.2
            )));
        }

        let journal_mode: String = connection
            .query_row("PRAGMA journal_mode = WAL", [], |row| row.get(0))
            .map_err(|error| unavailable(format!("enable WAL: {error}")))?;
        if !journal_mode.eq_ignore_ascii_case("wal") {
            return Err(unavailable(format!(
                "SQLite selected journal mode {journal_mode:?}"
            )));
        }
        connection.pragma_update(None, "synchronous", "FULL")?;
        let synchronous: i64 = connection.query_row("PRAGMA synchronous", [], |row| row.get(0))?;
        if synchronous != 2 {
            return Err(unavailable(format!(
                "SQLite synchronous mode is {synchronous}, not FULL"
            )));
        }

        let application_id: i64 =
            connection.query_row("PRAGMA application_id", [], |row| row.get(0))?;
        let user_version: i64 =
            connection.query_row("PRAGMA user_version", [], |row| row.get(0))?;
        if was_existing && application_id != CACHE_APPLICATION_ID {
            return Err(CacheError::Incompatible(format!(
                "application_id is 0x{application_id:08X}, expected 0x{CACHE_APPLICATION_ID:08X}"
            )));
        }
        if was_existing && user_version == CACHE_SCHEMA_VERSION - 1 {
            migrate_v4_to_v5(&mut connection)?;
        }
        let user_version: i64 =
            connection.pragma_query_value(None, "user_version", |row| row.get(0))?;
        if was_existing && user_version != CACHE_SCHEMA_VERSION {
            return Err(CacheError::Incompatible(format!(
                "user_version is {user_version}, expected {CACHE_SCHEMA_VERSION}"
            )));
        }

        if was_existing {
            check_schema_objects(&connection)?;
            validate_metadata(&connection)?;
        } else {
            create_schema(&connection)?;
            connection.pragma_update(None, "application_id", CACHE_APPLICATION_ID)?;
            connection.pragma_update(None, "user_version", CACHE_SCHEMA_VERSION)?;
        }
        Ok(Self { path, connection })
    }

    /// Returns the on-disk cache path.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Whether this schema persists every global decoration required by the
    /// canonical impact response (top-hotspot membership and SCC identities).
    ///
    /// A cache-first impact route is available only when the selected snapshot
    /// has a witness-validated impact projection.
    #[must_use]
    pub fn supports_complete_impact_projection(&self) -> bool {
        self.global_projection("impact").ok().flatten().is_some()
    }

    /// Read one witness-validated global projection from the selected
    /// snapshot. A malformed projection is corruption, not a cache miss.
    ///
    /// # Errors
    ///
    /// Returns [`CacheError::Corrupt`] for a tampered projection and a typed
    /// storage error when the selected snapshot cannot be read.
    pub fn global_projection(
        &self,
        kind: &str,
    ) -> Result<Option<IndexedGlobalProjection>, CacheError> {
        let Some(snapshot_id) = self.selected_snapshot_id()? else {
            return Ok(None);
        };
        let row: Option<(String, Vec<u8>)> = self
            .connection
            .query_row(
                "SELECT content_witness, projection_json FROM global_projections WHERE snapshot_id = ?1 AND projection_kind = ?2",
                params![snapshot_id, kind],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        let Some((content_witness, json)) = row else {
            return Ok(None);
        };
        let expected = digest(
            b"elements.structural-cache/global-projection/1\0",
            &[snapshot_id.as_bytes(), kind.as_bytes(), &json],
        );
        if expected != content_witness {
            return Err(CacheError::Corrupt(format!(
                "global projection {kind:?} witness mismatch"
            )));
        }
        serde_json::from_slice::<serde_json::Value>(&json).map_err(|error| {
            CacheError::Corrupt(format!("global projection {kind:?} JSON: {error}"))
        })?;
        Ok(Some(IndexedGlobalProjection {
            kind: kind.to_owned(),
            content_witness,
            json,
        }))
    }

    /// Read the atomically selected snapshot, if this cache has been populated.
    ///
    /// # Errors
    ///
    /// Returns [`CacheError::Corrupt`] when the selected manifest is incomplete
    /// or no longer points at a stored snapshot.
    pub fn selected_snapshot(&self) -> Result<Option<SnapshotSummary>, CacheError> {
        let snapshot_id: Option<String> = self
            .connection
            .query_row(
                "SELECT snapshot_id FROM selected_snapshot WHERE slot = 1",
                [],
                |row| row.get(0),
            )
            .optional()?;
        snapshot_id.map_or(Ok(None), |id| {
            load_snapshot(&self.connection, &id).map(Some)
        })
    }

    /// Return the selected snapshot ID without loading its aggregate manifest.
    ///
    /// This small selector is used by paged queries so callers never need to
    /// materialize a snapshot's records merely to establish its scope.
    ///
    /// # Errors
    ///
    /// Returns a `SQLite` error when the selection cannot be read.
    pub fn selected_snapshot_id(&self) -> Result<Option<String>, CacheError> {
        self.connection
            .query_row(
                "SELECT snapshot_id FROM selected_snapshot WHERE slot = 1",
                [],
                |row| row.get(0),
            )
            .optional()
            .map_err(CacheError::from)
    }

    /// Check whether the selected index was built from the current scaffold
    /// authority. A false result is a cache miss, not an authority error.
    ///
    /// # Errors
    ///
    /// Returns an I/O or cache error when the selected snapshot or scaffold
    /// authority cannot be read.
    pub fn selected_snapshot_matches_scaffold(
        &self,
        scaffold_path: impl AsRef<Path>,
    ) -> Result<bool, CacheError> {
        let Some(snapshot) = self.selected_snapshot()? else {
            return Ok(false);
        };
        let scaffold_path = scaffold_path.as_ref();
        if snapshot
            .scaffold_file_signature
            .starts_with("metadata-v2:size:")
        {
            return Ok(snapshot.scaffold_file_signature == file_signature(scaffold_path)?);
        }
        if snapshot
            .scaffold_file_signature
            .starts_with("metadata-v2-weak:size:")
        {
            // Windows does not expose the Unix device/inode identity through
            // the stable metadata API. Verify the canonical content witness
            // instead; this is O(scaffold size) I/O with a fixed 64 KiB buffer.
            return Ok(snapshot.scaffold_content_witness
                == file_content_witness(scaffold_path, SCAFFOLD_CONTENT_WITNESS_DOMAIN)?);
        }
        Ok(false)
    }

    /// Find one element by its exact canonical ID in the selected snapshot.
    ///
    /// # Errors
    ///
    /// Returns a cache error when the selected snapshot or stored record cannot
    /// be read or decoded.
    pub fn element_by_id(&self, element_id: &str) -> Result<Option<Record>, CacheError> {
        let Some(snapshot_id) = self.selected_snapshot_id()? else {
            return Ok(None);
        };
        let row = self
            .connection
            .query_row(
                "SELECT element_id, kind, name, parent_id, locator, path, record_content_witness, record_json FROM visible_elements WHERE snapshot_id = ?1 AND element_id = ?2",
                params![snapshot_id, element_id],
                |row| {
                    Ok((
                        row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?,
                        row.get(4)?, row.get(5)?, row.get(6)?, row.get(7)?,
                    ))
                },
            )
            .optional()?;
        row.map_or(
            Ok(None),
            |(id, kind, name, parent, locator, path, witness, bytes)| {
                validate_element_row(id, kind, name, parent, locator, path, witness, bytes)
                    .map(Some)
            },
        )
    }

    /// Find all elements with an exact stored path, retaining ambiguity in
    /// stable element-ID order.
    ///
    /// # Errors
    ///
    /// Returns a cache error when the selected snapshot or stored records
    /// cannot be read or decoded.
    pub fn elements_by_path(&self, path: &str) -> Result<Vec<Record>, CacheError> {
        self.exact_element_column("path", path)
    }

    /// Find all elements with an exact serialized semantic locator, retaining
    /// ambiguity in stable element-ID order.
    ///
    /// # Errors
    ///
    /// Returns a cache error when the selected snapshot or stored records
    /// cannot be read or decoded.
    pub fn elements_by_locator(&self, locator: &str) -> Result<Vec<Record>, CacheError> {
        self.exact_element_column("locator", locator)
    }

    /// Return the primary containment parent stored with an indexed element.
    ///
    /// # Errors
    ///
    /// Returns a `SQLite` error when the selected element cannot be read.
    pub fn primary_parent_id(&self, element_id: &str) -> Result<Option<String>, CacheError> {
        let Some(snapshot_id) = self.selected_snapshot_id()? else {
            return Ok(None);
        };
        let row = self.connection
            .query_row(
                "SELECT element_id, kind, name, parent_id, locator, path, record_content_witness, record_json FROM visible_elements WHERE snapshot_id = ?1 AND element_id = ?2",
                params![snapshot_id, element_id],
                |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?, row.get::<_, String>(2)?, row.get::<_, Option<String>>(3)?, row.get::<_, String>(4)?, row.get::<_, Option<String>>(5)?, row.get::<_, String>(6)?, row.get::<_, Vec<u8>>(7)?)),
            )
            .optional()?;
        row.map_or(
            Ok(None),
            |(id, kind, name, parent, locator, path, witness, bytes)| {
                validate_element_row(
                    id,
                    kind,
                    name,
                    parent.clone(),
                    locator,
                    path,
                    witness,
                    bytes,
                )?;
                Ok(parent)
            },
        )
    }

    /// Read one bounded forward or reverse adjacency frontier.
    ///
    /// The query is ordered by the refresh-stable relationship ordinal and
    /// canonical endpoint/relationship IDs. It never loads unrelated nodes or
    /// relationships, so callers can perform breadth-first traversal with a
    /// bounded queue and explicit cancellation checkpoints.
    ///
    /// # Errors
    ///
    /// Returns a cache error when the selected snapshot or indexed page cannot
    /// be read, or when a stored ordinal is negative.
    pub fn adjacency_page(
        &self,
        node_id: &str,
        direction: AdjacencyDirection,
        offset: u64,
        limit: u64,
    ) -> Result<IndexPage<IndexedAdjacency>, CacheError> {
        let limit = limit.min(MAX_QUERY_PAGE_ROWS);
        let snapshot_id = self.selected_snapshot_id()?.ok_or_else(|| {
            CacheError::Unavailable("cannot query an unpopulated structural cache".into())
        })?;
        let direction = direction.as_str();
        let total: i64 = self.connection.query_row(
            "SELECT COUNT(*) FROM visible_adjacency WHERE snapshot_id = ?1 AND direction = ?2 AND source_id = ?3",
            params![snapshot_id, direction, node_id],
            |row| row.get(0),
        )?;
        let mut statement = self.connection.prepare(
            "SELECT a.source_id, a.target_id, a.relationship_id, a.ordinal, r.relationship_type, r.source_id, r.target_id, r.source_resolved, r.target_resolved, r.ordinal, r.record_content_witness, r.record_json FROM visible_adjacency AS a JOIN visible_relationships AS r ON r.snapshot_id = a.snapshot_id AND r.relationship_id = a.relationship_id WHERE a.snapshot_id = ?1 AND a.direction = ?2 AND a.source_id = ?3 ORDER BY a.ordinal, a.target_id, a.relationship_id LIMIT ?4 OFFSET ?5",
        )?;
        let sql_limit = i64::try_from(limit).unwrap_or(i64::MAX);
        let sql_offset = i64::try_from(offset).unwrap_or(i64::MAX);
        let rows = statement
            .query_map(
                params![snapshot_id, direction, node_id, sql_limit, sql_offset],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                        row.get::<_, i64>(3)?,
                        row.get::<_, String>(4)?,
                        row.get::<_, String>(5)?,
                        row.get::<_, String>(6)?,
                        row.get::<_, i64>(7)? != 0,
                        row.get::<_, i64>(8)? != 0,
                        row.get::<_, i64>(9)?,
                        row.get::<_, String>(10)?,
                        row.get::<_, Vec<u8>>(11)?,
                    ))
                },
            )?
            .collect::<Result<Vec<_>, _>>()?;
        let rows = rows
            .into_iter()
            .map(|(adj_source, adj_target, id, adj_ordinal, kind, rel_source, rel_target, source_ok, target_ok, rel_ordinal, witness, bytes)| {
                validate_relationship_row(id.clone(), kind.clone(), rel_source.clone(), rel_target.clone(), source_ok, target_ok, rel_ordinal, witness, bytes)?;
                let (expected_source, expected_target) = if direction == "forward" {
                    (rel_source, rel_target)
                } else {
                    (rel_target, rel_source)
                };
                if adj_source != expected_source || adj_target != expected_target || adj_ordinal != rel_ordinal {
                    return Err(CacheError::Corrupt(format!("adjacency row for {id:?} disagrees with canonical relationship projection")));
                }
                let ordinal = u64::try_from(adj_ordinal).map_err(|_| CacheError::Corrupt(format!("adjacency row for {id:?} has negative ordinal")))?;
                Ok(IndexedAdjacency { source_id: adj_source, target_id: adj_target, relationship_id: id, relationship_type: kind, ordinal })
            })
            .collect::<Result<Vec<_>, CacheError>>()?;
        let total = nonnegative_count(total, 0)?;
        let next_offset = (offset.saturating_add(rows.len() as u64) < total)
            .then(|| offset.saturating_add(rows.len() as u64));
        Ok(IndexPage {
            items: rows,
            total_matches: total,
            next_offset,
        })
    }

    /// Traverse a bounded undirected structural neighborhood from one anchor.
    ///
    /// Forward and reverse adjacency are both consulted so dependency and
    /// containment neighborhoods have the same semantics as the graph viewer.
    /// The queue stores only IDs and depth; full records are fetched later by
    /// the final projection. A caller-provided callback is checked between
    /// pages and rows so session cancellation does not leave a long traversal
    /// running after its request has been withdrawn.
    ///
    /// # Errors
    ///
    /// Returns a cache error when indexed adjacency cannot be read or the
    /// traversal is cancelled or exceeds `max_nodes`.
    pub fn bounded_neighborhood(
        &self,
        root_id: &str,
        depth: usize,
        max_nodes: u64,
        mut cancelled: impl FnMut() -> bool,
    ) -> Result<BTreeSet<String>, CacheError> {
        if self.element_by_id(root_id)?.is_none() {
            return Ok(BTreeSet::new());
        }
        let mut seen = BTreeSet::from([root_id.to_owned()]);
        let mut queue = VecDeque::from([(root_id.to_owned(), 0_usize)]);
        while let Some((current, current_depth)) = queue.pop_front() {
            if cancelled() {
                return Err(CacheError::Unavailable(
                    "indexed neighborhood query cancelled".into(),
                ));
            }
            if current_depth >= depth {
                continue;
            }
            for direction in [AdjacencyDirection::Forward, AdjacencyDirection::Reverse] {
                let mut offset = 0_u64;
                loop {
                    if cancelled() {
                        return Err(CacheError::Unavailable(
                            "indexed neighborhood query cancelled".into(),
                        ));
                    }
                    let page = self.adjacency_page(&current, direction, offset, 256)?;
                    for row in page.items {
                        if cancelled() {
                            return Err(CacheError::Unavailable(
                                "indexed neighborhood query cancelled".into(),
                            ));
                        }
                        if seen.insert(row.target_id.clone()) {
                            if seen.len() as u64 > max_nodes {
                                return Err(CacheError::Unavailable(format!(
                                    "indexed neighborhood exceeds {max_nodes} nodes"
                                )));
                            }
                            queue.push_back((row.target_id, current_depth + 1));
                        }
                    }
                    let Some(next) = page.next_offset else {
                        break;
                    };
                    offset = next;
                }
            }
        }
        Ok(seen)
    }

    /// Fetch one original typed relationship record by its exact ID.
    ///
    /// This is intentionally separate from [`Self::adjacency_page`], allowing
    /// a traversal to retain only the endpoint IDs it needs and decode full
    /// records for the final bounded projection.
    ///
    /// # Errors
    ///
    /// Returns a cache error when the selected snapshot or indexed record
    /// cannot be read or decoded.
    pub fn relationship_by_id(&self, relationship_id: &str) -> Result<Option<Record>, CacheError> {
        let Some(snapshot_id) = self.selected_snapshot_id()? else {
            return Ok(None);
        };
        let row = self
            .connection
            .query_row(
                "SELECT relationship_id, relationship_type, source_id, target_id, source_resolved, target_resolved, ordinal, record_content_witness, record_json FROM visible_relationships WHERE snapshot_id = ?1 AND relationship_id = ?2",
                params![snapshot_id, relationship_id],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?, row.get::<_, i64>(4)? != 0, row.get::<_, i64>(5)? != 0, row.get(6)?, row.get(7)?, row.get(8)?)),
            )
            .optional()?;
        row.map_or(
            Ok(None),
            |(id, kind, source, target, source_ok, target_ok, ordinal, witness, bytes)| {
                validate_relationship_row(
                    id, kind, source, target, source_ok, target_ok, ordinal, witness, bytes,
                )
                .map(Some)
            },
        )
    }

    /// Read a bounded page of all indexed element records in canonical ID order.
    ///
    /// # Errors
    ///
    /// Returns a cache error when the selected snapshot or indexed records
    /// cannot be read or decoded.
    pub fn elements_page(&self, offset: u64, limit: u64) -> Result<IndexPage<Record>, CacheError> {
        self.record_page("elements", "element_id", offset, limit)
    }

    /// Read a bounded page of all indexed relationship records in refresh order.
    ///
    /// # Errors
    ///
    /// Returns a cache error when the selected snapshot or indexed records
    /// cannot be read or decoded.
    pub fn relationships_page(
        &self,
        offset: u64,
        limit: u64,
    ) -> Result<IndexPage<Record>, CacheError> {
        self.record_page("relationships", "ordinal, relationship_id", offset, limit)
    }

    fn record_page(
        &self,
        table: &str,
        order_by: &str,
        offset: u64,
        limit: u64,
    ) -> Result<IndexPage<Record>, CacheError> {
        let limit = limit.min(MAX_QUERY_PAGE_ROWS);
        let snapshot_id = self.selected_snapshot_id()?.ok_or_else(|| {
            CacheError::Unavailable("cannot query an unpopulated structural cache".into())
        })?;
        // These identifiers are private, fixed call-site values; they are not
        // derived from request input.
        let visible_table = if table == "elements" {
            "visible_elements"
        } else {
            "visible_relationships"
        };
        let count_sql = format!("SELECT COUNT(*) FROM {visible_table} WHERE snapshot_id = ?1");
        let total: i64 = self
            .connection
            .query_row(&count_sql, params![snapshot_id], |row| row.get(0))?;
        let sql_limit = i64::try_from(limit).unwrap_or(i64::MAX);
        let sql_offset = i64::try_from(offset).unwrap_or(i64::MAX);
        let items = if table == "elements" {
            let page_sql = format!(
                "SELECT element_id, kind, name, parent_id, locator, path, record_content_witness, record_json FROM visible_elements WHERE snapshot_id = ?1 ORDER BY {order_by} LIMIT ?2 OFFSET ?3"
            );
            let mut statement = self.connection.prepare(&page_sql)?;
            let rows = statement
                .query_map(params![snapshot_id, sql_limit, sql_offset], |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                        row.get(5)?,
                        row.get(6)?,
                        row.get(7)?,
                    ))
                })?
                .collect::<Result<Vec<_>, _>>()?;
            rows.into_iter()
                .map(|(id, kind, name, parent, locator, path, witness, bytes)| {
                    validate_element_row(id, kind, name, parent, locator, path, witness, bytes)
                })
                .collect::<Result<Vec<_>, _>>()?
        } else {
            let page_sql = format!(
                "SELECT relationship_id, relationship_type, source_id, target_id, source_resolved, target_resolved, ordinal, record_content_witness, record_json FROM visible_relationships WHERE snapshot_id = ?1 ORDER BY {order_by} LIMIT ?2 OFFSET ?3"
            );
            let mut statement = self.connection.prepare(&page_sql)?;
            let rows = statement
                .query_map(params![snapshot_id, sql_limit, sql_offset], |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get::<_, i64>(4)? != 0,
                        row.get::<_, i64>(5)? != 0,
                        row.get(6)?,
                        row.get(7)?,
                        row.get(8)?,
                    ))
                })?
                .collect::<Result<Vec<_>, _>>()?;
            rows.into_iter()
                .map(
                    |(id, kind, source, target, source_ok, target_ok, ordinal, witness, bytes)| {
                        validate_relationship_row(
                            id, kind, source, target, source_ok, target_ok, ordinal, witness, bytes,
                        )
                    },
                )
                .collect::<Result<Vec<_>, _>>()?
        };
        let total = nonnegative_count(total, 0)?;
        let next_offset = (offset.saturating_add(items.len() as u64) < total)
            .then(|| offset.saturating_add(items.len() as u64));
        Ok(IndexPage {
            items,
            total_matches: total,
            next_offset,
        })
    }

    /// Search indexed path/name fields in a bounded page.
    ///
    /// The count and page are separate SQL queries. The page itself is ordered
    /// identically to the canonical search projection: files first, then path,
    /// then ID. Canonical summary and scaffold-tag fields are read from the
    /// stored record JSON; annotation overlays remain caller-owned.
    ///
    /// # Errors
    ///
    /// Returns a cache error when the selected snapshot, page, or stored record
    /// cannot be read or decoded.
    pub fn search_elements(
        &self,
        query: &str,
        path_prefix: Option<&str>,
        kinds: &[String],
        offset: u64,
        limit: u64,
    ) -> Result<IndexPage<Record>, CacheError> {
        let limit = limit.min(MAX_QUERY_PAGE_ROWS);
        let snapshot_id = self.selected_snapshot_id()?.ok_or_else(|| {
            CacheError::Unavailable("cannot query an unpopulated structural cache".into())
        })?;
        let flat_snapshot = snapshot_has_flat_visibility(&self.connection, &snapshot_id)?;
        let (root_alias, element_alias) = if flat_snapshot {
            ("e", "e")
        } else {
            ("w", "e")
        };
        let (where_sql, values) = indexed_search_predicate(
            &snapshot_id,
            query,
            path_prefix,
            kinds,
            root_alias,
            element_alias,
        );
        let count_sql = if flat_snapshot {
            format!("SELECT COUNT(*) FROM elements AS e WHERE {where_sql}")
        } else {
            format!(
                "{INDEXED_SEARCH_WINNERS_CTE}
                 SELECT COUNT(*)
                 FROM winners AS w
                 JOIN elements AS e
                   ON e.snapshot_id = w.source_snapshot_id AND e.element_id = w.element_id
                 WHERE {where_sql}"
            )
        };
        let total_matches: i64 = self
            .connection
            .prepare(&count_sql)?
            .query_row(rusqlite::params_from_iter(values.iter()), |row| row.get(0))?;
        let page_sql = if flat_snapshot {
            format!(
                "SELECT e.snapshot_id, e.element_id
                 FROM elements AS e
                 WHERE {where_sql}
                 ORDER BY (e.kind != 'file'), e.path, e.element_id
                 LIMIT ? OFFSET ?"
            )
        } else {
            format!(
                "{INDEXED_SEARCH_WINNERS_CTE}
                 SELECT w.source_snapshot_id, w.element_id
                 FROM winners AS w
                 JOIN elements AS e
                   ON e.snapshot_id = w.source_snapshot_id AND e.element_id = w.element_id
                 WHERE {where_sql}
                 ORDER BY (e.kind != 'file'), e.path, w.element_id
                 LIMIT ? OFFSET ?"
            )
        };
        let mut bind_values = values;
        bind_values.push(limit.min(i64::MAX as u64).to_string());
        bind_values.push(offset.min(i64::MAX as u64).to_string());
        let page_keys = {
            let mut statement = self.connection.prepare(&page_sql)?;
            statement
                .query_map(rusqlite::params_from_iter(bind_values), |row| {
                    Ok((row.get(0)?, row.get(1)?))
                })?
                .collect::<Result<Vec<(String, String)>, _>>()?
        };
        // Keep the potentially large record JSON out of the sorted query. The
        // exact winning source row is then fetched by its stable primary key,
        // retaining snapshot lineage and tombstone semantics without a second
        // materialization of `visible_elements` for every page item.
        let mut record_statement = self.connection.prepare(
            "SELECT element_id, kind, name, parent_id, locator, path,
                    record_content_witness, record_json
             FROM elements
             WHERE snapshot_id = ?1 AND element_id = ?2",
        )?;
        let mut items = Vec::with_capacity(page_keys.len());
        for (source_snapshot_id, element_id) in page_keys {
            let (id, kind, name, parent, locator, path, witness, bytes) = record_statement
                .query_row(params![source_snapshot_id, element_id], |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                        row.get(5)?,
                        row.get(6)?,
                        row.get(7)?,
                    ))
                })?;
            items.push(validate_element_row(
                id, kind, name, parent, locator, path, witness, bytes,
            )?);
        }
        let total_matches = nonnegative_count(total_matches, 0)?;
        let next_offset = (offset.saturating_add(items.len() as u64) < total_matches)
            .then(|| offset.saturating_add(items.len() as u64));
        Ok(IndexPage {
            items,
            total_matches,
            next_offset,
        })
    }

    /// Return a bounded page of containment children for an element.
    ///
    /// # Errors
    ///
    /// Returns a cache error when the selected snapshot or page cannot be read.
    pub fn children(
        &self,
        parent_id: &str,
        offset: u64,
        limit: u64,
    ) -> Result<IndexPage<Record>, CacheError> {
        self.containment_page("source_id", parent_id, offset, limit)
    }

    /// Return a bounded page of containment parents for an element.
    ///
    /// # Errors
    ///
    /// Returns a cache error when the selected snapshot or page cannot be read.
    pub fn parents(
        &self,
        child_id: &str,
        offset: u64,
        limit: u64,
    ) -> Result<IndexPage<Record>, CacheError> {
        self.containment_page("target_id", child_id, offset, limit)
    }

    /// Return node and relationship counts grouped from the selected snapshot.
    ///
    /// # Errors
    ///
    /// Returns a cache error when the selected snapshot or grouped counts
    /// cannot be read.
    pub fn summary_counts(&self) -> Result<Option<IndexSummaryCounts>, CacheError> {
        let Some(snapshot_id) = self.selected_snapshot_id()? else {
            return Ok(None);
        };
        let (total_nodes, total_relationships): (i64, i64) = self.connection.query_row(
            "SELECT element_count, relationship_count FROM snapshots WHERE snapshot_id = ?1",
            params![snapshot_id],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?;
        let (actual_nodes, actual_relationships): (i64, i64) = self.connection.query_row(
            "SELECT (SELECT COUNT(*) FROM visible_elements WHERE snapshot_id = ?1), (SELECT COUNT(*) FROM visible_relationships WHERE snapshot_id = ?1)",
            params![snapshot_id],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?;
        if (total_nodes, total_relationships) != (actual_nodes, actual_relationships) {
            return Err(CacheError::Corrupt(
                "selected snapshot counts disagree with indexed rows".into(),
            ));
        }
        let mut node_kinds = BTreeMap::new();
        let mut statement = self.connection.prepare(
            "SELECT kind, COUNT(*) FROM visible_elements WHERE snapshot_id = ?1 GROUP BY kind ORDER BY kind",
        )?;
        for row in statement.query_map(params![snapshot_id], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?))
        })? {
            let (kind, count) = row?;
            node_kinds.insert(kind, nonnegative_count(count, 1)?);
        }
        let mut languages = BTreeMap::new();
        let mut statement = self.connection.prepare(
            "SELECT json_extract(record_json, '$.language'), COUNT(*) FROM visible_elements WHERE snapshot_id = ?1 AND json_extract(record_json, '$.language') IS NOT NULL AND json_extract(record_json, '$.language') != '' GROUP BY json_extract(record_json, '$.language') ORDER BY json_extract(record_json, '$.language')",
        )?;
        for row in statement.query_map(params![snapshot_id], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?))
        })? {
            let (language, count) = row?;
            languages.insert(language, nonnegative_count(count, 1)?);
        }
        Ok(Some(IndexSummaryCounts {
            total_nodes: nonnegative_count(total_nodes, 0)?,
            total_relationships: nonnegative_count(total_relationships, 1)?,
            node_kinds,
            languages,
        }))
    }

    /// Return the distinct source languages recorded by the selected snapshot.
    /// This is a small metadata query used to compute indexed freshness without
    /// decoding the scaffold model.
    ///
    /// # Errors
    /// Returns a cache error when the metadata row cannot be read.
    pub fn source_languages(&self) -> Result<BTreeSet<String>, CacheError> {
        let encoded: Option<String> = self
            .connection
            .query_row(
                "SELECT value FROM cache_meta WHERE key = 'source_languages' AND value_kind = 'text'",
                [],
                |row| row.get(0),
            )
            .optional()?;
        Ok(encoded
            .unwrap_or_default()
            .split(',')
            .filter(|language| !language.is_empty())
            .map(str::to_owned)
            .collect())
    }

    fn exact_element_column(&self, column: &str, value: &str) -> Result<Vec<Record>, CacheError> {
        let Some(snapshot_id) = self.selected_snapshot_id()? else {
            return Ok(Vec::new());
        };
        // Column names are selected only by these two private call sites.
        let lookup_table = if column == "path" {
            "paths"
        } else {
            "locators"
        };
        let sql = format!(
            "SELECT e.element_id, e.kind, e.name, e.parent_id, e.locator, e.path, e.record_content_witness, e.record_json FROM visible_{lookup_table} AS lookup JOIN visible_elements AS e ON e.snapshot_id = lookup.snapshot_id AND e.element_id = lookup.element_id WHERE lookup.snapshot_id = ?1 AND lookup.{column} = ?2 ORDER BY e.element_id"
        );
        let mut statement = self.connection.prepare(&sql)?;
        let rows = statement
            .query_map(params![snapshot_id, value], |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                    row.get(5)?,
                    row.get(6)?,
                    row.get(7)?,
                ))
            })?
            .collect::<Result<Vec<_>, _>>()?;
        rows.into_iter()
            .map(|(id, kind, name, parent, locator, path, witness, bytes)| {
                let record =
                    validate_element_row(id, kind, name, parent, locator, path, witness, bytes)?;
                let projection_matches = match (&record, column) {
                    (Record::Element(element), "path") => {
                        element.semantic_locator.as_ref().is_some_and(|locator| {
                            locator.repo_relative_path == value
                                || (locator.repo_relative_path.is_empty()
                                    && locator.package_path == value)
                        })
                    }
                    (Record::Element(element), "locator") => {
                        element
                            .semantic_locator
                            .as_ref()
                            .and_then(|locator| serde_json::to_string(locator).ok())
                            .as_deref()
                            == Some(value)
                    }
                    _ => false,
                };
                if !projection_matches {
                    return Err(CacheError::Corrupt(format!(
                        "{lookup_table} projection disagrees with canonical element record"
                    )));
                }
                Ok(record)
            })
            .collect()
    }

    fn containment_page(
        &self,
        column: &str,
        id: &str,
        offset: u64,
        limit: u64,
    ) -> Result<IndexPage<Record>, CacheError> {
        let limit = limit.min(MAX_QUERY_PAGE_ROWS);
        let snapshot_id = self.selected_snapshot_id()?.ok_or_else(|| {
            CacheError::Unavailable("cannot query an unpopulated structural cache".into())
        })?;
        let sql = format!(
            "SELECT relationship_id, relationship_type, source_id, target_id, source_resolved, target_resolved, ordinal, record_content_witness, record_json FROM visible_relationships WHERE snapshot_id = ?1 AND {column} = ?2 AND json_extract(record_json, '$.record_type') = 'containment' ORDER BY ordinal, relationship_id LIMIT ?3 OFFSET ?4"
        );
        let count_sql = format!(
            "SELECT COUNT(*) FROM visible_relationships WHERE snapshot_id = ?1 AND {column} = ?2 AND json_extract(record_json, '$.record_type') = 'containment'"
        );
        let total: i64 =
            self.connection
                .query_row(&count_sql, params![snapshot_id, id], |row| row.get(0))?;
        let mut statement = self.connection.prepare(&sql)?;
        let sql_limit = i64::try_from(limit).unwrap_or(i64::MAX);
        let sql_offset = i64::try_from(offset).unwrap_or(i64::MAX);
        let rows = statement
            .query_map(params![snapshot_id, id, sql_limit, sql_offset], |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get::<_, i64>(4)? != 0,
                    row.get::<_, i64>(5)? != 0,
                    row.get(6)?,
                    row.get(7)?,
                    row.get(8)?,
                ))
            })?
            .collect::<Result<Vec<_>, _>>()?;
        let items = rows
            .into_iter()
            .map(
                |(row_id, kind, source, target, source_ok, target_ok, ordinal, witness, bytes)| {
                    validate_relationship_row(
                        row_id, kind, source, target, source_ok, target_ok, ordinal, witness, bytes,
                    )
                },
            )
            .collect::<Result<Vec<_>, _>>()?;
        let total = nonnegative_count(total, 0)?;
        let next_offset = (offset.saturating_add(items.len() as u64) < total)
            .then(|| offset.saturating_add(items.len() as u64));
        Ok(IndexPage {
            items,
            total_matches: total,
            next_offset,
        })
    }

    /// Build the exact key used to look up one source file's extraction facts.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` when snapshot or source key material is malformed.
    pub fn extraction_key(
        &self,
        input: &SnapshotInput,
        source: &SourceInput,
    ) -> Result<ExtractionKey, CacheError> {
        ExtractionKey::from_snapshot_input(input, source)
    }

    /// Retrieve typed extraction facts for an exact key.
    ///
    /// A missing row is a normal cache miss. A row whose stored fields or
    /// witness disagree with its primary key is corruption, not a miss: the
    /// caller must re-extract rather than silently consume untrusted facts.
    ///
    /// # Errors
    ///
    /// Returns `Corrupt` when a stored row fails integrity checks, or `Sqlite` for
    /// an underlying query failure.
    pub fn lookup_extraction(
        &self,
        key: &ExtractionKey,
    ) -> Result<Option<CachedExtraction>, CacheError> {
        validate_key(key)?;
        let extraction_key = key.digest();
        let row = self
            .connection
            .query_row(
                "SELECT relative_path, identity_id, language, content_witness, context_witness, extractor_version, config_witness, package_boundary_witness, facts_json, facts_content_witness, byte_count FROM extraction_cache WHERE extraction_key = ?1",
                params![extraction_key],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, Option<String>>(1)?,
                        row.get::<_, String>(2)?,
                        row.get::<_, String>(3)?,
                        row.get::<_, String>(4)?,
                        row.get::<_, String>(5)?,
                        row.get::<_, String>(6)?,
                        row.get::<_, String>(7)?,
                        row.get::<_, Vec<u8>>(8)?,
                        row.get::<_, String>(9)?,
                        row.get::<_, i64>(10)?,
                    ))
                },
            )
            .optional()?;
        let Some((
            relative_path,
            identity_id,
            language,
            content_witness,
            extraction_context_witness,
            extractor_version,
            config_witness,
            package_boundary_witness,
            facts_json,
            facts_content_witness,
            byte_count,
        )) = row
        else {
            return Ok(None);
        };
        if relative_path != key.relative_path
            || identity_id != key.identity_id
            || language != key.language
            || content_witness != key.content_witness
            || extraction_context_witness != key.context_witness
            || extractor_version != key.extractor_version
            || config_witness != key.config_witness
            || package_boundary_witness != key.package_boundary_witness
        {
            return Err(CacheError::Corrupt(format!(
                "extraction cache row {extraction_key:?} does not match its key"
            )));
        }
        validate_cached_facts(&facts_json, &facts_content_witness, byte_count)?;
        Ok(Some(CachedExtraction {
            extraction_key,
            key: key.clone(),
            facts_json,
            facts_content_witness,
        }))
    }

    /// Store one reusable extraction result independently of snapshot publication.
    ///
    /// Snapshot refreshes use the same row format. This method exists so an
    /// incremental extractor can persist a successful file result before the
    /// later complete snapshot transaction, while canonical JSONL remains
    /// untouched.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` for malformed facts or key material, and a typed
    /// storage error when the row cannot be committed.
    pub fn store_extraction(
        &mut self,
        key: &ExtractionKey,
        facts_json: &[u8],
    ) -> Result<(), CacheError> {
        validate_key(key)?;
        let facts_content_witness = validate_facts(facts_json)?;
        let byte_count =
            i64::try_from(facts_json.len()).map_err(|_| invalid("facts byte count overflow"))?;
        let extraction_key = key.digest();
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        transaction.execute(
            "INSERT INTO extraction_cache (extraction_key, relative_path, identity_id, language, content_witness, context_witness, extractor_version, config_witness, package_boundary_witness, facts_json, facts_content_witness, byte_count) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12) ON CONFLICT(extraction_key) DO UPDATE SET relative_path = excluded.relative_path, identity_id = excluded.identity_id, language = excluded.language, content_witness = excluded.content_witness, context_witness = excluded.context_witness, extractor_version = excluded.extractor_version, config_witness = excluded.config_witness, package_boundary_witness = excluded.package_boundary_witness, facts_json = excluded.facts_json, facts_content_witness = excluded.facts_content_witness, byte_count = excluded.byte_count",
            params![
                extraction_key,
                key.relative_path,
                key.identity_id,
                key.language,
                key.content_witness,
                key.context_witness,
                key.extractor_version,
                key.config_witness,
                key.package_boundary_witness,
                facts_json,
                facts_content_witness,
                byte_count,
            ],
        )?;
        transaction.commit()?;
        Ok(())
    }

    /// Transactionally stage and publish a complete derived snapshot.
    ///
    /// # Errors
    ///
    /// Returns [`CacheError::InvalidInput`] for invalid canonical data or a
    /// typed storage error when staging or publication fails. Failed
    /// transactions leave the previous selection unchanged.
    pub fn refresh(&mut self, input: &SnapshotInput) -> Result<RefreshResult, CacheError> {
        validate_input_header(input)?;
        if let Some(mut snapshot) = self.unchanged_snapshot(input)? {
            let projections_complete = self.has_global_projections(&snapshot.snapshot_id)?;
            if projections_complete {
                if snapshot.scaffold_file_signature != input.scaffold_file_signature {
                    self.connection.execute(
                        "UPDATE snapshots SET scaffold_file_signature = ?1 WHERE snapshot_id = ?2",
                        params![input.scaffold_file_signature, snapshot.snapshot_id],
                    )?;
                    snapshot
                        .scaffold_file_signature
                        .clone_from(&input.scaffold_file_signature);
                }
                return Ok(RefreshResult {
                    snapshot,
                    checkpointed: true,
                    work: RefreshWork::default(),
                });
            }
            // A schema migration can preserve the rows of an old snapshot
            // while leaving new global projections empty. Continue through
            // the normal refresh path so an unchanged authority snapshot is
            // repaired without requiring a manual rebuild.
        }
        let previous_snapshot = self.selected_snapshot()?;
        let previous_snapshot_id = previous_snapshot
            .as_ref()
            .map(|snapshot| snapshot.snapshot_id.clone());
        let compacted_lineage = previous_snapshot_id
            .as_deref()
            .map(|snapshot_id| self.snapshot_lineage_depth(snapshot_id))
            .transpose()?
            .is_some_and(|depth| depth >= MAX_SNAPSHOT_LINEAGE_DEPTH);
        let scope = self.refresh_scope(input, previous_snapshot.as_ref(), compacted_lineage)?;
        let previous_rows = previous_snapshot_id
            .as_deref()
            .map(|snapshot_id| self.snapshot_rows(snapshot_id, &scope))
            .transpose()?;
        let prepared = PreparedSnapshot::prepare(
            input,
            previous_snapshot.as_ref(),
            previous_snapshot_id.as_deref(),
            previous_rows.as_ref(),
            &scope,
        )?;
        let work = RefreshWork {
            extracted_files: self.extraction_miss_count(input, &scope)?,
            staged_source_rows: prepared.source_rows.len() as u64,
            staged_element_rows: prepared.element_rows.len() as u64,
            staged_relationship_rows: prepared.relationship_rows.len() as u64,
            staged_locator_rows: prepared.locator_rows.len() as u64,
            staged_path_rows: prepared.path_rows.len() as u64,
            staged_adjacency_rows: prepared.adjacency_rows.len() as u64,
            deleted_snapshot_rows: prepared.tombstones.len() as u64,
            invalidation_scope: prepared.invalidation_scope,
            global_relationship_resolution: prepared.global_relationship_resolution,
            compacted_lineage: prepared.compacted_lineage,
        };
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        insert_snapshot(&tx, &prepared)?;
        tx.commit()?;

        let checkpointed = self
            .connection
            .query_row("PRAGMA wal_checkpoint(PASSIVE)", [], |row| {
                let busy: i64 = row.get(0)?;
                Ok(busy == 0)
            })
            .map_err(|error| unavailable(format!("checkpoint cache WAL: {error}")))?;
        if !checkpointed {
            return Err(unavailable(
                "checkpoint cache WAL: SQLite reported a busy checkpoint",
            ));
        }
        Ok(RefreshResult {
            snapshot: prepared.summary,
            checkpointed,
            work,
        })
    }

    /// Return the selected snapshot's current lineage depth.
    ///
    /// This is intentionally exposed for scale evidence and operational
    /// diagnostics; it does not read or materialize any indexed records.
    ///
    /// # Errors
    ///
    /// Returns a cache error when the lineage query cannot be executed or
    /// contains an invalid negative depth.
    pub fn snapshot_lineage_depth(&self, snapshot_id: &str) -> Result<u64, CacheError> {
        let depth: i64 = self.connection.query_row(
            "SELECT COALESCE(MAX(depth), 0) FROM snapshot_lineage WHERE root_snapshot_id = ?1",
            params![snapshot_id],
            |row| row.get(0),
        )?;
        nonnegative_count(depth, 0).map_err(CacheError::from)
    }

    #[allow(clippy::too_many_lines)]
    fn refresh_scope(
        &self,
        input: &SnapshotInput,
        previous_snapshot: Option<&SnapshotSummary>,
        compacted_lineage: bool,
    ) -> Result<RefreshScope, CacheError> {
        let Some(previous_snapshot) = previous_snapshot else {
            return Ok(RefreshScope {
                full: true,
                compacted_lineage,
                ..RefreshScope::default()
            });
        };
        let mut previous_sources = BTreeMap::new();
        let mut statement = self.connection.prepare(
            "SELECT relative_path, identity_id, language, content_witness, context_witness, extractor_version, config_witness, package_boundary_witness, extraction_key, byte_count FROM visible_source_inputs WHERE snapshot_id = ?1",
        )?;
        for row in statement.query_map(params![previous_snapshot.snapshot_id], |row| {
            Ok((
                row.get::<_, String>(0)?,
                ExistingSourceRow {
                    identity_id: row.get(1)?,
                    language: row.get(2)?,
                    content_witness: row.get(3)?,
                    context_witness: row.get(4)?,
                    extractor_version: row.get(5)?,
                    config_witness: row.get(6)?,
                    package_boundary_witness: row.get(7)?,
                    extraction_key: row.get(8)?,
                    byte_count: row.get(9)?,
                },
            ))
        })? {
            let (path, source) = row?;
            previous_sources.insert(path, source);
        }
        let mut current_paths = BTreeSet::new();
        let mut affected_paths = BTreeSet::new();
        let mut package_changed = false;
        for source in &input.source_inputs {
            let key = ExtractionKey::from_snapshot_input(input, source)?;
            let path = key.relative_path.clone();
            current_paths.insert(path.clone());
            let changed = previous_sources.get(&path).is_none_or(|old| {
                old.identity_id != source.identity_id
                    || old.language != source.language
                    || old.content_witness != source.content_witness
                    || old.context_witness != source.context_witness
                    || old.extractor_version != source.extractor_version
                    || old.config_witness != source.config_witness
                    || old.package_boundary_witness != source.package_boundary_witness
                    || old.extraction_key != key.digest()
                    || old.byte_count != i64::try_from(source.facts_json.len()).unwrap_or(i64::MAX)
            });
            if changed {
                affected_paths.insert(path);
            }
            if let Some(old) = previous_sources.get(&key.relative_path) {
                package_changed |= old.context_witness != source.context_witness
                    || old.package_boundary_witness != source.package_boundary_witness;
            }
        }
        affected_paths.extend(
            previous_sources
                .keys()
                .filter(|path| !current_paths.contains(*path))
                .cloned(),
        );
        let global_invalidator = previous_snapshot.project_id != input.project_id
            || previous_snapshot.registry_content_witness != input.registry_content_witness
            || previous_snapshot.observation_content_witness != input.observation_content_witness
            || previous_snapshot.extractor_config_witness != input.extractor_config_witness
            || self
                .connection
                .query_row(
                    "SELECT value FROM cache_meta WHERE key = 'extractor_registry_witness' AND value_kind = 'witness'",
                    [],
                    |row| row.get::<_, String>(0),
                )
                .optional()?
                .as_deref()
                != Some(input.extractor_registry_witness.as_str());
        let current_relationship_identity_witness =
            relationship_identity_witness(&input.scaffold_records);
        let relationship_identity_changed = self
            .connection
            .query_row(
                "SELECT value FROM cache_meta WHERE key = 'relationship_identity_witness' AND value_kind = 'witness'",
                [],
                |row| row.get::<_, String>(0),
            )
            .optional()?
            .as_deref()
            != Some(current_relationship_identity_witness.as_str());
        if global_invalidator || package_changed || relationship_identity_changed {
            return Ok(RefreshScope {
                full: true,
                affected_paths,
                compacted_lineage,
                ..RefreshScope::default()
            });
        }
        if affected_paths.is_empty()
            && previous_snapshot.scaffold_content_witness != input.scaffold_content_witness
        {
            return Ok(RefreshScope {
                full: true,
                compacted_lineage,
                ..RefreshScope::default()
            });
        }
        let current_element_ids = input
            .scaffold_records
            .iter()
            .filter_map(|record| match record {
                Record::Element(element) => {
                    let path = element.semantic_locator.as_ref().and_then(|locator| {
                        (!locator.repo_relative_path.is_empty())
                            .then_some(locator.repo_relative_path.as_str())
                    });
                    path.filter(|path| affected_paths.contains(*path))
                        .map(|_| element.common.id.clone())
                }
                _ => None,
            })
            .collect::<BTreeSet<_>>();
        let mut prior_element_ids = BTreeSet::new();
        for path in &affected_paths {
            let mut statement = self.connection.prepare(
                "SELECT element_id FROM visible_elements WHERE snapshot_id = ?1 AND path = ?2",
            )?;
            for row in statement.query_map(params![previous_snapshot.snapshot_id, path], |row| {
                row.get::<_, String>(0)
            })? {
                prior_element_ids.insert(row?);
            }
        }
        let mut affected_element_ids = current_element_ids.clone();
        affected_element_ids.extend(prior_element_ids.iter().cloned());
        let element_set_changed = current_element_ids != prior_element_ids;
        Ok(RefreshScope {
            full: element_set_changed,
            affected_paths,
            affected_element_ids,
            compacted_lineage,
        })
    }

    fn unchanged_snapshot(
        &self,
        input: &SnapshotInput,
    ) -> Result<Option<SnapshotSummary>, CacheError> {
        let Some(snapshot) = self.selected_snapshot()? else {
            return Ok(None);
        };
        let extractor_registry: Option<String> = self
            .connection
            .query_row(
                "SELECT value FROM cache_meta WHERE key = 'extractor_registry_witness' AND value_kind = 'witness'",
                [],
                |row| row.get(0),
            )
            .optional()?;
        Ok((snapshot.project_id == input.project_id
            && snapshot.source_content_witness == input.source_content_witness
            && snapshot.registry_content_witness == input.registry_content_witness
            && snapshot.scaffold_content_witness == input.scaffold_content_witness
            && snapshot.observation_content_witness == input.observation_content_witness
            && snapshot.extractor_config_witness == input.extractor_config_witness
            && extractor_registry.as_deref() == Some(input.extractor_registry_witness.as_str()))
        .then_some(snapshot))
    }

    fn has_global_projections(&self, snapshot_id: &str) -> Result<bool, CacheError> {
        let mut statement = self.connection.prepare(
            "SELECT projection_kind FROM global_projections
             WHERE snapshot_id = ?1 ORDER BY projection_kind",
        )?;
        let actual = statement
            .query_map(params![snapshot_id], |row| row.get::<_, String>(0))?
            .collect::<Result<BTreeSet<_>, _>>()?;
        let expected = GLOBAL_PROJECTION_KINDS
            .into_iter()
            .map(str::to_owned)
            .collect::<BTreeSet<_>>();
        Ok(expected.is_subset(&actual))
    }

    fn extraction_miss_count(
        &self,
        input: &SnapshotInput,
        scope: &RefreshScope,
    ) -> Result<u64, CacheError> {
        let mut misses = 0_u64;
        for source in &input.source_inputs {
            if !scope.full
                && !scope.compacted_lineage
                && let Ok(path) = normalize_relative_path(&source.relative_path)
                && !scope.affected_paths.contains(&path)
            {
                continue;
            }
            let key = ExtractionKey::from_snapshot_input(input, source)?;
            if self.lookup_extraction(&key)?.is_none() {
                misses += 1;
            }
        }
        Ok(misses)
    }

    #[allow(clippy::too_many_lines)]
    fn snapshot_rows(
        &self,
        snapshot_id: &str,
        scope: &RefreshScope,
    ) -> Result<ExistingSnapshotRows, CacheError> {
        let extractor_registry_witness = self
            .connection
            .query_row(
                "SELECT value FROM cache_meta WHERE key = 'extractor_registry_witness' AND value_kind = 'witness'",
                [],
                |row| row.get(0),
            )
            .optional()?;
        let mut rows = ExistingSnapshotRows {
            extractor_registry_witness,
            ..ExistingSnapshotRows::default()
        };
        let mut statement = self.connection.prepare(
            "SELECT relative_path, identity_id, language, content_witness, context_witness, extractor_version, config_witness, package_boundary_witness, extraction_key, byte_count FROM visible_source_inputs WHERE snapshot_id = ?1",
        )?;
        for row in statement.query_map(params![snapshot_id], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, Option<String>>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, String>(4)?,
                row.get::<_, String>(5)?,
                row.get::<_, String>(6)?,
                row.get::<_, String>(7)?,
                row.get::<_, String>(8)?,
                row.get::<_, i64>(9)?,
            ))
        })? {
            let (
                path,
                identity_id,
                language,
                source_body_witness,
                dependency_scope_witness,
                extractor_version,
                config_witness,
                package_boundary_witness,
                extraction_key,
                byte_count,
            ) = row?;
            rows.sources.insert(
                path,
                ExistingSourceRow {
                    identity_id,
                    language,
                    content_witness: source_body_witness,
                    context_witness: dependency_scope_witness,
                    extractor_version,
                    config_witness,
                    package_boundary_witness,
                    extraction_key,
                    byte_count,
                },
            );
        }
        let element_filter = if scope.full {
            None
        } else {
            Some(scope.affected_element_ids.iter().collect::<Vec<_>>())
        };
        if scope.full {
            let mut statement = self.connection.prepare(
                "SELECT element_id, record_content_witness FROM visible_elements WHERE snapshot_id = ?1",
            )?;
            for row in statement.query_map(params![snapshot_id], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
            })? {
                let (id, witness) = row?;
                rows.elements.insert(id, witness);
            }
            let mut statement = self.connection.prepare(
                "SELECT relationship_id, record_content_witness FROM visible_relationships WHERE snapshot_id = ?1",
            )?;
            for row in statement.query_map(params![snapshot_id], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
            })? {
                let (id, witness) = row?;
                rows.relationships.insert(id, witness);
            }
            let mut statement = self.connection.prepare(
                "SELECT locator, locator_kind, element_id FROM visible_locators WHERE snapshot_id = ?1",
            )?;
            for row in statement.query_map(params![snapshot_id], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                ))
            })? {
                rows.locators.insert(row?);
            }
            let mut statement = self.connection.prepare(
                "SELECT path, path_kind, element_id FROM visible_paths WHERE snapshot_id = ?1",
            )?;
            for row in statement.query_map(params![snapshot_id], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                ))
            })? {
                rows.paths.insert(row?);
            }
            let mut statement = self.connection.prepare(
                "SELECT direction, source_id, target_id, relationship_id, ordinal FROM visible_adjacency WHERE snapshot_id = ?1",
            )?;
            for row in statement.query_map(params![snapshot_id], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, i64>(4)?,
                ))
            })? {
                rows.adjacency.insert(row?);
            }
        } else {
            for element_id in element_filter.unwrap_or_default() {
                let witness: Option<String> = self.connection.query_row(
                    "SELECT record_content_witness FROM visible_elements WHERE snapshot_id = ?1 AND element_id = ?2",
                    params![snapshot_id, element_id], |row| row.get(0)).optional()?;
                if let Some(witness) = witness {
                    rows.elements.insert(element_id.clone(), witness);
                }
                let mut statement = self.connection.prepare(
                    "SELECT locator, locator_kind, element_id FROM visible_locators WHERE snapshot_id = ?1 AND element_id = ?2",
                )?;
                for row in statement.query_map(params![snapshot_id, element_id], |row| {
                    Ok((row.get(0)?, row.get(1)?, row.get(2)?))
                })? {
                    rows.locators.insert(row?);
                }
                let mut statement = self.connection.prepare(
                    "SELECT path, path_kind, element_id FROM visible_paths WHERE snapshot_id = ?1 AND element_id = ?2",
                )?;
                for row in statement.query_map(params![snapshot_id, element_id], |row| {
                    Ok((row.get(0)?, row.get(1)?, row.get(2)?))
                })? {
                    rows.paths.insert(row?);
                }
            }
            for element_id in &scope.affected_element_ids {
                let mut statement = self.connection.prepare(
                    "SELECT relationship_id, record_content_witness FROM visible_relationships WHERE snapshot_id = ?1 AND (source_id = ?2 OR target_id = ?2)",
                )?;
                for row in statement.query_map(params![snapshot_id, element_id], |row| {
                    Ok((row.get(0)?, row.get(1)?))
                })? {
                    let (id, witness) = row?;
                    rows.relationships.insert(id, witness);
                }
                let mut statement = self.connection.prepare(
                    "SELECT direction, source_id, target_id, relationship_id, ordinal FROM visible_adjacency WHERE snapshot_id = ?1 AND (source_id = ?2 OR target_id = ?2)",
                )?;
                for row in statement.query_map(params![snapshot_id, element_id], |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                        row.get::<_, String>(3)?,
                        row.get::<_, i64>(4)?,
                    ))
                })? {
                    rows.adjacency.insert(row?);
                }
            }
        }
        Ok(rows)
    }

    /// Rebuild a missing, incompatible, or corrupt cache without changing authority inputs.
    ///
    /// An incompatible/corrupt prior cache is moved to a unique sibling path
    /// before the validated staged database is published. No old cache bytes
    /// are discarded implicitly.
    ///
    /// # Errors
    ///
    /// Returns the same typed validation and storage errors as [`Self::refresh`]
    /// and may also return an I/O error while preserving the staged files.
    pub fn rebuild(
        path: impl AsRef<Path>,
        input: &SnapshotInput,
    ) -> Result<RefreshResult, CacheError> {
        let path = path.as_ref();
        match Self::open(path) {
            Ok(mut cache) => cache.refresh(input),
            Err(CacheError::Incompatible(_) | CacheError::Corrupt(_)) => {
                let staging = sibling_path(path, "rebuild");
                let mut cache = Self::open(&staging)?;
                let result = cache.refresh(input);
                drop(cache);
                let result = result?;

                let quarantine = sibling_path(path, "quarantine");
                move_cache_set(path, &quarantine)?;
                move_cache_set(&staging, path)?;
                Ok(result)
            }
            Err(error) => Err(error),
        }
    }
}

fn migrate_v4_to_v5(connection: &mut Connection) -> Result<(), CacheError> {
    let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
    transaction.execute_batch(
        "CREATE TABLE IF NOT EXISTS global_projections (
            snapshot_id TEXT NOT NULL REFERENCES snapshots(snapshot_id) ON DELETE CASCADE,
            projection_kind TEXT NOT NULL,
            content_witness TEXT NOT NULL,
            projection_json BLOB NOT NULL,
            PRIMARY KEY(snapshot_id, projection_kind)
        )",
    )?;
    transaction.execute(
        "UPDATE cache_meta SET value = ?1 WHERE key = 'schema_version'",
        params![CACHE_SCHEMA_NAME],
    )?;
    transaction.pragma_update(None, "user_version", CACHE_SCHEMA_VERSION)?;
    transaction.commit()?;
    Ok(())
}

fn decode_indexed_record(bytes: &[u8]) -> Result<Record, CacheError> {
    serde_json::from_slice(bytes)
        .map_err(|error| CacheError::Corrupt(format!("indexed record JSON: {error}")))
}

fn optional_witness_part(value: Option<&str>) -> &[u8] {
    value.unwrap_or_default().as_bytes()
}

fn element_row_witness(
    id: &str,
    kind: &str,
    name: &str,
    parent_id: Option<&str>,
    locator: &str,
    path: Option<&str>,
    record_json: &[u8],
) -> String {
    digest(
        b"elements.structural-cache/element-row/2\0",
        &[
            id.as_bytes(),
            kind.as_bytes(),
            name.as_bytes(),
            optional_witness_part(parent_id),
            locator.as_bytes(),
            optional_witness_part(path),
            record_json,
        ],
    )
}

#[allow(clippy::too_many_arguments)]
fn relationship_row_witness(
    id: &str,
    relationship_type: &str,
    source_id: &str,
    target_id: &str,
    source_resolved: bool,
    target_resolved: bool,
    ordinal: i64,
    record_json: &[u8],
) -> String {
    digest(
        b"elements.structural-cache/relationship-row/2\0",
        &[
            id.as_bytes(),
            relationship_type.as_bytes(),
            source_id.as_bytes(),
            target_id.as_bytes(),
            &[u8::from(source_resolved)],
            &[u8::from(target_resolved)],
            &ordinal.to_be_bytes(),
            record_json,
        ],
    )
}

#[allow(clippy::too_many_arguments, clippy::needless_pass_by_value)]
fn validate_element_row(
    id: String,
    kind: String,
    name: String,
    parent_id: Option<String>,
    locator: String,
    path: Option<String>,
    stored_witness: String,
    record_json: Vec<u8>,
) -> Result<Record, CacheError> {
    let expected = element_row_witness(
        &id,
        &kind,
        &name,
        parent_id.as_deref(),
        &locator,
        path.as_deref(),
        &record_json,
    );
    if expected != stored_witness {
        return Err(CacheError::Corrupt(format!(
            "element row {id:?} logical witness mismatch"
        )));
    }
    let record = decode_indexed_record(&record_json)?;
    if !matches!(&record, Record::Element(element) if element.common.id == id) {
        return Err(CacheError::Corrupt(format!(
            "element row {id:?} does not contain its canonical element record"
        )));
    }
    Ok(record)
}

#[allow(clippy::too_many_arguments, clippy::needless_pass_by_value)]
fn validate_relationship_row(
    id: String,
    relationship_type: String,
    source_id: String,
    target_id: String,
    source_resolved: bool,
    target_resolved: bool,
    ordinal: i64,
    stored_witness: String,
    record_json: Vec<u8>,
) -> Result<Record, CacheError> {
    let expected = relationship_row_witness(
        &id,
        &relationship_type,
        &source_id,
        &target_id,
        source_resolved,
        target_resolved,
        ordinal,
        &record_json,
    );
    if expected != stored_witness {
        return Err(CacheError::Corrupt(format!(
            "relationship row {id:?} logical witness mismatch"
        )));
    }
    let record = decode_indexed_record(&record_json)?;
    let canonical_id = match &record {
        Record::Containment(value) => &value.common.id,
        Record::Dependency(value) => &value.common.id,
        _ => {
            return Err(CacheError::Corrupt(format!(
                "relationship row {id:?} contains a non-relationship record"
            )));
        }
    };
    if canonical_id != &id {
        return Err(CacheError::Corrupt(format!(
            "relationship row {id:?} does not contain its canonical relationship record"
        )));
    }
    Ok(record)
}

fn snapshot_has_flat_visibility(
    connection: &Connection,
    snapshot_id: &str,
) -> Result<bool, CacheError> {
    let flat: i64 = connection.query_row(
        "SELECT parent_snapshot_id IS NULL
                AND NOT EXISTS (
                    SELECT 1 FROM snapshot_tombstones
                    WHERE snapshot_id = snapshots.snapshot_id
                      AND table_name = 'elements'
                )
         FROM snapshots
         WHERE snapshot_id = ?1",
        params![snapshot_id],
        |row| row.get(0),
    )?;
    Ok(flat != 0)
}

// This mirrors the visibility and winner selection in `visible_elements` but
// keeps record_json out of the lineage window. Search predicates must remain
// after `candidate_rank = 1`; filtering candidates first can resurrect a
// matching parent behind a nonmatching child winner.
const INDEXED_SEARCH_WINNERS_CTE: &str = "WITH candidates AS (
    SELECT l.root_snapshot_id AS snapshot_id,
           l.snapshot_id AS source_snapshot_id,
           e.element_id,
           l.depth
    FROM snapshot_lineage AS l
    JOIN elements AS e ON e.snapshot_id = l.snapshot_id
    WHERE l.root_snapshot_id = ?1
      AND NOT EXISTS (
        SELECT 1
        FROM snapshot_lineage AS blocked
        JOIN snapshot_tombstones AS t ON t.snapshot_id = blocked.snapshot_id
        WHERE blocked.root_snapshot_id = l.root_snapshot_id
          AND blocked.depth <= l.depth
          AND t.table_name = 'elements'
          AND t.key1 = e.element_id
      )
), ranked AS (
    SELECT snapshot_id,
           source_snapshot_id,
           element_id,
           row_number() OVER (
             PARTITION BY snapshot_id, element_id ORDER BY depth
           ) AS candidate_rank
    FROM candidates
), winners AS (
    SELECT snapshot_id, source_snapshot_id, element_id
    FROM ranked
    WHERE candidate_rank = 1
)";

fn indexed_search_predicate(
    snapshot_id: &str,
    query: &str,
    path_prefix: Option<&str>,
    kinds: &[String],
    root_alias: &str,
    element_alias: &str,
) -> (String, Vec<String>) {
    let mut predicates = vec![format!("{root_alias}.snapshot_id = ?1")];
    let mut values = vec![snapshot_id.to_owned()];
    let lower_query = format!("%{}%", escape_like(query.to_lowercase()));
    predicates.push(format!(
        "(unicode_lower(COALESCE({element_alias}.path, '')) LIKE ?2 ESCAPE '\\' OR unicode_lower({element_alias}.name) LIKE ?3 ESCAPE '\\' OR unicode_lower(COALESCE(json_extract({element_alias}.record_json, '$.summary'), '')) LIKE ?4 ESCAPE '\\' OR EXISTS (SELECT 1 FROM json_each(COALESCE(json_extract({element_alias}.record_json, '$.tags'), '[]')) WHERE unicode_lower(value) LIKE ?5 ESCAPE '\\'))"
    ));
    values.extend([
        lower_query.clone(),
        lower_query.clone(),
        lower_query.clone(),
        lower_query,
    ]);
    predicates.push(format!("{element_alias}.kind != 'codebase'"));
    if let Some(path_prefix) = path_prefix.filter(|value| !value.is_empty()) {
        let placeholder = values.len() + 1;
        predicates.push(format!(
            "substr({element_alias}.path, 1, length(?{placeholder})) = ?{placeholder}"
        ));
        values.push(path_prefix.to_owned());
    }
    if !kinds.is_empty() {
        let placeholders = kinds
            .iter()
            .enumerate()
            .map(|(index, _)| format!("?{}", values.len() + index + 1))
            .collect::<Vec<_>>();
        predicates.push(format!(
            "{element_alias}.kind IN ({})",
            placeholders.join(", ")
        ));
        values.extend(kinds.iter().cloned());
    }
    (predicates.join(" AND "), values)
}

fn escape_like(value: impl AsRef<str>) -> String {
    value
        .as_ref()
        .replace('\\', "\\\\")
        .replace('%', "\\%")
        .replace('_', "\\_")
}

#[derive(Clone, Debug)]
struct PreparedSnapshot {
    summary: SnapshotSummary,
    parent_snapshot_id: Option<String>,
    extractor_registry_witness: String,
    relationship_identity_witness: String,
    source_rows: Vec<SourceRow>,
    element_rows: Vec<ElementRow>,
    relationship_rows: Vec<RelationshipRow>,
    locator_rows: Vec<LocatorRow>,
    path_rows: Vec<PathRow>,
    adjacency_rows: Vec<AdjacencyRow>,
    tombstones: Vec<SnapshotTombstone>,
    source_languages: BTreeSet<String>,
    invalidation_scope: InvalidationScope,
    global_relationship_resolution: bool,
    compacted_lineage: bool,
    global_projections: Vec<GlobalProjectionRow>,
}

#[derive(Clone, Debug, Default)]
struct RefreshScope {
    /// A full scope is required when an input can change resolution globally.
    full: bool,
    /// Source paths whose extraction output may have changed.
    affected_paths: BTreeSet<String>,
    /// Element IDs whose indexed rows and incident relationships may change.
    affected_element_ids: BTreeSet<String>,
    compacted_lineage: bool,
}

#[derive(Clone, Debug, Default)]
struct ExistingSnapshotRows {
    extractor_registry_witness: Option<String>,
    sources: BTreeMap<String, ExistingSourceRow>,
    elements: BTreeMap<String, String>,
    relationships: BTreeMap<String, String>,
    locators: BTreeSet<(String, String, String)>,
    paths: BTreeSet<(String, String, String)>,
    adjacency: BTreeSet<(String, String, String, String, i64)>,
}

#[derive(Clone, Debug)]
struct ExistingSourceRow {
    identity_id: Option<String>,
    language: String,
    content_witness: String,
    context_witness: String,
    extractor_version: String,
    config_witness: String,
    package_boundary_witness: String,
    extraction_key: String,
    byte_count: i64,
}

#[derive(Clone, Debug)]
struct SnapshotTombstone {
    table_name: &'static str,
    key1: String,
    key2: String,
    key3: String,
    key4: String,
    key5: String,
}

#[derive(Clone, Debug)]
struct SourceRow {
    input: SourceInput,
    extraction_key: String,
    facts_witness: String,
}

#[derive(Clone, Debug)]
struct ElementRow {
    id: String,
    kind: String,
    name: String,
    parent_id: Option<String>,
    locator: String,
    path: Option<String>,
    record_witness: String,
    record_json: Vec<u8>,
}

#[derive(Clone, Debug)]
struct RelationshipRow {
    id: String,
    relationship_type: String,
    source_id: String,
    target_id: String,
    source_resolved: bool,
    target_resolved: bool,
    ordinal: i64,
    record_witness: String,
    record_json: Vec<u8>,
}

#[derive(Clone, Debug)]
struct LocatorRow {
    locator: String,
    locator_kind: String,
    element_id: String,
}

#[derive(Clone, Debug)]
struct PathRow {
    path: String,
    path_kind: String,
    element_id: String,
}

#[derive(Clone, Debug)]
struct AdjacencyRow {
    direction: &'static str,
    source_id: String,
    target_id: String,
    relationship_id: String,
    ordinal: i64,
}

#[derive(Clone, Debug)]
struct GlobalProjectionRow {
    kind: String,
    json: Vec<u8>,
    content_witness: String,
}

#[derive(Serialize)]
struct ImpactProjection {
    hotspot_ids: Vec<String>,
    cycles: Vec<Vec<String>>,
}

fn build_global_projections(
    records: &[Record],
    snapshot_id: &str,
) -> Result<Vec<GlobalProjectionRow>, CacheError> {
    let model = ArchitectureModel::from_records(records.to_vec())
        .map_err(|error| invalid(format!("build global structural projections: {error}")))?;
    let overlay = Overlay::build(&model, Vec::new(), OrphanMode::Warn)
        .map_err(|error| invalid(format!("build global projection overlay: {error}")))?;
    let context = crate::DatasetContext {
        artifact_root: PathBuf::from("/.elements-cache-projection"),
        repository_root: None,
        dataset_path: PathBuf::new(),
        annotation_path: PathBuf::new(),
        structural_freshness: crate::freshness::structural_freshness(None, Some(&model)),
        model,
        overlay,
        identity_registry: None,
    };
    let filter = crate::robot_graph::GraphFilter::default();
    let summary = serde_json::to_vec(&crate::robot_read::summary(
        &context,
        &crate::robot_read::RobotFilter::default(),
    ))
    .map_err(|error| invalid(format!("serialize indexed summary: {error}")))?;
    let cycles = serde_json::to_vec(&crate::robot_graph::cycles_response(
        &context.model,
        &filter,
    ))
    .map_err(|error| invalid(format!("serialize indexed cycles: {error}")))?;
    let cli_cycles = serde_json::to_vec(&crate::robot_graph::cycles_response(
        &context.model,
        &crate::robot_graph::GraphFilter {
            kinds: [
                elements_schema::ElementKind::File,
                elements_schema::ElementKind::Package,
            ]
            .into_iter()
            .collect(),
            ..filter.clone()
        },
    ))
    .map_err(|error| invalid(format!("serialize indexed CLI cycles: {error}")))?;
    let layers = serde_json::to_vec(&crate::robot_layers::layers(
        &context,
        &crate::robot_layers::LayersOptions::default(),
    ))
    .map_err(|error| invalid(format!("serialize indexed layers: {error}")))?;
    let cli_layers = serde_json::to_vec(&crate::robot_layers::layers(
        &context,
        &crate::robot_layers::LayersOptions {
            kinds: [
                elements_schema::ElementKind::File,
                elements_schema::ElementKind::Package,
            ]
            .into_iter()
            .collect(),
            scope: "all".into(),
            ..crate::robot_layers::LayersOptions::default()
        },
    ))
    .map_err(|error| invalid(format!("serialize indexed CLI layers: {error}")))?;
    let hotspot_response = crate::robot_graph::hotspots_response(
        &context.model,
        &crate::robot_graph::GraphFilter {
            limit: Some(20),
            ..filter.clone()
        },
    );
    let cycle_response = crate::robot_graph::cycles_response(&context.model, &filter);
    let impact = serde_json::to_vec(&ImpactProjection {
        hotspot_ids: hotspot_response
            .hotspots
            .into_iter()
            .map(|hotspot| hotspot.id)
            .collect(),
        cycles: cycle_response.cycles,
    })
    .map_err(|error| invalid(format!("serialize indexed impact decorations: {error}")))?;

    Ok([
        ("summary", summary),
        ("cycles", cycles),
        ("cycles_cli", cli_cycles),
        ("layers", layers),
        ("layers_cli", cli_layers),
        ("impact", impact),
    ]
    .into_iter()
    .map(|(kind, json)| GlobalProjectionRow {
        content_witness: digest(
            b"elements.structural-cache/global-projection/1\0",
            &[snapshot_id.as_bytes(), kind.as_bytes(), &json],
        ),
        kind: kind.into(),
        json,
    })
    .collect::<Vec<_>>())
}

impl PreparedSnapshot {
    #[allow(clippy::too_many_lines)] // preparation keeps all deterministic row derivation together
    fn prepare(
        input: &SnapshotInput,
        previous_snapshot: Option<&SnapshotSummary>,
        parent_snapshot_id: Option<&str>,
        previous_rows: Option<&ExistingSnapshotRows>,
        scope: &RefreshScope,
    ) -> Result<Self, CacheError> {
        validate_input(input)?;
        let full_rows = scope.full || scope.compacted_lineage || previous_rows.is_none();
        let parent_ids = input
            .scaffold_records
            .iter()
            .filter_map(|record| match record {
                Record::Containment(value) if value.is_primary => {
                    Some((value.child.clone(), value.parent.clone()))
                }
                _ => None,
            })
            .collect::<BTreeMap<_, _>>();
        let element_ids = input
            .scaffold_records
            .iter()
            .filter_map(|record| match record {
                Record::Element(value) => Some(value.common.id.clone()),
                _ => None,
            })
            .collect::<BTreeSet<_>>();
        let element_count = element_ids.len();

        let mut element_rows = Vec::new();
        let mut locator_rows = Vec::new();
        let mut path_rows = Vec::new();
        let mut seen_locators = BTreeSet::new();
        for record in &input.scaffold_records {
            let Record::Element(element) = record else {
                continue;
            };
            let include_row = full_rows || scope.affected_element_ids.contains(&element.common.id);
            let record_json = include_row
                .then(|| serde_json::to_vec(record))
                .transpose()
                .map_err(|error| invalid(error.to_string()))?
                .unwrap_or_default();
            let kind = enum_string(&element.kind)?;
            let locator = element
                .semantic_locator
                .as_ref()
                .map(serde_json::to_string)
                .transpose()
                .map_err(|error| invalid(error.to_string()))?
                .unwrap_or_default();
            let path = element.semantic_locator.as_ref().and_then(|locator| {
                if locator.repo_relative_path.is_empty() {
                    (!locator.package_path.is_empty()).then(|| locator.package_path.clone())
                } else {
                    Some(locator.repo_relative_path.clone())
                }
            });
            if !locator.is_empty() && !seen_locators.insert((locator.clone(), kind.clone())) {
                return Err(invalid(format!(
                    "duplicate semantic locator for element {}",
                    element.common.id
                )));
            }
            if include_row {
                element_rows.push(ElementRow {
                    id: element.common.id.clone(),
                    kind: kind.clone(),
                    name: element.name.clone(),
                    parent_id: parent_ids.get(&element.common.id).cloned(),
                    locator: locator.clone(),
                    path: path.clone(),
                    record_witness: element_row_witness(
                        &element.common.id,
                        &kind,
                        &element.name,
                        parent_ids.get(&element.common.id).map(String::as_str),
                        &locator,
                        path.as_deref(),
                        &record_json,
                    ),
                    record_json,
                });
            }
            if include_row && !locator.is_empty() {
                locator_rows.push(LocatorRow {
                    locator,
                    locator_kind: kind,
                    element_id: element.common.id.clone(),
                });
            }
            if include_row && let Some(path) = path {
                let path_kind = if element
                    .semantic_locator
                    .as_ref()
                    .is_some_and(|locator| !locator.repo_relative_path.is_empty())
                {
                    "repo_relative"
                } else {
                    "package"
                };
                path_rows.push(PathRow {
                    path,
                    path_kind: path_kind.into(),
                    element_id: element.common.id.clone(),
                });
            }
        }
        element_rows.sort_by(|left, right| left.id.cmp(&right.id));
        locator_rows.sort_by(|left, right| {
            (&left.locator, &left.locator_kind, &left.element_id).cmp(&(
                &right.locator,
                &right.locator_kind,
                &right.element_id,
            ))
        });
        path_rows.sort_by(|left, right| {
            (&left.path, &left.path_kind, &left.element_id).cmp(&(
                &right.path,
                &right.path_kind,
                &right.element_id,
            ))
        });

        let mut relationship_records = input
            .scaffold_records
            .iter()
            .filter_map(|record| match record {
                Record::Containment(value) => Some((
                    value.common.id.clone(),
                    value.common.record_type,
                    value.parent.clone(),
                    value.child.clone(),
                    match value.containment_type.as_ref() {
                        Some(value) => enum_string(value).map(Some),
                        None => Ok(None),
                    },
                    record,
                )),
                Record::Dependency(value) => Some((
                    value.common.id.clone(),
                    value.common.record_type,
                    value.source.clone(),
                    value.target.clone(),
                    enum_string(&value.kind).map(Some),
                    record,
                )),
                _ => None,
            })
            .filter(|(_, _, source_id, target_id, _, _)| {
                full_rows
                    || scope.affected_element_ids.contains(source_id)
                    || scope.affected_element_ids.contains(target_id)
            })
            .collect::<Vec<_>>();
        let mut all_relationship_ids = input
            .scaffold_records
            .iter()
            .filter_map(|record| match record {
                Record::Containment(value) => Some(value.common.id.clone()),
                Record::Dependency(value) => Some(value.common.id.clone()),
                _ => None,
            })
            .collect::<Vec<_>>();
        all_relationship_ids.sort();
        let relationship_ordinals = all_relationship_ids
            .into_iter()
            .enumerate()
            .map(|(ordinal, id)| {
                i64::try_from(ordinal)
                    .map(|ordinal| (id, ordinal))
                    .map_err(|_| invalid("relationship ordinal overflow"))
            })
            .collect::<Result<BTreeMap<_, _>, CacheError>>()?;
        relationship_records.sort_by(|left, right| left.0.cmp(&right.0));
        let mut relationship_rows = Vec::new();
        let mut adjacency_rows = Vec::new();
        for (id, record_type, source_id, target_id, type_name, record) in relationship_records {
            let relationship_type = match (record_type, type_name?) {
                (RecordType::Containment | RecordType::Dependency, Some(type_name)) => type_name,
                (RecordType::Containment, None) => "containment".into(),
                (RecordType::Dependency, None) => {
                    return Err(invalid("dependency relationship has no type"));
                }
                _ => return Err(invalid("unsupported structural relationship")),
            };
            let record_json =
                serde_json::to_vec(record).map_err(|error| invalid(error.to_string()))?;
            let source_resolved = element_ids.contains(&source_id);
            let target_resolved = element_ids.contains(&target_id);
            let ordinal = *relationship_ordinals
                .get(&id)
                .ok_or_else(|| invalid("relationship ordinal is missing"))?;
            let record_witness = relationship_row_witness(
                &id,
                &relationship_type,
                &source_id,
                &target_id,
                source_resolved,
                target_resolved,
                ordinal,
                &record_json,
            );
            relationship_rows.push(RelationshipRow {
                id: id.clone(),
                relationship_type,
                source_id: source_id.clone(),
                target_id: target_id.clone(),
                source_resolved,
                target_resolved,
                ordinal,
                record_witness,
                record_json,
            });
            if source_resolved && target_resolved {
                adjacency_rows.push(AdjacencyRow {
                    direction: "forward",
                    source_id: source_id.clone(),
                    target_id: target_id.clone(),
                    relationship_id: id.clone(),
                    ordinal,
                });
                adjacency_rows.push(AdjacencyRow {
                    direction: "reverse",
                    source_id: target_id,
                    target_id: source_id,
                    relationship_id: id,
                    ordinal,
                });
            }
        }

        let source_paths = input
            .source_inputs
            .iter()
            .map(|source| normalize_relative_path(&source.relative_path))
            .collect::<Result<BTreeSet<_>, _>>()?;
        let current_source_keys = input
            .source_inputs
            .iter()
            .map(|source| {
                ExtractionKey::from_snapshot_input(input, source)
                    .map(|key| (key.relative_path.clone(), key.digest()))
            })
            .collect::<Result<BTreeMap<_, _>, CacheError>>()?;
        let mut source_rows = input
            .source_inputs
            .iter()
            .filter(|source| {
                full_rows
                    || normalize_relative_path(&source.relative_path)
                        .is_ok_and(|path| scope.affected_paths.contains(&path))
            })
            .cloned()
            .map(|source| -> Result<SourceRow, CacheError> {
                let key = ExtractionKey::from_snapshot_input(input, &source)?;
                let mut normalized_source = source;
                normalized_source
                    .relative_path
                    .clone_from(&key.relative_path);
                let facts_witness = digest(
                    b"elements.structural-cache/extraction-facts/1\0",
                    &[&normalized_source.facts_json],
                );
                Ok(SourceRow {
                    input: normalized_source,
                    extraction_key: key.digest(),
                    facts_witness,
                })
            })
            .collect::<Result<Vec<_>, CacheError>>()?;
        source_rows.sort_by(|left, right| left.input.relative_path.cmp(&right.input.relative_path));

        let content_witness = snapshot_content_witness(input);
        let snapshot_id = format!(
            "snapshot:{}",
            digest(
                b"elements.structural-cache/snapshot/1\0",
                &[
                    input.project_id.as_bytes(),
                    input.source_content_witness.as_bytes(),
                    input.registry_content_witness.as_bytes(),
                    input.scaffold_content_witness.as_bytes(),
                    input.observation_content_witness.as_bytes(),
                    input.extractor_registry_witness.as_bytes(),
                    input.extractor_config_witness.as_bytes(),
                    input.scaffold_schema_version.as_bytes(),
                    input.observation_schema_version.as_bytes(),
                    content_witness.as_bytes(),
                ],
            )
        );
        let summary = SnapshotSummary {
            snapshot_id,
            project_id: input.project_id.clone(),
            source_content_witness: input.source_content_witness.clone(),
            registry_content_witness: input.registry_content_witness.clone(),
            scaffold_content_witness: input.scaffold_content_witness.clone(),
            scaffold_file_signature: input.scaffold_file_signature.clone(),
            observation_content_witness: input.observation_content_witness.clone(),
            extractor_config_witness: input.extractor_config_witness.clone(),
            content_witness,
            element_count: element_count as u64,
            relationship_count: relationship_ordinals.len() as u64,
            source_input_count: source_paths.len() as u64,
        };
        let global_projections =
            build_global_projections(&input.scaffold_records, &summary.snapshot_id)?;
        let source_languages = input
            .source_inputs
            .iter()
            .map(|source| source.language.clone())
            .collect::<BTreeSet<_>>();
        let global_relationship_resolution = scope.full
            && previous_rows.is_some_and(|previous| {
                previous.elements.keys().collect::<BTreeSet<_>>() != element_ids.iter().collect()
                    || previous.relationships.keys().collect::<BTreeSet<_>>()
                        != relationship_ordinals.keys().collect()
                    || previous_snapshot.is_some_and(|snapshot| {
                        snapshot.project_id != input.project_id
                            || snapshot.registry_content_witness != input.registry_content_witness
                            || snapshot.observation_content_witness
                                != input.observation_content_witness
                            || snapshot.extractor_config_witness != input.extractor_config_witness
                            || previous.extractor_registry_witness.as_deref()
                                != Some(input.extractor_registry_witness.as_str())
                    })
            });
        let (
            source_rows,
            element_rows,
            relationship_rows,
            locator_rows,
            path_rows,
            adjacency_rows,
            tombstones,
            invalidation_scope,
        ) = delta_rows(
            input,
            previous_snapshot,
            previous_rows,
            source_rows,
            element_rows,
            relationship_rows,
            locator_rows,
            path_rows,
            adjacency_rows,
            global_relationship_resolution,
            current_source_keys,
            element_ids.clone(),
            relationship_ordinals.keys().cloned().collect(),
            scope.compacted_lineage,
        );
        Ok(Self {
            summary,
            parent_snapshot_id: (!scope.compacted_lineage)
                .then(|| parent_snapshot_id.map(str::to_owned))
                .flatten(),
            extractor_registry_witness: input.extractor_registry_witness.clone(),
            relationship_identity_witness: relationship_identity_witness(&input.scaffold_records),
            source_rows,
            element_rows,
            relationship_rows,
            locator_rows,
            path_rows,
            adjacency_rows,
            tombstones,
            source_languages,
            invalidation_scope,
            global_relationship_resolution,
            compacted_lineage: scope.compacted_lineage,
            global_projections,
        })
    }
}

#[allow(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    clippy::type_complexity
)]
fn delta_rows(
    input: &SnapshotInput,
    previous_snapshot: Option<&SnapshotSummary>,
    previous: Option<&ExistingSnapshotRows>,
    source_rows: Vec<SourceRow>,
    element_rows: Vec<ElementRow>,
    relationship_rows: Vec<RelationshipRow>,
    locator_rows: Vec<LocatorRow>,
    path_rows: Vec<PathRow>,
    adjacency_rows: Vec<AdjacencyRow>,
    global_relationship_resolution: bool,
    current_source_keys: BTreeMap<String, String>,
    current_element_keys: BTreeSet<String>,
    current_relationship_keys: BTreeSet<String>,
    compacted_lineage: bool,
) -> (
    Vec<SourceRow>,
    Vec<ElementRow>,
    Vec<RelationshipRow>,
    Vec<LocatorRow>,
    Vec<PathRow>,
    Vec<AdjacencyRow>,
    Vec<SnapshotTombstone>,
    InvalidationScope,
) {
    let Some(previous) = previous else {
        return (
            source_rows,
            element_rows,
            relationship_rows,
            locator_rows,
            path_rows,
            adjacency_rows,
            Vec::new(),
            InvalidationScope::None,
        );
    };

    if compacted_lineage {
        return (
            source_rows,
            element_rows,
            relationship_rows,
            locator_rows,
            path_rows,
            adjacency_rows,
            Vec::new(),
            if global_relationship_resolution {
                InvalidationScope::Snapshot
            } else {
                InvalidationScope::File
            },
        );
    }

    let new_source_keys = current_source_keys;
    let changed_source_rows = source_rows
        .into_iter()
        .filter(|row| {
            previous
                .sources
                .get(&row.input.relative_path)
                .is_none_or(|old| {
                    old.extraction_key != row.extraction_key
                        || old.byte_count
                            != i64::try_from(row.input.facts_json.len()).unwrap_or(i64::MAX)
                })
        })
        .collect::<Vec<_>>();

    let new_element_keys = current_element_keys;
    let changed_element_rows = element_rows
        .into_iter()
        .filter(|row| previous.elements.get(&row.id) != Some(&row.record_witness))
        .collect::<Vec<_>>();

    let new_relationship_keys = current_relationship_keys;
    let staged_relationship_rows = relationship_rows
        .into_iter()
        .filter(|row| {
            global_relationship_resolution
                || previous.relationships.get(&row.id) != Some(&row.record_witness)
        })
        .collect::<Vec<_>>();

    let new_locator_keys = locator_rows
        .iter()
        .map(|row| {
            (
                row.locator.clone(),
                row.locator_kind.clone(),
                row.element_id.clone(),
            )
        })
        .collect::<BTreeSet<_>>();
    let staged_locator_rows = locator_rows
        .into_iter()
        .filter(|row| {
            !previous.locators.contains(&(
                row.locator.clone(),
                row.locator_kind.clone(),
                row.element_id.clone(),
            ))
        })
        .collect::<Vec<_>>();

    let new_path_keys = path_rows
        .iter()
        .map(|row| {
            (
                row.path.clone(),
                row.path_kind.clone(),
                row.element_id.clone(),
            )
        })
        .collect::<BTreeSet<_>>();
    let staged_path_rows = path_rows
        .into_iter()
        .filter(|row| {
            !previous.paths.contains(&(
                row.path.clone(),
                row.path_kind.clone(),
                row.element_id.clone(),
            ))
        })
        .collect::<Vec<_>>();

    let new_adjacency_keys = adjacency_rows
        .iter()
        .map(|row| {
            (
                row.direction.to_owned(),
                row.source_id.clone(),
                row.target_id.clone(),
                row.relationship_id.clone(),
                row.ordinal,
            )
        })
        .collect::<BTreeSet<_>>();
    let staged_adjacency_rows = adjacency_rows
        .into_iter()
        .filter(|row| {
            global_relationship_resolution
                || !previous.adjacency.contains(&(
                    row.direction.to_owned(),
                    row.source_id.clone(),
                    row.target_id.clone(),
                    row.relationship_id.clone(),
                    row.ordinal,
                ))
        })
        .collect::<Vec<_>>();

    let mut tombstones = Vec::new();
    for key in previous.sources.keys() {
        if !new_source_keys.contains_key(key) {
            tombstones.push(tombstone("source_inputs", key, "", "", "", ""));
        }
    }
    for key in previous.elements.keys() {
        if !new_element_keys.contains(key) {
            tombstones.push(tombstone("elements", key, "", "", "", ""));
        }
    }
    for key in previous.relationships.keys() {
        if !new_relationship_keys.contains(key) {
            tombstones.push(tombstone("relationships", key, "", "", "", ""));
        }
    }
    for (key1, key2, key3) in previous.locators.difference(&new_locator_keys) {
        tombstones.push(tombstone("locators", key1, key2, key3, "", ""));
    }
    for (key1, key2, key3) in previous.paths.difference(&new_path_keys) {
        tombstones.push(tombstone("paths", key1, key2, key3, "", ""));
    }
    for (direction, source, target, relationship, ordinal) in
        previous.adjacency.difference(&new_adjacency_keys)
    {
        tombstones.push(tombstone(
            "adjacency",
            direction,
            source,
            target,
            relationship,
            &ordinal.to_string(),
        ));
    }

    let global_invalidator = previous_snapshot.is_some_and(|snapshot| {
        snapshot.project_id != input.project_id
            || snapshot.registry_content_witness != input.registry_content_witness
            || snapshot.observation_content_witness != input.observation_content_witness
            || snapshot.extractor_config_witness != input.extractor_config_witness
            || previous.extractor_registry_witness.as_deref()
                != Some(input.extractor_registry_witness.as_str())
    });
    let source_file_changed = input.source_inputs.iter().any(|source| {
        previous
            .sources
            .get(&source.relative_path)
            .is_none_or(|old| {
                old.identity_id != source.identity_id
                    || old.language != source.language
                    || old.content_witness != source.content_witness
                    || old.extractor_version != source.extractor_version
                    || old.config_witness != source.config_witness
                    || old.extraction_key
                        != ExtractionKey::from_snapshot_input(input, source)
                            .map(|key| key.digest())
                            .unwrap_or_default()
                    || old.byte_count != i64::try_from(source.facts_json.len()).unwrap_or(i64::MAX)
            })
    });
    let package_changed = input.source_inputs.iter().any(|source| {
        previous
            .sources
            .get(&source.relative_path)
            .is_some_and(|old| {
                old.context_witness != source.context_witness
                    || old.package_boundary_witness != source.package_boundary_witness
            })
    });
    let any_changed = !changed_source_rows.is_empty()
        || !changed_element_rows.is_empty()
        || !staged_relationship_rows.is_empty()
        || !staged_locator_rows.is_empty()
        || !staged_path_rows.is_empty()
        || !staged_adjacency_rows.is_empty()
        || !tombstones.is_empty();
    let invalidation_scope = if global_invalidator || global_relationship_resolution {
        InvalidationScope::Snapshot
    } else if package_changed {
        InvalidationScope::Package
    } else if source_file_changed || any_changed {
        InvalidationScope::File
    } else {
        InvalidationScope::None
    };

    (
        changed_source_rows,
        changed_element_rows,
        staged_relationship_rows,
        staged_locator_rows,
        staged_path_rows,
        staged_adjacency_rows,
        tombstones,
        invalidation_scope,
    )
}

fn tombstone(
    table_name: &'static str,
    key1: &str,
    key2: &str,
    key3: &str,
    key4: &str,
    key5: &str,
) -> SnapshotTombstone {
    SnapshotTombstone {
        table_name,
        key1: key1.into(),
        key2: key2.into(),
        key3: key3.into(),
        key4: key4.into(),
        key5: key5.into(),
    }
}

#[allow(clippy::too_many_lines)] // the transaction mirrors the reviewed storage table inventory
fn insert_snapshot(
    transaction: &Transaction<'_>,
    prepared: &PreparedSnapshot,
) -> Result<(), CacheError> {
    let snapshot = &prepared.summary;
    transaction.execute(
        "INSERT INTO snapshots (snapshot_id, parent_snapshot_id, project_id, source_content_witness, registry_content_witness, scaffold_content_witness, scaffold_file_signature, observation_content_witness, extractor_config_witness, content_witness, element_count, relationship_count, source_input_count) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13) ON CONFLICT(snapshot_id) DO UPDATE SET scaffold_file_signature = excluded.scaffold_file_signature",
        params![
            snapshot.snapshot_id,
            prepared.parent_snapshot_id,
            snapshot.project_id,
            snapshot.source_content_witness,
            snapshot.registry_content_witness,
            snapshot.scaffold_content_witness,
            snapshot.scaffold_file_signature,
            snapshot.observation_content_witness,
            snapshot.extractor_config_witness,
            snapshot.content_witness,
            i64::try_from(snapshot.element_count).map_err(|_| invalid("element count overflow"))?,
            i64::try_from(snapshot.relationship_count)
                .map_err(|_| invalid("relationship count overflow"))?,
            i64::try_from(snapshot.source_input_count)
                .map_err(|_| invalid("source input count overflow"))?,
        ],
    )?;
    for row in &prepared.source_rows {
        transaction.execute(
            "INSERT OR IGNORE INTO source_inputs (snapshot_id, relative_path, identity_id, language, content_witness, context_witness, extractor_version, config_witness, package_boundary_witness, extraction_key, byte_count) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
            params![
                snapshot.snapshot_id,
                row.input.relative_path,
                row.input.identity_id,
                row.input.language,
                row.input.content_witness,
                row.input.context_witness,
                row.input.extractor_version,
                row.input.config_witness,
                row.input.package_boundary_witness,
                row.extraction_key,
                i64::try_from(row.input.facts_json.len()).map_err(|_| invalid("facts byte count overflow"))?,
            ],
        )?;
        transaction.execute(
            "INSERT INTO extraction_cache (extraction_key, relative_path, identity_id, language, content_witness, context_witness, extractor_version, config_witness, package_boundary_witness, facts_json, facts_content_witness, byte_count) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12) ON CONFLICT(extraction_key) DO UPDATE SET facts_json = excluded.facts_json, facts_content_witness = excluded.facts_content_witness, byte_count = excluded.byte_count",
            params![
                row.extraction_key,
                row.input.relative_path,
                row.input.identity_id,
                row.input.language,
                row.input.content_witness,
                row.input.context_witness,
                row.input.extractor_version,
                row.input.config_witness,
                row.input.package_boundary_witness,
                row.input.facts_json,
                row.facts_witness,
                i64::try_from(row.input.facts_json.len()).map_err(|_| invalid("facts byte count overflow"))?,
            ],
        )?;
    }
    for row in &prepared.element_rows {
        transaction.execute(
            "INSERT OR IGNORE INTO elements (snapshot_id, element_id, kind, name, parent_id, locator, path, source_content_witness, record_content_witness, record_json) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![
                snapshot.snapshot_id,
                row.id,
                row.kind,
                row.name,
                row.parent_id,
                row.locator,
                row.path,
                snapshot.source_content_witness,
                row.record_witness,
                row.record_json,
            ],
        )?;
    }
    for row in &prepared.relationship_rows {
        transaction.execute(
            "INSERT OR IGNORE INTO relationships (snapshot_id, relationship_id, relationship_type, source_id, target_id, source_resolved, target_resolved, ordinal, record_content_witness, record_json) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![
                snapshot.snapshot_id,
                row.id,
                row.relationship_type,
                row.source_id,
                row.target_id,
                i64::from(row.source_resolved),
                i64::from(row.target_resolved),
                row.ordinal,
                row.record_witness,
                row.record_json,
            ],
        )?;
    }
    for row in &prepared.locator_rows {
        transaction.execute(
            "INSERT OR IGNORE INTO locators (snapshot_id, locator, locator_kind, element_id) VALUES (?1, ?2, ?3, ?4)",
            params![snapshot.snapshot_id, row.locator, row.locator_kind, row.element_id],
        )?;
    }
    for row in &prepared.path_rows {
        transaction.execute(
            "INSERT OR IGNORE INTO paths (snapshot_id, path, path_kind, element_id) VALUES (?1, ?2, ?3, ?4)",
            params![
                snapshot.snapshot_id,
                row.path,
                row.path_kind,
                row.element_id
            ],
        )?;
    }
    for row in &prepared.adjacency_rows {
        transaction.execute(
            "INSERT OR IGNORE INTO adjacency (snapshot_id, direction, source_id, target_id, relationship_id, ordinal) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![snapshot.snapshot_id, row.direction, row.source_id, row.target_id, row.relationship_id, row.ordinal],
        )?;
    }
    for row in &prepared.global_projections {
        transaction.execute(
            "INSERT OR REPLACE INTO global_projections (snapshot_id, projection_kind, content_witness, projection_json) VALUES (?1, ?2, ?3, ?4)",
            params![snapshot.snapshot_id, row.kind, row.content_witness, row.json],
        )?;
    }
    for row in &prepared.tombstones {
        transaction.execute(
            "INSERT OR IGNORE INTO snapshot_tombstones (snapshot_id, table_name, key1, key2, key3, key4, key5) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                snapshot.snapshot_id,
                row.table_name,
                row.key1,
                row.key2,
                row.key3,
                row.key4,
                row.key5,
            ],
        )?;
    }
    let metadata = [
        ("schema_version", "text", CACHE_SCHEMA_NAME),
        (
            "application_id",
            "integer",
            &CACHE_APPLICATION_ID.to_string(),
        ),
        ("producer_version", "text", env!("CARGO_PKG_VERSION")),
        ("sqlite_version", "text", rusqlite::version()),
        ("project_id", "text", snapshot.project_id.as_str()),
        (
            "extractor_registry_witness",
            "witness",
            prepared.extractor_registry_witness.as_str(),
        ),
        (
            "relationship_identity_witness",
            "witness",
            prepared.relationship_identity_witness.as_str(),
        ),
        (
            "selected_snapshot_id",
            "snapshot_id",
            snapshot.snapshot_id.as_str(),
        ),
        (
            "source_languages",
            "text",
            &prepared
                .source_languages
                .iter()
                .cloned()
                .collect::<Vec<_>>()
                .join(","),
        ),
    ];
    for (key, value_kind, value) in metadata {
        transaction.execute(
            "INSERT INTO cache_meta (key, value_kind, value) VALUES (?1, ?2, ?3) ON CONFLICT(key) DO UPDATE SET value_kind = excluded.value_kind, value = excluded.value",
            params![key, value_kind, value],
        )?;
    }
    transaction.execute(
        "INSERT INTO cache_meta (key, value_kind, value) VALUES ('selected_content_witness', 'witness', ?1) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        params![snapshot.content_witness],
    )?;
    transaction.execute("DELETE FROM selected_snapshot", [])?;
    transaction.execute(
        "INSERT INTO selected_snapshot (slot, snapshot_id, content_witness) VALUES (1, ?1, ?2)",
        params![snapshot.snapshot_id, snapshot.content_witness],
    )?;
    if prepared.compacted_lineage {
        transaction.execute(
            "DELETE FROM snapshots WHERE snapshot_id NOT IN (WITH RECURSIVE retained(snapshot_id) AS (SELECT snapshot_id FROM selected_snapshot WHERE slot = 1 UNION ALL SELECT parent.parent_snapshot_id FROM snapshots AS parent JOIN retained ON parent.snapshot_id = retained.snapshot_id WHERE parent.parent_snapshot_id IS NOT NULL) SELECT snapshot_id FROM retained)",
            [],
        )?;
    }
    Ok(())
}

fn validate_input(input: &SnapshotInput) -> Result<(), CacheError> {
    validate_input_header(input)?;
    let mut normalized_paths = BTreeSet::new();
    for source in &input.source_inputs {
        let key = ExtractionKey::from_snapshot_input(input, source)?;
        if !normalized_paths.insert(key.relative_path) {
            return Err(invalid(
                "source relative_path must be unique after normalization",
            ));
        }
        if source.facts_json.len() > MAX_EXTRACTION_FACTS_BYTES {
            return Err(invalid(format!(
                "source {} extraction facts exceed {MAX_EXTRACTION_FACTS_BYTES} bytes",
                source.relative_path
            )));
        }
        serde_json::from_slice::<serde_json::Value>(&source.facts_json).map_err(|error| {
            invalid(format!(
                "source {} facts JSON: {error}",
                source.relative_path
            ))
        })?;
    }
    Ok(())
}

fn validate_input_header(input: &SnapshotInput) -> Result<(), CacheError> {
    if input.project_id.trim().is_empty() {
        return Err(invalid("project_id must not be empty"));
    }
    for (name, witness) in [
        ("source_content_witness", &input.source_content_witness),
        ("registry_content_witness", &input.registry_content_witness),
        ("scaffold_content_witness", &input.scaffold_content_witness),
        (
            "observation_content_witness",
            &input.observation_content_witness,
        ),
        (
            "extractor_registry_witness",
            &input.extractor_registry_witness,
        ),
        ("extractor_config_witness", &input.extractor_config_witness),
    ] {
        ContentWitness::new(witness.clone())
            .map_err(|_| invalid(format!("{name} must be a lowercase sha256 witness")))?;
    }
    if input.scaffold_schema_version.trim().is_empty()
        || input.observation_schema_version.trim().is_empty()
    {
        return Err(invalid("authority schema versions must not be empty"));
    }
    Ok(())
}

fn validate_key_witnesses(input: &SnapshotInput, source: &SourceInput) -> Result<(), CacheError> {
    for (name, witness) in [
        ("registry_content_witness", &input.registry_content_witness),
        (
            "extractor_registry_witness",
            &input.extractor_registry_witness,
        ),
        ("extractor_config_witness", &input.extractor_config_witness),
        ("content_witness", &source.content_witness),
        ("context_witness", &source.context_witness),
        ("config_witness", &source.config_witness),
        ("package_boundary_witness", &source.package_boundary_witness),
    ] {
        ContentWitness::new(witness.clone())
            .map_err(|_| invalid(format!("{name} must be a lowercase sha256 witness")))?;
    }
    Ok(())
}

fn validate_key(key: &ExtractionKey) -> Result<(), CacheError> {
    if key.project_id.trim().is_empty()
        || key.scaffold_schema_version.trim().is_empty()
        || key.observation_schema_version.trim().is_empty()
        || key.language.trim().is_empty()
        || key.extractor_version.trim().is_empty()
    {
        return Err(invalid("extraction key contains an empty required field"));
    }
    if key.identity_id.as_deref().is_some_and(str::is_empty) {
        return Err(invalid(
            "extraction key identity_id must not be empty when present",
        ));
    }
    if normalize_relative_path(&key.relative_path)? != key.relative_path {
        return Err(invalid("extraction key relative_path must be normalized"));
    }
    for (name, witness) in [
        ("registry_content_witness", &key.registry_content_witness),
        (
            "extractor_registry_witness",
            &key.extractor_registry_witness,
        ),
        ("extractor_config_witness", &key.extractor_config_witness),
        ("content_witness", &key.content_witness),
        ("context_witness", &key.context_witness),
        ("config_witness", &key.config_witness),
        ("package_boundary_witness", &key.package_boundary_witness),
    ] {
        ContentWitness::new(witness.clone())
            .map_err(|_| invalid(format!("{name} must be a lowercase sha256 witness")))?;
    }
    Ok(())
}

fn normalize_relative_path(path: &str) -> Result<String, CacheError> {
    let path = path.replace('\\', "/");
    if path.is_empty()
        || path.starts_with('/')
        || path.starts_with("//")
        || path.as_bytes().get(1) == Some(&b':')
    {
        return Err(invalid(
            "source relative_path must be a normalized relative path",
        ));
    }
    let mut components = Vec::new();
    for component in Path::new(&path).components() {
        match component {
            std::path::Component::Normal(value) => {
                let value = value
                    .to_str()
                    .ok_or_else(|| invalid("source relative_path must be valid UTF-8"))?;
                if value.contains(':') {
                    return Err(invalid("source relative_path must not contain a prefix"));
                }
                components.push(value);
            }
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir
            | std::path::Component::RootDir
            | std::path::Component::Prefix(_) => {
                return Err(invalid(
                    "source relative_path must not contain parent or root components",
                ));
            }
        }
    }
    if components.is_empty() {
        return Err(invalid("source relative_path must not be empty"));
    }
    Ok(components.join("/"))
}

fn validate_facts(facts_json: &[u8]) -> Result<String, CacheError> {
    if facts_json.len() > MAX_EXTRACTION_FACTS_BYTES {
        return Err(invalid(format!(
            "extraction facts exceed {MAX_EXTRACTION_FACTS_BYTES} bytes"
        )));
    }
    serde_json::from_slice::<serde_json::Value>(facts_json)
        .map_err(|error| invalid(format!("extraction facts JSON: {error}")))?;
    Ok(digest(
        b"elements.structural-cache/extraction-facts/1\0",
        &[facts_json],
    ))
}

fn validate_cached_facts(
    facts_json: &[u8],
    facts_content_witness: &str,
    byte_count: i64,
) -> Result<(), CacheError> {
    let expected_byte_count = i64::try_from(facts_json.len())
        .map_err(|_| CacheError::Corrupt("cached facts byte count overflow".into()))?;
    if byte_count < 0 || byte_count != expected_byte_count {
        return Err(CacheError::Corrupt(
            "cached facts byte count does not match facts_json".into(),
        ));
    }
    let expected_witness = validate_facts(facts_json)
        .map_err(|error| CacheError::Corrupt(format!("cached extraction facts: {error}")))?;
    if facts_content_witness != expected_witness {
        return Err(CacheError::Corrupt(
            "cached facts content witness does not match facts_json".into(),
        ));
    }
    ContentWitness::new(facts_content_witness.to_owned())
        .map_err(|_| CacheError::Corrupt("cached facts content witness is invalid".into()))?;
    Ok(())
}

fn snapshot_content_witness(input: &SnapshotInput) -> String {
    digest(
        b"elements.structural-cache/content/2\0",
        &[
            input.project_id.as_bytes(),
            input.source_content_witness.as_bytes(),
            input.registry_content_witness.as_bytes(),
            input.scaffold_content_witness.as_bytes(),
            input.observation_content_witness.as_bytes(),
            input.extractor_registry_witness.as_bytes(),
            input.extractor_config_witness.as_bytes(),
            input.scaffold_schema_version.as_bytes(),
            input.observation_schema_version.as_bytes(),
        ],
    )
}

fn relationship_identity_witness(records: &[Record]) -> String {
    let mut ids = records
        .iter()
        .filter_map(|record| match record {
            Record::Containment(value) => Some(value.common.id.as_bytes()),
            Record::Dependency(value) => Some(value.common.id.as_bytes()),
            _ => None,
        })
        .collect::<Vec<_>>();
    ids.sort_unstable();
    digest(
        b"elements.structural-cache/relationship-identities/1\0",
        &ids,
    )
}

fn load_snapshot(
    connection: &Connection,
    snapshot_id: &str,
) -> Result<SnapshotSummary, CacheError> {
    connection
        .query_row(
            "SELECT snapshot_id, project_id, source_content_witness, registry_content_witness, scaffold_content_witness, scaffold_file_signature, observation_content_witness, extractor_config_witness, content_witness, element_count, relationship_count, source_input_count FROM snapshots WHERE snapshot_id = ?1",
            params![snapshot_id],
            |row| {
                Ok(SnapshotSummary {
                    snapshot_id: row.get(0)?,
                    project_id: row.get(1)?,
                    source_content_witness: row.get(2)?,
                    registry_content_witness: row.get(3)?,
                    scaffold_content_witness: row.get(4)?,
                    scaffold_file_signature: row.get(5)?,
                    observation_content_witness: row.get(6)?,
                    extractor_config_witness: row.get(7)?,
                    content_witness: row.get(8)?,
                    element_count: nonnegative_count(row.get::<_, i64>(9)?, 9)?,
                    relationship_count: nonnegative_count(row.get::<_, i64>(10)?, 10)?,
                    source_input_count: nonnegative_count(row.get::<_, i64>(11)?, 11)?,
                })
            },
        )
        .optional()?
        .ok_or_else(|| CacheError::Corrupt(format!("selected snapshot {snapshot_id:?} is missing")))
}

#[allow(clippy::too_many_lines)] // each required metadata invariant is explicit and auditable
fn validate_metadata(connection: &Connection) -> Result<(), CacheError> {
    let required = [
        "schema_version",
        "application_id",
        "producer_version",
        "sqlite_version",
        "project_id",
        "extractor_registry_witness",
        "selected_snapshot_id",
    ];
    let present = connection
        .prepare("SELECT key FROM cache_meta")?
        .query_map([], |row| row.get::<_, String>(0))?
        .collect::<Result<BTreeSet<_>, _>>()?;
    if present.is_empty() {
        let has_rows: bool = connection.query_row(
            "SELECT EXISTS(SELECT 1 FROM snapshots UNION ALL SELECT 1 FROM selected_snapshot)",
            [],
            |row| row.get(0),
        )?;
        if has_rows {
            return Err(CacheError::Corrupt(
                "cache has snapshot rows but no metadata".into(),
            ));
        }
        return Ok(());
    }
    for key in required {
        if !present.contains(key) {
            return Err(CacheError::Incompatible(format!(
                "cache_meta is missing {key:?}"
            )));
        }
    }
    let values = connection
        .prepare("SELECT key, value_kind, value FROM cache_meta")?
        .query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                (row.get::<_, String>(1)?, row.get::<_, String>(2)?),
            ))
        })?
        .collect::<Result<BTreeMap<_, _>, _>>()?;
    for (key, (value_kind, _)) in &values {
        let expected = match key.as_str() {
            "schema_version" | "producer_version" | "sqlite_version" | "project_id"
            | "source_languages" => "text",
            "application_id" => "integer",
            "extractor_registry_witness"
            | "relationship_identity_witness"
            | "selected_content_witness" => "witness",
            "selected_snapshot_id" => "snapshot_id",
            _ => {
                return Err(CacheError::Incompatible(format!(
                    "cache_meta contains unknown key {key:?}"
                )));
            }
        };
        if value_kind != expected {
            return Err(CacheError::Corrupt(format!(
                "metadata key {key:?} has value_kind {value_kind:?}, expected {expected:?}"
            )));
        }
    }
    let schema: String = connection.query_row(
        "SELECT value FROM cache_meta WHERE key = 'schema_version'",
        [],
        |row| row.get(0),
    )?;
    if schema != CACHE_SCHEMA_NAME {
        return Err(CacheError::Incompatible(format!(
            "metadata schema_version is {schema:?}, expected {CACHE_SCHEMA_NAME:?}"
        )));
    }
    let application_id: String = connection.query_row(
        "SELECT value FROM cache_meta WHERE key = 'application_id'",
        [],
        |row| row.get(0),
    )?;
    if application_id != CACHE_APPLICATION_ID.to_string() {
        return Err(CacheError::Corrupt(format!(
            "metadata application_id is {application_id:?}"
        )));
    }
    let registry_witness: String = connection.query_row(
        "SELECT value FROM cache_meta WHERE key = 'extractor_registry_witness'",
        [],
        |row| row.get(0),
    )?;
    ContentWitness::new(registry_witness).map_err(|_| {
        CacheError::Corrupt("metadata extractor registry witness is invalid".into())
    })?;
    let selected_id: String = connection.query_row(
        "SELECT value FROM cache_meta WHERE key = 'selected_snapshot_id'",
        [],
        |row| row.get(0),
    )?;
    let selected = connection
        .query_row(
            "SELECT snapshot_id, content_witness FROM selected_snapshot WHERE slot = 1",
            [],
            |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?)),
        )
        .optional()?;
    if selected.as_ref().is_some_and(|(id, _)| id != &selected_id) {
        return Err(CacheError::Corrupt(
            "selected snapshot metadata disagrees with selection".into(),
        ));
    }
    if selected.is_none() {
        return Err(CacheError::Corrupt(
            "metadata names a snapshot but selection is empty".into(),
        ));
    }
    let summary = load_snapshot(connection, &selected_id)?;
    if selected
        .as_ref()
        .is_some_and(|(_, witness)| witness != &summary.content_witness)
    {
        return Err(CacheError::Corrupt(
            "selected snapshot content witness mismatch".into(),
        ));
    }
    if let Some((_, value)) = values.get("selected_content_witness")
        && value != &summary.content_witness
    {
        return Err(CacheError::Corrupt(
            "metadata selected content witness mismatch".into(),
        ));
    }
    Ok(())
}

#[allow(clippy::too_many_lines)] // SQL is kept in one auditable schema declaration
fn create_schema(connection: &Connection) -> Result<(), CacheError> {
    connection.execute_batch(
        "PRAGMA foreign_keys = ON;
         CREATE TABLE cache_meta (key TEXT PRIMARY KEY NOT NULL, value_kind TEXT NOT NULL, value TEXT NOT NULL);
         CREATE TABLE snapshots (
           snapshot_id TEXT PRIMARY KEY NOT NULL,
           parent_snapshot_id TEXT REFERENCES snapshots(snapshot_id),
           project_id TEXT NOT NULL,
           source_content_witness TEXT NOT NULL,
           registry_content_witness TEXT NOT NULL,
           scaffold_content_witness TEXT NOT NULL,
           scaffold_file_signature TEXT NOT NULL,
           observation_content_witness TEXT NOT NULL,
           extractor_config_witness TEXT NOT NULL,
           content_witness TEXT NOT NULL,
           element_count INTEGER NOT NULL CHECK (element_count >= 0),
           relationship_count INTEGER NOT NULL CHECK (relationship_count >= 0),
           source_input_count INTEGER NOT NULL CHECK (source_input_count >= 0)
         );
         CREATE TABLE selected_snapshot (
           slot INTEGER PRIMARY KEY NOT NULL CHECK (slot = 1),
           snapshot_id TEXT NOT NULL REFERENCES snapshots(snapshot_id),
           content_witness TEXT NOT NULL
         );
         CREATE TABLE snapshot_tombstones (
           snapshot_id TEXT NOT NULL REFERENCES snapshots(snapshot_id) ON DELETE CASCADE,
           table_name TEXT NOT NULL,
           key1 TEXT NOT NULL,
           key2 TEXT NOT NULL,
           key3 TEXT NOT NULL,
           key4 TEXT NOT NULL,
           key5 TEXT NOT NULL,
           PRIMARY KEY (snapshot_id, table_name, key1, key2, key3, key4, key5)
         );
         CREATE INDEX idx_snapshot_tombstones_lookup ON snapshot_tombstones(snapshot_id, table_name, key1, key2, key3, key4, key5);
         CREATE TABLE source_inputs (
           snapshot_id TEXT NOT NULL REFERENCES snapshots(snapshot_id) ON DELETE CASCADE,
           relative_path TEXT NOT NULL,
           identity_id TEXT,
           language TEXT NOT NULL,
           content_witness TEXT NOT NULL,
           context_witness TEXT NOT NULL,
           extractor_version TEXT NOT NULL,
           config_witness TEXT NOT NULL,
           package_boundary_witness TEXT NOT NULL,
           extraction_key TEXT NOT NULL,
           byte_count INTEGER NOT NULL CHECK (byte_count >= 0),
           PRIMARY KEY (snapshot_id, relative_path)
         );
         CREATE TABLE extraction_cache (
           extraction_key TEXT PRIMARY KEY NOT NULL,
           relative_path TEXT NOT NULL,
           identity_id TEXT,
           language TEXT NOT NULL,
           content_witness TEXT NOT NULL,
           context_witness TEXT NOT NULL,
           extractor_version TEXT NOT NULL,
           config_witness TEXT NOT NULL,
           package_boundary_witness TEXT NOT NULL,
           facts_json BLOB NOT NULL,
           facts_content_witness TEXT NOT NULL,
           byte_count INTEGER NOT NULL CHECK (byte_count >= 0)
         );
         CREATE TABLE elements (
           snapshot_id TEXT NOT NULL REFERENCES snapshots(snapshot_id) ON DELETE CASCADE,
           element_id TEXT NOT NULL,
           kind TEXT NOT NULL,
           name TEXT NOT NULL,
           parent_id TEXT,
           locator TEXT NOT NULL,
           path TEXT,
           source_content_witness TEXT NOT NULL,
           record_content_witness TEXT NOT NULL,
           record_json BLOB NOT NULL,
           PRIMARY KEY (snapshot_id, element_id)
         );
         CREATE INDEX idx_elements_parent_name ON elements(snapshot_id, parent_id, name, element_id);
         CREATE INDEX idx_elements_kind_name ON elements(snapshot_id, kind, name);
         CREATE INDEX idx_elements_path ON elements(snapshot_id, path);
         CREATE TABLE relationships (
           snapshot_id TEXT NOT NULL REFERENCES snapshots(snapshot_id) ON DELETE CASCADE,
           relationship_id TEXT NOT NULL,
           relationship_type TEXT NOT NULL,
           source_id TEXT NOT NULL,
           target_id TEXT NOT NULL,
           source_resolved INTEGER NOT NULL CHECK (source_resolved IN (0, 1)),
           target_resolved INTEGER NOT NULL CHECK (target_resolved IN (0, 1)),
           ordinal INTEGER NOT NULL,
           record_content_witness TEXT NOT NULL,
           record_json BLOB NOT NULL,
           PRIMARY KEY (snapshot_id, relationship_id)
         );
         CREATE INDEX idx_relationships_source ON relationships(snapshot_id, source_id, relationship_type, target_id);
         CREATE INDEX idx_relationships_target ON relationships(snapshot_id, target_id, relationship_type, source_id);
         CREATE TABLE locators (
           snapshot_id TEXT NOT NULL REFERENCES snapshots(snapshot_id) ON DELETE CASCADE,
           locator TEXT NOT NULL,
           locator_kind TEXT NOT NULL,
           element_id TEXT NOT NULL,
           PRIMARY KEY (snapshot_id, locator, locator_kind),
           FOREIGN KEY (snapshot_id, element_id) REFERENCES elements(snapshot_id, element_id) ON DELETE CASCADE
         );
         CREATE INDEX idx_locators_element ON locators(snapshot_id, element_id);
         CREATE TABLE paths (
           snapshot_id TEXT NOT NULL REFERENCES snapshots(snapshot_id) ON DELETE CASCADE,
           path TEXT NOT NULL,
           path_kind TEXT NOT NULL,
           element_id TEXT NOT NULL,
           PRIMARY KEY (snapshot_id, path, path_kind, element_id),
           FOREIGN KEY (snapshot_id, element_id) REFERENCES elements(snapshot_id, element_id) ON DELETE CASCADE
         );
         CREATE INDEX idx_paths_element ON paths(snapshot_id, element_id);
         CREATE TABLE adjacency (
           snapshot_id TEXT NOT NULL REFERENCES snapshots(snapshot_id) ON DELETE CASCADE,
           direction TEXT NOT NULL CHECK (direction IN ('forward', 'reverse')),
           source_id TEXT NOT NULL,
           target_id TEXT NOT NULL,
           relationship_id TEXT NOT NULL,
           ordinal INTEGER NOT NULL,
           PRIMARY KEY (snapshot_id, direction, source_id, ordinal, relationship_id, target_id),
           FOREIGN KEY (snapshot_id, relationship_id) REFERENCES relationships(snapshot_id, relationship_id) ON DELETE CASCADE
         );
         CREATE INDEX idx_adjacency_forward ON adjacency(snapshot_id, direction, source_id, ordinal, target_id);
         CREATE INDEX idx_adjacency_target ON adjacency(snapshot_id, direction, target_id, ordinal, source_id);
         CREATE TABLE global_projections (
           snapshot_id TEXT NOT NULL REFERENCES snapshots(snapshot_id) ON DELETE CASCADE,
           projection_kind TEXT NOT NULL,
           content_witness TEXT NOT NULL,
           projection_json BLOB NOT NULL,
           PRIMARY KEY (snapshot_id, projection_kind)
         );
         CREATE VIEW snapshot_lineage AS
           WITH RECURSIVE lineage(root_snapshot_id, snapshot_id, depth, visited) AS (
             SELECT snapshot_id, snapshot_id, 0, '|' || snapshot_id || '|'
             FROM snapshots
             UNION ALL
             SELECT lineage.root_snapshot_id, parent.snapshot_id, lineage.depth + 1,
                    lineage.visited || parent.snapshot_id || '|'
             FROM lineage
             JOIN snapshots AS child ON child.snapshot_id = lineage.snapshot_id
             JOIN snapshots AS parent ON parent.snapshot_id = child.parent_snapshot_id
             WHERE instr(lineage.visited, '|' || parent.snapshot_id || '|') = 0
           )
           SELECT root_snapshot_id, snapshot_id, depth FROM lineage;
         CREATE VIEW visible_source_inputs AS
           WITH candidates AS (
             SELECT l.root_snapshot_id AS snapshot_id, s.relative_path, s.identity_id,
                    s.language, s.content_witness, s.context_witness,
                    s.extractor_version, s.config_witness, s.package_boundary_witness,
                    s.extraction_key, s.byte_count, l.depth
             FROM snapshot_lineage AS l
             JOIN source_inputs AS s ON s.snapshot_id = l.snapshot_id
             WHERE NOT EXISTS (
               SELECT 1 FROM snapshot_lineage AS blocked
               JOIN snapshot_tombstones AS t ON t.snapshot_id = blocked.snapshot_id
               WHERE blocked.root_snapshot_id = l.root_snapshot_id
                 AND blocked.depth <= l.depth AND t.table_name = 'source_inputs'
                 AND t.key1 = s.relative_path
             )
           ), ranked AS (
             SELECT candidates.*, row_number() OVER (
               PARTITION BY snapshot_id, relative_path ORDER BY depth
             ) AS candidate_rank FROM candidates
           )
           SELECT snapshot_id, relative_path, identity_id, language, content_witness,
                  context_witness, extractor_version, config_witness,
                  package_boundary_witness, extraction_key, byte_count
           FROM ranked WHERE candidate_rank = 1;
         CREATE VIEW visible_elements AS
           WITH candidates AS (
             SELECT l.root_snapshot_id AS snapshot_id, e.element_id, e.kind, e.name,
                    e.parent_id, e.locator, e.path, e.source_content_witness,
                    e.record_content_witness, e.record_json, l.depth
             FROM snapshot_lineage AS l JOIN elements AS e ON e.snapshot_id = l.snapshot_id
             WHERE NOT EXISTS (
               SELECT 1 FROM snapshot_lineage AS blocked
               JOIN snapshot_tombstones AS t ON t.snapshot_id = blocked.snapshot_id
               WHERE blocked.root_snapshot_id = l.root_snapshot_id
                 AND blocked.depth <= l.depth AND t.table_name = 'elements'
                 AND t.key1 = e.element_id
             )
           ), ranked AS (
             SELECT candidates.*, row_number() OVER (
               PARTITION BY snapshot_id, element_id ORDER BY depth
             ) AS candidate_rank FROM candidates
           )
           SELECT snapshot_id, element_id, kind, name, parent_id, locator, path,
                  source_content_witness, record_content_witness, record_json
           FROM ranked WHERE candidate_rank = 1;
         CREATE VIEW visible_relationships AS
           WITH candidates AS (
             SELECT l.root_snapshot_id AS snapshot_id, r.relationship_id,
                    r.relationship_type, r.source_id, r.target_id,
                    r.source_resolved, r.target_resolved, r.ordinal,
                    r.record_content_witness, r.record_json, l.depth
             FROM snapshot_lineage AS l
             JOIN relationships AS r ON r.snapshot_id = l.snapshot_id
             WHERE NOT EXISTS (
               SELECT 1 FROM snapshot_lineage AS blocked
               JOIN snapshot_tombstones AS t ON t.snapshot_id = blocked.snapshot_id
               WHERE blocked.root_snapshot_id = l.root_snapshot_id
                 AND blocked.depth <= l.depth AND t.table_name = 'relationships'
                 AND t.key1 = r.relationship_id
             )
           ), ranked AS (
             SELECT candidates.*, row_number() OVER (
               PARTITION BY snapshot_id, relationship_id ORDER BY depth
             ) AS candidate_rank FROM candidates
           )
           SELECT snapshot_id, relationship_id, relationship_type, source_id, target_id,
                  source_resolved, target_resolved, ordinal, record_content_witness,
                  record_json FROM ranked WHERE candidate_rank = 1;
         CREATE VIEW visible_locators AS
           WITH candidates AS (
             SELECT l.root_snapshot_id AS snapshot_id, x.locator, x.locator_kind,
                    x.element_id, l.depth
             FROM snapshot_lineage AS l JOIN locators AS x ON x.snapshot_id = l.snapshot_id
             WHERE NOT EXISTS (
               SELECT 1 FROM snapshot_lineage AS blocked
               JOIN snapshot_tombstones AS t ON t.snapshot_id = blocked.snapshot_id
               WHERE blocked.root_snapshot_id = l.root_snapshot_id
                 AND blocked.depth <= l.depth AND t.table_name = 'locators'
                 AND t.key1 = x.locator AND t.key2 = x.locator_kind
                 AND t.key3 = x.element_id
             )
           ), ranked AS (
             SELECT candidates.*, row_number() OVER (
               PARTITION BY snapshot_id, locator, locator_kind ORDER BY depth
             ) AS candidate_rank FROM candidates
           )
           SELECT snapshot_id, locator, locator_kind, element_id
           FROM ranked WHERE candidate_rank = 1;
         CREATE VIEW visible_paths AS
           WITH candidates AS (
             SELECT l.root_snapshot_id AS snapshot_id, x.path, x.path_kind,
                    x.element_id, l.depth
             FROM snapshot_lineage AS l JOIN paths AS x ON x.snapshot_id = l.snapshot_id
             WHERE NOT EXISTS (
               SELECT 1 FROM snapshot_lineage AS blocked
               JOIN snapshot_tombstones AS t ON t.snapshot_id = blocked.snapshot_id
               WHERE blocked.root_snapshot_id = l.root_snapshot_id
                 AND blocked.depth <= l.depth AND t.table_name = 'paths'
                 AND t.key1 = x.path AND t.key2 = x.path_kind
                 AND t.key3 = x.element_id
             )
           ), ranked AS (
             SELECT candidates.*, row_number() OVER (
               PARTITION BY snapshot_id, path, path_kind, element_id ORDER BY depth
             ) AS candidate_rank FROM candidates
           )
           SELECT snapshot_id, path, path_kind, element_id
           FROM ranked WHERE candidate_rank = 1;
         CREATE VIEW visible_adjacency AS
           WITH candidates AS (
             SELECT l.root_snapshot_id AS snapshot_id, x.direction, x.source_id,
                    x.target_id, x.relationship_id, x.ordinal, l.depth
             FROM snapshot_lineage AS l JOIN adjacency AS x ON x.snapshot_id = l.snapshot_id
             WHERE NOT EXISTS (
               SELECT 1 FROM snapshot_lineage AS blocked
               JOIN snapshot_tombstones AS t ON t.snapshot_id = blocked.snapshot_id
               WHERE blocked.root_snapshot_id = l.root_snapshot_id
                 AND blocked.depth <= l.depth AND t.table_name = 'adjacency'
                 AND t.key1 = x.direction AND t.key2 = x.source_id
                 AND t.key3 = x.target_id AND t.key4 = x.relationship_id
                 AND t.key5 = CAST(x.ordinal AS TEXT)
             )
           ), ranked AS (
             SELECT candidates.*, row_number() OVER (
               PARTITION BY snapshot_id, direction, source_id, target_id,
                            relationship_id, ordinal ORDER BY depth
             ) AS candidate_rank FROM candidates
           )
           SELECT snapshot_id, direction, source_id, target_id, relationship_id, ordinal
           FROM ranked WHERE candidate_rank = 1;",
    )?;
    Ok(())
}

fn check_schema_objects(connection: &Connection) -> Result<(), CacheError> {
    let expected = [
        "cache_meta",
        "snapshots",
        "selected_snapshot",
        "snapshot_tombstones",
        "source_inputs",
        "extraction_cache",
        "elements",
        "relationships",
        "locators",
        "paths",
        "adjacency",
        "global_projections",
    ];
    let actual = connection
        .prepare("SELECT name FROM sqlite_master WHERE type = 'table'")?
        .query_map([], |row| row.get::<_, String>(0))?
        .collect::<Result<BTreeSet<_>, _>>()?;
    for name in expected {
        if !actual.contains(name) {
            return Err(CacheError::Corrupt(format!(
                "required table {name:?} is missing"
            )));
        }
    }
    let expected_indexes = [
        "idx_elements_parent_name",
        "idx_elements_kind_name",
        "idx_elements_path",
        "idx_relationships_source",
        "idx_relationships_target",
        "idx_locators_element",
        "idx_paths_element",
        "idx_adjacency_forward",
        "idx_adjacency_target",
        "idx_snapshot_tombstones_lookup",
    ];
    let indexes = connection
        .prepare("SELECT name FROM sqlite_master WHERE type = 'index'")?
        .query_map([], |row| row.get::<_, String>(0))?
        .collect::<Result<BTreeSet<_>, _>>()?;
    for name in expected_indexes {
        if !indexes.contains(name) {
            return Err(CacheError::Corrupt(format!(
                "required index {name:?} is missing"
            )));
        }
    }
    let expected_views = [
        "snapshot_lineage",
        "visible_source_inputs",
        "visible_elements",
        "visible_relationships",
        "visible_locators",
        "visible_paths",
        "visible_adjacency",
    ];
    let views = connection
        .prepare("SELECT name FROM sqlite_master WHERE type = 'view'")?
        .query_map([], |row| row.get::<_, String>(0))?
        .collect::<Result<BTreeSet<_>, _>>()?;
    for name in expected_views {
        if !views.contains(name) {
            return Err(CacheError::Corrupt(format!(
                "required view {name:?} is missing"
            )));
        }
    }
    Ok(())
}

fn validate_observation_jsonl(bytes: &[u8]) -> Result<(), CacheError> {
    let mut records = Vec::<V6Record>::new();
    for (line_number, line) in BufReader::new(bytes).split(b'\n').enumerate() {
        let line = line.map_err(CacheError::Io)?;
        let text = std::str::from_utf8(&line)
            .map_err(|error| invalid(format!("observations line {}: {error}", line_number + 1)))?;
        let text = text.trim();
        if text.is_empty() || text.starts_with('#') || text.starts_with("//") {
            continue;
        }
        let record = decode_v6_record(text)
            .map_err(|error| invalid(format!("observations line {}: {error}", line_number + 1)))?;
        records.push(record);
    }
    let validation = validate_v6_records(&records);
    if validation.has_errors() {
        return Err(invalid(format!(
            "observations validation failed: {} issue(s)",
            validation.issues.len()
        )));
    }
    Ok(())
}

fn enum_string<T: Serialize>(value: &T) -> Result<String, CacheError> {
    serde_json::to_value(value)
        .map_err(|error| invalid(error.to_string()))?
        .as_str()
        .map(str::to_owned)
        .ok_or_else(|| invalid("enum did not serialize as a string"))
}

fn nonnegative_count(value: i64, column: usize) -> rusqlite::Result<u64> {
    u64::try_from(value).map_err(|error| {
        rusqlite::Error::FromSqlConversionFailure(
            column,
            rusqlite::types::Type::Integer,
            Box::new(error),
        )
    })
}

fn digest(domain: &[u8], parts: &[&[u8]]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(domain);
    for part in parts {
        hasher.update((part.len() as u64).to_be_bytes());
        hasher.update(part);
    }
    format!("sha256:{:x}", hasher.finalize())
}

/// Return a metadata-only fingerprint for read-time cache selection.
///
/// The canonical content witness is still computed during refresh and remains
/// part of snapshot identity. This deliberately cheap marker is only used to
/// decide whether opening the scaffold for a canonical fallback is necessary.
fn file_signature(path: &Path) -> Result<String, CacheError> {
    let metadata = fs::metadata(path)?;
    let modified = metadata
        .modified()?
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;

        Ok(format!(
            "metadata-v2:size:{};mtime:{}:{};ctime:{}:{};dev:{};ino:{}",
            metadata.len(),
            modified.as_secs(),
            modified.subsec_nanos(),
            metadata.ctime(),
            metadata.ctime_nsec(),
            metadata.dev(),
            metadata.ino(),
        ))
    }
    #[cfg(not(unix))]
    Ok(format!(
        "metadata-v2-weak:size:{};mtime:{}:{}",
        metadata.len(),
        modified.as_secs(),
        modified.subsec_nanos()
    ))
}

fn file_content_witness(path: &Path, domain: &[u8]) -> Result<String, CacheError> {
    const BUFFER_SIZE: usize = 64 * 1024;

    let mut file = fs::File::open(path)?;
    let expected_length = file.metadata()?.len();
    let mut hasher = Sha256::new();
    hasher.update(domain);
    hasher.update(expected_length.to_be_bytes());
    let mut buffer = vec![0_u8; BUFFER_SIZE];
    let mut actual_length = 0_u64;
    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        actual_length = actual_length
            .checked_add(read as u64)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "file length overflow"))?;
        hasher.update(&buffer[..read]);
    }
    if actual_length != expected_length {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "file changed while computing content witness",
        )
        .into());
    }
    Ok(format!("sha256:{:x}", hasher.finalize()))
}

fn version_at_least(value: &str, minimum: (u32, u32, u32)) -> bool {
    let mut parts = value
        .split('.')
        .map(|part| part.parse::<u32>().unwrap_or(0));
    let actual = (
        parts.next().unwrap_or(0),
        parts.next().unwrap_or(0),
        parts.next().unwrap_or(0),
    );
    actual >= minimum
}

fn sibling_path(path: &Path, purpose: &str) -> PathBuf {
    let sequence = STAGING_SEQUENCE.fetch_add(1, Ordering::Relaxed);
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("elements.structural.sqlite3");
    path.with_file_name(format!(
        ".{name}.{purpose}.{}.{}",
        std::process::id(),
        sequence
    ))
}

fn move_cache_set(from: &Path, to: &Path) -> Result<(), CacheError> {
    for suffix in ["", "-wal", "-shm"] {
        let source = PathBuf::from(format!("{}{}", from.display(), suffix));
        if source.exists() {
            let destination = PathBuf::from(format!("{}{}", to.display(), suffix));
            fs::rename(source, destination)?;
        }
    }
    Ok(())
}

fn invalid(message: impl Into<String>) -> CacheError {
    CacheError::InvalidInput(message.into())
}

fn unavailable(message: impl Into<String>) -> CacheError {
    CacheError::Unavailable(message.into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    type Mutation = (&'static str, fn(&mut ExtractionKey));
    type InvalidationCase = (
        &'static str,
        fn(&mut ExtractionKey),
        InvalidationScope,
        InvalidationReason,
    );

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

    fn input(name: &str) -> SnapshotInput {
        let element: Record = serde_json::from_value(serde_json::json!({
            "record_type": "element",
            "id": format!("element:{name}"),
            "kind": "file",
            "name": name,
            "semantic_locator": {
                "kind": "file",
                "language": "rust",
                "repo_relative_path": format!("src/{name}.rs")
            }
        }))
        .unwrap();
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
            source_inputs: vec![source(&format!("src/{name}.rs"))],
            scaffold_records: vec![element],
        }
    }

    #[test]
    fn create_and_reopen_populated_cache() {
        let root = tempdir().unwrap();
        let path = root.path().join(".elements/elements.structural.sqlite3");
        let mut cache = StructuralCache::open(&path).unwrap();
        let first = cache.refresh(&input("one")).unwrap();
        drop(cache);
        let cache = StructuralCache::open(&path).unwrap();
        assert_eq!(cache.selected_snapshot().unwrap(), Some(first.snapshot));
        assert!(path.exists());
    }

    #[test]
    fn weak_scaffold_signature_requires_matching_content_witness() {
        let root = tempdir().unwrap();
        let path = root.path().join("cache.sqlite3");
        let scaffold = root.path().join("elements.scaffold.jsonl");
        let bytes = (0_u8..=250)
            .cycle()
            .take(128 * 1024 + 17)
            .collect::<Vec<_>>();
        fs::write(&scaffold, &bytes).unwrap();

        let mut input = input("one");
        input.scaffold_file_signature = format!("metadata-v2-weak:size:{}", bytes.len());
        input.scaffold_content_witness = digest(SCAFFOLD_CONTENT_WITNESS_DOMAIN, &[&bytes]);
        let mut cache = StructuralCache::open(&path).unwrap();
        cache.refresh(&input).unwrap();
        assert!(cache.selected_snapshot_matches_scaffold(&scaffold).unwrap());

        fs::write(&scaffold, vec![b'x'; bytes.len()]).unwrap();
        assert!(!cache.selected_snapshot_matches_scaffold(&scaffold).unwrap());
    }

    #[test]
    fn failed_stage_rolls_back_and_keeps_previous_selection() {
        let root = tempdir().unwrap();
        let path = root.path().join("cache.sqlite3");
        let mut cache = StructuralCache::open(&path).unwrap();
        let first = cache.refresh(&input("one")).unwrap().snapshot;
        let mut bad = input("two");
        bad.source_inputs.push(bad.source_inputs[0].clone());
        bad.source_content_witness = witness('7');
        assert!(cache.refresh(&bad).is_err());
        assert_eq!(cache.selected_snapshot().unwrap(), Some(first));
    }

    #[test]
    fn interrupted_write_transaction_rolls_back_and_keeps_previous_selection() {
        let root = tempdir().unwrap();
        let path = root.path().join("cache.sqlite3");
        let mut cache = StructuralCache::open(&path).unwrap();
        let first = cache.refresh(&input("one")).unwrap().snapshot;
        {
            let transaction = cache
                .connection
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .unwrap();
            transaction
                .execute("DELETE FROM selected_snapshot", [])
                .unwrap();
        }
        assert_eq!(cache.selected_snapshot().unwrap(), Some(first));
    }

    #[test]
    fn version_mismatch_is_typed_incompatible() {
        let root = tempdir().unwrap();
        let path = root.path().join("cache.sqlite3");
        StructuralCache::open(&path).unwrap();
        let connection = Connection::open(&path).unwrap();
        connection
            .pragma_update(None, "user_version", 99_i64)
            .unwrap();
        let error = StructuralCache::open(&path).unwrap_err();
        assert_eq!(error.kind(), CacheErrorKind::Incompatible);
    }

    #[test]
    fn integrity_failure_is_typed_corrupt() {
        let root = tempdir().unwrap();
        let path = root.path().join("cache.sqlite3");
        let mut cache = StructuralCache::open(&path).unwrap();
        cache.refresh(&input("one")).unwrap();
        drop(cache);
        let connection = Connection::open(&path).unwrap();
        connection
            .execute(
                "UPDATE selected_snapshot SET content_witness = ?1",
                params![witness('f')],
            )
            .unwrap();
        let error = StructuralCache::open(&path).unwrap_err();
        assert_eq!(error.kind(), CacheErrorKind::Corrupt);
    }

    #[test]
    fn rebuild_after_incompatibility_is_deterministic_and_preserves_old_bytes() {
        let root = tempdir().unwrap();
        let path = root.path().join("cache.sqlite3");
        let mut cache = StructuralCache::open(&path).unwrap();
        let expected = cache.refresh(&input("one")).unwrap().snapshot;
        drop(cache);
        let connection = Connection::open(&path).unwrap();
        connection
            .pragma_update(None, "user_version", 77_i64)
            .unwrap();
        drop(connection);
        let incompatible_bytes = fs::read(&path).unwrap();

        let rebuilt = StructuralCache::rebuild(&path, &input("one")).unwrap();
        assert_eq!(rebuilt.snapshot, expected);
        assert_eq!(
            StructuralCache::open(&path)
                .unwrap()
                .selected_snapshot()
                .unwrap(),
            Some(expected)
        );
        let quarantined = fs::read_dir(root.path())
            .unwrap()
            .filter_map(Result::ok)
            .find(|entry| entry.file_name().to_string_lossy().contains("quarantine"))
            .expect("incompatible cache must be retained for diagnostics");
        assert_eq!(fs::read(quarantined.path()).unwrap(), incompatible_bytes);
    }

    #[test]
    fn schema_contains_contract_tables_and_indexes() {
        let root = tempdir().unwrap();
        let cache = StructuralCache::open(root.path().join("cache.sqlite3")).unwrap();
        let tables: BTreeSet<String> = cache
            .connection
            .prepare("SELECT name FROM sqlite_master WHERE type IN ('table', 'index')")
            .unwrap()
            .query_map([], |row| row.get(0))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        for name in [
            "cache_meta",
            "snapshots",
            "selected_snapshot",
            "source_inputs",
            "extraction_cache",
            "elements",
            "relationships",
            "locators",
            "paths",
            "adjacency",
            "idx_elements_parent_name",
            "idx_adjacency_forward",
        ] {
            assert!(tables.contains(name), "missing {name}");
        }
    }

    #[test]
    fn bounded_query_plans_use_the_contract_indexes() {
        let root = tempdir().unwrap();
        let path = root.path().join("cache.sqlite3");
        let mut input = input("one");
        let second: Record = serde_json::from_value(serde_json::json!({
            "record_type": "element",
            "id": "element:two",
            "kind": "function",
            "name": "two"
        }))
        .unwrap();
        let dependency: Record = serde_json::from_value(serde_json::json!({
            "record_type": "dependency",
            "id": "dependency:one-two",
            "source": "element:one",
            "target": "element:two",
            "kind": "call"
        }))
        .unwrap();
        input.scaffold_records.extend([second, dependency]);
        let mut cache = StructuralCache::open(&path).unwrap();
        let snapshot = cache.refresh(&input).unwrap().snapshot;
        let plan = |sql: &str| -> String {
            cache
                .connection
                .prepare(sql)
                .unwrap()
                .query_map(params![snapshot.snapshot_id], |row| row.get::<_, String>(3))
                .unwrap()
                .collect::<Result<Vec<_>, _>>()
                .unwrap()
                .join(" ")
        };
        let exact = plan(
            "EXPLAIN QUERY PLAN SELECT record_json FROM elements WHERE snapshot_id = ?1 AND element_id = 'element:one'",
        );
        let hierarchy = plan(
            "EXPLAIN QUERY PLAN SELECT element_id, name, kind FROM elements WHERE snapshot_id = ?1 AND parent_id IS NULL ORDER BY name, element_id LIMIT 16",
        );
        let frontier = plan(
            "EXPLAIN QUERY PLAN SELECT target_id, relationship_id, ordinal FROM adjacency WHERE snapshot_id = ?1 AND direction = 'forward' AND source_id = 'element:one' ORDER BY ordinal, target_id LIMIT 16",
        );
        assert!(exact.contains("SEARCH elements USING"), "{exact}");
        assert!(
            hierarchy.contains("idx_elements_parent_name"),
            "{hierarchy}"
        );
        assert!(frontier.contains("idx_adjacency_forward"), "{frontier}");
        assert!(!exact.contains("SCAN elements"));
        assert!(!hierarchy.contains("SCAN elements"));
        assert!(!frontier.contains("SCAN relationships"));
    }

    #[test]
    fn exact_extraction_key_round_trips_typed_facts() {
        let root = tempdir().unwrap();
        let path = root.path().join("cache.sqlite3");
        let input = input("one");
        let mut cache = StructuralCache::open(&path).unwrap();
        cache.refresh(&input).unwrap();

        let key = cache
            .extraction_key(&input, &input.source_inputs[0])
            .unwrap();
        let cached = cache.lookup_extraction(&key).unwrap().unwrap();
        assert_eq!(cached.extraction_key, key.digest());
        assert_eq!(cached.key, key);
        assert_eq!(cached.facts_json, br#"{"facts":[]}"#);
        assert_eq!(
            cached.facts_content_witness,
            digest(
                b"elements.structural-cache/extraction-facts/1\0",
                &[br#"{"facts":[]}"#]
            )
        );
    }

    #[test]
    fn unchanged_files_hit_while_file_and_package_changes_miss_only_their_scope() {
        let root = tempdir().unwrap();
        let path = root.path().join("cache.sqlite3");
        let mut input = input("one");
        let mut second = source("pkg-b/src/two.rs");
        second.package_boundary_witness = witness('e');
        input.source_inputs.push(second);
        let mut cache = StructuralCache::open(&path).unwrap();
        cache.refresh(&input).unwrap();

        let first_key = cache
            .extraction_key(&input, &input.source_inputs[0])
            .unwrap();
        let second_key = cache
            .extraction_key(&input, &input.source_inputs[1])
            .unwrap();
        assert!(cache.lookup_extraction(&first_key).unwrap().is_some());
        assert!(cache.lookup_extraction(&second_key).unwrap().is_some());

        let mut changed_file = first_key.clone();
        changed_file.content_witness = witness('f');
        assert!(cache.lookup_extraction(&changed_file).unwrap().is_none());
        assert!(cache.lookup_extraction(&second_key).unwrap().is_some());

        let mut changed_package = first_key.clone();
        changed_package.package_boundary_witness = witness('b');
        assert!(cache.lookup_extraction(&changed_package).unwrap().is_none());
        assert_eq!(
            changed_package.invalidation_against(&first_key),
            ExtractionInvalidation {
                scope: InvalidationScope::Package,
                reason: InvalidationReason::DependencyContextChanged,
            }
        );
    }

    #[test]
    fn every_key_input_change_is_an_exact_miss_and_global_changes_are_snapshot_scoped() {
        let root = tempdir().unwrap();
        let path = root.path().join("cache.sqlite3");
        let input = input("one");
        let mut cache = StructuralCache::open(&path).unwrap();
        cache.refresh(&input).unwrap();
        let base = cache
            .extraction_key(&input, &input.source_inputs[0])
            .unwrap();

        let mutations: [Mutation; 14] = [
            ("project", |key| key.project_id.push_str("-new")),
            ("registry", |key| {
                key.registry_content_witness = witness('7');
            }),
            ("extractor registry", |key| {
                key.extractor_registry_witness = witness('7');
            }),
            ("extractor config", |key| {
                key.extractor_config_witness = witness('7');
            }),
            ("scaffold schema", |key| {
                key.scaffold_schema_version.push_str("-new");
            }),
            ("observation schema", |key| {
                key.observation_schema_version.push_str("-new");
            }),
            ("path", |key| key.relative_path = "src/other.rs".into()),
            ("identity", |key| {
                key.identity_id = Some("element:other".into());
            }),
            ("language", |key| key.language = "python".into()),
            ("content", |key| key.content_witness = witness('7')),
            ("context", |key| key.context_witness = witness('7')),
            ("extractor version", |key| {
                key.extractor_version.push_str("-new");
            }),
            ("file config", |key| key.config_witness = witness('7')),
            ("package boundary", |key| {
                key.package_boundary_witness = witness('7');
            }),
        ];
        for (name, mutate) in mutations {
            let mut candidate = base.clone();
            mutate(&mut candidate);
            assert!(
                cache.lookup_extraction(&candidate).unwrap().is_none(),
                "{name} change unexpectedly hit"
            );
        }
    }

    #[test]
    fn invalidation_classifier_is_table_driven_and_conservative() {
        let input = input("one");
        let base = ExtractionKey::from_snapshot_input(&input, &input.source_inputs[0]).unwrap();
        let cases: [InvalidationCase; 4] = [
            (
                "content",
                |key| key.content_witness = witness('8'),
                InvalidationScope::File,
                InvalidationReason::ContentChanged,
            ),
            (
                "extractor",
                |key| key.extractor_version.push_str("-new"),
                InvalidationScope::File,
                InvalidationReason::ExtractorVersionChanged,
            ),
            (
                "package",
                |key| key.package_boundary_witness = witness('8'),
                InvalidationScope::Package,
                InvalidationReason::DependencyContextChanged,
            ),
            (
                "global",
                |key| key.registry_content_witness = witness('8'),
                InvalidationScope::Snapshot,
                InvalidationReason::GlobalInputChanged,
            ),
        ];
        assert_eq!(
            base.invalidation_against(&base),
            ExtractionInvalidation {
                scope: InvalidationScope::None,
                reason: InvalidationReason::Unchanged,
            }
        );
        for (name, mutate, scope, reason) in cases {
            let mut candidate = base.clone();
            mutate(&mut candidate);
            assert_eq!(
                candidate.invalidation_against(&base),
                ExtractionInvalidation { scope, reason },
                "{name} invalidation classification"
            );
        }
    }

    #[test]
    fn stored_extraction_rejects_tampered_facts() {
        let root = tempdir().unwrap();
        let path = root.path().join("cache.sqlite3");
        let input = input("one");
        let mut cache = StructuralCache::open(&path).unwrap();
        let key = cache
            .extraction_key(&input, &input.source_inputs[0])
            .unwrap();
        cache
            .store_extraction(&key, br#"{"facts":["cached"]}"#)
            .unwrap();
        let facts_witness = digest(
            b"elements.structural-cache/extraction-facts/1\0",
            &[br#"{"facts":["cached"]}"#],
        );
        cache
            .connection
            .execute(
                "UPDATE extraction_cache SET facts_content_witness = ?1",
                params![facts_witness.replace('a', "b")],
            )
            .unwrap();
        let error = cache.lookup_extraction(&key).unwrap_err();
        assert_eq!(error.kind(), CacheErrorKind::Corrupt);
    }

    #[test]
    fn structural_publication_retains_both_authority_streams_and_is_idempotent() {
        let root = tempdir().unwrap();
        let cache_path = root.path().join("cache.sqlite3");
        let store = ChunkedSnapshotStore::open(root.path().join("snapshots")).unwrap();
        let input = input("one");
        let mut cache = StructuralCache::open(cache_path).unwrap();
        let snapshot = cache.refresh(&input).unwrap().snapshot;

        let first =
            publish_structural_snapshot(&store, &snapshot, &input.scaffold_records, &[]).unwrap();
        let selected = store
            .selected_manifest(SnapshotDatasetKind::Structure)
            .unwrap()
            .unwrap();
        assert_eq!(first.root_witness, selected.root_witness);
        assert_eq!(selected.dataset, SnapshotDatasetKind::Structure);
        assert_eq!(selected.authority, SnapshotAuthority::ObservedStructure);
        assert_eq!(
            selected.counts.item_count,
            input.scaffold_records.len() as u64
        );
        assert_eq!(selected.counts.root_count, 1);
        assert_eq!(selected.counts.relationship_count, 0);
        assert_eq!(selected.provenance.input_witnesses.len(), 4);

        let item = store
            .selected_chunk(SnapshotDatasetKind::Structure, 0)
            .unwrap();
        assert_eq!(item.items.len(), 1);
        assert_eq!(item.items[0].value["stream"], "scaffold");
        assert_eq!(
            item.items[0].value["record"],
            serde_json::to_value(&input.scaffold_records[0]).unwrap()
        );

        let second =
            publish_structural_snapshot(&store, &snapshot, &input.scaffold_records, &[]).unwrap();
        assert_eq!(first, second);
        assert_eq!(
            store
                .selected_manifest(SnapshotDatasetKind::Structure)
                .unwrap()
                .unwrap(),
            selected
        );
    }

    #[test]
    fn structural_stream_publishes_without_a_complete_chunk_vector() {
        let root = tempdir().unwrap();
        let store = ChunkedSnapshotStore::open(root.path().join("snapshots")).unwrap();
        let input = input("stream");
        let snapshot = StructuralCache::open(root.path().join("cache.sqlite3"))
            .unwrap()
            .refresh(&input)
            .unwrap()
            .snapshot;
        let entries = structural_chunk_entries(&input.scaffold_records, &[]).unwrap();
        let mut entries = entries.into_iter();
        let published = publish_structural_snapshot_stream(&store, &snapshot, || {
            Ok(entries.next().map(|entry| StructuralSnapshotItem {
                item: entry.item,
                relationship_count: entry.relationship_count,
                root_count: entry.root_count,
                revision_count: entry.revision_count,
            }))
        })
        .unwrap();
        let manifest = store
            .read_manifest(SnapshotDatasetKind::Structure, &published.manifest_id)
            .unwrap();
        assert_eq!(manifest.counts.item_count, 1);
        assert_eq!(manifest.chunks.len(), 1);
    }
}
