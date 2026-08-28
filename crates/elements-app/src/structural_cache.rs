//! Disposable, persistent storage for the derived structural index.
//!
//! This module deliberately stops at storage. It validates canonical inputs,
//! stages a complete candidate snapshot, and publishes that candidate through
//! one `SQLite` transaction. It does not make the cache an authority and it does
//! not route any production query through the database.

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt, fs,
    io::{self, BufRead, BufReader},
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
    time::Duration,
};

use elements_core::{ArchitectureModel, jsonl, registry::Registry};
use elements_schema::{
    ContentWitness, ProjectMetadata, Record, RecordType, V6_SEMANTIC_GRAPH_SCHEMA_VERSION,
    V6Record, decode_v6_record, validate_v6_records,
};
use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};
use serde::Serialize;
use sha2::{Digest, Sha256};

/// The cache artifact location relative to a project root.
pub const DEFAULT_CACHE_PATH: &str = ".elements/elements.structural.sqlite3";
/// Version of the disposable `SQLite` schema.
pub const CACHE_SCHEMA_VERSION: i64 = 1;
/// Application ID written into every cache database (`ELRS`).
pub const CACHE_APPLICATION_ID: i64 = 0x454C_5253;
/// Minimum `SQLite` release required by the cache contract.
pub const MINIMUM_SQLITE_VERSION: (u32, u32, u32) = (3, 51, 3);
const CACHE_SCHEMA_NAME: &str = "elements.structural_cache/1.0";
const BUSY_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_EXTRACTION_FACTS_BYTES: usize = 8 * 1024 * 1024;
static STAGING_SEQUENCE: AtomicU64 = AtomicU64::new(0);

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

/// Validated canonical inputs used to build one deterministic snapshot.
#[derive(Clone, Debug, PartialEq)]
pub struct SnapshotInput {
    pub project_id: String,
    pub source_content_witness: String,
    pub registry_content_witness: String,
    pub scaffold_content_witness: String,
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
            scaffold_content_witness: digest(
                b"elements.structural-cache/scaffold/1\0",
                &[&scaffold_bytes],
            ),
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
    pub observation_content_witness: String,
    pub extractor_config_witness: String,
    pub content_witness: String,
    pub element_count: u64,
    pub relationship_count: u64,
    pub source_input_count: u64,
}

/// Result of a successful candidate publication.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RefreshResult {
    pub snapshot: SnapshotSummary,
    pub checkpointed: bool,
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
        let connection = Connection::open(&path).map_err(|error| {
            if was_existing {
                CacheError::Corrupt(format!("open SQLite database: {error}"))
            } else {
                CacheError::Sqlite(error)
            }
        })?;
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
        if was_existing && user_version != CACHE_SCHEMA_VERSION {
            return Err(CacheError::Incompatible(format!(
                "user_version is {user_version}, expected {CACHE_SCHEMA_VERSION}"
            )));
        }

        if was_existing {
            check_schema_objects(&connection)?;
            integrity_check(&connection)?;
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

    /// Transactionally stage and publish a complete derived snapshot.
    ///
    /// # Errors
    ///
    /// Returns [`CacheError::InvalidInput`] for invalid canonical data or a
    /// typed storage error when staging or publication fails. Failed
    /// transactions leave the previous selection unchanged.
    pub fn refresh(&mut self, input: &SnapshotInput) -> Result<RefreshResult, CacheError> {
        let prepared = PreparedSnapshot::prepare(input)?;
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
        })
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

#[derive(Clone, Debug)]
struct PreparedSnapshot {
    summary: SnapshotSummary,
    extractor_registry_witness: String,
    source_rows: Vec<SourceRow>,
    element_rows: Vec<ElementRow>,
    relationship_rows: Vec<RelationshipRow>,
    locator_rows: Vec<LocatorRow>,
    path_rows: Vec<PathRow>,
    adjacency_rows: Vec<AdjacencyRow>,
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

impl PreparedSnapshot {
    #[allow(clippy::too_many_lines)] // preparation keeps all deterministic row derivation together
    fn prepare(input: &SnapshotInput) -> Result<Self, CacheError> {
        validate_input(input)?;
        let model = ArchitectureModel::from_records(input.scaffold_records.clone())
            .map_err(|error| invalid(format!("scaffold model: {error}")))?;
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
        let element_ids = model
            .element_ids()
            .map(str::to_owned)
            .collect::<BTreeSet<_>>();

        let mut element_rows = Vec::new();
        let mut locator_rows = Vec::new();
        let mut path_rows = Vec::new();
        for record in &input.scaffold_records {
            let Record::Element(element) = record else {
                continue;
            };
            let record_json =
                serde_json::to_vec(record).map_err(|error| invalid(error.to_string()))?;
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
            element_rows.push(ElementRow {
                id: element.common.id.clone(),
                kind: kind.clone(),
                name: element.name.clone(),
                parent_id: parent_ids.get(&element.common.id).cloned(),
                locator: locator.clone(),
                path: path.clone(),
                record_witness: digest(b"elements.structural-cache/element/1\0", &[&record_json]),
                record_json,
            });
            if !locator.is_empty() {
                locator_rows.push(LocatorRow {
                    locator,
                    locator_kind: kind,
                    element_id: element.common.id.clone(),
                });
            }
            if let Some(path) = path {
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
            .collect::<Vec<_>>();
        relationship_records.sort_by(|left, right| left.0.cmp(&right.0));
        let mut relationship_rows = Vec::new();
        let mut adjacency_rows = Vec::new();
        for (ordinal, (id, record_type, source_id, target_id, type_name, record)) in
            relationship_records.into_iter().enumerate()
        {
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
            let ordinal =
                i64::try_from(ordinal).map_err(|_| invalid("relationship ordinal overflow"))?;
            relationship_rows.push(RelationshipRow {
                id: id.clone(),
                relationship_type,
                source_id: source_id.clone(),
                target_id: target_id.clone(),
                source_resolved,
                target_resolved,
                ordinal,
                record_witness: digest(
                    b"elements.structural-cache/relationship/1\0",
                    &[&record_json],
                ),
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

        let source_rows = input
            .source_inputs
            .iter()
            .cloned()
            .map(|source| {
                let facts_witness = digest(
                    b"elements.structural-cache/extraction-facts/1\0",
                    &[&source.facts_json],
                );
                let extraction_key = digest(
                    b"elements.structural-cache/extraction-key/1\0",
                    &[
                        source.relative_path.as_bytes(),
                        source.identity_id.as_deref().unwrap_or_default().as_bytes(),
                        source.language.as_bytes(),
                        source.content_witness.as_bytes(),
                        source.context_witness.as_bytes(),
                        source.extractor_version.as_bytes(),
                        source.config_witness.as_bytes(),
                        source.package_boundary_witness.as_bytes(),
                    ],
                );
                SourceRow {
                    input: source,
                    extraction_key,
                    facts_witness,
                }
            })
            .collect::<Vec<_>>();

        let content_witness =
            content_witness(input, &source_rows, &element_rows, &relationship_rows);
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
            observation_content_witness: input.observation_content_witness.clone(),
            extractor_config_witness: input.extractor_config_witness.clone(),
            content_witness,
            element_count: element_rows.len() as u64,
            relationship_count: relationship_rows.len() as u64,
            source_input_count: source_rows.len() as u64,
        };
        Ok(Self {
            summary,
            extractor_registry_witness: input.extractor_registry_witness.clone(),
            source_rows,
            element_rows,
            relationship_rows,
            locator_rows,
            path_rows,
            adjacency_rows,
        })
    }
}

#[allow(clippy::too_many_lines)] // the transaction mirrors the reviewed storage table inventory
fn insert_snapshot(
    transaction: &Transaction<'_>,
    prepared: &PreparedSnapshot,
) -> Result<(), CacheError> {
    let snapshot = &prepared.summary;
    transaction.execute(
        "DELETE FROM selected_snapshot WHERE snapshot_id = ?1",
        params![snapshot.snapshot_id],
    )?;
    transaction.execute(
        "DELETE FROM snapshots WHERE snapshot_id = ?1",
        params![snapshot.snapshot_id],
    )?;
    transaction.execute(
        "INSERT INTO snapshots (snapshot_id, project_id, source_content_witness, registry_content_witness, scaffold_content_witness, observation_content_witness, extractor_config_witness, content_witness, element_count, relationship_count, source_input_count) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
        params![
            snapshot.snapshot_id,
            snapshot.project_id,
            snapshot.source_content_witness,
            snapshot.registry_content_witness,
            snapshot.scaffold_content_witness,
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
            "INSERT INTO source_inputs (snapshot_id, relative_path, identity_id, language, content_witness, context_witness, extractor_version, config_witness, package_boundary_witness, extraction_key, byte_count) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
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
            "INSERT INTO elements (snapshot_id, element_id, kind, name, parent_id, locator, path, source_content_witness, record_content_witness, record_json) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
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
            "INSERT INTO relationships (snapshot_id, relationship_id, relationship_type, source_id, target_id, source_resolved, target_resolved, ordinal, record_content_witness, record_json) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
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
            "INSERT INTO locators (snapshot_id, locator, locator_kind, element_id) VALUES (?1, ?2, ?3, ?4)",
            params![snapshot.snapshot_id, row.locator, row.locator_kind, row.element_id],
        )?;
    }
    for row in &prepared.path_rows {
        transaction.execute(
            "INSERT INTO paths (snapshot_id, path, path_kind, element_id) VALUES (?1, ?2, ?3, ?4)",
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
            "INSERT INTO adjacency (snapshot_id, direction, source_id, target_id, relationship_id, ordinal) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![snapshot.snapshot_id, row.direction, row.source_id, row.target_id, row.relationship_id, row.ordinal],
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
            "selected_snapshot_id",
            "snapshot_id",
            snapshot.snapshot_id.as_str(),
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
    Ok(())
}

fn validate_input(input: &SnapshotInput) -> Result<(), CacheError> {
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
    for source in &input.source_inputs {
        if source.relative_path.is_empty()
            || Path::new(&source.relative_path).is_absolute()
            || Path::new(&source.relative_path)
                .components()
                .any(|component| matches!(component, std::path::Component::ParentDir))
        {
            return Err(invalid("source relative_path must not be empty"));
        }
        for (name, witness) in [
            ("content_witness", &source.content_witness),
            ("context_witness", &source.context_witness),
            ("config_witness", &source.config_witness),
            ("package_boundary_witness", &source.package_boundary_witness),
        ] {
            ContentWitness::new(witness.clone()).map_err(|_| {
                invalid(format!("source {name} must be a lowercase sha256 witness"))
            })?;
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

fn content_witness(
    input: &SnapshotInput,
    source_rows: &[SourceRow],
    element_rows: &[ElementRow],
    relationship_rows: &[RelationshipRow],
) -> String {
    let mut parts = vec![
        input.project_id.as_bytes(),
        input.source_content_witness.as_bytes(),
        input.registry_content_witness.as_bytes(),
        input.scaffold_content_witness.as_bytes(),
        input.observation_content_witness.as_bytes(),
    ];
    for row in source_rows {
        parts.extend([
            row.input.relative_path.as_bytes(),
            row.extraction_key.as_bytes(),
            row.facts_witness.as_bytes(),
        ]);
    }
    for row in element_rows {
        parts.extend([row.id.as_bytes(), row.record_json.as_slice()]);
    }
    for row in relationship_rows {
        parts.extend([row.id.as_bytes(), row.record_json.as_slice()]);
    }
    digest(b"elements.structural-cache/content/1\0", &parts)
}

fn load_snapshot(
    connection: &Connection,
    snapshot_id: &str,
) -> Result<SnapshotSummary, CacheError> {
    connection
        .query_row(
            "SELECT snapshot_id, project_id, source_content_witness, registry_content_witness, scaffold_content_witness, observation_content_witness, extractor_config_witness, content_witness, element_count, relationship_count, source_input_count FROM snapshots WHERE snapshot_id = ?1",
            params![snapshot_id],
            |row| {
                Ok(SnapshotSummary {
                    snapshot_id: row.get(0)?,
                    project_id: row.get(1)?,
                    source_content_witness: row.get(2)?,
                    registry_content_witness: row.get(3)?,
                    scaffold_content_witness: row.get(4)?,
                    observation_content_witness: row.get(5)?,
                    extractor_config_witness: row.get(6)?,
                    content_witness: row.get(7)?,
                    element_count: nonnegative_count(row.get::<_, i64>(8)?, 8)?,
                    relationship_count: nonnegative_count(row.get::<_, i64>(9)?, 9)?,
                    source_input_count: nonnegative_count(row.get::<_, i64>(10)?, 10)?,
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
            "schema_version" | "producer_version" | "sqlite_version" | "project_id" => "text",
            "application_id" => "integer",
            "extractor_registry_witness" | "selected_content_witness" => "witness",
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
           project_id TEXT NOT NULL,
           source_content_witness TEXT NOT NULL,
           registry_content_witness TEXT NOT NULL,
           scaffold_content_witness TEXT NOT NULL,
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
           PRIMARY KEY (snapshot_id, path, path_kind),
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
         CREATE INDEX idx_adjacency_target ON adjacency(snapshot_id, direction, target_id, ordinal, source_id);",
    )?;
    Ok(())
}

fn check_schema_objects(connection: &Connection) -> Result<(), CacheError> {
    let expected = [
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
    Ok(())
}

fn integrity_check(connection: &Connection) -> Result<(), CacheError> {
    let result: String = connection.query_row("PRAGMA integrity_check", [], |row| row.get(0))?;
    if result != "ok" {
        return Err(CacheError::Corrupt(format!(
            "PRAGMA integrity_check returned {result:?}"
        )));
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
    fn failed_stage_rolls_back_and_keeps_previous_selection() {
        let root = tempdir().unwrap();
        let path = root.path().join("cache.sqlite3");
        let mut cache = StructuralCache::open(&path).unwrap();
        let first = cache.refresh(&input("one")).unwrap().snapshot;
        let mut bad = input("two");
        bad.source_inputs.push(bad.source_inputs[0].clone());
        assert!(cache.refresh(&bad).is_err());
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
            .any(|entry| entry.file_name().to_string_lossy().contains("quarantine"));
        assert!(quarantined);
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
}
