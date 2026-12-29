//! Transport-independent application services shared by CLI and session clients.

use std::{
    collections::BTreeMap,
    fs,
    io::{self, BufRead, BufReader},
    path::{Path, PathBuf},
};

pub use elements_core::registry::Registry;
use elements_core::{
    ArchitectureModel, DomainError, DomainErrorKind, OrphanMode, Overlay, adjacent_annotation_path,
    jsonl,
};
use elements_schema::Annotation;
use serde_json::Value;

pub mod architecture_changeset;
pub mod architecture_decision_gate;
pub mod architecture_request;
pub mod as_built_baseline;
pub mod as_built_bootstrap;
pub mod as_built_projection;
pub mod as_built_working;
pub mod assertion_basis_store;
pub mod atomic_intent_addition;
pub mod atomic_intent_withdrawal;
pub mod attribution;
pub mod bounded_input;
pub mod bulk_artifact;
pub mod change_ledger;
pub mod change_provider;
pub mod chunked_intent_store;
pub mod chunked_intent_transaction;
pub mod chunked_snapshot_migration;
pub mod chunked_snapshot_retention;
pub mod chunked_snapshot_store;
pub mod compatibility_projection;
pub mod correspondence_request;
pub mod correspondence_workflow;
pub mod current_overlay;
pub mod doctor;
pub mod doctor_repair;
pub mod enrich_audit;
pub mod enrich_mutation;
pub mod enrich_request;
pub mod enrich_selection;
pub mod enrich_views;
pub mod freshness;
pub mod intent_export;
pub mod intent_migration;
pub mod intent_mutation;
pub mod intent_pinning;
pub mod intent_set_add_root;
pub mod intent_set_replace;
pub mod intent_set_transaction_gate;
pub mod merge;
pub mod operation_registry;
pub mod planned_assertion_workflow;
pub mod planned_correspondence_gate;
pub mod project_init;
pub mod reconciliation_bundle;
pub mod reconciliation_bundle_store;
pub mod retained_reconciliation_checkpoint_query;
pub mod retained_reconciliation_checkpoint_store;
pub mod review_packet;
pub mod robot_analysis;
pub mod robot_graph;
pub mod robot_impact;
pub mod robot_layers;
pub mod robot_plan;
pub mod robot_read;
pub mod robot_reconcile;
pub mod rosetta_provider;
pub mod scaffold;
pub mod session_cache;
pub mod storage_roles;
pub mod structural_cache;
pub mod structural_output;
pub mod type_uses;
pub mod v6_migration;
pub mod v8_reconciliation;
pub mod workflow_v6;
pub mod working_intent;
pub mod working_intent_workflow;

pub const DEFAULT_SCAFFOLD: &str = ".elements/elements.scaffold.jsonl";
pub const SCAFFOLD_AUTHORITY_SCHEMA_VERSION: &str = "elements.scaffold/8.0";
pub const SCAFFOLD_AUTHORITY_CONTRACT: &str = "native Specification 8 scaffold authority";

/// Flush a directory after an atomic publication.
///
/// Unix can synchronize a directory through an ordinary file descriptor. On
/// Windows, opening a directory requires `FILE_FLAG_BACKUP_SEMANTICS`, and
/// `FlushFileBuffers` requires write access. The platform-specific handle is
/// kept here so every durable directory publication uses the same semantics.
pub(crate) fn sync_directory(path: &Path) -> io::Result<()> {
    if !fs::metadata(path)?.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "directory sync target must be a directory",
        ));
    }

    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;

        const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
        fs::OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
            .open(path)
            .and_then(|directory| directory.sync_all())
    }
    #[cfg(not(windows))]
    {
        fs::File::open(path).and_then(|directory| directory.sync_all())
    }
}

/// Fully initialized, reusable state for one-shot commands and future sessions.
#[derive(Debug)]
pub struct DatasetContext {
    /// Directory inferred from the artifact location. This is not necessarily a Git repository.
    pub artifact_root: PathBuf,
    /// Verified Git worktree used by repository-aware services.
    pub repository_root: Option<PathBuf>,
    pub dataset_path: PathBuf,
    pub annotation_path: PathBuf,
    /// Content-derived freshness computed when this read context was loaded.
    pub structural_freshness: freshness::StructuralFreshness,
    pub model: ArchitectureModel,
    pub overlay: Overlay,
    /// Persistent project identities used only for read-time abbreviation
    /// resolution and presentation. Canonical model IDs remain authoritative.
    pub identity_registry: Option<Registry>,
}

impl DatasetContext {
    /// Open the selected derived structural index when it is present and was
    /// built from the currently loaded scaffold. Read commands use this as an
    /// opportunistic accelerator and retain the in-memory model fallback for
    /// missing, stale, or incompatible cache state.
    ///
    /// # Errors
    ///
    /// Returns a cache error only when the cache exists but cannot be opened or
    /// validated. Callers serving ordinary reads should treat that as a miss.
    pub fn selected_structural_cache(
        &self,
    ) -> Result<Option<structural_cache::StructuralCache>, structural_cache::CacheError> {
        let path = self
            .artifact_root
            .join(structural_cache::DEFAULT_CACHE_PATH);
        if !path.is_file() {
            return Ok(None);
        }
        let cache = structural_cache::StructuralCache::open(path)?;
        if cache.selected_snapshot_matches_scaffold(&self.dataset_path)? {
            Ok(Some(cache))
        } else {
            Ok(None)
        }
    }

    /// Resolve and load a dataset once, including its adjacent annotation sidecar.
    ///
    /// # Errors
    /// Returns a typed failure for discovery, I/O, decoding, or model errors.
    pub fn load(dataset: Option<&Path>, working_directory: &Path) -> Result<Self, MachineError> {
        Self::load_with_repository(dataset, working_directory, None)
    }

    /// Discover the conventional repository session context without requiring
    /// the regenerable scaffold to exist yet.
    ///
    /// An existing conventional scaffold is loaded normally. When it is
    /// absent, the returned context is an in-memory empty read model rooted at
    /// the owning Git worktree, with structural freshness explicitly marked as
    /// missing. No artifact is created until an explicit scaffold refresh.
    ///
    /// # Errors
    /// Returns a typed failure when neither an existing conventional scaffold
    /// nor an owning Git worktree can be discovered.
    pub fn discover_session(working_directory: &Path) -> Result<Self, MachineError> {
        match Self::load(None, working_directory) {
            Ok(context) => Ok(context),
            Err(error) if error.kind == ErrorKind::NotFound => {
                let repository_root =
                    crate::scaffold::repository_root(working_directory).map_err(|source| {
                        MachineError::new(
                            ErrorKind::NotFound,
                            format!("discover repository session: {source}"),
                            true,
                        )
                        .with_detail("start", working_directory.display().to_string())
                    })?;
                let dataset_path = repository_root.join(DEFAULT_SCAFFOLD);
                let annotation_path = adjacent_annotation_path(&dataset_path);
                let model = ArchitectureModel::default();
                let overlay = Overlay::build(&model, Vec::<Annotation>::new(), OrphanMode::Warn)
                    .map_err(|source| {
                        MachineError::new(
                            ErrorKind::Internal,
                            format!("initialize empty repository session: {source}"),
                            true,
                        )
                    })?;
                let structural_freshness =
                    freshness::structural_freshness(Some(&repository_root), None);
                let identity_registry = load_identity_registry(&repository_root)?;
                Ok(Self {
                    artifact_root: repository_root.clone(),
                    repository_root: Some(repository_root),
                    dataset_path,
                    annotation_path,
                    structural_freshness,
                    model,
                    overlay,
                    identity_registry,
                })
            }
            Err(error) => Err(error),
        }
    }

    /// Load a dataset and optionally bind repository-aware services to an explicit Git worktree.
    ///
    /// # Errors
    /// Returns a typed failure when repository resolution, discovery, decoding, or model loading fails.
    pub fn load_with_repository(
        dataset: Option<&Path>,
        working_directory: &Path,
        repository: Option<&Path>,
    ) -> Result<Self, MachineError> {
        Self::load_with_annotation_path(dataset, working_directory, repository, None)
    }

    /// Load a dataset with an optional explicit annotation sidecar.
    ///
    /// # Errors
    /// Returns a typed failure when repository resolution, discovery, decoding, or model loading fails.
    pub fn load_with_annotation_path(
        dataset: Option<&Path>,
        working_directory: &Path,
        repository: Option<&Path>,
        annotations: Option<&Path>,
    ) -> Result<Self, MachineError> {
        let (artifact_root, dataset_path) = discover_dataset(dataset, working_directory)?;
        let repository_root = crate::robot_impact::resolve_repository_root(
            repository,
            working_directory,
            &artifact_root,
        )?;
        validate_scaffold_authority_schema(&dataset_path)?;
        let report = jsonl::read_file(&dataset_path)
            .map_err(|error| io_machine_error("read dataset", &dataset_path, &error))?;
        if !report.diagnostics.is_empty() {
            return Err(MachineError::new(
                ErrorKind::InvalidInput,
                report.diagnostics[0].to_string(),
                false,
            )
            .with_detail("path", dataset_path.display().to_string())
            .with_detail("diagnostic_count", report.diagnostics.len().to_string()));
        }
        let model = ArchitectureModel::from_records(report.records).map_err(|error| {
            MachineError::new(ErrorKind::InvalidInput, error.to_string(), false)
                .with_detail("path", dataset_path.display().to_string())
        })?;
        let annotation_path = annotations.map_or_else(
            || adjacent_annotation_path(&dataset_path),
            |path| {
                if path.is_absolute() {
                    path.to_path_buf()
                } else {
                    working_directory.join(path)
                }
            },
        );
        let annotations = read_annotations_if_present(&annotation_path)?;
        let overlay = Overlay::build(&model, annotations, OrphanMode::Warn).map_err(|error| {
            MachineError::new(ErrorKind::InvalidInput, error.to_string(), false)
                .with_detail("path", annotation_path.display().to_string())
        })?;
        let structural_freshness =
            freshness::structural_freshness(repository_root.as_deref(), Some(&model));
        let identity_registry = load_identity_registry(&artifact_root)?;
        Ok(Self {
            artifact_root,
            repository_root,
            dataset_path,
            annotation_path,
            structural_freshness,
            model,
            overlay,
            identity_registry,
        })
    }
}

/// Lightweight read context used by the primary structural CLI.
///
/// Construction resolves authority paths and opens the selected derived index,
/// but does not read or decode the canonical scaffold. Callers should try an
/// indexed projection first and invoke [`Self::load_canonical`] only when the
/// request needs semantics that are not represented by the index.
#[derive(Debug)]
pub struct LazyDatasetContext {
    pub artifact_root: PathBuf,
    pub repository_root: Option<PathBuf>,
    pub dataset_path: PathBuf,
    pub annotation_path: PathBuf,
    pub structural_freshness: freshness::StructuralFreshness,
    pub identity_registry: Option<Registry>,
    cache: Option<structural_cache::StructuralCache>,
}

impl LazyDatasetContext {
    /// Resolve a dataset and select a fresh cache without loading scaffold rows.
    ///
    /// # Errors
    /// Returns a typed error when dataset or repository discovery, identity
    /// metadata, or cache selection cannot be completed.
    pub fn load_with_repository(
        dataset: Option<&Path>,
        working_directory: &Path,
        repository: Option<&Path>,
    ) -> Result<Self, MachineError> {
        let (artifact_root, dataset_path) = discover_dataset(dataset, working_directory)?;
        let repository_root = crate::robot_impact::resolve_repository_root(
            repository,
            working_directory,
            &artifact_root,
        )?;
        let annotation_path = adjacent_annotation_path(&dataset_path);
        let identity_registry = load_identity_registry(&artifact_root)?;
        let cache_path = artifact_root.join(structural_cache::DEFAULT_CACHE_PATH);
        let cache = if cache_path.is_file() {
            structural_cache::StructuralCache::open(&cache_path)
                .ok()
                .filter(|cache| {
                    cache
                        .selected_snapshot_matches_scaffold(&dataset_path)
                        .unwrap_or(false)
                })
        } else {
            None
        };
        let structural_freshness = cache.as_ref().map_or_else(
            || freshness::structural_freshness(repository_root.as_deref(), None),
            |cache| freshness::indexed_structural_freshness(repository_root.as_deref(), cache),
        );
        Ok(Self {
            artifact_root,
            repository_root,
            dataset_path,
            annotation_path,
            structural_freshness,
            identity_registry,
            cache,
        })
    }

    /// Return the selected fresh cache, if one was available at open time.
    #[must_use]
    pub fn selected_cache(&self) -> Option<&structural_cache::StructuralCache> {
        self.cache.as_ref()
    }

    /// Perform the source walk required to establish exact freshness for a
    /// global cache-first projection.
    #[must_use]
    pub fn exact_structural_freshness(&self) -> freshness::StructuralFreshness {
        self.cache.as_ref().map_or_else(
            || freshness::structural_freshness(self.repository_root.as_deref(), None),
            |cache| {
                freshness::exact_indexed_structural_freshness(
                    self.repository_root.as_deref(),
                    cache,
                )
            },
        )
    }

    /// Load the canonical model as an explicit fallback for non-indexed reads.
    ///
    /// # Errors
    /// Returns a typed error when canonical scaffold or annotation loading
    /// fails.
    pub fn load_canonical(&self) -> Result<DatasetContext, MachineError> {
        DatasetContext::load_with_annotation_path(
            Some(&self.dataset_path),
            &self.artifact_root,
            self.repository_root.as_deref(),
            Some(&self.annotation_path),
        )
    }
}

fn validate_scaffold_authority_schema(path: &Path) -> Result<(), MachineError> {
    let file =
        fs::File::open(path).map_err(|error| io_machine_error("read dataset", path, &error))?;
    let mut record_index = 0_usize;
    for bytes in BufReader::new(file).split(b'\n') {
        let bytes = bytes.map_err(|error| io_machine_error("read dataset", path, &error))?;
        let Ok(text) = std::str::from_utf8(&bytes) else {
            continue;
        };
        let trimmed = text.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with("//") {
            continue;
        }
        record_index += 1;
        let Ok(value) = serde_json::from_str::<Value>(trimmed) else {
            continue;
        };
        let Some(encountered_schema) = value.get("schema_version").and_then(Value::as_str) else {
            continue;
        };
        if encountered_schema.starts_with("elements.scaffold/")
            && encountered_schema != SCAFFOLD_AUTHORITY_SCHEMA_VERSION
        {
            return Err(incompatible_authority(
                path,
                record_index,
                encountered_schema,
                SCAFFOLD_AUTHORITY_CONTRACT,
            ));
        }
    }
    Ok(())
}

/// Construct the stable failure returned when selected repository authority
/// declares a recognized schema that this provider cannot admit.
#[must_use]
pub fn incompatible_authority(
    path: &Path,
    record_index: usize,
    encountered_schema: &str,
    required_contract: &str,
) -> MachineError {
    MachineError::new(
        ErrorKind::IncompatibleAuthority,
        format!("unsupported authoritative schema in {}", path.display()),
        false,
    )
    .with_detail("path", path.display().to_string())
    .with_detail("record_index", record_index.to_string())
    .with_detail("encountered_schema", encountered_schema)
    .with_detail("required_contract", required_contract)
}

fn load_identity_registry(root: &Path) -> Result<Option<Registry>, MachineError> {
    let path = root.join(crate::scaffold::DEFAULT_REGISTRY);
    let file = match fs::File::open(&path) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(io_machine_error("read identity registry", &path, &error)),
    };
    Registry::load(file).map(Some).map_err(|error| {
        MachineError::new(
            ErrorKind::InvalidInput,
            format!("read identity registry {}: {error}", path.display()),
            false,
        )
        .with_detail("path", path.display().to_string())
    })
}

/// Resolve an explicit dataset literally, or search ancestors for the default artifact.
///
/// # Errors
/// Returns `not_found` when the explicit artifact or an ancestor default is absent.
pub fn discover_dataset(
    explicit: Option<&Path>,
    working_directory: &Path,
) -> Result<(PathBuf, PathBuf), MachineError> {
    if let Some(path) = explicit {
        let absolute = if path.is_absolute() {
            path.to_path_buf()
        } else {
            working_directory.join(path)
        };
        if !absolute.is_file() {
            return Err(MachineError::new(
                ErrorKind::NotFound,
                format!("dataset does not exist: {}", absolute.display()),
                true,
            )
            .with_detail("path", absolute.display().to_string()));
        }
        let root = dataset_root(&absolute);
        return Ok((root, absolute));
    }
    for directory in working_directory.ancestors() {
        let candidate = directory.join(DEFAULT_SCAFFOLD);
        if candidate.is_file() {
            return Ok((directory.to_path_buf(), candidate));
        }
    }
    Err(MachineError::new(
        ErrorKind::NotFound,
        format!("could not find {DEFAULT_SCAFFOLD}"),
        true,
    )
    .with_detail("start", working_directory.display().to_string()))
}

fn dataset_root(path: &Path) -> PathBuf {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    if parent.file_name().is_some_and(|name| name == ".elements") {
        parent.parent().unwrap_or(parent).to_path_buf()
    } else {
        parent.to_path_buf()
    }
}

fn read_annotations_if_present(path: &Path) -> Result<Vec<Annotation>, MachineError> {
    let file = match fs::File::open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(io_machine_error("read annotations", path, &error)),
    };
    let mut annotations = Vec::new();
    for (index, line) in BufReader::new(file).lines().enumerate() {
        let line = line.map_err(|error| io_machine_error("read annotations", path, &error))?;
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with("//") {
            continue;
        }
        annotations.push(serde_json::from_str(trimmed).map_err(|error| {
            MachineError::new(
                ErrorKind::InvalidInput,
                format!(
                    "{}:{}: invalid annotation: {error}",
                    path.display(),
                    index + 1
                ),
                false,
            )
            .with_detail("path", path.display().to_string())
            .with_detail("line", (index + 1).to_string())
        })?);
    }
    Ok(annotations)
}

fn io_machine_error(operation: &str, path: &Path, error: &io::Error) -> MachineError {
    MachineError::new(
        if error.kind() == io::ErrorKind::NotFound {
            ErrorKind::NotFound
        } else {
            ErrorKind::Internal
        },
        format!("{operation} {}: {error}", path.display()),
        error.kind() != io::ErrorKind::InvalidData,
    )
    .with_detail("path", path.display().to_string())
}

/// Stable, transport-facing error categories.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ErrorKind {
    InvalidInput,
    NotFound,
    Conflict,
    StaleState,
    Unsupported,
    IncompatibleAuthority,
    Internal,
}

impl ErrorKind {
    /// Stable snake-case value used by JSON and session transports.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InvalidInput => "invalid_input",
            Self::NotFound => "not_found",
            Self::Conflict => "conflict",
            Self::StaleState => "stale_state",
            Self::Unsupported => "unsupported",
            Self::IncompatibleAuthority => "incompatible_authority",
            Self::Internal => "internal",
        }
    }

    /// Stable numeric code. Codes remain meaningful independently of prose.
    #[must_use]
    pub const fn code(self) -> i32 {
        match self {
            Self::InvalidInput => 10_001,
            Self::NotFound => 10_002,
            Self::Conflict => 10_003,
            Self::StaleState => 10_004,
            Self::Unsupported => 10_005,
            Self::IncompatibleAuthority => 10_006,
            Self::Internal => 10_500,
        }
    }
}

/// Machine-readable failure contract shared by one-shot and session adapters.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MachineError {
    pub kind: ErrorKind,
    pub code: i32,
    /// Explanatory prose for people; clients must not parse it.
    pub message: String,
    pub recoverable: bool,
    /// Typed-in-practice extension data with deterministic key ordering.
    pub details: BTreeMap<String, String>,
}

impl MachineError {
    #[must_use]
    pub fn new(kind: ErrorKind, message: impl Into<String>, recoverable: bool) -> Self {
        Self {
            kind,
            code: kind.code(),
            message: message.into(),
            recoverable,
            details: BTreeMap::new(),
        }
    }

    #[must_use]
    pub fn with_detail(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.details.insert(key.into(), value.into());
        self
    }
}

impl From<DomainError> for MachineError {
    fn from(error: DomainError) -> Self {
        let kind = match error.kind {
            DomainErrorKind::InvalidInput => ErrorKind::InvalidInput,
            DomainErrorKind::NotFound => ErrorKind::NotFound,
            DomainErrorKind::Conflict => ErrorKind::Conflict,
            DomainErrorKind::StaleState => ErrorKind::StaleState,
            DomainErrorKind::Internal => ErrorKind::Internal,
        };
        Self::new(kind, error.message, error.recoverable)
    }
}

/// Process status policy retained for compatibility with the Go CLI.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(i32)]
pub enum ExitStatus {
    Success = 0,
    Failure = 1,
    Findings = 2,
}

impl ExitStatus {
    #[must_use]
    pub const fn code(self) -> i32 {
        self as i32
    }
}

/// Returns the core's schema dependency identity.
#[must_use]
pub const fn schema_crate_name() -> &'static str {
    elements_core::schema_crate_name()
}

#[cfg(test)]
mod tests {
    use elements_core::{DomainError, DomainErrorKind};

    use super::{ErrorKind, ExitStatus, MachineError};

    #[test]
    fn converts_domain_errors_without_encoding_prose_in_identity() {
        let error = DomainError::new(DomainErrorKind::NotFound, "missing node x", true);
        let machine = MachineError::from(error).with_detail("id", "file:x.go");

        assert_eq!(machine.kind, ErrorKind::NotFound);
        assert_eq!(machine.kind.as_str(), "not_found");
        assert_eq!(machine.code, 10_002);
        assert_eq!(machine.message, "missing node x");
        assert!(machine.recoverable);
        assert_eq!(
            machine.details.get("id").map(String::as_str),
            Some("file:x.go")
        );
    }

    #[test]
    fn unsupported_errors_have_a_stable_transport_identity() {
        assert_eq!(ErrorKind::Unsupported.as_str(), "unsupported");
        assert_eq!(ErrorKind::Unsupported.code(), 10_005);
        let machine = MachineError::new(ErrorKind::Unsupported, "future schema", false);
        assert_eq!(machine.code, 10_005);
    }

    #[test]
    fn exit_status_matches_go_compatibility_contract() {
        assert_eq!(ExitStatus::Success.code(), 0);
        assert_eq!(ExitStatus::Failure.code(), 1);
    }
}
