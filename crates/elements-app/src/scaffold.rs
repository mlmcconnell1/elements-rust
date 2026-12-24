//! Deterministic repository-to-CCSM scaffold generation.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::{self, BufReader, BufWriter, Read, Write},
    path::{Path, PathBuf},
    sync::Arc,
    time::Instant,
};

use elements_core::{
    ArchitectureModel,
    datasource::{SourceFile, Walker},
    extraction::{Confidence, ExtractionResult, ExtractorRegistry, FileFacts, SymbolKind},
    goextract::GoExtractor,
    jsonl,
    pyextract::PythonExtractor,
    registry::{Kind, Locator, Registry, RegistryError},
    rustextract::RustExtractor,
    semantic_graph::{LensDefinition, core_lenses},
    web::WebExtractor,
};
use elements_schema::{
    ApplicabilityContext, CommonFields, Containment, ContainmentType, ContentWitness,
    CoverageState, Dependency, DependencyKind, Element, ElementKind, FunctionFact,
    IntentScaffoldObservationCoverage, IntentScaffoldObservationState, Model, ObservationAuthority,
    ObservationCoverageRecord, ObservedElementRecord, ObservedRelationshipRecord, Origin,
    ProjectId, ProjectMetadata, Provenance, Record, RecordType, RelationshipCardinalitySemantics,
    RelationshipDirection, RelationshipSemantics, RelationshipTypeDefinition, RelationshipTypeId,
    ScaffoldCoverageEvidence, ScaffoldCoverageExclusion, ScaffoldCoverageUnit, SemanticLocator,
    SnapshotWitness, SourceTrace, StructuralLevel, V6_OBSERVATION_COVERAGE_SCHEMA_VERSION,
    V6_RELATIONSHIP_REGISTRY_SCHEMA_VERSION, V6_SEMANTIC_GRAPH_SCHEMA_VERSION, V6Identity,
    V6Provenance, V6ProvenanceKind, V6Record, compute_v6_content_witness,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::structural_cache::{CanonicalPaths, SnapshotInput, SourceInput, StructuralCache};

mod web;

#[derive(Debug, Default, Deserialize)]
struct CargoManifest {
    package: Option<CargoPackage>,
    workspace: Option<CargoWorkspace>,
    lib: Option<CargoTarget>,
    #[serde(default)]
    bin: Vec<CargoTarget>,
    #[serde(default)]
    test: Vec<CargoTarget>,
    #[serde(default)]
    bench: Vec<CargoTarget>,
    #[serde(default)]
    example: Vec<CargoTarget>,
}

#[derive(Debug, Deserialize)]
struct CargoPackage {
    name: String,
}

#[derive(Debug, Default, Deserialize)]
struct CargoWorkspace {
    #[serde(default)]
    members: Vec<String>,
    #[serde(default)]
    exclude: Vec<String>,
}

#[derive(Debug, Default, Deserialize)]
struct CargoTarget {
    name: Option<String>,
    path: Option<String>,
}

pub const DEFAULT_OUTPUT: &str = ".elements/elements.scaffold.jsonl";
/// Canonical regenerable Specification 6 observation projection.
pub const DEFAULT_OBSERVATIONS_OUTPUT: &str = ".elements/elements.observations.jsonl";
/// Compatibility-only predecessor to [`DEFAULT_OBSERVATIONS_OUTPUT`].
pub const DEFAULT_SEMANTIC_OUTPUT: &str = ".elements/elements.semantic-scaffold.jsonl";
pub const DEFAULT_REGISTRY: &str = ".elements/elements.registry.jsonl";
pub const SOURCE_SNAPSHOT_SCHEMA_VERSION: &str = "elements.source-snapshot/1.0";
pub const SOURCE_SNAPSHOT_EXTENSION: &str = "elements_source_snapshot";
const FIXTURE_DIRECTORIES: &[&str] = &[
    "fixture",
    "fixtures",
    "golden",
    "goldens",
    "snapshots",
    "testdata",
];
const FIXTURE_EXTENSIONS: &[&str] = &[
    "csv", "expected", "golden", "json", "jsonl", "snap", "snapshot", "toml", "txt", "yaml", "yml",
];

/// Detect the Git repository owning an artifact or source path.
///
/// # Errors
/// Returns an error when no ancestor contains a `.git` entry or inspection fails.
pub fn repository_root(path: &Path) -> Result<PathBuf, ScaffoldError> {
    elements_core::datasource::detect_repo_root(path)
        .map_err(|error| ScaffoldError::Extraction(error.to_string()))
}

#[derive(Clone, Debug, Default)]
pub struct ScaffoldOptions {
    pub languages: BTreeSet<String>,
}

#[derive(Debug)]
pub enum ScaffoldError {
    Io { path: PathBuf, source: io::Error },
    Registry(RegistryError),
    Extraction(String),
    UnsupportedLanguages(Vec<String>),
    Json(serde_json::Error),
    Cache(String),
}

impl std::fmt::Display for ScaffoldError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io { path, source } => write!(formatter, "access {}: {source}", path.display()),
            Self::Registry(error) => error.fmt(formatter),
            Self::Extraction(message) => formatter.write_str(message),
            Self::UnsupportedLanguages(values) => {
                write!(formatter, "unsupported languages: {}", values.join(", "))
            }
            Self::Json(error) => write!(formatter, "encode scaffold: {error}"),
            Self::Cache(message) => write!(formatter, "structural cache: {message}"),
        }
    }
}

impl std::error::Error for ScaffoldError {}

impl From<RegistryError> for ScaffoldError {
    fn from(error: RegistryError) -> Self {
        Self::Registry(error)
    }
}

impl From<serde_json::Error> for ScaffoldError {
    fn from(error: serde_json::Error) -> Self {
        Self::Json(error)
    }
}

pub struct ScaffoldOutput {
    pub records: Vec<Record>,
    /// Deterministic witness of every source input selected for this scaffold.
    pub source_snapshot: SourceSnapshotMetadata,
    /// Specification 6 observations derived from the same extractor inputs.
    pub semantic_records: Vec<V6Record>,
    /// Discoverable lens definitions used to project `semantic_records`.
    pub lens_definitions: Vec<LensDefinition>,
    pub warnings: Vec<String>,
    /// Exact repository-relative source paths contributing to the source witness.
    pub source_inputs: Vec<String>,
    /// Identity resolution effects observed while generating this output.
    pub registry: RegistryResolutionSummary,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize)]
pub struct RegistryResolutionSummary {
    pub before_count: usize,
    pub after_count: usize,
    pub created_count: usize,
    pub reused_count: usize,
    pub changed_count: usize,
    pub persisted: bool,
}

/// Per-file reuse counts from one cache-aware scaffold generation.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize)]
pub struct CacheRefreshStats {
    pub hits: usize,
    pub misses: usize,
    pub corruptions: usize,
}

struct GeneratedScaffold {
    output: ScaffoldOutput,
    source_inputs: Vec<SourceInput>,
    registry_update: Option<Vec<u8>>,
}

struct CacheRefreshContext<'a> {
    cache: &'a mut StructuralCache,
    key_input: SnapshotInput,
    source_inputs: Vec<SourceInput>,
    stats: CacheRefreshStats,
}

impl CacheRefreshContext<'_> {
    fn get_or_extract(
        &mut self,
        mut source: SourceInput,
        extract: impl FnOnce() -> Result<ExtractionResult, ScaffoldError>,
    ) -> Result<ExtractionResult, ScaffoldError> {
        let key = self
            .cache
            .extraction_key(&self.key_input, &source)
            .map_err(cache_error)?;
        let result = match self.cache.lookup_extraction(&key) {
            Ok(Some(cached)) => {
                match serde_json::from_slice::<ExtractionResult>(&cached.facts_json) {
                    Ok(result)
                        if result.facts.path == source.relative_path
                            && result.facts.language == source.language =>
                    {
                        self.stats.hits += 1;
                        result
                    }
                    Ok(_) | Err(_) => {
                        self.stats.corruptions += 1;
                        self.stats.misses += 1;
                        extract()?
                    }
                }
            }
            Ok(None) => {
                self.stats.misses += 1;
                extract()?
            }
            Err(crate::structural_cache::CacheError::Corrupt(_)) => {
                self.stats.corruptions += 1;
                self.stats.misses += 1;
                extract()?
            }
            Err(error) => return Err(cache_error(error)),
        };
        source.facts_json = serde_json::to_vec(&result).map_err(|error| {
            ScaffoldError::Cache(format!("serialize extraction facts: {error}"))
        })?;
        self.source_inputs.push(source);
        Ok(result)
    }
}

#[allow(clippy::needless_pass_by_value)]
fn cache_error(error: crate::structural_cache::CacheError) -> ScaffoldError {
    ScaffoldError::Cache(error.to_string())
}

/// Versioned source-set witness embedded in the scaffold's existing model record.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SourceSnapshotMetadata {
    pub schema_version: String,
    pub content_witness: ContentWitness,
    pub languages: Vec<String>,
    pub input_count: usize,
}

impl ScaffoldOutput {
    /// Write canonical one-record-per-line JSON in the already deterministic record order.
    ///
    /// # Errors
    /// Returns an error if serialization or writing fails.
    pub fn write_jsonl(&self, mut writer: impl Write) -> Result<(), ScaffoldError> {
        self.write_jsonl_at(&mut writer, Path::new("<output>"))
    }

    fn write_jsonl_at(&self, writer: &mut impl Write, path: &Path) -> Result<(), ScaffoldError> {
        for record in &self.records {
            serde_json::to_writer(&mut *writer, record)
                .map_err(|error| scaffold_write_error(error, path))?;
            writer
                .write_all(b"\n")
                .map_err(|source| ScaffoldError::Io {
                    path: path.to_path_buf(),
                    source,
                })?;
        }
        Ok(())
    }

    /// Return the canonical serialized scaffold.
    ///
    /// # Errors
    /// Returns an error if JSON serialization fails.
    pub fn to_jsonl(&self) -> Result<Vec<u8>, ScaffoldError> {
        let mut bytes = Vec::new();
        self.write_jsonl(&mut bytes)?;
        Ok(bytes)
    }

    /// Write the specification 6 semantic scaffold as deterministic JSONL.
    ///
    /// Lens definitions precede retained graph, registry, and coverage records.
    /// Existing CCSM JSONL remains available through [`Self::write_jsonl`].
    ///
    /// # Errors
    /// Returns an error if serialization or writing fails.
    pub fn write_semantic_jsonl(&self, mut writer: impl Write) -> Result<(), ScaffoldError> {
        self.write_semantic_jsonl_at(&mut writer, Path::new("<output>"))
    }

    fn write_semantic_jsonl_at(
        &self,
        writer: &mut impl Write,
        path: &Path,
    ) -> Result<(), ScaffoldError> {
        for record in &self.semantic_records {
            serde_json::to_writer(&mut *writer, record)
                .map_err(|error| scaffold_write_error(error, path))?;
            writer
                .write_all(b"\n")
                .map_err(|source| ScaffoldError::Io {
                    path: path.to_path_buf(),
                    source,
                })?;
        }
        Ok(())
    }

    /// Return the deterministic specification 6 semantic scaffold.
    ///
    /// # Errors
    /// Returns an error if JSON serialization fails.
    pub fn to_semantic_jsonl(&self) -> Result<Vec<u8>, ScaffoldError> {
        let mut bytes = Vec::new();
        self.write_semantic_jsonl(&mut bytes)?;
        Ok(bytes)
    }

    /// Verify that every project-scoped observation belongs to one explicit
    /// logical Elements project before canonical persistence.
    ///
    /// # Errors
    /// Returns an extraction-contract error when any emitted applicability
    /// context disagrees with the initialized project metadata.
    pub fn validate_project_id(&self, project_id: &ProjectId) -> Result<(), ScaffoldError> {
        let mismatched = self.semantic_records.iter().find_map(|record| {
            let observed_project = match record {
                V6Record::ObservedElement(value) => Some(&value.applicability.project_id),
                V6Record::ObservedRelationship(value) => Some(&value.applicability.project_id),
                V6Record::ObservationCoverage(value) => Some(&value.applicability.project_id),
                V6Record::RelationshipType(_)
                | V6Record::LensDefinition(_)
                | V6Record::PlannedAssertion(_)
                | V6Record::Correspondence(_)
                | V6Record::Reconciliation(_) => None,
            };
            observed_project
                .filter(|observed| *observed != project_id)
                .map(|observed| (record.record_id(), observed.as_str()))
        });
        if let Some((record_id, observed)) = mismatched {
            return Err(ScaffoldError::Extraction(format!(
                "observation {record_id} has project_id {observed:?}, expected initialized project_id {:?}",
                project_id.as_str()
            )));
        }
        Ok(())
    }

    /// Expose the bounded broad-unit population selected by this scaffold.
    ///
    /// Package units are preferred. When no package unit is available, the
    /// deterministic top-level architectural directories are used instead.
    /// The completeness claim is scoped to that selection and explicitly does
    /// not claim exhaustive filesystem, generated-source, symlink, fixture,
    /// vendor, or build coverage.
    #[must_use]
    pub fn scaffold_coverage_evidence(&self) -> ScaffoldCoverageEvidence {
        scaffold_coverage_evidence(
            &self.records,
            &self.semantic_records,
            &self.source_snapshot,
            &self.warnings,
        )
    }
}

fn scaffold_write_error(error: serde_json::Error, path: &Path) -> ScaffoldError {
    error.io_error_kind().map_or_else(
        || ScaffoldError::Json(error),
        |kind| ScaffoldError::Io {
            path: path.to_path_buf(),
            source: io::Error::new(kind, "writing scaffold JSON"),
        },
    )
}

#[must_use]
/// Construct the validated built-in extractor registry.
///
/// # Panics
/// Panics only when a compile-time built-in extractor violates the registry contract.
pub fn default_extractors() -> ExtractorRegistry {
    let mut registry = ExtractorRegistry::new();
    registry
        .register(Arc::new(GoExtractor))
        .expect("built-in Go extractor contract is valid");
    registry
        .register(Arc::new(PythonExtractor))
        .expect("built-in Python extractor contract is valid");
    registry
        .register(Arc::new(RustExtractor))
        .expect("built-in Rust extractor contract is valid");
    for language in ["javascript", "typescript", "astro", "css", "web-config"] {
        registry
            .register(Arc::new(WebExtractor::new(language)))
            .expect("built-in web extractor contract is valid");
    }
    registry
}

/// Generate a deterministic CCSM scaffold while resolving all element IDs through `identities`.
///
/// # Errors
/// Returns an error for repository traversal, extraction, unsupported languages, or identity resolution.
#[allow(clippy::too_many_lines)] // Profiling keeps the ordered extraction pipeline explicit.
pub fn generate(
    repo_root: &Path,
    options: &ScaffoldOptions,
    extractors: &ExtractorRegistry,
    identities: &mut Registry,
) -> Result<ScaffoldOutput, ScaffoldError> {
    Ok(generate_inner(repo_root, options, extractors, identities, None)?.output)
}

#[allow(clippy::too_many_lines)]
fn generate_inner(
    repo_root: &Path,
    options: &ScaffoldOptions,
    extractors: &ExtractorRegistry,
    identities: &mut Registry,
    mut cache: Option<&mut CacheRefreshContext<'_>>,
) -> Result<GeneratedScaffold, ScaffoldError> {
    let profile_started = Instant::now();
    let profile_enabled = std::env::var_os("ELEMENTS_SCAFFOLD_PROFILE").is_some();
    let mut stages_us = BTreeMap::new();
    let available: BTreeSet<_> = extractors.names().into_iter().map(str::to_owned).collect();
    let unsupported: Vec<_> = options.languages.difference(&available).cloned().collect();
    if !unsupported.is_empty() {
        return Err(ScaffoldError::UnsupportedLanguages(unsupported));
    }

    let stage_started = Instant::now();
    let files = Walker::default()
        .include_generated(true)
        .walk(repo_root)
        .map_err(|error| ScaffoldError::Extraction(error.to_string()))?;
    stages_us.insert("walk", scaffold_elapsed_us(stage_started));
    let discovered_files = files.len();
    let stage_started = Instant::now();
    let rust_enabled = options.languages.is_empty() || options.languages.contains("rust");
    let cargo_layout = cargo_layout(repo_root, &files, rust_enabled)?;
    stages_us.insert("cargo_layout", scaffold_elapsed_us(stage_started));
    let mut extracted = Vec::new();
    let mut web_configs = BTreeMap::new();
    let mut input_witnesses = BTreeMap::new();
    let mut warnings = Vec::new();
    let stage_started = Instant::now();
    witness_manifests(
        &files,
        &cargo_layout.manifest_inputs,
        &options.languages,
        &mut input_witnesses,
    )?;
    stages_us.insert("manifest_witnesses", scaffold_elapsed_us(stage_started));
    let stage_started = Instant::now();
    let rust_test_paths =
        rust_enabled.then(|| elements_core::rustextract::effective_rust_test_paths(repo_root));
    stages_us.insert("rust_test_context", scaffold_elapsed_us(stage_started));
    if let Some(cache) = cache.as_deref_mut() {
        cache.key_input.extractor_config_witness = extractor_config_witness(options).to_string();
        cache.key_input.source_content_witness = zero_witness().to_string();
        cache.key_input.source_inputs.clear();
        cache.key_input.scaffold_records.clear();
    }
    let extraction_started = Instant::now();
    let mut extractor_us = BTreeMap::<String, u64>::new();
    let mut slowest_files_us = Vec::<(u64, String)>::new();
    for file in files {
        let candidates = extractors.candidates(&file.relative_path);
        if candidates.is_empty() {
            if !is_fixture_artifact(&file.relative_path) {
                continue;
            }
            let content = fs::read(&file.absolute_path).map_err(|source| ScaffoldError::Io {
                path: file.absolute_path.clone(),
                source,
            })?;
            input_witnesses.insert(
                file.relative_path.to_string_lossy().replace('\\', "/"),
                witness_bytes(b"elements.source-input/1\0", &content),
            );
            let source_input = cache_source_input(
                &file.relative_path,
                "fixture",
                &content,
                &input_witnesses,
                repo_root,
                &cargo_layout,
                &rust_test_paths,
                options,
            );
            let result = if let Some(cache) = cache.as_deref_mut() {
                cache.get_or_extract(source_input, || {
                    Ok(fixture_artifact_result(&file.relative_path, &content))
                })?
            } else {
                fixture_artifact_result(&file.relative_path, &content)
            };
            extracted.push(result);
            continue;
        }
        if !options.languages.is_empty()
            && !candidates
                .iter()
                .any(|plugin| options.languages.contains(plugin.name()))
        {
            continue;
        }
        if candidates.iter().any(|plugin| plugin.name() == "rust")
            && !workspace_allows_rust_file(
                repo_root,
                &file.relative_path,
                &cargo_layout.included_packages,
            )
        {
            continue;
        }
        let content = fs::read(&file.absolute_path).map_err(|source| ScaffoldError::Io {
            path: file.absolute_path.clone(),
            source,
        })?;
        input_witnesses.insert(
            file.relative_path.to_string_lossy().replace('\\', "/"),
            witness_bytes(b"elements.source-input/1\0", &content),
        );
        if file
            .relative_path
            .file_name()
            .is_some_and(|name| name == "tsconfig.json")
        {
            web_configs.insert(
                file.relative_path.clone(),
                serde_json::from_slice(&content).unwrap_or_default(),
            );
        }
        let input = elements_core::extraction::ExtractionInput {
            repo_root,
            relative_path: &file.relative_path,
            content: &content,
            test_paths: rust_test_paths.as_ref(),
        };
        let extractor_name = candidates
            .iter()
            .find(|plugin| {
                options.languages.is_empty() || options.languages.contains(plugin.name())
            })
            .map_or("unknown", |plugin| plugin.name());
        let source_input = cache_source_input(
            &file.relative_path,
            extractor_name,
            &content,
            &input_witnesses,
            repo_root,
            &cargo_layout,
            &rust_test_paths,
            options,
        );
        let stage_started = Instant::now();
        let result = if let Some(cache) = cache.as_deref_mut() {
            cache.get_or_extract(source_input, || {
                extractors
                    .dispatch(input)
                    .map_err(|error| ScaffoldError::Extraction(error.to_string()))
            })?
        } else {
            extractors
                .dispatch(input)
                .map_err(|error| ScaffoldError::Extraction(error.to_string()))?
        };
        if profile_enabled {
            let file_us = scaffold_elapsed_us(stage_started);
            *extractor_us
                .entry(result.facts.language.clone())
                .or_default() += file_us;
            slowest_files_us.push((file_us, result.facts.path.clone()));
        }
        warnings.extend(
            result
                .warnings
                .iter()
                .map(|warning| format!("{}: {}", warning.path, warning.message)),
        );
        extracted.push(result);
    }
    stages_us.insert("extraction", scaffold_elapsed_us(extraction_started));
    extracted.sort_by(|left, right| left.facts.path.cmp(&right.facts.path));
    web::resolve_local_imports(&web_configs, &mut extracted);
    let extracted_files = extracted.len();
    slowest_files_us.sort_by(|left, right| right.cmp(left));
    slowest_files_us.truncate(20);
    let stage_started = Instant::now();
    let output = records_from_facts(
        repo_root,
        &extracted,
        &input_witnesses,
        &options.languages,
        warnings,
        identities,
        &cargo_layout.included_packages,
        &cargo_layout.manifest_directories,
    )?;
    stages_us.insert("records_from_facts", scaffold_elapsed_us(stage_started));
    if profile_enabled {
        eprintln!(
            "{}",
            serde_json::json!({
                "schema_version": "elements.scaffold-profile/1.0",
                "repository": repo_root.display().to_string(),
                "stages_us": stages_us,
                "extractor_us": extractor_us,
                "slowest_files_us": slowest_files_us,
                "counts": {
                    "discovered_files": discovered_files,
                    "extracted_files": extracted_files,
                    "records": output.records.len(),
                    "semantic_records": output.semantic_records.len(),
                    "warnings": output.warnings.len(),
                },
                "total_us": scaffold_elapsed_us(profile_started),
            })
        );
    }
    let mut source_inputs = cache
        .map(|cache| cache.source_inputs.clone())
        .unwrap_or_default();
    source_inputs.sort_by(|left, right| left.relative_path.cmp(&right.relative_path));
    Ok(GeneratedScaffold {
        output,
        source_inputs,
        registry_update: None,
    })
}

fn scaffold_elapsed_us(started: Instant) -> u64 {
    u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX)
}

#[allow(clippy::ref_option, clippy::too_many_arguments)]
fn cache_source_input(
    path: &Path,
    language: &str,
    content: &[u8],
    input_witnesses: &BTreeMap<String, ContentWitness>,
    repo_root: &Path,
    cargo_layout: &CargoLayout,
    test_paths: &Option<BTreeSet<PathBuf>>,
    options: &ScaffoldOptions,
) -> SourceInput {
    let relative_path = path.to_string_lossy().replace('\\', "/");
    let package_boundary = nearest_cargo_boundary(repo_root, path);
    let package_path = match package_boundary {
        Some(CargoBoundary::Package(path)) => path,
        _ => ".".into(),
    };
    let manifest_witness = cargo_layout
        .manifest_inputs
        .iter()
        .filter_map(|manifest| input_witnesses.get(manifest))
        .map(ContentWitness::as_str)
        .collect::<Vec<_>>();
    let mut context_parts = manifest_witness
        .iter()
        .map(|witness| witness.as_bytes().to_vec())
        .collect::<Vec<_>>();
    if let Some(paths) = test_paths {
        context_parts.extend(
            paths
                .iter()
                .map(|path| path.to_string_lossy().into_owned().into_bytes()),
        );
    }
    context_parts.push(package_path.as_bytes().to_vec());
    let context_witness = witness_chunks(
        b"elements.structural-cache/extraction-context/1\0",
        context_parts.iter().map(Vec::as_slice),
    );
    let package_boundary_witness = witness_chunks(
        b"elements.structural-cache/package-boundary/1\0",
        [package_path.as_bytes()],
    );
    let config_witness = witness_chunks(
        b"elements.structural-cache/extractor-config/1\0",
        options
            .languages
            .iter()
            .map(String::as_bytes)
            .chain(std::iter::once(language.as_bytes())),
    );
    SourceInput {
        relative_path,
        identity_id: None,
        language: language.into(),
        content_witness: witness_bytes(b"elements.source-input/1\0", content).to_string(),
        context_witness: context_witness.to_string(),
        extractor_version: if matches!(language, "javascript" | "typescript" | "astro") {
            format!("{language}@{}-web.3", env!("CARGO_PKG_VERSION"))
        } else if web::is_web_language(language) {
            format!("{language}@{}-web.2", env!("CARGO_PKG_VERSION"))
        } else {
            format!("{language}@{}", env!("CARGO_PKG_VERSION"))
        },
        config_witness: config_witness.to_string(),
        package_boundary_witness: package_boundary_witness.to_string(),
        facts_json: Vec::new(),
    }
}

fn extractor_registry_witness(extractors: &ExtractorRegistry) -> ContentWitness {
    witness_chunks(
        b"elements.structural-cache/extractor-registry/1\0",
        extractors.names().into_iter().map(str::as_bytes),
    )
}

fn extractor_config_witness(options: &ScaffoldOptions) -> ContentWitness {
    witness_chunks(
        b"elements.structural-cache/extractor-config-global/1\0",
        options.languages.iter().map(String::as_bytes),
    )
}

/// Compute the deterministic source-set witness for a repository without extracting a model.
///
/// This reads only the source and fixture inputs selected by scaffold generation. It never
/// writes the scaffold, registry, annotations, intent, or history.
///
/// # Errors
/// Returns an error when repository traversal or an input read fails, or when a requested
/// language is unsupported.
pub fn source_snapshot_for_repository(
    repo_root: &Path,
    languages: &BTreeSet<String>,
) -> Result<SourceSnapshotMetadata, ScaffoldError> {
    let input_witnesses = source_input_witnesses_for_repository(repo_root, languages)?;
    Ok(source_snapshot_metadata(&input_witnesses, languages))
}

/// Build the exact current source snapshot used by a default reconciliation run.
///
/// Its content witness is identical to the `current_witness` reported by
/// structural freshness for the same repository and language selection. The
/// deterministic structural source-set witness is also retained as the
/// aggregate input, so ordinary CLI callers do not need to construct or repeat
/// every per-file witness by hand.
///
/// # Errors
/// Returns the same traversal, input-read, and language-selection failures as
/// [`source_snapshot_for_repository`].
pub fn reconciliation_snapshot_for_repository(
    repo_root: &Path,
    languages: &BTreeSet<String>,
) -> Result<SnapshotWitness, ScaffoldError> {
    let input_witnesses = source_input_witnesses_for_repository(repo_root, languages)?;
    let metadata = source_snapshot_metadata(&input_witnesses, languages);
    let aggregate_input = metadata.content_witness.clone();
    Ok(SnapshotWitness {
        snapshot_id: v6_id(format!(
            "snapshot:{}",
            &metadata.content_witness.as_str()[7..]
        )),
        content_witness: metadata.content_witness,
        observed_at: v6_id("content-addressed"),
        provider_id: v6_id("elements.source-extractors"),
        input_witnesses: vec![aggregate_input],
    })
}

pub(crate) fn source_input_witnesses_for_repository(
    repo_root: &Path,
    languages: &BTreeSet<String>,
) -> Result<BTreeMap<String, ContentWitness>, ScaffoldError> {
    let extractors = default_extractors();
    let available: BTreeSet<_> = extractors.names().into_iter().map(str::to_owned).collect();
    let unsupported: Vec<_> = languages.difference(&available).cloned().collect();
    if !unsupported.is_empty() {
        return Err(ScaffoldError::UnsupportedLanguages(unsupported));
    }
    let files = Walker::default()
        .include_generated(true)
        .walk(repo_root)
        .map_err(|error| ScaffoldError::Extraction(error.to_string()))?;
    let mut input_witnesses = BTreeMap::new();
    let rust_enabled = languages.is_empty() || languages.contains("rust");
    let cargo_layout = cargo_layout(repo_root, &files, rust_enabled)?;
    witness_manifests(
        &files,
        &cargo_layout.manifest_inputs,
        languages,
        &mut input_witnesses,
    )?;
    for file in files {
        let candidates = extractors.candidates(&file.relative_path);
        if candidates.is_empty() {
            if !is_fixture_artifact(&file.relative_path) {
                continue;
            }
        } else {
            if !languages.is_empty()
                && !candidates
                    .iter()
                    .any(|plugin| languages.contains(plugin.name()))
            {
                continue;
            }
            if candidates.iter().any(|plugin| plugin.name() == "rust")
                && !workspace_allows_rust_file(
                    repo_root,
                    &file.relative_path,
                    &cargo_layout.included_packages,
                )
            {
                continue;
            }
        }
        let content = fs::read(&file.absolute_path).map_err(|source| ScaffoldError::Io {
            path: file.absolute_path.clone(),
            source,
        })?;
        input_witnesses.insert(
            file.relative_path.to_string_lossy().replace('\\', "/"),
            witness_bytes(b"elements.source-input/1\0", &content),
        );
    }
    Ok(input_witnesses)
}

/// Read and validate the source snapshot embedded in the scaffold model record.
///
/// # Errors
/// Returns an error when the extension exists but is malformed, unsupported, or non-canonical.
pub fn source_snapshot_from_model(
    model: &ArchitectureModel,
) -> Result<Option<SourceSnapshotMetadata>, String> {
    let Some(value) = model
        .model()
        .and_then(|record| record.extensions.get(SOURCE_SNAPSHOT_EXTENSION))
    else {
        return Ok(None);
    };
    let metadata: SourceSnapshotMetadata = serde_json::from_value(value.clone())
        .map_err(|error| format!("invalid {SOURCE_SNAPSHOT_EXTENSION}: {error}"))?;
    if metadata.schema_version != SOURCE_SNAPSHOT_SCHEMA_VERSION {
        return Err(format!(
            "unsupported source snapshot schema {:?}",
            metadata.schema_version
        ));
    }
    let canonical_languages = metadata
        .languages
        .iter()
        .cloned()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect::<Vec<_>>();
    if canonical_languages != metadata.languages {
        return Err("source snapshot languages must be sorted and unique".into());
    }
    Ok(Some(metadata))
}

pub(crate) fn source_snapshot_metadata(
    input_witnesses: &BTreeMap<String, ContentWitness>,
    languages: &BTreeSet<String>,
) -> SourceSnapshotMetadata {
    let mut digest = Sha256::new();
    digest.update(b"elements.source-snapshot/1\0");
    update_digest_chunk(&mut digest, b"languages");
    for language in languages {
        update_digest_chunk(&mut digest, language.as_bytes());
    }
    update_digest_chunk(&mut digest, b"inputs");
    for (path, witness) in input_witnesses {
        update_digest_chunk(&mut digest, path.as_bytes());
        update_digest_chunk(&mut digest, witness.as_str().as_bytes());
    }
    SourceSnapshotMetadata {
        schema_version: SOURCE_SNAPSHOT_SCHEMA_VERSION.into(),
        content_witness: ContentWitness::new(format!("sha256:{:x}", digest.finalize()))
            .expect("SHA-256 formatting is a valid content witness"),
        languages: languages.iter().cloned().collect(),
        input_count: input_witnesses.len(),
    }
}

fn update_digest_chunk(digest: &mut Sha256, chunk: &[u8]) {
    digest.update((chunk.len() as u64).to_be_bytes());
    digest.update(chunk);
}

fn is_fixture_artifact(path: &Path) -> bool {
    let in_fixture_directory = is_fixture_path(path);
    let supported_extension = path
        .extension()
        .and_then(|extension| extension.to_str())
        .is_some_and(|extension| {
            FIXTURE_EXTENSIONS
                .iter()
                .any(|candidate| extension.eq_ignore_ascii_case(candidate))
        });
    let generated = path.components().any(|component| {
        component
            .as_os_str()
            .to_str()
            .is_some_and(|value| value.eq_ignore_ascii_case("generated"))
    }) || path
        .file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| {
            let name = name.to_ascii_lowercase();
            name.contains(".generated.") || name.contains("_generated.")
        });
    in_fixture_directory && supported_extension && !generated
}

/// Identifies conventional fixture paths without suppressing extraction diagnostics.
fn is_fixture_path(path: &Path) -> bool {
    path.components().any(|component| {
        component.as_os_str().to_str().is_some_and(|value| {
            FIXTURE_DIRECTORIES
                .iter()
                .any(|directory| value.eq_ignore_ascii_case(directory))
        })
    })
}

fn fixture_artifact_result(path: &Path, content: &[u8]) -> ExtractionResult {
    ExtractionResult {
        facts: FileFacts {
            path: path.to_string_lossy().replace('\\', "/"),
            language: "fixture".into(),
            package_name: None,
            module_name: None,
            imports: vec![],
            symbols: vec![],
            relations: vec![],
            has_main: false,
            is_test: true,
            is_generated: false,
            lines_of_code: String::from_utf8_lossy(content).lines().count(),
            parse_confidence: Confidence::CERTAIN,
        },
        warnings: vec![],
    }
}

#[derive(Default)]
struct CargoLayout {
    included_packages: BTreeSet<String>,
    manifest_inputs: BTreeSet<String>,
    manifest_directories: BTreeSet<String>,
}

fn witness_manifests(
    files: &[SourceFile],
    manifest_inputs: &BTreeSet<String>,
    languages: &BTreeSet<String>,
    input_witnesses: &mut BTreeMap<String, ContentWitness>,
) -> Result<(), ScaffoldError> {
    let go_enabled = languages.is_empty() || languages.contains("go");
    for file in files.iter().filter(|file| {
        (go_enabled
            && file
                .relative_path
                .file_name()
                .is_some_and(|n| n == "go.mod"))
            || manifest_inputs.contains(&file.relative_path.to_string_lossy().replace('\\', "/"))
    }) {
        let content = fs::read(&file.absolute_path).map_err(|source| ScaffoldError::Io {
            path: file.absolute_path.clone(),
            source,
        })?;
        input_witnesses.insert(
            file.relative_path.to_string_lossy().replace('\\', "/"),
            witness_bytes(b"elements.source-input/1\0", &content),
        );
    }
    Ok(())
}

fn cargo_layout(
    _repo_root: &Path,
    files: &[SourceFile],
    rust_enabled: bool,
) -> Result<CargoLayout, ScaffoldError> {
    if !rust_enabled {
        return Ok(CargoLayout::default());
    }
    let manifest_inputs = files
        .iter()
        .filter(|file| {
            file.relative_path
                .file_name()
                .is_some_and(|name| name == "Cargo.toml")
        })
        .map(|file| file.relative_path.to_string_lossy().replace('\\', "/"))
        .collect::<BTreeSet<_>>();
    let manifest_directories = files
        .iter()
        .filter(|file| {
            file.relative_path
                .file_name()
                .is_some_and(|name| name == "Cargo.toml")
        })
        .map(|file| manifest_directory(&file.relative_path))
        .collect::<BTreeSet<_>>();
    let mut manifests = BTreeMap::new();
    for file in files.iter().filter(|file| {
        file.relative_path
            .file_name()
            .is_some_and(|name| name == "Cargo.toml")
    }) {
        let text = fs::read_to_string(&file.absolute_path).map_err(|source| ScaffoldError::Io {
            path: file.absolute_path.clone(),
            source,
        })?;
        let Ok(manifest) = toml::from_str::<CargoManifest>(&text) else {
            continue;
        };
        manifests.insert(manifest_directory(&file.relative_path), manifest);
    }
    let workspaces = manifests
        .iter()
        .filter_map(|(path, manifest)| manifest.workspace.as_ref().map(|value| (path, value)))
        .collect::<Vec<_>>();
    let mut included_packages = BTreeSet::new();
    for (package_path, manifest) in &manifests {
        if !manifest_has_valid_package(manifest) {
            continue;
        }
        let governing_workspaces = workspaces
            .iter()
            .filter(|(workspace_path, _)| repo_path_contains(workspace_path, package_path))
            .collect::<Vec<_>>();
        let excluded = governing_workspaces
            .iter()
            .any(|(workspace_path, workspace)| {
                let relative = relative_repo_path(workspace_path, package_path);
                relative != "."
                    && workspace
                        .exclude
                        .iter()
                        .any(|pattern| cargo_path_matches(pattern, &relative))
            });
        let nearest = governing_workspaces.into_iter().max_by_key(|(path, _)| {
            if path.as_str() == "." {
                0
            } else {
                path.split('/').count()
            }
        });
        let selected = nearest.is_none_or(|(workspace_path, workspace)| {
            let relative = relative_repo_path(workspace_path, package_path);
            relative == "."
                || workspace
                    .members
                    .iter()
                    .any(|pattern| cargo_path_matches(pattern, &relative))
        });
        if selected && !excluded {
            included_packages.insert(package_path.clone());
        }
    }
    Ok(CargoLayout {
        included_packages,
        manifest_inputs,
        manifest_directories,
    })
}

fn manifest_directory(path: &Path) -> String {
    path.parent().map_or_else(
        || ".".to_owned(),
        |parent| {
            let value = parent.to_string_lossy().replace('\\', "/");
            if value.is_empty() {
                ".".to_owned()
            } else {
                value
            }
        },
    )
}

fn repo_path_contains(parent: &str, child: &str) -> bool {
    parent == "." || child == parent || child.starts_with(&format!("{parent}/"))
}

fn relative_repo_path(parent: &str, child: &str) -> String {
    if parent == child {
        ".".to_owned()
    } else if parent == "." {
        child.to_owned()
    } else {
        child
            .strip_prefix(&format!("{parent}/"))
            .unwrap_or(child)
            .to_owned()
    }
}

fn workspace_allows_rust_file(
    repo_root: &Path,
    file: &Path,
    included_cargo_packages: &BTreeSet<String>,
) -> bool {
    match nearest_cargo_boundary(repo_root, file) {
        Some(CargoBoundary::Package(package)) => included_cargo_packages.contains(&package),
        Some(CargoBoundary::NonPackage) | None => true,
    }
}

enum CargoBoundary {
    Package(String),
    NonPackage,
}

fn nearest_cargo_boundary(repo_root: &Path, file: &Path) -> Option<CargoBoundary> {
    let mut directory = repo_root.join(file).parent()?.to_path_buf();
    loop {
        if let Ok(text) = fs::read_to_string(directory.join("Cargo.toml")) {
            let path = directory
                .strip_prefix(repo_root)
                .ok()?
                .to_string_lossy()
                .replace('\\', "/");
            let path = if path.is_empty() { ".".into() } else { path };
            return Some(
                toml::from_str::<CargoManifest>(&text)
                    .ok()
                    .filter(manifest_has_valid_package)
                    .map_or(CargoBoundary::NonPackage, |_| CargoBoundary::Package(path)),
            );
        }
        if directory == repo_root || !directory.pop() {
            return None;
        }
    }
}

fn manifest_has_valid_package(manifest: &CargoManifest) -> bool {
    manifest
        .package
        .as_ref()
        .is_some_and(|package| !package.name.trim().is_empty())
}

fn cargo_path_matches(pattern: &str, path: &str) -> bool {
    glob::Pattern::new(pattern).is_ok_and(|pattern| pattern.matches_path(Path::new(path)))
}

#[allow(clippy::too_many_lines)]
#[allow(clippy::too_many_arguments)]
fn records_from_facts(
    repo_root: &Path,
    extracted: &[ExtractionResult],
    input_witnesses: &BTreeMap<String, ContentWitness>,
    languages: &BTreeSet<String>,
    mut warnings: Vec<String>,
    identities: &mut Registry,
    included_cargo_packages: &BTreeSet<String>,
    cargo_manifest_directories: &BTreeSet<String>,
) -> Result<ScaffoldOutput, ScaffoldError> {
    let codebase_id = identities
        .resolve(
            Kind::Codebase,
            Locator {
                kind: Some(Kind::Codebase),
                ..Locator::default()
            },
            "",
        )?
        .0
        .id
        .clone();
    let repo_name = repo_root.file_name().map_or_else(
        || "repository".into(),
        |name| name.to_string_lossy().into_owned(),
    );
    let source_snapshot = source_snapshot_metadata(input_witnesses, languages);
    let mut file_witness_counts = BTreeMap::<String, usize>::new();
    for result in extracted {
        if let Some(witness) = input_witnesses.get(&result.facts.path) {
            *file_witness_counts.entry(witness.to_string()).or_default() += 1;
        }
    }
    let mut records = vec![
        Record::Model(Model {
            common: common(RecordType::Model, format!("model:{codebase_id}"), "", 1.0),
            name: repo_name.clone(),
            version: "0.1.0".into(),
            description: String::new(),
            extensions: BTreeMap::from([(
                SOURCE_SNAPSHOT_EXTENSION.into(),
                serde_json::to_value(&source_snapshot)?,
            )]),
        }),
        Record::Element(Box::new(Element {
            common: common(RecordType::Element, codebase_id.clone(), "", 1.0),
            kind: ElementKind::Codebase,
            name: repo_name,
            language: String::new(),
            origin: Some(Origin::Handwritten),
            stability: None,
            structural_level: Some(StructuralLevel::Codebase),
            tags: vec![],
            semantic_locator: Some(semantic_locator(&Locator {
                kind: Some(Kind::Codebase),
                ..Locator::default()
            })),
            summary: String::new(),
            loc: extracted
                .iter()
                .map(|result| result.facts.lines_of_code)
                .sum(),
            public_symbol_count: 0,
            child_count: extracted.len(),
            dependency_count: 0,
            parse_confidence: Some(1.0),
            warnings: vec![],
            top_level_symbols: vec![],
            exports: vec![],
            classes: vec![],
            functions: vec![],
            extensions: BTreeMap::new(),
        })),
    ];
    let mut file_ids = BTreeMap::new();
    let mut package_ids = BTreeMap::new();
    let file_package_paths = extracted
        .iter()
        .map(|result| {
            (
                result.facts.path.clone(),
                package_path(repo_root, &result.facts, included_cargo_packages),
            )
        })
        .collect::<BTreeMap<_, _>>();
    let mut package_keys = extracted
        .iter()
        .filter_map(|result| {
            file_package_paths[&result.facts.path]
                .as_ref()
                .map(|path| (result.facts.language.clone(), path.clone()))
        })
        .collect::<BTreeSet<_>>();
    package_keys.extend(
        included_cargo_packages
            .iter()
            .cloned()
            .map(|path| ("rust".to_owned(), path)),
    );
    let rust_module_overrides: BTreeMap<String, String> = extracted
        .iter()
        .filter(|result| result.facts.language == "rust")
        .flat_map(|result| {
            result.facts.imports.iter().filter_map(|import| {
                if import.raw.contains("::") {
                    return None;
                }
                let target = import.resolved_path.clone()?;
                let parent = result.facts.module_name.as_deref().unwrap_or("crate");
                let module = if parent == "crate" {
                    import.raw.clone()
                } else {
                    format!("{parent}::{}", import.raw)
                };
                Some((target, module))
            })
        })
        .collect();
    let mut dependency_ids = BTreeSet::new();
    for (language, package_path) in &package_keys {
        let locator = Locator {
            kind: Some(Kind::Package),
            language: language.clone(),
            package_path: package_path.clone(),
            ..Locator::default()
        };
        let package_id = identities
            .resolve(Kind::Package, locator.clone(), "")?
            .0
            .id
            .clone();
        package_ids.insert((language.clone(), package_path.clone()), package_id.clone());
        records.push(Record::Element(Box::new(basic_element(
            &package_id,
            ElementKind::Package,
            StructuralLevel::Package,
            package_path.rsplit('/').next().unwrap_or(".").to_owned(),
            language.clone(),
            semantic_locator(&locator),
        ))));
    }

    let directory_paths = relevant_directory_paths(extracted, &package_keys);
    let mut directory_ids = BTreeMap::new();
    for path in &directory_paths {
        let locator = Locator {
            kind: Some(Kind::Directory),
            repo_relative_path: path.clone(),
            ..Locator::default()
        };
        let directory_id = identities
            .resolve(Kind::Directory, locator.clone(), "")?
            .0
            .id
            .clone();
        directory_ids.insert(path.clone(), directory_id.clone());
        records.push(Record::Element(Box::new(basic_element(
            &directory_id,
            ElementKind::Directory,
            StructuralLevel::Directory,
            path.rsplit('/').next().unwrap_or(path).to_owned(),
            String::new(),
            semantic_locator(&locator),
        ))));
    }

    for path in &directory_paths {
        let directory_id = &directory_ids[path];
        let parent_path = repo_parent(path);
        let package_parent =
            directory_package_parent(path, &parent_path, &package_ids, cargo_manifest_directories);
        let parent_id = package_parent.or_else(|| {
            (parent_path != ".")
                .then(|| directory_ids.get(&parent_path).cloned())
                .flatten()
        });
        records.push(containment(
            parent_id.as_deref().unwrap_or(&codebase_id),
            directory_id,
            ContainmentType::Physical,
            true,
            path,
        ));
    }

    for ((_, package_path), package_id) in &package_ids {
        let parent_id = if package_path == "." {
            &codebase_id
        } else {
            &directory_ids[package_path]
        };
        records.push(containment(
            parent_id,
            package_id,
            ContainmentType::Package,
            true,
            package_path,
        ));
    }

    for result in extracted {
        let facts = &result.facts;
        let package_path = file_package_paths[&facts.path].as_ref();
        let package_id =
            package_path.map(|path| package_ids[&(facts.language.clone(), path.clone())].clone());
        let locator = Locator {
            kind: Some(Kind::File),
            language: facts.language.clone(),
            repo_relative_path: facts.path.clone(),
            ..Locator::default()
        };
        // A content witness is a safe move/rename hint only when it identifies
        // exactly one file in the current extraction. Repeated boilerplate must
        // not collapse distinct current files onto one persistent identity.
        let fingerprint = input_witnesses
            .get(&facts.path)
            .filter(|witness| file_witness_counts.get(witness.as_str()) == Some(&1))
            .map_or("", ContentWitness::as_str);
        let file_id = identities
            .resolve(Kind::File, locator.clone(), fingerprint)?
            .0
            .id
            .clone();
        file_ids.insert(facts.path.clone(), file_id.clone());
        let symbol_names: Vec<_> = facts
            .symbols
            .iter()
            .map(|symbol| symbol.qualified_name.clone())
            .collect();
        let exports: Vec<_> = facts
            .symbols
            .iter()
            .filter(|symbol| symbol.exported)
            .map(|symbol| symbol.qualified_name.clone())
            .collect();
        let functions = facts
            .symbols
            .iter()
            .filter(|symbol| matches!(symbol.kind, SymbolKind::Function | SymbolKind::Method))
            .map(|symbol| FunctionFact {
                name: symbol.qualified_name.clone(),
                kind: format!("{:?}", symbol.kind).to_lowercase(),
                arity: symbol.arity.unwrap_or(0),
                is_async: web::is_web_language(&facts.language) && symbol.is_async,
                is_public: symbol.exported,
            })
            .collect();
        records.push(Record::Element(Box::new(Element {
            common: common(
                RecordType::Element,
                file_id.clone(),
                &facts.path,
                facts.parse_confidence.get(),
            ),
            kind: ElementKind::File,
            name: Path::new(&facts.path)
                .file_name()
                .map_or_else(String::new, |name| name.to_string_lossy().into_owned()),
            language: facts.language.clone(),
            origin: Some(if facts.is_generated {
                Origin::Generated
            } else {
                Origin::Handwritten
            }),
            stability: None,
            structural_level: Some(StructuralLevel::File),
            tags: if facts.language == "fixture" || is_fixture_path(Path::new(&facts.path)) {
                vec!["test".into(), "fixture".into()]
            } else if web::is_web_language(&facts.language) {
                web::file_tags(facts)
            } else if facts.is_test {
                vec!["test".into()]
            } else {
                vec![]
            },
            semantic_locator: Some(semantic_locator(&locator)),
            summary: String::new(),
            loc: facts.lines_of_code,
            public_symbol_count: exports.len(),
            child_count: facts.symbols.len(),
            dependency_count: facts.imports.len(),
            parse_confidence: Some(facts.parse_confidence.get()),
            warnings: result
                .warnings
                .iter()
                .map(|warning| warning.message.clone())
                .collect(),
            top_level_symbols: symbol_names,
            exports,
            classes: vec![],
            functions,
            extensions: BTreeMap::new(),
        })));
        let file_parent_path = repo_parent(&facts.path);
        let parent_id = package_path
            .filter(|package_path| package_path.as_str() == file_parent_path.as_str())
            .and_then(|package_path| {
                package_ids.get(&(facts.language.clone(), package_path.clone()))
            })
            .or_else(|| directory_ids.get(&file_parent_path))
            .or(package_id.as_ref())
            .unwrap_or(&codebase_id);
        records.push(containment(
            parent_id,
            &file_id,
            ContainmentType::File,
            true,
            &facts.path,
        ));
        let locator_package_path = package_path.map_or("", String::as_str);
        emit_declarations(
            facts,
            &file_id,
            locator_package_path,
            identities,
            &mut records,
        )?;
        emit_relations(facts, locator_package_path, identities, &mut records)?;
        if facts.language == "rust"
            && let (Some(package_id), Some(package_path)) = (&package_id, package_path)
        {
            emit_rust_structure(
                repo_root,
                facts,
                rust_module_overrides.get(&facts.path).map(String::as_str),
                package_id,
                &file_id,
                package_path,
                identities,
                &mut records,
                &mut warnings,
            )?;
        }
    }
    let rust_modules: Vec<_> = extracted
        .iter()
        .filter(|result| result.facts.language == "rust")
        .filter(|result| file_package_paths[&result.facts.path].is_some())
        .filter_map(|result| {
            Some(RustModuleTarget {
                package: result.facts.package_name.clone()?,
                module: rust_module_overrides
                    .get(&result.facts.path)
                    .cloned()
                    .or_else(|| result.facts.module_name.clone())?,
                path: result.facts.path.clone(),
                id: file_ids.get(&result.facts.path)?.clone(),
            })
        })
        .collect();
    for result in extracted {
        if result.facts.language == "rust" && file_package_paths[&result.facts.path].is_none() {
            continue;
        }
        let source = &file_ids[&result.facts.path];
        if web::is_web_language(&result.facts.language) {
            web::project_dependencies(result, source, &file_ids, &mut dependency_ids, &mut records);
            continue;
        }
        for import in &result.facts.imports {
            let runtime_target =
                resolve_internal_import(&result.facts, import, &file_ids, &rust_modules);
            if let Some((_target_path, target)) = runtime_target {
                // Importing a sibling through the package facade while that
                // facade is executing does not create a recursive file load.
                if target != source || import.imported_name.is_none() {
                    let dependency_id = format!("dependency:{source}:{target}:{}", import.raw);
                    if dependency_ids.insert(dependency_id.clone()) {
                        records.push(Record::Dependency(Dependency {
                            common: dependency_common(
                                RecordType::Dependency,
                                dependency_id,
                                import.confidence.get(),
                            ),
                            source: source.clone(),
                            target: target.clone(),
                            kind: if import.imported_name.is_some() {
                                DependencyKind::RuntimeImport
                            } else {
                                DependencyKind::Import
                            },
                            direction: "outbound".into(),
                            optional: false,
                            extensions: BTreeMap::from([(
                                "import_scope".into(),
                                serde_json::Value::String(
                                    match import.scope {
                                        elements_core::extraction::ImportScope::Module => "module",
                                        elements_core::extraction::ImportScope::Local => "local",
                                    }
                                    .into(),
                                ),
                            )]),
                        }));
                    }
                }
            }
            if let Some(name) = import.imported_name.as_deref() {
                let structural_path = import
                    .imported_path
                    .as_ref()
                    .or(import.resolved_path.as_ref());
                if let Some(path) = structural_path
                    && let Some(target) = file_ids.get(path)
                {
                    let kind = if import.is_reexport {
                        DependencyKind::ReExport
                    } else {
                        DependencyKind::SymbolImport
                    };
                    let kind_name = serde_json::to_value(kind)
                        .expect("dependency kind serializes")
                        .as_str()
                        .expect("dependency kind is a string")
                        .to_owned();
                    let dependency_id = format!("dependency:{source}:{target}:{kind_name}:{name}");
                    if dependency_ids.insert(dependency_id.clone()) {
                        records.push(Record::Dependency(Dependency {
                            common: dependency_common(
                                RecordType::Dependency,
                                dependency_id,
                                import.confidence.get(),
                            ),
                            source: source.clone(),
                            target: target.clone(),
                            kind,
                            direction: "outbound".into(),
                            optional: false,
                            extensions: BTreeMap::from([
                                (
                                    "relationship_reference".into(),
                                    serde_json::json!({
                                        "tag": "imported_symbol",
                                        "value": name,
                                    }),
                                ),
                                (
                                    "imported_name".into(),
                                    serde_json::Value::String(name.into()),
                                ),
                                (
                                    "import_scope".into(),
                                    serde_json::Value::String(
                                        match import.scope {
                                            elements_core::extraction::ImportScope::Module => {
                                                "module"
                                            }
                                            elements_core::extraction::ImportScope::Local => {
                                                "local"
                                            }
                                        }
                                        .into(),
                                    ),
                                ),
                            ]),
                        }));
                    }
                }
            }
        }
    }
    refresh_primary_child_counts(&mut records);
    validate_primary_source_tree(&records, &codebase_id)?;
    records[2..].sort_by_key(record_key);
    let project_id = scaffold_project_id(repo_root, &codebase_id)?;
    let source_inputs = input_witnesses.keys().cloned().collect();
    let semantic_records = semantic_records_from_scaffold(
        &records,
        extracted,
        input_witnesses,
        &codebase_id,
        &project_id,
        &source_snapshot,
    )?;
    Ok(ScaffoldOutput {
        records,
        source_snapshot,
        semantic_records,
        lens_definitions: core_lenses(),
        warnings,
        source_inputs,
        registry: RegistryResolutionSummary::default(),
    })
}

fn refresh_primary_child_counts(records: &mut [Record]) {
    let child_counts = records
        .iter()
        .filter_map(|record| match record {
            Record::Containment(containment) if containment.is_primary => {
                Some(containment.parent.as_str())
            }
            _ => None,
        })
        .fold(BTreeMap::<String, usize>::new(), |mut counts, parent| {
            *counts.entry(parent.to_owned()).or_default() += 1;
            counts
        });
    for record in records {
        if let Record::Element(element) = record {
            element.child_count = child_counts
                .get(&element.common.id)
                .copied()
                .unwrap_or_default();
        }
    }
}

fn validate_primary_source_tree(
    records: &[Record],
    codebase_id: &str,
) -> Result<(), ScaffoldError> {
    let source_elements = records
        .iter()
        .filter_map(|record| match record {
            Record::Element(element)
                if matches!(
                    element.kind,
                    ElementKind::Directory | ElementKind::Package | ElementKind::File
                ) =>
            {
                Some(element.common.id.as_str())
            }
            _ => None,
        })
        .collect::<BTreeSet<_>>();
    let mut parents = BTreeMap::new();
    for record in records {
        if let Record::Containment(containment) = record
            && containment.is_primary
            && parents
                .insert(containment.child.as_str(), containment.parent.as_str())
                .is_some()
        {
            return Err(ScaffoldError::Extraction(format!(
                "source Element {} has multiple primary parents",
                containment.child
            )));
        }
    }
    for element_id in source_elements {
        let mut current = element_id;
        let mut visited = BTreeSet::new();
        while current != codebase_id {
            if !visited.insert(current) {
                return Err(ScaffoldError::Extraction(format!(
                    "primary source containment cycle at {element_id}"
                )));
            }
            current = parents.get(current).copied().ok_or_else(|| {
                ScaffoldError::Extraction(format!(
                    "source Element {element_id} has no primary containment path"
                ))
            })?;
        }
    }
    Ok(())
}

fn emit_relations(
    facts: &elements_core::extraction::FileFacts,
    package_path: &str,
    identities: &mut Registry,
    records: &mut Vec<Record>,
) -> Result<(), ScaffoldError> {
    for relation in &facts.relations {
        let Some(source_symbol) = facts
            .symbols
            .iter()
            .find(|symbol| symbol.name == relation.source && symbol.kind == SymbolKind::Type)
        else {
            continue;
        };
        let Some(target_symbol) = facts
            .symbols
            .iter()
            .find(|symbol| symbol.name == relation.target && symbol.kind == SymbolKind::Interface)
        else {
            continue;
        };
        let locator = |symbol: &elements_core::extraction::SymbolFact, kind| Locator {
            kind: Some(kind),
            language: facts.language.clone(),
            package_path: package_path.into(),
            repo_relative_path: facts.path.clone(),
            qualified_name: symbol.qualified_name.clone(),
            ..Locator::default()
        };
        let source = identities
            .resolve(Kind::Type, locator(source_symbol, Kind::Type), "")?
            .0
            .id
            .clone();
        let target = identities
            .resolve(Kind::Interface, locator(target_symbol, Kind::Interface), "")?
            .0
            .id
            .clone();
        records.push(Record::Dependency(Dependency {
            common: dependency_common(
                RecordType::Dependency,
                format!("dependency:{source}:{target}:implements"),
                1.0,
            ),
            source,
            target,
            kind: DependencyKind::Implements,
            direction: "outbound".into(),
            optional: false,
            extensions: BTreeMap::from([(
                "relationship_reference".into(),
                serde_json::json!({
                    "tag": "implemented_trait",
                    "value": target_symbol.qualified_name,
                }),
            )]),
        }));
    }
    Ok(())
}

struct RustModuleTarget {
    package: String,
    module: String,
    path: String,
    id: String,
}

fn package_path(
    repo_root: &Path,
    facts: &elements_core::extraction::FileFacts,
    included_cargo_packages: &BTreeSet<String>,
) -> Option<String> {
    if facts.language == "rust" {
        return match nearest_cargo_boundary(repo_root, Path::new(&facts.path)) {
            Some(CargoBoundary::Package(path)) if included_cargo_packages.contains(&path) => {
                Some(path)
            }
            Some(CargoBoundary::Package(_) | CargoBoundary::NonPackage) | None => None,
        };
    }
    if facts.is_generated {
        return None;
    }
    Some(Path::new(&facts.path).parent().map_or_else(
        || ".".into(),
        |path| {
            let value = path.to_string_lossy().replace('\\', "/");
            if value.is_empty() { ".".into() } else { value }
        },
    ))
}

fn relevant_directory_paths(
    extracted: &[ExtractionResult],
    package_keys: &BTreeSet<(String, String)>,
) -> BTreeSet<String> {
    let mut directories = BTreeSet::new();
    for facts in extracted
        .iter()
        .map(|result| &result.facts)
        .filter(|facts| !facts.is_generated)
    {
        insert_directory_ancestors(&mut directories, &repo_parent(&facts.path));
    }
    for (_, package_path) in package_keys {
        insert_directory_ancestors(&mut directories, package_path);
    }
    directories
}

fn insert_directory_ancestors(directories: &mut BTreeSet<String>, path: &str) {
    let mut current = path;
    while current != "." && !current.is_empty() {
        directories.insert(current.to_owned());
        current = current.rsplit_once('/').map_or(".", |(parent, _)| parent);
    }
}

fn repo_parent(path: &str) -> String {
    path.rsplit_once('/')
        .map_or_else(|| ".".to_owned(), |(parent, _)| parent.to_owned())
}

fn directory_package_parent(
    directory_path: &str,
    parent_path: &str,
    package_ids: &BTreeMap<(String, String), String>,
    cargo_manifest_directories: &BTreeSet<String>,
) -> Option<String> {
    if cargo_manifest_directories.contains(directory_path) {
        return None;
    }
    package_ids
        .get(&("rust".to_owned(), parent_path.to_owned()))
        .cloned()
}

fn basic_element(
    id: &str,
    kind: ElementKind,
    level: StructuralLevel,
    name: String,
    language: String,
    locator: SemanticLocator,
) -> Element {
    Element {
        common: common(RecordType::Element, id.into(), "", 1.0),
        kind,
        name,
        language,
        origin: Some(Origin::Handwritten),
        stability: None,
        structural_level: Some(level),
        tags: vec![],
        semantic_locator: Some(locator),
        summary: String::new(),
        loc: 0,
        public_symbol_count: 0,
        child_count: 0,
        dependency_count: 0,
        parse_confidence: Some(1.0),
        warnings: vec![],
        top_level_symbols: vec![],
        exports: vec![],
        classes: vec![],
        functions: vec![],
        extensions: BTreeMap::new(),
    }
}

fn containment(
    parent: &str,
    child: &str,
    kind: ContainmentType,
    primary: bool,
    path: &str,
) -> Record {
    Record::Containment(Containment {
        common: common(
            RecordType::Containment,
            format!("containment:{parent}:{child}:{kind:?}"),
            path,
            1.0,
        ),
        parent: parent.into(),
        child: child.into(),
        containment_type: Some(kind),
        is_primary: primary,
        extensions: BTreeMap::new(),
    })
}

fn emit_declarations(
    facts: &elements_core::extraction::FileFacts,
    file_id: &str,
    package_path: &str,
    identities: &mut Registry,
    records: &mut Vec<Record>,
) -> Result<(), ScaffoldError> {
    let mut top_ids = BTreeMap::new();
    let mut emitted_ids = BTreeSet::new();
    for symbol in facts
        .symbols
        .iter()
        .filter(|symbol| !matches!(symbol.kind, SymbolKind::Method | SymbolKind::Field))
    {
        let kind = registry_symbol_kind(&symbol.kind);
        let locator = Locator {
            kind: Some(kind),
            language: facts.language.clone(),
            package_path: package_path.into(),
            repo_relative_path: facts.path.clone(),
            qualified_name: symbol.qualified_name.clone(),
            ..Locator::default()
        };
        let id = identities.resolve(kind, locator.clone(), "")?.0.id.clone();
        top_ids.insert(symbol.name.clone(), id.clone());
        if !emitted_ids.insert(id.clone()) {
            continue;
        }
        let mut element = basic_element(
            &id,
            element_symbol_kind(&symbol.kind),
            StructuralLevel::Declaration,
            symbol.name.clone(),
            facts.language.clone(),
            semantic_locator(&locator),
        );
        element.common.source = Some(SourceTrace {
            file: facts.path.clone(),
            language: facts.language.clone(),
            extractor: "elements-rust".into(),
            line_start: symbol.line_start.unwrap_or(0),
            line_end: symbol.line_end.unwrap_or(0),
        });
        records.push(Record::Element(Box::new(element)));
        records.push(containment(
            file_id,
            &id,
            ContainmentType::Declaration,
            true,
            &facts.path,
        ));
    }
    for symbol in facts
        .symbols
        .iter()
        .filter(|symbol| matches!(symbol.kind, SymbolKind::Method | SymbolKind::Field))
    {
        let receiver = symbol
            .qualified_name
            .split('.')
            .rev()
            .nth(1)
            .unwrap_or_default();
        let receiver_type = receiver.split("::").next().unwrap_or(receiver);
        let Some(parent) = top_ids.get(receiver_type) else {
            continue;
        };
        let kind = registry_symbol_kind(&symbol.kind);
        let locator = Locator {
            kind: Some(kind),
            language: facts.language.clone(),
            package_path: package_path.into(),
            repo_relative_path: facts.path.clone(),
            qualified_name: symbol.qualified_name.clone(),
            receiver_type: receiver_type.into(),
            ..Locator::default()
        };
        let id = identities.resolve(kind, locator.clone(), "")?.0.id.clone();
        if !emitted_ids.insert(id.clone()) {
            continue;
        }
        let mut element = basic_element(
            &id,
            element_symbol_kind(&symbol.kind),
            StructuralLevel::Member,
            symbol.name.clone(),
            facts.language.clone(),
            semantic_locator(&locator),
        );
        element.common.source = Some(SourceTrace {
            file: facts.path.clone(),
            language: facts.language.clone(),
            extractor: "elements-rust".into(),
            line_start: symbol.line_start.unwrap_or(0),
            line_end: symbol.line_end.unwrap_or(0),
        });
        records.push(Record::Element(Box::new(element)));
        records.push(containment(
            parent,
            &id,
            ContainmentType::Member,
            true,
            &facts.path,
        ));
    }
    Ok(())
}

fn registry_symbol_kind(kind: &SymbolKind) -> Kind {
    match kind {
        SymbolKind::Type => Kind::Type,
        SymbolKind::Interface => Kind::Interface,
        SymbolKind::Class => Kind::Class,
        SymbolKind::Function => Kind::Function,
        SymbolKind::Method => Kind::Method,
        SymbolKind::Constant => Kind::Const,
        SymbolKind::Variable => Kind::Var,
        SymbolKind::Field => Kind::Field,
    }
}
fn element_symbol_kind(kind: &SymbolKind) -> ElementKind {
    match kind {
        SymbolKind::Type => ElementKind::Type,
        SymbolKind::Interface => ElementKind::Interface,
        SymbolKind::Class => ElementKind::Class,
        SymbolKind::Function => ElementKind::Function,
        SymbolKind::Method => ElementKind::Method,
        SymbolKind::Constant => ElementKind::Const,
        SymbolKind::Variable => ElementKind::Var,
        SymbolKind::Field => ElementKind::Field,
    }
}

#[allow(clippy::too_many_lines)]
#[allow(clippy::too_many_arguments)]
fn emit_rust_structure(
    repo_root: &Path,
    facts: &elements_core::extraction::FileFacts,
    module_override: Option<&str>,
    package_id: &str,
    file_id: &str,
    package_path: &str,
    identities: &mut Registry,
    records: &mut Vec<Record>,
    warnings: &mut Vec<String>,
) -> Result<(), ScaffoldError> {
    let relative = Path::new(&facts.path)
        .strip_prefix(package_path)
        .unwrap_or_else(|_| Path::new(&facts.path));
    let explicit_target = explicit_cargo_target(repo_root, package_path, relative);
    let (target_kind, target_name) = if let Some(target) = explicit_target {
        target
    } else if relative == Path::new("src/lib.rs") {
        (
            "lib",
            facts.package_name.clone().unwrap_or_else(|| "lib".into()),
        )
    } else if relative == Path::new("src/main.rs") || facts.has_main {
        (
            "bin",
            facts.package_name.clone().unwrap_or_else(|| "bin".into()),
        )
    } else if relative.starts_with("tests") {
        (
            "integration_test",
            relative
                .file_stem()
                .unwrap_or_default()
                .to_string_lossy()
                .into_owned(),
        )
    } else {
        (
            "lib",
            facts
                .package_name
                .clone()
                .unwrap_or_else(|| "unknown".into()),
        )
    };
    let target_locator = Locator {
        kind: Some(Kind::CrateTarget),
        language: "rust".into(),
        package_path: package_path.into(),
        target_kind: target_kind.into(),
        target_name: target_name.clone(),
        ..Locator::default()
    };
    let target_id = identities
        .resolve(Kind::CrateTarget, target_locator.clone(), "")?
        .0
        .id
        .clone();
    if !records
        .iter()
        .any(|record| matches!(record, Record::Element(element) if element.common.id == target_id))
    {
        records.push(Record::Element(Box::new(basic_element(
            &target_id,
            ElementKind::CrateTarget,
            StructuralLevel::CrateTarget,
            target_name,
            "rust".into(),
            semantic_locator(&target_locator),
        ))));
        records.push(containment(
            package_id,
            &target_id,
            ContainmentType::CrateTarget,
            false,
            &facts.path,
        ));
    }
    let module_path = module_override
        .or(facts.module_name.as_deref())
        .map_or_else(|| "crate".into(), canonical_rust_module_path);
    let module_locator = Locator {
        kind: Some(Kind::Module),
        language: "rust".into(),
        package_path: package_path.into(),
        target_kind: target_kind.into(),
        target_name: target_locator.target_name.clone(),
        module_path: module_path.clone(),
        ..Locator::default()
    };
    let module_id = identities
        .resolve(Kind::Module, module_locator.clone(), "")?
        .0
        .id
        .clone();
    if records
        .iter()
        .any(|record| matches!(record, Record::Element(element) if element.common.id == module_id))
    {
        warnings.push(format!(
            "{}: ambiguous Rust module ownership for {}",
            facts.path, module_locator.module_path
        ));
    } else {
        records.push(Record::Element(Box::new(basic_element(
            &module_id,
            ElementKind::Module,
            StructuralLevel::Module,
            module_path,
            "rust".into(),
            semantic_locator(&module_locator),
        ))));
        records.push(containment(
            &target_id,
            &module_id,
            ContainmentType::Module,
            false,
            &facts.path,
        ));
    }
    records.push(containment(
        &module_id,
        file_id,
        ContainmentType::ModuleFile,
        false,
        &facts.path,
    ));
    if let Ok(content) = fs::read(repo_root.join(&facts.path)) {
        for inline_path in
            elements_core::rustextract::inline_module_paths(&content, &module_locator.module_path)
        {
            let inline_locator = Locator {
                module_path: inline_path.clone(),
                ..module_locator.clone()
            };
            let inline_id = identities
                .resolve(Kind::Module, inline_locator.clone(), "")?
                .0
                .id
                .clone();
            if records.iter().any(|record| matches!(record, Record::Element(element) if element.common.id == inline_id)) { continue; }
            let parent_path = inline_path
                .rsplit_once("::")
                .map_or("crate", |(parent, _)| parent);
            let parent_locator = Locator {
                module_path: parent_path.into(),
                ..module_locator.clone()
            };
            let parent_id = identities
                .resolve(Kind::Module, parent_locator, "")?
                .0
                .id
                .clone();
            records.push(Record::Element(Box::new(basic_element(
                &inline_id,
                ElementKind::Module,
                StructuralLevel::Module,
                inline_path.clone(),
                "rust".into(),
                semantic_locator(&inline_locator),
            ))));
            records.push(containment(
                &parent_id,
                &inline_id,
                ContainmentType::Module,
                false,
                &facts.path,
            ));
            records.push(containment(
                &inline_id,
                file_id,
                ContainmentType::ModuleFile,
                false,
                &facts.path,
            ));
        }
    }
    Ok(())
}

fn explicit_cargo_target(
    repo_root: &Path,
    package_path: &str,
    relative: &Path,
) -> Option<(&'static str, String)> {
    let contents = fs::read_to_string(repo_root.join(package_path).join("Cargo.toml")).ok()?;
    let manifest: CargoManifest = toml::from_str(&contents).ok()?;
    let relative = relative.to_string_lossy().replace('\\', "/");
    let mut targets = Vec::new();
    if let Some(target) = manifest.lib {
        push_cargo_target(&mut targets, "lib", target, manifest.package.as_ref());
    }
    for target in manifest.bin {
        push_cargo_target(&mut targets, "bin", target, manifest.package.as_ref());
    }
    for target in manifest.test {
        push_cargo_target(
            &mut targets,
            "integration_test",
            target,
            manifest.package.as_ref(),
        );
    }
    for target in manifest.bench {
        push_cargo_target(&mut targets, "bench", target, manifest.package.as_ref());
    }
    for target in manifest.example {
        push_cargo_target(&mut targets, "example", target, manifest.package.as_ref());
    }
    targets
        .into_iter()
        .find(|(_, _, path)| path == &relative)
        .map(|(kind, name, _)| (kind, name))
}

fn push_cargo_target(
    targets: &mut Vec<(&'static str, String, String)>,
    kind: &'static str,
    target: CargoTarget,
    package: Option<&CargoPackage>,
) {
    if let Some(path) = target.path {
        let fallback = if kind == "lib" {
            package.map_or_else(|| "lib".into(), |package| package.name.clone())
        } else {
            Path::new(&path)
                .file_stem()
                .unwrap_or_default()
                .to_string_lossy()
                .into_owned()
        };
        targets.push((kind, target.name.unwrap_or(fallback), path));
    }
}

fn canonical_rust_module_path(module: &str) -> String {
    if module == "crate" || module.starts_with("crate::") {
        module.to_owned()
    } else {
        format!("crate::{module}")
    }
}

fn resolve_internal_import<'a>(
    facts: &elements_core::extraction::FileFacts,
    import: &elements_core::extraction::ImportFact,
    files: &'a BTreeMap<String, String>,
    rust_modules: &'a [RustModuleTarget],
) -> Option<(String, &'a String)> {
    if facts.language == "rust" {
        return resolve_rust_import(facts, &import.raw, rust_modules).or_else(|| {
            let path = import.resolved_path.as_ref()?;
            Some((path.clone(), files.get(path)?))
        });
    }
    if let Some(path) = import.resolved_path.as_ref()
        && let Some(id) = files.get(path)
    {
        return Some((path.clone(), id));
    }
    let module = facts.module_name.as_deref()?;
    let package = import.raw.strip_prefix(module)?.trim_start_matches('/');
    files
        .iter()
        .find(|(path, _)| {
            let parent = Path::new(path).parent().unwrap_or_else(|| Path::new(""));
            parent == Path::new(package)
                || (facts.language == "python"
                    && path
                        .trim_end_matches("/__init__.py")
                        .trim_end_matches(".py")
                        == package.replace('.', "/"))
        })
        .map(|(path, id)| (path.clone(), id))
}

fn resolve_rust_import<'a>(
    facts: &elements_core::extraction::FileFacts,
    raw: &str,
    modules: &'a [RustModuleTarget],
) -> Option<(String, &'a String)> {
    let current_package = facts.package_name.as_deref()?;
    let current_module = facts.module_name.as_deref().unwrap_or("crate");
    let segments: Vec<_> = raw
        .split("::")
        .filter(|segment| !segment.is_empty() && *segment != "*")
        .collect();
    let first = *segments.first()?;
    let (package, module_segments) = match first {
        "crate" | "self" => (current_package, &segments[1..]),
        "super" => {
            let mut base: Vec<_> = current_module
                .split("::")
                .filter(|segment| *segment != "crate")
                .collect();
            let mut offset = 0;
            while segments.get(offset) == Some(&"super") {
                base.pop();
                offset += 1;
            }
            base.extend_from_slice(&segments[offset..]);
            return longest_rust_module(current_package, &base, modules);
        }
        external => {
            let package = modules
                .iter()
                .find(|target| rust_name_eq(&target.package, external))
                .map(|target| target.package.as_str())?;
            (package, &segments[1..])
        }
    };
    let mut base: Vec<_> = if first == "self" {
        current_module
            .split("::")
            .filter(|segment| *segment != "crate")
            .collect()
    } else {
        Vec::new()
    };
    base.extend_from_slice(module_segments);
    longest_rust_module(package, &base, modules)
}

fn longest_rust_module<'a>(
    package: &str,
    segments: &[&str],
    modules: &'a [RustModuleTarget],
) -> Option<(String, &'a String)> {
    (0..=segments.len()).rev().find_map(|length| {
        let module = if length == 0 {
            "crate".to_owned()
        } else {
            format!("crate::{}", segments[..length].join("::"))
        };
        modules
            .iter()
            .find(|target| {
                rust_name_eq(&target.package, package)
                    && target
                        .module
                        .strip_prefix("crate::")
                        .unwrap_or(&target.module)
                        == module.strip_prefix("crate::").unwrap_or(&module)
            })
            .map(|target| (target.path.clone(), &target.id))
    })
}

fn rust_name_eq(left: &str, right: &str) -> bool {
    left.replace('-', "_") == right.replace('-', "_")
}

fn common(record_type: RecordType, id: String, path: &str, confidence: f64) -> CommonFields {
    CommonFields {
        record_type,
        id,
        provenance: Some(Provenance::Extracted),
        confidence: Some(confidence),
        source: (!path.is_empty()).then(|| SourceTrace {
            file: path.into(),
            extractor: "elements-rust".into(),
            ..SourceTrace::default()
        }),
    }
}

fn dependency_common(record_type: RecordType, id: String, confidence: f64) -> CommonFields {
    CommonFields {
        record_type,
        id,
        provenance: Some(Provenance::Extracted),
        confidence: Some(confidence),
        // Dependency::source is the relationship endpoint on the CCSM wire
        // format, so CommonFields::source cannot also carry a SourceTrace.
        source: None,
    }
}

fn semantic_locator(locator: &Locator) -> SemanticLocator {
    SemanticLocator {
        kind: locator.kind.map_or_else(String::new, |kind| {
            match kind {
                Kind::Codebase => "codebase",
                Kind::Directory => "directory",
                Kind::Package => "package",
                Kind::File => "file",
                Kind::CrateTarget => "crate_target",
                Kind::Module => "module",
                Kind::Type => "type",
                Kind::Interface => "interface",
                Kind::Class => "class",
                Kind::Function => "function",
                Kind::Const => "const",
                Kind::Var => "var",
                Kind::Method => "method",
                Kind::Field => "field",
            }
            .into()
        }),
        language: locator.language.clone(),
        package_path: locator.package_path.clone(),
        qualified_name: locator.qualified_name.clone(),
        receiver_type: locator.receiver_type.clone(),
        repo_relative_path: locator.repo_relative_path.clone(),
        target_kind: locator.target_kind.clone(),
        target_name: locator.target_name.clone(),
        module_path: locator.module_path.clone(),
        fingerprint: String::new(),
    }
}

fn record_key(record: &Record) -> (u8, String) {
    match record {
        Record::Element(element) => (0, element.common.id.clone()),
        Record::Containment(relation) => (1, relation.common.id.clone()),
        Record::Dependency(relation) => (2, relation.common.id.clone()),
        _ => (3, format!("{:?}", record.record_type())),
    }
}

#[allow(clippy::too_many_lines)]
fn semantic_records_from_scaffold(
    records: &[Record],
    extracted: &[ExtractionResult],
    input_witnesses: &BTreeMap<String, ContentWitness>,
    codebase_id: &str,
    project_id: &ProjectId,
    source_snapshot: &SourceSnapshotMetadata,
) -> Result<Vec<V6Record>, ScaffoldError> {
    let snapshot_content = source_snapshot.content_witness.clone();
    let aggregate_input = snapshot_content.clone();
    let snapshot = SnapshotWitness {
        snapshot_id: v6_id(format!("snapshot:{}", &snapshot_content.as_str()[7..])),
        content_witness: snapshot_content,
        observed_at: v6_id("content-addressed"),
        provider_id: v6_id("elements.source-extractors"),
        input_witnesses: vec![aggregate_input.clone()],
    };
    let applicability = |semantic_plane: &str| ApplicabilityContext {
        project_id: project_id.clone(),
        semantic_plane: Some(v6_id(semantic_plane)),
        repository: Some(v6_id(format!("repository:{codebase_id}"))),
        revision: Some(snapshot.snapshot_id.clone()),
        branch: None,
        scope_element_ids: vec![v6_id(codebase_id)],
        scope_path_patterns: vec![],
        language: None,
        analyzer_id: Some(v6_id("elements.source-extractors")),
        analyzer_version: Some(v6_id(env!("CARGO_PKG_VERSION"))),
        build_profile: None,
        build_features: vec![],
        build_target: None,
        dependency_resolution_witness: None,
        environment: None,
        configuration_witness: None,
        deployment_target: None,
        runtime_interval: None,
        extensions: BTreeMap::new(),
    };
    let provenance = || V6Provenance {
        kind: V6ProvenanceKind::Observed,
        actor: v6_id("elements.source-extractors"),
        authority_witness: None,
    };

    let lenses = core_lenses();
    let mut result = relationship_type_definitions()?;
    result.extend(lenses.iter().cloned().map(V6Record::LensDefinition));
    let definition_revisions = result
        .iter()
        .filter_map(|record| match record {
            V6Record::RelationshipType(definition) => Some((
                definition.relationship_type_id.to_string(),
                (definition.id.clone(), definition.content_witness.clone()),
            )),
            _ => None,
        })
        .collect::<BTreeMap<_, _>>();

    for element in records.iter().filter_map(|record| match record {
        Record::Element(element) => Some(element.as_ref()),
        _ => None,
    }) {
        let observed = ObservedElementRecord {
            schema_version: V6_SEMANTIC_GRAPH_SCHEMA_VERSION.into(),
            record_type: "observed_element".into(),
            id: v6_id(element.common.id.clone()),
            revision_id: v6_id(format!(
                "observed-element:{}:{}",
                element.common.id, snapshot.snapshot_id
            )),
            element_kind: v6_id(element_kind_name(element.kind)),
            name: (!element.name.is_empty()).then(|| element.name.clone()),
            semantic_locator: element.semantic_locator.clone(),
            source_fragments: element
                .common
                .source
                .as_ref()
                .and_then(|source| {
                    input_witnesses.get(&source.file).map(|input_witness| {
                        elements_schema::ObservedSourceFragment {
                            repo_relative_path: v6_id(&source.file),
                            language: v6_id(if source.language.is_empty() {
                                &element.language
                            } else {
                                &source.language
                            }),
                            line_start: (source.line_start > 0).then_some(source.line_start),
                            line_end: (source.line_end > 0).then_some(source.line_end),
                            input_witness: input_witness.clone(),
                        }
                    })
                })
                .into_iter()
                .collect(),
            source_scope: elements_schema::ObservedSourceScope {
                test: element.tags.iter().any(|tag| tag == "test"),
                generated_code: element.origin == Some(Origin::Generated)
                    || element.tags.iter().any(|tag| tag == "generated"),
                third_party_code: element.origin == Some(Origin::External)
                    || element.tags.iter().any(|tag| tag == "third_party"),
                unsupported_language: false,
            },
            content_witness: zero_witness(),
            snapshot: snapshot.clone(),
            applicability: applicability("elements.plane/source"),
            provenance: provenance(),
            recorded_at: v6_id("content-addressed"),
        };
        result.push(finalize_v6(V6Record::ObservedElement(observed))?);
    }

    for record in records {
        let relationship = match record {
            Record::Containment(edge) => {
                let relationship_type = match edge.containment_type {
                    Some(ContainmentType::Declaration | ContainmentType::Member) => {
                        "elements.core/lexically_declares"
                    }
                    Some(
                        ContainmentType::Physical
                        | ContainmentType::Package
                        | ContainmentType::File,
                    )
                    | None => "elements.core/source_contains",
                    // Cargo/module structure remains a sparse build-lens
                    // observation until a build analyzer witnesses inclusion.
                    Some(
                        ContainmentType::CrateTarget
                        | ContainmentType::Module
                        | ContainmentType::ModuleFile,
                    ) => continue,
                };
                Some((
                    edge.common.id.as_str(),
                    edge.parent.as_str(),
                    edge.child.as_str(),
                    relationship_type,
                ))
            }
            Record::Dependency(edge) => Some((
                edge.common.id.as_str(),
                edge.source.as_str(),
                edge.target.as_str(),
                "elements.core/depends_on",
            )),
            _ => None,
        };
        let Some((legacy_id, source, target, relationship_type)) = relationship else {
            continue;
        };
        let (definition_revision_id, definition_witness) = &definition_revisions[relationship_type];
        let observed = ObservedRelationshipRecord {
            schema_version: V6_SEMANTIC_GRAPH_SCHEMA_VERSION.into(),
            record_type: "observed_relationship".into(),
            id: v6_id(format!("semantic:{legacy_id}")),
            revision_id: v6_id(format!(
                "observed-relationship:{legacy_id}:{}",
                snapshot.snapshot_id
            )),
            source_element_id: v6_id(source),
            target_element_id: v6_id(target),
            relationship_type_id: relationship_type_id(relationship_type),
            relationship_definition_revision_id: Some(definition_revision_id.clone()),
            relationship_definition_witness: Some(definition_witness.clone()),
            content_witness: zero_witness(),
            snapshot: snapshot.clone(),
            applicability: applicability(if relationship_type == "elements.core/depends_on" {
                "elements.plane/dependency"
            } else {
                "elements.plane/source"
            }),
            provenance: provenance(),
            recorded_at: v6_id("content-addressed"),
            extensions: BTreeMap::new(),
        };
        result.push(finalize_v6(V6Record::ObservedRelationship(observed))?);
    }

    let fixture_incomplete = extracted
        .iter()
        .filter(|extraction| is_fixture_path(Path::new(&extraction.facts.path)))
        .any(|extraction| {
            !extraction.warnings.is_empty() || extraction.facts.parse_confidence.get() < 1.0
        });
    let production_incomplete = extracted
        .iter()
        .filter(|extraction| !is_fixture_path(Path::new(&extraction.facts.path)))
        .any(|extraction| {
            !extraction.warnings.is_empty() || extraction.facts.parse_confidence.get() < 1.0
        });
    for relationship_type in elements_schema::CORE_RELATIONSHIP_TYPES {
        let (state, limitation) = match *relationship_type {
            "elements.core/source_contains" => (
                CoverageState::Partial,
                "source traversal covers selected source/package inputs and their deterministic ancestor directories; it does not claim complete filesystem, generated-source, symlink, or build coverage",
            ),
            "elements.core/lexically_declares" => (
                CoverageState::Partial,
                match (production_incomplete, fixture_incomplete) {
                    (true, true) => {
                        "selected addressable declarations only; production inputs and fixture inputs both had parse warnings or reduced confidence"
                    }
                    (true, false) => {
                        "selected addressable declarations only; at least one production input had parse warnings or reduced confidence"
                    }
                    (false, true) => {
                        "selected addressable declarations only; fixture inputs had parse warnings or reduced confidence and are retained as diagnostics; no production-source parse gap was observed"
                    }
                    (false, false) => {
                        "selected addressable declarations only; lower-level syntax is intentionally not promoted"
                    }
                },
            ),
            "elements.core/depends_on" => (
                CoverageState::Partial,
                "syntactically resolved imports and conservative implements evidence only; no type, call, or dynamic-dispatch completeness",
            ),
            _ => (
                CoverageState::NotObserved,
                "the built-in source extractors do not claim semantic, build, artifact, runtime, deployment, or ownership completeness",
            ),
        };
        let coverage_id = format!("coverage:{relationship_type}:{codebase_id}");
        let mut coverage_applicability =
            applicability(semantic_plane_for_relationship(relationship_type));
        if *relationship_type == "elements.core/source_contains" {
            // A generated source-coverage claim is repository-wide only when
            // its path population says so explicitly. An opaque codebase or
            // package Element ID cannot safely stand in for that population.
            coverage_applicability.scope_element_ids.clear();
            coverage_applicability.scope_path_patterns = vec![v6_id("**")];
        }
        let coverage = ObservationCoverageRecord {
            schema_version: V6_OBSERVATION_COVERAGE_SCHEMA_VERSION.into(),
            record_type: "observation_coverage".into(),
            coverage_id: v6_id(&coverage_id),
            revision_id: v6_id(format!("{coverage_id}:{}", snapshot.snapshot_id)),
            revision: 1,
            content_witness: zero_witness(),
            relationship_type_id: Some(relationship_type_id(*relationship_type)),
            relationship_family_id: None,
            state,
            applicability: coverage_applicability,
            snapshot: snapshot.clone(),
            provider_id: v6_id("elements.source-extractors"),
            analyzer_id: v6_id("elements.source-extractors"),
            analyzer_version: v6_id(env!("CARGO_PKG_VERSION")),
            relationship_definition_revision_ids: vec![
                definition_revisions[*relationship_type].0.clone(),
            ],
            input_witnesses: vec![aggregate_input.clone()],
            limitations: Some(limitation.into()),
            provenance: provenance(),
            recorded_at: v6_id("content-addressed"),
        };
        result.push(finalize_v6(V6Record::ObservationCoverage(coverage))?);
    }

    result.sort_by(|left, right| {
        (
            semantic_record_rank(left),
            left.record_id(),
            left.revision_id(),
        )
            .cmp(&(
                semantic_record_rank(right),
                right.record_id(),
                right.revision_id(),
            ))
    });
    Ok(result)
}

#[derive(Clone, Debug)]
struct BroadUnitCandidate {
    unit_id: V6Identity,
    kind: V6Identity,
    path: V6Identity,
    excluded_reason: Option<V6Identity>,
}

#[allow(clippy::too_many_lines)]
fn scaffold_coverage_evidence(
    records: &[Record],
    semantic_records: &[V6Record],
    source_snapshot: &SourceSnapshotMetadata,
    warnings: &[String],
) -> ScaffoldCoverageEvidence {
    let observed = semantic_records
        .iter()
        .filter_map(|record| match record {
            V6Record::ObservedElement(value) => Some((value.id.as_str(), value)),
            _ => None,
        })
        .collect::<BTreeMap<_, _>>();
    let mut candidates = records
        .iter()
        .filter_map(|record| match record {
            Record::Element(element)
                if matches!(element.kind, ElementKind::Package | ElementKind::Directory) =>
            {
                let path = element
                    .semantic_locator
                    .as_ref()
                    .map(|locator| locator.repo_relative_path.as_str())
                    .filter(|path| !path.is_empty())
                    .or_else(|| {
                        element
                            .common
                            .source
                            .as_ref()
                            .map(|source| source.file.as_str())
                    })
                    .unwrap_or(element.common.id.as_str());
                if path == "." || path.is_empty() {
                    return None;
                }
                let excluded_reason = scaffold_unit_exclusion(path);
                Some(BroadUnitCandidate {
                    unit_id: v6_id(element.common.id.clone()),
                    kind: v6_id(match element.kind {
                        ElementKind::Package => "package",
                        ElementKind::Directory => "directory",
                        _ => unreachable!(),
                    }),
                    path: v6_id(path),
                    excluded_reason,
                })
            }
            _ => None,
        })
        .collect::<Vec<_>>();
    candidates.sort_by(|left, right| {
        left.path
            .cmp(&right.path)
            .then(left.unit_id.cmp(&right.unit_id))
    });

    let package_available = candidates.iter().any(|candidate| {
        candidate.kind.as_str() == "package" && candidate.excluded_reason.is_none()
    });
    let use_package_units = package_available;
    let selected = candidates
        .iter()
        .filter(|candidate| candidate.excluded_reason.is_none())
        .filter(|candidate| {
            if use_package_units {
                candidate.kind.as_str() == "package"
            } else {
                candidate.kind.as_str() == "directory"
                    && candidate.path.as_str().split('/').count() == 1
            }
        })
        .collect::<Vec<_>>();
    let units = selected
        .iter()
        .map(|candidate| {
            let observation = observed.get(candidate.unit_id.as_str());
            ScaffoldCoverageUnit {
                unit_id: candidate.unit_id.clone(),
                kind: candidate.kind.clone(),
                path: candidate.path.clone(),
                observed_revision_ids: observation
                    .into_iter()
                    .map(|value| value.revision_id.clone())
                    .collect(),
                observed_content_witnesses: observation
                    .into_iter()
                    .map(|value| value.content_witness.clone())
                    .collect(),
            }
        })
        .collect::<Vec<_>>();
    let exclusions = candidates
        .iter()
        .filter_map(|candidate| {
            candidate
                .excluded_reason
                .clone()
                .map(|rationale| ScaffoldCoverageExclusion {
                    unit_id: candidate.unit_id.clone(),
                    rationale,
                })
        })
        .collect::<Vec<_>>();
    let observation_state = if units.is_empty() {
        IntentScaffoldObservationState::NotObserved
    } else if warnings.is_empty() {
        IntentScaffoldObservationState::Complete
    } else {
        IntentScaffoldObservationState::Indeterminate
    };
    let snapshot = SnapshotWitness {
        snapshot_id: v6_id(format!(
            "snapshot:{}",
            &source_snapshot.content_witness.as_str()[7..]
        )),
        content_witness: source_snapshot.content_witness.clone(),
        observed_at: v6_id("content-addressed"),
        provider_id: v6_id("elements.source-extractors"),
        input_witnesses: vec![source_snapshot.content_witness.clone()],
    };
    ScaffoldCoverageEvidence {
        units,
        exclusions,
        observation_coverage: IntentScaffoldObservationCoverage {
            state: observation_state,
            coverage_revision_ids: vec![v6_id(format!(
                "scaffold-broad-units:{}",
                snapshot.snapshot_id
            ))],
            snapshot: Some(snapshot),
            evidence_witnesses: vec![source_snapshot.content_witness.clone()],
            limitations: Some(
                "selection covers deterministic source packages/crates, or top-level architectural directories when packages are unavailable; it excludes fixture, vendor, generated, symlink, unsupported-language, and build populations and is not exhaustive filesystem coverage".into(),
            ),
        },
    }
}

pub(crate) fn scaffold_unit_exclusion(path: &str) -> Option<V6Identity> {
    let components = path
        .split('/')
        .map(str::to_ascii_lowercase)
        .collect::<BTreeSet<_>>();
    if components.iter().any(|component| {
        matches!(
            component.as_str(),
            "fixture" | "fixtures" | "testdata" | "golden" | "goldens"
        )
    }) {
        return Some(v6_id("rationale:fixture"));
    }
    if components.iter().any(|component| component == "vendor") {
        return Some(v6_id("rationale:vendor"));
    }
    if components.iter().any(|component| component == "generated")
        || path.to_ascii_lowercase().contains(".generated.")
        || path.to_ascii_lowercase().contains("_generated.")
    {
        return Some(v6_id("rationale:generated"));
    }
    None
}

fn scaffold_project_id(repo_root: &Path, codebase_id: &str) -> Result<ProjectId, ScaffoldError> {
    let metadata_path = repo_root.join(".elements/elements.project.json");
    match fs::read(&metadata_path) {
        Ok(bytes) => {
            let metadata = serde_json::from_slice::<ProjectMetadata>(&bytes)?;
            Ok(metadata.project_id().clone())
        }
        Err(source) if source.kind() == io::ErrorKind::NotFound => {
            Ok(ProjectId::new(format!("project:{codebase_id}"))
                .expect("registry ID is a valid fallback project ID"))
        }
        Err(source) => Err(ScaffoldError::Io {
            path: metadata_path,
            source,
        }),
    }
}

#[allow(clippy::too_many_lines)]
fn relationship_type_definitions() -> Result<Vec<V6Record>, ScaffoldError> {
    let definitions = [
        (
            "elements.core/source_contains",
            "elements.family/source",
            "elements.lens/source",
            RelationshipSemantics::PathCapable,
            RelationshipCardinalitySemantics::Both,
        ),
        (
            "elements.core/lexically_declares",
            "elements.family/source",
            "elements.lens/source",
            RelationshipSemantics::DirectOnly,
            RelationshipCardinalitySemantics::Target,
        ),
        (
            "elements.core/semantic_member_of",
            "elements.family/semantic",
            "elements.lens/semantic",
            RelationshipSemantics::PathCapable,
            RelationshipCardinalitySemantics::Both,
        ),
        (
            "elements.core/defines",
            "elements.family/semantic",
            "elements.lens/semantic",
            RelationshipSemantics::DirectOnly,
            RelationshipCardinalitySemantics::Source,
        ),
        (
            "elements.core/included_in_build",
            "elements.family/build",
            "elements.lens/build",
            RelationshipSemantics::PathCapable,
            RelationshipCardinalitySemantics::Both,
        ),
        (
            "elements.core/depends_on",
            "elements.family/dependency",
            "elements.lens/dependency",
            RelationshipSemantics::Transitive,
            RelationshipCardinalitySemantics::None,
        ),
        (
            "elements.core/exports",
            "elements.family/dependency",
            "elements.lens/dependency",
            RelationshipSemantics::DirectOnly,
            RelationshipCardinalitySemantics::Source,
        ),
        (
            "elements.core/generated_from",
            "elements.family/build",
            "elements.lens/build",
            RelationshipSemantics::PathCapable,
            RelationshipCardinalitySemantics::None,
        ),
        (
            "elements.core/compiled_into",
            "elements.family/build",
            "elements.lens/build",
            RelationshipSemantics::DirectOnly,
            RelationshipCardinalitySemantics::Target,
        ),
        (
            "elements.core/instantiates",
            "elements.family/runtime",
            "elements.lens/runtime",
            RelationshipSemantics::DirectOnly,
            RelationshipCardinalitySemantics::Both,
        ),
        (
            "elements.core/provisions",
            "elements.family/deployment",
            "elements.lens/deployment",
            RelationshipSemantics::DirectOnly,
            RelationshipCardinalitySemantics::Both,
        ),
        (
            "elements.core/owned_by",
            "elements.family/ownership",
            "elements.lens/ownership",
            RelationshipSemantics::DirectOnly,
            RelationshipCardinalitySemantics::Target,
        ),
    ];
    let mut records = definitions
        .into_iter()
        .map(
            |(type_id, family, lens, _traversal_hint, cardinality_semantics)| {
                let (source_kinds, target_kinds, analyzer_class, authority_provenance) =
                    relationship_definition_metadata(type_id);
                let definition = RelationshipTypeDefinition {
                    schema_version: V6_RELATIONSHIP_REGISTRY_SCHEMA_VERSION.into(),
                    record_type: "relationship_type_definition".into(),
                    id: v6_id(format!("relationship-definition:{type_id}:1")),
                    relationship_type_id: relationship_type_id(type_id),
                    revision: 1,
                    content_witness: zero_witness(),
                    family_id: relationship_type_id(family),
                    default_lens: v6_id(lens),
                    valid_source_kinds: source_kinds.iter().map(|kind| v6_id(*kind)).collect(),
                    valid_target_kinds: target_kinds.iter().map(|kind| v6_id(*kind)).collect(),
                    direction: RelationshipDirection::Directed,
                    inverse_relationship_type_id: None,
                    // Traversal/path behavior belongs to a planned path
                    // assertion. No core edge is implicitly transitive.
                    semantics: RelationshipSemantics::DirectOnly,
                    cardinality_semantics,
                    applicability_rules: vec![v6_id(
                        "requires-compatible-snapshot-and-applicability",
                    )],
                    observation_authorities: vec![ObservationAuthority {
                        provider_id: v6_id("registered-provider"),
                        analyzer_class: v6_id(analyzer_class),
                        provenance: authority_provenance,
                    }],
                    provenance_requirements: vec![v6_id(
                        "exact-provider-analyzer-input-and-semantics-witnesses",
                    )],
                    compatibility_version: v6_id("1.0"),
                    provider_id: v6_id("elements"),
                    recorded_at: v6_id("content-addressed"),
                };
                finalize_v6(V6Record::RelationshipType(definition))
            },
        )
        .collect::<Result<Vec<_>, _>>()?;
    let V6Record::RelationshipType(mut source_contains) = records
        .iter()
        .find(|record| {
            matches!(record, V6Record::RelationshipType(definition) if definition.relationship_type_id.as_str() == "elements.core/source_contains")
        })
        .expect("built-in source_contains definition exists")
        .clone()
    else {
        unreachable!()
    };
    source_contains.id = v6_id("relationship-definition:elements.core/source_contains:2");
    source_contains.revision = 2;
    source_contains.content_witness = zero_witness();
    source_contains.valid_source_kinds = ["codebase", "directory", "package"]
        .into_iter()
        .map(v6_id)
        .collect();
    source_contains.valid_target_kinds = ["directory", "package", "file"]
        .into_iter()
        .map(v6_id)
        .collect();
    source_contains.compatibility_version = v6_id("2.0");
    records.push(finalize_v6(V6Record::RelationshipType(source_contains))?);
    Ok(records)
}

#[allow(clippy::too_many_lines)]
fn relationship_definition_metadata(
    relationship_type: &str,
) -> (
    &'static [&'static str],
    &'static [&'static str],
    &'static str,
    V6ProvenanceKind,
) {
    const SOURCE_CONTAINERS: &[&str] = &["codebase", "package", "file"];
    const DECLARATIONS: &[&str] = &[
        "package",
        "module",
        "type",
        "interface",
        "class",
        "function",
        "const",
        "var",
        "method",
        "field",
    ];
    const SEMANTIC: &[&str] = &[
        "package",
        "module",
        "type",
        "interface",
        "class",
        "function",
        "const",
        "var",
        "method",
        "field",
    ];
    const BUILD_INPUTS: &[&str] = &[
        "codebase",
        "package",
        "file",
        "crate_target",
        "module",
        "generated_declaration",
    ];
    const ARTIFACTS: &[&str] = &["build_target", "artifact", "generated_artifact"];
    const RUNTIME_BLUEPRINTS: &[&str] = &["service", "executable", "artifact"];
    const RUNTIME_INSTANCES: &[&str] = &["process", "service_instance", "runtime_instance"];
    const DEPLOYMENT_DECLARATIONS: &[&str] = &[
        "stack",
        "resource_declaration",
        "infrastructure_declaration",
    ];
    const DEPLOYMENT_RESOURCES: &[&str] = &["provisioned_resource", "runtime_resource"];
    const OWNERS: &[&str] = &["owner", "team", "organization"];
    const ANY_ADDRESSABLE: &[&str] = &[
        "codebase",
        "package",
        "file",
        "crate_target",
        "module",
        "type",
        "interface",
        "class",
        "function",
        "const",
        "var",
        "method",
        "field",
        "build_target",
        "artifact",
        "service",
        "process",
        "service_instance",
        "stack",
        "resource_declaration",
        "provisioned_resource",
    ];
    match relationship_type {
        "elements.core/source_contains" => (
            SOURCE_CONTAINERS,
            SOURCE_CONTAINERS,
            "source-syntax",
            V6ProvenanceKind::Observed,
        ),
        "elements.core/lexically_declares" => (
            &["file", "module", "type", "interface", "class"],
            DECLARATIONS,
            "source-syntax",
            V6ProvenanceKind::Observed,
        ),
        "elements.core/semantic_member_of" => (
            SEMANTIC,
            SEMANTIC,
            "language-semantic-analyzer",
            V6ProvenanceKind::Observed,
        ),
        "elements.core/defines" => (
            DECLARATIONS,
            SEMANTIC,
            "language-semantic-analyzer",
            V6ProvenanceKind::Observed,
        ),
        "elements.core/included_in_build" | "elements.core/compiled_into" => (
            BUILD_INPUTS,
            ARTIFACTS,
            "build-analyzer",
            V6ProvenanceKind::Observed,
        ),
        "elements.core/depends_on" | "elements.core/exports" => (
            ANY_ADDRESSABLE,
            ANY_ADDRESSABLE,
            "language-or-build-analyzer",
            V6ProvenanceKind::Observed,
        ),
        "elements.core/generated_from" => (
            &["generated_declaration", "generated_artifact"],
            BUILD_INPUTS,
            "build-analyzer",
            V6ProvenanceKind::Observed,
        ),
        "elements.core/instantiates" => (
            RUNTIME_BLUEPRINTS,
            RUNTIME_INSTANCES,
            "runtime-observer",
            V6ProvenanceKind::Observed,
        ),
        "elements.core/provisions" => (
            DEPLOYMENT_DECLARATIONS,
            DEPLOYMENT_RESOURCES,
            "infrastructure-observer",
            V6ProvenanceKind::Observed,
        ),
        "elements.core/owned_by" => (
            ANY_ADDRESSABLE,
            OWNERS,
            "reviewed-declaration",
            V6ProvenanceKind::Declared,
        ),
        _ => (
            ANY_ADDRESSABLE,
            ANY_ADDRESSABLE,
            "extension-provider",
            V6ProvenanceKind::Observed,
        ),
    }
}

fn finalize_v6(mut record: V6Record) -> Result<V6Record, ScaffoldError> {
    let witness = compute_v6_content_witness(&record)?;
    match &mut record {
        V6Record::PlannedAssertion(value) => value.content_witness = witness,
        V6Record::RelationshipType(value) => value.content_witness = witness,
        V6Record::LensDefinition(value) => value.content_witness = witness,
        V6Record::ObservedElement(value) => value.content_witness = witness,
        V6Record::ObservedRelationship(value) => value.content_witness = witness,
        V6Record::ObservationCoverage(value) => value.content_witness = witness,
        V6Record::Correspondence(value) => value.content_witness = witness,
        V6Record::Reconciliation(value) => value.content_witness = witness,
    }
    Ok(record)
}

pub(crate) fn witness_bytes(domain: &[u8], bytes: &[u8]) -> ContentWitness {
    witness_chunks(domain, [bytes])
}

fn witness_chunks<'a>(domain: &[u8], chunks: impl IntoIterator<Item = &'a [u8]>) -> ContentWitness {
    let mut digest = Sha256::new();
    digest.update(domain);
    for chunk in chunks {
        digest.update((chunk.len() as u64).to_be_bytes());
        digest.update(chunk);
    }
    ContentWitness::new(format!("sha256:{:x}", digest.finalize()))
        .expect("SHA-256 formatting is a valid content witness")
}

fn zero_witness() -> ContentWitness {
    ContentWitness::new(format!("sha256:{}", "0".repeat(64)))
        .expect("fixed placeholder is a valid content witness")
}

fn v6_id(value: impl Into<String>) -> V6Identity {
    V6Identity::new(value).expect("generated scaffold identity is non-blank and printable")
}

fn relationship_type_id(value: impl Into<String>) -> RelationshipTypeId {
    RelationshipTypeId::new(value).expect("built-in relationship identity is namespaced")
}

fn element_kind_name(kind: ElementKind) -> &'static str {
    match kind {
        ElementKind::Codebase => "codebase",
        ElementKind::Directory => "directory",
        ElementKind::Package => "package",
        ElementKind::File => "file",
        ElementKind::CrateTarget => "crate_target",
        ElementKind::Module => "module",
        ElementKind::Type => "type",
        ElementKind::Interface => "interface",
        ElementKind::Class => "class",
        ElementKind::Function => "function",
        ElementKind::Const => "const",
        ElementKind::Var => "var",
        ElementKind::Method => "method",
        ElementKind::Field => "field",
    }
}

fn semantic_plane_for_relationship(relationship_type: &str) -> &'static str {
    match relationship_type {
        "elements.core/source_contains" | "elements.core/lexically_declares" => {
            "elements.plane/source"
        }
        "elements.core/semantic_member_of" | "elements.core/defines" => "elements.plane/semantic",
        "elements.core/included_in_build"
        | "elements.core/generated_from"
        | "elements.core/compiled_into" => "elements.plane/build",
        "elements.core/depends_on" | "elements.core/exports" => "elements.plane/dependency",
        "elements.core/instantiates" => "elements.plane/runtime",
        "elements.core/provisions" => "elements.plane/deployment",
        "elements.core/owned_by" => "elements.plane/ownership",
        _ => "elements.plane/unknown",
    }
}

const fn semantic_record_rank(record: &V6Record) -> u8 {
    match record {
        V6Record::RelationshipType(_) => 0,
        V6Record::LensDefinition(_) => 1,
        V6Record::ObservedElement(_) => 2,
        V6Record::ObservedRelationship(_) => 3,
        V6Record::ObservationCoverage(_) => 4,
        V6Record::PlannedAssertion(_) => 5,
        V6Record::Correspondence(_) => 6,
        V6Record::Reconciliation(_) => 7,
    }
}

/// Compare a freshly generated canonical scaffold with an existing artifact.
///
/// # Errors
/// Returns an error when the artifact cannot be read or output cannot be serialized.
pub fn is_fresh(output: &ScaffoldOutput, artifact: &Path) -> Result<bool, ScaffoldError> {
    compare_jsonl_artifact(artifact, output.records.iter())
}

/// Compare the canonical v6 observation projection with a generated output.
///
/// # Errors
/// Returns an error when the existing artifact cannot be read or serialization fails.
pub fn is_observations_fresh(
    output: &ScaffoldOutput,
    artifact: &Path,
) -> Result<bool, ScaffoldError> {
    compare_jsonl_artifact(artifact, output.semantic_records.iter())
}

const FRESHNESS_COMPARE_BUFFER_BYTES: usize = 8 * 1024;

/// Compare generated JSONL directly against an existing artifact.
///
/// Serialization is sent one record at a time to the comparator, and the
/// retained artifact is consumed through a bounded reader. Neither complete
/// artifact is materialized as a byte buffer.
fn compare_jsonl_artifact<T, I>(artifact: &Path, records: I) -> Result<bool, ScaffoldError>
where
    T: Serialize,
    I: IntoIterator<Item = T>,
{
    let file = match fs::File::open(artifact) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(source) => {
            return Err(ScaffoldError::Io {
                path: artifact.to_path_buf(),
                source,
            });
        }
    };
    let mut comparator = StreamingArtifactComparator::new(file);
    for record in records {
        serde_json::to_writer(&mut comparator, &record).map_err(|error| {
            if error.is_io() {
                ScaffoldError::Io {
                    path: artifact.to_path_buf(),
                    source: io::Error::other(error),
                }
            } else {
                ScaffoldError::Json(error)
            }
        })?;
        comparator
            .write_all(b"\n")
            .map_err(|source| ScaffoldError::Io {
                path: artifact.to_path_buf(),
                source,
            })?;
    }
    comparator.finish().map_err(|source| ScaffoldError::Io {
        path: artifact.to_path_buf(),
        source,
    })
}

/// A [`Write`] sink that compares generated bytes with a retained artifact.
struct StreamingArtifactComparator {
    reader: BufReader<fs::File>,
    actual: [u8; FRESHNESS_COMPARE_BUFFER_BYTES],
    matches: bool,
}

impl StreamingArtifactComparator {
    fn new(file: fs::File) -> Self {
        Self {
            reader: BufReader::new(file),
            actual: [0; FRESHNESS_COMPARE_BUFFER_BYTES],
            matches: true,
        }
    }

    fn finish(mut self) -> io::Result<bool> {
        if !self.matches {
            return Ok(false);
        }
        let mut trailing = [0; 1];
        match self.reader.read(&mut trailing) {
            Ok(0) => Ok(true),
            Ok(_) => Ok(false),
            Err(source) => Err(source),
        }
    }
}

impl Write for StreamingArtifactComparator {
    fn write(&mut self, expected: &[u8]) -> io::Result<usize> {
        if !self.matches {
            return Ok(expected.len());
        }
        let mut offset = 0;
        while offset < expected.len() {
            let length = (expected.len() - offset).min(self.actual.len());
            match self.reader.read_exact(&mut self.actual[..length]) {
                Ok(()) => {
                    if self.actual[..length] != expected[offset..offset + length] {
                        self.matches = false;
                        return Ok(expected.len());
                    }
                }
                Err(source) if source.kind() == io::ErrorKind::UnexpectedEof => {
                    self.matches = false;
                    return Ok(expected.len());
                }
                Err(source) => return Err(source),
            }
            offset += length;
        }
        Ok(expected.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Load the persistent identity registry, generate a scaffold, and persist any newly resolved IDs.
///
/// A missing registry starts empty. Callers decide where and whether to write the scaffold artifact.
///
/// # Errors
/// Returns an error when the registry cannot be loaded/saved or generation fails.
pub fn generate_with_registry(
    repo_root: &Path,
    options: &ScaffoldOptions,
    registry_path: &Path,
) -> Result<ScaffoldOutput, ScaffoldError> {
    generate_with_registry_mode(repo_root, options, registry_path, true)
}

/// Load the persistent identity registry and generate a scaffold without
/// persisting newly resolved identities.
///
/// This is the check-mode counterpart to [`generate_with_registry`]. It lets a
/// caller compare generated artifacts while keeping every repository artifact
/// byte-for-byte read-only, including when the current source would add
/// registry entries.
///
/// # Errors
/// Returns an error when the registry cannot be loaded or generation fails.
pub fn generate_with_registry_read_only(
    repo_root: &Path,
    options: &ScaffoldOptions,
    registry_path: &Path,
) -> Result<ScaffoldOutput, ScaffoldError> {
    generate_with_registry_mode(repo_root, options, registry_path, false)
}

/// Generate a scaffold while reusing exact-key extraction facts from `cache`.
///
/// Cache reuse is opportunistic: a missing or corrupt per-file row is treated
/// as a miss and the file is extracted normally. The returned counts describe
/// only files selected by this generation.
///
/// # Errors
/// Returns an error when the registry, repository, or cache cannot be read, or
/// when generation fails.
pub fn generate_with_registry_cached(
    repo_root: &Path,
    options: &ScaffoldOptions,
    registry_path: &Path,
    cache: &mut StructuralCache,
) -> Result<(ScaffoldOutput, CacheRefreshStats), ScaffoldError> {
    let (generated, stats) =
        generate_with_registry_generated(repo_root, options, registry_path, false, Some(cache))?;
    Ok((generated.output, stats))
}

/// Refresh canonical scaffold artifacts and publish their derived cache view.
///
/// The cache publication is intentionally last: a failed canonical artifact
/// write leaves the prior selected cache snapshot untouched, and a failed
/// cache transaction never replaces either canonical JSONL artifact.
///
/// # Errors
/// Returns an error when generation, canonical writes, authority validation,
/// or cache publication fails.
pub fn refresh_with_registry_and_cache(
    repo_root: &Path,
    options: &ScaffoldOptions,
    registry_path: &Path,
    scaffold_path: &Path,
    observations_path: &Path,
    cache: &mut StructuralCache,
) -> Result<
    (
        ScaffoldOutput,
        CacheRefreshStats,
        crate::structural_cache::RefreshResult,
    ),
    ScaffoldError,
> {
    let (generated, stats) =
        generate_with_registry_generated(repo_root, options, registry_path, true, Some(cache))?;
    let metadata_path = repo_root.join(".elements/elements.project.json");
    let metadata_bytes = fs::read(&metadata_path).map_err(|source| ScaffoldError::Io {
        path: metadata_path,
        source,
    })?;
    let metadata: ProjectMetadata = serde_json::from_slice(&metadata_bytes)?;
    generated
        .output
        .validate_project_id(metadata.project_id())?;
    write_artifact(&generated.output, scaffold_path)?;
    write_semantic_artifact(&generated.output, observations_path)?;
    if let Some(registry_bytes) = &generated.registry_update {
        if let Some(parent) = registry_path.parent() {
            fs::create_dir_all(parent).map_err(|source| ScaffoldError::Io {
                path: parent.to_path_buf(),
                source,
            })?;
        }
        atomic_write(registry_path, registry_bytes)?;
    }
    let input = SnapshotInput::from_canonical_paths(
        &CanonicalPaths {
            project: repo_root.join(".elements/elements.project.json"),
            registry: registry_path.to_path_buf(),
            scaffold: scaffold_path.to_path_buf(),
            observations: observations_path.to_path_buf(),
        },
        generated.output.source_snapshot.content_witness.to_string(),
        generated.source_inputs,
        extractor_registry_witness(&default_extractors()).to_string(),
        extractor_config_witness(options).to_string(),
    )
    .map_err(cache_error)?;
    let refresh = cache.refresh(&input).map_err(cache_error)?;
    let snapshot_store = crate::chunked_snapshot_store::ChunkedSnapshotStore::open(
        repo_root.join(crate::chunked_snapshot_store::DEFAULT_CHUNKED_SNAPSHOT_STORE),
    )
    .map_err(|error| ScaffoldError::Cache(error.message))?;
    crate::structural_cache::publish_structural_snapshot(
        &snapshot_store,
        &refresh.snapshot,
        &generated.output.records,
        &generated.output.semantic_records,
    )
    .map_err(|error| ScaffoldError::Cache(error.message))?;
    Ok((generated.output, stats, refresh))
}

#[allow(clippy::too_many_lines)]
fn generate_with_registry_generated(
    repo_root: &Path,
    options: &ScaffoldOptions,
    registry_path: &Path,
    persist_registry: bool,
    cache: Option<&mut StructuralCache>,
) -> Result<(GeneratedScaffold, CacheRefreshStats), ScaffoldError> {
    let registry_bytes = match fs::read(registry_path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == io::ErrorKind::NotFound => Vec::new(),
        Err(source) => {
            return Err(ScaffoldError::Io {
                path: registry_path.to_path_buf(),
                source,
            });
        }
    };
    let mut identities = if registry_bytes.is_empty() {
        Registry::new()
    } else {
        Registry::load(registry_bytes.as_slice())?
    };
    let before = identities
        .entries()
        .map(|entry| (entry.id.clone(), entry.clone()))
        .collect::<BTreeMap<_, _>>();
    let extractors = default_extractors();
    let project_id = cache
        .is_some()
        .then(|| cache_project_id(repo_root))
        .transpose()?;
    let mut cache_context = cache.map(|cache| CacheRefreshContext {
        cache,
        key_input: SnapshotInput {
            project_id: project_id.expect("cache project ID exists when cache is present"),
            source_content_witness: zero_witness().to_string(),
            registry_content_witness: witness_bytes(
                b"elements.structural-cache/registry/1\0",
                &registry_bytes,
            )
            .to_string(),
            scaffold_content_witness: zero_witness().to_string(),
            scaffold_file_signature: String::new(),
            observation_content_witness: zero_witness().to_string(),
            extractor_registry_witness: extractor_registry_witness(&extractors).to_string(),
            extractor_config_witness: extractor_config_witness(options).to_string(),
            scaffold_schema_version: "elements.scaffold/8.0".into(),
            observation_schema_version: V6_SEMANTIC_GRAPH_SCHEMA_VERSION.into(),
            source_inputs: Vec::new(),
            scaffold_records: Vec::new(),
        },
        source_inputs: Vec::new(),
        stats: CacheRefreshStats::default(),
    });
    let generated = generate_inner(
        repo_root,
        options,
        &extractors,
        &mut identities,
        cache_context.as_mut(),
    )?;
    let resolved_ids = generated
        .output
        .semantic_records
        .iter()
        .filter_map(|record| match record {
            V6Record::ObservedElement(element) => Some(element.id.to_string()),
            _ => None,
        })
        .collect::<BTreeSet<_>>();
    let created_count = resolved_ids
        .iter()
        .filter(|id| !before.contains_key(*id))
        .count();
    let changed_count = identities
        .entries()
        .filter(|entry| {
            resolved_ids.contains(entry.id.as_str())
                && before.get(&entry.id).is_some_and(|prior| prior != *entry)
        })
        .count();
    let registry_needs_write = identities.is_dirty() || !registry_path.exists();
    let mut output = generated.output;
    output.registry = RegistryResolutionSummary {
        before_count: before.len(),
        after_count: identities.len(),
        created_count,
        reused_count: resolved_ids
            .len()
            .saturating_sub(created_count)
            .saturating_sub(changed_count),
        changed_count,
        persisted: persist_registry && registry_needs_write,
    };
    let registry_update = if registry_needs_write {
        let mut bytes = Vec::new();
        identities.save(&mut bytes)?;
        Some(bytes)
    } else {
        None
    };
    if persist_registry && let Some(bytes) = &registry_update {
        if let Some(parent) = registry_path.parent() {
            fs::create_dir_all(parent).map_err(|source| ScaffoldError::Io {
                path: parent.to_path_buf(),
                source,
            })?;
        }
        atomic_write(registry_path, bytes)?;
    }
    let stats = cache_context
        .as_ref()
        .map(|context| context.stats.clone())
        .unwrap_or_default();
    Ok((
        GeneratedScaffold {
            output,
            source_inputs: cache_context
                .as_ref()
                .map(|context| context.source_inputs.clone())
                .unwrap_or(generated.source_inputs),
            registry_update,
        },
        stats,
    ))
}

fn cache_project_id(repo_root: &Path) -> Result<String, ScaffoldError> {
    let metadata_path = repo_root.join(".elements/elements.project.json");
    let bytes = fs::read(&metadata_path).map_err(|source| ScaffoldError::Io {
        path: metadata_path,
        source,
    })?;
    let metadata: ProjectMetadata = serde_json::from_slice(&bytes)?;
    Ok(metadata.project_id().as_str().into())
}

fn generate_with_registry_mode(
    repo_root: &Path,
    options: &ScaffoldOptions,
    registry_path: &Path,
    persist_registry: bool,
) -> Result<ScaffoldOutput, ScaffoldError> {
    let mut identities = match fs::File::open(registry_path) {
        Ok(file) => Registry::load(file)?,
        Err(error) if error.kind() == io::ErrorKind::NotFound => Registry::new(),
        Err(source) => {
            return Err(ScaffoldError::Io {
                path: registry_path.to_path_buf(),
                source,
            });
        }
    };
    let before = identities
        .entries()
        .map(|entry| (entry.id.clone(), entry.clone()))
        .collect::<BTreeMap<_, _>>();
    let mut output = generate(repo_root, options, &default_extractors(), &mut identities)?;
    let resolved_ids = output
        .semantic_records
        .iter()
        .filter_map(|record| match record {
            V6Record::ObservedElement(element) => Some(element.id.as_str()),
            _ => None,
        })
        .collect::<BTreeSet<_>>();
    let created_count = resolved_ids
        .iter()
        .filter(|id| !before.contains_key(**id))
        .count();
    let changed_count = identities
        .entries()
        .filter(|entry| {
            resolved_ids.contains(entry.id.as_str())
                && before.get(&entry.id).is_some_and(|prior| prior != *entry)
        })
        .count();
    let registry_needs_write = identities.is_dirty() || !registry_path.exists();
    output.registry = RegistryResolutionSummary {
        before_count: before.len(),
        after_count: identities.len(),
        created_count,
        reused_count: resolved_ids
            .len()
            .saturating_sub(created_count)
            .saturating_sub(changed_count),
        changed_count,
        persisted: persist_registry && registry_needs_write,
    };
    if persist_registry && registry_needs_write {
        if let Some(parent) = registry_path.parent() {
            fs::create_dir_all(parent).map_err(|source| ScaffoldError::Io {
                path: parent.to_path_buf(),
                source,
            })?;
        }
        let mut bytes = Vec::new();
        identities.save(&mut bytes)?;
        atomic_write(registry_path, &bytes)?;
    }
    Ok(output)
}

/// Persist a generated scaffold, creating its parent directory when needed.
///
/// # Errors
/// Returns an error when serialization, directory creation, or writing fails.
pub fn write_artifact(output: &ScaffoldOutput, path: &Path) -> Result<(), ScaffoldError> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|source| ScaffoldError::Io {
            path: parent.to_path_buf(),
            source,
        })?;
    }
    atomic_write_streaming(path, |file, temporary| {
        output.write_jsonl_at(file, temporary)
    })
}

/// Persist the typed specification 6 semantic scaffold artifact atomically.
///
/// # Errors
/// Returns an error for directory creation, serialization, or atomic replacement failures.
pub fn write_semantic_artifact(output: &ScaffoldOutput, path: &Path) -> Result<(), ScaffoldError> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|source| ScaffoldError::Io {
            path: parent.into(),
            source,
        })?;
    }
    atomic_write_streaming(path, |file, temporary| {
        output.write_semantic_jsonl_at(file, temporary)
    })
}

fn atomic_write(path: &Path, bytes: &[u8]) -> Result<(), ScaffoldError> {
    atomic_write_streaming(path, |file, _temporary| {
        file.write_all(bytes).map_err(|source| ScaffoldError::Io {
            path: path.to_path_buf(),
            source,
        })
    })
}

fn atomic_write_streaming(
    path: &Path,
    write_contents: impl FnOnce(&mut BufWriter<fs::File>, &Path) -> Result<(), ScaffoldError>,
) -> Result<(), ScaffoldError> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent).map_err(|source| ScaffoldError::Io {
        path: parent.to_path_buf(),
        source,
    })?;
    let name = path.file_name().unwrap_or_default().to_string_lossy();
    let temporary = parent.join(format!(".{name}.{}.tmp", std::process::id()));
    let existing_permissions = match fs::metadata(path) {
        Ok(metadata) => Some(metadata.permissions()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => None,
        Err(source) => {
            return Err(ScaffoldError::Io {
                path: path.to_path_buf(),
                source,
            });
        }
    };
    let file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&temporary)
        .map_err(|source| ScaffoldError::Io {
            path: temporary.clone(),
            source,
        })?;
    if let Some(permissions) = existing_permissions
        && let Err(source) = file.set_permissions(permissions)
    {
        drop(file);
        let _ = fs::remove_file(&temporary);
        return Err(ScaffoldError::Io {
            path: temporary.clone(),
            source,
        });
    }
    let mut file = BufWriter::new(file);
    let result = write_contents(&mut file, &temporary).and_then(|()| {
        file.flush().map_err(|source| ScaffoldError::Io {
            path: temporary.clone(),
            source,
        })?;
        file.get_ref()
            .sync_all()
            .map_err(|source| ScaffoldError::Io {
                path: temporary.clone(),
                source,
            })
    });
    drop(file);
    if let Err(error) = result {
        let _ = fs::remove_file(&temporary);
        return Err(error);
    }
    if let Err(source) = fs::rename(&temporary, path) {
        let _ = fs::remove_file(&temporary);
        return Err(ScaffoldError::Io {
            path: path.to_path_buf(),
            source,
        });
    }
    if let Ok(directory) = fs::File::open(parent) {
        let _ = directory.sync_all();
    }
    Ok(())
}

/// Inspect freshness by comparing the scaffold's embedded source witness with current content.
/// Returns `unknown` when the artifact, witness, or repository cannot be inspected.
#[must_use]
pub fn freshness_status(repo_root: Option<&Path>, artifact: &Path) -> &'static str {
    let Ok(report) = jsonl::read_file(artifact) else {
        return "unknown";
    };
    if !report.diagnostics.is_empty() {
        return "unknown";
    }
    let Ok(model) = ArchitectureModel::from_records(report.records) else {
        return "unknown";
    };
    crate::freshness::structural_freshness(repo_root, Some(&model)).legacy_status()
}

/// Inspect an artifact using an explicit repository when available, otherwise
/// falling back to `.git` ancestor discovery.
#[must_use]
pub fn artifact_freshness_status(repo_root: Option<&Path>, artifact: &Path) -> &'static str {
    if let Some(repo_root) = repo_root {
        return freshness_status(Some(repo_root), artifact);
    }
    repository_root(artifact).map_or("unknown", |root| freshness_status(Some(&root), artifact))
}

#[cfg(test)]
mod tests {
    use std::fs;

    use tempfile::TempDir;

    use super::*;

    fn source_element_id(output: &ScaffoldOutput, kind: ElementKind, path: &str) -> Option<String> {
        output.records.iter().find_map(|record| match record {
            Record::Element(element)
                if element.kind == kind
                    && element.semantic_locator.as_ref().is_some_and(|locator| {
                        locator.repo_relative_path == path || locator.package_path == path
                    }) =>
            {
                Some(element.common.id.clone())
            }
            _ => None,
        })
    }

    fn primary_parent(output: &ScaffoldOutput, child: &str) -> Option<String> {
        output.records.iter().find_map(|record| match record {
            Record::Containment(containment)
                if containment.is_primary && containment.child == child =>
            {
                Some(containment.parent.clone())
            }
            _ => None,
        })
    }

    #[test]
    fn cached_web_imports_rebind_after_config_and_candidate_changes() {
        let root = TempDir::new().unwrap();
        let elements = root.path().join(".elements");
        fs::create_dir(&elements).unwrap();
        fs::write(
            elements.join("elements.project.json"),
            serde_json::to_vec(&ProjectMetadata::new(
                ProjectId::new("project:web-cache").unwrap(),
            ))
            .unwrap(),
        )
        .unwrap();
        for (path, source) in [
            ("main.ts", "import {f} from '@/lib';"),
            ("one.ts", "export function f() { return 1; }"),
            ("two.ts", "export function f() { return 2; }"),
        ] {
            fs::write(root.path().join(path), source).unwrap();
        }
        let mut cache =
            StructuralCache::open(elements.join("elements.structural.sqlite3")).unwrap();
        let mut refresh = || {
            refresh_with_registry_and_cache(
                root.path(),
                &ScaffoldOptions::default(),
                &elements.join("elements.registry.jsonl"),
                &elements.join("elements.scaffold.jsonl"),
                &elements.join("elements.observations.jsonl"),
                &mut cache,
            )
            .unwrap()
        };
        let mut initial_id = None;
        for target in ["one", "two"] {
            let config = serde_json::json!({"compilerOptions":{"paths":{"@/lib":[target]}}});
            fs::write(root.path().join("tsconfig.json"), config.to_string()).unwrap();
            let (output, _, _) = refresh();
            let id = source_element_id(&output, ElementKind::File, "main.ts").unwrap();
            assert_eq!(&id, initial_id.get_or_insert_with(|| id.clone()));
            let dest =
                source_element_id(&output, ElementKind::File, &format!("{target}.ts")).unwrap();
            assert!(
                output.records.iter().any(
                    |r| matches!(r, Record::Dependency(d) if d.source == id && d.target == dest)
                )
            );
            let (warm, stats, _) = refresh();
            assert_eq!(stats.misses, 0);
            assert_eq!(output.records, warm.records);
        }
        fs::write(root.path().join("two.js"), "export function f() {}").unwrap();
        let (ambiguous, stats, _) = refresh();
        assert!(stats.hits >= 4);
        assert!(
            !ambiguous
                .records
                .iter()
                .any(|r| matches!(r, Record::Dependency(_)))
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn cached_refresh_reuses_unchanged_extractions() {
        let root = tempfile::tempdir().unwrap();
        let elements = root.path().join(".elements");
        fs::create_dir_all(root.path().join("src")).unwrap();
        fs::write(root.path().join("src/main.rs"), "fn main() {}\n").unwrap();
        fs::write(root.path().join("src/lib.rs"), "pub fn helper() {}\n").unwrap();
        let metadata = ProjectMetadata::new(ProjectId::new("project:cached-refresh").unwrap());
        fs::create_dir_all(&elements).unwrap();
        fs::write(
            elements.join("elements.project.json"),
            serde_json::to_vec(&metadata).unwrap(),
        )
        .unwrap();
        let registry = elements.join("elements.registry.jsonl");
        let scaffold = elements.join("elements.scaffold.jsonl");
        let observations = elements.join("elements.observations.jsonl");
        let mut cache =
            StructuralCache::open(elements.join("elements.structural.sqlite3")).unwrap();
        let first = refresh_with_registry_and_cache(
            root.path(),
            &ScaffoldOptions::default(),
            &registry,
            &scaffold,
            &observations,
            &mut cache,
        )
        .unwrap();
        assert!(first.1.misses > 0);
        assert_eq!(first.1.hits, 0);
        let snapshot_store =
            crate::chunked_snapshot_store::ChunkedSnapshotStore::open(elements.join("snapshots"))
                .unwrap();
        let first_structural_manifest = snapshot_store
            .selected_manifest(elements_schema::SnapshotDatasetKind::Structure)
            .unwrap()
            .unwrap();
        assert_eq!(
            first_structural_manifest.counts.item_count,
            (first.0.records.len() + first.0.semantic_records.len()) as u64
        );
        let streams = first_structural_manifest
            .chunks
            .iter()
            .flat_map(|reference| {
                snapshot_store
                    .read_snapshot_chunk(&first_structural_manifest, reference)
                    .unwrap()
                    .items
            })
            .filter_map(|item| item.value["stream"].as_str().map(str::to_owned))
            .collect::<BTreeSet<_>>();
        assert_eq!(
            streams,
            BTreeSet::from(["scaffold".into(), "semantic".into()])
        );
        let second = refresh_with_registry_and_cache(
            root.path(),
            &ScaffoldOptions::default(),
            &registry,
            &scaffold,
            &observations,
            &mut cache,
        )
        .unwrap();
        assert!(second.1.hits > 0);
        assert_eq!(second.1.misses, 0);
        assert_eq!(
            snapshot_store
                .selected_manifest(elements_schema::SnapshotDatasetKind::Structure)
                .unwrap()
                .unwrap(),
            first_structural_manifest
        );

        fs::write(
            root.path().join("src/main.rs"),
            "fn main() { println!(\"changed\"); }\n",
        )
        .unwrap();
        let changed = refresh_with_registry_and_cache(
            root.path(),
            &ScaffoldOptions::default(),
            &registry,
            &scaffold,
            &observations,
            &mut cache,
        )
        .unwrap();
        assert_eq!(changed.1.misses, 1);
        assert!(changed.1.hits > 0);
        let changed_structural_manifest = snapshot_store
            .selected_manifest(elements_schema::SnapshotDatasetKind::Structure)
            .unwrap()
            .unwrap();
        assert_ne!(
            changed_structural_manifest.snapshot_id,
            first_structural_manifest.snapshot_id
        );
        assert_eq!(
            changed_structural_manifest
                .parent_snapshot
                .as_ref()
                .map(|parent| &parent.root_witness),
            Some(&first_structural_manifest.root_witness)
        );
        assert_eq!(
            snapshot_store
                .read_manifest(
                    elements_schema::SnapshotDatasetKind::Structure,
                    &first_structural_manifest.manifest_id
                )
                .unwrap(),
            first_structural_manifest
        );
    }

    #[test]
    fn source_contains_directory_endpoints_are_a_new_witnessed_revision() {
        let definitions = relationship_type_definitions().unwrap();
        let source_contains = definitions
            .into_iter()
            .filter_map(|record| match record {
                V6Record::RelationshipType(definition)
                    if definition.relationship_type_id.as_str()
                        == "elements.core/source_contains" =>
                {
                    Some(definition)
                }
                _ => None,
            })
            .max_by_key(|definition| definition.revision)
            .unwrap();
        assert_eq!(
            source_contains.id.as_str(),
            "relationship-definition:elements.core/source_contains:2"
        );
        assert_eq!(source_contains.revision, 2);
        assert_eq!(source_contains.compatibility_version.as_str(), "2.0");
        assert_eq!(
            source_contains
                .valid_source_kinds
                .iter()
                .map(V6Identity::as_str)
                .collect::<Vec<_>>(),
            ["codebase", "directory", "package"]
        );
        assert_eq!(
            source_contains
                .valid_target_kinds
                .iter()
                .map(V6Identity::as_str)
                .collect::<Vec<_>>(),
            ["directory", "package", "file"]
        );
        assert_eq!(
            source_contains.content_witness,
            compute_v6_content_witness(&V6Record::RelationshipType(source_contains.clone()))
                .unwrap()
        );
        assert!(relationship_type_definitions().unwrap().into_iter().any(
            |record| matches!(record, V6Record::RelationshipType(definition)
                if definition.relationship_type_id.as_str() == "elements.core/source_contains"
                    && definition.revision == 1)
        ));
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn directory_aggregation_obeys_cargo_boundaries_and_one_primary_tree() {
        let repo = TempDir::new().unwrap();
        fs::write(
            repo.path().join("Cargo.toml"),
            "[package]\nname='root'\nversion='0.1.0'\n[workspace]\nmembers=['crates/**/app?','crates/empty','nested/member','nested/excluded/pkg']\nexclude=['crates/**/skip','nested/excluded/**']\n",
        )
        .unwrap();
        fs::create_dir_all(repo.path().join("src")).unwrap();
        fs::write(repo.path().join("src/lib.rs"), "pub fn root() {}\n").unwrap();
        fs::write(repo.path().join("build.rs"), "fn main() {}\n").unwrap();
        fs::write(repo.path().join("root.go"), "package root\n").unwrap();

        for (path, manifest) in [
            (
                "crates/deep/app1",
                "[package]\nname='app1'\nversion='0.1.0'\n",
            ),
            (
                "crates/deep/skip",
                "[package]\nname='skip'\nversion='0.1.0'\n",
            ),
            (
                "nested/member",
                "[package]\nname='nested-member'\nversion='0.1.0'\n",
            ),
            (
                "nested/excluded/pkg",
                "[package]\nname='nested-excluded'\nversion='0.1.0'\n",
            ),
        ] {
            fs::create_dir_all(repo.path().join(path).join("src/deep")).unwrap();
            fs::write(repo.path().join(path).join("Cargo.toml"), manifest).unwrap();
            fs::write(
                repo.path().join(path).join("src/deep/lib.rs"),
                "pub fn selected() {}\n",
            )
            .unwrap();
        }
        fs::create_dir_all(repo.path().join("crates/empty")).unwrap();
        fs::write(
            repo.path().join("crates/empty/Cargo.toml"),
            "[package]\nname='empty'\nversion='0.1.0'\n",
        )
        .unwrap();
        fs::create_dir_all(repo.path().join("nested")).unwrap();
        fs::write(
            repo.path().join("nested/Cargo.toml"),
            "[workspace]\nmembers=['member','excluded/pkg']\n",
        )
        .unwrap();
        fs::create_dir_all(repo.path().join("tools/src")).unwrap();
        fs::write(
            repo.path().join("tools/Cargo.toml"),
            "[workspace]\nmembers=[]\n",
        )
        .unwrap();
        fs::write(
            repo.path().join("tools/src/loose.rs"),
            "pub fn loose() {}\n",
        )
        .unwrap();
        fs::create_dir_all(repo.path().join("broken/src")).unwrap();
        fs::write(
            repo.path().join("broken/Cargo.toml"),
            "[package\nname='broken'\n",
        )
        .unwrap();
        fs::write(repo.path().join("broken/src/lib.rs"), "pub fn loose() {}\n").unwrap();
        fs::create_dir_all(repo.path().join("generated/deep")).unwrap();
        fs::write(
            repo.path().join("generated/deep/code_generated.go"),
            "// Code generated by fixture. DO NOT EDIT.\npackage generated\n",
        )
        .unwrap();
        fs::create_dir_all(repo.path().join("target/ignored")).unwrap();
        fs::write(
            repo.path().join("target/ignored/lib.rs"),
            "pub fn ignored() {}\n",
        )
        .unwrap();

        let options = ScaffoldOptions::default();
        let mut registry = Registry::new();
        let first = generate(repo.path(), &options, &default_extractors(), &mut registry).unwrap();
        let retry = generate(repo.path(), &options, &default_extractors(), &mut registry).unwrap();
        assert_eq!(first.to_jsonl().unwrap(), retry.to_jsonl().unwrap());
        assert_eq!(
            first.to_semantic_jsonl().unwrap(),
            retry.to_semantic_jsonl().unwrap()
        );
        assert!(!elements_schema::validate_records(&first.records).has_errors());
        assert!(!elements_schema::validate_v6_records(&first.semantic_records).has_errors());
        assert!(first.semantic_records.iter().all(|record| match record {
            V6Record::ObservedRelationship(relationship)
                if relationship.relationship_type_id.as_str()
                    == "elements.core/source_contains" =>
            {
                relationship
                    .relationship_definition_revision_id
                    .as_ref()
                    .is_some_and(|id| {
                        id.as_str() == "relationship-definition:elements.core/source_contains:2"
                    })
                    && relationship.relationship_definition_witness.is_some()
            }
            _ => true,
        }));
        let source_coverage = first
            .semantic_records
            .iter()
            .find_map(|record| match record {
                V6Record::ObservationCoverage(coverage)
                    if coverage
                        .relationship_type_id
                        .as_ref()
                        .is_some_and(|id| id.as_str() == "elements.core/source_contains") =>
                {
                    Some(coverage)
                }
                _ => None,
            })
            .unwrap();
        assert_eq!(source_coverage.state, CoverageState::Partial);
        assert!(
            source_coverage
                .limitations
                .as_deref()
                .is_some_and(|value| value.contains("does not claim complete filesystem"))
        );

        let directory_paths = first
            .records
            .iter()
            .filter_map(|record| match record {
                Record::Element(element) if element.kind == ElementKind::Directory => element
                    .semantic_locator
                    .as_ref()
                    .map(|locator| locator.repo_relative_path.clone()),
                _ => None,
            })
            .collect::<BTreeSet<_>>();
        for required in [
            "src",
            "crates",
            "crates/deep",
            "crates/deep/app1",
            "crates/deep/app1/src",
            "crates/deep/app1/src/deep",
            "crates/empty",
            "nested",
            "nested/member",
            "nested/member/src",
            "tools",
            "tools/src",
            "broken",
            "broken/src",
        ] {
            assert!(directory_paths.contains(required), "missing {required}");
        }
        for absent in [
            ".",
            "generated",
            "generated/deep",
            "target",
            "target/ignored",
            "crates/deep/skip",
            "nested/excluded",
            "nested/excluded/pkg",
        ] {
            assert!(!directory_paths.contains(absent), "unexpected {absent}");
        }

        let package_keys = first
            .records
            .iter()
            .filter_map(|record| match record {
                Record::Element(element) if element.kind == ElementKind::Package => element
                    .semantic_locator
                    .as_ref()
                    .map(|locator| (locator.language.clone(), locator.package_path.clone())),
                _ => None,
            })
            .collect::<BTreeSet<_>>();
        for required in [
            ("rust".to_owned(), ".".to_owned()),
            ("go".to_owned(), ".".to_owned()),
            ("rust".to_owned(), "crates/deep/app1".to_owned()),
            ("rust".to_owned(), "crates/empty".to_owned()),
            ("rust".to_owned(), "nested/member".to_owned()),
        ] {
            assert!(package_keys.contains(&required), "missing {required:?}");
        }
        for absent in [
            ("rust".to_owned(), "tools".to_owned()),
            ("rust".to_owned(), "broken".to_owned()),
            ("rust".to_owned(), "crates/deep/skip".to_owned()),
            ("rust".to_owned(), "nested/excluded/pkg".to_owned()),
            ("go".to_owned(), "generated/deep".to_owned()),
        ] {
            assert!(!package_keys.contains(&absent), "unexpected {absent:?}");
        }

        let root_rust_package = first
            .records
            .iter()
            .find_map(|record| match record {
                Record::Element(element)
                    if element.kind == ElementKind::Package
                        && element.semantic_locator.as_ref().is_some_and(|locator| {
                            locator.language == "rust" && locator.package_path == "."
                        }) =>
                {
                    Some(element.common.id.clone())
                }
                _ => None,
            })
            .unwrap();
        let app_directory =
            source_element_id(&first, ElementKind::Directory, "crates/deep/app1").unwrap();
        let app_package = first
            .records
            .iter()
            .find_map(|record| match record {
                Record::Element(element)
                    if element.kind == ElementKind::Package
                        && element.semantic_locator.as_ref().is_some_and(|locator| {
                            locator.language == "rust" && locator.package_path == "crates/deep/app1"
                        }) =>
                {
                    Some(element.common.id.clone())
                }
                _ => None,
            })
            .unwrap();
        let app_src =
            source_element_id(&first, ElementKind::Directory, "crates/deep/app1/src").unwrap();
        assert_eq!(primary_parent(&first, &app_package), Some(app_directory));
        assert_eq!(primary_parent(&first, &app_src), Some(app_package));
        let root_build = source_element_id(&first, ElementKind::File, "build.rs").unwrap();
        assert_eq!(primary_parent(&first, &root_build), Some(root_rust_package));

        let generated = source_element_id(
            &first,
            ElementKind::File,
            "generated/deep/code_generated.go",
        )
        .unwrap();
        let generated_observation = first
            .semantic_records
            .iter()
            .find_map(|record| match record {
                V6Record::ObservedElement(element) if element.id.as_str() == generated => {
                    Some(element)
                }
                _ => None,
            })
            .unwrap();
        assert!(generated_observation.source_scope.generated_code);
        let codebase = first
            .records
            .iter()
            .find_map(|record| match record {
                Record::Element(element) if element.kind == ElementKind::Codebase => {
                    Some(element.common.id.clone())
                }
                _ => None,
            })
            .unwrap();
        assert_eq!(primary_parent(&first, &generated), Some(codebase));
        for boundary in ["tools", "broken"] {
            let boundary_id = source_element_id(&first, ElementKind::Directory, boundary).unwrap();
            assert_eq!(
                primary_parent(&first, &boundary_id),
                primary_parent(&first, &generated),
                "{boundary} must not fall through to the outer Cargo package"
            );
        }

        let incoming = first
            .records
            .iter()
            .filter_map(|record| match record {
                Record::Containment(containment) if containment.is_primary => {
                    Some(containment.child.as_str())
                }
                _ => None,
            })
            .fold(BTreeMap::<_, usize>::new(), |mut counts, child| {
                *counts.entry(child).or_default() += 1;
                counts
            });
        for record in &first.records {
            if let Record::Element(element) = record
                && matches!(
                    element.kind,
                    ElementKind::Directory | ElementKind::Package | ElementKind::File
                )
            {
                assert_eq!(incoming.get(element.common.id.as_str()), Some(&1));
            }
        }
    }

    #[test]
    fn directory_identity_survives_content_changes_but_not_path_changes() {
        let repo = TempDir::new().unwrap();
        fs::create_dir_all(repo.path().join("a/src")).unwrap();
        fs::write(repo.path().join("a/src/main.py"), "value = 1\n").unwrap();
        let mut registry = Registry::new();
        let first = generate(
            repo.path(),
            &ScaffoldOptions {
                languages: BTreeSet::from(["python".into()]),
            },
            &default_extractors(),
            &mut registry,
        )
        .unwrap();
        let first_id = source_element_id(&first, ElementKind::Directory, "a/src").unwrap();
        let first_file = source_element_id(&first, ElementKind::File, "a/src/main.py").unwrap();
        let first_package = source_element_id(&first, ElementKind::Package, "a/src").unwrap();
        fs::write(repo.path().join("a/src/main.py"), "value = 2\n").unwrap();
        let changed = generate(
            repo.path(),
            &ScaffoldOptions {
                languages: BTreeSet::from(["python".into()]),
            },
            &default_extractors(),
            &mut registry,
        )
        .unwrap();
        assert_eq!(
            source_element_id(&changed, ElementKind::Directory, "a/src"),
            Some(first_id.clone())
        );
        assert_eq!(
            source_element_id(&changed, ElementKind::File, "a/src/main.py"),
            Some(first_file)
        );
        assert_eq!(
            source_element_id(&changed, ElementKind::Package, "a/src"),
            Some(first_package)
        );
        assert_ne!(first.source_snapshot, changed.source_snapshot);

        fs::create_dir_all(repo.path().join("b/src")).unwrap();
        fs::copy(
            repo.path().join("a/src/main.py"),
            repo.path().join("b/src/main.py"),
        )
        .unwrap();
        let moved_shape = generate(
            repo.path(),
            &ScaffoldOptions {
                languages: BTreeSet::from(["python".into()]),
            },
            &default_extractors(),
            &mut registry,
        )
        .unwrap();
        let second_id = source_element_id(&moved_shape, ElementKind::Directory, "b/src").unwrap();
        assert_ne!(second_id, first_id);
    }

    #[test]
    fn fixture_artifact_classification_is_conservative() {
        let cases = [
            ("testdata/cases/input.json", true),
            ("fixtures/output.golden", true),
            ("GOLDENS/result.JSONL", true),
            ("snapshots/parser.snap", true),
            ("config/input.json", false),
            ("testdata/readme.md", false),
            ("testdata/generated/output.json", false),
            ("fixtures/output.generated.json", false),
            ("fixtures/output_generated.json", false),
        ];
        for (path, expected) in cases {
            assert_eq!(
                is_fixture_artifact(Path::new(path)),
                expected,
                "classification for {path}"
            );
        }
    }

    #[test]
    fn rust_fixture_and_production_parse_warnings_are_distinguished() {
        for (production_broken, fixture_broken, expected) in [
            (false, false, "lower-level syntax"),
            (true, false, "at least one production input"),
            (false, true, "no production-source parse gap"),
            (true, true, "production inputs and fixture inputs both"),
        ] {
            let repo = TempDir::new().unwrap();
            fs::create_dir_all(repo.path().join("src")).unwrap();
            fs::create_dir_all(repo.path().join("testdata/fixtures")).unwrap();
            fs::write(
                repo.path().join("Cargo.toml"),
                "[package]\nname = \"fixture-scope\"\nversion = \"0.1.0\"\n",
            )
            .unwrap();
            fs::write(repo.path().join("src/lib.rs"), "pub fn healthy() {}\n").unwrap();
            let source = |broken| {
                if broken {
                    "pub fn malformed( {\n"
                } else {
                    "pub fn healthy() {}\n"
                }
            };
            fs::write(repo.path().join("src/broken.rs"), source(production_broken)).unwrap();
            fs::write(
                repo.path().join("testdata/fixtures/broken.rs"),
                source(fixture_broken),
            )
            .unwrap();

            let output = generate(
                repo.path(),
                &ScaffoldOptions {
                    languages: BTreeSet::from(["rust".into()]),
                },
                &default_extractors(),
                &mut Registry::new(),
            )
            .unwrap();
            for (path, broken) in [
                ("src/broken.rs", production_broken),
                ("testdata/fixtures/broken.rs", fixture_broken),
            ] {
                assert_eq!(
                    output
                        .warnings
                        .iter()
                        .any(|warning| warning.starts_with(&format!("{path}:"))
                            && warning.contains("cannot parse")),
                    broken
                );
            }
            let fixture = output.records.iter().find_map(|record| match record {
                Record::Element(element)
                    if element.semantic_locator.as_ref().is_some_and(|locator| {
                        locator.repo_relative_path == "testdata/fixtures/broken.rs"
                    }) =>
                {
                    Some(element)
                }
                _ => None,
            });
            let fixture = fixture.expect("malformed Rust fixture is retained");
            assert_eq!(fixture.tags, vec!["test", "fixture"]);
            assert!(output.semantic_records.iter().any(|record| {
            matches!(
                record,
                V6Record::ObservationCoverage(coverage)
                    if coverage.relationship_type_id.as_ref().is_some_and(|id| id.as_str() == "elements.core/lexically_declares")
                        && coverage.state == CoverageState::Partial
                        && coverage.limitations.as_deref().is_some_and(|text| text.contains(expected))
            )
        }));
        }
    }

    #[test]
    fn rust_module_collisions_warn_in_fixture_and_production_paths() {
        for package_path in ["app", "testdata/fixtures/app"] {
            let repo = TempDir::new().unwrap();
            let package = repo.path().join(package_path);
            fs::create_dir_all(package.join("src/collision")).unwrap();
            fs::write(
                package.join("Cargo.toml"),
                "[package]\nname=\"collision-app\"\nversion=\"0.1.0\"\n",
            )
            .unwrap();
            for (path, source) in [
                ("src/lib.rs", "mod collision;\n"),
                ("src/collision.rs", "pub fn first() {}\n"),
                ("src/collision/mod.rs", "pub fn second() {}\n"),
            ] {
                fs::write(package.join(path), source).unwrap();
            }
            let output = generate(
                repo.path(),
                &ScaffoldOptions::default(),
                &default_extractors(),
                &mut Registry::new(),
            )
            .unwrap();
            assert!(
                output
                    .warnings
                    .iter()
                    .any(|warning| warning.starts_with(package_path)
                        && warning
                            .contains("ambiguous Rust module ownership for crate::collision")),
                "{:?}",
                output.warnings
            );
        }
    }

    #[test]
    fn rust_shared_source_targets_do_not_report_duplicate_module_ownership() {
        let repo = TempDir::new().unwrap();
        fs::create_dir_all(repo.path().join("src")).unwrap();
        fs::write(
            repo.path().join("Cargo.toml"),
            "[package]\nname = \"shared-target\"\nversion = \"0.1.0\"\n\n[lib]\npath = \"src/shared.rs\"\n\n[[bin]]\nname = \"shared-bin\"\npath = \"src/shared.rs\"\n",
        )
        .unwrap();
        fs::write(repo.path().join("src/shared.rs"), "pub fn shared() {}\n").unwrap();

        let output = generate(
            repo.path(),
            &ScaffoldOptions {
                languages: BTreeSet::from(["rust".into()]),
            },
            &default_extractors(),
            &mut Registry::new(),
        )
        .unwrap();
        assert!(
            !output
                .warnings
                .iter()
                .any(|warning| warning.contains("ambiguous Rust module ownership"))
        );
    }

    #[test]
    fn generation_is_byte_stable_filtered_and_registry_stable() {
        let repo = TempDir::new().expect("temp repo");
        fs::write(repo.path().join("go.mod"), "module example.com/app\n").expect("go.mod");
        fs::create_dir_all(repo.path().join("cmd/app")).expect("source dir");
        fs::write(
            repo.path().join("cmd/app/main.go"),
            "package main\nfunc main() {}\n",
        )
        .expect("source");
        fs::write(repo.path().join("ignored.txt"), "not source\n").expect("ignored");
        let options = ScaffoldOptions {
            languages: BTreeSet::from(["go".into()]),
        };
        let mut identities = Registry::new();
        let first = generate(
            repo.path(),
            &options,
            &default_extractors(),
            &mut identities,
        )
        .expect("generate");
        let first_bytes = first.to_jsonl().expect("serialize");
        let second = generate(
            repo.path(),
            &options,
            &default_extractors(),
            &mut identities,
        )
        .expect("regenerate");
        assert_eq!(first_bytes, second.to_jsonl().expect("serialize"));
        assert_eq!(first.source_snapshot, second.source_snapshot);
        assert_eq!(
            first.source_snapshot.languages,
            ["go"],
            "the witness records the exact source-selection policy"
        );
        assert_eq!(first.source_snapshot.input_count, 2);
        let reconciliation_snapshot =
            reconciliation_snapshot_for_repository(repo.path(), &options.languages)
                .expect("current reconciliation snapshot");
        assert_eq!(
            reconciliation_snapshot.content_witness,
            first.source_snapshot.content_witness
        );
        assert_eq!(reconciliation_snapshot.input_witnesses.len(), 1);
        assert_eq!(
            reconciliation_snapshot.input_witnesses[0], reconciliation_snapshot.content_witness,
            "snapshot records retain one aggregate source-set witness"
        );
        assert_eq!(
            reconciliation_snapshot.snapshot_id.as_str(),
            format!(
                "snapshot:{}",
                &first.source_snapshot.content_witness.as_str()[7..]
            )
        );
        let model = elements_core::ArchitectureModel::from_records(first.records.clone())
            .expect("generated records form a valid architecture model");
        assert_eq!(
            source_snapshot_from_model(&model)
                .expect("valid embedded witness")
                .expect("embedded witness"),
            first.source_snapshot
        );
        assert!(
            first
                .records
                .iter()
                .all(|record| !record.validate().has_errors())
        );
        assert!(first.records.iter().any(|record| matches!(record, Record::Element(element) if element.kind == ElementKind::Package)));
        assert!(first.records.iter().any(|record| matches!(record, Record::Element(element) if element.kind == ElementKind::Function)));
        fs::write(repo.path().join("go.mod"), "module example.com/renamed\n")
            .expect("rename module");
        assert_ne!(
            source_snapshot_for_repository(repo.path(), &options.languages).expect("live snapshot"),
            first.source_snapshot
        );
    }

    #[test]
    fn web_source_snapshot_matches_scaffold_selection_and_ignores_unowned_json() {
        let repo = TempDir::new().expect("temp repo");
        for (path, source) in [
            ("src/main.ts", "export const main = 1;"),
            ("src/types.json.ts", "export type Value = string;"),
            ("src/schema.xml.ts", "export type Schema = number;"),
            ("tests/app.test.js", "export const testCase = 1;"),
            ("src/site.css", "body { color: red; }"),
            ("package.json", "{}"),
            ("tsconfig.json", "{}"),
            ("data/ordinary.json", "{}"),
            ("node_modules/dep/index.js", "export const vendored = 1;"),
        ] {
            let file = repo.path().join(path);
            fs::create_dir_all(file.parent().expect("parent")).expect("create parent");
            fs::write(file, source).expect("write source");
        }
        fs::create_dir_all(repo.path().join("testdata/fixtures")).expect("fixture dir");
        fs::write(repo.path().join("testdata/fixtures/sample.json"), "{}").expect("fixture");
        let options = ScaffoldOptions {
            languages: BTreeSet::from([
                "typescript".into(),
                "javascript".into(),
                "css".into(),
                "web-config".into(),
            ]),
        };
        let mut identities = Registry::new();
        let output = generate(
            repo.path(),
            &options,
            &default_extractors(),
            &mut identities,
        )
        .expect("generate mixed web scaffold");
        let live =
            source_snapshot_for_repository(repo.path(), &options.languages).expect("live snapshot");
        assert_eq!(output.source_snapshot, live);
        let paths = output.source_snapshot.input_count;
        assert_eq!(
            paths, 8,
            "recognized sources plus the retained JSON fixture"
        );
        let files = output
            .records
            .iter()
            .filter_map(|record| match record {
                Record::Element(element) if element.kind == ElementKind::File => {
                    Some(element.name.as_str())
                }
                _ => None,
            })
            .collect::<BTreeSet<_>>();
        assert!(files.contains("app.test.js"));
        assert!(!files.contains("ordinary.json"));
        assert!(!files.contains("index.js"));
        assert!(output.records.iter().any(
            |record| matches!(record, Record::Element(element) if element.name == "fixtures")
        ));
    }

    #[test]
    fn web_dependencies_resolve_selected_targets_and_group_types_by_edge() {
        let repo = TempDir::new().expect("temp repo");
        fs::create_dir_all(repo.path().join("src")).expect("source dir");
        fs::create_dir_all(repo.path().join("scripts")).expect("script dir");
        fs::write(
            repo.path().join("src/main.ts"),
            "import type {Shape} from './shared';\nimport {run, other} from './shared';\nimport '../scripts/source-mode.mjs';\nimport './collision';\n",
        ).expect("entry");
        fs::write(
            repo.path().join("src/shared.ts"),
            "export type Shape = string; export const run = 1; export const other = 2;",
        )
        .expect("target");
        fs::write(
            repo.path().join("src/collision.ts"),
            "export const first = 1;",
        )
        .expect("collision ts");
        fs::write(
            repo.path().join("src/collision.mjs"),
            "export const second = 1;",
        )
        .expect("collision mjs");
        fs::write(
            repo.path().join("scripts/source-mode.mjs"),
            "export const mode = 1;",
        )
        .expect("script");

        let output = generate(
            repo.path(),
            &ScaffoldOptions {
                languages: BTreeSet::from(["typescript".into(), "javascript".into()]),
            },
            &default_extractors(),
            &mut Registry::new(),
        )
        .expect("generate scaffold");
        let source =
            source_element_id(&output, ElementKind::File, "src/main.ts").expect("source id");
        let shared =
            source_element_id(&output, ElementKind::File, "src/shared.ts").expect("shared id");
        let script = source_element_id(&output, ElementKind::File, "scripts/source-mode.mjs")
            .expect("script id");
        let edges = output
            .records
            .iter()
            .filter_map(|record| match record {
                Record::Dependency(edge) if edge.source == source => Some(edge),
                _ => None,
            })
            .collect::<Vec<_>>();
        let type_edge = edges
            .iter()
            .find(|edge| edge.target == shared && edge.kind == DependencyKind::TypeReference)
            .expect("type edge");
        let runtime_edge = edges
            .iter()
            .find(|edge| edge.target == shared && edge.kind == DependencyKind::Import)
            .expect("runtime edge");
        assert_eq!(
            type_edge.extensions["web_import_kind"]["bindings"],
            serde_json::json!(["type:Shape"])
        );
        assert_eq!(
            runtime_edge.extensions["web_import_kind"]["bindings"],
            serde_json::json!(["value:other", "value:run"])
        );
        assert!(edges.iter().any(|edge| edge.target == script));
        assert!(edges.iter().all(|edge| edge.target
            != source_element_id(&output, ElementKind::File, "src/collision.ts").unwrap()));
        let incoming = output
            .records
            .iter()
            .filter_map(|record| match record {
                Record::Dependency(edge) if edge.target == shared => Some(edge.source.as_str()),
                _ => None,
            })
            .collect::<BTreeSet<_>>();
        assert!(
            incoming.contains(source.as_str()),
            "reverse impact sees the importer"
        );
    }

    #[test]
    fn unsupported_language_is_explicit() {
        let repo = TempDir::new().expect("temp repo");
        let error = generate(
            repo.path(),
            &ScaffoldOptions {
                languages: BTreeSet::from(["zig".into()]),
            },
            &default_extractors(),
            &mut Registry::new(),
        )
        .err()
        .expect("error");
        assert!(matches!(error, ScaffoldError::UnsupportedLanguages(_)));
    }

    #[test]
    fn built_in_python_extractor_generates_deterministic_records() {
        let repo = TempDir::new().expect("temp repo");
        fs::create_dir_all(repo.path().join("sample")).expect("package");
        fs::write(repo.path().join("sample/__init__.py"), "").expect("init");
        fs::write(
            repo.path().join("sample/main.py"),
            "import json\ndef main(value):\n    return json.dumps(value)\n",
        )
        .expect("source");
        let options = ScaffoldOptions {
            languages: BTreeSet::from(["python".into()]),
        };
        let mut identities = Registry::new();
        let first = generate(
            repo.path(),
            &options,
            &default_extractors(),
            &mut identities,
        )
        .expect("generate Python scaffold");
        let second = generate(
            repo.path(),
            &options,
            &default_extractors(),
            &mut identities,
        )
        .expect("regenerate Python scaffold");
        assert_eq!(first.to_jsonl().unwrap(), second.to_jsonl().unwrap());
        assert!(first.records.iter().any(|record| matches!(record,
            Record::Element(element) if element.name == "main.py"
        )));
    }

    #[test]
    fn python_from_imports_separate_runtime_symbol_and_reexport_edges() {
        let repo = TempDir::new().expect("temp repo");
        fs::create_dir_all(repo.path().join("sample")).expect("package");
        fs::write(
            repo.path().join("sample/__init__.py"),
            "from .implementation import exported\n__all__ = ['exported']\n",
        )
        .expect("facade");
        fs::write(
            repo.path().join("sample/implementation.py"),
            "def exported(): pass\n",
        )
        .expect("implementation");
        fs::write(repo.path().join("sample/tool.py"), "VALUE = 1\n").expect("submodule");
        fs::write(repo.path().join("consumer.py"), "from sample import tool\n").expect("consumer");

        let output = generate(
            repo.path(),
            &ScaffoldOptions {
                languages: BTreeSet::from(["python".into()]),
            },
            &default_extractors(),
            &mut Registry::new(),
        )
        .expect("generate Python scaffold");
        let dependencies = output
            .records
            .iter()
            .filter_map(|record| match record {
                Record::Dependency(dependency) => Some(dependency),
                _ => None,
            })
            .collect::<Vec<_>>();
        assert!(dependencies.iter().any(|dependency| {
            dependency.kind == DependencyKind::RuntimeImport
                && !dependency.extensions.contains_key("imported_name")
        }));
        assert!(dependencies.iter().any(|dependency| {
            dependency.kind == DependencyKind::SymbolImport
                && dependency.extensions.get("imported_name")
                    == Some(&serde_json::Value::String("tool".into()))
        }));
        assert!(dependencies.iter().any(|dependency| {
            dependency.kind == DependencyKind::ReExport
                && dependency.extensions.get("imported_name")
                    == Some(&serde_json::Value::String("exported".into()))
        }));
        assert!(
            dependencies
                .iter()
                .all(|dependency| dependency.source != dependency.target)
        );
    }

    #[test]
    fn freshness_is_content_based() {
        let repo = TempDir::new().expect("temp repo");
        fs::write(repo.path().join("x.go"), "package x\n").expect("source");
        let output = generate(
            repo.path(),
            &ScaffoldOptions::default(),
            &default_extractors(),
            &mut Registry::new(),
        )
        .expect("generate");
        let artifact = repo.path().join("scaffold.jsonl");
        fs::write(&artifact, output.to_jsonl().expect("serialize")).expect("artifact");
        assert!(is_fresh(&output, &artifact).expect("freshness"));
        fs::write(&artifact, "stale\n").expect("stale artifact");
        assert!(!is_fresh(&output, &artifact).expect("freshness"));
    }

    fn changed_record(bytes: &[u8], index: usize) -> Vec<u8> {
        let mut records = bytes
            .split_inclusive(|byte| *byte == b'\n')
            .map(ToOwned::to_owned)
            .collect::<Vec<_>>();
        let record = records.get_mut(index).expect("record index");
        let byte = record
            .iter()
            .position(|byte| *byte != b'\n')
            .expect("non-empty record");
        record[byte] ^= 1;
        records.into_iter().flatten().collect()
    }

    fn freshness_cases(bytes: &[u8]) -> Vec<(&'static str, Vec<u8>, bool)> {
        let record_count = bytes.split(|byte| *byte == b'\n').count() - 1;
        let middle = record_count / 2;
        vec![
            ("equal", bytes.to_vec(), true),
            ("first-record-difference", changed_record(bytes, 0), false),
            (
                "middle-record-difference",
                changed_record(bytes, middle),
                false,
            ),
            (
                "last-record-difference",
                changed_record(bytes, record_count - 1),
                false,
            ),
            ("truncated", bytes[..bytes.len() - 1].to_vec(), false),
            (
                "extra-trailing-data",
                [bytes, b"trailing data"].concat(),
                false,
            ),
            ("malformed", b"{malformed jsonl\n".to_vec(), false),
        ]
    }

    #[test]
    fn freshness_comparison_streams_scaffold_and_observation_edge_cases() {
        let repo = TempDir::new().expect("temp repo");
        fs::write(repo.path().join("x.go"), "package x\nfunc Value() {}\n").expect("source");
        let output = generate(
            repo.path(),
            &ScaffoldOptions::default(),
            &default_extractors(),
            &mut Registry::new(),
        )
        .expect("generate");

        let scaffold = repo.path().join("scaffold.jsonl");
        let scaffold_bytes = output.to_jsonl().expect("serialize scaffold");
        fs::write(&scaffold, &scaffold_bytes).expect("artifact");
        assert!(is_fresh(&output, &scaffold).expect("first freshness"));
        assert!(is_fresh(&output, &scaffold).expect("repeat freshness"));
        for (name, contents, expected) in freshness_cases(&scaffold_bytes) {
            fs::write(&scaffold, contents).expect("artifact");
            assert_eq!(
                is_fresh(&output, &scaffold).expect("scaffold freshness"),
                expected,
                "{name}"
            );
        }

        let observations = repo.path().join("observations.jsonl");
        let observation_bytes = output.to_semantic_jsonl().expect("serialize observations");
        fs::write(&observations, &observation_bytes).expect("artifact");
        assert!(is_observations_fresh(&output, &observations).expect("first freshness"));
        assert!(is_observations_fresh(&output, &observations).expect("repeat freshness"));
        for (name, contents, expected) in freshness_cases(&observation_bytes) {
            fs::write(&observations, contents).expect("artifact");
            assert_eq!(
                is_observations_fresh(&output, &observations).expect("observation freshness"),
                expected,
                "{name}"
            );
        }

        let missing_scaffold = repo.path().join("missing-scaffold.jsonl");
        assert!(!is_fresh(&output, &missing_scaffold).expect("missing scaffold"));
        let missing_observations = repo.path().join("missing-observations.jsonl");
        assert!(
            !is_observations_fresh(&output, &missing_observations).expect("missing observations")
        );
    }

    #[test]
    fn streamed_artifacts_match_canonical_serialization() {
        let repo = TempDir::new().expect("temp repo");
        fs::write(repo.path().join("x.go"), "package x\nfunc Value() {}\n").expect("source");
        let output = generate(
            repo.path(),
            &ScaffoldOptions::default(),
            &default_extractors(),
            &mut Registry::new(),
        )
        .expect("generate");

        let scaffold = repo.path().join("nested/scaffold.jsonl");
        write_artifact(&output, &scaffold).expect("write scaffold");
        assert_eq!(
            fs::read(&scaffold).expect("read scaffold"),
            output.to_jsonl().unwrap()
        );

        let observations = repo.path().join("nested/observations.jsonl");
        write_semantic_artifact(&output, &observations).expect("write observations");
        assert_eq!(
            fs::read(&observations).expect("read observations"),
            output.to_semantic_jsonl().unwrap()
        );
    }

    #[test]
    fn failed_streaming_write_preserves_previous_artifact_and_cleans_temp() {
        let root = TempDir::new().expect("temporary root");
        let artifact = root.path().join("scaffold.jsonl");
        let previous = b"previous artifact\n";
        fs::write(&artifact, previous).expect("previous artifact");
        let temporary = root
            .path()
            .join(format!(".scaffold.jsonl.{}.tmp", std::process::id()));
        let error = atomic_write_streaming(&artifact, |_, _| {
            Err(ScaffoldError::Io {
                path: PathBuf::from("<injected-write>"),
                source: io::Error::other("injected write failure"),
            })
        })
        .expect_err("injected write must fail");

        assert!(matches!(error, ScaffoldError::Io { .. }));
        assert_eq!(
            fs::read(&artifact).expect("previous artifact remains"),
            previous
        );
        assert!(
            !temporary.exists(),
            "failed replacement must remove its temp file"
        );
    }

    #[test]
    fn failed_streaming_serialization_preserves_previous_artifact() {
        let root = TempDir::new().expect("temporary root");
        let artifact = root.path().join("observations.jsonl");
        let previous = b"previous observations\n";
        fs::write(&artifact, previous).expect("previous artifact");
        let temporary = root
            .path()
            .join(format!(".observations.jsonl.{}.tmp", std::process::id()));
        let serialization_error = serde_json::from_str::<serde_json::Value>("{").unwrap_err();
        let error = atomic_write_streaming(&artifact, |_, _| {
            Err(ScaffoldError::Json(serialization_error))
        })
        .expect_err("injected serialization must fail");

        assert!(matches!(error, ScaffoldError::Json(_)));
        assert_eq!(
            fs::read(&artifact).expect("previous artifact remains"),
            previous
        );
        assert!(
            !temporary.exists(),
            "failed replacement must remove its temp file"
        );
    }

    #[cfg(unix)]
    #[test]
    fn replacement_preserves_existing_permissions() {
        use std::os::unix::fs::PermissionsExt as _;

        let root = TempDir::new().expect("temporary root");
        let artifact = root.path().join("scaffold.jsonl");
        fs::write(&artifact, b"old\n").expect("previous artifact");
        fs::set_permissions(&artifact, fs::Permissions::from_mode(0o640))
            .expect("set previous permissions");

        let output = generate(
            root.path(),
            &ScaffoldOptions::default(),
            &default_extractors(),
            &mut Registry::new(),
        )
        .expect("generate");
        write_artifact(&output, &artifact).expect("replace artifact");

        assert_eq!(
            fs::metadata(&artifact)
                .expect("artifact metadata")
                .permissions()
                .mode()
                & 0o777,
            0o640
        );
    }

    #[test]
    fn scaffold_coverage_prefers_packages_and_keeps_exclusions_explicit() {
        let source_snapshot = source_snapshot_metadata(&BTreeMap::new(), &BTreeSet::new());
        let package = basic_element(
            "element:package:app",
            ElementKind::Package,
            StructuralLevel::Package,
            "app".into(),
            "rust".into(),
            SemanticLocator {
                kind: "package".into(),
                repo_relative_path: "crates/app".into(),
                ..SemanticLocator::default()
            },
        );
        let directory = basic_element(
            "element:directory:crates",
            ElementKind::Directory,
            StructuralLevel::Directory,
            "crates".into(),
            String::new(),
            SemanticLocator {
                kind: "directory".into(),
                repo_relative_path: "crates".into(),
                ..SemanticLocator::default()
            },
        );
        let vendor = basic_element(
            "element:directory:vendor",
            ElementKind::Directory,
            StructuralLevel::Directory,
            "vendor".into(),
            String::new(),
            SemanticLocator {
                kind: "directory".into(),
                repo_relative_path: "vendor".into(),
                ..SemanticLocator::default()
            },
        );
        let evidence = scaffold_coverage_evidence(
            &[
                Record::Element(Box::new(package)),
                Record::Element(Box::new(directory)),
                Record::Element(Box::new(vendor)),
            ],
            &[],
            &source_snapshot,
            &[],
        );
        assert_eq!(evidence.units.len(), 1);
        assert_eq!(evidence.units[0].path.as_str(), "crates/app");
        assert_eq!(evidence.exclusions.len(), 1);
        assert_eq!(
            evidence.exclusions[0].rationale.as_str(),
            "rationale:vendor"
        );
        assert_eq!(
            evidence.observation_coverage.state,
            IntentScaffoldObservationState::Complete
        );
    }

    #[test]
    fn scaffold_coverage_falls_back_to_top_level_directories_without_packages() {
        let source_snapshot = source_snapshot_metadata(&BTreeMap::new(), &BTreeSet::new());
        let source = basic_element(
            "element:directory:src",
            ElementKind::Directory,
            StructuralLevel::Directory,
            "src".into(),
            String::new(),
            SemanticLocator {
                kind: "directory".into(),
                repo_relative_path: "src".into(),
                ..SemanticLocator::default()
            },
        );
        let nested = basic_element(
            "element:directory:src:module",
            ElementKind::Directory,
            StructuralLevel::Directory,
            "module".into(),
            String::new(),
            SemanticLocator {
                kind: "directory".into(),
                repo_relative_path: "src/module".into(),
                ..SemanticLocator::default()
            },
        );
        let evidence = scaffold_coverage_evidence(
            &[
                Record::Element(Box::new(source)),
                Record::Element(Box::new(nested)),
            ],
            &[],
            &source_snapshot,
            &[],
        );
        assert_eq!(
            evidence
                .units
                .iter()
                .map(|unit| unit.path.as_str())
                .collect::<Vec<_>>(),
            vec!["src"]
        );
    }

    #[test]
    fn moved_checkout_reuses_persistent_file_identities() {
        let first = TempDir::new().expect("first checkout");
        let second = TempDir::new().expect("second checkout");
        for repo in [first.path(), second.path()] {
            fs::write(repo.join("go.mod"), "module example.com/moved\n").expect("go.mod");
            fs::write(repo.join("main.go"), "package main\nfunc main() {}\n").expect("source");
        }
        let first_registry = first.path().join(DEFAULT_REGISTRY);
        let first_output =
            generate_with_registry(first.path(), &ScaffoldOptions::default(), &first_registry)
                .expect("first scaffold");
        let second_registry = second.path().join(DEFAULT_REGISTRY);
        fs::create_dir_all(second_registry.parent().expect("registry parent"))
            .expect("registry dir");
        fs::copy(&first_registry, &second_registry).expect("copy persistent registry");
        let second_output =
            generate_with_registry(second.path(), &ScaffoldOptions::default(), &second_registry)
                .expect("moved scaffold");
        let ids = |output: &ScaffoldOutput| {
            output
                .records
                .iter()
                .filter_map(|record| match record {
                    Record::Element(element) if element.kind == ElementKind::File => {
                        Some(element.common.id.clone())
                    }
                    _ => None,
                })
                .collect::<Vec<_>>()
        };
        assert_eq!(ids(&first_output), ids(&second_output));
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn rust_scaffold_emits_structure_and_resolves_internal_imports() {
        let repo = TempDir::new().expect("repo");
        fs::create_dir_all(repo.path().join("crates/core/src")).unwrap();
        fs::create_dir_all(repo.path().join("crates/app/src")).unwrap();
        fs::write(
            repo.path().join("Cargo.toml"),
            "[workspace]\nmembers=[\"crates/core\",\"crates/app\"]\n",
        )
        .unwrap();
        fs::write(
            repo.path().join("crates/core/Cargo.toml"),
            "[package]\nname=\"fixture-core\"\n",
        )
        .unwrap();
        fs::write(
            repo.path().join("crates/core/src/lib.rs"),
            "pub mod model;\n#[path = \"platform/unix.rs\"] mod system;\nmod inline { pub mod nested {} }\n",
        )
        .unwrap();
        fs::create_dir_all(repo.path().join("crates/core/src/platform")).unwrap();
        fs::write(
            repo.path().join("crates/core/src/platform/unix.rs"),
            "pub fn platform() {}\n",
        )
        .unwrap();
        fs::write(
            repo.path().join("crates/core/src/model.rs"),
            "pub struct Node;\n",
        )
        .unwrap();
        fs::create_dir_all(repo.path().join("crates/core/src/collision")).unwrap();
        fs::write(
            repo.path().join("crates/core/src/collision.rs"),
            "pub fn first() {}\n",
        )
        .unwrap();
        fs::write(
            repo.path().join("crates/core/src/collision/mod.rs"),
            "pub fn second() {}\n",
        )
        .unwrap();
        fs::write(
            repo.path().join("crates/app/Cargo.toml"),
            "[package]\nname=\"fixture-app\"\n",
        )
        .unwrap();
        fs::write(
            repo.path().join("crates/app/src/lib.rs"),
            "use fixture_core::model::Node;\npub fn load(_: Node) {}\n",
        )
        .unwrap();
        let output = generate(
            repo.path(),
            &ScaffoldOptions {
                languages: BTreeSet::from(["rust".into()]),
            },
            &default_extractors(),
            &mut Registry::new(),
        )
        .unwrap();
        let validation = elements_schema::validate_records(&output.records);
        assert!(!validation.has_errors(), "{:#?}", validation.issues);
        elements_core::ArchitectureModel::from_records(output.records.clone())
            .expect("generated Rust scaffold builds a normalized model");
        assert!(output.warnings.iter().any(|warning| {
            warning.contains("ambiguous Rust module ownership") && warning.contains("collision")
        }));
        let module_paths: BTreeSet<_> = output
            .records
            .iter()
            .filter_map(|record| match record {
                Record::Element(element) if element.kind == ElementKind::Module => element
                    .semantic_locator
                    .as_ref()
                    .map(|locator| locator.module_path.as_str()),
                _ => None,
            })
            .collect();
        assert!(module_paths.contains("crate::system"));
        assert!(module_paths.contains("crate::inline"));
        assert!(module_paths.contains("crate::inline::nested"));
        let count = |kind| {
            output
                .records
                .iter()
                .filter(|record| matches!(record, Record::Element(element) if element.kind == kind))
                .count()
        };
        assert_eq!(count(ElementKind::Package), 2);
        assert!(count(ElementKind::CrateTarget) >= 2);
        assert!(count(ElementKind::Module) >= 3);
        let dependencies: Vec<_> = output
            .records
            .iter()
            .filter_map(|record| match record {
                Record::Dependency(edge) => Some(edge),
                _ => None,
            })
            .collect();
        assert!(!dependencies.is_empty());
        let source = output
            .records
            .iter()
            .find_map(|record| match record {
                Record::Element(element)
                    if element.name == "lib.rs"
                        && element
                            .semantic_locator
                            .as_ref()
                            .is_some_and(|locator| locator.repo_relative_path.contains("app")) =>
                {
                    Some(element.common.id.as_str())
                }
                _ => None,
            })
            .unwrap();
        let target = output
            .records
            .iter()
            .find_map(|record| match record {
                Record::Element(element) if element.name == "model.rs" => {
                    Some(element.common.id.as_str())
                }
                _ => None,
            })
            .unwrap();
        assert!(
            dependencies
                .iter()
                .any(|edge| edge.source == source && edge.target == target),
            "source={source} target={target} dependencies={dependencies:#?}"
        );
    }

    #[test]
    fn rust_workspace_globs_excludes_and_explicit_targets_are_authoritative() {
        let repo = TempDir::new().unwrap();
        fs::write(
            repo.path().join("Cargo.toml"),
            "[workspace]\n# multiline arrays and Cargo-style nested globs\nmembers = [\n  \"crates/**/a?p\",\n  \"crates/**/[s]kip\",\n]\nexclude = [\n  \"crates/**/[s]kip\", # exclusion wins\n]\n",
        )
        .unwrap();
        for name in ["app", "skip"] {
            fs::create_dir_all(repo.path().join(format!("crates/nested/{name}/src/bin"))).unwrap();
            fs::write(repo.path().join(format!("crates/nested/{name}/Cargo.toml")), format!("# target fields may be reordered and commented\n[package]\nname = \"{name}\"\n\n[[bin]]\npath = \"src/bin/entry.rs\" # explicit non-default path\nname = \"custom-{name}\"\n")).unwrap();
            fs::write(
                repo.path()
                    .join(format!("crates/nested/{name}/src/bin/entry.rs")),
                "fn main() {}\n",
            )
            .unwrap();
        }
        let output = generate(
            repo.path(),
            &ScaffoldOptions {
                languages: BTreeSet::from(["rust".into()]),
            },
            &default_extractors(),
            &mut Registry::new(),
        )
        .unwrap();
        let files: Vec<_> = output
            .records
            .iter()
            .filter_map(|record| match record {
                Record::Element(element) if element.kind == ElementKind::File => element
                    .semantic_locator
                    .as_ref()
                    .map(|locator| locator.repo_relative_path.as_str()),
                _ => None,
            })
            .collect();
        assert_eq!(files, ["crates/nested/app/src/bin/entry.rs"]);
        let target = output
            .records
            .iter()
            .find_map(|record| match record {
                Record::Element(element) if element.kind == ElementKind::CrateTarget => {
                    Some(element)
                }
                _ => None,
            })
            .unwrap();
        assert_eq!(target.name, "custom-app");
        let locator = target.semantic_locator.as_ref().unwrap();
        assert_eq!(
            (locator.target_kind.as_str(), locator.target_name.as_str()),
            ("bin", "custom-app")
        );
        assert!(!elements_schema::validate_records(&output.records).has_errors());
    }
}
