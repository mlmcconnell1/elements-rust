//! Read-only current-source evaluation under retained Element identity.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs, io,
    path::{Path, PathBuf},
};

use elements_core::{ArchitectureModel, registry};
use elements_schema::{Element, ElementKind, Record, SemanticLocator};
use serde::Serialize;

use crate::scaffold::{self, ScaffoldError, ScaffoldOptions, ScaffoldOutput};

/// Whether an observed element can safely participate in current topology.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum OverlayCompleteness {
    Complete,
    Indeterminate,
}

/// Conservative reason why a current observation or relationship cannot be
/// treated as a complete authoritative overlay.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum InvalidationKind {
    UnregisteredObservation,
    TentativeFingerprint,
    DeletedElement,
    PackageManifestChanged,
    OwnershipBoundaryChanged,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct OverlayInvalidation {
    pub kind: InvalidationKind,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub element_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub locator: Option<SemanticLocator>,
    pub message: String,
}

/// A current observation. `id` is absent unless the retained registry justifies
/// using that canonical identity for this read.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct CurrentElement {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    pub identity_state: registry::ReadOnlyIdentityState,
    pub kind: ElementKind,
    pub locator: SemanticLocator,
    pub name: String,
    pub loc: usize,
}

/// The serializable, bounded view of a current overlay.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct CurrentOverlayDocument {
    pub completeness: OverlayCompleteness,
    pub elements: Vec<CurrentElement>,
    pub invalidations: Vec<OverlayInvalidation>,
}

/// An ephemeral current model plus its explicit identity and invalidation
/// evidence. It owns no canonical artifact and never writes the registry.
#[derive(Clone, Debug)]
pub struct CurrentOverlay {
    pub completeness: OverlayCompleteness,
    pub elements: Vec<CurrentElement>,
    pub invalidations: Vec<OverlayInvalidation>,
    /// Topology containing only registered-current and registered-alias nodes.
    /// Tentative and unregistered observations remain visible in `elements` but
    /// are intentionally absent here.
    pub model: ArchitectureModel,
}

impl CurrentOverlay {
    #[must_use]
    pub fn document(&self) -> CurrentOverlayDocument {
        CurrentOverlayDocument {
            completeness: self.completeness,
            elements: self.elements.clone(),
            invalidations: self.invalidations.clone(),
        }
    }

    /// Serialize only deterministic overlay evidence, excluding in-process
    /// indexes. Repeated reads over the same inputs therefore have identical
    /// bytes even when the transient scaffold generator minted throwaway IDs.
    ///
    /// # Errors
    /// Returns an error if the document cannot be serialized.
    pub fn to_json(&self) -> Result<Vec<u8>, serde_json::Error> {
        serde_json::to_vec(&self.document())
    }
}

#[derive(Debug)]
pub enum CurrentOverlayError {
    Io { path: PathBuf, source: io::Error },
    Scaffold(ScaffoldError),
    Registry(registry::RegistryError),
    MissingLocator { kind: ElementKind, name: String },
    Model(elements_core::ModelBuildError),
}

impl std::fmt::Display for CurrentOverlayError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io { path, source } => write!(f, "read {}: {source}", path.display()),
            Self::Scaffold(error) => error.fmt(f),
            Self::Registry(error) => error.fmt(f),
            Self::MissingLocator { kind, name } => {
                write!(f, "current {kind:?} {name:?} has no semantic locator")
            }
            Self::Model(error) => error.fmt(f),
        }
    }
}
impl std::error::Error for CurrentOverlayError {}
impl From<ScaffoldError> for CurrentOverlayError {
    fn from(error: ScaffoldError) -> Self {
        Self::Scaffold(error)
    }
}
impl From<registry::RegistryError> for CurrentOverlayError {
    fn from(error: registry::RegistryError) -> Self {
        Self::Registry(error)
    }
}
impl From<elements_core::ModelBuildError> for CurrentOverlayError {
    fn from(error: elements_core::ModelBuildError) -> Self {
        Self::Model(error)
    }
}

/// Evaluate current source by reusing only identities justified by the
/// retained registry. `changed_paths` is an optional caller-provided source
/// change set (typically Git paths); it is used conservatively for manifest
/// and ownership-boundary invalidation.
///
/// The generated scaffold is transient. Its random IDs are never returned,
/// persisted, or used as evidence.
///
/// # Errors
///
/// Returns an error when a current element lacks a usable locator or when the
/// retained registry cannot provide the required read-only identity mapping.
#[allow(clippy::too_many_lines)]
pub fn build(
    current: &ScaffoldOutput,
    retained: &registry::Registry,
    canonical: &ArchitectureModel,
    file_fingerprints: &BTreeMap<String, String>,
    changed_paths: &BTreeSet<String>,
) -> Result<CurrentOverlay, CurrentOverlayError> {
    let mut session = retained.read_only_session();
    let mut current_elements = current
        .records
        .iter()
        .filter_map(|record| match record {
            Record::Element(element) => Some(element.as_ref()),
            _ => None,
        })
        .collect::<Vec<_>>();
    current_elements.sort_by_key(|element| element_key(element));

    let mut identity_by_temporary_id = BTreeMap::new();
    let mut observations = Vec::with_capacity(current_elements.len());
    for element in current_elements {
        let locator = element.semantic_locator.clone().ok_or_else(|| {
            CurrentOverlayError::MissingLocator {
                kind: element.kind,
                name: element.name.clone(),
            }
        })?;
        let kind = registry_kind(element.kind);
        let registry_locator = registry_locator(&locator, kind);
        let fingerprint = (element.kind == ElementKind::File)
            .then(|| file_fingerprints.get(&locator.repo_relative_path))
            .flatten()
            .map(String::as_str)
            .unwrap_or_default();
        let identity = session.resolve(kind, registry_locator, fingerprint)?;
        if let Some(id) = identity.authoritative_id() {
            identity_by_temporary_id.insert(element.common.id.clone(), id.to_owned());
        }
        observations.push(CurrentElement {
            id: identity.authoritative_id().map(str::to_owned),
            identity_state: identity.state,
            kind: element.kind,
            locator,
            name: element.name.clone(),
            loc: element.loc,
        });
    }

    let mut invalidations = Vec::new();
    for observation in &observations {
        match observation.identity_state {
            registry::ReadOnlyIdentityState::TentativeFingerprint => invalidations.push(
                OverlayInvalidation {
                    kind: InvalidationKind::TentativeFingerprint,
                    element_id: observation.id.clone(),
                    locator: Some(observation.locator.clone()),
                    message: "fingerprint match is provisional; refresh scaffold to establish identity continuity".into(),
                },
            ),
            registry::ReadOnlyIdentityState::Unregistered => invalidations.push(
                OverlayInvalidation {
                    kind: InvalidationKind::UnregisteredObservation,
                    element_id: None,
                    locator: Some(observation.locator.clone()),
                    message: "observation has no retained canonical Element ID".into(),
                },
            ),
            registry::ReadOnlyIdentityState::RegisteredCurrent
            | registry::ReadOnlyIdentityState::RegisteredAlias => {}
        }
    }

    let observed_ids = observations
        .iter()
        .filter_map(|observation| observation.id.as_deref())
        .collect::<BTreeSet<_>>();
    for element in canonical.elements() {
        if !observed_ids.contains(element.common.id.as_str()) {
            invalidations.push(OverlayInvalidation {
                kind: InvalidationKind::DeletedElement,
                element_id: Some(element.common.id.clone()),
                locator: element.semantic_locator.clone(),
                message: "canonical Element is absent from the current observation".into(),
            });
        }
    }

    add_manifest_invalidations(&mut invalidations, &observations, changed_paths);
    invalidations.sort_by(|left, right| {
        (
            left.kind,
            left.element_id.as_deref().unwrap_or_default(),
            locator_key(left.locator.as_ref()),
            &left.message,
        )
            .cmp(&(
                right.kind,
                right.element_id.as_deref().unwrap_or_default(),
                locator_key(right.locator.as_ref()),
                &right.message,
            ))
    });
    invalidations.dedup();

    let records = authoritative_records(&current.records, &identity_by_temporary_id);
    let model = ArchitectureModel::from_records(records)?;
    let completeness = if invalidations.is_empty() {
        OverlayCompleteness::Complete
    } else {
        OverlayCompleteness::Indeterminate
    };
    Ok(CurrentOverlay {
        completeness,
        elements: observations,
        invalidations,
        model,
    })
}

/// Generate and evaluate a current overlay without changing any `.elements`
/// artifact. The retained registry is read once and all new identities remain
/// unregistered in the result.
///
/// # Errors
///
/// Returns an error when the registry, scaffold, or current overlay cannot be
/// read or evaluated.
pub fn build_for_repository(
    repo_root: &Path,
    options: &ScaffoldOptions,
    registry_path: &Path,
    canonical: &ArchitectureModel,
    changed_paths: &BTreeSet<String>,
) -> Result<CurrentOverlay, CurrentOverlayError> {
    let retained = match fs::File::open(registry_path) {
        Ok(file) => registry::Registry::load(file)?,
        Err(error) if error.kind() == io::ErrorKind::NotFound => registry::Registry::new(),
        Err(source) => {
            return Err(CurrentOverlayError::Io {
                path: registry_path.to_path_buf(),
                source,
            });
        }
    };
    let mut transient = registry::Registry::new();
    let current = scaffold::generate(
        repo_root,
        options,
        &scaffold::default_extractors(),
        &mut transient,
    )?;
    let fingerprints = source_file_fingerprints(repo_root, options)?;
    build(&current, &retained, canonical, &fingerprints, changed_paths)
}

/// Generate and evaluate a current overlay from an already loaded repository
/// context without consulting or changing any canonical artifact.
///
/// # Errors
/// Returns an error when the context has no Git repository, source extraction
/// fails, or the transient overlay cannot be reconciled with retained identity.
pub fn build_for_context(
    context: &crate::DatasetContext,
    options: &ScaffoldOptions,
    changed_paths: &BTreeSet<String>,
) -> Result<CurrentOverlay, CurrentOverlayError> {
    let repo_root = context.repository_root.as_deref().ok_or_else(|| {
        CurrentOverlayError::Scaffold(ScaffoldError::Extraction(
            "current overlay requires an available Git worktree".into(),
        ))
    })?;
    let empty_registry = registry::Registry::new();
    let retained = context
        .identity_registry
        .as_ref()
        .unwrap_or(&empty_registry);
    let mut transient = registry::Registry::new();
    let current = scaffold::generate(
        repo_root,
        options,
        &scaffold::default_extractors(),
        &mut transient,
    )?;
    let fingerprints = source_file_fingerprints(repo_root, options)?;
    build(
        &current,
        retained,
        &context.model,
        &fingerprints,
        changed_paths,
    )
}

fn source_file_fingerprints(
    repo_root: &Path,
    options: &ScaffoldOptions,
) -> Result<BTreeMap<String, String>, CurrentOverlayError> {
    let inputs = scaffold::source_input_witnesses_for_repository(repo_root, &options.languages)
        .map_err(CurrentOverlayError::Scaffold)?;
    let mut counts = BTreeMap::<String, usize>::new();
    for path in inputs.keys().filter(|path| is_source_file(path)) {
        if let Some(witness) = inputs.get(path) {
            *counts.entry(witness.as_str().to_owned()).or_default() += 1;
        }
    }
    Ok(inputs
        .into_iter()
        .filter(|(path, witness)| is_source_file(path) && counts.get(witness.as_str()) == Some(&1))
        .map(|(path, witness)| (path, witness.to_string()))
        .collect())
}

fn is_source_file(path: &str) -> bool {
    Path::new(path)
        .file_name()
        .is_none_or(|name| name != "Cargo.toml")
}

fn authoritative_records(records: &[Record], identities: &BTreeMap<String, String>) -> Vec<Record> {
    let mut output = Vec::new();
    for record in records {
        match record {
            Record::Element(element) => {
                let Some(id) = identities.get(&element.common.id) else {
                    continue;
                };
                let mut element = element.as_ref().clone();
                element.common.id.clone_from(id);
                output.push(Record::Element(Box::new(element)));
            }
            Record::Containment(value) => {
                let (Some(parent), Some(child)) =
                    (identities.get(&value.parent), identities.get(&value.child))
                else {
                    continue;
                };
                let mut value = value.clone();
                value.parent.clone_from(parent);
                value.child.clone_from(child);
                value.common.id = format!(
                    "overlay:containment:{parent}:{child}:{:?}",
                    value.containment_type
                );
                output.push(Record::Containment(value));
            }
            Record::Dependency(value) => {
                let (Some(source), Some(target)) =
                    (identities.get(&value.source), identities.get(&value.target))
                else {
                    continue;
                };
                let mut value = value.clone();
                value.source.clone_from(source);
                value.target.clone_from(target);
                value.common.id = format!("overlay:dependency:{source}:{target}:{:?}", value.kind);
                output.push(Record::Dependency(value));
            }
            _ => {}
        }
    }
    output.sort_by_key(record_key);
    output
}

fn record_key(record: &Record) -> (u8, String) {
    match record {
        Record::Element(value) => (0, value.common.id.clone()),
        Record::Containment(value) => (1, value.common.id.clone()),
        Record::Dependency(value) => (2, value.common.id.clone()),
        _ => (3, String::new()),
    }
}

fn add_manifest_invalidations(
    invalidations: &mut Vec<OverlayInvalidation>,
    observations: &[CurrentElement],
    changed_paths: &BTreeSet<String>,
) {
    let manifests = changed_paths
        .iter()
        .filter(|path| {
            Path::new(path)
                .file_name()
                .is_some_and(|name| name == "Cargo.toml")
        })
        .map(|path| {
            Path::new(path).parent().map_or_else(
                || ".".into(),
                |parent| {
                    let value = parent.to_string_lossy().replace('\\', "/");
                    if value.is_empty() { ".".into() } else { value }
                },
            )
        })
        .collect::<BTreeSet<_>>();
    for observation in observations {
        let Some(package_path) = observation
            .locator
            .package_path
            .strip_suffix('/')
            .filter(|path| !path.is_empty())
            .or_else(|| {
                (!observation.locator.package_path.is_empty())
                    .then_some(observation.locator.package_path.as_str())
            })
        else {
            continue;
        };
        let owns = manifests.iter().any(|manifest| {
            manifest == "."
                || manifest == package_path
                || package_path.starts_with(&format!("{manifest}/"))
        });
        if owns {
            invalidations.push(OverlayInvalidation {
                kind: InvalidationKind::PackageManifestChanged,
                element_id: observation.id.clone(),
                locator: Some(observation.locator.clone()),
                message: "package manifest changed; package ownership and descendants require explicit scaffold refresh".into(),
            });
            invalidations.push(OverlayInvalidation {
                kind: InvalidationKind::OwnershipBoundaryChanged,
                element_id: observation.id.clone(),
                locator: Some(observation.locator.clone()),
                message: "ownership boundary is invalidated conservatively by manifest change"
                    .into(),
            });
        }
    }
}

fn registry_kind(kind: ElementKind) -> registry::Kind {
    match kind {
        ElementKind::Codebase => registry::Kind::Codebase,
        ElementKind::Directory => registry::Kind::Directory,
        ElementKind::Package => registry::Kind::Package,
        ElementKind::File => registry::Kind::File,
        ElementKind::CrateTarget => registry::Kind::CrateTarget,
        ElementKind::Module => registry::Kind::Module,
        ElementKind::Type => registry::Kind::Type,
        ElementKind::Interface => registry::Kind::Interface,
        ElementKind::Class => registry::Kind::Class,
        ElementKind::Function => registry::Kind::Function,
        ElementKind::Const => registry::Kind::Const,
        ElementKind::Var => registry::Kind::Var,
        ElementKind::Method => registry::Kind::Method,
        ElementKind::Field => registry::Kind::Field,
    }
}

fn registry_locator(locator: &SemanticLocator, kind: registry::Kind) -> registry::Locator {
    registry::Locator {
        kind: Some(kind),
        language: locator.language.clone(),
        package_path: locator.package_path.clone(),
        repo_relative_path: locator.repo_relative_path.clone(),
        qualified_name: locator.qualified_name.clone(),
        receiver_type: locator.receiver_type.clone(),
        target_kind: locator.target_kind.clone(),
        target_name: locator.target_name.clone(),
        module_path: locator.module_path.clone(),
    }
}

fn element_key(element: &Element) -> (ElementKind, String) {
    (element.kind, locator_key(element.semantic_locator.as_ref()))
}

fn locator_key(locator: Option<&SemanticLocator>) -> String {
    let Some(locator) = locator else {
        return String::new();
    };
    format!(
        "{}\0{}\0{}\0{}\0{}\0{}\0{}\0{}\0{}",
        locator.kind,
        locator.language,
        locator.package_path,
        locator.repo_relative_path,
        locator.qualified_name,
        locator.receiver_type,
        locator.target_kind,
        locator.target_name,
        locator.module_path,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use elements_core::registry::{Kind, Locator, Registry};
    use elements_schema::{CommonFields, Containment, ContainmentType, RecordType};

    fn locator(kind: &str, path: &str) -> SemanticLocator {
        SemanticLocator {
            kind: kind.into(),
            language: matches!(kind, "file" | "package")
                .then_some("rust".into())
                .unwrap_or_default(),
            package_path: matches!(kind, "package" | "file")
                .then_some("crate".into())
                .unwrap_or_default(),
            repo_relative_path: if kind == "file" {
                path.into()
            } else {
                String::new()
            },
            ..SemanticLocator::default()
        }
    }

    fn element(id: &str, kind: &str, path: &str) -> Record {
        let kind = match kind {
            "codebase" => ElementKind::Codebase,
            "package" => ElementKind::Package,
            "file" => ElementKind::File,
            other => panic!("unsupported test kind {other}"),
        };
        Record::Element(Box::new(Element {
            common: CommonFields {
                record_type: RecordType::Element,
                id: id.into(),
                provenance: None,
                confidence: None,
                source: None,
            },
            kind,
            name: path.into(),
            language: if kind == ElementKind::File {
                "rust".into()
            } else {
                String::new()
            },
            origin: None,
            stability: None,
            structural_level: None,
            tags: vec![],
            semantic_locator: Some(locator(kind_name(kind), path)),
            summary: String::new(),
            loc: 1,
            public_symbol_count: 0,
            child_count: 0,
            dependency_count: 0,
            parse_confidence: None,
            warnings: vec![],
            top_level_symbols: vec![],
            exports: vec![],
            classes: vec![],
            functions: vec![],
            extensions: BTreeMap::new(),
        }))
    }

    fn kind_name(kind: ElementKind) -> &'static str {
        match kind {
            ElementKind::Codebase => "codebase",
            ElementKind::Package => "package",
            ElementKind::File => "file",
            _ => unreachable!(),
        }
    }

    fn output(records: Vec<Record>) -> ScaffoldOutput {
        ScaffoldOutput {
            records,
            source_snapshot: serde_json::from_str(
                r#"{"schema_version":"elements.source-snapshot/1.0","content_witness":"sha256:0000000000000000000000000000000000000000000000000000000000000000","languages":[],"input_count":0}"#,
            )
            .unwrap(),
            semantic_records: vec![],
            lens_definitions: vec![],
            warnings: vec![],
            source_inputs: vec![],
            registry: crate::scaffold::RegistryResolutionSummary::default(),
        }
    }

    fn file_locator(path: &str) -> Locator {
        Locator {
            kind: Some(Kind::File),
            language: "rust".into(),
            package_path: "crate".into(),
            repo_relative_path: path.into(),
            ..Locator::default()
        }
    }

    #[allow(clippy::too_many_lines)]
    #[test]
    fn current_overlay_is_identity_honest_deterministic_and_read_only() {
        let mut registry = Registry::new();
        let codebase_id = registry
            .resolve(Kind::Codebase, Locator::default(), "")
            .unwrap()
            .0
            .id
            .clone();
        let package_id = registry
            .resolve(
                Kind::Package,
                Locator {
                    kind: Some(Kind::Package),
                    language: "rust".into(),
                    package_path: "crate".into(),
                    ..Locator::default()
                },
                "",
            )
            .unwrap()
            .0
            .id
            .clone();
        let old_id = registry
            .resolve(Kind::File, file_locator("old.rs"), "sha:old")
            .unwrap()
            .0
            .id
            .clone();
        let alias_id = registry
            .resolve(Kind::File, file_locator("renamed.rs"), "sha:old")
            .unwrap()
            .0
            .id
            .clone();
        assert_eq!(alias_id, old_id);
        let tentative_id = registry
            .resolve(Kind::File, file_locator("known.rs"), "sha:tentative")
            .unwrap()
            .0
            .id
            .clone();
        let deleted_id = registry
            .resolve(Kind::File, file_locator("deleted.rs"), "sha:deleted")
            .unwrap()
            .0
            .id
            .clone();

        let canonical = ArchitectureModel::from_records([
            element(&codebase_id, "codebase", "repo"),
            element(&package_id, "package", "crate"),
            element(&old_id, "file", "old.rs"),
            element(&tentative_id, "file", "known.rs"),
            element(&deleted_id, "file", "deleted.rs"),
        ])
        .unwrap();
        let current = output(vec![
            element("temp-codebase", "codebase", "repo"),
            element("temp-package", "package", "crate"),
            element("temp-old", "file", "old.rs"),
            element("temp-tentative", "file", "new.rs"),
            element("temp-new", "file", "new-file.rs"),
            Record::Containment(Containment {
                common: CommonFields {
                    record_type: RecordType::Containment,
                    id: "throwaway".into(),
                    provenance: None,
                    confidence: None,
                    source: None,
                },
                parent: "temp-package".into(),
                child: "temp-new".into(),
                containment_type: Some(ContainmentType::File),
                is_primary: true,
                extensions: BTreeMap::new(),
            }),
        ]);
        let mut fingerprints = BTreeMap::new();
        fingerprints.insert("new.rs".into(), "sha:tentative".into());
        let changed = BTreeSet::from(["Cargo.toml".into()]);
        let mut before = Vec::new();
        registry.save(&mut before).unwrap();

        let first = build(&current, &registry, &canonical, &fingerprints, &changed).unwrap();
        let second = build(&current, &registry, &canonical, &fingerprints, &changed).unwrap();
        assert_eq!(first.to_json().unwrap(), second.to_json().unwrap());
        assert_eq!(first.completeness, OverlayCompleteness::Indeterminate);
        assert!(first.elements.iter().any(|element| {
            element.id.as_deref() == Some(old_id.as_str())
                && element.identity_state == registry::ReadOnlyIdentityState::RegisteredAlias
        }));
        assert!(first.elements.iter().any(|element| {
            element.id.is_none()
                && element.identity_state == registry::ReadOnlyIdentityState::TentativeFingerprint
        }));
        assert!(first.elements.iter().any(|element| {
            element.id.is_none()
                && element.identity_state == registry::ReadOnlyIdentityState::Unregistered
        }));
        assert!(
            first
                .invalidations
                .iter()
                .any(|item| item.kind == InvalidationKind::DeletedElement
                    && item.element_id.as_deref() == Some(deleted_id.as_str()))
        );
        assert!(
            first
                .invalidations
                .iter()
                .any(|item| item.kind == InvalidationKind::PackageManifestChanged)
        );
        assert!(first.model.element(&old_id).is_some());
        assert!(first.model.element(&tentative_id).is_none());

        let mut after = Vec::new();
        registry.save(&mut after).unwrap();
        assert_eq!(before, after);
        assert!(!Registry::load(&after[..]).unwrap().is_dirty());
    }
}
