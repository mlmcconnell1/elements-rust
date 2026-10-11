//! Safe bootstrap of canonical Elements project storage and local policy.

use std::{
    fs::{self, OpenOptions},
    io::Write,
    path::Path,
    sync::atomic::{AtomicU64, Ordering},
    time::{SystemTime, UNIX_EPOCH},
};

use elements_schema::{ProjectId, ProjectMetadata};
use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::{ErrorKind, MachineError};

/// Stable machine response contract for project bootstrap.
pub const INIT_SCHEMA_VERSION: &str = "elements.init/1.0";

const ELEMENTS_DIRECTORY: &str = ".elements";
const PROJECT_METADATA_FILE: &str = "elements.project.json";
const V6_RECORDS_FILE: &str = "elements.v6.jsonl";
const CHANGE_LEDGER_FILE: &str = "elements.changes.jsonl";
const CANONICAL_ARTIFACT_COUNT: usize = 3;
const LOCAL_GITIGNORE_ARTIFACT_INDEX: usize = CANONICAL_ARTIFACT_COUNT;
const LOCAL_GITIGNORE_FILE: &str = ".gitignore";
const LOCAL_GITIGNORE: &[u8] = b"# Elements local runtime data. Keep authored architecture and history trackable.\n/elements.structural.sqlite3\n/elements.structural.sqlite3-journal\n/elements.structural.sqlite3-wal\n/elements.structural.sqlite3-shm\n/snapshots/\n/*.lock\n";

static GENERATED_ID_SEQUENCE: AtomicU64 = AtomicU64::new(0);

/// Whether bootstrap created the canonical project or found an existing one.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum InitStatus {
    Initialized,
    AlreadyInitialized,
}

/// One artifact established by bootstrap.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct InitializedArtifact {
    pub artifact_id: &'static str,
    pub path: &'static str,
    pub content_witness: String,
}

/// Stable machine-readable bootstrap result.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct InitResponse {
    pub schema_version: &'static str,
    pub status: InitStatus,
    pub project_id: ProjectId,
    pub generated_project_id: bool,
    pub artifacts: Vec<InitializedArtifact>,
}

/// Mints an opaque project identity only for an explicit generate-ID request.
///
/// The identity is intentionally independent of repository paths and Git state.
///
/// # Errors
///
/// Returns an internal error only if the generated opaque identity is invalid.
pub fn generate_project_id() -> Result<ProjectId, MachineError> {
    let timestamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|error| {
            internal(format!(
                "read system clock for generated project ID: {error}"
            ))
        })?
        .as_nanos();
    let sequence = GENERATED_ID_SEQUENCE.fetch_add(1, Ordering::Relaxed);
    let process_id = std::process::id();
    let mut digest = Sha256::new();
    digest.update(b"elements.project-id/1\0");
    digest.update(timestamp.to_le_bytes());
    digest.update(process_id.to_le_bytes());
    digest.update(sequence.to_le_bytes());
    let value = format!("project:{}", hex_digest(digest.finalize()));
    ProjectId::new(value)
        .map_err(|error| internal(format!("construct generated project ID: {error}")))
}

/// Creates the minimum canonical project authority and history artifacts, plus
/// a local Git policy for rebuildable runtime data.
///
/// The repository root must already exist. Bootstrap never runs any other
/// Elements workflow and never derives identity from the repository.
///
/// # Errors
///
/// Returns a typed conflict without changing canonical state when the target
/// is partial, symlinked, malformed, or differs from the requested identity.
pub fn initialize(
    repository_root: &Path,
    project_id: ProjectId,
    generated_project_id: bool,
) -> Result<InitResponse, MachineError> {
    initialize_with_identity(repository_root, Some(project_id), generated_project_id)
}

/// Initializes a project using an explicit identity, or its directory name.
/// Existing canonical metadata remains authoritative when no identity is
/// supplied, so plain retries keep working after a project directory moves.
///
/// # Errors
///
/// Returns a typed conflict without changing canonical state when the target
/// is partial, symlinked, malformed, or differs from an explicitly requested
/// identity. A new project with no usable directory basename is rejected.
pub fn initialize_with_identity(
    repository_root: &Path,
    requested_project_id: Option<ProjectId>,
    generated_project_id: bool,
) -> Result<InitResponse, MachineError> {
    validate_repository_root(repository_root)?;
    let canonical = repository_root.join(ELEMENTS_DIRECTORY);
    let canonical_exists = match fs::symlink_metadata(&canonical) {
        Ok(metadata) => {
            if metadata.file_type().is_symlink() || !metadata.is_dir() {
                return Err(conflict(
                    &canonical,
                    "canonical .elements target must be a real directory",
                ));
            }
            true
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => false,
        Err(error) => {
            return Err(io_error(
                "inspect canonical Elements directory",
                &canonical,
                &error,
            ));
        }
    };
    let project_id = match (requested_project_id, canonical_exists) {
        (Some(project_id), _) => project_id,
        (None, true) => persisted_project_id(&canonical)?,
        (None, false) => directory_project_id(repository_root)?,
    };
    initialize_with_observer(
        repository_root,
        project_id,
        generated_project_id,
        |_| Ok(()),
    )
}

fn persisted_project_id(canonical: &Path) -> Result<ProjectId, MachineError> {
    let path = canonical.join(PROJECT_METADATA_FILE);
    let metadata = fs::symlink_metadata(&path).map_err(|error| {
        if error.kind() == std::io::ErrorKind::NotFound {
            conflict(&path, "canonical project metadata is missing")
        } else {
            io_error("inspect canonical project metadata", &path, &error)
        }
    })?;
    validate_regular_file(&path, &metadata)?;
    let bytes = fs::read(&path)
        .map_err(|error| io_error("read canonical project metadata", &path, &error))?;
    let metadata: ProjectMetadata = serde_json::from_slice(&bytes).map_err(|error| {
        conflict(
            &path,
            &format!("canonical project metadata is malformed: {error}"),
        )
    })?;
    Ok(metadata.project_id().clone())
}

fn directory_project_id(repository_root: &Path) -> Result<ProjectId, MachineError> {
    let resolved = fs::canonicalize(repository_root)
        .map_err(|error| io_error("resolve repository root", repository_root, &error))?;
    let value = resolved
        .file_name()
        .and_then(std::ffi::OsStr::to_str)
        .ok_or_else(|| {
            MachineError::new(
                ErrorKind::InvalidInput,
                "repository directory has no usable Unicode basename; supply --project-id",
                false,
            )
        })?;
    ProjectId::new(value.to_owned()).map_err(|error| {
        MachineError::new(
            ErrorKind::InvalidInput,
            format!("repository directory name is not a valid project identity ({error}); supply --project-id"),
            false,
        )
    })
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum WriteBoundary {
    StagingDirectoryCreated,
    ProjectMetadataWritten,
    V6RecordsWritten,
    ChangeLedgerWritten,
    LocalGitignoreWritten,
    StagingDirectorySynced,
    CanonicalDirectoryPublished,
    RepositoryDirectorySynced,
}

fn initialize_with_observer(
    repository_root: &Path,
    project_id: ProjectId,
    generated_project_id: bool,
    mut observe: impl FnMut(WriteBoundary) -> Result<(), MachineError>,
) -> Result<InitResponse, MachineError> {
    validate_repository_root(repository_root)?;
    let expected = expected_artifacts(&project_id)?;
    let canonical = repository_root.join(ELEMENTS_DIRECTORY);

    match fs::symlink_metadata(&canonical) {
        Ok(metadata) => {
            if metadata.file_type().is_symlink() || !metadata.is_dir() {
                return Err(conflict(
                    &canonical,
                    "canonical .elements target must be a real directory",
                ));
            }
            return existing_project_response(
                &canonical,
                project_id,
                generated_project_id,
                expected,
            );
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => {
            return Err(io_error(
                "inspect canonical Elements directory",
                &canonical,
                &error,
            ));
        }
    }

    let staging = repository_root.join(staging_directory_name(&project_id));
    match fs::symlink_metadata(&staging) {
        Ok(metadata) => {
            if metadata.file_type().is_symlink() || !metadata.is_dir() {
                return Err(conflict(
                    &staging,
                    "bootstrap staging target must be a real directory",
                ));
            }
            validate_staging_entries(&staging, &expected)?;
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            fs::create_dir(&staging).map_err(|error| {
                io_error("create bootstrap staging directory", &staging, &error)
            })?;
            observe(WriteBoundary::StagingDirectoryCreated)?;
        }
        Err(error) => {
            return Err(io_error(
                "inspect bootstrap staging directory",
                &staging,
                &error,
            ));
        }
    }

    ensure_artifact(
        &staging,
        &expected[0],
        WriteBoundary::ProjectMetadataWritten,
        &mut observe,
    )?;
    ensure_artifact(
        &staging,
        &expected[1],
        WriteBoundary::V6RecordsWritten,
        &mut observe,
    )?;
    ensure_artifact(
        &staging,
        &expected[2],
        WriteBoundary::ChangeLedgerWritten,
        &mut observe,
    )?;
    ensure_artifact(
        &staging,
        &expected[LOCAL_GITIGNORE_ARTIFACT_INDEX],
        WriteBoundary::LocalGitignoreWritten,
        &mut observe,
    )?;
    validate_complete_directory(&staging, &expected)?;

    crate::sync_directory(&staging)
        .map_err(|error| io_error("sync bootstrap staging directory", &staging, &error))?;
    observe(WriteBoundary::StagingDirectorySynced)?;

    fs::rename(&staging, &canonical)
        .map_err(|error| io_error("publish canonical Elements directory", &canonical, &error))?;
    observe(WriteBoundary::CanonicalDirectoryPublished)?;

    crate::sync_directory(repository_root)
        .map_err(|error| io_error("sync repository directory", repository_root, &error))?;
    observe(WriteBoundary::RepositoryDirectorySynced)?;

    validate_complete_directory(&canonical, &expected)?;
    Ok(response(
        InitStatus::Initialized,
        project_id,
        generated_project_id,
        &expected,
    ))
}

fn existing_project_response(
    canonical: &Path,
    project_id: ProjectId,
    generated_project_id: bool,
    mut expected: Vec<ExpectedArtifact>,
) -> Result<InitResponse, MachineError> {
    validate_complete_directory(canonical, &expected[..CANONICAL_ARTIFACT_COUNT])?;
    ensure_local_gitignore(canonical)?;
    let ignore_path = canonical.join(LOCAL_GITIGNORE_FILE);
    expected[LOCAL_GITIGNORE_ARTIFACT_INDEX].bytes = fs::read(&ignore_path)
        .map_err(|error| io_error("read local Elements ignore policy", &ignore_path, &error))?;
    Ok(response(
        InitStatus::AlreadyInitialized,
        project_id,
        generated_project_id,
        &expected,
    ))
}

struct ExpectedArtifact {
    artifact_id: &'static str,
    relative_path: &'static str,
    file_name: &'static str,
    bytes: Vec<u8>,
}

fn expected_artifacts(project_id: &ProjectId) -> Result<Vec<ExpectedArtifact>, MachineError> {
    let metadata = ProjectMetadata::new(project_id.clone());
    let mut metadata_bytes = serde_json::to_vec(&metadata)
        .map_err(|error| internal(format!("serialize project metadata: {error}")))?;
    metadata_bytes.push(b'\n');
    Ok(vec![
        ExpectedArtifact {
            artifact_id: "project_metadata",
            relative_path: ".elements/elements.project.json",
            file_name: PROJECT_METADATA_FILE,
            bytes: metadata_bytes,
        },
        ExpectedArtifact {
            artifact_id: "native_architecture",
            relative_path: ".elements/elements.v6.jsonl",
            file_name: V6_RECORDS_FILE,
            bytes: Vec::new(),
        },
        ExpectedArtifact {
            artifact_id: "element_changes",
            relative_path: ".elements/elements.changes.jsonl",
            file_name: CHANGE_LEDGER_FILE,
            bytes: Vec::new(),
        },
        ExpectedArtifact {
            artifact_id: "local_gitignore",
            relative_path: ".elements/.gitignore",
            file_name: LOCAL_GITIGNORE_FILE,
            bytes: LOCAL_GITIGNORE.to_vec(),
        },
    ])
}

fn ensure_local_gitignore(directory: &Path) -> Result<(), MachineError> {
    let path = directory.join(LOCAL_GITIGNORE_FILE);
    match fs::symlink_metadata(&path) {
        Ok(metadata) => {
            validate_regular_file(&path, &metadata)?;
            Ok(())
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let mut file = match OpenOptions::new().write(true).create_new(true).open(&path) {
                Ok(file) => file,
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                    let metadata = fs::symlink_metadata(&path).map_err(|error| {
                        io_error("inspect local Elements ignore policy", &path, &error)
                    })?;
                    validate_regular_file(&path, &metadata)?;
                    return Ok(());
                }
                Err(error) => {
                    return Err(io_error(
                        "create local Elements ignore policy",
                        &path,
                        &error,
                    ));
                }
            };
            file.write_all(LOCAL_GITIGNORE)
                .map_err(|error| io_error("write local Elements ignore policy", &path, &error))?;
            file.sync_all()
                .map_err(|error| io_error("sync local Elements ignore policy", &path, &error))?;
            crate::sync_directory(directory)
                .map_err(|error| io_error("sync local Elements directory", directory, &error))?;
            Ok(())
        }
        Err(error) => Err(io_error(
            "inspect local Elements ignore policy",
            &path,
            &error,
        )),
    }
}

fn ensure_artifact(
    directory: &Path,
    expected: &ExpectedArtifact,
    boundary: WriteBoundary,
    observe: &mut impl FnMut(WriteBoundary) -> Result<(), MachineError>,
) -> Result<(), MachineError> {
    let path = directory.join(expected.file_name);
    match fs::symlink_metadata(&path) {
        Ok(metadata) => {
            validate_regular_file(&path, &metadata)?;
            complete_staged_artifact(&path, &expected.bytes, boundary, observe)
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&path)
                .map_err(|error| io_error("create bootstrap artifact", &path, &error))?;
            file.write_all(&expected.bytes)
                .and_then(|()| file.sync_all())
                .map_err(|error| io_error("write bootstrap artifact", &path, &error))?;
            observe(boundary)
        }
        Err(error) => Err(io_error("inspect bootstrap artifact", &path, &error)),
    }
}

fn validate_repository_root(repository_root: &Path) -> Result<(), MachineError> {
    let metadata = fs::symlink_metadata(repository_root)
        .map_err(|error| io_error("inspect repository root", repository_root, &error))?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Err(MachineError::new(
            ErrorKind::InvalidInput,
            "repository root must be an existing real directory",
            false,
        )
        .with_detail("path", repository_root.display().to_string()));
    }
    Ok(())
}

fn validate_staging_entries(
    directory: &Path,
    expected: &[ExpectedArtifact],
) -> Result<(), MachineError> {
    let allowed = expected
        .iter()
        .map(|artifact| artifact.file_name)
        .collect::<std::collections::BTreeSet<_>>();
    for entry in fs::read_dir(directory)
        .map_err(|error| io_error("read bootstrap staging directory", directory, &error))?
    {
        let entry =
            entry.map_err(|error| io_error("read bootstrap staging entry", directory, &error))?;
        let name = entry.file_name();
        if !allowed.contains(name.to_string_lossy().as_ref()) {
            return Err(conflict(
                &entry.path(),
                "bootstrap staging directory contains an unexpected entry",
            ));
        }
    }
    for artifact in expected {
        let path = directory.join(artifact.file_name);
        match fs::symlink_metadata(&path) {
            Ok(metadata) => {
                validate_regular_file(&path, &metadata)?;
                validate_prefix_bytes(&path, &artifact.bytes)?;
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(io_error("inspect staged bootstrap artifact", &path, &error)),
        }
    }
    Ok(())
}

fn complete_staged_artifact(
    path: &Path,
    expected: &[u8],
    boundary: WriteBoundary,
    observe: &mut impl FnMut(WriteBoundary) -> Result<(), MachineError>,
) -> Result<(), MachineError> {
    let actual =
        fs::read(path).map_err(|error| io_error("read staged bootstrap artifact", path, &error))?;
    if !expected.starts_with(&actual) {
        return Err(conflict(
            path,
            "staged bootstrap artifact differs from the canonical requested content",
        ));
    }
    if actual.len() == expected.len() {
        return Ok(());
    }
    let mut file = OpenOptions::new()
        .append(true)
        .open(path)
        .map_err(|error| io_error("resume bootstrap artifact", path, &error))?;
    file.write_all(&expected[actual.len()..])
        .and_then(|()| file.sync_all())
        .map_err(|error| io_error("resume bootstrap artifact", path, &error))?;
    observe(boundary)
}

fn validate_prefix_bytes(path: &Path, expected: &[u8]) -> Result<(), MachineError> {
    let actual =
        fs::read(path).map_err(|error| io_error("read staged bootstrap artifact", path, &error))?;
    if !expected.starts_with(&actual) {
        return Err(conflict(
            path,
            "staged bootstrap artifact differs from the canonical requested content",
        ));
    }
    Ok(())
}

fn validate_complete_directory(
    directory: &Path,
    expected: &[ExpectedArtifact],
) -> Result<(), MachineError> {
    for artifact in expected {
        let path = directory.join(artifact.file_name);
        let metadata = fs::symlink_metadata(&path).map_err(|error| {
            if error.kind() == std::io::ErrorKind::NotFound {
                conflict(&path, "canonical bootstrap artifact set is partial")
            } else {
                io_error("inspect canonical bootstrap artifact", &path, &error)
            }
        })?;
        validate_regular_file(&path, &metadata)?;
        validate_exact_bytes(&path, &artifact.bytes)?;
    }
    Ok(())
}

fn validate_regular_file(path: &Path, metadata: &fs::Metadata) -> Result<(), MachineError> {
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err(conflict(path, "bootstrap artifact must be a regular file"));
    }
    Ok(())
}

fn validate_exact_bytes(path: &Path, expected: &[u8]) -> Result<(), MachineError> {
    let actual =
        fs::read(path).map_err(|error| io_error("read bootstrap artifact", path, &error))?;
    if actual != expected {
        return Err(conflict(
            path,
            "bootstrap artifact differs from the canonical requested content",
        ));
    }
    Ok(())
}

fn response(
    status: InitStatus,
    project_id: ProjectId,
    generated_project_id: bool,
    expected: &[ExpectedArtifact],
) -> InitResponse {
    InitResponse {
        schema_version: INIT_SCHEMA_VERSION,
        status,
        project_id,
        generated_project_id,
        artifacts: expected
            .iter()
            .map(|artifact| InitializedArtifact {
                artifact_id: artifact.artifact_id,
                path: artifact.relative_path,
                content_witness: witness(&artifact.bytes),
            })
            .collect(),
    }
}

fn staging_directory_name(project_id: &ProjectId) -> String {
    let mut digest = Sha256::new();
    digest.update(b"elements.bootstrap-stage/1\0");
    digest.update(project_id.as_str().as_bytes());
    let value = hex_digest(digest.finalize());
    format!(".elements.bootstrap-{}", &value[..24])
}

fn witness(bytes: &[u8]) -> String {
    let mut digest = Sha256::new();
    digest.update(b"elements.bootstrap-artifact/1\0");
    digest.update(bytes);
    format!("sha256:{}", hex_digest(digest.finalize()))
}

fn hex_digest(bytes: impl AsRef<[u8]>) -> String {
    let mut output = String::with_capacity(bytes.as_ref().len() * 2);
    for byte in bytes.as_ref() {
        use std::fmt::Write as _;
        write!(output, "{byte:02x}").expect("writing to String cannot fail");
    }
    output
}

fn conflict(path: &Path, message: &str) -> MachineError {
    MachineError::new(ErrorKind::Conflict, message, false)
        .with_detail("path", path.display().to_string())
}

fn io_error(operation: &str, path: &Path, error: &std::io::Error) -> MachineError {
    MachineError::new(
        if error.kind() == std::io::ErrorKind::NotFound {
            ErrorKind::NotFound
        } else {
            ErrorKind::Internal
        },
        format!("{operation} {}: {error}", path.display()),
        true,
    )
    .with_detail("path", path.display().to_string())
}

fn internal(message: impl Into<String>) -> MachineError {
    MachineError::new(ErrorKind::Internal, message, false)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn project_id(value: &str) -> ProjectId {
        ProjectId::new(value).unwrap()
    }

    #[test]
    fn initializes_exact_minimum_and_retries_idempotently() {
        let root = tempfile::tempdir().unwrap();
        let first = initialize(root.path(), project_id("project:test"), false).unwrap();
        assert_eq!(first.status, InitStatus::Initialized);
        assert_eq!(first.artifacts.len(), 4);
        assert_eq!(
            fs::read_to_string(root.path().join(".elements/elements.project.json")).unwrap(),
            "{\"schema_version\":\"elements.project/1.0\",\"provider\":\"elements\",\"project_id\":\"project:test\"}\n"
        );
        assert_eq!(
            fs::read(root.path().join(".elements/elements.v6.jsonl")).unwrap(),
            b""
        );
        assert_eq!(
            fs::read(root.path().join(".elements/elements.changes.jsonl")).unwrap(),
            b""
        );
        assert_eq!(
            fs::read(root.path().join(".elements/.gitignore")).unwrap(),
            LOCAL_GITIGNORE
        );

        let second = initialize(root.path(), project_id("project:test"), false).unwrap();
        assert_eq!(second.status, InitStatus::AlreadyInitialized);
        assert_eq!(second.project_id.as_str(), "project:test");
    }

    #[test]
    fn refuses_partial_different_and_symlinked_canonical_targets_without_writes() {
        let partial = tempfile::tempdir().unwrap();
        fs::create_dir(partial.path().join(".elements")).unwrap();
        fs::write(
            partial.path().join(".elements/elements.project.json"),
            "{\"schema_version\":\"elements.project/1.0\",\"provider\":\"elements\",\"project_id\":\"project:test\"}\n",
        )
        .unwrap();
        let before = fs::read_dir(partial.path().join(".elements"))
            .unwrap()
            .count();
        assert!(initialize(partial.path(), project_id("project:test"), false).is_err());
        assert_eq!(
            fs::read_dir(partial.path().join(".elements"))
                .unwrap()
                .count(),
            before
        );

        let different = tempfile::tempdir().unwrap();
        initialize(different.path(), project_id("project:first"), false).unwrap();
        assert!(initialize(different.path(), project_id("project:second"), false).is_err());
        let metadata =
            fs::read_to_string(different.path().join(".elements/elements.project.json")).unwrap();
        assert!(metadata.contains("project:first"));
        assert!(!metadata.contains("project:second"));

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;

            let linked = tempfile::tempdir().unwrap();
            let outside = tempfile::tempdir().unwrap();
            symlink(outside.path(), linked.path().join(".elements")).unwrap();
            assert!(initialize(linked.path(), project_id("project:test"), false).is_err());
            assert_eq!(fs::read_dir(outside.path()).unwrap().count(), 0);
        }
    }

    #[test]
    fn every_write_boundary_is_recoverable_without_partial_canonical_state() {
        let boundaries = [
            WriteBoundary::StagingDirectoryCreated,
            WriteBoundary::ProjectMetadataWritten,
            WriteBoundary::V6RecordsWritten,
            WriteBoundary::ChangeLedgerWritten,
            WriteBoundary::LocalGitignoreWritten,
            WriteBoundary::StagingDirectorySynced,
            WriteBoundary::CanonicalDirectoryPublished,
            WriteBoundary::RepositoryDirectorySynced,
        ];
        for failed_boundary in boundaries {
            let root = tempfile::tempdir().unwrap();
            let failure = initialize_with_observer(
                root.path(),
                project_id("project:test"),
                false,
                |boundary| {
                    if boundary == failed_boundary {
                        Err(internal("injected bootstrap failure"))
                    } else {
                        Ok(())
                    }
                },
            );
            assert!(failure.is_err(), "{failed_boundary:?}");
            if root.path().join(".elements").exists() {
                validate_complete_directory(
                    &root.path().join(".elements"),
                    &expected_artifacts(&project_id("project:test")).unwrap(),
                )
                .unwrap();
            }
            let retry = initialize(root.path(), project_id("project:test"), false).unwrap();
            assert!(matches!(
                retry.status,
                InitStatus::Initialized | InitStatus::AlreadyInitialized
            ));
            validate_complete_directory(
                &root.path().join(".elements"),
                &expected_artifacts(&project_id("project:test")).unwrap(),
            )
            .unwrap();
        }
    }

    #[test]
    fn retry_resumes_an_interrupted_prefix_write_without_overwriting_it() {
        let root = tempfile::tempdir().unwrap();
        let project_id = project_id("project:test");
        let expected = expected_artifacts(&project_id).unwrap();
        let staging = root.path().join(staging_directory_name(&project_id));
        fs::create_dir(&staging).unwrap();
        let metadata_prefix = &expected[0].bytes[..expected[0].bytes.len() / 2];
        fs::write(staging.join(PROJECT_METADATA_FILE), metadata_prefix).unwrap();
        let ignore_prefix = &expected[LOCAL_GITIGNORE_ARTIFACT_INDEX].bytes
            [..expected[LOCAL_GITIGNORE_ARTIFACT_INDEX].bytes.len() / 2];
        fs::write(staging.join(LOCAL_GITIGNORE_FILE), ignore_prefix).unwrap();

        initialize(root.path(), project_id, false).unwrap();
        assert_eq!(
            fs::read(root.path().join(".elements/elements.project.json")).unwrap(),
            expected[0].bytes
        );
        assert_eq!(
            fs::read(root.path().join(".elements/.gitignore")).unwrap(),
            expected[LOCAL_GITIGNORE_ARTIFACT_INDEX].bytes
        );
    }

    #[test]
    fn existing_initialization_receives_missing_ignore_and_preserves_custom_policy() {
        let missing = tempfile::tempdir().unwrap();
        create_canonical_project(missing.path());
        fs::write(missing.path().join(".gitignore"), "root policy\n").unwrap();
        let response = initialize(missing.path(), project_id("project:test"), false).unwrap();
        assert_eq!(response.status, InitStatus::AlreadyInitialized);
        assert_eq!(
            fs::read(missing.path().join(".elements/.gitignore")).unwrap(),
            LOCAL_GITIGNORE
        );
        assert_eq!(
            fs::read(missing.path().join(".gitignore")).unwrap(),
            b"root policy\n"
        );

        let customized = tempfile::tempdir().unwrap();
        create_canonical_project(customized.path());
        let contents = b"# project-specific ignore policy\n/custom-cache/\n";
        fs::write(customized.path().join(".elements/.gitignore"), contents).unwrap();
        initialize(customized.path(), project_id("project:test"), false).unwrap();
        assert_eq!(
            fs::read(customized.path().join(".elements/.gitignore")).unwrap(),
            contents
        );

        for contents in [
            b"".as_slice(),
            &LOCAL_GITIGNORE[..LOCAL_GITIGNORE.len() / 2],
        ] {
            let customized = tempfile::tempdir().unwrap();
            create_canonical_project(customized.path());
            let ignore_path = customized.path().join(".elements/.gitignore");
            fs::write(&ignore_path, contents).unwrap();
            let response =
                initialize(customized.path(), project_id("project:test"), false).unwrap();
            assert_eq!(fs::read(&ignore_path).unwrap(), contents);
            let artifact = response
                .artifacts
                .iter()
                .find(|artifact| artifact.artifact_id == "local_gitignore")
                .unwrap();
            assert_eq!(artifact.content_witness, witness(contents));
        }
    }

    #[test]
    fn existing_ignore_symlink_conflicts_without_modifying_target() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;

            let root = tempfile::tempdir().unwrap();
            let outside = tempfile::tempdir().unwrap();
            create_canonical_project(root.path());
            let target = outside.path().join("user-file");
            fs::write(&target, b"preserve\n").unwrap();
            symlink(&target, root.path().join(".elements/.gitignore")).unwrap();
            assert!(initialize(root.path(), project_id("project:test"), false).is_err());
            assert_eq!(fs::read(target).unwrap(), b"preserve\n");
        }
    }

    #[test]
    fn generated_ids_are_explicitly_identified_and_distinct() {
        let first = generate_project_id().unwrap();
        let second = generate_project_id().unwrap();
        assert!(first.as_str().starts_with("project:"));
        assert_ne!(first, second);
    }

    #[cfg(unix)]
    #[test]
    fn directory_identity_rejects_a_root_without_a_basename() {
        let error = directory_project_id(Path::new("/")).unwrap_err();
        assert_eq!(error.kind, ErrorKind::InvalidInput);
        assert!(error.message.contains("--project-id"));
    }

    #[test]
    fn initialized_artifacts_match_the_canonical_storage_manifest() {
        let root = tempfile::tempdir().unwrap();
        let response = initialize(root.path(), project_id("project:test"), false).unwrap();
        let manifest = crate::storage_roles::storage_manifest();
        for initialized in response
            .artifacts
            .iter()
            .filter(|item| item.artifact_id != "local_gitignore")
        {
            let descriptor = manifest
                .artifacts
                .iter()
                .find(|artifact| artifact.artifact_id == initialized.artifact_id)
                .unwrap();
            assert!(descriptor.canonical);
            assert!(!descriptor.compatibility_only);
            assert_eq!(descriptor.path, initialized.path);
        }
        let policy = manifest
            .local_policies
            .iter()
            .find(|item| item.artifact_id == "local_gitignore")
            .unwrap();
        let initialized = response
            .artifacts
            .iter()
            .find(|item| item.artifact_id == "local_gitignore")
            .unwrap();
        assert_eq!(policy.path, initialized.path);
    }

    fn create_canonical_project(root: &Path) {
        fs::create_dir(root.join(ELEMENTS_DIRECTORY)).unwrap();
        fs::write(
            root.join(ELEMENTS_DIRECTORY).join(PROJECT_METADATA_FILE),
            b"{\"schema_version\":\"elements.project/1.0\",\"provider\":\"elements\",\"project_id\":\"project:test\"}\n",
        )
        .unwrap();
        fs::write(root.join(ELEMENTS_DIRECTORY).join(V6_RECORDS_FILE), b"").unwrap();
        fs::write(root.join(ELEMENTS_DIRECTORY).join(CHANGE_LEDGER_FILE), b"").unwrap();
    }

    #[test]
    fn directory_sync_accepts_existing_directories_and_reports_missing_paths() {
        let root = tempfile::tempdir().unwrap();
        crate::sync_directory(root.path()).unwrap();
        assert!(crate::sync_directory(&root.path().join("missing")).is_err());
        let file = root.path().join("file");
        fs::write(&file, b"not a directory").unwrap();
        assert!(crate::sync_directory(&file).is_err());

        #[cfg(unix)]
        {
            let target = tempfile::tempdir().unwrap();
            let link = root.path().join("directory-link");
            std::os::unix::fs::symlink(target.path(), &link).unwrap();
            crate::sync_directory(&link).unwrap();
        }
    }
}
