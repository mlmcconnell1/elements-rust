//! Protected, explicit persistence for ephemeral reconciliation bundles.
//!
//! This module deliberately has no discovery API. A caller either creates a
//! new bundle and retains the returned exact path, or loads one exact path.
//! Bundle bytes are never merged with repository authority.

use std::{
    fs::{self, File},
    io::{self, Read, Write},
    path::{Path, PathBuf},
};

use elements_schema::{
    ContentWitness, EphemeralReconciliationBundle, ProjectId, RECONCILIATION_BUNDLE_MAX_BYTES,
    V6Identity, compute_reconciliation_bundle_content_witness,
};
use serde::Serialize;
use tempfile::Builder;

use crate::{ErrorKind, MachineError};

const TEMP_DIRECTORY_PREFIX: &str = "elements-rust-reconciliation-";
const TEMP_BUNDLE_PREFIX: &str = "bundle-";
const TEMP_BUNDLE_SUFFIX: &str = ".json";
const TEMP_NAME_RANDOM_BYTES: usize = 16;

/// Exact locator and identity returned only after a complete bundle is durable.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct StoredReconciliationBundle {
    pub path: PathBuf,
    pub content_witness: ContentWitness,
    pub run_id: V6Identity,
    pub project_id: ProjectId,
    pub retention: &'static str,
}

/// Creates one protected bundle in a new private directory under the platform
/// temporary directory.
///
/// The directory and filename are both unpredictable. Neither is retained
/// unless the complete bundle has been written and synchronized successfully.
///
/// # Errors
///
/// Returns a typed error for an invalid or oversized bundle, or when protected
/// temporary creation, writing, synchronization, or closing fails.
pub fn store_reconciliation_bundle(
    bundle: &EphemeralReconciliationBundle,
) -> Result<StoredReconciliationBundle, MachineError> {
    let temporary_root = absolute_platform_temp_root()?;
    store_reconciliation_bundle_in(bundle, &temporary_root)
}

/// Returns a path with the exact serialized shape of a default generated
/// bundle locator. The random components use placeholder characters but the
/// same configured lengths as creation.
///
/// # Errors
///
/// Returns a typed I/O error when a relative platform temporary directory
/// cannot be resolved against the current working directory.
pub fn default_reconciliation_bundle_path_shape() -> Result<PathBuf, MachineError> {
    Ok(absolute_platform_temp_root()?
        .join(format!(
            "{TEMP_DIRECTORY_PREFIX}{}",
            "x".repeat(TEMP_NAME_RANDOM_BYTES)
        ))
        .join(format!(
            "{TEMP_BUNDLE_PREFIX}{}{TEMP_BUNDLE_SUFFIX}",
            "x".repeat(TEMP_NAME_RANDOM_BYTES)
        )))
}

fn absolute_platform_temp_root() -> Result<PathBuf, MachineError> {
    let temporary_root = std::env::temp_dir();
    if temporary_root.is_absolute() {
        return Ok(temporary_root);
    }
    std::env::current_dir()
        .map(|working_directory| working_directory.join(&temporary_root))
        .map_err(|error| {
            bundle_io(
                "resolve platform temporary directory",
                Some(&temporary_root),
                &error,
            )
        })
}

fn store_reconciliation_bundle_in(
    bundle: &EphemeralReconciliationBundle,
    temporary_root: &Path,
) -> Result<StoredReconciliationBundle, MachineError> {
    let bytes = validated_bundle_bytes(bundle)?;
    let directory = Builder::new()
        .prefix(TEMP_DIRECTORY_PREFIX)
        .rand_bytes(TEMP_NAME_RANDOM_BYTES)
        .tempdir_in(temporary_root)
        .map_err(|error| {
            bundle_io(
                "create private reconciliation bundle directory",
                None,
                &error,
            )
        })?;
    protect_directory(directory.path())?;
    let mut temporary = Builder::new()
        .prefix(TEMP_BUNDLE_PREFIX)
        .suffix(TEMP_BUNDLE_SUFFIX)
        .rand_bytes(TEMP_NAME_RANDOM_BYTES)
        .tempfile_in(directory.path())
        .map_err(|error| {
            bundle_io(
                "create protected reconciliation bundle",
                Some(directory.path()),
                &error,
            )
        })?;
    protect_file(temporary.as_file())?;
    let temporary_path = temporary.path().to_path_buf();
    write_and_sync(temporary.as_file_mut(), &bytes, &temporary_path)?;
    sync_directory(directory.path())?;
    let (file, path) = temporary.keep().map_err(|error| {
        bundle_io(
            "retain protected reconciliation bundle",
            Some(error.file.path()),
            &error.error,
        )
    })?;
    drop(file);
    let kept_directory = directory.keep();
    debug_assert_eq!(path.parent(), Some(kept_directory.as_path()));
    Ok(stored_descriptor(bundle, path))
}

/// Creates one bundle at an exact caller-selected absent path.
///
/// The target is never overwritten. Bytes are first written and synchronized
/// in a protected sibling temporary file and its directory is synchronized
/// before the final no-clobber install. No fallible operation follows a
/// successful install, so an error never strands an unreported final target.
///
/// # Errors
///
/// Returns `conflict` when the target already exists (including a symlink), or
/// a typed validation, bound, or I/O error for any other failure.
pub fn store_reconciliation_bundle_at(
    bundle: &EphemeralReconciliationBundle,
    path: &Path,
) -> Result<StoredReconciliationBundle, MachineError> {
    let bytes = validated_bundle_bytes(bundle)?;
    reject_existing_target(path)?;
    let parent = path
        .parent()
        .filter(|value| !value.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let metadata = fs::symlink_metadata(parent)
        .map_err(|error| bundle_io("inspect reconciliation bundle parent", Some(parent), &error))?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Err(MachineError::new(
            ErrorKind::InvalidInput,
            "reconciliation bundle parent must be a real directory, not a symlink",
            false,
        )
        .with_detail("path", parent.display().to_string()));
    }
    let mut temporary = Builder::new()
        .prefix(".elements-reconciliation-")
        .suffix(".tmp")
        .rand_bytes(TEMP_NAME_RANDOM_BYTES)
        .tempfile_in(parent)
        .map_err(|error| {
            bundle_io(
                "create reconciliation bundle temporary",
                Some(parent),
                &error,
            )
        })?;
    protect_file(temporary.as_file())?;
    let temporary_path = temporary.path().to_path_buf();
    write_and_sync(temporary.as_file_mut(), &bytes, &temporary_path)?;
    sync_directory(parent)?;
    let file = temporary.persist_noclobber(path).map_err(|error| {
        let kind = if error.error.kind() == io::ErrorKind::AlreadyExists {
            ErrorKind::Conflict
        } else {
            ErrorKind::Internal
        };
        MachineError::new(
            kind,
            format!(
                "install reconciliation bundle {}: {}",
                path.display(),
                error.error
            ),
            error.error.kind() != io::ErrorKind::InvalidData,
        )
        .with_detail("path", path.display().to_string())
    })?;
    drop(file);
    Ok(stored_descriptor(bundle, path.to_path_buf()))
}

/// Loads and validates one exact bundle as a complete isolated authority.
///
/// The path is never inferred, scanned, cached, or combined with repository
/// records. Reads are bounded both by file metadata and by the actual bytes
/// consumed, so a growing or special file cannot bypass the limit.
///
/// # Errors
///
/// Returns typed failures for missing, inaccessible, non-regular, symlinked,
/// oversized, malformed, tampered, incomplete, or unsupported bundles.
pub fn load_reconciliation_bundle(
    path: &Path,
) -> Result<EphemeralReconciliationBundle, MachineError> {
    let metadata = fs::symlink_metadata(path)
        .map_err(|error| bundle_io("inspect reconciliation bundle", Some(path), &error))?;
    if metadata.file_type().is_symlink() {
        return Err(MachineError::new(
            ErrorKind::InvalidInput,
            "reconciliation bundle path must not be a symlink",
            false,
        )
        .with_detail("path", path.display().to_string()));
    }
    if !metadata.is_file() {
        return Err(MachineError::new(
            ErrorKind::InvalidInput,
            "reconciliation bundle path must be a regular file",
            false,
        )
        .with_detail("path", path.display().to_string()));
    }
    reject_oversized(metadata.len())?;
    let file = File::open(path)
        .map_err(|error| bundle_io("open reconciliation bundle", Some(path), &error))?;
    let opened_metadata = file
        .metadata()
        .map_err(|error| bundle_io("inspect opened reconciliation bundle", Some(path), &error))?;
    if !same_file_identity(&metadata, &opened_metadata) {
        return Err(MachineError::new(
            ErrorKind::Conflict,
            "reconciliation bundle path changed while it was being opened",
            true,
        )
        .with_detail("path", path.display().to_string()));
    }
    let mut bytes = Vec::new();
    file.take((RECONCILIATION_BUNDLE_MAX_BYTES + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|error| bundle_io("read reconciliation bundle", Some(path), &error))?;
    if bytes.len() > RECONCILIATION_BUNDLE_MAX_BYTES {
        return Err(bundle_too_large(bytes.len() as u64));
    }
    let bundle =
        serde_json::from_slice::<EphemeralReconciliationBundle>(&bytes).map_err(|error| {
            MachineError::new(
                ErrorKind::InvalidInput,
                format!("invalid reconciliation bundle {}: {error}", path.display()),
                false,
            )
            .with_detail("path", path.display().to_string())
        })?;
    validate_bundle(&bundle)
        .map_err(|error| error.with_detail("path", path.display().to_string()))?;
    Ok(bundle)
}

/// Loads one exact bundle and additionally binds it to caller-expected project
/// and run identities.
///
/// # Errors
///
/// Returns `conflict` when either exact identity differs after full bundle
/// validation.
pub fn load_reconciliation_bundle_for(
    path: &Path,
    expected_project_id: &ProjectId,
    expected_run_id: &V6Identity,
) -> Result<EphemeralReconciliationBundle, MachineError> {
    let bundle = load_reconciliation_bundle(path)?;
    if &bundle.project_id != expected_project_id {
        return Err(MachineError::new(
            ErrorKind::Conflict,
            "reconciliation bundle project identity does not match the selected authority",
            false,
        )
        .with_detail("path", path.display().to_string())
        .with_detail("expected_project_id", expected_project_id.as_str())
        .with_detail("actual_project_id", bundle.project_id.as_str()));
    }
    if &bundle.run_id != expected_run_id {
        return Err(MachineError::new(
            ErrorKind::Conflict,
            "reconciliation bundle run identity does not match the selected authority",
            false,
        )
        .with_detail("path", path.display().to_string())
        .with_detail("expected_run_id", expected_run_id.as_str())
        .with_detail("actual_run_id", bundle.run_id.as_str()));
    }
    Ok(bundle)
}

fn validated_bundle_bytes(bundle: &EphemeralReconciliationBundle) -> Result<Vec<u8>, MachineError> {
    validate_bundle(bundle)?;
    let bytes = serde_json::to_vec(bundle).map_err(|error| {
        MachineError::new(
            ErrorKind::Internal,
            format!("serialize reconciliation bundle: {error}"),
            false,
        )
    })?;
    if bytes.len() > RECONCILIATION_BUNDLE_MAX_BYTES {
        return Err(bundle_too_large(bytes.len() as u64));
    }
    Ok(bytes)
}

fn validate_bundle(bundle: &EphemeralReconciliationBundle) -> Result<(), MachineError> {
    let validation = bundle.validate();
    if validation.has_errors() {
        let mut error = MachineError::new(
            ErrorKind::InvalidInput,
            "reconciliation bundle failed schema, integrity, identity, or evidence-closure validation",
            false,
        )
        .with_detail("issue_count", validation.issues.len().to_string())
        .with_detail(
            "issues",
            serde_json::to_string(&validation.issues).unwrap_or_else(|_| "[]".into()),
        );
        if let Some(first) = validation.issues.first() {
            let code = serde_json::to_value(first.code)
                .ok()
                .and_then(|value| value.as_str().map(str::to_owned))
                .unwrap_or_else(|| "unknown".into());
            error = error
                .with_detail("validation_code", code)
                .with_detail("validation_field", &first.field);
        }
        if bundle.schema_version != elements_schema::RECONCILIATION_BUNDLE_SCHEMA_VERSION {
            error = error
                .with_detail(
                    "expected_schema_version",
                    elements_schema::RECONCILIATION_BUNDLE_SCHEMA_VERSION,
                )
                .with_detail("actual_schema_version", &bundle.schema_version);
        }
        return Err(error);
    }
    let computed = compute_reconciliation_bundle_content_witness(bundle).map_err(|error| {
        MachineError::new(
            ErrorKind::Internal,
            format!("compute reconciliation bundle content witness: {error}"),
            false,
        )
    })?;
    if computed != bundle.content_witness {
        return Err(MachineError::new(
            ErrorKind::InvalidInput,
            "reconciliation bundle content witness does not match its canonical bytes",
            false,
        )
        .with_detail("expected_content_witness", computed.as_str())
        .with_detail("actual_content_witness", bundle.content_witness.as_str()));
    }
    Ok(())
}

fn write_and_sync(file: &mut File, bytes: &[u8], path: &Path) -> Result<(), MachineError> {
    file.write_all(bytes)
        .map_err(|error| bundle_io("write reconciliation bundle", Some(path), &error))?;
    file.sync_all()
        .map_err(|error| bundle_io("synchronize reconciliation bundle", Some(path), &error))
}

fn reject_existing_target(path: &Path) -> Result<(), MachineError> {
    match fs::symlink_metadata(path) {
        Ok(_) => Err(MachineError::new(
            ErrorKind::Conflict,
            "reconciliation bundle target already exists",
            false,
        )
        .with_detail("path", path.display().to_string())),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(bundle_io(
            "inspect reconciliation bundle target",
            Some(path),
            &error,
        )),
    }
}

#[cfg(unix)]
fn same_file_identity(expected: &fs::Metadata, actual: &fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt as _;

    expected.dev() == actual.dev() && expected.ino() == actual.ino()
}

#[cfg(not(unix))]
fn same_file_identity(expected: &fs::Metadata, actual: &fs::Metadata) -> bool {
    expected.file_type() == actual.file_type() && expected.len() == actual.len()
}

fn reject_oversized(actual: u64) -> Result<(), MachineError> {
    if actual > RECONCILIATION_BUNDLE_MAX_BYTES as u64 {
        Err(bundle_too_large(actual))
    } else {
        Ok(())
    }
}

fn bundle_too_large(actual: u64) -> MachineError {
    MachineError::new(
        ErrorKind::InvalidInput,
        "reconciliation bundle exceeds the supported byte bound",
        false,
    )
    .with_detail("maximum_bytes", RECONCILIATION_BUNDLE_MAX_BYTES.to_string())
    .with_detail("actual_bytes", actual.to_string())
}

fn stored_descriptor(
    bundle: &EphemeralReconciliationBundle,
    path: PathBuf,
) -> StoredReconciliationBundle {
    StoredReconciliationBundle {
        path,
        content_witness: bundle.content_witness.clone(),
        run_id: bundle.run_id.clone(),
        project_id: bundle.project_id.clone(),
        retention: "ephemeral",
    }
}

fn bundle_io(operation: &str, path: Option<&Path>, error: &io::Error) -> MachineError {
    let kind = match error.kind() {
        io::ErrorKind::NotFound => ErrorKind::NotFound,
        io::ErrorKind::AlreadyExists => ErrorKind::Conflict,
        io::ErrorKind::InvalidData | io::ErrorKind::InvalidInput => ErrorKind::InvalidInput,
        _ => ErrorKind::Internal,
    };
    let message = path.map_or_else(
        || format!("{operation}: {error}"),
        |path| format!("{operation} {}: {error}", path.display()),
    );
    let mut machine = MachineError::new(
        kind,
        message,
        !matches!(
            error.kind(),
            io::ErrorKind::InvalidData | io::ErrorKind::InvalidInput
        ),
    );
    if let Some(path) = path {
        machine = machine.with_detail("path", path.display().to_string());
    }
    machine
}

#[cfg(unix)]
fn protect_file(file: &File) -> Result<(), MachineError> {
    use std::os::unix::fs::PermissionsExt as _;

    file.set_permissions(fs::Permissions::from_mode(0o600))
        .map_err(|error| bundle_io("protect reconciliation bundle", None, &error))
}

#[cfg(not(unix))]
fn protect_file(_file: &File) -> Result<(), MachineError> {
    Ok(())
}

#[cfg(unix)]
fn protect_directory(path: &Path) -> Result<(), MachineError> {
    use std::os::unix::fs::PermissionsExt as _;

    fs::set_permissions(path, fs::Permissions::from_mode(0o700)).map_err(|error| {
        bundle_io(
            "protect reconciliation bundle directory",
            Some(path),
            &error,
        )
    })
}

#[cfg(not(unix))]
fn protect_directory(_path: &Path) -> Result<(), MachineError> {
    Ok(())
}

#[cfg(unix)]
fn sync_directory(path: &Path) -> Result<(), MachineError> {
    File::open(path)
        .and_then(|directory| directory.sync_all())
        .map_err(|error| {
            bundle_io(
                "synchronize reconciliation bundle directory",
                Some(path),
                &error,
            )
        })
}

#[cfg(not(unix))]
fn sync_directory(_path: &Path) -> Result<(), MachineError> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::{
        collections::BTreeSet,
        fs,
        sync::{Arc, Barrier},
        thread,
    };

    use elements_schema::{ProjectId, V6Record};
    use serde_json::Value;

    use super::*;
    use crate::{
        change_provider::decode_v6_workflow_dataset,
        reconciliation_bundle::build_reconciliation_bundle,
        workflow_v6::{
            WORKFLOW_SCHEMA_VERSION, WorkflowDataset, WorkflowDetail, WorkflowOperationRequest,
            WorkflowPageRequest, WorkflowRequest, WorkflowRole,
        },
    };

    const V6_FIXTURE: &str =
        include_str!("../../../testdata/specification-v6/wire-contracts.jsonl");
    const CHANGE_FIXTURE: &str =
        include_str!("../../../testdata/specification-v6/change-anchors.jsonl");

    fn values(input: &str) -> Vec<Value> {
        input
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty() && !line.starts_with('#') && !line.starts_with("//"))
            .map(|line| serde_json::from_str(line).expect("valid fixture JSON"))
            .collect()
    }

    fn bundle() -> EphemeralReconciliationBundle {
        let loaded = decode_v6_workflow_dataset(&values(V6_FIXTURE), &values(CHANGE_FIXTURE))
            .expect("valid workflow fixture");
        let retained = loaded
            .v6_records
            .iter()
            .find_map(|record| match record {
                V6Record::Reconciliation(value) => Some(value.clone()),
                _ => None,
            })
            .expect("fixture reconciliation");
        let request = WorkflowRequest {
            schema_version: WORKFLOW_SCHEMA_VERSION.into(),
            role: WorkflowRole::Implementer,
            detail: WorkflowDetail::Expert,
            page: WorkflowPageRequest::default(),
            operation: WorkflowOperationRequest::Reconcile {
                applicability: retained.applicability,
                snapshot: retained.snapshot,
                producer_version: retained.producer_version,
                evaluated_at: retained.evaluated_at,
            },
        };
        build_reconciliation_bundle(
            WorkflowDataset {
                v6_records: &loaded.v6_records,
                change_records: &loaded.change_records,
            },
            &request,
        )
        .expect("build valid bundle")
        .bundle
    }

    #[test]
    fn private_default_creation_is_protected_unique_and_loadable() {
        let root = tempfile::tempdir().expect("temporary platform root");
        let bundle = bundle();
        let first =
            store_reconciliation_bundle_in(&bundle, root.path()).expect("store first bundle");
        let second =
            store_reconciliation_bundle_in(&bundle, root.path()).expect("store second bundle");

        assert_ne!(first.path, second.path);
        assert_eq!(first.content_witness, bundle.content_witness);
        assert_eq!(first.run_id, bundle.run_id);
        assert_eq!(first.project_id, bundle.project_id);
        assert_eq!(first.retention, "ephemeral");
        assert_eq!(
            load_reconciliation_bundle(&first.path).expect("load exact bundle"),
            bundle
        );

        let directories = [first.path.parent().unwrap(), second.path.parent().unwrap()]
            .into_iter()
            .collect::<BTreeSet<_>>();
        assert_eq!(directories.len(), 2, "each run owns a unique directory");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;

            assert_eq!(
                fs::metadata(&first.path).unwrap().permissions().mode() & 0o777,
                0o600
            );
            assert_eq!(
                fs::metadata(first.path.parent().unwrap())
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o700
            );
        }
    }

    #[test]
    fn explicit_creation_is_noclobber_and_leaves_existing_bytes_untouched() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("selected.bundle.json");
        let bundle = bundle();
        let stored = store_reconciliation_bundle_at(&bundle, &path).expect("initial store");
        assert_eq!(stored.path, path);
        let original = fs::read(&path).unwrap();

        let error = store_reconciliation_bundle_at(&bundle, &path).unwrap_err();
        assert_eq!(error.kind, ErrorKind::Conflict);
        assert_eq!(fs::read(&path).unwrap(), original);
        assert_eq!(load_reconciliation_bundle(&path).unwrap(), bundle);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;

            assert_eq!(
                fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
    }

    #[test]
    fn invalid_bundle_fails_before_creating_the_selected_target() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("must-not-exist.json");
        let mut bundle = bundle();
        bundle.content_witness = ContentWitness::new(format!("sha256:{}", "f".repeat(64))).unwrap();

        let error = store_reconciliation_bundle_at(&bundle, &path).unwrap_err();
        assert_eq!(error.kind, ErrorKind::InvalidInput);
        assert!(!path.exists());
    }

    #[test]
    fn loading_rejects_tampering_truncation_and_oversized_files() {
        let root = tempfile::tempdir().unwrap();
        let bundle = bundle();

        let tampered = root.path().join("tampered.json");
        store_reconciliation_bundle_at(&bundle, &tampered).unwrap();
        let mut value: Value = serde_json::from_slice(&fs::read(&tampered).unwrap()).unwrap();
        value["producer"]["producer_id"] = Value::String("attacker".into());
        fs::write(&tampered, serde_json::to_vec(&value).unwrap()).unwrap();
        let error = load_reconciliation_bundle(&tampered).unwrap_err();
        assert_eq!(error.kind, ErrorKind::InvalidInput);
        assert!(error.message.contains("validation"));

        let truncated = root.path().join("truncated.json");
        let encoded = serde_json::to_vec(&bundle).unwrap();
        fs::write(&truncated, &encoded[..encoded.len() / 2]).unwrap();
        let error = load_reconciliation_bundle(&truncated).unwrap_err();
        assert_eq!(error.kind, ErrorKind::InvalidInput);
        assert!(error.message.contains("invalid reconciliation bundle"));

        let oversized = root.path().join("oversized.json");
        let file = File::create(&oversized).unwrap();
        file.set_len(RECONCILIATION_BUNDLE_MAX_BYTES as u64 + 1)
            .unwrap();
        drop(file);
        let error = load_reconciliation_bundle(&oversized).unwrap_err();
        assert_eq!(error.kind, ErrorKind::InvalidInput);
        assert_eq!(
            error.details["maximum_bytes"],
            RECONCILIATION_BUNDLE_MAX_BYTES.to_string()
        );
    }

    #[cfg(unix)]
    #[test]
    fn creation_and_loading_refuse_symlink_authority() {
        use std::os::unix::fs::symlink;

        let root = tempfile::tempdir().unwrap();
        let bundle = bundle();
        let target = root.path().join("target.json");
        fs::write(&target, b"not a bundle").unwrap();
        let linked = root.path().join("linked.json");
        symlink(&target, &linked).unwrap();

        let create_error = store_reconciliation_bundle_at(&bundle, &linked).unwrap_err();
        assert_eq!(create_error.kind, ErrorKind::Conflict);
        assert_eq!(fs::read(&target).unwrap(), b"not a bundle");

        let load_error = load_reconciliation_bundle(&linked).unwrap_err();
        assert_eq!(load_error.kind, ErrorKind::InvalidInput);
        assert!(load_error.message.contains("symlink"));

        let real_parent = root.path().join("real-parent");
        fs::create_dir(&real_parent).unwrap();
        let linked_parent = root.path().join("linked-parent");
        symlink(&real_parent, &linked_parent).unwrap();
        let parent_error =
            store_reconciliation_bundle_at(&bundle, &linked_parent.join("bundle.json"))
                .unwrap_err();
        assert_eq!(parent_error.kind, ErrorKind::InvalidInput);
        assert!(!real_parent.join("bundle.json").exists());
    }

    #[test]
    fn concurrent_default_writers_create_distinct_isolated_authorities() {
        let root = tempfile::tempdir().unwrap();
        let root_path = root.path().to_path_buf();
        let bundle = Arc::new(bundle());
        let writers = (0..8)
            .map(|_| {
                let root_path = root_path.clone();
                let bundle = Arc::clone(&bundle);
                thread::spawn(move || {
                    store_reconciliation_bundle_in(&bundle, &root_path)
                        .expect("concurrent protected store")
                })
            })
            .collect::<Vec<_>>();
        let stored = writers
            .into_iter()
            .map(|writer| writer.join().expect("writer thread"))
            .collect::<Vec<_>>();
        assert_eq!(
            stored
                .iter()
                .map(|value| value.path.clone())
                .collect::<BTreeSet<_>>()
                .len(),
            stored.len()
        );
        for descriptor in stored {
            let loaded = load_reconciliation_bundle(&descriptor.path).unwrap();
            assert_eq!(loaded.run_id, bundle.run_id);
            assert_eq!(loaded.content_witness, bundle.content_witness);
        }
    }

    #[test]
    fn concurrent_explicit_writers_install_exactly_one_bundle() {
        let root = tempfile::tempdir().unwrap();
        let selected = root.path().join("selected.json");
        let bundle = Arc::new(bundle());
        let barrier = Arc::new(Barrier::new(8));
        let writers = (0..8)
            .map(|_| {
                let selected = selected.clone();
                let bundle = Arc::clone(&bundle);
                let barrier = Arc::clone(&barrier);
                thread::spawn(move || {
                    barrier.wait();
                    store_reconciliation_bundle_at(&bundle, &selected)
                })
            })
            .collect::<Vec<_>>();
        let results = writers
            .into_iter()
            .map(|writer| writer.join().expect("writer thread"))
            .collect::<Vec<_>>();
        assert_eq!(results.iter().filter(|result| result.is_ok()).count(), 1);
        assert!(
            results
                .iter()
                .filter_map(|result| result.as_ref().err())
                .all(|error| error.kind == ErrorKind::Conflict)
        );
        assert_eq!(load_reconciliation_bundle(&selected).unwrap(), *bundle);
    }

    #[test]
    fn expected_identity_checks_do_not_consult_or_mix_another_authority() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("bundle.json");
        let bundle = bundle();
        store_reconciliation_bundle_at(&bundle, &path).unwrap();

        fs::create_dir(root.path().join(".elements")).unwrap();
        fs::write(
            root.path().join(".elements/elements.v6.jsonl"),
            b"{\"foreign\":\"authority\"}\n",
        )
        .unwrap();
        assert_eq!(
            load_reconciliation_bundle_for(&path, &bundle.project_id, &bundle.run_id).unwrap(),
            bundle
        );

        let foreign_project = ProjectId::new("project:foreign").unwrap();
        let error =
            load_reconciliation_bundle_for(&path, &foreign_project, &bundle.run_id).unwrap_err();
        assert_eq!(error.kind, ErrorKind::Conflict);
        assert_eq!(
            error.details["actual_project_id"],
            bundle.project_id.as_str()
        );

        let foreign_run = V6Identity::new("run:foreign").unwrap();
        let error =
            load_reconciliation_bundle_for(&path, &bundle.project_id, &foreign_run).unwrap_err();
        assert_eq!(error.kind, ErrorKind::Conflict);
        assert_eq!(error.details["actual_run_id"], bundle.run_id.as_str());
    }
}
