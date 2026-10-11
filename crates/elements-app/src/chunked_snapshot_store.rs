//! Durable, content-addressed storage for chunked snapshot authorities.
//!
//! A store has two kinds of immutable files: content chunks addressed by their
//! content witness and manifests addressed by their manifest identity. The
//! only mutable file is a small per-dataset selection record. Writers install
//! all immutable data before replacing that record, so an interrupted write
//! cannot make a previously selected snapshot unreadable.
#![allow(clippy::missing_errors_doc)]

use std::{
    fmt::Write as _,
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    path::{Path, PathBuf},
};

use elements_schema::{
    ChunkReference, ContentChunk, ContentWitness, SnapshotDatasetKind, SnapshotManifest,
    SnapshotQuotas, SnapshotValidationIssue, compute_content_chunk_witness, validate_content_chunk,
};
use serde::{Deserialize, Serialize};

use crate::{ErrorKind, MachineError};

/// Conventional location relative to an artifact root for a chunked store.
pub const DEFAULT_CHUNKED_SNAPSHOT_STORE: &str = ".elements/snapshots";
/// Store layout version encoded in the selection record.
pub const CHUNKED_SNAPSHOT_STORE_SCHEMA_VERSION: &str = "elements.chunked-snapshot-store/1.0";
/// Maximum encoded manifest size accepted by a bounded manifest reader.
pub const MAX_SNAPSHOT_MANIFEST_BYTES: usize = 1024 * 1024;
/// Maximum encoded chunk size accepted by a bounded chunk reader.
pub const MAX_CONTENT_CHUNK_BYTES: usize = 16 * 1024 * 1024;
const SELECTION_BYTES: usize = 64 * 1024;
const SELECTED_READ_ATTEMPTS: usize = 8;
const TEMP_PREFIX: &str = ".chunked-snapshot-";

/// An opened repository-local chunk store.
#[derive(Clone, Debug)]
pub struct ChunkedSnapshotStore {
    root: PathBuf,
}

/// The result of a successful manifest publication.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct PublishedSnapshot {
    pub dataset: SnapshotDatasetKind,
    pub manifest_id: elements_schema::V6Identity,
    pub root_witness: ContentWitness,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct SelectedManifest {
    schema_version: String,
    record_type: String,
    dataset: SnapshotDatasetKind,
    manifest_id: elements_schema::V6Identity,
    root_witness: ContentWitness,
}

impl ChunkedSnapshotStore {
    /// Opens or creates a store at an exact directory.
    ///
    /// Opening creates only the store layout; it never selects a snapshot and
    /// never removes an existing object.
    pub fn open(root: impl AsRef<Path>) -> Result<Self, MachineError> {
        let root = root.as_ref().to_path_buf();
        fs::create_dir_all(&root).map_err(|error| io_error("create chunk store", &root, &error))?;
        for dataset in [SnapshotDatasetKind::Intent, SnapshotDatasetKind::Structure] {
            let dataset_root = root.join(dataset_name(dataset));
            fs::create_dir_all(dataset_root.join("chunks"))
                .map_err(|error| io_error("create chunk directory", &dataset_root, &error))?;
            fs::create_dir_all(dataset_root.join("manifests"))
                .map_err(|error| io_error("create manifest directory", &dataset_root, &error))?;
        }
        Ok(Self { root })
    }

    /// Returns the exact store directory.
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Opens the request-artifact store under this same authorized root. Bulk
    /// uploads are kept outside the selected snapshot datasets and are never
    /// selected implicitly.
    pub fn bulk_artifacts(&self) -> Result<crate::bulk_artifact::BulkArtifactStore, MachineError> {
        crate::bulk_artifact::BulkArtifactStore::open(self.root.join("bulk-artifacts"))
    }

    /// Installs one validated immutable chunk, deduplicating an existing
    /// identical content witness.
    pub fn put_chunk(&self, chunk: &ContentChunk) -> Result<(), MachineError> {
        let _lock = self.lock()?;
        self.put_chunk_locked(chunk)
    }

    /// Compatibility-friendly name for `put_chunk`.
    pub fn store_chunk(&self, chunk: &ContentChunk) -> Result<(), MachineError> {
        self.put_chunk(chunk)
    }

    /// Compatibility-friendly name for `put_chunk`.
    pub fn write_chunk(&self, chunk: &ContentChunk) -> Result<(), MachineError> {
        self.put_chunk(chunk)
    }

    /// Reads and validates one chunk by its content address.
    pub fn read_chunk(
        &self,
        dataset: SnapshotDatasetKind,
        witness: &ContentWitness,
    ) -> Result<ContentChunk, MachineError> {
        let path = self.chunk_path(dataset, witness);
        let bytes = read_bounded(&path, MAX_CONTENT_CHUNK_BYTES, "content chunk")?;
        let chunk = serde_json::from_slice::<ContentChunk>(&bytes)
            .map_err(|error| invalid_at("decode content chunk", &path, error.to_string()))?;
        validate_chunk(&chunk, &SnapshotQuotas::default(), &path)?;
        if &chunk.content_witness != witness {
            return Err(invalid_at(
                "verify content chunk",
                &path,
                format!(
                    "content witness is {}, expected {witness}",
                    chunk.content_witness
                ),
            ));
        }
        Ok(chunk)
    }

    /// Installs one validated immutable manifest. Referenced chunks are
    /// checked by publication, because a standalone manifest may be staged
    /// before its chunks arrive.
    pub fn put_manifest(&self, manifest: &SnapshotManifest) -> Result<(), MachineError> {
        let _lock = self.lock()?;
        self.put_manifest_locked(manifest)
    }

    /// Compatibility-friendly name for `put_manifest`.
    pub fn store_manifest(&self, manifest: &SnapshotManifest) -> Result<(), MachineError> {
        self.put_manifest(manifest)
    }

    /// Compatibility-friendly name for `put_manifest`.
    pub fn write_manifest(&self, manifest: &SnapshotManifest) -> Result<(), MachineError> {
        self.put_manifest(manifest)
    }

    /// Reads and validates one immutable manifest by its exact identity.
    pub fn read_manifest(
        &self,
        dataset: SnapshotDatasetKind,
        manifest_id: &elements_schema::V6Identity,
    ) -> Result<SnapshotManifest, MachineError> {
        let path = self.manifest_path(dataset, manifest_id);
        let bytes = read_bounded(&path, MAX_SNAPSHOT_MANIFEST_BYTES, "snapshot manifest")?;
        let manifest = serde_json::from_slice::<SnapshotManifest>(&bytes)
            .map_err(|error| invalid_at("decode snapshot manifest", &path, error.to_string()))?;
        validate_manifest(&manifest, &path)?;
        if manifest.dataset != dataset || &manifest.manifest_id != manifest_id {
            return Err(invalid_at(
                "verify snapshot manifest",
                &path,
                "manifest address does not match its dataset or identity",
            ));
        }
        Ok(manifest)
    }

    /// Publishes a complete snapshot if the selected root still equals the
    /// caller's expected root. None means that no snapshot may currently be
    /// selected. All immutable writes precede the selection replacement.
    pub fn publish_snapshot(
        &self,
        manifest: &SnapshotManifest,
        expected_root: Option<&ContentWitness>,
    ) -> Result<PublishedSnapshot, MachineError> {
        self.publish_snapshot_inner(manifest, &[], expected_root)
    }

    /// Stages the supplied chunks, then publishes their manifest with one
    /// compare-and-swap selection. Chunks are synchronized before the
    /// manifest and selection can become visible.
    pub fn publish_snapshot_with_chunks(
        &self,
        manifest: &SnapshotManifest,
        chunks: &[ContentChunk],
        expected_root: Option<&ContentWitness>,
    ) -> Result<PublishedSnapshot, MachineError> {
        self.publish_snapshot_inner(manifest, chunks, expected_root)
    }

    fn publish_snapshot_inner(
        &self,
        manifest: &SnapshotManifest,
        chunks: &[ContentChunk],
        expected_root: Option<&ContentWitness>,
    ) -> Result<PublishedSnapshot, MachineError> {
        let _lock = self.lock()?;
        let manifest_path = self.manifest_path(manifest.dataset, &manifest.manifest_id);
        validate_manifest(manifest, &manifest_path)?;
        for chunk in chunks {
            if chunk.dataset != manifest.dataset {
                return Err(invalid("staged content chunk uses the wrong dataset"));
            }
            self.put_chunk_locked(chunk)?;
        }
        for reference in &manifest.chunks {
            let chunk = self.read_chunk(manifest.dataset, &reference.content_witness)?;
            validate_reference(manifest, reference, &chunk)?;
        }
        self.put_manifest_locked(manifest)?;
        let selected = self.read_selected_locked(manifest.dataset)?;
        let actual_root = selected.as_ref().map(|value| &value.root_witness);
        if actual_root != expected_root {
            return Err(stale(format!(
                "selected {} snapshot changed before compare-and-swap",
                dataset_name(manifest.dataset)
            ))
            .with_detail(
                "expected_root",
                expected_root.map_or_else(|| "none".into(), ToString::to_string),
            )
            .with_detail(
                "actual_root",
                actual_root.map_or_else(|| "none".into(), ToString::to_string),
            ));
        }
        let selection = SelectedManifest {
            schema_version: CHUNKED_SNAPSHOT_STORE_SCHEMA_VERSION.into(),
            record_type: "selected_snapshot".into(),
            dataset: manifest.dataset,
            manifest_id: manifest.manifest_id.clone(),
            root_witness: manifest.root_witness.clone(),
        };
        let bytes = serde_json::to_vec(&selection)
            .map_err(|error| internal(format!("encode selected manifest: {error}")))?;
        atomic_replace(
            &self.selection_path(manifest.dataset),
            &bytes,
            "publish selected snapshot",
        )?;
        Ok(PublishedSnapshot {
            dataset: manifest.dataset,
            manifest_id: manifest.manifest_id.clone(),
            root_witness: manifest.root_witness.clone(),
        })
    }

    /// Compatibility-friendly name for `publish_snapshot`.
    pub fn compare_and_swap_manifest(
        &self,
        manifest: &SnapshotManifest,
        expected_root: Option<&ContentWitness>,
    ) -> Result<PublishedSnapshot, MachineError> {
        self.publish_snapshot(manifest, expected_root)
    }

    /// Reads the selected manifest, or None when this dataset has never been
    /// published.
    ///
    /// Retries atomic selection replacements during open. Persistent contention
    /// returns a recoverable conflict after a bounded number of attempts.
    pub fn selected_manifest(
        &self,
        dataset: SnapshotDatasetKind,
    ) -> Result<Option<SnapshotManifest>, MachineError> {
        let selected = self.read_selected(dataset)?;
        selected
            .map(|selection| self.read_manifest(dataset, &selection.manifest_id))
            .transpose()
    }

    /// Compatibility-friendly name for `selected_manifest`.
    pub fn read_selected_manifest(
        &self,
        dataset: SnapshotDatasetKind,
    ) -> Result<Option<SnapshotManifest>, MachineError> {
        self.selected_manifest(dataset)
    }

    /// Reads one selected chunk without materializing all selected records.
    pub fn selected_chunk(
        &self,
        dataset: SnapshotDatasetKind,
        ordinal: u64,
    ) -> Result<ContentChunk, MachineError> {
        let manifest = self
            .selected_manifest(dataset)?
            .ok_or_else(|| not_found("selected snapshot"))?;
        let reference = manifest
            .chunks
            .iter()
            .find(|reference| reference.ordinal == ordinal)
            .ok_or_else(|| not_found("selected snapshot chunk"))?;
        self.read_snapshot_chunk(&manifest, reference)
    }

    /// Reads a chunk and checks all metadata repeated in its manifest
    /// reference, using the manifest's operational quotas.
    pub fn read_snapshot_chunk(
        &self,
        manifest: &SnapshotManifest,
        reference: &ChunkReference,
    ) -> Result<ContentChunk, MachineError> {
        let chunk = self.read_chunk(manifest.dataset, &reference.content_witness)?;
        validate_reference(manifest, reference, &chunk)?;
        Ok(chunk)
    }

    fn put_chunk_locked(&self, chunk: &ContentChunk) -> Result<(), MachineError> {
        let path = self.chunk_path(chunk.dataset, &chunk.content_witness);
        validate_chunk(chunk, &SnapshotQuotas::default(), &path)?;
        let bytes = serde_json::to_vec(chunk)
            .map_err(|error| internal(format!("encode content chunk: {error}")))?;
        install_immutable(&path, &bytes, MAX_CONTENT_CHUNK_BYTES, "content chunk")
    }

    fn put_manifest_locked(&self, manifest: &SnapshotManifest) -> Result<(), MachineError> {
        let path = self.manifest_path(manifest.dataset, &manifest.manifest_id);
        validate_manifest(manifest, &path)?;
        let bytes = serde_json::to_vec(manifest)
            .map_err(|error| internal(format!("encode snapshot manifest: {error}")))?;
        install_immutable(
            &path,
            &bytes,
            MAX_SNAPSHOT_MANIFEST_BYTES,
            "snapshot manifest",
        )
    }

    fn read_selected(
        &self,
        dataset: SnapshotDatasetKind,
    ) -> Result<Option<SelectedManifest>, MachineError> {
        // Publication replaces the selection atomically, so a later attempt can
        // safely read the new complete record without weakening validation.
        for attempt in 0..SELECTED_READ_ATTEMPTS {
            match self.read_selected_locked(dataset) {
                Err(error) if selection_changed_while_opening(&error) => {
                    if attempt + 1 == SELECTED_READ_ATTEMPTS {
                        return Err(MachineError {
                            recoverable: true,
                            ..error
                        });
                    }
                }
                result => return result,
            }
        }
        unreachable!("selected snapshot read loop returns on its final attempt")
    }

    fn read_selected_locked(
        &self,
        dataset: SnapshotDatasetKind,
    ) -> Result<Option<SelectedManifest>, MachineError> {
        let path = self.selection_path(dataset);
        let Some(bytes) = read_optional_selected(&path, SELECTION_BYTES, "selected snapshot")?
        else {
            return Ok(None);
        };
        let selection = serde_json::from_slice::<SelectedManifest>(&bytes)
            .map_err(|error| invalid_at("decode selected snapshot", &path, error.to_string()))?;
        if selection.schema_version != CHUNKED_SNAPSHOT_STORE_SCHEMA_VERSION
            || selection.record_type != "selected_snapshot"
            || selection.dataset != dataset
        {
            return Err(invalid_at(
                "validate selected snapshot",
                &path,
                "selection record has an unsupported shape",
            ));
        }
        let manifest = self.read_manifest(dataset, &selection.manifest_id)?;
        if manifest.root_witness != selection.root_witness {
            return Err(invalid_at(
                "validate selected snapshot",
                &path,
                "selection root witness does not match its manifest",
            ));
        }
        Ok(Some(selection))
    }

    fn lock(&self) -> Result<File, MachineError> {
        let path = self.root.join(".selection.lock");
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&path)
            .map_err(|error| io_error("open chunk store lock", &path, &error))?;
        file.lock()
            .map_err(|error| io_error("lock chunk store", &path, &error))?;
        Ok(file)
    }

    fn dataset_root(&self, dataset: SnapshotDatasetKind) -> PathBuf {
        self.root.join(dataset_name(dataset))
    }

    fn chunk_path(&self, dataset: SnapshotDatasetKind, witness: &ContentWitness) -> PathBuf {
        self.dataset_root(dataset).join("chunks").join(format!(
            "{}.json",
            witness.as_str().trim_start_matches("sha256:")
        ))
    }

    fn manifest_path(
        &self,
        dataset: SnapshotDatasetKind,
        manifest_id: &elements_schema::V6Identity,
    ) -> PathBuf {
        self.dataset_root(dataset)
            .join("manifests")
            .join(format!("{}.json", filename_token(manifest_id.as_str())))
    }

    fn selection_path(&self, dataset: SnapshotDatasetKind) -> PathBuf {
        self.dataset_root(dataset).join("selected.json")
    }
}

fn dataset_name(dataset: SnapshotDatasetKind) -> &'static str {
    match dataset {
        SnapshotDatasetKind::Intent => "intent",
        SnapshotDatasetKind::Structure => "structure",
    }
}

fn filename_token(value: &str) -> String {
    let mut token = String::with_capacity(value.len() * 2);
    for byte in value.as_bytes() {
        write!(&mut token, "{byte:02x}").expect("writing to a String cannot fail");
    }
    token
}

fn validate_chunk(
    chunk: &ContentChunk,
    quotas: &SnapshotQuotas,
    path: &Path,
) -> Result<(), MachineError> {
    let validation = validate_content_chunk(chunk, quotas);
    if !validation.is_valid() {
        return Err(validation_error("content chunk", path, &validation.issues));
    }
    let expected = compute_content_chunk_witness(&chunk.items)
        .map_err(|error| internal(format!("compute content chunk witness: {error}")))?;
    if expected != chunk.content_witness {
        return Err(invalid_at(
            "verify content chunk",
            path,
            format!("expected {expected}, found {}", chunk.content_witness),
        ));
    }
    Ok(())
}

fn validate_manifest(manifest: &SnapshotManifest, path: &Path) -> Result<(), MachineError> {
    let validation = manifest.validate();
    if validation.is_valid() {
        Ok(())
    } else {
        Err(validation_error(
            "snapshot manifest",
            path,
            &validation.issues,
        ))
    }
}

fn validate_reference(
    manifest: &SnapshotManifest,
    reference: &ChunkReference,
    chunk: &ContentChunk,
) -> Result<(), MachineError> {
    validate_chunk(chunk, &manifest.quotas, Path::new("selected chunk"))?;
    if chunk.dataset != manifest.dataset
        || chunk.chunk_id != reference.chunk_id
        || chunk.content_witness != reference.content_witness
        || chunk.item_count != reference.item_count
        || chunk.relationship_count != reference.relationship_count
        || chunk.root_count != reference.root_count
        || chunk.revision_count != reference.revision_count
        || chunk.byte_count != reference.byte_count
        || chunk.first_order_key != reference.first_order_key
        || chunk.last_order_key != reference.last_order_key
    {
        return Err(invalid(
            "content chunk does not match its manifest reference",
        ));
    }
    Ok(())
}

fn validation_error(kind: &str, path: &Path, issues: &[SnapshotValidationIssue]) -> MachineError {
    let first = issues.first();
    let mut error = MachineError::new(
        ErrorKind::InvalidInput,
        format!(
            "{kind} {} failed schema or integrity validation",
            path.display()
        ),
        false,
    )
    .with_detail("path", path.display().to_string())
    .with_detail("issue_count", issues.len().to_string());
    if let Some(issue) = first {
        error = error
            .with_detail("validation_code", format!("{:?}", issue.code))
            .with_detail("validation_field", &issue.field)
            .with_detail("validation_message", &issue.message);
    }
    error
}

fn install_immutable(
    path: &Path,
    bytes: &[u8],
    maximum: usize,
    kind: &str,
) -> Result<(), MachineError> {
    if bytes.len() > maximum {
        return Err(MachineError::new(
            ErrorKind::InvalidInput,
            format!("{kind} exceeds its encoded byte bound"),
            false,
        )
        .with_detail("maximum_bytes", maximum.to_string())
        .with_detail("actual_bytes", bytes.len().to_string()));
    }
    if existing_regular_file(path, kind)?.is_some() {
        let current = read_bounded(path, maximum, kind)?;
        if current == bytes {
            return Ok(());
        }
        return Err(conflict(format!(
            "immutable {kind} address {} already contains different bytes",
            path.display()
        )));
    }
    if path.exists() {
        return Err(conflict(format!(
            "immutable {kind} path {} is not a regular file",
            path.display()
        )));
    }

    let parent = path
        .parent()
        .ok_or_else(|| invalid("store path has no parent"))?;
    let temporary = unique_temporary_path(parent, path);
    (|| {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temporary)
            .map_err(|error| io_error("create immutable staging file", &temporary, &error))?;
        file.write_all(bytes)
            .map_err(|error| io_error("write immutable staging file", &temporary, &error))?;
        file.sync_all()
            .map_err(|error| io_error("sync immutable staging file", &temporary, &error))?;
        match fs::rename(&temporary, path) {
            Ok(()) => {
                sync_directory(parent)?;
                Ok(())
            }
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                let current = read_bounded(path, maximum, kind)?;
                if current == bytes {
                    Ok(())
                } else {
                    Err(conflict(format!(
                        "immutable {kind} address {} already contains different bytes",
                        path.display()
                    )))
                }
            }
            Err(error) => Err(io_error("install immutable object", path, &error)),
        }
    })()
}

fn existing_regular_file(path: &Path, kind: &str) -> Result<Option<fs::Metadata>, MachineError> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_symlink() => Err(invalid_at(
            format!("inspect {kind}"),
            path,
            "immutable object must not be a symlink",
        )),
        Ok(metadata) if metadata.is_file() => Ok(Some(metadata)),
        Ok(_) => Ok(None),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(io_error(format!("inspect {kind}"), path, &error)),
    }
}

fn read_optional_selected(
    path: &Path,
    maximum: usize,
    kind: &str,
) -> Result<Option<Vec<u8>>, MachineError> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_symlink() => Err(invalid_at(
            format!("inspect {kind}"),
            path,
            "authority file must not be a symlink",
        )),
        Ok(_) => read_bounded_with_policy(path, maximum, kind, true).map(Some),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(io_error(format!("inspect {kind}"), path, &error)),
    }
}

fn read_bounded(path: &Path, maximum: usize, kind: &str) -> Result<Vec<u8>, MachineError> {
    read_bounded_with_policy(path, maximum, kind, false)
}

fn read_bounded_with_policy(
    path: &Path,
    maximum: usize,
    kind: &str,
    retry_replacement_race: bool,
) -> Result<Vec<u8>, MachineError> {
    let metadata = fs::symlink_metadata(path)
        .map_err(|error| io_error(format!("inspect {kind}"), path, &error))?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err(invalid_at(
            format!("read {kind}"),
            path,
            "authority object must be a regular file",
        ));
    }
    if metadata.len() > maximum as u64 {
        return Err(MachineError::new(
            ErrorKind::InvalidInput,
            format!("{kind} exceeds its encoded byte bound"),
            false,
        )
        .with_detail("path", path.display().to_string())
        .with_detail("maximum_bytes", maximum.to_string())
        .with_detail("actual_bytes", metadata.len().to_string()));
    }
    #[cfg(test)]
    replace_authority_after_metadata(path)?;
    let file = File::open(path).map_err(|error| io_error(format!("open {kind}"), path, &error))?;
    let opened = file
        .metadata()
        .map_err(|error| io_error(format!("inspect opened {kind}"), path, &error))?;
    if opened.len() != metadata.len() {
        let error = conflict(format!("{kind} changed while it was opened"));
        if retry_replacement_race {
            return Err(error.with_detail("selection_changed_while_opening", "true"));
        }
        return Err(error);
    }
    let mut bytes = Vec::new();
    file.take(maximum as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| io_error(format!("read {kind}"), path, &error))?;
    if bytes.len() > maximum {
        return Err(MachineError::new(
            ErrorKind::InvalidInput,
            format!("{kind} exceeds its encoded byte bound"),
            false,
        )
        .with_detail("path", path.display().to_string())
        .with_detail("maximum_bytes", maximum.to_string()));
    }
    Ok(bytes)
}

fn selection_changed_while_opening(error: &MachineError) -> bool {
    error.kind == ErrorKind::Conflict
        && error
            .details
            .get("selection_changed_while_opening")
            .is_some_and(|value| value == "true")
}

fn atomic_replace(path: &Path, bytes: &[u8], operation: &str) -> Result<(), MachineError> {
    let parent = path
        .parent()
        .ok_or_else(|| invalid("selection path has no parent"))?;
    let temporary = unique_temporary_path(parent, path);
    (|| {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temporary)
            .map_err(|error| io_error("create selection staging file", &temporary, &error))?;
        file.write_all(bytes)
            .map_err(|error| io_error("write selection staging file", &temporary, &error))?;
        file.sync_all()
            .map_err(|error| io_error("sync selection staging file", &temporary, &error))?;
        #[cfg(test)]
        fail_before_selection()?;
        if let Ok(metadata) = fs::symlink_metadata(path)
            && (metadata.file_type().is_symlink() || !metadata.is_file())
        {
            return Err(invalid_at(
                operation,
                path,
                "selection must be a regular file",
            ));
        }
        fs::rename(&temporary, path).map_err(|error| io_error(operation, path, &error))?;
        sync_directory(parent)
    })()
}

fn unique_temporary_path(parent: &Path, target: &Path) -> PathBuf {
    use std::sync::atomic::{AtomicU64, Ordering};
    static SEQUENCE: AtomicU64 = AtomicU64::new(0);
    let sequence = SEQUENCE.fetch_add(1, Ordering::Relaxed);
    let name = target.file_name().map_or_else(
        || "object".into(),
        |value| value.to_string_lossy().into_owned(),
    );
    parent.join(format!(
        "{TEMP_PREFIX}{}-{}-{}",
        std::process::id(),
        sequence,
        name
    ))
}

fn sync_directory(path: &Path) -> Result<(), MachineError> {
    crate::sync_directory(path)
        .map_err(|error| io_error("sync chunk store directory", path, &error))
}

fn invalid(message: impl Into<String>) -> MachineError {
    MachineError::new(ErrorKind::InvalidInput, message, false)
}

fn invalid_at(
    operation: impl Into<String>,
    path: &Path,
    message: impl Into<String>,
) -> MachineError {
    invalid(format!(
        "{} {}: {}",
        operation.into(),
        path.display(),
        message.into()
    ))
    .with_detail("path", path.display().to_string())
}

fn not_found(kind: &str) -> MachineError {
    MachineError::new(ErrorKind::NotFound, format!("{kind} was not found"), true)
}

fn stale(message: impl Into<String>) -> MachineError {
    MachineError::new(ErrorKind::StaleState, message, true)
}

fn conflict(message: impl Into<String>) -> MachineError {
    MachineError::new(ErrorKind::Conflict, message, false)
}

fn internal(message: impl Into<String>) -> MachineError {
    MachineError::new(ErrorKind::Internal, message, true)
}

fn io_error(operation: impl Into<String>, path: &Path, error: &io::Error) -> MachineError {
    let kind = match error.kind() {
        io::ErrorKind::NotFound => ErrorKind::NotFound,
        io::ErrorKind::InvalidData | io::ErrorKind::InvalidInput => ErrorKind::InvalidInput,
        io::ErrorKind::AlreadyExists => ErrorKind::Conflict,
        _ => ErrorKind::Internal,
    };
    MachineError::new(
        kind,
        format!("{} {}: {error}", operation.into(), path.display()),
        !matches!(kind, ErrorKind::InvalidInput | ErrorKind::Conflict),
    )
    .with_detail("path", path.display().to_string())
}

#[cfg(test)]
struct AuthorityReplacement {
    target: PathBuf,
    replacements: Vec<Vec<u8>>,
    next: usize,
}

#[cfg(test)]
thread_local! {
    static FAIL_BEFORE_SELECTION: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static REPLACE_AUTHORITY_AFTER_METADATA: std::cell::RefCell<Option<AuthorityReplacement>> = const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
fn replace_authority_after_metadata(path: &Path) -> Result<(), MachineError> {
    REPLACE_AUTHORITY_AFTER_METADATA.with(|replacement| {
        let action = {
            let mut replacement = replacement.borrow_mut();
            let Some(AuthorityReplacement {
                target,
                replacements,
                next,
            }) = replacement.as_mut()
            else {
                return Ok(());
            };
            if target != path {
                return Ok(());
            }
            let bytes = replacements[*next].clone();
            if replacements.len() == 1 {
                replacement
                    .take()
                    .map(|replacement| (replacement.target, bytes))
            } else {
                *next = (*next + 1) % replacements.len();
                Some((target.clone(), bytes))
            }
        };
        if let Some((target, bytes)) = action {
            atomic_replace(&target, &bytes, "replace selected snapshot")
        } else {
            Ok(())
        }
    })
}

#[cfg(test)]
fn fail_before_selection() -> Result<(), MachineError> {
    FAIL_BEFORE_SELECTION.with(|fail| {
        if fail.replace(false) {
            Err(internal("simulated interruption before manifest selection"))
        } else {
            Ok(())
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use elements_schema::{
        ChunkItem, ProjectId, SnapshotAuthority, SnapshotCompatibility, SnapshotCounts,
        SnapshotProvenance, V6Identity, compute_snapshot_root_witness,
    };
    use serde_json::json;
    use std::{
        collections::BTreeMap,
        sync::{Arc, Barrier},
        thread,
    };

    fn id(value: &str) -> V6Identity {
        V6Identity::new(value).unwrap()
    }

    fn chunk(dataset: SnapshotDatasetKind, key: &str) -> ContentChunk {
        let items = vec![ChunkItem {
            order_key: key.into(),
            value: json!({"key": key}),
        }];
        let bytes = elements_schema::canonical_chunk_bytes(&items).unwrap();
        ContentChunk {
            schema_version: elements_schema::CONTENT_CHUNK_SCHEMA_VERSION.into(),
            record_type: elements_schema::CONTENT_CHUNK_RECORD_TYPE.into(),
            chunk_id: id(&format!("chunk:{key}")),
            dataset,
            encoding: elements_schema::CANONICAL_CHUNK_ENCODING.into(),
            item_count: 1,
            relationship_count: 0,
            root_count: 0,
            revision_count: 0,
            byte_count: bytes.len() as u64,
            first_order_key: key.into(),
            last_order_key: key.into(),
            content_witness: elements_schema::compute_content_chunk_witness(&items).unwrap(),
            items,
        }
    }

    fn manifest(chunk: &ContentChunk) -> SnapshotManifest {
        let reference = ChunkReference {
            ordinal: 0,
            chunk_id: chunk.chunk_id.clone(),
            content_witness: chunk.content_witness.clone(),
            first_order_key: chunk.first_order_key.clone(),
            last_order_key: chunk.last_order_key.clone(),
            item_count: chunk.item_count,
            relationship_count: 0,
            root_count: 0,
            revision_count: 0,
            byte_count: chunk.byte_count,
        };
        let mut value = SnapshotManifest {
            schema_version: elements_schema::SNAPSHOT_MANIFEST_SCHEMA_VERSION.into(),
            record_type: elements_schema::SNAPSHOT_MANIFEST_RECORD_TYPE.into(),
            manifest_id: id("manifest:one"),
            snapshot_id: id("snapshot:one"),
            project_id: ProjectId::new("project:test").unwrap(),
            dataset: chunk.dataset,
            authority: match chunk.dataset {
                SnapshotDatasetKind::Intent => SnapshotAuthority::DeclaredIntent,
                SnapshotDatasetKind::Structure => SnapshotAuthority::ObservedStructure,
            },
            parent_snapshot: None,
            root_witness: ContentWitness::new(format!("sha256:{}", "0".repeat(64))).unwrap(),
            counts: SnapshotCounts {
                item_count: 1,
                byte_count: chunk.byte_count,
                chunk_count: 1,
                ..SnapshotCounts::default()
            },
            chunks: vec![reference],
            provenance: SnapshotProvenance {
                producer_id: id("producer:test"),
                producer_version: id("version:1"),
                created_at: id("time:now"),
                input_witnesses: BTreeMap::new(),
            },
            compatibility: SnapshotCompatibility {
                reader_schema_version: "1.0".into(),
                export_formats: vec![],
                features: vec![],
            },
            quotas: SnapshotQuotas::default(),
            extensions: BTreeMap::new(),
        };
        value.root_witness = compute_snapshot_root_witness(&value).unwrap();
        value
    }

    #[test]
    fn writes_deduplicated_chunks_and_reopens() {
        let root = tempfile::tempdir().unwrap();
        let store = ChunkedSnapshotStore::open(root.path()).unwrap();
        let value = chunk(SnapshotDatasetKind::Intent, "a");
        store.put_chunk(&value).unwrap();
        store.put_chunk(&value).unwrap();
        assert_eq!(
            store
                .read_chunk(SnapshotDatasetKind::Intent, &value.content_witness)
                .unwrap(),
            value
        );
        let reopened = ChunkedSnapshotStore::open(root.path()).unwrap();
        assert_eq!(
            reopened
                .read_chunk(SnapshotDatasetKind::Intent, &value.content_witness)
                .unwrap(),
            value
        );
    }

    #[test]
    fn stale_cas_and_interruption_preserve_previous_selection() {
        let root = tempfile::tempdir().unwrap();
        let store = ChunkedSnapshotStore::open(root.path()).unwrap();
        let first_chunk = chunk(SnapshotDatasetKind::Intent, "a");
        let first = manifest(&first_chunk);
        store
            .publish_snapshot_with_chunks(&first, &[first_chunk], None)
            .unwrap();
        let error = store.publish_snapshot(&first, None).unwrap_err();
        assert_eq!(error.kind, ErrorKind::StaleState);
        store
            .publish_snapshot(&first, Some(&first.root_witness))
            .unwrap();
        FAIL_BEFORE_SELECTION.with(|fail| fail.set(true));
        let error = store
            .publish_snapshot(&first, Some(&first.root_witness))
            .unwrap_err();
        assert_eq!(error.kind, ErrorKind::Internal);
        assert_eq!(
            store
                .selected_manifest(SnapshotDatasetKind::Intent)
                .unwrap()
                .unwrap(),
            first
        );
    }

    #[test]
    fn selected_reader_retries_atomic_selection_replacement_during_open() {
        let root = tempfile::tempdir().unwrap();
        let store = ChunkedSnapshotStore::open(root.path()).unwrap();
        let first_chunk = chunk(SnapshotDatasetKind::Intent, "first");
        let first = manifest(&first_chunk);
        store
            .publish_snapshot_with_chunks(&first, &[first_chunk], None)
            .unwrap();

        let second_chunk = chunk(SnapshotDatasetKind::Intent, "second");
        let mut second = manifest(&second_chunk);
        second.manifest_id = id("manifest:replacement-with-a-longer-id");
        second.snapshot_id = id("snapshot:replacement-with-a-longer-id");
        second.root_witness = compute_snapshot_root_witness(&second).unwrap();
        store.put_chunk(&second_chunk).unwrap();
        store.put_manifest(&second).unwrap();
        let replacement = SelectedManifest {
            schema_version: CHUNKED_SNAPSHOT_STORE_SCHEMA_VERSION.into(),
            record_type: "selected_snapshot".into(),
            dataset: SnapshotDatasetKind::Intent,
            manifest_id: second.manifest_id.clone(),
            root_witness: second.root_witness.clone(),
        };
        let selection_path = store.selection_path(SnapshotDatasetKind::Intent);
        REPLACE_AUTHORITY_AFTER_METADATA.with(|slot| {
            *slot.borrow_mut() = Some(AuthorityReplacement {
                target: selection_path.clone(),
                replacements: vec![serde_json::to_vec(&replacement).unwrap()],
                next: 0,
            });
        });

        let selected = store
            .selected_manifest(SnapshotDatasetKind::Intent)
            .unwrap()
            .unwrap();
        assert_eq!(selected, second);
        assert!(REPLACE_AUTHORITY_AFTER_METADATA.with(|slot| slot.borrow().is_none()));
    }

    #[test]
    fn selected_reader_returns_recoverable_conflict_after_bounded_retries() {
        let root = tempfile::tempdir().unwrap();
        let store = ChunkedSnapshotStore::open(root.path()).unwrap();
        let first_chunk = chunk(SnapshotDatasetKind::Intent, "first");
        let first = manifest(&first_chunk);
        store
            .publish_snapshot_with_chunks(&first, &[first_chunk], None)
            .unwrap();

        let second_chunk = chunk(SnapshotDatasetKind::Intent, "second");
        let mut second = manifest(&second_chunk);
        second.manifest_id = id("manifest:replacement-with-a-longer-id");
        second.snapshot_id = id("snapshot:replacement-with-a-longer-id");
        second.root_witness = compute_snapshot_root_witness(&second).unwrap();
        store.put_chunk(&second_chunk).unwrap();
        store.put_manifest(&second).unwrap();

        let first_selection = SelectedManifest {
            schema_version: CHUNKED_SNAPSHOT_STORE_SCHEMA_VERSION.into(),
            record_type: "selected_snapshot".into(),
            dataset: SnapshotDatasetKind::Intent,
            manifest_id: first.manifest_id.clone(),
            root_witness: first.root_witness.clone(),
        };
        let second_selection = SelectedManifest {
            schema_version: CHUNKED_SNAPSHOT_STORE_SCHEMA_VERSION.into(),
            record_type: "selected_snapshot".into(),
            dataset: SnapshotDatasetKind::Intent,
            manifest_id: second.manifest_id.clone(),
            root_witness: second.root_witness.clone(),
        };
        let selection_path = store.selection_path(SnapshotDatasetKind::Intent);
        REPLACE_AUTHORITY_AFTER_METADATA.with(|slot| {
            *slot.borrow_mut() = Some(AuthorityReplacement {
                target: selection_path,
                replacements: vec![
                    serde_json::to_vec(&second_selection).unwrap(),
                    serde_json::to_vec(&first_selection).unwrap(),
                ],
                next: 0,
            });
        });

        let error = store
            .selected_manifest(SnapshotDatasetKind::Intent)
            .unwrap_err();
        assert_eq!(error.kind, ErrorKind::Conflict);
        assert!(error.recoverable);
        assert_eq!(
            error.details.get("selection_changed_while_opening"),
            Some(&"true".to_string())
        );
        REPLACE_AUTHORITY_AFTER_METADATA.with(|slot| *slot.borrow_mut() = None);
    }

    #[test]
    fn selected_reader_rejects_malformed_selection_and_witness_mismatch() {
        let root = tempfile::tempdir().unwrap();
        let store = ChunkedSnapshotStore::open(root.path()).unwrap();
        let value = chunk(SnapshotDatasetKind::Intent, "selected");
        let manifest = manifest(&value);
        store
            .publish_snapshot_with_chunks(&manifest, &[value], None)
            .unwrap();
        let selection_path = store.selection_path(SnapshotDatasetKind::Intent);

        fs::write(&selection_path, b"not json").unwrap();
        let malformed = store
            .selected_manifest(SnapshotDatasetKind::Intent)
            .unwrap_err();
        assert_eq!(malformed.kind, ErrorKind::InvalidInput);

        let mismatched = SelectedManifest {
            schema_version: CHUNKED_SNAPSHOT_STORE_SCHEMA_VERSION.into(),
            record_type: "selected_snapshot".into(),
            dataset: SnapshotDatasetKind::Intent,
            manifest_id: manifest.manifest_id.clone(),
            root_witness: ContentWitness::new(format!("sha256:{}", "f".repeat(64))).unwrap(),
        };
        fs::write(&selection_path, serde_json::to_vec(&mismatched).unwrap()).unwrap();
        let mismatch = store
            .selected_manifest(SnapshotDatasetKind::Intent)
            .unwrap_err();
        assert_eq!(mismatch.kind, ErrorKind::InvalidInput);
    }

    #[cfg(unix)]
    #[test]
    fn selected_reader_rejects_selection_symlinks() {
        let root = tempfile::tempdir().unwrap();
        let store = ChunkedSnapshotStore::open(root.path()).unwrap();
        let selection_path = store.selection_path(SnapshotDatasetKind::Intent);
        let target = root.path().join("selection-target.json");
        fs::write(&target, b"{}").unwrap();
        std::os::unix::fs::symlink(&target, &selection_path).unwrap();

        let error = store
            .selected_manifest(SnapshotDatasetKind::Intent)
            .unwrap_err();
        assert_eq!(error.kind, ErrorKind::InvalidInput);
        assert!(error.message.contains("must not be a symlink"));
    }

    #[test]
    fn missing_chunk_and_digest_mismatch_are_typed_errors() {
        let root = tempfile::tempdir().unwrap();
        let store = ChunkedSnapshotStore::open(root.path()).unwrap();
        let value = chunk(SnapshotDatasetKind::Intent, "a");
        let error = store
            .read_chunk(SnapshotDatasetKind::Intent, &value.content_witness)
            .unwrap_err();
        assert_eq!(error.kind, ErrorKind::NotFound);
        store.put_chunk(&value).unwrap();
        let path = store.chunk_path(SnapshotDatasetKind::Intent, &value.content_witness);
        fs::write(path, br"{}").unwrap();
        let error = store
            .read_chunk(SnapshotDatasetKind::Intent, &value.content_witness)
            .unwrap_err();
        assert_eq!(error.kind, ErrorKind::InvalidInput);
    }

    #[test]
    fn concurrent_readers_observe_complete_selected_manifests() {
        let root = tempfile::tempdir().unwrap();
        let store = Arc::new(ChunkedSnapshotStore::open(root.path()).unwrap());
        let value = chunk(SnapshotDatasetKind::Intent, "a");
        let current = manifest(&value);
        store
            .publish_snapshot_with_chunks(&current, &[value], None)
            .unwrap();
        let barrier = Arc::new(Barrier::new(5));
        let readers = (0..4)
            .map(|_| {
                let store = Arc::clone(&store);
                let barrier = Arc::clone(&barrier);
                thread::spawn(move || {
                    barrier.wait();
                    for _ in 0..20 {
                        assert!(
                            store
                                .selected_manifest(SnapshotDatasetKind::Intent)
                                .unwrap()
                                .is_some()
                        );
                    }
                })
            })
            .collect::<Vec<_>>();
        barrier.wait();
        for reader in readers {
            reader.join().unwrap();
        }
    }
}
