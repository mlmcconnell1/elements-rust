//! Bounded, resumable ingestion for request-sized NDJSON artifacts.
//!
//! Uploads are deliberately kept outside the selected snapshot authority. A
//! caller receives only a content-addressed [`BulkArtifactHandle`] after an
//! exact manifest has been validated and the final artifact has been made
//! durable. Handles contain no filesystem path, so CLI and session envelopes
//! can pass large inputs without granting path discovery or authority access.
#![allow(clippy::missing_errors_doc)]

use std::{
    fmt::Write as _,
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    path::{Path, PathBuf},
    time::Duration,
};

use elements_schema::{
    BULK_ARTIFACT_HANDLE_RECORD_TYPE, BULK_ARTIFACT_HANDLE_SCHEMA_VERSION,
    BULK_ARTIFACT_MANIFEST_RECORD_TYPE, BULK_ARTIFACT_MANIFEST_SCHEMA_VERSION,
    BULK_ARTIFACT_NDJSON_ENCODING, BulkArtifactChunkReference, BulkArtifactHandle,
    BulkArtifactLimits, BulkArtifactManifest, ContentWitness, compute_bulk_artifact_chunk_witness,
    validate_bulk_artifact_manifest,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{ErrorKind, MachineError};

/// The artifact subtree is separate from selected intent/structure manifests.
pub const DEFAULT_BULK_ARTIFACT_STORE: &str = ".elements/bulk-artifacts";
pub const MAX_UPLOAD_STATE_BYTES: usize = 1024 * 1024;
const UPLOAD_STATE_SCHEMA_VERSION: &str = "elements.bulk-upload-state/1.0";
const ARTIFACTS_DIRECTORY: &str = "artifacts";
const UPLOADS_DIRECTORY: &str = "uploads";
const CHUNKS_DIRECTORY: &str = "chunks";
const TEMP_PREFIX: &str = ".elements-bulk-";

/// Request metadata fixed for the lifetime of one upload.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct BulkUploadRequest {
    pub upload_id: elements_schema::V6Identity,
    pub artifact_id: elements_schema::V6Identity,
    pub scope_id: elements_schema::V6Identity,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_content_witness: Option<ContentWitness>,
    pub limits: BulkArtifactLimits,
}

impl BulkUploadRequest {
    fn validate(&self) -> Result<(), MachineError> {
        let limits = self.limits;
        if limits.max_artifact_bytes == 0
            || limits.max_chunk_bytes == 0
            || limits.max_line_bytes == 0
            || limits.max_chunks == 0
            || limits.max_chunk_bytes > limits.max_artifact_bytes
        {
            return Err(
                invalid("bulk upload limits must be positive and internally consistent")
                    .with_detail("input_category", "bulk_upload_limits"),
            );
        }
        Ok(())
    }
}

/// A candidate returned for inspection. This API never removes an upload.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct UploadCleanupCandidate {
    pub upload_id: elements_schema::V6Identity,
    pub byte_count: u64,
    pub finalized: bool,
    pub age_seconds: u64,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct UploadState {
    schema_version: String,
    request: BulkUploadRequest,
    chunks: Vec<BulkArtifactChunkReference>,
    finalized: Option<BulkArtifactHandle>,
}

/// Repository-authorized storage for complete artifacts and incomplete upload
/// state. It has no discovery method that accepts a caller-provided path.
#[derive(Clone, Debug)]
pub struct BulkArtifactStore {
    root: PathBuf,
}

/// A resumable upload whose chunks are validated and durably staged one at a
/// time. The upload remains unselected until [`BulkUpload::finalize`].
#[derive(Clone, Debug)]
pub struct BulkUpload {
    store: BulkArtifactStore,
    state: UploadState,
}

impl BulkArtifactStore {
    /// Opens the exact artifact root authorized by the owning repository or
    /// session. The path is used only to establish that authorization; it is
    /// never accepted from a serialized artifact handle.
    pub fn open(root: impl AsRef<Path>) -> Result<Self, MachineError> {
        let root = root.as_ref().to_path_buf();
        fs::create_dir_all(root.join(ARTIFACTS_DIRECTORY).join("manifests"))
            .map_err(|error| io_error("create bulk artifact manifest directory", &root, &error))?;
        fs::create_dir_all(root.join(ARTIFACTS_DIRECTORY).join(CHUNKS_DIRECTORY))
            .map_err(|error| io_error("create bulk artifact chunk directory", &root, &error))?;
        fs::create_dir_all(root.join(UPLOADS_DIRECTORY))
            .map_err(|error| io_error("create bulk upload directory", &root, &error))?;
        Ok(Self { root })
    }

    /// Starts a new upload or reopens the same request after interruption.
    /// Reusing an upload ID with different request metadata is a conflict.
    pub fn begin_upload(&self, request: BulkUploadRequest) -> Result<BulkUpload, MachineError> {
        request.validate()?;
        let directory = self.upload_path(&request.upload_id);
        let state_path = directory.join("state.json");
        if state_path.exists() {
            let state = read_state(&state_path)?;
            if state.schema_version != UPLOAD_STATE_SCHEMA_VERSION || state.request != request {
                return Err(conflict(
                    "bulk upload ID is already bound to another request",
                ));
            }
            validate_state(&state)?;
            return Ok(BulkUpload {
                store: self.clone(),
                state,
            });
        }
        fs::create_dir_all(directory.join(CHUNKS_DIRECTORY)).map_err(|error| {
            io_error("create bulk upload staging directory", &directory, &error)
        })?;
        let state = UploadState {
            schema_version: UPLOAD_STATE_SCHEMA_VERSION.into(),
            request,
            chunks: Vec::new(),
            finalized: None,
        };
        write_state(&state_path, &state)?;
        Ok(BulkUpload {
            store: self.clone(),
            state,
        })
    }

    /// Reopens one exact upload ID without accepting a filesystem locator.
    pub fn resume_upload(
        &self,
        upload_id: &elements_schema::V6Identity,
    ) -> Result<BulkUpload, MachineError> {
        let state_path = self.upload_path(upload_id).join("state.json");
        let state = read_state(&state_path)?;
        if state.schema_version != UPLOAD_STATE_SCHEMA_VERSION
            || state.request.upload_id != *upload_id
        {
            return Err(invalid("bulk upload state has an unsupported shape"));
        }
        validate_state(&state)?;
        Ok(BulkUpload {
            store: self.clone(),
            state,
        })
    }

    /// Lists old staged uploads for an explicit caller review. No cleanup or
    /// deletion is performed implicitly.
    pub fn cleanup_candidates(
        &self,
        minimum_age: Duration,
    ) -> Result<Vec<UploadCleanupCandidate>, MachineError> {
        let mut candidates = Vec::new();
        let entries = fs::read_dir(self.root.join(UPLOADS_DIRECTORY))
            .map_err(|error| io_error("list bulk uploads", &self.root, &error))?;
        for entry in entries {
            let entry =
                entry.map_err(|error| io_error("read bulk upload entry", &self.root, &error))?;
            let path = entry.path();
            let Some(state_name) = path.file_name() else {
                continue;
            };
            if !path.is_dir() || state_name.to_string_lossy().starts_with('.') {
                continue;
            }
            let state_path = path.join("state.json");
            let Ok(state) = read_state(&state_path) else {
                continue;
            };
            let modified = fs::metadata(&state_path)
                .and_then(|metadata| metadata.modified())
                .map_err(|error| io_error("inspect bulk upload age", &state_path, &error))?;
            let age = modified.elapsed().unwrap_or_default();
            if age < minimum_age {
                continue;
            }
            candidates.push(UploadCleanupCandidate {
                upload_id: state.request.upload_id,
                byte_count: state.chunks.iter().map(|chunk| chunk.byte_count).sum(),
                finalized: state.finalized.is_some(),
                age_seconds: age.as_secs(),
            });
        }
        candidates.sort_by(|left, right| left.upload_id.cmp(&right.upload_id));
        Ok(candidates)
    }

    /// Reads and validates the exact manifest named by a path-free handle.
    pub fn read_manifest(
        &self,
        handle: &BulkArtifactHandle,
    ) -> Result<BulkArtifactManifest, MachineError> {
        validate_handle(handle)?;
        let path = self.manifest_path(&handle.manifest_id);
        let bytes = read_bounded(&path, MAX_UPLOAD_STATE_BYTES, "bulk artifact manifest")?;
        let manifest = serde_json::from_slice::<BulkArtifactManifest>(&bytes).map_err(|error| {
            invalid_at("decode bulk artifact manifest", &path, error.to_string())
        })?;
        validate_manifest(&manifest)?;
        if manifest.handle() != *handle {
            return Err(invalid("bulk artifact handle does not match its manifest"));
        }
        self.verify_artifact(&manifest)?;
        Ok(manifest)
    }

    /// Opens a verified artifact stream. The returned file is addressed only
    /// by the already validated content witness from the handle.
    pub fn open_artifact(&self, handle: &BulkArtifactHandle) -> Result<File, MachineError> {
        let manifest = self.read_manifest(handle)?;
        let path = self.artifact_path(&manifest.content_witness);
        let metadata = fs::symlink_metadata(&path)
            .map_err(|error| io_error("inspect bulk artifact", &path, &error))?;
        if metadata.file_type().is_symlink() || !metadata.is_file() {
            return Err(invalid_at(
                "open bulk artifact",
                &path,
                "must be a regular file",
            ));
        }
        File::open(&path).map_err(|error| io_error("open bulk artifact", &path, &error))
    }

    fn upload_path(&self, upload_id: &elements_schema::V6Identity) -> PathBuf {
        self.root
            .join(UPLOADS_DIRECTORY)
            .join(filename_token(upload_id.as_str()))
    }

    fn staged_chunk_path(&self, upload_id: &elements_schema::V6Identity, ordinal: u64) -> PathBuf {
        self.upload_path(upload_id)
            .join(CHUNKS_DIRECTORY)
            .join(format!("{ordinal:020}.ndjson"))
    }

    fn artifact_path(&self, witness: &ContentWitness) -> PathBuf {
        self.root
            .join(ARTIFACTS_DIRECTORY)
            .join(CHUNKS_DIRECTORY)
            .join(format!(
                "{}.ndjson",
                witness.as_str().trim_start_matches("sha256:")
            ))
    }

    fn manifest_path(&self, manifest_id: &elements_schema::V6Identity) -> PathBuf {
        self.root
            .join(ARTIFACTS_DIRECTORY)
            .join("manifests")
            .join(format!("{}.json", filename_token(manifest_id.as_str())))
    }

    fn verify_artifact(&self, manifest: &BulkArtifactManifest) -> Result<(), MachineError> {
        let path = self.artifact_path(&manifest.content_witness);
        let metadata = fs::symlink_metadata(&path)
            .map_err(|error| io_error("inspect bulk artifact", &path, &error))?;
        if metadata.file_type().is_symlink() || !metadata.is_file() {
            return Err(invalid_at(
                "inspect bulk artifact",
                &path,
                "must be a regular file",
            ));
        }
        if metadata.len() != manifest.byte_count {
            return Err(conflict(
                "bulk artifact byte count changed after publication",
            ));
        }
        let mut file =
            File::open(&path).map_err(|error| io_error("open bulk artifact", &path, &error))?;
        let witness = digest_file(
            &mut file,
            elements_schema::BULK_ARTIFACT_WITNESS_DOMAIN,
            "bulk artifact",
        )?;
        if witness != manifest.content_witness {
            return Err(invalid(
                "bulk artifact content witness does not match its manifest",
            ));
        }
        Ok(())
    }
}

impl BulkUpload {
    #[must_use]
    pub fn request(&self) -> &BulkUploadRequest {
        &self.state.request
    }

    #[must_use]
    pub fn chunks(&self) -> &[BulkArtifactChunkReference] {
        &self.state.chunks
    }

    /// Adds one complete, newline-terminated NDJSON chunk. Replaying the same
    /// ordinal and bytes is idempotent; a different replay is a conflict.
    pub fn append_chunk(&mut self, ordinal: u64, bytes: &[u8]) -> Result<(), MachineError> {
        if self.state.finalized.is_some() {
            return Err(conflict("cannot append to a finalized bulk upload"));
        }
        let reference = validate_ndjson_chunk(bytes, &self.state.request.limits)?;
        let reference = BulkArtifactChunkReference {
            ordinal,
            ..reference
        };
        if ordinal < self.state.chunks.len() as u64 {
            let existing = self
                .store
                .staged_chunk_path(&self.state.request.upload_id, ordinal);
            let current = read_bounded(
                &existing,
                usize_limit(
                    self.state.request.limits.max_chunk_bytes,
                    "staged bulk chunk",
                )?,
                "staged bulk chunk",
            )?;
            if current == bytes {
                return Ok(());
            }
            return Err(conflict("bulk chunk replay has different bytes"));
        }
        if ordinal != self.state.chunks.len() as u64 {
            return Err(invalid("bulk chunks must be appended in ordinal order"));
        }
        if ordinal >= self.state.request.limits.max_chunks {
            return Err(quota("bulk upload chunk quota exceeded"));
        }
        let current_bytes: u64 = self.state.chunks.iter().map(|chunk| chunk.byte_count).sum();
        let total = current_bytes
            .checked_add(reference.byte_count)
            .ok_or_else(|| quota("bulk upload byte count overflow"))?;
        if total > self.state.request.limits.max_artifact_bytes {
            return Err(quota("bulk upload artifact byte quota exceeded"));
        }
        let path = self
            .store
            .staged_chunk_path(&self.state.request.upload_id, ordinal);
        install_immutable(
            &path,
            bytes,
            usize_limit(
                self.state.request.limits.max_chunk_bytes,
                "staged bulk chunk",
            )?,
            "staged bulk chunk",
        )?;
        self.state.chunks.push(reference);
        write_state(
            &self
                .store
                .upload_path(&self.state.request.upload_id)
                .join("state.json"),
            &self.state,
        )
    }

    /// Splits an arbitrary reader into bounded, complete NDJSON chunks while
    /// retaining only one input line and one bounded chunk in memory.
    ///
    /// A retry must replay the input from its beginning. Any chunks already
    /// staged by an interrupted attempt are matched by ordinal and bytes via
    /// [`Self::append_chunk`], making an exact replay idempotent while making
    /// divergent replay a conflict. Once finalized, an exact replay is still
    /// accepted, but it is compared without modifying any immutable state.
    pub fn ingest<R: Read>(&mut self, reader: R) -> Result<(), MachineError> {
        let staged_prefix_len = self.state.chunks.len() as u64;
        let finalized = self.state.finalized.is_some();
        let limits = self.state.request.limits;
        let ordinal = stream_chunks(reader, &limits, |ordinal, chunk| {
            if finalized {
                self.verify_replayed_chunk(ordinal, chunk)
            } else {
                self.append_chunk(ordinal, chunk)
            }
        })?;
        if finalized && ordinal != staged_prefix_len {
            return Err(conflict(
                "bulk ingest replay ended before all staged chunks were matched",
            ));
        }
        if !finalized && ordinal < staged_prefix_len {
            return Err(conflict(
                "bulk ingest replay ended before all staged chunks were matched",
            ));
        }
        Ok(())
    }

    fn verify_replayed_chunk(&self, ordinal: u64, bytes: &[u8]) -> Result<(), MachineError> {
        let Some(index) = usize::try_from(ordinal).ok() else {
            return Err(conflict("bulk ingest replay contains additional chunks"));
        };
        let Some(_) = self.state.chunks.get(index) else {
            return Err(conflict("bulk ingest replay contains additional chunks"));
        };
        let path = self
            .store
            .staged_chunk_path(&self.state.request.upload_id, ordinal);
        let current = read_bounded(
            &path,
            usize_limit(
                self.state.request.limits.max_chunk_bytes,
                "staged bulk chunk",
            )?,
            "staged bulk chunk",
        )?;
        if current == bytes {
            Ok(())
        } else {
            Err(conflict("bulk chunk replay has different bytes"))
        }
    }

    /// Builds the exact manifest for the currently staged chunks.
    pub fn manifest(
        &self,
        manifest_id: elements_schema::V6Identity,
    ) -> Result<BulkArtifactManifest, MachineError> {
        let (byte_count, line_count, content_witness) = self.digest_staged_chunks()?;
        Ok(BulkArtifactManifest {
            schema_version: BULK_ARTIFACT_MANIFEST_SCHEMA_VERSION.into(),
            record_type: BULK_ARTIFACT_MANIFEST_RECORD_TYPE.into(),
            manifest_id,
            artifact_id: self.state.request.artifact_id.clone(),
            scope_id: self.state.request.scope_id.clone(),
            encoding: BULK_ARTIFACT_NDJSON_ENCODING.into(),
            content_witness,
            byte_count,
            line_count,
            chunks: self.state.chunks.clone(),
            limits: self.state.request.limits,
        })
    }

    /// Finalizes through the caller-supplied exact manifest and returns a
    /// path-free content-addressed handle. All final objects are immutable.
    pub fn finalize(
        &mut self,
        manifest: &BulkArtifactManifest,
    ) -> Result<BulkArtifactHandle, MachineError> {
        if let Some(handle) = &self.state.finalized {
            if handle == &manifest.handle() {
                return Ok(handle.clone());
            }
            return Err(conflict(
                "bulk upload was already finalized by another manifest",
            ));
        }
        validate_manifest(manifest)?;
        if manifest.artifact_id != self.state.request.artifact_id
            || manifest.scope_id != self.state.request.scope_id
            || manifest.limits != self.state.request.limits
            || manifest.chunks != self.state.chunks
        {
            return Err(conflict(
                "bulk manifest does not exactly describe this upload",
            ));
        }
        let (byte_count, line_count, witness) = self.digest_staged_chunks()?;
        if manifest.byte_count != byte_count
            || manifest.line_count != line_count
            || manifest.content_witness != witness
        {
            return Err(invalid(
                "bulk manifest digest or counts do not match staged chunks",
            ));
        }
        if self
            .state
            .request
            .expected_content_witness
            .as_ref()
            .is_some_and(|expected| expected != &witness)
        {
            return Err(invalid("bulk artifact has the wrong content witness"));
        }
        let artifact_path = self.store.artifact_path(&witness);
        install_artifact(&self.store, &artifact_path, &self.state)?;
        let manifest_bytes = serde_json::to_vec(manifest)
            .map_err(|error| internal(format!("encode bulk artifact manifest: {error}")))?;
        install_immutable(
            &self.store.manifest_path(&manifest.manifest_id),
            &manifest_bytes,
            MAX_UPLOAD_STATE_BYTES,
            "bulk artifact manifest",
        )?;
        let handle = manifest.handle();
        self.state.finalized = Some(handle.clone());
        write_state(
            &self
                .store
                .upload_path(&self.state.request.upload_id)
                .join("state.json"),
            &self.state,
        )?;
        Ok(handle)
    }

    fn digest_staged_chunks(&self) -> Result<(u64, u64, ContentWitness), MachineError> {
        let mut hasher = Sha256::new();
        hasher.update(elements_schema::BULK_ARTIFACT_WITNESS_DOMAIN);
        let mut byte_count = 0_u64;
        let mut line_count = 0_u64;
        for reference in &self.state.chunks {
            let path = self
                .store
                .staged_chunk_path(&self.state.request.upload_id, reference.ordinal);
            let mut file = File::open(&path)
                .map_err(|error| io_error("open staged bulk chunk", &path, &error))?;
            let mut chunk_hasher = Sha256::new();
            chunk_hasher.update(elements_schema::BULK_ARTIFACT_CHUNK_WITNESS_DOMAIN);
            let mut buffer = [0_u8; 8 * 1024];
            let mut observed_bytes = 0_u64;
            loop {
                let count = file
                    .read(&mut buffer)
                    .map_err(|error| io_error("read staged bulk chunk", &path, &error))?;
                if count == 0 {
                    break;
                }
                observed_bytes = observed_bytes.saturating_add(count as u64);
                chunk_hasher.update(&buffer[..count]);
                hasher.update(&buffer[..count]);
            }
            if observed_bytes != reference.byte_count {
                return Err(conflict("staged bulk chunk byte count changed"));
            }
            let observed = ContentWitness::new(format!("sha256:{:x}", chunk_hasher.finalize()))
                .expect("SHA-256 digest is valid");
            if observed != reference.content_witness {
                return Err(invalid("staged bulk chunk witness changed"));
            }
            byte_count = byte_count.saturating_add(reference.byte_count);
            line_count = line_count.saturating_add(reference.line_count);
        }
        Ok((
            byte_count,
            line_count,
            ContentWitness::new(format!("sha256:{:x}", hasher.finalize()))
                .expect("SHA-256 digest is valid"),
        ))
    }
}

fn stream_chunks<R: Read>(
    mut reader: R,
    limits: &BulkArtifactLimits,
    mut visit: impl FnMut(u64, &[u8]) -> Result<(), MachineError>,
) -> Result<u64, MachineError> {
    let mut read_buffer = [0_u8; 16 * 1024];
    let mut line = Vec::new();
    let mut chunk = Vec::new();
    let mut ordinal = 0_u64;
    loop {
        let count = reader
            .read(&mut read_buffer)
            .map_err(|error| io_error("read bulk NDJSON", Path::new("<stream>"), &error))?;
        if count == 0 {
            break;
        }
        for byte in &read_buffer[..count] {
            line.push(*byte);
            if line.len() as u64 > limits.max_line_bytes {
                return Err(quota("bulk NDJSON line quota exceeded"));
            }
            if *byte == b'\n' {
                if !chunk.is_empty()
                    && chunk.len() as u64 + line.len() as u64 > limits.max_chunk_bytes
                {
                    visit(ordinal, &chunk)?;
                    ordinal = ordinal
                        .checked_add(1)
                        .ok_or_else(|| quota("bulk ingest chunk ordinal overflow"))?;
                    chunk.clear();
                }
                chunk.extend_from_slice(&line);
                line.clear();
            }
        }
    }
    if !line.is_empty() {
        return Err(invalid("bulk NDJSON must end each record with LF"));
    }
    if !chunk.is_empty() {
        visit(ordinal, &chunk)?;
        ordinal = ordinal
            .checked_add(1)
            .ok_or_else(|| quota("bulk ingest chunk ordinal overflow"))?;
    }
    Ok(ordinal)
}

fn validate_ndjson_chunk(
    bytes: &[u8],
    limits: &BulkArtifactLimits,
) -> Result<BulkArtifactChunkReference, MachineError> {
    if bytes.is_empty() {
        return Err(invalid("bulk NDJSON chunks cannot be empty"));
    }
    if bytes.len() as u64 > limits.max_chunk_bytes {
        return Err(quota("bulk NDJSON chunk byte quota exceeded"));
    }
    let mut line_count = 0_u64;
    for line in bytes.split_inclusive(|byte| *byte == b'\n') {
        if !line.ends_with(b"\n") {
            return Err(invalid("bulk NDJSON chunk contains an incomplete line"));
        }
        if line.len() as u64 > limits.max_line_bytes {
            return Err(quota("bulk NDJSON line quota exceeded"));
        }
        let record = line.strip_suffix(b"\n").unwrap_or(line);
        let record = record.strip_suffix(b"\r").unwrap_or(record);
        if record.is_empty() || serde_json::from_slice::<serde_json::Value>(record).is_err() {
            return Err(invalid("bulk NDJSON chunk contains a malformed record"));
        }
        line_count += 1;
    }
    if !bytes.ends_with(b"\n") {
        return Err(invalid("bulk NDJSON chunks must end with LF"));
    }
    Ok(BulkArtifactChunkReference {
        ordinal: 0,
        content_witness: compute_bulk_artifact_chunk_witness(bytes),
        byte_count: bytes.len() as u64,
        line_count,
    })
}

fn validate_state(state: &UploadState) -> Result<(), MachineError> {
    state.request.validate()?;
    if state.chunks.iter().enumerate().any(|(index, chunk)| {
        chunk.ordinal != index as u64 || chunk.byte_count == 0 || chunk.line_count == 0
    }) {
        return Err(invalid(
            "bulk upload state contains invalid chunk ordinals or counts",
        ));
    }
    if state.chunks.len() as u64 > state.request.limits.max_chunks
        || state
            .chunks
            .iter()
            .map(|chunk| chunk.byte_count)
            .sum::<u64>()
            > state.request.limits.max_artifact_bytes
    {
        return Err(quota("bulk upload state exceeds its configured quota"));
    }
    Ok(())
}

fn validate_manifest(manifest: &BulkArtifactManifest) -> Result<(), MachineError> {
    let validation = validate_bulk_artifact_manifest(manifest);
    if validation.is_valid() {
        Ok(())
    } else {
        let issue = &validation.issues[0];
        Err(invalid(format!(
            "bulk artifact manifest validation failed: {}",
            issue.message
        )))
    }
}

fn validate_handle(handle: &BulkArtifactHandle) -> Result<(), MachineError> {
    if handle.schema_version != BULK_ARTIFACT_HANDLE_SCHEMA_VERSION
        || handle.record_type != BULK_ARTIFACT_HANDLE_RECORD_TYPE
    {
        return Err(invalid("bulk artifact handle has an unsupported schema"));
    }
    Ok(())
}

fn read_state(path: &Path) -> Result<UploadState, MachineError> {
    let bytes = read_bounded(path, MAX_UPLOAD_STATE_BYTES, "bulk upload state")?;
    serde_json::from_slice(&bytes)
        .map_err(|error| invalid_at("decode bulk upload state", path, error.to_string()))
}

fn write_state(path: &Path, state: &UploadState) -> Result<(), MachineError> {
    let bytes = serde_json::to_vec(state)
        .map_err(|error| internal(format!("encode bulk upload state: {error}")))?;
    install_replace(path, &bytes, MAX_UPLOAD_STATE_BYTES, "bulk upload state")
}

fn install_artifact(
    store: &BulkArtifactStore,
    path: &Path,
    state: &UploadState,
) -> Result<(), MachineError> {
    match fs::symlink_metadata(path) {
        Ok(metadata) => {
            if metadata.file_type().is_symlink() || !metadata.is_file() {
                return Err(conflict("bulk artifact address is not a regular file"));
            }
            let manifest = BulkArtifactManifest {
                schema_version: BULK_ARTIFACT_MANIFEST_SCHEMA_VERSION.into(),
                record_type: BULK_ARTIFACT_MANIFEST_RECORD_TYPE.into(),
                manifest_id: elements_schema::V6Identity::new("internal:artifact")
                    .expect("valid ID"),
                artifact_id: state.request.artifact_id.clone(),
                scope_id: state.request.scope_id.clone(),
                encoding: BULK_ARTIFACT_NDJSON_ENCODING.into(),
                content_witness: compute_witness_from_state(store, state)?,
                byte_count: state.chunks.iter().map(|chunk| chunk.byte_count).sum(),
                line_count: state.chunks.iter().map(|chunk| chunk.line_count).sum(),
                chunks: state.chunks.clone(),
                limits: state.request.limits,
            };
            return store.verify_artifact(&manifest);
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(io_error("inspect bulk artifact", path, &error)),
    }
    if path.exists() {
        return Err(conflict("bulk artifact address is not a regular file"));
    }
    let parent = path
        .parent()
        .ok_or_else(|| invalid("bulk artifact has no parent"))?;
    let temporary = unique_temporary_path(parent, path);
    let mut output = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&temporary)
        .map_err(|error| io_error("create bulk artifact staging file", &temporary, &error))?;
    for reference in &state.chunks {
        let chunk_path = store.staged_chunk_path(&state.request.upload_id, reference.ordinal);
        let mut input = File::open(&chunk_path)
            .map_err(|error| io_error("open staged bulk chunk", &chunk_path, &error))?;
        io::copy(&mut input, &mut output)
            .map_err(|error| io_error("copy staged bulk chunk", &temporary, &error))?;
    }
    output
        .sync_all()
        .map_err(|error| io_error("sync bulk artifact", &temporary, &error))?;
    match fs::rename(&temporary, path) {
        Ok(()) => sync_directory(parent),
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => Ok(()),
        Err(error) => Err(io_error("install bulk artifact", path, &error)),
    }
}

fn compute_witness_from_state(
    store: &BulkArtifactStore,
    state: &UploadState,
) -> Result<ContentWitness, MachineError> {
    let mut hasher = Sha256::new();
    hasher.update(elements_schema::BULK_ARTIFACT_WITNESS_DOMAIN);
    for reference in &state.chunks {
        let path = store.staged_chunk_path(&state.request.upload_id, reference.ordinal);
        let mut file =
            File::open(&path).map_err(|error| io_error("open staged bulk chunk", &path, &error))?;
        let mut buffer = [0_u8; 8 * 1024];
        loop {
            let count = file
                .read(&mut buffer)
                .map_err(|error| io_error("read staged bulk chunk", &path, &error))?;
            if count == 0 {
                break;
            }
            hasher.update(&buffer[..count]);
        }
    }
    Ok(
        ContentWitness::new(format!("sha256:{:x}", hasher.finalize()))
            .expect("SHA-256 digest is valid"),
    )
}

fn digest_file<R: Read>(
    reader: &mut R,
    domain: &[u8],
    kind: &str,
) -> Result<ContentWitness, MachineError> {
    let mut buffer = [0_u8; 8 * 1024];
    let mut hasher = Sha256::new();
    hasher.update(domain);
    loop {
        let count = reader
            .read(&mut buffer)
            .map_err(|error| internal(format!("read {kind}: {error}")))?;
        if count == 0 {
            break;
        }
        hasher.update(&buffer[..count]);
    }
    Ok(
        ContentWitness::new(format!("sha256:{:x}", hasher.finalize()))
            .expect("SHA-256 digest is valid"),
    )
}

fn install_immutable(
    path: &Path,
    bytes: &[u8],
    maximum: usize,
    kind: &str,
) -> Result<(), MachineError> {
    if bytes.len() > maximum {
        return Err(quota(format!("{kind} exceeds its encoded byte quota")));
    }
    if path.is_file() {
        return (read_bounded(path, maximum, kind)? == bytes)
            .then_some(())
            .ok_or_else(|| conflict(format!("immutable {kind} address contains different bytes")));
    }
    if path.exists() {
        return Err(conflict(format!(
            "immutable {kind} path is not a regular file"
        )));
    }
    let parent = path
        .parent()
        .ok_or_else(|| invalid("bulk object has no parent"))?;
    let temporary = unique_temporary_path(parent, path);
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&temporary)
        .map_err(|error| io_error("create bulk object", &temporary, &error))?;
    file.write_all(bytes)
        .map_err(|error| io_error("write bulk object", &temporary, &error))?;
    file.sync_all()
        .map_err(|error| io_error("sync bulk object", &temporary, &error))?;
    match fs::rename(&temporary, path) {
        Ok(()) => sync_directory(parent),
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
            if read_bounded(path, maximum, kind)? == bytes {
                Ok(())
            } else {
                Err(conflict(format!(
                    "immutable {kind} address contains different bytes"
                )))
            }
        }
        Err(error) => Err(io_error("install bulk object", path, &error)),
    }
}

fn install_replace(
    path: &Path,
    bytes: &[u8],
    maximum: usize,
    kind: &str,
) -> Result<(), MachineError> {
    if bytes.len() > maximum {
        return Err(quota(format!("{kind} exceeds its encoded byte quota")));
    }
    let parent = path
        .parent()
        .ok_or_else(|| invalid("bulk state has no parent"))?;
    let temporary = unique_temporary_path(parent, path);
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&temporary)
        .map_err(|error| io_error("create bulk state staging file", &temporary, &error))?;
    file.write_all(bytes)
        .map_err(|error| io_error("write bulk state", &temporary, &error))?;
    file.sync_all()
        .map_err(|error| io_error("sync bulk state", &temporary, &error))?;
    fs::rename(&temporary, path).map_err(|error| io_error("replace bulk state", path, &error))?;
    sync_directory(parent)
}

fn read_bounded(path: &Path, maximum: usize, kind: &str) -> Result<Vec<u8>, MachineError> {
    let metadata = fs::symlink_metadata(path).map_err(|error| io_error("inspect", path, &error))?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err(invalid_at(
            format!("read {kind}"),
            path,
            "must be a regular file",
        ));
    }
    if metadata.len() > maximum as u64 {
        return Err(quota(format!("{kind} exceeds its encoded byte quota")));
    }
    let mut file = File::open(path).map_err(|error| io_error("open", path, &error))?;
    let capacity = usize::try_from(metadata.len())
        .map_err(|_| quota(format!("{kind} cannot be represented on this platform")))?;
    let mut bytes = Vec::with_capacity(capacity);
    file.read_to_end(&mut bytes)
        .map_err(|error| io_error("read", path, &error))?;
    Ok(bytes)
}

fn unique_temporary_path(parent: &Path, target: &Path) -> PathBuf {
    use std::sync::atomic::{AtomicU64, Ordering};
    static SEQUENCE: AtomicU64 = AtomicU64::new(0);
    let number = SEQUENCE.fetch_add(1, Ordering::Relaxed);
    parent.join(format!(
        "{TEMP_PREFIX}{}-{number}-{}",
        std::process::id(),
        target.file_name().unwrap_or_default().to_string_lossy()
    ))
}

fn sync_directory(path: &Path) -> Result<(), MachineError> {
    File::open(path)
        .and_then(|directory| directory.sync_all())
        .map_err(|error| io_error("sync bulk directory", path, &error))
}

fn filename_token(value: &str) -> String {
    let mut token = String::with_capacity(value.len() * 2);
    for byte in value.bytes() {
        write!(&mut token, "{byte:02x}").expect("writing to a String cannot fail");
    }
    token
}

fn usize_limit(value: u64, kind: &str) -> Result<usize, MachineError> {
    usize::try_from(value).map_err(|_| {
        quota(format!(
            "{kind} limit cannot be represented on this platform"
        ))
    })
}

fn invalid(message: impl Into<String>) -> MachineError {
    MachineError::new(ErrorKind::InvalidInput, message, false)
}
fn quota(message: impl Into<String>) -> MachineError {
    invalid(message).with_detail("error_code", "quota_exceeded")
}
fn conflict(message: impl Into<String>) -> MachineError {
    MachineError::new(ErrorKind::Conflict, message, false)
}
fn internal(message: impl Into<String>) -> MachineError {
    MachineError::new(ErrorKind::Internal, message, true)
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
fn io_error(operation: &str, path: &Path, error: &io::Error) -> MachineError {
    let kind = match error.kind() {
        io::ErrorKind::NotFound => ErrorKind::NotFound,
        io::ErrorKind::InvalidData | io::ErrorKind::InvalidInput => ErrorKind::InvalidInput,
        io::ErrorKind::AlreadyExists => ErrorKind::Conflict,
        _ => ErrorKind::Internal,
    };
    MachineError::new(
        kind,
        format!("{operation} {}: {error}", path.display()),
        !matches!(kind, ErrorKind::InvalidInput | ErrorKind::Conflict),
    )
    .with_detail("path", path.display().to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use elements_schema::{BulkArtifactLimits, V6Identity};
    use std::{io::Cursor, thread, time::Duration};
    use tempfile::tempdir;

    struct FailingReader {
        input: Cursor<Vec<u8>>,
        fail_after: usize,
        consumed: usize,
    }

    impl FailingReader {
        fn new(input: &[u8], fail_after: usize) -> Self {
            Self {
                input: Cursor::new(input.to_vec()),
                fail_after,
                consumed: 0,
            }
        }
    }

    impl Read for FailingReader {
        fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
            if self.consumed >= self.fail_after {
                return Err(io::Error::new(
                    io::ErrorKind::Interrupted,
                    "injected read failure",
                ));
            }
            let remaining = self.fail_after - self.consumed;
            let amount = remaining.min(buffer.len());
            let count = self.input.read(&mut buffer[..amount])?;
            self.consumed += count;
            Ok(count)
        }
    }

    fn id(value: &str) -> V6Identity {
        V6Identity::new(value).unwrap()
    }
    fn request() -> BulkUploadRequest {
        BulkUploadRequest {
            upload_id: id("upload:test"),
            artifact_id: id("artifact:test"),
            scope_id: id("scope:test"),
            expected_content_witness: None,
            limits: BulkArtifactLimits {
                max_artifact_bytes: 1024,
                max_chunk_bytes: 32,
                max_line_bytes: 16,
                max_chunks: 8,
            },
        }
    }

    #[test]
    fn streaming_ingestion_is_bounded_and_finalization_is_replay_safe() {
        let directory = tempdir().unwrap();
        let store = BulkArtifactStore::open(directory.path()).unwrap();
        let mut upload = store.begin_upload(request()).unwrap();
        upload
            .ingest(Cursor::new(
                br#"{"id":1}
{"id":2}
"#,
            ))
            .unwrap();
        let manifest = upload.manifest(id("manifest:test")).unwrap();
        let handle = upload.finalize(&manifest).unwrap();
        assert_eq!(upload.finalize(&manifest).unwrap(), handle);
        assert_eq!(store.read_manifest(&handle).unwrap(), manifest);
        assert_eq!(
            store
                .open_artifact(&handle)
                .unwrap()
                .metadata()
                .unwrap()
                .len(),
            manifest.byte_count
        );
    }

    #[test]
    fn finalized_ingestion_accepts_exact_replay_but_rejects_divergence() {
        let directory = tempdir().unwrap();
        let store = BulkArtifactStore::open(directory.path()).unwrap();
        let input = br#"{"id":1}
{"id":2}
{"id":3}
{"id":4}
"#;
        let mut upload = store.begin_upload(request()).unwrap();
        upload.ingest(Cursor::new(input)).unwrap();
        let manifest = upload.manifest(id("manifest:finalized-retry")).unwrap();
        let handle = upload.finalize(&manifest).unwrap();

        let mut retry = store.begin_upload(request()).unwrap();
        retry.ingest(Cursor::new(input)).unwrap();
        assert_eq!(retry.finalize(&manifest).unwrap(), handle);
        assert_eq!(retry.chunks(), upload.chunks());

        let mut divergent = store.begin_upload(request()).unwrap();
        let error = divergent
            .ingest(Cursor::new(
                br#"{"id":1}
{"id":2}
{"id":99}
{"id":4}
"#,
            ))
            .unwrap_err();
        assert_eq!(error.kind, ErrorKind::Conflict);
        assert_eq!(divergent.chunks(), upload.chunks());
    }

    #[test]
    fn malformed_digest_quota_and_replay_cases_are_typed() {
        let directory = tempdir().unwrap();
        let store = BulkArtifactStore::open(directory.path()).unwrap();
        let mut upload = store.begin_upload(request()).unwrap();
        assert_eq!(
            upload.append_chunk(0, br"{").unwrap_err().kind,
            ErrorKind::InvalidInput
        );
        upload
            .append_chunk(
                0,
                br#"{"id":1}
"#,
            )
            .unwrap();
        assert_eq!(
            upload
                .append_chunk(
                    1,
                    br#"{"id":"012345678901234567890"}
"#
                )
                .unwrap_err()
                .details["error_code"],
            "quota_exceeded"
        );
        upload
            .append_chunk(
                0,
                br#"{"id":1}
"#,
            )
            .unwrap();
        assert_eq!(
            upload
                .append_chunk(
                    0,
                    br#"{"id":2}
"#
                )
                .unwrap_err()
                .kind,
            ErrorKind::Conflict
        );
        let mut wrong = request();
        wrong.upload_id = id("upload:wrong");
        wrong.expected_content_witness =
            Some(ContentWitness::new(format!("sha256:{}", "f".repeat(64))).unwrap());
        let mut wrong_upload = store.begin_upload(wrong).unwrap();
        wrong_upload
            .ingest(Cursor::new(
                br#"{"id":1}
"#,
            ))
            .unwrap();
        let manifest = wrong_upload.manifest(id("manifest:wrong")).unwrap();
        assert_eq!(
            wrong_upload.finalize(&manifest).unwrap_err().kind,
            ErrorKind::InvalidInput
        );
    }

    #[test]
    fn ingestion_rejects_incomplete_final_line_without_staging_it() {
        let directory = tempdir().unwrap();
        let store = BulkArtifactStore::open(directory.path()).unwrap();
        let mut upload = store.begin_upload(request()).unwrap();
        let error = upload
            .ingest(Cursor::new(
                br#"{"id":1}
partial"#,
            ))
            .unwrap_err();
        assert_eq!(error.kind, ErrorKind::InvalidInput);
        assert!(upload.chunks().is_empty());
    }

    #[test]
    fn ingestion_rejects_an_oversized_line_after_a_persisted_prefix() {
        let directory = tempdir().unwrap();
        let store = BulkArtifactStore::open(directory.path()).unwrap();
        let mut upload = store.begin_upload(request()).unwrap();
        let input = br#"{"id":1}
{"id":2}
{"id":3}
{"id":4}
{"id":"012345678901234567890"}
"#;
        let error = upload.ingest(Cursor::new(input)).unwrap_err();
        assert_eq!(error.kind, ErrorKind::InvalidInput);
        assert_eq!(error.details["error_code"], "quota_exceeded");
        assert_eq!(upload.chunks().len(), 1);
    }

    #[test]
    fn interrupted_ingestion_exact_replay_is_idempotent_and_divergent_prefix_conflicts() {
        let directory = tempdir().unwrap();
        let store = BulkArtifactStore::open(directory.path()).unwrap();
        let mut upload = store.begin_upload(request()).unwrap();
        let input = br#"{"id":1}
{"id":2}
{"id":3}
{"id":4}
"#;

        let error = upload
            .ingest(FailingReader::new(input, input.len()))
            .unwrap_err();
        assert_eq!(error.kind, ErrorKind::Internal);
        assert_eq!(upload.chunks().len(), 1);

        upload.ingest(Cursor::new(input)).unwrap();
        assert_eq!(upload.chunks().len(), 2);
        let manifest = upload.manifest(id("manifest:retry")).unwrap();
        assert_eq!(manifest.byte_count, input.len() as u64);

        let mut divergent_request = request();
        divergent_request.upload_id = id("upload:divergent");
        let mut divergent = store.begin_upload(divergent_request).unwrap();
        divergent
            .ingest(FailingReader::new(input, input.len()))
            .unwrap_err();
        let divergent_input = br#"{"id":1}
{"id":2}
{"id":99}
{"id":4}
"#;
        let error = divergent.ingest(Cursor::new(divergent_input)).unwrap_err();
        assert_eq!(error.kind, ErrorKind::Conflict);
        assert_eq!(divergent.chunks().len(), 1);
    }

    #[test]
    fn truncated_or_empty_replay_cannot_leave_an_unmatched_staged_suffix() {
        let directory = tempdir().unwrap();
        let store = BulkArtifactStore::open(directory.path()).unwrap();
        let mut upload = store.begin_upload(request()).unwrap();
        let input = br#"{"id":1}
{"id":2}
{"id":3}
{"id":4}
"#;
        upload.ingest(Cursor::new(input)).unwrap();
        assert_eq!(upload.chunks().len(), 2);

        let first_chunk = br#"{"id":1}
{"id":2}
{"id":3}
"#;
        let error = upload.ingest(Cursor::new(first_chunk)).unwrap_err();
        assert_eq!(error.kind, ErrorKind::Conflict);
        assert_eq!(upload.chunks().len(), 2);

        let error = upload.ingest(Cursor::new([])).unwrap_err();
        assert_eq!(error.kind, ErrorKind::Conflict);
        assert_eq!(upload.chunks().len(), 2);

        upload.ingest(Cursor::new(input)).unwrap();
        assert_eq!(upload.chunks().len(), 2);
    }

    #[test]
    fn interrupted_upload_resumes_without_touching_selected_authority_and_cleanup_is_only_advisory()
    {
        let directory = tempdir().unwrap();
        let store = BulkArtifactStore::open(directory.path()).unwrap();
        let mut upload = store.begin_upload(request()).unwrap();
        upload
            .append_chunk(
                0,
                br#"{"id":1}
"#,
            )
            .unwrap();
        drop(upload);
        let mut resumed = store.resume_upload(&id("upload:test")).unwrap();
        let manifest = resumed.manifest(id("manifest:resume")).unwrap();
        let handle = resumed.finalize(&manifest).unwrap();
        assert_eq!(store.read_manifest(&handle).unwrap(), manifest);
        let candidates = store.cleanup_candidates(Duration::ZERO).unwrap();
        assert!(candidates.iter().any(|candidate| candidate.finalized));
        assert!(directory.path().join("artifacts/chunks").is_dir());
        let _ = thread::current();
    }
}
