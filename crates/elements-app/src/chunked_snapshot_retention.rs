//! Read-only retention inspection for the chunked snapshot store.
//!
//! This module computes a conservative reclamation plan.  It never removes an
//! object and deliberately has no apply operation: deleting authoritative
//! chunks requires a separately reviewed command with stronger safeguards.
#![allow(clippy::missing_errors_doc, clippy::too_many_lines)]

use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::Path,
};

use elements_schema::{
    ContentWitness, SNAPSHOT_RETENTION_SCHEMA_VERSION, SnapshotDatasetKind, SnapshotManifest,
    SnapshotRetentionClaim, SnapshotRetentionPolicy, SnapshotRetentionState, V6Identity,
};
use serde::{Deserialize, Serialize};

use crate::{ErrorKind, MachineError, chunked_snapshot_store::ChunkedSnapshotStore};

/// Machine-readable reason attached to every protected object or candidate.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SnapshotRetentionReason {
    pub code: SnapshotRetentionReasonCode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<SnapshotRetentionState>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub claim_id: Option<V6Identity>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub manifest_id: Option<V6Identity>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot_id: Option<V6Identity>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root_witness: Option<ContentWitness>,
    pub detail: String,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SnapshotRetentionReasonCode {
    SelectedManifest,
    RetainedHistory,
    ExplicitClaim,
    UnretainedManifest,
    OrphanedChunk,
    IncompleteUpload,
}

/// One immutable chunk that is safe to propose for reclamation under the
/// supplied policy.  This is a proposal only; the inspector does not delete.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ChunkReclamationCandidate {
    pub dataset: SnapshotDatasetKind,
    pub content_witness: ContentWitness,
    pub byte_count: u64,
    pub reasons: Vec<SnapshotRetentionReason>,
}

/// One chunk that remains protected and the exact witnesses explaining why.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ProtectedChunk {
    pub dataset: SnapshotDatasetKind,
    pub content_witness: ContentWitness,
    pub byte_count: u64,
    pub reasons: Vec<SnapshotRetentionReason>,
}

/// A staged file left by an interrupted immutable write.  It is reported
/// separately because it is not an addressable authoritative chunk.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct IncompleteUpload {
    pub dataset: SnapshotDatasetKind,
    pub relative_path: String,
    pub byte_count: u64,
    pub reason: SnapshotRetentionReason,
}

/// Complete deterministic output of retention inspection/dry-run.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ChunkReclamationPlan {
    pub schema_version: String,
    pub mode: String,
    pub destructive_apply_supported: bool,
    pub retain_unclaimed_manifests: bool,
    pub manifest_count: u64,
    pub chunk_count: u64,
    pub selected_manifest_ids: Vec<V6Identity>,
    pub retained_manifest_ids: Vec<V6Identity>,
    pub protected_chunks: Vec<ProtectedChunk>,
    pub candidates: Vec<ChunkReclamationCandidate>,
    pub incomplete_uploads: Vec<IncompleteUpload>,
}

#[derive(Clone, Debug)]
struct ChunkEntry {
    dataset: SnapshotDatasetKind,
    witness: ContentWitness,
    byte_count: u64,
}

#[derive(Clone, Debug)]
struct ManifestEntry {
    manifest: SnapshotManifest,
}

type ObjectKey = (String, String);

/// Inspect one store with an explicit retention policy.
pub fn inspect(
    store: &ChunkedSnapshotStore,
    policy: &SnapshotRetentionPolicy,
) -> Result<ChunkReclamationPlan, MachineError> {
    if policy.schema_version != SNAPSHOT_RETENTION_SCHEMA_VERSION {
        return Err(invalid("unsupported snapshot retention policy schema"));
    }

    let mut manifests = Vec::new();
    let mut chunks = Vec::new();
    let mut incomplete_uploads = Vec::new();
    for dataset in [SnapshotDatasetKind::Intent, SnapshotDatasetKind::Structure] {
        manifests.extend(scan_manifests(store, dataset)?);
        chunks.extend(scan_chunks(store, dataset)?);
        incomplete_uploads.extend(scan_incomplete_uploads(store, dataset)?);
    }
    manifests.sort_by_key(|left| manifest_key(&left.manifest));
    chunks.sort_by(|left, right| {
        object_key(left.dataset, &left.witness).cmp(&object_key(right.dataset, &right.witness))
    });

    let mut manifest_by_id = BTreeMap::new();
    let mut manifest_by_snapshot = BTreeMap::new();
    for entry in &manifests {
        let id = entry.manifest.manifest_id.to_string();
        if manifest_by_id.insert(id.clone(), entry).is_some() {
            return Err(invalid("duplicate snapshot manifest identity in store"));
        }
        if manifest_by_snapshot
            .insert(
                (
                    dataset_name(entry.manifest.dataset).into(),
                    entry.manifest.snapshot_id.to_string(),
                    entry.manifest.root_witness.to_string(),
                ),
                entry,
            )
            .is_some()
        {
            return Err(invalid(
                "duplicate snapshot/root witness in manifest history",
            ));
        }
    }

    let mut protected_manifests: BTreeMap<String, Vec<SnapshotRetentionReason>> = BTreeMap::new();
    let mut selected_manifest_ids = Vec::new();
    for dataset in [SnapshotDatasetKind::Intent, SnapshotDatasetKind::Structure] {
        if let Some(manifest) = store.selected_manifest(dataset)? {
            selected_manifest_ids.push(manifest.manifest_id.clone());
            protect_manifest_chain(
                &manifest,
                &manifest_by_snapshot,
                &mut protected_manifests,
                selected_reason(&manifest),
            )?;
        }
    }

    for claim in &policy.claims {
        if let Some(manifest_id) = &claim.manifest_id {
            let manifest = manifest_by_id
                .get(manifest_id.as_str())
                .copied()
                .ok_or_else(|| {
                    invalid(format!(
                        "retention claim references missing manifest {manifest_id}"
                    ))
                })?;
            if manifest.manifest.dataset != claim.dataset
                || claim
                    .root_witness
                    .as_ref()
                    .is_some_and(|root| root != &manifest.manifest.root_witness)
            {
                return Err(invalid(format!(
                    "retention claim {0} does not match its manifest witness",
                    claim.claim_id
                )));
            }
            protect_manifest_chain(
                &manifest.manifest,
                &manifest_by_snapshot,
                &mut protected_manifests,
                claim_reason(claim, &manifest.manifest),
            )?;
        }
    }

    let available_chunks = chunks
        .iter()
        .map(|chunk| object_key(chunk.dataset, &chunk.witness))
        .collect::<BTreeSet<_>>();
    for claim in &policy.claims {
        for witness in &claim.chunk_witnesses {
            if !available_chunks.contains(&object_key(claim.dataset, witness)) {
                return Err(invalid(format!(
                    "retention claim {} references missing chunk {witness}",
                    claim.claim_id
                )));
            }
        }
    }

    if policy.retain_unclaimed_manifests {
        for entry in &manifests {
            if !protected_manifests.contains_key(entry.manifest.manifest_id.as_str()) {
                protected_manifests.insert(
                    entry.manifest.manifest_id.to_string(),
                    vec![history_reason(
                        &entry.manifest,
                        "unclaimed immutable manifest retained by safety default",
                    )],
                );
            }
        }
    }

    let mut protected_chunks: BTreeMap<ObjectKey, Vec<SnapshotRetentionReason>> = BTreeMap::new();
    for claim in &policy.claims {
        for witness in &claim.chunk_witnesses {
            add_reason(
                &mut protected_chunks,
                claim.dataset,
                witness,
                claim_reason_without_manifest(claim),
            );
        }
    }
    for entry in &manifests {
        let Some(reasons) = protected_manifests.get(entry.manifest.manifest_id.as_str()) else {
            continue;
        };
        for reference in &entry.manifest.chunks {
            for reason in reasons {
                add_reason(
                    &mut protected_chunks,
                    entry.manifest.dataset,
                    &reference.content_witness,
                    reason.clone(),
                );
            }
        }
    }

    let mut candidates = Vec::new();
    let mut protected = Vec::new();
    let mut seen_chunks = BTreeSet::new();
    for chunk in &chunks {
        let key = object_key(chunk.dataset, &chunk.witness);
        seen_chunks.insert(key.clone());
        if let Some(reasons) = protected_chunks.get(&key) {
            protected.push(ProtectedChunk {
                dataset: chunk.dataset,
                content_witness: chunk.witness.clone(),
                byte_count: chunk.byte_count,
                reasons: reasons.clone(),
            });
            continue;
        }
        let mut reasons = Vec::new();
        let mut referenced = false;
        for entry in &manifests {
            if entry.manifest.chunks.iter().any(|reference| {
                reference.content_witness == chunk.witness
                    && entry.manifest.dataset == chunk.dataset
            }) {
                referenced = true;
                if !protected_manifests.contains_key(entry.manifest.manifest_id.as_str()) {
                    reasons.push(history_reason(
                        &entry.manifest,
                        "chunk is reachable only from an unretained manifest",
                    ));
                }
            }
        }
        if !referenced {
            reasons.push(SnapshotRetentionReason {
                code: SnapshotRetentionReasonCode::OrphanedChunk,
                state: None,
                claim_id: None,
                manifest_id: None,
                snapshot_id: None,
                root_witness: None,
                detail: "chunk is not referenced by any stored manifest or active retention claim"
                    .into(),
            });
        }
        candidates.push(ChunkReclamationCandidate {
            dataset: chunk.dataset,
            content_witness: chunk.witness.clone(),
            byte_count: chunk.byte_count,
            reasons,
        });
    }
    debug_assert_eq!(seen_chunks.len(), chunks.len());

    selected_manifest_ids.sort();
    let mut retained_manifest_ids = protected_manifests
        .keys()
        .filter_map(|id| V6Identity::new(id.clone()).ok())
        .collect::<Vec<_>>();
    retained_manifest_ids.sort();
    protected.sort_by(|left, right| {
        object_key(left.dataset, &left.content_witness)
            .cmp(&object_key(right.dataset, &right.content_witness))
    });
    candidates.sort_by(|left, right| {
        object_key(left.dataset, &left.content_witness)
            .cmp(&object_key(right.dataset, &right.content_witness))
    });
    incomplete_uploads.sort_by(|left, right| left.relative_path.cmp(&right.relative_path));

    Ok(ChunkReclamationPlan {
        schema_version: SNAPSHOT_RETENTION_SCHEMA_VERSION.into(),
        mode: "inspect".into(),
        destructive_apply_supported: false,
        retain_unclaimed_manifests: policy.retain_unclaimed_manifests,
        manifest_count: manifests.len() as u64,
        chunk_count: chunks.len() as u64,
        selected_manifest_ids,
        retained_manifest_ids,
        protected_chunks: protected,
        candidates,
        incomplete_uploads,
    })
}

fn protect_manifest_chain(
    manifest: &SnapshotManifest,
    by_snapshot: &BTreeMap<(String, String, String), &ManifestEntry>,
    protected: &mut BTreeMap<String, Vec<SnapshotRetentionReason>>,
    reason: SnapshotRetentionReason,
) -> Result<(), MachineError> {
    let mut current = manifest;
    let mut visited = BTreeSet::new();
    let mut current_reason = reason;
    loop {
        if !visited.insert(current.manifest_id.to_string()) {
            return Err(invalid("snapshot parent history contains a cycle"));
        }
        protected
            .entry(current.manifest_id.to_string())
            .or_default()
            .push(current_reason.clone());
        let Some(parent) = &current.parent_snapshot else {
            break;
        };
        let key = (
            dataset_name(current.dataset).into(),
            parent.snapshot_id.to_string(),
            parent.root_witness.to_string(),
        );
        let Some(parent_entry) = by_snapshot.get(&key) else {
            return Err(invalid(format!(
                "snapshot {} has an unresolvable retained parent",
                current.snapshot_id
            )));
        };
        current = &parent_entry.manifest;
        current_reason = history_reason(current, "exact parent snapshot retained as history");
    }
    Ok(())
}

fn scan_manifests(
    store: &ChunkedSnapshotStore,
    dataset: SnapshotDatasetKind,
) -> Result<Vec<ManifestEntry>, MachineError> {
    let directory = store.root().join(dataset_name(dataset)).join("manifests");
    let mut result = Vec::new();
    for entry in fs::read_dir(&directory)
        .map_err(|error| io_error("read manifest directory", &directory, &error))?
    {
        let entry =
            entry.map_err(|error| io_error("read manifest directory entry", &directory, &error))?;
        let path = entry.path();
        let metadata = fs::symlink_metadata(&path)
            .map_err(|error| io_error("inspect manifest object", &path, &error))?;
        if metadata.file_type().is_symlink() {
            return Err(invalid(format!(
                "manifest object {} must not be a symlink",
                path.display()
            )));
        }
        if !metadata.is_file() {
            continue;
        }
        let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
            continue;
        };
        if !is_json_name(name) {
            continue;
        }
        let id = decode_filename(&name[..name.len() - 5])
            .and_then(|value| V6Identity::new(value).map_err(|_| ()))
            .map_err(|()| {
                invalid(format!(
                    "manifest filename {name} is not a valid encoded identity"
                ))
            })?;
        result.push(ManifestEntry {
            manifest: store.read_manifest(dataset, &id)?,
        });
    }
    Ok(result)
}

fn scan_chunks(
    store: &ChunkedSnapshotStore,
    dataset: SnapshotDatasetKind,
) -> Result<Vec<ChunkEntry>, MachineError> {
    let directory = store.root().join(dataset_name(dataset)).join("chunks");
    let mut result = Vec::new();
    for entry in fs::read_dir(&directory)
        .map_err(|error| io_error("read chunk directory", &directory, &error))?
    {
        let entry =
            entry.map_err(|error| io_error("read chunk directory entry", &directory, &error))?;
        let path = entry.path();
        let metadata = fs::symlink_metadata(&path)
            .map_err(|error| io_error("inspect chunk object", &path, &error))?;
        if metadata.file_type().is_symlink() {
            return Err(invalid(format!(
                "chunk object {} must not be a symlink",
                path.display()
            )));
        }
        if !metadata.is_file() {
            continue;
        }
        let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
            continue;
        };
        if !is_json_name(name) {
            continue;
        }
        let hex = &name[..name.len() - 5];
        if hex.len() != 64 || !hex.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            continue;
        }
        let witness = ContentWitness::new(format!("sha256:{hex}"))
            .map_err(|_| invalid(format!("chunk filename {name} has an invalid witness")))?;
        let chunk = store.read_chunk(dataset, &witness)?;
        result.push(ChunkEntry {
            dataset,
            witness,
            byte_count: chunk.byte_count,
        });
    }
    Ok(result)
}

fn scan_incomplete_uploads(
    store: &ChunkedSnapshotStore,
    dataset: SnapshotDatasetKind,
) -> Result<Vec<IncompleteUpload>, MachineError> {
    let base = store.root().join(dataset_name(dataset));
    let mut result = Vec::new();
    for directory_name in ["chunks", "manifests"] {
        let directory = base.join(directory_name);
        for entry in fs::read_dir(&directory)
            .map_err(|error| io_error("read staging directory", &directory, &error))?
        {
            let entry = entry
                .map_err(|error| io_error("read staging directory entry", &directory, &error))?;
            let path = entry.path();
            let metadata = fs::symlink_metadata(&path)
                .map_err(|error| io_error("inspect staging object", &path, &error))?;
            let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
                continue;
            };
            if !name.starts_with(".chunked-snapshot-") {
                continue;
            }
            if !metadata.is_file() {
                return Err(invalid(format!(
                    "staging object {} is not a regular file",
                    path.display()
                )));
            }
            result.push(IncompleteUpload {
                dataset,
                relative_path: path
                    .strip_prefix(store.root())
                    .unwrap_or(&path)
                    .display()
                    .to_string(),
                byte_count: metadata.len(),
                reason: SnapshotRetentionReason {
                    code: SnapshotRetentionReasonCode::IncompleteUpload,
                    state: Some(SnapshotRetentionState::IncompleteUpload),
                    claim_id: None,
                    manifest_id: None,
                    snapshot_id: None,
                    root_witness: None,
                    detail: "incomplete staged write is reported and never removed implicitly"
                        .into(),
                },
            });
        }
    }
    Ok(result)
}

fn selected_reason(manifest: &SnapshotManifest) -> SnapshotRetentionReason {
    SnapshotRetentionReason {
        code: SnapshotRetentionReasonCode::SelectedManifest,
        state: Some(SnapshotRetentionState::Selected),
        claim_id: None,
        manifest_id: Some(manifest.manifest_id.clone()),
        snapshot_id: Some(manifest.snapshot_id.clone()),
        root_witness: Some(manifest.root_witness.clone()),
        detail: "manifest is atomically selected by the store".into(),
    }
}

fn history_reason(manifest: &SnapshotManifest, detail: &str) -> SnapshotRetentionReason {
    SnapshotRetentionReason {
        code: SnapshotRetentionReasonCode::RetainedHistory,
        state: Some(SnapshotRetentionState::RetainedHistory),
        claim_id: None,
        manifest_id: Some(manifest.manifest_id.clone()),
        snapshot_id: Some(manifest.snapshot_id.clone()),
        root_witness: Some(manifest.root_witness.clone()),
        detail: detail.into(),
    }
}

fn claim_reason(
    claim: &SnapshotRetentionClaim,
    manifest: &SnapshotManifest,
) -> SnapshotRetentionReason {
    SnapshotRetentionReason {
        code: SnapshotRetentionReasonCode::ExplicitClaim,
        state: Some(claim.state),
        claim_id: Some(claim.claim_id.clone()),
        manifest_id: Some(manifest.manifest_id.clone()),
        snapshot_id: Some(manifest.snapshot_id.clone()),
        root_witness: Some(manifest.root_witness.clone()),
        detail: "explicit retention claim protects this manifest and its chunks".into(),
    }
}

fn claim_reason_without_manifest(claim: &SnapshotRetentionClaim) -> SnapshotRetentionReason {
    SnapshotRetentionReason {
        code: SnapshotRetentionReasonCode::ExplicitClaim,
        state: Some(claim.state),
        claim_id: Some(claim.claim_id.clone()),
        manifest_id: None,
        snapshot_id: None,
        root_witness: claim.root_witness.clone(),
        detail: "explicit retention claim protects this exact chunk witness".into(),
    }
}

fn add_reason(
    map: &mut BTreeMap<ObjectKey, Vec<SnapshotRetentionReason>>,
    dataset: SnapshotDatasetKind,
    witness: &ContentWitness,
    reason: SnapshotRetentionReason,
) {
    let reasons = map.entry(object_key(dataset, witness)).or_default();
    if !reasons.contains(&reason) {
        reasons.push(reason);
    }
}

fn manifest_key(manifest: &SnapshotManifest) -> (String, String, String) {
    (
        dataset_name(manifest.dataset).into(),
        manifest.manifest_id.to_string(),
        manifest.root_witness.to_string(),
    )
}

fn object_key(dataset: SnapshotDatasetKind, witness: &ContentWitness) -> ObjectKey {
    (dataset_name(dataset).into(), witness.to_string())
}

fn dataset_name(dataset: SnapshotDatasetKind) -> &'static str {
    match dataset {
        SnapshotDatasetKind::Intent => "intent",
        SnapshotDatasetKind::Structure => "structure",
    }
}

fn decode_filename(value: &str) -> Result<String, ()> {
    if value.is_empty() || !value.len().is_multiple_of(2) {
        return Err(());
    }
    let bytes = value
        .as_bytes()
        .chunks_exact(2)
        .map(|pair| {
            let high = (pair[0] as char).to_digit(16)?;
            let low = (pair[1] as char).to_digit(16)?;
            u8::try_from((high << 4) | low).ok()
        })
        .collect::<Option<Vec<_>>>()
        .ok_or(())?;
    String::from_utf8(bytes).map_err(|_| ())
}

fn is_json_name(name: &str) -> bool {
    Path::new(name)
        .extension()
        .is_some_and(|extension| extension.eq_ignore_ascii_case("json"))
}

fn invalid(message: impl Into<String>) -> MachineError {
    MachineError::new(ErrorKind::InvalidInput, message, false)
}

fn io_error(operation: &str, path: &Path, error: &std::io::Error) -> MachineError {
    MachineError::new(
        ErrorKind::Internal,
        format!("{operation} {}: {error}", path.display()),
        true,
    )
}

impl ChunkedSnapshotStore {
    /// Inspect retention and return a deletion-free reclamation plan.
    pub fn inspect_retention(
        &self,
        policy: &SnapshotRetentionPolicy,
    ) -> Result<ChunkReclamationPlan, MachineError> {
        inspect(self, policy)
    }

    /// Alias emphasizing that the returned plan is only a dry run.
    pub fn dry_run_reclamation(
        &self,
        policy: &SnapshotRetentionPolicy,
    ) -> Result<ChunkReclamationPlan, MachineError> {
        inspect(self, policy)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use elements_schema::{
        CANONICAL_CHUNK_ENCODING, CONTENT_CHUNK_RECORD_TYPE, CONTENT_CHUNK_SCHEMA_VERSION,
        ChunkItem, ChunkReference, ContentChunk, ProjectId, SNAPSHOT_MANIFEST_RECORD_TYPE,
        SNAPSHOT_MANIFEST_SCHEMA_VERSION, SnapshotAuthority, SnapshotCompatibility, SnapshotCounts,
        SnapshotParent, SnapshotProvenance, SnapshotQuotas, compute_content_chunk_witness,
        compute_snapshot_root_witness,
    };
    use serde_json::json;
    use std::collections::BTreeMap;

    fn id(value: &str) -> V6Identity {
        V6Identity::new(value).unwrap()
    }
    fn chunk(key: &str) -> ContentChunk {
        let items = vec![ChunkItem {
            order_key: key.into(),
            value: json!({"key": key}),
        }];
        let bytes = elements_schema::canonical_chunk_bytes(&items).unwrap();
        ContentChunk {
            schema_version: CONTENT_CHUNK_SCHEMA_VERSION.into(),
            record_type: CONTENT_CHUNK_RECORD_TYPE.into(),
            chunk_id: id(&format!("chunk:{key}")),
            dataset: SnapshotDatasetKind::Intent,
            encoding: CANONICAL_CHUNK_ENCODING.into(),
            item_count: 1,
            relationship_count: 0,
            root_count: 0,
            byte_count: bytes.len() as u64,
            revision_count: 0,
            first_order_key: key.into(),
            last_order_key: key.into(),
            content_witness: compute_content_chunk_witness(&items).unwrap(),
            items,
        }
    }
    fn manifest(id_suffix: &str, chunks: &[&ContentChunk]) -> SnapshotManifest {
        let references = chunks
            .iter()
            .enumerate()
            .map(|(ordinal, chunk)| ChunkReference {
                ordinal: ordinal as u64,
                chunk_id: chunk.chunk_id.clone(),
                content_witness: chunk.content_witness.clone(),
                first_order_key: chunk.first_order_key.clone(),
                last_order_key: chunk.last_order_key.clone(),
                item_count: 1,
                relationship_count: 0,
                root_count: 0,
                revision_count: 0,
                byte_count: chunk.byte_count,
            })
            .collect::<Vec<_>>();
        let mut result = SnapshotManifest {
            schema_version: SNAPSHOT_MANIFEST_SCHEMA_VERSION.into(),
            record_type: SNAPSHOT_MANIFEST_RECORD_TYPE.into(),
            manifest_id: id(&format!("manifest:{id_suffix}")),
            snapshot_id: id(&format!("snapshot:{id_suffix}")),
            project_id: ProjectId::new("project:test").unwrap(),
            dataset: SnapshotDatasetKind::Intent,
            authority: SnapshotAuthority::DeclaredIntent,
            parent_snapshot: None,
            root_witness: elements_schema::ContentWitness::new(
                "sha256:0000000000000000000000000000000000000000000000000000000000000000",
            )
            .unwrap(),
            counts: SnapshotCounts {
                item_count: chunks.len() as u64,
                byte_count: chunks.iter().map(|chunk| chunk.byte_count).sum(),
                chunk_count: chunks.len() as u64,
                ..SnapshotCounts::default()
            },
            chunks: references,
            provenance: SnapshotProvenance {
                producer_id: id("producer:test"),
                producer_version: id("version:1"),
                created_at: id("time:now"),
                input_witnesses: BTreeMap::new(),
            },
            compatibility: SnapshotCompatibility {
                reader_schema_version: "1.0".into(),
                export_formats: Vec::new(),
                features: Vec::new(),
            },
            quotas: SnapshotQuotas::default(),
            extensions: BTreeMap::new(),
        };
        result.root_witness = compute_snapshot_root_witness(&result).unwrap();
        result
    }

    #[test]
    fn shared_chunks_and_selected_snapshot_are_conservative() {
        let root = tempfile::tempdir().unwrap();
        let store = ChunkedSnapshotStore::open(root.path()).unwrap();
        let shared = chunk("a");
        let old_only = chunk("b");
        let old = manifest("old", &[&shared, &old_only]);
        let current = manifest("current", &[&shared]);
        store
            .publish_snapshot_with_chunks(&old, &[shared.clone(), old_only.clone()], None)
            .unwrap();
        store
            .publish_snapshot_with_chunks(
                &current,
                std::slice::from_ref(&shared),
                Some(&old.root_witness),
            )
            .unwrap();
        let policy = SnapshotRetentionPolicy {
            retain_unclaimed_manifests: false,
            ..SnapshotRetentionPolicy::default()
        };
        let plan = store.inspect_retention(&policy).unwrap();
        assert_eq!(
            plan.candidates
                .iter()
                .map(|item| &item.content_witness)
                .collect::<Vec<_>>(),
            vec![&old_only.content_witness]
        );
        assert_eq!(plan.protected_chunks.len(), 1);
        assert!(
            plan.candidates[0]
                .reasons
                .iter()
                .any(|reason| reason.manifest_id == Some(old.manifest_id.clone()))
        );
    }

    #[test]
    fn pins_readers_and_recovery_claims_protect_exact_chunks() {
        let root = tempfile::tempdir().unwrap();
        let store = ChunkedSnapshotStore::open(root.path()).unwrap();
        let value = chunk("a");
        let manifest = manifest("old", &[&value]);
        store
            .publish_snapshot_with_chunks(&manifest, std::slice::from_ref(&value), None)
            .unwrap();
        let policy = SnapshotRetentionPolicy {
            retain_unclaimed_manifests: false,
            claims: vec![SnapshotRetentionClaim::chunks(
                id("reader:1"),
                SnapshotRetentionState::ActiveReader,
                SnapshotDatasetKind::Intent,
                vec![value.content_witness.clone()],
            )],
            ..SnapshotRetentionPolicy::default()
        };
        let plan = store.dry_run_reclamation(&policy).unwrap();
        assert!(plan.candidates.is_empty());
        assert_eq!(
            plan.protected_chunks[0].reasons[0].state,
            Some(SnapshotRetentionState::ActiveReader)
        );
    }

    #[test]
    fn selected_parent_chain_is_retained_by_exact_snapshot_and_root() {
        let root = tempfile::tempdir().unwrap();
        let store = ChunkedSnapshotStore::open(root.path()).unwrap();
        let parent_chunk = chunk("a");
        let child_chunk = chunk("b");
        let parent = manifest("parent", &[&parent_chunk]);
        let mut child = manifest("child", &[&child_chunk]);
        child.parent_snapshot = Some(SnapshotParent {
            snapshot_id: parent.snapshot_id.clone(),
            root_witness: parent.root_witness.clone(),
        });
        child.root_witness = compute_snapshot_root_witness(&child).unwrap();
        store
            .publish_snapshot_with_chunks(&parent, std::slice::from_ref(&parent_chunk), None)
            .unwrap();
        store
            .publish_snapshot_with_chunks(
                &child,
                std::slice::from_ref(&child_chunk),
                Some(&parent.root_witness),
            )
            .unwrap();
        let policy = SnapshotRetentionPolicy {
            retain_unclaimed_manifests: false,
            ..SnapshotRetentionPolicy::default()
        };
        let plan = store.inspect_retention(&policy).unwrap();
        assert!(plan.candidates.is_empty());
        assert!(plan.retained_manifest_ids.contains(&parent.manifest_id));
        assert!(
            plan.protected_chunks
                .iter()
                .flat_map(|chunk| &chunk.reasons)
                .any(|reason| reason.state == Some(SnapshotRetentionState::RetainedHistory))
        );
    }

    #[test]
    fn interrupted_staging_is_reported_without_becoming_a_delete_candidate() {
        let root = tempfile::tempdir().unwrap();
        let store = ChunkedSnapshotStore::open(root.path()).unwrap();
        let path = root
            .path()
            .join("intent/chunks/.chunked-snapshot-interrupted");
        fs::write(&path, b"partial").unwrap();
        let plan = store
            .inspect_retention(&SnapshotRetentionPolicy::default())
            .unwrap();
        assert!(plan.candidates.is_empty());
        assert_eq!(plan.incomplete_uploads.len(), 1);
        assert!(!plan.destructive_apply_supported);
    }
}
