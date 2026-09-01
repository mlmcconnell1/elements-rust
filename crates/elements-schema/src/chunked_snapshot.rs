//! Versioned contracts for manifest-selected, immutable snapshot chunks.
//!
//! This module is intentionally storage-neutral.  It defines the bytes and
//! invariants consumed by a future chunk store, but does not open files,
//! publish a selected manifest, or migrate an existing authority.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::{
    ContentWitness, MAX_V8_CANDIDATES, MAX_V8_CONFLICTS, MAX_V8_ELEMENTS, MAX_V8_EXTENSIONS,
    MAX_V8_INPUT_WITNESSES, MAX_V8_SCOPES, MAX_V8_SELECTOR_VALUES, ProjectId, V6Identity,
};

pub const SNAPSHOT_MANIFEST_SCHEMA_VERSION: &str = "elements.snapshot-manifest/1.0";
pub const CONTENT_CHUNK_SCHEMA_VERSION: &str = "elements.content-chunk/1.0";
pub const SNAPSHOT_MANIFEST_RECORD_TYPE: &str = "snapshot_manifest";
pub const CONTENT_CHUNK_RECORD_TYPE: &str = "content_chunk";
pub const CANONICAL_CHUNK_ENCODING: &str = "json-array-utf8/1";
pub const SNAPSHOT_MANIFEST_ROOT_DOMAIN: &[u8] = b"elements.snapshot-manifest/root/1\0";
pub const CONTENT_CHUNK_WITNESS_DOMAIN: &[u8] = b"elements.content-chunk/content/1\0";
pub const BULK_ARTIFACT_MANIFEST_SCHEMA_VERSION: &str = "elements.bulk-artifact-manifest/1.0";
pub const BULK_ARTIFACT_MANIFEST_RECORD_TYPE: &str = "bulk_artifact_manifest";
pub const BULK_ARTIFACT_HANDLE_SCHEMA_VERSION: &str = "elements.bulk-artifact-handle/1.0";
pub const BULK_ARTIFACT_HANDLE_RECORD_TYPE: &str = "bulk_artifact_handle";
pub const BULK_ARTIFACT_NDJSON_ENCODING: &str = "ndjson-utf8/1";
pub const BULK_ARTIFACT_CHUNK_WITNESS_DOMAIN: &[u8] = b"elements.bulk-artifact/chunk/1\0";
pub const BULK_ARTIFACT_WITNESS_DOMAIN: &[u8] = b"elements.bulk-artifact/content/1\0";
pub const SNAPSHOT_MIGRATION_SCHEMA_VERSION: &str = "elements.snapshot-migration/1.0";
pub const SNAPSHOT_MIGRATION_RECORD_TYPE: &str = "snapshot_migration_evidence";

/// Interchange streams accepted by the chunked snapshot migration service.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SnapshotMigrationSourceFormat {
    IntentJsonl,
    V8IntentJsonl,
    ScaffoldJsonl,
    ObservationJsonl,
}

impl SnapshotMigrationSourceFormat {
    #[must_use]
    pub const fn dataset(self) -> SnapshotDatasetKind {
        match self {
            Self::IntentJsonl | Self::V8IntentJsonl => SnapshotDatasetKind::Intent,
            Self::ScaffoldJsonl | Self::ObservationJsonl => SnapshotDatasetKind::Structure,
        }
    }

    #[must_use]
    pub const fn schema_versions(self) -> &'static [&'static str] {
        match self {
            Self::IntentJsonl => &[
                "1.0",
                "1.1",
                "elements.intent/2.0",
                "elements.intent/3.0",
                "elements.intent-element/8.0",
            ],
            Self::V8IntentJsonl => &["elements.intent-element/8.0"],
            Self::ScaffoldJsonl => &["elements.scaffold/8.0"],
            Self::ObservationJsonl => &["elements.graph/2.0"],
        }
    }

    #[must_use]
    pub const fn export_format(self) -> &'static str {
        match self {
            Self::IntentJsonl | Self::V8IntentJsonl => "elements.intent-element/8.0-jsonl",
            Self::ScaffoldJsonl => "elements.scaffold/8.0-jsonl",
            Self::ObservationJsonl => "elements.graph/2.0-jsonl",
        }
    }
}

/// Append-only evidence that binds an interchange stream to its published
/// manifest. The source and export witnesses are exact byte witnesses; the
/// root witness is the logical target authority witness.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SnapshotMigrationEvidence {
    pub schema_version: String,
    pub record_type: String,
    pub migration_id: V6Identity,
    pub source_format: SnapshotMigrationSourceFormat,
    pub dataset: SnapshotDatasetKind,
    pub source_schema_versions: Vec<String>,
    pub source_content_witness: ContentWitness,
    pub source_byte_count: u64,
    pub target_manifest_id: V6Identity,
    pub target_snapshot_id: V6Identity,
    pub target_root_witness: ContentWitness,
    pub target_export_format: String,
    pub target_export_witness: ContentWitness,
    pub target_export_byte_count: u64,
    pub migrated_item_count: u64,
}

/// The logical authority represented by a manifest and its chunks.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SnapshotDatasetKind {
    Intent,
    Structure,
}

/// The authority boundary is explicit even when the dataset kind is obvious.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SnapshotAuthority {
    DeclaredIntent,
    ObservedStructure,
}

impl SnapshotAuthority {
    const fn for_dataset(dataset: SnapshotDatasetKind) -> Self {
        match dataset {
            SnapshotDatasetKind::Intent => Self::DeclaredIntent,
            SnapshotDatasetKind::Structure => Self::ObservedStructure,
        }
    }
}

/// The exact predecessor selected by a caller before proposing a new snapshot.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SnapshotParent {
    pub snapshot_id: V6Identity,
    pub root_witness: ContentWitness,
}

/// One immutable chunk selected by ordinal and globally ordered key range.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ChunkReference {
    pub ordinal: u64,
    pub chunk_id: V6Identity,
    pub content_witness: ContentWitness,
    pub first_order_key: String,
    pub last_order_key: String,
    pub item_count: u64,
    pub relationship_count: u64,
    pub root_count: u64,
    pub revision_count: u64,
    pub byte_count: u64,
}

/// Logical totals are sums over selected chunks, never an inline record list.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SnapshotCounts {
    pub item_count: u64,
    pub relationship_count: u64,
    pub root_count: u64,
    pub revision_count: u64,
    pub byte_count: u64,
    pub chunk_count: u64,
}

/// Accountable producer and witnessed authority inputs for a snapshot.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SnapshotProvenance {
    pub producer_id: V6Identity,
    pub producer_version: V6Identity,
    pub created_at: V6Identity,
    /// Keys identify authority inputs; values are their exact content witnesses.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub input_witnesses: BTreeMap<String, ContentWitness>,
}

/// Reader/export negotiation is metadata, not a license to reinterpret data.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SnapshotCompatibility {
    pub reader_schema_version: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub export_formats: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub features: Vec<String>,
}

/// Operational bounds are per chunk/page/review operation.  They do not cap
/// the logical totals recorded in [`SnapshotCounts`].
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SnapshotQuotas {
    pub max_chunk_items: u64,
    pub max_chunk_bytes: u64,
    pub max_page_items: u64,
    pub max_page_bytes: u64,
    pub max_review_batch_items: u64,
    pub max_roots_per_chunk: u64,
    pub max_sources_per_page: u64,
    pub max_conflicts_per_page: u64,
    pub max_candidates_per_page: u64,
    pub max_scopes_per_page: u64,
    pub max_selector_values_per_request: u64,
    pub max_extensions_per_chunk: u64,
    pub max_input_witnesses_per_manifest: u64,
}

impl Default for SnapshotQuotas {
    fn default() -> Self {
        Self {
            max_chunk_items: MAX_V8_ELEMENTS as u64,
            max_chunk_bytes: 8 * 1024 * 1024,
            max_page_items: 256,
            max_page_bytes: 1024 * 1024,
            max_review_batch_items: 1024,
            max_roots_per_chunk: MAX_V8_ELEMENTS as u64,
            max_sources_per_page: MAX_V8_SCOPES as u64,
            max_conflicts_per_page: MAX_V8_CONFLICTS as u64,
            max_candidates_per_page: MAX_V8_CANDIDATES as u64,
            max_scopes_per_page: MAX_V8_SCOPES as u64,
            max_selector_values_per_request: MAX_V8_SELECTOR_VALUES as u64,
            max_extensions_per_chunk: MAX_V8_EXTENSIONS as u64,
            max_input_witnesses_per_manifest: MAX_V8_INPUT_WITNESSES as u64,
        }
    }
}

/// A manifest is the only object that defines the selected logical snapshot.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SnapshotManifest {
    pub schema_version: String,
    pub record_type: String,
    pub manifest_id: V6Identity,
    pub snapshot_id: V6Identity,
    pub project_id: ProjectId,
    pub dataset: SnapshotDatasetKind,
    pub authority: SnapshotAuthority,
    pub parent_snapshot: Option<SnapshotParent>,
    pub root_witness: ContentWitness,
    pub counts: SnapshotCounts,
    pub chunks: Vec<ChunkReference>,
    pub provenance: SnapshotProvenance,
    pub compatibility: SnapshotCompatibility,
    pub quotas: SnapshotQuotas,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub extensions: BTreeMap<String, Value>,
}

/// An immutable content-addressed payload.  Chunks may be shared by manifests.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ContentChunk {
    pub schema_version: String,
    pub record_type: String,
    pub chunk_id: V6Identity,
    pub dataset: SnapshotDatasetKind,
    pub encoding: String,
    pub item_count: u64,
    pub relationship_count: u64,
    pub root_count: u64,
    pub revision_count: u64,
    pub byte_count: u64,
    pub first_order_key: String,
    pub last_order_key: String,
    pub content_witness: ContentWitness,
    pub items: Vec<ChunkItem>,
}

/// Explicit resource limits for one bulk artifact upload. These limits apply
/// to the upload protocol and never to the logical snapshot totals.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct BulkArtifactLimits {
    pub max_artifact_bytes: u64,
    pub max_chunk_bytes: u64,
    pub max_line_bytes: u64,
    pub max_chunks: u64,
}

impl Default for BulkArtifactLimits {
    fn default() -> Self {
        Self {
            max_artifact_bytes: 256 * 1024 * 1024,
            max_chunk_bytes: 8 * 1024 * 1024,
            max_line_bytes: 1024 * 1024,
            max_chunks: 4096,
        }
    }
}

/// A digest and accounting record for one complete NDJSON upload chunk.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct BulkArtifactChunkReference {
    pub ordinal: u64,
    pub content_witness: ContentWitness,
    pub byte_count: u64,
    pub line_count: u64,
}

/// The exact, immutable description used to finalize a bulk artifact.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct BulkArtifactManifest {
    pub schema_version: String,
    pub record_type: String,
    pub manifest_id: V6Identity,
    pub artifact_id: V6Identity,
    /// Opaque authorization scope supplied by the owning request/session.
    pub scope_id: V6Identity,
    pub encoding: String,
    pub content_witness: ContentWitness,
    pub byte_count: u64,
    pub line_count: u64,
    pub chunks: Vec<BulkArtifactChunkReference>,
    pub limits: BulkArtifactLimits,
}

/// A bounded, path-free locator for a finalized artifact.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct BulkArtifactHandle {
    pub schema_version: String,
    pub record_type: String,
    pub manifest_id: V6Identity,
    pub artifact_id: V6Identity,
    pub scope_id: V6Identity,
    pub content_witness: ContentWitness,
    pub byte_count: u64,
    pub line_count: u64,
}

impl BulkArtifactManifest {
    #[must_use]
    pub fn handle(&self) -> BulkArtifactHandle {
        BulkArtifactHandle {
            schema_version: BULK_ARTIFACT_HANDLE_SCHEMA_VERSION.into(),
            record_type: BULK_ARTIFACT_HANDLE_RECORD_TYPE.into(),
            manifest_id: self.manifest_id.clone(),
            artifact_id: self.artifact_id.clone(),
            scope_id: self.scope_id.clone(),
            content_witness: self.content_witness.clone(),
            byte_count: self.byte_count,
            line_count: self.line_count,
        }
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum BulkArtifactValidationCode {
    UnsupportedSchemaVersion,
    InvalidRecordType,
    InvalidEncoding,
    InvalidQuota,
    EmptyChunk,
    InvalidOrdering,
    DuplicateChunk,
    CountMismatch,
    QuotaExceeded,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct BulkArtifactValidationIssue {
    pub code: BulkArtifactValidationCode,
    pub field: String,
    pub message: String,
}

#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct BulkArtifactValidationResult {
    pub issues: Vec<BulkArtifactValidationIssue>,
}

impl BulkArtifactValidationResult {
    #[must_use]
    pub fn is_valid(&self) -> bool {
        self.issues.is_empty()
    }

    fn error(
        &mut self,
        code: BulkArtifactValidationCode,
        field: impl Into<String>,
        message: impl Into<String>,
    ) {
        self.issues.push(BulkArtifactValidationIssue {
            code,
            field: field.into(),
            message: message.into(),
        });
    }
}

impl BulkArtifactManifest {
    #[must_use]
    pub fn validate(&self) -> BulkArtifactValidationResult {
        validate_bulk_artifact_manifest(self)
    }
}

#[must_use]
pub fn compute_bulk_artifact_chunk_witness(bytes: &[u8]) -> ContentWitness {
    witness(BULK_ARTIFACT_CHUNK_WITNESS_DOMAIN, bytes)
}

#[must_use]
pub fn compute_bulk_artifact_witness(bytes: &[u8]) -> ContentWitness {
    witness(BULK_ARTIFACT_WITNESS_DOMAIN, bytes)
}

#[must_use]
#[allow(clippy::too_many_lines)]
pub fn validate_bulk_artifact_manifest(
    manifest: &BulkArtifactManifest,
) -> BulkArtifactValidationResult {
    let mut result = BulkArtifactValidationResult::default();
    if manifest.schema_version != BULK_ARTIFACT_MANIFEST_SCHEMA_VERSION {
        result.error(
            BulkArtifactValidationCode::UnsupportedSchemaVersion,
            "schema_version",
            format!("must be {BULK_ARTIFACT_MANIFEST_SCHEMA_VERSION}"),
        );
    }
    if manifest.record_type != BULK_ARTIFACT_MANIFEST_RECORD_TYPE {
        result.error(
            BulkArtifactValidationCode::InvalidRecordType,
            "record_type",
            format!("must be {BULK_ARTIFACT_MANIFEST_RECORD_TYPE}"),
        );
    }
    if manifest.encoding != BULK_ARTIFACT_NDJSON_ENCODING {
        result.error(
            BulkArtifactValidationCode::InvalidEncoding,
            "encoding",
            format!("must be {BULK_ARTIFACT_NDJSON_ENCODING}"),
        );
    }
    let limits = manifest.limits;
    if limits.max_artifact_bytes == 0
        || limits.max_chunk_bytes == 0
        || limits.max_line_bytes == 0
        || limits.max_chunks == 0
        || limits.max_chunk_bytes > limits.max_artifact_bytes
    {
        result.error(
            BulkArtifactValidationCode::InvalidQuota,
            "limits",
            "limits must be positive and chunk bytes cannot exceed artifact bytes",
        );
    }
    if manifest.chunks.is_empty() {
        result.error(
            BulkArtifactValidationCode::EmptyChunk,
            "chunks",
            "a bulk artifact must contain at least one chunk",
        );
    }
    if manifest.chunks.len() as u64 > limits.max_chunks {
        result.error(
            BulkArtifactValidationCode::QuotaExceeded,
            "chunks",
            "chunk count exceeds the upload quota",
        );
    }
    let mut byte_count = 0_u64;
    let mut line_count = 0_u64;
    for (index, chunk) in manifest.chunks.iter().enumerate() {
        if chunk.ordinal != index as u64 {
            result.error(
                BulkArtifactValidationCode::InvalidOrdering,
                format!("chunks[{index}].ordinal"),
                "chunk ordinals must be consecutive starting at zero",
            );
        }
        if chunk.byte_count == 0 || chunk.line_count == 0 {
            result.error(
                BulkArtifactValidationCode::EmptyChunk,
                format!("chunks[{index}]"),
                "chunks must contain at least one NDJSON line",
            );
        }
        if chunk.byte_count > limits.max_chunk_bytes {
            result.error(
                BulkArtifactValidationCode::QuotaExceeded,
                format!("chunks[{index}].byte_count"),
                "chunk exceeds max_chunk_bytes",
            );
        }
        byte_count = byte_count.saturating_add(chunk.byte_count);
        line_count = line_count.saturating_add(chunk.line_count);
    }
    if byte_count != manifest.byte_count || line_count != manifest.line_count {
        result.error(
            BulkArtifactValidationCode::CountMismatch,
            "counts",
            "manifest counts must equal the selected chunk totals",
        );
    }
    if manifest.byte_count > limits.max_artifact_bytes {
        result.error(
            BulkArtifactValidationCode::QuotaExceeded,
            "byte_count",
            "artifact exceeds max_artifact_bytes",
        );
    }
    result.issues.sort_by(|left, right| {
        (&left.field, left.code, &left.message).cmp(&(&right.field, right.code, &right.message))
    });
    result
}

/// The explicit key keeps ordering language-neutral while leaving record
/// interpretation to the intent or structure authority.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ChunkItem {
    pub order_key: String,
    pub value: Value,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SnapshotValidationCode {
    UnsupportedSchemaVersion,
    InvalidRecordType,
    AuthorityMismatch,
    InvalidEncoding,
    EmptyChunk,
    InvalidOrdering,
    DuplicateChunk,
    NonConsecutiveOrdinal,
    CountMismatch,
    ByteCountMismatch,
    ContentWitnessMismatch,
    RootWitnessMismatch,
    QuotaExceeded,
    InvalidQuota,
    InvalidExtension,
    TooManyExtensions,
    InvalidCompatibility,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SnapshotValidationIssue {
    pub code: SnapshotValidationCode,
    pub field: String,
    pub message: String,
}

#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SnapshotValidationResult {
    pub issues: Vec<SnapshotValidationIssue>,
}

impl SnapshotValidationResult {
    #[must_use]
    pub fn is_valid(&self) -> bool {
        self.issues.is_empty()
    }

    #[must_use]
    pub fn has_errors(&self) -> bool {
        !self.is_valid()
    }

    fn error(
        &mut self,
        code: SnapshotValidationCode,
        field: impl Into<String>,
        message: impl Into<String>,
    ) {
        self.issues.push(SnapshotValidationIssue {
            code,
            field: field.into(),
            message: message.into(),
        });
    }

    fn sort(&mut self) {
        self.issues.sort_by(|left, right| {
            (&left.field, left.code, &left.message).cmp(&(&right.field, right.code, &right.message))
        });
    }
}

impl SnapshotManifest {
    #[must_use]
    pub fn validate(&self) -> SnapshotValidationResult {
        validate_snapshot_manifest(self)
    }
}

impl ContentChunk {
    #[must_use]
    pub fn validate(&self) -> SnapshotValidationResult {
        validate_content_chunk(self, &SnapshotQuotas::default())
    }
}

/// Canonical UTF-8 JSON bytes used for a chunk content witness.
///
/// # Errors
///
/// Returns a serialization error when an item value cannot be represented as
/// JSON bytes.
pub fn canonical_chunk_bytes(items: &[ChunkItem]) -> Result<Vec<u8>, serde_json::Error> {
    let mut value = serde_json::to_value(items)?;
    canonicalize_json(&mut value);
    serde_json::to_vec(&value)
}

/// Compute the witness over ordered chunk content, excluding chunk metadata.
///
/// # Errors
///
/// Returns a serialization error when an item value cannot be represented as
/// canonical JSON bytes.
pub fn compute_content_chunk_witness(
    items: &[ChunkItem],
) -> Result<ContentWitness, serde_json::Error> {
    let bytes = canonical_chunk_bytes(items)?;
    Ok(witness(CONTENT_CHUNK_WITNESS_DOMAIN, &bytes))
}

/// Compute the manifest root over identity, ordered chunk references, and
/// logical totals.  Producer metadata, extensions, and the root field itself
/// are excluded so operational annotations cannot change the logical root.
///
/// # Errors
///
/// Returns a serialization error when the root material cannot be represented
/// as canonical JSON bytes.
pub fn compute_snapshot_root_witness(
    manifest: &SnapshotManifest,
) -> Result<ContentWitness, serde_json::Error> {
    #[derive(Serialize)]
    struct RootMaterial<'a> {
        schema_version: &'a str,
        snapshot_id: &'a V6Identity,
        project_id: &'a ProjectId,
        dataset: SnapshotDatasetKind,
        counts: &'a SnapshotCounts,
        chunks: &'a [ChunkReference],
    }

    let material = RootMaterial {
        schema_version: &manifest.schema_version,
        snapshot_id: &manifest.snapshot_id,
        project_id: &manifest.project_id,
        dataset: manifest.dataset,
        counts: &manifest.counts,
        chunks: &manifest.chunks,
    };
    let mut value = serde_json::to_value(material)?;
    canonicalize_json(&mut value);
    let bytes = serde_json::to_vec(&value)?;
    Ok(witness(SNAPSHOT_MANIFEST_ROOT_DOMAIN, &bytes))
}

#[must_use]
pub fn validate_snapshot_manifest(manifest: &SnapshotManifest) -> SnapshotValidationResult {
    let mut result = SnapshotValidationResult::default();
    if manifest.schema_version != SNAPSHOT_MANIFEST_SCHEMA_VERSION {
        result.error(
            SnapshotValidationCode::UnsupportedSchemaVersion,
            "schema_version",
            format!("must be {SNAPSHOT_MANIFEST_SCHEMA_VERSION}"),
        );
    }
    if manifest.record_type != SNAPSHOT_MANIFEST_RECORD_TYPE {
        result.error(
            SnapshotValidationCode::InvalidRecordType,
            "record_type",
            format!("must be {SNAPSHOT_MANIFEST_RECORD_TYPE}"),
        );
    }
    if manifest.authority != SnapshotAuthority::for_dataset(manifest.dataset) {
        result.error(
            SnapshotValidationCode::AuthorityMismatch,
            "authority",
            "intent and observed structure are separate authorities",
        );
    }
    validate_quotas(&manifest.quotas, &mut result);
    validate_extensions(
        &manifest.extensions,
        manifest.quotas.max_extensions_per_chunk,
        "extensions",
        &mut result,
    );
    validate_manifest_metadata(manifest, &mut result);

    let totals = validate_manifest_chunks(manifest, &mut result);
    if totals != manifest.counts {
        result.error(
            SnapshotValidationCode::CountMismatch,
            "counts",
            "logical counts must equal the sums of the selected chunks",
        );
    }
    match compute_snapshot_root_witness(manifest) {
        Ok(expected) if expected != manifest.root_witness => result.error(
            SnapshotValidationCode::RootWitnessMismatch,
            "root_witness",
            format!("does not match canonical manifest root; expected {expected}"),
        ),
        Err(error) => result.error(
            SnapshotValidationCode::RootWitnessMismatch,
            "root_witness",
            error.to_string(),
        ),
        Ok(_) => {}
    }
    result.sort();
    result
}

fn validate_manifest_chunks(
    manifest: &SnapshotManifest,
    result: &mut SnapshotValidationResult,
) -> SnapshotCounts {
    let mut totals = SnapshotCounts::default();
    let mut previous_last_key: Option<&str> = None;
    let mut chunk_ids = std::collections::BTreeSet::new();
    let mut chunk_witnesses = std::collections::BTreeSet::new();
    for (index, chunk) in manifest.chunks.iter().enumerate() {
        if chunk.ordinal != index as u64 {
            result.error(
                SnapshotValidationCode::NonConsecutiveOrdinal,
                format!("chunks[{index}].ordinal"),
                "chunk ordinals must start at zero and increase by one",
            );
        }
        if !chunk_ids.insert(chunk.chunk_id.as_str())
            || !chunk_witnesses.insert(chunk.content_witness.as_str())
        {
            result.error(
                SnapshotValidationCode::DuplicateChunk,
                format!("chunks[{index}]"),
                "chunk IDs and content witnesses must be unique",
            );
        }
        validate_chunk_reference(chunk, index, previous_last_key, &manifest.quotas, result);
        previous_last_key = Some(chunk.last_order_key.as_str());
        add_total(
            &mut totals.item_count,
            chunk.item_count,
            format!("chunks[{index}].item_count"),
            result,
        );
        add_total(
            &mut totals.relationship_count,
            chunk.relationship_count,
            format!("chunks[{index}].relationship_count"),
            result,
        );
        add_total(
            &mut totals.root_count,
            chunk.root_count,
            format!("chunks[{index}].root_count"),
            result,
        );
        add_total(
            &mut totals.revision_count,
            chunk.revision_count,
            format!("chunks[{index}].revision_count"),
            result,
        );
        add_total(
            &mut totals.byte_count,
            chunk.byte_count,
            format!("chunks[{index}].byte_count"),
            result,
        );
    }
    totals.chunk_count = manifest.chunks.len() as u64;
    totals
}

fn add_total(total: &mut u64, value: u64, field: String, result: &mut SnapshotValidationResult) {
    if let Some(sum) = total.checked_add(value) {
        *total = sum;
    } else {
        result.error(
            SnapshotValidationCode::CountMismatch,
            field,
            "logical count overflows the u64 contract",
        );
    }
}

fn validate_manifest_metadata(manifest: &SnapshotManifest, result: &mut SnapshotValidationResult) {
    if manifest
        .compatibility
        .reader_schema_version
        .trim()
        .is_empty()
        || !is_sorted_unique(&manifest.compatibility.export_formats)
        || !is_sorted_unique(&manifest.compatibility.features)
    {
        result.error(
            SnapshotValidationCode::InvalidCompatibility,
            "compatibility",
            "reader version must be non-empty and lists must be sorted and unique",
        );
    }
    if manifest.provenance.input_witnesses.len() as u64
        > manifest.quotas.max_input_witnesses_per_manifest
    {
        result.error(
            SnapshotValidationCode::QuotaExceeded,
            "provenance.input_witnesses",
            "input witness count exceeds the manifest quota",
        );
    }
}

#[must_use]
pub fn validate_content_chunk(
    chunk: &ContentChunk,
    quotas: &SnapshotQuotas,
) -> SnapshotValidationResult {
    let mut result = SnapshotValidationResult::default();
    validate_quotas(quotas, &mut result);
    if chunk.schema_version != CONTENT_CHUNK_SCHEMA_VERSION {
        result.error(
            SnapshotValidationCode::UnsupportedSchemaVersion,
            "schema_version",
            format!("must be {CONTENT_CHUNK_SCHEMA_VERSION}"),
        );
    }
    if chunk.record_type != CONTENT_CHUNK_RECORD_TYPE {
        result.error(
            SnapshotValidationCode::InvalidRecordType,
            "record_type",
            format!("must be {CONTENT_CHUNK_RECORD_TYPE}"),
        );
    }
    if chunk.encoding != CANONICAL_CHUNK_ENCODING {
        result.error(
            SnapshotValidationCode::InvalidEncoding,
            "encoding",
            format!("must be {CANONICAL_CHUNK_ENCODING}"),
        );
    }
    if chunk.items.is_empty() {
        result.error(
            SnapshotValidationCode::EmptyChunk,
            "items",
            "a content chunk must contain at least one item",
        );
    }
    if chunk.items.len() as u64 != chunk.item_count {
        result.error(
            SnapshotValidationCode::CountMismatch,
            "item_count",
            "item_count must equal items length",
        );
    }
    if chunk.item_count > quotas.max_chunk_items || chunk.byte_count > quotas.max_chunk_bytes {
        result.error(
            SnapshotValidationCode::QuotaExceeded,
            "chunk",
            "chunk exceeds its configured item or byte quota",
        );
    }
    let mut previous: Option<&str> = None;
    for (index, item) in chunk.items.iter().enumerate() {
        if item.order_key.trim().is_empty()
            || previous.is_some_and(|key| key >= item.order_key.as_str())
        {
            result.error(
                SnapshotValidationCode::InvalidOrdering,
                format!("items[{index}].order_key"),
                "order keys must be non-empty, sorted, and unique",
            );
        }
        previous = Some(item.order_key.as_str());
    }
    if chunk
        .items
        .first()
        .is_some_and(|item| item.order_key != chunk.first_order_key)
        || chunk
            .items
            .last()
            .is_some_and(|item| item.order_key != chunk.last_order_key)
    {
        result.error(
            SnapshotValidationCode::InvalidOrdering,
            "first_order_key",
            "chunk boundaries must equal the first and last item order keys",
        );
    }
    match canonical_chunk_bytes(&chunk.items) {
        Ok(bytes) => {
            if bytes.len() as u64 != chunk.byte_count {
                result.error(
                    SnapshotValidationCode::ByteCountMismatch,
                    "byte_count",
                    "byte_count must equal canonical UTF-8 content length",
                );
            }
            let expected = witness(CONTENT_CHUNK_WITNESS_DOMAIN, &bytes);
            if expected != chunk.content_witness {
                result.error(
                    SnapshotValidationCode::ContentWitnessMismatch,
                    "content_witness",
                    format!("does not match canonical chunk content; expected {expected}"),
                );
            }
        }
        Err(error) => result.error(
            SnapshotValidationCode::ContentWitnessMismatch,
            "content_witness",
            error.to_string(),
        ),
    }
    result.sort();
    result
}

fn validate_chunk_reference(
    chunk: &ChunkReference,
    index: usize,
    previous_last_key: Option<&str>,
    quotas: &SnapshotQuotas,
    result: &mut SnapshotValidationResult,
) {
    if chunk.first_order_key.trim().is_empty()
        || chunk.last_order_key < chunk.first_order_key
        || previous_last_key.is_some_and(|key| key >= chunk.first_order_key.as_str())
    {
        result.error(
            SnapshotValidationCode::InvalidOrdering,
            format!("chunks[{index}]"),
            "chunk ranges must be non-empty and strictly increasing",
        );
    }
    if chunk.item_count == 0
        || chunk.item_count > quotas.max_chunk_items
        || chunk.byte_count > quotas.max_chunk_bytes
        || chunk.root_count > quotas.max_roots_per_chunk
    {
        result.error(
            SnapshotValidationCode::QuotaExceeded,
            format!("chunks[{index}]"),
            "chunk is empty or exceeds a per-chunk quota",
        );
    }
}

fn validate_quotas(quotas: &SnapshotQuotas, result: &mut SnapshotValidationResult) {
    let values = [
        quotas.max_chunk_items,
        quotas.max_chunk_bytes,
        quotas.max_page_items,
        quotas.max_page_bytes,
        quotas.max_review_batch_items,
        quotas.max_roots_per_chunk,
        quotas.max_sources_per_page,
        quotas.max_conflicts_per_page,
        quotas.max_candidates_per_page,
        quotas.max_scopes_per_page,
        quotas.max_selector_values_per_request,
        quotas.max_extensions_per_chunk,
        quotas.max_input_witnesses_per_manifest,
    ];
    if values.into_iter().any(|value| value == 0) {
        result.error(
            SnapshotValidationCode::InvalidQuota,
            "quotas",
            "all operational quotas must be positive",
        );
    }
}

fn validate_extensions(
    extensions: &BTreeMap<String, Value>,
    maximum: u64,
    field: &str,
    result: &mut SnapshotValidationResult,
) {
    if extensions.len() as u64 > maximum {
        result.error(
            SnapshotValidationCode::TooManyExtensions,
            field,
            "extension count exceeds its quota",
        );
    }
    for key in extensions.keys() {
        let valid = key.starts_with("x-")
            && key.len() > 2
            && key[2..].bytes().all(|byte| {
                byte.is_ascii_lowercase()
                    || byte.is_ascii_digit()
                    || matches!(byte, b'.' | b'_' | b'/' | b'-')
            });
        if !valid {
            result.error(
                SnapshotValidationCode::InvalidExtension,
                format!("{field}.{key}"),
                "extension names must use the x- namespace and lowercase token characters",
            );
        }
    }
}

fn is_sorted_unique(values: &[String]) -> bool {
    values.windows(2).all(|pair| pair[0] < pair[1])
}

fn witness(domain: &[u8], bytes: &[u8]) -> ContentWitness {
    let mut digest = Sha256::new();
    digest.update(domain);
    digest.update(bytes);
    ContentWitness::new(format!("sha256:{:x}", digest.finalize()))
        .expect("SHA-256 digest always forms a content witness")
}

fn canonicalize_json(value: &mut Value) {
    match value {
        Value::Array(values) => values.iter_mut().for_each(canonicalize_json),
        Value::Object(object) => {
            let original = std::mem::take(object);
            let mut ordered = BTreeMap::new();
            for (key, mut value) in original {
                canonicalize_json(&mut value);
                ordered.insert(key, value);
            }
            object.extend(ordered);
        }
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn witness_for(byte: char) -> ContentWitness {
        ContentWitness::new(format!("sha256:{}", byte.to_string().repeat(64))).unwrap()
    }

    fn item(key: &str, value: Value) -> ChunkItem {
        ChunkItem {
            order_key: key.into(),
            value,
        }
    }

    fn chunk() -> ContentChunk {
        let items = vec![
            item(
                "intent:001",
                serde_json::json!({"id":"intent:001","kind":"layer"}),
            ),
            item(
                "intent:002",
                serde_json::json!({"id":"intent:002","kind":"layer"}),
            ),
        ];
        let bytes = canonical_chunk_bytes(&items).unwrap();
        ContentChunk {
            schema_version: CONTENT_CHUNK_SCHEMA_VERSION.into(),
            record_type: CONTENT_CHUNK_RECORD_TYPE.into(),
            chunk_id: V6Identity::new("chunk:001").unwrap(),
            dataset: SnapshotDatasetKind::Intent,
            encoding: CANONICAL_CHUNK_ENCODING.into(),
            item_count: 2,
            relationship_count: 0,
            root_count: 1,
            revision_count: 2,
            byte_count: bytes.len() as u64,
            first_order_key: "intent:001".into(),
            last_order_key: "intent:002".into(),
            content_witness: compute_content_chunk_witness(&items).unwrap(),
            items,
        }
    }

    fn manifest(reference: ChunkReference) -> SnapshotManifest {
        let mut value = SnapshotManifest {
            schema_version: SNAPSHOT_MANIFEST_SCHEMA_VERSION.into(),
            record_type: SNAPSHOT_MANIFEST_RECORD_TYPE.into(),
            manifest_id: V6Identity::new("manifest:001").unwrap(),
            snapshot_id: V6Identity::new("snapshot:001").unwrap(),
            project_id: ProjectId::new("project:test").unwrap(),
            dataset: SnapshotDatasetKind::Intent,
            authority: SnapshotAuthority::DeclaredIntent,
            parent_snapshot: None,
            root_witness: witness_for('0'),
            counts: SnapshotCounts {
                item_count: 2,
                relationship_count: 0,
                root_count: 1,
                revision_count: 2,
                byte_count: reference.byte_count,
                chunk_count: 1,
            },
            chunks: vec![reference],
            provenance: SnapshotProvenance {
                producer_id: V6Identity::new("producer:test").unwrap(),
                producer_version: V6Identity::new("producer-version:1").unwrap(),
                created_at: V6Identity::new("2026-08-30T00:00:00Z").unwrap(),
                input_witnesses: BTreeMap::new(),
            },
            compatibility: SnapshotCompatibility {
                reader_schema_version: SNAPSHOT_MANIFEST_SCHEMA_VERSION.into(),
                export_formats: vec!["elements.jsonl/1".into()],
                features: vec!["chunked".into()],
            },
            quotas: SnapshotQuotas::default(),
            extensions: BTreeMap::new(),
        };
        value.root_witness = compute_snapshot_root_witness(&value).unwrap();
        value
    }

    fn reference(value: &ContentChunk) -> ChunkReference {
        ChunkReference {
            ordinal: 0,
            chunk_id: value.chunk_id.clone(),
            content_witness: value.content_witness.clone(),
            first_order_key: value.first_order_key.clone(),
            last_order_key: value.last_order_key.clone(),
            item_count: value.item_count,
            relationship_count: value.relationship_count,
            root_count: value.root_count,
            revision_count: value.revision_count,
            byte_count: value.byte_count,
        }
    }

    #[test]
    fn valid_chunk_and_manifest_round_trip_with_canonical_witnesses() {
        let chunk = chunk();
        assert!(
            chunk.validate().is_valid(),
            "{:#?}",
            chunk.validate().issues
        );
        let manifest = manifest(reference(&chunk));
        assert!(
            manifest.validate().is_valid(),
            "{:#?}",
            manifest.validate().issues
        );
        let encoded = serde_json::to_vec(&manifest).unwrap();
        assert_eq!(
            serde_json::from_slice::<SnapshotManifest>(&encoded).unwrap(),
            manifest
        );
    }

    #[test]
    fn canonical_chunk_witness_ignores_object_member_order_but_not_item_order() {
        let first = vec![item("a", serde_json::json!({"b":1,"a":2}))];
        let second = vec![item("a", serde_json::json!({"a":2,"b":1}))];
        assert_eq!(
            compute_content_chunk_witness(&first).unwrap(),
            compute_content_chunk_witness(&second).unwrap()
        );
        let reordered = vec![
            item("b", serde_json::json!({})),
            item("a", serde_json::json!({})),
        ];
        assert_ne!(
            compute_content_chunk_witness(&first).unwrap(),
            compute_content_chunk_witness(&reordered).unwrap()
        );
    }

    #[test]
    fn canonical_serde_json_profile_conformance_vectors() {
        assert_eq!(CANONICAL_CHUNK_ENCODING, "json-array-utf8/1");
        assert_eq!(
            CONTENT_CHUNK_WITNESS_DOMAIN,
            b"elements.content-chunk/content/1\0"
        );
        assert_eq!(
            SNAPSHOT_MANIFEST_ROOT_DOMAIN,
            b"elements.snapshot-manifest/root/1\0"
        );
        let value: Value =
            serde_json::from_str(r#"{"z":-0.0,"é":"\u0000\n\"\\","a":[1.0,1e-6,1e-7,1e20,1e21]}"#)
                .unwrap();
        let mut canonical = value.clone();
        canonicalize_json(&mut canonical);
        assert_eq!(
            serde_json::to_vec(&canonical).unwrap(),
            r#"{"a":[1.0,1e-6,1e-7,1e+20,1e+21],"z":-0.0,"é":"\u0000\n\"\\"}"#.as_bytes(),
        );
        let first = vec![item("a", serde_json::json!({"b":1,"a":2}))];
        assert_eq!(
            compute_content_chunk_witness(&first).unwrap().as_str(),
            "sha256:0a241a89d7ed7d7f1e179c42b609583dae3b0fc61a38e809026f47b2193cc66c"
        );
        let root = manifest(reference(&chunk()));
        assert_eq!(
            compute_snapshot_root_witness(&root).unwrap().as_str(),
            "sha256:e93babb1677000e4775d77bbeca924ac85de6df4372eec8b2303a028b6876e85"
        );
    }

    #[test]
    fn malformed_and_boundary_cases_are_reported_without_persistence() {
        let mut value = chunk();
        value.items[1].order_key = value.items[0].order_key.clone();
        let report = value.validate();
        assert!(
            report
                .issues
                .iter()
                .any(|issue| issue.code == SnapshotValidationCode::InvalidOrdering)
        );

        value = chunk();
        value.content_witness = witness_for('f');
        assert!(
            value
                .validate()
                .issues
                .iter()
                .any(|issue| issue.code == SnapshotValidationCode::ContentWitnessMismatch)
        );

        let mut manifest_value = manifest(reference(&chunk()));
        manifest_value.root_witness = witness_for('f');
        assert!(
            manifest_value
                .validate()
                .issues
                .iter()
                .any(|issue| issue.code == SnapshotValidationCode::RootWitnessMismatch)
        );

        manifest_value = manifest(reference(&chunk()));
        manifest_value.authority = SnapshotAuthority::ObservedStructure;
        manifest_value.quotas.max_page_items = 0;
        manifest_value
            .extensions
            .insert("future".into(), serde_json::json!(true));
        let report = manifest_value.validate();
        assert!(
            report
                .issues
                .iter()
                .any(|issue| issue.code == SnapshotValidationCode::AuthorityMismatch)
        );
        assert!(
            report
                .issues
                .iter()
                .any(|issue| issue.code == SnapshotValidationCode::InvalidQuota)
        );
        assert!(
            report
                .issues
                .iter()
                .any(|issue| issue.code == SnapshotValidationCode::InvalidExtension)
        );

        let mut encoded = serde_json::to_value(manifest_value).unwrap();
        encoded["unexpected"] = serde_json::json!(true);
        assert!(serde_json::from_value::<SnapshotManifest>(encoded).is_err());

        let mut bounded = chunk();
        bounded.item_count = SnapshotQuotas::default().max_chunk_items + 1;
        assert!(
            bounded
                .validate()
                .issues
                .iter()
                .any(|issue| issue.code == SnapshotValidationCode::CountMismatch)
        );
    }

    #[test]
    fn logical_totals_are_not_the_v8_element_ceiling() {
        let quotas = SnapshotQuotas::default();
        assert_eq!(quotas.max_chunk_items, MAX_V8_ELEMENTS as u64);
        assert_eq!(quotas.max_roots_per_chunk, MAX_V8_ELEMENTS as u64);
        assert_eq!(quotas.max_page_items, 256);
        assert!(
            SnapshotCounts {
                item_count: u64::MAX,
                ..SnapshotCounts::default()
            }
            .item_count
                > quotas.max_chunk_items
        );
    }
}
