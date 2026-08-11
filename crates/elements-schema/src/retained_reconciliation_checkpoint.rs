//! Durable, append-only reconciliation checkpoint identities and history.
//!
//! A checkpoint retains one complete ephemeral evidence closure, but gives that
//! closure independent canonical history and revision identities. The embedded
//! bundle is evidence and promotion provenance; it never becomes a second
//! repository authority and cannot itself be used as a reconciliation anchor.

use std::{
    cmp::Ordering,
    collections::{BTreeMap, BTreeSet},
    fmt,
};

use chrono::DateTime;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::{
    ApplicabilityContext, ContentWitness, EphemeralReconciliationBundle, ProjectId,
    ReconciliationAspect, ReconciliationChangeAnchor, ReconciliationRecord, ReconciliationState,
    SnapshotWitness, V6Identity, compute_reconciliation_bundle_content_witness,
};

/// Wire schema for one retained checkpoint revision.
pub const RETAINED_RECONCILIATION_CHECKPOINT_SCHEMA_VERSION: &str =
    "elements.retained_reconciliation_checkpoint/1.0";
/// Wire schema for one atomically appended JSONL batch.
pub const RETAINED_RECONCILIATION_CHECKPOINT_BATCH_SCHEMA_VERSION: &str =
    "elements.retained_reconciliation_checkpoint_batch/1.0";
/// Canonical repository-relative retained history artifact.
pub const RETAINED_RECONCILIATION_CHECKPOINT_PATH: &str =
    ".elements/elements.reconciliation-checkpoints.jsonl";
/// Bound on checkpoint revisions committed in one atomic batch.
pub const RETAINED_RECONCILIATION_CHECKPOINT_MAX_BATCH_RECORDS: usize = 10_000;
/// Maximum encoded size of one atomic JSONL batch (including its newline).
pub const RETAINED_RECONCILIATION_CHECKPOINT_MAX_BATCH_BYTES: usize = 64 * 1024 * 1024;
/// Default number of retained checkpoint summaries returned by discovery.
pub const RETAINED_CHECKPOINT_QUERY_DEFAULT_ITEMS: usize = 32;
/// Hard item ceiling for one retained checkpoint discovery page.
pub const RETAINED_CHECKPOINT_QUERY_MAX_ITEMS: usize = 128;
/// Default complete response byte budget for retained checkpoint discovery.
pub const RETAINED_CHECKPOINT_QUERY_DEFAULT_BYTES: usize = 1024 * 1024;
/// Hard complete response byte ceiling for retained checkpoint discovery.
pub const RETAINED_CHECKPOINT_QUERY_MAX_BYTES: usize = 8 * 1024 * 1024;
/// Default approximate-token budget for retained checkpoint discovery.
pub const RETAINED_CHECKPOINT_QUERY_DEFAULT_TOKENS: usize = 256 * 1024;
/// Hard approximate-token ceiling for retained checkpoint discovery.
pub const RETAINED_CHECKPOINT_QUERY_MAX_TOKENS: usize = 2 * 1024 * 1024;

/// The only reconciliation authorities that consumers may encounter.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ReconciliationAnchorAuthority {
    EphemeralBundle,
    RetainedCheckpointRevision,
}

impl ReconciliationAnchorAuthority {
    /// Only an exact retained revision is eligible as an anchor.
    #[must_use]
    pub const fn may_anchor(self) -> bool {
        matches!(self, Self::RetainedCheckpointRevision)
    }
}

/// Exact provenance mapping when temporary evidence is promoted to retention.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RetainedReconciliationIdentityMapping {
    pub ephemeral_reconciliation_id: V6Identity,
    pub ephemeral_revision_id: V6Identity,
    pub ephemeral_content_witness: ContentWitness,
    pub retained_reconciliation_id: V6Identity,
    pub retained_revision_id: V6Identity,
    pub retained_content_witness: ContentWitness,
}

impl RetainedReconciliationIdentityMapping {
    /// Only the retained side of this mapping is an eligible future anchor.
    #[must_use]
    pub const fn anchor_authority(&self) -> ReconciliationAnchorAuthority {
        ReconciliationAnchorAuthority::RetainedCheckpointRevision
    }
}

/// Exact provenance mapping when temporary evidence is promoted to retention.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct EphemeralCheckpointPromotion {
    pub ephemeral_bundle_id: V6Identity,
    pub ephemeral_run_id: V6Identity,
    pub ephemeral_content_witness: ContentWitness,
    pub reconciliations: Vec<RetainedReconciliationIdentityMapping>,
}

/// One immutable revision in a stable logical reconciliation history.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RetainedReconciliationCheckpoint {
    pub schema_version: String,
    pub history_id: V6Identity,
    pub revision: u64,
    pub revision_id: V6Identity,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_revision_id: Option<V6Identity>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_content_witness: Option<ContentWitness>,
    pub run_id: V6Identity,
    pub run_content_witness: ContentWitness,
    pub retained_at: V6Identity,
    pub promotion: EphemeralCheckpointPromotion,
    pub evidence: EphemeralReconciliationBundle,
    pub content_witness: ContentWitness,
}

impl RetainedReconciliationCheckpoint {
    /// Retained revisions, unlike their embedded ephemeral evidence, may anchor.
    #[must_use]
    pub const fn anchor_authority(&self) -> ReconciliationAnchorAuthority {
        ReconciliationAnchorAuthority::RetainedCheckpointRevision
    }
}

/// One indivisible append unit. A single JSONL line is the commit boundary.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RetainedReconciliationCheckpointBatch {
    pub schema_version: String,
    pub batch_id: V6Identity,
    pub project_id: ProjectId,
    /// Compare-and-set witness of every byte committed before this batch.
    pub expected_source_witness: ContentWitness,
    pub checkpoints: Vec<RetainedReconciliationCheckpoint>,
    pub content_witness: ContentWitness,
}

/// Stable machine-readable checkpoint/history validation failures.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RetainedCheckpointValidationCode {
    UnsupportedSchemaVersion,
    EmptyBatch,
    TooManyRecords,
    BatchTooLarge,
    InvalidEvidenceClosure,
    ProjectMismatch,
    HistoryIdentityMismatch,
    RunIdentityMismatch,
    PromotionMismatch,
    RevisionIdentityMismatch,
    InvalidContentWitness,
    InvalidBatchIdentity,
    SourceCompareAndSetMismatch,
    DuplicateIdentity,
    RevisionCollision,
    RevisionGap,
    BrokenPredecessor,
}

/// One deterministic field-level checkpoint validation issue.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RetainedCheckpointValidationIssue {
    pub code: RetainedCheckpointValidationCode,
    pub field: String,
    pub message: String,
}

/// Deterministically ordered validation result.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RetainedCheckpointValidationResult {
    pub issues: Vec<RetainedCheckpointValidationIssue>,
}

impl RetainedCheckpointValidationResult {
    #[must_use]
    pub fn has_errors(&self) -> bool {
        !self.issues.is_empty()
    }

    fn error(
        &mut self,
        code: RetainedCheckpointValidationCode,
        field: impl Into<String>,
        message: impl Into<String>,
    ) {
        self.issues.push(RetainedCheckpointValidationIssue {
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

/// Result of reading only newline-committed JSONL batches.
#[derive(Clone, Debug, PartialEq)]
pub struct RetainedCheckpointHistoryRecovery {
    pub committed_batches: Vec<RetainedReconciliationCheckpointBatch>,
    pub committed_byte_count: usize,
    /// Uncommitted final bytes. Recovery may preserve or replace these only
    /// after comparing the committed prefix witness; they are never decoded.
    pub trailing_partial_bytes: Vec<u8>,
}

/// RFC 3339 instant used by retained checkpoint evaluation-range filters.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(transparent)]
pub struct RetainedCheckpointEvaluationTime(String);

impl RetainedCheckpointEvaluationTime {
    /// Validate and retain one exact RFC 3339 spelling.
    ///
    /// # Errors
    /// Rejects values that do not identify an RFC 3339 instant.
    pub fn new(value: impl Into<String>) -> Result<Self, RetainedCheckpointEvaluationTimeError> {
        let value = value.into();
        DateTime::parse_from_rfc3339(&value).map_err(|_| RetainedCheckpointEvaluationTimeError)?;
        Ok(Self(value))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Compare this bound with an exact retained evaluation timestamp by instant.
    ///
    /// # Errors
    /// Rejects a retained value that is not itself RFC 3339.
    pub fn compare_identity(
        &self,
        retained: &V6Identity,
    ) -> Result<Ordering, RetainedCheckpointEvaluationTimeError> {
        let left = DateTime::parse_from_rfc3339(&self.0)
            .map_err(|_| RetainedCheckpointEvaluationTimeError)?;
        let right = DateTime::parse_from_rfc3339(retained.as_str())
            .map_err(|_| RetainedCheckpointEvaluationTimeError)?;
        Ok(left.cmp(&right))
    }

    /// Compare two validated spellings by instant rather than lexically.
    ///
    /// # Panics
    /// Cannot panic because construction and deserialization validate both values.
    #[must_use]
    pub fn compare_instant(&self, other: &Self) -> Ordering {
        let left = DateTime::parse_from_rfc3339(&self.0)
            .expect("evaluation time constructor validates RFC 3339");
        let right = DateTime::parse_from_rfc3339(&other.0)
            .expect("evaluation time constructor validates RFC 3339");
        left.cmp(&right)
    }

    /// Stable sortable UTC instant key.
    ///
    /// # Panics
    /// Cannot panic because construction and deserialization validate the value.
    #[must_use]
    pub fn instant_key(&self) -> (i64, u32) {
        let value = DateTime::parse_from_rfc3339(&self.0)
            .expect("evaluation time constructor validates RFC 3339");
        (value.timestamp(), value.timestamp_subsec_nanos())
    }
}

impl<'de> Deserialize<'de> for RetainedCheckpointEvaluationTime {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let value = String::deserialize(deserializer)?;
        Self::new(value).map_err(serde::de::Error::custom)
    }
}

/// Invalid RFC 3339 retained checkpoint evaluation bound.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RetainedCheckpointEvaluationTimeError;

impl fmt::Display for RetainedCheckpointEvaluationTimeError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("evaluation time must be an RFC 3339 timestamp with an offset")
    }
}

impl std::error::Error for RetainedCheckpointEvaluationTimeError {}

/// Explicit inclusive evaluation-time range for retained checkpoint discovery.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RetainedCheckpointEvaluationRange {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from: Option<RetainedCheckpointEvaluationTime>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub through: Option<RetainedCheckpointEvaluationTime>,
}

/// Typed selectors for retained checkpoint/run discovery.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RetainedCheckpointQueryFilters {
    #[serde(default)]
    pub checkpoint_revision_ids: Vec<V6Identity>,
    #[serde(default)]
    pub history_ids: Vec<V6Identity>,
    #[serde(default)]
    pub run_ids: Vec<V6Identity>,
    #[serde(default)]
    pub reconciliation_revision_ids: Vec<V6Identity>,
    /// Embedded ephemeral revisions are promotion provenance, never anchors.
    #[serde(default)]
    pub ephemeral_reconciliation_revision_ids: Vec<V6Identity>,
    #[serde(default)]
    pub planned_assertion_revision_ids: Vec<V6Identity>,
    #[serde(default)]
    pub aspects: Vec<ReconciliationAspect>,
    #[serde(default)]
    pub states: Vec<ReconciliationState>,
    #[serde(default)]
    pub applicabilities: Vec<ApplicabilityContext>,
    #[serde(default)]
    pub project_ids: Vec<ProjectId>,
    #[serde(default)]
    pub evaluated: RetainedCheckpointEvaluationRange,
}

/// Progressively disclosed retained checkpoint discovery projection.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RetainedCheckpointQueryView {
    #[default]
    CheckpointSummaries,
    ReconciliationRecords,
}

/// Hard bounded page request for retained checkpoint discovery.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RetainedCheckpointQueryPage {
    #[serde(default = "default_checkpoint_query_items")]
    pub limit: usize,
    #[serde(default = "default_checkpoint_query_bytes")]
    pub max_bytes: usize,
    #[serde(default = "default_checkpoint_query_tokens")]
    pub max_tokens: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub continuation: Option<String>,
}

impl Default for RetainedCheckpointQueryPage {
    fn default() -> Self {
        Self {
            limit: RETAINED_CHECKPOINT_QUERY_DEFAULT_ITEMS,
            max_bytes: RETAINED_CHECKPOINT_QUERY_DEFAULT_BYTES,
            max_tokens: RETAINED_CHECKPOINT_QUERY_DEFAULT_TOKENS,
            continuation: None,
        }
    }
}

const fn default_checkpoint_query_items() -> usize {
    RETAINED_CHECKPOINT_QUERY_DEFAULT_ITEMS
}

const fn default_checkpoint_query_bytes() -> usize {
    RETAINED_CHECKPOINT_QUERY_DEFAULT_BYTES
}

const fn default_checkpoint_query_tokens() -> usize {
    RETAINED_CHECKPOINT_QUERY_DEFAULT_TOKENS
}

/// Strict transport-neutral retained checkpoint discovery request.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RetainedCheckpointQueryRequest {
    #[serde(default)]
    pub view: RetainedCheckpointQueryView,
    #[serde(default)]
    pub filters: RetainedCheckpointQueryFilters,
    #[serde(default)]
    pub page: RetainedCheckpointQueryPage,
}

/// Exact retained reconciliation identity disclosed by a checkpoint summary.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RetainedCheckpointReconciliationSummary {
    pub ephemeral_reconciliation_id: V6Identity,
    pub ephemeral_revision_id: V6Identity,
    pub ephemeral_content_witness: ContentWitness,
    pub retained_reconciliation_id: V6Identity,
    pub retained_revision_id: V6Identity,
    pub retained_content_witness: ContentWitness,
    pub evidence_record: ReconciliationRecord,
}

/// Retained history is immutable recorded evidence, not a claim about current inputs.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RetainedCheckpointFreshness {
    RecordedExact,
}

/// Count of one reconciliation result state in a complete retained run.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RetainedCheckpointStateCount {
    pub state: ReconciliationState,
    pub count: usize,
}

/// Scope of summary result counts.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RetainedCheckpointCountsScope {
    CompleteRun,
}

/// Complete bounded summary of one retained checkpoint and its exact run.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RetainedCheckpointSummary {
    pub freshness: RetainedCheckpointFreshness,
    pub project_id: ProjectId,
    pub applicability: ApplicabilityContext,
    pub evaluated_at: V6Identity,
    pub source_content_witness: ContentWitness,
    pub snapshot: SnapshotWitness,
    pub producer: crate::ReconciliationBundleProducer,
    pub history_id: V6Identity,
    pub batch_id: V6Identity,
    pub batch_content_witness: ContentWitness,
    pub source_content_witness_before: ContentWitness,
    pub checkpoint_revision: u64,
    pub checkpoint_revision_id: V6Identity,
    pub checkpoint_content_witness: ContentWitness,
    pub run_id: V6Identity,
    pub run_content_witness: ContentWitness,
    pub result_count: usize,
    pub counts_scope: RetainedCheckpointCountsScope,
    pub state_counts: Vec<RetainedCheckpointStateCount>,
}

/// Separately pageable complete exact retained reconciliation row.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RetainedCheckpointReconciliationRow {
    pub freshness: RetainedCheckpointFreshness,
    pub project_id: ProjectId,
    pub history_id: V6Identity,
    pub batch_id: V6Identity,
    pub checkpoint_revision: u64,
    pub checkpoint_revision_id: V6Identity,
    pub checkpoint_content_witness: ContentWitness,
    pub run_id: V6Identity,
    pub evaluated_at: V6Identity,
    #[serde(flatten)]
    pub reconciliation: RetainedCheckpointReconciliationSummary,
}

/// One progressively disclosed checkpoint summary or exact result row.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub enum RetainedCheckpointQueryItem {
    CheckpointSummary(Box<RetainedCheckpointSummary>),
    ReconciliationRecord(Box<RetainedCheckpointReconciliationRow>),
}

/// Stable accounting for one retained checkpoint discovery page.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RetainedCheckpointQueryMetadata {
    pub offset: usize,
    pub total: usize,
    pub returned: usize,
    pub returned_bytes: usize,
    pub approximate_tokens: usize,
    pub truncated: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub continuation: Option<String>,
}

/// Bounded deterministic retained checkpoint discovery response.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RetainedCheckpointQueryResponse {
    pub schema_version: String,
    pub authority: ReconciliationAnchorAuthority,
    pub source_content_witness: ContentWitness,
    pub view: RetainedCheckpointQueryView,
    pub freshness: RetainedCheckpointFreshness,
    pub items: Vec<RetainedCheckpointQueryItem>,
    pub page: RetainedCheckpointQueryMetadata,
}

/// A complete-line history decode failure is corruption, not a recoverable tail.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RetainedCheckpointHistoryDecodeError {
    pub line: usize,
    pub message: String,
}

/// Pure compare-and-set decision used by a future atomic writer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RetainedCheckpointAppendDecision {
    Append,
    ExactRetry,
    SourceConflict,
    Invalid,
}

/// Computes the stable logical history from the project and sorted unique
/// reconciliation identities. Clocks, snapshots, findings, and record revisions
/// deliberately do not participate.
///
/// # Errors
/// Returns a serialization error if the typed identity input cannot be encoded.
pub fn compute_retained_checkpoint_history_id(
    project_id: &ProjectId,
    evidence: &EphemeralReconciliationBundle,
) -> Result<V6Identity, serde_json::Error> {
    let reconciliation_ids = evidence
        .reconciliations
        .iter()
        .map(|record| record.reconciliation_id.as_str())
        .collect::<BTreeSet<_>>();
    compute_identity(
        "reconciliation-checkpoint-history",
        b"elements.retained-reconciliation.history/1\0",
        &(project_id.as_str(), reconciliation_ids),
    )
}

/// Computes the collision-free exact revision identity allocated within one
/// logical history. Allocation of the number is governed by history validation.
///
/// # Errors
/// Returns a serialization error if the typed identity input cannot be encoded.
pub fn compute_retained_checkpoint_revision_id(
    history_id: &V6Identity,
    revision: u64,
) -> Result<V6Identity, serde_json::Error> {
    compute_identity(
        "reconciliation-checkpoint-revision",
        b"elements.retained-reconciliation.revision-id/1\0",
        &(history_id.as_str(), revision),
    )
}

/// Computes the stable retained logical identity for one reconciliation result.
///
/// # Errors
/// Returns a serialization error if the typed identity input cannot be encoded.
pub fn compute_retained_reconciliation_id(
    history_id: &V6Identity,
    ephemeral_reconciliation_id: &V6Identity,
) -> Result<V6Identity, serde_json::Error> {
    compute_identity(
        "retained-reconciliation",
        b"elements.retained-reconciliation.logical-result/1\0",
        &(history_id.as_str(), ephemeral_reconciliation_id.as_str()),
    )
}

/// Computes an exact retained result revision. The checkpoint revision prevents
/// repeated runs from colliding, while the source witness binds exact content.
///
/// # Errors
/// Returns a serialization error if the typed identity input cannot be encoded.
pub fn compute_retained_reconciliation_revision_id(
    retained_reconciliation_id: &V6Identity,
    checkpoint_revision: u64,
    ephemeral_content_witness: &ContentWitness,
) -> Result<V6Identity, serde_json::Error> {
    compute_identity(
        "retained-reconciliation-revision",
        b"elements.retained-reconciliation.exact-result/1\0",
        &(
            retained_reconciliation_id.as_str(),
            checkpoint_revision,
            ephemeral_content_witness.as_str(),
        ),
    )
}

/// Derives the complete one-to-one ephemeral-to-retained reconciliation map.
///
/// # Errors
/// Returns a serialization error if a mapping identity input cannot be encoded.
pub fn compute_retained_reconciliation_mappings(
    history_id: &V6Identity,
    checkpoint_revision: u64,
    evidence: &EphemeralReconciliationBundle,
) -> Result<Vec<RetainedReconciliationIdentityMapping>, serde_json::Error> {
    let mut mappings = evidence
        .reconciliations
        .iter()
        .map(|record| {
            let retained_reconciliation_id =
                compute_retained_reconciliation_id(history_id, &record.reconciliation_id)?;
            let retained_revision_id = compute_retained_reconciliation_revision_id(
                &retained_reconciliation_id,
                checkpoint_revision,
                &record.content_witness,
            )?;
            Ok(RetainedReconciliationIdentityMapping {
                ephemeral_reconciliation_id: record.reconciliation_id.clone(),
                ephemeral_revision_id: record.revision_id.clone(),
                ephemeral_content_witness: record.content_witness.clone(),
                retained_reconciliation_id,
                retained_revision_id,
                retained_content_witness: record.content_witness.clone(),
            })
        })
        .collect::<Result<Vec<_>, serde_json::Error>>()?;
    mappings.sort_by(|left, right| {
        left.ephemeral_reconciliation_id
            .cmp(&right.ephemeral_reconciliation_id)
    });
    Ok(mappings)
}

/// Computes the immutable checkpoint witness, excluding only itself.
///
/// # Errors
/// Returns a serialization error if the checkpoint cannot be encoded.
pub fn compute_retained_checkpoint_content_witness(
    checkpoint: &RetainedReconciliationCheckpoint,
) -> Result<ContentWitness, serde_json::Error> {
    compute_witness(
        checkpoint,
        "content_witness",
        b"elements.retained-reconciliation.checkpoint-content/1\0",
    )
}

/// Computes a deterministic batch identity under one exact locked source.
///
/// # Errors
/// Returns a serialization error if the batch identity input cannot be encoded.
pub fn compute_retained_checkpoint_batch_id(
    project_id: &ProjectId,
    expected_source_witness: &ContentWitness,
    checkpoints: &[RetainedReconciliationCheckpoint],
) -> Result<V6Identity, serde_json::Error> {
    compute_identity(
        "reconciliation-checkpoint-batch",
        b"elements.retained-reconciliation.batch-id/1\0",
        &(
            project_id.as_str(),
            expected_source_witness.as_str(),
            checkpoints,
        ),
    )
}

/// Computes the immutable whole-batch witness, excluding only itself.
///
/// # Errors
/// Returns a serialization error if the batch cannot be encoded.
pub fn compute_retained_checkpoint_batch_content_witness(
    batch: &RetainedReconciliationCheckpointBatch,
) -> Result<ContentWitness, serde_json::Error> {
    compute_witness(
        batch,
        "content_witness",
        b"elements.retained-reconciliation.batch-content/1\0",
    )
}

/// Witnesses the exact committed artifact bytes for compare-and-set.
///
/// # Panics
/// The internal assertion can only panic if a formatted SHA-256 digest stops
/// satisfying the `ContentWitness` constructor contract.
#[must_use]
pub fn compute_retained_checkpoint_source_witness(bytes: &[u8]) -> ContentWitness {
    let mut digest = Sha256::new();
    digest.update(b"elements.retained-reconciliation.source/1\0");
    digest.update(bytes);
    ContentWitness::new(format!("sha256:{:x}", digest.finalize()))
        .expect("SHA-256 formatting is a valid content witness")
}

/// Encodes one atomic batch as its canonical JSONL commit bytes.
///
/// # Errors
/// Returns a serialization error if the typed batch cannot be encoded.
pub fn encode_retained_checkpoint_batch_line(
    batch: &RetainedReconciliationCheckpointBatch,
) -> Result<Vec<u8>, serde_json::Error> {
    let mut bytes = serde_json::to_vec(batch)?;
    bytes.push(b'\n');
    Ok(bytes)
}

/// Decodes only complete newline-terminated batches. A malformed complete line
/// is tampering/corruption; a final non-newline tail is returned for recovery.
///
/// # Errors
/// Returns the exact complete-line location when committed JSON is malformed.
pub fn decode_retained_checkpoint_history(
    bytes: &[u8],
) -> Result<RetainedCheckpointHistoryRecovery, RetainedCheckpointHistoryDecodeError> {
    let committed_byte_count = bytes
        .iter()
        .rposition(|byte| *byte == b'\n')
        .map_or(0, |index| index + 1);
    let mut committed_batches = Vec::new();
    if committed_byte_count > 0 {
        for (index, line) in bytes[..committed_byte_count - 1]
            .split(|byte| *byte == b'\n')
            .enumerate()
        {
            if line.is_empty() {
                return Err(RetainedCheckpointHistoryDecodeError {
                    line: index + 1,
                    message: "committed checkpoint batch line must not be empty".into(),
                });
            }
            committed_batches.push(serde_json::from_slice(line).map_err(|error| {
                RetainedCheckpointHistoryDecodeError {
                    line: index + 1,
                    message: error.to_string(),
                }
            })?);
        }
    }
    Ok(RetainedCheckpointHistoryRecovery {
        committed_batches,
        committed_byte_count,
        trailing_partial_bytes: bytes[committed_byte_count..].to_vec(),
    })
}

/// Validates one checkpoint independently of its place in history.
#[must_use]
pub fn validate_retained_checkpoint(
    checkpoint: &RetainedReconciliationCheckpoint,
) -> RetainedCheckpointValidationResult {
    let mut result = RetainedCheckpointValidationResult::default();
    validate_checkpoint(checkpoint, "checkpoint", &mut result);
    result.sort();
    result
}

/// Validates complete ordered JSONL history, including contiguous revision
/// allocation, predecessor chains, exact source CAS, collisions, and batches.
#[must_use]
pub fn validate_retained_checkpoint_history(
    batches: &[RetainedReconciliationCheckpointBatch],
) -> RetainedCheckpointValidationResult {
    let mut result = RetainedCheckpointValidationResult::default();
    let mut committed = Vec::new();
    let mut histories = BTreeMap::<String, Vec<&RetainedReconciliationCheckpoint>>::new();
    let mut revision_ids = BTreeMap::<String, ContentWitness>::new();
    let mut batch_ids = BTreeMap::<String, ContentWitness>::new();

    for (batch_index, batch) in batches.iter().enumerate() {
        let prefix = format!("batches[{batch_index}]");
        validate_batch(batch, &prefix, &mut result);
        let expected_source = compute_retained_checkpoint_source_witness(&committed);
        if batch.expected_source_witness != expected_source {
            result.error(
                RetainedCheckpointValidationCode::SourceCompareAndSetMismatch,
                format!("{prefix}.expected_source_witness"),
                format!("must match the exact committed prefix witness {expected_source}"),
            );
        }
        if let Some(previous) =
            batch_ids.insert(batch.batch_id.to_string(), batch.content_witness.clone())
            && previous != batch.content_witness
        {
            result.error(
                RetainedCheckpointValidationCode::RevisionCollision,
                format!("{prefix}.batch_id"),
                "one batch identity is associated with different content",
            );
        }
        for (checkpoint_index, checkpoint) in batch.checkpoints.iter().enumerate() {
            histories
                .entry(checkpoint.history_id.to_string())
                .or_default()
                .push(checkpoint);
            if let Some(previous) = revision_ids.insert(
                checkpoint.revision_id.to_string(),
                checkpoint.content_witness.clone(),
            ) {
                result.error(
                    if previous == checkpoint.content_witness {
                        RetainedCheckpointValidationCode::DuplicateIdentity
                    } else {
                        RetainedCheckpointValidationCode::RevisionCollision
                    },
                    format!("{prefix}.checkpoints[{checkpoint_index}].revision_id"),
                    "exact revision identity is repeated",
                );
            }
        }
        if let Ok(line) = encode_retained_checkpoint_batch_line(batch) {
            committed.extend(line);
        }
    }

    for (history_id, checkpoints) in histories {
        let mut ordered = checkpoints;
        ordered.sort_by_key(|checkpoint| checkpoint.revision);
        for (offset, checkpoint) in ordered.iter().enumerate() {
            let expected_revision = (offset + 1) as u64;
            if checkpoint.revision != expected_revision {
                result.error(
                    RetainedCheckpointValidationCode::RevisionGap,
                    format!("histories[{history_id}].revision"),
                    format!("expected contiguous revision {expected_revision}"),
                );
            }
            let predecessor = offset.checked_sub(1).map(|index| ordered[index]);
            if checkpoint.previous_revision_id.as_ref()
                != predecessor.map(|value| &value.revision_id)
                || checkpoint.previous_content_witness.as_ref()
                    != predecessor.map(|value| &value.content_witness)
            {
                result.error(
                    RetainedCheckpointValidationCode::BrokenPredecessor,
                    format!("histories[{history_id}].revision[{expected_revision}]"),
                    "predecessor identity and witness must match the exact prior revision",
                );
            }
        }
    }
    result.sort();
    result
}

/// Returns whether a valid retained history contains one exact Element-change
/// reconciliation anchor.
///
/// Embedded ephemeral identities are promotion provenance only and therefore
/// never satisfy this lookup, even when their evidence witness is unchanged by
/// promotion.
#[must_use]
pub fn retained_checkpoint_history_contains_change_anchor(
    batches: &[RetainedReconciliationCheckpointBatch],
    anchor: &ReconciliationChangeAnchor,
) -> bool {
    if validate_retained_checkpoint_history(batches).has_errors() {
        return false;
    }
    batches
        .iter()
        .flat_map(|batch| &batch.checkpoints)
        .flat_map(|checkpoint| &checkpoint.promotion.reconciliations)
        .any(|mapping| {
            mapping.retained_reconciliation_id == anchor.reconciliation_id
                && mapping.retained_revision_id == anchor.reconciliation_revision_id
                && mapping.retained_content_witness == anchor.reconciliation_content_witness
        })
}

/// Decides whether a candidate can append, is an exact idempotent retry, or
/// lost a compare-and-set race. Invalid content never reaches a writer.
#[must_use]
pub fn assess_retained_checkpoint_append(
    committed_batches: &[RetainedReconciliationCheckpointBatch],
    candidate: &RetainedReconciliationCheckpointBatch,
) -> RetainedCheckpointAppendDecision {
    if validate_retained_checkpoint_history(committed_batches).has_errors() {
        return RetainedCheckpointAppendDecision::Invalid;
    }
    let mut candidate_validation = RetainedCheckpointValidationResult::default();
    validate_batch(candidate, "candidate", &mut candidate_validation);
    if candidate_validation.has_errors() {
        return RetainedCheckpointAppendDecision::Invalid;
    }
    if committed_batches.iter().any(|existing| {
        existing.batch_id == candidate.batch_id
            && existing.content_witness == candidate.content_witness
            && existing == candidate
    }) {
        return RetainedCheckpointAppendDecision::ExactRetry;
    }
    let committed = committed_batches
        .iter()
        .filter_map(|batch| encode_retained_checkpoint_batch_line(batch).ok())
        .flatten()
        .collect::<Vec<_>>();
    if candidate.expected_source_witness == compute_retained_checkpoint_source_witness(&committed) {
        let mut combined = committed_batches.to_vec();
        combined.push(candidate.clone());
        if validate_retained_checkpoint_history(&combined).has_errors() {
            RetainedCheckpointAppendDecision::Invalid
        } else {
            RetainedCheckpointAppendDecision::Append
        }
    } else {
        RetainedCheckpointAppendDecision::SourceConflict
    }
}

fn validate_batch(
    batch: &RetainedReconciliationCheckpointBatch,
    prefix: &str,
    result: &mut RetainedCheckpointValidationResult,
) {
    if batch.schema_version != RETAINED_RECONCILIATION_CHECKPOINT_BATCH_SCHEMA_VERSION {
        result.error(
            RetainedCheckpointValidationCode::UnsupportedSchemaVersion,
            format!("{prefix}.schema_version"),
            format!("must be {RETAINED_RECONCILIATION_CHECKPOINT_BATCH_SCHEMA_VERSION:?}"),
        );
    }
    if batch.checkpoints.is_empty() {
        result.error(
            RetainedCheckpointValidationCode::EmptyBatch,
            format!("{prefix}.checkpoints"),
            "an atomic batch must retain at least one checkpoint",
        );
    }
    if batch.checkpoints.len() > RETAINED_RECONCILIATION_CHECKPOINT_MAX_BATCH_RECORDS {
        result.error(
            RetainedCheckpointValidationCode::TooManyRecords,
            format!("{prefix}.checkpoints"),
            "batch exceeds the checkpoint count bound",
        );
    }
    match encode_retained_checkpoint_batch_line(batch) {
        Ok(bytes) if bytes.len() <= RETAINED_RECONCILIATION_CHECKPOINT_MAX_BATCH_BYTES => {}
        Ok(bytes) => result.error(
            RetainedCheckpointValidationCode::BatchTooLarge,
            format!("{prefix}.checkpoints"),
            format!(
                "encoded batch size {} exceeds {} bytes",
                bytes.len(),
                RETAINED_RECONCILIATION_CHECKPOINT_MAX_BATCH_BYTES
            ),
        ),
        Err(error) => result.error(
            RetainedCheckpointValidationCode::BatchTooLarge,
            prefix,
            error.to_string(),
        ),
    }
    for (index, checkpoint) in batch.checkpoints.iter().enumerate() {
        if checkpoint.evidence.project_id != batch.project_id {
            result.error(
                RetainedCheckpointValidationCode::ProjectMismatch,
                format!("{prefix}.checkpoints[{index}].evidence.project_id"),
                "must equal batch project_id",
            );
        }
        validate_checkpoint(
            checkpoint,
            &format!("{prefix}.checkpoints[{index}]"),
            result,
        );
    }
    match compute_retained_checkpoint_batch_id(
        &batch.project_id,
        &batch.expected_source_witness,
        &batch.checkpoints,
    ) {
        Ok(expected) if expected == batch.batch_id => {}
        Ok(expected) => result.error(
            RetainedCheckpointValidationCode::InvalidBatchIdentity,
            format!("{prefix}.batch_id"),
            format!("must be {expected}"),
        ),
        Err(error) => result.error(
            RetainedCheckpointValidationCode::InvalidBatchIdentity,
            format!("{prefix}.batch_id"),
            error.to_string(),
        ),
    }
    match compute_retained_checkpoint_batch_content_witness(batch) {
        Ok(expected) if expected == batch.content_witness => {}
        Ok(expected) => result.error(
            RetainedCheckpointValidationCode::InvalidContentWitness,
            format!("{prefix}.content_witness"),
            format!("must be {expected}"),
        ),
        Err(error) => result.error(
            RetainedCheckpointValidationCode::InvalidContentWitness,
            format!("{prefix}.content_witness"),
            error.to_string(),
        ),
    }
}

#[allow(clippy::too_many_lines)] // every independent identity and closure binding stays explicit
fn validate_checkpoint(
    checkpoint: &RetainedReconciliationCheckpoint,
    prefix: &str,
    result: &mut RetainedCheckpointValidationResult,
) {
    if checkpoint.schema_version != RETAINED_RECONCILIATION_CHECKPOINT_SCHEMA_VERSION {
        result.error(
            RetainedCheckpointValidationCode::UnsupportedSchemaVersion,
            format!("{prefix}.schema_version"),
            format!("must be {RETAINED_RECONCILIATION_CHECKPOINT_SCHEMA_VERSION:?}"),
        );
    }
    let evidence_validation = checkpoint.evidence.validate();
    if evidence_validation.has_errors() {
        result.error(
            RetainedCheckpointValidationCode::InvalidEvidenceClosure,
            format!("{prefix}.evidence"),
            format!(
                "embedded closure has {} validation issue(s)",
                evidence_validation.issues.len()
            ),
        );
    }
    match compute_reconciliation_bundle_content_witness(&checkpoint.evidence) {
        Ok(expected) if expected == checkpoint.run_content_witness => {}
        Ok(expected) => result.error(
            RetainedCheckpointValidationCode::RunIdentityMismatch,
            format!("{prefix}.run_content_witness"),
            format!("must equal exact evidence witness {expected}"),
        ),
        Err(error) => result.error(
            RetainedCheckpointValidationCode::RunIdentityMismatch,
            format!("{prefix}.run_content_witness"),
            error.to_string(),
        ),
    }
    if checkpoint.run_id != checkpoint.evidence.run_id {
        result.error(
            RetainedCheckpointValidationCode::RunIdentityMismatch,
            format!("{prefix}.run_id"),
            "must equal embedded exact evaluation run identity",
        );
    }
    if checkpoint.promotion.ephemeral_bundle_id != checkpoint.evidence.bundle_id
        || checkpoint.promotion.ephemeral_run_id != checkpoint.evidence.run_id
        || checkpoint.promotion.ephemeral_content_witness != checkpoint.evidence.content_witness
    {
        result.error(
            RetainedCheckpointValidationCode::PromotionMismatch,
            format!("{prefix}.promotion"),
            "must map the exact ephemeral bundle identity, run, and content",
        );
    }
    match compute_retained_reconciliation_mappings(
        &checkpoint.history_id,
        checkpoint.revision,
        &checkpoint.evidence,
    ) {
        Ok(expected) if expected == checkpoint.promotion.reconciliations => {}
        Ok(_) => result.error(
            RetainedCheckpointValidationCode::PromotionMismatch,
            format!("{prefix}.promotion.reconciliations"),
            "must be a complete, unique, one-to-one mapping to derived retained identities",
        ),
        Err(error) => result.error(
            RetainedCheckpointValidationCode::PromotionMismatch,
            format!("{prefix}.promotion.reconciliations"),
            error.to_string(),
        ),
    }
    match compute_retained_checkpoint_history_id(
        &checkpoint.evidence.project_id,
        &checkpoint.evidence,
    ) {
        Ok(expected) if expected == checkpoint.history_id => {}
        Ok(expected) => result.error(
            RetainedCheckpointValidationCode::HistoryIdentityMismatch,
            format!("{prefix}.history_id"),
            format!("must be stable logical history {expected}"),
        ),
        Err(error) => result.error(
            RetainedCheckpointValidationCode::HistoryIdentityMismatch,
            format!("{prefix}.history_id"),
            error.to_string(),
        ),
    }
    match compute_retained_checkpoint_revision_id(&checkpoint.history_id, checkpoint.revision) {
        Ok(expected) if expected == checkpoint.revision_id => {}
        Ok(expected) => result.error(
            RetainedCheckpointValidationCode::RevisionIdentityMismatch,
            format!("{prefix}.revision_id"),
            format!("must be exact retained revision {expected}"),
        ),
        Err(error) => result.error(
            RetainedCheckpointValidationCode::RevisionIdentityMismatch,
            format!("{prefix}.revision_id"),
            error.to_string(),
        ),
    }
    match compute_retained_checkpoint_content_witness(checkpoint) {
        Ok(expected) if expected == checkpoint.content_witness => {}
        Ok(expected) => result.error(
            RetainedCheckpointValidationCode::InvalidContentWitness,
            format!("{prefix}.content_witness"),
            format!("must be {expected}"),
        ),
        Err(error) => result.error(
            RetainedCheckpointValidationCode::InvalidContentWitness,
            format!("{prefix}.content_witness"),
            error.to_string(),
        ),
    }
}

fn compute_identity<T: Serialize>(
    prefix: &str,
    domain: &[u8],
    value: &T,
) -> Result<V6Identity, serde_json::Error> {
    let mut digest = Sha256::new();
    digest.update(domain);
    digest.update(serde_json::to_vec(value)?);
    Ok(V6Identity::new(format!("{prefix}:{:x}", digest.finalize()))
        .expect("digest-derived checkpoint identity is valid"))
}

fn compute_witness<T: Serialize>(
    value: &T,
    omitted_field: &str,
    domain: &[u8],
) -> Result<ContentWitness, serde_json::Error> {
    let mut value = serde_json::to_value(value)?;
    if let Value::Object(object) = &mut value {
        object.remove(omitted_field);
    }
    let mut digest = Sha256::new();
    digest.update(domain);
    digest.update(serde_json::to_vec(&value)?);
    Ok(
        ContentWitness::new(format!("sha256:{:x}", digest.finalize()))
            .expect("SHA-256 formatting is a valid content witness"),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        ElementChange, ReconciliationBundleProducer, ReconciliationBundleRequest,
        ReconciliationBundleRetention, V6Record, compute_reconciliation_bundle_id,
        compute_reconciliation_bundle_request_witness, compute_reconciliation_bundle_run_id,
        compute_v6_content_witness,
    };

    const V6_FIXTURE: &str =
        include_str!("../../../testdata/specification-v6/wire-contracts.jsonl");

    fn witness(fill: char) -> ContentWitness {
        ContentWitness::new(format!("sha256:{}", fill.to_string().repeat(64))).unwrap()
    }

    fn bundle() -> EphemeralReconciliationBundle {
        let records = V6_FIXTURE
            .lines()
            .filter(|line| !line.trim().is_empty())
            .map(|line| serde_json::from_str::<V6Record>(line).unwrap())
            .collect::<Vec<_>>();
        let reconciliation = records
            .iter()
            .find_map(|record| match record {
                V6Record::Reconciliation(value) => Some(value.clone()),
                _ => None,
            })
            .unwrap();
        let supporting_records = records
            .into_iter()
            .filter(|record| {
                matches!(
                    record.revision_id(),
                    Some(
                        "assertion-revision:system:1"
                            | "observed-element:api:1"
                            | "correspondence-revision:system:1"
                    )
                )
            })
            .collect();
        let mut request = ReconciliationBundleRequest {
            request_id: V6Identity::new("reconciliation-request:test:1").unwrap(),
            request_content_witness: witness('0'),
            applicability: reconciliation.applicability.clone(),
            snapshot: reconciliation.snapshot.clone(),
            producer_version: reconciliation.producer_version.clone(),
            evaluated_at: reconciliation.evaluated_at.clone(),
        };
        request.request_content_witness =
            compute_reconciliation_bundle_request_witness(&request).unwrap();
        let source_content_witness = witness('a');
        let run_id = compute_reconciliation_bundle_run_id(
            &request.request_content_witness,
            &source_content_witness,
            std::slice::from_ref(&reconciliation),
        )
        .unwrap();
        let mut value = EphemeralReconciliationBundle {
            schema_version: crate::RECONCILIATION_BUNDLE_SCHEMA_VERSION.into(),
            bundle_id: compute_reconciliation_bundle_id(&run_id).unwrap(),
            retention: ReconciliationBundleRetention::Ephemeral,
            run_id,
            project_id: ProjectId::new("project:test").unwrap(),
            request,
            source_content_witness,
            producer: ReconciliationBundleProducer {
                producer_id: V6Identity::new("elements-rust/test").unwrap(),
                producer_version: V6Identity::new(env!("CARGO_PKG_VERSION")).unwrap(),
                created_at: V6Identity::new("2026-07-31T01:00:00Z").unwrap(),
            },
            reconciliations: vec![reconciliation],
            supporting_records,
            change_records: Vec::new(),
            planned_correspondence_evidence: None,
            intent_scaffold_coverage: None,
            content_witness: witness('0'),
        };
        refresh_bundle(&mut value);
        assert!(!value.validate().has_errors());
        value
    }

    fn refresh_bundle(bundle: &mut EphemeralReconciliationBundle) {
        bundle.request.request_content_witness =
            compute_reconciliation_bundle_request_witness(&bundle.request).unwrap();
        bundle.run_id = compute_reconciliation_bundle_run_id(
            &bundle.request.request_content_witness,
            &bundle.source_content_witness,
            &bundle.reconciliations,
        )
        .unwrap();
        bundle.bundle_id = compute_reconciliation_bundle_id(&bundle.run_id).unwrap();
        bundle.canonicalize();
        bundle.content_witness = compute_reconciliation_bundle_content_witness(bundle).unwrap();
    }

    fn refresh_result(bundle: &mut EphemeralReconciliationBundle) {
        bundle.reconciliations[0].content_witness = compute_v6_content_witness(
            &V6Record::Reconciliation(bundle.reconciliations[0].clone()),
        )
        .unwrap();
        refresh_bundle(bundle);
        assert!(!bundle.validate().has_errors());
    }

    fn checkpoint(
        evidence: EphemeralReconciliationBundle,
        revision: u64,
        previous: Option<&RetainedReconciliationCheckpoint>,
        retained_at: &str,
    ) -> RetainedReconciliationCheckpoint {
        let history_id =
            compute_retained_checkpoint_history_id(&evidence.project_id, &evidence).unwrap();
        let reconciliations =
            compute_retained_reconciliation_mappings(&history_id, revision, &evidence).unwrap();
        let promotion = EphemeralCheckpointPromotion {
            ephemeral_bundle_id: evidence.bundle_id.clone(),
            ephemeral_run_id: evidence.run_id.clone(),
            ephemeral_content_witness: evidence.content_witness.clone(),
            reconciliations,
        };
        let mut value = RetainedReconciliationCheckpoint {
            schema_version: RETAINED_RECONCILIATION_CHECKPOINT_SCHEMA_VERSION.into(),
            revision_id: compute_retained_checkpoint_revision_id(&history_id, revision).unwrap(),
            history_id,
            revision,
            previous_revision_id: previous.map(|value| value.revision_id.clone()),
            previous_content_witness: previous.map(|value| value.content_witness.clone()),
            run_id: evidence.run_id.clone(),
            run_content_witness: evidence.content_witness.clone(),
            retained_at: V6Identity::new(retained_at).unwrap(),
            promotion,
            evidence,
            content_witness: witness('0'),
        };
        value.content_witness = compute_retained_checkpoint_content_witness(&value).unwrap();
        value
    }

    fn batch(
        checkpoints: Vec<RetainedReconciliationCheckpoint>,
        committed: &[u8],
    ) -> RetainedReconciliationCheckpointBatch {
        let project_id = checkpoints[0].evidence.project_id.clone();
        let expected_source_witness = compute_retained_checkpoint_source_witness(committed);
        let mut value = RetainedReconciliationCheckpointBatch {
            schema_version: RETAINED_RECONCILIATION_CHECKPOINT_BATCH_SCHEMA_VERSION.into(),
            batch_id: compute_retained_checkpoint_batch_id(
                &project_id,
                &expected_source_witness,
                &checkpoints,
            )
            .unwrap(),
            project_id,
            expected_source_witness,
            checkpoints,
            content_witness: witness('0'),
        };
        value.content_witness = compute_retained_checkpoint_batch_content_witness(&value).unwrap();
        value
    }

    fn has(
        validation: &RetainedCheckpointValidationResult,
        code: RetainedCheckpointValidationCode,
    ) -> bool {
        validation.issues.iter().any(|issue| issue.code == code)
    }

    fn element_change_with_reconciliation_anchor(
        anchor: &RetainedReconciliationIdentityMapping,
        retained: bool,
    ) -> ElementChange {
        let (reconciliation_id, reconciliation_revision_id, reconciliation_content_witness) =
            if retained {
                (
                    &anchor.retained_reconciliation_id,
                    &anchor.retained_revision_id,
                    &anchor.retained_content_witness,
                )
            } else {
                (
                    &anchor.ephemeral_reconciliation_id,
                    &anchor.ephemeral_revision_id,
                    &anchor.ephemeral_content_witness,
                )
            };
        serde_json::from_value(serde_json::json!({
            "schema_version": "elements.change/3.0",
            "record_type": "element_change",
            "change_id": "change:retained-reconciliation-anchor",
            "revision": 1,
            "action": "modify",
            "reason": "Exercise an exact durable reconciliation anchor",
            "element_ids": ["el:api"],
            "affected_observed_targets": [{
                "target_kind": "element",
                "observed_element_id": "el:api",
                "after_state_witness":
                    "sha256:1111111111111111111111111111111111111111111111111111111111111111"
            }],
            "planned_assertion_anchors": [],
            "correspondence_anchors": [],
            "reconciliation_anchors": [{
                "reconciliation_id": reconciliation_id,
                "reconciliation_revision_id": reconciliation_revision_id,
                "reconciliation_content_witness": reconciliation_content_witness
            }],
            "bead_refs": [{
                "reference_version": "4.0",
                "provider": "beads",
                "record_kind": "issue",
                "native_id": "work:retained-anchor"
            }],
            "provenance": "managed",
            "producer": "agent:test",
            "recorded_at": "2026-07-31T03:00:00Z",
            "applicability": {"project_id": "project:test"},
            "outcome": "completed"
        }))
        .unwrap()
    }

    #[test]
    fn element_change_accepts_only_exact_retained_reconciliation_anchor() {
        let checkpoint = checkpoint(bundle(), 1, None, "2026-07-31T01:01:00Z");
        let mapping = checkpoint.promotion.reconciliations[0].clone();
        let history = [batch(vec![checkpoint], &[])];

        let retained = element_change_with_reconciliation_anchor(&mapping, true);
        assert!(retained_checkpoint_history_contains_change_anchor(
            &history,
            &retained.reconciliation_anchors()[0]
        ));

        let ephemeral = element_change_with_reconciliation_anchor(&mapping, false);
        assert!(!retained_checkpoint_history_contains_change_anchor(
            &history,
            &ephemeral.reconciliation_anchors()[0]
        ));

        let mut mixed = retained.reconciliation_anchors()[0].clone();
        mixed.reconciliation_revision_id = mapping.ephemeral_revision_id;
        assert!(!retained_checkpoint_history_contains_change_anchor(
            &history, &mixed
        ));

        let mut wrong_witness = retained.reconciliation_anchors()[0].clone();
        wrong_witness.reconciliation_content_witness = witness('f');
        assert!(!retained_checkpoint_history_contains_change_anchor(
            &history,
            &wrong_witness
        ));
    }

    #[test]
    fn repeated_runs_keep_logical_identity_but_allocate_exact_retained_revisions() {
        let evidence = bundle();
        let first = checkpoint(evidence.clone(), 1, None, "2026-07-31T01:01:00Z");
        let second = checkpoint(evidence, 2, Some(&first), "2026-07-31T01:02:00Z");
        assert_eq!(first.history_id, second.history_id);
        assert_eq!(first.run_id, second.run_id);
        assert_ne!(first.revision_id, second.revision_id);
        assert_ne!(
            first.promotion.reconciliations[0].retained_revision_id,
            second.promotion.reconciliations[0].retained_revision_id
        );
        assert!(
            first.promotion.reconciliations[0]
                .anchor_authority()
                .may_anchor()
        );
        assert!(!ReconciliationAnchorAuthority::EphemeralBundle.may_anchor());
        let first_batch = batch(vec![first], &[]);
        let bytes = encode_retained_checkpoint_batch_line(&first_batch).unwrap();
        let second_batch = batch(vec![second], &bytes);
        assert!(!validate_retained_checkpoint_history(&[first_batch, second_batch]).has_errors());
    }

    #[test]
    fn changed_clock_snapshot_and_finding_change_run_not_logical_history() {
        let original = bundle();
        let logical =
            compute_retained_checkpoint_history_id(&original.project_id, &original).unwrap();
        let mut variants = Vec::new();
        let mut clock = original.clone();
        clock.request.evaluated_at = V6Identity::new("2026-07-31T02:00:00Z").unwrap();
        clock.reconciliations[0].evaluated_at = clock.request.evaluated_at.clone();
        refresh_result(&mut clock);
        variants.push(clock);
        let mut snapshot = original.clone();
        snapshot.request.snapshot.content_witness = witness('b');
        snapshot.reconciliations[0].snapshot = snapshot.request.snapshot.clone();
        refresh_result(&mut snapshot);
        variants.push(snapshot);
        let mut finding = original.clone();
        finding.reconciliations[0].subcode =
            V6Identity::new("elements.reconciliation/reviewed_alternative").unwrap();
        finding.reconciliations[0].message = "Reviewed alternative finding".into();
        refresh_result(&mut finding);
        variants.push(finding);
        for variant in variants {
            assert_eq!(
                compute_retained_checkpoint_history_id(&variant.project_id, &variant).unwrap(),
                logical
            );
            assert_ne!(variant.run_id, original.run_id);
        }
    }

    #[test]
    fn source_cas_serializes_concurrent_allocation_and_retry_is_exact() {
        let evidence = bundle();
        let first = checkpoint(evidence.clone(), 1, None, "2026-07-31T01:01:00Z");
        let first_batch = batch(vec![first.clone()], &[]);
        let committed = encode_retained_checkpoint_batch_line(&first_batch).unwrap();
        let left = batch(
            vec![checkpoint(
                evidence.clone(),
                2,
                Some(&first),
                "2026-07-31T01:02:00Z",
            )],
            &committed,
        );
        let right = batch(
            vec![checkpoint(
                evidence,
                2,
                Some(&first),
                "2026-07-31T01:03:00Z",
            )],
            &committed,
        );
        assert_eq!(
            assess_retained_checkpoint_append(std::slice::from_ref(&first_batch), &left),
            RetainedCheckpointAppendDecision::Append
        );
        assert_eq!(
            assess_retained_checkpoint_append(&[first_batch.clone(), left.clone()], &left),
            RetainedCheckpointAppendDecision::ExactRetry
        );
        assert_eq!(
            assess_retained_checkpoint_append(&[first_batch, left], &right),
            RetainedCheckpointAppendDecision::SourceConflict
        );
    }

    #[test]
    fn collisions_tampering_gaps_and_incomplete_promotion_are_rejected() {
        let evidence = bundle();
        let first = checkpoint(evidence.clone(), 1, None, "2026-07-31T01:01:00Z");
        let first_batch = batch(vec![first.clone()], &[]);
        let committed = encode_retained_checkpoint_batch_line(&first_batch).unwrap();
        let gap = checkpoint(evidence.clone(), 3, Some(&first), "2026-07-31T01:03:00Z");
        assert!(has(
            &validate_retained_checkpoint_history(&[
                first_batch.clone(),
                batch(vec![gap], &committed)
            ]),
            RetainedCheckpointValidationCode::RevisionGap
        ));
        let mut collision = checkpoint(evidence.clone(), 2, Some(&first), "2026-07-31T01:02:00Z");
        collision.revision_id = first.revision_id.clone();
        collision.content_witness =
            compute_retained_checkpoint_content_witness(&collision).unwrap();
        assert!(has(
            &validate_retained_checkpoint_history(&[
                first_batch,
                batch(vec![collision], &committed)
            ]),
            RetainedCheckpointValidationCode::RevisionCollision
        ));
        let mut tampered = checkpoint(evidence, 2, Some(&first), "2026-07-31T01:02:00Z");
        tampered.evidence.reconciliations[0].message = "tampered".into();
        tampered.promotion.reconciliations.clear();
        let validation = validate_retained_checkpoint(&tampered);
        assert!(has(
            &validation,
            RetainedCheckpointValidationCode::InvalidEvidenceClosure
        ));
        assert!(has(
            &validation,
            RetainedCheckpointValidationCode::PromotionMismatch
        ));
    }

    #[test]
    fn recovery_accepts_partial_tail_but_not_corrupt_committed_line() {
        let value = batch(
            vec![checkpoint(bundle(), 1, None, "2026-07-31T01:01:00Z")],
            &[],
        );
        let mut bytes = encode_retained_checkpoint_batch_line(&value).unwrap();
        let committed = bytes.len();
        bytes.extend(br#"{"schema_version":"partial"#);
        let recovered = decode_retained_checkpoint_history(&bytes).unwrap();
        assert_eq!(recovered.committed_batches, [value]);
        assert_eq!(recovered.committed_byte_count, committed);
        assert!(!recovered.trailing_partial_bytes.is_empty());
        let mut corrupt = bytes[..committed].to_vec();
        corrupt[0] = b'!';
        assert!(decode_retained_checkpoint_history(&corrupt).is_err());
        assert!(decode_retained_checkpoint_history(b"\n").is_err());
    }

    #[test]
    fn legacy_fixture_decodes_but_is_not_reinterpreted() {
        let checkpoint = checkpoint(bundle(), 1, None, "2026-07-31T01:01:00Z");
        let mut value = batch(vec![checkpoint], &[]);
        value.schema_version = "elements.retained_reconciliation_checkpoint_batch/0.9".into();
        let decoded = decode_retained_checkpoint_history(
            &encode_retained_checkpoint_batch_line(&value).unwrap(),
        )
        .unwrap();
        assert!(has(
            &validate_retained_checkpoint_history(&decoded.committed_batches),
            RetainedCheckpointValidationCode::UnsupportedSchemaVersion
        ));
    }

    #[test]
    fn encoded_batch_byte_bound_is_enforced() {
        let mut checkpoint = checkpoint(bundle(), 1, None, "2026-07-31T01:01:00Z");
        checkpoint.evidence.reconciliations[0].message =
            "x".repeat(RETAINED_RECONCILIATION_CHECKPOINT_MAX_BATCH_BYTES);
        let value = batch(vec![checkpoint], &[]);
        assert!(has(
            &validate_retained_checkpoint_history(&[value]),
            RetainedCheckpointValidationCode::BatchTooLarge
        ));
    }
}
