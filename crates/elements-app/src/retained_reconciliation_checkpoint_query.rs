//! Bounded discovery and exact explanation of retained reconciliation checkpoints.

use std::{
    collections::BTreeMap,
    fs, io,
    path::{Path, PathBuf},
};

use elements_schema::{
    ContentWitness, RETAINED_CHECKPOINT_QUERY_MAX_BYTES, RETAINED_CHECKPOINT_QUERY_MAX_ITEMS,
    RETAINED_CHECKPOINT_QUERY_MAX_TOKENS, RETAINED_RECONCILIATION_CHECKPOINT_PATH,
    ReconciliationAnchorAuthority, ReconciliationAspect, ReconciliationState,
    RetainedCheckpointCountsScope, RetainedCheckpointFreshness, RetainedCheckpointQueryFilters,
    RetainedCheckpointQueryItem, RetainedCheckpointQueryMetadata, RetainedCheckpointQueryRequest,
    RetainedCheckpointQueryResponse, RetainedCheckpointQueryView,
    RetainedCheckpointReconciliationRow, RetainedCheckpointReconciliationSummary,
    RetainedCheckpointStateCount, RetainedCheckpointSummary, RetainedReconciliationCheckpoint,
    RetainedReconciliationCheckpointBatch, RetainedReconciliationIdentityMapping, V6Identity,
    V6Record, compute_retained_checkpoint_source_witness, decode_retained_checkpoint_history,
    validate_retained_checkpoint_history,
};
use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::{
    ErrorKind, MachineError,
    workflow_v6::{
        self, WorkflowDataset, WorkflowOperationRequest, WorkflowRequest, WorkflowResponse,
    },
};

pub const RETAINED_CHECKPOINT_QUERY_SCHEMA_VERSION: &str =
    "elements.retained_reconciliation_checkpoint_query/1.0";
pub const RETAINED_RECONCILIATION_EXPLANATION_SCHEMA_VERSION: &str =
    "elements.retained_reconciliation_explanation/1.0";

/// Exact retained authority selected for one historical explanation.
#[derive(Clone, Debug, Serialize)]
pub struct RetainedExplanationSelection {
    pub history_id: V6Identity,
    pub batch_id: V6Identity,
    pub batch_content_witness: ContentWitness,
    pub source_content_witness_before: ContentWitness,
    pub checkpoint_revision: u64,
    pub checkpoint_revision_id: V6Identity,
    pub checkpoint_content_witness: ContentWitness,
    pub run_id: V6Identity,
    pub retained_reconciliation_id: V6Identity,
    pub retained_revision_id: V6Identity,
    pub retained_content_witness: ContentWitness,
    pub ephemeral_reconciliation_id: V6Identity,
    pub ephemeral_revision_id: V6Identity,
    pub ephemeral_content_witness: ContentWitness,
}

/// Explanation evaluated solely from one checkpoint's immutable evidence closure.
#[derive(Clone, Debug, Serialize)]
pub struct RetainedReconciliationExplanation {
    pub schema_version: &'static str,
    pub authority: ReconciliationAnchorAuthority,
    pub checkpoint_source_witness: ContentWitness,
    pub selected: RetainedExplanationSelection,
    pub explanation: WorkflowResponse,
}

/// Read and query the canonical retained checkpoint authority in a repository.
///
/// A missing artifact is an honest empty retained history.
///
/// # Errors
/// Returns typed failures for unsafe paths, I/O, malformed history, invalid
/// filters or bounds, stale cursors, and response budgets that cannot fit one
/// complete summary.
pub fn query_retained_checkpoints(
    repository_root: &Path,
    request: &RetainedCheckpointQueryRequest,
) -> Result<RetainedCheckpointQueryResponse, MachineError> {
    let path = canonical_path(repository_root)?;
    let bytes = read_canonical_source(&path)?;
    query_retained_checkpoint_bytes(&bytes, request)
}

/// Query an exact retained checkpoint artifact supplied by a provider adapter.
///
/// # Errors
/// Returns the same validation, cursor, and budget failures as the repository
/// entry point.
pub fn query_retained_checkpoint_bytes(
    bytes: &[u8],
    request: &RetainedCheckpointQueryRequest,
) -> Result<RetainedCheckpointQueryResponse, MachineError> {
    validate_query(request)?;
    let checkpoints = validated_checkpoints(bytes)?;
    let source_witness = compute_retained_checkpoint_source_witness(bytes);
    let filters = normalized_filters(&request.filters);
    let filter_witness = filters_witness(request.view, &filters)?;
    let items = query_items(&checkpoints, request.view, &filters)?;
    let offset = decode_continuation(
        request.page.continuation.as_deref(),
        &source_witness,
        &filter_witness,
    )?;
    if offset > items.len() {
        return Err(
            invalid("retained checkpoint continuation is beyond the filtered history")
                .with_detail("offset", offset.to_string())
                .with_detail("total", items.len().to_string()),
        );
    }
    bounded_response(&items, offset, &source_witness, &filter_witness, request)
}

/// Reserve bytes for a transport wrapper while preserving the query bounds.
///
/// # Errors
/// Returns a typed bound failure when the wrapper plus an item-free response,
/// or the next complete item, cannot fit.
pub fn enforce_query_envelope_overhead(
    response: &mut RetainedCheckpointQueryResponse,
    request: &RetainedCheckpointQueryRequest,
    additional_bytes: usize,
) -> Result<(), MachineError> {
    validate_query(request)?;
    let filters = normalized_filters(&request.filters);
    let filter_witness = filters_witness(request.view, &filters)?;
    loop {
        settle_query_accounting(response, additional_bytes)?;
        if response.page.returned_bytes <= request.page.max_bytes
            && response.page.approximate_tokens <= request.page.max_tokens
        {
            return Ok(());
        }
        if response.items.pop().is_none() {
            return Err(invalid(
                "retained checkpoint transport envelope exceeds the requested budget",
            ));
        }
        response.page.returned = response.items.len();
        let end = response.page.offset + response.items.len();
        response.page.truncated = end < response.page.total;
        response.page.continuation = response
            .page
            .truncated
            .then(|| encode_continuation(&response.source_content_witness, &filter_witness, end));
        if response.items.is_empty() && end < response.page.total {
            settle_query_accounting(response, additional_bytes)?;
            return Err(invalid(
                "retained checkpoint transport budget cannot fit the next complete query item",
            )
            .with_detail("offset", response.page.offset.to_string()));
        }
    }
}

/// Explain one exact retained reconciliation revision from canonical history.
///
/// # Errors
/// Returns `NotFound` for a missing retained identity and never consults current
/// architecture records or an ephemeral bundle location.
pub fn explain_retained_reconciliation(
    repository_root: &Path,
    request: &WorkflowRequest,
) -> Result<RetainedReconciliationExplanation, MachineError> {
    let path = canonical_path(repository_root)?;
    let bytes = read_canonical_source(&path)?;
    explain_retained_reconciliation_bytes(&bytes, request)
}

/// Explain from an exact provider-supplied retained artifact.
///
/// # Errors
/// Returns typed history, identity, workflow, and envelope-bound failures.
pub fn explain_retained_reconciliation_bytes(
    bytes: &[u8],
    request: &WorkflowRequest,
) -> Result<RetainedReconciliationExplanation, MachineError> {
    let WorkflowOperationRequest::ExplainViolation {
        reconciliation_revision_id,
    } = &request.operation
    else {
        return Err(invalid(
            "retained reconciliation explanation requires explain_violation",
        ));
    };
    let checkpoints = validated_checkpoints(bytes)?;
    let (checkpoint, mapping) = resolve_mapping(&checkpoints, reconciliation_revision_id)?
        .ok_or_else(|| {
            MachineError::new(
                ErrorKind::NotFound,
                format!(
                    "retained reconciliation revision {reconciliation_revision_id:?} was not found"
                ),
                false,
            )
            .with_detail("reconciliation_revision_id", reconciliation_revision_id)
            .with_detail("selected_authority", "retained_checkpoint_revision")
        })?;
    let evidence_record = checkpoint
        .checkpoint
        .evidence
        .reconciliations
        .iter()
        .find(|record| {
            record.reconciliation_id == mapping.ephemeral_reconciliation_id
                && record.revision_id == mapping.ephemeral_revision_id
                && record.content_witness == mapping.ephemeral_content_witness
        })
        .ok_or_else(|| {
            invalid("retained reconciliation mapping has no exact embedded evidence record")
                .with_detail(
                    "retained_revision_id",
                    mapping.retained_revision_id.as_str(),
                )
        })?;
    let mut records = checkpoint.checkpoint.evidence.supporting_records.clone();
    records.extend(
        checkpoint
            .checkpoint
            .evidence
            .reconciliations
            .iter()
            .cloned()
            .map(V6Record::Reconciliation),
    );
    let mut embedded_request = request.clone();
    embedded_request.operation = WorkflowOperationRequest::ExplainViolation {
        reconciliation_revision_id: evidence_record.revision_id.to_string(),
    };
    let explanation = workflow_v6::execute_dataset(
        WorkflowDataset {
            v6_records: &records,
            change_records: &checkpoint.checkpoint.evidence.change_records,
        },
        &embedded_request,
    )?;
    let selected = RetainedExplanationSelection {
        history_id: checkpoint.checkpoint.history_id.clone(),
        batch_id: checkpoint.batch_id.clone(),
        batch_content_witness: checkpoint.batch_content_witness.clone(),
        source_content_witness_before: checkpoint.source_content_witness_before.clone(),
        checkpoint_revision: checkpoint.checkpoint.revision,
        checkpoint_revision_id: checkpoint.checkpoint.revision_id.clone(),
        checkpoint_content_witness: checkpoint.checkpoint.content_witness.clone(),
        run_id: checkpoint.checkpoint.run_id.clone(),
        retained_reconciliation_id: mapping.retained_reconciliation_id.clone(),
        retained_revision_id: mapping.retained_revision_id.clone(),
        retained_content_witness: mapping.retained_content_witness.clone(),
        ephemeral_reconciliation_id: mapping.ephemeral_reconciliation_id.clone(),
        ephemeral_revision_id: mapping.ephemeral_revision_id.clone(),
        ephemeral_content_witness: mapping.ephemeral_content_witness.clone(),
    };
    let checkpoint_source_witness = compute_retained_checkpoint_source_witness(bytes);
    let mut result = RetainedReconciliationExplanation {
        schema_version: RETAINED_RECONCILIATION_EXPLANATION_SCHEMA_VERSION,
        authority: ReconciliationAnchorAuthority::RetainedCheckpointRevision,
        checkpoint_source_witness,
        selected,
        explanation,
    };
    enforce_explanation_envelope_overhead(&mut result, request, 0)?;
    Ok(result)
}

/// Reserve a transport wrapper around a retained historical explanation.
///
/// # Errors
/// Returns workflow bound or accounting failures while continuing to evaluate
/// only the already-selected immutable evidence closure.
pub fn enforce_explanation_envelope_overhead(
    result: &mut RetainedReconciliationExplanation,
    request: &WorkflowRequest,
    additional_bytes: usize,
) -> Result<(), MachineError> {
    let WorkflowOperationRequest::ExplainViolation {
        reconciliation_revision_id,
    } = &request.operation
    else {
        return Err(invalid(
            "retained explanation envelope requires explain_violation",
        ));
    };
    if reconciliation_revision_id != result.selected.retained_revision_id.as_str() {
        return Err(invalid(
            "retained explanation envelope request does not match the selected revision",
        ));
    }
    let mut embedded_request = request.clone();
    embedded_request.operation = WorkflowOperationRequest::ExplainViolation {
        reconciliation_revision_id: result.selected.ephemeral_revision_id.to_string(),
    };
    let retained_overhead = explanation_overhead(
        &result.explanation,
        &result.checkpoint_source_witness,
        &result.selected,
    )?;
    workflow_v6::enforce_response_envelope_overhead(
        &mut result.explanation,
        &embedded_request,
        retained_overhead.saturating_add(additional_bytes),
    )?;
    let actual = serialized_len(result, "verify retained explanation response")?
        .saturating_add(additional_bytes);
    if actual != result.explanation.page.returned_bytes {
        return Err(
            internal("retained explanation response byte accounting did not converge")
                .with_detail(
                    "accounted_bytes",
                    result.explanation.page.returned_bytes.to_string(),
                )
                .with_detail("actual_bytes", actual.to_string()),
        );
    }
    Ok(())
}

fn canonical_path(repository_root: &Path) -> Result<PathBuf, MachineError> {
    let metadata = fs::symlink_metadata(repository_root).map_err(|error| {
        MachineError::new(
            if error.kind() == io::ErrorKind::NotFound {
                ErrorKind::NotFound
            } else {
                ErrorKind::Internal
            },
            format!(
                "inspect retained checkpoint repository root {}: {error}",
                repository_root.display()
            ),
            true,
        )
    })?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Err(
            invalid("retained checkpoint repository root must be a real directory")
                .with_detail("path", repository_root.display().to_string()),
        );
    }
    let path = repository_root.join(RETAINED_RECONCILIATION_CHECKPOINT_PATH);
    let directory = path
        .parent()
        .expect("canonical retained checkpoint path has a parent");
    match fs::symlink_metadata(directory) {
        Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_dir() => {
            return Err(
                invalid("retained checkpoint storage directory must be a real directory")
                    .with_detail("path", directory.display().to_string()),
            );
        }
        Ok(_) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(read_error(directory, &error)),
    }
    Ok(path)
}

fn read_canonical_source(path: &Path) -> Result<Vec<u8>, MachineError> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_file() => {
            return Err(invalid(
                "retained checkpoint authority must be a regular non-symlink file",
            )
            .with_detail("path", path.display().to_string()));
        }
        Ok(_) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(read_error(path, &error)),
    }
    fs::read(path).map_err(|error| read_error(path, &error))
}

#[derive(Clone)]
struct CheckpointEntry {
    batch_id: V6Identity,
    batch_content_witness: ContentWitness,
    source_content_witness_before: ContentWitness,
    checkpoint: RetainedReconciliationCheckpoint,
}

fn validated_checkpoints(bytes: &[u8]) -> Result<Vec<CheckpointEntry>, MachineError> {
    let recovered = decode_retained_checkpoint_history(bytes).map_err(|error| {
        invalid(format!(
            "retained checkpoint history line {} is malformed: {}",
            error.line, error.message
        ))
    })?;
    if !recovered.trailing_partial_bytes.is_empty() {
        return Err(invalid(
            "retained checkpoint history has an uncommitted partial tail",
        ));
    }
    let validation = validate_retained_checkpoint_history(&recovered.committed_batches);
    if let Some(issue) = validation.issues.first() {
        let validation_code = serde_json::to_value(issue.code)
            .ok()
            .and_then(|value| value.as_str().map(ToOwned::to_owned))
            .unwrap_or_else(|| "invalid_retained_checkpoint".into());
        return Err(invalid(format!(
            "retained checkpoint history is invalid at {}: {}",
            issue.field, issue.message
        ))
        .with_detail("validation_code", validation_code));
    }
    Ok(recovered
        .committed_batches
        .into_iter()
        .flat_map(checkpoint_entries)
        .collect())
}

fn checkpoint_entries(batch: RetainedReconciliationCheckpointBatch) -> Vec<CheckpointEntry> {
    batch
        .checkpoints
        .into_iter()
        .map(|checkpoint| CheckpointEntry {
            batch_id: batch.batch_id.clone(),
            batch_content_witness: batch.content_witness.clone(),
            source_content_witness_before: batch.expected_source_witness.clone(),
            checkpoint,
        })
        .collect()
}

fn validate_query(request: &RetainedCheckpointQueryRequest) -> Result<(), MachineError> {
    if request.page.limit == 0 || request.page.limit > RETAINED_CHECKPOINT_QUERY_MAX_ITEMS {
        return Err(
            invalid("retained checkpoint item limit is outside the supported bound")
                .with_detail("maximum", RETAINED_CHECKPOINT_QUERY_MAX_ITEMS.to_string()),
        );
    }
    if request.page.max_bytes == 0 || request.page.max_bytes > RETAINED_CHECKPOINT_QUERY_MAX_BYTES {
        return Err(
            invalid("retained checkpoint byte budget is outside the supported bound")
                .with_detail("maximum", RETAINED_CHECKPOINT_QUERY_MAX_BYTES.to_string()),
        );
    }
    if request.page.max_tokens == 0
        || request.page.max_tokens > RETAINED_CHECKPOINT_QUERY_MAX_TOKENS
    {
        return Err(
            invalid("retained checkpoint token budget is outside the supported bound")
                .with_detail("maximum", RETAINED_CHECKPOINT_QUERY_MAX_TOKENS.to_string()),
        );
    }
    if let (Some(from), Some(through)) = (
        request.filters.evaluated.from.as_ref(),
        request.filters.evaluated.through.as_ref(),
    ) && from.compare_instant(through).is_gt()
    {
        return Err(invalid("retained checkpoint evaluation range is inverted")
            .with_detail("from", from.as_str())
            .with_detail("through", through.as_str()));
    }
    Ok(())
}

fn normalized_filters(filters: &RetainedCheckpointQueryFilters) -> RetainedCheckpointQueryFilters {
    let mut normalized = filters.clone();
    sort_dedup(&mut normalized.checkpoint_revision_ids);
    sort_dedup(&mut normalized.history_ids);
    sort_dedup(&mut normalized.run_ids);
    sort_dedup(&mut normalized.reconciliation_revision_ids);
    sort_dedup(&mut normalized.ephemeral_reconciliation_revision_ids);
    sort_dedup(&mut normalized.planned_assertion_revision_ids);
    normalized
        .aspects
        .sort_by_key(|aspect| aspect_order(*aspect));
    normalized.aspects.dedup();
    normalized.states.sort_by_key(|state| state_order(*state));
    normalized.states.dedup();
    sort_dedup(&mut normalized.project_ids);
    normalized.applicabilities.sort_by(|left, right| {
        serde_json::to_vec(left)
            .unwrap_or_default()
            .cmp(&serde_json::to_vec(right).unwrap_or_default())
    });
    normalized.applicabilities.dedup();
    normalized
}

fn sort_dedup<T: Ord>(values: &mut Vec<T>) {
    values.sort();
    values.dedup();
}

fn filters_witness(
    view: RetainedCheckpointQueryView,
    filters: &RetainedCheckpointQueryFilters,
) -> Result<String, MachineError> {
    let bytes = serde_json::to_vec(&(view, filters))
        .map_err(|error| internal(format!("serialize retained checkpoint filters: {error}")))?;
    let mut digest = Sha256::new();
    digest.update(b"elements.retained-checkpoint.query-filters/1\0");
    digest.update(bytes);
    Ok(format!("sha256:{:x}", digest.finalize()))
}

fn matches_checkpoint_filters(
    entry: &CheckpointEntry,
    filters: &RetainedCheckpointQueryFilters,
) -> Result<bool, MachineError> {
    let checkpoint = &entry.checkpoint;
    let evidence = &checkpoint.evidence;
    let from_matches = filters.evaluated.from.as_ref().map_or(Ok(true), |from| {
        from.compare_identity(&evidence.request.evaluated_at)
            .map(|ordering| !ordering.is_gt())
            .map_err(|error| {
                invalid(format!(
                    "retained checkpoint evaluated_at is not a valid RFC 3339 instant: {error}"
                ))
                .with_detail("evaluated_at", evidence.request.evaluated_at.as_str())
            })
    })?;
    let through_matches = filters
        .evaluated
        .through
        .as_ref()
        .map_or(Ok(true), |through| {
            through
                .compare_identity(&evidence.request.evaluated_at)
                .map(|ordering| !ordering.is_lt())
                .map_err(|error| {
                    invalid(format!(
                        "retained checkpoint evaluated_at is not a valid RFC 3339 instant: {error}"
                    ))
                    .with_detail("evaluated_at", evidence.request.evaluated_at.as_str())
                })
        })?;
    Ok((filters.checkpoint_revision_ids.is_empty()
        || filters
            .checkpoint_revision_ids
            .contains(&checkpoint.revision_id))
        && (filters.history_ids.is_empty() || filters.history_ids.contains(&checkpoint.history_id))
        && (filters.run_ids.is_empty() || filters.run_ids.contains(&checkpoint.run_id))
        && (filters.project_ids.is_empty() || filters.project_ids.contains(&evidence.project_id))
        && (filters.applicabilities.is_empty()
            || filters
                .applicabilities
                .contains(&evidence.request.applicability))
        && from_matches
        && through_matches
        && ((!has_reconciliation_filters(filters))
            || checkpoint.promotion.reconciliations.iter().any(|mapping| {
                exact_evidence_record(checkpoint, mapping)
                    .is_some_and(|record| matches_reconciliation_filters(mapping, record, filters))
            })))
}

fn summary(entry: &CheckpointEntry) -> Result<RetainedCheckpointSummary, MachineError> {
    let checkpoint = &entry.checkpoint;
    for mapping in &checkpoint.promotion.reconciliations {
        if exact_evidence_record(checkpoint, mapping).is_none() {
            return Err(
                invalid("retained mapping has no exact embedded reconciliation record")
                    .with_detail(
                        "retained_revision_id",
                        mapping.retained_revision_id.as_str(),
                    ),
            );
        }
    }
    let mut counts = BTreeMap::<u8, (ReconciliationState, usize)>::new();
    for record in &checkpoint.evidence.reconciliations {
        let state = record.state;
        counts
            .entry(state_order(state))
            .and_modify(|(_, count)| *count += 1)
            .or_insert((state, 1));
    }
    Ok(RetainedCheckpointSummary {
        freshness: RetainedCheckpointFreshness::RecordedExact,
        project_id: checkpoint.evidence.project_id.clone(),
        applicability: checkpoint.evidence.request.applicability.clone(),
        evaluated_at: checkpoint.evidence.request.evaluated_at.clone(),
        source_content_witness: checkpoint.evidence.source_content_witness.clone(),
        snapshot: checkpoint.evidence.request.snapshot.clone(),
        producer: checkpoint.evidence.producer.clone(),
        history_id: checkpoint.history_id.clone(),
        batch_id: entry.batch_id.clone(),
        batch_content_witness: entry.batch_content_witness.clone(),
        source_content_witness_before: entry.source_content_witness_before.clone(),
        checkpoint_revision: checkpoint.revision,
        checkpoint_revision_id: checkpoint.revision_id.clone(),
        checkpoint_content_witness: checkpoint.content_witness.clone(),
        run_id: checkpoint.run_id.clone(),
        run_content_witness: checkpoint.run_content_witness.clone(),
        result_count: checkpoint.evidence.reconciliations.len(),
        counts_scope: RetainedCheckpointCountsScope::CompleteRun,
        state_counts: counts
            .into_values()
            .map(|(state, count)| RetainedCheckpointStateCount { state, count })
            .collect(),
    })
}

enum QueryCandidate<'a> {
    CheckpointSummary {
        summary: Box<RetainedCheckpointSummary>,
        evaluated_instant: (i64, u32),
    },
    ReconciliationRecord {
        entry: &'a CheckpointEntry,
        mapping: &'a RetainedReconciliationIdentityMapping,
        record: &'a elements_schema::ReconciliationRecord,
        evaluated_instant: (i64, u32),
    },
}

impl QueryCandidate<'_> {
    fn key(&self) -> ((i64, u32), &str, u64, &str) {
        match self {
            Self::CheckpointSummary {
                summary,
                evaluated_instant,
            } => (
                *evaluated_instant,
                summary.history_id.as_str(),
                summary.checkpoint_revision,
                summary.checkpoint_revision_id.as_str(),
            ),
            Self::ReconciliationRecord {
                entry,
                mapping,
                evaluated_instant,
                ..
            } => (
                *evaluated_instant,
                entry.checkpoint.history_id.as_str(),
                entry.checkpoint.revision,
                mapping.retained_revision_id.as_str(),
            ),
        }
    }

    fn materialize(&self) -> RetainedCheckpointQueryItem {
        match self {
            Self::CheckpointSummary { summary, .. } => {
                RetainedCheckpointQueryItem::CheckpointSummary(Box::new(summary.as_ref().clone()))
            }
            Self::ReconciliationRecord {
                entry,
                mapping,
                record,
                ..
            } => RetainedCheckpointQueryItem::ReconciliationRecord(Box::new(reconciliation_row(
                entry, mapping, record,
            ))),
        }
    }
}

fn query_items<'a>(
    checkpoints: &'a [CheckpointEntry],
    view: RetainedCheckpointQueryView,
    filters: &RetainedCheckpointQueryFilters,
) -> Result<Vec<QueryCandidate<'a>>, MachineError> {
    let mut items = Vec::new();
    for entry in checkpoints {
        if !matches_checkpoint_filters(entry, filters)? {
            continue;
        }
        let evaluated_instant = elements_schema::RetainedCheckpointEvaluationTime::new(
            entry.checkpoint.evidence.request.evaluated_at.to_string(),
        )
        .map_err(|error| {
            invalid(format!(
                "retained checkpoint evaluated_at is not a valid RFC 3339 instant: {error}"
            ))
            .with_detail(
                "evaluated_at",
                entry.checkpoint.evidence.request.evaluated_at.as_str(),
            )
        })?
        .instant_key();
        match view {
            RetainedCheckpointQueryView::CheckpointSummaries => {
                items.push(QueryCandidate::CheckpointSummary {
                    summary: Box::new(summary(entry)?),
                    evaluated_instant,
                });
            }
            RetainedCheckpointQueryView::ReconciliationRecords => {
                for mapping in &entry.checkpoint.promotion.reconciliations {
                    let record =
                        exact_evidence_record(&entry.checkpoint, mapping).ok_or_else(|| {
                            invalid("retained mapping has no exact embedded reconciliation record")
                                .with_detail(
                                    "retained_revision_id",
                                    mapping.retained_revision_id.as_str(),
                                )
                        })?;
                    if matches_reconciliation_filters(mapping, record, filters) {
                        items.push(QueryCandidate::ReconciliationRecord {
                            entry,
                            mapping,
                            record,
                            evaluated_instant,
                        });
                    }
                }
            }
        }
    }
    items.sort_by(|left, right| left.key().cmp(&right.key()));
    Ok(items)
}

fn reconciliation_row(
    entry: &CheckpointEntry,
    mapping: &RetainedReconciliationIdentityMapping,
    evidence_record: &elements_schema::ReconciliationRecord,
) -> RetainedCheckpointReconciliationRow {
    let checkpoint = &entry.checkpoint;
    RetainedCheckpointReconciliationRow {
        freshness: RetainedCheckpointFreshness::RecordedExact,
        project_id: checkpoint.evidence.project_id.clone(),
        history_id: checkpoint.history_id.clone(),
        batch_id: entry.batch_id.clone(),
        checkpoint_revision: checkpoint.revision,
        checkpoint_revision_id: checkpoint.revision_id.clone(),
        checkpoint_content_witness: checkpoint.content_witness.clone(),
        run_id: checkpoint.run_id.clone(),
        evaluated_at: checkpoint.evidence.request.evaluated_at.clone(),
        reconciliation: RetainedCheckpointReconciliationSummary {
            ephemeral_reconciliation_id: mapping.ephemeral_reconciliation_id.clone(),
            ephemeral_revision_id: mapping.ephemeral_revision_id.clone(),
            ephemeral_content_witness: mapping.ephemeral_content_witness.clone(),
            retained_reconciliation_id: mapping.retained_reconciliation_id.clone(),
            retained_revision_id: mapping.retained_revision_id.clone(),
            retained_content_witness: mapping.retained_content_witness.clone(),
            evidence_record: evidence_record.clone(),
        },
    }
}

fn has_reconciliation_filters(filters: &RetainedCheckpointQueryFilters) -> bool {
    !filters.reconciliation_revision_ids.is_empty()
        || !filters.ephemeral_reconciliation_revision_ids.is_empty()
        || !filters.planned_assertion_revision_ids.is_empty()
        || !filters.aspects.is_empty()
        || !filters.states.is_empty()
}

fn matches_reconciliation_filters(
    mapping: &RetainedReconciliationIdentityMapping,
    record: &elements_schema::ReconciliationRecord,
    filters: &RetainedCheckpointQueryFilters,
) -> bool {
    (filters.reconciliation_revision_ids.is_empty()
        || filters
            .reconciliation_revision_ids
            .contains(&mapping.retained_revision_id))
        && (filters.ephemeral_reconciliation_revision_ids.is_empty()
            || filters
                .ephemeral_reconciliation_revision_ids
                .contains(&mapping.ephemeral_revision_id))
        && (filters.planned_assertion_revision_ids.is_empty()
            || filters
                .planned_assertion_revision_ids
                .contains(&record.planned_assertion_revision_id))
        && (filters.aspects.is_empty() || filters.aspects.contains(&record.aspect))
        && (filters.states.is_empty() || filters.states.contains(&record.state))
}

fn exact_evidence_record<'a>(
    checkpoint: &'a RetainedReconciliationCheckpoint,
    mapping: &RetainedReconciliationIdentityMapping,
) -> Option<&'a elements_schema::ReconciliationRecord> {
    checkpoint.evidence.reconciliations.iter().find(|record| {
        record.reconciliation_id == mapping.ephemeral_reconciliation_id
            && record.revision_id == mapping.ephemeral_revision_id
            && record.content_witness == mapping.ephemeral_content_witness
    })
}

fn bounded_response(
    items: &[QueryCandidate<'_>],
    offset: usize,
    source_witness: &ContentWitness,
    filter_witness: &str,
    request: &RetainedCheckpointQueryRequest,
) -> Result<RetainedCheckpointQueryResponse, MachineError> {
    let total = items.len();
    let maximum_end = offset.saturating_add(request.page.limit).min(total);
    let mut response = RetainedCheckpointQueryResponse {
        schema_version: RETAINED_CHECKPOINT_QUERY_SCHEMA_VERSION.into(),
        authority: ReconciliationAnchorAuthority::RetainedCheckpointRevision,
        source_content_witness: source_witness.clone(),
        view: request.view,
        freshness: RetainedCheckpointFreshness::RecordedExact,
        items: Vec::new(),
        page: RetainedCheckpointQueryMetadata {
            offset,
            total,
            returned: 0,
            returned_bytes: 0,
            approximate_tokens: 0,
            truncated: offset < total,
            continuation: (offset < total)
                .then(|| encode_continuation(source_witness, filter_witness, offset)),
        },
    };
    settle_query_accounting(&mut response, 0)?;
    if response.page.returned_bytes > request.page.max_bytes
        || response.page.approximate_tokens > request.page.max_tokens
    {
        return Err(invalid(
            "retained checkpoint response envelope exceeds the requested budget",
        ));
    }
    for item in items.iter().take(maximum_end).skip(offset) {
        response.items.push(item.materialize());
        let end = offset + response.items.len();
        response.page.returned = response.items.len();
        response.page.truncated = end < total;
        response.page.continuation = response
            .page
            .truncated
            .then(|| encode_continuation(source_witness, filter_witness, end));
        settle_query_accounting(&mut response, 0)?;
        if response.page.returned_bytes > request.page.max_bytes
            || response.page.approximate_tokens > request.page.max_tokens
        {
            response.items.pop();
            response.page.returned = response.items.len();
            let retained_end = offset + response.items.len();
            response.page.truncated = retained_end < total;
            response.page.continuation = response
                .page
                .truncated
                .then(|| encode_continuation(source_witness, filter_witness, retained_end));
            settle_query_accounting(&mut response, 0)?;
            if response.items.is_empty() {
                return Err(invalid(
                    "retained checkpoint budget cannot fit the next complete query item",
                )
                .with_detail("offset", offset.to_string()));
            }
            break;
        }
    }
    Ok(response)
}

fn settle_query_accounting(
    response: &mut RetainedCheckpointQueryResponse,
    additional_bytes: usize,
) -> Result<(), MachineError> {
    for _ in 0..4 {
        let bytes = serialized_len(response, "serialize retained checkpoint query response")?
            .saturating_add(additional_bytes);
        let tokens = approximate_tokens(bytes);
        if response.page.returned_bytes == bytes && response.page.approximate_tokens == tokens {
            return Ok(());
        }
        response.page.returned_bytes = bytes;
        response.page.approximate_tokens = tokens;
    }
    Err(internal(
        "retained checkpoint query response accounting did not converge",
    ))
}

fn encode_continuation(
    source_witness: &ContentWitness,
    filter_witness: &str,
    offset: usize,
) -> String {
    format!(
        "rcq1.{}.{}.{}",
        source_witness.as_str().trim_start_matches("sha256:"),
        filter_witness.trim_start_matches("sha256:"),
        offset
    )
}

fn decode_continuation(
    continuation: Option<&str>,
    source_witness: &ContentWitness,
    filter_witness: &str,
) -> Result<usize, MachineError> {
    let Some(continuation) = continuation else {
        return Ok(0);
    };
    let fields = continuation.split('.').collect::<Vec<_>>();
    if fields.len() != 4 || fields[0] != "rcq1" {
        return Err(invalid("retained checkpoint continuation is malformed")
            .with_detail("continuation", continuation));
    }
    if fields[1] != source_witness.as_str().trim_start_matches("sha256:") {
        return Err(MachineError::new(
            ErrorKind::StaleState,
            "retained checkpoint continuation does not match the exact source",
            true,
        )
        .with_detail("continuation", continuation)
        .with_detail("source_content_witness", source_witness.as_str()));
    }
    if fields[2] != filter_witness.trim_start_matches("sha256:") {
        return Err(invalid(
            "retained checkpoint continuation belongs to different normalized filters or view",
        )
        .with_detail("continuation", continuation));
    }
    fields[3].parse::<usize>().map_err(|_| {
        invalid("retained checkpoint continuation has an invalid offset")
            .with_detail("continuation", continuation)
    })
}

fn resolve_mapping<'a>(
    checkpoints: &'a [CheckpointEntry],
    retained_revision_id: &str,
) -> Result<
    Option<(
        &'a CheckpointEntry,
        &'a RetainedReconciliationIdentityMapping,
    )>,
    MachineError,
> {
    let mut matches = checkpoints.iter().flat_map(|checkpoint| {
        checkpoint
            .checkpoint
            .promotion
            .reconciliations
            .iter()
            .filter(move |mapping| mapping.retained_revision_id.as_str() == retained_revision_id)
            .map(move |mapping| (checkpoint, mapping))
    });
    let selected = matches.next();
    if matches.next().is_some() {
        return Err(MachineError::new(
            ErrorKind::Conflict,
            "retained reconciliation revision resolves to multiple checkpoint records",
            false,
        )
        .with_detail("retained_revision_id", retained_revision_id));
    }
    Ok(selected)
}

fn explanation_overhead(
    explanation: &WorkflowResponse,
    checkpoint_source_witness: &ContentWitness,
    selected: &RetainedExplanationSelection,
) -> Result<usize, MachineError> {
    let response_bytes = serialized_len(explanation, "serialize embedded explanation")?;
    let wrapper = RetainedExplanationRef {
        schema_version: RETAINED_RECONCILIATION_EXPLANATION_SCHEMA_VERSION,
        authority: ReconciliationAnchorAuthority::RetainedCheckpointRevision,
        checkpoint_source_witness,
        selected,
        explanation,
    };
    serialized_len(&wrapper, "serialize retained explanation envelope")?
        .checked_sub(response_bytes)
        .ok_or_else(|| internal("retained explanation envelope accounting underflowed"))
}

#[derive(Serialize)]
struct RetainedExplanationRef<'a> {
    schema_version: &'static str,
    authority: ReconciliationAnchorAuthority,
    checkpoint_source_witness: &'a ContentWitness,
    selected: &'a RetainedExplanationSelection,
    explanation: &'a WorkflowResponse,
}

fn serialized_len(value: &impl Serialize, operation: &str) -> Result<usize, MachineError> {
    serde_json::to_vec(value)
        .map(|bytes| bytes.len())
        .map_err(|error| internal(format!("{operation}: {error}")))
}

const fn approximate_tokens(bytes: usize) -> usize {
    bytes.saturating_add(3) / 4
}

const fn aspect_order(aspect: ReconciliationAspect) -> u8 {
    match aspect {
        ReconciliationAspect::Local => 0,
        ReconciliationAspect::Aggregate => 1,
    }
}

const fn state_order(state: ReconciliationState) -> u8 {
    match state {
        ReconciliationState::Satisfied => 0,
        ReconciliationState::Missing => 1,
        ReconciliationState::Violated => 2,
        ReconciliationState::Ambiguous => 3,
        ReconciliationState::Indeterminate => 4,
        ReconciliationState::Stale => 5,
        ReconciliationState::NotApplicable => 6,
        ReconciliationState::Superseded => 7,
    }
}

fn read_error(path: &Path, error: &io::Error) -> MachineError {
    MachineError::new(
        ErrorKind::Internal,
        format!(
            "read retained reconciliation checkpoints {}: {error}",
            path.display()
        ),
        true,
    )
    .with_detail("path", path.display().to_string())
}

fn invalid(message: impl Into<String>) -> MachineError {
    MachineError::new(ErrorKind::InvalidInput, message, false)
}

fn internal(message: impl Into<String>) -> MachineError {
    MachineError::new(ErrorKind::Internal, message, false)
}

#[cfg(test)]
#[allow(
    clippy::default_trait_access,
    clippy::field_reassign_with_default,
    clippy::manual_let_else,
    clippy::match_wildcard_for_single_variants
)]
mod tests {
    use std::fs;

    use elements_schema::{
        EphemeralReconciliationBundle, RETAINED_RECONCILIATION_CHECKPOINT_PATH,
        RetainedCheckpointQueryFilters, RetainedCheckpointQueryItem, RetainedCheckpointQueryPage,
        RetainedCheckpointQueryRequest, RetainedCheckpointQueryView, V6Record,
        compute_reconciliation_bundle_content_witness, compute_reconciliation_bundle_id,
        compute_reconciliation_bundle_request_witness, compute_reconciliation_bundle_run_id,
        compute_retained_checkpoint_source_witness, compute_v6_content_witness,
    };
    use serde_json::Value;

    use super::*;
    use crate::{
        change_provider::decode_v6_workflow_dataset,
        reconciliation_bundle::build_reconciliation_bundle,
        retained_reconciliation_checkpoint_store::retain_reconciliation_checkpoint,
        workflow_v6::{
            WORKFLOW_SCHEMA_VERSION, WorkflowDetail, WorkflowOperationRequest, WorkflowPageRequest,
            WorkflowRequest, WorkflowRole,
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
            .map(|line| serde_json::from_str(line).unwrap())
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
            .unwrap();
        build_reconciliation_bundle(
            WorkflowDataset {
                v6_records: &loaded.v6_records,
                change_records: &loaded.change_records,
            },
            &WorkflowRequest {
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
            },
        )
        .unwrap()
        .bundle
    }

    fn at_time(
        mut bundle: EphemeralReconciliationBundle,
        evaluated_at: &str,
    ) -> EphemeralReconciliationBundle {
        bundle.change_records.clear();
        bundle.request.evaluated_at = V6Identity::new(evaluated_at).unwrap();
        for reconciliation in &mut bundle.reconciliations {
            reconciliation.evaluated_at = bundle.request.evaluated_at.clone();
            reconciliation.content_witness =
                compute_v6_content_witness(&V6Record::Reconciliation(reconciliation.clone()))
                    .unwrap();
        }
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
        bundle.content_witness = compute_reconciliation_bundle_content_witness(&bundle).unwrap();
        let validation = bundle.validate();
        assert!(!validation.has_errors(), "{:#?}", validation.issues);
        bundle
    }

    fn retain(root: &Path, bundle: &EphemeralReconciliationBundle) {
        let path = root.join(RETAINED_RECONCILIATION_CHECKPOINT_PATH);
        let bytes = fs::read(path).unwrap_or_default();
        retain_reconciliation_checkpoint(
            root,
            bundle,
            &compute_retained_checkpoint_source_witness(&bytes),
        )
        .unwrap();
    }

    fn request(view: RetainedCheckpointQueryView, limit: usize) -> RetainedCheckpointQueryRequest {
        RetainedCheckpointQueryRequest {
            view,
            filters: RetainedCheckpointQueryFilters::default(),
            page: RetainedCheckpointQueryPage {
                limit,
                max_bytes: 256 * 1024,
                max_tokens: 64 * 1024,
                continuation: None,
            },
        }
    }

    #[test]
    fn empty_history_and_repeated_history_are_bounded_and_traversable() {
        let root = tempfile::tempdir().unwrap();
        let empty = query_retained_checkpoints(
            root.path(),
            &request(RetainedCheckpointQueryView::CheckpointSummaries, 1),
        )
        .unwrap();
        assert_eq!(empty.page.total, 0);
        assert_eq!(empty.page.returned, 0);
        assert!(!empty.page.truncated);
        assert_eq!(
            empty.page.returned_bytes,
            serde_json::to_vec(&empty).unwrap().len()
        );

        let first = bundle();
        let second = at_time(first.clone(), "2026-07-31T02:00:01Z");
        retain(root.path(), &first);
        retain(root.path(), &second);
        let summaries = query_retained_checkpoints(
            root.path(),
            &request(RetainedCheckpointQueryView::CheckpointSummaries, 8),
        )
        .unwrap();
        assert_eq!(summaries.page.total, 2);
        let values = summaries
            .items
            .iter()
            .map(|item| match item {
                RetainedCheckpointQueryItem::CheckpointSummary(value) => value,
                _ => panic!("summary view returned a record"),
            })
            .collect::<Vec<_>>();
        assert_eq!(values[0].history_id, values[1].history_id);
        assert_eq!(values[0].checkpoint_revision, 1);
        assert_eq!(values[1].checkpoint_revision, 2);
        assert_eq!(
            values[0].counts_scope,
            RetainedCheckpointCountsScope::CompleteRun
        );
        assert_eq!(
            values[0]
                .state_counts
                .iter()
                .map(|count| count.count)
                .sum::<usize>(),
            values[0].result_count
        );

        let records = query_retained_checkpoints(
            root.path(),
            &request(RetainedCheckpointQueryView::ReconciliationRecords, 128),
        )
        .unwrap();
        assert_eq!(
            records.page.total,
            values
                .iter()
                .map(|summary| summary.result_count)
                .sum::<usize>()
        );
        assert!(records.items.iter().all(|item| {
            matches!(
                item,
                RetainedCheckpointQueryItem::ReconciliationRecord(row)
                    if row.reconciliation.retained_revision_id
                        != row.reconciliation.ephemeral_revision_id
                        && row.reconciliation.ephemeral_content_witness
                            == row.reconciliation.evidence_record.content_witness
            )
        }));
    }

    #[test]
    fn filters_paging_and_stale_continuations_are_exact() {
        let root = tempfile::tempdir().unwrap();
        let first = bundle();
        retain(root.path(), &first);
        let mut page_request = request(RetainedCheckpointQueryView::ReconciliationRecords, 1);
        let first_page = query_retained_checkpoints(root.path(), &page_request).unwrap();
        assert_eq!(first_page.page.returned, 1);
        assert!(first_page.page.truncated);
        let continuation = first_page.page.continuation.clone().unwrap();
        let retained_id = match &first_page.items[0] {
            RetainedCheckpointQueryItem::ReconciliationRecord(row) => {
                row.reconciliation.retained_revision_id.clone()
            }
            _ => unreachable!(),
        };
        let mut traversed = first_page.page.returned;
        let mut traversal = page_request.clone();
        traversal.page.continuation = first_page.page.continuation.clone();
        while let Some(continuation) = traversal.page.continuation.clone() {
            traversal.page.continuation = Some(continuation);
            let page = query_retained_checkpoints(root.path(), &traversal).unwrap();
            traversed += page.page.returned;
            traversal.page.continuation = page.page.continuation;
        }
        assert_eq!(traversed, first_page.page.total);
        page_request.filters.reconciliation_revision_ids = vec![retained_id.clone()];
        page_request.page.continuation = None;
        let retained = query_retained_checkpoints(root.path(), &page_request).unwrap();
        assert_eq!(retained.page.total, 1);
        page_request.filters.reconciliation_revision_ids.clear();
        page_request.filters.ephemeral_reconciliation_revision_ids = vec![retained_id];
        let ephemeral = query_retained_checkpoints(root.path(), &page_request).unwrap();
        assert_eq!(
            ephemeral.page.total, 0,
            "retained IDs must not match the explicitly ephemeral filter"
        );

        page_request
            .filters
            .ephemeral_reconciliation_revision_ids
            .clear();
        page_request.filters.states = vec![ReconciliationState::Superseded];
        page_request.page.continuation = Some(continuation.clone());
        let mismatch = query_retained_checkpoints(root.path(), &page_request).unwrap_err();
        assert_eq!(mismatch.kind, ErrorKind::InvalidInput);

        let second = at_time(first, "2026-07-31T02:00:02Z");
        retain(root.path(), &second);
        page_request.filters.states.clear();
        page_request.page.continuation = Some(continuation);
        let stale = query_retained_checkpoints(root.path(), &page_request).unwrap_err();
        assert_eq!(stale.kind, ErrorKind::StaleState);
    }

    #[test]
    fn every_typed_filter_selects_positive_exact_history() {
        let root = tempfile::tempdir().unwrap();
        retain(root.path(), &bundle());
        let summaries = query_retained_checkpoints(
            root.path(),
            &request(RetainedCheckpointQueryView::CheckpointSummaries, 8),
        )
        .unwrap();
        let summary = match &summaries.items[0] {
            RetainedCheckpointQueryItem::CheckpointSummary(summary) => summary,
            _ => unreachable!(),
        };
        let records = query_retained_checkpoints(
            root.path(),
            &request(RetainedCheckpointQueryView::ReconciliationRecords, 128),
        )
        .unwrap();
        let row = match &records.items[0] {
            RetainedCheckpointQueryItem::ReconciliationRecord(row) => row,
            _ => unreachable!(),
        };
        let record = &row.reconciliation.evidence_record;
        let mut cases = Vec::new();

        let mut filters = RetainedCheckpointQueryFilters::default();
        filters.checkpoint_revision_ids = vec![summary.checkpoint_revision_id.clone()];
        cases.push(("checkpoint_revision_id", filters));
        let mut filters = RetainedCheckpointQueryFilters::default();
        filters.history_ids = vec![summary.history_id.clone()];
        cases.push(("history_id", filters));
        let mut filters = RetainedCheckpointQueryFilters::default();
        filters.run_ids = vec![summary.run_id.clone()];
        cases.push(("run_id", filters));
        let mut filters = RetainedCheckpointQueryFilters::default();
        filters.reconciliation_revision_ids = vec![row.reconciliation.retained_revision_id.clone()];
        cases.push(("retained_reconciliation_revision_id", filters));
        let mut filters = RetainedCheckpointQueryFilters::default();
        filters.ephemeral_reconciliation_revision_ids =
            vec![row.reconciliation.ephemeral_revision_id.clone()];
        cases.push(("ephemeral_reconciliation_revision_id", filters));
        let mut filters = RetainedCheckpointQueryFilters::default();
        filters.planned_assertion_revision_ids = vec![record.planned_assertion_revision_id.clone()];
        cases.push(("planned_assertion_revision_id", filters));
        let mut filters = RetainedCheckpointQueryFilters::default();
        filters.aspects = vec![record.aspect];
        cases.push(("aspect", filters));
        let mut filters = RetainedCheckpointQueryFilters::default();
        filters.states = vec![record.state];
        cases.push(("state", filters));
        let mut filters = RetainedCheckpointQueryFilters::default();
        filters.applicabilities = vec![summary.applicability.clone()];
        cases.push(("applicability", filters));
        let mut filters = RetainedCheckpointQueryFilters::default();
        filters.project_ids = vec![summary.project_id.clone()];
        cases.push(("project_id", filters));
        let mut filters = RetainedCheckpointQueryFilters::default();
        filters.evaluated.from = Some(
            elements_schema::RetainedCheckpointEvaluationTime::new(
                summary.evaluated_at.to_string(),
            )
            .unwrap(),
        );
        filters.evaluated.through = filters.evaluated.from.clone();
        cases.push(("inclusive_evaluation_range", filters));

        for (name, filters) in cases {
            let response = query_retained_checkpoints(
                root.path(),
                &RetainedCheckpointQueryRequest {
                    view: RetainedCheckpointQueryView::CheckpointSummaries,
                    filters,
                    page: RetainedCheckpointQueryPage {
                        limit: 8,
                        max_bytes: 256 * 1024,
                        max_tokens: 64 * 1024,
                        continuation: None,
                    },
                },
            )
            .unwrap();
            assert_eq!(response.page.total, 1, "{name}");
        }
    }

    #[test]
    fn evaluation_ranges_and_complete_envelope_budgets_are_enforced() {
        let root = tempfile::tempdir().unwrap();
        retain(root.path(), &bundle());
        let mut query = request(RetainedCheckpointQueryView::CheckpointSummaries, 8);
        query.filters.evaluated.from = Some(
            elements_schema::RetainedCheckpointEvaluationTime::new("9999-12-31T23:59:59Z").unwrap(),
        );
        query.filters.evaluated.through = Some(
            elements_schema::RetainedCheckpointEvaluationTime::new("0000-01-01T00:00:00Z").unwrap(),
        );
        assert_eq!(
            query_retained_checkpoints(root.path(), &query)
                .unwrap_err()
                .kind,
            ErrorKind::InvalidInput
        );

        let offset_root = tempfile::tempdir().unwrap();
        retain(
            offset_root.path(),
            &at_time(bundle(), "2026-07-31T03:00:01+01:00"),
        );
        let mut offset_query = request(RetainedCheckpointQueryView::CheckpointSummaries, 8);
        offset_query.filters.evaluated.from = Some(
            elements_schema::RetainedCheckpointEvaluationTime::new("2026-07-31T02:00:01Z").unwrap(),
        );
        offset_query.filters.evaluated.through = offset_query.filters.evaluated.from.clone();
        assert_eq!(
            query_retained_checkpoints(offset_root.path(), &offset_query)
                .unwrap()
                .page
                .total,
            1,
            "equivalent RFC 3339 offsets compare as the same instant"
        );
        let invalid_timestamp =
            serde_json::from_value::<RetainedCheckpointQueryRequest>(serde_json::json!({
                "filters": {"evaluated": {"from": "not-a-timestamp"}}
            }));
        assert!(invalid_timestamp.is_err());

        let ordering_root = tempfile::tempdir().unwrap();
        let base = bundle();
        retain(
            ordering_root.path(),
            &at_time(base.clone(), "2026-07-31T01:30:00Z"),
        );
        retain(
            ordering_root.path(),
            &at_time(base, "2026-07-31T03:00:00+02:00"),
        );
        let ordered = query_retained_checkpoints(
            ordering_root.path(),
            &request(RetainedCheckpointQueryView::CheckpointSummaries, 8),
        )
        .unwrap();
        let evaluated = ordered
            .items
            .iter()
            .map(|item| match item {
                RetainedCheckpointQueryItem::CheckpointSummary(summary) => {
                    summary.evaluated_at.as_str()
                }
                _ => unreachable!(),
            })
            .collect::<Vec<_>>();
        assert_eq!(
            evaluated,
            ["2026-07-31T03:00:00+02:00", "2026-07-31T01:30:00Z"]
        );
        query.filters.evaluated = Default::default();
        query.page.max_bytes = 1;
        assert_eq!(
            query_retained_checkpoints(root.path(), &query)
                .unwrap_err()
                .kind,
            ErrorKind::InvalidInput
        );
        query.page.max_bytes = 256 * 1024;
        query.page.max_tokens = RETAINED_CHECKPOINT_QUERY_MAX_TOKENS + 1;
        assert_eq!(
            query_retained_checkpoints(root.path(), &query)
                .unwrap_err()
                .kind,
            ErrorKind::InvalidInput
        );
    }

    #[test]
    fn retained_explain_uses_exact_closure_and_reports_one_outer_authority() {
        let root = tempfile::tempdir().unwrap();
        retain(root.path(), &bundle());
        let records = query_retained_checkpoints(
            root.path(),
            &request(RetainedCheckpointQueryView::ReconciliationRecords, 1),
        )
        .unwrap();
        let row = match &records.items[0] {
            RetainedCheckpointQueryItem::ReconciliationRecord(row) => row,
            _ => unreachable!(),
        };
        let workflow_request = WorkflowRequest {
            schema_version: WORKFLOW_SCHEMA_VERSION.into(),
            role: WorkflowRole::Implementer,
            detail: WorkflowDetail::Expert,
            page: WorkflowPageRequest {
                limit: 32,
                max_bytes: 256 * 1024,
                max_tokens: 64 * 1024,
                continuation: None,
            },
            operation: WorkflowOperationRequest::ExplainViolation {
                reconciliation_revision_id: row.reconciliation.retained_revision_id.to_string(),
            },
        };
        let explained = explain_retained_reconciliation(root.path(), &workflow_request).unwrap();
        assert_eq!(
            explained.selected.retained_revision_id,
            row.reconciliation.retained_revision_id
        );
        assert_eq!(
            explained.selected.ephemeral_revision_id,
            row.reconciliation.ephemeral_revision_id
        );
        assert_eq!(
            explained.selected.ephemeral_content_witness,
            row.reconciliation.ephemeral_content_witness
        );
        assert_eq!(
            explained.explanation.page.returned_bytes,
            serde_json::to_vec(&explained).unwrap().len()
        );
        let encoded = serde_json::to_string(&explained).unwrap();
        let parsed: Value = serde_json::from_str(&encoded).unwrap();
        assert_eq!(parsed["authority"], "retained_checkpoint_revision");
        assert!(parsed["selected"]["checkpoint_revision_id"].is_string());
        assert!(parsed["explanation"]["authority"].is_object());
        assert_eq!(encoded.matches("\"authority\":").count(), 2);

        let missing_request = WorkflowRequest {
            operation: WorkflowOperationRequest::ExplainViolation {
                reconciliation_revision_id: "retained-reconciliation-revision:missing".into(),
            },
            ..workflow_request
        };
        assert_eq!(
            explain_retained_reconciliation(root.path(), &missing_request)
                .unwrap_err()
                .kind,
            ErrorKind::NotFound
        );
    }

    #[cfg(unix)]
    #[test]
    fn repository_queries_reject_symlinked_storage_parent() {
        use std::os::unix::fs::symlink;

        let root = tempfile::tempdir().unwrap();
        let external = tempfile::tempdir().unwrap();
        symlink(external.path(), root.path().join(".elements")).unwrap();
        let error = query_retained_checkpoints(
            root.path(),
            &request(RetainedCheckpointQueryView::CheckpointSummaries, 1),
        )
        .unwrap_err();
        assert_eq!(error.kind, ErrorKind::InvalidInput);
        assert!(error.message.contains("storage directory"));
    }
}
