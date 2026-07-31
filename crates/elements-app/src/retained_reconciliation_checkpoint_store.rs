//! Locked, recoverable retention of exact reconciliation evidence checkpoints.

use std::{
    fs::{self, File, OpenOptions},
    io::{self, Write},
    path::{Path, PathBuf},
};

use elements_schema::{
    ContentWitness, EphemeralCheckpointPromotion, EphemeralReconciliationBundle, ProjectId,
    RETAINED_RECONCILIATION_CHECKPOINT_BATCH_SCHEMA_VERSION,
    RETAINED_RECONCILIATION_CHECKPOINT_PATH, RETAINED_RECONCILIATION_CHECKPOINT_SCHEMA_VERSION,
    RetainedReconciliationCheckpoint, RetainedReconciliationCheckpointBatch,
    RetainedReconciliationIdentityMapping, V6Identity,
    compute_retained_checkpoint_batch_content_witness, compute_retained_checkpoint_batch_id,
    compute_retained_checkpoint_content_witness, compute_retained_checkpoint_history_id,
    compute_retained_checkpoint_revision_id, compute_retained_checkpoint_source_witness,
    compute_retained_reconciliation_mappings, decode_retained_checkpoint_history,
    encode_retained_checkpoint_batch_line, validate_retained_checkpoint_history,
};
use serde::Serialize;

use crate::{ErrorKind, MachineError};

const PENDING_FILE_NAME: &str = "elements.reconciliation-checkpoints.pending.jsonl";
const LOCK_FILE_NAME: &str = "elements.reconciliation-checkpoints.jsonl.lock";

/// Successful durable retention or reconstruction of one exact checkpoint.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct RetainedCheckpointReceipt {
    pub status: &'static str,
    pub project_id: ProjectId,
    pub history_id: V6Identity,
    pub checkpoint_revision: u64,
    pub checkpoint_revision_id: V6Identity,
    pub checkpoint_content_witness: ContentWitness,
    pub run_id: V6Identity,
    pub run_content_witness: ContentWitness,
    pub batch_id: V6Identity,
    pub source_content_witness_before: ContentWitness,
    pub source_content_witness_after: ContentWitness,
    pub reconciliation_mappings: Vec<RetainedReconciliationIdentityMapping>,
}

/// Retains one exact validated run under a repository-local lock.
///
/// The expected source witness is a compare-and-set token for the canonical
/// checkpoint artifact. Exact retries return the existing receipt even though
/// that token necessarily names the pre-append source.
///
/// # Errors
///
/// Rejects invalid evidence, malformed or partial retained history, stale
/// source, conflicting run consumption or recovery state, size overflow,
/// identity collisions, and all repository I/O or durability failures.
pub fn retain_reconciliation_checkpoint(
    repository_root: &Path,
    bundle: &EphemeralReconciliationBundle,
    expected_source_witness: &ContentWitness,
) -> Result<RetainedCheckpointReceipt, MachineError> {
    retain_with_injection(repository_root, bundle, expected_source_witness, None)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum FailurePoint {
    BeforePendingWrite,
    AfterPartialPendingWrite,
    AfterPendingWrite,
    AfterPendingSync,
    AfterInstall,
    AfterDirectorySync,
}

fn retain_with_injection(
    repository_root: &Path,
    bundle: &EphemeralReconciliationBundle,
    expected_source_witness: &ContentWitness,
    failure: Option<FailurePoint>,
) -> Result<RetainedCheckpointReceipt, MachineError> {
    validate_bundle(bundle)?;
    let paths = RetentionPaths::prepare(repository_root)?;
    let _lock = acquire_lock(&paths.lock)?;
    let source = read_source(&paths.canonical)?;
    let recovered = decode_retained_checkpoint_history(&source).map_err(|error| {
        invalid_history(
            &paths.canonical,
            format!(
                "complete line {} is malformed: {}",
                error.line, error.message
            ),
        )
    })?;
    if !recovered.trailing_partial_bytes.is_empty() {
        return Err(invalid_history(
            &paths.canonical,
            "canonical checkpoint history has an uncommitted partial tail",
        ));
    }
    let history_validation = validate_retained_checkpoint_history(&recovered.committed_batches);
    if history_validation.has_errors() {
        return Err(validation_error(
            "canonical checkpoint history is invalid",
            &paths.canonical,
            &history_validation.issues,
        ));
    }
    if let Some(recovered) = recover_complete_pending(
        &paths,
        &source,
        &recovered.committed_batches,
        bundle,
        expected_source_witness,
    )? {
        return Ok(recovered);
    }
    if let Some(existing) = find_consumed_run(&recovered.committed_batches, bundle)? {
        return Ok(receipt(
            "already_retained",
            existing.0,
            existing.1,
            compute_retained_checkpoint_source_witness(&source),
        ));
    }
    let actual_source_witness = compute_retained_checkpoint_source_witness(&source);
    if &actual_source_witness != expected_source_witness {
        return Err(MachineError::new(
            ErrorKind::StaleState,
            "retained checkpoint source changed before allocation",
            true,
        )
        .with_detail("expected_source_witness", expected_source_witness.as_str())
        .with_detail("actual_source_witness", actual_source_witness.as_str())
        .with_detail("path", paths.canonical.display().to_string()));
    }

    let checkpoint = allocate_checkpoint(bundle, &recovered.committed_batches)?;
    let batch = build_batch(bundle.project_id.clone(), actual_source_witness, checkpoint)?;
    let mut prospective = recovered.committed_batches.clone();
    prospective.push(batch.clone());
    let prospective_validation = validate_retained_checkpoint_history(&prospective);
    if prospective_validation.has_errors() {
        return Err(validation_error(
            "prospective retained checkpoint history is invalid",
            &paths.canonical,
            &prospective_validation.issues,
        ));
    }
    let mut prospective_bytes = source;
    prospective_bytes.extend(
        encode_retained_checkpoint_batch_line(&batch)
            .map_err(|error| serialization_error("encode checkpoint batch", &error))?,
    );
    let recovering = paths.pending.exists();
    recover_or_write_pending(&paths.pending, &prospective_bytes, failure)?;
    fs::rename(&paths.pending, &paths.canonical).map_err(|error| {
        io_error(
            "install retained checkpoint history",
            &paths.canonical,
            &error,
        )
    })?;
    inject(failure, FailurePoint::AfterInstall)?;
    sync_directory(&paths.directory)?;
    inject(failure, FailurePoint::AfterDirectorySync)?;
    Ok(receipt(
        if recovering { "recovered" } else { "retained" },
        &batch,
        &batch.checkpoints[0],
        compute_retained_checkpoint_source_witness(&prospective_bytes),
    ))
}

struct RetentionPaths {
    directory: PathBuf,
    canonical: PathBuf,
    pending: PathBuf,
    lock: PathBuf,
}

impl RetentionPaths {
    fn prepare(repository_root: &Path) -> Result<Self, MachineError> {
        let root_metadata = fs::symlink_metadata(repository_root)
            .map_err(|error| io_error("inspect repository root", repository_root, &error))?;
        if root_metadata.file_type().is_symlink() || !root_metadata.is_dir() {
            return Err(MachineError::new(
                ErrorKind::InvalidInput,
                "checkpoint repository root must be a real directory",
                false,
            )
            .with_detail("path", repository_root.display().to_string()));
        }
        let canonical = repository_root.join(RETAINED_RECONCILIATION_CHECKPOINT_PATH);
        let directory = canonical
            .parent()
            .expect("canonical retained checkpoint path has a parent")
            .to_path_buf();
        match fs::symlink_metadata(&directory) {
            Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_dir() => {
                return Err(MachineError::new(
                    ErrorKind::InvalidInput,
                    "checkpoint storage directory must be a real directory",
                    false,
                )
                .with_detail("path", directory.display().to_string()));
            }
            Ok(_) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                match fs::create_dir(&directory) {
                    Ok(()) => sync_directory(repository_root)?,
                    Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                        let metadata = fs::symlink_metadata(&directory).map_err(|error| {
                            io_error(
                                "reinspect concurrently created checkpoint storage directory",
                                &directory,
                                &error,
                            )
                        })?;
                        if metadata.file_type().is_symlink() || !metadata.is_dir() {
                            return Err(MachineError::new(
                                ErrorKind::InvalidInput,
                                "concurrently created checkpoint storage path must be a real directory",
                                false,
                            )
                            .with_detail("path", directory.display().to_string()));
                        }
                    }
                    Err(error) => {
                        return Err(io_error(
                            "create checkpoint storage directory",
                            &directory,
                            &error,
                        ));
                    }
                }
            }
            Err(error) => {
                return Err(io_error(
                    "inspect checkpoint storage directory",
                    &directory,
                    &error,
                ));
            }
        }
        let paths = Self {
            pending: directory.join(PENDING_FILE_NAME),
            lock: directory.join(LOCK_FILE_NAME),
            directory,
            canonical,
        };
        for path in [&paths.canonical, &paths.pending, &paths.lock] {
            if fs::symlink_metadata(path).is_ok_and(|metadata| metadata.file_type().is_symlink()) {
                return Err(MachineError::new(
                    ErrorKind::InvalidInput,
                    "checkpoint storage paths must not be symlinks",
                    false,
                )
                .with_detail("path", path.display().to_string()));
            }
        }
        Ok(paths)
    }
}

fn validate_bundle(bundle: &EphemeralReconciliationBundle) -> Result<(), MachineError> {
    let validation = bundle.validate();
    if validation.has_errors() {
        return Err(MachineError::new(
            ErrorKind::InvalidInput,
            "reconciliation bundle failed exact evidence-closure validation",
            false,
        )
        .with_detail("issue_count", validation.issues.len().to_string())
        .with_detail(
            "issues",
            serde_json::to_string(&validation.issues).unwrap_or_else(|_| "[]".into()),
        ));
    }
    Ok(())
}

fn read_source(path: &Path) -> Result<Vec<u8>, MachineError> {
    match fs::read(path) {
        Ok(bytes) => Ok(bytes),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(error) => Err(io_error("read retained checkpoint history", path, &error)),
    }
}

fn find_consumed_run<'a>(
    batches: &'a [RetainedReconciliationCheckpointBatch],
    bundle: &EphemeralReconciliationBundle,
) -> Result<
    Option<(
        &'a RetainedReconciliationCheckpointBatch,
        &'a RetainedReconciliationCheckpoint,
    )>,
    MachineError,
> {
    let mut found = None;
    for batch in batches {
        for checkpoint in &batch.checkpoints {
            if checkpoint.run_id == bundle.run_id {
                if checkpoint.evidence == *bundle
                    && checkpoint.run_content_witness == bundle.content_witness
                {
                    if found.replace((batch, checkpoint)).is_some() {
                        return Err(MachineError::new(
                            ErrorKind::Conflict,
                            "one exact reconciliation run is consumed by multiple checkpoints",
                            false,
                        )
                        .with_detail("run_id", bundle.run_id.as_str()));
                    }
                } else {
                    return Err(MachineError::new(
                        ErrorKind::Conflict,
                        "reconciliation run identity is already consumed by different content",
                        false,
                    )
                    .with_detail("run_id", bundle.run_id.as_str()));
                }
            }
        }
    }
    Ok(found)
}

fn allocate_checkpoint(
    bundle: &EphemeralReconciliationBundle,
    batches: &[RetainedReconciliationCheckpointBatch],
) -> Result<RetainedReconciliationCheckpoint, MachineError> {
    let history_id = compute_retained_checkpoint_history_id(&bundle.project_id, bundle)
        .map_err(|error| serialization_error("compute checkpoint history identity", &error))?;
    let previous = batches
        .iter()
        .flat_map(|batch| &batch.checkpoints)
        .filter(|checkpoint| checkpoint.history_id == history_id)
        .max_by_key(|checkpoint| checkpoint.revision);
    let revision = previous.map_or(1, |checkpoint| checkpoint.revision + 1);
    let revision_id = compute_retained_checkpoint_revision_id(&history_id, revision)
        .map_err(|error| serialization_error("compute checkpoint revision identity", &error))?;
    let reconciliations =
        compute_retained_reconciliation_mappings(&history_id, revision, bundle)
            .map_err(|error| serialization_error("compute reconciliation promotion map", &error))?;
    let promotion = EphemeralCheckpointPromotion {
        ephemeral_bundle_id: bundle.bundle_id.clone(),
        ephemeral_run_id: bundle.run_id.clone(),
        ephemeral_content_witness: bundle.content_witness.clone(),
        reconciliations,
    };
    let zero = zero_witness();
    let mut checkpoint = RetainedReconciliationCheckpoint {
        schema_version: RETAINED_RECONCILIATION_CHECKPOINT_SCHEMA_VERSION.into(),
        history_id,
        revision,
        revision_id,
        previous_revision_id: previous.map(|checkpoint| checkpoint.revision_id.clone()),
        previous_content_witness: previous.map(|checkpoint| checkpoint.content_witness.clone()),
        run_id: bundle.run_id.clone(),
        run_content_witness: bundle.content_witness.clone(),
        retained_at: bundle.producer.created_at.clone(),
        promotion,
        evidence: bundle.clone(),
        content_witness: zero,
    };
    checkpoint.content_witness = compute_retained_checkpoint_content_witness(&checkpoint)
        .map_err(|error| serialization_error("compute checkpoint content witness", &error))?;
    Ok(checkpoint)
}

fn build_batch(
    project_id: ProjectId,
    expected_source_witness: ContentWitness,
    checkpoint: RetainedReconciliationCheckpoint,
) -> Result<RetainedReconciliationCheckpointBatch, MachineError> {
    let checkpoints = vec![checkpoint];
    let batch_id =
        compute_retained_checkpoint_batch_id(&project_id, &expected_source_witness, &checkpoints)
            .map_err(|error| serialization_error("compute checkpoint batch identity", &error))?;
    let mut batch = RetainedReconciliationCheckpointBatch {
        schema_version: RETAINED_RECONCILIATION_CHECKPOINT_BATCH_SCHEMA_VERSION.into(),
        batch_id,
        project_id,
        expected_source_witness,
        checkpoints,
        content_witness: zero_witness(),
    };
    batch.content_witness = compute_retained_checkpoint_batch_content_witness(&batch)
        .map_err(|error| serialization_error("compute checkpoint batch witness", &error))?;
    Ok(batch)
}

fn recover_or_write_pending(
    pending: &Path,
    prospective: &[u8],
    failure: Option<FailurePoint>,
) -> Result<(), MachineError> {
    match fs::read(pending) {
        Ok(existing) if !prospective.starts_with(&existing) => {
            return Err(MachineError::new(
                ErrorKind::Conflict,
                "checkpoint recovery state belongs to a different prospective history",
                false,
            )
            .with_detail("path", pending.display().to_string()));
        }
        Ok(_) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(io_error("read checkpoint recovery state", pending, &error)),
    }
    inject(failure, FailurePoint::BeforePendingWrite)?;
    let mut file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(pending)
        .map_err(|error| io_error("open checkpoint recovery state", pending, &error))?;
    if failure == Some(FailurePoint::AfterPartialPendingWrite) {
        file.write_all(&prospective[..prospective.len() / 2])
            .map_err(|error| {
                io_error("write partial checkpoint recovery state", pending, &error)
            })?;
        return inject(failure, FailurePoint::AfterPartialPendingWrite);
    }
    file.write_all(prospective)
        .map_err(|error| io_error("write checkpoint recovery state", pending, &error))?;
    inject(failure, FailurePoint::AfterPendingWrite)?;
    file.sync_all()
        .map_err(|error| io_error("synchronize checkpoint recovery state", pending, &error))?;
    inject(failure, FailurePoint::AfterPendingSync)
}

fn recover_complete_pending(
    paths: &RetentionPaths,
    source: &[u8],
    committed: &[RetainedReconciliationCheckpointBatch],
    bundle: &EphemeralReconciliationBundle,
    expected_source_witness: &ContentWitness,
) -> Result<Option<RetainedCheckpointReceipt>, MachineError> {
    let pending = match fs::read(&paths.pending) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(io_error(
                "read checkpoint recovery state",
                &paths.pending,
                &error,
            ));
        }
    };
    let decoded = match decode_retained_checkpoint_history(&pending) {
        Ok(decoded) if decoded.trailing_partial_bytes.is_empty() => decoded,
        Ok(_) | Err(_) => return Ok(None),
    };
    let validation = validate_retained_checkpoint_history(&decoded.committed_batches);
    let exact_prefix = pending.starts_with(source)
        && decoded.committed_batches.len() == committed.len() + 1
        && decoded.committed_batches[..committed.len()] == *committed;
    let Some(final_batch) = decoded.committed_batches.last() else {
        return Ok(None);
    };
    let exact_candidate = !validation.has_errors()
        && exact_prefix
        && final_batch.expected_source_witness == *expected_source_witness
        && final_batch.checkpoints.len() == 1
        && final_batch.checkpoints[0].evidence == *bundle;
    if !exact_candidate {
        return Err(MachineError::new(
            ErrorKind::Conflict,
            "complete checkpoint recovery state does not match the exact bundle and source",
            false,
        )
        .with_detail("path", paths.pending.display().to_string()));
    }
    File::open(&paths.pending)
        .and_then(|file| file.sync_all())
        .map_err(|error| {
            io_error(
                "synchronize recovered checkpoint state",
                &paths.pending,
                &error,
            )
        })?;
    fs::rename(&paths.pending, &paths.canonical).map_err(|error| {
        io_error(
            "install recovered checkpoint history",
            &paths.canonical,
            &error,
        )
    })?;
    sync_directory(&paths.directory)?;
    Ok(Some(receipt(
        "recovered",
        final_batch,
        &final_batch.checkpoints[0],
        compute_retained_checkpoint_source_witness(&pending),
    )))
}

fn acquire_lock(path: &Path) -> Result<File, MachineError> {
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(path)
        .map_err(|error| io_error("open checkpoint history lock", path, &error))?;
    file.lock()
        .map_err(|error| io_error("lock checkpoint history", path, &error))?;
    Ok(file)
}

fn sync_directory(path: &Path) -> Result<(), MachineError> {
    File::open(path)
        .and_then(|directory| directory.sync_all())
        .map_err(|error| io_error("synchronize checkpoint directory", path, &error))
}

fn inject(failure: Option<FailurePoint>, point: FailurePoint) -> Result<(), MachineError> {
    if failure == Some(point) {
        Err(MachineError::new(
            ErrorKind::Internal,
            format!("injected checkpoint retention failure at {point:?}"),
            true,
        )
        .with_detail("failure_point", format!("{point:?}")))
    } else {
        Ok(())
    }
}

fn receipt(
    status: &'static str,
    batch: &RetainedReconciliationCheckpointBatch,
    checkpoint: &RetainedReconciliationCheckpoint,
    source_after: ContentWitness,
) -> RetainedCheckpointReceipt {
    RetainedCheckpointReceipt {
        status,
        project_id: batch.project_id.clone(),
        history_id: checkpoint.history_id.clone(),
        checkpoint_revision: checkpoint.revision,
        checkpoint_revision_id: checkpoint.revision_id.clone(),
        checkpoint_content_witness: checkpoint.content_witness.clone(),
        run_id: checkpoint.run_id.clone(),
        run_content_witness: checkpoint.run_content_witness.clone(),
        batch_id: batch.batch_id.clone(),
        source_content_witness_before: batch.expected_source_witness.clone(),
        source_content_witness_after: source_after,
        reconciliation_mappings: checkpoint.promotion.reconciliations.clone(),
    }
}

fn zero_witness() -> ContentWitness {
    ContentWitness::new(format!("sha256:{}", "0".repeat(64)))
        .expect("zero SHA-256 placeholder is structurally valid")
}

fn validation_error<T: Serialize>(message: &str, path: &Path, issues: &[T]) -> MachineError {
    let code = serde_json::to_value(issues)
        .ok()
        .and_then(|value| value.as_array().and_then(|values| values.first()).cloned())
        .and_then(|value| value.get("code").cloned())
        .and_then(|value| value.as_str().map(str::to_owned))
        .unwrap_or_else(|| "invalid_checkpoint_history".into());
    let kind = match code.as_str() {
        "source_compare_and_set_mismatch" => ErrorKind::StaleState,
        "revision_collision" | "duplicate_identity" => ErrorKind::Conflict,
        _ => ErrorKind::InvalidInput,
    };
    MachineError::new(kind, message, false)
        .with_detail("path", path.display().to_string())
        .with_detail("validation_code", code)
        .with_detail(
            "issues",
            serde_json::to_string(issues).unwrap_or_else(|_| "[]".into()),
        )
}

fn invalid_history(path: &Path, message: impl Into<String>) -> MachineError {
    MachineError::new(ErrorKind::InvalidInput, message, false)
        .with_detail("path", path.display().to_string())
        .with_detail("validation_code", "invalid_content_witness")
}

fn serialization_error(operation: &str, error: &serde_json::Error) -> MachineError {
    MachineError::new(ErrorKind::Internal, format!("{operation}: {error}"), false)
}

fn io_error(operation: &str, path: &Path, error: &io::Error) -> MachineError {
    let kind = match error.kind() {
        io::ErrorKind::NotFound => ErrorKind::NotFound,
        io::ErrorKind::AlreadyExists => ErrorKind::Conflict,
        io::ErrorKind::InvalidData | io::ErrorKind::InvalidInput => ErrorKind::InvalidInput,
        _ => ErrorKind::Internal,
    };
    MachineError::new(
        kind,
        format!("{operation} {}: {error}", path.display()),
        !matches!(
            error.kind(),
            io::ErrorKind::InvalidData | io::ErrorKind::InvalidInput
        ),
    )
    .with_detail("path", path.display().to_string())
}

#[cfg(test)]
mod tests {
    use std::{
        collections::BTreeSet,
        fs,
        sync::{Arc, Barrier},
        thread,
    };

    use elements_schema::{
        EphemeralReconciliationBundle, V6Record, compute_reconciliation_bundle_content_witness,
        compute_reconciliation_bundle_id, compute_reconciliation_bundle_request_witness,
        compute_reconciliation_bundle_run_id, compute_v6_content_witness,
    };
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

    fn variant(
        mut bundle: EphemeralReconciliationBundle,
        suffix: &str,
    ) -> EphemeralReconciliationBundle {
        bundle.change_records.clear();
        bundle.request.evaluated_at =
            V6Identity::new(format!("2026-07-31T02:00:0{suffix}Z")).unwrap();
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

    fn empty_source() -> ContentWitness {
        compute_retained_checkpoint_source_witness(&[])
    }

    fn canonical(root: &Path) -> PathBuf {
        root.join(RETAINED_RECONCILIATION_CHECKPOINT_PATH)
    }

    fn load_batches(root: &Path) -> Vec<RetainedReconciliationCheckpointBatch> {
        let bytes = fs::read(canonical(root)).unwrap();
        let decoded = decode_retained_checkpoint_history(&bytes).unwrap();
        assert!(decoded.trailing_partial_bytes.is_empty());
        assert!(!validate_retained_checkpoint_history(&decoded.committed_batches).has_errors());
        decoded.committed_batches
    }

    fn refresh_checkpoint(checkpoint: &mut RetainedReconciliationCheckpoint) {
        checkpoint.promotion.reconciliations = compute_retained_reconciliation_mappings(
            &checkpoint.history_id,
            checkpoint.revision,
            &checkpoint.evidence,
        )
        .unwrap();
        checkpoint.content_witness =
            compute_retained_checkpoint_content_witness(checkpoint).unwrap();
    }

    fn refresh_batch(batch: &mut RetainedReconciliationCheckpointBatch) {
        batch.batch_id = compute_retained_checkpoint_batch_id(
            &batch.project_id,
            &batch.expected_source_witness,
            &batch.checkpoints,
        )
        .unwrap();
        batch.content_witness = compute_retained_checkpoint_batch_content_witness(batch).unwrap();
    }

    #[test]
    fn retention_preserves_closure_receipt_map_and_exact_retry() {
        let root = tempfile::tempdir().unwrap();
        let bundle = bundle();
        let first =
            retain_reconciliation_checkpoint(root.path(), &bundle, &empty_source()).unwrap();
        assert_eq!(first.status, "retained");
        assert_eq!(first.run_id, bundle.run_id);
        assert_eq!(
            first.reconciliation_mappings.len(),
            bundle.reconciliations.len()
        );
        let bytes = fs::read(canonical(root.path())).unwrap();
        let retry =
            retain_reconciliation_checkpoint(root.path(), &bundle, &empty_source()).unwrap();
        assert_eq!(retry.status, "already_retained");
        assert_eq!(retry.checkpoint_revision_id, first.checkpoint_revision_id);
        assert_eq!(retry.reconciliation_mappings, first.reconciliation_mappings);
        assert_eq!(fs::read(canonical(root.path())).unwrap(), bytes);
        let batches = load_batches(root.path());
        assert_eq!(batches.len(), 1);
        assert_eq!(batches[0].checkpoints[0].evidence, bundle);
    }

    #[test]
    fn stale_invalid_and_malformed_inputs_write_no_checkpoint() {
        let root = tempfile::tempdir().unwrap();
        let original = bundle();
        let stale = ContentWitness::new(format!("sha256:{}", "f".repeat(64))).unwrap();
        let error = retain_reconciliation_checkpoint(root.path(), &original, &stale).unwrap_err();
        assert_eq!(error.kind, ErrorKind::StaleState);
        assert!(!canonical(root.path()).exists());

        let mut changed = original;
        changed.reconciliations[0].message = "changed without witnesses".into();
        let error =
            retain_reconciliation_checkpoint(root.path(), &changed, &empty_source()).unwrap_err();
        assert_eq!(error.kind, ErrorKind::InvalidInput);
        assert!(!canonical(root.path()).exists());

        let mut invalid_timestamp = bundle();
        invalid_timestamp.change_records.clear();
        invalid_timestamp.request.evaluated_at = V6Identity::new("not-rfc3339").unwrap();
        for reconciliation in &mut invalid_timestamp.reconciliations {
            reconciliation.evaluated_at = invalid_timestamp.request.evaluated_at.clone();
            reconciliation.content_witness =
                compute_v6_content_witness(&V6Record::Reconciliation(reconciliation.clone()))
                    .unwrap();
        }
        invalid_timestamp.request.request_content_witness =
            compute_reconciliation_bundle_request_witness(&invalid_timestamp.request).unwrap();
        invalid_timestamp.run_id = compute_reconciliation_bundle_run_id(
            &invalid_timestamp.request.request_content_witness,
            &invalid_timestamp.source_content_witness,
            &invalid_timestamp.reconciliations,
        )
        .unwrap();
        invalid_timestamp.bundle_id =
            compute_reconciliation_bundle_id(&invalid_timestamp.run_id).unwrap();
        invalid_timestamp.canonicalize();
        invalid_timestamp.content_witness =
            compute_reconciliation_bundle_content_witness(&invalid_timestamp).unwrap();
        let error =
            retain_reconciliation_checkpoint(root.path(), &invalid_timestamp, &empty_source())
                .unwrap_err();
        assert_eq!(error.kind, ErrorKind::InvalidInput);
        assert!(
            error
                .details
                .get("issues")
                .is_some_and(|issues| issues.contains("invalid_evaluation_timestamp"))
        );
        assert!(!canonical(root.path()).exists());

        fs::write(canonical(root.path()), b"{\"partial\":true}").unwrap();
        let before = fs::read(canonical(root.path())).unwrap();
        let valid_bundle = bundle();
        let error = retain_reconciliation_checkpoint(
            root.path(),
            &valid_bundle,
            &compute_retained_checkpoint_source_witness(&before),
        )
        .unwrap_err();
        assert_eq!(error.kind, ErrorKind::InvalidInput);
        assert_eq!(fs::read(canonical(root.path())).unwrap(), before);
    }

    #[test]
    fn consumed_run_conflict_and_invalid_canonical_histories_preserve_bytes() {
        let root = tempfile::tempdir().unwrap();
        let original = bundle();
        retain_reconciliation_checkpoint(root.path(), &original, &empty_source()).unwrap();
        let canonical_path = canonical(root.path());
        let retained = fs::read(&canonical_path).unwrap();

        let mut conflicting = original.clone();
        conflicting.producer.created_at = V6Identity::new("2026-07-31T09:00:00Z").unwrap();
        conflicting.content_witness =
            compute_reconciliation_bundle_content_witness(&conflicting).unwrap();
        assert_eq!(conflicting.run_id, original.run_id);
        assert!(!conflicting.validate().has_errors());
        let error = retain_reconciliation_checkpoint(root.path(), &conflicting, &empty_source())
            .unwrap_err();
        assert_eq!(error.kind, ErrorKind::Conflict);
        assert_eq!(fs::read(&canonical_path).unwrap(), retained);

        for corruption in ["gap", "collision"] {
            let case = tempfile::tempdir().unwrap();
            fs::create_dir(case.path().join(".elements")).unwrap();
            let mut batch = load_batches(root.path()).remove(0);
            if corruption == "gap" {
                let checkpoint = &mut batch.checkpoints[0];
                checkpoint.revision = 3;
                checkpoint.revision_id = compute_retained_checkpoint_revision_id(
                    &checkpoint.history_id,
                    checkpoint.revision,
                )
                .unwrap();
                refresh_checkpoint(checkpoint);
            } else {
                let mut duplicate = batch.checkpoints[0].clone();
                duplicate.retained_at = V6Identity::new("2026-07-31T09:01:00Z").unwrap();
                refresh_checkpoint(&mut duplicate);
                batch.checkpoints.push(duplicate);
            }
            refresh_batch(&mut batch);
            let corrupt_bytes = encode_retained_checkpoint_batch_line(&batch).unwrap();
            fs::write(canonical(case.path()), &corrupt_bytes).unwrap();
            let error = retain_reconciliation_checkpoint(
                case.path(),
                &variant(bundle(), "3"),
                &compute_retained_checkpoint_source_witness(&corrupt_bytes),
            )
            .unwrap_err();
            assert_eq!(
                error.kind,
                if corruption == "collision" {
                    ErrorKind::Conflict
                } else {
                    ErrorKind::InvalidInput
                },
                "{corruption}"
            );
            assert_eq!(
                fs::read(canonical(case.path())).unwrap(),
                corrupt_bytes,
                "{corruption}"
            );
        }
    }

    #[test]
    fn prospective_size_overflow_writes_nothing() {
        let root = tempfile::tempdir().unwrap();
        let mut oversized = bundle();
        let base = serde_json::to_vec(&oversized).unwrap().len();
        let target = elements_schema::RECONCILIATION_BUNDLE_MAX_BYTES - 256;
        oversized.producer.producer_id =
            V6Identity::new("p".repeat(target.saturating_sub(base))).unwrap();
        oversized.content_witness =
            compute_reconciliation_bundle_content_witness(&oversized).unwrap();
        let encoded = serde_json::to_vec(&oversized).unwrap();
        assert!(encoded.len() <= elements_schema::RECONCILIATION_BUNDLE_MAX_BYTES);
        assert!(!oversized.validate().has_errors());
        let error =
            retain_reconciliation_checkpoint(root.path(), &oversized, &empty_source()).unwrap_err();
        assert_eq!(error.kind, ErrorKind::InvalidInput);
        assert_eq!(error.details["validation_code"], "batch_too_large");
        assert!(!canonical(root.path()).exists());
    }

    #[test]
    fn retention_does_not_edit_other_repository_authorities() {
        let root = tempfile::tempdir().unwrap();
        let authorities = [
            ".elements/elements.v6.jsonl",
            ".elements/elements.scaffold.jsonl",
            ".elements/elements.observations.jsonl",
            ".elements/elements.architecture-decisions.jsonl",
            ".goals/goals.db",
            ".beads/issues.jsonl",
            ".git/HEAD",
        ];
        for path in authorities {
            let path = root.path().join(path);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(&path, format!("unchanged:{path:?}")).unwrap();
        }
        let before = authorities
            .iter()
            .map(|path| (*path, fs::read(root.path().join(path)).unwrap()))
            .collect::<Vec<_>>();
        retain_reconciliation_checkpoint(root.path(), &bundle(), &empty_source()).unwrap();
        for (path, bytes) in before {
            assert_eq!(fs::read(root.path().join(path)).unwrap(), bytes, "{path}");
        }
    }

    #[test]
    fn every_durability_failure_recovers_one_exact_checkpoint() {
        for point in [
            FailurePoint::BeforePendingWrite,
            FailurePoint::AfterPartialPendingWrite,
            FailurePoint::AfterPendingWrite,
            FailurePoint::AfterPendingSync,
            FailurePoint::AfterInstall,
            FailurePoint::AfterDirectorySync,
        ] {
            let root = tempfile::tempdir().unwrap();
            let bundle = bundle();
            let error = retain_with_injection(root.path(), &bundle, &empty_source(), Some(point))
                .unwrap_err();
            assert_eq!(error.kind, ErrorKind::Internal, "{point:?}");
            let receipt =
                retain_reconciliation_checkpoint(root.path(), &bundle, &empty_source()).unwrap();
            let expected_status = match point {
                FailurePoint::BeforePendingWrite => "retained",
                FailurePoint::AfterPartialPendingWrite
                | FailurePoint::AfterPendingWrite
                | FailurePoint::AfterPendingSync => "recovered",
                FailurePoint::AfterInstall | FailurePoint::AfterDirectorySync => "already_retained",
            };
            assert_eq!(receipt.status, expected_status, "{point:?}");
            let batches = load_batches(root.path());
            assert_eq!(batches.len(), 1, "{point:?}");
            assert_eq!(batches[0].checkpoints.len(), 1, "{point:?}");
            assert_eq!(batches[0].checkpoints[0].run_id, bundle.run_id);
        }
    }

    #[test]
    fn concurrent_exact_writers_deduplicate_under_one_lock() {
        let root = tempfile::tempdir().unwrap();
        let root = Arc::new(root.path().to_path_buf());
        let bundle = Arc::new(bundle());
        let barrier = Arc::new(Barrier::new(8));
        let writers = (0..8)
            .map(|_| {
                let root = Arc::clone(&root);
                let bundle = Arc::clone(&bundle);
                let barrier = Arc::clone(&barrier);
                thread::spawn(move || {
                    barrier.wait();
                    retain_reconciliation_checkpoint(&root, &bundle, &empty_source())
                })
            })
            .collect::<Vec<_>>();
        let receipts = writers
            .into_iter()
            .map(|writer| writer.join().unwrap().unwrap())
            .collect::<Vec<_>>();
        assert_eq!(
            receipts
                .iter()
                .filter(|receipt| receipt.status == "retained")
                .count(),
            1
        );
        assert_eq!(
            receipts
                .iter()
                .map(|receipt| receipt.checkpoint_revision_id.as_str())
                .collect::<BTreeSet<_>>()
                .len(),
            1
        );
        assert_eq!(load_batches(&root).len(), 1);
    }

    #[test]
    fn concurrent_distinct_writers_have_one_cas_winner_then_contiguous_retry() {
        let root = tempfile::tempdir().unwrap();
        let root_path = Arc::new(root.path().to_path_buf());
        let first = Arc::new(variant(bundle(), "1"));
        let second = Arc::new(variant(bundle(), "2"));
        let barrier = Arc::new(Barrier::new(2));
        let writers = [Arc::clone(&first), Arc::clone(&second)]
            .into_iter()
            .map(|bundle| {
                let root = Arc::clone(&root_path);
                let barrier = Arc::clone(&barrier);
                thread::spawn(move || {
                    barrier.wait();
                    retain_reconciliation_checkpoint(&root, &bundle, &empty_source())
                        .map(|receipt| (bundle, receipt))
                })
            })
            .collect::<Vec<_>>();
        let results = writers
            .into_iter()
            .map(|writer| writer.join().unwrap())
            .collect::<Vec<_>>();
        assert_eq!(results.iter().filter(|result| result.is_ok()).count(), 1);
        assert!(
            results
                .iter()
                .filter_map(|result| result.as_ref().err())
                .all(|error| error.kind == ErrorKind::StaleState)
        );
        let loser = if results[0].is_err() {
            Arc::clone(&first)
        } else {
            Arc::clone(&second)
        };
        let source = fs::read(canonical(&root_path)).unwrap();
        retain_reconciliation_checkpoint(
            &root_path,
            &loser,
            &compute_retained_checkpoint_source_witness(&source),
        )
        .unwrap();
        let batches = load_batches(&root_path);
        assert_eq!(batches.len(), 2);
        assert_eq!(batches[0].checkpoints[0].revision, 1);
        assert_eq!(batches[1].checkpoints[0].revision, 2);
    }

    #[cfg(unix)]
    #[test]
    fn storage_symlinks_cannot_redirect_writes_outside_repository() {
        use std::os::unix::fs::symlink;

        let root = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        fs::create_dir(root.path().join(".elements")).unwrap();
        let external = outside.path().join("history.jsonl");
        fs::write(&external, b"external").unwrap();
        symlink(
            &external,
            root.path()
                .join(".elements/elements.reconciliation-checkpoints.jsonl"),
        )
        .unwrap();
        let error =
            retain_reconciliation_checkpoint(root.path(), &bundle(), &empty_source()).unwrap_err();
        assert_eq!(error.kind, ErrorKind::InvalidInput);
        assert_eq!(fs::read(external).unwrap(), b"external");
    }
}
