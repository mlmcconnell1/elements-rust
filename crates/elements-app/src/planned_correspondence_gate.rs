//! Reviewed, append-only retention for Specification 7 planned correspondence.
//!
//! The v7 content store and its review ledger are deliberately separate from
//! the v6 authority. A plan may be previewed without writing either file;
//! only an accepted plan application appends a v7 revision.

use std::{
    fs::{self, OpenOptions},
    io::{self, Write},
    path::{Path, PathBuf},
};

use elements_schema::{
    ArchitectureApplicationOutcome, ContentWitness, PLANNED_CORRESPONDENCE_DECISION_SCHEMA_VERSION,
    PLANNED_CORRESPONDENCE_PLAN_SCHEMA_VERSION, PLANNED_CORRESPONDENCE_RECEIPT_SCHEMA_VERSION,
    PlannedCorrespondenceApplicationReceipt, PlannedCorrespondenceDecision,
    PlannedCorrespondenceDecisionDisposition, PlannedCorrespondenceMutationPlan,
    PlannedCorrespondenceReviewLedgerRecord, PlannedCorrespondenceRevision, V6Identity,
    is_canonical_whole_second_utc_timestamp,
};
use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::{ErrorKind, MachineError};

/// Canonical v7 planned-correspondence revisions.
pub const DEFAULT_PLANNED_CORRESPONDENCE_STORE: &str =
    ".elements/elements.planned-correspondence.jsonl";
/// Separate append-only review plans, decisions, and application receipts.
pub const DEFAULT_PLANNED_CORRESPONDENCE_LEDGER: &str =
    ".elements/elements.planned-correspondence-decisions.jsonl";

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PlannedCorrespondenceReviewInput {
    pub decision: PlannedCorrespondenceDecisionDisposition,
    pub actor: V6Identity,
    pub reason: String,
    pub decided_at: V6Identity,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct PlannedCorrespondenceDecisionResponse {
    pub status: &'static str,
    pub record: PlannedCorrespondenceDecision,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct PlannedCorrespondenceApplyResponse {
    pub status: &'static str,
    pub receipt: PlannedCorrespondenceApplicationReceipt,
}

/// Loads the current applied v7 revisions for ordinary reconciliation.
/// Missing storage is an honest empty set; malformed present storage fails.
///
/// # Errors
///
/// Returns an error when the retained v7 store is unreadable or malformed.
pub fn load_planned_correspondence_revisions(
    repository_root: &Path,
) -> Result<Vec<PlannedCorrespondenceRevision>, MachineError> {
    let revisions = load_planned_correspondence_history(repository_root)?;
    let mut current = std::collections::BTreeMap::new();
    for revision in revisions {
        current
            .entry(revision.planned_correspondence_id.to_string())
            .and_modify(|existing: &mut PlannedCorrespondenceRevision| {
                if revision.revision > existing.revision {
                    *existing = revision.clone();
                }
            })
            .or_insert(revision);
    }
    Ok(current.into_values().collect())
}

/// Loads the complete append-only v7 revision history for compatibility reads.
/// Missing storage is an honest empty set; malformed present storage fails.
///
/// # Errors
///
/// Returns an error when the retained v7 store is unreadable or malformed.
pub fn load_planned_correspondence_history(
    repository_root: &Path,
) -> Result<Vec<PlannedCorrespondenceRevision>, MachineError> {
    read_revisions(&read_optional(&store_path(repository_root))?)
}

/// Builds an exact write-free v7 revision append plan.
///
/// # Errors
///
/// Returns an error for invalid revision metadata, a stale or malformed store,
/// or failure to compute the bounded canonical witnesses.
pub fn plan_planned_correspondence(
    repository_root: &Path,
    record: PlannedCorrespondenceRevision,
) -> Result<PlannedCorrespondenceMutationPlan, MachineError> {
    record.validate().map_err(invalid)?;
    let path = store_path(repository_root);
    let source = read_optional(&path)?;
    let revisions = read_revisions(&source)?;
    validate_next_revision(&revisions, &record)?;
    let append_jsonl = canonical_line(&record)?;
    let source_content_witness = bytes_witness(&source)?;
    let plan_digest = bytes_witness(
        &serde_json::to_vec(&(&source_content_witness, &record, &append_jsonl))
            .map_err(|error| internal(error.to_string()))?,
    )?;
    Ok(PlannedCorrespondenceMutationPlan {
        record_type: "planned_correspondence_mutation_plan".into(),
        schema_version: PLANNED_CORRESPONDENCE_PLAN_SCHEMA_VERSION.into(),
        source_content_witness,
        plan_digest,
        record,
        append_jsonl,
    })
}

/// Retains one exact plan in the v7 review ledger.
///
/// # Errors
///
/// Returns an error for altered or stale plans, digest collisions, malformed
/// review history, or persistence failures.
pub fn retain_planned_correspondence_plan(
    repository_root: &Path,
    plan: &PlannedCorrespondenceMutationPlan,
) -> Result<&'static str, MachineError> {
    validate_plan(repository_root, plan)?;
    let path = ledger_path(repository_root);
    let _lock = acquire_lock(&path)?;
    let records = read_review_ledger(&path)?;
    if let Some(existing) =
        records.iter().find_map(|record| match record {
            PlannedCorrespondenceReviewLedgerRecord::PlannedCorrespondenceMutationPlan(
                candidate,
            ) if candidate.plan_digest == plan.plan_digest => Some(candidate.as_ref()),
            _ => None,
        })
    {
        return if existing == plan {
            Ok("already_retained")
        } else {
            Err(conflict("planned correspondence plan digest collision"))
        };
    }
    append_record(
        &path,
        &PlannedCorrespondenceReviewLedgerRecord::PlannedCorrespondenceMutationPlan(Box::new(
            plan.clone(),
        )),
    )?;
    Ok("retained")
}

/// Loads one exact retained v7 plan.
///
/// # Errors
///
/// Returns an error for malformed review history or an unknown plan digest.
pub fn retained_planned_correspondence_plan(
    repository_root: &Path,
    digest: &ContentWitness,
) -> Result<PlannedCorrespondenceMutationPlan, MachineError> {
    read_review_ledger(&ledger_path(repository_root))?
        .into_iter()
        .find_map(|record| match record {
            PlannedCorrespondenceReviewLedgerRecord::PlannedCorrespondenceMutationPlan(plan)
                if &plan.plan_digest == digest =>
            {
                Some(*plan)
            }
            _ => None,
        })
        .ok_or_else(|| {
            MachineError::new(
                ErrorKind::NotFound,
                "planned correspondence plan is not retained",
                false,
            )
        })
}

/// Records an attributable v7 decision without changing the canonical store.
///
/// # Errors
///
/// Returns an error for altered or stale plans, invalid review attribution,
/// conflicting decisions, malformed history, or persistence failures.
pub fn decide_planned_correspondence(
    repository_root: &Path,
    plan: &PlannedCorrespondenceMutationPlan,
    input: PlannedCorrespondenceReviewInput,
) -> Result<PlannedCorrespondenceDecisionResponse, MachineError> {
    validate_plan(repository_root, plan)?;
    validate_review(&input.actor, &input.reason, &input.decided_at)?;
    let mut record = PlannedCorrespondenceDecision {
        record_type: "planned_correspondence_decision".into(),
        schema_version: PLANNED_CORRESPONDENCE_DECISION_SCHEMA_VERSION.into(),
        plan_digest: plan.plan_digest.clone(),
        source_content_witness: plan.source_content_witness.clone(),
        decision: input.decision,
        actor: input.actor,
        reason: input.reason,
        decided_at: input.decided_at,
        record_witness: zero_witness(),
    };
    record.record_witness = witness_without_field(&record, |value| {
        value.record_witness = zero_witness();
    })?;
    let path = ledger_path(repository_root);
    let _lock = acquire_lock(&path)?;
    let records = read_review_ledger(&path)?;
    if let Some(existing) = records.iter().find_map(|candidate| match candidate {
        PlannedCorrespondenceReviewLedgerRecord::PlannedCorrespondenceDecision(value)
            if value.plan_digest == record.plan_digest =>
        {
            Some(value)
        }
        _ => None,
    }) {
        return if existing == &record {
            Ok(PlannedCorrespondenceDecisionResponse {
                status: "already_recorded",
                record: existing.clone(),
            })
        } else {
            Err(conflict(
                "planned correspondence plan already has a different decision",
            ))
        };
    }
    append_record(
        &path,
        &PlannedCorrespondenceReviewLedgerRecord::PlannedCorrespondenceDecision(record.clone()),
    )?;
    Ok(PlannedCorrespondenceDecisionResponse {
        status: "recorded",
        record,
    })
}

/// Applies one exact accepted plan and appends an immutable receipt.
///
/// # Errors
///
/// Returns an error when approval is absent or mismatched, the plan is stale
/// or altered, attribution is invalid, or the store/ledger cannot be updated.
pub fn apply_planned_correspondence(
    repository_root: &Path,
    plan: &PlannedCorrespondenceMutationPlan,
    actor: V6Identity,
    applied_at: V6Identity,
) -> Result<PlannedCorrespondenceApplyResponse, MachineError> {
    validate_review(&actor, "apply accepted planned correspondence", &applied_at)?;
    let review_path = ledger_path(repository_root);
    let _review_lock = acquire_lock(&review_path)?;
    let records = read_review_ledger(&review_path)?;
    let decision = records
        .iter()
        .rev()
        .find_map(|record| match record {
            PlannedCorrespondenceReviewLedgerRecord::PlannedCorrespondenceDecision(value)
                if value.plan_digest == plan.plan_digest =>
            {
                Some(value)
            }
            _ => None,
        })
        .ok_or_else(|| conflict("planned correspondence plan has no retained decision"))?;
    if decision.decision != PlannedCorrespondenceDecisionDisposition::Accept
        || decision.actor != actor
    {
        return Err(conflict(
            "planned correspondence must be applied by its accepting actor",
        ));
    }
    if let Some(existing) =
        records.iter().find_map(|record| match record {
            PlannedCorrespondenceReviewLedgerRecord::PlannedCorrespondenceApplicationReceipt(
                value,
            ) if value.plan_digest == plan.plan_digest => Some(value),
            _ => None,
        })
    {
        return if existing.actor == actor && existing.applied_at == applied_at {
            Ok(PlannedCorrespondenceApplyResponse {
                status: "already_applied",
                receipt: existing.clone(),
            })
        } else {
            Err(conflict("planned correspondence plan was already applied"))
        };
    }
    validate_plan_shape(plan)?;
    let store = store_path(repository_root);
    let _store_lock = acquire_lock(&store)?;
    let before = read_optional(&store)?;
    let before_witness = bytes_witness(&before)?;
    let outcome = if before_witness == plan.source_content_witness {
        validate_next_revision(&read_revisions(&before)?, &plan.record)?;
        append_bytes(&store, plan.append_jsonl.as_bytes())?;
        ArchitectureApplicationOutcome::Applied
    } else if read_revisions(&before)?
        .iter()
        .any(|record| record == &plan.record)
    {
        ArchitectureApplicationOutcome::RecoveredReceipt
    } else {
        return Err(MachineError::new(
            ErrorKind::StaleState,
            "planned correspondence store changed after planning",
            true,
        ));
    };
    let after = read_optional(&store)?;
    let after_witness = bytes_witness(&after)?;
    let mut receipt = PlannedCorrespondenceApplicationReceipt {
        record_type: "planned_correspondence_application_receipt".into(),
        schema_version: PLANNED_CORRESPONDENCE_RECEIPT_SCHEMA_VERSION.into(),
        decision_witness: decision.record_witness.clone(),
        actor,
        applied_at,
        plan_digest: plan.plan_digest.clone(),
        source_content_witness_before: plan.source_content_witness.clone(),
        source_content_witness_after: after_witness,
        planned_correspondence_id: plan.record.planned_correspondence_id.clone(),
        revision_id: plan.record.revision_id.clone(),
        content_witness: plan.record.content_witness.clone(),
        outcome,
        record_witness: zero_witness(),
    };
    receipt.record_witness = witness_without_field(&receipt, |value| {
        value.record_witness = zero_witness();
    })?;
    append_record(
        &review_path,
        &PlannedCorrespondenceReviewLedgerRecord::PlannedCorrespondenceApplicationReceipt(
            receipt.clone(),
        ),
    )?;
    Ok(PlannedCorrespondenceApplyResponse {
        status: match outcome {
            ArchitectureApplicationOutcome::Applied => "applied",
            ArchitectureApplicationOutcome::RecoveredReceipt => "recovered_receipt",
        },
        receipt,
    })
}

fn validate_plan(
    repository_root: &Path,
    plan: &PlannedCorrespondenceMutationPlan,
) -> Result<(), MachineError> {
    validate_plan_shape(plan)?;
    let source = read_optional(&store_path(repository_root))?;
    if bytes_witness(&source)? != plan.source_content_witness {
        return Err(MachineError::new(
            ErrorKind::StaleState,
            "planned correspondence store changed after planning",
            true,
        ));
    }
    validate_next_revision(&read_revisions(&source)?, &plan.record)
}

fn validate_plan_shape(plan: &PlannedCorrespondenceMutationPlan) -> Result<(), MachineError> {
    if plan.record_type != "planned_correspondence_mutation_plan"
        || plan.schema_version != PLANNED_CORRESPONDENCE_PLAN_SCHEMA_VERSION
        || canonical_line(&plan.record)? != plan.append_jsonl
        || bytes_witness(
            &serde_json::to_vec(&(
                &plan.source_content_witness,
                &plan.record,
                &plan.append_jsonl,
            ))
            .map_err(|error| internal(error.to_string()))?,
        )? != plan.plan_digest
    {
        return Err(invalid("invalid or altered planned correspondence plan"));
    }
    plan.record.validate().map_err(invalid)
}

fn validate_next_revision(
    revisions: &[PlannedCorrespondenceRevision],
    candidate: &PlannedCorrespondenceRevision,
) -> Result<(), MachineError> {
    let latest = revisions
        .iter()
        .filter(|value| value.planned_correspondence_id == candidate.planned_correspondence_id)
        .max_by_key(|value| value.revision);
    match latest {
        None if candidate.revision == 1 => Ok(()),
        None => Err(invalid("planned correspondence revision must start at one")),
        Some(previous)
            if candidate.revision == previous.revision + 1
                && candidate.previous_revision_id.as_ref() == Some(&previous.revision_id)
                && candidate.previous_content_witness.as_ref()
                    == Some(&previous.content_witness) =>
        {
            Ok(())
        }
        Some(_) => Err(conflict(
            "planned correspondence revision is not the exact next revision",
        )),
    }
}

fn read_revisions(bytes: &[u8]) -> Result<Vec<PlannedCorrespondenceRevision>, MachineError> {
    std::str::from_utf8(bytes)
        .map_err(|error| invalid(error.to_string()))?
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| {
            let record: PlannedCorrespondenceRevision =
                serde_json::from_str(line).map_err(|error| invalid(error.to_string()))?;
            record.validate().map_err(invalid)?;
            Ok(record)
        })
        .collect()
}

fn read_review_ledger(
    path: &Path,
) -> Result<Vec<PlannedCorrespondenceReviewLedgerRecord>, MachineError> {
    let bytes = read_optional(path)?;
    std::str::from_utf8(&bytes)
        .map_err(|error| invalid(error.to_string()))?
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| serde_json::from_str(line).map_err(|error| invalid(error.to_string())))
        .collect()
}

fn append_record<T: Serialize>(path: &Path, value: &T) -> Result<(), MachineError> {
    let mut bytes = serde_json::to_vec(value).map_err(|error| internal(error.to_string()))?;
    bytes.push(b'\n');
    append_bytes(path, &bytes)
}

fn append_bytes(path: &Path, bytes: &[u8]) -> Result<(), MachineError> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|error| io_error("create v7 storage directory", parent, &error))?;
    }
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .map_err(|error| io_error("append v7 planned correspondence", path, &error))?;
    file.write_all(bytes)
        .map_err(|error| io_error("append v7 planned correspondence", path, &error))?;
    file.sync_data()
        .map_err(|error| io_error("sync v7 planned correspondence", path, &error))
}

fn canonical_line<T: Serialize>(value: &T) -> Result<String, MachineError> {
    let mut line = serde_json::to_string(value).map_err(|error| internal(error.to_string()))?;
    line.push('\n');
    Ok(line)
}

fn read_optional(path: &Path) -> Result<Vec<u8>, MachineError> {
    match fs::read(path) {
        Ok(bytes) => Ok(bytes),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(error) => Err(io_error("read v7 planned correspondence", path, &error)),
    }
}

fn bytes_witness(bytes: &[u8]) -> Result<ContentWitness, MachineError> {
    ContentWitness::new(format!("sha256:{:x}", Sha256::digest(bytes)))
        .map_err(|error| internal(error.to_string()))
}

fn witness_without_field<T: Serialize + Clone>(
    value: &T,
    clear: impl FnOnce(&mut T),
) -> Result<ContentWitness, MachineError> {
    let mut copy = value.clone();
    clear(&mut copy);
    bytes_witness(&serde_json::to_vec(&copy).map_err(|error| internal(error.to_string()))?)
}

fn zero_witness() -> ContentWitness {
    ContentWitness::new(format!("sha256:{}", "0".repeat(64))).expect("zero witness is valid")
}

fn validate_review(
    actor: &V6Identity,
    reason: &str,
    timestamp: &V6Identity,
) -> Result<(), MachineError> {
    if actor.as_str().is_empty()
        || reason.trim().is_empty()
        || !is_canonical_whole_second_utc_timestamp(timestamp.as_str())
    {
        return Err(invalid(
            "planned correspondence review requires an actor, nonblank reason, and canonical whole-second UTC timestamp",
        ));
    }
    Ok(())
}

fn acquire_lock(path: &Path) -> Result<fs::File, MachineError> {
    let lock_path = PathBuf::from(format!("{}.lock", path.display()));
    if let Some(parent) = lock_path.parent() {
        fs::create_dir_all(parent).map_err(|error| {
            io_error("create v7 planned correspondence directory", parent, &error)
        })?;
    }
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&lock_path)
        .map_err(|error| io_error("open v7 planned correspondence lock", &lock_path, &error))?;
    file.lock()
        .map_err(|error| io_error("lock v7 planned correspondence", &lock_path, &error))?;
    Ok(file)
}

fn store_path(root: &Path) -> PathBuf {
    root.join(DEFAULT_PLANNED_CORRESPONDENCE_STORE)
}

fn ledger_path(root: &Path) -> PathBuf {
    root.join(DEFAULT_PLANNED_CORRESPONDENCE_LEDGER)
}

fn io_error(operation: &str, path: &Path, error: &io::Error) -> MachineError {
    MachineError::new(
        ErrorKind::Internal,
        format!("{operation} {}: {error}", path.display()),
        true,
    )
}

fn invalid(message: impl Into<String>) -> MachineError {
    MachineError::new(ErrorKind::InvalidInput, message, false)
}

fn conflict(message: impl Into<String>) -> MachineError {
    MachineError::new(ErrorKind::Conflict, message, false)
}

fn internal(message: impl Into<String>) -> MachineError {
    MachineError::new(ErrorKind::Internal, message, true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    use elements_schema::{
        ApplicabilityContext, PLANNED_CORRESPONDENCE_SCHEMA_VERSION, PlannedCorrespondence,
        PlannedSourceMatch, compute_planned_correspondence_witness,
    };
    use tempfile::tempdir;

    fn revision() -> PlannedCorrespondenceRevision {
        let record = PlannedCorrespondence {
            schema_version: PLANNED_CORRESPONDENCE_SCHEMA_VERSION.into(),
            record_type: "planned_correspondence".into(),
            planned_correspondence_id: V6Identity::new("planned-correspondence:demo").unwrap(),
            planned_assertion_id: V6Identity::new("plan:demo").unwrap(),
            lifecycle: None,
            planned_assertion_revision_id: None,
            planned_assertion_witness: None,
            applicability: serde_json::from_value::<ApplicabilityContext>(serde_json::json!({
                "project_id": "project:demo"
            }))
            .unwrap(),
            match_expectation: PlannedSourceMatch {
                element_kind: V6Identity::new("file").unwrap(),
                repo_relative_path: V6Identity::new("src/demo.py").unwrap(),
                language: Some(V6Identity::new("python").unwrap()),
            },
            selection: None,
            transition: None,
            advisory: Some("review the planned location".into()),
        };
        PlannedCorrespondenceRevision {
            record_type: "planned_correspondence_revision".into(),
            schema_version: PLANNED_CORRESPONDENCE_SCHEMA_VERSION.into(),
            planned_correspondence_id: record.planned_correspondence_id.clone(),
            revision_id: V6Identity::new("planned-correspondence-revision:demo:1").unwrap(),
            revision: 1,
            content_witness: compute_planned_correspondence_witness(&record).unwrap(),
            previous_revision_id: None,
            previous_content_witness: None,
            record,
        }
    }

    #[test]
    fn review_and_apply_use_separate_v7_store_and_are_idempotent() {
        let root = tempdir().unwrap();
        let revision = revision();
        let plan = plan_planned_correspondence(root.path(), revision).unwrap();
        assert_eq!(
            retain_planned_correspondence_plan(root.path(), &plan).unwrap(),
            "retained"
        );
        let actor = V6Identity::new("user:reviewer").unwrap();
        let timestamp = V6Identity::new("2026-08-10T17:00:00Z").unwrap();
        let decision = decide_planned_correspondence(
            root.path(),
            &plan,
            PlannedCorrespondenceReviewInput {
                decision: PlannedCorrespondenceDecisionDisposition::Accept,
                actor: actor.clone(),
                reason: "reviewed exact planned location".into(),
                decided_at: timestamp.clone(),
            },
        )
        .unwrap();
        assert_eq!(decision.status, "recorded");
        let applied =
            apply_planned_correspondence(root.path(), &plan, actor.clone(), timestamp.clone())
                .unwrap();
        assert_eq!(applied.status, "applied");
        assert_eq!(
            apply_planned_correspondence(root.path(), &plan, actor, timestamp)
                .unwrap()
                .status,
            "already_applied"
        );
        let store =
            fs::read_to_string(root.path().join(DEFAULT_PLANNED_CORRESPONDENCE_STORE)).unwrap();
        assert!(store.contains("planned_correspondence_revision"));
        assert!(!root.path().join(".elements/elements.v6.jsonl").exists());
        let ledger = read_review_ledger(&ledger_path(root.path())).unwrap();
        assert_eq!(ledger.len(), 3);
    }

    #[test]
    fn stale_revision_is_rejected_without_overwriting_the_store() {
        let root = tempdir().unwrap();
        let first = revision();
        let first_plan = plan_planned_correspondence(root.path(), first.clone()).unwrap();
        let actor = V6Identity::new("user:reviewer").unwrap();
        let timestamp = V6Identity::new("2026-08-10T17:00:00Z").unwrap();
        retain_planned_correspondence_plan(root.path(), &first_plan).unwrap();
        decide_planned_correspondence(
            root.path(),
            &first_plan,
            PlannedCorrespondenceReviewInput {
                decision: PlannedCorrespondenceDecisionDisposition::Accept,
                actor: actor.clone(),
                reason: "accept".into(),
                decided_at: timestamp.clone(),
            },
        )
        .unwrap();
        apply_planned_correspondence(root.path(), &first_plan, actor, timestamp).unwrap();
        let mut stale = first;
        stale.revision_id = V6Identity::new("planned-correspondence-revision:demo:2").unwrap();
        stale.revision = 2;
        stale.content_witness = compute_planned_correspondence_witness(&stale.record).unwrap();
        assert!(plan_planned_correspondence(root.path(), stale).is_err());
    }
}
