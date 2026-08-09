//! Local plan/approve/apply gate for Elements-owned architecture records.
//!
//! Planning delegates to the retained planned-assertion workflow and is
//! read-only with respect to architecture state. Exact plans, decisions, and
//! application receipts may be retained in one repository-local append-only
//! ledger. The only architecture authority exposed by this module is the
//! canonical retained assertion store.

use std::{
    ffi::OsString,
    fs::{self, File, OpenOptions},
    io,
    path::{Path, PathBuf},
};

use elements_core::planned_assertions::{
    AssertionProposal, AssertionTransition, RevisionAttribution,
};
use elements_schema::{
    ARCHITECTURE_BATCH_ACCEPTANCE_PLAN_SCHEMA_VERSION, ARCHITECTURE_DECISION_LEDGER_SCHEMA_VERSION,
    ARCHITECTURE_DECISION_REASON_MAX_BYTES, ARCHITECTURE_DECISION_RECORD_MAX_BYTES,
    ARCHITECTURE_MUTATION_PLAN_SCHEMA_VERSION, ArchitectureApplicationOutcome,
    ArchitectureApplicationReceipt, ArchitectureBatchAcceptancePlan,
    ArchitectureBatchAcceptancePlanItem, ArchitectureBatchApplicationReceipt,
    ArchitectureBatchApplicationReceiptItem, ArchitectureDecisionDisposition,
    ArchitectureDecisionLedgerRecord, ArchitectureDecisionRecord, ArchitectureMutationOperation,
    ArchitectureMutationPlan, ArchitectureMutationScope, ContentWitness, V6Identity,
    is_canonical_whole_second_utc_timestamp,
};
use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::{
    ErrorKind, MachineError,
    planned_assertion_workflow::{
        AssertionApplyResponse, AssertionMutationPreview, BatchAcceptanceApplyResponse,
        BatchAcceptancePreview, BatchAcceptanceSelection, DEFAULT_PLANNED_ASSERTION_STORE,
        apply_batch_acceptance_with_options, apply_preview_with_options, preview_batch_acceptance,
        preview_digest, preview_proposal, preview_transition,
    },
};

/// Repository-local append-only architecture review and receipt stream.
pub const DEFAULT_ARCHITECTURE_DECISION_LEDGER: &str =
    ".elements/elements.architecture-decisions.jsonl";

/// Input retained for one accountable local decision.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ArchitectureDecisionInput {
    pub decision: ArchitectureDecisionDisposition,
    pub actor: V6Identity,
    pub reason: String,
    pub decided_at: V6Identity,
}

/// Result of recording or exactly retrying one decision.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ArchitectureDecisionResponse {
    pub status: &'static str,
    pub record: ArchitectureDecisionRecord,
}

/// Accountable local application of one accepted plan.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ArchitectureApplyInput {
    pub actor: V6Identity,
    pub applied_at: V6Identity,
}

/// Result of applying, recovering, or exactly retrying one approved plan.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ArchitectureApplyResponse {
    pub status: &'static str,
    pub receipt: ArchitectureApplicationReceipt,
}

/// Result of applying, recovering, or retrying an atomic acceptance batch.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ArchitectureBatchApplyResponse {
    pub status: &'static str,
    pub receipt: ArchitectureBatchApplicationReceipt,
}

/// Reconstructed, validated append-only audit history.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ArchitectureDecisionAudit {
    pub records: Vec<ArchitectureDecisionLedgerRecord>,
    pub plan_count: usize,
    pub decision_count: usize,
    pub receipt_count: usize,
}

/// Builds a deterministic, bounded, read-only plan for one assertion proposal.
///
/// # Errors
/// Returns the retained assertion workflow's validation errors or rejects a
/// preview outside the architecture gate's fixed schema and size bounds.
pub fn plan_proposal(
    repository_root: &Path,
    attribution: RevisionAttribution,
    proposal: AssertionProposal,
) -> Result<ArchitectureMutationPlan, MachineError> {
    let preview = preview_proposal(&intent_path(repository_root), attribution, proposal)?;
    plan_from_preview(preview)
}

/// Builds a deterministic, bounded, read-only plan for one assertion revision.
///
/// # Errors
/// Returns the retained assertion workflow's validation errors or rejects a
/// preview outside the architecture gate's fixed schema and size bounds.
pub fn plan_transition(
    repository_root: &Path,
    assertion_id: &str,
    attribution: RevisionAttribution,
    transition: AssertionTransition,
) -> Result<ArchitectureMutationPlan, MachineError> {
    let preview = preview_transition(
        &intent_path(repository_root),
        assertion_id,
        attribution,
        transition,
    )?;
    plan_from_preview(preview)
}

/// Builds a deterministic atomic acceptance plan from exact current selections.
///
/// # Errors
/// Rejects empty, duplicate, stale, missing, non-proposed, or oversized selections.
pub fn plan_batch_acceptance(
    repository_root: &Path,
    selections: Vec<BatchAcceptanceSelection>,
) -> Result<ArchitectureBatchAcceptancePlan, MachineError> {
    batch_plan_from_preview(preview_batch_acceptance(
        &intent_path(repository_root),
        selections,
    )?)
}

/// Validates one exact mutation plan without retaining or applying it.
///
/// # Errors
/// Rejects an altered or malformed mutation plan.
pub fn validate_mutation_plan(plan: &ArchitectureMutationPlan) -> Result<(), MachineError> {
    preview_from_plan(plan).map(|_| ())
}

/// Validates one exact batch plan without retaining or applying it.
///
/// # Errors
/// Rejects an altered or malformed batch plan.
pub fn validate_batch_plan(plan: &ArchitectureBatchAcceptancePlan) -> Result<(), MachineError> {
    batch_preview_from_plan(plan).map(|_| ())
}

/// Retains one complete validated plan as append-only review evidence.
///
/// Exact retries do not append a duplicate. A digest already associated with
/// different bytes is rejected rather than silently selecting either plan.
///
/// # Errors
/// Rejects invalid plans, malformed retained history, digest collisions, and
/// filesystem failures.
pub fn retain_plan(
    repository_root: &Path,
    plan: &ArchitectureMutationPlan,
) -> Result<&'static str, MachineError> {
    let preview = preview_from_plan(plan)?;
    apply_preview_with_options(&intent_path(repository_root), &preview, true)?;
    let path = ledger_path(repository_root);
    let _lock = acquire_ledger_lock(&path)?;
    let records = load_ledger(&path)?;
    for candidate in records.iter().filter_map(|record| match record {
        ArchitectureDecisionLedgerRecord::ArchitectureMutationPlan(candidate) => Some(candidate),
        ArchitectureDecisionLedgerRecord::ArchitectureDecision(_)
        | ArchitectureDecisionLedgerRecord::ArchitectureApplicationReceipt(_)
        | ArchitectureDecisionLedgerRecord::ArchitectureBatchAcceptancePlan(_)
        | ArchitectureDecisionLedgerRecord::ArchitectureBatchApplicationReceipt(_) => None,
    }) {
        if candidate.plan_digest != plan.plan_digest {
            continue;
        }
        if candidate.as_ref() == plan {
            return Ok("already_retained");
        }
        return Err(conflict(
            "architecture plan digest is retained with different content",
        ));
    }
    append_record(
        &path,
        &ArchitectureDecisionLedgerRecord::ArchitectureMutationPlan(Box::new(plan.clone())),
    )?;
    Ok("retained")
}

/// Loads one exact retained plan by its complete digest.
///
/// # Errors
/// Rejects malformed retained history and returns a typed not-found error when
/// no exact plan has been retained.
pub fn retained_plan(
    repository_root: &Path,
    plan_digest: &ContentWitness,
) -> Result<ArchitectureMutationPlan, MachineError> {
    load_ledger(&ledger_path(repository_root))?
        .into_iter()
        .find_map(|record| match record {
            ArchitectureDecisionLedgerRecord::ArchitectureMutationPlan(plan)
                if &plan.plan_digest == plan_digest =>
            {
                Some(*plan)
            }
            ArchitectureDecisionLedgerRecord::ArchitectureMutationPlan(_)
            | ArchitectureDecisionLedgerRecord::ArchitectureDecision(_)
            | ArchitectureDecisionLedgerRecord::ArchitectureApplicationReceipt(_)
            | ArchitectureDecisionLedgerRecord::ArchitectureBatchAcceptancePlan(_)
            | ArchitectureDecisionLedgerRecord::ArchitectureBatchApplicationReceipt(_) => None,
        })
        .ok_or_else(|| {
            MachineError::new(
                ErrorKind::NotFound,
                "architecture plan digest is not retained",
                false,
            )
            .with_detail("plan_digest", plan_digest.to_string())
        })
}

/// Retains one complete batch plan; exact retries do not append duplicates.
///
/// # Errors
/// Rejects altered, stale, malformed, colliding, or unreviewably large plans.
pub fn retain_batch_plan(
    repository_root: &Path,
    plan: &ArchitectureBatchAcceptancePlan,
) -> Result<&'static str, MachineError> {
    let preview = batch_preview_from_plan(plan)?;
    apply_batch_acceptance_with_options(&intent_path(repository_root), &preview, true)?;
    let path = ledger_path(repository_root);
    let _lock = acquire_ledger_lock(&path)?;
    let records = load_ledger(&path)?;
    for candidate in records.iter().filter_map(|record| match record {
        ArchitectureDecisionLedgerRecord::ArchitectureBatchAcceptancePlan(candidate) => {
            Some(candidate)
        }
        _ => None,
    }) {
        if candidate.plan_digest == plan.plan_digest {
            return if candidate.as_ref() == plan {
                Ok("already_retained")
            } else {
                Err(conflict(
                    "architecture batch plan digest is retained with different content",
                ))
            };
        }
    }
    append_record(
        &path,
        &ArchitectureDecisionLedgerRecord::ArchitectureBatchAcceptancePlan(Box::new(plan.clone())),
    )?;
    Ok("retained")
}

/// Loads one exact retained batch plan by digest.
///
/// # Errors
/// Rejects malformed audit history or returns not-found for an unknown digest.
pub fn retained_batch_plan(
    repository_root: &Path,
    plan_digest: &ContentWitness,
) -> Result<ArchitectureBatchAcceptancePlan, MachineError> {
    load_ledger(&ledger_path(repository_root))?
        .into_iter()
        .find_map(|record| match record {
            ArchitectureDecisionLedgerRecord::ArchitectureBatchAcceptancePlan(plan)
                if &plan.plan_digest == plan_digest =>
            {
                Some(*plan)
            }
            _ => None,
        })
        .ok_or_else(|| {
            MachineError::new(
                ErrorKind::NotFound,
                "architecture batch plan digest is not retained",
                false,
            )
            .with_detail("plan_digest", plan_digest.to_string())
        })
}

/// Records one attributable decision for the exact complete batch.
///
/// # Errors
/// Rejects stale plans, invalid attribution, and conflicting prior decisions.
pub fn record_batch_decision(
    repository_root: &Path,
    plan: &ArchitectureBatchAcceptancePlan,
    input: ArchitectureDecisionInput,
) -> Result<ArchitectureDecisionResponse, MachineError> {
    validate_decision_input(&input)?;
    let preview = batch_preview_from_plan(plan)?;
    let preflight =
        apply_batch_acceptance_with_options(&intent_path(repository_root), &preview, true)?;
    if preflight.status != "dry_run" {
        return Err(conflict(
            "architecture batch was already applied and cannot receive a new decision",
        ));
    }
    let mut record = ArchitectureDecisionRecord {
        schema_version: ARCHITECTURE_DECISION_LEDGER_SCHEMA_VERSION.into(),
        decision: input.decision,
        actor: input.actor,
        reason: input.reason,
        decided_at: input.decided_at,
        plan_digest: plan.plan_digest.clone(),
        source_content_witness: plan.source_content_witness.clone(),
        record_witness: zero_witness(),
    };
    record.record_witness = decision_witness(&record)?;
    validate_decision_record(&record)?;
    let path = ledger_path(repository_root);
    let _lock = acquire_ledger_lock(&path)?;
    let records = load_ledger(&path)?;
    if let Some(existing) = records.iter().find_map(|candidate| match candidate {
        ArchitectureDecisionLedgerRecord::ArchitectureDecision(candidate)
            if candidate.record_witness == record.record_witness =>
        {
            Some(candidate)
        }
        _ => None,
    }) {
        return if existing == &record {
            Ok(ArchitectureDecisionResponse {
                status: "already_recorded",
                record: existing.clone(),
            })
        } else {
            Err(conflict(
                "architecture decision witness is retained with different content",
            ))
        };
    }
    append_record(
        &path,
        &ArchitectureDecisionLedgerRecord::ArchitectureDecision(record.clone()),
    )?;
    Ok(ArchitectureDecisionResponse {
        status: "recorded",
        record,
    })
}

/// Applies the complete accepted batch atomically and retains one receipt.
///
/// # Errors
/// Rejects absent or non-accept decisions, stale state, actor mismatch, and replay.
pub fn apply_approved_batch(
    repository_root: &Path,
    plan: &ArchitectureBatchAcceptancePlan,
    input: &ArchitectureApplyInput,
) -> Result<ArchitectureBatchApplyResponse, MachineError> {
    validate_actor_time(&input.actor, &input.applied_at)?;
    let preview = batch_preview_from_plan(plan)?;
    let intent_path = intent_path(repository_root);
    let preflight = apply_batch_acceptance_with_options(&intent_path, &preview, true)?;
    let path = ledger_path(repository_root);
    let _lock = acquire_ledger_lock(&path)?;
    let records = load_ledger(&path)?;
    let decision = records
        .iter()
        .rev()
        .find_map(|record| match record {
            ArchitectureDecisionLedgerRecord::ArchitectureDecision(decision)
                if decision.plan_digest == plan.plan_digest
                    && decision.source_content_witness == plan.source_content_witness =>
            {
                Some(decision)
            }
            _ => None,
        })
        .ok_or_else(|| conflict("architecture batch plan has no exact retained decision"))?;
    if decision.decision != ArchitectureDecisionDisposition::Accept {
        return Err(conflict(
            "latest exact architecture batch decision is not an acceptance",
        ));
    }
    if decision.actor != input.actor {
        return Err(conflict(
            "architecture batch must be applied by its accepting actor",
        ));
    }
    for record in &records {
        let ArchitectureDecisionLedgerRecord::ArchitectureBatchApplicationReceipt(receipt) = record
        else {
            continue;
        };
        if receipt.decision_witness != decision.record_witness
            && receipt.plan_digest != plan.plan_digest
        {
            continue;
        }
        if receipt.decision_witness == decision.record_witness
            && receipt.plan_digest == plan.plan_digest
            && receipt.actor == input.actor
            && receipt.applied_at == input.applied_at
        {
            return Ok(ArchitectureBatchApplyResponse {
                status: "already_applied",
                receipt: receipt.clone(),
            });
        }
        return Err(conflict(
            "architecture batch approval or plan was already consumed",
        ));
    }
    let application = if preflight.status == "already_applied" {
        preflight
    } else {
        apply_batch_acceptance_with_options(&intent_path, &preview, false)?
    };
    let outcome = if application.status == "already_applied" {
        ArchitectureApplicationOutcome::RecoveredReceipt
    } else {
        ArchitectureApplicationOutcome::Applied
    };
    let mut receipt = batch_application_receipt(decision, plan, input, &application, outcome)?;
    receipt.record_witness = batch_receipt_witness(&receipt)?;
    validate_batch_receipt(&receipt)?;
    append_record(
        &path,
        &ArchitectureDecisionLedgerRecord::ArchitectureBatchApplicationReceipt(receipt.clone()),
    )?;
    Ok(ArchitectureBatchApplyResponse {
        status: match outcome {
            ArchitectureApplicationOutcome::Applied => "applied",
            ArchitectureApplicationOutcome::RecoveredReceipt => "recovered_receipt",
        },
        receipt,
    })
}

/// Records an attributable accept, reject, or defer decision without applying.
///
/// Exact retries return the retained record. A decision may only be recorded
/// for an untampered plan that still passes the assertion workflow's read-only
/// compare-and-set validation.
///
/// # Errors
/// Rejects malformed, altered, stale, or already-applied plans and malformed
/// actor, time, or reason fields.
pub fn record_decision(
    repository_root: &Path,
    plan: &ArchitectureMutationPlan,
    input: ArchitectureDecisionInput,
) -> Result<ArchitectureDecisionResponse, MachineError> {
    validate_decision_input(&input)?;
    let preview = preview_from_plan(plan)?;
    let preflight = apply_preview_with_options(&intent_path(repository_root), &preview, true)?;
    if preflight.status != "dry_run" {
        return Err(conflict(
            "architecture plan was already applied and cannot receive a new decision",
        ));
    }
    let mut record = ArchitectureDecisionRecord {
        schema_version: ARCHITECTURE_DECISION_LEDGER_SCHEMA_VERSION.into(),
        decision: input.decision,
        actor: input.actor,
        reason: input.reason,
        decided_at: input.decided_at,
        plan_digest: plan.plan_digest.clone(),
        source_content_witness: plan.source_content_witness.clone(),
        record_witness: zero_witness(),
    };
    record.record_witness = decision_witness(&record)?;
    validate_decision_record(&record)?;

    let path = ledger_path(repository_root);
    let _lock = acquire_ledger_lock(&path)?;
    let records = load_ledger(&path)?;
    if let Some(existing) = records.iter().find_map(|candidate| match candidate {
        ArchitectureDecisionLedgerRecord::ArchitectureDecision(candidate)
            if candidate.record_witness == record.record_witness =>
        {
            Some(candidate)
        }
        _ => None,
    }) {
        if existing == &record {
            return Ok(ArchitectureDecisionResponse {
                status: "already_recorded",
                record: existing.clone(),
            });
        }
        return Err(conflict(
            "architecture decision witness is retained with different content",
        ));
    }
    append_record(
        &path,
        &ArchitectureDecisionLedgerRecord::ArchitectureDecision(record.clone()),
    )?;
    Ok(ArchitectureDecisionResponse {
        status: "recorded",
        record,
    })
}

/// Applies one exact accepted plan and appends its immutable receipt.
///
/// The same actor who accepted the plan applies it. An exact retry returns the
/// retained receipt. If the mutation committed but receipt persistence failed,
/// retry reconstructs the missing audit receipt from the exact retained
/// assertion result.
///
/// # Errors
/// Rejects absent/rejected/deferred approval, altered or stale plans, consumed
/// approval, actor/time mismatch, replay, and source compare-and-set failure.
pub fn apply_approved(
    repository_root: &Path,
    plan: &ArchitectureMutationPlan,
    input: &ArchitectureApplyInput,
) -> Result<ArchitectureApplyResponse, MachineError> {
    validate_actor_time(&input.actor, &input.applied_at)?;
    let preview = preview_from_plan(plan)?;
    let intent_path = intent_path(repository_root);
    let preflight = apply_preview_with_options(&intent_path, &preview, true)?;

    let path = ledger_path(repository_root);
    let _lock = acquire_ledger_lock(&path)?;
    let records = load_ledger(&path)?;
    let decision = records
        .iter()
        .rev()
        .find_map(|record| match record {
            ArchitectureDecisionLedgerRecord::ArchitectureDecision(decision)
                if decision.plan_digest == plan.plan_digest
                    && decision.source_content_witness == plan.source_content_witness =>
            {
                Some(decision)
            }
            _ => None,
        })
        .ok_or_else(|| conflict("architecture plan has no exact retained decision"))?;
    if decision.decision != ArchitectureDecisionDisposition::Accept {
        return Err(
            conflict("latest exact architecture decision is not an acceptance").with_detail(
                "decision",
                match decision.decision {
                    ArchitectureDecisionDisposition::Accept => "accept",
                    ArchitectureDecisionDisposition::Reject => "reject",
                    ArchitectureDecisionDisposition::Defer => "defer",
                },
            ),
        );
    }
    if decision.actor != input.actor {
        return Err(
            conflict("architecture plan must be applied by its accepting actor")
                .with_detail("accepted_by", decision.actor.to_string())
                .with_detail("applied_by", input.actor.to_string()),
        );
    }

    for record in &records {
        let ArchitectureDecisionLedgerRecord::ArchitectureApplicationReceipt(receipt) = record
        else {
            continue;
        };
        let consumes_decision = receipt.decision_witness == decision.record_witness;
        let consumes_plan = receipt.plan_digest == plan.plan_digest
            && receipt.source_content_witness_before == plan.source_content_witness;
        if !consumes_decision && !consumes_plan {
            continue;
        }
        if consumes_decision
            && consumes_plan
            && receipt.actor == input.actor
            && receipt.applied_at == input.applied_at
            && receipt.assertion_id == plan.assertion_id
            && receipt.revision_id == plan.record.id
            && receipt.revision_content_witness == plan.record.content_witness
        {
            return Ok(ArchitectureApplyResponse {
                status: "already_applied",
                receipt: receipt.clone(),
            });
        }
        return Err(conflict(
            "architecture approval or exact plan was already consumed by a different application",
        ));
    }

    let application = if preflight.status == "already_applied" {
        preflight
    } else {
        apply_preview_with_options(&intent_path, &preview, false)?
    };
    let outcome = if application.status == "already_applied" {
        ArchitectureApplicationOutcome::RecoveredReceipt
    } else {
        ArchitectureApplicationOutcome::Applied
    };
    let mut receipt = application_receipt(decision, plan, input, &application, outcome)?;
    receipt.record_witness = receipt_witness(&receipt)?;
    validate_receipt(&receipt)?;
    append_record(
        &path,
        &ArchitectureDecisionLedgerRecord::ArchitectureApplicationReceipt(receipt.clone()),
    )?;
    Ok(ArchitectureApplyResponse {
        status: match outcome {
            ArchitectureApplicationOutcome::Applied => "applied",
            ArchitectureApplicationOutcome::RecoveredReceipt => "recovered_receipt",
        },
        receipt,
    })
}

/// Reconstructs and validates the complete local architecture decision audit.
///
/// # Errors
/// Rejects malformed JSONL, foreign schemas, invalid record witnesses, or a
/// receipt whose approval is absent or mismatched.
pub fn audit(repository_root: &Path) -> Result<ArchitectureDecisionAudit, MachineError> {
    let records = load_ledger(&ledger_path(repository_root))?;
    let decision_count = records
        .iter()
        .filter(|record| {
            matches!(
                record,
                ArchitectureDecisionLedgerRecord::ArchitectureDecision(_)
            )
        })
        .count();
    let plan_count = records
        .iter()
        .filter(|record| {
            matches!(
                record,
                ArchitectureDecisionLedgerRecord::ArchitectureMutationPlan(_)
                    | ArchitectureDecisionLedgerRecord::ArchitectureBatchAcceptancePlan(_)
            )
        })
        .count();
    let receipt_count = records
        .len()
        .saturating_sub(plan_count)
        .saturating_sub(decision_count);
    for receipt in records.iter().filter_map(|record| match record {
        ArchitectureDecisionLedgerRecord::ArchitectureApplicationReceipt(receipt) => Some(receipt),
        ArchitectureDecisionLedgerRecord::ArchitectureMutationPlan(_)
        | ArchitectureDecisionLedgerRecord::ArchitectureDecision(_)
        | ArchitectureDecisionLedgerRecord::ArchitectureBatchAcceptancePlan(_)
        | ArchitectureDecisionLedgerRecord::ArchitectureBatchApplicationReceipt(_) => None,
    }) {
        let Some(decision) = records.iter().find_map(|record| match record {
            ArchitectureDecisionLedgerRecord::ArchitectureDecision(decision)
                if decision.record_witness == receipt.decision_witness =>
            {
                Some(decision)
            }
            _ => None,
        }) else {
            return Err(conflict(
                "architecture application receipt has no retained decision",
            ));
        };
        if decision.decision != ArchitectureDecisionDisposition::Accept
            || decision.actor != receipt.actor
            || decision.plan_digest != receipt.plan_digest
            || decision.source_content_witness != receipt.source_content_witness_before
        {
            return Err(conflict(
                "architecture application receipt does not match its exact acceptance",
            ));
        }
    }
    for receipt in records.iter().filter_map(|record| match record {
        ArchitectureDecisionLedgerRecord::ArchitectureBatchApplicationReceipt(receipt) => {
            Some(receipt)
        }
        _ => None,
    }) {
        let Some(decision) = records.iter().find_map(|record| match record {
            ArchitectureDecisionLedgerRecord::ArchitectureDecision(decision)
                if decision.record_witness == receipt.decision_witness =>
            {
                Some(decision)
            }
            _ => None,
        }) else {
            return Err(conflict(
                "architecture batch receipt has no retained decision",
            ));
        };
        let Some(plan) = records.iter().find_map(|record| match record {
            ArchitectureDecisionLedgerRecord::ArchitectureBatchAcceptancePlan(plan)
                if plan.plan_digest == receipt.plan_digest =>
            {
                Some(plan.as_ref())
            }
            _ => None,
        }) else {
            return Err(conflict("architecture batch receipt has no retained plan"));
        };
        if decision.decision != ArchitectureDecisionDisposition::Accept
            || decision.actor != receipt.actor
            || decision.plan_digest != receipt.plan_digest
            || decision.source_content_witness != receipt.source_content_witness_before
            || plan.items.len() != receipt.items.len()
        {
            return Err(conflict(
                "architecture batch receipt does not match its exact acceptance",
            ));
        }
    }
    Ok(ArchitectureDecisionAudit {
        records,
        plan_count,
        decision_count,
        receipt_count,
    })
}

fn plan_from_preview(
    preview: AssertionMutationPreview,
) -> Result<ArchitectureMutationPlan, MachineError> {
    let plan = ArchitectureMutationPlan {
        schema_version: ARCHITECTURE_MUTATION_PLAN_SCHEMA_VERSION.into(),
        scope: ArchitectureMutationScope::PlannedArchitectureAssertions,
        operation: ArchitectureMutationOperation::try_from(preview.operation)
            .map_err(schema_error)?,
        assertion_id: V6Identity::new(preview.assertion_id)
            .map_err(|error| invalid(format!("invalid assertion identity in preview: {error}")))?,
        previous_revision_id: preview
            .previous_revision_id
            .map(V6Identity::new)
            .transpose()
            .map_err(|error| invalid(format!("invalid previous revision identity: {error}")))?,
        previous_content_witness: preview
            .previous_content_witness
            .map(ContentWitness::new)
            .transpose()
            .map_err(|error| invalid(format!("invalid previous content witness: {error}")))?,
        source_content_witness: ContentWitness::new(preview.source_content_witness)
            .map_err(|error| invalid(format!("invalid source content witness: {error}")))?,
        plan_digest: ContentWitness::new(preview.proposal_digest)
            .map_err(|error| invalid(format!("invalid plan digest: {error}")))?,
        record: preview.record,
        append_jsonl: preview.append_jsonl,
    };
    plan.validate().map_err(schema_error)?;
    Ok(plan)
}

fn batch_plan_from_preview(
    preview: BatchAcceptancePreview,
) -> Result<ArchitectureBatchAcceptancePlan, MachineError> {
    let plan = ArchitectureBatchAcceptancePlan {
        schema_version: ARCHITECTURE_BATCH_ACCEPTANCE_PLAN_SCHEMA_VERSION.into(),
        scope: ArchitectureMutationScope::PlannedArchitectureAssertions,
        operation: ArchitectureMutationOperation::Accept,
        source_content_witness: ContentWitness::new(preview.source_content_witness)
            .map_err(|error| invalid(format!("invalid batch source witness: {error}")))?,
        plan_digest: ContentWitness::new(preview.proposal_digest)
            .map_err(|error| invalid(format!("invalid batch plan digest: {error}")))?,
        items: preview
            .items
            .into_iter()
            .map(|item| {
                Ok(ArchitectureBatchAcceptancePlanItem {
                    assertion_id: V6Identity::new(item.assertion_id).map_err(|error| {
                        invalid(format!("invalid batch assertion identity: {error}"))
                    })?,
                    previous_revision_id: V6Identity::new(
                        item.previous_revision_id
                            .ok_or_else(|| invalid("batch item lacks previous revision"))?,
                    )
                    .map_err(|error| invalid(format!("invalid previous revision: {error}")))?,
                    previous_content_witness: ContentWitness::new(
                        item.previous_content_witness
                            .ok_or_else(|| invalid("batch item lacks previous content witness"))?,
                    )
                    .map_err(|error| invalid(format!("invalid previous witness: {error}")))?,
                    record: item.record,
                    append_jsonl: item.append_jsonl,
                    warnings: Vec::new(),
                })
            })
            .collect::<Result<Vec<_>, MachineError>>()?,
    };
    plan.validate().map_err(schema_error)?;
    Ok(plan)
}

fn batch_preview_from_plan(
    plan: &ArchitectureBatchAcceptancePlan,
) -> Result<BatchAcceptancePreview, MachineError> {
    plan.validate().map_err(schema_error)?;
    let items = plan
        .items
        .iter()
        .map(|item| AssertionMutationPreview {
            operation: "accept",
            assertion_id: item.assertion_id.to_string(),
            previous_revision_id: Some(item.previous_revision_id.to_string()),
            previous_content_witness: Some(item.previous_content_witness.to_string()),
            source_content_witness: plan.source_content_witness.to_string(),
            proposal_digest: String::new(),
            record: item.record.clone(),
            append_jsonl: item.append_jsonl.clone(),
        })
        .map(|mut item| {
            // The single-item digest remains part of each complete mutation preview.
            item.proposal_digest = preview_digest(&item)?;
            Ok(item)
        })
        .collect::<Result<Vec<_>, MachineError>>()?;
    Ok(BatchAcceptancePreview {
        source_content_witness: plan.source_content_witness.to_string(),
        proposal_digest: plan.plan_digest.to_string(),
        items,
    })
}

fn preview_from_plan(
    plan: &ArchitectureMutationPlan,
) -> Result<AssertionMutationPreview, MachineError> {
    plan.validate().map_err(schema_error)?;
    Ok(AssertionMutationPreview {
        operation: plan.operation.as_str(),
        assertion_id: plan.assertion_id.to_string(),
        previous_revision_id: plan.previous_revision_id.as_ref().map(ToString::to_string),
        previous_content_witness: plan
            .previous_content_witness
            .as_ref()
            .map(ToString::to_string),
        source_content_witness: plan.source_content_witness.to_string(),
        proposal_digest: plan.plan_digest.to_string(),
        record: plan.record.clone(),
        append_jsonl: plan.append_jsonl.clone(),
    })
}

fn validate_decision_input(input: &ArchitectureDecisionInput) -> Result<(), MachineError> {
    validate_actor_time(&input.actor, &input.decided_at)?;
    if input.reason.trim().is_empty() {
        return Err(invalid("architecture decision reason must not be blank"));
    }
    if input.reason.len() > ARCHITECTURE_DECISION_REASON_MAX_BYTES {
        return Err(invalid(format!(
            "architecture decision reason exceeds {ARCHITECTURE_DECISION_REASON_MAX_BYTES} bytes"
        )));
    }
    Ok(())
}

fn validate_actor_time(actor: &V6Identity, timestamp: &V6Identity) -> Result<(), MachineError> {
    if actor.as_str().len() > 256 {
        return Err(invalid("architecture decision actor exceeds 256 bytes"));
    }
    if !is_canonical_whole_second_utc_timestamp(timestamp.as_str()) {
        return Err(invalid(
            "architecture decision time must be a canonical whole-second UTC timestamp",
        ));
    }
    Ok(())
}

fn validate_decision_record(record: &ArchitectureDecisionRecord) -> Result<(), MachineError> {
    if record.schema_version != ARCHITECTURE_DECISION_LEDGER_SCHEMA_VERSION {
        return Err(invalid(
            "unsupported architecture decision ledger schema version",
        ));
    }
    validate_actor_time(&record.actor, &record.decided_at)?;
    if record.reason.trim().is_empty()
        || record.reason.len() > ARCHITECTURE_DECISION_REASON_MAX_BYTES
    {
        return Err(invalid("invalid architecture decision reason"));
    }
    if decision_witness(record)? != record.record_witness {
        return Err(invalid(
            "architecture decision record witness does not match its content",
        ));
    }
    validate_record_bound(record)
}

fn validate_receipt(record: &ArchitectureApplicationReceipt) -> Result<(), MachineError> {
    if record.schema_version != ARCHITECTURE_DECISION_LEDGER_SCHEMA_VERSION {
        return Err(invalid(
            "unsupported architecture application receipt schema version",
        ));
    }
    validate_actor_time(&record.actor, &record.applied_at)?;
    if receipt_witness(record)? != record.record_witness {
        return Err(invalid(
            "architecture application receipt witness does not match its content",
        ));
    }
    validate_record_bound(record)
}

fn validate_batch_receipt(
    record: &ArchitectureBatchApplicationReceipt,
) -> Result<(), MachineError> {
    if record.schema_version != ARCHITECTURE_DECISION_LEDGER_SCHEMA_VERSION
        || record.items.is_empty()
    {
        return Err(invalid("invalid architecture batch application receipt"));
    }
    validate_actor_time(&record.actor, &record.applied_at)?;
    if batch_receipt_witness(record)? != record.record_witness {
        return Err(invalid(
            "architecture batch receipt witness does not match its content",
        ));
    }
    validate_record_bound(record)
}

fn validate_record_bound(record: &impl Serialize) -> Result<(), MachineError> {
    let bytes = serde_json::to_vec(record).map_err(|error| {
        MachineError::new(
            ErrorKind::Internal,
            format!("serialize architecture decision record: {error}"),
            true,
        )
    })?;
    if bytes.len() > ARCHITECTURE_DECISION_RECORD_MAX_BYTES {
        return Err(invalid(format!(
            "architecture decision record exceeds {ARCHITECTURE_DECISION_RECORD_MAX_BYTES} bytes"
        )));
    }
    Ok(())
}

fn application_receipt(
    decision: &ArchitectureDecisionRecord,
    plan: &ArchitectureMutationPlan,
    input: &ArchitectureApplyInput,
    application: &AssertionApplyResponse,
    outcome: ArchitectureApplicationOutcome,
) -> Result<ArchitectureApplicationReceipt, MachineError> {
    Ok(ArchitectureApplicationReceipt {
        schema_version: ARCHITECTURE_DECISION_LEDGER_SCHEMA_VERSION.into(),
        decision_witness: decision.record_witness.clone(),
        actor: input.actor.clone(),
        applied_at: input.applied_at.clone(),
        plan_digest: plan.plan_digest.clone(),
        source_content_witness_before: plan.source_content_witness.clone(),
        source_content_witness_after: ContentWitness::new(
            application.source_content_witness_after.clone(),
        )
        .map_err(|error| invalid(format!("invalid application source witness: {error}")))?,
        assertion_id: plan.assertion_id.clone(),
        revision_id: plan.record.id.clone(),
        revision_content_witness: plan.record.content_witness.clone(),
        outcome,
        record_witness: zero_witness(),
    })
}

fn batch_application_receipt(
    decision: &ArchitectureDecisionRecord,
    plan: &ArchitectureBatchAcceptancePlan,
    input: &ArchitectureApplyInput,
    application: &BatchAcceptanceApplyResponse,
    outcome: ArchitectureApplicationOutcome,
) -> Result<ArchitectureBatchApplicationReceipt, MachineError> {
    Ok(ArchitectureBatchApplicationReceipt {
        schema_version: ARCHITECTURE_DECISION_LEDGER_SCHEMA_VERSION.into(),
        decision_witness: decision.record_witness.clone(),
        actor: input.actor.clone(),
        applied_at: input.applied_at.clone(),
        plan_digest: plan.plan_digest.clone(),
        source_content_witness_before: plan.source_content_witness.clone(),
        source_content_witness_after: ContentWitness::new(
            application.source_content_witness_after.clone(),
        )
        .map_err(|error| invalid(format!("invalid batch result witness: {error}")))?,
        items: plan
            .items
            .iter()
            .map(|item| ArchitectureBatchApplicationReceiptItem {
                assertion_id: item.assertion_id.clone(),
                previous_revision_id: item.previous_revision_id.clone(),
                previous_content_witness: item.previous_content_witness.clone(),
                revision_id: item.record.id.clone(),
                revision_content_witness: item.record.content_witness.clone(),
            })
            .collect(),
        outcome,
        record_witness: zero_witness(),
    })
}

fn decision_witness(record: &ArchitectureDecisionRecord) -> Result<ContentWitness, MachineError> {
    #[derive(Serialize)]
    struct WitnessInput<'a> {
        schema_version: &'a str,
        decision: ArchitectureDecisionDisposition,
        actor: &'a V6Identity,
        reason: &'a str,
        decided_at: &'a V6Identity,
        plan_digest: &'a ContentWitness,
        source_content_witness: &'a ContentWitness,
    }
    hash_canonical(
        b"elements.architecture-decision/1\0",
        &WitnessInput {
            schema_version: &record.schema_version,
            decision: record.decision,
            actor: &record.actor,
            reason: &record.reason,
            decided_at: &record.decided_at,
            plan_digest: &record.plan_digest,
            source_content_witness: &record.source_content_witness,
        },
    )
}

fn receipt_witness(
    record: &ArchitectureApplicationReceipt,
) -> Result<ContentWitness, MachineError> {
    #[derive(Serialize)]
    struct WitnessInput<'a> {
        schema_version: &'a str,
        decision_witness: &'a ContentWitness,
        actor: &'a V6Identity,
        applied_at: &'a V6Identity,
        plan_digest: &'a ContentWitness,
        source_content_witness_before: &'a ContentWitness,
        source_content_witness_after: &'a ContentWitness,
        assertion_id: &'a V6Identity,
        revision_id: &'a V6Identity,
        revision_content_witness: &'a ContentWitness,
        outcome: ArchitectureApplicationOutcome,
    }
    hash_canonical(
        b"elements.architecture-application-receipt/1\0",
        &WitnessInput {
            schema_version: &record.schema_version,
            decision_witness: &record.decision_witness,
            actor: &record.actor,
            applied_at: &record.applied_at,
            plan_digest: &record.plan_digest,
            source_content_witness_before: &record.source_content_witness_before,
            source_content_witness_after: &record.source_content_witness_after,
            assertion_id: &record.assertion_id,
            revision_id: &record.revision_id,
            revision_content_witness: &record.revision_content_witness,
            outcome: record.outcome,
        },
    )
}

fn batch_receipt_witness(
    record: &ArchitectureBatchApplicationReceipt,
) -> Result<ContentWitness, MachineError> {
    let mut value = serde_json::to_value(record)
        .map_err(|error| invalid(format!("serialize batch receipt witness: {error}")))?;
    value
        .as_object_mut()
        .expect("receipt serializes as object")
        .remove("record_witness");
    hash_canonical(b"elements.architecture-batch-application/1\0", &value)
}

fn hash_canonical(domain: &[u8], value: &impl Serialize) -> Result<ContentWitness, MachineError> {
    let bytes = serde_json::to_vec(value).map_err(|error| {
        MachineError::new(
            ErrorKind::Internal,
            format!("serialize architecture decision witness: {error}"),
            true,
        )
    })?;
    let mut digest = Sha256::new();
    digest.update(domain);
    digest.update(bytes);
    ContentWitness::new(format!("sha256:{:x}", digest.finalize()))
        .map_err(|error| invalid(format!("invalid generated content witness: {error}")))
}

fn zero_witness() -> ContentWitness {
    ContentWitness::new(format!("sha256:{}", "0".repeat(64))).expect("fixed zero witness is valid")
}

fn load_ledger(path: &Path) -> Result<Vec<ArchitectureDecisionLedgerRecord>, MachineError> {
    let bytes = match fs::read(path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(io_error("read architecture decision ledger", path, &error)),
    };
    let text = std::str::from_utf8(&bytes).map_err(|error| {
        invalid(format!(
            "architecture decision ledger is not UTF-8: {error}"
        ))
        .with_detail("path", path.display().to_string())
    })?;
    let mut records = Vec::new();
    for (index, line) in text.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        if line.len() > ARCHITECTURE_DECISION_RECORD_MAX_BYTES {
            return Err(invalid(format!(
                "{}:{}: architecture decision record exceeds byte bound",
                path.display(),
                index + 1
            )));
        }
        let record: ArchitectureDecisionLedgerRecord =
            serde_json::from_str(line).map_err(|error| {
                invalid(format!(
                    "{}:{}: invalid architecture decision record: {error}",
                    path.display(),
                    index + 1
                ))
            })?;
        match &record {
            ArchitectureDecisionLedgerRecord::ArchitectureMutationPlan(record) => {
                preview_from_plan(record)?;
            }
            ArchitectureDecisionLedgerRecord::ArchitectureBatchAcceptancePlan(record) => {
                batch_preview_from_plan(record)?;
            }
            ArchitectureDecisionLedgerRecord::ArchitectureDecision(record) => {
                validate_decision_record(record)?;
            }
            ArchitectureDecisionLedgerRecord::ArchitectureApplicationReceipt(record) => {
                validate_receipt(record)?;
            }
            ArchitectureDecisionLedgerRecord::ArchitectureBatchApplicationReceipt(record) => {
                validate_batch_receipt(record)?;
            }
        }
        records.push(record);
    }
    Ok(records)
}

fn append_record(
    path: &Path,
    record: &ArchitectureDecisionLedgerRecord,
) -> Result<(), MachineError> {
    let mut bytes = match fs::read(path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == io::ErrorKind::NotFound => Vec::new(),
        Err(error) => return Err(io_error("read architecture decision ledger", path, &error)),
    };
    if !bytes.is_empty() && !bytes.ends_with(b"\n") {
        bytes.push(b'\n');
    }
    serde_json::to_writer(&mut bytes, &record).map_err(|error| {
        MachineError::new(
            ErrorKind::Internal,
            format!("serialize architecture decision record: {error}"),
            true,
        )
    })?;
    bytes.push(b'\n');
    crate::merge::write_file(path, &bytes)
}

fn acquire_ledger_lock(path: &Path) -> Result<File, MachineError> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)
        .map_err(|error| io_error("create architecture decision directory", parent, &error))?;
    let mut name = path
        .file_name()
        .map_or_else(|| OsString::from("architecture-decisions"), OsString::from);
    name.push(".lock");
    let lock_path: PathBuf = parent.join(name);
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&lock_path)
        .map_err(|error| io_error("open architecture decision lock", &lock_path, &error))?;
    file.lock()
        .map_err(|error| io_error("lock architecture decision ledger", &lock_path, &error))?;
    Ok(file)
}

fn intent_path(repository_root: &Path) -> PathBuf {
    repository_root.join(DEFAULT_PLANNED_ASSERTION_STORE)
}

fn ledger_path(repository_root: &Path) -> PathBuf {
    repository_root.join(DEFAULT_ARCHITECTURE_DECISION_LEDGER)
}

fn schema_error(error: impl std::fmt::Display) -> MachineError {
    invalid(error.to_string())
}

fn invalid(message: impl Into<String>) -> MachineError {
    MachineError::new(ErrorKind::InvalidInput, message, false)
}

fn conflict(message: impl Into<String>) -> MachineError {
    MachineError::new(ErrorKind::Conflict, message, false)
}

fn io_error(operation: &str, path: &Path, error: &io::Error) -> MachineError {
    MachineError::new(
        if error.kind() == io::ErrorKind::NotFound {
            ErrorKind::NotFound
        } else {
            ErrorKind::Internal
        },
        format!("{operation} {}: {error}", path.display()),
        true,
    )
    .with_detail("path", path.display().to_string())
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use elements_core::planned_assertions::{AssertionProposal, ReviewAttribution};
    use elements_schema::{
        ApplicabilityContext, ProjectId, V6Provenance, V6ProvenanceKind, V6RealizationWorkReference,
    };

    use super::*;

    fn identity(value: impl Into<String>) -> V6Identity {
        V6Identity::new(value).unwrap()
    }

    fn attribution(id: &str, second: u8) -> RevisionAttribution {
        RevisionAttribution {
            revision_id: identity(id),
            recorded_at: identity(format!("2026-07-29T17:00:{second:02}Z")),
            provenance: V6Provenance {
                kind: V6ProvenanceKind::Declared,
                actor: identity("user:local"),
                authority_witness: None,
            },
        }
    }

    fn proposal(assertion_id: &str, name: &str) -> AssertionProposal {
        let applicability: ApplicabilityContext = serde_json::from_value(serde_json::json!({
            "project_id": "project:test",
            "semantic_plane": "semantic"
        }))
        .unwrap();
        let realization_work_refs: Vec<V6RealizationWorkReference> =
            serde_json::from_value(serde_json::json!([{
                "bead_ref": {
                    "reference_version": "4.0",
                    "provider": "beads",
                    "record_kind": "issue",
                    "native_id": "work:architecture-gate"
                },
                "role": "realize",
                "rationale": "Implement reviewed architecture",
                "provenance": {
                    "kind": "declared",
                    "actor": "user:local"
                },
                "recorded_at": "2026-07-29T16:59:00Z"
            }]))
            .unwrap();
        AssertionProposal {
            assertion_id: identity(assertion_id),
            project_id: ProjectId::new("project:test").unwrap(),
            applicability,
            rationale: "One exact reviewed architecture mutation".into(),
            target: serde_json::from_value(serde_json::json!({
                "kind": "node",
                "name": name,
                "element_kind": "semantic/package",
                "direct_realization": "required"
            }))
            .unwrap(),
            realization_work_refs,
        }
    }

    fn decision(disposition: ArchitectureDecisionDisposition) -> ArchitectureDecisionInput {
        ArchitectureDecisionInput {
            decision: disposition,
            actor: identity("user:local"),
            reason: "I reviewed the complete exact plan".into(),
            decided_at: identity("2026-07-29T17:01:00Z"),
        }
    }

    fn application() -> ArchitectureApplyInput {
        ArchitectureApplyInput {
            actor: identity("user:local"),
            applied_at: identity("2026-07-29T17:02:00Z"),
        }
    }

    fn review() -> ReviewAttribution {
        ReviewAttribution {
            actor: identity("user:local"),
            authority_witness: ContentWitness::new(format!("sha256:{}", "a".repeat(64))).unwrap(),
            rationale: identity("Accepted as one complete batch"),
        }
    }

    fn proposed_batch(root: &Path, count: usize) -> Vec<BatchAcceptanceSelection> {
        for index in 0..count {
            let second = u8::try_from(index).unwrap();
            let plan = plan_proposal(
                root,
                attribution(&format!("assertion-revision:batch-{index}:1"), second),
                proposal(
                    &format!("assertion:batch-{index}"),
                    &format!("Batch {index}"),
                ),
            )
            .unwrap();
            apply_preview_with_options(
                &intent_path(root),
                &preview_from_plan(&plan).unwrap(),
                false,
            )
            .unwrap();
        }
        crate::planned_assertion_workflow::current(&intent_path(root))
            .unwrap()
            .records
            .into_iter()
            .enumerate()
            .map(|(index, record)| BatchAcceptanceSelection {
                assertion_id: record.assertion_id,
                revision_id: record.id,
                content_witness: record.content_witness,
                attribution: attribution(
                    &format!("assertion-revision:batch-{index}:2"),
                    20 + u8::try_from(index).unwrap(),
                ),
                review: review(),
            })
            .collect()
    }

    #[test]
    fn seven_assertions_plan_and_apply_as_one_deterministic_atomic_decision() {
        let root = tempfile::tempdir().unwrap();
        let selections = proposed_batch(root.path(), 7);
        let mut reversed = selections.clone();
        reversed.reverse();
        let first = plan_batch_acceptance(root.path(), selections).unwrap();
        let second = plan_batch_acceptance(root.path(), reversed).unwrap();
        assert_eq!(first, second);
        assert_eq!(first.items.len(), 7);
        assert_eq!(retain_batch_plan(root.path(), &first).unwrap(), "retained");
        record_batch_decision(
            root.path(),
            &first,
            decision(ArchitectureDecisionDisposition::Accept),
        )
        .unwrap();
        let applied = apply_approved_batch(root.path(), &first, &application()).unwrap();
        assert_eq!(applied.status, "applied");
        assert_eq!(applied.receipt.items.len(), 7);
        assert!(
            crate::planned_assertion_workflow::current(&intent_path(root.path()))
                .unwrap()
                .records
                .into_iter()
                .all(|record| record.lifecycle == elements_schema::AssertionLifecycle::Accepted)
        );
        let bytes = fs::read(intent_path(root.path())).unwrap();
        let retry = apply_approved_batch(root.path(), &first, &application()).unwrap();
        assert_eq!(retry.status, "already_applied");
        assert_eq!(fs::read(intent_path(root.path())).unwrap(), bytes);
    }

    #[test]
    fn stale_batch_rejects_every_item_without_mutation() {
        let root = tempfile::tempdir().unwrap();
        let selections = proposed_batch(root.path(), 2);
        let plan = plan_batch_acceptance(root.path(), selections).unwrap();
        retain_batch_plan(root.path(), &plan).unwrap();
        record_batch_decision(
            root.path(),
            &plan,
            decision(ArchitectureDecisionDisposition::Accept),
        )
        .unwrap();
        fs::write(
            intent_path(root.path()),
            [fs::read(intent_path(root.path())).unwrap(), b"\n".to_vec()].concat(),
        )
        .unwrap();
        let before = fs::read(intent_path(root.path())).unwrap();
        assert_eq!(
            apply_approved_batch(root.path(), &plan, &application())
                .unwrap_err()
                .kind,
            ErrorKind::StaleState
        );
        assert_eq!(fs::read(intent_path(root.path())).unwrap(), before);
    }

    #[test]
    fn batch_bounds_duplicates_tampering_and_receipt_recovery_are_exact() {
        let empty_root = tempfile::tempdir().unwrap();
        assert_eq!(
            plan_batch_acceptance(empty_root.path(), Vec::new())
                .unwrap_err()
                .kind,
            ErrorKind::InvalidInput
        );

        let root = tempfile::tempdir().unwrap();
        let selections = proposed_batch(root.path(), 2);
        let duplicate = vec![selections[0].clone(), selections[0].clone()];
        assert_eq!(
            plan_batch_acceptance(root.path(), duplicate)
                .unwrap_err()
                .kind,
            ErrorKind::InvalidInput
        );
        let plan = plan_batch_acceptance(root.path(), selections).unwrap();
        let mut altered = plan.clone();
        altered.items[0].append_jsonl.push(' ');
        assert_eq!(
            retain_batch_plan(root.path(), &altered).unwrap_err().kind,
            ErrorKind::InvalidInput
        );

        retain_batch_plan(root.path(), &plan).unwrap();
        record_batch_decision(
            root.path(),
            &plan,
            decision(ArchitectureDecisionDisposition::Accept),
        )
        .unwrap();
        let preview = batch_preview_from_plan(&plan).unwrap();
        apply_batch_acceptance_with_options(&intent_path(root.path()), &preview, false).unwrap();
        let recovered = apply_approved_batch(root.path(), &plan, &application()).unwrap();
        assert_eq!(recovered.status, "recovered_receipt");
        assert_eq!(recovered.receipt.items.len(), 2);
        assert_eq!(audit(root.path()).unwrap().receipt_count, 1);
    }

    #[test]
    fn plan_is_deterministic_bounded_and_read_only() {
        let root = tempfile::tempdir().unwrap();
        let first = plan_proposal(
            root.path(),
            attribution("assertion-revision:plan:1", 0),
            proposal("assertion:plan", "Plan"),
        )
        .unwrap();
        let second = plan_proposal(
            root.path(),
            attribution("assertion-revision:plan:1", 0),
            proposal("assertion:plan", "Plan"),
        )
        .unwrap();

        assert_eq!(first, second);
        assert_eq!(
            first.scope,
            ArchitectureMutationScope::PlannedArchitectureAssertions
        );
        assert!(
            serde_json::to_vec(&first).unwrap().len()
                <= elements_schema::ARCHITECTURE_MUTATION_PLAN_MAX_BYTES
        );
        assert!(!root.path().join(".elements").exists());
    }

    #[test]
    fn retained_plans_are_exact_digest_addressable_and_idempotent() {
        let root = tempfile::tempdir().unwrap();
        let plan = plan_proposal(
            root.path(),
            attribution("assertion-revision:retained:1", 0),
            proposal("assertion:retained", "Retained"),
        )
        .unwrap();

        assert_eq!(retain_plan(root.path(), &plan).unwrap(), "retained");
        let ledger_before = fs::read(ledger_path(root.path())).unwrap();
        assert_eq!(retain_plan(root.path(), &plan).unwrap(), "already_retained");
        assert_eq!(fs::read(ledger_path(root.path())).unwrap(), ledger_before);
        assert_eq!(retained_plan(root.path(), &plan.plan_digest).unwrap(), plan);
        assert!(!intent_path(root.path()).exists());

        let audit = audit(root.path()).unwrap();
        assert_eq!(audit.plan_count, 1);
        assert_eq!(audit.decision_count, 0);
        assert_eq!(audit.receipt_count, 0);
        let missing = ContentWitness::new(format!("sha256:{}", "f".repeat(64))).unwrap();
        assert_eq!(
            retained_plan(root.path(), &missing).unwrap_err().kind,
            ErrorKind::NotFound
        );
    }

    #[test]
    fn accept_applies_once_and_exact_retry_is_byte_identical() {
        let root = tempfile::tempdir().unwrap();
        let plan = plan_proposal(
            root.path(),
            attribution("assertion-revision:accept:1", 0),
            proposal("assertion:accept", "Accept"),
        )
        .unwrap();
        let accepted = record_decision(
            root.path(),
            &plan,
            decision(ArchitectureDecisionDisposition::Accept),
        )
        .unwrap();
        assert_eq!(accepted.status, "recorded");
        assert_eq!(accepted.record.actor.as_str(), "user:local");
        assert_eq!(accepted.record.plan_digest, plan.plan_digest);
        assert_eq!(
            accepted.record.source_content_witness,
            plan.source_content_witness
        );
        let decision_json = serde_json::to_string(
            &ArchitectureDecisionLedgerRecord::ArchitectureDecision(accepted.record.clone()),
        )
        .unwrap();
        let retained_prefix = format!("  {decision_json}  \n").into_bytes();
        fs::write(ledger_path(root.path()), &retained_prefix).unwrap();

        let applied = apply_approved(root.path(), &plan, &application()).unwrap();
        assert_eq!(applied.status, "applied");
        let intent_before = fs::read(intent_path(root.path())).unwrap();
        let ledger_before = fs::read(ledger_path(root.path())).unwrap();
        assert!(ledger_before.starts_with(&retained_prefix));
        let retried = apply_approved(root.path(), &plan, &application()).unwrap();
        assert_eq!(retried.status, "already_applied");
        assert_eq!(retried.receipt, applied.receipt);
        assert_eq!(fs::read(intent_path(root.path())).unwrap(), intent_before);
        assert_eq!(fs::read(ledger_path(root.path())).unwrap(), ledger_before);

        let audit = audit(root.path()).unwrap();
        assert_eq!(audit.decision_count, 1);
        assert_eq!(audit.receipt_count, 1);
    }

    #[test]
    fn reject_and_defer_never_authorize_application() {
        for disposition in [
            ArchitectureDecisionDisposition::Reject,
            ArchitectureDecisionDisposition::Defer,
        ] {
            let root = tempfile::tempdir().unwrap();
            let plan = plan_proposal(
                root.path(),
                attribution("assertion-revision:not-accepted:1", 0),
                proposal("assertion:not-accepted", "Not accepted"),
            )
            .unwrap();
            record_decision(root.path(), &plan, decision(disposition)).unwrap();
            let error = apply_approved(root.path(), &plan, &application()).unwrap_err();
            assert_eq!(error.kind, ErrorKind::Conflict);
            assert!(!intent_path(root.path()).exists());
        }
    }

    #[test]
    fn altered_mismatched_and_replayed_requests_are_rejected() {
        let root = tempfile::tempdir().unwrap();
        let plan = plan_proposal(
            root.path(),
            attribution("assertion-revision:replay:1", 0),
            proposal("assertion:replay", "Replay"),
        )
        .unwrap();
        record_decision(
            root.path(),
            &plan,
            decision(ArchitectureDecisionDisposition::Accept),
        )
        .unwrap();

        let mut altered = plan.clone();
        altered.append_jsonl.push(' ');
        assert_eq!(
            apply_approved(root.path(), &altered, &application())
                .unwrap_err()
                .kind,
            ErrorKind::InvalidInput
        );
        let mismatch = ArchitectureApplyInput {
            actor: identity("user:other"),
            applied_at: identity("2026-07-29T17:02:00Z"),
        };
        assert_eq!(
            apply_approved(root.path(), &plan, &mismatch)
                .unwrap_err()
                .kind,
            ErrorKind::Conflict
        );

        apply_approved(root.path(), &plan, &application()).unwrap();
        let replay = ArchitectureApplyInput {
            actor: identity("user:local"),
            applied_at: identity("2026-07-29T17:03:00Z"),
        };
        assert_eq!(
            apply_approved(root.path(), &plan, &replay)
                .unwrap_err()
                .kind,
            ErrorKind::Conflict
        );
    }

    #[test]
    fn concurrent_source_change_rejects_the_losing_approved_plan() {
        let root = tempfile::tempdir().unwrap();
        let first = plan_proposal(
            root.path(),
            attribution("assertion-revision:concurrent-a:1", 0),
            proposal("assertion:concurrent-a", "Concurrent A"),
        )
        .unwrap();
        let second = plan_proposal(
            root.path(),
            attribution("assertion-revision:concurrent-b:1", 1),
            proposal("assertion:concurrent-b", "Concurrent B"),
        )
        .unwrap();
        record_decision(
            root.path(),
            &first,
            decision(ArchitectureDecisionDisposition::Accept),
        )
        .unwrap();
        let mut second_decision = decision(ArchitectureDecisionDisposition::Accept);
        second_decision.decided_at = identity("2026-07-29T17:01:01Z");
        record_decision(root.path(), &second, second_decision).unwrap();
        apply_approved(root.path(), &first, &application()).unwrap();

        let error = apply_approved(
            root.path(),
            &second,
            &ArchitectureApplyInput {
                actor: identity("user:local"),
                applied_at: identity("2026-07-29T17:02:01Z"),
            },
        )
        .unwrap_err();
        assert_eq!(error.kind, ErrorKind::StaleState);
    }

    #[test]
    fn missing_receipt_is_reconstructed_from_exact_applied_plan() {
        let root = tempfile::tempdir().unwrap();
        let plan = plan_proposal(
            root.path(),
            attribution("assertion-revision:recover:1", 0),
            proposal("assertion:recover", "Recover"),
        )
        .unwrap();
        record_decision(
            root.path(),
            &plan,
            decision(ArchitectureDecisionDisposition::Accept),
        )
        .unwrap();
        let preview = preview_from_plan(&plan).unwrap();
        assert_eq!(
            apply_preview_with_options(&intent_path(root.path()), &preview, false)
                .unwrap()
                .status,
            "applied"
        );

        let recovered = apply_approved(root.path(), &plan, &application()).unwrap();
        assert_eq!(recovered.status, "recovered_receipt");
        assert_eq!(
            recovered.receipt.outcome,
            ArchitectureApplicationOutcome::RecoveredReceipt
        );
        let reconstructed = audit(root.path()).unwrap();
        assert_eq!(reconstructed.receipt_count, 1);
    }

    #[test]
    fn sentinel_files_prove_the_gate_has_no_foreign_write_authority() {
        let root = tempfile::tempdir().unwrap();
        let sentinels = [
            ("src/lib.rs", b"source sentinel".as_slice()),
            (".goals/goals.db", b"goals sentinel".as_slice()),
            (".beads/issues.jsonl", b"beads sentinel".as_slice()),
            ("external/provider.state", b"external sentinel".as_slice()),
        ];
        let mut before = BTreeMap::new();
        for (relative, bytes) in sentinels {
            let path = root.path().join(relative);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(&path, bytes).unwrap();
            before.insert(relative, fs::read(path).unwrap());
        }

        let plan = plan_proposal(
            root.path(),
            attribution("assertion-revision:sentinel:1", 0),
            proposal("assertion:sentinel", "Sentinel"),
        )
        .unwrap();
        record_decision(
            root.path(),
            &plan,
            decision(ArchitectureDecisionDisposition::Accept),
        )
        .unwrap();
        apply_approved(root.path(), &plan, &application()).unwrap();

        for (relative, expected) in before {
            assert_eq!(fs::read(root.path().join(relative)).unwrap(), expected);
        }
        assert!(intent_path(root.path()).is_file());
        assert!(ledger_path(root.path()).is_file());
    }
}
