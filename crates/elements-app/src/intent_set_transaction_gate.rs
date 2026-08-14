//! Human-reviewed compare-and-set gate for rooted intent-set transactions.
//!
//! Operation-specific planners (such as add-root and replace) build a complete
//! [`IntentSetTransactionPlan`]. This module owns the shared review ledger and
//! the only durable application path: one exact plan, one attributable
//! decision, one authority transition, and one immutable receipt.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File, OpenOptions},
    io,
    path::{Path, PathBuf},
};

#[cfg(test)]
use std::sync::atomic::{AtomicBool, Ordering};

use elements_core::{
    correspondence::RetainedCorrespondences, planned_assertions::RetainedAssertions,
};
use elements_schema::{
    AssertionBasisRecord, ContentWitness, INTENT_SET_TRANSACTION_LEDGER_SCHEMA_VERSION,
    INTENT_SET_TRANSACTION_MAX_AFFECTED_REVISIONS, INTENT_SET_TRANSACTION_MAX_ASSERTION_EFFECTS,
    INTENT_SET_TRANSACTION_MAX_CORRESPONDENCE_EFFECTS,
    INTENT_SET_TRANSACTION_MAX_DECISION_REASON_BYTES,
    INTENT_SET_TRANSACTION_MAX_ENCODED_APPEND_BYTES, INTENT_SET_TRANSACTION_MAX_ENCODED_PLAN_BYTES,
    INTENT_SET_TRANSACTION_MAX_LEDGER_RECORD_BYTES, IntentSetApplicationOutcome,
    IntentSetDecisionDisposition, IntentSetEffectOperation, IntentSetTransactionDecision,
    IntentSetTransactionLedgerRecord, IntentSetTransactionOperation, IntentSetTransactionPlan,
    IntentSetTransactionReceipt, V6Record, decode_assertion_basis_record, decode_v6_record,
    validate_v6_records,
};
use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::assertion_basis_store::DEFAULT_ASSERTION_BASIS_STORE;
use crate::{ErrorKind, MachineError};

pub const DEFAULT_V6_AUTHORITY: &str = ".elements/elements.v6.jsonl";
pub const DEFAULT_V6_OBSERVATIONS: &str = ".elements/elements.observations.jsonl";
pub const DEFAULT_INTENT_SET_TRANSACTION_LEDGER: &str =
    ".elements/elements.intent-set-transactions.jsonl";
pub const INTENT_SET_TRANSACTION_SCHEMA_VERSION: &str =
    elements_schema::INTENT_SET_TRANSACTION_PLAN_SCHEMA_VERSION;
pub(crate) const LEGACY_TRANSACTION_PLAN_SCHEMA_VERSION: &str =
    "elements.intent_set_transaction_plan/1.0";
pub(crate) const LEGACY_TRANSACTION_LEDGER_SCHEMA_VERSION: &str =
    "elements.intent_set_transaction_ledger/1.0";

#[cfg(test)]
static SIMULATE_RECEIPT_WRITE_FAILURE: AtomicBool = AtomicBool::new(false);

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct IntentSetTransactionContract {
    pub schema_version: &'static str,
    pub ledger_schema_version: &'static str,
    pub description: &'static str,
    pub authority: IntentSetTransactionAuthority,
    pub bounds: IntentSetTransactionBounds,
    pub authorization: IntentSetTransactionAuthorization,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub struct IntentSetTransactionAuthority {
    pub canonical_authority: &'static str,
    pub review_ledger: &'static str,
    pub planning_is_read_only: bool,
    pub apply_is_single_compare_and_set: bool,
    pub history_is_append_only: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub struct IntentSetTransactionBounds {
    pub maximum_assertion_effects: usize,
    pub maximum_correspondence_effects: usize,
    pub maximum_affected_revisions: usize,
    pub maximum_encoded_plan_bytes: usize,
    pub maximum_encoded_append_bytes: usize,
    pub maximum_encoded_ledger_record_bytes: usize,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[allow(clippy::struct_excessive_bools)]
pub struct IntentSetTransactionAuthorization {
    pub apply_requires_retained_exact_plan: bool,
    pub apply_requires_retained_accept_decision: bool,
    pub rejected_or_deferred_plan_writes_authority: bool,
    pub exact_retry_is_idempotent: bool,
    pub missing_receipt_is_recoverable: bool,
}

#[must_use]
pub const fn contract() -> IntentSetTransactionContract {
    IntentSetTransactionContract {
        schema_version: INTENT_SET_TRANSACTION_SCHEMA_VERSION,
        ledger_schema_version: INTENT_SET_TRANSACTION_LEDGER_SCHEMA_VERSION,
        description: "Human-reviewed atomic add-root or replace transaction over one exact v6 intent authority.",
        authority: IntentSetTransactionAuthority {
            canonical_authority: DEFAULT_V6_AUTHORITY,
            review_ledger: DEFAULT_INTENT_SET_TRANSACTION_LEDGER,
            planning_is_read_only: true,
            apply_is_single_compare_and_set: true,
            history_is_append_only: true,
        },
        bounds: IntentSetTransactionBounds {
            maximum_assertion_effects: INTENT_SET_TRANSACTION_MAX_ASSERTION_EFFECTS,
            maximum_correspondence_effects: INTENT_SET_TRANSACTION_MAX_CORRESPONDENCE_EFFECTS,
            maximum_affected_revisions: INTENT_SET_TRANSACTION_MAX_AFFECTED_REVISIONS,
            maximum_encoded_plan_bytes: INTENT_SET_TRANSACTION_MAX_ENCODED_PLAN_BYTES,
            maximum_encoded_append_bytes: INTENT_SET_TRANSACTION_MAX_ENCODED_APPEND_BYTES,
            maximum_encoded_ledger_record_bytes: INTENT_SET_TRANSACTION_MAX_LEDGER_RECORD_BYTES,
        },
        authorization: IntentSetTransactionAuthorization {
            apply_requires_retained_exact_plan: true,
            apply_requires_retained_accept_decision: true,
            rejected_or_deferred_plan_writes_authority: false,
            exact_retry_is_idempotent: true,
            missing_receipt_is_recoverable: true,
        },
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct IntentSetDecisionInput {
    pub decision: IntentSetDecisionDisposition,
    pub actor: elements_schema::V6Identity,
    pub reason: String,
    pub decided_at: elements_schema::V6Identity,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct IntentSetDecisionResponse {
    pub status: &'static str,
    pub decision: IntentSetTransactionDecision,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct IntentSetApplyInput {
    pub actor: elements_schema::V6Identity,
    pub applied_at: elements_schema::V6Identity,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct IntentSetApplyResponse {
    pub status: &'static str,
    pub receipt: IntentSetTransactionReceipt,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct IntentSetTransactionAudit {
    pub records: Vec<IntentSetTransactionLedgerRecord>,
    pub plan_count: usize,
    pub decision_count: usize,
    pub receipt_count: usize,
}

/// Typed input to the shared intent-set transaction finalization boundary.
///
/// Planners provide domain records, not effect manifests or encoded append
/// bytes. Finalization derives both storage effects and exact predecessor
/// witnesses from the retained source authority.
#[derive(Clone, Debug)]
pub struct IntentSetTransactionDraft {
    pub operation: IntentSetTransactionOperation,
    pub source: Vec<u8>,
    pub append_records: Vec<V6Record>,
    pub basis_source: Option<Vec<u8>>,
    pub basis_records: Vec<AssertionBasisRecord>,
}

/// Compile typed domain records into one validated transaction plan.
///
/// The finalizer owns canonical encoding, storage-effect terminology,
/// predecessor selection, affected revision IDs, prospective retained-history
/// validation, effect/record agreement, digests, and encoded bounds.
///
/// # Errors
/// Returns an error when the retained source, typed mutations, basis records,
/// prospective histories, generated manifest, or encoded plan is invalid.
pub fn finalize_transaction(
    repository_root: &Path,
    draft: &IntentSetTransactionDraft,
) -> Result<IntentSetTransactionPlan, MachineError> {
    let authority = repository_root.join(DEFAULT_V6_AUTHORITY);
    if read_optional(&authority)? != draft.source {
        return Err(stale(
            "intent-set transaction source changed during finalization",
        ));
    }
    let existing = decode_records(&draft.source, &authority)?;
    validate_prospective(repository_root, &draft.source, b"")?;

    let has_basis = matches!(
        draft.operation,
        IntentSetTransactionOperation::Bootstrap | IntentSetTransactionOperation::AsBuiltAddition
    );
    if has_basis != draft.basis_source.is_some() || has_basis == draft.basis_records.is_empty() {
        return Err(invalid(
            "as-built transactions require source and appended basis records",
        ));
    }
    if let Some(basis_source) = &draft.basis_source {
        let basis_path = repository_root.join(DEFAULT_ASSERTION_BASIS_STORE);
        if read_optional(&basis_path)? != *basis_source {
            return Err(stale("intent-set basis source changed during finalization"));
        }
        decode_basis_records(basis_source)?;
    }

    let append_jsonl = canonical_v6_append(&draft.append_records)?;
    let basis_append_jsonl = canonical_basis_append(&draft.basis_records)?;
    let (assertion_effects, correspondence_effects) =
        derive_effects(&existing, &draft.append_records, &draft.basis_records)?;
    let affected_revision_ids = assertion_effects
        .iter()
        .map(|effect| effect.revision_id.clone())
        .chain(
            correspondence_effects
                .iter()
                .map(|effect| effect.revision_id.clone()),
        )
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    validate_prospective(repository_root, &draft.source, append_jsonl.as_bytes()).map_err(
        |error| {
            invalid(format!(
                "prospective planned assertion history or correspondence history: {}",
                error.message
            ))
        },
    )?;
    finalize_plan(IntentSetTransactionPlan {
        schema_version: INTENT_SET_TRANSACTION_SCHEMA_VERSION.into(),
        operation: draft.operation,
        source_content_witness: bytes_witness(&draft.source),
        basis_source_content_witness: draft.basis_source.as_deref().map(bytes_witness),
        plan_digest: zero_witness(),
        assertion_effects,
        correspondence_effects,
        affected_revision_ids,
        append_jsonl,
        basis_append_jsonl,
    })
}

/// Finalize a planner-created plan by computing its digest and validating all
/// effect/append correspondence. This does not read or write repository state.
///
/// # Errors
/// Returns an error when the effect manifest, append bytes, or encoded plan is
/// malformed or exceeds a published bound.
pub fn finalize_plan(
    mut plan: IntentSetTransactionPlan,
) -> Result<IntentSetTransactionPlan, MachineError> {
    plan.plan_digest = zero_witness();
    plan.plan_digest = plan_digest(&plan)?;
    validate_plan(&plan)?;
    Ok(plan)
}

/// Validate an exact plan without retaining it or authorizing its application.
///
/// # Errors
/// Returns an error for an altered digest, incomplete effect manifest,
/// malformed append bytes, or an oversized plan.
pub fn validate_plan(plan: &IntentSetTransactionPlan) -> Result<(), MachineError> {
    if plan.schema_version != INTENT_SET_TRANSACTION_SCHEMA_VERSION {
        return Err(invalid("unsupported intent-set transaction plan schema"));
    }
    if !matches!(
        plan.operation,
        IntentSetTransactionOperation::AddRoot
            | IntentSetTransactionOperation::Replace
            | IntentSetTransactionOperation::Bootstrap
            | IntentSetTransactionOperation::AsBuiltAddition
    ) {
        return Err(invalid("unsupported intent-set transaction operation"));
    }
    let has_as_built_basis = matches!(
        plan.operation,
        IntentSetTransactionOperation::Bootstrap | IntentSetTransactionOperation::AsBuiltAddition
    );
    if has_as_built_basis != plan.basis_source_content_witness.is_some()
        || has_as_built_basis == plan.basis_append_jsonl.is_empty()
    {
        return Err(invalid("bootstrap basis authority fields are incomplete"));
    }
    if has_as_built_basis {
        if !plan.basis_append_jsonl.ends_with('\n') {
            return Err(invalid("bootstrap basis append bytes are invalid"));
        }
        let bases = decode_basis_records(plan.basis_append_jsonl.as_bytes())?;
        let accepted_append_revisions = plan
            .append_jsonl
            .lines()
            .map(|line| {
                decode_v6_record(line).map_err(|error| invalid(format!("decode append: {error}")))
            })
            .collect::<Result<Vec<_>, _>>()?
            .into_iter()
            .filter_map(|record| match record {
                V6Record::PlannedAssertion(assertion)
                    if assertion.lifecycle == elements_schema::AssertionLifecycle::Accepted =>
                {
                    Some(assertion.id)
                }
                _ => None,
            })
            .collect::<BTreeSet<_>>();
        let basis_effects = plan
            .assertion_effects
            .iter()
            .filter(|effect| {
                effect.operation == IntentSetEffectOperation::AttachBasis
                    || accepted_append_revisions.contains(&effect.revision_id)
            })
            .collect::<Vec<_>>();
        if bases.len() != basis_effects.len()
            || bases.iter().any(|basis| {
                !basis_effects.iter().any(|effect| {
                    effect.assertion_id == basis.assertion_id
                        && effect.revision_id == basis.assertion_revision_id
                })
            })
        {
            return Err(invalid(
                "bootstrap basis records do not exactly match assertion effects",
            ));
        }
    }
    if plan.assertion_effects.is_empty()
        || plan.assertion_effects.len() > INTENT_SET_TRANSACTION_MAX_ASSERTION_EFFECTS
        || plan.correspondence_effects.len() > INTENT_SET_TRANSACTION_MAX_CORRESPONDENCE_EFFECTS
    {
        return Err(invalid("intent-set transaction effect bounds exceeded"));
    }
    if plan.append_jsonl.is_empty()
        || !plan.append_jsonl.ends_with('\n')
        || plan.append_jsonl.len() > INTENT_SET_TRANSACTION_MAX_ENCODED_APPEND_BYTES
    {
        return Err(invalid(
            "intent-set transaction append bytes are invalid or oversized",
        ));
    }
    if plan.affected_revision_ids.len() > INTENT_SET_TRANSACTION_MAX_AFFECTED_REVISIONS {
        return Err(invalid(
            "intent-set transaction affected revision bound exceeded",
        ));
    }
    if plan.plan_digest != plan_digest(plan)? {
        return Err(invalid(
            "intent-set transaction plan digest does not match content",
        ));
    }
    validate_effects_and_append(plan)?;
    let encoded = serde_json::to_vec(plan).map_err(|error| internal(error.to_string()))?;
    if encoded.len() > INTENT_SET_TRANSACTION_MAX_ENCODED_PLAN_BYTES {
        return Err(invalid(
            "intent-set transaction plan exceeds encoded-byte bound",
        ));
    }
    Ok(())
}

/// Retain one complete plan in the separate append-only review ledger.
///
/// # Errors
/// Returns an error for a malformed, stale, colliding, or invalid prospective
/// plan, or for a ledger/authority I/O failure.
pub fn retain_plan(
    repository_root: &Path,
    plan: &IntentSetTransactionPlan,
) -> Result<&'static str, MachineError> {
    validate_plan(plan)?;
    let authority = repository_root.join(DEFAULT_V6_AUTHORITY);
    let source = read_optional(&authority)?;
    if bytes_witness(&source) != plan.source_content_witness {
        return Err(stale(
            "intent-set transaction source changed before retention",
        ));
    }
    validate_bootstrap_basis_source(repository_root, plan)?;
    validate_prospective(repository_root, &source, plan.append_jsonl.as_bytes())?;
    validate_effect_predecessors(&source, &authority, plan)?;
    let path = ledger_path(repository_root);
    let _lock = acquire_lock(&path)?;
    let records = load_ledger(&path)?;
    if let Some(existing) = records.iter().find_map(|record| match record {
        IntentSetTransactionLedgerRecord::Plan(existing)
            if existing.plan_digest == plan.plan_digest =>
        {
            Some(existing)
        }
        _ => None,
    }) {
        return if existing.as_ref() == plan {
            Ok("already_retained")
        } else {
            Err(conflict("intent-set transaction plan digest collision"))
        };
    }
    append_record(
        &path,
        &IntentSetTransactionLedgerRecord::Plan(Box::new(plan.clone())),
    )?;
    Ok("retained")
}

/// Load one exact retained plan by digest.
///
/// # Errors
/// Returns an error when the ledger is malformed or the digest is not found.
pub fn retained_plan(
    repository_root: &Path,
    digest: &ContentWitness,
) -> Result<IntentSetTransactionPlan, MachineError> {
    load_ledger(&ledger_path(repository_root))?
        .into_iter()
        .find_map(|record| match record {
            IntentSetTransactionLedgerRecord::Plan(plan) if plan.plan_digest == *digest => {
                Some(*plan)
            }
            _ => None,
        })
        .ok_or_else(|| {
            MachineError::new(
                ErrorKind::NotFound,
                "intent-set transaction plan digest is not retained",
                false,
            )
            .with_detail("plan_digest", digest.to_string())
        })
}

/// Append one human decision. The authority is checked under the same lock
/// order used by apply, so stale/rejected/deferred decisions never mutate it.
///
/// # Errors
/// Returns an error for invalid attribution, stale authority, an unretained or
/// already-applied plan, or a ledger/authority I/O failure.
pub fn record_decision(
    repository_root: &Path,
    plan: &IntentSetTransactionPlan,
    input: IntentSetDecisionInput,
) -> Result<IntentSetDecisionResponse, MachineError> {
    validate_plan(plan)?;
    validate_decision_input(&input)?;
    let authority = repository_root.join(DEFAULT_V6_AUTHORITY);
    let _authority_lock = acquire_lock(&authority)?;
    let source = read_optional(&authority)?;
    if bytes_witness(&source) != plan.source_content_witness {
        return Err(stale(
            "intent-set transaction source changed before decision",
        ));
    }
    validate_bootstrap_basis_source(repository_root, plan)?;
    validate_prospective(repository_root, &source, plan.append_jsonl.as_bytes())?;
    validate_effect_predecessors(&source, &authority, plan)?;
    let path = ledger_path(repository_root);
    let _ledger_lock = acquire_lock(&path)?;
    let records = load_ledger(&path)?;
    require_retained_plan(&records, plan)?;
    if records.iter().any(|record| {
        matches!(record, IntentSetTransactionLedgerRecord::Receipt(receipt)
            if receipt.plan_digest == plan.plan_digest)
    }) {
        return Err(conflict("intent-set transaction was already applied"));
    }
    let mut decision = IntentSetTransactionDecision {
        schema_version: INTENT_SET_TRANSACTION_LEDGER_SCHEMA_VERSION.into(),
        decision: input.decision,
        actor: input.actor,
        reason: input.reason,
        decided_at: input.decided_at,
        plan_digest: plan.plan_digest.clone(),
        source_content_witness: plan.source_content_witness.clone(),
        record_witness: zero_witness(),
    };
    decision.record_witness = decision_witness(&decision)?;
    validate_decision(&decision)?;
    if let Some(existing) = records.iter().find_map(|record| match record {
        IntentSetTransactionLedgerRecord::Decision(existing)
            if existing.record_witness == decision.record_witness =>
        {
            Some(existing)
        }
        _ => None,
    }) {
        return if existing == &decision {
            Ok(IntentSetDecisionResponse {
                status: "already_recorded",
                decision: existing.clone(),
            })
        } else {
            Err(conflict("intent-set decision witness collision"))
        };
    }
    append_record(
        &path,
        &IntentSetTransactionLedgerRecord::Decision(decision.clone()),
    )?;
    Ok(IntentSetDecisionResponse {
        status: "recorded",
        decision,
    })
}

/// Apply the exact retained plan after an exact retained acceptance.
///
/// # Errors
/// Returns an error when the plan or acceptance is absent or altered, the
/// authority is stale/partial, validation fails, or persistence fails.
#[allow(clippy::too_many_lines)] // Atomic/recovery branches are deliberately adjacent for audit.
pub fn apply_approved(
    repository_root: &Path,
    plan: &IntentSetTransactionPlan,
    input: &IntentSetApplyInput,
) -> Result<IntentSetApplyResponse, MachineError> {
    validate_plan(plan)?;
    validate_actor_time(&input.actor, &input.applied_at)?;
    let authority = repository_root.join(DEFAULT_V6_AUTHORITY);
    let _authority_lock = acquire_lock(&authority)?;
    let basis_authority = repository_root.join(DEFAULT_ASSERTION_BASIS_STORE);
    let _basis_lock = matches!(
        plan.operation,
        IntentSetTransactionOperation::Bootstrap | IntentSetTransactionOperation::AsBuiltAddition
    )
    .then(|| acquire_lock(&basis_authority))
    .transpose()?;
    let path = ledger_path(repository_root);
    let _ledger_lock = acquire_lock(&path)?;
    let records = load_ledger(&path)?;
    require_retained_plan(&records, plan)?;
    let decision = records
        .iter()
        .rev()
        .find_map(|record| match record {
            IntentSetTransactionLedgerRecord::Decision(decision)
                if decision.plan_digest == plan.plan_digest
                    && decision.source_content_witness == plan.source_content_witness =>
            {
                Some(decision)
            }
            _ => None,
        })
        .ok_or_else(|| conflict("intent-set transaction has no retained decision"))?;
    if decision.decision != IntentSetDecisionDisposition::Accept {
        return Err(conflict(
            "intent-set transaction decision is not acceptance",
        ));
    }
    if decision.actor != input.actor {
        return Err(conflict(
            "intent-set transaction must be applied by accepting actor",
        ));
    }
    if let Some(receipt) = records.iter().find_map(|record| match record {
        IntentSetTransactionLedgerRecord::Receipt(receipt)
            if receipt.plan_digest == plan.plan_digest =>
        {
            Some(receipt)
        }
        _ => None,
    }) {
        if receipt.decision_witness == decision.record_witness
            && receipt.actor == input.actor
            && receipt.applied_at == input.applied_at
        {
            return Ok(IntentSetApplyResponse {
                status: "already_applied",
                receipt: receipt.clone(),
            });
        }
        return Err(conflict("intent-set transaction plan was already consumed"));
    }

    let source = read_optional(&authority)?;
    let basis_source = if matches!(
        plan.operation,
        IntentSetTransactionOperation::Bootstrap | IntentSetTransactionOperation::AsBuiltAddition
    ) {
        Some(read_optional(&basis_authority)?)
    } else {
        None
    };
    let actual = bytes_witness(&source);
    let expected_after = append_to_source(&source, plan.append_jsonl.as_bytes());
    if actual == plan.source_content_witness {
        if let Some(expected_basis) = &plan.basis_source_content_witness
            && basis_source
                .as_ref()
                .is_none_or(|actual_basis| bytes_witness(actual_basis) != *expected_basis)
        {
            return Err(stale("bootstrap basis authority changed after planning"));
        }
        validate_prospective(repository_root, &source, plan.append_jsonl.as_bytes())?;
        validate_effect_predecessors(&source, &authority, plan)?;
        if let Some(basis_before) = &basis_source {
            let basis_after = append_to_source(basis_before, plan.basis_append_jsonl.as_bytes());
            crate::merge::write_file(&basis_authority, &basis_after)?;
        }
        crate::merge::write_file(&authority, &expected_after)?;
        let receipt = build_receipt(
            decision,
            plan,
            input,
            &expected_after,
            IntentSetApplicationOutcome::Applied,
        )?;
        append_receipt(&path, &receipt)?;
        return Ok(IntentSetApplyResponse {
            status: "applied",
            receipt,
        });
    }

    if let Some(recovered_after) = find_committed_append(&source, plan) {
        if let Some(basis_before) = &basis_source
            && !basis_before.ends_with(plan.basis_append_jsonl.as_bytes())
        {
            return Err(conflict(
                "bootstrap authority has no matching retained basis append",
            ));
        }
        let receipt = build_receipt(
            decision,
            plan,
            input,
            &recovered_after,
            IntentSetApplicationOutcome::RecoveredReceipt,
        )?;
        append_receipt(&path, &receipt)?;
        return Ok(IntentSetApplyResponse {
            status: "recovered_receipt",
            receipt,
        });
    }
    let retained = decode_records(&source, &authority)?;
    if retained.iter().any(|record| {
        record.revision_id().is_some_and(|id| {
            plan.affected_revision_ids
                .iter()
                .any(|wanted| wanted.as_str() == id)
        })
    }) {
        return Err(conflict(
            "intent-set transaction has a partial retained history",
        ));
    }
    Err(stale(
        "intent-set transaction source changed after planning",
    ))
}

/// Validate and summarize the append-only transaction ledger.
///
/// # Errors
/// Returns an error when a ledger record, plan, decision, receipt, or lineage
/// relationship is malformed.
pub fn audit(repository_root: &Path) -> Result<IntentSetTransactionAudit, MachineError> {
    let records = load_ledger(&ledger_path(repository_root))?;
    audit_records(records)
}

fn audit_records(
    records: Vec<IntentSetTransactionLedgerRecord>,
) -> Result<IntentSetTransactionAudit, MachineError> {
    let plans = records
        .iter()
        .filter(|record| matches!(record, IntentSetTransactionLedgerRecord::Plan(_)))
        .count();
    let decisions = records
        .iter()
        .filter(|record| matches!(record, IntentSetTransactionLedgerRecord::Decision(_)))
        .count();
    let receipts = records
        .iter()
        .filter(|record| matches!(record, IntentSetTransactionLedgerRecord::Receipt(_)))
        .count();
    validate_ledger_lineage(&records)?;
    Ok(IntentSetTransactionAudit {
        records,
        plan_count: plans,
        decision_count: decisions,
        receipt_count: receipts,
    })
}

fn validate_ledger_lineage(
    records: &[IntentSetTransactionLedgerRecord],
) -> Result<(), MachineError> {
    for receipt in records.iter().filter_map(|record| match record {
        IntentSetTransactionLedgerRecord::Receipt(receipt) => Some(receipt),
        _ => None,
    }) {
        let plan = records.iter().find_map(|record| match record {
            IntentSetTransactionLedgerRecord::Plan(plan)
                if plan.plan_digest == receipt.plan_digest =>
            {
                Some(plan)
            }
            _ => None,
        });
        let decision = records.iter().find_map(|record| match record {
            IntentSetTransactionLedgerRecord::Decision(decision)
                if decision.record_witness == receipt.decision_witness =>
            {
                Some(decision)
            }
            _ => None,
        });
        if plan.is_none() || decision.is_none() {
            return Err(conflict("intent-set receipt lacks exact plan or decision"));
        }
        let Some(plan) = plan else {
            return Err(conflict("intent-set receipt lacks its retained plan"));
        };
        let Some(decision) = decision else {
            return Err(conflict("intent-set receipt lacks its retained decision"));
        };
        if receipt.affected_revision_ids != plan.affected_revision_ids
            || receipt.source_content_witness_before != plan.source_content_witness
            || receipt.assertion_revision_ids
                != plan
                    .assertion_effects
                    .iter()
                    .map(|effect| effect.revision_id.clone())
                    .collect::<Vec<_>>()
            || receipt.correspondence_revision_ids
                != plan
                    .correspondence_effects
                    .iter()
                    .map(|effect| effect.revision_id.clone())
                    .collect::<Vec<_>>()
            || decision.decision != IntentSetDecisionDisposition::Accept
            || decision.actor != receipt.actor
            || decision.plan_digest != receipt.plan_digest
            || decision.source_content_witness != receipt.source_content_witness_before
        {
            return Err(conflict("intent-set receipt does not match its plan"));
        }
    }
    Ok(())
}

fn canonical_v6_append(records: &[V6Record]) -> Result<String, MachineError> {
    let mut bytes = Vec::new();
    for record in records {
        serde_json::to_writer(&mut bytes, record)
            .map_err(|error| invalid(format!("encode intent-set append: {error}")))?;
        bytes.push(b'\n');
    }
    String::from_utf8(bytes).map_err(|error| invalid(format!("intent-set append UTF-8: {error}")))
}

fn canonical_basis_append(records: &[AssertionBasisRecord]) -> Result<String, MachineError> {
    let mut bytes = Vec::new();
    for record in records {
        serde_json::to_writer(&mut bytes, record)
            .map_err(|error| invalid(format!("encode intent-set basis append: {error}")))?;
        bytes.push(b'\n');
    }
    String::from_utf8(bytes)
        .map_err(|error| invalid(format!("intent-set basis append UTF-8: {error}")))
}

#[allow(clippy::too_many_lines)] // Assertion, correspondence, and basis derivation stay adjacent for audit.
fn derive_effects(
    existing: &[V6Record],
    append_records: &[V6Record],
    basis_records: &[AssertionBasisRecord],
) -> Result<
    (
        Vec<elements_schema::IntentSetAssertionEffect>,
        Vec<elements_schema::IntentSetCorrespondenceEffect>,
    ),
    MachineError,
> {
    let mut current_assertions = BTreeMap::new();
    let mut current_correspondences = BTreeMap::new();
    for record in existing {
        match record {
            V6Record::PlannedAssertion(value) => {
                let entry = current_assertions
                    .entry(value.assertion_id.to_string())
                    .or_insert(value);
                if value.revision > entry.revision {
                    *entry = value;
                }
            }
            V6Record::Correspondence(value) => {
                let entry = current_correspondences
                    .entry(value.correspondence_id.to_string())
                    .or_insert(value);
                if value.revision > entry.revision {
                    *entry = value;
                }
            }
            _ => {}
        }
    }

    let mut assertion_effects = Vec::new();
    let mut correspondence_effects = Vec::new();
    let mut appended_assertion_ids = BTreeSet::new();
    let mut appended_assertion_revisions = BTreeMap::new();
    let mut appended_correspondence_ids = BTreeSet::new();
    for record in append_records {
        match record {
            V6Record::PlannedAssertion(value) => {
                if !appended_assertion_ids.insert(value.assertion_id.clone()) {
                    return Err(invalid(
                        "intent-set append contains duplicate assertion identity",
                    ));
                }
                if appended_assertion_revisions
                    .insert(value.id.clone(), value)
                    .is_some()
                {
                    return Err(invalid(
                        "prospective planned assertion history contains a duplicate revision identity",
                    ));
                }
                let predecessor = current_assertions.get(value.assertion_id.as_str()).copied();
                let operation = if let Some(previous) = predecessor {
                    if value.revision != previous.revision.saturating_add(1) {
                        return Err(invalid("intent-set assertion revision is not contiguous"));
                    }
                    IntentSetEffectOperation::AppendRevision
                } else {
                    if value.revision != 1 {
                        return Err(invalid("new intent-set assertion must begin at revision 1"));
                    }
                    IntentSetEffectOperation::AppendNew
                };
                assertion_effects.push(elements_schema::IntentSetAssertionEffect {
                    operation,
                    assertion_id: value.assertion_id.clone(),
                    previous_revision_id: predecessor.map(|previous| previous.id.clone()),
                    previous_content_witness: predecessor
                        .map(|previous| previous.content_witness.clone()),
                    revision_id: value.id.clone(),
                    revision_content_witness: value.content_witness.clone(),
                });
            }
            V6Record::Correspondence(value) => {
                if !appended_correspondence_ids.insert(value.correspondence_id.clone()) {
                    return Err(invalid(
                        "intent-set append contains duplicate correspondence identity",
                    ));
                }
                let predecessor = current_correspondences
                    .get(value.correspondence_id.as_str())
                    .copied();
                let operation = if let Some(previous) = predecessor {
                    if value.revision != previous.revision.saturating_add(1) {
                        return Err(invalid(
                            "intent-set correspondence revision is not contiguous",
                        ));
                    }
                    IntentSetEffectOperation::AppendRevision
                } else {
                    if value.revision != 1 {
                        return Err(invalid(
                            "new intent-set correspondence must begin at revision 1",
                        ));
                    }
                    IntentSetEffectOperation::AppendNew
                };
                correspondence_effects.push(elements_schema::IntentSetCorrespondenceEffect {
                    operation,
                    correspondence_id: value.correspondence_id.clone(),
                    planned_assertion_id: value.planned_assertion_id.clone(),
                    previous_revision_id: predecessor.map(|previous| previous.revision_id.clone()),
                    previous_content_witness: predecessor
                        .map(|previous| previous.content_witness.clone()),
                    revision_id: value.revision_id.clone(),
                    revision_content_witness: value.content_witness.clone(),
                });
            }
            _ => {
                return Err(invalid(
                    "intent-set transaction may only append intent records",
                ));
            }
        }
    }

    let mut attached_revisions = BTreeSet::new();
    for basis in basis_records {
        if appended_assertion_revisions
            .get(&basis.assertion_revision_id)
            .is_some_and(|assertion| assertion.assertion_id == basis.assertion_id)
        {
            continue;
        }
        if !attached_revisions.insert(basis.assertion_revision_id.clone()) {
            return Err(invalid("duplicate intent-set basis attachment"));
        }
        let Some(current) = current_assertions.get(basis.assertion_id.as_str()).copied() else {
            return Err(invalid("basis attachment assertion is not retained"));
        };
        if current.id != basis.assertion_revision_id {
            return Err(invalid(
                "basis attachment must reference the current assertion revision",
            ));
        }
        assertion_effects.push(elements_schema::IntentSetAssertionEffect {
            operation: IntentSetEffectOperation::AttachBasis,
            assertion_id: current.assertion_id.clone(),
            previous_revision_id: Some(current.id.clone()),
            previous_content_witness: Some(current.content_witness.clone()),
            revision_id: current.id.clone(),
            revision_content_witness: current.content_witness.clone(),
        });
    }
    Ok((assertion_effects, correspondence_effects))
}

fn validate_effects_and_append(plan: &IntentSetTransactionPlan) -> Result<(), MachineError> {
    let mut assertion_ids = BTreeMap::new();
    let mut correspondence_ids = BTreeSet::new();
    let mut affected = BTreeSet::new();
    for effect in &plan.assertion_effects {
        validate_effect_common(
            effect.operation,
            effect.previous_revision_id.as_ref(),
            effect.previous_content_witness.as_ref(),
            &effect.revision_id,
            &effect.revision_content_witness,
        )?;
        if assertion_ids
            .insert(effect.assertion_id.clone(), effect.operation)
            .is_some()
        {
            return Err(invalid("duplicate intent-set assertion effect"));
        }
        if !affected.insert(effect.revision_id.clone()) {
            return Err(invalid("duplicate intent-set affected revision"));
        }
    }
    for effect in &plan.correspondence_effects {
        validate_effect_common(
            effect.operation,
            effect.previous_revision_id.as_ref(),
            effect.previous_content_witness.as_ref(),
            &effect.revision_id,
            &effect.revision_content_witness,
        )?;
        if !correspondence_ids.insert(effect.correspondence_id.clone()) {
            return Err(invalid("duplicate intent-set correspondence effect"));
        }
        if !affected.insert(effect.revision_id.clone()) {
            return Err(invalid("duplicate intent-set affected revision"));
        }
    }
    let expected_affected = affected.into_iter().collect::<Vec<_>>();
    if plan.affected_revision_ids != expected_affected {
        return Err(invalid(
            "intent-set affected revision IDs are not the canonical complete set",
        ));
    }

    let appended = plan
        .append_jsonl
        .lines()
        .map(|line| {
            decode_v6_record(line).map_err(|error| invalid(format!("decode append: {error}")))
        })
        .collect::<Result<Vec<_>, _>>()?;
    let appended_assertion_effects = plan
        .assertion_effects
        .iter()
        .filter(|effect| effect.operation != IntentSetEffectOperation::AttachBasis)
        .count();
    if appended.len() != appended_assertion_effects + plan.correspondence_effects.len() {
        return Err(invalid("intent-set append and effect counts differ"));
    }
    let assertion_by_revision = plan
        .assertion_effects
        .iter()
        .map(|effect| (effect.revision_id.as_str(), effect))
        .collect::<BTreeMap<_, _>>();
    let correspondence_by_revision = plan
        .correspondence_effects
        .iter()
        .map(|effect| (effect.revision_id.as_str(), effect))
        .collect::<BTreeMap<_, _>>();
    let mut seen = BTreeSet::new();
    for record in appended {
        let revision = record
            .revision_id()
            .ok_or_else(|| invalid("intent-set append record lacks revision identity"))?
            .to_owned();
        if !seen.insert(revision.clone()) {
            return Err(invalid(
                "intent-set append contains duplicate revision identity",
            ));
        }
        match &record {
            V6Record::PlannedAssertion(value) => {
                let effect = assertion_by_revision
                    .get(revision.as_str())
                    .ok_or_else(|| invalid("assertion append lacks manifest effect"))?;
                validate_assertion_append(effect, value)?;
            }
            V6Record::Correspondence(value) => {
                let effect = correspondence_by_revision
                    .get(revision.as_str())
                    .ok_or_else(|| invalid("correspondence append lacks manifest effect"))?;
                validate_correspondence_append(effect, value)?;
            }
            _ => {
                return Err(invalid(
                    "intent-set transaction may only append intent records",
                ));
            }
        }
    }
    Ok(())
}

fn validate_assertion_append(
    effect: &elements_schema::IntentSetAssertionEffect,
    value: &elements_schema::PlannedArchitectureAssertion,
) -> Result<(), MachineError> {
    let operation_matches = match effect.operation {
        IntentSetEffectOperation::AppendNew => value.revision == 1,
        IntentSetEffectOperation::AppendRevision => value.revision > 1,
        IntentSetEffectOperation::AttachBasis => false,
    };
    if effect.revision_content_witness != value.content_witness
        || effect.assertion_id != value.assertion_id
        || !operation_matches
    {
        return Err(invalid("assertion effect does not match append semantics"));
    }
    Ok(())
}

fn validate_correspondence_append(
    effect: &elements_schema::IntentSetCorrespondenceEffect,
    value: &elements_schema::CorrespondenceRevision,
) -> Result<(), MachineError> {
    let operation_matches = match effect.operation {
        IntentSetEffectOperation::AppendNew => value.revision == 1,
        IntentSetEffectOperation::AppendRevision => value.revision > 1,
        IntentSetEffectOperation::AttachBasis => false,
    };
    if effect.revision_content_witness != value.content_witness
        || effect.correspondence_id != value.correspondence_id
        || effect.planned_assertion_id != value.planned_assertion_id
        || !operation_matches
    {
        return Err(invalid(
            "correspondence effect does not match append semantics",
        ));
    }
    Ok(())
}

fn validate_effect_common(
    operation: IntentSetEffectOperation,
    previous_revision_id: Option<&elements_schema::V6Identity>,
    previous_content_witness: Option<&ContentWitness>,
    revision_id: &elements_schema::V6Identity,
    revision_content_witness: &ContentWitness,
) -> Result<(), MachineError> {
    if revision_id.as_str().is_empty() || revision_content_witness.as_str().is_empty() {
        return Err(invalid(
            "intent-set effect revision identity or witness is empty",
        ));
    }
    match operation {
        IntentSetEffectOperation::AppendNew
            if previous_revision_id.is_none() && previous_content_witness.is_none() =>
        {
            Ok(())
        }
        IntentSetEffectOperation::AppendNew => Err(invalid(
            "append-new effect must not have a previous revision",
        )),
        IntentSetEffectOperation::AttachBasis
            if previous_revision_id == Some(revision_id)
                && previous_content_witness == Some(revision_content_witness) =>
        {
            Ok(())
        }
        IntentSetEffectOperation::AttachBasis => Err(invalid(
            "basis attachment must exactly witness its retained revision",
        )),
        IntentSetEffectOperation::AppendRevision
            if previous_revision_id.is_some() && previous_content_witness.is_some() =>
        {
            Ok(())
        }
        IntentSetEffectOperation::AppendRevision => Err(invalid(
            "append-revision effect lacks complete previous witness",
        )),
    }
}

fn validate_prospective(
    repository_root: &Path,
    source: &[u8],
    append: &[u8],
) -> Result<(), MachineError> {
    let after = append_to_source(source, append);
    let authority = repository_root.join(DEFAULT_V6_AUTHORITY);
    let mut records = decode_records(&after, &authority)?;
    let observations = repository_root.join(DEFAULT_V6_OBSERVATIONS);
    if observations.is_file() {
        records.extend(decode_records(
            &fs::read(&observations)
                .map_err(|error| io_error("read intent-set observations", &observations, &error))?,
            &observations,
        )?);
    }
    if let Some(issue) = validate_v6_records(&records).issues.first() {
        return Err(invalid(format!("{}: {}", issue.field, issue.message)));
    }
    let assertions = records
        .iter()
        .filter_map(|record| match record {
            V6Record::PlannedAssertion(value) => Some(value.clone()),
            _ => None,
        })
        .collect::<Vec<_>>();
    RetainedAssertions::try_from_records(assertions)
        .map_err(|error| invalid(format!("planned assertion history: {error}")))?;
    RetainedCorrespondences::try_from_records(records)
        .map_err(|error| invalid(error.to_string()))?;
    Ok(())
}

fn validate_bootstrap_basis_source(
    repository_root: &Path,
    plan: &IntentSetTransactionPlan,
) -> Result<(), MachineError> {
    let Some(expected) = &plan.basis_source_content_witness else {
        return Ok(());
    };
    let path = repository_root.join(DEFAULT_ASSERTION_BASIS_STORE);
    let source = read_optional(&path)?;
    if bytes_witness(&source) != *expected {
        return Err(stale("bootstrap basis authority changed before review"));
    }
    decode_basis_records(&source)?;
    Ok(())
}

fn validate_effect_predecessors(
    source: &[u8],
    authority: &Path,
    plan: &IntentSetTransactionPlan,
) -> Result<(), MachineError> {
    let records = decode_records(source, authority)?;
    let mut assertions = BTreeMap::new();
    let mut correspondences = BTreeMap::new();
    for record in records {
        match record {
            V6Record::PlannedAssertion(value) => {
                let entry = assertions
                    .entry(value.assertion_id.to_string())
                    .or_insert_with(|| {
                        (
                            value.revision,
                            value.id.clone(),
                            value.content_witness.clone(),
                        )
                    });
                if value.revision > entry.0 {
                    *entry = (value.revision, value.id, value.content_witness);
                }
            }
            V6Record::Correspondence(value) => {
                let entry = correspondences
                    .entry(value.correspondence_id.to_string())
                    .or_insert_with(|| {
                        (
                            value.revision,
                            value.revision_id.clone(),
                            value.content_witness.clone(),
                            value.planned_assertion_id.clone(),
                        )
                    });
                if value.revision > entry.0 {
                    *entry = (
                        value.revision,
                        value.revision_id,
                        value.content_witness,
                        value.planned_assertion_id,
                    );
                }
            }
            _ => {}
        }
    }
    for effect in &plan.assertion_effects {
        let Some(previous_revision_id) = effect.previous_revision_id.as_ref() else {
            continue;
        };
        let Some((_, revision_id, witness)) = assertions.get(effect.assertion_id.as_str()) else {
            return Err(stale("intent-set assertion predecessor is not retained"));
        };
        if revision_id != previous_revision_id
            || effect.previous_content_witness.as_ref() != Some(witness)
        {
            return Err(stale("intent-set assertion predecessor witness is stale"));
        }
    }
    for effect in &plan.correspondence_effects {
        let Some(previous_revision_id) = effect.previous_revision_id.as_ref() else {
            continue;
        };
        let Some((_, revision_id, witness, planned_assertion_id)) =
            correspondences.get(effect.correspondence_id.as_str())
        else {
            return Err(stale(
                "intent-set correspondence predecessor is not retained",
            ));
        };
        if revision_id != previous_revision_id
            || effect.previous_content_witness.as_ref() != Some(witness)
            || planned_assertion_id != &effect.planned_assertion_id
        {
            return Err(stale(
                "intent-set correspondence predecessor witness is stale",
            ));
        }
    }
    Ok(())
}

fn require_retained_plan(
    records: &[IntentSetTransactionLedgerRecord],
    plan: &IntentSetTransactionPlan,
) -> Result<(), MachineError> {
    match records.iter().find_map(|record| match record {
        IntentSetTransactionLedgerRecord::Plan(candidate)
            if candidate.plan_digest == plan.plan_digest =>
        {
            Some(candidate)
        }
        _ => None,
    }) {
        Some(candidate) if candidate.as_ref() == plan => Ok(()),
        Some(_) => Err(conflict(
            "retained intent-set plan differs from supplied bytes",
        )),
        None => Err(conflict("exact intent-set plan is not retained")),
    }
}

fn validate_decision_input(input: &IntentSetDecisionInput) -> Result<(), MachineError> {
    validate_actor_time(&input.actor, &input.decided_at)?;
    if input.reason.trim().is_empty()
        || input.reason.len() > INTENT_SET_TRANSACTION_MAX_DECISION_REASON_BYTES
    {
        return Err(invalid("intent-set decision reason is blank or oversized"));
    }
    Ok(())
}

fn validate_decision(decision: &IntentSetTransactionDecision) -> Result<(), MachineError> {
    if decision.schema_version != INTENT_SET_TRANSACTION_LEDGER_SCHEMA_VERSION
        || decision_witness(decision)? != decision.record_witness
    {
        return Err(invalid("invalid intent-set transaction decision"));
    }
    validate_decision_input(&IntentSetDecisionInput {
        decision: decision.decision,
        actor: decision.actor.clone(),
        reason: decision.reason.clone(),
        decided_at: decision.decided_at.clone(),
    })?;
    validate_record_bound(&IntentSetTransactionLedgerRecord::Decision(
        decision.clone(),
    ))
}

fn validate_actor_time(
    actor: &elements_schema::V6Identity,
    timestamp: &elements_schema::V6Identity,
) -> Result<(), MachineError> {
    if actor.as_str().is_empty()
        || actor.as_str().len() > 256
        || !elements_schema::is_canonical_whole_second_utc_timestamp(timestamp.as_str())
    {
        return Err(invalid("intent-set actor or timestamp is invalid"));
    }
    Ok(())
}

fn build_receipt(
    decision: &IntentSetTransactionDecision,
    plan: &IntentSetTransactionPlan,
    input: &IntentSetApplyInput,
    after: &[u8],
    outcome: IntentSetApplicationOutcome,
) -> Result<IntentSetTransactionReceipt, MachineError> {
    let mut receipt = IntentSetTransactionReceipt {
        schema_version: INTENT_SET_TRANSACTION_LEDGER_SCHEMA_VERSION.into(),
        decision_witness: decision.record_witness.clone(),
        actor: input.actor.clone(),
        applied_at: input.applied_at.clone(),
        plan_digest: plan.plan_digest.clone(),
        source_content_witness_before: plan.source_content_witness.clone(),
        source_content_witness_after: bytes_witness(after),
        assertion_revision_ids: plan
            .assertion_effects
            .iter()
            .map(|effect| effect.revision_id.clone())
            .collect(),
        correspondence_revision_ids: plan
            .correspondence_effects
            .iter()
            .map(|effect| effect.revision_id.clone())
            .collect(),
        affected_revision_ids: plan.affected_revision_ids.clone(),
        byte_count: after.len(),
        outcome,
        record_witness: zero_witness(),
    };
    receipt.record_witness = receipt_witness(&receipt)?;
    validate_record_bound(&IntentSetTransactionLedgerRecord::Receipt(receipt.clone()))?;
    Ok(receipt)
}

fn append_receipt(path: &Path, receipt: &IntentSetTransactionReceipt) -> Result<(), MachineError> {
    #[cfg(test)]
    if SIMULATE_RECEIPT_WRITE_FAILURE.swap(false, Ordering::AcqRel) {
        return Err(internal("simulated intent-set receipt failure"));
    }
    append_record(
        path,
        &IntentSetTransactionLedgerRecord::Receipt(receipt.clone()),
    )
}

fn validate_record_bound(record: &IntentSetTransactionLedgerRecord) -> Result<(), MachineError> {
    let bytes = serde_json::to_vec(record).map_err(|error| internal(error.to_string()))?;
    if bytes.len() > INTENT_SET_TRANSACTION_MAX_LEDGER_RECORD_BYTES {
        return Err(invalid("intent-set transaction ledger record is oversized"));
    }
    Ok(())
}

pub(crate) fn decision_witness(
    decision: &IntentSetTransactionDecision,
) -> Result<ContentWitness, MachineError> {
    let mut value = serde_json::to_value(decision).map_err(|error| internal(error.to_string()))?;
    value
        .as_object_mut()
        .expect("decision serializes as object")
        .remove("record_witness");
    hash_canonical(b"elements.intent-set-transaction-decision/1\0", &value)
}

pub(crate) fn receipt_witness(
    receipt: &IntentSetTransactionReceipt,
) -> Result<ContentWitness, MachineError> {
    let mut value = serde_json::to_value(receipt).map_err(|error| internal(error.to_string()))?;
    value
        .as_object_mut()
        .expect("receipt serializes as object")
        .remove("record_witness");
    hash_canonical(b"elements.intent-set-transaction-receipt/1\0", &value)
}

fn plan_digest(plan: &IntentSetTransactionPlan) -> Result<ContentWitness, MachineError> {
    let mut value = serde_json::to_value(plan).map_err(|error| internal(error.to_string()))?;
    value
        .as_object_mut()
        .expect("plan serializes as object")
        .insert("plan_digest".into(), serde_json::json!(zero_witness()));
    hash_canonical(b"elements.intent-set-transaction-plan/1\0", &value)
}

fn hash_canonical(domain: &[u8], value: &impl Serialize) -> Result<ContentWitness, MachineError> {
    let bytes = serde_json::to_vec(value).map_err(|error| internal(error.to_string()))?;
    let mut digest = Sha256::new();
    digest.update(domain);
    digest.update(bytes);
    ContentWitness::new(format!("sha256:{:x}", digest.finalize()))
        .map_err(|error| invalid(error.to_string()))
}

fn load_ledger(path: &Path) -> Result<Vec<IntentSetTransactionLedgerRecord>, MachineError> {
    let bytes = match fs::read(path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(io_error("read intent-set transaction ledger", path, &error)),
    };
    let text = std::str::from_utf8(&bytes).map_err(|error| {
        invalid(format!(
            "intent-set transaction ledger is not UTF-8: {error}"
        ))
    })?;
    let records = text
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(decode_ledger_record)
        .collect::<Result<Vec<_>, _>>()?;
    validate_ledger_lineage(&records)?;
    Ok(records)
}

fn decode_ledger_record(line: &str) -> Result<IntentSetTransactionLedgerRecord, MachineError> {
    if line.len() > INTENT_SET_TRANSACTION_MAX_LEDGER_RECORD_BYTES {
        return Err(invalid("intent-set transaction ledger record is oversized"));
    }
    let raw: serde_json::Value = serde_json::from_str(line)
        .map_err(|error| invalid(format!("decode intent-set transaction ledger: {error}")))?;
    let object = raw
        .as_object()
        .ok_or_else(|| invalid("intent-set transaction ledger record is not an object"))?;
    let record_type = object
        .get("record_type")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| invalid("intent-set transaction record_type is missing"))?;
    let schema_version = object
        .get("schema_version")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| invalid("intent-set transaction schema_version is missing"))?;
    let current_schema = match record_type {
        "plan" => INTENT_SET_TRANSACTION_SCHEMA_VERSION,
        "decision" | "receipt" => INTENT_SET_TRANSACTION_LEDGER_SCHEMA_VERSION,
        _ => return Err(invalid("unknown intent-set transaction record type")),
    };
    if schema_version == current_schema {
        let record = serde_json::from_value(raw)
            .map_err(|error| invalid(format!("decode intent-set transaction ledger: {error}")))?;
        validate_ledger_record(&record)?;
        return Ok(record);
    }
    match (record_type, schema_version) {
        ("plan", LEGACY_TRANSACTION_PLAN_SCHEMA_VERSION) => decode_legacy_plan(raw),
        ("decision", LEGACY_TRANSACTION_LEDGER_SCHEMA_VERSION) => {
            let record: IntentSetTransactionLedgerRecord = serde_json::from_value(raw)
                .map_err(|error| invalid(format!("decode legacy transaction decision: {error}")))?;
            let IntentSetTransactionLedgerRecord::Decision(decision) = &record else {
                unreachable!()
            };
            validate_legacy_decision(decision)?;
            Ok(record)
        }
        ("receipt", LEGACY_TRANSACTION_LEDGER_SCHEMA_VERSION) => {
            let record: IntentSetTransactionLedgerRecord = serde_json::from_value(raw)
                .map_err(|error| invalid(format!("decode legacy transaction receipt: {error}")))?;
            let IntentSetTransactionLedgerRecord::Receipt(receipt) = &record else {
                unreachable!()
            };
            validate_legacy_receipt(receipt)?;
            Ok(record)
        }
        _ => Err(invalid(format!(
            "unsupported intent-set transaction schema {schema_version}"
        ))),
    }
}

fn decode_legacy_plan(
    mut raw: serde_json::Value,
) -> Result<IntentSetTransactionLedgerRecord, MachineError> {
    validate_raw_record_witness(
        &raw,
        "plan_digest",
        b"elements.intent-set-transaction-plan/1\0",
        true,
    )?;
    let original_digest = raw
        .get("plan_digest")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| invalid("legacy transaction plan digest is missing"))?;
    let original_digest = ContentWitness::new(original_digest)
        .map_err(|error| invalid(format!("legacy transaction plan digest: {error}")))?;
    let object = raw
        .as_object_mut()
        .expect("legacy transaction plan was already checked as an object");
    object.insert(
        "schema_version".into(),
        serde_json::Value::String(INTENT_SET_TRANSACTION_SCHEMA_VERSION.into()),
    );
    normalize_legacy_effects(object, "assertion_effects")?;
    normalize_legacy_effects(object, "correspondence_effects")?;
    let record: IntentSetTransactionLedgerRecord = serde_json::from_value(raw)
        .map_err(|error| invalid(format!("decode legacy transaction plan: {error}")))?;
    let IntentSetTransactionLedgerRecord::Plan(mut plan) = record else {
        unreachable!()
    };
    plan.schema_version = LEGACY_TRANSACTION_PLAN_SCHEMA_VERSION.into();
    plan.plan_digest = original_digest;
    validate_legacy_plan(&plan)?;
    Ok(IntentSetTransactionLedgerRecord::Plan(plan))
}

fn normalize_legacy_effects(
    object: &mut serde_json::Map<String, serde_json::Value>,
    field: &str,
) -> Result<(), MachineError> {
    let effects = object
        .get_mut(field)
        .and_then(serde_json::Value::as_array_mut)
        .ok_or_else(|| invalid(format!("legacy transaction {field} are missing")))?;
    for effect in effects {
        let effect = effect
            .as_object_mut()
            .ok_or_else(|| invalid(format!("legacy transaction {field} entry is not an object")))?;
        let operation = effect
            .get("operation")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| invalid(format!("legacy transaction {field} operation is missing")))?;
        let has_revision = effect.contains_key("previous_revision_id");
        let has_witness = effect.contains_key("previous_content_witness");
        if has_revision != has_witness {
            return Err(invalid(format!(
                "legacy transaction {field} predecessor witness is incomplete"
            )));
        }
        let normalized = match operation {
            "append" | "replace" | "retire" | "supersede" | "clear" if has_revision => {
                "append_revision"
            }
            "append" => "append_new",
            "replace" | "retire" | "supersede" | "clear" => {
                return Err(invalid(format!(
                    "legacy transaction {field} {operation} effect lacks a predecessor"
                )));
            }
            _ => {
                return Err(invalid(format!(
                    "unknown legacy transaction effect operation {operation}"
                )));
            }
        };
        effect.insert(
            "operation".into(),
            serde_json::Value::String(normalized.into()),
        );
    }
    Ok(())
}

#[allow(clippy::too_many_lines)] // The legacy plan is checked as one exact provenance envelope.
fn validate_legacy_plan(plan: &IntentSetTransactionPlan) -> Result<(), MachineError> {
    if plan.schema_version != LEGACY_TRANSACTION_PLAN_SCHEMA_VERSION
        || plan.assertion_effects.is_empty()
        || plan.assertion_effects.len() > INTENT_SET_TRANSACTION_MAX_ASSERTION_EFFECTS
        || plan.correspondence_effects.len() > INTENT_SET_TRANSACTION_MAX_CORRESPONDENCE_EFFECTS
        || plan.affected_revision_ids.len() > INTENT_SET_TRANSACTION_MAX_AFFECTED_REVISIONS
        || plan.append_jsonl.is_empty()
        || !plan.append_jsonl.ends_with('\n')
        || plan.append_jsonl.len() > INTENT_SET_TRANSACTION_MAX_ENCODED_APPEND_BYTES
    {
        return Err(invalid(
            "legacy transaction plan shape or bounds are invalid",
        ));
    }
    if serde_json::to_vec(plan)
        .map_err(|error| internal(format!("encode legacy transaction plan: {error}")))?
        .len()
        > INTENT_SET_TRANSACTION_MAX_ENCODED_PLAN_BYTES
    {
        return Err(invalid(
            "legacy transaction plan exceeds encoded-byte bound",
        ));
    }
    let expected_revision_ids = plan
        .assertion_effects
        .iter()
        .map(|effect| effect.revision_id.to_string())
        .chain(
            plan.correspondence_effects
                .iter()
                .map(|effect| effect.revision_id.to_string()),
        )
        .collect::<BTreeSet<_>>();
    let affected_revision_ids = plan
        .affected_revision_ids
        .iter()
        .map(ToString::to_string)
        .collect::<BTreeSet<_>>();
    if expected_revision_ids.len() != plan.affected_revision_ids.len()
        || expected_revision_ids != affected_revision_ids
    {
        return Err(invalid(
            "legacy transaction affected revisions do not match its effects",
        ));
    }

    let records = plan
        .append_jsonl
        .lines()
        .map(|line| decode_v6_record(line).map_err(|error| invalid(error.to_string())))
        .collect::<Result<Vec<_>, _>>()?;
    let mut assertions = BTreeMap::new();
    let mut correspondences = BTreeMap::new();
    for record in records {
        match record {
            V6Record::PlannedAssertion(assertion) => {
                if assertions
                    .insert(
                        assertion.id.to_string(),
                        (
                            assertion.assertion_id.to_string(),
                            assertion.content_witness.to_string(),
                        ),
                    )
                    .is_some()
                {
                    return Err(invalid("legacy transaction append repeats a revision"));
                }
            }
            V6Record::Correspondence(correspondence) => {
                if correspondences
                    .insert(
                        correspondence.revision_id.to_string(),
                        (
                            correspondence.correspondence_id.to_string(),
                            correspondence.planned_assertion_id.to_string(),
                            correspondence.content_witness.to_string(),
                        ),
                    )
                    .is_some()
                {
                    return Err(invalid("legacy transaction append repeats a revision"));
                }
            }
            _ => {
                return Err(invalid(
                    "legacy transaction append has an unsupported record",
                ));
            }
        }
    }
    if assertions.len() != plan.assertion_effects.len()
        || correspondences.len() != plan.correspondence_effects.len()
    {
        return Err(invalid(
            "legacy transaction append does not exactly match its effects",
        ));
    }
    for effect in &plan.assertion_effects {
        if !matches!(
            effect.operation,
            IntentSetEffectOperation::AppendNew | IntentSetEffectOperation::AppendRevision
        ) || assertions.get(effect.revision_id.as_str())
            != Some(&(
                effect.assertion_id.to_string(),
                effect.revision_content_witness.to_string(),
            ))
        {
            return Err(invalid(
                "legacy transaction assertion effect does not match its append",
            ));
        }
    }
    for effect in &plan.correspondence_effects {
        if !matches!(
            effect.operation,
            IntentSetEffectOperation::AppendNew | IntentSetEffectOperation::AppendRevision
        ) || correspondences.get(effect.revision_id.as_str())
            != Some(&(
                effect.correspondence_id.to_string(),
                effect.planned_assertion_id.to_string(),
                effect.revision_content_witness.to_string(),
            ))
        {
            return Err(invalid(
                "legacy transaction correspondence effect does not match its append",
            ));
        }
    }
    validate_legacy_basis_append(plan)
}

fn validate_legacy_basis_append(plan: &IntentSetTransactionPlan) -> Result<(), MachineError> {
    if plan.basis_append_jsonl.is_empty() {
        if plan.basis_source_content_witness.is_some() {
            return Err(invalid("legacy transaction basis provenance is partial"));
        }
        return Ok(());
    }
    if plan.basis_source_content_witness.is_none() || !plan.basis_append_jsonl.ends_with('\n') {
        return Err(invalid("legacy transaction basis provenance is incomplete"));
    }
    let affected = plan
        .affected_revision_ids
        .iter()
        .map(ToString::to_string)
        .collect::<BTreeSet<_>>();
    let mut basis_ids = BTreeSet::new();
    for line in plan.basis_append_jsonl.lines() {
        let basis = decode_assertion_basis_record(line).map_err(invalid)?;
        if !affected.contains(basis.assertion_revision_id.as_str())
            || !basis_ids.insert(basis.id.to_string())
        {
            return Err(invalid(
                "legacy transaction basis append does not match affected revisions",
            ));
        }
    }
    Ok(())
}

fn validate_legacy_decision(decision: &IntentSetTransactionDecision) -> Result<(), MachineError> {
    if decision.schema_version != LEGACY_TRANSACTION_LEDGER_SCHEMA_VERSION
        || decision.reason.trim().is_empty()
        || decision.actor.as_str().is_empty()
        || !elements_schema::is_canonical_whole_second_utc_timestamp(decision.decided_at.as_str())
        || decision_witness(decision)? != decision.record_witness
    {
        return Err(invalid("invalid legacy transaction decision"));
    }
    Ok(())
}

fn validate_legacy_receipt(receipt: &IntentSetTransactionReceipt) -> Result<(), MachineError> {
    if receipt.schema_version != LEGACY_TRANSACTION_LEDGER_SCHEMA_VERSION
        || receipt.actor.as_str().is_empty()
        || !elements_schema::is_canonical_whole_second_utc_timestamp(receipt.applied_at.as_str())
        || receipt.assertion_revision_ids.is_empty()
            && receipt.correspondence_revision_ids.is_empty()
        || receipt.affected_revision_ids.len()
            != receipt.assertion_revision_ids.len() + receipt.correspondence_revision_ids.len()
        || receipt_witness(receipt)? != receipt.record_witness
    {
        return Err(invalid("invalid legacy transaction receipt"));
    }
    Ok(())
}

fn validate_raw_record_witness(
    raw: &serde_json::Value,
    witness_field: &str,
    domain: &[u8],
    replace_with_zero: bool,
) -> Result<(), MachineError> {
    let expected = raw
        .get(witness_field)
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| invalid(format!("legacy transaction {witness_field} is missing")))?;
    let mut projected = raw.clone();
    let object = projected
        .as_object_mut()
        .ok_or_else(|| invalid("legacy transaction witness record is not an object"))?;
    object.remove("record_type");
    if replace_with_zero {
        object.insert(
            witness_field.into(),
            serde_json::Value::String(format!("sha256:{}", "0".repeat(64))),
        );
    } else {
        object.remove(witness_field);
    }
    if hash_canonical(domain, &projected)?.as_str() != expected {
        return Err(invalid(format!(
            "legacy transaction {witness_field} does not match content"
        )));
    }
    Ok(())
}

fn validate_ledger_record(record: &IntentSetTransactionLedgerRecord) -> Result<(), MachineError> {
    validate_record_bound(record)?;
    match record {
        IntentSetTransactionLedgerRecord::Plan(plan) => validate_plan(plan),
        IntentSetTransactionLedgerRecord::Decision(decision) => validate_decision(decision),
        IntentSetTransactionLedgerRecord::Receipt(receipt) => validate_receipt(receipt),
    }
}

fn validate_receipt(receipt: &IntentSetTransactionReceipt) -> Result<(), MachineError> {
    if receipt.schema_version != INTENT_SET_TRANSACTION_LEDGER_SCHEMA_VERSION
        || receipt_witness(receipt)? != receipt.record_witness
        || receipt.assertion_revision_ids.is_empty()
            && receipt.correspondence_revision_ids.is_empty()
        || receipt.affected_revision_ids.len()
            != receipt.assertion_revision_ids.len() + receipt.correspondence_revision_ids.len()
    {
        return Err(invalid("invalid intent-set transaction receipt"));
    }
    validate_actor_time(&receipt.actor, &receipt.applied_at)?;
    validate_record_bound(&IntentSetTransactionLedgerRecord::Receipt(receipt.clone()))
}

fn append_record(
    path: &Path,
    record: &IntentSetTransactionLedgerRecord,
) -> Result<(), MachineError> {
    validate_record_bound(record)?;
    let mut bytes = match fs::read(path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == io::ErrorKind::NotFound => Vec::new(),
        Err(error) => return Err(io_error("read intent-set transaction ledger", path, &error)),
    };
    if !bytes.is_empty() && !bytes.ends_with(b"\n") {
        bytes.push(b'\n');
    }
    serde_json::to_writer(&mut bytes, record).map_err(|error| internal(error.to_string()))?;
    bytes.push(b'\n');
    crate::merge::write_file(path, &bytes)
}

fn find_committed_append(authority: &[u8], plan: &IntentSetTransactionPlan) -> Option<Vec<u8>> {
    let append = plan.append_jsonl.as_bytes();
    let start = authority
        .windows(append.len())
        .position(|window| window == append)?;
    if start > 0 && authority[start - 1] != b'\n' {
        return None;
    }
    let prefix = &authority[..start];
    let source = if bytes_witness(prefix) == plan.source_content_witness {
        prefix
    } else if prefix.ends_with(b"\n")
        && bytes_witness(&prefix[..prefix.len() - 1]) == plan.source_content_witness
    {
        &prefix[..prefix.len() - 1]
    } else {
        return None;
    };
    Some(append_to_source(source, append))
}

fn read_optional(path: &Path) -> Result<Vec<u8>, MachineError> {
    match fs::read(path) {
        Ok(bytes) => Ok(bytes),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(error) => Err(io_error("read intent-set authority", path, &error)),
    }
}

fn decode_records(bytes: &[u8], path: &Path) -> Result<Vec<V6Record>, MachineError> {
    let text = std::str::from_utf8(bytes)
        .map_err(|error| invalid(format!("{} is not UTF-8: {error}", path.display())))?;
    text.lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| {
            decode_v6_record(line)
                .map_err(|error| invalid(format!("decode {}: {error}", path.display())))
        })
        .collect()
}

fn decode_basis_records(
    bytes: &[u8],
) -> Result<Vec<elements_schema::AssertionBasisRecord>, MachineError> {
    let text = std::str::from_utf8(bytes)
        .map_err(|error| invalid(format!("bootstrap basis bytes are not UTF-8: {error}")))?;
    text.lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| decode_assertion_basis_record(line).map_err(invalid))
        .collect()
}

fn append_to_source(source: &[u8], append: &[u8]) -> Vec<u8> {
    let mut after = source.to_vec();
    if !after.is_empty() && !after.ends_with(b"\n") {
        after.push(b'\n');
    }
    after.extend_from_slice(append);
    after
}

fn bytes_witness(bytes: &[u8]) -> ContentWitness {
    let mut digest = Sha256::new();
    digest.update(bytes);
    ContentWitness::new(format!("sha256:{:x}", digest.finalize())).expect("sha256 witness")
}

fn zero_witness() -> ContentWitness {
    ContentWitness::new(format!("sha256:{}", "0".repeat(64))).expect("zero witness")
}

pub(crate) fn acquire_lock(path: &Path) -> Result<File, MachineError> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)
        .map_err(|error| io_error("create intent-set lock directory", parent, &error))?;
    let mut name = path.file_name().map_or_else(
        || "elements.lock".to_owned(),
        |name| name.to_string_lossy().into_owned(),
    );
    name.push_str(".lock");
    let lock_path = parent.join(name);
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&lock_path)
        .map_err(|error| io_error("open intent-set transaction lock", &lock_path, &error))?;
    file.lock()
        .map_err(|error| io_error("lock intent-set transaction", &lock_path, &error))?;
    Ok(file)
}

fn ledger_path(repository_root: &Path) -> PathBuf {
    repository_root.join(DEFAULT_INTENT_SET_TRANSACTION_LEDGER)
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
}

fn invalid(message: impl Into<String>) -> MachineError {
    MachineError::new(ErrorKind::InvalidInput, message, false)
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

#[cfg(test)]
mod tests {
    use std::sync::{Mutex, OnceLock};

    use super::*;
    use elements_schema::{
        ASSERTION_BASIS_SCHEMA_VERSION, ApplicabilityContext, AssertionBasis, AssertionBasisRecord,
        AssertionLifecycle, AssertionLifecycleDecision, AssertionLifecycleDecisionKind,
        ContentWitness, ImportedAssertionBasis, IntentSetAssertionEffect,
        PlannedArchitectureAssertion, PlannedAssertionTarget, ProjectId, V6Identity, V6Provenance,
        V6ProvenanceKind, compute_assertion_basis_witness, compute_v6_content_witness,
    };

    fn id(value: &str) -> V6Identity {
        V6Identity::new(value).unwrap()
    }

    fn test_lock() -> std::sync::MutexGuard<'static, ()> {
        static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
        LOCK.get_or_init(|| Mutex::new(())).lock().unwrap()
    }

    fn plan(root: &Path) -> IntentSetTransactionPlan {
        let mut assertion = PlannedArchitectureAssertion {
            schema_version: "elements.intent/4.0".into(),
            record_type: "planned_architecture_assertion".into(),
            id: id("revision:root"),
            assertion_id: id("assertion:root"),
            revision: 1,
            content_witness: ContentWitness::new(format!("sha256:{}", "0".repeat(64))).unwrap(),
            recorded_at: id("2026-08-12T12:00:00Z"),
            project_id: ProjectId::new("project:test").unwrap(),
            lifecycle: AssertionLifecycle::Proposed,
            applicability: serde_json::from_value::<ApplicabilityContext>(serde_json::json!({"project_id":"project:test","semantic_plane":"semantic"})).unwrap(),
            provenance: V6Provenance { kind: V6ProvenanceKind::Declared, actor: id("user:architect"), authority_witness: None },
            rationale: "root".into(),
            target: serde_json::from_value::<PlannedAssertionTarget>(serde_json::json!({"kind":"node","name":"root","element_kind":"semantic/package","direct_realization":"required"})).unwrap(),
            realization_work_refs: Vec::new(),
            lifecycle_decision: None,
        };
        assertion.content_witness =
            compute_v6_content_witness(&V6Record::PlannedAssertion(assertion.clone())).unwrap();
        let append = format!("{}\n", serde_json::to_string(&assertion).unwrap());
        let mut value = IntentSetTransactionPlan {
            schema_version: INTENT_SET_TRANSACTION_SCHEMA_VERSION.into(),
            operation: IntentSetTransactionOperation::AddRoot,
            source_content_witness: bytes_witness(b""),
            basis_source_content_witness: None,
            plan_digest: zero_witness(),
            assertion_effects: vec![IntentSetAssertionEffect {
                operation: IntentSetEffectOperation::AppendNew,
                assertion_id: assertion.assertion_id,
                previous_revision_id: None,
                previous_content_witness: None,
                revision_id: assertion.id,
                revision_content_witness: assertion.content_witness,
            }],
            correspondence_effects: Vec::new(),
            affected_revision_ids: vec![id("revision:root")],
            append_jsonl: append,
            basis_append_jsonl: String::new(),
        };
        value = finalize_plan(value).unwrap();
        assert!(
            root.join(DEFAULT_V6_AUTHORITY)
                .to_string_lossy()
                .ends_with("elements.v6.jsonl")
        );
        value
    }

    fn plan_with_correspondence(root: &Path) -> IntentSetTransactionPlan {
        let mut value = plan(root);
        let correspondence =
            include_str!("../../../testdata/specification-v6/wire-contracts.jsonl")
                .lines()
                .filter_map(|line| decode_v6_record(line).ok())
                .find_map(|record| match record {
                    V6Record::Correspondence(value) if value.revision == 1 => Some(value),
                    _ => None,
                })
                .unwrap();
        value.append_jsonl.push_str(
            &serde_json::to_string(&correspondence)
                .map(|encoded| format!("{encoded}\n"))
                .unwrap(),
        );
        value.correspondence_effects = vec![elements_schema::IntentSetCorrespondenceEffect {
            operation: IntentSetEffectOperation::AppendNew,
            correspondence_id: correspondence.correspondence_id,
            planned_assertion_id: correspondence.planned_assertion_id,
            previous_revision_id: None,
            previous_content_witness: None,
            revision_id: correspondence.revision_id.clone(),
            revision_content_witness: correspondence.content_witness,
        }];
        value.affected_revision_ids.push(correspondence.revision_id);
        value.affected_revision_ids.sort();
        finalize_plan(value).unwrap()
    }

    fn decision(
        kind: AssertionLifecycleDecisionKind,
        replacement_assertion_id: Option<&str>,
    ) -> AssertionLifecycleDecision {
        AssertionLifecycleDecision {
            kind,
            actor: id("user:reviewer"),
            authority_witness: ContentWitness::new(format!("sha256:{}", "a".repeat(64))).unwrap(),
            decided_at: id("2026-08-12T12:01:00Z"),
            rationale: id("reviewed lifecycle decision"),
            replacement_assertion_id: replacement_assertion_id.map(id),
        }
    }

    fn rehash_assertion(mut value: PlannedArchitectureAssertion) -> PlannedArchitectureAssertion {
        value.content_witness =
            compute_v6_content_witness(&V6Record::PlannedAssertion(value.clone())).unwrap();
        value
    }

    fn apply_transaction(
        root: &Path,
        plan: &IntentSetTransactionPlan,
        decided_at: &str,
        applied_at: &str,
    ) {
        retain_plan(root, plan).unwrap();
        record_decision(
            root,
            plan,
            IntentSetDecisionInput {
                decision: IntentSetDecisionDisposition::Accept,
                actor: id("user:architect"),
                reason: "reviewed mixed-version transaction".into(),
                decided_at: id(decided_at),
            },
        )
        .unwrap();
        apply_approved(
            root,
            plan,
            &IntentSetApplyInput {
                actor: id("user:architect"),
                applied_at: id(applied_at),
            },
        )
        .unwrap();
    }

    fn revision_plan(
        root: &Path,
        revision: u64,
        lifecycle: AssertionLifecycle,
        decision_kind: AssertionLifecycleDecisionKind,
    ) -> IntentSetTransactionPlan {
        let authority = root.join(DEFAULT_V6_AUTHORITY);
        let source = fs::read(&authority).unwrap();
        let previous = source
            .split(|byte| *byte == b'\n')
            .filter(|line| !line.is_empty())
            .filter_map(|line| std::str::from_utf8(line).ok())
            .filter_map(|line| decode_v6_record(line).ok())
            .filter_map(|record| match record {
                V6Record::PlannedAssertion(assertion) => Some(assertion),
                _ => None,
            })
            .next_back()
            .unwrap();
        let mut next = previous;
        next.id = id(&format!("revision:root:{revision}"));
        next.revision = revision;
        next.lifecycle = lifecycle;
        next.lifecycle_decision = Some(decision(decision_kind, None));
        next.recorded_at = id(&format!("2026-08-12T12:0{revision}:00Z"));
        let next = rehash_assertion(next);
        finalize_transaction(
            root,
            &IntentSetTransactionDraft {
                operation: IntentSetTransactionOperation::Replace,
                source,
                append_records: vec![V6Record::PlannedAssertion(next)],
                basis_source: None,
                basis_records: Vec::new(),
            },
        )
        .unwrap()
    }

    fn set_raw_witness(
        record: &mut serde_json::Value,
        field: &str,
        domain: &[u8],
        replace_with_zero: bool,
    ) -> String {
        let mut projected = record.clone();
        let object = projected.as_object_mut().unwrap();
        object.remove("record_type");
        if replace_with_zero {
            object.insert(
                field.into(),
                serde_json::Value::String(format!("sha256:{}", "0".repeat(64))),
            );
        } else {
            object.remove(field);
        }
        let witness = hash_canonical(domain, &projected).unwrap().to_string();
        record[field] = serde_json::Value::String(witness.clone());
        witness
    }

    fn encode_raw_records(records: &[serde_json::Value]) -> String {
        let mut bytes = Vec::new();
        for record in records {
            serde_json::to_writer(&mut bytes, record).unwrap();
            bytes.push(b'\n');
        }
        String::from_utf8(bytes).unwrap()
    }

    fn rewrite_completed_transactions_as_legacy(root: &Path, revision_operations: &[&str]) {
        let path = ledger_path(root);
        let mut records = fs::read_to_string(&path)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
            .collect::<Vec<_>>();
        assert_eq!(records.len(), revision_operations.len() * 3);
        for (index, records) in records.chunks_exact_mut(3).enumerate() {
            let [plan, decision, receipt] = records else {
                unreachable!()
            };
            plan["schema_version"] =
                serde_json::Value::String(LEGACY_TRANSACTION_PLAN_SCHEMA_VERSION.into());
            for field in ["assertion_effects", "correspondence_effects"] {
                for effect in plan[field].as_array_mut().unwrap() {
                    let operation = match effect["operation"].as_str().unwrap() {
                        "append_new" => "append",
                        "append_revision" => revision_operations[index],
                        unexpected => panic!("unexpected current operation {unexpected}"),
                    };
                    effect["operation"] = serde_json::Value::String(operation.into());
                }
            }
            let plan_digest = set_raw_witness(
                plan,
                "plan_digest",
                b"elements.intent-set-transaction-plan/1\0",
                true,
            );

            decision["schema_version"] =
                serde_json::Value::String(LEGACY_TRANSACTION_LEDGER_SCHEMA_VERSION.into());
            decision["plan_digest"] = serde_json::Value::String(plan_digest.clone());
            let decision_witness = set_raw_witness(
                decision,
                "record_witness",
                b"elements.intent-set-transaction-decision/1\0",
                false,
            );

            receipt["schema_version"] =
                serde_json::Value::String(LEGACY_TRANSACTION_LEDGER_SCHEMA_VERSION.into());
            receipt["plan_digest"] = serde_json::Value::String(plan_digest);
            receipt["decision_witness"] = serde_json::Value::String(decision_witness);
            set_raw_witness(
                receipt,
                "record_witness",
                b"elements.intent-set-transaction-receipt/1\0",
                false,
            );
        }
        let bytes = encode_raw_records(&records);
        fs::write(path, bytes).unwrap();
    }

    #[test]
    fn legacy_effect_normalization_covers_the_closed_v1_vocabulary() {
        let mut value = serde_json::json!({
            "effects": [
                {"operation": "append"},
                {"operation": "append", "previous_revision_id": "revision:1", "previous_content_witness": "sha256:prior"},
                {"operation": "replace", "previous_revision_id": "revision:1", "previous_content_witness": "sha256:prior"},
                {"operation": "retire", "previous_revision_id": "revision:1", "previous_content_witness": "sha256:prior"},
                {"operation": "supersede", "previous_revision_id": "revision:1", "previous_content_witness": "sha256:prior"},
                {"operation": "clear", "previous_revision_id": "revision:1", "previous_content_witness": "sha256:prior"}
            ]
        });

        normalize_legacy_effects(value.as_object_mut().unwrap(), "effects").unwrap();

        assert_eq!(
            value["effects"]
                .as_array()
                .unwrap()
                .iter()
                .map(|effect| effect["operation"].as_str().unwrap())
                .collect::<Vec<_>>(),
            [
                "append_new",
                "append_revision",
                "append_revision",
                "append_revision",
                "append_revision",
                "append_revision",
            ]
        );
        for malformed in [
            serde_json::json!({"effects": [{"operation": "invented"}]}),
            serde_json::json!({"effects": [{"operation": "replace"}]}),
            serde_json::json!({"effects": [{"operation": "append", "previous_revision_id": "revision:1"}]}),
        ] {
            let mut malformed = malformed;
            assert!(
                normalize_legacy_effects(malformed.as_object_mut().unwrap(), "effects").is_err()
            );
        }
    }

    #[test]
    fn witnessed_v1_history_allows_a_complete_v2_transaction_without_rewriting_history() {
        let _lock = test_lock();
        let root = tempfile::tempdir().unwrap();
        let first = plan(root.path());
        apply_transaction(
            root.path(),
            &first,
            "2026-08-12T12:01:00Z",
            "2026-08-12T12:02:00Z",
        );
        let second = revision_plan(
            root.path(),
            2,
            AssertionLifecycle::Accepted,
            AssertionLifecycleDecisionKind::Acceptance,
        );
        apply_transaction(
            root.path(),
            &second,
            "2026-08-12T12:03:00Z",
            "2026-08-12T12:04:00Z",
        );
        rewrite_completed_transactions_as_legacy(root.path(), &["append", "replace"]);
        let ledger = ledger_path(root.path());
        let legacy_bytes = fs::read(&ledger).unwrap();

        let legacy_audit = audit(root.path()).unwrap();
        assert_eq!(legacy_audit.plan_count, 2);
        assert_eq!(legacy_audit.decision_count, 2);
        assert_eq!(legacy_audit.receipt_count, 2);
        assert_eq!(fs::read(&ledger).unwrap(), legacy_bytes);

        let third = revision_plan(
            root.path(),
            3,
            AssertionLifecycle::Withdrawn,
            AssertionLifecycleDecisionKind::Withdrawal,
        );
        assert_eq!(retain_plan(root.path(), &third).unwrap(), "retained");
        assert_eq!(
            retained_plan(root.path(), &third.plan_digest).unwrap(),
            third
        );
        record_decision(
            root.path(),
            &third,
            IntentSetDecisionInput {
                decision: IntentSetDecisionDisposition::Accept,
                actor: id("user:architect"),
                reason: "reviewed current transaction over witnessed history".into(),
                decided_at: id("2026-08-12T12:05:00Z"),
            },
        )
        .unwrap();
        let applied = apply_approved(
            root.path(),
            &third,
            &IntentSetApplyInput {
                actor: id("user:architect"),
                applied_at: id("2026-08-12T12:06:00Z"),
            },
        )
        .unwrap();
        let retry = apply_approved(
            root.path(),
            &third,
            &IntentSetApplyInput {
                actor: id("user:architect"),
                applied_at: id("2026-08-12T12:06:00Z"),
            },
        )
        .unwrap();
        assert_eq!(applied.status, "applied");
        assert_eq!(retry.status, "already_applied");
        assert_eq!(retry.receipt, applied.receipt);

        let mixed_bytes = fs::read(&ledger).unwrap();
        assert!(mixed_bytes.starts_with(&legacy_bytes));
        let mixed_audit = audit(root.path()).unwrap();
        assert_eq!(mixed_audit.plan_count, 3);
        assert_eq!(mixed_audit.decision_count, 3);
        assert_eq!(mixed_audit.receipt_count, 3);
        let IntentSetTransactionLedgerRecord::Plan(current_plan) = &mixed_audit.records[6] else {
            panic!("seventh mixed-ledger record must be the current plan");
        };
        assert_eq!(
            current_plan.schema_version,
            INTENT_SET_TRANSACTION_SCHEMA_VERSION
        );
    }

    #[test]
    fn mixed_ledger_reader_rejects_forged_and_unknown_legacy_records() {
        let _lock = test_lock();
        let root = tempfile::tempdir().unwrap();
        let first = plan(root.path());
        apply_transaction(
            root.path(),
            &first,
            "2026-08-12T12:01:00Z",
            "2026-08-12T12:02:00Z",
        );
        rewrite_completed_transactions_as_legacy(root.path(), &["append"]);
        let path = ledger_path(root.path());
        let mut records = fs::read_to_string(&path)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
            .collect::<Vec<_>>();
        records[0]["operation"] = serde_json::Value::String("replace".into());
        fs::write(&path, encode_raw_records(&records)).unwrap();

        let error = audit(root.path()).unwrap_err();
        assert!(error.message.contains("plan_digest does not match content"));
        let unknown = serde_json::json!({
            "record_type": "plan",
            "schema_version": "elements.intent_set_transaction_plan/0.9"
        });
        let error = decode_ledger_record(&serde_json::to_string(&unknown).unwrap()).unwrap_err();
        assert!(
            error
                .message
                .contains("unsupported intent-set transaction schema")
        );

        let lineage_root = tempfile::tempdir().unwrap();
        let first = plan(lineage_root.path());
        apply_transaction(
            lineage_root.path(),
            &first,
            "2026-08-12T12:01:00Z",
            "2026-08-12T12:02:00Z",
        );
        rewrite_completed_transactions_as_legacy(lineage_root.path(), &["append"]);
        let lineage_path = ledger_path(lineage_root.path());
        let mut records = fs::read_to_string(&lineage_path)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
            .collect::<Vec<_>>();
        records[2]["decision_witness"] =
            serde_json::Value::String(format!("sha256:{}", "f".repeat(64)));
        set_raw_witness(
            &mut records[2],
            "record_witness",
            b"elements.intent-set-transaction-receipt/1\0",
            false,
        );
        let broken_bytes = encode_raw_records(&records);
        fs::write(&lineage_path, &broken_bytes).unwrap();
        let candidate = revision_plan(
            lineage_root.path(),
            2,
            AssertionLifecycle::Accepted,
            AssertionLifecycleDecisionKind::Acceptance,
        );

        let error = retain_plan(lineage_root.path(), &candidate).unwrap_err();
        assert_eq!(error.kind, ErrorKind::Conflict);
        assert!(
            error
                .message
                .contains("receipt lacks exact plan or decision")
        );
        assert_eq!(fs::read_to_string(lineage_path).unwrap(), broken_bytes);
    }

    fn malformed_history_fixture() -> (tempfile::TempDir, IntentSetTransactionPlan) {
        let root = tempfile::tempdir().unwrap();
        let mut source_plan = plan(root.path());
        let V6Record::PlannedAssertion(proposed) =
            decode_v6_record(source_plan.append_jsonl.trim()).unwrap()
        else {
            unreachable!("test plan must append an assertion");
        };
        let mut accepted = proposed.clone();
        accepted.lifecycle = AssertionLifecycle::Accepted;
        accepted.lifecycle_decision =
            Some(decision(AssertionLifecycleDecisionKind::Acceptance, None));
        let accepted = rehash_assertion(accepted);

        let mut superseded = accepted.clone();
        superseded.id = id("revision:root:2");
        superseded.revision = 2;
        superseded.lifecycle = AssertionLifecycle::Superseded;
        superseded.lifecycle_decision = Some(decision(
            AssertionLifecycleDecisionKind::Supersession,
            Some("assertion:replacement"),
        ));
        let superseded = rehash_assertion(superseded);

        let mut reopened = accepted.clone();
        reopened.id = id("revision:root:3");
        reopened.revision = 3;
        reopened.lifecycle = AssertionLifecycle::Accepted;
        reopened.lifecycle_decision =
            Some(decision(AssertionLifecycleDecisionKind::Acceptance, None));
        let reopened = rehash_assertion(reopened);

        let source = format!(
            "{}\n{}\n",
            serde_json::to_string(&accepted).unwrap(),
            serde_json::to_string(&superseded).unwrap()
        )
        .into_bytes();
        let authority = root.path().join(DEFAULT_V6_AUTHORITY);
        fs::create_dir_all(authority.parent().unwrap()).unwrap();
        fs::write(&authority, &source).unwrap();

        let basis_authority = root.path().join(DEFAULT_ASSERTION_BASIS_STORE);
        fs::write(&basis_authority, b"").unwrap();
        let mut basis = AssertionBasisRecord {
            schema_version: ASSERTION_BASIS_SCHEMA_VERSION.into(),
            record_type: "assertion_basis".into(),
            id: id("basis:root:3"),
            assertion_id: reopened.assertion_id.clone(),
            assertion_revision_id: reopened.id.clone(),
            content_witness: zero_witness(),
            recorded_at: id("2026-08-12T12:01:00Z"),
            basis: AssertionBasis::Imported(ImportedAssertionBasis {
                upstream_repository: id("repository:regression"),
                upstream_revision: id("revision:upstream"),
                upstream_identity: Some(id("assertion:upstream")),
                import_policy_id: id("policy:regression"),
                imported_at: id("2026-08-12T12:01:00Z"),
            }),
        };
        basis.content_witness = compute_assertion_basis_witness(&basis).unwrap();

        source_plan.operation = IntentSetTransactionOperation::AsBuiltAddition;
        source_plan.source_content_witness = bytes_witness(&source);
        source_plan.basis_source_content_witness = Some(bytes_witness(b""));
        source_plan.append_jsonl = format!("{}\n", serde_json::to_string(&reopened).unwrap());
        source_plan.basis_append_jsonl = format!("{}\n", serde_json::to_string(&basis).unwrap());
        source_plan.assertion_effects = vec![IntentSetAssertionEffect {
            operation: IntentSetEffectOperation::AppendRevision,
            assertion_id: accepted.assertion_id,
            previous_revision_id: Some(superseded.id.clone()),
            previous_content_witness: Some(superseded.content_witness.clone()),
            revision_id: reopened.id.clone(),
            revision_content_witness: reopened.content_witness,
        }];
        source_plan.affected_revision_ids = vec![reopened.id];
        source_plan.affected_revision_ids.sort();
        source_plan.plan_digest = zero_witness();
        source_plan.plan_digest = plan_digest(&source_plan).unwrap();

        let error = validate_prospective(root.path(), &source, source_plan.append_jsonl.as_bytes())
            .unwrap_err();
        assert!(
            error.message.contains("planned assertion history")
                || error.message.contains("illegal lifecycle transition")
        );
        (root, source_plan)
    }

    fn accepted_decision_for(plan: &IntentSetTransactionPlan) -> IntentSetTransactionDecision {
        let mut decision = IntentSetTransactionDecision {
            schema_version: INTENT_SET_TRANSACTION_LEDGER_SCHEMA_VERSION.into(),
            decision: IntentSetDecisionDisposition::Accept,
            actor: id("user:architect"),
            reason: "reviewed".into(),
            decided_at: id("2026-08-12T12:01:00Z"),
            plan_digest: plan.plan_digest.clone(),
            source_content_witness: plan.source_content_witness.clone(),
            record_witness: zero_witness(),
        };
        decision.record_witness = decision_witness(&decision).unwrap();
        decision
    }

    #[test]
    fn rejects_malformed_retained_assertion_history_at_every_gate_before_writes() {
        let _lock = test_lock();
        for phase in ["retain", "decision", "apply"] {
            let (root, plan) = malformed_history_fixture();
            let authority = root.path().join(DEFAULT_V6_AUTHORITY);
            let basis_authority = root.path().join(DEFAULT_ASSERTION_BASIS_STORE);
            let ledger = ledger_path(root.path());
            if phase != "retain" {
                append_record(
                    &ledger,
                    &IntentSetTransactionLedgerRecord::Plan(Box::new(plan.clone())),
                )
                .unwrap();
            }
            if phase == "apply" {
                let decision = accepted_decision_for(&plan);
                append_record(
                    &ledger,
                    &IntentSetTransactionLedgerRecord::Decision(decision),
                )
                .unwrap();
            }
            let authority_before = fs::read(&authority).unwrap();
            let basis_before = fs::read(&basis_authority).unwrap();
            let ledger_before = fs::read(&ledger).unwrap_or_default();

            let error = match phase {
                "retain" => retain_plan(root.path(), &plan).unwrap_err(),
                "decision" => record_decision(
                    root.path(),
                    &plan,
                    IntentSetDecisionInput {
                        decision: IntentSetDecisionDisposition::Accept,
                        actor: id("user:architect"),
                        reason: "reviewed".into(),
                        decided_at: id("2026-08-12T12:01:00Z"),
                    },
                )
                .unwrap_err(),
                "apply" => apply_approved(
                    root.path(),
                    &plan,
                    &IntentSetApplyInput {
                        actor: id("user:architect"),
                        applied_at: id("2026-08-12T12:02:00Z"),
                    },
                )
                .unwrap_err(),
                _ => unreachable!(),
            };
            assert_eq!(error.kind, ErrorKind::InvalidInput, "phase {phase}");
            assert!(
                error
                    .message
                    .contains("duplicate intent-set assertion effect")
                    || error.message.contains("planned assertion history")
                    || error.message.contains("illegal lifecycle transition"),
                "phase {phase}: {}",
                error.message
            );
            assert_eq!(fs::read(&authority).unwrap(), authority_before);
            assert_eq!(fs::read(&basis_authority).unwrap(), basis_before);
            assert_eq!(fs::read(&ledger).unwrap_or_default(), ledger_before);
            assert_eq!(
                bytes_witness(&authority_before),
                plan.source_content_witness
            );
            assert_eq!(
                bytes_witness(&basis_before),
                plan.basis_source_content_witness.unwrap()
            );
        }
    }

    #[test]
    fn rejects_duplicate_assertion_effects_across_storage_operations() {
        let root = tempfile::tempdir().unwrap();
        let mut plan = plan(root.path());
        let mut duplicate = plan.assertion_effects[0].clone();
        duplicate.operation = IntentSetEffectOperation::AppendRevision;
        duplicate.previous_revision_id = Some(id("revision:root:previous"));
        duplicate.previous_content_witness =
            Some(ContentWitness::new(format!("sha256:{}", "a".repeat(64))).unwrap());
        duplicate.revision_id = id("revision:root:2");
        plan.assertion_effects.push(duplicate);
        plan.affected_revision_ids.push(id("revision:root:2"));
        plan.affected_revision_ids.sort();

        let error = validate_effects_and_append(&plan).unwrap_err();

        assert!(
            error
                .message
                .contains("duplicate intent-set assertion effect")
        );
    }

    #[test]
    fn requires_review_and_applies_one_exact_authority_transition() {
        let _lock = test_lock();
        let root = tempfile::tempdir().unwrap();
        let plan = plan(root.path());
        retain_plan(root.path(), &plan).unwrap();
        let actor = id("user:architect");
        let accepted = record_decision(
            root.path(),
            &plan,
            IntentSetDecisionInput {
                decision: IntentSetDecisionDisposition::Accept,
                actor: actor.clone(),
                reason: "reviewed complete effect manifest".into(),
                decided_at: id("2026-08-12T12:01:00Z"),
            },
        )
        .unwrap();
        let applied = apply_approved(
            root.path(),
            &plan,
            &IntentSetApplyInput {
                actor,
                applied_at: id("2026-08-12T12:02:00Z"),
            },
        )
        .unwrap();
        assert_eq!(accepted.status, "recorded");
        assert_eq!(applied.status, "applied");
        let retry = apply_approved(
            root.path(),
            &plan,
            &IntentSetApplyInput {
                actor: id("user:architect"),
                applied_at: id("2026-08-12T12:02:00Z"),
            },
        )
        .unwrap();
        assert_eq!(retry.status, "already_applied");
        assert_eq!(retry.receipt, applied.receipt);
        assert_eq!(audit(root.path()).unwrap().receipt_count, 1);
    }

    #[test]
    fn rejects_assertion_effect_with_mismatched_assertion_identity() {
        let root = tempfile::tempdir().unwrap();
        let mut plan = plan(root.path());
        plan.assertion_effects[0].assertion_id = id("assertion:not-the-appended-root");

        let error = finalize_plan(plan).unwrap_err();

        assert!(error.message.contains("append semantics"));
    }

    #[test]
    fn rejects_assertion_effect_with_mismatched_operation_semantics() {
        let root = tempfile::tempdir().unwrap();
        let mut plan = plan(root.path());
        plan.assertion_effects[0].operation = IntentSetEffectOperation::AppendRevision;
        plan.assertion_effects[0].previous_revision_id = Some(id("revision:root:previous"));
        plan.assertion_effects[0].previous_content_witness =
            Some(ContentWitness::new(format!("sha256:{}", "a".repeat(64))).unwrap());

        let error = finalize_plan(plan).unwrap_err();

        assert!(error.message.contains("append semantics"));
    }

    #[test]
    fn rejects_correspondence_effect_with_mismatched_correspondence_identity() {
        let root = tempfile::tempdir().unwrap();
        let mut plan = plan_with_correspondence(root.path());
        plan.correspondence_effects[0].correspondence_id =
            id("correspondence:not-the-appended-record");

        let error = finalize_plan(plan).unwrap_err();

        assert!(error.message.contains("append semantics"));
    }

    #[test]
    fn rejected_and_stale_plans_leave_authority_and_ledger_unchanged() {
        let _lock = test_lock();
        let root = tempfile::tempdir().unwrap();
        let plan = plan(root.path());
        retain_plan(root.path(), &plan).unwrap();
        let before = fs::read(root.path().join(DEFAULT_V6_AUTHORITY)).unwrap_or_default();
        let response = record_decision(
            root.path(),
            &plan,
            IntentSetDecisionInput {
                decision: IntentSetDecisionDisposition::Reject,
                actor: id("user:architect"),
                reason: "not ready".into(),
                decided_at: id("2026-08-12T12:01:00Z"),
            },
        )
        .unwrap();
        assert_eq!(response.status, "recorded");
        let error = apply_approved(
            root.path(),
            &plan,
            &IntentSetApplyInput {
                actor: id("user:architect"),
                applied_at: id("2026-08-12T12:02:00Z"),
            },
        )
        .unwrap_err();
        assert_eq!(error.kind, ErrorKind::Conflict);
        assert_eq!(
            fs::read(root.path().join(DEFAULT_V6_AUTHORITY)).unwrap_or_default(),
            before
        );
        assert!(
            fs::read_to_string(root.path().join(DEFAULT_INTENT_SET_TRANSACTION_LEDGER))
                .unwrap()
                .lines()
                .count()
                >= 2
        );
    }

    #[test]
    fn typed_finalizer_rejects_duplicate_stable_ids_and_revision_gaps() {
        let root = tempfile::tempdir().unwrap();
        let seed = plan(root.path());
        let V6Record::PlannedAssertion(first) = decode_v6_record(seed.append_jsonl.trim()).unwrap()
        else {
            unreachable!()
        };
        let mut duplicate = first.clone();
        duplicate.id = id("revision:root:duplicate");
        duplicate.content_witness = zero_witness();
        duplicate = rehash_assertion(duplicate);
        let duplicate_error = finalize_transaction(
            root.path(),
            &IntentSetTransactionDraft {
                operation: IntentSetTransactionOperation::AddRoot,
                source: Vec::new(),
                append_records: vec![
                    V6Record::PlannedAssertion(first.clone()),
                    V6Record::PlannedAssertion(duplicate),
                ],
                basis_source: None,
                basis_records: Vec::new(),
            },
        )
        .unwrap_err();
        assert!(
            duplicate_error
                .message
                .contains("duplicate assertion identity")
        );

        let source = format!("{}\n", serde_json::to_string(&first).unwrap()).into_bytes();
        let authority = root.path().join(DEFAULT_V6_AUTHORITY);
        fs::create_dir_all(authority.parent().unwrap()).unwrap();
        fs::write(&authority, &source).unwrap();
        let mut gap = first;
        gap.id = id("revision:root:3");
        gap.revision = 3;
        gap.content_witness = zero_witness();
        gap = rehash_assertion(gap);
        let gap_error = finalize_transaction(
            root.path(),
            &IntentSetTransactionDraft {
                operation: IntentSetTransactionOperation::Replace,
                source,
                append_records: vec![V6Record::PlannedAssertion(gap)],
                basis_source: None,
                basis_records: Vec::new(),
            },
        )
        .unwrap_err();
        assert!(gap_error.message.contains("revision is not contiguous"));
    }

    #[test]
    fn predecessor_and_accepting_actor_mismatches_are_rejected() {
        let _lock = test_lock();
        let root = tempfile::tempdir().unwrap();
        let seed = plan(root.path());
        let V6Record::PlannedAssertion(proposed) =
            decode_v6_record(seed.append_jsonl.trim()).unwrap()
        else {
            unreachable!()
        };
        let source = format!("{}\n", serde_json::to_string(&proposed).unwrap()).into_bytes();
        let authority = root.path().join(DEFAULT_V6_AUTHORITY);
        fs::create_dir_all(authority.parent().unwrap()).unwrap();
        fs::write(&authority, &source).unwrap();
        let mut accepted = proposed.clone();
        accepted.id = id("revision:root:2");
        accepted.revision = 2;
        accepted.lifecycle = AssertionLifecycle::Accepted;
        accepted.lifecycle_decision =
            Some(decision(AssertionLifecycleDecisionKind::Acceptance, None));
        accepted.content_witness = zero_witness();
        accepted = rehash_assertion(accepted);
        let plan = finalize_transaction(
            root.path(),
            &IntentSetTransactionDraft {
                operation: IntentSetTransactionOperation::Replace,
                source: source.clone(),
                append_records: vec![V6Record::PlannedAssertion(accepted)],
                basis_source: None,
                basis_records: Vec::new(),
            },
        )
        .unwrap();

        let mut stale = plan.clone();
        stale.assertion_effects[0].previous_content_witness =
            Some(ContentWitness::new(format!("sha256:{}", "f".repeat(64))).unwrap());
        let stale = finalize_plan(stale).unwrap();
        let error = validate_effect_predecessors(&source, &authority, &stale).unwrap_err();
        assert_eq!(error.kind, ErrorKind::StaleState);

        retain_plan(root.path(), &plan).unwrap();
        record_decision(
            root.path(),
            &plan,
            IntentSetDecisionInput {
                decision: IntentSetDecisionDisposition::Accept,
                actor: id("user:architect"),
                reason: "reviewed".into(),
                decided_at: id("2026-08-12T12:01:00Z"),
            },
        )
        .unwrap();
        let actor_error = apply_approved(
            root.path(),
            &plan,
            &IntentSetApplyInput {
                actor: id("user:different-architect"),
                applied_at: id("2026-08-12T12:02:00Z"),
            },
        )
        .unwrap_err();
        assert_eq!(actor_error.kind, ErrorKind::Conflict);
        assert!(actor_error.message.contains("accepting actor"));
    }

    #[test]
    fn recovers_a_receipt_after_authority_commit() {
        let _lock = test_lock();
        let root = tempfile::tempdir().unwrap();
        let plan = plan(root.path());
        retain_plan(root.path(), &plan).unwrap();
        record_decision(
            root.path(),
            &plan,
            IntentSetDecisionInput {
                decision: IntentSetDecisionDisposition::Accept,
                actor: id("user:architect"),
                reason: "reviewed".into(),
                decided_at: id("2026-08-12T12:01:00Z"),
            },
        )
        .unwrap();
        SIMULATE_RECEIPT_WRITE_FAILURE.store(true, Ordering::Release);
        assert!(
            apply_approved(
                root.path(),
                &plan,
                &IntentSetApplyInput {
                    actor: id("user:architect"),
                    applied_at: id("2026-08-12T12:02:00Z")
                }
            )
            .is_err()
        );
        let recovered = apply_approved(
            root.path(),
            &plan,
            &IntentSetApplyInput {
                actor: id("user:architect"),
                applied_at: id("2026-08-12T12:02:00Z"),
            },
        )
        .unwrap();
        assert_eq!(recovered.status, "recovered_receipt");
        let retry = apply_approved(
            root.path(),
            &plan,
            &IntentSetApplyInput {
                actor: id("user:architect"),
                applied_at: id("2026-08-12T12:02:00Z"),
            },
        )
        .unwrap();
        assert_eq!(retry.receipt, recovered.receipt);
    }
}
