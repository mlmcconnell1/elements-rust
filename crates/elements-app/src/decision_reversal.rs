//! Reviewed, append-only compensation of one exact automation decision bundle.
//!
//! Reversal never rewrites source history or invokes Git. It analyzes exact
//! retained decision/receipt witnesses, delegates compensating writes to the
//! policy-bound executor, and appends its own cross-bundle receipt.

use std::{
    ffi::OsString,
    fs::{self, File, OpenOptions},
    io,
    path::{Path, PathBuf},
};

use elements_core::planned_assertions::{ApplicabilityMatch, match_applicability};
use elements_schema::{
    ApplicabilityContext, AssertionEndpoint, AssertionLifecycle, AutomationReviewDecision,
    ContentWitness, PlannedArchitectureAssertion, PlannedAssertionTarget, V6Identity, V6Record,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{
    ErrorKind, MachineError,
    automation_executor::{
        CanonicalExecutorMutation, ExecutorCancellation, ExecutorDelegationRevalidator,
        ExecutorState, PreparedExecutorRun, execute_executor_run_with_delegation,
    },
    change_ledger::DEFAULT_CHANGE_LEDGER,
    change_provider::{DEFAULT_V6_RECORDS, LoadedV6WorkflowDataset, load_v6_workflow_dataset},
    decision_ledger::{
        DecisionBundleRevision, DecisionLedgerRecord, DecisionLedgerRecordWitness,
        ExecutionReceiptRevision, OperationResultOutcome, RecordedDecisionLeaf,
        RecordedValidationObservation, load as load_decision_ledger,
    },
    planned_assertion_workflow::{
        DEFAULT_PLANNED_ASSERTION_STORE, apply_preview_with_options, current,
        revision_for_source_witness,
    },
};

/// Repository-local append-only reversal result stream.
pub const DEFAULT_REVERSAL_LEDGER: &str = ".elements/elements.automation-reversals.jsonl";
/// Versioned reversal preview and receipt contract.
pub const REVERSAL_SCHEMA_VERSION: &str = "elements.automation_reversal/1.0";
/// Hard reversal-ledger byte bound.
pub const MAX_REVERSAL_LEDGER_BYTES: usize = 32 * 1024 * 1024;
/// Hard reversal-ledger record bound.
pub const MAX_REVERSAL_LEDGER_RECORDS: usize = 16_384;

/// Stable reversal workflow states.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ReversalState {
    AwaitingReview,
    Blocked,
    Approved,
    Recoverable,
    Failed,
    Applied,
}

/// Kind of exact evidence that may be affected by a reversal.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ReversalDependencyKind {
    NewerAssertionRevision,
    RelationshipAssertion,
    PlacementAssertion,
    CardinalityAssertion,
    Correspondence,
    Reconciliation,
    ChangeEvidence,
}

/// Exact dependent or newer evidence discovered during preview.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ReversalDependency {
    pub kind: ReversalDependencyKind,
    pub stable_id: String,
    pub revision_id: String,
    pub content_witness: ContentWitness,
}

/// Non-authoritative Git handoff information. No command is retained or run.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ReversalGitAdvisory {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repository: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub commit: Option<String>,
    pub artifact_paths: Vec<String>,
    pub note: String,
}

/// Current planned assertion selected for compensation.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ReversalTarget {
    pub assertion_id: String,
    pub original_revision_id: String,
    pub current_revision_id: String,
    pub current_content_witness: ContentWitness,
    pub current_lifecycle: AssertionLifecycle,
    pub current_applicability: ApplicabilityMatch,
    pub proposed_revision_id: String,
    pub proposed_lifecycle: AssertionLifecycle,
}

/// Inputs for a mutation-free reversal preview.
pub struct ReversalPrepareRequest<'a> {
    pub reversal_id: &'a V6Identity,
    pub repository_root: &'a Path,
    pub decision_ledger_path: &'a Path,
    pub original_decision_bundle: &'a DecisionLedgerRecordWitness,
    pub original_receipt: &'a DecisionLedgerRecordWitness,
    pub compensation: &'a PreparedExecutorRun,
    pub applicability: &'a ApplicabilityContext,
    pub rationale_code: &'a V6Identity,
    pub rationale: &'a str,
    pub git_advisory: Option<&'a ReversalGitAdvisory>,
}

/// Inputs for dry-running or applying one exact sealed reversal.
pub struct ReversalApplyRequest<'a> {
    pub repository_root: &'a Path,
    pub decision_ledger_path: &'a Path,
    pub executor_journal_path: &'a Path,
    pub reversal_ledger_path: &'a Path,
    pub preview: &'a ReversalPreview,
    pub applicability: &'a ApplicabilityContext,
    pub revalidator: Option<&'a dyn ExecutorDelegationRevalidator>,
    pub dry_run: bool,
}

/// Exact retained-result lookup used by transport adapters before rebuilding a
/// preview from repository state that a successful reversal intentionally
/// changed.
pub(crate) struct RetainedReversalQuery<'a> {
    pub ledger_path: &'a Path,
    pub reversal_id: &'a V6Identity,
    pub preview_witness: &'a ContentWitness,
    pub original_decision_bundle: &'a DecisionLedgerRecordWitness,
    pub original_receipt: &'a DecisionLedgerRecordWitness,
    pub compensating_decision_bundle: &'a DecisionLedgerRecordWitness,
    pub proposer: &'a crate::decision_ledger::RecordedAttribution,
    pub reviewers: &'a [crate::decision_ledger::RecordedReview],
    pub applier: Option<&'a crate::decision_ledger::RecordedAttribution>,
    pub rationale_code: &'a V6Identity,
    pub rationale: &'a str,
    pub git_advisory: Option<&'a ReversalGitAdvisory>,
}

/// Sealed exact reversal preview.
#[derive(Clone, Debug, Serialize)]
pub struct ReversalPreview {
    pub reversal_id: V6Identity,
    pub original_decision_bundle: DecisionLedgerRecordWitness,
    pub original_receipt: DecisionLedgerRecordWitness,
    pub decisions: Vec<RecordedDecisionLeaf>,
    pub original_outcomes: Vec<OperationResultOutcome>,
    pub target: ReversalTarget,
    pub dependencies: Vec<ReversalDependency>,
    pub conflicts: Vec<String>,
    pub proposed_operation_witness: ContentWitness,
    pub proposed_mutation_digest: ContentWitness,
    pub compensating_decision_bundle: DecisionLedgerRecordWitness,
    pub state_before: ContentWitness,
    pub architecture_context_witness: ContentWitness,
    pub architecture_authority_path: String,
    pub decision_records_before: Vec<DecisionLedgerRecordWitness>,
    pub non_intent_state_before: ContentWitness,
    pub intent_state_before: ContentWitness,
    pub remaining_exceptions: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub git_advisory: Option<ReversalGitAdvisory>,
    pub rationale_code: V6Identity,
    pub rationale: String,
    pub preview_witness: ContentWitness,
    #[serde(skip)]
    compensation: PreparedExecutorRun,
    preview_seal: ContentWitness,
}

/// Exact address of an append-only reversal receipt revision.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ReversalRecordWitness {
    pub reversal_id: V6Identity,
    pub revision_id: V6Identity,
    pub content_witness: ContentWitness,
}

/// Cross-bundle receipt retaining original and compensating evidence.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ReversalReceiptRevision {
    pub schema_version: String,
    pub reversal_id: V6Identity,
    pub revision_id: V6Identity,
    pub revision: u64,
    pub recorded_at: V6Identity,
    pub state: ReversalState,
    pub reason_code: String,
    pub preview_witness: ContentWitness,
    pub original_decision_bundle: DecisionLedgerRecordWitness,
    pub original_receipt: DecisionLedgerRecordWitness,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compensating_decision_bundle: Option<DecisionLedgerRecordWitness>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compensating_receipt: Option<DecisionLedgerRecordWitness>,
    pub proposer: crate::decision_ledger::RecordedAttribution,
    pub reviewers: Vec<crate::decision_ledger::RecordedReview>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub applier: Option<crate::decision_ledger::RecordedAttribution>,
    pub state_before: ContentWitness,
    pub state_after: ContentWitness,
    pub validations: Vec<RecordedValidationObservation>,
    pub remaining_exceptions: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub git_advisory: Option<ReversalGitAdvisory>,
    pub rationale_code: V6Identity,
    pub rationale: String,
    pub content_witness: ContentWitness,
}

/// One reversal invocation result.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ReversalOutcome {
    pub reversal_id: V6Identity,
    pub state: ReversalState,
    pub reason_code: String,
    pub preview_witness: ContentWitness,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub record: Option<ReversalRecordWitness>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compensating_decision_bundle: Option<DecisionLedgerRecordWitness>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compensating_receipt: Option<DecisionLedgerRecordWitness>,
    pub remaining_exceptions: Vec<String>,
}

/// Builds an exact reversal preview without mutating repository state.
///
/// # Errors
///
/// Rejects missing original witnesses, unsupported/multi-leaf compensation,
/// nonterminal lifecycle operations, stale assertion heads, or mismatched
/// original execution evidence.
#[allow(clippy::too_many_lines)]
pub fn prepare_reversal(
    request: &ReversalPrepareRequest<'_>,
) -> Result<ReversalPreview, MachineError> {
    crate::automation_executor::verify_prepared_executor_run(request.compensation)?;
    validate_text("rationale", request.rationale)?;
    let (architecture_authority_path, architecture) =
        load_architecture_authority(request.repository_root)?;
    let records = load_decision_ledger(request.decision_ledger_path)?;
    let original_bundle =
        exact_bundle(&records, request.original_decision_bundle).ok_or_else(|| {
            reversal_error(
                ErrorKind::NotFound,
                "original_bundle_missing",
                "reversal requires the exact retained original decision bundle",
                false,
            )
        })?;
    let original_receipt = exact_receipt(&records, request.original_receipt).ok_or_else(|| {
        reversal_error(
            ErrorKind::NotFound,
            "original_receipt_missing",
            "reversal requires the exact retained original execution receipt",
            false,
        )
    })?;
    if original_receipt.decision_bundle != *request.original_decision_bundle
        || original_receipt.project_id != original_bundle.project_id
    {
        return Err(reversal_error(
            ErrorKind::Conflict,
            "original_receipt_mismatch",
            "original receipt does not belong to the selected exact decision bundle",
            false,
        ));
    }
    if original_bundle.decisions.len() != 1 || original_receipt.results.len() != 1 {
        return Err(reversal_error(
            ErrorKind::Unsupported,
            "multi_leaf_reversal_unsupported",
            "this reversal version compensates one atomic executor leaf at a time",
            false,
        ));
    }
    let decision = &original_bundle.decisions[0];
    let original_result = &original_receipt.results[0];
    if decision.action_id != original_result.action_id
        || decision.decision_witness != original_result.decision_witness
        || !matches!(
            original_result.outcome,
            OperationResultOutcome::Applied | OperationResultOutcome::AlreadyApplied
        )
    {
        return Err(reversal_error(
            ErrorKind::Conflict,
            "original_result_not_reversible",
            "selected original leaf is not an exact successfully applied result",
            false,
        ));
    }
    let (action_id, mutation_preview) = match &request.compensation.mutation {
        CanonicalExecutorMutation::PlannedArchitecture { action_id, preview } => {
            (action_id, preview.as_ref())
        }
        CanonicalExecutorMutation::PolicyCatalog { .. }
        | CanonicalExecutorMutation::ProfileSelection { .. } => {
            return Err(reversal_error(
                ErrorKind::Unsupported,
                "unsupported_compensation_service",
                "this reversal version supports planned-architecture lifecycle compensation",
                false,
            ));
        }
    };
    if action_id != &decision.action_id
        || request.compensation.classification.decisions.len() != 1
        || request.compensation.classification.decisions[0].action_id != decision.action_id
    {
        return Err(reversal_error(
            ErrorKind::Conflict,
            "compensating_action_mismatch",
            "compensating executor plan must retain the original atomic action identity",
            false,
        ));
    }
    if !request
        .compensation
        .reviews
        .iter()
        .any(|review| review.review.decision == AutomationReviewDecision::Approved)
    {
        return Err(reversal_error(
            ErrorKind::Conflict,
            "approved_reversal_review_missing",
            "reversal compensation requires an approved review bound to its exact decision witness",
            false,
        ));
    }
    validate_dependency_context(request.compensation, &architecture)?;
    let original_after = original_result.after_witness.as_ref().ok_or_else(|| {
        reversal_error(
            ErrorKind::Conflict,
            "original_after_witness_missing",
            "reversal requires the original operation after witness",
            false,
        )
    })?;
    let original_assertion = revision_for_source_witness(
        &request
            .repository_root
            .join(DEFAULT_PLANNED_ASSERTION_STORE),
        original_after,
        &decision.operation.payload_witness,
    )?
    .ok_or_else(|| {
        reversal_error(
            ErrorKind::NotFound,
            "original_assertion_missing",
            "original after witness does not identify a retained planned assertion revision",
            false,
        )
    })?;
    let current_assertions = current(
        &request
            .repository_root
            .join(DEFAULT_PLANNED_ASSERTION_STORE),
    )?
    .records;
    let retained_assertions = crate::planned_assertion_workflow::retained(
        &request
            .repository_root
            .join(DEFAULT_PLANNED_ASSERTION_STORE),
    )?
    .records;
    let current_assertion = current_assertions
        .iter()
        .find(|value| value.assertion_id == original_assertion.assertion_id)
        .ok_or_else(|| {
            reversal_error(
                ErrorKind::NotFound,
                "current_assertion_missing",
                "original living assertion has no current retained revision",
                false,
            )
        })?;
    let transition_base = if current_assertion == &mutation_preview.record {
        retained_assertions
            .iter()
            .find(|value| {
                value.assertion_id == current_assertion.assertion_id
                    && value.revision + 1 == current_assertion.revision
            })
            .ok_or_else(|| {
                reversal_error(
                    ErrorKind::Conflict,
                    "compensation_predecessor_missing",
                    "retained compensation has no exact predecessor revision",
                    false,
                )
            })?
    } else {
        current_assertion
    };
    validate_compensating_transition(mutation_preview, &original_assertion, transition_base)?;
    let target_revisions = retained_assertions
        .iter()
        .filter(|value| {
            value.assertion_id == original_assertion.assertion_id
                && value.revision >= original_assertion.revision
                && value.revision <= current_assertion.revision
        })
        .collect::<Vec<_>>();
    let mut dependencies = analyze_dependencies(
        &original_assertion,
        &target_revisions,
        &current_assertions,
        &architecture.v6_records,
    );
    dependencies.extend(change_dependencies(
        &request.repository_root.join(DEFAULT_CHANGE_LEDGER),
        &target_revisions,
    )?);
    dependencies.sort_by(|left, right| {
        dependency_order(left.kind)
            .cmp(&dependency_order(right.kind))
            .then_with(|| left.stable_id.cmp(&right.stable_id))
            .then_with(|| left.revision_id.cmp(&right.revision_id))
    });
    dependencies.dedup();
    let mut conflicts = Vec::new();
    if current_assertion.id != original_assertion.id {
        conflicts.push("newer_current_assertion_revision".into());
    }
    if dependencies.iter().any(|value| {
        matches!(
            value.kind,
            ReversalDependencyKind::RelationshipAssertion
                | ReversalDependencyKind::PlacementAssertion
                | ReversalDependencyKind::CardinalityAssertion
        )
    }) {
        conflicts.push("active_dependent_assertions_require_review".into());
    }
    let remaining_exceptions = conflicts.clone();
    let state_before = current_state_witness(
        request.repository_root,
        request.decision_ledger_path,
        request.applicability,
    )?;
    let decision_records_before = decision_record_witnesses(&records);
    let non_intent_state_before =
        non_intent_state_witness(request.repository_root, request.applicability)?;
    let intent_state_before = intent_source_witness(request.repository_root)?;
    let current_content_witness = current_assertion.content_witness.clone();
    let proposed_mutation_digest = ContentWitness::new(mutation_preview.proposal_digest.clone())
        .map_err(|error| {
            reversal_error(
                ErrorKind::InvalidInput,
                "invalid_compensation_digest",
                format!("compensation preview digest is invalid: {error}"),
                false,
            )
        })?;
    let mut preview = ReversalPreview {
        reversal_id: request.reversal_id.clone(),
        original_decision_bundle: request.original_decision_bundle.clone(),
        original_receipt: request.original_receipt.clone(),
        decisions: original_bundle.decisions.clone(),
        original_outcomes: original_receipt
            .results
            .iter()
            .map(|value| value.outcome)
            .collect(),
        target: ReversalTarget {
            assertion_id: original_assertion.assertion_id.to_string(),
            original_revision_id: original_assertion.id.to_string(),
            current_revision_id: current_assertion.id.to_string(),
            current_content_witness,
            current_lifecycle: current_assertion.lifecycle,
            current_applicability: match_applicability(
                &current_assertion.applicability,
                request.applicability,
            ),
            proposed_revision_id: mutation_preview.record.id.to_string(),
            proposed_lifecycle: mutation_preview.record.lifecycle,
        },
        dependencies,
        conflicts,
        proposed_operation_witness: request.compensation.classification.decisions[0]
            .operation_witness
            .clone(),
        proposed_mutation_digest,
        compensating_decision_bundle: request.compensation.decision.witness().clone(),
        state_before,
        architecture_context_witness: request.compensation.architecture_context_witness.clone(),
        architecture_authority_path,
        decision_records_before,
        non_intent_state_before,
        intent_state_before,
        remaining_exceptions,
        git_advisory: request.git_advisory.cloned(),
        rationale_code: request.rationale_code.clone(),
        rationale: request.rationale.into(),
        preview_witness: zero_witness(),
        compensation: request.compensation.clone(),
        preview_seal: zero_witness(),
    };
    preview.preview_witness = preview_witness(&preview)?;
    preview.preview_seal = preview_seal(&preview.preview_witness);
    Ok(preview)
}

/// Dry-runs or applies one exact sealed reversal.
///
/// Successful compensation is performed only by the canonical executor.
/// Repeated application returns the retained applied receipt byte-for-byte.
///
/// # Errors
///
/// Rejects altered previews, current-state drift, malformed reversal history,
/// or durable append failures.
#[allow(clippy::too_many_lines)]
pub fn apply_reversal(request: &ReversalApplyRequest<'_>) -> Result<ReversalOutcome, MachineError> {
    let ReversalApplyRequest {
        repository_root,
        decision_ledger_path,
        executor_journal_path,
        reversal_ledger_path,
        preview,
        applicability,
        revalidator,
        dry_run,
    } = request;
    verify_preview(preview)?;
    let (architecture_authority_path, architecture) = load_architecture_authority(repository_root)?;
    if architecture_authority_path != preview.architecture_authority_path {
        return Err(reversal_error(
            ErrorKind::StaleState,
            "architecture_authority_changed",
            "reversal apply must use the exact architecture authority selected at preview",
            false,
        ));
    }
    validate_dependency_context(&preview.compensation, &architecture)?;
    if *dry_run {
        validate_apply_state(
            repository_root,
            decision_ledger_path,
            preview,
            applicability,
        )?;
        let compensation = execute_executor_run_with_delegation(
            repository_root,
            decision_ledger_path,
            executor_journal_path,
            &preview.compensation,
            *revalidator,
            true,
            &ExecutorCancellation::default(),
        )?;
        return Ok(ReversalOutcome {
            reversal_id: preview.reversal_id.clone(),
            state: if compensation.state == ExecutorState::AutomaticAction {
                ReversalState::Approved
            } else {
                map_executor_state(compensation.state)
            },
            reason_code: "reversal_dry_run_validated".into(),
            preview_witness: preview.preview_witness.clone(),
            record: None,
            compensating_decision_bundle: compensation.decision_bundle,
            compensating_receipt: compensation.receipt,
            remaining_exceptions: preview.remaining_exceptions.clone(),
        });
    }
    let mut ledger = ReversalLedger::lock(reversal_ledger_path)?;
    if let Some(applied) = ledger.applied(preview)? {
        return Ok(outcome_from_record(preview, applied));
    }
    validate_apply_state(
        repository_root,
        decision_ledger_path,
        preview,
        applicability,
    )?;
    let compensation = execute_executor_run_with_delegation(
        repository_root,
        decision_ledger_path,
        executor_journal_path,
        &preview.compensation,
        *revalidator,
        false,
        &ExecutorCancellation::default(),
    )?;
    let settlement_validation = load_architecture_authority(repository_root).and_then(
        |(settlement_authority_path, settlement_architecture)| {
            if settlement_authority_path != preview.architecture_authority_path {
                return Err(reversal_error(
                    ErrorKind::StaleState,
                    "architecture_authority_changed",
                    "designated architecture authority changed during reversal execution",
                    true,
                ));
            }
            validate_dependency_context(&preview.compensation, &settlement_architecture)?;
            if compensation.state == ExecutorState::Complete {
                validate_final_state(
                    repository_root,
                    decision_ledger_path,
                    preview,
                    applicability,
                )
            } else {
                validate_apply_state(
                    repository_root,
                    decision_ledger_path,
                    preview,
                    applicability,
                )
            }
        },
    );
    let state_after = current_state_witness(repository_root, decision_ledger_path, applicability)?;
    if let Err(error) = settlement_validation {
        let code = error
            .details
            .get("reversal_code")
            .map_or("state_changed", String::as_str);
        let record = ledger.append(build_record(
            preview,
            ReversalState::Recoverable,
            &format!("settlement_{code}"),
            compensation.decision_bundle.clone(),
            compensation.receipt.clone(),
            state_after,
            Vec::new(),
        )?)?;
        return Ok(outcome_from_record(preview, &record));
    }
    if compensation.state != ExecutorState::Complete {
        let state = map_executor_state(compensation.state);
        let record = ledger.append(build_record(
            preview,
            state,
            &format!("compensation_{}", compensation.reason_code),
            compensation.decision_bundle.clone(),
            compensation.receipt.clone(),
            state_after,
            Vec::new(),
        )?)?;
        return Ok(outcome_from_record(preview, &record));
    }
    let decision_bundle = compensation.decision_bundle.ok_or_else(|| {
        reversal_error(
            ErrorKind::Conflict,
            "compensating_bundle_missing",
            "completed compensation omitted its exact decision bundle",
            true,
        )
    })?;
    let compensation_receipt = compensation.receipt.ok_or_else(|| {
        reversal_error(
            ErrorKind::Conflict,
            "compensating_receipt_missing",
            "completed compensation omitted its exact receipt",
            true,
        )
    })?;
    let validations = load_decision_ledger(decision_ledger_path)?
        .into_iter()
        .find_map(|record| match record {
            DecisionLedgerRecord::ExecutionReceipt(receipt)
                if record_witness(&receipt.revision) == compensation_receipt =>
            {
                Some(receipt.validations)
            }
            DecisionLedgerRecord::DecisionBundle(_) | DecisionLedgerRecord::ExecutionReceipt(_) => {
                None
            }
        })
        .ok_or_else(|| {
            reversal_error(
                ErrorKind::NotFound,
                "compensating_receipt_not_retained",
                "completed compensation receipt is not retained in the decision ledger",
                true,
            )
        })?;
    let record = ledger.append(build_record(
        preview,
        ReversalState::Applied,
        "reversal_applied",
        Some(decision_bundle),
        Some(compensation_receipt),
        state_after,
        validations,
    )?)?;
    Ok(outcome_from_record(preview, &record))
}

/// Returns an already-applied result only when every retained request field
/// available in the append-only receipt matches the exact retry.
pub(crate) fn retained_applied_reversal(
    query: &RetainedReversalQuery<'_>,
) -> Result<Option<ReversalOutcome>, MachineError> {
    if !query.ledger_path.exists() {
        return Ok(None);
    }
    let ledger = ReversalLedger::lock(query.ledger_path)?;
    let Some(record) = ledger.records.iter().rev().find(|record| {
        record.reversal_id == *query.reversal_id && record.state == ReversalState::Applied
    }) else {
        return Ok(None);
    };
    let request_matches = record.preview_witness == *query.preview_witness
        && record.original_decision_bundle == *query.original_decision_bundle
        && record.original_receipt == *query.original_receipt
        && record.compensating_decision_bundle.as_ref() == Some(query.compensating_decision_bundle)
        && record.proposer == *query.proposer
        && record.reviewers == query.reviewers
        && record.applier.as_ref() == query.applier
        && record.rationale_code == *query.rationale_code
        && record.rationale == query.rationale
        && record.git_advisory.as_ref() == query.git_advisory;
    if !request_matches {
        return Err(reversal_error(
            ErrorKind::Conflict,
            "reversal_identity_collision",
            "stable reversal identity is already applied for a different exact request",
            false,
        ));
    }
    Ok(Some(outcome_from_retained_record(record)))
}

fn validate_compensating_transition(
    preview: &crate::planned_assertion_workflow::AssertionMutationPreview,
    original: &PlannedArchitectureAssertion,
    current: &PlannedArchitectureAssertion,
) -> Result<(), MachineError> {
    if preview.assertion_id != original.assertion_id.as_str()
        || preview.record.assertion_id != original.assertion_id
        || preview.previous_revision_id.as_deref() != Some(current.id.as_str())
        || preview.previous_content_witness.as_deref() != Some(current.content_witness.as_str())
        || preview.record.revision != current.revision.saturating_add(1)
        || !matches!(
            preview.record.lifecycle,
            AssertionLifecycle::Withdrawn
                | AssertionLifecycle::NotApplicable
                | AssertionLifecycle::Superseded
        )
    {
        return Err(reversal_error(
            ErrorKind::Conflict,
            "invalid_compensating_transition",
            "compensation must append a terminal lifecycle revision to the exact current living assertion",
            false,
        ));
    }
    Ok(())
}

fn analyze_dependencies(
    original: &PlannedArchitectureAssertion,
    target_revisions: &[&PlannedArchitectureAssertion],
    current_assertions: &[PlannedArchitectureAssertion],
    architecture_records: &[V6Record],
) -> Vec<ReversalDependency> {
    let mut values = Vec::new();
    for revision in target_revisions
        .iter()
        .copied()
        .filter(|revision| revision.id != original.id)
    {
        values.push(assertion_dependency(
            ReversalDependencyKind::NewerAssertionRevision,
            revision,
        ));
    }
    let target_revision_ids = target_revisions
        .iter()
        .map(|revision| &revision.id)
        .collect::<Vec<_>>();
    for assertion in current_assertions {
        if assertion.assertion_id == original.assertion_id
            || !target_references(&assertion.target, &original.assertion_id)
        {
            continue;
        }
        let kind = match assertion.target {
            PlannedAssertionTarget::Relationship { .. } => {
                ReversalDependencyKind::RelationshipAssertion
            }
            PlannedAssertionTarget::Placement { .. } => ReversalDependencyKind::PlacementAssertion,
            PlannedAssertionTarget::Cardinality { .. } => {
                ReversalDependencyKind::CardinalityAssertion
            }
            PlannedAssertionTarget::Node { .. } => continue,
        };
        values.push(assertion_dependency(kind, assertion));
    }
    for record in architecture_records {
        match record {
            V6Record::Correspondence(value)
                if target_revision_ids.contains(&&value.planned_assertion_revision_id) =>
            {
                values.push(ReversalDependency {
                    kind: ReversalDependencyKind::Correspondence,
                    stable_id: value.correspondence_id.to_string(),
                    revision_id: value.revision_id.to_string(),
                    content_witness: value.content_witness.clone(),
                });
            }
            V6Record::Reconciliation(value)
                if target_revision_ids.contains(&&value.planned_assertion_revision_id) =>
            {
                values.push(ReversalDependency {
                    kind: ReversalDependencyKind::Reconciliation,
                    stable_id: value.reconciliation_id.to_string(),
                    revision_id: value.revision_id.to_string(),
                    content_witness: value.content_witness.clone(),
                });
            }
            V6Record::PlannedAssertion(_)
            | V6Record::RelationshipType(_)
            | V6Record::LensDefinition(_)
            | V6Record::ObservedElement(_)
            | V6Record::ObservedRelationship(_)
            | V6Record::ObservationCoverage(_)
            | V6Record::Correspondence(_)
            | V6Record::Reconciliation(_) => {}
        }
    }
    values
}

fn change_dependencies(
    path: &Path,
    target_revisions: &[&PlannedArchitectureAssertion],
) -> Result<Vec<ReversalDependency>, MachineError> {
    let ledger = crate::change_ledger::load(path)?;
    let revision_ids = target_revisions
        .iter()
        .map(|revision| &revision.id)
        .collect::<Vec<_>>();
    Ok(ledger
        .records()
        .iter()
        .filter_map(|record| match record {
            elements_schema::ElementChangeLedgerRecord::Change(change)
                if change
                    .planned_assertion_anchors()
                    .iter()
                    .any(|anchor| revision_ids.contains(&&anchor.assertion_revision_id)) =>
            {
                Some(ReversalDependency {
                    kind: ReversalDependencyKind::ChangeEvidence,
                    stable_id: change.change_id().to_string(),
                    revision_id: format!("{}:{}", change.change_id(), change.revision()),
                    content_witness: witness(
                        b"elements.automation-reversal.change-evidence/1\0",
                        change,
                    )
                    .ok()?,
                })
            }
            elements_schema::ElementChangeLedgerRecord::Change(_)
            | elements_schema::ElementChangeLedgerRecord::Amendment(_) => None,
        })
        .collect())
}

fn target_references(target: &PlannedAssertionTarget, assertion_id: &V6Identity) -> bool {
    match target {
        PlannedAssertionTarget::Node { .. } => false,
        PlannedAssertionTarget::Relationship { source, target, .. }
        | PlannedAssertionTarget::Placement {
            ancestor: source,
            descendant: target,
            ..
        } => endpoint_references(source, assertion_id) || endpoint_references(target, assertion_id),
        PlannedAssertionTarget::Cardinality { subject, .. } => {
            endpoint_references(subject, assertion_id)
        }
    }
}

fn endpoint_references(endpoint: &AssertionEndpoint, assertion_id: &V6Identity) -> bool {
    matches!(
        endpoint,
        AssertionEndpoint::PlannedElement(value)
            if value.planned_element_id == *assertion_id
    )
}

fn assertion_dependency(
    kind: ReversalDependencyKind,
    assertion: &PlannedArchitectureAssertion,
) -> ReversalDependency {
    ReversalDependency {
        kind,
        stable_id: assertion.assertion_id.to_string(),
        revision_id: assertion.id.to_string(),
        content_witness: assertion.content_witness.clone(),
    }
}

fn dependency_order(value: ReversalDependencyKind) -> u8 {
    match value {
        ReversalDependencyKind::NewerAssertionRevision => 0,
        ReversalDependencyKind::RelationshipAssertion => 1,
        ReversalDependencyKind::PlacementAssertion => 2,
        ReversalDependencyKind::CardinalityAssertion => 3,
        ReversalDependencyKind::Correspondence => 4,
        ReversalDependencyKind::Reconciliation => 5,
        ReversalDependencyKind::ChangeEvidence => 6,
    }
}

fn compensation_is_retained(
    repository_root: &Path,
    plan: &PreparedExecutorRun,
) -> Result<bool, MachineError> {
    match &plan.mutation {
        CanonicalExecutorMutation::PlannedArchitecture { preview, .. } => {
            let application = apply_preview_with_options(
                &repository_root.join(DEFAULT_PLANNED_ASSERTION_STORE),
                preview,
                true,
            )?;
            Ok(application.status == "already_applied")
        }
        CanonicalExecutorMutation::PolicyCatalog { .. }
        | CanonicalExecutorMutation::ProfileSelection { .. } => Ok(false),
    }
}

fn validate_apply_state(
    repository_root: &Path,
    decision_ledger_path: &Path,
    preview: &ReversalPreview,
    applicability: &ApplicabilityContext,
) -> Result<(), MachineError> {
    let non_intent = non_intent_state_witness(repository_root, applicability)?;
    let decision_progress = decision_progress_is_exact(decision_ledger_path, preview)?;
    let intent_unchanged = intent_source_witness(repository_root)? == preview.intent_state_before;
    if non_intent != preview.non_intent_state_before || !decision_progress || !intent_unchanged {
        return Err(reversal_error(
            ErrorKind::StaleState,
            "reversal_state_changed",
            "reversal authority changed outside the exact compensating operation",
            true,
        ));
    }
    Ok(())
}

fn validate_final_state(
    repository_root: &Path,
    decision_ledger_path: &Path,
    preview: &ReversalPreview,
    applicability: &ApplicabilityContext,
) -> Result<(), MachineError> {
    let non_intent = non_intent_state_witness(repository_root, applicability)?;
    let decision_progress = decision_progress_is_exact(decision_ledger_path, preview)?;
    let compensation_retained = compensation_is_retained(repository_root, &preview.compensation)?;
    let current_intent = intent_source_witness(repository_root)?;
    let exact_after = preview.compensation.classification.decisions[0]
        .operation
        .after_witness
        .as_ref()
        .ok_or_else(|| {
            reversal_error(
                ErrorKind::Conflict,
                "compensation_after_witness_missing",
                "compensation decision omitted its exact after witness",
                false,
            )
        })?;
    if non_intent != preview.non_intent_state_before
        || !decision_progress
        || !compensation_retained
        || (current_intent != *exact_after && current_intent != preview.intent_state_before)
    {
        return Err(reversal_error(
            ErrorKind::StaleState,
            "reversal_final_state_changed",
            "reversal settlement observed concurrent state beyond the exact compensation",
            true,
        ));
    }
    Ok(())
}

fn decision_progress_is_exact(
    path: &Path,
    preview: &ReversalPreview,
) -> Result<bool, MachineError> {
    let records = load_decision_ledger(path)?;
    let current = decision_record_witnesses(&records);
    if current == preview.decision_records_before {
        return Ok(true);
    }
    if !current.starts_with(&preview.decision_records_before) {
        return Ok(false);
    }
    let suffix = &records[preview.decision_records_before.len()..];
    let mut bundle_seen = preview
        .decision_records_before
        .contains(&preview.compensating_decision_bundle);
    for record in suffix {
        match record {
            DecisionLedgerRecord::DecisionBundle(bundle)
                if record_witness(&bundle.revision) == preview.compensating_decision_bundle
                    && !bundle_seen =>
            {
                bundle_seen = true;
            }
            DecisionLedgerRecord::ExecutionReceipt(receipt)
                if bundle_seen
                    && receipt.decision_bundle == preview.compensating_decision_bundle => {}
            DecisionLedgerRecord::DecisionBundle(_) | DecisionLedgerRecord::ExecutionReceipt(_) => {
                return Ok(false);
            }
        }
    }
    Ok(bundle_seen)
}

fn build_record(
    preview: &ReversalPreview,
    state: ReversalState,
    reason_code: &str,
    compensating_decision_bundle: Option<DecisionLedgerRecordWitness>,
    compensating_receipt: Option<DecisionLedgerRecordWitness>,
    state_after: ContentWitness,
    validations: Vec<RecordedValidationObservation>,
) -> Result<ReversalReceiptRevision, MachineError> {
    let receipt_plan = preview.compensation.receipt.as_ref().ok_or_else(|| {
        reversal_error(
            ErrorKind::Conflict,
            "compensation_receipt_plan_missing",
            "reversal compensation requires immutable receipt metadata",
            false,
        )
    })?;
    Ok(ReversalReceiptRevision {
        schema_version: REVERSAL_SCHEMA_VERSION.into(),
        reversal_id: preview.reversal_id.clone(),
        revision_id: zero_identity(),
        revision: 0,
        recorded_at: receipt_plan.mutation.recorded_at.clone(),
        state,
        reason_code: reason_code.into(),
        preview_witness: preview.preview_witness.clone(),
        original_decision_bundle: preview.original_decision_bundle.clone(),
        original_receipt: preview.original_receipt.clone(),
        compensating_decision_bundle,
        compensating_receipt,
        proposer: preview.compensation.proposer.clone(),
        reviewers: preview.compensation.reviews.clone(),
        applier: preview.compensation.applier.clone(),
        state_before: preview.state_before.clone(),
        state_after,
        validations,
        remaining_exceptions: preview.remaining_exceptions.clone(),
        git_advisory: preview.git_advisory.clone(),
        rationale_code: preview.rationale_code.clone(),
        rationale: preview.rationale.clone(),
        content_witness: zero_witness(),
    })
}

fn current_state_witness(
    repository_root: &Path,
    decision_ledger_path: &Path,
    applicability: &ApplicabilityContext,
) -> Result<ContentWitness, MachineError> {
    let read = |path: &Path| match fs::read(path) {
        Ok(bytes) => Ok(bytes),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(error) => Err(reversal_io_error("read reversal state", path, &error)),
    };
    witness(
        b"elements.automation-reversal.current-state/1\0",
        &(
            read(decision_ledger_path)?,
            read(&repository_root.join(DEFAULT_PLANNED_ASSERTION_STORE))?,
            read(&repository_root.join(DEFAULT_CHANGE_LEDGER))?,
            read(&repository_root.join(DEFAULT_V6_RECORDS))?,
            applicability,
        ),
    )
}

fn non_intent_state_witness(
    repository_root: &Path,
    applicability: &ApplicabilityContext,
) -> Result<ContentWitness, MachineError> {
    let change_bytes = match fs::read(repository_root.join(DEFAULT_CHANGE_LEDGER)) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == io::ErrorKind::NotFound => Vec::new(),
        Err(error) => {
            return Err(reversal_io_error(
                "read reversal change state",
                &repository_root.join(DEFAULT_CHANGE_LEDGER),
                &error,
            ));
        }
    };
    let architecture_bytes = match fs::read(repository_root.join(DEFAULT_V6_RECORDS)) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == io::ErrorKind::NotFound => Vec::new(),
        Err(error) => {
            return Err(reversal_io_error(
                "read reversal architecture state",
                &repository_root.join(DEFAULT_V6_RECORDS),
                &error,
            ));
        }
    };
    witness(
        b"elements.automation-reversal.non-intent-state/1\0",
        &(change_bytes, architecture_bytes, applicability),
    )
}

fn intent_source_witness(repository_root: &Path) -> Result<ContentWitness, MachineError> {
    let path = repository_root.join(DEFAULT_PLANNED_ASSERTION_STORE);
    let bytes = match fs::read(&path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == io::ErrorKind::NotFound => Vec::new(),
        Err(error) => {
            return Err(reversal_io_error(
                "read reversal intent state",
                &path,
                &error,
            ));
        }
    };
    let mut digest = Sha256::new();
    digest.update(b"elements.intent/4.0-planned-assertion-source/1\0");
    digest.update(bytes);
    ContentWitness::new(format!("sha256:{:x}", digest.finalize())).map_err(|error| {
        reversal_error(
            ErrorKind::Internal,
            "intent_state_witness_failed",
            format!("construct intent state witness: {error}"),
            true,
        )
    })
}

fn decision_record_witnesses(records: &[DecisionLedgerRecord]) -> Vec<DecisionLedgerRecordWitness> {
    records
        .iter()
        .map(|record| match record {
            DecisionLedgerRecord::DecisionBundle(bundle) => record_witness(&bundle.revision),
            DecisionLedgerRecord::ExecutionReceipt(receipt) => record_witness(&receipt.revision),
        })
        .collect()
}

fn load_architecture_authority(
    repository_root: &Path,
) -> Result<(String, LoadedV6WorkflowDataset), MachineError> {
    let repository = fs::canonicalize(repository_root).map_err(|error| {
        reversal_io_error("canonicalize reversal repository", repository_root, &error)
    })?;
    let designated = repository_root.join(DEFAULT_V6_RECORDS);
    let authority = fs::canonicalize(&designated).map_err(|error| {
        reversal_io_error("canonicalize architecture authority", &designated, &error)
    })?;
    if !authority.starts_with(&repository) {
        return Err(reversal_error(
            ErrorKind::InvalidInput,
            "architecture_authority_outside_repository",
            "reversal architecture authority must be an explicit file inside the repository",
            false,
        ));
    }
    let loaded =
        load_v6_workflow_dataset(&authority, &repository_root.join(DEFAULT_CHANGE_LEDGER))?;
    Ok((authority.display().to_string(), loaded))
}

fn validate_dependency_context(
    compensation: &PreparedExecutorRun,
    architecture: &LoadedV6WorkflowDataset,
) -> Result<(), MachineError> {
    let observed =
        crate::workflow_v6::source_witness(&architecture.v6_records, &architecture.change_records)?;
    if observed != compensation.architecture_context_witness.as_str() {
        return Err(reversal_error(
            ErrorKind::StaleState,
            "dependency_context_mismatch",
            "dependency analysis must use the exact architecture context sealed into the compensating executor plan",
            false,
        ));
    }
    Ok(())
}

fn preview_witness(preview: &ReversalPreview) -> Result<ContentWitness, MachineError> {
    witness(
        b"elements.automation-reversal.preview/1\0",
        &(
            (
                REVERSAL_SCHEMA_VERSION,
                &preview.reversal_id,
                &preview.original_decision_bundle,
                &preview.original_receipt,
                &preview.decisions,
                &preview.original_outcomes,
                &preview.target,
                &preview.dependencies,
                &preview.conflicts,
            ),
            (
                &preview.proposed_operation_witness,
                &preview.proposed_mutation_digest,
                &preview.compensating_decision_bundle,
                &preview.state_before,
                &preview.architecture_context_witness,
                &preview.architecture_authority_path,
                &preview.decision_records_before,
                &preview.non_intent_state_before,
                &preview.intent_state_before,
                &preview.remaining_exceptions,
                &preview.git_advisory,
                &preview.rationale_code,
                &preview.rationale,
                &preview.compensation.plan_witness,
            ),
        ),
    )
}

fn verify_preview(preview: &ReversalPreview) -> Result<(), MachineError> {
    if preview.preview_seal != preview_seal(&preview.preview_witness)
        || preview.preview_witness != preview_witness(preview)?
    {
        return Err(reversal_error(
            ErrorKind::StaleState,
            "invalid_reversal_preview",
            "reversal preview was altered after preparation",
            false,
        ));
    }
    crate::automation_executor::verify_prepared_executor_run(&preview.compensation)
}

fn preview_seal(value: &ContentWitness) -> ContentWitness {
    infallible_witness(
        b"elements.automation-reversal.preview-seal/1\0",
        value.as_str(),
    )
}

fn exact_bundle<'a>(
    records: &'a [DecisionLedgerRecord],
    witness: &DecisionLedgerRecordWitness,
) -> Option<&'a DecisionBundleRevision> {
    records.iter().find_map(|record| match record {
        DecisionLedgerRecord::DecisionBundle(value)
            if record_witness(&value.revision) == *witness =>
        {
            Some(value)
        }
        DecisionLedgerRecord::DecisionBundle(_) | DecisionLedgerRecord::ExecutionReceipt(_) => None,
    })
}

fn exact_receipt<'a>(
    records: &'a [DecisionLedgerRecord],
    witness: &DecisionLedgerRecordWitness,
) -> Option<&'a ExecutionReceiptRevision> {
    records.iter().find_map(|record| match record {
        DecisionLedgerRecord::ExecutionReceipt(value)
            if record_witness(&value.revision) == *witness =>
        {
            Some(value)
        }
        DecisionLedgerRecord::DecisionBundle(_) | DecisionLedgerRecord::ExecutionReceipt(_) => None,
    })
}

fn record_witness(
    revision: &crate::decision_ledger::DecisionLedgerRevision,
) -> DecisionLedgerRecordWitness {
    DecisionLedgerRecordWitness {
        stable_id: revision.stable_id.clone(),
        revision_id: revision.revision_id.clone(),
        content_witness: revision.content_witness.clone(),
    }
}

fn map_executor_state(value: ExecutorState) -> ReversalState {
    match value {
        ExecutorState::HumanDecision | ExecutorState::Checkpoint => ReversalState::AwaitingReview,
        ExecutorState::Blocked => ReversalState::Blocked,
        ExecutorState::Failed => ReversalState::Failed,
        ExecutorState::Recoverable => ReversalState::Recoverable,
        ExecutorState::AutomaticAction | ExecutorState::Complete => ReversalState::Approved,
    }
}

fn outcome_from_record(
    preview: &ReversalPreview,
    record: &ReversalReceiptRevision,
) -> ReversalOutcome {
    debug_assert_eq!(preview.reversal_id, record.reversal_id);
    debug_assert_eq!(preview.preview_witness, record.preview_witness);
    outcome_from_retained_record(record)
}

fn outcome_from_retained_record(record: &ReversalReceiptRevision) -> ReversalOutcome {
    ReversalOutcome {
        reversal_id: record.reversal_id.clone(),
        state: record.state,
        reason_code: record.reason_code.clone(),
        preview_witness: record.preview_witness.clone(),
        record: Some(ReversalRecordWitness {
            reversal_id: record.reversal_id.clone(),
            revision_id: record.revision_id.clone(),
            content_witness: record.content_witness.clone(),
        }),
        compensating_decision_bundle: record.compensating_decision_bundle.clone(),
        compensating_receipt: record.compensating_receipt.clone(),
        remaining_exceptions: record.remaining_exceptions.clone(),
    }
}

struct ReversalLedger {
    path: PathBuf,
    _lock: File,
    bytes: Vec<u8>,
    records: Vec<ReversalReceiptRevision>,
}

impl ReversalLedger {
    fn lock(path: &Path) -> Result<Self, MachineError> {
        let parent = path.parent().unwrap_or_else(|| Path::new("."));
        fs::create_dir_all(parent)
            .map_err(|error| reversal_io_error("create reversal directory", parent, &error))?;
        let mut name = path
            .file_name()
            .map_or_else(|| OsString::from("automation-reversals"), OsString::from);
        name.push(".lock");
        let lock_path = parent.join(name);
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&lock_path)
            .map_err(|error| reversal_io_error("open reversal lock", &lock_path, &error))?;
        lock.lock()
            .map_err(|error| reversal_io_error("lock reversal ledger", &lock_path, &error))?;
        let bytes = match fs::read(path) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == io::ErrorKind::NotFound => Vec::new(),
            Err(error) => return Err(reversal_io_error("read reversal ledger", path, &error)),
        };
        if bytes.len() > MAX_REVERSAL_LEDGER_BYTES {
            return Err(reversal_error(
                ErrorKind::InvalidInput,
                "reversal_ledger_too_large",
                "reversal ledger exceeds its hard byte bound",
                false,
            ));
        }
        let mut records = Vec::new();
        for (index, line) in bytes.split(|byte| *byte == b'\n').enumerate() {
            if line.iter().all(u8::is_ascii_whitespace) {
                continue;
            }
            let record: ReversalReceiptRevision =
                serde_json::from_slice(line).map_err(|error| {
                    reversal_error(
                        ErrorKind::InvalidInput,
                        "malformed_reversal_ledger",
                        format!("reversal ledger line {} is malformed: {error}", index + 1),
                        false,
                    )
                })?;
            verify_record(&record)?;
            if let Some(prior) = records
                .iter()
                .find(|prior: &&ReversalReceiptRevision| prior.reversal_id == record.reversal_id)
            {
                if prior.original_decision_bundle != record.original_decision_bundle
                    || prior.original_receipt != record.original_receipt
                {
                    return Err(reversal_error(
                        ErrorKind::InvalidInput,
                        "reversal_identity_collision",
                        "one stable reversal identity cannot address different original evidence",
                        false,
                    ));
                }
                if records.iter().any(|candidate: &ReversalReceiptRevision| {
                    candidate.reversal_id == record.reversal_id
                        && candidate.state == ReversalState::Applied
                }) {
                    return Err(reversal_error(
                        ErrorKind::InvalidInput,
                        "reversal_after_terminal",
                        "an applied reversal identity cannot retain later revisions",
                        false,
                    ));
                }
            }
            let expected_revision = records
                .iter()
                .filter(|prior: &&ReversalReceiptRevision| prior.reversal_id == record.reversal_id)
                .count() as u64
                + 1;
            if record.revision != expected_revision {
                return Err(reversal_error(
                    ErrorKind::InvalidInput,
                    "invalid_reversal_chain",
                    "reversal revisions must be contiguous per stable reversal identity",
                    false,
                ));
            }
            records.push(record);
        }
        if records.len() > MAX_REVERSAL_LEDGER_RECORDS {
            return Err(reversal_error(
                ErrorKind::InvalidInput,
                "reversal_record_limit",
                "reversal ledger exceeds its hard record bound",
                false,
            ));
        }
        Ok(Self {
            path: path.to_path_buf(),
            _lock: lock,
            bytes,
            records,
        })
    }

    fn applied(
        &self,
        preview: &ReversalPreview,
    ) -> Result<Option<&ReversalReceiptRevision>, MachineError> {
        let applied = self.records.iter().rev().find(|record| {
            record.reversal_id == preview.reversal_id && record.state == ReversalState::Applied
        });
        if applied.is_some_and(|record| record.preview_witness != preview.preview_witness) {
            return Err(reversal_error(
                ErrorKind::Conflict,
                "reversal_identity_collision",
                "stable reversal identity is already applied for a different sealed preview",
                false,
            ));
        }
        Ok(applied)
    }

    fn append(
        &mut self,
        mut record: ReversalReceiptRevision,
    ) -> Result<ReversalReceiptRevision, MachineError> {
        if let Some(prior) = self
            .records
            .iter()
            .find(|prior| prior.reversal_id == record.reversal_id)
        {
            if prior.original_decision_bundle != record.original_decision_bundle
                || prior.original_receipt != record.original_receipt
            {
                return Err(reversal_error(
                    ErrorKind::Conflict,
                    "reversal_identity_collision",
                    "stable reversal identity is already bound to different original evidence",
                    false,
                ));
            }
            if self.records.iter().any(|candidate| {
                candidate.reversal_id == record.reversal_id
                    && candidate.state == ReversalState::Applied
            }) {
                return Err(reversal_error(
                    ErrorKind::Conflict,
                    "reversal_after_terminal",
                    "an applied reversal cannot be appended again",
                    false,
                ));
            }
        }
        record.revision = self
            .records
            .iter()
            .filter(|prior| prior.reversal_id == record.reversal_id)
            .count() as u64
            + 1;
        record.revision_id = V6Identity::new(format!(
            "reversal-revision:{}:{}",
            record.reversal_id, record.revision
        ))
        .map_err(|error| {
            reversal_error(
                ErrorKind::InvalidInput,
                "invalid_reversal_revision_id",
                format!("derive reversal revision identity: {error}"),
                false,
            )
        })?;
        record.content_witness = record_content_witness(&record)?;
        let mut encoded = serde_json::to_vec(&record).map_err(|error| {
            reversal_error(
                ErrorKind::Internal,
                "reversal_encode_failed",
                format!("serialize reversal receipt: {error}"),
                true,
            )
        })?;
        encoded.push(b'\n');
        if self.bytes.len().saturating_add(encoded.len()) > MAX_REVERSAL_LEDGER_BYTES
            || self.records.len().saturating_add(1) > MAX_REVERSAL_LEDGER_RECORDS
        {
            return Err(reversal_error(
                ErrorKind::InvalidInput,
                "reversal_bound_exceeded",
                "reversal append would exceed a hard bound",
                false,
            ));
        }
        self.bytes.extend_from_slice(&encoded);
        crate::merge::write_file(&self.path, &self.bytes)?;
        self.records.push(record.clone());
        Ok(record)
    }
}

fn verify_record(record: &ReversalReceiptRevision) -> Result<(), MachineError> {
    if record.schema_version != REVERSAL_SCHEMA_VERSION
        || record.revision == 0
        || record.revision_id
            != V6Identity::new(format!(
                "reversal-revision:{}:{}",
                record.reversal_id, record.revision
            ))
            .map_err(|error| {
                reversal_error(
                    ErrorKind::InvalidInput,
                    "invalid_reversal_revision_id",
                    format!("derive reversal revision identity: {error}"),
                    false,
                )
            })?
        || record.content_witness != record_content_witness(record)?
        || (record.state == ReversalState::Applied
            && (record.compensating_decision_bundle.is_none()
                || record.compensating_receipt.is_none()))
    {
        return Err(reversal_error(
            ErrorKind::InvalidInput,
            "invalid_reversal_record",
            "reversal record is unsupported or fails its exact content contract",
            false,
        ));
    }
    Ok(())
}

fn record_content_witness(
    record: &ReversalReceiptRevision,
) -> Result<ContentWitness, MachineError> {
    witness(
        b"elements.automation-reversal.receipt/1\0",
        &(
            (
                &record.schema_version,
                &record.reversal_id,
                &record.revision_id,
                record.revision,
                &record.recorded_at,
                record.state,
                &record.reason_code,
                &record.preview_witness,
                &record.original_decision_bundle,
                &record.original_receipt,
                &record.compensating_decision_bundle,
            ),
            (
                &record.compensating_receipt,
                &record.proposer,
                &record.reviewers,
                &record.applier,
                &record.state_before,
                &record.state_after,
                &record.validations,
                &record.remaining_exceptions,
                &record.git_advisory,
                &record.rationale_code,
                &record.rationale,
            ),
        ),
    )
}

fn validate_text(field: &str, value: &str) -> Result<(), MachineError> {
    if value.trim().is_empty() || value.len() > elements_schema::AUTOMATION_MAX_TEXT_BYTES {
        return Err(reversal_error(
            ErrorKind::InvalidInput,
            "invalid_reversal_text",
            format!("{field} must be nonblank and bounded"),
            false,
        ));
    }
    Ok(())
}

fn witness(domain: &[u8], value: &impl Serialize) -> Result<ContentWitness, MachineError> {
    let bytes = serde_json::to_vec(value).map_err(|error| {
        reversal_error(
            ErrorKind::Internal,
            "reversal_witness_serialization_failed",
            format!("serialize reversal witness input: {error}"),
            true,
        )
    })?;
    let mut digest = Sha256::new();
    digest.update(domain);
    digest.update(bytes);
    ContentWitness::new(format!("sha256:{:x}", digest.finalize())).map_err(|error| {
        reversal_error(
            ErrorKind::Internal,
            "reversal_witness_failed",
            format!("construct reversal witness: {error}"),
            true,
        )
    })
}

fn infallible_witness(domain: &[u8], value: &str) -> ContentWitness {
    let mut digest = Sha256::new();
    digest.update(domain);
    digest.update(value.as_bytes());
    ContentWitness::new(format!("sha256:{:x}", digest.finalize()))
        .expect("SHA-256 formatter produces a valid witness")
}

fn zero_witness() -> ContentWitness {
    ContentWitness::new(format!("sha256:{}", "0".repeat(64)))
        .expect("zero SHA-256 witness is valid")
}

fn zero_identity() -> V6Identity {
    V6Identity::new("reversal-revision:pending").expect("pending identity is valid")
}

fn reversal_error(
    kind: ErrorKind,
    code: &'static str,
    message: impl Into<String>,
    recoverable: bool,
) -> MachineError {
    MachineError::new(kind, message, recoverable)
        .with_detail("record_family", "automation_reversal")
        .with_detail("reversal_code", code)
}

fn reversal_io_error(operation: &str, path: &Path, error: &io::Error) -> MachineError {
    reversal_error(
        ErrorKind::Internal,
        "reversal_io_failed",
        format!("{operation} {}: {error}", path.display()),
        true,
    )
    .with_detail("path", path.display().to_string())
}
