//! Policy-bound execution of exact, preflighted repository mutations.
//!
//! The executor deliberately exposes a closed mutation vocabulary. Every
//! write is delegated to an existing canonical application service; generated
//! scaffold, registry, and other authority files are never generic targets.

use std::{
    ffi::OsString,
    fs::{self, File, OpenOptions},
    io,
    path::{Path, PathBuf},
};

use elements_schema::{
    AutomationActionClass, AutomationDecisionLifecycle, AutomationEvidence,
    AutomationExecutionOutcome, AutomationHandling, ContentWitness, V6Identity, V6Record,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{
    ErrorKind, MachineError,
    change_ledger::DEFAULT_CHANGE_LEDGER,
    decision_ledger::{
        DecisionBundlePreviewRequest, DecisionLedgerMutation, DecisionLedgerMutationPreview,
        DecisionLedgerRecord, DecisionLedgerRecordWitness, ExecutionReceiptPreviewRequest,
        OperationResultOutcome, ReceiptRelation, RecordedAttribution, RecordedOperationResult,
        RecordedReview, RecordedValidationObservation, apply_decision_ledger_preview,
        load as load_decision_ledger, preview_decision_bundle, preview_execution_receipt,
    },
    delegation_validation::ValidatedDelegation,
    planned_assertion_workflow::{
        AssertionMutationPreview, DEFAULT_PLANNED_ASSERTION_STORE, apply_preview_with_options,
    },
    policy_catalog::AutomationPolicyCatalog,
    policy_catalog_store::{
        DEFAULT_POLICY_CATALOG_STORE, PolicyCatalogMutationPreview, apply_policy_preview,
        load_policy_catalog,
    },
    profile_selection::{
        DEFAULT_PROFILE_SELECTION_STORE, ProfileSelectionMutationPreview, ProfileSelectionTarget,
        apply_profile_selection_preview, resolve_effective_profile,
    },
    risk_classification::{
        ActionRiskInput, RiskClassification, RiskClassificationRequest, classify,
    },
    workflow_v6::{
        WorkflowDataset, WorkflowItem, WorkflowOperation, WorkflowOperationRequest,
        WorkflowRequest, execute_dataset,
    },
};

/// Durable executor state stream.
pub const DEFAULT_AUTOMATION_EXECUTOR_JOURNAL: &str =
    ".elements/elements.automation-executor.jsonl";
/// Versioned executor and journal contract.
pub const AUTOMATION_EXECUTOR_VERSION: &str = "elements.automation_executor/1.0";
/// Hard journal size bound.
pub const MAX_AUTOMATION_EXECUTOR_JOURNAL_BYTES: usize = 32 * 1024 * 1024;
/// Hard journal revision bound.
pub const MAX_AUTOMATION_EXECUTOR_JOURNAL_RECORDS: usize = 16_384;

/// Stable externally visible state machine. Presentation modes never add
/// authority-bearing states.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecutorState {
    AutomaticAction,
    HumanDecision,
    Checkpoint,
    Blocked,
    Failed,
    Recoverable,
    Complete,
}

/// Presentation emphasis only.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecutorFocus {
    #[default]
    Delivery,
    Stewardship,
    Investigation,
    Audit,
}

/// Caller interaction preference. `ConfirmBeforeApply` may add a checkpoint,
/// but cannot weaken policy, delegation, review, or mutation constraints.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecutorInteraction {
    #[default]
    PolicyOnly,
    ConfirmBeforeApply,
}

/// The only write-capable operations currently admitted by the executor.
///
/// Adding a variant requires a canonical service with dry-run, exact preview
/// verification, concurrency control, and unchanged retry semantics.
#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(tag = "service", rename_all = "snake_case")]
pub enum CanonicalExecutorMutation {
    PolicyCatalog {
        action_id: V6Identity,
        preview: PolicyCatalogMutationPreview,
    },
    ProfileSelection {
        action_id: V6Identity,
        preview: ProfileSelectionMutationPreview,
    },
    PlannedArchitecture {
        action_id: V6Identity,
        preview: Box<AssertionMutationPreview>,
    },
}

impl CanonicalExecutorMutation {
    fn action_id(&self) -> &V6Identity {
        match self {
            Self::PolicyCatalog { action_id, .. }
            | Self::ProfileSelection { action_id, .. }
            | Self::PlannedArchitecture { action_id, .. } => action_id,
        }
    }

    const fn action_class(&self) -> AutomationActionClass {
        match self {
            Self::PolicyCatalog { .. } => AutomationActionClass::PolicyCatalog,
            Self::ProfileSelection { .. } => AutomationActionClass::ProfileSelection,
            Self::PlannedArchitecture { .. } => AutomationActionClass::PlannedArchitecture,
        }
    }

    fn proposal_digest(&self) -> Result<ContentWitness, MachineError> {
        match self {
            Self::PolicyCatalog { preview, .. } => Ok(preview.proposal_digest.clone()),
            Self::ProfileSelection { preview, .. } => Ok(preview.proposal_digest.clone()),
            Self::PlannedArchitecture { preview, .. } => {
                ContentWitness::new(preview.proposal_digest.clone()).map_err(|error| {
                    executor_error(
                        ErrorKind::InvalidInput,
                        "invalid_planned_assertion_digest",
                        format!("planned assertion proposal digest is invalid: {error}"),
                        false,
                    )
                })
            }
        }
    }

    fn dry_run(
        &self,
        repository_root: &Path,
        project_id: &V6Identity,
    ) -> Result<MutationApplication, MachineError> {
        self.apply(repository_root, project_id, true)
    }

    fn apply(
        &self,
        repository_root: &Path,
        project_id: &V6Identity,
        dry_run: bool,
    ) -> Result<MutationApplication, MachineError> {
        match self {
            Self::PolicyCatalog { preview, .. } => {
                let response = apply_policy_preview(
                    &repository_root.join(DEFAULT_POLICY_CATALOG_STORE),
                    preview,
                    dry_run,
                )?;
                Ok(MutationApplication {
                    already_applied: response.status == "already_applied",
                    before: response.source_content_witness_before,
                    after: response.source_content_witness_after,
                })
            }
            Self::ProfileSelection { preview, .. } => {
                let catalog = load_policy_catalog(
                    &repository_root.join(DEFAULT_POLICY_CATALOG_STORE),
                    project_id,
                )?;
                let response = apply_profile_selection_preview(
                    &repository_root.join(DEFAULT_PROFILE_SELECTION_STORE),
                    &catalog,
                    preview,
                    dry_run,
                )?;
                Ok(MutationApplication {
                    already_applied: response.status == "already_applied",
                    before: response.source_content_witness_before,
                    after: response.source_content_witness_after,
                })
            }
            Self::PlannedArchitecture { preview, .. } => {
                let response = apply_preview_with_options(
                    &repository_root.join(DEFAULT_PLANNED_ASSERTION_STORE),
                    preview,
                    dry_run,
                )?;
                Ok(MutationApplication {
                    already_applied: response.status == "already_applied",
                    before: parse_content_witness(
                        "planned_assertion_before",
                        &response.source_content_witness_before,
                    )?,
                    after: parse_content_witness(
                        "planned_assertion_after",
                        &response.source_content_witness_after,
                    )?,
                })
            }
        }
    }

    fn validates_exact_change(&self, request: &WorkflowRequest) -> bool {
        let WorkflowOperationRequest::CheckProposedChange { proposal, .. } = &request.operation
        else {
            return false;
        };
        let (artifact_path, touched_id) = match self {
            Self::PolicyCatalog { preview, .. } => {
                (DEFAULT_POLICY_CATALOG_STORE, preview.policy_id.as_str())
            }
            Self::ProfileSelection { preview, .. } => {
                (DEFAULT_PROFILE_SELECTION_STORE, preview.project_id.as_str())
            }
            Self::PlannedArchitecture { preview, .. } => (
                DEFAULT_PLANNED_ASSERTION_STORE,
                preview.assertion_id.as_str(),
            ),
        };
        proposal.proposal_id == self.action_id().as_str()
            && proposal.touched_element_ids == [touched_id]
            && proposal.artifact_paths == [artifact_path]
            && proposal.added_relationship_type_ids.is_empty()
            && proposal.removed_relationship_type_ids.is_empty()
    }
}

struct MutationApplication {
    already_applied: bool,
    before: ContentWitness,
    after: ContentWitness,
}

fn exact_application(
    plan: &PreparedExecutorRun,
    mut application: MutationApplication,
) -> Result<MutationApplication, MachineError> {
    let operation = &plan.classification.decisions[0].operation;
    let before = operation.before_witness.as_ref().ok_or_else(|| {
        executor_error(
            ErrorKind::Conflict,
            "classified_before_witness_missing",
            "write-capable executor operations require an exact classified before witness",
            false,
        )
    })?;
    let after = operation.after_witness.as_ref().ok_or_else(|| {
        executor_error(
            ErrorKind::Conflict,
            "classified_after_witness_missing",
            "write-capable executor operations require an exact classified after witness",
            false,
        )
    })?;
    if !application.already_applied
        && (&application.before != before || &application.after != after)
    {
        return Err(executor_error(
            ErrorKind::StaleState,
            "canonical_application_witness_changed",
            "canonical mutation result differs from the exact classified before/after witnesses",
            true,
        ));
    }
    application.before = before.clone();
    application.after = after.clone();
    Ok(application)
}

/// Decision-bundle persistence state used by a prepared or reconstructed run.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum ExecutorDecisionPlan {
    Pending {
        preview: Box<DecisionLedgerMutationPreview>,
    },
    Retained {
        witness: DecisionLedgerRecordWitness,
    },
}

impl ExecutorDecisionPlan {
    pub(crate) fn witness(&self) -> &DecisionLedgerRecordWitness {
        match self {
            Self::Pending { preview } => &preview.primary,
            Self::Retained { witness } => witness,
        }
    }

    fn apply(
        &self,
        path: &Path,
        dry_run: bool,
    ) -> Result<DecisionLedgerRecordWitness, MachineError> {
        match self {
            Self::Pending { preview } => {
                Ok(apply_decision_ledger_preview(path, preview, dry_run)?.record)
            }
            Self::Retained { witness } => Ok(witness.clone()),
        }
    }
}

/// A workflow validation produced by the canonical v6 workflow service.
///
/// Private sealing prevents callers from fabricating a passing observation.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct ExecutorValidation {
    pub observation: RecordedValidationObservation,
    pub operation: WorkflowOperation,
    pub architecture_context_witness: ContentWitness,
    request: WorkflowRequest,
    #[serde(skip)]
    baseline_records: Vec<V6Record>,
    validation_seal: ContentWitness,
}

/// Runs an allowed read-only validation/reconciliation operation and seals its
/// exact response as receipt evidence.
///
/// # Errors
///
/// Rejects presentation-only workflow operations and any workflow failure.
pub fn validate_executor_workflow(
    dataset: WorkflowDataset<'_>,
    request: &WorkflowRequest,
    validation_id: V6Identity,
    source: V6Identity,
    observed_at: V6Identity,
    producer: elements_schema::AutomationProducer,
) -> Result<ExecutorValidation, MachineError> {
    let response = execute_dataset(dataset, request)?;
    if !matches!(
        response.operation,
        WorkflowOperation::CheckProposedChange | WorkflowOperation::Reconcile
    ) {
        return Err(executor_error(
            ErrorKind::Unsupported,
            "unsupported_validation_operation",
            "executor validation accepts only check_proposed_change or reconcile",
            false,
        ));
    }
    let observation = workflow_observation(
        request,
        &response,
        validation_id,
        source,
        observed_at,
        producer,
    )?;
    let architecture_context_witness = ContentWitness::new(response.source_content_witness.clone())
        .map_err(|error| {
            executor_error(
                ErrorKind::Internal,
                "invalid_workflow_source_witness",
                format!("workflow returned an invalid source witness: {error}"),
                false,
            )
        })?;
    let validation_seal = validation_seal(&observation, request, response.operation)?;
    Ok(ExecutorValidation {
        observation,
        operation: response.operation,
        architecture_context_witness,
        request: request.clone(),
        baseline_records: dataset.v6_records.to_vec(),
        validation_seal,
    })
}

fn workflow_observation(
    request: &WorkflowRequest,
    response: &crate::workflow_v6::WorkflowResponse,
    validation_id: V6Identity,
    source: V6Identity,
    observed_at: V6Identity,
    producer: elements_schema::AutomationProducer,
) -> Result<RecordedValidationObservation, MachineError> {
    let failed = response.items.iter().any(|item| match item {
        WorkflowItem::ProposedConformanceEffect(effect) => effect.hard_failure_claimed,
        WorkflowItem::ReconciliationProjection(projection) => projection.hard_gate,
        _ => false,
    });
    Ok(RecordedValidationObservation {
        validation_id,
        kind: static_identity(match response.operation {
            WorkflowOperation::CheckProposedChange => "validation:proposed-change",
            WorkflowOperation::Reconcile => "validation:reconcile",
            _ => unreachable!("validation operation checked by caller"),
        }),
        source,
        observed_at,
        producer,
        outcome: if failed {
            crate::decision_ledger::RecordedValidationOutcome::Failed
        } else {
            crate::decision_ledger::RecordedValidationOutcome::Passed
        },
        input_witness: content_witness(
            b"elements.automation-executor.validation-input/1\0",
            request,
        )?,
        result_witness: content_witness(
            b"elements.automation-executor.validation-result/1\0",
            response,
        )?,
        codes: if failed {
            vec![static_identity("validation:hard-gate")]
        } else {
            vec![static_identity("validation:passed")]
        },
    })
}

/// Receipt identities and immutable relation for one execution attempt.
#[derive(Clone, Debug)]
pub struct ExecutorReceiptPlan {
    pub mutation: DecisionLedgerMutation,
    pub relation: ReceiptRelation,
    pub idempotency_key: ContentWitness,
    pub rationale_code: V6Identity,
    pub rationale: String,
}

/// Complete request used to classify and build one executor plan.
pub struct ExecutorPrepareRequest<'a> {
    pub run_id: &'a V6Identity,
    pub repository_root: &'a Path,
    pub catalog: &'a AutomationPolicyCatalog,
    pub classification: &'a RiskClassificationRequest<'a>,
    pub mutation: CanonicalExecutorMutation,
    pub decision_mutation: &'a DecisionLedgerMutation,
    pub receipt: Option<&'a ExecutorReceiptPlan>,
    pub proposer: &'a RecordedAttribution,
    pub reviews: &'a [RecordedReview],
    pub applier: Option<&'a RecordedAttribution>,
    pub queue_group_id: Option<&'a str>,
    pub architecture_context_witness: &'a ContentWitness,
    pub validations: &'a [ExecutorValidation],
    pub focus: ExecutorFocus,
    pub interaction: ExecutorInteraction,
    pub interaction_confirmation: Option<&'a ContentWitness>,
    pub rationale_code: &'a V6Identity,
    pub rationale: &'a str,
}

/// Sealed executable plan. The service rechecks its witness before every run.
#[derive(Clone, Debug, Serialize)]
pub struct PreparedExecutorRun {
    pub run_id: V6Identity,
    pub state: ExecutorState,
    pub reason_code: String,
    pub focus: ExecutorFocus,
    pub interaction: ExecutorInteraction,
    pub interaction_confirmation: Option<ContentWitness>,
    pub classification: RiskClassification,
    pub decision: ExecutorDecisionPlan,
    pub mutation: CanonicalExecutorMutation,
    pub receipt: Option<ExecutorReceiptPlanSnapshot>,
    pub proposer: RecordedAttribution,
    pub reviews: Vec<RecordedReview>,
    pub applier: Option<RecordedAttribution>,
    pub architecture_context_witness: ContentWitness,
    pub validations: Vec<RecordedValidationObservation>,
    pub authority_witness: ContentWitness,
    pub plan_witness: ContentWitness,
    validation_plans: Vec<ExecutorValidation>,
    revalidation: ExecutorRevalidationSnapshot,
    plan_seal: ContentWitness,
}

#[derive(Clone, Debug, Serialize)]
struct ExecutorRevalidationSnapshot {
    invocation_override: Option<ProfileSelectionTarget>,
    delegation_lifetime_seconds: u64,
    evidence: Vec<AutomationEvidence>,
    actions: Vec<ActionRiskInput>,
}

/// Serializable owned receipt metadata retained in a prepared run.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ExecutorReceiptPlanSnapshot {
    pub mutation: DecisionLedgerMutation,
    pub relation: ReceiptRelation,
    pub idempotency_key: ContentWitness,
    pub rationale_code: V6Identity,
    pub rationale: String,
}

impl From<&ExecutorReceiptPlan> for ExecutorReceiptPlanSnapshot {
    fn from(value: &ExecutorReceiptPlan) -> Self {
        Self {
            mutation: value.mutation.clone(),
            relation: value.relation.clone(),
            idempotency_key: value.idempotency_key.clone(),
            rationale_code: value.rationale_code.clone(),
            rationale: value.rationale.clone(),
        }
    }
}

/// Builds and seals an exact plan without mutating repository state.
///
/// # Errors
///
/// Rejects mismatched actions, noncanonical targets, invalid validation seals,
/// unsupported multi-write batches, or any failed classifier/ledger preflight.
#[allow(clippy::too_many_lines)]
pub fn prepare_executor_run(
    decision_ledger_path: &Path,
    request: &ExecutorPrepareRequest<'_>,
) -> Result<PreparedExecutorRun, MachineError> {
    let canonical_selection = request
        .repository_root
        .join(DEFAULT_PROFILE_SELECTION_STORE);
    if request.classification.selection_store_path != canonical_selection {
        return Err(executor_error(
            ErrorKind::InvalidInput,
            "noncanonical_selection_store",
            "executor classification must resolve the repository's canonical profile-selection store",
            false,
        ));
    }
    if request.classification.actions.len() != 1 {
        return Err(executor_error(
            ErrorKind::Unsupported,
            "multi_mutation_batch_unsupported",
            "this executor version admits exactly one atomic canonical mutation per run",
            false,
        ));
    }
    let action = &request.classification.actions[0].operation;
    if action.action_id != *request.mutation.action_id()
        || action.action_class != request.mutation.action_class()
        || action.payload_witness != request.mutation.proposal_digest()?
    {
        return Err(executor_error(
            ErrorKind::Conflict,
            "mutation_action_mismatch",
            "canonical mutation identity, class, and payload must match the classified operation",
            false,
        ));
    }
    let mut dry_run = request
        .mutation
        .dry_run(request.repository_root, request.classification.project_id)?;
    if dry_run.already_applied
        && let (Some(before), Some(after)) = (&action.before_witness, &action.after_witness)
    {
        dry_run.before = before.clone();
        dry_run.after = after.clone();
    }
    if action.before_witness.as_ref() != Some(&dry_run.before)
        || action.after_witness.as_ref() != Some(&dry_run.after)
    {
        return Err(executor_error(
            ErrorKind::StaleState,
            "mutation_witness_mismatch",
            "classified before/after witnesses do not match the canonical service dry run",
            true,
        ));
    }
    let mut validations = Vec::with_capacity(request.validations.len());
    for validation in request.validations {
        if validation.validation_seal
            != validation_seal(
                &validation.observation,
                &validation.request,
                validation.operation,
            )?
            || validation.architecture_context_witness != *request.architecture_context_witness
        {
            return Err(executor_error(
                ErrorKind::StaleState,
                "invalid_validation",
                "validation was not produced for the exact executor architecture context",
                true,
            ));
        }
        validations.push(validation.observation.clone());
    }
    let classification = classify(request.catalog, request.classification)?;
    let decision = classification.decisions.first().ok_or_else(|| {
        executor_error(
            ErrorKind::Internal,
            "classification_empty",
            "classifier returned no decision for a nonempty request",
            false,
        )
    })?;
    let (mut state, mut reason_code, mut lifecycle) = initial_state(
        decision.handling,
        request.interaction,
        request.interaction_confirmation,
        request.reviews,
        request.applier,
        request.receipt,
    );
    if state == ExecutorState::AutomaticAction && validations.is_empty() {
        state = ExecutorState::Failed;
        reason_code = "validation_required";
        lifecycle = AutomationDecisionLifecycle::Proposed;
    } else if state == ExecutorState::AutomaticAction
        && !request
            .validations
            .iter()
            .any(|validation| request.mutation.validates_exact_change(&validation.request))
    {
        state = ExecutorState::Failed;
        reason_code = "validation_not_bound_to_mutation";
        lifecycle = AutomationDecisionLifecycle::Proposed;
    } else if state == ExecutorState::AutomaticAction
        && validations.iter().any(|validation| {
            validation.outcome == crate::decision_ledger::RecordedValidationOutcome::Failed
        })
    {
        state = ExecutorState::Failed;
        reason_code = "validation_hard_gate";
        lifecycle = AutomationDecisionLifecycle::Proposed;
    } else if state == ExecutorState::AutomaticAction
        && request
            .applier
            .is_some_and(|applier| applier.occurred_at != classification.evaluated_at)
    {
        state = ExecutorState::Failed;
        reason_code = "application_time_not_revalidated";
        lifecycle = AutomationDecisionLifecycle::Proposed;
    }
    let decision_request = DecisionBundlePreviewRequest {
        classification: &classification,
        action_ids: std::slice::from_ref(&action.action_id),
        queue_group_id: request.queue_group_id,
        architecture_context_witness: request.architecture_context_witness,
        mutation: request.decision_mutation,
        proposer: request.proposer,
        reviews: request.reviews,
        applier: if matches!(lifecycle, AutomationDecisionLifecycle::Approved) {
            request.applier
        } else {
            None
        },
        lifecycle,
        rationale_code: request.rationale_code,
        rationale: request.rationale,
    };
    let decision = match preview_decision_bundle(decision_ledger_path, &decision_request) {
        Ok(preview) => ExecutorDecisionPlan::Pending {
            preview: Box::new(preview),
        },
        Err(error) => {
            match retained_decision_bundle(
                decision_ledger_path,
                &decision_request,
                &classification,
                action,
            )? {
                Some(witness) => ExecutorDecisionPlan::Retained { witness },
                None => return Err(error),
            }
        }
    };
    let receipt = request.receipt.map(ExecutorReceiptPlanSnapshot::from);
    let mut plan = PreparedExecutorRun {
        run_id: request.run_id.clone(),
        state,
        reason_code: reason_code.into(),
        focus: request.focus,
        interaction: request.interaction,
        interaction_confirmation: request.interaction_confirmation.cloned(),
        classification,
        decision,
        mutation: request.mutation.clone(),
        receipt,
        proposer: request.proposer.clone(),
        reviews: request.reviews.to_vec(),
        applier: request.applier.cloned(),
        architecture_context_witness: request.architecture_context_witness.clone(),
        validations,
        authority_witness: zero_witness(),
        plan_witness: zero_witness(),
        validation_plans: request.validations.to_vec(),
        revalidation: ExecutorRevalidationSnapshot {
            invocation_override: request.classification.invocation_override.cloned(),
            delegation_lifetime_seconds: request.classification.delegation_lifetime_seconds,
            evidence: request.classification.evidence.to_vec(),
            actions: request.classification.actions.to_vec(),
        },
        plan_seal: zero_witness(),
    };
    plan.authority_witness = authority_witness(&plan)?;
    plan.plan_witness = plan_witness(&plan)?;
    plan.plan_seal = plan_seal(&plan.plan_witness);
    Ok(plan)
}

fn initial_state(
    handling: AutomationHandling,
    interaction: ExecutorInteraction,
    interaction_confirmation: Option<&ContentWitness>,
    reviews: &[RecordedReview],
    applier: Option<&RecordedAttribution>,
    receipt: Option<&ExecutorReceiptPlan>,
) -> (ExecutorState, &'static str, AutomationDecisionLifecycle) {
    match handling {
        AutomationHandling::Blocked => (
            ExecutorState::Blocked,
            "policy_or_delegation_blocked",
            AutomationDecisionLifecycle::Denied,
        ),
        AutomationHandling::HumanDecision if reviews.is_empty() => (
            ExecutorState::HumanDecision,
            "human_decision_required",
            AutomationDecisionLifecycle::AwaitingReview,
        ),
        AutomationHandling::Checkpoint if reviews.is_empty() => (
            ExecutorState::Checkpoint,
            "policy_checkpoint_required",
            AutomationDecisionLifecycle::AwaitingReview,
        ),
        AutomationHandling::AutomaticAction
            if interaction == ExecutorInteraction::ConfirmBeforeApply
                && interaction_confirmation.is_none() =>
        {
            (
                ExecutorState::Checkpoint,
                "interaction_checkpoint_requested",
                AutomationDecisionLifecycle::AwaitingReview,
            )
        }
        _ if applier.is_none() => (
            ExecutorState::Blocked,
            "authorized_applier_required",
            AutomationDecisionLifecycle::Proposed,
        ),
        _ if receipt.is_none() => (
            ExecutorState::Checkpoint,
            "receipt_plan_required",
            AutomationDecisionLifecycle::Approved,
        ),
        _ => (
            ExecutorState::AutomaticAction,
            "automatic_action_authorized",
            AutomationDecisionLifecycle::Approved,
        ),
    }
}

/// Cooperative cancellation request checked before the atomic mutation.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize)]
pub struct ExecutorCancellation {
    pub requested: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub witness: Option<ContentWitness>,
}

/// Apply-time boundary to the authoritative delegation provider.
///
/// Implementations must re-read current delegation and policy heads, current
/// revocation/expiry state, and consumed replay witnesses, then call the
/// canonical delegation validator. Returning a retained preparation-time
/// result does not satisfy this contract.
pub trait ExecutorDelegationRevalidator: Send + Sync {
    /// Revalidates the exact classified action at application time.
    ///
    /// # Errors
    ///
    /// Returns the canonical delegation validator's fail-closed result.
    fn revalidate(
        &self,
        action_id: &V6Identity,
        evaluated_at: &V6Identity,
    ) -> Result<ValidatedDelegation, MachineError>;
}

impl<F> ExecutorDelegationRevalidator for F
where
    F: Fn(&V6Identity, &V6Identity) -> Result<ValidatedDelegation, MachineError> + Send + Sync,
{
    fn revalidate(
        &self,
        action_id: &V6Identity,
        evaluated_at: &V6Identity,
    ) -> Result<ValidatedDelegation, MachineError> {
        self(action_id, evaluated_at)
    }
}

/// One executor invocation result.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ExecutorOutcome {
    pub run_id: V6Identity,
    pub state: ExecutorState,
    pub reason_code: String,
    pub plan_witness: ContentWitness,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decision_bundle: Option<DecisionLedgerRecordWitness>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub receipt: Option<DecisionLedgerRecordWitness>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reversal: Option<ExecutorReversalPreview>,
}

/// Sealed compensating-operation input for the later reversal workflow.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ExecutorReversalPreview {
    pub action_id: V6Identity,
    pub action_class: AutomationActionClass,
    pub decision_bundle: DecisionLedgerRecordWitness,
    pub operation_witness: ContentWitness,
    pub before_witness: ContentWitness,
    pub after_witness: ContentWitness,
    pub reversal_witness: ContentWitness,
}

/// Executes, dry-runs, or witness-resumes one sealed plan.
///
/// Dry-run calls every underlying service in dry-run mode and writes neither
/// the decision ledger, executor journal, nor mutation target.
///
/// # Errors
///
/// Returns typed failures for tampered plans/journals and durable I/O errors.
#[allow(clippy::too_many_lines)]
pub fn execute_executor_run(
    repository_root: &Path,
    decision_ledger_path: &Path,
    journal_path: &Path,
    plan: &PreparedExecutorRun,
    dry_run: bool,
    cancellation: &ExecutorCancellation,
) -> Result<ExecutorOutcome, MachineError> {
    execute_executor_run_with_delegation(
        repository_root,
        decision_ledger_path,
        journal_path,
        plan,
        None,
        dry_run,
        cancellation,
    )
}

/// Executes a sealed plan with an apply-time authoritative delegation query.
///
/// Authorized delegated actions fail recoverably unless `revalidator`
/// supplies a fresh canonical validation result. Non-delegated blocked paths
/// do not require a provider.
///
/// # Errors
///
/// Returns typed failures for tampered plans/journals and durable I/O errors.
#[allow(clippy::too_many_lines)]
pub fn execute_executor_run_with_delegation(
    repository_root: &Path,
    decision_ledger_path: &Path,
    journal_path: &Path,
    plan: &PreparedExecutorRun,
    revalidator: Option<&dyn ExecutorDelegationRevalidator>,
    dry_run: bool,
    cancellation: &ExecutorCancellation,
) -> Result<ExecutorOutcome, MachineError> {
    verify_plan(plan)?;
    let recovered_before_revalidation = if dry_run {
        false
    } else {
        let mut journal = Journal::lock(journal_path)?;
        journal.verify_run(plan)?;
        if let Some(terminal) = journal.complete_for(plan) {
            return Ok(terminal);
        }
        if journal.settled_application(plan).is_some() {
            true
        } else if let Some(decision_bundle) = journal.started_bundle(plan) {
            match plan
                .mutation
                .dry_run(repository_root, &plan.classification.project_id)
                .and_then(|application| exact_application(plan, application))
            {
                Ok(application) if application.already_applied => {
                    journal.append(snapshot(
                        plan,
                        ExecutorState::Recoverable,
                        "canonical_mutation_settled",
                        Some(decision_bundle),
                        None,
                        Some(&application),
                        None,
                    ))?;
                    true
                }
                Ok(_) | Err(_) => false,
            }
        } else {
            false
        }
    };
    if !recovered_before_revalidation
        && let Err(error) = revalidate_authority(repository_root, plan, revalidator)
    {
        let reason = if error
            .details
            .get("executor_code")
            .is_some_and(|code| code == "authority_revalidation_changed")
        {
            "authority_revalidation_changed"
        } else {
            "authority_revalidation_failed"
        };
        if !dry_run {
            let mut journal = Journal::lock(journal_path)?;
            journal.verify_run(plan)?;
            journal.append(snapshot(
                plan,
                ExecutorState::Recoverable,
                reason,
                None,
                None,
                None,
                None,
            ))?;
        }
        return Ok(outcome(
            plan,
            ExecutorState::Recoverable,
            reason,
            None,
            None,
            None,
        ));
    }
    if !matches!(plan.state, ExecutorState::AutomaticAction) {
        if !dry_run {
            let mut journal = Journal::lock(journal_path)?;
            journal.verify_run(plan)?;
            if let Some(settled) = journal.settled_for(plan) {
                return Ok(settled);
            }
            let decision_bundle = plan.decision.apply(decision_ledger_path, false)?;
            journal.append(snapshot(
                plan,
                plan.state,
                &plan.reason_code,
                Some(decision_bundle.clone()),
                None,
                None,
                cancellation.witness.clone(),
            ))?;
            return Ok(outcome(
                plan,
                plan.state,
                &plan.reason_code,
                Some(decision_bundle),
                None,
                None,
            ));
        }
        let decision_bundle = plan.decision.apply(decision_ledger_path, true)?;
        return Ok(outcome(
            plan,
            plan.state,
            &plan.reason_code,
            Some(decision_bundle),
            None,
            None,
        ));
    }

    let receipt_plan = plan.receipt.as_ref().ok_or_else(|| {
        executor_error(
            ErrorKind::Conflict,
            "receipt_plan_missing",
            "an executable plan requires immutable receipt metadata",
            false,
        )
    })?;
    let application_actor = plan.applier.as_ref().ok_or_else(|| {
        executor_error(
            ErrorKind::Conflict,
            "applier_missing",
            "an executable plan requires an authorized applier",
            false,
        )
    })?;

    if dry_run {
        let decision_bundle = plan.decision.apply(decision_ledger_path, true)?;
        plan.mutation
            .dry_run(repository_root, &plan.classification.project_id)?;
        return Ok(outcome(
            plan,
            ExecutorState::AutomaticAction,
            "dry_run_validated",
            Some(decision_bundle),
            None,
            None,
        ));
    }

    let mut journal = Journal::lock(journal_path)?;
    journal.verify_run(plan)?;
    if let Some(terminal) = journal.complete_for(plan) {
        return Ok(terminal);
    }
    let decision_bundle = plan.decision.apply(decision_ledger_path, false)?;
    let settled_application = journal.settled_application(plan);
    if cancellation.requested && settled_application.is_none() {
        journal.append(snapshot(
            plan,
            ExecutorState::Recoverable,
            "cancelled_before_atomic_mutation",
            Some(decision_bundle.clone()),
            None,
            None,
            cancellation.witness.clone(),
        ))?;
        return Ok(outcome(
            plan,
            ExecutorState::Recoverable,
            "cancelled_before_atomic_mutation",
            Some(decision_bundle),
            None,
            None,
        ));
    }
    let application = if let Some(settled) = settled_application {
        settled
    } else {
        journal.append(snapshot(
            plan,
            ExecutorState::AutomaticAction,
            "canonical_mutation_started",
            Some(decision_bundle.clone()),
            None,
            None,
            None,
        ))?;
        let application =
            match plan
                .mutation
                .apply(repository_root, &plan.classification.project_id, false)
            {
                Ok(result) => match exact_application(plan, result) {
                    Ok(exact) => exact,
                    Err(_error) => {
                        journal.append(snapshot(
                            plan,
                            ExecutorState::Recoverable,
                            "canonical_mutation_witness_changed",
                            Some(decision_bundle.clone()),
                            None,
                            None,
                            None,
                        ))?;
                        return Ok(outcome(
                            plan,
                            ExecutorState::Recoverable,
                            "canonical_mutation_witness_changed",
                            Some(decision_bundle),
                            None,
                            None,
                        ));
                    }
                },
                Err(error) => {
                    let state = if error.recoverable
                        || matches!(error.kind, ErrorKind::Conflict | ErrorKind::StaleState)
                    {
                        ExecutorState::Recoverable
                    } else {
                        ExecutorState::Failed
                    };
                    let reason = format!("canonical_mutation_{}", error.kind.as_str());
                    journal.append(snapshot(
                        plan,
                        state,
                        &reason,
                        Some(decision_bundle.clone()),
                        None,
                        None,
                        None,
                    ))?;
                    return Ok(outcome(
                        plan,
                        state,
                        &reason,
                        Some(decision_bundle),
                        None,
                        None,
                    ));
                }
            };
        journal.append(snapshot(
            plan,
            ExecutorState::Recoverable,
            "canonical_mutation_settled",
            Some(decision_bundle.clone()),
            None,
            Some(&application),
            None,
        ))?;
        application
    };
    let post_validation = validate_after_mutation(repository_root, plan);
    let Ok((validations, architecture_context_after)) = post_validation else {
        let reversal = reversal_preview(plan, &application)?;
        journal.append(snapshot(
            plan,
            ExecutorState::Failed,
            "post_write_validation_failed",
            Some(decision_bundle.clone()),
            None,
            Some(&application),
            None,
        ))?;
        return Ok(outcome(
            plan,
            ExecutorState::Failed,
            "post_write_validation_failed",
            Some(decision_bundle),
            None,
            Some(reversal),
        ));
    };
    if validations.iter().any(|validation| {
        validation.outcome == crate::decision_ledger::RecordedValidationOutcome::Failed
    }) {
        let reversal = reversal_preview(plan, &application)?;
        journal.append(snapshot(
            plan,
            ExecutorState::Failed,
            "post_write_validation_hard_gate",
            Some(decision_bundle.clone()),
            None,
            Some(&application),
            None,
        ))?;
        return Ok(outcome(
            plan,
            ExecutorState::Failed,
            "post_write_validation_hard_gate",
            Some(decision_bundle),
            None,
            Some(reversal),
        ));
    }
    let validation_witnesses = validations
        .iter()
        .map(|validation| validation.result_witness.clone())
        .collect::<Vec<_>>();

    let decision = &plan.classification.decisions[0];
    let results = vec![RecordedOperationResult {
        action_id: decision.action_id.clone(),
        decision_witness: decision.decision_witness.clone(),
        operation_witness: decision.operation_witness.clone(),
        outcome: if application.already_applied {
            OperationResultOutcome::AlreadyApplied
        } else {
            OperationResultOutcome::Applied
        },
        before_witness: Some(application.before.clone()),
        after_witness: Some(application.after.clone()),
        result_codes: vec![static_identity(if application.already_applied {
            "executor:already-applied"
        } else {
            "executor:applied"
        })],
        validation_witnesses,
    }];
    let receipt_request = ExecutionReceiptPreviewRequest {
        decision_bundle: &decision_bundle,
        mutation: &receipt_plan.mutation,
        proposer: &plan.proposer,
        reviewers: &plan.reviews,
        applier: Some(application_actor),
        relation: &receipt_plan.relation,
        idempotency_key: &receipt_plan.idempotency_key,
        results: &results,
        validations: &validations,
        architecture_context_before: &plan.architecture_context_witness,
        architecture_context_after: Some(&architecture_context_after),
        rationale_code: &receipt_plan.rationale_code,
        rationale: &receipt_plan.rationale,
    };
    let receipt_record = retained_receipt(
        decision_ledger_path,
        plan,
        receipt_plan,
        &decision_bundle,
        &results,
        &validations,
        &architecture_context_after,
        application_actor,
    )
    .and_then(|retained| {
        retained.map_or_else(
            || {
                preview_execution_receipt(decision_ledger_path, &receipt_request)
                    .and_then(|preview| {
                        apply_decision_ledger_preview(decision_ledger_path, &preview, false)
                    })
                    .map(|response| response.record)
            },
            Ok,
        )
    });
    let Ok(receipt_record) = receipt_record else {
        let reversal = reversal_preview(plan, &application)?;
        journal.append(snapshot(
            plan,
            ExecutorState::Recoverable,
            "receipt_recording_pending",
            Some(decision_bundle.clone()),
            None,
            Some(&application),
            None,
        ))?;
        return Ok(outcome(
            plan,
            ExecutorState::Recoverable,
            "receipt_recording_pending",
            Some(decision_bundle),
            None,
            Some(reversal),
        ));
    };
    let reversal = reversal_preview(plan, &application)?;
    journal.append(snapshot(
        plan,
        ExecutorState::Complete,
        "execution_complete",
        Some(decision_bundle.clone()),
        Some(receipt_record.clone()),
        Some(&application),
        None,
    ))?;
    Ok(outcome(
        plan,
        ExecutorState::Complete,
        "execution_complete",
        Some(decision_bundle),
        Some(receipt_record),
        Some(reversal),
    ))
}

/// Resumes an exact reconstructed plan after process loss.
///
/// The caller-held witness prevents silently substituting a different
/// preparation. Review transitions use `execute_executor_run` directly after
/// preparing the newly reviewed plan under the same run authority.
///
/// # Errors
///
/// Rejects a reconstructed plan whose witness differs from the caller's
/// durable expected witness.
pub fn resume_executor_run(
    repository_root: &Path,
    decision_ledger_path: &Path,
    journal_path: &Path,
    expected_plan_witness: &ContentWitness,
    plan: &PreparedExecutorRun,
    revalidator: Option<&dyn ExecutorDelegationRevalidator>,
    cancellation: &ExecutorCancellation,
) -> Result<ExecutorOutcome, MachineError> {
    if &plan.plan_witness != expected_plan_witness {
        return Err(executor_error(
            ErrorKind::StaleState,
            "resume_plan_witness_mismatch",
            "reconstructed executor plan differs from the durable expected plan witness",
            false,
        ));
    }
    execute_executor_run_with_delegation(
        repository_root,
        decision_ledger_path,
        journal_path,
        plan,
        revalidator,
        false,
        cancellation,
    )
}

#[allow(clippy::too_many_arguments)]
fn retained_receipt(
    path: &Path,
    plan: &PreparedExecutorRun,
    receipt_plan: &ExecutorReceiptPlanSnapshot,
    decision_bundle: &DecisionLedgerRecordWitness,
    results: &[RecordedOperationResult],
    validations: &[RecordedValidationObservation],
    architecture_context_after: &ContentWitness,
    applier: &RecordedAttribution,
) -> Result<Option<DecisionLedgerRecordWitness>, MachineError> {
    let records = load_decision_ledger(path)?;
    let retained = records.iter().find(|record| match record {
        DecisionLedgerRecord::DecisionBundle(_) => false,
        DecisionLedgerRecord::ExecutionReceipt(receipt) => {
            receipt.revision.revision_id == receipt_plan.mutation.revision_id
        }
    });
    let Some(DecisionLedgerRecord::ExecutionReceipt(receipt)) = retained else {
        return Ok(None);
    };
    let exact = receipt.revision.stable_id == receipt_plan.mutation.stable_id
        && receipt.revision.recorded_at == receipt_plan.mutation.recorded_at
        && receipt.revision.recorded_by == receipt_plan.mutation.recorded_by
        && receipt.revision.producer == receipt_plan.mutation.producer
        && receipt.project_id == plan.classification.project_id
        && receipt.decision_bundle == *decision_bundle
        && receipt.classification_witness == plan.classification.classification_witness
        && receipt.architecture_context_before == plan.architecture_context_witness
        && receipt.architecture_context_after.as_ref() == Some(architecture_context_after)
        && receipt.proposer == plan.proposer
        && receipt.reviewers == plan.reviews
        && receipt.applier.as_ref() == Some(applier)
        && receipt.relation == receipt_plan.relation
        && receipt.idempotency_key == receipt_plan.idempotency_key
        && receipt.results == results
        && receipt.outcome == AutomationExecutionOutcome::Complete
        && receipt.validations == validations
        && receipt.rationale_code == receipt_plan.rationale_code
        && receipt.rationale == receipt_plan.rationale;
    if !exact {
        return Err(executor_error(
            ErrorKind::Conflict,
            "receipt_revision_collision",
            "retained receipt revision identity has different execution content",
            true,
        ));
    }
    Ok(Some(DecisionLedgerRecordWitness {
        stable_id: receipt.revision.stable_id.clone(),
        revision_id: receipt.revision.revision_id.clone(),
        content_witness: receipt.revision.content_witness.clone(),
    }))
}

fn retained_decision_bundle(
    path: &Path,
    request: &DecisionBundlePreviewRequest<'_>,
    classification: &RiskClassification,
    action: &elements_schema::AutomationOperation,
) -> Result<Option<DecisionLedgerRecordWitness>, MachineError> {
    let records = load_decision_ledger(path)?;
    let retained = records.iter().find(|record| match record {
        DecisionLedgerRecord::DecisionBundle(bundle) => {
            bundle.revision.revision_id == request.mutation.revision_id
        }
        DecisionLedgerRecord::ExecutionReceipt(_) => false,
    });
    let Some(DecisionLedgerRecord::DecisionBundle(bundle)) = retained else {
        return Ok(None);
    };
    let expected_decision = classification.decisions.first().ok_or_else(|| {
        executor_error(
            ErrorKind::Internal,
            "classification_empty",
            "classifier returned no decision for retained bundle verification",
            false,
        )
    })?;
    let mut reviews = request.reviews.to_vec();
    reviews.sort_by(|left, right| {
        left.review
            .reviewed_at
            .cmp(&right.review.reviewed_at)
            .then_with(|| left.review.review_id.cmp(&right.review.review_id))
    });
    let group_matches = match (request.queue_group_id, bundle.group.as_ref()) {
        (None, None) => true,
        (Some(expected), Some(group)) => {
            group.group_id == expected
                && group.action_ids == [action.action_id.clone()]
                && group.decision_witnesses == [expected_decision.decision_witness.clone()]
        }
        _ => false,
    };
    let exact = bundle.revision.stable_id == request.mutation.stable_id
        && bundle.revision.recorded_at == request.mutation.recorded_at
        && bundle.revision.recorded_by == request.mutation.recorded_by
        && bundle.revision.producer == request.mutation.producer
        && bundle.project_id == classification.project_id
        && bundle.profile.project_id == classification.effective_selection.project_id
        && bundle.profile.profile_id == classification.effective_selection.profile_id
        && bundle.profile.resolution_witness
            == *classification.effective_selection.resolution_witness()
        && bundle.evaluated_at == classification.evaluated_at
        && bundle.classification_input_witness == classification.input_witness
        && bundle.classification_witness == classification.classification_witness
        && bundle.catalog_witness == classification.catalog_witness
        && bundle.architecture_context_witness == *request.architecture_context_witness
        && bundle.proposer == *request.proposer
        && bundle.reviews == reviews
        && bundle.applier.as_ref() == request.applier
        && group_matches
        && bundle.decisions.len() == 1
        && bundle.decisions[0].action_id == action.action_id
        && bundle.decisions[0].operation == *action
        && bundle.decisions[0].operation_witness == expected_decision.operation_witness
        && bundle.decisions[0].decision_witness == expected_decision.decision_witness
        && bundle.lifecycle == request.lifecycle
        && bundle.rationale_code == *request.rationale_code
        && bundle.rationale == request.rationale;
    if !exact {
        return Err(executor_error(
            ErrorKind::Conflict,
            "decision_revision_collision",
            "retained decision-bundle revision identity has different execution content",
            true,
        ));
    }
    Ok(Some(DecisionLedgerRecordWitness {
        stable_id: bundle.revision.stable_id.clone(),
        revision_id: bundle.revision.revision_id.clone(),
        content_witness: bundle.revision.content_witness.clone(),
    }))
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct JournalRevision {
    schema_version: String,
    run_id: V6Identity,
    revision: u64,
    authority_witness: ContentWitness,
    plan_witness: ContentWitness,
    state: ExecutorState,
    reason_code: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    decision_bundle: Option<DecisionLedgerRecordWitness>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    receipt: Option<DecisionLedgerRecordWitness>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    mutation_before: Option<ContentWitness>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    mutation_after: Option<ContentWitness>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    mutation_outcome: Option<OperationResultOutcome>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    cancellation_witness: Option<ContentWitness>,
    content_witness: ContentWitness,
}

struct Journal {
    path: PathBuf,
    _lock: File,
    bytes: Vec<u8>,
    records: Vec<JournalRevision>,
}

const fn permits_plan_transition(from: ExecutorState, to: ExecutorState) -> bool {
    matches!(
        (from, to),
        (
            ExecutorState::HumanDecision | ExecutorState::Checkpoint,
            ExecutorState::AutomaticAction
                | ExecutorState::Blocked
                | ExecutorState::Failed
                | ExecutorState::Recoverable
        )
    )
}

impl Journal {
    fn lock(path: &Path) -> Result<Self, MachineError> {
        let parent = path.parent().unwrap_or_else(|| Path::new("."));
        fs::create_dir_all(parent).map_err(|error| {
            executor_io_error("create executor journal directory", parent, &error)
        })?;
        let mut name = path
            .file_name()
            .map_or_else(|| OsString::from("automation-executor"), OsString::from);
        name.push(".lock");
        let lock_path = parent.join(name);
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&lock_path)
            .map_err(|error| executor_io_error("open executor lock", &lock_path, &error))?;
        lock.lock()
            .map_err(|error| executor_io_error("lock executor journal", &lock_path, &error))?;
        let bytes = match fs::read(path) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == io::ErrorKind::NotFound => Vec::new(),
            Err(error) => return Err(executor_io_error("read executor journal", path, &error)),
        };
        if bytes.len() > MAX_AUTOMATION_EXECUTOR_JOURNAL_BYTES {
            return Err(executor_error(
                ErrorKind::InvalidInput,
                "journal_too_large",
                "executor journal exceeds its hard byte bound",
                false,
            ));
        }
        let mut records = Vec::new();
        let mut run_heads = std::collections::BTreeMap::new();
        for (index, line) in bytes.split(|byte| *byte == b'\n').enumerate() {
            if line.iter().all(u8::is_ascii_whitespace) {
                continue;
            }
            let record: JournalRevision = serde_json::from_slice(line).map_err(|error| {
                executor_error(
                    ErrorKind::InvalidInput,
                    "malformed_journal",
                    format!("executor journal line {} is malformed: {error}", index + 1),
                    false,
                )
            })?;
            verify_journal_record(&record)?;
            match run_heads.get(&record.run_id) {
                None if record.revision == 1 => {}
                Some((revision, authority, witness, state))
                    if record.revision == revision + 1
                        && *authority == record.authority_witness
                        && (*witness == record.plan_witness
                            || permits_plan_transition(*state, record.state)) => {}
                _ => {
                    return Err(executor_error(
                        ErrorKind::InvalidInput,
                        "invalid_journal_chain",
                        "executor journal revisions must be contiguous and retain authority across an admitted checkpoint transition",
                        false,
                    ));
                }
            }
            run_heads.insert(
                record.run_id.clone(),
                (
                    record.revision,
                    record.authority_witness.clone(),
                    record.plan_witness.clone(),
                    record.state,
                ),
            );
            records.push(record);
        }
        if records.len() > MAX_AUTOMATION_EXECUTOR_JOURNAL_RECORDS {
            return Err(executor_error(
                ErrorKind::InvalidInput,
                "journal_record_limit",
                "executor journal exceeds its hard record bound",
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

    fn verify_run(&self, plan: &PreparedExecutorRun) -> Result<(), MachineError> {
        let latest = self
            .records
            .iter()
            .rev()
            .find(|record| record.run_id == plan.run_id);
        let Some(latest) = latest else {
            return Ok(());
        };
        if latest.plan_witness == plan.plan_witness {
            return Ok(());
        }
        if latest.authority_witness != plan.authority_witness
            || !permits_plan_transition(latest.state, plan.state)
        {
            return Err(executor_error(
                ErrorKind::StaleState,
                "run_witness_mismatch",
                "executor resume requires the exact plan or an admitted review transition under identical authority",
                false,
            ));
        }
        Ok(())
    }

    fn complete_for(&self, plan: &PreparedExecutorRun) -> Option<ExecutorOutcome> {
        self.records
            .iter()
            .rev()
            .find(|record| {
                record.run_id == plan.run_id
                    && record.plan_witness == plan.plan_witness
                    && record.state == ExecutorState::Complete
            })
            .map(|record| {
                outcome(
                    plan,
                    record.state,
                    &record.reason_code,
                    record.decision_bundle.clone(),
                    record.receipt.clone(),
                    match (
                        record.mutation_before.clone(),
                        record.mutation_after.clone(),
                        record.decision_bundle.clone(),
                    ) {
                        (Some(before), Some(after), Some(bundle)) => {
                            let applied = MutationApplication {
                                already_applied: true,
                                before,
                                after,
                            };
                            reversal_preview(plan, &applied).ok().map(|mut value| {
                                value.decision_bundle = bundle;
                                value
                            })
                        }
                        _ => None,
                    },
                )
            })
    }

    fn settled_for(&self, plan: &PreparedExecutorRun) -> Option<ExecutorOutcome> {
        self.records
            .iter()
            .rev()
            .find(|record| {
                record.run_id == plan.run_id
                    && record.plan_witness == plan.plan_witness
                    && record.state == plan.state
                    && record.decision_bundle.is_some()
            })
            .map(|record| {
                outcome(
                    plan,
                    record.state,
                    &record.reason_code,
                    record.decision_bundle.clone(),
                    record.receipt.clone(),
                    None,
                )
            })
    }

    fn settled_application(&self, plan: &PreparedExecutorRun) -> Option<MutationApplication> {
        self.records.iter().rev().find_map(|record| {
            if record.run_id != plan.run_id || record.plan_witness != plan.plan_witness {
                return None;
            }
            match (
                record.mutation_before.clone(),
                record.mutation_after.clone(),
                record.mutation_outcome,
            ) {
                (Some(before), Some(after), Some(outcome))
                    if matches!(
                        outcome,
                        OperationResultOutcome::Applied | OperationResultOutcome::AlreadyApplied
                    ) =>
                {
                    Some(MutationApplication {
                        already_applied: outcome == OperationResultOutcome::AlreadyApplied,
                        before,
                        after,
                    })
                }
                _ => None,
            }
        })
    }

    fn started_bundle(&self, plan: &PreparedExecutorRun) -> Option<DecisionLedgerRecordWitness> {
        self.records.iter().rev().find_map(|record| {
            (record.run_id == plan.run_id
                && record.plan_witness == plan.plan_witness
                && record.reason_code == "canonical_mutation_started")
                .then(|| record.decision_bundle.clone())
                .flatten()
        })
    }

    fn append(&mut self, mut record: JournalRevision) -> Result<(), MachineError> {
        record.revision = self
            .records
            .iter()
            .filter(|existing| existing.run_id == record.run_id)
            .map(|existing| existing.revision)
            .max()
            .unwrap_or(0)
            .saturating_add(1);
        record.content_witness = journal_record_witness(&record)?;
        let mut encoded = serde_json::to_vec(&record).map_err(|error| {
            executor_error(
                ErrorKind::Internal,
                "journal_encode_failed",
                format!("serialize executor journal revision: {error}"),
                true,
            )
        })?;
        encoded.push(b'\n');
        if self.bytes.len().saturating_add(encoded.len()) > MAX_AUTOMATION_EXECUTOR_JOURNAL_BYTES
            || self.records.len().saturating_add(1) > MAX_AUTOMATION_EXECUTOR_JOURNAL_RECORDS
        {
            return Err(executor_error(
                ErrorKind::InvalidInput,
                "journal_bound_exceeded",
                "executor journal append would exceed a hard bound",
                false,
            ));
        }
        self.bytes.extend_from_slice(&encoded);
        crate::merge::write_file(&self.path, &self.bytes)?;
        self.records.push(record);
        Ok(())
    }
}

fn snapshot(
    plan: &PreparedExecutorRun,
    state: ExecutorState,
    reason_code: &str,
    decision_bundle: Option<DecisionLedgerRecordWitness>,
    receipt: Option<DecisionLedgerRecordWitness>,
    application: Option<&MutationApplication>,
    cancellation_witness: Option<ContentWitness>,
) -> JournalRevision {
    JournalRevision {
        schema_version: AUTOMATION_EXECUTOR_VERSION.into(),
        run_id: plan.run_id.clone(),
        revision: 0,
        authority_witness: plan.authority_witness.clone(),
        plan_witness: plan.plan_witness.clone(),
        state,
        reason_code: reason_code.into(),
        decision_bundle,
        receipt,
        mutation_before: application.map(|value| value.before.clone()),
        mutation_after: application.map(|value| value.after.clone()),
        mutation_outcome: application.map(|value| {
            if value.already_applied {
                OperationResultOutcome::AlreadyApplied
            } else {
                OperationResultOutcome::Applied
            }
        }),
        cancellation_witness,
        content_witness: zero_witness(),
    }
}

fn verify_journal_record(record: &JournalRevision) -> Result<(), MachineError> {
    if record.schema_version != AUTOMATION_EXECUTOR_VERSION
        || record.revision == 0
        || record.content_witness != journal_record_witness(record)?
    {
        return Err(executor_error(
            ErrorKind::InvalidInput,
            "invalid_journal_record",
            "executor journal record is unsupported or fails its content witness",
            false,
        ));
    }
    Ok(())
}

fn journal_record_witness(record: &JournalRevision) -> Result<ContentWitness, MachineError> {
    content_witness(
        b"elements.automation-executor.journal-record/1\0",
        &(
            &record.schema_version,
            &record.run_id,
            record.revision,
            &record.authority_witness,
            &record.plan_witness,
            record.state,
            &record.reason_code,
            &record.decision_bundle,
            &record.receipt,
            &record.mutation_before,
            &record.mutation_after,
            record.mutation_outcome,
            &record.cancellation_witness,
        ),
    )
}

fn reversal_preview(
    plan: &PreparedExecutorRun,
    application: &MutationApplication,
) -> Result<ExecutorReversalPreview, MachineError> {
    let decision = &plan.classification.decisions[0];
    let bundle = plan.decision.witness().clone();
    let reversal_witness = content_witness(
        b"elements.automation-executor.reversal-preview/1\0",
        &(
            &decision.action_id,
            decision.operation.action_class,
            &bundle,
            &decision.operation_witness,
            &application.before,
            &application.after,
        ),
    )?;
    Ok(ExecutorReversalPreview {
        action_id: decision.action_id.clone(),
        action_class: decision.operation.action_class,
        decision_bundle: bundle,
        operation_witness: decision.operation_witness.clone(),
        before_witness: application.before.clone(),
        after_witness: application.after.clone(),
        reversal_witness,
    })
}

fn outcome(
    plan: &PreparedExecutorRun,
    state: ExecutorState,
    reason_code: &str,
    decision_bundle: Option<DecisionLedgerRecordWitness>,
    receipt: Option<DecisionLedgerRecordWitness>,
    reversal: Option<ExecutorReversalPreview>,
) -> ExecutorOutcome {
    ExecutorOutcome {
        run_id: plan.run_id.clone(),
        state,
        reason_code: reason_code.into(),
        plan_witness: plan.plan_witness.clone(),
        decision_bundle,
        receipt,
        reversal,
    }
}

fn verify_plan(plan: &PreparedExecutorRun) -> Result<(), MachineError> {
    if plan.authority_witness != authority_witness(plan)?
        || plan.plan_seal != plan_seal(&plan.plan_witness)
        || plan.plan_witness != plan_witness(plan)?
    {
        return Err(executor_error(
            ErrorKind::StaleState,
            "invalid_executor_plan",
            "executor plan was altered after preparation",
            false,
        ));
    }
    Ok(())
}

pub(crate) fn verify_prepared_executor_run(plan: &PreparedExecutorRun) -> Result<(), MachineError> {
    verify_plan(plan)
}

fn plan_witness(plan: &PreparedExecutorRun) -> Result<ContentWitness, MachineError> {
    content_witness(
        b"elements.automation-executor.plan/1\0",
        &(
            AUTOMATION_EXECUTOR_VERSION,
            &plan.run_id,
            plan.state,
            &plan.reason_code,
            &plan.authority_witness,
            plan.decision.witness(),
            &plan.proposer,
            &plan.reviews,
            &plan.applier,
            &plan.interaction_confirmation,
        ),
    )
}

fn authority_witness(plan: &PreparedExecutorRun) -> Result<ContentWitness, MachineError> {
    content_witness(
        b"elements.automation-executor.authority/1\0",
        &(
            AUTOMATION_EXECUTOR_VERSION,
            &plan.run_id,
            &plan.classification.classification_witness,
            &plan.mutation,
            &plan.receipt,
            &plan.architecture_context_witness,
            &plan.validations,
            &plan.revalidation,
        ),
    )
}

fn revalidate_authority(
    repository_root: &Path,
    plan: &PreparedExecutorRun,
    revalidator: Option<&dyn ExecutorDelegationRevalidator>,
) -> Result<(), MachineError> {
    let project_id = &plan.classification.project_id;
    let catalog = load_policy_catalog(
        &repository_root.join(DEFAULT_POLICY_CATALOG_STORE),
        project_id,
    )?;
    let selection_store = repository_root.join(DEFAULT_PROFILE_SELECTION_STORE);
    let selection = resolve_effective_profile(
        &selection_store,
        &catalog,
        project_id,
        plan.revalidation.invocation_override.as_ref(),
        &plan.classification.evaluated_at,
    )?;
    let mut actions = plan.revalidation.actions.clone();
    for action in &mut actions {
        if matches!(
            action.delegation,
            crate::risk_classification::DelegationAssessment::Authorized { .. }
        ) {
            let provider = revalidator.ok_or_else(|| {
                executor_error(
                    ErrorKind::StaleState,
                    "delegation_revalidation_required",
                    "authorized execution requires a fresh authoritative delegation validation",
                    true,
                )
            })?;
            let validated = provider.revalidate(
                &action.operation.action_id,
                &plan.classification.evaluated_at,
            )?;
            action.delegation =
                crate::risk_classification::DelegationAssessment::authorized(&validated)?;
        }
    }
    let current = classify(
        &catalog,
        &RiskClassificationRequest {
            project_id,
            evaluated_at: &plan.classification.evaluated_at,
            effective_selection: &selection,
            selection_store_path: &selection_store,
            invocation_override: plan.revalidation.invocation_override.as_ref(),
            delegation_lifetime_seconds: plan.revalidation.delegation_lifetime_seconds,
            evidence: &plan.revalidation.evidence,
            actions: &actions,
        },
    )?;
    if current.classification_witness != plan.classification.classification_witness {
        return Err(executor_error(
            ErrorKind::StaleState,
            "authority_revalidation_changed",
            "current policy, profile selection, or delegated classification differs from the prepared plan",
            true,
        ));
    }
    Ok(())
}

fn validate_after_mutation(
    repository_root: &Path,
    plan: &PreparedExecutorRun,
) -> Result<(Vec<RecordedValidationObservation>, ContentWitness), MachineError> {
    let retained_assertions = crate::planned_assertion_workflow::retained(
        &repository_root.join(DEFAULT_PLANNED_ASSERTION_STORE),
    )?
    .records;
    let change_ledger = crate::change_ledger::load(&repository_root.join(DEFAULT_CHANGE_LEDGER))?;
    let change_records = change_ledger.records().to_vec();
    let mut observations = Vec::with_capacity(plan.validation_plans.len());
    let mut architecture_context_after = None;
    for validation in &plan.validation_plans {
        let mut records = validation
            .baseline_records
            .iter()
            .filter(|record| !matches!(record, V6Record::PlannedAssertion(_)))
            .cloned()
            .collect::<Vec<_>>();
        records.extend(
            retained_assertions
                .iter()
                .cloned()
                .map(V6Record::PlannedAssertion),
        );
        let response = execute_dataset(
            WorkflowDataset {
                v6_records: &records,
                change_records: &change_records,
            },
            &validation.request,
        )?;
        if response.operation != validation.operation {
            return Err(executor_error(
                ErrorKind::StaleState,
                "validation_operation_changed",
                "post-write workflow operation differs from its sealed preflight",
                true,
            ));
        }
        let context = parse_content_witness(
            "post_write_architecture_context",
            &response.source_content_witness,
        )?;
        if architecture_context_after
            .as_ref()
            .is_some_and(|expected| expected != &context)
        {
            return Err(executor_error(
                ErrorKind::Conflict,
                "validation_context_conflict",
                "post-write validations observed different architecture contexts",
                true,
            ));
        }
        architecture_context_after = Some(context);
        observations.push(workflow_observation(
            &validation.request,
            &response,
            validation.observation.validation_id.clone(),
            validation.observation.source.clone(),
            validation.observation.observed_at.clone(),
            validation.observation.producer.clone(),
        )?);
    }
    observations.push(canonical_mutation_observation(repository_root, plan)?);
    let context = architecture_context_after.ok_or_else(|| {
        executor_error(
            ErrorKind::Conflict,
            "post_write_validation_missing",
            "successful execution requires at least one post-write validation",
            true,
        )
    })?;
    Ok((observations, context))
}

fn canonical_mutation_observation(
    repository_root: &Path,
    plan: &PreparedExecutorRun,
) -> Result<RecordedValidationObservation, MachineError> {
    let application = plan
        .mutation
        .dry_run(repository_root, &plan.classification.project_id)
        .and_then(|value| exact_application(plan, value))?;
    if !application.already_applied {
        return Err(executor_error(
            ErrorKind::StaleState,
            "canonical_mutation_not_retained",
            "post-write canonical validation did not find the exact retained mutation",
            true,
        ));
    }
    Ok(RecordedValidationObservation {
        validation_id: static_identity("validation:canonical-mutation-result"),
        kind: static_identity("validation:canonical-mutation"),
        source: static_identity("source:canonical-mutation-service"),
        observed_at: plan.classification.evaluated_at.clone(),
        producer: plan.proposer.producer.clone(),
        outcome: crate::decision_ledger::RecordedValidationOutcome::Passed,
        input_witness: plan.mutation.proposal_digest()?,
        result_witness: content_witness(
            b"elements.automation-executor.canonical-mutation-result/1\0",
            &(
                plan.mutation.action_id(),
                plan.mutation.action_class(),
                &application.before,
                &application.after,
            ),
        )?,
        codes: vec![static_identity("validation:exact-mutation-retained")],
    })
}

fn plan_seal(witness: &ContentWitness) -> ContentWitness {
    infallible_witness(
        b"elements.automation-executor.plan-seal/1\0",
        witness.as_str(),
    )
}

fn validation_seal(
    observation: &RecordedValidationObservation,
    request: &WorkflowRequest,
    operation: WorkflowOperation,
) -> Result<ContentWitness, MachineError> {
    content_witness(
        b"elements.automation-executor.validation-seal/1\0",
        &(observation, request, operation),
    )
}

fn content_witness(domain: &[u8], value: &impl Serialize) -> Result<ContentWitness, MachineError> {
    let bytes = serde_json::to_vec(value).map_err(|error| {
        executor_error(
            ErrorKind::Internal,
            "witness_serialization_failed",
            format!("serialize executor witness input: {error}"),
            true,
        )
    })?;
    let mut digest = Sha256::new();
    digest.update(domain);
    digest.update(bytes);
    ContentWitness::new(format!("sha256:{:x}", digest.finalize())).map_err(|error| {
        executor_error(
            ErrorKind::Internal,
            "witness_construction_failed",
            format!("construct executor witness: {error}"),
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

fn parse_content_witness(field: &'static str, value: &str) -> Result<ContentWitness, MachineError> {
    ContentWitness::new(value.to_owned()).map_err(|error| {
        executor_error(
            ErrorKind::InvalidInput,
            "invalid_canonical_service_witness",
            format!("{field} is not a valid content witness: {error}"),
            false,
        )
    })
}

fn static_identity(value: &'static str) -> V6Identity {
    V6Identity::new(value).expect("executor constants are valid v6 identities")
}

fn executor_error(
    kind: ErrorKind,
    code: &'static str,
    message: impl Into<String>,
    recoverable: bool,
) -> MachineError {
    MachineError::new(kind, message, recoverable)
        .with_detail("record_family", "automation_executor")
        .with_detail("executor_code", code)
}

fn executor_io_error(operation: &str, path: &Path, error: &io::Error) -> MachineError {
    executor_error(
        ErrorKind::Internal,
        "io_failed",
        format!("{operation} {}: {error}", path.display()),
        true,
    )
    .with_detail("path", path.display().to_string())
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use elements_core::planned_assertions::{
        AssertionProposal, AssertionTransition, ReviewAttribution, RevisionAttribution,
    };
    use elements_schema::{
        AUTOMATION_DELEGATION_SCHEMA_VERSION, AUTOMATION_POLICY_SCHEMA_VERSION, AutomationActor,
        AutomationActorKind, AutomationDefinitionLifecycle, AutomationDelegationRevision,
        AutomationDelegationWitness, AutomationEvidence, AutomationEvidenceFreshness,
        AutomationEvidenceKind, AutomationGovernanceRecord, AutomationHandling,
        AutomationImpactMetric, AutomationOperation, AutomationPolicyRevision,
        AutomationPolicyRule, AutomationPolicyWitness, AutomationProducer,
        AutomationRelationshipVocabularyAuthority, AutomationReview, AutomationReviewDecision,
        AutomationReviewMode, AutomationReviewTiming, AutomationRevision, AutomationRiskSeverity,
        AutomationRoleSeparation, AutomationScope, DelegationAuthorityKind,
        DelegationValidationOutcome, ElementsDelegationValidation, ExternalDelegationAssertion,
        ProjectId, V6Provenance, V6ProvenanceKind, compute_automation_content_witness,
    };
    use tempfile::TempDir;

    use super::*;
    use crate::{
        decision_reversal::{
            ReversalApplyRequest, ReversalGitAdvisory, ReversalPrepareRequest,
            ReversalReceiptRevision, ReversalState, apply_reversal, prepare_reversal,
        },
        delegation_validation::{DelegatedRole, DelegationValidationRequest, validate_delegation},
        planned_assertion_workflow::{preview_proposal, preview_transition},
        policy_catalog::AutomationProfile,
        policy_catalog_store::{apply_policy_preview, preview_custom_policy},
        profile_selection::{
            ProfileSelectionMutation, apply_profile_selection_preview, preview_set_profile,
            resolve_effective_profile, target_for_profile,
        },
        risk_classification::{
            ActionRiskFacts, ActionRiskInput, ArchitectureEffect, DelegationAssessment,
            DelegationFailure, FactStatus, ImpactFacts, MutationKind, PublicSurface,
            RelationshipVocabularyEffect, ReversalSupport, RiskPreflightRequest, ScopeEffect,
            preflight_action,
        },
    };

    const EVALUATED_AT: &str = "2026-07-29T00:00:00Z";
    const RECORDED_AT: &str = "2026-07-29T00:01:00Z";
    const POLICY_RECORD_TYPE: &str = "automation_policy_revision";
    const DELEGATION_RECORD_TYPE: &str = "automation_delegation_revision";

    fn id(value: impl Into<String>) -> V6Identity {
        V6Identity::new(value).expect("test identity is valid")
    }

    fn actor(value: &str) -> AutomationActor {
        AutomationActor {
            actor_id: id(value),
            kind: AutomationActorKind::Agent,
            display_name: None,
        }
    }

    fn producer() -> AutomationProducer {
        AutomationProducer {
            tool_id: id("tool:executor-test"),
            tool_version: id("version:1"),
            model_id: None,
            session_id: Some(id("session:executor-test")),
        }
    }

    fn attribution(value: &str) -> RecordedAttribution {
        attribution_at(value, RECORDED_AT)
    }

    fn attribution_at(value: &str, occurred_at: &str) -> RecordedAttribution {
        RecordedAttribution {
            actor: actor(value),
            producer: producer(),
            occurred_at: id(occurred_at),
        }
    }

    fn witness(value: &str) -> ContentWitness {
        infallible_witness(b"elements.automation-executor.test/1\0", value)
    }

    fn decision_mutation(value: &str) -> DecisionLedgerMutation {
        DecisionLedgerMutation {
            stable_id: id(format!("decision:{value}")),
            revision_id: id(format!("decision-revision:{value}:1")),
            expected_current: None,
            recorded_at: id(RECORDED_AT),
            recorded_by: actor("actor:recorder"),
            producer: producer(),
        }
    }

    fn stamp_governance(record: &mut AutomationGovernanceRecord) {
        match record {
            AutomationGovernanceRecord::Policy(policy) => {
                policy.revision.content_witness = zero_witness();
            }
            AutomationGovernanceRecord::Delegation(delegation) => {
                delegation.revision.content_witness = zero_witness();
            }
            _ => unreachable!("test stamps only policy and delegation records"),
        }
        let content = compute_automation_content_witness(record).unwrap();
        match record {
            AutomationGovernanceRecord::Policy(policy) => {
                policy.revision.content_witness = content;
            }
            AutomationGovernanceRecord::Delegation(delegation) => {
                delegation.revision.content_witness = content;
            }
            _ => unreachable!("test stamps only policy and delegation records"),
        }
    }

    fn policy_witness(policy: &AutomationPolicyRevision) -> AutomationPolicyWitness {
        AutomationPolicyWitness {
            policy_id: policy.policy_id.clone(),
            revision_id: policy.revision.revision_id.clone(),
            content_witness: policy.revision.content_witness.clone(),
        }
    }

    fn delegation_witness(
        delegation: &AutomationDelegationRevision,
    ) -> AutomationDelegationWitness {
        AutomationDelegationWitness {
            delegation_id: delegation.revision.stable_id.clone(),
            revision_id: delegation.revision.revision_id.clone(),
            assertion_witness: delegation.authority.assertion_witness.clone(),
            content_witness: delegation.revision.content_witness.clone(),
        }
    }

    fn automatic_governance_policy(project_id: &V6Identity) -> AutomationPolicyRevision {
        let policy_id = id("policy:executor-automatic");
        let scope = AutomationScope::Project {
            project_id: project_id.clone(),
        };
        let mut record = AutomationGovernanceRecord::Policy(AutomationPolicyRevision {
            schema_version: AUTOMATION_POLICY_SCHEMA_VERSION.into(),
            record_type: POLICY_RECORD_TYPE.into(),
            revision: AutomationRevision {
                stable_id: policy_id.clone(),
                revision_id: id("policy-revision:executor-automatic:1"),
                revision: 1,
                previous_revision_id: None,
                previous_content_witness: None,
                recorded_at: id("2026-07-28T20:00:00Z"),
                recorded_by: actor("human:policy-author"),
                producer: producer(),
                content_witness: zero_witness(),
            },
            policy_id,
            name: "Executor automatic governance test".into(),
            lifecycle: AutomationDefinitionLifecycle::Active,
            applicability: vec![scope.clone()],
            precedence: 10_000,
            rules: vec![AutomationPolicyRule {
                rule_id: id("policy-rule:executor-automatic"),
                action_classes: vec![AutomationActionClass::PlannedArchitecture],
                scopes: vec![scope],
                handling: AutomationHandling::AutomaticAction,
                exception_rule: false,
                self_approval: true,
                review_mode: AutomationReviewMode::None,
                review_timing: AutomationReviewTiming::None,
                role_separation: AutomationRoleSeparation::None,
                self_application: true,
                quorum: 0,
                maximum_risk: AutomationRiskSeverity::Critical,
                impact_metric: AutomationImpactMetric::AffectedElements,
                maximum_impact: 512,
                evidence_max_age_seconds: 3_600,
                required_evidence: Vec::new(),
                mandatory_exception_codes: Vec::new(),
                reversal_required: true,
                relationship_vocabulary_authority:
                    AutomationRelationshipVocabularyAuthority::NotApplicable,
                maximum_delegation_lifetime_seconds: 86_400,
            }],
            effective_from: Some(id("2026-07-28T00:00:00Z")),
            expires_at: None,
            supersedes: None,
            rationale: "test-only explicit automatic governance".into(),
        });
        stamp_governance(&mut record);
        let AutomationGovernanceRecord::Policy(policy) = record else {
            unreachable!()
        };
        policy
    }

    fn delegation(
        project_id: &V6Identity,
        subject: &AutomationActor,
        policy: &AutomationPolicyRevision,
    ) -> AutomationDelegationRevision {
        let assertion_witness = witness("external-authority");
        let mut record = AutomationGovernanceRecord::Delegation(AutomationDelegationRevision {
            schema_version: AUTOMATION_DELEGATION_SCHEMA_VERSION.into(),
            record_type: DELEGATION_RECORD_TYPE.into(),
            revision: AutomationRevision {
                stable_id: id("delegation:executor-test"),
                revision_id: id("delegation-revision:executor-test:1"),
                revision: 1,
                previous_revision_id: None,
                previous_content_witness: None,
                recorded_at: id("2026-07-28T21:02:00Z"),
                recorded_by: actor("human:issuer"),
                producer: producer(),
                content_witness: zero_witness(),
            },
            project_id: project_id.clone(),
            subject: subject.clone(),
            authority: ExternalDelegationAssertion {
                authority_kind: DelegationAuthorityKind::ExternallyAsserted,
                issuer: actor("human:issuer"),
                issued_at: id("2026-07-28T21:00:00Z"),
                assertion_witness: assertion_witness.clone(),
            },
            permitted_actions: vec![AutomationActionClass::PlannedArchitecture],
            scopes: vec![AutomationScope::Project {
                project_id: project_id.clone(),
            }],
            maximum_risk: AutomationRiskSeverity::Critical,
            maximum_impact: 512,
            self_approval: true,
            review_mode: AutomationReviewMode::None,
            quorum: 0,
            policy_constraints: vec![policy_witness(policy)],
            expires_at: id("2026-07-29T20:00:00Z"),
            revoked_at: None,
            validation: ElementsDelegationValidation {
                validator: producer(),
                validated_at: id("2026-07-28T21:01:00Z"),
                outcome: DelegationValidationOutcome::Valid,
                validation_codes: vec![id("delegation:external-assertion-validated")],
                input_witness: assertion_witness,
            },
        });
        stamp_governance(&mut record);
        let AutomationGovernanceRecord::Delegation(delegation) = record else {
            unreachable!()
        };
        delegation
    }

    #[test]
    fn state_vocabulary_is_stable_and_closed() {
        let states = [
            ExecutorState::AutomaticAction,
            ExecutorState::HumanDecision,
            ExecutorState::Checkpoint,
            ExecutorState::Blocked,
            ExecutorState::Failed,
            ExecutorState::Recoverable,
            ExecutorState::Complete,
        ];
        assert_eq!(
            serde_json::to_value(states).unwrap(),
            serde_json::json!([
                "automatic_action",
                "human_decision",
                "checkpoint",
                "blocked",
                "failed",
                "recoverable",
                "complete"
            ])
        );
    }

    #[test]
    fn malformed_or_tampered_journal_fails_closed() {
        let root = TempDir::new().unwrap();
        let path = root.path().join("journal.jsonl");
        fs::write(
            &path,
            r#"{"schema_version":"elements.automation_executor/1.0","run_id":"run:test","revision":1,"authority_witness":"sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc","plan_witness":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","state":"complete","reason_code":"execution_complete","content_witness":"sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}"#,
        )
        .unwrap();

        let error = Journal::lock(&path).err().expect("journal must fail");
        assert_eq!(error.kind, ErrorKind::InvalidInput);
        assert_eq!(error.details["executor_code"], "invalid_journal_record");
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn blocked_run_records_exact_bundle_without_mutating_target() {
        let root = TempDir::new().unwrap();
        let project_id = id("project:executor-test");
        let evaluated_at = id(EVALUATED_AT);
        let catalog = AutomationPolicyCatalog::shipped(&project_id).unwrap();
        let selected_target = target_for_profile(&catalog, AutomationProfile::Solo).unwrap();
        let selection = resolve_effective_profile(
            &root.path().join(DEFAULT_PROFILE_SELECTION_STORE),
            &catalog,
            &project_id,
            Some(&selected_target),
            &evaluated_at,
        )
        .unwrap();
        let target = target_for_profile(&catalog, AutomationProfile::Controlled).unwrap();
        let profile_preview = preview_set_profile(
            &root.path().join(DEFAULT_PROFILE_SELECTION_STORE),
            &catalog,
            &project_id,
            target,
            ProfileSelectionMutation {
                revision_id: id("profile-selection-revision:test:1"),
                expected_current: None,
                recorded_at: id(RECORDED_AT),
                actor: actor("actor:proposer"),
                producer: producer(),
                reason: "exercise governed profile write".into(),
            },
        )
        .unwrap();
        let dry_run = apply_profile_selection_preview(
            &root.path().join(DEFAULT_PROFILE_SELECTION_STORE),
            &catalog,
            &profile_preview,
            true,
        )
        .unwrap();
        let action_id = id("action:profile-selection");
        let action = ActionRiskInput {
            operation: AutomationOperation {
                action_id: action_id.clone(),
                action_class: AutomationActionClass::ProfileSelection,
                scopes: vec![AutomationScope::Project {
                    project_id: project_id.clone(),
                }],
                payload_witness: profile_preview.proposal_digest.clone(),
                before_witness: Some(dry_run.source_content_witness_before),
                after_witness: Some(dry_run.source_content_witness_after),
            },
            facts: ActionRiskFacts {
                mutation: MutationKind::Modify,
                record_status: FactStatus::Current,
                relationship_vocabulary: RelationshipVocabularyEffect::None,
                relationship_type_id: None,
                relationship_vocabulary_authority:
                    AutomationRelationshipVocabularyAuthority::NotApplicable,
                architecture: ArchitectureEffect::None,
                architecture_status: FactStatus::Current,
                scope_effect: ScopeEffect::SameScope,
                public_surface: PublicSurface::Internal,
                sensitive_boundaries: Vec::new(),
                ambiguity_status: FactStatus::Current,
                impact: ImpactFacts {
                    metric: AutomationImpactMetric::AffectedElements,
                    affected_element_ids: vec![id("element:profile-selection")],
                    affected_count: 1,
                    status: FactStatus::Current,
                    content_witness: witness("impact"),
                },
                reversal: ReversalSupport::Available,
                explicit_exception_codes: Vec::new(),
            },
            evidence_ids: Vec::new(),
            delegated_role: DelegatedRole::Proposer,
            delegation: DelegationAssessment::Rejected {
                failure: DelegationFailure::Missing,
            },
        };
        let actions = [action];
        let classification_request = RiskClassificationRequest {
            project_id: &project_id,
            evaluated_at: &evaluated_at,
            effective_selection: &selection,
            selection_store_path: &root.path().join(DEFAULT_PROFILE_SELECTION_STORE),
            invocation_override: Some(&selected_target),
            delegation_lifetime_seconds: 60,
            evidence: &[],
            actions: &actions,
        };
        let classification = classify(&catalog, &classification_request).unwrap();
        assert_eq!(
            classification.decisions[0].handling,
            AutomationHandling::Blocked
        );
        let queue = crate::risk_classification::list_queue_groups(
            &classification,
            &crate::risk_classification::QueuePageRequest::default(),
        )
        .unwrap();
        let group_id = queue.items[0].group_id.clone();
        let decision_ledger = root.path().join(".elements/decisions.jsonl");
        let journal = root.path().join(".elements/executor.jsonl");
        let mutation = decision_mutation("blocked");
        let proposer = attribution("actor:proposer");
        let context = witness("architecture-context");
        let run_id = id("run:blocked");
        let prepare = ExecutorPrepareRequest {
            run_id: &run_id,
            repository_root: root.path(),
            catalog: &catalog,
            classification: &classification_request,
            mutation: CanonicalExecutorMutation::ProfileSelection {
                action_id,
                preview: profile_preview,
            },
            decision_mutation: &mutation,
            receipt: None,
            proposer: &proposer,
            reviews: &[],
            applier: None,
            queue_group_id: Some(&group_id),
            architecture_context_witness: &context,
            validations: &[],
            focus: ExecutorFocus::Audit,
            interaction: ExecutorInteraction::PolicyOnly,
            interaction_confirmation: None,
            rationale_code: &id("rationale:blocked"),
            rationale: "missing exact delegation",
        };
        let plan = prepare_executor_run(&decision_ledger, &prepare).unwrap();
        assert_eq!(plan.state, ExecutorState::Blocked);
        let mut presentation_variant = plan.clone();
        presentation_variant.focus = ExecutorFocus::Delivery;
        verify_plan(&presentation_variant).unwrap();
        assert_eq!(presentation_variant.plan_witness, plan.plan_witness);
        let mut tampered = plan.clone();
        match &mut tampered.mutation {
            CanonicalExecutorMutation::ProfileSelection { action_id, .. } => {
                *action_id = id("action:tampered");
            }
            CanonicalExecutorMutation::PolicyCatalog { .. }
            | CanonicalExecutorMutation::PlannedArchitecture { .. } => unreachable!(),
        }
        assert_eq!(
            verify_plan(&tampered).unwrap_err().details["executor_code"],
            "invalid_executor_plan"
        );

        let dry = execute_executor_run(
            root.path(),
            &decision_ledger,
            &journal,
            &plan,
            true,
            &ExecutorCancellation::default(),
        )
        .unwrap();
        assert_eq!(dry.state, ExecutorState::Blocked);
        assert!(!decision_ledger.exists());
        assert!(!journal.exists());
        assert!(!root.path().join(DEFAULT_PROFILE_SELECTION_STORE).exists());

        let applied = execute_executor_run(
            root.path(),
            &decision_ledger,
            &journal,
            &plan,
            false,
            &ExecutorCancellation::default(),
        )
        .unwrap();
        assert_eq!(applied.state, ExecutorState::Blocked);
        assert!(decision_ledger.exists());
        assert!(journal.exists());
        assert!(!root.path().join(DEFAULT_PROFILE_SELECTION_STORE).exists());
        let journal_before_retry = fs::read(&journal).unwrap();
        let retried = execute_executor_run(
            root.path(),
            &decision_ledger,
            &journal,
            &plan,
            false,
            &ExecutorCancellation::default(),
        )
        .unwrap();
        assert_eq!(retried, applied);
        assert_eq!(fs::read(&journal).unwrap(), journal_before_retry);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn automatic_run_cancels_resumes_receipts_and_retries_unchanged() {
        let root = TempDir::new().unwrap();
        let project_id = id("project:automatic-executor-test");
        let evaluated_at = id(EVALUATED_AT);
        let policy = automatic_governance_policy(&project_id);
        let policy_store = root.path().join(DEFAULT_POLICY_CATALOG_STORE);
        let policy_preview =
            preview_custom_policy(&policy_store, &project_id, policy.clone()).unwrap();
        apply_policy_preview(&policy_store, &policy_preview, false).unwrap();
        let mut catalog = AutomationPolicyCatalog::shipped(&project_id).unwrap();
        catalog.add_custom(policy.clone()).unwrap();
        let mut selected_target = target_for_profile(&catalog, AutomationProfile::Solo).unwrap();
        selected_target
            .policy_revisions
            .push(policy_witness(&policy));
        let profile_store = root.path().join(DEFAULT_PROFILE_SELECTION_STORE);
        let selection = resolve_effective_profile(
            &profile_store,
            &catalog,
            &project_id,
            Some(&selected_target),
            &evaluated_at,
        )
        .unwrap();
        let intent_store = root.path().join(DEFAULT_PLANNED_ASSERTION_STORE);
        let assertion_preview = preview_proposal(
            &intent_store,
            RevisionAttribution {
                revision_id: id("assertion-revision:automatic:1"),
                recorded_at: id(RECORDED_AT),
                provenance: V6Provenance {
                    kind: V6ProvenanceKind::Declared,
                    actor: id("agent:automatic"),
                    authority_witness: None,
                },
            },
            AssertionProposal {
                assertion_id: id("assertion:automatic"),
                project_id: ProjectId::new(project_id.to_string()).unwrap(),
                applicability: serde_json::from_value(serde_json::json!({
                    "project_id": project_id.as_str(),
                    "semantic_plane": "semantic"
                }))
                .unwrap(),
                rationale: "exact automatic planned assertion".into(),
                target: serde_json::from_value(serde_json::json!({
                    "kind": "node",
                    "name": "Automatic executor target",
                    "element_kind": "semantic/package",
                    "direct_realization": "required"
                }))
                .unwrap(),
                realization_work_refs: Vec::new(),
            },
        )
        .unwrap();
        let mutation_dry_run =
            apply_preview_with_options(&intent_store, &assertion_preview, true).unwrap();
        let action_id = id("action:automatic-planned-architecture");
        let operation = AutomationOperation {
            action_id: action_id.clone(),
            action_class: AutomationActionClass::PlannedArchitecture,
            scopes: vec![AutomationScope::Project {
                project_id: project_id.clone(),
            }],
            payload_witness: parse_content_witness("proposal", &assertion_preview.proposal_digest)
                .unwrap(),
            before_witness: Some(
                parse_content_witness("before", &mutation_dry_run.source_content_witness_before)
                    .unwrap(),
            ),
            after_witness: Some(
                parse_content_witness("after", &mutation_dry_run.source_content_witness_after)
                    .unwrap(),
            ),
        };
        let facts = ActionRiskFacts {
            mutation: MutationKind::Modify,
            record_status: FactStatus::Current,
            relationship_vocabulary: RelationshipVocabularyEffect::None,
            relationship_type_id: None,
            relationship_vocabulary_authority:
                AutomationRelationshipVocabularyAuthority::NotApplicable,
            architecture: ArchitectureEffect::None,
            architecture_status: FactStatus::Current,
            scope_effect: ScopeEffect::SameScope,
            public_surface: PublicSurface::Internal,
            sensitive_boundaries: Vec::new(),
            ambiguity_status: FactStatus::Current,
            impact: ImpactFacts {
                metric: AutomationImpactMetric::AffectedElements,
                affected_element_ids: vec![id("element:automatic-planned-architecture")],
                affected_count: 1,
                status: FactStatus::Current,
                content_witness: witness("automatic-impact"),
            },
            reversal: ReversalSupport::Available,
            explicit_exception_codes: Vec::new(),
        };
        let evidence = [
            AutomationEvidenceKind::Architecture,
            AutomationEvidenceKind::ChangeContract,
            AutomationEvidenceKind::Delegation,
        ]
        .into_iter()
        .enumerate()
        .map(|(index, kind)| AutomationEvidence {
            evidence_id: id(format!("evidence:automatic:{index}")),
            kind,
            source: id("source:automatic-test"),
            content_witness: witness(&format!("automatic-evidence:{index}")),
            observed_at: evaluated_at.clone(),
            freshness: AutomationEvidenceFreshness::Current,
        })
        .collect::<Vec<_>>();
        let evidence_ids = evidence
            .iter()
            .map(|item| item.evidence_id.clone())
            .collect::<Vec<_>>();
        let preflight = preflight_action(
            &catalog,
            &RiskPreflightRequest {
                project_id: &project_id,
                evaluated_at: &evaluated_at,
                effective_selection: &selection,
                selection_store_path: &profile_store,
                invocation_override: Some(&selected_target),
                delegation_lifetime_seconds: 60,
                evidence: &evidence,
                operation: &operation,
                facts: &facts,
                evidence_ids: &evidence_ids,
                delegated_role: DelegatedRole::Proposer,
            },
        )
        .unwrap();
        let executor_actor = actor("agent:automatic");
        let application_actor = actor("agent:automatic-applier");
        let delegation = delegation(&project_id, &executor_actor, &policy);
        let delegation_witness = delegation_witness(&delegation);
        let current_policy = policy_witness(&policy);
        let validated = validate_delegation(&DelegationValidationRequest {
            delegation: &delegation,
            current_delegation_head: &delegation_witness,
            expected_delegation: &delegation_witness,
            expected_authority: &delegation.authority,
            trusted_validation: &delegation.validation,
            expected_subject: &executor_actor,
            project_id: &project_id,
            policy: &policy,
            current_policy_head: &current_policy,
            expected_policy: &current_policy,
            policy_rule_id: &policy.rules[0].rule_id,
            action_class: AutomationActionClass::PlannedArchitecture,
            scopes: &operation.scopes,
            risk: preflight.risk,
            impact: preflight.impact,
            proposer: &executor_actor,
            reviewers: &[],
            applier: Some(&application_actor),
            delegated_role: DelegatedRole::Proposer,
            canonical_scope_state: &[],
            resolved_scope_projects: &[],
            evaluated_at: &evaluated_at,
            operation_witness: &preflight.operation_witness,
            risk_preflight_witness: &preflight.preflight_witness,
            consumed_replay_witnesses: &BTreeSet::new(),
        })
        .unwrap();
        let validated_for_revalidation = validated.clone();
        let revalidator = std::sync::Arc::new(
            move |action_id: &V6Identity,
                  revalidated_at: &V6Identity|
                  -> Result<ValidatedDelegation, MachineError> {
                if action_id != &id("action:automatic-planned-architecture")
                    || revalidated_at != &id(EVALUATED_AT)
                {
                    return Err(executor_error(
                        ErrorKind::StaleState,
                        "test_revalidation_context_changed",
                        "test authoritative delegation context changed",
                        true,
                    ));
                }
                Ok(validated_for_revalidation.clone())
            },
        );
        let action = ActionRiskInput {
            operation,
            facts,
            evidence_ids: evidence_ids.clone(),
            delegated_role: DelegatedRole::Proposer,
            delegation: DelegationAssessment::authorized(&validated).unwrap(),
        };
        let actions = [action];
        let classification_request = RiskClassificationRequest {
            project_id: &project_id,
            evaluated_at: &evaluated_at,
            effective_selection: &selection,
            selection_store_path: &profile_store,
            invocation_override: Some(&selected_target),
            delegation_lifetime_seconds: 60,
            evidence: &evidence,
            actions: &actions,
        };
        let classified = classify(&catalog, &classification_request).unwrap();
        assert_eq!(
            classified.decisions[0].handling,
            AutomationHandling::AutomaticAction
        );
        let decision_ledger = root.path().join(".elements/decisions.jsonl");
        let journal = root.path().join(".elements/executor.jsonl");
        let checkpoint_mutation = decision_mutation("automatic-bundle");
        let receipt = ExecutorReceiptPlan {
            mutation: DecisionLedgerMutation {
                stable_id: id("receipt:automatic"),
                revision_id: id("receipt-revision:automatic:1"),
                expected_current: None,
                recorded_at: id("2026-07-29T00:02:00Z"),
                recorded_by: executor_actor.clone(),
                producer: producer(),
            },
            relation: ReceiptRelation::Initial,
            idempotency_key: witness("automatic-idempotency"),
            rationale_code: id("rationale:automatic-complete"),
            rationale: "canonical planned assertion completed".into(),
        };
        let proposer = attribution("agent:automatic");
        let applier = attribution_at("agent:automatic-applier", EVALUATED_AT);
        let workflow_request = crate::workflow_v6::WorkflowRequest {
            schema_version: crate::workflow_v6::WORKFLOW_SCHEMA_VERSION.into(),
            role: crate::workflow_v6::WorkflowRole::Reviewer,
            detail: crate::workflow_v6::WorkflowDetail::Expert,
            page: crate::workflow_v6::WorkflowPageRequest::default(),
            operation: crate::workflow_v6::WorkflowOperationRequest::CheckProposedChange {
                proposal: crate::workflow_v6::ProposedChange {
                    proposal_id: action_id.to_string(),
                    touched_element_ids: vec!["assertion:automatic".into()],
                    added_relationship_type_ids: Vec::new(),
                    removed_relationship_type_ids: Vec::new(),
                    artifact_paths: vec![".elements/elements.intent.jsonl".into()],
                    input_bytes: 256,
                    estimated_tokens: 64,
                },
                applicability: serde_json::from_value(serde_json::json!({
                    "project_id": project_id.as_str(),
                    "semantic_plane": "semantic"
                }))
                .unwrap(),
            },
        };
        let workflow_records = [];
        let validation = validate_executor_workflow(
            WorkflowDataset::records_only(&workflow_records),
            &workflow_request,
            id("validation:automatic"),
            id("source:workflow-v6"),
            id(RECORDED_AT),
            producer(),
        )
        .unwrap();
        let context = validation.architecture_context_witness.clone();
        let validations = [validation];
        let run_id = id("run:automatic");
        let canonical_mutation = CanonicalExecutorMutation::PlannedArchitecture {
            action_id,
            preview: Box::new(assertion_preview),
        };
        let checkpoint_plan = prepare_executor_run(
            &decision_ledger,
            &ExecutorPrepareRequest {
                run_id: &run_id,
                repository_root: root.path(),
                catalog: &catalog,
                classification: &classification_request,
                mutation: canonical_mutation.clone(),
                decision_mutation: &checkpoint_mutation,
                receipt: Some(&receipt),
                proposer: &proposer,
                reviews: &[],
                applier: Some(&applier),
                queue_group_id: None,
                architecture_context_witness: &context,
                validations: &validations,
                focus: ExecutorFocus::Delivery,
                interaction: ExecutorInteraction::ConfirmBeforeApply,
                interaction_confirmation: None,
                rationale_code: &id("rationale:automatic"),
                rationale: "exact automatic application",
            },
        )
        .unwrap();
        assert_eq!(checkpoint_plan.state, ExecutorState::Checkpoint);
        let checkpoint = execute_executor_run_with_delegation(
            root.path(),
            &decision_ledger,
            &journal,
            &checkpoint_plan,
            Some(revalidator.as_ref()),
            false,
            &ExecutorCancellation::default(),
        )
        .unwrap();
        assert_eq!(checkpoint.state, ExecutorState::Checkpoint);
        assert!(!intent_store.exists());
        let checkpoint_bundle = checkpoint.decision_bundle.unwrap();
        let approved_mutation = DecisionLedgerMutation {
            stable_id: checkpoint_mutation.stable_id.clone(),
            revision_id: id("decision-revision:automatic-bundle:2"),
            expected_current: Some(checkpoint_bundle),
            recorded_at: id("2026-07-29T00:01:30Z"),
            recorded_by: actor("actor:recorder"),
            producer: producer(),
        };
        let confirmation = witness("interaction-confirmed");
        let plan = prepare_executor_run(
            &decision_ledger,
            &ExecutorPrepareRequest {
                run_id: &run_id,
                repository_root: root.path(),
                catalog: &catalog,
                classification: &classification_request,
                mutation: canonical_mutation,
                decision_mutation: &approved_mutation,
                receipt: Some(&receipt),
                proposer: &proposer,
                reviews: &[],
                applier: Some(&applier),
                queue_group_id: None,
                architecture_context_witness: &context,
                validations: &validations,
                focus: ExecutorFocus::Delivery,
                interaction: ExecutorInteraction::ConfirmBeforeApply,
                interaction_confirmation: Some(&confirmation),
                rationale_code: &id("rationale:automatic"),
                rationale: "exact automatic application",
            },
        )
        .unwrap();
        assert_eq!(plan.state, ExecutorState::AutomaticAction);
        assert!(plan.mutation.validates_exact_change(&workflow_request));
        let mut unrelated_validation_request = workflow_request.clone();
        let WorkflowOperationRequest::CheckProposedChange { proposal, .. } =
            &mut unrelated_validation_request.operation
        else {
            unreachable!()
        };
        proposal.touched_element_ids.clear();
        assert!(
            !plan
                .mutation
                .validates_exact_change(&unrelated_validation_request)
        );

        let policy_bytes_before_dry_run = fs::read(&policy_store).unwrap();
        let decisions_before_dry_run = fs::read(&decision_ledger).unwrap();
        let journal_before_dry_run = fs::read(&journal).unwrap();
        let missing_revalidation = execute_executor_run(
            root.path(),
            &decision_ledger,
            &journal,
            &plan,
            true,
            &ExecutorCancellation::default(),
        )
        .unwrap();
        assert_eq!(missing_revalidation.state, ExecutorState::Recoverable);
        assert_eq!(
            missing_revalidation.reason_code,
            "authority_revalidation_failed"
        );
        let dry_run = execute_executor_run_with_delegation(
            root.path(),
            &decision_ledger,
            &journal,
            &plan,
            Some(revalidator.as_ref()),
            true,
            &ExecutorCancellation::default(),
        )
        .unwrap();
        assert_eq!(dry_run.state, ExecutorState::AutomaticAction);
        assert_eq!(dry_run.reason_code, "dry_run_validated");
        assert_eq!(
            fs::read(&policy_store).unwrap(),
            policy_bytes_before_dry_run
        );
        assert_eq!(
            fs::read(&decision_ledger).unwrap(),
            decisions_before_dry_run
        );
        assert_eq!(fs::read(&journal).unwrap(), journal_before_dry_run);
        assert!(!intent_store.exists());

        let cancelled = execute_executor_run_with_delegation(
            root.path(),
            &decision_ledger,
            &journal,
            &plan,
            Some(revalidator.as_ref()),
            false,
            &ExecutorCancellation {
                requested: true,
                witness: Some(witness("cancel-request")),
            },
        )
        .unwrap();
        assert_eq!(cancelled.state, ExecutorState::Recoverable);
        assert!(!intent_store.exists());
        let decision_bundle = cancelled.decision_bundle.clone().unwrap();
        let mut crash_journal = Journal::lock(&journal).unwrap();
        crash_journal
            .append(snapshot(
                &plan,
                ExecutorState::AutomaticAction,
                "canonical_mutation_started",
                Some(decision_bundle),
                None,
                None,
                None,
            ))
            .unwrap();
        drop(crash_journal);
        let crash_window_application = plan
            .mutation
            .apply(root.path(), &plan.classification.project_id, false)
            .unwrap();
        assert!(!crash_window_application.already_applied);
        assert!(intent_store.exists());
        let intervening_preview = preview_proposal(
            &intent_store,
            RevisionAttribution {
                revision_id: id("assertion-revision:intervening:1"),
                recorded_at: id("2026-07-29T00:01:45Z"),
                provenance: V6Provenance {
                    kind: V6ProvenanceKind::Declared,
                    actor: id("agent:intervening"),
                    authority_witness: None,
                },
            },
            AssertionProposal {
                assertion_id: id("assertion:intervening"),
                project_id: ProjectId::new(project_id.to_string()).unwrap(),
                applicability: serde_json::from_value(serde_json::json!({
                    "project_id": project_id.as_str(),
                    "semantic_plane": "semantic"
                }))
                .unwrap(),
                rationale: "independent append after crash-window write".into(),
                target: serde_json::from_value(serde_json::json!({
                    "kind": "node",
                    "name": "Intervening target",
                    "element_kind": "semantic/package",
                    "direct_realization": "required"
                }))
                .unwrap(),
                realization_work_refs: Vec::new(),
            },
        )
        .unwrap();
        apply_preview_with_options(&intent_store, &intervening_preview, false).unwrap();

        let reconstructed = prepare_executor_run(
            &decision_ledger,
            &ExecutorPrepareRequest {
                run_id: &run_id,
                repository_root: root.path(),
                catalog: &catalog,
                classification: &classification_request,
                mutation: plan.mutation.clone(),
                decision_mutation: &approved_mutation,
                receipt: Some(&receipt),
                proposer: &proposer,
                reviews: &[],
                applier: Some(&applier),
                queue_group_id: None,
                architecture_context_witness: &context,
                validations: &validations,
                focus: ExecutorFocus::Delivery,
                interaction: ExecutorInteraction::ConfirmBeforeApply,
                interaction_confirmation: Some(&confirmation),
                rationale_code: &id("rationale:automatic"),
                rationale: "exact automatic application",
            },
        )
        .unwrap();
        assert!(matches!(
            reconstructed.decision,
            ExecutorDecisionPlan::Retained { .. }
        ));
        assert_eq!(reconstructed.plan_witness, plan.plan_witness);
        let expected_plan_witness = plan.plan_witness.clone();
        let plan = std::sync::Arc::new(reconstructed);
        let first_root = root.path().to_path_buf();
        let first_decisions = decision_ledger.clone();
        let first_journal = journal.clone();
        let first_plan = std::sync::Arc::clone(&plan);
        let first_expected = expected_plan_witness.clone();
        let first = std::thread::spawn(move || {
            resume_executor_run(
                &first_root,
                &first_decisions,
                &first_journal,
                &first_expected,
                &first_plan,
                None,
                &ExecutorCancellation::default(),
            )
        });
        let second_root = root.path().to_path_buf();
        let second_decisions = decision_ledger.clone();
        let second_journal = journal.clone();
        let second_plan = std::sync::Arc::clone(&plan);
        let second = std::thread::spawn(move || {
            execute_executor_run(
                &second_root,
                &second_decisions,
                &second_journal,
                &second_plan,
                false,
                &ExecutorCancellation::default(),
            )
        });
        let complete = first.join().unwrap().unwrap();
        let concurrent = second.join().unwrap().unwrap();
        assert_eq!(concurrent, complete);
        assert_eq!(complete.state, ExecutorState::Complete);
        assert!(complete.receipt.is_some());
        assert!(complete.reversal.is_some());
        assert!(intent_store.exists());
        assert_eq!(
            complete.reversal.as_ref().unwrap().before_witness.as_str(),
            mutation_dry_run.source_content_witness_before
        );
        assert_eq!(
            complete.reversal.as_ref().unwrap().after_witness.as_str(),
            mutation_dry_run.source_content_witness_after
        );
        let receipt_record = load_decision_ledger(&decision_ledger)
            .unwrap()
            .into_iter()
            .find_map(|record| match record {
                DecisionLedgerRecord::ExecutionReceipt(receipt) => Some(receipt),
                DecisionLedgerRecord::DecisionBundle(_) => None,
            })
            .unwrap();
        assert_ne!(
            receipt_record.architecture_context_before,
            receipt_record.architecture_context_after.clone().unwrap()
        );
        assert_ne!(
            receipt_record.validations[0].result_witness,
            plan.validations[0].result_witness
        );
        let decisions_before_retry = fs::read(&decision_ledger).unwrap();
        let journal_before_retry = fs::read(&journal).unwrap();
        let target_before_retry = fs::read(&intent_store).unwrap();

        let retry = execute_executor_run_with_delegation(
            root.path(),
            &decision_ledger,
            &journal,
            &plan,
            Some(revalidator.as_ref()),
            false,
            &ExecutorCancellation::default(),
        )
        .unwrap();
        assert_eq!(retry, complete);
        assert_eq!(fs::read(&decision_ledger).unwrap(), decisions_before_retry);
        assert_eq!(fs::read(&journal).unwrap(), journal_before_retry);
        assert_eq!(fs::read(&intent_store).unwrap(), target_before_retry);

        let original_decision_bundle = complete.decision_bundle.clone().unwrap();
        let original_receipt = complete.receipt.clone().unwrap();
        assert!(
            crate::planned_assertion_workflow::revision_for_source_witness(
                &intent_store,
                &complete.reversal.as_ref().unwrap().after_witness,
                &witness("unrelated-original-payload"),
            )
            .unwrap()
            .is_none(),
            "a retained source prefix alone cannot select a reversal target"
        );
        let accepted_preview = preview_transition(
            &intent_store,
            "assertion:automatic",
            RevisionAttribution {
                revision_id: id("assertion-revision:automatic:2"),
                recorded_at: id("2026-07-29T00:03:00Z"),
                provenance: V6Provenance {
                    kind: V6ProvenanceKind::Declared,
                    actor: id("human:reversal-reviewer"),
                    authority_witness: Some(witness("acceptance-authority")),
                },
            },
            AssertionTransition::Accept(ReviewAttribution {
                actor: id("human:reversal-reviewer"),
                authority_witness: witness("acceptance-authority"),
                rationale: id("rationale:accepted-before-reversal"),
            }),
        )
        .unwrap();
        apply_preview_with_options(&intent_store, &accepted_preview, false).unwrap();
        let withdrawal_preview = preview_transition(
            &intent_store,
            "assertion:automatic",
            RevisionAttribution {
                revision_id: id("assertion-revision:automatic:3"),
                recorded_at: id("2026-07-29T00:04:00Z"),
                provenance: V6Provenance {
                    kind: V6ProvenanceKind::Declared,
                    actor: id("human:reversal-reviewer"),
                    authority_witness: Some(witness("withdrawal-authority")),
                },
            },
            AssertionTransition::Withdraw(ReviewAttribution {
                actor: id("human:reversal-reviewer"),
                authority_witness: witness("withdrawal-authority"),
                rationale: id("rationale:reviewed-reversal"),
            }),
        )
        .unwrap();
        let withdrawal_dry_run =
            apply_preview_with_options(&intent_store, &withdrawal_preview, true).unwrap();
        let compensation_operation = AutomationOperation {
            action_id: id("action:automatic-planned-architecture"),
            action_class: AutomationActionClass::PlannedArchitecture,
            scopes: vec![AutomationScope::Project {
                project_id: project_id.clone(),
            }],
            payload_witness: parse_content_witness(
                "withdrawal",
                &withdrawal_preview.proposal_digest,
            )
            .unwrap(),
            before_witness: Some(
                parse_content_witness(
                    "withdrawal_before",
                    &withdrawal_dry_run.source_content_witness_before,
                )
                .unwrap(),
            ),
            after_witness: Some(
                parse_content_witness(
                    "withdrawal_after",
                    &withdrawal_dry_run.source_content_witness_after,
                )
                .unwrap(),
            ),
        };
        let compensation_facts = actions[0].facts.clone();
        let compensation_preflight = preflight_action(
            &catalog,
            &RiskPreflightRequest {
                project_id: &project_id,
                evaluated_at: &evaluated_at,
                effective_selection: &selection,
                selection_store_path: &profile_store,
                invocation_override: Some(&selected_target),
                delegation_lifetime_seconds: 60,
                evidence: &evidence,
                operation: &compensation_operation,
                facts: &compensation_facts,
                evidence_ids: &evidence_ids,
                delegated_role: DelegatedRole::Proposer,
            },
        )
        .unwrap();
        let compensation_validated = validate_delegation(&DelegationValidationRequest {
            delegation: &delegation,
            current_delegation_head: &delegation_witness,
            expected_delegation: &delegation_witness,
            expected_authority: &delegation.authority,
            trusted_validation: &delegation.validation,
            expected_subject: &executor_actor,
            project_id: &project_id,
            policy: &policy,
            current_policy_head: &current_policy,
            expected_policy: &current_policy,
            policy_rule_id: &policy.rules[0].rule_id,
            action_class: AutomationActionClass::PlannedArchitecture,
            scopes: &compensation_operation.scopes,
            risk: compensation_preflight.risk,
            impact: compensation_preflight.impact,
            proposer: &executor_actor,
            reviewers: &[],
            applier: Some(&application_actor),
            delegated_role: DelegatedRole::Proposer,
            canonical_scope_state: &[],
            resolved_scope_projects: &[],
            evaluated_at: &evaluated_at,
            operation_witness: &compensation_preflight.operation_witness,
            risk_preflight_witness: &compensation_preflight.preflight_witness,
            consumed_replay_witnesses: &BTreeSet::new(),
        })
        .unwrap();
        let compensation_revalidation = compensation_validated.clone();
        let compensation_revalidator = std::sync::Arc::new(
            move |action_id: &V6Identity,
                  revalidated_at: &V6Identity|
                  -> Result<ValidatedDelegation, MachineError> {
                if action_id != &id("action:automatic-planned-architecture")
                    || revalidated_at != &id(EVALUATED_AT)
                {
                    return Err(executor_error(
                        ErrorKind::StaleState,
                        "test_reversal_revalidation_context_changed",
                        "test reversal authority context changed",
                        true,
                    ));
                }
                Ok(compensation_revalidation.clone())
            },
        );
        let compensation_actions = [ActionRiskInput {
            operation: compensation_operation,
            facts: compensation_facts,
            evidence_ids: evidence_ids.clone(),
            delegated_role: DelegatedRole::Proposer,
            delegation: DelegationAssessment::authorized(&compensation_validated).unwrap(),
        }];
        let compensation_classification_request = RiskClassificationRequest {
            project_id: &project_id,
            evaluated_at: &evaluated_at,
            effective_selection: &selection,
            selection_store_path: &profile_store,
            invocation_override: Some(&selected_target),
            delegation_lifetime_seconds: 60,
            evidence: &evidence,
            actions: &compensation_actions,
        };
        let compensation_receipt_plan = ExecutorReceiptPlan {
            mutation: DecisionLedgerMutation {
                stable_id: id("receipt:reviewed-reversal"),
                revision_id: id("receipt-revision:reviewed-reversal:1"),
                expected_current: None,
                recorded_at: id("2026-07-29T00:06:00Z"),
                recorded_by: executor_actor.clone(),
                producer: producer(),
            },
            relation: ReceiptRelation::Initial,
            idempotency_key: witness("reviewed-reversal-idempotency"),
            rationale_code: id("rationale:reviewed-reversal"),
            rationale: "reviewed compensation completed".into(),
        };
        let compensation_workflow = crate::workflow_v6::WorkflowRequest {
            schema_version: crate::workflow_v6::WORKFLOW_SCHEMA_VERSION.into(),
            role: crate::workflow_v6::WorkflowRole::Reviewer,
            detail: crate::workflow_v6::WorkflowDetail::Expert,
            page: crate::workflow_v6::WorkflowPageRequest::default(),
            operation: crate::workflow_v6::WorkflowOperationRequest::CheckProposedChange {
                proposal: crate::workflow_v6::ProposedChange {
                    proposal_id: "action:automatic-planned-architecture".into(),
                    touched_element_ids: vec!["assertion:automatic".into()],
                    added_relationship_type_ids: Vec::new(),
                    removed_relationship_type_ids: Vec::new(),
                    artifact_paths: vec![".elements/elements.intent.jsonl".into()],
                    input_bytes: 256,
                    estimated_tokens: 64,
                },
                applicability: serde_json::from_value(serde_json::json!({
                    "project_id": project_id.as_str(),
                    "semantic_plane": "semantic"
                }))
                .unwrap(),
            },
        };
        let compensation_validation = validate_executor_workflow(
            WorkflowDataset::records_only(&[]),
            &compensation_workflow,
            id("validation:reviewed-reversal"),
            id("source:workflow-v6"),
            id("2026-07-29T00:04:30Z"),
            producer(),
        )
        .unwrap();
        let compensation_context = compensation_validation.architecture_context_witness.clone();
        let compensation_decision_mutation = DecisionLedgerMutation {
            stable_id: id("decision:reviewed-reversal"),
            revision_id: id("decision-revision:reviewed-reversal:1"),
            expected_current: None,
            recorded_at: id("2026-07-29T00:05:00Z"),
            recorded_by: actor("actor:recorder"),
            producer: producer(),
        };
        let compensation_mutation = CanonicalExecutorMutation::PlannedArchitecture {
            action_id: id("action:automatic-planned-architecture"),
            preview: Box::new(withdrawal_preview),
        };
        let unreviewed_compensation_plan = prepare_executor_run(
            &decision_ledger,
            &ExecutorPrepareRequest {
                run_id: &id("run:reviewed-reversal"),
                repository_root: root.path(),
                catalog: &catalog,
                classification: &compensation_classification_request,
                mutation: compensation_mutation.clone(),
                decision_mutation: &compensation_decision_mutation,
                receipt: Some(&compensation_receipt_plan),
                proposer: &proposer,
                reviews: &[],
                applier: Some(&applier),
                queue_group_id: None,
                architecture_context_witness: &compensation_context,
                validations: std::slice::from_ref(&compensation_validation),
                focus: ExecutorFocus::Audit,
                interaction: ExecutorInteraction::PolicyOnly,
                interaction_confirmation: None,
                rationale_code: &id("rationale:reviewed-reversal"),
                rationale: "append reviewed compensating lifecycle revision",
            },
        )
        .unwrap();
        let compensation_proposal_witness = match &unreviewed_compensation_plan.decision {
            ExecutorDecisionPlan::Pending { preview } => match &preview.record {
                DecisionLedgerRecord::DecisionBundle(bundle) => bundle.proposal_witness.clone(),
                DecisionLedgerRecord::ExecutionReceipt(_) => unreachable!(),
            },
            ExecutorDecisionPlan::Retained { .. } => unreachable!(),
        };
        let compensation_review = RecordedReview {
            review: AutomationReview {
                review_id: id("review:reviewed-reversal"),
                reviewer: actor("human:reversal-reviewer"),
                decision: AutomationReviewDecision::Approved,
                reviewed_at: id("2026-07-29T00:04:45Z"),
                rationale: "approved exact compensating withdrawal".into(),
                decision_witness: compensation_proposal_witness,
            },
            producer: producer(),
        };
        let compensation_plan = prepare_executor_run(
            &decision_ledger,
            &ExecutorPrepareRequest {
                run_id: &id("run:reviewed-reversal"),
                repository_root: root.path(),
                catalog: &catalog,
                classification: &compensation_classification_request,
                mutation: compensation_mutation,
                decision_mutation: &compensation_decision_mutation,
                receipt: Some(&compensation_receipt_plan),
                proposer: &proposer,
                reviews: &[compensation_review],
                applier: Some(&applier),
                queue_group_id: None,
                architecture_context_witness: &compensation_context,
                validations: std::slice::from_ref(&compensation_validation),
                focus: ExecutorFocus::Audit,
                interaction: ExecutorInteraction::PolicyOnly,
                interaction_confirmation: None,
                rationale_code: &id("rationale:reviewed-reversal"),
                rationale: "append reviewed compensating lifecycle revision",
            },
        )
        .unwrap();
        assert_eq!(
            compensation_plan.state,
            ExecutorState::AutomaticAction,
            "the exact reviewed compensation remains governed by current policy"
        );
        let reversal_ledger = root.path().join(".elements/reversals.jsonl");
        let reversal_journal = root.path().join(".elements/reversal-executor.jsonl");
        let architecture_authority = root.path().join(crate::change_provider::DEFAULT_V6_RECORDS);
        fs::write(&architecture_authority, b"").unwrap();
        let reversal_id = id("reversal:automatic-planned-architecture");
        let reversal_applicability = serde_json::from_value(serde_json::json!({
            "project_id": project_id.as_str(),
            "semantic_plane": "semantic"
        }))
        .unwrap();
        let git_advisory = ReversalGitAdvisory {
            repository: Some("elements-rust".into()),
            commit: Some("advisory-only".into()),
            artifact_paths: vec![".elements/elements.intent.jsonl".into()],
            note: "Git handoff is advisory; no command is authorized".into(),
        };
        let decisions_before_reversal_preview = fs::read(&decision_ledger).unwrap();
        let intent_before_reversal_preview = fs::read(&intent_store).unwrap();
        let missing_review = prepare_reversal(&ReversalPrepareRequest {
            reversal_id: &reversal_id,
            repository_root: root.path(),
            decision_ledger_path: &decision_ledger,
            original_decision_bundle: &original_decision_bundle,
            original_receipt: &original_receipt,
            compensation: &unreviewed_compensation_plan,
            applicability: &reversal_applicability,
            rationale_code: &id("rationale:reviewed-reversal"),
            rationale: "unreviewed compensation must fail closed",
            git_advisory: Some(&git_advisory),
        })
        .unwrap_err();
        assert_eq!(
            missing_review.details["reversal_code"],
            "approved_reversal_review_missing"
        );
        let reversal_preview = prepare_reversal(&ReversalPrepareRequest {
            reversal_id: &reversal_id,
            repository_root: root.path(),
            decision_ledger_path: &decision_ledger,
            original_decision_bundle: &original_decision_bundle,
            original_receipt: &original_receipt,
            compensation: &compensation_plan,
            applicability: &reversal_applicability,
            rationale_code: &id("rationale:reviewed-reversal"),
            rationale: "reviewed withdrawal compensates the exact original decision",
            git_advisory: Some(&git_advisory),
        })
        .unwrap();
        let collision_preview = prepare_reversal(&ReversalPrepareRequest {
            reversal_id: &reversal_id,
            repository_root: root.path(),
            decision_ledger_path: &decision_ledger,
            original_decision_bundle: &original_decision_bundle,
            original_receipt: &original_receipt,
            compensation: &compensation_plan,
            applicability: &reversal_applicability,
            rationale_code: &id("rationale:reviewed-reversal"),
            rationale: "different sealed rationale under the same reversal identity",
            git_advisory: Some(&git_advisory),
        })
        .unwrap();
        assert_eq!(
            fs::read(&decision_ledger).unwrap(),
            decisions_before_reversal_preview
        );
        assert_eq!(
            fs::read(&intent_store).unwrap(),
            intent_before_reversal_preview
        );
        assert!(!reversal_ledger.exists());
        assert_eq!(
            reversal_preview.target.original_revision_id,
            "assertion-revision:automatic:1"
        );
        assert_eq!(
            reversal_preview.target.current_revision_id,
            "assertion-revision:automatic:2"
        );
        assert!(
            reversal_preview
                .conflicts
                .contains(&"newer_current_assertion_revision".into())
        );
        let reversal_dry_run = apply_reversal(&ReversalApplyRequest {
            repository_root: root.path(),
            decision_ledger_path: &decision_ledger,
            executor_journal_path: &reversal_journal,
            reversal_ledger_path: &reversal_ledger,
            preview: &reversal_preview,
            applicability: &reversal_applicability,
            revalidator: Some(compensation_revalidator.as_ref()),
            dry_run: true,
        })
        .unwrap();
        assert_eq!(reversal_dry_run.state, ReversalState::Approved);
        assert!(!reversal_ledger.exists());
        assert!(!reversal_journal.exists());
        assert_eq!(
            fs::read(&decision_ledger).unwrap(),
            decisions_before_reversal_preview
        );
        assert_eq!(
            fs::read(&intent_store).unwrap(),
            intent_before_reversal_preview
        );
        let changed_applicability = serde_json::from_value(serde_json::json!({
            "project_id": project_id.as_str(),
            "semantic_plane": "physical"
        }))
        .unwrap();
        let drift = apply_reversal(&ReversalApplyRequest {
            repository_root: root.path(),
            decision_ledger_path: &decision_ledger,
            executor_journal_path: &reversal_journal,
            reversal_ledger_path: &reversal_ledger,
            preview: &reversal_preview,
            applicability: &changed_applicability,
            revalidator: Some(compensation_revalidator.as_ref()),
            dry_run: false,
        })
        .unwrap_err();
        assert_eq!(drift.kind, ErrorKind::StaleState);
        assert!(intent_store.exists());
        assert_eq!(
            fs::read(&intent_store).unwrap(),
            intent_before_reversal_preview
        );
        let retained_compensation_bundle = compensation_plan
            .decision
            .apply(&decision_ledger, false)
            .unwrap();
        assert_eq!(
            retained_compensation_bundle,
            compensation_plan.decision.witness().clone()
        );
        let recoverable = apply_reversal(&ReversalApplyRequest {
            repository_root: root.path(),
            decision_ledger_path: &decision_ledger,
            executor_journal_path: &reversal_journal,
            reversal_ledger_path: &reversal_ledger,
            preview: &reversal_preview,
            applicability: &reversal_applicability,
            revalidator: None,
            dry_run: false,
        })
        .unwrap();
        assert_eq!(recoverable.state, ReversalState::Recoverable);
        assert!(recoverable.record.is_some());
        assert_eq!(
            fs::read(&intent_store).unwrap(),
            intent_before_reversal_preview
        );
        let concurrent_architecture_path = architecture_authority.clone();
        let concurrent_intent_path = intent_store.clone();
        let concurrent_validation = compensation_validated.clone();
        let drift_once = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let drift_flag = std::sync::Arc::clone(&drift_once);
        let drifting_revalidator = move |_action_id: &V6Identity,
                                         _revalidated_at: &V6Identity|
              -> Result<ValidatedDelegation, MachineError> {
            if !drift_flag.swap(true, std::sync::atomic::Ordering::SeqCst) {
                let retained = fs::read_to_string(&concurrent_intent_path).unwrap();
                let record = retained.lines().next().unwrap();
                fs::write(&concurrent_architecture_path, format!("{record}\n")).unwrap();
            }
            Ok(concurrent_validation.clone())
        };
        let post_mutation_drift = apply_reversal(&ReversalApplyRequest {
            repository_root: root.path(),
            decision_ledger_path: &decision_ledger,
            executor_journal_path: &reversal_journal,
            reversal_ledger_path: &reversal_ledger,
            preview: &reversal_preview,
            applicability: &reversal_applicability,
            revalidator: Some(&drifting_revalidator),
            dry_run: false,
        })
        .unwrap();
        assert_eq!(post_mutation_drift.state, ReversalState::Recoverable);
        assert_eq!(
            post_mutation_drift.reason_code,
            "settlement_dependency_context_mismatch"
        );
        fs::write(&architecture_authority, b"").unwrap();
        let post_compensation_preview = preview_proposal(
            &intent_store,
            RevisionAttribution {
                revision_id: id("assertion-revision:post-compensation:1"),
                recorded_at: id("2026-07-29T00:07:00Z"),
                provenance: V6Provenance {
                    kind: V6ProvenanceKind::Declared,
                    actor: id("agent:post-compensation"),
                    authority_witness: None,
                },
            },
            AssertionProposal {
                assertion_id: id("assertion:post-compensation"),
                project_id: ProjectId::new(project_id.to_string()).unwrap(),
                applicability: reversal_applicability.clone(),
                rationale: "independent append after compensation settled".into(),
                target: serde_json::from_value(serde_json::json!({
                    "kind": "node",
                    "name": "Post-compensation target",
                    "element_kind": "semantic/package",
                    "direct_realization": "required"
                }))
                .unwrap(),
                realization_work_refs: Vec::new(),
            },
        )
        .unwrap();
        apply_preview_with_options(&intent_store, &post_compensation_preview, false).unwrap();
        let stale_settlement = apply_reversal(&ReversalApplyRequest {
            repository_root: root.path(),
            decision_ledger_path: &decision_ledger,
            executor_journal_path: &reversal_journal,
            reversal_ledger_path: &reversal_ledger,
            preview: &reversal_preview,
            applicability: &reversal_applicability,
            revalidator: Some(compensation_revalidator.as_ref()),
            dry_run: false,
        })
        .unwrap_err();
        assert_eq!(stale_settlement.kind, ErrorKind::StaleState);
        let recovery_preview = prepare_reversal(&ReversalPrepareRequest {
            reversal_id: &reversal_id,
            repository_root: root.path(),
            decision_ledger_path: &decision_ledger,
            original_decision_bundle: &original_decision_bundle,
            original_receipt: &original_receipt,
            compensation: &compensation_plan,
            applicability: &reversal_applicability,
            rationale_code: &id("rationale:reviewed-reversal"),
            rationale: "reviewed withdrawal compensates the exact original decision",
            git_advisory: Some(&git_advisory),
        })
        .unwrap();
        let applied_reversal = apply_reversal(&ReversalApplyRequest {
            repository_root: root.path(),
            decision_ledger_path: &decision_ledger,
            executor_journal_path: &reversal_journal,
            reversal_ledger_path: &reversal_ledger,
            preview: &recovery_preview,
            applicability: &reversal_applicability,
            revalidator: Some(compensation_revalidator.as_ref()),
            dry_run: false,
        })
        .unwrap();
        let post_reversal_validation = if applied_reversal.state == ReversalState::Failed {
            Some(validate_after_mutation(root.path(), &compensation_plan))
        } else {
            None
        };
        assert_eq!(
            applied_reversal.state,
            ReversalState::Applied,
            "{applied_reversal:#?}\n{post_reversal_validation:#?}"
        );
        assert!(applied_reversal.compensating_decision_bundle.is_some());
        assert!(applied_reversal.compensating_receipt.is_some());
        let reversal_records = fs::read_to_string(&reversal_ledger)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str::<ReversalReceiptRevision>(line).unwrap())
            .collect::<Vec<_>>();
        assert_eq!(reversal_records.len(), 3);
        assert_eq!(reversal_records[0].state, ReversalState::Recoverable);
        assert_eq!(reversal_records[1].state, ReversalState::Recoverable);
        assert_eq!(reversal_records[2].state, ReversalState::Applied);
        assert_eq!(
            reversal_records[2].original_decision_bundle,
            original_decision_bundle
        );
        assert_eq!(reversal_records[2].original_receipt, original_receipt);
        assert_eq!(reversal_records[2].git_advisory, Some(git_advisory));
        assert!(
            !reversal_records[2].validations.is_empty(),
            "post-write validation evidence is retained"
        );
        let reversal_bytes_before_retry = fs::read(&reversal_ledger).unwrap();
        let decision_bytes_before_retry = fs::read(&decision_ledger).unwrap();
        let intent_bytes_before_retry = fs::read(&intent_store).unwrap();
        let identity_collision = apply_reversal(&ReversalApplyRequest {
            repository_root: root.path(),
            decision_ledger_path: &decision_ledger,
            executor_journal_path: &reversal_journal,
            reversal_ledger_path: &reversal_ledger,
            preview: &collision_preview,
            applicability: &reversal_applicability,
            revalidator: Some(compensation_revalidator.as_ref()),
            dry_run: false,
        })
        .unwrap_err();
        assert_eq!(
            identity_collision.details["reversal_code"],
            "reversal_identity_collision"
        );
        let retry_preview = std::sync::Arc::new(recovery_preview);
        let first_root = root.path().to_path_buf();
        let first_decisions = decision_ledger.clone();
        let first_journal = reversal_journal.clone();
        let first_ledger = reversal_ledger.clone();
        let first_preview = std::sync::Arc::clone(&retry_preview);
        let first_applicability = reversal_applicability.clone();
        let first_revalidator = std::sync::Arc::clone(&compensation_revalidator);
        let first_retry = std::thread::spawn(move || {
            apply_reversal(&ReversalApplyRequest {
                repository_root: &first_root,
                decision_ledger_path: &first_decisions,
                executor_journal_path: &first_journal,
                reversal_ledger_path: &first_ledger,
                preview: &first_preview,
                applicability: &first_applicability,
                revalidator: Some(first_revalidator.as_ref()),
                dry_run: false,
            })
        });
        let second_root = root.path().to_path_buf();
        let second_decisions = decision_ledger.clone();
        let second_journal = reversal_journal.clone();
        let second_ledger = reversal_ledger.clone();
        let second_preview = std::sync::Arc::clone(&retry_preview);
        let second_applicability = reversal_applicability;
        let second_revalidator = std::sync::Arc::clone(&compensation_revalidator);
        let second_retry = std::thread::spawn(move || {
            apply_reversal(&ReversalApplyRequest {
                repository_root: &second_root,
                decision_ledger_path: &second_decisions,
                executor_journal_path: &second_journal,
                reversal_ledger_path: &second_ledger,
                preview: &second_preview,
                applicability: &second_applicability,
                revalidator: Some(second_revalidator.as_ref()),
                dry_run: false,
            })
        });
        assert_eq!(first_retry.join().unwrap().unwrap(), applied_reversal);
        assert_eq!(second_retry.join().unwrap().unwrap(), applied_reversal);
        assert_eq!(
            fs::read(&reversal_ledger).unwrap(),
            reversal_bytes_before_retry
        );
        assert_eq!(
            fs::read(&decision_ledger).unwrap(),
            decision_bytes_before_retry
        );
        assert_eq!(fs::read(&intent_store).unwrap(), intent_bytes_before_retry);
    }
}
