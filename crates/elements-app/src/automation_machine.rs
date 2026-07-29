//! Versioned machine boundary for policy-governed automation.
//!
//! This module keeps CLI and session transports thin. Every write request is
//! rebuilt from typed inputs, classified against current repository state,
//! validated against an explicit external delegation assertion, and executed
//! through the sealed canonical executor. Sealed plans and reversal previews
//! never cross the transport boundary.

use std::{
    collections::BTreeSet,
    path::{Path, PathBuf},
};

use elements_core::planned_assertions::{
    AssertionProposal, AssertionRevision, AssertionTransition, ReviewAttribution,
    RevisionAttribution,
};
use elements_schema::{
    ApplicabilityContext, AssertionStrength, AutomationActionClass, AutomationDelegationRevision,
    AutomationDelegationWitness, AutomationEvidence, AutomationOperation, AutomationPolicyRevision,
    AutomationPolicyWitness, AutomationProducer, AutomationReview, AutomationScope, ContentWitness,
    ElementsDelegationValidation, PlannedAssertionTarget, ProjectId, V6Identity, V6Provenance,
    V6RealizationWorkReference,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::{
    ErrorKind, MachineError,
    automation_executor::{
        CanonicalExecutorMutation, ExecutorCancellation, ExecutorDecisionPlan,
        ExecutorDelegationRevalidator, ExecutorFocus, ExecutorInteraction, ExecutorPrepareRequest,
        ExecutorReceiptPlan, PreparedExecutorRun, execute_executor_run_with_delegation,
        prepare_executor_run, resume_executor_run, validate_executor_workflow,
    },
    change_ledger::DEFAULT_CHANGE_LEDGER,
    change_provider::{DEFAULT_V6_RECORDS, load_v6_workflow_dataset},
    decision_ledger::{
        DecisionLedgerFamily, DecisionLedgerMutation, DecisionLedgerProjection,
        DecisionLedgerQuery, DecisionLedgerRecord, DecisionLedgerRecordWitness, ReceiptRelation,
        RecordedAttribution, RecordedReview, query_decision_ledger, show_decision_ledger_record,
    },
    decision_reversal::{
        DEFAULT_REVERSAL_LEDGER, RetainedReversalQuery, ReversalApplyRequest, ReversalGitAdvisory,
        ReversalPrepareRequest, apply_reversal, prepare_reversal, retained_applied_reversal,
    },
    delegation_validation::{
        DelegatedRole, DelegationValidationRequest, ResolvedScopeProject, ValidatedDelegation,
        validate_delegation,
    },
    planned_assertion_workflow::{
        DEFAULT_PLANNED_ASSERTION_STORE, preview_proposal, preview_transition,
    },
    policy_catalog::{PolicyLifecycleChange, PolicyPageRequest},
    policy_catalog_store::{
        DEFAULT_POLICY_CATALOG_STORE, apply_policy_preview, load_policy_catalog,
        load_policy_catalog_at_source_witness, preview_custom_policy, preview_policy_transition,
    },
    profile_selection::{
        DEFAULT_PROFILE_SELECTION_PAGE_LIMIT, DEFAULT_PROFILE_SELECTION_STORE,
        ProfileSelectionMutation, ProfileSelectionTarget, apply_profile_selection_preview,
        preview_reset_profile, preview_set_profile, profile_selection_history,
        resolve_effective_profile, resolve_effective_profile_at_source_witness,
    },
    risk_classification::{
        ActionRiskFacts, ActionRiskInput, ArchitectureEffect, DelegationAssessment, MutationKind,
        RiskClassificationRequest, RiskPreflightRequest, classify, list_queue_groups,
        preflight_action,
    },
    workflow_v6::{
        ProposedChange, WORKFLOW_SCHEMA_VERSION, WorkflowDataset, WorkflowDetail,
        WorkflowOperationRequest, WorkflowPageRequest, WorkflowRequest, WorkflowRole,
    },
};

/// Stable automation transport contract.
pub const AUTOMATION_MACHINE_CONTRACT_VERSION: &str = "elements.automation_machine/1.0";
/// Stable response envelope version.
pub const AUTOMATION_MACHINE_RESPONSE_VERSION: &str = "elements.automation_response/1.0";
/// Hard transport bound shared by direct and session automation callers.
pub const MAX_AUTOMATION_REQUEST_BYTES: usize = 4 * 1024 * 1024;
/// Leaves ample framing headroom for session protocol metadata.
pub const MAX_AUTOMATION_RESPONSE_BYTES: usize = 8 * 1024 * 1024;
const MAX_AUTOMATION_POLICY_PAGE_ITEMS: usize = 16;
/// Default executor recovery journal.
pub const DEFAULT_EXECUTOR_JOURNAL: &str = ".elements/elements.automation-executor.jsonl";
/// Dedicated executor journal for compensating reversal runs.
pub const DEFAULT_REVERSAL_EXECUTOR_JOURNAL: &str =
    ".elements/elements.automation-reversal-executor.jsonl";

/// One discoverable machine operation.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[allow(clippy::struct_excessive_bools)] // Independent wire capabilities are intentionally explicit.
pub struct AutomationOperationCapability {
    pub operation_id: &'static str,
    pub contract_version: &'static str,
    pub mutates: bool,
    pub risk_class: &'static str,
    pub required_authority: &'static [&'static str],
    pub required_witnesses: &'static [&'static str],
    pub dry_run: bool,
    pub retry_safe: bool,
    pub supports_continuation: bool,
    pub maximum_items: Option<usize>,
}

/// Complete transport-independent discovery document.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct AutomationCapabilities {
    pub schema_version: &'static str,
    pub provider: &'static str,
    pub authority_boundary: &'static str,
    pub operations: Vec<AutomationOperationCapability>,
}

/// Returns every callable governance operation in stable operation-ID order.
#[must_use]
#[allow(clippy::too_many_lines)] // One stable operation catalog remains auditable in one place.
pub fn capabilities() -> AutomationCapabilities {
    const READ_AUTHORITY: &[&str] = &["repository_state"];
    const WRITE_AUTHORITY: &[&str] = &[
        "repository_state",
        "external_delegation_assertion",
        "trusted_delegation_validation",
        "fresh_apply_delegation_observation_for_non_dry",
        "external_replay_reservation_for_non_dry",
    ];
    const CAS: &[&str] = &[
        "current_source_witness",
        "current_head_witness",
        "expected_plan_witness_for_non_dry",
        "apply_delegation.reserved_replay_witness_for_non_dry",
    ];
    const RUN_WITNESSES: &[&str] = &[
        "current_source_witness",
        "current_head_witness",
        "authority_reviews[].decision_witness_when_required",
        "reviews[].review.decision_witness_when_required",
        "expected_plan_witness_for_non_dry",
        "apply_delegation.reserved_replay_witness_for_non_dry",
    ];
    const REVERSAL_PREVIEW_WITNESSES: &[&str] = &[
        "original_decision_bundle",
        "original_execution_receipt",
        "current_state_witness",
        "compensating_plan_witness",
        "review_decision_witness",
    ];
    const REVERSAL_APPLY_WITNESSES: &[&str] = &[
        "original_decision_bundle",
        "original_execution_receipt",
        "current_state_witness",
        "compensating_plan_witness",
        "review_decision_witness",
        "expected_preview_witness",
        "compensation.apply_delegation.reserved_replay_witness_for_non_dry",
    ];
    let operation = |operation_id,
                     mutates,
                     risk_class,
                     required_authority,
                     required_witnesses,
                     dry_run,
                     retry_safe,
                     supports_continuation,
                     maximum_items| AutomationOperationCapability {
        operation_id,
        contract_version: AUTOMATION_MACHINE_CONTRACT_VERSION,
        mutates,
        risk_class,
        required_authority,
        required_witnesses,
        dry_run,
        retry_safe,
        supports_continuation,
        maximum_items,
    };
    AutomationCapabilities {
        schema_version: AUTOMATION_MACHINE_CONTRACT_VERSION,
        provider: "elements",
        authority_boundary: "external_authority_is_validated_and_recorded_not_issued_by_elements",
        operations: vec![
            operation(
                "automation.decision.query",
                false,
                "read_only",
                READ_AUTHORITY,
                &[],
                false,
                true,
                true,
                Some(128),
            ),
            operation(
                "automation.exception.review",
                true,
                "policy_evaluated",
                WRITE_AUTHORITY,
                RUN_WITNESSES,
                true,
                true,
                false,
                Some(1),
            ),
            operation(
                "automation.policy.audit",
                false,
                "read_only",
                READ_AUTHORITY,
                &[],
                false,
                true,
                true,
                Some(MAX_AUTOMATION_POLICY_PAGE_ITEMS),
            ),
            operation(
                "automation.policy.import",
                true,
                "policy_evaluated",
                WRITE_AUTHORITY,
                CAS,
                true,
                true,
                false,
                Some(1),
            ),
            operation(
                "automation.policy.list",
                false,
                "read_only",
                READ_AUTHORITY,
                &[],
                false,
                true,
                true,
                Some(MAX_AUTOMATION_POLICY_PAGE_ITEMS),
            ),
            operation(
                "automation.policy.show",
                false,
                "read_only",
                READ_AUTHORITY,
                &["policy_id"],
                false,
                true,
                false,
                Some(MAX_AUTOMATION_POLICY_PAGE_ITEMS),
            ),
            operation(
                "automation.policy.supersede",
                true,
                "policy_evaluated",
                WRITE_AUTHORITY,
                CAS,
                true,
                true,
                false,
                Some(1),
            ),
            operation(
                "automation.profile.set",
                true,
                "policy_evaluated",
                WRITE_AUTHORITY,
                CAS,
                true,
                true,
                false,
                Some(1),
            ),
            operation(
                "automation.profile.show",
                false,
                "read_only",
                READ_AUTHORITY,
                &[],
                false,
                true,
                false,
                Some(128),
            ),
            operation(
                "automation.receipt.query",
                false,
                "read_only",
                READ_AUTHORITY,
                &[],
                false,
                true,
                true,
                Some(128),
            ),
            operation(
                "automation.reversal.apply",
                true,
                "mandatory_review",
                WRITE_AUTHORITY,
                REVERSAL_APPLY_WITNESSES,
                true,
                true,
                false,
                Some(1),
            ),
            operation(
                "automation.reversal.preview",
                false,
                "mandatory_review",
                WRITE_AUTHORITY,
                REVERSAL_PREVIEW_WITNESSES,
                false,
                true,
                false,
                Some(1),
            ),
            operation(
                "automation.run",
                true,
                "policy_evaluated",
                WRITE_AUTHORITY,
                RUN_WITNESSES,
                true,
                true,
                false,
                Some(1),
            ),
            operation(
                "automation.run.resume",
                true,
                "policy_evaluated",
                WRITE_AUTHORITY,
                RUN_WITNESSES,
                false,
                true,
                false,
                Some(1),
            ),
        ],
    }
}

/// One strict machine request. Operation-specific fields are flattened so the
/// same JSON document is accepted by direct CLI and session transports.
#[derive(Clone, Debug, Deserialize)]
pub struct AutomationMachineRequest {
    pub contract_version: String,
    pub request_id: V6Identity,
    #[serde(flatten)]
    pub operation: AutomationMachineOperation,
}

/// Supported governed automation operations.
#[derive(Clone, Debug, Deserialize)]
#[serde(tag = "operation_id", deny_unknown_fields)]
pub enum AutomationMachineOperation {
    #[serde(rename = "automation.policy.list")]
    PolicyList {
        project_id: V6Identity,
        #[serde(default = "default_automation_policy_page")]
        page: PolicyPageRequest,
        #[serde(default)]
        continuation: Option<String>,
    },
    #[serde(rename = "automation.policy.show")]
    PolicyShow {
        project_id: V6Identity,
        policy_id: V6Identity,
        #[serde(default)]
        include_history: bool,
        #[serde(default = "default_automation_policy_page")]
        page: PolicyPageRequest,
    },
    #[serde(rename = "automation.policy.audit")]
    PolicyAudit {
        project_id: V6Identity,
        #[serde(default = "default_automation_policy_page")]
        page: PolicyPageRequest,
        #[serde(default)]
        continuation: Option<String>,
    },
    #[serde(rename = "automation.profile.show")]
    ProfileShow {
        project_id: V6Identity,
        evaluated_at: V6Identity,
        #[serde(default)]
        history_offset: usize,
        #[serde(default = "default_profile_history_limit")]
        history_limit: usize,
    },
    #[serde(rename = "automation.decision.query")]
    DecisionQuery {
        #[serde(default)]
        query: DecisionLedgerQuery,
    },
    #[serde(rename = "automation.receipt.query")]
    ReceiptQuery {
        #[serde(default)]
        query: DecisionLedgerQuery,
    },
    #[serde(rename = "automation.policy.import")]
    PolicyImport { request: Box<GovernedRunRequest> },
    #[serde(rename = "automation.policy.supersede")]
    PolicySupersede { request: Box<GovernedRunRequest> },
    #[serde(rename = "automation.profile.set")]
    ProfileSet { request: Box<GovernedRunRequest> },
    #[serde(rename = "automation.run")]
    Run { request: Box<GovernedRunRequest> },
    #[serde(rename = "automation.run.resume")]
    Resume { request: Box<GovernedRunRequest> },
    #[serde(rename = "automation.exception.review")]
    ExceptionReview { request: Box<GovernedRunRequest> },
    #[serde(rename = "automation.reversal.preview")]
    ReversalPreview {
        request: Box<GovernedReversalRequest>,
    },
    #[serde(rename = "automation.reversal.apply")]
    ReversalApply {
        request: Box<GovernedReversalRequest>,
        expected_preview_witness: ContentWitness,
        #[serde(default)]
        dry_run: bool,
    },
}

const fn default_profile_history_limit() -> usize {
    DEFAULT_PROFILE_SELECTION_PAGE_LIMIT
}

const fn default_automation_policy_page() -> PolicyPageRequest {
    PolicyPageRequest {
        offset: 0,
        limit: MAX_AUTOMATION_POLICY_PAGE_ITEMS,
    }
}

impl AutomationMachineOperation {
    #[must_use]
    pub const fn operation_id(&self) -> &'static str {
        match self {
            Self::PolicyList { .. } => "automation.policy.list",
            Self::PolicyShow { .. } => "automation.policy.show",
            Self::PolicyAudit { .. } => "automation.policy.audit",
            Self::ProfileShow { .. } => "automation.profile.show",
            Self::DecisionQuery { .. } => "automation.decision.query",
            Self::ReceiptQuery { .. } => "automation.receipt.query",
            Self::PolicyImport { .. } => "automation.policy.import",
            Self::PolicySupersede { .. } => "automation.policy.supersede",
            Self::ProfileSet { .. } => "automation.profile.set",
            Self::Run { .. } => "automation.run",
            Self::Resume { .. } => "automation.run.resume",
            Self::ExceptionReview { .. } => "automation.exception.review",
            Self::ReversalPreview { .. } => "automation.reversal.preview",
            Self::ReversalApply { .. } => "automation.reversal.apply",
        }
    }
}

/// Stable success envelope. Continuations remain inside the canonical payload
/// and are repeated here only as an explicit transport hint.
#[derive(Clone, Debug, Serialize)]
pub struct AutomationMachineResponse {
    pub response_version: &'static str,
    pub contract_version: &'static str,
    pub request_id: V6Identity,
    pub operation_id: &'static str,
    pub mutates: bool,
    pub dry_run: bool,
    #[serde(default)]
    pub continuation: Option<String>,
    #[serde(default)]
    pub omitted_detail_handle: Option<String>,
    pub data: Value,
}

/// Mutation input rebuilt into one canonical executor service preview.
#[derive(Clone, Debug, Deserialize)]
#[serde(tag = "service", rename_all = "snake_case", deny_unknown_fields)]
#[allow(clippy::large_enum_variant)] // Strict wire variants retain their complete typed payload.
pub enum GovernedMutationRequest {
    PolicyImport {
        policy: AutomationPolicyRevision,
    },
    PolicySupersede {
        change: PolicyLifecycleChange,
    },
    ProfileSet {
        target: ProfileSelectionTarget,
        mutation: ProfileSelectionMutation,
    },
    ProfileReset {
        mutation: ProfileSelectionMutation,
    },
    PlannedProposal {
        attribution: PlannedRevisionAttribution,
        proposal: PlannedAssertionProposal,
    },
    PlannedTransition {
        assertion_id: V6Identity,
        attribution: PlannedRevisionAttribution,
        transition: PlannedAssertionTransition,
    },
}

/// Transport form of planned-assertion attribution.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlannedRevisionAttribution {
    pub revision_id: V6Identity,
    pub recorded_at: V6Identity,
    pub provenance: V6Provenance,
}

impl From<PlannedRevisionAttribution> for RevisionAttribution {
    fn from(value: PlannedRevisionAttribution) -> Self {
        Self {
            revision_id: value.revision_id,
            recorded_at: value.recorded_at,
            provenance: value.provenance,
        }
    }
}

/// Transport form of an initial planned assertion.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlannedAssertionProposal {
    pub assertion_id: V6Identity,
    pub project_id: ProjectId,
    pub applicability: ApplicabilityContext,
    pub rationale: String,
    pub target: PlannedAssertionTarget,
    #[serde(default)]
    pub realization_work_refs: Vec<V6RealizationWorkReference>,
}

impl From<PlannedAssertionProposal> for AssertionProposal {
    fn from(value: PlannedAssertionProposal) -> Self {
        Self {
            assertion_id: value.assertion_id,
            project_id: value.project_id,
            applicability: value.applicability,
            rationale: value.rationale,
            target: value.target,
            realization_work_refs: value.realization_work_refs,
        }
    }
}

/// Transport form of replacement planned content.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlannedAssertionRevision {
    pub applicability: ApplicabilityContext,
    pub rationale: String,
    pub target: PlannedAssertionTarget,
    #[serde(default)]
    pub realization_work_refs: Vec<V6RealizationWorkReference>,
}

impl From<PlannedAssertionRevision> for AssertionRevision {
    fn from(value: PlannedAssertionRevision) -> Self {
        Self {
            applicability: value.applicability,
            rationale: value.rationale,
            target: value.target,
            realization_work_refs: value.realization_work_refs,
        }
    }
}

/// Transport form of an attributable planned-assertion decision.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlannedReviewAttribution {
    pub actor: V6Identity,
    pub authority_witness: ContentWitness,
    pub rationale: V6Identity,
}

impl From<PlannedReviewAttribution> for ReviewAttribution {
    fn from(value: PlannedReviewAttribution) -> Self {
        Self {
            actor: value.actor,
            authority_witness: value.authority_witness,
            rationale: value.rationale,
        }
    }
}

/// Every append-only planned-assertion transition admitted by the executor.
#[derive(Clone, Debug, Deserialize)]
#[serde(tag = "transition", rename_all = "snake_case", deny_unknown_fields)]
pub enum PlannedAssertionTransition {
    Revise {
        revision: Box<PlannedAssertionRevision>,
    },
    Accept {
        decision: PlannedReviewAttribution,
    },
    Defer {
        rationale: String,
    },
    Reject {
        decision: PlannedReviewAttribution,
    },
    Withdraw {
        decision: PlannedReviewAttribution,
    },
    NotApplicable {
        decision: PlannedReviewAttribution,
    },
    Replace {
        decision: PlannedReviewAttribution,
        replacement_assertion_id: V6Identity,
    },
    Supersede {
        decision: PlannedReviewAttribution,
        replacement_assertion_id: V6Identity,
    },
}

impl From<PlannedAssertionTransition> for AssertionTransition {
    fn from(value: PlannedAssertionTransition) -> Self {
        match value {
            PlannedAssertionTransition::Revise { revision } => {
                Self::Revise(Box::new((*revision).into()))
            }
            PlannedAssertionTransition::Accept { decision } => Self::Accept(decision.into()),
            PlannedAssertionTransition::Defer { rationale } => Self::Defer { rationale },
            PlannedAssertionTransition::Reject { decision } => Self::Reject(decision.into()),
            PlannedAssertionTransition::Withdraw { decision } => Self::Withdraw(decision.into()),
            PlannedAssertionTransition::NotApplicable { decision } => {
                Self::NotApplicable(decision.into())
            }
            PlannedAssertionTransition::Replace {
                decision,
                replacement_assertion_id,
            } => Self::Replace {
                decision: decision.into(),
                replacement_assertion_id,
            },
            PlannedAssertionTransition::Supersede {
                decision,
                replacement_assertion_id,
            } => Self::Supersede {
                decision: decision.into(),
                replacement_assertion_id,
            },
        }
    }
}

/// Independent authority observation supplied by a delegation provider.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AutomationDelegationInput {
    pub delegation: AutomationDelegationRevision,
    pub current_delegation_head: AutomationDelegationWitness,
    pub expected_delegation: AutomationDelegationWitness,
    pub trusted_validation: ElementsDelegationValidation,
    #[serde(default)]
    pub canonical_scope_state: Vec<AutomationScope>,
    #[serde(default)]
    pub resolved_scope_projects: Vec<ResolvedScopeProject>,
    #[serde(default)]
    pub consumed_replay_witnesses: Vec<ContentWitness>,
    /// Exact replay witness atomically reserved by the external provider for
    /// this run. Absent during preview; required for apply.
    #[serde(default)]
    pub reserved_replay_witness: Option<ContentWitness>,
    pub delegated_role: DelegatedRole,
}

/// Receipt identities supplied explicitly before a mutation is admitted.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecutorReceiptInput {
    pub mutation: DecisionLedgerMutation,
    pub relation: ReceiptRelation,
    pub idempotency_key: ContentWitness,
    pub rationale_code: V6Identity,
    pub rationale: String,
}

/// Metadata for the mandatory canonical v6 validation.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecutorValidationInput {
    pub validation_id: V6Identity,
    pub source: V6Identity,
    pub observed_at: V6Identity,
    pub producer: AutomationProducer,
    pub applicability: ApplicabilityContext,
}

/// Complete request rebuilt and sealed inside one invocation.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GovernedRunRequest {
    pub project_id: V6Identity,
    pub evaluated_at: V6Identity,
    pub run_id: V6Identity,
    pub action_id: V6Identity,
    pub mutation: GovernedMutationRequest,
    #[serde(default)]
    pub profile_override: Option<ProfileSelectionTarget>,
    pub delegation_lifetime_seconds: u64,
    #[serde(default)]
    pub evidence: Vec<AutomationEvidence>,
    #[serde(default)]
    pub evidence_ids: Vec<V6Identity>,
    pub facts: ActionRiskFacts,
    pub delegation: AutomationDelegationInput,
    /// Fresh provider observation used only at apply-time revalidation.
    #[serde(default)]
    pub apply_delegation: Option<AutomationDelegationInput>,
    pub decision_mutation: DecisionLedgerMutation,
    #[serde(default)]
    pub receipt: Option<ExecutorReceiptInput>,
    pub proposer: RecordedAttribution,
    /// Reviews binding the exact risk-preflight witness for delegation validation.
    #[serde(default)]
    pub authority_reviews: Vec<AutomationReview>,
    /// Reviews binding the decision-bundle proposal witness for ledger construction.
    #[serde(default)]
    pub reviews: Vec<RecordedReview>,
    #[serde(default)]
    pub applier: Option<RecordedAttribution>,
    #[serde(default)]
    pub queue_group_id: Option<String>,
    pub validation: ExecutorValidationInput,
    #[serde(default)]
    pub focus: ExecutorFocus,
    #[serde(default)]
    pub interaction: ExecutorInteraction,
    #[serde(default)]
    pub interaction_confirmation: Option<ContentWitness>,
    pub rationale_code: V6Identity,
    pub rationale: String,
    #[serde(default)]
    pub dry_run: bool,
    #[serde(default)]
    pub cancellation_requested: bool,
    #[serde(default)]
    pub cancellation_witness: Option<ContentWitness>,
    #[serde(default)]
    pub expected_plan_witness: Option<ContentWitness>,
}

/// Reviewed reversal request. The compensation is rebuilt from current state.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GovernedReversalRequest {
    pub reversal_id: V6Identity,
    pub original_decision_bundle: DecisionLedgerRecordWitness,
    pub original_receipt: DecisionLedgerRecordWitness,
    pub compensation: GovernedRunRequest,
    pub applicability: ApplicabilityContext,
    pub rationale_code: V6Identity,
    pub rationale: String,
    #[serde(default)]
    pub git_advisory: Option<ReversalGitAdvisory>,
}

struct BuiltMutation {
    mutation: CanonicalExecutorMutation,
    action_class: AutomationActionClass,
    required_scopes: Vec<AutomationScope>,
    required_mutation: MutationKind,
    minimum_architecture: ArchitectureEffect,
    touched_id: String,
    artifact_path: &'static str,
    payload_witness: ContentWitness,
    before_witness: ContentWitness,
    after_witness: ContentWitness,
    governance_source: PreMutationGovernanceSource,
}

enum PreMutationGovernanceSource {
    Current,
    PolicyCatalog(ContentWitness),
    ProfileSelection(ContentWitness),
}

struct PreparedTransportRun {
    plan: PreparedExecutorRun,
    revalidator: TransportDelegationRevalidator,
    replay_witness: ContentWitness,
}

#[derive(Clone)]
struct TransportDelegationRevalidator {
    repository_root: PathBuf,
    project_id: V6Identity,
    evaluated_at: V6Identity,
    action_id: V6Identity,
    authority: AutomationDelegationInput,
    policy_witness: AutomationPolicyWitness,
    policy_rule_id: V6Identity,
    action_class: AutomationActionClass,
    scopes: Vec<AutomationScope>,
    risk: elements_schema::AutomationRiskSeverity,
    impact: u64,
    proposer: elements_schema::AutomationActor,
    authority_reviews: Vec<AutomationReview>,
    applier: Option<elements_schema::AutomationActor>,
    operation_witness: ContentWitness,
    risk_preflight_witness: ContentWitness,
}

impl ExecutorDelegationRevalidator for TransportDelegationRevalidator {
    fn revalidate(
        &self,
        action_id: &V6Identity,
        evaluated_at: &V6Identity,
    ) -> Result<ValidatedDelegation, MachineError> {
        if action_id != &self.action_id || evaluated_at != &self.evaluated_at {
            return Err(automation_error(
                ErrorKind::StaleState,
                "revalidation_context_changed",
                "apply-time delegation query does not match the prepared action context",
                true,
            ));
        }
        let catalog = load_policy_catalog(
            &self.repository_root.join(DEFAULT_POLICY_CATALOG_STORE),
            &self.project_id,
        )?;
        let policy = catalog.show(self.policy_witness.policy_id.as_str())?.policy;
        let actual_policy = policy_witness(&policy);
        if actual_policy != self.policy_witness {
            return Err(automation_error(
                ErrorKind::StaleState,
                "policy_head_changed",
                "apply-time policy head differs from the exact classified policy",
                true,
            )
            .with_detail(
                "expected_policy",
                self.policy_witness.revision_id.to_string(),
            )
            .with_detail("actual_policy", actual_policy.revision_id.to_string()));
        }
        validate_authority(
            &self.authority,
            &self.project_id,
            &policy,
            &self.policy_witness,
            &self.policy_rule_id,
            self.action_class,
            &self.scopes,
            self.risk,
            self.impact,
            &self.proposer,
            &self.authority_reviews,
            self.applier.as_ref(),
            &self.evaluated_at,
            &self.operation_witness,
            &self.risk_preflight_witness,
        )
    }
}

/// Decodes one bounded request with the same version and operation preflight
/// used by every transport.
///
/// # Errors
///
/// Returns stable invalid-input or unsupported errors before execution.
pub fn decode_request(bytes: &[u8]) -> Result<AutomationMachineRequest, MachineError> {
    if bytes.len() > MAX_AUTOMATION_REQUEST_BYTES {
        return Err(automation_error(
            ErrorKind::InvalidInput,
            "request_too_large",
            format!("automation request exceeds {MAX_AUTOMATION_REQUEST_BYTES} bytes"),
            false,
        )
        .with_detail("maximum_bytes", MAX_AUTOMATION_REQUEST_BYTES.to_string()));
    }
    let value = serde_json::from_slice(bytes).map_err(|error| {
        MachineError::new(
            ErrorKind::InvalidInput,
            format!("invalid automation request: {error}"),
            false,
        )
        .with_detail("input_category", "automation_request")
    })?;
    decode_request_value(value)
}

/// Decodes one already-framed request with shared contract preflight.
///
/// # Errors
///
/// Returns stable invalid-input or unsupported errors before execution.
pub fn decode_request_value(value: Value) -> Result<AutomationMachineRequest, MachineError> {
    let encoded_size = serde_json::to_vec(&value)
        .map_err(serialization_error)?
        .len();
    if encoded_size > MAX_AUTOMATION_REQUEST_BYTES {
        return Err(automation_error(
            ErrorKind::InvalidInput,
            "request_too_large",
            format!("automation request exceeds {MAX_AUTOMATION_REQUEST_BYTES} bytes"),
            false,
        )
        .with_detail("maximum_bytes", MAX_AUTOMATION_REQUEST_BYTES.to_string()));
    }
    let contract_version = value
        .get("contract_version")
        .and_then(Value::as_str)
        .ok_or_else(|| {
            automation_error(
                ErrorKind::InvalidInput,
                "contract_version_required",
                "automation request requires a string contract_version",
                false,
            )
        })?;
    if contract_version != AUTOMATION_MACHINE_CONTRACT_VERSION {
        return Err(automation_error(
            ErrorKind::Unsupported,
            "unsupported_contract_version",
            "automation request contract version is unsupported",
            false,
        )
        .with_detail("requested_version", contract_version)
        .with_detail("supported_version", AUTOMATION_MACHINE_CONTRACT_VERSION));
    }
    let operation_id = value
        .get("operation_id")
        .and_then(Value::as_str)
        .ok_or_else(|| {
            automation_error(
                ErrorKind::InvalidInput,
                "operation_id_required",
                "automation request requires a string operation_id",
                false,
            )
        })?;
    if !capabilities()
        .operations
        .iter()
        .any(|operation| operation.operation_id == operation_id)
    {
        return Err(automation_error(
            ErrorKind::Unsupported,
            "unsupported_operation",
            "automation operation is unsupported",
            false,
        )
        .with_detail("operation_id", operation_id));
    }
    serde_json::from_value(value).map_err(|error| {
        MachineError::new(
            ErrorKind::InvalidInput,
            format!("invalid automation request: {error}"),
            false,
        )
        .with_detail("input_category", "automation_request")
    })
}

/// Executes one request against the supplied repository root.
///
/// # Errors
///
/// Rejects unsupported contract versions, malformed bounds, stale witnesses,
/// invalid external authority, and any canonical service failure.
#[allow(clippy::too_many_lines)]
pub fn execute(
    repository_root: &Path,
    request: &AutomationMachineRequest,
) -> Result<AutomationMachineResponse, MachineError> {
    if request.contract_version != AUTOMATION_MACHINE_CONTRACT_VERSION {
        return Err(automation_error(
            ErrorKind::Unsupported,
            "unsupported_contract_version",
            "automation request contract version is unsupported",
            false,
        )
        .with_detail("requested_version", &request.contract_version)
        .with_detail("supported_version", AUTOMATION_MACHINE_CONTRACT_VERSION));
    }
    let operation_id = request.operation.operation_id();
    let (data, mutates, dry_run) = match &request.operation {
        AutomationMachineOperation::PolicyList {
            project_id,
            page,
            continuation,
        } => {
            let catalog = load_policy_catalog(
                &repository_root.join(DEFAULT_POLICY_CATALOG_STORE),
                project_id,
            )?;
            let page_request =
                policy_page_request(*page, continuation.as_deref(), catalog.catalog_witness())?;
            let page = catalog.list(page_request)?;
            let continuation = policy_continuation(&page, catalog.catalog_witness(), page_request);
            (
                json!({
                    "catalog_witness": catalog.catalog_witness(),
                    "page": page,
                    "continuation": continuation,
                }),
                false,
                false,
            )
        }
        AutomationMachineOperation::PolicyShow {
            project_id,
            policy_id,
            include_history,
            page,
        } => {
            let catalog = load_policy_catalog(
                &repository_root.join(DEFAULT_POLICY_CATALOG_STORE),
                project_id,
            )?;
            let current = catalog.show(policy_id.as_str())?;
            let history =
                if *include_history {
                    Some(catalog.history_page(
                        policy_id.as_str(),
                        validate_automation_policy_page(*page)?,
                    )?)
                } else {
                    None
                };
            (
                json!({
                    "current": current,
                    "history": history,
                    "catalog_witness": catalog.catalog_witness(),
                }),
                false,
                false,
            )
        }
        AutomationMachineOperation::PolicyAudit {
            project_id,
            page,
            continuation,
        } => {
            let catalog = load_policy_catalog(
                &repository_root.join(DEFAULT_POLICY_CATALOG_STORE),
                project_id,
            )?;
            let page_request =
                policy_page_request(*page, continuation.as_deref(), catalog.catalog_witness())?;
            let policies = catalog.list(page_request)?;
            let continuation =
                policy_continuation(&policies, catalog.catalog_witness(), page_request);
            (
                json!({
                    "status": "valid",
                    "catalog_witness": catalog.catalog_witness(),
                    "profiles": catalog.list_profiles(),
                    "policies": policies,
                    "findings": [],
                    "continuation": continuation,
                }),
                false,
                false,
            )
        }
        AutomationMachineOperation::ProfileShow {
            project_id,
            evaluated_at,
            history_offset,
            history_limit,
        } => {
            let catalog = load_policy_catalog(
                &repository_root.join(DEFAULT_POLICY_CATALOG_STORE),
                project_id,
            )?;
            let effective = resolve_effective_profile(
                &repository_root.join(DEFAULT_PROFILE_SELECTION_STORE),
                &catalog,
                project_id,
                None,
                evaluated_at,
            )?;
            let history = profile_selection_history(
                &repository_root.join(DEFAULT_PROFILE_SELECTION_STORE),
                *history_offset,
                *history_limit,
            )?;
            (
                json!({"effective": effective, "history": history}),
                false,
                false,
            )
        }
        AutomationMachineOperation::DecisionQuery { query } => {
            let mut query = query.clone();
            query.family = Some(DecisionLedgerFamily::DecisionBundle);
            let page = query_decision_ledger(
                &repository_root.join(crate::decision_ledger::DEFAULT_DECISION_LEDGER),
                &query,
            )?;
            (
                serde_json::to_value(page).map_err(serialization_error)?,
                false,
                false,
            )
        }
        AutomationMachineOperation::ReceiptQuery { query } => {
            let mut query = query.clone();
            query.family = Some(DecisionLedgerFamily::ExecutionReceipt);
            let page = query_decision_ledger(
                &repository_root.join(crate::decision_ledger::DEFAULT_DECISION_LEDGER),
                &query,
            )?;
            (
                serde_json::to_value(page).map_err(serialization_error)?,
                false,
                false,
            )
        }
        AutomationMachineOperation::PolicyImport { request: run } => {
            require_mutation_kind(run, "policy_import")?;
            execute_run(repository_root, run, false)?
        }
        AutomationMachineOperation::PolicySupersede { request: run } => {
            require_mutation_kind(run, "policy_supersede")?;
            if let GovernedMutationRequest::PolicySupersede { change } = &run.mutation
                && change.target != elements_schema::AutomationDefinitionLifecycle::Superseded
            {
                return Err(automation_error(
                    ErrorKind::InvalidInput,
                    "supersede_lifecycle_required",
                    "policy supersede requires a superseded lifecycle revision",
                    false,
                ));
            }
            execute_run(repository_root, run, false)?
        }
        AutomationMachineOperation::ProfileSet { request: run } => {
            require_mutation_kind(run, "profile_set")?;
            execute_run(repository_root, run, false)?
        }
        AutomationMachineOperation::Run { request: run } => {
            execute_run(repository_root, run, false)?
        }
        AutomationMachineOperation::Resume { request: run } => {
            execute_run(repository_root, run, true)?
        }
        AutomationMachineOperation::ExceptionReview { request: run } => {
            if run.reviews.is_empty() || run.queue_group_id.is_none() {
                return Err(automation_error(
                    ErrorKind::InvalidInput,
                    "review_evidence_required",
                    "exception review requires an exact queue group and attributed review evidence",
                    false,
                ));
            }
            execute_run(repository_root, run, false)?
        }
        AutomationMachineOperation::ReversalPreview { request: reversal } => {
            let prepared = prepare_transport_run(repository_root, &reversal.compensation)?;
            let preview = prepare_reversal(&ReversalPrepareRequest {
                reversal_id: &reversal.reversal_id,
                repository_root,
                decision_ledger_path: &repository_root
                    .join(crate::decision_ledger::DEFAULT_DECISION_LEDGER),
                original_decision_bundle: &reversal.original_decision_bundle,
                original_receipt: &reversal.original_receipt,
                compensation: &prepared.plan,
                applicability: &reversal.applicability,
                rationale_code: &reversal.rationale_code,
                rationale: &reversal.rationale,
                git_advisory: reversal.git_advisory.as_ref(),
            })?;
            (
                serde_json::to_value(preview).map_err(serialization_error)?,
                false,
                false,
            )
        }
        AutomationMachineOperation::ReversalApply {
            request: reversal,
            expected_preview_witness,
            dry_run,
        } => {
            let prepared = prepare_transport_run(repository_root, &reversal.compensation)?;
            if !*dry_run {
                validate_apply_authority(&reversal.compensation, &prepared)?;
            }
            let reversal_ledger_path = repository_root.join(DEFAULT_REVERSAL_LEDGER);
            let retained = if *dry_run {
                None
            } else {
                retained_applied_reversal(&RetainedReversalQuery {
                    ledger_path: &reversal_ledger_path,
                    reversal_id: &reversal.reversal_id,
                    preview_witness: expected_preview_witness,
                    original_decision_bundle: &reversal.original_decision_bundle,
                    original_receipt: &reversal.original_receipt,
                    compensating_decision_bundle: prepared.plan.decision.witness(),
                    proposer: &prepared.plan.proposer,
                    reviewers: &prepared.plan.reviews,
                    applier: prepared.plan.applier.as_ref(),
                    rationale_code: &reversal.rationale_code,
                    rationale: &reversal.rationale,
                    git_advisory: reversal.git_advisory.as_ref(),
                })?
            };
            if let Some(outcome) = retained {
                (
                    serde_json::to_value(outcome).map_err(serialization_error)?,
                    true,
                    false,
                )
            } else {
                let preview = prepare_reversal(&ReversalPrepareRequest {
                    reversal_id: &reversal.reversal_id,
                    repository_root,
                    decision_ledger_path: &repository_root
                        .join(crate::decision_ledger::DEFAULT_DECISION_LEDGER),
                    original_decision_bundle: &reversal.original_decision_bundle,
                    original_receipt: &reversal.original_receipt,
                    compensation: &prepared.plan,
                    applicability: &reversal.applicability,
                    rationale_code: &reversal.rationale_code,
                    rationale: &reversal.rationale,
                    git_advisory: reversal.git_advisory.as_ref(),
                })?;
                if &preview.preview_witness != expected_preview_witness {
                    return Err(automation_error(
                        ErrorKind::StaleState,
                        "reversal_preview_witness_mismatch",
                        "reconstructed reversal preview differs from the reviewed witness",
                        true,
                    )
                    .with_detail(
                        "expected_preview_witness",
                        expected_preview_witness.to_string(),
                    )
                    .with_detail(
                        "actual_preview_witness",
                        preview.preview_witness.to_string(),
                    ));
                }
                let outcome = apply_reversal(&ReversalApplyRequest {
                    repository_root,
                    decision_ledger_path: &repository_root
                        .join(crate::decision_ledger::DEFAULT_DECISION_LEDGER),
                    executor_journal_path: &repository_root.join(DEFAULT_REVERSAL_EXECUTOR_JOURNAL),
                    reversal_ledger_path: &reversal_ledger_path,
                    preview: &preview,
                    applicability: &reversal.applicability,
                    revalidator: Some(&prepared.revalidator),
                    dry_run: *dry_run,
                })?;
                (
                    serde_json::to_value(outcome).map_err(serialization_error)?,
                    true,
                    *dry_run,
                )
            }
        }
    };
    let continuation = data
        .get("continuation")
        .and_then(Value::as_str)
        .map(str::to_owned);
    let response = AutomationMachineResponse {
        response_version: AUTOMATION_MACHINE_RESPONSE_VERSION,
        contract_version: AUTOMATION_MACHINE_CONTRACT_VERSION,
        request_id: request.request_id.clone(),
        operation_id,
        mutates,
        dry_run,
        continuation,
        omitted_detail_handle: None,
        data,
    };
    let response_bytes = serde_json::to_vec(&response)
        .map_err(serialization_error)?
        .len();
    if response_bytes > MAX_AUTOMATION_RESPONSE_BYTES {
        return Err(automation_error(
            ErrorKind::InvalidInput,
            "response_too_large",
            format!("automation response exceeds {MAX_AUTOMATION_RESPONSE_BYTES} bytes"),
            false,
        )
        .with_detail("response_bytes", response_bytes.to_string())
        .with_detail("maximum_bytes", MAX_AUTOMATION_RESPONSE_BYTES.to_string()));
    }
    Ok(response)
}

fn require_mutation_kind(request: &GovernedRunRequest, expected: &str) -> Result<(), MachineError> {
    let matches = matches!(
        (&request.mutation, expected),
        (
            GovernedMutationRequest::PolicyImport { .. },
            "policy_import"
        ) | (
            GovernedMutationRequest::PolicySupersede { .. },
            "policy_supersede"
        ) | (
            GovernedMutationRequest::ProfileSet { .. }
                | GovernedMutationRequest::ProfileReset { .. },
            "profile_set"
        )
    );
    if matches {
        Ok(())
    } else {
        Err(automation_error(
            ErrorKind::InvalidInput,
            "operation_mutation_mismatch",
            "automation operation does not match the supplied canonical mutation service",
            false,
        )
        .with_detail("expected_mutation", expected))
    }
}

fn policy_page_request(
    mut page: PolicyPageRequest,
    continuation: Option<&str>,
    catalog_witness: &ContentWitness,
) -> Result<PolicyPageRequest, MachineError> {
    page = validate_automation_policy_page(page)?;
    let Some(continuation) = continuation else {
        return Ok(page);
    };
    if page.offset != 0 {
        return Err(automation_error(
            ErrorKind::InvalidInput,
            "continuation_offset_conflict",
            "policy continuation cannot be combined with a nonzero page offset",
            false,
        ));
    }
    let body = continuation
        .strip_prefix("automation-policy-page-v1:")
        .ok_or_else(|| {
            automation_error(
                ErrorKind::InvalidInput,
                "invalid_policy_continuation",
                "policy continuation has an unsupported format",
                false,
            )
        })?;
    let (offset, expected_witness) = body.split_once(':').ok_or_else(|| {
        automation_error(
            ErrorKind::InvalidInput,
            "invalid_policy_continuation",
            "policy continuation is malformed",
            false,
        )
    })?;
    let offset = offset.parse::<usize>().map_err(|_| {
        automation_error(
            ErrorKind::InvalidInput,
            "invalid_policy_continuation",
            "policy continuation offset is malformed",
            false,
        )
    })?;
    if expected_witness != catalog_witness.as_str() {
        return Err(automation_error(
            ErrorKind::StaleState,
            "stale_policy_continuation",
            "policy catalog changed after the continuation was issued",
            true,
        )
        .with_detail("expected_catalog_witness", expected_witness)
        .with_detail("actual_catalog_witness", catalog_witness.to_string()));
    }
    page.offset = offset;
    Ok(page)
}

fn validate_automation_policy_page(
    page: PolicyPageRequest,
) -> Result<PolicyPageRequest, MachineError> {
    if page.limit == 0 || page.limit > MAX_AUTOMATION_POLICY_PAGE_ITEMS {
        return Err(automation_error(
            ErrorKind::InvalidInput,
            "policy_page_limit_out_of_bounds",
            format!(
                "automation policy page limit must be between 1 and {MAX_AUTOMATION_POLICY_PAGE_ITEMS}"
            ),
            false,
        )
        .with_detail("requested_limit", page.limit.to_string())
        .with_detail("maximum_limit", MAX_AUTOMATION_POLICY_PAGE_ITEMS.to_string()));
    }
    Ok(page)
}

fn policy_continuation(
    page: &crate::policy_catalog::PolicyPage,
    catalog_witness: &ContentWitness,
    request: PolicyPageRequest,
) -> Option<String> {
    page.has_more.then(|| {
        format!(
            "automation-policy-page-v1:{}:{}",
            request.offset.saturating_add(page.items.len()),
            catalog_witness
        )
    })
}

fn execute_run(
    repository_root: &Path,
    request: &GovernedRunRequest,
    resume: bool,
) -> Result<(Value, bool, bool), MachineError> {
    if resume && request.dry_run {
        return Err(automation_error(
            ErrorKind::InvalidInput,
            "resume_dry_run_unsupported",
            "resume uses the durable journal and cannot be combined with dry-run",
            false,
        ));
    }
    if !request.dry_run && request.expected_plan_witness.is_none() {
        return Err(automation_error(
            ErrorKind::InvalidInput,
            if resume {
                "resume_plan_witness_required"
            } else {
                "apply_plan_witness_required"
            },
            if resume {
                "resume requires the durable expected plan witness"
            } else {
                "non-dry execution requires the exact plan witness returned by dry-run"
            },
            false,
        ));
    }
    let prepared = prepare_transport_run(repository_root, request)?;
    if !request.dry_run {
        validate_apply_authority(request, &prepared)?;
    }
    if let Some(expected) = &request.expected_plan_witness
        && expected != &prepared.plan.plan_witness
    {
        return Err(automation_error(
            ErrorKind::StaleState,
            "plan_witness_mismatch",
            "reconstructed executor plan differs from the caller-held witness",
            true,
        )
        .with_detail("expected_plan_witness", expected.to_string())
        .with_detail(
            "actual_plan_witness",
            prepared.plan.plan_witness.to_string(),
        ));
    }
    let cancellation = ExecutorCancellation {
        requested: request.cancellation_requested,
        witness: request.cancellation_witness.clone(),
    };
    let decision_ledger = repository_root.join(crate::decision_ledger::DEFAULT_DECISION_LEDGER);
    let journal = repository_root.join(DEFAULT_EXECUTOR_JOURNAL);
    let review_context =
        review_context(&prepared.plan, &decision_ledger, &prepared.replay_witness)?;
    let outcome = if resume {
        let expected = request
            .expected_plan_witness
            .as_ref()
            .expect("non-dry resume requires an expected plan witness");
        resume_executor_run(
            repository_root,
            &decision_ledger,
            &journal,
            expected,
            &prepared.plan,
            Some(&prepared.revalidator),
            &cancellation,
        )?
    } else {
        execute_executor_run_with_delegation(
            repository_root,
            &decision_ledger,
            &journal,
            &prepared.plan,
            Some(&prepared.revalidator),
            request.dry_run,
            &cancellation,
        )?
    };
    let mut data = serde_json::to_value(outcome).map_err(serialization_error)?;
    data.as_object_mut()
        .expect("executor outcomes serialize as objects")
        .insert("review_context".into(), review_context);
    Ok((data, true, request.dry_run))
}

fn validate_apply_authority(
    request: &GovernedRunRequest,
    prepared: &PreparedTransportRun,
) -> Result<(), MachineError> {
    let apply_delegation = request.apply_delegation.as_ref().ok_or_else(|| {
        automation_error(
            ErrorKind::InvalidInput,
            "fresh_apply_delegation_required",
            "non-dry execution requires a fresh external delegation observation",
            false,
        )
    })?;
    if apply_delegation.reserved_replay_witness.as_ref() != Some(&prepared.replay_witness) {
        return Err(automation_error(
            ErrorKind::StaleState,
            "replay_reservation_witness_mismatch",
            "external provider did not reserve the exact previewed replay witness",
            true,
        )
        .with_detail(
            "expected_replay_witness",
            prepared.replay_witness.to_string(),
        )
        .with_detail(
            "actual_replay_witness",
            apply_delegation
                .reserved_replay_witness
                .as_ref()
                .map_or_else(|| "missing".into(), ToString::to_string),
        ));
    }
    Ok(())
}

fn review_context(
    plan: &PreparedExecutorRun,
    decision_ledger: &Path,
    replay_witness: &ContentWitness,
) -> Result<Value, MachineError> {
    let decision = &plan.classification.decisions[0];
    let (proposal_witness, recorded_group_id) = match &plan.decision {
        ExecutorDecisionPlan::Pending { preview } => match &preview.record {
            DecisionLedgerRecord::DecisionBundle(bundle) => (
                Some(bundle.proposal_witness.clone()),
                bundle.group.as_ref().map(|group| group.group_id.clone()),
            ),
            DecisionLedgerRecord::ExecutionReceipt(_) => (None, None),
        },
        ExecutorDecisionPlan::Retained { witness } => {
            let item = show_decision_ledger_record(
                decision_ledger,
                witness,
                DecisionLedgerProjection::Full,
            )?;
            match item.canonical {
                Some(DecisionLedgerRecord::DecisionBundle(bundle)) => (
                    Some(bundle.proposal_witness),
                    bundle.group.map(|group| group.group_id),
                ),
                _ => (None, None),
            }
        }
    };
    let queue_group_id = recorded_group_id.or_else(|| {
        list_queue_groups(
            &plan.classification,
            &crate::risk_classification::QueuePageRequest::default(),
        )
        .ok()
        .and_then(|page| page.items.into_iter().next())
        .map(|group| group.group_id)
    });
    Ok(json!({
        "risk_preflight_witness": decision.risk_preflight_witness,
        "operation_witness": decision.operation_witness,
        "decision_witness": decision.decision_witness,
        "proposal_witness": proposal_witness,
        "queue_group_id": queue_group_id,
        "required_review": decision.required_review,
        "decision_bundle": plan.decision.witness(),
        "replay_witness": replay_witness,
    }))
}

#[allow(clippy::too_many_lines)]
fn prepare_transport_run(
    repository_root: &Path,
    request: &GovernedRunRequest,
) -> Result<PreparedTransportRun, MachineError> {
    let policy_store = repository_root.join(DEFAULT_POLICY_CATALOG_STORE);
    let profile_store = repository_root.join(DEFAULT_PROFILE_SELECTION_STORE);
    let decision_ledger = repository_root.join(crate::decision_ledger::DEFAULT_DECISION_LEDGER);
    let current_catalog = load_policy_catalog(&policy_store, &request.project_id)?;
    let built = build_mutation(repository_root, &current_catalog, request)?;
    validate_mutation_contract(&request.facts, &built)?;
    let catalog = match &built.governance_source {
        PreMutationGovernanceSource::PolicyCatalog(source) => {
            load_policy_catalog_at_source_witness(&policy_store, &request.project_id, source)?
        }
        PreMutationGovernanceSource::Current | PreMutationGovernanceSource::ProfileSelection(_) => {
            current_catalog
        }
    };
    let selection = match &built.governance_source {
        PreMutationGovernanceSource::ProfileSelection(source) => {
            resolve_effective_profile_at_source_witness(
                &profile_store,
                &catalog,
                &request.project_id,
                request.profile_override.as_ref(),
                &request.evaluated_at,
                source,
            )?
        }
        PreMutationGovernanceSource::Current | PreMutationGovernanceSource::PolicyCatalog(_) => {
            resolve_effective_profile(
                &profile_store,
                &catalog,
                &request.project_id,
                request.profile_override.as_ref(),
                &request.evaluated_at,
            )?
        }
    };
    let operation = AutomationOperation {
        action_id: request.action_id.clone(),
        action_class: built.action_class,
        scopes: built.required_scopes.clone(),
        payload_witness: built.payload_witness.clone(),
        before_witness: Some(built.before_witness.clone()),
        after_witness: Some(built.after_witness.clone()),
    };
    let preflight = preflight_action(
        &catalog,
        &RiskPreflightRequest {
            project_id: &request.project_id,
            evaluated_at: &request.evaluated_at,
            effective_selection: &selection,
            selection_store_path: &profile_store,
            invocation_override: request.profile_override.as_ref(),
            delegation_lifetime_seconds: request.delegation_lifetime_seconds,
            evidence: &request.evidence,
            operation: &operation,
            facts: &request.facts,
            evidence_ids: &request.evidence_ids,
            delegated_role: request.delegation.delegated_role,
        },
    )?;
    let winner = preflight.effective_rule.as_ref().ok_or_else(|| {
        automation_error(
            ErrorKind::Conflict,
            "policy_winner_required",
            "governed write has no exact current policy winner",
            false,
        )
    })?;
    let policy = catalog.show(winner.policy.policy_id.as_str())?.policy;
    let policy_head = policy_witness(&policy);
    if policy_head != winner.policy {
        return Err(automation_error(
            ErrorKind::StaleState,
            "policy_winner_changed",
            "risk preflight policy witness is no longer the catalog head",
            true,
        ));
    }
    let validated = validate_authority(
        &request.delegation,
        &request.project_id,
        &policy,
        &policy_head,
        &winner.rule_id,
        built.action_class,
        &operation.scopes,
        preflight.risk,
        preflight.impact,
        &request.proposer.actor,
        &request.authority_reviews,
        request.applier.as_ref().map(|value| &value.actor),
        &request.evaluated_at,
        &preflight.operation_witness,
        &preflight.preflight_witness,
    )?;
    let action = ActionRiskInput {
        operation,
        facts: request.facts.clone(),
        evidence_ids: request.evidence_ids.clone(),
        delegated_role: request.delegation.delegated_role,
        delegation: DelegationAssessment::authorized(&validated)?,
    };
    let actions = [action];
    let classification_request = RiskClassificationRequest {
        project_id: &request.project_id,
        evaluated_at: &request.evaluated_at,
        effective_selection: &selection,
        selection_store_path: &profile_store,
        invocation_override: request.profile_override.as_ref(),
        delegation_lifetime_seconds: request.delegation_lifetime_seconds,
        evidence: &request.evidence,
        actions: &actions,
    };
    let classification = classify(&catalog, &classification_request)?;
    let derived_group = if request.queue_group_id.is_none() {
        list_queue_groups(
            &classification,
            &crate::risk_classification::QueuePageRequest::default(),
        )?
        .items
        .into_iter()
        .next()
        .map(|group| group.group_id)
    } else {
        None
    };
    let queue_group_id = request.queue_group_id.as_ref().or(derived_group.as_ref());

    let architecture = load_v6_workflow_dataset(
        &repository_root.join(DEFAULT_V6_RECORDS),
        &repository_root.join(DEFAULT_CHANGE_LEDGER),
    )?;
    let validation_request = WorkflowRequest {
        schema_version: WORKFLOW_SCHEMA_VERSION.into(),
        role: WorkflowRole::Reviewer,
        detail: WorkflowDetail::Expert,
        page: WorkflowPageRequest::default(),
        operation: WorkflowOperationRequest::CheckProposedChange {
            proposal: ProposedChange {
                proposal_id: request.action_id.to_string(),
                touched_element_ids: vec![built.touched_id],
                added_relationship_type_ids: Vec::new(),
                removed_relationship_type_ids: Vec::new(),
                artifact_paths: vec![built.artifact_path.into()],
                input_bytes: 1,
                estimated_tokens: 1,
            },
            applicability: request.validation.applicability.clone(),
        },
    };
    let validation = validate_executor_workflow(
        WorkflowDataset {
            v6_records: &architecture.v6_records,
            change_records: &architecture.change_records,
        },
        &validation_request,
        request.validation.validation_id.clone(),
        request.validation.source.clone(),
        request.validation.observed_at.clone(),
        request.validation.producer.clone(),
    )?;
    let architecture_context_witness = validation.architecture_context_witness.clone();
    let validations = [validation];
    let receipt = request.receipt.as_ref().map(|value| ExecutorReceiptPlan {
        mutation: value.mutation.clone(),
        relation: value.relation.clone(),
        idempotency_key: value.idempotency_key.clone(),
        rationale_code: value.rationale_code.clone(),
        rationale: value.rationale.clone(),
    });
    let prepare = ExecutorPrepareRequest {
        run_id: &request.run_id,
        repository_root,
        catalog: &catalog,
        classification: &classification_request,
        mutation: built.mutation,
        decision_mutation: &request.decision_mutation,
        receipt: receipt.as_ref(),
        proposer: &request.proposer,
        reviews: &request.reviews,
        applier: request.applier.as_ref(),
        queue_group_id: queue_group_id.map(String::as_str),
        architecture_context_witness: &architecture_context_witness,
        validations: &validations,
        focus: request.focus,
        interaction: request.interaction,
        interaction_confirmation: request.interaction_confirmation.as_ref(),
        rationale_code: &request.rationale_code,
        rationale: &request.rationale,
    };
    let plan = prepare_executor_run(&decision_ledger, &prepare)?;
    let revalidator = TransportDelegationRevalidator {
        repository_root: repository_root.to_path_buf(),
        project_id: request.project_id.clone(),
        evaluated_at: request.evaluated_at.clone(),
        action_id: request.action_id.clone(),
        authority: request
            .apply_delegation
            .as_ref()
            .unwrap_or(&request.delegation)
            .clone(),
        policy_witness: policy_head,
        policy_rule_id: winner.rule_id.clone(),
        action_class: built.action_class,
        scopes: actions[0].operation.scopes.clone(),
        risk: preflight.risk,
        impact: preflight.impact,
        proposer: request.proposer.actor.clone(),
        authority_reviews: request.authority_reviews.clone(),
        applier: request.applier.as_ref().map(|value| value.actor.clone()),
        operation_witness: preflight.operation_witness,
        risk_preflight_witness: preflight.preflight_witness,
    };
    Ok(PreparedTransportRun {
        plan,
        revalidator,
        replay_witness: validated.replay_witness,
    })
}

fn validate_mutation_contract(
    facts: &ActionRiskFacts,
    built: &BuiltMutation,
) -> Result<(), MachineError> {
    validate_mutation_facts(
        facts,
        built.required_mutation,
        built.minimum_architecture,
        &built.touched_id,
    )
}

fn validate_mutation_facts(
    facts: &ActionRiskFacts,
    required_mutation: MutationKind,
    minimum_architecture: ArchitectureEffect,
    touched_id: &str,
) -> Result<(), MachineError> {
    if facts.mutation != required_mutation {
        return Err(automation_error(
            ErrorKind::InvalidInput,
            "mutation_risk_facts_mismatch",
            "caller risk facts use a mutation kind incompatible with the canonical mutation",
            false,
        )
        .with_detail("field", "mutation")
        .with_detail("expected", format!("{required_mutation:?}"))
        .with_detail("actual", format!("{:?}", facts.mutation)));
    }
    if !facts
        .impact
        .affected_element_ids
        .iter()
        .any(|identity| identity.as_str() == touched_id)
    {
        return Err(automation_error(
            ErrorKind::InvalidInput,
            "mutation_risk_facts_mismatch",
            "caller impact facts omit the canonical mutation target",
            false,
        )
        .with_detail("field", "impact.affected_element_ids")
        .with_detail("required_id", touched_id));
    }
    if architecture_risk_rank(facts.architecture) < architecture_risk_rank(minimum_architecture) {
        return Err(automation_error(
            ErrorKind::InvalidInput,
            "mutation_risk_facts_mismatch",
            "caller architecture facts understate the canonical mutation",
            false,
        )
        .with_detail("field", "architecture")
        .with_detail("minimum", format!("{minimum_architecture:?}"))
        .with_detail("actual", format!("{:?}", facts.architecture)));
    }
    Ok(())
}

const fn architecture_risk_rank(value: ArchitectureEffect) -> u8 {
    match value {
        ArchitectureEffect::None => 0,
        ArchitectureEffect::RequiredConstraintAffected
        | ArchitectureEffect::PlacementOrCardinalityViolation => 1,
        ArchitectureEffect::ProhibitedRelationship => 2,
    }
}

fn project_scope(project_id: &V6Identity) -> AutomationScope {
    AutomationScope::Project {
        project_id: project_id.clone(),
    }
}

const fn planned_transition_mutation(transition: &PlannedAssertionTransition) -> MutationKind {
    match transition {
        PlannedAssertionTransition::Revise { .. }
        | PlannedAssertionTransition::Accept { .. }
        | PlannedAssertionTransition::Defer { .. } => MutationKind::Modify,
        PlannedAssertionTransition::Reject { .. }
        | PlannedAssertionTransition::Withdraw { .. }
        | PlannedAssertionTransition::NotApplicable { .. } => MutationKind::LifecycleWithdrawal,
        PlannedAssertionTransition::Replace { .. } => MutationKind::Replace,
        PlannedAssertionTransition::Supersede { .. } => MutationKind::Supersede,
    }
}

const fn minimum_planned_architecture(target: &PlannedAssertionTarget) -> ArchitectureEffect {
    match target {
        PlannedAssertionTarget::Node { .. } => ArchitectureEffect::None,
        PlannedAssertionTarget::Relationship {
            strength: AssertionStrength::Prohibited,
            ..
        } => ArchitectureEffect::ProhibitedRelationship,
        PlannedAssertionTarget::Relationship { .. }
        | PlannedAssertionTarget::Placement { .. }
        | PlannedAssertionTarget::Cardinality { .. } => {
            ArchitectureEffect::RequiredConstraintAffected
        }
    }
}

fn validate_planned_project(
    request_project: &V6Identity,
    mutation_project: &ProjectId,
) -> Result<(), MachineError> {
    if mutation_project.as_str() == request_project.as_str() {
        return Ok(());
    }
    Err(automation_error(
        ErrorKind::Conflict,
        "mutation_project_mismatch",
        "planned-architecture mutation project differs from the governed run project",
        false,
    )
    .with_detail("request_project_id", request_project.to_string())
    .with_detail("mutation_project_id", mutation_project.as_str().to_owned()))
}

fn build_mutation(
    repository_root: &Path,
    catalog: &crate::policy_catalog::AutomationPolicyCatalog,
    request: &GovernedRunRequest,
) -> Result<BuiltMutation, MachineError> {
    match request.mutation.clone() {
        GovernedMutationRequest::PolicyImport { policy } => {
            let path = repository_root.join(DEFAULT_POLICY_CATALOG_STORE);
            let preview = preview_custom_policy(&path, &request.project_id, policy)?;
            let dry = apply_policy_preview(&path, &preview, true)?;
            let governance_source = PreMutationGovernanceSource::PolicyCatalog(
                dry.source_content_witness_before.clone(),
            );
            Ok(BuiltMutation {
                action_class: AutomationActionClass::PolicyCatalog,
                required_scopes: vec![project_scope(&request.project_id)],
                required_mutation: MutationKind::Create,
                minimum_architecture: ArchitectureEffect::None,
                touched_id: preview.policy_id.to_string(),
                artifact_path: DEFAULT_POLICY_CATALOG_STORE,
                payload_witness: preview.proposal_digest.clone(),
                before_witness: dry.source_content_witness_before,
                after_witness: dry.source_content_witness_after,
                governance_source,
                mutation: CanonicalExecutorMutation::PolicyCatalog {
                    action_id: request.action_id.clone(),
                    preview,
                },
            })
        }
        GovernedMutationRequest::PolicySupersede { change } => {
            let path = repository_root.join(DEFAULT_POLICY_CATALOG_STORE);
            let preview = preview_policy_transition(&path, &request.project_id, change)?;
            let dry = apply_policy_preview(&path, &preview, true)?;
            let governance_source = PreMutationGovernanceSource::PolicyCatalog(
                dry.source_content_witness_before.clone(),
            );
            Ok(BuiltMutation {
                action_class: AutomationActionClass::PolicyCatalog,
                required_scopes: vec![project_scope(&request.project_id)],
                required_mutation: MutationKind::Supersede,
                minimum_architecture: ArchitectureEffect::None,
                touched_id: preview.policy_id.to_string(),
                artifact_path: DEFAULT_POLICY_CATALOG_STORE,
                payload_witness: preview.proposal_digest.clone(),
                before_witness: dry.source_content_witness_before,
                after_witness: dry.source_content_witness_after,
                governance_source,
                mutation: CanonicalExecutorMutation::PolicyCatalog {
                    action_id: request.action_id.clone(),
                    preview,
                },
            })
        }
        GovernedMutationRequest::ProfileSet { target, mutation } => {
            build_profile_set_mutation(repository_root, catalog, request, target, mutation)
        }
        GovernedMutationRequest::ProfileReset { mutation } => {
            build_profile_reset_mutation(repository_root, catalog, request, mutation)
        }
        GovernedMutationRequest::PlannedProposal {
            attribution,
            proposal,
        } => {
            let path = repository_root.join(DEFAULT_PLANNED_ASSERTION_STORE);
            let preview = preview_proposal(&path, attribution.into(), proposal.into())?;
            built_planned_mutation(&path, request, preview, MutationKind::Create)
        }
        GovernedMutationRequest::PlannedTransition {
            assertion_id,
            attribution,
            transition,
        } => {
            let path = repository_root.join(DEFAULT_PLANNED_ASSERTION_STORE);
            let required_mutation = planned_transition_mutation(&transition);
            let preview = preview_transition(
                &path,
                assertion_id.as_str(),
                attribution.into(),
                transition.into(),
            )?;
            built_planned_mutation(&path, request, preview, required_mutation)
        }
    }
}

fn build_profile_set_mutation(
    repository_root: &Path,
    catalog: &crate::policy_catalog::AutomationPolicyCatalog,
    request: &GovernedRunRequest,
    target: ProfileSelectionTarget,
    mutation: ProfileSelectionMutation,
) -> Result<BuiltMutation, MachineError> {
    let path = repository_root.join(DEFAULT_PROFILE_SELECTION_STORE);
    let preview = preview_set_profile(&path, catalog, &request.project_id, target, mutation)?;
    let dry = apply_profile_selection_preview(&path, catalog, &preview, true)?;
    let governance_source =
        PreMutationGovernanceSource::ProfileSelection(dry.source_content_witness_before.clone());
    let required_mutation = if preview.before.is_some() {
        MutationKind::Modify
    } else {
        MutationKind::Create
    };
    Ok(BuiltMutation {
        action_class: AutomationActionClass::ProfileSelection,
        required_scopes: vec![project_scope(&request.project_id)],
        required_mutation,
        minimum_architecture: ArchitectureEffect::None,
        touched_id: request.project_id.to_string(),
        artifact_path: DEFAULT_PROFILE_SELECTION_STORE,
        payload_witness: preview.proposal_digest.clone(),
        before_witness: dry.source_content_witness_before,
        after_witness: dry.source_content_witness_after,
        governance_source,
        mutation: CanonicalExecutorMutation::ProfileSelection {
            action_id: request.action_id.clone(),
            preview,
        },
    })
}

fn build_profile_reset_mutation(
    repository_root: &Path,
    catalog: &crate::policy_catalog::AutomationPolicyCatalog,
    request: &GovernedRunRequest,
    mutation: ProfileSelectionMutation,
) -> Result<BuiltMutation, MachineError> {
    let path = repository_root.join(DEFAULT_PROFILE_SELECTION_STORE);
    let preview = preview_reset_profile(&path, catalog, &request.project_id, mutation)?;
    let dry = apply_profile_selection_preview(&path, catalog, &preview, true)?;
    let governance_source =
        PreMutationGovernanceSource::ProfileSelection(dry.source_content_witness_before.clone());
    Ok(BuiltMutation {
        action_class: AutomationActionClass::ProfileSelection,
        required_scopes: vec![project_scope(&request.project_id)],
        required_mutation: MutationKind::Revert,
        minimum_architecture: ArchitectureEffect::None,
        touched_id: request.project_id.to_string(),
        artifact_path: DEFAULT_PROFILE_SELECTION_STORE,
        payload_witness: preview.proposal_digest.clone(),
        before_witness: dry.source_content_witness_before,
        after_witness: dry.source_content_witness_after,
        governance_source,
        mutation: CanonicalExecutorMutation::ProfileSelection {
            action_id: request.action_id.clone(),
            preview,
        },
    })
}

fn built_planned_mutation(
    path: &Path,
    request: &GovernedRunRequest,
    preview: crate::planned_assertion_workflow::AssertionMutationPreview,
    required_mutation: MutationKind,
) -> Result<BuiltMutation, MachineError> {
    validate_planned_project(&request.project_id, &preview.record.project_id)?;
    let dry = crate::planned_assertion_workflow::apply_preview_with_options(path, &preview, true)?;
    let payload_witness = parse_witness("planned_assertion_proposal", &preview.proposal_digest)?;
    let before_witness = parse_witness(
        "planned_assertion_before",
        &dry.source_content_witness_before,
    )?;
    let after_witness =
        parse_witness("planned_assertion_after", &dry.source_content_witness_after)?;
    Ok(BuiltMutation {
        action_class: AutomationActionClass::PlannedArchitecture,
        required_scopes: vec![AutomationScope::PlannedElement {
            planned_element_id: preview.record.assertion_id.clone(),
        }],
        required_mutation,
        minimum_architecture: minimum_planned_architecture(&preview.record.target),
        touched_id: preview.assertion_id.clone(),
        artifact_path: DEFAULT_PLANNED_ASSERTION_STORE,
        payload_witness,
        before_witness,
        after_witness,
        governance_source: PreMutationGovernanceSource::Current,
        mutation: CanonicalExecutorMutation::PlannedArchitecture {
            action_id: request.action_id.clone(),
            preview: Box::new(preview),
        },
    })
}

#[allow(clippy::too_many_arguments)]
fn validate_authority(
    authority: &AutomationDelegationInput,
    project_id: &V6Identity,
    policy: &AutomationPolicyRevision,
    policy_head: &AutomationPolicyWitness,
    policy_rule_id: &V6Identity,
    action_class: AutomationActionClass,
    scopes: &[AutomationScope],
    risk: elements_schema::AutomationRiskSeverity,
    impact: u64,
    proposer: &elements_schema::AutomationActor,
    reviews: &[AutomationReview],
    applier: Option<&elements_schema::AutomationActor>,
    evaluated_at: &V6Identity,
    operation_witness: &ContentWitness,
    risk_preflight_witness: &ContentWitness,
) -> Result<ValidatedDelegation, MachineError> {
    let consumed = authority
        .consumed_replay_witnesses
        .iter()
        .cloned()
        .collect::<BTreeSet<_>>();
    if consumed.len() != authority.consumed_replay_witnesses.len() {
        return Err(automation_error(
            ErrorKind::InvalidInput,
            "duplicate_replay_witness",
            "consumed replay witnesses must be unique",
            false,
        ));
    }
    validate_delegation(&DelegationValidationRequest {
        delegation: &authority.delegation,
        current_delegation_head: &authority.current_delegation_head,
        expected_delegation: &authority.expected_delegation,
        expected_authority: &authority.delegation.authority,
        trusted_validation: &authority.trusted_validation,
        expected_subject: &authority.delegation.subject,
        project_id,
        policy,
        current_policy_head: policy_head,
        expected_policy: policy_head,
        policy_rule_id,
        action_class,
        scopes,
        risk,
        impact,
        proposer,
        reviewers: reviews,
        applier,
        delegated_role: authority.delegated_role,
        canonical_scope_state: &authority.canonical_scope_state,
        resolved_scope_projects: &authority.resolved_scope_projects,
        evaluated_at,
        operation_witness,
        risk_preflight_witness,
        consumed_replay_witnesses: &consumed,
    })
}

fn policy_witness(policy: &AutomationPolicyRevision) -> AutomationPolicyWitness {
    AutomationPolicyWitness {
        policy_id: policy.policy_id.clone(),
        revision_id: policy.revision.revision_id.clone(),
        content_witness: policy.revision.content_witness.clone(),
    }
}

fn parse_witness(field: &str, value: &str) -> Result<ContentWitness, MachineError> {
    ContentWitness::new(value.to_owned()).map_err(|error| {
        automation_error(
            ErrorKind::InvalidInput,
            "invalid_content_witness",
            format!("{field} is not a valid content witness: {error}"),
            false,
        )
        .with_detail("field", field)
    })
}

#[allow(clippy::needless_pass_by_value)] // Used directly as serde_json::Result::map_err.
fn serialization_error(error: serde_json::Error) -> MachineError {
    automation_error(
        ErrorKind::Internal,
        "response_serialization_failed",
        format!("serialize automation response: {error}"),
        false,
    )
}

fn automation_error(
    kind: ErrorKind,
    code: &'static str,
    message: impl Into<String>,
    recoverable: bool,
) -> MachineError {
    MachineError::new(kind, message, recoverable).with_detail("automation_code", code)
}

/// Shows one exact decision or receipt record through the same bounded
/// projection policy used by query operations.
///
/// # Errors
///
/// Returns `NotFound` when the exact record witness is absent.
pub fn show_ledger_record(
    repository_root: &Path,
    witness: &DecisionLedgerRecordWitness,
    projection: DecisionLedgerProjection,
) -> Result<Value, MachineError> {
    let value = show_decision_ledger_record(
        &repository_root.join(crate::decision_ledger::DEFAULT_DECISION_LEDGER),
        witness,
        projection,
    )?;
    serde_json::to_value(value).map_err(serialization_error)
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::*;
    use elements_schema::{
        AUTOMATION_DELEGATION_SCHEMA_VERSION, AutomationActor, AutomationActorKind,
        AutomationEvidenceFreshness, AutomationEvidenceKind, AutomationGovernanceRecord,
        AutomationImpactMetric, AutomationRelationshipVocabularyAuthority,
        AutomationReviewDecision, AutomationReviewMode, AutomationRevision, AutomationRiskSeverity,
        DelegationAuthorityKind, DelegationValidationOutcome, ExternalDelegationAssertion,
        V6ProvenanceKind, compute_automation_content_witness,
    };
    use tempfile::TempDir;

    use crate::{
        delegation_validation::ScopeResolutionStatus,
        policy_catalog::{AutomationPolicyCatalog, AutomationProfile},
        profile_selection::target_for_profile,
        risk_classification::{
            FactStatus, ImpactFacts, PublicSurface, RelationshipVocabularyEffect, ReversalSupport,
            ScopeEffect,
        },
    };

    fn id(value: &str) -> V6Identity {
        V6Identity::new(value).unwrap()
    }

    fn witness(byte: char) -> ContentWitness {
        ContentWitness::new(format!("sha256:{}", byte.to_string().repeat(64))).unwrap()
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
            tool_id: id("tool:automation-machine-test"),
            tool_version: id("version:1"),
            model_id: None,
            session_id: Some(id("session:automation-machine-test")),
        }
    }

    fn reviewed_delegation(
        project_id: &V6Identity,
        subject: &AutomationActor,
        policy: &AutomationPolicyRevision,
    ) -> AutomationDelegationRevision {
        let assertion_witness = witness('a');
        let mut record = AutomationGovernanceRecord::Delegation(AutomationDelegationRevision {
            schema_version: AUTOMATION_DELEGATION_SCHEMA_VERSION.into(),
            record_type: "automation_delegation_revision".into(),
            revision: AutomationRevision {
                stable_id: id("delegation:reviewed-preparation"),
                revision_id: id("delegation-revision:reviewed-preparation:1"),
                revision: 1,
                previous_revision_id: None,
                previous_content_witness: None,
                recorded_at: id("2026-07-28T23:02:00Z"),
                recorded_by: actor("agent:delegation-issuer"),
                producer: producer(),
                content_witness: witness('0'),
            },
            project_id: project_id.clone(),
            subject: subject.clone(),
            authority: ExternalDelegationAssertion {
                authority_kind: DelegationAuthorityKind::ExternallyAsserted,
                issuer: actor("agent:delegation-issuer"),
                issued_at: id("2026-07-28T23:00:00Z"),
                assertion_witness: assertion_witness.clone(),
            },
            permitted_actions: vec![AutomationActionClass::PlannedArchitecture],
            scopes: vec![AutomationScope::Project {
                project_id: project_id.clone(),
            }],
            maximum_risk: AutomationRiskSeverity::Critical,
            maximum_impact: 128,
            self_approval: true,
            review_mode: AutomationReviewMode::SameActor,
            quorum: 0,
            policy_constraints: vec![policy_witness(policy)],
            expires_at: id("2026-07-29T01:00:00Z"),
            revoked_at: None,
            validation: ElementsDelegationValidation {
                validator: producer(),
                validated_at: id("2026-07-28T23:01:00Z"),
                outcome: DelegationValidationOutcome::Valid,
                validation_codes: vec![id("delegation:externally-validated")],
                input_witness: assertion_witness,
            },
        });
        let content_witness = compute_automation_content_witness(&record).unwrap();
        let AutomationGovernanceRecord::Delegation(delegation) = &mut record else {
            unreachable!()
        };
        delegation.revision.content_witness = content_witness;
        let AutomationGovernanceRecord::Delegation(delegation) = record else {
            unreachable!()
        };
        delegation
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

    #[test]
    #[allow(clippy::too_many_lines)]
    fn reviewed_governed_preparation_binds_authority_and_ledger_reviews_separately() {
        let root = TempDir::new().unwrap();
        let architecture_path = root.path().join(DEFAULT_V6_RECORDS);
        fs::create_dir_all(architecture_path.parent().unwrap()).unwrap();
        fs::write(&architecture_path, b"").unwrap();

        let project_id = id("project:reviewed-preparation");
        let evaluated_at = id("2026-07-29T00:00:00Z");
        let catalog = AutomationPolicyCatalog::shipped(&project_id).unwrap();
        let profile_override = target_for_profile(&catalog, AutomationProfile::Solo).unwrap();
        let policy = catalog
            .expand_profile(AutomationProfile::Solo)
            .unwrap()
            .policy;
        let proposer = actor("agent:reviewed-proposer");
        let delegation = reviewed_delegation(&project_id, &proposer, &policy);
        let exact_delegation = delegation_witness(&delegation);
        let planned_scope = AutomationScope::PlannedElement {
            planned_element_id: id("assertion:reviewed-preparation"),
        };
        let evidence = [
            AutomationEvidenceKind::Architecture,
            AutomationEvidenceKind::ChangeContract,
            AutomationEvidenceKind::Delegation,
        ]
        .into_iter()
        .enumerate()
        .map(|(index, kind)| AutomationEvidence {
            evidence_id: id(&format!("evidence:reviewed-preparation:{index}")),
            kind,
            source: id("source:reviewed-preparation"),
            content_witness: witness('e'),
            observed_at: evaluated_at.clone(),
            freshness: AutomationEvidenceFreshness::Current,
        })
        .collect::<Vec<_>>();
        let evidence_ids = evidence
            .iter()
            .map(|item| item.evidence_id.clone())
            .collect::<Vec<_>>();
        let attribution = RecordedAttribution {
            actor: proposer.clone(),
            producer: producer(),
            occurred_at: evaluated_at.clone(),
        };
        let applicability: ApplicabilityContext = serde_json::from_value(json!({
            "project_id": project_id.as_str(),
            "semantic_plane": "semantic"
        }))
        .unwrap();
        let mut request = GovernedRunRequest {
            project_id: project_id.clone(),
            evaluated_at: evaluated_at.clone(),
            run_id: id("run:reviewed-preparation"),
            action_id: id("action:reviewed-preparation"),
            mutation: GovernedMutationRequest::PlannedProposal {
                attribution: PlannedRevisionAttribution {
                    revision_id: id("assertion-revision:reviewed-preparation:1"),
                    recorded_at: evaluated_at.clone(),
                    provenance: V6Provenance {
                        kind: V6ProvenanceKind::Declared,
                        actor: proposer.actor_id.clone(),
                        authority_witness: None,
                    },
                },
                proposal: PlannedAssertionProposal {
                    assertion_id: id("assertion:reviewed-preparation"),
                    project_id: ProjectId::new(project_id.to_string()).unwrap(),
                    applicability: applicability.clone(),
                    rationale: "reviewed governed preparation".into(),
                    target: serde_json::from_value(json!({
                        "kind": "node",
                        "name": "Reviewed preparation",
                        "element_kind": "semantic/package",
                        "direct_realization": "required"
                    }))
                    .unwrap(),
                    realization_work_refs: Vec::new(),
                },
            },
            profile_override: Some(profile_override),
            delegation_lifetime_seconds: 7_200,
            evidence,
            evidence_ids,
            facts: ActionRiskFacts {
                mutation: MutationKind::Create,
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
                    affected_element_ids: vec![id("assertion:reviewed-preparation")],
                    affected_count: 1,
                    status: FactStatus::Current,
                    content_witness: witness('b'),
                },
                reversal: ReversalSupport::Available,
                explicit_exception_codes: Vec::new(),
            },
            delegation: AutomationDelegationInput {
                delegation: delegation.clone(),
                current_delegation_head: exact_delegation.clone(),
                expected_delegation: exact_delegation,
                trusted_validation: delegation.validation.clone(),
                canonical_scope_state: Vec::new(),
                resolved_scope_projects: vec![ResolvedScopeProject {
                    scope: planned_scope,
                    project_id: project_id.clone(),
                    status: ScopeResolutionStatus::Current,
                    resolution_witness: witness('c'),
                }],
                consumed_replay_witnesses: Vec::new(),
                reserved_replay_witness: None,
                delegated_role: DelegatedRole::Proposer,
            },
            apply_delegation: None,
            decision_mutation: DecisionLedgerMutation {
                stable_id: id("decision:reviewed-preparation"),
                revision_id: id("decision-revision:reviewed-preparation:1"),
                expected_current: None,
                recorded_at: id("2026-07-29T00:01:00Z"),
                recorded_by: proposer.clone(),
                producer: producer(),
            },
            receipt: None,
            proposer: attribution.clone(),
            authority_reviews: Vec::new(),
            reviews: Vec::new(),
            applier: Some(attribution),
            queue_group_id: None,
            validation: ExecutorValidationInput {
                validation_id: id("validation:reviewed-preparation"),
                source: id("source:workflow-v6"),
                observed_at: evaluated_at.clone(),
                producer: producer(),
                applicability,
            },
            focus: ExecutorFocus::Audit,
            interaction: ExecutorInteraction::ConfirmBeforeApply,
            interaction_confirmation: None,
            rationale_code: id("rationale:reviewed-preparation"),
            rationale: "prove both reviewed execution witnesses".into(),
            dry_run: true,
            cancellation_requested: false,
            cancellation_witness: None,
            expected_plan_witness: None,
        };

        let unreviewed = execute(
            root.path(),
            &AutomationMachineRequest {
                contract_version: AUTOMATION_MACHINE_CONTRACT_VERSION.into(),
                request_id: id("request:reviewed-preparation-initial"),
                operation: AutomationMachineOperation::Run {
                    request: Box::new(request.clone()),
                },
            },
        )
        .unwrap();
        let risk_preflight_witness = ContentWitness::new(
            unreviewed.data["review_context"]["risk_preflight_witness"]
                .as_str()
                .unwrap()
                .to_owned(),
        )
        .unwrap();
        let proposal_witness = ContentWitness::new(
            unreviewed.data["review_context"]["proposal_witness"]
                .as_str()
                .unwrap()
                .to_owned(),
        )
        .unwrap();
        assert_ne!(risk_preflight_witness, proposal_witness);
        assert!(
            unreviewed.data["review_context"]
                .get("queue_group_id")
                .is_some()
        );

        request.authority_reviews = vec![AutomationReview {
            review_id: id("review:authority-preflight"),
            reviewer: proposer.clone(),
            decision: AutomationReviewDecision::Approved,
            reviewed_at: evaluated_at.clone(),
            rationale: "approved the exact risk preflight".into(),
            decision_witness: risk_preflight_witness.clone(),
        }];
        request.interaction = ExecutorInteraction::PolicyOnly;
        request.receipt = Some(ExecutorReceiptInput {
            mutation: DecisionLedgerMutation {
                stable_id: id("receipt:reviewed-preparation"),
                revision_id: id("receipt-revision:reviewed-preparation:1"),
                expected_current: None,
                recorded_at: id("2026-07-29T00:02:00Z"),
                recorded_by: proposer.clone(),
                producer: producer(),
            },
            relation: ReceiptRelation::Initial,
            idempotency_key: witness('9'),
            rationale_code: id("rationale:reviewed-preparation-receipt"),
            rationale: "record the exact reviewed execution".into(),
        });
        request.reviews = vec![RecordedReview {
            review: AutomationReview {
                review_id: id("review:decision-bundle"),
                reviewer: proposer,
                decision: AutomationReviewDecision::Approved,
                reviewed_at: evaluated_at,
                rationale: "approved the exact decision bundle".into(),
                decision_witness: proposal_witness.clone(),
            },
            producer: producer(),
        }];
        request.interaction_confirmation = Some(witness('d'));

        let dry_run = execute(
            root.path(),
            &AutomationMachineRequest {
                contract_version: AUTOMATION_MACHINE_CONTRACT_VERSION.into(),
                request_id: id("request:reviewed-preparation"),
                operation: AutomationMachineOperation::Run {
                    request: Box::new(request.clone()),
                },
            },
        )
        .unwrap();
        assert!(dry_run.dry_run);
        assert_eq!(dry_run.data["state"], "automatic_action");
        assert_eq!(
            dry_run.data["review_context"]["risk_preflight_witness"],
            risk_preflight_witness.as_str()
        );
        assert_eq!(
            dry_run.data["review_context"]["proposal_witness"],
            proposal_witness.as_str()
        );
        let expected_plan_witness =
            ContentWitness::new(dry_run.data["plan_witness"].as_str().unwrap().to_owned()).unwrap();
        let replay_witness = ContentWitness::new(
            dry_run.data["review_context"]["replay_witness"]
                .as_str()
                .unwrap()
                .to_owned(),
        )
        .unwrap();

        request.expected_plan_witness = Some(expected_plan_witness);
        request.dry_run = false;
        let missing_apply_authority = execute(
            root.path(),
            &AutomationMachineRequest {
                contract_version: AUTOMATION_MACHINE_CONTRACT_VERSION.into(),
                request_id: id("request:reviewed-preparation-missing-authority"),
                operation: AutomationMachineOperation::Run {
                    request: Box::new(request.clone()),
                },
            },
        )
        .unwrap_err();
        assert_eq!(
            missing_apply_authority.details["automation_code"],
            "fresh_apply_delegation_required"
        );
        let mut apply_delegation = request.delegation.clone();
        apply_delegation.reserved_replay_witness = Some(replay_witness);
        request.apply_delegation = Some(apply_delegation);
        let apply_request = AutomationMachineRequest {
            contract_version: AUTOMATION_MACHINE_CONTRACT_VERSION.into(),
            request_id: id("request:reviewed-preparation"),
            operation: AutomationMachineOperation::Run {
                request: Box::new(request.clone()),
            },
        };
        let applied = execute(root.path(), &apply_request).unwrap();
        let intent_after = fs::read(root.path().join(DEFAULT_PLANNED_ASSERTION_STORE)).unwrap();
        let decisions_after = fs::read(
            root.path()
                .join(crate::decision_ledger::DEFAULT_DECISION_LEDGER),
        )
        .unwrap();
        let journal_after = fs::read(root.path().join(DEFAULT_EXECUTOR_JOURNAL)).unwrap();

        let retried = execute(root.path(), &apply_request).unwrap();
        assert_eq!(
            serde_json::to_value(retried).unwrap(),
            serde_json::to_value(applied).unwrap()
        );
        assert_eq!(
            fs::read(root.path().join(DEFAULT_PLANNED_ASSERTION_STORE)).unwrap(),
            intent_after
        );
        assert_eq!(
            fs::read(
                root.path()
                    .join(crate::decision_ledger::DEFAULT_DECISION_LEDGER)
            )
            .unwrap(),
            decisions_after
        );
        assert_eq!(
            fs::read(root.path().join(DEFAULT_EXECUTOR_JOURNAL)).unwrap(),
            journal_after
        );
    }

    #[test]
    fn capability_catalog_is_stable_complete_and_write_explicit() {
        let document = capabilities();
        let ids = document
            .operations
            .iter()
            .map(|item| item.operation_id)
            .collect::<Vec<_>>();
        assert_eq!(
            ids,
            vec![
                "automation.decision.query",
                "automation.exception.review",
                "automation.policy.audit",
                "automation.policy.import",
                "automation.policy.list",
                "automation.policy.show",
                "automation.policy.supersede",
                "automation.profile.set",
                "automation.profile.show",
                "automation.receipt.query",
                "automation.reversal.apply",
                "automation.reversal.preview",
                "automation.run",
                "automation.run.resume",
            ]
        );
        assert!(
            document
                .operations
                .iter()
                .filter(|item| item.mutates && item.operation_id != "automation.run.resume")
                .all(|item| {
                    item.required_authority
                        .contains(&"external_delegation_assertion")
                        && item.dry_run
                })
        );
        let resume = document
            .operations
            .iter()
            .find(|item| item.operation_id == "automation.run.resume")
            .unwrap();
        assert!(!resume.dry_run);
        assert!(
            resume
                .required_witnesses
                .contains(&"expected_plan_witness_for_non_dry")
        );
        let reversal_apply = document
            .operations
            .iter()
            .find(|item| item.operation_id == "automation.reversal.apply")
            .unwrap();
        assert!(
            reversal_apply
                .required_witnesses
                .contains(&"expected_preview_witness")
        );
        assert!(
            document
                .operations
                .iter()
                .filter(|item| {
                    !item.mutates && item.operation_id != "automation.reversal.preview"
                })
                .all(|item| !item
                    .required_authority
                    .contains(&"external_delegation_assertion"))
        );
    }

    #[test]
    fn mutation_facts_and_planned_projects_fail_closed() {
        let valid: ActionRiskFacts = serde_json::from_value(json!({
            "mutation": "create",
            "record_status": "current",
            "relationship_vocabulary": "none",
            "relationship_vocabulary_authority": "not_applicable",
            "architecture": "required_constraint_affected",
            "architecture_status": "current",
            "scope_effect": "same_scope",
            "public_surface": "internal",
            "sensitive_boundaries": [],
            "ambiguity_status": "current",
            "impact": {
                "metric": "affected_elements",
                "affected_element_ids": ["plan:target"],
                "affected_count": 1,
                "status": "current",
                "content_witness":
                    "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
            },
            "reversal": "available",
            "explicit_exception_codes": []
        }))
        .unwrap();
        validate_mutation_facts(
            &valid,
            MutationKind::Create,
            ArchitectureEffect::RequiredConstraintAffected,
            "plan:target",
        )
        .unwrap();

        let mut wrong_mutation = valid.clone();
        wrong_mutation.mutation = MutationKind::Modify;
        let error = validate_mutation_facts(
            &wrong_mutation,
            MutationKind::Create,
            ArchitectureEffect::None,
            "plan:target",
        )
        .unwrap_err();
        assert_eq!(
            error.details["automation_code"],
            "mutation_risk_facts_mismatch"
        );

        let mut understated = valid;
        understated.architecture = ArchitectureEffect::None;
        let error = validate_mutation_facts(
            &understated,
            MutationKind::Create,
            ArchitectureEffect::ProhibitedRelationship,
            "plan:target",
        )
        .unwrap_err();
        assert_eq!(error.details["field"], "architecture");

        validate_planned_project(
            &id("project:expected"),
            &ProjectId::new("project:expected").unwrap(),
        )
        .unwrap();
        let error = validate_planned_project(
            &id("project:expected"),
            &ProjectId::new("project:foreign").unwrap(),
        )
        .unwrap_err();
        assert_eq!(
            error.details["automation_code"],
            "mutation_project_mismatch"
        );
    }

    #[test]
    fn malformed_contract_and_operation_payload_fail_stably() {
        let request: AutomationMachineRequest = serde_json::from_value(json!({
            "contract_version": "future",
            "request_id": "request:test",
            "operation_id": "automation.policy.list",
            "project_id": "project:test"
        }))
        .unwrap();
        let error = execute(Path::new("."), &request).unwrap_err();
        assert_eq!(error.kind, ErrorKind::Unsupported);
        assert_eq!(
            error.details["automation_code"],
            "unsupported_contract_version"
        );

        let malformed = serde_json::from_value::<AutomationMachineRequest>(json!({
            "contract_version": AUTOMATION_MACHINE_CONTRACT_VERSION,
            "request_id": "request:test",
            "operation_id": "automation.policy.list",
            "project_id": "project:test",
            "unexpected": true
        }));
        assert!(malformed.is_err());
        assert_eq!(id("request:test").as_str(), "request:test");
    }

    #[test]
    fn policy_and_ledger_reads_are_bounded_versioned_and_mutation_free() {
        let repository = TempDir::new().unwrap();
        let policy_request: AutomationMachineRequest = serde_json::from_value(json!({
            "contract_version": AUTOMATION_MACHINE_CONTRACT_VERSION,
            "request_id": "request:policy-list",
            "operation_id": "automation.policy.list",
            "project_id": "project:test",
            "page": {"offset": 0, "limit": 2}
        }))
        .unwrap();
        let policy = execute(repository.path(), &policy_request).unwrap();
        assert_eq!(policy.response_version, AUTOMATION_MACHINE_RESPONSE_VERSION);
        assert_eq!(policy.operation_id, "automation.policy.list");
        assert!(!policy.mutates);
        assert_eq!(policy.data["page"]["items"].as_array().unwrap().len(), 2);
        assert!(policy.data["page"]["has_more"].as_bool().unwrap());
        assert!(
            policy.data["continuation"]
                .as_str()
                .unwrap()
                .starts_with("automation-policy-page-v1:")
        );
        let second_request: AutomationMachineRequest = serde_json::from_value(json!({
            "contract_version": AUTOMATION_MACHINE_CONTRACT_VERSION,
            "request_id": "request:policy-list-2",
            "operation_id": "automation.policy.list",
            "project_id": "project:test",
            "page": {"offset": 0, "limit": 2},
            "continuation": policy.data["continuation"]
        }))
        .unwrap();
        let second = execute(repository.path(), &second_request).unwrap();
        assert_eq!(second.data["page"]["items"].as_array().unwrap().len(), 2);
        assert_eq!(second.data["continuation"], Value::Null);
        assert!(!repository.path().join(".elements").exists());

        let oversized_page: AutomationMachineRequest = serde_json::from_value(json!({
            "contract_version": AUTOMATION_MACHINE_CONTRACT_VERSION,
            "request_id": "request:policy-list-oversized",
            "operation_id": "automation.policy.list",
            "project_id": "project:test",
            "page": {"offset": 0, "limit": 17}
        }))
        .unwrap();
        let error = execute(repository.path(), &oversized_page).unwrap_err();
        assert_eq!(error.kind, ErrorKind::InvalidInput);
        assert_eq!(
            error.details["automation_code"],
            "policy_page_limit_out_of_bounds"
        );

        let receipt_request: AutomationMachineRequest = serde_json::from_value(json!({
            "contract_version": AUTOMATION_MACHINE_CONTRACT_VERSION,
            "request_id": "request:receipt-list",
            "operation_id": "automation.receipt.query",
            "query": {
                "projection": "redacted",
                "limit": 2,
                "max_bytes": 4096
            }
        }))
        .unwrap();
        let receipts = execute(repository.path(), &receipt_request).unwrap();
        assert_eq!(receipts.data["total"], 0);
        assert_eq!(receipts.data["returned"], 0);
        assert!(!repository.path().join(".elements").exists());
    }
}
