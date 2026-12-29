//! Typed metadata for the retained Elements structural operation surface.
//!
//! This registry is transport-independent. It describes canonical application
//! operations and their transport bindings, but does not parse transport
//! arguments, frame requests, render responses, or dispatch handlers.

use std::fmt;

use serde::Serialize;

/// Version of the registry discovery projection.
pub const REGISTRY_SCHEMA_VERSION: &str = "elements.operation-registry/1.0";
/// Default and hard collection bounds for retained structural reads.
pub const DEFAULT_PAGE_ITEMS: usize = 32;
pub const MAX_PAGE_ITEMS: usize = 128;
/// Transport-neutral request and response ceilings.
pub const MAX_OPERATION_INPUT_BYTES: usize = 4 * 1024 * 1024;
/// The larger input ceiling reserved for intent-set transaction plans.
pub const MAX_INTENT_SET_PLAN_INPUT_BYTES: usize = 8 * 1024 * 1024;
pub const MAX_OPERATION_OUTPUT_BYTES: usize = 8 * 1024 * 1024;
/// The outer Content-Length ceiling for one viewer-session frame.
pub const MAX_SESSION_FRAME_BYTES: usize = elements_schema::MAX_SESSION_FRAME_BYTES;
/// Version of the primary CLI capability-discovery projection.
pub const CAPABILITY_DISCOVERY_SCHEMA_VERSION: &str = "elements.capabilities/4.0";
/// Hard encoded response ceiling for registry discovery.
pub const MAX_CAPABILITY_DISCOVERY_BYTES: usize = 256 * 1024;

/// Version of the operation-aware request-limit contract.
pub const REQUEST_LIMIT_CONTRACT_SCHEMA_VERSION: &str = "elements.request-limits/1.0";

/// The input ceiling selected by an operation's request contract.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum InputLimitProfile {
    /// The normal bound for one decoded operation request.
    DefaultOperation,
    /// The exception for intent-set transaction plan and decision requests.
    IntentSetPlan,
}

impl InputLimitProfile {
    #[must_use]
    pub const fn maximum_bytes(self) -> usize {
        match self {
            Self::DefaultOperation => MAX_OPERATION_INPUT_BYTES,
            Self::IntentSetPlan => MAX_INTENT_SET_PLAN_INPUT_BYTES,
        }
    }

    #[must_use]
    pub const fn exception(self) -> Option<&'static str> {
        match self {
            Self::DefaultOperation => None,
            Self::IntentSetPlan => Some("intent_set_plan"),
        }
    }
}

/// Shared request-limit policy exposed by capability discovery.
///
/// The operation limit applies to the decoded request payload supplied by a
/// direct CLI file/stdin path or by a session request. The session frame is an
/// independent outer transport limit and therefore includes JSON-RPC envelope
/// bytes in addition to the operation payload.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub struct RequestLimitContract {
    pub schema_version: &'static str,
    pub default_operation_maximum_bytes: usize,
    pub intent_set_plan_maximum_bytes: usize,
    pub session_frame_maximum_bytes: usize,
    pub oversize_error_kind: &'static str,
    pub oversize_error_code: &'static str,
}

/// The single request-limit policy used by registry-derived consumers.
pub const REQUEST_LIMIT_CONTRACT: RequestLimitContract = RequestLimitContract {
    schema_version: REQUEST_LIMIT_CONTRACT_SCHEMA_VERSION,
    default_operation_maximum_bytes: MAX_OPERATION_INPUT_BYTES,
    intent_set_plan_maximum_bytes: MAX_INTENT_SET_PLAN_INPUT_BYTES,
    session_frame_maximum_bytes: MAX_SESSION_FRAME_BYTES,
    oversize_error_kind: "invalid_input",
    oversize_error_code: "input_too_large",
};

/// A stable application-operation identity.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum OperationId {
    ArchitectureAssertionList,
    ArchitectureAssertionShow,
    ArchitectureIntentView,
    ArchitectureIntentDerive,
    ArchitectureIntentExport,
    ArchitectureIntentImport,
    ArchitectureIntentUpsert,
    ArchitectureIntentPin,
    ArchitectureIntentAccept,
    ArchitectureCorrespondenceApply,
    ArchitectureCorrespondenceApprove,
    ArchitectureCorrespondenceCandidates,
    ArchitectureCorrespondenceList,
    ArchitectureCorrespondencePlan,
    ArchitectureCorrespondenceResolve,
    ArchitectureCorrespondenceResolveBatch,
    ArchitecturePlannedCorrespondenceTemplate,
    ArchitectureCorrespondenceResolvePlanned,
    ArchitectureCorrespondenceResolvePlannedBatch,
    ArchitectureCorrespondenceSupersede,
    ArchitectureDoctor,
    ArchitecturePlannedCorrespondenceApply,
    ArchitecturePlannedCorrespondenceApprove,
    ArchitecturePlannedCorrespondencePlan,
    ArchitectureExplain,
    ArchitectureIntentAdditionApply,
    ArchitectureIntentAdditionPlan,
    ArchitectureAsBuiltBootstrapPlan,
    ArchitectureAsBuiltProjection,
    ArchitectureIntentSetAddRootPlan,
    ArchitectureIntentSetReplacePlan,
    ArchitectureIntentSetTransactionApply,
    ArchitectureIntentSetTransactionApprove,
    ArchitectureIntentSetTransactionPlan,
    ArchitectureIntentWithdrawalApply,
    ArchitectureIntentWithdrawalCandidates,
    ArchitectureIntentWithdrawalPlan,
    ArchitectureLensList,
    ArchitectureMutationApply,
    ArchitectureMutationApprove,
    ArchitectureMutationPlan,
    ArchitectureMutationBatchApply,
    ArchitectureMutationBatchApprove,
    ArchitectureMutationBatchPlan,
    ArchitectureObservationCoverageList,
    ArchitectureReconcile,
    ArchitectureReconciliationCheckpointList,
    ArchitectureReconciliationList,
    ArchitectureRelationshipList,
    ChangeAnchorList,
    ChangeAppend,
    ChangeCorrect,
    ChangeInspect,
    ChangeInvalidate,
    ChangeResolve,
    ChangeSupersede,
    SnapshotMigrateBulk,
    StructuralCycles,
    StructuralCurrent,
    StructuralFreshness,
    StructuralGraph,
    StructuralImpact,
    StructuralLayers,
    StructuralNode,
    StructuralScaffoldCheck,
    StructuralScaffoldRefresh,
    StructuralSearch,
    StructuralSnapshotList,
    StructuralSummary,
    StructuralTypeUses,
}

impl OperationId {
    /// Return the stable dotted identity used in capability negotiation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ArchitectureAssertionList => "architecture.assertion.list",
            Self::ArchitectureAssertionShow => "architecture.assertion.show",
            Self::ArchitectureIntentView => "architecture.intent.view",
            Self::ArchitectureIntentDerive => "architecture.intent.derive",
            Self::ArchitectureIntentExport => "architecture.intent.export",
            Self::ArchitectureIntentImport => "architecture.intent.import",
            Self::ArchitectureIntentUpsert => "architecture.intent.upsert",
            Self::ArchitectureIntentPin => "architecture.intent.pin",
            Self::ArchitectureIntentAccept => "architecture.intent.accept",
            Self::ArchitectureCorrespondenceApply => "architecture.correspondence.apply",
            Self::ArchitectureCorrespondenceApprove => "architecture.correspondence.approve",
            Self::ArchitectureCorrespondenceCandidates => "architecture.correspondence.candidates",
            Self::ArchitectureCorrespondenceList => "architecture.correspondence.list",
            Self::ArchitectureCorrespondencePlan => "architecture.correspondence.plan",
            Self::ArchitectureCorrespondenceResolve => "architecture.correspondence.resolve",
            Self::ArchitectureCorrespondenceResolveBatch => {
                "architecture.correspondence.resolve_batch"
            }
            Self::ArchitecturePlannedCorrespondenceTemplate => {
                "architecture.planned_correspondence.template"
            }
            Self::ArchitectureCorrespondenceResolvePlanned => {
                "architecture.correspondence.resolve_planned"
            }
            Self::ArchitectureCorrespondenceResolvePlannedBatch => {
                "architecture.correspondence.resolve_planned_batch"
            }
            Self::ArchitectureCorrespondenceSupersede => "architecture.correspondence.supersede",
            Self::ArchitectureDoctor => "architecture.doctor",
            Self::ArchitecturePlannedCorrespondenceApply => {
                "architecture.planned_correspondence.apply"
            }
            Self::ArchitecturePlannedCorrespondenceApprove => {
                "architecture.planned_correspondence.approve"
            }
            Self::ArchitecturePlannedCorrespondencePlan => {
                "architecture.planned_correspondence.plan"
            }
            Self::ArchitectureExplain => "architecture.explain",
            Self::ArchitectureIntentAdditionApply => "architecture.intent.addition.apply",
            Self::ArchitectureIntentAdditionPlan => "architecture.intent.addition.plan",
            Self::ArchitectureAsBuiltBootstrapPlan => "architecture.as_built.bootstrap.plan",
            Self::ArchitectureAsBuiltProjection => "architecture.as_built.projection",
            Self::ArchitectureIntentSetAddRootPlan => "architecture.intent_set.add_root.plan",
            Self::ArchitectureIntentSetReplacePlan => "architecture.intent_set.replace.plan",
            Self::ArchitectureIntentSetTransactionApply => {
                "architecture.intent_set.transaction.apply"
            }
            Self::ArchitectureIntentSetTransactionApprove => {
                "architecture.intent_set.transaction.approve"
            }
            Self::ArchitectureIntentSetTransactionPlan => {
                "architecture.intent_set.transaction.plan"
            }
            Self::ArchitectureIntentWithdrawalApply => "architecture.intent.withdrawal.apply",
            Self::ArchitectureIntentWithdrawalCandidates => {
                "architecture.intent.withdrawal.candidates"
            }
            Self::ArchitectureIntentWithdrawalPlan => "architecture.intent.withdrawal.plan",
            Self::ArchitectureLensList => "architecture.lens.list",
            Self::ArchitectureMutationApply => "architecture.mutation.apply",
            Self::ArchitectureMutationApprove => "architecture.mutation.approve",
            Self::ArchitectureMutationPlan => "architecture.mutation.plan",
            Self::ArchitectureMutationBatchApply => "architecture.mutation.batch.apply",
            Self::ArchitectureMutationBatchApprove => "architecture.mutation.batch.approve",
            Self::ArchitectureMutationBatchPlan => "architecture.mutation.batch.plan",
            Self::ArchitectureObservationCoverageList => "architecture.observation_coverage.list",
            Self::ArchitectureReconcile => "architecture.reconcile",
            Self::ArchitectureReconciliationCheckpointList => {
                "architecture.reconciliation.checkpoint.list"
            }
            Self::ArchitectureReconciliationList => "architecture.reconciliation.list",
            Self::ArchitectureRelationshipList => "architecture.relationship.list",
            Self::ChangeAnchorList => "change.anchor.list",
            Self::ChangeAppend => "change.append",
            Self::ChangeCorrect => "change.correct",
            Self::ChangeInspect => "change.inspect",
            Self::ChangeInvalidate => "change.invalidate",
            Self::ChangeResolve => "change.resolve",
            Self::ChangeSupersede => "change.supersede",
            Self::SnapshotMigrateBulk => "snapshot.migrate.bulk",
            Self::StructuralCycles => "structural.cycles",
            Self::StructuralCurrent => "structural.current",
            Self::StructuralFreshness => "structural.freshness",
            Self::StructuralGraph => "structural.graph",
            Self::StructuralImpact => "structural.impact",
            Self::StructuralLayers => "structural.layers",
            Self::StructuralNode => "structural.node",
            Self::StructuralScaffoldCheck => "structural.scaffold.check",
            Self::StructuralScaffoldRefresh => "structural.scaffold.refresh",
            Self::StructuralSearch => "structural.search",
            Self::StructuralSnapshotList => "structural.snapshot.list",
            Self::StructuralSummary => "structural.summary",
            Self::StructuralTypeUses => "structural.type_uses",
        }
    }

    const fn application_service(self) -> ApplicationService {
        match self {
            Self::ArchitectureIntentView
            | Self::ArchitectureIntentDerive
            | Self::ArchitectureIntentExport
            | Self::ArchitectureIntentImport
            | Self::ArchitectureIntentUpsert
            | Self::ArchitectureIntentPin
            | Self::ArchitectureIntentAccept
            | Self::ArchitectureCorrespondenceResolve
            | Self::ArchitectureCorrespondenceResolveBatch
            | Self::ArchitectureReconcile => ApplicationService::WorkingIntentWorkflow,
            Self::ArchitectureAssertionList
            | Self::ArchitectureAssertionShow
            | Self::ArchitectureCorrespondenceApply
            | Self::ArchitectureCorrespondenceApprove
            | Self::ArchitectureCorrespondenceCandidates
            | Self::ArchitectureCorrespondenceList
            | Self::ArchitectureCorrespondencePlan
            | Self::ArchitecturePlannedCorrespondenceTemplate
            | Self::ArchitectureCorrespondenceResolvePlanned
            | Self::ArchitectureCorrespondenceResolvePlannedBatch
            | Self::ArchitectureCorrespondenceSupersede
            | Self::ArchitectureLensList
            | Self::ArchitectureObservationCoverageList
            | Self::ArchitectureReconciliationList
            | Self::ArchitectureRelationshipList
            | Self::ArchitectureDoctor
            | Self::StructuralSnapshotList
            | Self::SnapshotMigrateBulk => ApplicationService::WorkflowV6,
            Self::ArchitecturePlannedCorrespondenceApply
            | Self::ArchitecturePlannedCorrespondenceApprove
            | Self::ArchitecturePlannedCorrespondencePlan => {
                ApplicationService::PlannedCorrespondenceGate
            }
            Self::ArchitectureExplain | Self::ArchitectureReconciliationCheckpointList => {
                ApplicationService::RetainedReconciliationCheckpointQuery
            }
            Self::ArchitectureMutationApply
            | Self::ArchitectureMutationApprove
            | Self::ArchitectureMutationPlan
            | Self::ArchitectureMutationBatchApply
            | Self::ArchitectureMutationBatchApprove
            | Self::ArchitectureMutationBatchPlan => ApplicationService::ArchitectureDecisionGate,
            Self::ArchitectureIntentAdditionApply
            | Self::ArchitectureIntentAdditionPlan
            | Self::ArchitectureIntentWithdrawalApply
            | Self::ArchitectureIntentWithdrawalCandidates
            | Self::ArchitectureIntentWithdrawalPlan => {
                ApplicationService::ArchitectureDecisionGate
            }
            Self::ArchitectureAsBuiltBootstrapPlan
            | Self::ArchitectureAsBuiltProjection
            | Self::ArchitectureIntentSetAddRootPlan
            | Self::ArchitectureIntentSetReplacePlan
            | Self::ArchitectureIntentSetTransactionApply
            | Self::ArchitectureIntentSetTransactionApprove
            | Self::ArchitectureIntentSetTransactionPlan => {
                ApplicationService::IntentSetTransactionGate
            }
            Self::ChangeAnchorList | Self::ChangeResolve => ApplicationService::ChangeProvider,
            Self::ChangeAppend
            | Self::ChangeCorrect
            | Self::ChangeInspect
            | Self::ChangeInvalidate
            | Self::ChangeSupersede => ApplicationService::ChangeLedger,
            Self::StructuralCycles | Self::StructuralGraph => ApplicationService::RobotGraph,
            Self::StructuralFreshness => ApplicationService::Freshness,
            Self::StructuralCurrent | Self::StructuralImpact => ApplicationService::RobotImpact,
            Self::StructuralLayers => ApplicationService::RobotLayers,
            Self::StructuralNode
            | Self::StructuralSearch
            | Self::StructuralSummary
            | Self::StructuralTypeUses => ApplicationService::RobotRead,
            Self::StructuralScaffoldCheck | Self::StructuralScaffoldRefresh => {
                ApplicationService::Scaffold
            }
        }
    }

    /// Return the operation-aware input-limit profile for this operation.
    #[must_use]
    pub const fn input_limit_profile(self) -> InputLimitProfile {
        match self {
            Self::ArchitectureAsBuiltBootstrapPlan
            | Self::ArchitectureIntentSetAddRootPlan
            | Self::ArchitectureIntentSetReplacePlan
            | Self::ArchitectureIntentSetTransactionApply
            | Self::ArchitectureIntentSetTransactionApprove
            | Self::ArchitectureIntentSetTransactionPlan => InputLimitProfile::IntentSetPlan,
            _ => InputLimitProfile::DefaultOperation,
        }
    }
}

impl fmt::Display for OperationId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

impl Serialize for OperationId {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.serialize_str(self.as_str())
    }
}

/// A versioned request or response contract identity.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(transparent)]
pub struct ContractId(&'static str);

impl ContractId {
    #[must_use]
    pub const fn new(value: &'static str) -> Self {
        Self(value)
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        self.0
    }
}

/// How an operation may change Elements-owned state.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum MutabilityClass {
    ReadOnly,
    Preview,
    AppendOnly,
    PersistentRefresh,
    GuardedMutation,
}

/// Shared application service that owns canonical operation behavior.
///
/// Transports use this as dispatch metadata; they do not own a second
/// implementation of the operation.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ApplicationService {
    ArchitectureDecisionGate,
    IntentSetTransactionGate,
    ChangeLedger,
    ChangeProvider,
    Freshness,
    PlannedAssertionWorkflow,
    PlannedCorrespondenceGate,
    RetainedReconciliationCheckpointQuery,
    RobotGraph,
    RobotImpact,
    RobotLayers,
    RobotRead,
    Scaffold,
    WorkflowV6,
    WorkingIntentWorkflow,
}

/// Whether an operation belongs to the native v8 surface or an explicit
/// retained-authority compatibility surface.
#[must_use]
pub const fn legacy_only_operation(id: OperationId) -> bool {
    matches!(
        id,
        OperationId::ArchitectureAssertionList
            | OperationId::ArchitectureAssertionShow
            | OperationId::ArchitectureCorrespondenceApply
            | OperationId::ArchitectureCorrespondenceApprove
            | OperationId::ArchitectureCorrespondenceCandidates
            | OperationId::ArchitectureCorrespondenceList
            | OperationId::ArchitectureCorrespondencePlan
            | OperationId::ArchitectureCorrespondenceResolvePlanned
            | OperationId::ArchitectureCorrespondenceResolvePlannedBatch
            | OperationId::ArchitectureCorrespondenceSupersede
            | OperationId::ArchitectureExplain
            | OperationId::ArchitectureIntentAdditionApply
            | OperationId::ArchitectureIntentAdditionPlan
            | OperationId::ArchitectureAsBuiltBootstrapPlan
            | OperationId::ArchitectureAsBuiltProjection
            | OperationId::ArchitectureIntentSetAddRootPlan
            | OperationId::ArchitectureIntentSetReplacePlan
            | OperationId::ArchitectureIntentSetTransactionApply
            | OperationId::ArchitectureIntentSetTransactionApprove
            | OperationId::ArchitectureIntentSetTransactionPlan
            | OperationId::ArchitectureIntentWithdrawalApply
            | OperationId::ArchitectureIntentWithdrawalCandidates
            | OperationId::ArchitectureIntentWithdrawalPlan
            | OperationId::ArchitectureLensList
            | OperationId::ArchitectureMutationApply
            | OperationId::ArchitectureMutationApprove
            | OperationId::ArchitectureMutationPlan
            | OperationId::ArchitectureMutationBatchApply
            | OperationId::ArchitectureMutationBatchApprove
            | OperationId::ArchitectureMutationBatchPlan
            | OperationId::ArchitectureObservationCoverageList
            | OperationId::ArchitecturePlannedCorrespondenceApply
            | OperationId::ArchitecturePlannedCorrespondenceApprove
            | OperationId::ArchitecturePlannedCorrespondencePlan
            | OperationId::ArchitecturePlannedCorrespondenceTemplate
            | OperationId::ArchitectureReconciliationCheckpointList
            | OperationId::ArchitectureReconciliationList
            | OperationId::ArchitectureRelationshipList
    )
}

impl ApplicationService {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ArchitectureDecisionGate => "architecture_decision_gate",
            Self::IntentSetTransactionGate => "intent_set_transaction_gate",
            Self::ChangeLedger => "change_ledger",
            Self::ChangeProvider => "change_provider",
            Self::Freshness => "freshness",
            Self::PlannedAssertionWorkflow => "planned_assertion_workflow",
            Self::PlannedCorrespondenceGate => "planned_correspondence_gate",
            Self::RetainedReconciliationCheckpointQuery => {
                "retained_reconciliation_checkpoint_query"
            }
            Self::RobotGraph => "robot_graph",
            Self::RobotImpact => "robot_impact",
            Self::RobotLayers => "robot_layers",
            Self::RobotRead => "robot_read",
            Self::Scaffold => "scaffold",
            Self::WorkflowV6 => "workflow_v6",
            Self::WorkingIntentWorkflow => "working_intent_workflow",
        }
    }
}

impl MutabilityClass {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ReadOnly => "read_only",
            Self::Preview => "preview",
            Self::AppendOnly => "append_only",
            Self::PersistentRefresh => "persistent_refresh",
            Self::GuardedMutation => "guarded_mutation",
        }
    }
}

/// Deterministic bounds advertised for one operation.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub struct OperationBounds {
    pub default_items: usize,
    pub maximum_items: usize,
    pub maximum_input_bytes: usize,
    pub maximum_output_bytes: usize,
    pub supports_continuation: bool,
}

impl OperationBounds {
    const fn single() -> Self {
        Self {
            default_items: 1,
            maximum_items: 1,
            maximum_input_bytes: MAX_OPERATION_INPUT_BYTES,
            maximum_output_bytes: MAX_OPERATION_OUTPUT_BYTES,
            supports_continuation: false,
        }
    }

    const fn collection() -> Self {
        Self {
            default_items: DEFAULT_PAGE_ITEMS,
            maximum_items: MAX_PAGE_ITEMS,
            maximum_input_bytes: MAX_OPERATION_INPUT_BYTES,
            maximum_output_bytes: MAX_OPERATION_OUTPUT_BYTES,
            supports_continuation: true,
        }
    }

    const fn bounded_collection(maximum_items: usize) -> Self {
        Self {
            default_items: if DEFAULT_PAGE_ITEMS < maximum_items {
                DEFAULT_PAGE_ITEMS
            } else {
                maximum_items
            },
            maximum_items,
            maximum_input_bytes: MAX_OPERATION_INPUT_BYTES,
            maximum_output_bytes: MAX_OPERATION_OUTPUT_BYTES,
            supports_continuation: false,
        }
    }

    const fn bounded_collection_with_default(default_items: usize, maximum_items: usize) -> Self {
        Self {
            default_items,
            maximum_items,
            maximum_input_bytes: MAX_OPERATION_INPUT_BYTES,
            maximum_output_bytes: MAX_OPERATION_OUTPUT_BYTES,
            supports_continuation: false,
        }
    }

    const fn as_built_working_derivation() -> Self {
        Self {
            default_items: crate::as_built_baseline::MAX_AS_BUILT_BASELINE_ASSERTIONS,
            maximum_items: elements_schema::MAX_V8_ELEMENTS,
            maximum_input_bytes: MAX_OPERATION_INPUT_BYTES,
            maximum_output_bytes: MAX_OPERATION_OUTPUT_BYTES,
            supports_continuation: false,
        }
    }

    const fn intent_view() -> Self {
        Self {
            default_items: MAX_PAGE_ITEMS,
            maximum_items: MAX_PAGE_ITEMS,
            maximum_input_bytes: MAX_OPERATION_INPUT_BYTES,
            maximum_output_bytes: MAX_OPERATION_OUTPUT_BYTES,
            supports_continuation: true,
        }
    }

    const fn doctor() -> Self {
        Self {
            default_items: crate::doctor::DEFAULT_MAX_FINDINGS,
            maximum_items: crate::doctor::MAX_FINDINGS,
            maximum_input_bytes: MAX_OPERATION_INPUT_BYTES,
            maximum_output_bytes: MAX_OPERATION_OUTPUT_BYTES,
            supports_continuation: true,
        }
    }

    const fn atomic_intent_addition() -> Self {
        Self {
            default_items: 1,
            maximum_items: crate::atomic_intent_addition::ATOMIC_INTENT_ADDITION_MAX_ITEMS,
            maximum_input_bytes: MAX_OPERATION_INPUT_BYTES,
            maximum_output_bytes: MAX_OPERATION_OUTPUT_BYTES,
            supports_continuation: false,
        }
    }

    const fn atomic_intent_withdrawal() -> Self {
        Self {
            default_items: 1,
            maximum_items: 256,
            maximum_input_bytes: MAX_OPERATION_INPUT_BYTES,
            maximum_output_bytes: MAX_OPERATION_OUTPUT_BYTES,
            supports_continuation: false,
        }
    }

    const fn intent_set_transaction() -> Self {
        Self {
            default_items: 1,
            maximum_items: elements_schema::INTENT_SET_TRANSACTION_MAX_AFFECTED_REVISIONS,
            maximum_input_bytes: MAX_INTENT_SET_PLAN_INPUT_BYTES,
            maximum_output_bytes: MAX_OPERATION_OUTPUT_BYTES,
            supports_continuation: false,
        }
    }
}

/// How current repository state affects the operation.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FreshnessPolicy {
    /// Detect current, stale, or unknown inputs and report the result.
    DetectAndReport,
    /// Interpret immutable history using the exact witnesses it retained.
    RecordedWitness,
    /// Reject a write unless its plan and source witnesses are current.
    RequireCurrent,
    /// Rebuild and persist observed facts only when separately invoked.
    ExplicitRefresh,
}

impl FreshnessPolicy {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DetectAndReport => "detect_and_report",
            Self::RecordedWitness => "recorded_witness",
            Self::RequireCurrent => "require_current",
            Self::ExplicitRefresh => "explicit_refresh",
        }
    }
}

/// Evidence projection supported by an operation.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceCapability {
    /// The same result identities support an optional expert projection.
    Optional,
    /// Evidence is an inseparable part of the operation's answer or decision.
    Intrinsic,
}

impl EvidenceCapability {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Optional => "optional",
            Self::Intrinsic => "intrinsic",
        }
    }
}

/// A consumer surface that can bind a canonical operation.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Transport {
    DirectCli,
    Session,
    Provider,
}

impl Transport {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DirectCli => "direct_cli",
            Self::Session => "session",
            Self::Provider => "provider",
        }
    }
}

/// A canonical transport route and optional typed selector.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub struct TransportBinding {
    pub transport: Transport,
    pub route: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub selector: Option<&'static str>,
}

/// A temporary compatibility spelling for a canonical operation.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub struct CompatibilityAlias {
    pub transport: Transport,
    pub spelling: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub argument_profile: Option<&'static str>,
    pub hidden: bool,
    pub deprecated: bool,
    pub retirement: &'static str,
}

/// Complete transport-independent metadata for one retained operation.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub struct OperationDescriptor {
    pub id: OperationId,
    pub application_service: ApplicationService,
    pub input_contract: ContractId,
    pub output_contract: ContractId,
    pub mutability: MutabilityClass,
    pub bounds: OperationBounds,
    pub freshness: FreshnessPolicy,
    pub evidence: EvidenceCapability,
    pub transports: &'static [TransportBinding],
    pub compatibility_aliases: &'static [CompatibilityAlias],
}

/// Progressive detail level requested from capability discovery.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CapabilityDetailMode {
    Concise,
    Targeted,
    Expert,
}

/// Bounded collection limits for the complete capability document.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub struct CapabilityDiscoveryBounds {
    pub maximum_operations: usize,
    pub maximum_output_bytes: usize,
}

/// One registry-derived operation entry in primary capability discovery.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct CapabilityDiscoveryOperation {
    pub operation_id: &'static str,
    pub application_service: &'static str,
    pub legacy_only: bool,
    pub input_limit_profile: InputLimitProfile,
    pub input_schema: &'static str,
    pub output_schema: &'static str,
    pub mutability: MutabilityClass,
    pub bounds: OperationBounds,
    pub freshness: FreshnessPolicy,
    pub evidence: EvidenceCapability,
    pub detail_modes: Vec<CapabilityDetailMode>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub projection_modes: Vec<&'static str>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub detectors: Vec<&'static str>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub fixers: Vec<crate::doctor_repair::DoctorFixerCapability>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_query: Option<SourceQueryCapability>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub routes: Vec<TransportBinding>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub compatibility_aliases: Vec<CompatibilityAlias>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub contract: Option<CapabilityContract>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct SourceQueryCapability {
    pub default_limit: usize,
    pub maximum_limit: usize,
    pub requires_current: bool,
    pub returns_source_evidence: bool,
    pub supported_languages: Vec<&'static str>,
    pub supported_anchors: Vec<SourceQueryAnchorCapability>,
    pub supported_roles: Vec<elements_core::type_uses::Role>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct SourceQueryAnchorCapability {
    pub language: &'static str,
    pub element_kinds: Vec<elements_schema::ElementKind>,
    pub coverage: &'static str,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(untagged)]
pub enum CapabilityContract {
    Architecture(crate::architecture_request::MutationPlanContract),
    AtomicIntentAddition(crate::atomic_intent_addition::AtomicIntentAdditionContract),
    AtomicIntentWithdrawal(crate::atomic_intent_withdrawal::AtomicIntentWithdrawalContract),
    IntentSetTransaction(crate::intent_set_transaction_gate::IntentSetTransactionContract),
    Correspondence(crate::correspondence_request::CorrespondenceContract),
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct CapabilityRecipe {
    pub recipe_id: &'static str,
    pub description: &'static str,
    pub steps: Vec<CapabilityRecipeStep>,
    pub decision_boundaries: Vec<&'static str>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct CapabilityRecipeStep {
    pub sequence: usize,
    pub operation_id: &'static str,
    pub purpose: &'static str,
    pub required_before: Vec<&'static str>,
}

/// Versioned, bounded registry discovery returned by the primary CLI.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct CapabilityDiscoveryDocument {
    pub schema_version: &'static str,
    pub registry_schema_version: &'static str,
    pub provider: &'static str,
    pub requested_detail: CapabilityDetailMode,
    pub supported_detail_modes: Vec<CapabilityDetailMode>,
    pub bounds: CapabilityDiscoveryBounds,
    pub request_limits: RequestLimitContract,
    pub schema_manifests: Vec<elements_schema::V8SchemaManifest>,
    pub operations: Vec<CapabilityDiscoveryOperation>,
    pub recipes: Vec<CapabilityRecipe>,
    pub lifecycle_policy: elements_core::planned_assertions::AssertionLifecyclePolicyCapability,
    pub snapshot_migration: crate::chunked_snapshot_migration::MigrationCapabilities,
}

impl CapabilityDiscoveryDocument {
    /// Returns the encoded document size when it satisfies the public bound.
    ///
    /// # Errors
    ///
    /// Returns an error when serialization fails or the registry projection is
    /// larger than its hard response ceiling.
    pub fn encoded_size(&self) -> Result<usize, String> {
        let size = serde_json::to_vec(self)
            .map_err(|error| error.to_string())?
            .len();
        if size > MAX_CAPABILITY_DISCOVERY_BYTES {
            return Err(format!(
                "capability discovery exceeds {MAX_CAPABILITY_DISCOVERY_BYTES} bytes"
            ));
        }
        Ok(size)
    }
}

const fn binding(
    transport: Transport,
    route: &'static str,
    selector: Option<&'static str>,
) -> TransportBinding {
    TransportBinding {
        transport,
        route,
        selector,
    }
}

const fn alias(
    transport: Transport,
    spelling: &'static str,
    argument_profile: Option<&'static str>,
) -> CompatibilityAlias {
    CompatibilityAlias {
        transport,
        spelling,
        argument_profile,
        hidden: true,
        deprecated: true,
        retirement: "remove after replacement parity in the final retirement bead",
    }
}

#[allow(clippy::too_many_arguments)] // Each audited registry property stays explicit at the call site.
const fn descriptor(
    id: OperationId,
    input_contract: &'static str,
    output_contract: &'static str,
    mutability: MutabilityClass,
    bounds: OperationBounds,
    freshness: FreshnessPolicy,
    evidence: EvidenceCapability,
    transports: &'static [TransportBinding],
    compatibility_aliases: &'static [CompatibilityAlias],
) -> OperationDescriptor {
    OperationDescriptor {
        id,
        application_service: id.application_service(),
        input_contract: ContractId::new(input_contract),
        output_contract: ContractId::new(output_contract),
        mutability,
        bounds,
        freshness,
        evidence,
        transports,
        compatibility_aliases,
    }
}

/// Canonical retained operations in stable operation-ID order.
static OPERATIONS: &[OperationDescriptor] = &[
    descriptor(
        OperationId::ArchitectureAsBuiltBootstrapPlan,
        "elements.as-built-bootstrap.plan.request/1.0",
        "elements.as-built-bootstrap.plan.response/1.0",
        MutabilityClass::Preview,
        OperationBounds::intent_set_transaction(),
        FreshnessPolicy::DetectAndReport,
        EvidenceCapability::Intrinsic,
        &[
            binding(Transport::DirectCli, "as-built-bootstrap-plan", None),
            binding(
                Transport::Session,
                "architecture.as_built.bootstrap.plan",
                None,
            ),
        ],
        &[],
    ),
    descriptor(
        OperationId::ArchitectureAsBuiltProjection,
        "elements.as-built-projection.request/1.0",
        "elements.as-built-projection.response/1.0",
        MutabilityClass::ReadOnly,
        OperationBounds::collection(),
        FreshnessPolicy::DetectAndReport,
        EvidenceCapability::Intrinsic,
        &[
            binding(Transport::DirectCli, "as-built-projection", None),
            binding(Transport::Session, "architecture.as_built.projection", None),
        ],
        &[],
    ),
    descriptor(
        OperationId::ArchitectureAssertionList,
        "elements.architecture.assertion-list.request/1.0",
        "elements.architecture.assertion-list.response/1.0",
        MutabilityClass::ReadOnly,
        OperationBounds::collection(),
        FreshnessPolicy::DetectAndReport,
        EvidenceCapability::Optional,
        &[
            binding(Transport::DirectCli, "assertion", Some("list")),
            binding(Transport::Session, "architecture.assertion.list", None),
            binding(Transport::Provider, "planned_assertion.records", None),
        ],
        &[
            alias(Transport::DirectCli, "--robot-plan", None),
            alias(Transport::Session, "view/planHierarchy", None),
        ],
    ),
    descriptor(
        OperationId::ArchitectureAssertionShow,
        "elements.architecture.assertion-show.request/1.0",
        "elements.architecture.assertion-show.response/1.0",
        MutabilityClass::ReadOnly,
        OperationBounds::single(),
        FreshnessPolicy::DetectAndReport,
        EvidenceCapability::Optional,
        &[
            binding(Transport::DirectCli, "assertion", Some("show")),
            binding(Transport::Session, "architecture.assertion.show", None),
            binding(Transport::Provider, "planned_assertion.show", None),
        ],
        &[
            alias(Transport::DirectCli, "--robot-plan-node", None),
            alias(Transport::Session, "view/planNode", None),
        ],
    ),
    descriptor(
        OperationId::ArchitectureCorrespondenceApply,
        "elements.architecture.correspondence-apply.request/1.0",
        "elements.architecture.correspondence-apply.response/1.0",
        MutabilityClass::GuardedMutation,
        OperationBounds::single(),
        FreshnessPolicy::RequireCurrent,
        EvidenceCapability::Intrinsic,
        &[binding(
            Transport::DirectCli,
            "correspondence",
            Some("apply"),
        )],
        &[],
    ),
    descriptor(
        OperationId::ArchitectureCorrespondenceApprove,
        "elements.architecture.correspondence-approve.request/1.0",
        "elements.architecture.correspondence-approve.response/1.0",
        MutabilityClass::AppendOnly,
        OperationBounds::single(),
        FreshnessPolicy::RequireCurrent,
        EvidenceCapability::Intrinsic,
        &[binding(
            Transport::DirectCli,
            "correspondence",
            Some("approve"),
        )],
        &[],
    ),
    descriptor(
        OperationId::ArchitectureCorrespondenceCandidates,
        "elements.architecture.correspondence-candidates.request/1.0",
        "elements.architecture.correspondence-candidates.response/1.0",
        MutabilityClass::ReadOnly,
        OperationBounds::collection(),
        FreshnessPolicy::DetectAndReport,
        EvidenceCapability::Optional,
        &[binding(
            Transport::DirectCli,
            "correspondence",
            Some("candidates"),
        )],
        &[],
    ),
    descriptor(
        OperationId::ArchitectureCorrespondenceList,
        "elements.architecture.correspondence-list.request/1.0",
        "elements.architecture.correspondence-list.response/1.0",
        MutabilityClass::ReadOnly,
        OperationBounds::collection(),
        FreshnessPolicy::DetectAndReport,
        EvidenceCapability::Intrinsic,
        &[
            binding(Transport::Session, "architecture.correspondence.list", None),
            binding(Transport::Provider, "correspondence.records", None),
        ],
        &[],
    ),
    descriptor(
        OperationId::ArchitectureCorrespondencePlan,
        "elements.architecture.correspondence-plan.request/1.0",
        "elements.architecture.correspondence-plan.response/1.0",
        MutabilityClass::AppendOnly,
        OperationBounds::single(),
        FreshnessPolicy::RequireCurrent,
        EvidenceCapability::Intrinsic,
        &[binding(
            Transport::DirectCli,
            "correspondence",
            Some("plan"),
        )],
        &[],
    ),
    descriptor(
        OperationId::ArchitectureCorrespondenceResolve,
        crate::working_intent_workflow::WORKING_INTENT_RESOLVE_REQUEST_SCHEMA,
        crate::working_intent_workflow::WORKING_INTENT_RESOLVE_RESPONSE_SCHEMA,
        MutabilityClass::ReadOnly,
        OperationBounds::single(),
        FreshnessPolicy::DetectAndReport,
        EvidenceCapability::Intrinsic,
        &[
            binding(Transport::DirectCli, "correspondence", Some("resolve")),
            binding(
                Transport::Session,
                "architecture.correspondence.resolve",
                None,
            ),
            binding(
                Transport::Provider,
                "architecture.correspondence.resolve",
                None,
            ),
        ],
        &[],
    ),
    descriptor(
        OperationId::ArchitectureCorrespondenceResolveBatch,
        crate::working_intent_workflow::WORKING_INTENT_BATCH_REQUEST_SCHEMA,
        crate::working_intent_workflow::WORKING_INTENT_BATCH_RESPONSE_SCHEMA,
        MutabilityClass::ReadOnly,
        OperationBounds::collection(),
        FreshnessPolicy::DetectAndReport,
        EvidenceCapability::Intrinsic,
        &[
            binding(
                Transport::DirectCli,
                "correspondence",
                Some("resolve-batch"),
            ),
            binding(
                Transport::Session,
                "architecture.correspondence.resolve_batch",
                None,
            ),
            binding(
                Transport::Provider,
                "architecture.correspondence.resolve_batch",
                None,
            ),
        ],
        &[],
    ),
    descriptor(
        OperationId::ArchitectureCorrespondenceResolvePlanned,
        "elements.planned-correspondence/1.0",
        "elements.resolved-correspondence/1.0",
        MutabilityClass::ReadOnly,
        OperationBounds::single(),
        FreshnessPolicy::DetectAndReport,
        EvidenceCapability::Intrinsic,
        &[binding(
            Transport::DirectCli,
            "correspondence",
            Some("resolve-planned"),
        )],
        &[],
    ),
    descriptor(
        OperationId::ArchitectureCorrespondenceResolvePlannedBatch,
        "elements.planned-correspondence-batch-resolution.request/1.0",
        "elements.planned-correspondence-batch-resolution/1.0",
        MutabilityClass::ReadOnly,
        OperationBounds::collection(),
        FreshnessPolicy::DetectAndReport,
        EvidenceCapability::Intrinsic,
        &[binding(
            Transport::DirectCli,
            "correspondence",
            Some("resolve-planned-batch"),
        )],
        &[],
    ),
    descriptor(
        OperationId::ArchitectureCorrespondenceSupersede,
        "elements.architecture.correspondence-supersede.request/1.0",
        "elements.architecture.correspondence-supersede.response/1.0",
        MutabilityClass::AppendOnly,
        OperationBounds::single(),
        FreshnessPolicy::RequireCurrent,
        EvidenceCapability::Intrinsic,
        &[binding(
            Transport::DirectCli,
            "correspondence",
            Some("supersede"),
        )],
        &[],
    ),
    descriptor(
        OperationId::ArchitectureDoctor,
        "elements.doctor.request/1.0",
        "elements.doctor/1.0",
        MutabilityClass::ReadOnly,
        OperationBounds::doctor(),
        FreshnessPolicy::DetectAndReport,
        EvidenceCapability::Intrinsic,
        &[binding(Transport::DirectCli, "doctor", None)],
        &[],
    ),
    descriptor(
        OperationId::ArchitectureExplain,
        "elements.architecture.explain.request/1.0",
        "elements.architecture.explain.response/1.0",
        MutabilityClass::ReadOnly,
        OperationBounds::collection(),
        FreshnessPolicy::RecordedWitness,
        EvidenceCapability::Intrinsic,
        &[
            binding(Transport::DirectCli, "explain", None),
            binding(Transport::Session, "architecture.explain", None),
            binding(Transport::Provider, "architecture.explain", None),
        ],
        &[alias(Transport::Session, "workflow/explainViolation", None)],
    ),
    descriptor(
        OperationId::ArchitectureIntentAccept,
        crate::working_intent_workflow::WORKING_INTENT_ACCEPT_REQUEST_SCHEMA,
        crate::working_intent_workflow::WORKING_INTENT_ACCEPT_RESPONSE_SCHEMA,
        MutabilityClass::AppendOnly,
        OperationBounds::single(),
        FreshnessPolicy::RequireCurrent,
        EvidenceCapability::Intrinsic,
        &[
            binding(Transport::DirectCli, "intent", Some("accept")),
            binding(Transport::Session, "architecture.intent.accept", None),
            binding(Transport::Provider, "architecture.intent.accept", None),
        ],
        &[],
    ),
    descriptor(
        OperationId::ArchitectureIntentAdditionApply,
        "elements.atomic-intent-addition.apply.request/1.0",
        "elements.atomic-intent-addition.apply.response/1.0",
        MutabilityClass::GuardedMutation,
        OperationBounds::atomic_intent_addition(),
        FreshnessPolicy::RequireCurrent,
        EvidenceCapability::Intrinsic,
        &[
            binding(Transport::DirectCli, "intent-addition-apply", None),
            binding(
                Transport::Session,
                "architecture.intent.addition.apply",
                None,
            ),
        ],
        &[],
    ),
    descriptor(
        OperationId::ArchitectureIntentAdditionPlan,
        "elements.atomic-intent-addition.plan.request/1.0",
        "elements.atomic-intent-addition.plan.response/1.0",
        MutabilityClass::Preview,
        OperationBounds::atomic_intent_addition(),
        FreshnessPolicy::DetectAndReport,
        EvidenceCapability::Intrinsic,
        &[
            binding(Transport::DirectCli, "intent-addition-plan", None),
            binding(
                Transport::Session,
                "architecture.intent.addition.plan",
                None,
            ),
        ],
        &[],
    ),
    descriptor(
        OperationId::ArchitectureIntentDerive,
        crate::working_intent_workflow::WORKING_INTENT_DERIVE_REQUEST_SCHEMA,
        crate::working_intent_workflow::WORKING_INTENT_DERIVE_RESPONSE_SCHEMA,
        MutabilityClass::GuardedMutation,
        OperationBounds::as_built_working_derivation(),
        FreshnessPolicy::RequireCurrent,
        EvidenceCapability::Intrinsic,
        &[
            binding(Transport::DirectCli, "intent", Some("derive")),
            binding(Transport::Session, "architecture.intent.derive", None),
            binding(Transport::Provider, "architecture.intent.derive", None),
        ],
        &[],
    ),
    descriptor(
        OperationId::ArchitectureIntentExport,
        crate::working_intent_workflow::WORKING_INTENT_VIEW_REQUEST_SCHEMA,
        crate::intent_export::INTENT_EXPORT_SCHEMA_VERSION,
        MutabilityClass::ReadOnly,
        OperationBounds::bounded_collection_with_default(
            elements_schema::MAX_V8_ELEMENTS,
            elements_schema::MAX_V8_ELEMENTS,
        ),
        FreshnessPolicy::DetectAndReport,
        EvidenceCapability::Intrinsic,
        &[binding(Transport::DirectCli, "intent", Some("export"))],
        &[],
    ),
    descriptor(
        OperationId::ArchitectureIntentImport,
        crate::working_intent_workflow::WORKING_INTENT_IMPORT_REQUEST_SCHEMA,
        crate::working_intent_workflow::WORKING_INTENT_MUTATION_RESPONSE_SCHEMA,
        MutabilityClass::GuardedMutation,
        OperationBounds::bounded_collection(elements_schema::MAX_V8_ELEMENTS),
        FreshnessPolicy::RequireCurrent,
        EvidenceCapability::Intrinsic,
        &[binding(Transport::DirectCli, "intent", Some("import"))],
        &[],
    ),
    descriptor(
        OperationId::ArchitectureIntentPin,
        crate::working_intent_workflow::WORKING_INTENT_PIN_REQUEST_SCHEMA,
        crate::working_intent_workflow::WORKING_INTENT_PIN_RESPONSE_SCHEMA,
        MutabilityClass::AppendOnly,
        OperationBounds::single(),
        FreshnessPolicy::RecordedWitness,
        EvidenceCapability::Intrinsic,
        &[
            binding(Transport::DirectCli, "intent", Some("pin")),
            binding(Transport::Session, "architecture.intent.pin", None),
            binding(Transport::Provider, "architecture.intent.pin", None),
        ],
        &[],
    ),
    descriptor(
        OperationId::ArchitectureIntentUpsert,
        crate::working_intent_workflow::WORKING_INTENT_UPSERT_REQUEST_SCHEMA,
        crate::working_intent_workflow::WORKING_INTENT_MUTATION_RESPONSE_SCHEMA,
        MutabilityClass::GuardedMutation,
        OperationBounds::single(),
        FreshnessPolicy::RequireCurrent,
        EvidenceCapability::Intrinsic,
        &[binding(Transport::DirectCli, "intent", Some("upsert"))],
        &[],
    ),
    descriptor(
        OperationId::ArchitectureIntentView,
        crate::working_intent_workflow::WORKING_INTENT_VIEW_REQUEST_SCHEMA,
        crate::working_intent_workflow::WORKING_INTENT_VIEW_RESPONSE_SCHEMA,
        MutabilityClass::ReadOnly,
        // Small requests use bounded chunked pages; the legacy maximum is
        // retained for compatibility while continuation support is required.
        OperationBounds::intent_view(),
        FreshnessPolicy::DetectAndReport,
        EvidenceCapability::Intrinsic,
        &[
            binding(Transport::DirectCli, "intent", Some("view")),
            binding(Transport::Session, "architecture.intent.view", None),
            binding(Transport::Provider, "architecture.intent.view", None),
        ],
        &[],
    ),
    descriptor(
        OperationId::ArchitectureIntentWithdrawalApply,
        "elements.atomic-intent-withdrawal.apply.request/1.0",
        "elements.atomic-intent-withdrawal.apply.response/1.0",
        MutabilityClass::GuardedMutation,
        OperationBounds::atomic_intent_withdrawal(),
        FreshnessPolicy::RequireCurrent,
        EvidenceCapability::Intrinsic,
        &[
            binding(Transport::DirectCli, "intent-withdrawal-apply", None),
            binding(
                Transport::Session,
                "architecture.intent.withdrawal.apply",
                None,
            ),
        ],
        &[],
    ),
    descriptor(
        OperationId::ArchitectureIntentWithdrawalCandidates,
        "elements.atomic-intent-withdrawal-candidates.request/1.0",
        "elements.atomic-intent-withdrawal-candidates.response/1.0",
        MutabilityClass::ReadOnly,
        OperationBounds::collection(),
        FreshnessPolicy::DetectAndReport,
        EvidenceCapability::Intrinsic,
        &[binding(
            Transport::DirectCli,
            "intent-withdrawal-candidates",
            None,
        )],
        &[],
    ),
    descriptor(
        OperationId::ArchitectureIntentWithdrawalPlan,
        "elements.atomic-intent-withdrawal.plan.request/1.0",
        "elements.atomic-intent-withdrawal.plan.response/1.0",
        MutabilityClass::Preview,
        OperationBounds::atomic_intent_withdrawal(),
        FreshnessPolicy::DetectAndReport,
        EvidenceCapability::Intrinsic,
        &[
            binding(Transport::DirectCli, "intent-withdrawal-plan", None),
            binding(
                Transport::Session,
                "architecture.intent.withdrawal.plan",
                None,
            ),
        ],
        &[],
    ),
    descriptor(
        OperationId::ArchitectureIntentSetAddRootPlan,
        "elements.intent_set_add_root.plan.request/1.0",
        "elements.intent-set-transaction.plan.response/1.0",
        MutabilityClass::Preview,
        OperationBounds::intent_set_transaction(),
        FreshnessPolicy::DetectAndReport,
        EvidenceCapability::Intrinsic,
        &[
            binding(Transport::DirectCli, "intent-set-add-root-plan", None),
            binding(
                Transport::Session,
                "architecture.intent_set.add_root.plan",
                None,
            ),
        ],
        &[],
    ),
    descriptor(
        OperationId::ArchitectureIntentSetReplacePlan,
        "elements.intent_set_replace.plan.request/1.0",
        "elements.intent-set-transaction.plan.response/1.0",
        MutabilityClass::Preview,
        OperationBounds::intent_set_transaction(),
        FreshnessPolicy::DetectAndReport,
        EvidenceCapability::Intrinsic,
        &[
            binding(Transport::DirectCli, "intent-set-replace-plan", None),
            binding(
                Transport::Session,
                "architecture.intent_set.replace.plan",
                None,
            ),
        ],
        &[],
    ),
    descriptor(
        OperationId::ArchitectureIntentSetTransactionApply,
        "elements.intent-set-transaction.apply.request/1.0",
        "elements.intent-set-transaction.apply.response/1.0",
        MutabilityClass::GuardedMutation,
        OperationBounds::intent_set_transaction(),
        FreshnessPolicy::RequireCurrent,
        EvidenceCapability::Intrinsic,
        &[
            binding(Transport::DirectCli, "intent-set-transaction-apply", None),
            binding(
                Transport::Session,
                "architecture.intent_set.transaction.apply",
                None,
            ),
        ],
        &[],
    ),
    descriptor(
        OperationId::ArchitectureIntentSetTransactionApprove,
        "elements.intent-set-transaction.approve.request/1.0",
        "elements.intent-set-transaction.approve.response/1.0",
        MutabilityClass::AppendOnly,
        OperationBounds::intent_set_transaction(),
        FreshnessPolicy::RequireCurrent,
        EvidenceCapability::Intrinsic,
        &[
            binding(Transport::DirectCli, "intent-set-transaction-approve", None),
            binding(
                Transport::Session,
                "architecture.intent_set.transaction.approve",
                None,
            ),
        ],
        &[],
    ),
    descriptor(
        OperationId::ArchitectureIntentSetTransactionPlan,
        "elements.intent-set-transaction.plan.request/1.0",
        "elements.intent-set-transaction.plan.response/1.0",
        MutabilityClass::Preview,
        OperationBounds::intent_set_transaction(),
        FreshnessPolicy::DetectAndReport,
        EvidenceCapability::Intrinsic,
        &[
            binding(Transport::DirectCli, "intent-set-transaction-plan", None),
            binding(
                Transport::Session,
                "architecture.intent_set.transaction.plan",
                None,
            ),
        ],
        &[],
    ),
    descriptor(
        OperationId::ArchitectureLensList,
        "elements.architecture.lens-list.request/1.0",
        "elements.architecture.lens-list.response/1.0",
        MutabilityClass::ReadOnly,
        OperationBounds::collection(),
        FreshnessPolicy::DetectAndReport,
        EvidenceCapability::Optional,
        &[
            binding(Transport::Session, "architecture.lens.list", None),
            binding(Transport::Provider, "lens_registry.records", None),
        ],
        &[alias(Transport::Session, "workflow/showLens", None)],
    ),
    descriptor(
        OperationId::ArchitectureMutationApply,
        "elements.architecture.mutation-apply.request/1.0",
        "elements.architecture.mutation-apply.response/1.0",
        MutabilityClass::GuardedMutation,
        OperationBounds::single(),
        FreshnessPolicy::RequireCurrent,
        EvidenceCapability::Intrinsic,
        &[
            binding(Transport::DirectCli, "apply", None),
            binding(Transport::Session, "architecture.mutation.apply", None),
        ],
        &[],
    ),
    descriptor(
        OperationId::ArchitectureMutationApprove,
        "elements.architecture.mutation-approve.request/1.0",
        "elements.architecture.mutation-approve.response/1.0",
        MutabilityClass::AppendOnly,
        OperationBounds::single(),
        FreshnessPolicy::RequireCurrent,
        EvidenceCapability::Intrinsic,
        &[
            binding(Transport::DirectCli, "approve", None),
            binding(Transport::Session, "architecture.mutation.approve", None),
        ],
        &[],
    ),
    descriptor(
        OperationId::ArchitectureMutationBatchApply,
        "elements.architecture.mutation-batch-apply.request/1.0",
        "elements.architecture.mutation-batch-apply.response/1.0",
        MutabilityClass::GuardedMutation,
        OperationBounds::collection(),
        FreshnessPolicy::RequireCurrent,
        EvidenceCapability::Intrinsic,
        &[
            binding(Transport::DirectCli, "batch-apply", None),
            binding(
                Transport::Session,
                "architecture.mutation.batch.apply",
                None,
            ),
        ],
        &[],
    ),
    descriptor(
        OperationId::ArchitectureMutationBatchApprove,
        "elements.architecture.mutation-batch-approve.request/1.0",
        "elements.architecture.mutation-batch-approve.response/1.0",
        MutabilityClass::AppendOnly,
        OperationBounds::collection(),
        FreshnessPolicy::RequireCurrent,
        EvidenceCapability::Intrinsic,
        &[
            binding(Transport::DirectCli, "batch-approve", None),
            binding(
                Transport::Session,
                "architecture.mutation.batch.approve",
                None,
            ),
        ],
        &[],
    ),
    descriptor(
        OperationId::ArchitectureMutationBatchPlan,
        "elements.architecture.mutation-batch-plan.request/1.0",
        "elements.architecture.mutation-batch-plan.response/1.0",
        MutabilityClass::AppendOnly,
        OperationBounds::collection(),
        FreshnessPolicy::RequireCurrent,
        EvidenceCapability::Intrinsic,
        &[
            binding(Transport::DirectCli, "batch-plan", None),
            binding(Transport::Session, "architecture.mutation.batch.plan", None),
        ],
        &[],
    ),
    descriptor(
        OperationId::ArchitectureMutationPlan,
        "elements.architecture.mutation-plan.request/1.0",
        "elements.architecture.mutation-plan.response/1.0",
        MutabilityClass::AppendOnly,
        OperationBounds::collection(),
        FreshnessPolicy::RequireCurrent,
        EvidenceCapability::Intrinsic,
        &[
            binding(Transport::DirectCli, "plan", Some("mutation")),
            binding(Transport::Session, "architecture.mutation.plan", None),
        ],
        &[alias(
            Transport::Session,
            "workflow/proposeArchitecture",
            Some("assertion_preview"),
        )],
    ),
    descriptor(
        OperationId::ArchitectureObservationCoverageList,
        "elements.architecture.observation-coverage-list.request/1.0",
        "elements.architecture.observation-coverage-list.response/1.0",
        MutabilityClass::ReadOnly,
        OperationBounds::collection(),
        FreshnessPolicy::DetectAndReport,
        EvidenceCapability::Intrinsic,
        &[
            binding(
                Transport::Session,
                "architecture.observation_coverage.list",
                None,
            ),
            binding(Transport::DirectCli, "query", Some("observation-coverage")),
            binding(Transport::Provider, "observation_coverage.records", None),
        ],
        &[],
    ),
    descriptor(
        OperationId::ArchitecturePlannedCorrespondenceApply,
        "elements.planned-correspondence-apply.request/1.0",
        "elements.planned-correspondence-apply.response/1.0",
        MutabilityClass::GuardedMutation,
        OperationBounds::single(),
        FreshnessPolicy::RequireCurrent,
        EvidenceCapability::Intrinsic,
        &[binding(
            Transport::DirectCli,
            "correspondence",
            Some("apply-planned"),
        )],
        &[],
    ),
    descriptor(
        OperationId::ArchitecturePlannedCorrespondenceApprove,
        "elements.planned-correspondence-approve.request/1.0",
        "elements.planned-correspondence-approve.response/1.0",
        MutabilityClass::AppendOnly,
        OperationBounds::single(),
        FreshnessPolicy::RequireCurrent,
        EvidenceCapability::Intrinsic,
        &[binding(
            Transport::DirectCli,
            "correspondence",
            Some("approve-planned"),
        )],
        &[],
    ),
    descriptor(
        OperationId::ArchitecturePlannedCorrespondencePlan,
        "elements.planned-correspondence-plan.request/1.0",
        "elements.planned-correspondence-plan.response/1.0",
        MutabilityClass::AppendOnly,
        OperationBounds::single(),
        FreshnessPolicy::RequireCurrent,
        EvidenceCapability::Intrinsic,
        &[binding(
            Transport::DirectCli,
            "correspondence",
            Some("plan-planned"),
        )],
        &[],
    ),
    descriptor(
        OperationId::ArchitecturePlannedCorrespondenceTemplate,
        "elements.planned-correspondence-template.request/1.0",
        "elements.planned-correspondence-revision/1.0",
        MutabilityClass::ReadOnly,
        OperationBounds::single(),
        FreshnessPolicy::DetectAndReport,
        EvidenceCapability::Intrinsic,
        &[binding(
            Transport::DirectCli,
            "correspondence",
            Some("planned-template"),
        )],
        &[],
    ),
    descriptor(
        OperationId::ArchitectureReconcile,
        crate::working_intent_workflow::WORKING_INTENT_RECONCILE_REQUEST_SCHEMA,
        crate::working_intent_workflow::WORKING_INTENT_RECONCILE_RESPONSE_SCHEMA,
        MutabilityClass::ReadOnly,
        OperationBounds::collection(),
        FreshnessPolicy::DetectAndReport,
        EvidenceCapability::Optional,
        &[
            binding(Transport::DirectCli, "reconcile", None),
            binding(Transport::Session, "architecture.reconcile", None),
            binding(Transport::Provider, "architecture.reconcile", None),
        ],
        &[
            alias(Transport::DirectCli, "--robot-reconcile", None),
            alias(Transport::Session, "analysis/reconcile", None),
            alias(Transport::Session, "workflow/reconcile", None),
        ],
    ),
    descriptor(
        OperationId::ArchitectureReconciliationCheckpointList,
        "elements.retained_reconciliation_checkpoint_query.request/1.0",
        "elements.retained_reconciliation_checkpoint_query.response/1.0",
        MutabilityClass::ReadOnly,
        OperationBounds::collection(),
        FreshnessPolicy::RecordedWitness,
        EvidenceCapability::Intrinsic,
        &[
            binding(Transport::DirectCli, "checkpoint", Some("list")),
            binding(
                Transport::Session,
                "architecture.reconciliation.checkpoint.list",
                None,
            ),
            binding(
                Transport::Provider,
                "architecture.reconciliation.checkpoint.list",
                None,
            ),
        ],
        &[],
    ),
    descriptor(
        OperationId::ArchitectureReconciliationList,
        "elements.architecture.reconciliation-list.request/1.0",
        "elements.architecture.reconciliation-list.response/1.0",
        MutabilityClass::ReadOnly,
        OperationBounds::collection(),
        FreshnessPolicy::RecordedWitness,
        EvidenceCapability::Intrinsic,
        &[
            binding(Transport::Session, "architecture.reconciliation.list", None),
            binding(Transport::DirectCli, "query", Some("reconciliation")),
            binding(Transport::Provider, "reconciliation.records", None),
        ],
        &[],
    ),
    descriptor(
        OperationId::ArchitectureRelationshipList,
        "elements.architecture.relationship-list.request/1.0",
        "elements.architecture.relationship-list.response/1.0",
        MutabilityClass::ReadOnly,
        OperationBounds::collection(),
        FreshnessPolicy::DetectAndReport,
        EvidenceCapability::Optional,
        &[
            binding(Transport::DirectCli, "relationship", Some("list")),
            binding(Transport::Session, "architecture.relationship.list", None),
            binding(Transport::Provider, "relationship_registry.records", None),
        ],
        &[],
    ),
    descriptor(
        OperationId::ChangeAnchorList,
        "elements.change.anchor-list.request/1.0",
        "elements.change.anchor-list.response/1.0",
        MutabilityClass::ReadOnly,
        OperationBounds::collection(),
        FreshnessPolicy::RecordedWitness,
        EvidenceCapability::Intrinsic,
        &[
            binding(Transport::Session, "change.anchor.list", None),
            binding(Transport::Provider, "change_anchor.records", None),
        ],
        &[],
    ),
    descriptor(
        OperationId::ChangeAppend,
        "elements.change.append.request/1.0",
        "elements.change.append.response/1.0",
        MutabilityClass::AppendOnly,
        OperationBounds::single(),
        FreshnessPolicy::RecordedWitness,
        EvidenceCapability::Intrinsic,
        &[
            binding(Transport::DirectCli, "change", Some("append")),
            binding(Transport::Session, "change.append", None),
        ],
        &[],
    ),
    descriptor(
        OperationId::ChangeCorrect,
        "elements.change.correct.request/1.0",
        "elements.change.correct.response/1.0",
        MutabilityClass::AppendOnly,
        OperationBounds::single(),
        FreshnessPolicy::RecordedWitness,
        EvidenceCapability::Intrinsic,
        &[
            binding(Transport::DirectCli, "change", Some("correct")),
            binding(Transport::Session, "change.correct", None),
        ],
        &[],
    ),
    descriptor(
        OperationId::ChangeInspect,
        "elements.change.inspect.request/1.0",
        "elements.change.inspect.response/1.0",
        MutabilityClass::ReadOnly,
        OperationBounds::collection(),
        FreshnessPolicy::RecordedWitness,
        EvidenceCapability::Intrinsic,
        &[
            binding(Transport::DirectCli, "change", Some("inspect")),
            binding(Transport::Session, "change.inspect", None),
            binding(Transport::Provider, "change.inspect", None),
        ],
        &[
            alias(Transport::Session, "view/elementChange", None),
            alias(Transport::Session, "view/provenance", None),
        ],
    ),
    descriptor(
        OperationId::ChangeInvalidate,
        "elements.change.invalidate.request/1.0",
        "elements.change.invalidate.response/1.0",
        MutabilityClass::AppendOnly,
        OperationBounds::single(),
        FreshnessPolicy::RecordedWitness,
        EvidenceCapability::Intrinsic,
        &[
            binding(Transport::DirectCli, "change", Some("invalidate")),
            binding(Transport::Session, "change.invalidate", None),
        ],
        &[],
    ),
    descriptor(
        OperationId::ChangeResolve,
        "elements.change.resolve.request/1.0",
        "elements.change.resolve.response/1.0",
        MutabilityClass::ReadOnly,
        OperationBounds::single(),
        FreshnessPolicy::RecordedWitness,
        EvidenceCapability::Intrinsic,
        &[
            binding(Transport::DirectCli, "change", Some("resolve")),
            binding(Transport::Session, "change.resolve", None),
            binding(Transport::Provider, "change.resolve", None),
        ],
        &[],
    ),
    descriptor(
        OperationId::ChangeSupersede,
        "elements.change.supersede.request/1.0",
        "elements.change.supersede.response/1.0",
        MutabilityClass::AppendOnly,
        OperationBounds::single(),
        FreshnessPolicy::RecordedWitness,
        EvidenceCapability::Intrinsic,
        &[
            binding(Transport::DirectCli, "change", Some("supersede")),
            binding(Transport::Session, "change.supersede", None),
        ],
        &[],
    ),
    descriptor(
        OperationId::SnapshotMigrateBulk,
        "elements.snapshot-migration.bulk.request/1.0",
        "elements.snapshot-migration.bulk.response/1.0",
        MutabilityClass::GuardedMutation,
        OperationBounds::single(),
        FreshnessPolicy::RequireCurrent,
        EvidenceCapability::Intrinsic,
        &[binding(Transport::Session, "snapshot.migrate.bulk", None)],
        &[],
    ),
    descriptor(
        OperationId::StructuralCurrent,
        "elements.structural.current.request/1.0",
        "elements.structural.current.response/1.0",
        MutabilityClass::ReadOnly,
        OperationBounds::collection(),
        FreshnessPolicy::DetectAndReport,
        EvidenceCapability::Optional,
        &[
            binding(Transport::DirectCli, "current", None),
            binding(Transport::Session, "structural.current", None),
            binding(Transport::Provider, "structural.current", None),
        ],
        &[],
    ),
    descriptor(
        OperationId::StructuralCycles,
        "elements.structural.cycles.request/1.0",
        "elements.structural.cycles.response/2.0",
        MutabilityClass::ReadOnly,
        OperationBounds::collection(),
        FreshnessPolicy::DetectAndReport,
        EvidenceCapability::Optional,
        &[
            binding(Transport::DirectCli, "cycles", None),
            binding(Transport::Session, "structural.cycles", None),
            binding(Transport::Provider, "structural.cycles", None),
        ],
        &[
            alias(Transport::DirectCli, "--robot-cycles", None),
            alias(Transport::Session, "analysis/cycles", None),
        ],
    ),
    descriptor(
        OperationId::StructuralFreshness,
        "elements.structural.freshness.request/1.0",
        "elements.structural.freshness.response/2.0",
        MutabilityClass::ReadOnly,
        OperationBounds::single(),
        FreshnessPolicy::DetectAndReport,
        EvidenceCapability::Intrinsic,
        &[
            binding(Transport::DirectCli, "scaffold", Some("status")),
            binding(Transport::Session, "structural.freshness", None),
            binding(Transport::Provider, "structural.freshness", None),
        ],
        &[],
    ),
    descriptor(
        OperationId::StructuralGraph,
        "elements.structural.graph.request/1.0",
        "elements.structural.graph.response/3.0",
        MutabilityClass::ReadOnly,
        OperationBounds::collection(),
        FreshnessPolicy::DetectAndReport,
        EvidenceCapability::Optional,
        &[
            binding(Transport::DirectCli, "graph", None),
            binding(Transport::Session, "structural.graph", None),
            binding(Transport::Provider, "structural.graph", None),
        ],
        &[
            alias(Transport::DirectCli, "--robot-graph", Some("neighborhood")),
            alias(Transport::DirectCli, "--robot-hotspots", Some("hotspots")),
            alias(
                Transport::DirectCli,
                "--robot-shortest-path",
                Some("shortest_path"),
            ),
            alias(
                Transport::DirectCli,
                "--robot-topo-sort",
                Some("topological_sort"),
            ),
            alias(Transport::Session, "view/graph", Some("neighborhood")),
            alias(Transport::Session, "view/graphPath", Some("shortest_path")),
            alias(Transport::Session, "analysis/hotspots", Some("hotspots")),
        ],
    ),
    descriptor(
        OperationId::StructuralImpact,
        "elements.structural.impact.request/1.0",
        "elements.structural.impact.response/2.0",
        MutabilityClass::ReadOnly,
        OperationBounds::collection(),
        FreshnessPolicy::DetectAndReport,
        EvidenceCapability::Optional,
        &[
            binding(Transport::DirectCli, "impact", None),
            binding(Transport::Session, "structural.impact", None),
            binding(Transport::Provider, "structural.impact", None),
        ],
        &[
            alias(Transport::DirectCli, "--robot-impact", None),
            alias(Transport::DirectCli, "--robot-diff", Some("dataset_diff")),
            alias(Transport::Session, "analysis/impact", None),
        ],
    ),
    descriptor(
        OperationId::StructuralLayers,
        "elements.structural.layers.request/1.0",
        "elements.structural.layers.response/2.0",
        MutabilityClass::ReadOnly,
        OperationBounds::collection(),
        FreshnessPolicy::DetectAndReport,
        EvidenceCapability::Optional,
        &[
            binding(Transport::DirectCli, "layers", None),
            binding(Transport::Session, "structural.layers", None),
            binding(Transport::Provider, "structural.layers", None),
        ],
        &[
            alias(Transport::DirectCli, "--robot-layers", None),
            alias(Transport::Session, "analysis/layers", None),
        ],
    ),
    descriptor(
        OperationId::StructuralNode,
        "elements.structural.node.request/1.0",
        "elements.structural.node.response/2.0",
        MutabilityClass::ReadOnly,
        OperationBounds::single(),
        FreshnessPolicy::DetectAndReport,
        EvidenceCapability::Optional,
        &[
            binding(Transport::DirectCli, "node", None),
            binding(Transport::Session, "structural.node", None),
            binding(Transport::Provider, "structural.node", None),
        ],
        &[
            alias(Transport::DirectCli, "--robot-node", None),
            alias(Transport::Session, "view/node", None),
        ],
    ),
    descriptor(
        OperationId::StructuralScaffoldCheck,
        "elements.structural.scaffold-check.request/1.0",
        "elements.structural.scaffold-check.response/2.0",
        MutabilityClass::ReadOnly,
        OperationBounds::single(),
        FreshnessPolicy::DetectAndReport,
        EvidenceCapability::Intrinsic,
        &[binding(Transport::DirectCli, "scaffold", Some("check"))],
        &[],
    ),
    descriptor(
        OperationId::StructuralScaffoldRefresh,
        "elements.structural.scaffold-refresh.request/1.0",
        "elements.structural.scaffold-refresh.response/2.0",
        MutabilityClass::PersistentRefresh,
        OperationBounds::single(),
        FreshnessPolicy::ExplicitRefresh,
        EvidenceCapability::Intrinsic,
        &[
            binding(Transport::DirectCli, "scaffold", Some("refresh")),
            binding(Transport::Session, "structural.scaffold.refresh", None),
        ],
        &[],
    ),
    descriptor(
        OperationId::StructuralSearch,
        "elements.structural.search.request/1.0",
        "elements.structural.search.response/2.0",
        MutabilityClass::ReadOnly,
        OperationBounds::collection(),
        FreshnessPolicy::DetectAndReport,
        EvidenceCapability::Optional,
        &[
            binding(Transport::DirectCli, "search", None),
            binding(Transport::Session, "structural.search", None),
            binding(Transport::Provider, "structural.search", None),
        ],
        &[
            alias(Transport::DirectCli, "--robot-search", None),
            alias(Transport::Session, "view/search", None),
        ],
    ),
    descriptor(
        OperationId::StructuralSnapshotList,
        "elements.structural.snapshot-list.request/1.0",
        "elements.structural.snapshot-list.response/2.0",
        MutabilityClass::ReadOnly,
        OperationBounds::collection(),
        FreshnessPolicy::RecordedWitness,
        EvidenceCapability::Intrinsic,
        &[
            binding(Transport::Session, "structural.snapshot.list", None),
            binding(Transport::Provider, "semantic_graph.records", None),
        ],
        &[],
    ),
    descriptor(
        OperationId::StructuralSummary,
        "elements.structural.summary.request/1.0",
        "elements.structural.summary.response/2.0",
        MutabilityClass::ReadOnly,
        OperationBounds::collection(),
        FreshnessPolicy::DetectAndReport,
        EvidenceCapability::Optional,
        &[
            binding(Transport::DirectCli, "summary", None),
            binding(Transport::Session, "structural.summary", None),
            binding(Transport::Provider, "structural.summary", None),
        ],
        &[
            alias(Transport::DirectCli, "--robot-summary", None),
            alias(Transport::DirectCli, "--robot-rollup", Some("rollup")),
            alias(Transport::DirectCli, "--robot-progress", Some("progress")),
            alias(Transport::Session, "view/hierarchy", Some("hierarchy")),
            alias(Transport::Session, "view/filters", Some("filters")),
        ],
    ),
    descriptor(
        OperationId::StructuralTypeUses,
        "elements.structural.type-uses.request/1.0",
        "elements.type-uses/1.0",
        MutabilityClass::ReadOnly,
        OperationBounds::bounded_collection_with_default(
            elements_core::type_uses::DEFAULT_LIMIT,
            elements_core::type_uses::MAX_LIMIT,
        ),
        FreshnessPolicy::RequireCurrent,
        EvidenceCapability::Intrinsic,
        &[binding(Transport::DirectCli, "type-uses", None)],
        &[],
    ),
];

/// Return the complete immutable registry in stable operation-ID order.
#[must_use]
pub const fn operations() -> &'static [OperationDescriptor] {
    OPERATIONS
}

/// Build the primary CLI's registry-derived capability document.
///
/// # Panics
///
/// Panics only if the static operation registry produces an invalid unfiltered
/// capability document.
#[must_use]
pub fn capability_document(detail: CapabilityDetailMode) -> CapabilityDiscoveryDocument {
    capability_document_for(detail, None, None).expect("unfiltered capability document is valid")
}

/// Build a registry-derived capability document with optional exact selectors.
///
/// An operation selector narrows the response to one canonical operation. A
/// recipe selector narrows the workflow guidance to one registered recipe.
/// Selectors are deliberately exact: compatibility aliases and prose are not
/// accepted as alternate identities.
///
/// # Errors
///
/// Returns an error when an exact operation or recipe selector is unknown, or
/// when the bounded capability document cannot be serialized.
#[allow(clippy::too_many_lines)]
pub fn capability_document_for(
    detail: CapabilityDetailMode,
    operation_id: Option<&str>,
    recipe_id: Option<&str>,
) -> Result<CapabilityDiscoveryDocument, String> {
    let supported_detail_modes = vec![
        CapabilityDetailMode::Concise,
        CapabilityDetailMode::Targeted,
        CapabilityDetailMode::Expert,
    ];
    let selected_operations = match operation_id {
        Some(operation_id) => vec![operation(operation_id).ok_or_else(|| {
            format!("unknown canonical operation {operation_id:?}; use elr capabilities")
        })?],
        None => OPERATIONS
            .iter()
            .filter(|descriptor| !legacy_only_operation(descriptor.id))
            .collect::<Vec<_>>(),
    };
    let include_expert_transport = detail == CapabilityDetailMode::Expert;
    let operations = selected_operations
        .iter()
        .map(|descriptor| CapabilityDiscoveryOperation {
            operation_id: descriptor.id.as_str(),
            application_service: descriptor.application_service.as_str(),
            legacy_only: legacy_only_operation(descriptor.id),
            input_limit_profile: descriptor.id.input_limit_profile(),
            input_schema: descriptor.input_contract.as_str(),
            output_schema: descriptor.output_contract.as_str(),
            mutability: descriptor.mutability,
            bounds: descriptor.bounds,
            freshness: descriptor.freshness,
            evidence: descriptor.evidence,
            detail_modes: supported_detail_modes.clone(),
            projection_modes: match descriptor.id {
                OperationId::ArchitectureIntentDerive => {
                    vec!["summary", "full_with_bounded_omissions"]
                }
                OperationId::ArchitectureDoctor => vec![
                    "ordinary",
                    "deep_cross_operation_max_4096_elements_8_examples_per_set",
                ],
                _ => Vec::new(),
            },
            detectors: if descriptor.id == OperationId::ArchitectureDoctor {
                crate::doctor::DOCTOR_DETECTOR_CODES.to_vec()
            } else {
                Vec::new()
            },
            fixers: if descriptor.id == OperationId::ArchitectureDoctor {
                crate::doctor_repair::fixer_capabilities()
            } else {
                Vec::new()
            },
            source_query: (descriptor.id == OperationId::StructuralTypeUses).then(|| {
                let languages = elements_core::type_uses::LANGUAGES;
                SourceQueryCapability {
                    default_limit: descriptor.bounds.default_items,
                    maximum_limit: descriptor.bounds.maximum_items,
                    requires_current: true,
                    returns_source_evidence: true,
                    supported_languages: languages.iter().map(|language| language.name).collect(),
                    supported_anchors: languages
                        .iter()
                        .map(|language| SourceQueryAnchorCapability {
                            language: language.name,
                            element_kinds: language.kinds.to_vec(),
                            coverage: language.coverage,
                        })
                        .collect(),
                    supported_roles: vec![
                        elements_core::type_uses::Role::Accepts,
                        elements_core::type_uses::Role::Returns,
                        elements_core::type_uses::Role::Stores,
                        elements_core::type_uses::Role::Constructs,
                    ],
                }
            }),
            routes: if include_expert_transport {
                descriptor.transports.to_vec()
            } else {
                Vec::new()
            },
            compatibility_aliases: if include_expert_transport {
                descriptor.compatibility_aliases.to_vec()
            } else {
                Vec::new()
            },
            contract: if detail == CapabilityDetailMode::Concise {
                None
            } else {
                match descriptor.id {
                    OperationId::ArchitectureMutationPlan => Some(
                        CapabilityContract::Architecture(crate::architecture_request::contract(
                            detail == CapabilityDetailMode::Expert,
                        )),
                    ),
                    OperationId::ArchitectureIntentAdditionPlan
                    | OperationId::ArchitectureIntentAdditionApply => {
                        Some(CapabilityContract::AtomicIntentAddition(
                            crate::atomic_intent_addition::contract(
                                detail == CapabilityDetailMode::Expert,
                            ),
                        ))
                    }
                    OperationId::ArchitectureIntentWithdrawalPlan
                    | OperationId::ArchitectureIntentWithdrawalApply => {
                        Some(CapabilityContract::AtomicIntentWithdrawal(
                            crate::atomic_intent_withdrawal::contract(
                                detail == CapabilityDetailMode::Expert,
                            ),
                        ))
                    }
                    OperationId::ArchitectureAsBuiltBootstrapPlan
                    | OperationId::ArchitectureIntentSetAddRootPlan
                    | OperationId::ArchitectureIntentSetReplacePlan
                    | OperationId::ArchitectureIntentSetTransactionPlan
                    | OperationId::ArchitectureIntentSetTransactionApprove
                    | OperationId::ArchitectureIntentSetTransactionApply => {
                        Some(CapabilityContract::IntentSetTransaction(
                            crate::intent_set_transaction_gate::contract(),
                        ))
                    }
                    OperationId::ArchitectureCorrespondencePlan
                    | OperationId::ArchitectureCorrespondenceSupersede => {
                        Some(CapabilityContract::Correspondence(
                            crate::correspondence_request::contract(
                                detail == CapabilityDetailMode::Expert,
                            ),
                        ))
                    }
                    _ => None,
                }
            },
        })
        .collect();
    let mut document = CapabilityDiscoveryDocument {
        schema_version: CAPABILITY_DISCOVERY_SCHEMA_VERSION,
        registry_schema_version: REGISTRY_SCHEMA_VERSION,
        provider: "elements",
        requested_detail: detail,
        supported_detail_modes,
        bounds: CapabilityDiscoveryBounds {
            maximum_operations: OPERATIONS
                .iter()
                .filter(|descriptor| !legacy_only_operation(descriptor.id))
                .count(),
            maximum_output_bytes: MAX_CAPABILITY_DISCOVERY_BYTES,
        },
        request_limits: REQUEST_LIMIT_CONTRACT,
        schema_manifests: vec![elements_schema::v8_schema_manifest()],
        operations,
        recipes: vec![
            CapabilityRecipe {
                recipe_id: "brownfield.intent-correspondence-review",
                description: "Review observed counterparts as non-normative evidence for a proposed or accepted intent assertion.",
                steps: vec![
                    CapabilityRecipeStep {
                        sequence: 1,
                        operation_id: "architecture.mutation.plan",
                        purpose: "Propose the exact intent assertion revision.",
                        required_before: vec![],
                    },
                    CapabilityRecipeStep {
                        sequence: 2,
                        operation_id: "architecture.correspondence.candidates",
                        purpose: "Inspect bounded observed candidates without selecting one.",
                        required_before: vec!["architecture.mutation.plan"],
                    },
                    CapabilityRecipeStep {
                        sequence: 3,
                        operation_id: "architecture.correspondence.plan",
                        purpose: "Prepare exact elements.correspondence/2.0 evidence pinned to the assertion revision.",
                        required_before: vec![
                            "architecture.mutation.plan",
                            "architecture.correspondence.candidates",
                        ],
                    },
                    CapabilityRecipeStep {
                        sequence: 4,
                        operation_id: "architecture.mutation.approve",
                        purpose: "Accept, defer, or reject the intent assertion separately.",
                        required_before: vec!["architecture.mutation.plan"],
                    },
                    CapabilityRecipeStep {
                        sequence: 5,
                        operation_id: "architecture.correspondence.approve",
                        purpose: "Decide correspondence evidence separately from intent acceptance.",
                        required_before: vec!["architecture.correspondence.plan"],
                    },
                    CapabilityRecipeStep {
                        sequence: 6,
                        operation_id: "architecture.correspondence.apply",
                        purpose: "Apply accepted correspondence evidence and then reconcile.",
                        required_before: vec!["architecture.correspondence.approve"],
                    },
                    CapabilityRecipeStep {
                        sequence: 7,
                        operation_id: "architecture.reconcile",
                        purpose: "Evaluate the accepted intent against current witnessed observations.",
                        required_before: vec![
                            "architecture.mutation.approve",
                            "architecture.correspondence.apply",
                        ],
                    },
                ],
                decision_boundaries: vec![
                    "correspondence remains evidence rather than normative architecture while the referenced intent is unaccepted",
                    "accepting intent does not implicitly apply correspondence",
                    "applying correspondence does not implicitly accept intent",
                    "a later intent revision makes evidence pinned to the prior revision stale",
                ],
            },
            CapabilityRecipe {
                recipe_id: "brownfield.correspondence-supersession",
                description: "Compatibility/recovery only: replace retained correspondence evidence after a refreshed observation while preserving predecessor lineage.",
                steps: vec![
                    CapabilityRecipeStep {
                        sequence: 1,
                        operation_id: "architecture.correspondence.list",
                        purpose: "Select one exact current correspondence revision and its selected observed Element identity.",
                        required_before: vec![],
                    },
                    CapabilityRecipeStep {
                        sequence: 2,
                        operation_id: "architecture.correspondence.supersede",
                        purpose: "Preview and retain a replacement record with old/new snapshot and observed-state witnesses.",
                        required_before: vec!["architecture.correspondence.list"],
                    },
                    CapabilityRecipeStep {
                        sequence: 3,
                        operation_id: "architecture.correspondence.approve",
                        purpose: "Record attributable approval for the exact replacement plan digest.",
                        required_before: vec!["architecture.correspondence.supersede"],
                    },
                    CapabilityRecipeStep {
                        sequence: 4,
                        operation_id: "architecture.correspondence.apply",
                        purpose: "Apply through authority and observation compare-and-set validation and retain the receipt.",
                        required_before: vec!["architecture.correspondence.approve"],
                    },
                    CapabilityRecipeStep {
                        sequence: 5,
                        operation_id: "architecture.reconcile",
                        purpose: "Confirm the replacement is current and the predecessor is retained as superseded.",
                        required_before: vec!["architecture.correspondence.apply"],
                    },
                ],
                decision_boundaries: vec![
                    "stable observed Element identity must remain unchanged across the replacement",
                    "the predecessor is never deleted or rewritten",
                    "context selection alone cannot authorize a durable replacement",
                ],
            },
            CapabilityRecipe {
                recipe_id: "atomic.proposed-intent-addition",
                description: "Preview and atomically append a bounded graph of proposed intent with optional exact correspondence evidence.",
                steps: vec![
                    CapabilityRecipeStep {
                        sequence: 1,
                        operation_id: "architecture.intent.addition.plan",
                        purpose: "Construct and review the complete prospective graph; this write-free plan is not authorization.",
                        required_before: vec![],
                    },
                    CapabilityRecipeStep {
                        sequence: 2,
                        operation_id: "architecture.intent.addition.apply",
                        purpose: "Apply the exact digest-bound plan after the caller obtains any required external authorization.",
                        required_before: vec!["architecture.intent.addition.plan"],
                    },
                ],
                decision_boundaries: vec![
                    "planning is write-free and does not authorize application",
                    "Elements requires the exact digest-bound plan but does not retain a separate approval record for this workflow",
                    "the caller is responsible for any external authorization before apply",
                    "applied assertions remain proposed and require a separate lifecycle acceptance decision",
                    "correspondence application in the batch does not accept intent",
                ],
            },
            CapabilityRecipe {
                recipe_id: "atomic.intent-withdrawal",
                description: "Preview and atomically withdraw explicitly selected current assertions while deriving mandatory correspondence clearing.",
                steps: vec![
                    CapabilityRecipeStep {
                        sequence: 1,
                        operation_id: "architecture.intent.withdrawal.plan",
                        purpose: "Select exact current assertion heads and review all requested and derived revisions; this write-free plan is not authorization.",
                        required_before: vec![],
                    },
                    CapabilityRecipeStep {
                        sequence: 2,
                        operation_id: "architecture.intent.withdrawal.apply",
                        purpose: "Apply the exact digest-bound plan after the caller obtains any required external authorization.",
                        required_before: vec!["architecture.intent.withdrawal.plan"],
                    },
                ],
                decision_boundaries: vec![
                    "planning is write-free and does not authorize withdrawal",
                    "Elements requires the exact digest-bound plan but does not retain a separate approval record for this workflow",
                    "the caller is responsible for any external authorization before apply",
                    "only withdrawals and explicit expansion selections are traversed",
                    "selected primary correspondence clearing is mandatory and atomic with withdrawal",
                ],
            },
            CapabilityRecipe {
                recipe_id: "atomic.intent-set-transaction-review",
                description: "Plan, human-review, and atomically apply one complete rooted intent-set add-root, replacement, or as-built bootstrap transaction.",
                steps: vec![
                    CapabilityRecipeStep {
                        sequence: 1,
                        operation_id: "architecture.intent_set.transaction.plan",
                        purpose: "Build (including a source-bound as-built baseline when requested) and retain the complete effect manifest and exact append bytes; planning is not authorization.",
                        required_before: vec![],
                    },
                    CapabilityRecipeStep {
                        sequence: 2,
                        operation_id: "architecture.intent_set.transaction.approve",
                        purpose: "Record an attributable accept, reject, or defer decision for the exact retained plan digest.",
                        required_before: vec!["architecture.intent_set.transaction.plan"],
                    },
                    CapabilityRecipeStep {
                        sequence: 3,
                        operation_id: "architecture.intent_set.transaction.apply",
                        purpose: "Apply the accepted plan with one source compare-and-set and retain an immutable receipt.",
                        required_before: vec!["architecture.intent_set.transaction.approve"],
                    },
                ],
                decision_boundaries: vec![
                    "a bootstrap plan enumerates its graph, assertion bases, omissions, correspondence effects, source witnesses, and both authority appends",
                    "planning and ledger retention do not authorize authority mutation",
                    "rejected, deferred, stale, tampered, or partial plans write no authority bytes",
                    "receipt loss is recovered from the exact retained authority append; bootstrap recovery also requires the exact basis append",
                ],
            },
            CapabilityRecipe {
                recipe_id: "brownfield.planned-correspondence-check",
                description: "Check one structured exact-path, bounded selector/cardinality, or brownfield transition expectation against current observations without retaining evidence or requiring review; accepted retained v7 revisions also appear on ordinary reconcile.",
                steps: vec![CapabilityRecipeStep {
                    sequence: 1,
                    operation_id: "architecture.correspondence.resolve_planned",
                    purpose: "Return satisfied, missing, ambiguous, indeterminate, misplaced, or partially realized correspondence plus structured related evidence and non-normative agent guidance.",
                    required_before: vec![],
                }],
                decision_boundaries: vec![
                    "only structured match fields affect resolution",
                    "advisory text is returned but never parsed for conformance",
                    "ordinary resolution is read-only and ephemeral",
                ],
            },
            CapabilityRecipe {
                recipe_id: "brownfield.planned-correspondence-batch-check",
                description: "Resolve every current accepted v7 planned-correspondence revision for the repository in one bounded read-only operation with aggregate state counts.",
                steps: vec![CapabilityRecipeStep {
                    sequence: 1,
                    operation_id: "architecture.correspondence.resolve_planned_batch",
                    purpose: "Return full-batch counts plus deterministic exact resolution details for the bounded page, with an input-bound continuation when more details remain.",
                    required_before: vec![],
                }],
                decision_boundaries: vec![
                    "only current retained v7 revisions are included",
                    "aggregate counts cover the full accepted batch while exact details are bounded",
                    "continuations bind the retained authority, observation snapshot, applicability, and requested limit",
                    "ordinary resolution is read-only and ephemeral",
                ],
            },
            CapabilityRecipe {
                recipe_id: "brownfield.planned-correspondence-authoring",
                description: "Compatibility/recovery only: build and review one exact, bounded-selector, or brownfield-transition planned-correspondence revision for the separate v7 store; this is not native Specification 8 authoring.",
                steps: vec![
                    CapabilityRecipeStep {
                        sequence: 1,
                        operation_id: "architecture.planned_correspondence.template",
                        purpose: "Emit a validated revision envelope and canonical witness without requiring hand-written JSON.",
                        required_before: vec![],
                    },
                    CapabilityRecipeStep {
                        sequence: 2,
                        operation_id: "architecture.planned_correspondence.plan",
                        purpose: "Build and retain the exact append plan pinned to the current v7 store.",
                        required_before: vec!["architecture.planned_correspondence.template"],
                    },
                    CapabilityRecipeStep {
                        sequence: 3,
                        operation_id: "architecture.planned_correspondence.approve",
                        purpose: "Record an attributable accept, reject, or defer decision for the retained plan.",
                        required_before: vec!["architecture.planned_correspondence.plan"],
                    },
                    CapabilityRecipeStep {
                        sequence: 4,
                        operation_id: "architecture.planned_correspondence.apply",
                        purpose: "Append the accepted revision with exact compare-and-set validation.",
                        required_before: vec!["architecture.planned_correspondence.approve"],
                    },
                ],
                decision_boundaries: vec![
                    "template generation and planning are write-free",
                    "advisory text remains non-normative",
                    "review approval is separate from application",
                    "the v7 store remains separate from v6 authority",
                ],
            },
            CapabilityRecipe {
                recipe_id: "brownfield.planned-correspondence-review",
                description: "Review and retain one exact v7 planned-correspondence revision without writing to the v6 authority.",
                steps: vec![
                    CapabilityRecipeStep {
                        sequence: 1,
                        operation_id: "architecture.planned_correspondence.plan",
                        purpose: "Build an exact append plan pinned to the current v7 planned-correspondence store.",
                        required_before: vec![],
                    },
                    CapabilityRecipeStep {
                        sequence: 2,
                        operation_id: "architecture.planned_correspondence.approve",
                        purpose: "Record an attributable accept, reject, or defer decision in the separate v7 review ledger.",
                        required_before: vec!["architecture.planned_correspondence.plan"],
                    },
                    CapabilityRecipeStep {
                        sequence: 3,
                        operation_id: "architecture.planned_correspondence.apply",
                        purpose: "Append the accepted v7 revision with exact stale checks and an immutable receipt.",
                        required_before: vec!["architecture.planned_correspondence.approve"],
                    },
                    CapabilityRecipeStep {
                        sequence: 4,
                        operation_id: "architecture.reconcile",
                        purpose: "Resolve all applicable accepted v7 revisions alongside ordinary v6 reconciliation; derived rows remain ephemeral unless a bundle or checkpoint is explicitly selected.",
                        required_before: vec!["architecture.planned_correspondence.apply"],
                    },
                ],
                decision_boundaries: vec![
                    "v7 planned-correspondence revisions are stored separately from elements.v6.jsonl",
                    "planning and review never materialize a revision",
                    "ordinary planned-correspondence resolution remains ephemeral unless explicitly retained by a later workflow",
                    "v7 evidence remains a separate typed authority family and does not become a v6 record",
                    "v6 correspondence or physical-placement disagreement is returned as a typed conflict",
                ],
            },
            CapabilityRecipe {
                recipe_id: "working-intent.live-correspondence",
                description: "Inspect, derive, resolve, reconcile, pin, and optionally accept native working intent without requiring accepted authority; native correspondence is read-only and authored through intent commands.",
                steps: vec![
                    CapabilityRecipeStep {
                        sequence: 1,
                        operation_id: "architecture.intent.view",
                        purpose: "Select the current or explicitly pinned effective intent view, including lifecycle, roots, overlays, and conflicts.",
                        required_before: vec![],
                    },
                    CapabilityRecipeStep {
                        sequence: 2,
                        operation_id: "architecture.correspondence.resolve_batch",
                        purpose: "Resolve the selected view with full aggregate counts and bounded detail rows.",
                        required_before: vec!["architecture.intent.view"],
                    },
                    CapabilityRecipeStep {
                        sequence: 3,
                        operation_id: "architecture.reconcile",
                        purpose: "Return correspondence, containment, transition, coverage, confidence, and guardrail evidence for the selected view.",
                        required_before: vec!["architecture.intent.view"],
                    },
                    CapabilityRecipeStep {
                        sequence: 4,
                        operation_id: "architecture.intent.pin",
                        purpose: "Create an immutable reproducible view witness without accepting intent.",
                        required_before: vec!["architecture.intent.view"],
                    },
                    CapabilityRecipeStep {
                        sequence: 5,
                        operation_id: "architecture.intent.accept",
                        purpose: "Optionally attach an attributable acceptance decision to an exact pin.",
                        required_before: vec!["architecture.intent.pin"],
                    },
                ],
                decision_boundaries: vec![
                    "working and proposed lifecycle values remain eligible for read-only resolution",
                    "reads and derivation do not create accepted authority",
                    "pinning and acceptance are separate append-only decisions",
                    "aggregate counts cover the complete selected population even when detail rows are paged",
                ],
            },
        ],
        lifecycle_policy: elements_core::planned_assertions::assertion_lifecycle_policy_capability(
        ),
        snapshot_migration: crate::chunked_snapshot_migration::capabilities(),
    };
    document.recipes.retain(|recipe| {
        recipe.steps.iter().all(|step| {
            operation(step.operation_id)
                .is_some_and(|descriptor| !legacy_only_operation(descriptor.id))
        })
    });
    validate_recipes(&document.recipes)?;
    if let Some(recipe_id) = recipe_id {
        document
            .recipes
            .retain(|recipe| recipe.recipe_id == recipe_id);
        if document.recipes.is_empty() {
            return Err(format!(
                "unknown canonical recipe {recipe_id:?}; use elr capabilities"
            ));
        }
    }
    Ok(document)
}

fn validate_recipes(recipes: &[CapabilityRecipe]) -> Result<(), String> {
    for recipe in recipes {
        for (index, step) in recipe.steps.iter().enumerate() {
            let expected_sequence = index + 1;
            if step.sequence != expected_sequence {
                return Err(format!(
                    "recipe {:?} has non-contiguous step sequence {}; expected {}",
                    recipe.recipe_id, step.sequence, expected_sequence
                ));
            }
            if operation(step.operation_id).is_none() {
                return Err(format!(
                    "recipe {:?} references unknown operation {:?}",
                    recipe.recipe_id, step.operation_id
                ));
            }
            for required_before in &step.required_before {
                if operation(required_before).is_none() {
                    return Err(format!(
                        "recipe {:?} step {} references unknown prerequisite {:?}",
                        recipe.recipe_id, step.sequence, required_before
                    ));
                }
            }
        }
    }
    Ok(())
}

/// Resolve a canonical operation identity.
#[must_use]
pub fn operation(id: &str) -> Option<&'static OperationDescriptor> {
    OPERATIONS
        .binary_search_by_key(&id, |descriptor| descriptor.id.as_str())
        .ok()
        .map(|index| &OPERATIONS[index])
}

/// Resolve a hidden compatibility spelling to its canonical descriptor.
#[must_use]
pub fn compatibility_alias(
    transport: Transport,
    spelling: &str,
) -> Option<(&'static OperationDescriptor, &'static CompatibilityAlias)> {
    OPERATIONS.iter().find_map(|descriptor| {
        descriptor
            .compatibility_aliases
            .iter()
            .find(|candidate| candidate.transport == transport && candidate.spelling == spelling)
            .map(|candidate| (descriptor, candidate))
    })
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use sha2::{Digest, Sha256};

    use super::*;

    const EXPECTED_IDS: &[&str] = &[
        "architecture.as_built.bootstrap.plan",
        "architecture.as_built.projection",
        "architecture.assertion.list",
        "architecture.assertion.show",
        "architecture.correspondence.apply",
        "architecture.correspondence.approve",
        "architecture.correspondence.candidates",
        "architecture.correspondence.list",
        "architecture.correspondence.plan",
        "architecture.correspondence.resolve",
        "architecture.correspondence.resolve_batch",
        "architecture.correspondence.resolve_planned",
        "architecture.correspondence.resolve_planned_batch",
        "architecture.correspondence.supersede",
        "architecture.doctor",
        "architecture.explain",
        "architecture.intent.accept",
        "architecture.intent.addition.apply",
        "architecture.intent.addition.plan",
        "architecture.intent.derive",
        "architecture.intent.export",
        "architecture.intent.import",
        "architecture.intent.pin",
        "architecture.intent.upsert",
        "architecture.intent.view",
        "architecture.intent.withdrawal.apply",
        "architecture.intent.withdrawal.candidates",
        "architecture.intent.withdrawal.plan",
        "architecture.intent_set.add_root.plan",
        "architecture.intent_set.replace.plan",
        "architecture.intent_set.transaction.apply",
        "architecture.intent_set.transaction.approve",
        "architecture.intent_set.transaction.plan",
        "architecture.lens.list",
        "architecture.mutation.apply",
        "architecture.mutation.approve",
        "architecture.mutation.batch.apply",
        "architecture.mutation.batch.approve",
        "architecture.mutation.batch.plan",
        "architecture.mutation.plan",
        "architecture.observation_coverage.list",
        "architecture.planned_correspondence.apply",
        "architecture.planned_correspondence.approve",
        "architecture.planned_correspondence.plan",
        "architecture.planned_correspondence.template",
        "architecture.reconcile",
        "architecture.reconciliation.checkpoint.list",
        "architecture.reconciliation.list",
        "architecture.relationship.list",
        "change.anchor.list",
        "change.append",
        "change.correct",
        "change.inspect",
        "change.invalidate",
        "change.resolve",
        "change.supersede",
        "snapshot.migrate.bulk",
        "structural.current",
        "structural.cycles",
        "structural.freshness",
        "structural.graph",
        "structural.impact",
        "structural.layers",
        "structural.node",
        "structural.scaffold.check",
        "structural.scaffold.refresh",
        "structural.search",
        "structural.snapshot.list",
        "structural.summary",
        "structural.type_uses",
    ];

    #[test]
    fn registry_is_complete_unique_sorted_and_resolvable() {
        let ids = operations()
            .iter()
            .map(|descriptor| descriptor.id.as_str())
            .collect::<Vec<_>>();
        assert_eq!(ids, EXPECTED_IDS);
        assert!(ids.windows(2).all(|pair| pair[0] < pair[1]));
        assert_eq!(ids.iter().collect::<BTreeSet<_>>().len(), ids.len());
        let intent_set_profiles = operations()
            .iter()
            .filter(|descriptor| {
                descriptor.id.input_limit_profile() == InputLimitProfile::IntentSetPlan
            })
            .map(|descriptor| descriptor.id.as_str())
            .collect::<BTreeSet<_>>();
        assert_eq!(
            intent_set_profiles,
            BTreeSet::from([
                "architecture.as_built.bootstrap.plan",
                "architecture.intent_set.add_root.plan",
                "architecture.intent_set.replace.plan",
                "architecture.intent_set.transaction.apply",
                "architecture.intent_set.transaction.approve",
                "architecture.intent_set.transaction.plan",
            ])
        );

        for descriptor in operations() {
            assert_eq!(operation(descriptor.id.as_str()), Some(descriptor));
        }
        assert!(operation("structural.missing").is_none());
    }

    #[test]
    fn every_descriptor_has_versioned_contracts_valid_bounds_and_bindings() {
        for descriptor in operations() {
            assert!(!descriptor.application_service.as_str().is_empty());
            for contract in [descriptor.input_contract, descriptor.output_contract] {
                assert!(
                    contract.as_str().starts_with("elements."),
                    "{} has non-Elements contract {}",
                    descriptor.id,
                    contract.as_str()
                );
                let Some((namespace, version)) = contract.as_str().rsplit_once('/') else {
                    panic!(
                        "{} has unversioned contract {}",
                        descriptor.id,
                        contract.as_str()
                    );
                };
                assert!(
                    namespace.starts_with("elements.")
                        && version.split('.').count() == 2
                        && version.split('.').all(|part| part.parse::<u32>().is_ok()),
                    "{} has malformed contract version {}",
                    descriptor.id,
                    contract.as_str()
                );
            }
            assert_ne!(descriptor.input_contract, descriptor.output_contract);
            assert!(descriptor.bounds.default_items > 0, "{}", descriptor.id);
            assert!(
                descriptor.bounds.default_items <= descriptor.bounds.maximum_items,
                "{}",
                descriptor.id
            );
            assert!(
                descriptor.bounds.maximum_input_bytes > 0
                    && descriptor.bounds.maximum_output_bytes > 0,
                "{}",
                descriptor.id
            );
            if descriptor.bounds.supports_continuation {
                assert!(descriptor.bounds.maximum_items > 1, "{}", descriptor.id);
            }
            assert!(!descriptor.transports.is_empty(), "{}", descriptor.id);
            let mut bindings = BTreeSet::new();
            for binding in descriptor.transports {
                assert!(!binding.route.is_empty(), "{}", descriptor.id);
                assert!(
                    bindings.insert((binding.transport, binding.route, binding.selector)),
                    "{} repeats binding {:?}",
                    descriptor.id,
                    binding
                );
            }
        }
    }

    #[test]
    fn request_limit_contract_matches_every_registered_operation() {
        assert_eq!(
            REQUEST_LIMIT_CONTRACT.default_operation_maximum_bytes,
            MAX_OPERATION_INPUT_BYTES
        );
        assert_eq!(
            REQUEST_LIMIT_CONTRACT.intent_set_plan_maximum_bytes,
            elements_schema::INTENT_SET_TRANSACTION_MAX_ENCODED_PLAN_BYTES
        );
        const {
            assert!(
                REQUEST_LIMIT_CONTRACT.session_frame_maximum_bytes
                    > REQUEST_LIMIT_CONTRACT.intent_set_plan_maximum_bytes
            );
        }
        assert_eq!(REQUEST_LIMIT_CONTRACT.oversize_error_kind, "invalid_input");
        assert_eq!(
            REQUEST_LIMIT_CONTRACT.oversize_error_code,
            "input_too_large"
        );

        for descriptor in operations() {
            let profile = descriptor.id.input_limit_profile();
            assert_eq!(
                descriptor.bounds.maximum_input_bytes,
                profile.maximum_bytes(),
                "{} advertises a bound that disagrees with its input profile",
                descriptor.id
            );
            if profile == InputLimitProfile::IntentSetPlan {
                assert!(
                    descriptor.id.as_str().contains("intent_set")
                        || descriptor.id == OperationId::ArchitectureAsBuiltBootstrapPlan,
                    "{} uses the intent-set exception without being an intent-set operation",
                    descriptor.id
                );
            }
        }
    }

    #[test]
    fn compatibility_aliases_are_hidden_deprecated_unique_and_exact() {
        let mut aliases = BTreeSet::new();
        for descriptor in operations() {
            for candidate in descriptor.compatibility_aliases {
                assert!(candidate.hidden, "{candidate:?}");
                assert!(candidate.deprecated, "{candidate:?}");
                assert!(!candidate.retirement.is_empty(), "{candidate:?}");
                assert!(
                    aliases.insert((candidate.transport, candidate.spelling)),
                    "duplicate compatibility alias {candidate:?}"
                );
                let (resolved, alias) =
                    compatibility_alias(candidate.transport, candidate.spelling)
                        .expect("registered alias resolves");
                assert_eq!(resolved.id, descriptor.id);
                assert_eq!(alias, candidate);
            }
        }
        assert!(
            compatibility_alias(Transport::DirectCli, "--robot-context").is_none(),
            "task-resolution context must not become a compatibility operation"
        );
        assert!(
            compatibility_alias(Transport::DirectCli, "--robot-violations").is_none(),
            "generalized policy evaluation must not remain a compatibility operation"
        );
    }

    #[test]
    fn mutation_and_freshness_classes_preserve_read_only_boundary() {
        for descriptor in operations() {
            match descriptor.mutability {
                MutabilityClass::ReadOnly if descriptor.id == OperationId::StructuralTypeUses => {
                    assert_eq!(descriptor.freshness, FreshnessPolicy::RequireCurrent);
                }
                MutabilityClass::ReadOnly | MutabilityClass::Preview => assert!(
                    matches!(
                        descriptor.freshness,
                        FreshnessPolicy::DetectAndReport | FreshnessPolicy::RecordedWitness
                    ),
                    "{} may not silently refresh or require a write",
                    descriptor.id
                ),
                MutabilityClass::AppendOnly => assert!(
                    matches!(
                        descriptor.freshness,
                        FreshnessPolicy::RecordedWitness | FreshnessPolicy::RequireCurrent
                    ),
                    "{} has an invalid append freshness policy",
                    descriptor.id
                ),
                MutabilityClass::PersistentRefresh => assert_eq!(
                    descriptor.freshness,
                    FreshnessPolicy::ExplicitRefresh,
                    "{}",
                    descriptor.id
                ),
                MutabilityClass::GuardedMutation => assert_eq!(
                    descriptor.freshness,
                    FreshnessPolicy::RequireCurrent,
                    "{}",
                    descriptor.id
                ),
            }
        }
    }

    #[test]
    fn specification_8_capabilities_match_the_canonical_workflow_contracts() {
        let derive = operation("architecture.intent.derive").unwrap();
        assert_eq!(
            derive.application_service,
            ApplicationService::WorkingIntentWorkflow
        );
        assert_eq!(derive.mutability, MutabilityClass::GuardedMutation);
        assert_eq!(derive.freshness, FreshnessPolicy::RequireCurrent);
        assert_eq!(
            derive.bounds.default_items,
            crate::as_built_baseline::MAX_AS_BUILT_BASELINE_ASSERTIONS
        );
        assert_eq!(
            derive.bounds.maximum_items,
            elements_schema::MAX_V8_ELEMENTS
        );
        assert!(!derive.bounds.supports_continuation);
        assert_eq!(
            derive.input_contract.as_str(),
            crate::working_intent_workflow::WORKING_INTENT_DERIVE_REQUEST_SCHEMA
        );
        let capabilities = capability_document_for(
            CapabilityDetailMode::Targeted,
            Some("architecture.intent.derive"),
            None,
        )
        .unwrap();
        assert_eq!(
            capabilities.operations[0].projection_modes,
            ["summary", "full_with_bounded_omissions"]
        );

        let import = operation("architecture.intent.import").unwrap();
        assert_eq!(
            import.application_service,
            ApplicationService::WorkingIntentWorkflow
        );
        assert_eq!(import.mutability, MutabilityClass::GuardedMutation);
        assert_eq!(
            import.bounds.maximum_items,
            elements_schema::MAX_V8_ELEMENTS
        );
        assert!(!import.bounds.supports_continuation);
        assert_eq!(import.transports.len(), 1);
        assert_eq!(import.transports[0].transport, Transport::DirectCli);

        let upsert = operation("architecture.intent.upsert").unwrap();
        assert_eq!(upsert.bounds.maximum_items, 1);
        assert_eq!(
            upsert.input_contract.as_str(),
            crate::working_intent_workflow::WORKING_INTENT_UPSERT_REQUEST_SCHEMA
        );

        let reconcile = operation("architecture.reconcile").unwrap();
        assert_eq!(
            reconcile.application_service,
            ApplicationService::WorkingIntentWorkflow
        );
        assert_eq!(
            reconcile.input_contract.as_str(),
            crate::working_intent_workflow::WORKING_INTENT_RECONCILE_REQUEST_SCHEMA
        );
        assert_eq!(
            reconcile.output_contract.as_str(),
            crate::working_intent_workflow::WORKING_INTENT_RECONCILE_RESPONSE_SCHEMA
        );
        let view = operation("architecture.intent.view").unwrap();
        assert_eq!(view.bounds.maximum_items, MAX_PAGE_ITEMS);
        assert!(view.bounds.supports_continuation);
    }

    #[test]
    fn registry_excludes_foreign_authority_and_task_resolution_operations() {
        const FORBIDDEN: &[&str] = &[
            "automation",
            "context",
            "delegation",
            "execute",
            "get_change_contract",
            "goal",
            "orient",
            "policy",
            "profile",
            "risk",
            "schedule",
            "task",
        ];
        for descriptor in operations() {
            let mut names = vec![
                descriptor.id.as_str(),
                descriptor.input_contract.as_str(),
                descriptor.output_contract.as_str(),
            ];
            names.extend(
                descriptor
                    .transports
                    .iter()
                    .flat_map(|binding| [binding.route, binding.selector.unwrap_or_default()]),
            );
            names.extend(
                descriptor
                    .compatibility_aliases
                    .iter()
                    .flat_map(|alias| [alias.spelling, alias.argument_profile.unwrap_or_default()]),
            );
            for name in names {
                let normalized = name.to_ascii_lowercase();
                for forbidden in FORBIDDEN {
                    assert!(
                        !normalized.contains(forbidden),
                        "{} contains forbidden operation concept {forbidden:?} in {name:?}",
                        descriptor.id
                    );
                }
            }
        }
    }

    #[test]
    fn all_consumer_transports_and_required_operation_classes_are_present() {
        let transports = operations()
            .iter()
            .flat_map(|descriptor| descriptor.transports)
            .map(|binding| binding.transport)
            .collect::<BTreeSet<_>>();
        assert_eq!(
            transports,
            BTreeSet::from([
                Transport::DirectCli,
                Transport::Session,
                Transport::Provider
            ])
        );
        for required in [
            OperationId::StructuralNode,
            OperationId::StructuralGraph,
            OperationId::ArchitectureAssertionList,
            OperationId::ArchitectureReconcile,
            OperationId::StructuralFreshness,
            OperationId::ChangeInspect,
            OperationId::ArchitectureMutationPlan,
            OperationId::ArchitectureMutationApprove,
            OperationId::ArchitectureMutationApply,
        ] {
            assert!(operation(required.as_str()).is_some(), "{required}");
        }
    }

    #[test]
    fn primary_capability_document_is_registry_derived_and_bounded() {
        let document = capability_document(CapabilityDetailMode::Concise);
        assert_eq!(document.schema_version, CAPABILITY_DISCOVERY_SCHEMA_VERSION);
        assert_eq!(document.registry_schema_version, REGISTRY_SCHEMA_VERSION);
        assert_eq!(document.schema_manifests.len(), 1);
        assert_eq!(
            document.schema_manifests[0],
            elements_schema::v8_schema_manifest()
        );
        let active_operations = operations()
            .iter()
            .filter(|operation| !legacy_only_operation(operation.id))
            .collect::<Vec<_>>();
        assert_eq!(document.operations.len(), active_operations.len());
        assert_eq!(
            document
                .operations
                .iter()
                .map(|operation| operation.operation_id)
                .collect::<Vec<_>>(),
            active_operations
                .iter()
                .map(|operation| operation.id.as_str())
                .collect::<Vec<_>>()
        );
        assert!(
            document
                .operations
                .iter()
                .all(|operation| !operation.legacy_only)
        );
        assert!(document.operations.iter().all(|operation| {
            operation.detail_modes
                == [
                    CapabilityDetailMode::Concise,
                    CapabilityDetailMode::Targeted,
                    CapabilityDetailMode::Expert,
                ]
        }));
        assert!(document.encoded_size().unwrap() <= MAX_CAPABILITY_DISCOVERY_BYTES);
        assert_eq!(document.request_limits, REQUEST_LIMIT_CONTRACT);
        assert_eq!(document.lifecycle_policy.entries.len(), 48);
        assert_eq!(document.lifecycle_policy.state_count, 6);
        assert_eq!(document.lifecycle_policy.command_count, 8);
        let wire = serde_json::to_value(document).unwrap();
        assert!(
            wire["operations"][0]["input_schema"]
                .as_str()
                .unwrap()
                .starts_with("elements.")
        );
        assert!(
            wire["operations"][0]["bounds"]["maximum_output_bytes"]
                .as_u64()
                .unwrap()
                > 0
        );
        assert_eq!(
            wire["request_limits"]["session_frame_maximum_bytes"],
            MAX_SESSION_FRAME_BYTES
        );
        let selected_intent_set = capability_document_for(
            CapabilityDetailMode::Targeted,
            Some("architecture.intent_set.transaction.plan"),
            None,
        )
        .unwrap();
        let intent_set_plan = serde_json::to_value(selected_intent_set).unwrap();
        let intent_set_plan = &intent_set_plan["operations"][0];
        assert_eq!(intent_set_plan["input_limit_profile"], "intent_set_plan");
    }

    #[test]
    fn lifecycle_policy_wire_schema_and_complete_snapshot_are_stable() {
        let policy = elements_core::planned_assertions::assertion_lifecycle_policy_capability();
        let encoded = serde_json::to_vec(&policy).unwrap();
        assert_eq!(
            format!("{:x}", Sha256::digest(&encoded)),
            "3b04f9ce2531dfd6c1ed40f9585137ee09b6c2820b5df3696f8ab5798502c899"
        );

        let wire = serde_json::to_value(policy).unwrap();
        let object = wire.as_object().unwrap();
        assert_eq!(
            object.keys().map(String::as_str).collect::<BTreeSet<_>>(),
            BTreeSet::from(["command_count", "entries", "schema_version", "state_count"])
        );
        assert_eq!(
            object["schema_version"],
            "elements.planned_assertion.lifecycle-policy/1.0"
        );
        assert_eq!(object["state_count"], 6);
        assert_eq!(object["command_count"], 8);

        let entries = object["entries"].as_array().unwrap();
        let states = BTreeSet::from([
            "accepted",
            "deferred",
            "not_applicable",
            "proposed",
            "superseded",
            "withdrawn",
        ]);
        let commands = BTreeSet::from([
            "accept",
            "defer",
            "not_applicable",
            "reject",
            "replace",
            "revise",
            "supersede",
            "withdraw",
        ]);
        let decision_kinds = BTreeSet::from([
            "acceptance",
            "not_applicable",
            "replacement",
            "supersession",
            "withdrawal",
        ]);
        let mut combinations = BTreeSet::new();
        for entry in entries {
            let entry = entry.as_object().unwrap();
            let state = entry["current_state"].as_str().unwrap();
            let command = entry["command"].as_str().unwrap();
            assert!(states.contains(state));
            assert!(commands.contains(command));
            assert!(combinations.insert((state, command)));
            assert!(entry["terminal"].is_boolean());
            assert!(entry["requires_replacement_assertion_id"].is_boolean());

            let valid = entry["valid"].as_bool().unwrap();
            assert_eq!(entry.contains_key("result_state"), valid);
            if let Some(result) = entry.get("result_state") {
                assert!(states.contains(result.as_str().unwrap()));
            }
            if let Some(decision) = entry.get("decision_kind") {
                assert!(decision_kinds.contains(decision.as_str().unwrap()));
                assert!(valid);
            }
            let mut expected_keys = BTreeSet::from([
                "command",
                "current_state",
                "requires_replacement_assertion_id",
                "terminal",
                "valid",
            ]);
            if valid {
                expected_keys.insert("result_state");
            }
            if entry.contains_key("decision_kind") {
                expected_keys.insert("decision_kind");
            }
            assert_eq!(
                entry.keys().map(String::as_str).collect::<BTreeSet<_>>(),
                expected_keys
            );
        }
        assert_eq!(combinations.len(), states.len() * commands.len());
        for state in states {
            assert_eq!(
                combinations
                    .iter()
                    .filter(|(candidate, _)| *candidate == state)
                    .count(),
                commands.len()
            );
        }
    }

    #[test]
    fn expert_capabilities_expose_native_v8_and_explicit_legacy_surfaces() {
        let document = capability_document(CapabilityDetailMode::Expert);
        let wire = serde_json::to_value(&document).unwrap();
        let resolve_batch = wire["operations"]
            .as_array()
            .unwrap()
            .iter()
            .find(|operation| {
                operation["operation_id"] == "architecture.correspondence.resolve_batch"
            })
            .expect("native v8 correspondence operation must be discoverable");
        assert_eq!(resolve_batch["legacy_only"], false);
        assert_eq!(resolve_batch["routes"][0]["route"], "correspondence");
        assert!(
            wire["operations"]
                .as_array()
                .unwrap()
                .iter()
                .all(|operation| operation["legacy_only"] == false)
        );
        let legacy = capability_document_for(
            CapabilityDetailMode::Expert,
            Some("architecture.planned_correspondence.template"),
            None,
        )
        .unwrap();
        let legacy_wire = serde_json::to_value(legacy).unwrap();
        assert_eq!(legacy_wire["operations"][0]["legacy_only"], true);
        assert_eq!(
            legacy_wire["operations"][0]["operation_id"],
            "architecture.planned_correspondence.template"
        );
        assert_eq!(wire["recipes"].as_array().unwrap().len(), 1);
        assert_eq!(
            wire["recipes"][0]["recipe_id"],
            "working-intent.live-correspondence"
        );
        assert!(
            wire["recipes"][0]["description"]
                .as_str()
                .unwrap()
                .contains("authored through intent commands")
        );
        assert!(document.encoded_size().unwrap() <= MAX_CAPABILITY_DISCOVERY_BYTES);
    }

    #[test]
    fn progressive_capabilities_are_selectable_and_keep_plumbing_out_of_concise() {
        let concise = capability_document(CapabilityDetailMode::Concise);
        assert!(
            concise
                .operations
                .iter()
                .all(|operation| operation.routes.is_empty()
                    && operation.compatibility_aliases.is_empty()
                    && operation.contract.is_none())
        );

        let targeted = capability_document_for(
            CapabilityDetailMode::Targeted,
            Some("architecture.intent.view"),
            None,
        )
        .unwrap();
        assert_eq!(targeted.operations.len(), 1);
        assert_eq!(
            targeted.operations[0].operation_id,
            "architecture.intent.view"
        );
        assert!(targeted.operations[0].routes.is_empty());
        assert!(targeted.operations[0].compatibility_aliases.is_empty());
        let targeted_wire = serde_json::to_value(&targeted).unwrap();
        assert_eq!(
            targeted_wire["operations"][0]["operation_id"],
            "architecture.intent.view"
        );

        let expert = capability_document_for(
            CapabilityDetailMode::Expert,
            Some("architecture.intent.view"),
            None,
        )
        .unwrap();
        assert!(!expert.operations[0].routes.is_empty());
        assert!(expert.operations[0].compatibility_aliases.is_empty());
        let expert_wire = serde_json::to_value(&expert).unwrap();
        assert_eq!(
            expert_wire["operations"][0]["operation_id"],
            "architecture.intent.view"
        );

        let recipe = capability_document_for(
            CapabilityDetailMode::Concise,
            None,
            Some("working-intent.live-correspondence"),
        )
        .unwrap();
        assert_eq!(recipe.recipes.len(), 1);
        assert_eq!(
            recipe.recipes[0].recipe_id,
            "working-intent.live-correspondence"
        );

        assert!(
            capability_document_for(CapabilityDetailMode::Concise, Some("missing"), None).is_err()
        );
        assert!(
            capability_document_for(CapabilityDetailMode::Concise, None, Some("missing")).is_err()
        );
    }

    #[test]
    fn type_uses_capability_advertises_exact_source_query_contract() {
        let descriptor = operation("structural.type_uses").unwrap();
        assert_eq!(
            descriptor.output_contract.as_str(),
            "elements.type-uses/1.0"
        );
        assert_eq!(descriptor.bounds.default_items, 100);
        assert_eq!(descriptor.bounds.maximum_items, 1000);
        assert!(!descriptor.bounds.supports_continuation);
        assert_eq!(descriptor.freshness, FreshnessPolicy::RequireCurrent);
        assert_eq!(descriptor.evidence, EvidenceCapability::Intrinsic);
        assert_eq!(descriptor.transports.len(), 1);
        assert_eq!(descriptor.transports[0].transport, Transport::DirectCli);
        assert_eq!(descriptor.transports[0].route, "type-uses");

        let capabilities = capability_document_for(
            CapabilityDetailMode::Targeted,
            Some("structural.type_uses"),
            None,
        )
        .unwrap();
        let query = capabilities.operations[0]
            .source_query
            .as_ref()
            .expect("type-uses source query details are always advertised");
        assert_eq!(query.default_limit, 100);
        assert_eq!(query.maximum_limit, 1000);
        assert!(query.requires_current);
        assert!(query.returns_source_evidence);
        assert_eq!(
            query.supported_languages,
            elements_core::type_uses::LANGUAGES
                .iter()
                .map(|language| language.name)
                .collect::<Vec<_>>()
        );
        assert_eq!(
            query.supported_anchors,
            elements_core::type_uses::LANGUAGES
                .iter()
                .map(|language| SourceQueryAnchorCapability {
                    language: language.name,
                    element_kinds: language.kinds.to_vec(),
                    coverage: language.coverage,
                })
                .collect::<Vec<_>>()
        );
        assert_eq!(
            query.supported_roles,
            vec![
                elements_core::type_uses::Role::Accepts,
                elements_core::type_uses::Role::Returns,
                elements_core::type_uses::Role::Stores,
                elements_core::type_uses::Role::Constructs,
            ]
        );
    }
}
